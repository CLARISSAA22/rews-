"""
REWS - Central Detection Engine
Orchestrates collection, process attribution, entropy analysis, behavioural indicators,
risk scoring, automated response, and data persistence.
"""

import logging
import os
import time
from typing import Any, Dict, List, Optional, Tuple

from rews.core.alert_manager import AlertManager
from rews.core.backup_manager import BackupManager
from rews.core.behaviour_tracker import BehaviourTracker
from rews.core.canary_manager import CanaryManager
from rews.core.collector import FileEventCollector
from rews.core.entropy_analyzer import EntropyAnalyzer
from rews.core.health_monitor import HealthMonitor
from rews.core.performance_monitor import PerformanceMonitor
from rews.core.process_resolver import ProcessResolver
from rews.core.risk_scorer import RiskScorer
from rews.core.response_engine import ResponseEngine
from rews.database.models import DatabaseManager
from rews.security.access_control import ProcessAccessControl

logger = logging.getLogger("rews.detection")


class DetectionEngine:
    """Master engine integrating all REWS detection, analysis, and containment pipelines."""

    def __init__(
        self,
        config: Dict[str, Any],
        db_manager: DatabaseManager,
    ):
        self.config = config
        self.db = db_manager

        # Extract config sections
        self.mode = config.get("mode", "observe")
        self.ignore_self = config.get("ignore_self", True)
        monitored_paths = config.get("monitored_paths", ["/tmp/rews_watch"])
        exclude_patterns = config.get("exclude", [])
        entropy_cfg = config.get("entropy", {})
        window_seconds = float(config.get("window_seconds", 10))
        thresholds = config.get("thresholds", {"warning": 40, "critical": 70})
        weights = config.get("indicator_weights", {})
        indicator_params = config.get("indicator_params", {})
        self.whitelist = config.get("whitelist", [])
        response_cfg = config.get("response", {})
        alert_cfg = config.get("alerts", {})

        # Subsystems
        self.access_control = ProcessAccessControl()
        self.collector = FileEventCollector(
            monitored_paths=monitored_paths,
            exclude_patterns=exclude_patterns,
            prefer_fanotify=True,
        )
        self.resolver = ProcessResolver()
        self.entropy_analyzer = EntropyAnalyzer(
            sample_bytes=int(entropy_cfg.get("sample_bytes", 4096)),
            high_threshold=float(entropy_cfg.get("threshold", 7.5)),
            min_delta=float(entropy_cfg.get("delta", 2.0)),
            max_file_size_mb=int(entropy_cfg.get("max_file_size_mb", 50)),
        )
        self.canary_manager = CanaryManager(
            prefix=config.get("canary", {}).get("prefix", ".rews_canary_")
        )
        self.behaviour_tracker = BehaviourTracker(
            window_seconds=window_seconds,
            weights=weights,
            params=indicator_params,
        )
        self.risk_scorer = RiskScorer(
            warning_threshold=int(thresholds.get("warning", 40)),
            critical_threshold=int(thresholds.get("critical", 70)),
            decay_points=int(indicator_params.get("decay_points", 10)),
            decay_interval=float(indicator_params.get("decay_interval_seconds", 30.0)),
        )
        self.response_engine = ResponseEngine(
            mode=self.mode,
            access_control=self.access_control,
        )
        backup_dir = response_cfg.get("backup_dir", "backups")
        self.backup_manager = BackupManager(backup_root=backup_dir)
        self.backup_enabled = bool(response_cfg.get("backup", True))
        self.alert_manager = AlertManager(db_manager=self.db, alert_config=alert_cfg)
        self.health_monitor = HealthMonitor(db_manager=self.db)
        self.perf_monitor = PerformanceMonitor(db_manager=self.db)

        self.is_running = False
        self.total_entropy_calcs = 0
        self.accumulated_entropy_latency = 0.0

    def start(self) -> Tuple[bool, str]:
        """Deploy canaries and start event collection."""
        # Sync database whitelist with config whitelist
        for item in self.whitelist:
            self.db.add_whitelist(item, description="Configured trusted tool", added_by="system")

        # Deploy canaries in monitored paths
        if self.config.get("canary", {}).get("enabled", True):
            for p in self.collector.monitored_paths:
                self.canary_manager.deploy_canaries_in_dir(p)

        success, msg = self.collector.start()
        if success:
            self.is_running = True
            logger.info(f"REWS Detection Engine online in {self.mode.upper()} mode.")
            self.health_monitor.check_collector(self.collector.get_status())
            self.health_monitor.check_database()
        return success, msg

    def process_cycle(self) -> int:
        """
        Poll pending filesystem events, evaluate indicators, score risk, and execute response.
        Returns number of events processed in this cycle.
        """
        if not self.is_running:
            return 0

        events = self.collector.poll_events()
        cycle_count = len(events)
        now = time.time()

        for ev in events:
            self._handle_single_event(ev, now)

        # Apply temporal decay to active monitored processes
        for proc in self.db.get_all_monitored_processes(min_score=1):
            pid = proc["pid"]
            score, subtracted = self.risk_scorer.apply_decay(pid, current_time=now)
            if subtracted > 0:
                self.db.upsert_process(
                    pid=pid,
                    process_name=proc["process_name"],
                    exe_path=proc["exe_path"],
                    risk_score=score,
                    severity="Normal" if score < self.risk_scorer.warning_threshold else "WARNING",
                )
                self.db.insert_risk_history(
                    pid=pid,
                    process_name=proc["process_name"],
                    score=score,
                    severity="Normal" if score < self.risk_scorer.warning_threshold else "WARNING",
                    reason=f"Decay applied (-{subtracted} pts)",
                    indicators=[],
                    decay_applied=subtracted,
                )

        # Performance & telemetry sampling
        avg_latency = (
            (self.accumulated_entropy_latency / self.total_entropy_calcs)
            if self.total_entropy_calcs > 0
            else 0.0
        )
        self.perf_monitor.sample_metrics(
            events_processed_recently=cycle_count,
            dropped_events=self.collector.total_events_dropped,
            avg_entropy_latency_ms=avg_latency,
        )

        return cycle_count

    def _handle_single_event(self, ev: Dict[str, Any], timestamp: float) -> None:
        """Process one filesystem event through the entire detection chain."""
        file_path = ev.get("file_path", "")
        event_type = ev.get("event_type", "modify")
        raw_pid = ev.get("pid")
        old_path = ev.get("old_path")

        # 1. Resolve process metadata
        proc_info = self.resolver.resolve_pid(raw_pid)
        pid = proc_info.get("pid")
        proc_name = proc_info.get("process_name")
        exe_path = proc_info.get("exe_path")
        uid = proc_info.get("uid")

        # Check self-ignore (FR-4)
        if self.ignore_self and (pid == os.getpid() or proc_name in ("rews-monitor", "rews-daemon")):
            return

        # Check whitelist (FR-4, FR-28)
        whitelisted, _ = self.access_control.is_whitelisted(exe_path, self.whitelist)
        if whitelisted:
            return

        # 2. Check canary tampering (FR-15, Indicator I6)
        is_canary = self.canary_manager.is_canary_file(file_path)
        canary_tampered, canary_msg = self.canary_manager.check_canary_tamper(
            file_path, event_type
        )

        # 3. Shannon Entropy & File Signature Analysis (FR-6, FR-7, FR-8, FR-16)
        entropy_val = None
        entropy_delta = None
        entropy_state = "unavailable"
        magic_header = None
        magic_changed = False
        is_high_entropy = False

        if event_type in ("modify", "close_write", "create") and os.path.exists(file_path):
            baseline = self.db.get_file_baseline(file_path)
            prior_ent = baseline.get("last_known_entropy") if baseline else None
            prior_magic = baseline.get("last_magic_header") if baseline else None

            analysis = self.entropy_analyzer.analyze_file(
                file_path=file_path,
                prior_entropy=prior_ent,
                prior_magic=prior_magic,
            )

            entropy_val = analysis.get("entropy")
            entropy_delta = analysis.get("entropy_delta")
            entropy_state = analysis.get("entropy_state", "initial")
            magic_header = analysis.get("magic_header")
            magic_changed = analysis.get("magic_changed", False)
            is_high_entropy = analysis.get("is_suspicious_entropy", False)

            # Performance telemetry
            self.total_entropy_calcs += 1
            self.accumulated_entropy_latency += analysis.get("latency_ms", 0.0)

            # Update persistent baseline
            if entropy_val is not None:
                self.db.upsert_file_baseline(
                    file_path=file_path,
                    entropy=entropy_val,
                    magic_header=magic_header or "unknown",
                    size=analysis.get("file_size", 0),
                    modified=analysis.get("last_modified", timestamp),
                    is_canary=1 if is_canary else 0,
                )

        # 4. Record event to SQLite database
        self.db.insert_file_event(
            file_path=file_path,
            event_type=event_type,
            pid=pid,
            process_name=proc_name,
            exe_path=exe_path,
            uid=uid,
            entropy=entropy_val,
            entropy_delta=entropy_delta,
            entropy_state=entropy_state,
            magic_header=magic_header,
            magic_changed=1 if magic_changed else 0,
            is_canary=1 if is_canary else 0,
            process_attributed=1 if proc_info.get("process_attributed") else 0,
            status="analyzed",
        )

        if not pid:
            # Cannot score or contain without process attribution
            return

        # 5. Behavioural tracking (Indicators I1 to I8)
        self.behaviour_tracker.record_activity(
            pid=pid,
            event_type=event_type,
            file_path=file_path,
            timestamp=timestamp,
            is_high_entropy=is_high_entropy,
            is_magic_lost=magic_changed,
            is_canary=canary_tampered,
            old_path=old_path,
        )

        is_suspicious_loc = self.resolver.is_suspicious_location(exe_path or "")
        active_indicators = self.behaviour_tracker.evaluate_indicators(
            pid=pid,
            is_suspicious_location=is_suspicious_loc,
            is_whitelisted=whitelisted,
        )

        # 6. Risk Scoring (RS)
        score, severity, triggered = self.risk_scorer.compute_score(
            pid=pid, triggered_indicators=active_indicators
        )

        # Update process snapshot in DB
        self.db.upsert_process(
            pid=pid,
            process_name=proc_name or "unknown",
            exe_path=exe_path or "",
            cmdline=proc_info.get("cmdline", ""),
            ppid=proc_info.get("ppid"),
            uid=uid,
            username=proc_info.get("username", ""),
            risk_score=score,
            severity=severity,
            active_indicators=[ind["code"] for ind in triggered],
        )

        # Record indicator triggers
        for ind in triggered:
            self.db.insert_indicator_trigger(
                pid=pid,
                indicator_code=ind["code"],
                indicator_name=ind["name"],
                weight=ind["weight"],
                evidence=ind.get("evidence", {}),
                window_start=timestamp - self.behaviour_tracker.window_seconds,
                window_end=timestamp,
            )

        # 7. Threat Alerting & Automated Response
        if severity in ("WARNING", "CRITICAL"):
            # Record risk history
            self.db.insert_risk_history(
                pid=pid,
                process_name=proc_name or "",
                score=score,
                severity=severity,
                reason=f"Triggered indicators: {', '.join(i['code'] for i in triggered)}",
                indicators=[i["code"] for i in triggered],
            )

            resp_attempt = None
            resp_result = None
            backup_result = None

            if severity == "CRITICAL":
                # Execute response
                resp_dict = self.response_engine.handle_critical_threat(
                    pid=pid,
                    process_name=proc_name or "",
                    exe_path=exe_path or "",
                    risk_score=score,
                    reason=f"Indicators: {', '.join(i['code'] for i in triggered)}",
                )
                resp_attempt = resp_dict.get("action_attempted")
                resp_result = resp_dict.get("message")

                # Update database process suspension status
                if resp_dict.get("success") and resp_attempt == "SIGSTOP":
                    self.db.update_process_suspension(pid=pid, is_suspended=True, action="SIGSTOP")

                # Record response action
                self.db.insert_response_action(
                    pid=pid,
                    process_name=proc_name or "",
                    action_type=resp_attempt or "NONE",
                    trigger_reason=f"Score {score}/100",
                    initiated_by="detection_engine",
                    success=resp_dict.get("success", False),
                    details=resp_result or "",
                )

                # Optional automatic backup of affected directory
                if self.backup_enabled and os.path.exists(os.path.dirname(file_path)):
                    b_res = self.backup_manager.backup_directory(
                        os.path.dirname(file_path),
                        incident_id=f"INC-{pid}",
                    )
                    backup_result = f"Backup {b_res['status']}: {b_res['file_count']} files ({b_res['total_bytes']} bytes)"
                    self.db.insert_backup_record(
                        source_path=b_res["source_path"],
                        backup_path=b_res["backup_path"],
                        file_count=b_res["file_count"],
                        total_bytes=b_res["total_bytes"],
                        duration_ms=b_res["duration_ms"],
                        status=b_res["status"],
                        error_message=b_res.get("error_message"),
                        incident_id=f"INC-{pid}",
                    )

                    if b_res["status"] == "failed":
                        self.alert_manager.dispatch_operational_alert(
                            component="backup",
                            failure_type="Backup Operation Failed",
                            message=b_res.get("error_message") or "Failed to backup affected directory",
                            severity="HIGH",
                        )

            # Extract rich forensic source attribution at interception time
            source_forensics = self.resolver.get_source_forensics(pid, affected_path=file_path)

            # Dispatch real-time alert
            self.alert_manager.dispatch_alert(
                severity=severity,
                pid=pid,
                process_name=proc_name,
                exe_path=exe_path,
                affected_path=file_path,
                risk_score=score,
                indicators=triggered,
                mode=self.mode,
                response_attempted=resp_attempt,
                response_result=resp_result,
                backup_result=backup_result,
                event_ts=timestamp,
                detection_ts=time.time(),
                source_details=source_forensics,
            )

    def stop(self) -> None:
        """Halt collection and stop engine."""
        self.is_running = False
        self.collector.stop()
        self.health_monitor.check_collector(self.collector.get_status())
        logger.info("REWS Detection Engine stopped.")
