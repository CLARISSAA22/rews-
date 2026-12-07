"""
REWS - Real-Time Alert & Incident Dispatch Pipeline
Formats and broadcasts alerts across console, database, and asynchronous notification channels.
"""

import json
import logging
import socket
import time
import uuid
from typing import Any, Dict, List, Optional

from rews.core.notification_worker import NotificationWorker
from rews.database.models import DatabaseManager

logger = logging.getLogger("rews.alerts")


def classify_threat(
    severity: str,
    ind_codes: List[str],
    response_result: Optional[str] = None,
    custom_label: Optional[str] = None,
) -> str:
    """Assign appropriate, evidence-justified threat label per Section 2 & 3."""
    if custom_label:
        return custom_label
    if "I6" in ind_codes:
        return "High-Risk Security Threat"
    if "I1" in ind_codes and ("I2" in ind_codes or "I3" in ind_codes or "I4" in ind_codes):
        return "Potential Ransomware"
    if response_result and "Successfully suspended" in str(response_result):
        return "Critical Security Incident"
    if severity == "CRITICAL":
        return "High-Risk Security Threat"
    return "Suspicious Activity"


class AlertManager:
    """Dispatches alerts to terminal, database, and asynchronous notification channels."""

    def __init__(
        self,
        db_manager: DatabaseManager,
        alert_config: Optional[Dict[str, Any]] = None,
        sse_broadcast_callback: Optional[Any] = None,
    ):
        self.db = db_manager
        self.config = alert_config or {}
        self.worker = NotificationWorker(
            db_manager=self.db,
            config=self.config,
            sse_broadcast_callback=sse_broadcast_callback,
        )
        self.worker.start()

    def generate_alert_id(self) -> str:
        date_str = time.strftime("%Y%m%d")
        rand_suffix = uuid.uuid4().hex[:6].upper()
        return f"ALT-{date_str}-{rand_suffix}"

    def dispatch_alert(
        self,
        severity: str,
        pid: Optional[int],
        process_name: Optional[str],
        exe_path: Optional[str],
        affected_path: Optional[str],
        risk_score: int,
        indicators: List[Dict[str, Any]],
        mode: str,
        response_attempted: Optional[str] = None,
        response_result: Optional[str] = None,
        backup_result: Optional[str] = None,
        event_ts: Optional[float] = None,
        detection_ts: Optional[float] = None,
        threat_label: Optional[str] = None,
        source_details: Optional[Dict[str, Any]] = None,
    ) -> str:
        """
        Record alert in database, terminal, syslog, and enqueue for immediate notification delivery.
        Returns unique alert ID.
        """
        alert_id = self.generate_alert_id()
        ind_codes = [ind.get("code", "UNK") for ind in indicators]
        evidence_map = {ind.get("code", "UNK"): ind.get("evidence", {}) for ind in indicators}
        label = classify_threat(severity, ind_codes, response_result, threat_label)

        # 1. Persist alert to database first (durability before delivery)
        self.db.insert_alert(
            alert_id=alert_id,
            severity=severity,
            pid=pid,
            process_name=process_name,
            exe_path=exe_path,
            affected_path=affected_path,
            risk_score=risk_score,
            indicators=ind_codes,
            evidence=evidence_map,
            mode=mode,
            response_attempted=response_attempted,
            response_result=response_result,
            backup_result=backup_result,
            threat_label=label,
            source_details=source_details,
        )

        # 2. Create or update incident
        incident_id = f"INC-{pid or 0}-{time.strftime('%Y%m%d')}"
        primary_ind = ind_codes[0] if ind_codes else "ANOMALY"
        self.db.create_or_update_incident(
            incident_id=incident_id,
            severity=severity,
            pid=pid,
            process_name=process_name,
            exe_path=exe_path,
            risk_score=risk_score,
            primary_indicator=primary_ind,
            affected_files_count=len(evidence_map.get("I1", {}).get("sample_files", [])) or 1,
            status="Contained" if response_attempted == "SIGSTOP" and "Successfully" in (response_result or "") else "Open",
            containment_action=response_attempted,
            containment_result=response_result,
            source_details=source_details,
        )

        # 3. Terminal output
        self._print_terminal_banner(
            alert_id=alert_id,
            severity=severity,
            threat_label=label,
            pid=pid,
            process_name=process_name,
            risk_score=risk_score,
            indicators=ind_codes,
            mode=mode,
            response_result=response_result,
        )

        # 4. Asynchronous multi-channel dispatch (non-blocking)
        self.worker.enqueue_alert(
            alert_id=alert_id,
            severity=severity,
            threat_label=label,
            pid=pid,
            process_name=process_name,
            exe_path=exe_path,
            risk_score=risk_score,
            indicators=ind_codes,
            evidence=evidence_map,
            affected_path=affected_path,
            mode=mode,
            response_attempted=response_attempted,
            response_result=response_result,
            event_ts=event_ts,
            detection_ts=detection_ts or time.time(),
            source_details=source_details,
        )

        return alert_id

    def dispatch_operational_alert(
        self,
        component: str,
        failure_type: str,
        message: str,
        severity: str = "HIGH",
    ) -> str:
        """Create and dispatch an operational failure alert per Section 3.D & 3.E."""
        alert_id = self.generate_alert_id()
        label = f"Operational Failure: {failure_type}"

        self.db.insert_alert(
            alert_id=alert_id,
            severity=severity,
            pid=None,
            process_name=component,
            exe_path="",
            affected_path="",
            risk_score=75 if severity == "CRITICAL" else 50,
            indicators=["OPERATIONAL_FAILURE"],
            evidence={"component": component, "failure": failure_type, "message": message},
            mode="system",
            response_attempted="DIAGNOSTIC_LOG",
            response_result=message,
            threat_label=label,
        )

        logger.error(f"[REWS OPERATIONAL ALERT] {alert_id} - {component}: {message}")

        self.worker.enqueue_alert(
            alert_id=alert_id,
            severity=severity,
            threat_label=label,
            pid=None,
            process_name=component,
            exe_path="",
            risk_score=75 if severity == "CRITICAL" else 50,
            indicators=["OPERATIONAL_FAILURE"],
            evidence={"component": component, "message": message},
            affected_path="",
            mode="system",
            response_attempted="DIAGNOSTIC_LOG",
            response_result=message,
            detection_ts=time.time(),
        )
        return alert_id

    def _print_terminal_banner(
        self,
        alert_id: str,
        severity: str,
        threat_label: str,
        pid: Optional[int],
        process_name: Optional[str],
        risk_score: int,
        indicators: List[str],
        mode: str,
        response_result: Optional[str],
    ) -> None:
        color = "\033[91m" if severity == "CRITICAL" else "\033[93m"
        reset = "\033[0m"
        bold = "\033[1m"
        logger.warning(
            f"\n{bold}{color}[REWS {severity} ALERT] {alert_id} — {threat_label}{reset}\n"
            f"  Target Process : PID {pid} ({process_name})\n"
            f"  Risk Score     : {risk_score}/100 [{severity}]\n"
            f"  Indicators     : {', '.join(indicators)}\n"
            f"  Operating Mode : {mode.upper()}\n"
            f"  Response Status: {response_result or 'None'}\n"
        )

    def stop(self) -> None:
        """Stop worker cleanly."""
        if hasattr(self, "worker") and self.worker:
            self.worker.stop()
