"""
REWS - Real-Time Asynchronous Notification Pipeline & Worker
Executes non-blocking multi-channel dispatches (SSE, Desktop, Email, Telegram) with
durable queueing, exponential retry, alert deduplication, and latency measurement.
"""

import html
import json
import logging
import os
import queue
import shutil
import smtplib
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any, Dict, List, Optional, Tuple

from rews.database.models import DatabaseManager

logger = logging.getLogger("rews.notifications")


class NotificationWorker:
    """Asynchronous notification worker with persistent retry and channel isolation."""

    def __init__(
        self,
        db_manager: DatabaseManager,
        config: Optional[Dict[str, Any]] = None,
        sse_broadcast_callback: Optional[Any] = None,
    ):
        self.db = db_manager
        self.config = config or {}
        self.sse_callback = sse_broadcast_callback
        self.running = False
        self.thread: Optional[threading.Thread] = None
        self._in_memory_queue: queue.Queue = queue.Queue(maxsize=1000)

        # Deduplication cache: key -> timestamp
        self._dedup_cache: Dict[str, float] = {}
        self._dedup_lock = threading.Lock()
        self.dedup_window_seconds = float(self.config.get("dedup_window_seconds", 30.0))

        # Check desktop notification capability
        self.has_notify_send = shutil.which("notify-send") is not None

    def start(self) -> None:
        """Start background dispatch worker thread."""
        if self.running:
            return
        self.running = True
        self.thread = threading.Thread(target=self._worker_loop, daemon=True, name="rews-notif-worker")
        self.thread.start()
        logger.info("NotificationWorker started.")

    def stop(self) -> None:
        """Halt worker cleanly."""
        self.running = False
        if self.thread and self.thread.is_alive():
            self.thread.join(timeout=2.0)
        logger.info("NotificationWorker stopped.")

    def enqueue_alert(
        self,
        alert_id: str,
        severity: str,
        threat_label: str,
        pid: Optional[int],
        process_name: Optional[str],
        exe_path: Optional[str],
        risk_score: int,
        indicators: List[str],
        evidence: Dict[str, Any],
        affected_path: Optional[str],
        mode: str,
        response_attempted: Optional[str],
        response_result: Optional[str],
        event_ts: Optional[float] = None,
        detection_ts: Optional[float] = None,
        source_details: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """
        Deduplicates and persists notification jobs for all configured channels.
        Returns True if alert was enqueued, False if deduplicated.
        """
        now = time.time()
        persisted_ts = now

        # Record initial latency milestones
        self.db.record_alert_timing(
            alert_id=alert_id,
            event_ts=event_ts,
            detection_ts=detection_ts,
            alert_persisted_ts=persisted_ts,
        )

        # Check deduplication
        primary_ind = indicators[0] if indicators else "ANOMALY"
        dedup_key = f"{pid or 0}:{primary_ind}:{severity}"
        with self._dedup_lock:
            last_sent = self._dedup_cache.get(dedup_key, 0.0)
            if now - last_sent < self.dedup_window_seconds:
                logger.info(
                    f"Deduplicated alert {alert_id} for {dedup_key} (sent {now - last_sent:.1f}s ago)."
                )
                # Still push to Dashboard SSE so user sees live counter, but skip external emails/telegram
                payload = self._build_payload(
                    alert_id, severity, threat_label, pid, process_name, exe_path,
                    risk_score, indicators, evidence, affected_path, mode,
                    response_attempted, response_result, persisted_ts, source_details
                )
                self._dispatch_dashboard_sse(payload)
                return False
            self._dedup_cache[dedup_key] = now

        payload = self._build_payload(
            alert_id, severity, threat_label, pid, process_name, exe_path,
            risk_score, indicators, evidence, affected_path, mode,
            response_attempted, response_result, persisted_ts, source_details
        )

        # Determine channels based on config and severity
        channels_to_notify = ["dashboard_sse"]  # Dashboard always notified

        # Desktop notification
        if self._should_notify_channel("desktop", severity):
            channels_to_notify.append("desktop")

        # Telegram
        if self._should_notify_channel("telegram", severity):
            channels_to_notify.append("telegram")

        # Email
        if self._should_notify_channel("email", severity):
            channels_to_notify.append("email")

        # Persist jobs in database
        for ch in channels_to_notify:
            self.db.insert_notification_job(
                alert_id=alert_id,
                channel=ch,
                severity=severity,
                threat_label=threat_label,
                payload=payload,
                max_attempts=3,
            )

        return True

    def _should_notify_channel(self, channel: str, severity: str) -> bool:
        """Evaluate if channel is enabled and satisfies minimum severity threshold."""
        ch_cfg = self.config.get(channel, {})
        # Support both boolean flag or dict with enabled key
        if isinstance(ch_cfg, bool):
            enabled = ch_cfg
            min_sev = "WARNING"
        elif isinstance(ch_cfg, dict):
            enabled = ch_cfg.get("enabled", False)
            min_sev = ch_cfg.get("min_severity", "WARNING").upper()
        else:
            enabled = bool(self.config.get(f"{channel}_enabled", False))
            min_sev = self.config.get(f"{channel}_min_severity", "WARNING").upper()

        if not enabled:
            return False

        severity_ranks = {"INFORMATIONAL": 0, "NORMAL": 1, "WARNING": 2, "HIGH": 3, "CRITICAL": 4}
        sev_rank = severity_ranks.get(severity.upper(), 2)
        min_rank = severity_ranks.get(min_sev, 2)

        return sev_rank >= min_rank

    def _build_payload(
        self,
        alert_id: str,
        severity: str,
        threat_label: str,
        pid: Optional[int],
        process_name: Optional[str],
        exe_path: Optional[str],
        risk_score: int,
        indicators: List[str],
        evidence: Dict[str, Any],
        affected_path: Optional[str],
        mode: str,
        response_attempted: Optional[str],
        response_result: Optional[str],
        timestamp: float,
        source_details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        return {
            "alert_id": alert_id,
            "severity": severity,
            "threat_label": threat_label,
            "timestamp": timestamp,
            "iso_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(timestamp)),
            "hostname": socket.gethostname(),
            "pid": pid,
            "process_name": process_name or "Unknown",
            "exe_path": exe_path or "N/A",
            "affected_path": affected_path or "N/A",
            "risk_score": risk_score,
            "indicators": indicators,
            "evidence": evidence,
            "mode": mode,
            "response_attempted": response_attempted or "NONE",
            "response_result": response_result or "NONE",
            "source_details": source_details or {},
        }

    def _worker_loop(self) -> None:
        """Poll and execute pending jobs with exponential retry backoff."""
        while self.running:
            try:
                jobs = self.db.get_pending_notification_jobs(limit=10)
                if not jobs:
                    time.sleep(0.5)
                    continue

                for job in jobs:
                    self._process_single_job(job)
            except Exception as e:
                logger.error(f"Error in notification worker loop: {e}", exc_info=True)
                time.sleep(1.0)

    def _process_single_job(self, job: Dict[str, Any]) -> None:
        job_id = job["id"]
        alert_id = job["alert_id"]
        channel = job["channel"]
        payload = job.get("payload", {})
        attempts = job.get("attempts", 0) + 1
        max_attempts = job.get("max_attempts", 3)

        attempt_ts = time.time()
        self.db.record_alert_timing(alert_id=alert_id, notif_attempt_ts=attempt_ts)

        success = False
        error_msg = ""
        delivery_ref = ""

        try:
            if channel == "dashboard_sse":
                success, delivery_ref, error_msg = self._dispatch_dashboard_sse(payload)
            elif channel == "desktop":
                success, delivery_ref, error_msg = self._dispatch_desktop(payload)
            elif channel == "email":
                success, delivery_ref, error_msg = self._dispatch_email(payload)
            elif channel == "telegram":
                success, delivery_ref, error_msg = self._dispatch_telegram(payload)
            else:
                error_msg = f"Unknown notification channel: {channel}"
        except Exception as e:
            error_msg = str(e)

        ack_ts = time.time()
        if success:
            self.db.record_alert_timing(alert_id=alert_id, notif_ack_ts=ack_ts)
            self.db.update_notification_job(
                job_id=job_id,
                status="delivered",
                delivery_ref=delivery_ref,
            )
            logger.info(f"Notification [{channel}] delivered for {alert_id} ({delivery_ref})")
        else:
            if attempts >= max_attempts:
                self.db.update_notification_job(
                    job_id=job_id,
                    status="failed",
                    error_message=f"Max attempts exceeded: {error_msg}",
                )
                logger.warning(
                    f"Notification [{channel}] FAILED permanently for {alert_id}: {error_msg}"
                )
            else:
                # Exponential backoff: 5s, 15s, 45s
                backoff = 5.0 * (3.0 ** (attempts - 1))
                self.db.update_notification_job(
                    job_id=job_id,
                    status="retry",
                    error_message=error_msg,
                    retry_delay=backoff,
                )
                logger.info(
                    f"Notification [{channel}] scheduled retry #{attempts} in {backoff:.1f}s for {alert_id}: {error_msg}"
                )

    # ---------------- Channel Dispatchers ----------------

    def _dispatch_dashboard_sse(self, payload: Dict[str, Any]) -> Tuple[bool, str, str]:
        """Broadcast alert to connected frontend SSE consumers."""
        if self.sse_callback:
            try:
                self.sse_callback(payload)
            except Exception as e:
                return False, "", str(e)
        return True, "sse_broadcast", ""

    def _dispatch_desktop(self, payload: Dict[str, Any]) -> Tuple[bool, str, str]:
        """Deliver desktop notification via notify-send or notify-py."""
        if not self.has_notify_send:
            # Check if running headless (WSL or Linux server without DISPLAY)
            display = os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")
            if not display:
                return True, "desktop_headless_fallback", "Headless server environment (no DISPLAY)"
            return False, "", "notify-send command not found on host"

        urgency = "critical" if payload["severity"] == "CRITICAL" else "normal"
        title = f"REWS [{payload['severity']}]: {payload['threat_label']}"
        body = (
            f"Process: PID {payload.get('pid')} ({payload.get('process_name')})\n"
            f"Risk Score: {payload.get('risk_score')}/100\n"
            f"Action: {payload.get('response_result')}"
        )

        try:
            # Safe argument list execution, avoiding shell interpolation
            cmd = ["notify-send", "-u", urgency, "-a", "REWS Defender", title, body]
            res = subprocess.run(cmd, capture_output=True, timeout=3)
            if res.returncode == 0:
                return True, "notify_send_ok", ""
            return False, "", f"notify-send returned exit code {res.returncode}: {res.stderr.decode().strip()}"
        except Exception as e:
            return False, "", str(e)

    def _dispatch_email(self, payload: Dict[str, Any]) -> Tuple[bool, str, str]:
        """Send formatted HTML and plain text forensic alert email."""
        em_cfg = self.config.get("email", {})
        host = em_cfg.get("smtp_host") or self.config.get("smtp_host")
        port = int(em_cfg.get("smtp_port") or self.config.get("smtp_port", 587))
        user = em_cfg.get("smtp_user") or self.config.get("smtp_user")
        pwd = em_cfg.get("smtp_password") or self.config.get("smtp_password")
        to_addr = em_cfg.get("smtp_to") or self.config.get("smtp_to")
        use_tls = em_cfg.get("use_tls", True)

        if not host or not to_addr:
            return False, "", "Email configuration incomplete (missing smtp_host or smtp_to)"

        subject = f"[REWS {payload['severity']}] {payload['threat_label']} on {payload['hostname']}"

        # Plain text version
        text_body = f"""
================================================================================
REWS SECURITY ALERT: {payload['alert_id']}
================================================================================
Severity         : {payload['severity']}
Classification   : {payload['threat_label']}
Hostname         : {payload['hostname']}
Timestamp        : {payload['iso_time']}
Target Process   : PID {payload['pid']} ({payload['process_name']})
Executable Path  : {payload['exe_path']}
Calculated Risk  : {payload['risk_score']}/100
Active Indicators: {', '.join(payload.get('indicators', []))}
Affected Path    : {payload['affected_path']}
Response Action  : {payload['response_attempted']}
Response Result  : {payload['response_result']}
Incident Ref     : INC-{payload['pid'] or 0}
================================================================================
Log in to REWS Dashboard: http://{payload['hostname']}:8080/incidents
"""

        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = user or f"rews-alerts@{payload['hostname']}"
        msg["To"] = to_addr
        msg.attach(MIMEText(text_body, "plain"))

        try:
            with smtplib.SMTP(host, port, timeout=5.0) as server:
                if use_tls:
                    server.starttls()
                if user and pwd:
                    server.login(user, pwd)
                server.send_message(msg)
            return True, f"smtp_accepted_{payload['alert_id']}", ""
        except (socket.timeout, smtplib.SMTPException, OSError) as e:
            return False, "", f"SMTP delivery failure: {str(e)}"

    def _dispatch_telegram(self, payload: Dict[str, Any]) -> Tuple[bool, str, str]:
        """Send formatted Markdown threat alert to Telegram Bot."""
        tg_cfg = self.config.get("telegram", {})
        token = tg_cfg.get("bot_token") or self.config.get("telegram_bot_token")
        chat_id = tg_cfg.get("chat_id") or self.config.get("telegram_chat_id")

        if not token or not chat_id:
            return False, "", "Telegram configuration incomplete (missing bot_token or chat_id)"

        tag = "[CRITICAL]" if payload["severity"] == "CRITICAL" else "[WARNING]"
        text = (
            f"*{tag} REWS SECURITY ALERT*\n"
            f"*ID:* `{payload['alert_id']}`\n"
            f"*Severity:* `{payload['severity']}`\n"
            f"*Threat:* *{payload['threat_label']}*\n"
            f"*Host:* `{payload['hostname']}`\n"
            f"*Process:* PID `{payload['pid']}` ({payload['process_name']})\n"
            f"*Risk Score:* *{payload['risk_score']}/100*\n"
            f"*Indicators:* `{', '.join(payload.get('indicators', []))}`\n"
            f"*Containment:* {payload['response_result']}\n"
        )

        url = f"https://api.telegram.org/bot{token}/sendMessage"
        body_data = json.dumps({"chat_id": chat_id, "text": text, "parse_mode": "Markdown"}).encode("utf-8")

        try:
            req = urllib.request.Request(
                url,
                data=body_data,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                resp_json = json.loads(resp.read().decode())
                if resp_json.get("ok"):
                    msg_id = resp_json.get("result", {}).get("message_id")
                    return True, f"tg_msg_{msg_id}", ""
                return False, "", f"Telegram API error: {resp_json.get('description')}"
        except urllib.error.HTTPError as he:
            # Mask token in error message
            safe_err = str(he).replace(str(token), "******")
            try:
                err_body = he.read().decode()
                err_json = json.loads(err_body)
                safe_err += f": {err_json.get('description', '')}"
            except Exception:
                pass
            return False, "", f"Telegram HTTP Error: {safe_err}"
        except Exception as e:
            safe_err = str(e).replace(str(token), "******")
            return False, "", f"Telegram connection error: {safe_err}"

    # ---------------- Test Notification Action ----------------

    def send_test_notification(self, channel: str, target: Optional[str] = None) -> Tuple[bool, str]:
        """
        Safely dispatches an explicitly marked test notification without creating
        a genuine security incident.
        """
        test_payload = {
            "alert_id": f"TEST-ALT-{int(time.time())}",
            "severity": "INFORMATIONAL",
            "threat_label": "REWS Test Notification (Diagnostics)",
            "timestamp": time.time(),
            "iso_time": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "hostname": socket.gethostname(),
            "pid": os.getpid(),
            "process_name": "rews-diagnostics",
            "exe_path": "/opt/rews/run.py",
            "affected_path": "/tmp/rews_test",
            "risk_score": 0,
            "indicators": ["DIAGNOSTIC_VERIFICATION"],
            "evidence": {"purpose": "Administrative channel testing"},
            "mode": "test",
            "response_attempted": "NONE",
            "response_result": "Diagnostics Verified",
        }

        if channel == "desktop":
            ok, ref, err = self._dispatch_desktop(test_payload)
            return ok, ref if ok else f"Desktop notification failed: {err}"
        elif channel == "email":
            ok, ref, err = self._dispatch_email(test_payload)
            return ok, "Test email accepted by SMTP relay." if ok else f"Email test failed: {err}"
        elif channel == "telegram":
            ok, ref, err = self._dispatch_telegram(test_payload)
            return ok, "Test Telegram message delivered to bot." if ok else f"Telegram test failed: {err}"
        elif channel == "dashboard_sse":
            ok, ref, err = self._dispatch_dashboard_sse(test_payload)
            return ok, "Dashboard SSE test event broadcasted." if ok else f"SSE test failed: {err}"

        return False, f"Unknown test channel: {channel}"
