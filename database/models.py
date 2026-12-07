"""
REWS - Database Models and Data Access Layer
Typed accessors and queries for all persistent tables.
"""

import json
import os
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
from rews.database.db import get_db


def now_ts() -> Tuple[float, str]:
    """Return current Unix timestamp and ISO 8601 formatted string."""
    t = time.time()
    iso = datetime.fromtimestamp(t, timezone.utc).isoformat()
    return t, iso


class DatabaseManager:
    """Encapsulates all database operations for the REWS engine."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path

    # ---------------- File Events ----------------
    def insert_file_event(
        self,
        file_path: str,
        event_type: str,
        pid: Optional[int] = None,
        process_name: Optional[str] = None,
        exe_path: Optional[str] = None,
        uid: Optional[int] = None,
        entropy: Optional[float] = None,
        entropy_delta: Optional[float] = None,
        entropy_state: str = "unavailable",
        magic_header: Optional[str] = None,
        magic_changed: int = 0,
        is_canary: int = 0,
        process_attributed: int = 1,
        status: str = "recorded",
    ) -> int:
        ts, iso = now_ts()
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                """
                INSERT INTO file_events (
                    timestamp, iso_time, pid, process_name, exe_path, uid,
                    file_path, event_type, entropy, entropy_delta, entropy_state,
                    magic_header, magic_changed, is_canary, process_attributed, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    iso,
                    pid,
                    process_name,
                    exe_path,
                    uid,
                    file_path,
                    event_type,
                    entropy,
                    entropy_delta,
                    entropy_state,
                    magic_header,
                    magic_changed,
                    is_canary,
                    process_attributed,
                    status,
                ),
            )
            return cur.lastrowid

    def get_recent_events(
        self,
        limit: int = 100,
        offset: int = 0,
        event_type: Optional[str] = None,
        pid: Optional[int] = None,
        path_query: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        query = "SELECT * FROM file_events WHERE 1=1"
        params: List[Any] = []
        if event_type:
            query += " AND event_type = ?"
            params.append(event_type)
        if pid is not None:
            query += " AND pid = ?"
            params.append(pid)
        if path_query:
            query += " AND file_path LIKE ?"
            params.append(f"%{path_query}%")
        query += " ORDER BY timestamp DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])

        with get_db(self.db_path) as conn:
            cur = conn.execute(query, params)
            return [dict(r) for r in cur.fetchall()]

    def count_events_in_window(self, window_seconds: float = 60.0) -> int:
        cutoff = time.time() - window_seconds
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                "SELECT COUNT(*) FROM file_events WHERE timestamp >= ?", (cutoff,)
            )
            return cur.fetchone()[0]

    # ---------------- Process Snapshots ----------------
    def upsert_process(
        self,
        pid: int,
        process_name: str,
        exe_path: str,
        cmdline: str = "",
        ppid: Optional[int] = None,
        uid: Optional[int] = None,
        username: str = "",
        state: str = "running",
        risk_score: int = 0,
        severity: str = "Normal",
        active_indicators: Optional[List[str]] = None,
    ) -> None:
        ts, _ = now_ts()
        ind_json = json.dumps(active_indicators or [])
        with get_db(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO process_snapshots (
                    pid, process_name, exe_path, cmdline, ppid, uid, username,
                    state, risk_score, severity, active_indicators, first_seen,
                    last_seen, file_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                ON CONFLICT(pid) DO UPDATE SET
                    process_name = excluded.process_name,
                    exe_path = excluded.exe_path,
                    cmdline = CASE WHEN excluded.cmdline != '' THEN excluded.cmdline ELSE cmdline END,
                    state = excluded.state,
                    risk_score = excluded.risk_score,
                    severity = excluded.severity,
                    active_indicators = excluded.active_indicators,
                    last_seen = excluded.last_seen,
                    file_count = file_count + 1
                """,
                (
                    pid,
                    process_name,
                    exe_path,
                    cmdline,
                    ppid,
                    uid,
                    username,
                    state,
                    risk_score,
                    severity,
                    ind_json,
                    ts,
                    ts,
                ),
            )

    def get_process(self, pid: int) -> Optional[Dict[str, Any]]:
        with get_db(self.db_path) as conn:
            cur = conn.execute("SELECT * FROM process_snapshots WHERE pid = ?", (pid,))
            row = cur.fetchone()
            return dict(row) if row else None

    def get_all_monitored_processes(
        self, min_score: int = 0, active_within_seconds: float = 300.0
    ) -> List[Dict[str, Any]]:
        cutoff = time.time() - active_within_seconds
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                """
                SELECT * FROM process_snapshots 
                WHERE risk_score >= ? AND last_seen >= ?
                ORDER BY risk_score DESC, last_seen DESC
                """,
                (min_score, cutoff),
            )
            return [dict(r) for r in cur.fetchall()]

    def update_process_suspension(
        self, pid: int, is_suspended: bool, action: str = "SIGSTOP"
    ) -> None:
        ts, _ = now_ts()
        with get_db(self.db_path) as conn:
            if is_suspended:
                conn.execute(
                    """
                    UPDATE process_snapshots 
                    SET is_suspended = 1, suspended_at = ?, state = 'stopped' 
                    WHERE pid = ?
                    """,
                    (ts, pid),
                )
            elif action == "SIGCONT":
                conn.execute(
                    """
                    UPDATE process_snapshots 
                    SET is_suspended = 0, resumed_at = ?, state = 'running' 
                    WHERE pid = ?
                    """,
                    (ts, pid),
                )
            elif action == "SIGKILL":
                conn.execute(
                    """
                    UPDATE process_snapshots 
                    SET is_suspended = 0, terminated_at = ?, state = 'terminated' 
                    WHERE pid = ?
                    """,
                    (ts, pid),
                )

    # ---------------- Behavioural Indicators ----------------
    def insert_indicator_trigger(
        self,
        pid: int,
        indicator_code: str,
        indicator_name: str,
        weight: int,
        evidence: Dict[str, Any],
        window_start: float,
        window_end: float,
    ) -> int:
        ts, iso = now_ts()
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                """
                INSERT INTO behavioural_indicators (
                    timestamp, iso_time, pid, indicator_code, indicator_name,
                    weight, evidence_json, window_start, window_end
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    iso,
                    pid,
                    indicator_code,
                    indicator_name,
                    weight,
                    json.dumps(evidence),
                    window_start,
                    window_end,
                ),
            )
            return cur.lastrowid

    def get_recent_indicators(
        self, pid: Optional[int] = None, window_seconds: float = 60.0
    ) -> List[Dict[str, Any]]:
        cutoff = time.time() - window_seconds
        query = "SELECT * FROM behavioural_indicators WHERE timestamp >= ?"
        params: List[Any] = [cutoff]
        if pid is not None:
            query += " AND pid = ?"
            params.append(pid)
        query += " ORDER BY timestamp DESC"
        with get_db(self.db_path) as conn:
            cur = conn.execute(query, params)
            rows = [dict(r) for r in cur.fetchall()]
            for r in rows:
                try:
                    r["evidence"] = json.loads(r["evidence_json"])
                except Exception:
                    r["evidence"] = {}
            return rows

    # ---------------- Risk History ----------------
    def insert_risk_history(
        self,
        pid: int,
        process_name: str,
        score: int,
        severity: str,
        reason: str,
        indicators: List[str],
        decay_applied: int = 0,
    ) -> None:
        ts, iso = now_ts()
        with get_db(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO risk_history (
                    timestamp, iso_time, pid, process_name, score,
                    severity, reason, indicators_active, decay_applied
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    iso,
                    pid,
                    process_name,
                    score,
                    severity,
                    reason,
                    json.dumps(indicators),
                    decay_applied,
                ),
            )

    def get_risk_history(
        self, pid: Optional[int] = None, limit: int = 50
    ) -> List[Dict[str, Any]]:
        query = "SELECT * FROM risk_history"
        params: List[Any] = []
        if pid is not None:
            query += " WHERE pid = ?"
            params.append(pid)
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)
        with get_db(self.db_path) as conn:
            cur = conn.execute(query, params)
            return [dict(r) for r in cur.fetchall()]

    # ---------------- Security Alerts ----------------
    def insert_alert(
        self,
        alert_id: str,
        severity: str,
        pid: Optional[int],
        process_name: Optional[str],
        exe_path: Optional[str],
        affected_path: Optional[str],
        risk_score: int,
        indicators: List[str],
        evidence: Dict[str, Any],
        mode: str,
        response_attempted: Optional[str] = None,
        response_result: Optional[str] = None,
        backup_result: Optional[str] = None,
        threat_label: str = "Suspicious Activity",
        source_details: Optional[Dict[str, Any]] = None,
    ) -> int:
        ts, iso = now_ts()
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                """
                INSERT INTO alerts (
                    alert_id, timestamp, iso_time, severity, pid, process_name,
                    exe_path, affected_path, risk_score, indicators_json,
                    evidence_json, mode, response_attempted, response_result,
                    backup_result, threat_label, source_details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert_id,
                    ts,
                    iso,
                    severity,
                    pid,
                    process_name,
                    exe_path,
                    affected_path,
                    risk_score,
                    json.dumps(indicators),
                    json.dumps(evidence),
                    mode,
                    response_attempted,
                    response_result,
                    backup_result,
                    threat_label,
                    json.dumps(source_details or {}),
                ),
            )
            return cur.lastrowid

    def acknowledge_alert(
        self, alert_id: str, acknowledged_by: str = "analyst"
    ) -> bool:
        ts, _ = now_ts()
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                """
                UPDATE alerts
                SET acknowledged = 1, acknowledged_by = ?, acknowledged_at = ?
                WHERE alert_id = ?
                """,
                (acknowledged_by, ts, alert_id),
            )
            return cur.rowcount > 0

    def get_unacknowledged_alerts_count(self) -> int:
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE acknowledged = 0"
            )
            return cur.fetchone()[0]

    # ---------------- Notification Jobs Queue ----------------
    def insert_notification_job(
        self,
        alert_id: str,
        channel: str,
        severity: str,
        threat_label: str,
        payload: Dict[str, Any],
        max_attempts: int = 3,
    ) -> int:
        ts, _ = now_ts()
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                """
                INSERT INTO notification_jobs (
                    alert_id, channel, severity, threat_label, status,
                    attempts, max_attempts, created_at, next_retry_at, payload_json
                ) VALUES (?, ?, ?, ?, 'pending', 0, ?, ?, ?, ?)
                """,
                (
                    alert_id,
                    channel,
                    severity,
                    threat_label,
                    max_attempts,
                    ts,
                    ts,
                    json.dumps(payload),
                ),
            )
            return cur.lastrowid

    def get_pending_notification_jobs(self, limit: int = 20) -> List[Dict[str, Any]]:
        now = time.time()
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                """
                SELECT * FROM notification_jobs
                WHERE status IN ('pending', 'retry') AND next_retry_at <= ?
                ORDER BY created_at ASC LIMIT ?
                """,
                (now, limit),
            )
            rows = [dict(r) for r in cur.fetchall()]
            for r in rows:
                try:
                    r["payload"] = json.loads(r["payload_json"])
                except Exception:
                    r["payload"] = {}
            return rows

    def update_notification_job(
        self,
        job_id: int,
        status: str,
        error_message: Optional[str] = None,
        delivery_ref: Optional[str] = None,
        retry_delay: float = 0.0,
    ) -> None:
        now = time.time()
        next_retry = now + retry_delay
        with get_db(self.db_path) as conn:
            conn.execute(
                """
                UPDATE notification_jobs
                SET status = ?,
                    attempts = attempts + 1,
                    error_message = ?,
                    delivery_ref = COALESCE(?, delivery_ref),
                    next_retry_at = ?,
                    completed_at = CASE WHEN ? IN ('delivered', 'failed') THEN ? ELSE completed_at END
                WHERE id = ?
                """,
                (
                    status,
                    error_message,
                    delivery_ref,
                    next_retry,
                    status,
                    now,
                    job_id,
                ),
            )

    def get_notification_jobs_for_alert(self, alert_id: str) -> List[Dict[str, Any]]:
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                "SELECT * FROM notification_jobs WHERE alert_id = ? ORDER BY id ASC",
                (alert_id,),
            )
            return [dict(r) for r in cur.fetchall()]

    def get_recent_notification_history(self, limit: int = 50) -> List[Dict[str, Any]]:
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                "SELECT * FROM notification_jobs ORDER BY created_at DESC LIMIT ?",
                (limit,),
            )
            return [dict(r) for r in cur.fetchall()]

    # ---------------- Latency Telemetry ----------------
    def record_alert_timing(
        self,
        alert_id: str,
        event_ts: Optional[float] = None,
        collector_ts: Optional[float] = None,
        detection_ts: Optional[float] = None,
        alert_persisted_ts: Optional[float] = None,
        notif_attempt_ts: Optional[float] = None,
        notif_ack_ts: Optional[float] = None,
        resp_start_ts: Optional[float] = None,
        resp_complete_ts: Optional[float] = None,
    ) -> None:
        det_lat = None
        if event_ts and detection_ts:
            det_lat = round((detection_ts - event_ts) * 1000.0, 2)
        elif collector_ts and detection_ts:
            det_lat = round((detection_ts - collector_ts) * 1000.0, 2)

        notif_lat = None
        if alert_persisted_ts and notif_ack_ts:
            notif_lat = round((notif_ack_ts - alert_persisted_ts) * 1000.0, 2)

        resp_lat = None
        if resp_start_ts and resp_complete_ts:
            resp_lat = round((resp_complete_ts - resp_start_ts) * 1000.0, 2)

        with get_db(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO alert_timing (
                    alert_id, event_timestamp, collector_timestamp, detection_timestamp,
                    alert_persisted_timestamp, notification_attempt_timestamp,
                    notification_ack_timestamp, response_start_timestamp,
                    response_complete_timestamp, detection_latency_ms,
                    notification_latency_ms, response_latency_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(alert_id) DO UPDATE SET
                    notification_attempt_timestamp = COALESCE(excluded.notification_attempt_timestamp, notification_attempt_timestamp),
                    notification_ack_timestamp = COALESCE(excluded.notification_ack_timestamp, notification_ack_timestamp),
                    response_start_timestamp = COALESCE(excluded.response_start_timestamp, response_start_timestamp),
                    response_complete_timestamp = COALESCE(excluded.response_complete_timestamp, response_complete_timestamp),
                    notification_latency_ms = COALESCE(excluded.notification_latency_ms, notification_latency_ms),
                    response_latency_ms = COALESCE(excluded.response_latency_ms, response_latency_ms)
                """,
                (
                    alert_id,
                    event_ts,
                    collector_ts,
                    detection_ts,
                    alert_persisted_ts,
                    notif_attempt_ts,
                    notif_ack_ts,
                    resp_start_ts,
                    resp_complete_ts,
                    det_lat,
                    notif_lat,
                    resp_lat,
                ),
            )

    def get_alert_timing(self, alert_id: str) -> Optional[Dict[str, Any]]:
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                "SELECT * FROM alert_timing WHERE alert_id = ?", (alert_id,)
            )
            row = cur.fetchone()
            return dict(row) if row else None

    def get_recent_alerts(
        self, limit: int = 50, severity: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        query = "SELECT * FROM alerts WHERE 1=1"
        params: List[Any] = []
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)
        with get_db(self.db_path) as conn:
            cur = conn.execute(query, params)
            rows = [dict(r) for r in cur.fetchall()]
            for r in rows:
                try:
                    r["indicators"] = json.loads(r["indicators_json"])
                except Exception:
                    r["indicators"] = []
                try:
                    r["evidence"] = json.loads(r["evidence_json"])
                except Exception:
                    r["evidence"] = {}
                try:
                    r["source_details"] = json.loads(r.get("source_details_json") or "{}")
                except Exception:
                    r["source_details"] = {}
            return rows

    # ---------------- Incidents Lifecycle ----------------
    def create_or_update_incident(
        self,
        incident_id: str,
        severity: str,
        pid: Optional[int],
        process_name: Optional[str],
        exe_path: Optional[str],
        risk_score: int,
        primary_indicator: str,
        affected_files_count: int,
        status: str = "Open",
        containment_action: Optional[str] = None,
        containment_result: Optional[str] = None,
        is_test: int = 0,
        source_details: Optional[Dict[str, Any]] = None,
    ) -> None:
        ts, iso = now_ts()
        src_json = json.dumps(source_details or {})
        with get_db(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO incidents (
                    incident_id, opened_at, iso_time, severity, pid, process_name,
                    exe_path, risk_score, primary_indicator, affected_files_count,
                    status, containment_action, containment_result, is_test, source_details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET
                    risk_score = MAX(risk_score, excluded.risk_score),
                    affected_files_count = excluded.affected_files_count,
                    severity = excluded.severity,
                    containment_action = COALESCE(excluded.containment_action, containment_action),
                    containment_result = COALESCE(excluded.containment_result, containment_result),
                    source_details_json = CASE WHEN excluded.source_details_json != '{}' THEN excluded.source_details_json ELSE source_details_json END
                """,
                (
                    incident_id,
                    ts,
                    iso,
                    severity,
                    pid,
                    process_name,
                    exe_path,
                    risk_score,
                    primary_indicator,
                    affected_files_count,
                    status,
                    containment_action,
                    containment_result,
                    is_test,
                    src_json,
                ),
            )

    def get_incidents(
        self, status: Optional[str] = None, limit: int = 50
    ) -> List[Dict[str, Any]]:
        query = "SELECT * FROM incidents WHERE 1=1"
        params: List[Any] = []
        if status:
            query += " AND status = ?"
            params.append(status)
        query += " ORDER BY opened_at DESC LIMIT ?"
        params.append(limit)
        with get_db(self.db_path) as conn:
            cur = conn.execute(query, params)
            rows = [dict(r) for r in cur.fetchall()]
            for r in rows:
                try:
                    r["source_details"] = json.loads(r.get("source_details_json") or "{}")
                except Exception:
                    r["source_details"] = {}
            return rows

    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                "SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)
            )
            row = cur.fetchone()
            if not row:
                return None
            res = dict(row)
            try:
                res["source_details"] = json.loads(res.get("source_details_json") or "{}")
            except Exception:
                res["source_details"] = {}
            return res

    def update_incident_status(
        self, incident_id: str, status: str, notes: str = "", resolved_by: str = ""
    ) -> bool:
        ts, _ = now_ts()
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                """
                UPDATE incidents 
                SET status = ?, investigation_notes = investigation_notes || '\n' || ?,
                    resolved_at = CASE WHEN ? IN ('Resolved', 'Dismissed') THEN ? ELSE resolved_at END,
                    resolved_by = CASE WHEN ? IN ('Resolved', 'Dismissed') THEN ? ELSE resolved_by END
                WHERE incident_id = ?
                """,
                (
                    status,
                    notes,
                    status,
                    ts,
                    status,
                    resolved_by,
                    incident_id,
                ),
            )
            return cur.rowcount > 0

    # ---------------- Response Actions ----------------
    def insert_response_action(
        self,
        pid: int,
        process_name: str,
        action_type: str,
        trigger_reason: str,
        initiated_by: str,
        success: bool,
        details: str = "",
    ) -> int:
        ts, iso = now_ts()
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                """
                INSERT INTO response_actions (
                    timestamp, iso_time, pid, process_name, action_type,
                    trigger_reason, initiated_by, success, details
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    iso,
                    pid,
                    process_name,
                    action_type,
                    trigger_reason,
                    initiated_by,
                    1 if success else 0,
                    details,
                ),
            )
            return cur.lastrowid

    def get_recent_response_actions(self, limit: int = 50) -> List[Dict[str, Any]]:
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                "SELECT * FROM response_actions ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            )
            return [dict(r) for r in cur.fetchall()]

    # ---------------- Backup Records ----------------
    def insert_backup_record(
        self,
        source_path: str,
        backup_path: str,
        file_count: int,
        total_bytes: int,
        duration_ms: float,
        status: str,
        error_message: Optional[str] = None,
        incident_id: Optional[str] = None,
    ) -> int:
        ts, iso = now_ts()
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                """
                INSERT INTO backup_records (
                    timestamp, iso_time, incident_id, source_path, backup_path,
                    file_count, total_bytes, duration_ms, status, error_message
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    iso,
                    incident_id,
                    source_path,
                    backup_path,
                    file_count,
                    total_bytes,
                    duration_ms,
                    status,
                    error_message,
                ),
            )
            return cur.lastrowid

    def get_backup_records(self, limit: int = 50) -> List[Dict[str, Any]]:
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                "SELECT * FROM backup_records ORDER BY timestamp DESC LIMIT ?", (limit,)
            )
            return [dict(r) for r in cur.fetchall()]

    # ---------------- Whitelist Management ----------------
    def get_whitelist(self) -> List[Dict[str, Any]]:
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                "SELECT * FROM whitelist WHERE active = 1 ORDER BY path ASC"
            )
            return [dict(r) for r in cur.fetchall()]

    def add_whitelist(
        self, path: str, description: str = "", added_by: str = "admin"
    ) -> bool:
        ts, _ = now_ts()
        with get_db(self.db_path) as conn:
            try:
                conn.execute(
                    """
                    INSERT INTO whitelist (path, description, added_at, added_by, active)
                    VALUES (?, ?, ?, ?, 1)
                    ON CONFLICT(path) DO UPDATE SET active = 1, description = excluded.description
                    """,
                    (path, description, ts, added_by),
                )
                return True
            except Exception:
                return False

    def remove_whitelist(self, path: str) -> bool:
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                "UPDATE whitelist SET active = 0 WHERE path = ?", (path,)
            )
            return cur.rowcount > 0

    # ---------------- File Baselines (Entropy & Signature History) ----------------
    def get_file_baseline(self, file_path: str) -> Optional[Dict[str, Any]]:
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                "SELECT * FROM file_baselines WHERE file_path = ?", (file_path,)
            )
            row = cur.fetchone()
            return dict(row) if row else None

    def upsert_file_baseline(
        self,
        file_path: str,
        entropy: float,
        magic_header: str,
        size: int,
        modified: float,
        is_canary: int = 0,
    ) -> None:
        with get_db(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO file_baselines (
                    file_path, last_known_entropy, last_magic_header, file_size, last_modified, is_canary
                ) VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(file_path) DO UPDATE SET
                    last_known_entropy = excluded.last_known_entropy,
                    last_magic_header = excluded.last_magic_header,
                    file_size = excluded.file_size,
                    last_modified = excluded.last_modified,
                    is_canary = excluded.is_canary
                """,
                (file_path, entropy, magic_header, size, modified, is_canary),
            )

    # ---------------- Service Health & Performance ----------------
    def record_service_health(
        self, component: str, status: str, error_count: int = 0, message: str = ""
    ) -> None:
        ts, iso = now_ts()
        with get_db(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO service_health (timestamp, iso_time, component, status, error_count, message)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (ts, iso, component, status, error_count, message),
            )

    def get_latest_service_health(self) -> Dict[str, Dict[str, Any]]:
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                """
                SELECT h1.* FROM service_health h1
                INNER JOIN (
                    SELECT component, MAX(timestamp) as max_ts
                    FROM service_health GROUP BY component
                ) h2 ON h1.component = h2.component AND h1.timestamp = h2.max_ts
                """
            )
            return {r["component"]: dict(r) for r in cur.fetchall()}

    def record_performance(
        self,
        cpu_percent: float,
        memory_mb: float,
        disk_usage_mb: float,
        events_per_sec: float = 0.0,
        dropped_events_count: int = 0,
        avg_entropy_latency_ms: float = 0.0,
    ) -> None:
        ts, iso = now_ts()
        with get_db(self.db_path) as conn:
            conn.execute(
                """
                INSERT INTO performance_metrics (
                    timestamp, iso_time, cpu_percent, memory_mb, disk_usage_mb,
                    events_per_sec, dropped_events_count, avg_entropy_latency_ms
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    iso,
                    cpu_percent,
                    memory_mb,
                    disk_usage_mb,
                    events_per_sec,
                    dropped_events_count,
                    avg_entropy_latency_ms,
                ),
            )

    def get_recent_performance(self, limit: int = 30) -> List[Dict[str, Any]]:
        with get_db(self.db_path) as conn:
            cur = conn.execute(
                "SELECT * FROM performance_metrics ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            )
            return [dict(r) for r in cur.fetchall()]

    # ---------------- High-Level Dashboard Metrics ----------------
    def get_dashboard_metrics(self) -> Dict[str, Any]:
        with get_db(self.db_path) as conn:
            total_events = conn.execute("SELECT COUNT(*) FROM file_events").fetchone()[0]
            open_incidents = conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE status IN ('Open', 'Investigating')"
            ).fetchone()[0]
            warning_procs = conn.execute(
                "SELECT COUNT(*) FROM process_snapshots WHERE severity = 'WARNING' AND state != 'terminated'"
            ).fetchone()[0]
            critical_procs = conn.execute(
                "SELECT COUNT(*) FROM process_snapshots WHERE severity = 'CRITICAL' AND state != 'terminated'"
            ).fetchone()[0]
            total_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            unacknowledged_alerts = conn.execute("SELECT COUNT(*) FROM alerts WHERE acknowledged = 0").fetchone()[0]
            total_responses = conn.execute(
                "SELECT COUNT(*) FROM response_actions"
            ).fetchone()[0]
            last_event = conn.execute(
                "SELECT MAX(timestamp) FROM file_events"
            ).fetchone()[0]

            return {
                "total_events": total_events,
                "open_incidents": open_incidents,
                "warning_processes": warning_procs,
                "critical_processes": critical_procs,
                "total_alerts": total_alerts,
                "unacknowledged_alerts": unacknowledged_alerts,
                "total_responses": total_responses,
                "last_event_timestamp": last_event,
            }
