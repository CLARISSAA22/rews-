"""
REWS - Database Migrations and Schema Initialization
Creates and updates persistent tables idempotently without erasing existing data.
"""

import logging
import sqlite3
from typing import Optional
from rews.database.db import get_db, get_db_path

logger = logging.getLogger("rews.database.migrations")

SCHEMA_SQL = """
-- 1. Filesystem Events Table
CREATE TABLE IF NOT EXISTS file_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    iso_time TEXT NOT NULL,
    pid INTEGER,
    process_name TEXT,
    exe_path TEXT,
    uid INTEGER,
    file_path TEXT NOT NULL,
    event_type TEXT NOT NULL,
    entropy REAL,
    entropy_delta REAL,
    entropy_state TEXT DEFAULT 'unavailable', -- 'initial', 'comparative', 'unavailable'
    magic_header TEXT,
    magic_changed INTEGER DEFAULT 0,
    is_canary INTEGER DEFAULT 0,
    process_attributed INTEGER DEFAULT 1,
    status TEXT DEFAULT 'recorded'
);

CREATE INDEX IF NOT EXISTS idx_file_events_timestamp ON file_events(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_file_events_pid ON file_events(pid);
CREATE INDEX IF NOT EXISTS idx_file_events_file_path ON file_events(file_path);
CREATE INDEX IF NOT EXISTS idx_file_events_event_type ON file_events(event_type);

-- 2. Monitored Process Snapshots Table
CREATE TABLE IF NOT EXISTS process_snapshots (
    pid INTEGER PRIMARY KEY,
    process_name TEXT,
    exe_path TEXT,
    cmdline TEXT,
    ppid INTEGER,
    uid INTEGER,
    username TEXT,
    state TEXT,
    risk_score INTEGER DEFAULT 0,
    severity TEXT DEFAULT 'Normal',
    active_indicators TEXT DEFAULT '[]', -- JSON list of indicator codes
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    last_event_time REAL,
    file_count INTEGER DEFAULT 0,
    is_suspended INTEGER DEFAULT 0,
    suspended_at REAL,
    resumed_at REAL,
    terminated_at REAL
);

CREATE INDEX IF NOT EXISTS idx_process_snapshots_score ON process_snapshots(risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_process_snapshots_severity ON process_snapshots(severity);
CREATE INDEX IF NOT EXISTS idx_process_snapshots_last_seen ON process_snapshots(last_seen DESC);

-- 3. Behavioural Indicator Triggers Table
CREATE TABLE IF NOT EXISTS behavioural_indicators (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    iso_time TEXT NOT NULL,
    pid INTEGER NOT NULL,
    indicator_code TEXT NOT NULL,
    indicator_name TEXT NOT NULL,
    weight INTEGER NOT NULL,
    evidence_json TEXT NOT NULL,
    window_start REAL NOT NULL,
    window_end REAL NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_behavioural_pid_ts ON behavioural_indicators(pid, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_behavioural_code ON behavioural_indicators(indicator_code);

-- 4. Process Risk History Table
CREATE TABLE IF NOT EXISTS risk_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    iso_time TEXT NOT NULL,
    pid INTEGER NOT NULL,
    process_name TEXT,
    score INTEGER NOT NULL,
    severity TEXT NOT NULL,
    reason TEXT NOT NULL,
    indicators_active TEXT, -- JSON
    decay_applied INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_risk_history_pid_ts ON risk_history(pid, timestamp DESC);

-- 5. Security Alerts Table
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT UNIQUE NOT NULL,
    timestamp REAL NOT NULL,
    iso_time TEXT NOT NULL,
    severity TEXT NOT NULL,
    pid INTEGER,
    process_name TEXT,
    exe_path TEXT,
    affected_path TEXT,
    risk_score INTEGER NOT NULL,
    indicators_json TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    mode TEXT NOT NULL,
    response_attempted TEXT,
    response_result TEXT,
    backup_result TEXT,
    acknowledged INTEGER DEFAULT 0,
    acknowledged_by TEXT,
    status TEXT DEFAULT 'active',
    source_details_json TEXT DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
CREATE INDEX IF NOT EXISTS idx_alerts_alert_id ON alerts(alert_id);

-- 6. Incidents Table (Full Lifecycle Tracking)
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id TEXT UNIQUE NOT NULL,
    opened_at REAL NOT NULL,
    iso_time TEXT NOT NULL,
    severity TEXT NOT NULL,
    pid INTEGER,
    process_name TEXT,
    exe_path TEXT,
    risk_score INTEGER NOT NULL,
    primary_indicator TEXT,
    affected_files_count INTEGER DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'Open', -- 'Open', 'Investigating', 'Contained', 'Resolved', 'Dismissed'
    containment_action TEXT,
    containment_result TEXT,
    investigation_notes TEXT DEFAULT '',
    resolved_at REAL,
    resolved_by TEXT,
    is_test INTEGER DEFAULT 0,
    source_details_json TEXT DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_incidents_ts ON incidents(opened_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);

-- 7. Response Actions Audit Table
CREATE TABLE IF NOT EXISTS response_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    iso_time TEXT NOT NULL,
    pid INTEGER NOT NULL,
    process_name TEXT,
    action_type TEXT NOT NULL, -- 'SIGSTOP', 'SIGCONT', 'SIGKILL', 'BACKUP'
    trigger_reason TEXT NOT NULL,
    initiated_by TEXT NOT NULL, -- 'automatic_enforcement', 'administrator_ui', 'cli'
    success INTEGER NOT NULL,
    exit_code INTEGER DEFAULT 0,
    details TEXT
);

CREATE INDEX IF NOT EXISTS idx_response_actions_ts ON response_actions(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_response_actions_pid ON response_actions(pid);

-- 8. Backup Records Table
CREATE TABLE IF NOT EXISTS backup_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    iso_time TEXT NOT NULL,
    incident_id TEXT,
    source_path TEXT NOT NULL,
    backup_path TEXT NOT NULL,
    file_count INTEGER NOT NULL,
    total_bytes INTEGER NOT NULL,
    duration_ms REAL NOT NULL,
    status TEXT NOT NULL, -- 'success', 'failed', 'partial'
    error_message TEXT
);

CREATE INDEX IF NOT EXISTS idx_backup_records_ts ON backup_records(timestamp DESC);

-- 9. Whitelist Entries Table
CREATE TABLE IF NOT EXISTS whitelist (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    path TEXT UNIQUE NOT NULL,
    description TEXT,
    added_at REAL NOT NULL,
    added_by TEXT NOT NULL,
    active INTEGER DEFAULT 1
);

-- 10. File Signatures & Previous Entropy Cache (Persistent State)
CREATE TABLE IF NOT EXISTS file_baselines (
    file_path TEXT PRIMARY KEY,
    last_known_entropy REAL,
    last_magic_header TEXT,
    file_size INTEGER,
    last_modified REAL,
    is_canary INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_file_baselines_path ON file_baselines(file_path);

-- 11. Configuration Audit Log
CREATE TABLE IF NOT EXISTS config_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    iso_time TEXT NOT NULL,
    key_name TEXT NOT NULL,
    old_value TEXT,
    new_value TEXT NOT NULL,
    changed_by TEXT NOT NULL,
    applied INTEGER DEFAULT 1
);

-- 12. Service Health Events
CREATE TABLE IF NOT EXISTS service_health (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    iso_time TEXT NOT NULL,
    component TEXT NOT NULL, -- 'daemon', 'collector', 'database', 'scorer', 'web'
    status TEXT NOT NULL,    -- 'healthy', 'degraded', 'stopped', 'error'
    error_count INTEGER DEFAULT 0,
    message TEXT
);

CREATE INDEX IF NOT EXISTS idx_service_health_ts ON service_health(timestamp DESC);

-- 13. System Performance Telemetry
CREATE TABLE IF NOT EXISTS performance_metrics (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL NOT NULL,
    iso_time TEXT NOT NULL,
    cpu_percent REAL NOT NULL,
    memory_mb REAL NOT NULL,
    disk_usage_mb REAL,
    events_per_sec REAL DEFAULT 0.0,
    dropped_events_count INTEGER DEFAULT 0,
    avg_entropy_latency_ms REAL DEFAULT 0.0
);

CREATE INDEX IF NOT EXISTS idx_perf_metrics_ts ON performance_metrics(timestamp DESC);

-- 14. Notification Jobs Queue (Persistent Asynchronous Delivery)
CREATE TABLE IF NOT EXISTS notification_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL,
    channel TEXT NOT NULL, -- 'dashboard_sse', 'desktop', 'email', 'telegram'
    severity TEXT NOT NULL,
    threat_label TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending', -- 'pending', 'sending', 'delivered', 'failed', 'retry'
    attempts INTEGER DEFAULT 0,
    max_attempts INTEGER DEFAULT 3,
    created_at REAL NOT NULL,
    next_retry_at REAL NOT NULL,
    completed_at REAL,
    payload_json TEXT NOT NULL,
    error_message TEXT,
    delivery_ref TEXT
);

CREATE INDEX IF NOT EXISTS idx_notif_status_retry ON notification_jobs(status, next_retry_at);
CREATE INDEX IF NOT EXISTS idx_notif_alert_id ON notification_jobs(alert_id);

-- 15. Detection & Notification Latency Measurements
CREATE TABLE IF NOT EXISTS alert_timing (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT UNIQUE NOT NULL,
    event_timestamp REAL,
    collector_timestamp REAL,
    detection_timestamp REAL,
    alert_persisted_timestamp REAL,
    notification_attempt_timestamp REAL,
    notification_ack_timestamp REAL,
    response_start_timestamp REAL,
    response_complete_timestamp REAL,
    detection_latency_ms REAL,
    notification_latency_ms REAL,
    response_latency_ms REAL
);

CREATE INDEX IF NOT EXISTS idx_alert_timing_alert_id ON alert_timing(alert_id);
"""


def init_db(db_path: Optional[str] = None) -> None:
    """Initialize schema tables and indexes. Safe to run repeatedly; does not drop data."""
    path = get_db_path(db_path)
    logger.info(f"Initializing REWS database schema at: {path}")
    with get_db(path) as conn:
        conn.executescript(SCHEMA_SQL)
        # Idempotent column additions for alerts table
        try:
            conn.execute("ALTER TABLE alerts ADD COLUMN threat_label TEXT DEFAULT 'Suspicious Activity'")
        except sqlite3.OperationalError:
            pass
        try:
            conn.execute("ALTER TABLE alerts ADD COLUMN acknowledged_at REAL")
        except sqlite3.OperationalError:
            pass
        try:
            conn.execute("ALTER TABLE alerts ADD COLUMN source_details_json TEXT DEFAULT '{}'")
        except sqlite3.OperationalError:
            pass
        try:
            conn.execute("ALTER TABLE incidents ADD COLUMN source_details_json TEXT DEFAULT '{}'")
        except sqlite3.OperationalError:
            pass
    logger.info("Database schema verified and up to date.")
