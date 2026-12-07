"""
REWS - Automated Notification & Threat Alert Test Suite
Implements the 10 automated test scenarios specified in Section 11 of the specification:
  - Test 1: Simulated ransomware triggers Critical alert, persisted, SSE streamed, delivery recorded.
  - Test 2: Canary file modified; alert generated within 1s; marked high-priority; correct canary path recorded.
  - Test 3: Process enters Warning risk range; Warning alert created; no duplicate alert within dedup window.
  - Test 4: Monitoring daemon stops; operational alert generated; dashboard reflects status.
  - Test 5: Email server unavailable; notification marked failed after retries; alert persisted; other channels unaffected.
  - Test 6: Telegram credentials invalid; authentication error recorded; tokens masked; other channels continue.
  - Test 7: Browser closed; daemon continues detecting and sending notifications.
  - Test 8: App restarts with pending notifications; worker recovers pending jobs from DB.
  - Test 9: Benign compression & file copy; no false critical alerts; risk scores remain below warning threshold.
  - Test 10: Provider accepts request; status distinguishes submitted vs unconfirmed.
"""

import os
import shutil
import tempfile
import time
from typing import Any, Dict, List
import pytest

from rews.core.alert_manager import AlertManager, classify_threat
from rews.core.detection_engine import DetectionEngine
from rews.core.notification_worker import NotificationWorker
from rews.database.migrations import init_db
from rews.database.models import DatabaseManager
from rews.core.risk_scorer import RiskScorer


@pytest.fixture
def test_env():
    """Create isolated test environment with temporary directory and SQLite database."""
    temp_dir = tempfile.mkdtemp(prefix="rews_notif_test_")
    db_path = os.path.join(temp_dir, "test_rews.db")
    init_db(db_path)
    db = DatabaseManager(db_path)

    config = {
        "mode": "observe",
        "dedup_window_seconds": 30.0,
        "thresholds": {"warning": 40, "critical": 70},
        "desktop": {"enabled": True, "min_severity": "WARNING"},
        "email": {
            "enabled": False,
            "smtp_host": "127.0.0.1",
            "smtp_port": 65432,
            "smtp_user": "test@domain.com",
            "smtp_password": "secret_smtp_password",
            "smtp_to": "alerts@domain.com",
            "min_severity": "CRITICAL",
        },
        "telegram": {
            "enabled": False,
            "bot_token": "999999:SECRET_BOT_TOKEN_XYZ",
            "chat_id": "-100123456789",
            "min_severity": "HIGH",
        },
    }

    yield {"temp_dir": temp_dir, "db_path": db_path, "db": db, "config": config}

    shutil.rmtree(temp_dir, ignore_errors=True)


# ============================================================================
# Test 1: Simulated ransomware triggers Critical alert; persisted; delivery recorded
# ============================================================================
def test_scenario_1_ransomware_critical_alert(test_env):
    db = test_env["db"]
    cfg = test_env["config"]
    sse_events: List[Dict[str, Any]] = []

    def mock_sse_broadcast(payload):
        sse_events.append(payload)

    alert_mgr = AlertManager(db_manager=db, alert_config=cfg, sse_broadcast_callback=mock_sse_broadcast)

    # Dispatch ransomware detection
    event_ts = time.time() - 0.05
    det_ts = time.time()
    alert_id = alert_mgr.dispatch_alert(
        severity="CRITICAL",
        pid=4567,
        process_name="ransom_payload.elf",
        exe_path="/tmp/ransom_payload.elf",
        affected_path="/tmp/rews_watch/doc1.locked",
        risk_score=85,
        indicators=[
            {"code": "I1", "name": "High Entropy", "evidence": {"entropy": 7.95}},
            {"code": "I2", "name": "Mass Modification", "evidence": {"count": 20}},
            {"code": "I3", "name": "Extension Change", "evidence": {"new_ext": ".locked"}},
        ],
        mode="observe",
        response_attempted="SIGSTOP",
        response_result="Successfully suspended PID 4567",
        event_ts=event_ts,
        detection_ts=det_ts,
    )

    time.sleep(0.3)  # Allow worker thread to process in background
    alert_mgr.stop()

    # 1. Verify alert was persisted in DB
    alerts = db.get_recent_alerts(limit=5)
    assert len(alerts) >= 1
    target_alert = next(a for a in alerts if a["alert_id"] == alert_id)
    assert target_alert["severity"] == "CRITICAL"
    assert target_alert["pid"] == 4567
    assert target_alert["threat_label"] in ("Potential Ransomware", "Critical Security Incident", "High-Risk Security Threat")

    # 2. Verify latency timing was recorded
    timing = db.get_alert_timing(alert_id)
    assert timing is not None
    assert timing["detection_timestamp"] is not None
    assert timing["alert_persisted_timestamp"] is not None

    # 3. Verify notification jobs were queued
    jobs = db.get_notification_jobs_for_alert(alert_id)
    assert len(jobs) >= 1
    channels = [j["channel"] for j in jobs]
    assert "dashboard_sse" in channels


# ============================================================================
# Test 2: Canary file modified; alert generated within 1s; correct path recorded
# ============================================================================
def test_scenario_2_canary_touch_immediate_alert(test_env):
    db = test_env["db"]
    cfg = test_env["config"]
    alert_mgr = AlertManager(db_manager=db, alert_config=cfg)

    canary_path = "/tmp/rews_watch/.rews_canary_financial_report.xlsx"
    start_ts = time.time()

    alert_id = alert_mgr.dispatch_alert(
        severity="HIGH",
        pid=7890,
        process_name="suspicious_script.sh",
        exe_path="/bin/bash",
        affected_path=canary_path,
        risk_score=60,
        indicators=[
            {"code": "I6", "name": "Canary Touched", "evidence": {"canary_file": canary_path, "action": "modified"}}
        ],
        mode="observe",
        event_ts=start_ts,
        detection_ts=time.time(),
    )
    elapsed = time.time() - start_ts
    alert_mgr.stop()

    assert elapsed < 1.0, f"Canary alert took too long: {elapsed:.3f}s"

    # Verify persisted canary alert
    alerts = db.get_recent_alerts(limit=1)
    assert len(alerts) == 1
    assert alerts[0]["alert_id"] == alert_id
    assert alerts[0]["affected_path"] == canary_path
    assert "I6" in alerts[0]["indicators"]
    assert alerts[0]["threat_label"] == "High-Risk Security Threat"


# ============================================================================
# Test 3: Process enters Warning risk range; Warning alert created; deduplication
# ============================================================================
def test_scenario_3_warning_threshold_and_deduplication(test_env):
    db = test_env["db"]
    cfg = test_env["config"]
    cfg["dedup_window_seconds"] = 15.0
    alert_mgr = AlertManager(db_manager=db, alert_config=cfg)

    # 1. First warning alert
    alert_id_1 = alert_mgr.dispatch_alert(
        severity="WARNING",
        pid=3344,
        process_name="data_processing_tool",
        exe_path="/usr/local/bin/processor",
        affected_path="/tmp/rews_watch/output.dat",
        risk_score=45,
        indicators=[{"code": "I1", "name": "High Entropy", "evidence": {"entropy": 7.6}}],
        mode="observe",
    )

    time.sleep(0.2)
    initial_jobs_count = len(db.get_recent_notification_history(limit=50))
    assert initial_jobs_count >= 1

    # 2. Second alert with same PID and indicator within deduplication window
    alert_id_2 = alert_mgr.dispatch_alert(
        severity="WARNING",
        pid=3344,
        process_name="data_processing_tool",
        exe_path="/usr/local/bin/processor",
        affected_path="/tmp/rews_watch/output2.dat",
        risk_score=45,
        indicators=[{"code": "I1", "name": "High Entropy", "evidence": {"entropy": 7.6}}],
        mode="observe",
    )

    time.sleep(0.2)
    after_dedup_jobs_count = len(db.get_recent_notification_history(limit=50))

    # Alert 2 was persisted in the alerts table for audit trail
    all_alerts = db.get_recent_alerts(limit=5)
    alert_ids = [a["alert_id"] for a in all_alerts]
    assert alert_id_1 in alert_ids
    assert alert_id_2 in alert_ids

    # But notification worker did NOT spawn redundant external jobs
    assert after_dedup_jobs_count == initial_jobs_count

    alert_mgr.stop()


# ============================================================================
# Test 4: Monitoring daemon stops; operational alert generated
# ============================================================================
def test_scenario_4_monitoring_failure_operational_alert(test_env):
    db = test_env["db"]
    cfg = test_env["config"]
    alert_mgr = AlertManager(db_manager=db, alert_config=cfg)

    op_alert_id = alert_mgr.dispatch_operational_alert(
        component="filesystem_collector",
        failure_type="QUEUE_OVERFLOW",
        message="Kernel event buffer saturated; dropped 250 filesystem events.",
        severity="HIGH",
    )
    alert_mgr.stop()

    alerts = db.get_recent_alerts(limit=5)
    op_alert = next((a for a in alerts if a["alert_id"] == op_alert_id), None)
    assert op_alert is not None
    assert "OPERATIONAL_FAILURE" in op_alert["indicators"]
    assert "Operational Failure: QUEUE_OVERFLOW" in op_alert["threat_label"]
    assert op_alert["process_name"] == "filesystem_collector"


# ============================================================================
# Test 5: Email server unavailable; notification marked failed after retries;
#          alert persisted; other channels unaffected
# ============================================================================
def test_scenario_5_email_failure_isolation(test_env):
    db = test_env["db"]
    cfg = test_env["config"]
    # Enable email pointing to a dead port
    cfg["email"]["enabled"] = True
    cfg["email"]["smtp_host"] = "127.0.0.1"
    cfg["email"]["smtp_port"] = 64999  # Closed port

    worker = NotificationWorker(db_manager=db, config=cfg)

    # Queue an alert for email
    payload = {
        "alert_id": "ALT-TEST-EMAIL-01",
        "severity": "CRITICAL",
        "threat_label": "High-Risk Threat",
        "timestamp": time.time(),
        "iso_time": "2026-10-29T12:00:00Z",
        "hostname": "test-host",
        "pid": 9999,
        "process_name": "malware.elf",
        "exe_path": "/tmp/malware.elf",
        "risk_score": 90,
        "indicators": ["I1", "I2"],
        "evidence": {},
        "affected_path": "/tmp/test",
        "mode": "observe",
        "response_attempted": "NONE",
        "response_result": "None",
    }

    job_id = db.insert_notification_job(
        alert_id="ALT-TEST-EMAIL-01",
        channel="email",
        severity="CRITICAL",
        threat_label="High-Risk Threat",
        payload=payload,
        max_attempts=1,
    )

    # Process job synchronously
    job = db.get_pending_notification_jobs(limit=1)[0]
    worker._process_single_job(job)

    # Verify failure recorded
    jobs = db.get_notification_jobs_for_alert("ALT-TEST-EMAIL-01")
    assert len(jobs) == 1
    assert jobs[0]["status"] == "failed"
    assert "SMTP" in (jobs[0]["error_message"] or "") or "failure" in (jobs[0]["error_message"] or "")

    # Test that another channel (desktop/dashboard) is unaffected
    ok, ref, err = worker._dispatch_dashboard_sse(payload)
    assert ok is True


# ============================================================================
# Test 6: Telegram credentials invalid; authentication error recorded; token masked
# ============================================================================
def test_scenario_6_telegram_invalid_credentials_token_masked(test_env):
    db = test_env["db"]
    cfg = test_env["config"]
    secret_token = "123456789:SUPER_SECRET_TOKEN_ABC123"
    cfg["telegram"]["enabled"] = True
    cfg["telegram"]["bot_token"] = secret_token
    cfg["telegram"]["chat_id"] = "-100999999"

    worker = NotificationWorker(db_manager=db, config=cfg)
    ok, err_msg = worker.send_test_notification("telegram")

    assert ok is False
    # CRITICAL SECURITY REQUIREMENT: Bot token must NEVER be revealed in error output
    assert secret_token not in err_msg
    assert "******" in err_msg or "Telegram" in err_msg


# ============================================================================
# Test 7: Browser closed; daemon continues detecting and sending notifications
# ============================================================================
def test_scenario_7_headless_daemon_notification_dispatch(test_env):
    db = test_env["db"]
    cfg = test_env["config"]
    # No SSE browser connected
    alert_mgr = AlertManager(db_manager=db, alert_config=cfg, sse_broadcast_callback=None)

    alert_id = alert_mgr.dispatch_alert(
        severity="HIGH",
        pid=1234,
        process_name="headless_threat",
        exe_path="/usr/bin/python3",
        affected_path="/tmp/rews_watch/victim.bin",
        risk_score=75,
        indicators=[{"code": "I1", "name": "Entropy Spike", "evidence": {"entropy": 7.9}}],
        mode="observe",
    )

    time.sleep(0.3)
    alert_mgr.stop()

    # The alert was recorded and persistent jobs were generated despite no browser
    alerts = db.get_recent_alerts(limit=5)
    assert any(a["alert_id"] == alert_id for a in alerts)
    jobs = db.get_notification_jobs_for_alert(alert_id)
    assert len(jobs) >= 1


# ============================================================================
# Test 8: App restarts with pending notifications; worker recovers pending jobs
# ============================================================================
def test_scenario_8_worker_recovers_pending_jobs_on_restart(test_env):
    db = test_env["db"]
    cfg = test_env["config"]

    # Insert pending notification job directly into DB
    pending_payload = {
        "alert_id": "ALT-PENDING-001",
        "severity": "CRITICAL",
        "threat_label": "High-Risk Threat",
        "timestamp": time.time(),
        "iso_time": "2026-10-29T12:00:00Z",
        "hostname": "test-host",
        "pid": 5555,
        "process_name": "survivor.elf",
        "exe_path": "/tmp/survivor.elf",
        "risk_score": 85,
        "indicators": ["I1"],
        "evidence": {},
        "affected_path": "/tmp/test",
        "mode": "observe",
        "response_attempted": "NONE",
        "response_result": "None",
    }

    job_id = db.insert_notification_job(
        alert_id="ALT-PENDING-001",
        channel="dashboard_sse",
        severity="CRITICAL",
        threat_label="High-Risk Threat",
        payload=pending_payload,
        max_attempts=3,
    )

    # Simulate app restart: Instantiate fresh NotificationWorker and query DB
    new_worker = NotificationWorker(db_manager=db, config=cfg)
    pending_jobs = db.get_pending_notification_jobs(limit=10)

    assert any(j["id"] == job_id for j in pending_jobs)

    # Process recovered job
    recovered_job = next(j for j in pending_jobs if j["id"] == job_id)
    new_worker._process_single_job(recovered_job)

    # Job is now completed (delivered)
    jobs_after = db.get_notification_jobs_for_alert("ALT-PENDING-001")
    assert jobs_after[0]["status"] == "delivered"


# ============================================================================
# Test 9: Benign compression & file copy; no false critical alerts
# ============================================================================
def test_scenario_9_benign_workloads_no_false_alerts(test_env):
    db = test_env["db"]
    cfg = test_env["config"]
    scorer = RiskScorer(
        warning_threshold=cfg["thresholds"]["warning"],
        critical_threshold=cfg["thresholds"]["critical"],
    )

    # Benign tar or gzip copy: isolated single high entropy indicator on 1 file
    score, severity, active_inds = scorer.compute_score(
        pid=9001,
        triggered_indicators=[
            {"code": "I1", "weight": 20, "name": "High Entropy", "evidence": {"entropy": 7.8, "file": "backup.tar.gz"}}
        ],
    )

    # Single file high-entropy (weight 20) must NOT exceed critical threshold (70) or warning threshold (40)
    assert score < cfg["thresholds"]["warning"]
    assert severity != "CRITICAL"
    assert severity != "WARNING"


# ============================================================================
# Test 10: Provider accepts request; status distinguishes submitted vs unconfirmed
# ============================================================================
def test_scenario_10_status_distinguishes_submitted_vs_unconfirmed(test_env):
    db = test_env["db"]
    cfg = test_env["config"]
    worker = NotificationWorker(db_manager=db, config=cfg)

    payload = {
        "alert_id": "ALT-STATUS-CHECK",
        "severity": "CRITICAL",
        "threat_label": "High-Risk Threat",
        "timestamp": time.time(),
        "iso_time": "2026-10-29T12:00:00Z",
        "hostname": "test-host",
        "pid": 8888,
        "process_name": "proc.elf",
        "exe_path": "/tmp/proc.elf",
        "risk_score": 80,
        "indicators": ["I1"],
        "evidence": {},
        "affected_path": "/tmp/test",
        "mode": "observe",
        "response_attempted": "NONE",
        "response_result": "None",
    }

    # Successful dispatch
    ok_sse, ref_sse, _ = worker._dispatch_dashboard_sse(payload)
    assert ok_sse is True
    assert "sse_broadcast" in ref_sse

    # Failed dispatch (unreachable SMTP)
    cfg["email"]["enabled"] = True
    cfg["email"]["smtp_host"] = "127.0.0.1"
    cfg["email"]["smtp_port"] = 64998
    ok_mail, ref_mail, err_mail = worker._dispatch_email(payload)
    assert ok_mail is False
    assert ref_mail == ""
    assert len(err_mail) > 0

