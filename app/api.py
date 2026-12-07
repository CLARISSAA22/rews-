"""
REWS - RESTful API & Server-Sent Events (SSE) Stream
Powers the interactive security dashboard with real telemetry, incident updates, and process control.
"""

import json
import logging
import os
import signal
import time
from typing import Generator
from flask import Blueprint, Response, current_app, jsonify, request, send_file
import psutil

from rews.core.backup_manager import BackupManager
from rews.core.notification_worker import NotificationWorker
from rews.core.response_engine import ResponseEngine
from rews.database.db import get_db_path
from rews.database.models import DatabaseManager
from rews.reports.report_generator import ReportGenerator
from rews.security.access_control import ProcessAccessControl
from rews.security.audit import AuditLogger
from rews.security.permissions import sanitize_and_resolve_path
from rews.services.service_manager import ServiceManager

logger = logging.getLogger("rews.api")
api_bp = Blueprint("api", __name__, url_prefix="/api")


def get_db_mgr() -> DatabaseManager:
    db_path = current_app.config.get("DATABASE_PATH")
    return DatabaseManager(db_path)


# ---------------- 1. Dashboard Metrics ----------------
@api_bp.route("/metrics", methods=["GET"])
def get_metrics():
    db = get_db_mgr()
    metrics = db.get_dashboard_metrics()
    srv_mgr = ServiceManager()
    daemon_stat = srv_mgr.status()

    # Host performance
    cpu_percent = psutil.cpu_percent(interval=None)
    mem = psutil.virtual_memory()

    config = current_app.config.get("REWS_CONFIG", {})
    monitored_paths = config.get("monitored_paths", [])

    return jsonify({
        "status": "success",
        "data": {
            "monitoring_active": daemon_stat["running"],
            "monitoring_mode": config.get("mode", "observe"),
            "monitored_directories_count": len(monitored_paths),
            "monitored_paths": monitored_paths,
            "warning_processes": metrics["warning_processes"],
            "critical_processes": metrics["critical_processes"],
            "open_incidents": metrics["open_incidents"],
            "total_file_events": metrics["total_events"],
            "total_alerts": metrics["total_alerts"],
            "total_responses": metrics["total_responses"],
            "last_event_timestamp": metrics["last_event_timestamp"],
            "host_cpu_percent": cpu_percent,
            "host_memory_percent": mem.percent,
            "daemon_status": daemon_stat,
        }
    })


# ---------------- 2. Live Activity & SSE Stream ----------------
@api_bp.route("/events", methods=["GET"])
def get_events():
    db = get_db_mgr()
    limit = min(500, int(request.args.get("limit", 100)))
    offset = int(request.args.get("offset", 0))
    event_type = request.args.get("type")
    pid = request.args.get("pid", type=int)
    path_q = request.args.get("query")

    events = db.get_recent_events(
        limit=limit, offset=offset, event_type=event_type, pid=pid, path_query=path_q
    )
    return jsonify({"status": "success", "count": len(events), "data": events})


@api_bp.route("/events/stream")
def sse_event_stream():
    """Server-Sent Events endpoint pushing new filesystem events to connected browsers."""
    db = get_db_mgr()

    def generate_events() -> Generator[str, None, None]:
        last_check_ts = time.time() - 2.0
        while True:
            try:
                events = db.get_recent_events(limit=20)
                new_events = [e for e in events if e["timestamp"] > last_check_ts]
                if new_events:
                    last_check_ts = max(e["timestamp"] for e in new_events)
                    for ev in reversed(new_events):
                        yield f"data: {json.dumps(ev)}\n\n"
                else:
                    # Keep-alive heartbeat comment
                    yield ": ping\n\n"
            except Exception as e:
                yield f"data: {json.dumps({'error': str(e)})}\n\n"
            time.sleep(1.0)

    return Response(generate_events(), mimetype="text/event-stream")


# ---------------- 3. Incidents Lifecycle ----------------
@api_bp.route("/incidents", methods=["GET"])
def get_incidents():
    db = get_db_mgr()
    status_filter = request.args.get("status")
    incidents = db.get_incidents(status=status_filter, limit=100)
    return jsonify({"status": "success", "count": len(incidents), "data": incidents})


@api_bp.route("/incidents/<incident_id>", methods=["GET"])
def get_incident_detail(incident_id: str):
    db = get_db_mgr()
    incident = db.get_incident(incident_id)
    if not incident:
        return jsonify({"status": "error", "message": f"Incident {incident_id} not found."}), 404
    return jsonify({"status": "success", "data": incident})


@api_bp.route("/incidents/<incident_id>/status", methods=["POST"])
def update_incident(incident_id: str):
    data = request.get_json() or {}
    new_status = data.get("status")
    notes = data.get("notes", "")
    resolved_by = data.get("resolved_by", "analyst")

    valid_statuses = {"Open", "Investigating", "Contained", "Resolved", "Dismissed"}
    if new_status not in valid_statuses:
        return jsonify({"status": "error", "message": f"Invalid status: {new_status}"}), 400

    db = get_db_mgr()
    success = db.update_incident_status(
        incident_id=incident_id,
        status=new_status,
        notes=notes,
        resolved_by=resolved_by,
    )

    if success:
        audit = AuditLogger(db.db_path)
        audit.log_config_change(f"incident_{incident_id}", "status", new_status, resolved_by)
        return jsonify({"status": "success", "message": f"Incident {incident_id} updated to {new_status}."})
    return jsonify({"status": "error", "message": "Incident not found or update failed."}), 404


# ---------------- 4. Process Monitor & Control ----------------
@api_bp.route("/processes", methods=["GET"])
def get_processes():
    db = get_db_mgr()
    min_score = int(request.args.get("min_score", 0))
    procs = db.get_all_monitored_processes(min_score=min_score, active_within_seconds=600.0)
    for p in procs:
        try:
            p["indicators"] = json.loads(p.get("active_indicators") or "[]")
        except Exception:
            p["indicators"] = []
    return jsonify({"status": "success", "count": len(procs), "data": procs})


@api_bp.route("/processes/<int:pid>/resume", methods=["POST"])
def resume_process_endpoint(pid: int):
    responder = ResponseEngine()
    db = get_db_mgr()
    res = responder.resume_process(pid=pid, requested_by="analyst_ui")

    if res["success"]:
        db.update_process_suspension(pid=pid, is_suspended=False, action="SIGCONT")
        db.insert_response_action(
            pid=pid,
            process_name="",
            action_type="SIGCONT",
            trigger_reason="Administrative resumption",
            initiated_by="analyst_ui",
            success=True,
            details=res["message"],
        )
        return jsonify({"status": "success", "message": res["message"]})
    return jsonify({"status": "error", "message": res["message"]}), 400


@api_bp.route("/processes/<int:pid>/terminate", methods=["POST"])
def terminate_process_endpoint(pid: int):
    data = request.get_json() or {}
    confirmed = bool(data.get("confirmed", False))
    if not confirmed:
        return jsonify({"status": "error", "message": "Explicit confirmation required for SIGKILL."}), 400

    responder = ResponseEngine()
    db = get_db_mgr()
    res = responder.terminate_process(pid=pid, confirmed=True, requested_by="analyst_ui")

    if res["success"]:
        db.update_process_suspension(pid=pid, is_suspended=False, action="SIGKILL")
        db.insert_response_action(
            pid=pid,
            process_name="",
            action_type="SIGKILL",
            trigger_reason="Administrative termination",
            initiated_by="analyst_ui",
            success=True,
            details=res["message"],
        )
        return jsonify({"status": "success", "message": res["message"]})
    return jsonify({"status": "error", "message": res["message"]}), 400


@api_bp.route("/processes/<int:pid>/whitelist", methods=["POST"])
def whitelist_process(pid: int):
    db = get_db_mgr()
    proc = db.get_process(pid)
    if not proc or not proc.get("exe_path"):
        return jsonify({"status": "error", "message": "Process or executable path not found."}), 404

    exe_path = proc["exe_path"]
    success = db.add_whitelist(exe_path, description=f"Added from PID {pid} ({proc['process_name']})", added_by="admin")
    if success:
        return jsonify({"status": "success", "message": f"Added {exe_path} to trusted whitelist."})
    return jsonify({"status": "error", "message": "Failed to add to whitelist."}), 500


# ---------------- 5. File Monitoring & Canaries ----------------
@api_bp.route("/file-monitors", methods=["GET"])
def get_file_monitors():
    config = current_app.config.get("REWS_CONFIG", {})
    monitored = config.get("monitored_paths", [])
    exclude = config.get("exclude", [])
    canary_cfg = config.get("canary", {})

    # Check existence on filesystem
    details = []
    for p in monitored:
        details.append({
            "path": p,
            "exists": os.path.exists(p),
            "is_dir": os.path.isdir(p) if os.path.exists(p) else False,
            "canary_deployed": True if canary_cfg.get("enabled") else False,
        })

    return jsonify({
        "status": "success",
        "monitored_paths": details,
        "exclusions": exclude,
        "canary_enabled": canary_cfg.get("enabled", True),
    })


# ---------------- 6. Configuration Management ----------------
@api_bp.route("/configuration", methods=["GET"])
def get_configuration():
    config = current_app.config.get("REWS_CONFIG", {})
    return jsonify({"status": "success", "data": config})


@api_bp.route("/configuration", methods=["POST"])
def update_configuration():
    data = request.get_json() or {}
    config = current_app.config.get("REWS_CONFIG", {})
    audit = AuditLogger(current_app.config.get("DATABASE_PATH"))

    # Update mode
    if "mode" in data and data["mode"] in ("observe", "enforce"):
        old_mode = config.get("mode")
        config["mode"] = data["mode"]
        audit.log_config_change("mode", old_mode, data["mode"])

    # Update thresholds
    if "thresholds" in data and isinstance(data["thresholds"], dict):
        config["thresholds"] = data["thresholds"]
        audit.log_config_change("thresholds", "", json.dumps(data["thresholds"]))

    return jsonify({"status": "success", "message": "Configuration updated successfully.", "data": config})


# ---------------- 7. Reports & Exports ----------------
@api_bp.route("/reports/summary", methods=["GET"])
def get_report_summary():
    db = get_db_mgr()
    hours = request.args.get("hours", default=24.0, type=float)
    generator = ReportGenerator(db)
    report = generator.generate_summary_report(window_hours=hours)
    return jsonify({"status": "success", "data": report})


@api_bp.route("/reports/export/<fmt>", methods=["GET"])
def export_report(fmt: str):
    db = get_db_mgr()
    generator = ReportGenerator(db)
    if fmt == "incidents_csv":
        csv_data = generator.export_incidents_csv()
        return Response(csv_data, mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=rews_incidents.csv"})
    elif fmt == "events_csv":
        csv_data = generator.export_events_csv(limit=1000)
        return Response(csv_data, mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=rews_events.csv"})
    elif fmt == "json":
        summary = generator.generate_summary_report(window_hours=None)
        return jsonify(summary)
    return jsonify({"status": "error", "message": "Invalid export format"}), 400


# ---------------- 8. System Health & Service Control ----------------
@api_bp.route("/health", methods=["GET"])
def get_system_health():
    db = get_db_mgr()
    srv_mgr = ServiceManager()
    daemon_status = srv_mgr.status()
    components = db.get_latest_service_health()
    perf = db.get_recent_performance(limit=1)

    return jsonify({
        "status": "success",
        "daemon": daemon_status,
        "components": components,
        "latest_performance": perf[0] if perf else None,
    })


@api_bp.route("/service/<action>", methods=["POST"])
def service_control(action: str):
    srv_mgr = ServiceManager()
    if action == "start":
        ok, msg = srv_mgr.start_daemon()
    elif action == "stop":
        ok, msg = srv_mgr.stop_daemon()
    elif action == "restart":
        ok, msg = srv_mgr.restart_daemon()
    else:
        return jsonify({"status": "error", "message": f"Unknown action: {action}"}), 400

    return jsonify({"status": "success" if ok else "error", "message": msg})


# ---------------- 9. Real-Time Alerts & Acknowledgment ----------------
@api_bp.route("/alerts", methods=["GET"])
def get_alerts():
    db = get_db_mgr()
    limit = min(200, int(request.args.get("limit", 50)))
    severity = request.args.get("severity")
    alerts = db.get_recent_alerts(limit=limit, severity=severity)

    for a in alerts:
        a["channels"] = db.get_notification_jobs_for_alert(a["alert_id"])
        a["timing"] = db.get_alert_timing(a["alert_id"])

    return jsonify({"status": "success", "count": len(alerts), "data": alerts})


@api_bp.route("/alerts/stream")
def sse_alert_stream():
    """Server-Sent Events endpoint broadcasting live security and operational alerts."""
    db = get_db_mgr()

    def generate_alerts() -> Generator[str, None, None]:
        last_check_ts = time.time() - 2.0
        while True:
            try:
                alerts = db.get_recent_alerts(limit=10)
                new_alerts = [a for a in alerts if a["timestamp"] > last_check_ts]
                if new_alerts:
                    last_check_ts = max(a["timestamp"] for a in new_alerts)
                    for alt in reversed(new_alerts):
                        alt["channels"] = db.get_notification_jobs_for_alert(alt["alert_id"])
                        alt["timing"] = db.get_alert_timing(alt["alert_id"])
                        yield f"event: alert\ndata: {json.dumps(alt)}\n\n"
                else:
                    yield ": ping\n\n"
            except Exception as e:
                yield f"data: {json.dumps({'error': str(e)})}\n\n"
            time.sleep(1.0)

    return Response(generate_alerts(), mimetype="text/event-stream")


@api_bp.route("/alerts/<alert_id>/acknowledge", methods=["POST"])
def acknowledge_alert_endpoint(alert_id: str):
    data = request.get_json() or {}
    user = data.get("user", "analyst")
    db = get_db_mgr()
    success = db.acknowledge_alert(alert_id=alert_id, acknowledged_by=user)
    if success:
        audit = AuditLogger(db.db_path)
        audit.log_config_change(f"alert_{alert_id}", "acknowledged", "1", user)
        return jsonify({"status": "success", "message": f"Alert {alert_id} acknowledged."})
    return jsonify({"status": "error", "message": "Alert not found or already acknowledged."}), 404


@api_bp.route("/alerts/unacknowledged-count", methods=["GET"])
def get_unacknowledged_count():
    db = get_db_mgr()
    count = db.get_unacknowledged_alerts_count()
    return jsonify({"status": "success", "count": count})


# ---------------- 10. Notification Channels & Diagnostics ----------------
@api_bp.route("/notifications/config", methods=["GET"])
def get_notification_config():
    config = current_app.config.get("REWS_CONFIG", {}).get("alerts", {})
    # Return configuration with sensitive credentials masked
    safe_config = json.loads(json.dumps(config)) if config else {}
    if "telegram" in safe_config and isinstance(safe_config["telegram"], dict):
        if safe_config["telegram"].get("bot_token"):
            safe_config["telegram"]["bot_token"] = "******"
    if safe_config.get("telegram_bot_token"):
        safe_config["telegram_bot_token"] = "******"

    if "email" in safe_config and isinstance(safe_config["email"], dict):
        if safe_config["email"].get("smtp_password"):
            safe_config["email"]["smtp_password"] = "******"
    if safe_config.get("smtp_password"):
        safe_config["smtp_password"] = "******"

    return jsonify({"status": "success", "data": safe_config})


@api_bp.route("/notifications/config", methods=["POST"])
def update_notification_config():
    data = request.get_json() or {}
    rews_cfg = current_app.config.get("REWS_CONFIG", {})
    if "alerts" not in rews_cfg:
        rews_cfg["alerts"] = {}
    current_alerts = rews_cfg["alerts"]

    # Desktop
    if "desktop" in data:
        current_alerts["desktop"] = data["desktop"]

    # Telegram (preserve password/token if masked)
    if "telegram" in data:
        tg = data["telegram"]
        if tg.get("bot_token") == "******":
            existing_token = current_alerts.get("telegram", {}).get("bot_token") or current_alerts.get("telegram_bot_token")
            tg["bot_token"] = existing_token
        current_alerts["telegram"] = tg

    # Email
    if "email" in data:
        em = data["email"]
        if em.get("smtp_password") == "******":
            existing_pwd = current_alerts.get("email", {}).get("smtp_password") or current_alerts.get("smtp_password")
            em["smtp_password"] = existing_pwd
        current_alerts["email"] = em

    # Deduplication window
    if "dedup_window_seconds" in data:
        current_alerts["dedup_window_seconds"] = float(data["dedup_window_seconds"])

    audit = AuditLogger(current_app.config.get("DATABASE_PATH"))
    audit.log_config_change("alerts_configuration", "", "updated", "admin")

    return jsonify({"status": "success", "message": "Notification configuration updated."})


@api_bp.route("/notifications/test/<channel>", methods=["POST"])
def test_notification_channel(channel: str):
    valid_channels = {"desktop", "email", "telegram", "dashboard_sse"}
    if channel not in valid_channels:
        return jsonify({"status": "error", "message": f"Invalid channel: {channel}"}), 400

    db = get_db_mgr()
    alert_cfg = current_app.config.get("REWS_CONFIG", {}).get("alerts", {})
    worker = NotificationWorker(db_manager=db, config=alert_cfg)
    ok, message = worker.send_test_notification(channel)

    return jsonify({
        "status": "success" if ok else "error",
        "channel": channel,
        "message": message,
    }), (200 if ok else 400)


@api_bp.route("/notifications/history", methods=["GET"])
def get_notifications_history():
    db = get_db_mgr()
    limit = min(200, int(request.args.get("limit", 50)))
    history = db.get_recent_notification_history(limit=limit)
    return jsonify({"status": "success", "count": len(history), "data": history})

