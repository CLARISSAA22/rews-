"""
REWS - Web Interface Page Routes
Renders the 8 professional security dashboard pages with real telemetry and data contexts.
"""

from flask import Blueprint, current_app, render_template
import psutil

from rews.database.models import DatabaseManager
from rews.services.service_manager import ServiceManager

routes_bp = Blueprint("routes", __name__)


def get_common_context():
    db_path = current_app.config.get("DATABASE_PATH")
    db = DatabaseManager(db_path)
    metrics = db.get_dashboard_metrics()
    srv_mgr = ServiceManager()
    daemon_status = srv_mgr.status()
    config = current_app.config.get("REWS_CONFIG", {})

    return {
        "metrics": metrics,
        "daemon": daemon_status,
        "mode": config.get("mode", "observe"),
        "active_page": "dashboard",
    }


# Page 1: Security Overview
@routes_bp.route("/")
@routes_bp.route("/dashboard")
def dashboard():
    ctx = get_common_context()
    ctx["active_page"] = "dashboard"
    db = DatabaseManager(current_app.config.get("DATABASE_PATH"))
    ctx["recent_alerts"] = db.get_recent_alerts(limit=5)
    ctx["recent_actions"] = db.get_recent_response_actions(limit=5)
    return render_template("dashboard.html", **ctx)


# Page 2: Live Activity
@routes_bp.route("/activity")
def activity():
    ctx = get_common_context()
    ctx["active_page"] = "activity"
    db = DatabaseManager(current_app.config.get("DATABASE_PATH"))
    ctx["events"] = db.get_recent_events(limit=50)
    return render_template("activity.html", **ctx)


# Page 3: Incidents
@routes_bp.route("/incidents")
def incidents():
    ctx = get_common_context()
    ctx["active_page"] = "incidents"
    db = DatabaseManager(current_app.config.get("DATABASE_PATH"))
    ctx["incidents"] = db.get_incidents(limit=50)
    return render_template("incidents.html", **ctx)


# Page 4: Process Monitor
@routes_bp.route("/processes")
def processes():
    ctx = get_common_context()
    ctx["active_page"] = "processes"
    db = DatabaseManager(current_app.config.get("DATABASE_PATH"))
    ctx["processes"] = db.get_all_monitored_processes(min_score=0, active_within_seconds=900.0)
    return render_template("processes.html", **ctx)


# Page 5: File Monitoring
@routes_bp.route("/file-monitor")
def file_monitor():
    ctx = get_common_context()
    ctx["active_page"] = "file_monitor"
    config = current_app.config.get("REWS_CONFIG", {})
    ctx["monitored_paths"] = config.get("monitored_paths", [])
    ctx["exclusions"] = config.get("exclude", [])
    ctx["canary_cfg"] = config.get("canary", {})
    return render_template("file_monitor.html", **ctx)


# Page 6: Configuration
@routes_bp.route("/configuration")
def configuration():
    ctx = get_common_context()
    ctx["active_page"] = "configuration"
    ctx["config"] = current_app.config.get("REWS_CONFIG", {})
    db = DatabaseManager(current_app.config.get("DATABASE_PATH"))
    ctx["whitelist"] = db.get_whitelist()
    return render_template("configuration.html", **ctx)


# Page 7: Reports
@routes_bp.route("/reports")
def reports():
    ctx = get_common_context()
    ctx["active_page"] = "reports"
    return render_template("reports.html", **ctx)


# Page 8: System Health
@routes_bp.route("/system-health")
def system_health():
    ctx = get_common_context()
    ctx["active_page"] = "system_health"
    db = DatabaseManager(current_app.config.get("DATABASE_PATH"))
    ctx["components"] = db.get_latest_service_health()
    ctx["perf"] = db.get_recent_performance(limit=10)
    return render_template("system_health.html", **ctx)


# Settings
@routes_bp.route("/settings")
def settings():
    ctx = get_common_context()
    ctx["active_page"] = "settings"
    return render_template("settings.html", **ctx)
