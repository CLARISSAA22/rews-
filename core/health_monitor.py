"""
REWS - Service Health Monitor
Tracks operational status, component readiness, queue overflow, and database connectivity.
"""

import logging
import os
import time
from typing import Any, Dict, Optional

from rews.database.models import DatabaseManager

logger = logging.getLogger("rews.health")


class HealthMonitor:
    """Monitors REWS subsystems and produces truthful operational health telemetry."""

    def __init__(self, db_manager: DatabaseManager):
        self.db = db_manager
        self.last_check_time: float = 0.0
        self.component_status: Dict[str, Dict[str, Any]] = {}

    def check_database(self) -> Dict[str, Any]:
        """Test database query latency and WAL health."""
        start = time.perf_counter()
        try:
            metrics = self.db.get_dashboard_metrics()
            latency_ms = (time.perf_counter() - start) * 1000.0
            status = {
                "status": "healthy",
                "latency_ms": round(latency_ms, 2),
                "error_count": 0,
                "message": f"Database reachable, latency: {latency_ms:.2f}ms",
            }
        except Exception as e:
            status = {
                "status": "error",
                "latency_ms": 0.0,
                "error_count": 1,
                "message": f"Database error: {str(e)}",
            }
        self.component_status["database"] = status
        self.db.record_service_health(
            "database", status["status"], status["error_count"], status["message"]
        )
        return status

    def check_collector(self, collector_status: Dict[str, Any]) -> Dict[str, Any]:
        """Inspect file event collector status and dropped event conditions."""
        is_running = collector_status.get("is_running", False)
        dropped = collector_status.get("events_dropped", 0)
        engine = collector_status.get("engine", "none")

        if not is_running:
            status = {
                "status": "stopped",
                "error_count": 1,
                "message": "Collector is stopped.",
            }
        elif dropped > 100:
            status = {
                "status": "degraded",
                "error_count": dropped,
                "message": f"Collector active ({engine}) but dropping events ({dropped} dropped).",
            }
        else:
            status = {
                "status": "healthy",
                "error_count": 0,
                "message": f"Collector active via {engine} ({collector_status.get('monitored_count', 0)} dirs).",
            }

        self.component_status["collector"] = status
        self.db.record_service_health(
            "collector", status["status"], status["error_count"], status["message"]
        )
        return status

    def get_aggregate_health(self) -> Dict[str, Any]:
        """Produce overall system readiness snapshot."""
        components = self.db.get_latest_service_health()
        overall = "healthy"
        for comp, info in components.items():
            if info.get("status") == "error":
                overall = "error"
                break
            elif info.get("status") in ("degraded", "stopped") and overall != "error":
                overall = "degraded"

        return {
            "overall_status": overall,
            "components": components,
            "timestamp": time.time(),
        }
