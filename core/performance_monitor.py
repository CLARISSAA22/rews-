"""
REWS - System & Runtime Performance Monitor
Gathers CPU, memory, event throughput, and entropy latency measurements.
"""

import logging
import os
import time
from typing import Any, Dict, Optional
import psutil

from rews.database.models import DatabaseManager

logger = logging.getLogger("rews.performance")


class PerformanceMonitor:
    """Collects real hardware and process performance metrics."""

    def __init__(self, db_manager: DatabaseManager):
        self.db = db_manager
        self.process = psutil.Process(os.getpid())
        self.last_sample_time = time.time()
        self.events_since_last_sample = 0

    def sample_metrics(
        self,
        events_processed_recently: int = 0,
        dropped_events: int = 0,
        avg_entropy_latency_ms: float = 0.0,
    ) -> Dict[str, Any]:
        """
        Sample CPU, RAM, disk usage, and throughput, and persist to database.
        """
        now = time.time()
        interval = max(0.1, now - self.last_sample_time)

        # Host system metrics
        cpu_percent = psutil.cpu_percent(interval=None)
        mem = psutil.virtual_memory()

        # REWS process specific metrics
        try:
            rews_mem_mb = self.process.memory_info().rss / (1024 * 1024)
            rews_cpu = self.process.cpu_percent(interval=None)
        except Exception:
            rews_mem_mb = 0.0
            rews_cpu = 0.0

        # Storage disk usage
        try:
            cwd = os.getcwd()
            disk = psutil.disk_usage(cwd)
            disk_free_gb = disk.free / (1024 * 1024 * 1024)
        except Exception:
            disk_free_gb = 0.0

        events_per_sec = round(events_processed_recently / interval, 2)
        self.last_sample_time = now

        # Persist to performance_metrics table
        self.db.record_performance(
            cpu_percent=cpu_percent,
            memory_mb=round(rews_mem_mb, 2),
            disk_usage_mb=round(disk_free_gb * 1024, 2),
            events_per_sec=events_per_sec,
            dropped_events_count=dropped_events,
            avg_entropy_latency_ms=round(avg_entropy_latency_ms, 3),
        )

        return {
            "timestamp": now,
            "host_cpu_percent": cpu_percent,
            "host_memory_percent": mem.percent,
            "rews_cpu_percent": rews_cpu,
            "rews_memory_mb": round(rews_mem_mb, 2),
            "disk_free_gb": round(disk_free_gb, 2),
            "events_per_sec": events_per_sec,
            "avg_entropy_latency_ms": round(avg_entropy_latency_ms, 3),
            "nfr_targets": {
                "cpu_compliant": rews_cpu < 10.0,
                "memory_compliant": rews_mem_mb < 150.0,
                "entropy_latency_compliant": avg_entropy_latency_ms < 1.0,
            },
        }
