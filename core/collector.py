"""
REWS - Unified File Event Collector
Orchestrates primary Linux fanotify collection and graceful inotify fallback with exclusion filtering.
"""

import fnmatch
import logging
import os
import queue
import time
from typing import Any, Dict, List, Optional, Tuple

from rews.core.fanotify_monitor import FanotifyMonitor
from rews.core.inotify_fallback import InotifyFallbackMonitor
from rews.security.permissions import sanitize_and_resolve_path

logger = logging.getLogger("rews.collector")


class FileEventCollector:
    """Manages filesystem event collection with fanotify priority and exclusion handling."""

    def __init__(
        self,
        monitored_paths: List[str],
        exclude_patterns: Optional[List[str]] = None,
        prefer_fanotify: bool = True,
    ):
        self.raw_paths = monitored_paths
        self.monitored_paths = [
            sanitize_and_resolve_path(p)
            for p in monitored_paths
            if os.path.exists(p) or self._try_create_dir(p)
        ]
        self.exclude_patterns = exclude_patterns or [
            "*/.cache/*",
            "/proc/*",
            "/sys/*",
            "/dev/*",
            "*/backups/*",
        ]
        self.prefer_fanotify = prefer_fanotify

        self.primary_engine: Optional[FanotifyMonitor] = None
        self.fallback_engine: Optional[InotifyFallbackMonitor] = None
        self.active_engine_name: str = "none"
        self.is_running = False

        self.total_events_captured = 0
        self.total_events_dropped = 0
        self.last_event_time: Optional[float] = None

    @staticmethod
    def _try_create_dir(path: str) -> bool:
        try:
            os.makedirs(path, exist_ok=True)
            return True
        except (OSError, IOError):
            return False

    def is_excluded(self, file_path: str) -> bool:
        """Check if file matches any configured exclusion pattern."""
        norm_path = os.path.normpath(file_path).replace("\\", "/")
        for pat in self.exclude_patterns:
            clean_pat = pat.replace("\\", "/")
            if fnmatch.fnmatch(norm_path, clean_pat) or fnmatch.fnmatch(
                os.path.basename(norm_path), clean_pat
            ):
                return True
        return False

    def start(self) -> Tuple[bool, str]:
        """Start the monitoring engine (fanotify if available, else inotify)."""
        if self.is_running:
            return True, f"Collector already running ({self.active_engine_name})."

        # Attempt fanotify if preferred
        if self.prefer_fanotify:
            fan_mon = FanotifyMonitor(self.monitored_paths)
            avail, reason = fan_mon.is_available()
            if avail and fan_mon.start():
                self.primary_engine = fan_mon
                self.active_engine_name = "fanotify"
                self.is_running = True
                logger.info("Collector started with Linux fanotify (full process attribution).")
                return True, "fanotify active (full process attribution)"
            else:
                logger.warning(
                    f"Fanotify unavailable ({reason}). Falling back to inotify collector."
                )

        # Fallback to inotify
        fb_mon = InotifyFallbackMonitor(self.monitored_paths)
        if fb_mon.start():
            self.fallback_engine = fb_mon
            self.active_engine_name = "inotify_fallback"
            self.is_running = True
            logger.info("Collector started with inotify (limited/no process attribution).")
            return True, "inotify active (process attribution limited/unavailable)"

        self.active_engine_name = "failed"
        return False, "Failed to start both fanotify and inotify fallback collectors."

    def poll_events(self) -> List[Dict[str, Any]]:
        """Fetch all queued filesystem events and filter exclusions."""
        if not self.is_running:
            return []

        raw_events = []
        if self.primary_engine:
            raw_events = self.primary_engine.poll_events()
            self.total_events_dropped += self.primary_engine.dropped_events_count
            self.primary_engine.dropped_events_count = 0
        elif self.fallback_engine:
            raw_events = self.fallback_engine.poll_events()
            self.total_events_dropped += self.fallback_engine.dropped_events_count
            self.fallback_engine.dropped_events_count = 0

        filtered = []
        now = time.time()
        for ev in raw_events:
            path = ev.get("file_path", "")
            if not path or self.is_excluded(path):
                continue

            self.total_events_captured += 1
            self.last_event_time = now
            filtered.append(ev)

        return filtered

    def stop(self) -> None:
        """Halt collection threads and descriptors."""
        self.is_running = False
        if self.primary_engine:
            self.primary_engine.stop()
            self.primary_engine = None
        if self.fallback_engine:
            self.fallback_engine.stop()
            self.fallback_engine = None
        self.active_engine_name = "stopped"
        logger.info("Event collector stopped.")

    def get_status(self) -> Dict[str, Any]:
        """Return operational telemetry for health check and dashboard display."""
        return {
            "is_running": self.is_running,
            "engine": self.active_engine_name,
            "monitored_paths": self.monitored_paths,
            "monitored_count": len(self.monitored_paths),
            "events_captured": self.total_events_captured,
            "events_dropped": self.total_events_dropped,
            "last_event_time": self.last_event_time,
            "process_attribution_available": (self.active_engine_name == "fanotify"),
        }
