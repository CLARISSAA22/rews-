"""
REWS - Fallback Filesystem Monitor (inotify / watchdog)
Used when fanotify is unavailable. Explicitly marks process attribution as limited/unavailable.
"""

import logging
import os
import queue
import time
from typing import Any, Dict, List, Optional
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

logger = logging.getLogger("rews.inotify")


class InotifyEventHandler(FileSystemEventHandler):
    """Bridges watchdog filesystem events to the REWS event queue."""

    def __init__(self, event_queue: queue.Queue):
        super().__init__()
        self.event_queue = event_queue

    def on_modified(self, event):
        if not event.is_directory:
            self._push_event(event.src_path, "modify")

    def on_created(self, event):
        if not event.is_directory:
            self._push_event(event.src_path, "create")

    def on_deleted(self, event):
        if not event.is_directory:
            self._push_event(event.src_path, "delete")

    def on_moved(self, event):
        if not event.is_directory:
            self._push_event(
                event.dest_path, "moved_to", old_path=event.src_path
            )

    def _push_event(
        self, file_path: str, event_type: str, old_path: Optional[str] = None
    ):
        self.event_queue.put(
            {
                "timestamp": time.time(),
                "pid": None,  # Inotify cannot identify actor PID; explicitly None!
                "file_path": file_path,
                "event_type": event_type,
                "old_path": old_path,
                "source": "inotify_fallback",
                "process_attributed": False,
            }
        )


class InotifyFallbackMonitor:
    """Watchdog/inotify filesystem observer with explicit non-attribution labels."""

    def __init__(self, monitored_paths: List[str]):
        self.monitored_paths = monitored_paths
        self.event_queue: queue.Queue = queue.Queue(maxsize=10000)
        self.observer: Optional[Observer] = None
        self.is_running = False
        self.dropped_events_count = 0

    def start(self) -> bool:
        """Start the watchdog filesystem observer threads."""
        self.observer = Observer()
        handler = InotifyEventHandler(self.event_queue)

        active_watches = 0
        for path in self.monitored_paths:
            if os.path.exists(path) and os.path.isdir(path):
                self.observer.schedule(handler, path, recursive=True)
                active_watches += 1
                logger.info(f"Fallback inotify monitor watching: {path}")

        if active_watches == 0:
            logger.warning("No valid directories available for inotify fallback.")
            return False

        self.observer.daemon = True
        self.observer.start()
        self.is_running = True
        logger.info(
            "Fallback inotify monitor active. Note: Process attribution is marked as unavailable/limited."
        )
        return True

    def poll_events(self) -> List[Dict[str, Any]]:
        """Retrieve all events queued by watchdog handlers."""
        events = []
        while not self.event_queue.empty():
            try:
                events.append(self.event_queue.get_nowait())
            except queue.Empty:
                break
        return events

    def stop(self) -> None:
        """Stop the watchdog observer."""
        self.is_running = False
        if self.observer:
            self.observer.stop()
            self.observer.join(timeout=2.0)
            self.observer = None
