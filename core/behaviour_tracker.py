"""
REWS - Behavioural Detection Engine
Tracks per-process file activity over a sliding time window and triggers Indicators I1 to I8.
"""

import collections
import logging
import os
import re
import time
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("rews.behaviour")

RANSOM_NOTE_REGEX = re.compile(
    r"(readme|decrypt|restore|recover|how_to_decrypt|how_to_recover|files_encrypted|unlock|ransom)",
    re.IGNORECASE,
)

SUSPICIOUS_EXTENSIONS = {
    ".locked",
    ".crypto",
    ".enc",
    ".crypt",
    ".ransom",
    ".wnry",
    ".locky",
    ".cerber",
    ".ryuk",
    ".phobos",
    ".dharma",
}


class ProcessActivityWindow:
    """Maintains a sliding window of filesystem operations for a single process."""

    def __init__(self, pid: int, window_seconds: float = 10.0):
        self.pid = pid
        self.window_seconds = window_seconds
        self.events: collections.deque = collections.deque()
        self.high_entropy_files: Set[str] = set()
        self.modified_files: Set[str] = set()
        self.created_files: Set[str] = set()
        self.deleted_files: Set[str] = set()
        self.extension_changes: List[Tuple[str, str]] = []
        self.ransom_note_dirs: Set[str] = set()
        self.canary_touches: List[Dict[str, Any]] = []
        self.magic_losses: Set[str] = set()

    def prune_expired(self, current_time: float) -> None:
        """Drop events older than current_time - window_seconds."""
        cutoff = current_time - self.window_seconds
        while self.events and self.events[0]["timestamp"] < cutoff:
            ev = self.events.popleft()
            # Clean up sets if needed
            path = ev["file_path"]
            ev_type = ev["event_type"]
            if ev.get("high_entropy"):
                self.high_entropy_files.discard(path)
            if ev.get("magic_lost"):
                self.magic_losses.discard(path)

    def add_event(
        self,
        event_type: str,
        file_path: str,
        timestamp: float,
        is_high_entropy: bool = False,
        is_magic_lost: bool = False,
        is_canary: bool = False,
        old_path: Optional[str] = None,
    ) -> None:
        self.prune_expired(timestamp)
        ev_record = {
            "timestamp": timestamp,
            "event_type": event_type,
            "file_path": file_path,
            "high_entropy": is_high_entropy,
            "magic_lost": is_magic_lost,
            "is_canary": is_canary,
            "old_path": old_path,
        }
        self.events.append(ev_record)

        if is_high_entropy:
            self.high_entropy_files.add(file_path)

        if is_magic_lost:
            self.magic_losses.add(file_path)

        if is_canary:
            self.canary_touches.append(ev_record)

        # Track modifications
        if event_type in ("modify", "close_write"):
            self.modified_files.add(file_path)
        elif event_type in ("create", "moved_to"):
            self.created_files.add(file_path)
        elif event_type in ("delete", "moved_from"):
            self.deleted_files.add(file_path)

        # Check extension change
        if old_path:
            old_ext = os.path.splitext(old_path)[1].lower()
            new_ext = os.path.splitext(file_path)[1].lower()
            if old_ext != new_ext and (new_ext in SUSPICIOUS_EXTENSIONS or ".locked" in new_ext):
                self.extension_changes.append((old_path, file_path))
        else:
            # Check if file has compound suspicious extension (e.g., file.docx.locked)
            basename = os.path.basename(file_path).lower()
            if any(basename.endswith(ext) for ext in SUSPICIOUS_EXTENSIONS):
                self.extension_changes.append(("", file_path))

        # Check ransom note pattern
        basename = os.path.basename(file_path).lower()
        if RANSOM_NOTE_REGEX.search(basename):
            dir_name = os.path.dirname(file_path)
            self.ransom_note_dirs.add(dir_name)


class BehaviourTracker:
    """
    Evaluates real-time behavioural indicators for processes.
    Indicators:
      I1: High entropy writes (weight 20 per file, cap 40)
      I2: Mass modification (> 15 files in 10s, weight 25)
      I3: Extension changes (>= 5 files, weight 20)
      I4: Delete-after-write pattern (weight 15)
      I5: Ransom note pattern (>= 3 directories, weight 15)
      I6: Canary touched (weight 40)
      I7: Magic number loss (weight 10)
      I8: Unknown process in /tmp, /dev/shm, /home (weight 5)
    """

    def __init__(
        self,
        window_seconds: float = 10.0,
        weights: Optional[Dict[str, int]] = None,
        params: Optional[Dict[str, Any]] = None,
    ):
        self.window_seconds = window_seconds
        self.weights = weights or {
            "I1_high_entropy": 20,
            "I2_mass_mod": 25,
            "I3_ext_change": 20,
            "I4_del_after_write": 15,
            "I5_ransom_note": 15,
            "I6_canary_touch": 40,
            "I7_magic_loss": 10,
            "I8_unknown_proc": 5,
        }
        self.params = params or {
            "I1_cap": 40,
            "I2_file_count_threshold": 15,
            "I3_file_count_threshold": 5,
            "I5_directory_count_threshold": 3,
        }
        self.windows: Dict[int, ProcessActivityWindow] = {}

    def get_or_create_window(self, pid: int) -> ProcessActivityWindow:
        if pid not in self.windows:
            self.windows[pid] = ProcessActivityWindow(
                pid, window_seconds=self.window_seconds
            )
        return self.windows[pid]

    def record_activity(
        self,
        pid: int,
        event_type: str,
        file_path: str,
        timestamp: float,
        is_high_entropy: bool = False,
        is_magic_lost: bool = False,
        is_canary: bool = False,
        old_path: Optional[str] = None,
    ) -> None:
        window = self.get_or_create_window(pid)
        window.add_event(
            event_type=event_type,
            file_path=file_path,
            timestamp=timestamp,
            is_high_entropy=is_high_entropy,
            is_magic_lost=is_magic_lost,
            is_canary=is_canary,
            old_path=old_path,
        )

    def evaluate_indicators(
        self,
        pid: int,
        is_suspicious_location: bool = False,
        is_whitelisted: bool = False,
    ) -> List[Dict[str, Any]]:
        """
        Evaluate all indicators for the specified PID based on current window activity.
        Returns a list of triggered indicator records with weights and evidence.
        """
        if is_whitelisted or pid not in self.windows:
            return []

        current_time = time.time()
        window = self.windows[pid]
        window.prune_expired(current_time)

        triggered = []

        # I1: High Entropy Writes
        high_entropy_count = len(window.high_entropy_files)
        if high_entropy_count > 0:
            raw_weight = high_entropy_count * self.weights.get("I1_high_entropy", 20)
            capped_weight = min(self.params.get("I1_cap", 40), raw_weight)
            triggered.append(
                {
                    "code": "I1",
                    "name": "High-Entropy Writes",
                    "weight": capped_weight,
                    "evidence": {
                        "qualifying_files_count": high_entropy_count,
                        "sample_files": list(window.high_entropy_files)[:5],
                    },
                }
            )

        # I2: Mass Modification (> 15 files in 10s)
        mod_count = len(window.modified_files)
        if mod_count > self.params.get("I2_file_count_threshold", 15):
            triggered.append(
                {
                    "code": "I2",
                    "name": "Mass Modification",
                    "weight": self.weights.get("I2_mass_mod", 25),
                    "evidence": {
                        "modified_count": mod_count,
                        "threshold": self.params.get("I2_file_count_threshold", 15),
                        "window_seconds": self.window_seconds,
                    },
                }
            )

        # I3: Extension Changes (>= 5 files)
        ext_change_count = len(window.extension_changes)
        if ext_change_count >= self.params.get("I3_file_count_threshold", 5):
            triggered.append(
                {
                    "code": "I3",
                    "name": "Extension Changes",
                    "weight": self.weights.get("I3_ext_change", 20),
                    "evidence": {
                        "change_count": ext_change_count,
                        "sample_renames": window.extension_changes[:5],
                    },
                }
            )

        # I4: Delete-after-write behaviour
        # Detect process creating replacement files while deleting originals
        created_count = len(window.created_files)
        deleted_count = len(window.deleted_files)
        if created_count >= 3 and deleted_count >= 3:
            triggered.append(
                {
                    "code": "I4",
                    "name": "Delete-After-Write Pattern",
                    "weight": self.weights.get("I4_del_after_write", 15),
                    "evidence": {
                        "created_count": created_count,
                        "deleted_count": deleted_count,
                    },
                }
            )

        # I5: Ransom note pattern (identically named notes in 3+ directories)
        dir_count = len(window.ransom_note_dirs)
        if dir_count >= self.params.get("I5_directory_count_threshold", 3):
            triggered.append(
                {
                    "code": "I5",
                    "name": "Ransom-Note Pattern",
                    "weight": self.weights.get("I5_ransom_note", 15),
                    "evidence": {
                        "directory_count": dir_count,
                        "directories": list(window.ransom_note_dirs)[:5],
                    },
                }
            )

        # I6: Canary touched
        if window.canary_touches:
            triggered.append(
                {
                    "code": "I6",
                    "name": "Canary-File Tampered",
                    "weight": self.weights.get("I6_canary_touch", 40),
                    "evidence": {
                        "canary_events": window.canary_touches[:3],
                    },
                }
            )

        # I7: Magic-number loss
        magic_loss_count = len(window.magic_losses)
        if magic_loss_count > 0:
            triggered.append(
                {
                    "code": "I7",
                    "name": "Magic-Number Loss",
                    "weight": self.weights.get("I7_magic_loss", 10),
                    "evidence": {
                        "affected_count": magic_loss_count,
                        "sample_files": list(window.magic_losses)[:5],
                    },
                }
            )

        # I8: Unknown process in suspicious directory
        if is_suspicious_location:
            triggered.append(
                {
                    "code": "I8",
                    "name": "Unknown Process in Suspicious Path",
                    "weight": self.weights.get("I8_unknown_proc", 5),
                    "evidence": {
                        "reason": "Process binary executed from untrusted location",
                    },
                }
            )

        return triggered
