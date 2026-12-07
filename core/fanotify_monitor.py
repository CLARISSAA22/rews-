"""
REWS - Linux fanotify Monitor (Kernel 5.4+)
Provides true process attribution by capturing filesystem events with kernel PIDs via ctypes.
"""

import ctypes
import logging
import os
import struct
import sys
import time
from typing import Any, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger("rews.fanotify")

# fanotify constants
FAN_CLASS_NOTIF = 0x00000000
FAN_CLOEXEC = 0x00000001
FAN_NONBLOCK = 0x00000002
FAN_UNLIMITED_QUEUE = 0x00000010

FAN_MARK_ADD = 0x00000001
FAN_MARK_MOUNT = 0x00000010
FAN_MARK_FILESYSTEM = 0x00000100

FAN_ACCESS = 0x00000001
FAN_MODIFY = 0x00000002
FAN_CLOSE_WRITE = 0x00000008
FAN_CLOSE_NOWRITE = 0x00000010
FAN_OPEN = 0x00000020
FAN_Q_OVERFLOW = 0x00004000
FAN_OPEN_PERM = 0x00010000
FAN_ACCESS_PERM = 0x00020000
FAN_ONDIR = 0x40000000
FAN_EVENT_ON_CHILD = 0x08000000

# Directory events (kernel 5.1+)
FAN_CREATE = 0x00000100
FAN_DELETE = 0x00000200
FAN_DELETE_SELF = 0x00000400
FAN_MOVED_FROM = 0x00000800
FAN_MOVED_TO = 0x00001000
FAN_MOVE_SELF = 0x00002000

FANOTIFY_METADATA_VERSION = 3

# struct fanotify_event_metadata
# uint32_t event_len; uint8_t vers; uint8_t reserved; uint16_t metadata_len;
# uint64_t mask; int32_t fd; int32_t pid;
METADATA_FMT = "=IBBHQii"
METADATA_SIZE = struct.calcsize(METADATA_FMT)


class FanotifyMonitor:
    """Linux kernel fanotify collector extracting file events and attributing actor PIDs."""

    def __init__(self, monitored_paths: List[str]):
        self.monitored_paths = monitored_paths
        self.fan_fd: Optional[int] = None
        self.libc = None
        self.is_running = False
        self.dropped_events_count = 0
        self._init_libc()

    def _init_libc(self) -> None:
        try:
            self.libc = ctypes.CDLL(None, use_errno=True)
        except Exception as e:
            logger.warning(f"Failed to load libc for fanotify: {e}")

    def is_available(self) -> Tuple[bool, str]:
        """Test whether fanotify can be initialized on this kernel and user privilege level."""
        if sys.platform != "linux":
            return False, f"Fanotify is Linux-only (current OS: {sys.platform})"

        if not hasattr(os, "geteuid") or os.geteuid() != 0:
            return False, "Fanotify requires root privileges (CAP_SYS_ADMIN)"

        if not self.libc or not hasattr(self.libc, "fanotify_init"):
            return False, "libc does not export fanotify_init symbol"

        # Try a quick test init
        test_fd = self.libc.fanotify_init(FAN_CLASS_NOTIF | FAN_NONBLOCK, os.O_RDONLY)
        if test_fd < 0:
            err = ctypes.get_errno()
            return False, f"fanotify_init failed with errno {err} ({os.strerror(err)})"

        os.close(test_fd)
        return True, "Fanotify available and authorized."

    def start(self) -> bool:
        """Initialize fanotify file descriptor and register marks on monitored directories."""
        available, reason = self.is_available()
        if not available:
            logger.warning(f"Cannot start fanotify: {reason}")
            return False

        # Open fanotify instance
        flags = FAN_CLASS_NOTIF | FAN_NONBLOCK | FAN_CLOEXEC
        self.fan_fd = self.libc.fanotify_init(flags, os.O_RDONLY | os.O_LARGEFILE)
        if self.fan_fd < 0:
            err = ctypes.get_errno()
            logger.error(f"fanotify_init failed: errno {err} ({os.strerror(err)})")
            return False

        # Mask of events to intercept
        # FAN_MODIFY | FAN_CLOSE_WRITE | FAN_CREATE | FAN_DELETE | FAN_MOVED_FROM | FAN_MOVED_TO | FAN_EVENT_ON_CHILD
        mask = (
            FAN_MODIFY
            | FAN_CLOSE_WRITE
            | FAN_EVENT_ON_CHILD
            | FAN_ONDIR
        )

        # Mark each monitored path
        for path in self.monitored_paths:
            if not os.path.exists(path):
                continue
            ret = self.libc.fanotify_mark(
                self.fan_fd,
                FAN_MARK_ADD,
                ctypes.c_uint64(mask),
                -100,  # AT_FDCWD
                path.encode("utf-8"),
            )
            if ret != 0:
                err = ctypes.get_errno()
                logger.warning(f"fanotify_mark failed on {path}: errno {err} ({os.strerror(err)})")
            else:
                logger.info(f"Marked directory with fanotify: {path}")

        self.is_running = True
        return True

    def poll_events(self) -> List[Dict[str, Any]]:
        """
        Read pending events from the fanotify file descriptor.
        Non-blocking: returns immediately if no events are waiting.
        """
        if not self.is_running or self.fan_fd is None:
            return []

        events = []
        try:
            buf = os.read(self.fan_fd, 8192)
        except (BlockingIOError, InterruptedError):
            return []
        except OSError as e:
            logger.error(f"Error reading fanotify descriptor: {e}")
            return []

        offset = 0
        buf_len = len(buf)

        while offset + METADATA_SIZE <= buf_len:
            header = buf[offset : offset + METADATA_SIZE]
            (
                event_len,
                vers,
                reserved,
                metadata_len,
                mask,
                fd,
                pid,
            ) = struct.unpack(METADATA_FMT, header)

            if event_len < METADATA_SIZE or offset + event_len > buf_len:
                break

            if mask & FAN_Q_OVERFLOW:
                self.dropped_events_count += 1
                logger.warning("Fanotify queue overflow detected: events dropped.")
                offset += event_len
                continue

            # Resolve file path from file descriptor
            file_path = ""
            if fd >= 0:
                try:
                    proc_fd_path = f"/proc/self/fd/{fd}"
                    file_path = os.readlink(proc_fd_path)
                except OSError:
                    file_path = f"<fd:{fd}>"
                finally:
                    os.close(fd)

            # Map mask to human-readable event type
            event_type = "modify"
            if mask & FAN_CLOSE_WRITE:
                event_type = "close_write"
            elif mask & FAN_MODIFY:
                event_type = "modify"
            elif mask & FAN_CREATE:
                event_type = "create"
            elif mask & FAN_DELETE:
                event_type = "delete"
            elif mask & FAN_MOVED_FROM:
                event_type = "moved_from"
            elif mask & FAN_MOVED_TO:
                event_type = "moved_to"

            events.append(
                {
                    "timestamp": time.time(),
                    "pid": pid,
                    "file_path": file_path,
                    "event_type": event_type,
                    "mask": mask,
                    "source": "fanotify",
                    "process_attributed": True,
                }
            )

            offset += event_len

        return events

    def stop(self) -> None:
        """Close the fanotify descriptor and release resources."""
        self.is_running = False
        if self.fan_fd is not None:
            try:
                os.close(self.fan_fd)
            except OSError:
                pass
            self.fan_fd = None
