"""
REWS - Access Control & Protected Process Rules
Prevents suspension or termination of critical system processes, kernel threads, and REWS itself.
"""

import fnmatch
import os
from typing import Dict, List, Optional, Tuple


class ProcessAccessControl:
    """Evaluates process safety rules to ensure system stability."""

    def __init__(self, protected_config: Optional[Dict] = None):
        self.protected_pids = {1}
        self.protected_names = {
            "systemd",
            "init",
            "kthreadd",
            "sshd",
            "rsyslogd",
            "systemd-journald",
            "systemd-udevd",
            "systemd-resolved",
            "systemd-logind",
            "cron",
            "crond",
            "dbus-daemon",
            "rews-monitor",
            "rews-daemon",
        }
        self.protected_patterns = [
            "/usr/lib/systemd/*",
            "/usr/sbin/sshd",
            "/bin/systemd",
            "/sbin/init",
        ]

        if protected_config:
            self.load_config(protected_config)

    def load_config(self, cfg: Dict) -> None:
        if "protected_pids" in cfg:
            self.protected_pids.update(int(p) for p in cfg["protected_pids"])
        if "protected_process_names" in cfg:
            self.protected_names.update(cfg["protected_process_names"])
        if "protected_paths" in cfg:
            self.protected_patterns.extend(cfg["protected_paths"])

    def is_protected(
        self, pid: int, name: Optional[str] = None, exe_path: Optional[str] = None
    ) -> Tuple[bool, str]:
        """
        Check if a process is protected from suspension or termination.
        Returns (is_protected, reason).
        """
        if pid in self.protected_pids:
            return True, f"Process PID {pid} is in the protected PID list (init/systemd)."

        if pid == os.getpid():
            return True, "Cannot target the current REWS monitoring process."

        if name:
            clean_name = name.strip().lower()
            if clean_name in {n.lower() for n in self.protected_names}:
                return True, f"Process name '{name}' is a protected core system service."

        if exe_path:
            norm_exe = os.path.normpath(exe_path)
            for pattern in self.protected_patterns:
                if fnmatch.fnmatch(norm_exe, pattern):
                    return True, f"Executable path '{exe_path}' matches protected pattern '{pattern}'."

        return False, ""

    def is_whitelisted(
        self, exe_path: Optional[str], whitelist: List[str]
    ) -> Tuple[bool, str]:
        """
        Check if an executable path is explicitly whitelisted for bulk operations.
        """
        if not exe_path:
            return False, ""

        norm_exe = os.path.realpath(exe_path)
        for w_item in whitelist:
            norm_w = os.path.realpath(w_item)
            if norm_exe == norm_w or fnmatch.fnmatch(norm_exe, w_item):
                return True, f"Executable matches whitelisted path: {w_item}"

        return False, ""
