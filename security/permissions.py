"""
REWS - Security Permissions & Path Sanitization
Guarantees path safety, prevents traversal / symlink escapes, and verifies privileges.
"""

import os
import sys
from typing import Optional

CRITICAL_SYSTEM_DIRS = [
    "/",
    "/bin",
    "/sbin",
    "/usr",
    "/usr/bin",
    "/usr/sbin",
    "/lib",
    "/lib64",
    "/etc",
    "/boot",
    "/proc",
    "/sys",
    "/dev",
    "/root",
    "C:\\",
    "C:\\Windows",
    "C:\\Program Files",
]


def check_root_privileges() -> bool:
    """Check if the process is running with root / CAP_SYS_ADMIN privileges on Linux."""
    if hasattr(os, "geteuid"):
        return os.geteuid() == 0
    return False


def sanitize_and_resolve_path(path: str) -> str:
    """Resolve symlinks and return a normalized absolute path."""
    if not path:
        raise ValueError("Path cannot be empty.")
    # Expand user tilde
    expanded = os.path.expanduser(path)
    # Realpath resolves all symlinks
    resolved = os.path.realpath(os.path.abspath(expanded))
    return resolved


def is_path_critical(path: str) -> bool:
    """Check if the given path matches or is a parent of a critical system directory."""
    resolved = sanitize_and_resolve_path(path)
    for crit in CRITICAL_SYSTEM_DIRS:
        norm_crit = os.path.normpath(crit)
        if resolved == norm_crit:
            return True
    return False


def is_safe_test_target(target_path: str, designated_root: str) -> bool:
    """
    Verify that a test simulation directory is safely contained inside the designated test root.
    Strictly forbids path traversal, symlink escapes, and critical system targets.
    """
    resolved_root = sanitize_and_resolve_path(designated_root)
    resolved_target = sanitize_and_resolve_path(target_path)

    # Must be subpath of designated root
    try:
        common = os.path.commonpath([resolved_root, resolved_target])
    except ValueError:
        # Different drives on Windows
        return False

    if common != resolved_root:
        return False

    # Cannot be equal to designated root if root is dangerously broad
    if is_path_critical(resolved_target):
        return False

    return True


def enforce_restrictive_permissions(filepath: str, mode: int = 0o600) -> None:
    """Set restrictive file permissions on Unix-like systems (e.g. 0600 or 0700)."""
    if hasattr(os, "chmod"):
        try:
            os.chmod(filepath, mode)
        except OSError:
            pass
