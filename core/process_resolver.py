"""
REWS - Linux Process Resolver & Telemetry Inspector
Resolves PID metadata via /proc and psutil with PID reuse protection.
Provides forensic provenance and source attribution for intercepted threats.
"""

import hashlib
import os
import pwd
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple
import psutil

SUSPICIOUS_EXEC_PATHS = ["/tmp", "/dev/shm", "/var/tmp"]
KNOWN_INTERPRETERS = {"python", "python3", "bash", "sh", "dash", "zsh", "perl", "ruby", "node", "php"}


def compute_file_sha256(file_path: Optional[str]) -> Optional[str]:
    """Calculate cryptographic SHA-256 hash of a file on disk."""
    if not file_path or not os.path.isfile(file_path):
        return None
    try:
        hasher = hashlib.sha256()
        with open(file_path, "rb") as f:
            while chunk := f.read(65536):
                hasher.update(chunk)
        return hasher.hexdigest()
    except (PermissionError, FileNotFoundError, OSError):
        return None


def classify_origin(exe_path: str, cwd: str, cmdline: str) -> str:
    """Classify the execution source category of the process."""
    norm_exe = os.path.realpath(exe_path) if exe_path else ""
    norm_cwd = os.path.realpath(cwd) if cwd else ""

    if "(deleted)" in exe_path:
        return "Stealth Execution: Binary deleted from disk while executing in memory"
    if any(norm_exe.startswith(p) for p in SUSPICIOUS_EXEC_PATHS) or any(norm_cwd.startswith(p) for p in SUSPICIOUS_EXEC_PATHS):
        return "Untrusted Temporary Directory (/tmp or /dev/shm)"
    if "Downloads" in norm_exe or "Downloads" in norm_cwd:
        return "User Downloads Directory (/home/.../Downloads)"
    if norm_exe.startswith("/home/") or norm_cwd.startswith("/home/"):
        return "User Home Workspace Directory (/home/...)"
    if any(norm_exe.startswith(p) for p in ("/usr/local/bin", "/opt")):
        return "Third-Party Application Directory (/opt or /usr/local)"
    if any(norm_exe.startswith(p) for p in ("/bin", "/usr/bin", "/sbin", "/usr/sbin")):
        return "System Binary Directory (/usr/bin)"
    return "Custom Filesystem Location"


class ProcessResolver:
    """Safely extracts process context from Linux /proc and psutil."""

    def __init__(self):
        self._cached_processes: Dict[int, Dict[str, Any]] = {}
        self._hash_cache: Dict[str, str] = {}

    def resolve_pid(self, pid: Optional[int]) -> Dict[str, Any]:
        """
        Inspect the given PID and return a comprehensive metadata dictionary.
        Handles process termination and permission errors gracefully.
        """
        if pid is None or pid <= 0:
            return {
                "pid": None,
                "process_name": "unknown_kernel",
                "exe_path": "",
                "cmdline": "",
                "cmdline_args": [],
                "cwd": "",
                "terminal": "Non-interactive / Daemon",
                "ppid": None,
                "parent_name": "",
                "parent_exe": "",
                "parent_cmdline": "",
                "process_tree": [],
                "uid": None,
                "username": "",
                "binary_hash": None,
                "origin_category": "Kernel / Unattributed",
                "state": "unknown",
                "create_time": 0.0,
                "is_running": False,
                "process_attributed": False,
            }

        try:
            p = psutil.Process(pid)
            with p.oneshot():
                name = p.name()
                try:
                    exe = p.exe()
                except (psutil.AccessDenied, psutil.ZombieProcess):
                    proc_exe = f"/proc/{pid}/exe"
                    if os.path.exists(proc_exe) and hasattr(os, "readlink"):
                        try:
                            exe = os.readlink(proc_exe)
                        except OSError:
                            exe = ""
                    else:
                        exe = ""

                try:
                    cmdline_list = p.cmdline()
                    cmdline = " ".join(cmdline_list)
                except (psutil.AccessDenied, psutil.ZombieProcess):
                    cmdline_list = []
                    cmdline = ""

                try:
                    cwd = p.cwd()
                except (psutil.AccessDenied, psutil.ZombieProcess):
                    cwd = ""

                try:
                    terminal = p.terminal() or "Non-interactive / Daemon"
                except (psutil.AccessDenied, psutil.ZombieProcess, AttributeError):
                    terminal = "Non-interactive / Daemon"

                ppid = p.ppid()
                parent_name = ""
                parent_exe = ""
                parent_cmdline = ""
                process_tree = []

                # Trace parent ancestry tree
                curr_ancestor = p
                depth = 0
                while curr_ancestor and depth < 6:
                    try:
                        node_name = curr_ancestor.name()
                        try:
                            node_exe = curr_ancestor.exe()
                        except Exception:
                            node_exe = ""
                        try:
                            node_cmd = " ".join(curr_ancestor.cmdline()[:8])
                        except Exception:
                            node_cmd = ""
                        process_tree.append({
                            "pid": curr_ancestor.pid,
                            "name": node_name,
                            "exe": node_exe,
                            "cmdline": node_cmd,
                        })
                        if depth == 1:
                            parent_name = node_name
                            parent_exe = node_exe
                            parent_cmdline = node_cmd

                        curr_ancestor = curr_ancestor.parent()
                        depth += 1
                    except Exception:
                        break

                try:
                    uids = p.uids()
                    uid = uids.real
                    try:
                        username = pwd.getpwuid(uid).pw_name
                    except (KeyError, NameError, AttributeError):
                        username = str(uid)
                except (psutil.AccessDenied, psutil.ZombieProcess, AttributeError):
                    uid = None
                    username = ""

                state = p.status()
                create_time = p.create_time()

            # Cryptographic hash of executable
            binary_hash = self._get_cached_hash(exe)
            origin_cat = classify_origin(exe, cwd, cmdline)

            # Interpreter script payload inspection
            payload_script, payload_hash = self._extract_payload_script(cmdline_list, cwd, name)

            result = {
                "pid": pid,
                "process_name": name,
                "exe_path": exe,
                "cmdline": cmdline,
                "cmdline_args": cmdline_list,
                "cwd": cwd,
                "terminal": terminal,
                "ppid": ppid,
                "parent_name": parent_name,
                "parent_exe": parent_exe,
                "parent_cmdline": parent_cmdline,
                "process_tree": process_tree,
                "uid": uid,
                "username": username,
                "binary_hash": binary_hash,
                "payload_script_path": payload_script,
                "payload_script_hash": payload_hash,
                "origin_category": origin_cat,
                "state": state,
                "create_time": create_time,
                "is_running": True,
                "process_attributed": True,
            }
            self._cached_processes[pid] = result
            return result

        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            cached = self._cached_processes.get(pid, {})
            return {
                "pid": pid,
                "process_name": cached.get("process_name", "exited_process"),
                "exe_path": cached.get("exe_path", ""),
                "cmdline": cached.get("cmdline", ""),
                "cmdline_args": cached.get("cmdline_args", []),
                "cwd": cached.get("cwd", ""),
                "terminal": cached.get("terminal", "Non-interactive"),
                "ppid": cached.get("ppid"),
                "parent_name": cached.get("parent_name", ""),
                "parent_exe": cached.get("parent_exe", ""),
                "parent_cmdline": cached.get("parent_cmdline", ""),
                "process_tree": cached.get("process_tree", []),
                "uid": cached.get("uid"),
                "username": cached.get("username", ""),
                "binary_hash": cached.get("binary_hash"),
                "payload_script_path": cached.get("payload_script_path"),
                "payload_script_hash": cached.get("payload_script_hash"),
                "origin_category": cached.get("origin_category", "Terminated Process"),
                "state": "terminated",
                "create_time": cached.get("create_time", 0.0),
                "is_running": False,
                "process_attributed": True if cached else False,
            }
        except Exception:
            return {
                "pid": pid,
                "process_name": "inaccessible",
                "exe_path": "",
                "cmdline": "",
                "cmdline_args": [],
                "cwd": "",
                "terminal": "Unknown",
                "ppid": None,
                "parent_name": "",
                "parent_exe": "",
                "parent_cmdline": "",
                "process_tree": [],
                "uid": None,
                "username": "",
                "binary_hash": None,
                "payload_script_path": None,
                "payload_script_hash": None,
                "origin_category": "Inaccessible",
                "state": "unknown",
                "create_time": 0.0,
                "is_running": False,
                "process_attributed": False,
            }

    def get_source_forensics(self, pid: Optional[int], affected_path: Optional[str] = None) -> Dict[str, Any]:
        """
        Generate a comprehensive, forensic-grade provenance report for intercepted ransomware.
        Includes cryptographic hash, process lineage, execution context, and attack origin.
        """
        base = self.resolve_pid(pid)
        now = time.time()
        start_ts = base.get("create_time", now)
        runtime_sec = round(max(0.0, now - start_ts), 2) if start_ts else 0.0

        # Try to resolve binary metadata
        exe = base.get("exe_path", "")
        file_size = None
        file_mode = None
        if exe and os.path.isfile(exe):
            try:
                st = os.stat(exe)
                file_size = st.st_size
                file_mode = oct(st.st_mode)[-4:]
            except OSError:
                pass

        # Try to check network connections
        connections = []
        if pid and base.get("is_running"):
            try:
                p = psutil.Process(pid)
                for conn in p.net_connections(kind="inet")[:5]:
                    laddr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else ""
                    raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else ""
                    connections.append({
                        "fd": conn.fd,
                        "type": "tcp" if conn.type == 1 else "udp",
                        "local": laddr,
                        "remote": raddr,
                        "status": conn.status,
                    })
            except Exception:
                pass

        iso_start = (
            datetime.fromtimestamp(start_ts, timezone.utc).isoformat()
            if start_ts > 0
            else "Unknown"
        )

        return {
            "pid": base.get("pid"),
            "process_name": base.get("process_name"),
            "exe_path": exe,
            "cmdline": base.get("cmdline"),
            "cwd": base.get("cwd"),
            "terminal": base.get("terminal"),
            "origin_category": base.get("origin_category"),
            "binary_sha256": base.get("binary_hash"),
            "binary_size_bytes": file_size,
            "binary_permissions": file_mode,
            "payload_script_path": base.get("payload_script_path"),
            "payload_script_sha256": base.get("payload_script_hash"),
            "ppid": base.get("ppid"),
            "parent_name": base.get("parent_name"),
            "parent_exe": base.get("parent_exe"),
            "parent_cmdline": base.get("parent_cmdline"),
            "process_lineage": base.get("process_tree", []),
            "uid": base.get("uid"),
            "username": base.get("username"),
            "started_at": iso_start,
            "runtime_seconds": runtime_sec,
            "intercepted_target_file": affected_path,
            "network_connections": connections,
        }

    def _get_cached_hash(self, path: str) -> Optional[str]:
        if not path or not os.path.isfile(path):
            return None
        if path in self._hash_cache:
            return self._hash_cache[path]
        h = compute_file_sha256(path)
        if h:
            self._hash_cache[path] = h
        return h

    def _extract_payload_script(
        self, cmdline_args: List[str], cwd: str, proc_name: str
    ) -> Tuple[Optional[str], Optional[str]]:
        """Identify if an interpreted script is being executed (e.g. python script.py)."""
        is_interpreter = any(proc_name.startswith(itp) for itp in KNOWN_INTERPRETERS)
        if not is_interpreter or len(cmdline_args) < 2:
            return None, None

        # Look for script file argument (skip flags like -u, -c, -m)
        for arg in cmdline_args[1:]:
            if arg.startswith("-"):
                continue
            # Check relative or absolute
            candidates = [arg]
            if cwd:
                candidates.append(os.path.join(cwd, arg))
            for cand in candidates:
                if os.path.isfile(cand):
                    resolved_cand = os.path.realpath(cand)
                    cand_hash = self._get_cached_hash(resolved_cand)
                    return resolved_cand, cand_hash

        return None, None

    def verify_pid_identity(self, pid: int, expected_create_time: float) -> bool:
        """Verify that a PID has not been recycled by the kernel."""
        try:
            p = psutil.Process(pid)
            return abs(p.create_time() - expected_create_time) < 0.1
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return False

    def is_suspicious_location(self, exe_path: str) -> bool:
        """Indicator I8: Check if executable is running from /tmp, /dev/shm, or /home."""
        if not exe_path:
            return False
        norm = os.path.realpath(exe_path)
        for suspicious_dir in SUSPICIOUS_EXEC_PATHS:
            if norm.startswith(suspicious_dir):
                return True
        if norm.startswith("/home/"):
            return True
        return False
