"""
REWS - Service Manager
Provides start, stop, restart, and status controls for daemon and web services.
"""

import logging
import os
import signal
import subprocess
import sys
import time
from typing import Any, Dict, Optional, Tuple
import psutil

logger = logging.getLogger("rews.service_manager")

DEFAULT_PID_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "rews_daemon.pid"
)


class ServiceManager:
    """Manages the background REWS daemon lifecycle with PID inspection."""

    def __init__(self, pid_file: str = DEFAULT_PID_PATH):
        self.pid_file = os.path.abspath(pid_file)

    def get_daemon_pid(self) -> Optional[int]:
        """Read and verify running PID from file."""
        if not os.path.exists(self.pid_file):
            return None
        try:
            with open(self.pid_file, "r") as f:
                content = f.read().strip()
                if not content:
                    return None
                pid = int(content)
            # Verify process is still alive and is python
            if psutil.pid_exists(pid):
                proc = psutil.Process(pid)
                if proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE:
                    return pid
            # Stale PID file
            try:
                os.remove(self.pid_file)
            except OSError:
                pass
            return None
        except (ValueError, OSError, psutil.NoSuchProcess):
            return None

    def status(self) -> Dict[str, Any]:
        """Return truthful status of the daemon service."""
        pid = self.get_daemon_pid()
        if pid is not None:
            try:
                p = psutil.Process(pid)
                return {
                    "running": True,
                    "pid": pid,
                    "cpu_percent": p.cpu_percent(interval=0.1),
                    "memory_mb": round(p.memory_info().rss / (1024 * 1024), 2),
                    "create_time": p.create_time(),
                    "status_string": "Active (Running)",
                }
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        return {
            "running": False,
            "pid": None,
            "cpu_percent": 0.0,
            "memory_mb": 0.0,
            "create_time": 0.0,
            "status_string": "Inactive (Stopped)",
        }

    def start_daemon(self, config_path: Optional[str] = None) -> Tuple[bool, str]:
        """Start daemon in background subprocess if not already running."""
        existing_pid = self.get_daemon_pid()
        if existing_pid is not None:
            return True, f"Daemon is already running on PID {existing_pid}."

        script = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "daemon.py"
        )
        cmd = [sys.executable, script]
        if config_path:
            cmd.extend(["--config", config_path])

        try:
            # Pass PYTHONPATH to ensure subprocess can import rews
            env = os.environ.copy()
            rews_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
            workspace_root = os.path.dirname(rews_root)
            env["PYTHONPATH"] = f"{workspace_root}:{rews_root}:{env.get('PYTHONPATH', '')}"

            # Launch detached background process
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
                env=env,
            )
            time.sleep(0.5)
            # Verify PID
            new_pid = self.get_daemon_pid()
            if new_pid or proc.poll() is None:
                return True, f"Daemon started successfully on PID {new_pid or proc.pid}."
            return False, "Daemon exited immediately after launch. Check logs."
        except Exception as e:
            return False, f"Failed to spawn daemon process: {e}"

    def stop_daemon(self) -> Tuple[bool, str]:
        """Send SIGTERM to running daemon and wait for clean termination."""
        pid = self.get_daemon_pid()
        if pid is None:
            return True, "Daemon is not currently running."

        try:
            os.kill(pid, signal.SIGTERM)
            for _ in range(30):
                time.sleep(0.1)
                if not psutil.pid_exists(pid):
                    break
            if psutil.pid_exists(pid):
                # Force kill if unresponsive
                os.kill(pid, signal.SIGKILL)
            if os.path.exists(self.pid_file):
                try:
                    os.remove(self.pid_file)
                except OSError:
                    pass
            return True, f"Daemon PID {pid} stopped."
        except OSError as e:
            return False, f"Failed to stop daemon PID {pid}: {e}"

    def restart_daemon(self, config_path: Optional[str] = None) -> Tuple[bool, str]:
        """Stop and restart daemon."""
        self.stop_daemon()
        time.sleep(0.5)
        return self.start_daemon(config_path)
