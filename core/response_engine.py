"""
REWS - Safe Process Response Engine
Executes Linux process control (SIGSTOP/SIGCONT/SIGKILL) with safety checks and PID revalidation.
"""

import logging
import os
import signal
import time
from typing import Any, Dict, List, Optional, Tuple
import psutil

from rews.security.access_control import ProcessAccessControl

logger = logging.getLogger("rews.response")


class ResponseEngine:
    """Manages process containment, suspension, and resumption safely."""

    def __init__(
        self,
        mode: str = "observe",
        access_control: Optional[ProcessAccessControl] = None,
    ):
        self.mode = mode.lower()  # 'observe' or 'enforce'
        self.access_control = access_control or ProcessAccessControl()

    def set_mode(self, mode: str) -> None:
        """Switch between 'observe' and 'enforce' mode."""
        clean = mode.lower()
        if clean in ("observe", "enforce"):
            self.mode = clean
            logger.info(f"REWS response engine operating mode updated to: {self.mode}")
        else:
            raise ValueError(f"Invalid mode: {mode}. Must be 'observe' or 'enforce'.")

    def handle_critical_threat(
        self,
        pid: int,
        process_name: str,
        exe_path: str,
        risk_score: int,
        reason: str,
    ) -> Dict[str, Any]:
        """
        Evaluate and execute response when a process reaches CRITICAL risk level.
        In observation mode: records alert and skips suspension.
        In enforcement mode: checks protected policies and sends SIGSTOP.
        """
        result = {
            "pid": pid,
            "mode": self.mode,
            "action_attempted": "SIGSTOP" if self.mode == "enforce" else "LOG_ONLY",
            "success": False,
            "suspended_children": [],
            "reason": reason,
            "message": "",
        }

        # Check protected status
        is_prot, prot_reason = self.access_control.is_protected(
            pid, process_name, exe_path
        )
        if is_prot:
            result["message"] = f"Action blocked: {prot_reason}"
            logger.warning(
                f"Blocked response on protected PID {pid} ({process_name}): {prot_reason}"
            )
            return result

        if self.mode != "enforce":
            result["success"] = True
            result["message"] = (
                f"Observation mode active: threat detected (Risk Score {risk_score}), no action taken."
            )
            logger.info(f"[OBSERVE] Threat detected on PID {pid}: {reason}")
            return result

        # Enforcement mode: suspend with SIGSTOP
        suspend_res = self.suspend_process(pid, reason=f"CRITICAL risk score {risk_score}: {reason}")
        result.update(suspend_res)
        return result

    def suspend_process(self, pid: int, reason: str = "") -> Dict[str, Any]:
        """Send SIGSTOP to process and its child processes."""
        result = {
            "pid": pid,
            "action_attempted": "SIGSTOP",
            "success": False,
            "suspended_children": [],
            "message": "",
        }

        # Check process exists
        try:
            proc = psutil.Process(pid)
            if not proc.is_running():
                result["message"] = f"Process PID {pid} is no longer running."
                return result
        except psutil.NoSuchProcess:
            result["message"] = f"Process PID {pid} does not exist."
            return result

        # Check protected process rule
        is_prot, prot_reason = self.access_control.is_protected(pid, proc.name(), proc.exe())
        if is_prot:
            result["message"] = f"Refusing to suspend protected process: {prot_reason}"
            return result

        # Suspend child processes first to prevent child daemonization
        children_suspended = []
        try:
            for child in proc.children(recursive=True):
                try:
                    c_prot, _ = self.access_control.is_protected(child.pid)
                    if not c_prot:
                        os.kill(child.pid, signal.SIGSTOP)
                        children_suspended.append(child.pid)
                except (OSError, psutil.NoSuchProcess):
                    pass
        except Exception as e:
            logger.warning(f"Error enumerating children for PID {pid}: {e}")

        # Suspend main process
        try:
            os.kill(pid, signal.SIGSTOP)
            result["success"] = True
            result["suspended_children"] = children_suspended
            result["message"] = (
                f"Successfully suspended PID {pid} and {len(children_suspended)} child processes using SIGSTOP."
            )
            logger.warning(f"[ENFORCEMENT] Suspended PID {pid} with SIGSTOP: {reason}")
        except OSError as e:
            result["message"] = f"Failed to send SIGSTOP to PID {pid}: {e}"
            logger.error(result["message"])

        return result

    def resume_process(self, pid: int, requested_by: str = "analyst") -> Dict[str, Any]:
        """Resume a suspended process using SIGCONT."""
        result = {
            "pid": pid,
            "action_attempted": "SIGCONT",
            "success": False,
            "message": "",
        }

        try:
            proc = psutil.Process(pid)
            # Resume main process
            os.kill(pid, signal.SIGCONT)
            # Resume any children
            for child in proc.children(recursive=True):
                try:
                    os.kill(child.pid, signal.SIGCONT)
                except OSError:
                    pass

            result["success"] = True
            result["message"] = f"Successfully resumed PID {pid} with SIGCONT."
            logger.info(f"Resumed PID {pid} by {requested_by}")
        except psutil.NoSuchProcess:
            result["message"] = f"Process PID {pid} no longer exists."
        except OSError as e:
            result["message"] = f"Failed to send SIGCONT to PID {pid}: {e}"

        return result

    def terminate_process(
        self, pid: int, confirmed: bool = False, requested_by: str = "analyst"
    ) -> Dict[str, Any]:
        """Terminate a process using SIGKILL with explicit confirmation requirement."""
        result = {
            "pid": pid,
            "action_attempted": "SIGKILL",
            "success": False,
            "message": "",
        }

        if not confirmed:
            result["message"] = "Explicit administrative confirmation required for SIGKILL."
            return result

        # Check protected status
        try:
            proc = psutil.Process(pid)
            is_prot, prot_reason = self.access_control.is_protected(pid, proc.name(), proc.exe())
            if is_prot:
                result["message"] = f"Cannot kill protected process: {prot_reason}"
                return result
        except psutil.NoSuchProcess:
            result["message"] = f"Process PID {pid} already exited."
            result["success"] = True
            return result

        try:
            os.kill(pid, signal.SIGKILL)
            result["success"] = True
            result["message"] = f"Terminated PID {pid} with SIGKILL by {requested_by}."
            logger.warning(f"Terminated PID {pid} with SIGKILL by {requested_by}")
        except OSError as e:
            result["message"] = f"Failed to send SIGKILL to PID {pid}: {e}"

        return result
