"""
REWS - Security Tests: Access Control, Process Protection & Path Traversal Guards
"""

import os
import pytest
from rews.core.response_engine import ResponseEngine
from rews.security.access_control import ProcessAccessControl
from rews.security.permissions import is_safe_test_target, sanitize_and_resolve_path


def test_protected_processes_cannot_be_suspended():
    ac = ProcessAccessControl()
    responder = ResponseEngine(mode="enforce", access_control=ac)

    # PID 1
    is_prot, reason = ac.is_protected(1, "systemd", "/usr/lib/systemd/systemd")
    assert is_prot is True
    res = responder.handle_critical_threat(1, "systemd", "/usr/lib/systemd/systemd", 100, "test")
    assert res["success"] is False
    assert "blocked" in res["message"].lower() or "refusing" in res["message"].lower()

    # sshd
    is_prot_ssh, _ = ac.is_protected(888, "sshd", "/usr/sbin/sshd")
    assert is_prot_ssh is True

    # REWS self
    is_prot_self, _ = ac.is_protected(os.getpid(), "rews-monitor", "")
    assert is_prot_self is True


def test_path_traversal_guards():
    designated_root = "/tmp/rews_test"
    # 1. Normal subpath is safe
    safe_target = "/tmp/rews_test/dummy_folder"
    assert is_safe_test_target(safe_target, designated_root) is True

    # 2. Path traversal escaping root is blocked
    traversal_target = "/tmp/rews_test/../../etc"
    assert is_safe_test_target(traversal_target, designated_root) is False

    # 3. Direct critical directory target is blocked
    assert is_safe_test_target("/etc", designated_root) is False
    assert is_safe_test_target("/", designated_root) is False


def test_sigkill_confirmation_required():
    responder = ResponseEngine()
    # Attempting SIGKILL without confirmed=True must fail
    res = responder.terminate_process(pid=999999, confirmed=False)
    assert res["success"] is False
    assert "confirmation required" in res["message"].lower()
