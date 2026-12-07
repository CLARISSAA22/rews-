"""
REWS - Unit Tests: Behavioural Indicators (I1 to I8)
Verifies sliding time-window tracking and multi-indicator correlation.
"""

import time
import pytest
from rews.core.behaviour_tracker import BehaviourTracker


def test_mass_modification_indicator_i2():
    tracker = BehaviourTracker(window_seconds=10.0)
    pid = 5555
    now = time.time()

    # Record 16 modifications within window (> 15 threshold)
    for i in range(16):
        tracker.record_activity(
            pid=pid,
            event_type="modify",
            file_path=f"/tmp/test_dir/file_{i}.txt",
            timestamp=now,
        )

    indicators = tracker.evaluate_indicators(pid=pid)
    codes = [ind["code"] for ind in indicators]
    assert "I2" in codes


def test_extension_change_indicator_i3():
    tracker = BehaviourTracker(window_seconds=10.0)
    pid = 6666
    now = time.time()

    # Record 5 extension changes to .locked
    for i in range(5):
        tracker.record_activity(
            pid=pid,
            event_type="moved_to",
            file_path=f"/tmp/test_dir/file_{i}.docx.locked",
            old_path=f"/tmp/test_dir/file_{i}.docx",
            timestamp=now,
        )

    indicators = tracker.evaluate_indicators(pid=pid)
    codes = [ind["code"] for ind in indicators]
    assert "I3" in codes


def test_canary_touched_indicator_i6():
    tracker = BehaviourTracker(window_seconds=10.0)
    pid = 7777
    now = time.time()

    tracker.record_activity(
        pid=pid,
        event_type="modify",
        file_path="/tmp/test_dir/.rews_canary_payroll.xlsx",
        timestamp=now,
        is_canary=True,
    )

    indicators = tracker.evaluate_indicators(pid=pid)
    codes = [ind["code"] for ind in indicators]
    assert "I6" in codes
    i6_weight = next(ind["weight"] for ind in indicators if ind["code"] == "I6")
    assert i6_weight == 40
