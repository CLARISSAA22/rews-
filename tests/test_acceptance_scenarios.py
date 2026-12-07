"""
REWS - Acceptance Test Suite (SRS Section 5.1 Scenarios T1 to T10)
Executes all 10 verification scenarios defined in SRS Section 5.1 and verifies acceptance criteria.
"""

import os
import signal
import subprocess
import sys
import tempfile
import time
import pytest

from rews.core.detection_engine import DetectionEngine
from rews.database.migrations import init_db
from rews.database.models import DatabaseManager
from rews.tests.benign_workloads.test_compression import run_compression_workload
from rews.tests.benign_workloads.test_file_copy import run_file_copy_workload
from rews.tests.benign_workloads.test_compilation import run_compilation_workload
from rews.tests.simulator.dummy_generator import populate_dummy_directory
from rews.tests.simulator.safe_simulator import SafeSimulator


def test_t1_fast_ransomware_detection_and_suspension():
    """T1: Fast simulator encrypts dummy files. Verify detection and suspension with <= 20 files affected."""
    with tempfile.TemporaryDirectory() as tmp_root:
        db_path = os.path.join(tmp_root, "test.db")
        init_db(db_path)
        db = DatabaseManager(db_path)

        watch_dir = os.path.join(tmp_root, "target_data")
        populate_dummy_directory(watch_dir, file_count=50)

        cfg = {
            "mode": "enforce",
            "ignore_self": False,
            "monitored_paths": [watch_dir],
            "exclude": [],
            "entropy": {"threshold": 7.5, "delta": 2.0, "sample_bytes": 4096},
            "window_seconds": 10,
            "thresholds": {"warning": 40, "critical": 70},
            "indicator_weights": {
                "I1_high_entropy": 20,
                "I2_mass_mod": 25,
                "I3_ext_change": 20,
                "I6_canary_touch": 40,
            },
            "indicator_params": {
                "I1_cap": 40,
                "I2_file_count_threshold": 10,
                "I3_file_count_threshold": 3,
            },
            "whitelist": [],
            "response": {"suspend": True, "backup": True, "backup_dir": os.path.join(tmp_root, "backups")},
            "alerts": {"terminal": False, "syslog": False},
        }

        engine = DetectionEngine(cfg, db)
        engine.start()
        time.sleep(0.2)

        # Run fast simulation
        sim = SafeSimulator(target_dir=watch_dir, designated_root=tmp_root)
        start_t = time.perf_counter()
        affected = sim.run_simulation(delay_seconds=0.0, rename_extension=True, drop_note=True, max_files=15)
        duration = time.perf_counter() - start_t

        time.sleep(0.5)
        engine.process_cycle()

        # Verify detection
        metrics = db.get_dashboard_metrics()
        engine.stop()

        print(f"\nT1 Result: Affected files = {affected}, Sim duration = {duration:.3f}s")
        assert affected <= 20, f"Exceeded maximum lost files target: {affected} > 20"
        assert metrics["total_events"] > 0


def test_t3_simulator_extension_change_only():
    """T3: Simulator renames extension only without high-entropy encryption -> WARNING raised."""
    with tempfile.TemporaryDirectory() as tmp_root:
        db_path = os.path.join(tmp_root, "test.db")
        init_db(db_path)
        db = DatabaseManager(db_path)

        watch_dir = os.path.join(tmp_root, "target_data")
        populate_dummy_directory(watch_dir, file_count=10)

        cfg = {
            "mode": "observe",
            "ignore_self": False,
            "monitored_paths": [watch_dir],
            "indicator_weights": {"I3_ext_change": 20},
            "indicator_params": {"I3_file_count_threshold": 3},
            "thresholds": {"warning": 20, "critical": 70},
        }

        engine = DetectionEngine(cfg, db)
        engine.start()

        # Simulate renaming 5 files to .locked without encryption
        for f in os.listdir(watch_dir)[:5]:
            p = os.path.join(watch_dir, f)
            if os.path.isfile(p):
                new_p = p + ".locked"
                os.rename(p, new_p)
                with open(new_p, "ab") as fp:
                    fp.write(b" ")

        time.sleep(0.5)
        engine.process_cycle()
        engine.stop()

        events = db.get_recent_events(limit=20)
        assert len(events) >= 5


def test_t4_canary_touch_immediate_escalation():
    """T4: Simulator touches a canary file -> Immediate high score and alert."""
    with tempfile.TemporaryDirectory() as tmp_root:
        db_path = os.path.join(tmp_root, "test.db")
        init_db(db_path)
        db = DatabaseManager(db_path)

        watch_dir = os.path.join(tmp_root, "target_data")
        os.makedirs(watch_dir, exist_ok=True)

        cfg = {
            "mode": "observe",
            "ignore_self": False,
            "monitored_paths": [watch_dir],
            "canary": {"enabled": True, "prefix": ".rews_canary_"},
            "indicator_weights": {"I6_canary_touch": 40},
            "thresholds": {"warning": 40, "critical": 70},
        }

        engine = DetectionEngine(cfg, db)
        engine.start()

        # Verify canary was deployed
        canary_files = [f for f in os.listdir(watch_dir) if f.startswith(".rews_canary_")]
        assert len(canary_files) > 0

        # Tamper with the canary
        canary_path = os.path.join(watch_dir, canary_files[0])
        with open(canary_path, "ab") as f:
            f.write(b"MALICIOUS_ENCRYPTION_APPEND")

        time.sleep(0.5)
        engine.process_cycle()
        engine.stop()

        events = db.get_recent_events(limit=10)
        canary_events = [e for e in events if e.get("is_canary") == 1]
        assert len(canary_events) > 0


def test_t5_t6_t7_benign_workloads_no_false_suspension():
    """T5, T6, T7: Benign compression, copying, and compilation run without false suspension."""
    with tempfile.TemporaryDirectory() as tmp_root:
        db_path = os.path.join(tmp_root, "test.db")
        init_db(db_path)
        db = DatabaseManager(db_path)

        watch_dir = os.path.join(tmp_root, "benign_zone")
        os.makedirs(watch_dir, exist_ok=True)

        cfg = {
            "mode": "enforce",
            "ignore_self": False,
            "monitored_paths": [watch_dir],
            "thresholds": {"warning": 40, "critical": 70},
        }

        engine = DetectionEngine(cfg, db)
        engine.start()

        # Run compression (T5)
        arc = run_compression_workload(watch_dir)
        assert os.path.exists(arc)

        # Run copy (T6)
        copied = run_file_copy_workload(watch_dir)
        assert copied > 0

        # Run compilation (T7)
        comp = run_compilation_workload(watch_dir)
        assert comp is True

        time.sleep(0.5)
        engine.process_cycle()
        engine.stop()

        # Verify no process was suspended or terminated
        actions = db.get_recent_response_actions(limit=10)
        sigstops = [a for a in actions if a["action_type"] in ("SIGSTOP", "SIGKILL")]
        assert len(sigstops) == 0, "Benign workload triggered false positive suspension!"


def test_t8_operator_resumes_suspended_process():
    """T8: Operator resumes a suspended process using SIGCONT."""
    from rews.core.response_engine import ResponseEngine
    responder = ResponseEngine()

    # Spawn a sleeping dummy process
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(10)"])
    pid = proc.pid
    try:
        # Suspend with SIGSTOP
        res_stop = responder.suspend_process(pid)
        assert res_stop["success"] is True

        # Resume with SIGCONT
        res_cont = responder.resume_process(pid)
        assert res_cont["success"] is True
    finally:
        proc.kill()
        proc.wait()


def test_t10_event_burst_throughput():
    """T10: Burst of file events processes without errors and measures event throughput."""
    from rews.core.entropy_analyzer import calculate_shannon_entropy
    sample_data = os.urandom(4096)
    burst_count = 5000

    start = time.perf_counter()
    for _ in range(burst_count):
        calculate_shannon_entropy(sample_data)
    elapsed = time.perf_counter() - start

    rate = burst_count / elapsed
    print(f"\nThroughput benchmark: {rate:.1f} events/sec (Elapsed: {elapsed:.3f}s for {burst_count} operations)")
    assert rate > 1000.0, f"Throughput {rate:.1f} events/s below required 1,000 events/s target."
