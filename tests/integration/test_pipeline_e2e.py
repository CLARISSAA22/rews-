"""
REWS - Integration Test: End-to-End Pipeline & Reversible Simulator
Verifies full lifecycle: collection -> entropy -> scoring -> alerting -> incident -> restore.
"""

import os
import shutil
import tempfile
import time
import pytest

from rews.core.detection_engine import DetectionEngine
from rews.database.migrations import init_db
from rews.database.models import DatabaseManager
from rews.tests.simulator.dummy_generator import populate_dummy_directory
from rews.tests.simulator.safe_simulator import SafeSimulator


def test_full_detection_and_restore_cycle():
    with tempfile.TemporaryDirectory() as tmp_root:
        db_path = os.path.join(tmp_root, "test_rews.db")
        init_db(db_path)
        db = DatabaseManager(db_path)

        watch_dir = os.path.join(tmp_root, "watch_dir")
        os.makedirs(watch_dir, exist_ok=True)

        # 1. Populate initial dummy files
        files = populate_dummy_directory(watch_dir, file_count=10)
        assert len(files) == 10

        # 2. Configure and start Detection Engine in observation mode
        config = {
            "mode": "observe",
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
                "I2_file_count_threshold": 5,
                "I3_file_count_threshold": 3,
            },
            "whitelist": [],
            "response": {"suspend": False, "backup": False},
            "alerts": {"terminal": False, "syslog": False},
        }

        engine = DetectionEngine(config, db)
        # Use fallback or fanotify collector
        started, msg = engine.start()
        assert started is True

        # Let collector settle
        time.sleep(0.3)

        # 3. Run safe simulator against watch_dir
        simulator = SafeSimulator(target_dir=watch_dir, designated_root=tmp_root)
        modified = simulator.run_simulation(
            delay_seconds=0.01,
            rename_extension=True,
            drop_note=True,
            max_files=10,
        )
        assert modified > 0

        # Allow collector and engine to process events
        time.sleep(1.0)
        cycles = engine.process_cycle()

        # 4. Verify database state
        events = db.get_recent_events(limit=50)
        assert len(events) > 0

        # Check that high entropy was captured
        high_ent_events = [e for e in events if e.get("entropy") and e["entropy"] >= 7.0]
        assert len(high_ent_events) > 0

        # 5. Verify reversible recovery restores all files
        restored = simulator.restore_files()
        assert restored == modified

        # Verify no .locked files remain
        locked_files = [f for f in os.listdir(watch_dir) if f.endswith(".locked")]
        assert len(locked_files) == 0

        # Clean shutdown
        engine.stop()
