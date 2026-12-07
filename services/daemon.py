"""
REWS - Monitoring Daemon Service
Standalone background daemon process that runs independently of the web dashboard.
"""

import argparse
import logging
import os
import signal
import sys
import time
from typing import Optional
import yaml

# Auto-resolve sys.path so 'import rews...' works cleanly from any working directory
current_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
parent_dir = os.path.dirname(current_dir)
for p in (parent_dir, current_dir):
    if p not in sys.path:
        sys.path.insert(0, p)

from rews.core.detection_engine import DetectionEngine
from rews.database.db import get_db_path
from rews.database.migrations import init_db
from rews.database.models import DatabaseManager

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] [%(name)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("rews.daemon")

DEFAULT_CONFIG_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "config", "config.yaml"
)
DEFAULT_PID_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "rews_daemon.pid"
)


class MonitoringDaemon:
    """Standalone REWS background monitor daemon with signal management and lifecycle logging."""

    def __init__(self, config_path: str = DEFAULT_CONFIG_PATH, pid_file: str = DEFAULT_PID_PATH):
        self.config_path = os.path.abspath(config_path)
        self.pid_file = os.path.abspath(pid_file)
        self.config = self._load_config()
        self.db_path = get_db_path(self.config.get("storage", {}).get("database_path"))
        init_db(self.db_path)
        self.db = DatabaseManager(self.db_path)
        self.engine: Optional[DetectionEngine] = None
        self.running = False

    def _load_config(self) -> dict:
        if not os.path.exists(self.config_path):
            logger.warning(f"Config file not found at {self.config_path}, using defaults.")
            return {}
        try:
            with open(self.config_path, "r", encoding="utf-8") as f:
                return yaml.safe_load(f) or {}
        except Exception as e:
            logger.error(f"Failed to parse config file: {e}")
            return {}

    def _write_pid(self) -> None:
        os.makedirs(os.path.dirname(self.pid_file), exist_ok=True)
        with open(self.pid_file, "w") as f:
            f.write(str(os.getpid()))

    def _remove_pid(self) -> None:
        if os.path.exists(self.pid_file):
            try:
                os.remove(self.pid_file)
            except OSError:
                pass

    def _setup_signals(self) -> None:
        def handle_shutdown(signum, frame):
            sig_name = signal.Signals(signum).name
            logger.info(f"Received signal {sig_name}, initiating graceful shutdown...")
            self.stop()

        signal.signal(signal.SIGINT, handle_shutdown)
        signal.signal(signal.SIGTERM, handle_shutdown)

    def start(self) -> None:
        """Launch daemon event loop."""
        logger.info(f"Starting REWS Monitoring Daemon (PID: {os.getpid()})...")
        self._write_pid()
        self._setup_signals()

        self.engine = DetectionEngine(self.config, self.db)
        success, msg = self.engine.start()
        if not success:
            logger.error(f"Failed to start detection engine: {msg}")
            self._remove_pid()
            sys.exit(1)

        self.running = True
        self.db.record_service_health("daemon", "healthy", 0, f"Daemon running on PID {os.getpid()}")

        logger.info(f"Daemon operational. Monitoring engine: {self.engine.collector.active_engine_name}")

        try:
            while self.running:
                processed = self.engine.process_cycle()
                if processed == 0:
                    time.sleep(0.05)  # 50ms idle sleep
                else:
                    time.sleep(0.005)  # 5ms rapid loop during active burst
        except Exception as e:
            logger.critical(f"Unhandled daemon runtime error: {e}", exc_info=True)
            self.db.record_service_health("daemon", "error", 1, str(e))
        finally:
            self.stop()

    def stop(self) -> None:
        """Halt engine and release resources."""
        if not self.running:
            return
        logger.info("Stopping REWS Monitoring Daemon...")
        self.running = False
        if self.engine:
            self.engine.stop()
        self.db.record_service_health("daemon", "stopped", 0, "Daemon stopped cleanly.")
        self._remove_pid()
        logger.info("REWS Daemon stopped.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="REWS File Monitoring Daemon")
    parser.add_argument("--config", default=DEFAULT_CONFIG_PATH, help="Path to configuration file")
    args = parser.parse_args()
    daemon = MonitoringDaemon(config_path=args.config)
    daemon.start()
