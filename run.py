"""
REWS - Unified Application Runner
Launches the Web Dashboard, Monitoring Daemon, or both services.
"""

import argparse
import os
import sys
import threading
import time

# Auto-resolve sys.path so 'import rews...' works cleanly from any working directory
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
for p in (parent_dir, current_dir):
    if p not in sys.path:
        sys.path.insert(0, p)

from rews.app import create_app
from rews.services.daemon import MonitoringDaemon

DEFAULT_CONFIG_PATH = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "config", "config.yaml"
)


def run_web(host: str = "127.0.0.1", port: int = 8080, config_path: str = DEFAULT_CONFIG_PATH):
    app = create_app(config_path=config_path)
    print(f"\n[REWS] Starting Web Dashboard on http://{host}:{port}")
    print("[REWS] Press Ctrl+C to terminate.\n")
    app.run(host=host, port=port, debug=False, threaded=True)


def run_daemon(config_path: str = DEFAULT_CONFIG_PATH):
    daemon = MonitoringDaemon(config_path=config_path)
    daemon.start()


def main():
    parser = argparse.ArgumentParser(description="REWS Service Launcher")
    parser.add_argument(
        "mode",
        choices=["web", "daemon", "all"],
        default="all",
        nargs="?",
        help="Service to run: web (dashboard), daemon (monitor), or all (both)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Web host interface")
    parser.add_argument("--port", type=int, default=8080, help="Web port")
    parser.add_argument("--config", default=DEFAULT_CONFIG_PATH, help="Path to config.yaml")

    args = parser.parse_args()

    if args.mode == "web":
        run_web(host=args.host, port=args.port, config_path=args.config)
    elif args.mode == "daemon":
        run_daemon(config_path=args.config)
    elif args.mode == "all":
        # Launch daemon as an independent background process
        from rews.services.service_manager import ServiceManager
        srv = ServiceManager()
        ok, msg = srv.start_daemon(config_path=args.config)
        print(f"[REWS Daemon] {msg}")
        run_web(host=args.host, port=args.port, config_path=args.config)


if __name__ == "__main__":
    main()
