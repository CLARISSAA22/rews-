#!/usr/bin/env bash
# REWS - Uninstallation Script

set -euo pipefail

echo "[INFO] Uninstalling REWS services..."
if command -v systemctl &> /dev/null; then
    systemctl stop rews-web.service 2>/dev/null || true
    systemctl stop rews-monitor.service 2>/dev/null || true
    systemctl disable rews-web.service 2>/dev/null || true
    systemctl disable rews-monitor.service 2>/dev/null || true
    rm -f /etc/systemd/system/rews-*.service
    systemctl daemon-reload || true
fi

echo "[INFO] Cleaning runtime temporary pidfiles..."
rm -f /tmp/rews_daemon.pid /var/tmp/rews_daemon.pid

echo "[SUCCESS] REWS services stopped and uninstalled."
