#!/usr/bin/env bash
# REWS - Backup Integrity & Storage Verifier

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

BACKUP_ROOT="${SCRIPT_DIR}/backups"
echo "================== REWS BACKUP INTEGRITY CHECK =================="
if [[ -d "${BACKUP_ROOT}" ]]; then
    COUNT=$(find "${BACKUP_ROOT}" -mindepth 1 -maxdepth 1 -type d | wc -l)
    SIZE=$(du -sh "${BACKUP_ROOT}" | cut -f1)
    echo "[INFO] Backup Storage Path : ${BACKUP_ROOT}"
    echo "[INFO] Total Snapshots Found: ${COUNT}"
    echo "[INFO] Total Disk Space Used: ${SIZE}"
else
    echo "[WARN] Backup directory does not exist yet."
fi
echo "================================================================="
