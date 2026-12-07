#!/usr/bin/env bash
# ==============================================================================
# REWS - Kernel Capabilities & System Diagnostics
# ==============================================================================

set -euo pipefail

echo "==================== REWS SYSTEM DIAGNOSTICS ===================="
echo "Timestamp: $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
echo "Hostname : $(hostname)"
echo "Kernel   : $(uname -r)"

# 1. Privileges
if [[ $EUID -eq 0 ]]; then
    echo "[PASS] Process has root privileges (UID 0)"
else
    echo "[WARN] Not running as root. fanotify process attribution requires CAP_SYS_ADMIN"
fi

# 2. Kernel Fanotify Check
python3 -c "
import ctypes, os
libc = ctypes.CDLL(None)
if hasattr(libc, 'fanotify_init'):
    fd = libc.fanotify_init(0, 0)
    if fd >= 0:
        os.close(fd)
        print('[PASS] Linux fanotify kernel API is fully supported and active.')
    else:
        print('[WARN] fanotify_init returned error (requires root/CAP_SYS_ADMIN).')
else:
    print('[FAIL] libc does not export fanotify_init.')
"

# 3. Python Modules
python3 -c "
mods = ['psutil', 'flask', 'yaml', 'sqlite3', 'watchdog', 'pytest']
for m in mods:
    try:
        __import__(m)
        print(f'[PASS] Python module: {m}')
    except ImportError:
        print(f'[FAIL] Python module MISSING: {m}')
"

# 4. Storage & DB WAL
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -f "${SCRIPT_DIR}/data/rews.db" ]]; then
    echo "[PASS] Persistent SQLite database located at ${SCRIPT_DIR}/data/rews.db"
    python3 -c "
import sqlite3
conn = sqlite3.connect('${SCRIPT_DIR}/data/rews.db')
mode = conn.execute('PRAGMA journal_mode;').fetchone()[0]
print(f'[PASS] SQLite journal mode: {mode}')
"
else
    echo "[WARN] Database not yet created. Run 'python3 -m rews.cli status' or install.sh."
fi

echo "================================================================="
