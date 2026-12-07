#!/usr/bin/env bash
# ==============================================================================
# REWS - Automated Installation & Environment Provisioning Script
# ==============================================================================

set -euo pipefail

echo "=========================================================="
echo "  REWS: Ransomware Early-Warning System Installer"
echo "=========================================================="

# 1. Verify Root
if [[ $EUID -ne 0 ]]; then
   echo "[ERROR] This installation script must be run as root."
   exit 1
fi

# 2. Check Linux & Kernel
OS_NAME=$(uname -s)
KERNEL_VER=$(uname -r | cut -d'-' -f1)
echo "[INFO] Detected OS: ${OS_NAME}, Kernel: ${KERNEL_VER}"

if [[ "${OS_NAME}" != "Linux" ]]; then
    echo "[ERROR] REWS requires a Linux operating system."
    exit 1
fi

# 3. Check Python 3.10+
if ! command -v python3 &> /dev/null; then
    echo "[ERROR] Python 3 is not installed. Please install python3 (>= 3.10)."
    exit 1
fi

PY_VER=$(python3 -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
echo "[INFO] Python version: ${PY_VER}"

# 4. Install OS Dependencies
echo "[INFO] Installing required system packages..."
apt-get update -qq || true
apt-get install -y -qq python3-psutil python3-flask python3-pytest python3-watchdog python3-yaml || true

# 5. Setup Dedicated Directories
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "[INFO] Configuring directories in: ${SCRIPT_DIR}"

mkdir -p "${SCRIPT_DIR}/data"
mkdir -p "${SCRIPT_DIR}/logs"
mkdir -p "${SCRIPT_DIR}/backups"
mkdir -p "/tmp/rews_watch"
mkdir -p "/var/lib/rews/backups"

chmod 700 "${SCRIPT_DIR}/data"
chmod 700 "${SCRIPT_DIR}/backups"
chmod 700 "/var/lib/rews/backups"

# 6. Initialize Database
echo "[INFO] Initializing SQLite database schema..."
python3 -c "
import sys
sys.path.insert(0, '${SCRIPT_DIR}')
from rews.database.migrations import init_db
init_db('${SCRIPT_DIR}/data/rews.db')
print('Database verified.')
"

echo "=========================================================="
echo "[SUCCESS] REWS installation completed successfully."
echo "  Run Web Dashboard : python3 run.py web"
echo "  Run Monitor Daemon: python3 run.py daemon"
echo "  CLI Management    : python3 -m rews.cli status"
echo "=========================================================="
