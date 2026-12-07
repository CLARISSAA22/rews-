#!/usr/bin/env bash
# REWS - Health Check Script

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

export PYTHONPATH="${SCRIPT_DIR}:${PYTHONPATH:-}"
python3 -c "
import sys
from rews.database.models import DatabaseManager
from rews.services.service_manager import ServiceManager

srv = ServiceManager()
stat = srv.status()
print(f'Daemon Running: {stat[\"running\"]} (PID: {stat[\"pid\"]})')

db = DatabaseManager('${SCRIPT_DIR}/data/rews.db')
health = db.get_latest_service_health()
print('Component Statuses:')
for c, info in health.items():
    print(f'  {c:<12}: {info[\"status\"]} ({info[\"message\"]})')
"
