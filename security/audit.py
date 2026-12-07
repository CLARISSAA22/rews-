"""
REWS - Administrative Security Audit Logging
Tracks all configuration updates, privileged operations, and incident investigations.
"""

import json
import logging
from typing import Any, Dict, Optional
from rews.database.db import get_db
from rews.database.models import now_ts

audit_logger = logging.getLogger("rews.audit")


class AuditLogger:
    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path

    def log_config_change(
        self, key_name: str, old_val: Any, new_val: Any, changed_by: str = "admin"
    ) -> None:
        ts, iso = now_ts()
        old_str = json.dumps(old_val) if not isinstance(old_val, str) else old_val
        new_str = json.dumps(new_val) if not isinstance(new_val, str) else new_val
        audit_logger.warning(
            f"[AUDIT] Config change: {key_name} from {old_str} to {new_str} by {changed_by}"
        )
        try:
            with get_db(self.db_path) as conn:
                conn.execute(
                    """
                    INSERT INTO config_audit (timestamp, iso_time, key_name, old_value, new_value, changed_by, applied)
                    VALUES (?, ?, ?, ?, ?, ?, 1)
                    """,
                    (ts, iso, key_name, old_str, new_str, changed_by),
                )
        except Exception as e:
            audit_logger.error(f"Failed to record config audit to DB: {e}")

    def log_process_action(
        self, pid: int, action: str, reason: str, user: str, success: bool
    ) -> None:
        status_str = "SUCCESS" if success else "FAILED"
        audit_logger.info(
            f"[AUDIT] Action {action} on PID {pid} by {user} - {status_str}: {reason}"
        )
