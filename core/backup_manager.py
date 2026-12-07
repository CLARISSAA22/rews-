"""
REWS - Backup & Snapshot Manager
Executes copy-only, non-recursive, timestamped directory backups with restricted permissions.
"""

import logging
import os
import shutil
import time
from typing import Any, Dict, Optional

from rews.security.permissions import (
    enforce_restrictive_permissions,
    sanitize_and_resolve_path,
)

logger = logging.getLogger("rews.backup")


class BackupManager:
    """Manages snapshot backups of directories when ransomware alerts trigger."""

    def __init__(self, backup_root: str = "backups"):
        self.backup_root = sanitize_and_resolve_path(backup_root)
        os.makedirs(self.backup_root, exist_ok=True)
        enforce_restrictive_permissions(self.backup_root, mode=0o700)

    def backup_directory(
        self, source_dir: str, incident_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Create a copy-only, timestamped backup of the specified source directory.
        Returns execution metrics: file count, total bytes, duration, and status.
        """
        start_time = time.perf_counter()
        clean_source = sanitize_and_resolve_path(source_dir)

        if not os.path.exists(clean_source) or not os.path.isdir(clean_source):
            return {
                "source_path": source_dir,
                "backup_path": "",
                "file_count": 0,
                "total_bytes": 0,
                "duration_ms": 0.0,
                "status": "failed",
                "error_message": f"Source directory does not exist or is not a directory: {source_dir}",
            }

        # Prevent recursion: backup_root cannot be inside source_dir
        if self.backup_root.startswith(clean_source):
            return {
                "source_path": source_dir,
                "backup_path": "",
                "file_count": 0,
                "total_bytes": 0,
                "duration_ms": 0.0,
                "status": "failed",
                "error_message": "Recursion hazard: backup root is located inside source directory.",
            }

        timestamp_str = time.strftime("%Y%m%d_%H%M%S")
        target_name = f"backup_{timestamp_str}_{os.path.basename(clean_source)}"
        if incident_id:
            target_name = f"{target_name}_{incident_id}"
        destination = os.path.join(self.backup_root, target_name)

        file_count = 0
        total_bytes = 0
        errors = []

        try:
            os.makedirs(destination, exist_ok=False)
            enforce_restrictive_permissions(destination, mode=0o700)

            for root, dirs, files in os.walk(clean_source, followlinks=False):
                # Calculate relative path
                rel_path = os.path.relpath(root, clean_source)
                dest_dir = os.path.join(destination, rel_path)
                os.makedirs(dest_dir, exist_ok=True)
                enforce_restrictive_permissions(dest_dir, mode=0o700)

                for f in files:
                    src_file = os.path.join(root, f)
                    dest_file = os.path.join(dest_dir, f)

                    # Do not copy symlinks to avoid traversal
                    if os.path.islink(src_file):
                        continue

                    try:
                        shutil.copy2(src_file, dest_file)
                        enforce_restrictive_permissions(dest_file, mode=0o600)
                        file_count += 1
                        total_bytes += os.path.getsize(dest_file)
                    except (OSError, IOError) as copy_err:
                        errors.append(f"{src_file}: {copy_err}")

            duration_ms = (time.perf_counter() - start_time) * 1000.0
            status = "success" if not errors else ("partial" if file_count > 0 else "failed")

            logger.info(
                f"Backup of {clean_source} to {destination} completed in {duration_ms:.1f}ms: "
                f"{file_count} files, {total_bytes} bytes. Status: {status}"
            )

            return {
                "source_path": clean_source,
                "backup_path": destination,
                "file_count": file_count,
                "total_bytes": total_bytes,
                "duration_ms": round(duration_ms, 2),
                "status": status,
                "error_message": "; ".join(errors) if errors else None,
            }

        except Exception as e:
            duration_ms = (time.perf_counter() - start_time) * 1000.0
            logger.error(f"Failed to create backup of {clean_source}: {e}")
            return {
                "source_path": clean_source,
                "backup_path": destination if os.path.exists(destination) else "",
                "file_count": file_count,
                "total_bytes": total_bytes,
                "duration_ms": round(duration_ms, 2),
                "status": "failed",
                "error_message": str(e),
            }
