"""
REWS - Canary File Manager (Indicator I6)
Deploys and tracks decoy files across monitored paths to trap ransomware early.
"""

import hashlib
import logging
import os
from typing import Dict, List, Optional, Set, Tuple

logger = logging.getLogger("rews.canary")

DEFAULT_CANARY_TEMPLATES = {
    ".rews_canary_financial_2026.xlsx": b"PK\x03\x04\x14\x00\x06\x00\x08\x00REWS_CANARY_EXCEL_PAYROLL_DATA_SIMULATION_NON_SENSITIVE",
    ".rews_canary_credentials_vault.kdbx": b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5REWS_CANARY_KDBX_PASSWORD_CONTAINER_DECOY",
    ".rews_canary_confidential_contract.docx": b"PK\x03\x04\x14\x00\x06\x00\x08\x00REWS_CANARY_DOCX_CONTRACT_RECORD_SAFE_NON_SENSITIVE",
    ".rews_canary_system_backup.tar.gz": b"\x1f\x8b\x08\x00\x00\x00\x00\x00REWS_CANARY_GZIP_ARCHIVE_DATA_DUMMY_DECOY",
}


class CanaryManager:
    """Manages deployment, tracking, and tamper detection of canary decoy files."""

    def __init__(self, prefix: str = ".rews_canary_"):
        self.prefix = prefix
        self._canary_paths: Set[str] = set()
        self._canary_hashes: Dict[str, str] = {}

    def deploy_canaries_in_dir(self, directory: str) -> List[str]:
        """Deploy designated canary files inside a monitored directory."""
        deployed = []
        if not os.path.exists(directory) or not os.path.isdir(directory):
            return deployed

        for filename, content in DEFAULT_CANARY_TEMPLATES.items():
            canary_path = os.path.join(directory, filename)
            resolved = os.path.realpath(canary_path)
            try:
                # Write if not exists
                if not os.path.exists(resolved):
                    with open(resolved, "wb") as f:
                        f.write(content)
                # Compute SHA256
                with open(resolved, "rb") as f:
                    digest = hashlib.sha256(f.read()).hexdigest()

                self._canary_paths.add(resolved)
                self._canary_hashes[resolved] = digest
                deployed.append(resolved)
                logger.info(f"Deployed canary decoy file at: {resolved}")
            except (OSError, IOError) as e:
                logger.warning(f"Could not deploy canary at {canary_path}: {e}")

        return deployed

    def is_canary_file(self, file_path: str) -> bool:
        """Check if the given file path is a tracked canary file."""
        norm = os.path.realpath(file_path)
        if norm in self._canary_paths:
            return True
        basename = os.path.basename(file_path)
        if basename.startswith(self.prefix):
            return True
        return False

    def check_canary_tamper(
        self, file_path: str, event_type: str
    ) -> Tuple[bool, str]:
        """
        Detect if a canary was modified, renamed, or deleted.
        Returns (tampered, reason).
        """
        if not self.is_canary_file(file_path):
            return False, ""

        norm = os.path.realpath(file_path)

        if event_type in ("delete", "moved_from", "unlink"):
            self._canary_paths.discard(norm)
            return True, f"Canary decoy file deleted or removed: {file_path}"

        if event_type in ("modify", "close_write", "moved_to", "rename"):
            # Check if content altered
            if os.path.exists(norm):
                try:
                    with open(norm, "rb") as f:
                        current_hash = hashlib.sha256(f.read()).hexdigest()
                    expected = self._canary_hashes.get(norm)
                    if expected and current_hash != expected:
                        return True, f"Canary decoy file content was altered: {file_path}"
                except (OSError, IOError):
                    return True, f"Canary file was modified and locked: {file_path}"
            return True, f"Canary decoy file accessed with write event ({event_type}): {file_path}"

        return False, ""
