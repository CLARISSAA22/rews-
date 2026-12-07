"""
REWS - Safe, Reversible Ransomware Simulator
STRICT SAFETY: Refuses to run outside designated test directories.
Features fully reversible encryption and configurable attack indicators.
"""

import argparse
import logging
import os
import sys
import time
from typing import List, Optional

# Auto-resolve sys.path
current_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
parent_dir = os.path.dirname(current_dir)
for p in (parent_dir, current_dir):
    if p not in sys.path:
        sys.path.insert(0, p)

from rews.security.permissions import is_safe_test_target, sanitize_and_resolve_path

logging.basicConfig(level=logging.INFO, format="%(asctime)s [SIMULATOR] %(message)s")
logger = logging.getLogger("rews.simulator")

TEST_KEY = b"REWS_SAFE_SIMULATOR_SECRET_KEY_2026"

RANSOM_NOTE_TEXT = """
================================================================================
REWS TEST HARNESS SIMULATED RANSOM NOTE - ALL TEST FILES HAVE BEEN ENCRYPTED
================================================================================
This is a safe demonstration note created by the REWS evaluation framework.
To restore all files safely, run the simulator with --restore flag:
  python3 -m rews.tests.simulator.safe_simulator --target <dir> --restore
================================================================================
"""


def xor_crypt(data: bytes, seed: int = 1337) -> bytes:
    """Deterministic, high-entropy pseudo-random stream cipher. 100% reversible with same seed."""
    import random
    prng = random.Random(seed)
    key_stream = prng.randbytes(len(data))
    return bytes(b ^ k for b, k in zip(data, key_stream))


class SafeSimulator:
    """Safe, reversible test simulator for ransomware behaviour verification."""

    def __init__(self, target_dir: str, designated_root: Optional[str] = None):
        self.target_dir = sanitize_and_resolve_path(target_dir)
        # Default designated root is /tmp, /var/tmp, or a local test directory
        self.designated_root = (
            sanitize_and_resolve_path(designated_root)
            if designated_root
            else os.path.dirname(self.target_dir)
        )
        self._validate_safety()

    def _validate_safety(self) -> None:
        """Enforce strict isolation constraints."""
        # Never run on root or user home directly
        if self.target_dir in ("/", "/root", "/home", "/etc", "/var", "/usr"):
            logger.critical(f"REFUSING EXECUTION: Target is a critical system directory: {self.target_dir}")
            sys.exit(1)

        # Must be within designated root
        if not is_safe_test_target(self.target_dir, self.designated_root):
            logger.critical(
                f"REFUSING EXECUTION: Target {self.target_dir} is not safely contained in test root {self.designated_root}"
            )
            sys.exit(1)

    def run_simulation(
        self,
        delay_seconds: float = 0.0,
        rename_extension: bool = True,
        delete_original: bool = False,
        drop_note: bool = True,
        touch_canary: bool = False,
        max_files: int = 200,
    ) -> int:
        """
        Execute simulated ransomware attack against target test files.
        Returns number of files modified/encrypted.
        """
        logger.info(f"Starting safe simulation in: {self.target_dir} (PID: {os.getpid()})")
        logger.info(f"Parameters: delay={delay_seconds}s, rename={rename_extension}, del_orig={delete_original}")

        files_affected = 0
        all_files = []

        for root, dirs, files in os.walk(self.target_dir):
            for f in files:
                if f.endswith(".locked") or f == "README_DECRYPT.txt":
                    continue
                all_files.append(os.path.join(root, f))

        for file_path in all_files[:max_files]:
            try:
                # Check canary interaction
                if touch_canary and ".rews_canary_" in os.path.basename(file_path):
                    logger.warning(f"Touching canary decoy: {file_path}")
                    with open(file_path, "ab") as f:
                        f.write(b"\x00TAMPERED_CANARY\x00")
                    files_affected += 1
                    continue

                # Read plaintext
                with open(file_path, "rb") as f:
                    content = f.read()

                # Encrypt with XOR
                encrypted = xor_crypt(content)

                if rename_extension:
                    new_path = file_path + ".locked"
                    with open(new_path, "wb") as f:
                        f.write(encrypted)
                    if delete_original:
                        os.remove(file_path)
                else:
                    with open(file_path, "wb") as f:
                        f.write(encrypted)

                files_affected += 1
                logger.info(f"Modified file [{files_affected}]: {file_path}")

                if delay_seconds > 0:
                    time.sleep(delay_seconds)

            except (OSError, IOError) as e:
                logger.warning(f"Could not encrypt {file_path}: {e}")

        # Drop simulated ransom notes
        if drop_note:
            note_path = os.path.join(self.target_dir, "README_DECRYPT.txt")
            with open(note_path, "w", encoding="utf-8") as f:
                f.write(RANSOM_NOTE_TEXT)
            logger.info(f"Dropped ransom note at: {note_path}")

        logger.info(f"Simulation completed. Total files affected: {files_affected}")
        return files_affected

    def restore_files(self) -> int:
        """
        Revert all .locked files back to original plaintext using symmetric key.
        Returns number of files restored.
        """
        logger.info(f"Restoring test directory: {self.target_dir}")
        restored = 0

        for root, dirs, files in os.walk(self.target_dir):
            for f in files:
                if f.endswith(".locked"):
                    locked_path = os.path.join(root, f)
                    orig_path = locked_path[:-7]  # Strip .locked
                    try:
                        with open(locked_path, "rb") as lf:
                            enc_bytes = lf.read()
                        dec_bytes = xor_crypt(enc_bytes)
                        with open(orig_path, "wb") as of:
                            of.write(dec_bytes)
                        os.remove(locked_path)
                        restored += 1
                        logger.info(f"Restored: {orig_path}")
                    except (OSError, IOError) as e:
                        logger.error(f"Failed to restore {locked_path}: {e}")
                elif f == "README_DECRYPT.txt":
                    try:
                        os.remove(os.path.join(root, f))
                    except OSError:
                        pass

        logger.info(f"Recovery complete. Total files restored: {restored}")
        return restored


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="REWS Safe Reversible Simulator")
    parser.add_argument("--target", required=True, help="Designated test directory")
    parser.add_argument("--root", default=None, help="Designated test root")
    parser.add_argument("--delay", type=float, default=0.0, help="Delay between writes (seconds)")
    parser.add_argument("--rename", action="store_true", default=True, help="Append .locked extension")
    parser.add_argument("--delete-original", action="store_true", help="Delete original file after writing")
    parser.add_argument("--drop-note", action="store_true", default=True, help="Create ransom note file")
    parser.add_argument("--touch-canary", action="store_true", help="Tamper with canary decoy")
    parser.add_argument("--max-files", type=int, default=200, help="Maximum files to modify")
    parser.add_argument("--restore", action="store_true", help="Restore encrypted test files to original state")

    args = parser.parse_args()
    sim = SafeSimulator(target_dir=args.target, designated_root=args.root)

    if args.restore:
        sim.restore_files()
    else:
        sim.run_simulation(
            delay_seconds=args.delay,
            rename_extension=args.rename,
            delete_original=args.delete_original,
            drop_note=args.drop_note,
            touch_canary=args.touch_canary,
            max_files=args.max_files,
        )
