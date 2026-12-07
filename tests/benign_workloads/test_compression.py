"""
REWS - Benign Workload Test: Compression (SRS T5)
Verifies that archiving and compressing files does not trigger false positive suspension.
"""

import os
import tarfile
import tempfile
import time
from rews.tests.simulator.dummy_generator import populate_dummy_directory


def run_compression_workload(work_dir: str) -> str:
    """Populate files and compress with tar.gz."""
    source_dir = os.path.join(work_dir, "files_to_compress")
    populate_dummy_directory(source_dir, file_count=25)

    archive_path = os.path.join(work_dir, "benign_backup.tar.gz")
    with tarfile.open(archive_path, "w:gz") as tar:
        tar.add(source_dir, arcname=os.path.basename(source_dir))

    return archive_path


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        out = run_compression_workload(tmp)
        print(f"Benign compression succeeded: {out} ({os.path.getsize(out)} bytes)")
