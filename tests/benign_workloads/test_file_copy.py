"""
REWS - Benign Workload Test: Bulk Copy (SRS T6)
Verifies that legitimate file duplication or backup does not cause false suspension.
"""

import os
import shutil
import tempfile
from rews.tests.simulator.dummy_generator import populate_dummy_directory


def run_file_copy_workload(work_dir: str) -> int:
    source_dir = os.path.join(work_dir, "original_files")
    dest_dir = os.path.join(work_dir, "copied_files")
    files = populate_dummy_directory(source_dir, file_count=30)

    os.makedirs(dest_dir, exist_ok=True)
    copied = 0
    for f in files:
        dest_file = os.path.join(dest_dir, os.path.basename(f))
        shutil.copy2(f, dest_file)
        copied += 1
    return copied


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        c = run_file_copy_workload(tmp)
        print(f"Benign copy succeeded: {c} files copied.")
