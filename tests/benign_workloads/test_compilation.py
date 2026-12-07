"""
REWS - Benign Workload Test: Build & Compilation (SRS T7)
Verifies that compiler builds do not trigger false positive ransomware alerts.
"""

import compileall
import os
import tempfile


def run_compilation_workload(work_dir: str) -> bool:
    """Generate sample Python source scripts and compile to .pyc."""
    src_dir = os.path.join(work_dir, "build_project")
    os.makedirs(src_dir, exist_ok=True)

    for i in range(20):
        code = f"""
def compute_{i}(val):
    return val * {i} + 42

if __name__ == '__main__':
    print(compute_{i}(10))
"""
        with open(os.path.join(src_dir, f"module_{i}.py"), "w") as f:
            f.write(code)

    # Compile all
    success = compileall.compile_dir(src_dir, quiet=1)
    return bool(success)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        res = run_compilation_workload(tmp)
        print(f"Benign compilation completed with status: {res}")
