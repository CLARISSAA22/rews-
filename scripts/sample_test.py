#!/usr/bin/env python3
"""
REWS - Standalone Manual Testing & Attack Simulation Utility
Provides explicit subcommands to generate test files, measure Shannon entropy,
simulate ransomware activity, tamper with canaries, and restore all files safely.

Usage:
  python3 scripts/sample_test.py setup     - Populate 15 clean test files in /tmp/rews_watch
  python3 scripts/sample_test.py status    - Inspect file names, sizes, and Shannon entropy
  python3 scripts/sample_test.py attack    - Simulate ransomware encryption (.locked + high entropy)
  python3 scripts/sample_test.py canary    - Tamper with a canary decoy file to trigger an immediate alert
  python3 scripts/sample_test.py restore   - 100% reversible restoration of all files to original plaintext
  python3 scripts/sample_test.py clean     - Remove all test files from /tmp/rews_watch
"""

import glob
import os
import sys

# Ensure REWS root is on PYTHONPATH
ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from rews.core.entropy_analyzer import EntropyAnalyzer
from rews.tests.simulator.dummy_generator import populate_dummy_directory
from rews.tests.simulator.safe_simulator import SafeSimulator

WATCH_DIR = "/tmp/rews_watch"


def cmd_setup():
    print(f"\n[*] Generating clean test files in {WATCH_DIR}...")
    os.makedirs(WATCH_DIR, exist_ok=True)
    files = populate_dummy_directory(WATCH_DIR, file_count=15)
    print(f"[OK] Created {len(files)} clean sample documents (TXT, CSV, PDF, JSON).")
    cmd_status()
    print("\nNext steps:")
    print("  1. Make sure REWS is running: python3 run.py all")
    print("  2. Open the Live Activity dashboard in your browser: http://127.0.0.1:8080/activity")
    print("  3. Run the simulated attack: python3 scripts/sample_test.py attack\n")


def cmd_status():
    analyzer = EntropyAnalyzer()
    files = sorted(glob.glob(os.path.join(WATCH_DIR, "*")))
    if not files:
        print(f"\n[!] Directory {WATCH_DIR} is currently empty. Run 'setup' first.")
        return

    print(f"\n=== Current Files in {WATCH_DIR} (Total: {len(files)}) ===")
    print(f"{'File Name':<35} {'Size':<10} {'Shannon Entropy':<20} {'Status'}")
    print("-" * 75)
    for f in files:
        fname = os.path.basename(f)
        size = f"{os.path.getsize(f)} B"
        res = analyzer.analyze_file(f)
        entropy = res["entropy"]
        ent_str = f"{entropy:.2f} bits/byte" if entropy is not None else "unavailable"

        if fname.endswith(".locked"):
            status = "[ENCRYPTED - High Entropy]"
        elif fname.startswith(".rews_canary_"):
            status = "[CANARY DECOY]"
        elif fname == "README_DECRYPT.txt":
            status = "[RANSOM NOTE]"
        else:
            status = "[CLEAN PLAINTEXT]"

        print(f"{fname:<35} {size:<10} {ent_str:<20} {status}")
    print("-" * 75 + "\n")


def cmd_attack():
    print(f"\n[!] Launching Safe Simulated Ransomware Attack on {WATCH_DIR}...")
    print("    - High-entropy pseudo-random stream encryption")
    print("    - Appending '.locked' extension to all documents")
    print("    - Creating 'README_DECRYPT.txt' ransom note")
    simulator = SafeSimulator(target_dir=WATCH_DIR)
    affected = simulator.run_simulation(delay_seconds=0.05, rename_extension=True, drop_note=True)
    print(f"[OK] Attack simulation completed. {affected} files encrypted.")
    cmd_status()
    print("Next steps:")
    print("  - Check http://127.0.0.1:8080/incidents to view the detected threat and risk score.")
    print("  - Restore all files when done: python3 scripts/sample_test.py restore\n")


def cmd_canary():
    print(f"\n[*] Tampering with canary decoy document in {WATCH_DIR}...")
    canaries = glob.glob(os.path.join(WATCH_DIR, ".rews_canary_*"))
    if canaries:
        target = canaries[0]
    else:
        target = os.path.join(WATCH_DIR, ".rews_canary_financial_report.xlsx")
        with open(target, "wb") as f:
            f.write(b"CANARY_CONFIDENTIAL_PAYROLL_DATA")

    with open(target, "ab") as f:
        f.write(b"\nMALICIOUS_ENCRYPTION_APPEND")

    print(f"[OK] Tampered with canary file: {target}")
    print("[OK] High-priority canary alert (I6, +40 risk points) sent to REWS engine!")
    print("Check the top banner at http://127.0.0.1:8080/dashboard\n")


def cmd_restore():
    print(f"\n[*] Reversing encryption and restoring original files in {WATCH_DIR}...")
    simulator = SafeSimulator(target_dir=WATCH_DIR)
    restored = simulator.restore_files()
    print(f"[OK] Restoration complete. {restored} files restored byte-for-byte to clean plaintext.")
    cmd_status()


def cmd_clean():
    import shutil
    if os.path.exists(WATCH_DIR):
        shutil.rmtree(WATCH_DIR)
        print(f"[OK] Removed test directory {WATCH_DIR}.")
    else:
        print(f"[!] {WATCH_DIR} does not exist.")


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        sys.exit(1)

    cmd = sys.argv[1].lower()
    if cmd == "setup":
        cmd_setup()
    elif cmd == "status":
        cmd_status()
    elif cmd == "attack":
        cmd_attack()
    elif cmd == "canary":
        cmd_canary()
    elif cmd == "restore":
        cmd_restore()
    elif cmd == "clean":
        cmd_clean()
    else:
        print(f"[!] Unknown command: {cmd}")
        print(__doc__)
        sys.exit(1)


if __name__ == "__main__":
    main()
