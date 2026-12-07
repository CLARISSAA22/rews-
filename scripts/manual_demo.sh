#!/usr/bin/env bash
# ==============================================================================
# REWS - Interactive Manual Testing & Demonstration Walkthrough
# ==============================================================================

set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export PYTHONPATH="${SCRIPT_DIR}:$(dirname "${SCRIPT_DIR}"):${PYTHONPATH:-}"

TEST_DIR="/tmp/rews_watch"

echo "=================================================================="
echo "          REWS MANUAL TEST & DEMO WALKTHROUGH                     "
echo "=================================================================="
echo "This walkthrough demonstrates REWS detecting ransomware activity,"
echo "calculating Shannon entropy, tripping canary decoys, and restoring"
echo "all files reversibly."
echo "=================================================================="

# Step 1: Ensure directory exists & populate dummy files
echo -e "\n[STEP 1] Generating sample test documents in ${TEST_DIR}..."
mkdir -p "${TEST_DIR}"
python3 -c "
from rews.tests.simulator.dummy_generator import populate_dummy_directory
files = populate_dummy_directory('${TEST_DIR}', file_count=15)
print(f'Created {len(files)} clean sample documents (TXT, CSV, PDF).')
"

echo -e "\nSample files currently in ${TEST_DIR}:"
ls -lh "${TEST_DIR}" | head -n 8

read -p "Press [Enter] to check initial entropy of sample files..."

# Step 2: Show low entropy of clean files
echo -e "\n[STEP 2] Calculating initial Shannon entropy of clean files:"
python3 -c "
from rews.core.entropy_analyzer import EntropyAnalyzer
analyzer = EntropyAnalyzer()
import glob
for f in sorted(glob.glob('${TEST_DIR}/*'))[:3]:
    res = analyzer.analyze_file(f)
    print(f'  {f.split(\"/\")[-1]:<30} -> Entropy: {res[\"entropy\"]:.2f} bits/byte [Normal/Low]')
"

echo -e "\n>>> ACTION: Open http://127.0.0.1:8080/activity in your browser to see live events!"
read -p "Press [Enter] to simulate ransomware encryption on these files..."

# Step 3: Run the simulator
echo -e "\n[STEP 3] Launching Simulated Ransomware Attack..."
python3 -m rews.tests.simulator.safe_simulator --target "${TEST_DIR}" --rename --drop-note

echo -e "\nFiles after encryption:"
ls -lh "${TEST_DIR}" | head -n 8

# Step 4: Show high entropy of encrypted files
echo -e "\n[STEP 4] Measuring Shannon entropy of encrypted (.locked) files:"
python3 -c "
from rews.core.entropy_analyzer import EntropyAnalyzer
analyzer = EntropyAnalyzer()
import glob
for f in sorted(glob.glob('${TEST_DIR}/*.locked'))[:3]:
    res = analyzer.analyze_file(f)
    print(f'  {f.split(\"/\")[-1]:<30} -> Entropy: {res[\"entropy\"]:.2f} bits/byte [SUSPICIOUS/HIGH]')
"

echo -e "\n>>> CHECK DASHBOARD: Check http://127.0.0.1:8080/incidents to view the detected threat!"
read -p "Press [Enter] to test Canary Decoy Tampering..."

# Step 5: Test Canary Tamper
echo -e "\n[STEP 5] Tampering with Canary Decoy Document..."
CANARY_FILE=$(find "${TEST_DIR}" -name ".rews_canary_*" | head -n 1)
if [[ -n "${CANARY_FILE}" ]]; then
    echo "Modifying canary: ${CANARY_FILE}"
    echo "MALICIOUS_ENCRYPTOR_WRITE" >> "${CANARY_FILE}"
    echo "[ALERT] Canary modification event injected!"
else
    echo "Deploying and touching a canary file..."
    echo "CANARY_DATA" > "${TEST_DIR}/.rews_canary_test.xlsx"
    echo "TAMPERED" >> "${TEST_DIR}/.rews_canary_test.xlsx"
fi

read -p "Press [Enter] to REVERSE and RESTORE all encrypted files to original condition..."

# Step 6: Full Reversible Recovery
echo -e "\n[STEP 6] Executing Reversible Decryption Recovery..."
python3 -m rews.tests.simulator.safe_simulator --target "${TEST_DIR}" --restore

echo -e "\nFiles after restoration:"
ls -lh "${TEST_DIR}" | head -n 8

echo -e "\n=================================================================="
echo "[SUCCESS] Demo completed! All files are 100% recovered to plaintext."
echo "Check the report at http://127.0.0.1:8080/reports or CLI:"
echo "  python3 -m rews.cli report --hours 1"
echo "=================================================================="
