@echo off
setlocal
echo =====================================================================
echo          REWS - RANSOMWARE EARLY-WARNING SYSTEM
echo            Manual Test & Simulation Walkthrough
echo =====================================================================
echo.
echo Executing inside WSL2 Ubuntu 24.04 (Root)...
echo.
wsl -d Ubuntu-24.04 -u root -- bash -c "cd /mnt/c/Users/Admin/OneDrive/Desktop/rews && python3 scripts/sample_test.py %*"
echo.
pause
