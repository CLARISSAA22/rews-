@echo off
setlocal
echo =====================================================================
echo          REWS - Running Full Automated Test Suite (WSL)
echo =====================================================================
echo.
wsl -d Ubuntu-24.04 -u root -- bash -c "cd /mnt/c/Users/Admin/OneDrive/Desktop/rews && pytest -v"
echo.
pause
