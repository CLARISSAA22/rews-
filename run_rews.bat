@echo off
setlocal
echo =====================================================================
echo          REWS - Starting Security Engine and Web Dashboard
echo =====================================================================
echo Opening REWS in WSL2 Ubuntu...
echo Dashboard will be available at: http://127.0.0.1:8080
echo.
wsl -d Ubuntu-24.04 -u root -- bash -c "cd /mnt/c/Users/Admin/OneDrive/Desktop/rews && python3 run.py all"
pause
