@echo off
net session >nul 2>&1
if not %errorlevel%==0 (
  powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\VPN-Guard\vpn-toggle.ps1" -Action Off
echo.
echo Exit code: %errorlevel%
pause
