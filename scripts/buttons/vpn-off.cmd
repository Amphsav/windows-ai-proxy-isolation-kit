@echo off
setlocal
rem Token-based Admin check (does not depend on LanmanServer service)
whoami /groups 2>nul | findstr /i "S-1-5-32-544" >nul 2>&1
if %errorlevel%==0 (
  fltmc >nul 2>&1
  if %errorlevel%==0 goto :ELEVATED
)
if "%VPNGUARD_ELEVATED%"=="1" (
  echo ERROR: Administrator elevation was declined or unavailable.
  echo Right-click this file and choose "Run as administrator".
  pause
  exit /b 2
)
set "VPNGUARD_ELEVATED=1"
set "VPNGUARD_SELF=%~f0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "try { Start-Process -FilePath $env:VPNGUARD_SELF -Verb RunAs -ErrorAction Stop } catch { exit 2 }"
exit /b %errorlevel%

:ELEVATED
set "SCRIPT="
if exist "%~dp0vpn-toggle.ps1" set "SCRIPT=%~dp0vpn-toggle.ps1"
if not defined SCRIPT if exist "%~dp0..\vpn-toggle.ps1" set "SCRIPT=%~dp0..\vpn-toggle.ps1"
if not defined SCRIPT if exist "C:\ProgramData\VPN-Guard\vpn-toggle.ps1" set "SCRIPT=C:\ProgramData\VPN-Guard\vpn-toggle.ps1"
if not defined SCRIPT (
  echo ERROR: vpn-toggle.ps1 not found.
  pause
  exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%" -Action Off
echo.
echo Exit code: %errorlevel%
pause
