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
  echo.
  pause
  exit /b 2
)
set "VPNGUARD_ELEVATED=1"
set "VPNGUARD_SELF=%~f0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "try { Start-Process -FilePath $env:VPNGUARD_SELF -Verb RunAs -ErrorAction Stop } catch { Write-Host ('ELEVATION FAILED: ' + $_.Exception.Message); Read-Host 'Press Enter to close' | Out-Null; exit 2 }"
exit /b %errorlevel%

:ELEVATED
set "SCRIPT="
if exist "%~dp0scripts\emergency-restore-internet.ps1" set "SCRIPT=%~dp0scripts\emergency-restore-internet.ps1"
if not defined SCRIPT if exist "%~dp0..\scripts\emergency-restore-internet.ps1" set "SCRIPT=%~dp0..\scripts\emergency-restore-internet.ps1"
if not defined SCRIPT if exist "%~dp0emergency-restore-internet.ps1" set "SCRIPT=%~dp0emergency-restore-internet.ps1"
if not defined SCRIPT if exist "%~dp0..\emergency-restore-internet.ps1" set "SCRIPT=%~dp0..\emergency-restore-internet.ps1"
if not defined SCRIPT if exist "C:\ProgramData\VPN-Guard\emergency-restore-internet.ps1" set "SCRIPT=C:\ProgramData\VPN-Guard\emergency-restore-internet.ps1"

if not defined SCRIPT (
  echo ERROR: emergency-restore-internet.ps1 not found.
  echo Copy the full kit folder, or run from C:\ProgramData\VPN-Guard\.
  echo.
  pause
  exit /b 1
)

echo Running: "%SCRIPT%"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT%"
set "RC=%errorlevel%"
echo.
echo Exit code: %RC%
pause
exit /b %RC%
