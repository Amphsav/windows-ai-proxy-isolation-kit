@echo off
rem VPN-Guard pre-launch IP guard wrapper for Claude Desktop (MSIX).
rem Runs pre-launch-ip-guard.ps1 -Mode Block; only invokes Claude Desktop on exit 0.
rem Primary launch uses `explorer.exe shell:AppsFolder\Claude_pzs8sxrjxfjjc!App`
rem which goes through PSM / IApplicationActivationManager and does NOT consult
rem IFEO (verified MITRE T1546.012). This matters when install.ps1 -HardBlockClaude
rem has been applied: an IFEO Debugger on claude.exe would otherwise loop back
rem into this wrapper. Fallback is the registered `claude:` URI handler (R033).
rem Non-Admin: the guard is a read-only probe and never changes system state.

setlocal

set "GUARD_SCRIPT=%~dp0pre-launch-ip-guard.ps1"
set "GUARD_LOG=C:\ProgramData\VPN-Guard\pre-launch-ip-guard.log"
set "GUARD_JSON=C:\ProgramData\VPN-Guard\pre-launch-ip-guard.json"
set "CLAUDE_APPSFOLDER=shell:AppsFolder\Claude_pzs8sxrjxfjjc!App"
set "CLAUDE_URI_FALLBACK=claude:"

if not exist "%GUARD_SCRIPT%" (
  echo [VPN-Guard] ERROR: pre-launch-ip-guard.ps1 not found next to this wrapper.
  echo   Expected: %GUARD_SCRIPT%
  echo   Reinstall with: powershell.exe -File scripts\install.ps1 -ConfPath ... -ExpectedLoc US
  pause
  exit /b 3
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%GUARD_SCRIPT%" -Mode Block -Quiet
set "GUARD_EXIT=%ERRORLEVEL%"

if not "%GUARD_EXIT%"=="0" (
  echo.
  echo [VPN-Guard] Pre-launch IP guard BLOCKED Claude Desktop launch.
  echo   Exit code: %GUARD_EXIT%  ^(2 = exit IP drift, 3 = tunnel down / precheck fail^)
  echo   Log:  %GUARD_LOG%
  echo   JSON: %GUARD_JSON%
  echo.
  echo Resolve the issue ^(toggle VPN, verify exit country^) and re-run this shortcut.
  pause
  exit /b %GUARD_EXIT%
)

rem Primary: MSIX activation via explorer.exe (PSM path, bypasses IFEO Debugger).
explorer.exe "%CLAUDE_APPSFOLDER%"
if %ERRORLEVEL%==0 exit /b 0

rem Fallback: registered `claude:` URI handler. May resolve to CreateProcessW claude.exe
rem under IFEO; acceptable when -HardBlockClaude is not applied, or if MSIX activation
rem URI is broken by a Store policy / managed-config restriction.
start "" "%CLAUDE_URI_FALLBACK%"
exit /b 0
