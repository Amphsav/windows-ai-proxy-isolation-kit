@echo off
rem VPN-Guard pre-launch IP guard wrapper for Claude Desktop (MSIX).
rem Runs pre-launch-ip-guard.ps1 -Mode Block; only invokes Claude Desktop on exit 0.
rem Uses the registered `claude:` URI handler. If that is missing a fallback
rem AppsFolder path is attempted.
rem Non-Admin: the guard is a read-only probe and never changes system state.

setlocal

set "GUARD_SCRIPT=%~dp0pre-launch-ip-guard.ps1"
set "GUARD_LOG=C:\ProgramData\VPN-Guard\pre-launch-ip-guard.log"
set "GUARD_JSON=C:\ProgramData\VPN-Guard\pre-launch-ip-guard.json"
set "CLAUDE_URI=claude:"
set "CLAUDE_APPSFOLDER_FALLBACK=shell:AppsFolder\Claude_pzs8sxrjxfjjc!App"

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

rem Primary: invoke the Claude Desktop URI handler (HKCR\claude registered by MSIX install).
start "" "%CLAUDE_URI%"
if %ERRORLEVEL%==0 exit /b 0

rem Fallback: launch directly via AppsFolder (works when URI handler is missing).
explorer.exe "%CLAUDE_APPSFOLDER_FALLBACK%"
exit /b 0
