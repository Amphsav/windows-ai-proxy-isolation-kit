@echo off
rem VPN-Guard pre-launch IP guard wrapper for Claude Code CLI.
rem Runs pre-launch-ip-guard.ps1 -Mode Block; only invokes `claude` on exit 0.
rem Non-Admin: the guard is a read-only probe and never changes system state.

setlocal

set "GUARD_SCRIPT=%~dp0pre-launch-ip-guard.ps1"
set "GUARD_LOG=C:\ProgramData\VPN-Guard\pre-launch-ip-guard.log"
set "GUARD_JSON=C:\ProgramData\VPN-Guard\pre-launch-ip-guard.json"
if "%CLAUDE_CLI_EXE%"=="" set "CLAUDE_CLI_EXE=claude"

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
  echo [VPN-Guard] Pre-launch IP guard BLOCKED Claude CLI launch.
  echo   Exit code: %GUARD_EXIT%  ^(2 = exit IP drift, 3 = tunnel down / precheck fail^)
  echo   Log:  %GUARD_LOG%
  echo   JSON: %GUARD_JSON%
  echo.
  echo Resolve the issue ^(toggle VPN, verify exit country^) and re-run this shortcut.
  pause
  exit /b %GUARD_EXIT%
)

rem Launch Claude CLI in a fresh cmd window so it has its own TTY.
rem Override with env CLAUDE_CLI_EXE if `claude` is not on PATH ^(e.g. fnm shim^).
start "Claude Code (Guarded)" cmd.exe /c "%CLAUDE_CLI_EXE%"
exit /b 0
