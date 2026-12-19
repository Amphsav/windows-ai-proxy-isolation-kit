@echo off
rem VPN-Guard T-12-III IFEO wrapper.
rem
rem IFEO Debugger key on claude.exe prepends this wrapper to every CreateProcessW
rem for claude.exe basename. The wrapper is the IFEO "Debugger" that runs with
rem the original claude.exe command line passed as arguments. We:
rem   1. Run pre-launch-ip-guard.ps1 -Mode Block through its sibling in GuardDir.
rem   2. On exit 0, launch Claude via `explorer.exe shell:AppsFolder\...!App`.
rem      That MSIX activation path goes through PSM / IApplicationActivationManager
rem      and does NOT consult IFEO (MITRE T1546.012 + SnipEx 2024), so there is
rem      no loop back into this wrapper.
rem
rem Admin-protected: lives in the C:\ProgramData\VPN-Guard\ ACL-locked folder
rem (installer line ~375 sets Users:(RX) only, Admins:(F)); a non-admin user
rem cannot replace it.
rem
rem %* = the original claude.exe command line (positional args). We DO NOT pass
rem them to the MSIX activation URL - the Claude Desktop MSIX ignores them for
rem AppsFolder activation, and command-line claude.exe tokens like `--version`
rem are the CLI workflow (fnm shim claude.ps1), which AppLocker SCRIPT rule
rem denies separately.

setlocal

set "GUARD_SCRIPT=%~dp0pre-launch-ip-guard.ps1"
set "GUARD_LOG=C:\ProgramData\VPN-Guard\pre-launch-ip-guard.log"
set "GUARD_JSON=C:\ProgramData\VPN-Guard\pre-launch-ip-guard.json"
set "CLAUDE_APPSFOLDER=shell:AppsFolder\Claude_pzs8sxrjxfjjc!App"

if not exist "%GUARD_SCRIPT%" (
  echo [VPN-Guard] ERROR: pre-launch-ip-guard.ps1 not found next to IFEO wrapper.
  echo   Expected: %GUARD_SCRIPT%
  echo   Reinstall with: powershell.exe -File scripts\install.ps1 -ConfPath ... -ExpectedLoc US -HardBlockClaude
  pause
  exit /b 3
)

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%GUARD_SCRIPT%" -Mode Block -Quiet
set "GUARD_EXIT=%ERRORLEVEL%"

if not "%GUARD_EXIT%"=="0" (
  echo.
  echo [VPN-Guard] Pre-launch IP guard BLOCKED Claude launch (via IFEO wrapper).
  echo   Exit code: %GUARD_EXIT%  ^(2 = exit IP drift, 3 = tunnel down / precheck fail^)
  echo   Log:  %GUARD_LOG%
  echo   JSON: %GUARD_JSON%
  echo.
  echo Resolve the issue ^(toggle VPN, verify exit country^) and re-launch.
  pause
  exit /b %GUARD_EXIT%
)

rem MSIX activation via PSM - bypasses IFEO, does not loop back into this wrapper.
explorer.exe "%CLAUDE_APPSFOLDER%"
exit /b 0
