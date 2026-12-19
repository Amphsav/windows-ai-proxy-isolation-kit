# VPN-Guard v2.4 T-12-III: MSIX-Rebuild task dispatcher.
#
# Called by Scheduled Task VPN-Guard-MSIX-Rebuild (register-tasks.ps1) on any
# AppXDeploymentServer/Operational event (IDs 400/603/854/855/9644). Chains:
#   1. firewall-policy.ps1 -Action LockTunnel  (R018 T-37: rebuild per-exe WFP
#      rules so the new MSIX path is covered.)
#   2. apply-hardblock-policy.ps1 -Mode Refresh (R037 T-12-III: re-apply IFEO
#      and AppLocker SCRIPT rule if hard-block was ever applied on this host.)
#
# The hard-block step is skipped (not an error) when hard-block was never
# applied - Refresh checks hardblock-report.json / wrapper presence and
# returns 0 noop. Non-fatal chaining: each step's exit code is captured and
# logged; final exit code = max of the two (0 if both ok, non-zero on fail).

#Requires -Version 5.1

$ErrorActionPreference = 'Continue'
if (Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) {
    $PSNativeCommandUseErrorActionPreference = $false
}

$ScriptDir = Split-Path -Parent -Path $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($ScriptDir)) { $ScriptDir = (Get-Location).Path }

$programData = [string]$env:ProgramData
if ([string]::IsNullOrWhiteSpace($programData)) { $programData = 'C:\ProgramData' }
$guardDir = Join-Path $programData 'VPN-Guard'
$logPath  = Join-Path $guardDir 'pre-launch-ip-guard.log'

function Write-DispatcherLog {
    param([string]$Line)
    $ts = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    try {
        if (-not (Test-Path -LiteralPath $guardDir)) { New-Item -ItemType Directory -Path $guardDir -Force | Out-Null }
        Add-Content -LiteralPath $logPath -Value ("[$ts] msix-rebuild: $Line") -Encoding UTF8 -ErrorAction Stop
    } catch { }
}

$fw = Join-Path $ScriptDir 'firewall-policy.ps1'
$hb = Join-Path $ScriptDir 'apply-hardblock-policy.ps1'

$fwExit = 0
$hbExit = 0

if (Test-Path -LiteralPath $fw -PathType Leaf) {
    try {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $fw -Action LockTunnel
        $fwExit = $LASTEXITCODE
    } catch { $fwExit = 1 }
    Write-DispatcherLog ('firewall-policy LockTunnel exit=' + $fwExit)
} else {
    $fwExit = 2
    Write-DispatcherLog ('firewall-policy.ps1 missing at ' + $fw)
}

if (Test-Path -LiteralPath $hb -PathType Leaf) {
    try {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $hb -Mode Refresh -GuardDir $guardDir
        $hbExit = $LASTEXITCODE
    } catch { $hbExit = 1 }
    Write-DispatcherLog ('apply-hardblock Refresh exit=' + $hbExit)
} else {
    Write-DispatcherLog ('apply-hardblock-policy.ps1 missing at ' + $hb + ' (ok if hard-block never applied)')
}

$overall = if ($fwExit -gt $hbExit) { $fwExit } else { $hbExit }
Write-DispatcherLog ('dispatcher done fw=' + $fwExit + ' hb=' + $hbExit + ' overall=' + $overall)
exit $overall
