# VPN-Guard v2 emergency rollback.
# Order: flag, disable tasks, mutex, remove only VPN-Guard rules,
# uninstall the tunnel service if it exists, strip vpn-guard hosts markers.
# Does not delete manual_off.flag. Does not import a firewall policy.
# Does not set outbound Block. Does not stop PIA. Does not install a tunnel.

$ErrorActionPreference = 'Stop'
if (Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) {
    $PSNativeCommandUseErrorActionPreference = $false
}
. (Join-Path $PSScriptRoot 'VPNGuard-Common.ps1')

if ($MyInvocation.InvocationName -eq '.') { return }

# Step 0 (BEFORE Disable-GuardTasks and BEFORE mutex): always release IFEO local-browser launch-block
try { $ifeoOff = Disable-LocalBrowserLaunchBlock; Write-GuardLog 'vpn-toggle.log' ('ROLLBACK pre-mutex ' + $ifeoOff) } catch { }

# Step 0.5 T-12-III (R037): release hard-enforcement pre-launch IP guard if applied.
# Non-fatal: if remove-hardblock-policy.ps1 is missing (older install) or no policy was
# applied, we skip without failing the rollback. Idempotent: the remove script itself
# is a no-op when no state is present.
try {
    $removeHb = Join-Path $script:GuardDir 'remove-hardblock-policy.ps1'
    if (Test-Path -LiteralPath $removeHb -PathType Leaf) {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $removeHb -GuardDir $script:GuardDir 2>&1 | Out-Null
        Write-GuardLog 'vpn-toggle.log' ('ROLLBACK hardblock remove exit=' + $LASTEXITCODE)
    } else {
        Write-GuardLog 'vpn-toggle.log' 'ROLLBACK hardblock remove skipped: script missing'
    }
} catch {
    Write-GuardLog 'vpn-toggle.log' ('ROLLBACK hardblock remove error: ' + $_.Exception.Message)
}

Set-ManualOffFlag
Write-GuardLog 'vpn-toggle.log' 'ROLLBACK flag set'
$disabled = Disable-GuardTasks
Write-GuardLog 'vpn-toggle.log' ('ROLLBACK tasks-disabled=' + $disabled)

$mutex = Enter-GuardMutex
if ($null -eq $mutex) {
    Write-GuardLog 'vpn-toggle.log' 'ROLLBACK mutex timeout before firewall changes'
    Write-Output 'ROLLBACK stopped before firewall changes: mutex timeout. Flag remains.'
    exit 1
}
try {
    try { Stop-AiProcesses -IncludeChrome -ConfirmKill | Out-Null; Write-GuardLog 'vpn-toggle.log' ('ROLLBACK processes-killed exit=' + $script:LastGuardExit) } catch { }
    $removed = Invoke-RemoveGuardRules
    Write-GuardLog 'vpn-toggle.log' ('ROLLBACK rules-removed=' + $removed)
    $uninstall = Uninstall-AwgTunnelIfPresent
    Write-GuardLog 'vpn-toggle.log' ('ROLLBACK ' + $uninstall)
    $hostsRemoved = Clear-GuardHostsMarkers
    Write-GuardLog 'vpn-toggle.log' ('ROLLBACK hosts-lines=' + $hostsRemoved)
    Write-GuardLog 'vpn-toggle.log' 'ROLLBACK done flag kept'
    Write-Output 'ROLLBACK done. manual_off.flag kept. PIA was not stopped.'
} finally {
    Exit-GuardMutex $mutex
}
