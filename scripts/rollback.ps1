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
