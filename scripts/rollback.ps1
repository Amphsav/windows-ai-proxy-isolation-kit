# VPN-Guard v2.4 emergency rollback.
# Order: flag, disable tasks, short mutex (never abort on timeout), remove only VPN-Guard rules,
# stop tunnel + start=demand, uninstall the tunnel service if it exists, strip vpn-guard hosts markers.
# Does not delete manual_off.flag. Does not import a firewall policy.
# Does not set outbound Block. Does not stop PIA. Does not install a tunnel.

param(
    [switch]$ResetDns
)

$ErrorActionPreference = 'Stop'
if (Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) {
    $PSNativeCommandUseErrorActionPreference = $false
}
. (Join-Path $PSScriptRoot 'VPNGuard-Common.ps1')

if ($MyInvocation.InvocationName -eq '.') { return }

function Stop-HungVpnGuardWorkers {
    $needles = @('vpn-watchdog.ps1', 'vpn-toggle.ps1', 'firewall-policy.ps1', 'install.ps1')
    $procs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
    $killed = 0
    foreach ($proc in $procs) {
        try {
            $leaf = ([string]$proc.Name).ToLowerInvariant()
            if (($leaf -ne 'powershell.exe') -and ($leaf -ne 'pwsh.exe')) { continue }
            if ([int]$proc.ProcessId -eq $PID) { continue }
            $cl = [string]$proc.CommandLine
            if ([string]::IsNullOrWhiteSpace($cl)) { continue }
            $hit = $false
            foreach ($n in $needles) {
                if ($cl.IndexOf($n, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $hit = $true; break }
            }
            if (-not $hit) { continue }
            Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
            $killed++
        } catch { }
    }
    return $killed
}

function Reset-PhysicalNicDnsDhcp {
    $virtualRe = 'WireGuard|Amnezia|Wintun|TAP|Hyper-V|vEthernet|WSL|Loopback|Bluetooth|VMware|VirtualBox|sing-box|wgpia|Tailscale|ZeroTier|NordLynx|Proton|OpenVPN'
    $nics = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object {
        ($_.Name -notmatch $virtualRe) -and ($_.InterfaceDescription -notmatch $virtualRe)
    })
    $n = 0
    foreach ($nic in $nics) {
        try {
            Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue
            $n++
        } catch { }
    }
    try { Clear-DnsClientCache -ErrorAction SilentlyContinue } catch { }
    try { & ipconfig.exe /flushdns | Out-Null } catch { }
    return $n
}

# Step 0 (BEFORE Disable-GuardTasks and BEFORE mutex): always release IFEO local-browser launch-block
try { $ifeoOff = Disable-LocalBrowserLaunchBlock; Write-GuardLog 'vpn-toggle.log' ('ROLLBACK pre-mutex ' + $ifeoOff) } catch { }
Set-ManualOffFlag
Write-GuardLog 'vpn-toggle.log' 'ROLLBACK flag set'
$disabled = Disable-GuardTasks
foreach ($t in @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like '*VPN-Guard*' })) {
    try { Stop-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue } catch { }
}
Write-GuardLog 'vpn-toggle.log' ('ROLLBACK tasks-disabled=' + $disabled)

$mutex = Enter-GuardMutex -TimeoutMs 5000
if ($null -eq $mutex) {
    Write-GuardLog 'vpn-toggle.log' 'ROLLBACK mutex timeout - killing hung VPN-Guard workers and proceeding'
    try {
        $killed = Stop-HungVpnGuardWorkers
        Write-GuardLog 'vpn-toggle.log' ('ROLLBACK hung-workers-killed=' + $killed)
    } catch { }
    $mutex = Enter-GuardMutex -TimeoutMs 2000
    if ($null -eq $mutex) {
        Write-GuardLog 'vpn-toggle.log' 'ROLLBACK mutex still busy - proceeding without mutex'
    }
}
try {
    try { Invoke-EnsureOutboundAllow | Out-Null } catch { }
    try { Stop-AiProcesses -IncludeChrome -ConfirmKill | Out-Null; Write-GuardLog 'vpn-toggle.log' ('ROLLBACK processes-killed exit=' + $script:LastGuardExit) } catch { }
    $removed = Invoke-RemoveGuardRules
    Write-GuardLog 'vpn-toggle.log' ('ROLLBACK rules-removed=' + $removed)
    try { Stop-AwgTunnelService -DisableStartup } catch { }
    $uninstall = Uninstall-AwgTunnelIfPresent
    Write-GuardLog 'vpn-toggle.log' ('ROLLBACK ' + $uninstall)
    $hostsRemoved = Clear-GuardHostsMarkers
    Write-GuardLog 'vpn-toggle.log' ('ROLLBACK hosts-lines=' + $hostsRemoved)
    try {
        $readyPath = Join-Path $script:GuardDir 'phase4.ready'
        if (Test-Path -LiteralPath $readyPath) {
            Remove-Item -LiteralPath $readyPath -Force -ErrorAction SilentlyContinue
            Write-GuardLog 'vpn-toggle.log' 'ROLLBACK phase4.ready removed'
        }
    } catch { }
    if ($ResetDns) {
        try {
            $dnsN = Reset-PhysicalNicDnsDhcp
            Write-GuardLog 'vpn-toggle.log' ('ROLLBACK dns-dhcp-nics=' + $dnsN)
        } catch { }
    }
    Write-GuardLog 'vpn-toggle.log' 'ROLLBACK done flag kept'
    Write-Output 'ROLLBACK done. manual_off.flag kept. PIA was not stopped. Wi-Fi was kept alive.'
} finally {
    if ($null -ne $mutex) { Exit-GuardMutex $mutex }
}
