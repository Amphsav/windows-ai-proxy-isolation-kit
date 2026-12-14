# VPN-Guard v2 button handler (v2-2026-12-14-final-safe).
# Only parameter: -Action On, Off, or BackupPIA (optional -SkipKillProcesses for automated self-test only).
# -On and -Off are intentionally not defined.
# NEVER sets DefaultOutboundAction=Block. Wi-Fi and Edge stay alive on Off and on failed On.

param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('On', 'Off', 'BackupPIA')]
    [string]$Action,
    [switch]$SkipKillProcesses
)

$ErrorActionPreference = 'Stop'
if (Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) {
    $PSNativeCommandUseErrorActionPreference = $false
}
. (Join-Path $PSScriptRoot 'VPNGuard-Common.ps1')

function Test-DirectWifiHealthy {
    $wifi = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and $_.Name -ne 'wg-tunnel' -and $_.Name -ne 'wgpia0' })
    $dns = Get-Service -Name 'Dnscache' -ErrorAction SilentlyContinue
    $nla = Get-Service -Name 'NlaSvc' -ErrorAction SilentlyContinue
    $outBlocked = $false
    foreach ($p in @('Domain', 'Private', 'Public')) {
        $prof = Get-NetFirewallProfile -Name $p -ErrorAction SilentlyContinue
        if ($prof -and ([string]$prof.DefaultOutboundAction -eq 'Block')) { $outBlocked = $true }
    }
    return [pscustomobject]@{
        WifiUp = ($wifi.Count -ge 1)
        DnsRunning = ($null -ne $dns -and $dns.Status -eq 'Running')
        NlaRunning = ($null -ne $nla -and $nla.Status -eq 'Running')
        OutboundBlocked = $outBlocked
    }
}

function Invoke-ToggleOn {
    Invoke-EnsureOutboundAllow | Out-Null
    Stop-PiaSoft
    if (-not (Test-AiBlockLockedToIp -ExpectedIp $script:TunnelIp)) {
        Invoke-LockAwgRules | Out-Null
    }
    try {
        $svc = Get-Service -Name $script:TunnelService -ErrorAction SilentlyContinue
        if ($null -eq $svc) { throw 'tunnel service missing' }
        if ($svc.Status -ne 'Running') {
            Start-AwgTunnelService
        }
    } catch {
        Set-ManualOffFlag
        $stopErr = ''
    try { Stop-AwgTunnelService } catch { $stopErr = $_.Exception.Message }
        Write-GuardLog 'vpn-toggle.log' ('ON start-failed tunnel-stopped wifi-alive err=' + $_.Exception.Message)
        Write-Output 'ON FAILED: tunnel stopped so Wi-Fi/Edge stay alive; AI+Chrome remain locked.'
        exit 1
    }
    $deadline = (Get-Date).AddSeconds(30)
    $confirmed = $false
    $lastPublic = 'loc= colo= kind='
    while ($true) {
        if (Test-TunnelIpAssigned) {
            $trace = Get-CfTrace
            $lastPublic = Format-TracePublic $trace
            if ($trace.Loc -eq 'US') {
                $confirmed = $true
                break
            }
        }
        if ((Get-Date) -ge $deadline) { break }
        Start-Sleep -Seconds 2
    }
    if (-not $confirmed) {
        Set-ManualOffFlag
        $stopErr = ''
    try { Stop-AwgTunnelService } catch { $stopErr = $_.Exception.Message }
        Write-GuardLog 'vpn-toggle.log' ('ON failed-safe ' + $lastPublic + ' tunnel-stopped wifi-alive')
        Write-Output ('ON NOT CONFIRMED (' + $lastPublic + '): tunnel stopped so Wi-Fi/Edge stay alive; AI+Chrome remain locked.')
        exit 1
    }
    Clear-DnsClientCache -ErrorAction SilentlyContinue
    Remove-ManualOffFlag
    Write-GuardLog 'vpn-toggle.log' ('ON confirmed ' + $lastPublic + ' hole=' + $script:TunnelIp)
    Write-Output ('OK: ' + $lastPublic + ' (AI+Chrome active through US tunnel)')
}

function Invoke-ToggleOff {
    Set-ManualOffFlag
    Invoke-EnsureOutboundAllow | Out-Null
    $killTag = 'skipped-by-test'
    if (-not $SkipKillProcesses) {
        Stop-AiProcesses -IncludeChrome -ConfirmKill | Out-Null
        $killTag = ('killed-exit=' + $script:LastGuardExit)
    }
    if (-not (Test-AiBlockLockedToIp -ExpectedIp $script:TunnelIp)) {
        Invoke-LockAwgRules | Out-Null
    }
    $stopErr = ''
    try { Stop-AwgTunnelService } catch { $stopErr = $_.Exception.Message }
    try { Stop-PiaSoft } catch { }
    Clear-DnsClientCache -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 800
    $health = Test-DirectWifiHealthy
    $status = ('direct-wifi=' + $health.WifiUp + ' dns=' + $health.DnsRunning + ' nla=' + $health.NlaRunning + ' outBlock=' + $health.OutboundBlocked)
    Write-GuardLog 'vpn-toggle.log' ('OFF confirmed ' + $killTag + ' ' + $status + ' ai-locked=' + $script:TunnelIp)
    if (-not [string]::IsNullOrWhiteSpace($stopErr) -or -not $health.WifiUp -or $health.OutboundBlocked) { Write-Output ('OFF WARN: ' + $status + ' stopErr=' + $stopErr); exit 1 }
    Write-Output ('OFF OK: Direct Wi-Fi alive (Edge/banks open), AI+Chrome locked. ' + $status)
}

function Invoke-ToggleBackup {
    Set-ManualOffFlag
    Invoke-EnsureOutboundAllow | Out-Null
    if (-not $SkipKillProcesses) {
        Stop-AiProcesses -IncludeChrome -ConfirmKill | Out-Null
    }
    $stopErr = ''
    try { Stop-AwgTunnelService } catch { $stopErr = $_.Exception.Message }
    Start-PiaSoft
    $deadline = (Get-Date).AddSeconds(45)
    $allow = $null
    while ($true) {
        $allow = Get-Wgpia0Ipv4
        if (-not [string]::IsNullOrWhiteSpace($allow)) { break }
        if ((Get-Date) -ge $deadline) { break }
        Start-Sleep -Seconds 2
    }
    if ([string]::IsNullOrWhiteSpace($allow)) {
        Write-GuardLog 'vpn-toggle.log' 'BACKUP failed wgpia0-down'
        Write-Output 'BACKUP FAILED: wgpia0 did not come up. AI+Chrome remain locked.'
        exit 1
    }
    $trace = Get-CfTrace
    $public = Format-TracePublic $trace
    if ($trace.Loc -ne 'US') {
        try { Stop-PiaSoft } catch { }
        Write-GuardLog 'vpn-toggle.log' ('BACKUP refused ' + $public)
        Write-Output ('BACKUP REFUSED: unsafe exit ' + $public)
        exit 2
    }
    $mode = Get-AddressMode
    $applied = Invoke-ApplyAiBlock -AllowIp $allow -Mode $mode
    Write-GuardLog 'vpn-toggle.log' ('BACKUP confirmed ' + $public + ' ' + $applied)
    Write-Output ('BACKUP OK (PIA): ' + $public)
}

if ($MyInvocation.InvocationName -eq '.') { return }

if (-not (Test-GuardArmed)) {
    Write-GuardLog 'vpn-toggle.log' ('REFUSED action=' + $Action + ' reason=phase4-not-armed')
    Write-Output 'REFUSED: phase 4 is not armed. No rules or processes were changed.'
    exit 2
}

$mutex = Enter-GuardMutex
if ($null -eq $mutex) {
    Write-GuardLog 'vpn-toggle.log' ('REFUSED action=' + $Action + ' reason=mutex-timeout')
    Write-Output 'REFUSED: mutex timeout'
    exit 1
}
try {
    if ($Action -eq 'On') { Invoke-ToggleOn }
    elseif ($Action -eq 'Off') { Invoke-ToggleOff }
    elseif ($Action -eq 'BackupPIA') { Invoke-ToggleBackup }
} finally {
    Exit-GuardMutex $mutex
}