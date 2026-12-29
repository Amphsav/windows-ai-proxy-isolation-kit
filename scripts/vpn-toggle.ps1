# VPN-Guard v2.5.1 button handler (config-driven, v2.5.1-zero-brick).
# Only parameter: -Action On, Off, or BackupPIA (optional -SkipKillProcesses for automated self-test only).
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
    $wifi = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Up' -and $_.Name -ne $script:TunnelAdapter -and $_.Name -ne 'wgpia0' })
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
    Clear-WatchdogStateFiles
    if (-not $SkipKillProcesses) {
        Stop-LocalOnlyBrowsers
    }
    if ($script:BackupPiaEnabled -or (Test-Path -LiteralPath $script:Piactl)) {
        Stop-PiaSoft
    }
    if ((-not (Test-AiBlockLockedToIp -ExpectedIp $script:TunnelIp)) -or (-not (Test-AnthropicCidrLockedToIp -ExpectedIp $script:TunnelIp))) {
        Invoke-LockAwgRules | Out-Null
    }
    Invoke-ApplyLocalOnlyBlock -TunnelIp $script:TunnelIp | Out-Null
    Enable-LocalBrowserLaunchBlock | Out-Null
    $restartedOnce = $false
    try {
        $svc = Get-Service -Name $script:TunnelService -ErrorAction SilentlyContinue
        if ($null -eq $svc) { throw ('tunnel service missing: ' + $script:TunnelService) }
        if ($svc.Status -ne 'Running') {
            Start-AwgTunnelService
        } else {
            $hsAge = Get-HandshakeAgeSeconds
            if (($null -eq $hsAge) -or ($hsAge -gt 150)) {
                Restart-AwgTunnelService
                $restartedOnce = $true
                Write-GuardLog 'vpn-toggle.log' 'ON stale-tunnel-restarted-upfront'
            }
        }
    } catch {
        Set-ManualOffFlag
        try { Disable-LocalBrowserLaunchBlock | Out-Null } catch { }
        try { Stop-AwgTunnelService -DisableStartup } catch { }
        Write-GuardLog 'vpn-toggle.log' ('ON start-failed tunnel-stopped wifi-alive err=' + $_.Exception.Message)
        Write-Output 'ON FAILED: tunnel stopped so Wi-Fi/Edge stay alive; AI+Chrome remain locked.'
        exit 1
    }
    $deadline = (Get-Date).AddSeconds(30)
    $loopStart = Get-Date
    $confirmed = $false
    $lastPublic = 'loc= colo= kind='
    while ($true) {
        if ((((Get-Date) - $loopStart).TotalSeconds -ge 8) -and (-not $restartedOnce)) {
            try {
                Restart-AwgTunnelService
                $restartedOnce = $true
                $deadline = (Get-Date).AddSeconds(25)
                Write-GuardLog 'vpn-toggle.log' 'ON stale-tunnel-restarted'
            } catch {
                $restartedOnce = $true
                Write-GuardLog 'vpn-toggle.log' ('ON stale-tunnel-restart-err=' + $_.Exception.Message)
            }
        }
        if (Test-TunnelIpAssigned) {
            $trace = Get-CfTrace
            $lastPublic = Format-TracePublic $trace
            if ($trace.Loc -eq $script:ExpectedLoc) {
                $confirmed = $true
                break
            }
        }
        if ((Get-Date) -ge $deadline) { break }
        Start-Sleep -Seconds 2
    }
    if (-not $confirmed) {
        Set-ManualOffFlag
        try { Disable-LocalBrowserLaunchBlock | Out-Null } catch { }
        try { Stop-AwgTunnelService -DisableStartup } catch { }
        Write-GuardLog 'vpn-toggle.log' ('ON failed-safe ' + $lastPublic + ' expected=' + $script:ExpectedLoc + ' tunnel-stopped wifi-alive')
        Write-Output ('ON NOT CONFIRMED (' + $lastPublic + ', expected loc=' + $script:ExpectedLoc + '): tunnel stopped so Wi-Fi/Edge stay alive; AI+Chrome remain locked.')
        exit 1
    }
    Clear-DnsClientCache -ErrorAction SilentlyContinue
    Remove-ManualOffFlag
    Set-LocalLaunchBlockFlag
    Clear-WatchdogStateFiles
    Write-GuardLog 'vpn-toggle.log' ('ON confirmed ' + $lastPublic + ' hole=' + $script:TunnelIp)
    Write-Output ('OK: ' + $lastPublic + ' (AI+Chrome active through ' + $script:ExpectedLoc + ' tunnel)')
}

function Invoke-ToggleOff {
    try { Disable-LocalBrowserLaunchBlock | Out-Null } catch { }
    Set-ManualOffFlag
    Invoke-EnsureOutboundAllow | Out-Null
    Clear-WatchdogStateFiles
    $killTag = 'skipped-by-test'
    if (-not $SkipKillProcesses) {
        Stop-AiProcesses -IncludeChrome -ConfirmKill | Out-Null
        $killTag = ('killed-exit=' + $script:LastGuardExit)
    }
    if ((-not (Test-AiBlockLockedToIp -ExpectedIp $script:TunnelIp)) -or (-not (Test-AnthropicCidrLockedToIp -ExpectedIp $script:TunnelIp))) {
        Invoke-LockAwgRules | Out-Null
    }
    $stopErr = ''
    # Enforce manual-off at SCM layer (disabled + cleared failure actions) so reboot cannot resurrect the tunnel.
    try { Stop-AwgTunnelService -DisableStartup } catch { $stopErr = $_.Exception.Message }
    try { Stop-PiaSoft } catch { }
    Clear-DnsClientCache -ErrorAction SilentlyContinue
    Start-Sleep -Milliseconds 800
    $health = Test-DirectWifiHealthy
    $status = ('direct-wifi=' + $health.WifiUp + ' dns=' + $health.DnsRunning + ' nla=' + $health.NlaRunning + ' outBlock=' + $health.OutboundBlocked)
    Write-GuardLog 'vpn-toggle.log' ('OFF confirmed ' + $killTag + ' ' + $status + ' ai-locked=' + $script:TunnelIp)
    if (-not [string]::IsNullOrWhiteSpace($stopErr) -or -not $health.WifiUp -or $health.OutboundBlocked) {
        Write-Output ('OFF WARN: ' + $status + ' stopErr=' + $stopErr)
        exit 1
    }
    Write-Output ('OFF OK: Direct Wi-Fi alive (Edge/local sites open), AI+Chrome locked. ' + $status)
}

function Invoke-ToggleBackup {
    if (-not (Test-Path -LiteralPath $script:Piactl)) {
        Write-Output 'BACKUP REFUSED: Private Internet Access (piactl.exe) is not installed.'
        exit 2
    }
    Set-ManualOffFlag
    Invoke-EnsureOutboundAllow | Out-Null
    Clear-WatchdogStateFiles
    if (-not $SkipKillProcesses) {
        Stop-AiProcesses -IncludeChrome -ConfirmKill | Out-Null
    }
    try { Stop-AwgTunnelService -DisableStartup } catch { }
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
    # T-28: BACKUP probes the PIA tunnel exit; bind curl to wgpia0, not main TunnelIp.
    $trace = Get-CfTrace -BindIp $allow
    $public = Format-TracePublic $trace
    if ($trace.Loc -ne $script:ExpectedLoc) {
        try { Stop-PiaSoft } catch { }
        Write-GuardLog 'vpn-toggle.log' ('BACKUP refused ' + $public + ' expected=' + $script:ExpectedLoc)
        Write-Output ('BACKUP REFUSED: unsafe exit ' + $public + ' (expected loc=' + $script:ExpectedLoc + ')')
        exit 2
    }
    $mode = Get-AddressMode
    $applied = Invoke-ApplyAiBlock -AllowIp $allow -Mode $mode
    try {
        $cidrApplied = Invoke-ApplyAnthropicCidrBlock -AllowIp $allow
    } catch {
        Write-GuardLog 'vpn-toggle.log' ('BACKUP failed anthropic-cidr err=' + $_.Exception.Message)
        Write-Output ('BACKUP FAILED: Anthropic-CIDR update failed (' + $_.Exception.Message + ').')
        exit 1
    }
    Invoke-ApplyLocalOnlyBlock -TunnelIp $allow | Out-Null
    Enable-LocalBrowserLaunchBlock | Out-Null
    Set-LocalLaunchBlockFlag
    Clear-DnsClientCache -ErrorAction SilentlyContinue
    Write-GuardLog 'vpn-toggle.log' ('BACKUP confirmed ' + $public + ' ' + $applied + ' ' + $cidrApplied)
    Write-Output ('BACKUP OK (PIA): ' + $public)
}

if ($MyInvocation.InvocationName -eq '.') { return }

if (-not (Test-GuardArmed)) {
    Write-GuardLog 'vpn-toggle.log' ('REFUSED action=' + $Action + ' reason=guard-not-armed')
    Write-Output 'REFUSED: guard is not armed (run install.ps1 first). No rules or processes were changed.'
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
