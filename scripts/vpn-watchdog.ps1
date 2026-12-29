# VPN-Guard v2.4 watchdog (config-driven, v2.4-zero-brick).
# No firewall-event triggers (no EventID 2071/2073). Never sets DefaultOutboundAction=Block.
# On Circuit-Breaker trip (3 failed restarts), stops the dead tunnel so Wi-Fi/Edge stay alive
# while AIBlock rules keep AI+Chrome 100% locked against native ISP leaks, then retries in 15 min.
# v2.4: a dead 0.0.0.0/0 tunnel blinds NlaSvc (HasInternet=false). NEVER skip fail-count
# while a physical gateway is present. Only skip fail-count when there is NO physical
# gateway (Wi-Fi down / airplane mode), and then stop the dead tunnel so reconnecting
# to a captive portal is not blackholed by WFP.

param(
    [switch]$OnBoot,
    [switch]$OnSleep
)

$ErrorActionPreference = 'Stop'
if (Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) {
    $PSNativeCommandUseErrorActionPreference = $false
}
. (Join-Path $PSScriptRoot 'VPNGuard-Common.ps1')

function Read-GuardText {
    param([string]$Name)
    $path = Join-Path $script:GuardDir $Name
    if (-not (Test-Path -LiteralPath $path)) { return '' }
    return [System.IO.File]::ReadAllText($path).Trim()
}

function Write-GuardText {
    param([string]$Name, [string]$Value)
    $path = Join-Path $script:GuardDir $Name
    $utf8 = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($path, $Value + "`r`n", $utf8)
}

function Invoke-WatchdogBody {
    if (-not (Test-GuardArmed)) {
        Write-GuardLog 'vpn-watchdog.log' ('skip armed=false onboot=' + [bool]$OnBoot + ' onsleep=' + [bool]$OnSleep)
        return 0
    }
    if ($OnSleep) {
        if (Test-ManualOffFlag) {
            Write-GuardLog 'vpn-watchdog.log' 'sleep-kill skipped manual-off'
            return 0
        }
        Stop-AiProcesses -IncludeChrome -ConfirmKill | Out-Null
        Write-GuardLog 'vpn-watchdog.log' ('sleep-kill exit=' + $script:LastGuardExit)
        return 0
    }
    $mutex = Enter-GuardMutex
    if ($null -eq $mutex) {
        Write-GuardLog 'vpn-watchdog.log' 'mutex timeout'
        return 0
    }
    try {
        Invoke-EnsureOutboundAllow | Out-Null
        if ($OnBoot) {
            # T-36: preserve user's deliberate "VPN OFF" choice across reboot. If the
            # manual_off.flag was set before shutdown, do NOT clear it and do NOT start
            # the tunnel  -  keep AI locked, let Wi-Fi/Edge stay alive. The user re-enables
            # VPN with `vpn-toggle.ps1 ON`.
            if (Test-ManualOffFlag) {
                if (-not (Test-LocalLaunchBlockFlag)) {
                    try { Disable-LocalBrowserLaunchBlock | Out-Null } catch { }
                }
                # Enforce manual-off at SCM layer so reboot cannot leave a /0 tunnel running.
                try { Stop-AwgTunnelService -DisableStartup } catch { }
                Write-GuardLog 'vpn-watchdog.log' 'onboot manual-off-enforced tunnel-stopped'
                return 0
            }
            Clear-WatchdogStateFiles
            if (-not (Test-AiBlockLockedToIp -ExpectedIp $script:TunnelIp)) {
                $applied = Invoke-LockAwgRules
                Write-GuardLog 'vpn-watchdog.log' ('onboot ' + $applied)
            }
            if ($script:BackupPiaEnabled -or (Test-Path -LiteralPath $script:Piactl)) {
                Stop-PiaSoft
            }
            $svc = Get-Service -Name $script:TunnelService -ErrorAction SilentlyContinue
            if ($svc -and ($svc.Status -ne 'Running')) {
                Start-AwgTunnelService
            }
            Write-GuardLog 'vpn-watchdog.log' 'onboot tunnel-started'
            return 0
        }
        if (Test-ManualOffFlag) {
            if (-not (Test-LocalLaunchBlockFlag)) {
                try { Disable-LocalBrowserLaunchBlock | Out-Null } catch { }
            }
            $svcMan = Get-Service -Name $script:TunnelService -ErrorAction SilentlyContinue
            if (($null -ne $svcMan) -and ($svcMan.Status -eq 'Running')) {
                try { Stop-AwgTunnelService -DisableStartup } catch { }
            }
            $existing = @(Get-GuardRuleNames)
            Write-GuardLog 'vpn-watchdog.log' ('manual-off rules=' + $existing.Count + ' hole-preserved')
            return 0
        }
        $age = Get-HandshakeAgeSeconds
        # T-30: bumped from 150s to 300s. With PersistentKeepalive=25 the handshake
        # refreshes every ~25-120s depending on PIA/AmneziaWG rekey; 150s was tight
        # enough that a healthy idle tunnel could trip the restart branch during
        # anti-flapping cooldowns. 300s is 12 missed keepalives and still safely
        # below the WG rekey/stale window.
        if (($null -ne $age) -and ($age -lt 300) -and (Test-TunnelIpAssigned)) {
            if ($script:EnableLocalBrowserLaunchBlock -and (-not $script:SingleBrowserMode)) {
                try { Enable-LocalBrowserLaunchBlock | Out-Null; Set-LocalLaunchBlockFlag } catch { }
            }
            Write-GuardText 'fail-count.txt' '0'
            foreach ($name in @('pause-until.txt', 'tunnel-down-since.txt', 'paused-net-sig.txt', 'paused-topo-sig.txt')) {
                $path = Join-Path $script:GuardDir $name
                if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
            }
            # v2.5.0: auto-cover newly downloaded Claude MSIX / Claude-Data bundled claude-code binaries
            # (Claude-Data downloads do not emit AppXDeploymentServer events).
            try {
                $claudeExes = New-Object System.Collections.Generic.List[string]
                $winApps = Join-Path $env:ProgramFiles 'WindowsApps'
                if (Test-Path -LiteralPath $winApps) {
                    foreach ($dir in @(Get-ChildItem -LiteralPath $winApps -Directory -Filter 'Claude_*' -ErrorAction SilentlyContinue)) {
                        foreach ($hit in @(Invoke-DirCapture -Root $dir.FullName -Leaf '*.exe')) {
                            $leaf = [System.IO.Path]::GetFileName($hit).ToLowerInvariant()
                            if ($leaf -in @('claude.exe', 'claude-code.exe', 'cowork-svc.exe', 'chrome-native-host.exe')) { $claudeExes.Add($hit) | Out-Null }
                        }
                    }
                }
                foreach ($profPath in @(Get-WindowsUserProfilePaths)) {
                    foreach ($cdRoot in @(
                        (Join-Path $profPath 'AppData\Local\Claude-Data'),
                        (Join-Path $profPath 'AppData\Roaming\Claude'),
                        (Join-Path $profPath '.local\share\claude')
                    )) {
                        if (Test-Path -LiteralPath $cdRoot) {
                            foreach ($leafPat in @('claude*.exe', 'cowork-svc.exe')) {
                                foreach ($hit in @(Invoke-DirCapture -Root $cdRoot -Leaf $leafPat)) { $claudeExes.Add($hit) | Out-Null }
                            }
                        }
                    }
                }
                if ($claudeExes.Count -gt 0) {
                    $fwCheck = New-Object -ComObject HNetCfg.FwPolicy2
                    $covMap = @{}
                    foreach ($fr in $fwCheck.Rules) {
                        if ($fr.Enabled -and ($fr.Action -eq 0) -and ($fr.Direction -eq 2) -and ($fr.Name -like 'VPN-Guard-AIBlock-*')) {
                            $appKey = ([string]$fr.ApplicationName).Trim().ToLowerInvariant()
                            if ($appKey.Length -gt 0) {
                                if (-not $covMap.ContainsKey($appKey)) { $covMap[$appKey] = 0 }
                                if ($fr.Name -like 'VPN-Guard-AIBlock-v4-*') { $covMap[$appKey] = ($covMap[$appKey] -bor 1) }
                                elseif ($fr.Name -like 'VPN-Guard-AIBlock-v6-*') { $covMap[$appKey] = ($covMap[$appKey] -bor 2) }
                            }
                        }
                    }
                    $needRelock = $false
                    foreach ($cx in $claudeExes) {
                        $k = $cx.Trim().ToLowerInvariant()
                        $covered = ($covMap.ContainsKey($k) -and ($covMap[$k] -eq 3))
                        if (-not $covered) {
                            $canon = Resolve-CanonicalFilePath $cx
                            if (-not [string]::IsNullOrWhiteSpace($canon)) {
                                $ck = $canon.Trim().ToLowerInvariant()
                                $covered = ($covMap.ContainsKey($ck) -and ($covMap[$ck] -eq 3))
                            }
                        }
                        if (-not $covered) {
                            $needRelock = $true
                            break
                        }
                    }
                    if ($needRelock) {
                        $appliedNew = Invoke-LockAwgRules
                        Write-GuardLog 'vpn-watchdog.log' ('watchdog-new-claude-binary-locked ' + $appliedNew)
                    }
                }
            } catch {
                Write-GuardLog 'vpn-watchdog.log' ('warn claude-binary-check ' + $_.Exception.Message)
            }
            # T-12-II: refresh pre-launch IP guard baseline (JSON+log) in Report mode
            # (always exit 0, never blocks). Fire-and-forget: errors are swallowed so a
            # one-off Cloudflare hiccup cannot break the watchdog cycle. The two Claude
            # wrappers read this baseline at click time to show accurate state.
            try {
                $sidecar = Join-Path $script:GuardDir 'pre-launch-ip-guard.ps1'
                if (Test-Path -LiteralPath $sidecar) {
                    & 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -NoProfile -ExecutionPolicy Bypass -File $sidecar -Mode Report -Quiet 2>&1 | Out-Null
                }
            } catch { }
            Write-GuardLog 'vpn-watchdog.log' ('ok handshake_age_s=' + $age)
            return 0
        }
        $downPath = Join-Path $script:GuardDir 'tunnel-down-since.txt'
        $now = Get-Date
        $downSince = $null
        if (Test-Path -LiteralPath $downPath) {
            $raw = [System.IO.File]::ReadAllText($downPath).Trim()
            try { $downSince = [datetime]::Parse($raw) } catch { $downSince = $null }
        }
        if (($null -eq $downSince) -or ($downSince -lt $now.AddHours(-1))) {
            $downSince = $now
            Write-GuardText 'tunnel-down-since.txt' $now.ToString('o')
        }
        $downSeconds = ($now - $downSince).TotalSeconds
        if ($downSeconds -gt 90) {
            Stop-AiProcesses -IncludeChrome -ConfirmKill | Out-Null
            Write-GuardLog 'vpn-watchdog.log' ('tunnel-down-kill exit=' + $script:LastGuardExit)
        }
        if (-not (Test-AiBlockLockedToIp -ExpectedIp $script:TunnelIp)) {
            $applied = Invoke-LockAwgRules
            Write-GuardLog 'vpn-watchdog.log' ('tunnel-down ' + $applied)
        }
        $net = Get-PhysicalNetworkState
        # RC-1: a dead 0.0.0.0/0 WFP tunnel blinds NlaSvc, so HasInternet is NOT
        # trustworthy while the tunnel service is still Running. Only skip fail-count
        # when there is no physical gateway (Wi-Fi disconnected / airplane mode).
        if (-not $net.HasGateway) {
            $svcDown = Get-Service -Name $script:TunnelService -ErrorAction SilentlyContinue
            if (($null -ne $svcDown) -and ($svcDown.Status -eq 'Running')) {
                try { Stop-AwgTunnelService -DisableStartup } catch { }
                try { Disable-LocalBrowserLaunchBlock | Out-Null } catch { }
                Write-GuardLog 'vpn-watchdog.log' 'no-physical-gateway dead-tunnel-stopped ai-locked'
            } else {
                Write-GuardLog 'vpn-watchdog.log' 'no-physical-gateway ai-locked'
            }
            return 0
        }
        $pauseRaw = Read-GuardText 'pause-until.txt'
        if (-not [string]::IsNullOrWhiteSpace($pauseRaw)) {
            try {
                $pauseUntil = [datetime]::Parse($pauseRaw)
                if ($pauseUntil -gt $now) {
                    # Circuit is open: the dead tunnel was already stopped, so physical
                    # TopologySig (Adapter|Gateway, NO NLA status) and HasInternet are trustworthy.
                    # Only reset early when the physical network TOPOLOGY actually changed
                    # (e.g. switched Wi-Fi/hotspot) AND the new network is stable with live Internet.
                    $pausedTopo = Read-GuardText 'paused-topo-sig.txt'
                    $resetRaw = Read-GuardText 'last-pause-reset.txt'
                    $cooldownOk = $true
                    if (-not [string]::IsNullOrWhiteSpace($resetRaw)) {
                        try {
                            $resetAt = [datetime]::Parse($resetRaw)
                            if (((Get-Date) - $resetAt).TotalSeconds -lt 180) { $cooldownOk = $false }
                        } catch { $cooldownOk = $false }
                    }
                    $topoSig = [string]$net.TopologySig
                    if (($topoSig.Length -gt 0) -and ($topoSig -ne $pausedTopo) -and $cooldownOk) {
                        Start-Sleep -Seconds 10
                        $net2 = Get-PhysicalNetworkState
                        Start-Sleep -Seconds 10
                        $net3 = Get-PhysicalNetworkState
                        $stableGw = $net.HasGateway -and $net2.HasGateway -and $net3.HasGateway
                        $stableTopo = ([string]$net2.TopologySig -eq $topoSig) -and ([string]$net3.TopologySig -eq $topoSig)
                        $liveInet = $net2.HasInternet -and $net3.HasInternet
                        if ($stableGw -and $stableTopo -and $liveInet) {
                            foreach ($resetName in @('pause-until.txt', 'paused-net-sig.txt', 'paused-topo-sig.txt')) {
                                $resetPath = Join-Path $script:GuardDir $resetName
                                if (Test-Path -LiteralPath $resetPath) { Remove-Item -LiteralPath $resetPath -Force -ErrorAction SilentlyContinue }
                            }
                            Write-GuardText 'fail-count.txt' '0'
                            Write-GuardText 'last-pause-reset.txt' (Get-Date).ToString('o')
                            Write-GuardLog 'vpn-watchdog.log' ('circuit-reset-new-stable-network topo=' + $topoSig)
                        } else {
                            Write-GuardLog 'vpn-watchdog.log' 'circuit-open new-network-not-ready wifi-kept-alive'
                            return 0
                        }
                    } else {
                        Write-GuardLog 'vpn-watchdog.log' 'circuit-open wifi-kept-alive'
                        return 0
                    }
                }
            } catch { }
        }
        $count = 0
        $countRaw = Read-GuardText 'fail-count.txt'
        if ($countRaw -match '^\d+$') { $count = [int]$countRaw }
        if ($count -ge 3) {
            # Stop the dead tunnel FIRST so availability teardown cannot be blocked by disk/log write errors.
            try { Stop-AwgTunnelService -DisableStartup } catch { }
            try { Disable-LocalBrowserLaunchBlock | Out-Null } catch { }
            try { Clear-DnsClientCache -ErrorAction SilentlyContinue } catch { }
            $until = $now.AddMinutes(15)
            try { Write-GuardText 'pause-until.txt' $until.ToString('o') } catch { }
            try { Write-GuardText 'paused-net-sig.txt' ([string]$net.Signature) } catch { }
            try { Write-GuardText 'paused-topo-sig.txt' ([string]$net.TopologySig) } catch { }
            try { Write-GuardText 'fail-count.txt' '0' } catch { }
            Write-GuardLog 'vpn-watchdog.log' ('circuit-paused-15m dead-tunnel-stopped wifi-alive ai-locked topo=' + [string]$net.TopologySig)
            return 0
        }
        $count++
        Write-GuardText 'fail-count.txt' ([string]$count)
        try { Clear-DnsClientCache -ErrorAction SilentlyContinue } catch { }
        $svc = Get-Service -Name $script:TunnelService -ErrorAction SilentlyContinue
        if ($svc -and ($svc.Status -eq 'Running')) {
            Restart-AwgTunnelService
        } else {
            Start-AwgTunnelService
        }
        Write-GuardLog 'vpn-watchdog.log' ('restart attempt=' + $count + ' handshake_missing_or_old=1')
        return 0
    } finally {
        Exit-GuardMutex $mutex
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }

try {
    $exitCode = Invoke-WatchdogBody
    exit $exitCode
} catch {
    # v2.3 fix (T-27): on watchdog crash, raise a flag and exit non-zero so Task Scheduler and any
    # operator surface treat the failure as visible. Previously `exit 0` masked a crashed watchdog
    # as a successful run, leaving the kill switch unmonitored until the next scheduled trigger.
    Write-GuardLog 'vpn-watchdog.log' ('error ' + $_.Exception.Message)
    try { Write-GuardText 'egress-drift.flag' ('watchdog-crash ' + (Get-Date -Format 'o') + ' ' + $_.Exception.Message) } catch { }
    exit 1
}
