# VPN-Guard v2.2 watchdog (config-driven, v2.2-turnkey-safe).
# No firewall-event triggers (no EventID 2071/2073). Never sets DefaultOutboundAction=Block.
# On Circuit-Breaker trip (3 failed restarts), stops the dead tunnel so Wi-Fi/Edge stay alive
# while AIBlock rules keep AI+Chrome 100% locked against native ISP leaks, then retries in 15 min.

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
    if ($OnSleep) {
        Stop-AiProcesses -IncludeChrome -ConfirmKill | Out-Null
        Write-GuardLog 'vpn-watchdog.log' ('sleep-kill exit=' + $script:LastGuardExit)
        return 0
    }
    if (-not (Test-GuardArmed)) {
        Write-GuardLog 'vpn-watchdog.log' ('skip armed=false onboot=' + [bool]$OnBoot)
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
            # the tunnel — keep AI locked, let Wi-Fi/Edge stay alive. The user re-enables
            # VPN with `vpn-toggle.ps1 ON`.
            if (Test-ManualOffFlag) {
                if (-not (Test-LocalLaunchBlockFlag)) {
                    try { Disable-LocalBrowserLaunchBlock | Out-Null } catch { }
                }
                Write-GuardLog 'vpn-watchdog.log' 'onboot manual-off-preserved'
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
            foreach ($name in @('pause-until.txt', 'tunnel-down-since.txt', 'paused-net-sig.txt')) {
                $path = Join-Path $script:GuardDir $name
                if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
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
        if ((-not $net.HasGateway) -or (-not $net.HasInternet)) {
            Write-GuardLog 'vpn-watchdog.log' 'no-physical-internet skip-failcount wifi-kept-alive'
            return 0
        }
        $pauseRaw = Read-GuardText 'pause-until.txt'
        if (-not [string]::IsNullOrWhiteSpace($pauseRaw)) {
            try {
                $pauseUntil = [datetime]::Parse($pauseRaw)
                if ($pauseUntil -gt $now) {
                    $pausedSig = Read-GuardText 'paused-net-sig.txt'
                    $resetRaw = Read-GuardText 'last-pause-reset.txt'
                    $cooldownOk = $true
                    if (-not [string]::IsNullOrWhiteSpace($resetRaw)) {
                        try {
                            $resetAt = [datetime]::Parse($resetRaw)
                            if (((Get-Date) - $resetAt).TotalSeconds -lt 180) { $cooldownOk = $false }
                        } catch { $cooldownOk = $false }
                    }
                    $sig = [string]$net.Signature
                    if (($sig.Length -gt 0) -and ($sig -ne $pausedSig) -and $cooldownOk) {
                        Start-Sleep -Seconds 10
                        $net2 = Get-PhysicalNetworkState
                        Start-Sleep -Seconds 10
                        $net3 = Get-PhysicalNetworkState
                        $stable = $net2.HasGateway -and $net2.HasInternet -and ([string]$net2.Signature -eq $sig) -and $net3.HasGateway -and $net3.HasInternet -and ([string]$net3.Signature -eq $sig)
                        if ($stable) {
                            foreach ($resetName in @('pause-until.txt', 'paused-net-sig.txt')) {
                                $resetPath = Join-Path $script:GuardDir $resetName
                                if (Test-Path -LiteralPath $resetPath) { Remove-Item -LiteralPath $resetPath -Force -ErrorAction SilentlyContinue }
                            }
                            Write-GuardText 'fail-count.txt' '0'
                            Write-GuardText 'last-pause-reset.txt' (Get-Date).ToString('o')
                            Write-GuardLog 'vpn-watchdog.log' ('circuit-reset-new-stable-network sig=' + $sig)
                        } else {
                            Write-GuardLog 'vpn-watchdog.log' 'circuit-open new-network-unstable wifi-kept-alive'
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
            $until = $now.AddMinutes(15)
            Write-GuardText 'pause-until.txt' $until.ToString('o')
            Write-GuardText 'paused-net-sig.txt' ([string]$net.Signature)
            Write-GuardText 'fail-count.txt' '0'
            try { Stop-AwgTunnelService } catch { }
            try { Disable-LocalBrowserLaunchBlock | Out-Null } catch { }
            Write-GuardLog 'vpn-watchdog.log' ('circuit-paused-15m dead-tunnel-stopped wifi-alive ai-locked sig=' + [string]$net.Signature)
            return 0
        }
        $count++
        Write-GuardText 'fail-count.txt' ([string]$count)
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
