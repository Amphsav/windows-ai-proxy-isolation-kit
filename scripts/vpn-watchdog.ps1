# VPN-Guard v2 watchdog (v2-2026-12-14-final-safe).
# No firewall-event triggers (no EventID 2071/2073). Never sets DefaultOutboundAction=Block.
# On Circuit-Breaker trip (3 failed restarts), stops the dead tunnel so Wi-Fi/Edge stay alive
# while AIBlock rules keep AI+Chrome 100% locked against Belarus IP, then retries in 15 min.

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
            Remove-ManualOffFlag
            foreach ($name in @('pause-until.txt', 'fail-count.txt', 'tunnel-down-since.txt')) {
                $p = Join-Path $script:GuardDir $name
                if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }
            }
            if (-not (Test-AiBlockLockedToIp -ExpectedIp $script:TunnelIp)) {
                $applied = Invoke-LockAwgRules
                Write-GuardLog 'vpn-watchdog.log' ('onboot ' + $applied)
            }
            Stop-PiaSoft
            $svc = Get-Service -Name $script:TunnelService -ErrorAction SilentlyContinue
            if ($svc -and ($svc.Status -ne 'Running')) {
                Start-AwgTunnelService
            }
            Write-GuardLog 'vpn-watchdog.log' 'onboot tunnel-started flag-cleared'
            return 0
        }
        if (Test-ManualOffFlag) {
            $existing = @(Get-GuardRuleNames)
            Write-GuardLog 'vpn-watchdog.log' ('manual-off rules=' + $existing.Count + ' hole-preserved')
            return 0
        }
        $age = Get-HandshakeAgeSeconds
        if (($null -ne $age) -and ($age -lt 150) -and (Test-TunnelIpAssigned)) {
            Write-GuardText 'fail-count.txt' '0'
            foreach ($name in @('pause-until.txt', 'tunnel-down-since.txt')) {
                $path = Join-Path $script:GuardDir $name
                if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
            }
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
        $pauseRaw = Read-GuardText 'pause-until.txt'
        if (-not [string]::IsNullOrWhiteSpace($pauseRaw)) {
            try {
                $pauseUntil = [datetime]::Parse($pauseRaw)
                if ($pauseUntil -gt $now) {
                    Write-GuardLog 'vpn-watchdog.log' 'circuit-open wifi-kept-alive'
                    return 0
                }
            } catch { }
        }
        $count = 0
        $countRaw = Read-GuardText 'fail-count.txt'
        if ($countRaw -match '^\d+$') { $count = [int]$countRaw }
        if ($count -ge 3) {
            $until = $now.AddMinutes(15)
            Write-GuardText 'pause-until.txt' $until.ToString('o')
            Write-GuardText 'fail-count.txt' '0'
            try { Stop-AwgTunnelService } catch { }
            Write-GuardLog 'vpn-watchdog.log' 'circuit-paused-15m dead-tunnel-stopped wifi-alive ai-locked'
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
    Write-GuardLog 'vpn-watchdog.log' ('error ' + $_.Exception.Message)
    exit 0
}