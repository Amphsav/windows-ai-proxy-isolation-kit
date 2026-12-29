# VPN-Guard v2 common library (config-driven, supports AmneziaWG 3.x and WireGuard).
# Dot-sourcing defines functions and loads config.psd1 only.
# It NEVER changes firewall rules, hosts, services, or flags on dot-source.
# Invariants:
#   - NEVER set DefaultOutboundAction = Block.
#   - NEVER disable built-in CoreNet-* firewall rules.
#   - NEVER import a whole firewall policy (.wfw).
#   - NEVER pin a dynamic VPN endpoint FQDN in hosts.

$script:GuardVersion = 'v2.5.3-2026-12-29-safe'
$script:GuardDir = 'C:\ProgramData\VPN-Guard'
$script:TunnelClient = 'Auto'
$script:TunnelAdapter = 'wg-ai'
$script:TunnelService = ''
$script:TunnelIp = '10.99.0.2'
$script:TunnelIpFromConfig = $false
# Virtual/tunnel adapters that must never drive HasGateway / Signature / physical DNS.
$script:VirtualAdapterPattern = 'WireGuard|Amnezia|Wintun|TAP|Hyper-V|vEthernet|WSL|Loopback|Bluetooth|VMware|VirtualBox|sing-box|wgpia|Tailscale|ZeroTier|NordLynx|Proton|OpenVPN'
$script:ExpectedLoc = 'US'
$script:ExpectedColo = ''
$script:ExpectedExitIp = ''
$script:BlockedCountries = @('BY', 'RU', 'CN', 'HK', 'MO', 'IR', 'KP', 'SY', 'CU')
$script:BackupPiaEnabled = $false
$script:BackupPiaRegion = 'us-florida'
$script:AiBrowserPaths = @()
$script:LocalOnlyBrowserPaths = @()
$script:SingleBrowserMode = $false
$script:EnableLocalBrowserLaunchBlock = $true
$script:AvProduct = 'WindowsDefender'
$script:ExtraBlockedExePaths = @()
# T-26: extra Windows profile roots the admin wants watchdog to scan on top of
# whatever HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList lists.
# Useful for a profile relocated to D:\Users\<name>, or for a cached domain profile
# the admin wants to supplement explicitly. Default stays empty, so Get-WindowsUserProfilePaths
# relies solely on the registry (the canonical source of truth).
$script:AdditionalUserProfiles = @()
$script:Piactl = 'C:\Program Files\Private Internet Access\piactl.exe'
$script:V6BlockPrefixes = @('2000::/3', 'fc00::/7', 'fe80::/10', '::ffff:0:0/96', '64:ff9b::/96', '64:ff9b:1::/48', '100::/64')

# T-38 / v2.5.0: Anthropic destination prefixes for the second-layer defense (R019).
# Primary program-scoped rules (VPN-Guard-AIBlock-*) only cover the whitelist in
# Get-AiExeTargets. A renamed/portable/unknown AI exe not in that whitelist can still
# reach Anthropic directly. These CIDRs block ANY process (no -Program filter) across
# all current and future NICs (InterfaceAlias=Any) from reaching Anthropic's fixed ranges
# via any local IPv4 other than the active tunnel IP (plus loopback) or via any IPv6.
# Source: https://platform.claude.com/docs/en/api/ip-addresses - "Inbound IP
# addresses" section; the page explicitly states "The inbound range 160.79.104.0/23 is
# part of the outbound range 160.79.104.0/21. That's intended, and a firewall rule for
# one direction doesn't cover the other." 153.61.224.0/22 and 2607:6bc0::/48 are cited
# by panel R001 convergence (grokbuild yoruuuchan) and by Loyalsoldier/geoip PR #425
# (which references the same docs page). Verified 2026-12-17; re-check quarterly.
# If Anthropic adds a prefix, append it here; a stale list degrades to R018 behavior
# (per-exe rules still cover known paths), not a silent hole.
$script:AnthropicCidrsV4 = @('160.79.104.0/23', '153.61.224.0/22')
$script:AnthropicCidrsV6 = @('2607:6bc0::/48')

# Load config.psd1 from script directory first, then GuardDir fallback
$__cfgCandidates = @()
if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
    $__cfgCandidates += (Join-Path $PSScriptRoot 'config.psd1')
}
$__cfgCandidates += (Join-Path $script:GuardDir 'config.psd1')
$script:ConfigPath = $null
foreach ($__cand in $__cfgCandidates) {
    if (Test-Path -LiteralPath $__cand) {
        $script:ConfigPath = $__cand
        break
    }
}
if ($null -ne $script:ConfigPath) {
    try {
        $__cfg = Import-PowerShellDataFile -Path $script:ConfigPath
        if ($__cfg.ContainsKey('GuardDir') -and -not [string]::IsNullOrWhiteSpace([string]$__cfg.GuardDir)) {
            $script:GuardDir = [string]$__cfg.GuardDir
        }
        if ($__cfg.ContainsKey('TunnelClient') -and -not [string]::IsNullOrWhiteSpace([string]$__cfg.TunnelClient)) {
            $script:TunnelClient = [string]$__cfg.TunnelClient
        }
        if ($__cfg.ContainsKey('TunnelAdapter') -and -not [string]::IsNullOrWhiteSpace([string]$__cfg.TunnelAdapter)) {
            $script:TunnelAdapter = [string]$__cfg.TunnelAdapter
        }
        if ($__cfg.ContainsKey('TunnelService') -and -not [string]::IsNullOrWhiteSpace([string]$__cfg.TunnelService)) {
            $script:TunnelService = [string]$__cfg.TunnelService
        }
        if ($__cfg.ContainsKey('TunnelIp') -and -not [string]::IsNullOrWhiteSpace([string]$__cfg.TunnelIp)) {
            $script:TunnelIp = [string]$__cfg.TunnelIp
            $script:TunnelIpFromConfig = $true
        }
        if ($__cfg.ContainsKey('ExpectedLoc') -and -not [string]::IsNullOrWhiteSpace([string]$__cfg.ExpectedLoc)) {
            $script:ExpectedLoc = ([string]$__cfg.ExpectedLoc).Trim().ToUpperInvariant()
        }
        if ($__cfg.ContainsKey('ExpectedColo')) {
            $script:ExpectedColo = ([string]$__cfg.ExpectedColo).Trim().ToUpperInvariant()
        }
        if ($__cfg.ContainsKey('ExpectedExitIp')) {
            $script:ExpectedExitIp = ([string]$__cfg.ExpectedExitIp).Trim()
        }
        if ($__cfg.ContainsKey('BlockedCountries') -and $null -ne $__cfg.BlockedCountries) {
            $script:BlockedCountries = @($__cfg.BlockedCountries | ForEach-Object { ([string]$_).Trim().ToUpperInvariant() } | Where-Object { $_ })
        }
        if ($__cfg.ContainsKey('BackupPiaEnabled')) {
            $script:BackupPiaEnabled = [bool]$__cfg.BackupPiaEnabled
        }
        if ($__cfg.ContainsKey('BackupPiaRegion') -and -not [string]::IsNullOrWhiteSpace([string]$__cfg.BackupPiaRegion)) {
            $script:BackupPiaRegion = [string]$__cfg.BackupPiaRegion
        }
        if ($__cfg.ContainsKey('AiBrowserPaths') -and $null -ne $__cfg.AiBrowserPaths) {
            $script:AiBrowserPaths = @($__cfg.AiBrowserPaths | ForEach-Object { [string]$_ } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        }
        if ($__cfg.ContainsKey('LocalOnlyBrowserPaths') -and $null -ne $__cfg.LocalOnlyBrowserPaths) {
            $script:LocalOnlyBrowserPaths = @($__cfg.LocalOnlyBrowserPaths | ForEach-Object { [string]$_ } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        }
        if ($__cfg.ContainsKey('SingleBrowserMode')) {
            $script:SingleBrowserMode = [bool]$__cfg.SingleBrowserMode
        }
        if ($__cfg.ContainsKey('EnableLocalBrowserLaunchBlock')) {
            $script:EnableLocalBrowserLaunchBlock = [bool]$__cfg.EnableLocalBrowserLaunchBlock
        }
        if ($__cfg.ContainsKey('AvProduct') -and -not [string]::IsNullOrWhiteSpace([string]$__cfg.AvProduct)) {
            $script:AvProduct = [string]$__cfg.AvProduct
        }
        if ($__cfg.ContainsKey('ExtraBlockedExePaths') -and $null -ne $__cfg.ExtraBlockedExePaths) {
            $script:ExtraBlockedExePaths = @($__cfg.ExtraBlockedExePaths | ForEach-Object { [string]$_ } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        }
        if ($__cfg.ContainsKey('AdditionalUserProfiles') -and $null -ne $__cfg.AdditionalUserProfiles) {
            $script:AdditionalUserProfiles = @($__cfg.AdditionalUserProfiles | ForEach-Object { [string]$_ } | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        }
    } catch {
        # v2.3 fix (T-29): surface config.psd1 parse failures instead of silently continuing on defaults.
        # Sets a script-scope flag so Test-GuardArmed can fail-close and writes a sticky flag file so an
        # operator can notice the kit started in a degraded state.
        $script:ConfigInvalid = $true
        $script:ConfigInvalidReason = $_.Exception.Message
        try {
            if (-not (Test-Path -LiteralPath $script:GuardDir)) {
                New-Item -ItemType Directory -Path $script:GuardDir -Force | Out-Null
            }
            $__flag = Join-Path $script:GuardDir 'config.invalid.flag'
            $__utf8 = New-Object System.Text.UTF8Encoding $false
            [System.IO.File]::WriteAllText($__flag, ('config.psd1 parse failed ' + (Get-Date -Format 'o') + "`r`n" + $_.Exception.Message + "`r`n"), $__utf8)
        } catch { }
    }
}

$script:LogDir = Join-Path $script:GuardDir 'logs'
$script:ConfPath = Join-Path $script:GuardDir ($script:TunnelAdapter + '.conf')

# Resolve AmneziaWG vs WireGuard vs sing-box binaries & Windows service name
$__awgGui = Join-Path $env:ProgramFiles 'AmneziaWG\amneziawg.exe'
$__awgCli = Join-Path $env:ProgramFiles 'AmneziaWG\awg.exe'
$__wgGui  = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
$__wgCli  = Join-Path $env:ProgramFiles 'WireGuard\wg.exe'
# T-07: sing-box 1.14+ CLI for DPI-resistant VLESS+REALITY/TCP transport (A1/MTS Belarus mobile
# DPI blocks bare WireGuard handshakes in evening prime-time; see docs/VLESS-REALITY-TRANSPORT-RECIPE.md).
# The user pre-registers the Windows service with `sing-box service install`; its default service name
# is 'sing-box' and can be overridden via TunnelService in config.psd1. If the exe is not in Program
# Files, fall back to PATH (e.g., `winget install SagerNet.sing-box`).
$__sbExe = Join-Path $env:ProgramFiles 'sing-box\sing-box.exe'
if (-not (Test-Path -LiteralPath $__sbExe)) {
    $__sbCmd = Get-Command 'sing-box' -ErrorAction SilentlyContinue
    if ($null -ne $__sbCmd) { $__sbExe = $__sbCmd.Source }
}

$__resolvedBackend = $script:TunnelClient
if ($__resolvedBackend -eq 'Auto') {
    if ((Test-Path -LiteralPath $__awgGui) -or (Get-Service -Name ('AmneziaWGTunnel$' + $script:TunnelAdapter) -ErrorAction SilentlyContinue)) {
        $__resolvedBackend = 'AmneziaWG'
    } elseif ((Test-Path -LiteralPath $__wgGui) -or (Get-Service -Name ('WireGuardTunnel$' + $script:TunnelAdapter) -ErrorAction SilentlyContinue)) {
        $__resolvedBackend = 'WireGuard'
    } elseif ((Test-Path -LiteralPath $__sbExe) -or (Get-Service -Name 'sing-box' -ErrorAction SilentlyContinue)) {
        $__resolvedBackend = 'SingBox'
    } else {
        $__resolvedBackend = 'AmneziaWG'
    }
}
$script:ResolvedTunnelClient = $__resolvedBackend
if ($__resolvedBackend -eq 'WireGuard') {
    $script:TunnelGui = $__wgGui
    $script:TunnelCli = $__wgCli
    if ([string]::IsNullOrWhiteSpace($script:TunnelService)) {
        $script:TunnelService = 'WireGuardTunnel$' + $script:TunnelAdapter
    }
} elseif ($__resolvedBackend -eq 'SingBox') {
    # T-07: sing-box.exe acts as both "GUI" entry point (there is no separate GUI binary) and CLI.
    # Service name 'sing-box' is the stable convention from `sing-box service install`; override
    # via TunnelService in config.psd1 if the user installed it under a different name.
    $script:TunnelGui = $__sbExe
    $script:TunnelCli = $__sbExe
    if ([string]::IsNullOrWhiteSpace($script:TunnelService)) {
        $script:TunnelService = 'sing-box'
    }
} else {
    $script:TunnelGui = $__awgGui
    $script:TunnelCli = $__awgCli
    if ([string]::IsNullOrWhiteSpace($script:TunnelService)) {
        $script:TunnelService = 'AmneziaWGTunnel$' + $script:TunnelAdapter
    }
}
# Backward-compatible aliases
$script:AwgExe = $script:TunnelGui
$script:AwgCli = $script:TunnelCli

# Auto-read internal TunnelIp from .conf when readable (wrapped in try/catch so ACL-locked .conf never breaks non-Admin callers)
if (Test-Path -LiteralPath $script:ConfPath) {
    try {
        foreach ($__line in [System.IO.File]::ReadAllLines($script:ConfPath)) {
            if ($__line -match '^\s*Address\s*=\s*(\d{1,3}(?:\.\d{1,3}){3})(?:/\d+)?') {
                $script:TunnelIp = $Matches[1]
                break
            }
        }
    } catch {
        # Fallback to TunnelIp from config.psd1 when non-Admin lacks read ACL on .conf.
        # If config.psd1 also had no live IP, read the tunnel adapter IPv4 (non-fatal).
        $ex = $_.Exception
        $isAccess = $false
        while ($null -ne $ex) {
            if (($ex -is [System.UnauthorizedAccessException]) -or ($ex -is [System.IO.IOException])) {
                $isAccess = $true
                break
            }
            $ex = $ex.InnerException
        }
        if ($isAccess -and (-not $script:TunnelIpFromConfig)) {
            try {
                $__liveIp = Get-NetIPAddress -InterfaceAlias $script:TunnelAdapter -AddressFamily IPv4 -ErrorAction Stop |
                    Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
                    Select-Object -First 1
                if ($null -ne $__liveIp) { $script:TunnelIp = [string]$__liveIp.IPAddress }
            } catch { }
        }
    }
}
# T-07: for SingBox, prefer the live Wintun adapter IP over the stub .conf [Interface] Address
# the user supplies for install.ps1 binding-pass purposes. sing-box itself manages the TUN
# interface via its own config.json; when the adapter is Up with an assigned IP, that IP is
# what the kill switch should allow through WFP. Non-fatal on error: TunnelIp stays whatever
# .conf or psd1 provided, so non-Admin callers and dry-runs without a live tunnel still work.
if ($script:ResolvedTunnelClient -eq 'SingBox') {
    try {
        $__sbNic = Get-NetAdapter -Name $script:TunnelAdapter -ErrorAction Stop
        $__sbIp = Get-NetIPAddress -InterfaceIndex $__sbNic.InterfaceIndex -AddressFamily IPv4 -ErrorAction Stop |
                  Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } |
                  Select-Object -First 1
        if ($null -ne $__sbIp) { $script:TunnelIp = [string]$__sbIp.IPAddress }
    } catch { }
}

function Invoke-RotateGuardLog {
    # T-49: single-slot rotation. Keeps <name>.1.log as the previous full file and
    # starts a fresh <name>. Non-fatal on error  -  logging must never block the kill switch.
    param([string]$Path, [int]$MaxBytes = 5242880)
    try {
        if (-not (Test-Path -LiteralPath $Path)) { return }
        $size = (Get-Item -LiteralPath $Path -ErrorAction Stop).Length
        if ($size -lt $MaxBytes) { return }
        $rotated = $Path -replace '\.log$', '.1.log'
        if (Test-Path -LiteralPath $rotated) {
            Remove-Item -LiteralPath $rotated -Force -ErrorAction SilentlyContinue
        }
        Move-Item -LiteralPath $Path -Destination $rotated -Force -ErrorAction SilentlyContinue
    } catch { }
}

function Write-GuardLog {
    param(
        [Parameter(Mandatory = $true)][string]$FileName,
        [Parameter(Mandatory = $true)][string]$Message
    )
    $allowed = @('vpn-watchdog.log', 'vpn-toggle.log', 'ai-guard.log', 'install.log', 'hygiene.log')
    if ($allowed -notcontains $FileName) {
        throw ('log file is not allowed: ' + $FileName)
    }
    if (-not (Test-Path -LiteralPath $script:LogDir)) {
        New-Item -ItemType Directory -Path $script:LogDir -Force | Out-Null
    }
    $path = Join-Path $script:LogDir $FileName
    Invoke-RotateGuardLog -Path $path -MaxBytes 5242880
    $line = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss') + ' ' + $Message
    $utf8 = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::AppendAllText($path, $line + "`r`n", $utf8)
}

function Test-TunnelServicePresent {
    $svc = Get-Service -Name $script:TunnelService -ErrorAction SilentlyContinue
    return ($null -ne $svc)
}

function Test-Phase4ReadyFile {
    return Test-Path -LiteralPath (Join-Path $script:GuardDir 'phase4.ready')
}

function Test-GuardArmed {
    # Both are required: verified exit marker (phase4.ready) AND installed tunnel service.
    # v2.3 fix (T-29): fail-close if config.psd1 could not be parsed  -  otherwise the kit would
    # keep running on baked-in defaults (US exit loc, generic blocked countries list) regardless
    # of what the operator actually configured, which is exactly the leak this kit is here to prevent.
    if ($script:ConfigInvalid) { return $false }
    return ((Test-TunnelServicePresent) -and (Test-Phase4ReadyFile))
}

function Test-ManualOffFlag {
    return Test-Path -LiteralPath (Join-Path $script:GuardDir 'manual_off.flag')
}

function Set-ManualOffFlag {
    if (-not (Test-Path -LiteralPath $script:GuardDir)) {
        New-Item -ItemType Directory -Path $script:GuardDir -Force | Out-Null
    }
    $path = Join-Path $script:GuardDir 'manual_off.flag'
    $utf8 = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($path, "manual_off`r`n", $utf8)
}

function Remove-ManualOffFlag {
    $path = Join-Path $script:GuardDir 'manual_off.flag'
    if (Test-Path -LiteralPath $path) {
        Remove-Item -LiteralPath $path -Force
    }
}

function Enter-GuardMutex {
    param([int]$TimeoutMs = 120000)
    $security = New-Object System.Security.AccessControl.MutexSecurity
    foreach ($sid in @('S-1-5-18', 'S-1-5-32-544')) {
        $id = New-Object System.Security.Principal.SecurityIdentifier $sid
        $rule = New-Object System.Security.AccessControl.MutexAccessRule(
            $id,
            [System.Security.AccessControl.MutexRights]::FullControl,
            [System.Security.AccessControl.AccessControlType]::Allow)
        $security.AddAccessRule($rule) | Out-Null
    }
    $createdNew = $false
    $mutex = $null
    try {
        # Four-argument constructor exists on Windows PowerShell 5.1.
        # PowerShell 7 has no MutexSecurity overload. Tasks and buttons use 5.1.
        $mutex = New-Object System.Threading.Mutex($false, 'Global\VPNGuardLock', [ref]$createdNew, $security)
    } catch {
        $mutex = New-Object System.Threading.Mutex($false, 'Global\VPNGuardLock')
        $setAcl = $mutex.GetType().GetMethod('SetAccessControl')
        if ($null -ne $setAcl) {
            $setAcl.Invoke($mutex, @($security)) | Out-Null
        }
    }
    $owned = $false
    try {
        $owned = $mutex.WaitOne($TimeoutMs)
    } catch [System.Threading.AbandonedMutexException] {
        $owned = $true
    }
    if (-not $owned) {
        $mutex.Dispose()
        return $null
    }
    return $mutex
}

function Exit-GuardMutex {
    param($Mutex)
    if ($null -eq $Mutex) { return }
    try { $Mutex.ReleaseMutex() | Out-Null } catch { }
    try { $Mutex.Dispose() } catch { }
}

function Convert-IpToU32 {
    param([Parameter(Mandatory = $true)][string]$Ip)
    $parsed = [System.Net.IPAddress]::Parse($Ip)
    $bytes = $parsed.GetAddressBytes()
    if ($bytes.Length -ne 4) { throw ('not ipv4: ' + $Ip) }
    $value = [uint64]$bytes[0] * 16777216 + [uint64]$bytes[1] * 65536 + [uint64]$bytes[2] * 256 + [uint64]$bytes[3]
    return [uint32]$value
}

function Convert-U32ToIp {
    param([Parameter(Mandatory = $true)][uint32]$Value)
    $left = [uint64]$Value
    $b1 = [byte][math]::Floor($left / 16777216)
    $left = $left % 16777216
    $b2 = [byte][math]::Floor($left / 65536)
    $left = $left % 65536
    $b3 = [byte][math]::Floor($left / 256)
    $b4 = [byte]($left % 256)
    return ($b1.ToString() + '.' + $b2.ToString() + '.' + $b3.ToString() + '.' + $b4.ToString())
}

function Get-TrailingZeroCount {
    param([uint32]$Value)
    if ($Value -eq 0) { return 32 }
    $count = 0
    $current = [uint64]$Value
    while (($current % 2) -eq 0) {
        $current = [uint64]($current / 2)
        $count++
        if ($count -ge 32) { break }
    }
    return $count
}

function Get-FloorLog2 {
    param([uint64]$Value)
    if ($Value -le 1) { return 0 }
    # Doubling, not halving: avoids IEEE-754 double rounding pitfalls in PowerShell '/'.
    $count = 0
    $probe = [decimal]1
    $limit = [decimal]$Value
    while ($count -lt 63) {
        $next = $probe * 2
        if ($next -gt $limit) { break }
        $probe = $next
        $count++
    }
    return $count
}

function Convert-RangeToCidr {
    param([uint32]$Start, [uint32]$End)
    $list = New-Object System.Collections.Generic.List[string]
    $cursor = [uint64]$Start
    $endValue = [uint64]$End
    while ($cursor -le $endValue) {
        $zeros = Get-TrailingZeroCount ([uint32]$cursor)
        $remain = ($endValue - $cursor) + 1
        $spanBits = Get-FloorLog2 $remain
        $hostBits = $zeros
        if ($spanBits -lt $hostBits) { $hostBits = $spanBits }
        $prefix = 32 - $hostBits
        $list.Add((Convert-U32ToIp ([uint32]$cursor)) + '/' + $prefix.ToString()) | Out-Null
        $step = [uint64]([math]::Pow(2, $hostBits))
        $cursor = $cursor + $step
        if ($cursor -gt 4294967295) { break }
    }
    return @($list)
}

function Get-V4BlockRanges {
    param([Parameter(Mandatory = $true)][string]$AllowIp)
    $allow = [uint64](Convert-IpToU32 $AllowIp)
    $loopStart = [uint64](Convert-IpToU32 '127.0.0.0')
    $loopEnd = [uint64](Convert-IpToU32 '127.255.255.255')
    if (($allow -ge $loopStart) -and ($allow -le $loopEnd)) {
        throw 'allow IP is inside 127.0.0.0/8'
    }
    $intervals = New-Object System.Collections.Generic.List[object]
    $intervals.Add(@($allow, $allow)) | Out-Null
    $intervals.Add(@($loopStart, $loopEnd)) | Out-Null
    $sorted = @($intervals | Sort-Object { $_[0] })
    $merged = New-Object System.Collections.Generic.List[object]
    foreach ($interval in $sorted) {
        if ($merged.Count -eq 0) {
            $merged.Add($interval) | Out-Null
            continue
        }
        $last = $merged[$merged.Count - 1]
        if ($interval[0] -le ($last[1] + 1)) {
            $high = $last[1]
            if ($interval[1] -gt $high) { $high = $interval[1] }
            $merged[$merged.Count - 1] = @($last[0], $high)
        } else {
            $merged.Add($interval) | Out-Null
        }
    }
    $ranges = New-Object System.Collections.Generic.List[string]
    $cursor = [uint64]0
    $max = [uint64]4294967295
    foreach ($interval in $merged) {
        if ($cursor -lt $interval[0]) {
            $end = $interval[0] - 1
            $ranges.Add((Convert-U32ToIp ([uint32]$cursor)) + '-' + (Convert-U32ToIp ([uint32]$end))) | Out-Null
        }
        if ($interval[1] -ge $max) {
            $cursor = $max + 1
            break
        }
        $cursor = $interval[1] + 1
    }
    if ($cursor -le $max) {
        $ranges.Add((Convert-U32ToIp ([uint32]$cursor)) + '-' + (Convert-U32ToIp ([uint32]$max))) | Out-Null
    }
    return @($ranges)
}

function Get-V4BlockCidrs {
    param([Parameter(Mandatory = $true)][string]$AllowIp)
    $all = New-Object System.Collections.Generic.List[string]
    foreach ($range in @(Get-V4BlockRanges -AllowIp $AllowIp)) {
        $pair = $range.Split('-')
        foreach ($cidr in @(Convert-RangeToCidr (Convert-IpToU32 $pair[0]) (Convert-IpToU32 $pair[1]))) {
            $all.Add($cidr) | Out-Null
        }
    }
    return @($all)
}

function Test-IpInCidrList {
    param([string]$Ip, [string[]]$Cidrs)
    $value = [uint64](Convert-IpToU32 $Ip)
    foreach ($cidr in $Cidrs) {
        $parts = $cidr.Split('/')
        $base = [uint64](Convert-IpToU32 $parts[0])
        $hostBits = 32 - [int]$parts[1]
        $size = [uint64]([math]::Pow(2, $hostBits))
        if (($value -ge $base) -and ($value -lt ($base + $size))) { return $true }
    }
    return $false
}

function Test-CidrExactCover {
    param([string]$StartIp, [string]$EndIp, [string[]]$Cidrs)
    $start = [uint64](Convert-IpToU32 $StartIp)
    $end = [uint64](Convert-IpToU32 $EndIp)
    $cursor = $start
    foreach ($cidr in $Cidrs) {
        $parts = $cidr.Split('/')
        $base = [uint64](Convert-IpToU32 $parts[0])
        $hostBits = 32 - [int]$parts[1]
        $size = [uint64]([math]::Pow(2, $hostBits))
        if ($size -eq 0) { throw ('zero size ' + $cidr) }
        if (($base % $size) -ne 0) { throw ('unaligned ' + $cidr) }
        if ($base -ne $cursor) { throw ('gap or overlap before ' + $cidr) }
        $blockEnd = ($base + $size) - 1
        if ($blockEnd -gt $end) { throw ('cidr exceeds range ' + $cidr) }
        $cursor = $blockEnd + 1
    }
    if ($cursor -ne ($end + 1)) { throw ('cover ended early for ' + $StartIp) }
}

function Test-IPv6InPrefix {
    param([string]$IpText, [string]$Cidr)
    $parts = $Cidr.Split('/')
    $prefixLen = [int]$parts[1]
    $ip = [System.Net.IPAddress]::Parse($IpText)
    $net = [System.Net.IPAddress]::Parse($parts[0])
    $ipBytes = $ip.GetAddressBytes()
    $netBytes = $net.GetAddressBytes()
    if (($ipBytes.Length -ne 16) -or ($netBytes.Length -ne 16)) { return $false }
    $full = [int][math]::Floor($prefixLen / 8)
    for ($i = 0; $i -lt $full; $i++) {
        if ($ipBytes[$i] -ne $netBytes[$i]) { return $false }
    }
    $rem = $prefixLen % 8
    if ($rem -gt 0) {
        $mask = [byte](256 - [math]::Pow(2, (8 - $rem)))
        if (($ipBytes[$full] -band $mask) -ne ($netBytes[$full] -band $mask)) { return $false }
    }
    return $true
}

function Test-GuardAddressMath {
    param([string]$AllowIp = $script:TunnelIp)
    if ((Get-FloorLog2 1) -ne 0) { throw 'floor log2 1' }
    if ((Get-FloorLog2 2) -ne 1) { throw 'floor log2 2' }
    if ((Get-FloorLog2 3) -ne 1) { throw 'floor log2 3' }
    if ((Get-FloorLog2 1048576) -ne 20) { throw 'floor log2 2^20' }
    if ((Get-FloorLog2 2031670) -ne 20) { throw 'floor log2 2031670' }
    if ((Get-FloorLog2 2097151) -ne 20) { throw 'floor log2 2^21-1' }
    if ((Get-FloorLog2 2097152) -ne 21) { throw 'floor log2 2^21' }

    # Validate mathematically for: below-127 sample, above-127 sample, AND the user's configured TunnelIp
    $testIps = @('10.99.0.2', '172.16.5.10', $AllowIp) | Select-Object -Unique
    foreach ($sampleIp in $testIps) {
        $u = [uint64](Convert-IpToU32 $sampleIp)
        $ranges = @(Get-V4BlockRanges -AllowIp $sampleIp)
        if ($ranges.Count -lt 2 -or $ranges.Count -gt 3) { throw ('unexpected range count ' + $ranges.Count + ' for ' + $sampleIp) }
        $all = New-Object System.Collections.Generic.List[string]
        foreach ($range in $ranges) {
            $pair = $range.Split('-')
            $cidrs = @(Convert-RangeToCidr (Convert-IpToU32 $pair[0]) (Convert-IpToU32 $pair[1]))
            Test-CidrExactCover $pair[0] $pair[1] $cidrs
            foreach ($cidr in $cidrs) { $all.Add($cidr) | Out-Null }
        }
        $open = @($sampleIp, '127.0.0.0', '127.0.0.1', '127.255.255.255')
        foreach ($ip in $open) {
            if (Test-IpInCidrList $ip @($all)) { throw ('expected excluded ' + $ip + ' for allow=' + $sampleIp) }
        }
        $neighbors = New-Object System.Collections.Generic.List[string]
        if ($u -gt 0) {
            $prevIp = Convert-U32ToIp ([uint32]($u - 1))
            if ($prevIp -notlike '127.*') { $neighbors.Add($prevIp) | Out-Null }
        }
        if ($u -lt 4294967295) {
            $nextIp = Convert-U32ToIp ([uint32]($u + 1))
            if ($nextIp -notlike '127.*') { $neighbors.Add($nextIp) | Out-Null }
        }
        foreach ($cand in @('0.0.0.0', '126.255.255.255', '128.0.0.0', '192.168.1.10', '8.8.8.8', '255.255.255.255')) {
            if ($cand -ne $sampleIp) { $neighbors.Add($cand) | Out-Null }
        }
        foreach ($ip in $neighbors) {
            if (-not (Test-IpInCidrList $ip @($all))) { throw ('expected covered ' + $ip + ' for allow=' + $sampleIp) }
        }
    }

    foreach ($prefix in $script:V6BlockPrefixes) {
        if (Test-IPv6InPrefix '::1' $prefix) { throw ('::1 is inside ' + $prefix) }
    }
    # Verify IPv4-mapped IPv6 is explicitly covered by our 6-prefix block set
    $mappedCovered = $false
    foreach ($prefix in $script:V6BlockPrefixes) {
        if (Test-IPv6InPrefix '::ffff:192.0.2.1' $prefix) { $mappedCovered = $true }
    }
    if (-not $mappedCovered) { throw 'IPv4-mapped IPv6 (::ffff:0:0/96) is not covered by V6BlockPrefixes' }
    return $true
}

function Get-PathHash12 {
    param([string]$Path)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($Path.Trim().ToLowerInvariant())
        $hash = $sha.ComputeHash($bytes)
    } finally {
        $sha.Dispose()
    }
    $hex = ([System.BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
    return $hex.Substring(0, 12)
}

function Invoke-DirCapture {
    param([string]$Root, [string]$Leaf)
    $result = New-Object System.Collections.Generic.List[string]
    if ([string]::IsNullOrWhiteSpace($Root)) { return @() }
    if (-not (Test-Path -LiteralPath $Root)) { return @() }
    $pattern = Join-Path $Root $Leaf
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'cmd.exe'
    $psi.Arguments = '/d /c dir /s /b /a-d "' + $pattern + '" 2>nul'
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $stdout = $proc.StandardOutput.ReadToEnd()
    [void]$proc.WaitForExit()
    foreach ($line in ($stdout -split "`r?`n")) {
        $trim = $line.Trim()
        if ($trim.Length -gt 0) { $result.Add($trim) | Out-Null }
    }
    return @($result)
}

function Get-WindowsUserProfilePaths {
    # T-26: returns absolute profile root paths for every real Windows user account
    # on this machine (per-user %USERPROFILE% directories). Service accounts and ghost
    # profiles are excluded. Called by Get-AiExeTargets instead of $env:USERPROFILE
    # because scheduled tasks register under <UserId>S-1-5-18</UserId> (register-tasks.ps1)
    # and $env:USERPROFILE under SYSTEM resolves to C:\Windows\System32\config\systemprofile
    # which holds no AI executables.
    #
    # Source of truth: HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList. Windows
    # Setup writes it, Profile Service maintains State; WMI Win32_UserProfile is just a thin
    # wrapper over the same registry key.
    #
    # Filters:
    #   - S-1-5-18/19/20: LocalSystem / LocalService / NetworkService.
    #   - SIDs not matching ^S-1-5-21-: skips BuiltIn, Virtual Accounts, anything not a
    #     local-or-domain user account.
    #   - ProfileImagePath missing or directory absent: broken / half-deleted profile.
    #   - Directory lacks NTUSER.DAT: no user hive, treat as shell only.
    #
    # Config override ($script:AdditionalUserProfiles) appends extra roots - useful for a
    # relocated profile (D:\Users\<name>) or a cached domain profile.
    #
    # Fallback: if enumeration returns 0 AND we are NOT running as S-1-5-18, include
    # $env:USERPROFILE so install.ps1 on a registry-locked host still works. Under SYSTEM
    # an empty return bubbles up to LockTunnel's "no AI executables found" refusal, which
    # is safer than publishing WFP rules that cover zero user binaries.
    $profiles = New-Object System.Collections.Generic.List[string]
    $seenPaths = @{}

    try {
        $listKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList'
        $subkeys = Get-ChildItem -Path $listKey -ErrorAction Stop
        foreach ($sub in $subkeys) {
            $sid = $sub.PSChildName
            if ($sid -in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20')) { continue }
            if ($sid -notmatch '^S-1-5-21-') { continue }
            $imagePath = $null
            try {
                $imagePath = (Get-ItemProperty -Path $sub.PSPath -Name ProfileImagePath -ErrorAction Stop).ProfileImagePath
            } catch { continue }
            if ([string]::IsNullOrWhiteSpace($imagePath)) { continue }
            $expanded = [System.Environment]::ExpandEnvironmentVariables($imagePath)
            if (-not (Test-Path -LiteralPath $expanded -PathType Container)) { continue }
            if (-not (Test-Path -LiteralPath (Join-Path $expanded 'NTUSER.DAT'))) { continue }
            $key = $expanded.ToLowerInvariant().TrimEnd('\')
            if ($seenPaths.ContainsKey($key)) { continue }
            $seenPaths[$key] = $true
            $profiles.Add($expanded) | Out-Null
        }
    } catch {
        try {
            Write-GuardLog 'vpn-watchdog.log' ('WARN Get-WindowsUserProfilePaths registry enumeration failed: ' + $_.Exception.Message)
        } catch { }
    }

    foreach ($extra in @($script:AdditionalUserProfiles)) {
        if ([string]::IsNullOrWhiteSpace($extra)) { continue }
        if (-not (Test-Path -LiteralPath $extra -PathType Container)) { continue }
        $key = $extra.ToLowerInvariant().TrimEnd('\')
        if ($seenPaths.ContainsKey($key)) { continue }
        $seenPaths[$key] = $true
        $profiles.Add($extra) | Out-Null
    }

    if ($profiles.Count -eq 0) {
        $currentSid = $null
        try { $currentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value } catch { $currentSid = $null }
        if (($currentSid -ne 'S-1-5-18') -and (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE))) {
            if (Test-Path -LiteralPath $env:USERPROFILE -PathType Container) {
                $profiles.Add($env:USERPROFILE) | Out-Null
            }
        }
    }

    return @($profiles)
}

function Resolve-CanonicalFilePath {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    if (-not ('VpnGuard.PathHelper' -as [type])) {
        $cs = @'
using System;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

namespace VpnGuard {
    public static class PathHelper {
        private const uint FILE_SHARE_READ = 1;
        private const uint FILE_SHARE_WRITE = 2;
        private const uint FILE_SHARE_DELETE = 4;
        private const uint OPEN_EXISTING = 3;
        private const uint FILE_ATTRIBUTE_NORMAL = 0x80;
        private const uint FILE_NAME_NORMALIZED = 0x0;

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern SafeFileHandle CreateFileW(
            string lpFileName,
            uint dwDesiredAccess,
            uint dwShareMode,
            IntPtr lpSecurityAttributes,
            uint dwCreationDisposition,
            uint dwFlagsAndAttributes,
            IntPtr hTemplateFile);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern uint GetFinalPathNameByHandleW(
            SafeFileHandle hFile,
            StringBuilder lpszFilePath,
            uint cchFilePath,
            uint dwFlags);

        public static string GetCanonicalPath(string path) {
            using (var h = CreateFileW(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, IntPtr.Zero, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, IntPtr.Zero)) {
                if (h == null || h.IsInvalid) return null;
                var sb = new StringBuilder(1024);
                uint len = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, FILE_NAME_NORMALIZED);
                if (len == 0) return null;
                if (len >= sb.Capacity) {
                    sb = new StringBuilder((int)len + 4);
                    len = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, FILE_NAME_NORMALIZED);
                    if (len == 0) return null;
                }
                string res = sb.ToString();
                if (res.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase)) {
                    res = @"\\" + res.Substring(8);
                } else if (res.StartsWith(@"\\?\", StringComparison.Ordinal)) {
                    res = res.Substring(4);
                }
                return res;
            }
        }
    }
}
'@
        try {
            Add-Type -TypeDefinition $cs -Language CSharp -ErrorAction Stop
        } catch {
            if (-not $script:CanonHelperWarned) {
                $script:CanonHelperWarned = $true
                try { Write-GuardLog 'vpn-guard.log' ('warn canonical-path-helper-compile-failed err=' + $_.Exception.Message) } catch { }
            }
        }
    }
    try {
        if ('VpnGuard.PathHelper' -as [type]) {
            $canon = [VpnGuard.PathHelper]::GetCanonicalPath($Path)
            if (-not [string]::IsNullOrWhiteSpace($canon)) { return $canon }
        }
    } catch {
        if (-not $script:CanonCallWarned) {
            $script:CanonCallWarned = $true
            try { Write-GuardLog 'vpn-guard.log' ('warn canonical-path-call-failed err=' + $_.Exception.Message) } catch { }
        }
    }
    return $null
}

function Get-AiExeTargets {
    $found = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    $deny = @('amneziawg.exe', 'awg.exe', 'wireguard.exe', 'wg.exe', 'piactl.exe', 'msedge.exe', 'powershell.exe', 'pwsh.exe', 'cmd.exe', 'curl.exe', 'conhost.exe')
    $names = @(
        'chrome.exe', 'chrome-native-host.exe', 'claude.exe', 'claude-code.exe', 'cowork-svc.exe', 'codex.exe',
        'opencode.exe', 'opencode-cli.exe', 'opencode-pty.exe', 'antigravity.exe',
        'agy.exe', 'grok.exe', 'node.exe', 'python.exe', 'pythonw.exe',
        'uv.exe', 'uvx.exe', 'scrapling.exe', 'google-ads-mcp.exe', 'analytics-mcp.exe',
        'duckduckgo-mcp-server.exe', 'wikipedia-mcp.exe', 'cursor.exe', 'windsurf.exe',
        'chatgpt.exe', 'gemini.exe', 'comet.exe'
    )
    function Add-Target {
        param([string]$Candidate, [switch]$AnyLeaf)
        if ([string]::IsNullOrWhiteSpace($Candidate)) { return }
        if (-not (Test-Path -LiteralPath $Candidate)) { return }
        $item = Get-Item -LiteralPath $Candidate -ErrorAction SilentlyContinue
        if ($null -eq $item -or $item.PSIsContainer) { return }
        $full = $item.FullName
        $low = $full.ToLowerInvariant()
        if ($seen.ContainsKey($low)) { return }
        if ($low -match '\\windows\\system32\\|\\windows\\syswow64\\|\\windows\\winsxs\\|\\node_modules\\|\\site-packages\\|\\private internet access\\|\\amneziawg\\|\\wireguard\\') { return }
        $leaf = $item.Name.ToLowerInvariant()
        if ($deny -contains $leaf) { return }
        $named = $AnyLeaf -or ($names -contains $leaf) -or ($leaf -like 'language_server*.exe')
        if (-not $named) { return }
        if ($leaf -like 'language_server*.exe') {
            if ($low -notmatch 'antigravity') { return }
        }
        $seen[$low] = $true
        $found.Add($full) | Out-Null
    }

    # T-26: $env:USERPROFILE / $env:LOCALAPPDATA / $env:APPDATA under SYSTEM resolve to
    # C:\Windows\System32\config\systemprofile[\AppData\Local|\Roaming], which hold no AI
    # executables. Watchdog's four scheduled tasks register under <UserId>S-1-5-18</UserId>
    # (register-tasks.ps1), so a direct use of those variables silently misses real user AI
    # binaries. Machine-scoped paths ($env:ProgramFiles, C:\Program Files\WindowsApps,
    # GoogleUpdater) stay outside the per-profile loop; user-scoped paths iterate over every
    # profile Get-WindowsUserProfilePaths returns.

    # Machine-wide literals (ProgramFiles chrome x64/x86, node).
    $machineLiterals = @(
        (Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'Google\Chrome\Application\chrome.exe'),
        (Join-Path $env:ProgramFiles 'nodejs\node.exe')
    )
    foreach ($literal in $machineLiterals) { Add-Target $literal }

    # User-supplied AI browser paths & custom executable paths from config.psd1 (always applied).
    foreach ($ab in @($script:AiBrowserPaths)) {
        Add-Target $ab -AnyLeaf
    }
    foreach ($extra in @($script:ExtraBlockedExePaths)) {
        Add-Target $extra -AnyLeaf
    }

    # Machine-wide roots.
    $machineRoots = @(
        (Join-Path $env:ProgramFiles 'Google\Chrome'),
        (Join-Path $env:ProgramFiles 'nodejs')
    )
    foreach ($root in $machineRoots) {
        foreach ($hit in @(Invoke-DirCapture -Root $root -Leaf '*.exe')) { Add-Target $hit }
    }

    # Per-profile paths. Replaces the previous direct use of $env:USERPROFILE (5x),
    # $env:LOCALAPPDATA (19x), and $env:APPDATA (6x) that all collapse to systemprofile
    # under SYSTEM. $userLocal/$userRoam mirror the fixed FOLDERID_LocalAppData /
    # FOLDERID_RoamingAppData layout (Windows locks these subpaths).
    foreach ($profilePath in @(Get-WindowsUserProfilePaths)) {
        $userLocal = Join-Path $profilePath 'AppData\Local'
        $userRoam = Join-Path $profilePath 'AppData\Roaming'

        $perProfileLiterals = @(
            (Join-Path $userLocal 'Google\Chrome\Application\chrome.exe'),
            (Join-Path $userLocal 'Programs\Python\Python312\python.exe'),
            (Join-Path $userLocal 'Programs\Python\Python312\pythonw.exe'),
            (Join-Path $userLocal 'Programs\Python\Python313\python.exe'),
            (Join-Path $userLocal 'Programs\Python\Python313\pythonw.exe'),
            (Join-Path $profilePath '.local\bin\uv.exe'),
            (Join-Path $userLocal 'agy\bin\agy.exe')
        )
        foreach ($literal in $perProfileLiterals) { Add-Target $literal }

        $perProfileRoots = @(
            (Join-Path $userLocal 'Programs'),
            (Join-Path $userLocal 'ms-playwright'),
            (Join-Path $userLocal 'cloakbrowser'),
            (Join-Path $userRoam 'uv'),
            (Join-Path $userRoam 'npm'),
            (Join-Path $userLocal 'AnthropicClaude'),
            (Join-Path $userLocal 'claude-cli'),
            (Join-Path $userLocal 'OpenAI'),
            (Join-Path $userLocal 'Cursor'),
            (Join-Path $userLocal 'Windsurf'),
            (Join-Path $userLocal 'Perplexity'),
            (Join-Path $userLocal 'Microsoft\WinGet\Packages'),
            (Join-Path $userLocal 'Microsoft\WindowsApps')
        )
        foreach ($root in $perProfileRoots) {
            foreach ($hit in @(Invoke-DirCapture -Root $root -Leaf '*.exe')) { Add-Target $hit }
        }

        $uvTools = Join-Path $userRoam 'uv\tools'
        foreach ($hit in @(Invoke-DirCapture -Root $uvTools -Leaf '*.exe')) {
            if ($hit.ToLowerInvariant() -match '\\scripts\\') { Add-Target $hit -AnyLeaf }
        }

        foreach ($hit in @(Invoke-DirCapture -Root (Join-Path $userLocal 'Programs') -Leaf 'language_server*.exe')) { Add-Target $hit }
        foreach ($hit in @(Invoke-DirCapture -Root (Join-Path $userLocal 'AnthropicClaude') -Leaf 'language_server*.exe')) { Add-Target $hit }

        # P0-hardening targeted additions (fast, no deep reparse-point recursion).
        $perProfileP0 = @(
            (Join-Path $profilePath '.local\bin\claude.exe'),
            (Join-Path $userRoam 'npm\node_modules\@opencode\cli\bin\opencode.exe'),
            (Join-Path $profilePath '.grok\bin\grok.exe')
        )
        foreach ($p0l in $perProfileP0) {
            if (Test-Path -LiteralPath $p0l) {
                $lk = $p0l.ToLowerInvariant()
                if (-not $seen.ContainsKey($lk)) { $seen[$lk] = $true; $found.Add($p0l) | Out-Null }
            }
        }

        $localBin = Join-Path $profilePath '.local\bin'
        if (Test-Path -LiteralPath $localBin) {
            Get-ChildItem -LiteralPath $localBin -Filter '*.exe' -File -ErrorAction SilentlyContinue | ForEach-Object {
                $lk = $_.FullName.ToLowerInvariant()
                if (-not $seen.ContainsKey($lk)) { $seen[$lk] = $true; $found.Add($_.FullName) | Out-Null }
            }
        }

        $cloakRoot = Join-Path $profilePath '.cloakbrowser'
        if (Test-Path -LiteralPath $cloakRoot) {
            Get-ChildItem -LiteralPath $cloakRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                Get-ChildItem -LiteralPath $_.FullName -Filter '*.exe' -File -ErrorAction SilentlyContinue | ForEach-Object {
                    $lk = $_.FullName.ToLowerInvariant()
                    if (-not $seen.ContainsKey($lk)) { $seen[$lk] = $true; $found.Add($_.FullName) | Out-Null }
                }
            }
        }

        # @opencode CLI binaries (bypasses \node_modules\ filter, covers platform packages).
        $ocRoot = Join-Path $userRoam 'npm\node_modules\@opencode'
        if (Test-Path -LiteralPath $ocRoot) {
            Get-ChildItem -LiteralPath $ocRoot -Recurse -Depth 4 -Filter 'opencode.exe' -File -ErrorAction SilentlyContinue | ForEach-Object {
                $lk = $_.FullName.ToLowerInvariant()
                if (-not $seen.ContainsKey($lk)) { $seen[$lk] = $true; $found.Add($_.FullName) | Out-Null }
            }
        }

        # v2.5.0: Claude Desktop 20.x bundled claude-code binaries inside Claude-Data / Roaming / .local\share\claude
        foreach ($claudeDataRoot in @(
            (Join-Path $userLocal 'Claude-Data'),
            (Join-Path $userRoam 'Claude'),
            (Join-Path $profilePath '.local\share\claude')
        )) {
            if (Test-Path -LiteralPath $claudeDataRoot) {
                foreach ($leafPat in @('claude*.exe', 'cowork-svc.exe')) {
                    foreach ($hit in @(Invoke-DirCapture -Root $claudeDataRoot -Leaf $leafPat)) {
                        $lk = $hit.ToLowerInvariant()
                        if (-not $seen.ContainsKey($lk)) { $seen[$lk] = $true; $found.Add($hit) | Out-Null }
                    }
                }
            }
        }

        # T-34: npm global .bin\ (user scope) for MCP CLI wrappers. The general enumeration
        # path skips \node_modules\ (too noisy; one npm tree can have 1000s of entries), but
        # .bin\ is where npm puts actual executables after a global install.
        $userBinRoot = Join-Path $userRoam 'npm\node_modules\.bin'
        if (Test-Path -LiteralPath $userBinRoot) {
            Get-ChildItem -LiteralPath $userBinRoot -File -ErrorAction SilentlyContinue | ForEach-Object {
                $leaf = $_.Name.ToLowerInvariant()
                if (($leaf -like '*.exe') -or ($leaf -like '*.cmd')) {
                    $lk = $_.FullName.ToLowerInvariant()
                    if (-not $seen.ContainsKey($lk)) { $seen[$lk] = $true; $found.Add($_.FullName) | Out-Null }
                }
            }
        }
    }

    # Running AI/MCP processes (covers portable installs on D:\ etc.). Machine-wide:
    # Win32_Process.ExecutablePath is an absolute real path, so the scan catches every
    # user's live processes even when the enumeration is executed under SYSTEM.
    $procs = Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue
    foreach ($proc in @($procs)) {
        if ([string]::IsNullOrWhiteSpace($proc.ExecutablePath)) { continue }
        $leaf = [System.IO.Path]::GetFileName($proc.ExecutablePath).ToLowerInvariant()
        if ($names -contains $leaf) { Add-Target $proc.ExecutablePath }
        if ($leaf -like 'language_server*.exe') { Add-Target $proc.ExecutablePath }
    }

    # Machine-wide tail.
    foreach ($hit in @(Invoke-DirCapture -Root 'C:\Program Files\WindowsApps' -Leaf 'claude.exe')) { Add-Target $hit }
    foreach ($hit in @(Invoke-DirCapture -Root 'C:\Program Files\WindowsApps' -Leaf 'chrome-native-host.exe')) { Add-Target $hit }

    $platformHelper = 'C:\Program Files\Google\Chrome\Application\PlatformExperienceHelper\platform_experience_helper.exe'
    if (Test-Path -LiteralPath $platformHelper) {
        $lk = $platformHelper.ToLowerInvariant()
        if (-not $seen.ContainsKey($lk)) { $seen[$lk] = $true; $found.Add($platformHelper) | Out-Null }
    }

    foreach ($pkgGlob in @('C:\Program Files\WindowsApps\OpenAI.Codex_*', 'C:\Program Files\WindowsApps\OpenAI.ChatGPT*', 'C:\Program Files\WindowsApps\Claude_*', 'C:\Program Files\WindowsApps\AnthropicPBC.*')) {
        Get-Item -Path $pkgGlob -ErrorAction SilentlyContinue | ForEach-Object {
            Get-ChildItem -LiteralPath $_.FullName -Recurse -Depth 6 -Filter '*.exe' -File -ErrorAction SilentlyContinue | ForEach-Object {
                $lk = $_.FullName.ToLowerInvariant()
                if (-not $seen.ContainsKey($lk)) { $seen[$lk] = $true; $found.Add($_.FullName) | Out-Null }
            }
        }
    }

    # Lean network-runtime coverage for OpenAI.CodexPrimaryRuntime* (avoids 200+ local git/msys text tools).
    $codexNetLeaves = @('node.exe','python.exe','pythonw.exe','codex.exe','claude.exe','curl.exe','git.exe','git-remote-https.exe','git-remote-http.exe','git-http-fetch.exe','git-http-push.exe','uv.exe','uvx.exe')
    Get-Item -Path 'C:\Program Files\WindowsApps\OpenAI.CodexPrimaryRuntime*' -ErrorAction SilentlyContinue | ForEach-Object {
        Get-ChildItem -LiteralPath $_.FullName -Recurse -Depth 5 -Filter '*.exe' -File -ErrorAction SilentlyContinue | ForEach-Object {
            if ($codexNetLeaves -contains $_.Name.ToLowerInvariant()) {
                $lk = $_.FullName.ToLowerInvariant()
                if (-not $seen.ContainsKey($lk)) { $seen[$lk] = $true; $found.Add($_.FullName) | Out-Null }
            }
        }
    }

    # ProgramFiles npm .bin\ (machine scope; per-profile .bin\ is handled inside the loop above).
    $pfBinRoot = Join-Path ${env:ProgramFiles} 'nodejs\node_modules\.bin'
    if (-not [string]::IsNullOrWhiteSpace($pfBinRoot) -and (Test-Path -LiteralPath $pfBinRoot)) {
        Get-ChildItem -LiteralPath $pfBinRoot -File -ErrorAction SilentlyContinue | ForEach-Object {
            $leaf = $_.Name.ToLowerInvariant()
            if (($leaf -like '*.exe') -or ($leaf -like '*.cmd')) {
                $lk = $_.FullName.ToLowerInvariant()
                if (-not $seen.ContainsKey($lk)) { $seen[$lk] = $true; $found.Add($_.FullName) | Out-Null }
            }
        }
    }

    # GoogleUpdater versioned updater.exe (ensures manual Chrome updates only exit via tunnel).
    foreach ($guRoot in @('C:\Program Files (x86)\Google\GoogleUpdater', 'C:\Program Files\Google\GoogleUpdater')) {
        if (Test-Path -LiteralPath $guRoot) {
            Get-ChildItem -LiteralPath $guRoot -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                $uExe = Join-Path $_.FullName 'updater.exe'
                if (Test-Path -LiteralPath $uExe) {
                    $lk = $uExe.ToLowerInvariant()
                    if (-not $seen.ContainsKey($lk)) { $seen[$lk] = $true; $found.Add($uExe) | Out-Null }
                }
            }
        }
    }
    # v2.5.0: resolve NTFS junctions/symlinks to canonical paths so WFP ALE_APP_ID
    # matches the real image path the OS kernel sees when launching via a junction.
    $canonicalExtras = New-Object System.Collections.Generic.List[string]
    foreach ($p in @($found)) {
        $canon = Resolve-CanonicalFilePath $p
        if (-not [string]::IsNullOrWhiteSpace($canon)) {
            $clow = $canon.ToLowerInvariant()
            if (-not $seen.ContainsKey($clow)) {
                $cleaf = [System.IO.Path]::GetFileName($canon).ToLowerInvariant()
                if (($deny -notcontains $cleaf) -and ($clow -notmatch '\\windows\\system32\\|\\windows\\syswow64\\|\\windows\\winsxs\\|\\private internet access\\|\\amneziawg\\|\\wireguard\\')) {
                    $seen[$clow] = $true
                    $canonicalExtras.Add($canon) | Out-Null
                }
            }
        }
    }
    foreach ($cx in $canonicalExtras) { $found.Add($cx) | Out-Null }
    return @($found)
}

function Get-OutboundSnapshot {
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($name in @('Domain', 'Private', 'Public')) {
        $profile = Get-NetFirewallProfile -Name $name
        $parts.Add($name + '=' + [string]$profile.Enabled + '/' + [string]$profile.DefaultInboundAction + '/' + [string]$profile.DefaultOutboundAction) | Out-Null
    }
    return ($parts -join ',')
}

function Test-ForeignKillSwitchPresent {
    # T-32: detect best-effort markers for other known AI kill-switch kits so we do not
    # silently reset their DefaultOutboundAction=Block. Match on DisplayName prefixes;
    # absence of a match means "we don't know of any", not "there are none".
    $markers = @('ClaudeGuard*', 'Guardian-Switch*', 'CCNest*', 'claude-desktop-killswitch*')
    $hits = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {
        $dn = [string]$_.DisplayName
        $matched = $false
        foreach ($m in $markers) { if ($dn -like $m) { $matched = $true; break } }
        $matched
    })
    return $hits
}

function Invoke-EnsureOutboundAllow {
    param([switch]$AllowResetOfForeignBlock)
    $foreignRules = @(Test-ForeignKillSwitchPresent)
    $changed = New-Object System.Collections.Generic.List[string]
    foreach ($name in @('Domain', 'Private', 'Public')) {
        $profile = Get-NetFirewallProfile -Name $name
        if ([string]$profile.DefaultOutboundAction -eq 'Block') {
            # T-32: do not silently steal another vendor's kill-switch invariant.
            # If their marker rules exist and the caller did not explicitly override,
            # leave the profile Block'ed and return a distinct status so the caller
            # (watchdog / install) can log it.
            if (($foreignRules.Count -gt 0) -and (-not $AllowResetOfForeignBlock)) {
                Write-Warning ('T-32: profile=' + $name + ' DefaultOutboundAction=Block AND another vendor kill-switch detected (' + $foreignRules.Count + ' rules, first: ' + ([string]$foreignRules[0].DisplayName) + '). Pass -AllowResetOfForeignBlock to override.')
                return 'OUTBOUND_REFUSED_FOREIGN_KILLSWITCH'
            }
            Set-NetFirewallProfile -Name $name -DefaultOutboundAction Allow -DefaultInboundAction Block -Enabled True -ErrorAction Stop
            $changed.Add($name) | Out-Null
        }
    }
    if ($changed.Count -eq 0) { return 'OUTBOUND_UNCHANGED' }
    return ('OUTBOUND_CORRECTED_TO_ALLOW ' + ($changed -join ','))
}

function Get-GuardRuleNames {
    $rules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {
            ($_.Name -like 'VPN-Guard-*') -or ($_.DisplayName -like 'VPN-Guard-*') -or ($_.Group -like 'VPN-Guard-*')
        })
    return $rules
}

function Invoke-RemoveGuardRules {
    $rules = @(Get-GuardRuleNames)
    foreach ($rule in $rules) {
        Remove-NetFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue
    }
    return $rules.Count
}

function Add-AiBlockRule {
    param(
        [string]$Name,
        [string]$Program,
        [string[]]$LocalAddresses
    )
    $existing = Get-NetFirewallRule -Name $Name -ErrorAction SilentlyContinue
    if ($null -ne $existing) {
        Remove-NetFirewallRule -Name $Name -ErrorAction Stop
    }
    $desc = 'path=' + $Program
    if ($desc.Length -gt 900) { $desc = $desc.Substring(0, 900) }
    New-NetFirewallRule -Name $Name -DisplayName $Name -Group 'VPN-Guard-AIBlock' -Direction Outbound -Action Block -Profile Any -Program $Program -LocalAddress $LocalAddresses -Description $desc -Enabled True -ErrorAction Stop | Out-Null
}

function Get-HashedGuardNames {
    param([string[]]$Targets)
    $plan = New-Object System.Collections.ArrayList
    $used = @{}
    foreach ($target in @($Targets)) {
        if ([string]::IsNullOrWhiteSpace($target)) { continue }
        $hash = Get-PathHash12 $target
        $base = $hash
        $n = 2
        while ($used.ContainsKey($hash)) {
            $hash = $base.Substring(0, 8) + $n.ToString('x4')
            $n++
        }
        $used[$hash] = $true
        [void]$plan.Add([pscustomobject]@{ Hash = $hash; Program = $target })
    }
    return $plan.ToArray()
}

function Normalize-AddressList {
    param([string[]]$Addresses)
    $clean = New-Object System.Collections.Generic.List[string]
    if ($null -ne $Addresses) {
        foreach ($raw in @($Addresses)) {
            if ($null -eq $raw) { continue }
            foreach ($part in ([string]$raw).Split(',')) {
                $trimmed = $part.Trim().ToLowerInvariant()
                if ($trimmed.Length -gt 0) { $clean.Add($trimmed) | Out-Null }
            }
        }
    }
    if ($clean.Count -eq 0) { return '' }
    $arr = $clean.ToArray()
    [Array]::Sort($arr)
    return ([string]::Join(',', $arr))
}

function Get-GuardFilterFromMap {
    param($Map, $Rule)
    if ($null -eq $Map -or $null -eq $Rule) { return $null }
    foreach ($key in @([string]$Rule.InstanceID, [string]$Rule.Name)) {
        if (($key.Length -gt 0) -and $Map.ContainsKey($key)) { return $Map[$key] }
    }
    return $null
}

function Invoke-ApplyAiBlock {
    param(
        [Parameter(Mandatory = $true)][string]$AllowIp,
        [Parameter(Mandatory = $true)][string]$Mode,
        [switch]$SetupLatch
    )
    if ((-not $SetupLatch) -and (-not (Test-GuardArmed))) {
        throw 'REFUSED: guard is not armed (run install.ps1 first so tunnel service and phase4.ready exist)'
    }
    if ($Mode -eq 'ranges') {
        $v4 = @(Get-V4BlockRanges -AllowIp $AllowIp)
    } elseif ($Mode -eq 'cidr') {
        $v4 = @(Get-V4BlockCidrs -AllowIp $AllowIp)
    } else {
        throw ('unknown address mode ' + $Mode)
    }
    $targets = @(Get-AiExeTargets)
    if ($targets.Count -eq 0) { throw 'no AI executables found; refusing to publish an empty block set' }
    $plan = @(Get-HashedGuardNames -Targets $targets)
    $desired = New-Object System.Collections.ArrayList
    $keep = @{}
    foreach ($item in $plan) {
        $v4Name = 'VPN-Guard-AIBlock-v4-' + $item.Hash
        $v6Name = 'VPN-Guard-AIBlock-v6-' + $item.Hash
        [void]$desired.Add([pscustomobject]@{ Name = $v4Name; Program = $item.Program; Addrs = $v4 })
        [void]$desired.Add([pscustomobject]@{ Name = $v6Name; Program = $item.Program; Addrs = @($script:V6BlockPrefixes) })
        $keep[$v4Name] = $true
        $keep[$v6Name] = $true
    }
    $cim = $null
    $created = 0
    $updated = 0
    $skipped = 0
    $stale = 0
    $errors = 0
    $firstError = ''
    try {
        $cim = New-CimSession
        $rules = @(Get-NetFirewallRule -CimSession $cim -Group 'VPN-Guard-AIBlock' -ErrorAction SilentlyContinue | Where-Object {
                ([string]$_.Group -eq 'VPN-Guard-AIBlock') -or ([string]$_.DisplayGroup -eq 'VPN-Guard-AIBlock')
            })
        $addrById = @{}
        foreach ($af in @(Get-NetFirewallAddressFilter -CimSession $cim -ErrorAction SilentlyContinue)) {
            $id = [string]$af.InstanceID
            if (($id.Length -gt 0) -and (-not $addrById.ContainsKey($id))) { $addrById[$id] = $af }
        }
        $appById = @{}
        foreach ($pf in @(Get-NetFirewallApplicationFilter -CimSession $cim -ErrorAction SilentlyContinue)) {
            $id = [string]$pf.InstanceID
            if (($id.Length -gt 0) -and (-not $appById.ContainsKey($id))) { $appById[$id] = $pf }
        }
        $byName = @{}
        foreach ($rule in $rules) {
            $ruleName = [string]$rule.Name
            if (($ruleName.Length -gt 0) -and (-not $byName.ContainsKey($ruleName))) { $byName[$ruleName] = $rule }
        }
        # v2.5.0: COM HNetCfg.FwPolicy2 fast-path for in-place LocalAddresses updates (2-4s vs 60-90s CIM).
        # Skip COM fast-path for any duplicate rule name so CIM recreates it cleanly.
        $comByName = @{}
        $comDupes = @{}
        $useComFast = ($Mode -eq 'ranges')
        if ($useComFast) {
            try {
                $fwCom = New-Object -ComObject HNetCfg.FwPolicy2
                foreach ($cr in $fwCom.Rules) {
                    $cn = [string]$cr.Name
                    if ($cn -like 'VPN-Guard-AIBlock-*') {
                        if ($comByName.ContainsKey($cn)) {
                            $comDupes[$cn] = $true
                        } else {
                            $comByName[$cn] = $cr
                        }
                    }
                }
            } catch {
                $useComFast = $false
            }
        }
        foreach ($want in $desired) {
            try {
                $rName = [string]$want.Name
                $wantAddrs = @($want.Addrs)
                $wantNorm = Normalize-AddressList $wantAddrs
                $existing = $null
                if ($byName.ContainsKey($rName)) { $existing = $byName[$rName] }
                $programMatch = $false
                $enabledOk = $false
                $actionOk = $false
                $dirOk = $false
                $addrOk = $false
                $addrObj = $null
                if ($null -ne $existing) {
                    $enabledOk = ([string]$existing.Enabled -eq 'True')
                    $actionOk = ([string]$existing.Action -eq 'Block')
                    $dirOk = ([string]$existing.Direction -eq 'Outbound')
                    $appObj = Get-GuardFilterFromMap $appById $existing
                    if ($null -ne $appObj) {
                        $programMatch = ([string]$appObj.Program).ToLowerInvariant() -eq ([string]$want.Program).ToLowerInvariant()
                    }
                    $addrObj = Get-GuardFilterFromMap $addrById $existing
                    if ($null -ne $addrObj) {
                        $liveLocalNorm = Normalize-AddressList @($addrObj.LocalAddress)
                        $addrOk = ($liveLocalNorm -eq $wantNorm)
                        if ((-not $addrOk) -and ($kind -eq 'v4')) {
                            $wantMaskNorm = Normalize-AddressList @(Convert-V4CidrToMaskForm $wantAddrs)
                            $addrOk = ($liveLocalNorm -eq $wantMaskNorm)
                        }
                    }
                }
                if (($null -ne $existing) -and $programMatch -and $enabledOk -and $actionOk -and $dirOk -and $addrOk) {
                    $skipped++
                } elseif (($null -ne $existing) -and $programMatch -and $actionOk -and $dirOk -and ($null -ne $addrObj)) {
                    $comUpdated = $false
                    if ($useComFast -and ($rName -like 'VPN-Guard-AIBlock-v4-*') -and $comByName.ContainsKey($rName) -and (-not $comDupes.ContainsKey($rName))) {
                        $wantComStr = ($wantAddrs -join ',')
                        if (-not [string]::IsNullOrWhiteSpace($wantComStr)) {
                            try {
                                $comRule = $comByName[$rName]
                                $comRule.LocalAddresses = $wantComStr
                                if (-not $comRule.Enabled) { $comRule.Enabled = $true }
                                if ((Normalize-AddressList @([string]$comRule.LocalAddresses)) -eq $wantNorm) {
                                    $comUpdated = $true
                                }
                            } catch {
                                $comUpdated = $false
                            }
                        }
                    }
                    if (-not $comUpdated) {
                        Set-NetFirewallAddressFilter -CimSession $cim -InputObject $addrObj -LocalAddress $wantAddrs -ErrorAction Stop
                        if (-not $enabledOk) {
                            Enable-NetFirewallRule -CimSession $cim -Name $rName -ErrorAction Stop
                        }
                    }
                    $updated++
                } else {
                    if ($null -ne $existing) {
                        Remove-NetFirewallRule -CimSession $cim -Name $rName -ErrorAction Stop
                    }
                    $desc = 'path=' + [string]$want.Program
                    if ($desc.Length -gt 900) { $desc = $desc.Substring(0, 900) }
                    New-NetFirewallRule -CimSession $cim -Name $rName -DisplayName $rName -Group 'VPN-Guard-AIBlock' -Direction Outbound -Action Block -Profile Any -Program ([string]$want.Program) -LocalAddress $wantAddrs -Description $desc -Enabled True -ErrorAction Stop | Out-Null
                    $created++
                }
            } catch {
                $errors++
                if ([string]::IsNullOrWhiteSpace($firstError)) { $firstError = [string]$_.Exception.Message }
            }
        }
        if ($errors -gt 0) {
            throw ('AIBlock partial failure count=' + $errors + ' first=' + $firstError)
        }
        foreach ($rule in $rules) {
            $rName = [string]$rule.Name
            if (-not $keep.ContainsKey($rName)) {
                Remove-NetFirewallRule -CimSession $cim -Name $rName -ErrorAction Stop
                $stale++
            }
        }
    } finally {
        if ($null -ne $cim) { Remove-CimSession $cim }
    }
    return ('APPLIED targets=' + $targets.Count + ' rules=' + $keep.Count + ' created=' + $created + ' updated=' + $updated + ' skipped=' + $skipped + ' stale_removed=' + $stale + ' mode=' + $Mode)
}

function Get-AddressMode {
    $path = Join-Path $script:GuardDir 'range-syntax.ok'
    if (Test-Path -LiteralPath $path) {
        $text = [System.IO.File]::ReadAllText($path).Trim().ToLowerInvariant()
        if ($text -eq 'ranges' -or $text -eq 'cidr') { return $text }
    }
    return 'cidr'
}

# T-38: enumerate physical Ethernet/Wi-Fi NICs for the Anthropic-CIDR rule. Pattern
# mirrors apply-os-hygiene.ps1:137. Get-NetAdapter -Physical already excludes most
# virtual adapters; the regex is a defense-in-depth backstop for builds where
# WireGuard/AmneziaWG register as physical.
function Test-VirtualOrTunnelAdapter {
    param($Adapter)
    if ($null -eq $Adapter) { return $true }
    $name = [string]$Adapter.Name
    $desc = [string]$Adapter.InterfaceDescription
    if ($name -eq $script:TunnelAdapter) { return $true }
    if ($name -eq 'wgpia0') { return $true }
    if ($name -match $script:VirtualAdapterPattern) { return $true }
    if ($desc -match $script:VirtualAdapterPattern) { return $true }
    return $false
}

function Get-PhysicalNicNames {
    $nics = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object {
            ($_.Status -eq 'Up') -and
            (-not (Test-VirtualOrTunnelAdapter $_))
        })
    $names = New-Object System.Collections.Generic.List[string]
    foreach ($nic in $nics) {
        $n = [string]$nic.Name
        if ($n.Length -gt 0) { $names.Add($n) | Out-Null }
    }
    return $names.ToArray()
}

function Convert-V4CidrToMaskForm {
    param([string[]]$Cidrs)
    $out = New-Object System.Collections.Generic.List[string]
    foreach ($c in @($Cidrs)) {
        if ([string]::IsNullOrWhiteSpace($c)) { continue }
        $s = $c.Trim()
        if ($s -match '^(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})$') {
            $ipPart = $Matches[1]
            $bits = [int]$Matches[2]
            $maskU32 = if ($bits -le 0) { [uint32]0 } elseif ($bits -ge 32) { [uint32]4294967295 } else { [uint32]([uint64]4294967296 - [uint64][math]::Pow(2, (32 - $bits))) }
            $out.Add($ipPart + '/' + (Convert-U32ToIp $maskU32)) | Out-Null
        } else {
            $out.Add($s) | Out-Null
        }
    }
    return $out.ToArray()
}

# T-38 / v2.5.2: Verify Anthropic destination-CIDR Block rules match expected allow IP and all-NIC scope.
# Accepts both /prefix and dotted-subnet-mask representations returned by Get-NetFirewallAddressFilter on Windows.
function Test-AnthropicCidrLockedToIp {
    param([string]$ExpectedIp = $script:TunnelIp)
    if ([string]::IsNullOrWhiteSpace($ExpectedIp) -or ($ExpectedIp -notmatch '^\d{1,3}(\.\d{1,3}){3}$')) {
        return $false
    }
    $mode = Get-AddressMode
    $v4LocalRaw = if ($mode -eq 'ranges') { @(Get-V4BlockRanges -AllowIp $ExpectedIp) } else { @(Get-V4BlockCidrs -AllowIp $ExpectedIp) }
    $wantV4LocalPrefix = Normalize-AddressList $v4LocalRaw
    $wantV4LocalMask = Normalize-AddressList @(Convert-V4CidrToMaskForm $v4LocalRaw)
    $wantRemoteV4Prefix = Normalize-AddressList @($script:AnthropicCidrsV4)
    $wantRemoteV4Mask = Normalize-AddressList @(Convert-V4CidrToMaskForm @($script:AnthropicCidrsV4))
    $wantRemoteV6 = Normalize-AddressList @($script:AnthropicCidrsV6)
    $wantAny = Normalize-AddressList @('Any')
    $checks = @(
        @{ Name = 'VPN-Guard-Anthropic-CIDR-v4'; LocalAllowed = @($wantV4LocalPrefix, $wantV4LocalMask); RemoteAllowed = @($wantRemoteV4Prefix, $wantRemoteV4Mask); HasRemote = (-not [string]::IsNullOrWhiteSpace($wantRemoteV4Prefix)) }
        @{ Name = 'VPN-Guard-Anthropic-CIDR-v6'; LocalAllowed = @($wantAny); RemoteAllowed = @($wantRemoteV6); HasRemote = (-not [string]::IsNullOrWhiteSpace($wantRemoteV6)) }
    )
    try {
        foreach ($c in $checks) {
            if (-not $c.HasRemote) { continue }
            $r = Get-NetFirewallRule -Name $c.Name -ErrorAction SilentlyContinue
            if ($null -eq $r) { return $false }
            if (([string]$r.Enabled -ne 'True') -or ([string]$r.Action -ne 'Block') -or ([string]$r.Direction -ne 'Outbound')) { return $false }
            $af = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $r -ErrorAction Stop
            $liveLocal = Normalize-AddressList @($af.LocalAddress)
            $liveRemote = Normalize-AddressList @($af.RemoteAddress)
            if (-not ($c.LocalAllowed -contains $liveLocal)) { return $false }
            if (-not ($c.RemoteAllowed -contains $liveRemote)) { return $false }
            $ifF = Get-NetFirewallInterfaceFilter -AssociatedNetFirewallRule $r -ErrorAction Stop
            $aliases = @($ifF.InterfaceAlias | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
            if (($aliases.Count -eq 0) -or (-not ($aliases -contains 'Any'))) { return $false }
        }
        return $true
    } catch {
        return $false
    }
}

# T-38 / v2.5.1: Create or refresh the Anthropic destination-CIDR Block rules across all NICs.
# Second defense layer: NO -Program filter, so ANY process (renamed/portable/unknown AI
# exe, WSL forwarding, extension native host) reaching Anthropic's fixed ranges from any
# local IPv4 other than $AllowIp (plus loopback) or over IPv6 is blocked on all current
# and future adapters (InterfaceAlias=Any). Updates address filters BEFORE widening
# InterfaceAlias and verifies read-back so a mid-update failure never leaves a silent gap.
function Invoke-ApplyAnthropicCidrBlock {
    param([string]$AllowIp = $script:TunnelIp)
    if ([string]::IsNullOrWhiteSpace($AllowIp) -or ($AllowIp -notmatch '^\d{1,3}(\.\d{1,3}){3}$')) {
        throw ('ANTHROPIC_CIDR_INVALID_ALLOW_IP value=' + [string]$AllowIp)
    }
    $mode = Get-AddressMode
    if ($mode -eq 'ranges') {
        $v4Local = @(Get-V4BlockRanges -AllowIp $AllowIp)
    } else {
        $v4Local = @(Get-V4BlockCidrs -AllowIp $AllowIp)
    }
    $plan = @(
        @{ Name = 'VPN-Guard-Anthropic-CIDR-v4'; LocalAddrs = $v4Local; RemoteAddrs = @($script:AnthropicCidrsV4) }
        @{ Name = 'VPN-Guard-Anthropic-CIDR-v6'; LocalAddrs = @('Any'); RemoteAddrs = @($script:AnthropicCidrsV6) }
    )
    $created = 0
    $updated = 0
    foreach ($item in $plan) {
        $rName = [string]$item.Name
        $remoteAddrs = @($item.RemoteAddrs)
        $localAddrs = @($item.LocalAddrs)
        if ($remoteAddrs.Count -eq 0) { continue }
        $existing = Get-NetFirewallRule -Name $rName -ErrorAction SilentlyContinue
        if ($null -ne $existing) {
            # Safe upgrade order: narrow LocalAddress/RemoteAddress FIRST, then widen InterfaceAlias to Any.
            $af = Get-NetFirewallAddressFilter -AssociatedNetFirewallRule $existing -ErrorAction Stop
            Set-NetFirewallAddressFilter -InputObject $af -LocalAddress $localAddrs -RemoteAddress $remoteAddrs -ErrorAction Stop | Out-Null
            Set-NetFirewallRule -Name $rName -Enabled True -Action Block -Direction Outbound -Profile Any -InterfaceAlias Any -Description ('T-38 anthropic-cidr-fallback all-nics allow=' + $AllowIp) -ErrorAction Stop | Out-Null
            $updated++
        } else {
            New-NetFirewallRule -Name $rName -DisplayName $rName `
                -Group 'VPN-Guard-Anthropic-CIDR' `
                -Direction Outbound -Action Block `
                -Profile Any `
                -InterfaceAlias Any `
                -LocalAddress $localAddrs `
                -RemoteAddress $remoteAddrs `
                -Description ('T-38 anthropic-cidr-fallback all-nics allow=' + $AllowIp) `
                -Enabled True -ErrorAction Stop | Out-Null
            $created++
        }
    }
    if (-not (Test-AnthropicCidrLockedToIp -ExpectedIp $AllowIp)) {
        throw ('ANTHROPIC_CIDR_READBACK_MISMATCH allow=' + $AllowIp)
    }
    return ('ANTHROPIC_CIDR_APPLIED scope=all-nics allow=' + $AllowIp + ' mode=' + $mode + ' created=' + $created + ' updated=' + $updated)
}

function Invoke-LockAwgRules {
    $mode = Get-AddressMode
    $primary = Invoke-ApplyAiBlock -AllowIp $script:TunnelIp -Mode $mode
    # T-38 / v2.5.1: second-layer destination-CIDR block across all NICs (fail-loud; callers catch or exit non-zero).
    $cidr = Invoke-ApplyAnthropicCidrBlock -AllowIp $script:TunnelIp
    return ($primary + ' ' + $cidr)
}

function Get-Wgpia0Ipv4 {
    $adapter = Get-NetAdapter -Name 'wgpia0' -ErrorAction SilentlyContinue
    if ($null -eq $adapter) { return $null }
    if ([string]$adapter.Status -ne 'Up') { return $null }
    $ips = @(Get-NetIPAddress -InterfaceAlias 'wgpia0' -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    foreach ($ip in $ips) {
        if (-not [string]::IsNullOrWhiteSpace($ip.IPAddress)) { return [string]$ip.IPAddress }
    }
    return $null
}

function Test-LocBlocked {
    param([string]$Loc)
    if ([string]::IsNullOrWhiteSpace($Loc)) { return $true }
    $upper = $Loc.Trim().ToUpperInvariant()
    return ($script:BlockedCountries -contains $upper)
}

function Invoke-CfTraceCurl {
    # Low-level curl wrapper: always --noproxy, always --interface, so the request cannot
    # route out of a NIC the caller did not ask for. Returns stdout or '' on any failure.
    param([string]$Endpoint, [string]$InterfaceIp, [int]$TimeoutSec = 20)
    if ([string]::IsNullOrWhiteSpace($InterfaceIp)) { return '' }
    $curl = Join-Path $env:SystemRoot 'System32\curl.exe'
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $curl
    $psi.Arguments = '--noproxy * -4 --interface ' + $InterfaceIp + ' --max-time ' + $TimeoutSec + ' -sS ' + $Endpoint
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    foreach ($name in @('http_proxy', 'https_proxy', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'all_proxy')) {
        if ($psi.EnvironmentVariables.ContainsKey($name)) {
            [void]$psi.EnvironmentVariables.Remove($name)
        }
    }
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    try {
        [void]$proc.Start()
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        $waitMs = ($TimeoutSec + 5) * 1000
        if (-not $proc.WaitForExit($waitMs)) {
            try { $proc.Kill() } catch { }
            try { [void]$proc.WaitForExit(3000) } catch { }
            return ''
        }
        $proc.WaitForExit()
        $stdout = ''
        try { $stdout = [string]$outTask.GetAwaiter().GetResult() } catch { $stdout = '' }
        try { $null = $errTask.GetAwaiter().GetResult() } catch { }
        if ($proc.ExitCode -ne 0) { return '' }
        return $stdout
    } catch {
        return ''
    } finally {
        try { $proc.Dispose() } catch { }
    }
}

function Test-IpAssignedLocal {
    param([string]$BindIp)
    if ([string]::IsNullOrWhiteSpace($BindIp)) { return $false }
    $ips = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    foreach ($ip in $ips) {
        if ([string]$ip.IPAddress -eq $BindIp) { return $true }
    }
    return $false
}

function Get-CfTrace {
    param([string]$BindIp = $script:TunnelIp)
    # v2.4 T-28 fix: curl is bound to --interface $BindIp so a down tunnel cannot leak
    # the request via the physical NIC to Cloudflare. UNBOUND return when the bind IP is
    # not locally assigned (fail-closed, never fall back to direct route). Second endpoint
    # (api.ipify.org) is a redundancy fallback that still binds the same interface: when
    # Cloudflare's trace is unreachable but the tunnel IP is up, we at least learn the
    # exit IP (loc/colo unknown then  -  caller must treat FALLBACK_EXIT_IP as not matching
    # ExpectedLoc). BACKUP callers (PIA wgpia0) pass -BindIp explicitly; main-tunnel
    # callers rely on the default $script:TunnelIp.
    # --noproxy * and -4 keep this trace off loopback proxies and off IPv6.
    # Callers print Format-TracePublic (never logs raw user IP).
    if (-not (Test-IpAssignedLocal $BindIp)) {
        return @{ Loc = ''; Colo = ''; Kind = 'UNBOUND'; Ip = '' }
    }
    $stdout = Invoke-CfTraceCurl 'https://www.cloudflare.com/cdn-cgi/trace' $BindIp 20
    if ([string]::IsNullOrWhiteSpace($stdout)) {
        $ipText = Invoke-CfTraceCurl 'https://api.ipify.org?format=text' $BindIp 10
        if (-not [string]::IsNullOrWhiteSpace($ipText)) {
            return @{ Loc = ''; Colo = ''; Kind = 'FALLBACK_EXIT_IP'; Ip = $ipText.Trim() }
        }
        return @{ Loc = ''; Colo = ''; Kind = 'ENDPOINT_UNREACHABLE'; Ip = '' }
    }
    $loc = ''
    $colo = ''
    $ip = ''
    foreach ($line in ($stdout -split "`r?`n")) {
        $trim = $line.Trim()
        if ($trim -match '^loc=(.*)$') { $loc = $Matches[1].Trim().ToUpperInvariant() }
        elseif ($trim -match '^colo=(.*)$') { $colo = $Matches[1].Trim().ToUpperInvariant() }
        elseif ($trim -match '^ip=(.*)$') { $ip = $Matches[1].Trim() }
    }
    $kind = 'OTHER'
    if ([string]::IsNullOrWhiteSpace($loc)) {
        $kind = 'EMPTY'
    } elseif (Test-LocBlocked $loc) {
        $kind = 'BLOCKED_ORIGIN'
    } elseif ($loc -eq $script:ExpectedLoc) {
        if ((-not [string]::IsNullOrWhiteSpace($script:ExpectedExitIp)) -and ($ip -eq $script:ExpectedExitIp)) {
            $kind = 'TARGET_STATIC_EXIT'
        } else {
            $kind = 'TARGET_LOC_EXIT'
        }
    }
    return @{ Loc = $loc; Colo = $colo; Kind = $kind; Ip = $ip }
}

function Format-TracePublic {
    param($Trace)
    return ('loc=' + [string]$Trace.Loc + ' colo=' + [string]$Trace.Colo + ' kind=' + [string]$Trace.Kind)
}

function Test-TunnelIpAssigned {
    return (Test-IpAssignedLocal $script:TunnelIp)
}

function Stop-PiaSoft {
    $main = Get-Service -Name 'PrivateInternetAccessService' -ErrorAction SilentlyContinue
    if (($null -ne $main) -and ($main.Status -eq 'Running') -and (Test-Path -LiteralPath $script:Piactl)) {
        try {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $script:Piactl
            $psi.Arguments = 'disconnect'
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $proc = New-Object System.Diagnostics.Process
            $proc.StartInfo = $psi
            [void]$proc.Start()
            if (-not $proc.WaitForExit(5000)) {
                try { $proc.Kill() } catch { }
            }
        } catch { }
    }
    $wire = Get-Service -Name 'PrivateInternetAccessWireguard' -ErrorAction SilentlyContinue
    if (($null -ne $wire) -and ($wire.Status -eq 'Running')) {
        Stop-Service -Name 'PrivateInternetAccessWireguard' -Force -ErrorAction SilentlyContinue
    }
}

function Start-PiaSoft {
    $main = Get-Service -Name 'PrivateInternetAccessService' -ErrorAction SilentlyContinue
    if (($null -ne $main) -and ($main.Status -ne 'Running')) {
        Start-Service -Name 'PrivateInternetAccessService' -ErrorAction SilentlyContinue
    }
    if (Test-Path -LiteralPath $script:Piactl) {
        if (-not [string]::IsNullOrWhiteSpace($script:BackupPiaRegion)) {
            try {
                $rPsi = New-Object System.Diagnostics.ProcessStartInfo
                $rPsi.FileName = $script:Piactl
                $rPsi.Arguments = 'set region ' + $script:BackupPiaRegion
                $rPsi.UseShellExecute = $false
                $rPsi.CreateNoWindow = $true
                $rProc = New-Object System.Diagnostics.Process
                $rProc.StartInfo = $rPsi
                [void]$rProc.Start()
                [void]$rProc.WaitForExit(5000)
            } catch { }
        }
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $script:Piactl
        $psi.Arguments = 'connect'
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        [void]$proc.Start()
        [void]$proc.WaitForExit()
    }
}

function Start-AwgTunnelService {
    if (-not (Test-TunnelServicePresent)) { throw ('tunnel service is missing: ' + $script:TunnelService) }
    try { & sc.exe config $script:TunnelService start= auto | Out-Null } catch { }
    try { & sc.exe failure $script:TunnelService reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null } catch { }
    Start-Service -Name $script:TunnelService -ErrorAction Stop
}

function Stop-AwgTunnelService {
    param([switch]$DisableStartup)
    if (-not (Test-TunnelServicePresent)) { return }
    if ($DisableStartup) {
        try { & sc.exe config $script:TunnelService start= disabled | Out-Null } catch { }
        try { & sc.exe failure $script:TunnelService reset= 0 actions= "" | Out-Null } catch { }
    }
    $svc = Get-Service -Name $script:TunnelService -ErrorAction SilentlyContinue
    if (($null -ne $svc) -and ($svc.Status -ne 'Stopped')) {
        try { Stop-Service -Name $script:TunnelService -Force -NoWait -ErrorAction SilentlyContinue } catch { }
        try { & sc.exe stop $script:TunnelService | Out-Null } catch { }
        $deadline = (Get-Date).AddSeconds(15)
        while ((Get-Date) -lt $deadline) {
            $cur = Get-Service -Name $script:TunnelService -ErrorAction SilentlyContinue
            if (($null -eq $cur) -or ($cur.Status -eq 'Stopped')) { return }
            Start-Sleep -Milliseconds 300
        }
    }
}

function Restart-AwgTunnelService {
    if (-not (Test-TunnelServicePresent)) { throw ('tunnel service is missing: ' + $script:TunnelService) }
    Stop-AwgTunnelService
    Start-AwgTunnelService
}

function Convert-HandshakeTextToSeconds {
    param([string]$Text)
    $lower = $Text.ToLowerInvariant()
    if ($lower -match 'now|just now') { return 0 }
    $days = 0
    $hours = 0
    $minutes = 0
    $seconds = 0
    $any = $false
    if ($lower -match '(\d+)\s*day') { $days = [int]$Matches[1]; $any = $true }
    if ($lower -match '(\d+)\s*hour') { $hours = [int]$Matches[1]; $any = $true }
    if ($lower -match '(\d+)\s*minute') { $minutes = [int]$Matches[1]; $any = $true }
    if ($lower -match '(\d+)\s*second') { $seconds = [int]$Matches[1]; $any = $true }
    if (-not $any) { return $null }
    return ($days * 86400) + ($hours * 3600) + ($minutes * 60) + $seconds
}

function Get-HandshakeAgeSeconds {
    # Returns $null when the handshake line is missing. Never logs keys or raw CLI output.
    # SingBox has no `wg show` CLI: treat the tunnel as healthy ONLY when the service is
    # Running, the tunnel IP is assigned, and Get-CfTrace confirms a verified target exit
    # (TARGET_STATIC_EXIT or TARGET_LOC_EXIT) - never accept BLOCKED_ORIGIN / OTHER / FALLBACK.
    if ($script:ResolvedTunnelClient -eq 'SingBox') {
        $sbSvc = Get-Service -Name $script:TunnelService -ErrorAction SilentlyContinue
        if (($null -eq $sbSvc) -or ($sbSvc.Status -ne 'Running')) { return $null }
        if (-not (Test-TunnelIpAssigned)) { return $null }
        try {
            $trace = Get-CfTrace
            $goodKinds = @('TARGET_STATIC_EXIT', 'TARGET_LOC_EXIT')
            if ($goodKinds -contains [string]$trace.Kind) { return 0 }
            return $null
        } catch {
            return $null
        }
    }
    if (-not (Test-Path -LiteralPath $script:TunnelCli)) { return $null }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $script:TunnelCli
    $psi.Arguments = 'show ' + $script:TunnelAdapter
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    $stdout = ''
    try {
        [void]$proc.Start()
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        # Drain stdout/stderr asynchronously before WaitForExit to prevent pipe deadlocks.
        if (-not $proc.WaitForExit(10000)) {
            try { $proc.Kill() } catch { }
            try { [void]$proc.WaitForExit(3000) } catch { }
            return $null
        }
        $proc.WaitForExit()
        try { $stdout = [string]$outTask.GetAwaiter().GetResult() } catch { $stdout = '' }
        try { $null = $errTask.GetAwaiter().GetResult() } catch { }
    } catch {
        return $null
    } finally {
        try { $proc.Dispose() } catch { }
    }
    $age = $null
    foreach ($line in ($stdout -split "`r?`n")) {
        if ($line -match 'latest handshake:\s*(.*)$') {
            $age = Convert-HandshakeTextToSeconds $Matches[1]
        }
    }
    return $age
}

function Test-AiNodeProcess {
    param([string]$Path, [string]$CommandLine)
    $blob = ($Path + ' ' + $CommandLine).ToLowerInvariant()
    $needles = @('\uv\tools\', 'antigravity', 'opencode', 'codex', 'claude', '\mcp', 'grok', 'cloakbrowser', 'scrapling', 'playwright', 'patchright')
    foreach ($needle in $needles) {
        if ($blob.Contains($needle)) { return $true }
    }
    return $false
}

function Stop-AiProcesses {
    param([switch]$IncludeChrome, [switch]$WhatIf, [switch]$ConfirmKill)
    $script:LastGuardExit = 2
    if ((-not $WhatIf) -and (-not $ConfirmKill)) {
        Write-Output 'REFUSED: pass -WhatIf or -ConfirmKill'
        return
    }
    if ($ConfirmKill -and -not $WhatIf -and -not (Test-GuardArmed)) {
        Write-GuardLog 'ai-guard.log' 'REFUSED confirm-kill reason=guard-not-armed'
        Write-Output 'REFUSED: guard is not armed. No processes were killed.'
        return
    }
    $kill = @{
        'claude.exe' = $true
        'claude-code.exe' = $true
        'codex.exe' = $true
        'opencode.exe' = $true
        'opencode-cli.exe' = $true
        'opencode-pty.exe' = $true
        'chrome-native-host.exe' = $true
        'antigravity.exe' = $true
        'agy.exe' = $true
        'cursor.exe' = $true
        'windsurf.exe' = $true
        'chatgpt.exe' = $true
        'gemini.exe' = $true
        'grok.exe' = $true
    }
    $procs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
    $count = 0
    foreach ($proc in $procs) {
        $name = [string]$proc.Name
        if ([string]::IsNullOrWhiteSpace($name)) { continue }
        $leaf = $name.ToLowerInvariant()
        if ($leaf -eq 'msedge.exe') { continue }
        $path = [string]$proc.ExecutablePath
        $take = $false
        if ($kill.ContainsKey($leaf)) { $take = $true }
        if ($IncludeChrome -and ($leaf -eq 'chrome.exe')) { $take = $true }
        if ($leaf -like 'language_server*.exe') {
            if ($path.ToLowerInvariant() -match 'antigravity') { $take = $true }
        }
        if ($leaf -eq 'node.exe') {
            if (Test-AiNodeProcess -Path $path -CommandLine ([string]$proc.CommandLine)) { $take = $true }
        }
        if (-not $take) { continue }
        $count++
        $shown = $path
        if ([string]::IsNullOrWhiteSpace($shown)) { $shown = '(no-path)' }
        $line = 'pid=' + $proc.ProcessId + ' name=' + $name + ' path=' + $shown
        if ($WhatIf) {
            Write-GuardLog 'ai-guard.log' ('WHATIF ' + $line)
            Write-Output ('WHATIF ' + $line)
        } else {
            try {
                Stop-Process -Id $proc.ProcessId -Force -ErrorAction Stop
                Write-GuardLog 'ai-guard.log' ('STOPPED ' + $line)
                Write-Output ('STOPPED ' + $line)
            } catch {
                Write-GuardLog 'ai-guard.log' ('DENIED ' + $line)
                Write-Output ('DENIED ' + $line)
            }
        }
    }
    Write-Output ('PROCESS_COUNT=' + $count)
    $script:LastGuardExit = 0
    return
}

function Clear-GuardHostsMarkers {
    $path = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    if (-not (Test-Path -LiteralPath $path)) { return 0 }
    $bytes = [System.IO.File]::ReadAllBytes($path)
    if ($bytes.Length -eq 0) { return 0 }
    $text = [System.IO.File]::ReadAllText($path)
    $lines = $text -split "`r?`n", -1
    $kept = New-Object System.Collections.Generic.List[string]
    $removed = 0
    foreach ($line in $lines) {
        if ($line -match '(?i)vpn-guard') {
            $removed++
            continue
        }
        $kept.Add($line) | Out-Null
    }
    if ($removed -eq 0) { return 0 }
    $utf8 = New-Object System.Text.UTF8Encoding $false
    $joined = [string]::Join("`r`n", @($kept))
    if ($joined.Trim().Length -eq 0) {
        [System.IO.File]::WriteAllBytes($path, (New-Object byte[] 0))
    } else {
        [System.IO.File]::WriteAllText($path, $joined, $utf8)
    }
    return $removed
}

function Disable-GuardTasks {
    $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like 'VPN-Guard*' })
    $count = 0
    foreach ($task in $tasks) {
        Disable-ScheduledTask -TaskName $task.TaskName -TaskPath $task.TaskPath -ErrorAction SilentlyContinue | Out-Null
        $count++
    }
    return $count
}

function Uninstall-AwgTunnelIfPresent {
    if (-not (Test-TunnelServicePresent)) { return 'SERVICE_ABSENT' }
    # Disable service + clear SCM crash-recovery actions BEFORE stopping so SCM cannot resurrect it.
    try { Stop-AwgTunnelService -DisableStartup } catch { }
    if ($script:ResolvedTunnelClient -eq 'SingBox') {
        return 'SINGBOX_STOPPED_DISABLED'
    }
    if (-not (Test-Path -LiteralPath $script:TunnelGui)) {
        return 'TUNNEL_BINARY_MISSING start=disabled'
    }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $script:TunnelGui
    $psi.Arguments = '/uninstalltunnelservice "' + $script:TunnelAdapter + '"'
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    try {
        [void]$proc.Start()
        if (-not $proc.WaitForExit(20000)) {
            try { $proc.Kill() } catch { }
            try { [void]$proc.WaitForExit(3000) } catch { }
            return 'UNINSTALL_TIMEOUT_KILLED start=disabled'
        }
        return ('UNINSTALL_EXIT=' + $proc.ExitCode)
    } catch {
        return ('UNINSTALL_ERROR start=disabled')
    } finally {
        try { $proc.Dispose() } catch { }
    }
}

function Test-AiBlockLockedToIp {
    param([Parameter(Mandatory = $true)][string]$ExpectedIp)
    $mode = Get-AddressMode
    if ($mode -eq 'ranges') {
        $v4addrs = @(Get-V4BlockRanges -AllowIp $ExpectedIp)
    } elseif ($mode -eq 'cidr') {
        $v4addrs = @(Get-V4BlockCidrs -AllowIp $ExpectedIp)
    } else {
        return $false
    }
    $wantV4Norm = Normalize-AddressList $v4addrs
    $wantV4MaskNorm = Normalize-AddressList @(Convert-V4CidrToMaskForm $v4addrs)
    $wantV6Norm = Normalize-AddressList @($script:V6BlockPrefixes)
    $targets = @(Get-AiExeTargets)
    $plan = @(Get-HashedGuardNames -Targets $targets)
    $expected = @{}
    foreach ($item in $plan) {
        $expected['VPN-Guard-AIBlock-v4-' + $item.Hash] = @{ Program = $item.Program; Kind = 'v4' }
        $expected['VPN-Guard-AIBlock-v6-' + $item.Hash] = @{ Program = $item.Program; Kind = 'v6' }
    }
    $cim = $null
    try {
        $cim = New-CimSession
        $rules = @(Get-NetFirewallRule -CimSession $cim -Group 'VPN-Guard-AIBlock' -ErrorAction SilentlyContinue | Where-Object {
                ([string]$_.Group -eq 'VPN-Guard-AIBlock') -or ([string]$_.DisplayGroup -eq 'VPN-Guard-AIBlock')
            })
        if ($rules.Count -ne (2 * $targets.Count)) { return $false }
        $addrById = @{}
        foreach ($af in @(Get-NetFirewallAddressFilter -CimSession $cim -ErrorAction SilentlyContinue)) {
            $id = [string]$af.InstanceID
            if (($id.Length -gt 0) -and (-not $addrById.ContainsKey($id))) { $addrById[$id] = $af }
        }
        $appById = @{}
        foreach ($pf in @(Get-NetFirewallApplicationFilter -CimSession $cim -ErrorAction SilentlyContinue)) {
            $id = [string]$pf.InstanceID
            if (($id.Length -gt 0) -and (-not $appById.ContainsKey($id))) { $appById[$id] = $pf }
        }
        $byName = @{}
        foreach ($rule in $rules) {
            $ruleName = [string]$rule.Name
            if (($ruleName.Length -gt 0) -and (-not $byName.ContainsKey($ruleName))) { $byName[$ruleName] = $rule }
        }
        foreach ($name in @($expected.Keys)) {
            if (-not $byName.ContainsKey($name)) { return $false }
            $rule = $byName[$name]
            if ([string]$rule.Enabled -ne 'True') { return $false }
            if ([string]$rule.Action -ne 'Block') { return $false }
            if ([string]$rule.Direction -ne 'Outbound') { return $false }
            $appObj = Get-GuardFilterFromMap $appById $rule
            if ($null -eq $appObj) { return $false }
            $wantProg = [string]$expected[$name].Program
            if (([string]$appObj.Program).ToLowerInvariant() -ne $wantProg.ToLowerInvariant()) { return $false }
            $addrObj = Get-GuardFilterFromMap $addrById $rule
            if ($null -eq $addrObj) { return $false }
            $liveNorm = Normalize-AddressList @($addrObj.LocalAddress)
            if ([string]$expected[$name].Kind -eq 'v6') {
                if ($liveNorm -ne $wantV6Norm) { return $false }
            } else {
                if (($liveNorm -ne $wantV4Norm) -and ($liveNorm -ne $wantV4MaskNorm)) { return $false }
            }
        }
        return $true
    } catch {
        return $false
    } finally {
        if ($null -ne $cim) { Remove-CimSession $cim }
    }
}

function Clear-WatchdogStateFiles {
    foreach ($name in @('pause-until.txt', 'fail-count.txt', 'tunnel-down-since.txt', 'paused-net-sig.txt', 'paused-topo-sig.txt', 'last-pause-reset.txt')) {
        $path = Join-Path $script:GuardDir $name
        if (Test-Path -LiteralPath $path) {
            Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        }
    }
}

function Get-PhysicalNetworkState {
    $hasGw = $false
    $hasInet = $false
    $lines = New-Object System.Collections.Generic.List[string]
    $topoLines = New-Object System.Collections.Generic.List[string]
    $adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
            ($_.Status -eq 'Up') -and (-not (Test-VirtualOrTunnelAdapter $_))
        })
    foreach ($ad in $adapters) {
        $hop = ''
        $conn = ''
        $cfg = $null
        try { $cfg = Get-NetIPConfiguration -InterfaceIndex $ad.ifIndex -ErrorAction SilentlyContinue } catch { $cfg = $null }
        if ($null -ne $cfg) {
            foreach ($gw in @($cfg.IPv4DefaultGateway)) {
                if ($null -eq $gw) { continue }
                $next = [string]$gw.NextHop
                if (-not [string]::IsNullOrWhiteSpace($next)) {
                    $hop = $next.Trim()
                    $hasGw = $true
                    break
                }
            }
        }
        $prof = $null
        try { $prof = Get-NetConnectionProfile -InterfaceIndex $ad.ifIndex -ErrorAction SilentlyContinue } catch { $prof = $null }
        if ($null -ne $prof) {
            $conn = [string]$prof.IPv4Connectivity
            if ($conn -eq 'Internet') { $hasInet = $true }
        }
        $lines.Add([string]$ad.Name + '|' + $hop + '|' + $conn) | Out-Null
        $topoLines.Add([string]$ad.Name + '|' + $hop) | Out-Null
    }
    $arr = $lines.ToArray()
    if ($arr.Count -gt 1) { [Array]::Sort($arr) }
    $payload = [string]::Join("`n", $arr)
    $tArr = $topoLines.ToArray()
    if ($tArr.Count -gt 1) { [Array]::Sort($tArr) }
    $topoPayload = [string]::Join("`n", $tArr)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($payload)
        $hash = $sha.ComputeHash($bytes)
        $hex = ([System.BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
        $sig = $hex.Substring(0, 16)
        $tBytes = [System.Text.Encoding]::UTF8.GetBytes($topoPayload)
        $tHash = $sha.ComputeHash($tBytes)
        $tHex = ([System.BitConverter]::ToString($tHash)).Replace('-', '').ToLowerInvariant()
        $topoSig = $tHex.Substring(0, 16)
    } finally {
        $sha.Dispose()
    }
    return [pscustomobject]@{ HasGateway = $hasGw; HasInternet = $hasInet; Signature = $sig; TopologySig = $topoSig }
}

# === v2.3 Universal Local-Only Browser Isolation (WFP + IFEO FilterFullPath Launch Block) ===

function Test-LocalLaunchBlockFlag {
    return (Test-Path -LiteralPath (Join-Path $script:GuardDir 'rb-launch-block.on'))
}

function Set-LocalLaunchBlockFlag {
    $path = Join-Path $script:GuardDir 'rb-launch-block.on'
    [System.IO.File]::WriteAllText($path, "local_browser_launch_block_on`r`n", (New-Object System.Text.UTF8Encoding $false))
}

function Remove-LocalLaunchBlockFlag {
    $path = Join-Path $script:GuardDir 'rb-launch-block.on'
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue }
}

function Get-LocalOnlyBrowserTargets {
    if ($script:SingleBrowserMode) { return @() }
    $candidates = New-Object System.Collections.Generic.List[string]
    foreach ($p in @($script:LocalOnlyBrowserPaths)) {
        if (-not [string]::IsNullOrWhiteSpace($p)) { $candidates.Add($p) | Out-Null }
    }
    $found = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    foreach ($candidate in $candidates) {
        if (-not (Test-Path -LiteralPath $candidate)) { continue }
        $item = Get-Item -LiteralPath $candidate -ErrorAction SilentlyContinue
        if ($null -eq $item -or $item.PSIsContainer) { continue }
        $full = $item.FullName
        $low = $full.ToLowerInvariant()
        if ($seen.ContainsKey($low)) { continue }
        $seen[$low] = $true
        $found.Add($full) | Out-Null
        # Also include Firefox helper launchers & Yandex versioned browser.exe in sibling directory
        $dir = $item.DirectoryName
        if ($low -match 'firefox\.exe$') {
            foreach ($helper in @('private_browsing.exe', 'desktop-launcher.exe', 'crashhelper.exe', 'crashreporter.exe', 'updater.exe')) {
                $hp = Join-Path $dir $helper
                if (Test-Path -LiteralPath $hp) {
                    $hl = $hp.ToLowerInvariant()
                    if (-not $seen.ContainsKey($hl)) { $seen[$hl] = $true; $found.Add($hp) | Out-Null }
                }
            }
        }
    }
    return @($found)
}

function Get-LocalOnlyInteractiveTargets {
    if ($script:SingleBrowserMode) { return @() }
    $all = @(Get-LocalOnlyBrowserTargets)
    $interactive = New-Object System.Collections.Generic.List[string]
    $nonInteractive = @('crashhelper.exe', 'crashreporter.exe', 'updater.exe', 'service_update.exe', 'maintenanceservice.exe')
    foreach ($p in $all) {
        $leaf = [System.IO.Path]::GetFileName($p).ToLowerInvariant()
        if ($nonInteractive -notcontains $leaf) { $interactive.Add($p) | Out-Null }
    }
    return @($interactive)
}

function Invoke-ApplyLocalOnlyBlock {
    param([Parameter(Mandatory = $true)][string]$TunnelIp)
    $targets = @(Get-LocalOnlyBrowserTargets)
    if ($targets.Count -eq 0) { return 'LOCALONLY_SKIPPED targets=0' }
    $plan = @(Get-HashedGuardNames -Targets $targets)
    $desired = New-Object System.Collections.ArrayList
    $keep = @{}
    foreach ($item in $plan) {
        $v4Name = 'VPN-Guard-LocalOnly-v4-' + $item.Hash
        $v6Name = 'VPN-Guard-LocalOnly-v6-' + $item.Hash
        [void]$desired.Add([pscustomobject]@{ Name = $v4Name; Program = $item.Program; Addrs = @($TunnelIp) })
        [void]$desired.Add([pscustomobject]@{ Name = $v6Name; Program = $item.Program; Addrs = @($script:V6BlockPrefixes) })
        $keep[$v4Name] = $true
        $keep[$v6Name] = $true
    }
    $cim = $null
    try {
        $cim = New-CimSession
        $rules = @(Get-NetFirewallRule -CimSession $cim -Group 'VPN-Guard-LocalOnly' -ErrorAction SilentlyContinue)
        $byName = @{}
        foreach ($r in $rules) { $byName[[string]$r.Name] = $r }
        foreach ($want in $desired) {
            $rName = [string]$want.Name
            if ($byName.ContainsKey($rName)) {
                Remove-NetFirewallRule -CimSession $cim -Name $rName -ErrorAction SilentlyContinue
            }
            New-NetFirewallRule -CimSession $cim -Name $rName -DisplayName $rName -Group 'VPN-Guard-LocalOnly' -Direction Outbound -Action Block -Profile Any -Program ([string]$want.Program) -LocalAddress @($want.Addrs) -Enabled True -ErrorAction Stop | Out-Null
        }
        foreach ($r in $rules) {
            if (-not $keep.ContainsKey([string]$r.Name)) {
                Remove-NetFirewallRule -CimSession $cim -Name ([string]$r.Name) -ErrorAction SilentlyContinue
            }
        }
    } finally {
        if ($null -ne $cim) { Remove-CimSession $cim }
    }
    return ('LOCALONLY_APPLIED targets=' + $targets.Count + ' rules=' + $keep.Count)
}

function Stop-LocalOnlyBrowsers {
    $targets = @(Get-LocalOnlyBrowserTargets)
    if ($targets.Count -eq 0) { return }
    $targetSet = @{}
    foreach ($t in $targets) { $targetSet[$t.ToLowerInvariant()] = $true }
    $procs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
    foreach ($proc in $procs) {
        $p = [string]$proc.ExecutablePath
        if ([string]::IsNullOrWhiteSpace($p)) { continue }
        if ($targetSet.ContainsKey($p.ToLowerInvariant())) {
            try { Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue } catch { }
        }
    }
}

function Enable-LocalBrowserLaunchBlock {
    if ($script:SingleBrowserMode -or (-not $script:EnableLocalBrowserLaunchBlock)) {
        return 'IFEO_LOCAL_SKIPPED'
    }
    $targets = @(Get-LocalOnlyInteractiveTargets)
    if ($targets.Count -eq 0) { return 'IFEO_LOCAL_SKIPPED targets=0' }
    $vbsPath = Join-Path $script:GuardDir 'local-browser-blocked.vbs'
    if (-not (Test-Path -LiteralPath $vbsPath)) {
        $vbs = @(
            'Option Explicit',
            'On Error Resume Next',
            'Dim sh, user, msg',
            'Set sh = CreateObject("WScript.Shell")',
            'user = UCase(sh.ExpandEnvironmentStrings("%USERNAME%"))',
            'If user <> "" And user <> "SYSTEM" And Right(user, 1) <> "$" Then',
            '  msg = "This local-only browser is blocked while your AI VPN tunnel is ON to prevent mixing home traffic with your dedicated VPN IP." & vbCrLf & vbCrLf & "Click VPN OFF on Desktop to close AI tools and unlock local browsers immediately."',
            '  sh.Popup msg, 12, "VPN-Guard: Proxy ON", 48',
            'End If',
            'WScript.Quit 1'
        ) -join "`r`n"
        [System.IO.File]::WriteAllText($vbsPath, $vbs + "`r`n", [System.Text.Encoding]::Unicode)
    }
    # Intentionally omit //B so WshShell.Popup displays a clear explanation to the user.
    $debuggerCmd = 'C:\Windows\System32\wscript.exe "' + $vbsPath + '"'
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    )
    $applied = 0
    foreach ($full in $targets) {
        $leaf = [System.IO.Path]::GetFileName($full)
        $subName = 'vpnguard_' + (Get-PathHash12 $full).Substring(0, 8)
        foreach ($root in $roots) {
            if (-not (Test-Path -LiteralPath $root)) { continue }
            $exeKey = Join-Path $root $leaf
            if (Test-Path -LiteralPath $exeKey) {
                $existingDbg = (Get-ItemProperty -LiteralPath $exeKey -Name 'Debugger' -ErrorAction SilentlyContinue).Debugger
                if (-not [string]::IsNullOrWhiteSpace([string]$existingDbg)) {
                    Write-GuardLog 'vpn-toggle.log' ('WARN third-party IFEO Debugger on ' + $leaf + '; skipping IFEO')
                    continue
                }
            }
            $subKey = Join-Path $exeKey $subName
            New-Item -Path $subKey -Force -ErrorAction Stop | Out-Null
            New-ItemProperty -Path $exeKey -Name 'UseFilter' -Value 1 -PropertyType DWord -Force -ErrorAction Stop | Out-Null
            New-ItemProperty -Path $subKey -Name 'FilterFullPath' -Value $full -PropertyType String -Force -ErrorAction Stop | Out-Null
            New-ItemProperty -Path $subKey -Name 'Debugger' -Value $debuggerCmd -PropertyType String -Force -ErrorAction Stop | Out-Null
            New-ItemProperty -Path $subKey -Name 'VPNGuardRb' -Value 1 -PropertyType DWord -Force -ErrorAction Stop | Out-Null
        }
        $applied++
    }
    return ('IFEO_LOCAL_ENABLED targets=' + $applied)
}

function Disable-LocalBrowserLaunchBlock {
    Remove-LocalLaunchBlockFlag
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    )
    $removed = 0
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($exeKey in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
            $ours = @(Get-ChildItem -LiteralPath $exeKey.PSPath -ErrorAction SilentlyContinue | Where-Object {
                ($_.PSChildName -like 'vpnguard_*') -or ((Get-ItemProperty -LiteralPath $_.PSPath -Name 'VPNGuardRb' -ErrorAction SilentlyContinue).VPNGuardRb -eq 1)
            })
            if ($ours.Count -eq 0) { continue }
            foreach ($sub in $ours) {
                Remove-Item -LiteralPath $sub.PSPath -Recurse -Force -ErrorAction SilentlyContinue
                $removed++
            }
            $remSubs = @(Get-ChildItem -LiteralPath $exeKey.PSPath -ErrorAction SilentlyContinue)
            if ($remSubs.Count -eq 0) {
                Remove-ItemProperty -LiteralPath $exeKey.PSPath -Name 'UseFilter' -ErrorAction SilentlyContinue
                $props = (Get-Item -LiteralPath $exeKey.PSPath -ErrorAction SilentlyContinue).Property
                if (($null -eq $props) -or (@($props).Count -eq 0)) {
                    Remove-Item -LiteralPath $exeKey.PSPath -Force -ErrorAction SilentlyContinue
                }
            }
        }
    }
    return ('IFEO_LOCAL_DISABLED removed=' + $removed)
}
