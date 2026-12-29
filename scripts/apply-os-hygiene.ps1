# VPN-Guard v2 Windows 10/11 OS Hygiene Hardening Script
# Closes OS-level geo/network leak vectors without breaking Windows networking:
#   - DisableIPv6           : Unbinds ms_tcpip6 on active physical NICs + disables Teredo/6to4/ISATAP
#   - SetDnsCloudflare      : OPT-IN. Sets 1.1.1.1 / 1.0.0.1 on physical NICs.
#     WHY DHCP IS THE -All DEFAULT: inside the VPN tunnel, tunnel DNS + SMHNR=1 + DoH=off
#     already prevent DNS leaks. Hardcoding 1.1.1.1 on physical Wi-Fi/Ethernet breaks
#     captive portals and ISPs that block UDP/53 to 1.1.1.1. Pass -SetDnsCloudflare
#     only when the operator explicitly wants it and the ISP allows UDP/53 to 1.1.1.1.
#   - UseDhcpWifiDns        : Reset physical NIC IPv4 DNS to automatic DHCP (safe default under -All).
#   - DisableSMHNR          : Sets DisableSmartNameResolution = 1 (closes parallel DNS leak)
#   - Timezone / GeoId      : Matches OS timezone & GeoId to your VPN exit (disables tzautoupdate, keeps W32Time)
#   - DisableLocation       : Disables lfsvc + sets 4 Location ConsentStore roots to Deny (blocks Wi-Fi BSSID geo)
#   - DisableStandbyNetwork : Disables Modern Standby S0 network (SUB_NONE CONNECTIVITYINSTANDBY=0) & Fast Startup
#   - ConfigureChromePolicies: Sets Chrome DnsOverHttpsMode=off & WebRtcIPHandling=disable_non_proxied_udp
#   - ConfigureEdgePolicies  : Sets Edge DnsOverHttpsMode=off & WebRtcLocalhostIpHandling=disable_non_proxied_udp
#   - StripVpnFromPath       : REG_EXPAND_SZ-safe Machine PATH strip of AmneziaWG/WireGuard folders
#     (MSI wireguard.wxs Part=last re-appends them; re-run after client upgrades). Safe for VPN-Guard:
#     scripts use absolute $script:TunnelGui / $script:TunnelCli, the tunnel service ImagePath is a
#     full quoted path, and wintun.dll lives in the application folder (SafeDllSearchMode).
#   - CleanWinInetProxyOverride : Included in -All (v2.5.1). When ProxyEnable=0, backs up and resets stale
#     domestic domains in WinINET ProxyOverride to "localhost;127.*;*.local;<local>", and removes empty
#     User HTTP_PROXY/HTTPS_PROXY/NO_PROXY env vars that can break CLI libraries.
#   - ChromeAppLocale        : OPT-IN (e.g. -ChromeAppLocale "en-US"). Sets HKLM Chrome ApplicationLocaleValue
#     policy so Chrome UI locale matches your VPN exit country (keep explicit because ExpectedLoc varies).
#
# Common Timezone / GeoId presets:
#   US East (NY/FL/MIA): -Timezone "Eastern Standard Time"  -GeoId 244
#   US West (LA/SF/SEA): -Timezone "Pacific Standard Time"  -GeoId 244
#   Germany (FRA/BER):   -Timezone "W. Europe Standard Time" -GeoId 94
#   Netherlands (AMS):   -Timezone "W. Europe Standard Time" -GeoId 176
#   UK (LON):            -Timezone "GMT Standard Time"       -GeoId 242
#   Canada East (TOR):   -Timezone "Eastern Standard Time"   -GeoId 39
#   Poland (WAW):        -Timezone "Central European Standard Time" -GeoId 191
#
# Usage (Run PowerShell as Administrator):
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\apply-os-hygiene.ps1 -All -Timezone "Eastern Standard Time" -GeoId 244 -DryRun
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\apply-os-hygiene.ps1 -StripVpnFromPath -DryRun

param(
    [switch]$All,
    [switch]$DisableIPv6,
    [switch]$SetDnsCloudflare,
    [switch]$DisableSMHNR,
    [switch]$DisableLocation,
    [switch]$DisableStandbyNetwork,
    [switch]$ConfigureChromePolicies,
    [switch]$ConfigureEdgePolicies,
    [switch]$DisableBrowserAutostart,
    [switch]$UseDhcpWifiDns,
    [switch]$StripVpnFromPath,
    [string]$ChromeAppLocale = '',
    [switch]$CleanWinInetProxyOverride,
    [string]$Timezone = '',
    [int]$GeoId = 0,
    [string]$GuardDir = '',
    [switch]$DryRun
)

if ([string]::IsNullOrWhiteSpace($GuardDir)) {
    if ($PSScriptRoot -and ((Test-Path -LiteralPath (Join-Path $PSScriptRoot 'config.psd1')) -or (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'US-VPN-Guard-Common.ps1')) -or (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'VPNGuard-Common.ps1')))) {
        $GuardDir = $PSScriptRoot
    } else {
        $GuardDir = 'C:\ProgramData\VPN-Guard'
    }
}

$ErrorActionPreference = 'Stop'
if (Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) {
    $PSNativeCommandUseErrorActionPreference = $false
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if ((-not $DryRun) -and (-not (Test-IsAdmin))) {
    Write-Error 'apply-os-hygiene.ps1 must be run as Administrator (or pass -DryRun to preview).'
    exit 2
}

function Test-ClaudeTimeMcp {
    # T-05: the official "time" MCP server injects the user's local timezone
    # into every tool-descriptor Claude sees. This is an unnecessary fingerprint
    # for users operating behind a US exit tunnel. Scan the two config files
    # (desktop and code) for an enabled "time" entry and warn.
    # T-53: MSIX Claude Desktop virtualizes Roaming\Claude into LocalCache inside
    # the Claude_pzs8sxrjxfjjc package (anthropics/claude-code #26073); probe both
    # desktop-config locations so a "time" mcpServer entry on an MSIX install is
    # not missed by the self-check.
    $probes = @(
        (Join-Path $env:APPDATA 'Claude\claude_desktop_config.json'),
        (Join-Path $env:LOCALAPPDATA 'Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude\claude_desktop_config.json'),
        (Join-Path $env:LOCALAPPDATA 'Claude-Data\claude_pzs8sxrjxfjjc\claude_desktop_config.json'),
        (Join-Path $env:USERPROFILE '.claude.json')
    )
    $warned = $false
    foreach ($p in $probes) {
        if (-not (Test-Path -LiteralPath $p)) { continue }
        try {
            $raw = [System.IO.File]::ReadAllText($p)
            if ([string]::IsNullOrWhiteSpace($raw)) { continue }
            # Lightweight regex probe: avoid full JSON parse so a malformed file
            # does not prevent the warning. Matches "time": { ... } inside mcpServers.
            if ($raw -match '"mcpServers"\s*:\s*\{[\s\S]*?"time"\s*:\s*\{') {
                Write-Warning ('T-05 time MCP: "time" mcpServer entry found in ' + $p + '. This injects the local timezone into every Claude tool-descriptor. Remove the "time" entry from mcpServers to avoid leaking TZ to the vendor.')
                $warned = $true
            }
        } catch { }
    }
    if (-not $warned) { Write-Output 'T-05 time-MCP scan: OK (no "time" mcpServers entry found).' }
}

function Test-ClaudeEnvTraps {
    # T-04: warn on "zero trap"  -  Anthropic's env vars
    # (CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC, DISABLE_TELEMETRY, DISABLE_ERROR_REPORTING,
    # DO_NOT_TRACK) activate the DISABLE on ANY non-empty value, so a human-intuitive
    # "0" or "false" is read as DISABLED, not ENABLED. To re-enable telemetry the user
    # must DELETE the variable, not set it to a falsy string.
    $trapVars = @('CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC', 'DISABLE_TELEMETRY', 'DISABLE_ERROR_REPORTING', 'DO_NOT_TRACK')
    $falsy = @('0', 'false', 'False', 'FALSE', 'no', 'No', 'NO', 'off', 'Off', 'OFF', 'disabled', 'Disabled', 'DISABLED')
    $warned = $false
    foreach ($scope in @('User', 'Machine')) {
        foreach ($v in $trapVars) {
            $val = [Environment]::GetEnvironmentVariable($v, $scope)
            if ((-not [string]::IsNullOrEmpty($val)) -and ($falsy -contains $val)) {
                Write-Warning ('T-04 trap: $env:' + $v + '="' + $val + '" in ' + $scope + ' scope. Any non-empty value ACTIVATES the disable; "' + $val + '" looks falsy but Claude reads it as ON. To re-enable: DELETE the variable, do NOT set it to "0".')
                $warned = $true
            }
        }
    }
    if (-not $warned) { Write-Output 'T-04 env-trap scan: OK (no falsy non-empty values on trap vars).' }
}

function Get-HygieneChromeUserDataDirs {
    $dirs = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    $addDir = {
        param([string]$PathCandidate)
        if ([string]::IsNullOrWhiteSpace($PathCandidate)) { return }
        $ud = Join-Path $PathCandidate 'AppData\Local\Google\Chrome\User Data'
        if ((Test-Path -LiteralPath $ud) -and (-not $seen.ContainsKey($ud.ToLowerInvariant()))) {
            $seen[$ud.ToLowerInvariant()] = $true
            $dirs.Add($ud) | Out-Null
        }
    }
    try {
        $pl = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue
        foreach ($item in @($pl)) {
            if ($item.PSChildName -notlike 'S-1-5-21-*') { continue }
            $p = (Get-ItemProperty -Path $item.PSPath -Name 'ProfileImagePath' -ErrorAction SilentlyContinue).ProfileImagePath
            if (-not [string]::IsNullOrWhiteSpace($p)) { & $addDir $p }
        }
    } catch { }
    if (-not [string]::IsNullOrWhiteSpace($env:USERPROFILE)) { & $addDir $env:USERPROFILE }
    return $dirs.ToArray()
}

function Test-ChromeAccountValuesLang {
    # v2.5.1: Chrome DualLayerUserPrefStore stores cloud-synced account_values.intl
    # which silently overrides local Preferences.intl.accept_languages when signed into Google!
    # Enumerates all interactive user profiles (works even when run under SYSTEM) and uses
    # .NET JavaScriptSerializer (no PS 5.1 2MB ConvertFrom-Json cap) with a balanced-brace fallback.
    $userDataDirs = @(Get-HygieneChromeUserDataDirs)
    if ($userDataDirs.Count -eq 0) { return }
    $jsSer = $null
    try {
        Add-Type -AssemblyName System.Web.Extensions -ErrorAction Stop
        $jsSer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
        $jsSer.MaxJsonLength = [int]::MaxValue
    } catch { $jsSer = $null }
    $warned = $false
    $parseFailed = 0
    foreach ($ud in $userDataDirs) {
        foreach ($dir in @(Get-ChildItem -LiteralPath $ud -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' })) {
            $pf = Join-Path $dir.FullName 'Preferences'
            if (-not (Test-Path -LiteralPath $pf)) { continue }
            try {
                $raw = [System.IO.File]::ReadAllText($pf)
                $localAccept = ''
                $acctAccept = ''
                $parsedOk = $false
                if ($null -ne $jsSer) {
                    try {
                        $obj = $jsSer.DeserializeObject($raw)
                        if ($obj -is [System.Collections.IDictionary]) {
                            if ($obj.ContainsKey('intl') -and ($obj['intl'] -is [System.Collections.IDictionary]) -and $obj['intl'].ContainsKey('accept_languages')) {
                                $localAccept = [string]$obj['intl']['accept_languages']
                            }
                            if ($obj.ContainsKey('account_values') -and ($obj['account_values'] -is [System.Collections.IDictionary])) {
                                $av = $obj['account_values']
                                if ($av.ContainsKey('intl') -and ($av['intl'] -is [System.Collections.IDictionary]) -and $av['intl'].ContainsKey('accept_languages')) {
                                    $acctAccept = [string]$av['intl']['accept_languages']
                                }
                            }
                            $parsedOk = $true
                        }
                    } catch { $parsedOk = $false }
                }
                if (-not $parsedOk) {
                    try {
                        $j = $raw | ConvertFrom-Json -ErrorAction Stop
                        $localAccept = if ($j.intl) { [string]$j.intl.accept_languages } else { '' }
                        $acctAccept = if ($j.account_values -and $j.account_values.intl) { [string]$j.account_values.intl.accept_languages } else { '' }
                        $parsedOk = $true
                    } catch {
                        # Balanced-brace fallback for account_values (handles pretty-printed JSON and large objects)
                        $mAv = [regex]::Match($raw, '"account_values"\s*:\s*\{')
                        if ($mAv.Success) {
                            $startIdx = $mAv.Index + $mAv.Length - 1
                            $depth = 0
                            $inStr = $false
                            $esc = $false
                            $endIdx = -1
                            for ($i = $startIdx; $i -lt $raw.Length; $i++) {
                                $ch = $raw[$i]
                                if ($inStr) {
                                    if ($esc) { $esc = $false }
                                    elseif ($ch -eq '\') { $esc = $true }
                                    elseif ($ch -eq '"') { $inStr = $false }
                                } else {
                                    if ($ch -eq '"') { $inStr = $true }
                                    elseif ($ch -eq '{') { $depth++ }
                                    elseif ($ch -eq '}') { $depth--; if ($depth -eq 0) { $endIdx = $i; break } }
                                }
                            }
                            if ($endIdx -gt $startIdx) {
                                $avBlock = $raw.Substring($startIdx, $endIdx - $startIdx + 1)
                                $mAcct = [regex]::Match($avBlock, '"intl"\s*:\s*\{[^}]*"accept_languages"\s*:\s*"([^"]+)"')
                                if ($mAcct.Success) { $acctAccept = $mAcct.Groups[1].Value }
                                $outside = $raw.Remove($mAv.Index, ($endIdx - $mAv.Index + 1))
                                $mLoc = [regex]::Match($outside, '"intl"\s*:\s*\{[^}]*"accept_languages"\s*:\s*"([^"]+)"')
                                if ($mLoc.Success) { $localAccept = $mLoc.Groups[1].Value }
                                $parsedOk = $true
                            }
                        } else {
                            $mLoc = [regex]::Match($raw, '"intl"\s*:\s*\{[^}]*"accept_languages"\s*:\s*"([^"]+)"')
                            if ($mLoc.Success) { $localAccept = $mLoc.Groups[1].Value; $parsedOk = $true }
                        }
                        if (-not $parsedOk) { $parseFailed++ }
                    }
                }
                if ((-not [string]::IsNullOrWhiteSpace($acctAccept)) -and (-not [string]::IsNullOrWhiteSpace($localAccept)) -and ($acctAccept -ne $localAccept)) {
                    Write-Warning ('Chrome DualLayerUserPrefStore mismatch in ' + $dir.Name + ': account_values.intl.accept_languages="' + $acctAccept + '" overrides local "' + $localAccept + '". Fix inside chrome://settings/languages while Chrome is open (do NOT hand-edit Secure Preferences).')
                    $warned = $true
                }
            } catch { $parseFailed++ }
        }
    }
    if (-not $warned -and $parseFailed -eq 0) { Write-Output 'Chrome account_values.intl scan: OK (no cloud language override detected).' }
    elseif ($parseFailed -gt 0) { Write-Warning ('Chrome account_values.intl scan: ' + $parseFailed + ' profile(s) could not be parsed cleanly.') }
}

Test-ClaudeEnvTraps
Test-ClaudeTimeMcp
Test-ChromeAccountValuesLang

if ($All) {
    $DisableIPv6 = $true
    # Safe v2.4 default under -All: PRESERVE existing working physical NIC DNS!
    # Do NOT force 1.1.1.1 (breaks ISPs/captive portals blocking UDP/53 to 1.1.1.1) and
    # do NOT blindly wipe a user's required static DNS unless -UseDhcpWifiDns is explicitly passed.
    if (-not $PSBoundParameters.ContainsKey('SetDnsCloudflare')) { $SetDnsCloudflare = $false }
    if (-not $PSBoundParameters.ContainsKey('UseDhcpWifiDns')) { $UseDhcpWifiDns = $false }
    $DisableSMHNR = $true
    $DisableLocation = $true
    $DisableStandbyNetwork = $true
    $ConfigureChromePolicies = $true
    $ConfigureEdgePolicies = $true
    $DisableBrowserAutostart = $true
    $StripVpnFromPath = $true
    $CleanWinInetProxyOverride = $true
}

function Step-Log {
    param([string]$Tag, [string]$Msg)
    $prefix = if ($DryRun) { '[DRY-RUN] ' } else { '[APPLY] ' }
    Write-Output ($prefix + $Tag + ': ' + $Msg)
}

function Set-RegDwordSafe {
    param([string]$Path, [string]$Name, [int]$Value)
    Step-Log 'REG' ($Path + '\' + $Name + ' = ' + $Value)
    if ($DryRun) { return }
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType DWord -Force | Out-Null
}

function Set-RegStringSafe {
    param([string]$Path, [string]$Name, [string]$Value)
    Step-Log 'REG' ($Path + '\' + $Name + ' = "' + $Value + '"')
    if ($DryRun) { return }
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType String -Force | Out-Null
}

# Physical adapters only (never touch VPN/WireGuard/AmneziaWG/Hyper-V/Loopback/virtual)
$script:VirtualAdapterPattern = 'WireGuard|Amnezia|Wintun|TAP|Hyper-V|vEthernet|WSL|Loopback|Bluetooth|VMware|VirtualBox|sing-box|wgpia|Tailscale|ZeroTier|NordLynx|Proton|OpenVPN'
$physNics = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object {
    ($_.Name -notmatch $script:VirtualAdapterPattern) -and
    ($_.InterfaceDescription -notmatch $script:VirtualAdapterPattern)
})

function Save-PreHygieneSnapshot {
    $backupRoot = Join-Path $GuardDir 'backups'
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $outPath = Join-Path $backupRoot ('pre-hygiene-' + $stamp + '.json')
    if (-not (Test-Path -LiteralPath $backupRoot)) {
        New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null
    }
    $nicRows = New-Object System.Collections.Generic.List[object]
    foreach ($nic in $physNics) {
        $dns = @()
        try {
            $dnsObj = Get-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
            if ($null -ne $dnsObj) { $dns = @($dnsObj.ServerAddresses) }
        } catch { }
        $v6 = $null
        try {
            $bind = Get-NetAdapterBinding -Name $nic.Name -ComponentID 'ms_tcpip6' -ErrorAction SilentlyContinue
            if ($null -ne $bind) { $v6 = [bool]$bind.Enabled }
        } catch { }
        $nicRows.Add([pscustomobject]@{
            Name = [string]$nic.Name
            InterfaceDescription = [string]$nic.InterfaceDescription
            Status = [string]$nic.Status
            DnsServers = $dns
            MsTcpip6Enabled = $v6
        }) | Out-Null
    }
    $tzId = ''
    $geo = 0
    try { $tzId = [string](Get-TimeZone).Id } catch { }
    try { $geo = [int](Get-WinHomeLocation).GeoId } catch { }
    $svcRows = New-Object System.Collections.Generic.List[object]
    foreach ($svcName in @('lfsvc', 'tzautoupdate')) {
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($null -eq $svc) {
            $svcRows.Add([pscustomobject]@{ Name = $svcName; Status = 'Missing'; StartType = '' }) | Out-Null
        } else {
            $svcRows.Add([pscustomobject]@{ Name = $svcName; Status = [string]$svc.Status; StartType = [string]$svc.StartType }) | Out-Null
        }
    }
    $snap = [pscustomobject]@{
        Timestamp = (Get-Date).ToString('o')
        Timezone = $tzId
        GeoId = $geo
        Nics = $nicRows.ToArray()
        Services = $svcRows.ToArray()
    }
    $json = $snap | ConvertTo-Json -Depth 6
    $utf8 = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($outPath, $json, $utf8)
    Write-Output ('PRE_HYGIENE_SNAPSHOT=' + $outPath)
}

if (-not $DryRun) {
    try { Save-PreHygieneSnapshot } catch { Write-Warning ('pre-hygiene snapshot failed: ' + $_.Exception.Message) }
}

# 1. IPv6 + Transition Tunnels (skip unbinding ms_tcpip6 on IPv6-only/DS-Lite NICs with no IPv4 gateway!)
if ($DisableIPv6) {
    $unboundAny = $false
    foreach ($nic in $physNics) {
        $hasV4Gw = $false
        try {
            $cfg = Get-NetIPConfiguration -InterfaceIndex $nic.ifIndex -ErrorAction SilentlyContinue
            if (($null -ne $cfg) -and ($null -ne $cfg.IPv4DefaultGateway)) {
                foreach ($gw in @($cfg.IPv4DefaultGateway)) {
                    if (-not [string]::IsNullOrWhiteSpace([string]$gw.NextHop)) { $hasV4Gw = $true; break }
                }
            }
        } catch { }
        if (($nic.Status -eq 'Up') -and (-not $hasV4Gw)) {
            Step-Log 'IPV6' ('SKIP ms_tcpip6 unbind on "' + $nic.Name + '" (no IPv4 default gateway - IPv6-only/DS-Lite protection; WFP 7-prefix AIBlock still protects AI apps)')
            continue
        }
        Step-Log 'IPV6' ('Disable ms_tcpip6 on adapter "' + $nic.Name + '"')
        if (-not $DryRun) {
            Disable-NetAdapterBinding -Name $nic.Name -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue | Out-Null
            $unboundAny = $true
        }
    }
    Step-Log 'IPV6' 'Disable Teredo, 6to4, ISATAP transition tunnels'
    if (-not $DryRun) {
        Set-NetTeredoConfiguration -Type Disabled -ErrorAction SilentlyContinue | Out-Null
        Set-Net6to4Configuration -State Disabled -ErrorAction SilentlyContinue | Out-Null
        Set-NetIsatapConfiguration -State Disabled -ErrorAction SilentlyContinue | Out-Null
        # Unbinding ms_tcpip6 briefly bounces physical NICs. Wait up to 15s for physical
        # IPv4 gateway recovery, flush DNS, and verify live tunnel reachability (not merely
        # adapter Up) before restarting a stalled tunnel service.
        if ($unboundAny) {
            $gwDeadline = (Get-Date).AddSeconds(15)
            while ((Get-Date) -lt $gwDeadline) {
                $gwBack = $false
                foreach ($nic in $physNics) {
                    $c2 = Get-NetIPConfiguration -InterfaceIndex $nic.ifIndex -ErrorAction SilentlyContinue
                    if (($null -ne $c2) -and ($null -ne $c2.IPv4DefaultGateway)) { $gwBack = $true; break }
                }
                if ($gwBack) { break }
                Start-Sleep -Seconds 1
            }
            Start-Sleep -Seconds 2
            try { Clear-DnsClientCache -ErrorAction SilentlyContinue } catch { }
            $tunSvcs = @(Get-Service -ErrorAction SilentlyContinue | Where-Object {
                ($_.Name -like 'AmneziaWGTunnel$*') -or ($_.Name -like 'WireGuardTunnel$*') -or ($_.Name -eq 'sing-box')
            })
            $runningTun = @($tunSvcs | Where-Object { $_.Status -eq 'Running' })
            if ($runningTun.Count -gt 0) {
                $curlExe = Join-Path $env:SystemRoot 'System32\curl.exe'
                foreach ($svc in $runningTun) {
                    $liveOk = $false
                    # v2.5.1: bind probe strictly to the tunnel adapter IPv4 so physical Wi-Fi never masks a stalled tunnel.
                    $tunAlias = if ($svc.Name -match '\$(.+)$') { $Matches[1] } else { $svc.Name }
                    $tunIp = $null
                    try {
                        $ipObj = Get-NetIPAddress -InterfaceAlias $tunAlias -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
                        if ($null -ne $ipObj) { $tunIp = [string]$ipObj.IPAddress }
                    } catch { }
                    if ([string]::IsNullOrWhiteSpace($tunIp)) {
                        try {
                            $fallbackAd = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
                                ($_.Status -eq 'Up') -and (($_.InterfaceDescription -match 'WireGuard|Amnezia|Wintun|sing-box') -or ($_.Name -eq $tunAlias))
                            } | Select-Object -First 1
                            if ($null -ne $fallbackAd) {
                                $ipObj2 = Get-NetIPAddress -InterfaceIndex $fallbackAd.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1
                                if ($null -ne $ipObj2) { $tunIp = [string]$ipObj2.IPAddress }
                            }
                        } catch { }
                    }
                    if ((-not [string]::IsNullOrWhiteSpace($tunIp)) -and (Test-Path -LiteralPath $curlExe)) {
                        try {
                            $cp = Start-Process -FilePath $curlExe -ArgumentList @('--noproxy','*','-4','--interface',$tunIp,'--max-time','6','-sI','https://www.cloudflare.com/cdn-cgi/trace') -Wait -PassThru -WindowStyle Hidden
                            if ($cp.ExitCode -eq 0) { $liveOk = $true }
                        } catch { }
                    }
                    if (-not $liveOk) {
                        Step-Log 'TUNNEL' ('restarting ' + $svc.Name + ' after ms_tcpip6 bounce (tunnel-bound probe stalled)')
                        try { Restart-Service -Name $svc.Name -Force -ErrorAction SilentlyContinue } catch { }
                    } else {
                        Step-Log 'TUNNEL' ('post-ipv6-unbind tunnel-bound connectivity verified OK (' + $tunAlias + ')')
                    }
                }
            }
        }
    }
}

# 2. Physical NIC DNS: preserved by default under -All; opt-in -UseDhcpWifiDns or -SetDnsCloudflare (pre-probed!)
if ($UseDhcpWifiDns) {
    foreach ($nic in $physNics) {
        Step-Log 'DNS' ('Reset IPv4 DNS to automatic DHCP on "' + $nic.Name + '" (tunnel DNS + SMHNR=1 + DoH=off still enforce VPN DNS inside tunnel)')
        if (-not $DryRun) {
            Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        }
    }
    if (-not $DryRun) { Clear-DnsClientCache -ErrorAction SilentlyContinue }
} elseif ($SetDnsCloudflare) {
    $cf53Ok = $true
    if (-not $DryRun) {
        $cf53Ok = $false
        try {
            $tcp = New-Object System.Net.Sockets.TcpClient
            $iar = $tcp.BeginConnect('1.1.1.1', 53, $null, $null)
            if ($iar.AsyncWaitHandle.WaitOne(3000, $false)) {
                $tcp.EndConnect($iar)
                $cf53Ok = $true
            }
            $tcp.Dispose()
        } catch { $cf53Ok = $false }
    }
    if (-not $cf53Ok) {
        Write-Warning 'DNS SKIPPED: 1.1.1.1:53 is unreachable on this ISP/network. Keeping existing physical NIC DNS to prevent DNS lockout.'
    } else {
        foreach ($nic in $physNics) {
            Step-Log 'DNS' ('Set IPv4 DNS 1.1.1.1, 1.0.0.1 on "' + $nic.Name + '"')
            if (-not $DryRun) {
                Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses @('1.1.1.1', '1.0.0.1') -ErrorAction SilentlyContinue
            }
        }
        if (-not $DryRun) { Clear-DnsClientCache -ErrorAction SilentlyContinue }
    }
} else {
    Step-Log 'DNS' 'Preserving existing physical NIC DNS (safe default; pass -UseDhcpWifiDns or -SetDnsCloudflare to change)'
}

# 3. Close Windows SMHNR (Smart Multi-Homed Name Resolution parallel DNS leak)
if ($DisableSMHNR) {
    Set-RegDwordSafe -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -Name 'DisableSmartNameResolution' -Value 1
}

# 4. Timezone + disable tzautoupdate + keep W32Time synchronized
if (-not [string]::IsNullOrWhiteSpace($Timezone)) {
    $validTz = Get-TimeZone -Id $Timezone -ErrorAction SilentlyContinue
    if ($null -eq $validTz) {
        Write-Error ('Invalid Windows TimeZone ID: "' + $Timezone + '". Run Get-TimeZone -ListAvailable to see valid IDs.')
        exit 2
    }
    Step-Log 'TIMEZONE' ('Set-TimeZone -Id "' + $Timezone + '", disable tzautoupdate, keep W32Time running + NTP resync')
    if (-not $DryRun) {
        Set-TimeZone -Id $Timezone
        Stop-Service -Name 'tzautoupdate' -Force -ErrorAction SilentlyContinue
        Set-Service -Name 'tzautoupdate' -StartupType Disabled -ErrorAction SilentlyContinue
        Set-Service -Name 'W32Time' -StartupType Automatic -ErrorAction SilentlyContinue
        Start-Service -Name 'W32Time' -ErrorAction SilentlyContinue
        # Force NTP resync using official documented switches (/rediscover /nowait never blocks hygiene when UDP/123 is filtered)
        $prevEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $null = & w32tm.exe /resync /rediscover /nowait 2>&1
            Step-Log 'NTP' ('w32tm /resync /rediscover /nowait exit=' + $LASTEXITCODE)
        } catch {
            Write-Warning ('NTP resync warning (non-fatal): ' + $_.Exception.Message)
        } finally {
            $ErrorActionPreference = $prevEap
        }
        # Verify real UTC clock skew via HTTP HEAD Date: header (no IP-echo body, respects existing proxy/tunnel, proper DateTimeOffset UTC math)
        $prevEap2 = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $dateLine = (& "$env:SystemRoot\System32\curl.exe" -sI --max-time 10 'https://www.cloudflare.com' 2>$null | Where-Object { $_ -match '^Date:\s*(.+)$' } | Select-Object -First 1)
            if (-not [string]::IsNullOrWhiteSpace([string]$dateLine) -and ([string]$dateLine -match '^Date:\s*(.+)$')) {
                $netUtc = [DateTimeOffset]::Parse($Matches[1].Trim(), [System.Globalization.CultureInfo]::InvariantCulture).ToUnixTimeSeconds()
                $localUtc = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
                $skewSec = [math]::Abs($localUtc - $netUtc)
                Step-Log 'NTP' ('UTC clock skew vs HTTP Date header = ' + $skewSec + 's')
                if ($skewSec -gt 15) {
                    Write-Warning ('CLOCK_SKEW_DETECTED: Windows UTC clock differs from network UTC by ' + $skewSec + 's! Enable "Set time automatically" in Windows Settings -> Time & language -> Date & time, then run w32tm /resync /rediscover. Skewed UTC clocks can break WireGuard TAI64N handshakes and expose browser timestamps!')
                }
            } else {
                Step-Log 'NTP' 'NTP_CHECK_SKIPPED (HTTP Date header unavailable; verify Windows "Set time automatically" is ON)'
            }
        } catch {
            Step-Log 'NTP' ('NTP_CHECK_SKIPPED (' + $_.Exception.Message + ')')
        } finally {
            $ErrorActionPreference = $prevEap2
        }
    }
}

if ($GeoId -gt 0) {
    Step-Log 'GEOID' ('Set-WinHomeLocation -GeoId ' + $GeoId)
    if (-not $DryRun) {
        Set-WinHomeLocation -GeoId $GeoId
    }
}

# 5. Disable Windows Location Service (Wi-Fi BSSID triangulation leak on Win11 24H2/25H2/26H2)
if ($DisableLocation) {
    Step-Log 'LOCATION' 'Stop & Disable lfsvc + set 4 Location ConsentStore roots to Deny'
    if (-not $DryRun) {
        Stop-Service -Name 'lfsvc' -Force -ErrorAction SilentlyContinue
        Set-Service -Name 'lfsvc' -StartupType Disabled -ErrorAction SilentlyContinue
    }
    $locPaths = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location',
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location\NonPackaged',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location\NonPackaged'
    )
    foreach ($lp in $locPaths) {
        Set-RegStringSafe -Path $lp -Name 'Value' -Value 'Deny'
    }
}

# 6. Modern Standby S0 Disconnected + Disable Fast Startup (prevents pre-tunnel wake leaks)
if ($DisableStandbyNetwork) {
    # Note: On Windows 11 24H2/26H2, SUB_NONE CONNECTIVITYINSTANDBY=0 is required (SUB_SLEEP alone is ignored).
    Step-Log 'POWER' 'Set SUB_NONE CONNECTIVITYINSTANDBY=0 (AC+DC) and HiberbootEnabled=0'
    if (-not $DryRun) {
        & powercfg.exe /setdcvalueindex scheme_current sub_none CONNECTIVITYINSTANDBY 0 2>$null | Out-Null
        & powercfg.exe /setacvalueindex scheme_current sub_none CONNECTIVITYINSTANDBY 0 2>$null | Out-Null
        & powercfg.exe /setactive scheme_current 2>$null | Out-Null
    }
    Set-RegDwordSafe -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -Name 'HiberbootEnabled' -Value 0
}

# 7. Browser Policies (Chrome & Edge: DoH OFF + WebRTC disable_non_proxied_udp)
# IMPORTANT: Chrome uses WebRtcIPHandling; Edge uses WebRtcLocalhostIpHandling!
if ($ConfigureChromePolicies) {
    $cp = 'HKLM:\SOFTWARE\Policies\Google\Chrome'
    Set-RegStringSafe -Path $cp -Name 'DnsOverHttpsMode' -Value 'off'
    Set-RegStringSafe -Path $cp -Name 'WebRtcIPHandling' -Value 'disable_non_proxied_udp'
    if (-not [string]::IsNullOrWhiteSpace($ChromeAppLocale)) {
        Set-RegStringSafe -Path $cp -Name 'ApplicationLocaleValue' -Value $ChromeAppLocale.Trim()
    }
} elseif (-not [string]::IsNullOrWhiteSpace($ChromeAppLocale)) {
    Set-RegStringSafe -Path 'HKLM:\SOFTWARE\Policies\Google\Chrome' -Name 'ApplicationLocaleValue' -Value $ChromeAppLocale.Trim()
}

if ($CleanWinInetProxyOverride) {
    $inetKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    try {
        $props = Get-ItemProperty -Path $inetKey -ErrorAction Stop
        $pe = if ($null -ne $props.ProxyEnable) { [int]$props.ProxyEnable } else { 0 }
        $po = if ($null -ne $props.ProxyOverride) { [string]$props.ProxyOverride } else { '' }
        if ($pe -eq 0 -and (-not [string]::IsNullOrWhiteSpace($po)) -and ($po -ne 'localhost;127.*;*.local;<local>')) {
            Step-Log 'WININET' ('Clean stale ProxyOverride (ProxyEnable=0) -> "localhost;127.*;*.local;<local>"')
            if (-not $DryRun) {
                $backupRoot = Join-Path $GuardDir 'backups'
                if (-not (Test-Path -LiteralPath $backupRoot)) { New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null }
                $bakPath = Join-Path $backupRoot ('pre-wininet-override-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.txt')
                [System.IO.File]::WriteAllText($bakPath, $po, (New-Object System.Text.UTF8Encoding $false))
                New-ItemProperty -Path $inetKey -Name 'ProxyOverride' -Value 'localhost;127.*;*.local;<local>' -PropertyType String -Force | Out-Null
            }
        } else {
            Step-Log 'WININET' ('ProxyOverride unchanged (ProxyEnable=' + $pe + ')')
        }
    } catch {
        Write-Warning ('WININET ProxyOverride check failed: ' + $_.Exception.Message)
    }
    $removedAnyEmpty = $false
    foreach ($emptyVar in @('HTTP_PROXY', 'HTTPS_PROXY', 'NO_PROXY')) {
        try {
            $regEnv = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', (-not $DryRun))
            if ($null -ne $regEnv) {
                $v = $regEnv.GetValue($emptyVar, $null)
                if (($null -ne $v) -and ([string]::IsNullOrWhiteSpace([string]$v))) {
                    Step-Log 'ENV' ('Remove empty User env var ' + $emptyVar + ' (prevents library empty-proxy footgun)')
                    if (-not $DryRun) { $regEnv.DeleteValue($emptyVar, $false); $removedAnyEmpty = $true }
                }
                $regEnv.Close()
            }
        } catch { }
    }
    if ($removedAnyEmpty) { Send-EnvironmentChangeBroadcast }
}

if ($ConfigureEdgePolicies) {
    $ep = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'
    Set-RegStringSafe -Path $ep -Name 'DnsOverHttpsMode' -Value 'off'
    Set-RegStringSafe -Path $ep -Name 'WebRtcLocalhostIpHandling' -Value 'disable_non_proxied_udp'
}

# 8. Browser Autostart, Background Mode & Windows RestartApps/ARSO Hardening (v2.2)
if ($DisableBrowserAutostart) {
    Set-RegDwordSafe -Path 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon' -Name 'RestartApps' -Value 0
    Set-RegDwordSafe -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name 'DisableAutomaticRestartSignOn' -Value 1
    Set-RegDwordSafe -Path 'HKLM:\SOFTWARE\Policies\Google\Chrome' -Name 'BackgroundModeEnabled' -Value 0
    Set-RegDwordSafe -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' -Name 'StartupBoostEnabled' -Value 0
    Set-RegDwordSafe -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Edge' -Name 'BackgroundModeEnabled' -Value 0
    # Manual-only Chrome updates via official Google Update policy (prevents silent version upgrades creating new updater services)
    Set-RegDwordSafe -Path 'HKLM:\SOFTWARE\Policies\Google\Update' -Name 'UpdateDefault' -Value 2
    Set-RegDwordSafe -Path 'HKLM:\SOFTWARE\Policies\Google\Update' -Name 'AutoUpdateCheckPeriodMinutes' -Value 0
    foreach ($tp in @('\GoogleUserPEH\', '\GoogleSystem\GoogleUpdater\', '\Mozilla\')) {
        foreach ($t in @(Get-ScheduledTask -TaskPath $tp -ErrorAction SilentlyContinue)) {
            Step-Log 'TASK' ('Disable background browser telemetry/updater task ' + $t.TaskPath + $t.TaskName)
            if (-not $DryRun) {
                Disable-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue | Out-Null
            }
        }
    }
    foreach ($svc in @(Get-Service -Name 'GoogleUpdater*','edgeupdate' -ErrorAction SilentlyContinue)) {
        Step-Log 'SVC' ('Set browser updater service ' + $svc.Name + ' to Manual')
        if (-not $DryRun) {
            Set-Service -Name $svc.Name -StartupType Manual -ErrorAction SilentlyContinue
        }
    }
}

# 9. Strip AmneziaWG/WireGuard folders from Machine PATH (MCP / Electron leak vector).
# CRITICAL: read/write Path as REG_EXPAND_SZ with DoNotExpandEnvironmentNames so %SystemRoot%
# is never rewritten as an expanded REG_SZ.
function Get-MachinePathUnexpanded {
    $key = $null
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $false)
        if ($null -eq $key) { return '' }
        return [string]$key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
    } finally {
        if ($null -ne $key) { $key.Close() }
    }
}

function Set-MachinePathUnexpanded {
    param([Parameter(Mandatory = $true)][string]$Value)
    $key = $null
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
        if ($null -eq $key) {
            throw 'Unable to open HKLM Environment key for write.'
        }
        $key.SetValue('Path', $Value, [Microsoft.Win32.RegistryValueKind]::ExpandString)
    } finally {
        if ($null -ne $key) { $key.Close() }
    }
}

function Convert-PathStripVendorClients {
    param([string]$RawPath)
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $kept = New-Object System.Collections.Generic.List[string]
    $removed = 0
    $dupes = 0
    foreach ($part in ($RawPath -split ';')) {
        $trim = $part.Trim()
        if ([string]::IsNullOrWhiteSpace($trim)) { continue }
        if ($trim -match '(?i)\\(AmneziaWG|WireGuard)\\?$') {
            $removed++
            continue
        }
        if (-not $seen.Add($trim)) {
            $dupes++
            continue
        }
        $kept.Add($trim) | Out-Null
    }
    $joined = ($kept -join ';')
    return [pscustomobject]@{
        Path = $joined
        Removed = [int]$removed
        Dupes = [int]$dupes
        Changed = [bool](($joined -cne $RawPath) -or ($removed -gt 0))
    }
}

function Send-EnvironmentChangeBroadcast {
    try {
        if (-not ('VpnGuard.NativeEnvBroadcast' -as [type])) {
            $pinvoke = '[DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]' + [char]10 + 'public static extern IntPtr SendMessageTimeoutW(IntPtr hWnd, uint Msg, IntPtr wParam, string lParam, uint fuFlags, uint uTimeout, out IntPtr lpdwResult);'
            Add-Type -Namespace VpnGuard -Name NativeEnvBroadcast -MemberDefinition $pinvoke
        }
        $ignored = [IntPtr]::Zero
        $hwndBroadcast = [IntPtr]0xffff
        [void][VpnGuard.NativeEnvBroadcast]::SendMessageTimeoutW(
            $hwndBroadcast,
            [uint32]0x001A,
            [IntPtr]::Zero,
            'Environment',
            [uint32]0x0002,
            [uint32]3000,
            [ref]$ignored
        )
        Step-Log 'PATH' 'Broadcast WM_SETTINGCHANGE Environment (3000ms timeout, non-fatal on failure)'
    } catch {
        Write-Warning ('PATH: WM_SETTINGCHANGE broadcast failed (non-fatal): ' + $_.Exception.Message)
    }
}

function Invoke-StripVpnFromPath {
    $upgradeNote = 'AmneziaWG/WireGuard MSI upgrades (wireguard.wxs Part=last) re-append PATH; re-run -StripVpnFromPath after client upgrades. Fully quit/restart Electron/MSIX apps (Claude Desktop) to inherit the clean Machine PATH. A .cmd wrapper that sets PATH then start claude: does NOT sanitize MSIX Claude.exe (DCOM/explorer activation ignores the parent env).'
    $raw = ''
    try {
        $raw = Get-MachinePathUnexpanded
    } catch {
        Write-Warning ('PATH: failed to read unexpanded Machine PATH: ' + $_.Exception.Message)
        return
    }
    $result = Convert-PathStripVendorClients -RawPath $raw
    if (-not $result.Changed) {
        Step-Log 'PATH' ('Machine PATH already free of AmneziaWG/WireGuard folders (no write). ' + $upgradeNote)
        return
    }
    if ([string]::IsNullOrWhiteSpace([string]$result.Path)) {
        Write-Warning 'PATH: refuse to write an empty Machine PATH (fail-closed).'
        return
    }
    $msg = 'StripVpnFromPath: remove ' + $result.Removed + ' AmneziaWG/WireGuard folder(s) from Machine PATH'
    if ($result.Dupes -gt 0) {
        $msg = $msg + ', drop ' + $result.Dupes + ' case-insensitive duplicate(s)'
    }
    $msg = $msg + ' (REG_EXPAND_SZ / unexpanded %SystemRoot% preserved). ' + $upgradeNote
    Step-Log 'PATH' $msg
    if ($DryRun) { return }
    $backupRoot = Join-Path $GuardDir 'backups'
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $backupPath = Join-Path $backupRoot ('pre-path-strip-' + $stamp + '.txt')
    if (-not (Test-Path -LiteralPath $backupRoot)) {
        New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null
    }
    $utf8 = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($backupPath, $raw, $utf8)
    Step-Log 'PATH' ('Backup unexpanded Machine PATH -> ' + $backupPath)
    Set-MachinePathUnexpanded -Value $result.Path
    Send-EnvironmentChangeBroadcast
}

if ($StripVpnFromPath) {
    Invoke-StripVpnFromPath
}

Write-Output $(if ($DryRun) { 'OS_HYGIENE_DRY_RUN_OK' } else { 'OS_HYGIENE_APPLIED_OK (restart Chrome/Edge so new policies take effect)' })
