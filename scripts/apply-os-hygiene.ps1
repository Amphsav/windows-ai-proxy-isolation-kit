# VPN-Guard v2 Windows 10/11 OS Hygiene Hardening Script
# Closes OS-level geo/network leak vectors without breaking Windows networking:
#   - DisableIPv6           : Unbinds ms_tcpip6 on active physical NICs + disables Teredo/6to4/ISATAP
#   - SetDnsCloudflare      : Sets 1.1.1.1 / 1.0.0.1 on physical NICs (no ISP DNS, no Google 8.8.8.8 ECS)
#   - DisableSMHNR          : Sets DisableSmartNameResolution = 1 (closes parallel DNS leak)
#   - Timezone / GeoId      : Matches OS timezone & GeoId to your VPN exit (disables tzautoupdate, keeps W32Time)
#   - DisableLocation       : Disables lfsvc + sets 4 Location ConsentStore roots to Deny (blocks Wi-Fi BSSID geo)
#   - DisableStandbyNetwork : Disables Modern Standby S0 network (SUB_NONE CONNECTIVITYINSTANDBY=0) & Fast Startup
#   - ConfigureChromePolicies: Sets Chrome DnsOverHttpsMode=off & WebRtcIPHandling=disable_non_proxied_udp
#   - ConfigureEdgePolicies  : Sets Edge DnsOverHttpsMode=off & WebRtcLocalhostIpHandling=disable_non_proxied_udp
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
    [string]$Timezone = '',
    [int]$GeoId = 0,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'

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
    # T-04: warn on "ловушка нуля" — Anthropic's env vars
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

Test-ClaudeEnvTraps
Test-ClaudeTimeMcp

if ($All) {
    $DisableIPv6 = $true
    $SetDnsCloudflare = $true
    $DisableSMHNR = $true
    $DisableLocation = $true
    $DisableStandbyNetwork = $true
    $ConfigureChromePolicies = $true
    $ConfigureEdgePolicies = $true
    $DisableBrowserAutostart = $true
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

# Physical adapters only (never touch VPN/WireGuard/AmneziaWG/Hyper-V/Loopback)
$physNics = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object {
    $_.InterfaceDescription -notmatch 'WireGuard|Amnezia|Wintun|TAP|Hyper-V|Loopback|Bluetooth'
})

# 1. IPv6 + Transition Tunnels
if ($DisableIPv6) {
    foreach ($nic in $physNics) {
        Step-Log 'IPV6' ('Disable ms_tcpip6 on adapter "' + $nic.Name + '"')
        if (-not $DryRun) {
            Disable-NetAdapterBinding -Name $nic.Name -ComponentID ms_tcpip6 -ErrorAction SilentlyContinue | Out-Null
        }
    }
    Step-Log 'IPV6' 'Disable Teredo, 6to4, ISATAP transition tunnels'
    if (-not $DryRun) {
        Set-NetTeredoConfiguration -Type Disabled -ErrorAction SilentlyContinue | Out-Null
        Set-Net6to4Configuration -State Disabled -ErrorAction SilentlyContinue | Out-Null
        Set-NetIsatapConfiguration -State Disabled -ErrorAction SilentlyContinue | Out-Null
    }
}

# 2. Physical NIC DNS: DHCP (best for hotel Wi-Fi/captive portals/hotspots) or Cloudflare 1.1.1.1 / 1.0.0.1
if ($UseDhcpWifiDns) {
    foreach ($nic in $physNics) {
        Step-Log 'DNS' ('Reset IPv4 DNS to automatic DHCP on "' + $nic.Name + '" (tunnel DNS + SMHNR=1 + DoH=off still enforce VPN DNS inside tunnel)')
        if (-not $DryRun) {
            Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        }
    }
    if (-not $DryRun) { Clear-DnsClientCache -ErrorAction SilentlyContinue }
} elseif ($SetDnsCloudflare) {
    foreach ($nic in $physNics) {
        Step-Log 'DNS' ('Set IPv4 DNS 1.1.1.1, 1.0.0.1 on "' + $nic.Name + '"')
        if (-not $DryRun) {
            Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses @('1.1.1.1', '1.0.0.1') -ErrorAction SilentlyContinue
        }
    }
    if (-not $DryRun) { Clear-DnsClientCache -ErrorAction SilentlyContinue }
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
    Step-Log 'TIMEZONE' ('Set-TimeZone -Id "' + $Timezone + '", disable tzautoupdate, keep W32Time running')
    if (-not $DryRun) {
        Set-TimeZone -Id $Timezone
        Stop-Service -Name 'tzautoupdate' -Force -ErrorAction SilentlyContinue
        Set-Service -Name 'tzautoupdate' -StartupType Disabled -ErrorAction SilentlyContinue
        Set-Service -Name 'W32Time' -StartupType Automatic -ErrorAction SilentlyContinue
        Start-Service -Name 'W32Time' -ErrorAction SilentlyContinue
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

Write-Output $(if ($DryRun) { 'OS_HYGIENE_DRY_RUN_OK' } else { 'OS_HYGIENE_APPLIED_OK (restart Chrome/Edge so new policies take effect)' })
