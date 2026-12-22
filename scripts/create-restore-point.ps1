# VPN-Guard v2.4 Step 0: pre-install snapshot + native Windows System Restore Point.
# Pure ASCII. Windows PowerShell 5.1 compatible. Never uses $home.
# Creates a timestamped snapshot under $GuardDir\backups\pre-install-<stamp>\
# and a Checkpoint-Computer restore point (bypassing the 24h throttle).
# Never throws a fatal error on VSS-disabled VMs unless -Strict is passed.

param(
    [string]$Description = 'VPN-Guard Pre-Install Snapshot',
    [string]$GuardDir = '',
    [switch]$SkipFirewallBackup,
    [switch]$DryRun,
    [switch]$Strict
)

$ErrorActionPreference = 'Stop'
if (Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) {
    $PSNativeCommandUseErrorActionPreference = $false
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-Utf8File {
    param([string]$Path, [string]$Text)
    $utf8 = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($Path, $Text, $utf8)
}

if ((-not $DryRun) -and (-not (Test-IsAdmin))) {
    Write-Output 'ERROR: create-restore-point.ps1 must run as Administrator (or pass -DryRun).'
    Write-Output 'Manual GUI fallback: Win+R -> sysdm.cpl -> System Protection -> Configure -> Turn on -> Create.'
    exit 2
}

$virtualRe = 'WireGuard|Amnezia|Wintun|TAP|Hyper-V|vEthernet|WSL|Loopback|Bluetooth|VMware|VirtualBox|sing-box|wgpia|Tailscale|ZeroTier|NordLynx|Proton|OpenVPN'
if ([string]::IsNullOrWhiteSpace($GuardDir)) {
    if ($PSScriptRoot -and ((Test-Path -LiteralPath (Join-Path $PSScriptRoot 'config.psd1')) -or (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'US-VPN-Guard-Common.ps1')) -or (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'VPNGuard-Common.ps1')))) {
        $GuardDir = $PSScriptRoot
    } else {
        $GuardDir = 'C:\ProgramData\VPN-Guard'
    }
}
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$backupRoot = Join-Path $GuardDir 'backups'
$snapDir = Join-Path $backupRoot ('pre-install-' + $stamp)
$fullDesc = $Description + ' ' + $stamp
if ($fullDesc.Length -gt 64) { $fullDesc = $fullDesc.Substring(0, 64) }

Write-Output ('STEP0_SNAPSHOT_DIR=' + $snapDir)

if ($DryRun) {
    Write-Output '[DRY-RUN] would create snapshot dir and export firewall/nics/services JSON'
    Write-Output '[DRY-RUN] would Enable-ComputerRestore, set SystemRestorePointCreationFrequency=0, Checkpoint-Computer, restore registry in finally'
    Write-Output ('RESTORE_POINT_DRY_RUN_OK SnapshotDir=' + $snapDir)
    exit 0
}

if (-not (Test-Path -LiteralPath $GuardDir)) {
    New-Item -ItemType Directory -Path $GuardDir -Force | Out-Null
}
if (-not (Test-Path -LiteralPath $backupRoot)) {
    New-Item -ItemType Directory -Path $backupRoot -Force | Out-Null
}
New-Item -ItemType Directory -Path $snapDir -Force | Out-Null

# --- Part A: Pre-Install Snapshot ---
if (-not $SkipFirewallBackup) {
    try {
        $wfw = Join-Path $snapDir 'firewall-pre-install.wfw'
        & netsh.exe advfirewall export "`"$wfw`"" | Out-Null
        if (-not (Test-Path -LiteralPath $wfw)) {
            & netsh.exe advfirewall export $wfw | Out-Null
        }
        Write-Output ('FIREWALL_EXPORT=' + $wfw)
    } catch {
        Write-Output ('WARN firewall export: ' + $_.Exception.Message)
    }
}

try {
    $profList = New-Object System.Collections.Generic.List[object]
    foreach ($name in @('Domain', 'Private', 'Public')) {
        try {
            $p = Get-NetFirewallProfile -Name $name -ErrorAction Stop
            $profList.Add([pscustomobject]@{
                Name = $name
                Enabled = [string]$p.Enabled
                DefaultInboundAction = [string]$p.DefaultInboundAction
                DefaultOutboundAction = [string]$p.DefaultOutboundAction
            }) | Out-Null
        } catch {
            $profList.Add([pscustomobject]@{ Name = $name; Error = $_.Exception.Message }) | Out-Null
        }
    }
    $profJson = ([pscustomobject]@{ Profiles = $profList.ToArray() }) | ConvertTo-Json -Depth 5
    Write-Utf8File (Join-Path $snapDir 'firewall-profiles-pre-install.json') $profJson
} catch {
    Write-Output ('WARN firewall-profiles snapshot: ' + $_.Exception.Message)
}

try {
    $nicList = New-Object System.Collections.Generic.List[object]
    $nics = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object {
        ($_.Name -notmatch $virtualRe) -and ($_.InterfaceDescription -notmatch $virtualRe)
    })
    foreach ($nic in $nics) {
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
        $nicList.Add([pscustomobject]@{
            Name = [string]$nic.Name
            InterfaceDescription = [string]$nic.InterfaceDescription
            Status = [string]$nic.Status
            DnsServers = $dns
            MsTcpip6Enabled = $v6
        }) | Out-Null
    }
    $nicJson = ([pscustomobject]@{ Nics = $nicList.ToArray() }) | ConvertTo-Json -Depth 5
    Write-Utf8File (Join-Path $snapDir 'nics-pre-install.json') $nicJson
} catch {
    Write-Output ('WARN nics snapshot: ' + $_.Exception.Message)
}

try {
    $svcNames = New-Object System.Collections.Generic.List[string]
    foreach ($n in @('BFE', 'mpssvc', 'Dnscache', 'Dhcp', 'NlaSvc', 'lfsvc', 'tzautoupdate', 'W32Time')) {
        $svcNames.Add($n) | Out-Null
    }
    foreach ($svc in @(Get-Service -ErrorAction SilentlyContinue | Where-Object {
        ($_.Name -like 'AmneziaWGTunnel*') -or ($_.Name -like 'WireGuardTunnel*') -or ($_.Name -eq 'sing-box')
    })) {
        $svcNames.Add([string]$svc.Name) | Out-Null
    }
    $svcList = New-Object System.Collections.Generic.List[object]
    foreach ($n in @($svcNames)) {
        $svc = Get-Service -Name $n -ErrorAction SilentlyContinue
        if ($null -eq $svc) {
            $svcList.Add([pscustomobject]@{ Name = $n; Status = 'Missing'; StartType = '' }) | Out-Null
        } else {
            $svcList.Add([pscustomobject]@{ Name = $n; Status = [string]$svc.Status; StartType = [string]$svc.StartType }) | Out-Null
        }
    }
    $svcJson = ([pscustomobject]@{ Services = $svcList.ToArray() }) | ConvertTo-Json -Depth 5
    Write-Utf8File (Join-Path $snapDir 'services-pre-install.json') $svcJson
} catch {
    Write-Output ('WARN services snapshot: ' + $_.Exception.Message)
}

$info = @"
VPN-Guard pre-install snapshot
Created: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
SnapshotDir: $snapDir
RestorePointDescription: $fullDesc

HOW TO RECOVER INTERNET
1. One-click: double-click EMERGENCY RESTORE INTERNET on the Desktop
   (or run EMERGENCY-RESTORE-INTERNET.cmd in the kit folder).
2. System Restore GUI: Win+R -> rstrui.exe -> pick this restore point
   ("$fullDesc") -> Next -> Finish.
3. WinRE: hold Shift while clicking Restart -> Troubleshoot ->
   Advanced options -> System Restore.
   NOTE (BitLocker / Device Encryption): if your PC uses BitLocker, WinRE may ask
   for your 48-digit BitLocker recovery key before running System Restore.
   Save your key in advance from https://aka.ms/myrecoverykey or your paper/USB backup!
4. Manual GUI to CREATE a restore point later:
   Win+R -> sysdm.cpl -> System Protection -> Configure -> Turn on -> Create.
"@
try { Write-Utf8File (Join-Path $snapDir 'restore-info.txt') $info } catch { }

# --- Part B: Native Windows System Restore Point ---
$drive = $env:SystemDrive + '\'
$freqPath = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
$freqName = 'SystemRestorePointCreationFrequency'
$hadFreq = $false
$origFreq = 0
$rpOk = $false
$seq = 0
$rpReason = ''

try {
    try { Enable-ComputerRestore -Drive $drive -ErrorAction SilentlyContinue } catch { }

    if (-not (Test-Path -LiteralPath $freqPath)) {
        try { New-Item -Path $freqPath -Force | Out-Null } catch { }
    }
    $prop = $null
    try { $prop = Get-ItemProperty -Path $freqPath -Name $freqName -ErrorAction SilentlyContinue } catch { $prop = $null }
    if ($null -ne $prop) {
        try {
            $raw = $prop.$freqName
            if ($null -ne $raw) {
                $hadFreq = $true
                $origFreq = [int]$raw
            }
        } catch { }
    }
    try {
        New-ItemProperty -Path $freqPath -Name $freqName -Value 0 -PropertyType DWord -Force | Out-Null
    } catch { }

    $maxBefore = 0
    try {
        foreach ($rp in @(Get-ComputerRestorePoint -ErrorAction SilentlyContinue)) {
            $n = 0
            try { $n = [int]$rp.SequenceNumber } catch { $n = 0 }
            if ($n -gt $maxBefore) { $maxBefore = $n }
        }
    } catch { }

    Checkpoint-Computer -Description $fullDesc -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop

    $matched = $false
    $maxAfter = 0
    try {
        foreach ($rp in @(Get-ComputerRestorePoint -ErrorAction SilentlyContinue)) {
            $n = 0
            try { $n = [int]$rp.SequenceNumber } catch { $n = 0 }
            if ($n -gt $maxAfter) { $maxAfter = $n }
            if ([string]$rp.Description -eq $fullDesc) {
                $matched = $true
                $seq = $n
            }
        }
    } catch { }
    if (-not $matched) { $seq = $maxAfter }
    if (($maxAfter -gt $maxBefore) -and $matched) {
        $rpOk = $true
    } else {
        $rpReason = 'new restore point with matching description not confirmed in Get-ComputerRestorePoint'
    }
} catch {
    $rpReason = $_.Exception.Message
} finally {
    try {
        if ($hadFreq) {
            New-ItemProperty -Path $freqPath -Name $freqName -Value $origFreq -PropertyType DWord -Force | Out-Null
        } else {
            Remove-ItemProperty -Path $freqPath -Name $freqName -ErrorAction SilentlyContinue
        }
    } catch { }
}

if ($rpOk) {
    Write-Output ('RESTORE_POINT_OK SequenceNumber=' + $seq + ' SnapshotDir=' + $snapDir)
    exit 0
}

Write-Output ('RESTORE_POINT_WARN reason=' + $rpReason + ' SnapshotDir=' + $snapDir)
Write-Output 'Manual GUI fallback: Win+R -> sysdm.cpl -> System Protection -> Configure -> Turn on -> Create.'
Write-Output 'If System Restore is unavailable (some VMs / editions), use EMERGENCY-RESTORE-INTERNET.cmd and rstrui.exe is skipped.'
if ($Strict) { exit 2 }
exit 0
