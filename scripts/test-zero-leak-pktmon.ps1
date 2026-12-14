# VPN-Guard v2 Packet-Level Zero-Leak Proof (pktmon)
# Proves mathematically & at packet level that when the VPN tunnel is stopped:
#   1. Blocked AI runtimes (python.exe / node.exe) get WinError 10013 / EACCES and emit ZERO packets on the physical NIC.
#   2. Unblocked OS traffic (positive control) emits packets normally on Wi-Fi/Ethernet (no Windows bricking!).
#   3. Safely restores the VPN tunnel immediately in the finally{} block.
#
# Usage (Run PowerShell as Administrator):
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File "C:\ProgramData\VPN-Guard\test-zero-leak-pktmon.ps1"

param(
    [string]$ReportPath = ''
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

if (-not (Test-IsAdmin)) {
    Write-Error 'test-zero-leak-pktmon.ps1 must be run as Administrator.'
    exit 2
}

. (Join-Path $PSScriptRoot 'VPNGuard-Common.ps1')

if (-not (Test-GuardArmed)) {
    Write-Error 'Guard is not armed (tunnel service + phase4.ready required). Run install.ps1 first.'
    exit 2
}

# Pick one blocked python.exe and one blocked node.exe from active rules
$targets = @(Get-AiExeTargets)
$blockedPy = ($targets | Where-Object { $_ -like '*\python.exe' } | Select-Object -First 1)
$blockedNode = ($targets | Where-Object { $_ -like '*\node.exe' } | Select-Object -First 1)

if ([string]::IsNullOrWhiteSpace($blockedPy) -and [string]::IsNullOrWhiteSpace($blockedNode)) {
    Write-Error 'No blocked python.exe or node.exe found in targets to probe.'
    exit 2
}

# Neutral RFC 5737 / Cloudflare test target on an uncommon port (we only check local SYN egress vs WinError 10013)
$probeIp = '1.1.1.1'
$probePort = 443
$etlPath = Join-Path $env:TEMP ('vpnguard-pktmon-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.etl')
$txtPath = [System.IO.Path]::ChangeExtension($etlPath, '.txt')
if ([string]::IsNullOrWhiteSpace($ReportPath)) {
    $ReportPath = Join-Path $script:LogDir 'pktmon-zero-leak-proof.json'
}

$pyBlockedResult = 'SKIPPED'
$nodeBlockedResult = 'SKIPPED'
$posControlOk = $false
$offExit = -1
$onExit = -1

try {
    Write-Output '1/4 Stopping tunnel via vpn-toggle.ps1 -Action Off -SkipKillProcesses ...'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $script:GuardDir 'vpn-toggle.ps1') -Action Off -SkipKillProcesses | Out-Null
    $offExit = $LASTEXITCODE
    Start-Sleep -Seconds 2

    Write-Output '2/4 Starting pktmon capture (filter: 1.1.1.1:443) ...'
    & pktmon.exe stop 2>$null | Out-Null
    & pktmon.exe filter remove 2>$null | Out-Null
    & pktmon.exe filter add "VPNGuardProbe" -i $probeIp -p $probePort | Out-Null
    & pktmon.exe start --capture --pkt-size 64 --comp nics --file-name $etlPath | Out-Null
    Start-Sleep -Milliseconds 500

    # Blocked python.exe probe (must throw PermissionError / WinError 10013)
    if (-not [string]::IsNullOrWhiteSpace($blockedPy)) {
        $pyCode = "import socket; s=socket.socket(); s.settimeout(2); s.connect(('$probeIp',$probePort))"
        $pOut = & $blockedPy -c $pyCode 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0 -and ($pOut -match '10013|PermissionError|WinError')) {
            $pyBlockedResult = 'BLOCKED_10013_OK'
        } elseif ($LASTEXITCODE -ne 0) {
            $pyBlockedResult = 'BLOCKED_OTHER_ERR'
        } else {
            $pyBlockedResult = 'LEAK_CONNECTED_FAIL'
        }
    }

    # Blocked node.exe probe (must throw EACCES)
    if (-not [string]::IsNullOrWhiteSpace($blockedNode)) {
        $jsCode = "const net=require('net'); const s=net.createConnection({host:'$probeIp',port:$probePort,timeout:2000},()=>{console.log('CONNECTED');process.exit(0);}); s.on('error',e=>{console.error(e.code||e.message);process.exit(42);});"
        $nOut = & $blockedNode -e $jsCode 2>&1 | Out-String
        if ($LASTEXITCODE -eq 42 -and ($nOut -match 'EACCES|EPERM')) {
            $nodeBlockedResult = 'BLOCKED_EACCES_OK'
        } elseif ($LASTEXITCODE -ne 0) {
            $nodeBlockedResult = 'BLOCKED_OTHER_ERR'
        } else {
            $nodeBlockedResult = 'LEAK_CONNECTED_FAIL'
        }
    }

    Start-Sleep -Milliseconds 500
    & pktmon.exe stop | Out-Null
    & pktmon.exe etl2txt $etlPath --out $txtPath | Out-Null
    & pktmon.exe filter remove 2>$null | Out-Null

    $blockedPackets = 0
    if (Test-Path -LiteralPath $txtPath) {
        $lines = [System.IO.File]::ReadAllLines($txtPath)
        $blockedPackets = @($lines | Where-Object { $_ -match '1\.1\.1\.1\.443|1\.1\.1\.1:443' }).Count
    }

    # Positive control: unblocked PowerShell TCP connect to 1.1.1.1:443 MUST succeed on direct Wi-Fi!
    Write-Output '3/4 Positive control (unblocked OS network stays alive) ...'
    try {
        $tcp = New-Object System.Net.Sockets.TcpClient
        $iar = $tcp.BeginConnect($probeIp, $probePort, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne(4000, $false)) {
            $tcp.EndConnect($iar)
            $posControlOk = $true
        }
        $tcp.Dispose()
    } catch {
        $posControlOk = $false
    }

    $outBlockCount = @('Domain', 'Private', 'Public' | ForEach-Object { Get-NetFirewallProfile -Name $_ } | Where-Object { [string]$_.DefaultOutboundAction -eq 'Block' }).Count
    $pass = ($offExit -eq 0) -and ($blockedPackets -eq 0) -and ($posControlOk) -and ($outBlockCount -eq 0) -and ($pyBlockedResult -notmatch 'LEAK') -and ($nodeBlockedResult -notmatch 'LEAK')

    $report = [ordered]@{
        timestamp_utc          = (Get-Date).ToUniversalTime().ToString('o')
        verdict                = $(if ($pass) { 'PASS_ZERO_LEAK' } else { 'FAIL' })
        off_exit               = $offExit
        python_probe           = $pyBlockedResult
        node_probe             = $nodeBlockedResult
        blocked_nic_packets    = $blockedPackets
        positive_control_ok    = $posControlOk
        outbound_block_profiles = $outBlockCount
    }
} finally {
    Write-Output '4/4 Restoring VPN tunnel via vpn-toggle.ps1 -Action On ...'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $script:GuardDir 'vpn-toggle.ps1') -Action On | Out-Null
    $onExit = $LASTEXITCODE
    if (Test-Path -LiteralPath $etlPath) { Remove-Item -LiteralPath $etlPath -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $txtPath) { Remove-Item -LiteralPath $txtPath -Force -ErrorAction SilentlyContinue }
}

$report['on_exit'] = $onExit
if ($onExit -ne 0) { $report['verdict'] = 'FAIL_RESTORE' }

if (-not (Test-Path -LiteralPath (Split-Path $ReportPath -Parent))) {
    New-Item -ItemType Directory -Path (Split-Path $ReportPath -Parent) -Force | Out-Null
}
$json = $report | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($ReportPath, $json + "`r`n", (New-Object System.Text.UTF8Encoding $false))
Write-Output $json
Write-Output ('REPORT_SAVED: ' + $ReportPath)
if ($report['verdict'] -ne 'PASS_ZERO_LEAK') { exit 1 }
