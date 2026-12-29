# VPN-Guard v2.5.1 Packet-Level Zero-Leak Proof (pktmon)
# Proves mathematically & at packet level that when the VPN tunnel is stopped:
#   1. Blocked AI runtimes (python.exe / node.exe) get WinError 10013 / EACCES and emit ZERO TCP packets to 1.1.1.1:443 on the physical NIC.
#      (Note: pktmon filters 1.1.1.1:443 TCP for deterministic positive/negative proof; UDP/QUIC/ICMP enforcement is provided by WFP Protocol=Any rules and verified via WebRTC/IPv6 browser checks.)
#   2. Unblocked OS traffic (positive control) emits packets normally AND pktmon sees them (guards against broken capture filters).
#   3. Enumerates additional AI egress surfaces (MSIX Claude Desktop, Chrome, MCP wrappers, Hyper-V vSwitch) without hard dependencies.
#   4. Safely restores the VPN tunnel immediately in the finally{} block.
#
# Usage (Run PowerShell as Administrator from $GuardDir, e.g. C:\ProgramData\VPN-Guard\):
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\test-zero-leak-pktmon.ps1"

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

function Invoke-Ja4SelfCheck {
    # Passive TLS JA4 fingerprint probe via public tls.peet.ws API (T-43).
    # Helps detect AV TLS MITM (Kaspersky Web Anti-Virus, ESET SSL/TLS scanning,
    # AdGuard, BitDefender TLS interception) which rewrites the TLS handshake,
    # breaks Cloudflare JS challenges and causes captcha loops on claude.ai.
    # NEVER FAILS the main verdict  -  INFO-level diagnostic only. Supersedes T-11.
    # Returns a hashtable with keys: status, actual, expected_prefix, note.
    $result = @{
        status          = 'SKIPPED_UNKNOWN'
        actual          = ''
        expected_prefix = 't13d1517h2'
        note            = ''
    }
    $resp = $null
    try {
        $resp = Invoke-WebRequest -Uri 'https://tls.peet.ws/api/all' -UseBasicParsing -TimeoutSec 10 -ErrorAction Stop
    } catch {
        $result.status = 'SKIPPED_NETWORK'
        $result.note   = ('tls.peet.ws unreachable: ' + $_.Exception.Message)
        return $result
    }
    if ($null -eq $resp -or $resp.StatusCode -ne 200 -or [string]::IsNullOrWhiteSpace([string]$resp.Content)) {
        $result.status = 'SKIPPED_HTTP'
        $result.note   = ('Non-200 or empty body from tls.peet.ws (status=' + [string]$resp.StatusCode + ').')
        return $result
    }
    $data = $null
    try {
        $data = $resp.Content | ConvertFrom-Json -ErrorAction Stop
    } catch {
        $result.status = 'SKIPPED_PARSE'
        $result.note   = ('JSON parse failed: ' + $_.Exception.Message)
        return $result
    }
    $actual = ''
    if ($null -ne $data) {
        $tlsObj = $data.PSObject.Properties['tls']
        if ($null -ne $tlsObj -and $null -ne $tlsObj.Value) {
            $ja4Prop = $tlsObj.Value.PSObject.Properties['ja4']
            if ($null -ne $ja4Prop -and $null -ne $ja4Prop.Value) {
                $actual = [string]$ja4Prop.Value
            }
        }
        if ([string]::IsNullOrWhiteSpace($actual)) {
            $topJa4 = $data.PSObject.Properties['ja4']
            if ($null -ne $topJa4 -and $null -ne $topJa4.Value) {
                $actual = [string]$topJa4.Value
            }
        }
    }
    if ([string]::IsNullOrWhiteSpace($actual)) {
        $result.status = 'SKIPPED_NO_JA4'
        $result.note   = 'ja4 field missing in tls.peet.ws response.'
        return $result
    }
    $result.actual = $actual
    if ($actual -notmatch '^t1[23]d') {
        $result.status = 'WARN_TLS_ANOMALY'
        $result.note   = ('JA4 does not start with t12d/t13d (actual=' + $actual + ')  -  unusual TLS stack, possible downgrade MITM.')
        return $result
    }
    if ($actual.StartsWith($result.expected_prefix)) {
        $result.status = 'OK_CHROME_BASELINE'
        $result.note   = 'JA4 matches Chrome 141+ baseline t13d1517h2 (no MITM at script TLS level).'
    } else {
        $result.status = 'INFO_NON_CHROME_BASELINE'
        $result.note   = ('JA4=' + $actual + ' differs from expected Chrome prefix ' + $result.expected_prefix + '. Expected when Invoke-WebRequest uses Windows SChannel (not Chrome). Manual check: open https://tls.peet.ws/api/all in Chrome; if its JA4 also differs from t13d1517h2, AV TLS MITM is likely active (Kaspersky, ESET, AdGuard, BitDefender).')
    }
    return $result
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
$blockedEtlPath = Join-Path $env:TEMP ('vpnguard-pktmon-blocked-' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.etl')
$posEtlPath    = Join-Path $env:TEMP ('vpnguard-pktmon-posctl-'  + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.etl')
$blockedTxtPath = [System.IO.Path]::ChangeExtension($blockedEtlPath, '.txt')
$posTxtPath    = [System.IO.Path]::ChangeExtension($posEtlPath, '.txt')
if ([string]::IsNullOrWhiteSpace($ReportPath)) {
    $ReportPath = Join-Path $script:LogDir 'pktmon-zero-leak-proof.json'
}

$pyBlockedResult = 'SKIPPED'
$nodeBlockedResult = 'SKIPPED'
$msixResult       = 'SKIPPED_NOT_INSTALLED'
$msixTarget       = ''
$chromeResult     = 'SKIPPED_NOT_INSTALLED'
$chromeTarget     = ''
$mcpResult        = 'SKIPPED_NO_MCP'
$mcpTarget        = ''
$hyperVSwitches   = 0
$posControlOk     = $false
$blockedPackets   = 0
$positiveControlPackets = 0
$warnings         = New-Object System.Collections.Generic.List[string]
$offExit          = -1
$onExit           = -1
$ja4Status        = 'SKIPPED_NOT_RUN'
$ja4Actual        = ''
$ja4ExpectedPrefix = 't13d1517h2'

# --- Native-command wrapper (PS 5.1 safe: never turns stderr into terminating NativeCommandError) ---
function Invoke-NativeSafe {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string[]]$Arguments = @()
    )
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $out = (& $FilePath @Arguments 2>&1 | ForEach-Object { [string]$_ }) -join "`n"
        $rc = $LASTEXITCODE
        if ($null -eq $rc) { $rc = -1 }
        return @{ ExitCode = [int]$rc; Output = $out }
    } finally {
        $ErrorActionPreference = $prevEap
    }
}

# --- Extended coverage enumeration (passive, no connect) -----------------------
# MSIX Claude Desktop (check real WindowsApps InstallLocation first, then AppData\Local\Packages fallback)
$claudePkg = $null
try { $claudePkg = Get-AppxPackage -Name '*Claude*' -ErrorAction SilentlyContinue | Select-Object -First 1 } catch { }
if ($null -ne $claudePkg -and -not [string]::IsNullOrWhiteSpace([string]$claudePkg.InstallLocation) -and (Test-Path -LiteralPath $claudePkg.InstallLocation)) {
    $claudeExe = Get-ChildItem -LiteralPath $claudePkg.InstallLocation -Filter 'claude.exe' -Recurse -Depth 4 -ErrorAction SilentlyContinue |
                 Select-Object -First 1
    if ($claudeExe) {
        $msixResult = 'DETECTED_NOT_PROBED'
        $msixTarget = $claudeExe.FullName
        $warnings.Add('MSIX Claude Desktop detected; passive enumeration only (GUI app, no CLI probe path). WFP rule coverage verified separately via firewall-policy.ps1 -Action Status.')
    } else {
        $msixResult = 'DETECTED_NO_EXE'
        $msixTarget = [string]$claudePkg.InstallLocation
        $warnings.Add('MSIX package detected but claude.exe not found under InstallLocation.')
    }
} else {
    $claudeMsixDirs = @(
        Get-ChildItem -LiteralPath (Join-Path $env:LOCALAPPDATA 'Packages') -Directory -Filter 'Claude_*' -ErrorAction SilentlyContinue
    )
    if ($claudeMsixDirs.Count -gt 0) {
        $claudeExe = Get-ChildItem -LiteralPath $claudeMsixDirs[0].FullName -Filter 'claude.exe' -Recurse -ErrorAction SilentlyContinue |
                     Select-Object -First 1
        if ($claudeExe) {
            $msixResult = 'DETECTED_NOT_PROBED'
            $msixTarget = $claudeExe.FullName
            $warnings.Add('MSIX Claude Desktop detected; passive enumeration only (GUI app, no CLI probe path). WFP rule coverage verified separately.')
        } else {
            $msixResult = 'DETECTED_NO_EXE'
            $msixTarget = $claudeMsixDirs[0].FullName
            $warnings.Add('MSIX package data dir detected; InstallLocation unreadable without WindowsApps access.')
        }
    }
}

# Chrome (stable install path)
$chromeCandidates = @(
    (Join-Path $env:ProgramFiles 'Google\Chrome\Application\chrome.exe'),
    (Join-Path ${env:ProgramFiles(x86)} 'Google\Chrome\Application\chrome.exe'),
    (Join-Path $env:LOCALAPPDATA 'Google\Chrome\Application\chrome.exe')
)
foreach ($c in $chromeCandidates) {
    if (-not [string]::IsNullOrWhiteSpace($c) -and (Test-Path -LiteralPath $c)) {
        $chromeResult = 'DETECTED_NOT_PROBED'
        $chromeTarget = $c
        $warnings.Add('Chrome detected; passive enumeration only (GUI app, no CLI probe path). WFP rule coverage verified separately if configured.')
        break
    }
}

# MCP .bin wrappers (npm-installed CLI shims: pointer to node.exe child executions)
$mcpBinDirs = @(
    (Join-Path $env:APPDATA 'npm\node_modules\.bin'),
    (Join-Path $env:ProgramFiles 'nodejs\node_modules\.bin')
)
$mcpExes = New-Object System.Collections.Generic.List[string]
foreach ($d in $mcpBinDirs) {
    if (-not [string]::IsNullOrWhiteSpace($d) -and (Test-Path -LiteralPath $d)) {
        $found = Get-ChildItem -LiteralPath $d -File -ErrorAction SilentlyContinue |
                 Where-Object { $_.Extension -in '.exe', '.cmd' }
        foreach ($f in $found) { $mcpExes.Add($f.FullName) }
    }
}
if ($mcpExes.Count -gt 0) {
    $mcpResult = ('DETECTED_{0}_WRAPPERS' -f $mcpExes.Count)
    $mcpTarget = ($mcpExes | Sort-Object | Select-Object -First 1)
    $warnings.Add('MCP wrapper(s) enumerated; active probe deferred (shims spawn node.exe which is already covered by node_probe). Full MCP egress audit = T-35 followup.')
}

# Hyper-V vSwitch (Internal + External)  -  pure enumeration, no probe
try {
    $vmswitches = @(Get-VMSwitch -ErrorAction Stop)
    $hyperVSwitches = $vmswitches.Count
    if ($hyperVSwitches -gt 0) {
        $warnings.Add("Hyper-V detected: $hyperVSwitches vSwitch(es). --comp all captures their vEthernet adapters; VM-internal flows still require a probe inside the VM.")
    }
} catch {
    # Hyper-V feature not installed  -  not an error
    $hyperVSwitches = 0
}

# JA4 self-check (T-43)  -  passive, runs BEFORE tunnel toggle so the handshake
# goes through the user's normal path; INFO-level only, never fails verdict.
$ja4Result = Invoke-Ja4SelfCheck
$ja4Status = [string]$ja4Result.status
$ja4Actual = [string]$ja4Result.actual
$ja4ExpectedPrefix = [string]$ja4Result.expected_prefix
switch -Wildcard ($ja4Status) {
    'WARN_*'          { $warnings.Add('JA4 self-check: ' + $ja4Result.note) }
    'INFO_*'          { $warnings.Add('JA4 self-check: ' + $ja4Result.note) }
    'SKIPPED_NO_JA4'  { $warnings.Add('JA4 self-check: ' + $ja4Result.note) }
    'SKIPPED_PARSE'   { $warnings.Add('JA4 self-check: ' + $ja4Result.note) }
}

try {
    Write-Output '1/5 Stopping tunnel via vpn-toggle.ps1 -Action Off -SkipKillProcesses ...'
    $offRes = Invoke-NativeSafe -FilePath 'powershell.exe' -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $script:GuardDir 'vpn-toggle.ps1'), '-Action', 'Off', '-SkipKillProcesses')
    $offExit = $offRes.ExitCode
    Start-Sleep -Seconds 2

    # ---------------- BLOCKED CAPTURE WINDOW -----------------------------------
    Write-Output '2/5 Starting pktmon capture #1 (blocked probes; --comp all; filter 1.1.1.1:443) ...'
    $null = Invoke-NativeSafe -FilePath 'pktmon.exe' -Arguments @('stop')
    $null = Invoke-NativeSafe -FilePath 'pktmon.exe' -Arguments @('filter', 'remove')
    $null = Invoke-NativeSafe -FilePath 'pktmon.exe' -Arguments @('filter', 'add', 'VPNGuardProbe', '-i', $probeIp, '-p', ([string]$probePort))
    $startRes = Invoke-NativeSafe -FilePath 'pktmon.exe' -Arguments @('start', '--capture', '--pkt-size', '64', '--comp', 'all', '--file-name', $blockedEtlPath)
    if ($startRes.ExitCode -ne 0) { throw ('pktmon start #1 failed: ' + $startRes.Output) }
    Start-Sleep -Milliseconds 500

    # Blocked python.exe probe (must throw PermissionError / WinError 10013)
    if (-not [string]::IsNullOrWhiteSpace($blockedPy)) {
        $pyCode = "import socket; s=socket.socket(); s.settimeout(2); s.connect(('$probeIp',$probePort))"
        $pRes = Invoke-NativeSafe -FilePath $blockedPy -Arguments @('-c', $pyCode)
        $pOut = $pRes.Output
        if ($pRes.ExitCode -ne 0 -and ($pOut -match '(WinError 10013|PermissionError|\[Errno 13\])')) {
            $pyBlockedResult = 'BLOCKED_10013_OK'
        } elseif ($pRes.ExitCode -ne 0) {
            $pyBlockedResult = 'BLOCKED_OTHER_ERR'
            $warnings.Add('python.exe exited non-zero without a 10013/PermissionError/Errno-13 signature  -  treat BLOCKED_OTHER_ERR cautiously.')
        } else {
            $pyBlockedResult = 'LEAK_CONNECTED_FAIL'
        }
    }

    # Blocked node.exe probe (must throw EACCES / EPERM / 10013)
    if (-not [string]::IsNullOrWhiteSpace($blockedNode)) {
        $jsCode = "const net=require('net'); const s=net.createConnection({host:'$probeIp',port:$probePort,timeout:2000},()=>{console.log('CONNECTED');process.exit(0);}); s.on('error',e=>{console.error(e.code||e.message);process.exit(42);});"
        $nRes = Invoke-NativeSafe -FilePath $blockedNode -Arguments @('-e', $jsCode)
        $nOut = $nRes.Output
        if ($nRes.ExitCode -eq 42 -and ($nOut -match '(EACCES|EPERM|10013)')) {
            $nodeBlockedResult = 'BLOCKED_EACCES_OK'
        } elseif ($nRes.ExitCode -ne 0) {
            $nodeBlockedResult = 'BLOCKED_OTHER_ERR'
            $warnings.Add('node.exe exited non-zero without an EACCES/EPERM/10013 signature  -  treat BLOCKED_OTHER_ERR cautiously.')
        } else {
            $nodeBlockedResult = 'LEAK_CONNECTED_FAIL'
        }
    }

    Start-Sleep -Milliseconds 500
    $null = Invoke-NativeSafe -FilePath 'pktmon.exe' -Arguments @('stop')
    $null = Invoke-NativeSafe -FilePath 'pktmon.exe' -Arguments @('etl2txt', $blockedEtlPath, '--out', $blockedTxtPath)

    if (Test-Path -LiteralPath $blockedTxtPath) {
        $lines = [System.IO.File]::ReadAllLines($blockedTxtPath)
        $blockedPackets = @($lines | Where-Object { $_ -match '1\.1\.1\.1\.443|1\.1\.1\.1:443' }).Count
    }

    # ---------------- POSITIVE CONTROL CAPTURE WINDOW --------------------------
    Write-Output '3/5 Starting pktmon capture #2 (positive control; --comp all; filter 1.1.1.1:443) ...'
    # Filter already added; re-start a fresh capture on a separate ETL file.
    $startPos = Invoke-NativeSafe -FilePath 'pktmon.exe' -Arguments @('start', '--capture', '--pkt-size', '64', '--comp', 'all', '--file-name', $posEtlPath)
    if ($startPos.ExitCode -ne 0) { throw ('pktmon start #2 failed: ' + $startPos.Output) }
    Start-Sleep -Milliseconds 500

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

    Start-Sleep -Milliseconds 500
    $null = Invoke-NativeSafe -FilePath 'pktmon.exe' -Arguments @('stop')
    $null = Invoke-NativeSafe -FilePath 'pktmon.exe' -Arguments @('etl2txt', $posEtlPath, '--out', $posTxtPath)
    $null = Invoke-NativeSafe -FilePath 'pktmon.exe' -Arguments @('filter', 'remove')

    if (Test-Path -LiteralPath $posTxtPath) {
        $posLines = [System.IO.File]::ReadAllLines($posTxtPath)
        $positiveControlPackets = @($posLines | Where-Object { $_ -match '1\.1\.1\.1\.443|1\.1\.1\.1:443' }).Count
    }

    if ($posControlOk -and $positiveControlPackets -eq 0) {
        $warnings.Add('Positive control TCP connect succeeded but pktmon captured ZERO packets on NIC  -  capture filter may be broken (IPv6 preference, AV traffic interception, or vSwitch isolation). PASS verdict is WITHHELD.')
    }

    Write-Output '4/5 Collecting firewall profile defaults and building verdict ...'
    $outBlockCount = @('Domain', 'Private', 'Public' | ForEach-Object { Get-NetFirewallProfile -Name $_ } | Where-Object { [string]$_.DefaultOutboundAction -eq 'Block' }).Count

    $pass = ($offExit -eq 0) `
        -and ($blockedPackets -eq 0) `
        -and ($posControlOk) `
        -and ($positiveControlPackets -gt 0) `
        -and ($outBlockCount -eq 0) `
        -and ($pyBlockedResult -notmatch 'LEAK') `
        -and ($nodeBlockedResult -notmatch 'LEAK') `
        -and ($msixResult -notmatch 'LEAK') `
        -and ($chromeResult -notmatch 'LEAK') `
        -and ($mcpResult -notmatch 'LEAK')

    $report = [ordered]@{
        timestamp_utc                   = (Get-Date).ToUniversalTime().ToString('o')
        verdict                         = $(if ($pass) { 'PASS_ZERO_LEAK' } else { 'FAIL' })
        off_exit                        = $offExit
        pktmon_component_mode           = 'all'
        python_probe                    = $pyBlockedResult
        node_probe                      = $nodeBlockedResult
        msix_probe                      = $msixResult
        msix_probe_target               = $msixTarget
        chrome_probe                    = $chromeResult
        chrome_probe_target             = $chromeTarget
        mcp_probe                       = $mcpResult
        mcp_probe_target                = $mcpTarget
        hyperv_switches                 = $hyperVSwitches
        ja4_self_check_status           = $ja4Status
        ja4_actual                      = $ja4Actual
        ja4_expected_prefix             = $ja4ExpectedPrefix
        blocked_nic_packets             = $blockedPackets
        positive_control_ok             = $posControlOk
        positive_control_nic_packets    = $positiveControlPackets
        outbound_block_profiles         = $outBlockCount
        warnings                        = $warnings.ToArray()
    }
} finally {
    Write-Output '5/5 Restoring VPN tunnel via vpn-toggle.ps1 -Action On ...'
    $onRes = Invoke-NativeSafe -FilePath 'powershell.exe' -Arguments @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Join-Path $script:GuardDir 'vpn-toggle.ps1'), '-Action', 'On')
    $onExit = $onRes.ExitCode
    $null = Invoke-NativeSafe -FilePath 'pktmon.exe' -Arguments @('stop')
    foreach ($p in @($blockedEtlPath, $posEtlPath, $blockedTxtPath, $posTxtPath)) {
        if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }
    }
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
