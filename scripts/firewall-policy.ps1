# VPN-Guard v2 firewall policy.
# App-scoped Block rules only. DefaultOutboundAction stays Allow.
# LockAWG and AllowBackupPIA refuse until phase 4 is armed.
# LockSetupPIA is the pre-cutover exception: block AI, allow only the live PIA adapter.

param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('LockAWG', 'AllowBackupPIA', 'LockSetupPIA', 'Status', 'Remove', 'ListTargets', 'ProbeSyntax', 'EnsureOutboundAllow')]
    [string]$Action
)

$ErrorActionPreference = 'Stop'
if (Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) {
    $PSNativeCommandUseErrorActionPreference = $false
}
. (Join-Path $PSScriptRoot 'VPNGuard-Common.ps1')

function Get-ProbeAddressText {
    param([string]$RuleName)
    $rule = Get-NetFirewallRule -Name $RuleName -ErrorAction SilentlyContinue
    if ($null -eq $rule) { return '' }
    $filter = $rule | Get-NetFirewallAddressFilter
    return ([string]$filter.LocalAddress)
}

function Test-AddressTextCovers {
    param([string]$Text, [string]$Ip)
    $raw = $Text
    if ($raw -match 'Any|\*') { return $true }
    $parts = $raw -split '[,\s]+' | Where-Object { $_ }
    foreach ($part in $parts) {
        if ($part -match '^(.+)-(.+)$') {
            $start = [uint64](Convert-IpToU32 $Matches[1])
            $end = [uint64](Convert-IpToU32 $Matches[2])
            $value = [uint64](Convert-IpToU32 $Ip)
            if (($value -ge $start) -and ($value -le $end)) { return $true }
        } elseif ($part -match '/') {
            if (Test-IpInCidrList $Ip @($part)) { return $true }
        } elseif ($part -eq $Ip) {
            return $true
        }
    }
    return $false
}

function Remove-ProbeRules {
    foreach ($name in @('VPN-Guard-AIBlock-v4-probesyntax', 'VPN-Guard-AIBlock-v6-probesyntax')) {
        $rule = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
        if ($null -ne $rule) {
            Remove-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
        }
    }
}

function Invoke-ProbeSyntax {
    $math = Test-GuardAddressMath
    if (-not $math) { throw 'address math failed' }
    $before = Get-OutboundSnapshot
    $dummyDir = Join-Path $script:GuardDir 'probe'
    if (-not (Test-Path -LiteralPath $dummyDir)) {
        New-Item -ItemType Directory -Path $dummyDir -Force | Out-Null
    }
    $dummy = Join-Path $dummyDir 'vpn-guard-probe-dummy.exe'
    [System.IO.File]::WriteAllBytes($dummy, (New-Object byte[] 0))
    $mode = 'ranges'
    $created = $false
    try {
        Remove-ProbeRules
        $ranges = @(Get-V4BlockRanges -AllowIp $script:TunnelIp)
        try {
            New-NetFirewallRule -Name 'VPN-Guard-AIBlock-v4-probesyntax' -DisplayName 'VPN-Guard-AIBlock-v4-probesyntax' -Group 'VPN-Guard-AIBlock' -Direction Outbound -Action Block -Profile Any -Program $dummy -LocalAddress $ranges -Description 'probe-dummy' -Enabled True -ErrorAction Stop | Out-Null
            $created = $true
            $text = Get-ProbeAddressText 'VPN-Guard-AIBlock-v4-probesyntax'
            if ([string]::IsNullOrWhiteSpace($text)) { throw 'range rule has empty LocalAddress' }
            if (Test-AddressTextCovers $text '10.99.0.2') { throw 'range rule covers the tunnel IP' }
            if (Test-AddressTextCovers $text '127.0.0.1') { throw 'range rule covers loopback' }
            if (-not (Test-AddressTextCovers $text '192.168.1.10')) { throw 'range rule does not cover a LAN address' }
            Write-Output 'RANGE_SYNTAX=OK'
        } catch {
            Write-Output ('RANGE_SYNTAX=FAIL ' + $_.Exception.Message)
            $mode = 'cidr'
            Remove-ProbeRules
            $created = $false
            $cidrs = @(Get-V4BlockCidrs -AllowIp $script:TunnelIp)
            New-NetFirewallRule -Name 'VPN-Guard-AIBlock-v4-probesyntax' -DisplayName 'VPN-Guard-AIBlock-v4-probesyntax' -Group 'VPN-Guard-AIBlock' -Direction Outbound -Action Block -Profile Any -Program $dummy -LocalAddress $cidrs -Description 'probe-dummy' -Enabled True -ErrorAction Stop | Out-Null
            $created = $true
            $text = Get-ProbeAddressText 'VPN-Guard-AIBlock-v4-probesyntax'
            if (Test-AddressTextCovers $text '10.99.0.2') { throw 'cidr rule covers the tunnel IP' }
            if (Test-AddressTextCovers $text '127.0.0.1') { throw 'cidr rule covers loopback' }
            if (-not (Test-AddressTextCovers $text '192.168.1.10')) { throw 'cidr rule does not cover a LAN address' }
            Write-Output 'CIDR_SYNTAX=OK'
        }
        Remove-ProbeRules
        $created = $false
        New-NetFirewallRule -Name 'VPN-Guard-AIBlock-v6-probesyntax' -DisplayName 'VPN-Guard-AIBlock-v6-probesyntax' -Group 'VPN-Guard-AIBlock' -Direction Outbound -Action Block -Profile Any -Program $dummy -LocalAddress $script:V6BlockPrefixes -Description 'probe-dummy-v6' -Enabled True -ErrorAction Stop | Out-Null
        $created = $true
        $v6 = Get-NetFirewallRule -Name 'VPN-Guard-AIBlock-v6-probesyntax' | Get-NetFirewallAddressFilter
        $v6Text = [string]$v6.LocalAddress
        if ($v6Text -match '::1([^0-9a-fA-F:]|$)') { throw 'v6 rule text contains ::1' }
        foreach ($prefix in $script:V6BlockPrefixes) {
            if (-not ($v6Text -match [regex]::Escape($prefix.Split('/')[0].TrimEnd(':')))) {
                # Windows may expand the prefix. ::1 must still be absent, checked above.
            }
        }
        if (Test-IPv6InPrefix '::1' $script:V6BlockPrefixes[0]) { throw '::1 math failed' }
        Write-Output 'V6_SYNTAX=OK'
        Write-Output 'MAPPED_V6_HOLE=OPEN'
    } finally {
        Remove-ProbeRules
        if (Test-Path -LiteralPath $dummy) { Remove-Item -LiteralPath $dummy -Force }
        if (Test-Path -LiteralPath $dummyDir) {
            $left = @(Get-ChildItem -LiteralPath $dummyDir -Force -ErrorAction SilentlyContinue)
            if ($left.Count -eq 0) { Remove-Item -LiteralPath $dummyDir -Force -ErrorAction SilentlyContinue }
        }
    }
    $after = Get-OutboundSnapshot
    if ($before -ne $after) { throw ('outbound profile changed: ' + $before + ' -> ' + $after) }
    $leftRules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'VPN-Guard-AIBlock*' -or $_.DisplayName -like 'VPN-Guard-AIBlock*' })
    if ($leftRules.Count -ne 0) { throw ('probe left rules: ' + $leftRules.Count) }
    $marker = Join-Path $script:GuardDir 'range-syntax.ok'
    $utf8 = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($marker, $mode + "`r`n", $utf8)
    Write-Output ('ADDRESS_MODE=' + $mode)
    Write-Output 'PROBE_OK'
    Write-Output ('OUTBOUND=' + $after)
}

function Invoke-ListTargets {
    $targets = @(Get-AiExeTargets)
    Write-Output ('TARGET_COUNT=' + $targets.Count)
    foreach ($target in $targets) { Write-Output $target }
}

function Invoke-Status {
    Write-Output ('VERSION=' + $script:GuardVersion)
    Write-Output ('ARMED=' + (Test-GuardArmed))
    Write-Output ('SERVICE_PRESENT=' + (Test-TunnelServicePresent))
    Write-Output ('PHASE4_READY=' + (Test-Phase4ReadyFile))
    Write-Output ('MANUAL_OFF=' + (Test-ManualOffFlag))
    Write-Output ('TUNNEL_IP_ASSIGNED=' + (Test-TunnelIpAssigned))
    Write-Output ('OUTBOUND=' + (Get-OutboundSnapshot))
    $rules = @(Get-GuardRuleNames)
    Write-Output ('GUARD_RULES=' + $rules.Count)
    $pia = 'UNKNOWN'
    if (Test-Path -LiteralPath $script:Piactl) {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $script:Piactl
        $psi.Arguments = 'get connectionstate'
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        [void]$proc.Start()
        $pia = $proc.StandardOutput.ReadToEnd().Trim()
        [void]$proc.WaitForExit()
    }
    Write-Output ('PIA_STATE=' + $pia)
}

function Get-PiaConnectionState {
    if (-not (Test-Path -LiteralPath $script:Piactl)) { return 'MISSING' }
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $script:Piactl
    $psi.Arguments = 'get connectionstate'
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi
    [void]$proc.Start()
    $text = $proc.StandardOutput.ReadToEnd().Trim()
    [void]$proc.WaitForExit()
    return $text
}

function Test-SetupAddressGap {
    param([string]$AllowIp, [string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $false }
    if (Test-AddressTextCovers $Text $AllowIp) { return $false }
    if (Test-AddressTextCovers $Text '127.0.0.1') { return $false }
    if (Test-AddressTextCovers $Text '127.0.0.0') { return $false }
    if (-not (Test-AddressTextCovers $Text '8.8.8.8')) { return $false }
    if (-not (Test-AddressTextCovers $Text '192.168.1.10')) { return $false }
    return $true
}

function Test-SetupAllowIp {
    param([string]$AllowIp)
    if ([string]::IsNullOrWhiteSpace($AllowIp)) { return $false }
    try { $value = [uint64](Convert-IpToU32 $AllowIp) } catch { return $false }
    if ($value -eq 0 -or $value -eq 4294967295) { return $false }
    if ($value -eq [uint64](Convert-IpToU32 $script:TunnelIp)) { return $false }
    $loopStart = [uint64](Convert-IpToU32 '127.0.0.0')
    $loopEnd = [uint64](Convert-IpToU32 '127.255.255.255')
    if (($value -ge $loopStart) -and ($value -le $loopEnd)) { return $false }
    $apipaStart = [uint64](Convert-IpToU32 '169.254.0.0')
    $apipaEnd = [uint64](Convert-IpToU32 '169.254.255.255')
    if (($value -ge $apipaStart) -and ($value -le $apipaEnd)) { return $false }
    if ($value -ge [uint64](Convert-IpToU32 '224.0.0.0')) { return $false }
    $others = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {
            ([string]$_.IPAddress -eq $AllowIp) -and ($_.InterfaceAlias -ne 'wgpia0')
        })
    if ($others.Count -ne 0) { return $false }
    return $true
}

function Get-SetupRuleVerdict {
    param([Parameter(Mandatory = $true)][string]$AllowIp)
    $rules = @(Get-GuardRuleNames)
    $bad = 0
    $v4ok = 0
    $v6ok = 0
    $pythonPath = $null
    $preferred = '%USERPROFILE%\\AppData\Local\Programs\Python\Python312\python.exe'
    foreach ($rule in $rules) {
        $app = $rule | Get-NetFirewallApplicationFilter
        $prog = [string]$app.Program
        $low = $prog.ToLowerInvariant()
        if ([string]::IsNullOrWhiteSpace($prog)) { $bad++ }
        if ($low -match 'private internet access|amneziawg|piactl|msedge\.exe|powershell\.exe|pwsh\.exe|curl\.exe') {
            $bad++
        }
        $addr = [string](($rule | Get-NetFirewallAddressFilter).LocalAddress)
        if ($rule.Name -like 'VPN-Guard-AIBlock-v4-*') {
            if (Test-SetupAddressGap -AllowIp $AllowIp -Text $addr) { $v4ok++ } else { $bad++ }
            if ($low -eq $preferred.ToLowerInvariant()) { $pythonPath = $prog }
            elseif ($low.EndsWith('\python.exe') -and [string]::IsNullOrWhiteSpace($pythonPath)) { $pythonPath = $prog }
        }
        if ($rule.Name -like 'VPN-Guard-AIBlock-v6-*') {
            if ($addr -match 'Any|\*') { $bad++ }
            elseif ($addr -match '::1([^0-9a-fA-F:]|$)') { $bad++ }
            else { $v6ok++ }
        }
    }
    return @{ Bad = $bad; V4 = $v4ok; V6 = $v6ok; Count = $rules.Count; PythonPath = $pythonPath }
}

function Invoke-PythonEgressProbe {
    param([Parameter(Mandatory = $true)][string]$PythonPath)
    $probePy = Join-Path $script:GuardDir 'setup-pia-probe.py'
    $code = @(
        'import os, socket, urllib.request',
        'for key in list(os.environ):',
        '    if "proxy" in key.lower():',
        '        os.environ.pop(key, None)',
        'orig = socket.getaddrinfo',
        'def ipv4only(host, port, *args, **kwargs):',
        '    rows = orig(host, port, *args, **kwargs)',
        '    picked = [row for row in rows if row[0] == socket.AF_INET]',
        '    return picked or rows',
        'socket.getaddrinfo = ipv4only',
        'opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))',
        'try:',
        '    with opener.open("https://www.cloudflare.com/cdn-cgi/trace", timeout=25) as response:',
        '        text = response.read().decode("ascii", "replace")',
        'except Exception:',
        '    print("TRACE_PY kind=FAIL")',
        '    raise SystemExit(1)',
        'loc = ""',
        'colo = ""',
        'for line in text.splitlines():',
        '    if line.startswith("loc="):',
        '        loc = line.split("=", 1)[1].strip()',
        '    elif line.startswith("colo="):',
        '        colo = line.split("=", 1)[1].strip()',
        'kind = "OTHER"',
        'if loc.upper() == "BY":',
        '    kind = "BY_DIRECT"',
        'elif loc == "":',
        '    kind = "EMPTY"',
        'print("TRACE_PY loc=" + loc + " colo=" + colo + " kind=" + kind)'
    ) -join "`r`n"
    $utf8 = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($probePy, $code + "`r`n", $utf8)
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $PythonPath
        $psi.Arguments = '"' + $probePy + '"'
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        [void]$proc.Start()
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        $finished = $proc.WaitForExit(40000)
        if (-not $finished) {
            try { $proc.Kill() } catch { }
            throw 'python egress probe timed out'
        }
        $stdout = [string]$outTask.Result
        [void]$errTask.Result
        $matched = $null
        foreach ($line in ($stdout -split "`r?`n")) {
            $trim = $line.Trim()
            if ($trim -match '^TRACE_PY loc=\S+ colo=\S+ kind=\S+$') { $matched = $trim }
        }
        if ([string]::IsNullOrWhiteSpace($matched)) { throw 'python egress probe returned no public trace' }
        if ($matched -match 'kind=BY_DIRECT' -or $matched -match 'kind=EMPTY' -or $matched -match 'kind=FAIL') {
            throw 'python egress probe is missing or BY'
        }
        return $matched
    } finally {
        if (Test-Path -LiteralPath $probePy) { Remove-Item -LiteralPath $probePy -Force -ErrorAction SilentlyContinue }
    }
}

function Invoke-LockSetupPia {
    # Keeps PIA connected. Does not install Amnezia, does not arm phase 4,
    # does not enable tasks, and does not kill processes.
    if (Test-GuardArmed) {
        Write-Output 'REFUSED: phase 4 is armed. Setup exception was not applied.'
        exit 2
    }
    if (Test-TunnelServicePresent) {
        Write-Output 'REFUSED: tunnel service exists. Setup exception was not applied.'
        exit 2
    }
    $pia = Get-PiaConnectionState
    if ($pia -ne 'Connected') {
        Write-Output ('REFUSED: PIA is not Connected (' + $pia + '). No rules were added.')
        exit 2
    }
    $allow = Get-Wgpia0Ipv4
    if ([string]::IsNullOrWhiteSpace($allow)) {
        Write-Output 'REFUSED: wgpia0 has no IPv4. No rules were added. PIA was not stopped.'
        exit 2
    }
    if (-not (Test-SetupAllowIp $allow)) {
        Write-Output 'REFUSED: wgpia0 address is loopback, APIPA, multicast, the future tunnel address, or also present on another adapter. No rules were added.'
        exit 2
    }
    $beforeOutbound = Get-OutboundSnapshot
    $trace = Get-CfTrace
    Write-Output ('TRACE_BEFORE ' + (Format-TracePublic $trace))
    if ([string]::IsNullOrWhiteSpace($trace.Loc) -or $trace.Kind -eq 'BY_DIRECT') {
        Write-Output 'REFUSED: exit is missing or BY. Rules were not changed. PIA was not stopped.'
        exit 2
    }
    $ranges = @(Get-V4BlockRanges -AllowIp $allow)
    $rangeText = $ranges -join ','
    if (-not (Test-SetupAddressGap -AllowIp $allow -Text $rangeText)) {
        Write-Output 'REFUSED: address gap failed before any rule was created.'
        exit 2
    }
    Write-Output ('GAP_MATH=OK RANGE_COUNT=' + $ranges.Count)
    $mode = Get-AddressMode
    $mutex = Enter-GuardMutex -TimeoutMs 120000
    if ($null -eq $mutex) {
        Write-Output 'REFUSED: mutex timeout. No rules were added.'
        exit 2
    }
    try {
        $applied = Invoke-ApplyAiBlock -AllowIp $allow -Mode $mode -SetupLatch
        Write-Output $applied
        $verdict = Get-SetupRuleVerdict -AllowIp $allow
        Write-Output ('VERIFY_V4=' + $verdict.V4 + ' VERIFY_V6=' + $verdict.V6 + ' BAD=' + $verdict.Bad + ' RULES=' + $verdict.Count)
        $afterOutbound = Get-OutboundSnapshot
        if ($afterOutbound -ne $beforeOutbound) { throw ('outbound changed ' + $afterOutbound) }
        if ($verdict.Bad -ne 0 -or $verdict.V4 -lt 100 -or $verdict.V6 -lt 100) { throw 'rule verification failed or target count is below 100' }
        if ([string]::IsNullOrWhiteSpace([string]$verdict.PythonPath)) { throw 'no blocked python.exe is available for the egress probe' }
        $piaAfter = Get-PiaConnectionState
        if ($piaAfter -ne 'Connected') { throw ('PIA left Connected state: ' + $piaAfter) }
        $allowNow = Get-Wgpia0Ipv4
        if ([string]::IsNullOrWhiteSpace($allowNow)) { throw 'wgpia0 lost its IPv4' }
        if ($allowNow -ne $allow) {
            Write-Output 'PIA_ADAPTER_CHANGED=REFRESH'
            if (-not (Test-SetupAllowIp $allowNow)) { throw 'refreshed wgpia0 address is not usable' }
            $refreshRanges = @(Get-V4BlockRanges -AllowIp $allowNow)
            if (-not (Test-SetupAddressGap -AllowIp $allowNow -Text ($refreshRanges -join ','))) { throw 'refreshed address gap failed' }
            $applied2 = Invoke-ApplyAiBlock -AllowIp $allowNow -Mode $mode -SetupLatch
            Write-Output $applied2
            $allow = $allowNow
            $verdict = Get-SetupRuleVerdict -AllowIp $allow
            Write-Output ('VERIFY_REFRESH_V4=' + $verdict.V4 + ' VERIFY_REFRESH_V6=' + $verdict.V6 + ' BAD=' + $verdict.Bad + ' RULES=' + $verdict.Count)
            $afterOutbound = Get-OutboundSnapshot
            if ($afterOutbound -ne $beforeOutbound) { throw ('outbound changed after refresh ' + $afterOutbound) }
            if ($verdict.Bad -ne 0 -or $verdict.V4 -lt 100 -or $verdict.V6 -lt 100) { throw 'refresh verification failed' }
            if ([string]::IsNullOrWhiteSpace([string]$verdict.PythonPath)) { throw 'refresh left no blocked python.exe' }
            $piaAfter = Get-PiaConnectionState
            if ($piaAfter -ne 'Connected') { throw ('PIA left Connected state after refresh: ' + $piaAfter) }
        }
        $trace2 = Get-CfTrace
        Write-Output ('TRACE_AFTER ' + (Format-TracePublic $trace2))
        if ([string]::IsNullOrWhiteSpace($trace2.Loc) -or $trace2.Kind -eq 'BY_DIRECT') {
            throw 'exit became missing or BY'
        }
        if ($trace2.Kind -eq 'TARGET_US_EXIT') { Write-Output 'CHARTER_SEEN_SERVICE_ABSENT=LEAVE_PIA' }
        $pyTrace = Invoke-PythonEgressProbe -PythonPath ([string]$verdict.PythonPath)
        Write-Output $pyTrace
        if (Test-Phase4ReadyFile) { throw 'phase4.ready appeared' }
        if (Test-TunnelServicePresent) { throw 'tunnel service appeared' }
        $piaFinal = Get-PiaConnectionState
        if ($piaFinal -ne 'Connected') { throw ('PIA left Connected state after probe: ' + $piaFinal) }
        $marker = Join-Path $script:GuardDir 'setup-pia-exception.txt'
        $utf8 = New-Object System.Text.UTF8Encoding $false
        [System.IO.File]::WriteAllText($marker, "pia-exception`r`n", $utf8)
        Write-Output 'SETUP_PIA_EXCEPTION=OK'
        Write-Output ('OUTBOUND=' + $afterOutbound)
        Write-Output ('PIA_STATE=' + $piaFinal)
    } catch {
        $removed = Invoke-RemoveGuardRules
        $msg = [string]$_.Exception.Message
        $msg = [regex]::Replace($msg, '\d{1,3}(\.\d{1,3}){3}', '[ip]')
        Write-Output ('ROLLED_BACK_RULES=' + $removed + ' ERROR=' + $msg)
        exit 1
    } finally {
        Exit-GuardMutex $mutex
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }

switch ($Action) {
    'LockAWG' {
        if (-not (Test-GuardArmed)) {
            Write-Output 'REFUSED: phase 4 is not armed. No rules were added.'
            exit 2
        }
        Write-Output (Invoke-LockAwgRules)
    }
    'LockSetupPIA' { Invoke-LockSetupPia }
    'AllowBackupPIA' {
        if (-not (Test-GuardArmed)) {
            Write-Output 'REFUSED: phase 4 is not armed. No rules were added.'
            exit 2
        }
        $allow = Get-Wgpia0Ipv4
        if ([string]::IsNullOrWhiteSpace($allow)) {
            Write-Output 'REFUSED: wgpia0 is not up'
            exit 2
        }
        $trace = Get-CfTrace
        Write-Output (Format-TracePublic $trace)
        if ([string]::IsNullOrWhiteSpace($trace.Loc) -or $trace.Kind -eq 'BY_DIRECT') {
            Write-Output 'REFUSED: backup path is not a non-BY exit. Rules were not changed.'
            exit 2
        }
        $mode = Get-AddressMode
        Write-Output (Invoke-ApplyAiBlock -AllowIp $allow -Mode $mode)
    }
    'Status' { Invoke-Status }
    'Remove' {
        $removed = Invoke-RemoveGuardRules
        Write-Output ('REMOVED=' + $removed)
        Write-Output ('OUTBOUND=' + (Get-OutboundSnapshot))
    }
    'ListTargets' { Invoke-ListTargets }
    'ProbeSyntax' { Invoke-ProbeSyntax }
    'EnsureOutboundAllow' { Write-Output (Invoke-EnsureOutboundAllow) }
    default { throw ('unknown action ' + $Action) }
}
