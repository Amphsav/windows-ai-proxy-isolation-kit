# VPN-Guard v2 firewall policy (config-driven).
# App-scoped Block rules only. DefaultOutboundAction ALWAYS stays Allow.
# Supports -Action LockTunnel (alias: LockAWG), AllowBackupPIA, LockSetupPIA, Status, Remove, ListTargets, ProbeSyntax, EnsureOutboundAllow.

param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('LockTunnel', 'LockAWG', 'AllowBackupPIA', 'LockSetupPIA', 'Status', 'Remove', 'ListTargets', 'ProbeSyntax', 'EnsureOutboundAllow')]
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
    $math = Test-GuardAddressMath -AllowIp $script:TunnelIp
    if (-not $math) { throw 'address math failed' }
    $before = Get-OutboundSnapshot
    $dummyDir = Join-Path $script:GuardDir 'probe'
    if (-not (Test-Path -LiteralPath $dummyDir)) {
        New-Item -ItemType Directory -Path $dummyDir -Force | Out-Null
    }
    $dummy = Join-Path $dummyDir 'vpn-guard-probe-dummy.exe'
    [System.IO.File]::WriteAllBytes($dummy, (New-Object byte[] 0))
    $mode = 'ranges'
    $lanProbeIp = if ($script:TunnelIp -eq '192.168.1.10') { '192.168.1.11' } else { '192.168.1.10' }
    try {
        Remove-ProbeRules
        $ranges = @(Get-V4BlockRanges -AllowIp $script:TunnelIp)
        try {
            New-NetFirewallRule -Name 'VPN-Guard-AIBlock-v4-probesyntax' -DisplayName 'VPN-Guard-AIBlock-v4-probesyntax' -Group 'VPN-Guard-AIBlock' -Direction Outbound -Action Block -Profile Any -Program $dummy -LocalAddress $ranges -Description 'probe-dummy' -Enabled True -ErrorAction Stop | Out-Null
            $text = Get-ProbeAddressText 'VPN-Guard-AIBlock-v4-probesyntax'
            if ([string]::IsNullOrWhiteSpace($text)) { throw 'range rule has empty LocalAddress' }
            if (Test-AddressTextCovers $text $script:TunnelIp) { throw 'range rule covers the tunnel IP' }
            if (Test-AddressTextCovers $text '127.0.0.1') { throw 'range rule covers loopback' }
            if (-not (Test-AddressTextCovers $text $lanProbeIp)) { throw 'range rule does not cover a LAN address' }
            Write-Output 'RANGE_SYNTAX=OK'
        } catch {
            Write-Output ('RANGE_SYNTAX=FALLBACK ' + $_.Exception.Message)
            $mode = 'cidr'
            Remove-ProbeRules
            $cidrs = @(Get-V4BlockCidrs -AllowIp $script:TunnelIp)
            New-NetFirewallRule -Name 'VPN-Guard-AIBlock-v4-probesyntax' -DisplayName 'VPN-Guard-AIBlock-v4-probesyntax' -Group 'VPN-Guard-AIBlock' -Direction Outbound -Action Block -Profile Any -Program $dummy -LocalAddress $cidrs -Description 'probe-dummy' -Enabled True -ErrorAction Stop | Out-Null
            $text = Get-ProbeAddressText 'VPN-Guard-AIBlock-v4-probesyntax'
            if (Test-AddressTextCovers $text $script:TunnelIp) { throw 'cidr rule covers the tunnel IP' }
            if (Test-AddressTextCovers $text '127.0.0.1') { throw 'cidr rule covers loopback' }
            if (-not (Test-AddressTextCovers $text $lanProbeIp)) { throw 'cidr rule does not cover a LAN address' }
            Write-Output 'CIDR_SYNTAX=OK'
        }
        Remove-ProbeRules
        New-NetFirewallRule -Name 'VPN-Guard-AIBlock-v6-probesyntax' -DisplayName 'VPN-Guard-AIBlock-v6-probesyntax' -Group 'VPN-Guard-AIBlock' -Direction Outbound -Action Block -Profile Any -Program $dummy -LocalAddress $script:V6BlockPrefixes -Description 'probe-dummy-v6' -Enabled True -ErrorAction Stop | Out-Null
        $v6 = Get-NetFirewallRule -Name 'VPN-Guard-AIBlock-v6-probesyntax' | Get-NetFirewallAddressFilter
        $v6Text = [string]$v6.LocalAddress
        if ($v6Text -match '::1([^0-9a-fA-F:]|$)') { throw 'v6 rule text contains ::1' }
        Write-Output 'V6_SYNTAX=OK'
        Write-Output 'MAPPED_V6_HOLE=CLOSED'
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
    $leftRules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'VPN-Guard-AIBlock-*-probesyntax' })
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
    Write-Output ('CONFIG_PATH=' + $(if ($script:ConfigPath) { $script:ConfigPath } else { '(defaults)' }))
    Write-Output ('TUNNEL_CLIENT=' + $script:ResolvedTunnelClient)
    Write-Output ('TUNNEL_SERVICE=' + $script:TunnelService)
    Write-Output ('TUNNEL_ADAPTER=' + $script:TunnelAdapter)
    Write-Output ('TUNNEL_IP=' + $script:TunnelIp)
    Write-Output ('EXPECTED_LOC=' + $script:ExpectedLoc)
    Write-Output ('ARMED=' + (Test-GuardArmed))
    Write-Output ('SERVICE_PRESENT=' + (Test-TunnelServicePresent))
    Write-Output ('PHASE4_READY=' + (Test-Phase4ReadyFile))
    Write-Output ('MANUAL_OFF=' + (Test-ManualOffFlag))
    Write-Output ('TUNNEL_IP_ASSIGNED=' + (Test-TunnelIpAssigned))
    Write-Output ('OUTBOUND=' + (Get-OutboundSnapshot))
    $rules = @(Get-GuardRuleNames)
    Write-Output ('GUARD_RULES=' + $rules.Count)
    $pia = 'ABSENT'
    if (Test-Path -LiteralPath $script:Piactl) {
        $pia = Get-PiaConnectionState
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
    try {
        [void]$proc.Start()
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        if (-not $proc.WaitForExit(10000)) {
            try { $proc.Kill() } catch { }
            try { [void]$proc.WaitForExit(2000) } catch { }
            return 'TIMEOUT'
        }
        $proc.WaitForExit()
        $text = ''
        try { $text = [string]$outTask.GetAwaiter().GetResult() } catch { $text = '' }
        try { $null = $errTask.GetAwaiter().GetResult() } catch { }
        return $text.Trim()
    } catch {
        return 'ERROR'
    } finally {
        try { $proc.Dispose() } catch { }
    }
}

function Test-SetupAddressGap {
    param([string]$AllowIp, [string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $false }
    if (Test-AddressTextCovers $Text $AllowIp) { return $false }
    if (Test-AddressTextCovers $Text '127.0.0.1') { return $false }
    if (Test-AddressTextCovers $Text '127.0.0.0') { return $false }
    if (-not (Test-AddressTextCovers $Text '8.8.8.8')) { return $false }
    $lanProbe = if ($AllowIp -eq '192.168.1.10') { '192.168.1.11' } else { '192.168.1.10' }
    if (-not (Test-AddressTextCovers $Text $lanProbe)) { return $false }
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
    foreach ($rule in $rules) {
        # T-38: skip destination-CIDR rules (VPN-Guard-Anthropic-CIDR-*) - they
        # intentionally have no -Program filter (second-layer defense for ALL programs
        # on physical NICs). LockSetupPIA's verdict only validates the primary per-exe
        # VPN-Guard-AIBlock rules; the CIDR rules are applied by Invoke-LockAwgRules
        # (post-arm path), not by Invoke-LockSetupPia (pre-cutover staging).
        if ([string]$rule.Name -like 'VPN-Guard-Anthropic-CIDR*') { continue }
        $app = $rule | Get-NetFirewallApplicationFilter
        $prog = [string]$app.Program
        $low = $prog.ToLowerInvariant()
        if ([string]::IsNullOrWhiteSpace($prog)) { $bad++ }
        if ($low -match 'private internet access|amneziawg|wireguard|piactl|msedge\.exe|powershell\.exe|pwsh\.exe|curl\.exe') {
            $bad++
        }
        $addr = [string](($rule | Get-NetFirewallAddressFilter).LocalAddress)
        if ($rule.Name -like 'VPN-Guard-AIBlock-v4-*') {
            if (Test-SetupAddressGap -AllowIp $AllowIp -Text $addr) { $v4ok++ } else { $bad++ }
            if ($low.EndsWith('\python.exe') -and [string]::IsNullOrWhiteSpace($pythonPath)) { $pythonPath = $prog }
        }
        if ($rule.Name -like 'VPN-Guard-AIBlock-v6-*') {
            if ($addr -match 'Any|\*') { $bad++ }
            elseif ($addr -match '::1([^0-9a-fA-F:]|$)') { $bad++ }
            else { $v6ok++ }
        }
    }
    return @{ Bad = $bad; V4 = $v4ok; V6 = $v6ok; Count = $rules.Count; PythonPath = $pythonPath }
}

function Test-ProbeBinaryTrusted {
    # T-33: refuse to execute a user-writable python.exe under admin/SYSTEM context.
    # Non-admin user placing a backdoored python.exe in %LOCALAPPDATA%\Programs\Python\*
    # or %USERPROFILE%\.local\bin would otherwise gain admin rights at the next LockSetupPIA
    # invocation. Only system-installed python or an Authenticode-signed binary from a known
    # interpreter publisher is allowed to run under elevated context.
    param([Parameter(Mandatory = $true)][string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $false }
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $resolved = (Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue).FullName
    if ([string]::IsNullOrWhiteSpace($resolved)) { return $false }
    $low = $resolved.ToLowerInvariant()
    # System-managed paths (implicit trust; Get-AiExeTargets excludes most of these but defense in depth).
    $systemPrefixes = @(
        ($env:WinDir + '\system32\').ToLowerInvariant(),
        ($env:WinDir + '\syswow64\').ToLowerInvariant(),
        ($env:ProgramFiles + '\python').ToLowerInvariant(),
        ((${env:ProgramFiles(x86)}) + '\python').ToLowerInvariant()
    )
    foreach ($prefix in $systemPrefixes) {
        if ([string]::IsNullOrWhiteSpace($prefix)) { continue }
        if ($low.StartsWith($prefix)) { return $true }
    }
    # Authenticode signature + trusted-publisher whitelist.
    $sig = $null
    try { $sig = Get-AuthenticodeSignature -LiteralPath $resolved -ErrorAction Stop } catch { return $false }
    if ($null -eq $sig -or $sig.Status -ne 'Valid') { return $false }
    $subject = [string]$sig.SignerCertificate.Subject
    if ([string]::IsNullOrWhiteSpace($subject)) { return $false }
    $trustedSigners = @(
        'Python Software Foundation',
        'Anaconda, Inc.',
        'Continuum Analytics, Inc.',
        'Microsoft Corporation'
    )
    foreach ($signer in $trustedSigners) {
        if ($subject -like ('*' + $signer + '*')) { return $true }
    }
    return $false
}

function Invoke-PythonEgressProbe {
    param([Parameter(Mandatory = $true)][string]$PythonPath)
    # T-33 LPE guard: never execute an unsigned or untrusted python.exe under elevated context.
    # Return a sentinel line instead of throwing so Invoke-LockSetupPia can continue without
    # the optional egress probe but still finish the rule-verdict path.
    if (-not (Test-ProbeBinaryTrusted -Path $PythonPath)) {
        return ('TRACE_PY_SKIPPED kind=UNTRUSTED path=' + $PythonPath)
    }
    $probePy = Join-Path $script:GuardDir 'setup-pia-probe.py'
    $blockedPy = ($script:BlockedCountries | ForEach-Object { '"' + $_ + '"' }) -join ','
    $code = @(
        'import os, socket, urllib.request',
        'BLOCKED = {' + $blockedPy + '}',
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
        '        loc = line.split("=", 1)[1].strip().upper()',
        '    elif line.startswith("colo="):',
        '        colo = line.split("=", 1)[1].strip().upper()',
        'kind = "OK_EXIT"',
        'if not loc:',
        '    kind = "EMPTY"',
        'elif loc in BLOCKED:',
        '    kind = "BLOCKED_ORIGIN"',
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
        if ($matched -match 'kind=BLOCKED_ORIGIN|kind=EMPTY|kind=FAIL') {
            throw 'python egress probe hit blocked origin or failed'
        }
        return $matched
    } finally {
        if (Test-Path -LiteralPath $probePy) { Remove-Item -LiteralPath $probePy -Force -ErrorAction SilentlyContinue }
    }
}

function Invoke-LockSetupPia {
    # Pre-cutover staging mode: keeps an existing PIA tunnel connected while locking AI to wgpia0.
    if (Test-GuardArmed) {
        Write-Output 'REFUSED: guard is already armed for primary tunnel.'
        exit 2
    }
    if (Test-TunnelServicePresent) {
        Write-Output 'REFUSED: primary tunnel service already exists.'
        exit 2
    }
    $pia = Get-PiaConnectionState
    if ($pia -ne 'Connected') {
        Write-Output ('REFUSED: PIA is not Connected (' + $pia + '). No rules were added.')
        exit 2
    }
    $allow = Get-Wgpia0Ipv4
    if ([string]::IsNullOrWhiteSpace($allow)) {
        Write-Output 'REFUSED: wgpia0 has no IPv4. No rules were added.'
        exit 2
    }
    if (-not (Test-SetupAllowIp $allow)) {
        Write-Output 'REFUSED: wgpia0 address is invalid or overlaps another adapter.'
        exit 2
    }
    $beforeOutbound = Get-OutboundSnapshot
    # T-28: probe must bind to the PIA wgpia0 interface, not to $script:TunnelIp (AWG hole).
    $trace = Get-CfTrace -BindIp $allow
    Write-Output ('TRACE_BEFORE ' + (Format-TracePublic $trace))
    if ((Test-LocBlocked $trace.Loc) -or ($trace.Kind -eq 'EMPTY')) {
        Write-Output 'REFUSED: exit is missing or in BlockedCountries. Rules were not changed.'
        exit 2
    }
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
        if ($verdict.Bad -ne 0 -or $verdict.V4 -lt 1 -or $verdict.V6 -lt 1) { throw 'rule verification failed' }
        if (-not [string]::IsNullOrWhiteSpace([string]$verdict.PythonPath)) {
            $pyTrace = Invoke-PythonEgressProbe -PythonPath ([string]$verdict.PythonPath)
            Write-Output $pyTrace
            if ($pyTrace -match '^TRACE_PY_SKIPPED') {
                Write-Output 'NOTE: python egress probe skipped - interpreter not in trusted signer whitelist (T-33 LPE guard). Rule verdict above still applies.'
            }
        }
        Write-Output 'SETUP_PIA_EXCEPTION=OK'
    } catch {
        $removed = Invoke-RemoveGuardRules
        $msg = [regex]::Replace([string]$_.Exception.Message, '\d{1,3}(\.\d{1,3}){3}', '[ip]')
        Write-Output ('ROLLED_BACK_RULES=' + $removed + ' ERROR=' + $msg)
        exit 1
    } finally {
        Exit-GuardMutex $mutex
    }
}

if ($MyInvocation.InvocationName -eq '.') { return }

switch ($Action) {
    'LockTunnel' {
        if (-not (Test-GuardArmed)) {
            Write-Output 'REFUSED: guard is not armed (run install.ps1 first so tunnel service and phase4.ready exist).'
            exit 2
        }
        $mutex = Enter-GuardMutex -TimeoutMs 120000
        if ($null -eq $mutex) {
            Write-Output 'REFUSED: mutex timeout.'
            exit 1
        }
        try {
            Write-Output (Invoke-LockAwgRules)
        } catch {
            Write-Output ('LOCK_TUNNEL_FAIL ' + $_.Exception.Message)
            exit 1
        } finally {
            Exit-GuardMutex $mutex
        }
    }
    'LockAWG' {
        if (-not (Test-GuardArmed)) {
            Write-Output 'REFUSED: guard is not armed (run install.ps1 first so tunnel service and phase4.ready exist).'
            exit 2
        }
        $mutex = Enter-GuardMutex -TimeoutMs 120000
        if ($null -eq $mutex) {
            Write-Output 'REFUSED: mutex timeout.'
            exit 1
        }
        try {
            Write-Output (Invoke-LockAwgRules)
        } catch {
            Write-Output ('LOCK_AWG_FAIL ' + $_.Exception.Message)
            exit 1
        } finally {
            Exit-GuardMutex $mutex
        }
    }
    'LockSetupPIA' { Invoke-LockSetupPia }
    'AllowBackupPIA' {
        if (-not (Test-GuardArmed)) {
            Write-Output 'REFUSED: guard is not armed.'
            exit 2
        }
        $allow = Get-Wgpia0Ipv4
        if ([string]::IsNullOrWhiteSpace($allow)) {
            Write-Output 'REFUSED: wgpia0 is not up'
            exit 2
        }
        # T-28: AllowBackupPIA probes the PIA tunnel, so bind to wgpia0 IP, not main TunnelIp.
        $trace = Get-CfTrace -BindIp $allow
        Write-Output (Format-TracePublic $trace)
        if ($trace.Loc -ne $script:ExpectedLoc) {
            Write-Output ('REFUSED: backup exit loc=' + $trace.Loc + ' does not match ExpectedLoc=' + $script:ExpectedLoc)
            exit 2
        }
        $mode = Get-AddressMode
        $mutex = Enter-GuardMutex -TimeoutMs 120000
        if ($null -eq $mutex) {
            Write-Output 'REFUSED: mutex timeout.'
            exit 1
        }
        try {
            $aiRes = Invoke-ApplyAiBlock -AllowIp $allow -Mode $mode
            $cidrRes = Invoke-ApplyAnthropicCidrBlock -AllowIp $allow
            Write-Output ($aiRes + ' ' + $cidrRes)
        } catch {
            Write-Output ('ALLOW_BACKUP_PIA_FAIL ' + $_.Exception.Message)
            exit 1
        } finally {
            Exit-GuardMutex $mutex
        }
    }
    'Status' { Invoke-Status }
    'Remove' {
        $mutex = Enter-GuardMutex -TimeoutMs 120000
        if ($null -eq $mutex) {
            Write-Output 'REFUSED: mutex timeout.'
            exit 1
        }
        try {
            $removed = Invoke-RemoveGuardRules
            Write-Output ('REMOVED=' + $removed)
            Write-Output ('OUTBOUND=' + (Get-OutboundSnapshot))
        } finally {
            Exit-GuardMutex $mutex
        }
    }
    'ListTargets' { Invoke-ListTargets }
    'ProbeSyntax' { Invoke-ProbeSyntax }
    'EnsureOutboundAllow' { Write-Output (Invoke-EnsureOutboundAllow) }
    default { throw ('unknown action ' + $Action) }
}
