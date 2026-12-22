# VPN-Guard v2.4 T-12: pre-launch independent IP probing sidecar.
#
# Purpose: verify the real public exit IP + Cloudflare locale BEFORE starting
# Claude Desktop / Claude Code, through the tunnel interface. If the tunnel
# dropped between the last vpn-watchdog cycle (~3 min) and the user clicking
# Claude, this sidecar returns a non-zero exit and the wrapper does not launch
# Claude at all. The watchdog remains the periodic sweep; this is the gate
# BEFORE the first byte of traffic.
#
# Threat model: paid Claude Pro/Max plan held by a US resident with a team in
# BY/RU. A tunnel drop + silent launch sends the request through the physical
# NIC, Anthropic observes a BY/RU/HK origin, and the Supported Regions Policy
# (effective 2026-11-12) classifies the account unsupported. Reinstatement
# is reported at ~89% rejected (vc.ru 2026).
#
# NOT sanctions evasion: this guard protects an already-paid consumer plan and
# a US residency. 15 CFR 746.8 covers hardware and licensed software exports;
# consumer SaaS use by a US person is not within that scope.
#
# Reuse model: this script does not call curl, does not implement its own
# bind-to-interface probe, and does not duplicate the UNBOUND / fallback logic
# that VPNGuard-Common.ps1 Get-CfTrace already implements (merged T-28 R005,
# commit 09ab4ae). PS 5.1 Invoke-WebRequest cannot bind to a specific NIC;
# the common helper's curl path solves that once.
#
# Read-only: no Set-*, Add-*, New-* against firewall / service / scheduled task
# surface. Only Add-Content to the log + Set-Content to the JSON report under
# $env:ProgramData\VPN-Guard. Runs non-admin.
#
# Modes:
#   Block   - default. Exits 2 on IP drift, 3 on tunnel down.
#   Warn    - always exits 0. Prints verdict.
#   Report  - always exits 0. JSON + log written, no stdout banner unless -Verbose.

#Requires -Version 5.1

[CmdletBinding()]
param(
    [ValidateSet('Block', 'Warn', 'Report')]
    [string]$Mode = 'Block',

    [string]$CommonModule = '',

    [string]$LogPath = '',

    [string]$JsonPath = '',

    [switch]$Quiet
)

# ----- Path resolution (never in param defaults; PS 5.1 quirk when launched
# via -File from certain contexts leaves $PSScriptRoot empty in defaults) ----

$ScriptDir = Split-Path -Parent -Path $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($ScriptDir)) { $ScriptDir = (Get-Location).Path }

$ProgramDataDir = [string]$env:ProgramData
if ([string]::IsNullOrWhiteSpace($ProgramDataDir)) { $ProgramDataDir = 'C:\ProgramData' }
if ((Test-Path -LiteralPath (Join-Path $ScriptDir 'config.psd1')) -or (Test-Path -LiteralPath (Join-Path $ScriptDir 'US-VPN-Guard-Common.ps1')) -or (Test-Path -LiteralPath (Join-Path $ScriptDir 'VPNGuard-Common.ps1'))) {
    $VpnGuardDir = $ScriptDir
} else {
    $VpnGuardDir = Join-Path $ProgramDataDir 'VPN-Guard'
}

if ([string]::IsNullOrWhiteSpace($CommonModule)) {
    $CommonModule = Join-Path $ScriptDir 'VPNGuard-Common.ps1'
}
if ([string]::IsNullOrWhiteSpace($LogPath)) {
    $LogPath = Join-Path $VpnGuardDir 'pre-launch-ip-guard.log'
}
if ([string]::IsNullOrWhiteSpace($JsonPath)) {
    $JsonPath = Join-Path $VpnGuardDir 'pre-launch-ip-guard.json'
}

# ----- Helpers -------------------------------------------------------------

function Ensure-ParentDirectory {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    $parent = Split-Path -Parent -Path $Path
    if ([string]::IsNullOrWhiteSpace($parent)) { return }
    if (-not (Test-Path -LiteralPath $parent)) {
        try {
            New-Item -ItemType Directory -Path $parent -Force | Out-Null
        } catch {
            # Write-Warning intentionally silent in Quiet / scheduled-task use.
        }
    }
}

function Get-IsoTimestampUtc {
    return (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
}

function Write-LogLine {
    param(
        [string]$Path,
        [string]$Verdict,
        [string]$Kind,
        [string]$Loc,
        [string]$Colo,
        [int]$Code
    )
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    $ts = Get-IsoTimestampUtc
    $line = "[$ts] verdict=$Verdict kind=$Kind loc=$Loc colo=$Colo exit_code=$Code"
    try {
        Ensure-ParentDirectory -Path $Path
        Add-Content -LiteralPath $Path -Value $line -Encoding UTF8 -ErrorAction Stop
    } catch {
        # Logging failure never masks the primary verdict. Caller already has
        # a stdout banner (unless -Quiet). Writing to $env:TEMP would widen the
        # attack surface for stale state and is intentionally not done.
    }
}

function Write-JsonReport {
    param(
        [string]$Path,
        [hashtable]$Payload
    )
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    try {
        Ensure-ParentDirectory -Path $Path
        $json = $Payload | ConvertTo-Json -Depth 6
        Set-Content -LiteralPath $Path -Value $json -Encoding UTF8 -ErrorAction Stop
    } catch {
        # Same policy as the log path: never mask the verdict.
    }
}

function Convert-Verdict-ToExitCode {
    param(
        [string]$Verdict,
        [string]$Mode
    )
    if ($Mode -eq 'Warn' -or $Mode -eq 'Report') { return 0 }
    switch -Regex ($Verdict) {
        '^PASS_'                         { return 0 }
        '^WARN_'                         { return 0 }
        '^FAIL_UNBOUND$'                 { return 3 }
        '^FAIL_UNREACHABLE$'             { return 3 }
        '^FAIL_PRECHECK_'                { return 3 }
        '^FAIL_BLOCKED_ORIGIN$'          { return 2 }
        '^FAIL_FALLBACK_EXIT_IP_'        { return 2 }
        default                          { return 2 }
    }
}

function Resolve-Verdict {
    param(
        [hashtable]$Trace,
        [string]$ExpectedExitIp
    )
    $kind = [string]$Trace.Kind
    $ip = [string]$Trace.Ip
    $hasExpectedIp = (-not [string]::IsNullOrWhiteSpace($ExpectedExitIp))

    switch ($kind) {
        'UNBOUND' {
            return 'FAIL_UNBOUND'
        }
        'ENDPOINT_UNREACHABLE' {
            return 'FAIL_UNREACHABLE'
        }
        'BLOCKED_ORIGIN' {
            return 'FAIL_BLOCKED_ORIGIN'
        }
        'TARGET_STATIC_EXIT' {
            return 'PASS_STATIC_EXIT'
        }
        'TARGET_LOC_EXIT' {
            # Helper returns TARGET_LOC_EXIT when loc matches ExpectedLoc but
            # ip did not match ExpectedExitIp (either empty or different).
            if ($hasExpectedIp) {
                return 'WARN_LOC_ONLY_EXPECTED_IP_MISMATCH'
            }
            return 'PASS_LOC_EXIT'
        }
        'FALLBACK_EXIT_IP' {
            if (-not $hasExpectedIp) {
                return 'FAIL_FALLBACK_EXIT_IP_NO_EXPECTED'
            }
            if ($ip -eq $ExpectedExitIp) {
                return 'WARN_FALLBACK_EXIT_IP'
            }
            return 'FAIL_FALLBACK_EXIT_IP_DRIFT'
        }
        'EMPTY' {
            return 'WARN_EMPTY_LOC'
        }
        'OTHER' {
            return 'WARN_EMPTY_LOC'
        }
        default {
            return 'WARN_EMPTY_LOC'
        }
    }
}

# ----- Main ----------------------------------------------------------------

$ts = Get-IsoTimestampUtc
$verdict = ''
$trace = @{ Loc = ''; Colo = ''; Kind = ''; Ip = '' }
$tunnelIp = ''
$expectedLoc = ''
$expectedExitIp = ''

# Dot-source VPNGuard-Common.ps1. On dot-source the helper also loads
# config.psd1 from either its own folder or $GuardDir. Fail-closed if the
# module file is missing.
if (-not (Test-Path -LiteralPath $CommonModule)) {
    $verdict = 'FAIL_PRECHECK_MODULE_NOT_FOUND'
} else {
    try {
        . $CommonModule
        $tunnelIp = [string]$script:TunnelIp
        $expectedLoc = [string]$script:ExpectedLoc
        $expectedExitIp = [string]$script:ExpectedExitIp
    } catch {
        $verdict = 'FAIL_PRECHECK_DOT_SOURCE_FAILED'
    }
}

# Validate the script state only if dot-source succeeded.
if ([string]::IsNullOrWhiteSpace($verdict)) {
    if ([string]::IsNullOrWhiteSpace($tunnelIp)) {
        $verdict = 'FAIL_PRECHECK_TUNNEL_IP_EMPTY'
    } elseif ($tunnelIp -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$') {
        $verdict = 'FAIL_PRECHECK_TUNNEL_IP_INVALID'
    } elseif ([string]::IsNullOrWhiteSpace($expectedLoc) -or $expectedLoc -notmatch '^[A-Z]{2}$') {
        $verdict = 'FAIL_PRECHECK_EXPECTED_LOC_INVALID'
    }
}

# Call Get-CfTrace only when the precheck held.
if ([string]::IsNullOrWhiteSpace($verdict)) {
    try {
        $trace = Get-CfTrace
    } catch {
        $verdict = 'FAIL_PRECHECK_TRACE_THREW'
    }
}

# Classify Kind into a sidecar verdict only if nothing failed upstream.
if ([string]::IsNullOrWhiteSpace($verdict)) {
    $verdict = Resolve-Verdict -Trace $trace -ExpectedExitIp $expectedExitIp
}

$exitCode = Convert-Verdict-ToExitCode -Verdict $verdict -Mode $Mode

$payload = [ordered]@{
    schema           = 'vpn-guard/pre-launch-ip-guard/v1'
    timestamp_utc    = $ts
    mode             = $Mode
    tunnel_ip        = $tunnelIp
    expected_exit_ip = $expectedExitIp
    expected_loc     = $expectedLoc
    trace_kind       = [string]$trace.Kind
    trace_loc        = [string]$trace.Loc
    trace_colo       = [string]$trace.Colo
    trace_exit_ip    = [string]$trace.Ip
    verdict          = $verdict
    exit_code        = $exitCode
}

Write-JsonReport -Path $JsonPath -Payload $payload
Write-LogLine -Path $LogPath -Verdict $verdict -Kind ([string]$trace.Kind) -Loc ([string]$trace.Loc) -Colo ([string]$trace.Colo) -Code $exitCode

# Stdout output: short human line unless -Quiet. -Verbose flag is handled by
# CmdletBinding automatically; when set, PowerShell prints Write-Verbose lines.
Write-Verbose ($payload | ConvertTo-Json -Depth 6)

if (-not $Quiet) {
    $pub = ('loc=' + [string]$trace.Loc + ' colo=' + [string]$trace.Colo + ' kind=' + [string]$trace.Kind)
    Write-Host "VPN-Guard pre-launch-ip-guard: verdict=$verdict mode=$Mode $pub exit=$exitCode"
}

exit $exitCode
