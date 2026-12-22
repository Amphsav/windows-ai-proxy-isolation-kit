# verify-installer-integrity.ps1
# Post-install Authenticode validation of Claude Desktop binaries (claude.exe).
# Supply-chain diagnostic; read-only, does not require Admin. T-13 + T-44.
#
# Context: after the Cursor Marketplace incident (2026-10-29, `Anthropic.claude-code`
# 2.1.312/2.1.313 trojan published 02:27-13:35 PT with an SSH backdoor and a Fireworks
# AI credential exfiltration payload), users need a way to verify that any claude.exe
# sitting on disk is the genuine Anthropic build, not a repackaged tamper.
#
# Approach: enumerate every plausible claude.exe location (MSIX package, classic
# per-user Squirrel install under %LOCALAPPDATA%\AnthropicClaude, Program Files),
# call Get-AuthenticodeSignature on each, require Status=Valid AND
# SignerCertificate.Subject matches "Anthropic" (case-insensitive substring).
# Also records SHA256 for auditability. Verdict and per-binary details go to JSON.
#
# Not in scope: signing the kit's own PowerShell scripts (separate T-44 track);
# verifying the MSIX package-level AppxSignature.p7x (only individual exes here);
# on-line hash comparison against an Anthropic-published digest list.

[CmdletBinding()]
param(
    [string]$ReportPath = '',
    [string[]]$AdditionalTargets = @(),
    [switch]$StrictMode
)

$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($ReportPath)) {
    if ($PSScriptRoot -and ((Test-Path -LiteralPath (Join-Path $PSScriptRoot 'config.psd1')) -or (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'US-VPN-Guard-Common.ps1')) -or (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'VPNGuard-Common.ps1')))) {
        $ReportPath = Join-Path $PSScriptRoot 'integrity-report.json'
    } else {
        $ReportPath = Join-Path $env:ProgramData 'VPN-Guard\integrity-report.json'
    }
}

function Get-ClaudeBinaryCandidates {
    $found = New-Object System.Collections.Generic.List[string]
    $seen  = @{}
    $roots = @(
        (Join-Path $env:LOCALAPPDATA 'AnthropicClaude'),
        (Join-Path $env:LOCALAPPDATA 'Anthropic'),
        (Join-Path $env:APPDATA      'Anthropic'),
        (Join-Path $env:LOCALAPPDATA 'Packages'),
        (Join-Path $env:ProgramFiles 'WindowsApps'),
        (Join-Path $env:ProgramFiles 'Anthropic'),
        (Join-Path ${env:ProgramFiles(x86)} 'Anthropic')
    )
    foreach ($root in $roots) {
        if ([string]::IsNullOrWhiteSpace($root)) { continue }
        if (-not (Test-Path -LiteralPath $root -PathType Container)) { continue }
        try {
            $hits = Get-ChildItem -LiteralPath $root -Filter 'claude.exe' -Recurse -Depth 6 -ErrorAction SilentlyContinue -Force
        } catch {
            continue
        }
        foreach ($h in $hits) {
            if ($null -eq $h -or $h.PSIsContainer) { continue }
            $full = $h.FullName
            $key  = $full.ToLowerInvariant()
            if ($seen.ContainsKey($key)) { continue }
            # Reject anything that is clearly not a Claude Desktop build (defensive).
            if ($key -match '\\windows\\system32\\|\\syswow64\\|\\node_modules\\|\\site-packages\\') { continue }
            $seen[$key] = $true
            $found.Add($full) | Out-Null
        }
    }
    foreach ($extra in $AdditionalTargets) {
        if ([string]::IsNullOrWhiteSpace($extra)) { continue }
        if (-not (Test-Path -LiteralPath $extra -PathType Leaf)) { continue }
        $key = $extra.ToLowerInvariant()
        if ($seen.ContainsKey($key)) { continue }
        $seen[$key] = $true
        $found.Add($extra) | Out-Null
    }
    return $found
}

function Get-AuthenticodeVerdict {
    param([string]$Path)
    $entry = [ordered]@{
        path            = $Path
        status          = 'UNKNOWN'
        authenticode    = ''
        signer_subject  = ''
        signer_issuer   = ''
        thumbprint      = ''
        not_before      = ''
        not_after       = ''
        sha256          = ''
        note            = ''
    }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
    } catch {
        $entry.status = 'SKIPPED_ERROR'
        $entry.note   = ('Get-AuthenticodeSignature exception: ' + $_.Exception.Message)
        return $entry
    }
    $entry.authenticode = [string]$sig.Status
    if ($null -ne $sig.SignerCertificate) {
        $entry.signer_subject = [string]$sig.SignerCertificate.Subject
        $entry.signer_issuer  = [string]$sig.SignerCertificate.Issuer
        $entry.thumbprint     = [string]$sig.SignerCertificate.Thumbprint
        $entry.not_before     = $sig.SignerCertificate.NotBefore.ToUniversalTime().ToString('o')
        $entry.not_after      = $sig.SignerCertificate.NotAfter.ToUniversalTime().ToString('o')
    }
    try {
        $entry.sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash
    } catch {
        $entry.sha256 = ''
    }
    switch ([string]$sig.Status) {
        'Valid' {
            if ($entry.signer_subject -imatch 'Anthropic') {
                $entry.status = 'OK_SIGNED_BY_ANTHROPIC'
            } else {
                $entry.status = 'WARN_SIGNED_OTHER'
                $entry.note   = 'Valid signature but signer is not Anthropic  -  review subject.'
            }
        }
        'NotSigned'       { $entry.status = 'FAIL_UNSIGNED'; $entry.note = 'Binary carries no Authenticode signature.' }
        'HashMismatch'    { $entry.status = 'FAIL_INVALID';  $entry.note = 'Signature hash mismatch  -  binary tampered after signing.' }
        'NotTrusted'      { $entry.status = 'FAIL_INVALID';  $entry.note = 'Signer certificate chain not trusted by this machine.' }
        'UnknownError'    { $entry.status = 'FAIL_INVALID';  $entry.note = 'Unknown signature verification error.' }
        'Incompatible'    { $entry.status = 'FAIL_INVALID';  $entry.note = 'File format does not support Authenticode.' }
        'NotSupportedFileFormat' { $entry.status = 'FAIL_INVALID'; $entry.note = 'File format not supported for Authenticode.' }
        default           { $entry.status = 'FAIL_INVALID';  $entry.note = ('Unexpected Authenticode status: ' + $sig.Status) }
    }
    return $entry
}

$binaries = @(Get-ClaudeBinaryCandidates)
$results  = New-Object System.Collections.Generic.List[object]
foreach ($bin in $binaries) {
    $results.Add((Get-AuthenticodeVerdict -Path $bin)) | Out-Null
}

if ($results.Count -eq 0) {
    $verdict = 'SKIPPED_NO_BINARIES'
} else {
    $okCount   = @($results | Where-Object { $_.status -eq 'OK_SIGNED_BY_ANTHROPIC' }).Count
    $failCount = @($results | Where-Object { $_.status -like 'FAIL_*' }).Count
    $warnCount = @($results | Where-Object { $_.status -like 'WARN_*' }).Count
    if ($failCount -gt 0) {
        $verdict = 'FAIL'
    } elseif ($okCount -eq $results.Count) {
        $verdict = 'PASS_ALL_SIGNED'
    } elseif ($StrictMode -and $warnCount -gt 0) {
        $verdict = 'FAIL'
    } else {
        $verdict = 'WARN'
    }
}

$report = [ordered]@{
    schema                = 'vpn-guard/integrity-report/v1'
    timestamp_utc         = (Get-Date).ToUniversalTime().ToString('o')
    hostname              = [string]$env:COMPUTERNAME
    strict_mode           = [bool]$StrictMode
    expected_signer_match = 'Anthropic'
    verdict               = $verdict
    binaries_count        = $results.Count
    binaries              = $results
}

$reportDir = Split-Path -Parent $ReportPath
if (-not [string]::IsNullOrWhiteSpace($reportDir) -and -not (Test-Path -LiteralPath $reportDir -PathType Container)) {
    New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
}
$json = $report | ConvertTo-Json -Depth 5
[System.IO.File]::WriteAllText($ReportPath, $json + "`r`n", (New-Object System.Text.UTF8Encoding $false))
Write-Output $json
Write-Output ('REPORT_SAVED: ' + $ReportPath)

switch ($verdict) {
    'PASS_ALL_SIGNED'    { exit 0 }
    'SKIPPED_NO_BINARIES'{ exit 0 }
    'WARN'               { exit 0 }
    'FAIL'               { exit 1 }
    default              { exit 1 }
}
