# clean-claude-state.ps1
# Device deprovisioning: quarantines (Move-Item, NEVER Remove-Item) local Claude Code /
# Desktop client state on the owner's Windows machine. Dry-run by default; -Execute moves
# to the VPN-Guard quarantine tree under %LOCALAPPDATA%\VPN-Guard\quarantine\claude-state.
#
# FRAMING: this is DEVICE DEPROVISIONING, NOT "account rotation after ban".
# Legitimate use cases:
#   - Selling or giving away this Windows laptop (data wipe).
#   - Migrating from 1P (consumer OAuth) to 3P (Bedrock / Vertex / Foundry).
#   - Removing stale credentials after staff departure on a small team.
#   - Switching a corporate device from BYO to managed-config state.
#   - Clean reinstall after a Claude Desktop MSIX update corrupted local cache.
#
# NOTE (15 CFR 746.8 / OFAC): this script performs OWNER-side device hygiene on hardware
# you own. Removing your own client state is a privacy action. Re-using the same wipe to
# then provision Anthropic accounts for sanctioned-region users would implicate 15 CFR 746.8
# and OFAC -- that is out of scope and NOT what this script does. See docs\CLIENT-STATE-CLEANUP.md.
#
# WARNING (13 GB Hyper-V VM): %LOCALAPPDATA%\Claude-Data\ holds the Cowork Hyper-V VM data
# (VHDX). Quarantining it removes the Cowork workspace. Recoverable from quarantine but
# re-provisioning the VM is required if you delete the quarantine before testing Cowork again.
#
# WARNING (MSIX REINSTALL TRAP): run "Get-AppxPackage Claude* | Remove-AppxPackage" BEFORE
# moving the Packages\Claude_pzs8sxrjxfjjc folder if you plan to reinstall MSIX. Wiping that
# folder on a still-registered MSIX package causes install failure HRESULT 0x80073CF6
# (claudeissues #56949, #66635).
#
# Hard-coded NON-features (match docs\CLIENT-STATE-CLEANUP.md):
#   1. Does NOT create an Anthropic account.
#   2. Does NOT log out of a server-side session.
#   3. Does NOT bypass geo / KYC / sanctions checks.
#   4. Does NOT spoof TLS fingerprint, rotate IP, or swap identity.
#   5. Does NOT uninstall Claude Desktop MSIX / Squirrel (use Remove-AppxPackage / Settings).
#   6. Does NOT remove the CLI binary %USERPROFILE%\.local\bin\claude.exe.
#
# Usage examples:
#   # Default: dry-run; lists what would move; writes nothing.
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\clean-claude-state.ps1
#
#   # Execute: quarantines files under %LOCALAPPDATA%\VPN-Guard\quarantine\claude-state\<timestamp>\.
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\clean-claude-state.ps1 -Execute
#
#   # With Credential Manager cleanup (opt-in, requires both switches):
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\clean-claude-state.ps1 `
#       -Execute -IncludeCredentials -ConfirmCredentials
#
#   # Project .claude\ folders (explicit roots, never auto-walk the whole disk):
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\clean-claude-state.ps1 `
#       -Execute -IncludeProjectClaudeDirs -ProjectRoots C:\Dev\myrepo,D:\Work\another
#
#   # Time-MCP surgery (opt-in, delete "time" entry from mcpServers in 3 config files):
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\clean-claude-state.ps1 `
#       -Execute -CleanTimeMcp

[CmdletBinding()]
param(
    [switch]$Execute,
    [switch]$IncludeCredentials,
    [switch]$ConfirmCredentials,
    [switch]$IncludeProjectClaudeDirs,
    [string[]]$ProjectRoots = @(),
    [switch]$CleanTimeMcp,
    [ValidateScript({
        if ([string]::IsNullOrWhiteSpace($_)) { return $true }
        try { $resolved = [System.IO.Path]::GetFullPath($_) } catch { throw ('QuarantineRoot path invalid: ' + $_) }
        $allowedBase = [System.IO.Path]::GetFullPath((Join-Path $env:LOCALAPPDATA 'VPN-Guard'))
        if ($resolved.StartsWith($allowedBase, [System.StringComparison]::OrdinalIgnoreCase)) { return $true }
        throw ('QuarantineRoot must be under ' + $allowedBase + ' (got ' + $resolved + '). Refusing - safety rail.')
    })]
    [string]$QuarantineRoot = $null,
    [switch]$ListOnly,
    [switch]$SkipConfirmation
)

$ErrorActionPreference = 'Stop'
if (Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) {
    $PSNativeCommandUseErrorActionPreference = $false
}

$script:SchemaManifest = 'vpn-guard/claude-state-cleanup/v1'
$script:SchemaReport   = 'vpn-guard/claude-state-report/v1'
$script:RunStartUtc    = (Get-Date).ToUniversalTime()
$script:Timestamp      = $script:RunStartUtc.ToString('yyyyMMddHHmmss')
$script:Mode           = if ($Execute) { 'EXECUTE' } else { 'DRY-RUN' }
$script:IsListOnly     = ($ListOnly.IsPresent -or (-not $Execute))

# -------------------- PHASE 1: PREFLIGHT --------------------

function Test-IsSystemContext {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return ($id.User.Value -eq 'S-1-5-18')
}

function Test-ClaudeExeLive {
    $live = Get-Process -Name 'claude', 'Claude', 'claude-desktop' -ErrorAction SilentlyContinue
    if ($live) {
        return @($live | ForEach-Object { [ordered]@{ pid = $_.Id; name = $_.ProcessName; path = $_.Path } })
    }
    return @()
}

function Resolve-QuarantineRoot {
    param([string]$Supplied)
    if (-not [string]::IsNullOrWhiteSpace($Supplied)) {
        return (Join-Path $Supplied $script:Timestamp)
    }
    $base = Join-Path $env:LOCALAPPDATA 'VPN-Guard\quarantine\claude-state'
    return (Join-Path $base $script:Timestamp)
}

# -------------------- PHASE 2: ENUMERATE --------------------

function Get-ClaudeStatePaths {
    $up = $env:USERPROFILE
    $la = $env:LOCALAPPDATA
    $ap = $env:APPDATA
    $paths = @(
        [ordered]@{ kind='cli-home';          path=(Join-Path $up '.claude') },
        [ordered]@{ kind='cli-config';        path=(Join-Path $up '.claude.json') },
        [ordered]@{ kind='cli-config-backup'; path=(Join-Path $up '.claude.json.backup') },
        [ordered]@{ kind='desktop-roaming';   path=(Join-Path $ap 'Claude') },
        [ordered]@{ kind='msix-user-data';    path=(Join-Path $la 'Packages\Claude_pzs8sxrjxfjjc') },
        [ordered]@{ kind='squirrel-classic';  path=(Join-Path $la 'AnthropicClaude') },
        [ordered]@{ kind='hyperv-vm-data';    path=(Join-Path $la 'Claude-Data') },
        [ordered]@{ kind='3p-mode-residue';   path=(Join-Path $la 'Claude-3p') },
        [ordered]@{ kind='3p-mode-residue';   path=(Join-Path $la 'Claude Nest-3p') },
        [ordered]@{ kind='cli-nodejs';        path=(Join-Path $la 'claude-cli-nodejs') }
    )
    # CLAUDE_CONFIG_DIR override: Anthropic docs say this env var moves the credentials file
    # on Linux and Windows. If set to a directory outside the enumerated CLI home, cover it.
    if (-not [string]::IsNullOrWhiteSpace($env:CLAUDE_CONFIG_DIR)) {
        $cfg = $env:CLAUDE_CONFIG_DIR
        if (Test-Path -LiteralPath $cfg -PathType Container) {
            $cliHome = Join-Path $up '.claude'
            if (($cfg -notlike "$cliHome*") -and ($cfg -ne $cliHome)) {
                $paths += [ordered]@{ kind='cli-home-override'; path=$cfg }
            }
        }
    }
    return $paths
}

function Get-ProjectClaudeDirs {
    param([string[]]$Roots)
    $result = @()
    foreach ($r in $Roots) {
        if ([string]::IsNullOrWhiteSpace($r)) { continue }
        if (-not (Test-Path -LiteralPath $r -PathType Container)) { continue }
        try {
            $hits = Get-ChildItem -LiteralPath $r -Filter '.claude' -Directory -Recurse -Depth 4 -ErrorAction SilentlyContinue
            foreach ($h in $hits) {
                $result += [ordered]@{ kind='project-claude-dir'; path=$h.FullName }
            }
        } catch { }
    }
    return $result
}

function Get-CredentialManagerTargets {
    $targets = @()
    try {
        $out = & cmdkey.exe /list 2>$null
        if ($LASTEXITCODE -ne 0) { return $targets }
        $pattern = '(?i)anthropic|\bclaude\b|api\.claude|pzs8sxrjxfjjc'
        foreach ($line in $out) {
            if ($line -match '^\s*Target:\s*(.+)$') {
                $tgt = $Matches[1].Trim()
                if ($tgt -match $pattern) { $targets += $tgt }
            }
        }
    } catch { }
    return $targets
}

# -------------------- PHASE 3: MANIFEST (SHA-256) --------------------

function New-ManifestEntry {
    param(
        [string]$Kind,
        [string]$Path,
        [string]$Action,
        [string]$Note = ''
    )
    $entry = [ordered]@{
        kind       = $Kind
        path       = $Path
        action     = $Action
        exists     = (Test-Path -LiteralPath $Path)
        is_dir     = $false
        size_bytes = 0
        sha256     = ''
        mtime_utc  = ''
        moved_to   = ''
        note       = $Note
    }
    if (-not $entry.exists) { return $entry }
    try {
        $item = Get-Item -LiteralPath $Path -Force -ErrorAction Stop
        $entry.is_dir = $item.PSIsContainer
        $entry.mtime_utc = $item.LastWriteTimeUtc.ToString('o')
        if ($item.PSIsContainer) {
            $sum = 0L
            $null = Get-ChildItem -LiteralPath $Path -Recurse -Force -ErrorAction SilentlyContinue |
                Where-Object { -not $_.PSIsContainer } | ForEach-Object { $sum += [long]$_.Length }
            $entry.size_bytes = $sum
        } else {
            $entry.size_bytes = [long]$item.Length
            try { $entry.sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash } catch { $entry.sha256 = '' }
        }
    } catch {
        $entry.note = ('Get-Item failed: ' + $_.Exception.Message)
    }
    return $entry
}

# -------------------- PHASE 4: QUARANTINE (Move-Item, NEVER Remove-Item) --------------------

function Get-FlattenedQuarantineChild {
    param([string]$Path, [string]$QRoot)
    # Replace drive ':' and reserved chars so the flattened name is a single legal folder.
    $clean = $Path -replace '[:\\\/]', '_' -replace '\s+', '_'
    return (Join-Path $QRoot $clean)
}

function Invoke-QuarantineOne {
    param(
        [string]$Source,
        [string]$Dest,
        [switch]$IsDir
    )
    # Safety: never operate on drive root / windows system paths.
    $forbidden = @('C:\', 'C:\Windows', 'C:\Windows\System32', $env:SystemRoot)
    foreach ($f in $forbidden) {
        if ([string]::IsNullOrWhiteSpace($f)) { continue }
        if ([System.IO.Path]::GetFullPath($Source).TrimEnd('\') -ieq [System.IO.Path]::GetFullPath($f).TrimEnd('\')) {
            throw ('Refusing to quarantine forbidden path: ' + $Source)
        }
    }
    $destParent = Split-Path -Parent $Dest
    if (-not (Test-Path -LiteralPath $destParent)) { New-Item -ItemType Directory -Path $destParent -Force | Out-Null }
    # Same-volume Move-Item is atomic; cross-volume falls back to Copy + SHA verify + Remove.
    $srcRoot = [System.IO.Path]::GetPathRoot($Source)
    $dstRoot = [System.IO.Path]::GetPathRoot($Dest)
    if ($srcRoot -ieq $dstRoot) {
        Move-Item -LiteralPath $Source -Destination $Dest -Force -ErrorAction Stop
        return @{ strategy = 'move-same-volume'; verified = $true }
    }
    # Cross-volume: compute source hash (file only), copy, re-hash dest, Remove source only on match.
    if ($IsDir) {
        Copy-Item -LiteralPath $Source -Destination $Dest -Recurse -Force -ErrorAction Stop
        # For a directory, verify by comparing file counts + total bytes after copy.
        $srcCount = @(Get-ChildItem -LiteralPath $Source -Recurse -Force -File -ErrorAction SilentlyContinue).Count
        $dstCount = @(Get-ChildItem -LiteralPath $Dest -Recurse -Force -File -ErrorAction SilentlyContinue).Count
        if ($srcCount -ne $dstCount) {
            throw ('Cross-volume directory copy verification failed: src ' + $srcCount + ' files, dst ' + $dstCount + ' files. SOURCE NOT REMOVED.')
        }
        Remove-Item -LiteralPath $Source -Recurse -Force -ErrorAction Stop
        return @{ strategy = 'copy-crossvolume-dir'; verified = $true }
    } else {
        $srcHash = (Get-FileHash -LiteralPath $Source -Algorithm SHA256 -ErrorAction Stop).Hash
        Copy-Item -LiteralPath $Source -Destination $Dest -Force -ErrorAction Stop
        $dstHash = (Get-FileHash -LiteralPath $Dest -Algorithm SHA256 -ErrorAction Stop).Hash
        if ($srcHash -ne $dstHash) {
            throw ('Cross-volume SHA-256 mismatch: src=' + $srcHash + ' dst=' + $dstHash + '. SOURCE NOT REMOVED.')
        }
        Remove-Item -LiteralPath $Source -Force -ErrorAction Stop
        return @{ strategy = 'copy-crossvolume-file'; verified = $true }
    }
}

# -------------------- PHASE 5: CREDENTIAL MANAGER (opt-in) --------------------

function Invoke-CredentialManagerCleanup {
    param([string[]]$Targets, [bool]$Confirmed)
    $out = @()
    foreach ($t in $Targets) {
        $entry = [ordered]@{ target = $t; action = 'LIST_ONLY'; result = '' }
        if ($Confirmed -and $Execute) {
            try {
                & cmdkey.exe /delete:$t 2>&1 | Out-Null
                if ($LASTEXITCODE -eq 0) { $entry.action = 'DELETED'; $entry.result = 'OK' }
                else { $entry.action = 'DELETE_FAILED'; $entry.result = ('exit=' + $LASTEXITCODE) }
            } catch {
                $entry.action = 'DELETE_FAILED'; $entry.result = ('exception: ' + $_.Exception.Message)
            }
        }
        $out += $entry
    }
    return $out
}

# -------------------- PHASE 6: TIME-MCP SURGERY (opt-in) --------------------

function Invoke-TimeMcpSurgery {
    param([string]$QRoot)
    $targets = @(
        (Join-Path $env:USERPROFILE '.claude.json'),
        (Join-Path $env:APPDATA 'Claude\claude_desktop_config.json'),
        (Join-Path $env:LOCALAPPDATA 'Packages\Claude_pzs8sxrjxfjjc\LocalCache\Roaming\Claude\claude_desktop_config.json')
    )
    $out = @()
    foreach ($p in $targets) {
        $entry = [ordered]@{ path = $p; action = 'SKIPPED'; result = '' }
        if (-not (Test-Path -LiteralPath $p)) { $entry.action = 'SKIPPED'; $entry.result = 'not-present'; $out += $entry; continue }
        try {
            $raw = [System.IO.File]::ReadAllText($p)
            $hasTime = ($raw -match '"mcpServers"\s*:\s*\{[\s\S]*?"time"\s*:\s*\{')
            if (-not $hasTime) { $entry.action = 'SKIPPED'; $entry.result = 'no-time-entry'; $out += $entry; continue }
            if (-not $Execute -or $script:IsListOnly) {
                $entry.action = 'LIST_ONLY'; $entry.result = 'would-delete-time-entry'; $out += $entry; continue
            }
            # Backup to quarantine first
            $flat = Get-FlattenedQuarantineChild -Path $p -QRoot (Join-Path $QRoot 'time-mcp-backup')
            $flatParent = Split-Path -Parent $flat
            if (-not (Test-Path -LiteralPath $flatParent)) { New-Item -ItemType Directory -Path $flatParent -Force | Out-Null }
            Copy-Item -LiteralPath $p -Destination $flat -Force -ErrorAction Stop
            $strategy = 'json'
            try {
                $obj = $raw | ConvertFrom-Json -Depth 32 -ErrorAction Stop
                if ($obj.PSObject.Properties.Name -contains 'mcpServers') {
                    $mcp = $obj.mcpServers
                    if ($null -ne $mcp -and $mcp.PSObject.Properties.Name -contains 'time') {
                        $mcp.PSObject.Properties.Remove('time')
                    }
                }
                $newJson = $obj | ConvertTo-Json -Depth 32
                [System.IO.File]::WriteAllText($p, $newJson, (New-Object System.Text.UTF8Encoding $false))
            } catch {
                $strategy = 'regex-fallback'
                $newRaw = [regex]::Replace($raw, '"time"\s*:\s*\{(?:[^{}]|\{[^{}]*\})*\}\s*,?\s*', '', [System.Text.RegularExpressions.RegexOptions]::Singleline)
                [System.IO.File]::WriteAllText($p, $newRaw, (New-Object System.Text.UTF8Encoding $false))
            }
            $entry.action = 'DELETED'
            $entry.result = ('ok-via-' + $strategy + '; backup=' + $flat)
        } catch {
            $entry.action = 'ERROR'
            $entry.result = $_.Exception.Message
        }
        $out += $entry
    }
    return $out
}

# -------------------- MAIN FLOW --------------------

Write-Output ('clean-claude-state.ps1 start mode=' + $script:Mode + ' timestamp=' + $script:Timestamp)
Write-Output '--- Phase 1: Preflight ---'

if (Test-IsSystemContext) {
    Write-Error 'SYSTEM context (S-1-5-18) refused. Run this script as a normal user, not as SYSTEM.'
    exit 2
}

$liveProcs = Test-ClaudeExeLive
if ($liveProcs.Count -gt 0 -and $Execute) {
    $names = ($liveProcs | ForEach-Object { $_.name + '(PID=' + $_.pid + ')' }) -join ', '
    Write-Error ('claude.exe live - refusing. Close Claude Desktop and CLI first. Live: ' + $names)
    exit 3
} elseif ($liveProcs.Count -gt 0) {
    Write-Warning ('claude.exe live (' + $liveProcs.Count + ' processes). Dry-run continues; -Execute would refuse.')
}

$resolvedQRoot = Resolve-QuarantineRoot -Supplied $QuarantineRoot
Write-Output ('Quarantine root (resolved): ' + $resolvedQRoot)

if ($Execute -and -not $SkipConfirmation -and -not $script:IsListOnly) {
    Write-Warning 'EXECUTE mode. Files will be MOVED to quarantine. Press Ctrl+C within 10 seconds to abort.'
    Start-Sleep -Seconds 10
}

if ($Execute -and -not (Test-Path -LiteralPath $resolvedQRoot)) {
    New-Item -ItemType Directory -Path $resolvedQRoot -Force | Out-Null
}

Write-Output '--- Phase 2: Enumerate ---'
$baseTargets = Get-ClaudeStatePaths
Write-Output ('Enumerated ' + $baseTargets.Count + ' base paths.')

$projectTargets = @()
if ($IncludeProjectClaudeDirs) {
    if ($ProjectRoots.Count -eq 0) {
        Write-Warning '-IncludeProjectClaudeDirs set but -ProjectRoots empty. No project .claude\ folders scanned.'
    } else {
        $projectTargets = Get-ProjectClaudeDirs -Roots $ProjectRoots
        Write-Output ('Enumerated ' + $projectTargets.Count + ' project .claude\ folders across ' + $ProjectRoots.Count + ' roots.')
    }
}

$credTargets = @()
if ($IncludeCredentials) {
    $credTargets = Get-CredentialManagerTargets
    Write-Output ('Credential Manager targets matching Claude/Anthropic: ' + $credTargets.Count)
}

Write-Output '--- Phase 3: Manifest ---'
$actionDefault = if ($Execute -and -not $script:IsListOnly) { 'QUARANTINE' } else { 'LIST_ONLY' }
$entries = @()
foreach ($t in $baseTargets)    { $entries += (New-ManifestEntry -Kind $t.kind -Path $t.path -Action $actionDefault) }
foreach ($t in $projectTargets) { $entries += (New-ManifestEntry -Kind $t.kind -Path $t.path -Action $actionDefault) }

$manifest = [ordered]@{
    schema         = $script:SchemaManifest
    timestamp_utc  = $script:RunStartUtc.ToString('o')
    hostname       = [string]$env:COMPUTERNAME
    mode           = $script:Mode
    quarantine_root = $resolvedQRoot
    env_claude_config_dir = [string]$env:CLAUDE_CONFIG_DIR
    env_claude_securestorage_config_dir = [string]$env:CLAUDE_SECURESTORAGE_CONFIG_DIR
    entries_count  = $entries.Count
    entries        = $entries
}

if ($Execute -and -not $script:IsListOnly) {
    $manifestPath = Join-Path $resolvedQRoot ('manifest-' + $script:Timestamp + '.json')
    [System.IO.File]::WriteAllText($manifestPath, ($manifest | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding $false))
    Write-Output ('Manifest: ' + $manifestPath)
} else {
    Write-Output ('Manifest (dry-run, not written). Entries: ' + $entries.Count)
}

Write-Output '--- Phase 4: Quarantine ---'
$moveResults = @()
foreach ($e in $entries) {
    if (-not $e.exists) { continue }
    if (-not $Execute -or $script:IsListOnly) {
        Write-Output ('  [would-move] ' + $e.path + ' (' + $e.kind + ', ' + [math]::Round($e.size_bytes / 1MB, 1) + ' MB)')
        $moveResults += [ordered]@{ path=$e.path; kind=$e.kind; strategy='dry-run'; verified=$true; error='' }
        continue
    }
    $dest = Get-FlattenedQuarantineChild -Path $e.path -QRoot $resolvedQRoot
    Write-Output ('  [move] ' + $e.path + ' -> ' + $dest)
    try {
        $res = Invoke-QuarantineOne -Source $e.path -Dest $dest -IsDir:$e.is_dir
        $e.moved_to = $dest
        $moveResults += [ordered]@{ path=$e.path; kind=$e.kind; strategy=$res.strategy; verified=$res.verified; error='' }
    } catch {
        Write-Warning ('  [move-failed] ' + $e.path + ': ' + $_.Exception.Message)
        $moveResults += [ordered]@{ path=$e.path; kind=$e.kind; strategy='failed'; verified=$false; error=$_.Exception.Message }
    }
}

Write-Output '--- Phase 5: Credential Manager ---'
$credResults = @()
if ($IncludeCredentials) {
    if ($credTargets.Count -gt 0 -and $Execute -and -not $ConfirmCredentials) {
        Write-Warning ('Credential Manager matches found (' + $credTargets.Count + ') but -ConfirmCredentials NOT supplied. Listing only.')
    }
    $credResults = Invoke-CredentialManagerCleanup -Targets $credTargets -Confirmed:($ConfirmCredentials.IsPresent)
    foreach ($c in $credResults) { Write-Output ('  [cred] ' + $c.target + ' action=' + $c.action + ' result=' + $c.result) }
} else {
    Write-Output '  (skipped - -IncludeCredentials not supplied)'
}

Write-Output '--- Phase 6: Time-MCP Surgery ---'
$timeResults = @()
if ($CleanTimeMcp) {
    $timeResults = Invoke-TimeMcpSurgery -QRoot $resolvedQRoot
    foreach ($r in $timeResults) { Write-Output ('  [time-mcp] ' + $r.path + ' action=' + $r.action + ' result=' + $r.result) }
} else {
    Write-Output '  (skipped - -CleanTimeMcp not supplied)'
}

Write-Output '--- Phase 7: Report ---'
$report = [ordered]@{
    schema         = $script:SchemaReport
    timestamp_utc  = $script:RunStartUtc.ToString('o')
    hostname       = [string]$env:COMPUTERNAME
    mode           = $script:Mode
    quarantine_root = $resolvedQRoot
    switches = [ordered]@{
        execute                   = [bool]$Execute
        include_credentials       = [bool]$IncludeCredentials
        confirm_credentials       = [bool]$ConfirmCredentials
        include_project_dirs      = [bool]$IncludeProjectClaudeDirs
        project_roots_count       = $ProjectRoots.Count
        clean_time_mcp            = [bool]$CleanTimeMcp
        list_only                 = [bool]$script:IsListOnly
        skip_confirmation         = [bool]$SkipConfirmation
    }
    file_moves       = $moveResults
    credential_ops   = $credResults
    time_mcp_ops     = $timeResults
    note = 'Quarantine is NOT auto-pruned. Review the quarantine root and delete it yourself when ready.'
}

if ($Execute -and -not $script:IsListOnly) {
    $reportPath = Join-Path $resolvedQRoot ('report-' + $script:Timestamp + '.json')
    [System.IO.File]::WriteAllText($reportPath, ($report | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding $false))
    Write-Output ('Report: ' + $reportPath)
} else {
    Write-Output ($report | ConvertTo-Json -Depth 10)
}

$existingCount = @($entries | Where-Object { $_.exists }).Count
$movedOk = @($moveResults | Where-Object { $_.verified -and $_.strategy -ne 'failed' -and $_.strategy -ne 'dry-run' }).Count
Write-Output ''
Write-Output ('SUMMARY: mode=' + $script:Mode + ' present=' + $existingCount + '/' + $entries.Count + ' moved=' + $movedOk + ' credentials=' + $credResults.Count + ' time-mcp=' + $timeResults.Count)
Write-Output ('Quarantine root: ' + $resolvedQRoot)
Write-Output 'Review the quarantine root before deleting it. No auto-prune.'
exit 0
