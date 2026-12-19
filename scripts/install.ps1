# VPN-Guard v2 Turnkey Installer (Variant B — Non-Bricking App-Scoped Kill Switch)
# Takes ANY WireGuard or AmneziaWG .conf file and safely configures:
#   1. Admin-protected C:\ProgramData\VPN-Guard\ with locked .conf ACL (SYSTEM + Administrators only)
#   2. Generated config.psd1 (TunnelClient, TunnelAdapter, TunnelIp, ExpectedLoc, etc.)
#   3. Windows tunnel service (AmneziaWG 3.x or official WireGuard) + sc failure auto-restart
#   4. Live exit country verification via https://www.cloudflare.com/cdn-cgi/trace (--noproxy * -4)
#   5. phase4.ready latch (created ONLY after live exit matches ExpectedLoc!)
#   6. Firewall ProbeSyntax + App-Scoped LockTunnel rules (DefaultOutboundAction STAYS Allow!)
#   7. Scheduled tasks (Boot, Watchdog, SleepKill — NO firewall EventID 2071/2073 triggers)
#   8. Safe Desktop shortcuts (pointing to Admin-protected C:\ProgramData\VPN-Guard\*.cmd — zero EoP)
#
# Usage (Run PowerShell as Administrator):
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\install.ps1 `
#       -ConfPath "C:\path\to\your-vpn.conf" -ExpectedLoc US -TunnelName wg-ai
#
# Add -DryRun to validate your .conf and preview every step without changing Windows!

param(
    # T-39: fail-fast at param binding on a missing/typo'd .conf path. The body already
    # calls Test-Path at ~line 60, but by then the Admin check has already run and the
    # script has partially initialized; moving the check to [ValidateScript] exits
    # cleanly during binding with a message naming the parameter, before any side effect.
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [ValidateScript({ Test-Path -LiteralPath $_ -PathType Leaf })]
    [string]$ConfPath,

    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[A-Za-z]{2}$')]
    [string]$ExpectedLoc,

    [ValidatePattern('^[A-Za-z0-9_-]{2,24}$')]
    [string]$TunnelName = 'wg-ai',

    # T-07: 'SingBox' added for DPI-resistant VLESS+REALITY/TCP transport via sing-box 1.14+.
    # When SingBox is selected the script expects the user to have pre-registered the Windows
    # service with `sing-box service install` (see docs/VLESS-REALITY-TRANSPORT-RECIPE.md);
    # the .conf argument then becomes a stub supplying TunnelIp / [Peer] for WFP binding only,
    # since sing-box manages the TUN adapter via its own config.json.
    [ValidateSet('Auto', 'AmneziaWG', 'WireGuard', 'SingBox')]
    [string]$TunnelClient = 'Auto',

    # T-39: block path characters that corrupt downstream Copy-Item/icacls quoting and
    # Test-Path wildcard expansion. R004 added a -replace quote escape for config.psd1;
    # this validator rejects the input *before* it ever reaches the psd1 literal, so a
    # path like "C:\My'Dir" or "C:\dir*foo" fails during binding rather than silently
    # mangling later step 3 (icacls) or step 7 (dot-source of VPNGuard-Common.ps1).
    [ValidatePattern('^[^''|<>*?]+$')]
    [string]$GuardDir = 'C:\ProgramData\VPN-Guard',

    # T-39: empty is the documented default (user skips static-IP pinning). A non-empty
    # value MUST be dotted-decimal IPv4 - [IPAddress]::TryParse alone accepts partial
    # forms like '192.168.1' (reads as 192.168.0.1), which would silently disagree with
    # the Cloudflare trace in watchdog comparisons. We require 4 dotted octets AND a
    # successful TryParse (TryParse catches 256+ out-of-range octets that regex allows).
    [ValidateScript({
        if ([string]::IsNullOrEmpty($_)) { return $true }
        if ($_ -notmatch '^(\d{1,3}\.){3}\d{1,3}$') { return $false }
        $parsed = $null
        [System.Net.IPAddress]::TryParse($_, [ref]$parsed)
    })]
    [string]$ExpectedExitIp = '',

    [switch]$SkipTasks,
    [switch]$SkipShortcuts,
    [switch]$DryRun,

    # T-54: run clean-claude-state.ps1 -Execute -SkipConfirmation BEFORE the install starts.
    # Intended for clean reinstall after a broken MSIX update, device deprovisioning, or
    # 1P -> 3P migration. Prompts (Y/N) to unregister Claude MSIX FIRST to avoid the
    # HRESULT 0x80073CF6 wedged-package trap (claudeissues #56949, #66635, #73505, #87314).
    # No flag passthrough (no -IncludeCredentials, -IncludeProjectClaudeDirs, -CleanTimeMcp);
    # users who need those options should run clean-claude-state.ps1 directly.
    [switch]$ResetState,

    # T-12-III (R037): apply the hard-enforcement pre-launch IP guard (IFEO Debugger on
    # claude.exe + AppLocker SCRIPT rule denying claude.ps1 under fnm_multishells shim).
    # Opt-in. See docs/HARD-BLOCK-WIRING.md for the full trade-off discussion (brick risk,
    # Defender heuristic, AppIDSvc change, Start Menu bypass). Applied AFTER Phase 8.
    [switch]$HardBlockClaude,

    # T-12-III (R037): one-command rollback of -HardBlockClaude. Runs the standalone
    # remove-hardblock-policy.ps1; the rest of install.ps1 is skipped (no tunnel work,
    # no .conf parse). -ConfPath and -ExpectedLoc are still Mandatory at the PS binding
    # layer; pass any existing readable file for -ConfPath and a 2-letter -ExpectedLoc.
    # For an admin-free diagnostic snapshot, run `remove-hardblock-policy.ps1 -Diagnostic`
    # directly.
    [switch]$RemoveHardBlock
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

# T-54: pre-install state reset wiring. Runs BEFORE Phase 1 (.conf validation) when
# -ResetState is passed. Three stages:
#   1. Fail-fast if any Claude process is live (close before wipe, do not kill).
#   2. Detect Claude MSIX packages via Get-AppxPackage. Prompt the operator (Y/N) to
#      Remove-AppxPackage BEFORE the state wipe - skipping this leaves Windows in a
#      half-dead state (installed MSIX + wiped user data) that breaks the next MSIX
#      install with HRESULT 0x80073CF6 (claudeissues #56949, #66635, #73505, #87314).
#      -DryRun mode prints what would be unregistered; no confirmation needed, no call.
#   3. Invoke clean-claude-state.ps1 -Execute -SkipConfirmation via powershell.exe.
# $PSScriptRoot resolves to install.ps1's directory (same folder as clean-claude-state.ps1).
function Invoke-ResetState {
    [CmdletBinding()]
    param(
        [switch]$DryRun
    )

    $banner = if ($DryRun) { 'ResetState DRY-RUN' } else { 'ResetState EXECUTE' }
    Write-Output ('=== ' + $banner + ': pre-install Claude state reset ===')

    # Stage 1: fail-fast on live Claude process (DryRun warns only, since nothing is touched)
    $live = Get-Process -Name 'claude', 'Claude', 'claude-desktop' -ErrorAction SilentlyContinue
    if ($live) {
        $livePids = ($live | ForEach-Object { $_.Id }) -join ', '
        if ($DryRun) {
            Write-Warning ('ResetState DRY-RUN: Claude is running (PIDs: ' + $livePids + '). A real -ResetState run (no -DryRun) would refuse here; close Claude Desktop and Claude Code CLI before executing.')
        } else {
            Write-Error ('ResetState refused: Claude is running (PIDs: ' + $livePids + '). Close Claude Desktop and Claude Code CLI, then re-run install.ps1 -ResetState.')
            exit 2
        }
    }

    # Stage 2: locate sibling clean-claude-state.ps1
    $cleanScript = Join-Path $PSScriptRoot 'clean-claude-state.ps1'
    if (-not (Test-Path -LiteralPath $cleanScript -PathType Leaf)) {
        Write-Error ('ResetState refused: clean-claude-state.ps1 not found beside install.ps1 (expected: ' + $cleanScript + '). Clone the full kit scripts folder and re-run.')
        exit 2
    }

    # Stage 3: MSIX unregister prompt (avoids HRESULT 0x80073CF6 after wipe)
    $pkgs = @()
    try {
        $pkgs = @(Get-AppxPackage -AllUsers Claude* -ErrorAction Stop)
    } catch {
        Write-Warning ('ResetState: Get-AppxPackage -AllUsers failed (' + $_.Exception.Message + '). Falling back to current-user scope. If you plan to reinstall Claude Desktop later and MSIX is registered for other users, run install.ps1 -ResetState from an elevated session to unregister cleanly.')
        try {
            $pkgs = @(Get-AppxPackage Claude* -ErrorAction SilentlyContinue)
        } catch {
            $pkgs = @()
        }
    }
    if ($pkgs.Count -gt 0) {
        $names = ($pkgs | ForEach-Object { $_.PackageFullName }) -join ', '
        if ($DryRun) {
            Write-Output ('ResetState DRY-RUN: would prompt to unregister ' + $pkgs.Count + ' MSIX package(s): ' + $names)
        } else {
            Write-Host ''
            Write-Host ('ResetState: found ' + $pkgs.Count + ' Claude MSIX package(s): ' + $names) -ForegroundColor Yellow
            Write-Host 'Unregistering BEFORE the state wipe avoids HRESULT 0x80073CF6 on the next MSIX install.'
            Write-Host 'Skipping wipes user data while MSIX is still registered, which breaks reinstall and needs Safe Mode recovery.'
            $ans = Read-Host 'Unregister these Claude MSIX package(s) now? [Y/N]'
            if ($ans -match '^[Yy]') {
                foreach ($pkg in $pkgs) {
                    try {
                        Remove-AppxPackage -AllUsers -Package $pkg.PackageFullName -ErrorAction Stop
                        Write-Output ('ResetState: unregistered ' + $pkg.PackageFullName)
                    } catch {
                        Write-Warning ('ResetState: Remove-AppxPackage failed for ' + $pkg.PackageFullName + ': ' + $_.Exception.Message + '. Continuing with state wipe; manual recovery may be needed if you reinstall Claude Desktop.')
                    }
                }
            } else {
                Write-Warning 'ResetState: MSIX unregister skipped. Next Claude Desktop install may fail with HRESULT 0x80073CF6; recovery requires Safe Mode + Remove-AppxPackage -AllUsers + manual WindowsApps folder cleanup (claudeissues #87314).'
            }
        }
    } else {
        Write-Output 'ResetState: no Claude MSIX packages present (nothing to unregister).'
    }

    # Stage 4: invoke clean-claude-state.ps1
    if ($DryRun) {
        Write-Output ('ResetState DRY-RUN: would run ' + $cleanScript + ' -Execute -SkipConfirmation')
    } else {
        Write-Output ('ResetState: running ' + $cleanScript + ' -Execute -SkipConfirmation')
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $cleanScript -Execute -SkipConfirmation
        if ($LASTEXITCODE -ne 0) {
            Write-Error ('ResetState: clean-claude-state.ps1 exited with code ' + $LASTEXITCODE + '. Aborting install (state is partially wiped; inspect the quarantine tree under %LOCALAPPDATA%\VPN-Guard\quarantine\claude-state\ before re-running).')
            exit $LASTEXITCODE
        }
    }

    Write-Output ('=== ' + $banner + ': complete ===')
}

if ((-not $DryRun) -and (-not (Test-IsAdmin))) {
    Write-Error 'install.ps1 must be run as Administrator (or pass -DryRun to preview).'
    exit 2
}

if ($HardBlockClaude -and $RemoveHardBlock) {
    Write-Error 'install.ps1: -HardBlockClaude and -RemoveHardBlock are mutually exclusive. Pick one.'
    exit 2
}

if ($RemoveHardBlock) {
    # R037 T-12-III: standalone rollback. Prefer the sibling script (fresh clone), then
    # fall back to the copy in GuardDir (if the kit was installed previously).
    $removeScript = Join-Path $PSScriptRoot 'remove-hardblock-policy.ps1'
    if (-not (Test-Path -LiteralPath $removeScript -PathType Leaf)) {
        $removeScript = Join-Path $GuardDir 'remove-hardblock-policy.ps1'
    }
    if (-not (Test-Path -LiteralPath $removeScript -PathType Leaf)) {
        Write-Error ('remove-hardblock-policy.ps1 not found at ' + $PSScriptRoot + ' or ' + $GuardDir + '. Re-clone the kit or restore the scripts folder.')
        exit 2
    }
    if ($DryRun) {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $removeScript -GuardDir $GuardDir -DryRun
    } else {
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $removeScript -GuardDir $GuardDir
    }
    exit $LASTEXITCODE
}

if ($ResetState) {
    Invoke-ResetState -DryRun:$DryRun
}

$ExpectedLoc = $ExpectedLoc.Trim().ToUpperInvariant()

# 1. Validate source .conf file
if (-not (Test-Path -LiteralPath $ConfPath)) {
    Write-Error ('Config file not found: ' + $ConfPath)
    exit 2
}
$confLines = [System.IO.File]::ReadAllLines($ConfPath)
$parsedIp = ''
$hasPrivKey = $false
$hasEndpoint = $false
$hasFullRouteV4 = $false
$hasAwgObfuscation = $false
$endpointIsDomain = $false
$hasKeepalive = $false
$keepaliveSec = 0

foreach ($line in $confLines) {
    $t = $line.Trim()
    if ($t -match '^\s*#' -or [string]::IsNullOrWhiteSpace($t)) { continue }
    if ($t -match '^Address\s*=\s*(\d{1,3}(?:\.\d{1,3}){3})(?:/\d+)?') {
        $parsedIp = $Matches[1]
    }
    if ($t -match '^PrivateKey\s*=\s*\S+') { $hasPrivKey = $true }
    if ($t -match '^Endpoint\s*=\s*([^\s:]+):\d+') {
        $hasEndpoint = $true
        $epHost = $Matches[1]
        $dummy = $null
        if (-not [System.Net.IPAddress]::TryParse($epHost, [ref]$dummy)) {
            $endpointIsDomain = $true
        }
    }
    if ($t -match '^AllowedIPs\s*=.*0\.0\.0\.0/0') { $hasFullRouteV4 = $true }
    # T-41: AmneziaWG v3.1 added S3/S4/HeaderProtectionKey/RandomTrailers/DisableCookies/
    # ContentPaddingAddition. A v3.1-only .conf would previously fall through to the
    # "plain WireGuard" warning branch even when its obfuscation was in fact present.
    if ($t -match '^(Jc|Jmin|Jmax|S1|S2|S3|S4|H1|H2|H3|H4|HeaderProtectionKey|RandomTrailers|DisableCookies|ContentPaddingAddition)\s*=') { $hasAwgObfuscation = $true }
    if ($t -match '^PersistentKeepalive\s*=\s*(\d+)') {
        $hasKeepalive = $true
        $keepaliveSec = [int]$Matches[1]
    }
}

if ([string]::IsNullOrWhiteSpace($parsedIp)) {
    Write-Error 'Could not parse IPv4 Address = X.X.X.X/... from [Interface] in your .conf file.'
    exit 2
}
if (-not $hasPrivKey -or -not $hasEndpoint) {
    Write-Error 'Invalid WireGuard/AmneziaWG .conf: missing PrivateKey or Endpoint.'
    exit 2
}

Write-Output ('CONF_CHECK: TunnelIp=' + $parsedIp + ' FullRouteV4=' + $hasFullRouteV4 + ' AwgObfuscation=' + $hasAwgObfuscation + ' DomainEndpoint=' + $endpointIsDomain + ' Keepalive=' + $keepaliveSec)
if (-not $hasFullRouteV4) {
    Write-Warning 'AllowedIPs does NOT contain 0.0.0.0/0 (split-tunnel detected!). For full AI leak protection, set AllowedIPs = 0.0.0.0/0, ::/0.'
}
if (-not $hasAwgObfuscation) {
    Write-Warning 'Config has NO AmneziaWG obfuscation parameters (Jc/S1/S2/H1..H4) — this is plain WireGuard. Target AI platforms cannot see the WG handshake, but strict ISP DPI may detect/throttle plain WireGuard.'
}
if (-not $hasKeepalive) {
    Write-Warning 'T-30: [Peer] has NO PersistentKeepalive. Without it the WG handshake may idle past the watchdog threshold (300s) and trigger an unnecessary tunnel restart. Add "PersistentKeepalive = 25" to your .conf [Peer] section.'
} elseif (($keepaliveSec -le 0) -or ($keepaliveSec -ge 120)) {
    Write-Warning ('T-30: PersistentKeepalive=' + $keepaliveSec + ' is outside the recommended 15-60s range. Watchdog may still restart a healthy tunnel. Recommended: PersistentKeepalive = 25.')
}

# 2. Detect VPN client binary (AmneziaWG vs WireGuard vs sing-box) — T-07
$awgGui = Join-Path $env:ProgramFiles 'AmneziaWG\amneziawg.exe'
$wgGui  = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
$sbExe  = Join-Path $env:ProgramFiles 'sing-box\sing-box.exe'
if (-not (Test-Path -LiteralPath $sbExe)) {
    $sbCmd = Get-Command 'sing-box' -ErrorAction SilentlyContinue
    if ($null -ne $sbCmd) { $sbExe = $sbCmd.Source }
}

$resolvedClient = $TunnelClient
if ($resolvedClient -eq 'Auto') {
    if ($hasAwgObfuscation -and (Test-Path -LiteralPath $awgGui)) {
        $resolvedClient = 'AmneziaWG'
    } elseif (Test-Path -LiteralPath $awgGui) {
        $resolvedClient = 'AmneziaWG'
    } elseif (Test-Path -LiteralPath $wgGui) {
        $resolvedClient = 'WireGuard'
    } elseif ((Test-Path -LiteralPath $sbExe) -or (Get-Service -Name 'sing-box' -ErrorAction SilentlyContinue)) {
        $resolvedClient = 'SingBox'
    } else {
        Write-Error 'No VPN client installed. Install AmneziaWG (C:\Program Files\AmneziaWG\amneziawg.exe), WireGuard (C:\Program Files\WireGuard\wireguard.exe), or sing-box (see docs/VLESS-REALITY-TRANSPORT-RECIPE.md), then re-run install.ps1.'
        exit 2
    }
}
if ($resolvedClient -eq 'AmneziaWG' -and (-not (Test-Path -LiteralPath $awgGui))) {
    Write-Error 'AmneziaWG requested but C:\Program Files\AmneziaWG\amneziawg.exe was not found.'
    exit 2
}
if ($resolvedClient -eq 'WireGuard' -and (-not (Test-Path -LiteralPath $wgGui))) {
    Write-Error 'WireGuard requested but C:\Program Files\WireGuard\wireguard.exe was not found.'
    exit 2
}
if ($resolvedClient -eq 'SingBox' -and (-not (Test-Path -LiteralPath $sbExe))) {
    Write-Error 'SingBox requested but sing-box.exe was not found in Program Files or PATH. Install with `winget install SagerNet.sing-box` or follow docs/VLESS-REALITY-TRANSPORT-RECIPE.md.'
    exit 2
}
if ($hasAwgObfuscation -and ($resolvedClient -eq 'WireGuard')) {
    Write-Error 'Config contains AmneziaWG obfuscation keys (Jc/S1/S2/H1..H4) which standard WireGuard cannot parse. Install AmneziaWG 3.x and use -TunnelClient AmneziaWG.'
    exit 2
}

if ($resolvedClient -eq 'SingBox') {
    $tunnelGui = $sbExe
    $tunnelSvc = 'sing-box'
} elseif ($resolvedClient -eq 'WireGuard') {
    $tunnelGui = $wgGui
    $tunnelSvc = 'WireGuardTunnel$' + $TunnelName
} else {
    $tunnelGui = $awgGui
    $tunnelSvc = 'AmneziaWGTunnel$' + $TunnelName
}

Write-Output ('CLIENT_RESOLVED: ' + $resolvedClient + ' | Service=' + $tunnelSvc + ' | TargetDir=' + $GuardDir)

if ($DryRun) {
    Write-Output 'DRY_RUN_OK: Config and VPN client validated. Re-run without -DryRun as Administrator to install.'
    exit 0
}

# 3. Create Admin-protected GuardDir & copy scripts + buttons + .conf
if (-not (Test-Path -LiteralPath $GuardDir)) {
    New-Item -ItemType Directory -Path $GuardDir -Force | Out-Null
}
$logDir = Join-Path $GuardDir 'logs'
if (-not (Test-Path -LiteralPath $logDir)) {
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
}

# Copy core PowerShell scripts from repo scripts\ folder
$srcDir = $PSScriptRoot
$coreScripts = @(
    'VPNGuard-Common.ps1',
    'firewall-policy.ps1',
    'vpn-toggle.ps1',
    'vpn-watchdog.ps1',
    'register-tasks.ps1',
    'rollback.ps1',
    'ai-guard.ps1',
    'apply-os-hygiene.ps1',
    'test-zero-leak-pktmon.ps1',
    # T-12-II: pre-launch IP guard sidecar (R032 shipped the script, this line copies it
    # to GuardDir so the two Claude wrappers in buttons/ can dot-source VPNGuard-Common.ps1
    # and probe the tunnel BEFORE launch. Non-Admin, read-only probe.
    'pre-launch-ip-guard.ps1',
    # T-12-III (R037): hard-enforcement policy scripts. Admin-only. Opt-in via
    # install.ps1 -HardBlockClaude; rollback via install.ps1 -RemoveHardBlock or the
    # standalone remove-hardblock-policy.ps1. See docs/HARD-BLOCK-WIRING.md.
    'apply-hardblock-policy.ps1',
    'remove-hardblock-policy.ps1',
    # T-12-III (R037): dispatcher called by VPN-Guard-MSIX-Rebuild scheduled task after
    # any MSIX install/update/uninstall. Chains firewall-policy -LockTunnel with
    # apply-hardblock -Mode Refresh so both layers stay current on a new MSIX install.
    'msix-rebuild-dispatcher.ps1'
)
foreach ($file in $coreScripts) {
    $src = Join-Path $srcDir $file
    if (Test-Path -LiteralPath $src) {
        Copy-Item -LiteralPath $src -Destination (Join-Path $GuardDir $file) -Force
    }
}

# Copy button .cmd wrappers into GuardDir (Admin-protected directory -> prevents EoP via Desktop .cmd edits)
# T-12-II: 'claude-cli-guarded.cmd' and 'claude-desktop-guarded.cmd' are the two new
# pre-launch guard wrappers. They reference pre-launch-ip-guard.ps1 via %~dp0 (relative
# to the wrapper location at runtime), and their error banners reference the sidecar's
# fixed log/JSON paths under C:\ProgramData\VPN-Guard\ — patched below via the same
# Text.Replace that the existing buttons use, so a custom -GuardDir still works.
$btnDir = Join-Path $srcDir 'buttons'
if (Test-Path -LiteralPath $btnDir) {
    # T-12-III (R037): 'claude-ifeo-wrapper.cmd' is the IFEO Debugger target. It must sit
    # beside pre-launch-ip-guard.ps1 so %~dp0 resolves correctly. Copied unconditionally
    # (not only under -HardBlockClaude) so a later `install.ps1 -HardBlockClaude` without
    # re-copying the scripts still finds it.
    foreach ($cmd in @('vpn-on.cmd', 'vpn-off.cmd', 'vpn-rollback-emergency.cmd', 'claude-cli-guarded.cmd', 'claude-desktop-guarded.cmd', 'claude-ifeo-wrapper.cmd')) {
        $srcCmd = Join-Path $btnDir $cmd
        if (Test-Path -LiteralPath $srcCmd) {
            $rawCmd = [System.IO.File]::ReadAllText($srcCmd)
            $patchedCmd = $rawCmd.Replace('C:\ProgramData\VPN-Guard', $GuardDir)
            [System.IO.File]::WriteAllText((Join-Path $GuardDir $cmd), $patchedCmd, (New-Object System.Text.UTF8Encoding $false))
        }
    }
}

# Copy .conf into GuardDir\<TunnelName>.conf and lock ACL strictly to SYSTEM + Administrators (locale-independent SIDs!)
$dstConf = Join-Path $GuardDir ($TunnelName + '.conf')
if ([System.IO.Path]::GetFullPath($ConfPath).ToLowerInvariant() -ne [System.IO.Path]::GetFullPath($dstConf).ToLowerInvariant()) {
    Copy-Item -LiteralPath $ConfPath -Destination $dstConf -Force
}
& icacls.exe $dstConf /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null
if ($LASTEXITCODE -ne 0) {
    Write-Warning 'icacls returned non-zero when locking .conf ACL; verify permissions manually.'
}

# Lock GuardDir so standard users can read/execute wrappers but ONLY SYSTEM & Administrators can modify scripts
& icacls.exe $GuardDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)(F)" "*S-1-5-32-544:(OI)(CI)(F)" "*S-1-5-32-545:(OI)(CI)(RX)" | Out-Null
# Re-apply strict .conf ACL (no Users read!)
& icacls.exe $dstConf /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null

# 4. Write config.psd1
# v2.3 fix (T-25): escape embedded apostrophes in interpolated path/name values so a single quote in GuardDir
# or TunnelName cannot break out of the surrounding '...' literal and corrupt config.psd1.
$e_GuardDir       = $GuardDir       -replace "'","''"
$e_TunnelClient   = $resolvedClient -replace "'","''"
$e_TunnelAdapter  = $TunnelName     -replace "'","''"
$e_TunnelService  = $tunnelSvc      -replace "'","''"
$e_TunnelIp       = $parsedIp       -replace "'","''"
$e_ExpectedLoc    = $ExpectedLoc    -replace "'","''"
$e_ExpectedExitIp = $ExpectedExitIp -replace "'","''"
# v2.3 fix (T-25): emit the 5 v2.3 fields that VPNGuard-Common.ps1 reads but install.ps1 was omitting.
# Defaults mirror scripts/config.example.psd1 so a fresh install behaves like the documented example.
$cfgContent = @"
@{
    GuardDir                      = '$e_GuardDir'
    TunnelClient                  = '$e_TunnelClient'
    TunnelAdapter                 = '$e_TunnelAdapter'
    TunnelService                 = '$e_TunnelService'
    TunnelIp                      = '$e_TunnelIp'
    ExpectedLoc                   = '$e_ExpectedLoc'
    ExpectedColo                  = ''
    ExpectedExitIp                = '$e_ExpectedExitIp'
    BlockedCountries              = @('BY', 'RU', 'CN', 'HK', 'MO', 'IR', 'KP', 'SY', 'CU')
    BackupPiaEnabled              = `$false
    BackupPiaRegion               = 'us-florida'
    AiBrowserPaths                = @()
    LocalOnlyBrowserPaths         = @()
    SingleBrowserMode             = `$false
    EnableLocalBrowserLaunchBlock = `$true
    AvProduct                     = 'WindowsDefender'
    ExtraBlockedExePaths          = @()
}
"@
[System.IO.File]::WriteAllText((Join-Path $GuardDir 'config.psd1'), $cfgContent, (New-Object System.Text.UTF8Encoding $false))
Write-Output ('CONFIG_WRITTEN: ' + (Join-Path $GuardDir 'config.psd1'))

# Dot-source the installed common library
. (Join-Path $GuardDir 'VPNGuard-Common.ps1')
Invoke-EnsureOutboundAllow | Out-Null

# 5. Install and start tunnel service (re-install cleanly if service already exists so updated .conf takes effect!)
# T-07: SingBox branch skips WG/AWG --installtunnelservice because sing-box.exe does not implement
# that CLI contract. The user registers the service via `sing-box service install` per
# docs/VLESS-REALITY-TRANSPORT-RECIPE.md; here we only verify that the service exists and start it
# if it is Stopped. The same sc.exe recovery actions are applied so watchdog can rely on them.
if ($resolvedClient -eq 'SingBox') {
    $sbSvc = Get-Service -Name $tunnelSvc -ErrorAction SilentlyContinue
    if ($null -eq $sbSvc) {
        Write-Error ('SingBox transport selected but Windows service "' + $tunnelSvc + '" is not installed. Run `sing-box service install` in an elevated prompt, then re-run install.ps1. See docs/VLESS-REALITY-TRANSPORT-RECIPE.md.')
        exit 2
    }
    if ($sbSvc.Status -ne 'Running') {
        Write-Output ('STARTING_TUNNEL_SERVICE: ' + $tunnelSvc)
        try {
            Start-Service -Name $tunnelSvc -ErrorAction Stop
            Start-Sleep -Seconds 2
        } catch {
            Write-Error ('Failed to start sing-box service: ' + $_.Exception.Message + ' - check Windows Event Log for sing-box errors and verify its config.json syntax.')
            exit 1
        }
    } else {
        Write-Output ('TUNNEL_SERVICE_RUNNING: ' + $tunnelSvc)
    }
} else {
    $existingSvc = Get-Service -Name $tunnelSvc -ErrorAction SilentlyContinue
    if ($null -ne $existingSvc) {
        Write-Output ('TUNNEL_SERVICE_EXISTS: ' + $tunnelSvc + ' (reinstalling cleanly to apply current .conf)')
        try { Stop-Service -Name $tunnelSvc -Force -ErrorAction SilentlyContinue } catch { }
        $u = Start-Process -FilePath $tunnelGui -ArgumentList ('/uninstalltunnelservice ' + $TunnelName) -Wait -PassThru -WindowStyle Hidden
        Start-Sleep -Seconds 2
    }
    Write-Output ('INSTALLING_TUNNEL_SERVICE: ' + $tunnelSvc)
    $p = Start-Process -FilePath $tunnelGui -ArgumentList ('/installtunnelservice "' + $dstConf + '"') -Wait -PassThru -WindowStyle Hidden
    if ($p.ExitCode -ne 0) {
        Write-Error ('Tunnel service installation failed with exit code ' + $p.ExitCode)
        exit 1
    }
    Start-Sleep -Seconds 2
}

# Configure service recovery (auto-restart on crash)
& sc.exe config $tunnelSvc start= auto | Out-Null
& sc.exe failure $tunnelSvc reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null

# 6. Wait for live exit verification (loc == ExpectedLoc) BEFORE arming Kill Switch!
Write-Output ('VERIFYING_EXIT: waiting up to 35s for loc=' + $ExpectedLoc + ' on TunnelIp=' + $parsedIp + ' ...')
$deadline = (Get-Date).AddSeconds(35)
$verified = $false
$lastTrace = $null
while ((Get-Date) -lt $deadline) {
    if (Test-TunnelIpAssigned) {
        $lastTrace = Get-CfTrace
        if ($lastTrace.Loc -eq $ExpectedLoc) {
            $verified = $true
            break
        }
    }
    Start-Sleep -Seconds 2
}

if (-not $verified) {
    $pub = if ($null -ne $lastTrace) { Format-TracePublic $lastTrace } else { 'no-trace' }
    Write-Warning ('EXIT_VERIFICATION_FAILED (' + $pub + ', expected loc=' + $ExpectedLoc + '). Stopping tunnel so Wi-Fi stays alive; Kill Switch was NOT armed.')
    try { Stop-Service -Name $tunnelSvc -Force -ErrorAction SilentlyContinue } catch { }
    exit 1
}

Write-Output ('EXIT_VERIFIED: ' + (Format-TracePublic $lastTrace))

# 7. Arm phase4.ready, run ProbeSyntax, apply LockTunnel, enable tasks
# T-40: phase4.ready is needed by LockTunnel's Test-GuardArmed check, but if any step
# after it fails we must roll back the marker so the kit does NOT report "armed" with
# partial state (service running, no block rules). The try/catch below deletes the
# marker on any downstream failure.
$readyPath = Join-Path $GuardDir 'phase4.ready'
[System.IO.File]::WriteAllText($readyPath, ("armed " + (Get-Date -Format 'o') + " " + (Format-TracePublic $lastTrace) + "`r`n"), (New-Object System.Text.UTF8Encoding $false))
Remove-ManualOffFlag
Clear-DnsClientCache -ErrorAction SilentlyContinue

try {
    Write-Output 'RUNNING: firewall-policy.ps1 -Action ProbeSyntax'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $GuardDir 'firewall-policy.ps1') -Action ProbeSyntax
    if ($LASTEXITCODE -ne 0) { throw 'ProbeSyntax failed' }

    Write-Output 'RUNNING: firewall-policy.ps1 -Action LockTunnel'
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $GuardDir 'firewall-policy.ps1') -Action LockTunnel
    if ($LASTEXITCODE -ne 0) { throw 'LockTunnel failed' }

    if (-not $SkipTasks) {
        Write-Output 'RUNNING: register-tasks.ps1 -Enable'
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $GuardDir 'register-tasks.ps1') -Enable
        if ($LASTEXITCODE -ne 0) { throw 'register-tasks.ps1 -Enable failed' }
    }
} catch {
    Write-Warning ('T-40 rollback: a post-arm install step failed; removing phase4.ready so Test-GuardArmed stays false. Error: ' + $_.Exception.Message)
    try { Remove-Item -LiteralPath $readyPath -Force -ErrorAction SilentlyContinue } catch { }
    throw
}

# 8. Create safe Desktop shortcuts pointing to Admin-protected C:\ProgramData\VPN-Guard\*.cmd
if (-not $SkipShortcuts) {
    $desktop = [Environment]::GetFolderPath('Desktop')
    if (-not [string]::IsNullOrWhiteSpace($desktop) -and (Test-Path -LiteralPath $desktop)) {
        $ws = New-Object -ComObject WScript.Shell
        # T-12-II: two additional shortcuts for the Claude pre-launch IP guard (R032 sidecar
        # + R033 wiring). Each wrapper runs pre-launch-ip-guard.ps1 -Mode Block -Quiet first
        # and only invokes Claude on exit 0. See docs/PRE-LAUNCH-GUARD-WIRING.md.
        $shortcuts = @(
            @{ Name = 'VPN ON.lnk'; Target = (Join-Path $GuardDir 'vpn-on.cmd'); Desc = 'Start AI VPN tunnel and verify exit country' },
            @{ Name = 'VPN OFF (Direct IP + Kill AI).lnk'; Target = (Join-Path $GuardDir 'vpn-off.cmd'); Desc = 'Close AI+Chrome (locked) and restore direct Wi-Fi for local sites/Edge' },
            @{ Name = 'VPN EMERGENCY ROLLBACK.lnk'; Target = (Join-Path $GuardDir 'vpn-rollback-emergency.cmd'); Desc = 'Safely remove VPN-Guard rules without touching Windows Firewall defaults' },
            @{ Name = 'Claude Code (Guarded).lnk'; Target = (Join-Path $GuardDir 'claude-cli-guarded.cmd'); Desc = 'Verify VPN tunnel and exit country BEFORE launching Claude Code CLI' },
            @{ Name = 'Claude Desktop (Guarded).lnk'; Target = (Join-Path $GuardDir 'claude-desktop-guarded.cmd'); Desc = 'Verify VPN tunnel and exit country BEFORE launching Claude Desktop (MSIX)' }
        )
        foreach ($sc in $shortcuts) {
            if (Test-Path -LiteralPath $sc.Target) {
                $lnk = $ws.CreateShortcut((Join-Path $desktop $sc.Name))
                $lnk.TargetPath = $sc.Target
                $lnk.WorkingDirectory = $GuardDir
                $lnk.Description = $sc.Desc
                $lnk.Save()
            }
        }
        Write-Output ('SHORTCUTS_CREATED: ' + $desktop)
    }
}

# 9. T-12-III (R037): apply hard-enforcement policy if -HardBlockClaude was passed.
# Runs AFTER Phase 8 shortcuts so the IFEO wrapper + apply script are already in GuardDir.
# Exit code is reported but does NOT abort the install - a partial hard-block apply is
# visible in hardblock-report.json and can be re-attempted or rolled back independently.
if ($HardBlockClaude) {
    $applyScript = Join-Path $GuardDir 'apply-hardblock-policy.ps1'
    if (Test-Path -LiteralPath $applyScript -PathType Leaf) {
        Write-Output 'RUNNING: apply-hardblock-policy.ps1 -Mode Apply'
        & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $applyScript -Mode Apply -GuardDir $GuardDir
        $hbExit = $LASTEXITCODE
        if ($hbExit -ne 0) {
            Write-Warning ('apply-hardblock-policy.ps1 exited ' + $hbExit + '. Install remains armed; see ' + (Join-Path $GuardDir 'hardblock-report.json') + '. Rollback: install.ps1 -RemoveHardBlock (or remove-hardblock-policy.ps1 directly).')
        }
    } else {
        Write-Warning ('apply-hardblock-policy.ps1 missing at ' + $applyScript + ' - hard-block NOT applied. Re-run install.ps1 -HardBlockClaude after restoring the scripts folder.')
    }
}

Write-GuardLog 'install.log' ('INSTALL_OK client=' + $resolvedClient + ' svc=' + $tunnelSvc + ' ip=' + $parsedIp + ' hardblock=' + $HardBlockClaude + ' ' + (Format-TracePublic $lastTrace))
Write-Output '=== INSTALL_COMPLETE_OK ==='
Write-Output 'Next recommended steps:'
Write-Output ('  1. OS Hygiene:   powershell.exe -NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $GuardDir 'apply-os-hygiene.ps1') + '" -All -Timezone "Eastern Standard Time" -GeoId 244')
Write-Output ('  2. Zero-Leak:    powershell.exe -NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $GuardDir 'test-zero-leak-pktmon.ps1') + '"')
Write-Output '  3. Browser check: follow docs\MANUAL-VERIFICATION-GUIDE-RU.md BEFORE opening Claude/ChatGPT.'
