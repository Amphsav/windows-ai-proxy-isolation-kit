# VPN-Guard v2.4 standalone offline emergency internet restore.
# PURE ASCII. Windows PowerShell 5.1. ZERO external dependencies.
# MUST NOT dot-source the shared kit library.
# MUST NOT read the kit config file.
# MUST NOT wait on any named mutex.
# Every step is wrapped in try/catch so a single failure cannot abort rescue.

param(
    [switch]$KeepBrowsersOpen,
    [switch]$UninstallTunnels,
    [switch]$RestoreAllHygiene,
    [switch]$DryRun
)

$ErrorActionPreference = 'Continue'
if (Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) {
    $PSNativeCommandUseErrorActionPreference = $false
}

$script:VirtualAdapterPattern = 'WireGuard|Amnezia|Wintun|TAP|Hyper-V|vEthernet|WSL|Loopback|Bluetooth|VMware|VirtualBox|sing-box|wgpia|Tailscale|ZeroTier|NordLynx|Proton|OpenVPN'
$script:WarnCount = 0

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Write-Rescue {
    param([string]$Msg)
    Write-Output $Msg
}

function Write-RescueWarn {
    param([string]$Msg)
    $script:WarnCount++
    Write-Output ('WARN: ' + $Msg)
}

function Invoke-RescueStep {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][scriptblock]$Action
    )
    Write-Rescue ('STEP ' + $Name)
    if ($DryRun) {
        Write-Rescue ('[DRY-RUN] ' + $Name)
        return
    }
    try {
        & $Action
    } catch {
        Write-RescueWarn ($Name + ': ' + $_.Exception.Message)
    }
}

# 1. Admin check
if ((-not $DryRun) -and (-not (Test-IsAdmin))) {
    Write-Rescue 'ERROR: emergency-restore-internet.ps1 must run as Administrator.'
    Write-Rescue 'Right-click EMERGENCY-RESTORE-INTERNET.cmd and choose Run as administrator.'
    Write-Rescue 'Or: Win+X -> Windows PowerShell (Admin), then re-run this script.'
    Write-Rescue 'System Restore fallback: Win+R -> rstrui.exe'
    exit 2
}

Write-Rescue '=== VPN-Guard EMERGENCY RESTORE INTERNET v2.4 ==='
Write-Rescue 'NOTICE: This rescue restores DIRECT ISP internet (VPN OFF) and removes VPN-Guard rules.'
Write-Rescue 'Do NOT open Claude/ChatGPT/Gemini until your VPN tunnel is fixed and turned back ON.'
if ($DryRun) { Write-Rescue 'MODE=DRY-RUN (no changes)' }

# 2. Set manual_off.flag in default + discovered custom GuardDirs so watchdogs stay quiet
Invoke-RescueStep 'manual_off.flag' {
    $dirs = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    $addDir = {
        param([string]$p)
        if ([string]::IsNullOrWhiteSpace($p)) { return }
        $k = $p.TrimEnd('\').ToLowerInvariant()
        if (-not $seen.ContainsKey($k)) {
            $seen[$k] = $true
            $dirs.Add($p) | Out-Null
        }
    }
    & $addDir 'C:\ProgramData\VPN-Guard'
    if (Test-Path -LiteralPath 'C:\ProgramData\US-VPN-Guard') { & $addDir 'C:\ProgramData\US-VPN-Guard' }
    if (-not [string]::IsNullOrWhiteSpace($PSScriptRoot)) {
        if ((Test-Path -LiteralPath (Join-Path $PSScriptRoot 'phase4.ready')) -or
            (Test-Path -LiteralPath (Join-Path $PSScriptRoot 'vpn-watchdog.ps1'))) {
            & $addDir $PSScriptRoot
        }
    }
    try {
        foreach ($hit in @(Get-ChildItem -Path 'C:\ProgramData' -Filter 'phase4.ready' -Recurse -Depth 2 -ErrorAction SilentlyContinue)) {
            & $addDir $hit.DirectoryName
        }
    } catch { }
    $utf8 = New-Object System.Text.UTF8Encoding $false
    foreach ($d in @($dirs)) {
        try {
            if (-not (Test-Path -LiteralPath $d)) {
                New-Item -ItemType Directory -Path $d -Force | Out-Null
            }
            [System.IO.File]::WriteAllText((Join-Path $d 'manual_off.flag'), "manual_off`r`n", $utf8)
            Write-Rescue ('FLAG ' + (Join-Path $d 'manual_off.flag'))
        } catch {
            Write-RescueWarn ('flag ' + $d + ': ' + $_.Exception.Message)
        }
    }
}

# 3. Disable AND stop ALL Scheduled Tasks matching *VPN-Guard* FIRST (prevents worker respawn race!)
Invoke-RescueStep 'disable-and-stop-scheduled-tasks' {
    $tasks = @(Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object {
        ($_.TaskName -like '*VPN-Guard*') -or ($_.TaskName -like '*US-VPN-Guard*') -or
        ($_.TaskPath -like '*VPN-Guard*') -or ($_.TaskPath -like '*US-VPN-Guard*')
    })
    $n = 0
    foreach ($t in $tasks) {
        try {
            Disable-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue | Out-Null
            Stop-ScheduledTask -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue | Out-Null
            $n++
        } catch {
            Write-RescueWarn ('disable/stop task ' + $t.TaskName + ': ' + $_.Exception.Message)
        }
    }
    Write-Rescue ('TASKS_DISABLED=' + $n)
}

# 4. Terminate hung VPN-Guard PowerShell workers (never this PID)
Invoke-RescueStep 'stop-hung-vpnguard-workers' {
    $needles = @('vpn-watchdog.ps1', 'vpn-toggle.ps1', 'firewall-policy.ps1', 'install.ps1')
    $procs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
    foreach ($proc in $procs) {
        try {
            $leaf = ([string]$proc.Name).ToLowerInvariant()
            if (($leaf -ne 'powershell.exe') -and ($leaf -ne 'pwsh.exe')) { continue }
            if ([int]$proc.ProcessId -eq $PID) { continue }
            $cl = [string]$proc.CommandLine
            if ([string]::IsNullOrWhiteSpace($cl)) { continue }
            $hit = $false
            foreach ($n in $needles) {
                if ($cl.IndexOf($n, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) { $hit = $true; break }
            }
            if (-not $hit) { continue }
            Stop-Process -Id $proc.ProcessId -Force -ErrorAction SilentlyContinue
            Write-Rescue ('KILLED_WORKER pid=' + $proc.ProcessId)
        } catch {
            Write-RescueWarn ('kill worker: ' + $_.Exception.Message)
        }
    }
}

# 5. Stop AI apps + Chrome + AI-bound node/python BEFORE dropping WFP rules (never kill msedge.exe)
if (-not $KeepBrowsersOpen) {
    Invoke-RescueStep 'stop-ai-apps' {
        $names = @(
            'claude', 'claude-code', 'codex', 'cursor', 'windsurf', 'chatgpt',
            'antigravity', 'agy', 'grok', 'chrome-native-host', 'chrome',
            'gemini', 'opencode', 'opencode-cli', 'opencode-pty', 'comet'
        )
        foreach ($n in $names) {
            try {
                $running = @(Get-Process -Name $n -ErrorAction SilentlyContinue)
                foreach ($p in $running) {
                    if ([string]$p.Name -eq 'msedge') { continue }
                    try {
                        Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue
                        Write-Rescue ('STOPPED name=' + $p.Name + ' pid=' + $p.Id)
                    } catch {
                        Write-RescueWarn ('stop ' + $n + ' pid=' + $p.Id + ': ' + $_.Exception.Message)
                    }
                }
            } catch { }
        }
        # Also stop AI/MCP-related node.exe / python.exe children so background MCP servers cannot leak.
        $aiNeedles = @('claude', 'codex', 'antigravity', 'opencode', 'grok', '\mcp', 'scrapling', 'cloakbrowser', 'playwright')
        $wmiProcs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
        foreach ($wp in $wmiProcs) {
            $leaf = ([string]$wp.Name).ToLowerInvariant()
            if (($leaf -ne 'node.exe') -and ($leaf -ne 'python.exe') -and ($leaf -ne 'pythonw.exe')) { continue }
            $blob = (([string]$wp.ExecutablePath) + ' ' + ([string]$wp.CommandLine)).ToLowerInvariant()
            $isAi = $false
            foreach ($nd in $aiNeedles) {
                if ($blob.Contains($nd)) { $isAi = $true; break }
            }
            if ($isAi) {
                try {
                    Stop-Process -Id $wp.ProcessId -Force -ErrorAction SilentlyContinue
                    Write-Rescue ('STOPPED_AI_CHILD name=' + $wp.Name + ' pid=' + $wp.ProcessId)
                } catch { }
            }
        }
    }
} else {
    Write-Rescue 'STEP stop-ai-apps SKIPPED (-KeepBrowsersOpen - WARNING: open AI tabs/apps will expose real IP!)'
}

# 6. Ensure core Windows networking & firewall services are enabled and Running BEFORE firewall cleanup
Invoke-RescueStep 'core-net-services' {
    foreach ($svcName in @('BFE', 'mpssvc', 'Dnscache', 'Dhcp', 'NlaSvc', 'nsi')) {
        try {
            $s = Get-Service -Name $svcName -ErrorAction SilentlyContinue
            if ($null -eq $s) {
                Write-RescueWarn ('missing service ' + $svcName)
                continue
            }
            if ([string]$s.StartType -eq 'Disabled') {
                try { & sc.exe config $svcName start= auto | Out-Null } catch { }
            }
            if ($s.Status -ne 'Running') {
                Start-Service -Name $svcName -ErrorAction SilentlyContinue
                Start-Sleep -Milliseconds 500
                $s2 = Get-Service -Name $svcName -ErrorAction SilentlyContinue
                if (($null -ne $s2) -and ($s2.Status -eq 'Running')) {
                    Write-Rescue ('SVC_STARTED ' + $svcName)
                } else {
                    Write-RescueWarn ('service failed to start: ' + $svcName)
                }
            } else {
                Write-Rescue ('SVC_OK ' + $svcName)
            }
        } catch {
            Write-RescueWarn ('svc ' + $svcName + ': ' + $_.Exception.Message)
        }
    }
}

# 7. Remove IFEO vpnguard_* / VPNGuardRb=1 under 64-bit and WOW6432Node
Invoke-RescueStep 'remove-ifeo' {
    $roots = @(
        'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
    )
    $removed = 0
    foreach ($root in $roots) {
        try {
            if (-not (Test-Path -LiteralPath $root)) { continue }
            foreach ($exeKey in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
                try {
                    $ours = @(Get-ChildItem -LiteralPath $exeKey.PSPath -ErrorAction SilentlyContinue | Where-Object {
                        ($_.PSChildName -like 'vpnguard_*') -or
                        ((Get-ItemProperty -LiteralPath $_.PSPath -Name 'VPNGuardRb' -ErrorAction SilentlyContinue).VPNGuardRb -eq 1)
                    })
                    if ($ours.Count -eq 0) { continue }
                    foreach ($sub in $ours) {
                        try {
                            Remove-Item -LiteralPath $sub.PSPath -Recurse -Force -ErrorAction SilentlyContinue
                            $removed++
                        } catch { }
                    }
                    $remSubs = @(Get-ChildItem -LiteralPath $exeKey.PSPath -ErrorAction SilentlyContinue)
                    if ($remSubs.Count -eq 0) {
                        Remove-ItemProperty -LiteralPath $exeKey.PSPath -Name 'UseFilter' -ErrorAction SilentlyContinue
                        $item = Get-Item -LiteralPath $exeKey.PSPath -ErrorAction SilentlyContinue
                        if ($null -ne $item) {
                            $props = $item.Property
                            if (($null -eq $props) -or (@($props).Count -eq 0)) {
                                Remove-Item -LiteralPath $exeKey.PSPath -Force -ErrorAction SilentlyContinue
                            }
                        }
                    }
                } catch {
                    Write-RescueWarn ('ifeo exe ' + $exeKey.PSChildName + ': ' + $_.Exception.Message)
                }
            }
        } catch {
            Write-RescueWarn ('ifeo root: ' + $_.Exception.Message)
        }
    }
    Write-Rescue ('IFEO_REMOVED=' + $removed)
}

# 8. Remove ALL Windows Firewall rules matching *VPN-Guard*
Invoke-RescueStep 'remove-firewall-rules' {
    $rules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {
        ([string]$_.Name -like '*VPN-Guard*') -or
        ([string]$_.DisplayName -like '*VPN-Guard*') -or
        ([string]$_.Group -like '*VPN-Guard*') -or
        ([string]$_.Name -like '*US-VPN-Guard*') -or
        ([string]$_.DisplayName -like '*US-VPN-Guard*') -or
        ([string]$_.Group -like '*US-VPN-Guard*')
    })
    $n = 0
    foreach ($rule in $rules) {
        try {
            Remove-NetFirewallRule -Name $rule.Name -ErrorAction SilentlyContinue
            $n++
        } catch {
            Write-RescueWarn ('remove rule ' + $rule.Name + ': ' + $_.Exception.Message)
        }
    }
    Write-Rescue ('RULES_REMOVED=' + $n)
}

# 9. Reset DefaultOutboundAction=Block to Allow and verify effective ActiveStore
Invoke-RescueStep 'reset-outbound-block' {
    foreach ($name in @('Domain', 'Private', 'Public')) {
        try {
            $profile = Get-NetFirewallProfile -Name $name -ErrorAction Stop
            if ([string]$profile.DefaultOutboundAction -eq 'Block') {
                Set-NetFirewallProfile -Name $name -DefaultOutboundAction Allow -ErrorAction Stop
                Write-Rescue ('OUTBOUND_RESET profile=' + $name + ' action=Allow')
            }
            $active = Get-NetFirewallProfile -Name $name -PolicyStore ActiveStore -ErrorAction SilentlyContinue
            if (($null -ne $active) -and ([string]$active.DefaultOutboundAction -eq 'Block')) {
                Write-RescueWarn ('ActiveStore profile ' + $name + ' still reports Outbound=Block (check Group Policy or third-party firewall)')
            }
        } catch {
            Write-RescueWarn ('outbound profile ' + $name + ': ' + $_.Exception.Message)
        }
    }
}

# 10. Disable + clear SCM failure actions + non-blocking stop on tunnel services (prevents SCM resurrection!)
Invoke-RescueStep 'stop-tunnel-services' {
    $svcs = @(Get-Service -ErrorAction SilentlyContinue | Where-Object {
        ($_.Name -like 'AmneziaWGTunnel$*') -or ($_.Name -like 'WireGuardTunnel$*') -or ($_.Name -eq 'sing-box')
    })
    foreach ($svc in $svcs) {
        $svcName = [string]$svc.Name
        # Disable + clear failure actions FIRST so queued SCM crash-recovery cannot resurrect the tunnel.
        try { & sc.exe config $svcName start= disabled | Out-Null } catch { Write-RescueWarn ('sc disable ' + $svcName + ': ' + $_.Exception.Message) }
        try { & sc.exe failure $svcName reset= 0 actions= "" | Out-Null } catch { }
        try {
            if ($svc.Status -ne 'Stopped') {
                try { Stop-Service -Name $svcName -Force -NoWait -ErrorAction SilentlyContinue } catch { }
                try { & sc.exe stop $svcName | Out-Null } catch { }
                $deadline = (Get-Date).AddSeconds(15)
                $stopped = $false
                while ((Get-Date) -lt $deadline) {
                    $cur = Get-Service -Name $svcName -ErrorAction SilentlyContinue
                    if (($null -eq $cur) -or ($cur.Status -eq 'Stopped')) { $stopped = $true; break }
                    Start-Sleep -Milliseconds 300
                }
                if (-not $stopped) {
                    Write-RescueWarn ('service did not reach Stopped within 15s: ' + $svcName)
                }
            }
            Write-Rescue ('SVC_STOPPED_DISABLED ' + $svcName)
        } catch {
            Write-RescueWarn ('stop ' + $svcName + ': ' + $_.Exception.Message)
        }
        if ($UninstallTunnels) {
            try {
                $tunName = $svcName
                $idx = $svcName.LastIndexOf('$')
                if ($idx -ge 0) { $tunName = $svcName.Substring($idx + 1) }
                $gui = $null
                if ($svcName -like 'AmneziaWGTunnel$*') {
                    $gui = Join-Path $env:ProgramFiles 'AmneziaWG\amneziawg.exe'
                } elseif ($svcName -like 'WireGuardTunnel$*') {
                    $gui = Join-Path $env:ProgramFiles 'WireGuard\wireguard.exe'
                }
                if ((-not [string]::IsNullOrWhiteSpace($gui)) -and (Test-Path -LiteralPath $gui)) {
                    $psi = New-Object System.Diagnostics.ProcessStartInfo
                    $psi.FileName = $gui
                    $psi.Arguments = '/uninstalltunnelservice "' + $tunName + '"'
                    $psi.UseShellExecute = $false
                    $psi.CreateNoWindow = $true
                    $p = New-Object System.Diagnostics.Process
                    $p.StartInfo = $psi
                    try {
                        [void]$p.Start()
                        if (-not $p.WaitForExit(20000)) {
                            try { $p.Kill() } catch { }
                            try { [void]$p.WaitForExit(3000) } catch { }
                            Write-RescueWarn ('uninstall timeout ' + $svcName)
                        } else {
                            Write-Rescue ('UNINSTALL_EXIT=' + $p.ExitCode + ' svc=' + $svcName)
                        }
                    } finally {
                        try { $p.Dispose() } catch { }
                    }
                }
            } catch {
                Write-RescueWarn ('uninstall ' + $svcName + ': ' + $_.Exception.Message)
            }
        }
    }
}

# 11. Reset physical NIC IPv4 DNS to DHCP, strip hosts markers, reload NRPT/Dnscache, flush DNS
Invoke-RescueStep 'reset-dns-nrpt-and-hosts' {
    $nics = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object {
        ($_.Name -notmatch $script:VirtualAdapterPattern) -and
        ($_.InterfaceDescription -notmatch $script:VirtualAdapterPattern)
    })
    foreach ($nic in $nics) {
        try {
            Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue
            Write-Rescue ('DNS_DHCP ' + $nic.Name)
        } catch {
            Write-RescueWarn ('dns ' + $nic.Name + ': ' + $_.Exception.Message)
        }
    }
    try {
        $nrpt = @(Get-DnsClientNrptPolicy -Effective -ErrorAction SilentlyContinue)
        if ($nrpt.Count -gt 0) {
            Write-RescueWarn ('Effective NRPT DNS policy rules detected (' + $nrpt.Count + ') - a stale third-party VPN NRPT rule can block DNS until removed or rebooted.')
        }
    } catch { }
    try { & sc.exe control Dnscache paramchange | Out-Null } catch { }
    try {
        $hostsPath = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
        if (Test-Path -LiteralPath $hostsPath) {
            $text = [System.IO.File]::ReadAllText($hostsPath)
            $lines = $text -split "`r?`n", -1
            $kept = New-Object System.Collections.Generic.List[string]
            $removed = 0
            foreach ($line in $lines) {
                if ($line -match '(?i)vpn-guard') { $removed++; continue }
                $kept.Add($line) | Out-Null
            }
            if ($removed -gt 0) {
                $utf8 = New-Object System.Text.UTF8Encoding $false
                $joined = [string]::Join("`r`n", @($kept))
                [System.IO.File]::WriteAllText($hostsPath, $joined, $utf8)
                Write-Rescue ('HOSTS_STRIPPED=' + $removed)
            }
        }
    } catch {
        Write-RescueWarn ('hosts: ' + $_.Exception.Message)
    }
    try { Clear-DnsClientCache -ErrorAction SilentlyContinue } catch { }
    try { & ipconfig.exe /flushdns | Out-Null } catch { }
}

# 12. Optional full hygiene restore
if ($RestoreAllHygiene) {
    Invoke-RescueStep 'restore-hygiene' {
        $nics = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object {
            ($_.Name -notmatch $script:VirtualAdapterPattern) -and
            ($_.InterfaceDescription -notmatch $script:VirtualAdapterPattern)
        })
        foreach ($nic in $nics) {
            try {
                Enable-NetAdapterBinding -Name $nic.Name -ComponentID 'ms_tcpip6' -ErrorAction SilentlyContinue | Out-Null
            } catch {
                Write-RescueWarn ('ms_tcpip6 ' + $nic.Name + ': ' + $_.Exception.Message)
            }
        }
        try {
            $dnsPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient'
            if (Test-Path -LiteralPath $dnsPol) {
                New-ItemProperty -Path $dnsPol -Name 'DisableSmartNameResolution' -Value 0 -PropertyType DWord -Force | Out-Null
            }
        } catch {
            Write-RescueWarn ('SMHNR: ' + $_.Exception.Message)
        }
        foreach ($svcName in @('lfsvc', 'tzautoupdate')) {
            try {
                Set-Service -Name $svcName -StartupType Manual -ErrorAction SilentlyContinue
            } catch {
                Write-RescueWarn ('svc ' + $svcName + ': ' + $_.Exception.Message)
            }
        }
        $policyPairs = @(
            @{ Path = 'HKLM:\SOFTWARE\Policies\Google\Chrome'; Names = @('DnsOverHttpsMode', 'WebRtcIPHandling') },
            @{ Path = 'HKLM:\SOFTWARE\Policies\Microsoft\Edge'; Names = @('DnsOverHttpsMode', 'WebRtcLocalhostIpHandling') }
        )
        foreach ($pair in $policyPairs) {
            foreach ($nm in @($pair.Names)) {
                try {
                    if (Test-Path -LiteralPath $pair.Path) {
                        Remove-ItemProperty -Path $pair.Path -Name $nm -ErrorAction SilentlyContinue
                    }
                } catch {
                    Write-RescueWarn ('policy ' + $nm + ': ' + $_.Exception.Message)
                }
            }
        }
        Write-Rescue 'HYGIENE_RESTORED'
    }
} else {
    Write-Rescue 'STEP restore-hygiene SKIPPED (pass -RestoreAllHygiene to also revert IPv6/SMHNR/browser policies)'
}

# 13. Real HTTP 200 + body connectivity probe (rejects captive portal redirects; never prints user IP)
$probeStatus = 'SKIPPED'
if (-not $DryRun) {
    $probeStatus = 'FAIL'
    try {
        $curl = Join-Path $env:SystemRoot 'System32\curl.exe'
        if (Test-Path -LiteralPath $curl) {
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $curl
            $psi.Arguments = '--noproxy * -4 --max-time 8 -sS -w " HTTP_CODE=%{http_code}" http://www.msftconnecttest.com/connecttest.txt'
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            $cp = New-Object System.Diagnostics.Process
            $cp.StartInfo = $psi
            try {
                [void]$cp.Start()
                $ot = $cp.StandardOutput.ReadToEndAsync()
                $et = $cp.StandardError.ReadToEndAsync()
                if ($cp.WaitForExit(12000)) {
                    $cp.WaitForExit()
                    $body = [string]$ot.GetAwaiter().GetResult()
                    $null = $et.GetAwaiter().GetResult()
                    if (($cp.ExitCode -eq 0) -and ($body -match 'Microsoft Connect Test') -and ($body -match 'HTTP_CODE=200')) {
                        $probeStatus = 'OK'
                    } elseif ($body -match 'HTTP_CODE=30[1278]') {
                        $probeStatus = 'CAPTIVE_PORTAL'
                    }
                } else {
                    try { $cp.Kill() } catch { }
                }
            } finally {
                try { $cp.Dispose() } catch { }
            }
        }
    } catch {
        Write-RescueWarn ('connect probe: ' + $_.Exception.Message)
    }
} else {
    Write-Rescue '[DRY-RUN] connectivity probe skipped'
}

Write-Rescue ''
if ($DryRun) {
    Write-Rescue 'EMERGENCY_RESTORE_DRY_RUN_OK (dry-run, no changes)'
    Write-Rescue ('WARNINGS=' + $script:WarnCount)
    Write-Rescue '=== END ==='
    exit 0
}

Write-Rescue ('CONNECT_PROBE=' + $probeStatus + ' (msftconnecttest, no IP printed)')
Write-Rescue ('WARNINGS=' + $script:WarnCount)

$exitCode = 0
if (($probeStatus -eq 'OK') -and ($script:WarnCount -eq 0)) {
    Write-Rescue 'EMERGENCY_RESTORE_OK'
    $exitCode = 0
} elseif ($probeStatus -eq 'CAPTIVE_PORTAL') {
    Write-Rescue 'EMERGENCY_RESTORE_PARTIAL (captive portal detected - open Microsoft Edge to sign in to Wi-Fi)'
    $exitCode = 0
} else {
    Write-Rescue 'EMERGENCY_RESTORE_PARTIAL (teardown ran, but warnings occurred or direct probe did not confirm HTTP 200)'
    $exitCode = 1
}

Write-Rescue ''
Write-Rescue 'If the PC still has no internet:'
Write-Rescue '  1. Toggle Wi-Fi OFF/ON once, or re-run with -RestoreAllHygiene (re-enables IPv6/SMHNR).'
Write-Rescue '  2. System Restore GUI: Win+R -> rstrui.exe'
Write-Rescue '  3. WinRE: hold Shift while clicking Restart -> Troubleshoot -> Advanced options -> System Restore'
Write-Rescue '     (BitLocker PCs may ask for your 48-digit recovery key from https://aka.ms/myrecoverykey)'
Write-Rescue '  4. Check for other third-party VPN kill switches (PIA, Proton, Nord, OpenVPN) if still blocked.'
Write-Rescue '=== END ==='
exit $exitCode
