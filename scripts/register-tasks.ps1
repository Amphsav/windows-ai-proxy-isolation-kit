# VPN-Guard v2 task registration (config-driven).
# Registers VPN-Guard-Watchdog-Boot, VPN-Guard-Watchdog, VPN-Guard-SleepKill, and VPN-Guard-MSIX-Rebuild.
# NEVER subscribes to Windows Firewall events (EventID 2071/2073 storm prevention).
# Usage:
#   -KeepDisabled : registers tasks in Disabled state (staging before cutover)
#   -Enable       : registers AND enables tasks (requires guard to be armed: tunnel service + phase4.ready)

param(
    [switch]$KeepDisabled,
    [switch]$Enable
)

$ErrorActionPreference = 'Stop'
if (Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) {
    $PSNativeCommandUseErrorActionPreference = $false
}
. (Join-Path $PSScriptRoot 'VPNGuard-Common.ps1')

if ($KeepDisabled -and $Enable) {
    Write-Output 'REFUSED: specify either -KeepDisabled or -Enable, not both.'
    exit 2
}
if ((-not $KeepDisabled) -and (-not $Enable)) {
    Write-Output 'REFUSED: pass -KeepDisabled (staging) or -Enable (live armed guard).'
    exit 2
}
if ($Enable -and (-not (Test-GuardArmed))) {
    Write-Output 'REFUSED: -Enable requires an armed guard (tunnel service + phase4.ready). Run install.ps1 first.'
    exit 2
}

$root = $script:GuardDir
$ps = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'
$enabledXml = if ($Enable) { 'true' } else { 'false' }

function New-GuardTaskXml {
    param([string]$Arguments, [string]$Triggers, [string]$Limit)
    $xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>VPN-Guard v2 App-Scoped Kill Switch Watchdog (no firewall EventID triggers).</Description>
  </RegistrationInfo>
  <Triggers>
$Triggers
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>$enabledXml</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>$Limit</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>$ps</Command>
      <Arguments>$Arguments</Arguments>
    </Exec>
  </Actions>
</Task>
"@
    return $xml
}

function Register-GuardTaskSafe {
    param([string]$Name, [string]$Xml)
    Register-ScheduledTask -TaskName $Name -Xml $Xml -Force | Out-Null
    if ($Enable) {
        Enable-ScheduledTask -TaskName $Name | Out-Null
    } else {
        Disable-ScheduledTask -TaskName $Name | Out-Null
    }
    $task = Get-ScheduledTask -TaskName $Name
    $wantState = if ($Enable) { 'Ready' } else { 'Disabled' }
    if ([string]$task.State -ne $wantState) {
        throw ($Name + ' ended in state ' + $task.State + ' (expected ' + $wantState + ')')
    }
    $exported = Export-ScheduledTask -TaskName $Name
    if ($exported -match '2071|2073|EventID=2003|EventID=2004|EventID=2005|EventID=2006|EventID=2008|EventID=2097|Windows Firewall') {
        throw ($Name + ' contains a forbidden firewall event trigger')
    }
    Write-Output ($Name + ' STATE=' + $task.State)
}

$bootTriggers = @'
    <BootTrigger>
      <Enabled>true</Enabled>
      <Delay>PT8S</Delay>
    </BootTrigger>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <Delay>PT8S</Delay>
    </LogonTrigger>
'@

$watchTriggers = @'
    <EventTrigger>
      <Enabled>true</Enabled>
      <Delay>PT8S</Delay>
      <Subscription>&lt;QueryList&gt;&lt;Query Id="0" Path="System"&gt;&lt;Select Path="System"&gt;*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=507)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription>
    </EventTrigger>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Delay>PT8S</Delay>
      <Subscription>&lt;QueryList&gt;&lt;Query Id="0" Path="System"&gt;&lt;Select Path="System"&gt;*[System[Provider[@Name='Microsoft-Windows-Power-Troubleshooter'] and (EventID=1)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription>
    </EventTrigger>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Delay>PT8S</Delay>
      <Subscription>&lt;QueryList&gt;&lt;Query Id="0" Path="Microsoft-Windows-NetworkProfile/Operational"&gt;&lt;Select Path="Microsoft-Windows-NetworkProfile/Operational"&gt;*[System[(EventID=10000)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription>
    </EventTrigger>
    <CalendarTrigger>
      <Repetition>
        <Interval>PT3M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByDay>
        <DaysInterval>1</DaysInterval>
      </ScheduleByDay>
    </CalendarTrigger>
'@

$sleepTriggers = @'
    <EventTrigger>
      <Enabled>true</Enabled>
      <Delay>PT0S</Delay>
      <Subscription>&lt;QueryList&gt;&lt;Query Id="0" Path="System"&gt;&lt;Select Path="System"&gt;*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=42 or EventID=506)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription>
    </EventTrigger>
'@

# T-37: MSIX layout changes (install/update/uninstall of any AppX/MSIX package) can move
# Claude Desktop's %LOCALAPPDATA%\Packages\Claude_<pkgfam>\ path. Existing WFP rules then
# point at the previous path and the new claude.exe escapes the kill switch until the next
# re-arm. This trigger reacts to AppX deployment activity by re-running LockTunnel, which
# re-enumerates Get-AiExeTargets and rebuilds the per-exe VPN-Guard-AIBlock-* rules.
# Channel name is "Microsoft-Windows-AppXDeploymentServer/Operational" (no hyphen before
# Server; verified against the Event Viewer path cited in Microsoft's AppX Troubleshooting
# article and against actual event records). The ID list covers deployment start, success
# and removal across Win10/11 builds observed to date:
#   400  - package removal / general deployment success (Prajwal Desai on Intune, Splunk)
#   603  - deployment started (Splunk, DLEAPP)
#   854  - package install / update success (Splunk primary)
#   855  - deployment finished (Splunk primary)
#   9644 - completed uninstall (malware.news forensics post)
# If a future Windows build renames an ID, add it to the OR list; MultipleInstancesPolicy=
# IgnoreNew already suppresses overlapping rebuilds when e.g. winget installs several
# packages in a row. Non-AI packages still fire the trigger, but LockTunnel's rebuild is
# filtered by Get-AiExeTargets, so the extra runs are no-ops for other software.
$msixTriggers = @'
    <EventTrigger>
      <Enabled>true</Enabled>
      <Delay>PT8S</Delay>
      <Subscription>&lt;QueryList&gt;&lt;Query Id="0" Path="Microsoft-Windows-AppXDeploymentServer/Operational"&gt;&lt;Select Path="Microsoft-Windows-AppXDeploymentServer/Operational"&gt;*[System[(EventID=400 or EventID=603 or EventID=854 or EventID=855 or EventID=9644)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription>
    </EventTrigger>
'@

# T-12-II: PreLaunchIpGuard refreshes the pre-launch-ip-guard JSON+log baseline at login
# and whenever a NetworkProfile transition fires (10000 = network connected). -Mode Report
# always returns exit 0 and never blocks; this Task is diagnostic only. The two Claude
# wrappers (buttons/claude-*-guarded.cmd) run the sidecar in -Mode Block at click time;
# this Task keeps the snapshot current so the first click after a long idle is accurate.
$preGuardTriggers = @'
    <LogonTrigger>
      <Enabled>true</Enabled>
      <Delay>PT8S</Delay>
    </LogonTrigger>
    <EventTrigger>
      <Enabled>true</Enabled>
      <Delay>PT8S</Delay>
      <Subscription>&lt;QueryList&gt;&lt;Query Id="0" Path="Microsoft-Windows-NetworkProfile/Operational"&gt;&lt;Select Path="Microsoft-Windows-NetworkProfile/Operational"&gt;*[System[(EventID=10000)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription>
    </EventTrigger>
'@

$bootArgs = '-NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $root 'vpn-watchdog.ps1') + '" -OnBoot'
$watchArgs = '-NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $root 'vpn-watchdog.ps1') + '"'
$sleepArgs = '-NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $root 'ai-guard.ps1') + '" -IncludeChrome -ConfirmKill'
# T-12-III (R037): dispatcher chains firewall-policy -LockTunnel with apply-hardblock -Mode Refresh.
# If the dispatcher is missing (older install), fall back to firewall-policy directly so the task
# still rebuilds per-exe WFP rules on MSIX install/update/uninstall.
$msixDispatcher = Join-Path $root 'msix-rebuild-dispatcher.ps1'
if (Test-Path -LiteralPath $msixDispatcher) {
    $msixArgs = '-NoProfile -ExecutionPolicy Bypass -File "' + $msixDispatcher + '"'
} else {
    $msixArgs = '-NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $root 'firewall-policy.ps1') + '" -Action LockTunnel'
}
$preGuardArgs = '-NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $root 'pre-launch-ip-guard.ps1') + '" -Mode Report -Quiet'

Register-GuardTaskSafe -Name 'VPN-Guard-Watchdog-Boot' -Xml (New-GuardTaskXml -Arguments $bootArgs -Triggers $bootTriggers -Limit 'PT10M')
Register-GuardTaskSafe -Name 'VPN-Guard-Watchdog' -Xml (New-GuardTaskXml -Arguments $watchArgs -Triggers $watchTriggers -Limit 'PT10M')
Register-GuardTaskSafe -Name 'VPN-Guard-SleepKill' -Xml (New-GuardTaskXml -Arguments $sleepArgs -Triggers $sleepTriggers -Limit 'PT2M')
Register-GuardTaskSafe -Name 'VPN-Guard-MSIX-Rebuild' -Xml (New-GuardTaskXml -Arguments $msixArgs -Triggers $msixTriggers -Limit 'PT5M')
Register-GuardTaskSafe -Name 'VPN-Guard-PreLaunchIpGuard' -Xml (New-GuardTaskXml -Arguments $preGuardArgs -Triggers $preGuardTriggers -Limit 'PT2M')

if ($Enable) {
    Write-Output 'TASKS_ENABLED=YES'
} else {
    Write-Output 'TASKS_DISABLED=YES'
}
