# VPN-Guard v2 task registration.
# Registers Watchdog, Watchdog-Boot, and SleepKill already disabled.
# Refuses to enable them. Does not subscribe to firewall events.
# Disables Cutover and leaves its script as a no-op.

param(
    [switch]$KeepDisabled
)

$ErrorActionPreference = 'Stop'
if (Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) {
    $PSNativeCommandUseErrorActionPreference = $false
}

if (-not $KeepDisabled) {
    Write-Output 'REFUSED: pass -KeepDisabled. Enabling tasks is phase 4.'
    exit 2
}

$root = 'C:\ProgramData\VPN-Guard'
$ps = 'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe'

function New-GuardTaskXml {
    param([string]$Arguments, [string]$Triggers, [string]$Limit)
    $xml = @"
<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>VPN-Guard v2. Disabled until phase 4.</Description>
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
    <Enabled>false</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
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

function Register-DisabledTask {
    param([string]$Name, [string]$Xml)
    Register-ScheduledTask -TaskName $Name -Xml $Xml -Force | Out-Null
    Disable-ScheduledTask -TaskName $Name | Out-Null
    $task = Get-ScheduledTask -TaskName $Name
    if ([string]$task.State -ne 'Disabled') {
        throw ($Name + ' is not Disabled after registration')
    }
    $exported = Export-ScheduledTask -TaskName $Name
    if ($exported -match '2071|2073|EventID=2003|EventID=2004|EventID=2005|EventID=2006|EventID=2008|EventID=2097|Windows Firewall') {
        throw ($Name + ' still contains a firewall trigger')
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
        <Duration>P1D</Duration>
        <StopAtDurationEnd>true</StopAtDurationEnd>
      </Repetition>
      <StartBoundary>2026-12-13T00:00:00</StartBoundary>
      <Enabled>true</Enabled>
      <ScheduleByDay>
        <DaysInterval>1</DaysInterval>
      </ScheduleByDay>
    </CalendarTrigger>
'@

$sleepTriggers = @'
    <EventTrigger>
      <Enabled>true</Enabled>
      <Delay>PT1S</Delay>
      <Subscription>&lt;QueryList&gt;&lt;Query Id="0" Path="System"&gt;&lt;Select Path="System"&gt;*[System[Provider[@Name='Microsoft-Windows-Kernel-Power'] and (EventID=42 or EventID=506)]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;</Subscription>
    </EventTrigger>
'@

$bootArgs = '-NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $root 'vpn-watchdog.ps1') + '" -OnBoot'
$watchArgs = '-NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $root 'vpn-watchdog.ps1') + '"'
$sleepArgs = '-NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $root 'ai-guard.ps1') + '" -IncludeChrome -ConfirmKill'

Register-DisabledTask -Name 'VPN-Guard-Watchdog-Boot' -Xml (New-GuardTaskXml -Arguments $bootArgs -Triggers $bootTriggers -Limit 'PT10M')
Register-DisabledTask -Name 'VPN-Guard-Watchdog' -Xml (New-GuardTaskXml -Arguments $watchArgs -Triggers $watchTriggers -Limit 'PT10M')
Register-DisabledTask -Name 'VPN-Guard-SleepKill' -Xml (New-GuardTaskXml -Arguments $sleepArgs -Triggers $sleepTriggers -Limit 'PT2M')

$cutover = Get-ScheduledTask -TaskName 'VPN-Guard-Cutover' -ErrorAction SilentlyContinue
if ($null -ne $cutover) {
    Disable-ScheduledTask -TaskName 'VPN-Guard-Cutover' | Out-Null
    $cutover = Get-ScheduledTask -TaskName 'VPN-Guard-Cutover'
    Write-Output ('VPN-Guard-Cutover STATE=' + $cutover.State)
}

$names = @('VPN-Guard-Cutover', 'VPN-Guard-Watchdog', 'VPN-Guard-Watchdog-Boot', 'VPN-Guard-SleepKill')
foreach ($name in $names) {
    $task = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    if ($null -eq $task) { continue }
    if ([string]$task.State -ne 'Disabled') { throw ($name + ' ended enabled') }
}
Write-Output 'TASKS_DISABLED=YES'
