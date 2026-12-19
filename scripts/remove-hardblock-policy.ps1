# VPN-Guard v2.4 T-12-III: hard-enforcement rollback.
#
# Thin wrapper over apply-hardblock-policy.ps1 -Mode Remove, with a read-only
# -Diagnostic flag that reports current state without touching anything.
#
# Admin-only for the real remove flow. -Diagnostic runs non-admin.

#Requires -Version 5.1

[CmdletBinding()]
param(
    [switch]$Diagnostic,

    [ValidatePattern('^[^''|<>*?]+$')]
    [string]$GuardDir = 'C:\ProgramData\VPN-Guard',

    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
if (Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) {
    $PSNativeCommandUseErrorActionPreference = $false
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

$ScriptDir = Split-Path -Parent -Path $MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($ScriptDir)) { $ScriptDir = (Get-Location).Path }

$applyScript = Join-Path $ScriptDir 'apply-hardblock-policy.ps1'

if ($Diagnostic) {
    # Read-only probe. No admin, no mutation.
    $ifeoKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\claude.exe'
    $ifeo = $null
    $keyPresent = $false
    try {
        if (Test-Path -LiteralPath $ifeoKey) {
            $keyPresent = $true
            $item = Get-ItemProperty -LiteralPath $ifeoKey -ErrorAction SilentlyContinue
            if ($null -ne $item -and $null -ne $item.Debugger) { $ifeo = [string]$item.Debugger }
        }
    } catch { }

    $appid = Get-Service -Name AppIDSvc -ErrorAction SilentlyContinue
    $eff = ''
    try { $eff = (Get-AppLockerPolicy -Effective -Xml) } catch { $eff = '' }
    $ruleName = 'VPN-Guard-Deny-ClaudePs1-FnmShim'
    $rulePresent = ($eff -match [regex]::Escape($ruleName))
    $report = Join-Path $GuardDir 'hardblock-report.json'
    $reportPresent = Test-Path -LiteralPath $report -PathType Leaf

    $keyStatus       = if ($keyPresent)    { 'present' }      else { 'absent' }
    $ifeoValue       = if ($null -eq $ifeo) { '(none)' }       else { $ifeo }
    $appidStatusStr  = if ($null -ne $appid) { [string]$appid.Status }    else { 'NotInstalled' }
    $appidStartStr   = if ($null -ne $appid) { [string]$appid.StartType } else { 'NotInstalled' }
    $ruleStatus      = if ($rulePresent)    { 'present' }      else { 'absent' }
    $reportPath      = if ($reportPresent)  { $report }        else { '(absent)' }

    Write-Output 'HARDBLOCK_DIAGNOSTIC'
    Write-Output ('  GuardDir             : ' + $GuardDir)
    Write-Output ('  IFEO claude.exe key  : ' + $keyStatus)
    Write-Output ('  IFEO Debugger value  : ' + $ifeoValue)
    Write-Output ('  AppIDSvc Status      : ' + $appidStatusStr)
    Write-Output ('  AppIDSvc StartType   : ' + $appidStartStr)
    Write-Output ('  SCRIPT rule in policy: ' + $ruleStatus)
    Write-Output ('  hardblock-report.json: ' + $reportPath)

    if ($null -ne $ifeo -or $rulePresent) {
        Write-Output ''
        Write-Output 'Remove would: clear IFEO claude.exe key, drop SCRIPT rule from Local AppLocker policy, set AppIDSvc Manual+Stopped.'
    } else {
        Write-Output ''
        Write-Output 'Remove would: no-op (nothing applied).'
    }
    exit 0
}

if (-not (Test-IsAdmin)) {
    Write-Error 'remove-hardblock-policy.ps1 must be run as Administrator (or pass -Diagnostic to inspect state without changing anything).'
    exit 2
}

if (-not (Test-Path -LiteralPath $applyScript -PathType Leaf)) {
    Write-Error ('apply-hardblock-policy.ps1 not found beside this script (expected: ' + $applyScript + '). Reinstall the kit scripts folder.')
    exit 2
}

if ($DryRun) {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $applyScript -Mode Remove -GuardDir $GuardDir -DryRun
} else {
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File $applyScript -Mode Remove -GuardDir $GuardDir
}
exit $LASTEXITCODE
