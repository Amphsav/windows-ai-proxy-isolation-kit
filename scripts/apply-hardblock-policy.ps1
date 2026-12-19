# VPN-Guard v2.4 T-12-III: hard-enforcement pre-launch IP guard.
#
# Purpose: refuse direct claude.exe launch paths that bypass the R033 wrapper.
# Mechanism (Option D per R036 design round):
#   1. IFEO Debugger key on claude.exe basename -> every CreateProcessW
#      launch of claude.exe is redirected to the wrapper first. Wrapper runs
#      pre-launch-ip-guard.ps1 -Mode Block, and on exit 0 re-launches Claude
#      via `explorer.exe shell:AppsFolder\Claude_pzs8sxrjxfjjc!App`.
#      MSIX activation through PSM / IApplicationActivationManager does NOT
#      consult IFEO (MITRE T1546.012, verified by SnipEx project 2024), so
#      the wrapper does not loop.
#   2. AppLocker SCRIPT rule (EnforcementMode Enabled) denies claude.ps1
#      under the fnm_multishells shim path. Catches `claude ...` typed in
#      pwsh/cmd when the user installed Claude Code through fnm/pnpm/npm.
#
# Known gap: Start Menu tile + taskbar pin for Claude bypass IFEO (they use
# PSM activation path, not CreateProcessW). HARD-BLOCK-WIRING.md recommends
# unpinning the native tile after applying hard-block, so only the Guarded
# shortcut remains. Tracked as T-12-IV if a harder enforcement is needed.
#
# Admin-only. Writes HKLM registry, starts AppIDSvc, merges AppLocker policy.
# Opt-in: install.ps1 -HardBlockClaude. Rollback: install.ps1 -RemoveHardBlock
# or remove-hardblock-policy.ps1.

#Requires -Version 5.1
#Requires -RunAsAdministrator

[CmdletBinding()]
param(
    [ValidateSet('Apply', 'Refresh', 'Remove')]
    [string]$Mode = 'Apply',

    [ValidatePattern('^[^''|<>*?]+$')]
    [string]$GuardDir = 'C:\ProgramData\VPN-Guard',

    [switch]$Force,
    [switch]$DryRun
)

$ErrorActionPreference = 'Stop'
if (Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) {
    $PSNativeCommandUseErrorActionPreference = $false
}

# ----- Constants ----------------------------------------------------------

$script:IfeoRoot       = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options'
$script:IfeoClaudeKey  = Join-Path $script:IfeoRoot 'claude.exe'
$script:WrapperName    = 'claude-ifeo-wrapper.cmd'
$script:ScriptRuleName = 'VPN-Guard-Deny-ClaudePs1-FnmShim'
$script:ScriptRulePath = '%OSDRIVE%\Users\*\AppData\Local\fnm_multishells\*\claude.ps1'
$script:ReportSchema   = 'vpn-guard/hardblock-report/v1'

# ----- Helpers ------------------------------------------------------------

function Get-IsoTimestampUtc {
    return (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
}

function Ensure-Directory {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    if (-not (Test-Path -LiteralPath $Path)) {
        New-Item -ItemType Directory -Path $Path -Force | Out-Null
    }
}

function Get-StringSha256 {
    param([string]$Text)
    if ($null -eq $Text) { $Text = '' }
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($bytes)
        return ([BitConverter]::ToString($hash) -replace '-', '')
    } finally {
        $sha.Dispose()
    }
}

function Write-HardBlockLog {
    param([string]$GuardDir, [string]$Line)
    if ([string]::IsNullOrWhiteSpace($GuardDir)) { return }
    $path = Join-Path $GuardDir 'pre-launch-ip-guard.log'
    $ts = Get-IsoTimestampUtc
    try {
        Ensure-Directory -Path $GuardDir
        Add-Content -LiteralPath $path -Value ("[$ts] hardblock: $Line") -Encoding UTF8 -ErrorAction Stop
    } catch { }
}

function Write-HardBlockReport {
    param([string]$GuardDir, [hashtable]$Payload)
    if ([string]::IsNullOrWhiteSpace($GuardDir)) { return }
    $path = Join-Path $GuardDir 'hardblock-report.json'
    try {
        Ensure-Directory -Path $GuardDir
        $json = $Payload | ConvertTo-Json -Depth 6
        Set-Content -LiteralPath $path -Value $json -Encoding UTF8 -ErrorAction Stop
    } catch { }
}

function Get-CurrentIfeoDebugger {
    try {
        if (-not (Test-Path -LiteralPath $script:IfeoClaudeKey)) { return $null }
        $item = Get-ItemProperty -LiteralPath $script:IfeoClaudeKey -ErrorAction SilentlyContinue
        if ($null -ne $item -and $null -ne $item.Debugger) { return [string]$item.Debugger }
        return $null
    } catch { return $null }
}

function Set-IfeoDebugger {
    param([string]$WrapperPath)
    if (-not (Test-Path -LiteralPath $script:IfeoClaudeKey)) {
        New-Item -Path $script:IfeoClaudeKey -Force | Out-Null
    }
    New-ItemProperty -LiteralPath $script:IfeoClaudeKey -Name 'Debugger' -PropertyType String -Value $WrapperPath -Force | Out-Null
}

function Clear-IfeoDebuggerKey {
    if (Test-Path -LiteralPath $script:IfeoClaudeKey) {
        Remove-Item -LiteralPath $script:IfeoClaudeKey -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Set-AppIDSvcAutomatic {
    & sc.exe config appidsvc start= auto | Out-Null
    try { Start-Service -Name AppIDSvc -ErrorAction Stop } catch {
        throw ('Start-Service AppIDSvc failed: ' + $_.Exception.Message + '. Check Services.msc; AppIDSvc must run for AppLocker enforcement (MS Learn: Configure the Application Identity service).')
    }
}

function Set-AppIDSvcManual {
    & sc.exe config appidsvc start= demand | Out-Null
    try { Stop-Service -Name AppIDSvc -Force -ErrorAction SilentlyContinue } catch { }
}

function New-HardBlockPolicyXml {
    $ruleId = [guid]::NewGuid().ToString()
    $sidEveryone = 'S-1-1-0'
    $desc = 'VPN-Guard T-12-III: deny claude.ps1 under fnm_multishells shim path.'
    $xml = @"
<AppLockerPolicy Version="1">
  <RuleCollection Type="Script" EnforcementMode="Enabled">
    <FilePathRule Id="$ruleId" Name="$($script:ScriptRuleName)" Description="$desc" UserOrGroupSid="$sidEveryone" Action="Deny">
      <Conditions>
        <FilePathCondition Path="$($script:ScriptRulePath)" />
      </Conditions>
    </FilePathRule>
  </RuleCollection>
</AppLockerPolicy>
"@
    return $xml
}

function Get-EffectiveAppLockerXml {
    try { return (Get-AppLockerPolicy -Effective -Xml) } catch { return '<AppLockerPolicy Version="1" />' }
}

function Get-LocalAppLockerXml {
    try { return (Get-AppLockerPolicy -Local -Xml) } catch { return '<AppLockerPolicy Version="1" />' }
}

function Test-ScriptRulePresent {
    $eff = Get-EffectiveAppLockerXml
    return ($eff -match [regex]::Escape($script:ScriptRuleName))
}

function Remove-ScriptRuleFromLocalPolicy {
    # Surgical remove: parse Local policy, drop our named rule only, re-apply.
    # On parse failure or absent policy, returns without touching other rules.
    $local = Get-LocalAppLockerXml
    try { $doc = [xml]$local } catch {
        Write-Warning ('Local AppLocker policy unparseable; surgical remove skipped. Manual fix: Set-AppLockerPolicy -XmlPolicy ''<AppLockerPolicy Version="1" />'' if you want to wipe all rules.')
        return $false
    }
    if ($null -eq $doc.AppLockerPolicy) { return $false }
    $modified = $false
    $rcList = @($doc.AppLockerPolicy.RuleCollection)
    foreach ($rc in $rcList) {
        if ($null -ne $rc -and $rc.Type -eq 'Script') {
            $fp = @($rc.FilePathRule)
            foreach ($r in $fp) {
                if ($null -ne $r -and $r.Name -eq $script:ScriptRuleName) {
                    [void]$rc.RemoveChild($r)
                    $modified = $true
                }
            }
        }
    }
    if ($modified) {
        $sw = New-Object System.IO.StringWriter
        $doc.Save($sw)
        try { Set-AppLockerPolicy -XmlPolicy $sw.ToString() -ErrorAction Stop } catch {
            Write-Warning ('Set-AppLockerPolicy (edited) failed: ' + $_.Exception.Message)
            return $false
        }
    }
    return $modified
}

# ----- Actions ------------------------------------------------------------

function Invoke-ApplyHardBlock {
    param([string]$GuardDir, [switch]$Force, [switch]$DryRun)

    $wrapper = Join-Path $GuardDir $script:WrapperName
    if (-not (Test-Path -LiteralPath $wrapper -PathType Leaf)) {
        throw ('Pre-flight FAILED: wrapper not found at ' + $wrapper + '. Re-run install.ps1 so the wrapper is copied to GuardDir.')
    }

    $ifeoBefore      = Get-CurrentIfeoDebugger
    if ($null -ne $ifeoBefore -and -not $Force -and $ifeoBefore -ne $wrapper) {
        throw ('Pre-flight FAILED: IFEO Debugger on claude.exe already set to "' + $ifeoBefore + '" (not ours). Pass -Force to overwrite, or clear manually with remove-hardblock-policy.ps1.')
    }
    $appidBefore     = Get-Service -Name AppIDSvc -ErrorAction SilentlyContinue
    $appidStatusB    = if ($null -ne $appidBefore) { [string]$appidBefore.Status }    else { 'NotFound' }
    $appidStartB     = if ($null -ne $appidBefore) { [string]$appidBefore.StartType } else { 'NotFound' }
    $effBefore       = Get-EffectiveAppLockerXml
    $effBeforeHash   = Get-StringSha256 -Text $effBefore
    $scriptRuleB     = Test-ScriptRulePresent

    if ($DryRun) {
        Write-Output 'HARDBLOCK_APPLY_DRYRUN'
        Write-Output ('  IFEO claude.exe Debugger would be set to: ' + $wrapper)
        Write-Output ('  AppIDSvc would be set Automatic + Started (current ' + $appidStartB + '/' + $appidStatusB + ')')
        Write-Output ('  AppLocker SCRIPT rule "' + $script:ScriptRuleName + '" would be merged (Deny ' + $script:ScriptRulePath + ')')
        return 0
    }

    Set-IfeoDebugger -WrapperPath $wrapper
    Set-AppIDSvcAutomatic
    $policyXml = New-HardBlockPolicyXml
    try { Set-AppLockerPolicy -XmlPolicy $policyXml -Merge -ErrorAction Stop } catch {
        throw ('Set-AppLockerPolicy -Merge failed: ' + $_.Exception.Message)
    }

    Start-Sleep -Seconds 2
    $ifeoAfter       = Get-CurrentIfeoDebugger
    $appidAfter      = Get-Service -Name AppIDSvc
    $effAfter        = Get-EffectiveAppLockerXml
    $effAfterHash    = Get-StringSha256 -Text $effAfter
    $scriptRuleA     = Test-ScriptRulePresent

    $ok = ($ifeoAfter -eq $wrapper) -and ($appidAfter.Status -eq 'Running') -and $scriptRuleA
    $verdict = if ($ok) { 'OK' } else { 'ERROR_POSTFLIGHT' }

    $payload = @{
        schema                  = $script:ReportSchema
        mode                    = 'Apply'
        timestamp               = Get-IsoTimestampUtc
        verdict                 = $verdict
        wrapper                 = $wrapper
        ifeo_before             = $ifeoBefore
        ifeo_after              = $ifeoAfter
        appidsvc_status_before  = $appidStatusB
        appidsvc_start_before   = $appidStartB
        appidsvc_status_after   = [string]$appidAfter.Status
        appidsvc_start_after    = [string]$appidAfter.StartType
        applocker_sha_before    = $effBeforeHash
        applocker_sha_after     = $effAfterHash
        script_rule_before      = $scriptRuleB
        script_rule_after       = $scriptRuleA
        script_rule_name        = $script:ScriptRuleName
        script_rule_path        = $script:ScriptRulePath
    }
    Write-HardBlockReport -GuardDir $GuardDir -Payload $payload
    Write-HardBlockLog -GuardDir $GuardDir -Line ('apply verdict=' + $verdict + ' ifeo=' + ($ifeoAfter -eq $wrapper) + ' appidsvc=' + $appidAfter.Status + ' script_rule=' + $scriptRuleA)

    if ($ok) {
        Write-Output ('HARDBLOCK_APPLY_OK wrapper=' + $wrapper)
        return 0
    }
    Write-Warning ('HARDBLOCK_APPLY_PARTIAL ifeo_ok=' + ($ifeoAfter -eq $wrapper) + ' appidsvc_ok=' + ($appidAfter.Status -eq 'Running') + ' script_rule_ok=' + $scriptRuleA + '. See ' + (Join-Path $GuardDir 'hardblock-report.json') + '.')
    return 1
}

function Invoke-RefreshHardBlock {
    param([string]$GuardDir, [switch]$DryRun)

    $wrapper = Join-Path $GuardDir $script:WrapperName
    if (-not (Test-Path -LiteralPath $wrapper -PathType Leaf)) {
        Write-HardBlockLog -GuardDir $GuardDir -Line ('refresh skipped: wrapper missing at ' + $wrapper)
        Write-Output ('HARDBLOCK_REFRESH_SKIP wrapper_missing=' + $wrapper)
        return 0
    }

    $ifeo        = Get-CurrentIfeoDebugger
    $scriptRule  = Test-ScriptRulePresent
    $ifeoOk      = ($ifeo -eq $wrapper)
    if ($ifeoOk -and $scriptRule) {
        Write-HardBlockLog -GuardDir $GuardDir -Line 'refresh noop: state identical'
        Write-Output 'HARDBLOCK_REFRESH_NOOP state=identical'
        return 0
    }

    if ($DryRun) {
        Write-Output ('HARDBLOCK_REFRESH_DRYRUN needs_reapply=true (ifeo_ok=' + $ifeoOk + ', script_rule_ok=' + $scriptRule + ')')
        return 0
    }

    return (Invoke-ApplyHardBlock -GuardDir $GuardDir -Force -DryRun:$false)
}

function Invoke-RemoveHardBlock {
    param([string]$GuardDir, [switch]$DryRun)

    $ifeoBefore        = Get-CurrentIfeoDebugger
    $appidBefore       = Get-Service -Name AppIDSvc -ErrorAction SilentlyContinue
    $appidStartBefore  = if ($null -ne $appidBefore) { [string]$appidBefore.StartType } else { 'NotFound' }
    $scriptRuleBefore  = Test-ScriptRulePresent

    if ($DryRun) {
        Write-Output 'HARDBLOCK_REMOVE_DRYRUN'
        Write-Output ('  IFEO claude.exe key would be removed (current Debugger=' + $ifeoBefore + ')')
        Write-Output ('  AppLocker SCRIPT rule "' + $script:ScriptRuleName + '" would be dropped from Local policy (current present=' + $scriptRuleBefore + ')')
        Write-Output ('  AppIDSvc would be set Manual + Stopped (current ' + $appidStartBefore + ')')
        return 0
    }

    Clear-IfeoDebuggerKey
    [void](Remove-ScriptRuleFromLocalPolicy)
    Set-AppIDSvcManual

    Start-Sleep -Seconds 2
    $ifeoAfter        = Get-CurrentIfeoDebugger
    $appidAfter       = Get-Service -Name AppIDSvc -ErrorAction SilentlyContinue
    $scriptRuleAfter  = Test-ScriptRulePresent

    $ok = ($null -eq $ifeoAfter) -and (-not $scriptRuleAfter)
    $verdict = if ($ok) { 'OK' } else { 'PARTIAL' }

    $payload = @{
        schema                 = $script:ReportSchema
        mode                   = 'Remove'
        timestamp              = Get-IsoTimestampUtc
        verdict                = $verdict
        ifeo_before            = $ifeoBefore
        ifeo_after             = $ifeoAfter
        appidsvc_start_before  = $appidStartBefore
        appidsvc_start_after   = if ($null -ne $appidAfter) { [string]$appidAfter.StartType } else { 'NotFound' }
        script_rule_before     = $scriptRuleBefore
        script_rule_after      = $scriptRuleAfter
    }
    Write-HardBlockReport -GuardDir $GuardDir -Payload $payload
    Write-HardBlockLog -GuardDir $GuardDir -Line ('remove verdict=' + $verdict + ' ifeo_cleared=' + ($null -eq $ifeoAfter) + ' script_rule_cleared=' + (-not $scriptRuleAfter))

    Write-Output ('HARDBLOCK_REMOVE_' + $verdict + ' ifeo_cleared=' + ($null -eq $ifeoAfter) + ' script_rule_cleared=' + (-not $scriptRuleAfter))
    return 0
}

# ----- Main dispatch ------------------------------------------------------

try {
    switch ($Mode) {
        'Apply'   { $rc = Invoke-ApplyHardBlock   -GuardDir $GuardDir -Force:$Force -DryRun:$DryRun }
        'Refresh' { $rc = Invoke-RefreshHardBlock -GuardDir $GuardDir -DryRun:$DryRun }
        'Remove'  { $rc = Invoke-RemoveHardBlock  -GuardDir $GuardDir -DryRun:$DryRun }
    }
    exit $rc
} catch {
    Write-Error ('apply-hardblock-policy.ps1 failed: ' + $_.Exception.Message)
    try { Write-HardBlockLog -GuardDir $GuardDir -Line ('error mode=' + $Mode + ' msg=' + $_.Exception.Message) } catch { }
    exit 2
}
