# VPN-Guard v2 process closer.
# Closes named AI processes. Chrome is included only with -IncludeChrome.
# Never closes msedge. A real close requires -ConfirmKill. -WhatIf only lists targets.
# Command lines are not written to the log.

param(
    [switch]$IncludeChrome,
    [switch]$WhatIf,
    [switch]$ConfirmKill
)

$ErrorActionPreference = 'Stop'
if (Get-Variable -Name PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) {
    $PSNativeCommandUseErrorActionPreference = $false
}
. (Join-Path $PSScriptRoot 'VPNGuard-Common.ps1')

if ($MyInvocation.InvocationName -eq '.') { return }

Stop-AiProcesses -IncludeChrome:$IncludeChrome -WhatIf:$WhatIf -ConfirmKill:$ConfirmKill
exit $script:LastGuardExit
