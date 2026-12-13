# Dedicated disposable VM only: run with a filtered, non-administrator token.
param([Parameter(Mandatory=$true)][string]$Installer,[Parameter(Mandatory=$true)][string]$Evidence,[switch]$LifecycleOnly)
$ErrorActionPreference='Stop'
$log=Join-Path $PSScriptRoot 'ui-lifecycle-windows-081-limited.log'
$done=Join-Path $PSScriptRoot 'ui-lifecycle-windows-081-limited.done'
try {
    $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'This scenario must use the installed owner without administrator rights'}
    'PASS Installed owner runs without administrator rights'|Set-Content -Encoding Unicode $log
    & (Join-Path $PSScriptRoot 'filtering_windows.ps1') -Installer $Installer -Evidence $Evidence -SkipInstall -TestCA (Join-Path $PSScriptRoot 'ui-lifecycle-test-ca.pem') -LifecycleOnly:$LifecycleOnly *>> $log
    [IO.File]::WriteAllText($done,'PASS')
} catch {
    $_|Out-String|Add-Content -Encoding UTF8 $log
    [IO.File]::WriteAllText($done,'FAIL')
    exit 1
}
