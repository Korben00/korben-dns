# Elevated orchestration only in the dedicated disposable Windows VM.
param([Parameter(Mandatory=$true)][string]$Installer,[switch]$SkipInstall,[switch]$LifecycleOnly)
$ErrorActionPreference='Stop'
$task='KorbenDNS-081-owner-lifecycle'
$done=Join-Path $PSScriptRoot 'ui-lifecycle-windows-081-limited.done'
try {
    Remove-Item $done -Force -ErrorAction SilentlyContinue
    if(-not $SkipInstall){
        $install=Start-Process -FilePath $Installer -ArgumentList '/S' -PassThru -Wait
        if($install.ExitCode -ne 0){throw "Installer exit $($install.ExitCode)"}
    }
    # Only the public CA is exported for the non-admin test. Never copy keys,
    # IPC tokens, settings or private state into the shared folder.
    Copy-Item 'C:\ProgramData\KorbenDNS\tls\ca.pem' (Join-Path $PSScriptRoot 'ui-lifecycle-test-ca.pem') -Force
    $body=Join-Path $PSScriptRoot 'ui_lifecycle_windows_limited.ps1'
    $evidence=Join-Path $PSScriptRoot 'ui-lifecycle-windows-081.json'
    $arguments="-NoProfile -ExecutionPolicy Bypass -File `"$body`" -Installer `"$Installer`" -Evidence `"$evidence`""
    if($LifecycleOnly){$arguments += " -LifecycleOnly"}
    $action=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arguments
    $principal=New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Force|Out-Null
    Start-ScheduledTask -TaskName $task
    $end=(Get-Date).AddMinutes(9)
    while(-not(Test-Path $done) -and (Get-Date)-lt$end){Start-Sleep -Milliseconds 500}
    Get-Content (Join-Path $PSScriptRoot 'ui-lifecycle-windows-081-limited.log')
    if(-not(Test-Path $done) -or (Get-Content -Raw $done).Trim() -ne 'PASS'){throw 'Non-administrator owner lifecycle test failed'}
} finally {
    Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue
}
