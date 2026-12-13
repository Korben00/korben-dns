# Dedicated disposable VM only. Executes Python/Unbound with a filtered token.
param([string]$Lab='Z:\share\kdns-wake082',[ValidateSet('matrix','runtime','recovery')][string]$Mode='matrix',[switch]$Worker,[switch]$ExtrasOnly)
$ErrorActionPreference='Stop'
$done=Join-Path $Lab ($Mode+'.done')
if($Worker){
    try {
        $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
        if($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Expected a non-administrator token'}
        $tests=Join-Path $Lab 'prototypes\korben-dns-desktop\tests'
        $engine='C:\Program Files\KORBEN DNS\engine'
        $arguments=@('-X','utf8','-u',('"'+(Join-Path $tests $(if($Mode -eq 'matrix'){'filter_policy_matrix.py'}elseif($Mode -eq 'runtime'){'filter_runtime_scenarios.py'}else{'recovery_scenarios.py'}))+'"'),'--engine',('"'+$engine+'"'),'--evidence',('"'+(Join-Path $Lab ($Mode+'-windows.json'))+'"'))
        if($Mode -eq 'matrix'){$arguments+=@('--driver',('"'+(Join-Path $Lab 'driver.exe')+'"'),'--full','--network')}
        else{$arguments+=@('--root-state',('"'+(Join-Path $Lab 'root-state')+'"'))}
        if($ExtrasOnly){$arguments+='--extras-only'}
        $process=Start-Process C:\kdns-matrix-python\python.exe -ArgumentList $arguments -Wait -PassThru -RedirectStandardOutput (Join-Path $Lab ($Mode+'.out.log')) -RedirectStandardError (Join-Path $Lab ($Mode+'.err.log'))
        if($process.ExitCode -ne 0){throw "Test exit $($process.ExitCode)"}
        [IO.File]::WriteAllText($done,'PASS')
    } catch { [IO.File]::WriteAllText($done,('FAIL: '+$_));exit 1 }
    exit
}
$task='KorbenDNS-082-'+$Mode
try {
    Remove-Item $done -Force -ErrorAction SilentlyContinue
    # Explicit operator recovery for this disposable VM, so HTTPS list-fetch
    # tests have OS DNS even though no installed application session is open.
    if($Mode -eq 'matrix'){
        $cli='C:\Program Files\KORBEN DNS\engine\bin\dns-personnel.exe'
        $restore=Start-Process $cli -ArgumentList 'restore-network' -Wait -PassThru -RedirectStandardOutput (Join-Path $Lab 'network-recovery.out') -RedirectStandardError (Join-Path $Lab 'network-recovery.err')
        if($restore.ExitCode -ne 0){throw 'Disposable VM network recovery failed'}
    }
    $action=New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -File "'+$PSCommandPath+'" -Lab "'+$Lab+'" -Mode '+$Mode+' -Worker'+$(if($ExtrasOnly){' -ExtrasOnly'}else{''}))
    $principal=New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $task -Action $action -Principal $principal -Force|Out-Null
    Start-ScheduledTask -TaskName $task
    $end=(Get-Date).AddMinutes(12)
    while(-not(Test-Path $done) -and (Get-Date)-lt$end){Start-Sleep -Milliseconds 500}
    if(Test-Path (Join-Path $Lab ($Mode+'.out.log'))){Get-Content -Encoding UTF8 (Join-Path $Lab ($Mode+'.out.log'))}
    if(Test-Path (Join-Path $Lab ($Mode+'.err.log'))){Get-Content -Encoding UTF8 (Join-Path $Lab ($Mode+'.err.log'))}
    if(-not(Test-Path $done) -or (Get-Content -Raw $done).Trim() -ne 'PASS'){throw ('Test failed: '+$(if(Test-Path $done){Get-Content -Raw $done}else{'timeout'}))}
} finally { Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction SilentlyContinue }
