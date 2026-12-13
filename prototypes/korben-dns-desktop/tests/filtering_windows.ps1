# Only for the dedicated disposable Windows VM. Restores original preferences.
param([Parameter(Mandatory=$true)][string]$Installer,[Parameter(Mandatory=$true)][string]$Evidence,[string]$Version='0.8.3',[switch]$SkipInstall,[string]$TestCA='C:\ProgramData\KorbenDNS\tls\ca.pem',[switch]$LifecycleOnly)
$ErrorActionPreference='Stop'
$B='C:\Program Files\KORBEN DNS\engine\bin\dns-personnel.exe'
$results=[System.Collections.Generic.List[string]]::new()
$original=$null
$uiProcess=$null
function Invoke-DNS([string[]]$Arguments) {
    # The controller uses the Windows GUI subsystem so it never flashes a
    # console. PowerShell's direct invocation need not wait for such binaries.
    $out=Join-Path $env:TEMP ('korben-filter-'+[guid]::NewGuid().ToString('N'))
    $err=$out+'.err'
    try {
        $process=Start-Process -FilePath $B -ArgumentList $Arguments -Wait -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
        $stdout=Get-Content -Raw -Encoding UTF8 -LiteralPath $out
        if($process.ExitCode -ne 0){throw (($Arguments -join ' ')+': '+(Get-Content -Raw -Encoding UTF8 -LiteralPath $err)+$stdout)}
        return ($stdout | ConvertFrom-Json)
    } finally {Remove-Item -Force -ErrorAction SilentlyContinue -LiteralPath $out,$err}
}
function Save-Preferences($Value) {
    $file=Join-Path $env:TEMP 'korben-filter-test-prefs.json'
    try {
        [IO.File]::WriteAllText($file,($Value|ConvertTo-Json -Depth 30 -Compress),[Text.UTF8Encoding]::new($false))
        $null=Invoke-DNS -Arguments @('configure','--file',$file)
    } finally {Remove-Item -Force -ErrorAction SilentlyContinue $file}
}
function Wait-For([scriptblock]$Predicate,[int]$Seconds=90) {
    $script:lastFilterTestError=$null
    $end=(Get-Date).AddSeconds($Seconds)
    do {try {if(&$Predicate){return}}catch{$script:lastFilterTestError=$_.Exception.Message};Start-Sleep -Milliseconds 500}while((Get-Date)-lt$end)
    throw "Condition timed out: $script:lastFilterTestError"
}
function Pass([string]$Name){$results.Add($Name);Write-Output "PASS $Name"}
function Test-Stopped {
    return (Get-Service KorbenDNS).Status -eq 'Stopped' -and
        @(Get-Process -Name unbound,dns-personnel -ErrorAction SilentlyContinue).Count -eq 0
}
function Test-DoH {
    $query=[Collections.Generic.List[byte]]::new()
    $query.AddRange([byte[]](0x4b,0x44,1,0,0,1,0,0,0,0,0,0))
    foreach($label in 'doubleclick.net'.Split('.')){$query.Add([byte]$label.Length);$query.AddRange([Text.Encoding]::ASCII.GetBytes($label))}
    $query.AddRange([byte[]](0,0,1,0,1))
    $wire=Join-Path $env:TEMP 'korben-filter-query.bin';$reply=$wire+'.reply'
    $curl='C:\Program Files\KORBEN DNS\engine\tools\curl.exe'
    try {
        [IO.File]::WriteAllBytes($wire,$query.ToArray())
        foreach($method in @('GET','POST')) {
            $url='https://127.0.0.1:8443/dns-query'
            $arguments=@('--disable','--fail','--silent','--show-error','--http2','--ssl-revoke-best-effort','--noproxy','*','--max-time','10','--cacert',$TestCA,'--output',$reply,'--write-out','%{http_code} %{http_version}')
            if($method -eq 'GET'){$url+='?dns='+[Convert]::ToBase64String($query.ToArray()).TrimEnd('=').Replace('+','-').Replace('/','_')}
            else{$arguments+=@('--header','Content-Type: application/dns-message','--data-binary',('@'+$wire))}
            $http=& $curl @arguments $url
            if($LASTEXITCODE -ne 0 -or $http -ne '200 2'){throw "DoH $method failed: $http"}
            $bytes=[IO.File]::ReadAllBytes($reply)
            if(($bytes[3] -band 15) -ne 3){throw "DoH $method did not block"}
        }
    } finally {Remove-Item -Force -ErrorAction SilentlyContinue $wire,$reply}
}
try {
    if(-not $SkipInstall){
        $install=Start-Process -FilePath $Installer -ArgumentList '/S' -PassThru -Wait
        if($install.ExitCode -ne 0){throw "Installer exit $($install.ExitCode)"}
    }
    Wait-For {Test-Stopped}
    # QUERY_CONFIG is deliberately not part of the owner's SCM grants. The
    # read-only registry value checks demand start without broadening rights.
    if((Get-ItemPropertyValue 'HKLM:\SYSTEM\CurrentControlSet\Services\KorbenDNS' -Name Start) -ne 3){throw 'Service is still automatic'}
    $networkBefore=Get-DnsClientServerAddress|Select-Object InterfaceIndex,AddressFamily,ServerAddresses|ConvertTo-Json -Depth 5 -Compress
    foreach($adapter in @(Get-NetAdapter -Physical|Where-Object Status -eq 'Up')){
        $servers=@(Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex|ForEach-Object ServerAddresses)
        if($servers.Count -eq 0 -or @($servers|Where-Object {$_ -notin @('127.0.0.1','::1')}).Count -gt 0){throw 'System DNS are not exclusively loopback'}
    }
    Pass 'Installation is demand-start and leaves no controller or resolver without the app'
    $uiProcess=Start-Process powershell -ArgumentList '-NoProfile -Command Start-Sleep -Seconds 1800' -PassThru
    $null=Invoke-DNS -Arguments @('attach-ui','--pid',[string]$uiProcess.Id,'--start-enabled','false')
    if((Invoke-DNS -Arguments @('info')).status.running){throw 'Paused startup unexpectedly started DNS'}
    if(@(Get-Process unbound -ErrorAction SilentlyContinue).Count -ne 0){throw 'Unbound running in paused mode'}
    Pass 'Paused startup keeps localhost and has no DNS listener'
    $null=Invoke-DNS -Arguments @('start')
    Wait-For {(Invoke-DNS -Arguments @('info')).status.running}
    $initial=Invoke-DNS -Arguments @('info')
    if($initial.version -ne $Version){throw 'Wrong engine version'}
    $original=$initial.preferences|ConvertTo-Json -Depth 30 -Compress
    $controller=$initial.status.controller_pid
    Pass 'Windows installed owner attaches an application session; real resolver works'
    if(-not $LifecycleOnly){
    $prefs=$original|ConvertFrom-Json
    $prefs.filtering=[pscustomobject]@{enabled=$true;sources=@();allow=@();block=@('example.org')}
    Save-Preferences $prefs
    Wait-For {(Invoke-DNS -Arguments @('probe','--port','53','--name','example.org','--type','A')).rcode -eq 3}
    if((Invoke-DNS -Arguments @('probe','--port','53','--name','www.example.org','--type','A')).rcode -ne 0){throw 'Personal exact rule also blocked subdomain'}
    Pass 'Personal exact block works without lists and preserves subdomains'
    $prefs.filtering.block=@('*.example.org');Save-Preferences $prefs
    Wait-For {(Invoke-DNS -Arguments @('probe','--port','53','--name','example.org','--type','A')).rcode -eq 0}
    if((Invoke-DNS -Arguments @('probe','--port','53','--name','www.example.org','--type','A')).rcode -ne 3){throw 'Personal wildcard did not block subdomain'}
    Pass 'Personal wildcard preserves apex and blocks descendants'
    $prefs.filtering.block=@('||example.org^','doubleclick.net');Save-Preferences $prefs
    Wait-For {(Invoke-DNS -Arguments @('probe','--port','53','--name','example.org','--type','A')).rcode -eq 3}
    if((Invoke-DNS -Arguments @('check-filter','--name','www.example.org')).reason -ne 'user_block'){throw 'Personal Adblock scope missing'}
    Test-DoH
    Pass 'Personal Adblock and exact rules apply through Windows DNS and verified HTTP/2 DoH'
    $prefs.filtering.allow=@('example.org');Save-Preferences $prefs
    Wait-For {(Invoke-DNS -Arguments @('probe','--port','53','--name','example.org','--type','A')).rcode -eq 0}
    $prefs.filtering.allow=@();$prefs.filtering.block=@();Save-Preferences $prefs
    if((Invoke-DNS -Arguments @('probe','--port','53','--name','example.org','--type','A')).rcode -ne 0){throw 'Removing personal block did not unblock'}
    Pass 'Always-allow and personal-rule removal apply live'
    $prefs.filtering=[pscustomobject]@{enabled=$true;sources=@([pscustomobject]@{name='AdGuard DNS';url='https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt';enabled=$true});allow=@()}
    Save-Preferences $prefs
    Wait-For {@((Invoke-DNS -Arguments @('info')).filtering.sources|Where-Object {$_.updated_at -gt 0 -and $_.rules -gt 1000}).Count -gt 0}
    Wait-For {(Invoke-DNS -Arguments @('check-filter','--name','doubleclick.net')).blocked}
    foreach($type in @('A','AAAA','HTTPS')){
        $reply=Invoke-DNS -Arguments @('probe','--port','53','--name','doubleclick.net','--type',$type)
        if($reply.rcode -ne 3){throw "Not blocked for $type"}
    }
    Pass 'Official AdGuard DNS list downloaded; A/AAAA/HTTPS blocked by real Windows Unbound'
    Test-DoH
    Pass 'Identical block through Windows verified TLS and HTTP/2 DoH GET/POST'
    $prefs.filtering.allow=@('DOUBLECLICK.NET.')
    Save-Preferences $prefs
    Wait-For {-not (Invoke-DNS -Arguments @('check-filter','--name','ads.doubleclick.net')).blocked}
    $reply=Invoke-DNS -Arguments @('probe','--port','53','--name','doubleclick.net','--type','A')
    if($reply.rcode -ne 0){throw 'User exception did not unblock DNS'}
    Pass 'User exception overrides the list and its subdomain rule'
    $prefs.filtering.allow=@();Save-Preferences $prefs
    Wait-For {(Invoke-DNS -Arguments @('probe','--port','53','--name','doubleclick.net','--type','A')).rcode -eq 3}
    $reply=Invoke-DNS -Arguments @('probe','--port','53','--name','dns-personnel.test','--type','A')
    if($reply.rcode -ne 0){throw 'System routing probe broken'}
    Pass 'Exception removal reapplies blocking; protected routing probe remains available'
    $prefs.filtering.enabled=$false;Save-Preferences $prefs
    $reply=Invoke-DNS -Arguments @('probe','--port','53','--name','doubleclick.net','--type','A')
    if($reply.rcode -ne 0){throw 'Filtering toggle did not release DNS'}
    Pass 'Filtering can be disabled without stopping DNS'
    $final=Invoke-DNS -Arguments @('info')
    if($final.status.controller_pid -ne $controller){throw 'Controller restarted during filtering changes'}
    Pass 'Controller remains stable through full-list loading and live reconfiguration'
    Save-Preferences ($original|ConvertFrom-Json)
    }
    $original=$null
    $null=Invoke-DNS -Arguments @('stop')
    if(@(Get-Process unbound -ErrorAction SilentlyContinue).Count -ne 0){throw 'Disable left Unbound running'}
    $disabledDNS=Get-DnsClientServerAddress|Select-Object InterfaceIndex,AddressFamily,ServerAddresses|ConvertTo-Json -Depth 5 -Compress
    if($networkBefore -ne $disabledDNS){throw 'Disable changed DNS away from localhost'}
    Pass 'Disable keeps system DNS on localhost without fallback'
    $null=Invoke-DNS -Arguments @('shutdown-ui')
    Wait-For {Test-Stopped}
    if($uiProcess.HasExited){throw 'UI must still be alive until shutdown confirms'}
    $networkAfter=Get-DnsClientServerAddress|Select-Object InterfaceIndex,AddressFamily,ServerAddresses|ConvertTo-Json -Depth 5 -Compress
    if($networkBefore -ne $networkAfter){throw 'Localhost DNS were changed on Quit'}
    Pass 'Quit confirms controller, guard and resolver stopped and localhost DNS kept without fallback'
    Start-Sleep -Seconds 6
    if(-not(Test-Stopped)){throw 'Service restarted after Quit'}
    Pass 'SCM failure recovery does not restart a deliberately closed session'
    $null=Invoke-DNS -Arguments @('attach-ui','--pid',[string]$uiProcess.Id,'--start-enabled','true')
    Wait-For {(Invoke-DNS -Arguments @('probe','--port','53','--name','health.dns-personnel.test')).rcode -eq 0}
    Pass 'Active startup starts DNS without another Start command'
    Stop-Process -Id $uiProcess.Id -Force;$uiProcess=$null
    Wait-For {Test-Stopped}
    Start-Sleep -Seconds 6
    if(-not(Test-Stopped)){throw 'Orphan service restarted after forced exit'}
    $networkAfter=Get-DnsClientServerAddress|Select-Object InterfaceIndex,AddressFamily,ServerAddresses|ConvertTo-Json -Depth 5 -Compress
    if($networkBefore -ne $networkAfter){throw 'Forced exit changed DNS away from localhost'}
    Pass 'Forced app exit also keeps localhost and leaves no background service'
    [pscustomobject]@{version=$Version;platform='Windows 11 ARM64 VM, x64 application under emulation';passed=$results.ToArray();scope='Real installed service, filtering and DoH; a same-owner test process stands in for UI; original filtering preferences restored'}|ConvertTo-Json -Depth 8|Set-Content -Encoding UTF8 $Evidence
} finally {
    if($null -ne $original){Save-Preferences ($original|ConvertFrom-Json)}
    if($null -ne $uiProcess){Stop-Process -Id $uiProcess.Id -Force -ErrorAction SilentlyContinue}
    if((Get-Service KorbenDNS).Status -ne 'Stopped'){Stop-Service KorbenDNS -ErrorAction SilentlyContinue}
}
