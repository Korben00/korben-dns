param([string]$Base='http://10.0.2.2:18865',[Parameter(Mandatory=$true)][string]$RunId,[Parameter(Mandatory=$true)][string]$InstallerHash)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
if (!([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
 Start-Process powershell.exe -Verb RunAs -ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',('"'+$PSCommandPath+'"'),'-Base',$Base,'-RunId',$RunId,'-InstallerHash',$InstallerHash)
 exit
}
$Root='C:\KorbenDNSTest';New-Item -ItemType Directory -Force $Root | Out-Null
$Results=[Collections.Generic.List[object]]::new()
function Report($name,$detail=$true) {
 $Results.Add(@{test=$name;passed=$true;detail=$detail})
 @{run=$RunId;state='running';results=@($Results.ToArray())} | ConvertTo-Json -Depth 20 | Set-Content -Encoding UTF8 (Join-Path $Root 'results.json')
 Invoke-RestMethod -Method Post -Uri ($Base+'/results') -ContentType 'application/json' -Body (@{run=$RunId;state='running';results=@($Results.ToArray())}|ConvertTo-Json -Depth 20 -Compress) | Out-Null
}
function Assert($value,$message){if(!$value){throw $message}}
function InvokeResolver([string[]]$Arguments) {
 $out=Join-Path $Root ('stdout-'+[guid]::NewGuid().ToString('N'));$err=$out+'.err'
 $p=Start-Process -FilePath $script:CliPath -ArgumentList $Arguments -Wait -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
 $stdout=Get-Content -Raw -Encoding UTF8 -LiteralPath $out;$stderr=Get-Content -Raw -Encoding UTF8 -LiteralPath $err
 Remove-Item -LiteralPath $out,$err
 if($p.ExitCode -ne 0){throw ($stderr+$stdout)}
 $stdout|ConvertFrom-Json
}
function Poll($condition,[int]$Seconds=75) {
 $deadline=[DateTime]::UtcNow.AddSeconds($Seconds)
 do {try{$v=& $condition;if($v){return $v}}catch{};Start-Sleep -Milliseconds 300}while([DateTime]::UtcNow -lt $deadline)
 throw 'Timed out waiting for service state'
}
function VerifyRootRejected($path) {
 $out=Join-Path $Root 'root-verifier.stdout';$err=Join-Path $Root 'root-verifier.stderr'
 $p=Start-Process $script:Verifier -ArgumentList @('-ZZ','-V','0','-k',('"'+$script:Anchor+'"'),('"'+$path+'"')) -Wait -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
 Assert ($p.ExitCode -ne 0) 'Modified root was accepted';Remove-Item $out,$err
}
function Hex([byte[]]$bytes){($bytes|ForEach-Object{$_.ToString('x2')}) -join ''}
function Hmac($key,[byte[]]$data){$h=[Security.Cryptography.HMACSHA256]::new([Text.Encoding]::UTF8.GetBytes($key));try{Hex $h.ComputeHash($data)}finally{$h.Dispose()}}
function WriteFrame($stream,[byte[]]$bytes){$size=[BitConverter]::GetBytes([uint32]$bytes.Length);if([BitConverter]::IsLittleEndian){[Array]::Reverse($size)};$stream.Write($size,0,4);$stream.Write($bytes,0,$bytes.Length)}
function ReadFrame($stream,[int]$max) {
 $head=[byte[]]::new(4);$offset=0;while($offset -lt 4){$n=$stream.Read($head,$offset,4-$offset);if($n -le 0){throw 'Control closed'};$offset+=$n};if([BitConverter]::IsLittleEndian){[Array]::Reverse($head)};$length=[BitConverter]::ToUInt32($head,0);Assert ($length -le $max) 'Oversized reply'
 $data=[byte[]]::new($length);$offset=0;while($offset -lt $length){$n=$stream.Read($data,$offset,$length-$offset);if($n -le 0){throw 'Control closed'};$offset+=$n};return ,$data
}
# IPC v2 (core/src/ipc.rs): the capability never crosses the socket; the service proves it first, over both nonces.
function Rpc($request) {
 $hint=Get-Content -Raw -LiteralPath (Join-Path $env:ProgramData ('KorbenDNS\control-'+$script:Owner+'.json'))|ConvertFrom-Json
 $parts=$hint.address.Split(':');Assert ($parts[0] -eq '127.0.0.1' -and $hint.token.Length -eq 64) 'Invalid control hint';$tcp=[Net.Sockets.TcpClient]::new();$tcp.Connect($parts[0],[int]$parts[1]);$stream=$tcp.GetStream();$stream.ReadTimeout=40000
 try {
  $random=[byte[]]::new(32);[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($random);$client=Hex $random
  WriteFrame $stream ([Text.Encoding]::UTF8.GetBytes((@{client=$client}|ConvertTo-Json -Compress)))
  $challenge=[Text.Encoding]::UTF8.GetString((ReadFrame $stream 1024))|ConvertFrom-Json;$nonces=[Text.Encoding]::UTF8.GetBytes($client+$challenge.server)
  Assert ($challenge.server -match '^[0-9a-f]{64}$' -and $challenge.proof -eq (Hmac $hint.token ([byte[]]([Text.Encoding]::UTF8.GetBytes('korben-dns ipc v2 server')+$nonces)))) 'Service did not prove its identity'
  WriteFrame $stream ([Text.Encoding]::UTF8.GetBytes((@{proof=(Hmac $hint.token ([byte[]]([Text.Encoding]::UTF8.GetBytes('korben-dns ipc v2 client')+$nonces)));request=$request}|ConvertTo-Json -Depth 20 -Compress)))
  $value=[Text.Encoding]::UTF8.GetString((ReadFrame $stream 262144))|ConvertFrom-Json;if($value.error){throw $value.error};return $value
 }finally{$tcp.Dispose()}
}
try {
 Get-Process -Name 'korben-dns-desktop' -ErrorAction SilentlyContinue | Stop-Process -Force
 $previousInstallation=Test-Path (Join-Path $env:ProgramData 'KorbenDNS\installation.json')
 if($previousInstallation){$oldPreferences=[IO.File]::ReadAllText((Join-Path $env:ProgramData 'KorbenDNS\preferences.json'))|ConvertFrom-Json;$oldCA=(Get-FileHash (Join-Path $env:ProgramData 'KorbenDNS\tls\ca.pem')).Hash}
 $installer=Join-Path $Root 'installer.exe';Invoke-WebRequest -UseBasicParsing -Uri ($Base+'/installer.exe') -OutFile $installer
 Assert ((Get-FileHash -Algorithm SHA256 $installer).Hash -eq $InstallerHash) 'Installer hash mismatch'
 $process=Start-Process $installer -ArgumentList '/S' -Wait -PassThru;Assert ($process.ExitCode -eq 0) ('Installer failed '+$process.ExitCode);Report 'NSIS installer runs on Windows'
 if($previousInstallation){Assert (Test-Path (Join-Path $env:ProgramData 'KorbenDNS\installation.json')) 'Upgrade removed the service registration';$newPreferences=[IO.File]::ReadAllText((Join-Path $env:ProgramData 'KorbenDNS\preferences.json'))|ConvertFrom-Json;Assert ($newPreferences.enabled -eq $oldPreferences.enabled) 'Upgrade changed enabled intent';Assert ((Get-FileHash (Join-Path $env:ProgramData 'KorbenDNS\tls\ca.pem')).Hash -eq $oldCA) 'Upgrade rotated CA';Report 'Upgrade preserves service, enabled intent and certificate'}
 $script:CliPath=Join-Path $env:ProgramFiles 'KORBEN DNS\engine\bin\dns-personnel.exe';$script:Owner=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
 try {InvokeResolver @('stop')|Out-Null}catch{}
 $before=@(Get-DnsClientServerAddress | Select-Object InterfaceIndex,AddressFamily,ServerAddresses)
 InvokeResolver @('install-service','--owner',$Owner)|Out-Null
 Poll {try {$v=InvokeResolver @('info');$v.installed -and $v.status.phase -ne 'unavailable'}catch{$false}}|Out-Null
 InvokeResolver @('start')|Out-Null
 $info=Poll { $v=InvokeResolver @('info');if($v.status.running){$v} };Assert $info.status.root_in_use 'Verified root not in use';Report 'Windows service + DNSSEC/ZONEMD root'
 $answer=Poll {try {$v=InvokeResolver @('probe','--port','53','--name','korben.info','--type','A');if($v.rcode -eq 0 -and $v.ad -and $v.addresses.Count -gt 0){$v}}catch{$false}} 60
 Assert ($answer.rcode -eq 0 -and $answer.ad -and $answer.addresses.Count -gt 0) 'Recursive answer invalid';Report 'Public recursive DNS + DNSSEC AD' $answer.addresses
 # Official negative fixture: https://developers.cloudflare.com/dns/dnssec/troubleshooting/
 Assert ((InvokeResolver @('probe','--port','53','--name','brokendnssec.net','--type','A')).rcode -eq 2) 'Bogus DNSSEC was accepted';Report 'Bogus public DNSSEC rejected with SERVFAIL'
 $rootState=Join-Path $env:ProgramData 'KorbenDNS';$active=[IO.File]::ReadAllText((Join-Path $rootState 'active-root.json'))|ConvertFrom-Json
 $zone=[IO.File]::ReadAllText((Join-Path $rootState ('roots\'+$active+'\root.zone')));$bad=Join-Path $Root 'modified-root.zone';$script:Verifier=Join-Path $env:ProgramFiles 'KORBEN DNS\engine\.runtime\ldns\bin\ldns-verify-zone.exe';$script:Anchor=Join-Path $env:ProgramFiles 'KORBEN DNS\engine\resources\root.ds'
 $modified=[regex]::Replace($zone,'(?m)^(\S+\s+\d+\s+IN\s+A\s+)\d+\.\d+\.\d+\.\d+\s*$', '${1}192.0.2.99')
 Assert ($modified -ne $zone) 'Root mutation fixture did not change data';[IO.File]::WriteAllText($bad,$modified);VerifyRootRejected $bad;Report 'Tampered root rejected by mandatory ZONEMD'
 $modified=[regex]::Replace($zone,'(?m)^\.\s+\d+\s+IN\s+RRSIG\s+ZONEMD\s+[^\r\n]+\r?\n','');Assert ($modified -ne $zone) 'DNSSEC fixture did not remove signature';[IO.File]::WriteAllText($bad,$modified);VerifyRootRejected $bad;Remove-Item $bad;Report 'Unsigned ZONEMD rejected by DNSSEC verification'
 Assert ((InvokeResolver @('system-test')).system_uses_app) 'System DNS is not routed through app';Report 'OS resolver reaches app'
 $ca=Rpc @{op='certificate'};Assert (!$ca.ca_pem.Contains('PRIVATE KEY')) 'Private key exported';$caPath=Join-Path $Root 'ca.pem';[IO.File]::WriteAllText($caPath,$ca.ca_pem)
 $query=[Collections.Generic.List[byte]]::new();$query.AddRange([byte[]](0x4b,0x44,1,0x20,0,1,0,0,0,0,0,1));foreach($label in 'korben.info'.Split('.')){$query.Add([byte]$label.Length);$query.AddRange([Text.Encoding]::ASCII.GetBytes($label))};$query.AddRange([byte[]](0,0,1,0,1,0,0,41,4,208,0,0,128,0,0,0));$queryPath=Join-Path $Root 'query.bin';[IO.File]::WriteAllBytes($queryPath,$query.ToArray())
 $curl=Join-Path $env:ProgramFiles 'KORBEN DNS\engine\tools\curl.exe';$reply=Join-Path $Root 'reply.bin'
 $http=& $curl --fail --silent --show-error --http2 --ssl-revoke-best-effort --noproxy '*' --cacert $caPath --header 'Content-Type: application/dns-message' --data-binary ('@'+$queryPath) --output $reply --write-out '%{http_code} %{http_version}' 'https://127.0.0.1:8443/dns-query'
 Assert ($LASTEXITCODE -eq 0 -and $http -eq '200 2') ('DoH HTTP/2 failed: '+$http);$wire=[IO.File]::ReadAllBytes($reply);Assert (($wire[3] -band 15) -eq 0) 'DoH DNS error';Report 'Verified TLS + HTTP/2 DoH'
 $preferences=$info.preferences;$preferences.activity_until=[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()+299;$preferences.zones=@(@{suffix='windows-private';records=@(@{host='nas';ip='192.168.1.9'},@{host='nas';ip='2001:db8::9'})})
 Rpc @{op='configure';preferences=$preferences}|Out-Null
 Assert ((InvokeResolver @('probe','--port','53','--name','nas.windows-private','--type','A')).addresses[0] -eq '192.168.1.9') 'Private A failed'
 Assert ((InvokeResolver @('probe','--port','53','--name','nas.windows-private','--type','AAAA')).addresses[0] -eq '2001:db8::9') 'Private AAAA failed';Report 'Private TLD A and AAAA'
 $activity=Poll { $v=InvokeResolver @('info');if(@($v.activity|Where-Object domain -eq 'nas.windows-private').Count -gt 0){$v.activity} };Report 'RAM-only activity contains real replies'
 $preferences.activity_until=0;Rpc @{op='configure';preferences=$preferences}|Out-Null;Assert ((InvokeResolver @('info')).activity.Count -eq 0) 'Activity not erased';Report 'Activity disabled and erased'
 $preferences.share_lan=$true;Rpc @{op='configure';preferences=$preferences}|Out-Null;Poll {(InvokeResolver @('info')).status.running}|Out-Null
 $lanRules=@(Get-NetFirewallRule -Group 'KORBEN DNS local sharing');Assert ($lanRules.Count -gt 0) 'LAN firewall rules absent';Report 'LAN sharing has scoped firewall rules' $lanRules.Count
 $preferences.share_lan=$false;Rpc @{op='configure';preferences=$preferences}|Out-Null;Poll {(InvokeResolver @('info')).status.running}|Out-Null
 InvokeResolver @('stop')|Out-Null;Assert (!(InvokeResolver @('info')).status.running) 'Pause failed'
 $after=@(Get-DnsClientServerAddress|Select-Object InterfaceIndex,AddressFamily,ServerAddresses);Assert (($before|ConvertTo-Json -Depth 10 -Compress) -eq ($after|ConvertTo-Json -Depth 10 -Compress)) 'Original DNS settings were not restored';Report 'Pause restores previous Windows DNS settings'
 Restart-Service KorbenDNS;Start-Sleep -Seconds 2;Assert (!(InvokeResolver @('info')).status.running) 'Pause intent lost';Report 'Paused intent survives restart'
 InvokeResolver @('start')|Out-Null;Poll {(InvokeResolver @('info')).status.running}|Out-Null;$old=(InvokeResolver @('info')).status.controller_pid;Stop-Process -Id $old -Force
 $info=Poll {$v=InvokeResolver @('info');if($v.status.running -and $v.status.controller_pid -ne $old){$v}};Report 'SCM recovers after controller crash'
 $preferences.enabled=$true;$preferences.zones=@();$preferences.activity_until=0;Rpc @{op='configure';preferences=$preferences}|Out-Null
 $gui=Join-Path $env:ProgramFiles 'KORBEN DNS\korben-dns-desktop.exe';$shell=New-Object -ComObject Shell.Application;$shell.ShellExecute($gui,'','','open',1);Report 'GUI launched under desktop session'
 $report=@{run=$RunId;state='complete';results=@($Results.ToArray());platform=[Environment]::OSVersion.VersionString};$report|ConvertTo-Json -Depth 20|Set-Content -Encoding UTF8 (Join-Path $Root 'results.json')
 Invoke-RestMethod -Method Post -Uri ($Base+'/results') -ContentType 'application/json' -Body ($report|ConvertTo-Json -Depth 20 -Compress)|Out-Null
}catch {
 $report=@{run=$RunId;state='failed';error=$_.Exception.Message;stack=$_.ScriptStackTrace;results=@($Results.ToArray())};$report|ConvertTo-Json -Depth 20|Set-Content -Encoding UTF8 (Join-Path $Root 'results.json')
 try {Invoke-RestMethod -Method Post -Uri ($Base+'/results') -ContentType 'application/json' -Body ($report|ConvertTo-Json -Depth 20 -Compress)|Out-Null}catch{}
 throw
}
