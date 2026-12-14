param([ValidateSet('inspect','activate','restore','firewall','stop')][string]$Action, [Parameter(Mandatory=$true)][string]$State)
$ErrorActionPreference = 'Stop'
$env:PSModulePath = [IO.Path]::Combine($PSHOME, 'Modules')
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$OutputEncoding = [Console]::OutputEncoding
$LocalServers = @('127.0.0.1','::1')
$Snapshot = Join-Path $State 'network.json'

function PhysicalAdapters { @(Get-NetAdapter -Physical | Where-Object { $_.Status -eq 'Up' -and $_.HardwareInterface }) }
function SameServers($a,$b) { (@($a) -join ',') -eq (@($b) -join ',') }
function RegistryPath($adapter,$family) {
    $protocol = if ($family -eq 2) { 'Tcpip' } else { 'Tcpip6' }
    'HKLM:\SYSTEM\CurrentControlSet\Services\' + $protocol + '\Parameters\Interfaces\' + ([Guid]$adapter.InterfaceGuid).ToString('B')
}
function WriteSnapshot($value) {
    $temporary = $Snapshot + '.new-' + [Guid]::NewGuid().ToString('N')
    [IO.File]::WriteAllText($temporary, (ConvertTo-Json -InputObject $value -Depth 12), [Text.UTF8Encoding]::new($false))
    Move-Item -LiteralPath $temporary -Destination $Snapshot -Force
}
function ResetDnsFamily($dns) {
    $protocol = if ([int]$dns.AddressFamily -eq 2) { 'ipv4' } else { 'ipv6' }
    $netsh = [IO.Path]::Combine([Environment]::SystemDirectory, 'netsh.exe')
    $arguments = @('interface', $protocol, 'set', 'dnsservers', "name=$([int]$dns.InterfaceIndex)", 'source=dhcp')
    $process = Start-Process -FilePath $netsh -ArgumentList $arguments -WindowStyle Hidden -Wait -PassThru
    if ($process.ExitCode -ne 0) { throw 'Cannot restore automatic DNS for this adapter; retry restoration' }
}
function InspectNetwork {
    $lan = @()
    foreach ($adapter in PhysicalAdapters) {
        foreach ($ip in @(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
            $lan += @{ interface=$adapter.Name; address=$ip.IPAddress; prefix=$ip.PrefixLength }
        }
    }
    $servers = @()
    $active = @(Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | ForEach-Object { $_.ifIndex })
    # Exclude explicitly domain-scoped NRPT rules; VPN general DNS remains visible.
    foreach ($dns in @(Get-DnsClientServerAddress)) {
        if ($dns.InterfaceIndex -in $active) { $servers += @($dns.ServerAddresses) }
    }
    $servers = @($servers | Where-Object { $_ -notin @('fec0:0:0:ffff::1','fec0:0:0:ffff::2','fec0:0:0:ffff::3') } | Select-Object -Unique)
    $other = @($servers | Where-Object { $_ -notin $LocalServers })
    @{ lan=$lan; route=@{ local_default=($servers.Count -gt 0 -and $other.Count -eq 0); tailscale_override=(@($servers | Where-Object { $_ -in @('100.100.100.100','fd7a:115c:a1e0::53') }).Count -gt 0); default_servers=$servers } }
}
# The service calls this at start and every ten seconds. Static DNS servers
# are persistent: a value KORBEN DNS applied and someone changed since (the
# user, an administrator, a VPN client) is left alone, never overridden by an
# automatic pass. Only explicit restoration removes the snapshot.
function ConfigureNetwork {
    $records = @()
    $changed = $false
    $kept = 0
    if (Test-Path -LiteralPath $Snapshot) { $records = @((Get-Content -Raw -LiteralPath $Snapshot | ConvertFrom-Json).records) }
    foreach ($adapter in PhysicalAdapters) {
        foreach ($dns in @(Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex)) {
            $family = [int]$dns.AddressFamily
            if ($family -notin @(2,23)) { continue }
            $applied = if ($family -eq 2) { @('127.0.0.1') } else { @('::1') }
            $guid = $adapter.InterfaceGuid.ToString()
            $record = $records | Where-Object { $_.guid -eq $guid -and $_.family -eq $family } | Select-Object -First 1
            if ($null -eq $record) {
                $registry = RegistryPath $adapter $family
                $static = (Get-ItemProperty -LiteralPath $registry -Name NameServer -ErrorAction SilentlyContinue).NameServer
                $records += @{ guid=$guid; family=$family; servers=@($dns.ServerAddresses); automatic=[string]::IsNullOrWhiteSpace($static); registry=$registry; original=$static; applied=$applied }
                WriteSnapshot @{ records=$records }
            } elseif (!(SameServers $dns.ServerAddresses $record.applied)) {
                $kept++
                continue
            }
            if (!(SameServers $dns.ServerAddresses $applied)) {
                Set-DnsClientServerAddress -InputObject $dns -ServerAddresses $applied
                $changed = $true
            }
        }
    }
    if ($records.Count -eq 0) { throw 'No active physical network adapter was found' }
    if ($changed) { Clear-DnsClientCache }
    @{ applied=$true; kept_changes=$kept; changed=$changed }
}
function RestoreNetwork {
    if (Test-Path -LiteralPath $Snapshot) {
        $records = @((Get-Content -Raw -LiteralPath $Snapshot | ConvertFrom-Json).records)
        if (!$records.Count) { throw 'Empty DNS recovery snapshot' }
        foreach ($record in $records) {
            if (!$record.guid -or $record.family -notin @(2,23) -or !$record.applied) { throw 'Invalid DNS recovery snapshot' }
            $adapter = Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceGuid.ToString() -eq $record.guid } | Select-Object -First 1
            if ($null -eq $adapter) {
                # Restore saved adapter configuration even if a USB NIC was removed.
                $registry = RegistryPath @{InterfaceGuid=$record.guid} $record.family
                if (!(Test-Path -LiteralPath $registry)) { continue }
                $current = (Get-ItemProperty -LiteralPath $registry).NameServer
                if ($current -eq (@($record.applied) -join ',')) {
                    Set-ItemProperty -LiteralPath $registry -Name NameServer -Value ([string]$record.original)
                    $saved = (Get-ItemProperty -LiteralPath $registry -Name NameServer).NameServer
                    if ([string]$saved -ne [string]$record.original) { throw 'Adapter DNS restoration not confirmed' }
                }
                continue
            }
            $dns = Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex | Where-Object { [int]$_.AddressFamily -eq [int]$record.family } | Select-Object -First 1
            if ($null -eq $dns) { throw 'Cannot read the adapter DNS settings; retry restoration' }
            if (!(SameServers $dns.ServerAddresses $record.applied)) { continue }
            if ($record.automatic) { ResetDnsFamily $dns }
            else { Set-DnsClientServerAddress -InputObject $dns -ServerAddresses @($record.servers) }
            for ($attempt=0; $attempt -lt 12; $attempt++) {
                $saved = Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex | Where-Object { [int]$_.AddressFamily -eq [int]$record.family } | Select-Object -First 1
                if ($null -ne $saved -and $(if ($record.automatic) { !(SameServers $saved.ServerAddresses $record.applied) } else { SameServers $saved.ServerAddresses $record.servers })) { break }
                Start-Sleep -Milliseconds 250
            }
            if ($attempt -eq 12) { throw 'Adapter DNS restoration not confirmed; retry restoration' }
        }
        Clear-DnsClientCache
        Remove-Item -LiteralPath $Snapshot
    }
    Get-NetFirewallRule -Group 'KORBEN DNS local sharing' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    @{ restored=$true }
}
function ConfigureFirewall {
    Get-NetFirewallRule -Group 'KORBEN DNS local sharing' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
    $preferences = Get-Content -LiteralPath (Join-Path $State 'preferences.json') -Raw | ConvertFrom-Json
    if (!$preferences.share_lan) { return @{ firewall=$true } }
    $program = Join-Path (Split-Path $PSScriptRoot -Parent) '.runtime\unbound\sbin\unbound.exe'
    foreach ($adapter in PhysicalAdapters) {
        foreach ($ip in @(Get-NetIPAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue)) {
            $octets = [Net.IPAddress]::Parse($ip.IPAddress).GetAddressBytes()
            $private = $octets[0] -eq 10 -or ($octets[0] -eq 172 -and $octets[1] -ge 16 -and $octets[1] -le 31) -or ($octets[0] -eq 192 -and $octets[1] -eq 168)
            $minimum = if ($octets[0] -eq 10) { 8 } elseif ($octets[0] -eq 172) { 12 } else { 16 }
            if (!$private -or $ip.PrefixLength -lt $minimum -or $ip.PrefixLength -gt 32) { continue }
            $networkBytes = [byte[]]::new(4); $remaining = [int]$ip.PrefixLength
            for ($i=0; $i -lt 4; $i++) {
                $bits = [Math]::Min(8,[Math]::Max(0,$remaining)); $maskByte = 256 - [Math]::Pow(2,8-$bits)
                $networkBytes[$i] = [byte]($octets[$i] -band [int]$maskByte); $remaining -= 8
            }
            $remote = ($networkBytes -join '.') + '/' + $ip.PrefixLength
            foreach ($protocol in @('UDP','TCP')) {
                New-NetFirewallRule -DisplayName ('KORBEN DNS ' + $adapter.ifIndex + ' ' + $protocol) -Group 'KORBEN DNS local sharing' -Program $program -Direction Inbound -InterfaceAlias $adapter.Name -Protocol $protocol -LocalPort 53 -LocalAddress $ip.IPAddress -RemoteAddress $remote -Profile Any -Action Allow | Out-Null
            }
        }
    }
    @{ firewall=$true }
}
try {
    $result = switch ($Action) { inspect { InspectNetwork }; activate { ConfigureNetwork }; restore { RestoreNetwork }; stop { Get-NetFirewallRule -Group 'KORBEN DNS local sharing' -ErrorAction SilentlyContinue | Remove-NetFirewallRule; @{stopped=$true;dns_kept=$true} }; firewall { ConfigureFirewall } }
    ConvertTo-Json -InputObject $result -Depth 12 -Compress
} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }
