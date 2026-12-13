# Runs helpers/network.ps1 against simulated network cmdlets (pwsh on any OS).
# Usage: pwsh -NoProfile -File tests/network_windows_test.ps1
$ErrorActionPreference = 'Stop'
$helper = Join-Path (Split-Path $PSScriptRoot -Parent) 'helpers/network.ps1'
$state = Join-Path ([IO.Path]::GetTempPath()) ('kdns-ps-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $state | Out-Null
$global:Guid = [Guid]'6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b'
$global:Dhcp = @{ 2 = @('192.168.1.1'); 23 = @('fe80::1') }
$global:Servers = @{ 2 = $global:Dhcp[2]; 23 = $global:Dhcp[23] }
$global:Writes = 0
function global:Get-NetAdapter { [pscustomobject]@{ Name='Ethernet'; Status='Up'; HardwareInterface=$true; ifIndex=7; InterfaceGuid=$global:Guid } }
function global:Get-DnsClientServerAddress {
    if ($global:PendingReads -gt 0) {
        $global:PendingReads--
        if ($global:PendingReads -eq 0) { $global:Servers[2] = $global:Dhcp[2] }
    }
    foreach ($family in 2, 23) { [pscustomobject]@{ InterfaceIndex=7; AddressFamily=$family; ServerAddresses=@($global:Servers[$family]) } }
}
function global:Set-DnsClientServerAddress($InputObject, $ServerAddresses, [switch]$ResetServerAddresses) {
    $global:Writes++
    if ($global:DelayReset -and $ResetServerAddresses -and $InputObject.AddressFamily -eq 2) {
        $global:PendingReads = 3
        return
    }
    if ($global:IgnoreFamily -eq [int]$InputObject.AddressFamily) { return }
    $global:Servers[[int]$InputObject.AddressFamily] = if ($ResetServerAddresses) { $global:Dhcp[[int]$InputObject.AddressFamily] } else { @($ServerAddresses) }
}
function global:Get-ItemProperty { [pscustomobject]@{ NameServer='' } }
function global:Clear-DnsClientCache {}
function global:Get-NetFirewallRule {}
function global:Remove-NetFirewallRule {}
function Invoke-Helper($action) {
    $output = & $helper -Action $action -State $state
    if ($LASTEXITCODE) { throw "network.ps1 $action failed" }
    $output | ConvertFrom-Json
}
function Check($condition, $label) { if (!$condition) { throw "FAILED: $label" }; "ok - $label" }
try {
    $null = Invoke-Helper activate
    Check (($global:Servers[2] -join ',') -eq '127.0.0.1' -and ($global:Servers[23] -join ',') -eq '::1') 'activation points both families at the local resolver'
    $initialWrites = $global:Writes
    $null = Invoke-Helper activate
    Check ($global:Writes -eq $initialWrites) 'a periodic pass changes nothing when the setting is intact'
    $global:Servers[2] = @('9.9.9.9')
    $result = Invoke-Helper activate
    Check (($global:Servers[2] -join ',') -eq '9.9.9.9') 'a DNS changed after activation is not overwritten automatically'
    Check ($result.kept_changes -eq 1) 'the kept change is reported'
    $null = Invoke-Helper restore
    Check (($global:Servers[2] -join ',') -eq '9.9.9.9' -and ($global:Servers[23] -join ',') -eq 'fe80::1') 'restore keeps the change and returns the untouched family to DHCP'
    Check (!(Test-Path (Join-Path $state 'network.json'))) 'restore deletes the snapshot'
    $null = Invoke-Helper activate
    Check (($global:Servers[2] -join ',') -eq '127.0.0.1') 'enabling again takes the adapter over'
    $global:IgnoreFamily = 23
    $null = & $helper -Action restore -State $state 2>$null
    Check ($LASTEXITCODE -eq 1 -and (Test-Path (Join-Path $state 'network.json'))) 'unconfirmed IPv6 write retains the recovery snapshot'
    $global:IgnoreFamily = 0
    $global:Servers[2] = @('192.168.7.7')
    $global:LASTEXITCODE = 0
    $null = Invoke-Helper restore
    Check (($global:Servers[2] -join ',') -eq '192.168.7.7' -and ($global:Servers[23] -join ',') -eq 'fe80::1') 'retry preserves subsequent IPv4 changes and restores IPv6'
    Check (!(Test-Path (Join-Path $state 'network.json'))) 'successful retry removes the snapshot'
    $null = Invoke-Helper activate
    $global:DelayReset = $true
    $initialWrites = $global:Writes
    $result = Invoke-Helper restore
    Check ($result.restored -and $global:PendingReads -eq 0 -and $global:Writes -eq ($initialWrites + 2) -and !(Test-Path (Join-Path $state 'network.json'))) 'delayed DHCP confirmation waits without repeating writes'
} finally {
    Remove-Item -Recurse -Force $state
}
