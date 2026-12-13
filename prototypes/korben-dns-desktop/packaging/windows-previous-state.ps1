$ErrorActionPreference = 'Stop'
$service = Get-Service -Name 'KorbenDNS' -ErrorAction SilentlyContinue
$path = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'KorbenDNS'
try {
    if (!(Test-Path -LiteralPath $path)) { exit 0 }
    $dir = Get-Item -LiteralPath $path -Force
    if (!$dir.PSIsContainer -or ($dir.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Invalid state directory'
    }
    $acl = Get-Acl -LiteralPath $dir.FullName
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if ($owner -notin 'S-1-5-18','S-1-5-32-544' -or !$acl.AreAccessRulesProtected) {
        throw 'Untrusted state directory'
    }
    $registration = Join-Path $dir.FullName 'installation.json'
    if (!(Test-Path -LiteralPath $registration)) { exit 0 }
    $installed = Get-Item -LiteralPath $registration -Force
    if ($installed.PSIsContainer -or ($installed.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Invalid installation record'
    }
    $file = Get-Item -LiteralPath (Join-Path $dir.FullName 'preferences.json') -Force
    if ($file.PSIsContainer -or $file.Length -gt 65536 -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Invalid preferences file'
    }
    $enabled = ([IO.File]::ReadAllText($file.FullName) | ConvertFrom-Json).enabled
    if ($enabled -isnot [bool]) { throw 'Invalid DNS state' }
    if ($enabled) { exit 10 }
    exit 11
} catch {
    if ($service) { exit 1 }
    exit 0
}
