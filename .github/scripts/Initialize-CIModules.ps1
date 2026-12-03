#Requires -Version 5.1
<#
.SYNOPSIS
    CI only. Installs the pinned analysis and test modules and the pinned modules that the tests read from the PowerShell Gallery packages, after checking their hashes.
.DESCRIPTION
    .github\ci-pins.json holds, for each module of its "modules" list (the analysis and test tools) and of its "testModules" list (modules that a test reads
    and that are pinned to one deliberate version), the version and the hash of its .nupkg together. Both lists are installed the same way.
    The package of that exact version is downloaded,
    its SHA-256 (and its SHA-512 as published by the Gallery) must equal the pins, and only then is it extracted under <Destination>\<Name>\<Version>.
    A package that does not match is deleted and stops the step. The folder is put on PSModulePath of the next steps through GITHUB_ENV.
.PARAMETER Destination
    The folder that receives <Name>\<Version> for each module.
.PARAMETER PinsPath
    The pin file. Default: .github\ci-pins.json.
.PARAMETER PackageDirectory
    A folder that already holds <Name>.<Version>.nupkg files; nothing is downloaded. The hashes are checked all the same.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Destination,
    [string]$PinsPath = (Join-Path $PSScriptRoot '..\ci-pins.json'),
    [string]$PackageDirectory
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem

function Assert-PackageHash {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$Pin)
    $sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash
    if (-not [string]::Equals($sha256, [string]$Pin.sha256, [StringComparison]::OrdinalIgnoreCase)) {
        throw "The package of $($Pin.name) $($Pin.version) does not match its pinned SHA-256 ($sha256)."
    }
    $algorithm = [Security.Cryptography.SHA512]::Create()
    try { $sha512 = [Convert]::ToBase64String($algorithm.ComputeHash([IO.File]::ReadAllBytes($Path))) } finally { $algorithm.Dispose() }
    if (-not [string]::Equals($sha512, [string]$Pin.sha512Base64, [StringComparison]::Ordinal)) {
        throw "The package of $($Pin.name) $($Pin.version) does not match its pinned SHA-512 ($sha512)."
    }
}

$pins = Get-Content -LiteralPath $PinsPath -Raw -Encoding UTF8 | ConvertFrom-Json
$destinationFull = [IO.Path]::GetFullPath($Destination)
[void][IO.Directory]::CreateDirectory($destinationFull)
$download = Join-Path ([IO.Path]::GetTempPath()) ('ci-modules-' + [guid]::NewGuid().ToString('N'))
[void][IO.Directory]::CreateDirectory($download)
try {
    $wanted = @($pins.modules)
    if ($pins.PSObject.Properties['testModules']) { $wanted += @($pins.testModules) }
    foreach ($pin in $wanted) {
        if ([string]$pin.name -notmatch '\A[A-Za-z][A-Za-z0-9.]*\z' -or [string]$pin.version -notmatch '\A\d+\.\d+\.\d+\z') { throw 'A module pin has an invalid name or version.' }
        if ([string]$pin.sha256 -notmatch '\A[0-9A-Fa-f]{64}\z' -or [string]$pin.sha512Base64 -notmatch '\A[A-Za-z0-9+/]{86}==\z') { throw "The hash pins of $($pin.name) are not valid." }
        $file = ('{0}.{1}.nupkg' -f $pin.name, $pin.version)
        if ($PackageDirectory) {
            $package = Join-Path $PackageDirectory $file
            if (-not (Test-Path -LiteralPath $package -PathType Leaf)) { throw "The package is missing: $package" }
        }
        else {
            $package = Join-Path $download $file
            Invoke-WebRequest -Uri ('https://www.powershellgallery.com/api/v2/package/{0}/{1}' -f $pin.name, $pin.version) -OutFile $package -UseBasicParsing
        }
        try { Assert-PackageHash -Path $package -Pin $pin }
        catch {
            if (-not $PackageDirectory) { Remove-Item -LiteralPath $package -Force -ErrorAction SilentlyContinue }
            throw
        }
        $target = Join-Path $destinationFull ('{0}\{1}' -f $pin.name, $pin.version)
        if (Test-Path -LiteralPath $target) { Remove-Item -LiteralPath $target -Recurse -Force }
        [IO.Compression.ZipFile]::ExtractToDirectory($package, $target)
        foreach ($packaging in @('_rels', 'package', '[Content_Types].xml', ('{0}.nuspec' -f $pin.name))) {
            $item = Join-Path $target $packaging
            if (Test-Path -LiteralPath $item) { Remove-Item -LiteralPath $item -Recurse -Force }
        }
        $manifest = Join-Path $target ('{0}.psd1' -f $pin.name)
        if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) { throw "The pinned module was not extracted: $manifest" }
        $data = Import-PowerShellDataFile -LiteralPath $manifest
        if ([string]$data.ModuleVersion -cne [string]$pin.version) { throw "The extracted module version does not match: $manifest" }
        Write-Output ('{0} {1} installed from a package that matches its pinned hashes.' -f $pin.name, $pin.version)
    }
}
finally {
    Remove-Item -LiteralPath $download -Recurse -Force -ErrorAction SilentlyContinue
}

if (-not $env:GITHUB_ENV) { throw 'The GitHub Actions environment file is missing.' }
'CI_MODULE_PATH={0}' -f $destinationFull |
    Out-File -LiteralPath $env:GITHUB_ENV -Encoding utf8 -Append
