#Requires -Version 7.6
<#
.SYNOPSIS
    Writes the SPDX 2.3 (JSON) software bill of materials and the dependency declaration of a release ZIP, next to the ZIP.

.DESCRIPTION
    Run it at packaging time, on the finished package folder and on the ZIP built from it. It lists what the ZIP ships (the application and every file
    with its SHA-256), the modules and the PowerShell version that the package requires and does not bundle, and the components that build and test it.
    No third-party code or binary is shipped in the ZIP; the statement is written into both files.

    The ZIP and the package folder must hold the same files byte for byte, or the script stops. Release build: every file that the signed manifest
    PackageIntegrity.psd1 lists must equal its entry there. -Unsigned (continuous integration): the committed manifest is not authoritative and is not compared.
    The required versions are read as text from the package itself, the build-side pins from .github\ci-pins.json and the workflows of the repository.

    Two files are written, never over an existing one:
        <zip>.spdx.json              the bill of materials
        <zip base name>-dependencies.md   the dependency declaration for people
    The paths written are returned.

.PARAMETER PackageRoot
    The finished package folder (the one the ZIP was built from).
.PARAMETER ZipPath
    The release ZIP.
.PARAMETER RepositoryRoot
    The repository folder that holds .github (pins and workflows). Default: the parent of this script's folder.
.PARAMETER OutputDirectory
    Where the two files go. Default: the folder of the ZIP.
.PARAMETER Unsigned
    Continuous-integration build: the manifest is not compared with the files.
.PARAMETER Created
    The creation time written in the document. Default: now (UTC).

.EXAMPLE
    .\tools\New-Sbom.ps1 -PackageRoot ..\package\PraRemoteMailbox-X.Y.Z -ZipPath ..\package\PraRemoteMailbox-X.Y.Z.zip

.NOTES
    Author  : Nicolas Fabert
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PackageRoot,
    [Parameter(Mandatory)][string]$ZipPath,
    [string]$RepositoryRoot,
    [string]$OutputDirectory,
    [switch]$Unsigned,
    [datetime]$Created = [datetime]::UtcNow
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

if (-not $RepositoryRoot) { $RepositoryRoot = Join-Path $PSScriptRoot '..' }
$PackageRoot = [IO.Path]::GetFullPath($PackageRoot).TrimEnd('\', '/')
$ZipPath = [IO.Path]::GetFullPath($ZipPath)
$RepositoryRoot = [IO.Path]::GetFullPath($RepositoryRoot).TrimEnd('\', '/')
if (-not (Test-Path -LiteralPath $PackageRoot -PathType Container)) { throw "The package folder does not exist: $PackageRoot" }
if (-not (Test-Path -LiteralPath $ZipPath -PathType Leaf)) { throw "The ZIP does not exist: $ZipPath" }
if (-not $OutputDirectory) { $OutputDirectory = [IO.Path]::GetDirectoryName($ZipPath) }
$OutputDirectory = [IO.Path]::GetFullPath($OutputDirectory)
$zipName = [IO.Path]::GetFileName($ZipPath)
$zipBase = [IO.Path]::GetFileNameWithoutExtension($ZipPath)
$sbomPath = Join-Path $OutputDirectory ($zipName + '.spdx.json')
$declarationPath = Join-Path $OutputDirectory ($zipBase + '-dependencies.md')
foreach ($target in @($sbomPath, $declarationPath)) {
    if (Test-Path -LiteralPath $target) { throw "The file already exists; existing files are never overwritten: $target" }
}

function Get-FileDigest {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    $sha1 = [Security.Cryptography.SHA1]::HashData($Bytes)
    $sha256 = [Security.Cryptography.SHA256]::HashData($Bytes)
    [pscustomobject]@{ Sha1 = [Convert]::ToHexString($sha1).ToLowerInvariant(); Sha256 = [Convert]::ToHexString($sha256).ToLowerInvariant() }
}

function ConvertTo-SpdxId {
    param([Parameter(Mandatory)][string]$Text)
    'SPDXRef-' + ($Text -replace '[^A-Za-z0-9.\-]', '-')
}

# The files of the package folder, by relative path (forward slashes).
$folderFiles = [Collections.Generic.SortedDictionary[string, object]]::new([StringComparer]::Ordinal)
foreach ($file in Get-ChildItem -LiteralPath $PackageRoot -Recurse -File -Force) {
    if ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw "A reparse point is not accepted in the package folder: $($file.FullName)" }
    $relative = $file.FullName.Substring($PackageRoot.Length + 1).Replace('\', '/')
    $folderFiles[$relative] = Get-FileDigest -Bytes ([IO.File]::ReadAllBytes($file.FullName))
}
if ($folderFiles.Count -eq 0) { throw 'The package folder is empty.' }

# The ZIP holds one top folder; its files must be the files of the package folder, byte for byte.
$archive = [IO.Compression.ZipFile]::OpenRead($ZipPath)
try {
    $zipHashes = [Collections.Generic.SortedDictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($entry in $archive.Entries) {
        if ($entry.FullName.EndsWith('/', [StringComparison]::Ordinal)) { continue }
        $slash = $entry.FullName.IndexOf('/')
        if ($slash -lt 1) { throw "A ZIP entry is outside the top folder: $($entry.FullName)" }
        $relative = $entry.FullName.Substring($slash + 1)
        if ($relative.Contains('..') -or $relative.Contains('\') -or $zipHashes.ContainsKey($relative)) { throw "A ZIP entry name is not accepted: $($entry.FullName)" }
        $stream = $entry.Open()
        try {
            $memory = [IO.MemoryStream]::new()
            $stream.CopyTo($memory)
            $zipHashes[$relative] = (Get-FileDigest -Bytes $memory.ToArray()).Sha256
        }
        finally { $stream.Dispose() }
    }
}
finally { $archive.Dispose() }
if ($zipHashes.Count -ne $folderFiles.Count) { throw "The ZIP holds $($zipHashes.Count) files and the package folder $($folderFiles.Count)." }
foreach ($relative in $folderFiles.Keys) {
    if (-not $zipHashes.ContainsKey($relative)) { throw "The ZIP does not hold $relative." }
    if ($zipHashes[$relative] -cne $folderFiles[$relative].Sha256) { throw "The ZIP and the package folder differ for $relative." }
}

# The signed manifest.
$manifestPath = Join-Path $PackageRoot 'PackageIntegrity.psd1'
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { throw 'PackageIntegrity.psd1 is missing from the package folder.' }
$manifest = Import-PowerShellDataFile -LiteralPath $manifestPath
if (-not $Unsigned) {
    foreach ($entry in @($manifest.Files)) {
        $relative = ([string]$entry.Path).Replace('\', '/')
        if (-not $folderFiles.ContainsKey($relative)) { throw "The manifest lists a file that is not shipped: $relative" }
        if ($folderFiles[$relative].Sha256 -cne ([string]$entry.Sha256).ToLowerInvariant()) { throw "A shipped file does not match the signed manifest: $relative" }
    }
}

# What the package declares, read as text.
$common = [IO.File]::ReadAllText((Join-Path $PackageRoot 'module/PRA.Common.psm1'))
$psd1 = [IO.File]::ReadAllText((Join-Path $PackageRoot 'PraRemoteMailbox.psd1'))
function Get-Declared {
    param([Parameter(Mandatory)][string]$Text, [Parameter(Mandatory)][string]$Pattern, [Parameter(Mandatory)][string]$What)
    $match = [regex]::Match($Text, $Pattern)
    if (-not $match.Success) { throw "$What was not found in the package." }
    $match.Groups[1].Value
}
$version = Get-Declared $common "(?m)^\`$script:ToolVersion\s*=\s*'([0-9]+\.[0-9]+\.[0-9]+)'" 'The tool version'
$manifestVersion = Get-Declared $psd1 "(?m)^\s*ModuleVersion\s*=\s*'([0-9.]+)'" 'The module version'
if ($manifestVersion -cne $version) { throw "The module manifest says $manifestVersion and the common module $version." }
$powerShellMinimum = Get-Declared $psd1 "(?m)^\s*PowerShellVersion\s*=\s*'([0-9.]+)'" 'The PowerShell version'
$exoMinimum = Get-Declared $common "(?m)^\`$script:PraMinExoVersion\s*=\s*'([0-9.]+)'" 'The Exchange Online module minimum'
$graphMinimum = Get-Declared $common "(?m)^\`$script:PraMinGraphVersion\s*=\s*'([0-9.]+)'" 'The Microsoft Graph module minimum'
$signer = if ($manifest.ContainsKey('SignerThumbprint')) { [string]$manifest.SignerThumbprint } else { '' }
$zipSha256 = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()

# What builds and tests it.
$pins = Get-Content -LiteralPath (Join-Path $RepositoryRoot '.github/ci-pins.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$actionPins = [Collections.Generic.SortedDictionary[string, object]]::new([StringComparer]::Ordinal)
foreach ($workflow in Get-ChildItem -LiteralPath (Join-Path $RepositoryRoot '.github/workflows') -File | Where-Object { $_.Extension -in '.yml', '.yaml' }) {
    foreach ($line in [IO.File]::ReadAllLines($workflow.FullName)) {
        $match = [regex]::Match($line, '\buses:\s*(?<name>[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@(?<sha>[0-9a-f]{40})\s*#\s*(?<tag>v\d+\.\d+\.\d+)')
        if (-not $match.Success) { continue }
        $name = $match.Groups['name'].Value
        $repository = ($name.Split('/') | Select-Object -First 2) -join '/'
        $key = '{0}@{1}' -f $repository, $match.Groups['tag'].Value
        if (-not $actionPins.ContainsKey($key)) { $actionPins[$key] = [pscustomobject]@{ Repository = $repository; Sha = $match.Groups['sha'].Value; Tag = $match.Groups['tag'].Value } }
    }
}

function New-SpdxPackage {
    param(
        [Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)][string]$Name, [string]$Version, [string]$Supplier = 'NOASSERTION',
        [string]$DownloadLocation = 'NOASSERTION', [string]$Sha256, [string]$License = 'NOASSERTION', [string]$Purl,
        [string]$Purpose = 'LIBRARY', [string]$Comment, [switch]$WithFiles, [string]$VerificationCode
    )
    $package = [ordered]@{ SPDXID = $Id; name = $Name }
    if ($Version) { $package['versionInfo'] = $Version }
    $package['supplier'] = $Supplier
    $package['downloadLocation'] = $DownloadLocation
    $package['filesAnalyzed'] = [bool]$WithFiles
    if ($WithFiles) {
        $package['packageVerificationCode'] = [ordered]@{ packageVerificationCodeValue = $VerificationCode }
        $package['licenseInfoFromFiles'] = @('NOASSERTION')
    }
    if ($Sha256) { $package['checksums'] = @([ordered]@{ algorithm = 'SHA256'; checksumValue = $Sha256.ToLowerInvariant() }) }
    $package['licenseConcluded'] = $License
    $package['licenseDeclared'] = $License
    $package['copyrightText'] = 'NOASSERTION'
    $package['primaryPackagePurpose'] = $Purpose
    if ($Purl) { $package['externalRefs'] = @([ordered]@{ referenceCategory = 'PACKAGE-MANAGER'; referenceType = 'purl'; referenceLocator = $Purl }) }
    if ($Comment) { $package['comment'] = $Comment }
    $package
}

$packages = [Collections.Generic.List[object]]::new()
$relationships = [Collections.Generic.List[object]]::new()
$files = [Collections.Generic.List[object]]::new()
$rootId = 'SPDXRef-Package-PraRemoteMailbox'
$fileSha1 = [string[]]@($folderFiles.Values | ForEach-Object { $_.Sha1 })
[Array]::Sort($fileSha1, [StringComparer]::Ordinal)
$verification = [Convert]::ToHexString([Security.Cryptography.SHA1]::HashData([Text.Encoding]::ASCII.GetBytes(($fileSha1 -join '')))).ToLowerInvariant()
$rootComment = 'Release ZIP {0}. The checksum is the ZIP. {1} files, each with its SHA-256 below; no third-party code or binary is shipped.' -f $zipName, $folderFiles.Count
if ($signer) { $rootComment += " Publisher certificate thumbprint $signer." }
$packages.Add((New-SpdxPackage -Id $rootId -Name 'PraRemoteMailbox' -Version $version -Supplier 'Person: Nico77600' `
    -DownloadLocation "https://github.com/Nico77600/PraRemoteMailbox/releases/download/v$version/$zipName" -Sha256 $zipSha256 -License 'MIT' -Purpose 'APPLICATION' `
    -Purl "pkg:github/Nico77600/PraRemoteMailbox@v$version" -WithFiles -VerificationCode $verification `
    -Comment $rootComment))
$relationships.Add([ordered]@{ spdxElementId = 'SPDXRef-DOCUMENT'; relationshipType = 'DESCRIBES'; relatedSpdxElement = $rootId })
$index = 0
foreach ($relative in $folderFiles.Keys) {
    $index++
    $fileId = 'SPDXRef-File-{0:D4}' -f $index
    $files.Add([ordered]@{
        SPDXID = $fileId; fileName = './' + $relative
        checksums = @([ordered]@{ algorithm = 'SHA1'; checksumValue = $folderFiles[$relative].Sha1 }, [ordered]@{ algorithm = 'SHA256'; checksumValue = $folderFiles[$relative].Sha256 })
        licenseConcluded = 'NOASSERTION'; licenseInfoInFiles = @('NOASSERTION'); copyrightText = 'NOASSERTION'
    })
    $relationships.Add([ordered]@{ spdxElementId = $rootId; relationshipType = 'CONTAINS'; relatedSpdxElement = $fileId })
}

$required = @(
    @{ Name = 'PowerShell'; Version = $powerShellMinimum; Supplier = 'Organization: Microsoft Corporation'; Purpose = 'APPLICATION'; Purl = 'pkg:github/PowerShell/PowerShell'; Note = 'PowerShell 7, Core edition, on the administration servers. Not bundled.' }
    @{ Name = 'ActiveDirectory'; Version = ''; Supplier = 'Organization: Microsoft Corporation'; Purpose = 'LIBRARY'; Purl = ''; Note = 'RSAT module of Windows on the Active Directory side. A Windows component; not bundled.' }
    @{ Name = 'ADSync'; Version = ''; Supplier = 'Organization: Microsoft Corporation'; Purpose = 'LIBRARY'; Purl = ''; Note = 'Module of Microsoft Entra Connect Sync, on the synchronisation server. Not bundled.' }
    @{ Name = 'ExchangeOnlineManagement'; Version = $exoMinimum; Supplier = 'Organization: Microsoft Corporation'; Purpose = 'LIBRARY'; Purl = 'pkg:nuget/ExchangeOnlineManagement'; Note = 'Cloud side. Not bundled.' }
    @{ Name = 'Microsoft.Graph.Authentication'; Version = $graphMinimum; Supplier = 'Organization: Microsoft Corporation'; Purpose = 'LIBRARY'; Purl = 'pkg:nuget/Microsoft.Graph.Authentication'; Note = 'Cloud side. Not bundled; both Graph modules in one version.' }
    @{ Name = 'Microsoft.Graph.Users'; Version = $graphMinimum; Supplier = 'Organization: Microsoft Corporation'; Purpose = 'LIBRARY'; Purl = 'pkg:nuget/Microsoft.Graph.Users'; Note = 'Cloud side. Not bundled; both Graph modules in one version.' }
)
foreach ($item in $required) {
    $id = ConvertTo-SpdxId ('Required-' + $item.Name)
    $purl = if ($item.Purl -and $item.Version -and $item.Purl.StartsWith('pkg:nuget', [StringComparison]::Ordinal)) { '{0}@{1}?repository_url=https://www.powershellgallery.com/api/v2' -f $item.Purl, $item.Version } elseif ($item.Purl) { $item.Purl } else { '' }
    $comment = if ($item.Version) { 'Required, at least version {0}. {1}' -f $item.Version, $item.Note } else { 'Required. {0}' -f $item.Note }
    $packages.Add((New-SpdxPackage -Id $id -Name $item.Name -Supplier $item.Supplier -Purpose $item.Purpose -Purl $purl -Comment $comment))
    $relationships.Add([ordered]@{ spdxElementId = $rootId; relationshipType = 'DEPENDS_ON'; relatedSpdxElement = $id; comment = 'Required at run time, not bundled.' })
}

foreach ($pin in @($pins.powerShell | Where-Object { $_.role -eq 'primary' })) {
    $id = ConvertTo-SpdxId ('Build-PowerShell-' + $pin.version)
    $packages.Add((New-SpdxPackage -Id $id -Name 'PowerShell (continuous integration)' -Version ([string]$pin.version) -Supplier 'Organization: Microsoft Corporation' `
        -DownloadLocation ('https://github.com/PowerShell/PowerShell/releases/download/v{0}/PowerShell-{0}-win-x64.zip' -f $pin.version) -Sha256 ([string]$pin.sha256) -License 'MIT' -Purpose 'APPLICATION' `
        -Purl ('pkg:github/PowerShell/PowerShell@v{0}' -f $pin.version) -Comment 'Runs the tests and builds the package. Not shipped. The checksum is the archive.'))
    $relationships.Add([ordered]@{ spdxElementId = $id; relationshipType = 'BUILD_DEPENDENCY_OF'; relatedSpdxElement = $rootId })
}
$buildModules = @(@($pins.modules | ForEach-Object { [pscustomobject]@{ Pin = $_; Comment = 'Analysis and test module of the continuous integration. Not shipped. The checksum is the package.' } }))
if ($pins.PSObject.Properties['testModules']) {
    $buildModules += @($pins.testModules | ForEach-Object { [pscustomobject]@{ Pin = $_; Comment = 'Module that a test of the continuous integration reads, pinned to one version on purpose. Not shipped. The checksum is the package.' } })
}
foreach ($buildModule in $buildModules) {
    $pin = $buildModule.Pin
    $id = ConvertTo-SpdxId ('Build-' + $pin.name + '-' + $pin.version)
    $packages.Add((New-SpdxPackage -Id $id -Name ([string]$pin.name) -Version ([string]$pin.version) -Supplier 'NOASSERTION' `
        -DownloadLocation ('https://www.powershellgallery.com/api/v2/package/{0}/{1}' -f $pin.name, $pin.version) -Sha256 ([string]$pin.sha256) -Purpose 'LIBRARY' `
        -Purl ('pkg:nuget/{0}@{1}?repository_url=https://www.powershellgallery.com/api/v2' -f $pin.name, $pin.version) -Comment $buildModule.Comment))
    $relationships.Add([ordered]@{ spdxElementId = $id; relationshipType = 'BUILD_DEPENDENCY_OF'; relatedSpdxElement = $rootId })
}
foreach ($pin in $actionPins.Values) {
    $id = ConvertTo-SpdxId ('Build-Action-' + $pin.Repository + '-' + $pin.Tag)
    $packages.Add((New-SpdxPackage -Id $id -Name ([string]$pin.Repository) -Version ([string]$pin.Tag) -Supplier 'NOASSERTION' `
        -DownloadLocation ('https://github.com/{0}/archive/{1}.zip' -f $pin.Repository, $pin.Sha) -Purpose 'LIBRARY' -Purl ('pkg:github/{0}@{1}' -f $pin.Repository, $pin.Sha) `
        -Comment ('GitHub Actions step of the workflows, pinned to commit {0}. Not shipped.' -f $pin.Sha)))
    $relationships.Add([ordered]@{ spdxElementId = $id; relationshipType = 'BUILD_DEPENDENCY_OF'; relatedSpdxElement = $rootId })
}

$namespaceTail = '{0}-{1}' -f $zipBase, $zipSha256.Substring(0, 32)
$document = [ordered]@{
    spdxVersion = 'SPDX-2.3'
    dataLicense = 'CC0-1.0'
    SPDXID = 'SPDXRef-DOCUMENT'
    name = $zipBase
    documentNamespace = 'https://github.com/Nico77600/PraRemoteMailbox/spdx/' + $namespaceTail
    creationInfo = [ordered]@{
        created = $Created.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [Globalization.CultureInfo]::InvariantCulture)
        creators = @("Tool: PraRemoteMailbox-New-Sbom-$version")
        comment = $(if ($Unsigned) { 'Unsigned continuous-integration build; never a release.' } else { 'Generated from the package folder, the ZIP and the signed manifest PackageIntegrity.psd1.' })
    }
    packages = $packages.ToArray()
    files = $files.ToArray()
    relationships = $relationships.ToArray()
}
$json = ConvertTo-Json -InputObject $document -Depth 10
[IO.Directory]::CreateDirectory($OutputDirectory) | Out-Null
$utf8 = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText($sbomPath, ($json -replace "`r?`n", "`n") + "`n", $utf8)

$declaration = [Text.StringBuilder]::new()
[void]$declaration.AppendLine("# PRA Remote Mailbox $version - dependency declaration").AppendLine()
[void]$declaration.AppendLine("Release ZIP: $zipName").AppendLine("ZIP SHA-256: $zipSha256")
if ($signer) { [void]$declaration.AppendLine("Publisher certificate thumbprint: $signer") }
[void]$declaration.AppendLine().AppendLine('The ZIP ships no third-party code and no third-party binary. Its files, each with its SHA-256, are listed in the signed manifest PackageIntegrity.psd1 inside the ZIP and in the bill of materials ' + $zipName + '.spdx.json.').AppendLine()
[void]$declaration.AppendLine('## Required to run (not bundled)').AppendLine().AppendLine('| Component | Minimum | Note |').AppendLine('| --- | --- | --- |')
foreach ($item in $required) { [void]$declaration.AppendLine(('| {0} | {1} | {2} |' -f $item.Name, $(if ($item.Version) { $item.Version } else { '-' }), $item.Note)) }
[void]$declaration.AppendLine().AppendLine('## Used to build and test (not shipped)').AppendLine().AppendLine('| Component | Version | SHA-256 or commit |').AppendLine('| --- | --- | --- |')
foreach ($pin in @($pins.powerShell | Where-Object { $_.role -eq 'primary' })) { [void]$declaration.AppendLine(('| PowerShell (CI) | {0} | {1} |' -f $pin.version, $pin.sha256.ToLowerInvariant())) }
foreach ($pin in $buildModules.Pin) { [void]$declaration.AppendLine(('| {0} | {1} | {2} |' -f $pin.name, $pin.version, $pin.sha256.ToLowerInvariant())) }
foreach ($pin in $actionPins.Values) { [void]$declaration.AppendLine(('| {0} (GitHub Actions) | {1} | {2} |' -f $pin.Repository, $pin.Tag, $pin.Sha)) }
[IO.File]::WriteAllText($declarationPath, ($declaration.ToString() -replace "`r?`n", "`n"), $utf8)
$sbomPath
$declarationPath
