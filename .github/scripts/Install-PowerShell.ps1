#Requires -Version 5.1
<#
.SYNOPSIS
    CI only. Makes sure that the pwsh used by the next steps is exactly the pinned PowerShell release of the requested line.
.DESCRIPTION
    The GitHub-hosted Windows images ship an older PowerShell 7. Unless pwsh on PATH already is the pinned version, the pinned release is
    downloaded from the official PowerShell release page, its SHA-256 is checked against the value pinned in .github\ci-pins.json (the same
    value appears in the hashes.sha256 asset of the release), it is extracted under RUNNER_TEMP and put first on PATH for the following steps.
    A full extracted copy keeps pwsh.exe inside $PSHOME, which the engine needs to start its child processes.
    It does not connect to a lab or use publication credentials.
.PARAMETER Line
    The PowerShell line to install, for example 7.6. The pinned version and hash of this line come from the pin file.
.PARAMETER PinsPath
    The pin file. Default: .github\ci-pins.json.
.PARAMETER Version
    Overrides the pinned version (with -Sha256).
.PARAMETER Sha256
    Overrides the pinned SHA-256 (with -Version).
.PARAMETER ArchivePath
    Uses this local archive instead of downloading it; it is checked against the pinned SHA-256 all the same.
#>
[CmdletBinding()]
param(
    [string]$Line = '7.6',
    [string]$PinsPath = (Join-Path $PSScriptRoot '..\ci-pins.json'),
    [string]$Version,
    [string]$Sha256,
    [string]$ArchivePath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($Version) -ne [string]::IsNullOrWhiteSpace($Sha256)) { throw 'Give both -Version and -Sha256, or neither.' }
if ([string]::IsNullOrWhiteSpace($Version)) {
    $pins = Get-Content -LiteralPath $PinsPath -Raw -Encoding UTF8 | ConvertFrom-Json
    $pin = @($pins.powerShell | Where-Object { [string]::Equals([string]$_.line, $Line, [StringComparison]::OrdinalIgnoreCase) })
    if ($pin.Count -ne 1) { throw "The pin file has no single PowerShell entry for the line $Line." }
    $Version = [string]$pin[0].version
    $Sha256 = [string]$pin[0].sha256
}
if ($Version -notmatch '\A\d+\.\d+\.\d+\z') { throw "The PowerShell version is not a release version: $Version" }
if ($Sha256 -notmatch '\A[0-9A-Fa-f]{64}\z') { throw 'The pinned SHA-256 is not 64 hexadecimal characters.' }

function Get-PwshVersion {
    $command = Get-Command pwsh -ErrorAction SilentlyContinue
    if (-not $command) { return $null }
    $text = & $command.Source -NoProfile -NonInteractive -Command '$PSVersionTable.PSVersion.ToString()'
    if ($LASTEXITCODE -ne 0) { return $null }
    return [version](($text | Select-Object -First 1) -replace '[-+].*$', '')
}

$current = Get-PwshVersion
if ($current -and $current -eq [version]$Version) {
    Write-Output ('pwsh {0} is the pinned version.' -f $current)
    return
}

$runnerTemp = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { [IO.Path]::GetTempPath() }
$destination = Join-Path $runnerTemp ('pwsh-{0}' -f $Version)
if ($ArchivePath) {
    $zip = $ArchivePath
}
else {
    $zip = Join-Path $runnerTemp ('PowerShell-{0}-win-x64.zip' -f $Version)
    $uri = 'https://github.com/PowerShell/PowerShell/releases/download/v{0}/PowerShell-{0}-win-x64.zip' -f $Version
    Invoke-WebRequest -Uri $uri -OutFile $zip -UseBasicParsing
}
$actual = (Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash
if (-not [string]::Equals($actual, $Sha256, [StringComparison]::OrdinalIgnoreCase)) {
    if (-not $ArchivePath) { Remove-Item -LiteralPath $zip -Force }
    throw "The PowerShell archive does not match the pinned SHA-256 ($actual)."
}
if (Test-Path -LiteralPath $destination) { throw "The destination already exists and will not be overwritten: $destination" }
Expand-Archive -LiteralPath $zip -DestinationPath $destination
if (-not (Test-Path -LiteralPath (Join-Path $destination 'pwsh.exe') -PathType Leaf)) { throw 'The archive does not contain pwsh.exe.' }
if (-not $env:GITHUB_PATH) { throw 'The GitHub Actions path file is missing.' }
$destination | Out-File -LiteralPath $env:GITHUB_PATH -Encoding utf8 -Append
Write-Output ('PowerShell {0} extracted to {1} and added to PATH for the next steps.' -f $Version, $destination)
