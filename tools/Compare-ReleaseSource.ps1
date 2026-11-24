#Requires -Version 7.5
<#
.SYNOPSIS
    Compares a release ZIP with the source tree committed in git, byte for byte, and states what that proves.

.DESCRIPTION
    For every file of the ZIP the script reads the file committed at -Commit (package\<path>, and CHANGELOG.md of the repository root) straight from the git object
    database, without a checkout and without any line-ending conversion, and compares the bytes. The configuration file is the one file that the package builder
    changes: its environment values are emptied, so it is compared with the committed file after the same changes. Nothing from the ZIP or from the commit is executed.

    Result REPRODUCIBLE: the ZIP holds exactly the files that the package builder takes from that commit, and every one has the committed bytes.
    What it proves: the content of the ZIP is the committed source. What it does not prove: the machine or the build environment that made the ZIP, the bytes of the
    ZIP container itself (entry order, time stamps, compression), or that the commit is the one that was reviewed. Compare the commit with the tag and the merged pull request.

    The ZIP has one top folder named PraRemoteMailbox-<version>, the version being the one of the commit.

.PARAMETER ZipPath
    The release ZIP.
.PARAMETER Commit
    The commit, tag or branch of the repository to compare with. Default: HEAD.
.PARAMETER RepositoryPath
    The git repository. Default: the parent of this script's folder.
.PARAMETER OutputPath
    Optional JSON report (never overwritten).

.NOTES
    Exit code 0: reproducible. 1: the ZIP differs from the commit. 2: the comparison could not be made.
    Author  : Nicolas Fabert
    Version : 3.2.0
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$ZipPath,
    [string]$Commit = 'HEAD',
    [string]$RepositoryPath,
    [string]$OutputPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$maximumEntryBytes = 512MB
$maximumTotalBytes = 2GB
# The keys the package builder empties in the configuration file, with the number of times each one appears (tools\New-PraPackage.ps1).
$emptiedKeys = @(
    @{ Key = 'DomainController'; Count = 1 }, @{ Key = 'SearchBase'; Count = 1 }, @{ Key = 'GroupDN'; Count = 2 }, @{ Key = 'CsvPath'; Count = 2 },
    @{ Key = 'RoutingDomain'; Count = 1 }, @{ Key = 'Server'; Count = 1 }, @{ Key = 'TenantId'; Count = 1 }, @{ Key = 'Organization'; Count = 1 },
    @{ Key = 'AppId'; Count = 1 }, @{ Key = 'CertificateThumbprint'; Count = 1 }, @{ Key = 'UserPrincipalName'; Count = 1 }
)
$configurationPath = 'config/PraRemoteMailbox.config.psd1'

function Invoke-Git {
    param([Parameter(Mandatory)][string[]]$Argument, [switch]$Binary)
    $info = [Diagnostics.ProcessStartInfo]::new('git')
    $info.ArgumentList.Add('-C'); $info.ArgumentList.Add($script:Repository)
    foreach ($item in $Argument) { $info.ArgumentList.Add($item) }
    $info.RedirectStandardOutput = $true; $info.RedirectStandardError = $true; $info.UseShellExecute = $false; $info.CreateNoWindow = $true
    $process = [Diagnostics.Process]::Start($info)
    try {
        $memory = [IO.MemoryStream]::new()
        $errorTask = $process.StandardError.ReadToEndAsync()
        $process.StandardOutput.BaseStream.CopyTo($memory)
        $process.WaitForExit()
        if ($process.ExitCode -ne 0) { throw ('git {0} failed: {1}' -f ($Argument -join ' '), $errorTask.GetAwaiter().GetResult().Trim()) }
        if ($Binary) { , $memory.ToArray() } else { [Text.Encoding]::UTF8.GetString($memory.ToArray()) }
    }
    finally { $process.Dispose() }
}

function Get-Sha256Text {
    param([Parameter(Mandatory)][byte[]]$Bytes)
    [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($Bytes)).ToLowerInvariant()
}

function ConvertTo-PackagedConfiguration {
    <# The committed configuration as the package builder writes it: the environment values emptied, UTF-8 with a byte order mark. #>
    param([Parameter(Mandatory)][byte[]]$Bytes)
    $skip = if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 0xEF -and $Bytes[1] -eq 0xBB -and $Bytes[2] -eq 0xBF) { 3 } else { 0 }
    $text = [Text.UTF8Encoding]::new($false).GetString($Bytes, $skip, $Bytes.Length - $skip)
    foreach ($item in $emptiedKeys) {
        $pattern = "(?m)^(\s*$($item.Key)\s*=\s*)'([^']*)'"
        if ([regex]::Matches($text, $pattern).Count -ne $item.Count) { throw "The key $($item.Key) must appear $($item.Count) time(s) in the committed configuration." }
        $text = [regex]::Replace($text, $pattern, '$1''''')
    }
    $text = [regex]::Replace($text, "(?m)^(\s*Environment\s*=\s*)'[^']*'", '$1''PROD''')
    $text = [regex]::Replace($text, "(?m)^(\s*ExcludeTrusteeSamAccountNames\s*=\s*)@\([^)]*\)", '$1@(''Administrator'')')
    $encoding = [Text.UTF8Encoding]::new($true)
    $preamble = $encoding.GetPreamble()
    $body = $encoding.GetBytes($text)
    $result = [byte[]]::new($preamble.Length + $body.Length)
    [Array]::Copy($preamble, 0, $result, 0, $preamble.Length)
    [Array]::Copy($body, 0, $result, $preamble.Length, $body.Length)
    , $result
}

$exitCode = 2
try {
    if ($Commit -notmatch '\A[A-Za-z0-9][A-Za-z0-9._/\-]{0,99}\z') { throw 'The commit must be a commit id, a tag or a branch name.' }
    if (-not $RepositoryPath) { $RepositoryPath = Join-Path $PSScriptRoot '..' }
    $script:Repository = [IO.Path]::GetFullPath($RepositoryPath)
    $ZipPath = [IO.Path]::GetFullPath($ZipPath)
    if (-not (Test-Path -LiteralPath $ZipPath -PathType Leaf)) { throw "The ZIP does not exist: $ZipPath" }
    if ($OutputPath) {
        $OutputPath = [IO.Path]::GetFullPath($OutputPath)
        if (Test-Path -LiteralPath $OutputPath) { throw "The report already exists and is not overwritten: $OutputPath" }
    }
    $sha = (Invoke-Git -Argument @('rev-parse', '--verify', '--end-of-options', ($Commit + '^{commit}'))).Trim()
    if ($sha -notmatch '\A[0-9a-f]{40}\z') { throw 'git did not return a commit id.' }

    # The committed files that can be in the ZIP: package\ (as the root of the ZIP) and CHANGELOG.md of the repository root.
    $listing = Invoke-Git -Argument @('ls-tree', '-r', '-z', '--full-tree', $sha, '--', 'package', 'CHANGELOG.md')
    $committed = [Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($record in $listing.Split([char]0, [StringSplitOptions]::RemoveEmptyEntries)) {
        $match = [regex]::Match($record, '\A(?<mode>\d+) (?<type>\w+) (?<oid>[0-9a-f]{40})\t(?<path>.+)\z')
        if (-not $match.Success -or $match.Groups['type'].Value -ne 'blob' -or $match.Groups['mode'].Value -eq '120000') { continue }
        $path = $match.Groups['path'].Value
        $relative = if ($path -ceq 'CHANGELOG.md') { 'CHANGELOG.md' } elseif ($path.StartsWith('package/', [StringComparison]::Ordinal)) { $path.Substring(8) } else { continue }
        $committed[$relative] = $match.Groups['oid'].Value
    }
    if (-not $committed.ContainsKey('module/PRA.Common.psm1')) { throw 'The commit has no package\module\PRA.Common.psm1.' }
    $commonBytes = Invoke-Git -Argument @('cat-file', 'blob', $committed['module/PRA.Common.psm1']) -Binary
    $versionMatch = [regex]::Match([Text.Encoding]::UTF8.GetString($commonBytes), "(?m)^\`$script:ToolVersion\s*=\s*'([0-9]+\.[0-9]+\.[0-9]+)'")
    if (-not $versionMatch.Success) { throw 'The tool version was not found in the committed common module.' }
    $version = $versionMatch.Groups[1].Value
    $expectedTop = 'PraRemoteMailbox-' + $version

    $results = [Collections.Generic.List[object]]::new()
    $zipSha256 = (Get-FileHash -LiteralPath $ZipPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $total = [long]0
    $tops = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $archive = [IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        foreach ($entry in $archive.Entries) {
            if ($entry.FullName.EndsWith('/', [StringComparison]::Ordinal)) { continue }
            $slash = $entry.FullName.IndexOf('/')
            if ($slash -lt 1) { $results.Add([pscustomobject]@{ Path = $entry.FullName; Status = 'Refused'; Detail = 'outside the top folder' }); continue }
            [void]$tops.Add($entry.FullName.Substring(0, $slash))
            $relative = $entry.FullName.Substring($slash + 1)
            if ($relative.Length -eq 0 -or $relative.Contains('\') -or @($relative.Split('/') | Where-Object { $_ -in '', '.', '..' }).Count -gt 0) {
                $results.Add([pscustomobject]@{ Path = $entry.FullName; Status = 'Refused'; Detail = 'the entry name is not a plain relative path' }); continue
            }
            if (-not $seen.Add($relative)) { $results.Add([pscustomobject]@{ Path = $relative; Status = 'Refused'; Detail = 'duplicate entry' }); continue }
            if ($entry.Length -gt $maximumEntryBytes -or ($total + $entry.Length) -gt $maximumTotalBytes) { throw "The ZIP is larger than this tool accepts: $($entry.FullName)" }
            $total += $entry.Length
            $stream = $entry.Open()
            try {
                $memory = [IO.MemoryStream]::new()
                $buffer = [byte[]]::new(65536)
                while (($read = $stream.Read($buffer, 0, $buffer.Length)) -gt 0) {
                    if ($memory.Length + $read -gt $entry.Length) { throw "A ZIP entry is larger than its declared size: $($entry.FullName)" }
                    $memory.Write($buffer, 0, $read)
                }
                $actual = $memory.ToArray()
            }
            finally { $stream.Dispose() }
            if (-not $committed.ContainsKey($relative)) {
                $results.Add([pscustomobject]@{ Path = $relative; Status = 'NotInCommit'; Detail = 'the commit has no such file'; ZipSha256 = (Get-Sha256Text $actual) }); continue
            }
            $expected = Invoke-Git -Argument @('cat-file', 'blob', $committed[$relative]) -Binary
            $note = ''
            if ($relative -ceq $configurationPath) { $expected = ConvertTo-PackagedConfiguration $expected; $note = 'configuration with its environment values emptied' }
            $zipHash = Get-Sha256Text $actual
            $expectedHash = Get-Sha256Text $expected
            $results.Add([pscustomobject]@{
                Path = $relative; Status = $(if ($zipHash -ceq $expectedHash) { 'Identical' } else { 'Different' }); Detail = $note
                ZipSha256 = $zipHash; ExpectedSha256 = $expectedHash
            })
        }
    }
    finally { $archive.Dispose() }
    if ($results.Count -eq 0) { throw 'The ZIP holds no file.' }
    $problems = [Collections.Generic.List[string]]::new()
    $topNames = [string[]]@($tops)
    [Array]::Sort($topNames, [StringComparer]::Ordinal)
    if ($tops.Count -ne 1 -or -not $tops.Contains($expectedTop)) { $problems.Add(('The top folder of the ZIP is {0}; {1} is expected for the version of the commit.' -f ($topNames -join ', '), $expectedTop)) }
    foreach ($row in @($results | Where-Object Status -ne 'Identical')) { $problems.Add(('{0}: {1}{2}' -f $row.Path, $row.Status, $(if ($row.Detail) { ' (' + $row.Detail + ')' } else { '' }))) }
    $notShipped = [string[]]@($committed.Keys | Where-Object { -not $seen.Contains($_) })
    [Array]::Sort($notShipped, [StringComparer]::Ordinal)
    foreach ($missing in $notShipped) { $problems.Add(('{0}: MissingFromZip (committed at that commit, not in the ZIP)' -f $missing)) }

    $report = [ordered]@{
        Zip = [IO.Path]::GetFileName($ZipPath); ZipSha256 = $zipSha256; Commit = $sha; Version = $version; TopFolder = $expectedTop
        Files = $results.Count; Identical = @($results | Where-Object Status -eq 'Identical').Count; Reproducible = ($problems.Count -eq 0)
        Problems = $problems.ToArray(); CommittedButNotInZip = $notShipped; Results = $results.ToArray()
        Proves = 'The content of the ZIP is the source committed at the commit (the configuration file with its environment values emptied).'
        DoesNotProve = 'The machine or environment that built the ZIP; the bytes of the ZIP container (entry order, time stamps, compression); that the commit is the reviewed one.'
    }
    if ($OutputPath) { [IO.File]::WriteAllText($OutputPath, ((ConvertTo-Json -InputObject $report -Depth 6) -replace "`r?`n", "`n") + "`n", [Text.UTF8Encoding]::new($false)) }
    Write-Output ('ZIP        : {0} (SHA-256 {1})' -f $report.Zip, $zipSha256)
    Write-Output ('Commit     : {0} (version {1})' -f $sha, $version)
    Write-Output ('Files      : {0} in the ZIP, {1} identical to the commit, {2} committed under package\ (or CHANGELOG.md) and not in the ZIP' -f $report.Files, $report.Identical, $notShipped.Count)
    foreach ($problem in $problems) { Write-Output ('Difference : ' + $problem) }
    if ($problems.Count -eq 0) {
        Write-Output 'RESULT: REPRODUCIBLE - the ZIP holds every committed package file and each has the bytes committed at that commit.'
        Write-Output ('Proves     : ' + $report.Proves)
        Write-Output ('Not proven : ' + $report.DoesNotProve)
        $exitCode = 0
    }
    else { Write-Output 'RESULT: DIFFERENT - the ZIP is not the source committed at that commit.'; $exitCode = 1 }
}
catch {
    Write-Output ('RESULT: NOT COMPARED - ' + $_.Exception.Message)
    $exitCode = 2
}
exit $exitCode
