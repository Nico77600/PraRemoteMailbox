#Requires -Version 7.4
<#
.SYNOPSIS
    Monthly watch of what the repository pins and declares. It only reads public data and only reports.
.DESCRIPTION
    Reads the pins of .github/ci-pins.json (CI PowerShell, Pester, PSScriptAnalyzer, the signing certificate), the `uses:` pins of the workflows and the
    minimum versions the package declares. The "testModules" list of the pin file is not compared with the Gallery: those modules are pinned to one version
    on purpose (the version whose files a test checks), so a newer release is not a finding; the newer releases of Microsoft.Graph.Authentication are
    reported against the declared minimum below. The watch asks the public sources (GitHub releases, tags and advisories, the GitHub Advisory Database for the nuget and
    actions ecosystems, the PowerShell Gallery) and writes a job summary table and a JSON result. Nothing is written to GitHub: no issue, no pull request,
    no comment.

    Failure (exit code 1): a pinned version is named by a published advisory, the support of the pinned PowerShell line has ended, the signing
    certificate has expired, a pinned action commit is no longer the commit of its tag, a pin is not a full commit with an exact tag comment, or every
    lookup of one kind of source failed (the watch looked at nothing of that kind).
    Warning: a pinned version is behind the latest release of its line, support or the certificate ends within 90 days, an advisory range cannot be read,
    one lookup failed.
    Information: a newer major exists, the declared minimums have newer releases, the known end of support of the floor leg.
.PARAMETER RepositoryRoot
    The repository folder. Default: two levels above this script.
.PARAMETER OutputDirectory
    Receives dependency-watch.json and dependency-watch.md.
.PARAMETER Today
    The date used for the support dates. Default: today (UTC).
.PARAMETER LoadOnly
    Defines the functions and returns (used by the tests).
#>
[CmdletBinding()]
param(
    [string]$RepositoryRoot = (Join-Path $PSScriptRoot '../..'),
    [string]$OutputDirectory = (Join-Path $RepositoryRoot 'artifacts/dependency-watch'),
    [datetime]$Today = [datetime]::UtcNow.Date,
    [switch]$LoadOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:WatchStats = @{}
$script:WatchCache = @{}

function New-WatchFinding {
    param(
        [Parameter(Mandatory)][ValidateSet('Fail', 'Warn', 'Info')][string]$Level,
        [Parameter(Mandatory)][string]$Component,
        [Parameter(Mandatory)][string]$Message,
        [string]$Url
    )
    [pscustomobject][ordered]@{ Level = $Level; Component = $Component; Message = $Message; Url = $Url }
}

function ConvertTo-WatchVersion {
    <# A release version (x.y.z, an optional leading v) or $null. A pre-release or a text that is not a version gives $null. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $match = [regex]::Match($Text.Trim(), '\Av?(?<n>\d+(?:\.\d+){1,3})\z')
    if (-not $match.Success) { return $null }
    $value = $match.Groups['n'].Value
    if ($value.Split('.').Count -eq 2) { $value += '.0' }
    [version]$value
}

function ConvertTo-WatchLimit {
    <# The limit of an advisory range: a version, with a flag when it is a pre-release (7.0.0-rc.1). $null when it is not a version. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $match = [regex]::Match($Text.Trim(), '\Av?(?<n>\d+(?:\.\d+){1,3})(?<pre>-[0-9A-Za-z.+-]+)?\z')
    if (-not $match.Success) { return $null }
    $value = $match.Groups['n'].Value
    if ($value.Split('.').Count -eq 2) { $value += '.0' }
    [pscustomobject]@{ Version = [version]$value; Pre = $match.Groups['pre'].Success }
}

function Get-WatchRangeState {
    <# 'In', 'Out' or 'Unreadable' for a version against a GitHub advisory range such as ">= 7.5.0, < 7.5.12" (also "<= x", "> x", "= x"). A stable version is above its own pre-release. #>
    param([Parameter(Mandatory)][version]$Version, [AllowNull()][AllowEmptyString()][string]$Range)
    if ([string]::IsNullOrWhiteSpace($Range)) { return 'Unreadable' }
    foreach ($part in $Range.Split(',')) {
        $match = [regex]::Match($part.Trim(), '\A(?<op><=|>=|<|>|=)\s*(?<v>\S+)\z')
        if (-not $match.Success) { return 'Unreadable' }
        $limit = ConvertTo-WatchLimit $match.Groups['v'].Value
        if ($null -eq $limit) { return 'Unreadable' }
        $holds = switch ($match.Groups['op'].Value) {
            '<' { $Version -lt $limit.Version }
            '<=' { if ($limit.Pre) { $Version -lt $limit.Version } else { $Version -le $limit.Version } }
            '>' { if ($limit.Pre) { $Version -ge $limit.Version } else { $Version -gt $limit.Version } }
            '>=' { $Version -ge $limit.Version }
            default { (-not $limit.Pre) -and $Version -eq $limit.Version }
        }
        if (-not $holds) { return 'Out' }
    }
    'In'
}

function Test-WatchVersionInRange {
    param([Parameter(Mandatory)][version]$Version, [AllowNull()][AllowEmptyString()][string]$Range)
    (Get-WatchRangeState -Version $Version -Range $Range) -eq 'In'
}

function Get-WatchAdvisoryHit {
    <# The published advisories (GitHub API objects) that name the version (State Hit) or whose range for the package cannot be read (State Unreadable). With -Package only the entries of those packages count. #>
    param([Parameter(Mandatory)][version]$Version, [AllowNull()][object[]]$Advisory, [string[]]$Package = @())
    foreach ($candidate in @($Advisory)) {
        if ($null -eq $candidate) { continue }
        if ($candidate.PSObject.Properties['withdrawn_at'] -and $candidate.withdrawn_at) { continue }
        $state = ''; $range = ''
        foreach ($vulnerability in @($candidate.vulnerabilities)) {
            if ($null -eq $vulnerability) { continue }
            if ($Package.Count -gt 0) {
                $name = if ($vulnerability.PSObject.Properties['package'] -and $null -ne $vulnerability.package -and $vulnerability.package.PSObject.Properties['name']) { [string]$vulnerability.package.name } else { '' }
                if (-not ($Package | Where-Object { [string]::Equals($_, $name, [StringComparison]::OrdinalIgnoreCase) })) { continue }
            }
            $text = if ($vulnerability.PSObject.Properties['vulnerable_version_range']) { [string]$vulnerability.vulnerable_version_range } else { '' }
            $result = Get-WatchRangeState -Version $Version -Range $text
            if ($result -eq 'In') { $state = 'Hit'; $range = $text; break }
            if ($result -eq 'Unreadable' -and $state -eq '') { $state = 'Unreadable'; $range = $text }
        }
        if ($state) { [pscustomobject]@{ Advisory = $candidate; State = $state; Range = $range } }
    }
}

function Get-WatchAdvisoryFinding {
    param(
        [Parameter(Mandatory)][string]$Component, [Parameter(Mandatory)][version]$Version, [AllowNull()][object[]]$Advisory,
        [string[]]$Package = @(), [Parameter(Mandatory)][ValidateSet('Fail', 'Warn')][string]$HitLevel
    )
    foreach ($hit in @(Get-WatchAdvisoryHit -Version $Version -Advisory $Advisory -Package $Package)) {
        if ($hit.State -eq 'Hit') {
            New-WatchFinding $HitLevel $Component ('A published advisory covers this version: {0} {1}' -f $hit.Advisory.ghsa_id, $hit.Advisory.summary) $hit.Advisory.html_url
        }
        else {
            New-WatchFinding Warn $Component ('The version range of advisory {0} cannot be read (''{1}''): read the advisory and decide.' -f $hit.Advisory.ghsa_id, $hit.Range) $hit.Advisory.html_url
        }
    }
}

function Get-WatchLatestInLine {
    <# The highest release version with the same major (and, with -Minor, minor) as the pinned one, from a list of tags. A tag that is not a release version (codeql-bundle-v2.27.5, a pre-release) is ignored. #>
    param([Parameter(Mandatory)][version]$Pinned, [AllowNull()][string[]]$Tag, [switch]$Minor)
    $best = $null
    foreach ($text in @($Tag)) {
        $version = ConvertTo-WatchVersion $text
        if ($null -eq $version -or $version.Major -ne $Pinned.Major) { continue }
        if ($Minor -and $version.Minor -ne $Pinned.Minor) { continue }
        if ($null -eq $best -or $version -gt $best) { $best = $version }
    }
    $best
}

function Get-WatchPowerShellFinding {
    param(
        [Parameter(Mandatory)]$Pin, [AllowNull()][string[]]$ReleaseTag, [AllowNull()][object[]]$Advisory, [Parameter(Mandatory)][datetime]$Today,
        [AllowNull()][object[]]$PackageAdvisory, [AllowNull()][object[]]$RuntimeAdvisory
    )
    $component = 'PowerShell {0} ({1})' -f $Pin.version, $Pin.role
    $pinned = ConvertTo-WatchVersion ([string]$Pin.version)
    $url = [string]$Pin.source
    $hitLevel = if ($Pin.role -eq 'primary') { 'Fail' } else { 'Warn' }
    $ends = [datetime]::ParseExact([string]$Pin.supportEnds, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    if ($Pin.role -eq 'primary') {
        if ($ends -lt $Today) { New-WatchFinding Fail $component ('Support of the {0} line ended on {1}.' -f $Pin.line, $Pin.supportEnds) $Pin.supportSource }
        elseif ($ends -lt $Today.AddDays(90)) { New-WatchFinding Warn $component ('Support of the {0} line ends on {1}.' -f $Pin.line, $Pin.supportEnds) $Pin.supportSource }
    }
    elseif ($ends -lt $Today) {
        New-WatchFinding Info $component ('Support of the {0} line ended on {1}; this leg only keeps the offered floor tested.' -f $Pin.line, $Pin.supportEnds) $Pin.supportSource
    }
    Get-WatchAdvisoryFinding -Component $component -Version $pinned -Advisory $Advisory -HitLevel $hitLevel
    Get-WatchAdvisoryFinding -Component $component -Version $pinned -Advisory $PackageAdvisory -Package @('Microsoft.PowerShell.SDK', 'System.Management.Automation') -HitLevel $hitLevel
    $runtime = if ($Pin.PSObject.Properties['dotNetRuntime']) { ConvertTo-WatchVersion ([string]$Pin.dotNetRuntime) } else { $null }
    if ($null -ne $runtime) {
        Get-WatchAdvisoryFinding -Component ('{0}, .NET runtime {1}' -f $component, $runtime) -Version $runtime -Advisory $RuntimeAdvisory -Package @('Microsoft.NETCore.App.Runtime.win-x64') -HitLevel $hitLevel
    }
    $latest = Get-WatchLatestInLine -Pinned $pinned -Tag $ReleaseTag -Minor
    if ($null -ne $latest -and $latest -gt $pinned) {
        $level = if ($Pin.role -eq 'primary') { 'Warn' } else { 'Info' }
        New-WatchFinding $level $component ('A newer release of the {0} line exists: {1}. Move the version and the SHA-256 together in .github\ci-pins.json.' -f $Pin.line, $latest) $url
    }
}

function Get-WatchModuleFinding {
    param([Parameter(Mandatory)]$Pin, [AllowNull()][string]$LatestVersion, [AllowNull()][object[]]$Advisory)
    $component = '{0} {1}' -f $Pin.name, $Pin.version
    $pinned = ConvertTo-WatchVersion ([string]$Pin.version)
    Get-WatchAdvisoryFinding -Component $component -Version $pinned -Advisory $Advisory -HitLevel Fail
    $latest = ConvertTo-WatchVersion $LatestVersion
    if ($null -ne $latest -and $latest -gt $pinned) {
        New-WatchFinding Warn $component ('The Gallery has {0}. Read its release notes, then move the version and both hashes together in .github\ci-pins.json.' -f $latest) $Pin.source
    }
}

function Get-WatchActionFinding {
    param(
        [Parameter(Mandatory)]$Pin, [AllowNull()][string[]]$ReleaseTag, [AllowNull()][string]$TagCommit,
        [AllowNull()][object[]]$Advisory
    )
    $component = '{0} {1}' -f $Pin.Name, $Pin.Tag
    $pinned = ConvertTo-WatchVersion $Pin.Tag
    $url = 'https://github.com/{0}/releases/tag/{1}' -f $Pin.Repository, $Pin.Tag
    if (-not [string]::IsNullOrEmpty($TagCommit) -and -not [string]::Equals($TagCommit, $Pin.Sha, [StringComparison]::OrdinalIgnoreCase)) {
        New-WatchFinding Fail $component ('The tag no longer points at the pinned commit (the tag is {0}).' -f $TagCommit) $url
    }
    Get-WatchAdvisoryFinding -Component $component -Version $pinned -Advisory $Advisory -Package @($Pin.Repository) -HitLevel Fail
    $inLine = Get-WatchLatestInLine -Pinned $pinned -Tag $ReleaseTag
    if ($null -ne $inLine -and $inLine -gt $pinned) {
        New-WatchFinding Warn $component ('A newer release of the major {0} exists: {1}. Read the release notes, then change the pin and its tag comment together.' -f $pinned.Major, $inLine) $url
    }
    $highest = $null
    foreach ($text in @($ReleaseTag)) { $version = ConvertTo-WatchVersion $text; if ($null -ne $version -and ($null -eq $highest -or $version -gt $highest)) { $highest = $version } }
    if ($null -ne $highest -and $highest.Major -gt $pinned.Major) {
        New-WatchFinding Info $component ('A newer major exists: {0}.' -f $highest) $url
    }
}

function Get-WatchCertificateFinding {
    <# The signing certificate: expired is a failure, ending within the warning days is a warning. The thumbprint of the pin is compared with the one the signed manifest names. #>
    param([Parameter(Mandatory)]$Certificate, [AllowNull()][string]$ManifestThumbprint, [Parameter(Mandatory)][datetime]$Today)
    $component = 'Signing certificate {0}' -f ([string]$Certificate.thumbprint).Substring(0, 8)
    $ends = [datetime]::ParseExact([string]$Certificate.notAfter, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
    $days = [int]($ends - $Today).TotalDays
    if ($days -lt 0) { New-WatchFinding Fail $component ('The certificate expired on {0}.' -f $Certificate.notAfter) }
    elseif ($days -le [int]$Certificate.warnDays) { New-WatchFinding Warn $component ('The certificate expires on {0} ({1} days). Renew it, then sign every file again.' -f $Certificate.notAfter, $days) }
    if (-not [string]::IsNullOrEmpty($ManifestThumbprint) -and -not [string]::Equals($ManifestThumbprint, [string]$Certificate.thumbprint, [StringComparison]::OrdinalIgnoreCase)) {
        New-WatchFinding Warn $component ('The signed manifest names the thumbprint {0}: the date in the pin file may belong to another certificate.' -f $ManifestThumbprint)
    }
}

function Get-WatchWorkflowPin {
    <# Every `uses:` of the workflows: Name, Repository, Sha, Tag, File, Line. A `uses:` that is not a full commit with an exact tag comment gets Valid = $false. Local actions (./) are skipped. #>
    param([Parameter(Mandatory)][string]$RepositoryRoot)
    $folder = Join-Path $RepositoryRoot '.github/workflows'
    foreach ($file in @(Get-ChildItem -LiteralPath $folder -File | Where-Object { $_.Extension -in '.yml', '.yaml' } | Sort-Object Name)) {
        $number = 0
        foreach ($line in [IO.File]::ReadAllLines($file.FullName)) {
            $number++
            $match = [regex]::Match($line, '\buses:\s*(?<ref>[^\s#]+)')
            if (-not $match.Success -or $line.TrimStart().StartsWith('#')) { continue }
            $reference = $match.Groups['ref'].Value.Trim('''"')
            if ($reference.StartsWith('./', [StringComparison]::Ordinal)) { continue }
            $parts = $reference.Split('@')
            $name = $parts[0]
            $sha = if ($parts.Count -eq 2) { $parts[1] } else { '' }
            $tag = [regex]::Match($line, '#\s*(?<t>v\d+\.\d+\.\d+)\s*\z').Groups['t'].Value
            $segments = $name.Split('/')
            [pscustomobject]@{
                Name = $name; Repository = ($segments[0..([Math]::Min(1, $segments.Count - 1))] -join '/'); Sha = $sha; Tag = $tag
                File = $file.Name; Line = $number; Valid = ($sha -cmatch '\A[0-9a-f]{40}\z' -and $tag -ne '')
            }
        }
    }
}

function Get-WatchDeclaredMinimum {
    <# The minimum versions the package declares, read as text from its files. #>
    param([Parameter(Mandatory)][string]$RepositoryRoot)
    $common = [IO.File]::ReadAllText((Join-Path $RepositoryRoot 'package/module/PRA.Common.psm1'))
    $manifest = [IO.File]::ReadAllText((Join-Path $RepositoryRoot 'package/PraRemoteMailbox.psd1'))
    [pscustomobject]@{
        PowerShell = [regex]::Match($manifest, "(?m)^\s*PowerShellVersion\s*=\s*'([0-9.]+)'").Groups[1].Value
        ExchangeOnlineManagement = [regex]::Match($common, "(?m)^\`$script:PraMinExoVersion\s*=\s*'([0-9.]+)'").Groups[1].Value
        GraphAuthentication = [regex]::Match($common, "(?m)^\`$script:PraMinGraphVersion\s*=\s*'([0-9.]+)'").Groups[1].Value
    }
}

function Invoke-WatchRequest {
    <# The only function that talks to the network: an https GET of public data. The workflow token goes only to api.github.com. Returns the content text. #>
    param([Parameter(Mandatory)][string]$Uri, [hashtable]$Headers = @{})
    $target = [uri]$Uri
    if ($target.Scheme -ne 'https') { throw "Not an https address: $Uri" }
    $send = @{ 'User-Agent' = 'dependency-watch' }
    foreach ($key in $Headers.Keys) { $send[$key] = $Headers[$key] }
    $token = if ($env:GH_TOKEN) { $env:GH_TOKEN } else { $env:GITHUB_TOKEN }
    if ($token -and $target.Host -ceq 'api.github.com') { $send['Authorization'] = "Bearer $token" }
    $reason = 'no answer'
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            $response = Invoke-WebRequest -Uri $Uri -Headers $send -Method Get -SkipHttpErrorCheck -TimeoutSec 60 -MaximumRedirection 3
            if ([int]$response.StatusCode -ge 200 -and [int]$response.StatusCode -lt 300) { return [string]$response.Content }
            $reason = 'HTTP {0}' -f [int]$response.StatusCode
        }
        catch { $reason = $_.Exception.Message }
        if ($attempt -lt 3) { Start-Sleep -Seconds (5 * $attempt) }
    }
    throw "Source unavailable: $Uri ($reason)"
}

function Get-WatchGitHubJson {
    param([Parameter(Mandatory)][string]$Path)
    $json = Invoke-WatchRequest -Uri ('https://api.github.com/' + $Path) -Headers @{ Accept = 'application/vnd.github+json'; 'X-GitHub-Api-Version' = '2022-11-28' }
    $json | ConvertFrom-Json
}

function Get-WatchPagedJson {
    <# Up to five pages of 100 of a GitHub list. #>
    param([Parameter(Mandatory)][string]$Path)
    $items = New-Object 'System.Collections.Generic.List[object]'
    for ($page = 1; $page -le 5; $page++) {
        $chunk = @(Get-WatchGitHubJson ('{0}{1}per_page=100&page={2}' -f $Path, $(if ($Path.Contains('?')) { '&' } else { '?' }), $page))
        foreach ($item in $chunk) { $items.Add($item) }
        if ($chunk.Count -lt 100) { break }
    }
    , $items.ToArray()
}

function Get-WatchReleaseTag {
    <# The tags of the published releases (the tag, never the release name: codeql-action also publishes codeql-bundle-v... releases). #>
    param([Parameter(Mandatory)][string]$Repository)
    $releases = Get-WatchPagedJson ('repos/{0}/releases' -f $Repository)
    @($releases | Where-Object { -not $_.draft -and -not $_.prerelease } | ForEach-Object { [string]$_.tag_name })
}

function Get-WatchRepositoryAdvisory {
    param([Parameter(Mandatory)][string]$Repository)
    @(Get-WatchGitHubJson ('repos/{0}/security-advisories?state=published&per_page=100' -f $Repository))
}

function Get-WatchDatabaseAdvisory {
    <# The GitHub Advisory Database for one package of an ecosystem (nuget, actions). The API does not filter by version: the ranges are read here. #>
    param([Parameter(Mandatory)][ValidateSet('nuget', 'actions')][string]$Ecosystem, [Parameter(Mandatory)][string]$Package, [Parameter(Mandatory)][string]$Version)
    @(Get-WatchPagedJson ('advisories?ecosystem={0}&affects={1}' -f $Ecosystem, [uri]::EscapeDataString($Package + '@' + $Version)))
}

function Get-WatchTagCommit {
    param([Parameter(Mandatory)][string]$Repository, [Parameter(Mandatory)][string]$Tag)
    $reference = Get-WatchGitHubJson ('repos/{0}/git/ref/tags/{1}' -f $Repository, [uri]::EscapeDataString($Tag))
    $object = $reference.object
    if ($object.type -eq 'tag') { $object = (Get-WatchGitHubJson ('repos/{0}/git/tags/{1}' -f $Repository, $object.sha)).object }
    [string]$object.sha
}

function Get-WatchGalleryLatest {
    param([Parameter(Mandatory)][string]$Name)
    $uri = 'https://www.powershellgallery.com/api/v2/Packages()?$filter=' + [uri]::EscapeDataString("Id eq '$Name' and IsLatestVersion")
    $xml = Invoke-WatchRequest -Uri $uri
    $match = [regex]::Match($xml, '<d:Version[^>]*>([^<]+)</d:Version>')
    if (-not $match.Success) { throw "Source unavailable: the PowerShell Gallery did not answer for $Name." }
    $match.Groups[1].Value
}

function Invoke-WatchSource {
    <# Runs one lookup of a kind of source; a lookup that fails becomes a warning and the watch goes on. The count of tries and failures per kind is kept (Get-WatchSourceFinding). A -Key repeats nothing. #>
    param([Parameter(Mandatory)][scriptblock]$Lookup, [Parameter(Mandatory)][string]$Component, [Parameter(Mandatory)][string]$Kind, [System.Collections.Generic.List[object]]$Findings, [string]$Key)
    if ($Key -and $script:WatchCache.ContainsKey($Key)) { return $script:WatchCache[$Key] }
    if (-not $script:WatchStats.ContainsKey($Kind)) { $script:WatchStats[$Kind] = [pscustomobject]@{ Attempts = 0; Failures = 0 } }
    $script:WatchStats[$Kind].Attempts++
    try { $value = & $Lookup }
    catch {
        $script:WatchStats[$Kind].Failures++
        $Findings.Add((New-WatchFinding Warn $Component ([string]$_.Exception.Message)))
        $value = $null
    }
    if ($Key) { $script:WatchCache[$Key] = $value }
    $value
}

function Get-WatchSourceFinding {
    <# A kind of source where every lookup failed, and a run where every lookup failed, is a failure: the watch looked at nothing. #>
    param([Parameter(Mandatory)][hashtable]$Stats)
    $attempts = 0; $failures = 0
    foreach ($kind in @($Stats.Keys | Sort-Object)) {
        $entry = $Stats[$kind]
        $attempts += $entry.Attempts; $failures += $entry.Failures
        if ($entry.Attempts -gt 0 -and $entry.Failures -eq $entry.Attempts) {
            New-WatchFinding Fail ('Source: {0}' -f $kind) ('All {0} lookup(s) failed: nothing of this kind was checked.' -f $entry.Attempts)
        }
    }
    if ($attempts -eq 0) { New-WatchFinding Fail 'Sources' 'No lookup was made: nothing was checked.' }
    elseif ($failures -eq $attempts) { New-WatchFinding Fail 'Sources' ('All {0} lookup(s) failed: nothing was checked.' -f $attempts) }
}

function ConvertTo-WatchAnnotation {
    <# The text of a workflow command (::error, ::warning): % and the line breaks are written the way GitHub reads them. #>
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ($null -eq $Text) { return '' }
    $Text.Replace('%', '%25').Replace("`r", '%0D').Replace("`n", '%0A')
}

function Format-WatchSummary {
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Finding, [Parameter(Mandatory)][datetime]$Today)
    $culture = [Globalization.CultureInfo]::InvariantCulture
    $builder = New-Object Text.StringBuilder
    [void]$builder.AppendLine('# Dependency watch ' + $Today.ToString('yyyy-MM-dd', $culture)).AppendLine()
    if ($Finding.Count -eq 0) { [void]$builder.AppendLine('Nothing to act on.') }
    else {
        [void]$builder.AppendLine('| Level | Component | Finding |').AppendLine('| --- | --- | --- |')
        foreach ($item in $Finding) {
            $text = ([string]$item.Message).Replace('|', '\|').Replace("`r", ' ').Replace("`n", ' ')
            if ($item.Url) { $text += ' ' + $item.Url }
            [void]$builder.AppendLine(('| {0} | {1} | {2} |' -f $item.Level, ([string]$item.Component).Replace('|', '\|'), $text))
        }
    }
    [void]$builder.AppendLine().AppendLine(('Run date: {0} (UTC). This run is scheduled monthly. GitHub disables scheduled workflows after 60 days without repository activity: if no run is listed after {1}, enable the workflow again in the Actions tab (a keep-alive commit is not needed).' -f $Today.ToString('yyyy-MM-dd', $culture), $Today.AddDays(40).ToString('yyyy-MM-dd', $culture)))
    $builder.ToString()
}

if ($LoadOnly) { return }

$RepositoryRoot = [IO.Path]::GetFullPath($RepositoryRoot)
$pins = Get-Content -LiteralPath (Join-Path $RepositoryRoot '.github/ci-pins.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$findings = New-Object 'System.Collections.Generic.List[object]'

foreach ($pin in @($pins.powerShell)) {
    $component = 'PowerShell ' + $pin.version
    $tags = Invoke-WatchSource -Kind 'GitHub releases' -Component $component -Findings $findings -Key 'releases:PowerShell/PowerShell' -Lookup { Get-WatchReleaseTag 'PowerShell/PowerShell' }
    $advisories = Invoke-WatchSource -Kind 'GitHub advisories' -Component $component -Findings $findings -Key 'repo-advisories:PowerShell/PowerShell' -Lookup { Get-WatchRepositoryAdvisory 'PowerShell/PowerShell' }
    $packageAdvisories = @(foreach ($package in 'Microsoft.PowerShell.SDK', 'System.Management.Automation') {
            Invoke-WatchSource -Kind 'GitHub advisories' -Component $component -Findings $findings -Lookup { Get-WatchDatabaseAdvisory nuget $package ([string]$pin.version) }
        })
    $runtimeAdvisories = if ($pin.PSObject.Properties['dotNetRuntime']) {
        Invoke-WatchSource -Kind 'GitHub advisories' -Component $component -Findings $findings -Lookup { Get-WatchDatabaseAdvisory nuget 'Microsoft.NETCore.App.Runtime.win-x64' ([string]$pin.dotNetRuntime) }
    }
    foreach ($item in @(Get-WatchPowerShellFinding -Pin $pin -ReleaseTag $tags -Advisory $advisories -Today $Today -PackageAdvisory $packageAdvisories -RuntimeAdvisory $runtimeAdvisories)) { $findings.Add($item) }
}

$moduleRepositories = @{ Pester = 'pester/Pester'; PSScriptAnalyzer = 'PowerShell/PSScriptAnalyzer' }
foreach ($pin in @($pins.modules)) {
    $component = '{0} {1}' -f $pin.name, $pin.version
    $latest = Invoke-WatchSource -Kind 'PowerShell Gallery' -Component $component -Findings $findings -Lookup { Get-WatchGalleryLatest $pin.name }
    $repository = $moduleRepositories[[string]$pin.name]
    $advisories = if ($repository) { Invoke-WatchSource -Kind 'GitHub advisories' -Component $component -Findings $findings -Key ('repo-advisories:' + $repository) -Lookup { Get-WatchRepositoryAdvisory $repository } }
    foreach ($item in @(Get-WatchModuleFinding -Pin $pin -LatestVersion $latest -Advisory $advisories)) { $findings.Add($item) }
}

$seenPins = New-Object 'System.Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::Ordinal)
foreach ($pin in @(Get-WatchWorkflowPin $RepositoryRoot)) {
    if ($pin.Valid -and -not $seenPins.Add(('{0}|{1}|{2}' -f $pin.Repository, $pin.Sha, $pin.Tag))) { continue }
    if (-not $pin.Valid) {
        $findings.Add((New-WatchFinding Fail ('{0}:{1}' -f $pin.File, $pin.Line) ('{0} is not a full commit with an exact tag comment (# vX.Y.Z).' -f $pin.Name)))
        continue
    }
    $component = '{0} {1}' -f $pin.Name, $pin.Tag
    $tags = Invoke-WatchSource -Kind 'GitHub releases' -Component $component -Findings $findings -Key ('releases:' + $pin.Repository) -Lookup { Get-WatchReleaseTag $pin.Repository }
    $commit = Invoke-WatchSource -Kind 'GitHub tags' -Component $component -Findings $findings -Lookup { Get-WatchTagCommit $pin.Repository $pin.Tag }
    $advisories = Invoke-WatchSource -Kind 'GitHub advisories' -Component $component -Findings $findings -Lookup { Get-WatchDatabaseAdvisory actions $pin.Repository ([string](ConvertTo-WatchVersion $pin.Tag)) }
    foreach ($item in @(Get-WatchActionFinding -Pin $pin -ReleaseTag $tags -TagCommit $commit -Advisory $advisories)) { $findings.Add($item) }
}

$declared = Get-WatchDeclaredMinimum $RepositoryRoot
$galleryNames = @{ ExchangeOnlineManagement = $declared.ExchangeOnlineManagement; 'Microsoft.Graph.Authentication' = $declared.GraphAuthentication }
foreach ($name in $galleryNames.Keys) {
    $latest = Invoke-WatchSource -Kind 'PowerShell Gallery' -Component $name -Findings $findings -Lookup { Get-WatchGalleryLatest $name }
    $minimum = ConvertTo-WatchVersion $galleryNames[$name]
    $newest = ConvertTo-WatchVersion $latest
    if ($null -ne $minimum -and $null -ne $newest -and $newest -gt $minimum) {
        $findings.Add((New-WatchFinding Info $name ('The package requires at least {0}; the Gallery has {1}.' -f $minimum, $newest)))
    }
}
$floor = ConvertTo-WatchVersion $declared.PowerShell
$floorPin = @($pins.powerShell | Where-Object { $_.role -eq 'floor' })
if ($null -ne $floor -and $floorPin.Count -eq 1 -and [datetime]::ParseExact([string]$floorPin[0].supportEnds, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) -lt $Today) {
    $findings.Add((New-WatchFinding Info ('PowerShell ' + $declared.PowerShell) ('The floor the package declares is a line whose support ended on {0}.' -f $floorPin[0].supportEnds) $floorPin[0].supportSource))
}

$manifestText = [IO.File]::ReadAllText((Join-Path $RepositoryRoot 'package/PackageIntegrity.psd1'))
$manifestThumbprint = [regex]::Match($manifestText, "(?m)^\s*SignerThumbprint\s*=\s*'([0-9A-Fa-f]{40})'").Groups[1].Value
foreach ($item in @(Get-WatchCertificateFinding -Certificate $pins.signingCertificate -ManifestThumbprint $manifestThumbprint -Today $Today)) { $findings.Add($item) }
foreach ($item in @(Get-WatchSourceFinding -Stats $script:WatchStats)) { $findings.Add($item) }

[void][IO.Directory]::CreateDirectory($OutputDirectory)
$ordered = @($findings | Sort-Object @{ Expression = { switch ($_.Level) { 'Fail' { 0 } 'Warn' { 1 } default { 2 } } } }, Component)
$summary = Format-WatchSummary -Finding $ordered -Today $Today
[IO.File]::WriteAllText((Join-Path $OutputDirectory 'dependency-watch.md'), $summary, (New-Object Text.UTF8Encoding($false)))
[IO.File]::WriteAllText((Join-Path $OutputDirectory 'dependency-watch.json'), (ConvertTo-Json -InputObject $ordered -Depth 5), (New-Object Text.UTF8Encoding($false)))
if ($env:GITHUB_STEP_SUMMARY) { [IO.File]::AppendAllText($env:GITHUB_STEP_SUMMARY, $summary, (New-Object Text.UTF8Encoding($false))) }
foreach ($item in $ordered) {
    $text = ConvertTo-WatchAnnotation ('{0}: {1}' -f $item.Component, $item.Message)
    switch ($item.Level) {
        'Fail' { Write-Output ('::error title=Dependency watch::' + $text) }
        'Warn' { Write-Output ('::warning title=Dependency watch::' + $text) }
        default { Write-Output ('Info: ' + ('{0}: {1}' -f $item.Component, $item.Message).Replace("`r", ' ').Replace("`n", ' ')) }
    }
}
$failed = @($ordered | Where-Object Level -eq 'Fail').Count
Write-Output ('Dependency watch {0}: {1} failure(s), {2} warning(s), {3} information line(s). The scheduled run needs repository activity within 60 days to stay enabled.' -f $Today.ToString('yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture), $failed, @($ordered | Where-Object Level -eq 'Warn').Count, @($ordered | Where-Object Level -eq 'Info').Count)
exit $(if ($failed) { 1 } else { 0 })
