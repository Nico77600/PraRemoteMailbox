<#
.SYNOPSIS
    Repository tests for PRA Remote Mailbox 3.3.2 (offline: the workflows, the CI scripts, the pins and the tools of the repository; no AD, Exchange, Graph or network).
.DESCRIPTION
    Keeps the repository machinery honest:
      - every `uses:` of every workflow is a full commit with an exact tag in its comment;
      - the CI PowerShell, Pester and PSScriptAnalyzer are pinned with their hashes, and a package that does not match its hash stops the step;
      - the CI runs on PowerShell 7.6, the only supported line, and every runtime file requires it;
      - the monthly dependency watch only reads and only reports;
      - the tools that write the bill of materials and compare a ZIP with the committed source behave as they say.
.NOTES
    Author  : Nicolas Fabert
    Version : 3.3.2
#>
#Requires -Version 7.6

BeforeAll {
    . (Join-Path $PSScriptRoot 'IntegrityFixture.ps1')
    $script:Repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
    $script:Workflows = Join-Path $script:Repo '.github\workflows'
    $script:Scripts = Join-Path $script:Repo '.github\scripts'
    $script:Work = Join-Path ([IO.Path]::GetTempPath()) ('PR-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $null = New-Item -ItemType Directory -Path $script:Work -Force
    $script:Counter = 0
    $script:Utf8 = New-Object Text.UTF8Encoding($false)
    function script:Read-RepoText([string]$Relative) { [IO.File]::ReadAllText((Join-Path $script:Repo $Relative)) -replace "`r`n", "`n" }
    function script:New-Folder([string]$Name = 'w') { $script:Counter++; $path = Join-Path $script:Work ('{0}{1}' -f $Name, $script:Counter); $null = New-Item -ItemType Directory -Path $path -Force; $path }
    function script:Get-PinData { Get-Content -LiteralPath (Join-Path $script:Repo '.github\ci-pins.json') -Raw -Encoding UTF8 | ConvertFrom-Json }
    # Runs a script in a child PowerShell 7 and returns its exit code and its output.
    function script:Invoke-ChildScript {
        param([Parameter(Mandatory)][string]$Script, [string[]]$Argument = @(), [hashtable]$Environment = @{}, [string]$WorkingDirectory = $script:Work)
        $info = New-Object Diagnostics.ProcessStartInfo (Join-Path $PSHOME 'pwsh.exe')
        foreach ($item in @('-NoLogo', '-NoProfile', '-NonInteractive', '-File', $Script) + $Argument) { $info.ArgumentList.Add($item) }
        $info.RedirectStandardOutput = $true; $info.RedirectStandardError = $true; $info.UseShellExecute = $false; $info.CreateNoWindow = $true
        $info.WorkingDirectory = $WorkingDirectory
        foreach ($key in $Environment.Keys) { $info.Environment[$key] = [string]$Environment[$key] }
        $process = [Diagnostics.Process]::Start($info)
        try {
            $errorText = $process.StandardError.ReadToEndAsync()
            $output = $process.StandardOutput.ReadToEnd()
            $process.WaitForExit()
            [pscustomobject]@{ ExitCode = $process.ExitCode; Output = ($output + $errorText.GetAwaiter().GetResult()) }
        }
        finally { $process.Dispose() }
    }
    function script:Get-Sha256Hex([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash }
    function script:Get-Sha512Base64([string]$Path) { $algorithm = [Security.Cryptography.SHA512]::Create(); try { [Convert]::ToBase64String($algorithm.ComputeHash([IO.File]::ReadAllBytes($Path))) } finally { $algorithm.Dispose() } }
    # The functions of the dependency watch, without running it.
    . (Join-Path $script:Scripts 'Invoke-DependencyWatch.ps1') -LoadOnly
}

AfterAll { Remove-Item -LiteralPath $script:Work -Recurse -Force -ErrorAction SilentlyContinue }

Describe 'Release 3.3.0 - every action of every workflow is a full commit with its exact tag (repository files)' -Tag 'Release330a' {
    It 'every uses: is owner/name@ and a full commit of 40 hexadecimal characters followed by # vX.Y.Z, in every workflow' {
        $pins = @(Get-WatchWorkflowPin $script:Repo)
        $pins.Count | Should -BeGreaterThan 4
        @($pins | Where-Object { -not $_.Valid } | ForEach-Object { '{0}:{1} {2}' -f $_.File, $_.Line, $_.Name }) | Should -BeNullOrEmpty
        foreach ($pin in $pins) {
            $pin.Sha | Should -Match '\A[0-9a-f]{40}\z'
            $pin.Tag | Should -Match '\Av\d+\.\d+\.\d+\z'
        }
    }
    It 'reads the same text the workflows hold: no uses: line is missed by the reader' {
        $textual = 0
        foreach ($file in Get-ChildItem -LiteralPath $script:Workflows -File -Filter '*.yml') {
            $textual += @([IO.File]::ReadAllLines($file.FullName) | Where-Object { $_ -match '^\s*(-\s+)?uses:\s' }).Count
        }
        @(Get-WatchWorkflowPin $script:Repo).Count | Should -Be $textual
    }
    It 'one commit has one tag and one tag has one commit, in all the workflows' {
        $pins = @(Get-WatchWorkflowPin $script:Repo | Group-Object { '{0}@{1}' -f $_.Repository, $_.Tag })
        foreach ($group in $pins) { @($group.Group.Sha | Sort-Object -Unique).Count | Should -Be 1 -Because $group.Name }
        foreach ($group in @(Get-WatchWorkflowPin $script:Repo | Group-Object Sha)) { @($group.Group | ForEach-Object { '{0}@{1}' -f $_.Repository, $_.Tag } | Sort-Object -Unique).Count | Should -Be 1 -Because $group.Name }
    }
    It 'refuses a floating tag, a short commit, a missing or a partial tag comment, and a pin of an action without a version' {
        $folder = New-Folder 'wf'
        $workflows = Join-Path $folder '.github\workflows'
        $null = New-Item -ItemType Directory -Path $workflows -Force
        $sha = 'a' * 40
        $lines = @(
            "      - uses: actions/checkout@v4"
            "      - uses: actions/checkout@$($sha.Substring(0, 12)) # v4.1.0"
            "      - uses: actions/checkout@$sha"
            "      - uses: actions/checkout@$sha # v4"
            "      - uses: actions/checkout@$sha # 4.1.0"
            "      - uses: actions/checkout@$($sha.ToUpperInvariant()) # v4.1.0"
            "      - uses: actions/checkout@$sha # v4.1.0"
            "      - uses: github/codeql-action/init@$sha # v4.38.3"
            "      - uses: ./.github/actions/local"
        )
        [IO.File]::WriteAllLines((Join-Path $workflows 'x.yml'), $lines)
        $pins = @(Get-WatchWorkflowPin $folder)
        $pins.Count | Should -Be 8
        @($pins | Where-Object Valid).Count | Should -Be 2
        ($pins | Where-Object { $_.Name -eq 'github/codeql-action/init' }).Repository | Should -BeExactly 'github/codeql-action'
    }
    It 'documents the Node 24 majors: checkout v7 and upload-artifact v7 are the pins, the older majors are gone' {
        $text = (Get-ChildItem -LiteralPath $script:Workflows -File -Filter '*.yml' | ForEach-Object { [IO.File]::ReadAllText($_.FullName) }) -join "`n"
        $text | Should -Not -Match 'actions/checkout@11d5960a326750d5838078e36cf38b85af677262'
        $text | Should -Not -Match 'actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02'
        $text | Should -Match 'actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7\.0\.1'
        $text | Should -Match 'actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7\.0\.2'
    }
}

Describe 'Release 3.3.0 - the CI runs on PowerShell 7.6, the only supported line (repository files)' -Tag 'Release330a' {
    It 'pins the PowerShell release with a version and a SHA-256 together, from the official release page' {
        $pins = @((Get-PinData).powerShell)
        $pins.Count | Should -Be 1
        $primary = @($pins | Where-Object role -eq 'primary')
        $primary.Count | Should -Be 1
        $primary[0].line | Should -BeExactly '7.6'
        foreach ($pin in @($primary[0])) {
            $pin.version | Should -Match '\A\d+\.\d+\.\d+\z'
            $pin.version.StartsWith($pin.line + '.', [StringComparison]::Ordinal) | Should -BeTrue
            $pin.sha256 | Should -Match '\A[0-9A-F]{64}\z'
            $pin.source | Should -BeExactly ('https://github.com/PowerShell/PowerShell/releases/tag/v' + $pin.version)
            $pin.hashSource | Should -BeExactly ('https://github.com/PowerShell/PowerShell/releases/download/v' + $pin.version + '/hashes.sha256')
            [datetime]::ParseExact($pin.supportEnds, 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture) | Should -BeOfType [datetime]
        }
    }
    It 'keeps the version and the hash only in the pin file: the install script holds neither' {
        $text = Read-RepoText '.github\scripts\Install-PowerShell.ps1'
        foreach ($pin in @((Get-PinData).powerShell)) {
            $text | Should -Not -Match ([regex]::Escape($pin.version))
            $text | Should -Not -Match ([regex]::Escape($pin.sha256))
        }
    }
    It 'the only leg is Validate (PowerShell 7) on the 7.6 line and it fails the workflow' {
        $ci = Read-RepoText '.github\workflows\ci.yml'
        $ci | Should -Match "(?m)^    name: Validate \(\$\{\{ matrix\.engine \}\}\)$"
        $ci | Should -Not -Match 'continue-on-error'
        $ci | Should -Match 'include: \[\{"engine":"PowerShell 7","line":"7\.6","package":true\}\]'
        $ci | Should -Not -Match '7\.5'
        $ci | Should -Match "Install-PowerShell\.ps1 -Line '\$\{\{ matrix\.line \}\}'"
        $ci | Should -Match 'name: ci-powershell-\$\{\{ matrix\.line \}\}'
        @([regex]::Matches($ci, '"engine":')).Count | Should -Be 1
    }
    It 'every runtime file, the manifest and the pin name the same PowerShell line' {
        $line = [string]((Get-PinData).powerShell | Where-Object role -eq 'primary').line
        (Import-PowerShellDataFile -LiteralPath (Join-Path $script:Repo 'package\PraRemoteMailbox.psd1')).PowerShellVersion | Should -BeExactly $line
        foreach ($file in Get-ChildItem -LiteralPath (Join-Path $script:Repo 'package') -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1' }) {
            [IO.File]::ReadAllText($file.FullName) | Should -Match ('(?m)^(\uFEFF)?#Requires -Version ' + [regex]::Escape($line) + '\r?$') -Because $file.Name
        }
    }
    It 'the job timeout stays at 150 minutes: the last run took about 75 minutes for the whole job' {
        (Read-RepoText '.github\workflows\ci.yml') | Should -Match '(?m)^    timeout-minutes: 150$'
    }
    It 'the CI scripts take the module versions from the pin file, and the gate asks for the same versions' {
        $ci = Read-RepoText '.github\scripts\Invoke-CI.ps1'
        $ci | Should -Not -Match 'RequiredVersion\s+\d'
        $gate = Read-RepoText 'tests\Invoke-TestGate.ps1'
        foreach ($module in @((Get-PinData).modules | Where-Object name -eq 'PSScriptAnalyzer')) {
            $gate | Should -Match ('Import-Module PSScriptAnalyzer -RequiredVersion ' + [regex]::Escape($module.version) + ' ')
        }
        foreach ($module in @((Get-PinData).modules | Where-Object name -eq 'Pester')) { [version]$module.version | Should -BeGreaterOrEqual ([version]'5.0.0') }
    }
    It 'installs the pinned PowerShell only from an archive that matches its SHA-256, and extracts nothing otherwise' {
        $folder = New-Folder 'ps'
        $source = Join-Path $folder 'src'; $null = New-Item -ItemType Directory -Path $source
        [IO.File]::WriteAllText((Join-Path $source 'pwsh.exe'), 'synthetic', $script:Utf8)
        $zip = Join-Path $folder 'PowerShell-9.9.9-win-x64.zip'
        [IO.Compression.ZipFile]::CreateFromDirectory($source, $zip)
        $script = Join-Path $script:Scripts 'Install-PowerShell.ps1'
        $temp = Join-Path $folder 'runner'; $null = New-Item -ItemType Directory -Path $temp
        $pathFile = Join-Path $folder 'github-path.txt'
        $environment = @{ RUNNER_TEMP = $temp; GITHUB_PATH = $pathFile }
        $wrong = Invoke-ChildScript -Script $script -Argument @('-Version', '9.9.9', '-Sha256', ('0' * 64), '-ArchivePath', $zip) -Environment $environment
        $wrong.ExitCode | Should -Not -Be 0
        $wrong.Output | Should -Match 'does not match the pinned SHA-256'
        Test-Path -LiteralPath (Join-Path $temp 'pwsh-9.9.9') | Should -BeFalse
        Test-Path -LiteralPath $pathFile | Should -BeFalse
        $good = Invoke-ChildScript -Script $script -Argument @('-Version', '9.9.9', '-Sha256', (Get-Sha256Hex $zip).ToLowerInvariant(), '-ArchivePath', $zip) -Environment $environment
        $good.ExitCode | Should -Be 0 -Because $good.Output
        Test-Path -LiteralPath (Join-Path $temp 'pwsh-9.9.9\pwsh.exe') | Should -BeTrue
        [IO.File]::ReadAllText($pathFile) | Should -Match 'pwsh-9\.9\.9'
        $bad = Invoke-ChildScript -Script $script -Argument @('-Version', '7.6', '-Sha256', ('0' * 64), '-ArchivePath', $zip) -Environment $environment
        $bad.ExitCode | Should -Not -Be 0
        $bad.Output | Should -Match 'not a release version'
        foreach ($alone in @(@('-Version', '9.9.9'), @('-Sha256', (Get-Sha256Hex $zip)))) {
            $one = Invoke-ChildScript -Script $script -Argument ($alone + @('-ArchivePath', $zip)) -Environment $environment
            $one.ExitCode | Should -Not -Be 0
            $one.Output | Should -Match 'Give both -Version and -Sha256, or neither'
        }
    }
    It 'builds the bill of materials in the CI Package stage, from the built package and its ZIP, and checks it' {
        $text = Read-RepoText '.github\scripts\Invoke-CI.ps1'
        $stage = $text.Substring($text.IndexOf("'Package' {"))
        $stage.IndexOf('& $builder') | Should -BeLessThan $stage.IndexOf('New-Sbom.ps1')
        $stage | Should -Match "Resolve-RepositoryFile 'tools/New-Sbom\.ps1'"
        $stage | Should -Match '-PackageRoot \$destination -ZipPath \$zipPath'
        $stage | Should -Match 'does not describe the ZIP that was built'
        $stage | Should -Match 'Bill of materials written and checked'
        (Read-RepoText '.github\workflows\ci.yml') | Should -Match '-Stage Package'
    }
}

Describe 'Release 3.3.0 - Pester and PSScriptAnalyzer are pinned with the hashes of their packages (repository files, synthetic package)' -Tag 'Release330a' {
    BeforeAll {
        # A synthetic package of the shape of a Gallery package, and a pin file written for it.
        function script:New-ModulePackage([string]$Folder, [string]$Name, [string]$Version, [string]$ManifestVersion) {
            $stage = Join-Path $Folder ('stage-' + $Name); $null = New-Item -ItemType Directory -Path (Join-Path $stage '_rels'), (Join-Path $stage 'package\services') -Force
            [IO.File]::WriteAllText((Join-Path $stage ($Name + '.psd1')), "@{ ModuleVersion = '$ManifestVersion'; GUID = '$([guid]::NewGuid())' }", $script:Utf8)
            [IO.File]::WriteAllText((Join-Path $stage ($Name + '.psm1')), '# synthetic', $script:Utf8)
            [IO.File]::WriteAllText((Join-Path $stage ($Name + '.nuspec')), '<package/>', $script:Utf8)
            [IO.File]::WriteAllText((Join-Path $stage '[Content_Types].xml'), '<Types/>', $script:Utf8)
            [IO.File]::WriteAllText((Join-Path $stage '_rels\.rels'), '<Relationships/>', $script:Utf8)
            [IO.File]::WriteAllText((Join-Path $stage 'package\services\core.psmdcp'), '<x/>', $script:Utf8)
            $packages = Join-Path $Folder 'packages'; $null = New-Item -ItemType Directory -Path $packages -Force
            $nupkg = Join-Path $packages ('{0}.{1}.nupkg' -f $Name, $Version)
            [IO.Compression.ZipFile]::CreateFromDirectory($stage, $nupkg)
            $nupkg
        }
        function script:Write-ModulePin([string]$Folder, [string]$Name, [string]$Version, [string]$Sha256, [string]$Sha512, [string]$List = 'modules') {
            $pins = [ordered]@{ schema = 1; powerShell = @(); modules = @() }
            $pins[$List] = @([ordered]@{ name = $Name; version = $Version; sha256 = $Sha256; sha512Base64 = $Sha512; size = 1; source = 'x'; hashSource = 'x' })
            $path = Join-Path $Folder 'pins.json'
            [IO.File]::WriteAllText($path, ($pins | ConvertTo-Json -Depth 5), $script:Utf8)
            $path
        }
    }
    It 'pins each module with a version, the SHA-256 of its package and the SHA-512 that the Gallery publishes for it' {
        $modules = @((Get-PinData).modules)
        @($modules).Count | Should -Be 2
        @($modules.name) | Should -Contain 'Pester'
        @($modules.name) | Should -Contain 'PSScriptAnalyzer'
        foreach ($module in $modules) {
            $module.version | Should -Match '\A\d+\.\d+\.\d+\z'
            $module.sha256 | Should -Match '\A[0-9A-F]{64}\z'
            $module.sha512Base64 | Should -Match '\A[A-Za-z0-9+/]{86}==\z'
            $module.source | Should -BeExactly ('https://www.powershellgallery.com/packages/{0}/{1}' -f $module.name, $module.version)
            ([int64]$module.size) | Should -BeGreaterThan 100000
        }
    }
    It 'pins the module that a test reads in its own list, with the same fields and hashes, at the one version whose loader the test checks, and not among the analysis and test tools' {
        $pins = Get-PinData
        $testModules = @($pins.testModules)
        $testModules.Count | Should -Be 1
        $testModules[0].name | Should -BeExactly 'Microsoft.Graph.Authentication'
        $testModules[0].version | Should -BeExactly '2.41.1'
        foreach ($module in $testModules) {
            $module.version | Should -Match '\A\d+\.\d+\.\d+\z'
            $module.sha256 | Should -Match '\A[0-9A-F]{64}\z'
            $module.sha512Base64 | Should -Match '\A[A-Za-z0-9+/]{86}==\z'
            $module.source | Should -BeExactly ('https://www.powershellgallery.com/packages/{0}/{1}' -f $module.name, $module.version)
            $module.hashSource | Should -BeExactly ("https://www.powershellgallery.com/api/v2/Packages(Id='{0}',Version='{1}')" -f $module.name, $module.version)
            ([int64]$module.size) | Should -BeGreaterThan 100000
            [string]$module.purpose | Should -Not -BeNullOrEmpty
        }
        foreach ($module in @($pins.modules)) { @($testModules.name) | Should -Not -Contain $module.name }
        $test = Read-RepoText 'tests\PraRemoteMailbox.Tests.ps1'
        $test.Contains("'Microsoft.Graph.Authentication\" + $testModules[0].version + "\Dependencies\Core\Microsoft.Graph.Authentication.Loader.dll'") | Should -BeTrue -Because 'the real loader test reads the loader of the pinned version'
        $test.Contains('$env:CI_MODULE_PATH') | Should -BeTrue -Because 'the real loader test also looks in the module folder of the CI'
    }
    It 'makes the test of the real unsigned loader fail, not skip, when the pinned module is missing on GitHub Actions, and skip elsewhere' {
        $text = Read-RepoText 'tests\PraRemoteMailbox.Tests.ps1'
        $start = $text.IndexOf("It 'accepts the real unsigned loader of the pinned version")
        $start | Should -BeGreaterThan 0
        $block = $text.Substring($start, $text.IndexOf("It 'picks the highest Graph version", $start) - $start)
        ($block -match "(?s)if \(\`$env:GITHUB_ACTIONS -eq 'true'\) \{ throw .*?\}\s*Set-ItResult -Skipped") | Should -BeTrue -Because 'the test throws on GitHub Actions and skips elsewhere'
        ($block -match '[\x00-\x08\x0B\x0C\x0E-\x1F]') | Should -BeFalse -Because 'the test holds no control character'
        ($block.Substring(0, $block.IndexOf("`n")) -match '[\x00-\x1F]') | Should -BeFalse -Because 'the title holds no control character'
    }
    It 'installs a test module the same way as an analysis module, from its own list, with the same hash checks and nothing extracted for a package that differs' -ForEach @(
        @{ Case = 'matching'; Exit = 0 }
        @{ Case = 'SHA-256'; Exit = 1 }
        @{ Case = 'SHA-512'; Exit = 1 }
    ) {
        $folder = New-Folder 'testmod'
        $nupkg = New-ModulePackage $folder 'Microsoft.Graph.Authentication' '2.41.1' '2.41.1'
        $sha256 = (Get-Sha256Hex $nupkg).ToLowerInvariant(); $sha512 = Get-Sha512Base64 $nupkg
        if ($Case -eq 'SHA-256') { $sha256 = '0' * 64 }
        if ($Case -eq 'SHA-512') { $sha512 = ('A' * 86) + '==' }
        $pins = Write-ModulePin $folder 'Microsoft.Graph.Authentication' '2.41.1' $sha256 $sha512 'testModules'
        $destination = Join-Path $folder 'modules'
        $run = Invoke-ChildScript -Script (Join-Path $script:Scripts 'Initialize-CIModules.ps1') -Argument @('-Destination', $destination, '-PinsPath', $pins, '-PackageDirectory', (Join-Path $folder 'packages')) -Environment @{ GITHUB_ENV = (Join-Path $folder 'env.txt') }
        $target = Join-Path $destination 'Microsoft.Graph.Authentication\2.41.1'
        if ($Exit -eq 0) {
            $run.ExitCode | Should -Be 0 -Because $run.Output
            Test-Path -LiteralPath (Join-Path $target 'Microsoft.Graph.Authentication.psd1') | Should -BeTrue
            foreach ($left in '_rels', 'package', '[Content_Types].xml', 'Microsoft.Graph.Authentication.nuspec') { Test-Path -LiteralPath (Join-Path $target $left) | Should -BeFalse -Because $left }
            [IO.File]::ReadAllText((Join-Path $folder 'env.txt')) | Should -Match ('CI_MODULE_PATH=' + [regex]::Escape($destination))
        }
        else {
            $run.ExitCode | Should -Not -Be 0
            $run.Output | Should -Match ('does not match its pinned ' + $Case)
            Test-Path -LiteralPath (Join-Path $destination 'Microsoft.Graph.Authentication') | Should -BeFalse
            Test-Path -LiteralPath (Join-Path $folder 'env.txt') | Should -BeFalse
        }
    }
    It 'installs the analysis modules and the test modules in one run, and a pin file without a test list still installs the analysis modules' {
        $folder = New-Folder 'both'
        $first = New-ModulePackage $folder 'Pester' '6.1.0' '6.1.0'
        $second = New-ModulePackage $folder 'Microsoft.Graph.Authentication' '2.41.1' '2.41.1'
        $entry = { param($Name, $Version, $Nupkg) [ordered]@{ name = $Name; version = $Version; sha256 = (Get-Sha256Hex $Nupkg).ToLowerInvariant(); sha512Base64 = (Get-Sha512Base64 $Nupkg); size = 1; source = 'x'; hashSource = 'x' } }
        $pinFile = Join-Path $folder 'both.json'
        [IO.File]::WriteAllText($pinFile, ([ordered]@{ schema = 1; powerShell = @(); modules = @(& $entry 'Pester' '6.1.0' $first); testModules = @(& $entry 'Microsoft.Graph.Authentication' '2.41.1' $second) } | ConvertTo-Json -Depth 5), $script:Utf8)
        $destination = Join-Path $folder 'modules'
        $run = Invoke-ChildScript -Script (Join-Path $script:Scripts 'Initialize-CIModules.ps1') -Argument @('-Destination', $destination, '-PinsPath', $pinFile, '-PackageDirectory', (Join-Path $folder 'packages')) -Environment @{ GITHUB_ENV = (Join-Path $folder 'env.txt') }
        $run.ExitCode | Should -Be 0 -Because $run.Output
        Test-Path -LiteralPath (Join-Path $destination 'Pester\6.1.0\Pester.psd1') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $destination 'Microsoft.Graph.Authentication\2.41.1\Microsoft.Graph.Authentication.psd1') | Should -BeTrue
        $withoutList = Write-ModulePin $folder 'Pester' '6.1.0' (Get-Sha256Hex $first) (Get-Sha512Base64 $first)
        $alone = Invoke-ChildScript -Script (Join-Path $script:Scripts 'Initialize-CIModules.ps1') -Argument @('-Destination', (Join-Path $folder 'modules2'), '-PinsPath', $withoutList, '-PackageDirectory', (Join-Path $folder 'packages')) -Environment @{ GITHUB_ENV = (Join-Path $folder 'env2.txt') }
        $alone.ExitCode | Should -Be 0 -Because $alone.Output
        Test-Path -LiteralPath (Join-Path $folder 'modules2\Microsoft.Graph.Authentication') | Should -BeFalse
    }
    It 'installs a package that matches both hashes, with the version of its manifest, without the packaging files' {
        $folder = New-Folder 'mod'
        $nupkg = New-ModulePackage $folder 'Pester' '6.1.0' '6.1.0'
        $pins = Write-ModulePin $folder 'Pester' '6.1.0' (Get-Sha256Hex $nupkg).ToLowerInvariant() (Get-Sha512Base64 $nupkg)
        $envFile = Join-Path $folder 'github-env.txt'
        $destination = Join-Path $folder 'modules'
        $run = Invoke-ChildScript -Script (Join-Path $script:Scripts 'Initialize-CIModules.ps1') -Argument @('-Destination', $destination, '-PinsPath', $pins, '-PackageDirectory', (Join-Path $folder 'packages')) -Environment @{ GITHUB_ENV = $envFile }
        $run.ExitCode | Should -Be 0 -Because $run.Output
        $target = Join-Path $destination 'Pester\6.1.0'
        Test-Path -LiteralPath (Join-Path $target 'Pester.psd1') | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $target 'Pester.psm1') | Should -BeTrue
        foreach ($left in '_rels', 'package', '[Content_Types].xml', 'Pester.nuspec') { Test-Path -LiteralPath (Join-Path $target $left) | Should -BeFalse -Because $left }
        [IO.File]::ReadAllText($envFile) | Should -Match ('CI_MODULE_PATH=' + [regex]::Escape($destination))
    }
    It 'stops at a package whose SHA-256 or SHA-512 differs from the pin, and extracts nothing' -ForEach @(
        @{ Case = 'SHA-256'; Match = 'does not match its pinned SHA-256' }
        @{ Case = 'SHA-512'; Match = 'does not match its pinned SHA-512' }
        @{ Case = 'tampered package'; Match = 'does not match its pinned SHA-256' }
    ) {
        $folder = New-Folder 'mod'
        $nupkg = New-ModulePackage $folder 'Pester' '6.1.0' '6.1.0'
        $sha256 = (Get-Sha256Hex $nupkg).ToLowerInvariant(); $sha512 = Get-Sha512Base64 $nupkg
        if ($Case -eq 'SHA-256') { $sha256 = '0' * 64 }
        if ($Case -eq 'SHA-512') { $sha512 = ('A' * 86) + '==' }
        $pins = Write-ModulePin $folder 'Pester' '6.1.0' $sha256 $sha512
        if ($Case -eq 'tampered package') {
            $bytes = [IO.File]::ReadAllBytes($nupkg); $bytes[$bytes.Length - 40] = [byte]($bytes[$bytes.Length - 40] -bxor 0x55); [IO.File]::WriteAllBytes($nupkg, $bytes)
        }
        $destination = Join-Path $folder 'modules'
        $run = Invoke-ChildScript -Script (Join-Path $script:Scripts 'Initialize-CIModules.ps1') -Argument @('-Destination', $destination, '-PinsPath', $pins, '-PackageDirectory', (Join-Path $folder 'packages')) -Environment @{ GITHUB_ENV = (Join-Path $folder 'env.txt') }
        $run.ExitCode | Should -Not -Be 0
        $run.Output | Should -Match $Match
        Test-Path -LiteralPath (Join-Path $destination 'Pester') | Should -BeFalse
        Test-Path -LiteralPath (Join-Path $folder 'env.txt') | Should -BeFalse
    }
    It 'stops at a package whose manifest says another version than the pin, and at a pin that is not valid' {
        $folder = New-Folder 'mod'
        $nupkg = New-ModulePackage $folder 'Pester' '6.1.0' '6.0.0'
        $pins = Write-ModulePin $folder 'Pester' '6.1.0' (Get-Sha256Hex $nupkg) (Get-Sha512Base64 $nupkg)
        $run = Invoke-ChildScript -Script (Join-Path $script:Scripts 'Initialize-CIModules.ps1') -Argument @('-Destination', (Join-Path $folder 'modules'), '-PinsPath', $pins, '-PackageDirectory', (Join-Path $folder 'packages')) -Environment @{ GITHUB_ENV = (Join-Path $folder 'env.txt') }
        $run.ExitCode | Should -Not -Be 0
        $run.Output | Should -Match 'extracted module version does not match'
        $short = Write-ModulePin $folder 'Pester' '6.1.0' 'abc' (Get-Sha512Base64 $nupkg)
        $second = Invoke-ChildScript -Script (Join-Path $script:Scripts 'Initialize-CIModules.ps1') -Argument @('-Destination', (Join-Path $folder 'modules2'), '-PinsPath', $short, '-PackageDirectory', (Join-Path $folder 'packages')) -Environment @{ GITHUB_ENV = (Join-Path $folder 'env.txt') }
        $second.ExitCode | Should -Not -Be 0
        $second.Output | Should -Match 'hash pins of Pester are not valid'
    }
    It 'the hash check runs before the package is extracted, in the script text' {
        $text = Read-RepoText '.github\scripts\Initialize-CIModules.ps1'
        $text.IndexOf('Assert-PackageHash -Path $package') | Should -BeLessThan $text.IndexOf('ExtractToDirectory')
        $text | Should -Not -Match 'Save-Module'
    }
}

Describe 'Release 3.3.0 - the monthly dependency watch reads and reports, and writes nothing to GitHub (repository files, synthetic data)' -Tag 'Release330a' {
    It 'the workflow is monthly, has read-only contents permission only, and opens no issue and no pull request' {
        $text = Read-RepoText '.github\workflows\dependency-watch.yml'
        $text | Should -Match "(?m)^    - cron: '\d{1,2} \d{1,2} \d{1,2} \* \*'$"
        $text | Should -Match "(?ms)^permissions:\n  contents: read\n\n"
        @([regex]::Matches($text, '(?m)^\s*permissions:')).Count | Should -Be 1
        $text | Should -Not -Match '(?i)(issues|pull-requests|contents|actions|checks|statuses|security-events|id-token|attestations):\s*write'
        $text | Should -Not -Match '(?i)gh (issue|pr)|create-issue|create-pull-request|peter-evans|issues\.create|pulls\.create'
        $text | Should -Match "if: \$\{\{ github\.repository == 'Nico77600/PraRemoteMailbox' \}\}"
        $text | Should -Match 'workflow_dispatch'
        $text | Should -Not -Match '(?m)^\s+pull_request'
    }
    It 'the script makes only GET requests to https addresses, in one function, and has no other way out to the network' {
        $text = Read-RepoText '.github\scripts\Invoke-DependencyWatch.ps1'
        $text | Should -Not -Match '(?i)-Method\s+(Post|Put|Patch|Delete)'
        @([regex]::Matches($text, 'Invoke-WebRequest|Invoke-RestMethod|\[Net\.|HttpClient|WebClient|curl|\bgh\b\s')).Count | Should -Be 1
        $text | Should -Match "Scheme -ne 'https'"
        $text | Should -Match "Host -ceq 'api\.github\.com'"
    }
    It 'compares a version with the range of an advisory the way GitHub writes it' -ForEach @(
        @{ Version = '7.5.11'; Range = '>= 7.5.0, < 7.5.12'; Expected = $true }
        @{ Version = '7.5.12'; Range = '>= 7.5.0, < 7.5.12'; Expected = $false }
        @{ Version = '7.5.0'; Range = '>= 7.5.0, < 7.5.12'; Expected = $true }
        @{ Version = '7.4.9'; Range = '>= 7.5.0, < 7.5.12'; Expected = $false }
        @{ Version = '6.1.0'; Range = '<= 6.1.0'; Expected = $true }
        @{ Version = '6.1.1'; Range = '<= 6.1.0'; Expected = $false }
        @{ Version = '2.0.0'; Range = '= 2.0.0'; Expected = $true }
        @{ Version = '2.0.0'; Range = '> 2.0.0'; Expected = $false }
        @{ Version = '2.0.0'; Range = '< 7.0.0-rc.1'; Expected = $true }
        @{ Version = '7.0.0'; Range = '< 7.0.0-rc.1'; Expected = $false }
        @{ Version = '7.0.0'; Range = '<= 7.0.0-rc.1'; Expected = $false }
        @{ Version = '7.0.0'; Range = '>= 7.0.0-rc.1, < 7.0.1'; Expected = $true }
        @{ Version = '2.0.0'; Range = 'garbage'; Expected = $false }
        @{ Version = '2.0.0'; Range = ''; Expected = $false }
    ) {
        Test-WatchVersionInRange -Version ([version]$Version) -Range $Range | Should -Be $Expected
    }
    It 'fails for a pinned PowerShell whose line is out of support or named by an advisory, warns for a newer patch, and keeps the floor leg informational' {
        $primary = [pscustomobject]@{ role = 'primary'; line = '7.6'; version = '7.6.10'; source = 'https://example.invalid/p'; supportEnds = '2028-11-14'; supportSource = 'https://example.invalid/s' }
        $floor = [pscustomobject]@{ role = 'floor'; line = '7.5'; version = '7.5.13'; source = 'https://example.invalid/f'; supportEnds = '2026-11-10'; supportSource = 'https://example.invalid/s' }
        $advisory = [pscustomobject]@{ ghsa_id = 'GHSA-xxxx-xxxx-xxxx'; summary = 'synthetic'; html_url = 'https://example.invalid/a'; withdrawn_at = $null; vulnerabilities = @([pscustomobject]@{ vulnerable_version_range = '>= 7.6.0, < 7.6.11' }) }
        $today = [datetime]'2026-11-23'
        @(Get-WatchPowerShellFinding -Pin $primary -ReleaseTag @('v7.6.10', 'v7.5.13') -Advisory @() -Today $today).Count | Should -Be 0
        @(Get-WatchPowerShellFinding -Pin $primary -ReleaseTag @('v7.6.10') -Advisory @() -Today ([datetime]'2028-11-15') | Where-Object Level -eq 'Fail').Count | Should -Be 1
        @(Get-WatchPowerShellFinding -Pin $primary -ReleaseTag @() -Advisory @() -Today ([datetime]'2028-09-01') | Where-Object Level -eq 'Warn').Count | Should -Be 1
        $behind = @(Get-WatchPowerShellFinding -Pin $primary -ReleaseTag @('v7.6.11', 'v7.7.0', 'v7.6.9') -Advisory @() -Today $today)
        $behind.Count | Should -Be 1
        $behind[0].Level | Should -BeExactly 'Warn'
        $behind[0].Message | Should -Match '7\.6\.11'
        $hit = @(Get-WatchPowerShellFinding -Pin $primary -ReleaseTag @('v7.6.10') -Advisory @($advisory) -Today $today)
        $hit.Count | Should -Be 1
        $hit[0].Level | Should -BeExactly 'Fail'
        $withdrawn = $advisory.PSObject.Copy(); $withdrawn.withdrawn_at = '2026-01-01T00:00:00Z'
        @(Get-WatchPowerShellFinding -Pin $primary -ReleaseTag @('v7.6.10') -Advisory @($withdrawn) -Today $today).Count | Should -Be 0
        $floorFindings = @(Get-WatchPowerShellFinding -Pin $floor -ReleaseTag @('v7.5.13') -Advisory @() -Today $today)
        $floorFindings.Count | Should -Be 1
        $floorFindings[0].Level | Should -BeExactly 'Info'
        @(Get-WatchPowerShellFinding -Pin $floor -ReleaseTag @('v7.5.14') -Advisory @() -Today $today | Where-Object Level -in 'Fail', 'Warn').Count | Should -Be 0
    }
    It 'warns when a module is behind the Gallery, fails when an advisory names its version, and says what to do' {
        $pin = [pscustomobject]@{ name = 'Pester'; version = '6.1.0'; source = 'https://example.invalid/m' }
        @(Get-WatchModuleFinding -Pin $pin -LatestVersion '6.1.0' -Advisory @()).Count | Should -Be 0
        $behind = @(Get-WatchModuleFinding -Pin $pin -LatestVersion '6.2.0' -Advisory @())
        $behind.Count | Should -Be 1
        $behind[0].Level | Should -BeExactly 'Warn'
        $behind[0].Message | Should -Match 'ci-pins\.json'
        $advisory = [pscustomobject]@{ ghsa_id = 'GHSA-yyyy'; summary = 's'; html_url = 'u'; vulnerabilities = @([pscustomobject]@{ vulnerable_version_range = '<= 6.1.0' }) }
        (@(Get-WatchModuleFinding -Pin $pin -LatestVersion '6.1.0' -Advisory @($advisory)))[0].Level | Should -BeExactly 'Fail'
        @(Get-WatchModuleFinding -Pin $pin -LatestVersion $null -Advisory $null).Count | Should -Be 0
    }
    It 'fails when the tag of a pinned action points at another commit, warns for a newer release of its major, and informs of a newer major' {
        $pin = [pscustomobject]@{ Name = 'actions/checkout'; Repository = 'actions/checkout'; Sha = ('a' * 40); Tag = 'v7.0.1'; File = 'x'; Line = 1; Valid = $true }
        @(Get-WatchActionFinding -Pin $pin -ReleaseTag @('v7.0.1', 'v6.1.0') -TagCommit ('a' * 40).ToUpperInvariant() -Advisory @()).Count | Should -Be 0
        (@(Get-WatchActionFinding -Pin $pin -ReleaseTag @('v7.0.1') -TagCommit ('b' * 40) -Advisory @()))[0].Level | Should -BeExactly 'Fail'
        $newer = @(Get-WatchActionFinding -Pin $pin -ReleaseTag @('v7.0.1', 'v7.1.0', 'v8.0.0') -TagCommit ('a' * 40) -Advisory @())
        @($newer | Where-Object Level -eq 'Warn').Count | Should -Be 1
        @($newer | Where-Object Level -eq 'Info').Count | Should -Be 1
        $advisory = [pscustomobject]@{ ghsa_id = 'GHSA-zzzz'; summary = 's'; html_url = 'u'; vulnerabilities = @([pscustomobject]@{ package = [pscustomobject]@{ ecosystem = 'actions'; name = 'Actions/Checkout' }; vulnerable_version_range = '< 7.0.2' }) }
        (@(Get-WatchActionFinding -Pin $pin -ReleaseTag @('v7.0.1') -TagCommit $null -Advisory @($advisory)))[0].Level | Should -BeExactly 'Fail'
        $other = [pscustomobject]@{ ghsa_id = 'GHSA-other'; summary = 's'; html_url = 'u'; vulnerabilities = @([pscustomobject]@{ package = [pscustomobject]@{ ecosystem = 'actions'; name = 'actions/cache' }; vulnerable_version_range = '< 7.0.2' }) }
        @(Get-WatchActionFinding -Pin $pin -ReleaseTag @('v7.0.1') -TagCommit $null -Advisory @($other)).Count | Should -Be 0 -Because 'an advisory of another action is not about this pin'
    }
    It 'warns, and never stays silent, when the version range of an advisory cannot be read, and tells that range from one that does not cover the version' {
        Get-WatchRangeState -Version ([version]'1.0.0') -Range '>= 1.0.0, < 2.0.0' | Should -BeExactly 'In'
        Get-WatchRangeState -Version ([version]'3.0.0') -Range '>= 1.0.0, < 2.0.0' | Should -BeExactly 'Out'
        foreach ($range in @('', '   ', 'garbage', '>= one', '1.0.0', '>= 1.0.0 || < 0.5', '~> 1.0')) { Get-WatchRangeState -Version ([version]'1.0.0') -Range $range | Should -BeExactly 'Unreadable' -Because "'$range'" }
        $pin = [pscustomobject]@{ name = 'Pester'; version = '6.1.0'; source = 'https://example.invalid/m' }
        $unreadable = [pscustomobject]@{ ghsa_id = 'GHSA-rrrr'; summary = 's'; html_url = 'u'; vulnerabilities = @([pscustomobject]@{ vulnerable_version_range = 'from the start' }) }
        $found = @(Get-WatchModuleFinding -Pin $pin -LatestVersion '6.1.0' -Advisory @($unreadable))
        $found.Count | Should -Be 1
        $found[0].Level | Should -BeExactly 'Warn'
        $found[0].Message | Should -Match 'GHSA-rrrr'
        $found[0].Message | Should -Match 'cannot be read'
        $mixed = [pscustomobject]@{ ghsa_id = 'GHSA-mmmm'; summary = 's'; html_url = 'u'; vulnerabilities = @([pscustomobject]@{ vulnerable_version_range = 'from the start' }, [pscustomobject]@{ vulnerable_version_range = '<= 6.1.0' }) }
        (@(Get-WatchModuleFinding -Pin $pin -LatestVersion '6.1.0' -Advisory @($mixed)))[0].Level | Should -BeExactly 'Fail' -Because 'a range that covers the version wins over one that cannot be read'
        $outside = [pscustomobject]@{ ghsa_id = 'GHSA-oooo'; summary = 's'; html_url = 'u'; vulnerabilities = @([pscustomobject]@{ vulnerable_version_range = '< 5.0.0' }) }
        @(Get-WatchModuleFinding -Pin $pin -LatestVersion '6.1.0' -Advisory @($outside)).Count | Should -Be 0
    }
    It 'reads the advisories of the nuget packages of PowerShell and of its .NET runtime, by package name, and fails the primary pin and only warns for the floor' {
        $primary = [pscustomobject]@{ role = 'primary'; line = '7.6'; version = '7.6.10'; dotNetRuntime = '10.0.15'; source = 'u'; supportEnds = '2028-11-14'; supportSource = 's' }
        $floor = [pscustomobject]@{ role = 'floor'; line = '7.5'; version = '7.5.13'; dotNetRuntime = '9.0.22'; source = 'u'; supportEnds = '2028-11-14'; supportSource = 's' }
        $runtime = [pscustomobject]@{ ghsa_id = 'GHSA-run1'; summary = 'runtime'; html_url = 'u'; vulnerabilities = @(
                [pscustomobject]@{ package = [pscustomobject]@{ ecosystem = 'nuget'; name = 'Microsoft.NETCore.App.Runtime.win-x64' }; vulnerable_version_range = '>= 10.0.0, < 10.0.16' }
                [pscustomobject]@{ package = [pscustomobject]@{ ecosystem = 'nuget'; name = 'Microsoft.NETCore.App.Runtime.win-x86' }; vulnerable_version_range = '>= 9.0.0, < 9.0.30' }) }
        $sdk = [pscustomobject]@{ ghsa_id = 'GHSA-sdk1'; summary = 'sdk'; html_url = 'u'; vulnerabilities = @([pscustomobject]@{ package = [pscustomobject]@{ ecosystem = 'nuget'; name = 'System.Management.Automation' }; vulnerable_version_range = '>= 7.6.0, < 7.6.11' }) }
        $found = @(Get-WatchPowerShellFinding -Pin $primary -ReleaseTag @('v7.6.10') -Advisory @() -Today ([datetime]'2026-11-23') -PackageAdvisory @($sdk) -RuntimeAdvisory @($runtime))
        @($found | Where-Object Level -eq 'Fail').Count | Should -Be 2
        ($found | Where-Object { $_.Component -match '\.NET runtime 10\.0\.15' }).Message | Should -Match 'GHSA-run1'
        ($found | Where-Object { $_.Message -match 'GHSA-sdk1' }).Level | Should -BeExactly 'Fail'
        $warned = @(Get-WatchPowerShellFinding -Pin $floor -ReleaseTag @('v7.5.13') -Advisory @() -Today ([datetime]'2026-11-23') -PackageAdvisory @() -RuntimeAdvisory @($runtime))
        @($warned | Where-Object Level -eq 'Fail').Count | Should -Be 0 -Because 'the x86 entry and the other range do not name 9.0.22 of the x64 package'
        $floorHit = [pscustomobject]@{ ghsa_id = 'GHSA-run2'; summary = 'runtime'; html_url = 'u'; vulnerabilities = @([pscustomobject]@{ package = [pscustomobject]@{ ecosystem = 'nuget'; name = 'Microsoft.NETCore.App.Runtime.win-x64' }; vulnerable_version_range = '>= 9.0.0, < 9.0.23' }) }
        (@(Get-WatchPowerShellFinding -Pin $floor -ReleaseTag @('v7.5.13') -Advisory @() -Today ([datetime]'2026-11-23') -PackageAdvisory @() -RuntimeAdvisory @($floorHit) | Where-Object { $_.Message -match 'GHSA-run2' }))[0].Level | Should -BeExactly 'Warn'
    }
    It 'fails when every lookup failed, or every lookup of one kind of source failed, and counts the lookups that it makes' {
        @(Get-WatchSourceFinding -Stats @{ 'GitHub releases' = [pscustomobject]@{ Attempts = 3; Failures = 1 }; 'PowerShell Gallery' = [pscustomobject]@{ Attempts = 2; Failures = 0 } }).Count | Should -Be 0
        $kind = @(Get-WatchSourceFinding -Stats @{ 'GitHub releases' = [pscustomobject]@{ Attempts = 3; Failures = 3 }; 'PowerShell Gallery' = [pscustomobject]@{ Attempts = 2; Failures = 0 } })
        $kind.Count | Should -Be 1
        $kind[0].Level | Should -BeExactly 'Fail'
        $kind[0].Component | Should -Match 'GitHub releases'
        $all = @(Get-WatchSourceFinding -Stats @{ 'GitHub releases' = [pscustomobject]@{ Attempts = 3; Failures = 3 }; 'PowerShell Gallery' = [pscustomobject]@{ Attempts = 2; Failures = 2 } })
        @($all | Where-Object Level -eq 'Fail').Count | Should -Be 3
        $none = @(Get-WatchSourceFinding -Stats @{})
        $none.Count | Should -Be 1
        $none[0].Level | Should -BeExactly 'Fail'
        $script:WatchStats = @{}; $script:WatchCache = @{}
        $findings = New-Object 'System.Collections.Generic.List[object]'
        $good = Invoke-WatchSource -Kind 'K' -Component 'c' -Findings $findings -Lookup { 'value' }
        $bad = Invoke-WatchSource -Kind 'K' -Component 'c' -Findings $findings -Lookup { throw 'Source unavailable: synthetic' }
        $cached = Invoke-WatchSource -Kind 'K' -Component 'c' -Findings $findings -Key 'same' -Lookup { 'first' }
        $again = Invoke-WatchSource -Kind 'K' -Component 'c' -Findings $findings -Key 'same' -Lookup { 'second' }
        $good | Should -BeExactly 'value'
        $bad | Should -BeNullOrEmpty
        $again | Should -BeExactly 'first'
        $script:WatchStats['K'].Attempts | Should -Be 3
        $script:WatchStats['K'].Failures | Should -Be 1
        $findings.Count | Should -Be 1
        $findings[0].Level | Should -BeExactly 'Warn'
        $script:WatchStats = @{}; $script:WatchCache = @{}
    }
    It 'warns 90 days before the signing certificate ends, fails when it has ended, and compares the pinned thumbprint with the one of the signed manifest' {
        $certificate = [pscustomobject]@{ thumbprint = '0F28E442889F17B5F4D251E8F96E7CC6E2C9C6D6'; notAfter = '2027-10-13'; warnDays = 90 }
        @(Get-WatchCertificateFinding -Certificate $certificate -ManifestThumbprint $certificate.thumbprint -Today ([datetime]'2026-11-23')).Count | Should -Be 0
        @(Get-WatchCertificateFinding -Certificate $certificate -ManifestThumbprint $certificate.thumbprint -Today ([datetime]'2027-07-14')).Count | Should -Be 0
        $near = @(Get-WatchCertificateFinding -Certificate $certificate -ManifestThumbprint $certificate.thumbprint -Today ([datetime]'2027-07-15'))
        $near.Count | Should -Be 1
        $near[0].Level | Should -BeExactly 'Warn'
        $near[0].Message | Should -Match '2027-10-13 \(90 days\)'
        (@(Get-WatchCertificateFinding -Certificate $certificate -ManifestThumbprint $certificate.thumbprint -Today ([datetime]'2027-10-14')))[0].Level | Should -BeExactly 'Fail'
        $other = @(Get-WatchCertificateFinding -Certificate $certificate -ManifestThumbprint ('0f28e442889f17b5f4d251e8f96e7cc6e2c9c6d6') -Today ([datetime]'2026-11-23'))
        $other.Count | Should -Be 0 -Because 'a thumbprint is compared ignoring case'
        $changed = @(Get-WatchCertificateFinding -Certificate $certificate -ManifestThumbprint ('A' * 40) -Today ([datetime]'2026-11-23'))
        $changed.Count | Should -Be 1
        $changed[0].Level | Should -BeExactly 'Warn'
    }
    It 'holds the certificate end date in the pin file, for the certificate that the signed manifest names' {
        $pin = (Get-PinData).signingCertificate
        $pin.notAfter | Should -BeExactly '2027-10-13'
        [int]$pin.warnDays | Should -Be 90
        $pin.thumbprint | Should -Match '\A[0-9A-F]{40}\z'
        (Read-RepoText 'package\PackageIntegrity.psd1') | Should -Match ("SignerThumbprint = '" + $pin.thumbprint + "'")
    }
    It 'writes a message in a workflow command with the percent sign and the line breaks escaped, and uses that for every error and warning' {
        ConvertTo-WatchAnnotation "50% done`r`nsecond line`nthird" | Should -BeExactly '50%25 done%0D%0Asecond line%0Athird'
        ConvertTo-WatchAnnotation $null | Should -BeExactly ''
        ConvertTo-WatchAnnotation '%0A' | Should -BeExactly '%250A'
        $text = Read-RepoText '.github\scripts\Invoke-DependencyWatch.ps1'
        $text | Should -Match ([regex]::Escape("`$text = ConvertTo-WatchAnnotation ('{0}: {1}' -f `$item.Component, `$item.Message)"))
        $text | Should -Match ([regex]::Escape("Write-Output ('::error title=Dependency watch::' + `$text)"))
        $text | Should -Match ([regex]::Escape("Write-Output ('::warning title=Dependency watch::' + `$text)"))
        $text | Should -Not -Match '::(error|warning)[^\r\n]*\+ \$item'
    }
    It 'tells where the last run stands: the run date and the 60 days without repository activity after which GitHub stops a scheduled workflow' {
        $summary = Format-WatchSummary -Finding @() -Today ([datetime]'2026-11-23')
        $summary | Should -Match 'Run date: 2026-11-23 \(UTC\)'
        $summary | Should -Match 'after 60 days without repository activity'
        $summary | Should -Match 'if no run is listed after 2027-01-02'
        $summary | Should -Match 'keep-alive commit is not needed'
    }
    It 'takes the newer release of an action from the tags of its releases: the codeql-bundle releases and the older major are not candidates' {
        $pin = [pscustomobject]@{ Name = 'github/codeql-action/init'; Repository = 'github/codeql-action'; Sha = ('a' * 40); Tag = 'v4.38.3'; File = 'x'; Line = 1; Valid = $true }
        $tags = @('codeql-bundle-v2.27.5', 'v3.39.4', 'v4.39.4', 'codeql-bundle-v2.27.4', 'v4.39.3', 'v4.38.3', 'v4.39.5-beta.1')
        (Get-WatchLatestInLine -Pinned ([version]'4.38.3') -Tag $tags).ToString() | Should -BeExactly '4.39.4'
        $found = @(Get-WatchActionFinding -Pin $pin -ReleaseTag $tags -TagCommit $pin.Sha -Advisory @())
        $found.Count | Should -Be 1
        $found[0].Message | Should -Match '4\.39\.4'
        $releases = @(
            [pscustomobject]@{ tag_name = 'codeql-bundle-v2.27.5'; name = 'CodeQL Bundle v2.27.5'; draft = $false; prerelease = $false }
            [pscustomobject]@{ tag_name = 'v4.39.4'; name = 'v4.39.4'; draft = $false; prerelease = $false }
            [pscustomobject]@{ tag_name = 'v4.40.0'; name = 'v4.40.0'; draft = $true; prerelease = $false }
            [pscustomobject]@{ tag_name = 'v4.41.0-rc1'; name = 'v4.41.0-rc1'; draft = $false; prerelease = $true })
        $json = ConvertTo-Json -InputObject $releases -Depth 4
        Mock Invoke-WatchRequest -MockWith ({ $json }.GetNewClosure())
        @(Get-WatchReleaseTag 'github/codeql-action') | Should -Be @('codeql-bundle-v2.27.5', 'v4.39.4')
    }
    It 'reads the declared minimums of the package, and the summary table escapes what it prints' {
        $declared = Get-WatchDeclaredMinimum $script:Repo
        $declared.PowerShell | Should -Match '\A\d+\.\d+\z'
        $declared.ExchangeOnlineManagement | Should -Match '\A\d+\.\d+\.\d+\z'
        $declared.GraphAuthentication | Should -Match '\A\d+\.\d+\.\d+\z'
        $summary = Format-WatchSummary -Finding @(New-WatchFinding Warn 'a|b' "line one`nline two | pipe" 'https://example.invalid/x') -Today ([datetime]'2026-11-23')
        $summary | Should -Match 'a\\\|b'
        $summary | Should -Match 'line one line two \\\| pipe'
        (Format-WatchSummary -Finding @() -Today ([datetime]'2026-11-23')) | Should -Match 'Nothing to act on'
    }
}

Describe 'Release 3.3.0 - the CodeQL job runs for this repository only (repository files)' -Tag 'Release330a' {
    It 'the guard names this repository and no other repository of the account' {
        $text = Read-RepoText '.github\workflows\codeql.yml'
        $names = @([regex]::Matches($text, 'Nico77600/[A-Za-z0-9_.-]+') | ForEach-Object Value | Sort-Object -Unique)
        $names | Should -Be @('Nico77600/PraRemoteMailbox')
        $text | Should -Match "(?m)^    if: \$\{\{ github\.repository == 'Nico77600/PraRemoteMailbox' && \(github\.event_name == 'pull_request' \|\| github\.ref == 'refs/heads/main'\) \}\}$"
    }
}

Describe 'Release 3.3.0 - every test file is run by the gate and by the CI (repository files)' -Tag 'Release330a' {
    It 'the gate, the CI configuration and the tests folder list the same test files' {
        $onDisk = @(Get-ChildItem -LiteralPath $PSScriptRoot -File -Filter '*.Tests.ps1' | ForEach-Object Name | Sort-Object { $_ } -CaseSensitive)
        $gate = Read-RepoText 'tests\Invoke-TestGate.ps1'
        $inGate = @([regex]::Matches($gate, "Join-Path \`$PSScriptRoot '([A-Za-z0-9.]+\.Tests\.ps1)'") | ForEach-Object { $_.Groups[1].Value } | Sort-Object { $_ } -CaseSensitive)
        $inCi = @((Read-RepoText '.github\ci.json' | ConvertFrom-Json).tests | ForEach-Object { [IO.Path]::GetFileName($_) } | Sort-Object { $_ } -CaseSensitive)
        ($inGate -join '|') | Should -BeExactly ($onDisk -join '|')
        ($inCi -join '|') | Should -BeExactly ($onDisk -join '|')
    }
}

Describe 'Release 3.3.0 - the bill of materials and the dependency declaration of a release ZIP (tool, synthetic package built from the repository package)' -Tag 'Release330a' {
    BeforeAll {
        $script:Sbom = Join-Path $script:Repo 'tools\New-Sbom.ps1'
        $script:SbomWork = New-Folder 'sbom'
        $script:SbomPackage = Join-Path $script:SbomWork 'PraRemoteMailbox-9.9.9'
        New-PraIntegrityFixture -SourcePackage (Join-Path $script:Repo 'package') -Destination $script:SbomPackage -Changelog (Join-Path $script:Repo 'CHANGELOG.md') -IncludeChangelog
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $script:SbomZip = Join-Path $script:SbomWork 'PraRemoteMailbox-9.9.9.zip'
        [IO.Compression.ZipFile]::CreateFromDirectory($script:SbomPackage, $script:SbomZip, [IO.Compression.CompressionLevel]::Optimal, $true)
        $script:SbomRun = Invoke-ChildScript -Script $script:Sbom -Argument @('-PackageRoot', $script:SbomPackage, '-ZipPath', $script:SbomZip, '-RepositoryRoot', $script:Repo, '-Created', '2026-11-23T10:00:00Z')
        $script:SbomFile = $script:SbomZip + '.spdx.json'
        $script:DeclarationFile = Join-Path $script:SbomWork 'PraRemoteMailbox-9.9.9-dependencies.md'
    }
    It 'writes the two files next to the ZIP and returns their paths' {
        $script:SbomRun.ExitCode | Should -Be 0 -Because $script:SbomRun.Output
        Test-Path -LiteralPath $script:SbomFile | Should -BeTrue
        Test-Path -LiteralPath $script:DeclarationFile | Should -BeTrue
        $script:SbomRun.Output | Should -Match ([regex]::Escape($script:SbomFile))
    }
    It 'describes the ZIP: its SHA-256, one entry per file with its SHA-256, no third-party component shipped' {
        $document = [IO.File]::ReadAllText($script:SbomFile) | ConvertFrom-Json -DateKind String
        $document.spdxVersion | Should -BeExactly 'SPDX-2.3'
        $document.dataLicense | Should -BeExactly 'CC0-1.0'
        $document.creationInfo.created | Should -BeExactly '2026-11-23T10:00:00Z'
        $root = @($document.packages | Where-Object SPDXID -eq 'SPDXRef-Package-PraRemoteMailbox')
        $root.Count | Should -Be 1
        $root[0].checksums[0].checksumValue | Should -BeExactly (Get-Sha256Hex $script:SbomZip).ToLowerInvariant()
        $root[0].licenseDeclared | Should -BeExactly 'MIT'
        $root[0].filesAnalyzed | Should -BeTrue
        $root[0].packageVerificationCode.packageVerificationCodeValue | Should -Match '\A[0-9a-f]{40}\z'
        $sha1 = [string[]]@(Get-ChildItem -LiteralPath $script:SbomPackage -Recurse -File | ForEach-Object { (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA1).Hash.ToLowerInvariant() })
        [Array]::Sort($sha1, [StringComparer]::Ordinal)
        $expectedCode = [Convert]::ToHexString([Security.Cryptography.SHA1]::HashData([Text.Encoding]::ASCII.GetBytes(($sha1 -join '')))).ToLowerInvariant()
        $root[0].packageVerificationCode.packageVerificationCodeValue | Should -BeExactly $expectedCode -Because 'the code is the SHA-1 of the sorted SHA-1 values of the files'
        $folderFiles = @(Get-ChildItem -LiteralPath $script:SbomPackage -Recurse -File)
        @($document.files).Count | Should -Be $folderFiles.Count
        $entry = @($document.files | Where-Object fileName -eq './README.md')[0]
        ($entry.checksums | Where-Object algorithm -eq 'SHA256').checksumValue | Should -BeExactly (Get-Sha256Hex (Join-Path $script:SbomPackage 'README.md')).ToLowerInvariant()
        @($document.relationships | Where-Object { $_.relationshipType -eq 'CONTAINS' -and $_.spdxElementId -eq $root[0].SPDXID }).Count | Should -Be $folderFiles.Count
        @($document.relationships | Where-Object relationshipType -eq 'DESCRIBES').Count | Should -Be 1
    }
    It 'declares what is required and not bundled, with the minimums that the package itself holds, and what builds and tests it' {
        $document = [IO.File]::ReadAllText($script:SbomFile) | ConvertFrom-Json
        $common = [IO.File]::ReadAllText((Join-Path $script:SbomPackage 'module\PRA.Common.psm1'))
        $psd1 = [IO.File]::ReadAllText((Join-Path $script:SbomPackage 'PraRemoteMailbox.psd1'))
        $declared = [pscustomobject]@{
            PowerShell = [regex]::Match($psd1, "(?m)^\s*PowerShellVersion\s*=\s*'([0-9.]+)'").Groups[1].Value
            ExchangeOnlineManagement = [regex]::Match($common, "(?m)^\`$script:PraMinExoVersion\s*=\s*'([0-9.]+)'").Groups[1].Value
            GraphAuthentication = [regex]::Match($common, "(?m)^\`$script:PraMinGraphVersion\s*=\s*'([0-9.]+)'").Groups[1].Value
        }
        $required = @($document.relationships | Where-Object relationshipType -eq 'DEPENDS_ON')
        $required.Count | Should -Be 6
        $names = @($document.packages | Where-Object { $_.SPDXID -like 'SPDXRef-Required-*' } | ForEach-Object name | Sort-Object)
        $names.Count | Should -Be 6
        foreach ($expected in 'PowerShell', 'ActiveDirectory', 'ADSync', 'ExchangeOnlineManagement', 'Microsoft.Graph.Authentication', 'Microsoft.Graph.Users') { $names | Should -Contain $expected }
        (@($document.packages | Where-Object name -eq 'ExchangeOnlineManagement')[0].comment) | Should -Match ('at least version ' + [regex]::Escape($declared.ExchangeOnlineManagement))
        (@($document.packages | Where-Object name -eq 'Microsoft.Graph.Users')[0].comment) | Should -Match ('at least version ' + [regex]::Escape($declared.GraphAuthentication))
        (@($document.packages | Where-Object name -eq 'PowerShell')[0].comment) | Should -Match ('at least version ' + [regex]::Escape($declared.PowerShell))
        $build = @($document.relationships | Where-Object relationshipType -eq 'BUILD_DEPENDENCY_OF')
        $pins = Get-PinData
        $build.Count | Should -Be (1 + @($pins.modules).Count + @($pins.testModules).Count + @(Get-WatchWorkflowPin $script:Repo | ForEach-Object { '{0}@{1}' -f $_.Repository, $_.Tag } | Sort-Object -Unique).Count)
        $pester = @($document.packages | Where-Object { $_.name -eq 'Pester' })[0]
        $pester.checksums[0].checksumValue | Should -BeExactly (@($pins.modules | Where-Object name -eq 'Pester')[0].sha256.ToLowerInvariant())
        $graphBuild = @($document.packages | Where-Object { $_.SPDXID -eq 'SPDXRef-Build-Microsoft.Graph.Authentication-2.41.1' })
        $graphBuild.Count | Should -Be 1
        $graphBuild[0].versionInfo | Should -BeExactly @($pins.testModules)[0].version
        $graphBuild[0].checksums[0].checksumValue | Should -BeExactly @($pins.testModules)[0].sha256.ToLowerInvariant()
        $graphBuild[0].comment | Should -Match 'pinned to one version on purpose'
        @($document.relationships | Where-Object { $_.relationshipType -eq 'BUILD_DEPENDENCY_OF' -and $_.spdxElementId -eq $graphBuild[0].SPDXID }).Count | Should -Be 1
        $declaration = [IO.File]::ReadAllText($script:DeclarationFile)
        $declaration | Should -Match ([regex]::Escape('| Microsoft.Graph.Authentication | 2.41.1 | ' + @($pins.testModules)[0].sha256.ToLowerInvariant() + ' |'))
        $declaration | Should -Match 'ships no third-party code and no third-party binary'
        $declaration | Should -Match ([regex]::Escape('| ExchangeOnlineManagement | ' + $declared.ExchangeOnlineManagement + ' |'))
        $declaration | Should -Match 'actions/checkout \(GitHub Actions\) \| v7\.0\.1 \| 3d3c42e5aac5ba805825da76410c181273ba90b1'
        $declaration | Should -Not -Match "`r"
    }
    It 'is the same bytes when it is written again for the same ZIP and the same time, and never overwrites a file' {
        $again = New-Folder 'again'
        $second = Invoke-ChildScript -Script $script:Sbom -Argument @('-PackageRoot', $script:SbomPackage, '-ZipPath', $script:SbomZip, '-RepositoryRoot', $script:Repo, '-Created', '2026-11-23T10:00:00Z', '-OutputDirectory', $again)
        $second.ExitCode | Should -Be 0 -Because $second.Output
        (Get-Sha256Hex (Join-Path $again 'PraRemoteMailbox-9.9.9.zip.spdx.json')) | Should -BeExactly (Get-Sha256Hex $script:SbomFile)
        (Get-Sha256Hex (Join-Path $again 'PraRemoteMailbox-9.9.9-dependencies.md')) | Should -BeExactly (Get-Sha256Hex $script:DeclarationFile)
        $third = Invoke-ChildScript -Script $script:Sbom -Argument @('-PackageRoot', $script:SbomPackage, '-ZipPath', $script:SbomZip, '-RepositoryRoot', $script:Repo)
        $third.ExitCode | Should -Not -Be 0
        $third.Output | Should -Match 'never overwritten'
    }
    It 'stops when the ZIP and the package folder differ, and when a file does not match the signed manifest (unless -Unsigned)' {
        $other = New-Folder 'differ'
        $zip = Join-Path $other 'PraRemoteMailbox-9.9.9.zip'
        Copy-Item -LiteralPath $script:SbomZip -Destination $zip
        $archive = [IO.Compression.ZipFile]::Open($zip, [IO.Compression.ZipArchiveMode]::Update)
        try {
            $entry = $archive.GetEntry('PraRemoteMailbox-9.9.9/LICENSE')
            $stream = $entry.Open(); $stream.SetLength(0); $writer = New-Object IO.StreamWriter($stream); $writer.Write('changed'); $writer.Dispose()
        }
        finally { $archive.Dispose() }
        $run = Invoke-ChildScript -Script $script:Sbom -Argument @('-PackageRoot', $script:SbomPackage, '-ZipPath', $zip, '-RepositoryRoot', $script:Repo, '-OutputDirectory', $other)
        $run.ExitCode | Should -Not -Be 0
        $run.Output | Should -Match 'The ZIP and the package folder differ for LICENSE'
        $tampered = Join-Path $other 'PraRemoteMailbox-9.9.9'
        Copy-Item -LiteralPath $script:SbomPackage -Destination $tampered -Recurse
        [IO.File]::AppendAllText((Join-Path $tampered 'LICENSE'), ' ')
        $tamperedZip = Join-Path $other 'tampered.zip'
        [IO.Compression.ZipFile]::CreateFromDirectory($tampered, $tamperedZip, [IO.Compression.CompressionLevel]::Optimal, $true)
        $release = Invoke-ChildScript -Script $script:Sbom -Argument @('-PackageRoot', $tampered, '-ZipPath', $tamperedZip, '-RepositoryRoot', $script:Repo, '-OutputDirectory', (Join-Path $other 'release'))
        $release.ExitCode | Should -Not -Be 0
        $release.Output | Should -Match 'does not match the signed manifest: LICENSE'
        $unsigned = Invoke-ChildScript -Script $script:Sbom -Argument @('-PackageRoot', $tampered, '-ZipPath', $tamperedZip, '-RepositoryRoot', $script:Repo, '-OutputDirectory', (Join-Path $other 'ci'), '-Unsigned')
        $unsigned.ExitCode | Should -Be 0 -Because $unsigned.Output
        ([IO.File]::ReadAllText((Join-Path $other 'ci\tampered.zip.spdx.json')) | ConvertFrom-Json).creationInfo.comment | Should -Match 'never a release'
    }
}

Describe 'Release 3.3.0 - comparing a release ZIP with the source committed in git (tool, synthetic repository)' -Tag 'Release330a' {
    BeforeAll {
        $script:Compare = Join-Path $script:Repo 'tools\Compare-ReleaseSource.ps1'
        $script:GitRoot = New-Folder 'git'
        function script:Invoke-TestGit([string[]]$Argument) {
            $output = & git -C $script:GitRoot -c user.name=gate -c user.email=gate@gate.invalid -c commit.gpgsign=false -c core.autocrlf=false -c core.safecrlf=false @Argument 2>&1
            if ($LASTEXITCODE -ne 0) { throw "git $($Argument -join ' ') failed: $output" }
            $output
        }
        $config = @"
@{
    Environment = 'LAB1'
    DomainController = 'dc01.contoso.invalid'
    Scope = @{
        SearchBase = 'OU=Tests,DC=contoso,DC=invalid'
        GroupDN = 'CN=Scope,DC=contoso,DC=invalid'
        CsvPath = 'targets.csv'
    }
    Routing = @{
        RoutingDomain = 'contoso.mail.onmicrosoft.com'
    }
    Licensing = @{
        GroupDN = 'CN=License,DC=contoso,DC=invalid'
    }
    EntraConnect = @{
        Server = 'sync01.contoso.invalid'
    }
    SharedMailbox = @{
        CsvPath = 'shared.csv'
        ExcludeTrusteeSamAccountNames = @('Administrator', 'svc-sync')
    }
    Cloud = @{
        TenantId = '00000000-0000-0000-0000-000000000001'
        Organization = 'contoso.onmicrosoft.com'
        AppId = '00000000-0000-0000-0000-000000000002'
        CertificateThumbprint = 'AABBCCDDEEFF00112233445566778899AABBCCDD'
        UserPrincipalName = 'admin@contoso.invalid'
    }
    Storage = @{
        CertificateThumbprint = 'AABBCCDDEEFF00112233445566778899AABBCCDD'
    }
}
"@
        $script:ExpectedConfig = $config.Replace("'LAB1'", "'PROD'").Replace("'dc01.contoso.invalid'", "''").Replace("'OU=Tests,DC=contoso,DC=invalid'", "''").Replace("'CN=Scope,DC=contoso,DC=invalid'", "''").Replace("'targets.csv'", "''").Replace("'contoso.mail.onmicrosoft.com'", "''").Replace("'CN=License,DC=contoso,DC=invalid'", "''").Replace("'sync01.contoso.invalid'", "''").Replace("'shared.csv'", "''").Replace("@('Administrator', 'svc-sync')", "@('Administrator')").Replace("'00000000-0000-0000-0000-000000000001'", "''").Replace("'contoso.onmicrosoft.com'", "''").Replace("'00000000-0000-0000-0000-000000000002'", "''").Replace("'AABBCCDDEEFF00112233445566778899AABBCCDD'", "''").Replace("'admin@contoso.invalid'", "''")
        $files = [ordered]@{
            'package/module/PRA.Common.psm1' = [Text.Encoding]::UTF8.GetBytes("`$script:ToolVersion = '9.9.9'`r`nfunction x { }`r`n")
            'package/README.md' = [Text.Encoding]::UTF8.GetBytes("# readme`r`nline two`r`n")
            'package/docs/images/a.png' = [byte[]](137, 80, 78, 71, 13, 10, 26, 10, 0, 1, 2, 3)
            'package/config/PraRemoteMailbox.config.psd1' = (New-Object Text.UTF8Encoding($true)).GetPreamble() + [Text.Encoding]::UTF8.GetBytes($config.Replace("`r`n", "`n"))
            'CHANGELOG.md' = [Text.Encoding]::UTF8.GetBytes("# changes`r`n")
            'tests/ignored.ps1' = [Text.Encoding]::UTF8.GetBytes("x`r`n")
        }
        foreach ($path in $files.Keys) {
            $full = Join-Path $script:GitRoot $path
            $null = New-Item -ItemType Directory -Path (Split-Path $full -Parent) -Force
            [IO.File]::WriteAllBytes($full, [byte[]]$files[$path])
        }
        [IO.File]::WriteAllText((Join-Path $script:GitRoot '.gitattributes'), "* text=auto eol=lf`n", $script:Utf8)
        Invoke-TestGit @('init', '-q', '-b', 'main') | Out-Null
        Invoke-TestGit @('add', '-A') | Out-Null
        Invoke-TestGit @('commit', '-q', '-m', 'synthetic') | Out-Null
        Invoke-TestGit @('tag', 'v9.9.9') | Out-Null
        # The files of the ZIP are the committed blobs, not the working tree: a text file is taken from the object database.
        function script:New-ReleaseZip([string]$Path, [hashtable]$Replace = @{}, [string[]]$Skip = @(), [hashtable]$Add = @{}, [string]$Top = 'PraRemoteMailbox-9.9.9') {
            $content = [ordered]@{}
            foreach ($spec in @(@('module/PRA.Common.psm1', 'package/module/PRA.Common.psm1'), @('README.md', 'package/README.md'), @('docs/images/a.png', 'package/docs/images/a.png'), @('CHANGELOG.md', 'CHANGELOG.md'))) {
                $oid = (Invoke-TestGit @('rev-parse', ('v9.9.9:' + $spec[1]))).Trim()
                $info = New-Object Diagnostics.ProcessStartInfo 'git'
                foreach ($item in @('-C', $script:GitRoot, 'cat-file', 'blob', $oid)) { $info.ArgumentList.Add($item) }
                $info.RedirectStandardOutput = $true; $info.UseShellExecute = $false
                $process = [Diagnostics.Process]::Start($info); $memory = New-Object IO.MemoryStream; $process.StandardOutput.BaseStream.CopyTo($memory); $process.WaitForExit(); $process.Dispose()
                $content[$spec[0]] = $memory.ToArray()
            }
            $content['config/PraRemoteMailbox.config.psd1'] = (New-Object Text.UTF8Encoding($true)).GetPreamble() + [Text.Encoding]::UTF8.GetBytes($script:ExpectedConfig.Replace("`r`n", "`n"))
            foreach ($key in $Replace.Keys) { $content[$key] = [byte[]]$Replace[$key] }
            foreach ($key in $Skip) { $content.Remove($key) }
            foreach ($key in $Add.Keys) { $content[$key] = [byte[]]$Add[$key] }
            $stream = [IO.File]::Open($Path, [IO.FileMode]::CreateNew)
            $archive = New-Object IO.Compression.ZipArchive($stream, [IO.Compression.ZipArchiveMode]::Create)
            try {
                foreach ($key in $content.Keys) {
                    $entry = $archive.CreateEntry($(if ($key.StartsWith('RAW:')) { $key.Substring(4) } else { $Top + '/' + $key }))
                    $writer = $entry.Open(); $bytes = [byte[]]$content[$key]; $writer.Write($bytes, 0, $bytes.Length); $writer.Dispose()
                }
            }
            finally { $archive.Dispose(); $stream.Dispose() }
        }
        function script:Invoke-Compare([string]$Zip, [string]$Commit = 'v9.9.9', [string[]]$Extra = @()) {
            Invoke-ChildScript -Script $script:Compare -Argument (@('-ZipPath', $Zip, '-Commit', $Commit, '-RepositoryPath', $script:GitRoot) + $Extra)
        }
    }
    It 'says REPRODUCIBLE when every file of the ZIP has the committed bytes, the configuration has its environment values emptied, and the line endings are those of the blobs' {
        $zip = Join-Path (New-Folder 'z') 'PraRemoteMailbox-9.9.9.zip'
        New-ReleaseZip $zip
        $run = Invoke-Compare $zip
        $run.ExitCode | Should -Be 0 -Because $run.Output
        $run.Output | Should -Match 'RESULT: REPRODUCIBLE'
        $run.Output | Should -Match '5 in the ZIP, 5 identical'
        $run.Output | Should -Match 'Not proven : .*built'
        $report = Join-Path (Split-Path $zip -Parent) 'report.json'
        $json = Invoke-Compare $zip 'main' @('-OutputPath', $report)
        $json.ExitCode | Should -Be 0 -Because $json.Output
        $data = [IO.File]::ReadAllText($report) | ConvertFrom-Json
        $data.Reproducible | Should -BeTrue
        $data.Commit | Should -Match '\A[0-9a-f]{40}\z'
        $data.ZipSha256 | Should -BeExactly (Get-Sha256Hex $zip).ToLowerInvariant()
        (Invoke-Compare $zip 'main' @('-OutputPath', $report)).ExitCode | Should -Be 2
    }
    It 'says DIFFERENT, and names the file, for a changed byte, a file that is not committed, a configuration that was not emptied, a path that climbs out, another top folder and a duplicate' -ForEach @(
        @{ Case = 'changed byte'; Match = 'README\.md: Different' }
        @{ Case = 'file not committed'; Match = 'extra\.txt: NotInCommit' }
        @{ Case = 'configuration kept'; Match = 'PraRemoteMailbox\.config\.psd1: Different' }
        @{ Case = 'climbing path'; Match = 'Refused' }
        @{ Case = 'top folder'; Match = 'top folder of the ZIP is' }
        @{ Case = 'duplicate'; Match = 'duplicate entry' }
        @{ Case = 'committed file missing'; Match = 'README\.md: MissingFromZip' }
        @{ Case = 'committed configuration missing'; Match = 'PraRemoteMailbox\.config\.psd1: MissingFromZip' }
    ) {
        $zip = Join-Path (New-Folder 'z') 'PraRemoteMailbox-9.9.9.zip'
        switch ($Case) {
            'changed byte' { New-ReleaseZip $zip -Replace @{ 'README.md' = [Text.Encoding]::UTF8.GetBytes("# readme`r`nline twO`r`n") } }
            'file not committed' { New-ReleaseZip $zip -Add @{ 'extra.txt' = [byte[]](1, 2, 3) } }
            'configuration kept' { New-ReleaseZip $zip -Replace @{ 'config/PraRemoteMailbox.config.psd1' = [Text.Encoding]::UTF8.GetBytes('@{ Environment = ''LAB1'' }') } }
            'climbing path' { New-ReleaseZip $zip -Add @{ 'RAW:PraRemoteMailbox-9.9.9/../evil.ps1' = [byte[]](1) } }
            'top folder' { New-ReleaseZip $zip -Top 'PraRemoteMailbox-9.9.8' }
            'duplicate' { New-ReleaseZip $zip -Add @{ 'RAW:PraRemoteMailbox-9.9.9/README.md' = [Text.Encoding]::UTF8.GetBytes('x') } }
            'committed file missing' { New-ReleaseZip $zip -Skip @('README.md') }
            'committed configuration missing' { New-ReleaseZip $zip -Skip @('config/PraRemoteMailbox.config.psd1') }
        }
        $run = Invoke-Compare $zip
        $run.ExitCode | Should -Be 1 -Because $run.Output
        $run.Output | Should -Match 'RESULT: DIFFERENT'
        $run.Output | Should -Match $Match
    }
    It 'does not compare, and says why, for a missing ZIP, an unknown commit, a commit that is not a plain name, and a ZIP that is not a ZIP' {
        $folder = New-Folder 'z'
        $zip = Join-Path $folder 'PraRemoteMailbox-9.9.9.zip'
        New-ReleaseZip $zip
        (Invoke-Compare (Join-Path $folder 'missing.zip')).Output | Should -Match 'NOT COMPARED - The ZIP does not exist'
        (Invoke-Compare $zip 'v0.0.0').ExitCode | Should -Be 2
        $injection = Invoke-Compare $zip '--output=x'
        $injection.ExitCode | Should -Be 2
        $injection.Output | Should -Match 'must be a commit id, a tag or a branch name'
        $notZip = Join-Path $folder 'not.zip'
        [IO.File]::WriteAllText($notZip, 'not a zip', $script:Utf8)
        (Invoke-Compare $notZip).ExitCode | Should -Be 2
    }
    It 'applies to the configuration the same changes as the package builder: the same keys, the same counts, the same two other rules' {
        $builder = Read-RepoText 'tools\New-PraPackage.ps1'
        $tool = Read-RepoText 'tools\Compare-ReleaseSource.ps1'
        $pattern = "@\{ Key\s*=\s*'(\w+)';\s*Count\s*=\s*(\d+) \}"
        $fromBuilder = @([regex]::Matches($builder, $pattern) | ForEach-Object { $_.Groups[1].Value + '=' + $_.Groups[2].Value })
        $fromTool = @([regex]::Matches($tool, $pattern) | ForEach-Object { $_.Groups[1].Value + '=' + $_.Groups[2].Value })
        $fromBuilder.Count | Should -Be 11
        ($fromTool -join ',') | Should -BeExactly ($fromBuilder -join ',')
        foreach ($rule in @("(?m)^(\s*Environment\s*=\s*)'[^']*'", "(?m)^(\s*ExcludeTrusteeSamAccountNames\s*=\s*)@\([^)]*\)")) {
            $builder.Contains($rule) | Should -BeTrue -Because $rule
            $tool.Contains($rule) | Should -BeTrue -Because $rule
        }
    }
}

Describe 'Release 3.3.0 - the new repository scripts follow the repository conventions (repository files)' -Tag 'Release330a' {
    It 'parse, start with a byte order mark, use line feeds, and carry no comment about a fix or a version' -ForEach @(
        @{ Relative = '.github\scripts\Install-PowerShell.ps1' }, @{ Relative = '.github\scripts\Initialize-CIModules.ps1' }, @{ Relative = '.github\scripts\Invoke-DependencyWatch.ps1' }
        @{ Relative = 'tools\New-Sbom.ps1' }, @{ Relative = 'tools\Compare-ReleaseSource.ps1' }
    ) {
        $path = Join-Path $script:Repo $Relative
        $bytes = [IO.File]::ReadAllBytes($path)
        ($bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) | Should -BeTrue
        [Array]::IndexOf($bytes, [byte]13) | Should -Be -1
        $errors = $null; $tokens = $null
        $null = [Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
        $errors.Count | Should -Be 0
        $comments = @($tokens | Where-Object Kind -eq 'Comment' | ForEach-Object Text) -join "`n"
        $comments | Should -Not -Match '(?i)\b(bug|fixed|previously|3\.3\.0)\b'
    }
}
