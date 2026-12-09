<#
.SYNOPSIS
    Package integrity tests for PRA Remote Mailbox 3.3.2 (offline; no AD, Exchange, Graph, signing key or network).
.DESCRIPTION
    Three kinds of evidence, never mixed up:
      * Static: bootstrap identity and order, exact inventory, git attributes, no bypass, no private data.
      * Controlled fixture (IntegrityFixture.ps1): a COPY of the package where only the Authenticode call is
        substituted. It exercises the real verifier, bootstrap, inventory, hash, path and reparse logic. It does not
        prove signature trust.
      * Native: the unmodified package with the real Get-AuthenticodeSignature. While the package is unsigned it must
        fail closed before any import or operation; once the owner has signed all eleven files it must verify. The
        assertion depends on the observed signature state, so it is never skipped and never weakened.
.NOTES
    Author  : Nicolas Fabert
    Version : 3.3.2
#>
#Requires -Version 7.6

BeforeAll {
    . (Join-Path $PSScriptRoot 'IntegrityFixture.ps1')
    $script:Repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
    $script:Source = Join-Path $script:Repo 'package'
    $script:Work = Join-Path ([IO.Path]::GetTempPath()) ('PI-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $null = New-Item -ItemType Directory -Path $script:Work -Force
    $script:Pwsh = Join-Path $PSHOME 'pwsh.exe'
    $script:Ps51 = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $script:Changelog = Join-Path $script:Repo 'CHANGELOG.md'
    $script:Fixture = Join-Path $script:Work 'fixture'
    New-PraIntegrityFixture -SourcePackage $script:Source -Destination $script:Fixture -Changelog $script:Changelog -IncludeChangelog

    function script:Invoke-Pwsh {
        param([Parameter(Mandatory)][string[]]$Arguments)
        $previous = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try { $output = & $script:Pwsh -NoLogo -NoProfile -NonInteractive @Arguments 2>&1 | ForEach-Object { [string]$_ } }
        finally { $ErrorActionPreference = $previous }
        [pscustomobject]@{ Code = $LASTEXITCODE; Text = ($output -join "`n") }
    }
    function script:Copy-Case {
        $case = Join-Path $script:Work ([guid]::NewGuid().ToString('N').Substring(0, 8))
        Copy-Item -LiteralPath $script:Fixture -Destination $case -Recurse
        $case
    }
    function script:Invoke-Verifier([string]$Root, [switch]$Distribution) {
        $arguments = @('-File', (Join-Path $Root 'module\Test-PackageIntegrity.ps1'), '-Root', $Root)
        if ($Distribution) { $arguments += '-Distribution' }
        Invoke-Pwsh -Arguments $arguments
    }
    function script:Edit-Manifest([string]$Root, [scriptblock]$Edit) {
        $path = Join-Path $Root 'PackageIntegrity.psd1'
        $file = Read-PraFixtureText $path
        Write-PraFixtureText $path (& $Edit $file.Text) $true
    }
    function script:Add-Byte([string]$Path) {
        $stream = [IO.File]::Open($Path, 'Append', 'Write')
        try { $stream.WriteByte(32) } finally { $stream.Dispose() }
    }
    function script:Get-NativeState {
        $names = 'Invoke-PraRemoteMailbox.ps1', 'PraRemoteMailbox.psd1', 'PraRemoteMailbox.psm1', 'module\PRA.Common.psm1', 'module\PRA.Directory.psm1', 'module\PRA.Backup.psm1', 'module\PRA.Cloud.psm1',
            'module\PRA.Gui.psm1', 'module\PRA.Gui.Directory.ps1', 'module\Test-PackageIntegrity.ps1', 'PackageIntegrity.psd1'
        $statuses = @($names | ForEach-Object { [string](Get-AuthenticodeSignature -LiteralPath (Join-Path $script:Source $_)).Status })
        [pscustomobject]@{ AllValid = (@($statuses | Where-Object { $_ -ne 'Valid' }).Count -eq 0); Statuses = $statuses }
    }
}

AfterAll {
    if ($script:Work -and [IO.Directory]::Exists($script:Work)) {
        Get-ChildItem -LiteralPath $script:Work -Recurse -Force -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Attributes -band [IO.FileAttributes]::ReparsePoint } | ForEach-Object { [IO.Directory]::Delete($_.FullName) }
        Remove-Item -LiteralPath $script:Work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

Describe 'Static package contract' {
    It 'keeps the verifier inventory identical to the independently listed exact inventory' {
        $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Source 'module\Test-PackageIntegrity.ps1'), [ref]$null, [ref]$null)
        $assignment = $ast.Find({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -eq '$required' }, $true)
        $required = @($assignment.Right.FindAll({ param($n) $n -is [Management.Automation.Language.StringConstantExpressionAst] }, $true) | ForEach-Object Value)
        $expected = @(Get-PraExpectedInventory | Where-Object { $_ -ne 'CHANGELOG.md' })
        (($required | Sort-Object) -join '|') | Should -BeExactly (($expected | Sort-Object) -join '|')
        $expected.Count | Should -Be 94
        $text = [IO.File]::ReadAllText((Join-Path $script:Source 'module\Test-PackageIntegrity.ps1'))
        $text | Should -Match "\`$distributionOnly = @\('CHANGELOG\.md'\)"
    }
    It 'has every inventory file in the source package and no unlisted stable file' {
        foreach ($relative in Get-PraExpectedInventory | Where-Object { $_ -ne 'CHANGELOG.md' }) { Test-Path -LiteralPath (Join-Path $script:Source $relative) -PathType Leaf | Should -BeTrue -Because $relative }
        Test-Path -LiteralPath $script:Changelog -PathType Leaf | Should -BeTrue
        $inventory = @(Get-PraExpectedInventory) + @('PackageIntegrity.psd1', 'config\PraRemoteMailbox.config.psd1')
        $unlisted = @(Get-ChildItem -LiteralPath $script:Source -Recurse -File -Force | ForEach-Object { $_.FullName.Substring($script:Source.Length + 1) } |
                Where-Object { $_ -notin $inventory -and $_ -notmatch '^(Backups|logs|reports)\\' })
        $unlisted | Should -BeNullOrEmpty
    }
    It 'covers every executable PowerShell file of the package (ten, with the module manifest and the root module) plus the inventory manifest as the eleventh signed file' {
        $executables = @(Get-ChildItem -LiteralPath $script:Source -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1', '.psd1' } |
                ForEach-Object { $_.FullName.Substring($script:Source.Length + 1) } | Where-Object { $_ -ne 'config\PraRemoteMailbox.config.psd1' })
        $signed = @(Get-PraSignedPowerShellFiles) + @('PackageIntegrity.psd1')
        $signed.Count | Should -Be 11
        (($executables | Sort-Object) -join '|') | Should -BeExactly (($signed | Sort-Object) -join '|')
    }
    It 'runs an identical bootstrap, before any import or function, in the entry, the root module, the five modules and the direct helper' {
        $files = @(Get-PraSignedPowerShellFiles | Where-Object { $_ -notmatch 'Test-PackageIntegrity|\.psd1$' })
        $files.Count | Should -Be 8
        $blocks = @()
        foreach ($relative in $files) {
            $text = [IO.File]::ReadAllText((Join-Path $script:Source $relative)).Replace("`r`n", "`n")
            $match = [regex]::Match($text, '(?s)# >>> PRA package integrity bootstrap.*?# <<< PRA package integrity bootstrap')
            $match.Success | Should -BeTrue -Because $relative
            ([regex]::Matches($text, '# >>> PRA package integrity bootstrap')).Count | Should -Be 1 -Because $relative
            $blocks += ($match.Value -replace '(?m)^\} .*$', '} <root>')
            $after = $text.Substring($match.Index + $match.Length)
            $first = [regex]::Match($after, '(?m)^\s*(Import-Module|function |\$script:)').Index
            $before = $text.Substring(0, $match.Index)
            $before | Should -Not -Match '(?m)^\s*(Import-Module|function )' -Because $relative
            $first | Should -BeGreaterThan -1
        }
        @($blocks | Select-Object -Unique).Count | Should -Be 1
    }
    It 'has exactly nine native signature call sites in the bootstraps, one more in the check of the module files by the Cloud module, one more in the choice of the Microsoft Graph version by the Common module, and none unqualified' {
        $sites = 0
        foreach ($file in Get-ChildItem -LiteralPath $script:Source -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1' }) {
            $text = [IO.File]::ReadAllText($file.FullName)
            $count = ([regex]::Matches($text, [regex]::Escape($global:PraIntegrity.Token))).Count
            $sites += $count
            if ($file.Name -ceq 'PRA.Cloud.psm1') { $count | Should -Be 2 -Because 'the bootstrap and the signature check of the modules that the tool imports' }
            if ($file.Name -ceq 'PRA.Common.psm1') { $count | Should -Be 2 -Because 'the bootstrap and the check of the loader of the Microsoft Graph versions that are installed' }
            ([regex]::Matches($text, '(?<!Security\\)Get-AuthenticodeSignature')).Count | Should -Be 0 -Because $file.Name
        }
        $sites | Should -Be 11
    }
    It 'offers no unsigned mode, switch or environment bypass' {
        foreach ($file in Get-ChildItem -LiteralPath $script:Source -Recurse -File | Where-Object { $_.Extension -in '.ps1', '.psm1' }) {
            [IO.File]::ReadAllText($file.FullName) | Should -Not -Match '(?i)AllowUnsigned|SkipIntegrity|NoIntegrity|DisableIntegrity|PRA_(SKIP|ALLOW|BYPASS)\w*|env:\w*(UNSIGNED|INTEGRITY)' -Because $file.Name
        }
    }
    It 'pins the fixed owner thumbprint in the verifier, the bootstrap and the builder' {
        foreach ($path in @((Join-Path $script:Source 'module\Test-PackageIntegrity.ps1'), (Join-Path $script:Source 'Invoke-PraRemoteMailbox.ps1'), (Join-Path $script:Repo 'tools\New-PraPackage.ps1'))) {
            [IO.File]::ReadAllText($path) | Should -Match ([regex]::Escape($global:PraIntegrity.Signer))
        }
    }
    It 'keeps the signed and hashed paths byte-exact through .gitattributes (-text, cr-at-eol on signed files)' {
        $signed = @(Get-PraSignedPowerShellFiles | ForEach-Object { 'package/' + $_.Replace('\', '/') }) + @('package/PackageIntegrity.psd1')
        $hashed = @(Get-PraExpectedInventory | Where-Object { $_ -notmatch '\.ps(m1|d1|1)$' } | ForEach-Object { if ($_ -eq 'CHANGELOG.md') { $_ } else { 'package/' + $_.Replace('\', '/') } })
        Push-Location $script:Repo
        try {
            foreach ($path in $signed + $hashed) {
                $text = (& git check-attr text -- $path) -join ' '
                $text | Should -Match ': text: unset$' -Because $path
            }
            foreach ($path in $signed) {
                ((& git check-attr whitespace -- $path) -join ' ') | Should -Match 'cr-at-eol' -Because $path
            }
        }
        finally { Pop-Location }
    }
    It 'distributes no data, configuration secrets, tests or tools (package source folders and values)' {
        foreach ($forbidden in 'tests', 'tools', 'Backups', 'logs', 'reports', '.github', '.git') { Test-Path -LiteralPath (Join-Path $script:Source $forbidden) | Should -BeFalse -Because $forbidden }
        @(Get-ChildItem -LiteralPath (Join-Path $script:Source 'config') -File | ForEach-Object Name | Sort-Object) -join '|' |
            Should -BeExactly 'PraRemoteMailbox.config.psd1|SharedPermissions.sample.csv|Targets.sample.csv'
    }
}

Describe 'Module manifest - PraRemoteMailbox.psd1 and its root module' {
    BeforeAll {
        $script:ManifestPath = Join-Path $script:Source 'PraRemoteMailbox.psd1'
        $script:ManifestData = Import-PowerShellDataFile -LiteralPath $script:ManifestPath
        function script:Get-ModuleExports([string]$Relative) {
            $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Source $Relative), [ref]$null, [ref]$null)
            $export = $ast.Find({ param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -ceq 'Export-ModuleMember' }, $true)
            @($export.CommandElements | Select-Object -Skip 1 | ForEach-Object { $_.FindAll({ param($n) $n -is [Management.Automation.Language.StringConstantExpressionAst] }, $true) } |
                    ForEach-Object Value | Where-Object { $_ -cne 'Function' })
        }
        function script:Get-CommandNames([string]$Relative) {
            $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Source $Relative), [ref]$null, [ref]$null)
            @($ast.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } | Where-Object { $_ })
        }
    }
    It 'passes Test-ModuleManifest and carries the identity fields of the other tools of the same author' {
        $info = Test-ModuleManifest -Path $script:ManifestPath -ErrorAction Stop
        $info.Name | Should -BeExactly 'PraRemoteMailbox'
        $info.RootModule | Should -BeExactly 'PraRemoteMailbox.psm1'
        $info.Author | Should -BeExactly 'Nicolas Fabert'
        $info.PowerShellVersion.ToString() | Should -BeExactly '7.6'
        @($info.CompatiblePSEditions) -join '|' | Should -BeExactly 'Core'
        $info.Guid | Should -Not -Be ([guid]::Empty)
        $script:ManifestData.Description | Should -Not -BeNullOrEmpty
        foreach ($key in 'CmdletsToExport', 'VariablesToExport', 'AliasesToExport') { @($script:ManifestData[$key]).Count | Should -Be 0 -Because $key }
        Test-Path -LiteralPath (Join-Path $script:Source $script:ManifestData.RootModule) -PathType Leaf | Should -BeTrue
    }
    It 'has one version: the manifest, Get-PraToolVersion and the top entry of the changelog' {
        $common = [IO.File]::ReadAllText((Join-Path $script:Source 'module\PRA.Common.psm1'))
        $toolVersion = [regex]::Match($common, '(?m)^\$script:ToolVersion\s*=\s*''(\d+\.\d+\.\d+)''').Groups[1].Value
        $toolVersion | Should -Not -BeNullOrEmpty
        $script:ManifestData.ModuleVersion | Should -BeExactly $toolVersion
        $top = [regex]::Match([IO.File]::ReadAllText($script:Changelog), '(?m)^## (\d+\.\d+\.\d+) ').Groups[1].Value
        $top | Should -BeExactly $toolVersion
        [IO.File]::ReadAllText((Join-Path $script:Source 'PraRemoteMailbox.psm1')) | Should -Match ('(?m)^\s*Version\s*:\s*' + [regex]::Escape($toolVersion) + '\r?$')
    }
    It 'exports an explicit list: no wildcard, no duplicate, every name defined by a part module' {
        $list = @($script:ManifestData.FunctionsToExport)
        $list.Count | Should -BeGreaterThan 0
        foreach ($name in $list) { $name | Should -Not -Match '[*?]' }
        @($list | Select-Object -Unique).Count | Should -Be $list.Count
        $defined = @(Get-ModuleExports 'module\PRA.Common.psm1') + @(Get-ModuleExports 'module\PRA.Directory.psm1')
        foreach ($name in $list) { $defined -ccontains $name | Should -BeTrue -Because $name }
    }
    It 'exports exactly the functions that the entry script, the window, the GUI helper and the other modules call across a module boundary' {
        $common = @(Get-ModuleExports 'module\PRA.Common.psm1')
        $directory = @(Get-ModuleExports 'module\PRA.Directory.psm1')
        $callers = [ordered]@{
            'Invoke-PraRemoteMailbox.ps1' = $common + $directory; 'module\PRA.Gui.psm1' = $common + $directory; 'module\PRA.Gui.Directory.ps1' = $common + $directory
            'module\PRA.Cloud.psm1' = $common + $directory; 'module\PRA.Backup.psm1' = $common + $directory; 'module\PRA.Directory.psm1' = $common
        }
        $used = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
        foreach ($relative in $callers.Keys) {
            foreach ($name in Get-CommandNames $relative) { if ($callers[$relative] -ccontains $name) { [void]$used.Add($name) } }
        }
        $listed = @($script:ManifestData.FunctionsToExport)
        $missing = @($used | Where-Object { $listed -cnotcontains $_ } | Sort-Object)
        $dead = @($listed | Where-Object { -not $used.Contains($_) } | Sort-Object)
        ($missing -join ',') | Should -BeExactly '' -Because 'called across a module boundary but not exported'
        ($dead -join ',') | Should -BeExactly '' -Because 'exported but called by nobody outside its module'
    }
    It 'is imported by the entry script and by the direct GUI helper, which no longer import Common or Directory by path' {
        foreach ($relative in 'Invoke-PraRemoteMailbox.ps1', 'module\PRA.Gui.Directory.ps1') {
            $text = [IO.File]::ReadAllText((Join-Path $script:Source $relative))
            $text | Should -Match "PraRemoteMailbox\.psd1'\) -Force" -Because $relative
            $text | Should -Not -Match 'PRA\.(Common|Directory)\.psm1' -Because $relative
        }
    }
    It 'keeps PRA.Cloud on demand and PRA.Gui for -Gui only: the root module loads neither' {
        $root = [IO.File]::ReadAllText((Join-Path $script:Source 'PraRemoteMailbox.psm1'))
        $root | Should -Not -Match '(?m)^\s*Import-Module .*PRA\.(Cloud|Gui)\.psm1'
        ([regex]::Matches($root, '(?m)^\s*Import-Module ')).Count | Should -Be 2
        $script:ManifestData.ContainsKey('NestedModules') | Should -BeFalse
        $entry = [IO.File]::ReadAllText((Join-Path $script:Source 'Invoke-PraRemoteMailbox.ps1'))
        ([regex]::Matches($entry, 'Import-Module \(Join-Path \$PSScriptRoot ''module\\PRA\.Cloud\.psm1''\)')).Count | Should -Be 4
        ([regex]::Matches($entry, 'Import-Module \(Join-Path \$PSScriptRoot ''module\\PRA\.Gui\.psm1''\)')).Count | Should -Be 1
    }
    It 'loads the exact list of the manifest, and only PRA.Common, PRA.Directory and PRA.Backup, in a fresh process' {
        $manifest = Join-Path $script:Fixture 'PraRemoteMailbox.psd1'
        $command = @(
            'try {'
            "Import-Module -Name '$manifest' -Force -ErrorAction Stop"
            '''EXPORTED='' + (@((Get-Module PraRemoteMailbox).ExportedFunctions.Keys) -join '','')'
            '''PARTS='' + (@(Get-Module -All | Where-Object { $_.Name -like ''PRA.*'' } | ForEach-Object Name | Sort-Object) -join '','')'
            '} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }'
        ) -join "`n"
        $result = Invoke-Pwsh -Arguments @('-Command', $command)
        $result.Code | Should -Be 0 -Because $result.Text
        $exported = [regex]::Match($result.Text, '(?m)^EXPORTED=(.*)$').Groups[1].Value.Trim().Split(',')
        $exported.Count | Should -Be @($script:ManifestData.FunctionsToExport).Count
        foreach ($name in $script:ManifestData.FunctionsToExport) { $exported -ccontains $name | Should -BeTrue -Because $name }
        [regex]::Match($result.Text, '(?m)^PARTS=(.*)$').Groups[1].Value.Trim() | Should -BeExactly 'PRA.Backup,PRA.Common,PRA.Directory'
    }
    It 'exports only approved verbs and prints no warning when the manifest and every module are imported (the console start shows none)' {
        $paths = @("'$(Join-Path $script:Fixture 'PraRemoteMailbox.psd1')'") + @(Get-ChildItem -LiteralPath (Join-Path $script:Fixture 'module') -Filter '*.psm1' | Sort-Object Name | ForEach-Object { "'$($_.FullName)'" })
        $command = @(
            'try {'
            '$warned = New-Object ''Collections.Generic.List[string]'''
            "foreach (`$path in @($($paths -join ','))) {"
            '$module = Import-Module -Name $path -Force -PassThru -ErrorAction Stop -WarningVariable captured'
            'foreach ($item in @($captured)) { $warned.Add([string]$item) }'
            'foreach ($name in $module.ExportedCommands.Keys) { ''COMMAND='' + $module.Name + '':'' + $name }'
            '}'
            '''WARNINGS='' + $warned.Count'
            '} catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }'
        ) -join "`n"
        $result = Invoke-Pwsh -Arguments @('-Command', $command)
        $result.Code | Should -Be 0 -Because $result.Text
        [regex]::Match($result.Text, '(?m)^WARNINGS=(.*)$').Groups[1].Value.Trim() | Should -BeExactly '0' -Because $result.Text
        $result.Text | Should -Not -Match '(?m)^WARNING:' -Because 'a warning text would be printed at the console start'
        $verbs = New-Object 'Collections.Generic.HashSet[string]' -ArgumentList ([string[]]@(Get-Verb | ForEach-Object Verb)), ([StringComparer]::Ordinal)
        $commands = @([regex]::Matches($result.Text, '(?m)^COMMAND=(?<Module>[^:]+):(?<Name>\S+)\s*$') | ForEach-Object { [pscustomobject]@{ Module = $_.Groups['Module'].Value; Name = $_.Groups['Name'].Value } })
        $commands.Count | Should -BeGreaterThan 100
        foreach ($module in 'PraRemoteMailbox', 'PRA.Common', 'PRA.Directory', 'PRA.Backup', 'PRA.Cloud', 'PRA.Gui') {
            @($commands | Where-Object { $_.Module -ceq $module }).Count | Should -BeGreaterThan 0 -Because $module
        }
        foreach ($command in $commands) {
            $verbs.Contains($command.Name.Split('-')[0]) | Should -BeTrue -Because "$($command.Name) (exported by $($command.Module)) must use a verb from Get-Verb"
        }
    }
    It 'is refused by Windows PowerShell 5.1 with the minimum version in the message' {
        $command = "try { Import-Module -Name '$(Join-Path $script:Fixture 'PraRemoteMailbox.psd1')' -Force -ErrorAction Stop; 'LOADED' } catch { [Console]::Error.WriteLine(`$_.Exception.Message); exit 1 }"
        $output = & $script:Ps51 -NoLogo -NoProfile -NonInteractive -Command $command 2>&1 | ForEach-Object { [string]$_ }
        $LASTEXITCODE | Should -Not -Be 0
        ($output -join "`n") | Should -Match '7\.6'
        ($output -join "`n") | Should -Not -Match 'LOADED|Package integrity'
    }
}

Describe 'Controlled fixture - real verifier, bootstrap, hash and path logic (signature call substituted)' {
    It 'accepts the fixture package, with and without the distribution-only changelog' {
        (Invoke-Verifier $script:Fixture -Distribution).Code | Should -Be 0
        $case = Copy-Case
        Remove-Item -LiteralPath (Join-Path $case 'CHANGELOG.md')
        (Invoke-Verifier $case).Code | Should -Be 0
        $result = Invoke-Verifier $case -Distribution
        $result.Code | Should -Not -Be 0
        $result.Text | Should -Match 'Package integrity:'
    }
    It 'rejects a changed stable file <Name>' -ForEach @(
        @{ Name = 'entry'; Path = 'Invoke-PraRemoteMailbox.ps1' }, @{ Name = 'Common module'; Path = 'module\PRA.Common.psm1' },
        @{ Name = 'Cloud module'; Path = 'module\PRA.Cloud.psm1' }, @{ Name = 'GUI helper'; Path = 'module\PRA.Gui.Directory.ps1' },
        @{ Name = 'module manifest'; Path = 'PraRemoteMailbox.psd1' }, @{ Name = 'root module'; Path = 'PraRemoteMailbox.psm1' },
        @{ Name = 'XAML'; Path = 'module\PRA.Gui.xaml' }, @{ Name = 'report template'; Path = 'templates\Report.template.html' }, @{ Name = 'global report template'; Path = 'templates\GlobalReport.template.html' },
        @{ Name = 'sample CSV'; Path = 'config\Targets.sample.csv' }, @{ Name = 'README'; Path = 'README.md' }, @{ Name = 'licence'; Path = 'LICENSE' },
        @{ Name = 'guide'; Path = 'docs\PraRemoteMailbox-Guide.html' }, @{ Name = 'user guide'; Path = 'docs\PraRemoteMailbox-UserGuide.html' }, @{ Name = 'image'; Path = 'docs\images\console-verify-light.png' },
        @{ Name = 'changelog'; Path = 'CHANGELOG.md' }, @{ Name = 'verifier'; Path = 'module\Test-PackageIntegrity.ps1' }
    ) {
        $case = Copy-Case
        Add-Byte (Join-Path $case $Path)
        $result = Invoke-Verifier $case -Distribution
        $result.Code | Should -Not -Be 0
        $result.Text | Should -Match 'Package integrity:'
    }
    It 'rejects a missing stable file <Path>' -ForEach @(@{ Path = 'module\PRA.Gui.xaml' }, @{ Path = 'docs\images\console-next-light.png' }, @{ Path = 'LICENSE' }, @{ Path = 'module\PRA.Backup.psm1' }) {
        $case = Copy-Case
        Remove-Item -LiteralPath (Join-Path $case $Path)
        $result = Invoke-Verifier $case -Distribution
        $result.Code | Should -Not -Be 0
        $result.Text | Should -Match 'Package integrity:'
    }
    It 'rejects an unexpected stable file at <Path>' -ForEach @(
        @{ Path = 'extra.txt' }, @{ Path = 'module\Extra.ps1' }, @{ Path = 'docs\notes.md' }, @{ Path = 'templates\Other.html' },
        @{ Path = 'config\Extra.psd1' }, @{ Path = 'config\nested\data.csv' }, @{ Path = 'docs\Backups\x.txt' }
    ) {
        $case = Copy-Case
        $null = New-Item -ItemType Directory -Path (Split-Path (Join-Path $case $Path) -Parent) -Force
        [IO.File]::WriteAllText((Join-Path $case $Path), 'x')
        $result = Invoke-Verifier $case -Distribution
        $result.Code | Should -Not -Be 0
        $result.Text | Should -Match 'unexpected stable file'
    }
    It 'permits editable configuration, operational CSV lists and generated folders (data, outside integrity)' {
        $case = Copy-Case
        [IO.File]::WriteAllText((Join-Path $case 'config\PraRemoteMailbox.config.psd1'), "@{ Anything = 'edited' }")
        [IO.File]::WriteAllText((Join-Path $case 'config\Operational-List.csv'), 'a;b')
        [IO.File]::WriteAllText((Join-Path $case 'config\Targets.sample.csv.bak'), 'x') | Out-Null
        Remove-Item -LiteralPath (Join-Path $case 'config\Targets.sample.csv.bak')
        foreach ($folder in 'Backups', 'logs', 'reports') {
            $null = New-Item -ItemType Directory -Path (Join-Path $case "$folder\sub") -Force
            [IO.File]::WriteAllText((Join-Path $case "$folder\sub\data.bin"), 'generated')
        }
        $result = Invoke-Verifier $case -Distribution
        $result.Code | Should -Be 0 -Because $result.Text
    }
    It 'rejects a manifest <Name>' -ForEach @(
        @{ Name = 'with a wrong thumbprint'; Edit = { param($t) $t.Replace('0F28E442889F17B5F4D251E8F96E7CC6E2C9C6D6', '1111111111111111111111111111111111111111') } }
        @{ Name = 'with another algorithm'; Edit = { param($t) $t.Replace("'SHA256'", "'SHA1'") } }
        @{ Name = 'with an extra key'; Edit = { param($t) $t.Replace('    Algorithm', "    Extra = 1`r`n    Algorithm") } }
        @{ Name = 'with a duplicated path'; Edit = { param($t) $t.Replace("Path = 'LICENSE'", "Path = 'README.md'") } }
        @{ Name = 'with a traversal path'; Edit = { param($t) $t.Replace("Path = 'LICENSE'", "Path = '..\LICENSE'") } }
        @{ Name = 'with a lowercase hash'; Edit = { param($t) [regex]::Replace($t, "Sha256 = '([0-9A-F]{64})'", { param($m) "Sha256 = '" + $m.Groups[1].Value.ToLowerInvariant() + "'" }, 'None') } }
        @{ Name = 'with a missing entry'; Edit = { param($t) [regex]::Replace($t, "(?m)^\s*@\{ Path = 'LICENSE'.*\r?\n", '') } }
        @{ Name = 'with a schema version 2'; Edit = { param($t) $t.Replace('SchemaVersion = 1', 'SchemaVersion = 2') } }
        @{ Name = 'empty (the unsigned placeholder shape)'; Edit = { param($t) [regex]::Replace($t, '(?s)Files = @\(.*\r?\n    \)', 'Files = @()') } }
    ) {
        $case = Copy-Case
        Edit-Manifest $case $Edit
        $result = Invoke-Verifier $case -Distribution
        $result.Code | Should -Not -Be 0
        $result.Text | Should -Match 'Package integrity:|Import-PowerShellDataFile|parse|Hash'
    }
    It 'rejects a reparse point in the stable tree (<Path>)' -ForEach @(@{ Path = 'docs\images' }, @{ Path = 'templates' }, @{ Path = 'module' }) {
        $case = Copy-Case
        $moved = Join-Path $script:Work ('moved-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
        Move-Item -LiteralPath (Join-Path $case $Path) -Destination $moved
        $link = Join-Path $case $Path
        $null = New-Item -ItemType Junction -Path $link -Target $moved
        try {
            $verifier = if ($Path -eq 'module') { Join-Path $moved 'Test-PackageIntegrity.ps1' } else { Join-Path $case 'module\Test-PackageIntegrity.ps1' }
            $result = Invoke-Pwsh -Arguments @('-File', $verifier, '-Root', $case, '-Distribution')
            $result.Code | Should -Not -Be 0
            $result.Text | Should -Match 'Package integrity:'
        }
        finally { [IO.Directory]::Delete($link, $false) }
    }
    It 'fails the entry (CLI and GUI) before any import, configuration or operation when a stable file changed' {
        $case = Copy-Case
        Add-Byte (Join-Path $case 'LICENSE')
        foreach ($arguments in @(@('-Action', 'Check', '-Mode', 'Preview'), @('-Gui'))) {
            $result = Invoke-Pwsh -Arguments (@('-File', (Join-Path $case 'Invoke-PraRemoteMailbox.ps1')) + $arguments)
            $result.Code | Should -Not -Be 0
            $result.Text | Should -Match 'Package integrity: SHA256 mismatch: LICENSE'
            $result.Text | Should -Not -Match 'ActiveDirectory|Configuration file'
        }
        foreach ($folder in 'Backups', 'logs', 'reports') { Test-Path -LiteralPath (Join-Path $case $folder) | Should -BeFalse -Because $folder }
    }
    It 'does not let a module or the direct GUI helper bypass the check (<Relative>)' -ForEach @(
        @{ Relative = 'module\PRA.Common.psm1' }, @{ Relative = 'module\PRA.Directory.psm1' }, @{ Relative = 'module\PRA.Backup.psm1' },
        @{ Relative = 'module\PRA.Cloud.psm1' }, @{ Relative = 'module\PRA.Gui.psm1' }, @{ Relative = 'module\PRA.Gui.Directory.ps1' },
        @{ Relative = 'PraRemoteMailbox.psm1' }, @{ Relative = 'PraRemoteMailbox.psd1' }
    ) {
        $case = Copy-Case
        Add-Byte (Join-Path $case 'LICENSE')
        $target = Join-Path $case $Relative
        $command = if ($Relative -like '*.psm1' -or $Relative -like '*.psd1') { "Import-Module -Name '$target' -Force -ErrorAction Stop" } else { "& '$target' -ConfigPath 'x.psd1' -ResultPath 'y.json'" }
        $result = Invoke-Pwsh -Arguments @('-Command', ('try { ' + $command + ' } catch { [Console]::Error.WriteLine($_.Exception.Message); exit 1 }'))
        $result.Code | Should -Not -Be 0
        $result.Text | Should -Match 'Package integrity: SHA256 mismatch: LICENSE'
    }
    It 'is refused by Windows PowerShell 5.1 at #Requires, before the integrity bootstrap and any other code (<Relative>)' -ForEach @(
        @{ Relative = 'Invoke-PraRemoteMailbox.ps1' }, @{ Relative = 'PraRemoteMailbox.psm1' }, @{ Relative = 'module\PRA.Common.psm1' }, @{ Relative = 'module\PRA.Directory.psm1' },
        @{ Relative = 'module\PRA.Backup.psm1' }, @{ Relative = 'module\PRA.Cloud.psm1' }, @{ Relative = 'module\PRA.Gui.psm1' },
        @{ Relative = 'module\PRA.Gui.Directory.ps1' }, @{ Relative = 'module\Test-PackageIntegrity.ps1' }
    ) {
        $target = Join-Path $script:Fixture $Relative
        $text = [IO.File]::ReadAllText($target)
        $text | Should -Match '(?m)^#Requires -Version 7\.6\r?$'
        $text | Should -Not -Match '(?m)^#Requires -PSEdition'
        $previous = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $command = if ($Relative -like '*.psm1') { "Import-Module -Name '$target' -Force -ErrorAction Stop" } else { "& '$target'" }
            $output = & $script:Ps51 -NoLogo -NoProfile -NonInteractive -Command $command 2>&1 | ForEach-Object { [string]$_ }
            $code = $LASTEXITCODE
        }
        finally { $ErrorActionPreference = $previous }
        $code | Should -Not -Be 0
        ($output -join "`n") | Should -Match '7\.6'
        ($output -join "`n") | Should -Not -Match 'Package integrity'
    }
    It 'imports the modules of an intact fixture package (the bootstrap passes, then the module loads)' {
        $result = Invoke-Pwsh -Arguments @('-Command', "try { Import-Module -Name '$(Join-Path $script:Fixture 'module\PRA.Common.psm1')' -Force -ErrorAction Stop; 'LOADED' } catch { [Console]::Error.WriteLine(`$_.Exception.Message); exit 1 }")
        $result.Text | Should -Match 'LOADED'
        $result.Code | Should -Be 0
    }
}

Describe 'Package builder - controlled fixture, same paths and no private data' {
    BeforeAll {
        # A repository-shaped copy: package\ (fixture, no changelog), CHANGELOG.md and the real builder with its own
        # signature call substituted.
        $script:BuilderRepo = Join-Path $script:Work 'builder-repo'
        New-PraIntegrityFixture -SourcePackage $script:Source -Destination (Join-Path $script:BuilderRepo 'package') -Changelog $script:Changelog
        Copy-Item -LiteralPath $script:Changelog -Destination $script:BuilderRepo
        $null = New-Item -ItemType Directory -Path (Join-Path $script:BuilderRepo 'tools') -Force
        $builder = Join-Path $script:BuilderRepo 'tools\New-PraPackage.ps1'
        Copy-Item -LiteralPath (Join-Path $script:Repo 'tools\New-PraPackage.ps1') -Destination $builder
        $file = Read-PraFixtureText $builder
        ([regex]::Matches($file.Text, [regex]::Escape($global:PraIntegrity.Token))).Count | Should -Be 1
        Write-PraFixtureText $builder $file.Text.Replace($global:PraIntegrity.Token, (Get-PraSignatureSubstitute)) $file.Bom
        $script:Builder = $builder
    }
    It 'builds exactly the extracted-runtime layout: inventory, manifest and sanitized config, nothing else' {
        $destination = Join-Path $script:Work 'built'
        $result = Invoke-Pwsh -Arguments @('-File', $script:Builder, '-Destination', $destination)
        $result.Code | Should -Be 0 -Because $result.Text
        $built = @(Get-ChildItem -LiteralPath $destination -Recurse -File | ForEach-Object { $_.FullName.Substring($destination.Length + 1) } | Sort-Object)
        $expected = @(Get-PraExpectedInventory) + @('PackageIntegrity.psd1', 'config\PraRemoteMailbox.config.psd1')
        ($built -join '|') | Should -BeExactly (($expected | Sort-Object) -join '|')
        Test-Path -LiteralPath (Join-Path $destination 'Invoke-PraRemoteMailbox.ps1') -PathType Leaf | Should -BeTrue
        foreach ($forbidden in 'tests', 'tools', 'Backups', 'logs', 'reports', 'package') { Test-Path -LiteralPath (Join-Path $destination $forbidden) | Should -BeFalse }
        (Invoke-Verifier $destination -Distribution).Code | Should -Be 0
    }
    It 'refuses a changed source before writing anything' {
        $changed = Join-Path $script:Work 'builder-changed'
        Copy-Item -LiteralPath $script:BuilderRepo -Destination $changed -Recurse
        Add-Byte (Join-Path $changed 'package\LICENSE')
        $destination = Join-Path $script:Work 'built-refused'
        $result = Invoke-Pwsh -Arguments @('-File', (Join-Path $changed 'tools\New-PraPackage.ps1'), '-Destination', $destination)
        $result.Code | Should -Not -Be 0
        $result.Text | Should -Match 'Package integrity:'
        Test-Path -LiteralPath $destination | Should -BeFalse
    }
}

Describe 'Native state of the real package - no substitution (honest, state-dependent)' {
    It 'fails closed before any import or operation while unsigned, and verifies once all eleven files are signed' {
        $state = Get-NativeState
        $entry = Join-Path $script:Source 'Invoke-PraRemoteMailbox.ps1'
        $verifier = Join-Path $script:Source 'module\Test-PackageIntegrity.ps1'
        $module = Invoke-Pwsh -Arguments @('-Command', "try { Import-Module -Name '$(Join-Path $script:Source 'module\PRA.Common.psm1')' -Force -ErrorAction Stop; 'LOADED' } catch { [Console]::Error.WriteLine(`$_.Exception.Message); exit 1 }")
        $direct = Invoke-Pwsh -Arguments @('-File', $verifier, '-Root', $script:Source)
        if ($state.AllValid) {
            $direct.Code | Should -Be 0 -Because $direct.Text
            $module.Code | Should -Be 0 -Because $module.Text
            $module.Text | Should -Match 'LOADED'
            # An intact signed entry could reach AD or open WPF. Test its native rejection on a tampered copy instead.
            $case = Join-Path $script:Work 'native-signed-tampered'
            Copy-Item -LiteralPath $script:Source -Destination $case -Recurse
            Add-Byte (Join-Path $case 'LICENSE')
            foreach ($arguments in @(@('-Action', 'Check', '-Mode', 'Preview'), @('-Gui'))) {
                $rejected = Invoke-Pwsh -Arguments (@('-File', (Join-Path $case 'Invoke-PraRemoteMailbox.ps1')) + $arguments)
                $rejected.Code | Should -Not -Be 0
                $rejected.Text | Should -Match 'Package integrity: SHA256 mismatch: LICENSE'
                $rejected.Text | Should -Not -Match 'ActiveDirectory|Configuration file'
            }
            foreach ($folder in 'Backups', 'logs', 'reports') {
                Test-Path -LiteralPath (Join-Path $case $folder) | Should -BeFalse -Because $folder
            }
        }
        else {
            $cli = Invoke-Pwsh -Arguments @('-File', $entry, '-Action', 'Check', '-Mode', 'Preview')
            $gui = Invoke-Pwsh -Arguments @('-File', $entry, '-Gui')
            foreach ($result in $cli, $gui, $module, $direct) {
                $result.Code | Should -Not -Be 0
                $result.Text | Should -Match 'Package integrity'
            }
            $module.Text | Should -Not -Match 'LOADED'
            foreach ($folder in 'Backups', 'logs', 'reports') { Test-Path -LiteralPath (Join-Path $script:Source $folder) | Should -BeFalse -Because $folder }
        }
    }
    It 'refuses to build a package from an unsigned source and writes nothing' {
        $state = Get-NativeState
        $destination = Join-Path $script:Work 'native-built'
        $result = Invoke-Pwsh -Arguments @('-File', (Join-Path $script:Repo 'tools\New-PraPackage.ps1'), '-Destination', $destination)
        if ($state.AllValid) { $result.Code | Should -Be 0 -Because $result.Text }
        else {
            $result.Code | Should -Not -Be 0
            $result.Text | Should -Match 'Package integrity'
            Test-Path -LiteralPath $destination | Should -BeFalse
        }
    }
}

Describe 'Release 3.3.0 - a reparse point is judged by its tag, and the generated folders are compared without their letter case' -Tag 'Release330B' {
    BeforeAll {
        $script:LoadVerifierFunction = {
            param([string[]]$Name)
            $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Source 'module\Test-PackageIntegrity.ps1'), [ref]$null, [ref]$null)
            foreach ($item in $Name) {
                $function = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $item }, $true)
                if ($null -eq $function) { throw "function $item not found" }
                $function.Extent.Text
            }
        }
    }
    It 'accepts only the tags of OneDrive, data deduplication and WOF, and refuses every name-surrogate tag, every other tag and a zero tag (<Name>)' -ForEach @(
        @{ Name = 'symbolic link'; Tag = 'A000000C'; Allowed = $false }
        @{ Name = 'junction and mount point'; Tag = 'A0000003'; Allowed = $false }
        @{ Name = 'name surrogate bit alone'; Tag = '20000000'; Allowed = $false }
        @{ Name = 'OneDrive'; Tag = '9000001A'; Allowed = $true }
        @{ Name = 'OneDrive variant'; Tag = '9000101A'; Allowed = $true }
        @{ Name = 'OneDrive last variant'; Tag = '9000F01A'; Allowed = $true }
        @{ Name = 'a cloud tag of another family'; Tag = '9000001B'; Allowed = $false }
        @{ Name = 'data deduplication'; Tag = '80000013'; Allowed = $true }
        @{ Name = 'WOF'; Tag = '80000017'; Allowed = $true }
        @{ Name = 'an unknown Microsoft tag'; Tag = '80000018'; Allowed = $false }
        @{ Name = 'hierarchical storage'; Tag = 'C0000004'; Allowed = $false }
        @{ Name = 'zero'; Tag = '00000000'; Allowed = $false }
    ) {
        . ([scriptblock]::Create((& $script:LoadVerifierFunction 'Test-ReparseTagAllowed')))
        (Test-ReparseTagAllowed ([Convert]::ToUInt32($Tag, 16))) | Should -Be $Allowed
    }
    It 'reads the tag of a junction without opening it, nothing for a folder, and refuses a tag it cannot read' {
        . ([scriptblock]::Create((& $script:LoadVerifierFunction 'Get-PathReparseTag', 'Test-ReparseTagAllowed', 'Get-RefusedReparseTag')))
        $root = Join-Path $script:Work ('tag-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
        $target = Join-Path $root 'target'; $junction = Join-Path $root 'junction'
        $null = New-Item -ItemType Directory -Path $target -Force
        $null = New-Item -ItemType Junction -Path $junction -Target $target
        try {
            (Get-PathReparseTag $target) | Should -BeNullOrEmpty
            (Get-PathReparseTag $junction) | Should -Be ([Convert]::ToUInt32('A0000003', 16))
            (Get-RefusedReparseTag (Get-Item -LiteralPath $target -Force)) | Should -BeNullOrEmpty
            (Get-RefusedReparseTag (Get-Item -LiteralPath $junction -Force)) | Should -BeExactly 'A0000003'
            function Get-PathReparseTag { param($Path) throw 'cannot be read' }
            (Get-RefusedReparseTag (Get-Item -LiteralPath $junction -Force)) | Should -BeExactly 'UNREADABLE'
            function Get-PathReparseTag { param($Path) [Convert]::ToUInt32('9000001A', 16) }
            (Get-RefusedReparseTag (Get-Item -LiteralPath $junction -Force)) | Should -BeNullOrEmpty
        }
        finally { [IO.Directory]::Delete($junction); Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
    }
    It 'applies the same rule in the bootstrap of a runtime file (<Relative>): a tag read as <Tag> gives <Expected>' -ForEach @(
        @{ Relative = 'Invoke-PraRemoteMailbox.ps1'; Tag = 'A000000C'; Expected = 'A000000C' }
        @{ Relative = 'Invoke-PraRemoteMailbox.ps1'; Tag = '9000001A'; Expected = '' }
        @{ Relative = 'module\PRA.Common.psm1'; Tag = '9000F01A'; Expected = '' }
        @{ Relative = 'module\PRA.Directory.psm1'; Tag = '80000013'; Expected = '' }
        @{ Relative = 'module\PRA.Backup.psm1'; Tag = '80000017'; Expected = '' }
        @{ Relative = 'module\PRA.Gui.psm1'; Tag = '80000018'; Expected = '80000018' }
        @{ Relative = 'module\PRA.Cloud.psm1'; Tag = 'A0000003'; Expected = 'A0000003' }
        @{ Relative = 'PraRemoteMailbox.psm1'; Tag = '20000000'; Expected = '20000000' }
        @{ Relative = 'module\PRA.Gui.Directory.ps1'; Tag = 'THROW'; Expected = 'UNREADABLE' }
    ) {
        $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Source $Relative), [ref]$null, [ref]$null)
        $function = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Get-RefusedReparseTag' }, $true)
        $function | Should -Not -BeNullOrEmpty
        $root = Join-Path $script:Work ('boot-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
        $target = Join-Path $root 'target'; $junction = Join-Path $root 'junction'
        $null = New-Item -ItemType Directory -Path $target -Force
        $null = New-Item -ItemType Junction -Path $junction -Target $target
        try {
            $script:StubTag = $Tag
            function Get-PathReparseTag { param($Path) if ($script:StubTag -ceq 'THROW') { throw 'cannot be read' }; [Convert]::ToUInt32($script:StubTag, 16) }
            . ([scriptblock]::Create($function.Extent.Text))
            $answer = Get-RefusedReparseTag (Get-Item -LiteralPath $junction -Force)
            if ($Expected) { $answer | Should -BeExactly $Expected } else { $answer | Should -BeNullOrEmpty }
            (Get-RefusedReparseTag (Get-Item -LiteralPath $target -Force)) | Should -BeNullOrEmpty
        }
        finally { [IO.Directory]::Delete($junction); Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue }
    }
    It 'carries the same tag rule in the bootstrap of every runtime file and in the verifier' {
        $files = @(Get-PraSignedPowerShellFiles | Where-Object { $_ -notmatch '\.psd1$' })
        $files.Count | Should -Be 9
        foreach ($relative in $files) {
            $text = [IO.File]::ReadAllText((Join-Path $script:Source $relative))
            foreach ($fragment in '0x20000000L', '0xFFFF0FFFL', '0x9000001AL', '0x80000013L', '0x80000017L', 'FindFirstFileW', "return 'UNREADABLE'") { $text | Should -BeLike ('*' + $fragment + '*') -Because ($relative + ' ' + $fragment) }
            $text | Should -Not -Match 'Package integrity: reparse point: '
        }
    }
    It 'keeps the entry script, the verifier and every bootstrap copy parsable by Windows PowerShell 5.1, so that it can refuse cleanly at the version requirement' {
        Test-Path -LiteralPath $script:Ps51 -PathType Leaf | Should -BeTrue -Because 'powershell.exe is part of Windows'
        $files = @(Get-PraSignedPowerShellFiles | Where-Object { $_ -notmatch '\.psd1$' })
        $files.Count | Should -Be 9
        foreach ($relative in $files) {
            $path = Join-Path $script:Source $relative
            $command = '$e = $null; $t = $null; [void][Management.Automation.Language.Parser]::ParseFile(''' + $path.Replace("'", "''") + ''', [ref]$t, [ref]$e); ''ERRORS='' + @($e).Count; if (@($e).Count) { $e[0].Message }'
            $output = & $script:Ps51 -NoLogo -NoProfile -NonInteractive -Command $command 2>&1 | ForEach-Object { [string]$_ }
            ($output -join ' ') | Should -Match '^ERRORS=0\s*$' -Because $relative
        }
    }
    It 'accepts the generated folders Backups, logs and reports in any letter case, and refuses another folder with files' {
        $case = Copy-Case
        foreach ($name in 'backups', 'LOGS', 'Reports') { $null = New-Item -ItemType Directory -Path (Join-Path $case $name) -Force; [IO.File]::WriteAllText((Join-Path $case ($name + '\run.txt')), 'generated') }
        $result = Invoke-Verifier $case -Distribution
        $result.Code | Should -Be 0 -Because $result.Text
        $null = New-Item -ItemType Directory -Path (Join-Path $case 'Backupz') -Force
        [IO.File]::WriteAllText((Join-Path $case 'Backupz\run.txt'), 'not generated')
        $refused = Invoke-Verifier $case -Distribution
        $refused.Code | Should -Not -Be 0
        $refused.Text | Should -Match 'Package integrity: unexpected stable file: Backupz'
    }
    It 'still refuses a junction in a stable folder, with its tag in the message' {
        $case = Copy-Case
        $moved = Join-Path $script:Work ('tagmoved-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
        Move-Item -LiteralPath (Join-Path $case 'templates') -Destination $moved
        $link = Join-Path $case 'templates'
        $null = New-Item -ItemType Junction -Path $link -Target $moved
        try {
            $result = Invoke-Verifier $case -Distribution
            $result.Code | Should -Not -Be 0
            $result.Text | Should -Match 'Package integrity: reparse[- ]point.*not accepted \(tag 0xA0000003\)'
        }
        finally { [IO.Directory]::Delete($link, $false) }
    }
}

Describe 'Release 3.3.0 - an isolated server: the publisher is accepted on the pinned thumbprint when only the certificate chain is unusable, and a bad signature is never accepted (the verdict function of the bootstrap and of the verifier, a synthetic signed file)' -Tag 'Release330D' {
    BeforeAll {
        $script:ChainFiles = @(Get-PraSignedPowerShellFiles | Where-Object { $_ -notmatch '\.psd1$' })
        $script:ChainTexts = @{}
        foreach ($relative in $script:ChainFiles) {
            $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $script:Source $relative), [ref]$null, [ref]$null)
            $function = $ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Test-ChainOnlySignature' }, $true)
            $function | Should -Not -BeNullOrEmpty -Because $relative
            $script:ChainTexts[$relative] = (($function.Extent.Text -replace "`r`n", "`n") -split "`n" | ForEach-Object { $_.Trim() }) -join "`n"
        }
        $script:ChainWork = Join-Path $script:Work ('chain-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
        $null = New-Item -ItemType Directory -Path $script:ChainWork -Force
        $rsa = [Security.Cryptography.RSA]::Create(2048)
        $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=SYNTHETIC publisher (test only)', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new([Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature, $true))
        $usage = [Security.Cryptography.OidCollection]::new(); [void]$usage.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
        $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($usage, $true))
        $made = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-10), [DateTimeOffset]::UtcNow.AddDays(30))
        $script:ChainCert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($made.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, 'synthetic'), 'synthetic', [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet)
        $made.Dispose()
        $stampRsa = [Security.Cryptography.RSA]::Create(2048)
        $stampRequest = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=SYNTHETIC timestamp unit (test only)', $stampRsa, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $stampUsage = [Security.Cryptography.OidCollection]::new(); [void]$stampUsage.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.8'))
        $stampRequest.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($stampUsage, $true))
        $stampMade = $stampRequest.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-10), [DateTimeOffset]::UtcNow.AddDays(30))
        $script:ChainStampCert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($stampMade.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, 'synthetic'), 'synthetic', [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet)
        $stampMade.Dispose()
        $script:ChainUnstamped = Join-Path $script:ChainWork 'unstamped.ps1'
        [IO.File]::WriteAllBytes($script:ChainUnstamped, ([byte[]](0xEF, 0xBB, 0xBF) + (New-Object Text.UTF8Encoding($false)).GetBytes("Write-Output 'synthetic'`r`nWrite-Output 'second line'`r`n")))
        $signed = Set-AuthenticodeSignature -FilePath $script:ChainUnstamped -Certificate $script:ChainCert -HashAlgorithm SHA256
        $signed.SignerCertificate | Should -Not -BeNullOrEmpty
        # Rewrites the signature block of the unstamped file with a timestamp: an RFC 3161 token (unsigned attribute) or a legacy countersignature, over the real signature value or over another one.
        $script:ChainMake = {
            param([string]$Dest, [string]$Kind = 'rfc3161', $Time = [DateTimeOffset]::UtcNow, [bool]$OtherValue = $false, [bool]$Corrupt = $false)
            $original = [IO.File]::ReadAllText($script:ChainUnstamped)
            $begin = $original.IndexOf('# SIG # Begin signature block', [StringComparison]::Ordinal)
            $base64 = (($original.Substring($begin) -split "`r?`n") | Where-Object { $_.StartsWith('# ', [StringComparison]::Ordinal) -and $_ -notmatch '^# SIG #' } | ForEach-Object { $_.Substring(2) }) -join ''
            $cms = [Security.Cryptography.Pkcs.SignedCms]::new()
            $cms.Decode([Convert]::FromBase64String($base64))
            $signerInfo = $cms.SignerInfos[0]
            $value = [byte[]]$signerInfo.GetSignature()
            if ($OtherValue) { $value = [byte[]]($value + [byte[]](1)) }
            if ($Kind -ceq 'rfc3161') {
                $writer = [System.Formats.Asn1.AsnWriter]::new([System.Formats.Asn1.AsnEncodingRules]::DER)
                [void]$writer.PushSequence()
                $writer.WriteInteger([long]1)
                $writer.WriteObjectIdentifier('1.2.3.4')
                [void]$writer.PushSequence()
                [void]$writer.PushSequence()
                $writer.WriteObjectIdentifier('2.16.840.1.101.3.4.2.1')
                $writer.WriteNull()
                $writer.PopSequence()
                $writer.WriteOctetString([byte[]][Security.Cryptography.SHA256]::HashData($value))
                $writer.PopSequence()
                $writer.WriteInteger([long]5)
                $writer.WriteGeneralizedTime([DateTimeOffset]$Time)
                $writer.PopSequence()
                $info = $writer.Encode()
                $token = [Security.Cryptography.Pkcs.SignedCms]::new([Security.Cryptography.Pkcs.ContentInfo]::new([Security.Cryptography.Oid]::new('1.2.840.113549.1.9.16.1.4'), $info))
                $stamper = [Security.Cryptography.Pkcs.CmsSigner]::new($script:ChainStampCert)
                $stamper.IncludeOption = [Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
                $token.ComputeSignature($stamper, $true)
                $tokenBytes = [byte[]]$token.Encode()
                if ($Corrupt) {
                    $at = [BitConverter]::ToString($tokenBytes).Replace('-', '').IndexOf([BitConverter]::ToString($info).Replace('-', ''), [StringComparison]::Ordinal) / 2
                    $tokenBytes[$at + $info.Length - 2] = $tokenBytes[$at + $info.Length - 2] -bxor 0x01
                }
                $signerInfo.AddUnsignedAttribute([Security.Cryptography.AsnEncodedData]::new([Security.Cryptography.Oid]::new('1.3.6.1.4.1.311.3.3.1'), $tokenBytes))
            }
            elseif ($Kind -ceq 'legacy') {
                $counter = [Security.Cryptography.Pkcs.CmsSigner]::new($script:ChainStampCert)
                $counter.IncludeOption = [Security.Cryptography.X509Certificates.X509IncludeOption]::EndCertOnly
                [void]$counter.SignedAttributes.Add([Security.Cryptography.Pkcs.Pkcs9SigningTime]::new($Time.UtcDateTime))
                $signerInfo.ComputeCounterSignature($counter)
            }
            $encoded = [Convert]::ToBase64String($cms.Encode())
            $block = for ($i = 0; $i -lt $encoded.Length; $i += 64) { '# ' + $encoded.Substring($i, [Math]::Min(64, $encoded.Length - $i)) }
            $rewritten = $original.Substring(0, $begin) + "# SIG # Begin signature block`r`n" + ($block -join "`r`n") + "`r`n# SIG # End signature block`r`n"
            [IO.File]::WriteAllText($Dest, $rewritten, (New-Object Text.UTF8Encoding($true)))
        }
        $script:ChainSigned = Join-Path $script:ChainWork 'signed.ps1'
        & $script:ChainMake $script:ChainSigned
        $script:ChainTool = $script:ChainTexts['module\Test-PackageIntegrity.ps1']
        $script:ChainStatus = { param([string]$Status, $Certificate = $script:ChainCert, $Timestamp = [pscustomobject]@{ Subject = 'stub' }) [pscustomobject]@{ Status = $Status; SignerCertificate = $Certificate; TimeStamperCertificate = $Timestamp } }
        $script:ChainRoot = { param([string]$Path, $Signature, [string]$Thumbprint = $script:ChainCert.Thumbprint) . ([scriptblock]::Create($script:ChainTool)); Test-ChainOnlySignature -Signature $Signature -Path $Path -Thumbprint $Thumbprint }
    }
    AfterAll {
        if ($null -ne $script:ChainCert) { $script:ChainCert.Dispose() }
        if ($null -ne $script:ChainStampCert) { $script:ChainStampCert.Dispose() }
        Remove-Item -LiteralPath $script:ChainWork -Recurse -Force -ErrorAction SilentlyContinue
    }
    It 'carries the same verdict function in the 8 bootstrap blocks and in the verifier' {
        $script:ChainTexts.Count | Should -Be 9
        @($script:ChainTexts.Values | Select-Object -Unique).Count | Should -Be 1
    }
    It 'accepts a valid signature of the pinned signer, with a verified timestamp, when Windows says only that the chain cannot be checked (UnknownError)' {
        (& $script:ChainRoot $script:ChainSigned (& $script:ChainStatus 'UnknownError')) | Should -BeTrue
    }
    It 'accepts a legacy countersignature timestamp that covers the signature value' {
        $copy = Join-Path $script:ChainWork 'legacy.ps1'
        & $script:ChainMake $copy 'legacy'
        (& $script:ChainRoot $copy (& $script:ChainStatus 'UnknownError')) | Should -BeTrue
    }
    It 'refuses the status NotTrusted, which is also what an untrusted or distrusted publisher looks like' {
        (& $script:ChainRoot $script:ChainSigned (& $script:ChainStatus 'NotTrusted')) | Should -BeFalse
    }
    It 'refuses a file without a verifiable timestamp: none, a token over another signature value, a corrupted token' {
        $none = Join-Path $script:ChainWork 'none.ps1'
        & $script:ChainMake $none 'none'
        (& $script:ChainRoot $none (& $script:ChainStatus 'UnknownError')) | Should -BeFalse -Because 'no timestamp'
        (& $script:ChainRoot $script:ChainUnstamped (& $script:ChainStatus 'UnknownError')) | Should -BeFalse -Because 'untimestamped file'
        $other = Join-Path $script:ChainWork 'other-value.ps1'
        & $script:ChainMake $other 'rfc3161' ([DateTimeOffset]::UtcNow) $true
        (& $script:ChainRoot $other (& $script:ChainStatus 'UnknownError')) | Should -BeFalse -Because 'imprint of another value'
        $corrupt = Join-Path $script:ChainWork 'corrupt-token.ps1'
        & $script:ChainMake $corrupt 'rfc3161' ([DateTimeOffset]::UtcNow) $false $true
        (& $script:ChainRoot $corrupt (& $script:ChainStatus 'UnknownError')) | Should -BeFalse -Because 'token signature does not verify'
    }
    It 'refuses a timestamp outside the validity of the signer certificate (a certificate that was expired or not yet valid when it signed)' -ForEach @(@{ Days = -30 }, @{ Days = 60 }) {
        $copy = Join-Path $script:ChainWork ('outside-' + $Days + '.ps1')
        & $script:ChainMake $copy 'rfc3161' ([DateTimeOffset]::UtcNow.AddDays($Days))
        (& $script:ChainRoot $copy (& $script:ChainStatus 'UnknownError')) | Should -BeFalse
        $legacy = Join-Path $script:ChainWork ('outside-legacy-' + $Days + '.ps1')
        & $script:ChainMake $legacy 'legacy' ([DateTimeOffset]::UtcNow.AddDays($Days))
        (& $script:ChainRoot $legacy (& $script:ChainStatus 'UnknownError')) | Should -BeFalse
    }
    It 'refuses a signer certificate that has expired by the time of the check, even when the timestamp is inside its validity (a certificate that was valid when it signed)' {
        $rsa = [Security.Cryptography.RSA]::Create(2048)
        $request = [Security.Cryptography.X509Certificates.CertificateRequest]::new('CN=SYNTHETIC publisher outside its validity (test only)', $rsa, [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1)
        $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509KeyUsageExtension]::new([Security.Cryptography.X509Certificates.X509KeyUsageFlags]::DigitalSignature, $true))
        $usage = [Security.Cryptography.OidCollection]::new(); [void]$usage.Add([Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.3'))
        $request.CertificateExtensions.Add([Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($usage, $true))
        $made = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddDays(-30), [DateTimeOffset]::UtcNow.AddSeconds(4))
        $outside = [Security.Cryptography.X509Certificates.X509Certificate2]::new($made.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, 'synthetic'), 'synthetic', [Security.Cryptography.X509Certificates.X509KeyStorageFlags]::UserKeySet)
        $made.Dispose()
        $before = $script:ChainUnstamped
        try {
            $script:ChainUnstamped = Join-Path $script:ChainWork ('outside-' + [guid]::NewGuid().ToString('N').Substring(0, 6) + '.ps1')
            [IO.File]::WriteAllBytes($script:ChainUnstamped, ([byte[]](0xEF, 0xBB, 0xBF) + (New-Object Text.UTF8Encoding($false)).GetBytes("Write-Output 'synthetic'`r`n")))
            $null = Set-AuthenticodeSignature -FilePath $script:ChainUnstamped -Certificate $outside -HashAlgorithm SHA256
            ([IO.File]::ReadAllText($script:ChainUnstamped)).Contains('# SIG # Begin signature block') | Should -BeTrue
            $stamped = Join-Path $script:ChainWork ('outside-stamped-' + [guid]::NewGuid().ToString('N').Substring(0, 6) + '.ps1')
            & $script:ChainMake $stamped 'rfc3161' ([DateTimeOffset]::UtcNow.AddDays(-10))
            $legacy = Join-Path $script:ChainWork ('outside-legacy-' + [guid]::NewGuid().ToString('N').Substring(0, 6) + '.ps1')
            & $script:ChainMake $legacy 'legacy' ([DateTimeOffset]::UtcNow.AddDays(-10))
            (& $script:ChainRoot $stamped (& $script:ChainStatus 'UnknownError' $outside) $outside.Thumbprint) | Should -BeTrue -Because 'the certificate is still valid for a moment'
            while ([DateTimeOffset]::UtcNow -le [DateTimeOffset]::new($outside.NotAfter.ToUniversalTime()).AddSeconds(1)) { Start-Sleep -Milliseconds 250 }
            foreach ($file in $stamped, $legacy) { (& $script:ChainRoot $file (& $script:ChainStatus 'UnknownError' $outside) $outside.Thumbprint) | Should -BeFalse -Because ('expired: ' + (Split-Path $file -Leaf)) }
        }
        finally { $script:ChainUnstamped = $before; $outside.Dispose() }
        (& $script:ChainRoot $script:ChainSigned (& $script:ChainStatus 'UnknownError')) | Should -BeTrue -Because 'the certificate that is valid now is still accepted'
    }
    It 'refuses anything after the end of the signature block and any line of the block that is not a comment' {
        $text = [IO.File]::ReadAllText($script:ChainSigned)
        $cases = [ordered]@{
            'code after the end marker'    = $text + "Write-Output 'injected'`r`n"
            'code on the end marker line'  = $text.TrimEnd() + " Write-Output 'injected'`r`n"
            'two line ends after the end'  = $text + "`r`n"
            'code before the end marker'   = $text.Replace('# SIG # End signature block', "Write-Output 'injected'`r`n# SIG # End signature block")
            'code inside the block'        = $text.Replace("# SIG # Begin signature block`r`n", "# SIG # Begin signature block`r`nWrite-Output 'injected'`r`n")
            'text after the begin marker'  = $text.Replace('# SIG # Begin signature block', '# SIG # Begin signature block; Write-Output ''injected''')
        }
        foreach ($name in $cases.Keys) {
            $copy = Join-Path $script:ChainWork ('block-' + [guid]::NewGuid().ToString('N').Substring(0, 6) + '.ps1')
            [IO.File]::WriteAllText($copy, $cases[$name], (New-Object Text.UTF8Encoding($true)))
            (& $script:ChainRoot $copy (& $script:ChainStatus 'UnknownError')) | Should -BeFalse -Because $name
        }
        $noFinalLineEnd = Join-Path $script:ChainWork 'no-final-line-end.ps1'
        [IO.File]::WriteAllText($noFinalLineEnd, $text.TrimEnd("`r", "`n"), (New-Object Text.UTF8Encoding($true)))
        (& $script:ChainRoot $noFinalLineEnd (& $script:ChainStatus 'UnknownError')) | Should -BeTrue -Because 'the final line end is optional'
    }
    It 'accepts the eleven owner-signed and timestamped files when only the chain cannot be built' {
        $names = 'Invoke-PraRemoteMailbox.ps1', 'PraRemoteMailbox.psd1', 'PraRemoteMailbox.psm1', 'PackageIntegrity.psd1', 'module/PRA.Common.psm1', 'module/PRA.Directory.psm1', 'module/PRA.Backup.psm1', 'module/PRA.Cloud.psm1',
            'module/PRA.Gui.psm1', 'module/PRA.Gui.Directory.ps1', 'module/Test-PackageIntegrity.ps1'
        $hasGit = [bool](Get-Command git -ErrorAction SilentlyContinue)
        $checked = 0
        foreach ($name in $names) {
            $candidate = Join-Path $script:Source ($name.Replace('/', '\'))
            $real = Get-AuthenticodeSignature -LiteralPath $candidate
            $target = $null
            if ($null -ne $real.SignerCertificate -and $real.SignerCertificate.Thumbprint -ceq $global:PraIntegrity.Signer -and $null -ne $real.TimeStamperCertificate) {
                $target = $candidate
            }
            elseif ($hasGit) {
                $copy = Join-Path $script:ChainWork ('v320-' + ($name -replace '[\\/]', '-'))
                $git = Start-Process -FilePath git -ArgumentList @('-C', $script:Repo, 'show', ('v3.2.0:package/' + $name)) -RedirectStandardOutput $copy -NoNewWindow -Wait -PassThru -RedirectStandardError (Join-Path $script:ChainWork 'git.err')
                if ($git.ExitCode -eq 0) {
                    $real = Get-AuthenticodeSignature -LiteralPath $copy
                    if ($null -ne $real.SignerCertificate -and $null -ne $real.TimeStamperCertificate) { $target = $copy }
                }
            }
            if (-not $target) { Set-ItResult -Skipped -Because 'neither the current signed files nor the v3.2.0 tag are present in this clone'; return }
            $stub = [pscustomobject]@{ Status = 'UnknownError'; SignerCertificate = $real.SignerCertificate; TimeStamperCertificate = $real.TimeStamperCertificate }
            (& $script:ChainRoot $target $stub $global:PraIntegrity.Signer) | Should -BeTrue -Because $name
            $checked++
        }
        $checked | Should -Be 11
    }
    It 'refuses a text that was changed after the signature' {
        $text = [IO.File]::ReadAllText($script:ChainSigned).Replace("'synthetic'", "'tampered '")
        $copy = Join-Path $script:ChainWork 'tampered.ps1'
        [IO.File]::WriteAllText($copy, $text, (New-Object Text.UTF8Encoding($true)))
        (& $script:ChainRoot $copy (& $script:ChainStatus 'UnknownError')) | Should -BeFalse
    }
    It 'refuses a signature value that was corrupted, whatever status Windows gives (the check of the signature itself does not depend on the chain)' -ForEach @(@{ Line = 3 }, @{ Line = 6 }, @{ Line = 9 }) {
        $lines = [IO.File]::ReadAllLines($script:ChainSigned)
        $index = [Array]::IndexOf($lines, '# SIG # Begin signature block') + $Line
        $lines[$index].StartsWith('# ', [StringComparison]::Ordinal) | Should -BeTrue
        $chars = $lines[$index].ToCharArray()
        $chars[10] = if ($chars[10] -ceq 'A') { 'B' } else { 'A' }
        $lines[$index] = -join $chars
        $copy = Join-Path $script:ChainWork ('corrupt-' + $Line + '.ps1')
        [IO.File]::WriteAllText($copy, (($lines -join "`r`n") + "`r`n"), (New-Object Text.UTF8Encoding($true)))
        (& $script:ChainRoot $copy (& $script:ChainStatus 'NotTrusted')) | Should -BeFalse
        (& $script:ChainRoot $copy (& $script:ChainStatus 'UnknownError')) | Should -BeFalse
    }
    It 'refuses another signer, a missing timestamp, a missing signature block and a status that is not a chain problem' {
        (& $script:ChainRoot $script:ChainSigned (& $script:ChainStatus 'NotTrusted') ('0' * 40)) | Should -BeFalse
        (& $script:ChainRoot $script:ChainSigned (& $script:ChainStatus 'NotTrusted' $script:ChainCert $null)) | Should -BeFalse
        foreach ($status in 'NotTrusted', 'HashMismatch', 'NotSigned', 'NotSupportedFileFormat', 'Incompatible', 'Valid') { (& $script:ChainRoot $script:ChainSigned (& $script:ChainStatus $status)) | Should -BeFalse -Because $status }
        $plain = Join-Path $script:ChainWork 'plain.ps1'
        [IO.File]::WriteAllBytes($plain, ([byte[]](0xEF, 0xBB, 0xBF) + (New-Object Text.UTF8Encoding($false)).GetBytes("Write-Output 'x'`r`n")))
        (& $script:ChainRoot $plain (& $script:ChainStatus 'NotTrusted')) | Should -BeFalse
        $noBom = Join-Path $script:ChainWork 'nobom.ps1'
        [IO.File]::WriteAllText($noBom, ([IO.File]::ReadAllText($script:ChainSigned)), (New-Object Text.UTF8Encoding($false)))
        (& $script:ChainRoot $noBom (& $script:ChainStatus 'NotTrusted')) | Should -BeFalse
        (& $script:ChainRoot (Join-Path $script:ChainWork 'absent.ps1') (& $script:ChainStatus 'NotTrusted')) | Should -BeFalse
    }
    It 'parses under Windows PowerShell 5.1 in every copy, so the bootstrap can still refuse with its own message there' -Skip:(-not (Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'))) {
        $probe = Join-Path $script:ChainWork 'parse51.ps1'
        [IO.File]::WriteAllText($probe, '$errors = $null; [void][Management.Automation.Language.Parser]::ParseInput([IO.File]::ReadAllText($args[0]), [ref]$null, [ref]$errors); if ($errors) { $errors[0].Message; exit 1 }; exit 0', (New-Object Text.UTF8Encoding($false)))
        foreach ($relative in $script:ChainFiles) {
            $function = Join-Path $script:ChainWork 'function.txt'
            [IO.File]::WriteAllText($function, $script:ChainTexts[$relative], (New-Object Text.UTF8Encoding($false)))
            $output = & $script:Ps51 -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $probe $function 2>&1
            $LASTEXITCODE | Should -Be 0 -Because ($relative + ': ' + ($output -join ' '))
        }
    }
    It 'warns once per process and goes on in the bootstrap and in the verifier, and keeps the strict refusal for everything else' {
        foreach ($relative in $script:ChainFiles) {
            $text = [IO.File]::ReadAllText((Join-Path $script:Source $relative))
            $text | Should -Match "PRA\.ChainOnlyWarned" -Because $relative
            $text | Should -Match 'Install the publisher root certificate' -Because $relative
            ([regex]::Matches($text, [regex]::Escape($global:PraIntegrity.Token))).Count | Should -Be $(if ($relative -ceq 'module\PRA.Cloud.psm1' -or $relative -ceq 'module\PRA.Common.psm1') { 2 } else { 1 }) -Because $relative
            $script:ChainTexts[$relative] | Should -Not -Match '(?<![\w.])0x[0-9A-Fa-f]+u\b|\b\d+u\b' -Because ($relative + ': no literal suffix that Windows PowerShell 5.1 cannot parse')
        }
        foreach ($relative in $script:ChainFiles | Where-Object { $_ -notmatch 'Test-PackageIntegrity' }) {
            [IO.File]::ReadAllText((Join-Path $script:Source $relative)) | Should -Match "Package integrity: verifier must have the trusted, timestamped owner signature\." -Because $relative
        }
        [IO.File]::ReadAllText((Join-Path $script:Source 'module\Test-PackageIntegrity.ps1')) | Should -Match 'Package integrity: expected trusted, timestamped owner signature: \$Path'
    }
}
