#Requires -Version 7.6
<#
.SYNOPSIS
    Reads the OU list for the WPF selector on the configured writable DC. No directory writes.
.NOTES
    Author  : Nicolas Fabert
    Version : 3.3.3
#>
[CmdletBinding()]
param([Parameter(Mandatory)][string]$ConfigPath, [Parameter(Mandatory)][string]$ResultPath, [string]$Identity = '', [string]$Group = '', [string]$PackagePath = '', [string]$Environment = '', [string]$BackupFolder = '', [switch]$Import, [switch]$RequireSameDomain, [switch]$Authenticate, [switch]$RequireAuthentication, [string]$KeyFile = '', [string]$TenantId = '', [string]$ProtectMode = '', [string]$ProtectKeyFile = '', [string]$ProtectThumbprint = '')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# >>> PRA package integrity bootstrap: identical in every runtime PowerShell file (checked by the tests).
# It authenticates module\Test-PackageIntegrity.ps1 before running it; there is no unsigned or bypass path.
& {
    param([Parameter(Mandatory)][string]$PackageRoot)
    # A reparse point is judged by its tag, not by the attribute. Accepted: the cloud files of OneDrive, data deduplication and WOF (they do not redirect); refused: every tag that
    # redirects (name-surrogate bit 0x20000000: symbolic links, junctions, mount points), every unknown tag and a tag that cannot be read. The tag is read with FindFirstFileW
    # (dwReserved0), declared with Reflection.Emit because this runs before the engine exists; a cloud placeholder is not downloaded.
    function Get-PathReparseTag {
        param([Parameter(Mandatory)][string]$Path)
        $api = [AppDomain]::CurrentDomain.GetData('PRA.FindFileApi')
        if ($null -eq $api) {
            $module = [Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly([Reflection.AssemblyName]::new('PraReparseTag'), [Reflection.Emit.AssemblyBuilderAccess]::Run).DefineDynamicModule('PraReparseTag')
            $native = $module.DefineType('Native', 'Public, Abstract, Sealed')
            foreach ($call in @(@('FindFirstFileW', [IntPtr], @([string], [IntPtr])), @('FindClose', [bool], @([IntPtr])))) {
                $method = $native.DefinePInvokeMethod($call[0], 'kernel32.dll', $call[0], 'Public, Static, PinvokeImpl', 'Standard', $call[1], [type[]]$call[2], 'Winapi', 'Unicode')
                $method.SetImplementationFlags('PreserveSig')
            }
            $api = $native.CreateType()
            [AppDomain]::CurrentDomain.SetData('PRA.FindFileApi', $api)
        }
        $full = [IO.Path]::GetFullPath($Path)
        $full = if ($full.StartsWith('\\?\', [StringComparison]::Ordinal)) { $full } elseif ($full.StartsWith('\\', [StringComparison]::Ordinal)) { '\\?\UNC\' + $full.Substring(2) } else { '\\?\' + $full }
        $data = [Runtime.InteropServices.Marshal]::AllocHGlobal(592)
        try {
            $handle = $api::FindFirstFileW($full, $data)
            if ($handle -eq [IntPtr]::new(-1)) { throw "the reparse tag cannot be read (Windows error $([Runtime.InteropServices.Marshal]::GetLastSystemError()))" }
            [void]$api::FindClose($handle)
            if (([Runtime.InteropServices.Marshal]::ReadInt32($data, 0) -band 0x400) -eq 0) { return $null }
            return [uint32]([long][Runtime.InteropServices.Marshal]::ReadInt32($data, 36) -band 0xFFFFFFFFL)
        }
        finally { [Runtime.InteropServices.Marshal]::FreeHGlobal($data) }
    }
    function Get-RefusedReparseTag {
        param([Parameter(Mandatory)]$Item)
        if (-not ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $null }
        try { $tag = [long](Get-PathReparseTag $Item.FullName) } catch { return 'UNREADABLE' }
        if (-not ($tag -band 0x20000000L) -and ((($tag -band 0xFFFF0FFFL) -eq 0x9000001AL) -or $tag -eq 0x80000013L -or $tag -eq 0x80000017L)) { return $null }
        return $tag.ToString('X8')
    }
    # The publisher is accepted on the pinned thumbprint when only the certificate chain of the signature cannot be built here (an isolated server: no root, no revocation list). The
    # signature value, the signed digest of the text, the signer and the timestamp token are checked without the chain; the chain, evaluated at the time of the timestamp, may only report an
    # untrusted root, a partial chain or an unknown revocation status. The timestamp token must verify, cover the signature value and lie within the validity of the signer certificate, which must also be valid now. A changed
    # text, a changed signature value, another signer, text outside the signature block, a missing or invalid timestamp or any other chain error is refused.
    function Test-ChainOnlySignature {
        param([Parameter(Mandatory)]$Signature, [Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Thumbprint)
        $status = [string]$Signature.Status
        if (-not [string]::Equals($status, 'UnknownError', [StringComparison]::Ordinal)) { return $false }
        if ($null -eq $Signature.SignerCertificate -or -not [string]::Equals([string]$Signature.SignerCertificate.Thumbprint, $Thumbprint, [StringComparison]::Ordinal) -or $null -eq $Signature.TimeStamperCertificate) { return $false }
        $chain = $null
        try {
            $source = [IO.File]::OpenRead($Path); try { $copy = New-Object IO.MemoryStream; $source.CopyTo($copy); $bytes = $copy.ToArray() } finally { $source.Dispose() }
            if ($bytes.Length -lt 3 -or $bytes[0] -ne 0xEF -or $bytes[1] -ne 0xBB -or $bytes[2] -ne 0xBF) { return $false }
            $text = [Text.Encoding]::UTF8.GetString($bytes)
            $marker = '# SIG # Begin signature block'
            $endMarker = '# SIG # End signature block'
            $begin = $text.LastIndexOf($marker, [StringComparison]::Ordinal)
            $end = $text.LastIndexOf($endMarker, [StringComparison]::Ordinal)
            if ($begin -lt 2 -or $end -lt $begin) { return $false }
            $tail = $text.Substring($end)
            if (-not ([string]::Equals($tail, $endMarker, [StringComparison]::Ordinal) -or [string]::Equals($tail, $endMarker + "`r`n", [StringComparison]::Ordinal))) { return $false }
            $head = $text.Substring(0, $begin)
            $lineEnd = if ($head.EndsWith("`r`n", [StringComparison]::Ordinal)) { 2 } elseif ($head.EndsWith("`n", [StringComparison]::Ordinal)) { 1 } else { return $false }
            $digest = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::Unicode.GetBytes($head.Substring(0, $head.Length - $lineEnd)))
            $lines = [string[]]($text.Substring($begin + $marker.Length, $end - $begin - $marker.Length) -split "`r?`n")
            if ($lines.Count -lt 3 -or $lines[0].Length -ne 0 -or $lines[$lines.Count - 1].Length -ne 0) { return $false }
            $base64 = [Text.StringBuilder]::new()
            for ($i = 1; $i -lt $lines.Count - 1; $i++) {
                if (-not $lines[$i].StartsWith('# ', [StringComparison]::Ordinal) -or -not [regex]::IsMatch($lines[$i].Substring(2), '^[A-Za-z0-9+/=]+$')) { return $false }
                [void]$base64.Append($lines[$i].Substring(2))
            }
            $cms = [Security.Cryptography.Pkcs.SignedCms]::new()
            $cms.Decode([Convert]::FromBase64String($base64.ToString()))
            $cms.CheckSignature($true)
            if ($cms.SignerInfos.Count -ne 1 -or -not [string]::Equals($cms.ContentInfo.ContentType.Value, '1.3.6.1.4.1.311.2.1.4', [StringComparison]::Ordinal)) { return $false }
            $signer = $cms.SignerInfos[0]
            if (-not [string]::Equals($signer.DigestAlgorithm.Value, '2.16.840.1.101.3.4.2.1', [StringComparison]::Ordinal) -or -not [string]::Equals([string]$signer.Certificate.Thumbprint, $Thumbprint, [StringComparison]::Ordinal)) { return $false }
            $content = $cms.ContentInfo.Content
            if ($content.Length -lt 34 -or $content[$content.Length - 34] -ne 0x04 -or $content[$content.Length - 33] -ne 0x20) { return $false }
            if (-not [Security.Cryptography.CryptographicOperations]::FixedTimeEquals([byte[]]$digest, [byte[]]$content[($content.Length - 32)..($content.Length - 1)])) { return $false }
            $signatureValue = [byte[]]$signer.GetSignature()
            $stamp = $null
            foreach ($attribute in $signer.UnsignedAttributes) {
                if ($null -ne $stamp -or -not [string]::Equals($attribute.Oid.Value, '1.3.6.1.4.1.311.3.3.1', [StringComparison]::Ordinal)) { continue }
                foreach ($value in $attribute.Values) {
                    $token = [Security.Cryptography.Pkcs.SignedCms]::new()
                    $token.Decode([byte[]]$value.RawData)
                    $token.CheckSignature($true)
                    if (-not [string]::Equals($token.ContentInfo.ContentType.Value, '1.2.840.113549.1.9.16.1.4', [StringComparison]::Ordinal)) { return $false }
                    $info = [System.Formats.Asn1.AsnReader]::new([byte[]]$token.ContentInfo.Content, [System.Formats.Asn1.AsnEncodingRules]::DER).ReadSequence()
                    [void]$info.ReadInteger()
                    [void]$info.ReadObjectIdentifier()
                    $imprint = $info.ReadSequence()
                    $imprintAlgorithm = $imprint.ReadSequence().ReadObjectIdentifier()
                    $imprintHash = [byte[]]$imprint.ReadOctetString()
                    [void]$info.ReadInteger()
                    $genTime = $info.ReadGeneralizedTime()
                    if ([string]::Equals($imprintAlgorithm, '2.16.840.1.101.3.4.2.1', [StringComparison]::Ordinal) -and [Security.Cryptography.CryptographicOperations]::FixedTimeEquals($imprintHash, [byte[]][Security.Cryptography.SHA256]::HashData($signatureValue))) { $stamp = $genTime.UtcDateTime; break }
                }
            }
            if ($null -eq $stamp) {
                foreach ($counter in $signer.CounterSignerInfos) {
                    $counter.CheckSignature($true)
                    $counterHash = $null
                    if ([string]::Equals($counter.DigestAlgorithm.Value, '2.16.840.1.101.3.4.2.1', [StringComparison]::Ordinal)) { $counterHash = [byte[]][Security.Cryptography.SHA256]::HashData($signatureValue) }
                    elseif ([string]::Equals($counter.DigestAlgorithm.Value, '1.3.14.3.2.26', [StringComparison]::Ordinal)) { $counterHash = [byte[]][Security.Cryptography.SHA1]::HashData($signatureValue) }
                    if ($null -eq $counterHash) { continue }
                    $counterDigest = $null
                    $counterTime = $null
                    foreach ($attribute in $counter.SignedAttributes) {
                        if ([string]::Equals($attribute.Oid.Value, '1.2.840.113549.1.9.4', [StringComparison]::Ordinal)) { $counterDigest = [byte[]][System.Formats.Asn1.AsnReader]::new([byte[]]$attribute.Values[0].RawData, [System.Formats.Asn1.AsnEncodingRules]::DER).ReadOctetString() }
                        elseif ([string]::Equals($attribute.Oid.Value, '1.2.840.113549.1.9.5', [StringComparison]::Ordinal)) { $counterTime = [Security.Cryptography.Pkcs.Pkcs9SigningTime]::new([byte[]]$attribute.Values[0].RawData).SigningTime.ToUniversalTime() }
                    }
                    if ($null -ne $counterDigest -and $null -ne $counterTime -and [Security.Cryptography.CryptographicOperations]::FixedTimeEquals($counterDigest, $counterHash)) { $stamp = $counterTime; break }
                }
            }
            if ($null -eq $stamp) { return $false }
            $stamp = [DateTime]::SpecifyKind([DateTime]$stamp, [DateTimeKind]::Utc)
            if ($stamp -lt $signer.Certificate.NotBefore.ToUniversalTime() -or $stamp -gt $signer.Certificate.NotAfter.ToUniversalTime()) { return $false }
            if ([DateTime]::UtcNow -lt $signer.Certificate.NotBefore.ToUniversalTime() -or [DateTime]::UtcNow -gt $signer.Certificate.NotAfter.ToUniversalTime()) { return $false }
            $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
            $chain.ChainPolicy.RevocationMode = [Security.Cryptography.X509Certificates.X509RevocationMode]::Offline
            $chain.ChainPolicy.VerificationTime = $stamp
            $chain.ChainPolicy.ExtraStore.AddRange($cms.Certificates)
            [void]$chain.Build($signer.Certificate)
            $allowed = [Security.Cryptography.X509Certificates.X509ChainStatusFlags]::UntrustedRoot -bor [Security.Cryptography.X509Certificates.X509ChainStatusFlags]::PartialChain -bor [Security.Cryptography.X509Certificates.X509ChainStatusFlags]::OfflineRevocation -bor [Security.Cryptography.X509Certificates.X509ChainStatusFlags]::RevocationStatusUnknown
            foreach ($element in $chain.ChainStatus) { if (([int]$element.Status -band (-bnot [int]$allowed)) -ne 0) { return $false } }
            return $true
        }
        catch { return $false }
        finally { if ($null -ne $chain) { $chain.Dispose() } }
    }
    $verifier = [IO.Path]::GetFullPath([IO.Path]::Combine($PackageRoot, 'module', 'Test-PackageIntegrity.ps1'))
    $cursor = $verifier
    while ($cursor) {
        $item = Microsoft.PowerShell.Management\Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
        $refused = Get-RefusedReparseTag $item
        if ($refused) { throw "Package integrity: reparse point that is not accepted (tag 0x$refused): $cursor" }
        $cursor = [IO.Path]::GetDirectoryName($cursor)
    }
    $signature = Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $verifier -ErrorAction Stop
    if (-not [string]::Equals([string]$signature.Status, 'Valid', [StringComparison]::Ordinal) -or $null -eq $signature.SignerCertificate -or
        -not [string]::Equals([string]$signature.SignerCertificate.Thumbprint, '0F28E442889F17B5F4D251E8F96E7CC6E2C9C6D6', [StringComparison]::Ordinal) -or
        $null -eq $signature.TimeStamperCertificate) {
        if (-not (Test-ChainOnlySignature -Signature $signature -Path $verifier -Thumbprint '0F28E442889F17B5F4D251E8F96E7CC6E2C9C6D6')) { throw 'Package integrity: verifier must have the trusted, timestamped owner signature.' }
        if ($null -eq [AppDomain]::CurrentDomain.GetData('PRA.ChainOnlyWarned')) {
            [AppDomain]::CurrentDomain.SetData('PRA.ChainOnlyWarned', $true)
            Microsoft.PowerShell.Utility\Write-Warning 'Package integrity: the certificate chain of the publisher cannot be built on this computer (no trusted root certificate or no revocation list, as on an isolated server). The signature is valid, the publisher is the expected one, the file is intact and the signature is timestamped, so the package starts. Install the publisher root certificate on this computer to remove this warning.'
        }
    }
    & $verifier -Root $PackageRoot
} ([IO.Path]::GetDirectoryName($PSScriptRoot))
# <<< PRA package integrity bootstrap
$root = Split-Path $PSScriptRoot -Parent
Import-Module (Join-Path $root 'PraRemoteMailbox.psd1') -Force
$context = @{
    Config=$null; Server=''; NamingContext=''; CurrentPhase='BrowseOU'; CurrentOperation=''; CurrentIdentity=''
    LogFile=''; Warnings=0; Issues=(New-Object 'Collections.Generic.List[object]'); ExitCode=0; VerboseEnabled=$false
}
try {
    if ($PackagePath) {
        # A transfer package, off the window thread: verified (checksums of every entry) against the CONFIGURED Environment, and extracted with -Import. No Active Directory needed.
        try {
            if (-not $Environment) { throw 'The Environment of the configuration is required.' }
            # The key of the configuration (Storage.Protect, Storage.KeyFile, Storage.CertificateThumbprint) so that a protected package is read like the command line reads it; a typed passphrase cannot be asked here.
            if ($ProtectMode -or $ProtectKeyFile -or $ProtectThumbprint) {
                Enable-PraProtection (New-PraProtection -Mode $(if ($ProtectMode) { $ProtectMode } else { 'Off' }) -CertificateThumbprint $ProtectThumbprint -KeyFile $ProtectKeyFile)
                $null = Test-PraProtectionKey
            }
            if ($Import) {
                if (-not $BackupFolder) { throw 'The backup folder is required to import.' }
                # The same checks as the command line, before anything is extracted: fingerprint, originals kept here, tenant and domain, .auth file (a key file only: the window cannot type a passphrase).
                $lines = New-Object 'Collections.Generic.List[object]'
                $originCheck = {
                    param($package)
                    $origin = Test-PraPackageOrigin -Package $package
                    foreach ($line in @($origin.Information)) { $lines.Add(@{ Status = 'Info'; Text = [string]$line }) }
                    $known = @{ Config = @{ Cloud = @{ TenantId = $TenantId } }; DomainSid = ''; DomainDnsRoot = '' }
                    try { Import-Module ActiveDirectory -ErrorAction Stop -Verbose:$false -WarningAction SilentlyContinue; $domain = ActiveDirectory\Get-ADDomain -ErrorAction Stop; $known.DomainSid = [string](Get-PraValue $domain 'DomainSID' ''); $known.DomainDnsRoot = [string](Get-PraValue $domain 'DNSRoot' '') } catch { $null = $_ }
                    $differences = @(Get-PraIdentityDifference -Recorded $package -Current (Get-PraRunIdentity -Context $known) -What 'package')
                    foreach ($line in $differences) { $lines.Add(@{ Status = 'Warn'; Text = [string]$line }) }
                    $verdict = Get-PraAuthVerdict -Path $PackagePath -FileKind ('Package:' + [string]$package.Kind) -Environment $Environment -BatchId ([string]$package.BatchId) -CreatedUtc ([string]$package.CreatedUtc) -Sha256 ([string]$package.Sha256) -What 'transfer package' -Enabled:$Authenticate -Required:$RequireAuthentication -KeyFile $KeyFile
                    if ($verdict.Info) { $lines.Add(@{ Status = 'Info'; Text = [string]$verdict.Info }) }
                    if ($verdict.Warn) { $lines.Add(@{ Status = 'Warn'; Text = [string]$verdict.Warn }) }
                    $script:AuthStatus = [string]$verdict.Status
                    $refusals = @($origin.Refusals)
                    if ($differences.Count -and $RequireSameDomain) { $refusals += ('Transfer.RequireSameDomain is on: ' + $differences[0] + ' Nothing was imported.') }
                    if ($verdict.Refuse) { $refusals += ($verdict.Warn + ' Nothing was imported.') }
                    if ($refusals.Count) { throw ($refusals -join ' ') }
                }
                $script:AuthStatus = ''
                $imported = Import-PraTransferPackage -Path $PackagePath -BackupFolder $BackupFolder -Environment $Environment -BeforeExtract $originCheck
                # Record the imported batch marker outside the batch folder so the console and engine distinguish it from a batch converted on this server.
                $markerFolder = Join-Path $BackupFolder 'Imported'
                try {
                    Initialize-PraPrivateFolder -Path $markerFolder
                    [IO.File]::WriteAllText((Join-Path $markerFolder (([string]$imported.BatchId).ToLowerInvariant() + '.txt')), ('{0} {1}' -f $imported.Name, [DateTime]::UtcNow.ToString('o')), (New-Object Text.UTF8Encoding($false)))
                }
                catch { $null = $_ }
                # What a verified import leaves for the folder of that id: the engine reads it to know that the folder arrived in a package that was checked (a folder copied by hand has none).
                $ownFolder = Get-PraImportOwnFolder -Imported $imported
                foreach ($importedFolder in @($imported.Folders)) { try { Write-PraVerifiedMarker -BackupFolder $BackupFolder -FolderPath $importedFolder -Origin 'Package' -Sha256 ([string]$imported.Sha256) -Auth ([string]$script:AuthStatus) -Selection $(if ($ownFolder -and (Test-PraOrdinalIgnoreCaseEqual ([string]$importedFolder).TrimEnd('\') $ownFolder.TrimEnd('\'))) { [pscustomobject]@{ Identity = [string]$imported.Selection.Identity; Scope = [string]$imported.Selection.Scope; Kind = [string]$imported.Kind } } else { $null }) } catch { $null = $_ } }
                $answer = @{ Success = $true; Mode = 'Import'; Kind = $imported.Kind; BatchId = $imported.BatchId; Name = $imported.Name; Folders = @($imported.Folders); Created = @($imported.Created); Existing = @($imported.Existing); Selection = @{ Identity = [string](Get-PraValue $imported.Selection 'Identity' ''); Scope = [string](Get-PraValue $imported.Selection 'Scope' ''); Note = [string](Get-PraValue $imported.Selection 'Note' ''); Kind = [string]$imported.Kind }; Lines = @($lines.ToArray()); Fingerprint = [string]$imported.Fingerprint }
            }
            else {
                $info = Get-PraTransferPackage -Path $PackagePath -Environment $Environment
                $answer = @{ Success = $true; Mode = 'Verify'; Valid = [bool]$info.Valid; Error = [string]$info.Error; Kind = [string]$info.Kind; Environment = [string]$info.Environment; BatchId = [string]$info.BatchId; Name = [string]$info.Name
                    SizeBytes = [long]$info.SizeBytes; CreatedUtc = [string]$info.CreatedUtc; EntryCount = [int]$info.EntryCount }
            }
        }
        catch { $answer = @{ Success = $false; Error = $_.Exception.Message } }
        [IO.File]::WriteAllText($ResultPath, ($answer | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
        exit 0
    }
    $context.Config = Import-PraConfiguration -Path $ConfigPath -Root $root -ScopeOverride @{Mode='Auto';SearchBase='';CsvPath='';GroupDN=''}
    $context.Server = $context.Config.DomainController
    Initialize-PraDirectory -Context $context
    if ($Group) {
        # One group, read only: what the group box of the window shows under the field.
        $context.CurrentPhase = 'LookupGroup'
        $found = Resolve-PraGroup $context $Group
        $members = @(Get-PraGroupMember $context $found)
        $answer = @{ Success = $true; Name = [string](Get-PraValue $found 'Name' (Get-PraValue $found 'SamAccountName' '')); DistinguishedName = [string]$found.DistinguishedName; Members = $members.Count }
        [IO.File]::WriteAllText($ResultPath, ($answer | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding($false)))
        exit 0
    }
    if ($Identity) {
        # One account, read only: what the Identity box of the window shows under the field.
        $context.CurrentPhase = 'LookupIdentity'
        $found = $null; $count = 0
        try { $found = Get-PraUser $context $Identity -ExtraProperties @('msExchRecipientTypeDetails', 'displayName'); $count = 1 }
        catch {
            if ($_.Exception.Message -match ': (\d+) result') { $count = [int]$Matches[1] } else { throw }
        }
        $kind = ''
        if ($null -ne $found) {
            $code = [string](Get-PraValue $found 'msExchRecipientTypeDetails' '')
            $kind = if (Test-PraOrdinalEqual $code '1') { 'User mailbox' } elseif (Test-PraOrdinalEqual $code '4') { 'Shared mailbox' } elseif (Test-PraOrdinalEqual $code '16') { 'Room mailbox' } elseif (Test-PraOrdinalEqual $code '32') { 'Equipment mailbox' }
                elseif (Test-PraOrdinalIn $code @('2147483648', '34359738368')) { 'Already a remote mailbox' } else { 'No Exchange mailbox recorded' }
        }
        $answer = @{ Success = $true; Found = ($null -ne $found); Count = $count; DisplayName = $(if ($found) { [string](Get-PraValue $found 'DisplayName' (Get-PraValue $found 'Name' '')) } else { '' })
            UserPrincipalName = $(if ($found) { [string](Get-PraValue $found 'UserPrincipalName' '') } else { '' }); SamAccountName = $(if ($found) { [string](Get-PraValue $found 'SamAccountName' '') } else { '' }); MailboxType = $kind }
        [IO.File]::WriteAllText($ResultPath, ($answer | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding($false)))
        exit 0
    }
    $units = @(ActiveDirectory\Get-ADOrganizationalUnit -Filter * -Server $context.Server -SearchBase $context.NamingContext -SearchScope Subtree -ErrorAction Stop |
        Sort-Object DistinguishedName | Select-Object Name,DistinguishedName)
    $result = @{ Success=$true; Server=$context.Server; NamingContext=$context.NamingContext; Units=$units }
    [IO.File]::WriteAllText($ResultPath,($result | ConvertTo-Json -Depth 5),(New-Object Text.UTF8Encoding($false)))
    exit 0
}
catch {
    $result = @{ Success=$false; Error=$_.Exception.Message }
    [IO.File]::WriteAllText($ResultPath,($result | ConvertTo-Json -Depth 5),(New-Object Text.UTF8Encoding($false)))
    Write-Error $_ -ErrorAction Continue
    exit 1
}
finally { Initialize-PraPermissionCache -Context $context }
