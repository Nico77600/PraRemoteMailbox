<#
.SYNOPSIS
    PRA Remote Mailbox - common module: console, log, configuration, audit and reports.

.DESCRIPTION
    Helper functions used by Invoke-PraRemoteMailbox.ps1 and by the other modules. The module never
    reads Active Directory and never connects to Microsoft 365. It is organised in regions, in the
    order of an execution:

        1. Console theme       icons, frames and colours (console colours)
        2. Console and log     Write-PraBanner, Write-PraStep, Write-PraItem, Write-PraLog, Write-PraSummary
        3. Configuration       Import-PraConfiguration (reads and checks the .psd1 file)
        4. Audit               Initialize-PraAudit (log file + PowerShell transcript)
        5. Results             Get-PraOutcome, Write-PraReport (CSV + HTML), Complete-PraRun

    The run state is one hashtable (the "context") created by the entry script and passed to every
    function. Its main keys are described in docs\PraRemoteMailbox-Guide.md, chapter "Inside the tool".

.NOTES
    Author  : Nicolas Fabert
    Version : 3.3.4
    History : see CHANGELOG.md
#>
#Requires -Version 7.6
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

# SINGLE SOURCE of the tool version. Every runtime consumer reads it through Get-PraToolVersion (entry script,
# window, run context, report, audit). The literal comments "Version : x.y.z" of the file headers cannot be
# computed (the signature and the manifest hash the exact bytes): they are listed in the guide, annex D, and
# checked against this value by the tests. tools\New-PraPackage.ps1 reads the version from this line.
$script:ToolVersion = '3.3.4'
$script:TranscriptOwner = $null
$script:PraNativePath = $null
$script:PraNativeProcess = $null
$script:PraEventWriteWarned = $false
# Columns of the CSV report, in this order (also the fields copied from each result row).
$script:RowFields = @('ObjectGuid','SamAccountName','UserPrincipalName','Action','IsShared','ADApplied','ADVerified',
    'GroupAction','BackupPath','LastOperation','CloudMailbox','CloudLicense','CloudStatus','CloudDetail','PreserveCloudMailbox',
    'PreserveLicense','DeprovisionConfirmed','PermDetail','PermMissing','FinalStatus','Detail','Warnings')
# Final statuses a row can have. 'AlreadyDone' is counted as a success.
$script:FinalStatuses = @('Planned','AlreadyDone','Success','Error','Pending','Skipped')

function ConvertFrom-PraJson {
    <#
    .SYNOPSIS
        The ONLY way the tool reads JSON (backups, proofs, manifests, journals, child-process answers).
    .DESCRIPTION
        ConvertFrom-Json of PowerShell 7 turns ISO 8601 strings (CapturedUtc, CreatedUtc, Utc) into [DateTime] unless told
        otherwise, which would break the byte-exact, string-based comparisons of the proofs and of the memory fingerprint.
        -DateKind String (PowerShell 7.6) keeps every date as the string that was written,
        so a file written by any version of the tool is read the same way.
        A test refuses any other ConvertFrom-Json call in the package.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory, ValueFromPipeline)][AllowEmptyString()][string]$InputObject)
    begin { $parts = New-Object 'Collections.Generic.List[string]' }
    process { $parts.Add($InputObject) }
    end { ($parts -join "`n") | ConvertFrom-Json -DateKind String -ErrorAction Stop }
}

#region 0. Ordinal string comparison -----------------------------------------------------------
# PowerShell 7 runs on .NET with ICU: every CULTURE-sensitive string comparison ignores zero-weight characters. -eq, -ceq, -ne, -cne,
# -in, -cin, -contains, -like, -clike, switch, Group-Object, Select-Object -Unique, Sort-Object, Compare-Object, [string]::Compare,
# .StartsWith(string), .EndsWith(string), .IndexOf(string), .CompareTo and hashtables built on a culture comparer treat "a" and
# "a<U+0001>" (or "a<U+200B>") as EQUAL (the "c" operators only drop the case, never the culture).
# This tool is fail-closed: every comparison that guards integrity, identity or authorisation goes through these helpers or through an
# explicit [StringComparison]::Ordinal / OrdinalIgnoreCase (regular expressions are already ordinal). The experiment is in
# the guide, annex "Limitations" and the tests (OrdinalComparison).
function Test-PraOrdinalEqual {
    <# True when both values are the same sequence of UTF-16 code units (case-sensitive, culture-free). $null equals only $null. #>
    [OutputType([bool])]
    param([AllowNull()][object]$Left, [AllowNull()][object]$Right)
    if ($null -eq $Left -or $null -eq $Right) { return ($null -eq $Left -and $null -eq $Right) }
    return [string]::Equals([string]$Left, [string]$Right, [StringComparison]::Ordinal)
}

function Test-PraOrdinalIgnoreCaseEqual {
    <# Same, but ignoring the case (identities: UPN, sAMAccountName, SMTP, GUID text, hexadecimal hashes written in either case). #>
    [OutputType([bool])]
    param([AllowNull()][object]$Left, [AllowNull()][object]$Right)
    if ($null -eq $Left -or $null -eq $Right) { return ($null -eq $Left -and $null -eq $Right) }
    return [string]::Equals([string]$Left, [string]$Right, [StringComparison]::OrdinalIgnoreCase)
}

function Resolve-PraOfficialValue {
    <# The official spelling of Value among Set (ordinal, ignoring the case), or $null when Value is none of them. #>
    [OutputType([string])]
    param([AllowNull()][object]$Value, [Parameter(Mandatory)][object[]]$Set)
    if ($null -eq $Value) { return $null }
    foreach ($item in $Set) { if ([string]::Equals([string]$Value, [string]$item, [StringComparison]::OrdinalIgnoreCase)) { return [string]$item } }
    return $null
}

function Test-PraOrdinalIn {
    <# True when Value is one of the items of Set (ordinal, case-sensitive; -IgnoreCase for the ordinal case-insensitive comparison). Replaces -in/-cin/-contains/-notin. #>
    [OutputType([bool])]
    param([AllowNull()][object]$Value, [AllowNull()][AllowEmptyCollection()][object]$Set, [switch]$IgnoreCase)
    if ($null -eq $Set) { return $false }
    $comparison = if ($IgnoreCase) { [StringComparison]::OrdinalIgnoreCase } else { [StringComparison]::Ordinal }
    # Native path for a non-empty text (a PowerShell loop is about 70 times slower on a group with 20 000 members). The slow loop below keeps
    # the exact $null / empty-string semantics (a $null item never equals a text; the [string[]] cast would turn it into '').
    if ($null -ne $Value) {
        $text = [string]$Value
        if ($text.Length -gt 0) {
            $strings = $Set -as [string[]]
            if ($null -ne $strings) { return [Linq.Enumerable]::Contains($strings, $text, $(if ($IgnoreCase) { [StringComparer]::OrdinalIgnoreCase } else { [StringComparer]::Ordinal })) }
        }
    }
    foreach ($item in @($Set)) {
        if ($null -eq $item -or $null -eq $Value) { if ($null -eq $item -and $null -eq $Value) { return $true }; continue }
        if ([string]::Equals([string]$Value, [string]$item, $comparison)) { return $true }
    }
    return $false
}

function Test-PraOrdinalIgnoreCaseIn {
    <# Test-PraOrdinalIn -IgnoreCase, for conditions where a switch would read badly. #>
    [OutputType([bool])]
    param([AllowNull()][object]$Value, [AllowNull()][AllowEmptyCollection()][object]$Set)
    return (Test-PraOrdinalIn -Value $Value -Set $Set -IgnoreCase)
}

function Get-PraOrdinalSorted {
    <#
    .SYNOPSIS
        Sorts strings (or objects by one string property) by UTF-16 code unit: the culture-free, reproducible order that canonical forms
        and hashes need. Sort-Object uses the culture collation (ICU), which is neither stable across machines nor strict.
    .PARAMETER Property
        Name of the string property to sort by; without it the input items themselves are sorted.
    .PARAMETER IgnoreCase
        OrdinalIgnoreCase instead of Ordinal.
    .PARAMETER Unique
        Removes the duplicates (same comparison) and keeps the first of each.
    #>
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline, Mandatory)][AllowNull()][object]$InputObject, [string]$Property, [switch]$Descending, [switch]$IgnoreCase, [switch]$Unique)
    begin { $items = New-Object 'Collections.Generic.List[object]' }
    process { $items.Add($InputObject) }
    end {
        $comparer = if ($IgnoreCase) { [StringComparer]::OrdinalIgnoreCase } else { [StringComparer]::Ordinal }
        $keys = New-Object 'string[]' $items.Count
        for ($i = 0; $i -lt $items.Count; $i++) {
            $value = if ($Property) { $item = $items[$i]; if ($null -eq $item) { $null } else { $member = $item.PSObject.Properties[$Property]; if ($null -ne $member) { $member.Value } else { $null } } } else { $items[$i] }
            $keys[$i] = if ($null -eq $value) { '' } else { [string]$value }
        }
        $array = $items.ToArray()
        [Array]::Sort([Array]$keys, [Array]$array, [Collections.IComparer]$comparer)
        if ($Descending) { [Array]::Reverse($keys); [Array]::Reverse($array) }
        if ($Unique) {
            $seen = New-Object 'Collections.Generic.HashSet[string]' -ArgumentList $comparer
            for ($i = 0; $i -lt $array.Length; $i++) { if ($seen.Add($keys[$i])) { $array[$i] } }
        } else { $array }
    }
}

function Get-PraOrdinalUnique {
    <# Distinct strings in first-seen order, compared ordinally (Select-Object -Unique / Sort-Object -Unique / Get-Unique use the culture comparison). #>
    [CmdletBinding()]
    param([Parameter(ValueFromPipeline, Mandatory)][AllowNull()][AllowEmptyString()][object]$InputObject, [switch]$IgnoreCase)
    begin { $seen = New-Object 'Collections.Generic.HashSet[string]' -ArgumentList $(if ($IgnoreCase) { [StringComparer]::OrdinalIgnoreCase } else { [StringComparer]::Ordinal }) }
    process { if ($null -ne $InputObject -and $seen.Add([string]$InputObject)) { [string]$InputObject } }
}

$script:PraRecordIndexCache = New-Object 'Runtime.CompilerServices.ConditionalWeakTable[object,object]'

function New-PraRecordIndex {
    <# The records of a list by ObjectGuid (ordinal, ignoring the case): ByGuid finds one record without scanning the list, Duplicates holds the GUIDs that more than one record carries (the first record is kept). #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][object]$Record)
    $map = New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    $duplicates = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $count = 0
    foreach ($item in @($Record)) {
        if ($null -eq $item) { continue }
        $count++
        $key = [string]$item.ObjectGuid
        if ($map.ContainsKey($key)) { [void]$duplicates.Add($key); continue }
        $map.Add($key, $item)
    }
    return [pscustomobject]@{ ByGuid = $map; Duplicates = $duplicates; Count = $count }
}

function Get-PraRecordIndex {
    <# New-PraRecordIndex of a records array, built once: the same array (and the same number of records) gives the same index. A value that is not an array is indexed each time. #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyCollection()][object]$Record)
    if ($Record -is [object[]]) {
        $cached = $null
        if ($script:PraRecordIndexCache.TryGetValue($Record, [ref]$cached) -and $cached.Count -eq $Record.Length) { return $cached }
        $index = New-PraRecordIndex -Record $Record
        $script:PraRecordIndexCache.AddOrUpdate($Record, $index)
        return $index
    }
    return (New-PraRecordIndex -Record $Record)
}

function Find-PraRecord {
    <# The record of an index (New-PraRecordIndex, Get-PraRecordIndex) for a GUID in any letter case; $null when there is none. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Index, [AllowNull()][AllowEmptyString()][string]$Guid)
    $found = $null
    if ($Guid -and $Index.ByGuid.TryGetValue($Guid, [ref]$found)) { return $found }
    return $null
}

function Compare-PraX500Address {
    <#
    .SYNOPSIS
        Which of the expected X500 addresses a cloud mailbox carries (EmailAddresses / proxyAddresses): Present and Missing, in the order of Expected.
    .DESCRIPTION
        Read only. The whole value is compared, ordinal and ignoring case (Exchange Online may write the type prefix in lower case); the values are returned
        exactly as they are in Expected.
    #>
    [CmdletBinding()]
    param([AllowNull()][string[]]$Expected, [AllowNull()][string[]]$Actual)
    $actualSet = New-Object 'Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    foreach ($value in @($Actual)) { if ($null -ne $value) { [void]$actualSet.Add([string]$value) } }
    $present = New-Object 'Collections.Generic.List[string]'; $missing = New-Object 'Collections.Generic.List[string]'
    foreach ($value in @($Expected)) { if ($null -eq $value) { continue }; if ($actualSet.Contains([string]$value)) { $present.Add([string]$value) } else { $missing.Add([string]$value) } }
    return [pscustomobject]@{ Total = ($present.Count + $missing.Count); Present = [string[]]$present.ToArray(); Missing = [string[]]$missing.ToArray() }
}
#endregion

# Minimum versions of the cloud modules. The Microsoft Graph modules are used in ONE version for all of them (two versions of the same module cannot share a session).
$script:PraMinGraphVersion = '2.41.1'
# Files of a Microsoft module that Microsoft publishes unsigned, pinned by SHA-256 for the versions that were checked. Key: module name, version and path inside the module folder.
$script:PraPinnedModuleFileHash = @{
    'microsoft.graph.authentication|2.41.1|dependencies\core\microsoft.graph.authentication.loader.dll' = '0A76238CDB6A063C6005ED3E0C608031ADE9D609DC6527D056E5540C4057888E'
    'microsoft.graph.authentication|2.41.2|dependencies\core\microsoft.graph.authentication.loader.dll' = 'FF5AD3B7E53047D15ECC85B6F78EC6E48B877EA453D537E57658CFD0B5EB9695'
    'microsoft.graph.authentication|2.42.0|dependencies\core\microsoft.graph.authentication.loader.dll' = '40A453271746C64DC82BB7DB1CBFF66626EE4E64B1052453642855AEDBE44E69'
}
$script:PraMinExoVersion = '3.10.1'

function Get-PraPinnedModuleFileHash {
    <# The SHA-256 that is pinned for a file of a module that Microsoft publishes unsigned, or '' when none is pinned for this version of the module. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Module, [Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$Relative)
    $key = (($Module + '|' + $Version + '|' + $Relative)).ToLowerInvariant()
    if ($script:PraPinnedModuleFileHash.ContainsKey($key)) { return [string]$script:PraPinnedModuleFileHash[$key] }
    return ''
}

function Get-PraPinnedModuleVersion {
    <# The versions of a module for which a file that Microsoft publishes unsigned is pinned. #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)][string]$Module)
    $versions = New-Object 'Collections.Generic.List[version]'
    foreach ($key in $script:PraPinnedModuleFileHash.Keys) {
        if (-not ([string]$key).StartsWith(($Module.ToLowerInvariant() + '|'), [StringComparison]::Ordinal)) { continue }
        $version = [version](([string]$key).Split('|')[1])
        if (-not $versions.Contains($version)) { $versions.Add($version) }
    }
    $versions.Sort()
    return [string[]]@(foreach ($version in $versions) { $version.ToString() })
}

function Get-PraGraphLoaderFinding {
    <#
    .SYNOPSIS
        Whether the one file that Microsoft publishes unsigned in Microsoft.Graph.Authentication (the loader) is one the tool accepts for this version of the module.
    .DESCRIPTION
        Read only. Usable: there is no such file, it carries a valid signature, its SHA-256 is the one pinned for the version, or it is listed in AcceptedHash. A file that cannot be read
        is not usable (Reason says why), so that an older version can be chosen. Pinned is the SHA-256 that is pinned for the version ('' when none is). The full check of the module
        (Test-PraModuleSignature) still runs before anything is imported.
    #>
    [CmdletBinding()]
    param([string]$ModuleBase = '', [string]$Module = 'Microsoft.Graph.Authentication', [Parameter(Mandatory)][string]$Version, [string[]]$AcceptedHash = @())
    $relative = 'Dependencies\Core\Microsoft.Graph.Authentication.Loader.dll'
    $answer = [pscustomobject]@{ Usable = $true; Pinned = ''; Relative = $relative; Sha256 = ''; ModuleBase = $ModuleBase; Reason = '' }
    if (-not $ModuleBase) { return $answer }
    $file = Join-Path $ModuleBase $relative
    if (-not [IO.File]::Exists($file)) { return $answer }
    try { if (Test-PraOrdinalIgnoreCaseEqual ([string](Microsoft.PowerShell.Security\Get-AuthenticodeSignature -LiteralPath $file -ErrorAction Stop).Status) 'Valid') { return $answer } } catch { $null = $_ }
    try { $answer.Sha256 = ([string](Get-FileHash -LiteralPath $file -Algorithm SHA256 -ErrorAction Stop).Hash).ToUpperInvariant() }
    catch { $answer.Usable = $false; $answer.Reason = 'its file {0} could not be read ({1}), so the tool cannot check it' -f $relative, $_.Exception.Message; return $answer }
    $answer.Pinned = Get-PraPinnedModuleFileHash -Module $Module -Version $Version -Relative $relative
    $answer.Usable = [bool](($answer.Pinned -and (Test-PraOrdinalIgnoreCaseEqual $answer.Sha256 $answer.Pinned)) -or (Test-PraOrdinalIgnoreCaseIn $answer.Sha256 @($AcceptedHash)))
    return $answer
}

function Get-PraUnsignedFileAdvice {
    <#
    .SYNOPSIS
        What to tell the operator about the unsigned file of a module that the tool does not accept: a version that the tool pins whose file differs (delete a copy that was not installed, or reinstall), a file that cannot be read, or a version that it does not know (install a pinned version, or list the SHA-256 after checking the file).
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Module, [Parameter(Mandatory)][string]$Version, [Parameter(Mandatory)][string]$Relative, [string]$Sha256 = '', [string]$Pinned = '', [string]$ModuleBase = '', [string]$Reason = '')
    $install = { param([string]$Wanted) (@(@($Module) + @(if (Test-PraOrdinalIgnoreCaseEqual $Module 'Microsoft.Graph.Authentication') { 'Microsoft.Graph.Users' }) | ForEach-Object { 'Install-Module {0} -RequiredVersion {1} -Force -Scope CurrentUser' -f $_, $Wanted }) -join '; ') }
    $where = if ($ModuleBase) { ' in ' + $ModuleBase } else { '' }
    if (-not $Sha256) {
        return ('{0} {1}{2}: {3}. Check the rights on that folder, or reinstall the module from the PowerShell Gallery and run the same command again: {4}.' -f $Module, $Version, $where, $(if ($Reason) { $Reason } else { 'its file ' + $Relative + ' could not be read, so the tool cannot check it' }), (& $install $Version))
    }
    if ($Pinned) {
        $folder = if ($ModuleBase) { 'the folder ' + $ModuleBase } else { 'that copy' }
        return ('The file {0} of {1} {2}{3} differs from the one that Microsoft published for this version (its SHA-256 is {4}, the published one is {5}). If you did not install this copy yourself, for example a copy placed earlier in $env:PSModulePath than the installed one, delete {6}: installing the module again does not remove it. Otherwise reinstall the module from the PowerShell Gallery, in a window opened as administrator when it is installed for every user, then run the same command again: {7}.' -f $Relative, $Module, $Version, $where, $Sha256, $Pinned, $folder, (& $install $Version))
    }
    $pinnedVersion = @(Get-PraPinnedModuleVersion -Module $Module)
    if (-not $pinnedVersion.Count) {
        return ('The file {0} of {1} {2}{3} is published unsigned and its SHA-256 is {4}, which this version of the tool does not know. After you have checked that this file is the one Microsoft published, add its SHA-256 to Security.AcceptedModuleFileHashes in the configuration file.' -f $Relative, $Module, $Version, $where, $Sha256)
    }
    return ('The file {0} of {1} {2}{3} is published unsigned and its SHA-256 is {4}, which this version of the tool does not know. Either install a version of the module that the tool pins ({1} {5}): {6}, or, after you have checked that this file is the one Microsoft published, add its SHA-256 to Security.AcceptedModuleFileHashes in the configuration file.' -f $Relative, $Module, $Version, $where, $Sha256, ($pinnedVersion -join ', '), (& $install ([string]$pinnedVersion[-1])))
}

function Write-PraGraphSkippedNotice {
    <#
    .SYNOPSIS
        Says, once per version and folder, that an installed Microsoft Graph version above the one that is used was left out. A pinned version whose file differs from the one Microsoft published is a Warning (shown, counted, in the report) that names the folder and says to delete a copy that was not installed; an unknown version or a file that cannot be read is a Detail line.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [AllowEmptyCollection()][object[]]$Skipped = @(), [Parameter(Mandatory)][string]$UsedVersion)
    if (-not $Context.ContainsKey('_PraGraphSkippedNoted')) { $Context['_PraGraphSkippedNoted'] = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase) }
    foreach ($item in @($Skipped)) {
        if ($null -eq $item -or [version][string]$item.Version -le [version]$UsedVersion) { continue }
        $base = [string](Get-PraValue $item 'ModuleBase' '')
        if (-not $Context['_PraGraphSkippedNoted'].Add(([string]$item.Version + '|' + $base))) { continue }
        $sha = [string](Get-PraValue $item 'Sha256' ''); $pinned = [string](Get-PraValue $item 'Pinned' ''); $reason = [string](Get-PraValue $item 'Reason' '')
        $where = if ($base) { ' found in ' + $base } else { '' }
        if ($pinned -and $sha) {
            $folder = if ($base) { 'the folder ' + $base } else { 'that copy' }
            $null = Write-PraLog -Context $Context -Level Warning -Message ('Microsoft Graph {0}{1} is not used: its file {2} is not the one that Microsoft published for this version (its SHA-256 is {3}, the published one is {4}). If you did not install this copy yourself, for example a copy placed earlier in $env:PSModulePath than the installed one, delete {5}. Microsoft Graph {6} is used instead.' -f $item.Version, $where, $item.Relative, $sha, $pinned, $folder, $UsedVersion)
        }
        elseif ($reason) {
            $null = Write-PraLog -Context $Context -Level Detail -Message ('Microsoft Graph {0}{1} is not used: {2}. Microsoft Graph {3} is used instead.' -f $item.Version, $where, $reason, $UsedVersion)
        }
        else {
            $null = Write-PraLog -Context $Context -Level Detail -Message ('Microsoft Graph {0} is installed but not used: the file {1} of Microsoft.Graph.Authentication {0} is not known to this version of the tool (SHA-256 {2}); Microsoft Graph {3} is used instead.' -f $item.Version, $item.Relative, $sha, $UsedVersion)
        }
    }
}

function Get-PraCloudModuleReport {
    <#
    .SYNOPSIS
        What the cloud part needs from this server, in plain words: ExchangeOnlineManagement at the minimum version or later, and ONE version of Microsoft.Graph.Authentication
        and Microsoft.Graph.Users (the same for both, minimum version or later). Reads the installed modules only; nothing is imported or connected.
    .DESCRIPTION
        Graph: the highest version that exists for BOTH modules and is at least the minimum. If a Microsoft Graph module is already loaded in this session, only that
        version is acceptable (another one cannot be loaded next to it). A set that does not exist, or a conflicting loaded version, gives a message with the versions
        found, the minimum and the exact Install-Module command. Used by the entry script (Preview and Apply, before any write), by the cloud module (the versions
        it imports) and by the window (the lights).
    .PARAMETER Available
        The installed modules (Get-Module -ListAvailable); read here when not given.
    .PARAMETER Loaded
        The modules already loaded in this session (Get-Module); read here when not given.
    .OUTPUTS
        Ok, Messages (one per problem), Graph (Ok, Version, Message) and Exo (Ok, Version, Message).
    #>
    [CmdletBinding()]
    param([string]$MinGraph = $script:PraMinGraphVersion, [string]$MinExo = $script:PraMinExoVersion, [object[]]$Available, [object[]]$Loaded, [string[]]$AcceptedHash = @())
    if (-not $PSBoundParameters.ContainsKey('Available')) {
        $Available = @(Get-Module -ListAvailable -Name 'Microsoft.Graph.Authentication', 'Microsoft.Graph.Users', 'ExchangeOnlineManagement' -SkipEditionCheck -ErrorAction SilentlyContinue)
    }
    if (-not $PSBoundParameters.ContainsKey('Loaded')) { $Loaded = @(Get-Module -Name 'Microsoft.Graph.*' -ErrorAction SilentlyContinue) }
    # The built-in minimum is the floor: a lower value in the configuration does not lower it.
    if ([version]$MinExo -lt [version]$script:PraMinExoVersion) { $MinExo = $script:PraMinExoVersion }
    $minGraphVersion = [version]$MinGraph; $minExoVersion = [version]$MinExo
    $versionsOf = {
        param([object[]]$Modules, [string]$Name)
        $found = New-Object 'Collections.Generic.List[version]'
        foreach ($module in @($Modules)) {
            if ($null -eq $module -or -not (Test-PraOrdinalIgnoreCaseEqual ([string]$module.Name) $Name)) { continue }
            $version = [version]$module.Version
            if (-not $found.Contains($version)) { $found.Add($version) }
        }
        $found.Sort(); $found.Reverse()
        return , $found
    }
    $texts = { param($List) if ($List.Count) { ($List | ForEach-Object { $_.ToString() }) -join ', ' } else { 'not installed' } }
    # Microsoft Graph.
    $auth = & $versionsOf $Available 'Microsoft.Graph.Authentication'
    $users = & $versionsOf $Available 'Microsoft.Graph.Users'
    $coherent = New-Object 'Collections.Generic.List[version]'
    foreach ($version in $auth) { if ($version -ge $minGraphVersion -and $users.Contains($version)) { $coherent.Add($version) } }
    # One Install-Module per module: PowerShellGet refuses -MinimumVersion when several names are given.
    $graphCommand = 'Install-Module Microsoft.Graph.Authentication -MinimumVersion {0} -Scope CurrentUser; Install-Module Microsoft.Graph.Users -MinimumVersion {0} -Scope CurrentUser' -f $MinGraph
    $scopeHint = 'to install for every user, use -Scope AllUsers in a window opened as administrator'
    $graph = [ordered]@{ Ok = $false; Version = ''; Message = ''; Skipped = @() }
    $loadedVersions = New-Object 'Collections.Generic.List[version]'
    foreach ($module in @($Loaded)) {
        if ($null -eq $module -or -not ([string]$module.Name).StartsWith('Microsoft.Graph.', [StringComparison]::OrdinalIgnoreCase)) { continue }
        if (-not $loadedVersions.Contains([version]$module.Version)) { $loadedVersions.Add([version]$module.Version) }
    }
    if ($loadedVersions.Count -gt 1) {
        $graph.Message = 'Microsoft Graph: several versions are loaded in this PowerShell session ({0}). Close this window and start the tool in a new PowerShell 7 window.' -f (& $texts $loadedVersions)
    }
    elseif ($loadedVersions.Count -eq 1 -and -not $coherent.Contains($loadedVersions[0])) {
        $graph.Message = 'Microsoft Graph {0} is already loaded in this PowerShell session, but the tool needs Microsoft.Graph.Authentication and Microsoft.Graph.Users in one same version {1} or later (found: Authentication {2}; Users {3}). Close this window, install the modules if needed ({4}) and start the tool in a new PowerShell 7 window.' -f
            $loadedVersions[0], $MinGraph, (& $texts $auth), (& $texts $users), $graphCommand
    }
    elseif ($loadedVersions.Count -eq 1) { $graph.Ok = $true; $graph.Version = $loadedVersions[0].ToString() }
    elseif ($coherent.Count) {
        # The highest version that the tool can use: its unsigned loader is pinned or accepted by the operator. A higher version that is not is skipped, and said.
        $skipped = New-Object 'Collections.Generic.List[object]'
        $usable = $null
        foreach ($version in $coherent) {
            $authModule = @(@($Available) | Where-Object { $null -ne $_ -and (Test-PraOrdinalIgnoreCaseEqual ([string]$_.Name) 'Microsoft.Graph.Authentication') -and [version]$_.Version -eq $version }) | Select-Object -First 1
            $finding = Get-PraGraphLoaderFinding -ModuleBase ([string](Get-PraValue $authModule 'ModuleBase' '')) -Version $version.ToString() -AcceptedHash @($AcceptedHash)
            if ($finding.Usable) { $usable = $version; break }
            $skipped.Add([pscustomobject]@{ Version = $version.ToString(); Relative = $finding.Relative; Sha256 = $finding.Sha256; Pinned = $finding.Pinned; ModuleBase = $finding.ModuleBase; Reason = $finding.Reason })
        }
        $graph.Skipped = @($skipped.ToArray())
        if ($null -ne $usable) { $graph.Ok = $true; $graph.Version = $usable.ToString() }
        else {
            $first = $skipped[0]
            $graph.Message = 'Microsoft Graph: ' + (Get-PraUnsignedFileAdvice -Module 'Microsoft.Graph.Authentication' -Version $first.Version -Relative $first.Relative -Sha256 $first.Sha256 -Pinned $first.Pinned -ModuleBase $first.ModuleBase -Reason $first.Reason) + $(if ($skipped.Count -gt 1) { ' ({0} other installed version(s) have the same problem: {1}.)' -f ($skipped.Count - 1), (($skipped | Select-Object -Skip 1 | ForEach-Object { $_.Version }) -join ', ') } else { '' })
        }
    }
    else {
        # Versions are listed only for a module that is installed; a missing one is said so.
        $present = @(); $absent = @()
        foreach ($pair in @(@('Microsoft.Graph.Authentication', $auth), @('Microsoft.Graph.Users', $users))) {
            if ($pair[1].Count) { $present += ('{0} {1}' -f $pair[0], (& $texts $pair[1])) } else { $absent += ('{0} is not installed' -f $pair[0]) }
        }
        $inventory = (@($(if ($present.Count) { 'found ' + ($present -join '; ') } else { @() })) + $absent) -join '; '
        $graph.Message = 'Microsoft Graph: {0}. The tool needs both in one same version {1} or later. Run: {2} (one command per module, the same version for both; {3}).' -f $inventory, $MinGraph, $graphCommand, $scopeHint
    }
    # Exchange Online.
    $exoVersions = & $versionsOf $Available 'ExchangeOnlineManagement'
    $exo = [ordered]@{ Ok = $false; Version = ''; Message = '' }
    if ($exoVersions.Count -and $exoVersions[0] -ge $minExoVersion) { $exo.Ok = $true; $exo.Version = $exoVersions[0].ToString() }
    else {
        $exo.Message = 'ExchangeOnlineManagement: {0}; the tool needs {1} or later. Run: Install-Module ExchangeOnlineManagement -MinimumVersion {1} -Scope CurrentUser ({2}).' -f $(if ($exoVersions.Count) { 'found ' + (& $texts $exoVersions) } else { 'not installed' }), $MinExo, $scopeHint
    }
    $messages = @(@($graph.Message, $exo.Message) | Where-Object { $_ })
    return [pscustomobject]@{ Ok = ($graph.Ok -and $exo.Ok); Messages = $messages; Graph = [pscustomobject]$graph; Exo = [pscustomobject]$exo }
}

function Get-PraToolVersion {
    <# The tool version (single source: $script:ToolVersion of this module). #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    return $script:ToolVersion
}

#region 1. Console theme ----------------------------------------------------------------------
# The classic console (conhost) is the reference: colours are console
# colours (no ANSI sequences, so the transcript and the log stay clean text) and the default icons
# are characters present in the Consolas and Lucida Console fonts. Emoji are used only in Windows
# Terminal and VS Code. Force a style with the environment variable PRA_ICONS = Emoji|Symbols|Ascii.

function Get-PraIconSet {
    <# Icons of one console style. 'Symbols' uses only characters of the classic console fonts. #>
    param([Parameter(Mandatory)][ValidateSet('Emoji','Symbols','Ascii')][string]$Style)
    $u = { param([int]$Code) [char]::ConvertFromUtf32($Code) }
    switch ($Style) {
        'Emoji' {
            return @{
                Logo = & $u 0x1F6DF; Ok = & $u 0x2705; Warn = & $u 0x1F7E1; Fail = & $u 0x274C; Info = & $u 0x1F539
                Skip = & $u 0x23E9; Directory = & $u 0x1F3E2; Plan = & $u 0x1F50E; Backup = & $u 0x1F4BE; Write = & $u 0x270F
                Sync = & $u 0x1F504; Cloud = & $u 0x2601; Key = & $u 0x1F510; Batch = & $u 0x1F4E6; Config = & $u 0x1F4DD
                Report = & $u 0x1F4CA; Folder = & $u 0x1F4C1; Clock = & $u 0x23F3; Mail = & $u 0x1F4E8; Target = & $u 0x1F3AF
                Log = & $u 0x1F4C4; Done = & $u 0x1F389; People = & $u 0x1F465; Next = & $u 0x1F449; Mode = & $u 0x1F9ED
            }
        }
        'Symbols' {
            return @{
                Logo = & $u 0x2666; Ok = & $u 0x221A; Warn = & $u 0x25B2; Fail = & $u 0x00D7; Info = & $u 0x2022
                Skip = & $u 0x00BB; Directory = & $u 0x2302; Plan = & $u 0x25BA; Backup = & $u 0x25A0; Write = & $u 0x00B1
                Sync = & $u 0x2194; Cloud = & $u 0x263C; Key = & $u 0x00A7; Batch = & $u 0x25D9; Config = & $u 0x2261
                Report = & $u 0x2261; Folder = & $u 0x2302; Clock = & $u 0x25CB; Mail = '@'; Target = & $u 0x25D9
                Log = & $u 0x00B6; Done = & $u 0x221A; People = & $u 0x2192; Next = & $u 0x2192; Mode = & $u 0x25BA
            }
        }
        default {
            return @{
                Logo = '*'; Ok = '+'; Warn = '!'; Fail = 'x'; Info = '-'; Skip = '>'; Directory = '#'; Plan = '?'; Backup = '='
                Write = '~'; Sync = '<>'; Cloud = '@'; Key = '$'; Batch = '#'; Config = '='; Report = '='; Folder = '>'
                Clock = ':'; Mail = '@'; Target = 'o'; Log = '='; Done = '*'; People = '&'; Next = '>'; Mode = '>'
            }
        }
    }
}

function Get-PraFrameSet {
    <# Frame characters: rounded corners (Consolas), square corners for Lucida Console, ASCII otherwise. #>
    param([Parameter(Mandatory)][ValidateSet('Emoji','Symbols','Ascii')][string]$Style)
    if ((Test-PraOrdinalIgnoreCaseEqual $Style 'Ascii')) { return @{ TopLeft='+'; TopRight='+'; BottomLeft='+'; BottomRight='+'; Horizontal='-'; Vertical='|' } }
    return @{ TopLeft=[string][char]0x256D; TopRight=[string][char]0x256E; BottomLeft=[string][char]0x2570
        BottomRight=[string][char]0x256F; Horizontal=[string][char]0x2500; Vertical=[string][char]0x2502 }
}

$script:IconStyle = if ((Test-PraOrdinalIn $env:PRA_ICONS @('Emoji','Symbols','Ascii') -IgnoreCase)) { $env:PRA_ICONS }
    elseif ($env:WT_SESSION -or (Test-PraOrdinalIgnoreCaseEqual $env:TERM_PROGRAM 'vscode')) { 'Emoji' }
    else { 'Symbols' }
$script:Icons = Get-PraIconSet $script:IconStyle
$script:Frame = Get-PraFrameSet $script:IconStyle
# Emoji are two columns wide, symbols one: pad symbols so that the text stays aligned.
$script:IconPad = if ((Test-PraOrdinalIgnoreCaseEqual $script:IconStyle 'Emoji')) { ' ' } else { '  ' }
# Console colours of the theme. Accent = frames and step numbers.
$script:Theme = @{ Accent='Magenta'; AccentBack='DarkMagenta'; Dim='DarkGray'; Ok='Green'; Warn='Yellow'; Fail='Red'; Text='Gray'; Strong='White'; Info='Cyan' }

function Get-PraIcon {
    param([Parameter(Mandatory)][string]$Name)
    $icon = $script:Icons[$Name]
    if (-not $icon) { $icon = $script:Icons['Info'] }
    return $icon + $script:IconPad
}

function Write-PraHost {
    <#
    .SYNOPSIS
        Writes one console line made of coloured segments: @( @('text','Color'), @('text'), ... ).
        Console output only (the transcript records it); never the log file.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost','',Justification='Single console writer of the tool.')]
    param([Parameter(Mandatory)][object[]]$Segments, [string]$Color)
    # ONE Write-Host per line and one colour per line: the Windows PowerShell 5.1 transcript writes
    # every Write-Host -NoNewline piece on its own line, which would make the audit transcript unreadable.
    # The colour is -Color, or the first colour given in the segments.
    $text = ConvertTo-PraSafeText ((@($Segments | ForEach-Object { [string](@($_)[0]) })) -join '')
    if (-not $Color) {
        foreach ($segment in $Segments) { $parts = @($segment); if ($parts.Count -ge 2 -and $parts[1]) { $Color = [string]$parts[1]; break } }
    }
    # PRA_ANSI=1: the colour as an ANSI sequence (console captures for the documentation).
    if ((Test-PraOrdinalIgnoreCaseEqual $env:PRA_ANSI '1') -and $Color) {
        $codes = @{ Black=30; DarkBlue=34; DarkGreen=32; DarkCyan=36; DarkRed=31; DarkMagenta=35; DarkYellow=33; Gray=37; DarkGray=90; Blue=94; Green=92; Cyan=96; Red=91; Magenta=95; Yellow=93; White=97 }
        Write-Host ("{0}[{1}m{2}{0}[0m" -f [char]27, $codes[$Color], $text)
        return
    }
    if ($Color -and -not [Console]::IsOutputRedirected) { Write-Host $text -ForegroundColor $Color }
    else { Write-Host $text }
}
#endregion

#region 2. Console and log ----------------------------------------------------------------------

function Get-PraValue {
    <#
    .SYNOPSIS
        Reads a key or a property without mixing up "missing", $null, $false, 0 and empty collections.
    .PARAMETER Object
        Dictionary or object, possibly $null.
    .PARAMETER Name
        Key or property name.
    .PARAMETER Default
        Value returned only when the object or the member is missing.
    #>
    [CmdletBinding()]
    param([AllowNull()][object]$Object, [Parameter(Mandatory)][string]$Name, [AllowNull()][object]$Default = $null)
    if ($null -eq $Object) { return ,$Default }
    if ($Object -is [System.Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return ,($Object[$Name]) }
        foreach ($entry in $Object.GetEnumerator()) { if ([string]::Equals([string]$entry.Key, $Name, [StringComparison]::OrdinalIgnoreCase)) { return ,($entry.Value) } }
    } else {
        $property = $Object.PSObject.Properties[$Name]
        if ($null -ne $property) { return ,($property.Value) }
    }
    return ,$Default
}

function Get-PraList {
    <# The items of a list-valued key or property as a flat sequence (Get-PraValue wraps its answer in one more array level, so @(Get-PraValue ...) would nest). Missing or $null gives nothing. #>
    [CmdletBinding()]
    param([AllowNull()][object]$Object, [Parameter(Mandatory)][string]$Name)
    $value = Get-PraValue $Object $Name $null
    if ($null -eq $value) { return }
    foreach ($item in $value) { if ($null -ne $item) { $item } }
}

function ConvertTo-PraImmutableId {
    <# The onPremisesImmutableId that a GUID gives: the base64 text of its 16 bytes in Active Directory byte order. A GUID (object, text or 16 bytes) only; $null for anything else, the empty GUID included. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -isnot [guid] -and $Value -isnot [byte[]] -and $Value -is [System.Collections.IEnumerable] -and $Value -isnot [string]) {
        $items = @($Value | Where-Object { $null -ne $_ })
        if ($items.Count -eq 1) { return (ConvertTo-PraImmutableId -Value $items[0]) }
        if ($items.Count -eq 16 -and -not @($items | Where-Object { $_ -isnot [byte] }).Count) { return (ConvertTo-PraImmutableId -Value ([byte[]]$items)) }
        return $null
    }
    $guid = [guid]::Empty
    if ($Value -is [guid]) { $guid = $Value }
    elseif ($Value -is [byte[]]) { if ($Value.Length -ne 16) { return $null }; $guid = [guid]::new([byte[]]$Value) }
    elseif (-not [guid]::TryParse([string]$Value, [ref]$guid)) { return $null }
    if ($guid -eq [guid]::Empty) { return $null }
    return [Convert]::ToBase64String($guid.ToByteArray())
}

function Get-PraSourceAnchor {
    <#
    .SYNOPSIS
        The source anchors of one Active Directory record, as the onPremisesImmutableId texts the Entra ID account may carry.
    .DESCRIPTION
        A record written by this version holds SourceAnchor (ObjectGuid and ConsistencyGuid, both base64); the Entra ID account is the right one when it carries either.
        A record without it (backup, transfer package or batch of an older version) has only its ObjectGuid: the anchor is derived from it (Recorded = $false).
        A record without a usable GUID has no anchor (Usable = $false). The texts are base64 and are compared exactly.
    #>
    [CmdletBinding()]
    param([AllowNull()][object]$Record)
    $candidates = New-Object 'Collections.Generic.List[string]'
    $stored = Get-PraValue $Record 'SourceAnchor' $null
    $recorded = $false
    if ($null -ne $stored) {
        foreach ($name in @('ConsistencyGuid', 'ObjectGuid')) {
            $text = [string](Get-PraValue $stored $name '')
            if ($text -cmatch '^[A-Za-z0-9+/]{22}==\z' -and -not $candidates.Contains($text)) { $candidates.Add($text); $recorded = $true }
        }
    }
    if (-not $recorded) {
        $derived = ConvertTo-PraImmutableId -Value (Get-PraValue $Record 'ObjectGuid' $null)
        if ($derived) { $candidates.Add($derived) }
    }
    return [pscustomobject]@{ Candidates = [string[]]$candidates.ToArray(); Recorded = $recorded; Usable = ($candidates.Count -gt 0) }
}

function Format-PraDuration {
    <#
    .SYNOPSIS
        '4.2 s', '3 min 05 s', '1 h 02 min'.
    #>
    param([Parameter(Mandatory)][double]$Seconds)
    $t = [TimeSpan]::FromTicks([long]([Math]::Max(0.0, $Seconds) * 10000000))
    if ($t.TotalHours -ge 1) { return '{0} h {1:00} min' -f [int][Math]::Floor($t.TotalHours), $t.Minutes }
    if ($t.TotalMinutes -ge 1) { return '{0} min {1:00} s' -f $t.Minutes, $t.Seconds }
    return ('{0:0.0} s' -f $t.TotalSeconds).Replace(',', '.')
}

function Add-PraIssue {
    <#
    .SYNOPSIS
        Records a run error (reports, exit code) without any output. Used by Write-PraLog -Level Error.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, [string]$Message, [string]$Source = 'Execution')
    $phase = [string](Get-PraValue $Context 'CurrentPhase' '')
    if (-not $phase) { $phase = [string](Get-PraValue $Context 'Phase' '') }
    [void]$Context.Issues.Add([pscustomobject]@{
        Timestamp = (Get-Date).ToString('o'); Phase = $phase; Source = $Source
        Operation = [string](Get-PraValue $Context 'CurrentOperation' '')
        Identity = [string](Get-PraValue $Context 'CurrentIdentity' ''); Message = $Message
    })
    $Context.ExitCode = 1
}

function Add-PraWarning {
    <#
    .SYNOPSIS
        Records a run warning (summary card, HTML report) without any output and without changing the
        exit code. Used by Write-PraLog -Level Warning and Write-PraItem -Status Warn.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, [string]$Message)
    if (-not $Context.ContainsKey('WarningList')) { $Context['WarningList'] = New-Object 'Collections.Generic.List[object]' }
    [void]$Context['WarningList'].Add([pscustomobject]@{
        Timestamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'); Phase = [string](Get-PraValue $Context 'CurrentPhase' ''); Message = $Message
    })
}

function ConvertTo-PraPlainMessage {
    <#
    .SYNOPSIS
        The text of an error without its stack: the lines "at Namespace.Type.Method(...)", "at <ScriptBlock>, file: line N" and "--- End of ... stack trace ---" are removed.
        The card, the console and the report show this text; the log keeps the whole detail. The empty parts that Exchange Online puts between its separators ("||You can't use...")
        are removed too, so that no stray pipe is shown.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $frame = '^\s*(at\s+(<[^>\r\n]+>|[^\s(,]+\([^\r\n]*|[^\s,]+,\s+[^\r\n]*?\bline\s+\d+[^\r\n]*)|---\s*End of [^\r\n]*---)\s*$'
    $kept = @([regex]::Split($Text, '\r?\n') | Where-Object { $_ -notmatch $frame })
    $plain = ($kept -join [Environment]::NewLine).TrimEnd()
    $plain = [regex]::Replace($plain, '\|(?:[ \t]*\|)+', '|')
    $plain = [regex]::Replace($plain, '(?m)^[ \t]*\|[ \t]*|(?<=:[ \t]+)\|[ \t]*', '')
    return ([regex]::Replace($plain, '(?m)[ \t]*\|[ \t]*(?=\r?$)', ''))
}

function Test-PraOwnEntryProcess {
    <#
    .SYNOPSIS
        True when this PowerShell process was started for one script or one command (pwsh -File, -Command or -EncodedCommand, without -NoExit): the console's child
        process, a scheduled task, a batch file. False for an interactive session where the operator typed the command: its window must never be closed by the run.
    .PARAMETER Arguments
        The command line of the process (the first item is the program); the process's own when not given.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([string[]]$Arguments = [Environment]::GetCommandLineArgs())
    $own = $false
    for ($i = 1; $i -lt $Arguments.Count; $i++) {
        $argument = [string]$Arguments[$i]
        if ($argument.Length -lt 2 -or -not ($argument.StartsWith('-', [StringComparison]::Ordinal) -or $argument.StartsWith('/', [StringComparison]::Ordinal))) { continue }
        $name = $argument.TrimStart('-', '/')
        if (Test-PraOrdinalIn $name @('noexit', 'noe') -IgnoreCase) { return $false }
        if (Test-PraOrdinalIn $name @('file', 'f', 'command', 'c', 'commandwithargs', 'cwa', 'encodedcommand', 'e', 'ec') -IgnoreCase) { $own = $true }
    }
    return $own
}

function Write-PraEvent {
    <# Optional JSONL channel to the window; CLI runs without PRA_EVENT_FILE are unchanged. A line that cannot be written (another program holds the file) never stops the run: it is tried three times, the first failure of the run is said once on the console. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateSet('start','step','item','summary','result','plan','progress','count')][string]$Kind, [hashtable]$Data = @{})
    if (-not $env:PRA_EVENT_FILE) { return }
    $record = [ordered]@{ time = [datetime]::UtcNow.ToString('o'); kind = $Kind }
    foreach ($key in $Data.Keys) { $record[$key] = $Data[$key] }
    $line = ($record | ConvertTo-Json -Compress -Depth 8) + "`n"
    $reason = ''
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            [IO.File]::AppendAllText($env:PRA_EVENT_FILE, $line, (New-Object Text.UTF8Encoding($false)))
            return
        }
        catch {
            $reason = [string]$_.Exception.Message
            if ($attempt -lt 3) { Start-Sleep -Milliseconds 50 }
        }
    }
    if (-not $script:PraEventWriteWarned) {
        $script:PraEventWriteWarned = $true
        try { Write-PraHost @('      ', (Get-PraIcon 'Warn'), ('The progress file of the window cannot be written ({0}): the run goes on, the window may miss some events.' -f $reason)) -Color $script:Theme.Warn } catch { $null = $_ }
    }
}

function Get-PraStepId {
    <# Identifier of the step being run ('s1', 's2' ... = 's' + the 1-based index shown as x/total), or '' before the first step. #>
    param([hashtable]$Context)
    $index = [int](Get-PraValue $Context 'StepIndex' 0)
    if ($index -gt 0) { return 's' + $index.ToString([Globalization.CultureInfo]::InvariantCulture) }
    return ''
}

function Close-PraStepEvent {
    <#
    .SYNOPSIS
        Ends the step that is still running: one 'step' event with its final state (ok, warn when warnings were raised during it,
        fail when errors were recorded during it, or the state given). Nothing is written without PRA_EVENT_FILE.
    #>
    param([hashtable]$Context, [ValidateSet('', 'ok', 'warn', 'fail')][string]$State = '')
    $open = Get-PraValue $Context '_PraOpenStep' $null
    if ($null -eq $open) { return }
    $Context['_PraOpenStep'] = $null
    if (-not $State) {
        $issues = Get-PraValue $Context 'Issues' $null
        $issueCount = if ($null -ne $issues) { [int]$issues.Count } else { 0 }
        $State = if ($issueCount -gt [int]$open.IssueBase) { 'fail' } elseif ([int](Get-PraValue $Context 'Warnings' 0) -gt [int]$open.WarningBase) { 'warn' } else { 'ok' }
    }
    if ($open.ContainsKey('Log') -and $null -ne $open.Log) { $open.Log.State = $State; $open.Log.EndedUtc = [datetime]::UtcNow.ToString('o') }
    Write-PraEvent -Kind step -Data @{ index = $open.Index; total = $open.Total; title = $open.Title; id = $open.Id; state = $State
        startedUtc = $open.StartedUtc; endedUtc = [datetime]::UtcNow.ToString('o') }
}

function Write-PraProgress {
    <#
    .SYNOPSIS
        A wait the operator should see (Entra Connect cycle, grant verification, mailbox or deprovisioning polling): one 'progress' event.
        No console output; nothing is written without PRA_EVENT_FILE.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)][AllowEmptyString()][string]$Text,
        [int]$Current = 0, [int]$Total = 0, [int]$Attempt = 0, [int]$MaxAttempts = 0, [int]$NextInSeconds = 0)
    Write-PraEvent -Kind progress -Data @{ stepId = (Get-PraStepId $Context); current = $Current; total = $Total; attempt = $Attempt
        maxAttempts = $MaxAttempts; nextInSeconds = $NextInSeconds; text = $Text }
}

function Get-PraLogTime {
    <# The time of one log line: local time with milliseconds; with Logging.TimestampOffset the UTC offset of that time follows (+01:00). Invariant, whatever the language of Windows. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([hashtable]$Context)
    $now = Get-Date
    $text = $now.ToString('yyyy-MM-dd HH:mm:ss.fff', [Globalization.CultureInfo]::InvariantCulture)
    if ($null -ne $Context -and [bool](Get-PraValue (Get-PraValue (Get-PraValue $Context 'Config' @{}) 'Logging' @{}) 'TimestampOffset' $false)) { $text += $now.ToString('zzz', [Globalization.CultureInfo]::InvariantCulture) }
    return $text
}

function Write-PraLogFile {
    <# Appends one line (or, with -Lines, a block of lines in one write) to the log file. A log that cannot be written stops the run (audit). #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidUsingWriteHost','',Justification='Last-resort console message when the log is broken.')]
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)][string]$Level, [AllowEmptyString()][string]$Message, [string[]]$Lines)
    if (-not $Context.LogFile) { return }
    if ($PSBoundParameters.ContainsKey('Lines')) {
        $block = New-Object Text.StringBuilder
        foreach ($entry in $Lines) { [void]$block.Append(('{0} [{1,-6}] {2}' -f (Get-PraLogTime $Context), $Level, (ConvertTo-PraSafeText ($entry -replace '[\r\n]+', ' | ')))).Append("`r`n") }
        $text = $block.ToString()
    }
    else { $text = ('{0} [{1,-6}] {2}' -f (Get-PraLogTime $Context), $Level, (ConvertTo-PraSafeText ($Message -replace '[\r\n]+', ' | '))) + "`r`n" }
    try { [IO.File]::AppendAllText($Context.LogFile, $text, (New-Object Text.UTF8Encoding($false))) }
    catch {
        $failure = 'The log file cannot be written: {0}' -f $_.Exception.Message
        Add-PraIssue $Context $failure 'Log'
        Write-Host ('  [ERROR] ' + $failure) -ForegroundColor Red
        throw
    }
}

function Write-PraLog {
    <#
    .SYNOPSIS
        Writes a message to the log file and, depending on the level, to the console.
    .PARAMETER Level
        Info      console item (bullet) + log
        Success   console item (tick, green) + log
        Warning   console item (yellow) + log; counted in the warnings
        Error     console item (red) + log; recorded as a run error (exit code 1)
        Sub       indented console detail line + log
        Detail    log only (full values, technical traces)
        Debug     log only; also on the console with -Verbose
        Step      log only (step headers are drawn by Write-PraStep)
    .PARAMETER Lines
        Several Detail lines written to the log in one write (the lines of one object, for example). Detail only.
    .PARAMETER ForegroundColor
        Console colour of the text (presentation only: it never changes the level or the counters).
    .PARAMETER NoConsole
        Writes the line to the log and counts it as the level says (a warning is counted and reported), without printing it: for a fact that the console already showed.
    #>
    [CmdletBinding(DefaultParameterSetName = 'One')]
    param([Parameter(Mandatory, Position = 0)][hashtable]$Context, [Parameter(Mandatory, Position = 1, ParameterSetName = 'One')][AllowEmptyString()][string]$Message,
        [Parameter(Mandatory, ParameterSetName = 'Block')][AllowEmptyString()][string[]]$Lines,
        [Parameter(Position = 2)][ValidateSet('Info','Sub','Success','Warning','Error','Debug','Step','Detail')][string]$Level = 'Info',
        [ConsoleColor]$ForegroundColor, [switch]$NoConsole)
    if ([string]::Equals($PSCmdlet.ParameterSetName, 'Block', [StringComparison]::Ordinal)) {
        if (-not (Test-PraOrdinalIgnoreCaseEqual $Level 'Detail')) { throw 'Write-PraLog -Lines is for the Detail level only.' }
        Write-PraLogFile -Context $Context -Level 'DETAIL' -Lines $Lines
        return
    }
    $logLevel = @{ Info='INFO'; Sub='INFO'; Success='OK'; Warning='WARN'; Error='ERROR'; Debug='DEBUG'; Step='STEP'; Detail='DETAIL' }[$Level]
    if ((Test-PraOrdinalIgnoreCaseEqual $Level 'Warning')) { $Context.Warnings = [int](Get-PraValue $Context 'Warnings' 0) + 1; Add-PraWarning $Context $Message }
    if ((Test-PraOrdinalIgnoreCaseEqual $Level 'Error')) { Add-PraIssue $Context $Message }
    Write-PraLogFile -Context $Context -Level $logLevel -Message $Message
    # The Detail and Step levels go to the log only: their plain text is not needed.
    $text = if ((Test-PraOrdinalIgnoreCaseEqual $Level 'Detail') -or (Test-PraOrdinalIgnoreCaseEqual $Level 'Step')) { '' } else { (ConvertTo-PraPlainMessage $Message) -replace '[\r\n]+', ' | ' }
    switch ($Level) {
        'Debug' {
            $verbose = [bool](Get-PraValue $Context 'VerboseEnabled' ((Test-PraOrdinalIgnoreCaseEqual $VerbosePreference 'Continue')))
            Write-Verbose (ConvertTo-PraSafeText $text) -Verbose:$verbose
        }
        'Detail' { }
        'Step' { }
        'Sub' {
            $color = if ($PSBoundParameters.ContainsKey('ForegroundColor')) { [string]$ForegroundColor } else { $script:Theme.Dim }
            Write-PraHost @(,@(('         ' + $text), $color))
        }
        default {
            $status = @{ Info='Info'; Success='Ok'; Warning='Warn'; Error='Fail' }[$Level]
            $iconColor = @{ Info=$script:Theme.Info; Ok=$script:Theme.Ok; Warn=$script:Theme.Warn; Fail=$script:Theme.Fail }[$status]
            $textColor = if ($PSBoundParameters.ContainsKey('ForegroundColor')) { [string]$ForegroundColor }
                elseif ((Test-PraOrdinalIn $status @('Warn','Fail') -IgnoreCase)) { $iconColor } else { '' }
            if (-not $NoConsole) { Write-PraHost @('      ', (Get-PraIcon $status), $text) -Color $textColor }
        }
    }
    if ((Test-PraOrdinalIn $Level @('Info','Sub','Success','Warning','Error') -IgnoreCase)) {
        Write-PraEvent -Kind item -Data @{ status = @{ Info='Info'; Sub='Sub'; Success='Ok'; Warning='Warn'; Error='Fail' }[$Level]
            text = $text; identity = [string](Get-PraValue $Context 'CurrentIdentity' ''); name = (Get-PraEventObjectName $Context ([string](Get-PraValue $Context 'CurrentIdentity' ''))); stepId = (Get-PraStepId $Context); detail = ''
            backup = (Get-PraEventBackup $Context ([string](Get-PraValue $Context 'CurrentIdentity' ''))) }
        Add-PraJourney -Context $Context -Status (@{ Info='Info'; Sub='Info'; Success='Ok'; Warning='Warn'; Error='Fail' }[$Level]) -Text $text
    }
}

function Register-PraObjectName {
    <# Remembers the readable name (UPN, else sAMAccountName) of an object ID, so that the events of the window can name the object (names only, no decision). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [string]$ObjectGuid, [string]$Name)
    if (-not $ObjectGuid -or -not $Name) { return }
    if (-not $Context.ContainsKey('ObjectNames')) { $Context['ObjectNames'] = @{} }
    $Context['ObjectNames'][$ObjectGuid.ToLowerInvariant()] = $Name
}

function Register-PraObjectBackup {
    <# Remembers the backup file of an object (by ID, UPN and account name), or of the whole batch when no object is named, so that the item events can carry it. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [string[]]$Identity = @(), [Parameter(Mandatory)][string]$Path)
    if (-not $Context.ContainsKey('ObjectBackups')) { $Context['ObjectBackups'] = @{} }
    $any = $false
    foreach ($key in $Identity) { if ($key) { $Context['ObjectBackups'][$key.ToLowerInvariant()] = $Path; $any = $true } }
    if (-not $any) { $Context['BatchBackup'] = $Path }
}

function Get-PraEventBackup {
    <# The backup path to show for the identity of an event: its own, else the one of the batch, else ''. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [string]$Identity)
    $map = Get-PraValue $Context 'ObjectBackups' $null
    if ($Identity -and $map -is [hashtable] -and $map.ContainsKey($Identity.ToLowerInvariant())) { return [string]$map[$Identity.ToLowerInvariant()] }
    return [string](Get-PraValue $Context 'BatchBackup' '')
}

function Get-PraEventObjectName {
    <# The readable name of the identity of an event ('' when it is not a known object: a step-level message, a DN, a server). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [string]$Identity)
    if (-not $Identity) { return '' }
    $names = Get-PraValue $Context 'ObjectNames' $null
    if ($names -is [hashtable] -and $names.ContainsKey($Identity.ToLowerInvariant())) { return [string]$names[$Identity.ToLowerInvariant()] }
    if ($Identity -match '\A[^\s@]+@[^\s@]+\z') { return $Identity }
    return ''
}

function Write-PraItem {    <#
    .SYNOPSIS
        One indented result line with a status icon, also written to the log.
    .PARAMETER Status
        Ok, Warn, Fail, Info or Skip. Fail does NOT record a run error: use Write-PraLog -Level Error for that.
    .PARAMETER Icon
        Optional icon name instead of the status icon (Directory, Backup, Cloud, Mail, ...).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [ValidateSet('Ok','Warn','Fail','Info','Skip')][string]$Status = 'Info',
        [Parameter(Mandatory)][AllowEmptyString()][string]$Text, [string]$Icon, [string]$Detail = '')
    $color = @{ Ok=$script:Theme.Ok; Warn=$script:Theme.Warn; Fail=$script:Theme.Fail; Info=$script:Theme.Info; Skip=$script:Theme.Dim }[$Status]
    $textColor = if ((Test-PraOrdinalIn $Status @('Warn','Fail','Skip') -IgnoreCase)) { $color } else { '' }
    $symbol = if ($Icon) { Get-PraIcon $Icon } else { Get-PraIcon $Status }
    Write-PraHost @('      ', $symbol, $Text) -Color $textColor
    if ((Test-PraOrdinalIgnoreCaseEqual $Status 'Warn')) { $Context.Warnings = [int](Get-PraValue $Context 'Warnings' 0) + 1; Add-PraWarning $Context $Text }
    Write-PraLogFile -Context $Context -Level (@{ Ok='OK'; Warn='WARN'; Fail='FAIL'; Info='INFO'; Skip='SKIP' }[$Status]) -Message $Text
    Write-PraEvent -Kind item -Data @{ status = $Status; text = $Text; identity = [string](Get-PraValue $Context 'CurrentIdentity' ''); name = (Get-PraEventObjectName $Context ([string](Get-PraValue $Context 'CurrentIdentity' ''))); stepId = (Get-PraStepId $Context); detail = $Detail
        backup = (Get-PraEventBackup $Context ([string](Get-PraValue $Context 'CurrentIdentity' ''))) }
    Add-PraJourney -Context $Context -Status $Status -Text $Text
}

function Write-PraBanner {
    <#
    .SYNOPSIS
        Title card at the start of an execution:

          ╭────────────────────────────────────────────────────────────────────────────╮
          │  ♦  PRA Remote Mailbox                           v3.3.4 · Nicolas Fabert   │
          │     Hybrid Exchange disaster recovery · on-premises mailboxes → Exchange O │
          ╰────────────────────────────────────────────────────────────────────────────╯
               ►  Action     Convert · Preview (nothing is changed)
    .PARAMETER Details
        Ordered list of rows: key = label, value = @(IconName, Text) or plain text.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)][string]$Title, [string]$Subtitle,
        [System.Collections.Specialized.OrderedDictionary]$Details)
    $F = $script:Frame; $T = $script:Theme; $width = 76
    $right = "v$($Context.Version) $([char]0x00B7) Nicolas Fabert"
    $left = "  $($script:Icons.Logo)  $Title"
    $iconWidth = if ((Test-PraOrdinalIgnoreCaseEqual $script:IconStyle 'Emoji')) { 2 } else { $script:Icons.Logo.Length }
    $visible = $left.Length - $script:Icons.Logo.Length + $iconWidth
    $gap = [Math]::Max(1, $width - $visible - $right.Length - 2)
    Write-Host ''
    Write-PraHost @(,@(('  ' + $F.TopLeft + ($F.Horizontal * $width) + $F.TopRight), $T.Accent))
    Write-PraHost @('  ', $F.Vertical, $left, (' ' * $gap), $right, '  ', $F.Vertical) -Color $T.Accent
    if ($Subtitle) {
        $sub = ('     ' + $Subtitle)
        if ($sub.Length -gt $width) { $sub = $sub.Substring(0, $width) }
        Write-PraHost @('  ', $F.Vertical, $sub.PadRight($width), $F.Vertical) -Color $T.Accent
    }
    Write-PraHost @(,@(('  ' + $F.BottomLeft + ($F.Horizontal * $width) + $F.BottomRight), $T.Accent))
    Write-PraLogFile -Context $Context -Level 'STEP' -Message ("=== $Title v$($Context.Version) - run $($Context.RunId) ===")
    $eventDetails = [ordered]@{}
    if ($Details) {
        foreach ($key in $Details.Keys) {
            $value = $Details[$key]
            $icon = '   '; $text = $value
            if ($value -is [array]) { $icon = Get-PraIcon $value[0]; $text = $value[1] }
            Write-PraHost @('     ', $icon, ('{0,-11}' -f $key), (' ' + $text))
            Write-PraLogFile -Context $Context -Level 'INFO' -Message ('{0}: {1}' -f $key, $text)
            $eventDetails[$key] = [string]$text
        }
    }
    Write-PraEvent -Kind start -Data @{ title = $Title; action = [string](Get-PraValue $Context 'Action' '')
        mode = [string](Get-PraValue $Context 'Mode' ''); phase = [string](Get-PraValue $Context 'Phase' '')
        version = [string]$Context.Version; runId = [string]$Context.RunId
        logFile = [string](Get-PraValue $Context 'LogFile' ''); details = $eventDetails }
}

function Write-PraStep {
    <#
    .SYNOPSIS
        Step header with a coloured number pill and an icon, e.g.

           3/7  ►  Reading the targets and planning the changes
    .DESCRIPTION
        The step number comes from $Context.StepIndex (incremented here) and the total from
        $Context.StepTotal (set by the entry script for the selected action and phase).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)][string]$Title, [string]$Icon = 'Plan', [switch]$Skipped)
    # The step that was running ends here (event state ok / warn / fail); a skipped step is announced and closed at once.
    Close-PraStepEvent -Context $Context
    $Context.StepIndex = [int](Get-PraValue $Context 'StepIndex' 0) + 1
    $Context.CurrentPhase = $Title
    $total = [int](Get-PraValue $Context 'StepTotal' 0)
    $number = if ($total -gt 0) { '{0}/{1}' -f $Context.StepIndex, $total } else { [string]$Context.StepIndex }
    Write-Host ''
    Write-PraHost @('  ', ('{0,5}' -f $number), '  ', (Get-PraIcon $Icon), $Title) -Color $script:Theme.Accent
    Write-PraLogFile -Context $Context -Level 'STEP' -Message ("[$number] $Title")
    $now = [datetime]::UtcNow.ToString('o')
    $issues = Get-PraValue $Context 'Issues' $null
    $stepId = Get-PraStepId $Context
    if (-not $Context.ContainsKey('StepLog')) { $Context['StepLog'] = New-Object 'Collections.Generic.List[object]' }
    $logEntry = [pscustomobject]@{ Index = [int]$Context.StepIndex; Title = $Title; State = $(if ($Skipped) { 'skipped' } else { 'running' }); StartedUtc = $now; EndedUtc = $(if ($Skipped) { $now } else { '' }) }
    [void]$Context['StepLog'].Add($logEntry)
    if ($Skipped) {
        Write-PraEvent -Kind step -Data @{ index = $Context.StepIndex; total = $total; title = $Title; id = $stepId; state = 'skipped'; startedUtc = $now; endedUtc = $now }
    }
    else {
        $Context['_PraOpenStep'] = @{ Index = $Context.StepIndex; Total = $total; Title = $Title; Id = $stepId; StartedUtc = $now; Log = $logEntry
            IssueBase = $(if ($null -ne $issues) { [int]$issues.Count } else { 0 }); WarningBase = [int](Get-PraValue $Context 'Warnings' 0) }
        Write-PraEvent -Kind step -Data @{ index = $Context.StepIndex; total = $total; title = $Title; id = $stepId; state = 'running'; startedUtc = $now; endedUtc = $null }
    }
}

function Write-PraSummary {
    <#
    .SYNOPSIS
        Final summary card:

          ╭─ √  Convert finished ──────────────────────────────────────────────────────╮
               √  Result     2 done · 0 pending · 0 errors
               ■  Batch      490cc62e  (Backups\Batch-490cc62e...)
          ╰────────────────────────────────────────────────────────────────────────────╯
    .PARAMETER Values
        Ordered list: key = label, value = @(IconName, Text) or plain text. A text can be an array
        (several lines under the same label).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][System.Collections.Specialized.OrderedDictionary]$Values, [ValidateSet('Ok','Warn','Fail')][string]$Status = 'Ok')
    $F = $script:Frame; $T = $script:Theme; $width = 76
    $color = @{ Ok=$T.Ok; Warn=$T.Warn; Fail=$T.Fail }[$Status]
    $icon = $script:Icons[@{ Ok='Done'; Warn='Warn'; Fail='Fail' }[$Status]]
    $iconWidth = if ((Test-PraOrdinalIgnoreCaseEqual $script:IconStyle 'Emoji')) { 2 } else { $icon.Length }
    $head = " $icon  $Title "
    $rest = [Math]::Max(2, $width - 1 - ($head.Length - $icon.Length + $iconWidth))
    Write-Host ''
    Write-PraHost @('  ', ($F.TopLeft + $F.Horizontal), $head, (($F.Horizontal * $rest) + $F.TopRight)) -Color $color
    foreach ($key in $Values.Keys) {
        $value = $Values[$key]
        $rowIcon = '   '; $text = $value
        if ($value -is [array] -and $value.Count -eq 2 -and $script:Icons.ContainsKey([string]$value[0])) { $rowIcon = Get-PraIcon $value[0]; $text = $value[1] }
        $first = $true
        foreach ($line in @($text)) {
            $label = if ($first) { '{0,-11}' -f $key } else { ' ' * 11 }
            $iconText = if ($first) { $rowIcon } else { '   ' }
            Write-PraHost @('     ', $iconText, $label, (' ' + $line))
            Write-PraLogFile -Context $Context -Level 'INFO' -Message ('Summary - {0}: {1}' -f $key, $line)
            $first = $false
        }
    }
    Write-PraHost @(,@(('  ' + $F.BottomLeft + ($F.Horizontal * $width) + $F.BottomRight), $color))
    $eventValues = [ordered]@{}
    foreach ($key in $Values.Keys) {
        $value = $Values[$key]
        $text = if ($value -is [array] -and $value.Count -eq 2 -and $script:Icons.ContainsKey([string]$value[0])) { $value[1] } else { $value }
        $eventValues[$key] = @(@($text) | ForEach-Object { [string]$_ })
    }
    Write-PraEvent -Kind summary -Data @{ title = $Title; status = $Status; values = $eventValues }
}
#endregion

#region 3. Configuration ----------------------------------------------------------------------

function Resolve-PraPath {
    <#
    .SYNOPSIS
        Full path of a file or folder; a relative path is relative to the tool folder.
    .DESCRIPTION
        Invalid characters (often a line break pasted with the path) are reported with their
        position and Unicode code instead of being removed silently.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Path, [string]$Name = 'Path', [Parameter(Mandatory)][string]$Root)
    $invalid = [IO.Path]::GetInvalidPathChars(); $count = 0; $positions = @()
    for ($i = 0; $i -lt $Path.Length; $i++) {
        if ([Array]::IndexOf($invalid, $Path[$i]) -ge 0) {
            $count++
            if ($positions.Count -lt 8) { $positions += ('{0}:U+{1:X4}' -f $i, [int][char]$Path[$i]) }
        }
    }
    if ($count) {
        throw ('Invalid path in {0}: length={1}, invalid characters={2}, positions (0-based UTF-16)={3}, others={4}. Retype the value (a pasted line break is the usual cause).' -f $Name, $Path.Length, $count, ($positions -join ', '), ($count - $positions.Count))
    }
    if ([IO.Path]::IsPathRooted($Path)) { return [IO.Path]::GetFullPath($Path) }
    return [IO.Path]::GetFullPath((Join-Path $Root $Path))
}

function Add-PraNativeImport {
    <# One kernel32 import, emitted with Reflection.Emit: DllImport with SetLastError = true (the Win32 error is kept for Marshal.GetLastWin32Error / Get-PraWin32ErrorText). #>
    param([Parameter(Mandatory)][Reflection.Emit.TypeBuilder]$Type, [Parameter(Mandatory)][string]$Name, [string]$EntryPoint = '', [Parameter(Mandatory)][Type]$Return, [Parameter(Mandatory)][Type[]]$Parameters)
    if (-not $EntryPoint) { $EntryPoint = $Name }
    $method = $Type.DefineMethod($Name, 'Public,Static,PinvokeImpl,HideBySig', $Return, $Parameters)
    $method.SetImplementationFlags([Reflection.MethodImplAttributes]::PreserveSig)
    $import = [Runtime.InteropServices.DllImportAttribute]
    $attribute = New-Object Reflection.Emit.CustomAttributeBuilder($import.GetConstructor([Type[]]@([string])), [object[]]@('kernel32.dll'),
        [Reflection.FieldInfo[]]@($import.GetField('EntryPoint'), $import.GetField('CharSet'), $import.GetField('SetLastError')),
        [object[]]@($EntryPoint, [Runtime.InteropServices.CharSet]::Unicode, $true))
    $method.SetCustomAttribute($attribute)
}

function Get-PraWin32ErrorText {
    <# '<code>: <system message>' for a Win32 error code (Marshal.GetLastWin32Error after a native call). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][int]$Code)
    return ('{0}: {1}' -f $Code, (New-Object ComponentModel.Win32Exception($Code)).Message)
}

function Get-PraNativePathApi {
    <# Two kernel32 calls (open a handle, read its final path) bound in memory with Reflection.Emit (static AssemblyBuilder.DefineDynamicAssembly, one-argument DefineDynamicModule and CreateType: the same calls in every PowerShell edition): no compiler, temporary file, DLL or cache. #>
    if ($script:PraNativePath) { return $script:PraNativePath }
    $assembly = [Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly((New-Object Reflection.AssemblyName 'PraNativePath'), [Reflection.Emit.AssemblyBuilderAccess]::Run)
    $type = $assembly.DefineDynamicModule('PraNativePath').DefineType('Api', 'Public,Class,Sealed,Abstract')
    Add-PraNativeImport -Type $type -Name 'CreateFileW' -Return ([Microsoft.Win32.SafeHandles.SafeFileHandle]) -Parameters ([Type[]]@([string], [uint32], [uint32], [IntPtr], [uint32], [uint32], [IntPtr]))
    Add-PraNativeImport -Type $type -Name 'GetFinalPathNameByHandleW' -Return ([uint32]) -Parameters ([Type[]]@([Microsoft.Win32.SafeHandles.SafeFileHandle], [Text.StringBuilder], [uint32], [uint32]))
    $script:PraNativePath = $type.CreateType()
    return $script:PraNativePath
}

function Get-PraNativeProcessApi {
    <#
    CreateProcessW and its structures, bound in memory with Reflection.Emit exactly like Get-PraNativePathApi (no compiler, temporary file, DLL or cache). Used by the
    window to start the engine child with its own console while its three standard streams stay redirected. Every import keeps the Win32 error (SetLastError = true).
    Returns a table: Api (the static class), StartupInfo (STARTUPINFOW), StartupInfoEx (STARTUPINFOEXW: StartupInfo + lpAttributeList),
    ProcessInformation. Api methods: CreateProcessW (STARTUPINFOW), CreateProcessEx (the same native CreateProcessW with a STARTUPINFOEXW, for a handle list),
    InitializeProcThreadAttributeList, UpdateProcThreadAttribute, DeleteProcThreadAttributeList, GetExitCodeProcess, CloseHandle.
    #>
    if ($script:PraNativeProcess) { return $script:PraNativeProcess }
    $assembly = [Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly((New-Object Reflection.AssemblyName 'PraNativeProcess'), [Reflection.Emit.AssemblyBuilderAccess]::Run)
    $module = $assembly.DefineDynamicModule('PraNativeProcess')
    $startup = $module.DefineType('PraStartupInfo', 'Public,SequentialLayout,Sealed', [ValueType])
    foreach ($field in @(@('cb', [uint32]), @('lpReserved', [IntPtr]), @('lpDesktop', [IntPtr]), @('lpTitle', [IntPtr]), @('dwX', [uint32]), @('dwY', [uint32]),
            @('dwXSize', [uint32]), @('dwYSize', [uint32]), @('dwXCountChars', [uint32]), @('dwYCountChars', [uint32]), @('dwFillAttribute', [uint32]),
            @('dwFlags', [uint32]), @('wShowWindow', [uint16]), @('cbReserved2', [uint16]), @('lpReserved2', [IntPtr]),
            @('hStdInput', [IntPtr]), @('hStdOutput', [IntPtr]), @('hStdError', [IntPtr]))) { [void]$startup.DefineField($field[0], $field[1], 'Public') }
    $startupType = $startup.CreateType()
    $startupEx = $module.DefineType('PraStartupInfoEx', 'Public,SequentialLayout,Sealed', [ValueType])
    [void]$startupEx.DefineField('StartupInfo', $startupType, 'Public'); [void]$startupEx.DefineField('lpAttributeList', [IntPtr], 'Public')
    $startupExType = $startupEx.CreateType()
    $information = $module.DefineType('PraProcessInformation', 'Public,SequentialLayout,Sealed', [ValueType])
    foreach ($field in @(@('hProcess', [IntPtr]), @('hThread', [IntPtr]), @('dwProcessId', [uint32]), @('dwThreadId', [uint32]))) { [void]$information.DefineField($field[0], $field[1], 'Public') }
    $informationType = $information.CreateType()
    $type = $module.DefineType('Api', 'Public,Class,Sealed,Abstract')
    $createParameters = @([string], [Text.StringBuilder], [IntPtr], [IntPtr], [bool], [uint32], [IntPtr], [string])
    Add-PraNativeImport -Type $type -Name 'CreateProcessW' -Return ([bool]) -Parameters ([Type[]]($createParameters + @($startupType.MakeByRefType(), $informationType.MakeByRefType())))
    Add-PraNativeImport -Type $type -Name 'CreateProcessEx' -EntryPoint 'CreateProcessW' -Return ([bool]) -Parameters ([Type[]]($createParameters + @($startupExType.MakeByRefType(), $informationType.MakeByRefType())))
    Add-PraNativeImport -Type $type -Name 'InitializeProcThreadAttributeList' -Return ([bool]) -Parameters ([Type[]]@([IntPtr], [int], [int], [IntPtr].MakeByRefType()))
    Add-PraNativeImport -Type $type -Name 'UpdateProcThreadAttribute' -Return ([bool]) -Parameters ([Type[]]@([IntPtr], [uint32], [IntPtr], [IntPtr], [IntPtr], [IntPtr], [IntPtr]))
    Add-PraNativeImport -Type $type -Name 'DeleteProcThreadAttributeList' -Return ([void]) -Parameters ([Type[]]@([IntPtr]))
    Add-PraNativeImport -Type $type -Name 'GetExitCodeProcess' -Return ([bool]) -Parameters ([Type[]]@([IntPtr], [uint32].MakeByRefType()))
    Add-PraNativeImport -Type $type -Name 'CloseHandle' -Return ([bool]) -Parameters ([Type[]]@([IntPtr]))
    $script:PraNativeProcess = @{ Api = $type.CreateType(); StartupInfo = $startupType; StartupInfoEx = $startupExType; ProcessInformation = $informationType }
    return $script:PraNativeProcess
}

function Write-PraConsoleNotice {
    <# Writes one line to the screen of the console of this process (CONOUT$) even when the standard streams are redirected, as in the window's engine child, whose own console would otherwise stay blank. A process without a console writes nothing. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Text)
    try {
        $stream = [IO.File]::Open('CONOUT$', [IO.FileMode]::Open, [IO.FileAccess]::Write, [IO.FileShare]::ReadWrite)
        try {
            $bytes = [Text.Encoding]::UTF8.GetBytes($Text + "`r`n")
            $stream.Write($bytes, 0, $bytes.Length); $stream.Flush()
        } finally { $stream.Dispose() }
    } catch { Write-Verbose ('No console to write to: ' + $_.Exception.Message) }
}

function Read-PraCsvText {
    <#
    .SYNOPSIS
        Text of a CSV file written by a person: a byte order mark (UTF-8, UTF-16) is honoured, a BOM-less file is read as strict
        UTF-8, and a file that is not valid UTF-8 (Excel "CSV", Notepad "ANSI") is read with the system ANSI code page.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { return [Text.Encoding]::UTF8.GetString($bytes, 3, $bytes.Length - 3) }
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) { return [Text.Encoding]::Unicode.GetString($bytes, 2, $bytes.Length - 2) }
    if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) { return [Text.Encoding]::BigEndianUnicode.GetString($bytes, 2, $bytes.Length - 2) }
    try { return (New-Object Text.UTF8Encoding($false, $true)).GetString($bytes) }
    catch [Text.DecoderFallbackException] {
        try { $ansi = [Text.Encoding]::GetEncoding([Globalization.CultureInfo]::CurrentCulture.TextInfo.ANSICodePage) }
        catch { $ansi = [Text.Encoding]::GetEncoding(1252) }
        return $ansi.GetString($bytes)
    }
}

function Get-PraPhysicalPath {
    <#
    .SYNOPSIS
        Physical location of a path as the filesystem resolves it (junctions, symbolic links, SUBST and mapped drives,
        8.3 names, \\?\ prefixes), even when its last folders do not exist yet.
    .DESCRIPTION
        The deepest existing ancestor is opened and its final path read from the handle; the missing folders are
        appended unchanged. Anything that cannot be resolved throws: a path is never assumed to be elsewhere.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $full = [IO.Path]::GetFullPath($Path)
    if ($full -match '^\\\\[?.]\\') {
        if (@($full.Split('\') | Select-Object -Skip 3 | Where-Object { [string]::Equals($_, '.', [StringComparison]::Ordinal) -or [string]::Equals($_, '..', [StringComparison]::Ordinal) }).Count) { throw "Path $Path uses a device namespace with relative segments; it cannot be resolved safely." }
    }
    $existing = $full.TrimEnd('\')
    if ($existing -match '^[A-Za-z]:\z' -or $existing -match '^\\\\[?.]\\[A-Za-z]:\z') { $existing += '\' }
    $missing = New-Object Collections.Generic.List[string]
    while (-not ([IO.Directory]::Exists($existing) -or [IO.File]::Exists($existing))) {
        $parent = [IO.Path]::GetDirectoryName($existing)
        if (-not $parent) { throw "Path $Path cannot be resolved: neither it nor any parent exists, so its physical location is unknown." }
        $missing.Insert(0, [IO.Path]::GetFileName($existing))
        $existing = $parent
    }
    $native = if ($existing -match '^\\\\[?.]\\') { $existing }
              elseif ($existing.StartsWith('\\', [StringComparison]::Ordinal)) { '\\?\UNC\' + $existing.Substring(2) }
              else { '\\?\' + $existing }
    $api = Get-PraNativePathApi
    $handle = $api::CreateFileW($native, [uint32]0, [uint32]7, [IntPtr]::Zero, [uint32]3, [uint32]0x02000000, [IntPtr]::Zero)
    try {
        if ($handle.IsInvalid) { throw "Path $Path cannot be resolved: the filesystem refused to open $existing." }
        $buffer = New-Object Text.StringBuilder 1024
        $length = $api::GetFinalPathNameByHandleW($handle, $buffer, [uint32]$buffer.Capacity, [uint32]0)
        if ($length -gt $buffer.Capacity) {
            $buffer = New-Object Text.StringBuilder ([int]$length + 1)
            $length = $api::GetFinalPathNameByHandleW($handle, $buffer, [uint32]$buffer.Capacity, [uint32]0)
        }
        if ($length -eq 0 -or $length -gt $buffer.Capacity) { throw "Path $Path cannot be resolved: the final path of $existing is unavailable." }
        $physical = $buffer.ToString()
    }
    finally { if ($handle) { $handle.Dispose() } }
    if ($physical.StartsWith('\\?\UNC\', [StringComparison]::OrdinalIgnoreCase)) { $physical = '\\' + $physical.Substring(8) }
    elseif ($physical -match '^\\\\\?\\[A-Za-z]:\\') { $physical = $physical.Substring(4) }
    elseif ($physical.StartsWith('\\?\', [StringComparison]::Ordinal)) { throw "Path $Path cannot be resolved to a drive or share path ($physical); refusing the ambiguous namespace." }
    foreach ($name in $missing) { $physical = $physical.TrimEnd('\') + '\' + $name }
    return $physical
}

function Get-PraReparseTag {
    <# The tag of the reparse point at Path ($null when it is not one), read with FindFirstFileW (dwReserved0): the item is not opened, so a cloud placeholder is not downloaded. #>
    [CmdletBinding()]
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
        return [long]([long][Runtime.InteropServices.Marshal]::ReadInt32($data, 36) -band 0xFFFFFFFFL)
    }
    finally { [Runtime.InteropServices.Marshal]::FreeHGlobal($data) }
}

function Get-PraRefusedReparseTag {
    <# $null when the item is not a reparse point or its tag is accepted (OneDrive cloud files, data deduplication, WOF: they do not redirect); otherwise the refused tag as eight hexadecimal digits, or UNREADABLE. The rule of the integrity check of the package. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Item)
    if (-not ($Item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { return $null }
    try { $tag = [long](Get-PraReparseTag -Path $Item.FullName) } catch { return 'UNREADABLE' }
    if (-not ($tag -band 0x20000000L) -and ((($tag -band 0xFFFF0FFFL) -eq 0x9000001AL) -or $tag -eq 0x80000013L -or $tag -eq 0x80000017L)) { return $null }
    return $tag.ToString('X8')
}

function Assert-PraOutputFolder {
    <#
    .SYNOPSIS
        Refuses an output folder inside the authenticated package other than its own canonical folder.
    .DESCRIPTION
        The package integrity check treats every file of the package as stable except the generated root
        folders Backups, logs and reports (exact case). A backup, log or report folder anywhere else inside
        the package would make the next start fail, so it is refused here, before any file is created. The
        test uses the physical location of the package and of the folder (Get-PraPhysicalPath), so a \\?\ prefix,
        an 8.3 name, a junction, SUBST or a legacy alias such as 'Documents and Settings' cannot hide the package;
        a path that cannot be resolved is refused. The returned path is the one to use: the physical path when
        it is inside the package, otherwise the configured folder unchanged.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][string]$Canonical, [Parameter(Mandatory)][string]$Root)
    $rootFull = [IO.Path]::GetFullPath($Root).TrimEnd('\')
    $full = [IO.Path]::GetFullPath($Path)
    if ($full.Length -gt [IO.Path]::GetPathRoot($full).Length) { $full = $full.TrimEnd('\') }
    $lexical = [string]::Equals($full, $rootFull, [StringComparison]::OrdinalIgnoreCase) -or $full.StartsWith($rootFull + '\', [StringComparison]::OrdinalIgnoreCase)
    if ($lexical) {
        $relative = $full.Substring($rootFull.Length).TrimStart('\')
        $first = if ($relative) { $relative.Split('\')[0] } else { '' }
        if (-not [string]::Equals($first, $Canonical, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Configuration: $Name ($full) is inside the signed package and is not the $Canonical folder. Use '.\$Canonical' (a sub-folder of it is accepted) or a folder outside the package; any other folder inside the package would break package integrity."
        }
        $current = $rootFull
        foreach ($segment in $relative.Split('\')) {
            $current = $current + '\' + $segment
            if (-not (Test-Path -LiteralPath $current)) { break }
            $refusedTag = Get-PraRefusedReparseTag (Get-Item -LiteralPath $current -Force)
            if ($refusedTag) {
                throw "Configuration: $Name goes through a reparse point inside the package ($current, tag 0x$refusedTag); the integrity check refuses it."
            }
        }
    }
    try {
        $physicalRoot = (Get-PraPhysicalPath $rootFull).TrimEnd('\')
        $physical = (Get-PraPhysicalPath $full).TrimEnd('\')
    }
    catch { throw "Configuration: $Name ($full) cannot be checked against the signed package, so it is refused: $($_.Exception.Message)" }
    $inside = [string]::Equals($physical, $physicalRoot, [StringComparison]::OrdinalIgnoreCase) -or $physical.StartsWith($physicalRoot + '\', [StringComparison]::OrdinalIgnoreCase)
    if (-not $inside) {
        if ($lexical) { throw "Configuration: $Name ($full) is inside the signed package but resolves outside it ($physical); the location is ambiguous and is refused." }
        return $full
    }
    $relative = $physical.Substring($physicalRoot.Length).TrimStart('\')
    $first = if ($relative) { $relative.Split('\')[0] } else { '' }
    # A folder that does not exist yet is created with the canonical spelling, whatever case the configuration wrote.
    if ($first -and [string]::Equals($first, $Canonical, [StringComparison]::OrdinalIgnoreCase) -and -not [string]::Equals($first, $Canonical, [StringComparison]::Ordinal) -and
        -not (Test-Path -LiteralPath ($physicalRoot + '\' + $first))) {
        $physical = $physicalRoot + '\' + $Canonical + $relative.Substring($first.Length)
        $relative = $physical.Substring($physicalRoot.Length).TrimStart('\')
        $first = $Canonical
    }
    if (-not [string]::Equals($first, $Canonical, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Configuration: $Name ($full) resolves to $physical, inside the signed package, and is not the $Canonical folder. Use '.\$Canonical' (a sub-folder of it is accepted) or a folder outside the package; any other folder inside the package would break package integrity."
    }
    $current = $physicalRoot
    foreach ($segment in $relative.Split('\')) {
        $current = $current + '\' + $segment
        if (-not (Test-Path -LiteralPath $current)) { break }
        $refusedTag = Get-PraRefusedReparseTag (Get-Item -LiteralPath $current -Force)
        if ($refusedTag) {
            throw "Configuration: $Name goes through a reparse point inside the package ($current, tag 0x$refusedTag); the integrity check refuses it."
        }
    }
    return $physical
}
function New-PraPrivateDirectorySecurity {
    <#
    .SYNOPSIS
        ACL of every folder that can hold AD values or run evidence: full control for the current account, SYSTEM and
        Administrators only, no inherited permission. Shared by the backups, logs and reports folders.
    #>
    [CmdletBinding()]
    [OutputType([Security.AccessControl.DirectorySecurity])]
    param()
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($identity)
    foreach ($sid in @($identity.Value, 'S-1-5-18', 'S-1-5-32-544') | Get-PraOrdinalUnique -IgnoreCase) {
        $rule = New-Object Security.AccessControl.FileSystemAccessRule(
            (New-Object Security.Principal.SecurityIdentifier($sid)),
            [Security.AccessControl.FileSystemRights]::FullControl,
            ([Security.AccessControl.InheritanceFlags]'ContainerInherit,ObjectInherit'),
            [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)
        [void]$acl.AddAccessRule($rule)
    }
    return $acl
}

function Initialize-PraPrivateFolder {
    <#
    .SYNOPSIS
        Makes sure a log or report folder exists. A missing folder is created WITH the private ACL of the backups (no
        window where files inherit broader rights); an existing folder is left exactly as the administrator set it.
    .DESCRIPTION
        Not subject to -WhatIf / -Confirm: the audit trail of a Preview must be written too.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    if (Test-Path -LiteralPath $Path -PathType Container) { return }
    if (Test-Path -LiteralPath $Path) { throw "A file exists where the folder is expected: $Path" }
    # Missing parent folders are created with NORMAL inheritance (the administrator's choice); only the leaf gets the private ACL,
    # in one step (no moment where files inherit broader rights).
    $info = $null
    try {
        $parent = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($Path))
        if ($parent) { [void][IO.Directory]::CreateDirectory($parent) }
        $info = New-Object IO.DirectoryInfo $Path
        [IO.FileSystemAclExtensions]::Create($info, (New-PraPrivateDirectorySecurity))
    }
    catch { throw ('The folder {0} cannot be created: {1}' -f $Path, $(if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message })) }
    if (-not ([IO.FileSystemAclExtensions]::GetAccessControl($info)).AreAccessRulesProtected) { throw "Folder ACL is not protected: $Path" }
}

function Merge-PraConfiguration {
    <# Adds the missing keys from the defaults and checks the type of every known key. #>
    param([hashtable]$Values, [hashtable]$Defaults, [string]$Prefix = '')
    foreach ($key in $Defaults.Keys) {
        if (-not $Values.ContainsKey($key)) { $Values[$key] = $Defaults[$key]; continue }
        $value = $Values[$key]; $default = $Defaults[$key]
        if ($default -is [hashtable]) {
            if ($value -isnot [hashtable]) { throw "Configuration: $Prefix$key must be a section @{ ... }." }
            Merge-PraConfiguration $value $default "$Prefix$key."
        }
        elseif ($default -is [bool] -and $value -isnot [bool]) { throw "Configuration: $Prefix$key must be `$true or `$false." }
        elseif ($default -is [string] -and $value -isnot [string]) { throw "Configuration: $Prefix$key must be text between quotes." }
        elseif ($default -is [int] -and $value -isnot [int]) { throw "Configuration: $Prefix$key must be a whole number." }
        elseif ($default -is [array] -and $value -isnot [array]) { throw "Configuration: $Prefix$key must be a list @( ... )." }
    }
    foreach ($key in @($Values.Keys)) {
        if (-not $Defaults.ContainsKey($key)) { throw "Configuration: unknown setting $Prefix$key (check the spelling, see the guide chapter 6)." }
    }
}

function Get-PraDefaultConfiguration {
    <#
    Default values of every setting (the reference list of the valid keys). They are the same values as the shipped
    config\PraRemoteMailbox.config.psd1 (checked by the tests): a key left out of a configuration behaves as the
    shipped file says, not differently.
    #>
    return @{
        Environment = 'PROD'
        DomainController = ''
        Scope = @{ Mode='OU'; SearchBase=''; GroupDN=''; CsvPath=''; IncludeShared=$true; IncludeRoom=$false; IncludeEquip=$false; ExcludeSamAccountNames=@() }
        Remote = @{ RecipientType=1; HandleArchives=$true; ClearMailboxGuid=$true }
        Routing = @{ AutoDetect=$true; RoutingDomain='' }
        Licensing = @{ Enabled=$true; GroupDN='' }
        SharedMailbox = @{
            Enabled=$true; RemoteRecipientType=97; PermissionSource='AD'; CsvPath=''; CustomAttribute='extensionAttribute1'
            CaptureSendOnBehalf=$true; GrantFullAccess=$true; GrantSendAs=$true; GrantSendOnBehalf=$true; AutoMapping=$true
            KeepCloudSharedOnRecover=$false; DeferOnPremRestore=$false; ExcludeTrusteeSamAccountNames=@()
        }
        Directory = @{ ForceReplication=$false; ReplicationTargets=@(); ReplicationVerifyAttempts=6; ReplicationVerifyDelaySeconds=10 }
        EntraConnect = @{ Sync=$true; Server=''; PolicyType='Delta'; TimeoutMinutes=15 }
        Cloud = @{
            TenantId=''; Organization=''; AppId=''; CertificateThumbprint=''; UserPrincipalName=''
            CheckMailbox=$true; CheckLicense=$true; MailboxCheckVia='Exo'; RequiredSkuPartNumber=''
            IdentityCheck='Anchor'; RetryBudgetObjectSeconds=180; RetryBudgetRunMinutes=30
        }
        Exo = @{ MinModuleVersion='3.10.1'; UseSubprocess=$false; ChildStart='Auto'; DisableWAM=$false; GrantVerifyAttempts=13; GrantVerifyDelaySeconds=10 }
        Polling = @{ IntervalMinutes=1; TimeoutMinutes=60 }
        Retention = @{ Enabled=$true; PolicyName='PRA-Converted-Retention'; PolicyGuid=''; UseComplianceSession=$false; CheckBeforeRecover=$true; ProofMaxAgeHours=24; RequireLiveCheck=$false; Tag=@{ Enabled=$true; Attribute='extensionAttribute1'; Value='Converted' } }
        Execution = @{ Phase='Both' }
        Storage = @{ BackupFolder='.\Backups'; ForbiddenBackupRoots=@(); Protect='Off'; CertificateThumbprint=''; KeyFile='' }
        Logging = @{ Folder='.\logs'; WindowsEvents='Auto'; JournalChain=$false; RequireJournalChain=$false; TimestampOffset=$false }
        Report = @{ Enabled=$true; Folder='.\reports' }
        Security = @{ RequireProtectedFolders=$false; AcceptedWriterSids=@(); AcceptedModuleFileHashes=@() }
        Transfer = @{ RequireLocalOriginal=$false; RequireConfigMatch=$false; RequireSameDomain=$false; Authenticate=$false; RequireAuthentication=$false; KeyFile='' }
        Console = @{ NetworkProbes='Auto' }
        Cleanup = @{ OlderThanDays=90 }
    }
}

function Get-PraTargetOverride {
    <# Run-specific targeting; the original data file is never rewritten. #>
    [CmdletBinding()]
    param([string]$SearchBase = '', [string]$CsvPath = '', [string]$Identity = '', [string]$Group = '')
    foreach ($value in @($SearchBase,$CsvPath,$Group)) {
        if ($value -match '[\x00-\x1f]' -or ($value -and [string]::IsNullOrWhiteSpace($value))) { throw 'Target OU/CSV/group contains an empty value or a control character.' }
    }
    if (@(@($SearchBase, $CsvPath, $Group) | Where-Object { $_ }).Count -gt 1) { throw 'Choose one source: -SearchBase (OU), -CsvPath or -Group, not several.' }
    if ($Identity -and ($SearchBase -or $CsvPath -or $Group)) { throw 'Identity cannot be combined with a selected OU, CSV or group.' }
    if ($SearchBase) { return @{ Mode='OU'; SearchBase=$SearchBase.Trim(); CsvPath=''; GroupDN='' } }
    if ($CsvPath) { return @{ Mode='Csv'; CsvPath=$CsvPath.Trim(); SearchBase=''; GroupDN='' } }
    if ($Group) { return @{ Mode='Group'; GroupDN=$Group.Trim(); SearchBase=''; CsvPath='' } }
    return @{}
}

function Read-PraTargetCsv {
    <# Same local validation in the window and the engine; directory eligibility is checked later. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $text = Read-PraCsvText -Path $Path
    if ([string]::IsNullOrWhiteSpace($text)) { throw "The target CSV file is empty: $Path" }
    $header = ($text -split '\r?\n',2)[0]
    $delimiter = if ($header -match '(?i)(^|,)\s*"?Identity"?\s*(,|$)') { ',' }
        elseif ($header -match '(?i)(^|;)\s*"?Identity"?\s*(;|$)') { ';' }
        else { throw 'The target CSV requires an Identity column (UPN, sAMAccountName, DN or GUID).' }
    $rows = @(ConvertFrom-Csv -InputObject $text -Delimiter $delimiter -ErrorAction Stop)
    if (-not $rows.Count) { throw "The target CSV file has no objects: $Path" }
    foreach ($row in $rows) {
        $identity = [string](Get-PraValue $row 'Identity' '')
        if ([string]::IsNullOrWhiteSpace($identity) -or $identity -match '[\x00-\x1f]') { throw 'A line of the target CSV file has no valid Identity: batch refused.' }
        [pscustomobject]@{ Identity=$identity.Trim() }
    }
}

function Test-PraScopeConfiguration {
    <#
    .SYNOPSIS
        Checks that the configuration says which mailboxes a CONVERSION takes (Scope.Mode with its SearchBase, GroupDN or CsvPath), and says plainly what to fill in when it does not.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Config)
    $scope = $Config.Scope
    $how = 'Fill it in the configuration file, or give -Identity (one account), -CsvPath (a CSV file with an Identity column), -SearchBase (an OU) or -Group (an AD group) for this run' + $(if (Test-PraOrdinalIgnoreCaseEqual $scope.Mode 'Auto') { '.' } else { ', or set Scope.Mode = Auto to take every mailbox of the domain.' })
    if ((Test-PraOrdinalIgnoreCaseEqual $scope.Mode 'OU') -and -not $scope.SearchBase) { throw ('Configuration: Scope.Mode = OU requires Scope.SearchBase: no OU is set, so the tool does not know which mailboxes to convert. ' + $how) }
    if ((Test-PraOrdinalIgnoreCaseEqual $scope.Mode 'Group') -and -not $scope.GroupDN) { throw ('Configuration: Scope.Mode = Group requires Scope.GroupDN: no group is set, so the tool does not know which mailboxes to convert. ' + $how) }
    if ((Test-PraOrdinalIgnoreCaseEqual $scope.Mode 'Csv') -and -not $scope.CsvPath) { throw ('Configuration: Scope.Mode = Csv requires Scope.CsvPath: no CSV file is set, so the tool does not know which mailboxes to convert. ' + $how) }
}

function Get-PraConfigurationValueError {
    <# The refusal of a configuration value that is not one of the accepted words: the key, the accepted words, the value found and the file. #>
    param([string]$File, [string]$Key, [string]$Accepted, [AllowNull()][object]$Value)
    $shown = if ($null -eq $Value -or [string]::IsNullOrWhiteSpace([string]$Value)) { 'empty' } else { "'$Value'" }
    return ('Configuration: {0} must be {1}: the value is {2} in {3}.' -f $Key, $Accepted, $shown, $File)
}

function Import-PraConfiguration {
    <#
    .SYNOPSIS
        Reads the configuration file, adds the default values, checks every value and resolves the paths.
    .PARAMETER Path
        The .psd1 configuration file.
    .PARAMETER Root
        Tool folder: relative paths in the file are relative to it.
    .OUTPUTS
        Hashtable. Paths (Storage.BackupFolder, Logging.Folder, Report.Folder, Scope.CsvPath,
        SharedMailbox.CsvPath, Storage.ForbiddenBackupRoots) are returned as full paths.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Root, [hashtable]$ScopeOverride = @{}, [switch]$DeferScopeCheck)
    $file = Resolve-PraPath $Path 'ConfigPath' $Root
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { throw "Configuration file not found: $file" }
    $config = Import-PowerShellDataFile -LiteralPath $file -ErrorAction Stop
    Merge-PraConfiguration $config (Get-PraDefaultConfiguration)
    foreach ($key in $ScopeOverride.Keys) {
        $overrideKey = Resolve-PraOfficialValue $key @('Mode','SearchBase','CsvPath','GroupDN')
        if ($null -eq $overrideKey -or $ScopeOverride[$key] -isnot [string]) { throw 'Unsupported target scope override.' }
        $config.Scope[$overrideKey] = $ScopeOverride[$key]
    }

    if ($config.Environment -notmatch '^[A-Za-z0-9_.-]{1,64}\z') { throw 'Configuration: Environment must be 1 to 64 letters, digits, dot, dash or underscore (it is used in file names).' }
    if ($config.DomainController -and $config.DomainController -notmatch '^[A-Za-z0-9.-]+\z') { throw 'Configuration: DomainController must be a host name.' }
    $scope = $config.Scope
    $badValue = $scope.Mode
    $scope.Mode = Resolve-PraOfficialValue $scope.Mode @('Auto','OU','Group','Csv')
    if ($null -eq $scope.Mode) { throw (Get-PraConfigurationValueError $file 'Scope.Mode' 'Auto, OU, Group or Csv' $badValue) }
    # The mailboxes to convert are only needed by a conversion (Convert, phase AD or Both): the entry script checks them then (Test-PraScopeConfiguration). A Check, a cloud
    # phase, a Recover or a Finalize on a server without that setting must not fail on it; -DeferScopeCheck leaves the check to the caller.
    if (-not $DeferScopeCheck) { Test-PraScopeConfiguration -Config $config }
    if ((-not (Test-PraOrdinalIn ($config.Remote.RecipientType) @(1,3) -IgnoreCase))) { throw 'Configuration: Remote.RecipientType must be 1 (provision a mailbox) or 3 (mailbox + archive).' }
    if ($config.Routing.RoutingDomain -and $config.Routing.RoutingDomain -notmatch '^[A-Za-z0-9.-]+\.[A-Za-z]{2,}\z') { throw 'Configuration: Routing.RoutingDomain must be a domain name (tenant.mail.onmicrosoft.com).' }
    if ($config.Licensing.Enabled -and -not $config.Licensing.GroupDN) { throw 'Configuration: Licensing.Enabled requires Licensing.GroupDN.' }
    $shared = $config.SharedMailbox
    if ((-not (Test-PraOrdinalIn $shared.RemoteRecipientType @(97,99,100,102) -IgnoreCase))) { throw 'Configuration: SharedMailbox.RemoteRecipientType must be 97 or 99 (100/102 are accepted only to read old backups).' }
    $badValue = $shared.PermissionSource
    $shared.PermissionSource = Resolve-PraOfficialValue $shared.PermissionSource @('AD','Csv','CustomAttribute','None')
    if ($null -eq $shared.PermissionSource) { throw (Get-PraConfigurationValueError $file 'SharedMailbox.PermissionSource' 'AD, Csv, CustomAttribute or None' $badValue) }
    if ((Test-PraOrdinalIgnoreCaseEqual $shared.PermissionSource 'Csv') -and -not $shared.CsvPath) { throw 'Configuration: SharedMailbox.PermissionSource = Csv requires SharedMailbox.CsvPath.' }
    if ($shared.CustomAttribute -notmatch '^extensionAttribute([1-9]|1[0-5])\z') { throw 'Configuration: SharedMailbox.CustomAttribute must be extensionAttribute1 to extensionAttribute15.' }
    $replication = $config.Directory
    if ($replication.ReplicationVerifyAttempts -lt 1 -or $replication.ReplicationVerifyAttempts -gt 30 -or $replication.ReplicationVerifyDelaySeconds -lt 1 -or $replication.ReplicationVerifyDelaySeconds -gt 60) {
        throw 'Configuration: Directory.ReplicationVerifyAttempts must be 1..30 and Directory.ReplicationVerifyDelaySeconds 1..60.'
    }
    foreach ($replicationTarget in @($replication.ReplicationTargets)) {
        if ([string]$replicationTarget -notmatch '^[A-Za-z0-9.-]+\z') { throw 'Configuration: Directory.ReplicationTargets must be a list of domain controller host names.' }
    }
    $sync = $config.EntraConnect
    $badValue = $sync.PolicyType
    $sync.PolicyType = Resolve-PraOfficialValue $sync.PolicyType @('Delta','Initial')
    if ($null -eq $sync.PolicyType) { throw (Get-PraConfigurationValueError $file 'EntraConnect.PolicyType' 'Delta or Initial' $badValue) }
    if ($sync.TimeoutMinutes -lt 1 -or $sync.TimeoutMinutes -gt 240) { throw 'Configuration: EntraConnect.TimeoutMinutes must be between 1 and 240.' }
    if ($sync.Server -and $sync.Server -notmatch '^[A-Za-z0-9.-]+\z') { throw 'Configuration: EntraConnect.Server must be a host name (empty = this server).' }
    $cloud = $config.Cloud
    $badValue = $cloud.MailboxCheckVia
    $cloud.MailboxCheckVia = Resolve-PraOfficialValue $cloud.MailboxCheckVia @('Graph','Exo')
    if ($null -eq $cloud.MailboxCheckVia) { throw (Get-PraConfigurationValueError $file 'Cloud.MailboxCheckVia' 'Exo or Graph' $badValue) }
    $badValue = $cloud.IdentityCheck
    $cloud.IdentityCheck = Resolve-PraOfficialValue $cloud.IdentityCheck @('Anchor','Off')
    if ($null -eq $cloud.IdentityCheck) { throw (Get-PraConfigurationValueError $file 'Cloud.IdentityCheck' 'Anchor or Off' $badValue) }
    if ($cloud.RetryBudgetObjectSeconds -lt 0 -or $cloud.RetryBudgetObjectSeconds -gt 3600 -or $cloud.RetryBudgetRunMinutes -lt 0 -or $cloud.RetryBudgetRunMinutes -gt 720) {
        throw 'Configuration: Cloud.RetryBudgetObjectSeconds must be 0..3600 and Cloud.RetryBudgetRunMinutes 0..720 (0 = no retry).'
    }
    if ([bool]$cloud.AppId -ne [bool]$cloud.CertificateThumbprint) { throw 'Configuration: Cloud.AppId and Cloud.CertificateThumbprint go together (both set = certificate sign-in, both empty = interactive sign-in).' }
    if ($cloud.AppId) {
        # Certificate (app-only) sign-in cannot work without the tenant: refuse it at load, not in the middle of a run.
        if (-not $cloud.Organization) { throw 'Configuration: Cloud.AppId (certificate sign-in) requires Cloud.Organization, the initial domain of the tenant (tenant.onmicrosoft.com).' }
        $tenantGuid = [guid]::Empty
        if (-not [guid]::TryParse([string]$cloud.TenantId, [ref]$tenantGuid) -or $tenantGuid -eq [guid]::Empty) { throw 'Configuration: Cloud.AppId (certificate sign-in) requires Cloud.TenantId, the GUID of the tenant.' }
    }
    $exo = $config.Exo
    if ($exo.GrantVerifyAttempts -lt 1 -or $exo.GrantVerifyAttempts -gt 60 -or $exo.GrantVerifyDelaySeconds -lt 1 -or $exo.GrantVerifyDelaySeconds -gt 30) {
        throw 'Configuration: Exo.GrantVerifyAttempts must be 1..60 and Exo.GrantVerifyDelaySeconds 1..30.'
    }
    try { $null = [version]$exo.MinModuleVersion } catch { throw 'Configuration: Exo.MinModuleVersion must be a version number (3.10.1).' }
    if ($config.Polling.IntervalMinutes -lt 1 -or $config.Polling.TimeoutMinutes -lt 1) { throw 'Configuration: Polling.IntervalMinutes and Polling.TimeoutMinutes must be at least 1.' }
    $retention = $config.Retention
    if ($retention.Tag.Attribute -notmatch '^extensionAttribute([1-9]|1[0-5])\z') { throw 'Configuration: Retention.Tag.Attribute must be extensionAttribute1 to extensionAttribute15.' }
    if ($retention.Enabled -and $retention.Tag.Enabled -and -not $retention.Tag.Value) { throw 'Configuration: Retention.Tag.Value is empty.' }
    if ($retention.ProofMaxAgeHours -lt 1 -or $retention.ProofMaxAgeHours -gt 720) { throw 'Configuration: Retention.ProofMaxAgeHours must be between 1 and 720.' }
    $badValue = $config.Execution.Phase
    $config.Execution.Phase = Resolve-PraOfficialValue $config.Execution.Phase @('Both','AD','Cloud')
    if ($null -eq $config.Execution.Phase) { throw (Get-PraConfigurationValueError $file 'Execution.Phase' 'Both, AD or Cloud' $badValue) }
    $badValue = $config.Logging.WindowsEvents
    $config.Logging.WindowsEvents = Resolve-PraOfficialValue $config.Logging.WindowsEvents @('Auto','Off')
    if ($null -eq $config.Logging.WindowsEvents) { throw (Get-PraConfigurationValueError $file 'Logging.WindowsEvents' 'Auto or Off' $badValue) }
    $badValue = $exo.ChildStart
    $exo.ChildStart = Resolve-PraOfficialValue $exo.ChildStart @('Auto','Stdin','File')
    if ($null -eq $exo.ChildStart) { throw (Get-PraConfigurationValueError $file 'Exo.ChildStart' 'Auto, Stdin or File' $badValue) }
    $badValue = $config.Console.NetworkProbes
    $config.Console.NetworkProbes = Resolve-PraOfficialValue $config.Console.NetworkProbes @('Auto','Off')
    if ($null -eq $config.Console.NetworkProbes) { throw (Get-PraConfigurationValueError $file 'Console.NetworkProbes' 'Auto or Off' $badValue) }
    $badValue = $config.Storage.Protect
    $config.Storage.Protect = Resolve-PraOfficialValue $config.Storage.Protect @('Off','Certificate','Passphrase')
    if ($null -eq $config.Storage.Protect) { throw (Get-PraConfigurationValueError $file 'Storage.Protect' 'Off, Certificate or Passphrase' $badValue) }
    if ($config.Storage.CertificateThumbprint) {
        $thumbprint = ConvertTo-PraProtectionThumbprint $config.Storage.CertificateThumbprint
        if (-not $thumbprint) { throw 'Configuration: Storage.CertificateThumbprint must be the 40 hexadecimal characters of the thumbprint of a certificate (as shown by the certificate window; spaces are accepted).' }
        $config.Storage.CertificateThumbprint = $thumbprint
    }
    if ((Test-PraOrdinalEqual $config.Storage.Protect 'Certificate') -and -not $config.Storage.CertificateThumbprint) { throw 'Configuration: Storage.Protect = Certificate requires Storage.CertificateThumbprint (the certificate must be in CurrentUser\My or LocalMachine\My, with its private key).' }
    if ($config.Cleanup.OlderThanDays -lt 1 -or $config.Cleanup.OlderThanDays -gt 3650) { throw 'Configuration: Cleanup.OlderThanDays must be between 1 and 3650.' }
    $config.Security.AcceptedWriterSids = [string[]]@(foreach ($acceptedSid in @($config.Security.AcceptedWriterSids)) {
            if ($acceptedSid -isnot [string] -or $acceptedSid.Trim() -notmatch '^S-1-[0-9]{1,3}(-[0-9]{1,10})+\z') { throw 'Configuration: Security.AcceptedWriterSids must be a list of SIDs such as S-1-5-32-549 (a group name is not accepted: it would depend on the language of Windows).' }
            $acceptedSid.Trim().ToUpperInvariant()
        })
    $config.Security.AcceptedModuleFileHashes = [string[]]@(foreach ($acceptedHash in @($config.Security.AcceptedModuleFileHashes)) {
            if ($acceptedHash -isnot [string] -or $acceptedHash.Trim() -notmatch '^[0-9A-Fa-f]{64}\z') { throw 'Configuration: Security.AcceptedModuleFileHashes must be a list of SHA-256 values (64 hexadecimal characters).' }
            $acceptedHash.Trim().ToUpperInvariant()
        })
    $config['_ShapeWarnings'] = [string[]]@(Get-PraConfigurationShapeWarning -Config $config)

    $config.Storage.BackupFolder = Resolve-PraPath $config.Storage.BackupFolder 'Storage.BackupFolder' $Root
    $config.Storage.ForbiddenBackupRoots = @(foreach ($forbidden in $config.Storage.ForbiddenBackupRoots) { (Resolve-PraPath ([string]$forbidden) 'Storage.ForbiddenBackupRoots' $Root).TrimEnd('\') + '\' })
    $config.Logging.Folder = Resolve-PraPath $config.Logging.Folder 'Logging.Folder' $Root
    $config.Report.Folder = Resolve-PraPath $config.Report.Folder 'Report.Folder' $Root
    $config.Storage.BackupFolder = Assert-PraOutputFolder $config.Storage.BackupFolder 'Storage.BackupFolder' 'Backups' $Root
    $config.Logging.Folder = Assert-PraOutputFolder $config.Logging.Folder 'Logging.Folder' 'logs' $Root
    $config.Report.Folder = Assert-PraOutputFolder $config.Report.Folder 'Report.Folder' 'reports' $Root
    foreach ($section in @('Scope','SharedMailbox')) {
        if ($config[$section].CsvPath) { $config[$section].CsvPath = Resolve-PraPath $config[$section].CsvPath ($section + '.CsvPath') $Root }
    }
    if ($config.Transfer.KeyFile) { $config.Transfer.KeyFile = Resolve-PraPath $config.Transfer.KeyFile 'Transfer.KeyFile' $Root }
    if ($config.Storage.KeyFile) { $config.Storage.KeyFile = Resolve-PraPath $config.Storage.KeyFile 'Storage.KeyFile' $Root }
    $config['_Path'] = $file
    return $config
}
#endregion

#region 4. Audit ------------------------------------------------------------------------------

function Get-PraArtifactStem {
    <# Unique, file-name safe prefix of the log, transcript and report files of this run. #>
    [CmdletBinding()]
    param([hashtable]$Context)
    $id = ([string]$Context.RunId -replace '[^a-zA-Z0-9_.-]', '_')
    if ($id.Length -gt 80) { $id = $id.Substring(0, 80) }
    return ('PRA_{0}_{1}' -f $id, [guid]::NewGuid().ToString('N').Substring(0, 8))
}

function Wait-PraTranscriptFile {
    <#
    .SYNOPSIS
        Waits until the transcript file really exists and is not empty.
    .DESCRIPTION
        Windows PowerShell 5.1 can return from Start-Transcript before the file is created. The first
        console output starts it; this function waits for it (up to 5 s) instead of creating a
        replacement file. A missing or empty transcript stops the run (no audit, no processing).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$LiteralPath, [ValidateRange(1,60000)][int]$TimeoutMilliseconds = 5000)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    do {
        if (Test-Path -LiteralPath $LiteralPath -PathType Leaf -ErrorAction Stop) {
            if ((Get-Item -LiteralPath $LiteralPath -ErrorAction Stop).Length -gt 0) { return }
        }
        if ($clock.ElapsedMilliseconds -ge $TimeoutMilliseconds) { break }
        Start-Sleep -Milliseconds 50
    } while ($true)
    throw "The transcript file is missing or empty after ${TimeoutMilliseconds} ms: $LiteralPath. No audit, no processing."
}

function Initialize-PraAudit {
    <#
    .SYNOPSIS
        Creates the log file of the run and starts the PowerShell transcript. Any failure stops the run.
    .DESCRIPTION
        Both files are created in $Context.LogFolder with a unique name; an existing file is never
        overwritten and a transcript started by someone else is left untouched. When reports are
        enabled, the report folder is also checked (a probe file is created and deleted).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context)
    $Context.LogFile = ''
    $Context['AuditAttempted'] = $true
    try {
        if ($null -ne $script:TranscriptOwner) { throw 'A transcript of this module is already running.' }
        $stem = Get-PraArtifactStem $Context
        $Context['_PraArtifactStem'] = $stem
        $Context.CurrentOperation = 'Create-Log'
        Initialize-PraPrivateFolder -Path $Context.LogFolder
        $logPath = Join-Path $Context.LogFolder ($stem + '.log')
        $null = New-Item -ItemType File -Path $logPath -WhatIf:$false -Confirm:$false -ErrorAction Stop
        $Context.LogFile = $logPath
        $transcript = Join-Path $Context.LogFolder ($stem + '.transcript.txt')
        $Context.TranscriptPath = $transcript
        $Context.CurrentOperation = 'Start-Transcript'; $Context['_PraTranscriptCreated'] = $false
        # Never Stop-Transcript first and never -Append: a transcript started by someone else stays intact.
        Start-Transcript -Path $transcript -NoClobber -WhatIf:$false -Confirm:$false -ErrorAction Stop | Out-Null
        $Context.TranscriptStarted = $true; $script:TranscriptOwner = $Context
        # The first host output makes Windows PowerShell 5.1 create the file.
        Write-PraLog -Context $Context -Message ("Audit: host=$($Host.Name) PowerShell=$($PSVersionTable.PSVersion) transcript=$transcript") -Level Debug
        Write-Host ''
        $Context.CurrentOperation = 'Wait-TranscriptFile'
        Wait-PraTranscriptFile -LiteralPath $transcript
        $Context['_PraTranscriptCreated'] = $true
        $Context.CurrentOperation = 'Check-ReportFolder'
        if (-not $Context.NoReport) {
            Initialize-PraPrivateFolder -Path $Context.ReportFolder
            $probe = Join-Path $Context.ReportFolder ($stem + '.probe'); $created = $false
            try {
                $null = New-Item -ItemType File -Path $probe -WhatIf:$false -Confirm:$false -ErrorAction Stop; $created = $true
                Set-Content -LiteralPath $probe -Value 'PRA audit probe' -Encoding UTF8 -WhatIf:$false -Confirm:$false -ErrorAction Stop
            } finally { if ($created) { Remove-Item -LiteralPath $probe -WhatIf:$false -Confirm:$false -ErrorAction Stop } }
        }
        Write-PraLog $Context ('Audit started: run {0}, version {1}, account {2}, computer {3}' -f $Context.RunId, $Context.Version, [Security.Principal.WindowsIdentity]::GetCurrent().Name, $env:COMPUTERNAME) -Level Detail
    } catch {
        Write-PraLog $Context ('Audit could not start: {0}' -f $_.Exception.Message) -Level Error
        throw
    }
}
#endregion

#region 5. Results ----------------------------------------------------------------------------

function Get-PraOutcome {
    <#
    .SYNOPSIS
        Result rows (one per object + one per run error not attached to an object), counters and exit code.
    .DESCRIPTION
        Exit code: 0 = done, 1 = failed (any error), 2 = done but at least one object is Pending
        (a next step is needed, e.g. the cloud phase or Finalize).
    #>
    [CmdletBinding()]
    param([hashtable]$Context)
    $rows = New-Object 'System.Collections.Generic.List[object]'
    $errorIdentities = @{}
    # Errors of the run itself (an object that could not be read), apart from the objects found not in the expected state.
    $runErrors = 0
    # A run refused before any change (Entra Connect check, cloud modules, domain controller refusing the account) touched no object: only its error is a result row.
    $untouched = [bool](Get-PraValue $Context 'NoChangeMade' $false)
    # In an Apply whose batch exists (its backup is written), an object still Planned when the run ends is not done: it is Pending, never counted as a success or as skipped.
    $appliesChanges = (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $Context 'Mode' '')) 'Apply') -and (Test-PraOrdinalIn ([string](Get-PraValue $Context 'Action' '')) @('Convert', 'Recover', 'Finalize') -IgnoreCase) -and
        ([bool](Get-PraValue $Context 'ChangesStarted' $false) -or -not [string]::IsNullOrEmpty([string](Get-PraValue $Context 'BatchId' '')))
    foreach ($row in $(if ($untouched) { @() } else { $Context.Rows.ToArray() })) {
        $copy = [ordered]@{}
        # Same lookup as Get-PraValue (missing and $null both give $null), inlined: this loop runs 22 times per row on very large runs.
        foreach ($field in $script:RowFields) {
            $value = $null
            if ($row -is [System.Collections.IDictionary]) { foreach ($entry in $row.GetEnumerator()) { if ([string]::Equals([string]$entry.Key, $field, [StringComparison]::OrdinalIgnoreCase)) { $value = $entry.Value; break } } }
            elseif ($null -ne $row) { $property = $row.PSObject.Properties[$field]; if ($null -ne $property) { $value = $property.Value } }
            $copy[$field] = $value
        }
        $copy.PermMissing = $copy.PermMissing -join '; '
        if (-not (Test-PraOrdinalIn $copy.FinalStatus $script:FinalStatuses)) {
            $copy.Detail = 'Final status missing or invalid: {0}. {1}' -f $copy.FinalStatus, $copy.Detail; $copy.FinalStatus = 'Error'
        }
        elseif ($appliesChanges -and (Test-PraOrdinalEqual $copy.FinalStatus 'Planned')) {
            $copy.FinalStatus = 'Pending'
            if (-not $copy.Detail) { $copy.Detail = 'not finished: the run ended before this object was done; the next steps say how to go on' }
        }
        if (Test-PraOrdinalEqual $copy.FinalStatus 'Error') {
            foreach ($field in @('ObjectGuid','SamAccountName','UserPrincipalName')) { if ($copy[$field]) { $errorIdentities[[string]$copy[$field]] = $true } }
            if ([bool](Get-PraValue $row 'RunError' $false)) { $runErrors++ }
        }
        [void]$rows.Add([pscustomobject]$copy)
    }
    foreach ($issue in $Context.Issues.ToArray()) {
        $identity = [string](Get-PraValue $issue 'Identity' '')
        $source = [string](Get-PraValue $issue 'Source' 'Execution')
        # The error of an object is its row: the cloud error and the stop that follow it are the same failure, not two more.
        if ((Test-PraOrdinalIn $source @('Execution', 'Cloud')) -and $identity -and $errorIdentities.ContainsKey($identity)) { continue }
        $failure = [ordered]@{}
        foreach ($field in $script:RowFields) { $failure[$field] = $null }
        $failure.Action = $Context.Action
        $failure.UserPrincipalName = if ($identity -or -not $untouched) { $identity } elseif ([string](Get-PraValue $Context 'BatchId' '')) { '(batch {0})' -f (Get-PraValue $Context 'BatchId' '') } else { '(run)' }
        $failure.FinalStatus = 'Error'; $failure.LastOperation = Get-PraValue $issue 'Operation' ''
        $failure.Detail = '[Run/{0}] {1}' -f $source, (Get-PraValue $issue 'Message' ([string]$issue))
        [void]$rows.Add([pscustomobject]$failure); $runErrors++
    }
    $counts = @{ Success = 0; Error = 0; Pending = 0; Skipped = 0; Planned = 0; RunError = $runErrors }
    foreach ($row in $rows) {
        $key = [string]$row.FinalStatus
        if (Test-PraOrdinalEqual $key 'AlreadyDone') { $key = 'Success' }
        $counts[$key]++
    }
    # The members of a selected group that are not converted have no row: they are skipped objects of the run.
    $counts.Skipped += @(Get-PraList $Context 'SkippedMembers').Count
    $requested =[string](Get-PraValue $Context 'ResultStatus' '')
    $code = 0; $status = 'Success'
    # An operator who answered no to the confirmation cancelled the run: nothing was written and no error is counted (exit code 1, the work was not done).
    if ([bool](Get-PraValue $Context 'Cancelled' $false) -and $counts.Error -eq 0 -and $Context.Issues.Count -eq 0 -and -not $Context.CloudConnectFailed) { $code = 1; $status = 'Cancelled' }
    elseif ($counts.Error -gt 0 -or $Context.Issues.Count -gt 0 -or [int]$Context.ExitCode -eq 1 -or $Context.CloudConnectFailed -or (Test-PraOrdinalIgnoreCaseEqual $requested 'Failed')) {
        $code = 1; $status = 'Failed'
    } elseif ($counts.Pending -gt 0) { $code = 2; $status = 'Pending' }
    elseif ((-not (Test-PraOrdinalIgnoreCaseEqual $Context.Mode 'Apply')) -and $counts.Planned -gt 0) { $status = 'Planned' }
    return [pscustomobject]@{ Rows = $rows.ToArray(); Counts = $counts; Status = $status; ExitCode = $code }
}

function Get-PraVerdict {
    <# The verdict line of a run: the last line of the log and of the transcript. #>
    param($Outcome)
    if ((Test-PraOrdinalEqual ([string]$Outcome.Status) 'Cancelled')) { return 'RESULT: CANCELLED' }
    if ($Outcome.ExitCode -eq 1) { return 'RESULT: FAIL' }
    if ($Outcome.ExitCode -eq 2) { return 'RESULT: PENDING' }
    return 'RESULT: PASS'
}

function ConvertTo-PraHtmlText {
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return '' }
    return [Net.WebUtility]::HtmlEncode([string]$Value)
}

$script:ReportChunkRows = 20000
$script:ReportChunkChars = 4000000
$script:JsonEscape = New-Object Text.RegularExpressions.Regex('["\\\u0000-\u001f\u007f-\u009f\u2028\u2029<>&]')
$script:JsonEscapeEvaluator = [Text.RegularExpressions.MatchEvaluator]{
    param($m)
    # On the character CODE, never on the string: PowerShell string comparison (switch, -eq, -ceq) is culture-aware and, with the ICU
    # collation of .NET on PowerShell 7, ignores control characters (U+0001 -eq U+0008), which would write \b for U+0001.
    $code = [int][char]$m.Value
    switch ($code) {
        34 { '\"' } 92 { '\\' } 10 { '\n' } 13 { '\r' } 9 { '\t' } 8 { '\b' } 12 { '\f' }
        default { '\u' + $code.ToString('x4') }
    }
}

function ConvertTo-PraJsonString {
    <#
    .SYNOPSIS
        JSON string literal of a text. Quotes, backslashes, control characters, the HTML-significant characters
        < > & and the line separators U+2028/U+2029 are escaped, so the result is safe in a script element.
    #>
    [CmdletBinding()]
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return 'null' }
    $Text = [string]$Value
    if ($script:JsonEscape.IsMatch($Text)) { return '"' + $script:JsonEscape.Replace($Text, $script:JsonEscapeEvaluator) + '"' }
    return '"' + $Text + '"'
}

function Get-PraReportScalar {
    <#
    .SYNOPSIS
        Keeps strings, booleans and finite numbers as they are and converts any other value to its text.
    #>
    [CmdletBinding()]
    param([AllowNull()][object]$Value)
    if ($null -eq $Value -or $Value -is [string] -or $Value -is [bool]) { return $Value }
    if ($Value -is [int] -or $Value -is [long]) { return $Value }
    if (($Value -is [double] -or $Value -is [single]) -and -not ([double]::IsNaN([double]$Value) -or [double]::IsInfinity([double]$Value))) { return $Value }
    if ($Value -is [decimal]) { return $Value }
    return [string]$Value
}

function ConvertTo-PraJsonScalar {
    [CmdletBinding()]
    param([AllowNull()][object]$Value)
    if ($null -eq $Value) { return 'null' }
    if ($Value -is [string]) { return (ConvertTo-PraJsonString $Value) }
    if ($Value -is [bool]) { if ($Value) { return 'true' } else { return 'false' } }
    if ($Value -is [double] -or $Value -is [single]) { return ([double]$Value).ToString('R', [Globalization.CultureInfo]::InvariantCulture) }
    return ([IFormattable]$Value).ToString($null, [Globalization.CultureInfo]::InvariantCulture)
}

function Write-PraReportChunks {
    <#
    .SYNOPSIS
        Writes items as gzip+base64 chunks of dictionary-indexed columns (script elements of type
        application/x-pra-chunk). Each chunk holds at most ChunkRows items and about ChunkChars characters of the
        long text fields, so memory stays bounded whatever the number of items. Dictionary index 0 is null.
        Returns the number of chunks.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][IO.TextWriter]$Writer, [Parameter(Mandatory)][string]$Kind,
        [AllowEmptyCollection()][object[]]$Items, [Parameter(Mandatory)][string[]]$Fields, [string[]]$SizeFields = @(),
        [int]$ChunkRows = $script:ReportChunkRows, [int]$ChunkChars = $script:ReportChunkChars
    )
    $dictionaries = @(for ($f = 0; $f -lt $Fields.Count; $f++) { ,(New-Object 'Collections.Generic.Dictionary[object,int]') })
    $utf8 = New-Object Text.UTF8Encoding($false)
    $jsonEscape = $script:JsonEscape; $jsonEvaluator = $script:JsonEscapeEvaluator
    $position = 0; $chunks = 0
    while ($position -lt $Items.Count) {
        $end = $position; $chars = 0
        while ($end -lt $Items.Count -and ($end - $position) -lt $ChunkRows) {
            $item = $Items[$end]
            foreach ($sizeField in $SizeFields) { $text = $item.$sizeField; if ($text -is [string]) { $chars += $text.Length } }
            if ($chars -gt $ChunkChars -and $end -gt $position) { break }
            $end++
        }
        $count = $end - $position
        $slice = New-Object object[] $count
        [Array]::Copy($Items, $position, $slice, 0, $count)
        $json = New-Object Text.StringBuilder
        $indexes = New-Object Text.StringBuilder
        [void]$json.Append('{"n":').Append($count).Append(',"d":[')
        for ($f = 0; $f -lt $Fields.Count; $f++) {
            $name = $Fields[$f]; $dictionary = $dictionaries[$f]
            $column = New-Object int[] $count
            $added = New-Object 'Collections.Generic.List[string]'
            if ($chunks -eq 0) { $added.Add('null') }
            $k = 0
            for ($i = 0; $i -lt $count; $i++) {
                $value = $slice[$i].$name
                if ($null -eq $value) { continue }
                if ($value -isnot [string] -and $value -isnot [bool]) { $value = Get-PraReportScalar $value }
                $k = $dictionary[$value]
                if ($null -ne $k) { $column[$i] = $k }
                else {
                    $k = $dictionary.Count + 1
                    $dictionary.Add($value, $k)
                    if ($value -is [string]) {
                        if ($jsonEscape.IsMatch($value)) { $added.Add('"' + $jsonEscape.Replace($value, $jsonEvaluator) + '"') } else { $added.Add('"' + $value + '"') }
                    } elseif ($value -is [bool]) { if ($value) { $added.Add('true') } else { $added.Add('false') } }
                    else { $added.Add((ConvertTo-PraJsonScalar $value)) }
                    $column[$i] = $k
                }
            }
            if ($f) { [void]$json.Append(',') ; [void]$indexes.Append(',') }
            [void]$json.Append('[').Append([string]::Join(',', $added)).Append(']')
            [void]$indexes.Append('[').Append([string]::Join(',', $column)).Append(']')
        }
        [void]$json.Append('],"c":[').Append($indexes.ToString()).Append(']}')
        $memory = New-Object IO.MemoryStream
        $gzip = New-Object IO.Compression.GZipStream($memory, [IO.Compression.CompressionMode]::Compress, $true)
        try { $bytes = $utf8.GetBytes($json.ToString()); $gzip.Write($bytes, 0, $bytes.Length) } finally { $gzip.Dispose() }
        $Writer.Write('<script type="application/x-pra-chunk" data-kind="' + $Kind + '" data-seq="' + $chunks + '">')
        $Writer.Write([Convert]::ToBase64String($memory.ToArray()))
        $Writer.Write("</script>`r`n")
        $memory.Dispose()
        $chunks++; $position = $end
    }
    return $chunks
}

function Write-PraReportHtml {
    <#
    .SYNOPSIS
        Streams the HTML report (templates\Report.template.html) to a writer. The header, the tiles and the next
        steps are HTML-encoded markup; the object rows (the 22 fields of the CSV), the run errors and the warnings are
        written by Write-PraReportChunks. Used by Write-PraReport (file) and Get-PraReportHtml (string).
    #>
    [CmdletBinding()]
    param([hashtable]$Context, $Outcome, [Parameter(Mandatory)][IO.TextWriter]$Writer,
        [int]$ChunkRows = $script:ReportChunkRows, [int]$ChunkChars = $script:ReportChunkChars)
    $templatePath = Join-Path $Context.Root 'templates\Report.template.html'
    $template = if (Test-Path -LiteralPath $templatePath -PathType Leaf) { [IO.File]::ReadAllText($templatePath, [Text.Encoding]::UTF8) }
        else { '<!doctype html><html><head><meta charset="utf-8"><title>{{TITLE}}</title></head><body><h1>{{TITLE}}</h1><p>{{SUBTITLE}}</p>{{TILES}}{{NEXT}}<p>{{DATA_NOTICE}} Template missing: only the CSV file holds the rows.</p></body></html>' }
    $c = $Outcome.Counts
    $warningList = @(@(Get-PraValue $Context 'WarningList' @()) | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    $issueList = @($Context.Issues.ToArray())
    $statusClass = @{ Success='ok'; Planned='info'; Pending='warn'; Cancelled='warn'; Failed='fail' }[$Outcome.Status]
    $tiles = New-Object Text.StringBuilder
    foreach ($tile in @(
            @('Result', $Outcome.Status, $statusClass), @('Objects', $Outcome.Rows.Count, ''), @('Done', $c.Success, 'ok'),
            @('Pending', $c.Pending, $(if ($c.Pending) { 'warn' } else { '' })), @('Errors', $c.Error, $(if ($c.Error) { 'fail' } else { '' })),
            @('Warnings', $warningList.Count, $(if ($warningList.Count) { 'warn' } else { '' })),
            @('Planned', $c.Planned, $(if ($c.Planned) { 'info' } else { '' })), @('Skipped', $c.Skipped, ''))) {
        [void]$tiles.AppendFormat('<div class="tile {2}"><div class="tile-label">{0}</div><div class="tile-value">{1}</div></div>', (ConvertTo-PraHtmlText $tile[0]), (ConvertTo-PraHtmlText $tile[1]), $tile[2])
    }
    $modeText = if ((Test-PraOrdinalIgnoreCaseEqual $Context.Mode 'Apply')) { 'Apply' } else { 'Preview - nothing changed' }
    $meta = [ordered]@{
        'Action' = ('{0} · phase {1} · {2}' -f $Context.Action, $Context.Phase, $modeText)
        'Environment' = [string](Get-PraValue $Context.Config 'Environment' '')
        'Objects' = [string](Get-PraValue $Context 'ObjectsText' '')
        'Skipped members' = $(if (@(Get-PraList $Context 'SkippedMembers').Count) { '{0} member(s) not converted: {1}' -f @(Get-PraList $Context 'SkippedMembers').Count, (@(Get-PraList $Context 'SkippedMembers') -join '; ') } else { '' })
        'Batch' = [string](Get-PraValue $Context 'BatchId' '')
        'Domain controller' = [string]$Context.Server
        'Computer / account' = ('{0} · {1}\{2}' -f $env:COMPUTERNAME, $env:USERDOMAIN, $env:USERNAME)
        'Started' = ([datetime]$Context.StartTime).ToString('yyyy-MM-dd HH:mm:ss')
        'Duration' = (Format-PraDuration ((Get-Date) - [datetime]$Context.StartTime).TotalSeconds)
        'Run ID' = [string]$Context.RunId
        'Run settings changed' = ((@(Get-PraList $Context 'ConfigOverrides') | ForEach-Object { [string]$_ }) -join '; ')
        'Settings used' = ((@(Get-PraList $Context 'RunSettings') | ForEach-Object { [string]$_ }) -join '; ')
        'Deny entries' = ((@(Get-PraList $Context 'DenyReport') | ForEach-Object { [string]$_ }) -join '; ')
        'Retention proof accepted' = $(if ((Get-PraPhaseSetting -Context $Context).Contains('Retention proof accepted')) { (Get-PraPhaseSetting -Context $Context)['Retention proof accepted'] } else { '' })
    }
    $metaHtml = New-Object Text.StringBuilder
    foreach ($key in $meta.Keys) { if ($meta[$key]) { [void]$metaHtml.AppendFormat('<div><span>{0}</span>{1}</div>', (ConvertTo-PraHtmlText $key), (ConvertTo-PraHtmlText $meta[$key])) } }
    $next = @(@(Get-PraValue $Context 'NextSteps' @()) | ForEach-Object { $_ } | Where-Object { $_ })
    $nextHtml = ''
    if ($next.Count) { $nextHtml = '<section class="card next"><h2>Next step</h2>' + (($next | ForEach-Object { '<pre>' + (ConvertTo-PraHtmlText $_) + '</pre>' }) -join '') + '</section>' }
    $notice = '{0} object row(s), {1} run error(s) and {2} warning(s) are stored in this file.' -f $Outcome.Rows.Count, $issueList.Count, $warningList.Count
    $values = @{
        '{{TITLE}}' = ConvertTo-PraHtmlText ('PRA Remote Mailbox - {0}' -f $Context.Action)
        '{{SUBTITLE}}' = ConvertTo-PraHtmlText ('{0} · {1}' -f $modeText, ([datetime]$Context.StartTime).ToString('yyyy-MM-dd HH:mm'))
        '{{VERSION}}' = ConvertTo-PraHtmlText $Context.Version
        '{{META}}' = $metaHtml.ToString(); '{{TILES}}' = $tiles.ToString(); '{{NEXT}}' = $nextHtml
        '{{DATA_NOTICE}}' = ConvertTo-PraHtmlText $notice
        '{{RUNTIME}}' = $(if (@(Get-PraList $Context 'RuntimeLines').Count) { '<br>' + ((@(Get-PraList $Context 'RuntimeLines') | ForEach-Object { ConvertTo-PraHtmlText $_ }) -join '<br>') } else { '' })
        '{{ROWS_TABLE}}' = ''; '{{ISSUES}}' = ''; '{{WARNINGS}}' = ''
    }
    # One pass over the template: a value that holds a marker is written as it is, never replaced again. The place of the data is found before any value is put in.
    $marker = '{{DATA}}'
    $at = $template.LastIndexOf($marker, [StringComparison]::Ordinal)
    $pattern = New-Object Text.RegularExpressions.Regex('\{\{[A-Z_]+\}\}', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
    $evaluator = [Text.RegularExpressions.MatchEvaluator]({ param($Match) if ($values.ContainsKey($Match.Value)) { [string]$values[$Match.Value] } else { $Match.Value } }).GetNewClosure()
    if ($at -lt 0) { $Writer.Write($pattern.Replace($template, $evaluator)); return }
    $tail = $pattern.Replace($template.Substring($at + $marker.Length), $evaluator)
    $Writer.Write($pattern.Replace($template.Substring(0, $at), $evaluator))

    $issueItems = foreach ($issue in $issueList) {
        [pscustomobject]@{ Timestamp = [string](Get-PraValue $issue 'Timestamp' ''); Phase = [string](Get-PraValue $issue 'Phase' ''); Operation = [string](Get-PraValue $issue 'Operation' '')
            Identity = [string](Get-PraValue $issue 'Identity' ''); Source = [string](Get-PraValue $issue 'Source' ''); Message = [string](Get-PraValue $issue 'Message' ([string]$issue)) }
    }
    $warningItems = foreach ($warning in $warningList) {
        [pscustomobject]@{ Timestamp = [string](Get-PraValue $warning 'Timestamp' ''); Phase = [string](Get-PraValue $warning 'Phase' ''); Message = [string](Get-PraValue $warning 'Message' ([string]$warning)) }
    }
    $issueFields = @('Timestamp','Phase','Operation','Identity','Source','Message'); $warningFields = @('Timestamp','Phase','Message')
    $rowItems = [object[]]@($Outcome.Rows)
    $rowChunks = Write-PraReportChunks -Writer $Writer -Kind 'rows' -Items $rowItems -Fields $script:RowFields -SizeFields @('Detail','CloudDetail','PermDetail','Warnings') -ChunkRows $ChunkRows -ChunkChars $ChunkChars
    $issueChunks = Write-PraReportChunks -Writer $Writer -Kind 'issues' -Items ([object[]]@($issueItems)) -Fields $issueFields -SizeFields @('Message') -ChunkRows $ChunkRows -ChunkChars $ChunkChars
    $warningChunks = Write-PraReportChunks -Writer $Writer -Kind 'warnings' -Items ([object[]]@($warningItems)) -Fields $warningFields -SizeFields @('Message') -ChunkRows $ChunkRows -ChunkChars $ChunkChars
    $statuses = ($script:FinalStatuses | ForEach-Object { ConvertTo-PraJsonString $_ }) -join ','
    $fieldsJson = ($script:RowFields | ForEach-Object { ConvertTo-PraJsonString $_ }) -join ','
    $json = '{{"format":1,"statuses":[{0}],"rows":{{"count":{1},"fields":[{2}]}},"issues":{{"count":{3},"fields":[{4}],"titles":["Time","Step","Operation","Object","Source","Message"]}},"warnings":{{"count":{5},"fields":[{6}],"titles":["Time","Step","Message"]}},"chunks":{{"rows":{7},"issues":{8},"warnings":{9}}}}}' -f
        $statuses, $rowItems.Count, $fieldsJson, $issueList.Count, (($issueFields | ForEach-Object { ConvertTo-PraJsonString $_ }) -join ','), $warningList.Count, (($warningFields | ForEach-Object { ConvertTo-PraJsonString $_ }) -join ','), $rowChunks, $issueChunks, $warningChunks
    $Writer.Write('<script type="application/json" id="pra-meta">' + $json + "</script>`r`n")
    $Writer.Write($tail)
}

function Get-PraReportHtml {
    <#
    .SYNOPSIS
        Returns the HTML report as one string (small reports, tests). It uses the same writer as the report file,
        so there is a single serializer; production code streams to the file instead (Write-PraReport).
    #>
    [CmdletBinding()]
    param([hashtable]$Context, $Outcome)
    $writer = New-Object IO.StringWriter
    try { Write-PraReportHtml -Context $Context -Outcome $Outcome -Writer $writer; return $writer.ToString() } finally { $writer.Dispose() }
}
function ConvertTo-PraCsvCell {
    <#
    .SYNOPSIS
        Makes one text cell safe to open and to print: every control character (ESC, bell, backspace, line breaks, the C1 range) and the bidirectional overrides become a visible <0xNN> placeholder, as in the console and the log, and a value that
        starts with = + - @ TAB or CR gets a leading apostrophe (same rule as the CSV export of the HTML report) so that a spreadsheet does not run it as a formula.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if ($null -eq $Value) { return $Value }
    $Value = ConvertTo-PraSafeText $Value
    if ($Value -match '^(?:[=+\-@\t\r]|\s+[=+\-@])') { return "'" + $Value }
    return $Value
}

function ConvertTo-PraCsvRow {
    <# Copy of a result row whose text values are safe to open in a spreadsheet (booleans and numbers are kept as they are). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Row)
    $copy = [ordered]@{}
    foreach ($property in $Row.PSObject.Properties) {
        $copy[$property.Name] = if ($property.Value -is [string]) { ConvertTo-PraCsvCell $property.Value } else { $property.Value }
    }
    return [pscustomobject]$copy
}

function Write-PraReport {
    <#
    .SYNOPSIS
        Writes the CSV and HTML reports (also when there are zero rows). A failed format is recorded as
        a run error; the other format is still written, then refreshed to include that error.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, [hashtable]$Reports)
    for ($attempt = 0; $attempt -lt 2; $attempt++) {
        $issueCount = $Context.Issues.Count
        foreach ($format in @('Csv','Html')) {
            if (-not $Reports[$format] -or $Reports[($format + 'Failed')]) { continue }
            try {
                $outcome = Get-PraOutcome $Context
                if ((Test-PraOrdinalIgnoreCaseEqual $format 'Csv')) {
                    if ($outcome.Rows.Count) { $outcome.Rows | ForEach-Object { ConvertTo-PraCsvRow $_ } | Export-Csv -LiteralPath $Reports.Csv -NoTypeInformation -Delimiter ';' -Encoding utf8BOM -WhatIf:$false -Confirm:$false -ErrorAction Stop }
                    else { Set-Content -LiteralPath $Reports.Csv -Value ('"' + ($script:RowFields -join '";"') + '"') -Encoding utf8BOM -WhatIf:$false -Confirm:$false -ErrorAction Stop }
                } else {
                    $stream = [IO.File]::Open($Reports.Html, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
                    $writer = New-Object IO.StreamWriter($stream, (New-Object Text.UTF8Encoding($true)), 65536)
                    try { Write-PraReportHtml -Context $Context -Outcome $outcome -Writer $writer } finally { $writer.Dispose() }
                }
                if (-not (Test-Path -LiteralPath $Reports[$format] -PathType Leaf) -or (Get-Item -LiteralPath $Reports[$format]).Length -eq 0) { throw 'Report missing or empty after writing.' }
            } catch { $Reports[($format + 'Failed')] = $true; Add-PraIssue $Context ('{0} report: {1}' -f $format, $_.Exception.Message) 'Report' }
        }
        if ($Context.Issues.Count -eq $issueCount) { break }
    }
}

function Complete-PraRun {
    <#
    .SYNOPSIS
        Ends every run: reports, summary card, transcript, verdict. Returns one result object (no exit).
    .DESCRIPTION
        Always called from the finally block of the entry script, also after an error. The verdict
        'RESULT: PASS', 'RESULT: PENDING' (exit code 2, a next step is required), 'RESULT: CANCELLED' (the operator answered no to the confirmation; exit code 1,
        nothing was written) or 'RESULT: FAIL' is the last line of the log and of the transcript; it is
        added after the transcript is stopped so that a failure to stop it is still reported.
    .OUTPUTS
        PSCustomObject: RunId, Status (Success, Planned, Pending, Cancelled, Failed), ExitCode, counters,
        BatchId, NextSteps, file paths and Issues.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context)
    # An error that leaves this function after the Apply started still ends that Apply in the Windows event log (event 4102), then goes on.
    trap { try { Write-PraApplyEnded -Context $Context } catch { $null = $_ }; break }
    $reports = @{ Csv = ''; Html = ''; CsvFailed = $false; HtmlFailed = $false }
    $paths = @{ LogFile = ''; TranscriptPath = ''; BackupFiles = @(); StateFiles = @() }
    $safeLog = {
        param($message, $level = 'Detail')
        try { Write-PraLog $Context $message -Level $level }
        catch { $console = $Context.Clone(); $console.LogFile = ''; Write-PraLog $console $message -Level $level }
    }
    $ownsTranscript = [object]::ReferenceEquals($script:TranscriptOwner, $Context)
    if (([int]$Context.ExitCode -ne 0 -or $Context.CloudConnectFailed -or (Test-PraOrdinalIgnoreCaseEqual (Get-PraValue $Context 'ResultStatus' '') 'Failed')) -and $Context.Issues.Count -eq 0 -and -not [bool](Get-PraValue $Context 'Cancelled' $false)) {
        Add-PraIssue $Context 'Failure reported by the run (exit code / cloud connection).' 'Run'
    }
    # No stack line reaches the card, the console or the report: the log holds the whole detail.
    foreach ($entry in @($Context.Issues.ToArray()) + @(@(Get-PraValue $Context 'WarningList' @()) | ForEach-Object { $_ })) {
        if ($entry -is [pscustomobject] -and $entry.PSObject.Properties['Message']) {
            $plain = ConvertTo-PraPlainMessage ([string]$entry.Message)
            if (-not [string]::Equals($plain, [string]$entry.Message, [StringComparison]::Ordinal)) { $entry.Message = $plain }
        }
    }
    foreach ($key in @('LogFile','TranscriptPath','BackupFiles','StateFiles')) {
        $candidates = Get-PraValue $Context $key
        if ((Test-PraOrdinalIn $key @('LogFile','TranscriptPath') -IgnoreCase)) { $candidates = [string]$candidates }
        if ((Test-PraOrdinalIgnoreCaseEqual $key 'TranscriptPath') -and -not (Get-PraValue $Context '_PraTranscriptCreated' $false)) { $candidates = '' }
        foreach ($path in $candidates) {
            # An empty log or transcript path means the audit never started: that cause is already an issue of the run.
            if (-not $path -and (Test-PraOrdinalIn $key @('LogFile','TranscriptPath') -IgnoreCase) -and @($Context.Issues.ToArray() | Where-Object { (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $_ 'Source' '')) 'Audit') -or ([string](Get-PraValue $_ 'Message' '')).StartsWith('Audit ', [StringComparison]::OrdinalIgnoreCase) }).Count) { continue }
            try {
                if (-not $path -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { throw 'file not found' }
                $file = Get-Item -LiteralPath $path -ErrorAction Stop
                if ($file.Length -eq 0 -and (-not (Test-PraOrdinalIgnoreCaseEqual $key 'StateFiles'))) { throw 'empty file' }
                if ((Test-PraOrdinalIn $key @('BackupFiles','StateFiles') -IgnoreCase)) { $paths[$key] += $file.FullName } else { $paths[$key] = $file.FullName }
            } catch { Add-PraIssue $Context ('Audit file {0} unavailable: {1}' -f $key, $_.Exception.Message) 'Audit' }
        }
    }
    if (-not $Context.NoReport) {
        try {
            Initialize-PraPrivateFolder -Path $Context.ReportFolder
            $stem = [string](Get-PraValue $Context '_PraArtifactStem' '')
            if (-not $stem) { $stem = Get-PraArtifactStem $Context }
            foreach ($format in @('Csv','Html')) {
                try {
                    $path = Join-Path $Context.ReportFolder ($stem + '.' + $format.ToLowerInvariant())
                    $null = New-Item -ItemType File -Path $path -WhatIf:$false -Confirm:$false -ErrorAction Stop
                    $reports[$format] = $path
                } catch { $reports[($format + 'Failed')] = $true; Add-PraIssue $Context ('{0} report cannot be created: {1}' -f $format, $_.Exception.Message) 'Report' }
            }
        } catch { Add-PraIssue $Context ('Report folder: {0}' -f $_.Exception.Message) 'Report' }
        Write-PraReport $Context $reports
    }
    # The run that ends the chain also writes the global report: every object from the first server to the last (see region 9).
    $globalReport = @{ Html = ''; Csv = ''; EventsCsv = ''; IssuesCsv = '' }
    if (-not $Context.NoReport -and (Test-PraGlobalReportWanted $Context)) {
        $globalReport = Write-PraGlobalReport -Context $Context
        if ($globalReport.Html) {
            $globalLines = @(('Global report (every object, from the first server to this one): ' + $globalReport.Html))
            if ($globalReport.Csv -and $globalReport.EventsCsv -and $globalReport.IssuesCsv) { $globalLines += ('Global report data, one file per kind (CSV): objects {0}, journey lines {1}, errors and warnings {2}' -f $globalReport.Csv, $globalReport.EventsCsv, $globalReport.IssuesCsv) }
            $Context.NextSteps = $globalLines + @(@(Get-PraValue $Context 'NextSteps' @()) | ForEach-Object { $_ } | Where-Object { $_ })
        }
    }

    # Summary card.
    $outcome = Get-PraOutcome $Context
    # The last step ends with the run: fail when the run failed, otherwise ok or warn.
    Close-PraStepEvent -Context $Context -State $(if ($outcome.ExitCode -eq 1) { 'fail' } else { '' })
    $c = $outcome.Counts
    $isApply = (Test-PraOrdinalIgnoreCaseEqual $Context.Mode 'Apply')
    # A Preview (not a Check, which has its own words) changes nothing: its objects are "ready" or "planned", never "done".
    $isPreviewRun = (-not $isApply) -and (-not (Test-PraOrdinalIgnoreCaseEqual $Context.Action 'Check'))
    $isCheckRun = (Test-PraOrdinalIgnoreCaseEqual $Context.Action 'Check')
    # A Check that ran to the end and found differences is finished; it "stopped" only when a run error prevented it.
    $checkRanToEnd = $isCheckRun -and (Test-PraOrdinalEqual $outcome.Status 'Failed') -and [bool](Get-PraValue $Context 'CheckFinished' $false) -and $c.RunError -eq 0 -and $c.Error -gt 0
    $title = switch ($outcome.Status) {
        'Failed' { if ($checkRanToEnd) { 'Check finished - {0} object(s) not in the expected state' -f $c.Error } else { '{0} stopped - see the errors below' -f $Context.Action } }
        'Pending' { '{0} done - next step required' -f $Context.Action }
        'Cancelled' { '{0} cancelled - nothing was written' -f $Context.Action }
        default { if ($isPreviewRun) { '{0} preview finished - nothing was changed' -f $Context.Action } else { '{0} finished' -f $Context.Action } }
    }
    $status = @{ Failed='Fail'; Pending='Warn'; Cancelled='Warn'; Planned='Ok'; Success='Ok' }[$outcome.Status]
    # A Check counts "not as expected" only for objects that were read and compared; a run error is an error.
    $objects = if ($isCheckRun) { '{0} as expected {3} {1} not as expected {3} {4}{2} skipped' -f $c.Success, ($c.Error - $c.RunError), $c.Skipped, [char]0x00B7, $(if ($c.RunError) { '{0} error(s) {1} ' -f $c.RunError, [char]0x00B7 } else { '' }) }
        elseif ($isPreviewRun) { '{0} ready {5} {1} planned {5} {4}{2} error(s) {5} {3} skipped' -f $c.Success, $c.Planned, $c.Error, $c.Skipped, $(if ($c.Pending) { '{0} pending {1} ' -f $c.Pending, [char]0x00B7 } else { '' }), [char]0x00B7 }
        elseif ($isApply -or $c.Success -or $c.Pending) { '{0} done {4} {1} pending {4} {2} error(s) {4} {3} skipped' -f $c.Success, $c.Pending, $c.Error, $c.Skipped, [char]0x00B7 }
        else { '{0} planned {3} {1} error(s) {3} {2} skipped' -f $c.Planned, $c.Error, $c.Skipped, [char]0x00B7 }
    $values = [ordered]@{ 'Result' = @('Target', $objects) }
    $batch = [string](Get-PraValue $Context 'BatchId' '')
    if ($batch) { $values['Batch'] = @('Batch', $batch) }
    $objectsText = [string](Get-PraValue $Context 'ObjectsText' '')
    if ($objectsText) { $values['Objects'] = @('Target', $objectsText) }
    # The errors of the objects come first (at most 5, then how many more), the stop of the run is the last line.
    $issueTexts = @($Context.Issues.ToArray() | ForEach-Object { [string](Get-PraValue $_ 'Message' ([string]$_)) })
    $stopAt = -1
    for ($i = $issueTexts.Count - 1; $i -ge 0; $i--) { if ($issueTexts[$i].StartsWith("Stopped at step '", [StringComparison]::Ordinal)) { $stopAt = $i; break } }
    $objectTexts = @(for ($i = 0; $i -lt $issueTexts.Count; $i++) { if ($i -ne [int]$stopAt) { $issueTexts[$i] } })
    $issueLines = @($objectTexts | Select-Object -First 5)
    if ($objectTexts.Count -gt 5) { $issueLines += ('... and {0} more, see the report' -f ($objectTexts.Count - 5)) }
    if ($stopAt -ge 0) { $issueLines += $issueTexts[$stopAt] }
    $issueLines = @($issueLines | ForEach-Object { if ($_.Length -gt 240) { $_.Substring(0, 237) + '...' } else { $_ } })
    if ($issueLines.Count) {
        # The same count as the Result line: an object that failed and the stop that follows its error are one error, not two.
        if ($Context.Issues.Count -gt 2) { $issueLines = @($(if ($isCheckRun) { '{0} error(s) in total ({1} not as expected), see the log and the report' -f $c.Error, ($c.Error - $c.RunError) } else { '{0} error(s) in total, see the log and the report' -f $c.Error })) + $issueLines }
        $values['Error'] = @('Fail', $issueLines)
    }
    $warningList = @(@(Get-PraValue $Context 'WarningList' @()) | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
    if ($warningList.Count) {
        $warningLines = @($warningList | Select-Object -Last 2 | ForEach-Object {
                $message = [string](Get-PraValue $_ 'Message' ([string]$_))
                if ($message.Length -gt 240) { $message = $message.Substring(0, 237) + '...' }
                $message })
        if ($warningList.Count -gt 2) { $warningLines = @(('{0} warning(s) in total, see the log and the report' -f $warningList.Count)) + $warningLines }
        $values['Warning'] = @('Warn', $warningLines)
        # Warnings never change the exit code; they only colour the card of a successful run.
        if ((Test-PraOrdinalIgnoreCaseEqual $status 'Ok')) { $status = 'Warn'; $title += (' {0} {1} warning(s)' -f [char]0x00B7, $warningList.Count) }
    }
    if ($paths.BackupFiles.Count) { $values['Backup'] = @('Backup', @($paths.BackupFiles)) }
    if ($reports.Html -and -not $reports.HtmlFailed) { $values['Report'] = @('Report', $reports.Html) }
    if ($globalReport.Html) { $values['Global report'] = @('Report', $globalReport.Html) }
    if ($paths.LogFile) { $values['Log'] = @('Log', $paths.LogFile) }
    $values['Duration'] = @('Clock', (Format-PraDuration ((Get-Date) - [datetime]$Context.StartTime).TotalSeconds))
    # Replication that was not confirmed on a domain controller: the instruction stays even when the run failed afterwards (a failed synchronisation, for instance).
    $unconfirmed = @(Get-PraList $Context 'ReplicationUnconfirmed')
    if ($unconfirmed.Count) {
        $replicationNote = 'Active Directory replication was NOT confirmed on: {0}. The Entra Connect synchronisation may not have seen the change: run it again later on the Entra Connect server (Start-ADSyncSyncCycle -PolicyType Delta) before relying on the cloud.' -f ($unconfirmed -join ', ')
        if (-not (Test-PraOrdinalIn $replicationNote @(Get-PraList $Context 'NextSteps'))) { $Context.NextSteps = @($replicationNote) + @(Get-PraList $Context 'NextSteps') }
    }
    $next = @(@(Get-PraValue $Context 'NextSteps' @()) | ForEach-Object { $_ } | Where-Object { $_ })
    $showNext = ($outcome.ExitCode -ne 1 -or $unconfirmed.Count -or [bool](Get-PraValue $Context 'NoChangeMade' $false) -or [bool](Get-PraValue $Context 'NextOnFailure' $false))
    # A failed run always ends with a next step: the one the run set, else the fallback given by the entry script.
    if ($outcome.ExitCode -eq 1 -and (-not $showNext -or -not $next.Count)) {
        $fallback = @(@(Get-PraValue $Context 'FallbackNext' @()) | ForEach-Object { $_ } | Where-Object { $_ })
        if ($fallback.Count) { $next = $fallback; $Context.NextSteps = $fallback; $showNext = $true }
    }
    if ($showNext -and $next.Count) { $values['Next'] = @('Next', $next) }
    try { Write-PraSummary -Context $Context -Title $title -Values $values -Status $status }
    catch { & $safeLog ('Summary unavailable: ' + $_.Exception.Message) }
    foreach ($key in @('BackupFiles','StateFiles')) { foreach ($path in $paths[$key]) { & $safeLog ('{0}: {1}' -f $key, $path) } }
    & $safeLog ('Status {0}; total {1}; done {2}; errors {3}; pending {4}; skipped {5}; planned {6}.' -f $outcome.Status, $outcome.Rows.Count, $c.Success, $c.Error, $c.Pending, $c.Skipped, $c.Planned)

    # Stop our own transcript (never someone else's), then write the verdict.
    if ($ownsTranscript) {
        try { Stop-Transcript -ErrorAction Stop | Out-Null }
        catch { Add-PraIssue $Context ('Transcript could not be stopped: {0}' -f $_.Exception.Message) 'Audit' }
        finally { $Context.TranscriptStarted = $false; $script:TranscriptOwner = $null }
    }
    Write-PraReport $Context $reports
    $outcome = Get-PraOutcome $Context
    $verdict = Get-PraVerdict $outcome
    try { if ($ownsTranscript -and $paths.TranscriptPath) { Add-Content -LiteralPath $paths.TranscriptPath -Value $verdict -Encoding UTF8 -WhatIf:$false -Confirm:$false -ErrorAction Stop } }
    catch { Add-PraIssue $Context ('Transcript verdict: {0}' -f $_.Exception.Message) 'Audit'; Write-PraReport $Context $reports }
    $outcome = Get-PraOutcome $Context; $beforeVerdict = $Context.Issues.Count
    $verdict = Get-PraVerdict $outcome
    try { Write-PraLogFile -Context $Context -Level 'INFO' -Message $verdict } catch { $null = $_ }
    Write-PraHost @(,@(('  ' + $verdict), $script:Theme.Dim))
    Write-Host ''
    if ($Context.Issues.Count -ne $beforeVerdict) {
        try { if ($ownsTranscript -and $paths.TranscriptPath) { Add-Content -LiteralPath $paths.TranscriptPath -Value 'RESULT: FAIL' -Encoding UTF8 -WhatIf:$false -Confirm:$false -ErrorAction Stop } }
        catch { Add-PraIssue $Context ('Transcript verdict: {0}' -f $_.Exception.Message) 'Audit' }
        Write-PraReport $Context $reports
    }
    $outcome = Get-PraOutcome $Context
    $Context.ExitCode = $outcome.ExitCode; $Context.ResultStatus = $outcome.Status
    $result = [pscustomobject][ordered]@{
        RunId = $Context.RunId; Version = $Context.Version; Action = $Context.Action; Mode = $Context.Mode; Phase = $Context.Phase
        Status = $outcome.Status; ExitCode = $outcome.ExitCode; SuccessCount = $outcome.Counts.Success; ErrorCount = $outcome.Counts.Error
        PendingCount = $outcome.Counts.Pending; SkippedCount = $outcome.Counts.Skipped; PlannedCount = $outcome.Counts.Planned
        TotalCount = $outcome.Rows.Count; Duration = ((Get-Date) - [datetime]$Context.StartTime)
        BatchId = [string](Get-PraValue $Context 'BatchId' ''); NextSteps = [string[]]@(@(Get-PraValue $Context 'NextSteps' @()) | ForEach-Object { $_ } | Where-Object { $_ })
        Server = $Context.Server; BackupFiles = [string[]]$paths.BackupFiles; StateFiles = [string[]]$paths.StateFiles
        LogFile = $paths.LogFile; TranscriptPath = $paths.TranscriptPath
        CsvReport = $(if (-not $reports.CsvFailed) { $reports.Csv } else { '' })
        HtmlReport = $(if (-not $reports.HtmlFailed) { $reports.Html } else { '' }); Issues = [object[]]$Context.Issues.ToArray()
        WarningCount = @(@(Get-PraValue $Context 'WarningList' @()) | ForEach-Object { $_ } | Where-Object { $null -ne $_ }).Count
        Warnings = [object[]]@(@(Get-PraValue $Context 'WarningList' @()) | ForEach-Object { $_ } | Where-Object { $null -ne $_ })
        GlobalHtmlReport = [string]$globalReport.Html; GlobalCsvReport = [string]$globalReport.Csv; GlobalEventsCsvReport = [string]$globalReport.EventsCsv; GlobalIssuesCsvReport = [string]$globalReport.IssuesCsv
        TransferPackage = [string](Get-PraValue $Context 'TransferPackage' ''); TransferPackageKind = [string](Get-PraValue $Context 'TransferPackageKind' '')
        TransferPackageIdentity = [string](Get-PraValue $Context 'TransferPackageIdentity' ''); TransferPackageScope = [string](Get-PraValue $Context 'TransferPackageScope' ''); TransferPackageReplaced = [bool](Get-PraValue $Context 'TransferPackageReplaced' $false)
        ConfigOverrides = [string[]]@(@(Get-PraValue $Context 'ConfigOverrides' @()) | ForEach-Object { $_ } | Where-Object { $_ })
    }
    Write-PraEvent -Kind result -Data @{ status = $result.Status; exitCode = $result.ExitCode
        action = $result.Action; mode = $result.Mode; phase = $result.Phase
        success = $result.SuccessCount; error = $result.ErrorCount; pending = $result.PendingCount
        skipped = $result.SkippedCount; planned = $result.PlannedCount; total = $result.TotalCount
        seconds = [int]$result.Duration.TotalSeconds; batchId = $result.BatchId; nextSteps = @($result.NextSteps)
        logFile = $result.LogFile; csvReport = $result.CsvReport; htmlReport = $result.HtmlReport; globalReport = $result.GlobalHtmlReport; globalCsvReport = $result.GlobalCsvReport; globalEventsCsvReport = $result.GlobalEventsCsvReport; globalIssuesCsvReport = $result.GlobalIssuesCsvReport
        warnings = $result.WarningCount; backupFiles = @($result.BackupFiles); stateFiles = @($result.StateFiles)
        issues = @($result.Issues | ForEach-Object { [string](Get-PraValue $_ 'Message' ([string]$_)) })
        transferPackage = $result.TransferPackage; transferPackageKind = $result.TransferPackageKind; transferPackageIdentity = $result.TransferPackageIdentity; transferPackageScope = $result.TransferPackageScope; transferPackageReplaced = $result.TransferPackageReplaced; configOverrides = @($result.ConfigOverrides) }
    try { Write-PraApplyEnded -Context $Context -Result $result }
    catch { try { Write-PraLog -Context $Context -Level Detail -Message ('Windows event of the end of the Apply not written ({0}).' -f $_.Exception.GetType().Name) } catch { $null = $_ } }
    return $result
}
#endregion

#region 7. Transfer package ------------------------------------------------------------------------
# One ZIP carries everything the other server needs at a hand-off (AD -> Cloud: Convert, Recover; Cloud -> AD: Finalize). The ZIP is read as hostile
# input: its sidecar hash, its manifest and the hash of EVERY entry are verified before the first byte is written to disk; names are whitelisted
# (folder/file, no separator tricks), sizes are bounded (zip bomb), and an existing folder is accepted only when it is identical.
Add-Type -AssemblyName System.IO.Compression

$script:PraTransferKinds = @{
    Convert  = @{ Direction = 'ToCloud'; Target = 'Cloud'; Prefix = 'Batch-' }
    Recover  = @{ Direction = 'ToCloud'; Target = 'Cloud'; Prefix = 'Batch-' }
    Finalize = @{ Direction = 'ToAD'; Target = 'AD'; Prefix = 'Finalize-' }
}
$script:PraTransferLimits = @{ MaxEntries = [int]2000; MaxEntryBytes = [long]2147483648; MaxTotalBytes = [long]4294967296; MaxManifestBytes = [long]1048576 }

function Remove-PraStaleStaging {
    <# Sweeps the staging folders ('.importing-*') that a killed import left in the backup folder (older than 15 minutes: never an import in progress). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root)
    if (-not [IO.Directory]::Exists($Root)) { return }
    foreach ($stale in [IO.Directory]::GetDirectories($Root, '.importing-*')) {
        try { if (([datetime]::UtcNow - [IO.Directory]::GetCreationTimeUtc($stale)).TotalMinutes -gt 15) { [IO.Directory]::Delete($stale, $true) } } catch { $null = $_ }
    }
}

function Get-PraStreamSha256 {
    <# SHA-256 (lower case hexadecimal) of the rest of a stream. #>
    param([Parameter(Mandatory)][IO.Stream]$Stream)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Stream))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Get-PraTransferPackageName {
    <# PRA-<Environment>-<Kind>-<first 8 characters of the batch ID>-for-<Cloud|AD>.zip #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Kind, [Parameter(Mandatory)][string]$Environment, [Parameter(Mandatory)][string]$BatchId)
    if (-not (Test-PraOrdinalIn $Kind @($script:PraTransferKinds.Keys))) { throw "Transfer package: unknown kind '$Kind'." }
    if ($Environment -notmatch '\A[A-Za-z0-9_.-]{1,64}\z') { throw 'Transfer package: Environment is not a valid file name part.' }
    if ($BatchId -notmatch '\A[0-9a-fA-F]{8,32}\z') { throw 'Transfer package: the batch ID must be 8 to 32 hexadecimal characters.' }
    return 'PRA-{0}-{1}-{2}-for-{3}.zip' -f $Environment, $Kind, $BatchId.Substring(0, 8).ToLowerInvariant(), $script:PraTransferKinds[$Kind].Target
}

function Test-PraTransferEntryName {
    <# '' when the entry name is acceptable ('transfer.json' or '<folder>/<file>'), otherwise the reason it is refused. #>
    param([AllowEmptyString()][string]$Name)
    if ([string]::IsNullOrEmpty($Name)) { return 'empty name' }
    if ($Name.Length -gt 240) { return 'name too long' }
    foreach ($character in $Name.ToCharArray()) { if ([int]$character -lt 32 -or [int]$character -eq 127) { return 'control character' } }
    if ([string]::Equals($Name, 'transfer.json', [StringComparison]::Ordinal)) { return '' }
    if ($Name.Contains('\')) { return 'backslash' }
    if ($Name.Contains('..')) { return 'parent folder (..)' }
    if ($Name.Contains(':')) { return 'drive or stream separator' }
    $match = [regex]::Match($Name, '\A(?<folder>(?i:Batch|Finalize)-[A-Za-z0-9._-]{1,100})/(?<file>[A-Za-z0-9._-]{1,120})\z', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
    if (-not $match.Success) { return 'not a <folder>/<file> name made of letters, digits, dot, dash and underscore' }
    $reserved = @('CON', 'PRN', 'AUX', 'NUL', 'COM1', 'COM2', 'COM3', 'COM4', 'COM5', 'COM6', 'COM7', 'COM8', 'COM9', 'LPT1', 'LPT2', 'LPT3', 'LPT4', 'LPT5', 'LPT6', 'LPT7', 'LPT8', 'LPT9')
    foreach ($part in @($match.Groups['folder'].Value, $match.Groups['file'].Value)) {
        if ($part.EndsWith('.', [StringComparison]::Ordinal)) { return 'trailing dot' }
        if (Test-PraOrdinalIn ($part.Split('.')[0]) $reserved -IgnoreCase) { return 'reserved device name' }
    }
    return ''
}

function Get-PraSafeText {
    <# A name or message from untrusted input, limited to printable ASCII and 80 characters, for an error message. #>
    param([AllowEmptyString()][string]$Text)
    $clean = [regex]::Replace($Text, '[^\x20-\x7E]', '?')
    if ($clean.Length -gt 80) { $clean = $clean.Substring(0, 80) + '...' }
    return $clean
}

function Read-PraBoundedEntry {
    <# The bytes of a ZIP entry, never more than the declared length (a lying header is a bomb) and never more than $Maximum. #>
    param([Parameter(Mandatory)]$Entry, [Parameter(Mandatory)][long]$Maximum)
    $memory = New-Object IO.MemoryStream
    $source = $Entry.Open()
    try {
        $buffer = New-Object byte[] 65536
        while (($read = $source.Read($buffer, 0, $buffer.Length)) -gt 0) {
            if ($memory.Length + $read -gt $Maximum -or $memory.Length + $read -gt $Entry.Length) { throw 'Transfer package: an entry is larger than its declared size.' }
            $memory.Write($buffer, 0, $read)
        }
        return $memory.ToArray()
    }
    finally { $source.Dispose(); $memory.Dispose() }
}

$script:PraMoveRetry = @{ MaxAttempts = [int]10; TotalMilliseconds = [int]10000 }

function Test-PraMoveRetryable {
    <# True when a failed move may succeed a moment later: access denied (UnauthorizedAccessException, or HResult 0x80070005), sharing violation (0x80070020) or lock violation (0x80070021) on the inner exception. Decided by type and HResult only, never by the text of a message. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][Exception]$Exception)
    $inner = $Exception
    while ($null -ne $inner.InnerException -and $inner -isnot [UnauthorizedAccessException] -and $inner -isnot [IO.IOException]) { $inner = $inner.InnerException }
    if ($inner -is [UnauthorizedAccessException]) { return $true }
    if ($inner -isnot [IO.IOException]) { return $false }
    $code = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int]$inner.HResult), 0)
    return ($code -eq [uint32]2147942405 -or $code -eq [uint32]2147942432 -or $code -eq [uint32]2147942433)
}

function Move-PraItemWithRetry {
    <#
    .SYNOPSIS
        Moves a folder (or, with -File, a file) and tries again for a short, bounded time when another program holds something of it (an antivirus scanning a file just written).
    .DESCRIPTION
        At most $script:PraMoveRetry.MaxAttempts attempts, with growing waits, and never longer than $script:PraMoveRetry.TotalMilliseconds in all. Only a failure that Test-PraMoveRetryable accepts is tried again; any other failure is thrown at once.
        Without -Overwrite the destination is looked at before every attempt: when it exists the move stops at once and the destination is left exactly as it is (nothing is merged, replaced or deleted).
        After the last attempt it throws -FailureMessage, or the last failure when none is given.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Source, [Parameter(Mandatory)][string]$Destination, [switch]$File, [switch]$Overwrite, [string]$FailureMessage = '')
    $limit = $script:PraMoveRetry
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $attempt = 0
    while ($true) {
        $attempt++
        if (-not $Overwrite -and ([IO.Directory]::Exists($Destination) -or [IO.File]::Exists($Destination))) { throw ('The destination {0} already exists: it is left as it is and nothing is moved onto it.' -f $Destination) }
        try {
            if ($File) { [IO.File]::Move($Source, $Destination, [bool]$Overwrite) } else { [IO.Directory]::Move($Source, $Destination) }
            return
        }
        catch {
            $failure = $_
            if (-not (Test-PraMoveRetryable -Exception $failure.Exception)) { throw $failure }
            $wait = [Math]::Min(1500, 100 * [Math]::Pow(2, $attempt - 1))
            $wait = [Math]::Min($wait, $limit.TotalMilliseconds - $clock.ElapsedMilliseconds)
            if ($attempt -ge $limit.MaxAttempts -or $wait -le 0) {
                if ($FailureMessage) { throw $FailureMessage }
                throw $failure
            }
            Start-Sleep -Milliseconds ([int]$wait)
        }
    }
}

function Get-PraImportDifferenceMessage {
    <# The refusal of an import whose batch folder is already in the backup folder and is not the package, with the way forward: what the folder may be and what to do with it. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Folder, [Parameter(Mandatory)][string]$Path)
    return ('Transfer package: the folder {0} already exists and is different from the package: refused (nothing was changed). The folder is {1}. It may come from an import that stopped, or from an older package of the same batch that this server imported before (the server that wrote the packages replaces the older one when it finishes the batch again). Look at it; if it is not needed, move it aside (do not delete it: keep it as evidence), then import the package again.' -f $Folder, $Path)
}

function Invoke-PraTransferPackage {
    <#
    .SYNOPSIS
        Verifies a transfer package (always) and extracts it (-Extract). Throws on the first problem. The ZIP stays open with
        FileShare.Read for the whole call, so it cannot change between the verification and the extraction.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [string]$Environment = '', [string]$BackupFolder = '', [switch]$Extract, [switch]$SkipSidecar, [string]$ExpectedKind = '', [scriptblock]$BeforeExtract)
    $limits = $script:PraTransferLimits
    $full = [IO.Path]::GetFullPath($Path)
    if (-not [IO.File]::Exists($full)) { throw "Transfer package: file not found: $full" }
    $stream = New-Object IO.FileStream($full, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $zip = $null; $clearZip = $null
    $created = New-Object 'Collections.Generic.List[string]'
    try {
        $zipHash = Get-PraStreamSha256 $stream
        if (-not $SkipSidecar) {
            $sidecar = $full + '.sha256'
            if (-not [IO.File]::Exists($sidecar)) {
                $packageName = [IO.Path]::GetFileName($full)
                $writer = if ($packageName.EndsWith('-for-Cloud.zip', [StringComparison]::OrdinalIgnoreCase)) { 'AD' } elseif ($packageName.EndsWith('-for-AD.zip', [StringComparison]::OrdinalIgnoreCase)) { 'cloud' } else { '' }
                throw ('Transfer package: the .sha256 file next to the package is missing. Copy {0}.sha256 from the Outbox folder of the {1}server that wrote the package, into the same folder as the .zip, then run again.' -f $packageName, $(if ($writer) { $writer + ' ' } else { '' }))
            }
            $token = ([IO.File]::ReadAllText($sidecar).Trim() -split '\s+')[0]
            if ($token -notmatch '\A[0-9a-fA-F]{64}\z' -or -not [string]::Equals($token, $zipHash, [StringComparison]::OrdinalIgnoreCase)) {
                throw 'Transfer package: the SHA-256 of the package does not match its .sha256 file (the file was changed or damaged).'
            }
        }
        [void]$stream.Seek(0, [IO.SeekOrigin]::Begin)
        $zipSource = $stream
        if (Test-PraProtectedFile -Path $full) { $clearZip = Read-PraProtectedStream -Path $full; $zipSource = $clearZip }
        try { $zip = New-Object IO.Compression.ZipArchive($zipSource, [IO.Compression.ZipArchiveMode]::Read, $true) }
        catch { throw "Transfer package: not a readable ZIP archive ($($_.Exception.Message))." }
        $entries = @($zip.Entries)
        if ($entries.Count -gt ($limits.MaxEntries + 1)) { throw 'Transfer package: too many entries.' }
        $names = New-Object 'Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
        $total = [long]0; $manifestEntry = $null
        $files = New-Object 'Collections.Generic.List[object]'
        foreach ($entry in $entries) {
            $name = [string]$entry.FullName
            $problem = Test-PraTransferEntryName $name
            if ($problem) { throw ("Transfer package: refused entry '{0}' ({1})." -f (Get-PraSafeText $name), $problem) }
            if (-not $names.Add($name)) { throw ("Transfer package: duplicate entry '{0}'." -f (Get-PraSafeText $name)) }
            $isManifest = [string]::Equals($name, 'transfer.json', [StringComparison]::Ordinal)
            $maximum = if ($isManifest) { $limits.MaxManifestBytes } else { $limits.MaxEntryBytes }
            if ($entry.Length -lt 0 -or $entry.Length -gt $maximum) { throw ("Transfer package: entry '{0}' is too large." -f (Get-PraSafeText $name)) }
            $total += $entry.Length
            if ($total -gt $limits.MaxTotalBytes) { throw 'Transfer package: the content is too large (zip bomb protection).' }
            if ($isManifest) { $manifestEntry = $entry } else { $files.Add($entry) }
        }
        if ($null -eq $manifestEntry) { throw 'Transfer package: transfer.json is missing.' }
        if (-not $files.Count) { throw 'Transfer package: no file in the package.' }
        try {
            $strict = New-Object Text.UTF8Encoding($false, $true)
            $manifest = $strict.GetString((Read-PraBoundedEntry $manifestEntry $limits.MaxManifestBytes)).TrimStart([char]0xFEFF) | ConvertFrom-PraJson
        } catch { throw "Transfer package: transfer.json is not valid ($($_.Exception.Message))." }
        $schema = Get-PraValue $manifest 'SchemaVersion' $null
        if (($schema -isnot [int] -and $schema -isnot [long]) -or [int]$schema -ne 1) { throw 'Transfer package: unsupported transfer.json SchemaVersion.' }
        $kind = [string](Get-PraValue $manifest 'Kind' '')
        if (-not (Test-PraOrdinalIn $kind @($script:PraTransferKinds.Keys))) { throw 'Transfer package: unknown package kind.' }
        if ($ExpectedKind -and -not (Test-PraOrdinalEqual $kind $ExpectedKind)) { throw ("Transfer package: this is a {0} package, a {1} package is needed here." -f $kind, (Get-PraSafeText $ExpectedKind)) }
        $packageEnvironment = [string](Get-PraValue $manifest 'Environment' '')
        if ($packageEnvironment -notmatch '\A[A-Za-z0-9_.-]{1,64}\z') { throw 'Transfer package: invalid Environment in transfer.json.' }
        if ($Environment -and -not (Test-PraOrdinalIgnoreCaseEqual $packageEnvironment $Environment)) {
            throw ("Transfer package: it was made for Environment '{0}', this configuration is '{1}': refused." -f $packageEnvironment, (Get-PraSafeText $Environment))
        }
        $batchId = [string](Get-PraValue $manifest 'BatchId' '')
        if ($batchId -notmatch '\A[0-9a-fA-F]{8,32}\z') { throw 'Transfer package: invalid BatchId in transfer.json.' }
        $createdUtc = [string](Get-PraValue $manifest 'CreatedUtc' '')
        $toolVersion = [string](Get-PraValue $manifest 'ToolVersion' '')
        if (-not $createdUtc -or $createdUtc.Length -gt 64 -or $toolVersion.Length -gt 64) { throw 'Transfer package: invalid CreatedUtc or ToolVersion in transfer.json.' }
        $nextCommand = [string](Get-PraValue $manifest 'NextCommand' '')
        if ($nextCommand.Length -gt 1000) { throw 'Transfer package: invalid NextCommand in transfer.json.' }
        # The objects of the batch that the package is for (optional): read as data, never applied by the engine; the console and the messages show them.
        $selection = ConvertFrom-PraSelectionData (Get-PraValue $manifest 'Selection' $null)
        $recordedTenant = [string](Get-PraValue $manifest 'TenantId' ''); if ($recordedTenant -notmatch '\A[0-9A-Fa-f-]{36}\z') { $recordedTenant = '' }
        $recordedSid = [string](Get-PraValue $manifest 'DomainSid' ''); if ($recordedSid -notmatch '\AS-1-5-21(-[0-9]{1,10}){3}\z') { $recordedSid = '' }
        $recordedRoot = [string](Get-PraValue $manifest 'DomainDnsRoot' ''); if ($recordedRoot -notmatch '\A[A-Za-z0-9.-]{1,255}\z') { $recordedRoot = '' }
        $listed = Get-PraValue $manifest 'Entries' @()
        $listed = @($listed)
        if (-not $listed.Count) { throw 'Transfer package: transfer.json lists no entry.' }
        $expected = New-Object 'Collections.Generic.Dictionary[string,object]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
        foreach ($item in $listed) {
            $itemName = [string](Get-PraValue $item 'Name' '')
            $itemSize = Get-PraValue $item 'Size' $null
            $itemHash = [string](Get-PraValue $item 'Sha256' '')
            $problem = Test-PraTransferEntryName $itemName
            if ($problem -or [string]::Equals($itemName, 'transfer.json', [StringComparison]::Ordinal)) { throw ("Transfer package: transfer.json lists a refused name '{0}'." -f (Get-PraSafeText $itemName)) }
            if (($itemSize -isnot [int] -and $itemSize -isnot [long]) -or [long]$itemSize -lt 0 -or $itemHash -notmatch '\A[0-9a-fA-F]{64}\z') { throw ("Transfer package: transfer.json has an invalid size or hash for '{0}'." -f (Get-PraSafeText $itemName)) }
            if ($expected.ContainsKey($itemName)) { throw ("Transfer package: transfer.json lists '{0}' twice." -f (Get-PraSafeText $itemName)) }
            $expected[$itemName] = @{ Size = [long]$itemSize; Sha256 = $itemHash.ToLowerInvariant() }
        }
        foreach ($entry in $files) {
            $name = [string]$entry.FullName
            if (-not $expected.ContainsKey($name)) { throw ("Transfer package: unexpected entry '{0}' (not listed in transfer.json)." -f (Get-PraSafeText $name)) }
            if ([long]$expected[$name].Size -ne [long]$entry.Length) { throw ("Transfer package: the size of '{0}' differs from transfer.json." -f (Get-PraSafeText $name)) }
        }
        if ($expected.Count -ne $files.Count) { throw 'Transfer package: an entry listed in transfer.json is missing from the package.' }
        $prefix = $script:PraTransferKinds[$kind].Prefix
        $folders = @($files | ForEach-Object { ([string]$_.FullName).Split('/')[0] } | Get-PraOrdinalUnique | Get-PraOrdinalSorted)
        if (@($folders | Get-PraOrdinalUnique -IgnoreCase).Count -ne $folders.Count) { throw 'Transfer package: two folders have the same name apart from letter case.' }
        foreach ($folder in $folders) { if (-not $folder.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { throw ("Transfer package: a {0} package holds {1}* folders only." -f $kind, $prefix) } }
        if (-not (Test-PraOrdinalIn ($prefix + $batchId) $folders -IgnoreCase)) { throw 'Transfer package: the folder of the batch named in transfer.json is not in the package.' }
        # Content: hash of every entry, from the stream, with a hard bound on the bytes actually produced. Nothing is written yet.
        $buffer = New-Object byte[] 1048576
        foreach ($entry in $files) {
            $name = [string]$entry.FullName
            $hasher = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
            $source = $entry.Open()
            try {
                $count = [long]0
                while (($read = $source.Read($buffer, 0, $buffer.Length)) -gt 0) {
                    $count += $read
                    if ($count -gt $entry.Length) { throw ("Transfer package: '{0}' is larger than its declared size (zip bomb protection)." -f (Get-PraSafeText $name)) }
                    $hasher.AppendData($buffer, 0, $read)
                }
                if ($count -ne $entry.Length) { throw ("Transfer package: '{0}' is shorter than its declared size." -f (Get-PraSafeText $name)) }
                $actual = ([BitConverter]::ToString($hasher.GetHashAndReset())).Replace('-', '').ToLowerInvariant()
            }
            finally { $source.Dispose(); $hasher.Dispose() }
            if (-not [string]::Equals($actual, [string]$expected[$name].Sha256, [StringComparison]::Ordinal)) { throw ("Transfer package: the content of '{0}' does not match its SHA-256 in transfer.json (tampered or damaged)." -f (Get-PraSafeText $name)) }
        }
        $info = [pscustomobject][ordered]@{
            Path = $full; Name = [IO.Path]::GetFileName($full); Valid = $true; Error = ''; Kind = $kind; Environment = $packageEnvironment
            CreatedUtc = $createdUtc; ToolVersion = $toolVersion; BatchId = $batchId; SizeBytes = [long]$stream.Length; EntryCount = [int]$files.Count
            Sha256 = $zipHash; Direction = [string]$script:PraTransferKinds[$kind].Direction; Folders = [string[]]$folders; NextCommand = $nextCommand
            Fingerprint = (Format-PraFingerprint $zipHash); TenantId = $recordedTenant; DomainSid = $recordedSid; DomainDnsRoot = $recordedRoot
            Entries = @($expected.Keys | Get-PraOrdinalSorted | ForEach-Object { [pscustomobject]@{ Name = [string]$_; Size = [long]$expected[$_].Size; Sha256 = [string]$expected[$_].Sha256 } })
            Selection = $selection
        }
        if (-not $Extract) { return $info }
        if ($null -ne $BeforeExtract) { & $BeforeExtract $info }

        # Extraction. Every target folder is decided before anything is created: an existing folder must be identical.
        if (-not $BackupFolder) { throw 'Transfer package: the backup folder is required to import.' }
        $root = [IO.Path]::GetFullPath($BackupFolder).TrimEnd('\')
        if (-not [IO.Directory]::Exists($root)) { Initialize-PraPrivateFolder -Path $root }
        $existing = New-Object 'Collections.Generic.List[string]'
        $toCreate = New-Object 'Collections.Generic.List[string]'
        foreach ($folder in $folders) {
            $target = [IO.Path]::GetFullPath([IO.Path]::Combine($root, $folder))
            if (-not $target.StartsWith($root + '\', [StringComparison]::OrdinalIgnoreCase)) { throw 'Transfer package: a folder would leave the backup folder.' }
            if ([IO.File]::Exists($target)) { throw ("Transfer package: a file exists where the folder {0} is expected." -f $folder) }
            if (-not [IO.Directory]::Exists($target)) { $toCreate.Add($folder); continue }
            $directory = New-Object IO.DirectoryInfo $target
            $refusedTag = Get-PraRefusedReparseTag $directory
            if ($refusedTag) { throw ("Transfer package: the folder {0} is a reparse point that is not accepted (tag 0x{1})." -f $folder, $refusedTag) }
            $inFolder = @($files | Where-Object { ([string]$_.FullName).StartsWith($folder + '/', [StringComparison]::Ordinal) })
            # The folder may hold more than the package: the side files that a later run writes there (proof, journal, global report data) are kept as they are.
            $listedNames = New-Object 'Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
            foreach ($entry in $inFolder) { [void]$listedNames.Add(([string]$entry.FullName).Substring($folder.Length + 1)) }
            $unlisted = @([IO.Directory]::GetFiles($target) | Where-Object { $leaf = [IO.Path]::GetFileName($_); -not $listedNames.Contains($leaf) -and (-not (Test-PraBatchSideFile $leaf) -or ([IO.File]::GetAttributes($_) -band [IO.FileAttributes]::ReparsePoint)) })
            if ([IO.Directory]::GetDirectories($target).Length -or $unlisted.Count) {
                throw (Get-PraImportDifferenceMessage -Folder $folder -Path $target)
            }
            foreach ($entry in $inFolder) {
                $diskPath = [IO.Path]::Combine($target, ([string]$entry.FullName).Substring($folder.Length + 1))
                if (-not [IO.File]::Exists($diskPath)) { throw (Get-PraImportDifferenceMessage -Folder $folder -Path $target) }
                $diskStream = [IO.File]::Open($diskPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
                try {
                    $diskHash = if ($diskStream.Length -eq [long]$entry.Length) { Get-PraStreamSha256 $diskStream } else { '' }
                } finally { $diskStream.Dispose() }
                if (-not [string]::Equals($diskHash, [string]$expected[[string]$entry.FullName].Sha256, [StringComparison]::Ordinal)) {
                    throw (Get-PraImportDifferenceMessage -Folder $folder -Path $target)
                }
            }
            $existing.Add($target)
        }
        $createdPaths = New-Object 'Collections.Generic.List[string]'
        $stagingRoot = ''
        try {
            # Everything is written in a private staging folder next to the final ones, then each folder is renamed into place (same volume: one atomic
            # step). A process killed while extracting leaves only a stale '.importing-*' folder (swept by the next import), never a half-filled batch folder.
            if ($toCreate.Count) {
                Remove-PraStaleStaging -Root $root
                $stagingRoot = [IO.Path]::Combine($root, '.importing-' + [guid]::NewGuid().ToString('N'))
                [void][IO.FileSystemAclExtensions]::Create((New-Object IO.DirectoryInfo $stagingRoot), (New-PraPrivateDirectorySecurity))
            }
            foreach ($folder in $toCreate) {
                $target = [IO.Path]::GetFullPath([IO.Path]::Combine($stagingRoot, $folder))
                $directoryInfo = New-Object IO.DirectoryInfo $target
                [void][IO.FileSystemAclExtensions]::Create($directoryInfo, (New-PraPrivateDirectorySecurity))
                if (-not ([IO.FileSystemAclExtensions]::GetAccessControl($directoryInfo)).AreAccessRulesProtected) { throw "Transfer package: folder ACL is not protected: $target" }
                foreach ($entry in @($files | Where-Object { ([string]$_.FullName).StartsWith($folder + '/', [StringComparison]::Ordinal) })) {
                    $diskPath = [IO.Path]::Combine($target, ([string]$entry.FullName).Substring($folder.Length + 1))
                    $hasher = [Security.Cryptography.IncrementalHash]::CreateHash([Security.Cryptography.HashAlgorithmName]::SHA256)
                    $source = $entry.Open()
                    $destination = New-Object IO.FileStream($diskPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
                    try {
                        $count = [long]0
                        while (($read = $source.Read($buffer, 0, $buffer.Length)) -gt 0) {
                            $count += $read
                            if ($count -gt $entry.Length) { throw 'Transfer package: an entry grew while it was extracted.' }
                            $hasher.AppendData($buffer, 0, $read); $destination.Write($buffer, 0, $read)
                        }
                        $destination.Flush($true)
                        $written = ([BitConverter]::ToString($hasher.GetHashAndReset())).Replace('-', '').ToLowerInvariant()
                    }
                    finally { $destination.Dispose(); $source.Dispose(); $hasher.Dispose() }
                    $wanted = [string]$expected[[string]$entry.FullName].Sha256
                    if ($count -ne $entry.Length -or -not [string]::Equals($written, $wanted, [StringComparison]::Ordinal)) { throw ("Transfer package: '{0}' changed while it was extracted." -f (Get-PraSafeText ([string]$entry.FullName))) }
                    # Second, independent check: the bytes that are really on disk.
                    $check = [IO.File]::Open($diskPath, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
                    try { $onDiskHash = Get-PraStreamSha256 $check } finally { $check.Dispose() }
                    if (-not [string]::Equals($onDiskHash, $wanted, [StringComparison]::Ordinal)) { throw ("Transfer package: the file {0} written to disk does not match its SHA-256." -f (Get-PraSafeText ([string]$entry.FullName))) }
                }
            }
            foreach ($folder in $toCreate) {
                $finalPath = [IO.Path]::GetFullPath([IO.Path]::Combine($root, $folder))
                Move-PraItemWithRetry -Source ([IO.Path]::Combine($stagingRoot, $folder)) -Destination $finalPath -FailureMessage ('Transfer package: the folder {0} could not be put in place: another program (often the antivirus) holds a file of it. Nothing was imported. Run the same command again.' -f $finalPath)
                $created.Add($finalPath); $createdPaths.Add($finalPath)
            }
        }
        catch {
            $failure = $_
            foreach ($path in $created) { try { [IO.Directory]::Delete($path, $true) } catch { $null = $_ } }
            throw $failure
        }
        finally { if ($stagingRoot -and [IO.Directory]::Exists($stagingRoot)) { try { [IO.Directory]::Delete($stagingRoot, $true) } catch { $null = $_ } } }
        $info | Add-Member -NotePropertyName Created -NotePropertyValue ([string[]]$createdPaths.ToArray()) -PassThru |
            Add-Member -NotePropertyName Existing -NotePropertyValue ([string[]]$existing.ToArray()) -PassThru |
            Add-Member -NotePropertyName FolderPaths -NotePropertyValue ([string[]]@($folders | ForEach-Object { [IO.Path]::Combine($root, $_) })) -PassThru
    }
    finally {
        if ($null -ne $zip) { $zip.Dispose() }
        if ($null -ne $clearZip) { $clearZip.Dispose() }
        $stream.Dispose()
    }
}

function Test-PraBatchSideFile {
    <# True for the files of a batch folder that are not a batch file, by name: the proof (State-), the journal, the data of the global report (PhaseData-, PhaseEvents-) and any checksum file. #>
    param([Parameter(Mandatory)][string]$Name)
    if ($Name.EndsWith('.sha256', [StringComparison]::OrdinalIgnoreCase)) { return $true }
    foreach ($prefix in @('State-', 'Journal-', 'PhaseData-', 'PhaseEvents-', 'RetentionProof-')) { if ($Name.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return $false
}

function Get-PraRetentionProofName {
    <# RetentionProof-<batch ID>-<UTC time>.json: the retention proof that a Check -Expect Retained writes for a Convert batch (the batch ID is the full ID of that batch). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$BatchId, [Parameter(Mandatory)][datetime]$CreatedUtc)
    if ($BatchId -notmatch '\A[0-9a-fA-F]{8,32}\z') { throw 'Retention proof: the batch ID must be 8 to 32 hexadecimal characters.' }
    return 'RetentionProof-{0}-{1}.json' -f $BatchId.ToLowerInvariant(), $CreatedUtc.ToString('yyyyMMddHHmmssfff', [Globalization.CultureInfo]::InvariantCulture)
}

$script:PraRetentionVerdicts = New-Object 'Collections.Generic.Dictionary[string,string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
foreach ($name in @('Covered', 'NotCovered', 'NoMailbox', 'Unverified', 'NotChecked')) { $script:PraRetentionVerdicts[$name] = $name }

function Write-PraRetentionProof {
    <#
    .SYNOPSIS
        Writes the retention proof of a Convert batch in a folder (with its .sha256 file): what the retention check found, per object, at this time.
    .DESCRIPTION
        -Object: ObjectGuid, Upn and Verdict: Covered, NotCovered, NoMailbox, Unverified (the object itself could not be checked: not unique, ambiguous, another account, policy unknown) or NotChecked (the run stopped before it);
        anything else is NotChecked. Each entry says its Verdict, and Covered and NoMailbox as booleans that agree with it (Covered true only for Covered, NoMailbox true only for NoMailbox).
        The file is never replaced: its name carries the time.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Folder, [Parameter(Mandatory)][string]$BatchId, [string]$SourceBackupHash = '', [Parameter(Mandatory)][string]$Environment,
        [string[]]$PolicyGuid = @(), [AllowEmptyCollection()][object[]]$Object = @(), [System.Collections.IDictionary]$Identity)
    $created = [DateTime]::UtcNow
    $entries = New-Object 'Collections.Generic.List[object]'
    $coveredCount = 0
    foreach ($item in $Object) {
        $known = $null
        if (-not $script:PraRetentionVerdicts.TryGetValue([string]$item.Verdict, [ref]$known)) { $known = 'NotChecked' }
        $covered = Test-PraOrdinalEqual $known 'Covered'
        if ($covered) { $coveredCount++ }
        $entries.Add([ordered]@{ ObjectGuid = [string]$item.ObjectGuid; Upn = [string]$item.Upn; Verdict = $known; Covered = $covered; NoMailbox = (Test-PraOrdinalEqual $known 'NoMailbox') })
    }
    $record = [ordered]@{
        SchemaVersion = 1; Kind = 'RetentionProof'; BatchId = $BatchId.ToLowerInvariant(); SourceBackupHash = $SourceBackupHash; Environment = $Environment
        CreatedUtc = $created.ToString('o'); PolicyGuid = [string[]]@($PolicyGuid | Where-Object { $_ }); ObjectCount = $entries.Count; CoveredCount = $coveredCount; Objects = $entries.ToArray()
    }
    if ($null -ne $Identity) { foreach ($identityKey in @('TenantId', 'DomainSid', 'DomainDnsRoot')) { if ($Identity.Contains($identityKey) -and [string]$Identity[$identityKey]) { $record[$identityKey] = [string]$Identity[$identityKey] } } }
    Initialize-PraPrivateFolder -Path $Folder
    $path = Join-Path ([IO.Path]::GetFullPath($Folder)) (Get-PraRetentionProofName -BatchId $BatchId -CreatedUtc $created)
    $stream = New-Object IO.FileStream($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes(($record | ConvertTo-Json -Depth 6)); $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    $hash = Write-PraFileChecksum -Path $path
    return [pscustomobject][ordered]@{ Path = $path; Sidecar = ($path + '.sha256'); Sha256 = $hash; ObjectCount = $entries.Count; CoveredCount = $coveredCount; CreatedUtc = $created; Fingerprint = (Format-PraFingerprint $hash) }
}

function Read-PraRetentionProofFile {
    <#
    .SYNOPSIS
        Reads one retention proof file: its checksum file must be there and match, and the content must be a retention proof of the right shape. Never throws.
    .DESCRIPTION
        The file is read once (at most 64 MB); the SHA-256 and the content are those same bytes. Every entry must have a Verdict (Covered, NotCovered, Unverified, NotChecked or NoMailbox), a boolean Covered and a boolean NoMailbox that agree with it, an ObjectGuid that is
        a GUID when it has one, and no entry may repeat an object (by ObjectGuid, or by UPN): otherwise the proof is not valid and Reason says which entry. Refusal tells what to do about a proof that is not valid: CopyAgain (the file or
        its .sha256 file is missing, still being copied, damaged or unreadable) or RunCheck (the content is not a proof that this version accepts).
    .OUTPUTS
        Valid, Transient (the file could not be read: not a statement about its content), Refusal, Reason, Path, Sha256 (of the bytes read, whenever they were read), BatchId, Environment, CreatedUtc (UTC), SourceBackupHash, PolicyGuid, ObjectCount,
        CoveredCount, NoMailboxCount and Objects (Guid, HasGuid, Upn, Verdict, Covered, NoMailbox).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $result = [pscustomobject][ordered]@{ Valid = $false; Transient = $false; Refusal = ''; Reason = ''; Path = $Path; Sha256 = ''; BatchId = ''; Environment = ''; CreatedUtc = [datetime]::MinValue; SourceBackupHash = ''; PolicyGuid = [string[]]@(); ObjectCount = 0; CoveredCount = 0; NoMailboxCount = 0; Objects = @(); TenantId = ''; DomainSid = ''; DomainDnsRoot = '' }
    $refuse = { param([string]$Why, [string]$Action) $result.Reason = $Why; $result.Refusal = $Action; $result }
    try {
        $limit = 64MB
        $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        try {
            $length = $stream.Length
            if ($length -lt 2 -or $length -gt $limit) { return (& $refuse 'its size is not acceptable (a retention proof is at most 64 MB)' 'CopyAgain') }
            $bytes = New-Object byte[] ([int]$length)
            $got = 0
            while ($got -lt $bytes.Length) { $count = $stream.Read($bytes, $got, $bytes.Length - $got); if ($count -le 0) { break }; $got += $count }
            if ($got -ne $bytes.Length) { $result.Transient = $true; return (& $refuse 'it changed while it was being read' 'CopyAgain') }
        }
        finally { $stream.Dispose() }
        $actual = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
        $result.Sha256 = $actual
        $sidecar = $Path + '.sha256'
        if (-not [IO.File]::Exists($sidecar)) { return (& $refuse 'its .sha256 file is missing (the copy may not be finished)' 'CopyAgain') }
        $token = ([IO.File]::ReadAllText($sidecar).Trim() -split '\s+')[0]
        if ($token -notmatch '\A[0-9a-fA-F]{64}\z' -or -not (Test-PraOrdinalIgnoreCaseEqual $token $actual)) { return (& $refuse 'its SHA-256 does not match its .sha256 file (the file was changed or damaged)' 'CopyAgain') }
        $content = (New-Object Text.UTF8Encoding($false)).GetString($bytes).TrimStart([char]0xFEFF)
        $data = $content | ConvertFrom-PraJson
        if (-not (Test-PraOrdinalEqual ([string](Get-PraValue $data 'Kind' '')) 'RetentionProof') -or [int](Get-PraValue $data 'SchemaVersion' 0) -ne 1) { return (& $refuse 'it is not a retention proof of this version' 'RunCheck') }
        $created = [datetime]::MinValue
        if (-not [datetime]::TryParse([string](Get-PraValue $data 'CreatedUtc' ''), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref]$created)) { return (& $refuse 'its time is not readable' 'RunCheck') }
        $objects = @($(if ($null -ne $data.PSObject.Properties['Objects']) { $data.Objects }) | Where-Object { $null -ne $_ })
        $entries = New-Object 'Collections.Generic.List[object]'
        $seenGuid = New-Object 'Collections.Generic.HashSet[guid]'
        $seenUpn = New-Object 'Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
        $covered = 0; $noMailbox = 0; $position = 0
        foreach ($entry in $objects) {
            $position++
            $guidText = [string](Get-PraValue $entry 'ObjectGuid' ''); $upn = [string](Get-PraValue $entry 'Upn' '')
            $guid = [guid]::Empty
            if ($guidText -and (-not [guid]::TryParse($guidText, [ref]$guid) -or $guid -eq [guid]::Empty)) { return (& $refuse ('entry {0} has an ObjectGuid that is not a GUID' -f $position) 'RunCheck') }
            if (-not $guidText -and -not $upn) { return (& $refuse ('entry {0} names no object (no ObjectGuid and no Upn)' -f $position) 'RunCheck') }
            $isCovered = Get-PraValue $entry 'Covered' $null; $isNoMailbox = Get-PraValue $entry 'NoMailbox' $null
            if ($isCovered -isnot [bool] -or $isNoMailbox -isnot [bool]) { return (& $refuse ('entry {0} does not say true or false for Covered and NoMailbox' -f $position) 'RunCheck') }
            if ($isCovered -and $isNoMailbox) { return (& $refuse ('entry {0} says both Covered and NoMailbox' -f $position) 'RunCheck') }
            $verdict = [string](Get-PraValue $entry 'Verdict' '')
            if (-not $verdict) { return (& $refuse ('entry {0} has no Verdict: the Check of this version writes one for every object' -f $position) 'RunCheck') }
            if (-not (Test-PraOrdinalIn $verdict @('Covered', 'NotCovered', 'Unverified', 'NotChecked', 'NoMailbox'))) { return (& $refuse ('entry {0} has an unknown Verdict' -f $position) 'RunCheck') }
            if (((Test-PraOrdinalEqual $verdict 'Covered') -xor $isCovered) -or ((Test-PraOrdinalEqual $verdict 'NoMailbox') -xor $isNoMailbox)) { return (& $refuse ('entry {0}: its Verdict {1} does not agree with its Covered and NoMailbox' -f $position, $verdict) 'RunCheck') }
            if ($guidText -and -not $seenGuid.Add($guid)) { return (& $refuse ('the object {0} is in the proof more than once (entry {1})' -f $guid, $position) 'RunCheck') }
            if ($upn -and -not $seenUpn.Add($upn)) { return (& $refuse ('the UPN {0} is in the proof more than once (entry {1})' -f $upn, $position) 'RunCheck') }
            if ($isCovered) { $covered++ }
            if ($isNoMailbox) { $noMailbox++ }
            $entries.Add([pscustomobject]@{ Guid = $guid; HasGuid = [bool]$guidText; Upn = $upn; Verdict = $verdict; Covered = [bool]$isCovered; NoMailbox = [bool]$isNoMailbox })
        }
        $result.BatchId = [string](Get-PraValue $data 'BatchId' ''); $result.Environment = [string](Get-PraValue $data 'Environment' ''); $result.SourceBackupHash = [string](Get-PraValue $data 'SourceBackupHash' '')
        $result.CreatedUtc = $created.ToUniversalTime(); $result.PolicyGuid = [string[]]@(if ($null -ne $data.PSObject.Properties['PolicyGuid']) { $data.PolicyGuid })
        $result.Objects = $entries.ToArray(); $result.ObjectCount = $entries.Count; $result.CoveredCount = $covered; $result.NoMailboxCount = $noMailbox
        $result.TenantId = [string](Get-PraValue $data 'TenantId' ''); $result.DomainSid = [string](Get-PraValue $data 'DomainSid' ''); $result.DomainDnsRoot = [string](Get-PraValue $data 'DomainDnsRoot' '')
        $result.Valid = $true
    }
    catch { $result.Transient = $true; $result.Reason = 'it cannot be read (' + (([string]$_.Exception.Message) -replace '\s+', ' ') + ')'; $result.Refusal = 'CopyAgain' }
    return $result
}

function Test-PraRetentionCheckRecord {
    <# True when a Recover checks the retention of the object of this record: the record carries the retention tag and the cloud mailbox is not kept on purpose (-PreserveCloudMailbox). The gate of the run and the console use this one rule. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Record, [bool]$PreserveCloudMailbox = $false)
    return ((-not $PreserveCloudMailbox) -and [bool](Get-PraValue (Get-PraValue $Record 'Retention' $null) 'Enabled' $false))
}

function Test-PraCloudMailboxKept {
    <# True when a Recover leaves the cloud mailbox of the object on purpose: a shared mailbox, in a Recover, when SharedMailbox.KeepCloudSharedOnRecover is on. The plan of the run and the console use this one rule. #>
    [CmdletBinding()]
    param([bool]$IsShared, [string]$Operation, [bool]$KeepCloudShared)
    return ($IsShared -and (Test-PraOrdinalIgnoreCaseEqual $Operation 'Recover') -and $KeepCloudShared)
}

function Get-PraBatchApplyState {
    <#
    .SYNOPSIS
        Whether a Convert batch folder shows that Active Directory was written by the batch: Applied, NotApplied (nothing was written) or Unknown (a batch of the first schema: it has no AD proof to tell).
    .DESCRIPTION
        NotApplied: the folder is marked NOT-APPLIED, or it has no State file (AD proof) and its journal, if any, has no line of a write (Set-ADUser, Add-ADGroupMember or Remove-ADGroupMember that was started
        or applied). That is what a run that was stopped (a hard kill, a closed window) before its first AD write leaves behind: the backup only. Read only; never throws.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Folder, [Parameter(Mandatory)][string]$BatchId, [int]$SchemaVersion = 2)
    try {
        if ([IO.File]::Exists((Join-Path $Folder 'NOT-APPLIED.txt'))) { return 'NotApplied' }
        if ($SchemaVersion -lt 2) { return 'Unknown' }
        if ([IO.File]::Exists((Join-Path $Folder ('State-' + $BatchId + '.json')))) { return 'Applied' }
        $journal = Join-Path $Folder ('Journal-' + $BatchId + '.jsonl')
        if ([IO.File]::Exists($journal)) {
            $lines = ([IO.File]::ReadLines($journal)).GetEnumerator()
            try {
                while ($lines.MoveNext()) {
                    $line = $lines.Current
                    if (($line.Contains('"Status":"Started"') -or $line.Contains('"Status":"Applied"')) -and ($line.Contains('"Operation":"Set-ADUser"') -or $line.Contains('"Operation":"Add-ADGroupMember"') -or $line.Contains('"Operation":"Remove-ADGroupMember"'))) { return 'Applied' }
                }
            }
            finally { $lines.Dispose() }
        }
        return 'NotApplied'
    }
    catch { return 'Unknown' }
}

function Find-PraRetentionProofEntry {
    <# The entry of a proof for an object of a Recover: by ObjectGuid; the UPN counts only for an entry that has no ObjectGuid (a row without ObjectGuid is found by its UPN). $null when the proof does not list the object. #>
    param([Parameter(Mandatory)]$Index, [Parameter(Mandatory)]$Item)
    $entry = $null
    $itemUpn = [string](Get-PraValue $Item 'UserPrincipalName' ''); $itemGuidText = [string](Get-PraValue $Item 'ObjectGuid' '')
    $itemGuid = [guid]::Empty
    if ($itemGuidText -and [guid]::TryParse($itemGuidText, [ref]$itemGuid) -and $itemGuid -ne [guid]::Empty) {
        if (-not $Index.ByGuid.TryGetValue($itemGuid, [ref]$entry)) { $entry = $null; if ($itemUpn) { [void]$Index.ByUpnWithoutGuid.TryGetValue($itemUpn, [ref]$entry) } }
    }
    elseif ($itemUpn) { [void]$Index.ByUpn.TryGetValue($itemUpn, [ref]$entry) }
    return $entry
}

function Test-PraProofNamed {
    <# True when a proof file is the one the operator named with -IgnoreProof: a full path (compared ordinally, ignoring the case) or a file name. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Name)
    $wanted = $Name.Trim().Trim('"').Trim("'")
    if (-not $wanted) { return $false }
    if ($wanted.Contains('\') -or $wanted.Contains('/')) {
        try { return (Test-PraOrdinalIgnoreCaseEqual ([IO.Path]::GetFullPath($wanted, (Get-Location -PSProvider FileSystem).ProviderPath)) $Path) } catch { return $false }
    }
    return (Test-PraOrdinalIgnoreCaseEqual ([IO.Path]::GetFileName($Path)) $wanted)
}

function Get-PraRetentionProof {
    <#
    .SYNOPSIS
        The retention proof that lets a Recover go on when Exchange Online cannot be asked: the NEWEST proof of the Convert batch in these folders, and what it says about each object.
    .DESCRIPTION
        Read only. Only one proof decides: the newest, by the time in its name (ties by name), after the copies of one proof (the same SHA-256, in the Inbox and in the batch folder) are counted once. If that newest proof is
        not usable (unreadable or still being copied, damaged, without its .sha256 file, dated in the future, too old, of another batch, Environment, copy of the batch file or policy, or its name does not say the time of its content) nothing is accepted and
        Refusal says what to do: CopyAgain, Clock, PolicyMismatch or RunCheck, and RefusedPath names the file. The same name in two folders with different content is settled the same way every time: the copy that is valid and named after its content first, then the full path. An older proof never stands in. -Row (objects with ObjectGuid and UserPrincipalName): the objects of the Recover. Complete is true when the newest proof says Covered (or
        NoMailbox: nothing to retain) for every one of them; Missing lists the others (UPN, else ObjectGuid) and Blocked says why (NotCovered, Unverified, NotChecked, or NotListed). Without -Row, Complete says that every object of the proof is covered.
        An object is found by its ObjectGuid; its UPN counts only for a proof entry that has no ObjectGuid. -SourceBackupHash (the hash of the Convert batch file) and -PolicyGuid (Retention.PolicyGuid, when the configuration
        sets one) must agree with the proof; a -PolicyGuid that is not a GUID refuses it (PolicyGuidInvalid). -IgnoreProof (a file name, or a full path) leaves out the one proof it names, as if the file was not there;
        Ignored holds its full path.
    .OUTPUTS
        Found (the newest proof is usable), Complete, Refusal, Reason, Path, Sha256, CreatedUtc, AgeHours, ObjectCount, CoveredCount, NoMailboxCount (the objects of the whole proof that have no mailbox, like CoveredCount and ObjectCount), NoMailbox (those of them that this call asks about: all of them without -Row), Missing, Blocked (Upn, ObjectGuid, Verdict, Proof),
        PolicyGuid, Proofs (the proof that decided: Path, Sha256, CreatedUtc, PolicyGuid, ObjectCount), FutureDated, PolicyGuidInvalid, Candidates (files looked at, copies included) and Duplicates (copies counted once).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][string[]]$Folder, [Parameter(Mandatory)][string]$BatchId, [Parameter(Mandatory)][string]$Environment,
        [ValidateRange(1, 720)][int]$MaxAgeHours = 24, [AllowEmptyCollection()][object[]]$Row, [hashtable]$Cache, [string]$SourceBackupHash = '', [string]$PolicyGuid = '', [string]$IgnoreProof = '', [string[]]$ExcludePath = @())
    $result = [pscustomobject][ordered]@{ Found = $false; Complete = $false; Refusal = ''; Reason = ''; Path = ''; Sha256 = ''; CreatedUtc = [datetime]::MinValue; AgeHours = [double]0; ObjectCount = 0; CoveredCount = 0; NoMailboxCount = 0; NoMailbox = @(); Missing = [string[]]@(); Blocked = @(); PolicyGuid = [string[]]@(); Proofs = @(); FutureDated = $false; PolicyGuidInvalid = $false; RefusedPath = ''; Candidates = 0; Duplicates = 0
        Fingerprint = ''; Ignored = [string[]]@(); IgnoreNotApplied = ''; TenantId = ''; DomainSid = ''; DomainDnsRoot = '' }
    $wantedPolicy = [guid]::Empty
    if ($PolicyGuid -and (-not [guid]::TryParse($PolicyGuid, [ref]$wantedPolicy) -or $wantedPolicy -eq [guid]::Empty)) {
        $result.PolicyGuidInvalid = $true; $result.Refusal = 'PolicyGuid'
        $result.Reason = 'Retention.PolicyGuid of this configuration ({0}) is not a GUID, so no proof can be matched to the policy' -f $PolicyGuid
        return $result
    }
    $id = $BatchId.ToLowerInvariant()
    $namePattern = '\ARetentionProof-' + [regex]::Escape($id) + '-(?<time>[0-9]{17})\.json\z'
    $files = New-Object 'Collections.Generic.List[object]'
    $seen = New-Object 'Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    foreach ($directory in $Folder) {
        if (-not $directory -or -not [IO.Directory]::Exists($directory)) { continue }
        foreach ($file in [IO.Directory]::GetFiles($directory, 'RetentionProof-' + $id + '-*.json')) {
            $leaf = [IO.Path]::GetFileName($file); $match = [regex]::Match($leaf, $namePattern, [Text.RegularExpressions.RegexOptions]::IgnoreCase)
            if ($match.Success -and $seen.Add([IO.Path]::GetFullPath($file))) {
                if (Test-PraOrdinalIn ([IO.Path]::GetFullPath($file)) @($ExcludePath) -IgnoreCase) { continue }
                $nameDate = [datetime]::MinValue
                $nameValid = [datetime]::TryParseExact($match.Groups['time'].Value, 'yyyyMMddHHmmssfff', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$nameDate)
                $files.Add([pscustomobject]@{ Path = [IO.Path]::GetFullPath($file); Name = $leaf; NameTime = $match.Groups['time'].Value; NameValid = $nameValid })
            }
        }
    }
    $result.Candidates = $files.Count
    if (-not $files.Count) {
        $result.Refusal = 'RunCheck'
        $result.Reason = if (@($ExcludePath).Count) { 'no retention proof of this batch is left once the one skipped by -IgnoreProof is set aside' } else { 'no retention proof of this batch was found' }
        return $result
    }
    $now = [DateTime]::UtcNow
    $read = New-Object 'Collections.Generic.List[object]'
    foreach ($candidate in $files) {
        $stamp = ''
        if ($null -ne $Cache) {
            $info = New-Object IO.FileInfo $candidate.Path; $sidecarText = ''
            try { $sidecarText = [IO.File]::ReadAllText($candidate.Path + '.sha256').Trim() } catch { $sidecarText = '' }
            $stamp = '{0}|{1}|{2}|{3}|{4}' -f $candidate.Path, $info.Length, $info.LastWriteTimeUtc.Ticks, (New-Object IO.FileInfo ($candidate.Path + '.sha256')).LastWriteTimeUtc.Ticks, $sidecarText
        }
        $content = $null
        if ($stamp -and $Cache.ContainsKey($stamp)) { $content = $Cache[$stamp] } else { $content = Read-PraRetentionProofFile -Path $candidate.Path; if ($stamp -and -not $content.Transient) { $Cache[$stamp] = $content } }
        $nameMatches = $content.Valid -and $candidate.NameValid -and (Test-PraOrdinalEqual $content.CreatedUtc.ToString('yyyyMMddHHmmssfff', [Globalization.CultureInfo]::InvariantCulture) $candidate.NameTime)
        $read.Add([pscustomobject]@{ File = $candidate; Read = $content; NameMatches = $nameMatches; SortKey = ($(if ($candidate.NameValid) { '0' } else { '1' }) + '|' + $candidate.NameTime + '|' + $candidate.Name.ToLowerInvariant()); TieKey = ($(if ($content.Valid -and $nameMatches) { '0' } else { '1' }) + '|' + $candidate.Path.ToLowerInvariant()) })
    }
    # The copies of one proof (the same SHA-256) count once; the copy that is valid and named after its content is kept.
    $kept = New-Object 'Collections.Generic.List[object]'
    $bySha = New-Object 'Collections.Generic.Dictionary[string,int]' -ArgumentList ([StringComparer]::Ordinal)
    foreach ($item in $read) {
        $sha = [string]$item.Read.Sha256
        if ($sha -and $bySha.ContainsKey($sha)) {
            $result.Duplicates++
            $at = $bySha[$sha]; $current = $kept[$at]
            if ((($item.Read.Valid -and $item.NameMatches) -and -not ($current.Read.Valid -and $current.NameMatches)) -or ($item.Read.Valid -and -not $current.Read.Valid)) { $kept[$at] = $item }
            continue
        }
        if ($sha) { $bySha[$sha] = $kept.Count }
        $kept.Add($item)
    }
    # The newest is the greatest time in the name, then the name (a name that carries a time that does not exist counts as newer than any other, so that it always blocks); the same name in two folders with different content is settled the same way every time: the copy that is valid and named after its content, then the full path.
    $ordered = @($kept | Get-PraOrdinalSorted -Property SortKey -Descending)
    $newest = $ordered[0]
    $tied = @($ordered | Where-Object { [string]::Equals([string]$_.SortKey, [string]$newest.SortKey, [StringComparison]::Ordinal) })
    if ($tied.Count -gt 1) { $newest = @($tied | Get-PraOrdinalSorted -Property TieKey)[0] }
    $why = ''; $action = 'RunCheck'
    $proof = $newest.Read
    if (-not $proof.Valid) { $why = $proof.Reason; $action = $proof.Refusal }
    elseif (-not $newest.NameMatches) {
        $nameDate = [datetime]::MinValue
        $says = if ([datetime]::TryParseExact($newest.File.NameTime, 'yyyyMMddHHmmssfff', [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$nameDate)) { 'its name says it was made at {0} UTC' -f $nameDate.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) } else { 'its name carries a time that does not exist ({0})' -f $newest.File.NameTime }
        $why = ('{0} but its content says {1} UTC (the file was renamed)' -f $says, $proof.CreatedUtc.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture))
    }
    elseif (-not (Test-PraOrdinalIgnoreCaseEqual $proof.BatchId $id)) { $why = 'it was made for another batch' }
    elseif (-not (Test-PraOrdinalIgnoreCaseEqual $proof.Environment $Environment)) { $why = ('it was made for the Environment {0}, this configuration is {1}' -f $proof.Environment, $Environment) }
    elseif ($SourceBackupHash -and -not (Test-PraOrdinalIgnoreCaseEqual $proof.SourceBackupHash $SourceBackupHash)) { $why = 'it was made from another copy of the Convert batch file (its SourceBackupHash is not the hash of this batch file)' }
    elseif ($PolicyGuid -and -not (@($proof.PolicyGuid | Where-Object { $parsed = [guid]::Empty; [guid]::TryParse([string]$_, [ref]$parsed) -and $parsed.Equals($wantedPolicy) }).Count)) { $why = ('it was made for another retention policy (its PolicyGuid {0} is not Retention.PolicyGuid {1} of this configuration)' -f $(if (@($proof.PolicyGuid).Count) { @($proof.PolicyGuid) -join ', ' } else { 'none recorded' }), $PolicyGuid); $action = 'PolicyMismatch'; $result.PolicyGuid = $proof.PolicyGuid }
    elseif ($proof.CreatedUtc -gt $now.AddMinutes(5)) { $why = 'its time is in the future (the clocks of the two servers differ by more than 5 minutes)'; $action = 'Clock'; $result.FutureDated = $true }
    elseif (($now - $proof.CreatedUtc).TotalHours -gt $MaxAgeHours) { $why = ('it is {0} hours old, the limit is {1} (Retention.ProofMaxAgeHours)' -f ($now - $proof.CreatedUtc).TotalHours.ToString('0.#', [Globalization.CultureInfo]::InvariantCulture), $MaxAgeHours) }
    if ($IgnoreProof -and (Test-PraProofNamed -Path ([string]$newest.File.Path) -Name $IgnoreProof)) {
        if ($why) {
            # Only a proof that the reader refuses can be skipped: its answer is then the proof that follows it, and a usable proof is never set aside to let an older one decide.
            $again = @{ Folder = $Folder; BatchId = $BatchId; Environment = $Environment; MaxAgeHours = $MaxAgeHours; SourceBackupHash = $SourceBackupHash; PolicyGuid = $PolicyGuid; IgnoreProof = $IgnoreProof; ExcludePath = [string[]](@($ExcludePath) + [string]$newest.File.Path) }
            if ($PSBoundParameters.ContainsKey('Row') -and $null -ne $Row) { $again['Row'] = $Row }
            if ($null -ne $Cache) { $again['Cache'] = $Cache }
            $next = Get-PraRetentionProof @again
            $next.Ignored = [string[]]@(@([string]$newest.File.Path) + @($next.Ignored))
            return $next
        }
        $result.IgnoreNotApplied = [string]$newest.File.Path
    }
    if ($why) { $result.Reason = ('{0}: {1}' -f $newest.File.Path, $why); $result.Refusal = $action; $result.RefusedPath = [string]$newest.File.Path; return $result }
    $result.Found = $true; $result.Path = $proof.Path; $result.Sha256 = $proof.Sha256; $result.CreatedUtc = $proof.CreatedUtc; $result.AgeHours = [Math]::Max(0.0, ($now - $proof.CreatedUtc).TotalHours)
    $result.ObjectCount = $proof.ObjectCount; $result.CoveredCount = $proof.CoveredCount; $result.NoMailboxCount = $proof.NoMailboxCount; $result.PolicyGuid = $proof.PolicyGuid
    $result.Fingerprint = Format-PraFingerprint ([string]$proof.Sha256); $result.TenantId = [string]$proof.TenantId; $result.DomainSid = [string]$proof.DomainSid; $result.DomainDnsRoot = [string]$proof.DomainDnsRoot
    $result.Proofs = @([pscustomobject]@{ Path = [string]$proof.Path; Sha256 = [string]$proof.Sha256; CreatedUtc = $proof.CreatedUtc; PolicyGuid = [string[]]@($proof.PolicyGuid); ObjectCount = [int]$proof.ObjectCount; Fingerprint = $result.Fingerprint; CoveredCount = [int]$proof.CoveredCount })
    $withRows = $PSBoundParameters.ContainsKey('Row') -and $null -ne $Row
    if (-not $withRows) {
        $open = @($proof.Objects | Where-Object { -not ($_.Covered -or $_.NoMailbox) })
        $result.Complete = ($proof.ObjectCount -gt 0 -and $open.Count -eq 0)
        if (-not $result.Complete) { $result.Refusal = 'RunCheck'; $result.Reason = '{0} of the {1} object(s) of the proof are not covered' -f ($proof.ObjectCount - $proof.CoveredCount - $proof.NoMailboxCount), $proof.ObjectCount }
        $result.NoMailbox = @($proof.Objects | Where-Object { $_.NoMailbox } | ForEach-Object { [pscustomobject]@{ ObjectGuid = $(if ($_.HasGuid) { $_.Guid.ToString() } else { '' }); Upn = $_.Upn } })
        return $result
    }
    $index = [pscustomobject]@{ ByGuid = (New-Object 'Collections.Generic.Dictionary[guid,object]'); ByUpnWithoutGuid = (New-Object 'Collections.Generic.Dictionary[string,object]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)); ByUpn = (New-Object 'Collections.Generic.Dictionary[string,object]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)) }
    foreach ($entry in $proof.Objects) {
        if ($entry.HasGuid) { $index.ByGuid[$entry.Guid] = $entry } elseif ($entry.Upn) { $index.ByUpnWithoutGuid[$entry.Upn] = $entry }
        if ($entry.Upn) { $index.ByUpn[$entry.Upn] = $entry }
    }
    $missing = New-Object 'Collections.Generic.List[string]'; $blocked = New-Object 'Collections.Generic.List[object]'; $without = New-Object 'Collections.Generic.List[object]'
    $proofName = [IO.Path]::GetFileName([string]$proof.Path)
    foreach ($item in $Row) {
        $itemUpn = [string](Get-PraValue $item 'UserPrincipalName' ''); $itemGuidText = [string](Get-PraValue $item 'ObjectGuid' '')
        $entry = Find-PraRetentionProofEntry -Index $index -Item $item
        if ($null -ne $entry -and ($entry.Covered -or $entry.NoMailbox)) {
            if ($entry.NoMailbox) { $without.Add([pscustomobject]@{ ObjectGuid = $itemGuidText; Upn = $itemUpn }) }
            continue
        }
        $missing.Add($(if ($itemUpn) { $itemUpn } else { $itemGuidText }))
        $blocked.Add([pscustomobject]@{ Upn = $itemUpn; ObjectGuid = $itemGuidText; Verdict = $(if ($null -eq $entry) { 'NotListed' } else { [string]$entry.Verdict }); Proof = $proofName })
    }
    $result.Missing = [string[]]$missing.ToArray(); $result.Blocked = $blocked.ToArray(); $result.NoMailbox = $without.ToArray(); $result.Complete = ($missing.Count -eq 0)
    if (-not $result.Complete) { $result.Refusal = 'RunCheck'; $result.Reason = '{0} of the {1} object(s) of this Recover are not covered in it' -f $missing.Count, @($Row).Count }
    return $result
}

function Get-PraConvertCloudDone {
    <#
    .SYNOPSIS
        The objects whose cloud part of the Convert (or, with -Action Recover, of the Recover) is recorded as complete: from the PhaseData files of the batch folder (checksum, Kind, Environment and batch are checked; a file that fails is ignored).
        The batch is compared on its first 8 characters, the way a phase records it.
    .OUTPUTS
        Known (at least one cloud phase was read) and Done (a set of ObjectGuid, any letter case).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Folder, [Parameter(Mandatory)][string]$BatchId, [string]$Environment = '', [ValidateSet('Convert', 'Recover')][string]$Action = 'Convert')
    $wantedBatch = $BatchId.Substring(0, [Math]::Min(8, $BatchId.Length))
    $done = New-Object 'Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    $known = $false
    if ($Folder -and [IO.Directory]::Exists($Folder)) {
        $files = [string[]][IO.Directory]::GetFiles($Folder, $script:PraPhaseFilter)
        if ($files.Length -gt 1) { [Array]::Sort([Array]$files, [Collections.IComparer][StringComparer]::Ordinal) }
        if ($files.Length -gt $script:PraPhaseLimits.MaxFiles) { $files = [string[]]@($files[($files.Length - $script:PraPhaseLimits.MaxFiles)..($files.Length - 1)]) }
        foreach ($file in $files) {
            try {
                $length = ([IO.FileInfo]$file).Length
                if ($length -lt 2 -or $length -gt $script:PraPhaseLimits.MaxBytes -or -not [IO.File]::Exists($file + '.sha256')) { continue }
                $bytes = [IO.File]::ReadAllBytes($file)
                $digest = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($bytes)).ToLowerInvariant()
                $token = ([IO.File]::ReadAllText($file + '.sha256').Trim() -split '\s+')[0]
                if ($token -notmatch '\A[0-9a-fA-F]{64}\z' -or -not (Test-PraOrdinalIgnoreCaseEqual $token $digest)) { continue }
                $record = $(if (Test-PraProtectedFile -Path $file) { Read-PraFileText -Path $file } else { (New-Object Text.UTF8Encoding($false)).GetString($bytes) }) | ConvertFrom-PraJson
                if (-not (Test-PraOrdinalEqual ([string](Get-PraValue $record 'Kind' '')) 'PhaseData')) { continue }
                if ($Environment -and -not (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $record 'Environment' '')) $Environment)) { continue }
                $recordBatch = [string](Get-PraValue $record 'BatchId' '')
                if (-not (Test-PraOrdinalIgnoreCaseEqual $recordBatch.Substring(0, [Math]::Min(8, $recordBatch.Length)) $wantedBatch)) { continue }
                $phase = Get-PraValue $record 'Phase' $null
                if (-not (Test-PraOrdinalEqual ([string](Get-PraValue $phase 'Action' '')) $Action) -or -not (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $phase 'Mode' '')) 'Apply') -or
                    -not (Test-PraOrdinalIn ([string](Get-PraValue $phase 'Phase' '')) @('Cloud', 'Both') -IgnoreCase)) { continue }
                $known = $true
                $listed = Get-PraValue $record 'Objects' @()
                foreach ($object in @($listed)) { if (Test-PraOrdinalEqual ([string](Get-PraValue $object 'CloudStatus' '')) 'Success') { [void]$done.Add([string](Get-PraValue $object 'ObjectGuid' '')) } }
            }
            catch { $null = $_ }
        }
    }
    return [pscustomobject]@{ Known = $known; Done = $done }
}

function Get-PraTransferPackage {
    <#
    .SYNOPSIS
        Read-only check of a transfer package (nothing is written, nothing is thrown for a bad package).
    .OUTPUTS
        Path, Name, Valid, Error, Kind, Environment, CreatedUtc, ToolVersion, BatchId, SizeBytes, EntryCount, Sha256, Direction ('ToCloud' or 'ToAD'),
        Folders, NextCommand. Valid is $true only when the sidecar, the manifest, the Environment (when given) and every entry hash are verified.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [string]$Environment = '')
    $result = [pscustomobject][ordered]@{
        Path = $Path; Name = ''; Valid = $false; Error = ''; Kind = ''; Environment = ''; CreatedUtc = ''; ToolVersion = ''; BatchId = ''
        SizeBytes = [long]0; EntryCount = 0; Sha256 = ''; Direction = ''; Folders = [string[]]@(); NextCommand = ''
        Fingerprint = ''; TenantId = ''; DomainSid = ''; DomainDnsRoot = ''; Entries = @(); Selection = [pscustomobject]@{ Identity = ''; Scope = ''; Note = '' }
    }
    try {
        $result.Path = [IO.Path]::GetFullPath($Path); $result.Name = [IO.Path]::GetFileName($result.Path)
        if ([IO.File]::Exists($result.Path)) { $result.SizeBytes = ([IO.FileInfo]$result.Path).Length }
        return (Invoke-PraTransferPackage -Path $Path -Environment $Environment)
    }
    catch { $result.Error = $_.Exception.Message; return $result }
}

function Import-PraTransferPackage {
    <#
    .SYNOPSIS
        Verifies a transfer package and extracts its folders, as private folders with their original names, under the backup folder.
    .PARAMETER BeforeExtract
        A script block called with the verified package (its report) after every check and before anything is written; it may throw to refuse the package.
    .DESCRIPTION
        Throws when anything is wrong. A folder that already exists is accepted (Existing) when every file of the package is in it unchanged and
        the only other files are side files (Test-PraBatchSideFile: proof, journal, global report data, checksums), which are never replaced; any other difference is refused
        and nothing is written. Returns Kind, BatchId, Folders (full paths), Created, Existing.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$BackupFolder, [Parameter(Mandatory)][string]$Environment, [string]$ExpectedKind = '', [scriptblock]$BeforeExtract)
    $info = Invoke-PraTransferPackage -Path $Path -Environment $Environment -BackupFolder $BackupFolder -Extract -ExpectedKind $ExpectedKind -BeforeExtract $BeforeExtract
    return [pscustomobject][ordered]@{
        Kind = $info.Kind; BatchId = $info.BatchId; Folders = [string[]]$info.FolderPaths; Created = [string[]]$info.Created; Existing = [string[]]$info.Existing
        Name = $info.Name; Direction = $info.Direction; Sha256 = $info.Sha256; Fingerprint = $info.Fingerprint; CreatedUtc = $info.CreatedUtc; Entries = @($info.Entries); Selection = $info.Selection
        TenantId = $info.TenantId; DomainSid = $info.DomainSid; DomainDnsRoot = $info.DomainDnsRoot
    }
}

function Get-PraImportMarkerPath {
    <# The files that a verified import writes outside the batch folders: Imported\<batch id>.txt and the verified marker of each extracted folder. #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)][string]$BackupFolder, [Parameter(Mandatory)][string]$BatchId, [string[]]$FolderPath = @())
    $paths = New-Object 'Collections.Generic.List[string]'
    $paths.Add((Join-Path (Join-Path $BackupFolder 'Imported') ($BatchId.ToLowerInvariant() + '.txt')))
    foreach ($folder in $FolderPath) {
        $id = ([IO.Path]::GetFileName(([IO.Path]::GetFullPath($folder)).TrimEnd('\'))) -replace '(?i)\A(Finalize|Batch)-', ''
        $paths.Add((Get-PraVerifiedMarkerPath -BackupFolder $BackupFolder -Id $id))
    }
    return [string[]]$paths.ToArray()
}

function New-PraImportUndo {
    <#
    .SYNOPSIS
        Records what an import leaves behind, so that Undo-PraImport can take back exactly that: for each folder the import created, the files it extracted with their SHA-256
        (-Entry: the entries of the package, named Folder/file), and the state of the marker files it is about to write.
    #>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Only builds an object in memory.')]
    param([Parameter(Mandatory)][string]$BackupFolder, [string[]]$CreatedFolder = @(), [object[]]$Entry = @(), [string[]]$MarkerPath = @())
    $root = [IO.Path]::GetFullPath($BackupFolder).TrimEnd('\')
    $folders = New-Object 'Collections.Generic.List[object]'
    foreach ($created in $CreatedFolder) {
        if (-not $created) { continue }
        $full = [IO.Path]::GetFullPath($created).TrimEnd('\')
        $leaf = [IO.Path]::GetFileName($full)
        $files = @(foreach ($item in $Entry) {
                $name = [string](Get-PraValue $item 'Name' '')
                if ($name.StartsWith($leaf + '/', [StringComparison]::OrdinalIgnoreCase)) { [pscustomobject]@{ Name = $name.Substring($leaf.Length + 1); Sha256 = [string](Get-PraValue $item 'Sha256' '') } }
            })
        $folders.Add([pscustomobject]@{ Path = $full; Files = $files })
    }
    $markers = New-Object 'Collections.Generic.List[object]'
    foreach ($path in $MarkerPath) {
        $full = [IO.Path]::GetFullPath($path)
        $existed = [IO.File]::Exists($full); $bytes = $null; $unreadable = $false
        if ($existed) { try { $bytes = [IO.File]::ReadAllBytes($full) } catch { $unreadable = $true } }
        $markers.Add([pscustomobject]@{ Path = $full; Existed = $existed; Bytes = $bytes; Unreadable = $unreadable; Written = $null })
    }
    return [pscustomobject]@{ Root = $root; Folders = $folders.ToArray(); Files = $markers.ToArray(); MarkerFolderExisted = [IO.Directory]::Exists((Join-Path $root 'Imported')) }
}

function Register-PraImportMarker {
    <# Called once the import has written its markers: records what each marker file holds now, so that Undo-PraImport touches a marker only while it still holds exactly that. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Undo)
    foreach ($file in @($Undo.Files)) {
        $file.Written = $null
        try { if ([IO.File]::Exists($file.Path)) { $file.Written = [IO.File]::ReadAllBytes($file.Path) } } catch { $file.Written = $null }
    }
}

function Test-PraByteEqual {
    <# True when two byte arrays hold the same bytes ($null equals only $null). #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][byte[]]$Left, [AllowNull()][byte[]]$Right)
    if ($null -eq $Left -or $null -eq $Right) { return ($null -eq $Left -and $null -eq $Right) }
    return [Linq.Enumerable]::SequenceEqual($Left, $Right)
}

function Undo-PraImport {
    <#
    .SYNOPSIS
        Takes back an import without touching what another run may have put in the same place. A folder that the import created loses only the files it extracted and that still have the SHA-256 recorded
        (the empty folders are then removed bottom-up, and the folder itself only when it is empty): a file that another run wrote there (journal, phase data, cloud record) keeps the folder in place.
        A marker file is put back as it was (or deleted when it was not there) only while it still holds exactly the bytes that this import wrote. Returns Removed (files and folders), RemovedFolder, Kept (what was left
        in place because something else changed or added it) and Failed (paths); it never throws.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Undo)
    $removed = New-Object 'Collections.Generic.List[string]'; $removedFolder = New-Object 'Collections.Generic.List[string]'
    $kept = New-Object 'Collections.Generic.List[string]'; $failed = New-Object 'Collections.Generic.List[string]'
    $prefix = [string]$Undo.Root + '\'
    foreach ($entry in @($Undo.Folders)) {
        $folder = [string]$entry.Path
        try {
            if (-not $folder.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -or [IO.Path]::GetFileName($folder) -notmatch '\A(Batch|Finalize)-[0-9A-Fa-f]{8,32}\z') { $failed.Add($folder); continue }
            if (-not [IO.Directory]::Exists($folder)) { continue }
            if (([IO.File]::GetAttributes($folder) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { [IO.Directory]::Delete($folder, $false); $removed.Add($folder); $removedFolder.Add($folder); continue }
            foreach ($file in @($entry.Files)) {
                try {
                    $path = [IO.Path]::GetFullPath([IO.Path]::Combine($folder, [string]$file.Name))
                    if (-not $path.StartsWith($folder + '\', [StringComparison]::OrdinalIgnoreCase) -or -not [IO.File]::Exists($path)) { continue }
                    $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
                    try { $same = [string]::Equals((Get-PraStreamSha256 $stream), [string]$file.Sha256, [StringComparison]::OrdinalIgnoreCase) } finally { $stream.Dispose() }
                    if ($same) { [IO.File]::Delete($path); $removed.Add($path) } else { $kept.Add($path) }
                }
                catch { $failed.Add([string]$file.Name) }
            }
            $inner = New-Object 'Collections.Generic.List[string]' -ArgumentList (,[string[]][IO.Directory]::GetDirectories($folder, '*', [IO.SearchOption]::AllDirectories))
            $inner.Sort([Comparison[string]]{ param($a, $b) $b.Length - $a.Length })
            foreach ($directory in $inner) {
                try { if (-not [IO.Directory]::GetFileSystemEntries($directory).Length) { [IO.Directory]::Delete($directory); $removed.Add($directory) } } catch { $null = $_ }
            }
            if ([IO.Directory]::GetFileSystemEntries($folder).Length) { $kept.Add($folder) }
            else { [IO.Directory]::Delete($folder); $removed.Add($folder); $removedFolder.Add($folder) }
        }
        catch { $failed.Add($folder) }
    }
    foreach ($file in @($Undo.Files)) {
        try {
            if ($file.Unreadable -or $null -eq $file.Written) { continue }
            if (-not [IO.File]::Exists($file.Path)) { continue }
            $current = [IO.File]::ReadAllBytes($file.Path)
            if (-not (Test-PraByteEqual $current ([byte[]]$file.Written))) { $kept.Add($file.Path); continue }
            if ($file.Existed) {
                if (Test-PraByteEqual $current ([byte[]]$file.Bytes)) { continue }
                $temporary = $file.Path + '.' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.tmp'
                [IO.File]::WriteAllBytes($temporary, [byte[]]$file.Bytes)
                [IO.File]::Move($temporary, $file.Path, $true)
                $removed.Add($file.Path)
            }
            else { [IO.File]::Delete($file.Path); $removed.Add($file.Path) }
        }
        catch { $failed.Add([string]$file.Path) }
    }
    try {
        $markerFolder = Join-Path ([string]$Undo.Root) 'Imported'
        if (-not [bool]$Undo.MarkerFolderExisted -and [IO.Directory]::Exists($markerFolder) -and -not [IO.Directory]::GetFileSystemEntries($markerFolder).Length) { [IO.Directory]::Delete($markerFolder) }
    }
    catch { $null = $_ }
    return [pscustomobject]@{ Removed = [string[]]$removed.ToArray(); RemovedFolder = [string[]]$removedFolder.ToArray(); Kept = [string[]]$kept.ToArray(); Failed = [string[]]$failed.ToArray() }
}

function Test-PraPackageReplaceable {
    <#
    .SYNOPSIS
        Whether the file at a package name in the Outbox folder may be replaced by a new package of the same batch.
    .DESCRIPTION
        The file is read with the importer's own verification, without its .sha256 file (an interrupted run may have left none, or an older one): it must be a valid transfer package of the same Kind,
        Environment and BatchId. Returns Replaceable, Reason (why not, in plain words) and Info (the verified report of the file, or $null when only a side file of the name is left).
        Never throws and never writes.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Kind, [Parameter(Mandatory)][string]$Environment, [Parameter(Mandatory)][string]$BatchId)
    $answer = { param([bool]$Replaceable, [string]$Reason, $Info) [pscustomobject][ordered]@{ Replaceable = $Replaceable; Reason = $Reason; Info = $Info } }
    if (-not [IO.File]::Exists($Path)) { return (& $answer $true '' $null) }
    try { $found = Invoke-PraTransferPackage -Path $Path -SkipSidecar }
    catch { return (& $answer $false ('it is not a transfer package that can be read and verified ({0})' -f (Get-PraSafeText ([string]$_.Exception.Message))) $null) }
    if (-not (Test-PraOrdinalIgnoreCaseEqual ([string]$found.Kind) $Kind)) { return (& $answer $false ('it is a {0} package, not a {1} package' -f (Get-PraSafeText ([string]$found.Kind)), $Kind) $found) }
    if (-not (Test-PraOrdinalIgnoreCaseEqual ([string]$found.Environment) $Environment)) { return (& $answer $false ("it was made for Environment '{0}', not '{1}'" -f (Get-PraSafeText ([string]$found.Environment)), (Get-PraSafeText $Environment)) $found) }
    if (-not (Test-PraOrdinalIgnoreCaseEqual ([string]$found.BatchId) $BatchId)) { return (& $answer $false ('it is the package of another batch ({0})' -f (Get-PraSafeText ([string]$found.BatchId))) $found) }
    return (& $answer $true '' $found)
}

function New-PraTransferPackage {
    <#
    .SYNOPSIS
        Writes the transfer package of a hand-off (and its .sha256) in the Outbox folder, then verifies it with the same code that imports it.
    .PARAMETER Folders
        Full paths of the folders to pack (Batch-* or Finalize-*; flat folders, every file is packed).
    .PARAMETER ReplaceOlder
        Replaces a package that is already at the name, only when it is proved to be a package of the same Kind, Environment and BatchId (see Test-PraPackageReplaceable); anything else at the name is refused, and
        without this switch any file at the name is refused. The new package is written and verified under a temporary name first. Then, in this order: the .auth file of the older package is removed (it describes
        another file), the new package takes the place of the older one, the new .sha256 file takes the place of the older one. The importer decides by the .sha256 file, so a run stopped between two of these steps leaves a
        package that the import refuses, never one that it accepts with a wrong checksum, and the same command run again repairs it. The result tells what was replaced (Replaced).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Kind, [Parameter(Mandatory)][string]$Environment, [Parameter(Mandatory)][string]$BatchId,
        [Parameter(Mandatory)][string[]]$Folders, [Parameter(Mandatory)][string]$OutboxFolder, [string]$NextCommand = '', [string]$ToolVersion = '', [System.Collections.IDictionary]$Identity, [System.Collections.IDictionary]$Selection,
        [switch]$ReplaceOlder)
    $name = Get-PraTransferPackageName -Kind $Kind -Environment $Environment -BatchId $BatchId
    $limits = $script:PraTransferLimits
    $items = New-Object 'Collections.Generic.List[object]'
    foreach ($folder in $Folders) {
        $folderPath = [IO.Path]::GetFullPath($folder).TrimEnd('\')
        $folderName = [IO.Path]::GetFileName($folderPath)
        if (-not [IO.Directory]::Exists($folderPath)) { throw "Transfer package: folder not found: $folderPath" }
        if ([IO.Directory]::GetDirectories($folderPath).Length) { throw "Transfer package: the folder $folderName contains a sub-folder." }
        foreach ($file in [IO.Directory]::GetFiles($folderPath)) {
            $entryName = $folderName + '/' + [IO.Path]::GetFileName($file)
            $problem = Test-PraTransferEntryName $entryName
            if ($problem -or [string]::Equals($entryName, 'transfer.json', [StringComparison]::Ordinal)) { throw ("Transfer package: the file '{0}' cannot be packed ({1})." -f (Get-PraSafeText $entryName), $problem) }
            $stream = [IO.File]::Open($file, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
            try { $items.Add([pscustomobject]@{ Name = $entryName; Path = $file; Size = [long]$stream.Length; Sha256 = (Get-PraStreamSha256 $stream) }) }
            finally { $stream.Dispose() }
        }
    }
    if (-not $items.Count) { throw 'Transfer package: the folders hold no file.' }
    if ($items.Count -gt $limits.MaxEntries) { throw 'Transfer package: too many files.' }
    $ordered = @($items | Get-PraOrdinalSorted -Property Name)
    $names = New-Object 'Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $ordered) { if (-not $names.Add($item.Name)) { throw ("Transfer package: duplicate file name '{0}'." -f $item.Name) } }
    $manifest = [ordered]@{
        SchemaVersion = 1; Kind = $Kind; Environment = $Environment; CreatedUtc = [DateTime]::UtcNow.ToString('o'); ToolVersion = $ToolVersion
        BatchId = $BatchId.ToLowerInvariant(); Entries = @($ordered | ForEach-Object { [ordered]@{ Name = $_.Name; Size = $_.Size; Sha256 = $_.Sha256 } }); NextCommand = $NextCommand
    }
    if ($null -ne $Identity) { foreach ($identityKey in @('TenantId', 'DomainSid', 'DomainDnsRoot')) { if ($Identity.Contains($identityKey) -and [string]$Identity[$identityKey]) { $manifest[$identityKey] = [string]$Identity[$identityKey] } } }
    if ($null -ne $Selection) {
        $selected = [ordered]@{}
        if ($Selection.Contains('Identity') -and [string]$Selection['Identity']) { $selected['Identity'] = [string]$Selection['Identity'] }
        if ($Selection.Contains('Scope') -and [string]$Selection['Scope']) { $selected['Scope'] = [string]$Selection['Scope'] }
        if ($selected.Count) { $manifest['Selection'] = $selected }
    }
    Initialize-PraPrivateFolder -Path $OutboxFolder
    $final = Join-Path ([IO.Path]::GetFullPath($OutboxFolder)) $name
    foreach ($stale in [IO.Directory]::GetFiles([IO.Path]::GetFullPath($OutboxFolder), '*.tmp')) {
        try { if (([datetime]::UtcNow - [IO.File]::GetLastWriteTimeUtc($stale)).TotalHours -gt 24) { [IO.File]::Delete($stale) } } catch { $null = $_ }
    }
    $temporary = $final + '.' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.tmp'
    $replaced = $null
    if ([IO.File]::Exists($final) -or [IO.File]::Exists($final + '.sha256')) {
        if (-not $ReplaceOlder) { throw "Transfer package: $name already exists in the Outbox folder." }
        $replaceable = Test-PraPackageReplaceable -Path $final -Kind $Kind -Environment $Environment -BatchId $BatchId
        if (-not $replaceable.Replaceable) {
            throw ('Transfer package: {0} already exists in the Outbox folder and is not replaced: {1}. Nothing was changed. If you did not put it there on purpose, move {0}, its .sha256 file and its .auth file out of the Outbox folder (nothing is deleted: keep them as evidence), then run the same command again.' -f $final, $replaceable.Reason)
        }
        $replaced = [pscustomobject][ordered]@{ Path = $final; Existed = [bool]$replaceable.Info; Sha256 = $(if ($replaceable.Info) { [string]$replaceable.Info.Sha256 } else { '' }); Fingerprint = $(if ($replaceable.Info) { [string]$replaceable.Info.Fingerprint } else { '' })
            CreatedUtc = $(if ($replaceable.Info) { [string]$replaceable.Info.CreatedUtc } else { '' }); ToolVersion = $(if ($replaceable.Info) { [string]$replaceable.Info.ToolVersion } else { '' }); AuthRemoved = $false }
    }
    $stamp = [DateTimeOffset]::new(2000, 1, 1, 0, 0, 0, [TimeSpan]::Zero)
    $protect = Test-PraProtectionOn
    $file = if ($protect) { New-Object IO.MemoryStream } else { New-Object IO.FileStream($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None) }
    try {
        $zip = New-Object IO.Compression.ZipArchive($file, [IO.Compression.ZipArchiveMode]::Create, $true)
        try {
            $entry = $zip.CreateEntry('transfer.json', [IO.Compression.CompressionLevel]::Optimal); $entry.LastWriteTime = $stamp
            $target = $entry.Open()
            try { $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes(($manifest | ConvertTo-Json -Depth 6)); $target.Write($bytes, 0, $bytes.Length) } finally { $target.Dispose() }
            foreach ($item in $ordered) {
                $entry = $zip.CreateEntry($item.Name, [IO.Compression.CompressionLevel]::Optimal); $entry.LastWriteTime = $stamp
                $target = $entry.Open()
                $source = [IO.File]::Open($item.Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
                try { $source.CopyTo($target) } finally { $source.Dispose(); $target.Dispose() }
            }
        }
        finally { $zip.Dispose() }
        if ($protect) { Write-PraProtectedFile -Path $temporary -Stream $file } else { $file.Flush($true) }
    }
    catch { $file.Dispose(); try { [IO.File]::Delete($temporary) } catch { $null = $_ }; throw }
    $file.Dispose()
    $sidecarTemporary = $final + '.sha256.' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.tmp'
    try {
        # The package is verified with the importer's own code before it is published.
        $check = Invoke-PraTransferPackage -Path $temporary -Environment $Environment -SkipSidecar
        if ($null -eq $replaced) { [IO.File]::Move($temporary, $final) }
        else {
            $sidecarStream = New-Object IO.FileStream($sidecarTemporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            try { $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes([string]$check.Sha256); $sidecarStream.Write($bytes, 0, $bytes.Length); $sidecarStream.Flush($true) } finally { $sidecarStream.Dispose() }
            if ([IO.File]::Exists($final + '.auth')) { [IO.File]::Delete($final + '.auth'); $replaced.AuthRemoved = $true }
            Move-PraItemWithRetry -Source $temporary -Destination $final -File -Overwrite
        }
    }
    catch {
        $failure = $_
        foreach ($leftover in @($temporary, $sidecarTemporary)) { try { [IO.File]::Delete($leftover) } catch { $null = $_ } }
        if ($null -ne $replaced) { throw ('Transfer package: {0} could not be replaced ({1}). The older package and its .sha256 file are still in the Outbox folder{2}. Close the program that holds the file or the folder, then run the same command again.' -f $final, $failure.Exception.Message, $(if ($replaced.AuthRemoved) { ', its .auth file was removed' } else { '' })) }
        throw $failure
    }
    if ($null -eq $replaced) {
        $sidecarStream = New-Object IO.FileStream(($final + '.sha256'), [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        try { $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes([string]$check.Sha256); $sidecarStream.Write($bytes, 0, $bytes.Length); $sidecarStream.Flush($true) } finally { $sidecarStream.Dispose() }
    }
    else {
        try { Move-PraItemWithRetry -Source $sidecarTemporary -Destination ($final + '.sha256') -File -Overwrite }
        catch {
            $failure = $_
            try { [IO.File]::Delete($sidecarTemporary) } catch { $null = $_ }
            throw ('Transfer package: {0} was replaced but its .sha256 file could not be written ({1}). The import refuses the package until it is: run the same command again.' -f $final, $failure.Exception.Message)
        }
    }
    $verified = Invoke-PraTransferPackage -Path $final -Environment $Environment
    return [pscustomobject][ordered]@{ Path = $final; Name = $name; Sidecar = ($final + '.sha256'); Kind = $Kind; Direction = $verified.Direction; BatchId = $verified.BatchId
        SizeBytes = $verified.SizeBytes; EntryCount = $verified.EntryCount; Sha256 = $verified.Sha256; Verified = $true; Fingerprint = $verified.Fingerprint; CreatedUtc = $verified.CreatedUtc; Replaced = $replaced }
}
#endregion

#region 7b. Origin of a package, a backup or a proof ------------------------------------------------------------
# What this server can say about a file that came from the other one: a short fingerprint, the comparison with the originals it kept itself, the tenant and the domain the file
# records, and the optional shared-secret file (.auth). These checks warn. A file is refused only when the operator typed -ExpectedFingerprint or turned the matching setting on.

function Format-PraFingerprint {
    <# The short fingerprint shown to the operator: the first 20 hexadecimal characters (80 bits) of a SHA-256, upper case, in groups of four (ABCD-EF01-2345-6789-ABCD). '' when the hash is shorter. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyString()][string]$Sha256 = '')
    $hex = [regex]::Replace($Sha256, '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if ($hex.Length -lt 20) { return '' }
    return ('{0}-{1}-{2}-{3}-{4}' -f $hex.Substring(0, 4), $hex.Substring(4, 4), $hex.Substring(8, 4), $hex.Substring(12, 4), $hex.Substring(16, 4))
}

function Test-PraFingerprintMatch {
    <# True when the fingerprint the operator typed (20 to 64 hexadecimal characters, with or without dashes and spaces, any case) is the start of the SHA-256. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowEmptyString()][string]$Expected = '', [AllowEmptyString()][string]$Sha256 = '')
    $wanted = [regex]::Replace($Expected, '[\s-]', '')
    if ($wanted -notmatch '\A[0-9A-Fa-f]{20,64}\z') { return $false }
    return $Sha256.StartsWith($wanted, [StringComparison]::OrdinalIgnoreCase)
}

function Get-PraVerifiedMarkerPath {
    <# <BackupFolder>\Imported\<id>.verified.json: what a verified import (or the server that made a Finalize folder) leaves for the folder of that id. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$BackupFolder, [Parameter(Mandatory)][string]$Id)
    return (Join-Path (Join-Path $BackupFolder 'Imported') ($Id.ToLowerInvariant() + '.verified.json'))
}

function Get-PraMarkerFileHash {
    <# The SHA-256 of the first file of a batch folder that matches the pattern and is not a side file (checksum, phase data, journal), or '' when there is none: what a verified marker records for the manifest and for the AD proof. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Folder, [Parameter(Mandatory)][string]$Pattern)
    foreach ($file in [IO.Directory]::GetFiles($Folder, $Pattern)) {
        $leaf = [IO.Path]::GetFileName($file)
        if ($leaf.EndsWith('.sha256', [StringComparison]::OrdinalIgnoreCase) -or $leaf.StartsWith('PhaseData-', [StringComparison]::OrdinalIgnoreCase) -or $leaf.StartsWith('PhaseEvents-', [StringComparison]::OrdinalIgnoreCase) -or $leaf.StartsWith('Journal-', [StringComparison]::OrdinalIgnoreCase)) { continue }
        $stream = [IO.File]::Open($file, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try { return (Get-PraStreamSha256 $stream) } finally { $stream.Dispose() }
    }
    return ''
}

function ConvertFrom-PraSelectionData {
    <# The objects that a package is for, read as data and never refused: Identity (text of at most 1024 characters without a control character) and Scope (All, UsersOnly or SharedOnly, in any letter case). What cannot be read is left out and Note says what, so that the caller warns. #>
    [CmdletBinding()]
    param([AllowNull()]$Data)
    $notes = New-Object 'Collections.Generic.List[string]'
    $identity = ''; $scope = ''
    if ($null -ne $Data) {
        if ($Data -is [string] -or $Data -is [Array] -or $Data -is [ValueType]) { $notes.Add('the selection is not an object and is ignored') }
        else {
            $recordedIdentity = Get-PraValue $Data 'Identity' ''; $recordedScope = Get-PraValue $Data 'Scope' ''
            if ($recordedIdentity -isnot [string]) { $notes.Add('the identity is not text and is left out') }
            elseif ($recordedIdentity.Length -gt 1024) { $notes.Add('the identity is longer than 1024 characters and is left out') }
            elseif ($recordedIdentity -match '[\x00-\x1f\x7f]') { $notes.Add('the identity holds a control character and is left out') }
            else { $identity = $recordedIdentity }
            if ($recordedScope -isnot [string]) { $notes.Add('the scope is not text and is left out') }
            elseif ($recordedScope) {
                $canonical = @('All', 'UsersOnly', 'SharedOnly') | Where-Object { Test-PraOrdinalIgnoreCaseEqual $_ $recordedScope } | Select-Object -First 1
                if ($canonical) { $scope = [string]$canonical } else { $notes.Add(('the scope ''{0}'' is not known to this version and is left out' -f (Get-PraSafeText $recordedScope))) }
            }
        }
    }
    return [pscustomobject]@{ Identity = [string]$identity; Scope = [string]$scope; Note = ($notes -join '; ') }
}

function Get-PraImportOwnFolder {
    <# The folder of an imported package that carries the batch of the package itself (Batch-<id> or Finalize-<id>, by the kind of the package), or '' when it is not among the folders: the other folders are batches that the package only brings along. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)]$Imported)
    $kind = [string](Get-PraValue $Imported 'Kind' '')
    if (-not $script:PraTransferKinds.ContainsKey($kind)) { return '' }
    $wanted = [string]$script:PraTransferKinds[$kind].Prefix + [string](Get-PraValue $Imported 'BatchId' '')
    foreach ($folder in @($Imported.Folders)) { if (Test-PraOrdinalIgnoreCaseEqual ([IO.Path]::GetFileName(([string]$folder).TrimEnd('\'))) $wanted) { return [string]$folder } }
    return ''
}

function Write-PraVerifiedMarker {
    <#
    .SYNOPSIS
        Records, for a folder that arrived or was made here, that its origin was verified: Origin Local (made by this server) or Package (imported from a zip with this SHA-256 and this verdict on its .auth file),
        the full path of the folder and the SHA-256 of its manifest and of its AD proof. A later verification replaces an Absent or Invalid verdict; a Valid verdict is never replaced by a weaker one. Best effort.
    .PARAMETER Selection
        The objects that the package is for (Identity, Scope and Kind, the kind of the package), recorded only for the folder of the package's own batch. A Valid verdict that is kept keeps its record, and its Selection is replaced by this one (or removed).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$BackupFolder, [Parameter(Mandatory)][string]$FolderPath, [Parameter(Mandatory)][string]$Origin, [string]$Sha256 = '', [string]$Auth = '', $Selection = $null)
    $full = [IO.Path]::GetFullPath($FolderPath).TrimEnd('\')
    $id = ([IO.Path]::GetFileName($full)) -replace '(?i)\A(Finalize|Batch)-', ''
    $selected = ConvertFrom-PraSelectionData $Selection
    $selectionRecord = $null
    $selectedKind = [string](Get-PraValue $Selection 'Kind' '')
    if (($selected.Identity -or $selected.Scope) -and $script:PraTransferKinds.ContainsKey($selectedKind)) { $selectionRecord = [ordered]@{ Identity = $selected.Identity; Scope = $selected.Scope; Kind = $selectedKind } }
    $path = Get-PraVerifiedMarkerPath -BackupFolder $BackupFolder -Id $id
    if ([IO.File]::Exists($path)) {
        $kept = $false
        try {
            $old = [IO.File]::ReadAllText($path) | ConvertFrom-PraJson
            $kept = (Test-PraOrdinalEqual ([string](Get-PraValue $old 'Auth' '')) 'Valid') -and (Test-PraOrdinalEqual ([string](Get-PraValue $old 'Origin' '')) $Origin) -and -not (Test-PraOrdinalEqual $Auth 'Valid')
        } catch { $null = $_ }
        if ($kept) {
            # The verdict stays as it is; the selection recorded is the one of this import.
            try {
                $record = [IO.File]::ReadAllText($path) | ConvertFrom-Json -DateKind String -AsHashtable -ErrorAction Stop
                if ($null -ne $selectionRecord) { $record['Selection'] = $selectionRecord } else { $record.Remove('Selection') }
                $temporary = $path + '.' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.tmp'
                [IO.File]::WriteAllText($temporary, ($record | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
                [IO.File]::Move($temporary, $path, $true)
            } catch { $null = $_ }
            return
        }
    }
    Initialize-PraPrivateFolder -Path (Split-Path $path -Parent)
    $record = [ordered]@{ Origin = $Origin; Path = $full; ManifestSha256 = (Get-PraMarkerFileHash -Folder $full -Pattern '*Finalize*.json'); StateSha256 = (Get-PraMarkerFileHash -Folder $full -Pattern 'State-*.json'); Sha256 = $Sha256; Auth = $Auth; Utc = [DateTime]::UtcNow.ToString('o') }
    if ($null -ne $selectionRecord) { $record['Selection'] = $selectionRecord }
    $temporary = $path + '.' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.tmp'
    [IO.File]::WriteAllText($temporary, ($record | ConvertTo-Json -Depth 6), (New-Object Text.UTF8Encoding($false)))
    [IO.File]::Move($temporary, $path, $true)
}

function Get-PraImportSelection {
    <# The objects that the package of a folder is for, as the verified marker of the folder records them: Identity, Scope and Kind (the kind of the package). $null when the folder has no marker of an import, the marker does not name this folder or its files have changed since, the package named no object, or it named the whole batch. Read as data: what cannot be read is left out. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$BackupFolder, [Parameter(Mandatory)][string]$FolderPath)
    try {
        $full = [IO.Path]::GetFullPath($FolderPath).TrimEnd('\')
        $id = ([IO.Path]::GetFileName($full)) -replace '(?i)\A(Finalize|Batch)-', ''
        $path = Get-PraVerifiedMarkerPath -BackupFolder $BackupFolder -Id $id
        if (-not [IO.File]::Exists($path)) { return $null }
        $marker = [IO.File]::ReadAllText($path) | ConvertFrom-PraJson
        if (-not (Test-PraOrdinalEqual ([string](Get-PraValue $marker 'Origin' '')) 'Package') -or -not (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $marker 'Path' '')) $full)) { return $null }
        $recorded = Get-PraValue $marker 'Selection' $null
        if ($null -eq $recorded) { return $null }
        $selected = ConvertFrom-PraSelectionData $recorded
        $kind = [string](Get-PraValue $recorded 'Kind' '')
        if (-not $script:PraTransferKinds.ContainsKey($kind)) { return $null }
        $scope = if (Test-PraOrdinalIgnoreCaseEqual $selected.Scope 'All') { '' } else { $selected.Scope }
        if (-not $selected.Identity -and -not $scope) { return $null }
        if (-not (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $marker 'ManifestSha256' '')) (Get-PraMarkerFileHash -Folder $full -Pattern '*Finalize*.json')) -or -not (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $marker 'StateSha256' '')) (Get-PraMarkerFileHash -Folder $full -Pattern 'State-*.json'))) { return $null }
        return [pscustomobject]@{ Identity = $selected.Identity; Scope = $scope; Kind = $kind }
    }
    catch { return $null }
}

function Test-PraVerifiedMarker {
    <# True when a Finalize folder was verified: its marker names this very folder under -BackupFolder, the SHA-256 of its manifest and of its AD proof are the ones recorded, and it was made here (Local) or imported with a Valid .auth verdict. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string]$BackupFolder, [Parameter(Mandatory)][string]$FolderPath, [Parameter(Mandatory)][string]$ManifestSha256, [Parameter(Mandatory)][string]$StateSha256)
    try {
        $full = [IO.Path]::GetFullPath($FolderPath).TrimEnd('\')
        $root = [IO.Path]::GetFullPath($BackupFolder).TrimEnd('\') + '\'
        if (-not $full.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { return $false }
        $id = ([IO.Path]::GetFileName($full)) -replace '(?i)\A(Finalize|Batch)-', ''
        $path = Get-PraVerifiedMarkerPath -BackupFolder $BackupFolder -Id $id
        if (-not [IO.File]::Exists($path)) { return $false }
        $marker = [IO.File]::ReadAllText($path) | ConvertFrom-PraJson
        $origin = [string](Get-PraValue $marker 'Origin' '')
        if (-not (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $marker 'Path' '')) $full)) { return $false }
        if (-not (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $marker 'ManifestSha256' '')) $ManifestSha256) -or -not (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $marker 'StateSha256' '')) $StateSha256)) { return $false }
        return ((Test-PraOrdinalEqual $origin 'Local') -or ((Test-PraOrdinalEqual $origin 'Package') -and (Test-PraOrdinalEqual ([string](Get-PraValue $marker 'Auth' '')) 'Valid')))
    }
    catch { return $false }
}

function Get-PraFinalizeOriginalComparison {
    <#
    .SYNOPSIS
        Compares the files that a Finalize loads and that the AD server wrote itself with the originals this server kept, by content. Read only.
    .DESCRIPTION
        -File: one object per file of the load chain (Path, Role, BatchId, and Sha256 when it is known from the load): the Convert backup, the Recover backup and the AD proof with their checksum files and raw files,
        read from what the Finalize really loaded, with the BatchId taken from the parsed backup. A file is Match when a .json, .clixml or .sha256 file of the same SHA-256 exists under a Batch-* folder of -BackupFolder,
        whatever it is called; Different when the folder Batch-<BatchId> exists here and holds no identical file; NoOriginal when this server holds neither. The folders that hold the loaded files (-ExcludeFolder), the folders
        extracted from an imported package (they carry a marker in Imported) and the folders that redirect are not originals. Files are compared by size first, once per call.
        Status: Match only when every file matched; Different when any differs; otherwise NoOriginal.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$File, [Parameter(Mandatory)][string]$BackupFolder, [string[]]$ExcludeFolder = @())
    $result = [pscustomobject][ordered]@{ Status = 'NoOriginal'; Matched = [string[]]@(); Different = [string[]]@(); NoOriginal = [string[]]@(); NotComparable = [string[]]@() }
    $root = [IO.Path]::GetFullPath($BackupFolder)
    $excluded = New-Object 'Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $ExcludeFolder) { if ($item) { [void]$excluded.Add([IO.Path]::GetFullPath($item).TrimEnd('\')) } }
    foreach ($item in $File) { [void]$excluded.Add([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath([string]$item.Path)).TrimEnd('\')) }
    $folders = New-Object 'Collections.Generic.Dictionary[string,string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    if ([IO.Directory]::Exists($root)) {
        foreach ($directory in [IO.Directory]::GetDirectories($root)) {
            $leaf = [IO.Path]::GetFileName($directory)
            if (-not $leaf.StartsWith('Batch-', [StringComparison]::OrdinalIgnoreCase) -or $excluded.Contains($directory.TrimEnd('\')) -or (Get-PraRefusedReparseTag (New-Object IO.DirectoryInfo $directory))) { continue }
            $id = $leaf.Substring(6)
            $imported = [IO.File]::Exists((Join-Path (Join-Path $root 'Imported') ($id.ToLowerInvariant() + '.txt')))
            if (-not $imported) {
                $markerPath = Get-PraVerifiedMarkerPath -BackupFolder $root -Id $id
                if ([IO.File]::Exists($markerPath)) { try { $imported = Test-PraOrdinalEqual ([string](Get-PraValue ([IO.File]::ReadAllText($markerPath) | ConvertFrom-PraJson) 'Origin' '')) 'Package' } catch { $imported = $false } }
            }
            if (-not $imported) { $folders[$id] = $directory }
        }
    }
    # A protected file is stored with a random nonce: two protected copies of one content differ in their bytes, and a clear file never equals a protected one. Files are first compared as stored (an unchanged copy); a file that
    # does not match is compared by the SHA-256 of its clear content, when this run can decrypt it. A file that cannot be decrypted is "not comparable", never "different".
    $sizes = New-Object 'Collections.Generic.HashSet[long]'
    $clearSizes = New-Object 'Collections.Generic.HashSet[long]'
    foreach ($item in $File) {
        $itemLength = ([IO.FileInfo][string]$item.Path).Length
        [void]$sizes.Add($itemLength)
        $itemClear = Get-PraProtectedClearLength -Path ([string]$item.Path)
        [void]$clearSizes.Add($(if ($null -ne $itemClear) { [long]$itemClear } else { $itemLength }))
    }
    $unreadable = New-Object 'Collections.Generic.Dictionary[string,object]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    $index =New-Object 'Collections.Generic.Dictionary[string,string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    foreach ($directory in $folders.Values) {
        foreach ($candidate in [IO.Directory]::GetFiles($directory)) {
            try {
                if (-not (Test-PraOrdinalIn ([IO.Path]::GetExtension($candidate)) @('.json', '.clixml', '.sha256') -IgnoreCase)) { continue }
                $info = New-Object IO.FileInfo $candidate
                if (Get-PraRefusedReparseTag $info) { continue }
                if ($sizes.Contains($info.Length) -or $clearSizes.Contains($info.Length)) {
                    $stream = [IO.File]::Open($candidate, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
                    try { $digest = Get-PraStreamSha256 $stream } finally { $stream.Dispose() }
                    if (-not $index.ContainsKey($digest)) { $index[$digest] = $candidate }
                }
                $candidateClear = Get-PraProtectedClearLength -Path $candidate
                if ($null -ne $candidateClear -and $clearSizes.Contains([long]$candidateClear)) {
                    try { $content = Get-PraContentSha256 -Path $candidate; if (-not $index.ContainsKey($content)) { $index[$content] = $candidate } }
                    catch {
                        if (-not $unreadable.ContainsKey($directory)) { $unreadable[$directory] = New-Object 'Collections.Generic.List[object]' }
                        $unreadable[$directory].Add([pscustomobject]@{ Extension = [IO.Path]::GetExtension($candidate); Length = [long]$candidateClear })
                    }
                }
            }
            catch { $null = $_ }
        }
    }
    $matched = New-Object 'Collections.Generic.List[string]'; $different = New-Object 'Collections.Generic.List[string]'; $none = New-Object 'Collections.Generic.List[string]'; $notComparable = New-Object 'Collections.Generic.List[string]'
    foreach ($item in $File) {
        $digest = [string](Get-PraValue $item 'Sha256' '')
        if (-not $digest) {
            $stream = [IO.File]::Open([string]$item.Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
            try { $digest = Get-PraStreamSha256 $stream } finally { $stream.Dispose() }
        }
        $name = '{0} ({1})' -f [IO.Path]::GetFileName([string]$item.Path), [string]$item.Role
        if ($index.ContainsKey($digest)) { $matched.Add($name); continue }
        $cannotRead = $false; $contentDigest = ''
        if ($null -ne (Get-PraProtectedClearLength -Path ([string]$item.Path))) {
            try { $contentDigest = Get-PraContentSha256 -Path ([string]$item.Path) } catch { $cannotRead = $true }
        }
        if ($contentDigest -and $index.ContainsKey($contentDigest)) { $matched.Add($name) }
        elseif ($folders.ContainsKey([string]$item.BatchId)) {
            # A file that cannot be decrypted may be the original of this one only when it has the same kind and the same clear length: any other file of the folder says nothing about it.
            $itemClear = Get-PraProtectedClearLength -Path ([string]$item.Path)
            $itemLength = if ($null -ne $itemClear) { [long]$itemClear } else { ([IO.FileInfo][string]$item.Path).Length }
            $itemExtension = [IO.Path]::GetExtension([string]$item.Path)
            $held = $null; $maybe = $false
            if ($unreadable.TryGetValue([string]$folders[[string]$item.BatchId], [ref]$held)) { foreach ($entry in $held) { if ($entry.Length -eq $itemLength -and (Test-PraOrdinalIgnoreCaseEqual $entry.Extension $itemExtension)) { $maybe = $true; break } } }
            if ($cannotRead -or $maybe) { $notComparable.Add($name) } else { $different.Add($name) }
        }
        else { $none.Add($name) }
    }
    $result.Matched = [string[]]$matched.ToArray(); $result.Different = [string[]]$different.ToArray(); $result.NoOriginal = [string[]]$none.ToArray(); $result.NotComparable = [string[]]$notComparable.ToArray()
    $result.Status = if ($different.Count) { 'Different' } elseif ($notComparable.Count) { 'NotComparable' } elseif ($none.Count -or -not $matched.Count) { 'NoOriginal' } else { 'Match' }
    return $result
}
function Get-PraOriginalFinding {
    <# The lines for the operator for a comparison with the originals: Information, Warnings and Refusals (a refusal only with -RequireLocalOriginal: a difference, or a file of the AD server that has no original here). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Comparison, [switch]$RequireLocalOriginal)
    $information = New-Object 'Collections.Generic.List[string]'; $warnings = New-Object 'Collections.Generic.List[string]'; $refusals = New-Object 'Collections.Generic.List[string]'
    $status = [string]$Comparison.Status
    $names = { param($Items) (@($Items | Select-Object -First 5 | ForEach-Object { Get-PraSafeText $_ }) -join ', ') + $(if (@($Items).Count -gt 5) { ' and {0} more' -f (@($Items).Count - 5) } else { '' }) }
    $cloud = 'The Finalize manifest and the report data were written by the cloud server: they cannot be compared with an original kept here, and their origin is only proved by the shared secret when it is on.'
    if (Test-PraOrdinalEqual $status 'Match') { $information.Add(('The {0} file(s) that this Finalize loads and that the AD server wrote itself are identical, by content, to the originals kept in the Backups folder. {1} What the manifest asks for is checked against these originals before anything is restored.' -f @($Comparison.Matched).Count, $cloud)) }
    else {
        $parts = New-Object 'Collections.Generic.List[string]'
        if (@($Comparison.Different).Count) { $parts.Add(('{0} file(s) differ from the originals kept on this server, which holds the batch they name: {1}. A file was changed after it left this server, or the batch was written again here.' -f @($Comparison.Different).Count, (& $names $Comparison.Different))) }
        if (@(Get-PraList $Comparison 'NotComparable').Count) { $parts.Add(('{0} file(s) cannot be compared with the originals kept on this server: a protected file cannot be read with the key of this run ({1}). They are not known to differ. Give this run the key that protects them (the certificate with its private key, Storage.KeyFile, or -ProtectPassphrase) and run again.' -f @(Get-PraList $Comparison 'NotComparable').Count, (& $names @(Get-PraList $Comparison 'NotComparable')))) }
        if (@($Comparison.NoOriginal).Count) { $parts.Add(('{0} file(s) have no original on this server (the batch they name is not here: they come from another server or from an older version, or the Backups folder was rebuilt): {1}.' -f @($Comparison.NoOriginal).Count, (& $names $Comparison.NoOriginal))) }
        $line = ($parts -join ' ') + ' ' + $cloud + ' Compare with the Batch-* folders in the Backups folder, check the fingerprint with the other server (-ExpectedFingerprint), or copy the package again from the other server.'
        if ($RequireLocalOriginal) { $refusals.Add('Transfer.RequireLocalOriginal is on: ' + $line + ' Nothing was restored.') }
        else { $warnings.Add($line + ' To refuse such a Finalize, set Transfer.RequireLocalOriginal = $true in the configuration file.') }
    }
    return [pscustomobject][ordered]@{ Information = [string[]]$information.ToArray(); Warnings = [string[]]$warnings.ToArray(); Refusals = [string[]]$refusals.ToArray() }
}
function Test-PraPackageOrigin {
    <#
    .SYNOPSIS
        What the server can say about a verified package before it is extracted: its fingerprint, and the fingerprint the operator expects.
    .DESCRIPTION
        Never throws and never writes. Information and Refusals are lines for the operator. A Refusal exists only when -ExpectedFingerprint is given and the package does not have it, or when it is not a fingerprint at all.
        The comparison with the originals kept on the AD server is made where the Finalize loads its files (Get-PraFinalizeOriginalComparison).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Package, [string]$ExpectedFingerprint = '')
    $information = New-Object 'Collections.Generic.List[string]'
    $refusals = New-Object 'Collections.Generic.List[string]'
    $fingerprint = Format-PraFingerprint ([string]$Package.Sha256)
    if ($ExpectedFingerprint) {
        if (Test-PraFingerprintMatch -Expected $ExpectedFingerprint -Sha256 ([string]$Package.Sha256)) { $information.Add(('Package fingerprint {0} is the one given with -ExpectedFingerprint.' -f $fingerprint)) }
        elseif ([regex]::Replace($ExpectedFingerprint, '[\s-]', '') -notmatch '\A[0-9A-Fa-f]{20,64}\z') { $refusals.Add(('-ExpectedFingerprint ({0}) is not a fingerprint: it is 20 to 64 hexadecimal characters, as the other server printed it (for instance {1}). Nothing was imported.' -f (Get-PraSafeText $ExpectedFingerprint), $fingerprint)) }
        else { $refusals.Add(('The fingerprint of this package is {0}, not the one given with -ExpectedFingerprint ({1}): it is not the package that was announced (it was changed, replaced or damaged). Nothing was imported. Copy the package again from the server that wrote it, then run the same command; the fingerprint to expect is in the Next steps and in the log of that server.' -f $fingerprint, (Get-PraSafeText $ExpectedFingerprint))) }
    }
    else { $information.Add(('Package fingerprint {0} (the start of its SHA-256). To be sure that it is the package the other server wrote, compare it with the fingerprint printed there (Next steps and log), or give it to this command as -ExpectedFingerprint {0}.' -f $fingerprint)) }
    return [pscustomobject][ordered]@{ Fingerprint = $fingerprint; Information = [string[]]$information.ToArray(); Refusals = [string[]]$refusals.ToArray() }
}
function Get-PraRunIdentity {
    <# The tenant and the domain this run knows, as the keys that new backups, proofs and packages record: TenantId (Cloud.TenantId, a GUID), DomainSid and DomainDnsRoot (read from the domain controller). A key whose value is not known is left out. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context)
    $identity = [ordered]@{}
    $tenant = [string](Get-PraValue (Get-PraValue (Get-PraValue $Context 'Config' @{}) 'Cloud' @{}) 'TenantId' '')
    $guid = [guid]::Empty
    if ($tenant -and [guid]::TryParse($tenant, [ref]$guid) -and $guid -ne [guid]::Empty) { $identity['TenantId'] = $guid.ToString() }
    $sid = [string](Get-PraValue $Context 'DomainSid' '')
    if ($sid -match '\AS-1-5-21(-[0-9]{1,10}){3}\z') { $identity['DomainSid'] = $sid.ToUpperInvariant() }
    $root = [string](Get-PraValue $Context 'DomainDnsRoot' '')
    if ($root -match '\A[A-Za-z0-9.-]{1,255}\z') { $identity['DomainDnsRoot'] = $root.ToLowerInvariant() }
    return $identity
}

function Get-PraIdentityDifference {
    <#
    .SYNOPSIS
        The differences between the tenant and the domain a file records and the ones this run knows. A key that the file does not carry (every file written by an older version) or that this run does not know is not compared.
    .OUTPUTS
        One line per difference, as a plain sentence for the operator.
    #>
    [CmdletBinding()]
    param([AllowNull()]$Recorded, [Parameter(Mandatory)][System.Collections.IDictionary]$Current, [string]$What = 'file', [string[]]$Only = @('TenantId', 'DomainSid', 'DomainDnsRoot'))
    $lines = New-Object 'Collections.Generic.List[string]'
    foreach ($pair in @(@('TenantId', 'tenant'), @('DomainSid', 'domain'), @('DomainDnsRoot', 'domain name'))) {
        $key = $pair[0]
        if (-not (Test-PraOrdinalIn $key $Only -IgnoreCase)) { continue }
        $fileValue = [string](Get-PraValue $Recorded $key '')
        $now = if ($Current.Contains($key)) { [string]$Current[$key] } else { '' }
        if (-not $fileValue -or -not $now) { continue }
        if (-not (Test-PraOrdinalIgnoreCaseEqual $fileValue $now)) {
            $lines.Add(('This {0} records another {1} than this run knows ({2} in the file, {3} here): it was made for another {4}. Check that this is the right server and the right configuration file; Transfer.RequireSameDomain = $true makes such a file a refusal.' -f $What, $pair[1], (Get-PraSafeText $fileValue), (Get-PraSafeText $now), $(if (Test-PraOrdinalEqual $key 'TenantId') { 'tenant' } else { 'domain' })))
        }
    }
    return [string[]]$lines.ToArray()
}

$script:PraAuthMinimumIterations = 600000
$script:PraAuthMaximumIterations = 5000000

function ConvertTo-PraAuthPassphraseBytes {
    <# The UTF-8 bytes of a typed passphrase, read from the secure string into a character array that is cleared at once. Text with a non-ASCII character is normalised (form C) so that the same text typed on two keyboards is one key: that case needs one managed string, which the garbage collector frees later. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][securestring]$Passphrase)
    $pointer = [IntPtr]::Zero
    $characters = New-Object char[] $Passphrase.Length
    try {
        if (-not $characters.Length) { throw 'The passphrase is empty.' }
        $pointer = [Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($Passphrase)
        [Runtime.InteropServices.Marshal]::Copy($pointer, $characters, 0, $characters.Length)
        $ascii = $true
        foreach ($character in $characters) { if ([int]$character -gt 127) { $ascii = $false } }
        if ($ascii) { $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes($characters) }
        else { $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes((New-Object string (, $characters)).Normalize([Text.NormalizationForm]::FormC)) }
        return , $bytes
    }
    finally {
        [Array]::Clear($characters, 0, $characters.Length)
        if ($pointer -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($pointer) }
    }
}
function Read-PraAuthKeyFile {
    <# The key held by a key file: the base64 text of at least 32 random bytes, in a file of at most 4 KB that is not a redirecting reparse point. The text and the bytes read are cleared after the key is decoded. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    if (-not [IO.File]::Exists($Path)) { throw ('The key file {0} was not found.' -f (Get-PraSafeText $Path)) }
    if (Get-PraRefusedReparseTag (New-Object IO.FileInfo $Path)) { throw 'The key file is a reparse point that is not accepted.' }
    if (([IO.FileInfo]$Path).Length -gt 4096) { throw 'The key file is too large: it must hold the base64 text of the key only (create it with Invoke-PraRemoteMailbox.ps1 -NewAuthKeyFile <file>).' }
    $raw = [IO.File]::ReadAllBytes($Path)
    $characters = [Text.Encoding]::ASCII.GetChars($raw)
    $bytes = $null
    try {
        $start = 0; $end = $characters.Length
        while ($start -lt $end -and [char]::IsWhiteSpace($characters[$start])) { $start++ }
        while ($end -gt $start -and [char]::IsWhiteSpace($characters[$end - 1])) { $end-- }
        try { $bytes = [Convert]::FromBase64CharArray($characters, $start, $end - $start) } catch { $bytes = $null }
    }
    finally { [Array]::Clear($raw, 0, $raw.Length); [Array]::Clear($characters, 0, $characters.Length) }
    if ($null -eq $bytes -or $bytes.Length -lt 32) { throw 'The key file must hold the base64 text of at least 32 random bytes (create it with Invoke-PraRemoteMailbox.ps1 -NewAuthKeyFile <file>).' }
    return , $bytes
}

function Get-PraKeyFileExposure {
    <# The SIDs, other than the trusted set and the account that runs the tool, that can read a key file (Allow entries with a read right). Read only; an ACL that cannot be read gives nothing. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [string[]]$Accepted = @())
    try {
        $current = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $sids = @(Get-PraFolderAccessRule -Path $Path | Where-Object { $_.Allow -and (([int64]$_.Rights -band 0x1) -ne 0 -or ([int64]$_.Rights -band 0x80000000L) -ne 0) -and -not (Test-PraTrustedWriterSid -Sid $_.Sid -CurrentSid $current -Accepted $Accepted) } | ForEach-Object { $_.Sid } | Get-PraOrdinalUnique -IgnoreCase)
        return [string[]]$sids
    }
    catch { return [string[]]@() }
}
function New-PraAuthKeyFile {
    <#
    .SYNOPSIS
        Creates a key file for Transfer.KeyFile: 32 random bytes from the system generator, as base64 text, in a new file that only this account, SYSTEM and Administrators can read.
    .DESCRIPTION
        Never overwrites. Copy the file to the other server by a channel you trust and give it the same rights there: whoever holds it can make files that pass the check.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Path)
    $full = [IO.Path]::GetFullPath($Path)
    if (-not $PSCmdlet.ShouldProcess($full, 'Create a key file')) { return $full }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().User
    $acl = New-Object Security.AccessControl.FileSecurity
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($identity)
    foreach ($sid in @($identity.Value, 'S-1-5-18', 'S-1-5-32-544') | Get-PraOrdinalUnique -IgnoreCase) {
        [void]$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)), [Security.AccessControl.FileSystemRights]::FullControl, [Security.AccessControl.AccessControlType]::Allow)))
    }
    $key = [Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
    $stream = [IO.FileSystemAclExtensions]::Create((New-Object IO.FileInfo $full), [IO.FileMode]::CreateNew, [Security.AccessControl.FileSystemRights]::Write, [IO.FileShare]::None, 4096, [IO.FileOptions]::WriteThrough, $acl)
    try {
        $text = (New-Object Text.UTF8Encoding($false)).GetBytes([Convert]::ToBase64String($key))
        $stream.Write($text, 0, $text.Length); $stream.Flush($true)
    }
    finally { $stream.Dispose(); [Array]::Clear($key, 0, $key.Length) }
    return $full
}

function Get-PraAuthVerdict {
    <#
    .SYNOPSIS
        The verdict on the .auth file of a package or a retention proof, for the lines of the run. Status Off (the shared secret is off), Valid, Absent, NoKey or Invalid; Info and Warn are lines for the operator;
        Refuse is true only when -Required (Transfer.RequireAuthentication) is given and the file is not Valid.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$FileKind, [Parameter(Mandatory)][string]$Environment, [Parameter(Mandatory)][string]$BatchId, [Parameter(Mandatory)][string]$CreatedUtc,
        [Parameter(Mandatory)][string]$Sha256, [Parameter(Mandatory)][string]$What, [switch]$Enabled, [switch]$Required, [securestring]$Passphrase, [string]$KeyFile = '')
    $verdict = [pscustomobject][ordered]@{ Status = 'Off'; Info = ''; Warn = ''; Refuse = $false }
    $leaf = ConvertTo-PraSafeText ([IO.Path]::GetFileName($Path))
    if (-not ($Enabled -or $Required)) {
        if ([IO.File]::Exists($Path + '.auth')) { $verdict.Info = 'An authenticity file ({0}.auth) is next to the {1}. The shared secret is off on this server (Transfer.Authenticate), so it is not checked.' -f $leaf, $What }
        return $verdict
    }
    $parameters = @{ Path = $Path; FileKind = $FileKind; Environment = $Environment; BatchId = $BatchId; CreatedUtc = $CreatedUtc; FileSha256 = $Sha256 }
    if ($KeyFile) { $parameters['KeyFile'] = $KeyFile } elseif ($null -ne $Passphrase) { $parameters['Passphrase'] = $Passphrase }
    $answer = Test-PraAuthSidecar @parameters
    $verdict.Status = [string]$answer.Status
    if (Test-PraOrdinalEqual $answer.Status 'Valid') { $verdict.Info = 'Authenticity file checked: the {0} {1} was made by a holder of the shared secret. (Both servers hold it: this proves who made the file, not which server.)' -f $What, $leaf; return $verdict }
    if (Test-PraOrdinalEqual $answer.Status 'Absent') { $verdict.Warn = 'The {0} {1} has no .auth file, so nothing shows that a holder of the shared secret made it. To check it, copy the .auth file of the other server next to the {0} and run again; the other server writes it when Transfer.Authenticate is on there.' -f $What, $leaf }
    elseif (Test-PraOrdinalEqual $answer.Status 'NoKey') { $verdict.Warn = 'The authenticity file of the {0} {1} cannot be checked: {2}. Set Transfer.KeyFile in the configuration file (a window and an unattended run cannot type a passphrase), or give -AuthPassphrase.' -f $What, $leaf, $answer.Reason }
    else { $verdict.Warn = 'The authenticity file of the {0} {1} does NOT match: {2}. The {0} may have been changed or made by someone who does not hold the shared secret. Copy the files again from the other server, and check that both servers use the same passphrase or key file.' -f $What, $leaf, $answer.Reason }
    if ($Required) { $verdict.Refuse = $true; $verdict.Warn = 'Transfer.RequireAuthentication is on: ' + $verdict.Warn }
    return $verdict
}
function Test-PraAuthPassphraseEqual {
    <# True when two typed passphrases are the same (compared in constant time, after the same normalisation that the key derivation uses). #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][securestring]$First, [Parameter(Mandatory)][securestring]$Second)
    $left = $null; $right = $null
    try {
        $left = ConvertTo-PraAuthPassphraseBytes -Passphrase $First; $right = ConvertTo-PraAuthPassphraseBytes -Passphrase $Second
        return [Security.Cryptography.CryptographicOperations]::FixedTimeEquals($left, $right)
    }
    catch { return $false }
    finally { if ($null -ne $left) { [Array]::Clear($left, 0, $left.Length) }; if ($null -ne $right) { [Array]::Clear($right, 0, $right.Length) } }
}

function Get-PraAuthInputBytes {
    <# The bytes the MAC covers: a constant label, the kind of file, the Environment, the batch, the creation time and the SHA-256 of the file, each with a 4-byte length in front. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$FileKind, [Parameter(Mandatory)][string]$Environment, [Parameter(Mandatory)][string]$BatchId, [Parameter(Mandatory)][string]$CreatedUtc, [Parameter(Mandatory)][string]$FileSha256)
    $utf8 = New-Object Text.UTF8Encoding($false)
    $memory = New-Object IO.MemoryStream
    try {
        foreach ($part in @('PRA-AUTH-1', $FileKind, $Environment.ToLowerInvariant(), $BatchId.ToLowerInvariant(), $CreatedUtc, $FileSha256.ToLowerInvariant())) {
            $bytes = $utf8.GetBytes([string]$part)
            $length = [BitConverter]::GetBytes([int]$bytes.Length)
            if ([BitConverter]::IsLittleEndian) { [Array]::Reverse($length) }
            $memory.Write($length, 0, 4); $memory.Write($bytes, 0, $bytes.Length)
        }
        return , $memory.ToArray()
    }
    finally { $memory.Dispose() }
}

function Write-PraAuthSidecar {
    <#
    .SYNOPSIS
        Writes <Path>.auth next to a package or a retention proof: an HMAC-SHA-256 of what the file is (kind, Environment, batch, creation time, SHA-256) under a key that only a holder of the secret can make.
    .DESCRIPTION
        The key is a key file (at least 32 random bytes) or a key derived from a typed passphrase with PBKDF2-HMAC-SHA-256 (600 000 iterations, a random salt of 16 bytes stored in the file). The passphrase and the key are never written.
        Both servers hold the secret: the file proves that a holder of the secret made the file, not which server. Never overwrites.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$FileKind, [Parameter(Mandatory)][string]$Environment, [Parameter(Mandatory)][string]$BatchId,
        [Parameter(Mandatory)][string]$CreatedUtc, [Parameter(Mandatory)][string]$FileSha256, [securestring]$Passphrase, [string]$KeyFile = '')
    if ([bool]$Passphrase -eq [bool]$KeyFile) { throw 'Give a passphrase or a key file, not both and not none.' }
    $header = [ordered]@{ SchemaVersion = 1; Kind = 'Authenticity'; Algorithm = 'HMAC-SHA256'; FileKind = $FileKind; Environment = $Environment; BatchId = $BatchId.ToLowerInvariant(); CreatedUtc = $CreatedUtc; FileSha256 = $FileSha256.ToLowerInvariant() }
    $key = $null; $secret = $null
    try {
        if ($KeyFile) { $key = Read-PraAuthKeyFile -Path $KeyFile; $header['KeySource'] = 'KeyFile' }
        else {
            $salt = [Security.Cryptography.RandomNumberGenerator]::GetBytes(16)
            $secret = ConvertTo-PraAuthPassphraseBytes -Passphrase $Passphrase
            $key = [Security.Cryptography.Rfc2898DeriveBytes]::Pbkdf2($secret, $salt, $script:PraAuthMinimumIterations, [Security.Cryptography.HashAlgorithmName]::SHA256, 32)
            $header['KeySource'] = 'Passphrase'; $header['Kdf'] = 'PBKDF2-HMAC-SHA256'; $header['Iterations'] = $script:PraAuthMinimumIterations; $header['Salt'] = [Convert]::ToBase64String($salt)
        }
        $macInput = Get-PraAuthInputBytes -FileKind $FileKind -Environment $Environment -BatchId $BatchId -CreatedUtc $CreatedUtc -FileSha256 $FileSha256
        $header['Mac'] = [Convert]::ToBase64String([Security.Cryptography.HMACSHA256]::HashData($key, $macInput))
    }
    finally { if ($null -ne $key) { [Array]::Clear($key, 0, $key.Length) }; if ($null -ne $secret) { [Array]::Clear($secret, 0, $secret.Length) } }
    $target = $Path + '.auth'
    $stream = New-Object IO.FileStream($target, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes(($header | ConvertTo-Json -Depth 4)); $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
    return $target
}

function Test-PraAuthSidecar {
    <#
    .SYNOPSIS
        Checks <Path>.auth against the file it sits next to. Never throws and never writes.
    .OUTPUTS
        Status: Absent (no .auth file), Valid, Invalid (it does not match the file or the key) or NoKey (this run has no key of the kind the file needs); Reason says why in a plain sentence.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$FileKind, [Parameter(Mandatory)][string]$Environment, [Parameter(Mandatory)][string]$BatchId,
        [Parameter(Mandatory)][string]$CreatedUtc, [Parameter(Mandatory)][string]$FileSha256, [securestring]$Passphrase, [string]$KeyFile = '')
    $sidecar = $Path + '.auth'
    $answer = { param([string]$Status, [string]$Reason) [pscustomobject][ordered]@{ Status = $Status; Reason = $Reason; Sidecar = $sidecar } }
    $key = $null; $secret = $null
    try {
        if (-not [IO.File]::Exists($sidecar)) { return (& $answer 'Absent' 'there is no .auth file next to it') }
        if (([IO.FileInfo]$sidecar).Length -gt 16384) { return (& $answer 'Invalid' 'the .auth file is too large to be one') }
        $data = [IO.File]::ReadAllText($sidecar).TrimStart([char]0xFEFF) | ConvertFrom-PraJson
        $iterations = Get-PraValue $data 'Iterations' 0
        if (-not (Test-PraOrdinalEqual ([string](Get-PraValue $data 'Kind' '')) 'Authenticity') -or [int](Get-PraValue $data 'SchemaVersion' 0) -ne 1 -or -not (Test-PraOrdinalEqual ([string](Get-PraValue $data 'Algorithm' '')) 'HMAC-SHA256')) {
            return (& $answer 'Invalid' 'it is not an authenticity file of this version')
        }
        $headerCreated = [string](Get-PraValue $data 'CreatedUtc' '')
        $sameTime = Test-PraOrdinalEqual $headerCreated $CreatedUtc
        if (-not $sameTime) {
            $left = [datetime]::MinValue; $right = [datetime]::MinValue
            $styles = [Globalization.DateTimeStyles]::RoundtripKind
            if ([datetime]::TryParse($headerCreated, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$left) -and [datetime]::TryParse($CreatedUtc, [Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$right)) { $sameTime = ($left.ToUniversalTime().Ticks.Equals($right.ToUniversalTime().Ticks)) }
        }
        if (-not (Test-PraOrdinalEqual ([string](Get-PraValue $data 'FileKind' '')) $FileKind) -or -not (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $data 'Environment' '')) $Environment) -or
            -not (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $data 'BatchId' '')) $BatchId) -or -not $sameTime -or -not (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $data 'FileSha256' '')) $FileSha256)) {
            return (& $answer 'Invalid' 'it was made for another file, batch or Environment, or the file was changed after it was made')
        }
        $source = [string](Get-PraValue $data 'KeySource' '')
        if (Test-PraOrdinalEqual $source 'KeyFile') {
            if (-not $KeyFile) { return (& $answer 'NoKey' 'it was made with a key file and this server has none (Transfer.KeyFile)') }
            $key = Read-PraAuthKeyFile -Path $KeyFile
        }
        elseif (Test-PraOrdinalEqual $source 'Passphrase') {
            if ($null -eq $Passphrase) { return (& $answer 'NoKey' 'it was made with a passphrase and this run has none (type it, or give -AuthPassphrase)') }
            if (($iterations -isnot [int] -and $iterations -isnot [long]) -or [long]$iterations -lt $script:PraAuthMinimumIterations -or [long]$iterations -gt $script:PraAuthMaximumIterations) { return (& $answer 'Invalid' 'its key derivation is not one this version accepts') }
            $salt = [Convert]::FromBase64String([string](Get-PraValue $data 'Salt' ''))
            if ($salt.Length -lt 16 -or $salt.Length -gt 64) { return (& $answer 'Invalid' 'its salt is not acceptable') }
            $secret = ConvertTo-PraAuthPassphraseBytes -Passphrase $Passphrase
            $key = [Security.Cryptography.Rfc2898DeriveBytes]::Pbkdf2($secret, $salt, [int]$iterations, [Security.Cryptography.HashAlgorithmName]::SHA256, 32)
        }
        else { return (& $answer 'Invalid' 'it names a key source that this version does not know') }
        $macInput = Get-PraAuthInputBytes -FileKind $FileKind -Environment $Environment -BatchId $BatchId -CreatedUtc $headerCreated -FileSha256 $FileSha256
        $expected = [Security.Cryptography.HMACSHA256]::HashData($key, $macInput)
        $actual = [Convert]::FromBase64String([string](Get-PraValue $data 'Mac' ''))
        if ([Security.Cryptography.CryptographicOperations]::FixedTimeEquals($expected, $actual)) { return (& $answer 'Valid' 'the tag matches the file under the key of this server') }
        return (& $answer 'Invalid' 'the tag does not match: another key, or a file that was not made with the shared secret')
    }
    catch { return (& $answer 'Invalid' 'it cannot be read as an authenticity file') }
    finally { if ($null -ne $key) { [Array]::Clear($key, 0, $key.Length) }; if ($null -ne $secret) { [Array]::Clear($secret, 0, $secret.Length) } }
}
#endregion


#region 7c. Protection of the files at rest ---------------------------------------------------------------------
# Optional (Storage.Protect, off by default): the backups, the AD proof, the raw capture, the phase data and the transfer packages are written as an AES-256-GCM envelope.
# Envelope: 'PRAPROT', version, mode, chunk size, a 12-byte nonce, then what the mode needs (key id and wrapped data key; salt and iterations; salt), then the chunks
# (at most 1 MiB of ciphertext and a 16-byte tag each). The header, the position of the chunk and the end of the file are authenticated with every chunk.
# The key of the chunks and the key of the key check are two different keys, each derived (HKDF-SHA-256) from the master key of the file (the key file, the PBKDF2 key of the passphrase, or the unwrapped data key) with its own purpose label.
# The envelope gives confidentiality and integrity. With a certificate, anyone who holds the public certificate can write an envelope: it does not prove who wrote it (the shared secret of the transfer files, Transfer.Authenticate, does).
# The .sha256 files and the manifests hash the bytes as they are stored (the envelope): copying, comparing and checking a file never needs a key.

$script:PraProtectMagic = [byte[]](0x50, 0x52, 0x41, 0x50, 0x52, 0x4F, 0x54)
$script:PraProtectChunk = 1048576
$script:PraProtectMaxBytes = [long]1610612736
$script:PraProtectMinimumRsaBits = 2048
$script:PraProtectInfoPrefix = 'PRA-PROTECT-1-'
$script:PraThumbprintMarks = [string]::new([char[]](0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0xFEFF))
$script:PraProtection = $null
$script:PraProtectionKeys = New-Object 'Collections.Generic.Dictionary[string,byte[]]' ([StringComparer]::Ordinal)
$script:PraProtectionStores = @(@('CurrentUser', 'My'), @('LocalMachine', 'My'))
$script:PraKeyCache = [pscustomobject]@{ KeyFilePath = ''; KeyFileBytes = $null; Certificate = $null }

function New-PraProtectionError {
    <# An error record with an id that a caller can test (PraProtectedNoKey, PraProtectedWrongKey, PraProtectedTampered, PraProtectedDamaged, PraProtectedTooLarge, PraProtectionNotReady). #>
    [CmdletBinding()]
    [OutputType([Management.Automation.ErrorRecord])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Only builds an error record.')]
    param([Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)][string]$Message)
    return [Management.Automation.ErrorRecord]::new([InvalidOperationException]::new($Message), $Id, [Management.Automation.ErrorCategory]::InvalidData, $null)
}

function ConvertTo-PraProtectionThumbprint {
    <# The 40 hexadecimal characters of a certificate thumbprint in upper case, from the text as it is copied from the certificate window (spaces and invisible marks are dropped); '' when the text is not a thumbprint. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyString()][AllowNull()][string]$Value)
    if ([string]::IsNullOrEmpty($Value)) { return '' }
    if ($Value -notmatch ('\A[\s' + $script:PraThumbprintMarks + '0-9A-Fa-f]+\z')) { return '' }
    $clean = [regex]::Replace($Value, '[^0-9A-Fa-f]', '').ToUpperInvariant()
    if ($clean.Length -ne 40) { return '' }
    return $clean
}

function New-PraProtection {
    <#
    .SYNOPSIS
        The description of how this run protects and reads files at rest: Mode (Off, Certificate or Passphrase), the certificate thumbprint, the key file, a typed passphrase or a provider that asks for it when it is needed.
    #>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Only builds an object in memory.')]
    param([string]$Mode = 'Off', [string]$CertificateThumbprint = '', [string]$KeyFile = '', [securestring]$Passphrase, [scriptblock]$PassphraseProvider)
    $official = Resolve-PraOfficialValue $Mode @('Off', 'Certificate', 'Passphrase')
    if ($null -eq $official) { throw 'Protection: the mode must be Off, Certificate or Passphrase.' }
    return [pscustomobject]@{ Mode = [string]$official; Thumbprint = (ConvertTo-PraProtectionThumbprint $CertificateThumbprint); KeyFile = [string]$KeyFile; Passphrase = $Passphrase; Provider = $PassphraseProvider; Salt = $null }
}

function Enable-PraProtection {
    <#
    .SYNOPSIS
        Makes a protection the one of this process: the writers protect with it and the readers decrypt with it.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Protection)
    Disable-PraProtection
    $script:PraProtection = $Protection
}

function Disable-PraProtection {
    <#
    .SYNOPSIS
        Forgets the protection of this process: clears the keys derived from a passphrase, the key file read for this run and releases the certificate kept for this run.
    #>
    [CmdletBinding()]
    param()
    foreach ($key in @($script:PraProtectionKeys.Values)) { [Array]::Clear($key, 0, $key.Length) }
    $script:PraProtectionKeys.Clear()
    if ($null -ne $script:PraKeyCache.KeyFileBytes) { [Array]::Clear($script:PraKeyCache.KeyFileBytes, 0, $script:PraKeyCache.KeyFileBytes.Length) }
    if ($null -ne $script:PraKeyCache.Certificate) { $script:PraKeyCache.Certificate.Dispose() }
    $script:PraKeyCache.KeyFilePath = ''; $script:PraKeyCache.KeyFileBytes = $null; $script:PraKeyCache.Certificate = $null
    $script:PraProtection = $null
}

function Get-PraProtection {
    <#
    .SYNOPSIS
        The protection of this process, or $null when none was enabled.
    #>
    [CmdletBinding()]
    param()
    return $script:PraProtection
}

function Test-PraProtectionOn {
    <#
    .SYNOPSIS
        True when the files this process writes are protected (Storage.Protect is not Off).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param($Protection = $script:PraProtection)
    return ($null -ne $Protection -and -not (Test-PraOrdinalEqual ([string]$Protection.Mode) 'Off'))
}

function Get-PraProtectionLabel {
    <#
    .SYNOPSIS
        The mode in a few words, for the settings block and the Preview.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param($Protection = $script:PraProtection)
    if (-not (Test-PraProtectionOn $Protection)) { return 'off' }
    if (Test-PraOrdinalEqual ([string]$Protection.Mode) 'Certificate') { return ('certificate {0}' -f $Protection.Thumbprint) }
    if ([string]$Protection.KeyFile) { return ('passphrase from the key file {0}' -f (ConvertTo-PraSafeText ([string]$Protection.KeyFile))) }
    return 'typed passphrase'
}

function Find-PraProtectionCertificate {
    <# The certificate with this thumbprint in CurrentUser\My and in LocalMachine\My (read only): the one that has a private key this account can use is preferred, then one with a private key it cannot open, then a public-only copy; $null when there is none. The caller disposes it. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Thumbprint)
    $wanted = ConvertTo-PraProtectionThumbprint $Thumbprint
    if (-not $wanted) { return $null }
    $best = $null; $bestRank = -1
    foreach ($place in $script:PraProtectionStores) {
        $store = [Security.Cryptography.X509Certificates.X509Store]::new($place[1], $place[0])
        try {
            $store.Open([Security.Cryptography.X509Certificates.OpenFlags]::ReadOnly -bor [Security.Cryptography.X509Certificates.OpenFlags]::OpenExistingOnly)
            foreach ($candidate in @($store.Certificates.Find([Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, $wanted, $false))) {
                $rank = 0
                if ($candidate.HasPrivateKey) {
                    $rank = 1
                    try { $key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($candidate); if ($null -ne $key) { $rank = 2; $key.Dispose() } }
                    catch { $null = $_ }
                }
                if ($rank -gt $bestRank) { if ($null -ne $best) { $best.Dispose() }; $best = $candidate; $bestRank = $rank }
                else { $candidate.Dispose() }
            }
        }
        catch { $null = $_ }
        finally { $store.Dispose() }
        if ($bestRank -ge 2) { break }
    }
    return $best
}

function Get-PraProtectionCertificate {
    <# The certificate that Test-PraProtectionKey found for this run when it is the one asked for, else the one Find-PraProtectionCertificate finds. Release it with Close-PraProtectionCertificate. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Thumbprint)
    $wanted = ConvertTo-PraProtectionThumbprint $Thumbprint
    $kept = $script:PraKeyCache.Certificate
    if ($null -ne $kept -and $wanted -and (Test-PraOrdinalIgnoreCaseEqual ([string]$kept.Thumbprint) $wanted)) { return $kept }
    return (Find-PraProtectionCertificate -Thumbprint $Thumbprint)
}

function Close-PraProtectionCertificate {
    <# Disposes a certificate from Get-PraProtectionCertificate, except the one kept for the run. #>
    [CmdletBinding()]
    param($Certificate)
    if ($null -ne $Certificate -and -not [object]::ReferenceEquals($Certificate, $script:PraKeyCache.Certificate)) { $Certificate.Dispose() }
}

function Get-PraProtectionKeyMaterial {
    <# The bytes of a key file: the copy read when Test-PraProtectionKey succeeded for this run, else the file read now. The caller clears what it gets. #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param([Parameter(Mandatory)][string]$Path)
    if ($null -ne $script:PraKeyCache.KeyFileBytes -and (Test-PraOrdinalIgnoreCaseEqual $script:PraKeyCache.KeyFilePath $Path)) { return , ([byte[]]$script:PraKeyCache.KeyFileBytes.Clone()) }
    return , (Read-PraAuthKeyFile -Path $Path)
}

function Get-PraProtectedSubKey {
    <# A key of 32 bytes for one purpose (Data: the chunks of a file, Check: its key check), derived from the master key of the file with HKDF-SHA-256; two purposes never give the same key. #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param([Parameter(Mandatory)][byte[]]$Master, [Parameter(Mandatory)][byte[]]$Salt, [Parameter(Mandatory)][ValidateSet('Data', 'Check')][string]$Purpose)
    $info = [Text.Encoding]::ASCII.GetBytes($script:PraProtectInfoPrefix + $Purpose.ToUpperInvariant())
    return , ([Security.Cryptography.HKDF]::DeriveKey([Security.Cryptography.HashAlgorithmName]::SHA256, $Master, 32, $Salt, $info))
}

function Get-PraProtectionPassphrase {
    <# The typed passphrase of the protection: the one it holds, else what its provider returns (asked once, then kept in memory for the run). $null when there is none. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Protection, [switch]$ForWriting)
    if ($null -ne $Protection.Passphrase -and $Protection.Passphrase.Length) { return $Protection.Passphrase }
    if ($null -ne $Protection.Provider) {
        $typed = & $Protection.Provider ([bool]$ForWriting)
        if ($null -ne $typed -and $typed.Length) { $Protection.Passphrase = $typed; return $typed }
    }
    return $null
}

function Get-PraProtectionPassphraseKey {
    <# The key of a typed passphrase for one salt and one iteration count: derived once per run and kept (cleared when the protection is disabled). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][securestring]$Passphrase, [Parameter(Mandatory)][byte[]]$Salt, [Parameter(Mandatory)][int]$Iterations)
    $cacheKey = '{0}|{1}' -f [Convert]::ToBase64String($Salt), $Iterations
    $cached = $null
    if ($script:PraProtectionKeys.TryGetValue($cacheKey, [ref]$cached)) { return $cached }
    $secret = $null
    try {
        $secret = ConvertTo-PraAuthPassphraseBytes -Passphrase $Passphrase
        $derived = [Security.Cryptography.Rfc2898DeriveBytes]::Pbkdf2($secret, $Salt, $Iterations, [Security.Cryptography.HashAlgorithmName]::SHA256, 32)
        $script:PraProtectionKeys[$cacheKey] = $derived
        return $derived
    }
    finally { if ($null -ne $secret) { [Array]::Clear($secret, 0, $secret.Length) } }
}

function ConvertTo-PraBigEndian {
    <# An unsigned integer as bytes, most significant first. #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param([Parameter(Mandatory)][uint64]$Value, [Parameter(Mandatory)][int]$Size)
    $bytes = New-Object byte[] $Size
    for ($position = $Size - 1; $position -ge 0; $position--) { $bytes[$position] = [byte]($Value -band 0xFF); $Value = $Value -shr 8 }
    return , $bytes
}

function Get-PraProtectedNonce {
    <# The nonce of one chunk: the nonce of the file with the number of the chunk mixed into its last 8 bytes. #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param([Parameter(Mandatory)][byte[]]$Base, [Parameter(Mandatory)][uint64]$Index)
    $nonce = [byte[]]$Base.Clone()
    for ($position = 0; $position -lt 8; $position++) { $nonce[11 - $position] = [byte]($nonce[11 - $position] -bxor [byte](($Index -shr (8 * $position)) -band 0xFF)) }
    return , $nonce
}

function Get-PraProtectedKeyCheck {
    <# Eight bytes that tell a wrong passphrase or key file from a changed file: a MAC of the nonce of the file under the key. #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param([Parameter(Mandatory)][byte[]]$Key, [Parameter(Mandatory)][byte[]]$Nonce)
    $message = New-Object byte[] (12 + $Nonce.Length)
    [Buffer]::BlockCopy([Text.Encoding]::ASCII.GetBytes('PRA-KEYCHECK'), 0, $message, 0, 12)
    [Buffer]::BlockCopy($Nonce, 0, $message, 12, $Nonce.Length)
    $mac = [Security.Cryptography.HMACSHA256]::HashData($Key, $message)
    return , ([byte[]]$mac[0..7])
}

function Get-PraProtectedChunkData {
    <# The associated data of one chunk: the header, the number of the chunk and whether it is the last one. #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param([Parameter(Mandatory)][byte[]]$Header, [Parameter(Mandatory)][uint64]$Index, [Parameter(Mandatory)][bool]$Final)
    $data = New-Object byte[] ($Header.Length + 9)
    [Buffer]::BlockCopy($Header, 0, $data, 0, $Header.Length)
    $number = ConvertTo-PraBigEndian -Value $Index -Size 8
    [Buffer]::BlockCopy($number, 0, $data, $Header.Length, 8)
    $data[$data.Length - 1] = [byte]$(if ($Final) { 1 } else { 0 })
    return , $data
}

function New-PraProtectedHeader {
    <#
    .SYNOPSIS
        The header of a new envelope and the key of its chunks, for the protection of this run. The caller clears Key.
    #>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Only builds bytes in memory.')]
    param([Parameter(Mandatory)]$Protection)
    $nonce = [Security.Cryptography.RandomNumberGenerator]::GetBytes(12)
    $tail = New-Object IO.MemoryStream
    $key = $null; $certificate = $null
    try {
        if (Test-PraOrdinalEqual ([string]$Protection.Mode) 'Certificate') {
            $mode = 1
            $certificate = Get-PraProtectionCertificate -Thumbprint ([string]$Protection.Thumbprint)
            if ($null -eq $certificate) { throw (New-PraProtectionError 'PraProtectionNotReady' ('Storage.Protect = Certificate, but the certificate {0} was not found in CurrentUser\My or LocalMachine\My of this computer.' -f $Protection.Thumbprint)) }
            $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($certificate)
            if ($null -eq $rsa) { throw (New-PraProtectionError 'PraProtectionNotReady' ('The certificate {0} has no RSA key: only an RSA certificate can protect files (Storage.CertificateThumbprint).' -f $Protection.Thumbprint)) }
            $dataKey = $null
            try {
                if ($rsa.KeySize -lt $script:PraProtectMinimumRsaBits) { throw (New-PraProtectionError 'PraProtectionNotReady' ('The RSA key of the certificate {0} has {1} bits: at least {2} are needed (Storage.CertificateThumbprint).' -f $Protection.Thumbprint, $rsa.KeySize, $script:PraProtectMinimumRsaBits)) }
                $dataKey = [Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
                $wrapped = $rsa.Encrypt($dataKey, [Security.Cryptography.RSAEncryptionPadding]::OaepSHA256)
                $key = Get-PraProtectedSubKey -Master $dataKey -Salt $nonce -Purpose Data
            }
            finally { $rsa.Dispose(); if ($null -ne $dataKey) { [Array]::Clear($dataKey, 0, $dataKey.Length) } }
            $identifier = [Convert]::FromHexString([string]$Protection.Thumbprint)
            $tail.WriteByte([byte]$identifier.Length); $tail.Write($identifier, 0, $identifier.Length)
            $length = ConvertTo-PraBigEndian -Value ([uint64]$wrapped.Length) -Size 2
            $tail.Write($length, 0, 2); $tail.Write($wrapped, 0, $wrapped.Length)
        }
        else {
            $salt = $null
            if ([string]$Protection.KeyFile) {
                $mode = 3
                $salt = [Security.Cryptography.RandomNumberGenerator]::GetBytes(16)
                $material = Get-PraProtectionKeyMaterial -Path ([string]$Protection.KeyFile)
                $checkKey = $null
                try { $key = Get-PraProtectedSubKey -Master $material -Salt $salt -Purpose Data; $checkKey = Get-PraProtectedSubKey -Master $material -Salt $salt -Purpose Check }
                finally { [Array]::Clear($material, 0, $material.Length) }
                $tail.WriteByte(16); $tail.Write($salt, 0, 16)
                try { $check = Get-PraProtectedKeyCheck -Key $checkKey -Nonce $nonce } finally { [Array]::Clear($checkKey, 0, $checkKey.Length) }
                $tail.Write($check, 0, 8)
            }
            else {
                $mode = 2
                $typed = Get-PraProtectionPassphrase -Protection $Protection -ForWriting
                if ($null -eq $typed) { throw (New-PraProtectionError 'PraProtectionNotReady' 'Storage.Protect = Passphrase, but this run has no passphrase and no key file: set Storage.KeyFile, give -ProtectPassphrase, or type the passphrase at a console.') }
                if ($null -eq $Protection.Salt) { $Protection.Salt = [Security.Cryptography.RandomNumberGenerator]::GetBytes(16) }
                $salt = [byte[]]$Protection.Salt
                $master = Get-PraProtectionPassphraseKey -Passphrase $typed -Salt $salt -Iterations $script:PraAuthMinimumIterations
                $key = Get-PraProtectedSubKey -Master $master -Salt $salt -Purpose Data
                $tail.WriteByte(16); $tail.Write($salt, 0, 16)
                $iterations = ConvertTo-PraBigEndian -Value ([uint64]$script:PraAuthMinimumIterations) -Size 4
                $tail.Write($iterations, 0, 4)
                $checkKey = Get-PraProtectedSubKey -Master $master -Salt $salt -Purpose Check
                try { $check = Get-PraProtectedKeyCheck -Key $checkKey -Nonce $nonce } finally { [Array]::Clear($checkKey, 0, $checkKey.Length) }
                $tail.Write($check, 0, 8)
            }
        }
        $head = New-Object IO.MemoryStream
        try {
            $head.Write($script:PraProtectMagic, 0, 7); $head.WriteByte(1); $head.WriteByte([byte]$mode)
            $chunk = ConvertTo-PraBigEndian -Value ([uint64]$script:PraProtectChunk) -Size 4
            $head.Write($chunk, 0, 4); $head.Write($nonce, 0, 12)
            $tailBytes = $tail.ToArray(); $head.Write($tailBytes, 0, $tailBytes.Length)
            return [pscustomobject]@{ Header = $head.ToArray(); Nonce = $nonce; Key = $key }
        }
        finally { $head.Dispose() }
    }
    catch { if ($null -ne $key) { [Array]::Clear($key, 0, $key.Length) }; throw }
    finally { $tail.Dispose(); Close-PraProtectionCertificate -Certificate $certificate }
}

function Write-PraProtectedFile {
    <#
    .SYNOPSIS
        Writes a file as a protected envelope: to a temporary file next to it, then moved into place. Never overwrites, never writes the clear content to disk, never leaves a partial file.
    .PARAMETER Content
        The clear bytes (or -Stream, a MemoryStream holding them; its whole content is used).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [byte[]]$Content, [IO.MemoryStream]$Stream, $Protection = $script:PraProtection)
    if (-not (Test-PraProtectionOn $Protection)) { throw (New-PraProtectionError 'PraProtectionNotReady' 'Protection is off: the file is not written as an envelope.') }
    if ($null -ne $Stream) { $buffer = $Stream.GetBuffer(); $length = [long]$Stream.Length }
    elseif ($null -ne $Content) { $buffer = $Content; $length = [long]$Content.LongLength }
    else { $buffer = [byte[]]@(); $length = [long]0 }
    $full = [IO.Path]::GetFullPath($Path)
    if ($length -gt $script:PraProtectMaxBytes) { throw (New-PraProtectionError 'PraProtectedTooLarge' ('The file {0} is {1} MB: more than the {2} MB that can be protected in one file. Keep Storage.Protect = Off for this much data, or split the batch.' -f (Get-PraSafeText ([IO.Path]::GetFileName($full))), [long]($length / 1MB), [long]($script:PraProtectMaxBytes / 1MB))) }
    if ([IO.File]::Exists($full)) { throw ('The file {0} already exists: it is never overwritten.' -f (Get-PraSafeText ([IO.Path]::GetFileName($full)))) }
    $temporary = $full + '.' + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.tmp'
    $prepared = New-PraProtectedHeader -Protection $Protection
    $aes = $null; $file = $null
    try {
        $aes = [Security.Cryptography.AesGcm]::new($prepared.Key, 16)
        $file = New-Object IO.FileStream($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None, 65536, [IO.FileOptions]::WriteThrough)
        $file.Write($prepared.Header, 0, $prepared.Header.Length)
        $chunk = $script:PraProtectChunk
        $count = [long][Math]::Max(1, [Math]::Ceiling($length / [double]$chunk))
        for ([long]$index = 0; $index -lt $count; $index++) {
            $offset = $index * $chunk
            $size = [int][Math]::Min([long]$chunk, $length - $offset)
            $plain = New-Object byte[] $size
            if ($size -gt 0) { [Buffer]::BlockCopy($buffer, [int]$offset, $plain, 0, $size) }
            $cipher = New-Object byte[] $size; $tag = New-Object byte[] 16
            $nonce = Get-PraProtectedNonce -Base $prepared.Nonce -Index $index
            $associated = Get-PraProtectedChunkData -Header $prepared.Header -Index $index -Final ([long]$index -eq ($count - 1))
            $aes.Encrypt($nonce, $plain, $cipher, $tag, $associated)
            $file.Write($cipher, 0, $size); $file.Write($tag, 0, 16)
            [Array]::Clear($plain, 0, $plain.Length)
        }
        $file.Flush($true); $file.Dispose(); $file = $null
        [IO.File]::Move($temporary, $full)
    }
    catch { if ($null -ne $file) { $file.Dispose(); $file = $null }; try { [IO.File]::Delete($temporary) } catch { $null = $_ }; throw }
    finally {
        if ($null -ne $aes) { $aes.Dispose() }
        if ($null -ne $prepared.Key) { [Array]::Clear($prepared.Key, 0, $prepared.Key.Length) }
        if ($null -ne $file) { $file.Dispose() }
    }
}

function Test-PraProtectedFile {
    <#
    .SYNOPSIS
        True when the file starts with the signature of a protected envelope. A file that cannot be read is not one.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string]$Path)
    try {
        $stream = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            $head = New-Object byte[] 7
            if ($stream.Read($head, 0, 7) -ne 7) { return $false }
            for ($position = 0; $position -lt 7; $position++) { if ([int]$head[$position] -ne [int]$script:PraProtectMagic[$position]) { return $false } }
            return $true
        }
        finally { $stream.Dispose() }
    }
    catch { return $false }
}

function Read-PraProtectedHeader {
    <# Reads the header of an envelope from its first bytes: Version, Mode (1 certificate, 2 passphrase, 3 key file), KeyId (thumbprint), Wrapped, Salt, Iterations, Nonce and Length. $null when it is not a valid header. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][byte[]]$Bytes)
    try {
        if ($Bytes.Length -lt 26) { return $null }
        for ($position = 0; $position -lt 7; $position++) { if ([int]$Bytes[$position] -ne [int]$script:PraProtectMagic[$position]) { return $null } }
        $header = [ordered]@{ Version = [int]$Bytes[7]; Mode = [int]$Bytes[8]; Chunk = 0; Nonce = $null; KeyId = ''; Wrapped = $null; Salt = $null; Iterations = 0; Check = $null; Length = 0 }
        if ($header.Version -ne 1) { return $null }
        $header.Chunk = ([int]$Bytes[9] -shl 24) -bor ([int]$Bytes[10] -shl 16) -bor ([int]$Bytes[11] -shl 8) -bor [int]$Bytes[12]
        if ($header.Chunk -lt 1024 -or $header.Chunk -gt 16777216) { return $null }
        $header.Nonce = [byte[]]$Bytes[13..24]
        $position = 25
        if ($header.Mode -eq 1) {
            $idLength = [int]$Bytes[$position]; $position++
            if ($idLength -ne 20 -or $Bytes.Length -lt ($position + $idLength + 2)) { return $null }
            $header.KeyId = [Convert]::ToHexString([byte[]]$Bytes[$position..($position + $idLength - 1)]); $position += $idLength
            $wrapLength = ([int]$Bytes[$position] -shl 8) -bor [int]$Bytes[$position + 1]; $position += 2
            if ($wrapLength -lt 32 -or $wrapLength -gt 1024 -or $Bytes.Length -lt ($position + $wrapLength)) { return $null }
            $header.Wrapped = [byte[]]$Bytes[$position..($position + $wrapLength - 1)]; $position += $wrapLength
        }
        elseif ($header.Mode -eq 2 -or $header.Mode -eq 3) {
            $saltLength = [int]$Bytes[$position]; $position++
            if ($saltLength -ne 16 -or $Bytes.Length -lt ($position + $saltLength)) { return $null }
            $header.Salt = [byte[]]$Bytes[$position..($position + $saltLength - 1)]; $position += $saltLength
            if ($header.Mode -eq 2) {
                if ($Bytes.Length -lt ($position + 4)) { return $null }
                $header.Iterations = ([int]$Bytes[$position] -shl 24) -bor ([int]$Bytes[$position + 1] -shl 16) -bor ([int]$Bytes[$position + 2] -shl 8) -bor [int]$Bytes[$position + 3]; $position += 4
                if ($header.Iterations -lt $script:PraAuthMinimumIterations -or $header.Iterations -gt $script:PraAuthMaximumIterations) { return $null }
            }
            if ($Bytes.Length -lt ($position + 8)) { return $null }
            $header.Check = [byte[]]$Bytes[$position..($position + 7)]; $position += 8
        }
        else { return $null }
        $header.Length = $position
        return [pscustomobject]$header
    }
    catch { return $null }
}

function Get-PraProtectedNeed {
    <# What a file needs to be read, in the words of the settings: for a message that names the file. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)]$Header)
    if ([int]$Header.Mode -eq 1) { return ('the certificate with the thumbprint {0} and its private key (Storage.Protect = Certificate, the certificate in CurrentUser\My or LocalMachine\My of the account that runs the tool)' -f $Header.KeyId) }
    if ([int]$Header.Mode -eq 3) { return 'the key file that protected it (Storage.Protect = Passphrase with Storage.KeyFile set to that file)' }
    return 'the passphrase that protected it (Storage.Protect = Passphrase: type it at a console, or give -ProtectPassphrase)'
}

function Get-PraProtectedInfo {
    <# What the header of a file says: Mode (Certificate, Passphrase or KeyFile), KeyId and Need; $null when the file is not a protected envelope. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    try {
        $stream = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try { $head = New-Object byte[] 2048; $count = $stream.Read($head, 0, $head.Length); $header = Read-PraProtectedHeader -Bytes ([byte[]]$head[0..([Math]::Max(0, $count - 1))]) }
        finally { $stream.Dispose() }
    }
    catch { return $null }
    if ($null -eq $header) { return $null }
    $names = @{ 1 = 'Certificate'; 2 = 'Passphrase'; 3 = 'KeyFile' }
    return [pscustomobject]@{ Mode = [string]$names[[int]$header.Mode]; KeyId = [string]$header.KeyId; Need = (Get-PraProtectedNeed -Header $header) }
}

function Get-PraProtectedKey {
    <# The keys of an envelope, from the key material of this run: Key (the chunks) and CheckKey (the key check; $null with a certificate). Throws PraProtectedNoKey (the run has no such key) or PraProtectedWrongKey (the certificate cannot unwrap it). The caller clears both. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Header, [Parameter(Mandatory)][string]$Leaf, $Protection)
    $need = Get-PraProtectedNeed -Header $Header
    $noKey = { param([string]$Why) New-PraProtectionError 'PraProtectedNoKey' ("The file '{0}' is protected and this run cannot read it: {1}. It needs {2}." -f $Leaf, $Why, $need) }
    if ([int]$Header.Mode -eq 1) {
        $certificate = Get-PraProtectionCertificate -Thumbprint ([string]$Header.KeyId)
        if ($null -eq $certificate) { throw (& $noKey ('the certificate {0} is not in CurrentUser\My or LocalMachine\My here' -f $Header.KeyId)) }
        try {
            $rsa = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate)
            if ($null -eq $rsa) { throw (& $noKey ('the certificate {0} has no private key available to this account, or no RSA key' -f $Header.KeyId)) }
            try {
                $dataKey = $null
                try { $dataKey = $rsa.Decrypt([byte[]]$Header.Wrapped, [Security.Cryptography.RSAEncryptionPadding]::OaepSHA256) }
                catch [Security.Cryptography.CryptographicException] { throw (New-PraProtectionError 'PraProtectedWrongKey' ("The file '{0}' is protected and the certificate {1} cannot open it: its private key does not match the one that protected the file, or the file was changed. It needs {2}." -f $Leaf, $Header.KeyId, $need)) }
                try { return [pscustomobject]@{ Key = (Get-PraProtectedSubKey -Master $dataKey -Salt ([byte[]]$Header.Nonce) -Purpose Data); CheckKey = $null } }
                finally { [Array]::Clear($dataKey, 0, $dataKey.Length) }
            }
            finally { $rsa.Dispose() }
        }
        finally { Close-PraProtectionCertificate -Certificate $certificate }
    }
    if ([int]$Header.Mode -eq 3) {
        if ($null -eq $Protection -or -not [string]$Protection.KeyFile) { throw (& $noKey 'Storage.KeyFile is not set') }
        try { $material = Get-PraProtectionKeyMaterial -Path ([string]$Protection.KeyFile) } catch { throw (& $noKey ('the key file cannot be read: ' + (ConvertTo-PraSafeText ([string]$_.Exception.Message)))) }
        try { return [pscustomobject]@{ Key = (Get-PraProtectedSubKey -Master $material -Salt ([byte[]]$Header.Salt) -Purpose Data); CheckKey = (Get-PraProtectedSubKey -Master $material -Salt ([byte[]]$Header.Salt) -Purpose Check) } }
        finally { [Array]::Clear($material, 0, $material.Length) }
    }
    $typed = if ($null -ne $Protection) { Get-PraProtectionPassphrase -Protection $Protection } else { $null }
    if ($null -eq $typed) { throw (& $noKey 'this run has no passphrase') }
    $master = Get-PraProtectionPassphraseKey -Passphrase $typed -Salt ([byte[]]$Header.Salt) -Iterations ([int]$Header.Iterations)
    return [pscustomobject]@{ Key = (Get-PraProtectedSubKey -Master $master -Salt ([byte[]]$Header.Salt) -Purpose Data); CheckKey = (Get-PraProtectedSubKey -Master $master -Salt ([byte[]]$Header.Salt) -Purpose Check) }
}

function Read-PraProtectedStream {
    <#
    .SYNOPSIS
        The clear content of a protected file, as a MemoryStream at position 0. Throws PraProtectedNoKey, PraProtectedWrongKey, PraProtectedTampered or PraProtectedDamaged, each naming the file.
    .PARAMETER MaxBytes
        When above 0, the chunks are decrypted one by one only until at least that many clear bytes are read: the stream holds the start of the content (every chunk read is authenticated; the rest of the file is not read).
    #>
    [CmdletBinding()]
    [OutputType([IO.MemoryStream])]
    param([Parameter(Mandatory)][string]$Path, $Protection = $script:PraProtection, [long]$MaxBytes = 0)
    $leaf = Get-PraSafeText ([IO.Path]::GetFileName($Path))
    $stream = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $result = $null; $keyInfo = $null; $aes = $null
    try {
        $length = $stream.Length
        if ($length -gt ($script:PraProtectMaxBytes + 1048576)) { throw (New-PraProtectionError 'PraProtectedTooLarge' ("The protected file '{0}' is {1} MB: too large to be read." -f $leaf, [long]($length / 1MB))) }
        $head = New-Object byte[] ([int][Math]::Min(2048, $length))
        $null = $stream.Read($head, 0, $head.Length)
        $header = Read-PraProtectedHeader -Bytes $head
        if ($null -eq $header) { throw (New-PraProtectionError 'PraProtectedDamaged' ("The file '{0}' starts like a protected file, but its header is not valid: it is damaged, or it was written by a newer version of this tool." -f $leaf)) }
        $keyInfo = Get-PraProtectedKey -Header $header -Leaf $leaf -Protection $Protection
        if ($null -ne $header.Check -and -not [Security.Cryptography.CryptographicOperations]::FixedTimeEquals([byte[]]$header.Check, (Get-PraProtectedKeyCheck -Key $keyInfo.CheckKey -Nonce ([byte[]]$header.Nonce)))) {
            throw (New-PraProtectionError 'PraProtectedWrongKey' ("The file '{0}' cannot be opened: the passphrase or the key file of this run is not the one that protected it. It needs {1}." -f $leaf, (Get-PraProtectedNeed -Header $header)))
        }
        $headerBytes = [byte[]]$head[0..($header.Length - 1)]
        [void]$stream.Seek($header.Length, [IO.SeekOrigin]::Begin)
        $chunk = [int]$header.Chunk
        $remaining = $length - $header.Length
        if ($remaining -lt 16) { throw (New-PraProtectionError 'PraProtectedTampered' ("The protected file '{0}' is cut short: it was damaged or changed, and it is refused." -f $leaf)) }
        $aes = [Security.Cryptography.AesGcm]::new($keyInfo.Key, 16)
        $capacity = if ($MaxBytes -gt 0) { [Math]::Min($remaining, $MaxBytes + $chunk) } else { $remaining }
        $result = New-Object IO.MemoryStream ([int][Math]::Max(0, [Math]::Min($capacity, [int]::MaxValue - 1)))
        $index = [long]0
        $complete = $false
        while ($true) {
            $left = $length - $stream.Position
            $final = ($left -le ($chunk + 16))
            $size = [int]$(if ($final) { $left - 16 } else { $chunk })
            if ($size -lt 0) { throw (New-PraProtectionError 'PraProtectedTampered' ("The protected file '{0}' is cut short: it was damaged or changed, and it is refused." -f $leaf)) }
            $cipher = New-Object byte[] $size; $tag = New-Object byte[] 16
            if ([int]$stream.Read($cipher, 0, $size) -ne [int]$size -or $stream.Read($tag, 0, 16) -ne 16) { throw (New-PraProtectionError 'PraProtectedTampered' ("The protected file '{0}' is cut short: it was damaged or changed, and it is refused." -f $leaf)) }
            $plain = New-Object byte[] $size
            try { $aes.Decrypt((Get-PraProtectedNonce -Base ([byte[]]$header.Nonce) -Index $index), $cipher, $tag, $plain, (Get-PraProtectedChunkData -Header $headerBytes -Index $index -Final $final)) }
            catch [Security.Cryptography.CryptographicException] {
                throw (New-PraProtectionError 'PraProtectedTampered' ("The protected file '{0}' was changed or damaged (its authentication tag does not match): it is refused." -f $leaf))
            }
            $result.Write($plain, 0, $size)
            [Array]::Clear($plain, 0, $plain.Length)
            if ($final) { $complete = $true; break }
            if ($MaxBytes -gt 0 -and $result.Length -ge $MaxBytes) { break }
            $index++
        }
        if ($complete -and [long]$stream.Position -ne [long]$length) { throw (New-PraProtectionError 'PraProtectedTampered' ("The protected file '{0}' holds more than it declares: it was changed, and it is refused." -f $leaf)) }
        [void]$result.Seek(0, [IO.SeekOrigin]::Begin)
        $done = $result; $result = $null
        return , $done
    }
    finally {
        if ($null -ne $aes) { $aes.Dispose() }
        if ($null -ne $keyInfo) { [Array]::Clear($keyInfo.Key, 0, $keyInfo.Key.Length); if ($null -ne $keyInfo.CheckKey) { [Array]::Clear($keyInfo.CheckKey, 0, $keyInfo.CheckKey.Length) } }
        if ($null -ne $result) { $result.Dispose() }
        $stream.Dispose()
    }
}

function Open-PraContentStream {
    <#
    .SYNOPSIS
        The clear content of a file as a readable stream: the file itself when it is not protected, the decrypted content when it is. The caller disposes it.
    #>
    [CmdletBinding()]
    [OutputType([IO.Stream])]
    param([Parameter(Mandatory)][string]$Path, $Protection = $script:PraProtection)
    if (Test-PraProtectedFile -Path $Path) { return , (Read-PraProtectedStream -Path $Path -Protection $Protection) }
    return , (New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read, 65536))
}

function Read-PraFileByte {
    <# The clear bytes of a file, protected or not. #>
    [CmdletBinding()]
    [OutputType([byte[]])]
    param([Parameter(Mandatory)][string]$Path, $Protection = $script:PraProtection)
    if (Test-PraProtectedFile -Path $Path) {
        $memory = Read-PraProtectedStream -Path $Path -Protection $Protection
        try { return , $memory.ToArray() } finally { $memory.Dispose() }
    }
    return , [IO.File]::ReadAllBytes($Path)
}

function Read-PraFileText {
    <#
    .SYNOPSIS
        The text of a UTF-8 file (the byte order mark is dropped), protected or not.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Path, $Protection = $script:PraProtection)
    $bytes = Read-PraFileByte -Path $Path -Protection $Protection
    $offset = if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { 3 } else { 0 }
    return [Text.UTF8Encoding]::new($false).GetString($bytes, $offset, $bytes.Length - $offset)
}

function Read-PraFileHead {
    <#
    .SYNOPSIS
        The first characters of a text file (about -Length bytes), for a check that does not need the whole file; for a protected file, the start of its clear content.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Path, [int]$Length = 8192, $Protection = $script:PraProtection)
    if (Test-PraProtectedFile -Path $Path) {
        $memory = Read-PraProtectedStream -Path $Path -Protection $Protection -MaxBytes ([Math]::Max(1, $Length))
        try { $count = [int][Math]::Min([long]$Length, $memory.Length); return [Text.Encoding]::UTF8.GetString($memory.GetBuffer(), 0, $count).TrimStart([char]0xFEFF) }
        finally { $memory.Dispose() }
    }
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try { $buffer = New-Object byte[] $Length; $count = $stream.Read($buffer, 0, $buffer.Length); return [Text.Encoding]::UTF8.GetString($buffer, 0, $count).TrimStart([char]0xFEFF) }
    finally { $stream.Dispose() }
}

function Get-PraProtectedClearLength {
    <# The length of the clear content of a protected file, worked out from its length and its header (nothing is decrypted); $null when the file is not protected. #>
    [CmdletBinding()]
    [OutputType([long])]
    param([Parameter(Mandatory)][string]$Path)
    try {
        $stream = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            $head = New-Object byte[] ([int][Math]::Min(2048, $stream.Length))
            $null = $stream.Read($head, 0, $head.Length)
            $header = Read-PraProtectedHeader -Bytes $head
            if ($null -eq $header) { return $null }
            $remaining = $stream.Length - $header.Length
            if ($remaining -lt 16) { return $null }
            return [long]($remaining - 16 * [Math]::Ceiling($remaining / [double]($header.Chunk + 16)))
        }
        finally { $stream.Dispose() }
    }
    catch { return $null }
}

function Get-PraContentSha256 {
    <# SHA-256 (lower case hexadecimal) of the clear content of a file, protected or not: what two copies of the same file hold, whatever their envelopes. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Path, $Protection = $script:PraProtection)
    $stream = Open-PraContentStream -Path $Path -Protection $Protection
    try { return (Get-PraStreamSha256 $stream) } finally { $stream.Dispose() }
}

function Test-PraProtectionKeyExportable {
    <# Whether the private key behind an RSA object can be exported (the way a certificate with its private key is exported to a .pfx file). #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][Security.Cryptography.RSA]$Key)
    try {
        if ($Key -is [Security.Cryptography.RSACng]) { return ([int]($Key.Key.ExportPolicy -band ([Security.Cryptography.CngExportPolicies]::AllowExport -bor [Security.Cryptography.CngExportPolicies]::AllowPlaintextExport)) -ne 0) }
        if ($Key -is [Security.Cryptography.RSACryptoServiceProvider]) { return [bool]$Key.CspKeyContainerInfo.Exportable }
        $parameters = $Key.ExportParameters($true)
        foreach ($part in @($parameters.D, $parameters.P, $parameters.Q, $parameters.DP, $parameters.DQ, $parameters.InverseQ)) { if ($null -ne $part) { [Array]::Clear($part, 0, $part.Length) } }
        return $true
    }
    catch { return $false }
}

function Test-PraProtectionKey {
    <#
    .SYNOPSIS
        Whether this run can use the protection it is set to, by doing the work: with a certificate, a random value is wrapped with its public key and unwrapped with its private key (an RSA key of 2048 bits or more, in CurrentUser\My or
        LocalMachine\My); with a key file, the file is read and the keys of a file are derived from it; with a passphrase, the key is derived. Never throws. The key material that worked is kept for the run (Disable-PraProtection forgets it).
    .OUTPUTS
        Ready, Reason (a sentence that says what to fix) and Warnings (what to know although it works, for example a private key that cannot be exported).
    #>
    [CmdletBinding()]
    param($Protection = $script:PraProtection, [switch]$ForWriting)
    $answer = { param([bool]$Ready, [string]$Reason, [string[]]$Warnings = @()) [pscustomobject][ordered]@{ Ready = $Ready; Reason = $Reason; Warnings = [string[]]$Warnings } }
    if (-not (Test-PraProtectionOn $Protection)) { return (& $answer $true '') }
    $own = [object]::ReferenceEquals($Protection, $script:PraProtection)
    $certificate = $null; $keepCertificate = $false
    try {
        if (Test-PraOrdinalEqual ([string]$Protection.Mode) 'Certificate') {
            $certificate = Find-PraProtectionCertificate -Thumbprint ([string]$Protection.Thumbprint)
            if ($null -eq $certificate) { return (& $answer $false ('Storage.Protect = Certificate, but the certificate {0} is not in CurrentUser\My or LocalMachine\My of this computer.' -f $Protection.Thumbprint)) }
            $public = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($certificate)
            if ($null -eq $public) { return (& $answer $false ('The certificate {0} has no RSA key: only an RSA certificate can protect files.' -f $Protection.Thumbprint)) }
            $private = $null; $probe = $null; $unwrapped = $null
            try {
                if ($public.KeySize -lt $script:PraProtectMinimumRsaBits) { return (& $answer $false ('The RSA key of the certificate {0} has {1} bits: at least {2} are needed.' -f $Protection.Thumbprint, $public.KeySize, $script:PraProtectMinimumRsaBits)) }
                $private = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate)
                if ($null -eq $private) { return (& $answer $false ('The certificate {0} has no private key available to this account: the files that this run writes could not be read back, nor read later. Import the certificate with its private key.' -f $Protection.Thumbprint)) }
                $probe = [Security.Cryptography.RandomNumberGenerator]::GetBytes(32)
                try { $unwrapped = $private.Decrypt($public.Encrypt($probe, [Security.Cryptography.RSAEncryptionPadding]::OaepSHA256), [Security.Cryptography.RSAEncryptionPadding]::OaepSHA256) }
                catch { return (& $answer $false ('The private key of the certificate {0} cannot open what its public key wraps ({1}): the files that this run writes could not be read back. Import the certificate again with its private key.' -f $Protection.Thumbprint, (ConvertTo-PraSafeText ([string]$_.Exception.Message)))) }
                if (-not [Security.Cryptography.CryptographicOperations]::FixedTimeEquals($probe, $unwrapped)) { return (& $answer $false ('The private key of the certificate {0} does not match its public key: the files that this run writes could not be read back.' -f $Protection.Thumbprint)) }
                $warnings = @()
                if (-not (Test-PraProtectionKeyExportable -Key $private)) {
                    $warnings = @(('The private key of the certificate {0} cannot be exported. The files protected with it can be read only with that key: if this server or its key store is lost, those backups are lost with it, unless the same private key also exists elsewhere. Create a certificate whose key can be exported once, for example: New-SelfSignedCertificate -Subject ''CN=PRA files at rest'' -KeyExportPolicy Exportable -KeySpec KeyExchange -KeyLength 3072 -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(10); then keep a copy away from the backups: Export-PfxCertificate -Cert Cert:\CurrentUser\My\<thumbprint> -FilePath <file.pfx> -Password (Read-Host -AsSecureString). Or use a key file (Storage.Protect = Passphrase with Storage.KeyFile), which you can copy.' -f $Protection.Thumbprint))
                }
                if ($own) { if ($null -ne $script:PraKeyCache.Certificate) { $script:PraKeyCache.Certificate.Dispose() }; $script:PraKeyCache.Certificate = $certificate; $keepCertificate = $true }
                return (& $answer $true '' $warnings)
            }
            finally {
                $public.Dispose()
                if ($null -ne $private) { $private.Dispose() }
                foreach ($secret in @($probe, $unwrapped)) { if ($null -ne $secret) { [Array]::Clear($secret, 0, $secret.Length) } }
            }
        }
        if ([string]$Protection.KeyFile) {
            $material = $null
            try { $material = Read-PraAuthKeyFile -Path ([string]$Protection.KeyFile) }
            catch { return (& $answer $false ('Storage.KeyFile cannot be used: ' + (ConvertTo-PraSafeText ([string]$_.Exception.Message)))) }
            try {
                $salt = [Security.Cryptography.RandomNumberGenerator]::GetBytes(16)
                foreach ($purpose in 'Data', 'Check') { $derived = Get-PraProtectedSubKey -Master $material -Salt $salt -Purpose $purpose; [Array]::Clear($derived, 0, $derived.Length) }
                if ($own) {
                    if ($null -ne $script:PraKeyCache.KeyFileBytes) { [Array]::Clear($script:PraKeyCache.KeyFileBytes, 0, $script:PraKeyCache.KeyFileBytes.Length) }
                    $script:PraKeyCache.KeyFilePath = [string]$Protection.KeyFile; $script:PraKeyCache.KeyFileBytes = [byte[]]$material.Clone()
                }
            }
            finally { [Array]::Clear($material, 0, $material.Length) }
            return (& $answer $true '')
        }
        if (-not $ForWriting -and $null -eq $Protection.Passphrase -and $null -ne $Protection.Provider) { return (& $answer $true '') }
        $typed = Get-PraProtectionPassphrase -Protection $Protection -ForWriting:$ForWriting
        if ($null -eq $typed) { return (& $answer $false 'Storage.Protect = Passphrase, but this run has no key: set Storage.KeyFile (create the file with: .\Invoke-PraRemoteMailbox.ps1 -NewAuthKeyFile <file>), give -ProtectPassphrase, or run at a console and type the passphrase.') }
        if ($ForWriting) {
            if ($null -eq $Protection.Salt) { $Protection.Salt = [Security.Cryptography.RandomNumberGenerator]::GetBytes(16) }
            $null = Get-PraProtectionPassphraseKey -Passphrase $typed -Salt ([byte[]]$Protection.Salt) -Iterations $script:PraAuthMinimumIterations
        }
        return (& $answer $true '')
    }
    catch { return (& $answer $false ('The protection cannot be used: ' + (ConvertTo-PraSafeText ([string]$_.Exception.Message)))) }
    finally { if ($null -ne $certificate -and -not $keepCertificate) { $certificate.Dispose() } }
}
#endregion

#region 7d. Cleanup helper ------------------------------------------------------------------------------------
# -Action Cleanup lists what a run of the tool left behind and can delete it. Nothing is deleted without the typed word and nothing is ever deleted by another action. An item is listed only when its
# name AND what it holds say that the tool made it (journal, proof, banner line), it is inside a configured output folder (the temporary files of the Exchange Online child excepted: they are
# in the temporary folder of the account), it is old enough, and no reparse point that redirects is on the way. A batch is listed only when it is finished.

$script:PraCleanupWord = 'CLEANUP'
$script:PraCleanupTempPattern = '\Apraexo_[0-9a-f]{32}(\.applied\.json|\.progress\.jsonl|\.connected|\.started|\.policy)?\z'

function Format-PraCleanupSize {
    <#
    .SYNOPSIS
        A size in bytes as text, with an invariant decimal point.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([long]$Bytes)
    $invariant = [Globalization.CultureInfo]::InvariantCulture
    if ($Bytes -ge 1GB) { return ('{0} GB' -f ($Bytes / 1GB).ToString('0.0', $invariant)) }
    if ($Bytes -ge 1MB) { return ('{0} MB' -f ($Bytes / 1MB).ToString('0.0', $invariant)) }
    if ($Bytes -ge 1KB) { return ('{0} KB' -f ($Bytes / 1KB).ToString('0.0', $invariant)) }
    return ('{0} bytes' -f $Bytes)
}

function Get-PraCleanupTree {
    <#
    .SYNOPSIS
        The size, the number of files and the newest write time (UTC) of a file or of a folder, without following a reparse point. Refused is the name of the first reparse point that redirects (or whose tag cannot be read), else ''.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $result = [pscustomobject]@{ Bytes = [long]0; Files = 0; NewestUtc = [datetime]::MinValue; Refused = ''; Missing = $false }
    if ([IO.File]::Exists($Path)) {
        $info = New-Object IO.FileInfo $Path
        $tag = Get-PraRefusedReparseTag $info
        if ($tag) { $result.Refused = $info.FullName; return $result }
        $result.Bytes = [long]$info.Length; $result.Files = 1; $result.NewestUtc = $info.LastWriteTimeUtc
        return $result
    }
    if (-not [IO.Directory]::Exists($Path)) { $result.Missing = $true; return $result }
    $stack = New-Object 'Collections.Generic.Stack[string]'
    $stack.Push($Path)
    while ($stack.Count) {
        $current = $stack.Pop()
        $directory = New-Object IO.DirectoryInfo $current
        if ((Get-PraRefusedReparseTag $directory) -or ($directory.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $result.Refused = $directory.FullName; return $result }
        if ($directory.LastWriteTimeUtc -gt $result.NewestUtc) { $result.NewestUtc = $directory.LastWriteTimeUtc }
        foreach ($entry in $directory.EnumerateFileSystemInfos()) {
            if ($entry.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                if (Get-PraRefusedReparseTag $entry) { $result.Refused = $entry.FullName; return $result }
                if ($entry -is [IO.DirectoryInfo]) { $result.Refused = $entry.FullName; return $result }
            }
            if ($entry -is [IO.DirectoryInfo]) { $stack.Push($entry.FullName); continue }
            $result.Bytes += [long]$entry.Length; $result.Files++
            if ($entry.LastWriteTimeUtc -gt $result.NewestUtc) { $result.NewestUtc = $entry.LastWriteTimeUtc }
        }
    }
    return $result
}

function Read-PraCleanupHead {
    <# The first characters of a file for a marker check, or '' when it cannot be read (a protected file without its key too). #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Path, [int]$Length = 65536)
    try { return (Read-PraFileHead -Path $Path -Length $Length) } catch { return '' }
}

function Read-PraCleanupProof {
    <# A State file or a Finalize manifest read for the cleanup: it is parsed only when the SHA-256 of the file as it is stored is the one that its .sha256 file holds. Throws a sentence that says what is wrong. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $sidecar = $Path + '.sha256'
    if (-not [IO.File]::Exists($sidecar)) { throw 'its checksum file (.sha256) is missing' }
    $stream = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
    try { $digest = Get-PraStreamSha256 $stream } finally { $stream.Dispose() }
    $token = ([IO.File]::ReadAllText($sidecar).Trim() -split '\s+')[0]
    if ($token -notmatch '\A[0-9a-fA-F]{64}\z' -or -not (Test-PraOrdinalIgnoreCaseEqual $token $digest)) { throw 'it does not match its checksum file (.sha256)' }
    return (Read-PraFileText -Path $Path | ConvertFrom-PraJson)
}

function Get-PraCleanupRollbackGap {
    <#
    .SYNOPSIS
        What the rollback of a Convert batch still has to do, as short phrases (none when it is finished): the cloud part recorded as complete for every object, the final restore of every shared mailbox and of every
        retention tag by an applied Finalize, and every object of a Finalize package of the batch restored by an applied Finalize.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)]$Data, [Parameter(Mandatory)]$Proof, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Package, [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Applied, [Parameter(Mandatory)][string]$Environment)
    $gaps = New-Object 'Collections.Generic.List[string]'
    $restored = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $tagged = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($state in $Applied) {
        foreach ($guid in $state.Restored) { [void]$restored.Add([string]$guid) }
        foreach ($guid in $state.Tag) { [void]$tagged.Add([string]$guid) }
    }
    $cloud = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $places = New-Object 'Collections.Generic.List[object]'
    foreach ($folder in $Proof.Folders) { $places.Add($folder) }
    foreach ($item in $Package) { $places.Add($item) }
    foreach ($place in $places) {
        $found =Get-PraConvertCloudDone -Folder ([string]$place.Folder) -BatchId ([string]$place.Id) -Environment $Environment -Action Recover
        foreach ($guid in $found.Done) { [void]$cloud.Add([string]$guid) }
    }
    $kept = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($folder in $Proof.Folders) {
        if (-not [string]$folder.Json) { continue }
        foreach ($record in @(Get-PraList (Read-PraFileText -Path ([string]$folder.Json) | ConvertFrom-PraJson) 'Records')) {
            if ((Get-PraValue $record 'PreserveCloudMailbox' $false) -eq $true) { [void]$kept.Add([string](Get-PraValue $record 'ObjectGuid' '')) }
        }
    }
    $noCloud = 0; $noRestore = 0; $noTag = 0; $open = 0
    foreach ($record in @(Get-PraList $Data 'Records')) {
        $guid = [string](Get-PraValue $record 'ObjectGuid' '')
        if (-not $cloud.Contains($guid)) { $noCloud++ }
        if ($Proof.Deprovision.Contains($guid) -and -not $restored.Contains($guid)) { $noRestore++ }
        if ([bool](Get-PraValue (Get-PraValue $record 'Retention' $null) 'Enabled' $false) -and -not $kept.Contains($guid) -and -not $restored.Contains($guid) -and -not $tagged.Contains($guid)) { $noTag++ }
    }
    foreach ($item in $Package) {
        foreach ($entry in @($item.Items)) {
            if (-not ($restored.Contains([string]$entry.ObjectGuid) -or (-not $entry.RestoreShared -and $tagged.Contains([string]$entry.ObjectGuid)))) { $open++ }
        }
    }
    if ($noCloud) { $gaps.Add(('{0} object(s) without a recorded cloud part' -f $noCloud)) }
    if ($noRestore) { $gaps.Add(('{0} shared mailbox(es) not restored by a Finalize' -f $noRestore)) }
    if ($noTag) { $gaps.Add(('{0} retention tag(s) not restored by a Finalize' -f $noTag)) }
    if ($open) { $gaps.Add(('{0} object(s) of a Finalize package not restored' -f $open)) }
    return [string[]]$gaps.ToArray()
}

function Get-PraCleanupBatch {
    <# The finished batches of the backup folder: Convert batches proven rolled back (or that never wrote to Active Directory), with the Recover batches, Finalize batches and Finalize folders that carry that proof. A rollback counts as finished only when every object is restored, its cloud part is recorded as complete, and no final restore (shared mailbox, retention tag) or Finalize package is pending. Items, Kept (batches that stay, and why). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Environment, [Parameter(Mandatory)][datetime]$Now, [Parameter(Mandatory)][double]$Days)
    $items = New-Object 'Collections.Generic.List[object]'
    $kept = New-Object 'Collections.Generic.List[object]'
    $converts = New-Object 'Collections.Generic.List[object]'
    $restored = New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    $finalizes = New-Object 'Collections.Generic.List[object]'
    $applied = New-Object 'Collections.Generic.List[object]'
    $usedApplied = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $keep = { param([string]$Path, [string]$Why) $kept.Add([pscustomobject]@{ Path = $Path; Reason = $Why }) }
    foreach ($directory in [IO.Directory]::GetDirectories($Root)) {
        $leaf = [IO.Path]::GetFileName($directory)
        $name = [regex]::Match($leaf, '\A(?<kind>Batch|Finalize)-(?<id>[0-9a-fA-F]{32})\z')
        if (-not $name.Success) { continue }
        if (Get-PraRefusedReparseTag (New-Object IO.DirectoryInfo $directory)) { & $keep $directory 'the folder is a reparse point that is not accepted'; continue }
        $id = $name.Groups['id'].Value.ToLowerInvariant()
        if (Test-PraOrdinalIgnoreCaseEqual $name.Groups['kind'].Value 'Finalize') {
            $manifest = @([IO.Directory]::GetFiles($directory, 'Finalize-*.json') | Where-Object { -not $_.EndsWith('.sha256', [StringComparison]::OrdinalIgnoreCase) })
            if ($manifest.Count -ne 1) { & $keep $directory 'a Finalize folder without exactly one manifest'; continue }
            try { $data = Read-PraCleanupProof -Path $manifest[0] } catch { & $keep $directory ('the manifest cannot be read: ' + (ConvertTo-PraSafeText ([string]$_.Exception.Message))); continue }
            if (-not (Test-PraOrdinalEqual ([string](Get-PraValue $data 'Operation' '')) 'RecoverFinalize') -or -not (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $data 'Environment' '')) $Environment)) { & $keep $directory 'not a Finalize folder of this Environment'; continue }
            $packageItems = @(Get-PraList $data 'Items' | ForEach-Object { [pscustomobject]@{ ObjectGuid = [string](Get-PraValue $_ 'ObjectGuid' ''); RestoreShared = ((Get-PraValue $_ 'RestoreShared' $false) -eq $true) } })
            $finalizes.Add([pscustomobject]@{ Folder = $directory; Id = $id; SourceHash = [string](Get-PraValue $data 'SourceBackupHash' ''); Items = $packageItems })
            continue
        }
        $files = @([IO.Directory]::GetFiles($directory, '*.json') | Where-Object { [IO.Path]::GetFileName($_) -match '\A(Convert|Recover|Finalize)-.+\.json\z' })
        if ($files.Count -ne 1) { & $keep $directory 'not one backup file in the folder'; continue }
        $head = Read-PraCleanupHead -Path $files[0] -Length 8192
        $operation = [regex]::Match($head, '"Operation":\s*"(?<o>Convert|Recover|Finalize)"').Groups['o'].Value
        $headId = [regex]::Match($head, '"BatchId":\s*"(?<i>[0-9a-fA-F]{32})"').Groups['i'].Value
        $headEnvironment = [regex]::Match($head, '"Environment":\s*"(?<e>[^"]*)"').Groups['e'].Value
        if (-not $head -and (Test-PraProtectedFile -Path $files[0])) {
            $protectedWhy = ''
            try { $null = Read-PraFileHead -Path $files[0] -Length 8192 } catch { $protectedWhy = (ConvertTo-PraSafeText ([string]$_.Exception.Message)) }
            & $keep $directory ('a protected backup (Storage.Protect) that this run cannot read without its key, so it is kept untouched{0}. To clean it up, set the key of the run that protected it in the configuration (Storage.KeyFile or Storage.CertificateThumbprint; a passphrase: give -ProtectPassphrase or type it at a console), then run the Cleanup again' -f $(if ($protectedWhy) { ' (' + $protectedWhy.TrimEnd('.') + ')' } else { '' }))
            continue
        }
        if (-not $operation -or -not (Test-PraOrdinalIgnoreCaseEqual $headId $id)) { & $keep $directory 'the backup file does not say that it belongs to this folder (or it cannot be read)'; continue }
        if ($headEnvironment -and -not (Test-PraOrdinalIgnoreCaseEqual $headEnvironment $Environment)) { & $keep $directory 'a batch of another Environment'; continue }
        $statePath = Join-Path $directory ('State-' + $id + '.json')
        $hasState = [IO.File]::Exists($statePath)
        $notApplied = [IO.File]::Exists((Join-Path $directory 'NOT-APPLIED.txt'))
        if (-not ($hasState -or $notApplied -or [IO.File]::Exists((Join-Path $directory ('Journal-' + $id + '.jsonl'))))) { & $keep $directory 'neither a journal nor a proof: not recognised as a batch of this tool'; continue }
        if (Test-PraOrdinalIn $operation @('Recover', 'Finalize')) {
            if (-not $hasState) { & $keep $directory ('a {0} batch without its proof (State file): not finished' -f $operation); continue }
            try { $state = Read-PraCleanupProof -Path $statePath } catch { & $keep $directory ('the proof cannot be read: ' + (ConvertTo-PraSafeText ([string]$_.Exception.Message))); continue }
            if (-not (Test-PraOrdinalEqual ([string](Get-PraValue $state 'Operation' '')) $operation) -or -not (Test-PraOrdinalEqual ([string](Get-PraValue $state 'Kind' '')) 'ADVerified') -or -not (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $state 'Environment' '')) $Environment) -or (Get-PraValue $state 'Partial' $false) -eq $true) { & $keep $directory ('a {0} batch whose proof is not complete: not finished' -f $operation); continue }
            $source = [string](Get-PraValue $state 'SourceBackupHash' '')
            if ($source -notmatch '\A[0-9a-fA-F]{64}\z') { & $keep $directory ('a {0} batch whose proof names no source' -f $operation); continue }
            if (Test-PraOrdinalEqual $operation 'Finalize') {
                $done = [pscustomobject]@{ Folder = $directory; Id = $id; Source = $source; Restored = (New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)); Tag = (New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)) }
                foreach ($record in @(Get-PraList $state 'Records')) {
                    $recordOperation = [string](Get-PraValue $record 'Operation' '')
                    if (Test-PraOrdinalIn $recordOperation @('Recover', 'AlreadyRecovered')) { [void]$done.Restored.Add([string](Get-PraValue $record 'ObjectGuid' '')) }
                    elseif (Test-PraOrdinalEqual $recordOperation 'RestoreTag') { [void]$done.Tag.Add([string](Get-PraValue $record 'ObjectGuid' '')) }
                }
                $applied.Add($done)
                continue
            }
            if (-not $restored.ContainsKey($source)) { $restored[$source] = [pscustomobject]@{ Guids = (New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)); Deprovision = (New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)); Folders = (New-Object 'Collections.Generic.List[object]') } }
            $restored[$source].Folders.Add([pscustomobject]@{ Folder = $directory; Id = $id; Json = $files[0] })
            foreach ($record in @(Get-PraList $state 'Records')) {
                $recordOperation = [string](Get-PraValue $record 'Operation' '')
                if (Test-PraOrdinalIn $recordOperation @('Recover', 'AlreadyRecovered')) { [void]$restored[$source].Guids.Add([string](Get-PraValue $record 'ObjectGuid' '')) }
                elseif (Test-PraOrdinalEqual $recordOperation 'Deprovision') { [void]$restored[$source].Deprovision.Add([string](Get-PraValue $record 'ObjectGuid' '')) }
            }
            continue
        }
        $converts.Add([pscustomobject]@{ Folder = $directory; Json = $files[0]; Id = $id; HasState = $hasState; NotApplied = $notApplied })
    }
    foreach ($convert in $converts) {
        $why = ''; $members = New-Object 'Collections.Generic.List[string]'
        $members.Add($convert.Folder)
        $memberStates = New-Object 'Collections.Generic.List[string]'
        if ($convert.NotApplied -and -not $convert.HasState) { $why = 'nothing was written to Active Directory by this batch (it holds the backup only)' }
        else {
            try {
                $hashStream = [IO.File]::Open($convert.Json, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
                try { $hash = Get-PraStreamSha256 $hashStream } finally { $hashStream.Dispose() }
                $data = Read-PraFileText -Path $convert.Json | ConvertFrom-PraJson
                $guids = @(@(Get-PraList $data 'Records') | ForEach-Object { [string](Get-PraValue $_ 'ObjectGuid' '') })
                $proof = $null
                if ($restored.TryGetValue($hash, [ref]$proof) -and $guids.Count) {
                    $missing = @($guids | Where-Object { -not $proof.Guids.Contains($_) -and -not $proof.Deprovision.Contains($_) })
                    if ($missing.Count) { & $keep $convert.Folder ('not finished: {0} object(s) are not proven restored' -f $missing.Count); continue }
                    $packages = @($finalizes | Where-Object { Test-PraOrdinalIgnoreCaseEqual $_.SourceHash $hash })
                    $states = @($applied | Where-Object { Test-PraOrdinalIgnoreCaseEqual $_.Source $hash })
                    $gap = @(Get-PraCleanupRollbackGap -Data $data -Proof $proof -Package $packages -Applied $states -Environment $Environment)
                    if ($gap.Count) { & $keep $convert.Folder ('rollback not finished (cloud or Finalize pending): ' + ($gap -join '; ')); continue }
                    $why = 'rolled back and verified (every object is restored, its cloud part is recorded as complete, no Finalize is pending)'
                    foreach ($folder in $proof.Folders) { $members.Add([string]$folder.Folder) }
                    foreach ($package in $packages) { $members.Add([string]$package.Folder) }
                    foreach ($state in $states) { $members.Add([string]$state.Folder); $memberStates.Add([string]$state.Folder) }
                }
                else { & $keep $convert.Folder 'not finished: no Recover batch proves that its objects were rolled back'; continue }
            }
            catch { & $keep $convert.Folder ('not finished: it cannot be checked (' + (ConvertTo-PraSafeText ([string]$_.Exception.Message)) + ')'); continue }
        }
        $newest = [datetime]::MinValue; $refused = ''
        foreach ($member in $members) {
            $tree = Get-PraCleanupTree -Path $member
            if ($tree.Refused) { $refused = $tree.Refused; break }
            if ($tree.NewestUtc -gt $newest) { $newest = $tree.NewestUtc }
        }
        if ($refused) { & $keep $convert.Folder ('a reparse point that is not accepted is inside: ' + (ConvertTo-PraSafeText $refused)); continue }
        $age = ($Now - $newest).TotalDays
        if ($age -lt $Days) { & $keep $convert.Folder ('finished, but kept until it is {0} day(s) old' -f [Math]::Ceiling($Days)); continue }
        foreach ($folder in $memberStates) { [void]$usedApplied.Add($folder) }
        foreach ($member in $members) {
            $tree = Get-PraCleanupTree -Path $member
            $items.Add([pscustomobject][ordered]@{ Path = $member; Kind = 'Batch'; AgeDays = [Math]::Round(($Now - $tree.NewestUtc).TotalDays, 1); SizeBytes = $tree.Bytes; Reason = ('finished batch {0}: {1}' -f $convert.Id.Substring(0, 8), $why); Root = $Root; Order = $(if (Test-PraOrdinalEqual $member $convert.Folder) { 0 } else { 1 }); Batch = $convert.Id })
        }
    }
    foreach ($state in $applied) { if (-not $usedApplied.Contains($state.Folder)) { & $keep $state.Folder 'a Finalize batch: it goes with the Convert batch that it rolled back, which is not listed' } }
    return [pscustomobject]@{ Items = $items.ToArray(); Kept = $kept.ToArray() }
}

function Get-PraCleanupCandidate {
    <#
    .SYNOPSIS
        What -Action Cleanup lists: finished batches, old logs, transcripts, reports and effective configurations of the tool, Preview staging folders and the temporary files of the Exchange Online child. Read only.
    .DESCRIPTION
        Every item has Path, Kind, AgeDays, SizeBytes, Reason and Root. Kept says which batches stay and why. A file or folder is listed only when its name and its content say that the tool made it, it is older than
        OlderThanDays (a Preview staging folder and a temporary file of the child: 24 hours), it is inside a configured output folder, and no reparse point that redirects is in it.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Config, [int]$OlderThanDays = 0, [datetime]$Now = [datetime]::UtcNow, [string]$TempFolder = '', [string[]]$ExcludePath = @())
    if ($OlderThanDays -lt 1) { $OlderThanDays = [int](Get-PraValue (Get-PraValue $Config 'Cleanup' @{}) 'OlderThanDays' 90) }
    if (-not $TempFolder) { $TempFolder = [IO.Path]::GetTempPath() }
    $environment = [string](Get-PraValue $Config 'Environment' '')
    $items = New-Object 'Collections.Generic.List[object]'
    $kept = New-Object 'Collections.Generic.List[object]'
    $notes = New-Object 'Collections.Generic.List[string]'
    $excluded = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($path in $ExcludePath) { if ($path) { try { [void]$excluded.Add([IO.Path]::GetFullPath($path)) } catch { $null = $_ } } }
    $roots = [ordered]@{ Backups = [string]$Config.Storage.BackupFolder; Logs = [string]$Config.Logging.Folder; Reports = [string]$Config.Report.Folder }
    $usable = @{}
    foreach ($name in $roots.Keys) {
        $root = $roots[$name]
        if (-not $root -or -not [IO.Directory]::Exists($root)) { continue }
        $info = New-Object IO.DirectoryInfo $root
        if (Get-PraRefusedReparseTag $info) { $notes.Add(('The {0} folder {1} is a reparse point that is not accepted: nothing is listed in it.' -f $name.ToLowerInvariant(), (ConvertTo-PraSafeText $root))); continue }
        $usable[$name] = [IO.Path]::GetFullPath($root).TrimEnd('\')
    }
    $add = {
        param([string]$Path, [string]$Kind, [string]$Why, [string]$Root, [double]$MinimumDays)
        $full = [IO.Path]::GetFullPath($Path)
        if ($excluded.Contains($full)) { return }
        $tree = Get-PraCleanupTree -Path $full
        if ($tree.Missing) { return }
        if ($tree.Refused) { $kept.Add([pscustomobject]@{ Path = $full; Reason = 'a reparse point that is not accepted is inside: ' + (ConvertTo-PraSafeText $tree.Refused) }); return }
        $age = ($Now - $tree.NewestUtc).TotalDays
        if ($age -lt $MinimumDays) { return }
        $items.Add([pscustomobject][ordered]@{ Path = $full; Kind = $Kind; AgeDays = [Math]::Round($age, 1); SizeBytes = $tree.Bytes; Reason = $Why; Root = $Root; Order = 0 })
    }
    if ($usable.ContainsKey('Backups')) {
        $batches = Get-PraCleanupBatch -Root $usable['Backups'] -Environment $environment -Now $Now -Days $OlderThanDays
        foreach ($item in $batches.Items) { if (-not $excluded.Contains($item.Path)) { $items.Add($item) } }
        foreach ($item in $batches.Kept) { $kept.Add($item) }
    }
    if ($usable.ContainsKey('Logs')) {
        $logs = $usable['Logs']
        foreach ($file in [IO.Directory]::GetFiles($logs)) {
            $leaf = [IO.Path]::GetFileName($file)
            $isLog = $leaf -match '\APRA_[A-Za-z0-9_.-]{1,160}_[0-9a-f]{8}\.log\z'
            $isTranscript = $leaf -match '\APRA_[A-Za-z0-9_.-]{1,160}_[0-9a-f]{8}\.transcript\.txt\z'
            if (-not ($isLog -or $isTranscript)) { continue }
            $head = Read-PraCleanupHead -Path $file -Length 65536
            if ($isLog -and $head -notmatch 'Audit( started)?:') { continue }
            if ($isTranscript -and $head.IndexOf($leaf, [StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
            & $add $file $(if ($isLog) { 'Log' } else { 'Transcript' }) ('log of a run of the tool, older than {0} day(s)' -f $OlderThanDays) $logs $OlderThanDays
        }
        foreach ($directory in [IO.Directory]::GetDirectories($logs)) {
            $leaf = [IO.Path]::GetFileName($directory)
            if ($leaf -match '\Apreview-[0-9a-f]{12}\z') {
                $children = @([IO.Directory]::GetFileSystemEntries($directory) | ForEach-Object { [IO.Path]::GetFileName($_) })
                $foreign = @($children | Where-Object { $_ -notmatch '\A(Batch-[0-9a-fA-F]{32}|Finalize-[0-9a-fA-F]{32}|Imported|\.importing-[0-9a-f]{32})\z' })
                if ($foreign.Count) { $kept.Add([pscustomobject]@{ Path = $directory; Reason = 'a preview- folder that holds something else than the folders of a package: left alone' }); continue }
                & $add $directory 'PreviewLeftover' 'folder that a Preview made to read a package, left behind (older than 24 hours)' $logs 1
            }
        }
        $guiRuns = Join-Path $logs 'gui'
        if ([IO.Directory]::Exists($guiRuns) -and -not (Get-PraRefusedReparseTag (New-Object IO.DirectoryInfo $guiRuns))) {
            foreach ($directory in [IO.Directory]::GetDirectories($guiRuns)) {
                if ([IO.Path]::GetFileName($directory) -notmatch '\Arun-[0-9a-f]{32}\z') { continue }
                $generated = Join-Path $directory 'effective.config.psd1'
                if (-not [IO.File]::Exists($generated) -or @([IO.Directory]::GetFileSystemEntries($directory)).Count -ne 1) { continue }
                if ((Read-PraCleanupHead -Path $generated -Length 512) -notmatch '# Generated effective configuration for one run') { continue }
                & $add $directory 'EffectiveConfig' ('configuration generated by the window for one run, older than {0} day(s)' -f $OlderThanDays) $logs $OlderThanDays
            }
        }
    }
    if ($usable.ContainsKey('Reports')) {
        $reports = $usable['Reports']
        foreach ($file in [IO.Directory]::GetFiles($reports)) {
            $leaf = [IO.Path]::GetFileName($file)
            if ($leaf -notmatch '\APRA_[A-Za-z0-9_.-]{1,160}_[0-9a-f]{8}(\.global)?(\.events|\.issues)?\.(csv|html)\z') { continue }
            $head = Read-PraCleanupHead -Path $file -Length 65536
            $isHtml = $leaf.EndsWith('.html', [StringComparison]::OrdinalIgnoreCase)
            if ($isHtml -and $head.IndexOf('PRA Remote Mailbox', [StringComparison]::Ordinal) -lt 0) { continue }
            if (-not $isHtml -and -not $head.TrimStart([char]0xFEFF).StartsWith('"', [StringComparison]::Ordinal)) { continue }
            & $add $file 'Report' ('report of a run of the tool, older than {0} day(s)' -f $OlderThanDays) $reports $OlderThanDays
        }
    }
    if ([IO.Directory]::Exists($TempFolder)) {
        $temp = [IO.Path]::GetFullPath($TempFolder).TrimEnd('\')
        foreach ($entry in [IO.Directory]::GetFileSystemEntries($temp, 'praexo_*')) {
            $leaf = [IO.Path]::GetFileName($entry)
            if ($leaf -notmatch $script:PraCleanupTempPattern) { continue }
            if ([IO.Directory]::Exists($entry)) {
                $children = @([IO.Directory]::GetFileSystemEntries($entry) | ForEach-Object { [IO.Path]::GetFileName($_) })
                $script = Join-Path $entry 'child.ps1'
                if ($children.Count -ne 1 -or -not (Test-PraOrdinalEqual $children[0] 'child.ps1') -or (Read-PraCleanupHead -Path $script -Length 262144).IndexOf('Invalid Exchange Online request.', [StringComparison]::Ordinal) -lt 0) { continue }
                & $add $entry 'ExoTemp' 'folder of the Exchange Online child process, left behind (older than 24 hours)' $temp 1
                continue
            }
            $text = Read-PraCleanupHead -Path $entry -Length 4096
            $marker = if ($leaf.EndsWith('.connected', [StringComparison]::OrdinalIgnoreCase) -or $leaf.EndsWith('.started', [StringComparison]::OrdinalIgnoreCase)) { Test-PraOrdinalEqual $text.Trim() '1' }
                elseif ($leaf.EndsWith('.progress.jsonl', [StringComparison]::OrdinalIgnoreCase)) { (-not $text.Trim()) -or $text.TrimStart().StartsWith('{', [StringComparison]::Ordinal) }
                elseif ($leaf.EndsWith('.policy', [StringComparison]::OrdinalIgnoreCase)) { $text.Trim() -match '\A[A-Za-z0-9_.+]+\|[^\x00-\x1f]{0,400}\z' }
                else { $text.TrimStart().StartsWith('{', [StringComparison]::Ordinal) }
            if (-not $marker) { continue }
            & $add $entry 'ExoTemp' 'file of the Exchange Online child process, left behind (older than 24 hours)' $temp 1
        }
    }
    return [pscustomobject][ordered]@{
        Items = [object[]]@($items.ToArray() | ForEach-Object { [pscustomobject]@{ Key = ([string]$_.Kind + [char]0 + [string]$_.Path); Item = $_ } } | Get-PraOrdinalSorted -Property Key | ForEach-Object Item)
        Kept = [object[]]$kept.ToArray(); Notes = [string[]]$notes.ToArray(); OlderThanDays = $OlderThanDays
        TotalBytes = [long](@($items.ToArray() | ForEach-Object { [long]$_.SizeBytes } | Measure-Object -Sum).Sum)
    }
}

function Invoke-PraCleanup {
    <#
    .SYNOPSIS
        Deletes the items of a Cleanup Preview, one by one, only when the typed word is CLEANUP (any letter case). Every item is checked again just before it is deleted: it must still be a candidate, inside its folder, with no
        reparse point that redirects in it. A line is written to the log for each item deleted. Returns Confirmed, Deleted, Failed and Skipped.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Config, [Parameter(Mandatory)][object[]]$Item, [string]$ConfirmationWord = '', [int]$OlderThanDays = 0, [datetime]$Now = [datetime]::UtcNow, [string]$TempFolder = '', [string[]]$ExcludePath = @(), [hashtable]$Context)
    $result = [pscustomobject][ordered]@{ Confirmed = $false; Deleted = [string[]]@(); Failed = [string[]]@(); Skipped = [string[]]@() }
    if (-not (Test-PraOrdinalIgnoreCaseEqual ([string]$ConfirmationWord).Trim() $script:PraCleanupWord)) { return $result }
    $result.Confirmed = $true
    $current = Get-PraCleanupCandidate -Config $Config -OlderThanDays $OlderThanDays -Now $Now -TempFolder $TempFolder -ExcludePath $ExcludePath
    $allowed = New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($candidate in $current.Items) { $allowed[[string]$candidate.Path] = $candidate }
    $deleted = New-Object 'Collections.Generic.List[string]'; $failed = New-Object 'Collections.Generic.List[string]'; $skipped = New-Object 'Collections.Generic.List[string]'
    $held = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($entry in @(@($Item | Where-Object { [int](Get-PraValue $_ 'Order' 0) -eq 0 }) + @($Item | Where-Object { [int](Get-PraValue $_ 'Order' 0) -ne 0 }))) {
        $path = [string]$entry.Path
        $batch = [string](Get-PraValue $entry 'Batch' '')
        $primary = ($batch.Length -gt 0 -and [int](Get-PraValue $entry 'Order' 0) -eq 0)
        if ($batch.Length -gt 0 -and -not $primary -and $held.Contains($batch)) {
            $skipped.Add($path)
            if ($null -ne $Context) { Write-PraLog -Context $Context -Level Warning -Message ('Cleanup left {0}: the folder of its batch could not be deleted, and the proof of the rollback stays with it.' -f $path) }
            continue
        }
        $match = $null
        if (-not $allowed.TryGetValue($path, [ref]$match)) { $skipped.Add($path); if ($primary) { [void]$held.Add($batch) }; continue }
        $root = [IO.Path]::GetFullPath([string]$match.Root).TrimEnd('\') + '\'
        if (-not [IO.Path]::GetFullPath($path).StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { $skipped.Add($path); if ($primary) { [void]$held.Add($batch) }; continue }
        $tree = Get-PraCleanupTree -Path $path
        if ($tree.Refused -or $tree.Missing) { $skipped.Add($path); if ($primary) { [void]$held.Add($batch) }; continue }
        try {
            if ([IO.Directory]::Exists($path)) { [IO.Directory]::Delete($path, $true) } else { [IO.File]::Delete($path) }
            $deleted.Add($path)
            if ($null -ne $Context) { Write-PraLog -Context $Context -Level Detail -Message ('Cleanup deleted | {0} | {1} | {2} | {3}' -f $match.Kind, $path, (Format-PraCleanupSize $tree.Bytes), $match.Reason) }
        }
        catch {
            $failed.Add($path)
            if ($primary) { [void]$held.Add($batch) }
            if ($null -ne $Context) { Write-PraLog -Context $Context -Level Warning -Message ('Cleanup could not delete {0}: {1}' -f $path, $_.Exception.Message) }
        }
    }
    $result.Deleted = [string[]]$deleted.ToArray(); $result.Failed = [string[]]$failed.ToArray(); $result.Skipped = [string[]]$skipped.ToArray()
    return $result
}
#endregion
#region 8. Effective run configuration -------------------------------------------------------------
# The window never edits the .psd1: it asks for a generated copy (base + the run settings that changed) in the private folder of the run. The engine
# loads that copy with the same Import-PraConfiguration, so every validation applies; its hash is part of the Preview guard of the window.

function ConvertTo-PraDataLiteral {
    <# A configuration value as a PowerShell data-file literal. Strings are single-quoted (the apostrophe and the typographic quotes are doubled). #>
    param([AllowNull()]$Value, [int]$Indent = 0)
    $pad = ' ' * ($Indent + 4); $close = ' ' * $Indent
    if ($Value -is [bool]) { return $(if ($Value) { '$true' } else { '$false' }) }
    if ($Value -is [int] -or $Value -is [long]) { return ([long]$Value).ToString([Globalization.CultureInfo]::InvariantCulture) }
    if ($Value -is [string]) {
        if ($Value -match '[\x00-\x1f\x7f]') { throw 'Configuration value with a control character.' }
        $escaped = $Value.Replace("'", "''")
        foreach ($code in @(0x2018, 0x2019, 0x201A, 0x201B)) { $quote = [string][char]$code; $escaped = $escaped.Replace($quote, $quote + $quote) }
        return "'" + $escaped + "'"
    }
    if ($Value -is [Collections.IDictionary]) {
        $keys = @($Value.Keys | ForEach-Object { [string]$_ } | Get-PraOrdinalSorted)
        if (-not $keys.Count) { return '@{}' }
        $lines = foreach ($key in $keys) {
            if ($key -notmatch '\A[A-Za-z][A-Za-z0-9_]{0,63}\z') { throw "Configuration key '$key' is not valid." }
            $pad + $key + ' = ' + (ConvertTo-PraDataLiteral $Value[$key] ($Indent + 4))
        }
        return "@{`r`n" + ($lines -join "`r`n") + "`r`n" + $close + '}'
    }
    if ($Value -is [Collections.IEnumerable]) {
        $items = @($Value | ForEach-Object { ConvertTo-PraDataLiteral $_ ($Indent + 4) })
        if (-not $items.Count) { return '@()' }
        return '@(' + ($items -join ', ') + ')'
    }
    throw ('Configuration value of an unsupported type: ' + $(if ($null -eq $Value) { 'null' } else { $Value.GetType().Name }))
}

function Get-PraConfigurationFlat {
    <# Dotted key -> text, for every leaf of a configuration (lists are joined with ', '); '_Path' is not a setting. #>
    param([Parameter(Mandatory)][Collections.IDictionary]$Configuration, [string]$Prefix = '')
    foreach ($key in @($Configuration.Keys | ForEach-Object { [string]$_ } | Get-PraOrdinalSorted)) {
        if ($key.StartsWith('_', [StringComparison]::Ordinal)) { continue }
        $value = $Configuration[$key]
        if ($value -is [Collections.IDictionary]) { Get-PraConfigurationFlat -Configuration $value -Prefix ($Prefix + $key + '.') }
        elseif ($value -is [Collections.IEnumerable] -and $value -isnot [string]) { [pscustomobject]@{ Key = $Prefix + $key; Value = (@($value | ForEach-Object { [string]$_ }) -join ', ') } }
        else { [pscustomobject]@{ Key = $Prefix + $key; Value = [string]$value } }
    }
}

function Get-PraConfigurationDifference {
    <# What the run changes compared with the configuration file: one object (Key, Base, Effective, Text = 'Key: base -> effective') per setting whose value differs (the letter case is not a difference). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][Collections.IDictionary]$Base, [Parameter(Mandatory)][Collections.IDictionary]$Effective)
    $baseFlat = @{}
    foreach ($row in @(Get-PraConfigurationFlat -Configuration $Base)) { $baseFlat[$row.Key] = $row.Value }
    foreach ($row in @(Get-PraConfigurationFlat -Configuration $Effective)) {
        $before = if ($baseFlat.ContainsKey($row.Key)) { [string]$baseFlat[$row.Key] } else { '' }
        if (-not (Test-PraOrdinalIgnoreCaseEqual $before $row.Value)) {
            $beforeText = if ($before) { $before } else { '(empty)' }; $afterText = if ($row.Value) { $row.Value } else { '(empty)' }
            [pscustomobject][ordered]@{ Key = $row.Key; Base = $before; Effective = $row.Value; Text = ('{0}: {1} -> {2}' -f $row.Key, $beforeText, $afterText) }
        }
    }
}

function Get-PraOverrideKey {
    <# Dotted names of the leaves of an overrides table. #>
    param([Collections.IDictionary]$Overrides, [string]$Prefix = '')
    foreach ($key in @($Overrides.Keys | ForEach-Object { [string]$_ } | Get-PraOrdinalSorted)) {
        $value = $Overrides[$key]
        if ($value -is [Collections.IDictionary]) { Get-PraOverrideKey -Overrides $value -Prefix ($Prefix + $key + '.') } else { $Prefix + $key }
    }
}

function Set-PraConfigurationOverride {
    param([hashtable]$Target, [Collections.IDictionary]$Overrides, [string]$Prefix = '')
    foreach ($key in @($Overrides.Keys)) {
        if (-not $Target.ContainsKey($key)) { throw "Configuration override: unknown setting $Prefix$key." }
        $value = $Overrides[$key]
        if ($Target[$key] -is [hashtable]) {
            if ($value -isnot [Collections.IDictionary]) { throw "Configuration override: $Prefix$key is a section @{ ... }." }
            Set-PraConfigurationOverride -Target $Target[$key] -Overrides $value -Prefix ($Prefix + $key + '.')
        }
        elseif ($value -is [Collections.IDictionary]) { throw "Configuration override: $Prefix$key is not a section." }
        else { $Target[$key] = $value }
    }
}

function New-PraEffectiveConfiguration {
    <#
    .SYNOPSIS
        Writes the configuration of ONE run: the base file with the given overrides, as a new .psd1 in a private folder of the run.
    .DESCRIPTION
        The base file is only read. Unknown keys and wrong types are refused (same rules as the configuration file), the generated file is loaded again with
        Import-PraConfiguration before it is accepted, and its file ACL is private (current account, SYSTEM, Administrators). The destination must not exist.
    .OUTPUTS
        Path, Hash (SHA-256, lower case), Keys (dotted names of the overridden settings).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$BasePath, [Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][Collections.IDictionary]$Overrides, [Parameter(Mandatory)][string]$Destination)
    $baseFile = Resolve-PraPath $BasePath 'BasePath' $Root
    if (-not [IO.File]::Exists($baseFile)) { throw "Configuration file not found: $baseFile" }
    $config = Import-PowerShellDataFile -LiteralPath $baseFile -ErrorAction Stop
    Merge-PraConfiguration $config (Get-PraDefaultConfiguration)
    Set-PraConfigurationOverride -Target $config -Overrides $Overrides
    Merge-PraConfiguration $config (Get-PraDefaultConfiguration)
    $text = "# Generated effective configuration for one run - never edit - the base file is unchanged.`r`n# Base: $($baseFile -replace '[\x00-\x1f]', '?')`r`n" + (ConvertTo-PraDataLiteral $config) + "`r`n"
    $target = [IO.Path]::GetFullPath($Destination)
    if ([IO.File]::Exists($target)) { throw "The effective configuration already exists: $target" }
    $stream = New-Object IO.FileStream($target, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $bytes = [byte[]](239, 187, 191) + (New-Object Text.UTF8Encoding($false)).GetBytes($text)
        $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true)
    }
    finally { $stream.Dispose() }
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent().User
        $acl = New-Object Security.AccessControl.FileSecurity
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($sid in @($identity.Value, 'S-1-5-18', 'S-1-5-32-544') | Get-PraOrdinalUnique -IgnoreCase) {
            [void]$acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($sid)), [Security.AccessControl.FileSystemRights]::FullControl, [Security.AccessControl.AccessControlType]::Allow)))
        }
        [IO.FileSystemAclExtensions]::SetAccessControl((New-Object IO.FileInfo $target), $acl)
        $loaded = Import-PraConfiguration -Path $target -Root $Root -DeferScopeCheck
        $expected = $config.Environment
        if (-not (Test-PraOrdinalIgnoreCaseEqual $loaded.Environment $expected)) { throw 'The effective configuration does not round-trip.' }
        $hashStream = [IO.File]::Open($target, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        try { $hash = Get-PraStreamSha256 $hashStream } finally { $hashStream.Dispose() }
    }
    catch { $failure = $_; try { [IO.File]::Delete($target) } catch { $null = $_ }; throw $failure }
    return [pscustomobject][ordered]@{ Path = $target; Hash = $hash; Keys = [string[]]@(Get-PraOverrideKey -Overrides $Overrides) }
}
#endregion

#region 9. Phase data and global report -------------------------------------------------------------
# With two servers each one writes its own report. So that the LAST server can follow every object from end to end, each side keeps what it did in a
# small machine-readable file (PhaseData-*.json + .sha256) in the batch folder it creates; the file travels in the transfer package with the batch
# (listed in transfer.json with its SHA-256 like every entry, so a changed file is refused at import). It is DATA FOR A REPORT: nothing in the engine
# decides anything from it. It is read as untrusted input (size, schema, checksum, Environment) and every value is HTML-encoded when it is shown.
# The journey lines, errors and warnings of a phase are not in that file: they are written one JSON object per line to PhaseEvents-<same stem>.jsonl (+ .sha256) next to it, whose
# SHA-256 the PhaseData header carries, so the PhaseData file holds the header and one entry per object whatever the number of events. Nothing is cut silently: what a limit leaves
# out is counted in the header (Omitted) and the global report says so.
# MaxFileBytes: the largest PhaseData file the writer writes; MaxBytes: the largest PhaseData file the reader accepts, and all the files read for one report together;
# MaxEventsBytes: the largest events file and all the events files read for one report together; MaxLineChars: the longest line the reader accepts; MaxFiles: the newest PhaseData files read.
$script:PraPhaseLimits = @{ MaxBytes = [long]268435456; MaxFileBytes = [long]67108864; MaxEventsBytes = [long]100663296; MaxLineChars = 65536; MaxText = 2000; MaxStepText = 300; MaxJourney = 1000000; MaxObjects = 200000; MaxFiles = 200 }
$script:PraPhaseFilter = 'PhaseData-*.json'
$script:PraEventsPrefix = 'PhaseEvents-'
$script:PraTextCut = [long]0
$script:PraNotAvailable = 'not available (folder from an older version or copied manually)'
# Display only: a Pending phase (or stage) that a later phase of the same report took over is shown as handed over; the verdict logic reads the raw status.
$script:PraHandedOver = 'Handed over'

function Limit-PraText {
    <# A text for a report: control characters replaced by a space, at most $Max characters (a longer text ends with '...' and is counted in $script:PraTextCut). #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][object]$Value, [int]$Max = 2000)
    if ($null -eq $Value) { return '' }
    $text = [regex]::Replace([string]$Value, '[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]', ' ')
    if ($text.Length -gt $Max) { $script:PraTextCut++; return $text.Substring(0, [Math]::Max(0, $Max - 3)) + '...' }
    return $text
}

function Add-PraJourney {
    <#
    .SYNOPSIS
        Remembers one line of the journey of an object (time, step, status, text) when the current identity is a known object.
        Memory only. A line above MaxJourney is not kept and a text cut to MaxStepText is not complete: both are counted in the context (JourneyDropped, JourneyTextCut) and the phase data says so.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)][string]$Status, [AllowEmptyString()][string]$Text)
    $identity = [string](Get-PraValue $Context 'CurrentIdentity' '')
    if (-not $identity) { return }
    $name = Get-PraEventObjectName $Context $identity
    if (-not $name) { return }
    if (-not $Context.ContainsKey('Journey')) { $Context['Journey'] = New-Object 'Collections.Generic.List[object]' }
    $list = $Context['Journey']
    if ($list.Count -ge $script:PraPhaseLimits.MaxJourney) { $Context['JourneyDropped'] = [long](Get-PraValue $Context 'JourneyDropped' 0) + 1; return }
    $cut = $script:PraTextCut
    [void]$list.Add([pscustomobject]@{ Time = [datetime]::UtcNow.ToString('o'); Name = $name; Step = (Limit-PraText (Get-PraValue $Context 'CurrentPhase' '') 200)
            Status = $Status; Text = (Limit-PraText $Text $script:PraPhaseLimits.MaxStepText) })
    if ($script:PraTextCut -gt $cut) { $Context['JourneyTextCut'] = [long](Get-PraValue $Context 'JourneyTextCut' 0) + 1 }
}

function Get-PraPhaseSetting {
    <# The settings of the run that matter to a reader of the report (no secret, no token, no path of a private file). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context)
    $config = Get-PraValue $Context 'Config' @{}
    $settings = [ordered]@{}
    $settings['Environment'] = [string](Get-PraValue $config 'Environment' '')
    $settings['Domain controller'] = [string](Get-PraValue $Context 'Server' '')
    $settings['Scope mode'] = [string](Get-PraValue (Get-PraValue $config 'Scope' @{}) 'Mode' '')
    $settings['Tenant'] = [string](Get-PraValue (Get-PraValue $config 'Cloud' @{}) 'Organization' '')
    $settings['Licence group'] = [string]([bool](Get-PraValue (Get-PraValue $config 'Licensing' @{}) 'Enabled' $false))
    $settings['Entra Connect sync'] = [string]([bool](Get-PraValue (Get-PraValue $config 'EntraConnect' @{}) 'Sync' $false))
    $settings['Entra Connect policy'] = [string](Get-PraValue (Get-PraValue $config 'EntraConnect' @{}) 'PolicyType' '')
    $settings['AD replication before the sync'] = [string]([bool](Get-PraValue (Get-PraValue $config 'Directory' @{}) 'ForceReplication' $false))
    $settings['Retention check before Recover'] = [string]([bool](Get-PraValue (Get-PraValue $config 'Retention' @{}) 'CheckBeforeRecover' $true))
    $accepted = Get-PraValue $Context 'RetentionProofAccepted' $null
    if ($null -ne $accepted -and @($accepted).Count) {
        $settings['Retention proof accepted'] = (@($accepted | ForEach-Object { '{0} (SHA-256 {1}, created {2} UTC, policy {3}, {4} object(s))' -f [IO.Path]::GetFileName([string]$_.Path), $_.Sha256, ([datetime]$_.CreatedUtc).ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture), $(if (@($_.PolicyGuid).Count) { @($_.PolicyGuid) -join ', ' } else { '(none recorded)' }), $_.ObjectCount }) -join '; ')
        $settings['Retention proof fingerprint'] = (@($accepted | ForEach-Object { Format-PraFingerprint ([string]$_.Sha256) }) -join ', ')
        $route = [string](Get-PraValue $Context 'RetentionRoute' '')
        if ($route) { $settings['Retention route'] = $route }
    }
    $ignoredProof = [string](Get-PraValue $Context 'IgnoredProof' '')
    if ($ignoredProof) { $settings['Retention proof skipped by -IgnoreProof'] = (@($ignoredProof -split '; ' | ForEach-Object { [IO.Path]::GetFileName($_) }) -join '; ') }
    $transferConfig = Get-PraValue $config 'Transfer' @{}
    $settings['Local original required'] = [string]([bool](Get-PraValue $transferConfig 'RequireLocalOriginal' $false))
    $settings['Configuration match required'] = [string]([bool](Get-PraValue $transferConfig 'RequireConfigMatch' $false))
    $settings['Same domain and tenant required'] = [string]([bool](Get-PraValue $transferConfig 'RequireSameDomain' $false))
    $settings['Shared secret'] = $(if ([bool](Get-PraValue $transferConfig 'RequireAuthentication' $false)) { 'required' } elseif ([bool](Get-PraValue $transferConfig 'Authenticate' $false)) { 'on' } else { 'off' })
    $settings['Live retention check required'] = [string]([bool](Get-PraValue (Get-PraValue $config 'Retention' @{}) 'RequireLiveCheck' $false))
    $cloudConfig = Get-PraValue $config 'Cloud' @{}; $retentionConfig = Get-PraValue $config 'Retention' @{}
    $settings['Identity check'] = [string](Get-PraValue $cloudConfig 'IdentityCheck' 'Anchor')
    $settings['Permission source'] = [string](Get-PraValue (Get-PraValue $config 'SharedMailbox' @{}) 'PermissionSource' '')
    $settings['Retention proof age limit (hours)'] = [string](Get-PraValue $retentionConfig 'ProofMaxAgeHours' 24)
    $settings['Retention policy named'] = $(if ([string](Get-PraValue $retentionConfig 'PolicyGuid' '')) { 'set' } else { 'empty' })
    $settings['Exchange Online child process'] = [string]([bool](Get-PraValue (Get-PraValue $config 'Exo' @{}) 'UseSubprocess' $false))
    $loggingConfig = Get-PraValue $config 'Logging' @{}
    $settings['Windows events'] = [string](Get-PraValue $loggingConfig 'WindowsEvents' 'Auto')
    $settings['Journal chain'] = [string]([bool](Get-PraValue $loggingConfig 'JournalChain' $false))
    $settings['Confirmation skipped by -Force'] = [string]([bool](Get-PraValue $Context 'ForceUsed' $false))
    $overrideIds = @(@(Get-PraList $Context 'OverrideList') | ForEach-Object { [string]$_.Id })
    if ($overrideIds.Count) { $settings['Safety overrides'] = ($overrideIds -join ', ') }
    return $settings
}

function New-PraPhaseRecord {
    <#
    .SYNOPSIS
        What this run did, as data: the run (server, operator, times, mode, tool version, run settings changed, steps, log file), one entry per object (identity, type, final
        status, steps with status, time and message, warnings, backup), the errors and the warnings, the journey lines that name no object, and what a limit left out (Omitted).
        Memory only: Save-PraPhaseData writes the steps, the errors, the warnings and the other lines to the events file.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions','',Justification='In-memory constructor of report data, no change to any target or file.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [string]$HandOff = '')
    $limits = $script:PraPhaseLimits
    $cutBefore = $script:PraTextCut
    $outcome = Get-PraOutcome $Context
    $byName = New-Object 'Collections.Generic.Dictionary[string,object]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    if ($Context.ContainsKey('Journey') -and $null -ne $Context['Journey']) {
        foreach ($entry in $Context['Journey']) {
            if ($null -eq $entry) { continue }
            $list = $byName[[string]$entry.Name]
            if ($null -eq $list) { $list = New-Object 'Collections.Generic.List[object]'; $byName[[string]$entry.Name] = $list }
            [void]$list.Add($entry)
        }
    }
    $used = New-Object 'Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    $objects = New-Object 'Collections.Generic.List[object]'
    $omittedObjects = 0
    foreach ($row in $Context.Rows.ToArray()) {
        if ($objects.Count -ge $limits.MaxObjects) { $omittedObjects++; continue }
        $guid = [string](Get-PraValue $row 'ObjectGuid' ''); $upn = [string](Get-PraValue $row 'UserPrincipalName' ''); $sam = [string](Get-PraValue $row 'SamAccountName' '')
        $name = if ($upn) { $upn } elseif ($sam) { $sam } else { $guid }
        $steps = New-Object 'Collections.Generic.List[object]'
        $found = $byName[$name]
        if ($null -ne $found) { [void]$used.Add($name); $steps.AddRange($found) }
        if (-not $steps.Count) {
            # No event named this object: the steps are read from its result row.
            $now = [datetime]::UtcNow.ToString('o')
            if ([string](Get-PraValue $row 'BackupPath' '')) { [void]$steps.Add([ordered]@{ Time = $now; Step = 'Backup'; Status = 'Ok'; Text = 'Backup written' }) }
            if ((Get-PraValue $row 'ADApplied' $null) -eq $true) { [void]$steps.Add([ordered]@{ Time = $now; Step = 'Active Directory'; Status = 'Ok'; Text = 'Attributes changed' }) }
            if ((Get-PraValue $row 'ADVerified' $null) -eq $true) { [void]$steps.Add([ordered]@{ Time = $now; Step = 'Active Directory'; Status = 'Ok'; Text = 'Read back and verified' }) }
            $cloud = [string](Get-PraValue $row 'CloudStatus' '')
            if ($cloud -and -not (Test-PraOrdinalEqual $cloud 'N/A')) {
                $cloudState = if (Test-PraOrdinalEqual $cloud 'Success') { 'Ok' } elseif (Test-PraOrdinalEqual $cloud 'Error') { 'Fail' } elseif (Test-PraOrdinalEqual $cloud 'Pending') { 'Warn' } else { 'Info' }
                [void]$steps.Add([ordered]@{ Time = $now; Step = 'Exchange Online'; Status = $cloudState; Text = (Limit-PraText (('{0} {1}' -f $cloud, (Get-PraValue $row 'CloudDetail' '')).Trim()) $limits.MaxStepText) })
            }
        }
        [void]$objects.Add([ordered]@{
                ObjectGuid = $guid; Name = (Limit-PraText $name 300); SamAccountName = (Limit-PraText $sam 300); UserPrincipalName = (Limit-PraText $upn 300)
                IsShared = [bool](Get-PraValue $row 'IsShared' $false); Action = [string](Get-PraValue $row 'Action' ''); FinalStatus = [string](Get-PraValue $row 'FinalStatus' '')
                CloudStatus = [string](Get-PraValue $row 'CloudStatus' ''); ADApplied = (Get-PraValue $row 'ADApplied' $null); ADVerified = (Get-PraValue $row 'ADVerified' $null)
                BackupPath = (Limit-PraText (Get-PraValue $row 'BackupPath' '') 500); Detail = (Limit-PraText (Get-PraValue $row 'Detail' '') $limits.MaxText)
                CloudDetail = (Limit-PraText (Get-PraValue $row 'CloudDetail' '') $limits.MaxText); Warnings = (Limit-PraText (Get-PraValue $row 'Warnings' '') $limits.MaxText)
                Steps = $steps.ToArray()
            })
    }
    $unattached = New-Object 'Collections.Generic.List[object]'
    foreach ($pair in $byName.GetEnumerator()) { if (-not $used.Contains([string]$pair.Key)) { $unattached.AddRange($pair.Value) } }
    $stepLog = @(@(Get-PraList $Context 'StepLog') | ForEach-Object { if ($null -ne $_) { [ordered]@{ Index = [int]$_.Index; Title = (Limit-PraText $_.Title 200); State = [string]$_.State; StartedUtc = [string]$_.StartedUtc; EndedUtc = [string]$_.EndedUtc } } })
    $issues = @($Context.Issues.ToArray() | ForEach-Object {
            [ordered]@{ Timestamp = [string](Get-PraValue $_ 'Timestamp' ''); Phase = (Limit-PraText (Get-PraValue $_ 'Phase' '') 200); Operation = (Limit-PraText (Get-PraValue $_ 'Operation' '') 200)
                Identity = (Limit-PraText (Get-PraValue $_ 'Identity' '') 300); Source = (Limit-PraText (Get-PraValue $_ 'Source' '') 100); Message = (Limit-PraText (Get-PraValue $_ 'Message' ([string]$_)) 1000) } })
    $warnings = @(@(Get-PraList $Context 'WarningList') | ForEach-Object {
            [ordered]@{ Timestamp = [string](Get-PraValue $_ 'Timestamp' ''); Phase = (Limit-PraText (Get-PraValue $_ 'Phase' '') 200); Message = (Limit-PraText (Get-PraValue $_ 'Message' ([string]$_)) 1000) } })
    $counts = $outcome.Counts
    $overrides = @(@(Get-PraList $Context 'ConfigOverrides') | ForEach-Object { if ($_) { Limit-PraText $_ 500 } })
    $runId = [string](Get-PraValue $Context 'RunId' '')
    $omitted = [ordered]@{ Objects = [long]$omittedObjects; ObjectsBySize = [long]0; JourneyLines = [long](Get-PraValue $Context 'JourneyDropped' 0); Texts = ([long](Get-PraValue $Context 'JourneyTextCut' 0) + ($script:PraTextCut - $cutBefore)); EventLines = [long]0 }
    return [ordered]@{
        SchemaVersion = 2; Kind = 'PhaseData'; Environment = [string](Get-PraValue (Get-PraValue $Context 'Config' @{}) 'Environment' ''); BatchId = [string](Get-PraValue $Context 'BatchId' '')
        ToolVersion = [string](Get-PraValue $Context 'Version' ''); Truncated = [bool]($omitted.Objects -or $omitted.JourneyLines -or $omitted.Texts)
        Phase = [ordered]@{
            RunId = $runId; Action = [string](Get-PraValue $Context 'Action' ''); Phase = [string](Get-PraValue $Context 'Phase' ''); Mode = [string](Get-PraValue $Context 'Mode' '')
            Computer = [string]$env:COMPUTERNAME; Account = ('{0}\{1}' -f $env:USERDOMAIN, $env:USERNAME); Server = [string](Get-PraValue $Context 'Server' '')
            LogFile = (Limit-PraText ([IO.Path]::GetFileName([string](Get-PraValue $Context 'LogFile' ''))) 200)
            StartedUtc = ([datetime](Get-PraValue $Context 'StartTime' ([datetime]::Now))).ToUniversalTime().ToString('o'); EndedUtc = [datetime]::UtcNow.ToString('o')
            Status = [string]$outcome.Status; ExitCode = [int]$outcome.ExitCode; HandOff = $HandOff; Overrides = $overrides; Settings = (Get-PraPhaseSetting $Context); Steps = $stepLog
            Counts = [ordered]@{ Success = [int]$counts.Success; Error = [int]$counts.Error; Pending = [int]$counts.Pending; Skipped = [int]$counts.Skipped; Planned = [int]$counts.Planned }
        }
        Omitted = $omitted
        Limits = [ordered]@{ MaxObjects = [long]$limits.MaxObjects; MaxFileBytes = [long]$limits.MaxFileBytes; MaxJourney = [long]$limits.MaxJourney; MaxStepText = [long]$limits.MaxStepText; MaxText = [long]$limits.MaxText; MaxEventsBytes = [long]$limits.MaxEventsBytes }
        Objects = $objects.ToArray(); Issues = $issues; Warnings = $warnings; Unattached = $unattached.ToArray()
    }
}

function Write-PraPhaseEventFile {
    <#
    .SYNOPSIS
        Writes the steps of every object, the journey lines that name no object, the errors and the warnings of a phase record to a JSON-lines file (one object per line, UTF-8
        without a byte order mark). A line that would take the file above MaxEventsBytes is not written and is counted.
    .OUTPUTS
        Count (lines written), Bytes and Dropped (lines left out).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Record, [Parameter(Mandatory)][string]$Path)
    $limits = $script:PraPhaseLimits
    $utf8 = New-Object Text.UTF8Encoding($false)
    $escape = $script:JsonEscape; $evaluator = $script:JsonEscapeEvaluator
    $quote = { param([string]$Text) if ($escape.IsMatch($Text)) { '"' + $escape.Replace($Text, $evaluator) + '"' } else { '"' + $Text + '"' } }
    $state = @{ Count = 0; Bytes = [long]0; Dropped = [long]0 }
    $protect = Test-PraProtectionOn
    $stream = if ($protect) { New-Object IO.MemoryStream } else { New-Object IO.FileStream($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None) }
    $writer = New-Object IO.StreamWriter($stream, $utf8, 1048576)
    try {
        $emit = {
            param([string]$Line)
            $size = $utf8.GetByteCount($Line) + 1
            if ($state.Bytes + $size -gt $limits.MaxEventsBytes) { $state.Dropped++; return }
            $writer.Write($Line); $writer.Write("`n"); $state.Bytes += $size; $state.Count++
        }
        # The steps of an object carry its place in the list of objects (I): two objects can have no GUID or the same one, the place always tells them apart.
        $place = 0
        foreach ($object in @($Record.Objects)) {
            $key = (& $quote ([string]$object.ObjectGuid)) + ',"I":' + $place
            $place++
            foreach ($step in @($object.Steps)) {
                $time = [string]$step.Time; $name = [string]$step.Step; $status = [string]$step.Status; $text = [string]$step.Text
                if ($escape.IsMatch($time + $name + $status + $text)) { & $emit ('{"K":"E","G":' + $key + ',"Time":' + (& $quote $time) + ',"Step":' + (& $quote $name) + ',"Status":' + (& $quote $status) + ',"Text":' + (& $quote $text) + '}') }
                else { & $emit ('{"K":"E","G":' + $key + ',"Time":"' + $time + '","Step":"' + $name + '","Status":"' + $status + '","Text":"' + $text + '"}') }
            }
        }
        foreach ($step in @($Record.Unattached)) {
            & $emit ('{"K":"E","G":"","Name":' + (& $quote ([string]$step.Name)) + ',"Time":' + (& $quote ([string]$step.Time)) + ',"Step":' + (& $quote ([string]$step.Step)) + ',"Status":' + (& $quote ([string]$step.Status)) + ',"Text":' + (& $quote ([string]$step.Text)) + '}')
        }
        foreach ($issue in @($Record.Issues)) {
            & $emit ('{"K":"I","Timestamp":' + (& $quote ([string]$issue.Timestamp)) + ',"Phase":' + (& $quote ([string]$issue.Phase)) + ',"Operation":' + (& $quote ([string]$issue.Operation)) + ',"Identity":' + (& $quote ([string]$issue.Identity)) +
                ',"Source":' + (& $quote ([string]$issue.Source)) + ',"Message":' + (& $quote ([string]$issue.Message)) + '}')
        }
        foreach ($warning in @($Record.Warnings)) {
            & $emit ('{"K":"W","Timestamp":' + (& $quote ([string]$warning.Timestamp)) + ',"Phase":' + (& $quote ([string]$warning.Phase)) + ',"Message":' + (& $quote ([string]$warning.Message)) + '}')
        }
        $writer.Flush()
        if ($protect) { Write-PraProtectedFile -Path $Path -Stream $stream } else { $stream.Flush($true) }
    }
    finally { $writer.Dispose() }
    return [pscustomobject]@{ Count = [int]$state.Count; Bytes = [long]$state.Bytes; Dropped = [long]$state.Dropped }
}

function Write-PraFileChecksum {
    <# Writes <Path>.sha256 (the SHA-256 of the file, lower case hexadecimal, no line break) and returns the hash. Never overwrites. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $hash = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try { $digest = Get-PraStreamSha256 $hash } finally { $hash.Dispose() }
    $sidecar = New-Object IO.FileStream(($Path + '.sha256'), [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $text = (New-Object Text.UTF8Encoding($false)).GetBytes($digest); $sidecar.Write($text, 0, $text.Length); $sidecar.Flush($true) } finally { $sidecar.Dispose() }
    return $digest
}

function Limit-PraPhaseObject {
    <#
    .SYNOPSIS
        Keeps the PhaseData file of a record within MaxFileBytes: the objects that would not fit are left out, from the end, and counted in Omitted.Objects. Their steps stay in the
        events file as lines that name the object. A record that fits is not changed.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Record, [Parameter(Mandatory)][string]$EventsName)
    $objects = @($Record.Objects)
    if (-not $objects.Count) { return }
    $utf8 = New-Object Text.UTF8Encoding($false)
    $flat = @(foreach ($object in $objects) { $copy = [ordered]@{}; foreach ($key in $object.Keys) { if (-not (Test-PraOrdinalEqual $key 'Steps')) { $copy[$key] = $object[$key] } }; $copy })
    $shell = [ordered]@{}
    foreach ($key in $Record.Keys) { if (-not (Test-PraOrdinalIn $key @('Objects', 'Issues', 'Warnings', 'Unattached'))) { $shell[$key] = $Record[$key] } }
    $shell['Events'] = [ordered]@{ File = $EventsName; Count = [int]::MaxValue; Bytes = [long]::MaxValue; Sha256 = ('0' * 64) }
    $shell['Issues'] = @(); $shell['Warnings'] = @()
    $budget = [long]$script:PraPhaseLimits.MaxFileBytes - 4096 - $utf8.GetByteCount(($shell | ConvertTo-Json -Depth 8 -Compress))
    $size = $utf8.GetByteCount((ConvertTo-Json -InputObject $flat -Depth 8 -Compress))
    $keep = $flat.Count
    while ($size -gt $budget -and $keep -gt 0) {
        $keep = [Math]::Max(0, [Math]::Min($keep - 1, [int][Math]::Floor($keep * ([Math]::Max(0, $budget) / [double]$size) * 0.98)))
        $size = if ($keep) { $utf8.GetByteCount((ConvertTo-Json -InputObject @($flat[0..($keep - 1)]) -Depth 8 -Compress)) } else { 2 }
    }
    if ($keep -ge $flat.Count) { return }
    $lines = New-Object 'Collections.Generic.List[object]'
    foreach ($line in @($Record.Unattached)) { $lines.Add($line) }
    for ($place = $keep; $place -lt $objects.Count; $place++) {
        foreach ($step in @($objects[$place].Steps)) { $lines.Add([ordered]@{ Name = [string]$objects[$place].Name; Time = [string]$step.Time; Step = [string]$step.Step; Status = [string]$step.Status; Text = [string]$step.Text }) }
    }
    $Record['Unattached'] = $lines.ToArray()
    $Record['Objects'] = if ($keep) { [object[]]@($objects[0..($keep - 1)]) } else { [object[]]@() }
    $Record.Omitted.Objects = [long]$Record.Omitted.Objects + ($objects.Count - $keep)
    $Record.Omitted.ObjectsBySize = [long]$Record.Omitted.ObjectsBySize + ($objects.Count - $keep)
}

function Save-PraPhaseData {
    <#
    .SYNOPSIS
        Writes what this run did in a batch folder this run created (private folder: the files inherit its ACL): PhaseEvents-<time>-<phase>-<run>.jsonl (the steps of every object,
        the errors and the warnings) and its .sha256, then PhaseData-<time>-<phase>-<run>.json (the header and one entry per object, with the SHA-256 of the events file) and its
        .sha256. Never overwrites. What a limit leaves out is counted in the header (Omitted).
    .OUTPUTS
        The path of the PhaseData file.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)][string]$Folder, [string]$HandOff = '')
    if (-not [IO.Directory]::Exists($Folder)) { throw "Phase data: folder not found: $Folder" }
    $record = New-PraPhaseRecord -Context $Context -HandOff $HandOff
    $runId = [string](Get-PraValue $Context 'RunId' '')
    $short = ($runId -replace '\A[^-]*-', '' -replace '[^0-9A-Za-z]', '')
    if ($short.Length -gt 8) { $short = $short.Substring(0, 8) }
    if (-not $short) { $short = [guid]::NewGuid().ToString('N').Substring(0, 8) }
    $side = ([string](Get-PraValue $Context 'Phase' '') -replace '[^0-9A-Za-z]', '')
    if (-not $side) { $side = 'Run' }
    # The time in the name orders the files: a second save in the same second takes the next second, so that its files never meet the first ones.
    $moment = [datetime]::UtcNow
    $path = ''; $eventsPath = ''
    for ($attempt = 0; $attempt -lt 1000; $attempt++) {
        $stem = '{0}-{1}-{2}' -f $moment.AddSeconds($attempt).ToString('yyyyMMddHHmmss', [Globalization.CultureInfo]::InvariantCulture), $side, $short
        $path = Join-Path $Folder ('PhaseData-' + $stem + '.json')
        $eventsPath = Join-Path $Folder ($script:PraEventsPrefix + $stem + '.jsonl')
        if (-not ([IO.File]::Exists($path) -or [IO.File]::Exists($path + '.sha256') -or [IO.File]::Exists($eventsPath) -or [IO.File]::Exists($eventsPath + '.sha256'))) { break }
    }
    if ([IO.File]::Exists($path) -or [IO.File]::Exists($eventsPath)) { throw "Phase data: no free file name in $Folder." }
    try {
        Limit-PraPhaseObject -Record $record -EventsName ([IO.Path]::GetFileName($eventsPath))
        $events = Write-PraPhaseEventFile -Record $record -Path $eventsPath
        $digest = Write-PraFileChecksum -Path $eventsPath
        foreach ($object in $record.Objects) { $object.Remove('Steps') }
        $record.Remove('Unattached')
        $record.Issues = @(); $record.Warnings = @()
        $record.Omitted.EventLines = [long]$events.Dropped
        $record.Truncated = [bool]($record.Omitted.Objects -or $record.Omitted.JourneyLines -or $record.Omitted.Texts -or $record.Omitted.EventLines)
        $record['Events'] = [ordered]@{ File = [IO.Path]::GetFileName($eventsPath); Count = [int]$events.Count; Bytes = [long]$events.Bytes; Sha256 = $digest }
        $bytes = (New-Object Text.UTF8Encoding($false)).GetBytes(($record | ConvertTo-Json -Depth 8 -Compress))
        if ($bytes.LongLength -gt $script:PraPhaseLimits.MaxFileBytes) { throw 'Phase data: the file would be larger than the limit.' }
        if (Test-PraProtectionOn) { Write-PraProtectedFile -Path $path -Content $bytes }
        else {
            $stream = New-Object IO.FileStream($path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
        }
        $null = Write-PraFileChecksum -Path $path
    }
    catch {
        $failure = $_
        foreach ($leftover in @($eventsPath, ($eventsPath + '.sha256'), $path, ($path + '.sha256'))) { try { [IO.File]::Delete($leftover) } catch { $null = $_ } }
        throw $failure
    }
    return $path
}

function Copy-PraPhaseFile {
    <# Copies one PhaseData file with its events file and their .sha256 files into a folder. A file already there is left alone. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$Destination)
    $leaf = [IO.Path]::GetFileName($Path)
    $events = Join-Path ([IO.Path]::GetDirectoryName($Path)) ($script:PraEventsPrefix + $leaf.Substring(10, $leaf.Length - 15) + '.jsonl')
    foreach ($candidate in @($Path, ($Path + '.sha256'), $events, ($events + '.sha256'))) {
        if (-not [IO.File]::Exists($candidate)) { continue }
        $target = Join-Path $Destination ([IO.Path]::GetFileName($candidate))
        if ([IO.File]::Exists($target)) { continue }
        [IO.File]::Copy($candidate, $target, $false)
    }
}

function Copy-PraPhaseData {
    <# Copies the PhaseData files and the events file of each (and their .sha256) of the source folders into a folder this run created, so that they travel with it. A file already there is left alone. Returns the number of phases found. #>
    [CmdletBinding()]
    param([string[]]$SourceFolder = @(), [Parameter(Mandatory)][string]$Destination)
    $copied = 0
    foreach ($source in @($SourceFolder | Where-Object { $_ } | Get-PraOrdinalUnique -IgnoreCase)) {
        if (-not [IO.Directory]::Exists($source)) { continue }
        foreach ($file in [IO.Directory]::GetFiles($source, $script:PraPhaseFilter)) {
            Copy-PraPhaseFile -Path $file -Destination $Destination
            $copied++
        }
    }
    return $copied
}

function Read-PraEventLine {
    <# The objects of a JSON-lines file, read in batches of lines (one JSON array per batch; line by line when a batch cannot be read). Skipped counts the lines that are longer than MaxLineChars or are not a JSON object. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $maxChars = $script:PraPhaseLimits.MaxLineChars
    $items = New-Object 'Collections.Generic.List[object]'
    $batch = New-Object 'Collections.Generic.List[string]'
    $state = @{ Skipped = 0 }
    $flush = {
        $parsed = $null
        try { $parsed = @(('[' + [string]::Join(',', $batch) + ']') | ConvertFrom-PraJson); if ($parsed.Count -ne $batch.Count) { $parsed = $null } } catch { $parsed = $null }
        if ($null -eq $parsed) {
            $parsed = New-Object 'Collections.Generic.List[object]'
            foreach ($single in $batch) {
                try { $one = @($single | ConvertFrom-PraJson); if ($one.Count -eq 1) { $parsed.Add($one[0]) } else { $state.Skipped++ } } catch { $state.Skipped++ }
            }
        }
        foreach ($item in $parsed) { if ($item -is [pscustomobject]) { $items.Add($item) } else { $state.Skipped++ } }
        $batch.Clear()
    }
    $lines = if (Test-PraProtectedFile -Path $Path) { New-Object IO.StringReader (Read-PraFileText -Path $Path) } else { New-Object IO.StreamReader($Path, [Text.Encoding]::UTF8) }
    try {
        while ($null -ne ($line = $lines.ReadLine())) {
            if (-not $line) { continue }
            if ($line.Length -gt $maxChars -or $line[0] -ne [char]'{' -or $line[$line.Length - 1] -ne [char]'}') { $state.Skipped++; continue }
            $batch.Add($line)
            if ($batch.Count -ge 2000) { & $flush }
        }
        if ($batch.Count) { & $flush }
    }
    finally { $lines.Dispose() }
    return [pscustomobject]@{ Items = $items; Skipped = [int]$state.Skipped }
}

function Add-PraPhaseEvent {
    <#
    .SYNOPSIS
        Reads the events file of a validated PhaseData record (size, .sha256, the SHA-256 in the header, then the lines) and puts the steps on the objects of the record and the errors
        and the warnings on the record. The lines that name no object are kept in Unattached.
    .OUTPUTS
        '' when the file was used (lines that could not be read are counted in EventLinesSkipped), otherwise why it cannot be used: the record then has no steps, errors or warnings.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Record, [Parameter(Mandatory)][string]$DataFile, [Parameter(Mandatory)][hashtable]$Budget)
    $limits = $script:PraPhaseLimits
    $leaf = [IO.Path]::GetFileName($DataFile)
    $path = Join-Path ([IO.Path]::GetDirectoryName($DataFile)) ($script:PraEventsPrefix + $leaf.Substring(10, $leaf.Length - 15) + '.jsonl')
    try {
        if (-not [IO.File]::Exists($path)) { throw 'the events file is missing' }
        $length = ([IO.FileInfo]$path).Length
        if ($length -gt $limits.MaxEventsBytes) { throw ('the events file is larger than {0} MB' -f [long]($limits.MaxEventsBytes / 1MB)) }
        if (($Budget.Bytes + $length) -gt $limits.MaxEventsBytes) { throw ('the events files read before it already use {0} MB of the {1} MB allowed for one report' -f [long]($Budget.Bytes / 1MB), [long]($limits.MaxEventsBytes / 1MB)) }
        $Budget.Bytes += $length
        $sidecar = $path + '.sha256'
        if (-not [IO.File]::Exists($sidecar)) { throw 'the .sha256 file of the events file is missing' }
        $stream = New-Object IO.FileStream($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
        try { $digest = Get-PraStreamSha256 $stream } finally { $stream.Dispose() }
        $token = ([IO.File]::ReadAllText($sidecar).Trim() -split '\s+')[0]
        $declared = [string](Get-PraValue (Get-PraValue $Record 'Events' $null) 'Sha256' '')
        if ($token -notmatch '\A[0-9a-fA-F]{64}\z' -or -not (Test-PraOrdinalIgnoreCaseEqual $token $digest) -or -not (Test-PraOrdinalIgnoreCaseEqual $declared $digest)) { throw 'the checksum of the events file does not match (the file was changed)' }
        $read = Read-PraEventLine -Path $path
        $byGuid = New-Object 'Collections.Generic.Dictionary[string,object]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
        $byPlace = New-Object 'Collections.Generic.Dictionary[int,object]'
        $known = New-Object 'Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
        $objects = @(Get-PraList $Record 'Objects')
        foreach ($object in $objects) { [void]$known.Add([string](Get-PraValue $object 'ObjectGuid' '')) }
        $unattached = New-Object 'Collections.Generic.List[object]'
        $issues = New-Object 'Collections.Generic.List[object]'
        $warnings = New-Object 'Collections.Generic.List[object]'
        $skipped = $read.Skipped
        foreach ($item in $read.Items) {
            $kind = [string](Get-PraValue $item 'K' '')
            $code = if ($kind.Length -eq 1) { [int][char]$kind } else { 0 }
            if ($code -eq 69) {
                $guid = if ($null -ne $item.PSObject.Properties['G']) { [string]$item.G } else { '' }
                $placeValue = if ($null -ne $item.PSObject.Properties['I']) { $item.I } else { $null }
                if ($placeValue -is [int] -or $placeValue -is [long]) {
                    # The place in the list of objects tells the object; the GUID is only a check that the line is for it.
                    $place = [long]$placeValue
                    if ($place -ge 0 -and $place -lt $objects.Count -and (Test-PraOrdinalIgnoreCaseEqual $guid ([string](Get-PraValue $objects[$place] 'ObjectGuid' '')))) {
                        $list = $byPlace[[int]$place]
                        if ($null -eq $list) { $list = New-Object 'Collections.Generic.List[object]'; $byPlace[[int]$place] = $list }
                        $list.Add($item)
                    }
                    else { $unattached.Add($item) }
                }
                elseif ($guid -and $known.Contains($guid)) {
                    $list = $byGuid[$guid]
                    if ($null -eq $list) { $list = New-Object 'Collections.Generic.List[object]'; $byGuid[$guid] = $list }
                    $list.Add($item)
                }
                else { $unattached.Add($item) }
            }
            elseif ($code -eq 73) { $issues.Add($item) }
            elseif ($code -eq 87) { $warnings.Add($item) }
            else { $skipped++ }
        }
        for ($place = 0; $place -lt $objects.Count; $place++) {
            $list = $byPlace[$place]
            if ($null -eq $list) { $list = $byGuid[[string](Get-PraValue $objects[$place] 'ObjectGuid' '')] }
            if ($null -ne $list) { Add-Member -InputObject $objects[$place] -NotePropertyName Steps -NotePropertyValue $list.ToArray() -Force }
        }
        Add-Member -InputObject $Record -NotePropertyName Issues -NotePropertyValue $issues.ToArray() -Force
        Add-Member -InputObject $Record -NotePropertyName Warnings -NotePropertyValue $warnings.ToArray() -Force
        Add-Member -InputObject $Record -NotePropertyName Unattached -NotePropertyValue $unattached.ToArray() -Force
        Add-Member -InputObject $Record -NotePropertyName EventLinesSkipped -NotePropertyValue ([int]$skipped) -Force
    }
    catch { return [string]$_.Exception.Message }
    return ''
}

function ConvertTo-PraBatchArgument {
    <# A batch ID, or the path of a transfer package, as the value of -Batch in a command to copy. Bare only when PowerShell reads it back as the same text (a hexadecimal word that starts with a letter), otherwise a single-quoted literal. #>
    [OutputType([string])]
    param([AllowEmptyString()][string]$Value)
    if ($Value -match '^[a-fA-F][0-9a-fA-F]*\z') { return $Value }
    $escaped = $Value.Replace("'", "''")
    foreach ($code in @(0x2018, 0x2019, 0x201A, 0x201B)) { $quote = [string][char]$code; $escaped = $escaped.Replace($quote, $quote + $quote) }
    return "'" + $escaped + "'"
}

function Get-PraRerunCommand {
    <# The command that runs this run again: the command line of the entry script when it gave the context a way to write one, otherwise the action, phase and batch of the context. #>
    param([hashtable]$Context)
    $action = [string](Get-PraValue $Context 'Action' ''); $phase = [string](Get-PraValue $Context 'Phase' ''); $batch = [string](Get-PraValue $Context 'BatchId' '')
    $hook = Get-PraValue $Context 'RerunCommandFor' $null
    if ($hook -is [scriptblock]) { return [string](& $hook $action $phase $batch) }
    $hook = Get-PraValue $Context 'CommandLineFor' $null
    if ($hook -is [scriptblock]) { return [string](& $hook $action $phase $batch) }
    $parts = @('.\Invoke-PraRemoteMailbox.ps1', "-Action $action")
    if ($phase) { $parts += "-Phase $phase" }
    $parts += '-Mode Apply'
    if ($batch) { $parts += '-Batch ' + (ConvertTo-PraBatchArgument $batch) }
    return ($parts -join ' ')
}

function Read-PraPhaseData {
    <#
    .SYNOPSIS
        Reads the PhaseData files of some folders (and the events file of each) as untrusted input: size, .sha256, schema, Kind and Environment are checked; a file that fails is
        reported in Problems and ignored (the global report then says the side is not available), never trusted. An events file that fails is not used: the phase is read without
        its steps, errors and warnings and the record says why (EventsProblem). At most MaxFiles files of a folder are read, the newest first.
    .OUTPUTS
        Phases (validated records, as read) and Problems (texts).
    #>
    [CmdletBinding()]
    param([string[]]$Folder = @(), [string]$Environment = '', [hashtable]$Context, [string]$SkipRunId = '')
    $limits = $script:PraPhaseLimits
    $phases = New-Object 'Collections.Generic.List[object]'
    $problems = New-Object 'Collections.Generic.List[string]'
    $seen = New-Object 'Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::Ordinal)
    $budget = [long]0
    $eventsBudget = @{ Bytes = [long]0 }
    foreach ($directory in @($Folder | Where-Object { $_ } | Get-PraOrdinalUnique -IgnoreCase)) {
        if (-not [IO.Directory]::Exists($directory)) { continue }
        $files = [string[]][IO.Directory]::GetFiles($directory, $script:PraPhaseFilter)
        [Array]::Sort([Array]$files, [Collections.IComparer][StringComparer]::Ordinal)
        if ($files.Length -gt $limits.MaxFiles) {
            $problems.Add(('Phase data: {0} older file(s) of the folder {1} were not read (the newest {2} are read for one report). To report on them, move the newer PhaseData files (with their PhaseEvents and .sha256 files) out of the batch folder, then run the same command again{3}' -f ($files.Length - $limits.MaxFiles), (Get-PraSafeText ([IO.Path]::GetFileName($directory.TrimEnd('\')))), $limits.MaxFiles, $(if ($null -ne $Context) { ': ' + (Get-PraRerunCommand $Context) } else { '' })))
            $files = [string[]]@($files[($files.Length - $limits.MaxFiles)..($files.Length - 1)])
        }
        foreach ($file in $files) {
            $leaf = Get-PraSafeText ([IO.Path]::GetFileName($file))
            try {
                $length = ([IO.FileInfo]$file).Length
                # One file is read up to the limit of the whole report, whatever size the writer keeps.
                if ($length -lt 2 -or $length -gt $limits.MaxBytes) { throw ('the size is not acceptable (at most {0} MB for one file)' -f [long]($limits.MaxBytes / 1MB)) }
                if (($budget + $length) -gt $limits.MaxBytes) {
                    throw ('not read: the files read before it already use {0} MB of the {1} MB allowed for one report. Move the PhaseData files of other batches out of the batch folder (a batch folder holds only the files of its own batch), then run the same command again: {2}' -f [long]($budget / 1MB), [long]($limits.MaxBytes / 1MB), (Get-PraRerunCommand $Context))
                }
                $budget += $length
                $sidecar = $file + '.sha256'
                if (-not [IO.File]::Exists($sidecar)) { throw 'the .sha256 file is missing' }
                $stream = New-Object IO.FileStream($file, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
                try { $digest = Get-PraStreamSha256 $stream } finally { $stream.Dispose() }
                $token = ([IO.File]::ReadAllText($sidecar).Trim() -split '\s+')[0]
                if ($token -notmatch '\A[0-9a-fA-F]{64}\z' -or -not (Test-PraOrdinalIgnoreCaseEqual $token $digest)) { throw 'the checksum does not match (the file was changed)' }
                $record = Read-PraFileText -Path $file | ConvertFrom-PraJson
                $schema = Get-PraValue $record 'SchemaVersion' $null
                if ($schema -isnot [int] -and $schema -isnot [long]) { throw 'unsupported schema' }
                $version = [int]$schema
                if ($version -ne 1 -and $version -ne 2) { throw 'unsupported schema' }
                if (-not (Test-PraOrdinalEqual (Get-PraValue $record 'Kind' '') 'PhaseData')) { throw 'not phase data' }
                if ($Environment -and -not (Test-PraOrdinalIgnoreCaseEqual (Get-PraValue $record 'Environment' '') $Environment)) { throw 'another Environment' }
                $phase = Get-PraValue $record 'Phase' $null
                $runId = [string](Get-PraValue $phase 'RunId' '')
                if ($null -eq $phase -or -not $runId -or -not [string](Get-PraValue $phase 'Action' '') -or -not [string](Get-PraValue $phase 'StartedUtc' '')) { throw 'incomplete' }
                if ($SkipRunId -and (Test-PraOrdinalEqual $runId $SkipRunId)) { continue }
                if ($seen.Add($runId + '|' + [string](Get-PraValue $phase 'Phase' ''))) {
                    $reason = ''
                    if ($version -eq 2) { $reason = Add-PraPhaseEvent -Record $record -DataFile $file -Budget $eventsBudget }
                    elseif ((Get-PraValue $record 'Truncated' $false) -eq $true) { $reason = 'the steps of this phase were left out when it was saved (the file was too large)' }
                    Add-Member -InputObject $record -NotePropertyName EventsProblem -NotePropertyValue $reason -Force
                    $phases.Add($record)
                }
            }
            catch {
                $why = [string]$_.Exception.Message
                if (([string]$_.FullyQualifiedErrorId).StartsWith('PraProtected', [StringComparison]::Ordinal)) { $problems.Add(('Phase data {0}: {1} The phase is left out of the report.' -f $leaf, $why)); continue }
                if ($why -notmatch 'run the same command again') {
                    $again = if ($null -ne $Context) { ' then run the same command again: ' + (Get-PraRerunCommand $Context) } else { ' then run the same command again' }
                    $step = if ($why -match 'checksum|\.sha256') { ' Copy the file and its .sha256 file again from the server that wrote them (they are in the transfer package), or move both out of the batch folder,' }
                        elseif ($why -match 'unsupported schema') { ' The file was written by another version of this tool: move it out of the batch folder,' }
                        else { ' Move the file out of the batch folder,' }
                    $why = $why + '.' + $step + $again
                }
                $problems.Add(('Phase data {0}: {1}' -f $leaf, $why))
            }
        }
    }
    return [pscustomobject]@{ Phases = $phases.ToArray(); Problems = $problems.ToArray() }
}

function Get-PraPhaseLabel {
    <# 'Convert · AD', 'Recover · Cloud', 'Finalize · AD', 'Convert · AD + Cloud' from a phase header. #>
    param($Phase)
    $action = [string](Get-PraValue $Phase 'Action' ''); $side = [string](Get-PraValue $Phase 'Phase' '')
    $sideText = if (Test-PraOrdinalEqual $side 'Both') { 'AD + Cloud' } elseif (Test-PraOrdinalEqual $side 'Finalize') { 'AD' } else { $side }
    return ('{0} {1} {2}' -f $action, [char]0x00B7, $sideText)
}

function Format-PraUtcText {
    <# 'yyyy-MM-dd HH:mm:ss UTC' from an ISO 8601 text; the text itself when it cannot be read. #>
    param([AllowNull()][string]$Iso)
    if (-not $Iso) { return '' }
    if ($Iso.Length -ge 20 -and $Iso[$Iso.Length - 1] -eq [char]'Z' -and $Iso[4] -eq [char]'-' -and $Iso[10] -eq [char]'T' -and $Iso[13] -eq [char]':') { return $Iso.Substring(0, 10) + ' ' + $Iso.Substring(11, 8) + ' UTC' }
    $parsed = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse($Iso, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) {
        return $parsed.UtcDateTime.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture) + ' UTC'
    }
    return (Limit-PraText $Iso 40)
}

function Get-PraPhaseDuration {
    param($Phase)
    $a = [datetimeoffset]::MinValue; $b = [datetimeoffset]::MinValue
    if ([datetimeoffset]::TryParse([string](Get-PraValue $Phase 'StartedUtc' ''), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$a) -and
        [datetimeoffset]::TryParse([string](Get-PraValue $Phase 'EndedUtc' ''), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$b)) { return (Format-PraDuration (($b - $a).TotalSeconds)) }
    return ''
}

function Get-PraGlobalStep {
    <# The steps of a phase record entry as uniform objects: Time as UTC text, Step, Status, Text. #>
    [CmdletBinding()]
    param([AllowNull()]$Item)
    $raw = Get-PraValue $Item 'Steps' $null
    if ($null -eq $raw) { return }
    foreach ($step in $raw) {
        if ($null -eq $step) { continue }
        try { [pscustomobject]@{ Time = (Format-PraUtcText ([string]$step.Time)); Step = [string]$step.Step; Status = [string]$step.Status; Text = [string]$step.Text } }
        catch { [pscustomobject]@{ Time = (Format-PraUtcText ([string](Get-PraValue $step 'Time' ''))); Step = [string](Get-PraValue $step 'Step' ''); Status = [string](Get-PraValue $step 'Status' ''); Text = [string](Get-PraValue $step 'Text' '') } }
    }
}

function Get-PraGlobalModel {
    <#
    .SYNOPSIS
        The data of the global report: the phases of the batch (earlier phases read from the PhaseData files of $Context.PhaseFolders, then this run),
        and one entry per object with its stage in each phase, its journey across the servers and its verdict.
    .DESCRIPTION
        Verdict: failed when any phase failed it (the cloud error of a stage that did both sides is replaced by a later stage that covers the cloud side); otherwise pending when its last stage is Pending (it is expected on a later side, or it was
        filtered out there); skipped; done with warnings when a warning was raised; otherwise done. A side that was not carried is listed as not available.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context)
    $environment = [string](Get-PraValue (Get-PraValue $Context 'Config' @{}) 'Environment' '')
    $history = Read-PraPhaseData -Folder @(Get-PraList $Context 'PhaseFolders') -Environment $environment -Context $Context -SkipRunId ([string](Get-PraValue $Context 'RunId' ''))
    $current = New-PraPhaseRecord -Context $Context
    $action = [string](Get-PraValue $Context 'Action' '')
    $mainActions = if (Test-PraOrdinalIn $action @('Recover', 'Finalize')) { @('Recover', 'Finalize') } else { @($action) }
    $all = New-Object 'Collections.Generic.List[object]'
    foreach ($record in $history.Phases) { if (-not (Test-PraOrdinalEqual (Get-PraValue (Get-PraValue $record 'Phase' $null) 'RunId' '') (Get-PraValue (Get-PraValue $current 'Phase' $null) 'RunId' ''))) { $all.Add($record) } }
    $all.Add($current)
    # Sort by start time (ISO 8601, UTC): a record without the property sorts by its own phase header.
    $keys = New-Object 'string[]' $all.Count; $items = $all.ToArray()
    # Earlier operations first, then the sides in their order (AD, Cloud, Finalize); the start time only breaks a tie, so a clock that is off between the two servers cannot reorder the chain.
    for ($i = 0; $i -lt $items.Length; $i++) {
        $header = Get-PraValue $items[$i] 'Phase' $null
        $main = Test-PraOrdinalIn ([string](Get-PraValue $header 'Action' '')) $mainActions
        $side = [string](Get-PraValue $header 'Phase' '')
        $rank = if (Test-PraOrdinalEqual $side 'Finalize') { 3 } elseif (Test-PraOrdinalEqual $side 'Cloud') { 2 } else { 1 }
        $keys[$i] = ('{0}{1}|{2}' -f $(if ($main) { 1 } else { 0 }), $rank, [string](Get-PraValue $header 'StartedUtc' ''))
    }
    [Array]::Sort([Array]$keys, [Array]$items, [Collections.IComparer][StringComparer]::Ordinal)
    $phases = New-Object 'Collections.Generic.List[object]'
    foreach ($record in $items) {
        $header = Get-PraValue $record 'Phase' $null
        $isMain = Test-PraOrdinalIn ([string](Get-PraValue $header 'Action' '')) $mainActions
        $phases.Add([pscustomobject]@{ Label = (Get-PraPhaseLabel $header); Role = $(if ($isMain) { 'Main' } else { 'History' }); Available = $true; Note = ''; Header = $header; Record = $record; HandedOverTo = ''; StatusDisplay = ''
                IsCurrent = (Test-PraOrdinalEqual (Get-PraValue $header 'RunId' '') (Get-PraValue (Get-PraValue $current 'Phase' $null) 'RunId' '')) })
    }
    # Sides that should have run before this one and are not there.
    $required = @()
    $currentPhase = [string](Get-PraValue $Context 'Phase' '')
    if (Test-PraOrdinalEqual $action 'Convert') { if (Test-PraOrdinalEqual $currentPhase 'Cloud') { $required = @(, @('Convert', 'AD')) } }
    elseif (Test-PraOrdinalEqual $action 'Recover') { if (Test-PraOrdinalEqual $currentPhase 'Cloud') { $required = @(, @('Recover', 'AD')) } }
    elseif (Test-PraOrdinalEqual $action 'Finalize') { $required = @(@('Recover', 'AD'), @('Recover', 'Cloud')) }
    $missing = New-Object 'Collections.Generic.List[object]'
    foreach ($pair in $required) {
        $found = @($phases | Where-Object { (Test-PraOrdinalEqual $_.Role 'Main') -and (Test-PraOrdinalEqual (Get-PraValue $_.Header 'Action' '') $pair[0]) -and (Test-PraOrdinalIn (Get-PraValue $_.Header 'Phase' '') @($pair[1], 'Both')) }).Count
        if (-not $found) { $missing.Add([pscustomobject]@{ Label = ('{0} {1} {2}' -f $pair[0], [char]0x00B7, $pair[1]); Role = 'Main'; Available = $false; Note = $script:PraNotAvailable; Header = $null; Record = $null; IsCurrent = $false; HandedOverTo = ''; StatusDisplay = '' }) }
    }
    $ordered = New-Object 'Collections.Generic.List[object]'
    foreach ($entry in $missing) { $ordered.Add($entry) }
    foreach ($entry in $phases) { $ordered.Add($entry) }
    # A Pending phase that a later phase of the same operation took over reads "Handed over"; without a later phase it stays Pending.
    for ($i = 0; $i -lt $ordered.Count; $i++) {
        $entry = $ordered[$i]
        if (-not $entry.Available) { continue }
        $entry.StatusDisplay = [string](Get-PraValue $entry.Header 'Status' '')
        if (-not (Test-PraOrdinalEqual $entry.StatusDisplay 'Pending')) { continue }
        for ($j = $i + 1; $j -lt $ordered.Count; $j++) {
            if ($ordered[$j].Available -and (Test-PraOrdinalEqual $ordered[$j].Role $entry.Role)) { $entry.HandedOverTo = $ordered[$j].Label; $entry.StatusDisplay = $script:PraHandedOver; break }
        }
    }
    # Objects.
    $mainPhases = @($ordered | Where-Object { (Test-PraOrdinalEqual $_.Role 'Main') -and $_.Available })
    # A side that ran twice (a synchronisation redone with -Phase AD -Batch, a cloud phase repeated) is ONE stage of each object: the last run gives the status,
    # the steps of the earlier run stay in front of it. Both runs stay in the timeline.
    $stagePhases = New-Object 'Collections.Generic.List[object]'
    $lastByLabel = New-Object 'Collections.Generic.Dictionary[string,object]' -ArgumentList ([StringComparer]::Ordinal)
    $positionByLabel = New-Object 'Collections.Generic.Dictionary[string,int]' -ArgumentList ([StringComparer]::Ordinal)
    foreach ($phase in $mainPhases) {
        $position = 0
        if ($positionByLabel.TryGetValue([string]$phase.Label, [ref]$position)) { $stagePhases[$position] = $phase } else { $positionByLabel[[string]$phase.Label] = $stagePhases.Count; $stagePhases.Add($phase) }
        $lastByLabel[[string]$phase.Label] = $phase
    }
    $byKey = New-Object 'Collections.Generic.Dictionary[string,object]' -ArgumentList ([StringComparer]::Ordinal)
    $objects = New-Object 'Collections.Generic.List[object]'
    foreach ($phase in $mainPhases) {
        $stagePhase = $lastByLabel[[string]$phase.Label]
        foreach ($item in @(Get-PraList $phase.Record 'Objects')) {
            $guid = [string](Get-PraValue $item 'ObjectGuid' ''); $name = [string](Get-PraValue $item 'Name' '')
            $key = if ($guid) { $guid.ToLowerInvariant() } else { $name.ToLowerInvariant() }
            if (-not $key) { continue }
            $entry = $byKey[$key]
            if ($null -eq $entry) {
                $entry = [pscustomobject]@{ Key = $key; ObjectGuid = $guid; Name = $name; Sam = [string](Get-PraValue $item 'SamAccountName' ''); Upn = [string](Get-PraValue $item 'UserPrincipalName' '')
                    IsShared = [bool](Get-PraValue $item 'IsShared' $false); Stages = (New-Object 'Collections.Generic.List[object]'); Verdict = ''; Note = ''; Backup = ''; Journey = @() }
                $byKey[$key] = $entry; $objects.Add($entry)
            }
            $backup = [string](Get-PraValue $item 'BackupPath' '')
            if ($backup -and -not $entry.Backup) { $entry.Backup = $backup }
            $stage = $null
            foreach ($candidate in $entry.Stages) { if ([object]::ReferenceEquals($candidate.Phase, $stagePhase)) { $stage = $candidate; break } }
            if ($null -ne $stage) {
                $earlierResult = [pscustomobject]@{ Time = ''; Step = 'Earlier run'; Status = 'Info'; Text = (Limit-PraText (('{0} - {1}' -f $stage.Status, $stage.Detail).Trim(' ', '-')) 300) }
                $warnings = (@($stage.Warnings, [string](Get-PraValue $item 'Warnings' '')) | Where-Object { $_ } | Get-PraOrdinalUnique) -join ' | '
                $stage.Status = [string](Get-PraValue $item 'FinalStatus' ''); $stage.Detail = [string](Get-PraValue $item 'Detail' ''); $stage.Warnings = $warnings; $stage.ADVerified = ((Get-PraValue $item 'ADVerified' $null) -eq $true)
                $stage.Steps = @(@($stage.Steps) + @($earlierResult) + @(Get-PraGlobalStep $item))
                continue
            }
            [void]$entry.Stages.Add([pscustomobject]@{ Phase = $stagePhase; Present = $true; HandedOverTo = ''; StatusDisplay = ''; Status = [string](Get-PraValue $item 'FinalStatus' ''); Detail = [string](Get-PraValue $item 'Detail' ''); Warnings = [string](Get-PraValue $item 'Warnings' '')
                    ADVerified = ((Get-PraValue $item 'ADVerified' $null) -eq $true); Superseded = $false; Steps = @(Get-PraGlobalStep $item) })
        }
    }
    $verdicts = @{ Done = 0; Warn = 0; Failed = 0; Pending = 0; Skipped = 0 }
    $position = 0
    foreach ($entry in $objects) {
        # One stage per main phase, in order; a phase that does not list the object leaves an explicit gap.
        $staged = New-Object 'Collections.Generic.List[object]'
        foreach ($phase in $stagePhases) {
            $stage = $null
            foreach ($candidate in $entry.Stages) { if ([object]::ReferenceEquals($candidate.Phase, $phase)) { $stage = $candidate; break } }
            if ($null -ne $stage) { $staged.Add($stage) } else { $staged.Add([pscustomobject]@{ Phase = $phase; Present = $false; HandedOverTo = ''; StatusDisplay = ''; Status = ''; Detail = ''; Warnings = ''; ADVerified = $false; Superseded = $false; Steps = @() }) }
        }
        $entry.Stages = $staged
        # An error of the cloud part of a stage that did both sides (its AD part was verified) is not final when a later stage of the same operation covers the cloud side for this object:
        # that stage replaces the cloud result, and the earlier error stays in its journey as an "Earlier run" line.
        for ($i = 0; $i -lt $staged.Count; $i++) {
            $stage = $staged[$i]
            if (-not $stage.Present -or -not (Test-PraOrdinalEqual $stage.Status 'Error') -or -not $stage.ADVerified -or -not (Test-PraOrdinalEqual ([string](Get-PraValue $stage.Phase.Header 'Phase' '')) 'Both')) { continue }
            for ($j = $i + 1; $j -lt $staged.Count; $j++) {
                $later = $staged[$j]
                if (-not $later.Present -or -not (Test-PraOrdinalEqual ([string](Get-PraValue $later.Phase.Header 'Action' '')) ([string](Get-PraValue $stage.Phase.Header 'Action' ''))) -or
                    -not (Test-PraOrdinalIn ([string](Get-PraValue $later.Phase.Header 'Phase' '')) @('Cloud', 'Both'))) { continue }
                $stage.Superseded = $true
                $later.Steps = @([pscustomobject]@{ Time = ''; Step = 'Earlier run'; Status = 'Info'; Text = (Limit-PraText (('{0} - {1}' -f $stage.Status, $stage.Detail).Trim(' ', '-')) 300) }) + @($later.Steps)
                break
            }
        }
        # Display only: a Pending stage that a later phase lists for this object reads "Handed over" (it is Pending when no later phase lists it).
        for ($i = 0; $i -lt $staged.Count; $i++) {
            $stage = $staged[$i]
            if (-not $stage.Present) { continue }
            $stage.StatusDisplay = $stage.Status
            if (-not (Test-PraOrdinalEqual $stage.Status 'Pending')) { continue }
            for ($j = $i + 1; $j -lt $staged.Count; $j++) {
                if ($staged[$j].Present) { $stage.HandedOverTo = $staged[$j].Phase.Label; $stage.StatusDisplay = $script:PraHandedOver; break }
            }
        }
        $present = New-Object 'Collections.Generic.List[object]'
        $failedAnywhere = $false; $warned = $false
        foreach ($stage in $staged) {
            if (-not $stage.Present) { continue }
            $present.Add($stage)
            if (-not $stage.Superseded -and [string]::Equals($stage.Status, 'Error', [StringComparison]::Ordinal)) { $failedAnywhere = $true }
            if (-not $warned) {
                if ($stage.Warnings.Trim()) { $warned = $true }
                else { foreach ($step in $stage.Steps) { if ([string]::Equals($step.Status, 'Warn', [StringComparison]::Ordinal)) { $warned = $true; break } } }
            }
        }
        $last = $present[$present.Count - 1]
        $lastStage = $staged[$staged.Count - 1]
        if ($failedAnywhere) { $entry.Verdict = 'failed' }
        elseif (Test-PraOrdinalEqual $last.Status 'Pending') {
            $entry.Verdict = 'pending'
            if (-not $lastStage.Present -and $present.Count -lt $staged.Count) { $entry.Note = 'Not in the results of ' + $lastStage.Phase.Label + ': filtered out there or not processed.' }
            else { $entry.Note = 'Waiting for the next step.' }
        }
        elseif (Test-PraOrdinalIn $last.Status @('Skipped', 'Planned')) { $entry.Verdict = 'skipped' }
        elseif ($warned) { $entry.Verdict = 'done with warnings' }
        else { $entry.Verdict = 'done' }
        if ((Test-PraOrdinalEqual $entry.Verdict 'failed')) { $verdicts.Failed++ } elseif ((Test-PraOrdinalEqual $entry.Verdict 'pending')) { $verdicts.Pending++ } elseif ((Test-PraOrdinalEqual $entry.Verdict 'skipped')) { $verdicts.Skipped++ }
        elseif ((Test-PraOrdinalEqual $entry.Verdict 'done with warnings')) { $verdicts.Warn++ } else { $verdicts.Done++ }
        $entry.Journey = @(Get-PraGlobalJourney -Entry $entry -Index $position)
        $position++
    }
    # What a limit left out (counted by the phase that wrote it), the journey lines that name no object, and every error and warning of every phase.
    $omittedList = New-Object 'Collections.Generic.List[object]'
    $unattachedList = New-Object 'Collections.Generic.List[object]'
    $issueList = New-Object 'Collections.Generic.List[object]'
    $number = { param($Value) ([long]$Value).ToString('N0', [Globalization.CultureInfo]::InvariantCulture) }
    foreach ($entry in $ordered) {
        if (-not $entry.Available) { continue }
        $header = $entry.Header; $record = $entry.Record
        $omit = Get-PraValue $record 'Omitted' $null
        $limit = Get-PraValue $record 'Limits' $null
        $limitOf = { param($Name) $value = Get-PraValue $limit $Name $null; if ($null -eq $value) { $script:PraPhaseLimits[$Name] } else { $value } }
        $eventsLimit = [long](& $limitOf 'MaxEventsBytes')
        $eventsLimitText = if ($eventsLimit -ge 1MB) { '{0} MB' -f (& $number ($eventsLimit / 1MB)) } else { '{0} bytes' -f (& $number $eventsLimit) }
        $sentences = New-Object 'Collections.Generic.List[string]'
        $bySize = [long](Get-PraValue $omit 'ObjectsBySize' 0)
        $byCount = [long](Get-PraValue $omit 'Objects' 0) - $bySize
        if ($byCount -gt 0) { $sentences.Add(('{0} object(s) are not in this phase data (more than {1} objects in one phase)' -f (& $number $byCount), (& $number (& $limitOf 'MaxObjects')))) }
        if ($bySize -gt 0) { $sentences.Add(('{0} object(s) are not in this phase data (the file would pass {1} MB); their journey lines are in the events file' -f (& $number $bySize), (& $number ([long](& $limitOf 'MaxFileBytes') / 1MB)))) }
        if ([long](Get-PraValue $omit 'JourneyLines' 0) -gt 0) { $sentences.Add(('{0} journey line(s) were not kept (more than {1} lines in one phase)' -f (& $number (Get-PraValue $omit 'JourneyLines' 0)), (& $number (& $limitOf 'MaxJourney')))) }
        if ([long](Get-PraValue $omit 'Texts' 0) -gt 0) { $sentences.Add(('{0} text(s) were cut to their first characters (they end with "...")' -f (& $number (Get-PraValue $omit 'Texts' 0)))) }
        if ([long](Get-PraValue $omit 'EventLines' 0) -gt 0) { $sentences.Add(('{0} line(s) were not written to the events file of this phase (it would pass {1})' -f (& $number (Get-PraValue $omit 'EventLines' 0)), $eventsLimitText)) }
        if ([int](Get-PraValue $record 'EventLinesSkipped' 0) -gt 0) { $sentences.Add(('{0} line(s) of the events file could not be read and were skipped' -f (& $number (Get-PraValue $record 'EventLinesSkipped' 0)))) }
        $eventsProblem = [string](Get-PraValue $record 'EventsProblem' '')
        if ($eventsProblem) { $sentences.Add(('the steps, errors and warnings of this phase are not available: {0}' -f $eventsProblem)) }
        if ($sentences.Count) {
            $omittedList.Add([pscustomobject]@{ Label = [string]$entry.Label; Computer = [string](Get-PraValue $header 'Computer' ''); LogFile = [string](Get-PraValue $header 'LogFile' ''); Items = $sentences.ToArray() })
        }
        foreach ($line in @(Get-PraList $record 'Unattached')) { $unattachedList.Add([pscustomobject]@{ Phase = [string]$entry.Label; Item = $line }) }
        foreach ($issue in @(Get-PraList $record 'Issues')) {
            $issueList.Add([pscustomobject]@{ Phase = [string]$entry.Label; Kind = 'error'; Time = [string](Get-PraValue $issue 'Timestamp' ''); Step = [string](Get-PraValue $issue 'Phase' ''); Object = [string](Get-PraValue $issue 'Identity' ''); Message = [string](Get-PraValue $issue 'Message' '') })
        }
        foreach ($warning in @(Get-PraList $record 'Warnings')) {
            $issueList.Add([pscustomobject]@{ Phase = [string]$entry.Label; Kind = 'warning'; Time = [string](Get-PraValue $warning 'Timestamp' ''); Step = [string](Get-PraValue $warning 'Phase' ''); Object = ''; Message = [string](Get-PraValue $warning 'Message' '') })
        }
    }
    return [pscustomobject]@{
        Phases = $ordered.ToArray(); Objects = $objects.ToArray(); Counts = $verdicts; Problems = $history.Problems; Environment = $environment
        Missing = @($missing | ForEach-Object { $_.Label }); Version = [string](Get-PraValue $Context 'Version' ''); BatchId = [string](Get-PraValue $Context 'BatchId' '')
        Action = $action; Current = $current; Omitted = $omittedList.ToArray(); Unattached = $unattachedList.ToArray(); Issues = $issueList.ToArray()
    }
}

function Get-PraGlobalJourney {
    <# The journey lines of one object of the global model, in the order of its stages: the steps of each phase, then the result of the phase; a phase that does not list the object gets one line saying so. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Entry, [AllowNull()][object]$Index = $null)
    foreach ($stage in $Entry.Stages) {
        $label = [string]$stage.Phase.Label
        if (-not $stage.Present) { [pscustomobject]@{ Object = $Index; Phase = $label; Step = ''; Status = ''; Time = ''; Text = 'This object is not in the results of this phase.' }; continue }
        foreach ($step in @($stage.Steps)) {
            [pscustomobject]@{ Object = $Index; Phase = $label; Step = $step.Step; Status = $step.Status; Time = $step.Time; Text = $step.Text }
        }
        $message = (('{0} {1}' -f $stage.Detail, $stage.Warnings)).Trim()
        $resultText = if ($stage.HandedOverTo) { '{0} (handed over to {1})' -f $stage.Status, $stage.HandedOverTo } else { [string]$stage.Status }
        [pscustomobject]@{ Object = $Index; Phase = $label; Step = 'Result of this phase'; Status = [string]$stage.StatusDisplay; Time = ''; Text = (('{0} - {1}' -f $resultText, $message).Trim(' ', '-')) }
    }
}

function Get-PraStatusClass {
    <# Style class of a status or verdict text (display only). #>
    param([string]$Status)
    if (Test-PraOrdinalIn $Status @('Ok', 'Success', 'AlreadyDone', 'done', $script:PraHandedOver) -IgnoreCase) { return 'ok' }
    if (Test-PraOrdinalIn $Status @('Warn', 'Pending', 'pending', 'done with warnings', 'warn') -IgnoreCase) { return 'warn' }
    if (Test-PraOrdinalIn $Status @('Fail', 'Error', 'failed', 'fail') -IgnoreCase) { return 'fail' }
    return 'muted'
}

function Write-PraGlobalReportHtml {
    <#
    .SYNOPSIS
        Writes the global report: one self-contained page (templates\GlobalReport.template.html), no external resource. The summary (tiles, side not available, what a limit left
        out, batch timeline, run settings) is HTML-encoded markup that reads without script. The objects (one row each), their journey lines, the errors and warnings and the journey
        lines that name no object are written by Write-PraReportChunks and read by the script of the page: no object, no line and no error or warning is left out of the page,
        whatever their number.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Model, [Parameter(Mandatory)][IO.TextWriter]$Writer, [string]$TemplateFolder = '', [string]$ObjectsCsvName = '', [string]$EventsCsvName = '', [string]$IssuesCsvName = '',
        [int]$ChunkRows = $script:ReportChunkRows, [int]$ChunkChars = $script:ReportChunkChars)
    $h = { param($Value) ConvertTo-PraHtmlText $Value }
    $dot = [char]0x00B7
    $counts = $Model.Counts
    $objects = $Model.Objects
    $total = $objects.Count
    $overall = if ($counts.Failed -gt 0) { 'Failed' } elseif ($counts.Pending -gt 0) { 'Pending' } else { 'Success' }
    $overallClass = if ($counts.Failed -gt 0) { 'fail' } elseif ($counts.Pending -gt 0) { 'warn' } else { 'ok' }

    # Journey lines: one row per line, grouped by object (the index of the object in the objects list), then the lines that name no object.
    $eventItems = New-Object 'Collections.Generic.List[object]'
    $objectItems = New-Object 'Collections.Generic.List[object]'
    for ($index = 0; $index -lt $total; $index++) {
        $entry = $objects[$index]
        $eventItems.AddRange($entry.Journey)
        $stages = (@($entry.Stages | ForEach-Object { '{0}: {1}' -f $_.Phase.Label, $(if ($_.Present) { $_.StatusDisplay } else { '-' }) }) -join ' | ')
        $objectItems.Add([pscustomobject]@{ Name = $entry.Name; ObjectGuid = $entry.ObjectGuid; Sam = $entry.Sam; Upn = $entry.Upn; Type = $(if ($entry.IsShared) { 'Shared mailbox' } else { 'User mailbox' })
                Verdict = $entry.Verdict; Stages = $stages; Note = $entry.Note; Backup = $entry.Backup; Events = $entry.Journey.Count })
    }
    foreach ($pair in $Model.Unattached) {
        $item = $pair.Item
        $who = [string](Get-PraValue $item 'Name' '')
        $eventItems.Add([pscustomobject]@{ Object = $null; Phase = $pair.Phase; Step = [string](Get-PraValue $item 'Step' ''); Status = [string](Get-PraValue $item 'Status' ''); Time = (Format-PraUtcText ([string](Get-PraValue $item 'Time' ''))); Text = ($(if ($who) { $who + ': ' } else { '' }) + [string](Get-PraValue $item 'Text' '')) })
    }
    $issueItems = [object[]]@($Model.Issues)
    $errorCount = @($issueItems | Where-Object { Test-PraOrdinalEqual $_.Kind 'error' }).Count
    $warningCount = $issueItems.Count - $errorCount
    $objectFields = @('Name', 'ObjectGuid', 'Sam', 'Upn', 'Type', 'Verdict', 'Stages', 'Note', 'Backup', 'Events')
    $eventFields = @('Object', 'Phase', 'Step', 'Status', 'Time', 'Text')
    $issueFields = @('Phase', 'Kind', 'Time', 'Step', 'Object', 'Message')

    $tiles = New-Object Text.StringBuilder
    foreach ($tile in @(@('Result', $overall, $overallClass), @('Objects', $total, ''), @('Done', $counts.Done, 'ok'), @('Done with warnings', $counts.Warn, $(if ($counts.Warn) { 'warn' } else { '' })),
            @('Failed', $counts.Failed, $(if ($counts.Failed) { 'fail' } else { '' })), @('Pending', $counts.Pending, $(if ($counts.Pending) { 'warn' } else { '' })), @('Skipped', $counts.Skipped, ''), @('Journey lines', $eventItems.Count, ''))) {
        [void]$tiles.Append('<div class="tile ').Append($tile[2]).Append('"><div class="tile-label">').Append((& $h $tile[0])).Append('</div><div class="tile-value">').Append((& $h $tile[1])).Append('</div></div>')
    }

    $sb = New-Object Text.StringBuilder
    if ($Model.Missing.Count) {
        [void]$sb.Append('<section class="card warn"><h2>Side not available</h2>')
        foreach ($label in $Model.Missing) { [void]$sb.Append('<p class="missing">').Append((& $h ('{0}: {1}' -f $label, $script:PraNotAvailable))).Append('</p>') }
        [void]$sb.Append('<p class="muted">The objects below are reported from the sides that were carried. The verdicts do not include the missing side.</p></section>')
    }
    foreach ($problem in $Model.Problems) { [void]$sb.Append('<section class="card warn"><p class="missing">').Append((& $h $problem)).Append('</p></section>') }
    if (@($Model.Omitted).Count) {
        [void]$sb.Append('<section class="card warn" id="omitted"><h2>Not everything was kept</h2><p>What follows was left out of the data that the phases carried. Everything else is in this report.</p><div class="scroll"><table class="summary-table"><thead><tr><th>Phase</th><th>Left out</th><th>The complete data</th></tr></thead><tbody>')
        foreach ($omit in $Model.Omitted) {
            $where = if ($omit.LogFile) { 'the log of that run: {0}{1}' -f $omit.LogFile, $(if ($omit.Computer) { ' (on ' + $omit.Computer + ')' } else { '' }) } else { 'the log of that run' }
            [void]$sb.Append('<tr><td>').Append((& $h $omit.Label)).Append('</td><td>').Append((($omit.Items | ForEach-Object { & $h $_ }) -join '<br>')).Append('</td><td>').Append((& $h $where)).Append('</td></tr>')
        }
        [void]$sb.Append('</tbody></table></div></section>')
    }
    if ($issueItems.Count) {
        [void]$sb.Append('<section class="card ').Append($(if ($errorCount) { 'fail' } else { 'warn' })).Append('" id="issue-counts"><h2>Errors and warnings</h2><div class="scroll"><table class="summary-table"><thead><tr><th>Phase</th><th>Errors</th><th>Warnings</th></tr></thead><tbody>')
        $perPhase = New-Object 'Collections.Generic.Dictionary[string,int[]]' -ArgumentList ([StringComparer]::Ordinal)
        foreach ($issue in $issueItems) {
            $pair = $null
            if (-not $perPhase.TryGetValue($issue.Phase, [ref]$pair)) { $pair = [int[]]@(0, 0); $perPhase[$issue.Phase] = $pair }
            if (Test-PraOrdinalEqual $issue.Kind 'error') { $pair[0]++ } else { $pair[1]++ }
        }
        foreach ($phaseLabel in $perPhase.Keys) { [void]$sb.Append('<tr><td>').Append((& $h $phaseLabel)).Append('</td><td>').Append($perPhase[$phaseLabel][0]).Append('</td><td>').Append($perPhase[$phaseLabel][1]).Append('</td></tr>') }
        [void]$sb.Append('</tbody></table></div><p class="muted">Every error and warning is listed in the table at the end of this page')
        if ($IssuesCsvName) { [void]$sb.Append(' and in ').Append((& $h $IssuesCsvName)) }
        [void]$sb.Append('.</p></section>')
    }
    $noticesHtml = $sb.ToString(); [void]$sb.Clear()

    # Timeline.
    [void]$sb.Append('<section class="card"><h2>Batch timeline</h2><div class="scroll"><table class="summary-table"><thead><tr><th>Phase</th><th>Server</th><th>Operator</th><th>Started</th><th>Ended</th><th>Duration</th><th>Status</th><th>Mode</th><th>Tool</th></tr></thead><tbody>')
    foreach ($phase in $Model.Phases) {
        if (-not $phase.Available) {
            [void]$sb.Append('<tr><td>').Append((& $h $phase.Label)).Append('</td><td colspan="8" class="missing">').Append((& $h $phase.Note)).Append('</td></tr>'); continue
        }
        $p = $phase.Header
        $role = if ((Test-PraOrdinalEqual $phase.Role 'History')) { ' (earlier operation)' } else { '' }
        $status = [string](Get-PraValue $p 'Status' '')
        $shown = if ($phase.HandedOverTo) { $phase.StatusDisplay } else { $status }
        $rawTitle = if ($phase.HandedOverTo) { ' title="' + (& $h ('{0} (handed over to {1})' -f $status, $phase.HandedOverTo)) + '"' } else { '' }
        [void]$sb.Append('<tr><td>').Append((& $h ($phase.Label + $role))).Append('</td><td>').Append((& $h ((@((Get-PraValue $p 'Computer' ''), (Get-PraValue $p 'Server' '')) | Where-Object { $_ }) -join ' / '))).Append('</td><td>').Append((& $h (Get-PraValue $p 'Account' ''))).Append('</td><td>')
        [void]$sb.Append((& $h (Format-PraUtcText (Get-PraValue $p 'StartedUtc' '')))).Append('</td><td>').Append((& $h (Format-PraUtcText (Get-PraValue $p 'EndedUtc' '')))).Append('</td><td>').Append((& $h (Get-PraPhaseDuration $p))).Append('</td><td><span class="pill ').Append((Get-PraStatusClass $shown)).Append('"').Append($rawTitle).Append('>')
        [void]$sb.Append((& $h $shown)).Append('</span></td><td>').Append((& $h (Get-PraValue $p 'Mode' ''))).Append('</td><td>').Append((& $h (Get-PraValue $phase.Record 'ToolVersion' ''))).Append('</td></tr>')
    }
    [void]$sb.Append('</tbody></table></div></section>')
    $timelineHtml = $sb.ToString(); [void]$sb.Clear()

    # Run settings per phase.
    [void]$sb.Append('<section class="card"><h2>Run settings changed from the configuration file</h2>')
    $anyOverride = $false
    foreach ($phase in $Model.Phases) {
        if (-not $phase.Available) { continue }
        $items = @(Get-PraList $phase.Header 'Overrides' | Where-Object { $_ })
        if ($items.Count) {
            $anyOverride = $true
            [void]$sb.Append('<p><strong>').Append((& $h $phase.Label)).Append('</strong></p><ul class="plain">')
            foreach ($item in $items) { [void]$sb.Append('<li class="mono">').Append((& $h $item)).Append('</li>') }
            [void]$sb.Append('</ul>')
        }
    }
    if (-not $anyOverride) { [void]$sb.Append('<p class="muted">None: every phase used the settings of the configuration file.</p>') }
    foreach ($phase in $Model.Phases) {
        if (-not $phase.Available) { continue }
        $settings = Get-PraValue $phase.Header 'Settings' $null
        if ($null -eq $settings) { continue }
        $pairs = if ($settings -is [Collections.IDictionary]) { @($settings.Keys | ForEach-Object { , @([string]$_, $settings[$_]) }) } else { @($settings.PSObject.Properties | ForEach-Object { , @($_.Name, $_.Value) }) }
        [void]$sb.Append('<details><summary>Settings used ').Append($dot).Append(' ').Append((& $h $phase.Label)).Append('</summary><ul class="plain">')
        foreach ($pair in $pairs) { [void]$sb.Append('<li><span class="muted">').Append((& $h $pair[0])).Append(':</span> ').Append((& $h $pair[1])).Append('</li>') }
        [void]$sb.Append('</ul></details>')
    }
    [void]$sb.Append('</section>')
    $settingsHtml = $sb.ToString()

    $notice = '{0} object(s), {1} journey line(s), {2} error(s) and {3} warning(s) are stored in this file.' -f $total, $eventItems.Count, $errorCount, $warningCount
    if ($ObjectsCsvName -and $EventsCsvName -and $IssuesCsvName) { $notice += ' The files {0}, {1} and {2} hold every object, every journey line and every error and warning.' -f $ObjectsCsvName, $EventsCsvName, $IssuesCsvName }
    if (-not $TemplateFolder) { $TemplateFolder = Join-Path ([IO.Path]::GetDirectoryName($PSScriptRoot)) 'templates' }
    $templatePath = Join-Path $TemplateFolder 'GlobalReport.template.html'
    $template = if (Test-Path -LiteralPath $templatePath -PathType Leaf) { [IO.File]::ReadAllText($templatePath, [Text.Encoding]::UTF8) }
        else { '<!doctype html><html><head><meta charset="utf-8"><title>{{TITLE}}</title></head><body><h1>{{HEADING}}</h1><p>{{SUBTITLE}}</p>{{TILES}}{{NOTICES}}{{TIMELINE}}{{SETTINGS}}<p>{{DATA_NOTICE}} Template missing: only the CSV files hold the objects, the journey lines and the errors and warnings.</p></body></html>' }
    $heading = '{0} across the servers' -f $(if (Test-PraOrdinalIn $Model.Action @('Recover', 'Finalize')) { 'Recover and Finalize' } else { $Model.Action })
    $values = @{
        '{{TITLE}}' = (& $h ('PRA Remote Mailbox - global report - ' + $Model.Action))
        '{{HEADING}}' = (& $h $heading)
        '{{SUBTITLE}}' = (& $h ('Environment {0} {1} batch {2} {1} tool v{3}' -f $Model.Environment, $dot, $Model.BatchId, $Model.Version))
        '{{VERSION}}' = (& $h $Model.Version)
        '{{TILES}}' = $tiles.ToString(); '{{NOTICES}}' = $noticesHtml; '{{TIMELINE}}' = $timelineHtml; '{{SETTINGS}}' = $settingsHtml
        '{{DATA_NOTICE}}' = (& $h $notice)
    }
    # One pass over the template: a value that holds a marker is written as it is, never replaced again. The place of the data is found before any value is put in.
    $marker = '{{DATA}}'
    $at = $template.LastIndexOf($marker, [StringComparison]::Ordinal)
    $pattern = New-Object Text.RegularExpressions.Regex('\{\{[A-Z_]+\}\}', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
    $evaluator = [Text.RegularExpressions.MatchEvaluator]({ param($Match) if ($values.ContainsKey($Match.Value)) { [string]$values[$Match.Value] } else { $Match.Value } }).GetNewClosure()
    if ($at -lt 0) { $Writer.Write($pattern.Replace($template, $evaluator)); return }
    $tail = $pattern.Replace($template.Substring($at + $marker.Length), $evaluator)
    $Writer.Write($pattern.Replace($template.Substring(0, $at), $evaluator))
    $objectChunks = Write-PraReportChunks -Writer $Writer -Kind 'objects' -Items ([object[]]$objectItems.ToArray()) -Fields $objectFields -SizeFields @('Stages', 'Note') -ChunkRows $ChunkRows -ChunkChars $ChunkChars
    $eventChunks = Write-PraReportChunks -Writer $Writer -Kind 'events' -Items ([object[]]$eventItems.ToArray()) -Fields $eventFields -SizeFields @('Text') -ChunkRows $ChunkRows -ChunkChars $ChunkChars
    $issueChunks = Write-PraReportChunks -Writer $Writer -Kind 'issues' -Items $issueItems -Fields $issueFields -SizeFields @('Message') -ChunkRows $ChunkRows -ChunkChars $ChunkChars
    $fieldsJson = { param($fields) ($fields | ForEach-Object { ConvertTo-PraJsonString $_ }) -join ',' }
    $json = '{{"format":1,"objects":{{"count":{0},"fields":[{1}]}},"events":{{"count":{2},"fields":[{3}]}},"issues":{{"count":{4},"fields":[{5}]}},"chunks":{{"objects":{6},"events":{7},"issues":{8}}}}}' -f
        $total, (& $fieldsJson $objectFields), $eventItems.Count, (& $fieldsJson $eventFields), $issueItems.Count, (& $fieldsJson $issueFields), $objectChunks, $eventChunks, $issueChunks
    $Writer.Write('<script type="application/json" id="pra-meta">' + $json + "</script>`r`n")
    $Writer.Write($tail)
}

function Write-PraCsvFile {
    <# Writes rows (arrays of text in the order of Fields) as a semicolon-separated CSV, UTF-8 with a byte order mark, every cell quoted, a control character shown as a placeholder (ConvertTo-PraCsvCell), a text that starts like a formula with an apostrophe in front of it. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string[]]$Fields, [AllowEmptyCollection()][Collections.Generic.List[string[]]]$Rows)
    $stream = New-Object IO.FileStream($Path, [IO.FileMode]::Create, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $writer = New-Object IO.StreamWriter($stream, (New-Object Text.UTF8Encoding($true)), 65536)
    try {
        $writer.Write('"' + ($Fields -join '";"') + "`"`r`n")
        foreach ($row in $Rows) {
            $cells = @($row | ForEach-Object { ConvertTo-PraCsvCell ([string]$_) }) -replace '"', '""'
            $writer.Write('"' + [string]::Join('";"', $cells) + "`"`r`n")
        }
    }
    finally { $writer.Dispose() }
}

function Write-PraGlobalReportCsv {
    <# One line per object: verdict, the status of each side, the number of journey lines and the run settings (formula guard on every text cell). The journey lines are in the events file (Write-PraGlobalEventsCsv). Semicolon, UTF-8 with BOM. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Model, [Parameter(Mandatory)][string]$Path)
    $runSettings = (@($Model.Phases | Where-Object { $_.Available } | ForEach-Object { $label = $_.Label; @(Get-PraList $_.Header 'Overrides') | Where-Object { $_ } | ForEach-Object { $label + ': ' + $_ } }) -join ' | ')
    $rows = New-Object 'Collections.Generic.List[string[]]'
    foreach ($entry in $Model.Objects) {
        $sides = (@($entry.Stages | ForEach-Object { if ($_.Present) { $_.Phase.Label + ': ' + $_.StatusDisplay } else { $_.Phase.Label + ': -' } }) -join ' | ')
        $rows.Add([string[]]@($entry.ObjectGuid, $entry.Name, $entry.Sam, $entry.Upn, $(if ($entry.IsShared) { 'Shared' } else { 'User' }), $entry.Verdict, $sides, $entry.Note, $entry.Backup, [string]$entry.Journey.Count, $runSettings))
    }
    Write-PraCsvFile -Path $Path -Fields @('ObjectGuid', 'Name', 'SamAccountName', 'UserPrincipalName', 'Type', 'Verdict', 'Sides', 'Note', 'BackupPath', 'EventCount', 'RunSettings') -Rows $rows
}

function Write-PraGlobalEventsCsv {
    <# One line per journey line, none left out: the journey of every object, then the lines that name no object (ObjectGuid and Name empty or as the line names it). Same rules as the objects file. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Model, [Parameter(Mandatory)][string]$Path)
    $rows = New-Object 'Collections.Generic.List[string[]]'
    foreach ($entry in $Model.Objects) {
        foreach ($line in $entry.Journey) { $rows.Add([string[]]@($entry.ObjectGuid, $entry.Name, $line.Phase, $line.Step, $line.Status, $line.Time, $line.Text)) }
    }
    foreach ($pair in $Model.Unattached) {
        $item = $pair.Item
        $rows.Add([string[]]@('', [string](Get-PraValue $item 'Name' ''), $pair.Phase, [string](Get-PraValue $item 'Step' ''), [string](Get-PraValue $item 'Status' ''), (Format-PraUtcText ([string](Get-PraValue $item 'Time' ''))), [string](Get-PraValue $item 'Text' '')))
    }
    Write-PraCsvFile -Path $Path -Fields @('ObjectGuid', 'Name', 'Phase', 'Step', 'Status', 'Time', 'Text') -Rows $rows
}

function Write-PraGlobalIssuesCsv {
    <# One line per error or warning of every phase, none left out. Same rules as the objects file. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Model, [Parameter(Mandatory)][string]$Path)
    $rows = New-Object 'Collections.Generic.List[string[]]'
    foreach ($issue in $Model.Issues) { $rows.Add([string[]]@($issue.Phase, $issue.Kind, $issue.Time, $issue.Step, $issue.Object, $issue.Message)) }
    Write-PraCsvFile -Path $Path -Fields @('Phase', 'Kind', 'Time', 'Step', 'Object', 'Message') -Rows $rows
}

function Test-PraGlobalReportWanted {
    <# True for the run that ends the chain: an Apply of Convert, Recover or Finalize that hands nothing over to another server. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context)
    if (-not (Get-PraValue $Context 'AllowMutation' $false)) { return $false }
    if (-not (Test-PraOrdinalIn ([string](Get-PraValue $Context 'Action' '')) @('Convert', 'Recover', 'Finalize'))) { return $false }
    if ([string](Get-PraValue $Context 'HandOff' '')) { return $false }
    if ([bool](Get-PraValue $Context 'NoChangeMade' $false)) { return $false }
    return ($Context.Rows.Count -gt 0)
}

function Write-PraGlobalReport {
    <# Writes the global report of this run into the report folder: the HTML page and three CSV files (objects, journey lines, errors and warnings). Returns Html, Csv, EventsCsv and IssuesCsv (empty when a file could not be written: a warning says why). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context)
    $result = @{ Html = ''; Csv = ''; EventsCsv = ''; IssuesCsv = '' }
    try {
        $model = Get-PraGlobalModel -Context $Context
        Initialize-PraPrivateFolder -Path $Context.ReportFolder
        $stem = [string](Get-PraValue $Context '_PraArtifactStem' '')
        if (-not $stem) { $stem = Get-PraArtifactStem $Context }
        $html = Join-Path $Context.ReportFolder ($stem + '.global.html'); $csv = Join-Path $Context.ReportFolder ($stem + '.global.csv')
        $eventsCsv = Join-Path $Context.ReportFolder ($stem + '.global.events.csv'); $issuesCsv = Join-Path $Context.ReportFolder ($stem + '.global.issues.csv')
        $templates = ''
        $root = [string](Get-PraValue $Context 'Root' '')
        if ($root -and (Test-Path -LiteralPath (Join-Path $root 'templates\GlobalReport.template.html') -PathType Leaf)) { $templates = Join-Path $root 'templates' }
        $stream = [IO.File]::Open($html, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        $writer = New-Object IO.StreamWriter($stream, (New-Object Text.UTF8Encoding($true)), 65536)
        try { Write-PraGlobalReportHtml -Model $model -Writer $writer -TemplateFolder $templates -ObjectsCsvName ([IO.Path]::GetFileName($csv)) -EventsCsvName ([IO.Path]::GetFileName($eventsCsv)) -IssuesCsvName ([IO.Path]::GetFileName($issuesCsv)) } finally { $writer.Dispose() }
        $result.Html = $html
        Write-PraGlobalReportCsv -Model $model -Path $csv
        $result.Csv = $csv
        Write-PraGlobalEventsCsv -Model $model -Path $eventsCsv
        $result.EventsCsv = $eventsCsv
        Write-PraGlobalIssuesCsv -Model $model -Path $issuesCsv
        $result.IssuesCsv = $issuesCsv
        $Context['GlobalModel'] = $model
    }
    catch { Write-PraLog -Context $Context -Message ('The global report could not be written: {0}' -f $_.Exception.Message) -Level Warning }
    return $result
}
#endregion

#region 10. Run environment ------------------------------------------------------------------
# Read-only checks made at the start of a run, before anything is written: what runs (versions and paths), who can change the folders the run reads and
# writes, and what the run will use. They record and warn; the only refusal is Security.RequireProtectedFolders, which the operator turns on.

$script:PraControlPattern = New-Object Text.RegularExpressions.Regex('[\x00-\x08\x0A-\x1F\x7F-\x9F\u202A-\u202E\u2066-\u2069]', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
$script:PraControlEvaluator = [Text.RegularExpressions.MatchEvaluator]{ param($Match) '<0x{0:X2}>' -f [int][char]$Match.Value }

function ConvertTo-PraSafeText {
    <# Text for the console and the log: every control character (ESC, backspace, carriage return, line feed, bell, ...) except the tab, and the bidirectional overrides, is replaced by a visible <0xNN> placeholder. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    if (-not $script:PraControlPattern.IsMatch($Text)) { return $Text }
    return $script:PraControlPattern.Replace($Text, $script:PraControlEvaluator)
}

# The thresholds of the runtime warning, in one place. Update the numbers here when Microsoft publishes a new release.
#   Lines   per PowerShell line: FixedFrom = the first release that carries a published security fix, EndOfSupport = the date support ended ('' = supported)
$script:PraRuntimePolicy = @{
    Lines = @(
        @{ Line = '7.6'; FixedFrom = '7.6.8'; EndOfSupport = '' }
    )
}
$script:PraInstalledModules = $null

function Get-PraInstalledModule {
    <# The installed versions of the modules the run uses (not loaded). The scan is kept for the rest of the process; -Refresh scans again. #>
    [CmdletBinding()]
    param([switch]$Refresh)
    if ($Refresh -or $null -eq $script:PraInstalledModules) {
        # The folders of PSModulePath are read for the five names (one folder per module, one sub-folder per version) and each manifest is read as data: nothing is loaded, and the whole
        # module path is not scanned, which keeps the start of a run fast.
        $found = New-Object 'Collections.Generic.List[object]'
        foreach ($location in @([string]$env:PSModulePath -split ';' | Where-Object { $_ })) {
            foreach ($name in 'ActiveDirectory', 'ADSync', 'ExchangeOnlineManagement', 'Microsoft.Graph.Authentication', 'Microsoft.Graph.Users') {
                try {
                    $folder = Join-Path $location $name
                    if (-not [IO.Directory]::Exists($folder)) { continue }
                    $candidates = @($folder) + @([IO.Directory]::GetDirectories($folder))
                    foreach ($candidate in $candidates) {
                        $manifest = Join-Path $candidate ($name + '.psd1')
                        if (-not [IO.File]::Exists($manifest)) { continue }
                        try { $version = [version](Import-PowerShellDataFile -LiteralPath $manifest -ErrorAction Stop).ModuleVersion }
                        catch { $version = [version][regex]::Match([IO.File]::ReadAllText($manifest), '(?m)^\s*ModuleVersion\s*=\s*[''"]([0-9.]+)[''"]').Groups[1].Value }
                        $found.Add([pscustomobject]@{ Name = $name; Version = $version; ModuleBase = $candidate; Path = $manifest })
                    }
                }
                catch { $null = $_ }
            }
        }
        $script:PraInstalledModules = $found.ToArray()
    }
    return $script:PraInstalledModules
}

function Get-PraHighestModule {
    <# The module of that name with the highest version (or with exactly Version when it is given and installed) among the modules given; $null when there is none. #>
    [CmdletBinding()]
    param([object[]]$Module, [Parameter(Mandatory)][string]$Name, $Version)
    $best = $null
    foreach ($candidate in @($Module)) {
        if ($null -eq $candidate -or -not (Test-PraOrdinalIgnoreCaseEqual ([string]$candidate.Name) $Name)) { continue }
        if ($null -ne $Version -and ([version]$candidate.Version -eq [version]$Version)) { return $candidate }
        if ($null -eq $best -or [version]$candidate.Version -gt [version]$best.Version) { $best = $candidate }
    }
    return $best
}

function Get-PraRuntimeReport {
    <#
    .SYNOPSIS
        The versions and paths of PowerShell, ExchangeOnlineManagement and the two Microsoft Graph modules this run uses, and the warning for a patch level older than
        the first release with a published fix.
    .OUTPUTS
        PowerShell, Exo, GraphAuthentication, GraphUsers (Name, Version, Path), Lines (one text per item), Warnings (texts; never a refusal).
    #>
    [CmdletBinding()]
    param([version]$PowerShellVersion, [string]$PowerShellHome = $PSHOME, [object[]]$Available, [string]$MinExo = $script:PraMinExoVersion, [string]$MinGraph = $script:PraMinGraphVersion)
    if (-not $PSBoundParameters.ContainsKey('PowerShellVersion')) { $current = $PSVersionTable.PSVersion; $PowerShellVersion = [version]::new([int]$current.Major, [int]$current.Minor, [int]$current.Patch) }
    if (-not $PSBoundParameters.ContainsKey('Available')) { $Available = @(Get-PraInstalledModule) }
    $policy = $script:PraRuntimePolicy
    $graphVersion = $null
    try {
        $graphReport = Get-PraCloudModuleReport -MinExo $MinExo -MinGraph $MinGraph -Available $Available -Loaded @()
        if ($graphReport.Graph.Ok) { $graphVersion = [version]$graphReport.Graph.Version }
    }
    catch { $graphVersion = $null }
    $pick = { param([string]$Name, $Wanted) Get-PraHighestModule -Module $Available -Name $Name -Version $Wanted }
    $describe = {
        param([string]$Name, $Module)
        [pscustomobject]@{ Name = $Name; Version = $(if ($null -ne $Module) { ([version]$Module.Version).ToString() } else { '' }); Path = $(if ($null -ne $Module) { [string]$Module.ModuleBase } else { '' }) }
    }
    $exo = & $describe 'ExchangeOnlineManagement' (& $pick 'ExchangeOnlineManagement' $null)
    $authentication = & $describe 'Microsoft.Graph.Authentication' (& $pick 'Microsoft.Graph.Authentication' $graphVersion)
    $users = & $describe 'Microsoft.Graph.Users' (& $pick 'Microsoft.Graph.Users' $graphVersion)
    $powerShell = [pscustomobject]@{ Name = 'PowerShell'; Version = $PowerShellVersion.ToString(); Path = $PowerShellHome }
    $lines = @(foreach ($item in @($powerShell, $exo, $authentication, $users)) { if ($item.Version) { '{0} {1} ({2})' -f $item.Name, $item.Version, $item.Path } else { '{0}: not installed' -f $item.Name } })
    $warnings = New-Object 'Collections.Generic.List[string]'
    foreach ($entry in @($policy.Lines)) {
        $lineVersion = [version]($entry.Line + '.0')
        if ([int]$PowerShellVersion.Major -eq [int]$lineVersion.Major -and [int]$PowerShellVersion.Minor -eq [int]$lineVersion.Minor -and $PowerShellVersion -lt [version]$entry.FixedFrom) {
            $warnings.Add(('PowerShell {0} is older than {1}, the first {2} release with a published security fix. Update PowerShell (Microsoft Update, or the latest MSI from https://aka.ms/powershell).' -f $PowerShellVersion, $entry.FixedFrom, $entry.Line))
        }
    }
    return [pscustomobject]@{ PowerShell = $powerShell; Exo = $exo; GraphAuthentication = $authentication; GraphUsers = $users; Lines = [string[]]$lines; Warnings = [string[]]$warnings.ToArray() }
}

function Write-PraRuntimeReport {
    <# Writes the versions and paths in the log header, keeps them for the report footer, and raises the one runtime warning (console, log, report). Never stops the run. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [object[]]$Available)
    $parameters = @{}
    $minExo = [string](Get-PraValue (Get-PraValue (Get-PraValue $Context 'Config' @{}) 'Exo' @{}) 'MinModuleVersion' '')
    if ($minExo) { $parameters.MinExo = $minExo }
    if ($PSBoundParameters.ContainsKey('Available')) { $parameters.Available = $Available }
    $report = Get-PraRuntimeReport @parameters
    $Context['RuntimeLines'] = [string[]]$report.Lines
    Write-PraLog -Context $Context -Lines @($report.Lines | ForEach-Object { 'Runtime: ' + $_ }) -Level Detail
    if ($report.Warnings.Count) { Write-PraItem -Context $Context -Status Warn -Text ($report.Warnings -join ' ') }
    return $report
}

function Test-PraCertificateSignIn {
    <# True when this run signs in to Exchange Online with the certificate of the configuration (Cloud.AppId and Cloud.CertificateThumbprint): the Exchange Online part of the run (phase Both or Cloud, not a Finalize), or the retention check of a Recover in the AD phase (Retention.CheckBeforeRecover). #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([string]$Action, [string]$Phase, [Parameter(Mandatory)][System.Collections.IDictionary]$Config)
    $cloud = Get-PraValue $Config 'Cloud' @{}
    if (-not [string](Get-PraValue $cloud 'AppId' '') -or -not [string](Get-PraValue $cloud 'CertificateThumbprint' '')) { return $false }
    $phaseName = [string]$Phase
    if ((Test-PraOrdinalIn $phaseName @('Both', 'Cloud') -IgnoreCase) -and -not (Test-PraOrdinalIgnoreCaseEqual $Action 'Finalize')) { return $true }
    return ((Test-PraOrdinalIgnoreCaseEqual $Action 'Recover') -and -not (Test-PraOrdinalIgnoreCaseEqual $phaseName 'Cloud') -and [bool](Get-PraValue (Get-PraValue $Config 'Retention' @{}) 'CheckBeforeRecover' $false))
}

function Write-PraRunWarning {
    <# The warnings of how this run was started: -Verbose or -Debug (the transcript records the output of the Microsoft modules) and an unattended run as SYSTEM, which concerns only a run that signs in to Exchange Online with a certificate (-CertificateSignIn). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [bool]$DiagnosticOutput, [string]$AccountSid, [bool]$CertificateSignIn = $true)
    if (-not $PSBoundParameters.ContainsKey('AccountSid')) { $AccountSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
    if ($DiagnosticOutput) {
        Write-PraItem -Context $Context -Status Warn -Text '-Verbose or -Debug is on: the output of the Microsoft modules is recorded in the transcript and the log of this run. Do not share them without reading them first. Start the tool without -Verbose and -Debug to keep that output out.'
    }
    if ($CertificateSignIn -and (Test-PraOrdinalIgnoreCaseEqual $AccountSid 'S-1-5-18')) {
        Write-PraItem -Context $Context -Status Warn -Text 'This run is started as SYSTEM (an unattended run): the certificate sign-in reads the CurrentUser\My store of SYSTEM, not the store of an administrator, and the token cache is not the one of your own sessions. Prefer a dedicated account with the least rights for a scheduled run, and check it first with a Preview started as that account.'
    }
}

#region Windows events and recorded overrides
# One event per Apply and per safety override, in the Windows Application log, source PraRemoteMailbox. The numbers never change; the texts are English with fixed
# field names (Key=Value), hold identifiers and counts only (no name of a person, mailbox or object) and do not depend on the language of Windows.
#   4100 Apply started   4101 Apply ended (the result is in the text)   4102 Apply failed   4200 safety override used
$script:PraEventSource = 'PraRemoteMailbox'
$script:PraEventId = @{ ApplyStarted = 4100; ApplyCompleted = 4101; ApplyFailed = 4102; OverrideUsed = 4200 }

function Get-PraAccountSid {
    <# The SID of the account that runs the tool (never its name: the name depends on the language of Windows). #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    return [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
}

function Test-PraAdministrator {
    <# True when the account runs elevated as a member of the local Administrators group (SID S-1-5-32-544). #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
}

function Test-PraEventSource {
    <# True when the event source of the tool is registered in the Application log (a registry read: no log is searched, no right is needed). #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()
    try {
        $key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\EventLog\Application\' + $script:PraEventSource)
        if ($null -eq $key) { return $false }
        $key.Dispose()
        return $true
    }
    catch { return $false }
}

function Get-PraWindowsEventPlan {
    <# What a run does about Windows events: Off (Logging.WindowsEvents = Off), Write (the source exists), Register (it does not, and the account is an administrator), Warn (it does not and the account is not). #>
    [CmdletBinding()]
    [OutputType([string])]
    param([string]$Mode = 'Auto', [Parameter(Mandatory)][bool]$SourceExists, [Parameter(Mandatory)][bool]$Elevated)
    if (Test-PraOrdinalIgnoreCaseEqual $Mode 'Off') { return 'Off' }
    if ($SourceExists) { return 'Write' }
    if ($Elevated) { return 'Register' }
    return 'Warn'
}

function Initialize-PraWindowsEvent {
    <#
    .SYNOPSIS
        Decides once per Apply whether Windows events are written (WindowsEventState: Ready, Off, Unavailable or None for a run that changes nothing).
    .DESCRIPTION
        The source is registered only by an administrator. Without the source and without those rights there is one warning and the run goes on. Nothing here stops a run.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [Nullable[bool]]$SourceExists, [Nullable[bool]]$Elevated)
    $Context['WindowsEventState'] = 'None'
    if (-not [bool](Get-PraValue $Context 'AllowMutation' $false)) { return }
    $mode = [string](Get-PraValue (Get-PraValue (Get-PraValue $Context 'Config' @{}) 'Logging' @{}) 'WindowsEvents' 'Auto')
    $exists = if ($null -ne $SourceExists) { [bool]$SourceExists } else { Test-PraEventSource }
    $admin = if ($null -ne $Elevated) { [bool]$Elevated } else { Test-PraAdministrator }
    $plan = Get-PraWindowsEventPlan -Mode $mode -SourceExists $exists -Elevated $admin
    if (Test-PraOrdinalEqual $plan 'Off') { $Context['WindowsEventState'] = 'Off' }
    elseif (Test-PraOrdinalEqual $plan 'Write') { $Context['WindowsEventState'] = 'Ready' }
    elseif (Test-PraOrdinalEqual $plan 'Register') {
        try {
            [Diagnostics.EventLog]::CreateEventSource($script:PraEventSource, 'Application')
            $Context['WindowsEventState'] = 'Ready'
            Write-PraLog -Context $Context -Level Detail -Message ('Windows event source {0} registered in the Application log.' -f $script:PraEventSource)
        }
        catch {
            $Context['WindowsEventState'] = 'Unavailable'
            Write-PraItem -Context $Context -Status Warn -Text ('The Windows event source {0} cannot be registered ({1}): no Windows event is written in this run, which goes on. Register it once from a window opened as administrator: [System.Diagnostics.EventLog]::CreateEventSource(''{0}'', ''Application''). Logging.WindowsEvents = Off turns the events and this warning off.' -f $script:PraEventSource, $_.Exception.GetType().Name)
        }
    }
    else {
        $Context['WindowsEventState'] = 'Unavailable'
        Write-PraItem -Context $Context -Status Warn -Text ('No Windows event is written in this run: the event source {0} is not registered and this window is not opened as administrator. The run goes on. Register the source once from a window opened as administrator: [System.Diagnostics.EventLog]::CreateEventSource(''{0}'', ''Application''). Logging.WindowsEvents = Off turns the events and this warning off.' -f $script:PraEventSource)
    }
    Send-PraOverrideEvent -Context $Context
}

function Write-PraWindowsEvent {
    <# Writes one event when the run has them (WindowsEventState Ready). A failure is one Detail line of the log and nothing else: it never changes the result, the exit code or the issues. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)][int]$Id, [ValidateSet('Information', 'Warning', 'Error')][string]$Type = 'Information', [Parameter(Mandatory)][string]$Message)
    if (-not (Test-PraOrdinalEqual ([string](Get-PraValue $Context 'WindowsEventState' '')) 'Ready')) { return }
    $text = (@($Message -split "`n" | ForEach-Object { ConvertTo-PraSafeText $_ }) -join "`n")
    if ($text.Length -gt 8000) { $text = $text.Substring(0, 8000) }
    try {
        $sink = Get-PraValue $Context 'WindowsEventSink' $null
        if ($sink -is [scriptblock]) { & $sink $Id $Type $text; return }
        [Diagnostics.EventLog]::WriteEntry($script:PraEventSource, $text, [Diagnostics.EventLogEntryType]$Type, $Id)
    }
    catch {
        try { Write-PraLog -Context $Context -Level Detail -Message ('Windows event {0} not written ({1}).' -f $Id, $_.Exception.GetType().Name) } catch { $null = $_ }
    }
}

function Format-PraEventText {
    <# The text of an event: the headline and fixed Key=Value fields, one per line. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)][string]$Headline, [System.Collections.Specialized.OrderedDictionary]$Field)
    $invariant = [Globalization.CultureInfo]::InvariantCulture
    $lines = New-Object 'Collections.Generic.List[string]'
    $lines.Add($Headline)
    $lines.Add('Run=' + [string](Get-PraValue $Context 'RunId' ''))
    $lines.Add('Action=' + [string](Get-PraValue $Context 'Action' ''))
    $lines.Add('Phase=' + [string](Get-PraValue $Context 'Phase' ''))
    $eventBatch = [string](Get-PraValue $Context 'BatchId' '')
    if (-not $eventBatch) { $eventBatch = [string](Get-PraValue $Context 'CreatedBatchId' '') }
    if (-not $eventBatch) { $eventBatch = [string](Get-PraValue (Get-PraValue (Get-PraValue $Context 'Source' $null) 'Data' $null) 'BatchId' ''); if ($eventBatch.Length -gt 8) { $eventBatch = $eventBatch.Substring(0, 8) } }
    $lines.Add('Batch=' + $eventBatch)
    $lines.Add('Account=' + (Get-PraAccountSid))
    $lines.Add('Version=' + [string](Get-PraValue $Context 'Version' ''))
    if ($null -ne $Field) { foreach ($key in $Field.Keys) { $lines.Add(('{0}={1}' -f $key, ([string]([Convert]::ToString($Field[$key], $invariant))))) } }
    return ($lines -join "`n")
}

function Write-PraApplyStarted {
    <# The start of an Apply (after its confirmation, or when none is asked): event 4100, once per run. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context)
    if (-not [bool](Get-PraValue $Context 'AllowMutation' $false) -or [bool](Get-PraValue $Context 'ApplyEventStarted' $false)) { return }
    $Context['ApplyEventStarted'] = $true
    Write-PraLog -Context $Context -Level Detail -Message 'Apply started.'
    Write-PraWindowsEvent -Context $Context -Id $script:PraEventId.ApplyStarted -Message (Format-PraEventText -Context $Context -Headline 'PraRemoteMailbox Apply started.' -Field ([ordered]@{ Overrides = @(Get-PraList $Context 'OverrideList').Count }))
    Send-PraOverrideEvent -Context $Context
}

function Write-PraApplyEnded {
    <# The end of an Apply that started: event 4101 (ended, with the result and the counts) or 4102 (failed, with the source of the first error), after the log and the journal lines. Without a result, the Apply is reported as failed (event 4102), unless its end was already written. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, $Result = $null)
    if (-not [bool](Get-PraValue $Context 'ApplyEventStarted' $false)) { return }
    if ($null -eq $Result) {
        if ([bool](Get-PraValue $Context 'ApplyEventEnded' $false)) { return }
        $found = @(Get-PraList $Context 'Issues')
        $Result = [pscustomobject]@{ Status = 'Failed'; ExitCode = 1; SuccessCount = 0; ErrorCount = $found.Count; PendingCount = 0; SkippedCount = 0; WarningCount = [int](Get-PraValue $Context 'Warnings' 0); Issues = $found }
    }
    $Context['ApplyEventEnded'] = $true
    $fields = [ordered]@{ Status = [string]$Result.Status; ExitCode = [int]$Result.ExitCode; Success = [int]$Result.SuccessCount; Error = [int]$Result.ErrorCount; Pending = [int]$Result.PendingCount; Skipped = [int]$Result.SkippedCount; Warnings = [int]$Result.WarningCount; Overrides = @(Get-PraList $Context 'OverrideList').Count }
    if ([int]$Result.ExitCode -eq 1) {
        $first = @($Result.Issues) | Select-Object -First 1
        $fields['FirstErrorSource'] = if ($null -ne $first) { [string](Get-PraValue $first 'Source' '') } else { '' }
        $fields['Issues'] = @($Result.Issues).Count
        Write-PraWindowsEvent -Context $Context -Id $script:PraEventId.ApplyFailed -Type Error -Message (Format-PraEventText -Context $Context -Headline 'PraRemoteMailbox Apply failed.' -Field $fields)
    }
    else { Write-PraWindowsEvent -Context $Context -Id $script:PraEventId.ApplyCompleted -Message (Format-PraEventText -Context $Context -Headline 'PraRemoteMailbox Apply ended.' -Field $fields) }
}

function Send-PraOverrideEvent {
    <# Writes the event 4200 of each recorded override that has none yet (once per override and per run), once the Apply has started: an Apply that is not confirmed writes none. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context)
    if (-not (Test-PraOrdinalEqual ([string](Get-PraValue $Context 'WindowsEventState' '')) 'Ready')) { return }
    if (-not [bool](Get-PraValue $Context 'ApplyEventStarted' $false)) { return }
    foreach ($entry in @(Get-PraList $Context 'OverrideList')) {
        if ($entry.Sent) { continue }
        $entry.Sent = $true
        Write-PraWindowsEvent -Context $Context -Id $script:PraEventId.OverrideUsed -Type Warning -Message (Format-PraEventText -Context $Context -Headline 'PraRemoteMailbox safety override used.' -Field ([ordered]@{ Override = $entry.Id; Count = $entry.Count; Origin = $entry.Origin }))
    }
}

function Add-PraOverride {
    <#
    .SYNOPSIS
        Records one safety override of this run: its text in the run settings changed (log, summary, report, phase data), its identifier, origin and object count for the
        events, one Detail line in the log. The Windows event follows as soon as the run has events. Nothing here stops a run.
    .PARAMETER Id
        A fixed identifier (AcceptRetentionRisk, IgnoreProof, Force, IdentityCheckOff, RetentionCheckOff, ...): the same identifier is recorded once per run.
    .PARAMETER Origin
        Where the override came from: command line, console or file (the configuration file).
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions','',Justification='Records an override in memory and in the log; nothing of the system is changed.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)][string]$Id, [Parameter(Mandatory)][string]$Text, [int]$Count = 0, [ValidateSet('command line', 'console', 'file')][string]$Origin = 'command line')
    $texts = @(Get-PraList $Context 'ConfigOverrides')
    if (-not (Test-PraOrdinalIn $Text ([string[]]$texts))) { $Context['ConfigOverrides'] = @($texts) + $Text }
    $list = New-Object 'Collections.Generic.List[object]'
    foreach ($entry in @(Get-PraList $Context 'OverrideList')) { $list.Add($entry) }
    foreach ($entry in $list) { if (Test-PraOrdinalIgnoreCaseEqual ([string]$entry.Id) $Id) { return } }
    $list.Add([pscustomobject]@{ Id = $Id; Origin = $Origin; Count = $Count; Sent = $false })
    $Context['OverrideList'] = $list.ToArray()
    try { Write-PraLog -Context $Context -Level Detail -Message ('OVERRIDE | {0} | {1} | {2}' -f $Id, $Origin, $Text) } catch { $null = $_ }
    Send-PraOverrideEvent -Context $Context
}
#endregion

function Get-PraConfigurationShapeWarning {
    <# What looks wrong in a configuration value that older versions accepted (thumbprint, tenant id, organization). Warnings only: the value is never rejected. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Config)
    $show = { param([string]$Text) $safe = ConvertTo-PraSafeText $Text; if ($safe.Length -gt 80) { $safe.Substring(0, 80) + '...' } else { $safe } }
    $cloud = $Config.Cloud
    $thumbprint = [string]$cloud.CertificateThumbprint
    if ($thumbprint -and $thumbprint -notmatch '^(?:[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})\z') {
        'Cloud.CertificateThumbprint does not look like a certificate thumbprint (40 hexadecimal characters, no space and no hidden character; the value is {0} characters long). Copy it again: Get-ChildItem Cert:\CurrentUser\My | Format-Table Thumbprint, Subject.' -f $thumbprint.Length
    }
    $organization = [string]$cloud.Organization
    if ($organization -and $organization -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}\z') { 'Cloud.Organization ({0}) does not look like the domain of the tenant (for example contoso.onmicrosoft.com).' -f (& $show $organization) }
    $tenant = [string]$cloud.TenantId
    $guid = [guid]::Empty
    if ($tenant -and -not [guid]::TryParse($tenant, [ref]$guid)) { 'Cloud.TenantId ({0}) is not a GUID: copy the Tenant ID from the Microsoft Entra admin center.' -f (& $show $tenant) }

}

#region Folder exposure
# Who can change what the run reads and writes. Only Allow entries that carry a write right (the access mask, never the name of a right) are compared with a fixed trusted set of
# SIDs: SYSTEM, Administrators, TrustedInstaller, Creator Owner, the account that runs the tool, Domain Admins and Enterprise Admins (RID 512 and 519) and the SIDs of
# Security.AcceptedWriterSids. Every other SID is reported by its SID; the name next to it is for display only and is never compared. Nothing is modified.
$script:PraWriteRightsMask = [int64](0x2 -bor 0x4 -bor 0x10 -bor 0x40 -bor 0x100 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x40000000 -bor 0x10000000)
$script:PraReadRightsMask = [int64]1 -bor [int64]2147483648
$script:PraTrustedSid = @('S-1-5-18', 'S-1-5-32-544', 'S-1-3-0', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464')

function Test-PraTrustedWriterSid {
    <# True for a SID of the fixed trusted set, the account that runs the tool, or an accepted SID. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string]$Sid, [string]$CurrentSid = '', [string[]]$Accepted = @())
    if (Test-PraOrdinalIn $Sid $script:PraTrustedSid -IgnoreCase) { return $true }
    if ($CurrentSid -and (Test-PraOrdinalIgnoreCaseEqual $Sid $CurrentSid)) { return $true }
    if ($Sid -match '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-(512|519)\z') { return $true }
    return (Test-PraOrdinalIn $Sid $Accepted -IgnoreCase)
}

function Get-PraSidDisplayName {
    <# A name to show next to a SID (display only): a fixed English label for the common groups, else what the local computer knows; a domain SID is never looked up (no network wait). #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Sid)
    $known = @{ 'S-1-1-0' = 'Everyone'; 'S-1-5-11' = 'Authenticated Users'; 'S-1-5-32-545' = 'Users'; 'S-1-5-32-546' = 'Guests'; 'S-1-5-32-547' = 'Power Users'; 'S-1-5-32-548' = 'Account Operators'
        'S-1-5-32-549' = 'Server Operators'; 'S-1-5-32-550' = 'Print Operators'; 'S-1-5-32-551' = 'Backup Operators'; 'S-1-5-4' = 'Interactive'; 'S-1-5-2' = 'Network'; 'S-1-5-19' = 'Local Service'; 'S-1-5-20' = 'Network Service' }
    if ($known.ContainsKey($Sid)) { return $known[$Sid] }
    if ($Sid -match '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-(513|514|515)\z') { return @{ '513' = 'Domain Users'; '514' = 'Domain Guests'; '515' = 'Domain Computers' }[$Matches[1]] }
    if ($Sid -match '^S-1-5-21-') { return '' }
    try { return [string]([Security.Principal.SecurityIdentifier]::new($Sid)).Translate([Security.Principal.NTAccount]).Value } catch { return '' }
}

function Get-PraFolderAccessRule {
    <# The entries of the ACL of a folder or file as plain objects (Sid, Allow, Rights, Inherited, InheritOnly). Reads only; throws when the ACL cannot be read. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $security = if ([IO.Directory]::Exists($Path)) { [IO.FileSystemAclExtensions]::GetAccessControl([IO.DirectoryInfo]::new($Path)) } else { [IO.FileSystemAclExtensions]::GetAccessControl([IO.FileInfo]::new($Path)) }
    foreach ($rule in $security.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])) {
        [pscustomobject]@{ Sid = [string]$rule.IdentityReference.Value; Allow = ([int]$rule.AccessControlType -eq 0); Rights = ([int64][int]$rule.FileSystemRights -band 0xFFFFFFFFL)
            Inherited = [bool]$rule.IsInherited; InheritOnly = (([int]$rule.PropagationFlags -band 2) -ne 0) }
    }
}

function Get-PraFolderOwner {
    <# The SID of the owner of a folder or file ('' when it cannot be read). The owner can always change the permissions, whatever the entries say. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    try {
        $security = if ([IO.Directory]::Exists($Path)) { [IO.FileSystemAclExtensions]::GetAccessControl([IO.DirectoryInfo]::new($Path)) } else { [IO.FileSystemAclExtensions]::GetAccessControl([IO.FileInfo]::new($Path)) }
        $owner = $security.GetOwner([Security.Principal.SecurityIdentifier])
        if ($null -ne $owner) { return [string]$owner.Value }
    }
    catch { $null = $_ }
    return ''
}

function Get-PraPathExposure {
    <#
    .SYNOPSIS
        One path: the SIDs outside the trusted set that hold a write right (Write: Sid, Inherited, Owner) and a read right (Read).
    .DESCRIPTION
        The entries are read in the order of the ACL. A Deny entry takes rights off an Allow entry of the same SID only when it comes first, which is what Windows does: an explicit Deny
        always precedes the explicit Allow entries, and an inherited Deny only the inherited Allow entries of the same level or of a farther one. The owner of the path can always change its
        permissions: a owner outside the trusted set is reported too, unless an OWNER RIGHTS entry (S-1-3-4) limits what the owner has.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [string]$CurrentSid = '', [string[]]$Accepted = @(), [scriptblock]$ReadAcl, [scriptblock]$ReadOwner)
    $rules = if ($ReadAcl) { @(& $ReadAcl $Path) } else { @(Get-PraFolderAccessRule -Path $Path) }
    $allowed = New-Object 'Collections.Generic.Dictionary[string,long]' ([StringComparer]::OrdinalIgnoreCase)
    $denied = New-Object 'Collections.Generic.Dictionary[string,long]' ([StringComparer]::OrdinalIgnoreCase)
    $inheritedWrite = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $ownerLimited = $false
    foreach ($rule in $rules) {
        $sid = [string]$rule.Sid
        if (Test-PraOrdinalIgnoreCaseEqual $sid 'S-1-3-4') { $ownerLimited = $true }
        if ($rule.InheritOnly) { continue }
        $before = [long]0
        if (-not $rule.Allow) { [void]$denied.TryGetValue($sid, [ref]$before); $denied[$sid] = $before -bor [long]$rule.Rights; continue }
        $taken = [long]0; [void]$denied.TryGetValue($sid, [ref]$taken)
        $effective = [long]$rule.Rights -band (-bnot $taken)
        [void]$allowed.TryGetValue($sid, [ref]$before)
        $allowed[$sid] = $before -bor $effective
        if ($rule.Inherited -and (($effective -band $script:PraWriteRightsMask) -ne 0)) { [void]$inheritedWrite.Add($sid) }
    }
    $write = New-Object 'Collections.Generic.List[object]'; $read = New-Object 'Collections.Generic.List[string]'
    foreach ($sid in @($allowed.Keys)) {
        if (Test-PraTrustedWriterSid -Sid $sid -CurrentSid $CurrentSid -Accepted $Accepted) { continue }
        if (($allowed[$sid] -band $script:PraWriteRightsMask) -ne 0) { $write.Add([pscustomobject]@{ Sid = $sid; Inherited = $inheritedWrite.Contains($sid); Owner = $false }) }
        elseif (($allowed[$sid] -band $script:PraReadRightsMask) -ne 0) { $read.Add($sid) }
    }
    $ownerSid = if ($ReadOwner) { [string](& $ReadOwner $Path) } else { Get-PraFolderOwner -Path $Path }
    if ($ownerSid -and -not $ownerLimited -and -not (Test-PraTrustedWriterSid -Sid $ownerSid -CurrentSid $CurrentSid -Accepted $Accepted)) {
        $known = @($write | Where-Object { Test-PraOrdinalIgnoreCaseEqual $_.Sid $ownerSid })
        if ($known.Count) { $known[0].Owner = $true } else { $write.Add([pscustomobject]@{ Sid = $ownerSid; Inherited = $false; Owner = $true }) }
    }
    return [pscustomobject]@{ Write = [object[]]$write.ToArray(); Read = [string[]]$read.ToArray() }
}

function Get-PraExposureFix {
    <# The icacls commands that remove the grants of the SIDs from a path, and give the path to Administrators when its owner is one of them, written with *SID (they work on any language of Windows). An inherited grant is first copied to the path itself. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string[]]$Sid, [bool]$Inherited, [string[]]$OwnerSid = @())
    # A trailing backslash (a drive root) is doubled inside the quotes: \" would otherwise close nothing.
    $quoted = '"' + $Path + $(if ($Path.EndsWith('\', [StringComparison]::Ordinal)) { '\' } else { '' }) + '"'
    $steps = New-Object 'Collections.Generic.List[string]'
    if ($Inherited) { $steps.Add('icacls ' + $quoted + ' /inheritance:d') }
    foreach ($item in $Sid) { $steps.Add('icacls ' + $quoted + ' /remove:g *' + $item) }
    if (@($OwnerSid).Count) { $steps.Add('icacls ' + $quoted + ' /setowner *S-1-5-32-544') }
    return ($steps -join ' && ')
}
function Get-PraExposureTarget {
    <# The locations the exposure check looks at: Role (plain words), Path and Class (Package, Data, Module). Only what exists is listed, once. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][hashtable]$Config, [object[]]$Available, [string]$PowerShellHome = $PSHOME, [string[]]$BaseFile = @())
    $targets = New-Object 'Collections.Generic.List[object]'
    $seen = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $add = {
        param([string]$Role, [string]$Path, [string]$Class)
        if (-not $Path) { return }
        try { $full = [IO.Path]::GetFullPath($Path) } catch { return }
        if ($full.Length -gt 3) { $full = $full.TrimEnd('\') }
        if (-not ([IO.Directory]::Exists($full) -or [IO.File]::Exists($full))) { return }
        if ($seen.Add($full)) { $targets.Add([pscustomobject]@{ Role = $Role; Path = $full; Class = $Class }) }
    }
    & $add 'package folder' $Root 'Package'
    & $add 'module folder' (Join-Path $Root 'module') 'Package'
    & $add 'config folder' (Join-Path $Root 'config') 'Package'
    & $add 'entry script' (Join-Path $Root 'Invoke-PraRemoteMailbox.ps1') 'Package'
    $backup = [string](Get-PraValue (Get-PraValue $Config 'Storage' @{}) 'BackupFolder' '')
    & $add 'backup folder' $backup 'Data'
    if ($backup) {
        & $add 'Inbox folder' (Join-Path $backup 'Inbox') 'Data'
        & $add 'Outbox folder' (Join-Path $backup 'Outbox') 'Data'
        if ([IO.Directory]::Exists($backup)) {
            # The 50 newest Finalize folders (by the time they were last written).
            try {
                $finalizeFolders = New-Object 'Collections.Generic.List[IO.DirectoryInfo]'
                foreach ($finalize in [IO.DirectoryInfo]::new($backup).GetDirectories('Finalize-*')) { $finalizeFolders.Add($finalize) }
                $finalizeFolders.Sort([Comparison[IO.DirectoryInfo]]{ param($a, $b) [datetime]::Compare($b.LastWriteTimeUtc, $a.LastWriteTimeUtc) })
                for ($i = 0; $i -lt [Math]::Min(50, $finalizeFolders.Count); $i++) { & $add 'Finalize folder' $finalizeFolders[$i].FullName 'Data' }
            }
            catch { $null = $_ }
        }
    }
    & $add 'log folder' ([string](Get-PraValue (Get-PraValue $Config 'Logging' @{}) 'Folder' '')) 'Data'
    & $add 'report folder' ([string](Get-PraValue (Get-PraValue $Config 'Report' @{}) 'Folder' '')) 'Data'
    & $add 'configuration file' ([string](Get-PraValue $Config '_Path' '')) 'Package'
    foreach ($base in @($BaseFile)) { & $add 'base configuration file' ([string]$base) 'Package' }
    $scope = Get-PraValue $Config 'Scope' @{}
    if ((Test-PraOrdinalIgnoreCaseEqual (Get-PraValue $scope 'Mode' '') 'Csv')) { & $add 'target list (CSV)' ([string](Get-PraValue $scope 'CsvPath' '')) 'Package' }
    $shared = Get-PraValue $Config 'SharedMailbox' @{}
    if ((Test-PraOrdinalIgnoreCaseEqual (Get-PraValue $shared 'PermissionSource' '') 'Csv')) { & $add 'permission list (CSV)' ([string](Get-PraValue $shared 'CsvPath' '')) 'Package' }
    if (-not $PSBoundParameters.ContainsKey('Available')) { $Available = @(Get-PraInstalledModule) }
    foreach ($name in 'ActiveDirectory', 'ADSync', 'ExchangeOnlineManagement', 'Microsoft.Graph.Authentication', 'Microsoft.Graph.Users') {
        $best = Get-PraHighestModule -Module $Available -Name $name
        if ($null -ne $best) { & $add ('PowerShell module ' + $name) ([string]$best.ModuleBase) 'Module' }
    }
    & $add 'PowerShell folder' $PowerShellHome 'Module'
    return [object[]]$targets.ToArray()
}

function Get-PraFolderExposure {
    <#
    .SYNOPSIS
        Who can change (and, for the data folders, read) the folders and files of the run. Reads ACLs only.
    .PARAMETER Root
        The package folder.
    .PARAMETER Config
        The configuration as Import-PraConfiguration returns it (Security.AcceptedWriterSids silences the SIDs the operator chose).
    .PARAMETER ReadAcl
        Replaces the ACL reader (tests): a script block that takes a path and returns objects with Sid, Allow, Rights, Inherited and InheritOnly.
    .OUTPUTS
        Findings (Role, Path, Class, Kind Write or Read, Sids, Names, Inherited, Fix), NotAssessed (network shares), Checked, Blocking (the findings of the package and data folders).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][hashtable]$Config, [object[]]$Available, [string]$CurrentSid, [scriptblock]$ReadAcl, [scriptblock]$ReadOwner, [string]$PowerShellHome = $PSHOME, [string[]]$BaseFile = @())
    if (-not $PSBoundParameters.ContainsKey('CurrentSid')) { $CurrentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
    $accepted = [string[]]@(Get-PraList (Get-PraValue $Config 'Security' @{}) 'AcceptedWriterSids')
    $targetParameters = @{ Root = $Root; Config = $Config; PowerShellHome = $PowerShellHome; BaseFile = $BaseFile }
    if ($PSBoundParameters.ContainsKey('Available')) { $targetParameters.Available = $Available }
    $findings = New-Object 'Collections.Generic.List[object]'; $notAssessed = New-Object 'Collections.Generic.List[string]'; $checked = 0
    foreach ($target in @(Get-PraExposureTarget @targetParameters)) {
        if ($target.Path.StartsWith('\\', [StringComparison]::Ordinal) -and $target.Path -notmatch '^\\\\[?.]\\') { $notAssessed.Add(('{0} {1}: share ACL not assessable from here' -f $target.Role, $target.Path)); continue }
        try { $exposure = Get-PraPathExposure -Path $target.Path -CurrentSid $CurrentSid -Accepted $accepted -ReadAcl $ReadAcl -ReadOwner $ReadOwner }
        catch { $notAssessed.Add(('{0} {1}: the ACL cannot be read' -f $target.Role, $target.Path)); continue }
        $checked++
        if ($exposure.Write.Count) {
            $sids = [string[]]@($exposure.Write | ForEach-Object { $_.Sid })
            $inherited = [bool]@($exposure.Write | Where-Object { $_.Inherited }).Count
            $owners = [string[]]@($exposure.Write | Where-Object { $_.Owner } | ForEach-Object { $_.Sid })
            $findings.Add([pscustomobject]@{ Role = $target.Role; Path = $target.Path; Class = $target.Class; Kind = 'Write'; Sids = $sids
                Names = [string[]]@($sids | ForEach-Object { Get-PraSidDisplayName $_ }); Inherited = $inherited; Fix = (Get-PraExposureFix -Path $target.Path -Sid $sids -Inherited $inherited -OwnerSid $owners) })
        }
        if ($exposure.Read.Count -and (Test-PraOrdinalIgnoreCaseEqual $target.Class 'Data')) {
            $sids = [string[]]$exposure.Read
            $findings.Add([pscustomobject]@{ Role = $target.Role; Path = $target.Path; Class = $target.Class; Kind = 'Read'; Sids = $sids
                Names = [string[]]@($sids | ForEach-Object { Get-PraSidDisplayName $_ }); Inherited = $true; Fix = (Get-PraExposureFix -Path $target.Path -Sid $sids -Inherited $true) })
        }
    }
    $blocking = @($findings | Where-Object { (Test-PraOrdinalIn $_.Class @('Package', 'Data') -IgnoreCase) })
    return [pscustomobject]@{ Findings = [object[]]$findings.ToArray(); NotAssessed = [string[]]$notAssessed.ToArray(); Checked = $checked; Blocking = [object[]]$blocking }
}

function Format-PraExposureFinding {
    <# One finding in words: the role, the path and the SIDs (with a display name). #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)]$Finding)
    $who = @(for ($i = 0; $i -lt $Finding.Sids.Count; $i++) { '*' + $Finding.Sids[$i] + $(if ($Finding.Names[$i]) { ' (' + $Finding.Names[$i] + ')' } else { '' }) }) -join ', '
    return ('{0} {1}: {2}' -f $Finding.Role, $Finding.Path, $who)
}

function Write-PraFolderExposure {
    <# Records the exposure in the log (every finding with its fix) and raises one warning with the first fix; a network share is reported once. Changes nothing and never changes the exit code. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)]$Result)
    $Context['FolderExposure'] = $Result
    foreach ($finding in @($Result.Findings)) {
        Write-PraLog -Context $Context -Level Detail -Message ('FOLDER EXPOSURE | {0} by {1} | fix: {2}' -f $(if (Test-PraOrdinalEqual $finding.Kind 'Write') { 'changeable' } else { 'readable' }), (Format-PraExposureFinding $finding), $finding.Fix)
    }
    foreach ($note in @($Result.NotAssessed)) { Write-PraLog -Context $Context -Level Detail -Message ('FOLDER EXPOSURE | ' + $note) }
    $write = @($Result.Findings | Where-Object { Test-PraOrdinalEqual $_.Kind 'Write' })
    $read = @($Result.Findings | Where-Object { Test-PraOrdinalEqual $_.Kind 'Read' })
    if ($write.Count -or $read.Count) {
        $parts = New-Object 'Collections.Generic.List[string]'
        $list = { param($Items) $shown = @($Items | Select-Object -First 3 | ForEach-Object { Format-PraExposureFinding $_ }) -join '; '; if (@($Items).Count -gt 3) { $shown += ('; and {0} more' -f (@($Items).Count - 3)) }; $shown }
        if ($write.Count) { $parts.Add(('{0} location(s) can be changed by accounts other than SYSTEM, Administrators and the account that runs the tool, so what the tool reads or writes can be altered: {1}.' -f $write.Count, (& $list $write))) }
        if ($read.Count) { $parts.Add(('{0} data folder(s) hold backups, logs or reports that other accounts can read: {1}.' -f $read.Count, (& $list $read))) }
        $first = @(@($write) + @($read))[0]
        $parts.Add(('To remove these rights, for example: {0}. Every location and its command is in the log; no right was changed. If one of these SIDs is another administrator that you trust, list it in Security.AcceptedWriterSids (a name that the system gave as owner or as creator of the folder shows as an explicit entry). This warning never stops a run unless Security.RequireProtectedFolders is on.' -f $first.Fix))
        Write-PraItem -Context $Context -Status Warn -Text ('Folder permissions: ' + ($parts -join ' '))
    }
    if (@($Result.NotAssessed).Count) {
        Write-PraItem -Context $Context -Status Info -Text ('Folder permissions: {0} location(s) are not assessed from here (a network share, or an ACL that cannot be read): check the share and NTFS permissions yourself. See the log.' -f @($Result.NotAssessed).Count)
    }
}

function Format-PraExposureRefusal {
    <# The message of an Apply that Security.RequireProtectedFolders stops: the findings of the package and data folders and the command that removes the rights. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)]$Result)
    $blocking = @($Result.Blocking)
    $shown = @($blocking | Select-Object -First 3 | ForEach-Object { Format-PraExposureFinding $_ }) -join '; '
    if ($blocking.Count -gt 3) { $shown += ('; and {0} more' -f ($blocking.Count - 3)) }
    return ('Security.RequireProtectedFolders is on and {0} location(s) are not protected: {1}. Nothing was written. Remove the rights, for example: {2}. Then start the Apply again (the Preview shows the same check). A SID that you trust, such as another administrator, goes into Security.AcceptedWriterSids. The folders of PowerShell and of the modules are only warned about.' -f $blocking.Count, $shown, $blocking[0].Fix)
}

function Initialize-PraInboxFolder {
    <# Creates Backups\Inbox with the private ACL of the backups when it does not exist. An existing folder is left as it is (the exposure check reports it). A failure is a warning and never stops the run. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][hashtable]$Context)
    $inbox = Join-Path ([string]$Context.BackupFolder) 'Inbox'
    if (Test-Path -LiteralPath $inbox) { return $false }
    try {
        Initialize-PraPrivateFolder -Path ([string]$Context.BackupFolder)
        Initialize-PraPrivateFolder -Path $inbox
        Write-PraLog -Context $Context -Level Detail -Message ('Inbox folder created with the private ACL of the backups: ' + $inbox)
        return $true
    }
    catch {
        Write-PraItem -Context $Context -Status Warn -Text ('The folder {0} cannot be created ({1}). Create it yourself and keep it private (administrators and the account that runs the tool): the transfer packages and retention proofs of the other server are copied there.' -f $inbox, $_.Exception.Message)
        return $false
    }
}
#endregion

#region What this run will use
function Get-PraRunSetting {
    <#
    .SYNOPSIS
        The configuration values that steer a privileged action, with the source of each (the configuration file, the command line or the console).
    .PARAMETER Source
        Dotted setting name (Scope.Mode, Cloud.AppId, ...) to its source; a setting that is not in the table comes from the configuration file.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Config, [hashtable]$Source = @{}, [string]$ConfigPath = '', [string]$BaseConfigPath = '')
    $from = { param([string[]]$Key) foreach ($name in $Key) { if ($Source.ContainsKey($name)) { return [string]$Source[$name] } }; 'configuration file' }
    $text = { param($Value, [string]$Empty = '(none)') $line = ConvertTo-PraSafeText ([string]$Value); if (-not $line) { $line = $Empty }; if ($line.Length -gt 240) { $line = $line.Substring(0, 240) + '...' }; $line }
    $onOff = { param($Value) if ([bool]$Value) { 'on' } else { 'off' } }
    $rows = New-Object 'Collections.Generic.List[object]'
    $add = { param([string]$Name, [string]$Value, [string]$Origin) $rows.Add([pscustomobject]@{ Name = $Name; Value = $Value; Source = $Origin }) }
    $scope = $Config.Scope; $shared = $Config.SharedMailbox; $cloud = $Config.Cloud; $retention = $Config.Retention; $sync = $Config.EntraConnect
    $file = if ($ConfigPath) { $ConfigPath } else { [string](Get-PraValue $Config '_Path' '') }
    & $add 'Configuration file' (& $text $file) $(if ($Source.ContainsKey('ConfigPath')) { [string]$Source['ConfigPath'] } else { 'default location' })
    if ($BaseConfigPath) { & $add 'Base configuration file' (& $text $BaseConfigPath) 'command line' }
    & $add 'Environment' (& $text $Config.Environment) (& $from 'Environment')
    & $add 'Domain controller' (& $text $Config.DomainController 'discovered at start') (& $from 'DomainController')
    $scopeText = if (Test-PraOrdinalIgnoreCaseEqual $scope.Mode 'OU') { 'OU ' + $scope.SearchBase } elseif (Test-PraOrdinalIgnoreCaseEqual $scope.Mode 'Group') { 'members of ' + $scope.GroupDN } elseif (Test-PraOrdinalIgnoreCaseEqual $scope.Mode 'Csv') { 'CSV ' + $scope.CsvPath } else { 'every mailbox' + $(if ($scope.SearchBase) { ' under ' + $scope.SearchBase } else { '' }) }
    & $add 'Mailbox scope' (& $text $scopeText) (& $from 'Scope.Mode', 'Scope.SearchBase', 'Scope.GroupDN', 'Scope.CsvPath')
    & $add 'Licence group' $(if ([bool]$Config.Licensing.Enabled) { & $text $Config.Licensing.GroupDN } else { 'licensing off' }) (& $from 'Licensing.GroupDN', 'Licensing.Enabled')
    & $add 'Permission source' (& $text ($shared.PermissionSource + $(if ($shared.CsvPath) { ' ' + $shared.CsvPath } else { '' }))) (& $from 'SharedMailbox.PermissionSource', 'SharedMailbox.CsvPath')
    & $add 'Trustee exclusions' (& $text (@($shared.ExcludeTrusteeSamAccountNames) -join ', ')) (& $from 'SharedMailbox.ExcludeTrusteeSamAccountNames')
    & $add 'Identity check' (& $text $cloud.IdentityCheck) (& $from 'Cloud.IdentityCheck')
    & $add 'Retention check before a Recover' (& $onOff $retention.CheckBeforeRecover) (& $from 'Retention.CheckBeforeRecover')
    & $add 'Retention proof age limit' ('{0} hour(s)' -f $retention.ProofMaxAgeHours) (& $from 'Retention.ProofMaxAgeHours')
    & $add 'Entra Connect' $(if (-not [bool]$sync.Sync) { 'synchronisation off (you run it)' } elseif ($sync.Server) { 'synchronisation on ' + (& $text $sync.Server) } else { 'synchronisation on this server' }) (& $from 'EntraConnect.Sync', 'EntraConnect.Server')
    & $add 'Tenant' (& $text ((@($cloud.TenantId, $cloud.Organization) | Where-Object { $_ }) -join ' / ') 'not set') (& $from 'Cloud.TenantId', 'Cloud.Organization')
    & $add 'Application' $(if ($cloud.AppId) { 'certificate sign-in, application ' + (& $text $cloud.AppId) } else { 'interactive sign-in' }) (& $from 'Cloud.AppId')
    & $add 'Backup folder' (& $text $Config.Storage.BackupFolder) (& $from 'Storage.BackupFolder')
    $storage = Get-PraValue $Config 'Storage' @{}
    $protectMode = [string](Get-PraValue $storage 'Protect' 'Off')
    $protectText = if (Test-PraOrdinalIgnoreCaseEqual $protectMode 'Certificate') { 'certificate ' + (& $text (Get-PraValue $storage 'CertificateThumbprint' '')) + ' (AES-256-GCM)' }
        elseif (Test-PraOrdinalIgnoreCaseEqual $protectMode 'Passphrase') { $(if ([string](Get-PraValue $storage 'KeyFile' '')) { 'passphrase from the key file ' + (& $text (Get-PraValue $storage 'KeyFile' '')) } else { 'typed passphrase' }) + ' (AES-256-GCM)' }
        else { 'off' }
    & $add 'Protection of the files at rest' $protectText (& $from 'Storage.Protect', 'Storage.CertificateThumbprint', 'Storage.KeyFile')
    & $add 'Log folder' (& $text $Config.Logging.Folder) (& $from 'Logging.Folder')
    & $add 'Report folder' (& $text $Config.Report.Folder) (& $from 'Report.Folder')
    & $add 'Protected folders required' (& $onOff $Config.Security.RequireProtectedFolders) (& $from 'Security.RequireProtectedFolders')
    $transfer = Get-PraValue $Config 'Transfer' @{}
    & $add 'Local original required' (& $onOff (Get-PraValue $transfer 'RequireLocalOriginal' $false)) (& $from 'Transfer.RequireLocalOriginal')
    & $add 'Configuration match required' (& $onOff (Get-PraValue $transfer 'RequireConfigMatch' $false)) (& $from 'Transfer.RequireConfigMatch')
    & $add 'Same domain and tenant required' (& $onOff (Get-PraValue $transfer 'RequireSameDomain' $false)) (& $from 'Transfer.RequireSameDomain')
    $secretMode = if ([bool](Get-PraValue $transfer 'RequireAuthentication' $false)) { 'required' } elseif ([bool](Get-PraValue $transfer 'Authenticate' $false)) { 'on' } else { 'off' }
    $secretKey = if ([string](Get-PraValue $transfer 'KeyFile' '')) { 'key file ' + (& $text (Get-PraValue $transfer 'KeyFile' '')) } else { 'typed passphrase' }
    & $add 'Shared secret for packages and proofs' $(if (Test-PraOrdinalEqual $secretMode 'off') { 'off' } else { $secretMode + ', ' + $secretKey }) (& $from 'Transfer.Authenticate', 'Transfer.RequireAuthentication', 'Transfer.KeyFile')
    & $add 'Live retention check required' (& $onOff (Get-PraValue $retention 'RequireLiveCheck' $false)) (& $from 'Retention.RequireLiveCheck')
    & $add 'Retention policy named' $(if ([string](Get-PraValue $retention 'PolicyGuid' '')) { 'set' } else { 'empty (a retention proof of any policy is accepted)' }) (& $from 'Retention.PolicyGuid')
    & $add 'Exchange Online child process' $(if ([bool](Get-PraValue (Get-PraValue $Config 'Exo' @{}) 'UseSubprocess' $false)) { 'on' } else { 'off' }) (& $from 'Exo.UseSubprocess')
    $logging = Get-PraValue $Config 'Logging' @{}
    & $add 'Windows events' (& $text (Get-PraValue $logging 'WindowsEvents' 'Auto')) (& $from 'Logging.WindowsEvents')
    & $add 'Journal chain' (& $onOff (Get-PraValue $logging 'JournalChain' $false)) (& $from 'Logging.JournalChain')
    return [object[]]$rows.ToArray()
}

function Write-PraRunSetting {
    <# Shows the block "what this run will use" once per run (console, log) and keeps it for the report header. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [hashtable]$Source = @{}, [string]$BaseConfigPath = '', [string]$ConfigPath = '', [switch]$Silent)
    $rows = @(Get-PraRunSetting -Config $Context.Config -Source $Source -ConfigPath $ConfigPath -BaseConfigPath $BaseConfigPath)
    $Context['RunSettings'] = [string[]]@($rows | ForEach-Object { '{0}: {1} ({2})' -f $_.Name, $_.Value, $_.Source })
    if ($Silent -or [bool](Get-PraValue $Context 'RunSettingsShown' $false)) { return }
    $Context['RunSettingsShown'] = $true
    Write-PraItem -Context $Context -Status Info -Icon Config -Text 'What this run will use:'
    foreach ($row in $rows) { Write-PraLog -Context $Context -Level Sub -Message ('{0,-34} {1}  [{2}]' -f $row.Name, $row.Value, $row.Source) }
}
#endregion

#region Application certificate
function Get-PraCertificateKeyExposure {
    <#
    .SYNOPSIS
        Whether the private key of the application certificate can be exported, and which accounts other than the account that runs the tool, SYSTEM and Administrators can access its key file.
    .DESCRIPTION
        Best effort: a key that is not an RSA key of the Windows providers, or a key file that cannot be found or read, gives no finding. Returns Found, Exportable, KeyFile and Sids.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Thumbprint, [string]$StoreLocation = 'CurrentUser', [string]$CurrentSid, [scriptblock]$ReadAcl)
    if (-not $PSBoundParameters.ContainsKey('CurrentSid')) { $CurrentSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
    $result = [pscustomobject]@{ Found = $false; Exportable = $false; KeyFile = ''; Sids = [string[]]@() }
    $store = New-Object Security.Cryptography.X509Certificates.X509Store('My', $StoreLocation)
    $certificate = $null; $key = $null
    try {
        $store.Open([Security.Cryptography.X509Certificates.OpenFlags]'ReadOnly,OpenExistingOnly')
        $certificate = @($store.Certificates.Find([Security.Cryptography.X509Certificates.X509FindType]::FindByThumbprint, ($Thumbprint -replace '[^0-9A-Fa-f]', ''), $false)) | Select-Object -First 1
        if ($null -eq $certificate -or -not $certificate.HasPrivateKey) { return $result }
        $result.Found = $true
        $key = [Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($certificate)
        $name = ''; $machine = $false
        if ($key -is [Security.Cryptography.RSACng]) {
            $result.Exportable = (([int]$key.Key.ExportPolicy -band 3) -ne 0)
            $name = [string]$key.Key.UniqueName; $machine = [bool]$key.Key.IsMachineKey
        }
        elseif ($key -is [Security.Cryptography.RSACryptoServiceProvider]) {
            $result.Exportable = [bool]$key.CspKeyContainerInfo.Exportable
            $name = [string]$key.CspKeyContainerInfo.UniqueKeyContainerName; $machine = [bool]$key.CspKeyContainerInfo.MachineKeyStore
        }
        if ($name -and $name -notmatch '[\\/:]') {
            $base = [Environment]::GetFolderPath($(if ($machine) { 'CommonApplicationData' } else { 'ApplicationData' }))
            $candidates = if ($machine) { @((Join-Path $base ('Microsoft\Crypto\Keys\' + $name)), (Join-Path $base ('Microsoft\Crypto\RSA\MachineKeys\' + $name))) }
                else { @((Join-Path $base ('Microsoft\Crypto\Keys\' + $name)), (Join-Path $base ('Microsoft\Crypto\RSA\' + $CurrentSid + '\' + $name))) }
            $file = @($candidates | Where-Object { [IO.File]::Exists($_) }) | Select-Object -First 1
            if ($file) {
                $result.KeyFile = [string]$file
                $rules = if ($ReadAcl) { @(& $ReadAcl $file) } else { @(Get-PraFolderAccessRule -Path $file) }
                $result.Sids = [string[]]@($rules | Where-Object { $_.Allow -and -not (Test-PraTrustedWriterSid -Sid $_.Sid -CurrentSid $CurrentSid) } | ForEach-Object { $_.Sid } | Get-PraOrdinalUnique -IgnoreCase)
            }
        }
    }
    finally { if ($key) { $key.Dispose() }; if ($certificate) { $certificate.Dispose() }; $store.Dispose() }
    return $result
}

function Write-PraCertificateWarning {
    <# One warning when the private key of the application certificate can be exported or its key file is open to other accounts. Best effort: any failure is only logged. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)][string]$Thumbprint)
    try { $exposure = Get-PraCertificateKeyExposure -Thumbprint $Thumbprint }
    catch { Write-PraLog -Context $Context -Level Detail -Message ('The key of the application certificate was not assessed: ' + $_.Exception.Message); return }
    if (-not $exposure.Found) { return }
    $parts = New-Object 'Collections.Generic.List[string]'
    if ($exposure.Exportable) { $parts.Add('The private key of the application certificate can be exported: anyone who runs as this account can copy it and sign in as the application. Create the certificate again with a key that cannot be exported (New-SelfSignedCertificate -KeyExportPolicy NonExportable, see the guide).') }
    if ($exposure.Sids.Count) {
        $current = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $parts.Add(('The key file of the application certificate can be used by other accounts ({0}). Restrict it to this account, SYSTEM and Administrators: icacls "{1}" /inheritance:r /grant:r *{2}:F *S-1-5-18:F *S-1-5-32-544:F' -f (($exposure.Sids | ForEach-Object { '*' + $_ }) -join ', '), $exposure.KeyFile, $current))
    }
    if ($parts.Count) { Write-PraItem -Context $Context -Status Warn -Text ($parts -join ' ') }
}
#endregion
#endregion

Export-ModuleMember -Function ConvertTo-PraBatchArgument, Register-PraObjectName, Get-PraList, ConvertTo-PraImmutableId, Get-PraSourceAnchor, Register-PraObjectBackup, Save-PraPhaseData, Copy-PraPhaseData, Copy-PraPhaseFile, Read-PraPhaseData, New-PraPhaseRecord, Get-PraGlobalModel, Write-PraGlobalReport, Write-PraGlobalReportHtml, Write-PraGlobalReportCsv, Write-PraGlobalEventsCsv, Write-PraGlobalIssuesCsv, Get-PraGlobalJourney, Test-PraBatchSideFile, Write-PraRetentionProof, Get-PraRetentionProof, Test-PraRetentionCheckRecord, Test-PraCloudMailboxKept, Get-PraBatchApplyState, Get-PraConvertCloudDone, Test-PraGlobalReportWanted, Limit-PraText, Get-PraEventObjectName, Test-PraOrdinalEqual, Test-PraOrdinalIgnoreCaseEqual, Test-PraOrdinalIn, Test-PraOrdinalIgnoreCaseIn, Get-PraOrdinalSorted, Get-PraOrdinalUnique, New-PraRecordIndex, Get-PraRecordIndex, Find-PraRecord, Compare-PraX500Address, ConvertFrom-PraJson, Get-PraNativeProcessApi, Get-PraUnsignedFileAdvice, Write-PraGraphSkippedNotice, Get-PraPinnedModuleFileHash, Write-PraConsoleNotice, Read-PraCsvText, Get-PraToolVersion, Get-PraCloudModuleReport, New-PraPrivateDirectorySecurity, Initialize-PraPrivateFolder, ConvertTo-PraCsvCell, Get-PraValue, Format-PraDuration, Add-PraIssue, Write-PraLog, Write-PraItem, Write-PraBanner, Write-PraStep,
    Write-PraSummary, Write-PraHost, Resolve-PraPath, Import-PraConfiguration, Test-PraScopeConfiguration, Initialize-PraAudit, Get-PraOutcome, Complete-PraRun, Write-PraEvent, Get-PraWin32ErrorText, Test-PraOwnEntryProcess, Get-PraTargetOverride, Read-PraTargetCsv, Write-PraProgress, Get-PraTransferPackageName, Get-PraTransferPackage, Import-PraTransferPackage, New-PraTransferPackage, New-PraEffectiveConfiguration, Get-PraConfigurationDifference, Get-PraPhysicalPath, Write-PraRuntimeReport, Write-PraRunWarning, Add-PraOverride, Initialize-PraWindowsEvent, Write-PraApplyStarted, Get-PraFolderExposure, Write-PraFolderExposure, Format-PraExposureRefusal, Initialize-PraInboxFolder, Write-PraRunSetting, Write-PraCertificateWarning, Format-PraFingerprint, Test-PraFingerprintMatch, Test-PraPackageOrigin, Get-PraRunIdentity, Get-PraIdentityDifference, New-PraAuthKeyFile, Write-PraAuthSidecar, Test-PraAuthSidecar, Test-PraAuthPassphraseEqual, Get-PraAuthVerdict, Get-PraKeyFileExposure, Get-PraVerifiedMarkerPath, Write-PraVerifiedMarker, Test-PraVerifiedMarker, Get-PraFinalizeOriginalComparison, Get-PraOriginalFinding, ConvertTo-PraSafeText, New-PraProtection, Enable-PraProtection, Disable-PraProtection, Get-PraProtection, Test-PraProtectionOn, Get-PraProtectionLabel, Test-PraProtectionKey, Write-PraProtectedFile, Test-PraProtectedFile, Open-PraContentStream, Read-PraFileText, Read-PraFileHead, Get-PraCleanupCandidate, Invoke-PraCleanup, Format-PraCleanupSize, Get-PraImportSelection, Get-PraImportOwnFolder, Get-PraImportMarkerPath, New-PraImportUndo, Register-PraImportMarker, Undo-PraImport, Test-PraCertificateSignIn

# SIG # Begin signature block
# MIImKgYJKoZIhvcNAQcCoIImGzCCJhcCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDRHQ56FYy4Q04P
# CQqui9zMNX1StAjcMNBbeWmEwuWNx6CCDW8wggZyMIIEWqADAgECAghkM1HTxzif
# CDANBgkqhkiG9w0BAQsFADB8MQswCQYDVQQGEwJVUzEOMAwGA1UECAwFVGV4YXMx
# EDAOBgNVBAcMB0hvdXN0b24xGDAWBgNVBAoMD1NTTCBDb3Jwb3JhdGlvbjExMC8G
# A1UEAwwoU1NMLmNvbSBSb290IENlcnRpZmljYXRpb24gQXV0aG9yaXR5IFJTQTAe
# Fw0xNjA2MjQyMDQ0MzBaFw0zMTA2MjQyMDQ0MzBaMHgxCzAJBgNVBAYTAlVTMQ4w
# DAYDVQQIDAVUZXhhczEQMA4GA1UEBwwHSG91c3RvbjERMA8GA1UECgwIU1NMIENv
# cnAxNDAyBgNVBAMMK1NTTC5jb20gQ29kZSBTaWduaW5nIEludGVybWVkaWF0ZSBD
# QSBSU0EgUjEwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQCfgxNzqrDG
# bSHL24t6h3TQcdyOl3Ka5LuINLTdgAPGL0WkdJq/Hg9Q6p5tePOf+lEmqT2d0bKU
# Vz77OYkbkStW72fL5gvjDjmMxjX0jD3dJekBrBdCfVgWQNz51ShEHZVkMGE6ZPKX
# 13NMfXsjAm3zdetVPW+qLcSvvnSsXf5qtvzqXHnpD0OctVIFD+8+sbGP0EmtpuNC
# GVQ/8y8Ooct8/hP5IznaJRy4PgBKOm8yMDdkHseudQfYVdIYyQ6KvKNc8HwKp4WB
# wg6vj5lc02AlvINaaRwlE81y9eucgJvcLGfE3ckJmNVz68Qho+Uyjj4vUpjGYDdk
# jLJvSlRyGMwnh/rNdaJjIUy1PWT9K6abVa8mTGC0uVz+q0O9rdATZlAfC9KJpv/X
# gAbxwxECMzNhF/dWH44vO2jnFfF3VkopngPawismYTJboFblSSmNNqf1x1KiVgMg
# Lzh4gL32Bq5BNMuURb2bx4kYHwu6/6muakCZE93vUN8BuvIE1tAx3zQ4XldbyDge
# VtSsSKbt//m4wTvtwiS+RGCnd83VPZhZtEPqqmB9zcLlL/Hr9dQg1Zc0bl0EawUR
# 0tOSjAknRO1PNTFGfnQZBWLsiePqI3CY5NEv1IoTGEaTZeVYc9NMPSd6Ij/D+KNV
# t/nmh4LsRR7Fbjp8sU65q2j3m2PVkUG8qQIDAQABo4H7MIH4MA8GA1UdEwEB/wQF
# MAMBAf8wHwYDVR0jBBgwFoAU3QQJB6L1en1SUxKSle44gCUNplkwMAYIKwYBBQUH
# AQEEJDAiMCAGCCsGAQUFBzABhhRodHRwOi8vb2NzcHMuc3NsLmNvbTARBgNVHSAE
# CjAIMAYGBFUdIAAwEwYDVR0lBAwwCgYIKwYBBQUHAwMwOwYDVR0fBDQwMjAwoC6g
# LIYqaHR0cDovL2NybHMuc3NsLmNvbS9zc2wuY29tLXJzYS1Sb290Q0EuY3JsMB0G
# A1UdDgQWBBRUwv4QlQCTzWr158DX2bJLuI8M4zAOBgNVHQ8BAf8EBAMCAYYwDQYJ
# KoZIhvcNAQELBQADggIBAPUPJodwr5miyvXWyfCNZj05gtOII9iCv49UhCe204MH
# 154niU2EjlTRIO5gQ9tXQjzHsJX2vszqoz2OTwbGK1mGf+tzG8rlQCbgPW/M9r1x
# xs19DiBAOdYF0q+UCL9/wlG3K7V7gyHwY9rlnOFpLnUdTsthHvWlM98CnRXZ7WmT
# V7pGRS6AvGW+5xI+3kf/kJwQrfZWsqTU+tb8LryXIbN2g9KR+gZQ0bGAKID+260P
# Z+34fdzZcFt6umi1s0pmF4/n8OdX3Wn+vF7h1YyfE7uVmhX7eSuF1W0+Z0duGwdc
# +1RFDxYRLhHDsLy1bhwzV5Qe/kI0Ro4xUE7bM1eV+jjk5hLbq1guRbfZIsr0WkdJ
# LCjoT4xCPGRo6eZDrBmRqccTgl/8cQo3t51Qezxd96JSgjXktefTCm9r/o35pNfV
# HUvnfWII+NnXrJlJ27WEQRQu9i5gl1NLmv7xiHp0up516eDap8nMLDt7TAp4z5T3
# NmC2gzyKVMtODWgqlBF1JhTqIDfM63kXdlV4cW3iSTgzN9vkbFnHI2LmvM4uVEv9
# XgMqyN0eS3FE0HU+MWJliymm7STheh2ENH+kF3y0rH0/NVjLw78a3Z9UVm1F5VPz
# iIorMaPKPlDRADTsJwjDZ8Zc6Gi/zy4WZbg8Zv87spWrmo2dzJTw7XhQf+xkR6Od
# MIIG9TCCBN2gAwIBAgIQBof4ljXihJpmCqqt2mhAWzANBgkqhkiG9w0BAQsFADB4
# MQswCQYDVQQGEwJVUzEOMAwGA1UECAwFVGV4YXMxEDAOBgNVBAcMB0hvdXN0b24x
# ETAPBgNVBAoMCFNTTCBDb3JwMTQwMgYDVQQDDCtTU0wuY29tIENvZGUgU2lnbmlu
# ZyBJbnRlcm1lZGlhdGUgQ0EgUlNBIFIxMB4XDTI2MTAxMzAyNDgwMloXDTI3MTAx
# MzAyNDgwMlowXDELMAkGA1UEBhMCRlIxGzAZBgNVBAcMEkNoYW50ZWxvdXAtRW4t
# QnJpZTEXMBUGA1UECgwOTmljb2xhcyBGYWJlcnQxFzAVBgNVBAMMDk5pY29sYXMg
# RmFiZXJ0MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAsg6CT0mFQ4jB
# V2plIS4uWFSoVqRHd82Y7XYZ4CUTe/7nPBRUlXXdKTZMMHzGgiG8dEXNE8K1Xe90
# Dgl/FnorzAFlrNWSwf6t27UAUw9xkqtRDVVpVgpixpWkAwjcQeLG+YMqBkGbFi35
# TGvS23lPFWvLp4DxARrv15MtZ/NjNTCAAGUlMP2hFVBknEmrnYjEGyeJ93sl20RS
# WXQQLNqlenBdkGCrQW4XjHtRjJAEqAC68hN6nWevopSQ8CLUV7A1RFfHFarDrzrL
# zr0/NjIdSyIfM9hShln31NDrktB6Ups2XIyrtPDNB7fjkW4jpLlOqQGfYKsU9ErE
# 4SnFsh0yOOjitegyh1RvZ9wH++3DF4CmJfTli5l/gEIm8xCCryxI+K5EogW3wu1y
# u8NT2hcvHjdh7OpRyPyFAuLZ8MfX7kPAJpnuCeOuktzY/20eVD8bDglj+4zgqzsn
# cR/t6T/7w1/HxpRyrVoKvEyRx+mphYh5jMdEa0BjxOL0vAJpdGZSfXGmPm/yPqRn
# 5STTkMtzkVQXPbcvgKM0luzFcQKPHk3qdHLEXa8gf93ktYDbLE5Wd2UHrXz3SZxN
# URHPdIXCr1qgrqQve7041kMpzrkDI5DnG2lvRG4108gp02bHG0muKyZlDdCOra7h
# Zonu2nO79sFallruzzNi0o994PoWksUCAwEAAaOCAZUwggGRMAwGA1UdEwEB/wQC
# MAAwHwYDVR0jBBgwFoAUVML+EJUAk81q9efA19myS7iPDOMwegYIKwYBBQUHAQEE
# bjBsMEgGCCsGAQUFBzAChjxodHRwOi8vY2VydC5zc2wuY29tL1NTTGNvbS1TdWJD
# QS1Db2RlU2lnbmluZy1SU0EtNDA5Ni1SMS5jZXIwIAYIKwYBBQUHMAGGFGh0dHA6
# Ly9vY3Nwcy5zc2wuY29tMFEGA1UdIARKMEgwCAYGZ4EMAQQBMDwGDCsGAQQBgqkw
# AQMDATAsMCoGCCsGAQUFBwIBFh5odHRwczovL3d3dy5zc2wuY29tL3JlcG9zaXRv
# cnkwEwYDVR0lBAwwCgYIKwYBBQUHAwMwTQYDVR0fBEYwRDBCoECgPoY8aHR0cDov
# L2NybHMuc3NsLmNvbS9TU0xjb20tU3ViQ0EtQ29kZVNpZ25pbmctUlNBLTQwOTYt
# UjEuY3JsMB0GA1UdDgQWBBRoUx3630l9wA1fUpkKkw2GUIxl/jAOBgNVHQ8BAf8E
# BAMCB4AwDQYJKoZIhvcNAQELBQADggIBAE3oj6cNuwlDToi1BwjgsA5djfRN4DIi
# BYDFZIRYaIRe/rEdnItz3aqQQdFuwXnJA/MQEmi2WAGek8GeZF+R41s8FbcDxBUE
# BoSt98TuBE+0xgxQWDiPhhXaX1Aw9V0GF4ZnlfCSw1eu2KiASaKn7Bo0PLbEAXff
# vftRXof/kyqtw8iID6I4Rhrf5DI3WVZQodakUUmWnbnziWvEZOWbNOfzwP+7BwEt
# 7jQANfbmEfb4p75rfy5dQVwniTDSvdo6xkrbe1Cr93GS7cJta18IG5CoIVUmdK+s
# W38B1sLuy8Mi0MstMXV3004yaRuzLdNaAM0f9WAFerxemiQC0kdmA44/lWV3lVkM
# WJSwkHBkkSg8Eh0hxcGzTH2xmtDhLJHNNLRwkI9u2Ur+HbLCt50oBgSV8BcCs/1i
# qi884iC/yuX+HIv9YgTUNZ8c4lLaq4VuliJpXLu2buHIsTkO0v0+5oCM91zjTVZm
# ULeH38N0Vr83psiJVuBSxQyt5nRVrpYz7FACq5gtXELkyViq/rGOlJKaRrgQ6WWq
# eoIXqKhVFAdP/jAEm2M8ezoVYsUgPyKY2OcuecV9coulAcxUIUydx6qYiOfsGj5u
# Dy7l4aYjvB771wkUMzUQwxzcDYXJtMMTaWRe6n9EemR67jc73u5CJyFg3PfA5WR1
# wZislcdCZuS6MYIYETCCGA0CAQEwgYwweDELMAkGA1UEBhMCVVMxDjAMBgNVBAgM
# BVRleGFzMRAwDgYDVQQHDAdIb3VzdG9uMREwDwYDVQQKDAhTU0wgQ29ycDE0MDIG
# A1UEAwwrU1NMLmNvbSBDb2RlIFNpZ25pbmcgSW50ZXJtZWRpYXRlIENBIFJTQSBS
# MQIQBof4ljXihJpmCqqt2mhAWzANBglghkgBZQMEAgEFAKCBhDAYBgorBgEEAYI3
# AgEMMQowCKACgAChAoAAMBkGCSqGSIb3DQEJAzEMBgorBgEEAYI3AgEEMBwGCisG
# AQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCB2DNPnwk8l
# 0icaFLvss1PidL7j2KYVL1Vf0gz1XjfoQzANBgkqhkiG9w0BAQEFAASCAgBoLL2C
# UQS5JprDgPjwuXKB5cpJyVTcOrSmEu64cvcTLYuOIF2lEDr1DeOVkFuHBBg+O0UP
# nScFaCA92TpJ3a18WlwlAq2kQejN4iBk/tbHUApxISsZn4gwMR8UsTKGmZm4BWl6
# sKJagLHnQjwcpLl/iCz3hfcMmfLGubD2qISeCZszPqpQi+OssQ3l7R9ymuSYXmyk
# zwsP64EknTRJVC4IXibZOCsfaSRlklKoDcZ9ib7ZeQ1h1l7+7V6HhDscGYedVIGO
# W/CE5MmCVn3dI4zuX3Q4W40LA9O/zAJq9u0JHEgV7lVAWnD7nWW9+Eo7nLMrgkcV
# tEl8nOk+IXSRxQkMvUSZfJNK1xXJVBT19O1rOpy0PSUTs7GHbXT2DNjKGQxaAi9Z
# vdeXBmLL2gJiKW9F7WVeQ36BgNI6I9kqGDMvrEVQrHjdzi9CQ0XDWv+MUIRpC9Yw
# F/FUwDyp8pCrQ+8D0eUPqcflu510AMu6uuORw5+AeyK+Y5mNJAz/B5cc7FZXE7dr
# lLXHo81eMO65Uc5pSexmPH4a8LbJ0J42gEs48Eu7qFK/Cm/APdMu7bPBvhYPrm6+
# ggimi19ST9rtBs+WYhz2aA4S6XpnKItdnesPPNJ0LxLQm7Jvw0MESDFsDh6mMHZU
# Xnavsmcc8oKuKUT1E17HTWwzaPzeNOAkzcyNP6GCFM4wghTKBgorBgEEAYI3AwMB
# MYIUujCCFLYGCSqGSIb3DQEHAqCCFKcwghSjAgEDMQ0wCwYJYIZIAWUDBAIBMIGJ
# BgsqhkiG9w0BCRABBKB6BHgwdgIBAQYMKwYBBAGCqTABAwYBMDEwDQYJYIZIAWUD
# BAIBBQAEIEI+A2Ik5Y86zrn6mpFVIecpLcAOEPyUDnf5rMtaqROQAghOls5575oa
# jRgPMjAyNzAxMDExMTQ5MDhaMAMCAQECEBFB4aFn6GPZ82WMjIKxY2igghGnMIIE
# 8zCCAtugAwIBAgIQVEP4N71a7hgBhHK4XNqO4zANBgkqhkiG9w0BAQsFADByMQsw
# CQYDVQQGEwJVUzEOMAwGA1UECAwFVGV4YXMxEDAOBgNVBAcMB0hvdXN0b24xETAP
# BgNVBAoMCFNTTCBDb3JwMS4wLAYDVQQDDCVTU0wuY29tIFRpbWVzdGFtcGluZyBJ
# c3N1aW5nIFJTQSBDQSAyMB4XDTI2MDYxMjE3MjI0NloXDTM2MDYwOTE3MjI0NVow
# bjELMAkGA1UEBhMCVVMxDjAMBgNVBAgMBVRleGFzMRAwDgYDVQQHDAdIb3VzdG9u
# MREwDwYDVQQKDAhTU0wgQ29ycDEqMCgGA1UEAwwhU1NMLmNvbSBUaW1lc3RhbXBp
# bmcgVW5pdCAyMDI2IEUxMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE6CWLuGYT
# LkiSOPMLNskOBthXsIhRSA46feOQwvSLcDaNh6vxUzBKEx1KdFBRFs7OHrnH/K0V
# A6MbDQIFpUg0PaOCAVIwggFOMB8GA1UdIwQYMBaAFHCaZcFDgKP86bFkiW7xMJwJ
# Icl8ME0GCCsGAQUFBwEBBEEwPzA9BggrBgEFBQcwAoYxaHR0cDovL2NlcnQuc3Ns
# LmNvbS9TU0wuY29tLXRpbWVTdGFtcGluZy1JLVIyLmNlcjBRBgNVHSAESjBIMDwG
# DCsGAQQBgqkwAQMGATAsMCoGCCsGAQUFBwIBFh5odHRwczovL3d3dy5zc2wuY29t
# L3JlcG9zaXRvcnkwCAYGZ4EMAQQCMBYGA1UdJQEB/wQMMAoGCCsGAQUFBwMIMEIG
# A1UdHwQ7MDkwN6A1oDOGMWh0dHA6Ly9jcmxzLnNzbC5jb20vU1NMLmNvbS10aW1l
# U3RhbXBpbmctSS1SMi5jcmwwHQYDVR0OBBYEFCesA1a6KGq6FzuDPUB/eagk7MM8
# MA4GA1UdDwEB/wQEAwIHgDANBgkqhkiG9w0BAQsFAAOCAgEAT3ZuzvwDnsIZTXBn
# +hjmuBXgzB12fbYxT9uYe6ZvhvpbZWKcyDQgacETkPw8k6yeqnYCYyFZ063lMPEq
# AhAD2nMG614Zh7PtHW9DWqfsgivxbPYBeN+t7UxgkYT3expbWMdPEqBtWVyHOvLc
# KvMxgJWfJjANwVkwVDfky/j7cf28+iimN8PKc7S/u8/LenRRnV2W2YfncRnkz9Cf
# s5nRDzaZguiHrrp2GxwgnNQSH4GBjHOl3PzLsnVbGoZKi4ZEjgXups4mGGOK7+GB
# 2HAlQn+OS944cHqlkH0gElt2WezoCNRpELph9qaxuBnjSEqXWWfgE6yGBwO0uxKN
# qpWVTHmAwr6SvBPofxubXIuEn9ivR4CLOuAxUSrJ41ZBg/qqG0oJjF6GkRKbxq7c
# yWSkEZYJhmKCg2Hg5fXHagOxiwbmn5JPZ1vhWCrbk3v/dTx2gvTK5+erC5H9/rTc
# ljUI776yd2rfhjfkpvyAsbtXs4D7nrnw8i9wor5+fdtRSJBVxqzLmykFftoL0Up2
# Q++tyKCUdribdcnrB4HKS3s+t3AjdcbA06DCL8GifQi9fL0yRBRNlA4o6BP+Sr75
# 5MaCNjURYZDvDyxJHBBT7cqjZIwsiR8s+6860noFbBBtdge2Iw7CPC/1Q31I27hV
# olS7B0yao3v8X2MtWy3msZlXTcEwggXdMIIDxaADAgECAgh7LJvTFoAymTANBgkq
# hkiG9w0BAQsFADB8MQswCQYDVQQGEwJVUzEOMAwGA1UECAwFVGV4YXMxEDAOBgNV
# BAcMB0hvdXN0b24xGDAWBgNVBAoMD1NTTCBDb3Jwb3JhdGlvbjExMC8GA1UEAwwo
# U1NMLmNvbSBSb290IENlcnRpZmljYXRpb24gQXV0aG9yaXR5IFJTQTAeFw0xNjAy
# MTIxNzM5MzlaFw00MTAyMTIxNzM5MzlaMHwxCzAJBgNVBAYTAlVTMQ4wDAYDVQQI
# DAVUZXhhczEQMA4GA1UEBwwHSG91c3RvbjEYMBYGA1UECgwPU1NMIENvcnBvcmF0
# aW9uMTEwLwYDVQQDDChTU0wuY29tIFJvb3QgQ2VydGlmaWNhdGlvbiBBdXRob3Jp
# dHkgUlNBMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEA+Q/doyt9y9Aq
# /uxnhabnLhu6d+Hj9a+k7PpKXZHEV0drGHdrdvL9k+Q9D8IWngtmw1aUnheDhc5W
# 7/IW/QBi9SIJVOhlF05BueBPRpeqG8i4bmJeabFf2yoCfvxsyvNB2O3Q6Pw/YUjt
# sAMUHRAOSxngu07shmX/NvNeZwILnYZVYf16OO3+4hkAt2+hUGJ1dDyg+sglkrRu
# eiLH+B6h47LdkTGrKx0E/6VKBDfphaQzK/3i1lU0fBmkSmjHsqjTt8qhk4jrwZe8
# jPkd2SKEJHTHBD1qqSmTzOu4W+H+XyWqNFjIwSNUnRuYEcM4nH49hmylD0CGfAL0
# XAJPKMuucZ8POsgz/hElNer8usVgPdl8GNWyqdN1eANyIso6wx/vLOUuqfqeLLZR
# Rv2vA9bqYGjqhRY2a4XpHsCz3cQk3IAqgUFtlD7I4MmBQQCeXr9/xQiYohgsQkCz
# +W84J0tOgPQ9gUfgiHzqHM61dVxRLhwrfxpyKOcAtdF0xtfkn60Hk7ZTNTX8N+TD
# 9l0WviFz3pIK+KBjaryWkmo++LxlVZve9Q2JJgT8JRqmJWnLwm3KfOJZX5es6+8u
# yLzXG1k8K8zyGciTaydjGc/86Sb4ynGbf5P+NGeETpnr/LN4CTNwumamdu0bc+sa
# pQ3EIhMglFYKTixsTrH9z5wJuqIz7YcCAwEAAaNjMGEwHQYDVR0OBBYEFN0ECQei
# 9Xp9UlMSkpXuOIAlDaZZMA8GA1UdEwEB/wQFMAMBAf8wHwYDVR0jBBgwFoAU3QQJ
# B6L1en1SUxKSle44gCUNplkwDgYDVR0PAQH/BAQDAgGGMA0GCSqGSIb3DQEBCwUA
# A4ICAQAgGBGUKfsmnRweHnBh8ZVyk3EkrWiTWI4yrxuzcAP8JSt0hZA9eGr0uYul
# lzu1GJG7Hqf5QFuR+VWZrx4R0Fwdp2bjsZQHDDI5puobsHnYHZxwROOK3cT5lR+K
# OEM/AYWlR6c9RrK85SJo93uc2Cw+CiHILTOsv8WBmTF0wXVxxb6x8CNF9J1r/Blj
# naO8BMYYCyW7U4kPs4BQ3kXuRH+rlHhkmNP2KN2H2HBldPsOuRPrpw9hqTKWzN67
# 7WNMGLupQPegVG4giHF1GOp6tDRy4CMnd1y2kOqGJUCr7zMPy5+CvqIg+/a1LRrm
# woWxdA/7yGUCpFIBR91JIsG/2OtrrH7e7GMzFbcjCI/GD41BWt2OxbmP5UU/eNu6
# 0htAsf5xTT/ggaK6XrTsFeCT3QgffuFVmQsh3pOeCvvmo0m9NjD+53eyoHWXtS2B
# iBdlIPfakACfyVLMMso1fPU9D9gr1/UmbMkGNJYW6nBZGjJ5eQu2iH8PUkg9v2zY
# okQu0U63cljTiROV/kSr+NeLG26cvCygW9VqAK9fN+HV+hALmJyG5yaPzvDsbopX
# C4DjTrLAoGNhkLpVaDd0araS25+hhiK2ZScO7LafQmDkZ8K12kELxNOLYRu8+h+R
# K9dEB166KazZxenvU0ha64DxKFghzbAGVfsnP1OQcKkEHlcnuTCCBsswggSzoAMC
# AQICEFKdu8K4iYf1g4DgsOuiBjYwDQYJKoZIhvcNAQELBQAwfDELMAkGA1UEBhMC
# VVMxDjAMBgNVBAgMBVRleGFzMRAwDgYDVQQHDAdIb3VzdG9uMRgwFgYDVQQKDA9T
# U0wgQ29ycG9yYXRpb24xMTAvBgNVBAMMKFNTTC5jb20gUm9vdCBDZXJ0aWZpY2F0
# aW9uIEF1dGhvcml0eSBSU0EwHhcNMjYwNjEyMTY0MjE1WhcNNDEwMjEyMTczOTM5
# WjByMQswCQYDVQQGEwJVUzEOMAwGA1UECAwFVGV4YXMxEDAOBgNVBAcMB0hvdXN0
# b24xETAPBgNVBAoMCFNTTCBDb3JwMS4wLAYDVQQDDCVTU0wuY29tIFRpbWVzdGFt
# cGluZyBJc3N1aW5nIFJTQSBDQSAyMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIIC
# CgKCAgEAny+r5nNNkLwxRps2B3laUGNU9y7vWiJ5013yf0iXz65bQdwa9bjj8l/S
# keXqHGqfSh2Foae+80E8mDEf93oIwjsy2CX2cXmKxqtF8HJGYB4f6yRhKED50wkb
# OysL02IXf+/EZna44jffhhVz4OU/k52xQ/PnIg/uFhc2Wk+Sc/CHqAr+lYVkPz7L
# y5RqB9f1RKGr9JC37W1LgVdHC50dNIdsa3QXPhltYZubR3npE4Bbfi0joUW5n5O0
# ayweN45R/YVLxA0YGlp1OHVfVnsqXq8bhnw1Lc4kjJ6XOgXlOlw/a8ze57TvbduZ
# l3ehewTmvO0Aky/nqOWDS9IPPxdxdG6vprBbSuHlxNANBAbHTiFgkfZmf0dZYlT/
# AnZIoFxAq0HILPolf4OgWgET76SiWSlm2XYRIXwVjpeqG0plvXwRIQBzSiEJj7Qe
# QFnCvHx4gQMINvN3+yG/1rxhEbajGve0tTP3lX4PPOHVAE0QJp4ZzPI1YYJkhVRr
# iVVxVRU4Fsg4BPwP6I+YLmHb1tZ4RLwOFNLh/gJYDgPlChCoxOogFxXgwPZZrDyE
# RYB0aeOexW0OKacN4RRu9cqF2KKu/Ab5AL7eYDLVGUPrEEyYbIMApVKqpebc0/jD
# QniC+3rkauRAjgVc8m1ip/CQgG1Dw4Z9ulVRAY9VR6Za26LsTbUCAwEAAaOCAVEw
# ggFNMBIGA1UdEwEB/wQIMAYBAf8CAQAwHwYDVR0jBBgwFoAU3QQJB6L1en1SUxKS
# le44gCUNplkwTQYIKwYBBQUHAQEEQTA/MD0GCCsGAQUFBzAChjFodHRwOi8vY2Vy
# dC5zc2wuY29tL1NTTGNvbS1Sb290Q0EtUlNBLTQwOTYtUjEuY2VyMD8GA1UdIAQ4
# MDYwNAYEVR0gADAsMCoGCCsGAQUFBwIBFh5odHRwczovL3d3dy5zc2wuY29tL3Jl
# cG9zaXRvcnkwEwYDVR0lBAwwCgYIKwYBBQUHAwgwQgYDVR0fBDswOTA3oDWgM4Yx
# aHR0cDovL2NybHMuc3NsLmNvbS9TU0xjb20tUm9vdENBLVJTQS00MDk2LVIxLmNy
# bDAdBgNVHQ4EFgQUcJplwUOAo/zpsWSJbvEwnAkhyXwwDgYDVR0PAQH/BAQDAgGG
# MA0GCSqGSIb3DQEBCwUAA4ICAQBlFFvNMemA6iBiBYo56IKQjWhWuQaYKuo4qpf0
# KJNERAt1gz+HsA2SL3xA/V+EA8SRPNP9SvX0is+5mDsppYvpKyYGqYP36YFW0mbF
# 1F0ZtXxumCUUO/ZV5mBNKDf5Q4PY7Qb0eWAepUc0rNJr/Mvn5ZiXfJPxDb2xmcg8
# aRD652/nr+Ork2UBP0E43iJdI4LF7Vs29R3SGRLYZOxM15DI4QebsKRl0KDlf4Om
# YGCKc7umTxibkZtN1C1KWgnf9jadU/JwnySaYEBgx6/v+FVC6SGONziY7TcvI9MV
# +qYxHUPlOm6AaQP2dS4bjWXnm86ldCbUkxtOACumSfT97077JNiVa7PZ1IBkd/2P
# E1AC8gs7U+/Yk1BN9XRPIi15k/uA1xF9oeee5KGjyiGKkqIT7W8QkgUT5zeCinFK
# kcKafZMcROSVYpXtmtQqGGR2g4uPYqJ0K1hms6gJXrHt/34p8M9PrV8oNWe0Zl1E
# rDMtXndUg3qhJL4pA3ZUlo7w5lM5ml+A7ijr/3Gk2v4QRoDeE2ShmTXdHgtqo8L/
# fT119mYcETycE2NYGRXsBl3N0rzDsHRr8P3TrprqhRrX04iS0P7eQ+lDxgS3yhGn
# 3OzWGhDt9Gf2x1qe0/qdhFAVOkXxzMZz4Uat6xsAfzX0+/m8GEKW5Ojw/HY+kLvV
# wzSPOzGCAlYwggJSAgEBMIGGMHIxCzAJBgNVBAYTAlVTMQ4wDAYDVQQIDAVUZXhh
# czEQMA4GA1UEBwwHSG91c3RvbjERMA8GA1UECgwIU1NMIENvcnAxLjAsBgNVBAMM
# JVNTTC5jb20gVGltZXN0YW1waW5nIElzc3VpbmcgUlNBIENBIDICEFRD+De9Wu4Y
# AYRyuFzajuMwCwYJYIZIAWUDBAIBoIIBYDAaBgkqhkiG9w0BCQMxDQYLKoZIhvcN
# AQkQAQQwHAYJKoZIhvcNAQkFMQ8XDTI3MDEwMTExNDkwOFowKAYJKoZIhvcNAQk0
# MRswGTALBglghkgBZQMEAgGhCgYIKoZIzj0EAwIwLwYJKoZIhvcNAQkEMSIEIES9
# g2HLCUAHdkHXGJ1WDmj7oABFFJU/609M+zohew4MMIHIBgsqhkiG9w0BCRACLzGB
# uDCBtTCBsjCBrwQgV0/qF6r6XnxqK5sIyZixc15FCzhzykTmokygkw5j87AwgYow
# dqR0MHIxCzAJBgNVBAYTAlVTMQ4wDAYDVQQIDAVUZXhhczEQMA4GA1UEBwwHSG91
# c3RvbjERMA8GA1UECgwIU1NMIENvcnAxLjAsBgNVBAMMJVNTTC5jb20gVGltZXN0
# YW1waW5nIElzc3VpbmcgUlNBIENBIDICEFRD+De9Wu4YAYRyuFzajuMwCgYIKoZI
# zj0EAwIERzBFAiAoxAWT6G2WU8WCrhY5F+dTKEP8eYjtkny6XUWOS2PsrgIhAMqX
# KX3282D0ACurmPOhBvKh+lFSUp91DDOFELT5UGs1
# SIG # End signature block
