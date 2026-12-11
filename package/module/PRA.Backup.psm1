#Requires -Version 7.6
<#
.SYNOPSIS
    PRA Remote Mailbox - data-only CLIXML codec of the AD captures (backup part 2 of 2).

.DESCRIPTION
    Every backup has two parts: the typed JSON records (what Recover restores) and a CLIXML file
    with EVERY value returned by AD for each object (audit, manual recovery, attributes the tool
    does not manage). This module writes and re-reads that CLIXML as a stream, with a closed format:
    no native AD object is kept or deserialised, no value is converted to text as a fallback, and an
    unsupported type stops the backup (nothing is written to AD).

      ConvertTo-PraRawSnapshot   ADUser -> closed, lossless description of every attribute
      Write-PraRawCapture        writes the snapshots of a batch (new file only, never overwritten)
      Test-PraRawCapture         streams the file to the end and checks it against the JSON records
                                 (and, just after writing, against the snapshots in memory)

    Old backups (schema 1 and 2) contain a native CLIXML: only the object identities are checked,
    the graph is never inflated.

.NOTES
    Author  : Nicolas Fabert
    Version : 3.3.3 (format PraDataOnlyClixml-v1)
#>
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

# Closed, data-only codec. No directory reads, CLR property walks, or native graph serializer.
# DTO: {ObjectGUID; DistinguishedName; CapturedUtc; Attributes=[ordered] name -> descriptor}.
# Descriptor always has {Kind; Type; Value=string|null; Items=object[]}.
# Wire: Objs/Obj/MS snapshots; Attributes is DCT name -> LST of preorder descriptor nodes
# {Depth=I32; Kind=S; Type=S; Value=S|Nil; Count=I32}. XML depth is constant, not graph depth.
# IEEE754 bytes and decimal bits preserve negative zero, NaN payloads and decimal scale.
$script:PraRawFormat = 'PraDataOnlyClixml-v1'
$script:PraRawNamespace = 'http://schemas.microsoft.com/powershell/2004/04'
$script:PraRawDepth = 16
$script:PraRawNodes = 1000000
$script:PraXmlElement = [Xml.XmlNodeType]::Element
$script:PraOrdinal = [StringComparison]::Ordinal
$script:PraRawMemoryClock = $null
$script:PraRawMemoryText = ''
$script:PraRawCulture = [Globalization.CultureInfo]::InvariantCulture
$script:PraRawEscape = [regex]'[_\x00-\x1f\x7f-\x9f\uD800-\uDFFF\uFFFE\uFFFF]'
$script:PraRawUnescape = [regex]'_x([0-9a-fA-F]{4})_'
# Closed vocabularies of the codec. On .NET with ICU every culture-sensitive comparison (the PowerShell comparison operators, switch, ...) ignores
# zero-weight characters, so "Binary<U+0001>" would equal "Binary". Wire and JSON values are therefore compared with explicit ORDINAL comparers only:
# [string]::Equals(a, b, [StringComparison]::Ordinal) or the ordinal sets below. A value accepted by a set IS one of the literals, byte for byte.
$script:PraRawCollectionTypes = [Collections.Generic.HashSet[string]]::new([string[]]@('System.Collections.ArrayList',
    'System.Collections.Specialized.StringCollection','Microsoft.ActiveDirectory.Management.ADPropertyValueCollection'), [StringComparer]::Ordinal)
$script:PraRawClrTypes = [Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
foreach ($pair in @('System.String=String','System.Boolean=Boolean','System.Char=Char','System.SByte=Integer','System.Byte=Integer','System.Int16=Integer',
    'System.UInt16=Integer','System.Int32=Integer','System.UInt32=Integer','System.Int64=Integer','System.UInt64=Integer','System.Single=Float',
    'System.Double=Float','System.Decimal=Decimal','System.DateTime=DateTime','System.DateTimeOffset=DateTimeOffset','System.TimeSpan=TimeSpan',
    'System.Guid=Guid','System.Security.Principal.SecurityIdentifier=Sid','System.Byte[]=Bytes')) {
    $script:PraRawClrTypes.Add($pair.Substring(0, $pair.IndexOf('=', [StringComparison]::Ordinal)), $pair.Substring($pair.IndexOf('=', [StringComparison]::Ordinal) + 1))
}
$script:PraRawBinaryScalarTypes = [Collections.Generic.HashSet[string]]::new([string[]]@('Single','Double','SID'), [StringComparer]::Ordinal)
$script:PraRawScalarTypes = [Collections.Generic.HashSet[string]]::new([string[]]@('String','Boolean','Char','SByte','Byte','Int16','UInt16','Int32','UInt32',
    'Int64','UInt64','Guid','TimeSpan','DateTime','DateTimeOffset','Decimal'), [StringComparer]::Ordinal)
$script:PraRawIntegerTypes = [Collections.Generic.HashSet[string]]::new([string[]]@('SByte','Byte','Int16','UInt16','Int32','UInt32','Int64','UInt64','String'), [StringComparer]::Ordinal)
$script:PraRawRestoreKinds = [Collections.Generic.HashSet[string]]::new([string[]]@('Bytes','String','Bool','Int','Long'), [StringComparer]::Ordinal)
$script:PraLegacyElementNames = [Collections.Generic.HashSet[string]]::new([string[]]@('Obj','Ref','TN','TNRef','T','ToString','Props','MS','LST','IE','QUE','STK','DCT','En',
    'Nil','S','C','B','SB','By','I16','U16','I32','U32','I64','U64','Sg','Db','D','DT','TS','G','URI','Version','BA','SS','XD','SBK'), [StringComparer]::Ordinal)
$script:PraLegacySkipNames = [Collections.Generic.HashSet[string]]::new([string[]]@('TN','TNRef','ToString'), [StringComparer]::Ordinal)
$script:PraLegacyMemberNames = [Collections.Generic.HashSet[string]]::new([string[]]@('Props','MS'), [StringComparer]::Ordinal)

function Get-PraRawMember {
    param([AllowNull()]$Object,[string]$Name)
    if ($null -eq $Object) { return $null }
    if ($Object -is [Collections.IDictionary]) {
        if ($Object.Contains($Name)) { return ,$Object[$Name] }
        return $null
    }
    $property = $Object.PSObject.Properties[$Name]
    if ($null -ne $property) { return ,$property.Value }
    return $null
}

function Test-PraRawCollectionType {
    param([string]$Name)
    return ($Name -cmatch '^System\.[A-Za-z0-9_.+`\[\], =-]+\[\]\z' -or
        $script:PraRawCollectionTypes.Contains($Name) -or
        $Name -cmatch '^System\.Collections\.(Generic\.List|ObjectModel\.(ReadOnlyCollection|Collection))`1\[\[')
}

function ConvertTo-PraRawDescriptor {
    param([AllowNull()]$Value,[string]$Attribute,[string]$ObjectGuid,[int]$Depth,[hashtable]$Budget)
    $Budget.Left--
    if ($Depth -gt $script:PraRawDepth -or $Budget.Left -lt 0) {
        throw "Raw capture: collection limit/cycle, attribute=$Attribute GUID=$ObjectGuid."
    }
    $result = [ordered]@{ Kind='Null'; Type=''; Value=$null; Items=[object[]]@() }
    if ($null -eq $Value) { return ,$result }
    $type = $Value.GetType(); $name = $type.FullName
    $result.Kind = 'Scalar'; $result.Type = $type.Name
    # The CLR full name is mapped to a closed token through an ordinal dictionary; the switch only ever sees our own tokens.
    $clrToken = $null
    $null = $script:PraRawClrTypes.TryGetValue([string]$name, [ref]$clrToken)
    switch -CaseSensitive ($clrToken) {
        'String' { $result.Value = $Value; return ,$result }
        'Boolean' { $result.Value = if ($Value) { 'true' } else { 'false' }; return ,$result }
        'Char' { $result.Value = ([uint16][char]$Value).ToString($script:PraRawCulture); return ,$result }
        'Integer' {
            $result.Value = $Value.ToString($script:PraRawCulture); return ,$result
        }
        'Float' {
            $bytes = [BitConverter]::GetBytes($Value)
            if (-not [BitConverter]::IsLittleEndian) { [array]::Reverse($bytes) }
            $result.Value = [Convert]::ToBase64String($bytes); return ,$result
        }
        'Decimal' {
            $parts = [Collections.Generic.List[string]]::new()
            foreach ($part in [decimal]::GetBits($Value)) { $parts.Add($part.ToString($script:PraRawCulture)) }
            $result.Value = $parts -join '|'; return ,$result
        }
        'DateTime' { $result.Value = $Value.ToBinary().ToString($script:PraRawCulture); return ,$result }
        'DateTimeOffset' {
            $result.Value = $Value.Ticks.ToString($script:PraRawCulture) + '|' + $Value.Offset.Ticks.ToString($script:PraRawCulture)
            return ,$result
        }
        'TimeSpan' { $result.Value = $Value.Ticks.ToString($script:PraRawCulture); return ,$result }
        'Guid' { $result.Value = $Value.ToString('D'); return ,$result }
        'Sid' {
            $bytes = [byte[]]::new($Value.BinaryLength); $Value.GetBinaryForm($bytes,0)
            $result.Type = 'SID'; $result.Value = [Convert]::ToBase64String($bytes); return ,$result
        }
        'Bytes' {
            $result.Kind = 'Binary'; $result.Type = 'Byte[]'
            $result.Value = [Convert]::ToBase64String($Value); return ,$result
        }
    }
    # ActiveDirectorySecurity derives from ObjectSecurity, NOT GenericSecurityDescriptor.
    if ($Value -is [Security.AccessControl.ObjectSecurity]) {
        $result.Kind = 'SecurityDescriptor'; $result.Type = $name
        $result.Value = [Convert]::ToBase64String($Value.GetSecurityDescriptorBinaryForm())
        return ,$result
    }
    if ($Value -is [Security.AccessControl.GenericSecurityDescriptor]) {
        $bytes = [byte[]]::new($Value.BinaryLength); $Value.GetBinaryForm($bytes,0)
        $result.Kind = 'SecurityDescriptor'; $result.Type = $name
        $result.Value = [Convert]::ToBase64String($bytes); return ,$result
    }
    $collection = $false
    if ($type.IsArray) {
        $collection = $Value.Rank -eq 1 -and $Value.GetLowerBound(0) -eq 0
    } elseif (Test-PraRawCollectionType $name) {
        # The closed list of full type names is the filter. There is no assembly list on purpose: the same type lives in
        # mscorlib / System under Windows PowerShell 5.1 and in System.Private.CoreLib / System.Collections.* under .NET.
        $collection = $true
    }
    if (-not $collection) { throw "Raw capture: unsupported attribute=$Attribute type=$name GUID=$ObjectGuid; no fallback."
    }
    $result.Kind = 'Collection'; $result.Type = $name
    $items = [Collections.Generic.List[object]]::new()
    foreach ($item in $Value) {
        $items.Add((ConvertTo-PraRawDescriptor -Value $item -Attribute $Attribute -ObjectGuid $ObjectGuid -Depth ($Depth+1) -Budget $Budget))
    }
    $result.Items = $items.ToArray()
    return ,$result
}

function ConvertTo-PraRawSnapshot {
    <# .SYNOPSIS
    Detaches every returned user property into a closed lossless DTO; no native object is retained.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$User,[Parameter(Mandatory)][string]$CapturedUtc)
    $identity = Get-PraRawMember $User 'ObjectGUID'; $guid = [guid]::Empty
    if (($identity -isnot [guid] -and $identity -isnot [string]) -or
        -not [guid]::TryParse([string]$identity,[ref]$guid) -or $guid -eq [guid]::Empty) {
        throw 'Raw capture: invalid attribute=ObjectGUID, GUID unavailable.'
    }
    $key = $guid.ToString('D'); $attributes = [ordered]@{}
    $dictionary = $User -is [Collections.IDictionary]
    # Native ADUser exposes CLR tracking metadata alongside its returned directory properties.
    # Its property bag is authoritative; ordinary objects/dictionaries retain every member.
    $names = if ($dictionary) { $User.Keys }
        elseif ([string]::Equals($User.GetType().FullName, 'Microsoft.ActiveDirectory.Management.ADUser', [StringComparison]::Ordinal)) { $User.PropertyNames }
        else { $User.PSObject.Properties.Name }
    foreach ($name in $names) {
        if ($name -isnot [string] -or [string]::IsNullOrEmpty($name) -or $attributes.Contains($name)) {
            throw "Raw capture: invalid/duplicate attribute name, GUID=$key."
        }
        $value = $null
        try {
            # Direct assignment preserves null/empty/nested arrays and reads each getter once.
            if ([string]::Equals($name, 'ObjectGUID', [StringComparison]::OrdinalIgnoreCase)) { $value = $identity }
            elseif ($dictionary) { $value = $User[$name] }
            else {
                $property = $User.PSObject.Properties[$name]
                if ($null -eq $property) { throw 'Declared property is not readable.' }
                $value = $property.Value
            }
            $attributes[$name] = ConvertTo-PraRawDescriptor -Value $value -Attribute $name -ObjectGuid $key -Depth 0 -Budget @{Left=$script:PraRawNodes}
        } catch {
            $typeName = '<unreadable>'
            if ($null -ne $value) { $typeName = $value.GetType().FullName }
            throw "Raw capture failed: attribute=$name type=$typeName GUID=$key. $($_.Exception.Message)"
        }
    }
    $dn = $attributes['DistinguishedName']
    if ($null -eq $dn -or -not [string]::Equals($dn.Kind, 'Scalar', [StringComparison]::Ordinal) -or -not [string]::Equals($dn.Type, 'String', [StringComparison]::Ordinal)) {
        throw "Raw capture: DistinguishedName must be a captured string, GUID=$key."
    }
    $snapshot = [pscustomobject][ordered]@{ ObjectGUID=$key; DistinguishedName=$dn.Value; CapturedUtc=$CapturedUtc; Attributes=$attributes }
    Assert-PraRawSnapshot $snapshot
    return $snapshot
}

function Assert-PraRawScalar {
    param([string]$Kind,[string]$Type,[AllowNull()]$Value)
    if ([string]::Equals($Kind, 'Null', [StringComparison]::Ordinal)) {
        if (-not [string]::Equals($Type, '', [StringComparison]::Ordinal) -or $null -ne $Value) { throw 'Raw: invalid null descriptor.' }
        return
    }
    if ([string]::Equals($Kind, 'Collection', [StringComparison]::Ordinal)) {
        if ($null -ne $Value -or -not (Test-PraRawCollectionType $Type)) { throw 'Raw: invalid collection descriptor.' }
        return
    }
    if ($Value -isnot [string]) { throw 'Raw: descriptor Value must be a string.' }
    if ([string]::Equals($Kind, 'Binary', [StringComparison]::Ordinal) -or [string]::Equals($Kind, 'SecurityDescriptor', [StringComparison]::Ordinal) -or
        ([string]::Equals($Kind, 'Scalar', [StringComparison]::Ordinal) -and $script:PraRawBinaryScalarTypes.Contains($Type))) {
        $bytes = [Convert]::FromBase64String($Value)
        if (-not [string]::Equals([Convert]::ToBase64String($bytes), $Value, [StringComparison]::Ordinal)) { throw 'Raw: noncanonical Base64.' }
        if ([string]::Equals($Kind, 'Binary', [StringComparison]::Ordinal)) {
            if (-not [string]::Equals($Type, 'Byte[]', [StringComparison]::Ordinal)) { throw 'Raw: invalid binary type.' }
        } elseif ([string]::Equals($Kind, 'SecurityDescriptor', [StringComparison]::Ordinal)) {
            if ($Type -notmatch '^System\.(Security\.AccessControl|DirectoryServices)\.[A-Za-z]+(Security|SecurityDescriptor)\z') {
                throw 'Raw: invalid security descriptor type.'
            }
            $security = [Security.AccessControl.RawSecurityDescriptor]::new($bytes,0)
            $copy = [byte[]]::new($security.BinaryLength); $security.GetBinaryForm($copy,0)
            if (-not [string]::Equals([Convert]::ToBase64String($copy), $Value, [StringComparison]::Ordinal)) { throw 'Raw: security descriptor binary mismatch.' }
        } elseif ([string]::Equals($Type, 'SID', [StringComparison]::Ordinal)) {
            $sid = [Security.Principal.SecurityIdentifier]::new($bytes,0)
            $copy = [byte[]]::new($sid.BinaryLength); $sid.GetBinaryForm($copy,0)
            if (-not [string]::Equals([Convert]::ToBase64String($copy), $Value, [StringComparison]::Ordinal)) { throw 'Raw: SID binary mismatch.' }
        } elseif (([string]::Equals($Type, 'Single', [StringComparison]::Ordinal) -and $bytes.Length -ne 4) -or ([string]::Equals($Type, 'Double', [StringComparison]::Ordinal) -and $bytes.Length -ne 8)) {
            throw 'Raw: invalid IEEE754 width.'
        }
        return
    }
    if (-not [string]::Equals($Kind, 'Scalar', [StringComparison]::Ordinal)) { throw 'Raw: unknown descriptor kind.' }
    $canonical = $Value
    # Ordinal membership first: after it, $Type is exactly one of the literals below, so the switch cannot match a look-alike.
    if (-not $script:PraRawScalarTypes.Contains($Type)) { throw "Raw: unknown scalar type '$Type'." }
    switch -CaseSensitive ($Type) {
        'String' { return }
        'Boolean' { if (-not ([string]::Equals($Value, 'true', [StringComparison]::Ordinal) -or [string]::Equals($Value, 'false', [StringComparison]::Ordinal))) { throw 'Raw: invalid Boolean.' }; return }
        'Char' { $canonical = ([uint16]::Parse($Value,$script:PraRawCulture)).ToString($script:PraRawCulture) }
        'SByte' { $canonical = ([sbyte]::Parse($Value,$script:PraRawCulture)).ToString($script:PraRawCulture) }
        'Byte' { $canonical = ([byte]::Parse($Value,$script:PraRawCulture)).ToString($script:PraRawCulture) }
        'Int16' { $canonical = ([int16]::Parse($Value,$script:PraRawCulture)).ToString($script:PraRawCulture) }
        'UInt16' { $canonical = ([uint16]::Parse($Value,$script:PraRawCulture)).ToString($script:PraRawCulture) }
        'Int32' { $canonical = ([int32]::Parse($Value,$script:PraRawCulture)).ToString($script:PraRawCulture) }
        'UInt32' { $canonical = ([uint32]::Parse($Value,$script:PraRawCulture)).ToString($script:PraRawCulture) }
        'Int64' { $canonical = ([int64]::Parse($Value,$script:PraRawCulture)).ToString($script:PraRawCulture) }
        'UInt64' { $canonical = ([uint64]::Parse($Value,$script:PraRawCulture)).ToString($script:PraRawCulture) }
        'Guid' { $canonical = ([guid]::Parse($Value)).ToString('D') }
        'TimeSpan' { $canonical = ([timespan]::FromTicks([int64]::Parse($Value,$script:PraRawCulture))).Ticks.ToString($script:PraRawCulture) }
        'DateTime' {
            $binary = [int64]::Parse($Value,$script:PraRawCulture); $null = [datetime]::FromBinary($binary)
            $canonical = $binary.ToString($script:PraRawCulture)
        }
        'DateTimeOffset' {
            $parts = $Value.Split('|')
            if ($parts.Count -ne 2) { throw 'Raw: invalid DateTimeOffset.' }
            $date = [datetimeoffset]::new([int64]::Parse($parts[0],$script:PraRawCulture),[timespan]::FromTicks([int64]::Parse($parts[1],$script:PraRawCulture)))
            $canonical = $date.Ticks.ToString($script:PraRawCulture) + '|' + $date.Offset.Ticks.ToString($script:PraRawCulture)
        }
        'Decimal' {
            $parts = $Value.Split('|')
            if ($parts.Count -ne 4) { throw 'Raw: invalid Decimal.' }
            $bits = [int[]]::new(4); $text = [string[]]::new(4)
            for ($i=0; $i -lt 4; $i++) {
                $bits[$i] = [int32]::Parse($parts[$i],$script:PraRawCulture); $text[$i] = $bits[$i].ToString($script:PraRawCulture)
            }
            $null = [decimal]::new($bits); $canonical = $text -join '|'
        }
        default { throw "Raw: unknown scalar type '$Type'." }
    }
    if (-not [string]::Equals($canonical, $Value, [StringComparison]::Ordinal)) { throw "Raw: noncanonical $Type value." }
}

function Assert-PraRawDescriptor {
    param($Descriptor,[int]$Depth=0,[hashtable]$Budget=@{Left=$script:PraRawNodes})
    $Budget.Left--
    if ($Depth -gt $script:PraRawDepth -or $Budget.Left -lt 0) { throw 'Raw: descriptor depth/node limit or cycle.' }
    if ($Descriptor -isnot [Collections.IDictionary] -or $Descriptor.Count -ne 4) { throw 'Raw: invalid descriptor shape.' }
    if (-not $Descriptor.Contains('Kind')) { throw 'Raw: missing descriptor field Kind.' }
    if (-not $Descriptor.Contains('Type')) { throw 'Raw: missing descriptor field Type.' }
    if (-not $Descriptor.Contains('Value')) { throw 'Raw: missing descriptor field Value.' }
    if (-not $Descriptor.Contains('Items')) { throw 'Raw: missing descriptor field Items.' }
    $kind = $Descriptor['Kind']; $type = $Descriptor['Type']; $value = $Descriptor['Value']; $items = $Descriptor['Items']
    if ($kind -isnot [string] -or $type -isnot [string] -or $items -isnot [object[]]) {
        throw 'Raw: invalid descriptor field type.'
    }
    # A text value (the common attribute) needs no further check than its kind and type.
    if (-not ([string]::Equals($kind, 'Scalar', [StringComparison]::Ordinal) -and [string]::Equals($type, 'String', [StringComparison]::Ordinal) -and $value -is [string])) { Assert-PraRawScalar $kind $type $value }
    if (-not [string]::Equals($kind, 'Collection', [StringComparison]::Ordinal) -and $items.Count -ne 0) { throw 'Raw: scalar has children.' }
    foreach ($item in $items) { Assert-PraRawDescriptor $item ($Depth+1) $Budget }
}

function Assert-PraRawSnapshot {
    param($Snapshot)
    if ($Snapshot -isnot [pscustomobject] -or @($Snapshot.PSObject.Properties).Count -ne 4) { throw 'Raw: invalid snapshot shape.' }
    foreach ($field in @('ObjectGUID','DistinguishedName','CapturedUtc')) {
        if ((Get-PraRawMember $Snapshot $field) -isnot [string]) { throw "Raw: invalid snapshot $field." }
    }
    $guid = [guid]::Parse($Snapshot.ObjectGUID)
    if ($guid -eq [guid]::Empty -or -not [string]::Equals($guid.ToString('D'), $Snapshot.ObjectGUID, [StringComparison]::Ordinal)) { throw 'Raw: invalid snapshot GUID.' }
    if ([string]::IsNullOrWhiteSpace($Snapshot.CapturedUtc)) { throw 'Raw: empty CapturedUtc.' }
    $null = [datetimeoffset]::Parse($Snapshot.CapturedUtc,$script:PraRawCulture)
    if ($Snapshot.Attributes -isnot [Collections.Specialized.OrderedDictionary]) { throw 'Raw: Attributes must be an ordered dictionary.' }
    foreach ($name in $Snapshot.Attributes.Keys) {
        if ($name -isnot [string] -or [string]::IsNullOrEmpty($name)) { throw 'Raw: invalid attribute name.' }
        try { Assert-PraRawDescriptor $Snapshot.Attributes[$name] }
        catch { throw "Raw: attribute=$name GUID=$($Snapshot.ObjectGUID). $($_.Exception.Message)" }
    }
    $id = $Snapshot.Attributes['ObjectGUID']; $dn = $Snapshot.Attributes['DistinguishedName']
    if ($null -eq $id -or -not [string]::Equals($id.Kind, 'Scalar', [StringComparison]::Ordinal) -or
        -not ([string]::Equals($id.Type, 'Guid', [StringComparison]::Ordinal) -or [string]::Equals($id.Type, 'String', [StringComparison]::Ordinal)) -or
        -not [string]::Equals(([guid]::Parse($id.Value)).ToString('D'), $Snapshot.ObjectGUID, [StringComparison]::Ordinal)) { throw 'Raw: metadata/attribute ObjectGUID mismatch.' }
    if ($null -eq $dn -or -not [string]::Equals($dn.Kind, 'Scalar', [StringComparison]::Ordinal) -or -not [string]::Equals($dn.Type, 'String', [StringComparison]::Ordinal) -or
        -not [string]::Equals($dn.Value, $Snapshot.DistinguishedName, [StringComparison]::Ordinal)) {
        throw 'Raw: metadata/attribute DistinguishedName mismatch.'
    }
}

function Write-PraRawString {
    param([Xml.XmlWriter]$Writer,[AllowEmptyString()][string]$Value)
    if ($Value.Length -eq 0) { return }
    if (-not $script:PraRawEscape.IsMatch($Value)) { $Writer.WriteString($Value); return }
    # Escaping every underscore avoids _xHHHH_ ambiguity across buffer boundaries.
    # Encode UTF-16 surrogate code units too, including isolated surrogates, without XML loss.
    for ($offset=0; $offset -lt $Value.Length; $offset+=4096) {
        $chunk = $Value.Substring($offset,[Math]::Min(4096,$Value.Length-$offset))
        $escaped = $script:PraRawEscape.Replace($chunk,[Text.RegularExpressions.MatchEvaluator]{
            param($match)
            return ('_x{0:X4}_' -f [int][char]$match.Value[0])
        })
        $Writer.WriteString($escaped)
    }
}

function Write-PraRawElement {
    param([hashtable]$State,[string]$Tag,[AllowEmptyString()][string]$Name,[AllowNull()]$Value)
    $State.Writer.WriteStartElement($Tag,$script:PraRawNamespace)
    if ($Name) { $State.Writer.WriteStartAttribute('N'); Write-PraRawString $State.Writer $Name; $State.Writer.WriteEndAttribute() }
    if (-not [string]::Equals($Tag, 'Nil', [StringComparison]::Ordinal)) { Write-PraRawString $State.Writer $Value }
    $State.Writer.WriteEndElement()
}

function Write-PraRawObjectStart {
    param([hashtable]$State,[string]$Name='')
    $State.Writer.WriteStartElement('Obj',$script:PraRawNamespace)
    $State.Writer.WriteAttributeString('RefId',$State.RefId.ToString($script:PraRawCulture)); $State.RefId++
    if ($Name) { $State.Writer.WriteStartAttribute('N'); Write-PraRawString $State.Writer $Name; $State.Writer.WriteEndAttribute() }
}

function Write-PraRawNode {
    param([hashtable]$State,$Descriptor,[int]$Depth)
    # The elements of a node are written with direct writer calls (no helper function call per element), which keeps the cost of a node to a few calls.
    $writer = $State.Writer; $ns = $script:PraRawNamespace; $culture = $script:PraRawCulture; $escape = $script:PraRawEscape
    $writer.WriteStartElement('Obj',$ns); $writer.WriteAttributeString('RefId',$State.RefId.ToString($culture)); $State.RefId++
    $writer.WriteStartElement('MS',$ns)
    $writer.WriteStartElement('I32',$ns); $writer.WriteAttributeString('N','Depth'); $writer.WriteString($Depth.ToString($culture)); $writer.WriteEndElement()
    $text = $Descriptor.Kind
    $writer.WriteStartElement('S',$ns); $writer.WriteAttributeString('N','Kind')
    if ($text.Length -gt 0) { if ($escape.IsMatch($text)) { Write-PraRawString $writer $text } else { $writer.WriteString($text) } }
    $writer.WriteEndElement()
    $text = $Descriptor.Type
    $writer.WriteStartElement('S',$ns); $writer.WriteAttributeString('N','Type')
    if ($text.Length -gt 0) { if ($escape.IsMatch($text)) { Write-PraRawString $writer $text } else { $writer.WriteString($text) } }
    $writer.WriteEndElement()
    $text = $Descriptor.Value
    if ($null -eq $text) { $writer.WriteStartElement('Nil',$ns); $writer.WriteAttributeString('N','Value'); $writer.WriteEndElement() }
    else {
        $writer.WriteStartElement('S',$ns); $writer.WriteAttributeString('N','Value')
        if ($text.Length -gt 0) { if ($escape.IsMatch($text)) { Write-PraRawString $writer $text } else { $writer.WriteString($text) } }
        $writer.WriteEndElement()
    }
    $items = $Descriptor.Items
    $writer.WriteStartElement('I32',$ns); $writer.WriteAttributeString('N','Count'); $writer.WriteString($items.Count.ToString($culture)); $writer.WriteEndElement()
    $writer.WriteEndElement(); $writer.WriteEndElement()
    foreach ($item in $items) { Write-PraRawNode $State $item ($Depth+1) }
}

function Write-PraRawProgress {
    param($Context,$Snapshot,[int64]$Bytes,[string]$Stage)
    $name = $Snapshot.DistinguishedName
    $sam = $Snapshot.Attributes['SamAccountName']
    if ($null -ne $sam -and [string]::Equals($sam.Kind, 'Scalar', [StringComparison]::Ordinal) -and [string]::Equals($sam.Type, 'String', [StringComparison]::Ordinal)) { $name = $sam.Value }
    if ($name.Length -gt 128) { $name = $name.Substring(0,128) }
    $name = [regex]::Replace($name,'[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]','?')
    # The private memory of the process is read once a second, not for every object (the read takes milliseconds).
    if ($null -eq $script:PraRawMemoryClock -or $script:PraRawMemoryClock.ElapsedMilliseconds -ge 1000) {
        $process = [Diagnostics.Process]::GetCurrentProcess()
        try { $script:PraRawMemoryText = [Math]::Round($process.PrivateMemorySize64 / 1MB,1).ToString($script:PraRawCulture) }
        finally { $process.Dispose() }
        $script:PraRawMemoryClock = [Diagnostics.Stopwatch]::StartNew()
    }
    $private = $script:PraRawMemoryText
    Write-PraLog -Context $Context -Message "RAW $Stage | GUID=$($Snapshot.ObjectGUID) | name=$name | attributes=$($Snapshot.Attributes.Count) | privateMiB=$private | bytes=$Bytes" -Level Debug
}

function Write-PraRawCapture {
    <# .SYNOPSIS
    Creates an exclusive CLIXML stream in the caller's already-private directory. Never overwrites.
    With -Protection (Storage.Protect on) the stream is built in memory and written as a protected envelope: the clear file is never on disk.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions','',Justification='Mandatory immutable backup artifact; target mutation and private-directory approval belong to the caller.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context,[Parameter(Mandatory)][string]$LiteralPath,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Snapshots, $Protection = $null)
    if ($Snapshots.Count -eq 0) { throw 'Raw: empty snapshot sequence.' }
    $protect = ($null -ne $Protection -and -not [string]::Equals([string]$Protection.Mode, 'Off', [StringComparison]::Ordinal))
    $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($snapshot in $Snapshots) {
        Assert-PraRawSnapshot $snapshot
        if (-not $seen.Add($snapshot.ObjectGUID)) { throw 'Raw: duplicate snapshot GUID before write.' }
    }
    $path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LiteralPath)
    if (-not [IO.Directory]::Exists([IO.Path]::GetDirectoryName($path))) { throw 'Raw: private parent directory must already exist.' }
    if ($protect -and [IO.File]::Exists($path)) { throw 'Raw: the capture file already exists.' }
    $stream = if ($protect) { [IO.MemoryStream]::new() } else { [IO.FileStream]::new($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None,65536) }
    $writer = $null
    try {
        $settings = [Xml.XmlWriterSettings]::new(); $settings.Encoding = [Text.UTF8Encoding]::new($true)
        $settings.CloseOutput = $false; $settings.Indent = $false; $settings.CheckCharacters = $true
        $writer = [Xml.XmlWriter]::Create($stream,$settings)
        $state = @{Writer=$writer; RefId=[int64]0}
        $writer.WriteStartDocument(); $writer.WriteStartElement('Objs',$script:PraRawNamespace)
        $writer.WriteAttributeString('Version','1.1.0.1')
        foreach ($snapshot in $Snapshots) {
            Write-PraRawProgress $Context $snapshot $stream.Position 'WRITE BEGIN'
            Write-PraRawObjectStart $state; $writer.WriteStartElement('MS',$script:PraRawNamespace)
            foreach ($field in @('RawFormat','ObjectGUID','DistinguishedName','CapturedUtc')) {
                $value = if ([string]::Equals($field, 'RawFormat', [StringComparison]::Ordinal)) { $script:PraRawFormat } else { $snapshot.$field }
                Write-PraRawElement $state 'S' $field $value
            }
            Write-PraRawObjectStart $state 'Attributes'; $writer.WriteStartElement('DCT',$script:PraRawNamespace)
            $ns = $script:PraRawNamespace; $escape = $script:PraRawEscape
            foreach ($name in $snapshot.Attributes.Keys) {
                # An entry of the dictionary: the key and the value elements are written with direct writer calls.
                $writer.WriteStartElement('En',$ns)
                $writer.WriteStartElement('S',$ns); $writer.WriteAttributeString('N','Key')
                if ($name.Length -gt 0) { if ($escape.IsMatch($name)) { Write-PraRawString $writer $name } else { $writer.WriteString($name) } }
                $writer.WriteEndElement()
                $writer.WriteStartElement('Obj',$ns); $writer.WriteAttributeString('RefId',$state.RefId.ToString($script:PraRawCulture)); $state.RefId++
                $writer.WriteAttributeString('N','Value'); $writer.WriteStartElement('LST',$ns)
                Write-PraRawNode $state $snapshot.Attributes[$name] 0
                $writer.WriteEndElement(); $writer.WriteEndElement(); $writer.WriteEndElement()
            }
            $writer.WriteEndElement(); $writer.WriteEndElement(); $writer.WriteEndElement(); $writer.WriteEndElement()
            $writer.Flush()
            Write-PraRawProgress $Context $snapshot $stream.Position 'WRITE END'
        }
        $writer.WriteEndElement(); $writer.WriteEndDocument(); $writer.Flush()
        if ($protect) { Write-PraProtectedFile -Path $path -Stream $stream -Protection $Protection } else { $stream.Flush($true) }
    } finally {
        try { if ($null -ne $writer) { $writer.Dispose() } } finally { $stream.Dispose() }
    }
}

function ConvertFrom-PraRawString {
    param([AllowEmptyString()][string]$Value)
    if ($Value.IndexOf('_x',[StringComparison]::Ordinal) -lt 0) { return $Value }
    return $script:PraRawUnescape.Replace($Value,[Text.RegularExpressions.MatchEvaluator]{
        param($match)
        return [string][char][Convert]::ToInt32($match.Groups[1].Value,16)
    })
}

function Assert-PraRawXmlStart {
    param([Xml.XmlReader]$Reader,[string]$Tag,[string[]]$Attributes=@())
    $null = $Reader.MoveToContent()
    if ($Reader.NodeType -ne [Xml.XmlNodeType]::Element -or -not [string]::Equals($Reader.LocalName, $Tag, [StringComparison]::Ordinal) -or
        -not [string]::Equals($Reader.NamespaceURI, $script:PraRawNamespace, [StringComparison]::Ordinal)) {
        throw "Raw XML: expected $Tag, found $($Reader.NodeType)/$($Reader.LocalName)."
    }
    if ($Reader.MoveToFirstAttribute()) {
        do {
            if ([string]::Equals($Reader.Name, 'xmlns', [StringComparison]::Ordinal) -and [string]::Equals($Tag, 'Objs', [StringComparison]::Ordinal) -and
                [string]::Equals($Reader.Value, $script:PraRawNamespace, [StringComparison]::Ordinal)) { continue }
            if (-not [string]::Equals($Reader.NamespaceURI, '', [StringComparison]::Ordinal) -or [Array]::IndexOf($Attributes, $Reader.Name) -lt 0) { throw "Raw XML: unexpected attribute $($Reader.Name)." }
        } while ($Reader.MoveToNextAttribute())
        $null = $Reader.MoveToElement()
    }
}

function Read-PraRawStart {
    param([Xml.XmlReader]$Reader,[string]$Tag)
    # An element of the expected name and namespace without attribute is accepted here; any other one goes through Assert-PraRawXmlStart, which says what is wrong.
    if (-not ($Reader.MoveToContent() -eq [Xml.XmlNodeType]::Element -and $Reader.AttributeCount -eq 0 -and [string]::Equals($Reader.LocalName, $Tag, [StringComparison]::Ordinal) -and
            [string]::Equals($Reader.NamespaceURI, $script:PraRawNamespace, [StringComparison]::Ordinal))) { Assert-PraRawXmlStart $Reader $Tag }
    if ($Reader.IsEmptyElement) { throw "Raw XML: empty $Tag container." }
    $Reader.ReadStartElement()
}

function Read-PraRawEnd {
    param([Xml.XmlReader]$Reader,[string]$Tag)
    $null = $Reader.MoveToContent()
    if ($Reader.NodeType -ne [Xml.XmlNodeType]::EndElement -or -not [string]::Equals($Reader.LocalName, $Tag, [StringComparison]::Ordinal) -or
        -not [string]::Equals($Reader.NamespaceURI, $script:PraRawNamespace, [StringComparison]::Ordinal)) {
        throw "Raw XML: expected closing $Tag."
    }
    $Reader.ReadEndElement()
}

function Read-PraRawObjectStart {
    param([hashtable]$State,[string]$Name='')
    $reader = $State.Reader
    # The attributes an object has (RefId, and N when it is named) are checked here; any other shape goes through Assert-PraRawXmlStart, which says what is wrong.
    $null = $reader.MoveToContent(); $attributes = $reader.AttributeCount
    if (-not ($reader.NodeType -eq [Xml.XmlNodeType]::Element -and [string]::Equals($reader.LocalName, 'Obj', [StringComparison]::Ordinal) -and [string]::Equals($reader.NamespaceURI, $script:PraRawNamespace, [StringComparison]::Ordinal) -and
            $null -ne $reader.GetAttribute('RefId') -and (($Name.Length -eq 0 -and $attributes -eq 1) -or ($Name.Length -gt 0 -and $attributes -eq 2 -and $null -ne $reader.GetAttribute('N'))))) { Assert-PraRawXmlStart $reader 'Obj' @('RefId','N') }
    if (-not [string]::Equals($reader.GetAttribute('RefId'), $State.RefId.ToString($script:PraRawCulture), [StringComparison]::Ordinal) -or
        -not [string]::Equals((ConvertFrom-PraRawString ([string]$reader.GetAttribute('N'))), $Name, [StringComparison]::Ordinal) -or $reader.IsEmptyElement) {
        throw 'Raw XML: object identity/name/sequence invalid; shared references are forbidden.'
    }
    $State.RefId++; $reader.ReadStartElement()
}

function Read-PraRawElement {
    param([Xml.XmlReader]$Reader,[string]$Tag,[string]$Name)
    # A member element has the attribute N and no other: checked here, any other shape goes through Assert-PraRawXmlStart, which says what is wrong.
    $null = $Reader.MoveToContent()
    $member = $Reader.GetAttribute('N')
    if (-not ($Reader.NodeType -eq [Xml.XmlNodeType]::Element -and $Reader.AttributeCount -eq 1 -and $null -ne $member -and [string]::Equals($Reader.LocalName, $Tag, [StringComparison]::Ordinal) -and
            [string]::Equals($Reader.NamespaceURI, $script:PraRawNamespace, [StringComparison]::Ordinal))) { Assert-PraRawXmlStart $Reader $Tag @('N'); $member = [string]$Reader.GetAttribute('N') }
    if ($member.IndexOf('_x', [StringComparison]::Ordinal) -ge 0) { $member = ConvertFrom-PraRawString $member }
    if (-not [string]::Equals($member, $Name, [StringComparison]::Ordinal)) { throw "Raw XML: expected member $Name." }
    if ([string]::Equals($Tag, 'Nil', [StringComparison]::Ordinal)) {
        if (-not [string]::Equals($Reader.ReadElementContentAsString(), '', [StringComparison]::Ordinal)) { throw 'Raw XML: nonempty Nil.' }
        return $null
    }
    # One intrinsic scalar only; never materialize a snapshot XML string or the whole file.
    $value = $Reader.ReadElementContentAsString()
    if ([string]::Equals($Tag, 'S', [StringComparison]::Ordinal)) { return (ConvertFrom-PraRawString $value) }
    $number = [int]::Parse($value,$script:PraRawCulture)
    if (-not [string]::Equals($number.ToString($script:PraRawCulture), $value, [StringComparison]::Ordinal)) { throw 'Raw XML: noncanonical Int32.' }
    return $number
}

function Read-PraRawNode {
    param([hashtable]$State,[int]$Depth,[hashtable]$Budget)
    $Budget.Left--
    if ($Depth -gt $script:PraRawDepth -or $Budget.Left -lt 0) { throw 'Raw XML: descriptor depth/node limit.' }
    $reader = $State.Reader
    # The opening of the object and of its member list, the five members of a descriptor and the two closings are read here when they are exactly what the writer produces
    # (the right element, namespace, attributes, a text without escape); any other shape goes through the functions that check it and say what is wrong.
    $ns = $script:PraRawNamespace; $element = $script:PraXmlElement; $ordinal = $script:PraOrdinal
    $null = $reader.MoveToContent()
    if ($reader.NodeType -eq $element -and $reader.AttributeCount -eq 1 -and [string]::Equals($reader.LocalName, 'Obj', $ordinal) -and [string]::Equals($reader.NamespaceURI, $ns, $ordinal) -and
        [string]::Equals($reader.GetAttribute('RefId'), $State.RefId.ToString($script:PraRawCulture), $ordinal) -and -not $reader.IsEmptyElement) { $State.RefId++; $reader.ReadStartElement() }
    else { Read-PraRawObjectStart $State }
    $null = $reader.MoveToContent()
    if ($reader.NodeType -eq $element -and $reader.AttributeCount -eq 0 -and [string]::Equals($reader.LocalName, 'MS', $ordinal) -and [string]::Equals($reader.NamespaceURI, $ns, $ordinal) -and -not $reader.IsEmptyElement) { $reader.ReadStartElement() }
    else { Read-PraRawStart $reader 'MS' }
    $null = $reader.MoveToContent()
    if ($reader.NodeType -eq $element -and $reader.AttributeCount -eq 1 -and [string]::Equals($reader.LocalName, 'I32', $ordinal) -and [string]::Equals($reader.NamespaceURI, $ns, $ordinal) -and [string]::Equals($reader.GetAttribute('N'), 'Depth', $ordinal)) { $number = $reader.ReadElementContentAsString() }
    else { $number = [string](Read-PraRawElement $reader 'I32' 'Depth') }
    if (-not [string]::Equals($number, $Depth.ToString($script:PraRawCulture), $ordinal)) {
        $parsed = 0
        if ([int]::TryParse($number, $script:PraRawCulture, [ref]$parsed) -and $parsed -eq [int]$Depth) { throw 'Raw XML: noncanonical Int32.' }
        throw 'Raw XML: invalid descriptor preorder depth.'
    }
    $null = $reader.MoveToContent()
    if ($reader.NodeType -eq $element -and $reader.AttributeCount -eq 1 -and [string]::Equals($reader.LocalName, 'S', $ordinal) -and [string]::Equals($reader.NamespaceURI, $ns, $ordinal) -and [string]::Equals($reader.GetAttribute('N'), 'Kind', $ordinal)) { $kind = $reader.ReadElementContentAsString(); if ($kind.IndexOf('_x', $ordinal) -ge 0) { $kind = ConvertFrom-PraRawString $kind } }
    else { $kind = Read-PraRawElement $reader 'S' 'Kind' }
    $null = $reader.MoveToContent()
    if ($reader.NodeType -eq $element -and $reader.AttributeCount -eq 1 -and [string]::Equals($reader.LocalName, 'S', $ordinal) -and [string]::Equals($reader.NamespaceURI, $ns, $ordinal) -and [string]::Equals($reader.GetAttribute('N'), 'Type', $ordinal)) { $type = $reader.ReadElementContentAsString(); if ($type.IndexOf('_x', $ordinal) -ge 0) { $type = ConvertFrom-PraRawString $type } }
    else { $type = Read-PraRawElement $reader 'S' 'Type' }
    $null = $reader.MoveToContent(); $tag = $reader.LocalName
    if (-not ([string]::Equals($tag, 'S', $ordinal) -or [string]::Equals($tag, 'Nil', $ordinal))) { throw 'Raw XML: invalid descriptor value type.' }
    if ($reader.NodeType -eq $element -and $reader.AttributeCount -eq 1 -and [string]::Equals($reader.NamespaceURI, $ns, $ordinal) -and [string]::Equals($reader.GetAttribute('N'), 'Value', $ordinal) -and [string]::Equals($tag, 'S', $ordinal)) { $value = $reader.ReadElementContentAsString(); if ($value.IndexOf('_x', $ordinal) -ge 0) { $value = ConvertFrom-PraRawString $value } }
    else { $value = Read-PraRawElement $reader $tag 'Value' }
    $null = $reader.MoveToContent()
    if ($reader.NodeType -eq $element -and $reader.AttributeCount -eq 1 -and [string]::Equals($reader.LocalName, 'I32', $ordinal) -and [string]::Equals($reader.NamespaceURI, $ns, $ordinal) -and [string]::Equals($reader.GetAttribute('N'), 'Count', $ordinal)) {
        $number = $reader.ReadElementContentAsString(); $count = [int]::Parse($number, $script:PraRawCulture)
        if (-not [string]::Equals($count.ToString($script:PraRawCulture), $number, $ordinal)) { throw 'Raw XML: noncanonical Int32.' }
    }
    else { $count = Read-PraRawElement $reader 'I32' 'Count' }
    if ($count -lt 0 -or $count -gt $Budget.Left -or (-not [string]::Equals($kind, 'Collection', [StringComparison]::Ordinal) -and $count -ne 0)) { throw 'Raw XML: invalid item cardinality.' }
    $end = [Xml.XmlNodeType]::EndElement
    $null = $reader.MoveToContent()
    if ($reader.NodeType -eq $end -and [string]::Equals($reader.LocalName, 'MS', $ordinal) -and [string]::Equals($reader.NamespaceURI, $ns, $ordinal)) { $reader.ReadEndElement() } else { Read-PraRawEnd $reader 'MS' }
    $null = $reader.MoveToContent()
    if ($reader.NodeType -eq $end -and [string]::Equals($reader.LocalName, 'Obj', $ordinal) -and [string]::Equals($reader.NamespaceURI, $ns, $ordinal)) { $reader.ReadEndElement() } else { Read-PraRawEnd $reader 'Obj' }
    $items = [Collections.Generic.List[object]]::new()
    for ($i=0; $i -lt $count; $i++) { $items.Add((Read-PraRawNode $State ($Depth+1) $Budget)) }
    return ,([ordered]@{Kind=$kind; Type=$type; Value=$value; Items=[object[]]$items.ToArray()})
}

function Read-PraRawSnapshot {
    param([hashtable]$State)
    $reader = $State.Reader
    Read-PraRawObjectStart $State; Read-PraRawStart $reader 'MS'
    if (-not [string]::Equals((Read-PraRawElement $reader 'S' 'RawFormat'), $script:PraRawFormat, [StringComparison]::Ordinal)) { throw 'Raw XML: format marker mismatch.' }
    $guid = Read-PraRawElement $reader 'S' 'ObjectGUID'; $dn = Read-PraRawElement $reader 'S' 'DistinguishedName'
    $utc = Read-PraRawElement $reader 'S' 'CapturedUtc'
    Read-PraRawObjectStart $State 'Attributes'; Read-PraRawStart $reader 'DCT'
    $attributes = [ordered]@{}
    while ($reader.MoveToContent() -eq [Xml.XmlNodeType]::Element) {
        Read-PraRawStart $reader 'En'; $name = Read-PraRawElement $reader 'S' 'Key'
        if ([string]::IsNullOrEmpty($name) -or $attributes.Contains($name)) { throw 'Raw XML: duplicate/empty attribute name.' }
        Read-PraRawObjectStart $State 'Value'; Read-PraRawStart $reader 'LST'
        $attributes[$name] = Read-PraRawNode $State 0 @{Left=$script:PraRawNodes}
        Read-PraRawEnd $reader 'LST'; Read-PraRawEnd $reader 'Obj'; Read-PraRawEnd $reader 'En'
    }
    Read-PraRawEnd $reader 'DCT'; Read-PraRawEnd $reader 'Obj'; Read-PraRawEnd $reader 'MS'; Read-PraRawEnd $reader 'Obj'
    $snapshot = [pscustomobject][ordered]@{ObjectGUID=$guid; DistinguishedName=$dn; CapturedUtc=$utc; Attributes=$attributes}
    Assert-PraRawSnapshot $snapshot
    return $snapshot
}

function Assert-PraRawDescriptorEqual {
    param($Left,$Right,[string]$Name)
    foreach ($field in @('Kind','Type','Value')) {
        if (-not [object]::Equals($Left[$field],$Right[$field])) { throw "Raw: creation roundtrip mismatch, attribute=$Name field=$field." }
    }
    if ($Left.Items.Count -ne $Right.Items.Count) { throw "Raw: creation roundtrip item count mismatch, attribute=$Name." }
    for ($i=0; $i -lt $Left.Items.Count; $i++) { Assert-PraRawDescriptorEqual $Left.Items[$i] $Right.Items[$i] $Name }
}

function Assert-PraRawExpected {
    param($Actual,$Expected)
    foreach ($field in @('ObjectGUID','DistinguishedName','CapturedUtc')) {
        if (-not [object]::Equals($Actual.$field,$Expected.$field)) { throw "Raw: creation roundtrip metadata mismatch, $field." }
    }
    if ($Actual.Attributes.Count -ne $Expected.Attributes.Count) { throw 'Raw: creation roundtrip attribute count mismatch.' }
    $names = @($Expected.Attributes.Keys); $index = 0
    foreach ($name in $Actual.Attributes.Keys) {
        if (-not [string]::Equals($name, $names[$index], [StringComparison]::Ordinal)) { throw 'Raw: creation roundtrip attribute name/order mismatch.' }
        Assert-PraRawDescriptorEqual $Actual.Attributes[$name] $Expected.Attributes[$name] $name
        $index++
    }
}

function Assert-PraRawRecord {
    param($Snapshot,$Record)
    foreach ($field in @('DistinguishedName','CapturedUtc')) {
        $value = Get-PraRawMember $Record $field
        if ($null -ne $value -and -not [object]::Equals($value,$Snapshot.$field)) { throw "Raw/JSON: $field mismatch, GUID=$($Snapshot.ObjectGUID)." }
    }
    $states = Get-PraRawMember $Record 'Attributes'
    if ($null -eq $states) { return }
    $entries = if ($states -is [Collections.IDictionary]) { $states.GetEnumerator() } else { $states.PSObject.Properties }
    foreach ($entry in $entries) {
        $name = if ($states -is [Collections.IDictionary]) { $entry.Key } else { $entry.Name }
        if (-not $Snapshot.Attributes.Contains($name)) { throw "Raw/JSON: attribute not captured, $name." }
        $state = $entry.Value; $descriptor = $Snapshot.Attributes[$name]
        $present = -not [string]::Equals($descriptor.Kind, 'Null', [StringComparison]::Ordinal) -and
            -not ([string]::Equals($descriptor.Kind, 'Collection', [StringComparison]::Ordinal) -and $descriptor.Items.Count -eq 0) -and
            -not ([string]::Equals($descriptor.Kind, 'Binary', [StringComparison]::Ordinal) -and $descriptor.Value.Length -eq 0) -and
            -not ([string]::Equals($descriptor.Kind, 'Scalar', [StringComparison]::Ordinal) -and [string]::Equals($descriptor.Type, 'String', [StringComparison]::Ordinal) -and $descriptor.Value.Length -eq 0)
        $storedPresent = Get-PraRawMember $state 'Present'
        if ($storedPresent -isnot [bool] -or (-not (Test-PraOrdinalIgnoreCaseEqual $storedPresent $present))) { throw "Raw/JSON: presence mismatch, attribute=$name." }
        $stored = Get-PraRawMember $state 'Value'; $kind = Get-PraRawMember $state 'Kind'
        if (-not $present) {
            if ($null -ne $stored) { throw "Raw/JSON: absent value mismatch, attribute=$name." }
            continue
        }
        if ([string]::Equals($kind, 'MultiString', [StringComparison]::Ordinal)) {
            $values = [Collections.Generic.List[string]]::new()
            $items = if ([string]::Equals($descriptor.Kind, 'Collection', [StringComparison]::Ordinal)) { $descriptor.Items } else { ,$descriptor }
            foreach ($item in $items) {
                if (-not [string]::Equals($item.Kind, 'Scalar', [StringComparison]::Ordinal) -or -not [string]::Equals($item.Type, 'String', [StringComparison]::Ordinal)) { throw "Raw/JSON: MultiString type mismatch, $name." }
                $values.Add($item.Value)
            }
            # Ordinal order on both sides (Sort-Object uses the culture collation, which ties look-alike strings in an arbitrary order).
            $actual = $values.ToArray(); [Array]::Sort($actual, [StringComparer]::Ordinal)
            $expected = @($stored); $expectedKeys = [string[]]@($expected | ForEach-Object { [string]$_ }); [Array]::Sort([Array]$expectedKeys, [Array]$expected, [Collections.IComparer][StringComparer]::Ordinal)
            if ($actual.Count -ne $expected.Count) { throw "Raw/JSON: MultiString count mismatch, $name." }
            for ($i=0; $i -lt $actual.Count; $i++) {
                if (-not [object]::Equals($actual[$i],$expected[$i])) { throw "Raw/JSON: MultiString value mismatch, $name." }
            }
            continue
        }
        $scalar = $descriptor
        if ([string]::Equals($scalar.Kind, 'Collection', [StringComparison]::Ordinal) -and $scalar.Items.Count -eq 1) { $scalar = $scalar.Items[0] }
        $actual = $null
        # Ordinal membership first: after it, $kind is exactly one of the literals below, so the switch cannot match a look-alike.
        if ($null -eq $kind -or -not $script:PraRawRestoreKinds.Contains([string]$kind)) { throw "Raw/JSON: unknown restoration kind, attribute=$name." }
        switch -CaseSensitive ($kind) {
            'Bytes' { if ([string]::Equals($descriptor.Kind, 'Binary', [StringComparison]::Ordinal)) { $actual = $descriptor.Value } }
            'String' { if ([string]::Equals($scalar.Kind, 'Scalar', [StringComparison]::Ordinal) -and [string]::Equals($scalar.Type, 'String', [StringComparison]::Ordinal)) { $actual = $scalar.Value } }
            'Bool' { if ([string]::Equals($scalar.Kind, 'Scalar', [StringComparison]::Ordinal) -and [string]::Equals($scalar.Type, 'Boolean', [StringComparison]::Ordinal)) { $actual = [string]::Equals($scalar.Value, 'true', [StringComparison]::Ordinal) } }
            { [string]::Equals($_, 'Int', [StringComparison]::Ordinal) -or [string]::Equals($_, 'Long', [StringComparison]::Ordinal) } {
                if ([string]::Equals($scalar.Kind, 'Scalar', [StringComparison]::Ordinal) -and $script:PraRawIntegerTypes.Contains($scalar.Type)) {
                    $actual = ([int64]::Parse($scalar.Value,$script:PraRawCulture)).ToString($script:PraRawCulture)
                    if ([string]::Equals($kind, 'Int', [StringComparison]::Ordinal)) { $null = [int32]::Parse($actual,$script:PraRawCulture) }
                }
            }
            default { throw "Raw/JSON: unknown restoration kind, attribute=$name." }
        }
        if ($null -eq $actual -or -not [object]::Equals($actual,$stored)) { throw "Raw/JSON: typed value mismatch, attribute=$name." }
    }
    $usn = Get-PraRawMember $Record 'CapturedUsnChanged'
    if ($null -ne $usn) {
        $descriptor = $Snapshot.Attributes['uSNChanged']
        if ($null -eq $descriptor -or -not [string]::Equals($descriptor.Kind, 'Scalar', [StringComparison]::Ordinal) -or -not [string]::Equals($descriptor.Value, $usn, [StringComparison]::Ordinal)) { throw 'Raw/JSON: uSNChanged mismatch.' }
    }
}

function Skip-PraLegacyValue {
    param([Xml.XmlReader]$Reader)
    $null = $Reader.MoveToContent(); $depth = $Reader.Depth
    if ($Reader.NodeType -ne [Xml.XmlNodeType]::Element) { throw 'Legacy CLIXML: expected value.' }
    while ($true) {
        if ($Reader.Depth -gt 256) { throw 'Legacy CLIXML: XML depth exceeds 256; no graph inflation fallback.' }
        if ($Reader.NodeType -eq [Xml.XmlNodeType]::Element) {
            if (-not [string]::Equals($Reader.NamespaceURI, $script:PraRawNamespace, [StringComparison]::Ordinal) -or -not $script:PraLegacyElementNames.Contains($Reader.LocalName)) { throw 'Legacy CLIXML: unsupported XML node.' }
            if ([string]::Equals($Reader.LocalName, 'BA', [StringComparison]::Ordinal)) {
                $buffer = [byte[]]::new(4096)
                while ($Reader.ReadElementContentAsBase64($buffer,0,$buffer.Length) -gt 0) { }
                if ($Reader.Depth -le $depth) { return }
                continue
            }
            if ($Reader.Depth -eq $depth -and $Reader.IsEmptyElement) { $null = $Reader.Read(); return }
        } elseif ($Reader.NodeType -eq [Xml.XmlNodeType]::EndElement -and $Reader.Depth -eq $depth) {
            $null = $Reader.Read(); return
        }
        if (-not $Reader.Read()) { throw 'Legacy CLIXML: truncated value.' }
    }
}

function Add-PraRawIdentity {
    param([hashtable]$State,[string]$Guid)
    $key = ([guid]::Parse($Guid)).ToString('D')
    if ([string]::Equals($key, [guid]::Empty.ToString('D'), [StringComparison]::Ordinal) -or -not $State.Records.ContainsKey($key) -or -not $State.Seen.Add($key)) {
        throw "Raw/JSON: unexpected/duplicate logical user GUID=$key."
    }
    $State.Guids.Add($key)
}

function Read-PraLegacyReference {
    param([hashtable]$State)
    $reader = $State.Reader
    Assert-PraRawXmlStart $reader 'Ref' @('RefId','N')
    $id = $reader.GetAttribute('RefId')
    if ($null -eq $id -or -not $State.Identities.ContainsKey($id)) {
        throw 'Legacy CLIXML: identity reference cannot be proven without graph inflation; rejected.'
    }
    if (-not $reader.IsEmptyElement) { throw 'Legacy CLIXML: nonempty identity reference.' }
    $null = $reader.Read()
    return $State.Identities[$id]
}

function Read-PraLegacyObject {
    param([hashtable]$State,[bool]$AllowWrapper)
    $reader = $State.Reader
    Assert-PraRawXmlStart $reader 'Obj' @('RefId','N')
    $refId = $reader.GetAttribute('RefId')
    if ($null -eq $refId -or $refId -cnotmatch '^(0|[1-9][0-9]*)\z' -or $reader.IsEmptyElement) { throw 'Legacy CLIXML: invalid logical object.' }
    $reader.ReadStartElement(); $guid = $null; $wrapper = $false; $members = $false
    while ($reader.MoveToContent() -eq [Xml.XmlNodeType]::Element) {
        # The element name is mapped to a closed token with ordinal comparers; the switch only ever sees our own tokens.
        $localName = $reader.LocalName
        $legacyToken = if ($script:PraLegacySkipNames.Contains($localName)) { 'Skip' }
            elseif ([string]::Equals($localName, 'LST', [StringComparison]::Ordinal)) { 'LST' }
            elseif ($script:PraLegacyMemberNames.Contains($localName)) { 'Members' }
            else { '' }
        switch -CaseSensitive ($legacyToken) {
            'Skip' { Skip-PraLegacyValue $reader }
            'LST' {
                if (-not $AllowWrapper -or $wrapper -or $members) { throw 'Legacy CLIXML: ambiguous/nested user wrapper.' }
                $wrapper = $true; Read-PraRawStart $reader 'LST'
                while ($reader.MoveToContent() -eq [Xml.XmlNodeType]::Element) {
                    if ([string]::Equals($reader.LocalName, 'Ref', [StringComparison]::Ordinal)) { Add-PraRawIdentity $State (Read-PraLegacyReference $State) }
                    elseif ([string]::Equals($reader.LocalName, 'Obj', [StringComparison]::Ordinal)) { $null = Read-PraLegacyObject $State $false }
                    else { throw 'Legacy CLIXML: non-object logical user in wrapper.' }
                }
                Read-PraRawEnd $reader 'LST'
            }
            'Members' {
                if ($wrapper) { throw 'Legacy CLIXML: wrapper also has user properties.' }
                $members = $true; $container = $reader.LocalName
                Assert-PraRawXmlStart $reader $container
                if ($reader.IsEmptyElement) { $reader.ReadStartElement(); continue }
                $reader.ReadStartElement()
                while ($reader.MoveToContent() -eq [Xml.XmlNodeType]::Element) {
                    $name = ConvertFrom-PraRawString ([string]$reader.GetAttribute('N'))
                    if ([string]::Equals($name, 'ObjectGUID', [StringComparison]::OrdinalIgnoreCase)) {
                        if ($null -ne $guid) { throw 'Legacy CLIXML: duplicate direct ObjectGUID.' }
                        if ([string]::Equals($reader.LocalName, 'G', [StringComparison]::Ordinal)) {
                            Assert-PraRawXmlStart $reader 'G' @('N')
                            $guid = ([guid]::Parse($reader.ReadElementContentAsString())).ToString('D')
                        } elseif ([string]::Equals($reader.LocalName, 'Ref', [StringComparison]::Ordinal)) { $guid = Read-PraLegacyReference $State }
                        else { throw 'Legacy CLIXML: identity is not a direct typed GUID or provable reference; rejected.' }
                    } else { Skip-PraLegacyValue $reader }
                }
                Read-PraRawEnd $reader $container
            }
            default { throw 'Legacy CLIXML: unrecognized logical user/wrapper structure.' }
        }
    }
    Read-PraRawEnd $reader 'Obj'
    if (-not $wrapper) {
        if ($null -eq $guid) { throw 'Legacy CLIXML: logical user has no direct ObjectGUID; nested ACL GUIDs do not count.' }
        if ($State.Identities.ContainsKey($refId)) { throw 'Legacy CLIXML: ambiguous logical RefId.' }
        $State.Identities[$refId] = $guid
        Add-PraRawIdentity $State $guid
    }
    return $wrapper
}

function Test-PraRawCapture {
    <# .SYNOPSIS
    Streams to EOF, validates the closed codec or legacy logical identities, returns only a receipt.
    .DESCRIPTION
    ExpectedSnapshots adds lossless creation-time comparison. Records.Attributes is independently
    compared to the typed restoration JSON. Legacy never deserializes or inflates a native graph.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Context,[Parameter(Mandatory)][string]$LiteralPath,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Records,
        [Parameter(Mandatory)][AllowEmptyString()][string]$RawFormat,
        [AllowEmptyCollection()][object[]]$ExpectedSnapshots)
    if (-not ([string]::Equals($RawFormat, '', [StringComparison]::Ordinal) -or [string]::Equals($RawFormat, $script:PraRawFormat, [StringComparison]::Ordinal))) { throw "Raw: unsupported format '$RawFormat'." }
    if ($Records.Count -eq 0) { throw 'Raw: empty Records.' }
    $recordMap = @{}; $expectedMap = @{}
    foreach ($record in $Records) {
        $key = ([guid]::Parse([string](Get-PraRawMember $record 'ObjectGUID'))).ToString('D')
        if ([string]::Equals($key, [guid]::Empty.ToString('D'), [StringComparison]::Ordinal) -or $recordMap.ContainsKey($key)) { throw 'Raw: invalid/duplicate JSON GUID.' }
        $recordMap[$key] = $record
    }
    $compare = $PSBoundParameters.ContainsKey('ExpectedSnapshots')
    if ($compare) {
        if ([string]::Equals($RawFormat, '', [StringComparison]::Ordinal) -or $ExpectedSnapshots.Count -ne $Records.Count) { throw 'Raw: ExpectedSnapshots format/cardinality mismatch.' }
        foreach ($snapshot in $ExpectedSnapshots) {
            Assert-PraRawSnapshot $snapshot
            if ($expectedMap.ContainsKey($snapshot.ObjectGUID) -or -not $recordMap.ContainsKey($snapshot.ObjectGUID)) { throw 'Raw: duplicate/unexpected expected GUID.' }
            $expectedMap[$snapshot.ObjectGUID] = $snapshot
        }
    }
    $path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($LiteralPath)
    $stream = [IO.FileStream]::new($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read,65536)
    $signature = New-Object byte[] 7
    $isProtected = ($stream.Read($signature,0,7) -eq 7 -and [string]::Equals([Text.Encoding]::ASCII.GetString($signature), 'PRAPROT', [StringComparison]::Ordinal))
    if ($isProtected) { $stream.Dispose(); $stream = Open-PraContentStream -Path $path } else { [void]$stream.Seek(0,[IO.SeekOrigin]::Begin) }
    $reader = $null
    try {
        $settings = [Xml.XmlReaderSettings]::new(); $settings.DtdProcessing = [Xml.DtdProcessing]::Prohibit
        $settings.XmlResolver = $null; $settings.CloseInput = $false; $settings.IgnoreWhitespace = $false
        $settings.CheckCharacters = $true; $settings.ConformanceLevel = [Xml.ConformanceLevel]::Document
        $reader = [Xml.XmlReader]::Create($stream,$settings)
        Assert-PraRawXmlStart $reader 'Objs' @('Version')
        if (-not [string]::Equals($reader.GetAttribute('Version'), '1.1.0.1', [StringComparison]::Ordinal) -or $reader.IsEmptyElement) { throw 'Raw: invalid/empty CLIXML root.' }
        $reader.ReadStartElement()
        $state = @{Reader=$reader; RefId=[int64]0; Records=$recordMap; Guids=[Collections.Generic.List[string]]::new();
            Seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal); Identities=@{}}
        $wrapper = $false; $topCount = 0
        while ($reader.MoveToContent() -eq [Xml.XmlNodeType]::Element) {
            if ([string]::Equals($RawFormat, $script:PraRawFormat, [StringComparison]::Ordinal)) {
                $snapshot = Read-PraRawSnapshot $state
                Add-PraRawIdentity $state $snapshot.ObjectGUID
                Assert-PraRawRecord $snapshot $recordMap[$snapshot.ObjectGUID]
                if ($compare) { Assert-PraRawExpected $snapshot $expectedMap[$snapshot.ObjectGUID] }
                Write-PraRawProgress $Context $snapshot $stream.Position 'READ VERIFIED'
                $snapshot = $null
            } else {
                if ($wrapper) { throw 'Legacy CLIXML: wrapper mixed with root sequence.' }
                if ([string]::Equals($reader.LocalName, 'Ref', [StringComparison]::Ordinal)) { Add-PraRawIdentity $state (Read-PraLegacyReference $state) }
                else { $wrapper = Read-PraLegacyObject $state ($topCount -eq 0) }
                $topCount++
            }
        }
        Read-PraRawEnd $reader 'Objs'
        # Reading past the root is essential: reject a truncated/malformed trailing document.
        $null = $reader.MoveToContent()
        if (-not $reader.EOF) { throw 'Raw: trailing XML content.' }
        if ($state.Guids.Count -ne $Records.Count) { throw 'Raw/JSON: logical user count mismatch.' }
        return [pscustomobject]@{Count=$state.Guids.Count; ObjectGuids=[string[]]$state.Guids.ToArray();
            Format=$RawFormat; Bytes=[int64]$stream.Length}
    } finally {
        try { if ($null -ne $reader) { $reader.Dispose() } } finally { $stream.Dispose() }
    }
}

Export-ModuleMember -Function ConvertTo-PraRawSnapshot,Write-PraRawCapture,Test-PraRawCapture
