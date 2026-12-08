#Requires -Version 7.6
<#
.SYNOPSIS
    PRA Remote Mailbox - Active Directory engine: targets, plans, backups, AD writes, proofs, sync.

.DESCRIPTION
    Every AD read and write of the tool is in this module. Regions, in the order of an execution:

        1. Receipts and files      validated backups kept in memory, SHA-256, immutable files, journal
        2. Directory reads         DC connection, users, groups, targets of the scope
        3. Attribute states        typed values stored in the backups, comparison, display
        4. Shared permissions      FullAccess / SendAs / SendOnBehalf read from AD, CSV or a group
        5. Plans                   New-PraPlan: what will change for one object (read only)
        6. Backups and proofs      Save-PraBatch, Import-PraBackup, Import-PraProof
        7. Writes                  Invoke-PraAdPreview, Invoke-PraAdBatch (the only AD writes)
        8. Entra Connect           Invoke-PraSync (local or remote delta cycle)

    Safety contract:
      - every target is read and planned before the first write;
      - a complete backup (typed JSON + data-only CLIXML + SHA-256) of the whole batch is written,
        closed and re-read before the first write;
      - before each write the current AD state is compared with the backup (uSNChanged, DN, values);
      - the first error stops the batch: no next object, no sync, no cloud write, no automatic rollback;
      - after the writes, a State file (AD proof) records what was verified; the cloud phase and
        Finalize rely on it.

.NOTES
    Author  : Nicolas Fabert
    Version : 3.3.1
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

Import-Module (Join-Path $PSScriptRoot 'PRA.Backup.psm1') -ErrorAction Stop
# Validated receipts and permission caches are attached to the run context; they are released with it.
$script:ReceiptRegistries = New-Object 'Runtime.CompilerServices.ConditionalWeakTable[object,object]'
$script:PermissionCaches = New-Object 'Runtime.CompilerServices.ConditionalWeakTable[object,object]'
# Attributes managed by the tool and their stored type. The typed JSON is what Recover restores;
# the CLIXML keeps every value returned by AD (audit, manual recovery).
$script:AttributeKinds = [ordered]@{
    homeMDB='String'; homeMTA='String'; msExchHomeServerName='String'; msExchMailboxGuid='Bytes'
    mDBUseDefaults='Bool'; msExchRecipientDisplayType='Int'; msExchRecipientTypeDetails='Long'
    msExchRemoteRecipientType='Long'; targetAddress='String'; proxyAddresses='MultiString'
}
# Bounds of the list of X500 addresses expected in Exchange Online (record field ExpectedX500): count and length of one value.
$script:MaxExpectedX500 = 2000
$script:MaxExpectedX500Length = 2048
# Display names of msExchRecipientTypeDetails values (console only).
$script:RecipientTypeNames = @{
    '1'='UserMailbox'; '4'='SharedMailbox'; '16'='RoomMailbox'; '32'='EquipmentMailbox'; '128'='MailUser'
    '2147483648'='RemoteUserMailbox'; '8589934592'='RemoteRoomMailbox'; '17179869184'='RemoteEquipmentMailbox'; '34359738368'='RemoteSharedMailbox'
}

#region 1. Receipts and files ----------------------------------------------------------------

function Write-PraMemoryStage {
    <# Log only: stage of a backup and private memory of the process (large batches). #>
    [CmdletBinding()]
    param([hashtable]$Context, [string]$Stage, [string]$Identity = '', [string]$Detail = '')
    # The memory of the process is read once a second at most (the read takes milliseconds and the trace is called for every object).
    if ($null -eq $script:MemoryClock -or $script:MemoryClock.ElapsedMilliseconds -ge 1000) {
        $process = [Diagnostics.Process]::GetCurrentProcess()
        try { $script:MemoryText = [math]::Round(($process.PrivateMemorySize64 / 1MB), 1).ToString([Globalization.CultureInfo]::InvariantCulture) } finally { $process.Dispose() }
        $script:MemoryClock = [Diagnostics.Stopwatch]::StartNew()
    }
    $privateMiB = $script:MemoryText
    Write-PraLog -Context $Context -Message ("BACKUP/AD | $Stage | GUID=$Identity | $Detail | PrivateMiB=$privateMiB | Process64Bit=$([Environment]::Is64BitProcess)") -Level Debug
}

function Get-PraReceiptRegistry {
    <# Validated backups ("receipts") of this run. #>
    [CmdletBinding()]
    param([hashtable]$Context)
    $registry = $null
    if (-not $script:ReceiptRegistries.TryGetValue($Context, [ref]$registry)) {
        $registry = New-Object 'Collections.Generic.List[object]'
        $script:ReceiptRegistries.Add($Context, $registry)
    }
    return ,$registry
}

function Write-PraDataFingerprint {
    <#
    .SYNOPSIS
        Structural SHA-256 of closed JSON data (strings, numbers, arrays, dictionaries, note properties).
        Used to detect a change of a validated backup in memory. Any other type is refused.
    #>
    param([hashtable]$State, [AllowNull()]$Value, [int]$Depth = 0)
    if ($Depth -gt 64) { throw 'Receipt data too deep or cyclic.' }
    $State.Nodes++
    if ($State.Nodes -gt 10000000) { throw 'Receipt data too large.' }
    $writer = $State.Writer
    if ($null -eq $Value) { $writer.Write([byte]0); return }
    if ($Value -is [string]) {
        $writer.Write([byte]1); $writer.Write([int]$Value.Length)
        for ($offset = 0; $offset -lt $Value.Length; $offset += 1024) {
            $count = [math]::Min(1024, $Value.Length - $offset)
            $Value.CopyTo($offset, $State.Characters, 0, $count)
            [Buffer]::BlockCopy($State.Characters, 0, $State.Bytes, 0, ($count * 2))
            $writer.Write($State.Bytes, 0, ($count * 2))
        }
        return
    }
    if ($Value -is [bool]) { $writer.Write([byte]2); $writer.Write([bool]$Value); return }
    if ($Value -is [int]) { $writer.Write([byte]3); $writer.Write([int]$Value); return }
    if ($Value -is [long]) { $writer.Write([byte]4); $writer.Write([long]$Value); return }
    if ($Value -is [double]) { $writer.Write([byte]5); $writer.Write([double]$Value); return }
    if ($Value -is [decimal]) { $writer.Write([byte]6); foreach ($bits in [decimal]::GetBits($Value)) { $writer.Write([int]$bits) }; return }
    if ($Value -is [array]) {
        if ($Value.Rank -ne 1) { throw 'Unsupported array in a receipt.' }
        $writer.Write([byte]7); $writer.Write([int]$Value.Length)
        foreach ($item in $Value) {
            # Permission lists dominate large receipts. Keep the same wire bytes and limits
            # without creating an advanced-function invocation for every individual string.
            if ($item -is [string]) {
                if ($Depth -ge 64) { throw 'Receipt data too deep or cyclic.' }
                $State.Nodes++
                if ($State.Nodes -gt 10000000) { throw 'Receipt data too large.' }
                $writer.Write([byte]1); $writer.Write([int]$item.Length)
                for ($offset = 0; $offset -lt $item.Length; $offset += 1024) {
                    $count = [math]::Min(1024, $item.Length - $offset)
                    $item.CopyTo($offset, $State.Characters, 0, $count)
                    [Buffer]::BlockCopy($State.Characters, 0, $State.Bytes, 0, ($count * 2))
                    $writer.Write($State.Bytes, 0, ($count * 2))
                }
            }
            elseif ($null -eq $item) {
                if ($Depth -ge 64) { throw 'Receipt data too deep or cyclic.' }
                $State.Nodes++
                if ($State.Nodes -gt 10000000) { throw 'Receipt data too large.' }
                $writer.Write([byte]0)
            }
            else { Write-PraDataFingerprint -State $State -Value $item -Depth ($Depth + 1) }
        }
        return
    }
    if ($Value -is [hashtable] -or $Value -is [Collections.Specialized.OrderedDictionary]) {
        $writer.Write([byte]8); $writer.Write([int]$Value.Count)
        foreach ($entry in $Value.GetEnumerator()) {
            if ($entry.Key -isnot [string]) { throw 'Non-text key in a receipt.' }
            Write-PraDataFingerprint -State $State -Value $entry.Key -Depth ($Depth + 1)
            Write-PraDataFingerprint -State $State -Value $entry.Value -Depth ($Depth + 1)
        }
        return
    }
    if ($Value.PSObject.BaseObject -is [Management.Automation.PSCustomObject]) {
        $properties = @($Value.PSObject.Properties)
        $writer.Write([byte]9); $writer.Write([int]$properties.Count)
        foreach ($property in $properties) {
            if ($property.MemberType -ne [Management.Automation.PSMemberTypes]::NoteProperty) { throw 'Executable property not allowed in a receipt.' }
            # The name and a text value are written here, with the same bytes and limits as a call for each, to spare a call per value.
            $text = [string]$property.Name
            if ($Depth -ge 64) { throw 'Receipt data too deep or cyclic.' }
            $State.Nodes++
            if ($State.Nodes -gt 10000000) { throw 'Receipt data too large.' }
            $writer.Write([byte]1); $writer.Write([int]$text.Length)
            for ($offset = 0; $offset -lt $text.Length; $offset += 1024) {
                $count = [math]::Min(1024, $text.Length - $offset)
                $text.CopyTo($offset, $State.Characters, 0, $count)
                [Buffer]::BlockCopy($State.Characters, 0, $State.Bytes, 0, ($count * 2))
                $writer.Write($State.Bytes, 0, ($count * 2))
            }
            $child = $property.Value
            if ($child -is [string]) {
                if ($Depth -ge 64) { throw 'Receipt data too deep or cyclic.' }
                $State.Nodes++
                if ($State.Nodes -gt 10000000) { throw 'Receipt data too large.' }
                $writer.Write([byte]1); $writer.Write([int]$child.Length)
                for ($offset = 0; $offset -lt $child.Length; $offset += 1024) {
                    $count = [math]::Min(1024, $child.Length - $offset)
                    $child.CopyTo($offset, $State.Characters, 0, $count)
                    [Buffer]::BlockCopy($State.Characters, 0, $State.Bytes, 0, ($count * 2))
                    $writer.Write($State.Bytes, 0, ($count * 2))
                }
            }
            elseif ($child -is [bool]) {
                if ($Depth -ge 64) { throw 'Receipt data too deep or cyclic.' }
                $State.Nodes++
                if ($State.Nodes -gt 10000000) { throw 'Receipt data too large.' }
                $writer.Write([byte]2); $writer.Write([bool]$child)
            }
            else { Write-PraDataFingerprint -State $State -Value $child -Depth ($Depth + 1) }
        }
        return
    }
    throw "Type not allowed in a receipt (data only): $($Value.GetType().FullName)"
}

function Get-PraDataFingerprint {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Data)
    $hash = [Security.Cryptography.SHA256]::Create()
    $crypto = New-Object Security.Cryptography.CryptoStream([IO.Stream]::Null, $hash, [Security.Cryptography.CryptoStreamMode]::Write)
    $writer = New-Object IO.BinaryWriter($crypto, (New-Object Text.UTF8Encoding($false)), $true)
    try {
        $state = @{ Writer=$writer; Characters=(New-Object char[] 1024); Bytes=(New-Object byte[] 2048); Nodes=0L }
        Write-PraDataFingerprint -State $state -Value $Data
        $writer.Flush(); $crypto.FlushFinalBlock()
        return ([BitConverter]::ToString($hash.Hash)).Replace('-', '').ToLowerInvariant()
    }
    finally { $writer.Dispose(); $crypto.Dispose(); $hash.Dispose() }
}

# A backup that is checked before every write is checked in two ways. Cheap, for each write: the fields of the receipt, the fingerprint of the record about to be
# written, and the length and the last write time of the three files. Complete, at the boundaries of a batch and after this many cheap checks: the fingerprint of
# every record and the SHA-256 of the files.
$script:ReceiptFileHashEvery = 200

$script:LogEscape = [regex]::new('[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\\"]')
$script:MemoryClock = $null
$script:MemoryText = ''

function Get-PraFileStamp {
    <# Length and last write time (UTC ticks) of a file, as text; 'missing' when it is not there. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $info = New-Object IO.FileInfo $Path
    if (-not $info.Exists) { return 'missing' }
    return ('{0}|{1}' -f $info.Length, $info.LastWriteTimeUtc.Ticks)
}

function Get-PraReceiptEnvelope {
    <# The fields of a backup other than its records, as an ordered dictionary that Get-PraDataFingerprint accepts. A member that is not a plain value is refused without being read. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Data)
    $envelope = [ordered]@{}
    foreach ($property in $Data.PSObject.Properties) {
        if ([string]::Equals($property.Name, 'Records', [StringComparison]::Ordinal)) { continue }
        if ($property.MemberType -ne [Management.Automation.PSMemberTypes]::NoteProperty) { throw 'Executable property not allowed in a receipt.' }
        $envelope[[string]$property.Name] = $property.Value
    }
    return $envelope
}

function Add-PraValidatedReceipt {
    <# Remembers a backup validated in this run, with its hashes, the stamps of its files, the fingerprint of its fields and the fingerprint of each record. #>
    [CmdletBinding()]
    param([hashtable]$Context, $Receipt, [string]$RawPath = '', [string]$RawHash = '')
    $data = $Receipt.Data
    $recordsArray = $data.Records
    if ($recordsArray -isnot [object[]]) { throw 'Backup records are not a list.' }
    $fingerprints = New-Object 'Collections.Generic.Dictionary[string,string]' ([StringComparer]::OrdinalIgnoreCase)
    $positions = New-Object 'Collections.Generic.Dictionary[string,int]' ([StringComparer]::OrdinalIgnoreCase)
    for ($position = 0; $position -lt $recordsArray.Length; $position++) {
        $key = [string]$recordsArray[$position].ObjectGuid
        $positions[$key] = $position
        $fingerprints[$key] = Get-PraDataFingerprint -Data $recordsArray[$position]
    }
    $schema = [int](Get-PraValue $data 'SchemaVersion' 1)
    $entry = [pscustomobject]@{
        Receipt=$Receipt; Data=$data; Path=[string]$Receipt.Path; Hash=[string]$Receipt.Hash
        RawPath=$RawPath; RawHash=$RawHash; Environment=[string]$data.Environment
        SchemaVersion=$schema; RawFormat=[string](Get-PraValue $data 'RawFormat' '')
        Operation=[string]$data.Operation; Legacy=[bool]$Receipt.Legacy
        RecordsArray=$recordsArray; RecordRefs=[object[]]$recordsArray.Clone(); Positions=$positions; Fingerprints=$fingerprints
        EnvelopeFingerprint=(Get-PraDataFingerprint -Data (Get-PraReceiptEnvelope -Data $data))
        JsonStamp=(Get-PraFileStamp -Path ([string]$Receipt.Path))
        SidecarStamp=$(if ($schema -ge 2) { Get-PraFileStamp -Path ([string]$Receipt.Path + '.sha256') } else { '' })
        RawStamp=$(if ($schema -ge 2) { Get-PraFileStamp -Path $RawPath } else { '' })
        ChecksSinceFileHash=0
    }
    $registry = Get-PraReceiptRegistry -Context $Context
    $registry.Add($entry)
}

function Get-PraReceiptEntry {
    [CmdletBinding()]
    param([hashtable]$Context, $Receipt)
    $registry = Get-PraReceiptRegistry -Context $Context
    foreach ($entry in $registry) { if ([object]::ReferenceEquals($entry.Receipt, $Receipt)) { return $entry } }
    throw 'Backup not validated in this run: a complete validation is required.'
}

function Assert-PraReceiptIntegrity {
    <#
    .SYNOPSIS
        The backup is unchanged in memory and on disk (JSON, .sha256, CLIXML) since its validation.
    .DESCRIPTION
        -Full: the fingerprint of every record and the SHA-256 of the three files. Without it: the fields of the receipt, the record of -ObjectGuid, and the length and
        last write time of the three files; the SHA-256 of the files is computed again after every ReceiptFileHashEvery checks of that kind.
        -WithoutRecord (with an object): the same, but the record of the object is only looked for, not fingerprinted: for a check that is followed by another one, made
        after the operator approved the write, which does fingerprint it.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, $Entry, [string]$ObjectGuid = '', [switch]$Full, [switch]$WithoutRecord)
    $receipt = $Entry.Receipt
    if (-not (Test-PraOrdinalIgnoreCaseEqual $Entry.Environment $Context.Config.Environment) -or -not (Test-PraOrdinalIgnoreCaseEqual $receipt.Path $Entry.Path) -or
        -not (Test-PraOrdinalIgnoreCaseEqual $receipt.Data.Environment $Entry.Environment) -or -not (Test-PraOrdinalEqual $receipt.Data.Operation $Entry.Operation) -or
        [int](Get-PraValue $receipt.Data 'SchemaVersion' 1) -ne $Entry.SchemaVersion -or
        -not (Test-PraOrdinalEqual ([string](Get-PraValue $receipt.Data 'RawFormat' '')) $Entry.RawFormat) -or
        $receipt.Legacy -isnot [bool] -or (-not (Test-PraOrdinalIgnoreCaseEqual $receipt.Legacy $Entry.Legacy)) -or
        -not (Test-PraOrdinalEqual $receipt.Hash $Entry.Hash) -or -not [object]::ReferenceEquals($receipt.Data, $Entry.Data)) {
        throw 'Backup receipt changed, or it belongs to another context.'
    }
    $memoryChanged = 'Backup content changed in memory since its validation.'
    if (-not [object]::ReferenceEquals($receipt.Data.Records, $Entry.RecordsArray)) { throw $memoryChanged }
    if (-not (Test-PraOrdinalEqual (Get-PraDataFingerprint -Data (Get-PraReceiptEnvelope -Data $receipt.Data)) $Entry.EnvelopeFingerprint)) { throw $memoryChanged }
    if ($Full -or -not $ObjectGuid) {
        for ($position = 0; $position -lt $Entry.RecordRefs.Length; $position++) {
            $record = $Entry.RecordsArray[$position]
            $expected = ''
            if (-not [object]::ReferenceEquals($record, $Entry.RecordRefs[$position]) -or -not $Entry.Fingerprints.TryGetValue([string]$record.ObjectGuid, [ref]$expected) -or
                -not (Test-PraOrdinalEqual (Get-PraDataFingerprint -Data $record) $expected)) { throw $memoryChanged }
        }
    }
    else {
        $position = 0
        if (-not $Entry.Positions.TryGetValue($ObjectGuid, [ref]$position)) { throw "Object not covered by the validated backup: $ObjectGuid" }
        $record = $Entry.RecordsArray[$position]
        if (-not [object]::ReferenceEquals($record, $Entry.RecordRefs[$position]) -or
            (-not $WithoutRecord -and -not (Test-PraOrdinalEqual (Get-PraDataFingerprint -Data $record) $Entry.Fingerprints[$ObjectGuid]))) { throw $memoryChanged }
    }
    $hashFiles = $Full -or -not $ObjectGuid -or (++$Entry.ChecksSinceFileHash -ge $script:ReceiptFileHashEvery)
    if ($hashFiles) {
        $Entry.ChecksSinceFileHash = 0
        if (-not (Test-PraOrdinalEqual (Get-PraHash -Path $Entry.Path) $Entry.Hash)) { throw 'Backup JSON file changed since its validation.' }
        if ($Entry.SchemaVersion -ge 2) {
            $sidecar = (Get-Content -LiteralPath ($Entry.Path + '.sha256') -Raw -ErrorAction Stop).Trim()
            if (-not (Test-PraOrdinalIgnoreCaseEqual $sidecar $Entry.Hash)) { throw 'Backup .sha256 file changed since its validation.' }
            if (-not (Test-PraOrdinalIgnoreCaseEqual $receipt.Data.RawHash $Entry.RawHash) -or
                -not (Test-PraOrdinalIgnoreCaseEqual ([IO.Path]::GetFileName($Entry.RawPath)) $receipt.Data.RawFile) -or
                -not (Test-PraOrdinalEqual (Get-PraHash -Path $Entry.RawPath) $Entry.RawHash)) { throw 'Backup CLIXML file changed since its validation.' }
        }
    }
    else {
        if (-not (Test-PraOrdinalEqual (Get-PraFileStamp -Path $Entry.Path) $Entry.JsonStamp)) { throw 'Backup JSON file changed since its validation.' }
        if ($Entry.SchemaVersion -ge 2) {
            if (-not (Test-PraOrdinalEqual (Get-PraFileStamp -Path ($Entry.Path + '.sha256')) $Entry.SidecarStamp)) { throw 'Backup .sha256 file changed since its validation.' }
            if (-not (Test-PraOrdinalIgnoreCaseEqual $receipt.Data.RawHash $Entry.RawHash) -or
                -not (Test-PraOrdinalIgnoreCaseEqual ([IO.Path]::GetFileName($Entry.RawPath)) $receipt.Data.RawFile) -or
                -not (Test-PraOrdinalEqual (Get-PraFileStamp -Path $Entry.RawPath) $Entry.RawStamp)) { throw 'Backup CLIXML file changed since its validation.' }
        }
    }
}

function ConvertTo-PraLdapValue {
    <#
    .SYNOPSIS
        Escapes a value for an LDAP filter (RFC 4515).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Value)
    $Value.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29').Replace([string][char]0, '\00')
}

function Get-PraHash {
    <#
    .SYNOPSIS
        SHA-256 of a file, lower case.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    $hash = [Security.Cryptography.SHA256]::Create()
    $stream = [IO.File]::OpenRead($Path)
    try { return ([BitConverter]::ToString($hash.ComputeHash($stream))).Replace('-', '').ToLowerInvariant() }
    finally { $stream.Dispose(); $hash.Dispose() }
}

function Write-PraImmutableFile {
    <#
    .SYNOPSIS
        Creates a new file (never overwrites), writes it, flushes it to disk and closes it. With -Protect and Storage.Protect on, the file is written as a protected envelope
        (to a temporary file next to it, then moved into place).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][AllowEmptyString()][string]$Text, [switch]$Protect)
    if ($Protect -and (Test-PraProtectionOn)) {
        Write-PraProtectedFile -Path $Path -Content ((New-Object Text.UTF8Encoding($false)).GetBytes($Text))
        return
    }
    $stream = New-Object IO.FileStream($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    $writer = $null
    try {
        $writer = New-Object IO.StreamWriter($stream, (New-Object Text.UTF8Encoding($false)), 16384, $true)
        $writer.Write($Text); $writer.Flush(); $stream.Flush($true)
    }
    finally { if ($null -ne $writer) { $writer.Dispose() }; $stream.Dispose() }
}

function New-PraPrivateDirectory {
    <#
    .SYNOPSIS
        Creates a backup folder readable only by the current account, SYSTEM and Administrators
        (no inherited permission). The folder must not exist.
    .PARAMETER Root
        The configured Storage.BackupFolder. Every folder that has to be created from Root (included) down to
        Path is born private, so a missing Storage.BackupFolder is private too; folders above Root keep the inheritance of
        their own parent. Without Root only the last folder gets the private ACL.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([Parameter(Mandatory)][string]$Path, [string]$Root = '')
    if (-not $PSCmdlet.ShouldProcess($Path, 'Create a private backup folder')) { throw 'Backup folder creation refused.' }
    if (Test-Path -LiteralPath $Path) { throw "Backup folder already exists: $Path" }
    # One ACL for backups, logs and reports (PRA.Common: New-PraPrivateDirectorySecurity).
    $acl = New-PraPrivateDirectorySecurity
    # Each folder is created with its restrictive ACL: no moment where files inherit broader rights.
    # The folders to create are the missing ones from the leaf up to Root (included); a missing parent above Root keeps the
    # inheritance of its own parent. Without Root (or outside Root) only the leaf gets the private ACL.
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    $boundary = $full
    if ($Root) {
        $rootFull = [IO.Path]::GetFullPath($Root).TrimEnd('\')
        if ($full.StartsWith($rootFull + '\', [StringComparison]::OrdinalIgnoreCase)) { $boundary = $rootFull }
    }
    $toCreate = New-Object 'Collections.Generic.List[string]'
    $cursor = $full
    while ($cursor -and -not [IO.Directory]::Exists($cursor)) {
        $toCreate.Insert(0, $cursor)
        if ([string]::Equals($cursor, $boundary, [StringComparison]::OrdinalIgnoreCase)) { break }
        $cursor = [IO.Path]::GetDirectoryName($cursor)
    }
    $parent = [IO.Path]::GetDirectoryName($toCreate[0])
    if ($parent) { [void][IO.Directory]::CreateDirectory($parent) }
    foreach ($folder in $toCreate) {
        $info = New-Object IO.DirectoryInfo $folder
        [IO.FileSystemAclExtensions]::Create($info, $acl)
        $actual = [IO.FileSystemAclExtensions]::GetAccessControl($info)
        if (-not $actual.AreAccessRulesProtected) { throw "Backup folder ACL is not protected: $folder" }
    }
}

function Write-PraJournal {
    <#
    .SYNOPSIS
        Appends one JSON line to the journal of the batch. Statuses used: Started, Applied, Verified, FailedOrIndeterminate
        (AD writes), Failed (cloud write), Initialized (cloud journal opened), Completed (Entra Connect cycle).
    #>
    [CmdletBinding()]
    param([hashtable]$Context, [string]$Target, [string]$Operation, [string]$Status, [string]$Detail = '')
    if (-not $Context.JournalPath) { throw 'The batch journal is not open: no write is allowed.' }
    if ($null -eq $script:PraJournalActor) { $script:PraJournalActor = [pscustomobject]@{ Account = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value; Computer = [Environment]::MachineName; ProcessId = [int]$PID } }
    $entry = [ordered]@{ RunId=$Context.RunId; Utc=[DateTime]::UtcNow.ToString('o'); Target=$Target; Operation=$Operation; Status=$Status; Detail=$Detail
        Account=$script:PraJournalActor.Account; Computer=$script:PraJournalActor.Computer; ProcessId=$script:PraJournalActor.ProcessId }
    $encoding = New-Object Text.UTF8Encoding($false)
    $chainOn = [bool](Get-PraValue (Get-PraValue (Get-PraValue $Context 'Config' @{}) 'Logging' @{}) 'JournalChain' $false)
    # One handle that nobody else may write through: the tail is read, the line is computed and appended, and the handle is closed, so that no other line can come in between.
    $stream = New-Object IO.FileStream($Context.JournalPath, [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::Read)
    try {
        $known = Get-PraValue $Context 'JournalTail' $null
        $tail = $null
        if ($null -ne $known -and (Test-PraOrdinalIgnoreCaseEqual ([string]$known.Path) ([string]$Context.JournalPath)) -and [long]$known.Length -eq $stream.Length -and ($null -ne $known.Hash -or -not $chainOn)) { $tail = $known }
        else { $tail = Get-PraJournalTail -Stream $stream }
        # A journal whose last line carries the chain keeps its chain whatever the setting says: a line without the field would be a broken link.
        $chained = $chainOn -or [bool]$tail.Chained
        $lead = if ($tail.Torn) { "`r`n" } else { '' }
        if ($chained) { $entry['Prev'] = $tail.Hash }
        $json = $entry | ConvertTo-Json -Depth 8 -Compress
        $bytes = $encoding.GetBytes($lead + $json + "`r`n")
        [void]$stream.Seek(0, [IO.SeekOrigin]::End)
        $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true)
        $Context['JournalTail'] = [pscustomobject]@{ Path = [string]$Context.JournalPath; Length = $stream.Length; Hash = $(if ($chained) { Get-PraLineHash $json } else { $null }); Torn = $false; Chained = $chained }
    }
    finally { $stream.Dispose() }
}

$script:PraJournalActor = $null
$script:PraJournalChainStart = 'START'

function Get-PraLineHash {
    <# SHA-256 (lower case hexadecimal) of the UTF-8 bytes of one journal line, without its line end. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowEmptyString()][string]$Line)
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData((New-Object Text.UTF8Encoding($false)).GetBytes($Line))).ToLowerInvariant()
}

function Get-PraJournalTail {
    <#
    .SYNOPSIS
        The value the next journal line carries in its chain field: START for an empty or missing journal, else the SHA-256 of the last line. Torn is true when that last line has no line end
        (a write that was cut), so that the next line starts on its own line. Chained is true when the last line (or, when it is cut, the line before it) carries the chain field.
    .DESCRIPTION
        Only the end of the file is read: a window of WindowBytes, doubled only while the last line does not fit in it. With -Stream the window is read through the handle of the caller.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Path')]
    param([Parameter(Mandatory, ParameterSetName = 'Path')][string]$Path, [Parameter(Mandatory, ParameterSetName = 'Stream')][IO.Stream]$Stream, [int]$WindowBytes = 8192)
    $result = [pscustomobject]@{ Hash = $script:PraJournalChainStart; Torn = $false; Chained = $false }
    if (Test-PraOrdinalEqual $PSCmdlet.ParameterSetName 'Path') {
        if (-not [IO.File]::Exists($Path)) { return $result }
        $own = New-Object IO.FileStream($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try { return (Get-PraJournalTail -Stream $own -WindowBytes $WindowBytes) }
        finally { $own.Dispose() }
    }
    $marker = ',"Prev":"'
    $decoder = New-Object Text.UTF8Encoding($false)
    $length = $Stream.Length
    if ($length -eq 0) { return $result }
    $size = [int][Math]::Min($length, [long][Math]::Max(1, $WindowBytes))
    while ($true) {
        $buffer = New-Object byte[] $size
        [void]$Stream.Seek($length - $size, [IO.SeekOrigin]::Begin)
        $read = 0
        while ($read -lt $size) { $count = $Stream.Read($buffer, $read, $size - $read); if ($count -le 0) { break }; $read += $count }
        $end = $read
        $result.Torn = ($end -gt 0 -and $buffer[$end - 1] -ne 10)
        while ($end -gt 0 -and ($buffer[$end - 1] -eq 10 -or $buffer[$end - 1] -eq 13)) { $end-- }
        if ($end -eq 0) { if ($size -ge $length) { return $result }; $size = [int][Math]::Min($length, [long]$size * 2); continue }
        $begin = $end
        while ($begin -gt 0 -and $buffer[$begin - 1] -ne 10) { $begin-- }
        if ($begin -eq 0 -and $size -lt $length) { $size = [int][Math]::Min($length, [long]$size * 2); continue }
        $line = $decoder.GetString($buffer, $begin, $end - $begin)
        $result.Hash = Get-PraLineHash $line
        $result.Chained = $line.Contains($marker, [StringComparison]::Ordinal)
        if (-not $result.Chained -and $result.Torn -and $begin -gt 1) {
            $earlierEnd = $begin - 1
            while ($earlierEnd -gt 0 -and ($buffer[$earlierEnd - 1] -eq 10 -or $buffer[$earlierEnd - 1] -eq 13)) { $earlierEnd-- }
            $earlierBegin = $earlierEnd
            while ($earlierBegin -gt 0 -and $buffer[$earlierBegin - 1] -ne 10) { $earlierBegin-- }
            if ($earlierEnd -gt $earlierBegin) { $result.Chained = $decoder.GetString($buffer, $earlierBegin, $earlierEnd - $earlierBegin).Contains($marker, [StringComparison]::Ordinal) }
        }
        return $result
    }
}

function Test-PraJournalChain {
    <#
    .SYNOPSIS
        Checks the chain of a batch journal. A journal in which no line has the chain field is "no chain" (an older journal, or the chain is off): nothing is broken.
        Otherwise each line must carry the SHA-256 of the line before it (START for the first), and a line without the field after the chain began is a broken link.
    .OUTPUTS
        Chained (some line carries the field), Lines (non-empty lines read), Broken (the 1-based numbers of the lines whose link does not match the line before, or is missing), Torn (the numbers of
        the lines that are not complete JSON, the end of a write that was cut, and that are either the last line or followed by a line that links to them exactly as the writer does: a crash, not an edit).
        A line that someone removed or cut shows as a broken link on the line that follows it. The last line being removed is not seen: the chain has no end marker.
    #>
    [CmdletBinding()]
    param([string]$Path)
    $result = [pscustomobject]@{ Chained = $false; Lines = 0; Broken = [int[]]@(); Torn = [int[]]@() }
    if (-not $Path -or -not [IO.File]::Exists($Path)) { return $result }
    $broken = New-Object 'Collections.Generic.List[int]'
    $torn = New-Object 'Collections.Generic.List[int]'
    $previous = $null; $started = $false; $number = 0; $pending = 0
    $reader = New-Object IO.StreamReader($Path, (New-Object Text.UTF8Encoding($false)), $true)
    try {
        while ($null -ne ($line = $reader.ReadLine())) {
            if (-not $line.Trim().Length) { continue }
            $number++
            $match = [regex]::Match($line, ',"Prev":"(?<hash>[^"]*)"\}\s*\z', [Text.RegularExpressions.RegexOptions]::CultureInvariant)
            if ($match.Success) {
                $started = $true
                $expected = if ($null -eq $previous) { $script:PraJournalChainStart } else { Get-PraLineHash $previous }
                if (-not (Test-PraOrdinalEqual $match.Groups['hash'].Value $expected)) {
                    if ($pending) { $broken.Add($pending) }
                    $broken.Add($number)
                }
                elseif ($pending) { $torn.Add($pending) }
                $pending = 0
            }
            elseif ($started) {
                if ($pending) { $broken.Add($pending) }
                $pending = 0
                $complete = $true
                try { [Text.Json.JsonDocument]::Parse($line).Dispose() } catch { $complete = $false }
                if ($complete) { $broken.Add($number) } else { $pending = $number }
            }
            $previous = $line
        }
    }
    finally { $reader.Dispose() }
    if ($pending) { $torn.Add($pending) }
    $result.Chained = $started; $result.Lines = $number; $result.Broken = [int[]]$broken.ToArray(); $result.Torn = [int[]]$torn.ToArray()
    return $result
}
#endregion

#region 2. Directory reads --------------------------------------------------------------------

function Test-PraAdServerDown {
    <# True when an Active Directory error means that the domain controller does not answer (Active Directory Web Services unreachable): the exception types and the error text in English; the localized text of Windows is not needed. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][Management.Automation.ErrorRecord]$Failure)
    $cursor = $Failure.Exception
    while ($null -ne $cursor) {
        if (Test-PraOrdinalIn $cursor.GetType().Name @('ADServerDownException', 'EndpointNotFoundException')) { return $true }
        $cursor = $cursor.InnerException
    }
    return ([string]$Failure.Exception.Message -match '(?i)unable to contact the server|Active Directory Web Services running')
}

function Invoke-PraRead {
    <# Runs one AD read, logs it (debug) and logs any failure with its details. A domain controller that does not answer is said in plain words (the raw text stays in the log). #>
    [CmdletBinding()]
    param([hashtable]$Context, [string]$Operation, [string]$Identity, [scriptblock]$Read)
    $Context.CurrentOperation = $Operation; $Context.CurrentIdentity = $Identity
    Write-PraLog -Context $Context -Message "AD BEGIN | $Operation | DC=$($Context.Server) | Identity=$Identity" -Level Debug
    $clock = [Diagnostics.Stopwatch]::StartNew()
    try {
        $result = @(& $Read)
        Write-PraLog -Context $Context -Message "AD END | $Operation | results=$($result.Count) | duration=$($clock.ElapsedMilliseconds)ms" -Level Debug
        return $result
    }
    catch {
        if (Test-PraAdServerDown $_) {
            Write-PraLog -Context $Context -Message "AD read failed | $Operation | DC=$($Context.Server) | Identity=$Identity | $($_.Exception.GetType().FullName) | $($_.Exception.Message) | ErrorId=$($_.FullyQualifiedErrorId) | Category=$($_.CategoryInfo.Category)" -Level Detail
            $Context.DcUnreachable = $true; $Context.CurrentIdentity = ''
            $hint = if ((Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $Context 'Action' '')) 'Check')) { 'run the Check on a machine that reaches it, or give the UPN of the mailbox as -Identity' } else { 'run the tool on a machine that reaches it, or on the domain controller itself' }
            throw ('The domain controller {0} does not answer from this machine (Active Directory Web Services, TCP 9389): {1}.' -f $Context.Server, $hint)
        }
        Write-PraLog -Context $Context -Message "AD read failed | $Operation | DC=$($Context.Server) | Identity=$Identity | $($_.Exception.GetType().FullName) | $($_.Exception.Message) | ErrorId=$($_.FullyQualifiedErrorId) | Category=$($_.CategoryInfo.Category)" -Level Error
        Write-PraLog -Context $Context -Message "$($_.InvocationInfo.PositionMessage)`n$($_.ScriptStackTrace)" -Level Debug
        throw
    }
}

function Read-PraDomainIdentity {
    <#
    .SYNOPSIS
        The SID and the DNS name of the domain of this run (Context.DomainSid, Context.DomainDnsRoot), read from the domain controller. They are recorded in what this run writes and compared with what a transfer package records.
    .DESCRIPTION
        A read only, best effort: a domain that cannot be read leaves both empty, with one Detail line in the log, and the run goes on.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [string]$Server = '')
    $Context.DomainSid = ''; $Context.DomainDnsRoot = ''
    try {
        $arguments = @{ ErrorAction = 'Stop' }
        if ($Server) { $arguments['Server'] = $Server }
        $domainInfo = ActiveDirectory\Get-ADDomain @arguments
        $Context.DomainSid = [string](Get-PraValue $domainInfo 'DomainSID' ''); $Context.DomainDnsRoot = [string](Get-PraValue $domainInfo 'DNSRoot' '')
    }
    catch { Write-PraLog -Context $Context -Level Detail -Message ('The SID and the DNS name of the domain could not be read: ' + $_.Exception.Message) }
}

function Initialize-PraDirectory {
    <#
    .SYNOPSIS
        Loads the ActiveDirectory module and fixes ONE writable domain controller for the whole run
        (DomainController in the configuration, or discovered). Optionally checks Scope.SearchBase.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, [switch]$ValidateScope)
    Initialize-PraPermissionCache -Context $Context
    if (-not [Environment]::Is64BitProcess) { Write-PraLog -Context $Context -Message '32-bit PowerShell: less memory for large batches. Use the 64-bit PowerShell 7.' -Level Warning }
    # No AD: drive (it would connect to a default domain controller, not the one of the run).
    $env:ADPS_LoadDefaultDrive = 0
    $Context.CurrentOperation = 'Import-ActiveDirectory'
    try { Import-Module ActiveDirectory -ErrorAction Stop -Verbose:$false -WarningAction SilentlyContinue }
    catch {
        if (@(Get-Module -ListAvailable -Name ActiveDirectory -SkipEditionCheck -ErrorAction SilentlyContinue).Count) { throw }
        Write-PraLog -Context $Context -Message ('ActiveDirectory module, technical message: {0}' -f $_.Exception.Message) -Level Detail
        throw 'The RSAT ActiveDirectory module is not installed on this server: the Active Directory part cannot run here (install the RSAT feature Active Directory module, or run the AD part on a server that has it).'
    }
    if ([string]::IsNullOrWhiteSpace($Context.Server)) {
        $dc = ActiveDirectory\Get-ADDomainController -Discover -Writable -ErrorAction Stop
        $names = @($dc.HostName | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) })
        if ($names.Count -ne 1) { throw 'Domain controller discovery: no name or several names returned.' }
        $Context.Server = [string]$names[0]
    }
    $server = $Context.Server
    $dc = @(Invoke-PraRead $Context 'Get-ADDomainController' $server { ActiveDirectory\Get-ADDomainController -Identity $server -Server $server -ErrorAction Stop })
    if ($dc.Count -ne 1 -or (Get-PraValue $dc[0] 'IsReadOnly' $true)) { throw "Writable domain controller not confirmed: $server" }
    $root = @(Invoke-PraRead $Context 'Get-ADRootDSE' $server { ActiveDirectory\Get-ADRootDSE -Server $server -ErrorAction Stop })
    if ($root.Count -ne 1 -or -not (Get-PraValue $root[0] 'defaultNamingContext' '')) { throw 'AD domain partition not found.' }
    $Context.NamingContext = [string]$root[0].defaultNamingContext
    Read-PraDomainIdentity -Context $Context -Server $server
    Write-PraItem -Context $Context -Status Ok -Icon Directory -Text ("{0} {1} {2} {1} account {3}" -f $server, [char]0x00B7, $Context.NamingContext, [Security.Principal.WindowsIdentity]::GetCurrent().Name)
    if ($ValidateScope -and $Context.Config.Scope.SearchBase) {
        $base = [string]$Context.Config.Scope.SearchBase
        Assert-PraDomain $Context $base
        $null = Invoke-PraRead $Context 'Get-ADObject/SearchBase' $base { ActiveDirectory\Get-ADObject -Identity $base -Server $server -ErrorAction Stop }
    }
}

function Test-PraServerInDomain {
    <# Whether a host name is a domain controller of the domain of this machine, asked of that domain (never of the host itself): Yes, No or Unknown (no module, no domain, the domain did not answer). Read only. #>
    [CmdletBinding()]
    param([hashtable]$Context, [Parameter(Mandatory)][string]$Server)
    try {
        Import-Module ActiveDirectory -ErrorAction Stop -Verbose:$false -WarningAction SilentlyContinue
        $domain = ActiveDirectory\Get-ADDomain -ErrorAction Stop
        $root = [string](Get-PraValue $domain 'DNSRoot' '')
        if (-not $root) { return 'Unknown' }
        try { $null = ActiveDirectory\Get-ADDomainController -Identity $Server -Server $root -ErrorAction Stop; return 'Yes' }
        catch {
            $names = @($_.Exception.GetType().Name, [string]$_.FullyQualifiedErrorId)
            if (@($names | Where-Object { $_ -match 'IdentityNotFound' }).Count) { return 'No' }
            return 'Unknown'
        }
    }
    catch { if ($null -ne $Context) { Write-PraLog -Context $Context -Level Detail -Message ('The domain of this machine could not be asked about the domain controller named by a batch: ' + $_.Exception.Message) }; return 'Unknown' }
}

function Get-PraBatchServerFinding {
    <#
    .SYNOPSIS
        What to say about the domain controller a batch names, before this run connects to it with the operator's rights: its shape (a host name), and whether it is a domain controller of the domain (-InDomain Yes, No or Unknown). Pure.
    .OUTPUTS
        Use (the name is a host name), Findings (lines for the operator).
    #>
    [CmdletBinding()]
    param([AllowEmptyString()][string]$Server = '', [ValidateSet('Yes', 'No', 'Unknown')][string]$InDomain = 'Unknown')
    $lines = New-Object 'Collections.Generic.List[string]'
    $use = $false
    if ($Server) {
        if ($Server -notmatch '\A[A-Za-z0-9.-]{1,255}\z') { $lines.Add(('The batch names a domain controller whose name is not a host name ({0}): this run does not connect to it, and chooses a domain controller itself. Set DomainController in the configuration file to the domain controller to use; it wins over the name in a batch.' -f (ConvertTo-PraSafeText $Server))) }
        else {
            if (Test-PraOrdinalEqual $InDomain 'No') { $lines.Add(('The batch names the domain controller {0}, and the domain of this machine says that it is not one of its domain controllers: this run does not connect to it, and chooses a domain controller itself. Set DomainController in the configuration file to the domain controller you trust (it wins over the name in a batch).' -f (ConvertTo-PraSafeText $Server))) }
            else { $use = $true }
        }
    }
    return [pscustomobject][ordered]@{ Use = $use; Findings = [string[]]$lines.ToArray() }
}
function Test-PraBatchOrigin {
    <#
    .SYNOPSIS
        What a batch says about the places it will act on, compared with the configuration and the domain of this run. Read only; nothing is refused here.
    .DESCRIPTION
        The licence group and the retention tag of a Finalize or a Recover come from the stored batch, not from the configuration. This compares them: the licence group
        (by DN) and the retention tag (attribute and value) of the records with the configuration, and the tenant and domain the batch records with the ones this run knows. A batch written by an older version records no tenant and no domain: nothing is compared for them.
        -IdentityOnly: only the tenant and the domain (the phases that do not use the licence group, the tag or the domain controller of the batch).
    .OUTPUTS
        ConfigMatch and Identity (lines for the operator), Groups (what the batch will use, for the confirmation question).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)]$Source, [switch]$IdentityOnly, [switch]$ResolveGroups, [string]$ConfiguredGroupGuid = '', [scriptblock]$GroupDnOfGuid)
    $config = $Context.Config
    $identity = @(Get-PraIdentityDifference -Recorded $Source.Data -Current (Get-PraRunIdentity -Context $Context) -What 'batch')
    if ($IdentityOnly) { return [pscustomobject][ordered]@{ ConfigMatch = [string[]]@(); Identity = [string[]]$identity; Groups = [string[]]@() } }
    $records = @(Get-PraList $Source.Data 'Records')
    $match = New-Object 'Collections.Generic.List[string]'
    $normalise = { param([string]$Dn) [regex]::Replace($Dn.Trim(), '\s*,\s*', ',') }
    $configGroup = if ([bool](Get-PraValue $config.Licensing 'Enabled' $false)) { [string](Get-PraValue $config.Licensing 'GroupDN' '') } else { '' }
    # The action works on the group by its GUID: the configured group is resolved once and compared by GUID, and a record whose DN no longer belongs to its GUID is said.
    if ($ResolveGroups -and $configGroup) {
        try { $ConfiguredGroupGuid = ([guid](Get-PraGroup $Context $configGroup -WithoutMembers).ObjectGUID).ToString() } catch { $ConfiguredGroupGuid = '' }
    }
    if ($ResolveGroups -and $null -eq $GroupDnOfGuid) { $GroupDnOfGuid = { param([string]$Guid) try { [string](Get-PraGroup $Context $Guid -WithoutMembers).DistinguishedName } catch { '' } }.GetNewClosure() }
    $groups = New-Object 'Collections.Generic.List[string]'
    $seenGroups = New-Object 'Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    foreach ($record in $records) {
        $licensing = Get-PraValue $record 'Licensing' $null
        if (-not [bool](Get-PraValue $licensing 'Enabled' $false)) { continue }
        $groupDn = [string](Get-PraValue $licensing 'GroupDN' ''); $groupGuid = [string](Get-PraValue $licensing 'GroupGuid' '')
        if (-not $seenGroups.Add($groupGuid + '|' + (& $normalise $groupDn))) { continue }
        if ($groupDn) { $groups.Add($groupDn) }
        $shown = ConvertTo-PraSafeText $groupDn
        $read = "Get-ADGroup -Identity '{0}' | Format-List Name,DistinguishedName,ObjectGUID" -f $groupDn.Replace("'", "''")
        if ($groupGuid -and $null -ne $GroupDnOfGuid) {
            $currentDn = [string](& $GroupDnOfGuid $groupGuid)
            if ($currentDn -and -not (Test-PraOrdinalIgnoreCaseEqual (& $normalise $currentDn) (& $normalise $groupDn))) { $match.Add(('The batch names the licence group {0} with the GUID {1}, and the group with that GUID is now {2}: the action works on the GUID. Read the group with: Get-ADGroup -Identity ''{1}''. If it is not the group of your licences, stop here.' -f $shown, $groupGuid, (ConvertTo-PraSafeText $currentDn))) }
        }
        if (-not $configGroup) { $match.Add(('The batch changes the membership of the licence group {0}, and the configuration of this server names no licence group (Licensing.Enabled is off or Licensing.GroupDN is empty). Read the group with: {1}. If it is not the group of your licences, stop here.' -f $shown, $read)) }
        elseif ($groupGuid -and $ConfiguredGroupGuid) {
            if (-not (Test-PraOrdinalIgnoreCaseEqual $groupGuid $ConfiguredGroupGuid)) { $match.Add(('The batch changes the membership of the licence group {0} (GUID {1}), and Licensing.GroupDN of this configuration, {2}, is the group with the GUID {3}. Read the group with: {4}. If it is not the group of your licences, stop here.' -f $shown, $groupGuid, (ConvertTo-PraSafeText $configGroup), $ConfiguredGroupGuid, $read)) }
        }
        elseif (-not (Test-PraOrdinalIgnoreCaseEqual (& $normalise $groupDn) (& $normalise $configGroup))) { $match.Add(('The batch changes the membership of the licence group {0}, and Licensing.GroupDN of this configuration is {1}. Read the group with: {2}. If it is not the group of your licences, stop here.' -f $shown, (ConvertTo-PraSafeText $configGroup), $read)) }
    }    $tagConfigured = [bool](Get-PraValue $config.Retention 'Enabled' $false) -and [bool](Get-PraValue (Get-PraValue $config.Retention 'Tag' @{}) 'Enabled' $false)
    $tagAttribute = if ($tagConfigured) { [string]$config.Retention.Tag.Attribute } else { '' }
    $tagValue = if ($tagConfigured) { [string]$config.Retention.Tag.Value } else { '' }
    $tagSeen = New-Object 'Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    foreach ($record in $records) {
        $retention = Get-PraValue $record 'Retention' $null
        if (-not [bool](Get-PraValue $retention 'Enabled' $false)) { continue }
        $attribute = [string](Get-PraValue $retention 'Attribute' ''); $value = [string](Get-PraValue $retention 'Value' '')
        if (-not $tagSeen.Add($attribute + '=' + $value)) { continue }
        if (-not $tagConfigured) { $match.Add(('The batch writes the retention tag {0} = {1}, and the configuration of this server has no retention tag (Retention.Enabled or Retention.Tag.Enabled is off). Check Retention.Tag in the configuration file.' -f (ConvertTo-PraSafeText $attribute), (ConvertTo-PraSafeText $value))) }
        elseif (-not (Test-PraOrdinalIgnoreCaseEqual $attribute $tagAttribute) -or -not (Test-PraOrdinalIgnoreCaseEqual $value $tagValue)) {
            $match.Add(('The batch writes the retention tag {0} = {1}, and Retention.Tag of this configuration is {2} = {3}. Check Retention.Tag.Attribute and Retention.Tag.Value in the configuration file against the Convert batch.' -f (ConvertTo-PraSafeText $attribute), (ConvertTo-PraSafeText $value), (ConvertTo-PraSafeText $tagAttribute), (ConvertTo-PraSafeText $tagValue)))
        }
    }
    return [pscustomobject][ordered]@{ ConfigMatch = [string[]]$match.ToArray(); Identity = [string[]]$identity; Groups = [string[]]$groups.ToArray() }
}
function Assert-PraDomain {
    <# The object belongs to the domain of the fixed domain controller (no implicit DC change). #>
    [CmdletBinding()]
    param([hashtable]$Context, [string]$DistinguishedName)
    if (-not ($DistinguishedName.EndsWith(',' + $Context.NamingContext, [StringComparison]::OrdinalIgnoreCase) -or
            $DistinguishedName.Equals($Context.NamingContext, [StringComparison]::OrdinalIgnoreCase))) {
        throw "Object outside the domain of the domain controller: '$DistinguishedName' (domain '$($Context.NamingContext)'). The domain controller is never changed implicitly."
    }
}

function Get-PraUser {
    <#
    .SYNOPSIS
        Reads one user by UPN (exact LDAP filter), sAMAccountName, DN or GUID. Exactly one result is required.
    .PARAMETER Capture
        Also reads every attribute ('*') and the security descriptors (backup).
    #>
    [CmdletBinding()]
    param([hashtable]$Context, [Parameter(Mandatory)][string]$Identity, [string[]]$ExtraProperties = @(), [switch]$Capture)
    $properties = @('memberOf','uSNChanged','DisplayName','mail','mailNickname','msExchArchiveGUID','legacyExchangeDN') + @($script:AttributeKinds.Keys) + $ExtraProperties
    if ($Capture) { $properties += @('*','msExchMailboxSecurityDescriptor','nTSecurityDescriptor','publicDelegates') }
    elseif (Test-PraConsistencyGuidSchema -Context $Context) { $properties += 'mS-DS-ConsistencyGuid' }
    $properties = @($properties | Get-PraOrdinalUnique -IgnoreCase)
    $server = $Context.Server
    if ($Identity -match '@' -and $Identity -notmatch '^(CN|OU|DC)=') {
        # -Identity does not search the UPN: use an exact, escaped LDAP filter.
        $filter = '(userPrincipalName=' + (ConvertTo-PraLdapValue $Identity) + ')'
        $users = @(Invoke-PraRead $Context 'Get-ADUser/UPN' $Identity { ActiveDirectory\Get-ADUser -LDAPFilter $filter -Properties $properties -Server $server -ErrorAction Stop })
    }
    else { $users = @(Invoke-PraRead $Context 'Get-ADUser/Identity' $Identity { ActiveDirectory\Get-ADUser -Identity $Identity -Properties $properties -Server $server -ErrorAction Stop }) }
    if ($users.Count -ne 1) { throw "AD object '$Identity' not found or not unique: $($users.Count) result(s) on $server." }
    $user = $users[0]
    $guid = [guid](Get-PraValue $user 'ObjectGUID' ([guid]::Empty))
    if ($guid -eq [guid]::Empty) { throw "AD object without GUID: $Identity" }
    Assert-PraDomain $Context ([string]$user.DistinguishedName)
    Write-PraLog -Context $Context -Message "AD RESOLVED | GUID=$guid | DN=$($user.DistinguishedName) | UPN=$($user.UserPrincipalName)" -Level Debug
    return $user
}

function Get-PraUsn {
    <# uSNChanged of an object (version of the object on its domain controller). #>
    [CmdletBinding()]
    param($User)
    $value = Get-PraValue $User 'uSNChanged' $null
    if ($null -eq $value -or [string]$value -notmatch '^[0-9]+\z' -or [int64]$value -le 0) { throw 'uSNChanged missing or invalid: the AD version of the object cannot be proven.' }
    return ([int64]$value).ToString([Globalization.CultureInfo]::InvariantCulture)
}

function Get-PraGroup {
    [CmdletBinding()]
    param([hashtable]$Context, [Parameter(Mandatory)][string]$Identity, [switch]$WithoutMembers)
    $server = $Context.Server
    $parameters = @{ Identity=$Identity; Server=$server; ErrorAction='Stop' }
    if (-not $WithoutMembers) { $parameters.Properties = @('member') }
    $groups = @(Invoke-PraRead $Context 'Get-ADGroup' $Identity { ActiveDirectory\Get-ADGroup @parameters })
    if ($groups.Count -ne 1) { throw "Group not found or not unique: $Identity" }
    Assert-PraDomain $Context ([string]$groups[0].DistinguishedName)
    if ([guid]$groups[0].ObjectGUID -eq [guid]::Empty) { throw "Group without GUID: $Identity" }
    return $groups[0]
}

function Resolve-PraGroup {
    <#
    .SYNOPSIS
        One group from its name (sAMAccountName or CN) or its distinguished name. Not found, or several groups of that name: a plain error.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, [Parameter(Mandatory)][string]$Name)
    $text = $Name.Trim()
    $server = $Context.Server
    $escaped = ConvertTo-PraLdapValue $text
    $filter = if ($text -match '^(CN|OU|DC)=') { "(&(objectCategory=group)(distinguishedName=$escaped))" } else { "(&(objectCategory=group)(|(sAMAccountName=$escaped)(cn=$escaped)))" }
    $groups = @(Invoke-PraRead $Context 'Get-ADGroup/Name' $text { ActiveDirectory\Get-ADGroup -LDAPFilter $filter -Properties 'member' -Server $server -ErrorAction Stop })
    if (-not $groups.Count) { throw ("The group '{0}' was not found in Active Directory (checked on {1}). Give its name (sAMAccountName or CN) or its distinguished name." -f $text, $server) }
    if ($groups.Count -gt 1) {
        $listed = @($groups | Select-Object -First 5 | ForEach-Object { [string]$_.DistinguishedName })
        $more = if ($groups.Count -gt $listed.Count) { ' (and {0} more)' -f ($groups.Count - $listed.Count) } else { '' }
        $groupHook = Get-PraValue $Context 'GroupCommandLineFor' $null
        $steps = @()
        if ($env:PRA_EVENT_FILE) {
            $steps = @('Type the distinguished name of the group to use in the AD group field. One of:') + $listed
        } elseif ($groupHook -is [scriptblock]) {
            $steps = @('To use one of these groups, run the command with its distinguished name (one command per group):')
            foreach ($distinguishedName in $listed) { $steps += [string](& $groupHook $distinguishedName) }
        }
        if ($steps.Count) { $Context.NextSteps = $steps; $Context.NextOnFailure = $true }
        throw ("{0} groups are named '{1}': give the distinguished name of the one to use. They are: {2}{3}." -f $groups.Count, $text, ($listed -join ' | '), $more)
    }
    Assert-PraDomain $Context ([string]$groups[0].DistinguishedName)
    if ([guid]$groups[0].ObjectGUID -eq [guid]::Empty) { throw "Group without GUID: $text" }
    return $groups[0]
}

function Write-PraUnreadableFile {
    <#
    .SYNOPSIS
        When a search of the backup folder cannot read a file because it is protected and this run has not its key, says so once per file (the file is left out of the search). Returns $true for such an error, $false for any other.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, [Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)]$ErrorRecord)
    if (-not ([string]$ErrorRecord.FullyQualifiedErrorId).StartsWith('PraProtected', [StringComparison]::Ordinal)) { return $false }
    if ($null -eq $Context) { return $true }
    if (-not $Context.ContainsKey('UnreadableFiles') -or $null -eq $Context['UnreadableFiles']) { $Context['UnreadableFiles'] = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase) }
    if ($Context['UnreadableFiles'].Add($Path)) {
        Write-PraItem -Context $Context -Status Warn -Text ('The file {0} is not readable with the current key: it is left out of the search for the batch of an object, so a batch may be missed. Give this run the key that protects it (Storage.KeyFile, the certificate with its private key, or -ProtectPassphrase) and run again. Detail: {1}' -f (ConvertTo-PraSafeText ([IO.Path]::GetFileName($Path))), (ConvertTo-PraSafeText ([string]$ErrorRecord.Exception.Message)))
    }
    return $true
}

function Find-PraConvertedBatch {
    <#
    .SYNOPSIS
        The most recent Convert batch of the backup folder that holds an object, has its AD proof (State file) and is still the current state of the
        object, or $null. A hint for the operator only: the batch is verified in full when it is used.
    .DESCRIPTION
        A batch of another Environment is ignored. A Convert batch that a later Recover batch of this object rolled back (its State file names the Convert
        backup as its source) is ignored too: the object is not converted by it any more.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, [string]$ObjectGuid)
    $found = Find-PraConvertedBatches -Context $Context -ObjectGuid @($ObjectGuid)
    $holder = $null
    if ($found.TryGetValue($ObjectGuid, [ref]$holder)) { return $holder }
    return $null
}

function Find-PraConvertedBatches {
    <#
    .SYNOPSIS
        Find-PraConvertedBatch for many objects with one search of the backup folder: a dictionary (GUID in any letter case) of the batch of each object that has one.
    .DESCRIPTION
        Each State file is read once, and each Convert backup of a candidate batch is read once, however many objects are asked for.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, [AllowEmptyCollection()][string[]]$ObjectGuid)
    $result = New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    try {
        $root = [string]$Context.Config.Storage.BackupFolder
        if (-not $root -or -not $ObjectGuid.Count -or -not (Test-Path -LiteralPath $root -PathType Container)) { return , $result }
        $environment = [string]$Context.Config.Environment
        $wanted = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($guid in $ObjectGuid) { if ($guid) { [void]$wanted.Add($guid) } }
        $candidates = New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
        $rolledBack = New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($folder in @(Get-ChildItem -LiteralPath $root -Directory -Recurse -ErrorAction Stop | Where-Object { $_.Name -match '^(Batch|Finalize)-[0-9a-f]{32}\z' })) {
            foreach ($stateFile in @(Get-ChildItem -LiteralPath $folder.FullName -File -Filter 'State-*.json' -ErrorAction Stop)) {
                try { $state = Read-PraFileText -Path $stateFile.FullName | ConvertFrom-PraJson } catch { $null = Write-PraUnreadableFile -Context $Context -Path $stateFile.FullName -ErrorRecord $_; continue }
                $stateEnvironment = [string](Get-PraValue $state 'Environment' '')
                if ($stateEnvironment -and -not (Test-PraOrdinalIgnoreCaseEqual $stateEnvironment $environment)) { continue }
                $operation =[string](Get-PraValue $state 'Operation' '')
                $isRecover = Test-PraOrdinalEqual $operation 'Recover'
                $isConvert = (Test-PraOrdinalEqual $operation 'Convert') -and $folder.Name.StartsWith('Batch-', [StringComparison]::OrdinalIgnoreCase)
                if (-not $isRecover -and -not $isConvert) { continue }
                $source = [string](Get-PraValue $state 'SourceBackupHash' '')
                $created = [datetime]::MinValue
                if ($isConvert -and -not [datetime]::TryParse([string](Get-PraValue $state 'CreatedUtc' ''), [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::RoundtripKind, [ref]$created)) { $created = $folder.LastWriteTimeUtc }
                $backupHash = [string](Get-PraValue $state 'BackupHash' '')
                $index = Get-PraRecordIndex (Get-PraValue $state 'Records' @())
                foreach ($guid in $wanted) {
                    if (-not $index.ByGuid.ContainsKey($guid) -or $index.Duplicates.Contains($guid)) { continue }
                    if ($isRecover) {
                        if (-not $source) { continue }
                        if (-not $rolledBack.ContainsKey($guid)) { $rolledBack[$guid] = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase) }
                        $null = $rolledBack[$guid].Add($source)
                    }
                    else {
                        if (-not $candidates.ContainsKey($guid)) { $candidates[$guid] = New-Object 'Collections.Generic.List[object]' }
                        $candidates[$guid].Add([pscustomobject]@{ Folder = $folder; Ticks = $created.ToUniversalTime().Ticks; BackupHash = $backupHash })
                    }
                }
            }
        }
        $convertFiles = New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($guid in $wanted) {
            $list = $null
            if (-not $candidates.TryGetValue($guid, [ref]$list)) { continue }
            $hashes = $null; $null = $rolledBack.TryGetValue($guid, [ref]$hashes)
            # Newest first (the name breaks a tie); the sort is on the time, not on the folder name.
            $newestFirst = @($list | ForEach-Object { [pscustomobject]@{ Key = (([int64]::MaxValue - $_.Ticks).ToString('D20', [Globalization.CultureInfo]::InvariantCulture) + '|' + $_.Folder.Name); Item = $_ } } | Get-PraOrdinalSorted -Property Key | ForEach-Object Item)
            foreach ($candidate in $newestFirst) {
                if ($candidate.BackupHash -and $null -ne $hashes -and $hashes.Contains($candidate.BackupHash)) { continue }
                $folder = $candidate.Folder
                $batchId = $folder.Name.Substring(6)
                foreach ($file in @(Get-ChildItem -LiteralPath $folder.FullName -File -Filter 'Convert-*.json' -ErrorAction Stop)) {
                    if (-not $convertFiles.ContainsKey($file.FullName)) {
                        $index = $null
                        try {
                            $data = Read-PraFileText -Path $file.FullName | ConvertFrom-PraJson
                            if (Test-PraOrdinalEqual ([string](Get-PraValue $data 'Operation' '')) 'Convert') { $index = New-PraRecordIndex -Record (Get-PraValue $data 'Records' @()) }
                        } catch { $null = Write-PraUnreadableFile -Context $Context -Path $file.FullName -ErrorRecord $_; $index = $null }
                        $convertFiles[$file.FullName] = $index
                    }
                    $held = $convertFiles[$file.FullName]
                    if ($null -ne $held -and $held.ByGuid.ContainsKey($guid) -and -not $held.Duplicates.Contains($guid)) {
                        $result[$guid] = [pscustomobject]@{ BatchId = $batchId; ShortId = $batchId.Substring(0, 8); Folder = $folder.FullName }
                        break
                    }
                }
                if ($result.ContainsKey($guid)) { break }
            }
        }
    }
    catch { Write-PraLog -Context $Context -Message ('The backup folder could not be searched for a batch of this object: {0}' -f $_.Exception.Message) -Level Detail }
    return , $result
}

function Get-PraJournalTouchedObject {
    <#
    .SYNOPSIS
        The objects (GUIDs, ignoring the case) that the journal of a batch shows as written or about to be written: a Started or Applied line of an AD write.
        An object that has such a line may be changed, whatever the batch proved. A missing or unreadable journal gives an empty set. A line that cannot be read (not JSON,
        cut short, or without its Operation, Status and Target) is skipped, the others are still read; with -Context ONE warning says how many were skipped, and -SkippedCount
        receives that number.
    #>
    [CmdletBinding()]
    param([string]$Path, [hashtable]$Context, [ref]$SkippedCount)
    $set = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    if ($null -ne $SkippedCount) { $SkippedCount.Value = 0 }
    if (-not $Path -or -not [IO.File]::Exists($Path)) { return , $set }
    $skipped = 0
    try {
        foreach ($line in [IO.File]::ReadLines($Path)) {
            $text = $line.Trim()
            if (-not $text.Length) { continue }
            if (-not $text.StartsWith('{', [StringComparison]::Ordinal)) { $skipped++; continue }
            if (-not ($line.Contains('"Status":"Started"') -or $line.Contains('"Status":"Applied"'))) {
                # A line that is not a write is not parsed (the journal can be large): only its shape is checked.
                if (-not $text.EndsWith('}', [StringComparison]::Ordinal) -or -not $text.Contains('"Operation":') -or -not $text.Contains('"Status":') -or -not $text.Contains('"Target":')) { $skipped++ }
                continue
            }
            try {
                $entry = $line | ConvertFrom-PraJson
                $operation = Get-PraValue $entry 'Operation' $null; $target = Get-PraValue $entry 'Target' $null
                if ($null -eq $operation -or $null -eq $target -or $null -eq (Get-PraValue $entry 'Status' $null)) { $skipped++; continue }
                if (Test-PraOrdinalIn ([string]$operation) @('Set-ADUser', 'Add-ADGroupMember', 'Remove-ADGroupMember')) {
                    $target = [string]$target
                    if ($target -and -not (Test-PraOrdinalEqual $target '*')) { [void]$set.Add($target) }
                }
            }
            catch { $skipped++ }
        }
    }
    catch { $null = $_ }
    if ($null -ne $SkippedCount) { $SkippedCount.Value = $skipped }
    if ($skipped -and $null -ne $Context) {
        $batchId = [regex]::Match((Split-Path $Path -Leaf), '^Journal-(?<id>[0-9a-fA-F]{8})[0-9a-fA-F]{24}\.jsonl\z').Groups['id'].Value
        $hook = Get-PraValue $Context 'CommandLineFor' $null
        $command = if ($hook -is [scriptblock] -and $batchId) { ([string](& $hook 'Recover' '' $batchId)) -replace ' -Mode Apply', '' } else { '.\Invoke-PraRemoteMailbox.ps1 -Action Recover -Batch ' + $(if ($batchId) { ConvertTo-PraBatchArgument $batchId } else { '<batch>' }) }
        Write-PraItem -Context $Context -Status Warn -Text ('{0} line(s) of the journal {1} cannot be read and were skipped: an object that only they name is not listed as written. If an object may have been converted by this batch, roll it back on its own with its Preview first: {2} -Identity <sAMAccountName>, then the same command with -Mode Apply. Or restore it by hand from the backup file of the batch.' -f $skipped, (Split-Path $Path -Leaf), $command)
    }
    return , $set
}

function Assert-PraJournalChain {
    <#
    .SYNOPSIS
        Reads the chain of a batch journal. A broken chain is one warning that names the lines; with -Require it is a refusal (an exception) instead, before anything is written.
        A journal without a chain, or a missing journal, is fine.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [string]$Path, [switch]$Require)
    $chain = Test-PraJournalChain -Path $Path
    if (-not @($chain.Broken).Count) {
        if (@($chain.Torn).Count) {
            Write-PraItem -Context $Context -Status Warn -Text ('The journal {0} ends a write that was cut at line {1} (a crash or a power loss while the line was written); the lines after it carry on the chain, so nothing is blocked. If no run was interrupted, compare the journal with the audit logs of Active Directory and Exchange Online.' -f (Split-Path $Path -Leaf), (@($chain.Torn) -join ', '))
        }
        return $chain
    }
    $shown = (@($chain.Broken | Select-Object -First 10) -join ', ') + $(if (@($chain.Broken).Count -gt 10) { ' and {0} more' -f (@($chain.Broken).Count - 10) } else { '' })
    $text = 'The chain of the journal {0} is broken at line {1}: a line was edited, cut or removed, or another program wrote into the file. Compare the journal with the audit logs of Active Directory and Exchange Online.' -f (Split-Path $Path -Leaf), $shown
    if ($Require) { throw ($text + ' Logging.RequireJournalChain is on, so nothing was changed. Set it to $false to go on with a warning instead.') }
    Write-PraItem -Context $Context -Status Warn -Text ($text + ' The journal is read as it is; Logging.RequireJournalChain = $true makes a Recover stop on a broken chain.')
    return $chain
}

function Find-PraRecoverOfBatch {
    <#
    .SYNOPSIS
        The Recover batch that rolled back, or started to roll back, objects of a Convert batch. $null when there is none.
    .DESCRIPTION
        First the State files (the AD proof of a Recover): the one that names the Convert backup (SourceBackupHash) and lists at least one of the objects given
        (any object when none is given). Then the Recover backups that have no State file (a Recover that stopped before its proof): the objects that its journal
        shows as written or about to be written count as rolled back; a journal that is missing, or that has a line which cannot be read, counts for every object. Basis says which: State, Journal, Damaged or Unknown.
        A batch of another Environment is ignored.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, [Parameter(Mandatory)][string]$SourceHash, [string[]]$ObjectGuid = @())
    try {
        $root = [string]$Context.Config.Storage.BackupFolder
        if (-not $root -or -not (Test-Path -LiteralPath $root -PathType Container)) { return $null }
        $environment = [string]$Context.Config.Environment
        foreach ($folder in @(Get-ChildItem -LiteralPath $root -Directory -Recurse -ErrorAction Stop | Where-Object { $_.Name -match '^(Batch|Finalize)-[0-9a-f]{32}\z' })) {
            $withState = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            foreach ($stateFile in @(Get-ChildItem -LiteralPath $folder.FullName -File -Filter 'State-*.json' -ErrorAction Stop)) {
                $id = [regex]::Match($stateFile.Name, '^State-(?<id>[0-9a-fA-F]{32})\.json\z').Groups['id'].Value
                if ($id) { [void]$withState.Add($id) }
                try { $state = Read-PraFileText -Path $stateFile.FullName | ConvertFrom-PraJson } catch { $null = Write-PraUnreadableFile -Context $Context -Path $stateFile.FullName -ErrorRecord $_; continue }
                if (-not (Test-PraOrdinalEqual ([string](Get-PraValue $state 'Operation' '')) 'Recover')) { continue }
                $stateEnvironment = [string](Get-PraValue $state 'Environment' '')
                if ($stateEnvironment -and -not (Test-PraOrdinalIgnoreCaseEqual $stateEnvironment $environment)) { continue }
                if (-not (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $state 'SourceBackupHash' '')) $SourceHash)) { continue }
                $stateRecords = Get-PraValue $state 'Records' @()
                $listed = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
                foreach ($listedRecord in @($stateRecords)) { [void]$listed.Add([string]$listedRecord.ObjectGuid) }
                $anyListed = -not $ObjectGuid.Count
                foreach ($wantedGuid in $ObjectGuid) { if ($listed.Contains($wantedGuid)) { $anyListed = $true; break } }
                if (-not $anyListed) { continue }
                if (-not $id) { continue }
                return [pscustomobject]@{ BatchId = $id.ToLowerInvariant(); ShortId = $id.Substring(0, 8).ToLowerInvariant(); Folder = $folder.FullName; Basis = 'State' }
            }
            foreach ($backupFile in @(Get-ChildItem -LiteralPath $folder.FullName -File -Filter 'Recover-*.json' -ErrorAction Stop)) {
                # The head of the file holds the fields that tell the batch (they come before the records).
                try { $head = Read-PraFileHead -Path $backupFile.FullName }
                catch { if (Write-PraUnreadableFile -Context $Context -Path $backupFile.FullName -ErrorRecord $_) { continue } else { throw } }
                if ($head -notmatch '"Operation":\s*"Recover"') { continue }
                $headHash = [regex]::Match($head, '"SourceBackupHash":\s*"(?<h>[0-9a-fA-F]+)"').Groups['h'].Value
                if (-not (Test-PraOrdinalIgnoreCaseEqual $headHash $SourceHash)) { continue }
                $headEnvironment = [regex]::Match($head, '"Environment":\s*"(?<e>[^"]*)"').Groups['e'].Value
                if ($headEnvironment -and -not (Test-PraOrdinalIgnoreCaseEqual $headEnvironment $environment)) { continue }
                $id = [regex]::Match($head, '"BatchId":\s*"(?<i>[0-9a-fA-F]{32})"').Groups['i'].Value
                if (-not $id -or $withState.Contains($id)) { continue }
                $journal = Join-Path $folder.FullName ('Journal-' + $id + '.jsonl')
                $basis = 'Journal'
                if (-not [IO.File]::Exists($journal)) { $basis = 'Unknown' }
                else {
                    $damaged = 0
                    $touched = Get-PraJournalTouchedObject -Path $journal -SkippedCount ([ref]$damaged)
                    # A journal with a line that cannot be read may hide a write: every object counts as rolled back (the caller refuses, never guesses).
                    if ($damaged -gt 0) { $basis = 'Damaged' }
                    elseif ($ObjectGuid.Count) {
                        $anyTouched = $false
                        foreach ($wantedGuid in $ObjectGuid) { if ($touched.Contains($wantedGuid)) { $anyTouched = $true; break } }
                        if (-not $anyTouched) { continue }
                    }
                    elseif (-not $touched.Count) { continue }
                }
                return [pscustomobject]@{ BatchId = $id.ToLowerInvariant(); ShortId = $id.Substring(0, 8).ToLowerInvariant(); Folder = $folder.FullName; Basis = $basis }
            }
        }
    }
    catch { Write-PraLog -Context $Context -Message ('The backup folder could not be searched for a Recover batch: {0}' -f $_.Exception.Message) -Level Detail }
    return $null
}

function Get-PraSkipReason {
    <# Plain reason why a user of a selected group is not converted. #>
    param($User, [bool]$Excluded)
    if ($Excluded) { return 'excluded (a system mailbox, or listed in Scope.ExcludeSamAccountNames)' }
    $code = [long](Get-PraValue $User 'msExchRecipientTypeDetails' 0)
    if (-not (Get-PraValue $User 'homeMDB' '')) {
        if ($code -eq 2147483648 -or $code -eq 34359738368) { return 'already a remote mailbox' }
        return 'no on-premises mailbox'
    }
    switch ($code) {
        4 { return 'a shared mailbox, not included in this run' }
        16 { return 'a room mailbox, not included in this run' }
        32 { return 'an equipment mailbox, not included in this run' }
        1 { return 'a user mailbox, not included in this run' }
        default { return ('mailbox type {0} is not converted' -f $code) }
    }
}

function Add-PraSkippedMember {
    <# A member of the selected group that is not converted: one line on the console and in the log, and in the list of the report. #>
    param([hashtable]$Context, [string]$Name, [string]$Reason)
    $Context.SkippedMembers.Add(('{0} ({1})' -f $Name, $Reason))
    Write-PraItem -Context $Context -Status Skip -Text ('{0}: not converted, {1}' -f $Name, $Reason)
}

function Get-PraContinueStep {
    <#
    .SYNOPSIS
        The next steps that continue the Convert batch(es) that already hold converted objects (Entra Connect sync and transfer package; AD is not changed again): one line per batch.
    .DESCRIPTION
        The way to continue is a next step, written in full. Started from the window (it sets PRA_EVENT_FILE) the operator has no command line: the way is the Task page.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, [Parameter(Mandatory)][string[]]$BatchId)
    $hook = Get-PraValue $Context 'CommandLineFor' $null
    $what = 'Entra Connect sync and transfer package; AD is not changed again'
    $ids = @($BatchId)
    if ($env:PRA_EVENT_FILE) {
        return @($ids | ForEach-Object { '{0}, go to the Task page, choose Move mailboxes to Exchange Online, then Continue a batch, and pick batch {1}.' -f $(if ($ids.Count -gt 1) { 'To continue batch ' + $_ + ' (' + $what + ')' } else { 'To continue that batch (' + $what + ')' }), $_ })
    }
    $lines = @($(if ($ids.Count -gt 1) { 'To continue these batches ({0}), run one command per batch:' -f $what } else { 'To continue that batch ({0}), run:' -f $what }))
    foreach ($id in $ids) {
        $lines += $(if ($hook -is [scriptblock]) { [string](& $hook 'Convert' 'AD' $id) } else { '.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Phase AD -Mode Apply -Batch ' + (ConvertTo-PraBatchArgument $id) })
    }
    return $lines
}

function Get-PraGroupMember {
    <#
    .SYNOPSIS
        Every member of a group that is not a group itself, nested groups included: users, contacts, computers and any other object.
    .DESCRIPTION
        One read of the chain of memberships (LDAP matching rule in chain), so contacts and other non-user objects are returned too
        (Get-ADGroupMember -Recursive leaves them out). An object that belongs to several nested groups appears once.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, [Parameter(Mandatory)]$Group)
    $server = $Context.Server
    $groupDn = [string]$Group.DistinguishedName
    $filter = '(&(memberOf:1.2.840.113556.1.4.1941:={0})(!(objectClass=group)))' -f (ConvertTo-PraLdapValue $groupDn)
    $members = @(Invoke-PraRead $Context 'Get-ADObject/GroupMembers' $groupDn {
            ActiveDirectory\Get-ADObject -LDAPFilter $filter -Properties @('objectClass', 'sAMAccountName', 'name') -Server $server -ErrorAction Stop })
    return @($members | Where-Object { -not (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $_ 'objectClass' '')) 'group') })
}

function Get-PraTarget {
    <#
    .SYNOPSIS
        Objects to convert: -Identity, or the configured scope (Auto/OU, Group, Csv), filtered by
        mailbox type, exclusions and -MaxObjects. Sorted by sAMAccountName.
    .DESCRIPTION
        Only on-premises mailboxes are eligible (homeMDB set, msExchRecipientTypeDetails 1, 4, 16 or 32).
        System mailboxes (HealthMailbox*, SystemMailbox*, "Microsoft Exchange*") are always excluded.
        An explicit target (Identity or CSV line) that is not eligible stops the run.
        With -Identity the mailbox scope (-MailboxScope, the entry script's -Scope) is IGNORED: the one named
        object is accepted whatever its type (user, shared, room or equipment mailbox).
    #>
    [CmdletBinding()]
    param([hashtable]$Context, [string]$Identity, [string]$MailboxScope = 'All', [int]$MaxObjects = 0)
    $scope = $Context.Config.Scope; $server = $Context.Server
    $types = @(1)
    if ($Identity) { $types = @(1, 4, 16, 32) }
    elseif ((Test-PraOrdinalIgnoreCaseEqual $MailboxScope 'UsersOnly')) { $types = @(1) }
    elseif ((Test-PraOrdinalIgnoreCaseEqual $MailboxScope 'SharedOnly')) { $types = @(4) }
    else {
        if ($scope.IncludeShared) { $types += 4 }
        if ($scope.IncludeRoom) { $types += 16 }
        if ($scope.IncludeEquip) { $types += 32 }
    }
    $users = New-Object 'Collections.Generic.List[object]'
    $explicit = $false
    $groupMode = $false
    $Context.SkippedMembers = New-Object 'Collections.Generic.List[string]'
    if ($Identity) { $explicit = $true; $users.Add((Get-PraUser $Context $Identity)) }
    elseif (Test-PraOrdinalIgnoreCaseEqual $scope.Mode 'Csv') {
        $explicit = $true
        $entries = @(Read-PraTargetCsv -Path $scope.CsvPath)
        foreach ($entry in $entries) {
            $id = [string](Get-PraValue $entry 'Identity' '')
            if ([string]::IsNullOrWhiteSpace($id)) { throw 'A line of the target CSV file has no Identity: batch refused.' }
            $users.Add((Get-PraUser $Context $id.Trim()))
        }
    }
    elseif (Test-PraOrdinalIgnoreCaseEqual $scope.Mode 'Group') {
        $group = Resolve-PraGroup $Context $scope.GroupDN
        $groupName = [string](Get-PraValue $group 'Name' (Get-PraValue $group 'SamAccountName' ([string]$scope.GroupDN)))
        $members = @(Get-PraGroupMember $Context $group)
        $Context.ObjectsText = 'members of {0} ({1}, including nested groups)' -f $groupName, $members.Count
        if (-not $members.Count) {
            Write-PraItem -Context $Context -Status Warn -Text ('The group {0} has no member: nothing to convert.' -f $groupName)
            $Context.TargetsReported = $true
            return @()
        }
        Write-PraItem -Context $Context -Status Info -Icon Directory -Text ('Group {0}: {1} member(s), including nested groups' -f $groupName, $members.Count)
        $groupMode = $true
        foreach ($member in $members) {
            $class = [string](Get-PraValue $member 'objectClass' '')
            if (Test-PraOrdinalIgnoreCaseEqual $class 'user') { $users.Add((Get-PraUser $Context ([string]$member.DistinguishedName))); continue }
            $label = [string]@(@((Get-PraValue $member 'SamAccountName' ''), (Get-PraValue $member 'Name' ''), [string]$member.DistinguishedName) | Where-Object { $_ })[0]
            $kind = if (Test-PraOrdinalIgnoreCaseEqual $class 'computer') { 'a computer, not a mailbox' } elseif (Test-PraOrdinalIgnoreCaseEqual $class 'contact') { 'a contact, not an on-premises mailbox' }
                else { ('a {0} object, not a mailbox' -f $class) }
            Add-PraSkippedMember $Context $label $kind
        }
    }
    else {
        $filter = '(&(homeMDB=*)(|' + (($types | ForEach-Object { "(msExchRecipientTypeDetails=$_)" }) -join '') + '))'
        $parameters = @{ LDAPFilter=$filter; Properties=@('homeMDB','msExchRecipientTypeDetails','DisplayName'); Server=$server; ErrorAction='Stop' }
        if ($scope.SearchBase) { $parameters.SearchBase = $scope.SearchBase }
        foreach ($user in @(Invoke-PraRead $Context 'Get-ADUser/Scope' ([string]$scope.SearchBase) { ActiveDirectory\Get-ADUser @parameters })) { $users.Add($user) }
    }
    $seen = @{}; $selected = New-Object 'Collections.Generic.List[object]'
    $alreadyRemote = New-Object 'Collections.Generic.List[string]'
    foreach ($user in $users) {
        $id = ([guid]$user.ObjectGUID).ToString()
        if ($seen.ContainsKey($id)) { throw "The same object is listed twice (GUID $id). Fix the scope first." }
        $seen[$id] = $true
        $eligible = (Get-PraValue $user 'homeMDB' '') -and ([Linq.Enumerable]::Contains([long[]]@($types), [long](Get-PraValue $user 'msExchRecipientTypeDetails' 0)))
        $samName = [string]$user.SamAccountName
        $excluded = $samName.StartsWith('HealthMailbox', [StringComparison]::OrdinalIgnoreCase) -or $samName.StartsWith('SystemMailbox', [StringComparison]::OrdinalIgnoreCase) -or
            ([string](Get-PraValue $user 'DisplayName' '')).StartsWith('Microsoft Exchange', [StringComparison]::OrdinalIgnoreCase) -or (Test-PraOrdinalIn -IgnoreCase $user.SamAccountName $scope.ExcludeSamAccountNames)
        if (-not $eligible -or $excluded) {
            if ($explicit) {
                # The stop message names this object (the context still held the last object read).
                $Context.CurrentIdentity = $samName
                $converted = $null
                if (-not $eligible -and -not $excluded) { $converted = Find-PraConvertedBatch $Context $id }
                if ($null -ne $converted) {
                    $Context.NextSteps = @(Get-PraContinueStep $Context @($converted.ShortId))
                    $Context.NextOnFailure = $true
                    throw ("{0} is already converted by batch {1} (it is a remote mailbox now): nothing was changed. That batch can be continued: see the next steps." -f $samName, $converted.ShortId)
                }
                throw "Explicit target not eligible (not an on-premises mailbox of an accepted type) or excluded: $samName. Nothing converted."
            }
            if ($groupMode) {
                $reason = Get-PraSkipReason $user $excluded
                Add-PraSkippedMember $Context $samName $reason
                if (-not $excluded -and (Test-PraOrdinalEqual $reason 'already a remote mailbox')) { $alreadyRemote.Add($id) }
            }
            continue
        }
        $selected.Add($user)
    }
    if ($alreadyRemote.Count) {
        $batchIds = New-Object 'Collections.Generic.List[string]'
        $holders = Find-PraConvertedBatches -Context $Context -ObjectGuid $alreadyRemote.ToArray()
        foreach ($remoteId in $alreadyRemote) {
            $holder = $null
            if ($holders.TryGetValue($remoteId, [ref]$holder) -and -not (Test-PraOrdinalIn -IgnoreCase $holder.ShortId @($batchIds))) { $batchIds.Add([string]$holder.ShortId) }
        }
        if ($batchIds.Count) {
            $Context.ContinueSteps = @(Get-PraContinueStep $Context @($batchIds))
            $Context.NextSteps = @($Context.ContinueSteps)
        }
    }
    # Canonical, culture-free order (Sort-Object uses the ICU collation): sAMAccountName upper-cased, then the GUID, compared by code unit.
    $orderedItems = $selected.ToArray()
    $orderKeys = [string[]]@($orderedItems | ForEach-Object { ([string]$_.SamAccountName).ToUpperInvariant() + [string][char]0 + ([guid]$_.ObjectGUID).ToString() })
    [Array]::Sort([Array]$orderKeys, [Array]$orderedItems, [Collections.IComparer][StringComparer]::Ordinal)
    $ordered = @($orderedItems)
    if ($MaxObjects -gt 0) { $ordered = @($ordered | Select-Object -First $MaxObjects) }
    return $ordered
}
#endregion

#region 3. Attribute states -------------------------------------------------------------------

function Get-PraAttributeState {
    <#
    .SYNOPSIS
        Typed state of the managed attributes: @{ Present; Kind; Value } per attribute.
        A property that was not read is an error (never taken as "absent").
    #>
    [CmdletBinding()]
    param($User, [Collections.IDictionary]$Kinds)
    $states = [ordered]@{}
    foreach ($name in $Kinds.Keys) {
        if ($null -eq $User.PSObject.Properties[$name]) { throw "AD attribute not read: $name (GUID $($User.ObjectGUID))." }
        $raw = $User.$name; $present = $null -ne $raw; $value = $null
        if ($present -and $raw -is [string] -and $raw.Length -eq 0) { $present = $false }
        if ($present -and $raw -is [Collections.ICollection] -and $raw.Count -eq 0) { $present = $false }
        if ($present) {
            switch ($Kinds[$name]) {
                String { $value = [string]$raw }
                MultiString { $value = [string[]]@($raw | Get-PraOrdinalSorted) }
                Bytes { $value = [Convert]::ToBase64String([byte[]]$raw) }
                Bool { $value = [bool]$raw }
                Int { $value = ([int]$raw).ToString([Globalization.CultureInfo]::InvariantCulture) }
                Long { $value = ([int64]$raw).ToString([Globalization.CultureInfo]::InvariantCulture) }
            }
        }
        $states[$name] = [ordered]@{ Present=[bool]$present; Kind=[string]$Kinds[$name]; Value=$value }
    }
    return $states
}

function Resolve-PraKind {
    <# Official spelling of a stored attribute type, by ordinal comparison ($null when unknown): a switch over the stored text itself would be culture-sensitive (ICU ignores zero-weight characters). #>
    param([AllowNull()]$Kind)
    foreach ($known in 'String', 'MultiString', 'Bytes', 'Bool', 'Int', 'Long') { if ([string]::Equals([string]$Kind, $known, [StringComparison]::Ordinal)) { return $known } }
    return $null
}

function ConvertFrom-PraStoredValue {
    <# Value to write with Set-ADUser -Replace, from a stored typed state. #>
    [CmdletBinding()]
    param($State)
    if (-not $State.Present) { return $null }
    switch (Resolve-PraKind $State.Kind) {
        String { return [string]$State.Value }
        MultiString { return ,([string[]]@($State.Value)) }
        Bytes { return ,([Convert]::FromBase64String([string]$State.Value)) }
        Bool { return [bool]$State.Value }
        Int { return [int]::Parse([string]$State.Value, [Globalization.CultureInfo]::InvariantCulture) }
        Long { return [int64]::Parse([string]$State.Value, [Globalization.CultureInfo]::InvariantCulture) }
        default { throw "Unknown stored type: $($State.Kind)" }
    }
}

function Test-PraStateEqual {
    <#
    .SYNOPSIS
        Two typed states are equal (case-sensitive; multi-valued attributes compared as sorted sets).
    #>
    [CmdletBinding()]
    param($Left, $Right)
    if ([bool]$Left.Present -ne [bool]$Right.Present -or -not (Test-PraOrdinalEqual $Left.Kind $Right.Kind)) { return $false }
    if (-not $Left.Present) { return $true }
    if (Test-PraOrdinalEqual $Left.Kind 'MultiString') {
        $a = @($Left.Value | Get-PraOrdinalSorted); $b = @($Right.Value | Get-PraOrdinalSorted)
        if ($a.Count -ne $b.Count) { return $false }
        for ($i = 0; $i -lt $a.Count; $i++) { if (-not (Test-PraOrdinalEqual ([string]$a[$i]) ([string]$b[$i]))) { return $false } }
        return $true
    }
    return (Test-PraOrdinalEqual ([string]$Left.Value) ([string]$Right.Value))
}

function ConvertTo-PraLogText {
    <# Escapes control characters, quotes and backslashes of an AD value (the value is never cut). #>
    [CmdletBinding()]
    param([AllowEmptyString()][string]$Value)
    # Most values have nothing to escape: the test is one match, and the replacement (a delegate made for each call) is only built for the others.
    if (-not $script:LogEscape.IsMatch($Value)) { return $Value }
    return $script:LogEscape.Replace($Value, [Text.RegularExpressions.MatchEvaluator]{
            param($match)
            # On the character CODE, never on the string (ICU string comparison ignores control characters: U+0001 -eq U+0008).
            $code = [int][char]$match.Value[0]
            switch ($code) {
                13 { '\r'; break }
                10 { '\n'; break }
                9 { '\t'; break }
                92 { '\\'; break }
                34 { '\"'; break }
                default { '\u{0:x4}' -f $code }
            }
        })
}

function Format-PraAttributeValue {
    <#
    .SYNOPSIS
        Full, readable value(s) of a typed state for the log: <absent>, false and 0 stay distinct;
        a multi-valued attribute returns one line per value.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$State)
    if ($State.Present -isnot [bool]) { throw 'Display: presence of the attribute not captured.' }
    if (-not $State.Present) { return '<absent>' }
    switch (Resolve-PraKind $State.Kind) {
        String { return ('"' + (ConvertTo-PraLogText -Value ([string]$State.Value)) + '"') }
        Bool { if ($State.Value) { return 'true' } else { return 'false' } }
        Int { return [string]$State.Value }
        Long { return [string]$State.Value }
        MultiString {
            $values = @($State.Value)
            if (-not $values.Count) { return '[] (0 values)' }
            for ($index = 0; $index -lt $values.Count; $index++) {
                '[{0}/{1}] "{2}"' -f ($index + 1), $values.Count, (ConvertTo-PraLogText -Value ([string]$values[$index]))
            }
            return
        }
        Bytes {
            $bytes = [Convert]::FromBase64String([string]$State.Value)
            $base64 = [Convert]::ToBase64String($bytes)
            if ($bytes.Length -eq 16) { return ('GUID={0} ; Base64={1} (16 bytes)' -f ([guid]::new($bytes)).ToString(), $base64) }
            return ('Base64={0} ({1} bytes)' -f $base64, $bytes.Length)
        }
        default { throw "Display: unknown type '$($State.Kind)'." }
    }
}

function Format-PraShortValue {
    <# Short value for the console: DN reduced to its first part, GUID for 16-byte values, (none) for absent. #>
    param([Parameter(Mandatory)]$State)
    if (-not $State.Present) { return '(none)' }
    switch (Resolve-PraKind $State.Kind) {
        Bool { if ($State.Value) { return 'true' } else { return 'false' } }
        Bytes {
            $bytes = [Convert]::FromBase64String([string]$State.Value)
            if ($bytes.Length -eq 16) { return ([guid]::new($bytes)).ToString() }
            return ('{0} bytes' -f $bytes.Length)
        }
        MultiString { return ('{0} value(s)' -f @($State.Value).Count) }
        default {
            $text = ConvertTo-PraLogText -Value ([string]$State.Value)
            if ($text -match '^(CN|OU)=[^,]+,.+,DC=') { $text = ($text -split ',')[0] + ',...' }
            if ($text.StartsWith('/o=', [StringComparison]::Ordinal)) { $text = '...' + $text.Substring($text.LastIndexOf('/', [StringComparison]::Ordinal)) }
            return $text
        }
    }
}

function Test-PraPlanChange {
    <# True when the plan changes something in Active Directory: a managed attribute whose planned value is not the captured one, or a licence group membership that changes. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)]$Plan)
    foreach ($name in $Plan.Kinds.Keys) { if (-not (Test-PraStateEqual -Left $Plan.Record.Attributes[$name] -Right $Plan.Desired[$name])) { return $true } }
    $group = Get-PraValue $Plan.Record 'Licensing' $null
    if ($null -ne $group -and [bool](Get-PraValue $group 'Enabled' $false) -and -not (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $group 'WasMember' $false)) ([string](Get-PraValue $group 'DesiredMember' $false)))) { return $true }
    return $false
}

function Write-PraAdDelta {
    <#
    .SYNOPSIS
        Shows what changes for one object: BEFORE / PLANNED, or VERIFIED after a successful AD re-read.
    .DESCRIPTION
        Console: one header line per object, then only the attributes that change (green = added,
        yellow = changed, red = removed) and the licence group. Log: every managed attribute with all
        its values BEFORE and PLANNED (or VERIFIED). Colours describe changes, not errors.
        VERIFIED is refused unless the object was really verified in Apply mode.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)]$Plan, [ValidateSet('Planned','Verified')][string]$Stage = 'Planned')
    if ((Test-PraOrdinalIgnoreCaseEqual $Stage 'Verified') -and ((-not (Test-PraOrdinalIgnoreCaseEqual $Context.Mode 'Apply')) -or -not $Context.AllowMutation -or
            (Test-PraOrdinalIgnoreCaseEqual $Context.Action 'Check') -or $WhatIfPreference -or $Plan.Row.ADVerified -ne $true)) {
        throw 'VERIFIED display refused: no successful AD verification in Apply mode.'
    }
    $afterLabel = if ((Test-PraOrdinalIgnoreCaseEqual $Stage 'Verified')) { 'VERIFIED' } else { 'PLANNED' }
    $heading = if ((Test-PraOrdinalIgnoreCaseEqual $Stage 'Verified')) { 'AD VERIFIED' } else { 'AD PLAN - planned values, not applied' }
    $record = $Plan.Record
    # The log lines of the object (every attribute with its values) are written in one go.
    $logLines = New-Object 'Collections.Generic.List[string]'
    $logLines.Add("$heading | $(ConvertTo-PraLogText -Value $record.SamAccountName) | $($Plan.Operation) | Mode=$($Context.Mode) | GUID=$($record.ObjectGuid)")
    $palette = @{ ADD='Green'; CHANGE='Yellow'; REMOVE='Red'; UNCHANGED='DarkGray' }
    $consoleLines = New-Object 'Collections.Generic.List[object]'
    $unchanged = 0
    foreach ($name in $Plan.Kinds.Keys) {
        $before = $record.Attributes[$name]; $after = $Plan.Desired[$name]
        $change = if (Test-PraStateEqual -Left $before -Right $after) { 'UNCHANGED' } elseif (-not $before.Present) { 'ADD' } elseif (-not $after.Present) { 'REMOVE' } else { 'CHANGE' }
        $logLines.Add("ATTRIBUTE | $name | $change | Type=$($Plan.Kinds[$name])")
        foreach ($value in @(Format-PraAttributeValue -State $before)) { $logLines.Add("  $name | BEFORE : $value") }
        foreach ($value in @(Format-PraAttributeValue -State $after)) { $logLines.Add("  $name | $afterLabel : $value") }
        if ((Test-PraOrdinalIgnoreCaseEqual $change 'UNCHANGED')) { $unchanged++; continue }
        if ((Test-PraOrdinalIgnoreCaseEqual ($Plan.Kinds[$name]) 'MultiString') -and $before.Present -and $after.Present) {
            $old = @($before.Value); $new = @($after.Value)
            foreach ($value in $new | Where-Object { -not (Test-PraOrdinalIn $_ $old) }) { $consoleLines.Add(@($name, ('+ ' + (ConvertTo-PraLogText -Value $value)), 'Green')) }
            foreach ($value in $old | Where-Object { -not (Test-PraOrdinalIn $_ $new) }) { $consoleLines.Add(@($name, ('- ' + (ConvertTo-PraLogText -Value $value)), 'Red')) }
        }
        else { $consoleLines.Add(@($name, ('{0}  {1}  {2}' -f (Format-PraShortValue $before), [char]0x2192, (Format-PraShortValue $after)), $palette[$change])) }
    }
    $group = $record.Licensing
    if ($group.Enabled) {
        $change = if ((Test-PraOrdinalIgnoreCaseEqual $group.WasMember $group.DesiredMember)) { 'UNCHANGED' } elseif ($group.DesiredMember) { 'ADD' } else { 'REMOVE' }
        $beforeText = if ($group.WasMember) { 'Member' } else { 'Not member' }
        $afterText = if ($group.DesiredMember) { 'Member' } else { 'Not member' }
        $logLines.Add("LICENCE GROUP | $(ConvertTo-PraLogText -Value $group.GroupDN) | $change")
        $logLines.Add("  Licence group | BEFORE : $beforeText")
        $logLines.Add("  Licence group | $afterLabel : $afterText")
        if ((-not (Test-PraOrdinalIgnoreCaseEqual $change 'UNCHANGED'))) {
            $groupName = (($group.GroupDN -split ',')[0] -replace '^CN=', '')
            $consoleLines.Add(@(('licence group ' + $groupName), ('{0}  {1}  {2}' -f $beforeText.ToLowerInvariant(), [char]0x2192, $afterText.ToLowerInvariant()), $palette[$change]))
        }
    }
    else { $logLines.Add('LICENCE GROUP | not managed for this operation') }
    Write-PraLog -Context $Context -Lines $logLines.ToArray() -Level Detail
    $shared = $record.SharedPermissions
    $permissionText = ''
    if ($record.IsShared -and (Test-PraOrdinalIgnoreCaseEqual $Plan.Operation 'Convert')) {
        $permissionText = ' {0} {1} FullAccess {0} {2} SendAs {0} {3} SendOnBehalf' -f [char]0x00B7, @($shared.FullAccess).Count, @($shared.SendAs).Count, @($shared.SendOnBehalf).Count
    }

    # Console.
    $beforeType = [string]$record.Attributes['msExchRecipientTypeDetails'].Value
    $afterType = [string]$Plan.Desired['msExchRecipientTypeDetails'].Value
    $typeText = if ($script:RecipientTypeNames.ContainsKey($beforeType)) { $script:RecipientTypeNames[$beforeType] } else { $beforeType }
    if ((-not (Test-PraOrdinalIgnoreCaseEqual $afterType $beforeType))) { $typeText += (' {0} ' -f [char]0x2192) + $(if ($script:RecipientTypeNames.ContainsKey($afterType)) { $script:RecipientTypeNames[$afterType] } else { $afterType }) }
    if ((Test-PraOrdinalIgnoreCaseEqual $Stage 'Verified')) {
        $groupAction = [string](Get-PraValue $Plan.Row 'GroupAction' '')
        $pendingText = if ((Test-PraOrdinalIgnoreCaseEqual $Plan.Operation 'Convert')) { 'next: Exchange Online part (mailbox, licence, permissions)' } else { 'next: Exchange Online deprovisioning check' }
        $statusText = switch ([string]$Plan.Row.FinalStatus) { 'Pending' { $pendingText } 'AlreadyDone' { 'already in the expected state' } default { 'done' } }
        $text = '{0}  {1}  {2} AD verified, {3} attribute(s) changed{4} {2} {5}' -f $record.SamAccountName, $typeText, [char]0x00B7, ($Plan.Kinds.Count - $unchanged), $(if ((Test-PraOrdinalIn $groupAction @('Added','Removed') -IgnoreCase)) { ', licence group ' + $groupAction.ToLowerInvariant() } else { '' }), $statusText
        Write-PraItem -Context $Context -Status Ok -Text $text
        return
    }
    $operationText = switch ($Plan.Operation) { 'Deprovision' { 'deprovision in Exchange Online first' } 'AlreadyRecovered' { 'already restored' } 'RestoreTag' { 'restore the retention tag' } default { $Plan.Operation.ToLowerInvariant() } }
    Write-Host ''
    Write-PraHost @(@('      '), @(($record.SamAccountName + '  '), 'White'), @(([string]$record.UserPrincipalName + '  '), 'DarkGray'), @($typeText, 'Cyan'), @(('  ' + [char]0x00B7 + ' ' + $operationText + $permissionText), 'DarkGray'))
    foreach ($line in $consoleLines) { Write-PraHost @('         ', ('{0,-28} ' -f $line[0]), $line[1]) -Color $line[2] }
    $keptCloud = @(if ($record.Contains('KeptX500')) { $record['KeptX500'] | Where-Object { $_ } })
    if ($keptCloud.Count) {
        foreach ($value in $keptCloud) { Write-PraLog -Context $Context -Message ("  proxyAddresses | KEPT X500 (written back by Entra Connect, or read in Exchange Online) : {0}" -f (ConvertTo-PraLogText -Value $value)) -Level Detail }
        Write-PraItem -Context $Context -Status Info -Text ('{0}: {1} cloud X500 address(es) kept (written back by Entra Connect, or read in Exchange Online; replies to messages sent from the cloud keep working)' -f $record.SamAccountName, $keptCloud.Count)
    }
    if ((Test-PraOrdinalIgnoreCaseEqual $Plan.Operation 'Convert')) {
        # The cloud phase proves these addresses in Exchange Online (a reply to an old message is addressed by legacyExchangeDN); here the operator only sees how many.
        $verifyX500 = @(if ($record.Contains('ExpectedX500')) { $record['ExpectedX500'] | Where-Object { $_ } })
        foreach ($value in $verifyX500) { Write-PraLog -Context $Context -Message ("  X500 to verify in Exchange Online : {0}" -f (ConvertTo-PraLogText -Value $value)) -Level Detail }
        Write-PraItem -Context $Context -Status Info -Text ('{0}: X500 to verify after the conversion: {1}{2}' -f $record.SamAccountName, $verifyX500.Count, $(if ($verifyX500.Count) { '' } else { ' (no legacyExchangeDN and no X500 address on premises)' }))
    }
    if (-not $consoleLines.Count) { Write-PraHost @(@('         '), @('no change: the object is already in the expected state', 'DarkGray')) }
    elseif ($unchanged) { Write-PraHost @(@('         '), @(('{0} other managed attribute(s) unchanged (full values in the log)' -f $unchanged), 'DarkGray')) }
    $drift = @(if ($null -ne $Plan.PSObject.Properties['Drift']) { $Plan.Drift })
    if ($drift.Count -and (Test-PraOrdinalIgnoreCaseEqual $Stage 'Planned')) {
        $Context.CurrentIdentity = [string]$record.ObjectGuid
        Write-PraLog -Context $Context -Level Warning -Message ('{0}: changed since the batch left it ({1}). The saved values are put back over what is there now: check the PLANNED values above before the Apply.' -f $record.SamAccountName, ($drift -join ', '))
    }
    if ($permissionText) {
        # Who will get access in Exchange Online: a few names on screen, the complete list in the log.
        foreach ($right in @('FullAccess', 'SendAs', 'SendOnBehalf')) {
            $value = Get-PraValue $shared $right @()
            $holders = @(@($value) | Where-Object { $_ })
            Write-PraLog -Context $Context -Message ("PERMISSIONS | {0} | {1} ({2}) | {3}" -f $record.SamAccountName, $right, $holders.Count, $(if ($holders.Count) { $holders -join ', ' } else { '(none)' })) -Level Detail
            if (-not $holders.Count) { continue }
            $names = @($holders | Select-Object -First 3) -join ', '
            if ($holders.Count -gt 3) { $names += (' + {0} more (full list in the log)' -f ($holders.Count - 3)) }
            Write-PraHost @('         ', ('{0,-28} ' -f ($right + ' to')), $names) -Color 'Gray'
        }
        $ignoredEntries = Get-PraValue (Get-PraValue $Context '_PraIgnoredTrustees' @{}) ([string]$record.ObjectGuid) @()
        $ignoredEntries = @($ignoredEntries | Where-Object { $_ })
        if ($ignoredEntries.Count) {
            # A warning, not an error: the account no longer exists or is not a user or a group, so nothing can be granted to it.
            Write-PraLog -Context $Context -Level Warning -Message ('{0}: {1} permission entr{2} ignored, account unknown in AD (deleted, or from another domain) or not a user or a group: {3}' -f
                $record.SamAccountName, $ignoredEntries.Count, $(if ($ignoredEntries.Count -gt 1) { 'ies' } else { 'y' }), ($ignoredEntries -join '; '))
        }
        $inheritedTable = Get-PraValue $Context '_PraInheritedSendAs' @{}
        $inheritedFailed = Get-PraValue $Context '_PraInheritedSendAsUnresolved' @{}
        $inheritedKey = [string]$record.ObjectGuid
        if (($inheritedTable.ContainsKey($inheritedKey) -or $inheritedFailed.ContainsKey($inheritedKey)) -and (Test-PraOrdinalIgnoreCaseEqual $Stage 'Planned')) {
            Write-PraLog -Context $Context -Level Warning -Message (Get-PraInheritedSendAsWarning -Name ([string]$record.SamAccountName) -Count $(if ($inheritedTable.ContainsKey($inheritedKey)) { @($inheritedTable[$inheritedKey]).Count } else { 0 }) -Unresolved $(if ($inheritedFailed.ContainsKey($inheritedKey)) { [int]$inheritedFailed[$inheritedKey] } else { 0 }))
        }
        $deniedTable = Get-PraValue $Context '_PraDeniedTrustees' @{}
        $denied = if ($deniedTable.ContainsKey([string]$record.ObjectGuid)) { $deniedTable[[string]$record.ObjectGuid] } else { $null }
        if ($null -ne $denied -and (Test-PraOrdinalIgnoreCaseEqual $Stage 'Planned')) {
            $deniedList = @($denied.Entries)
            $grantedList = @($denied.Granted)
            $denyEntry = '{0}: {1}{2}' -f $record.SamAccountName, ($deniedList -join ', '), $(if ($grantedList.Count) { ' (granted anyway: ' + ($grantedList -join ', ') + ')' } else { '' })
            if (-not $Context.ContainsKey('_PraDenySeen')) { $Context['_PraDenySeen'] = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); $Context['DenyReport'] = New-Object 'Collections.Generic.List[string]' }
            if ($Context['_PraDenySeen'].Add($denyEntry)) { $Context['DenyReport'].Add($denyEntry) }
            Write-PraLog -Context $Context -Level Warning -Message ('{0}: {1} Deny entr{2} on premises ({3}). Exchange Online is given Allow entries only, so {4} not reproduced.{5}' -f
                $record.SamAccountName, $deniedList.Count, $(if ($deniedList.Count -gt 1) { 'ies' } else { 'y' }), ($deniedList -join '; '), $(if ($deniedList.Count -gt 1) { 'they are' } else { 'it is' }),
                $(if ($grantedList.Count) { ' Denied here and granted anyway (directly or through a group): {0}. They get access in Exchange Online: remove it there after the conversion if they must stay denied.' -f ($grantedList -join ', ') } else { '' }))
        }
    }
}

function Get-PraInheritedSendAsWarning {
    <# The one warning about the SendAs holders of a shared mailbox that come only from an inherited entry of its security descriptor: how many they are, why they are not reproduced, and where the list is. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Name, [Parameter(Mandatory)][int]$Count, [int]$Unresolved = 0)
    $tail = if ($Unresolved -gt 0) { ' {0} inherited entr{1} could not be resolved: the holders behind {2} are not counted.' -f $Unresolved, $(if ($Unresolved -gt 1) { 'ies' } else { 'y' }), $(if ($Unresolved -gt 1) { 'them' } else { 'it' }) } else { '' }
    if ($Count -eq 0) { return ('{0}: {1} inherited SendAs entr{2} could not be resolved, so the SendAs holders that come only from inheritance on premises are not known; they are not reproduced in Exchange Online (only the entries of the object itself are). Grant SendAs in Exchange Online after the conversion to the ones that must keep it.' -f $Name, $Unresolved, $(if ($Unresolved -gt 1) { 'ies' } else { 'y' })) }
    return (('{0}: {1} SendAs holder{2} come{3} only from inheritance on premises and {4} not reproduced in Exchange Online (only the entries of the object itself are). The list is in the log, on the line PERMISSIONS INHERITED SENDAS of this object. Grant SendAs in Exchange Online after the conversion to the ones that must keep it.' -f
        $Name, $Count, $(if ($Count -gt 1) { 's' } else { '' }), $(if ($Count -gt 1) { '' } else { 's' }), $(if ($Count -gt 1) { 'are' } else { 'is' })) + $tail)
}

function Get-PraRoutingAddress {
    <#
    .SYNOPSIS
        Routing address of the remote mailbox (targetAddress): an existing proxy address in
        Routing.RoutingDomain (AutoDetect), otherwise <alias>@RoutingDomain.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, $User)
    $domain = $Context.Config.Routing.RoutingDomain
    $proxies = @($User.proxyAddresses)
    $primary = @($proxies | Where-Object { $_ -cmatch '^SMTP:' } | Select-Object -First 1)
    $address = if ($primary.Count) { $primary[0].Substring(5) } else { [string](Get-PraValue $User 'mail' '') }
    $local = if ($address) { ($address -split '@', 2)[0] } else { [string](Get-PraValue $User 'mailNickname' '') }
    if ($Context.Config.Routing.AutoDetect) {
        $existing = @($proxies | Where-Object { $_ -imatch '^smtp:.+@.+\.mail\.onmicrosoft\.com\z' } | ForEach-Object { $_.Substring(5) })
        $match = @($existing | Where-Object { (Test-PraOrdinalIgnoreCaseEqual (($_ -split '@', 2)[0]) $local) -and $_ -imatch "@$([regex]::Escape($domain))\z" })
        if (-not $match.Count) { $match = @($existing | Where-Object { $_ -imatch "@$([regex]::Escape($domain))\z" }) }
        if ($match.Count -eq 1) { return [string]$match[0] }
        if ($match.Count -gt 1) { throw "Several routing addresses possible for $($User.SamAccountName): keep one proxy address in $domain." }
    }
    if (-not $local -or $local -match '[\s@]' -or $domain -notmatch '^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\z') { throw "No valid routing address for $($User.SamAccountName) (check Routing.RoutingDomain and the mail alias)." }
    return "$local@$domain"
}

function Test-PraX500Address {
    <# True for a proxy address of type X500 (the type prefix is compared ordinal, ignoring case; the rest of the value is never touched). #>
    [OutputType([bool])]
    param([AllowNull()][string]$Value)
    return (-not [string]::IsNullOrEmpty($Value)) -and $Value.StartsWith('X500:', [StringComparison]::OrdinalIgnoreCase)
}

function Get-PraProxyAddressKey {
    <# Comparison key of a proxy address: the type prefix as written (SMTP: is the primary address, smtp: a secondary one), the address after the colon in lower case. #>
    [OutputType([string])]
    param([AllowNull()][string]$Value)
    if ($null -eq $Value) { return '' }
    $colon = $Value.IndexOf(':', [StringComparison]::Ordinal)
    if ($colon -lt 0) { return $Value.ToLowerInvariant() }
    return $Value.Substring(0, $colon + 1) + $Value.Substring($colon + 1).ToLowerInvariant()
}

function Test-PraCloudX500Value {
    <#
        True for the X500 address of a cloud recipient as the Recover cloud phase reads it in Exchange Online (X500:<LegacyExchangeDN>):
        the X500 type, an X.500 DN that starts with /o=, at most the length of an expected X500 address, no control character.
        It travels in a Finalize package from the cloud server to the AD server, where it is written into proxyAddresses: anything else is refused.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowNull()][AllowEmptyString()][string]$Value)
    if ([string]::IsNullOrEmpty($Value) -or $Value.Length -gt $script:MaxExpectedX500Length) { return $false }
    if (-not $Value.StartsWith('X500:/o=', [StringComparison]::OrdinalIgnoreCase) -or $Value.Length -le 8) { return $false }
    foreach ($character in $Value.ToCharArray()) { if ([char]::IsControl($character)) { return $false } }
    return $true
}

function Get-PraX500Difference {
    <#
    .SYNOPSIS
        Compares two stored proxyAddresses states, X500 entries on one side and every other entry on the other.
    .DESCRIPTION
        While an object is a remote mailbox, Entra Connect (Exchange hybrid writeback) adds an X500 address of the cloud mailbox to proxyAddresses.
        Added   = X500 entries of Current that are not in Reference (ordinal, ignoring case, on the whole value)
        Removed = X500 entries of Reference that are not in Current
        OtherEqual = every entry that is not X500 is identical (sorted sets; the type prefix as written, the address ignoring case): the only difference left, if any, is X500.
    #>
    [CmdletBinding()]
    param($Current, $Reference)
    $now = if ($null -ne $Current -and [bool]$Current.Present) { @([string[]]@($Current.Value)) } else { @() }
    $was = if ($null -ne $Reference -and [bool]$Reference.Present) { @([string[]]@($Reference.Value)) } else { @() }
    $nowX = @($now | Where-Object { Test-PraX500Address $_ }); $wasX = @($was | Where-Object { Test-PraX500Address $_ })
    $added = New-Object 'Collections.Generic.List[string]'
    foreach ($value in $nowX) { if (-not (Test-PraOrdinalIn $value $wasX -IgnoreCase) -and -not (Test-PraOrdinalIn $value $added.ToArray() -IgnoreCase)) { $added.Add([string]$value) } }
    $removed = @($wasX | Where-Object { -not (Test-PraOrdinalIn $_ $nowX -IgnoreCase) })
    $a = @($now | Where-Object { -not (Test-PraX500Address $_) } | ForEach-Object { Get-PraProxyAddressKey $_ } | Get-PraOrdinalSorted); $b = @($was | Where-Object { -not (Test-PraX500Address $_) } | ForEach-Object { Get-PraProxyAddressKey $_ } | Get-PraOrdinalSorted)
    $same = ($a.Count -eq $b.Count)
    if ($same) { for ($i = 0; $i -lt $a.Count; $i++) { if (-not (Test-PraOrdinalEqual ([string]$a[$i]) ([string]$b[$i]))) { $same = $false; break } } }
    return [pscustomobject]@{ OtherEqual = $same; Added = [string[]]$added.ToArray(); Removed = [string[]]@($removed) }
}

function Get-PraStateDrift {
    <#
    .SYNOPSIS
        The managed attributes that are not in the state a Convert batch left them in: the names of those whose current value is neither the value the batch wrote nor the original value that Recover restores.
    .DESCRIPTION
        Read only. -Current and -Original are the typed states of the attributes (as captured now and as saved before the conversion); -Planned is the state the batch wrote (PlannedAttributes).
        proxyAddresses: the X500 addresses that Exchange hybrid writeback adds are not a difference. A record without PlannedAttributes (an old batch) has no drift.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)]$Current, $Planned, $Original, [Parameter(Mandatory)][string[]]$Name)
    $names = New-Object 'Collections.Generic.List[string]'
    if ($null -eq $Planned -or $null -eq $Original) { return [string[]]$names.ToArray() }
    foreach ($attribute in $Name) {
        $wrote = Get-PraValue $Planned $attribute $null; $was = Get-PraValue $Original $attribute $null; $now = $Current[$attribute]
        if ($null -eq $wrote -or $null -eq $was -or $null -eq $now) { continue }
        if (Test-PraOrdinalEqual $attribute 'proxyAddresses') {
            if (-not (Get-PraX500Difference $now $wrote).OtherEqual -and -not (Get-PraX500Difference $now $was).OtherEqual) { $names.Add($attribute) }
        }
        elseif (-not (Test-PraStateEqual -Left $now -Right $wrote) -and -not (Test-PraStateEqual -Left $now -Right $was)) { $names.Add($attribute) }
    }
    return [string[]]$names.ToArray()
}

function Get-PraExpectedX500 {
    <#
    .SYNOPSIS
        X500 addresses that the cloud mailbox must carry so that a reply to an old message, a meeting update or a cached Outlook entry (all addressed by
        legacyExchangeDN, internally IMCEAEX) still reaches it: X500:<legacyExchangeDN> when it is not empty, then every X500 entry of the on-premises proxyAddresses.
    .DESCRIPTION
        Read only. Duplicates are removed (ordinal, ignoring case, on the whole value); the first spelling is kept, byte for byte. The prefix of the
        legacyExchangeDN is written X500: (the type prefix of the other entries keeps whatever case it has on premises).
    #>
    [OutputType([string[]])]
    param([AllowNull()][AllowEmptyString()][string]$LegacyExchangeDN, [AllowNull()][string[]]$ProxyAddresses)
    $seen = New-Object 'Collections.Generic.HashSet[string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    $list = New-Object 'Collections.Generic.List[string]'
    if (-not [string]::IsNullOrWhiteSpace($LegacyExchangeDN)) { $value = 'X500:' + $LegacyExchangeDN; if ($seen.Add($value)) { $list.Add($value) } }
    foreach ($address in @($ProxyAddresses)) { if (Test-PraX500Address $address) { if ($seen.Add([string]$address)) { $list.Add([string]$address) } } }
    if ($list.Count -gt $script:MaxExpectedX500) { throw "Too many X500 addresses to verify ($($list.Count), limit $($script:MaxExpectedX500))." }
    foreach ($value in $list) { if ($value.Length -gt $script:MaxExpectedX500Length) { throw "X500 address too long to verify ($($value.Length) characters, limit $($script:MaxExpectedX500Length))." } }
    return [string[]]$list.ToArray()
}
#endregion

#region 4. Shared permissions ------------------------------------------------------------------

function Initialize-PraPermissionCache {
    <#
    .SYNOPSIS
        Clears the cache of expanded permission groups of this run (never touches AD or receipts).
    #>
    [CmdletBinding()]
    param([hashtable]$Context)
    [void]$script:PermissionCaches.Remove($Context)
    [void]$Context.Remove('_PraTrusteeAnchors')
}

function Get-PraPermissionCache {
    <# Bounded cache (groups, trustees) shared by the shared mailboxes of one batch. #>
    [CmdletBinding()]
    param([hashtable]$Context)
    $policy = (@($Context.Config.SharedMailbox.ExcludeTrusteeSamAccountNames | Get-PraOrdinalSorted) -join "`n")
    $cache = $null
    if ($script:PermissionCaches.TryGetValue($Context, [ref]$cache)) {
        if ((Test-PraOrdinalIgnoreCaseEqual $cache.Server $Context.Server) -and (Test-PraOrdinalEqual $cache.Policy $policy)) { return $cache }
        [void]$script:PermissionCaches.Remove($Context)
    }
    $cache = @{ Server=[string]$Context.Server; Policy=$policy; Entries=@{}; Order=(New-Object 'Collections.Generic.Queue[string]'); UpnCount=0; MaxEntries=512; MaxUpns=100000; CharacterCount=0L; MaxCharacters=8000000L }
    $script:PermissionCaches.Add($Context, $cache)
    return $cache
}

function Add-PraPermissionCache {
    [CmdletBinding()]
    param([hashtable]$Context, [string]$Key, [AllowEmptyCollection()][string[]]$Upns)
    $cache = Get-PraPermissionCache -Context $Context
    if ($cache.Entries.ContainsKey($Key)) { return }
    $characters = 0L; foreach ($upn in $Upns) { $characters += $upn.Length }
    # The limits only reduce re-use; they never limit the permissions that are backed up.
    if ($Upns.Count -gt $cache.MaxUpns -or $characters -gt $cache.MaxCharacters) { return }
    while ($cache.Entries.Count -ge $cache.MaxEntries -or ($cache.UpnCount + $Upns.Count) -gt $cache.MaxUpns -or ($cache.CharacterCount + $characters) -gt $cache.MaxCharacters) {
        $oldKey = $cache.Order.Dequeue(); $old = $cache.Entries[$oldKey]
        $cache.UpnCount -= $old.Upns.Count; $cache.CharacterCount -= $old.Characters; $cache.Entries.Remove($oldKey)
    }
    $cache.Entries[$Key] = @{ Upns=[string[]]$Upns; Characters=$characters; CapturedUtc=[DateTime]::UtcNow.ToString('o') }
    $cache.Order.Enqueue($Key); $cache.UpnCount += $Upns.Count; $cache.CharacterCount += $characters
}

function Test-PraConsistencyGuidSchema {
    <# True when the schema of the forest has ms-DS-ConsistencyGuid (read once per run, never an error: an answer that cannot be read is "no"). #>
    [CmdletBinding()]
    param([hashtable]$Context)
    if ($Context.ContainsKey('_PraConsistencyGuidSchema')) { return [bool]$Context['_PraConsistencyGuidSchema'] }
    $available = $false
    try {
        $schema = [string](ActiveDirectory\Get-ADRootDSE -Server $Context.Server -ErrorAction Stop).schemaNamingContext
        if ($schema) { $available = (@(ActiveDirectory\Get-ADObject -SearchBase $schema -LDAPFilter '(&(objectClass=attributeSchema)(lDAPDisplayName=mS-DS-ConsistencyGuid))' -Server $Context.Server -ErrorAction Stop).Count -eq 1) }
        else { $Context['_PraConsistencyGuidSchemaUnreadable'] = $true }
    }
    catch {
        # The anchors recorded for trustees are then incomplete: the record says so (SharedTrusteeAnchorsIncomplete) and a trustee only has to be a synchronised account.
        $Context['_PraConsistencyGuidSchemaUnreadable'] = $true
        Write-PraLog -Context $Context -Message ('ms-DS-ConsistencyGuid: schema not readable, only the objectGUID is recorded for trustees ({0})' -f $_.Exception.Message) -Level Detail
    }
    $Context['_PraConsistencyGuidSchema'] = $available
    return $available
}

function Add-PraTrusteeAnchor {
    <# Remembers the source anchors (objectGUID, and ms-DS-ConsistencyGuid when the object has it) of a trustee seen in this run, by UPN. #>
    [CmdletBinding()]
    param([hashtable]$Context, [string]$Upn, $Object)
    if (-not $Context.ContainsKey('_PraTrusteeAnchors')) { $Context['_PraTrusteeAnchors'] = New-Object 'Collections.Generic.Dictionary[string,string[]]' ([StringComparer]::OrdinalIgnoreCase) }
    $anchors = New-Object 'Collections.Generic.List[string]'
    foreach ($value in @((Get-PraValue $Object 'mS-DS-ConsistencyGuid' $null), (Get-PraValue $Object 'ObjectGUID' $null))) {
        $text = ConvertTo-PraImmutableId -Value $value
        if ($text -and -not $anchors.Contains($text)) { $anchors.Add($text) }
    }
    if ($anchors.Count) { $Context['_PraTrusteeAnchors'][$Upn] = [string[]]$anchors.ToArray() }
}

function Expand-PraTrustee {
    <# UPN(s) of a trustee: the user itself, or the members of a group (recursive), minus the exclusions. #>
    [CmdletBinding()]
    param([hashtable]$Context, $Object)
    $excluded = @($Context.Config.SharedMailbox.ExcludeTrusteeSamAccountNames)
    if (Test-PraOrdinalIn -IgnoreCase (Get-PraValue $Object 'sAMAccountName' '') $excluded) { return }
    if (Test-PraOrdinalIgnoreCaseEqual $Object.objectClass 'user') {
        $upn = [string](Get-PraValue $Object 'userPrincipalName' '')
        if (-not $upn) { throw "Trustee without UPN: $($Object.DistinguishedName)" }
        Add-PraTrusteeAnchor -Context $Context -Upn $upn -Object $Object
        return $upn
    }
    if (-not (Test-PraOrdinalIgnoreCaseEqual $Object.objectClass 'group')) { throw "Unsupported trustee type: $($Object.objectClass)" }
    $cache = Get-PraPermissionCache -Context $Context
    $key = 'group:' + ([string]$Object.DistinguishedName).ToLowerInvariant()
    if ($cache.Entries.ContainsKey($key)) {
        Write-PraLog -Context $Context -Message ("PERMISSIONS CACHE | $($Object.DistinguishedName) | UPN=$($cache.Entries[$key].Upns.Count) | captured=$($cache.Entries[$key].CapturedUtc)") -Level Debug
        return $cache.Entries[$key].Upns
    }
    $Context.CurrentOperation = 'Expand-PermissionGroup'; $Context.CurrentIdentity = [string]$Object.DistinguishedName
    $seen = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $upns = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    Write-PraLog -Context $Context -Message ("PERMISSIONS GROUP BEGIN | DC=$($Context.Server) | $($Object.DistinguishedName)") -Level Debug
    # Members are streamed: the whole member list of a large group is never kept in memory.
    ActiveDirectory\Get-ADGroupMember -Identity $Object.DistinguishedName -Recursive -Server $Context.Server -ErrorAction Stop | ForEach-Object {
        $member = $_
        if ((Test-PraOrdinalIgnoreCaseEqual $member.objectClass 'user') -and $seen.Add([string]$member.DistinguishedName)) {
            $memberKey = 'user:' + ([string]$member.DistinguishedName).ToLowerInvariant()
            if ($cache.Entries.ContainsKey($memberKey)) {
                foreach ($upn in $cache.Entries[$memberKey].Upns) { [void]$upns.Add($upn) }
            }
            else {
                $memberProperties = @('userPrincipalName', 'sAMAccountName') + @(if (Test-PraConsistencyGuidSchema -Context $Context) { 'mS-DS-ConsistencyGuid' })
                $user = ActiveDirectory\Get-ADUser -Identity $member.DistinguishedName -Properties $memberProperties -Server $Context.Server -ErrorAction Stop
                $memberUpns = @()
                if (-not (Test-PraOrdinalIn -IgnoreCase $user.SamAccountName $excluded)) {
                    if (-not $user.UserPrincipalName) { throw "Trustee without UPN: $($member.DistinguishedName)" }
                    $memberUpns = @([string]$user.UserPrincipalName); [void]$upns.Add([string]$user.UserPrincipalName)
                    Add-PraTrusteeAnchor -Context $Context -Upn ([string]$user.UserPrincipalName) -Object $user
                }
                Add-PraPermissionCache -Context $Context -Key $memberKey -Upns $memberUpns
            }
        }
    }
    $result = [string[]]@($upns | Get-PraOrdinalSorted -IgnoreCase)
    # An enumeration error never reaches this point: a partial expansion is never cached.
    Add-PraPermissionCache -Context $Context -Key $key -Upns $result
    Write-PraLog -Context $Context -Message ("PERMISSIONS GROUP END | unique members=$($seen.Count) | unique UPN=$($result.Count)") -Level Debug
    return $result
}

function Test-PraWellKnownTrusteeSid {
    <# True for the accounts that are never reproduced as trustees: BUILTIN, NT AUTHORITY and the Domain, Enterprise and Schema Admins groups. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][Security.Principal.SecurityIdentifier]$Sid)
    return ($Sid.Value -match '^S-1-5-32-' -or $Sid.Value -match '^S-1-5-[0-9]+\z' -or $Sid.Value -match '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-(512|518|519)\z')
}

function Resolve-PraAclTrustee {
    <#
    .SYNOPSIS
        UPN(s) behind the SID of an ACE. Well-known and administrative accounts/groups are ignored.
    .DESCRIPTION
        A SID that no AD object carries any more (deleted account, or an account of another domain), and an account that is neither a user nor a group (a computer, a managed service
        account, a foreign security principal), cannot receive a permission in Exchange Online: it is added to -Unknown (the SID, and the object class when there is one) and ignored.
        The caller reports it as a warning (console, log, report). Unknown SIDs are not cached, so every mailbox reports them.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, $Reference, [Collections.Generic.List[string]]$Unknown)
    $sid = if ($Reference -is [Security.Principal.SecurityIdentifier]) { $Reference } else { $Reference.Translate([Security.Principal.SecurityIdentifier]) }
    if (Test-PraWellKnownTrusteeSid -Sid $sid) { return }
    # Named accounts and groups (Organization Management, Exchange Trusted Subsystem, ...) are filtered by name once the SID is
    # resolved to its AD object (see $excludedGroups below); the ACE reference is a SID here, so a name pattern could never match.
    $cache = Get-PraPermissionCache -Context $Context
    $key = 'sid:' + $sid.Value
    if ($cache.Entries.ContainsKey($key)) { return $cache.Entries[$key].Upns }
    $Context.CurrentOperation = 'Resolve-PermissionTrustee'; $Context.CurrentIdentity = $sid.Value
    Write-PraLog -Context $Context -Message ("PERMISSIONS TRUSTEE | DC=$($Context.Server) | SID=$($sid.Value)") -Level Debug
    $trusteeProperties = @('objectClass', 'userPrincipalName', 'sAMAccountName') + @(if (Test-PraConsistencyGuidSchema -Context $Context) { 'mS-DS-ConsistencyGuid' })
    $objects = @(ActiveDirectory\Get-ADObject -Filter "objectSid -eq '$($sid.Value)'" -Properties $trusteeProperties -Server $Context.Server -ErrorAction Stop)
    if ($objects.Count -eq 0) {
        if ($null -eq $Unknown) { throw "Permission trustee not found in AD: $($sid.Value)" }
        Write-PraLog -Context $Context -Message ("PERMISSIONS TRUSTEE | SID=$($sid.Value) | not found in AD (deleted account or another domain): ignored") -Level Detail
        if (-not $Unknown.Contains($sid.Value)) { $Unknown.Add($sid.Value) }
        return
    }
    if ($objects.Count -ne 1) { throw "Permission trustee not unique in AD: $($sid.Value)" }
    if ($null -ne $Unknown -and -not (Test-PraOrdinalIgnoreCaseEqual ([string]$objects[0].objectClass) 'user') -and -not (Test-PraOrdinalIgnoreCaseEqual ([string]$objects[0].objectClass) 'group')) {
        Write-PraLog -Context $Context -Message ("PERMISSIONS TRUSTEE | SID=$($sid.Value) | $($objects[0].objectClass), not a user or a group: ignored") -Level Detail
        $unsupported = '{0} ({1})' -f $sid.Value, $objects[0].objectClass
        if (-not $Unknown.Contains($unsupported)) { $Unknown.Add($unsupported) }
        return
    }
    $excludedGroups = @('Domain Admins','Enterprise Admins','Schema Admins','Organization Management','Exchange Trusted Subsystem','Exchange Servers','Exchange Windows Permissions','Managed Availability Servers','Delegated Setup')
    if ((Test-PraOrdinalIgnoreCaseEqual $objects[0].objectClass 'group') -and ((Test-PraOrdinalIn -IgnoreCase (Get-PraValue $objects[0] 'sAMAccountName' '') $excludedGroups) -or (Test-PraOrdinalIn -IgnoreCase (Get-PraValue $objects[0] 'Name' '') $excludedGroups))) {
        Add-PraPermissionCache -Context $Context -Key $key -Upns @()
        return
    }
    Write-PraTrusteeRidWarning -Context $Context -Sid $sid -Object $objects[0]
    $result = [string[]]@(Expand-PraTrustee -Context $Context -Object $objects[0])
    Add-PraPermissionCache -Context $Context -Key $key -Upns $result
    return $result
}

function Write-PraTrusteeRidWarning {
    <# A trustee that is a built-in account or group of the domain (by RID: 500, 516, 517, 520, 521, 526, 527) that the exclusion list does not name: one warning per account. The plan is unchanged. #>
    [CmdletBinding()]
    param([hashtable]$Context, [Security.Principal.SecurityIdentifier]$Sid, $Object)
    if ($Sid.Value -notmatch '^S-1-5-21-[0-9]+-[0-9]+-[0-9]+-([0-9]+)\z') { return }
    if (-not (Test-PraOrdinalIn $Matches[1] @('500', '516', '517', '520', '521', '526', '527'))) { return }
    $name = [string](Get-PraValue $Object 'sAMAccountName' '')
    if (Test-PraOrdinalIn -IgnoreCase $name @($Context.Config.SharedMailbox.ExcludeTrusteeSamAccountNames)) { return }
    if (-not $Context.ContainsKey('_PraRidWarned')) { $Context['_PraRidWarned'] = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase) }
    if (-not $Context['_PraRidWarned'].Add($Sid.Value)) { return }
    Write-PraLog -Context $Context -Level Warning -Message ("Trustee {0} ({1}) is a built-in account of the domain: it is given access in Exchange Online, because SharedMailbox.ExcludeTrusteeSamAccountNames does not name it. That list holds account names, and the name of a built-in account depends on the language of the domain; add '{0}' to the list if it must not receive access. The plan is unchanged." -f $name, $Sid.Value)
}

function Get-PraDeniedTrustee {
    <#
    .SYNOPSIS
        Who a Deny entry of a permission descriptor refuses: Name (the account as the directory names it, else its SID) and Upns (the user, or the members of the group), both empty for an account that is never reproduced.
    .DESCRIPTION
        Read only. Exchange Online is given Allow entries only, so a Deny entry is not reproduced; this tells the operator who it concerns. An account that cannot be resolved is named by its SID with no UPN.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, $Reference)
    try { $sid = if ($Reference -is [Security.Principal.SecurityIdentifier]) { $Reference } else { $Reference.Translate([Security.Principal.SecurityIdentifier]) } }
    catch { return [pscustomobject]@{ Name = [string]$Reference; Upns = [string[]]@() } }
    if (Test-PraWellKnownTrusteeSid -Sid $sid) { return $null }
    if (-not $Context.ContainsKey('_PraSidNames')) { $Context['_PraSidNames'] = New-Object 'Collections.Generic.Dictionary[string,string]' ([StringComparer]::OrdinalIgnoreCase) }
    $name = $null
    if (-not $Context['_PraSidNames'].TryGetValue($sid.Value, [ref]$name)) {
        try { $name = [string]$sid.Translate([Security.Principal.NTAccount]).Value } catch { $name = $sid.Value }
        $Context['_PraSidNames'][$sid.Value] = $name
    }
    $upns = [string[]]@()
    try { $upns = [string[]]@(Resolve-PraAclTrustee -Context $Context -Reference $sid -Unknown (New-Object 'Collections.Generic.List[string]')) }
    catch { Write-PraLog -Context $Context -Message ('PERMISSIONS DENIED TRUSTEE | SID={0} | not resolved: {1}' -f $sid.Value, $_.Exception.Message) -Level Detail }
    return [pscustomobject]@{ Name = $name; Upns = $upns }
}

function Get-PraSharedPermission {
    <#
    .SYNOPSIS
        FullAccess, SendAs and SendOnBehalf holders (UPN) of a shared mailbox, read without Exchange.
    .DESCRIPTION
        PermissionSource = AD              SendAs: extended-right ACEs of nTSecurityDescriptor;
                                           FullAccess: ACEs with mask 0x1 of msExchMailboxSecurityDescriptor
        PermissionSource = Csv             one line Shared,Group in SharedMailbox.CsvPath: group members get both rights
        PermissionSource = CustomAttribute the group whose <CustomAttribute> = name of the shared mailbox
        PermissionSource = None            no FullAccess/SendAs
        SendOnBehalf always comes from publicDelegates (CaptureSendOnBehalf). Groups are expanded recursively.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, $User)
    $settings = $Context.Config.SharedMailbox
    $Context.CurrentOperation = 'CaptureSharedPermissions/' + $settings.PermissionSource; $Context.CurrentIdentity = [string]$User.DistinguishedName
    $full = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $send = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $behalf = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    # SIDs of the ACEs that no AD object carries any more: ignored, reported as a warning (Write-PraAdDelta).
    $unknownSendAs = New-Object 'Collections.Generic.List[string]'; $unknownFullAccess = New-Object 'Collections.Generic.List[string]'; $unknownBehalf = New-Object 'Collections.Generic.List[string]'
    if (-not $Context.ContainsKey('_PraIgnoredTrustees')) { $Context['_PraIgnoredTrustees'] = @{} }
    [void]$Context['_PraIgnoredTrustees'].Remove(([guid]$User.ObjectGUID).ToString())
    # Deny entries are not reproduced (Exchange Online is given Allow entries only): who they refuse, and who of them is granted anyway, is reported as a warning (Write-PraAdDelta).
    $deniedEntries = New-Object 'Collections.Generic.List[string]'
    $deniedFull = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase); $deniedSend = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    if (-not $Context.ContainsKey('_PraDeniedTrustees')) { $Context['_PraDeniedTrustees'] = @{} }
    [void]$Context['_PraDeniedTrustees'].Remove(([guid]$User.ObjectGUID).ToString())
    # SendAs holders that the security descriptor grants only through an inherited entry: they are not reproduced (only explicit entries are), and the plan says how many they are.
    $inheritedSend = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $inheritedUnknown = New-Object 'Collections.Generic.List[string]'
    $inheritedFailed = 0
    if (-not $Context.ContainsKey('_PraInheritedSendAs')) { $Context['_PraInheritedSendAs'] = @{} }
    if (-not $Context.ContainsKey('_PraInheritedSendAsUnresolved')) { $Context['_PraInheritedSendAsUnresolved'] = @{} }
    [void]$Context['_PraInheritedSendAs'].Remove(([guid]$User.ObjectGUID).ToString())
    [void]$Context['_PraInheritedSendAsUnresolved'].Remove(([guid]$User.ObjectGUID).ToString())
    $noteDenied = {
        param([string]$Right, $Ace, $Upns)
        $who = Get-PraDeniedTrustee -Context $Context -Reference $Ace.IdentityReference
        if ($null -eq $who) { return }
        $entry = '{0} to {1}' -f $Right, $who.Name
        if (-not $deniedEntries.Contains($entry)) { $deniedEntries.Add($entry) }
        foreach ($deniedUpn in $who.Upns) { [void]$Upns.Add($deniedUpn) }
    }
    # An ACE grants or refuses an extended right when its rights hold the extended-right bit (0x100) or full control (GenericAll, as a mask or as the rights that the directory expands it to).
    $hasExtendedRight = { param($Rights) if ($Rights -is [string]) { return [bool]($Rights -match 'ExtendedRight|GenericAll') }; $mask = [int64]$Rights; return ((($mask -band 0x100) -ne 0) -or (($mask -band 0x10000000) -ne 0)) }
    if (-not $settings.Enabled) { return @{ FullAccess=@(); SendAs=@(); SendOnBehalf=@() } }
    Write-PraLog -Context $Context -Message "Shared mailbox permissions | DC=$($Context.Server) | $($User.DistinguishedName) | source=$($settings.PermissionSource)" -Level Debug
    # The configured text is mapped to its official spelling by ordinal comparison before the switch (culture-sensitive string matching ignores zero-weight characters).
    $permissionSource = $null
    foreach ($knownSource in 'AD', 'Csv', 'CustomAttribute', 'None') { if (Test-PraOrdinalIgnoreCaseEqual $settings.PermissionSource $knownSource) { $permissionSource = $knownSource; break } }
    switch ($permissionSource) {
        AD {
            # Descriptor read through Get-ADUser -Server, never through the AD: drive.
            $security = Get-PraValue $User 'nTSecurityDescriptor' $null
            if ($null -eq $security) { throw 'nTSecurityDescriptor cannot be read: SendAs capture incomplete (check the read rights of the account).' }
            $sendRules = if ($security -is [Security.AccessControl.ObjectSecurity]) { $security.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) } else { $security.Access }
            foreach ($ace in $sendRules) {
                if ((Test-PraOrdinalIgnoreCaseEqual $ace.AccessControlType 'Allow') -and -not $ace.IsInherited -and
                    (& $hasExtendedRight $ace.ActiveDirectoryRights) -and (Test-PraOrdinalIgnoreCaseEqual ([string]$ace.ObjectType) 'ab721a54-1e2f-11d0-9819-00aa0040529b')) {
                    foreach ($upn in @(Resolve-PraAclTrustee -Context $Context -Reference $ace.IdentityReference -Unknown $unknownSendAs)) { [void]$send.Add($upn) }
                }
                elseif ((Test-PraOrdinalIgnoreCaseEqual $ace.AccessControlType 'Deny') -and (& $hasExtendedRight $ace.ActiveDirectoryRights) -and
                    (Test-PraOrdinalIn ([string]$ace.ObjectType) @('ab721a54-1e2f-11d0-9819-00aa0040529b', '00000000-0000-0000-0000-000000000000') -IgnoreCase)) {
                    & $noteDenied 'SendAs' $ace $deniedSend
                }
                elseif ((Test-PraOrdinalIgnoreCaseEqual $ace.AccessControlType 'Allow') -and $ace.IsInherited -and
                    (& $hasExtendedRight $ace.ActiveDirectoryRights) -and (Test-PraOrdinalIgnoreCaseEqual ([string]$ace.ObjectType) 'ab721a54-1e2f-11d0-9819-00aa0040529b')) {
                    # The inherited entries only feed a warning: a failure here never stops the capture.
                    try { foreach ($upn in @(Resolve-PraAclTrustee -Context $Context -Reference $ace.IdentityReference -Unknown $inheritedUnknown)) { [void]$inheritedSend.Add($upn) } }
                    catch {
                        $inheritedFailed++
                        Write-PraLog -Context $Context -Message ('PERMISSIONS INHERITED SENDAS UNRESOLVED | {0} | {1} | {2}' -f $User.SamAccountName, [string]$ace.IdentityReference, $_.Exception.Message) -Level Detail
                    }
                }
            }
            if ($null -eq $User.PSObject.Properties['msExchMailboxSecurityDescriptor']) { throw 'msExchMailboxSecurityDescriptor not read.' }
            $mailboxSecurity = $User.msExchMailboxSecurityDescriptor
            if ($mailboxSecurity -is [byte[]]) {
                $descriptor = New-Object DirectoryServices.ActiveDirectorySecurity
                $descriptor.SetSecurityDescriptorBinaryForm($mailboxSecurity); $mailboxSecurity = $descriptor
            }
            if ($null -ne $mailboxSecurity) {
                $fullRules = if ($mailboxSecurity -is [Security.AccessControl.ObjectSecurity]) { $mailboxSecurity.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) } else { $mailboxSecurity.Access }
                foreach ($ace in $fullRules) {
                    if ((Test-PraOrdinalIgnoreCaseEqual $ace.AccessControlType 'Allow') -and -not $ace.IsInherited -and (([int]$ace.ActiveDirectoryRights -band 1) -eq 1)) {
                        foreach ($upn in @(Resolve-PraAclTrustee -Context $Context -Reference $ace.IdentityReference -Unknown $unknownFullAccess)) { [void]$full.Add($upn) }
                    }
                    elseif ((Test-PraOrdinalIgnoreCaseEqual $ace.AccessControlType 'Deny') -and (([int]$ace.ActiveDirectoryRights -band 1) -eq 1)) {
                        & $noteDenied 'FullAccess' $ace $deniedFull
                    }
                }
            }
        }
        Csv {
            # An empty name (no mailNickname, no DisplayName) must never match an empty Shared cell: filter it out.
            $names = @((Get-PraValue $User 'mailNickname' ''), $User.SamAccountName, (Get-PraValue $User 'DisplayName' ''), (Get-PraValue $User 'Name' '')) |
                Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }
            # Text with BOM detection and an ANSI fallback (a CSV saved by Excel or Notepad "ANSI" is not UTF-8; Get-Content -Encoding UTF8
            # would turn its accents into replacement characters and the shared mailbox name would no longer match).
            # Delimiter read from the header (comma or semicolon), like the target CSV: Import-Csv alone uses the regional list separator.
            $csvText = Read-PraCsvText -Path $settings.CsvPath
            if ([string]::IsNullOrWhiteSpace($csvText)) { throw "Permission CSV is empty: $($settings.CsvPath)" }
            $csvHeader = ($csvText -split '\r?\n', 2)[0]
            $csvDelimiter = if ($csvHeader -match '(?i)(^|,)\s*"?Shared"?\s*(,|$)') { ',' }
                elseif ($csvHeader -match '(?i)(^|;)\s*"?Shared"?\s*(;|$)') { ';' }
                else { throw 'Permission CSV: the columns Shared and Group are required (comma or semicolon separated).' }
            $permissionRows = @(ConvertFrom-Csv -InputObject $csvText -Delimiter $csvDelimiter -ErrorAction Stop |
                Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_.Shared) -and (Test-PraOrdinalIn -IgnoreCase ([string]$_.Shared).Trim() $names) })
            if ($permissionRows.Count -ne 1 -or -not $permissionRows[0].Group) { throw "Permission CSV: no line (or several lines) Shared/Group for $($User.SamAccountName)." }
            $group = Get-PraGroup $Context $permissionRows[0].Group -WithoutMembers
            foreach ($upn in @(Expand-PraTrustee -Context $Context -Object $group)) { [void]$full.Add($upn); [void]$send.Add($upn) }
        }
        CustomAttribute {
            $attr = [string]$settings.CustomAttribute
            if ($attr -notmatch '^extensionAttribute([1-9]|1[0-5])\z') { throw 'SharedMailbox.CustomAttribute is invalid.' }
            $filters = @(@((Get-PraValue $User 'mailNickname' ''), $User.SamAccountName, (Get-PraValue $User 'DisplayName' '')) | Where-Object { $_ } | Get-PraOrdinalUnique | ForEach-Object { "($attr=$(ConvertTo-PraLdapValue $_))" })
            $groups = @(ActiveDirectory\Get-ADGroup -LDAPFilter ('(|' + ($filters -join '') + ')') -Server $Context.Server -ErrorAction Stop)
            if ($groups.Count -ne 1) { throw "Permission group not found or not unique for $($User.SamAccountName) ($attr)." }
            foreach ($upn in @(Expand-PraTrustee -Context $Context -Object $groups[0])) { [void]$full.Add($upn); [void]$send.Add($upn) }
        }
        None { }
        default { throw 'SharedMailbox.PermissionSource is invalid.' }
    }
    if ($settings.CaptureSendOnBehalf) {
        if ($null -eq $User.PSObject.Properties['publicDelegates']) { throw 'publicDelegates not read.' }
        $seenDelegates = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($dn in @($User.publicDelegates)) {
            if (-not $dn -or -not $seenDelegates.Add([string]$dn)) { continue }
            $cache = Get-PraPermissionCache -Context $Context
            $key = 'delegate:' + ([string]$dn).ToLowerInvariant()
            if ($cache.Entries.ContainsKey($key)) { $upns = $cache.Entries[$key].Upns }
            else {
                $Context.CurrentOperation = 'Resolve-PublicDelegate'; $Context.CurrentIdentity = [string]$dn
                $delegateProperties = @('objectClass', 'userPrincipalName', 'sAMAccountName') + @(if (Test-PraConsistencyGuidSchema -Context $Context) { 'mS-DS-ConsistencyGuid' })
                $delegate = ActiveDirectory\Get-ADObject -Identity $dn -Properties $delegateProperties -Server $Context.Server -ErrorAction Stop
                if (-not (Test-PraOrdinalIn ([string]$delegate.objectClass) @('user', 'group') -IgnoreCase)) {
                    $unknownBehalf.Add(('{0} ({1})' -f $dn, $delegate.objectClass))
                    Write-PraLog -Context $Context -Message ("PERMISSIONS DELEGATE | $dn | $($delegate.objectClass), not a user or a group: ignored") -Level Detail
                    continue
                }
                $upns = [string[]]@(Expand-PraTrustee -Context $Context -Object $delegate)
                Add-PraPermissionCache -Context $Context -Key $key -Upns $upns
            }
            foreach ($upn in $upns) { [void]$behalf.Add($upn) }
        }
    }
    Write-PraMemoryStage -Context $Context -Stage 'PERMISSIONS CAPTURED' -Identity ([string]$User.ObjectGUID) -Detail ("FullAccess=$($full.Count) SendAs=$($send.Count) SendOnBehalf=$($behalf.Count)")
    $ignored = @(@($unknownFullAccess | ForEach-Object { "FullAccess $_" }) + @($unknownSendAs | ForEach-Object { "SendAs $_" }) + @($unknownBehalf | ForEach-Object { "SendOnBehalf $_" }))
    if ($ignored.Count) { $Context['_PraIgnoredTrustees'][([guid]$User.ObjectGUID).ToString()] = [string[]]$ignored }
    $inheritedOnly = @($inheritedSend | Where-Object { -not $send.Contains($_) } | Get-PraOrdinalSorted -IgnoreCase)
    if ($inheritedFailed) { $Context['_PraInheritedSendAsUnresolved'][([guid]$User.ObjectGUID).ToString()] = [int]$inheritedFailed }
    if ($inheritedOnly.Count) {
        $Context['_PraInheritedSendAs'][([guid]$User.ObjectGUID).ToString()] = [string[]]$inheritedOnly
        Write-PraLog -Context $Context -Message ('PERMISSIONS INHERITED SENDAS | {0} | ({1}) | {2}' -f $User.SamAccountName, $inheritedOnly.Count, ($inheritedOnly -join ', ')) -Level Detail
    }
    if ($deniedEntries.Count) {
        $granted = @(@($deniedFull | Where-Object { $full.Contains($_) } | ForEach-Object { "FullAccess $_" }) + @($deniedSend | Where-Object { $send.Contains($_) } | ForEach-Object { "SendAs $_" }))
        $Context['_PraDeniedTrustees'][([guid]$User.ObjectGUID).ToString()] = @{ Entries = [string[]]$deniedEntries.ToArray(); Granted = [string[]]$granted }
    }
    return @{ FullAccess=@($full | Get-PraOrdinalSorted -IgnoreCase); SendAs=@($send | Get-PraOrdinalSorted -IgnoreCase); SendOnBehalf=@($behalf | Get-PraOrdinalSorted -IgnoreCase) }
}
#endregion

#region 5. Plans -------------------------------------------------------------------------------


#region Effective-rights probe -------------------------------------------------------------------
# A read-only look, made while the plan of an object is built, at what Active Directory is likely to refuse in the Apply. The security descriptor of the object is already in memory (the capture of the plan reads it once);
# the entries are evaluated against the SIDs of the account that runs the tool and of its groups. It lists: a Deny entry that covers a property the Apply writes, an object protected by AdminSDHolder (adminCount = 1) and an
# object whose inheritance is blocked and which has no entry that lets this account write a property. It never stops a run and never changes anything. It does not evaluate privileges, the Self and Creator Owner entries,
# claims, the rights of a delegated property set that the schema does not name, or the entries of the parents of an object (they are in its descriptor only when inherited).

$script:PraRightsUserClass = [guid]'bf967aba-0de6-11d0-a285-00aa003049e2'
$script:PraRightsWriteMask = 0x20 -bor 0x10000000 -bor 0x40000000

function Get-PraTokenSid {
    <# The SIDs, as text, of the account that runs the tool and of every group of its token (nested groups included). #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param()
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $list = New-Object 'Collections.Generic.List[string]'
        $list.Add([string]$identity.User.Value)
        foreach ($group in $identity.Groups) { $list.Add([string]$group.Value) }
        return [string[]]$list.ToArray()
    }
    finally { $identity.Dispose() }
}

function Get-PraRightsContext {
    <# What the probe keeps for the run: the SIDs of the account (read once), and the schema identifiers of the attributes (read once, one query). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context)
    if (-not $Context.ContainsKey('_PraRights')) {
        $sids = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $account = ''
        try {
            $tokens = @(Get-PraTokenSid)
            foreach ($sid in $tokens) { [void]$sids.Add($sid) }
            if ($tokens.Count) { $account = [string]$tokens[0] }
        }
        catch { Write-PraLog -Context $Context -Level Detail -Message ('Rights probe: the groups of the account cannot be read ({0}).' -f $_.Exception.Message) }
        $Context['_PraRights'] = @{ Sids = $sids; Account = $account; Schema = @{}; SchemaTried = $false; SchemaOk = $false; Groups = @{} }
    }
    return $Context['_PraRights']
}

function Resolve-PraRightsSchema {
    <# The schema identifier and the property set of the attributes the Apply writes, read once per run with one query. A schema that cannot be read leaves them out (the entries that name one attribute are then not evaluated). #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)][string[]]$Name)
    $state = Get-PraRightsContext -Context $Context
    $missing = @(@($Name) + @('member') | Get-PraOrdinalUnique | Where-Object { -not $state.Schema.ContainsKey($_) })
    if (-not $missing.Count -or $state.SchemaTried) { return $state }
    $state.SchemaTried = $true
    try {
        $naming = [string](ActiveDirectory\Get-ADRootDSE -Server $Context.Server -ErrorAction Stop).schemaNamingContext
        if (-not $naming) { throw 'the schema naming context is empty' }
        $parts = foreach ($attribute in $missing) { '(lDAPDisplayName=' + (ConvertTo-PraLdapValue $attribute) + ')' }
        $found = @(ActiveDirectory\Get-ADObject -SearchBase $naming -LDAPFilter ('(&(objectClass=attributeSchema)(|' + ($parts -join '') + '))') -Properties 'schemaIDGuid', 'lDAPDisplayName', 'attributeSecurityGUID' -Server $Context.Server -ErrorAction Stop)
        foreach ($object in $found) {
            $identifier = Get-PraValue $object 'schemaIDGuid' $null
            if ($identifier -isnot [byte[]] -or $identifier.Length -ne 16) { continue }
            $set = Get-PraValue $object 'attributeSecurityGUID' $null
            $state.Schema[[string](Get-PraValue $object 'lDAPDisplayName' '')] = [pscustomobject]@{ Id = [guid]::new([byte[]]$identifier); SetId = $(if ($set -is [byte[]] -and $set.Length -eq 16) { [guid]::new([byte[]]$set) } else { [guid]::Empty }) }
        }
        $state.SchemaOk = $true
    }
    catch { Write-PraLog -Context $Context -Level Detail -Message ('Rights probe: the schema cannot be read, only the entries that cover every property are evaluated ({0}).' -f $_.Exception.Message) }
    return $state
}

function Test-PraRightsDescriptor {
    <#
    .SYNOPSIS
        Evaluates a security descriptor, in memory, against the SIDs of the account for the write of some properties.
    .OUTPUTS
        Denied (texts), MissingAllow (property names, only for a descriptor that blocks inheritance and only when the schema is known) and Protected (inheritance blocked).
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Descriptor, [Parameter(Mandatory)][string[]]$Attribute, [Parameter(Mandatory)]$State, [guid]$ClassId = [guid]::Empty)
    $result = [pscustomobject][ordered]@{ Denied = [string[]]@(); MissingAllow = [string[]]@(); Protected = $false }
    $denied = New-Object 'Collections.Generic.List[string]'
    $rules = @($Descriptor.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
    $result.Protected = [bool]$Descriptor.AreAccessRulesProtected
    $mine = New-Object 'Collections.Generic.List[object]'
    foreach ($rule in $rules) {
        if (-not $State.Sids.Contains([string]$rule.IdentityReference.Value)) { continue }
        if (([int]$rule.PropagationFlags -band 2) -ne 0) { continue }
        if (([int]$rule.ActiveDirectoryRights -band $script:PraRightsWriteMask) -eq 0) { continue }
        $inheritedClass = [guid]$rule.InheritedObjectType
        if ($inheritedClass -ne [guid]::Empty -and $rule.IsInherited -and $ClassId -ne [guid]::Empty -and $inheritedClass -ne [guid]$ClassId) { continue }
        $mine.Add($rule)
    }
    if (-not $mine.Count -and -not $result.Protected) { return $result }
    $allowed = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $deniedNames = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($name in $Attribute) {
        $schema = $null
        if ($State.Schema.ContainsKey($name)) { $schema = $State.Schema[$name] }
        foreach ($rule in $mine) {
            $type = [guid]$rule.ObjectType
            $covers = ($type -eq [guid]::Empty) -or ($null -ne $schema -and ($type -eq [guid]$schema.Id -or ($schema.SetId -ne [guid]::Empty -and $type -eq [guid]$schema.SetId)))
            if (-not $covers) { continue }
            $who = if (Test-PraOrdinalIgnoreCaseEqual ([string]$rule.IdentityReference.Value) ([string]$State.Account)) { 'this account' } else { 'a group of this account' }
            if ($rule.AccessControlType -eq [Security.AccessControl.AccessControlType]::Deny) {
                if ($deniedNames.Add($name)) { $denied.Add(('a Deny entry for *{0} ({1}) covers {2}' -f [string]$rule.IdentityReference.Value, $who, $(if ($type -eq [guid]::Empty) { 'every property, ' + $name + ' included' } else { $name }))) }
            }
            else { [void]$allowed.Add($name) }
        }
    }
    $result.Denied = [string[]]$denied.ToArray()
    if ($result.Protected -and $State.SchemaOk) { $result.MissingAllow = [string[]]@($Attribute | Where-Object { -not $allowed.Contains($_) -and -not $deniedNames.Contains($_) }) }
    return $result
}

function Get-PraRightsFinding {
    <#
    .SYNOPSIS
        What is likely to be refused to this account when the Apply writes this object: the findings of the probe, as texts. Read only, never throws, never stops a run.
    .PARAMETER User
        The object as the plan read it (with nTSecurityDescriptor and adminCount).
    .PARAMETER Attribute
        The properties the Apply writes on it.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)]$User, [AllowEmptyCollection()][string[]]$Attribute = @(), [string[]]$KnownAttribute = @())
    $findings = New-Object 'Collections.Generic.List[string]'
    try {
        if (-not $Attribute.Count) { return [string[]]@() }
        $admin = Get-PraValue $User 'adminCount' 0
        if (($admin -is [int] -or $admin -is [long] -or $admin -is [string]) -and (Test-PraOrdinalEqual ([string]$admin) '1')) { $findings.Add('protected by AdminSDHolder (adminCount = 1): the permissions of the object are reset by SDProp and delegated rights are not inherited, so a delegated account may be refused') }
        $descriptor = Get-PraValue $User 'nTSecurityDescriptor' $null
        if ($descriptor -is [Security.AccessControl.ObjectSecurity]) {
            $state = Resolve-PraRightsSchema -Context $Context -Name (@($Attribute) + @($KnownAttribute))
            $verdict = Test-PraRightsDescriptor -Descriptor $descriptor -Attribute $Attribute -State $state -ClassId $script:PraRightsUserClass
            foreach ($text in $verdict.Denied) { $findings.Add($text) }
            if ($verdict.MissingAllow.Count) { $findings.Add(('inheritance is blocked on this object and none of its entries lets this account write {0}' -f ($verdict.MissingAllow -join ', '))) }
        }
    }
    catch { Write-PraLog -Context $Context -Level Detail -Message ('Rights probe: an object could not be evaluated ({0}).' -f $_.Exception.Message) }
    return [string[]]$findings.ToArray()
}

function Get-PraRightsGroupFinding {
    <# The same probe for the licence group (the property member), read once per run. #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)][string]$GroupGuid)
    $state = Get-PraRightsContext -Context $Context
    if ($state.Groups.ContainsKey($GroupGuid)) { return [string[]]$state.Groups[$GroupGuid] }
    $findings = [string[]]@()
    try {
        $group = ActiveDirectory\Get-ADGroup -Identity ([guid]$GroupGuid) -Properties 'nTSecurityDescriptor', 'adminCount' -Server $Context.Server -ErrorAction Stop
        $findings = [string[]]@(Get-PraRightsFinding -Context $Context -User $group -Attribute @('member'))
    }
    catch { Write-PraLog -Context $Context -Level Detail -Message ('Rights probe: the licence group cannot be read ({0}).' -f $_.Exception.Message) }
    $state.Groups[$GroupGuid] = $findings
    return $findings
}

function Write-PraRightsFinding {
    <# Lists the findings of the plans as warnings (the first ones in the console, all of them in the log), with the object and the reason, and says what to do. Information only. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [AllowEmptyCollection()][object[]]$Plans)
    $flagged = @($Plans | Where-Object { @(Get-PraList $_ 'Rights').Count })
    $groupFinding = @()
    $groupGuids = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($plan in $Plans) {
        $licensing = Get-PraValue (Get-PraValue $plan 'Record' $null) 'Licensing' $null
        if ($null -ne $licensing -and (Get-PraValue $licensing 'Enabled' $false) -eq $true -and [string](Get-PraValue $licensing 'GroupGuid' '') -and [bool](Get-PraValue $licensing 'WasMember' $false) -ne [bool](Get-PraValue $licensing 'DesiredMember' $false)) { [void]$groupGuids.Add([string]$licensing.GroupGuid) }
    }
    foreach ($guid in $groupGuids) {
        foreach ($text in @(Get-PraRightsGroupFinding -Context $Context -GroupGuid $guid)) { $groupFinding += ('the licence group {0}: {1}' -f $guid, $text) }
    }
    if (-not $flagged.Count -and -not $groupFinding.Count) { return }
    $count = $flagged.Count + $groupFinding.Count
    $first = if ($flagged.Count) { [string]$flagged[0].Record.DistinguishedName } else { '' }
    $how = if ($first) { ' To read the entries of an object: dsacls "{0}". Use an account that has the right, or change the entries, before the Apply; this check is information only and never stops the run.' -f $first } else { ' This check is information only and never stops the run.' }
    Write-PraItem -Context $Context -Status Warn -Icon Directory -Text ('{0} object(s) are likely to be refused by Active Directory when this is applied (read from the security descriptor of each object, nothing is changed).{1}' -f $count, $how)
    $lines = New-Object 'Collections.Generic.List[string]'
    foreach ($plan in $flagged) { $lines.Add(('{0} ({1}): {2}' -f [string]$plan.Record.SamAccountName, [string]$plan.Record.ObjectGuid, (@($plan.Rights) -join '; '))) }
    foreach ($line in $groupFinding) { $lines.Add($line) }
    $shown = 0
    foreach ($line in $lines) {
        $shown++
        if ($shown -le 10) { Write-PraLog -Context $Context -Level Sub -Message $line } else { Write-PraLog -Context $Context -Level Detail -Message ('Rights probe | ' + $line) }
    }
    if ($lines.Count -gt 10) { Write-PraLog -Context $Context -Level Sub -Message ('... and {0} more (all of them are in the log file)' -f ($lines.Count - 10)) }
}
#endregion
function New-PraRow {
    <#
    .SYNOPSIS
        Result row of one object (CSV/HTML report, cloud phase). Memory only.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions','',Justification='In-memory constructor, no change to any target or file.')]
    [CmdletBinding()]
    param([hashtable]$Context, $Record)
    $readable = [string](Get-PraValue $Record 'UserPrincipalName' ''); if (-not $readable) { $readable = [string](Get-PraValue $Record 'SamAccountName' '') }
    Register-PraObjectName -Context $Context -ObjectGuid ([string](Get-PraValue $Record 'ObjectGuid' '')) -Name $readable
    [pscustomobject]@{
        ObjectGuid=[string](Get-PraValue $Record 'ObjectGuid' ''); SamAccountName=[string](Get-PraValue $Record 'SamAccountName' '')
        UserPrincipalName=[string](Get-PraValue $Record 'UserPrincipalName' ''); Action=$Context.Action
        IsShared=[bool](Get-PraValue $Record 'IsShared' $false); ADApplied=$null; ADVerified=$null; GroupAction=''
        BackupPath=''; LastOperation=''; CloudMailbox=$null; CloudLicense=$null; CloudStatus='N/A'; CloudDetail=''
        FinalStatus='Planned'; Detail=''; SharedFullAccess=@(); SharedSendAs=@(); SharedSendOnBehalf=@(); PermMissing=@(); PermDetail=''; Warnings=''
        BackupRec=$Record; DeproPending=$false; RestoreDeferred=$false
        PreserveCloudMailbox=$false; PreserveLicense=$false; DeprovisionConfirmed=$false; CloudX500=''; RestoredProxies=[string[]]@()
    }
}

function New-PraPlan {
    <#
    .SYNOPSIS
        Reads one object (all attributes, security descriptors) and computes its target state. Read only.
    .PARAMETER Operation
        Convert      on-premises mailbox -> remote mailbox (targetAddress, remote types, Exchange
                     attributes cleared, routing proxy, retention tag, licence group or shared permissions)
        Recover      original attributes and licence group membership from the Convert backup
        Deprovision  shared mailbox: MailUser with msExchRemoteRecipientType 8, so that Exchange Online
                     removes the cloud shared mailbox before the on-premises attributes come back
        RestoreTag   original value of the retention tag only
    .PARAMETER SourceRecord
        Record of the Convert backup (Recover, Deprovision, RestoreTag).
    .PARAMETER RestoreRetention
        Recover: also restore the original retention tag (Finalize step).
    .PARAMETER CheckDrift
        Recover and Deprovision, first rollback of an object: Drift names the managed attributes that are neither in the state the Convert batch left them in nor in their original state (the X500 addresses
        of the hybrid writeback are not a difference): the saved values are put back over them.
    .OUTPUTS
        Plan: User (light), RawSnapshot (full capture), Record (backup record), Kinds, Desired, Row, Operation, Drift.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions','',Justification='Reads and in-memory preparation only; writes are in Invoke-PraAdWrite.')]
    [CmdletBinding()]
    param([hashtable]$Context, [string]$Identity, [ValidateSet('Convert','Recover','Deprovision','RestoreTag')][string]$Operation, $SourceRecord = $null, [switch]$RestoreRetention, [switch]$CheckDrift, [string]$CloudX500 = '')
    $Context.CurrentOperation = $Operation; $Context.CurrentIdentity = $Identity
    $config = $Context.Config
    if ($null -ne $SourceRecord) { Assert-PraDomain $Context ([string]$SourceRecord.DistinguishedName) }
    $tag = if ((Test-PraOrdinalIgnoreCaseEqual $Operation 'Convert')) { $config.Retention.Tag } else { Get-PraValue $SourceRecord 'Retention' $null }
    $tagEnabled = if ((Test-PraOrdinalIgnoreCaseEqual $Operation 'Convert')) { $config.Retention.Enabled -and $tag.Enabled } else { [bool](Get-PraValue $tag 'Enabled' $false) }
    $tagAttr = if ($tagEnabled) { [string]$tag.Attribute } else { '' }
    if ($tagAttr -and $tagAttr -notmatch '^extensionAttribute([1-9]|1[0-5])\z') { throw "Retention tag attribute not allowed: $tagAttr" }
    if ((Test-PraOrdinalIgnoreCaseEqual $Operation 'RestoreTag') -and -not $tagEnabled) { throw 'The original value of the retention tag is not in the backup: tag clean-up refused.' }
    $kinds = [ordered]@{}; foreach ($name in $script:AttributeKinds.Keys) { $kinds[$name] = $script:AttributeKinds[$name] }
    if ($tagAttr) { $kinds[$tagAttr] = 'String' }
    $user = Get-PraUser $Context $Identity -ExtraProperties @($kinds.Keys) -Capture
    $before = Get-PraAttributeState $user $kinds
    $shared = if ((Test-PraOrdinalIgnoreCaseEqual $Operation 'Convert')) { [int64]$user.msExchRecipientTypeDetails -eq 4 } else { [bool]$SourceRecord.IsShared }
    $desired = [ordered]@{}; foreach ($name in $before.Keys) { $desired[$name] = $before[$name] }
    $permissions = @{ FullAccess=@(); SendAs=@(); SendOnBehalf=@() }
    $licensing = [ordered]@{ Enabled=$false; GroupGuid=''; GroupDN=''; WasMember=$false; DesiredMember=$false }
    $routing = ''; $alreadyRecovered = $false; $keptX500 = @(); $expectedX500 = @()
    if ((Test-PraOrdinalIgnoreCaseEqual $Operation 'Convert')) {
        if (-not $user.homeMDB -or [int64]$user.msExchRecipientTypeDetails -notin @(1, 4, 16, 32)) { throw "Not an on-premises mailbox (homeMDB / msExchRecipientTypeDetails): $Identity" }
        $routing = Get-PraRoutingAddress $Context $user
        # X500 addresses the cloud mailbox must carry (read only: legacyExchangeDN is never written, restored or modified; the control runs in the cloud phase).
        $expectedX500 = @(Get-PraExpectedX500 -LegacyExchangeDN ([string](Get-PraValue $user 'legacyExchangeDN' '')) -ProxyAddresses @($user.proxyAddresses))
        $rrt = if ($shared) { [int64]$config.SharedMailbox.RemoteRecipientType } else { [int64]$config.Remote.RecipientType }
        if ($shared -and (Test-PraOrdinalIn $rrt @(100, 102) -IgnoreCase)) { throw "SharedMailbox.RemoteRecipientType=$rrt means an already migrated mailbox (Migrated+Shared): first provisioning refused before any change: $Identity" }
        if ($config.Remote.HandleArchives -and (Get-PraValue $user 'msExchArchiveGUID' $null)) { $rrt = $rrt -bor 2 }
        $desired.targetAddress = @{ Present=$true; Kind='String'; Value="SMTP:$routing" }
        $desired.msExchRecipientDisplayType = @{ Present=$true; Kind='Int'; Value='-2147483642' }
        $details = if ($shared) { '34359738368' } else { '2147483648' }
        $desired.msExchRecipientTypeDetails = @{ Present=$true; Kind='Long'; Value=$details }
        $desired.msExchRemoteRecipientType = @{ Present=$true; Kind='Long'; Value=[string]$rrt }
        foreach ($name in @('homeMDB','homeMTA','msExchHomeServerName','mDBUseDefaults')) { $desired[$name] = @{ Present=$false; Kind=$kinds[$name]; Value=$null } }
        if ($config.Remote.ClearMailboxGuid) { $desired.msExchMailboxGuid = @{ Present=$false; Kind='Bytes'; Value=$null } }
        $proxies = @($user.proxyAddresses)
        if (-not @($proxies | Where-Object { Test-PraOrdinalIgnoreCaseEqual $_ "smtp:$routing" }).Count) { $proxies += "smtp:$routing" }
        $desired.proxyAddresses = @{ Present=$true; Kind='MultiString'; Value=[string[]]$proxies }
        if ($tagEnabled) { $desired[$tagAttr] = @{ Present=$true; Kind='String'; Value=[string]$tag.Value } }
        if ($shared) { $permissions = Get-PraSharedPermission $Context $user }
        elseif ($config.Licensing.Enabled) {
            # The group is read without its members: whether the object is in it comes from the memberOf attribute of the object, read just above.
            $group = Get-PraGroup $Context $config.Licensing.GroupDN -WithoutMembers
            $memberOf = Get-PraValue $user 'memberOf' @()
            $licensing.Enabled = $true; $licensing.GroupGuid = ([guid]$group.ObjectGUID).ToString(); $licensing.GroupDN = [string]$group.DistinguishedName
            $licensing.WasMember = (Test-PraOrdinalIn -IgnoreCase ([string]$group.DistinguishedName) @($memberOf)); $licensing.DesiredMember = $true
        }
    }
    elseif ((Test-PraOrdinalIgnoreCaseEqual $Operation 'Deprovision')) {
        if (-not $shared) { throw 'Deprovision is for shared mailboxes only.' }
        $remoteState = ([int64]$user.msExchRecipientTypeDetails -eq 34359738368)
        $pendingState = ([int64]$user.msExchRecipientTypeDetails -eq 128 -and [int64]$user.msExchRemoteRecipientType -eq 8)
        if (-not $remoteState -and -not $pendingState) {
            $alreadyRecovered = $true
            foreach ($name in $script:AttributeKinds.Keys) { if (-not (Test-PraStateEqual $before[$name] $SourceRecord.Attributes.$name)) { $alreadyRecovered = $false } }
            if (-not $alreadyRecovered) { throw 'Shared mailbox in an unexpected state: neither RemoteSharedMailbox, nor MailUser with RRT 8, nor its original state.' }
        }
        if (-not $alreadyRecovered) {
            if (-not (Get-PraValue $user 'targetAddress' '')) { throw 'targetAddress missing: a clean deprovisioning is not guaranteed.' }
            $desired.msExchRemoteRecipientType = @{ Present=$true; Kind='Long'; Value='8' }
            $desired.msExchRecipientDisplayType = @{ Present=$true; Kind='Int'; Value='6' }
            $desired.msExchRecipientTypeDetails = @{ Present=$true; Kind='Long'; Value='128' }
            foreach ($name in @('homeMDB','msExchHomeServerName','mDBUseDefaults','msExchMailboxGuid')) { $desired[$name] = @{ Present=$false; Kind=$kinds[$name]; Value=$null } }
        }
    }
    elseif ((Test-PraOrdinalIgnoreCaseEqual $Operation 'Recover')) {
        foreach ($name in $script:AttributeKinds.Keys) { $desired[$name] = $SourceRecord.Attributes.$name }
        # Cloud X500 kept on purpose. While the object was a remote mailbox, Entra Connect wrote an X500 address of the cloud mailbox into proxyAddresses
        # (legacyExchangeDN of the cloud recipient). Restoring the list exactly as captured would remove it, and a reply to a message sent from the cloud
        # during the disaster (or a cached Outlook address) would bounce after the rollback. So the restored list is the original one plus every X500
        # entry that is on the object now and was not in the original: nothing else is kept (the routing smtp address added by Convert is still removed),
        # no X500 is ever invented, and the value is kept byte for byte. Computed here, at plan time, so that the final restore of a Finalize sees the
        # writeback that happened since the AD phase.
        # CloudX500: the X500 of the cloud recipient (its LegacyExchangeDN) that the Recover cloud phase read in Exchange Online for a deprovisioned shared
        # mailbox. Added when it is neither in the original list nor already written back: an Entra Connect whose hybrid writeback does not reach the
        # object never brings it. It is read, never made up; only the final restore of a shared mailbox (Finalize, or phase Both) passes it.
        if ($CloudX500 -and -not (Test-PraCloudX500Value $CloudX500)) { throw "Invalid cloud X500 address for $Identity." }
        $originalProxies = $SourceRecord.Attributes.proxyAddresses
        $x500 = Get-PraX500Difference $before.proxyAddresses $originalProxies
        $originalValues = if ([bool]$originalProxies.Present) { @([string[]]@($originalProxies.Value)) } else { @() }
        $keptX500 = @($x500.Added)
        if ($CloudX500 -and -not (Test-PraOrdinalIn -IgnoreCase $CloudX500 @(@($originalValues) + @($keptX500)))) { $keptX500 += $CloudX500 }
        if ($keptX500.Count) {
            $desired.proxyAddresses = @{ Present=$true; Kind='MultiString'; Value=[string[]]@(@($originalValues) + @($keptX500) | Get-PraOrdinalSorted) }
        }
        $sourceGroup = Get-PraValue $SourceRecord 'Licensing' $null
        if ($null -ne $sourceGroup -and $sourceGroup.Enabled) {
            $group = Get-PraGroup $Context ([string]$sourceGroup.GroupGuid) -WithoutMembers
            $memberOf = Get-PraValue $user 'memberOf' @()
            $licensing.Enabled = $true; $licensing.GroupGuid = ([guid]$group.ObjectGUID).ToString(); $licensing.GroupDN = [string]$group.DistinguishedName
            $licensing.WasMember = (Test-PraOrdinalIn -IgnoreCase ([string]$group.DistinguishedName) @($memberOf)); $licensing.DesiredMember = [bool]$sourceGroup.WasMember
        }
        elseif ([bool](Get-PraValue $SourceRecord 'AddedToLicenseGroup' $false)) {
            throw 'Old backup without the GUID of the licence group: removal refused (a group with the same DN may have been re-created). Have the backup migrated before restoring this batch.'
        }
    }
    $drift = [string[]]@()
    if ($CheckDrift -and $null -ne $SourceRecord -and ((Test-PraOrdinalIgnoreCaseEqual $Operation 'Recover') -or ((Test-PraOrdinalIgnoreCaseEqual $Operation 'Deprovision') -and -not $alreadyRecovered -and $remoteState))) {
        $drift = [string[]]@(Get-PraStateDrift -Current $before -Planned (Get-PraValue $SourceRecord 'PlannedAttributes' $null) -Original (Get-PraValue $SourceRecord 'Attributes' $null) -Name @($kinds.Keys))
    }
    if ((Test-PraOrdinalIgnoreCaseEqual $Operation 'RestoreTag') -or ((Test-PraOrdinalIgnoreCaseEqual $Operation 'Recover') -and $RestoreRetention -and $tagEnabled)) {
        $original = $SourceRecord.Attributes.$tagAttr
        if (-not (Test-PraStateEqual $before[$tagAttr] $original) -and
            (-not $before[$tagAttr].Present -or -not (Test-PraOrdinalIgnoreCaseEqual ([string]$before[$tagAttr].Value) ([string]$tag.Value)))) {
            throw "Retention tag $tagAttr changed by someone else: restore refused."
        }
        $desired[$tagAttr] = $original
    }
    $sourceLicensing = Get-PraValue $SourceRecord 'Licensing' $null
    $preserveMailbox = Test-PraCloudMailboxKept -IsShared ([bool]$shared) -Operation $Operation -KeepCloudShared ([bool](Get-PraValue $Context 'KeepCloudShared' $false))
    $preserveLicense = ((Test-PraOrdinalIgnoreCaseEqual $Operation 'Recover')) -and [bool](Get-PraValue $sourceLicensing 'Enabled' $false) -and [bool](Get-PraValue $sourceLicensing 'WasMember' $false)
    $trusteeAnchors = [ordered]@{}
    $knownAnchors = Get-PraValue $Context '_PraTrusteeAnchors' $null
    if ($null -ne $knownAnchors) {
        foreach ($trustee in @(@($permissions.FullAccess) + @($permissions.SendAs) + @($permissions.SendOnBehalf) | Get-PraOrdinalUnique -IgnoreCase | Get-PraOrdinalSorted -IgnoreCase)) {
            if ($knownAnchors.ContainsKey([string]$trustee)) { $trusteeAnchors[[string]$trustee] = [string[]]@($knownAnchors[[string]$trustee]) }
        }
    }
    $record = [ordered]@{
        ObjectGuid=([guid]$user.ObjectGUID).ToString(); DistinguishedName=[string]$user.DistinguishedName
        SourceAnchor=[ordered]@{ ObjectGuid=[string](ConvertTo-PraImmutableId -Value $user.ObjectGUID); ConsistencyGuid=[string](ConvertTo-PraImmutableId -Value (Get-PraValue $user 'mS-DS-ConsistencyGuid' $null)) }
        SharedTrusteeAnchors=$trusteeAnchors; SharedTrusteeAnchorsIncomplete=[bool](Get-PraValue $Context '_PraConsistencyGuidSchemaUnreadable' $false)
        SamAccountName=[string]$user.SamAccountName; UserPrincipalName=[string]$user.UserPrincipalName; DisplayName=[string](Get-PraValue $user 'DisplayName' $user.SamAccountName)
        CapturedUtc=[DateTime]::UtcNow.ToString('o'); CapturedUsnChanged=(Get-PraUsn $user); IsShared=$shared; RequestedOperation=$Operation
        Attributes=$before; PlannedAttributes=$desired; Licensing=$licensing
        Retention=[ordered]@{ Enabled=[bool]$tagEnabled; Attribute=$tagAttr; Value=$(if ($tagEnabled) { [string]$tag.Value } else { '' }) }
        SharedPermissions=$permissions; PreserveCloudMailbox=[bool]$preserveMailbox; PreserveLicense=[bool]$preserveLicense
        KeptX500=[string[]]@($keptX500); ExpectedX500=[string[]]@($expectedX500)
    }
    $row = New-PraRow $Context $record
    if ($null -ne $SourceRecord) { $row.BackupRec = $SourceRecord } else { $row.BackupRec = [pscustomobject]$record }
    $row.PreserveCloudMailbox = [bool]$preserveMailbox; $row.PreserveLicense = [bool]$preserveLicense
    $ignoredTable = if ($Context.ContainsKey('_PraIgnoredTrustees')) { $Context['_PraIgnoredTrustees'] } else { @{} }
    $ignoredEntries = if ($ignoredTable.ContainsKey($record.ObjectGuid)) { $ignoredTable[$record.ObjectGuid] } else { @() }
    $ignoredEntries = @($ignoredEntries | Where-Object { $_ })
    if ($shared -and (Test-PraOrdinalIgnoreCaseEqual $Operation 'Convert') -and $ignoredEntries.Count) { $row.Warnings = 'Permission entries ignored (account unknown in AD, or not a user or a group): ' + ($ignoredEntries -join '; ') }
    $inheritedTable = if ($Context.ContainsKey('_PraInheritedSendAs')) { $Context['_PraInheritedSendAs'] } else { @{} }
    $inheritedFailedTable = if ($Context.ContainsKey('_PraInheritedSendAsUnresolved')) { $Context['_PraInheritedSendAsUnresolved'] } else { @{} }
    if ($shared -and (Test-PraOrdinalIgnoreCaseEqual $Operation 'Convert') -and ($inheritedTable.ContainsKey($record.ObjectGuid) -or $inheritedFailedTable.ContainsKey($record.ObjectGuid))) {
        $inheritedCount = if ($inheritedTable.ContainsKey($record.ObjectGuid)) { @($inheritedTable[$record.ObjectGuid]).Count } else { 0 }
        $inheritedLost = if ($inheritedFailedTable.ContainsKey($record.ObjectGuid)) { [int]$inheritedFailedTable[$record.ObjectGuid] } else { 0 }
        $row.Warnings = (([string]$row.Warnings) + '; SendAs holders that come only from inheritance, not reproduced: ' + $inheritedCount + $(if ($inheritedLost) { ', ' + $inheritedLost + ' inherited entr' + $(if ($inheritedLost -gt 1) { 'ies' } else { 'y' }) + ' not resolved' } else { '' }) + ' (the list is in the log)').Trim(' ', ';')
    }
    $deniedTable = if ($Context.ContainsKey('_PraDeniedTrustees')) { $Context['_PraDeniedTrustees'] } else { @{} }
    if ($shared -and (Test-PraOrdinalIgnoreCaseEqual $Operation 'Convert') -and $deniedTable.ContainsKey($record.ObjectGuid)) {
        $deniedEntry = $deniedTable[$record.ObjectGuid]
        $row.Warnings = (([string]$row.Warnings) + '; Deny entries not reproduced: ' + (@($deniedEntry.Entries) -join ', ') + $(if (@($deniedEntry.Granted).Count) { '; granted anyway: ' + (@($deniedEntry.Granted) -join ', ') } else { '' })).Trim(' ', ';')
    }
    if ($drift.Count) { $row.Warnings = ([string]$row.Warnings + '; Changed since the batch left it, the saved values are put back over: ' + ($drift -join ', ')).Trim(' ', ';') }
    $row.IsShared = $shared; $row.SharedFullAccess = @($permissions.FullAccess); $row.SharedSendAs = @($permissions.SendAs); $row.SharedSendOnBehalf = @($permissions.SendOnBehalf)
    $row.DeproPending = ((Test-PraOrdinalIgnoreCaseEqual $Operation 'Deprovision') -and -not $alreadyRecovered); $row.Detail = "Operation=$Operation ; routing=$routing" + $(if ($keptX500.Count) { " ; $($keptX500.Count) cloud X500 address(es) kept" } else { '' }); $row.LastOperation = 'Prepared'
    $plannedOperation = if ($alreadyRecovered) { 'AlreadyRecovered' } else { $Operation }
    $record.RequestedOperation = $plannedOperation
    $Context.CurrentOperation = 'Project-ADSnapshot'; $Context.CurrentIdentity = $record.ObjectGuid
    Write-PraMemoryStage -Context $Context -Stage 'PROJECTION BEGIN' -Identity $record.ObjectGuid -Detail $record.SamAccountName
    $rawSnapshot = ConvertTo-PraRawSnapshot -User $user -CapturedUtc $record.CapturedUtc
    $writeNames = @(foreach ($name in $kinds.Keys) { if (-not (Test-PraStateEqual $before[$name] $desired[$name])) { [string]$name } })
    $rights = [string[]]@(if (-not $alreadyRecovered) { Get-PraRightsFinding -Context $Context -User $user -Attribute $writeNames -KnownAttribute @($kinds.Keys) })
    if ($rights.Count) { $row.Warnings = ([string]$row.Warnings + '; Rights probe: ' + ($rights -join '; ')).Trim(' ', ';') }
    $lightUser = [pscustomobject]@{ ObjectGUID=[guid]$record.ObjectGuid; DistinguishedName=$record.DistinguishedName; uSNChanged=[int64]$record.CapturedUsnChanged }
    Write-PraMemoryStage -Context $Context -Stage 'PROJECTION END' -Identity $record.ObjectGuid -Detail ("attributes=$($rawSnapshot.Attributes.Count) FullAccess=$(@($permissions.FullAccess).Count) SendAs=$(@($permissions.SendAs).Count) SendOnBehalf=$(@($permissions.SendOnBehalf).Count)")
    return [pscustomobject]@{ User=$lightUser; RawSnapshot=$rawSnapshot; Record=$record; Kinds=$kinds; Desired=$desired; Row=$row; Operation=$plannedOperation; ExpectedUsnChanged=$record.CapturedUsnChanged; Previewed=$false; Drift=$drift; Rights=[string[]]$rights }
}
#endregion

#region 6. Backups and proofs -------------------------------------------------------------------

function Get-PraStoredPermissionShapeWarning {
    <# What looks wrong in the shared-permission values of a stored record: more than 5000 entries for a right, or an entry that is not a UPN-like text of at most 320 characters. Notes only: the record is never rejected for it. #>
    [CmdletBinding()]
    param($Record)
    $permissions = Get-PraValue $Record 'SharedPermissions' $null
    if ($null -eq $permissions) { return }
    foreach ($right in @('FullAccess', 'SendAs', 'SendOnBehalf')) {
        $values = @(Get-PraList $permissions $right)
        if ($values.Count -gt 5000) { '{0} holds {1} entries (more than 5000)' -f $right, $values.Count }
        $odd = @($values | Where-Object { $_ -isnot [string] -or $_.Length -gt 320 -or $_ -notmatch '^[^\s@\x00-\x1f\x7f]+@[^\s@\x00-\x1f\x7f]+\z' })
        if ($odd.Count) { '{0}: {1} of {2} entries do not look like a UPN (text of at most 320 characters, one @, no space or control character)' -f $right, $odd.Count, $values.Count }
    }
}

function Assert-PraStoredRecord {
    <# One record of a backup file is complete and correctly typed (never trusted blindly). #>
    [CmdletBinding()]
    param($Record, [switch]$Legacy, [switch]$Planned)
    $attributeStates = if ($Planned) { $Record.PlannedAttributes } else { $Record.Attributes }
    if ([guid]$Record.ObjectGuid -eq [guid]::Empty) { throw 'Backup: empty GUID.' }
    foreach ($name in @('DistinguishedName','SamAccountName','UserPrincipalName')) {
        if ((Get-PraValue $Record $name $null) -isnot [string] -or [string]::IsNullOrWhiteSpace($Record.$name)) { throw "Backup: $name missing or invalid." }
    }
    $kinds = [ordered]@{}; foreach ($name in $script:AttributeKinds.Keys) { $kinds[$name] = $script:AttributeKinds[$name] }
    $retention = Get-PraValue $Record 'Retention' $null
    if ($null -ne $retention -and $retention.Enabled) {
        if ($retention.Attribute -notmatch '^extensionAttribute([1-9]|1[0-5])\z' -or $retention.Value -isnot [string]) { throw 'Backup: invalid retention tag metadata.' }
        $kinds[$retention.Attribute] = 'String'
    }
    foreach ($name in $kinds.Keys) {
        $state = Get-PraValue $attributeStates $name $null
        if ($null -eq $state -or (Get-PraValue $state 'Present' $null) -isnot [bool] -or -not (Test-PraOrdinalEqual $state.Kind $kinds[$name])) { throw "Backup incomplete or wrong type: $name" }
        if (-not $state.Present) {
            if ($null -ne $state.Value) { throw "Backup: $name is absent but has a value." }
            continue
        }
        switch (Resolve-PraKind $state.Kind) {
            Bool { if ($state.Value -isnot [bool]) { throw "Backup: invalid boolean $name" } }
            MultiString {
                if ($state.Value -isnot [array] -or @($state.Value).Count -eq 0) { throw "Backup: invalid list $name" }
                foreach ($value in $state.Value) { if ($value -isnot [string] -or -not $value) { throw "Backup: invalid text in $name" } }
            }
            default { if ($state.Value -isnot [string] -or -not $state.Value) { throw "Backup: invalid value $name" } }
        }
        $null = ConvertFrom-PraStoredValue $state
    }
    # Cloud X500 addresses kept by a Recover (absent from a batch written without them: none).
    $keptStored = Get-PraValue $Record 'KeptX500' $null
    if ($null -ne $keptStored) { foreach ($value in @($keptStored)) { if ($value -isnot [string] -or -not (Test-PraX500Address $value)) { throw 'Backup: invalid list of kept X500 addresses.' } } }
    # X500 addresses expected in Exchange Online (absent from a batch written without them: the control is skipped).
    $expectedStored = Get-PraValue $Record 'ExpectedX500' $null
    if ($null -ne $expectedStored) {
        if ($expectedStored -isnot [string] -and $expectedStored -isnot [array]) { throw 'Backup: invalid list of expected X500 addresses.' }
        if (@($expectedStored).Count -gt $script:MaxExpectedX500) { throw 'Backup: too many expected X500 addresses.' }
        foreach ($value in @($expectedStored)) { if ($value -isnot [string] -or -not (Test-PraX500Address $value) -or $value.Length -gt $script:MaxExpectedX500Length) { throw 'Backup: invalid list of expected X500 addresses.' } }
    }
    # Source anchors (absent from a batch written without them: the anchor is derived from the GUID of the record).
    $anchorStored = Get-PraValue $Record 'SourceAnchor' $null
    if ($null -ne $anchorStored) {
        foreach ($name in @('ObjectGuid', 'ConsistencyGuid')) {
            $text = Get-PraValue $anchorStored $name $null
            if ($text -isnot [string] -or ($text -and $text -cnotmatch '^[A-Za-z0-9+/]{22}==\z')) { throw 'Backup: invalid source anchor.' }
        }
        if (-not [string](Get-PraValue $anchorStored 'ObjectGuid' '')) { throw 'Backup: invalid source anchor.' }
    }
    $trusteeStored = Get-PraValue $Record 'SharedTrusteeAnchors' $null
    if ($null -ne $trusteeStored) {
        $trusteeNames = if ($trusteeStored -is [Collections.IDictionary]) { @($trusteeStored.Keys) } else { @($trusteeStored.PSObject.Properties | ForEach-Object { $_.Name }) }
        foreach ($name in $trusteeNames) {
            foreach ($text in @(Get-PraList $trusteeStored ([string]$name))) { if ($text -isnot [string] -or $text -cnotmatch '^[A-Za-z0-9+/]{22}==\z') { throw 'Backup: invalid trustee source anchor.' } }
        }
    }
    if ($null -ne (Get-PraValue $Record 'SharedTrusteeAnchorsIncomplete' $null) -and (Get-PraValue $Record 'SharedTrusteeAnchorsIncomplete' $null) -isnot [bool]) { throw 'Backup: invalid trustee anchor marker.' }
    if (-not $Legacy) {
        if ($Record.CapturedUsnChanged -isnot [string] -or $Record.CapturedUsnChanged -notmatch '^[1-9][0-9]*\z') { throw 'Backup: original uSNChanged missing or invalid.' }
        $null = [int64]::Parse($Record.CapturedUsnChanged, [Globalization.CultureInfo]::InvariantCulture)
        if (-not (Test-PraOrdinalIn $Record.RequestedOperation @('Convert','Recover','Deprovision','RestoreTag','AlreadyRecovered'))) { throw 'Backup: invalid planned operation.' }
        if ($Record.PreserveCloudMailbox -isnot [bool] -or $Record.PreserveLicense -isnot [bool]) { throw 'Backup: invalid cloud post-conditions.' }
        if ($Record.PreserveCloudMailbox -and (-not $Record.IsShared -or -not (Test-PraOrdinalEqual $Record.RequestedOperation 'Recover'))) { throw 'Backup: keeping the cloud mailbox does not match the operation or the type.' }
        if ($Record.IsShared -isnot [bool] -or $Record.Licensing.Enabled -isnot [bool] -or $Record.Licensing.WasMember -isnot [bool] -or $Record.Licensing.DesiredMember -isnot [bool]) { throw 'Backup: invalid licence group or type state.' }
        if ($Record.Licensing.Enabled -and [guid]$Record.Licensing.GroupGuid -eq [guid]::Empty) { throw 'Backup: licence group GUID missing.' }
    }
    else {
        if ((Get-PraValue $Record 'AddedToLicenseGroup' $null) -isnot [bool]) { throw 'Old backup: licence group state not captured.' }
    }
}

function Import-PraBackup {
    <#
    .SYNOPSIS
        Reads and fully validates a backup (JSON, .sha256, CLIXML) and returns its receipt.
        Schema 3 (current), 2 and 1 (old versions, read with their restrictions) are accepted.
    .PARAMETER ExpectedSnapshots
        The captures in memory that the CLIXML file must hold exactly (the backup that has just been written): they are compared in the same pass that validates the file.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, [Parameter(Mandatory)][string]$Path, [AllowEmptyCollection()][object[]]$ExpectedSnapshots)
    $pathResolved = (Get-Item -LiteralPath $Path -ErrorAction Stop).FullName
    $registry = Get-PraReceiptRegistry -Context $Context
    foreach ($entry in $registry) {
        if (Test-PraOrdinalIgnoreCaseEqual $entry.Path $pathResolved) {
            Assert-PraReceiptIntegrity -Context $Context -Entry $entry -Full
            Write-PraLog -Context $Context -Message ("BACKUP INTEGRITY | already validated | $pathResolved | hashes re-read") -Level Debug
            return $entry.Receipt
        }
    }
    $Context.CurrentOperation = 'Read-BackupJson'
    $hashBeforeRead = Get-PraHash -Path $pathResolved
    $data = Read-PraFileText -Path $pathResolved | ConvertFrom-PraJson
    if (-not (Test-PraOrdinalIgnoreCaseEqual $data.Environment $Context.Config.Environment)) { throw "Backup of another Environment: '$($data.Environment)' (configuration: '$($Context.Config.Environment)')." }
    $version = Get-PraValue $data 'SchemaVersion' 1
    if ((-not (Test-PraOrdinalIn $version @(1, 2, 3) -IgnoreCase))) { throw "Backup schema not supported: $version" }
    $version = [int]$version   # numeric comparisons below need an integer, not the raw JSON value
    if ($version -eq 3 -and -not (Test-PraOrdinalEqual (Get-PraValue $data 'RawFormat' '') 'PraDataOnlyClixml-v1')) { throw 'Backup capture format not supported.' }
    if (-not (Test-PraOrdinalIn $data.Operation @('Convert','Recover','Finalize','Retention'))) { throw "This file is not an AD backup: $($data.Operation)" }
    $records = @($data.Records)
    if (-not $records.Count -or $null -eq $records[0]) { throw 'Backup without any record.' }
    $seen = @{}
    $shapeNotes = New-Object 'Collections.Generic.List[string]'
    foreach ($record in $records) {
        Assert-PraStoredRecord $record -Legacy:($version -eq 1)
        if ($version -ge 2) { Assert-PraStoredRecord $record -Planned }
        $key = ([guid]$record.ObjectGuid).ToString()
        if ($seen.ContainsKey($key)) { throw "Same GUID twice in the backup: $key" }; $seen[$key] = $true
        foreach ($note in @(Get-PraStoredPermissionShapeWarning -Record $record)) { $shapeNotes.Add(('{0}: {1}' -f [string]$record.SamAccountName, $note)) }
    }
    if ($shapeNotes.Count) {
        Write-PraLog -Context $Context -Level Warning -Message ('The backup {0} holds permission values of an unusual shape ({1} note(s)); they are kept and used as they are. First notes: {2}' -f (Split-Path -Leaf $pathResolved), $shapeNotes.Count, (@($shapeNotes | Select-Object -First 3) -join '; '))
    }
    $grant = Get-PraValue $data 'GrantSettings' $null
    if ($null -ne $grant) {
        if (-not (Test-PraOrdinalEqual $data.Operation 'Convert') -or (Get-PraValue $grant 'Enabled' $null) -isnot [bool] -or (Get-PraValue $grant 'GrantFullAccess' $null) -isnot [bool] -or (Get-PraValue $grant 'GrantSendAs' $null) -isnot [bool] -or
            (Get-PraValue $grant 'GrantSendOnBehalf' $null) -isnot [bool] -or (Get-PraValue $grant 'PermissionSource' $null) -isnot [string] -or -not (Test-PraOrdinalIn ([string]$grant.PermissionSource) @('AD', 'Csv', 'CustomAttribute', 'None') -IgnoreCase)) { throw 'Backup: invalid shared mailbox grant settings.' }
    }
    $hash = Get-PraHash $pathResolved
    if (-not (Test-PraOrdinalEqual $hash $hashBeforeRead)) { throw 'Backup JSON changed while it was read.' }
    $rawPath = ''; $rawHash = ''
    if ($version -ge 2) {
        $storedHash = (Get-Content -LiteralPath ($pathResolved + '.sha256') -Raw -ErrorAction Stop).Trim()
        if (-not (Test-PraOrdinalIgnoreCaseEqual $storedHash $hash)) { throw 'Backup SHA-256 does not match its .sha256 file.' }
        if (-not (Test-PraOrdinalEqual ([IO.Path]::GetFileName($data.RawFile)) $data.RawFile)) { throw 'Backup CLIXML path is not in the batch folder.' }
        $rawPath = Join-Path (Split-Path $pathResolved -Parent) $data.RawFile
        $rawHash = Get-PraHash -Path $rawPath
        if (-not (Test-PraOrdinalIgnoreCaseEqual $rawHash $data.RawHash)) { throw 'Backup CLIXML SHA-256 mismatch.' }
        $format = if ($version -eq 3) { [string]$data.RawFormat } else { '' }
        $Context.CurrentOperation = 'Validate-RawCapture'
        Write-PraMemoryStage -Context $Context -Stage 'RAW VALIDATE BEGIN' -Detail ("schema=$version objects=$($records.Count) file=$rawPath")
        if ($PSBoundParameters.ContainsKey('ExpectedSnapshots')) { $null = Test-PraRawCapture -Context $Context -LiteralPath $rawPath -Records $records -RawFormat $format -ExpectedSnapshots $ExpectedSnapshots }
        else { $null = Test-PraRawCapture -Context $Context -LiteralPath $rawPath -Records $records -RawFormat $format }
        # A change during the read never yields a receipt for different content.
        if (-not (Test-PraOrdinalEqual (Get-PraHash -Path $rawPath) $rawHash)) { throw 'Backup CLIXML changed during its validation.' }
        Write-PraMemoryStage -Context $Context -Stage 'RAW VALIDATE END' -Detail ("bytes=$((Get-Item -LiteralPath $rawPath -ErrorAction Stop).Length)")
    }
    else { Write-PraLog -Context $Context -Message 'Schema 1 backup (version 1.2.x): no proof of the original retention tag nor of the AD phase. Missing values are never invented.' -Level Warning }
    if (-not (Test-PraOrdinalEqual (Get-PraHash -Path $pathResolved) $hash)) { throw 'Backup JSON changed during its validation.' }
    $receipt = [pscustomobject]@{ Data=$data; Path=$pathResolved; Hash=$hash; Legacy=($version -eq 1) }
    Add-PraValidatedReceipt -Context $Context -Receipt $receipt -RawPath $rawPath -RawHash $rawHash
    return $receipt
}

function Assert-PraRecordMatchesPlan {
    <# The re-read backup record holds exactly the planned record (metadata, values, group, tag, permissions). #>
    [CmdletBinding()]
    param($Stored, [Collections.IDictionary]$Expected)
    foreach ($name in @('ObjectGuid','DistinguishedName','SamAccountName','UserPrincipalName','DisplayName','CapturedUtc','CapturedUsnChanged','IsShared','RequestedOperation','PreserveCloudMailbox','PreserveLicense')) {
        if (-not (Test-PraOrdinalEqual (Get-PraValue $Stored $name $null) $Expected[$name])) { throw "Backup re-read: $name not preserved." }
    }
    if ($Expected.Contains('KeptX500')) {
        $storedKept = @(if ($null -ne $Stored.PSObject.Properties['KeptX500']) { $Stored.KeptX500 | Where-Object { $null -ne $_ } }); $wantedKept = @($Expected['KeptX500'])
        if ($storedKept.Count -ne $wantedKept.Count) { throw 'Backup re-read: kept X500 addresses not preserved.' }
        for ($index = 0; $index -lt $wantedKept.Count; $index++) { if (-not (Test-PraOrdinalEqual ([string]$storedKept[$index]) ([string]$wantedKept[$index]))) { throw 'Backup re-read: kept X500 addresses not preserved.' } }
    }
    if ($Expected.Contains('ExpectedX500')) {
        $storedExpected = @(if ($null -ne $Stored.PSObject.Properties['ExpectedX500']) { $Stored.ExpectedX500 | Where-Object { $null -ne $_ } }); $wantedExpected = @($Expected['ExpectedX500'])
        if ($storedExpected.Count -ne $wantedExpected.Count) { throw 'Backup re-read: expected X500 addresses not preserved.' }
        for ($index = 0; $index -lt $wantedExpected.Count; $index++) { if (-not (Test-PraOrdinalEqual ([string]$storedExpected[$index]) ([string]$wantedExpected[$index]))) { throw 'Backup re-read: expected X500 addresses not preserved.' } }
    }
    foreach ($section in @('Attributes','PlannedAttributes')) {
        $actualNames = @($Stored.$section.PSObject.Properties.Name)
        if ($actualNames.Count -ne $Expected[$section].Count) { throw "Backup re-read: missing or extra attributes in $section." }
        foreach ($name in $Expected[$section].Keys) {
            $state = Get-PraValue $Stored.$section $name $null
            if ($null -eq $state -or -not (Test-PraStateEqual -Left $Expected[$section][$name] -Right $state)) { throw "Backup re-read: value not preserved $section/$name." }
        }
    }
    foreach ($section in @('Licensing','Retention')) {
        foreach ($name in $Expected[$section].Keys) {
            if (-not (Test-PraOrdinalEqual (Get-PraValue $Stored.$section $name $null) $Expected[$section][$name])) { throw "Backup re-read: state not preserved $section/$name." }
        }
    }
    foreach ($right in @('FullAccess','SendAs','SendOnBehalf')) {
        $actual = Get-PraValue $Stored.SharedPermissions $right $null
        $wanted = @($Expected.SharedPermissions[$right])
        if ($null -eq $actual -or @($actual).Count -ne $wanted.Count) { throw "Backup re-read: incomplete permissions $right." }
        for ($index = 0; $index -lt $wanted.Count; $index++) {
            if (-not (Test-PraOrdinalEqual ([string]$actual[$index]) ([string]$wanted[$index]))) { throw "Backup re-read: permission not preserved $right index=$index." }
        }
    }
}

function Get-PraGrantSettingSnapshot {
    <# The settings that decide which shared mailbox permissions the cloud phase grants, as the Convert run had them: stored in the batch, so that the cloud phase of any server follows the batch. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context)
    $shared = Get-PraValue $Context.Config 'SharedMailbox' @{}
    return [ordered]@{
        Enabled = [bool](Get-PraValue $shared 'Enabled' $false); PermissionSource = [string](Get-PraValue $shared 'PermissionSource' 'None')
        GrantFullAccess = [bool](Get-PraValue $shared 'GrantFullAccess' $false); GrantSendAs = [bool](Get-PraValue $shared 'GrantSendAs' $false); GrantSendOnBehalf = [bool](Get-PraValue $shared 'GrantSendOnBehalf' $false)
    }
}

function Save-PraBatch {
    <#
    .SYNOPSIS
        Writes the backup of the whole batch before any write: private folder Batch-<id> with
        <Operation>-<Environment>-<date>-<id>.json (typed records), .clixml (every AD value),
        .sha256, then re-reads and compares everything with the plans. Also opens the batch journal.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, [Parameter(Mandatory)][object[]]$Plans, [string]$Operation)
    if (-not $Plans.Count) { throw 'Empty backup batch.' }
    $Context.CurrentOperation = 'Capture/Persist/Verify'; $Context.CurrentIdentity = 'Batch'
    $id = [guid]::NewGuid().ToString('N')
    $directory = Join-Path $Context.BackupFolder ('Batch-' + $id)
    $base = "$Operation-$($Context.Config.Environment)-$(Get-Date -Format 'yyyyMMdd_HHmmss')-$($id.Substring(0, 8))"
    $rawPath = Join-Path $directory ($base + '.clixml')
    $path = Join-Path $directory ($base + '.json')
    if ($rawPath.Length -ge 248) { throw 'Backup path too long: use a shorter Storage.BackupFolder (the paths of one batch must stay under 248 characters, as they were with 2.x).' }
    New-PraPrivateDirectory $directory -Root $Context.BackupFolder
    Write-PraLog -Context $Context -Message "BACKUP BEGIN | $($Plans.Count) object(s) | $path" -Level Detail
    $snapshots = @($Plans | ForEach-Object { $_.RawSnapshot })
    $Context.CurrentOperation = 'Write-RawCapture'
    Write-PraMemoryStage -Context $Context -Stage 'RAW WRITE BEGIN' -Detail ("objects=$($snapshots.Count) file=$rawPath")
    Write-PraRawCapture -Context $Context -LiteralPath $rawPath -Snapshots $snapshots -Protection (Get-PraProtection)
    Write-PraMemoryStage -Context $Context -Stage 'RAW WRITE END' -Detail ("bytes=$((Get-Item -LiteralPath $rawPath -ErrorAction Stop).Length)")
    $data = [ordered]@{
        SchemaVersion=3; RawFormat='PraDataOnlyClixml-v1'; Operation=$Operation; RunId=$Context.RunId; BatchId=$id; Environment=$Context.Config.Environment
        Server=$Context.Server; NamingContext=$Context.NamingContext; CreatedUtc=[DateTime]::UtcNow.ToString('o')
        RawFile=[IO.Path]::GetFileName($rawPath); RawHash=(Get-PraHash $rawPath)
        SourceBackupHash=$Context.SourceBackupHash; Records=@($Plans | ForEach-Object { $_.Record })
    }
    $runIdentity = Get-PraRunIdentity -Context $Context
    foreach ($identityKey in @($runIdentity.Keys)) { $data[[string]$identityKey] = [string]$runIdentity[$identityKey] }
    if ((Test-PraOrdinalEqual $Operation 'Convert')) { $data['GrantSettings'] = Get-PraGrantSettingSnapshot -Context $Context }
    $Context.CurrentOperation = 'Write-BackupJson'
    $json = $data | ConvertTo-Json -Depth 30
    Write-PraImmutableFile $path $json -Protect
    $json = $null
    Write-PraImmutableFile ($path + '.sha256') (Get-PraHash $path)
    $Context.CurrentOperation = 'Validate-BackupAgainstPlan'
    # One pass over the CLIXML file validates it and compares it with the captures in memory.
    $receipt = Import-PraBackup $Context $path -ExpectedSnapshots $snapshots
    # A valid JSON is not necessarily complete: compare it with the plans in memory.
    for ($i = 0; $i -lt $Plans.Count; $i++) {
        $record = $receipt.Data.Records[$i]
        if (-not (Test-PraOrdinalEqual $record.ObjectGuid $Plans[$i].Record.ObjectGuid)) { throw 'Backup order or identity differs from the plan.' }
        Assert-PraRecordMatchesPlan -Stored $record -Expected $Plans[$i].Record
    }
    $Context.BackupFiles.Add($path)
    $Context.ChangesStarted = $true
    $Context.CreatedBatchId = $id.Substring(0, 8)
    if ((Test-PraOrdinalIn $Operation @('Convert', 'Recover'))) { $Context.BatchId = $id.Substring(0, 8) }
    $Context.JournalPath = Join-Path $directory ('Journal-' + $id + '.jsonl')
    Write-PraImmutableFile $Context.JournalPath ''
    $Context.StateFiles.Add($Context.JournalPath)
    foreach ($plan in $Plans) {
        $plan.Row.BackupPath = $path
        Register-PraObjectBackup -Context $Context -Identity @([string]$plan.Row.ObjectGuid, [string]$plan.Row.UserPrincipalName, [string]$plan.Row.SamAccountName) -Path $path
    }
    Register-PraObjectBackup -Context $Context -Path $path
    Write-PraJournal $Context '*' 'Backup' 'Verified' $path
    Write-PraLog -Context $Context -Message "BACKUP VERIFIED | $path | SHA256=$($receipt.Hash) | JSON + CLIXML re-read" -Level Detail
    Write-PraItem -Context $Context -Status Ok -Icon Backup -Text ("Backup of {0} object(s) written and re-read {1} batch {2}" -f $Plans.Count, [char]0x00B7, $id.Substring(0, 8))
    Write-PraLog -Context $Context -Message $directory -Level Sub
    return $receipt
}

function Assert-PraReceipt {
    <#
    .SYNOPSIS
        The object is covered by the validated backup, and the backup is unchanged: the cheap check of Assert-PraReceiptIntegrity for the object, or with -Full (or
        without an object) the complete one.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, $Receipt, [string]$ObjectGuid = '', [switch]$Full, [switch]$WithoutRecord)
    $entry = Get-PraReceiptEntry -Context $Context -Receipt $Receipt
    if ($ObjectGuid -and -not $entry.Positions.ContainsKey($ObjectGuid)) { throw "Object not covered by the validated backup: $ObjectGuid" }
    Assert-PraReceiptIntegrity -Context $Context -Entry $entry -ObjectGuid $ObjectGuid -Full:$Full -WithoutRecord:$WithoutRecord
}

function Assert-PraCurrentState {
    <# Re-reads the object: same version (uSNChanged), same DN, expected values and group membership. #>
    [CmdletBinding()]
    param([hashtable]$Context, $Plan, [Collections.IDictionary]$Expected, [bool]$ExpectedMember, [switch]$AcceptNewVersion)
    $user = Get-PraUser $Context $Plan.Record.ObjectGuid -ExtraProperties @($Plan.Kinds.Keys)
    $version = Get-PraUsn $user
    if (-not $AcceptNewVersion -and -not (Test-PraOrdinalEqual $version $Plan.ExpectedUsnChanged)) { throw 'uSNChanged changed: the object was modified since it was planned or last verified.' }
    if (-not (Test-PraOrdinalIgnoreCaseEqual ([string]$user.DistinguishedName) $Plan.Record.DistinguishedName)) { throw 'The DN changed since the capture: plan the batch again.' }
    $actual = Get-PraAttributeState $user $Plan.Kinds
    foreach ($name in $Expected.Keys) {
        if (-not (Test-PraStateEqual $Expected[$name] $actual[$name])) { throw "AD state differs from the expected state | GUID=$($Plan.Record.ObjectGuid) | attribute=$name | DC=$($Context.Server)" }
    }
    if ($Plan.Record.Licensing.Enabled) {
        # The group itself is read again each time (its name and GUID), without its members; whether this object is in it comes from the memberOf attribute of the object just read.
        $group = Get-PraGroup $Context $Plan.Record.Licensing.GroupGuid -WithoutMembers
        $memberOf = Get-PraValue $user 'memberOf' @()
        if (-not (Test-PraOrdinalIgnoreCaseEqual $group.DistinguishedName $Plan.Record.Licensing.GroupDN) -or
            (-not (Test-PraOrdinalIgnoreCaseEqual (Test-PraOrdinalIn -IgnoreCase ([string]$group.DistinguishedName) @($memberOf)) $ExpectedMember))) { throw 'Licence group membership differs from the backup/plan.' }
    }
    if ($AcceptNewVersion) { $Plan.ExpectedUsnChanged = $version }
}
#endregion

#region 7. Writes ------------------------------------------------------------------------------

function Invoke-PraAdWrite {
    <#
    .SYNOPSIS
        One AD write (Set-ADUser, Add-ADGroupMember or Remove-ADGroupMember) with every guard:
        no previous error, Apply mode, ShouldProcess, validated backup covering the object,
        operator approval, current state re-read after the approval, journal Started/Applied.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
    param([hashtable]$Context, $Receipt, $Plan, [string]$Operation, [scriptblock]$Write)
    # The batch refuses to start with a row in error (Invoke-PraAdBatch) and stops at the first error it meets: here the row of the object and the run state are enough.
    if ([bool](Get-PraValue $Context 'OperationFailed' $false) -or $Context.Issues.Count -gt 0 -or (Test-PraOrdinalEqual ([string]$Plan.Row.FinalStatus) 'Error')) { throw 'Safety stop: no AD write after an error in this run.' }
    if (-not $Context.AllowMutation -or (-not (Test-PraOrdinalIgnoreCaseEqual $Context.Mode 'Apply')) -or (Test-PraOrdinalIgnoreCaseEqual $Context.Action 'Check') -or $WhatIfPreference) { throw 'Safety stop: AD writes are not allowed in this mode.' }
    if (-not $PSCmdlet.ShouldProcess($Plan.Record.ObjectGuid, $Operation)) { throw 'AD write not authorised (ShouldProcess).' }
    # Before the approval the object is only looked for in the backup, and the files are checked: the record itself is fingerprinted by the check after the approval.
    Assert-PraReceipt $Context $Receipt $Plan.Record.ObjectGuid -WithoutRecord
    if (-not (& $Context.Approval $Plan.Record.DistinguishedName $Operation)) { throw "Operation refused: $Operation. Batch stopped." }
    # An interactive confirmation can take time: the object and the backup are re-checked after it.
    $expected = if ((Test-PraOrdinalIgnoreCaseEqual $Operation 'Set-ADUser')) { $Plan.Record.Attributes } else { $Plan.Desired }
    Assert-PraCurrentState $Context $Plan $expected $Plan.Record.Licensing.WasMember
    Assert-PraReceipt $Context $Receipt $Plan.Record.ObjectGuid
    $Context.CurrentOperation = $Operation; $Context.CurrentIdentity = $Plan.Record.ObjectGuid
    $Plan.Row.LastOperation = $Operation; $Plan.Row.Detail += " | attempt=$Operation"
    Write-PraJournal $Context $Plan.Record.ObjectGuid $Operation 'Started'
    Write-PraLog -Context $Context -Message "AD WRITE BEGIN | $Operation | DC=$($Context.Server) | GUID=$($Plan.Record.ObjectGuid) | backup=$($Receipt.Path)" -Level Detail
    # Any exception goes up to Invoke-PraAdBatch: no next object, no sync.
    & $Write | Out-Null
    $Plan.Row.ADApplied = $true
    Write-PraJournal $Context $Plan.Record.ObjectGuid $Operation 'Applied'
}

function Invoke-PraAdPreview {
    <#
    .SYNOPSIS
        Adds the planned objects to the results and shows their planned changes (before the
        confirmation). Invoke-PraAdBatch does not show them again.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, [AllowEmptyCollection()][object[]]$Plans)
    Add-PraPlanRow -Context $Context -Plans $Plans
    foreach ($plan in $Plans) {
        Write-PraAdDelta -Context $Context -Plan $plan -Stage Planned
        $plan.Previewed = $true
    }
    Write-PraRightsFinding -Context $Context -Plans $Plans
}

function Add-PraPlanRow {
    <# Adds the row of each plan to the results of the run; a row that is already there is not added again. One set of the rows, not a search of the list for each plan. #>
    [CmdletBinding()]
    param([hashtable]$Context, [AllowEmptyCollection()][object[]]$Plans)
    $known = New-Object 'Collections.Generic.HashSet[object]' ([Collections.Generic.ReferenceEqualityComparer]::Instance)
    foreach ($row in $Context.Rows) { [void]$known.Add($row) }
    foreach ($plan in $Plans) { if ($known.Add($plan.Row)) { $Context.Rows.Add($plan.Row) } }
}

function Test-PraAdAccessDenied {
    <# True when an Active Directory error is a refusal of the account: UnauthorizedAccessException, the directory error 8344 (insufficient access rights) or 5 (access denied) in the error id (they do not depend on the language of Windows), or the English words. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Failure)
    $exception = if ($Failure -is [Management.Automation.ErrorRecord]) { $Failure.Exception } else { [Exception]$Failure }
    $errorId = if ($Failure -is [Management.Automation.ErrorRecord]) { [string]$Failure.FullyQualifiedErrorId } else { '' }
    $cursor = $exception
    while ($null -ne $cursor) { if ($cursor -is [UnauthorizedAccessException]) { return $true }; $cursor = $cursor.InnerException }
    return ($errorId -match 'ActiveDirectoryServer:(8344|5)\b' -or [string]$exception.Message -match '(?i)insufficient access rights|access is denied')
}

function Invoke-PraAdBatch {
    <#
    .SYNOPSIS
        Applies a batch of plans: backup of the whole batch, then for each object Set-ADUser and the
        licence group change, each followed by an AD re-read; finally the State file (AD proof).
    .DESCRIPTION
        Preview (or -WhatIf): the rows are marked Planned and nothing is written (no backup either).
        The first error stops the batch; previous objects keep their changes (no automatic rollback):
        the journal and the backup say exactly what was done.
    .OUTPUTS
        The receipt of the batch backup, with a StatePath property; $null in Preview.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
    param([hashtable]$Context, [AllowEmptyCollection()][object[]]$Plans, [ValidateSet('Convert','Recover','Finalize','Retention')][string]$Operation)
    $Context.LastVerifiedReceipt = $null
    if ([bool](Get-PraValue $Context 'OperationFailed' $false) -or $Context.Issues.Count -gt 0 -or @($Context.Rows | Where-Object FinalStatus -eq 'Error').Count -gt 0) { throw 'No new batch after an error in this run.' }
    if (-not $Plans.Count) { Write-PraItem -Context $Context -Status Skip -Text 'Nothing to do.'; return $null }
    Add-PraPlanRow -Context $Context -Plans $Plans
    $receipt = $null; $stateWritten = $false
    try {
        foreach ($plan in $Plans) { if (-not [bool](Get-PraValue $plan 'Previewed' $false)) { Write-PraAdDelta -Context $Context -Plan $plan -Stage Planned } }
        if (-not $Context.AllowMutation -or (-not (Test-PraOrdinalIgnoreCaseEqual $Context.Mode 'Apply')) -or (Test-PraOrdinalIgnoreCaseEqual $Context.Action 'Check') -or $WhatIfPreference) {
            foreach ($plan in $Plans) {
                $plan.Row.FinalStatus = 'Planned'; $plan.Row.ADApplied = $false; $plan.Row.LastOperation = 'PreparedOnly'
                Write-PraLog -Context $Context -Message "$($plan.Record.SamAccountName) | $($plan.Operation) | Planned | nothing written" -Level Detail
            }
            Write-PraItem -Context $Context -Status Skip -Text ("Preview: no backup and no AD change ({0} object(s) planned)." -f $Plans.Count)
            return $null
        }
        if (-not $PSCmdlet.ShouldProcess("$($Plans.Count) object(s)", 'Apply a backed-up and verified AD batch')) { throw 'AD batch refused.' }
        $receipt = Save-PraBatch $Context $Plans $Operation
        foreach ($plan in $Plans) {
            try {
                $before = $plan.Record.Attributes; $groupState = $plan.Record.Licensing
                # The reads of the object are those of Invoke-PraAdWrite (before every write) and the one after the last write.
                $replace = @{}; $clear = New-Object 'Collections.Generic.List[string]'
                foreach ($name in $plan.Kinds.Keys) {
                    if (Test-PraStateEqual $before[$name] $plan.Desired[$name]) { continue }
                    if ($plan.Desired[$name].Present) { $replace[$name] = ConvertFrom-PraStoredValue $plan.Desired[$name] } else { $clear.Add($name) }
                }
                $changed = $replace.Count -gt 0 -or $clear.Count -gt 0
                if ($changed) {
                    $parameters = @{ Identity=[guid]$plan.Record.ObjectGuid; Server=$Context.Server; ErrorAction='Stop'; Confirm=$false }
                    if ($replace.Count) { $parameters.Replace = $replace }; if ($clear.Count) { $parameters.Clear = $clear.ToArray() }
                    Invoke-PraAdWrite $Context $receipt $plan 'Set-ADUser' { ActiveDirectory\Set-ADUser @parameters }
                    Assert-PraCurrentState $Context $plan $plan.Desired $groupState.WasMember -AcceptNewVersion
                    Write-PraJournal $Context $plan.Record.ObjectGuid 'Set-ADUser' 'Verified'
                }
                if ($groupState.Enabled -and (-not (Test-PraOrdinalIgnoreCaseEqual $groupState.WasMember $groupState.DesiredMember))) {
                    $parameters = @{ Identity=[guid]$groupState.GroupGuid; Members=[guid]$plan.Record.ObjectGuid; Server=$Context.Server; ErrorAction='Stop'; Confirm=$false }
                    if ($groupState.DesiredMember) { Invoke-PraAdWrite $Context $receipt $plan 'Add-ADGroupMember' { ActiveDirectory\Add-ADGroupMember @parameters }; $plan.Row.GroupAction = 'Added' }
                    else { Invoke-PraAdWrite $Context $receipt $plan 'Remove-ADGroupMember' { ActiveDirectory\Remove-ADGroupMember @parameters }; $plan.Row.GroupAction = 'Removed' }
                    $changed = $true
                }
                else { $plan.Row.GroupAction = if ($groupState.Enabled) { 'Preserved' } else { 'N/A' } }
                Assert-PraCurrentState $Context $plan $plan.Desired $groupState.DesiredMember
                $plan.Row.ADVerified = $true; $plan.Row.ADApplied = $changed; $plan.Row.LastOperation = 'ADVerified'
                # Phase Both: the object is Pending from its verification on, until the cloud part confirms it.
                $awaitsCloud = (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $Context 'Phase' '')) 'Both') -and (Test-PraOrdinalIn $Operation @('Convert', 'Recover'))
                $plan.Row.FinalStatus = if ($plan.Row.DeproPending -or $awaitsCloud) { 'Pending' } elseif ($changed) { 'Success' } else { 'AlreadyDone' }
                Write-PraJournal $Context $plan.Record.ObjectGuid $plan.Operation 'Verified'
                Write-PraLog -Context $Context -Message "AD VERIFIED | $($plan.Record.SamAccountName) | $($plan.Row.FinalStatus)" -Level Detail
                Write-PraAdDelta -Context $Context -Plan $plan -Stage Verified
            }
            catch {
                $plan.Row.FinalStatus = 'Error'; $plan.Row.ADVerified = $false
                $plan.Row.Detail += " | FAILED: $($_.Exception.Message) | The object may be partly changed: see the journal and the backup."
                try { Write-PraJournal $Context $plan.Record.ObjectGuid $plan.Row.LastOperation 'FailedOrIndeterminate' $_.Exception.Message }
                catch { Write-PraLog -Context $Context -Message 'The journal cannot be written any more; the original backups are separate files.' -Level Error }
                throw
            }
        }
        # End of the writes: the backup is checked in full (every record, every file) before the proof that relies on it is written.
        Assert-PraReceipt -Context $Context -Receipt $receipt -Full
        $state = [ordered]@{
            SchemaVersion=2; Operation=$Operation; Kind='ADVerified'; Environment=$Context.Config.Environment; RunId=$Context.RunId
            BackupFile=[IO.Path]::GetFileName($receipt.Path); BackupHash=$receipt.Hash; SourceBackupHash=$Context.SourceBackupHash
            CreatedUtc=[DateTime]::UtcNow.ToString('o')
            Records=@($Plans | ForEach-Object { [ordered]@{ ObjectGuid=$_.Record.ObjectGuid; Operation=$_.Operation; ADVerified=$true; VerifiedUsnChanged=$_.ExpectedUsnChanged } })
        }
        $runIdentity = Get-PraRunIdentity -Context $Context
        foreach ($identityKey in @($runIdentity.Keys)) { $state[[string]$identityKey] = [string]$runIdentity[$identityKey] }
        $statePath = Join-Path (Split-Path $receipt.Path -Parent) ('State-' + $receipt.Data.BatchId + '.json')
        Write-PraImmutableFile $statePath ($state | ConvertTo-Json -Depth 12) -Protect
        Write-PraImmutableFile ($statePath + '.sha256') (Get-PraHash $statePath)
        $Context.StateFiles.Add($statePath)
        $receipt | Add-Member -NotePropertyName StatePath -NotePropertyValue $statePath
        $stateWritten = $true
        $Context.LastVerifiedReceipt = $receipt
        return $receipt
    }
    catch {
        $Context.OperationFailed = $true; $Context.LastVerifiedReceipt = $null
        $failure = $_
        # The account is refused by the domain controller and NOTHING was written: say it in plain words, and mark the folder of the backup (written before the first write) as a
        # batch that changed nothing, so that nobody takes it for a batch to continue or to roll back. It is not deleted: the backup is the only record of what was read.
        $written = @($Plans | Where-Object { (Get-PraValue $_.Row 'ADApplied' $null) -eq $true }).Count
        if ($null -ne $receipt -and $written -eq 0 -and (Test-PraAdAccessDenied $failure)) {
            $plain = 'Nothing was changed in AD. This account cannot write to {0}: run the tool on that domain controller, or with an account that has the rights (see Prerequisites). Detail: {1}' -f $Context.Server, ([string]$failure.Exception.Message -replace '\s+', ' ').Trim()
            try {
                $folder = Split-Path $receipt.Path -Parent
                Write-PraImmutableFile (Join-Path $folder 'NOT-APPLIED.txt') ("Nothing was written to Active Directory by this batch (run {0}): the account was refused by {1}.`r`nThe backup in this folder is complete and was never used. This folder is NOT a batch to continue and NOT a batch to roll back.`r`n" -f $Context.RunId, $Context.Server)
                Write-PraJournal $Context '*' 'ADBatch' 'NotApplied' 'access refused before the first write; nothing was changed in AD'
                $Context.StateFiles.Add((Join-Path $folder 'NOT-APPLIED.txt'))
                $Context.NotAppliedFolder = $folder
            }
            catch { Write-PraLog -Context $Context -Message ('The folder of the backup could not be marked as not applied: {0}' -f $_.Exception.Message) -Level Detail }
            # Nothing was written: no object is reported as done, skipped or failed, and the error does not name the last object looked at.
            $Context.NoChangeMade = $true; $Context.NotApplied = $true; $Context.CurrentIdentity = ''
            try { Write-PraLog -Context $Context -Message $plain -Level Error }
            catch { $Context.Issues.Add([pscustomobject]@{ Message = $plain; Source = 'ADBatch' }) }
            throw $plain
        }
        try { Write-PraLog -Context $Context -Message "AD batch stopped: $($failure.Exception.Message). No further write in this run." -Level Error }
        catch { $Context.Issues.Add([pscustomobject]@{ Message=$failure.Exception.Message; Source='ADBatch' }) }
        throw $failure
    }
    finally {
        # A batch that stops (the first error, or a run that is stopped from outside) keeps what it did: the objects verified so far get their AD proof, marked partial.
        if (-not $stateWritten -and $null -ne $receipt) {
            try { Save-PraPartialProof -Context $Context -Receipt $receipt -Plans $Plans -Operation $Operation }
            catch { try { Write-PraLog -Context $Context -Message ('The AD proof of the objects verified so far could not be written: {0}' -f $_.Exception.Message) -Level Detail } catch { $null = $_ } }
        }
        Initialize-PraPermissionCache -Context $Context
    }
}

function Save-PraPartialProof {
    <#
    .SYNOPSIS
        A batch that stopped (the first error, or a run stopped from outside): says what each object that was not verified is, and for a Convert batch writes the
        State file (AD proof) of the objects that were written AND verified. The proof is marked Partial with the number planned, except when every object is
        verified: then it is the normal proof. What is left is recorded in the context (PartialBatch).
    .DESCRIPTION
        An object that is not verified but has a Started or Applied line in the journal may be partly changed: it is named so, and kept apart from the objects that
        were never touched. The batch id stays in the context only when something was written (or may have been) or a proof exists.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Context, [Parameter(Mandatory)]$Receipt, [Parameter(Mandatory)][object[]]$Plans, [string]$Operation)
    $touched = Get-PraJournalTouchedObject -Path ([string](Get-PraValue $Context 'JournalPath' ''))
    $notApplied = [bool](Get-PraValue $Context 'NotApplied' $false)
    $verified = @($Plans | Where-Object { (Get-PraValue $_.Row 'ADVerified' $false) -eq $true })
    $maybe = New-Object 'Collections.Generic.List[object]'; $untouched = New-Object 'Collections.Generic.List[object]'
    foreach ($plan in $Plans) {
        if ((Get-PraValue $plan.Row 'ADVerified' $false) -eq $true) { continue }
        $guid = [string]$plan.Record.ObjectGuid
        if (-not $notApplied -and ((Get-PraValue $plan.Row 'ADApplied' $null) -eq $true -or $touched.Contains($guid))) {
            $maybe.Add($plan)
            $plan.Row.Detail = ([string]$plan.Row.Detail + ' | may be partly changed: a write was started and the batch stopped before it was verified; roll the batch back to restore it').Trim(' ', '|')
        }
        else {
            $untouched.Add($plan)
            if ((Test-PraOrdinalEqual ([string]$plan.Row.FinalStatus) 'Planned')) { $plan.Row.Detail = ([string]$plan.Row.Detail + ' | not done: the batch stopped before this object, nothing was written to it').Trim(' ', '|') }
        }
    }
    if (-not $verified.Count -and -not $maybe.Count -and (Test-PraOrdinalIn $Operation @('Convert', 'Recover'))) { $Context.BatchId = '' }
    $Context.MayBeChanged = [string[]]@($maybe | ForEach-Object { [string]$_.Record.SamAccountName })
    if (-not (Test-PraOrdinalEqual $Operation 'Convert')) { return }
    if (-not $verified.Count) { return }
    $complete = ($verified.Count -eq $Plans.Count)
    $state = [ordered]@{
        SchemaVersion=2; Operation=$Operation; Kind='ADVerified'; Environment=$Context.Config.Environment; RunId=$Context.RunId
        BackupFile=[IO.Path]::GetFileName($Receipt.Path); BackupHash=$Receipt.Hash; SourceBackupHash=$Context.SourceBackupHash
        CreatedUtc=[DateTime]::UtcNow.ToString('o')
    }
    $runIdentity = Get-PraRunIdentity -Context $Context
    foreach ($identityKey in @($runIdentity.Keys)) { $state[[string]$identityKey] = [string]$runIdentity[$identityKey] }
    if (-not $complete) { $state['Partial'] = $true; $state['PlannedCount'] = $Plans.Count }
    $state['Records'] = @($verified | ForEach-Object { [ordered]@{ ObjectGuid=$_.Record.ObjectGuid; Operation=$_.Operation; ADVerified=$true; VerifiedUsnChanged=$_.ExpectedUsnChanged } })
    $statePath = Join-Path (Split-Path $Receipt.Path -Parent) ('State-' + $Receipt.Data.BatchId + '.json')
    Write-PraImmutableFile $statePath ($state | ConvertTo-Json -Depth 12) -Protect
    Write-PraImmutableFile ($statePath + '.sha256') (Get-PraHash $statePath)
    $Context.StateFiles.Add($statePath)
    $Receipt | Add-Member -NotePropertyName StatePath -NotePropertyValue $statePath -Force
    $identifiers = New-Object 'Collections.Generic.List[string]'
    foreach ($plan in $untouched) { foreach ($name in 'SamAccountName', 'UserPrincipalName', 'DistinguishedName', 'ObjectGuid') { $value = [string](Get-PraValue $plan.Record $name ''); if ($value) { $identifiers.Add($value) } } }
    $Context.PartialBatch = [pscustomobject]@{
        BatchId=[string]$Receipt.Data.BatchId; ShortId=([string]$Receipt.Data.BatchId).Substring(0, 8); Verified=$verified.Count; Planned=$Plans.Count; StatePath=$statePath; Complete=$complete
        NotConverted=[string[]]@($untouched | ForEach-Object { [string]$_.Record.SamAccountName }); NotConvertedIdentifiers=[string[]]$identifiers.ToArray()
        MayBeChanged=[string[]]@($maybe | ForEach-Object { [string]$_.Record.SamAccountName }); Side='Run'
    }
    Write-PraJournal $Context '*' 'ADBatch' $(if ($complete) { 'Verified' } else { 'Partial' }) ('{0} of {1} object(s) verified; the AD proof lists only those' -f $verified.Count, $Plans.Count)
    Write-PraLog -Context $Context -Message ('{0} AD PROOF | {1} of {2} object(s) | {3}' -f $(if ($complete) { 'STOPPED BATCH' } else { 'PARTIAL' }), $verified.Count, $Plans.Count, $statePath) -Level Detail
}

function Get-PraProofMismatchText {
    <# The refusal of a proof that does not match its backup: the reason, then what to do. A run that reads a transfer package says to copy the package again and compare its fingerprint; any other run says to restore the batch folder from a copy that can be trusted. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([hashtable]$Context, [Parameter(Mandatory)][string]$Reason)
    if ($null -ne $Context -and [bool](Get-PraValue $Context 'ReadsPackage' $false)) { return ($Reason + ' Do not use these files: copy the transfer package again from the server that wrote it and compare its fingerprint with the one that server printed (-ExpectedFingerprint).') }
    return ($Reason + ' Do not use these files: restore the batch folder from a copy that you trust.')
}

function Import-PraProof {
    <#
    .SYNOPSIS
        Reads and checks a State file (AD proof of a batch) against its backup and its Convert source.
    .PARAMETER Source
        Receipt of the original Convert backup.
    .PARAMETER Operation
        Convert, Recover, Finalize or Retention: operation expected in the proof.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, [string]$Path, $Source, [string]$Operation)
    $data = Read-PraFileText -Path $Path | ConvertFrom-PraJson
    $hash = Get-PraHash $Path
    if (-not (Test-PraOrdinalIgnoreCaseEqual (Get-Content -LiteralPath ($Path + '.sha256') -Raw -ErrorAction Stop).Trim() $hash)) { throw 'AD proof (State file): SHA-256 mismatch.' }
    if ($data.SchemaVersion -ne 2 -or -not (Test-PraOrdinalEqual $data.Kind 'ADVerified') -or -not (Test-PraOrdinalIgnoreCaseEqual $data.Environment $Context.Config.Environment) -or -not (Test-PraOrdinalEqual $data.Operation $Operation)) { throw "AD proof (State file) does not match: operation $($data.Operation) instead of $Operation, or another Environment." }
    if (-not (Test-PraOrdinalEqual ([IO.Path]::GetFileName($data.BackupFile)) $data.BackupFile)) { throw 'AD proof: invalid backup path.' }
    $receipt = Import-PraBackup $Context (Join-Path (Split-Path $Path -Parent) $data.BackupFile)
    if (-not (Test-PraOrdinalIgnoreCaseEqual $receipt.Hash $data.BackupHash) -or -not (Test-PraOrdinalEqual $receipt.Data.Operation $Operation) -or -not (Test-PraOrdinalEqual $receipt.Data.RunId $data.RunId) -or -not (Test-PraOrdinalIgnoreCaseEqual $receipt.Data.SourceBackupHash $data.SourceBackupHash)) { throw (Get-PraProofMismatchText -Context $Context -Reason 'The AD proof does not match its backup: the backup was changed or does not belong to this proof.') }
    $partialField = Get-PraValue $data 'Partial' $false
    if ($partialField -isnot [bool]) { throw 'AD proof: invalid Partial marker.' }
    $planned = @($receipt.Data.Records).Count
    if ($partialField) {
        # Only a Convert batch that stopped at its first error has a partial proof: it lists the verified objects and says how many were planned.
        $plannedField = Get-PraValue $data 'PlannedCount' $null
        if (-not (Test-PraOrdinalEqual $Operation 'Convert') -or ($plannedField -isnot [int] -and $plannedField -isnot [long]) -or [long]$plannedField -ne $planned -or @($data.Records).Count -lt 1 -or @($data.Records).Count -ge $planned) { throw 'AD proof: invalid partial proof.' }
    }
    elseif (@($data.Records).Count -ne $planned) { throw 'AD proof incomplete compared with its backup.' }
    $expectedSource = if ((Test-PraOrdinalIgnoreCaseEqual $Operation 'Convert')) { $data.BackupHash } else { $data.SourceBackupHash }
    if (-not (Test-PraOrdinalIgnoreCaseEqual $expectedSource $Source.Hash)) { throw (Get-PraProofMismatchText -Context $Context -Reason 'The AD proof does not match this Convert backup: the backup was changed after the proof was made, or the proof belongs to another Convert batch.') }
    $seen = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $sourceIndex = Get-PraRecordIndex $Source.Data.Records
    $backupIndex = Get-PraRecordIndex $receipt.Data.Records
    $allowed = switch ($Operation) { Convert { @('Convert') } Recover { @('Recover','Deprovision','AlreadyRecovered') } Finalize { @('Recover','RestoreTag','AlreadyRecovered') } Retention { @('RestoreTag') } default { @() } }
    foreach ($record in @($data.Records)) {
        if ($record.ADVerified -isnot [bool] -or -not $record.ADVerified -or $null -eq (Find-PraRecord $sourceIndex ([string]$record.ObjectGuid)) -or $seen.Contains([string]$record.ObjectGuid)) { throw 'AD proof: invalid or duplicated object.' }
        $captured = Find-PraRecord $backupIndex ([string]$record.ObjectGuid)
        if ($null -eq $captured -or $backupIndex.Duplicates.Contains([string]$record.ObjectGuid) -or -not (Test-PraOrdinalIn $record.Operation $allowed) -or -not (Test-PraOrdinalEqual $record.Operation $captured.RequestedOperation) -or
            $record.VerifiedUsnChanged -isnot [string] -or $record.VerifiedUsnChanged -notmatch '^[1-9][0-9]*\z') { throw 'AD proof: operation or version does not match the backup.' }
        $null = [int64]::Parse($record.VerifiedUsnChanged, [Globalization.CultureInfo]::InvariantCulture)
        [void]$seen.Add([string]$record.ObjectGuid)
    }
    if (-not $seen.Count) { throw 'AD proof is empty.' }
    $proofIndex = Get-PraRecordIndex $data.Records
    return [pscustomobject]@{ Data=$data; Path=$Path; Hash=$hash; Receipt=$receipt; Partial=$partialField; PlannedCount=$planned; VerifiedIndex=$proofIndex }
}

function Assert-PraCloudProofObject {
    <#
    .SYNOPSIS
        Before an Exchange Online write: the object is in the verified AD proof of the batch.
    .DESCRIPTION
        The proof is read and checked in full the first time (Import-PraProof, which also checks the backup in full); the answer is kept in the run context with the stamps
        (length and last write time) of the State file and its .sha256 file, and used for every later write until one of them changes. The caller checks the backup
        for the object with Assert-PraReceipt.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, [Parameter(Mandatory)][string]$ProofPath, [Parameter(Mandatory)]$Source, [Parameter(Mandatory)][string]$Operation, [Parameter(Mandatory)][string]$ObjectGuid)
    $stamp = (Get-PraFileStamp -Path $ProofPath) + '|' + (Get-PraFileStamp -Path ($ProofPath + '.sha256'))
    $check = if ($Context.ContainsKey('_PraProofCheck')) { $Context['_PraProofCheck'] } else { $null }
    if ($null -eq $check -or -not (Test-PraOrdinalIgnoreCaseEqual $check.Path $ProofPath) -or -not [object]::ReferenceEquals($check.Source, $Source) -or
        -not (Test-PraOrdinalIgnoreCaseEqual $check.Operation $Operation) -or -not (Test-PraOrdinalEqual $check.Stamp $stamp)) {
        $proof = Import-PraProof $Context $ProofPath $Source $Operation
        $check = [pscustomobject]@{ Path = $ProofPath; Source = $Source; Operation = $Operation; Stamp = $stamp; Index = $proof.VerifiedIndex }
        $Context['_PraProofCheck'] = $check
    }
    if ($null -eq (Find-PraRecord $check.Index $ObjectGuid)) { throw 'Cloud write refused: the object is not in a verified AD phase.' }
}

function Assert-PraFollowupState {
    <#
    .SYNOPSIS
        Before the final restore (Finalize or inline): the object is still exactly as the AD proof left it.
        uSNChanged is local to one domain controller: the DC of the proof must be used.
    #>
    [CmdletBinding()]
    param([hashtable]$Context, $Plan, $Proof)
    if (-not (Test-PraOrdinalIgnoreCaseEqual $Context.Server $Proof.Receipt.Data.Server)) { throw "Finalize: use the domain controller of the proof '$($Proof.Receipt.Data.Server)' (uSNChanged cannot be compared between DCs); set DomainController in the configuration." }
    $planGuid = [string]$Plan.Record.ObjectGuid
    $verifiedIndex = Get-PraRecordIndex $Proof.Data.Records
    $capturedIndex = Get-PraRecordIndex $Proof.Receipt.Data.Records
    $verifiedRecord = Find-PraRecord $verifiedIndex $planGuid
    $previous = Find-PraRecord $capturedIndex $planGuid
    if ($null -eq $verifiedRecord -or $null -eq $previous -or $verifiedIndex.Duplicates.Contains($planGuid) -or $capturedIndex.Duplicates.Contains($planGuid)) { throw 'Finalize: object not in the AD proof.' }
    if ($previous.Licensing.Enabled) {
        # The group is read again each time (its name and GUID), without its members; whether the object is in it comes from the memberOf attribute of the object, read
        # now on the domain controller of the proof (the plan does not carry it).
        $group = Get-PraGroup $Context ([string]$previous.Licensing.GroupGuid) -WithoutMembers
        $memberOf = Get-PraValue (Get-PraUser $Context $planGuid) 'memberOf' @()
        if (-not (Test-PraOrdinalIgnoreCaseEqual $group.DistinguishedName $previous.Licensing.GroupDN) -or
            (-not (Test-PraOrdinalIgnoreCaseEqual (Test-PraOrdinalIn -IgnoreCase ([string]$group.DistinguishedName) @($memberOf)) ($previous.Licensing.DesiredMember)))) { throw 'Finalize: licence group membership differs from the AD proof.' }
    }
    # Already finished (replay): only the complete original state is accepted, it needs no write.
    $original = $Plan.Row.BackupRec
    $complete = $true
    foreach ($name in $Plan.Kinds.Keys) {
        $sourceState = Get-PraValue $original.Attributes $name $null
        if ($null -eq $sourceState -or -not (Test-PraStateEqual $Plan.Record.Attributes[$name] $sourceState)) {
            # A cloud X500 kept on purpose is not a difference from the original list.
            if ($null -ne $sourceState -and (Test-PraOrdinalEqual $name 'proxyAddresses')) {
                $kept = Get-PraX500Difference $Plan.Record.Attributes[$name] $sourceState
                if ($kept.OtherEqual -and -not $kept.Removed.Count) { continue }
            }
            $complete = $false
        }
    }
    if ($complete -and (-not $Plan.Record.Licensing.Enabled -or (Test-PraOrdinalIgnoreCaseEqual ($Plan.Record.Licensing.WasMember) ($Plan.Record.Licensing.DesiredMember)))) { return }
    # The version (uSNChanged) proves that nothing touched the object since the AD proof. One legitimate writer exists: Entra Connect (Exchange hybrid
    # writeback) adds the X500 address of the cloud mailbox to proxyAddresses and sets msDS-ExternalDirectoryObjectId while the object is a remote
    # mailbox. That alone moves the version. It is accepted ONLY when the DN is the same, the X500 entries of proxyAddresses are the only difference
    # from the planned list of the proof (every other address identical), and every other managed attribute (and the licence group, above) is
    # as the proof left it; at least one X500 entry must have been added or removed. Any other change still refuses the restore. Limit: an attribute
    # that the tool does not manage cannot be told apart from msDS-ExternalDirectoryObjectId by the version alone, so in that one situation it is not
    # detected (the managed attributes, the licence group, the DN and the non-X500 addresses are).
    $versionKept = (Test-PraOrdinalEqual (Get-PraUsn $Plan.User) $verifiedRecord.VerifiedUsnChanged)
    $sameDn = (Test-PraOrdinalEqual $Plan.User.DistinguishedName $previous.DistinguishedName)
    $writeback = $false
    if (-not $versionKept -and $sameDn) {
        $plannedProxies = Get-PraValue $previous.PlannedAttributes 'proxyAddresses' $null
        if ($null -ne $plannedProxies) {
            $x500 = Get-PraX500Difference $Plan.Record.Attributes['proxyAddresses'] $plannedProxies
            $writeback = ($x500.OtherEqual -and ($x500.Added.Count + $x500.Removed.Count) -gt 0)
        }
    }
    if ((-not $versionKept -and -not $writeback) -or -not $sameDn) {
        throw 'Finalize: the AD proof is out of date (version or DN changed). Nothing is overwritten: run the AD phase and the cloud check again.'
    }
    foreach ($name in $Plan.Kinds.Keys) {
        $expected = Get-PraValue $previous.PlannedAttributes $name $null
        if ($writeback -and (Test-PraOrdinalEqual $name 'proxyAddresses')) { continue }
        if ($null -eq $expected -or -not (Test-PraStateEqual $Plan.Record.Attributes[$name] $expected)) { throw "Finalize: $name differs from the AD proof." }
    }
    if ($writeback) {
        $Plan.Row.Detail += ' | Entra Connect writeback since the AD proof accepted (X500 address of the cloud mailbox)'
        Write-PraLog -Context $Context -Message ("FINALIZE | {0} | the version changed after the AD proof by an Entra Connect writeback (X500 entries of proxyAddresses only): accepted, the X500 list is recomputed" -f $Plan.Record.SamAccountName) -Level Detail
    }
}
#endregion

#region 7b. Active Directory replication ----
function Invoke-PraAdReplication {
    <#
    .SYNOPSIS
        Optional (Directory.ForceReplication, -ForceAdReplication, OFF by default): before the Entra Connect synchronisation, pushes each object changed in this
        run from the domain controller that was written to the other writable domain controllers (Sync-ADObject), then reads the changed attributes back on each
        of them. Nothing is silent: an unreachable or not converged domain controller, or an access denied, is a warning that names it.
    .DESCRIPTION
        Apply only (a Preview never replicates). The synchronisation always runs afterwards; when replication was not confirmed everywhere, the Next steps say that the
        synchronisation may not see the change and how to run it again later. Directory.ReplicationTargets restricts the destinations (for example the
        domain controllers the Entra Connect connector reads). Bounded: Directory.ReplicationVerifyAttempts reads, Directory.ReplicationVerifyDelaySeconds apart.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
    param([hashtable]$Context, [AllowEmptyCollection()][object[]]$Plans)
    $settings = Get-PraValue $Context.Config 'Directory' @{}
    if (-not [bool](Get-PraValue $settings 'ForceReplication' $false)) { return }
    if (-not $Context.AllowMutation -or (-not (Test-PraOrdinalIgnoreCaseEqual $Context.Mode 'Apply')) -or $WhatIfPreference) { return }
    $changed = @($Plans | Where-Object { (Get-PraValue $_.Row 'ADApplied' $null) -eq $true })
    if (-not $changed.Count) { Write-PraItem -Context $Context -Status Skip -Icon Directory -Text 'No Active Directory change in this run: nothing to replicate.'; return }
    $source = [string]$Context.Server
    $attempts = [int](Get-PraValue $settings 'ReplicationVerifyAttempts' 6); $delay = [int](Get-PraValue $settings 'ReplicationVerifyDelaySeconds' 10)
    $unconfirmed = New-Object 'Collections.Generic.List[string]'
    $Context.CurrentOperation = 'Replicate-ADObject'; $Context.CurrentIdentity = ''
    $targets = @(@(Get-PraList $settings 'ReplicationTargets') | Where-Object { $_ } | Get-PraOrdinalUnique -IgnoreCase | Where-Object { -not (Test-PraOrdinalIgnoreCaseEqual $_ $source) })
    if (-not $targets.Count) {
        try {
            $controllers = @(Invoke-PraRead $Context 'Get-ADDomainController/All' $source { ActiveDirectory\Get-ADDomainController -Filter * -Server $source -ErrorAction Stop })
            $targets = @($controllers | Where-Object { -not [bool](Get-PraValue $_ 'IsReadOnly' $false) } | ForEach-Object { [string](Get-PraValue $_ 'HostName' '') } |
                    Where-Object { $_ -and -not (Test-PraOrdinalIgnoreCaseEqual $_ $source) } | Get-PraOrdinalUnique -IgnoreCase)
        }
        catch {
            Write-PraLog -Context $Context -Message ("Active Directory replication: the list of domain controllers cannot be read from {0} ({1}). The Entra Connect synchronisation may not see the change." -f $source, $_.Exception.Message) -Level Warning
            $Context['ReplicationUnconfirmed'] = @($source); return
        }
    }
    if (-not $targets.Count) {
        $restricted = @(Get-PraList $settings 'ReplicationTargets').Count -gt 0
        Write-PraItem -Context $Context -Status Info -Icon Directory -Text $(if ($restricted) { 'Directory.ReplicationTargets leaves no destination (it only names {0}): nothing to replicate.' -f $source } else { '{0} is the only writable domain controller: nothing to replicate.' -f $source })
        return
    }
    Write-PraItem -Context $Context -Status Info -Icon Directory -Text ("Replicating {0} changed object(s) from {1} to {2} domain controller(s): {3}" -f $changed.Count, $source, $targets.Count, ($targets -join ', '))
    # The licence group change (member added or removed) lives on the GROUP object: it is pushed and read back like the users.
    $groupPlans = @($changed | Where-Object { Test-PraOrdinalIn ([string](Get-PraValue $_.Row 'GroupAction' '')) @('Added', 'Removed') })
    $groupDns = @($groupPlans | ForEach-Object { [string]$_.Record.Licensing.GroupDN } | Get-PraOrdinalUnique -IgnoreCase)
    $destinationNumber = 0
    foreach ($destination in $targets) {
        $destinationNumber++
        $failed = New-Object 'Collections.Generic.List[string]'
        if (-not $PSCmdlet.ShouldProcess($destination, 'Replicate the changed objects (Sync-ADObject)')) { $unconfirmed.Add($destination); continue }
        if (-not (& $Context.Approval $destination 'Sync-ADObject')) { Write-PraLog -Context $Context -Message ("Replication to {0} was not approved: the synchronisation may not see the change there." -f $destination) -Level Warning; $unconfirmed.Add($destination); continue }
        foreach ($plan in $changed) {
            $Context.CurrentOperation = 'Sync-ADObject'; $Context.CurrentIdentity = [string]$plan.Record.ObjectGuid
            try {
                Write-PraLog -Context $Context -Message ("AD REPLICATE | {0} -> {1} | {2}" -f $source, $destination, $plan.Record.ObjectGuid) -Level Detail
                ActiveDirectory\Sync-ADObject -Object ([string]$plan.Record.DistinguishedName) -Source $source -Destination $destination -ErrorAction Stop | Out-Null
            }
            catch {
                $failed.Add([string]$plan.Record.ObjectGuid)
                $reason = $_.Exception.Message
                if ($_.Exception -is [UnauthorizedAccessException] -or $reason -match '(?i)denied|insufficient access|not authori') {
                    $reason = "access denied: the account needs the right to replicate a single object between domain controllers (the extended right Replication Synchronization on the domain naming context, normally held by Domain Admins). $reason"
                }
                Write-PraLog -Context $Context -Message ("Replication to {0} failed for {1}: {2}" -f $destination, $(if ($plan.Row.UserPrincipalName) { $plan.Row.UserPrincipalName } else { $plan.Row.SamAccountName }), $reason) -Level Warning
            }
        }
        foreach ($groupDn in $groupDns) {
            $Context.CurrentOperation = 'Sync-ADObject'; $Context.CurrentIdentity = ''
            try {
                Write-PraLog -Context $Context -Message ("AD REPLICATE | {0} -> {1} | licence group {2}" -f $source, $destination, $groupDn) -Level Detail
                ActiveDirectory\Sync-ADObject -Object $groupDn -Source $source -Destination $destination -ErrorAction Stop | Out-Null
            }
            catch {
                foreach ($member in @($groupPlans | Where-Object { Test-PraOrdinalIgnoreCaseEqual ([string]$_.Record.Licensing.GroupDN) $groupDn })) { if (-not $failed.Contains([string]$member.Record.ObjectGuid)) { $failed.Add([string]$member.Record.ObjectGuid) } }
                Write-PraLog -Context $Context -Message ("Replication of the licence group to {0} failed: {1}" -f $destination, $_.Exception.Message) -Level Warning
            }
        }
        # Read the changed attributes back on the destination.
        $pending = @($changed | Where-Object { -not $failed.Contains([string]$_.Record.ObjectGuid) })
        for ($attempt = 1; $attempt -le $attempts -and $pending.Count; $attempt++) {
            $stillPending = New-Object 'Collections.Generic.List[object]'
            # The members of a licence group are read once for each attempt on the destination, not once for each object.
            $destinationGroups = New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
            foreach ($plan in $pending) {
                $Context.CurrentOperation = 'Verify-ADReplication'; $Context.CurrentIdentity = [string]$plan.Record.ObjectGuid
                $match = $false
                try {
                    $names = @($plan.Kinds.Keys)
                    $user = @(ActiveDirectory\Get-ADUser -Identity ([guid]$plan.Record.ObjectGuid) -Properties $names -Server $destination -ErrorAction Stop)
                    if ($user.Count -eq 1) {
                        $actual = Get-PraAttributeState $user[0] $plan.Kinds
                        $match = $true
                        foreach ($name in $names) { if (-not (Test-PraStateEqual $plan.Desired[$name] $actual[$name])) { $match = $false; break } }
                        if ($match -and (Test-PraOrdinalIn ([string](Get-PraValue $plan.Row 'GroupAction' '')) @('Added', 'Removed'))) {
                            $groupKey = [string]$plan.Record.Licensing.GroupGuid
                            $destinationSet = $null
                            if (-not $destinationGroups.TryGetValue($groupKey, [ref]$destinationSet)) {
                                $group = @(ActiveDirectory\Get-ADGroup -Identity ([guid]$groupKey) -Properties member -Server $destination -ErrorAction Stop)
                                $destinationSet = $null
                                if ($group.Count -eq 1) {
                                    $destinationSet = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
                                    foreach ($member in @($group[0].member)) { [void]$destinationSet.Add([string]$member) }
                                }
                                $destinationGroups[$groupKey] = $destinationSet
                            }
                            $isMember = ($null -ne $destinationSet) -and $destinationSet.Contains([string]$plan.Record.DistinguishedName)
                            $match = ($isMember -eq [bool]$plan.Record.Licensing.DesiredMember)
                        }
                    }
                }
                catch { Write-PraLog -Context $Context -Message ("AD REPLICATION READ | {0} | {1} | {2}" -f $destination, $plan.Record.ObjectGuid, $_.Exception.Message) -Level Detail }
                if (-not $match) { $stillPending.Add($plan) }
            }
            $pending = [object[]]$stillPending.ToArray()
            $Context.CurrentIdentity = ''
            Write-PraProgress -Context $Context -Text ("Active Directory replication to {0} ({1} / {2} object(s) confirmed)" -f $destination, ($changed.Count - $failed.Count - $pending.Count), $changed.Count) -Current ($destinationNumber - 1) -Total $targets.Count -Attempt $attempt -MaxAttempts $attempts -NextInSeconds $(if ($pending.Count -and $attempt -lt $attempts) { $delay } else { 0 })
            if ($pending.Count -and $attempt -lt $attempts) { Start-Sleep -Seconds $delay }
        }
        foreach ($plan in $pending) { $failed.Add([string]$plan.Record.ObjectGuid) }
        foreach ($plan in $changed) {
            $Context.CurrentOperation = 'Verify-ADReplication'; $Context.CurrentIdentity = [string]$plan.Record.ObjectGuid
            if ($failed.Contains([string]$plan.Record.ObjectGuid)) {
                Write-PraItem -Context $Context -Status Warn -Icon Directory -Text ("Not confirmed on {0}: the Entra Connect synchronisation may not see the change." -f $destination)
            }
            else { Write-PraItem -Context $Context -Status Ok -Icon Directory -Text ("Replicated to {0} and read back" -f $destination) }
        }
        $Context.CurrentIdentity = ''
        if ($failed.Count) { $unconfirmed.Add($destination) }
    }
    $Context['ReplicationUnconfirmed'] = $unconfirmed.ToArray()
    if ($unconfirmed.Count) {
        Write-PraLog -Context $Context -Message ("Active Directory replication was NOT confirmed on: {0}. The synchronisation runs anyway but may not see the change." -f ($unconfirmed -join ', ')) -Level Warning
    }
    else { Write-PraItem -Context $Context -Status Ok -Icon Directory -Text ("Every changed object is on {0} domain controller(s) before the synchronisation." -f $targets.Count) }
}
#endregion

#region 8. Entra Connect -----------------------------------------------------------------------

# Runs one synchronisation cycle and waits for its end. Self-contained: also sent to a remote server.
$script:PraSyncCycle = {
    param([string]$PolicyType, [int]$TimeoutMinutes, [scriptblock]$OnPoll, [scriptblock]$OnStarted)
    $ErrorActionPreference = 'Stop'
    # ADSync is a Windows PowerShell (.NET Framework) module: PowerShell 7 loads it through the Windows PowerShell
    # compatibility session. On EntraConnect.Server this block runs in the Windows PowerShell 5.1 endpoint, which has no such switch.
    $import = @{ Name = 'ADSync'; ErrorAction = 'Stop' }
    if ([string]::Equals([string]$PSVersionTable.PSEdition, 'Core', [StringComparison]::Ordinal)) { $import.UseWindowsPowerShell = $true }
    Import-Module @import
    $deadline = [DateTime]::UtcNow.AddMinutes($TimeoutMinutes)
    $clock = [Diagnostics.Stopwatch]::StartNew()
    $polls = 0; $maxPolls = [int][Math]::Ceiling($TimeoutMinutes * 60 / 5.0)
    while ((Get-ADSyncScheduler -ErrorAction Stop).SyncCycleInProgress) {
        if ([DateTime]::UtcNow -gt $deadline) { throw 'Timeout: a synchronisation cycle was already running.' }
        $polls++
        if ($null -ne $OnPoll) { $null = & $OnPoll 'A synchronisation cycle is already running: waiting for it to end' $polls $maxPolls ([int]$clock.Elapsed.TotalSeconds) }
        Start-Sleep -Seconds 5
    }
    $result = Start-ADSyncSyncCycle -PolicyType $PolicyType -ErrorAction Stop
    if (-not [string]::Equals([string]$result.Result, 'Success', [StringComparison]::OrdinalIgnoreCase)) { throw "Entra Connect refused the cycle: $($result.Result)" }
    # Once the cycle has started, the caller is told by the callback, or (in a remote job, which has none) by a marker object before the final answer.
    if ($null -ne $OnStarted) { $null = & $OnStarted } else { [pscustomobject]@{ Started = $true } }
    Start-Sleep -Seconds 10
    $polls = 0
    while ((Get-ADSyncScheduler -ErrorAction Stop).SyncCycleInProgress) {
        if ([DateTime]::UtcNow -gt $deadline) { throw 'Timeout: the synchronisation cycle did not end in time; the cloud part is not started.' }
        $polls++
        if ($null -ne $OnPoll) { $null = & $OnPoll 'Entra Connect synchronisation cycle in progress' $polls $maxPolls ([int]$clock.Elapsed.TotalSeconds) }
        Start-Sleep -Seconds 5
    }
    [pscustomobject]@{ Result = [string]$result.Result; Seconds = [int]$clock.Elapsed.TotalSeconds; Computer = $env:COMPUTERNAME }
}

# Read-only check of the Entra Connect synchronisation, run on EntraConnect.Server (or here): it proves that this ACCOUNT can use the ADSync module there.
# Test-WSMan cannot prove it: it does not authenticate. Self-contained, like $script:PraSyncCycle (it also runs in the Windows PowerShell 5.1 endpoint).
$script:PraSyncProbe = {
    $ErrorActionPreference = 'Stop'
    $import = @{ Name = 'ADSync'; ErrorAction = 'Stop' }
    if ([string]::Equals([string]$PSVersionTable.PSEdition, 'Core', [StringComparison]::Ordinal)) { $import.UseWindowsPowerShell = $true }
    Import-Module @import
    $scheduler = Get-ADSyncScheduler -ErrorAction Stop
    [pscustomobject]@{ Computer = $env:COMPUTERNAME; CycleEnabled = [bool]$scheduler.SyncCycleEnabled }
}

function New-PraSyncResult {
    <# One answer of the Entra Connect check: Ok, Kind (Ok, Denied, Unreachable, NoModule, Timeout or Failed), Server, Reason (plain words, with what to do) and Technical (the raw message). #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'In-memory constructor, no change to any target or file.')]
    [CmdletBinding()]
    param([bool]$Ok, [string]$Kind, [string]$Server = '', [string]$Reason = '', [string]$Technical = '')
    [pscustomobject]@{ Ok = $Ok; Kind = $Kind; Server = $Server; Reason = $Reason; Technical = $Technical }
}

function Get-PraSyncFailure {
    <#
    .SYNOPSIS
        Plain words for a failed Entra Connect check or cycle: Kind (Denied, Unreachable, NoModule, Suspended, Timeout or Failed), Reason (what happened and what to do)
        and Technical (the raw message, for the log: the Reason of a Failed answer only carries its first line). The account that is refused is the usual cause, so it is tested first.
    .PARAMETER Stage
        Check (the read-only check before the run) or Cycle (the sync cycle itself): it decides the words of a Failed answer.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Failure, [string]$Server = '', [ValidateSet('Check', 'Cycle')][string]$Stage = 'Check')
    $exception = if ($Failure -is [Management.Automation.ErrorRecord]) { $Failure.Exception } else { [Exception]$Failure }
    $technical = ([string]$exception.Message -replace '\s+', ' ').Trim()
    # The first line of the message is what the operator reads: without the exception type and without the call stack.
    $firstLine = ([string]$exception.Message -split '\r?\n' | Where-Object { $_.Trim() } | Select-Object -First 1)
    $firstLine = ([regex]::Replace([string]$firstLine, '^\s*(?:[\w.]+Exception:\s*)', '') -replace '\s+at\s+[\w.]+\(.*$', '').Trim()
    $firstLine = $firstLine.TrimEnd('.')
    if ($firstLine.Length -gt 200) { $firstLine = $firstLine.Substring(0, 197) + '...' }
    $errorId = if ($Failure -is [Management.Automation.ErrorRecord]) { [string]$Failure.FullyQualifiedErrorId } else { '' }
    $where = if ($Server) { $Server } else { 'this server' }
    if (([int](Get-PraValue $exception 'ErrorCode' 0) -eq 5) -or $technical -match '(?i)access is denied|access denied|acc[eè]s refus|unauthorized|not authorized|logon failure|authentication|permission') {
        $reason = if ($Server) { 'this account has no right on {0}: it must be allowed to open a remote session there (member of Remote Management Users or Administrators) and to use Entra Connect (member of ADSyncOperators)' -f $Server }
            else { 'this account has no right to use Entra Connect on this server: it must be a member of ADSyncOperators (or Administrators)' }
        return New-PraSyncResult -Ok $false -Kind 'Denied' -Server $Server -Reason $reason -Technical $technical
    }
    if ($technical -match '(?i)^Timeout:') {
        return New-PraSyncResult -Ok $false -Kind 'Timeout' -Server $Server -Reason ('the synchronisation cycle did not finish in time on {0} (it may still be running)' -f $where) -Technical $technical
    }
    # The error id of a missing module does not depend on the language of Windows; the message words are the fallback.
    if ($errorId -match 'ModuleNotFound' -or ($technical -match '(?i)ADSync' -and $technical -match '(?i)not loaded|no valid module|could not be found|not recognized|cannot find|not found|FileNotFound')) {
        $reason = if ($Server) { '{0} answered but the ADSync module is not installed there: it is not the Entra Connect server (check EntraConnect.Server)' -f $Server } else { 'the ADSync module is not on this server' }
        return New-PraSyncResult -Ok $false -Kind 'NoModule' -Server $Server -Reason $reason -Technical $technical
    }
    if ($Server -and ($exception.GetType().Name.Contains('PSRemotingTransportException') -or $technical -match '(?i)cannot connect|could not connect|cannot be resolved|cannot find the computer|no such host|network path|network name|timed out|did not respond|unreachable|WinRM|WS-Management|connection (was )?(refused|closed)|actively refused|server is unavailable')) {
        return New-PraSyncResult -Ok $false -Kind 'Unreachable' -Server $Server -Reason ('{0} does not answer to PowerShell remoting (WinRM, port 5985): check the server name in EntraConnect.Server, the network and the firewall' -f $Server) -Technical $technical
    }
    if ($technical -match '(?i)scheduler is already suspended') {
        $reason = 'the synchronisation scheduler is suspended on {0}: run Set-ADSyncScheduler -SchedulerSuspended $false on that server, then run the sync' -f $where
        return New-PraSyncResult -Ok $false -Kind 'Suspended' -Server $Server -Reason $reason -Technical $technical
    }
    $reason = if ((Test-PraOrdinalEqual $Stage 'Cycle')) { 'the synchronisation cycle could not start on {0}: {1}' -f $where, $firstLine }
        else { 'Entra Connect could not be checked on {0}: {1}' -f $where, $firstLine }
    New-PraSyncResult -Ok $false -Kind 'Failed' -Server $Server -Reason $reason -Technical $technical
}

function Resolve-PraSyncProbe {
    <# Reads the answer of a check started by Start-PraSyncProbe (the job is removed). -TimedOut: the time is up and the job has not ended. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][object]$Handle, [switch]$TimedOut)
    $server = [string]$Handle.Server
    try {
        if ($TimedOut -and -not $Handle.IsCompleted) {
            Stop-Job -Job $Handle.Job -ErrorAction SilentlyContinue
            $seconds = [int]$Handle.TimeoutSeconds
            return New-PraSyncResult -Ok $false -Kind 'Unreachable' -Server $server -Technical ('no answer within {0} seconds' -f $seconds) `
                -Reason ('{0} does not answer to PowerShell remoting (WinRM, port 5985) within {1} seconds: check the server name in EntraConnect.Server, the network and the firewall' -f $server, $seconds)
        }
        $answer = Receive-Job -Job $Handle.Job -ErrorAction Stop
        if ($null -eq $answer) { return New-PraSyncResult -Ok $false -Kind 'Failed' -Server $server -Reason ('{0} answered nothing to the Entra Connect check' -f $server) -Technical 'empty answer' }
        New-PraSyncResult -Ok $true -Kind 'Ok' -Server $server -Reason ('{0} accepts this account and Entra Connect answers' -f $server)
    }
    catch { Get-PraSyncFailure $_ $server }
    finally { Remove-Job -Job $Handle.Job -Force -ErrorAction SilentlyContinue }
}

function Start-PraSyncProbe {
    <#
    .SYNOPSIS
        Starts the Entra Connect check on EntraConnect.Server as a remote job and returns at once (the window polls it). The handle has IsCompleted and
        GetResult($timedOut); the result is the one of Test-PraSyncServer. The session has a bounded open and operation time.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Starts a read-only remote check (Get-ADSyncScheduler); nothing is changed.')]
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Server, [ValidateRange(5, 600)][int]$TimeoutSeconds = 30)
    $option = New-PSSessionOption -OpenTimeout ($TimeoutSeconds * 1000) -OperationTimeout ($TimeoutSeconds * 1000)
    $job = Invoke-Command -ComputerName $Server -ScriptBlock $script:PraSyncProbe -SessionOption $option -AsJob -ErrorAction Stop
    $handle = [pscustomobject]@{ Server = $Server; TimeoutSeconds = $TimeoutSeconds; Job = $job }
    Add-Member -InputObject $handle -MemberType ScriptProperty -Name IsCompleted -Value { -not (Test-PraOrdinalIn ([string]$this.Job.State) @('NotStarted', 'Running', 'Suspended', 'Stopping', 'Disconnected')) }
    Add-Member -InputObject $handle -MemberType ScriptMethod -Name GetResult -Value { param([bool]$TimedOut) Resolve-PraSyncProbe -Handle $this -TimedOut:$TimedOut }
    return $handle
}

function Test-PraSyncServer {
    <#
    .SYNOPSIS
        Proves that the Entra Connect synchronisation is possible FOR THIS ACCOUNT: an authenticated, read-only call to the ADSync module of
        EntraConnect.Server (PowerShell remoting, bounded time), or of this server when no server is given. Starts nothing, changes nothing.
    .OUTPUTS
        Ok, Kind (Ok, Denied, Unreachable, NoModule, Timeout or Failed), Server, Reason (plain words) and Technical (the raw message).
    #>
    [CmdletBinding()]
    param([string]$Server = '', [ValidateRange(5, 600)][int]$TimeoutSeconds = 30)
    if ($Server) {
        try { $handle = Start-PraSyncProbe -Server $Server -TimeoutSeconds $TimeoutSeconds }
        catch { return (Get-PraSyncFailure $_ $Server) }
        $null = Wait-Job -Job $handle.Job -Timeout $TimeoutSeconds
        return $handle.GetResult(-not $handle.IsCompleted)
    }
    if (-not @(Get-Module -ListAvailable -SkipEditionCheck ADSync).Count) {
        return New-PraSyncResult -Ok $false -Kind 'NoModule' -Reason 'the ADSync module is not on this server (run the AD part on the Entra Connect server, or set EntraConnect.Server)' -Technical 'ADSync module not found'
    }
    try { $null = & $script:PraSyncProbe }
    catch { return (Get-PraSyncFailure $_ '') }
    New-PraSyncResult -Ok $true -Kind 'Ok' -Reason 'the ADSync module answers on this server'
}

function Invoke-PraSync {
    <#
    .SYNOPSIS
        After a verified AD batch (Apply): runs one Entra Connect cycle (EntraConnect.PolicyType) and
        waits for its end, on this server (ADSync module) or on EntraConnect.Server (PowerShell remoting).
    .DESCRIPTION
        EntraConnect.Sync = $false: nothing is run; a warning reminds the operator to synchronise
        before the cloud part. The sync is refused if the batch is not proven in this run.
        A cycle that fails after the AD changes were verified is NOT an error of the run: the AD part is done. The failure is recorded in
        $Context.SyncFailure, the objects become Pending (exit code 2) and the entry script says what to do (run the sync, then go on).
    .PARAMETER Resume
        Continues a batch whose AD changes were made and verified by an earlier run: the AD proof loaded in this run ($Context.Proof, $Context.Source) replaces the
        receipt of an AD write of this run.
    #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Low')]
    param([hashtable]$Context, [switch]$Resume)
    if (-not $Context.AllowMutation -or (-not (Test-PraOrdinalIgnoreCaseEqual $Context.Mode 'Apply')) -or (-not (Test-PraOrdinalIn $Context.Action @('Convert','Recover','Finalize') -IgnoreCase)) -or $WhatIfPreference) { return }
    $settings = $Context.Config.EntraConnect
    if (-not $settings.Sync) {
        Write-PraItem -Context $Context -Status Warn -Text 'EntraConnect.Sync = $false: run a delta synchronisation on the Entra Connect server now (Start-ADSyncSyncCycle -PolicyType Delta) or wait for the scheduled one.'
        # The synchronisation is left to the operator: the Next steps say so, before the hand-over of the package.
        if (@($Context.Rows | Where-Object { (Get-PraValue $_ 'ADApplied' $null) -eq $true }).Count) { $Context['SyncNotRun'] = [pscustomobject]@{ Server = $(if ($settings.Server) { [string]$settings.Server } else { [string]$env:COMPUTERNAME }) } }
        return
    }
    if (-not $PSCmdlet.ShouldProcess($(if ($settings.Server) { $settings.Server } else { $env:COMPUTERNAME }), 'Start an Entra Connect synchronisation cycle')) { return }
    if (-not @($Context.Rows | Where-Object { (Get-PraValue $_ 'ADApplied' $null) -eq $true }).Count) {
        Write-PraItem -Context $Context -Status Skip -Text 'No AD change in this run: no synchronisation needed.'
        return
    }
    if (-not $Resume) {
        $receipt = Get-PraValue $Context 'LastVerifiedReceipt' $null
        if ($null -eq $receipt -or -not (Test-PraOrdinalEqual $receipt.Data.RunId $Context.RunId)) { throw 'Synchronisation refused: no verified AD batch in this run.' }
    }
    if ([bool](Get-PraValue $Context 'OperationFailed' $false) -or $Context.Issues.Count -gt 0 -or @($Context.Rows | Where-Object FinalStatus -eq 'Error').Count -gt 0) { throw 'Synchronisation refused after an error in this run.' }
    if ($Resume) {
        $loadedProof = Get-PraValue $Context 'Proof' $null
        $source = Get-PraValue $Context 'Source' $null
        if ($null -eq $loadedProof -or $null -eq $source) { throw 'Synchronisation refused: the AD proof of the batch is not loaded.' }
        $null = Import-PraProof $Context $loadedProof.Path $source ([string]$loadedProof.Data.Operation)
    }
    else {
        $source = if (Test-PraOrdinalEqual $receipt.Data.Operation 'Convert') { $receipt } else { Get-PraValue $Context 'Source' $null }
        if ($null -eq $source) { throw 'Synchronisation refused: the Convert source of the batch is unknown.' }
        $null = Import-PraProof $Context $receipt.StatePath $source $receipt.Data.Operation
    }
    if (-not $Context.JournalPath -or -not (Test-Path -LiteralPath $Context.JournalPath -PathType Leaf)) { throw 'Synchronisation refused: the batch journal is missing.' }
    $target = if ($settings.Server) { $settings.Server } else { $env:COMPUTERNAME }
    $Context.CurrentOperation = 'Start-ADSyncSyncCycle'; $Context.CurrentIdentity = $target
    if (-not (& $Context.Approval $target 'Start-ADSyncSyncCycle')) { throw 'Synchronisation refused.' }
    Write-PraJournal $Context '*' 'ADSync' 'Started' $target
    Write-PraProgress -Context $Context -Text ('Starting the Entra Connect {0} cycle on {1}' -f $settings.PolicyType, $target) -Current 0 -Total ([int]$settings.TimeoutMinutes * 60)
    $timeoutSeconds = [int]$settings.TimeoutMinutes * 60
    $started = @{ Shown = $false }
    $announce = {
        if ($started.Shown) { return }
        $started.Shown = $true
        Write-PraItem -Context $Context -Status Info -Icon Sync -Text ("{0} cycle started on {1}, waiting for its end (max {2} min)..." -f $settings.PolicyType, $target, $settings.TimeoutMinutes)
    }.GetNewClosure()
    try {
        if ($settings.Server) {
            # The cycle runs on the Entra Connect server as a job: this side reports a wait (attempt, next check) every 5 s until it ends.
            $job = Invoke-Command -ComputerName $settings.Server -ScriptBlock $script:PraSyncCycle -ArgumentList $settings.PolicyType, $settings.TimeoutMinutes -AsJob -ErrorAction Stop
            try {
                $clock = [Diagnostics.Stopwatch]::StartNew(); $poll = 0
                while ($null -eq (Wait-Job -Job $job -Timeout 5)) {
                    $poll++
                    try { if (@(Receive-Job -Job $job -Keep -ErrorAction SilentlyContinue | Where-Object { $_.PSObject.Properties['Started'] }).Count) { & $announce } } catch { $null = $_ }
                    Write-PraProgress -Context $Context -Text ('Entra Connect synchronisation cycle in progress on {0}' -f $target) -Current ([int]$clock.Elapsed.TotalSeconds) -Total $timeoutSeconds -Attempt $poll -MaxAttempts ([int][Math]::Ceiling($timeoutSeconds / 5.0)) -NextInSeconds 5
                }
                $answer = @(Receive-Job -Job $job -ErrorAction Stop)
            }
            finally { Remove-Job -Job $job -Force -ErrorAction SilentlyContinue }
        }
        else {
            $report = { param($Text, $Attempt, $MaxAttempts, $Elapsed) Write-PraProgress -Context $Context -Text $Text -Current $Elapsed -Total $timeoutSeconds -Attempt $Attempt -MaxAttempts $MaxAttempts -NextInSeconds 5 }.GetNewClosure()
            $answer = @(& $script:PraSyncCycle $settings.PolicyType $settings.TimeoutMinutes $report $announce)
        }
        $result = @($answer | Where-Object { $null -ne $_ -and $null -ne $_.PSObject.Properties['Result'] } | Select-Object -Last 1)[0]
        if ($null -eq $result) { throw 'Entra Connect gave no answer for the synchronisation cycle.' }
        & $announce
    }
    catch {
        # The AD changes are made and verified: the run does not fail here. The objects wait for the synchronisation (Pending, exit code 2) and the
        # entry script writes the next steps; the transfer package is still produced.
        $failure = Get-PraSyncFailure $_ ([string]$settings.Server) -Stage Cycle
        Write-PraLog -Context $Context -Message ('Entra Connect sync cycle, technical message: {0}' -f $failure.Technical) -Level Detail
        try { Write-PraJournal $Context '*' 'ADSync' 'Failed' $failure.Technical } catch { Write-PraLog -Context $Context -Message ('The journal cannot be written: {0}' -f $_.Exception.Message) -Level Detail }
        $Context['SyncFailure'] = [pscustomobject]@{ Server = $target; Kind = $failure.Kind; Reason = $failure.Reason; Technical = $failure.Technical }
        foreach ($row in $Context.Rows) {
            if ((Get-PraValue $row 'ADApplied' $null) -eq $true -and (Test-PraOrdinalIn ([string]$row.FinalStatus) @('Success', 'Pending'))) {
                $row.FinalStatus = 'Pending'; $row.Detail = ([string]$row.Detail + ' | AD changed and verified; the Entra Connect sync has to be run').Trim(' ', '|')
            }
        }
        Write-PraItem -Context $Context -Status Warn -Icon Sync -Text ('The Entra Connect sync did not run: {0}. The AD changes are already made and verified; the sync is the next step.' -f $failure.Reason) -Detail $failure.Technical
        return
    }
    Write-PraJournal $Context '*' 'ADSync' 'Completed' $target
    Write-PraProgress -Context $Context -Text ('Entra Connect cycle finished on {0}' -f $target) -Current ([int](Get-PraValue $result 'Seconds' 0)) -Total ([int]$settings.TimeoutMinutes * 60)
    Write-PraItem -Context $Context -Status Ok -Icon Sync -Text ("Entra Connect cycle finished on {0} in {1} s (Exchange Online may still need a few minutes)" -f $target, (Get-PraValue $result 'Seconds' 0))
}
#endregion

Export-ModuleMember -Function Test-PraCloudX500Value, Test-PraBatchOrigin, Get-PraBatchServerFinding, Test-PraServerInDomain, ConvertTo-PraLdapValue, Get-PraHash, Write-PraImmutableFile, New-PraPrivateDirectory, Write-PraJournal,
    Initialize-PraDirectory, Read-PraDomainIdentity, Get-PraUser, Resolve-PraGroup, Get-PraGroupMember, Get-PraExpectedX500, Get-PraTarget, Find-PraRecoverOfBatch, Get-PraJournalTouchedObject, Assert-PraJournalChain, New-PraRow, New-PraPlan, Import-PraBackup, Invoke-PraAdPreview, Invoke-PraAdBatch,
    Import-PraProof, Invoke-PraSync, Test-PraSyncServer, Start-PraSyncProbe, Invoke-PraAdReplication, Assert-PraReceipt, Assert-PraCloudProofObject, Test-PraStateEqual, Assert-PraFollowupState, Initialize-PraPermissionCache, Test-PraPlanChange

# SIG # Begin signature block
# MIImKQYJKoZIhvcNAQcCoIImGjCCJhYCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCWRuYLQC422hwP
# 4DwJphyKuhMTW4yZqCu+rqwCvVtiAqCCDW8wggZyMIIEWqADAgECAghkM1HTxzif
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
# wZislcdCZuS6MYIYEDCCGAwCAQEwgYwweDELMAkGA1UEBhMCVVMxDjAMBgNVBAgM
# BVRleGFzMRAwDgYDVQQHDAdIb3VzdG9uMREwDwYDVQQKDAhTU0wgQ29ycDE0MDIG
# A1UEAwwrU1NMLmNvbSBDb2RlIFNpZ25pbmcgSW50ZXJtZWRpYXRlIENBIFJTQSBS
# MQIQBof4ljXihJpmCqqt2mhAWzANBglghkgBZQMEAgEFAKCBhDAYBgorBgEEAYI3
# AgEMMQowCKACgAChAoAAMBkGCSqGSIb3DQEJAzEMBgorBgEEAYI3AgEEMBwGCisG
# AQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCAYEI33MSFw
# 4l9ojqaA/vpUZHi3isvCN4rO7Lz1QoI3vDANBgkqhkiG9w0BAQEFAASCAgChksOG
# tt0McltMY7pzq4cW5KuaaZ7X4FwOsE0TbrJWhl4drB0YAq5wdAN4VZYib+b9cV7/
# C8yTbb2Cg0ThUWsADZPNNxELOlioZBzhOm1syay/ih04mPWCSezJlzW6IZAMJ8nI
# LR1DCAUyh16qekACMIKPHKARjyFKkhMqlbdnA5ldxCLc/ZAI+fYjROdm112VbpqS
# vK2QQj60Hy5+t6Z0a4rHLTKiKGUtHhTocD3nmEj1r/osCVW/vZQbDV/D/hKelcd5
# aFCmKXgad1VajEMm//BOkHKgqga6PJ/Y7DyIzrGAnxcEm+tJ/ebAQ2PUciAgUY1E
# +PWghMh6IKTdhwW4gJiImVIrjn2h8Iz1C8+w+8eBIf7y0ZywdH5Va69NWhoCm0DL
# nnJ7FaoaTlZ8e408S/Z5F0Egj3414tjO7FMHlD2TzFruS5um9w3p+SZpsudvitHa
# VEysm73F3orBbCzB17NR0igm8rPfTTObDdr076mqwxvr3aYuqyTA+yHSpviZd1ID
# Q8ImjeSLyFrGeBuczahJH/vd5hMqjD3ZFQiOJe0X7iVVlb98wyHr+mSr7qS2mDPR
# wiR7gsYumH5ApGW7fsL4YKIR/8jXPZygu6hxEadCIhaVHj1KCvAgMpE8D/+hmX2G
# Iie4j1pl7ofsmlrx0JtE51L4VHUKZFZYZef4NKGCFM0wghTJBgorBgEEAYI3AwMB
# MYIUuTCCFLUGCSqGSIb3DQEHAqCCFKYwghSiAgEDMQ0wCwYJYIZIAWUDBAIBMIGJ
# BgsqhkiG9w0BCRABBKB6BHgwdgIBAQYMKwYBBAGCqTABAwYBMDEwDQYJYIZIAWUD
# BAIBBQAEIIv67bsQxXThiBHll+wxujkJV3PujvHoseXu0y8b6DRCAggAzjM2LgnX
# XxgPMjAyNjEyMDIyMDE3MjJaMAMCAQECEAWaDmQn7cph7fRG740XGS6gghGnMIIE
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
# wzSPOzGCAlUwggJRAgEBMIGGMHIxCzAJBgNVBAYTAlVTMQ4wDAYDVQQIDAVUZXhh
# czEQMA4GA1UEBwwHSG91c3RvbjERMA8GA1UECgwIU1NMIENvcnAxLjAsBgNVBAMM
# JVNTTC5jb20gVGltZXN0YW1waW5nIElzc3VpbmcgUlNBIENBIDICEFRD+De9Wu4Y
# AYRyuFzajuMwCwYJYIZIAWUDBAIBoIIBYDAaBgkqhkiG9w0BCQMxDQYLKoZIhvcN
# AQkQAQQwHAYJKoZIhvcNAQkFMQ8XDTI2MTIwMjIwMTcyMlowKAYJKoZIhvcNAQk0
# MRswGTALBglghkgBZQMEAgGhCgYIKoZIzj0EAwIwLwYJKoZIhvcNAQkEMSIEIAVw
# ohykTdsM6gHBuE4v+rFOss6xcEulNA74/fBc+plYMIHIBgsqhkiG9w0BCRACLzGB
# uDCBtTCBsjCBrwQgV0/qF6r6XnxqK5sIyZixc15FCzhzykTmokygkw5j87AwgYow
# dqR0MHIxCzAJBgNVBAYTAlVTMQ4wDAYDVQQIDAVUZXhhczEQMA4GA1UEBwwHSG91
# c3RvbjERMA8GA1UECgwIU1NMIENvcnAxLjAsBgNVBAMMJVNTTC5jb20gVGltZXN0
# YW1waW5nIElzc3VpbmcgUlNBIENBIDICEFRD+De9Wu4YAYRyuFzajuMwCgYIKoZI
# zj0EAwIERjBEAiAbpRm+eJdWc16kFgaafWIOaCbzRo/IkMUtAJ2BE52/uAIgN7Ej
# uwU+gS30wrfiY8ANa1+3NfVVP9pUxHCHvweE3TA=
# SIG # End signature block
