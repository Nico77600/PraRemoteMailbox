<#
.SYNOPSIS
    PRA Remote Mailbox - hybrid Exchange disaster recovery: turns on-premises mailboxes into remote
    mailboxes (Exchange Online) when the on-premises Exchange servers are lost, and rolls back later.

.DESCRIPTION
    Five actions, all driven by config\PraRemoteMailbox.config.psd1:

      Convert   On-premises mailbox -> remote mailbox. AD attributes are rewritten (backup first),
                users are added to the licence group, Entra Connect synchronises, then the tool waits
                for the Exchange Online mailboxes and grants the shared mailbox permissions.
      Recover   Roll back a Convert batch: original AD attributes, licence group, shared mailboxes
                deprovisioned in Exchange Online before their on-premises attributes come back.
      Finalize  Last step of a Recover done on two servers: applies, on the AD server, the Finalize
                package produced by the cloud phase.
      Check     Read-only Exchange Online check (mailbox provisioned / deprovisioned / retention).
      Cleanup   Lists what the tool left behind (finished batches, old logs, transcripts, reports, Preview folders, temporary files of the Exchange Online child);
                -Mode Apply deletes it after you type the word CLEANUP. Never automatic. Cleanup.OlderThanDays sets the age.

    Every run starts in Preview: the tool reads, plans and shows the changes, and writes nothing.
    -Mode Apply performs the changes, after one confirmation (or none with -Force). A complete,
    re-read backup of every target is written before the first change; the first error stops the
    batch. Each Apply prints a short batch ID: the next steps use it (-Batch).

    The AD part and the cloud part can run on the same server (Execution.Phase = Both) or on two
    servers (Phase AD, then Phase Cloud with a copy of the batch folder).

.PARAMETER Action
    Convert, Recover, Finalize, Check or Cleanup. The value is case-insensitive (convert, CONVERT); the entry script
    rewrites it to its official spelling right after the parameters are bound.

.PARAMETER Mode
    Preview (default): read, plan and report; nothing is changed.
    Apply: perform the changes (one confirmation unless -Force or -Confirm is given, see -Force).

.PARAMETER Phase
    Convert and Recover only. Default: Execution.Phase in the configuration.
      Both   AD part, synchronisation, then Exchange Online part on this server.
      AD     AD part only (and synchronisation). The cloud part runs later with -Phase Cloud.
             With -Batch (Convert): finishes the AD side of a batch whose AD changes are already made and verified
             (Entra Connect synchronisation again, then the transfer package); AD is not changed again.
      Cloud  Exchange Online part only, from the batch of the AD part (-Batch). Recover packages
             any final AD restoration for Finalize on the AD server; it never restores AD here.

.PARAMETER Batch
    Batch ID printed at the end of an Apply (8 characters are enough), or the full path of the batch
    JSON file, or a transfer package (.zip) written by the other server (a bare file name is looked up in
    <Storage.BackupFolder>\Inbox, then Outbox, then the current folder). The package is verified (checksums,
    Environment, names, sizes) and extracted to private folders first; every proof check then runs unchanged.
    Required by: Recover (the Convert batch), -Phase Cloud (the batch of the AD part),
    Finalize (the Finalize package). Optional for Check. Also accepted by Convert -Phase AD, to finish a batch
    left without its synchronisation or its transfer package.

.PARAMETER Identity
    One object only. Convert: UPN, sAMAccountName, DN or GUID, instead of the configured scope.
    Recover, cloud phase, Check: one object of the batch (or any UPN for Check).

.PARAMETER Scope
    All (default), UsersOnly or SharedOnly: filters the configured scope or the batch.
    Convert with -Identity ignores -Scope: the one named object is converted whatever its type (user, shared
    mailbox, room or equipment mailbox that the eligibility rules accept). -Scope still filters a batch
    (Recover, cloud phase) and the Check of a whole batch.

.PARAMETER SearchBase
    Convert AD/Both only: select an OU (distinguished name), including its child OUs, for this run.
    Overrides Scope.Mode/SearchBase without changing the configuration. Cannot be combined with Identity or CsvPath.

.PARAMETER CsvPath
    Convert AD/Both only: select a CSV with an Identity column for this run (comma or semicolon).
    Overrides the configured scope without rewriting it. Cannot be combined with Identity or SearchBase.

.PARAMETER Group
    Convert AD/Both only: take the members of one Active Directory group for this run, given by its name (sAMAccountName or CN) or its
    distinguished name. The members of nested groups are included. Computers, contacts and users without an on-premises mailbox are not converted:
    each is listed as skipped with its reason. Overrides the configured scope without rewriting it. Cannot be combined with Identity, SearchBase
    or CsvPath. A name that matches no group or several groups is refused.

.PARAMETER MaxObjects
    Convert: process at most N objects (after sorting by sAMAccountName). 0 = no limit.

.PARAMETER Expect
    Check only: Provisioned (default), Deprovisioned or Retained (retention policy coverage).

.PARAMETER ConfigPath
    Configuration file. Default: config\PraRemoteMailbox.config.psd1 next to this script.

.PARAMETER BaseConfigPath
    Used by the window: -ConfigPath is then the generated, private configuration of ONE run (the configuration file plus the run settings
    changed in the window) and -BaseConfigPath is the configuration file itself, never modified. The settings that differ are listed in the log,
    the summary and the result of the run. Not needed on the command line.

.PARAMETER ForceAdReplication
    Turns Directory.ForceReplication on for this run (it is OFF by default). Before the Entra Connect synchronisation, each object changed in the run is
    pushed from the domain controller that was written to the other writable domain controllers (Sync-ADObject; Directory.ReplicationTargets restricts the
    list), then read back on each of them. A domain controller that does not confirm is a warning that names it; the synchronisation still runs and the
    Next steps say how to run it again later. Needs the right to replicate a single object (normally Domain Admins). A Preview never replicates.

.PARAMETER AcceptRetentionRisk
    Recover, AD part only. Before it removes the cloud mailboxes, a Recover reads each mailbox that carries the retention tag and checks that the retention policy holds it
    (Retention.CheckBeforeRecover in the configuration file). The Apply stops, before any change, when a mailbox is not covered or cannot be checked. This switch goes on for
    this one run anyway: the run lists what is not covered in a warning, in the log, in the summary and in the report. It is not remembered. The check itself is turned off in
    the configuration file (Retention.CheckBeforeRecover = $false), not here.

.PARAMETER IgnoreProof
    Recover, AD part only. Skips ONE retention proof, named by its file name or its full path, as if the file was not there. Use it when a proof in the Inbox, Outbox or batch folder
    blocks the Recover (damaged, left by someone else, made for another run) and you do not want to delete it. Only that file is left out; the other proofs and the live check of
    Exchange Online are not affected. It is recorded in the log, the summary, the report and the run settings. It is much narrower than -AcceptRetentionRisk, which drops the check for every mailbox.

.PARAMETER ExpectedFingerprint
    With a transfer package (-Batch <file>.zip). The fingerprint that the other server printed for the package: 20 hexadecimal characters in groups of four (ABCD-EF01-2345-6789-ABCD; any case, the
    dashes are optional). When the package that is read has another fingerprint, nothing is imported. Without it the tool only shows the fingerprint of the package it reads.

.PARAMETER AuthPassphrase
    Only with Transfer.Authenticate or Transfer.RequireAuthentication in the configuration, and no Transfer.KeyFile: the passphrase of the shared secret, as a SecureString, for an unattended run.
    At a console the tool asks for it (nothing is shown, nothing is stored). It is never written to a log, a report or a file. Both servers must use the same passphrase.
    Example: $secret = Read-Host -AsSecureString; .\Invoke-PraRemoteMailbox.ps1 -Action Finalize -Batch .\package.zip -AuthPassphrase $secret

.PARAMETER ProtectPassphrase
    Only with Storage.Protect = Passphrase and no Storage.KeyFile: the passphrase that protects the backups, proofs, phase data and transfer packages (and opens the ones already protected), as a SecureString, for an unattended run.
    At a console the tool asks for it (twice when files are written; nothing is shown, nothing is stored). It is never written to a log, a report or a file. Losing the passphrase means losing the files it protects.

.PARAMETER NewAuthKeyFile
    Creates a key file at this path and ends: 32 random bytes as base64 text, in a new file that only this account, SYSTEM and Administrators can read. It never overwrites a file. The file is the key of the shared secret
    (Transfer.KeyFile) or the key of the protection of the files at rest (Storage.KeyFile). Copy the file to the other server by a channel you trust and give it the same rights there. No -Action is needed.
    Example: .\Invoke-PraRemoteMailbox.ps1 -NewAuthKeyFile D:\PRA\keys\pra.key

.PARAMETER Force
    Apply without the confirmation prompt (scheduled or unattended runs). Never skips a safety check. The run records that the confirmation was skipped.
    The single confirmation of an Apply is also skipped when -Confirm is given explicitly, with either value:
    -Confirm:$false behaves like -Force for this prompt (and for the per-write prompts, which are then off),
    whereas a plain -Confirm replaces the single confirmation by the PowerShell confirmation of every write.
    Use -Confirm:$false only in a scheduled or unattended run, after a Preview that was reviewed.

.PARAMETER Once
    Cloud checks: one pass only instead of waiting (Polling.TimeoutMinutes) for the cloud.

.PARAMETER PassThru
    Also returns the result of the run as an object (Status, ExitCode, BatchId, NextSteps, counters,
    log and report paths), for a script or an orchestrator. Without it, nothing is written to the pipeline.

.PARAMETER Gui
    Opens the WPF window (native Fluent theme). Every operation runs in its own PowerShell 7.6 process (pwsh.exe).

.EXAMPLE
    pwsh -STA -File .\Invoke-PraRemoteMailbox.ps1 -Gui
    Opens the Fluent window with explicit AD + cloud, AD-only and cloud-only execution.

.EXAMPLE
    .\Invoke-PraRemoteMailbox.ps1 -Action Convert
    Preview of the conversion of the configured scope: targets and planned AD changes, nothing written.

.EXAMPLE
    .\Invoke-PraRemoteMailbox.ps1 -Action Convert -Mode Apply
    Converts the configured scope: backup, AD changes, Entra Connect sync, Exchange Online checks and permissions.

.EXAMPLE
    .\Invoke-PraRemoteMailbox.ps1 -Action Convert -Mode Apply -Identity user01@contoso.com -WhatIf
    -WhatIf always means Preview, even with -Mode Apply.

.EXAMPLE
    .\Invoke-PraRemoteMailbox.ps1 -Action Convert -Group PRA-Wave1
    Preview of the conversion of the members of the group PRA-Wave1 (nested groups included), whatever the configured scope says.

.EXAMPLE
    .\Invoke-PraRemoteMailbox.ps1 -Action Recover -Mode Apply -Batch 490cc62e
    Rolls back the Convert batch 490cc62e.

.EXAMPLE
    .\Invoke-PraRemoteMailbox.ps1 -Action Convert -Phase Cloud -Mode Apply -Batch 490cc62e
    Two-server setup: Exchange Online part of the Convert batch 490cc62e (folder copied from the AD server).

.EXAMPLE
    .\Invoke-PraRemoteMailbox.ps1 -Action Convert -Phase AD -Mode Apply -Batch 490cc62e
    AD side of the batch 490cc62e already converted: runs the Entra Connect synchronisation again and writes the transfer
    package. AD is not changed again. Use it when a run ended after the AD changes without a package.

.EXAMPLE
    .\Invoke-PraRemoteMailbox.ps1 -Action Check -Identity user01@contoso.com -Expect Provisioned
    Read-only check of one mailbox in Exchange Online.

.NOTES
    Author     : Nicolas Fabert
    Version    : 3.3.4
    Requires   : PowerShell 7.6 or later (pwsh.exe; Windows PowerShell 5.1 is refused), RSAT ActiveDirectory,
                 ExchangeOnlineManagement 3.10.1+, Microsoft.Graph.Authentication and Microsoft.Graph.Users 2.41.1+ in one same
                 version (cloud part), ADSync (sync; through the Windows PowerShell compatibility layer when local).
    Exit codes : 0 = done, 1 = failed, 2 = done but a next step is required (Pending objects: a phase AD that ends with a package for
                 the other server, or for instance the Entra Connect
                 synchronisation could not start after the AD changes; the Next steps say what to do).
    Documentation : docs\PraRemoteMailbox-Guide.md (or .html)

    Disclaimer:
    This Script is a Personal project.
    It's provided "AS-IS". It's not an official Microsoft product so no support can be expected from Microsoft.

    As any scripts you must read carefully the documentation and test it first in a Test environment before any run in Production.

    The tool changes production objects in Active Directory and creates mailboxes in Exchange Online: run the preview, review the plan, keep the backups and test in a lab before using it in a real disaster.
#>
#Requires -Version 7.6
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High', DefaultParameterSetName = 'Run')]
param(
    [Parameter(ParameterSetName = 'Run')][ValidateSet('Convert','Recover','Finalize','Check','Cleanup')][string]$Action,
    [Parameter(ParameterSetName = 'Run')][ValidateSet('Preview','Apply')][string]$Mode = 'Preview',
    [Parameter(ParameterSetName = 'Run')][ValidateSet('Both','AD','Cloud')][string]$Phase,
    [Parameter(ParameterSetName = 'Run')][string]$Batch,
    [Parameter(ParameterSetName = 'Run')][string]$Identity,
    [Parameter(ParameterSetName = 'Run')][string]$SearchBase,
    [Parameter(ParameterSetName = 'Run')][string]$CsvPath,
    [Parameter(ParameterSetName = 'Run')][string]$Group,
    [Parameter(ParameterSetName = 'Run')][ValidateSet('All','UsersOnly','SharedOnly')][string]$Scope = 'All',
    [Parameter(ParameterSetName = 'Run')][ValidateRange(0, 2147483647)][int]$MaxObjects = 0,
    [Parameter(ParameterSetName = 'Run')][ValidateSet('Provisioned','Deprovisioned','Retained')][string]$Expect = 'Provisioned',
    [string]$ConfigPath,
    [Parameter(ParameterSetName = 'Run')][string]$BaseConfigPath,
    [Parameter(ParameterSetName = 'Run')][switch]$ForceAdReplication,
    [Parameter(ParameterSetName = 'Run')][switch]$AcceptRetentionRisk,
    [Parameter(ParameterSetName = 'Run')][string]$IgnoreProof,
    [Parameter(ParameterSetName = 'Run')][string]$ExpectedFingerprint,
    [Parameter(ParameterSetName = 'Run')][securestring]$AuthPassphrase,
    [Parameter(ParameterSetName = 'Run')][securestring]$ProtectPassphrase,
    [Parameter(ParameterSetName = 'Run')][string]$NewAuthKeyFile,
    [Parameter(ParameterSetName = 'Run')][switch]$Force,
    [Parameter(ParameterSetName = 'Run')][switch]$Once,
    [Parameter(ParameterSetName = 'Run')][switch]$PassThru,
    [Parameter(Mandatory, ParameterSetName = 'Gui')][switch]$Gui
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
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
} $PSScriptRoot
# <<< PRA package integrity bootstrap
# Not a parameter default: the default path is computed here. An explicit -ConfigPath is unchanged ($script:ConfigPathBound).
if (-not $ConfigPath) { $ConfigPath = Join-Path $PSScriptRoot 'config\PraRemoteMailbox.config.psd1' }
# ValidateSet accepts any casing (-Action convert) but binds the value AS TYPED, while the proof, batch and journal
# checks of the modules compare the official spelling, ordinally (a tampered file must not pass).
# Every ValidateSet string parameter is rewritten to its official spelling before anything reads it, so the downstream
# comparisons can be strict. ValidateSet itself uses the culture comparison (ICU): it also accepts
# "Apply<U+0001>" or "Ap<U+200B>ply". The lookup below is ordinal (case-insensitive) and refuses any value that has no ordinal match.
foreach ($parameterInfo in $MyInvocation.MyCommand.Parameters.Values) {
    if ($parameterInfo.ParameterType -ne [string]) { continue }
    $validSet = @($parameterInfo.Attributes | Where-Object { $_ -is [Management.Automation.ValidateSetAttribute] })
    if ($validSet.Count -ne 1) { continue }
    $typed = [string](Get-Variable -Name $parameterInfo.Name -ValueOnly)
    if (-not $typed) { continue }
    $official = @($validSet[0].ValidValues | Where-Object { [string]::Equals($_, $typed, [StringComparison]::OrdinalIgnoreCase) })
    if ($official.Count -ne 1) { throw ("Parameter -{0}: '{1}' is not one of the accepted values ({2})." -f $parameterInfo.Name, $typed, ($validSet[0].ValidValues -join ', ')) }
    if (-not [string]::Equals([string]$official[0], $typed, [StringComparison]::Ordinal)) {
        Set-Variable -Name $parameterInfo.Name -Value ([string]$official[0])
        if ($PSBoundParameters.ContainsKey($parameterInfo.Name)) { $PSBoundParameters[$parameterInfo.Name] = [string]$official[0] }
    }
}
# -Action is not a Mandatory parameter on purpose: PowerShell would ask for it with a prompt, and a scheduled or unattended run (no console, no keyboard) would wait for
# an answer forever. A missing -Action stops at once, with the usage. (A new PowerShell process started with -NonInteractive would stop too; this does not depend on it.)
if ($NewAuthKeyFile) {
    try {
        Import-Module (Join-Path $PSScriptRoot 'PraRemoteMailbox.psd1') -Force -ErrorAction Stop
        $created = New-PraAuthKeyFile -Path $NewAuthKeyFile
        Write-Host ('Key file created: {0}. Set Transfer.KeyFile (shared secret) or Storage.KeyFile (protection of the files at rest, Storage.Protect = Passphrase) to its path in the configuration file. Copy it to the other server by a channel you trust and give it the same rights there; keep another copy in a safe place: losing a key file that protects files means losing those files.' -f $created)
        exit 0
    }
    catch { Write-Error ('The key file was not created: {0}' -f $_.Exception.Message) -ErrorAction Continue; exit 1 }
}
if (-not $Action -and -not $Gui) {
    Write-Error -ErrorAction Continue -Message ('-Action is missing: nothing was done. Give the task: -Action Convert, Recover, Finalize, Check or Cleanup (Preview is the default mode). Example: .\Invoke-PraRemoteMailbox.ps1 -Action Convert -Mode Preview. For the window: -Gui. Help: Get-Help .\Invoke-PraRemoteMailbox.ps1 -Full.')
    exit 1
}
if ($Gui) {
    try {
        Import-Module (Join-Path $PSScriptRoot 'PraRemoteMailbox.psd1') -Force -ErrorAction Stop
        Import-Module (Join-Path $PSScriptRoot 'module\PRA.Gui.psm1') -Force -ErrorAction Stop
        Show-PraGui -Root $PSScriptRoot -ConfigPath $ConfigPath -Version (Get-PraToolVersion)
        exit 0
    }
    catch { Write-Error ('The window could not open: {0}' -f $_.Exception.Message) -ErrorAction Continue; exit 1 }
}
# The manifest loads PRA.Common and PRA.Directory (and PRA.Backup through it). PRA.Cloud is imported later, only when the cloud phase needs it; PRA.Gui only for -Gui.
Import-Module (Join-Path $PSScriptRoot 'PraRemoteMailbox.psd1') -Force -ErrorAction Stop

# -WhatIf always wins: the run becomes a Preview whatever -Mode says.
$effectiveMode = if ($WhatIfPreference) { 'Preview' } else { $Mode }
if ($Force -and -not $PSBoundParameters.ContainsKey('Confirm')) { $ConfirmPreference = 'None' }
$caller = $PSCmdlet
function New-PraApprovalCallback {
    <# Callback asked before every AD / Exchange Online write (ShouldProcess: -WhatIf, -Confirm). #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Only builds a callback; the callback itself calls ShouldProcess of the entry script.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSShouldProcess', '', Justification = 'ShouldProcess is called on the cmdlet of the entry script, which supports it.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Both parameters are captured by the closure (GetNewClosure).')]
    param($Cmdlet, [hashtable]$RunContext)
    # Created in this function so that the closure only captures these two variables. ShouldProcess
    # reads $ConfirmPreference from the calling scope: it is set from the run context ('None' with
    # -Force, or after the one confirmation of the run).
    return {
        param($Target, $Operation)
        $ConfirmPreference = $RunContext.ConfirmPreference
        $Cmdlet.ShouldProcess([string]$Target, [string]$Operation)
    }.GetNewClosure()
}
$context = @{
    Root = $PSScriptRoot; Version = (Get-PraToolVersion); RunId = ((Get-Date -Format 'yyyyMMdd_HHmmss') + '-' + [guid]::NewGuid().ToString('N'))
    StartTime = Get-Date; Action = $Action; Mode = $effectiveMode; Phase = ''
    CurrentPhase = 'Start'; CurrentOperation = ''; CurrentIdentity = ''; StepIndex = 0; StepTotal = 0; Warnings = 0
    Issues = (New-Object 'Collections.Generic.List[object]'); Rows = (New-Object 'Collections.Generic.List[object]')
    BackupFiles = (New-Object 'Collections.Generic.List[string]'); StateFiles = (New-Object 'Collections.Generic.List[string]')
    LogFolder = (Join-Path $PSScriptRoot 'logs'); ReportFolder = (Join-Path $PSScriptRoot 'reports'); BackupFolder = (Join-Path $PSScriptRoot 'Backups')
    LogFile = ''; TranscriptPath = ''; TranscriptStarted = $false; NoReport = $false
    Server = ''; NamingContext = ''; CloudConnectFailed = $false; ExitCode = 0; ResultStatus = ''
    AllowMutation = ((Test-PraOrdinalIgnoreCaseEqual $effectiveMode 'Apply') -and (-not (Test-PraOrdinalIgnoreCaseEqual $Action 'Check'))); Config = @{}; KeepCloudShared = $false
    Approval = $null; ConfirmPreference = [string]$ConfirmPreference
    Once = [bool]$Once; IntervalMinutes = 0; TimeoutMinutes = 0
    VerboseEnabled = ((Test-PraOrdinalIgnoreCaseEqual $VerbosePreference 'Continue') -or (Test-PraOrdinalIgnoreCaseEqual $DebugPreference 'Continue'))
    SourceBackupHash = ''; Source = $null; Proof = $null; LastVerifiedReceipt = $null; OperationFailed = $false; JournalPath = ''
    BatchId = ''; NextSteps = @(); RunReachedEnd = $false; ChangesStarted = $false
}
$context.Approval = New-PraApprovalCallback $caller $context
# Lets the modules write a command line of this run's own style (-ConfigPath kept) in a message; defined here because Get-PraCommandLine is a function of this script.
$context.CommandLineFor = { param([string]$ActionName, [string]$PhaseName, [string]$BatchId) Get-PraCommandLine -ActionName $ActionName -PhaseName $PhaseName -BatchId $BatchId }
$context.RerunCommandFor = {
    param([string]$ActionName, [string]$PhaseName, [string]$BatchId)
    # The AD phase of a Recover is run again with the Convert batch that it read, not with the Recover batch that it made; the cloud phase takes the batch of its own command.
    $adPart = (Test-PraOrdinalIgnoreCaseEqual $ActionName 'Recover') -and (-not $PhaseName -or (Test-PraOrdinalIn $PhaseName @('AD', 'Both') -IgnoreCase))
    $sourceBatch = [string](Get-PraValue (Get-PraValue (Get-PraValue $context 'Source' $null) 'Data' $null) 'BatchId' '')
    if ($adPart -and $sourceBatch) { $BatchId = Get-PraShortId $sourceBatch }
    $again = Get-PraCommandLine -ActionName $ActionName -PhaseName $PhaseName -ModeName $effectiveMode -BatchId $BatchId -KeepFilters
    if ($AcceptRetentionRisk -and $adPart) { $again += ' -AcceptRetentionRisk' }
    return $again
}
$context.GroupCommandLineFor = { param([string]$GroupName) Get-PraCommandLine -ActionName $Action -PhaseName $effectivePhase -ModeName $effectiveMode -KeepFilters -Only Group -GroupName $GroupName }

# =================================================================================================
# Helper functions of the entry script (they use $context).
# =================================================================================================

function Get-PraShortId {
    <# First 8 characters of a batch or package ID, as shown to the operator. #>
    param([string]$Id)
    if ($Id.Length -gt 8) { return $Id.Substring(0, 8) }
    return $Id
}

function ConvertTo-PraLiteral {
    <# A value as a single-quoted PowerShell literal: the apostrophe AND the typographic quotes that PowerShell also reads as quotes are doubled. #>
    param([AllowEmptyString()][string]$Value)
    $escaped = $Value.Replace("'", "''")
    foreach ($code in @(0x2018, 0x2019, 0x201A, 0x201B)) { $quote = [string][char]$code; $escaped = $escaped.Replace($quote, $quote + $quote) }
    return "'" + $escaped + "'"
}

function Get-PraSelectionIdentity {
    <# The -Identity of this run in a form that the next phase finds in the batch: as typed when the batch holds exactly one object that it names (account name, UPN or object GUID), else the account name of the one object of the batch or of the run. '' when the run has no -Identity. #>
    if (-not $Identity -or $Identity -match '[\x00-\x1f\x7f]') { return '' }
    $records = @(Get-PraList (Get-PraValue (Get-PraValue $context 'Source' $null) 'Data' $null) 'Records')
    $named = @($records | Where-Object { (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $_ 'SamAccountName' '')) $Identity) -or (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $_ 'UserPrincipalName' '')) $Identity) -or (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $_ 'ObjectGuid' '')) $Identity) })
    if ($named.Count -eq 1) { return [string]$Identity }
    if ($records.Count -eq 1 -and [string](Get-PraValue $records[0] 'SamAccountName' '')) { return [string]$records[0].SamAccountName }
    $rows = @(Get-PraList $context 'Rows' | Where-Object { [string](Get-PraValue $_ 'SamAccountName' '') })
    if ($rows.Count -eq 1) { return [string]$rows[0].SamAccountName }
    return ''
}

function Test-PraSelectionNarrows {
    <# True when the objects named by this run are a part of what the next phase reads: a Recover and the cloud phase of a Convert read a batch that holds more, and a batch of more than one object holds more than the one object named. A Convert of one object names the whole of its batch. #>
    if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Recover') -or ((Test-PraOrdinalIgnoreCaseEqual $Action 'Convert') -and (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Cloud'))) { return $true }
    return (@(Get-PraList (Get-PraValue (Get-PraValue $context 'Source' $null) 'Data' $null) 'Records').Count -gt 1)
}

function Get-PraSelectionScope {
    <# The -Scope of this run when the run filtered the objects of a batch by it (a Recover, the cloud phase of a Convert, a Check of a batch), so that the next phase filters the same way. '' otherwise: the AD phase of a Convert chooses its objects, and finishing a batch ignores the scope. #>
    if (-not $Scope -or (Test-PraOrdinalIgnoreCaseEqual $Scope 'All')) { return '' }
    $filters = (Test-PraOrdinalIgnoreCaseEqual $Action 'Recover') -or ((Test-PraOrdinalIgnoreCaseEqual $Action 'Convert') -and (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Cloud')) -or ((Test-PraOrdinalIgnoreCaseEqual $Action 'Check') -and $Batch)
    if ($filters) { return [string]$Scope }
    return ''
}

function Get-PraCommandLine {
    <# Command line suggested in "Next step", with the options of this run that still apply. Every free-text value is quoted as data. #>
    param([string]$ActionName, [string]$ModeName = 'Apply', [string]$PhaseName = '', [string]$BatchId = '', [switch]$KeepFilters, [switch]$KeepSelection, [switch]$OtherServer,
        [ValidateSet('', 'Identity', 'SearchBase', 'CsvPath', 'Group', 'None')][string]$Only = '', [string]$GroupName = '', [string]$CsvOverride = '')
    $parts = @('.\Invoke-PraRemoteMailbox.ps1', "-Action $ActionName")
    # With -Only, the one object selector kept (-Identity, -SearchBase, -CsvPath or -Group; None keeps no selector): the others are left out.
    $keepSelector = { param([string]$Name) (-not $Only) -or (Test-PraOrdinalIgnoreCaseEqual $Only $Name) }
    if ($PhaseName) { $parts += "-Phase $PhaseName" }
    if ((Test-PraOrdinalIgnoreCaseEqual $ModeName 'Apply')) { $parts += '-Mode Apply' }
    if ($BatchId) { $parts += '-Batch ' + (ConvertTo-PraBatchArgument $BatchId) }
    # -KeepSelection: the objects of this run, for the next phase or the other server (the batch of a subset names all its objects): the account and the scope, as that phase reads them.
    if ($KeepSelection -and -not $KeepFilters) {
        $selected = Get-PraSelectionIdentity
        if ($selected) { $parts += '-Identity ' + (ConvertTo-PraLiteral $selected) }
        else { $selectedScope = Get-PraSelectionScope; if ($selectedScope) { $parts += "-Scope $selectedScope" } }
    }
    if ($KeepFilters) {
        if ($Identity -and (& $keepSelector 'Identity')) { $parts += '-Identity ' + (ConvertTo-PraLiteral $Identity) }
        if ((-not (Test-PraOrdinalIgnoreCaseEqual $Scope 'All'))) { $parts += "-Scope $Scope" }
        if ($MaxObjects -gt 0) { $parts += "-MaxObjects $MaxObjects" }
        if ($SearchBase -and (& $keepSelector 'SearchBase')) { $parts += '-SearchBase ' + (ConvertTo-PraLiteral $SearchBase) }
        $groupValue = if ($GroupName) { $GroupName } else { $Group }
        if ($groupValue -and (& $keepSelector 'Group')) { $parts += '-Group ' + (ConvertTo-PraLiteral $groupValue) }
        # On another server the CSV file is a file of that server: only its name is written, the operator copies the file there.
        if ($CsvPath -and -not $CsvOverride -and (& $keepSelector 'CsvPath')) { $parts += '-CsvPath ' + (ConvertTo-PraLiteral $(if ($OtherServer) { [IO.Path]::GetFileName($CsvPath) } else { $CsvPath })) }
        if ((Test-PraOrdinalIgnoreCaseEqual $ActionName 'Check') -and -not (Test-PraOrdinalIgnoreCaseEqual $Expect 'Provisioned')) { $parts += "-Expect $Expect" }
        if ($Once) { $parts += '-Once' }
        if ($IgnoreProof -and -not $OtherServer -and (Test-PraOrdinalIgnoreCaseEqual $ActionName 'Recover')) { $parts += '-IgnoreProof ' + (ConvertTo-PraLiteral $IgnoreProof) }
        if ($ExpectedFingerprint -and -not $OtherServer -and $BatchId.EndsWith('.zip', [StringComparison]::OrdinalIgnoreCase)) { $parts += '-ExpectedFingerprint ' + (ConvertTo-PraLiteral $ExpectedFingerprint) }
    }
    # A file made by this run for the objects that are still to convert replaces the CSV of the run.
    if ($CsvOverride) { $parts += '-CsvPath ' + (ConvertTo-PraLiteral $CsvOverride) }
    # On another server the configuration file is that server's own: -ConfigPath is not repeated.
    # Run from the window, -ConfigPath is the generated configuration of that run: the suggested command names the configuration file itself.
    if ($script:ConfigPathBound -and -not $OtherServer) { $parts += '-ConfigPath ' + (ConvertTo-PraLiteral $(if ($BaseConfigPath) { $BaseConfigPath } else { $ConfigPath })) }
    return ($parts -join ' ')
}

function Get-PraFallbackNext {
    <#
    .SYNOPSIS
        Next step of a run that ends in failure when no step set a more specific one: the command of this run as typed, and what the failed run kept.
    #>
    $isCheck = (Test-PraOrdinalIgnoreCaseEqual $Action 'Check')
    $applied = (Test-PraOrdinalIgnoreCaseEqual $effectiveMode 'Apply') -and -not $isCheck
    $modeName = if ($isCheck) { 'Preview' } else { $effectiveMode }
    $typedBatch = if ($script:PackageArgument) { $script:PackageArgument } elseif ($Batch) { $Batch } else { '' }
    $phaseName = if ($Phase -and -not $isCheck) { $Phase } else { '' }
    $same = Get-PraCommandLine -ActionName $Action -PhaseName $phaseName -ModeName $modeName -BatchId $typedBatch -KeepFilters
    $refusal = [string](Get-PraValue $context 'OptionRefusal' '')
    if ($refusal) {
        $selectors = [ordered]@{ Identity = [bool]$Identity; SearchBase = [bool]$SearchBase; CsvPath = [bool]$CsvPath; Group = [bool]$Group }
        $given = @($selectors.Keys | Where-Object { $selectors[$_] })
        if ((Test-PraOrdinalEqual $refusal 'Selectors')) {
            $steps = @(('These options select the objects in different ways and cannot be combined ({0}): keep one of them. Run the command with the one you want:' -f (($given | ForEach-Object { '-' + $_ }) -join ', ')))
            foreach ($name in $given) {
                $steps += ('Only -{0} (remove {1}):' -f $name, ((@($given | Where-Object { -not (Test-PraOrdinalEqual $_ $name) }) | ForEach-Object { '-' + $_ }) -join ', '))
                $steps += (Get-PraCommandLine -ActionName $Action -PhaseName $phaseName -ModeName $modeName -BatchId $typedBatch -KeepFilters -Only $name)
            }
            return $steps
        }
        $sourceNames = @($given | Where-Object { -not (Test-PraOrdinalEqual $_ 'Identity') } | ForEach-Object { '-' + $_ })
        $sources = $sourceNames -join ', '
        $selectWord = if ($sourceNames.Count -eq 1) { 'selects' } else { 'select' }
        if ((Test-PraOrdinalEqual $refusal 'BatchWithSelectors')) {
            return @('-Batch finishes a batch as a whole and takes none of -Identity, -SearchBase, -CsvPath and -Group. To finish that batch, give the batch alone:',
                (Get-PraCommandLine -ActionName $Action -PhaseName $phaseName -ModeName $modeName -BatchId $typedBatch -KeepFilters -Only None),
                ('To start a new conversion with {0}, remove -Batch:' -f $(if ($Identity) { '-Identity' } else { $sources })),
                (Get-PraCommandLine -ActionName $Action -PhaseName $phaseName -ModeName $modeName -KeepFilters))
        }
        $withoutSources = Get-PraCommandLine -ActionName $Action -PhaseName $(if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Convert')) { $effectivePhase } else { $phaseName }) -ModeName $modeName -BatchId $typedBatch -KeepFilters -Only None
        if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Check') -and -not $typedBatch) { $withoutSources = $withoutSources -replace '^(\.\\Invoke-PraRemoteMailbox\.ps1 -Action Check)', "`$1 -Identity '<UPN>'" }
        $newConversion = Get-PraCommandLine -ActionName 'Convert' -PhaseName 'AD' -ModeName $modeName -KeepFilters
        if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Convert')) {
            return @(('{0} only {1} the mailboxes of a new conversion, which is the AD phase (or Both) and takes no batch. Run it with -Phase AD:' -f $sources, $selectWord), $newConversion,
                ('Or keep -Phase {0} and remove {1}:' -f $effectivePhase, $sources), $withoutSources)
        }
        return @(('{0} only {2} the mailboxes of a new Convert (-Phase AD or Both), not of {1}. To run {1}, remove {0}:' -f $sources, $Action, $selectWord), $withoutSources,
            ('To convert the objects selected by {0} instead, run the AD phase of a new conversion:' -f $sources), $newConversion)
    }
    if ([bool](Get-PraValue $context 'Cancelled' $false)) { return @('Nothing was written. To run it, give the same command again and answer yes to the confirmation:', $same) }
    if ([bool](Get-PraValue $context 'ConfirmationUnavailable' $false)) { return @('Nothing was written. This console cannot ask for the confirmation: add -Force to the command, or run it in an interactive console and answer yes:', ($same + ' -Force')) }
    $newBatch = (Test-PraOrdinalIn $Action @('Convert', 'Recover') -IgnoreCase) -and (Test-PraOrdinalIn $effectivePhase @('AD', 'Both') -IgnoreCase) -and -not ((Test-PraOrdinalIgnoreCaseEqual $Action 'Convert') -and $Batch -and (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'AD'))
    $written = @($context.Rows | Where-Object { (Get-PraValue $_ 'ADApplied' $false) -eq $true }).Count
    if ([bool](Get-PraValue $context 'DcUnreachable' $false) -and $written -eq 0) {
        $configFile = if ($context.Config -is [System.Collections.IDictionary] -and $context.Config.Contains('_Path')) { Split-Path ([string]$context.Config['_Path']) -Leaf } else { 'the configuration file' }
        $server = [string]$context.Server
        return @(('Nothing was changed. Active Directory did not answer on the domain controller {0}: check that it is running and reachable from this machine (TCP 9389), or set another one in DomainController of {1}. Then run the same command again:' -f $server, $configFile), $same,
            ('Or run the same command on a machine that reaches {0}, or on the domain controller itself (the configuration file of that machine is used):' -f $server),
            (Get-PraCommandLine -ActionName $Action -PhaseName $phaseName -ModeName $modeName -BatchId $typedBatch -KeepFilters -OtherServer))
    }
    if ($applied -and $newBatch) {
        $batchId = [string]$context.BatchId
        $partial = Get-PraValue $context 'PartialBatch' $null
        if ($null -ne $partial) { return @(Get-PraPartialStopStep $partial) }
        if ($null -ne $context.Proof -and $batchId) {
            $kept = 'What this run already did is kept (Active Directory is changed and verified).'
            if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Convert') -and (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'AD')) {
                return @(('{0} Fix the problem named above, then finish the batch (Entra Connect sync and transfer package; AD is not changed again):' -f $kept), (Get-PraCommandLine -ActionName 'Convert' -PhaseName 'AD' -BatchId $batchId))
            }
            return @(('{0} Fix the problem named above, then run the Exchange Online part:' -f $kept), (Get-PraCommandLine -ActionName $Action -PhaseName 'Cloud' -BatchId $batchId -KeepSelection))
        }
        $mayBe = @(Get-PraList $context 'MayBeChanged')
        if (($written -gt 0 -or $mayBe.Count) -and $batchId -and (Test-PraOrdinalIgnoreCaseEqual $Action 'Convert')) {
            $changed = [Math]::Max($written, $mayBe.Count)
            $verified = @($context.Rows | Where-Object { (Get-PraValue $_ 'ADVerified' $false) -eq $true }).Count
            $stateFolder = [string](Get-PraValue $context 'PhaseWriteFolder' '')
            $stateWritten = [bool]($stateFolder -and (Test-Path -LiteralPath $stateFolder -PathType Container) -and @(Get-ChildItem -LiteralPath $stateFolder -File -Filter ('State-' + $batchId + '*.json') -ErrorAction SilentlyContinue).Count)
            $rollback = @('To put them back as they were, roll the batch back (run the Preview first, then the same command with -Mode Apply):',
                (Get-PraCommandLine -ActionName 'Recover' -ModeName 'Preview' -BatchId $batchId),
                'To see first what the batch holds in Exchange Online, run the Check:', (Get-PraCommandLine -ActionName 'Check' -ModeName 'Preview' -BatchId $batchId))
            if ($verified -ge $changed -and $verified -gt 0 -and $stateWritten) {
                return @(('Active Directory was changed for {0} object(s) before the stop (see the journal and the backup named above) and all {1} were verified: the stop came after the verification. To go on with this batch (the verified objects are not changed again: it runs the Entra Connect synchronisation and writes the transfer package), run:' -f $changed, $verified),
                    (Get-PraCommandLine -ActionName 'Convert' -PhaseName 'AD' -BatchId $batchId)) + $rollback
            }
            $state = if ($verified -gt 0) { ('{0} of them {1} verified, the others are not' -f $verified, $(if ($verified -eq 1) { 'is' } else { 'are' })) } else { 'none of them is verified' }
            return @(('Active Directory {0} for {1} object(s) before the stop (see the journal and the backup named above) and {2}. Do not run the Apply again before reading what is left. {3}' -f $(if ($written -gt 0) { 'was changed' } else { 'may have been changed' }), $changed, $state, $rollback[0])) + @($rollback | Select-Object -Skip 1)
        }
        if ($written -gt 0) {
            return @(('Active Directory was changed for {0} object(s) before the stop (see the journal and the backup named above). Do not run the Apply again before reading what is left: run the Preview of the same command:' -f $written),
                (Get-PraCommandLine -ActionName $Action -PhaseName $phaseName -ModeName 'Preview' -BatchId $typedBatch -KeepFilters))
        }
    }
    $didWork = $applied -and ([bool][string](Get-PraValue $context 'JournalPath' '') -or $written -gt 0)
    if ($didWork) { return @('What this run already did is kept. Fix the problem named above, then run the same command again:', $same) }
    return @('Fix the problem named above, then run the same command again:', $same)
}

function Get-PraJsonHeader {
    <#
    .SYNOPSIS
        Some scalar fields of a batch JSON file (Operation, BatchId, SourceBackupHash), read without parsing the whole file.
    .DESCRIPTION
        A backup of thousands of objects is tens of megabytes; the scalar fields of its envelope come before its records. The head of the file is read and each field
        is taken from it when only plain scalar properties (text without escapes, numbers, true, false, null) come before it, so that a nested property of the same name
        is never taken. Any other shape, a field that is not there, or a file that cannot be read this way is parsed in full.
    .OUTPUTS
        An object with the requested fields (the whole parsed file when it had to be parsed).
    #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string[]]$Name)
    $head = ''
    try { $head = Read-PraFileHead -Path $Path } catch { $head = '' }
    $values = New-Object 'Collections.Generic.Dictionary[string,string]' ([StringComparer]::Ordinal)
    $open = [regex]::Match($head, '\A\s*\{')
    if ($open.Success) {
        $pair = [regex]::new('\G\s*"(?<n>[^"\\]*)"\s*:\s*(?:"(?<s>[^"\\]*)"|(?<x>-?[0-9]+(?:\.[0-9]+)?(?:[eE][-+]?[0-9]+)?|true|false|null))\s*(?<end>,|\})')
        $position = $open.Length
        while ($true) {
            $m = $pair.Match($head, $position)
            if (-not $m.Success) { break }
            $position = $m.Index + $m.Length
            $key = $m.Groups['n'].Value
            if (-not $values.ContainsKey($key)) { $values[$key] = $(if ($m.Groups['s'].Success) { $m.Groups['s'].Value } else { $m.Groups['x'].Value }) }
            if (Test-PraOrdinalEqual $m.Groups['end'].Value '}') { break }
        }
    }
    $header = [ordered]@{}
    foreach ($field in $Name) {
        if (-not $values.ContainsKey($field)) { return (Read-PraFileText -Path $Path | ConvertFrom-PraJson) }
        $header[$field] = $values[$field]
    }
    return [pscustomobject]$header
}

function Get-PraBatchFile {
    <#
    .SYNOPSIS
        Finds the JSON file of a batch from its ID (8+ hexadecimal characters) or from a path.
    .DESCRIPTION
        Batch folders are named Batch-<id> (Convert, Recover, Finalize backups) and Finalize-<id>
        (Finalize package produced by the cloud phase of a Recover). The ID prefix must match one
        folder only under Storage.BackupFolder. The file is chosen by its Operation field.
    .PARAMETER Operations
        Accepted values of the Operation field of the JSON file (Convert, Recover, RecoverFinalize).
    #>
    param([Parameter(Mandatory)][string]$Value, [Parameter(Mandatory)][string[]]$Operations)
    $context.CurrentOperation = 'Resolve-Batch'
    $candidate = $null
    if ($Value -match '[\\/:]' -or $Value.EndsWith('.json', [StringComparison]::OrdinalIgnoreCase)) {
        $candidate = Resolve-PraPath $Value 'Batch' (Get-Location).Path
        if (Test-Path -LiteralPath $candidate -PathType Container) { $folders = @(Get-Item -LiteralPath $candidate) }
        elseif (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
        else { throw "Batch file or folder not found: $candidate" }
    } else {
        if ($Value -notmatch '^[0-9a-fA-F]{8,32}\z') { throw "Invalid batch ID '$Value': use the 8 characters (or more) shown at the end of the previous run, or the path of the batch JSON file." }
        if (-not (Test-Path -LiteralPath $context.BackupFolder -PathType Container)) {
            $isCheck = (Test-PraOrdinalIgnoreCaseEqual $Action 'Check')
            $packageSuffix = if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Finalize')) { '-for-AD.zip' } else { '-for-Cloud.zip' }
            $stepPhase = if ($Phase -and -not $isCheck) { $Phase } else { '' }
            $stepMode = if ($isCheck) { 'Preview' } else { $effectiveMode }
            $context.NextSteps = @('On the server that received a transfer package, give the package itself (copy the .zip file and its .sha256 file together into one folder; the batch is read from the package):',
                (Get-PraCommandLine -ActionName $Action -PhaseName $stepPhase -ModeName $stepMode -BatchId ('<folder>\<package name>' + $packageSuffix) -KeepFilters),
                ('Otherwise copy the batch folder (Batch-{0}... or Finalize-{0}...) into {1}, then run the same command again:' -f $Value, $context.BackupFolder),
                (Get-PraCommandLine -ActionName $Action -PhaseName $stepPhase -ModeName $stepMode -BatchId $Value -KeepFilters))
            $context.NextOnFailure = $true
            throw ("No batch is stored on this machine yet: the backup folder {0} does not exist, so batch {1} cannot be found here. Give the transfer package received from the other server, or copy the batch folder there." -f $context.BackupFolder, $Value)
        }
        $folders = @(Get-ChildItem -LiteralPath $context.BackupFolder -Directory -Recurse -ErrorAction Stop |
            Where-Object { $_.Name -match ('^(Batch|Finalize)-' + [regex]::Escape($Value.ToLowerInvariant())) })
        if (-not $folders.Count) { throw "Batch $Value not found under $($context.BackupFolder). Copy the batch folder there (Batch-$Value... or Finalize-$Value...) or give the path of its JSON file." }
        if (@($folders | ForEach-Object Name | Get-PraOrdinalUnique -IgnoreCase).Count -gt 1) { throw "Batch ID $Value is ambiguous ($($folders.Count) folders): give more characters." }
    }
    $found = New-Object 'Collections.Generic.List[string]'
    foreach ($folder in $folders) {
        foreach ($file in @(Get-ChildItem -LiteralPath $folder.FullName -File -Filter '*.json' -ErrorAction Stop | Where-Object { -not (Test-PraBatchSideFile $_.Name) })) {
            try { $operation = [string](Get-PraJsonHeader $file.FullName @('Operation')).Operation } catch { if (([string]$_.FullyQualifiedErrorId).StartsWith('PraProtected', [StringComparison]::Ordinal)) { throw }; continue }
            # In a Finalize package only the manifest counts (the other JSON files are copies of the source batches).
            if ((Test-PraOrdinalIn $operation $Operations) -and (($folder.Name -match '^Batch-' -and -not (Test-PraOrdinalEqual $operation 'RecoverFinalize')) -or ((Test-PraOrdinalEqual $operation 'RecoverFinalize') -and $folder.Name -match '^Finalize-'))) { $found.Add($file.FullName) }
        }
    }
    # The same batch folder copied twice (identical content) is not an ambiguity.
    # (Group-Object would compare the hash texts with the culture comparison.)
    $byHash = New-Object 'Collections.Generic.Dictionary[string,string]' -ArgumentList ([StringComparer]::OrdinalIgnoreCase)
    foreach ($candidatePath in $found) { $candidateHash = Get-PraHash $candidatePath; if (-not $byHash.ContainsKey($candidateHash)) { $byHash[$candidateHash] = $candidatePath } }
    $distinct = @($byHash.Values)
    if ($distinct.Count -ne 1) { throw ("Batch {0}: expected one {1} file, found {2}. Check the batch ID (the batch of the previous step is expected)." -f $Value, ($Operations -join '/'), $distinct.Count) }
    return $distinct[0]
}

function Find-PraConvertSource {
    <#
    .SYNOPSIS
        Finds the original Convert backup whose SHA-256 is $Hash (read from the .sha256 files only).
        Used by the cloud phase of a Recover: the Recover batch knows the hash of its Convert source.
    #>
    param([Parameter(Mandatory)][string]$Hash)
    $found = @(Get-ChildItem -LiteralPath $context.BackupFolder -Recurse -File -Filter 'Convert-*.json.sha256' -ErrorAction Stop | Where-Object {
            [string]::Equals(([IO.File]::ReadAllText($_.FullName).Trim()), $Hash, [StringComparison]::OrdinalIgnoreCase) } | ForEach-Object { $_.FullName.Substring(0, $_.FullName.Length - 7) })
    $original = @($found | Where-Object { (Split-Path (Split-Path $_ -Parent) -Leaf) -match '^Batch-' })
    if ($original.Count) { $found = $original }
    if (-not $found.Count) { throw "The Convert batch used by this Recover is not in $($context.BackupFolder). Copy its Batch-... folder there as well." }
    return $found[0]
}

function Select-PraSourceRecord {
    <# Records of a batch kept for this run (-Identity, -Scope). #>
    param($Source)
    $records = @($Source.Data.Records)
    if ($Identity) {
        $records = @($records | Where-Object { (Test-PraOrdinalIgnoreCaseEqual $_.SamAccountName $Identity) -or (Test-PraOrdinalIgnoreCaseEqual $_.UserPrincipalName $Identity) -or (Test-PraOrdinalIgnoreCaseEqual $_.ObjectGuid $Identity) })
        if ($records.Count -ne 1) { throw "Identity '$Identity' is not in the batch (or matches several objects)." }
    }
    elseif ((Test-PraOrdinalIgnoreCaseEqual $Scope 'SharedOnly')) { $records = @($records | Where-Object IsShared) }
    elseif ((Test-PraOrdinalIgnoreCaseEqual $Scope 'UsersOnly')) { $records = @($records | Where-Object { -not $_.IsShared }) }
    return $records
}

function Initialize-PraCloudAuthority {
    <#
    .SYNOPSIS
        Callbacks given to the cloud module. Before each Exchange Online write, AssertCloudAuthorization
        checks the AD proof of the object (read in full once, then by its stamps) and the backup; JournalMutation records the write in the batch journal.
    #>
    # GetNewClosure captures local variables, not the $context of the script: copy it first.
    $capturedContext = $context
    $context.AssertCloudAuthorization = {
        param($Row)
        if (-not $capturedContext.AllowMutation -or $capturedContext.OperationFailed -or $capturedContext.Issues.Count -gt 0 -or $null -eq $capturedContext.Proof) { throw 'Cloud write refused: no authorisation or the run already has an error.' }
        Assert-PraCloudProofObject -Context $capturedContext -ProofPath $capturedContext.Proof.Path -Source $capturedContext.Source -Operation $capturedContext.Action -ObjectGuid ([string]$Row.ObjectGuid)
        Assert-PraReceipt $capturedContext $capturedContext.Source ([string]$Row.ObjectGuid)
    }.GetNewClosure()
    $context.JournalMutation = { param($Target, $Operation, $Status, $Detail) Write-PraJournal $capturedContext $Target $Operation $Status ([string]$Detail) }.GetNewClosure()
}

function Initialize-PraCloudJournal {
    <# Private folder <RunId>-cloud with the journal of the Exchange Online writes of this run. #>
    $directory = Join-Path $context.BackupFolder ($context.RunId + '-cloud')
    New-PraPrivateDirectory $directory -Root $context.BackupFolder
    $context.JournalPath = Join-Path $directory 'CloudOperations.jsonl'
    Write-PraImmutableFile $context.JournalPath ''
    $context.StateFiles.Add($context.JournalPath)
    Write-PraJournal $context '*' 'CloudPhase' 'Initialized' 'AD proof loaded; no cloud write yet.'
}

function Copy-PraBundleFile {
    param([string]$Path, [string]$Directory)
    $destination = Join-Path $Directory ([IO.Path]::GetFileName($Path))
    if (Test-Path -LiteralPath $destination) {
        if (-not (Test-PraOrdinalEqual (Get-PraHash $Path) (Get-PraHash $destination))) { throw 'Two different files with the same name in the Finalize package.' }
        return
    }
    [IO.File]::Copy($Path, $destination, $false)
    if (-not (Test-PraOrdinalEqual (Get-PraHash $Path) (Get-PraHash $destination))) { throw 'Copy of a proof file is incomplete.' }
}

function Copy-PraBackupBundle {
    param($Receipt, [string]$Directory)
    Copy-PraBundleFile $Receipt.Path $Directory
    if (-not $Receipt.Legacy) {
        Copy-PraBundleFile ($Receipt.Path + '.sha256') $Directory
        Copy-PraBundleFile (Join-Path (Split-Path $Receipt.Path -Parent) $Receipt.Data.RawFile) $Directory
    }
}

function Get-PraPackageIdentity {
    <# What the package that this run imported records of its domain (DomainSid, DomainDnsRoot), or $null when this run imported no package. It is kept in the context and comes from the result of the import. #>
    return (Get-PraValue $context 'PackageIdentity' $null)
}

function Get-PraCarriedIdentity {
    <# The tenant and the domain that this run knows, and, when this server read no domain at all (the cloud server has no domain controller), the domain that the package it imported records: what the AD server then compares. #>
    $identity = Get-PraRunIdentity -Context $context
    # One record has one source: the domain of the package is carried only when this run read neither key itself.
    if ($null -ne (Get-PraPackageIdentity) -and -not $identity.Contains('DomainSid') -and -not $identity.Contains('DomainDnsRoot')) {
        foreach ($key in @('DomainSid', 'DomainDnsRoot')) {
            $carried = [string](Get-PraValue (Get-PraPackageIdentity) $key '')
            if ($carried) { $identity[$key] = $carried }
        }
    }
    return $identity
}

function Get-PraBatchIdentity {
    <# The tenant and the domain that the package of a batch that this run finishes records. The domain is the one that the verified batch this run loaded records, both keys from that one record; a batch that records none leaves the domain of Get-PraCarriedIdentity. The tenant is the one that this run knows, else the one of the batch. The values of the batch are checked as Get-PraRunIdentity checks them. #>
    $identity = Get-PraCarriedIdentity
    $recorded = Get-PraRunIdentity -Context @{ Config = @{ Cloud = @{ TenantId = [string](Get-PraValue $context.Source.Data 'TenantId' '') } }; DomainSid = [string](Get-PraValue $context.Source.Data 'DomainSid' ''); DomainDnsRoot = [string](Get-PraValue $context.Source.Data 'DomainDnsRoot' '') }
    $domain = if ($recorded.Contains('DomainSid') -or $recorded.Contains('DomainDnsRoot')) { $recorded } else { $identity }
    $result = [ordered]@{}
    if ($identity.Contains('TenantId')) { $result['TenantId'] = $identity['TenantId'] }
    elseif ($recorded.Contains('TenantId')) { $result['TenantId'] = $recorded['TenantId'] }
    foreach ($key in @('DomainSid', 'DomainDnsRoot')) { if ($domain.Contains($key)) { $result[$key] = $domain[$key] } }
    return $result
}

function Test-PraCloudX500Missing {
    <#
        True for a user mailbox that the AD phase of a Recover restored without the X500 of its cloud mailbox: the value read in Exchange Online by the
        cloud check is not in the proxyAddresses that phase restored, so the Entra Connect writeback did not bring it in time. The final restore
        (Finalize, or phase Both) adds it. A shared mailbox gets it with its own final restore; a kept cloud mailbox is not touched.
    #>
    param($Row)
    $value = [string](Get-PraValue $Row 'CloudX500' '')
    if ([bool](Get-PraValue $Row 'DeproPending' $false) -or [bool](Get-PraValue $Row 'PreserveCloudMailbox' $false) -or -not $value -or -not (Test-PraCloudX500Value $value)) { return $false }
    return -not (Test-PraOrdinalIn -IgnoreCase $value @(Get-PraValue $Row 'RestoredProxies' @()))
}

function Save-PraFinalizePackage {
    <#
    .SYNOPSIS
        Recover on two servers: writes the Finalize package (manifest + copies of the Convert and
        Recover batches) that the AD server applies with -Action Finalize.
    #>
    param([object[]]$Rows)
    if (-not $context.AllowMutation -or -not (& $context.Approval 'AD server' 'Publish a Finalize package')) { throw 'Finalize package not authorised.' }
    $proof = Import-PraProof $context $context.Proof.Path $context.Source 'Recover'
    $items = @(foreach ($row in $Rows) {
            if (-not (Test-PraOrdinalEqual $row.CloudStatus 'Success') -or $row.DeprovisionConfirmed -ne $true -or $row.ADVerified -ne $true) { throw 'Finalize package refused: AD proof or cloud deprovisioning not confirmed for every object.' }
            $item = [ordered]@{ ObjectGuid = $row.ObjectGuid; RestoreShared = [bool]$row.DeproPending; RestoreTag = [bool](Get-PraValue (Get-PraValue $row.BackupRec 'Retention' $null) 'Enabled' $false); CloudConfirmed = $true; DeprovisionConfirmed = $true }
            # The X500 of the deprovisioned cloud mailbox, read in Exchange Online: the AD server adds it when the Entra Connect writeback did not (shared mailboxes only).
            $cloudX500 = [string](Get-PraValue $row 'CloudX500' '')
            if ($cloudX500 -and (Test-PraCloudX500Value $cloudX500) -and ($item.RestoreShared -or (Test-PraCloudX500Missing $row))) { $item.CloudX500 = $cloudX500 }
            $item
        })
    $packageId = [guid]::NewGuid().ToString('N')
    $directory = Join-Path $context.BackupFolder ('Finalize-' + $packageId)
    New-PraPrivateDirectory $directory -Root $context.BackupFolder
    Copy-PraBackupBundle $context.Source $directory
    Copy-PraBackupBundle $proof.Receipt $directory
    Copy-PraBundleFile $proof.Path $directory; Copy-PraBundleFile ($proof.Path + '.sha256') $directory
    # The earlier phases (Recover on the AD server, the original Convert) travel with the package, for the global report of the AD server.
    $null = Copy-PraPhaseData -SourceFolder @(Get-PraList $context 'PhaseFolders') -Destination $directory
    $context.PhaseWriteFolder = $directory; $context.PhaseDataSaved = $false
    $path = Join-Path $directory ("Finalize-$($context.Config.Environment)-$(Get-Date -Format 'yyyyMMdd_HHmmss')-$($packageId.Substring(0, 8)).json")
    $manifest = [ordered]@{
        SchemaVersion = 2; Operation = 'RecoverFinalize'; Environment = $context.Config.Environment; CreatedUtc = [DateTime]::UtcNow.ToString('o')
        SourceBackupFile = [IO.Path]::GetFileName($context.Source.Path); SourceBackupHash = $context.Source.Hash
        StateFile = [IO.Path]::GetFileName($proof.Path); StateHash = $proof.Hash; Items = $items
    }
    $runIdentity = Get-PraCarriedIdentity
    foreach ($identityKey in @($runIdentity.Keys)) { $manifest[[string]$identityKey] = [string]$runIdentity[$identityKey] }
    Write-PraImmutableFile $path ($manifest | ConvertTo-Json -Depth 20) -Protect
    Write-PraImmutableFile ($path + '.sha256') (Get-PraHash $path)
    $context.StateFiles.Add($path)
    foreach ($row in $Rows) { $row.RestoreDeferred = $true; $row.FinalStatus = 'Pending'; $row.Detail += ' | Finalize required on the AD server' }
    try { Write-PraVerifiedMarker -BackupFolder ([string]$context.BackupFolder) -FolderPath $directory -Origin 'Local' } catch { Write-PraLog -Context $context -Level Detail -Message ('The marker of a verified folder could not be written: ' + $_.Exception.Message) }
    $short = Get-PraShortId $packageId
    $context.BatchId = $short
    Write-PraItem -Context $context -Status Ok -Icon Batch -Text ("Finalize package {0} written: {1}" -f $short, $directory)
    Publish-PraTransferPackage -Kind 'Finalize' -BatchId $packageId -Folders @($directory) -NextAction 'Finalize' `
        -FallbackSteps @("Copy the folder $directory to the Backups folder of the AD server, then run there:", (Get-PraCommandLine -ActionName 'Finalize' -BatchId $short -KeepSelection -OtherServer))
}

function Get-PraFinalizeInput {
    <# Reads and checks a Finalize package; returns the objects it authorises to restore. #>
    $path = Get-PraBatchFile -Value $Batch -Operations @('RecoverFinalize')
    $context.CurrentOperation = 'Read-FinalizePackage'
    $manifest = Read-PraFileText -Path $path | ConvertFrom-PraJson
    if ((Get-PraValue $manifest 'SchemaVersion' 0) -ne 2 -or -not (Test-PraOrdinalEqual $manifest.Operation 'RecoverFinalize') -or -not (Test-PraOrdinalIgnoreCaseEqual $manifest.Environment $context.Config.Environment)) { throw 'Finalize package of another version or Environment: nothing restored.' }
    if (-not (Test-PraOrdinalIgnoreCaseEqual (Get-Content -LiteralPath ($path + '.sha256') -Raw -ErrorAction Stop).Trim() (Get-PraHash $path))) { throw 'Finalize package: SHA-256 mismatch.' }
    foreach ($property in @('SourceBackupFile','StateFile')) {
        if (-not (Test-PraOrdinalEqual ([IO.Path]::GetFileName($manifest.$property)) $manifest.$property)) { throw 'Finalize package: a file path points outside the package.' }
    }
    $context.Source = Import-PraBackup $context (Join-Path (Split-Path $path -Parent) $manifest.SourceBackupFile)
    $context.PhaseFolders = @(Split-Path $path -Parent)
    if ($context.AllowMutation) { $context.PhaseWriteFolder = Split-Path $path -Parent }
    $context.Proof = Import-PraProof $context (Join-Path (Split-Path $path -Parent) $manifest.StateFile) $context.Source 'Recover'
    if (-not (Test-PraOrdinalIgnoreCaseEqual $context.Source.Hash $manifest.SourceBackupHash) -or -not (Test-PraOrdinalIgnoreCaseEqual $context.Proof.Hash $manifest.StateHash)) { throw 'Finalize package: manifest and proofs do not match.' }
    Test-PraFinalizeOrigin -ManifestPath $path
    $records = @(Select-PraSourceRecord $context.Source); $seen = @{}
    $items = @($manifest.Items)
    if (-not $items.Count) { throw 'Finalize package is empty.' }
    $proofIndex = Get-PraRecordIndex $context.Proof.Data.Records
    $snapshotIndex = Get-PraRecordIndex $context.Proof.Receipt.Data.Records
    $sourceIndex = Get-PraRecordIndex $context.Source.Data.Records
    foreach ($item in $items) {
        if ($item.CloudConfirmed -isnot [bool] -or -not $item.CloudConfirmed -or $item.DeprovisionConfirmed -isnot [bool] -or -not $item.DeprovisionConfirmed -or $item.RestoreShared -isnot [bool] -or $item.RestoreTag -isnot [bool] -or
            $null -eq (Find-PraRecord $proofIndex ([string]$item.ObjectGuid)) -or $seen.ContainsKey($item.ObjectGuid)) { throw 'Finalize package: invalid object confirmation.' }
        $proofEntry = Find-PraRecord $proofIndex ([string]$item.ObjectGuid)
        $snapshotEntry = Find-PraRecord $snapshotIndex ([string]$item.ObjectGuid)
        $sourceEntry = Find-PraRecord $sourceIndex ([string]$item.ObjectGuid)
        if ($snapshotEntry.PreserveCloudMailbox -or ($item.RestoreShared -and (-not (Test-PraOrdinalEqual $proofEntry.Operation 'Deprovision') -or -not $sourceEntry.IsShared)) -or
            ($item.RestoreTag -and -not [bool](Get-PraValue (Get-PraValue $sourceEntry 'Retention' $null) 'Enabled' $false)) -or
            (-not $item.RestoreShared -and -not $item.RestoreTag -and $null -eq (Get-PraValue $item 'CloudX500' $null))) { throw 'Finalize package does not match the AD operations it proves.' }
        # Optional (a package written by an earlier version has none): the X500 of the cloud mailbox, for a shared mailbox to restore or for a user mailbox that
        # the AD phase of the Recover restored (operation Recover in the proof).
        $cloudX500 = Get-PraValue $item 'CloudX500' $null
        if ($null -ne $cloudX500 -and ($cloudX500 -isnot [string] -or -not (Test-PraCloudX500Value $cloudX500) -or
            (-not $item.RestoreShared -and (-not (Test-PraOrdinalEqual $proofEntry.Operation 'Recover') -or [bool]$sourceEntry.IsShared)))) { throw 'Finalize package: invalid cloud X500 address.' }
        $seen[$item.ObjectGuid] = $true
    }
    $itemByGuid = New-Object 'Collections.Generic.Dictionary[string,object]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $items) { $itemByGuid[[string]$item.ObjectGuid] = $item }
    $authorised = New-Object 'Collections.Generic.List[object]'
    foreach ($record in $records) { if ($itemByGuid.ContainsKey([string]$record.ObjectGuid)) { $authorised.Add($record) } }
    if ($Identity -and $authorised.Count -ne 1) { throw "Identity '$Identity' is not authorised by this Finalize package." }
    $context.BatchId = Get-PraShortId ((Split-Path (Split-Path $path -Parent) -Leaf) -replace '^Finalize-', '')
    return @($authorised | ForEach-Object { [pscustomobject]@{ Record = $_; Item = $itemByGuid[[string]$_.ObjectGuid] } })
}

function Format-PraByteSize {
    param([long]$Bytes)
    if ($Bytes -ge 1MB) { return ('{0:0.0} MB' -f ($Bytes / 1MB)).Replace(',', '.') }
    if ($Bytes -ge 1KB) { return ('{0:0.0} KB' -f ($Bytes / 1KB)).Replace(',', '.') }
    return ('{0} bytes' -f $Bytes)
}

function Test-PraRunCanPrompt {
    <# True when a person can type an answer in this run: no -Force (unless -IgnoreForce), a host with a user, an input that is not redirected, no -NonInteractive on the command line of the process. #>
    param([switch]$IgnoreForce)
    if ($Force -and -not $IgnoreForce) { return $false }
    $state = Get-PraRunHostState
    foreach ($argument in $state.CommandLine) { if ($argument -match '(?i)\A(--?|/|[–—])noni') { return $false } }
    return ([bool]$state.UserInteractive -and -not [bool]$state.InputRedirected)
}

function Test-PraAuthEnabled {
    <# True when the shared secret is on: Transfer.Authenticate, or Transfer.RequireAuthentication (which implies it). #>
    return ([bool]$context.Config.Transfer.Authenticate -or [bool]$context.Config.Transfer.RequireAuthentication)
}

function Get-PraAuthKey {
    <#
    .SYNOPSIS
        The key of the shared secret for this run: Transfer.KeyFile, else the passphrase given with -AuthPassphrase, else the one typed now (asked once per run, twice when a file is written). $null when there is none.
    #>
    param([switch]$ForWriting)
    if ($null -ne $script:AuthKey) { return $script:AuthKey }
    $transfer = $context.Config.Transfer
    if ([string]$transfer.KeyFile) {
        $exposed = @(Get-PraKeyFileExposure -Path ([string]$transfer.KeyFile))
        if ($exposed.Count) { Write-PraItem -Context $context -Status Warn -Text ('The key file {0} can be read by other accounts ({1}). Restrict it to this account, SYSTEM and Administrators: icacls "{0}" /inheritance:r /grant:r *{2}:F *S-1-5-18:F *S-1-5-32-544:F' -f (ConvertTo-PraSafeText ([string]$transfer.KeyFile)), (($exposed | ForEach-Object { '*' + $_ }) -join ', '), [Security.Principal.WindowsIdentity]::GetCurrent().User.Value) }
        $script:AuthKey = [pscustomobject]@{ KeyFile = [string]$transfer.KeyFile; Passphrase = $null }; return $script:AuthKey
    }
    if ($null -ne $AuthPassphrase -and $AuthPassphrase.Length) { $script:AuthKey = [pscustomobject]@{ KeyFile = ''; Passphrase = $AuthPassphrase }; return $script:AuthKey }
    if (-not $script:AuthPrompted -and (Test-PraRunCanPrompt)) {
        $script:AuthPrompted = $true
        $typed = Read-Host -AsSecureString -Prompt 'Passphrase of the shared secret of the transfer files (not shown, not stored)'
        if ($typed.Length -and $ForWriting) {
            $again = Read-Host -AsSecureString -Prompt 'Type it again to be sure'
            if (-not (Test-PraAuthPassphraseEqual $typed $again)) { Write-PraItem -Context $context -Status Warn -Text 'The two passphrases are not the same: no authenticity file is written by this run.'; return $null }
        }
        if ($typed.Length) { $script:AuthKey = [pscustomobject]@{ KeyFile = ''; Passphrase = $typed }; return $script:AuthKey }
    }
    return $null
}

function Invoke-PraCleanupAction {
    <#
    .SYNOPSIS
        -Action Cleanup: lists what the tool left behind (finished batches, old logs, transcripts, reports, effective configurations, Preview folders, temporary files of the Exchange Online child) and, with -Mode Apply and the typed word, deletes it.
    #>
    $days = [int]$context.Config.Cleanup.OlderThanDays
    $found = Get-PraCleanupCandidate -Config $context.Config -OlderThanDays $days -ExcludePath @([string]$context.LogFile, [string]$context.TranscriptPath)
    foreach ($note in @($found.Notes)) { Write-PraItem -Context $context -Status Warn -Text $note }
    $apply = [bool]$context.AllowMutation
    if (-not @($found.Items).Count) {
        Write-PraItem -Context $context -Status Ok -Icon Batch -Text ('Nothing to clean up: no finished batch, log, report or leftover older than {0} day(s) (Cleanup.OlderThanDays) was found.' -f $days)
    }
    else {
        Write-PraItem -Context $context -Status Info -Icon Batch -Text ('{0} item(s) can be deleted, {1} in all (older than {2} day(s), Cleanup.OlderThanDays; a Preview folder and a temporary file of the Exchange Online child: 24 hours):' -f @($found.Items).Count, (Format-PraCleanupSize $found.TotalBytes), $days)
        Write-PraLog -Context $context -Level Sub -Message ('{0,-16} {1,8} {2,11}  {3}  [{4}]' -f 'Kind', 'Age (d)', 'Size', 'Path', 'Reason')
        $shown = 0
        foreach ($item in @($found.Items)) {
            $shown++
            if ($shown -gt 200) { Write-PraLog -Context $context -Level Debug -Message ('{0,-16} {1,8} {2,11}  {3}  [{4}]' -f $item.Kind, $item.AgeDays.ToString('0.0', [Globalization.CultureInfo]::InvariantCulture), (Format-PraCleanupSize $item.SizeBytes), (ConvertTo-PraSafeText ([string]$item.Path)), $item.Reason); continue }
            Write-PraLog -Context $context -Level Sub -Message ('{0,-16} {1,8} {2,11}  {3}  [{4}]' -f $item.Kind, $item.AgeDays.ToString('0.0', [Globalization.CultureInfo]::InvariantCulture), (Format-PraCleanupSize $item.SizeBytes), (ConvertTo-PraSafeText ([string]$item.Path)), $item.Reason)
        }
        if ($shown -gt 200) { Write-PraLog -Context $context -Level Sub -Message ('... and {0} more (all of them are in the log file)' -f ($shown - 200)) }
        Write-PraItem -Context $context -Status Info -Icon Batch -Text ('Total: {0} item(s), {1}.' -f @($found.Items).Count, (Format-PraCleanupSize $found.TotalBytes))
    }
    $keptBatches = @($found.Kept | Where-Object { $_.Path -match '[\\/](Batch|Finalize)-[0-9a-fA-F]{32}\z' })
    if ($keptBatches.Count) {
        Write-PraItem -Context $context -Status Info -Icon Batch -Text ('{0} batch folder(s) stay: a batch is listed only when it is finished (rolled back and verified, or nothing was written to Active Directory) and old enough. The reasons are in the log.' -f $keptBatches.Count)
        foreach ($item in $keptBatches) { Write-PraLog -Context $context -Level Detail -Message ('Cleanup kept | {0} | {1}' -f (ConvertTo-PraSafeText ([string]$item.Path)), $item.Reason) }
    }
    if (-not $apply) {
        if (@($found.Items).Count) { $context.NextSteps = @('Nothing was deleted. To delete the items listed above, run the same command with -Mode Apply: it asks you to type the word CLEANUP first.', (Get-PraCommandLine -ActionName 'Cleanup' -ModeName 'Apply')) }
        return
    }
    if (-not @($found.Items).Count) { return }
    $word = ''
    if (Test-PraRunCanPrompt -IgnoreForce) { $word = [string](Read-Host -Prompt ('Type {0} to delete the {1} item(s) listed above (anything else deletes nothing)' -f 'CLEANUP', @($found.Items).Count)) }
    else { Write-PraItem -Context $context -Status Warn -Text 'This run cannot ask for the typed word (no console, redirected input or -NonInteractive; -Force does not replace it): nothing was deleted. Run the command in an interactive console.' }
    if (-not (Test-PraOrdinalIgnoreCaseEqual $word.Trim() 'CLEANUP')) {
        $context.NoChangeMade = $true
        if ($word) { Write-PraItem -Context $context -Status Warn -Text 'The word typed is not CLEANUP: nothing was deleted.' }
        $context.NextSteps = @('Nothing was deleted. To delete the items listed above, run the command again and type the word CLEANUP when asked:', (Get-PraCommandLine -ActionName 'Cleanup' -ModeName 'Apply'))
        return
    }
    Write-PraApplyStarted -Context $context
    $context.ChangesStarted = $true
    $outcome = Invoke-PraCleanup -Config $context.Config -Item @($found.Items) -ConfirmationWord $word -OlderThanDays $days -ExcludePath @([string]$context.LogFile, [string]$context.TranscriptPath) -Context $context
    Write-PraItem -Context $context -Status Ok -Icon Batch -Text ('{0} item(s) deleted.' -f @($outcome.Deleted).Count)
    if (@($outcome.Skipped).Count) { Write-PraItem -Context $context -Status Warn -Text ('{0} item(s) were left: they are no longer candidates (changed since the list was made).' -f @($outcome.Skipped).Count) }
    if (@($outcome.Failed).Count) { Write-PraItem -Context $context -Status Warn -Text ('{0} item(s) could not be deleted (in use or no right): {1}.' -f @($outcome.Failed).Count, ((@($outcome.Failed | Select-Object -First 3) | ForEach-Object { ConvertTo-PraSafeText ([string]$_) }) -join '; ')) }
}

function Get-PraProtectPassphrase {
    <# The typed passphrase of the protection of the files at rest: asked once per run at a console (twice when this run writes files). $null when nobody can type it, or when the two entries differ. #>
    param([switch]$ForWriting)
    if ($script:ProtectPrompted -or -not (Test-PraRunCanPrompt)) { return $null }
    $script:ProtectPrompted = $true
    $typed = Read-Host -AsSecureString -Prompt 'Passphrase that protects the backups, proofs and packages (not shown, not stored)'
    if (-not $typed.Length) { return $null }
    if ($ForWriting) {
        $again = Read-Host -AsSecureString -Prompt 'Type it again to be sure'
        if (-not (Test-PraAuthPassphraseEqual $typed $again)) { Write-PraItem -Context $context -Status Warn -Text 'The two passphrases are not the same: no passphrase was set for this run.'; return $null }
    }
    return $typed
}

function Write-PraAuthFile {
    <# Writes the .auth file of a package or a retention proof when the shared secret is on. Never stops the run: a file that cannot be written is a warning that says what to do. Returns the path, or ''. #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$FileKind, [Parameter(Mandatory)][string]$BatchId, [Parameter(Mandatory)][string]$CreatedUtc, [Parameter(Mandatory)][string]$Sha256, [Parameter(Mandatory)][string]$What)
    if (-not (Test-PraAuthEnabled)) { return '' }
    try {
        $key = Get-PraAuthKey -ForWriting
        if ($null -eq $key) {
            Write-PraItem -Context $context -Status Warn -Text ('The shared secret is on (Transfer.Authenticate), but this run has no key: the {0} is written without its .auth file, and the other server will say that it cannot check it. Type the passphrase at a console, give -AuthPassphrase, or set Transfer.KeyFile (create the key file with: .\Invoke-PraRemoteMailbox.ps1 -NewAuthKeyFile <file>).' -f $What)
            return ''
        }
        $parameters = @{ Path = $Path; FileKind = $FileKind; Environment = [string]$context.Config.Environment; BatchId = $BatchId; CreatedUtc = $CreatedUtc; FileSha256 = $Sha256 }
        if ($key.KeyFile) { $parameters['KeyFile'] = $key.KeyFile } else { $parameters['Passphrase'] = $key.Passphrase }
        $written = Write-PraAuthSidecar @parameters
        Write-PraItem -Context $context -Status Ok -Icon Batch -Text ('Authenticity file written for the {0}: {1}' -f $What, $written) -Detail $written
        return $written
    }
    catch {
        Write-PraItem -Context $context -Status Warn -Text ('The authenticity file of the {0} could not be written ({1}): the {0} itself is complete. Check the key file or the passphrase, then write the file again by running the step again.' -f $What, (ConvertTo-PraSafeText ([string]$_.Exception.Message)))
        return ''
    }
}

function Test-PraAuthFile {
    <# The verdict on the .auth file of a package or a retention proof (Get-PraAuthVerdict) with the key of this run: Transfer.KeyFile, -AuthPassphrase or the passphrase typed at a console. #>
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][string]$FileKind, [Parameter(Mandatory)][string]$BatchId, [Parameter(Mandatory)][string]$CreatedUtc, [Parameter(Mandatory)][string]$Sha256, [Parameter(Mandatory)][string]$What)
    $enabled = Test-PraAuthEnabled
    $key = if ($enabled) { Get-PraAuthKey } else { $null }
    $parameters = @{ Path = $Path; FileKind = $FileKind; Environment = [string]$context.Config.Environment; BatchId = $BatchId; CreatedUtc = $CreatedUtc; Sha256 = $Sha256; What = $What; Enabled = $enabled; Required = [bool]$context.Config.Transfer.RequireAuthentication }
    if ($null -ne $key) { if ($key.KeyFile) { $parameters['KeyFile'] = $key.KeyFile } else { $parameters['Passphrase'] = $key.Passphrase } }
    return (Get-PraAuthVerdict @parameters)
}
function Write-PraBatchOrigin {
    <#
    .SYNOPSIS
        Compares a batch with the configuration and the domain of this run, warns for each difference, and stops the run before any write when the operator turned Transfer.RequireConfigMatch or Transfer.RequireSameDomain on.
        A Preview that would stop says so and puts the stop among the blockers of the Apply.
    #>
    param([Parameter(Mandatory)]$Source, [switch]$IdentityOnly, [switch]$DomainRead)
    $origin = Test-PraBatchOrigin -Context $context -Source $Source -IdentityOnly:$IdentityOnly -ResolveGroups:(-not $IdentityOnly)
    $context.BatchOrigin = $origin
    # The domain that the transfer package records, against the domain that this run has now read from its domain controller (a package without those keys is not compared).
    $packageDomain = @(if ($null -ne (Get-PraPackageIdentity)) { Get-PraIdentityDifference -Recorded (Get-PraPackageIdentity) -Current (Get-PraRunIdentity -Context $context) -What 'package' -Only @('DomainSid', 'DomainDnsRoot') })
    # A run that connected to Active Directory and still has no domain to compare with cannot say whether the package comes from this domain.
    $domainUnread = ''; $domainUnreadStop = ''
    if ($DomainRead -and $null -ne (Get-PraPackageIdentity)) {
        $recordedDomain = @(@([string](Get-PraValue (Get-PraPackageIdentity) 'DomainDnsRoot' ''), [string](Get-PraValue (Get-PraPackageIdentity) 'DomainSid' '')) | Where-Object { $_ })
        $runDomain = Get-PraRunIdentity -Context $context
        $kinds = @(@('DomainSid', 'SID'), @('DomainDnsRoot', 'DNS name'))
        $recordedKinds = @($kinds | Where-Object { [string](Get-PraValue (Get-PraPackageIdentity) $_[0] '') } | ForEach-Object { $_[1] })
        $runKinds = @($kinds | Where-Object { $runDomain.Contains($_[0]) } | ForEach-Object { $_[1] })
        $comparable = @($kinds | Where-Object { [string](Get-PraValue (Get-PraPackageIdentity) $_[0] '') -and $runDomain.Contains($_[0]) }).Count
        if ($recordedKinds.Count -and $runKinds.Count -and -not $comparable) {
            $domainUnread = 'This package records only the {0} of its domain ({1}), but this run could read only the {2} of the domain of its Active Directory server ({3}), so the two could not be compared. Check that the account can read the whole domain (the Detail line of the log says what could not be read), or use a package written by this version, then run the same command again. Transfer.RequireSameDomain = $true makes this a refusal.' -f ($recordedKinds -join ' and '), $recordedDomain[0], ($runKinds -join ' and '), (@($kinds | Where-Object { $runDomain.Contains($_[0]) } | ForEach-Object { [string]$runDomain[$_[0]] })[0])
            $domainUnreadStop = 'Transfer.RequireSameDomain is on and this run read only the {0} of the domain of its Active Directory server while the package records only the {1}, so it cannot check the domain that the package records' -f ($runKinds -join ' and '), ($recordedKinds -join ' and ')
        }
        elseif ($recordedDomain.Count -and -not $runKinds.Count) {
            $domainUnreadStop = 'Transfer.RequireSameDomain is on and this run could not read the domain of its Active Directory server, so it cannot check the domain that the package records'
            $domainUnread = 'This package records the domain {0}, but this run could not read the domain of its Active Directory server, so the two were not compared. Check that the server can be reached and that the account can read the domain (the Detail line of the log says why it could not be read), then run the same command again. Transfer.RequireSameDomain = $true makes this a refusal.' -f $recordedDomain[0]
        }
    }
    foreach ($line in @($origin.ConfigMatch) + @($origin.Identity) + $packageDomain + @($domainUnread | Where-Object { $_ })) { Write-PraItem -Context $context -Status Warn -Icon Config -Text $line }
    $transfer = $context.Config.Transfer
    $stops = New-Object 'Collections.Generic.List[string]'
    if (@($origin.ConfigMatch).Count -and [bool]$transfer.RequireConfigMatch) { $stops.Add('Transfer.RequireConfigMatch is on and the batch does not match this configuration (' + $origin.ConfigMatch[0] + ')') }
    if (@($origin.Identity).Count -and [bool]$transfer.RequireSameDomain) { $stops.Add('Transfer.RequireSameDomain is on and the batch comes from another tenant or domain (' + $origin.Identity[0] + ')') }
    if ($packageDomain.Count -and [bool]$transfer.RequireSameDomain) { $stops.Add('Transfer.RequireSameDomain is on: ' + $packageDomain[0].TrimEnd('.')) }
    if ($domainUnread -and [bool]$transfer.RequireSameDomain) { $stops.Add($domainUnreadStop) }
    Stop-PraBatchOrigin -Stop $stops.ToArray()
}

function Stop-PraBatchOrigin {
    <# An Apply stops, before any write, for the reasons given; a Preview says that the Apply would stop and keeps the reasons among the blockers of the Apply. #>
    param([string[]]$Stop = @())
    if (-not @($Stop).Count) { return }
    if ($context.AllowMutation) {
        $context.NoChangeMade = $true; $context.NextOnFailure = $true
        $context.NextSteps = @('Fix the configuration file or use the right batch, or turn the setting off in the configuration file, then run the Preview again:', (Get-PraCommandLine -ActionName $Action -PhaseName $(if ($Phase) { $Phase } else { '' }) -ModeName 'Preview' -BatchId $(if ($script:PackageArgument) { $script:PackageArgument } else { $Batch }) -KeepFilters))
        throw ('{0}. Nothing was changed.' -f ($Stop -join '; '))
    }
    Write-PraItem -Context $context -Status Warn -Icon Config -Text ('An Apply of this run would stop here, before it writes anything: {0}.' -f ($Stop -join '; '))
    $context.ApplyBlockers = @(Get-PraList $context 'ApplyBlockers') + @($Stop | ForEach-Object { 'make the batch and this configuration agree, or turn the matching setting off in the configuration file (' + $_ + ')' })
}

function Resolve-PraBatchServer {
    <#
    .SYNOPSIS
        The domain controller to connect to when this run has none configured and takes the one a batch names: checked BEFORE the connection, with the rights of the operator. A name that is not a host name is not used (the run discovers a domain
        controller itself); a name that the domain of this machine does not know is a warning (an Apply with Transfer.RequireConfigMatch stops before it connects).
    #>
    param([AllowEmptyString()][string]$Server = '')
    if (-not $Server) { return '' }
    $shape = Get-PraBatchServerFinding -Server $Server -InDomain 'Unknown'
    $inDomain = if ($shape.Use) { Test-PraServerInDomain -Context $context -Server $Server } else { 'Unknown' }
    $finding = Get-PraBatchServerFinding -Server $Server -InDomain $inDomain
    foreach ($line in @($finding.Findings)) { Write-PraItem -Context $context -Status Warn -Icon Directory -Text $line }
    if ($finding.Use -and (Test-PraOrdinalEqual $inDomain 'Unknown') -and [bool]$context.Config.Transfer.RequireConfigMatch) { Stop-PraBatchOrigin -Stop @('Transfer.RequireConfigMatch is on and the domain of this machine could not say whether the domain controller ' + (ConvertTo-PraSafeText $Server) + ' that the batch names is one of its domain controllers: set DomainController in the configuration file'); return '' }
    if (@($finding.Findings).Count -and [bool]$context.Config.Transfer.RequireConfigMatch) { Stop-PraBatchOrigin -Stop @('Transfer.RequireConfigMatch is on and the domain controller of the batch is not acceptable (' + $finding.Findings[0] + ')') }
    if ($finding.Use) { return $Server }
    return ''
}
function Test-PraFinalizeOrigin {
    <#
    .SYNOPSIS
        Where the Finalize loads its inputs: compares what the AD server wrote itself (the Convert backup, the Recover backup, the AD proof, with their checksum and raw files) with the originals kept here, by content, the same way
        for a package, an extracted folder, a folder copied by hand and a console import. Then the .auth rule for a folder. Warns; stops before any restore or AD connection only with Transfer.RequireLocalOriginal or Transfer.RequireAuthentication.
    #>
    param([Parameter(Mandatory)][string]$ManifestPath)
    $transfer = $context.Config.Transfer
    $folder = Split-Path $ManifestPath -Parent
    $loaded = New-Object 'Collections.Generic.List[object]'
    $receipt = $context.Proof.Receipt
    foreach ($pair in @(@($context.Source, 'Convert backup', [string]$context.Source.Data.BatchId), @($receipt, 'Recover backup', [string]$receipt.Data.BatchId))) {
        $backup = $pair[0]
        # The hashes recorded when the files were loaded and checked are the ones compared; a checksum file is hashed from disk.
        $candidates = @(@([string]$backup.Path, $pair[1], [string]$backup.Hash), @(([string]$backup.Path + '.sha256'), ($pair[1] + ' checksum'), ''))
        $raw = [string](Get-PraValue $backup.Data 'RawFile' '')
        if ($raw -and (Test-PraOrdinalEqual ([IO.Path]::GetFileName($raw)) $raw)) { $candidates += , @((Join-Path (Split-Path ([string]$backup.Path) -Parent) $raw), ($pair[1] + ' raw capture'), [string](Get-PraValue $backup.Data 'RawHash' '')) }
        foreach ($candidate in $candidates) { if ([IO.File]::Exists($candidate[0])) { $loaded.Add([pscustomobject]@{ Path = $candidate[0]; Role = $candidate[1]; BatchId = $pair[2]; Sha256 = $candidate[2] }) } }
    }
    foreach ($candidate in @(@([string]$context.Proof.Path, 'AD proof', [string]$context.Proof.Hash), @(([string]$context.Proof.Path + '.sha256'), 'AD proof checksum', ''))) { if ([IO.File]::Exists($candidate[0])) { $loaded.Add([pscustomobject]@{ Path = $candidate[0]; Role = $candidate[1]; BatchId = [string]$receipt.Data.BatchId; Sha256 = $candidate[2] }) } }
    $comparison = Get-PraFinalizeOriginalComparison -File $loaded.ToArray() -BackupFolder ([string]$context.Config.Storage.BackupFolder) -ExcludeFolder @($folder)
    $finding = Get-PraOriginalFinding -Comparison $comparison -RequireLocalOriginal:([bool]$transfer.RequireLocalOriginal)
    foreach ($line in @($finding.Information)) { Write-PraItem -Context $context -Status Info -Icon Batch -Text $line }
    foreach ($line in @($finding.Warnings)) { Write-PraItem -Context $context -Status Warn -Icon Batch -Text $line }
    $stops = New-Object 'Collections.Generic.List[string]'
    foreach ($line in @($finding.Refusals)) { $stops.Add($line) }
    # A folder that this run imported from a verified package, that a verified import left here, or that this server made, has its origin checked; a folder copied by hand cannot carry a .auth file.
    $verified = [bool]$script:PackageArgument
    if (-not $verified) { $verified = Test-PraVerifiedMarker -BackupFolder ([string]$context.Config.Storage.BackupFolder) -FolderPath $folder -ManifestSha256 (Get-PraHash $ManifestPath) -StateSha256 ([string]$context.Proof.Hash) }
    if (-not $verified) {
        if ([bool]$transfer.RequireAuthentication) { $stops.Add('Transfer.RequireAuthentication is on and this Finalize folder was copied by hand: no .auth file can come with a folder. Import the package (.zip and its .auth file) written by the cloud server instead') }
        elseif ([bool]$transfer.Authenticate) { Write-PraItem -Context $context -Status Warn -Icon Batch -Text 'The shared secret is on, and this Finalize folder was copied by hand: no .auth file can come with a folder, so its origin is not checked. Import the package (.zip and its .auth file) written by the cloud server to have it checked.' }
    }
    Stop-PraBatchOrigin -Stop $stops.ToArray()
}
function Get-PraWhereText {
    <# The licence group and the domain controller that a restore will use, for the question of the confirmation. #>
    $parts = @()
    $groups = @(Get-PraList (Get-PraValue $context 'BatchOrigin' $null) 'Groups')
    if ($groups.Count) { $parts += ('Licence group: {0}.' -f ((@($groups | ForEach-Object { ConvertTo-PraSafeText ([string]$_) })) -join '; ')) }
    if ([string]$context.Server) { $parts += ('Domain controller: {0}.' -f (ConvertTo-PraSafeText ([string]$context.Server))) }
    if (-not $parts.Count) { return '' }
    return (' ' + ($parts -join ' '))
}

function Publish-PraTransferPackage {
    <#
    .SYNOPSIS
        Hand-off: writes the ONE transfer package (ZIP + .sha256, in <Storage.BackupFolder>\Outbox) that the other server imports, and sets the
        next steps. The batch folders stay the source of truth; if the package cannot be written the run keeps its result, a warning explains it
        and the next steps fall back to the copy of the folders.
        -ReplaceOlder: a package of this very batch that an earlier run left in the Outbox folder is replaced by this one (see New-PraTransferPackage); used only by the run that finishes a batch again.
        -BatchIdentity: the package records the tenant and the domain of the batch that this run loaded (see Get-PraBatchIdentity), not only what this run read; used by the same run.
    #>
    param([Parameter(Mandatory)][string]$Kind, [Parameter(Mandatory)][string]$BatchId, [Parameter(Mandatory)][string[]]$Folders,
        [Parameter(Mandatory)][string]$NextAction, [string]$NextPhase = '', [Parameter(Mandatory)][string[]]$FallbackSteps, [switch]$ReplaceOlder, [switch]$BatchIdentity)
    $targetName = if ((Test-PraOrdinalIgnoreCaseEqual $Kind 'Finalize')) { 'AD' } else { 'cloud' }
    $context.CurrentOperation = 'Create-TransferPackage'; $context.CurrentIdentity = ''
    # A hand-over means that the batch is only half done: the objects are Pending (exit code 2, "done, next step required"), whether the package could be written or not.
    foreach ($row in $context.Rows) {
        if ((Test-PraOrdinalIn ([string]$row.FinalStatus) @('Success', 'AlreadyDone'))) { $row.FinalStatus = 'Pending'; $row.Detail = ([string]$row.Detail + (' | next: the {0} part' -f $targetName)).Trim(' ', '|') }
    }
    # This run is not the last one: what it did travels in the package, so that the last server can report on every object from end to end.
    $context.HandOff = $Kind
    $phaseFolder = [string](Get-PraValue $context 'PhaseWriteFolder' '')
    if ($phaseFolder -and -not [bool](Get-PraValue $context 'PhaseDataSaved' $false)) {
        $saved = ''
        try { $saved = Save-PraPhaseData -Context $context -Folder $phaseFolder -HandOff $Kind; $context.PhaseDataSaved = $true }
        catch { Write-PraLog -Context $context -Message ('The data for the global report could not be saved ({0}): the package is complete and the other server can go on, but its global report will say that this side is not available. To find the cause, check the rights on the batch folder with: Get-Acl -LiteralPath ''{1}'' | Format-List Owner, AccessToString  and the free space with: Get-PSDrive -PSProvider FileSystem' -f $_.Exception.Message, $phaseFolder.Replace("'", "''")) -Level Warning }
        # The cloud phase of a Recover also leaves its data in the batch of the AD rollback, so that the console can tell that its cloud part is done.
        if ($saved -and (Test-PraOrdinalIgnoreCaseEqual $Kind 'Finalize') -and $null -ne (Get-PraValue $context 'Proof' $null)) {
            try { $null = Copy-PraPhaseFile -Path $saved -Destination (Split-Path $context.Proof.Path -Parent) }
            catch { Write-PraLog -Context $context -Message ('The data of this phase could not be copied to the batch of the AD rollback ({0}).' -f $_.Exception.Message) -Level Detail }
        }
    }
    try {
        $name = Get-PraTransferPackageName -Kind $Kind -Environment $context.Config.Environment -BatchId $BatchId
        $command = Get-PraCommandLine -ActionName $NextAction -PhaseName $NextPhase -BatchId $name -KeepSelection -OtherServer
        # The objects of this run travel in the package as data (the console reads them); a command longer than the limit of the manifest is printed in the next steps only.
        $selectedIdentity = if (Test-PraSelectionNarrows) { Get-PraSelectionIdentity } else { '' }
        if ($selectedIdentity.Length -gt 1024) {
            Write-PraItem -Context $context -Status Warn -Icon Batch -Text 'The identity of this run is longer than 1024 characters: it is left out of the transfer package (the command below carries it), and the package keeps the scope when there is one.'
            $selectedIdentity = ''
            $selectedScope = Get-PraSelectionScope
        }
        else { $selectedScope = if ($selectedIdentity -or -not (Test-PraSelectionNarrows)) { '' } else { Get-PraSelectionScope } }
        $selection = @{ Identity = $selectedIdentity; Scope = $selectedScope }
        $package = New-PraTransferPackage -Kind $Kind -Environment $context.Config.Environment -BatchId $BatchId -Folders $Folders `
            -OutboxFolder (Join-Path $context.BackupFolder 'Outbox') -NextCommand $(if ($command.Length -le 1000) { $command } else { '' }) -ToolVersion $context.Version -Identity $(if (Test-PraOrdinalEqual $Kind 'Finalize') { Get-PraCarriedIdentity } elseif ($BatchIdentity) { Get-PraBatchIdentity } else { Get-PraRunIdentity -Context $context }) -Selection $selection -ReplaceOlder:$ReplaceOlder
        $context.TransferPackage = $package.Path; $context.TransferPackageKind = $Kind; $context.TransferPackageFingerprint = [string]$package.Fingerprint
        $context.TransferPackageIdentity = [string]$selection.Identity; $context.TransferPackageScope = [string]$selection.Scope
        $replaced = $package.Replaced
        $context.TransferPackageReplaced = ($null -ne $replaced -and [bool]$replaced.Existed)
        Write-PraItem -Context $context -Status Ok -Icon Batch -Text ('Transfer package {0} written ({1}, checksums verified)' -f $package.Name, (Format-PraByteSize $package.SizeBytes)) -Detail $package.Path
        if ($context.TransferPackageReplaced) {
            Write-PraItem -Context $context -Status Warn -Icon Batch -Text ('This package replaces the one that an earlier run wrote for this batch in the same place (the earlier one: fingerprint {0}, written {1}{2}). A copy of the earlier package that is already on the {3} server must be replaced by this one: use only this one.' -f $(if ($replaced.Fingerprint) { $replaced.Fingerprint } else { 'unknown' }), $(if ($replaced.CreatedUtc) { $replaced.CreatedUtc } else { 'at an unknown time' }), $(if ($replaced.AuthRemoved) { '; its .auth file was removed' } else { '' }), $targetName)
        }
        Write-PraItem -Context $context -Status Info -Icon Batch -Text ('Package fingerprint {0} (the start of its SHA-256). Read it to the operator of the {1} server by another channel than the one the package travels on: there, -ExpectedFingerprint {0} makes the import refuse any other package.' -f $package.Fingerprint, $targetName)
        $authFile = Write-PraAuthFile -Path $package.Path -FileKind ('Package:' + $Kind) -BatchId ([string]$package.BatchId) -CreatedUtc ([string]$package.CreatedUtc) -Sha256 ([string]$package.Sha256) -What 'transfer package'
        $copyText = if ($authFile) { 'Copy these three files, together in the same folder, to the {0} server (anywhere): {1}, {2} and {3}. Then run there:' -f $targetName, $package.Path, $package.Sidecar, $authFile }
            else { 'Copy these two files, together in the same folder, to the {0} server (anywhere): {1} and {2}. Then run there:' -f $targetName, $package.Path, $package.Sidecar }
        $verifyText = 'The fingerprint of this package is {0}. Read it to the operator of the {1} server by another channel than the one the package travels on; there, add -ExpectedFingerprint so that the import refuses any other package:' -f $package.Fingerprint, $targetName
        $context.NextSteps = @($copyText, $command, $verifyText, ($command + ' -ExpectedFingerprint ' + $package.Fingerprint))
        if ($context.TransferPackageReplaced) {
            $context.NextSteps = @(('This package replaces the one that this server wrote earlier for this batch. If a copy of the earlier package is already on the {0} server (the .zip, its .sha256 file and its .auth file), replace every one of those files with the new ones below, and never keep both. If the {0} server already imported the earlier package, its import of this one stops on the folder of the batch that it already holds: the message of that import gives the command that moves the folder aside, then the same command runs again.' -f $targetName)) + @($context.NextSteps)
        }
    }
    catch {
        Write-PraLog -Context $context -Message ('The transfer package could not be created ({0}). The folders are complete: copy them by hand as indicated below.' -f $_.Exception.Message) -Level Warning
        $context.NextSteps = @($FallbackSteps)
    }
}

function Resolve-PraTransferPackagePath {
    <# A -Batch value ending in .zip: a path, or a bare file name looked up in Inbox, then Outbox (under Storage.BackupFolder), then the current folder. #>
    param([Parameter(Mandatory)][string]$Value)
    if ($Value -match '[\/:]') {
        $candidate = Resolve-PraPath $Value 'Batch' (Get-Location).Path
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { throw "Transfer package not found: $candidate" }
        return $candidate
    }
    foreach ($folder in @((Join-Path $context.BackupFolder 'Inbox'), (Join-Path $context.BackupFolder 'Outbox'), (Get-Location).Path)) {
        $candidate = Join-Path $folder $Value
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
    throw "Transfer package $Value not found in $(Join-Path $context.BackupFolder 'Inbox'), in the Outbox folder or in the current folder: give its full path."
}

function Get-PraLeftoverFolderStep {
    <# The next steps of an import refused because a folder of the same batch is already in the backup folder and is not the package: the folder, what it may be, and the command that moves it aside and runs the step again. #>
    param([Parameter(Mandatory)][string]$Root, [Parameter(Mandatory)][string]$Name, [string]$Mode, [string]$Phase)
    $folder = Join-Path $Root $Name
    $aside = Join-Path $Root ('Refused-{0}-{1}' -f $Name, [DateTime]::UtcNow.ToString('yyyyMMddHHmmss', [Globalization.CultureInfo]::InvariantCulture))
    return @(('The folder {0} is already in the backup folder and is not the package you gave: it comes from an earlier import that was refused or stopped, from an older package of the same batch that this server already imported (the other server writes a new package when it finishes a batch again, and the new one replaces the older one), or from a copy made by hand. Nothing was changed.' -f $folder),
        'Look at it first. If it is the older package of this batch, or you did not put it there on purpose, move it aside (nothing is deleted: keep it as evidence; the package you gave carries the whole batch), then run the same command again:',
        ('Move-Item -LiteralPath {0} -Destination {1}' -f (ConvertTo-PraLiteral $folder), (ConvertTo-PraLiteral $aside)),
        (Get-PraCommandLine -ActionName $Action -PhaseName $(if ($Phase) { $Phase } else { '' }) -ModeName $Mode -BatchId $script:PackageArgument -KeepFilters))
}

function Undo-PraRunImport {
    <# A package that this run extracted is taken back when the run stops before it has loaded it (checks of the proof, the originals, the backup): the files it extracted and the markers it wrote are removed while they are still as it left them; a file that another run added or changed keeps its folder in place, with a warning. #>
    if ($null -eq $script:ImportUndo) { return }
    $undo = $script:ImportUndo; $script:ImportUndo = $null
    try {
        $result = Undo-PraImport -Undo $undo
        $gone = @($result.RemovedFolder)
        if ($gone.Count) {
            $script:ImportedFolders = @($script:ImportedFolders | Where-Object { -not (Test-PraOrdinalIn $_ $gone -IgnoreCase) })
            $inside = { param([string]$Path) foreach ($folder in $gone) { if ($Path -and (([IO.Path]::GetFullPath($Path).TrimEnd('\') + '\').StartsWith($folder.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase))) { return $true } }; return $false }
            if (& $inside ([string](Get-PraValue $context 'PhaseWriteFolder' ''))) { $context.PhaseWriteFolder = '' }
            $context.PhaseFolders = @(@(Get-PraList $context 'PhaseFolders') | Where-Object { -not (& $inside ([string]$_)) })
            Write-PraItem -Context $context -Status Info -Icon Batch -Text ('The package was taken back: the run stopped before it loaded it, so what this run extracted ({0}) was removed and nothing of it stays in the backup folder.' -f ((@($gone | ForEach-Object { [IO.Path]::GetFileName($_) })) -join ', '))
        }
        if (@($result.Kept).Count) { Write-PraItem -Context $context -Status Warn -Icon Batch -Text ('The package was not taken back completely: something other than this import added or changed these files or folders since it ran (another run on this server may use them), so they are left in place: {0}. Look at them before you import the package again.' -f ((@($result.Kept) | ForEach-Object { ConvertTo-PraSafeText $_ }) -join '; ')) }
        if (@($result.Failed).Count) { Write-PraItem -Context $context -Status Warn -Icon Batch -Text ('These files or folders of the refused package could not be removed: {0}. Move them aside by hand before you import the package again.' -f ((@($result.Failed) | ForEach-Object { ConvertTo-PraSafeText $_ }) -join '; ')) }
    }
    catch { $null = $_ }
}
function Test-PraSyncAvailable {
    <#
    .SYNOPSIS
        Proves, with the account that runs the tool, that the Entra Connect synchronisation requested by the configuration is possible: an authenticated
        read-only call to the ADSync module of EntraConnect.Server (PowerShell remoting, bounded time) or of this server. A bare WinRM connection test would not do: it does not authenticate.
    .DESCRIPTION
        Apply: when the check fails, the run STOPS here, before the confirmation and before any AD write (nothing is changed).
        Preview: the same check, reported as a warning that says why the synchronisation will not be possible and what to do.
    #>
    $sync = $context.Config.EntraConnect
    if (-not $sync.Sync) { return }
    $context.CurrentOperation = 'Check-EntraConnect'
    $answer = Test-PraSyncServer -Server ([string]$sync.Server)
    if ($answer.Ok) {
        Write-PraItem -Context $context -Status Ok -Icon Sync -Text ("Entra Connect: {0}, a {1} cycle runs after the AD changes" -f $answer.Reason, $sync.PolicyType)
        return
    }
    $message = 'Entra Connect sync will not be possible: {0}. Either fix that, or set EntraConnect.Sync = $false in the configuration file and run the synchronisation yourself after the AD changes.' -f $answer.Reason
    Write-PraLog -Context $context -Message ('Entra Connect check, technical message: {0}' -f $answer.Technical) -Level Detail
    # Refused before any change: the run reports no object (none was touched) and no global report, and the error names the run, not the last object looked at.
    if ($context.AllowMutation) { $context.NoChangeMade = $true; $context.CurrentIdentity = ''; throw ('{0} Nothing was changed.' -f $message) }
    Write-PraItem -Context $context -Status Warn -Icon Sync -Text $message -Detail $answer.Technical
    $fix = if ((Test-PraOrdinalEqual $answer.Kind 'Denied')) { 'give this account the rights named in the warning above' } else { 'fix the problem named in the warning above' }
    $context.ApplyBlockers = @(Get-PraList $context 'ApplyBlockers') + ('{0}, or set EntraConnect.Sync = $false in the configuration file and run the Entra Connect sync yourself after the AD changes' -f $fix)
}

function Test-PraCloudModuleAvailable {
    <#
    .SYNOPSIS
        Before any change, checks the cloud modules of this server: ExchangeOnlineManagement at the minimum version or later, and ONE version of Microsoft.Graph.Authentication
        and Microsoft.Graph.Users at the minimum version or later (Get-PraCloudModuleReport). The versions found, the minimum and the exact Install-Module command are in the message.
    .DESCRIPTION
        Apply, Check and phase Cloud (they sign in): the run STOPS here, with nothing changed. Preview of phase Both (it does not sign in): a warning.
    #>
    $context.CurrentOperation = 'Check-CloudModules'
    $report = Get-PraCloudModuleReport -MinExo ([string]$context.Config.Exo.MinModuleVersion) -AcceptedHash @(Get-PraList $context.Config.Security 'AcceptedModuleFileHashes')
    if ($report.Graph.Ok) { Write-PraGraphSkippedNotice -Context $context -Skipped @(Get-PraList $report.Graph 'Skipped') -UsedVersion ([string]$report.Graph.Version) }
    if ($report.Ok) {
        Write-PraItem -Context $context -Status Ok -Icon Cloud -Text ('Cloud modules: Microsoft Graph {0} (Authentication and Users), ExchangeOnlineManagement {1}' -f $report.Graph.Version, $report.Exo.Version)
        return
    }
    $text = $report.Messages -join ' '
    $signsIn = $context.AllowMutation -or (Test-PraOrdinalIgnoreCaseEqual $Action 'Check') -or (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Cloud')
    if ($signsIn) { $context.NoChangeMade = $true; $context.CurrentIdentity = ''; throw ('The cloud part cannot run on this server. {0} Nothing was changed.' -f $text) }
    Write-PraItem -Context $context -Status Warn -Icon Cloud -Text ('The cloud part will not be possible on this server. {0}' -f $text)
    $context.ApplyBlockers = @(Get-PraList $context 'ApplyBlockers') + 'install or update the cloud modules with the commands in the warning above'
}

function Get-PraRetentionProofFolder {
    <# The folders where a retention proof is looked for, as for a transfer package: Inbox, Outbox (under Storage.BackupFolder) and the folder of the Convert batch. #>
    $folders = @((Join-Path $context.BackupFolder 'Inbox'), (Join-Path $context.BackupFolder 'Outbox'))
    if ($null -ne $context.Source -and [string](Get-PraValue $context.Source 'Path' '')) { $folders += (Split-Path ([string]$context.Source.Path) -Parent) }
    return [string[]]$folders
}

function Get-PraRunHostState {
    <# What this process says about being interactive: the arguments of its command line, whether it has a user, whether its input is redirected. #>
    $redirected = $true
    try { $redirected = [Console]::IsInputRedirected } catch { $redirected = $true }
    return [pscustomobject]@{ CommandLine = [string[]]@([Environment]::GetCommandLineArgs()); UserInteractive = [bool][Environment]::UserInteractive; InputRedirected = [bool]$redirected }
}

function Test-PraRunCanSignIn {
    <# True when a person can answer an interactive sign-in in this run: no -Force, no -NonInteractive on the command line of the process (with one or two dashes, a slash, an en or em dash, or an abbreviation of at least -noni), a host with a user, and an input that is not redirected (the window starts the engine with its input closed). #>
    if ($Force) { return $false }
    $state = Get-PraRunHostState
    foreach ($argument in $state.CommandLine) { if ($argument -match '(?i)\A(--?|/|[–—])noni') { return $false } }
    return ([bool]$state.UserInteractive -and -not [bool]$state.InputRedirected)
}
function Save-PraRetentionProof {
    <#
    .SYNOPSIS
        Check -Expect Retained on a batch: writes the retention proof (the verdict of each object) in the Outbox folder, with its .sha256 file, for the AD server that cannot ask Exchange Online.
    #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Rows)
    if ($null -eq $context.Source -or -not $Batch -or -not $Rows.Count) { return }
    $objects = New-Object 'Collections.Generic.List[object]'
    $checked = 0
    foreach ($row in $Rows) {
        $verdict = [string](Get-PraValue $row 'RetentionVerdict' 'NotChecked')
        if (-not (Test-PraOrdinalEqual $verdict 'NotChecked')) { $checked++ }
        $objects.Add([pscustomobject]@{ ObjectGuid = [string]$row.ObjectGuid; Upn = [string]$row.UserPrincipalName; Verdict = $verdict })
    }
    if (-not $checked) { return }
    $context.CurrentOperation = 'Write-RetentionProof'; $context.CurrentIdentity = ''
    # The proof is for the other server: it goes to the Outbox of the backup folder of this server, also when the batch was read from a package in a temporary preview folder.
    $outbox = Join-Path ([string]$context.Config.Storage.BackupFolder) 'Outbox'
    try {
        $guids = @([string](Get-PraValue $context 'RetentionPolicyGuid' ''))
        $written = Write-PraRetentionProof -Folder $outbox -BatchId ([string]$context.Source.Data.BatchId) -SourceBackupHash ([string]$context.Source.Hash) -Environment ([string]$context.Config.Environment) -PolicyGuid $guids -Object $objects.ToArray() -Identity (Get-PraRunIdentity -Context $context)
        $withoutMailbox = @($objects | Where-Object { Test-PraOrdinalEqual $_.Verdict 'NoMailbox' }).Count
        Write-PraItem -Context $context -Status Ok -Icon Batch -Text ('Retention proof written: {0} of {1} object(s) covered{2} ({3})' -f $written.CoveredCount, $written.ObjectCount, $(if ($withoutMailbox) { ', {0} without a mailbox in Exchange Online (nothing to retain)' -f $withoutMailbox } else { '' }), $written.Path) -Detail $written.Path
        $next = Get-PraCommandLine -ActionName 'Recover' -PhaseName 'AD' -ModeName 'Preview' -BatchId (Get-PraShortId ([string]$context.Source.Data.BatchId)) -KeepSelection -OtherServer
        Write-PraItem -Context $context -Status Info -Icon Batch -Text ('Retention proof fingerprint {0} (the start of its SHA-256): the Recover on the AD server prints the fingerprint of the proof it accepts; they must be the same.' -f $written.Fingerprint)
        $authFile = Write-PraAuthFile -Path $written.Path -FileKind 'RetentionProof' -BatchId ([string]$context.Source.Data.BatchId) -CreatedUtc ($written.CreatedUtc.ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture)) -Sha256 ([string]$written.Sha256) -What 'retention proof'
        $copyProof = if ($authFile) { 'For the Recover on the AD server, copy these three files to its Backups\Inbox folder: {0}, {1} and {2}. The AD server accepts a proof for as many hours as its own Retention.ProofMaxAgeHours says (24 by default), so copy them soon. Then run there:' -f $written.Path, $written.Sidecar, $authFile }
            else { 'For the Recover on the AD server, copy these two files to its Backups\Inbox folder: {0} and {1}. The AD server accepts a proof for as many hours as its own Retention.ProofMaxAgeHours says (24 by default), so copy them soon. Then run there:' -f $written.Path, $written.Sidecar }
        $context.NextSteps = @(Get-PraList $context 'NextSteps') + @($copyProof, $next)
    }
    catch {
        Write-PraItem -Context $context -Status Warn -Icon Batch -Text ('The retention proof could not be written ({0}): the check itself is not affected.' -f $_.Exception.Message)
        $typedBatch = if ($script:PackageArgument) { $script:PackageArgument } else { $Batch }
        $context.NextSteps = @(Get-PraList $context 'NextSteps') + @(('To write the retention proof, make sure this account can write in the folder {0} (rights, free space), then run the same Check again:' -f $outbox), (Get-PraCommandLine -ActionName 'Check' -ModeName 'Preview' -BatchId $typedBatch -KeepFilters))
    }
}

function Write-PraRetentionNoMailbox {
    <#
    .SYNOPSIS
        Objects that Exchange Online has no mailbox for (active or inactive): a warning for each (the first ten, the others are in the log) and one for the count, unless the cloud part of the Convert is recorded as not completed for the object (then the log only). Nothing is retained for them; the Recover is not stopped.
    .PARAMETER Entry
        ObjectGuid and Upn of each object.
    #>
    param([AllowEmptyCollection()][object[]]$Entry = @())
    if (-not @($Entry).Count) { return }
    $done = $null
    try { $done = Get-PraConvertCloudDone -Folder (Split-Path ([string]$context.Source.Path) -Parent) -BatchId ([string]$context.Source.Data.BatchId) -Environment ([string]$context.Config.Environment) } catch { $done = $null }
    $visible = New-Object 'Collections.Generic.List[object]'
    foreach ($item in $Entry) {
        $completed = ($null -ne $done -and $done.Known -and $done.Done.Contains([string]$item.ObjectGuid))
        if ($null -eq $done -or -not $done.Known -or $completed) { $visible.Add($item) }
        else { Write-PraLog -Context $context -Message ('{0}: no mailbox in Exchange Online, and the cloud part of the Convert is not recorded as complete for it: nothing to retain' -f $item.Upn) -Level Detail }
    }
    $limit = 10; $shown = 0
    foreach ($item in $visible) {
        if ($shown -ge $limit) { Write-PraLog -Context $context -Message ('{0}: no mailbox in Exchange Online (active or inactive)' -f $item.Upn) -Level Detail; continue }
        $context.CurrentIdentity = [string]$item.ObjectGuid
        Write-PraItem -Context $context -Status Warn -Icon Cloud -Text ('{0}: Exchange Online has no mailbox for this object, active or inactive, and its mailbox is expected to be there after the Convert. Nothing is retained for it and the Recover goes on. Check that this is expected (Get-EXOMailbox -Identity ''{1}''; Get-EXOMailbox -InactiveMailboxOnly -Filter "UserPrincipalName -eq ''{1}''").' -f $item.Upn, ([string]$item.Upn).Replace("'", "''"))
        $shown++
    }
    $context.CurrentIdentity = ''
    if ($visible.Count) { Write-PraItem -Context $context -Status Warn -Icon Cloud -Text ('{0} object(s) have no mailbox in Exchange Online: nothing is retained for them{1}.' -f $visible.Count, $(if ($visible.Count -gt $shown) { ' (the others are named in the log)' } else { '' })) }
}

function Invoke-PraRetentionGate {
    <#
    .SYNOPSIS
        Recover, AD part: before the cloud mailboxes are removed, checks that the retention policy holds each mailbox that carries the retention tag (Retention.CheckBeforeRecover).
    .DESCRIPTION
        Read only. Exchange Online is asked wherever this run can ask it without a person (phase Both, a certificate sign-in) or with the person who runs it (phase AD at an interactive console, without -Force);
        the mailboxes that carry the tag are read in bulk (Test-PraRetentionCoverage). When Exchange Online answers, its answer decides and no retention proof is read. When it cannot be reached or asked on the AD part
        (no sign-in, no answer, throttling, the cloud modules missing, no person to sign in), the retention proof that a Check wrote on the cloud server stands in for it when it is intact, recent, of this batch and
        covers every object. Apply: a mailbox that the policy does not hold, or that cannot be checked, STOPS the run here, before the confirmation and before any change, unless -AcceptRetentionRisk was given (then a warning,
        the summary and the report say so). Preview: the same answer as warnings; the Apply is refused until it is fixed. Retention.CheckBeforeRecover = $false: no check, said once in a warning.
    #>
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Plans)
    if (-not [bool]$context.Config.Retention.CheckBeforeRecover) {
        Write-PraItem -Context $context -Status Warn -Icon Cloud -Text 'The retention check before a Recover is turned off (Retention.CheckBeforeRecover = $false in the configuration file): the mailboxes are removed from Exchange Online without checking that the retention policy holds them.'
        return
    }
    $context.CurrentOperation = 'Check-Retention'; $context.CurrentIdentity = ''
    if ($Plans.Count -and -not @($Plans | Where-Object { Test-PraPlanChange -Plan $_ }).Count) {
        Write-PraItem -Context $context -Status Info -Icon Cloud -Text ('Retention: this Recover changes nothing in Active Directory (the {0} object(s) are already in the state of the backup), so it removes no mailbox from Exchange Online and there is no retention to check. A rollback that is only partly done is checked in full.' -f $Plans.Count)
        return
    }
    $rows = New-Object 'Collections.Generic.List[object]'
    foreach ($plan in $Plans) {
        if (Test-PraOrdinalEqual $plan.Operation 'AlreadyRecovered') { continue }
        if (Test-PraRetentionCheckRecord -Record $plan.Row.BackupRec -PreserveCloudMailbox ([bool]$plan.Row.PreserveCloudMailbox)) { $rows.Add($plan.Row) }
    }
    if (-not $rows.Count) {
        Write-PraItem -Context $context -Status Info -Icon Cloud -Text ('Retention: none of the {0} object(s) carries the retention tag, so there is no retention to check before the mailboxes are removed.' -f $Plans.Count)
        return
    }
    $cloudNotDone = @()
    try {
        $doneInfo = Get-PraConvertCloudDone -Folder (Split-Path ([string]$context.Source.Path) -Parent) -BatchId ([string]$context.Source.Data.BatchId) -Environment ([string]$context.Config.Environment)
        if ($null -ne $doneInfo -and $doneInfo.Known) { $cloudNotDone = @($rows | Where-Object { -not $doneInfo.Done.Contains([string]$_.ObjectGuid) }) }
    } catch { $cloudNotDone = @() }
    if ($cloudNotDone.Count) {
        Write-PraItem -Context $context -Status Info -Icon Cloud -Text ('Retention: the Exchange Online part of the Convert is not recorded as complete for {0} of the {1} object(s) that carry the retention tag. They are checked like the others, on purpose: the licence group that the Convert adds gives a mailbox as soon as Entra Connect has synchronised, with or without that part, and the Recover removes the licence again. When Exchange Online has no mailbox for an object, the check says so (no mailbox, nothing to retain) and the Recover goes on.' -f $cloudNotDone.Count, $rows.Count)
    }
    $needGraph = -not (Test-PraOrdinalIgnoreCaseEqual ([string]$context.Config.Cloud.IdentityCheck) 'Off')
    $report = Get-PraCloudModuleReport -MinExo ([string]$context.Config.Exo.MinModuleVersion) -AcceptedHash @(Get-PraList $context.Config.Security 'AcceptedModuleFileHashes')
    $modulesOk = $report.Exo.Ok -and ($report.Graph.Ok -or -not $needGraph)
    $isAd = (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'AD')
    $certificate = [bool][string]$context.Config.Cloud.AppId
    $canAsk = $modulesOk -and ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Both') -or $certificate -or ($isAd -and (Test-PraRunCanSignIn)))
    $script:RetentionProofReason = ''; $script:RetentionProofRoute = $false; $script:RetentionProof = $null; $script:RetentionProofMissing = @()
    if ($canAsk) {
        Import-Module (Join-Path $PSScriptRoot 'module\PRA.Cloud.psm1') -Force -ErrorAction Stop
        $keepSession = $context.AllowMutation -and (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Both')
        $answer = Test-PraRetentionCoverage -Context $context -Rows $rows.ToArray() -CloseSession:(-not $keepSession)
    }
    else {
        $unavailable = if (-not $modulesOk) { 'The cloud modules of this server cannot check the retention. ' + ($report.Messages -join ' ') }
            else { 'This run cannot sign in to Exchange Online by itself: the configuration has no certificate sign-in (Cloud.AppId), and no person can answer a sign-in (-Force, or no interactive console).' }
        $answer = [pscustomobject]@{ Checked = 0; Covered = 0; NoMailbox = 0; NoMailboxList = @(); NotCovered = @(); StopReason = $unavailable; CouldNotAsk = $true
            Unverified = @(foreach ($row in $rows) { [pscustomobject]@{ ObjectGuid = [string]$row.ObjectGuid; Upn = [string]$row.UserPrincipalName; Reason = $unavailable } }) }
    }
    $context.CurrentOperation = 'Check-Retention'; $context.CurrentIdentity = ''
    $notCovered = @($answer.NotCovered); $unverified = @($answer.Unverified)
    $couldNotAsk = [bool](Get-PraValue $answer 'CouldNotAsk' $false)
    $viaProof = $false; $coveredCount = [int](Get-PraValue $answer 'Covered' 0); $noMailboxCount = [int](Get-PraValue $answer 'NoMailbox' 0); $proofKinds = @{ Unverified = 0; NotChecked = 0; NotListed = 0 }
    if ($isAd -and $couldNotAsk -and -not $notCovered.Count) {
        $script:RetentionProofRoute = $true
        $context.RetentionRoute = 'retention proof (this run could not ask Exchange Online)'
        if ([bool]$context.Config.Retention.RequireLiveCheck) {
            $proof = [pscustomobject]@{ Found = $false; Complete = $false; Refusal = 'LiveCheck'; Reason = 'Retention.RequireLiveCheck is on: only a live answer of Exchange Online is accepted, and this run could not ask it'; Path = ''; Sha256 = ''; Blocked = @(); Missing = [string[]]@(); NoMailbox = @(); PolicyGuid = [string[]]@(); RefusedPath = ''; FutureDated = $false; Duplicates = 0; Ignored = [string[]]@(); IgnoreNotApplied = ''; Candidates = 0; Proofs = @() }
        }
        else {
            $proof = Get-PraRetentionProof -Folder (Get-PraRetentionProofFolder) -BatchId ([string]$context.Source.Data.BatchId) -Environment ([string]$context.Config.Environment) -MaxAgeHours ([int]$context.Config.Retention.ProofMaxAgeHours) -Row $rows.ToArray() -SourceBackupHash ([string]$context.Source.Hash) -PolicyGuid ([string]$context.Config.Retention.PolicyGuid) -IgnoreProof ([string]$IgnoreProof)
        }
        if ($IgnoreProof) {
            if ([bool]$context.Config.Retention.RequireLiveCheck) { Write-PraItem -Context $context -Status Warn -Icon Cloud -Text '-IgnoreProof has no effect in this run: Retention.RequireLiveCheck is on, so no retention proof is read at all.' }
            elseif (@($proof.Ignored).Count) {
                $context.IgnoredProof = (@($proof.Ignored) -join '; ')
                foreach ($skipped in @($proof.Ignored)) {
                    Write-PraItem -Context $context -Status Warn -Icon Cloud -Text ('The retention proof {0} is skipped for this run (-IgnoreProof): it is treated as if the file was not there. The other proofs and the live check are not affected; this is recorded in the log, the summary and the report.' -f (ConvertTo-PraSafeText ([string]$skipped)))
                    Add-PraOverride -Context $context -Id 'IgnoreProof' -Count 1 -Text ('Retention proof skipped for this run (-IgnoreProof): {0}' -f (ConvertTo-PraSafeText ([IO.Path]::GetFileName([string]$skipped))))
                }
            }
            elseif ([string]$proof.IgnoreNotApplied) { Write-PraItem -Context $context -Status Warn -Icon Cloud -Text ('-IgnoreProof names the retention proof {0}, which this run can use: it is not skipped. Only a proof that this run refuses (damaged, of another batch, too old, ...) can be skipped, so that an older proof never stands in for a usable newer one.' -f (ConvertTo-PraSafeText ([string]$proof.IgnoreNotApplied))) }
            else { Write-PraItem -Context $context -Status Warn -Icon Cloud -Text ('-IgnoreProof {0} names no retention proof of this batch in the Inbox, Outbox or batch folders that this run refuses: nothing was skipped. Give the file name as it appears in the folder (RetentionProof-<batch>-<time>.json).' -f (ConvertTo-PraSafeText $IgnoreProof)) }
        }
        $script:RetentionProof = $proof
        if ($proof.Found -and $proof.Complete) {
            $turnedDown = ''
            $proofCreated = $proof.CreatedUtc.ToUniversalTime().ToString('o', [Globalization.CultureInfo]::InvariantCulture)
            $authVerdict = Test-PraAuthFile -Path ([string]$proof.Path) -FileKind 'RetentionProof' -BatchId ([string]$context.Source.Data.BatchId) -CreatedUtc $proofCreated -Sha256 ([string]$proof.Sha256) -What 'retention proof'
            if ($authVerdict.Info) { Write-PraItem -Context $context -Status Info -Icon Cloud -Text $authVerdict.Info }
            if ($authVerdict.Warn) { Write-PraItem -Context $context -Status Warn -Icon Cloud -Text $authVerdict.Warn }
            $turnedKind = 'Authenticity'
            if ($authVerdict.Refuse) { $turnedDown = $authVerdict.Warn }
            $proofDifferences = @(Get-PraIdentityDifference -Recorded $proof -Current (Get-PraRunIdentity -Context $context) -What 'retention proof')
            foreach ($line in $proofDifferences) { Write-PraItem -Context $context -Status Warn -Icon Config -Text $line }
            if ($proofDifferences.Count -and [bool]$context.Config.Transfer.RequireSameDomain -and -not $turnedDown) { $turnedDown = 'Transfer.RequireSameDomain is on: ' + $proofDifferences[0]; $turnedKind = 'Identity' }
            if ($turnedDown) {
                $proof.Found = $false; $proof.Complete = $false; $proof.Refusal = $turnedKind; $proof.Reason = ('{0}: {1}' -f $proof.Path, $turnedDown); $proof.RefusedPath = [string]$proof.Path
            }
        }
        if ($proof.Found -and $proof.Complete) {
            $item = $proof.Proofs[0]
            $accepted = [pscustomobject]@{ Path = [string]$item.Path; Sha256 = [string]$item.Sha256; CreatedUtc = $item.CreatedUtc; PolicyGuid = [string[]]@($item.PolicyGuid); ObjectCount = [int]$item.ObjectCount }
            $hours = ([DateTime]::UtcNow - $item.CreatedUtc).TotalHours.ToString('0.#', [Globalization.CultureInfo]::InvariantCulture)
            $policyNamed = if ([string]$context.Config.Retention.PolicyGuid) { '' } else { ' (policy {0}, as the proof names it: Retention.PolicyGuid is not set on this server)' -f $(if (@($accepted.PolicyGuid).Count) { @($accepted.PolicyGuid) -join ', ' } else { 'none recorded' }) }
            Write-PraItem -Context $context -Status Ok -Icon Cloud -Text ('Retention: accepted from the retention proof {0} ({1} hours old, written by a Check on the cloud server): the {2} object(s) that carry the retention tag are covered or have no mailbox to retain{3}' -f [IO.Path]::GetFileName($accepted.Path), $hours, $rows.Count, $policyNamed)
            $detail = 'SHA-256 {0}, created {1} UTC, policy {2}, {3} object(s)' -f $accepted.Sha256, $accepted.CreatedUtc.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture), $(if (@($accepted.PolicyGuid).Count) { @($accepted.PolicyGuid) -join ', ' } else { '(none recorded)' }), $accepted.ObjectCount
            $signInFailed = [bool](Get-PraValue $answer 'SignInFailed' $false)
            Write-PraItem -Context $context -Status $(if ($signInFailed) { 'Warn' } else { 'Info' }) -Icon Cloud -Text ('Exchange Online could not be asked by this run: {0} The proof: {1}.' -f ([string]$answer.StopReason).Trim(), $detail)
            $context.RetentionProofAccepted = [object[]]@($accepted)
            Write-PraLog -Context $context -Message ('Retention proof accepted: {0} | SHA-256 {1} | created {2} UTC | policy {3} | {4} object(s) | live check: {5}' -f $accepted.Path, $accepted.Sha256, $accepted.CreatedUtc.ToString('yyyy-MM-dd HH:mm:ss', [Globalization.CultureInfo]::InvariantCulture), (@($accepted.PolicyGuid) -join ','), $accepted.ObjectCount, ([string]$answer.StopReason -replace '\s+', ' ')) -Level Detail
            if ($proof.Duplicates) { Write-PraLog -Context $context -Message ('{0} copy(ies) of the retention proof were found in the folders and counted once' -f $proof.Duplicates) -Level Detail }
            Write-PraItem -Context $context -Status Info -Icon Cloud -Text ('Retention proof used: {0}, fingerprint {1}, {2} hours old, {3} of {4} object(s) covered or without a mailbox in the proof, {5} object(s) needed by this Recover. Route: the proof stood in for the live answer of Exchange Online.' -f [IO.Path]::GetFileName($accepted.Path), (Format-PraFingerprint $accepted.Sha256), $hours, ([int]$proof.CoveredCount + [int]$proof.NoMailboxCount), [int]$accepted.ObjectCount, $rows.Count)
            Write-PraLog -Context $context -Message ('Retention proof route: fingerprint {0} | folder {1} | {2} hours old | policy named in the configuration: {3}' -f (Format-PraFingerprint $accepted.Sha256), (Split-Path $accepted.Path -Parent), $hours, $(if ([string]$context.Config.Retention.PolicyGuid) { 'yes' } else { 'no' })) -Level Detail
            if (-not $certificate) { Write-PraItem -Context $context -Status Warn -Icon Cloud -Text 'The retention proof stood in for a live answer because this configuration has no certificate sign-in (Cloud.AppId and Cloud.CertificateThumbprint): the proof is a file that anyone who can write to the Inbox or Outbox folder can make. Set the certificate sign-in so that this server asks Exchange Online itself, or set Retention.RequireLiveCheck = $true to refuse the proof route.' }
            if ($Force -and -not $certificate -and -not $script:FromWindow) { Write-PraItem -Context $context -Status Warn -Icon Cloud -Text 'The retention proof stood in for a live answer because -Force was given: without -Force, a console run signs in to Exchange Online and the answer is live. Run the Recover at a console without -Force, or use the certificate sign-in, to ask Exchange Online yourself.' }
            if (-not [string]$context.Config.Retention.PolicyGuid) { Write-PraItem -Context $context -Status Warn -Icon Cloud -Text ('Retention.PolicyGuid is empty, so a proof that names any retention policy is accepted. Put the GUID of your retention policy in Retention.PolicyGuid on both servers (read it with: {0}).' -f $(if ([string]$context.Config.Retention.PolicyName) { 'Connect-IPPSSession; (Get-RetentionCompliancePolicy -Identity {0}).Guid' -f (ConvertTo-PraLiteral ([string]$context.Config.Retention.PolicyName)) } else { 'Connect-IPPSSession; Get-RetentionCompliancePolicy | Format-Table Name,Guid' })) }
            if ($AcceptRetentionRisk) { Write-PraItem -Context $context -Status Info -Icon Cloud -Text '-AcceptRetentionRisk was given and is not needed: the retention proof covers every mailbox.' }
            Write-PraRetentionNoMailbox -Entry @($proof.NoMailbox)
            return
        }
        $shownBlocked = 0
        $says = @{ NotCovered = 'says that the retention policy does not hold this mailbox'; Unverified = 'says that the retention of this mailbox could not be checked when the proof was written'; NotChecked = 'says that this mailbox was not checked when the proof was written (the Check stopped before it)'; NotListed = 'does not list this mailbox' }
        foreach ($entry in @($proof.Blocked)) {
            if ($shownBlocked -ge 10) { Write-PraLog -Context $context -Message ('{0}: the newest retention proof {1} {2}' -f $entry.Upn, $entry.Proof, $says[[string]$entry.Verdict]) -Level Detail; continue }
            $context.CurrentIdentity = [string]$entry.ObjectGuid
            Write-PraItem -Context $context -Status Warn -Icon Cloud -Text ('{0}: the newest retention proof {1} {2}.' -f $entry.Upn, $entry.Proof, $says[[string]$entry.Verdict])
            $shownBlocked++
        }
        $context.CurrentIdentity = ''
        if (@($proof.Blocked).Count) { Write-PraItem -Context $context -Status Warn -Icon Cloud -Text 'Only the newest retention proof counts: an older proof never completes it.' }
        $script:RetentionProofReason = if ($proof.Reason) { [string]$proof.Reason } else { 'no usable retention proof' }
        if ($proof.Missing.Count) { Write-PraLog -Context $context -Message ('Retention proof {0}: not covered or not in it: {1}' -f [IO.Path]::GetFileName($proof.Path), ($proof.Missing -join ', ')) -Level Detail }
        $script:RetentionProofMissing = @($proof.Blocked)
        if ($proof.Found) {
            # A proof that was read and does not cover every object is the answer: its verdicts are the counts and the words.
            $viaProof = $true
            $notCovered = @(@($proof.Blocked) | Where-Object { Test-PraOrdinalEqual ([string]$_.Verdict) 'NotCovered' } | ForEach-Object { [pscustomobject]@{ ObjectGuid = [string]$_.ObjectGuid; Upn = [string]$_.Upn; Reason = ('the newest retention proof {0} {1}' -f $_.Proof, $says['NotCovered']) } })
            $unverified = @(@($proof.Blocked) | Where-Object { -not (Test-PraOrdinalEqual ([string]$_.Verdict) 'NotCovered') } | ForEach-Object { [pscustomobject]@{ ObjectGuid = [string]$_.ObjectGuid; Upn = [string]$_.Upn; Reason = ('the newest retention proof {0} {1}' -f $_.Proof, $says[[string]$_.Verdict]) } })
            foreach ($kind in @('Unverified', 'NotChecked', 'NotListed')) { $proofKinds[$kind] = @(@($proof.Blocked) | Where-Object { Test-PraOrdinalEqual ([string]$_.Verdict) $kind }).Count }
            $noMailboxCount = @($proof.NoMailbox).Count
            $coveredCount = [Math]::Max(0, $rows.Count - @($proof.Blocked).Count - $noMailboxCount)
        }
    }
    $withoutMailbox = if ($viaProof) { @($proof.NoMailbox) } else { Get-PraValue $answer 'NoMailboxList' @() }
    Write-PraRetentionNoMailbox -Entry @($withoutMailbox)
    $bad = $notCovered.Count + $unverified.Count
    $without = if ($noMailboxCount) { ' ({0} without a mailbox in Exchange Online: nothing to retain, see the warnings above)' -f $noMailboxCount } else { '' }
    if (-not $bad) {
        if (-not $viaProof -and -not $script:RetentionProofRoute) {
            $context.RetentionRoute = 'live answer of Exchange Online'
            Write-PraItem -Context $context -Status Info -Icon Cloud -Text 'Retention route: Exchange Online answered live; no retention proof was read.'
        }
        Write-PraItem -Context $context -Status Ok -Icon Cloud -Text ('Retention: the retention policy holds the {0} mailbox(es) that carry the retention tag{1}' -f $coveredCount, $without)
        if ($AcceptRetentionRisk) { Write-PraItem -Context $context -Status Info -Icon Cloud -Text '-AcceptRetentionRisk was given and is not needed: every mailbox is held.' }
        return
    }
    $lines = New-Object 'Collections.Generic.List[string]'
    foreach ($entry in $notCovered) { $lines.Add(('Retention not covered | {0} | {1}' -f $entry.Upn, $entry.Reason)) }
    foreach ($entry in $unverified) { $lines.Add(('Retention not checked | {0} | {1}' -f $entry.Upn, $entry.Reason)) }
    Write-PraLog -Context $context -Lines $lines.ToArray() -Level Detail
    $shorten = { param([string]$Text) if ($Text.Length -gt 300) { $Text.Substring(0, 300) + '...' } else { $Text } }
    $limit = 10; $shown = 0
    # The mailboxes concerned are named in the warning: the first ten, then how many more (the full list is in the log).
    $namesOf = { param($Items) $names = @(@($Items) | ForEach-Object { [string]$_.Upn }); $text = (@($names | Select-Object -First 10) -join ', '); if ($names.Count -gt 10) { $text += (' and {0} more (the full list is in the log)' -f ($names.Count - 10)) }; $text }
    if (-not $viaProof) {
        foreach ($entry in $notCovered) {
            if ($shown -ge $limit) { break }
            $context.CurrentIdentity = [string]$entry.ObjectGuid
            Write-PraItem -Context $context -Status Warn -Icon Cloud -Text ('{0}: the retention policy does not hold this mailbox. {1}' -f $entry.Upn, (& $shorten ([string]$entry.Reason)))
            $shown++
        }
    }
    $context.CurrentIdentity = ''
    if ($viaProof) {
        if ([string]$answer.StopReason) { Write-PraItem -Context $context -Status Warn -Icon Cloud -Text ('Exchange Online could not be asked by this run ({0}), so the newest retention proof was read.' -f (& $shorten (([string]$answer.StopReason).Trim().TrimEnd('.')))) }
    }
    elseif ([string]$answer.StopReason) {
        Write-PraItem -Context $context -Status Warn -Icon Cloud -Text ('The retention of {0} mailbox(es) could not be checked: {1}' -f $unverified.Count, (& $shorten ([string]$answer.StopReason)))
        Write-PraItem -Context $context -Status Warn -Icon Cloud -Text ('Mailboxes concerned ({0}): {1}.' -f $unverified.Count, (& $namesOf $unverified))
    }
    else {
        foreach ($entry in $unverified) {
            if ($shown -ge $limit) { break }
            $context.CurrentIdentity = [string]$entry.ObjectGuid
            Write-PraItem -Context $context -Status Warn -Icon Cloud -Text ('{0}: the retention of this mailbox could not be checked. {1}' -f $entry.Upn, (& $shorten ([string]$entry.Reason)))
            $shown++
        }
        $context.CurrentIdentity = ''
    }
    if ($bad -gt $shown -and -not $viaProof -and -not [string]$answer.StopReason) { Write-PraItem -Context $context -Status Info -Icon Cloud -Text ('{0} more mailbox(es) are listed in the log.' -f ($bad - $shown)) }
    if ($viaProof) {
        $kinds = ''
        if ($proofKinds.Unverified) { $kinds += (', {0} unverified (the Check could not check them)' -f $proofKinds.Unverified) }
        if ($proofKinds.NotChecked) { $kinds += (', {0} not checked (the Check stopped before them)' -f $proofKinds.NotChecked) }
        if ($proofKinds.NotListed) { $kinds += (', {0} not in the proof' -f $proofKinds.NotListed) }
        $summary = '{0} mailbox(es) held, {1} not held by the retention policy{2}{3}' -f $coveredCount, $notCovered.Count, $kinds, $without
    }
    else { $summary = '{0} mailbox(es) held, {1} not held by the retention policy, {2} not checked{3}' -f $coveredCount, $notCovered.Count, $unverified.Count, $without }
    if ($script:RetentionProofRoute) { Write-PraItem -Context $context -Status Warn -Icon Cloud -Text ('No retention proof stands in for the check: {0}.' -f $script:RetentionProofReason) }
    if ($AcceptRetentionRisk) {
        Write-PraItem -Context $context -Status Warn -Icon Cloud -Text ('Retention risk accepted for this run (-AcceptRetentionRisk). {0}. The {1} mailbox(es) that are not held or not checked are removed from Exchange Online without a retention hold of the policy.' -f $summary, $bad)
        Add-PraOverride -Context $context -Id 'AcceptRetentionRisk' -Count ([int]$bad) -Text ('Retention check before Recover: {0} mailbox(es) not held or not checked, accepted for this run (-AcceptRetentionRisk)' -f $bad)
        return
    }
    $shortBatch = Get-PraShortId ([string]$context.Source.Data.BatchId)
    $check = (Get-PraCommandLine -ActionName 'Check' -ModeName 'Preview' -BatchId $shortBatch -KeepSelection -OtherServer:$script:RetentionProofRoute) + ' -Expect Retained'
    $typedBatch = if ($script:PreviewPackage) { $script:PreviewPackage } elseif ($script:PackageArgument) { $script:PackageArgument } else { $Batch }
    $again = Get-PraCommandLine -ActionName 'Recover' -PhaseName $(if ($Phase) { $Phase } else { '' }) -ModeName 'Preview' -BatchId $typedBatch -KeepFilters
    $anyway = (Get-PraCommandLine -ActionName 'Recover' -PhaseName $(if ($Phase) { $Phase } else { '' }) -ModeName 'Apply' -BatchId $typedBatch -KeepFilters) + ' -AcceptRetentionRisk'
    $refusal = if ($script:RetentionProofRoute -and $null -ne $script:RetentionProof) { [string]$script:RetentionProof.Refusal } else { '' }
    $proofRoute = [bool]($script:RetentionProofRoute -and $null -ne $script:RetentionProof)
    $proofPolicy = if ($proofRoute) { (@($script:RetentionProof.PolicyGuid) -join ', ') } else { '' }
    if (-not $proofPolicy) { $proofPolicy = 'none recorded' }
    $damagedPath = if ($proofRoute) { [string](Get-PraValue $script:RetentionProof 'RefusedPath' '') } else { '' }
    $inboxFolder = Join-Path $context.BackupFolder 'Inbox'
    $policyName = [string]$context.Config.Retention.PolicyName
    $lookup = if ($policyName) { 'Connect-IPPSSession; (Get-RetentionCompliancePolicy -Identity {0}).Guid' -f (ConvertTo-PraLiteral $policyName) } else { 'Connect-IPPSSession; Get-RetentionCompliancePolicy | Format-Table Name,Guid' }
    if (-not $context.AllowMutation) {
        Write-PraItem -Context $context -Status Warn -Icon Cloud -Text ('{0}. The Apply will be refused as things stand.' -f $summary)
        $blocker = if ($proofRoute -and (Test-PraOrdinalEqual $refusal 'CopyAgain')) { 'copy both files of the newest retention proof again from the Backups\Outbox folder of the cloud server to {0}{1} ({2}); an older proof never stands in for it, and run the Check again on the cloud server if the files are damaged at the source ({3}), or add -AcceptRetentionRisk to the Apply command to go on anyway for this one run' -f $inboxFolder, $(if ($damagedPath) { ', and delete the damaged copy at ' + $damagedPath } else { '' }), $script:RetentionProofReason, $check }
            elseif ($proofRoute -and (Test-PraOrdinalEqual $refusal 'Clock')) { 'compare the clocks of the two servers (Get-Date on each: the newest retention proof is dated in the future), then run the Check again on the cloud server ({0}), or add -AcceptRetentionRisk to the Apply command to go on anyway for this one run' -f $check }
            elseif ($proofRoute -and (Test-PraOrdinalEqual $refusal 'PolicyMismatch')) { 'align Retention.PolicyGuid on the two servers (the newest retention proof names the policy {0}, this server has {1}; read the GUID with: {2}), then run the full Check again on the cloud server ({3}), or add -AcceptRetentionRisk to the Apply command to go on anyway for this one run' -f $proofPolicy, [string]$context.Config.Retention.PolicyGuid, $lookup, $check }
            elseif ($proofRoute -and (Test-PraOrdinalEqual $refusal 'PolicyGuid')) { 'correct Retention.PolicyGuid in the configuration file (it is not a GUID; read the GUID with: {0}), or add -AcceptRetentionRisk to the Apply command to go on anyway for this one run' -f $lookup }
            else { 'make the retention policy hold the mailboxes named above (see them with: {0}{1}), or add -AcceptRetentionRisk to the Apply command to go on anyway for this one run' -f $check, $(if ($script:RetentionProofRoute) { ', on the cloud server' } else { '' }) }
        if ($proofRoute -and (Test-PraOrdinalEqual $refusal 'Authenticity')) { $blocker = 'copy the .auth file of the retention proof from the Backups\Outbox folder of the cloud server next to it, and check that both servers use the same Transfer.KeyFile or passphrase; or set Transfer.RequireAuthentication to $false; or add -AcceptRetentionRisk to the Apply command to go on anyway for this one run' }
        elseif ($proofRoute -and (Test-PraOrdinalEqual $refusal 'Identity')) { $blocker = 'run the Check again on the cloud server of this tenant and domain, or set Transfer.RequireSameDomain to $false; or add -AcceptRetentionRisk to the Apply command to go on anyway for this one run' }
        elseif ($proofRoute -and (Test-PraOrdinalEqual $refusal 'LiveCheck')) { $blocker = 'sign in to Exchange Online in this run (set the certificate sign-in Cloud.AppId, or run at a console without -Force), because Retention.RequireLiveCheck is on and no proof is read; or set it to $false; or add -AcceptRetentionRisk to the Apply command to go on anyway for this one run' }
        elseif ($proofRoute -and $damagedPath -and -not (Test-PraOrdinalIn $refusal @('CopyAgain', 'Authenticity', 'Identity'))) { $blocker += ('; the proof in the way is {0} in the folder {1}: delete it and its .sha256 file, or skip only that proof for one run with -IgnoreProof {2}' -f $damagedPath, (Split-Path $damagedPath -Parent), (ConvertTo-PraLiteral ([IO.Path]::GetFileName($damagedPath)))) }
        $context.ApplyBlockers = @(Get-PraList $context 'ApplyBlockers') + $blocker
        return
    }
    $steps = @()
    if (-not [string]$context.Config.Retention.PolicyGuid) {
        $steps += 'The retention policy is not named in the configuration file. Read its GUID in a Security and Compliance session, then put it in Retention.PolicyGuid:'
        $steps += $lookup
    }
    $configuredGuid = [string]$context.Config.Retention.PolicyGuid; $parsedGuid = [guid]::Empty
    if ($configuredGuid -and (-not [guid]::TryParse($configuredGuid, [ref]$parsedGuid) -or $parsedGuid -eq [guid]::Empty)) {
        $steps += ('Retention.PolicyGuid in the configuration file ({0}) is not a GUID. Read the GUID of the retention policy, then put it in Retention.PolicyGuid:' -f $configuredGuid)
        $steps += $lookup
    }
    if ($proofRoute -and (Test-PraOrdinalEqual $refusal 'Authenticity')) {
        $steps += ('The newest retention proof, {0}, was turned down: {1}. Copy its .auth file from the Backups\Outbox folder of the cloud server next to it (in {2}), and check that both servers use the same key file (Transfer.KeyFile) or the same passphrase. Or set Transfer.RequireAuthentication = $false in the configuration file to accept a proof without a valid .auth file again.' -f [IO.Path]::GetFileName($damagedPath), $script:RetentionProofReason, $inboxFolder)
    }
    elseif ($proofRoute -and (Test-PraOrdinalEqual $refusal 'Identity')) {
        $steps += ('The newest retention proof, {0}, was turned down: {1}. Run the Check again on the cloud server of this tenant and domain, copy the new proof to {2}, or set Transfer.RequireSameDomain = $false in the configuration file.' -f [IO.Path]::GetFileName($damagedPath), $script:RetentionProofReason, $inboxFolder)
    }
    elseif ($proofRoute -and (Test-PraOrdinalEqual $refusal 'LiveCheck')) {
        $steps += 'Retention.RequireLiveCheck is on: this run does not read a retention proof, and it could not ask Exchange Online itself. Give it a way to sign in: set Cloud.AppId and Cloud.CertificateThumbprint (certificate sign-in) in the configuration file, or run the Recover at a console without -Force and sign in. Or set Retention.RequireLiveCheck = $false to accept a proof again.'
    }
    elseif ($proofRoute -and (Test-PraOrdinalEqual $refusal 'CopyAgain')) {
        $steps += ('The newest retention proof cannot be used: {0}. Copy both files again, RetentionProof-...json and its .sha256 file, from the Backups\Outbox folder of the cloud server to the folder {1} of this server (together, and wait for the copy to end), then run the Preview of the Recover again. An older proof never stands in for it.' -f $script:RetentionProofReason, $inboxFolder)
        if ($damagedPath) { $steps += ('Before that, delete the damaged copy at {0} (and its .sha256 file), so that it is not read again. To leave the file where it is and skip only that proof for one run, add -IgnoreProof {1} to the command instead.' -f $damagedPath, (ConvertTo-PraLiteral ([IO.Path]::GetFileName($damagedPath)))) }
        $steps += 'If the files are damaged at the source, run the Check again on the cloud server; it writes a new proof:'
        $steps += $check
    }
    elseif ($proofRoute -and (Test-PraOrdinalEqual $refusal 'PolicyMismatch')) {
        $steps += ('The newest retention proof, {0}, is of another retention policy: it names {1}, and Retention.PolicyGuid in the configuration file of this server is {2}. Make the two servers name the same policy: put the GUID of the policy that holds the mailboxes in Retention.PolicyGuid of the configuration file on the cloud server and on this server (read the GUID with the command below), then run the full Check again on the cloud server. An older proof never stands in for it.' -f [IO.Path]::GetFileName($damagedPath), $proofPolicy, [string]$context.Config.Retention.PolicyGuid)
        $steps += $lookup
        $steps += 'Then, on the cloud server, run the Check (read only); it writes a new proof:'
        $steps += $check
        $steps += ('Copy those two files to the folder {0} of this server, then run the Preview of the Recover again.' -f $inboxFolder)
    }
    elseif ($script:RetentionProofRoute) {
        $steps += 'This server could not ask Exchange Online, and no retention proof stands in for it. On the cloud server, with the batch folder there, make the retention policy hold the mailboxes named above (an adaptive scope can take several days), then run the Check (read only). It writes a retention proof, RetentionProof-...json and its .sha256 file, in the Backups\Outbox folder of that server:'
        if (@($script:RetentionProofMissing).Count) { $steps += ('The newest retention proof, {0}, does not cover {1} object(s) of this Recover (for example {2}). Only the newest proof counts: run the full Check again on the cloud server, after the policy holds those mailboxes; it writes a new proof for every object.' -f $script:RetentionProofMissing[0].Proof, @($script:RetentionProofMissing).Count, ((@($script:RetentionProofMissing | Select-Object -First 3 | ForEach-Object { [string]$_.Upn }) -join ', '))) }
        $steps += $check
        $steps += ('Copy those two files to the folder {0} of this server, then run the Preview of the Recover again. This server accepts a proof for as many hours as its own Retention.ProofMaxAgeHours says ({1}).' -f (Join-Path $context.BackupFolder 'Inbox'), $context.Config.Retention.ProofMaxAgeHours)
        $steps += ('Why no proof was accepted: {0}.' -f $script:RetentionProofReason)
        if ($null -ne $script:RetentionProof -and [bool](Get-PraValue $script:RetentionProof 'FutureDated' $false)) {
            $steps += 'A proof is dated in the future: the clocks of the two servers differ. Compare them: run Get-Date on each server, or run on this server (replace <cloud server> by its name): w32tm /stripchart /computer:<cloud server> /samples:3 /dataonly. Fix the clock of the server that is wrong (domain time: w32tm /resync), then write the proof again with the Check above.'
        }
    }
    else {
        $steps += 'Make the retention policy hold the mailboxes named above (an adaptive scope can take several days). To see what Exchange Online says about each mailbox, run the Check (read only):'
        $steps += $check
    }
    if ($proofRoute -and $damagedPath -and -not (Test-PraOrdinalIn $refusal @('CopyAgain', 'LiveCheck', 'Authenticity', 'Identity'))) {
        $steps += ('The proof in the way is {0}, in the folder {1} (see who can write there with: icacls {2}). If it is not a proof that you or the cloud server made, delete it and its .sha256 file, then run the Preview of the Recover again. To leave it where it is and skip only that proof for one run, add -IgnoreProof {3} to the command.' -f $damagedPath, (Split-Path $damagedPath -Parent), ('"' + (Split-Path $damagedPath -Parent) + '"'), (ConvertTo-PraLiteral ([IO.Path]::GetFileName($damagedPath))))
    }
    $steps += 'Then run the Preview of the Recover again:'
    $steps += $again
    $steps += 'To turn this check off for every run, set Retention.CheckBeforeRecover = $false in the configuration file (not recommended).'
    $steps += 'To go on anyway, for this one run only (the mailboxes that are not held are removed without a retention hold of the policy), add -AcceptRetentionRisk to the Apply:'
    $steps += $anyway
    $context.NextSteps = $steps; $context.NextOnFailure = $true; $context.NoChangeMade = $true
    throw ('Recover stopped before any change: the retention policy does not hold {0} mailbox(es) and {1} could not be checked ({2} object(s) carry the retention tag). Nothing was changed.' -f $notCovered.Count, $unverified.Count, $rows.Count)
}

function Confirm-PraApply {
    <#
    .SYNOPSIS
        One confirmation for the whole run, after the plan is shown (skipped with -Force).
        After it, the individual writes do not prompt again (unless -Confirm is given explicitly).
    #>
    param([Parameter(Mandatory)][string]$Question)
    if ($context.AllowMutation -and $context.ContainsKey('Config') -and $context.Config.Count) { Write-PraRunSetting -Context $context -Source $script:RunSettingSource -ConfigPath $ConfigPath -BaseConfigPath $script:BaseConfigPathText }
    if (-not $context.AllowMutation -or $Force -or $script:ConfirmBound) { Write-PraApplyStarted -Context $context; return }
    $context.CurrentOperation = 'Confirm-Apply'; $context.CurrentIdentity = ''
    Write-Host ''
    $answer = $false
    try { $answer = $caller.ShouldContinue($Question, 'PRA Remote Mailbox - Apply') }
    catch { $context.ConfirmationUnavailable = $true; $context.NoChangeMade = $true; throw "Apply needs a confirmation and this console cannot ask for one ($($_.Exception.Message)). Run it in an interactive console or add -Force." }
    if (-not $answer) {
        $context.AllowMutation = $false
        $context.Cancelled = $true
        $context.NoChangeMade = $true
        throw 'Cancelled by the operator: nothing was written.'
    }
    $script:ConfirmPreference = 'None'
    $context.ConfirmPreference = 'None'
    Write-PraLog -Context $context -Message ('Operator confirmed: ' + $Question) -Level Detail
    Write-PraApplyStarted -Context $context
}

function Show-PraPlanSummary {
    <# One line per planned object + totals (details of the AD attributes are shown by Write-PraAdDelta). #>
    param([object[]]$Plans)
    $changes = @($Plans | Where-Object { -not (Test-PraOrdinalEqual $_.Operation 'AlreadyRecovered') })
    $users = @($Plans | Where-Object { -not $_.Record.IsShared }).Count
    $shared = @($Plans | Where-Object { $_.Record.IsShared }).Count
    $grants = 0
    foreach ($plan in $Plans) { foreach ($right in @('FullAccess','SendAs','SendOnBehalf')) { $grants += @($plan.Record.SharedPermissions.$right).Count } }
    $text = '{0} object(s): {1} user(s), {2} shared' -f $Plans.Count, $users, $shared
    if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Convert') -and $shared) { $text += (' {0} {1} permission(s) to reproduce in Exchange Online' -f [char]0x00B7, $grants) }
    Write-PraItem -Context $context -Status Info -Icon Target -Text $text
    return $changes.Count
}

function Skip-PraStep {
    <# Prints a step that does not run in this execution (numbering stays in the announced order). #>
    param([Parameter(Mandatory)][string]$Title, [Parameter(Mandatory)][string]$Reason, [string]$Icon = 'Skip')
    Write-PraStep -Context $context -Title $Title -Icon $Icon -Skipped
    Write-PraItem -Context $context -Status Skip -Text $Reason
}

function Send-PraPlanCount {
    <# Once the objects are known (after targeting), tells the window how many objects each step works on (the batch-wide steps have none). One 'count' event. #>
    param([int]$Count)
    if (-not $env:PRA_EVENT_FILE -or $Count -le 0) { return }
    $batchWide = @('Active Directory connection', 'Entra Connect synchronisation', 'Active Directory replication', 'Creating the transfer package', 'Loading the Convert batch', 'Loading the Recover batch',
        'Loading the batch of the AD phase', 'Loading the Finalize package', 'Exchange Online pre-check')
    $ids = @(); $index = 0
    foreach ($label in @($steps)) { $index++; if (-not (Test-PraOrdinalIn ([string]$label) $batchWide)) { $ids += ('s' + $index) } }
    Write-PraEvent -Kind count -Data @{ count = $Count; stepIds = $ids }
}

function Set-PraRowsAwaitCloud {
    <# Phase Both: the AD part is verified and the Exchange Online part is still to come. The objects are Pending until the cloud part confirms them. #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes the status of the in-memory result rows only.')]
    param()
    foreach ($row in $context.Rows) {
        if ((Test-PraOrdinalIn ([string]$row.FinalStatus) @('Success', 'AlreadyDone'))) { $row.FinalStatus = 'Pending' }
    }
}

function Assert-PraBatchNotRolledBack {
    <# A Convert batch that a Recover batch rolled back, or started to roll back, cannot be resumed: its objects are not converted any more (or not for certain), and a resume would hand over, or grant permissions, for a batch whose conversion is undone. #>
    param([Parameter(Mandatory)][string[]]$ObjectGuid)
    $recover = Find-PraRecoverOfBatch -Context $context -SourceHash ([string]$context.Source.Hash) -ObjectGuid $ObjectGuid
    if ($null -eq $recover) { return }
    $short = Get-PraShortId ([string]$context.Source.Data.BatchId)
    $recoverBatch = '-Batch ' + (ConvertTo-PraBatchArgument ([string]$recover.ShortId))
    $check = (Get-PraCommandLine -ActionName 'Check' -ModeName 'Preview' -BatchId $recover.ShortId).Replace($recoverBatch, $recoverBatch + ' -Expect Deprovisioned')
    $what = if (Test-PraOrdinalEqual $recover.Basis 'State') { 'already rolled back objects of it' }
        elseif (Test-PraOrdinalEqual $recover.Basis 'Journal') { 'started to roll back objects of it (it stopped before its proof)' }
        elseif (Test-PraOrdinalEqual $recover.Basis 'Damaged') { 'was started on it and its journal has lines that cannot be read: every object counts as rolled back' }
        else { 'was started on it and its journal is not here: every object counts as rolled back' }
    $steps = @(('Batch {0} was rolled back by Recover batch {1}: its objects are not converted any more. To check what the rollback left, run:' -f $short, $recover.ShortId), $check)
    if (-not (Test-PraOrdinalEqual $recover.Basis 'State')) {
        $steps = @(('Recover batch {1} {2}. To see what is left, run:' -f $short, $recover.ShortId, $what), $check,
            ('To finish the rollback of batch {0}, run the Preview of the Recover (then the same command with -Mode Apply):' -f $short), (Get-PraCommandLine -ActionName 'Recover' -ModeName 'Preview' -BatchId $short))
    }
    $context.NextSteps = $steps + @('To convert objects again, start a new Convert (run its Preview first):', (Get-PraCommandLine -ActionName 'Convert' -PhaseName 'AD' -ModeName 'Preview' -KeepFilters))
    $context.NextOnFailure = $true; $context.NoChangeMade = $true; $context.CurrentIdentity = ''
    throw ('Convert batch {0} cannot be resumed: Recover batch {1} {2}. Nothing was changed.' -f $short, $recover.ShortId, $what)
}

function Get-PraBatchTouchedSet {
    <# The objects that the journal of the Convert batch in $context.Source shows as written or about to be written. #>
    $journal = Join-Path (Split-Path $context.Source.Path -Parent) ('Journal-' + [string]$context.Source.Data.BatchId + '.jsonl')
    $skipped = 0
    $set = Get-PraJournalTouchedObject -Path $journal -Context $context -SkippedCount ([ref]$skipped)
    $script:TouchedSkipped = $skipped
    return , $set
}

function Get-PraPartialSourceProof {
    <# The AD proof of the Convert batch in $context.Source when it is marked partial (checked in full), else $null. A batch without a State file is not partial for this purpose.
       A State file that cannot be read, or that fails its checks (missing or wrong .sha256, damaged content), gives Unusable = $true with the Reason: the caller falls back to the journal. #>
    $path = Join-Path (Split-Path $context.Source.Path -Parent) ('State-' + [string]$context.Source.Data.BatchId + '.json')
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { return $null }
    try { $raw = Read-PraFileText -Path $path | ConvertFrom-PraJson } catch { return [pscustomobject]@{ Unusable = $true; Reason = $(if (([string]$_.FullyQualifiedErrorId).StartsWith('PraProtected', [StringComparison]::Ordinal)) { [string]$_.Exception.Message } else { 'the State file cannot be read' }) } }
    if ($null -eq $raw -or $null -eq (Get-PraValue $raw 'Kind' $null)) { return [pscustomobject]@{ Unusable = $true; Reason = 'the State file is not an AD proof' } }
    if ((Get-PraValue $raw 'Partial' $false) -ne $true) { return $null }
    try { return (Import-PraProof $context $path $context.Source 'Convert') }
    catch { return [pscustomobject]@{ Unusable = $true; Reason = (([string]$_.Exception.Message -split '\r?\n')[0]).Trim() } }
}

function Set-PraUnprovenRow {
    <#
    .SYNOPSIS
        A record of a partial batch that its AD proof does not list: the batch stopped on it after a write was started (it may be partly changed: Pending, to roll back),
        or never reached it (Skipped, nothing was written). Either way it leaves this run.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Changes the status of an in-memory result row only.')]
    param([Parameter(Mandatory)]$Row, [Parameter(Mandatory)]$Record, [Parameter(Mandatory)][string]$Reason)
    $guid = [string]$Record.ObjectGuid
    $Row.ADApplied = $false; $Row.ADVerified = $false
    if ($script:Touched.Contains($guid)) {
        $Row.FinalStatus = 'Pending'
        $Row.Detail = 'may be partly changed: the batch stopped on this object after a write was started; roll the batch back (Recover) to restore it'
        [void]$script:MayBeChanged.Add($guid)
        $text = 'may be partly changed (the batch stopped on it after a write was started)'; $status = 'Warn'
    }
    else {
        $Row.FinalStatus = 'Skipped'; $Row.Detail = 'not converted by this batch: it stopped at its first error before this object, nothing was written to it'
        $text = $Reason; $status = 'Skip'
    }
    $context.Rows.Add($Row); [void]$script:NotConverted.Add($guid)
    $context.CurrentIdentity = $guid
    Write-PraItem -Context $context -Status $status -Text $text
    $context.CurrentIdentity = ''
}

function New-PraPartialContinuation {
    <# What the Next steps need of a partial batch that this run leaves partly out: who was not converted, who may be partly changed, who can be written in a CSV. #>
    param([Parameter(Mandatory)][string]$Side, [Parameter(Mandatory)][int]$Verified)
    $left = @($context.Rows | Where-Object { $script:NotConverted.Contains([string]$_.ObjectGuid) -and -not $script:MayBeChanged.Contains([string]$_.ObjectGuid) })
    $maybe = @($context.Rows | Where-Object { $script:MayBeChanged.Contains([string]$_.ObjectGuid) })
    $ids = New-Object 'Collections.Generic.List[string]'
    foreach ($row in $left) { foreach ($value in @([string]$row.SamAccountName, [string]$row.UserPrincipalName, [string]$row.ObjectGuid, [string](Get-PraValue $row.BackupRec 'DistinguishedName' ''))) { if ($value) { $ids.Add($value) } } }
    return [pscustomobject]@{ ShortId = $context.BatchId; Verified = $Verified; Complete = $false; Side = $Side
        NotConverted = [string[]]@($left | ForEach-Object { [string]$_.SamAccountName }); NotConvertedIdentifiers = [string[]]$ids.ToArray(); MayBeChanged = [string[]]@($maybe | ForEach-Object { [string]$_.SamAccountName }) }
}

function ConvertTo-PraIdentityKey {
    <# The key an identity is matched by: a GUID in any form (braces, no dashes, any case) is its 32 lower-case digits, any other text is itself (the comparison ignores the case). #>
    param([AllowNull()][string]$Value)
    $text = ([string]$Value).Trim()
    $guid = [guid]::Empty
    if ($text -and [guid]::TryParse($text, [ref]$guid)) { return $guid.ToString('N') }
    return $text
}

function Write-PraRemainingCsv {
    <#
    .SYNOPSIS
        A CSV of the objects that are still to convert, to give to a new Convert (-CsvPath): the lines of the CSV of this run that name them, with the same columns, or one
        Identity column. Written in the log folder (private). Returns its path, or '' when there is nothing to write or the file cannot be written.
    #>
    param([Parameter(Mandatory)]$Partial)
    $names = @($Partial.NotConverted)
    if (-not $names.Count -or (Test-PraOrdinalEqual $Partial.Side 'Cloud')) { return '' }
    $folder = [string]$context.LogFolder
    if (-not $folder -or -not (Test-Path -LiteralPath $folder -PathType Container)) { return '' }
    $source = ''
    if (Test-PraOrdinalEqual $Partial.Side 'Run') {
        $source = if ($CsvPath) { $CsvPath } elseif ((Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue (Get-PraValue $context.Config 'Scope' @{}) 'Mode' '')) 'Csv')) { [string](Get-PraValue $context.Config.Scope 'CsvPath' '') } else { '' }
        if (-not $source) { return '' }
    }
    try {
        $delimiter = ','
        if ($source) {
            $text = Read-PraCsvText -Path $source
            $header = ($text -split '\r?\n', 2)[0]
            $delimiter = if ($header -match '(?i)(^|,)\s*"?Identity"?\s*(,|$)') { ',' } else { ';' }
            $rows = @(ConvertFrom-Csv -InputObject $text -Delimiter $delimiter -ErrorAction Stop)
            $wanted = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            foreach ($id in @($Partial.NotConvertedIdentifiers)) { [void]$wanted.Add((ConvertTo-PraIdentityKey $id)) }
            $converted = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            foreach ($row in @($context.Rows | Where-Object { -not $script:NotConverted.Contains([string]$_.ObjectGuid) })) {
                foreach ($value in @([string]$row.SamAccountName, [string]$row.UserPrincipalName, [string]$row.ObjectGuid, [string](Get-PraValue $row.BackupRec 'DistinguishedName' ''))) { if ($value) { [void]$converted.Add((ConvertTo-PraIdentityKey $value)) } }
            }
            $keep = New-Object 'Collections.Generic.List[object]'; $unknown = New-Object 'Collections.Generic.List[string]'; $leftOut = 0
            foreach ($row in $rows) {
                $key = ConvertTo-PraIdentityKey ([string](Get-PraValue $row 'Identity' ''))
                if ($wanted.Contains($key)) { $keep.Add($row) }
                elseif ($converted.Contains($key)) { $leftOut++ }
                else { $keep.Add($row); $unknown.Add([string](Get-PraValue $row 'Identity' '')) }
            }
            if ($unknown.Count) { Write-PraItem -Context $context -Status Warn -Text ('{0} line(s) of the file {1} name no object of batch {2} ({3}): they are kept in the new file, check them.' -f $unknown.Count, $source, $Partial.ShortId, (($unknown | Select-Object -First 5) -join ', ')) }
            if ($leftOut) { Write-PraItem -Context $context -Status Info -Text ('{0} line(s) of the file {1} name objects that batch {2} converted or stopped on: they are left out of the new file.' -f $leftOut, $source, $Partial.ShortId) }
            if (-not $keep.Count) { return '' }
            $columns = @($rows[0].PSObject.Properties.Name)
        }
        else { $keep = @($names | ForEach-Object { [pscustomobject]@{ Identity = $_ } }); $columns = @('Identity') }
        $quote = { param($value) '"' + ([string]$value).Replace('"', '""') + '"' }
        $lines = New-Object 'Collections.Generic.List[string]'
        $lines.Add((($columns | ForEach-Object { & $quote $_ }) -join $delimiter))
        foreach ($row in $keep) { $lines.Add((($columns | ForEach-Object { & $quote (Get-PraValue $row $_ '') }) -join $delimiter)) }
        $path = Join-Path $folder ('ToConvert-{0}-{1}.csv' -f $Partial.ShortId, $context.RunId.Substring(0, 15))
        Write-PraImmutableFile $path (($lines -join "`r`n") + "`r`n")
        return $path
    }
    catch { return '' }
}

function Get-PraPartialRestStep {
    <# The objects that a partial Convert batch did not convert: how to convert them (a CSV of those only), what to do about the objects that may be partly changed, how to undo the batch. #>
    param([Parameter(Mandatory)]$Partial)
    $cloud = (Test-PraOrdinalEqual $Partial.Side 'Cloud')
    $where = if ($cloud) { 'On the AD server: ' } else { '' }
    $names = @($Partial.NotConverted); $shown = @($names | Select-Object -First 10)
    $list = ($shown -join ', ') + $(if ($names.Count -gt $shown.Count) { ', and {0} more' -f ($names.Count - $shown.Count) } else { '' })
    $steps = @()
    if ($names.Count) {
        $csv = Write-PraRemainingCsv $Partial
        if ($csv) {
            $steps += ('{0} object(s) were not converted by batch {1} (it stopped at its first error, nothing was written to them): {2}. To convert them, fix the problem named by that error, then run a new Convert with the file {3}, which lists only them (run the Preview first):' -f $names.Count, $Partial.ShortId, $list, $csv)
            $steps += (Get-PraCommandLine -ActionName 'Convert' -PhaseName 'AD' -ModeName 'Preview' -KeepFilters:(Test-PraOrdinalEqual $Partial.Side 'Run') -CsvOverride $csv)
        }
        else {
            $steps += ('{0}{1} object(s) were not converted by batch {2} (it stopped at its first error, nothing was written to them): {3}. To convert them, fix the problem named by that error, then run a new Convert for those objects only{4}; the converted ones are skipped or refused (run the Preview first):' -f $where, $names.Count, $Partial.ShortId, $list, $(if ($cloud) { ' (a CSV file with an Identity column that lists only them)' } else { '' }))
            $steps += (Get-PraCommandLine -ActionName 'Convert' -PhaseName 'AD' -ModeName 'Preview' -KeepFilters:(Test-PraOrdinalEqual $Partial.Side 'Run') -OtherServer:$cloud)
        }
    }
    $maybe = @($Partial.MayBeChanged)
    if ($maybe.Count) {
        $steps += ('{0}{1} object(s) may be partly changed: {2}. The batch stopped on them after a write was started, so they are not in the list above. Roll batch {3} back to restore them (its converted objects are restored too, the others are left as they are): run the Preview, then the same command with -Mode Apply:' -f $where, $maybe.Count, ($maybe -join ', '), $Partial.ShortId)
    }
    else {
        $steps += ('{0}To undo batch {1} instead (its {2} converted object(s) are restored, the others are left as they are), run the Preview of the rollback, then the same command with -Mode Apply:' -f $where, $Partial.ShortId, $Partial.Verified)
    }
    $steps += (Get-PraCommandLine -ActionName 'Recover' -ModeName 'Preview' -BatchId $Partial.ShortId -OtherServer:$cloud)
    return $steps
}

function Get-PraPartialStopStep {
    <# A Convert batch stopped after some objects were converted and verified: how to continue them, then how to convert the others, what to do about an object that may be partly changed, or how to undo the batch. #>
    param([Parameter(Mandatory)]$Partial)
    $both = (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Both')
    $what = if ($Partial.Complete) { 'All {1} object(s) are converted and verified (their AD proof is written) but the run stopped before it finished' } else { 'The batch stopped at its first error: {0} of {1} object(s) are converted and verified (their AD proof is written), the others were not converted by it' }
    $steps = @((($what + '. What this run already did is kept. To continue the {0} converted object(s) ({2}; AD is not changed again):') -f $Partial.Verified, $Partial.Planned, $(if ($both) { 'Entra Connect synchronisation' } else { 'Entra Connect synchronisation, then the transfer package' })),
        (Get-PraCommandLine -ActionName 'Convert' -PhaseName 'AD' -BatchId $Partial.ShortId))
    if ($both) { $steps += @('Then the Exchange Online part of those objects:', (Get-PraCommandLine -ActionName 'Convert' -PhaseName 'Cloud' -BatchId $Partial.ShortId -KeepSelection)) }
    if ($Partial.Complete) { return $steps }
    return $steps + @(Get-PraPartialRestStep ([pscustomobject]@{ ShortId = $Partial.ShortId; Verified = $Partial.Verified; NotConverted = $Partial.NotConverted; NotConvertedIdentifiers = $Partial.NotConvertedIdentifiers; MayBeChanged = $Partial.MayBeChanged; Side = 'Run' }))
}

function Initialize-PraGrantSetting {
    <#
    .SYNOPSIS
        The shared mailbox permissions that the cloud phase of a Convert batch grants follow the settings that the Convert run had: they are stored in the batch.
        When this server's configuration differs, the batch values are used and a warning names them. A batch from an older version has none: this server's configuration is used, with a warning.
    #>
    # A Check of one account has no batch: this server's configuration decides.
    if ($null -eq $context.Source) { return }
    $sharedCount = @($context.Source.Data.Records | Where-Object { [bool](Get-PraValue $_ 'IsShared' $false) }).Count
    $local = Get-PraValue $context.Config 'SharedMailbox' @{}
    $names = @('Enabled', 'PermissionSource', 'GrantFullAccess', 'GrantSendAs', 'GrantSendOnBehalf')
    $stored = Get-PraValue $context.Source.Data 'GrantSettings' $null
    if ($null -eq $stored) {
        $context.GrantSettingsSource = 'Configuration'
        if ($sharedCount) { Write-PraItem -Context $context -Status Warn -Text ('This batch was written by an older version: it does not record the shared mailbox permission settings, so the configuration of this server decides ({0}).' -f (($names | ForEach-Object { '{0} = {1}' -f $_, (Get-PraValue $local $_ '') }) -join ', ')) }
        return
    }
    $context.GrantSettingsSource = 'Batch'
    $context.BatchGrantSettings = @{}
    foreach ($name in $names) { $context.BatchGrantSettings[$name] = Get-PraValue $stored $name $null }
    $different = @($names | Where-Object { -not (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $stored $_ '')) ([string](Get-PraValue $local $_ ''))) })
    if ($different.Count -and $sharedCount) {
        Write-PraItem -Context $context -Status Warn -Text ('The shared mailbox permission settings of this server differ from the ones of the batch ({0}). The batch values are used: {1}.' -f (($different | ForEach-Object { '{0}: batch {1}, this server {2}' -f $_, (Get-PraValue $stored $_ ''), (Get-PraValue $local $_ '') }) -join '; '), (($names | ForEach-Object { '{0} = {1}' -f $_, (Get-PraValue $stored $_ '') }) -join ', '))
    }
}

function Get-PraSkipReason {
    param([bool]$HasWork = $true)
    if (-not $HasWork) { return 'Nothing to do.' }
    if (-not $context.AllowMutation) { return 'Preview: not run.' }
    return 'Not needed.'
}

# =================================================================================================
# Main
# =================================================================================================
$script:ConfigPathBound = $PSBoundParameters.ContainsKey('ConfigPath')
$script:AuthKey = $null
$script:ProtectPrompted = $false
$script:ImportAuth = ''
$script:AuthPrompted = $false
$script:FromWindow = -not [string]::IsNullOrEmpty($env:PRA_EVENT_FILE)
$script:PreviewPackage = ''
$script:PackageArgument = ''
$script:ImportedFolders = @()
$script:ImportUndo = $null
$script:ConfirmBound = $PSBoundParameters.ContainsKey('Confirm')
$script:ProtectiveKeys = @('Security.RequireProtectedFolders', 'Transfer.RequireLocalOriginal', 'Transfer.RequireConfigMatch', 'Transfer.RequireSameDomain', 'Transfer.Authenticate', 'Transfer.RequireAuthentication', 'Retention.RequireLiveCheck', 'Retention.CheckBeforeRecover', 'Logging.JournalChain', 'Logging.RequireJournalChain')
$script:RunSettingSource = @{}
$script:BaseConfigPathText = ''
# The objects of a partial Convert batch that this run leaves out (not converted by that batch), and what the Next steps need to name them.
$script:NotConverted = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$script:PartialContinuation = $null
# The objects that the journal of a partial batch shows as written or about to be written, those among them that the batch did not verify, and whether the proof of the source is partial.
$script:Touched = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$script:TouchedSkipped = 0
$script:MayBeChanged = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$script:SourcePartial = $false
# Known from the start; the run sets it from the configuration.
$effectivePhase = [string]$Phase
try {
    $context.RunReachedEnd = $false
    # ---------------------------------------------------------------------------------------------
    # Configuration, audit files, banner.
    # ---------------------------------------------------------------------------------------------
    $context.CurrentOperation = 'Read-Configuration'
    # Object selectors that cannot be combined: the refusal below comes with the corrected commands (Get-PraFallbackNext).
    $selectorCount = @(@($SearchBase, $CsvPath, $Group) | Where-Object { $_ }).Count
    if (($selectorCount -gt 1 -or ($Identity -and $selectorCount)) -and -not @(@($SearchBase, $CsvPath, $Group) | Where-Object { $_ -match '[\x00-\x1f]' }).Count) { $context.OptionRefusal = 'Selectors' }
    $targetOverride = Get-PraTargetOverride -SearchBase $SearchBase -CsvPath $CsvPath -Identity $Identity -Group $Group
    $context.Config = Import-PraConfiguration -Path $ConfigPath -Root $PSScriptRoot -ScopeOverride $targetOverride -DeferScopeCheck
    $config = $context.Config
    $context.BackupFolder = $config.Storage.BackupFolder
    Enable-PraProtection (New-PraProtection -Mode ([string]$config.Storage.Protect) -CertificateThumbprint ([string]$config.Storage.CertificateThumbprint) -KeyFile ([string]$config.Storage.KeyFile) -Passphrase $ProtectPassphrase -PassphraseProvider { param($ForWriting) Get-PraProtectPassphrase -ForWriting:$ForWriting })
    $context.LogFolder = $config.Logging.Folder
    $context.ReportFolder = $config.Report.Folder
    $context.NoReport = -not $config.Report.Enabled
    $context.Server = $config.DomainController
    $context.IntervalMinutes = $config.Polling.IntervalMinutes
    $context.TimeoutMinutes = $config.Polling.TimeoutMinutes
    $context.KeepCloudShared = [bool]$config.SharedMailbox.KeepCloudSharedOnRecover
    $defer = [bool]$config.SharedMailbox.DeferOnPremRestore
    if ($ForceAdReplication -and -not [bool]$config.Directory.ForceReplication) {
        $config.Directory.ForceReplication = $true
        $context.ConfigOverrides = @(@(Get-PraList $context 'ConfigOverrides') + 'Directory.ForceReplication: False -> True (-ForceAdReplication)')
    }
    $replicate = [bool]$config.Directory.ForceReplication
    # Run from the window: -ConfigPath is the generated configuration of this run, -BaseConfigPath the configuration file (never modified).
    # What differs is written to the log, the summary card and the result.
    $configDifferences = @()
    if ($BaseConfigPath) {
        $baseConfig = Import-PraConfiguration -Path $BaseConfigPath -Root $PSScriptRoot -ScopeOverride $targetOverride -DeferScopeCheck
        $configDifferences = @(Get-PraConfigurationDifference -Base $baseConfig -Effective $config)
        $context.ConfigOverrides = @(@(Get-PraList $context 'ConfigOverrides') + @($configDifferences | ForEach-Object { $_.Text }))
    }
    $effectivePhase = switch ($Action) {
        'Finalize' { 'Finalize' }
        'Check' { 'Cloud' }
        default { if ($Phase) { $Phase } else { $config.Execution.Phase } }
    }
    $context.Phase = $effectivePhase
    $context.CurrentOperation = 'Check-Options'
    if (($SearchBase -or $CsvPath -or $Group) -and ((-not (Test-PraOrdinalIgnoreCaseEqual $Action 'Convert')) -or (-not (Test-PraOrdinalIn $effectivePhase @('AD','Both') -IgnoreCase)))) {
        $context.OptionRefusal = 'SelectorsNotAvailable'
        throw 'SearchBase/CsvPath/Group are only available for Convert -Phase AD or Both.'
    }

    # Only a new conversion (Convert, phase AD or Both, no batch, no single account) needs to know which mailboxes to take: Check, the cloud phases, Recover and Finalize never ask for the scope.
    if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Convert') -and (Test-PraOrdinalIn $effectivePhase @('AD','Both') -IgnoreCase) -and -not $Batch -and -not $Identity) { Test-PraScopeConfiguration -Config $config }

    Initialize-PraAudit $context

    $dot = [char]0x00B7
    $modeText = if ((Test-PraOrdinalIgnoreCaseEqual $effectiveMode 'Apply')) { 'Apply (changes are made)' } else { 'Preview (nothing is changed)' }
    $actionText = $Action
    if ((Test-PraOrdinalIn $Action @('Convert','Recover') -IgnoreCase)) { $actionText += " $dot phase $effectivePhase" }
    if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Check')) { $actionText += " $dot expect $Expect" }
    $scopeText = if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Cleanup')) { "finished batches, logs and reports older than $($config.Cleanup.OlderThanDays) day(s)" }
        elseif ($Identity) { "one object: $Identity" }
        elseif ($Batch) { "batch $Batch" + $(if ((-not (Test-PraOrdinalIgnoreCaseEqual $Scope 'All'))) { " $dot $Scope" } else { '' }) }
        else {
            $s = $config.Scope
            $base = switch ($s.Mode) { 'OU' { $s.SearchBase } 'Group' { "members of $($s.GroupDN)" } 'Csv' { "CSV $($s.CsvPath)" } default { if ($s.SearchBase) { $s.SearchBase } else { 'whole domain' } } }
            $kinds = @('users'); if ($s.IncludeShared) { $kinds += 'shared' }; if ($s.IncludeRoom) { $kinds += 'rooms' }; if ($s.IncludeEquip) { $kinds += 'equipment' }
            # -Scope replaces the mailbox types of the configuration.
            if ((Test-PraOrdinalIgnoreCaseEqual $Scope 'UsersOnly')) { $kinds = @('users only') } elseif ((Test-PraOrdinalIgnoreCaseEqual $Scope 'SharedOnly')) { $kinds = @('shared mailboxes only') }
            '{0} {1} {2}' -f $base, $dot, ($kinds -join ' + ') + $(if ($MaxObjects) { " $dot max $MaxObjects" } else { '' })
        }
    $banner = [ordered]@{ 'Action' = @('Mode', $actionText); 'Mode' = @($(if ((Test-PraOrdinalIgnoreCaseEqual $effectiveMode 'Apply')) { 'Write' } else { 'Plan' }), $modeText) }
    if ((-not (Test-PraOrdinalIgnoreCaseEqual $Action 'Finalize'))) { $banner['Scope'] = @('Target', $scopeText) }
    if ($config.Cloud.Organization -and (-not (Test-PraOrdinalIgnoreCaseEqual $Action 'Finalize')) -and (-not (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'AD'))) { $banner['Tenant'] = @('Cloud', $config.Cloud.Organization) }
    $banner['Config'] = @('Config', ('{0} {1} Environment {2}' -f (Split-Path $config._Path -Leaf), $dot, $config.Environment))
    if ($configDifferences.Count) { $banner['Overrides'] = @('Config', ('{0} run setting(s) differ from {1}' -f $configDifferences.Count, (Split-Path $baseConfig._Path -Leaf))) }
    $banner['Log'] = @('Log', $context.LogFile)
    Write-PraBanner -Context $context -Title 'PRA Remote Mailbox' -Subtitle "Hybrid Exchange disaster recovery $dot on-premises $([char]0x2192) Exchange Online" -Details $banner
    # The integrity check ran before the log existed and only printed its warning: the run keeps it in its log, its summary and its report too (the console showed it already).
    if ($null -ne [AppDomain]::CurrentDomain.GetData('PRA.ChainOnlyWarned')) {
        Write-PraLog -Context $context -Level Warning -NoConsole -Message 'Package integrity: the certificate chain of the publisher cannot be built on this computer (no trusted root certificate or no revocation list, as on an isolated server). The signature is valid, the publisher is the expected one, the file is intact and the signature is timestamped, so the package started. Install the publisher root certificate on this computer to remove this warning.'
    }
    foreach ($difference in $configDifferences) {
        Write-PraItem -Context $context -Status Info -Icon Config -Text ('Run setting: {0} {1} (configuration file: {2})' -f $difference.Key, $(if ($difference.Effective) { $difference.Effective } else { '(empty)' }), $(if ($difference.Base) { $difference.Base } else { '(empty)' }))
    }
    if ($AcceptRetentionRisk -and -not ((Test-PraOrdinalIgnoreCaseEqual $Action 'Recover') -and (Test-PraOrdinalIn $effectivePhase @('Both','AD') -IgnoreCase))) {
        Write-PraItem -Context $context -Status Warn -Text '-AcceptRetentionRisk only applies to the Active Directory part of a Recover (-Phase Both or AD): it is ignored in this run.'
    }
    if ($IgnoreProof) {
        if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Recover') -and (Test-PraOrdinalIn $effectivePhase @('Both','AD') -IgnoreCase)) {
            Add-PraOverride -Context $context -Id 'IgnoreProof' -Text ('Retention proof named to be skipped for this run (-IgnoreProof {0})' -f (ConvertTo-PraSafeText $IgnoreProof))
        }
        else { Write-PraItem -Context $context -Status Warn -Text '-IgnoreProof only applies to the Active Directory part of a Recover (-Phase Both or AD): it is ignored in this run.' }
    }
    if ($Force -and $context.AllowMutation) {
        if ($script:FromWindow) { $context.ConfigOverrides = @(@(Get-PraList $context 'ConfigOverrides') + 'Apply confirmed in the console window') }
        else { $context.ForceUsed = $true; Add-PraOverride -Context $context -Id 'Force' -Text 'Confirmation skipped for this run (-Force)' }
    }
    if ($context.AllowMutation) {
        if ((Test-PraOrdinalIn $effectivePhase @('Both','Cloud') -IgnoreCase) -and (Test-PraOrdinalIgnoreCaseEqual ([string]$config.Cloud.IdentityCheck) 'Off')) { Add-PraOverride -Context $context -Id 'IdentityCheckOff' -Origin $(if (@($configDifferences | Where-Object { Test-PraOrdinalIgnoreCaseEqual $_.Key 'Cloud.IdentityCheck' }).Count) { 'console' } else { 'file' }) -Text 'Cloud.IdentityCheck is Off: the Microsoft Entra ID accounts are found by UPN only' }
        if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Recover') -and -not [bool]$config.Retention.CheckBeforeRecover) { Add-PraOverride -Context $context -Id 'RetentionCheckOff' -Origin $(if (@($configDifferences | Where-Object { Test-PraOrdinalIgnoreCaseEqual $_.Key 'Retention.CheckBeforeRecover' }).Count) { 'console' } else { 'file' }) -Text 'Retention.CheckBeforeRecover is off: no retention check before this Recover' }
        foreach ($difference in $configDifferences) {
            $recordedAlready = (Test-PraOrdinalIgnoreCaseEqual $Action 'Recover') -and (Test-PraOrdinalIgnoreCaseEqual ([string]$difference.Key) 'Retention.CheckBeforeRecover')
            if (-not $recordedAlready -and (Test-PraOrdinalIn ([string]$difference.Key) $script:ProtectiveKeys -IgnoreCase) -and (Test-PraOrdinalIgnoreCaseEqual ([string]$difference.Base) 'True') -and (Test-PraOrdinalIgnoreCaseEqual ([string]$difference.Effective) 'False')) {
                Add-PraOverride -Context $context -Id ('Off:' + [string]$difference.Key) -Origin console -Text ('{0} turned off for this run from the console' -f $difference.Key)
            }
        }
    }

    # Start-up checks: they record and warn, and never stop the run.
    $cloudStep = ((Test-PraOrdinalIn $effectivePhase @('Both','Cloud') -IgnoreCase) -and -not (Test-PraOrdinalIgnoreCaseEqual $Action 'Finalize'))
    $null = Write-PraRuntimeReport -Context $context
    # The value that was given counts: -Verbose:$false is not an output to warn about.
    $verboseOn = if ($PSBoundParameters.ContainsKey('Verbose')) { [bool]$PSBoundParameters['Verbose'] } else { Test-PraOrdinalIgnoreCaseEqual $VerbosePreference 'Continue' }
    $debugOn = if ($PSBoundParameters.ContainsKey('Debug')) { [bool]$PSBoundParameters['Debug'] } else { Test-PraOrdinalIn $DebugPreference @('Continue','Inquire','Stop') -IgnoreCase }
    $diagnosticOutput = ($verboseOn -or $debugOn)
    Write-PraRunWarning -Context $context -DiagnosticOutput $diagnosticOutput -CertificateSignIn (Test-PraCertificateSignIn -Action $Action -Phase $effectivePhase -Config $config)
    Initialize-PraWindowsEvent -Context $context
    foreach ($shapeWarning in @(Get-PraList $config '_ShapeWarnings')) { Write-PraItem -Context $context -Status Warn -Text ([string]$shapeWarning) }
    if ($cloudStep -and $config.Cloud.AppId -and $config.Cloud.CertificateThumbprint) { Write-PraCertificateWarning -Context $context -Thumbprint ([string]$config.Cloud.CertificateThumbprint) }
    # Where each value of "what this run will use" comes from: the command line, the window (the settings that differ from the configuration file), or the configuration file.
    $script:RunSettingSource = @{}
    foreach ($difference in $configDifferences) { $script:RunSettingSource[[string]$difference.Key] = 'console' }
    if ($script:ConfigPathBound) { $script:RunSettingSource['ConfigPath'] = 'command line' }
    if ($SearchBase) { $script:RunSettingSource['Scope.Mode'] = 'command line'; $script:RunSettingSource['Scope.SearchBase'] = 'command line' }
    if ($CsvPath) { $script:RunSettingSource['Scope.Mode'] = 'command line'; $script:RunSettingSource['Scope.CsvPath'] = 'command line' }
    if ($Group) { $script:RunSettingSource['Scope.Mode'] = 'command line'; $script:RunSettingSource['Scope.GroupDN'] = 'command line' }
    $script:BaseConfigPathText = [string]$BaseConfigPath
    Write-PraRunSetting -Context $context -Source $script:RunSettingSource -ConfigPath $ConfigPath -BaseConfigPath $script:BaseConfigPathText -Silent

    # Steps of this run (numbered x/total in the console).
    $steps = switch ($Action) {
        'Convert' {
            if ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Cloud')) { @('Loading the batch of the AD phase','Exchange Online: mailboxes, licences and permissions') }
            elseif ($Batch -and (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'AD')) { @('Loading the batch of the AD phase','Entra Connect synchronisation','Creating the transfer package') }
            else {
                @('Active Directory connection','Targets and planned changes') +
                $(if ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Both')) { @('Exchange Online pre-check') } else { @() }) +
                @('Backup and Active Directory changes') + $(if ($replicate) { @('Active Directory replication') } else { @() }) + @('Entra Connect synchronisation') +
                $(if ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Both')) { @('Exchange Online: mailboxes, licences and permissions') } else { @('Creating the transfer package') })
            }
        }
        'Recover' {
            if ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Cloud')) { @('Loading the Recover batch','Exchange Online: deprovisioning checks','Final restore of shared mailboxes and tags') }
            else {
                @('Loading the Convert batch','Active Directory connection','Planned restore') +
                $(if ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Both')) { @('Exchange Online pre-check') } else { @() }) +
                @('Backup and Active Directory changes') + $(if ($replicate) { @('Active Directory replication') } else { @() }) + @('Entra Connect synchronisation') +
                $(if ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Both')) { @('Exchange Online: deprovisioning checks','Final restore of shared mailboxes and tags') } else { @('Creating the transfer package') })
            }
        }
        'Finalize' { @('Loading the Finalize package','Active Directory connection','Planned restore','Backup and Active Directory changes') + $(if ($replicate) { @('Active Directory replication') } else { @() }) + @('Entra Connect synchronisation') }
        'Check' { @('Objects to check','Exchange Online checks') }
        'Cleanup' { @('Items to clean up') }
    }
    $context.StepTotal = @($steps).Count
    # The whole ordered list of steps is announced once, for the window (ids are 's' + the position, as in the step and item events).
    $planSteps = @(); $planIndex = 0
    foreach ($announcedStep in @($steps)) { $planIndex++; $planSteps += [ordered]@{ id = ('s' + $planIndex); label = [string]$announcedStep; count = $null } }
    Write-PraEvent -Kind plan -Data @{ steps = $planSteps }

    $context.CurrentOperation = 'Check-Options'
    foreach ($forbidden in $config.Storage.ForbiddenBackupRoots) {
        if ($context.AllowMutation -and ($context.BackupFolder.TrimEnd('\') + '\').StartsWith($forbidden, [StringComparison]::OrdinalIgnoreCase)) { throw "Backup folder on a forbidden volume (Storage.ForbiddenBackupRoots): $forbidden" }
    }
    # Protection of the files at rest: the Preview and the Check say which mode this run uses; an Apply stops before it writes anything when the key is not there.
    if (Test-PraProtectionOn) {
        $protectionLabel = Get-PraProtectionLabel
        Write-PraItem -Context $context -Status Info -Icon Config -Text ('Protection of the files at rest is on ({0}): the backups, the AD proof, the phase data and the transfer packages written by this run are encrypted (AES-256-GCM); the files already there are read as they are. Losing the key means losing those files: keep a copy of it away from the backups.' -f $protectionLabel)
        if (-not (Test-PraOrdinalIgnoreCaseEqual $Action 'Cleanup')) {
            $protectionReady = Test-PraProtectionKey -ForWriting:$context.AllowMutation
            if (-not $protectionReady.Ready) {
                if ($context.AllowMutation) {
                    $typedPhase = if ($Phase) { $Phase } else { '' }
                    $context.NextSteps = @('Fix the key named above, then start the same command again:', (Get-PraCommandLine -ActionName $Action -PhaseName $typedPhase -ModeName $effectiveMode -BatchId $(if ($Batch) { $Batch } else { '' }) -KeepFilters))
                    $context.NextOnFailure = $true; $context.NoChangeMade = $true
                    throw ([string]$protectionReady.Reason + ' Nothing was written.')
                }
                Write-PraItem -Context $context -Status Warn -Text ('{0} An Apply of this run would stop before it writes anything.' -f $protectionReady.Reason)
            }
            else {
                foreach ($protectionWarning in @($protectionReady.Warnings)) { Write-PraItem -Context $context -Status Warn -Text ([string]$protectionWarning) }
                if (-not $context.AllowMutation) { Write-PraItem -Context $context -Status Info -Text 'With two servers, the other server reads the files that this run writes (the transfer packages): it needs the same key (the same certificate with its private key, the same key file, or the same passphrase), or it cannot open them.' }
            }
        }
    }
    # Folder exposure (read only), then the Inbox folder of an Apply (created private when it is missing), then what this run will use.
    $baseFiles = @(if ($BaseConfigPath) { Resolve-PraPath $BaseConfigPath 'BaseConfigPath' $PSScriptRoot })
    $exposure = Get-PraFolderExposure -Root $PSScriptRoot -Config $config -BaseFile $baseFiles
    Write-PraFolderExposure -Context $context -Result $exposure
    if ([bool]$config.Security.RequireProtectedFolders -and @($exposure.Blocking).Count -and -not (Test-PraOrdinalIgnoreCaseEqual $Action 'Check')) {
        if ($context.AllowMutation) {
            $typedPhase = if ($Phase) { $Phase } else { '' }
            $context.NextSteps = @('Remove the rights of the locations above (commands for a window opened as administrator), then start the same command again:') + @(@($exposure.Blocking | ForEach-Object { $_.Fix }) | Select-Object -First 8) + @(Get-PraCommandLine -ActionName $Action -PhaseName $typedPhase -ModeName $effectiveMode -BatchId $(if ($Batch) { $Batch } else { '' }) -KeepFilters)
            $context.NextOnFailure = $true; $context.NoChangeMade = $true
            throw (Format-PraExposureRefusal -Result $exposure)
        }
        Write-PraItem -Context $context -Status Warn -Text ('Security.RequireProtectedFolders is on: an Apply of this run would stop before it writes anything. ' + (Format-PraExposureRefusal -Result $exposure))
    }
    if ($context.AllowMutation) { $null = Initialize-PraInboxFolder -Context $context }
    else { Write-PraRunSetting -Context $context -Source $script:RunSettingSource -ConfigPath $ConfigPath -BaseConfigPath $script:BaseConfigPathText }
    if ($Batch -and (Test-PraOrdinalIgnoreCaseEqual $Action 'Convert') -and (-not (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Cloud'))) {
        # -Phase AD -Batch finishes a batch already converted (synchronisation and transfer package); a new conversion takes its targets from the configuration.
        if (-not (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'AD')) { throw '-Batch is not used by Convert -Phase Both: the targets come from the configuration (or -Identity). To finish the AD side of a batch already converted, use -Phase AD -Batch <id>; for its Exchange Online part, -Phase Cloud -Batch <id>.' }
        if ($Identity -or $SearchBase -or $CsvPath -or $Group) { $context.OptionRefusal = 'BatchWithSelectors'; throw '-Phase AD with -Batch finishes a batch as a whole: -Identity, -SearchBase, -CsvPath and -Group cannot be combined with it.' }
    }
    if (-not $Batch -and ((Test-PraOrdinalIn $Action @('Recover','Finalize') -IgnoreCase) -or ((Test-PraOrdinalIgnoreCaseEqual $Action 'Convert') -and (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Cloud')))) {
        throw ("-Batch is required for {0}{1}: give the batch ID printed at the end of the previous step." -f $Action, $(if ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Cloud')) { ' -Phase Cloud' } else { '' }))
    }
    if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Check') -and -not $Batch -and -not $Identity) { throw 'Check needs -Identity or -Batch.' }
    if ($Batch -and $Batch.EndsWith('.zip', [StringComparison]::OrdinalIgnoreCase)) {
        # A transfer package from the other server: verified completely, then extracted to private folders; -Batch becomes the batch it carries and every
        # existing proof and hash check runs unchanged on the extracted folders.
        $context.CurrentOperation = 'Import-TransferPackage'
        $script:PackageArgument = [string]$Batch
        $context.ReadsPackage = $true
        $packagePath = Resolve-PraTransferPackagePath $Batch
        $expectedKind = switch ($Action) { 'Recover' { if ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Cloud')) { 'Recover' } else { 'Convert' } } 'Finalize' { 'Finalize' } default { 'Convert' } }
        $importRoot = $context.BackupFolder
        if (-not (Test-PraOrdinalIgnoreCaseEqual $effectiveMode 'Apply')) {
            $importRoot = Join-Path $context.LogFolder ('preview-' + [guid]::NewGuid().ToString('N').Substring(0, 12))
            Initialize-PraPrivateFolder -Path $importRoot
            $context.PreviewStaging = $importRoot; $context.BackupFolder = $importRoot
        }
        # A Preview extracts the package to a private folder that is deleted at the end: the batch ID is then nowhere to be found, so the next commands name the package itself.
        if (-not (Test-PraOrdinalIgnoreCaseEqual $effectiveMode 'Apply')) { $script:PreviewPackage = [string]$Batch }
        # Every check below runs after the package is verified and before anything is extracted: a refusal leaves nothing behind.
        $originCheck = {
            param($package)
            $origin = Test-PraPackageOrigin -Package $package -ExpectedFingerprint ([string]$ExpectedFingerprint)
            $context.PackageFingerprint = [string]$origin.Fingerprint
            foreach ($line in @($origin.Information)) { Write-PraItem -Context $context -Status Info -Icon Batch -Text $line }
            $differences = @(Get-PraIdentityDifference -Recorded $package -Current (Get-PraRunIdentity -Context $context) -What 'package')
            foreach ($line in $differences) { Write-PraItem -Context $context -Status Warn -Icon Config -Text $line }
            $authVerdict = Test-PraAuthFile -Path $packagePath -FileKind ('Package:' + [string]$package.Kind) -BatchId ([string]$package.BatchId) -CreatedUtc ([string]$package.CreatedUtc) -Sha256 ([string]$package.Sha256) -What 'transfer package'
            $script:ImportAuth = [string]$authVerdict.Status
            if ($authVerdict.Info) { Write-PraItem -Context $context -Status Info -Icon Batch -Text $authVerdict.Info }
            if ($authVerdict.Warn) { Write-PraItem -Context $context -Status Warn -Icon Batch -Text $authVerdict.Warn }
            $refusals = @($origin.Refusals)
            if ($differences.Count -and [bool]$config.Transfer.RequireSameDomain) { $refusals += ('Transfer.RequireSameDomain is on: ' + $differences[0] + ' Nothing was imported.') }
            if ($authVerdict.Refuse) { $refusals += ($authVerdict.Warn + ' Nothing was imported.') }
            if ($refusals.Count) { $context.NoChangeMade = $true; throw ($refusals -join ' ') }
        }
        try { $imported = Import-PraTransferPackage -Path $packagePath -BackupFolder $importRoot -Environment $config.Environment -ExpectedKind $expectedKind -BeforeExtract $originCheck }
        catch {
            $leftover = [regex]::Match([string]$_.Exception.Message, '(?i)the folder (?<name>(?:Batch|Finalize)-[0-9A-Fa-f]{8,32}) already exists and is different from the package')
            if ($leftover.Success) { $context.NextSteps = @(Get-PraLeftoverFolderStep -Root $importRoot -Name $leftover.Groups['name'].Value -Mode $effectiveMode -Phase $Phase); $context.NextOnFailure = $true; $context.NoChangeMade = $true }
            throw
        }
        # The domain of this run is read from the domain controller later: what the package records of it is kept to be compared then (Write-PraBatchOrigin). It is taken from the result of the import and kept in the context.
        $context.PackageIdentity = [ordered]@{ DomainSid = [string](Get-PraValue $imported 'DomainSid' ''); DomainDnsRoot = [string](Get-PraValue $imported 'DomainDnsRoot' '') }
        # What this import leaves behind is taken back when the run stops before it has loaded the package (see Undo-PraRunImport).
        if ((Test-PraOrdinalIgnoreCaseEqual $effectiveMode 'Apply')) { $script:ImportUndo = New-PraImportUndo -BackupFolder $importRoot -CreatedFolder @($imported.Created) -Entry @($imported.Entries) -MarkerPath @(Get-PraImportMarkerPath -BackupFolder $importRoot -BatchId ([string]$imported.BatchId) -FolderPath @($imported.Folders)) }
        Write-PraItem -Context $context -Status Ok -Icon Batch -Text ('Transfer package {0} verified (checksums, Environment, names): {1} folder(s) extracted, {2} already present and identical' -f $imported.Name, $imported.Created.Count, $imported.Existing.Count)
        $packageIdentity = [string](Get-PraValue $imported.Selection 'Identity' ''); $packageScope = [string](Get-PraValue $imported.Selection 'Scope' '')
        if (Test-PraOrdinalIgnoreCaseEqual $packageScope 'All') { $packageScope = '' }
        if ([string](Get-PraValue $imported.Selection 'Note' '')) { Write-PraItem -Context $context -Status Warn -Icon Batch -Text ('The package carries a selection that this version does not read in full ({0}): what cannot be read is ignored, and the package is used as it is.' -f $imported.Selection.Note) }
        if (($packageIdentity -and -not $Identity) -or (-not $packageIdentity -and $packageScope -and -not $Identity -and -not $PSBoundParameters.ContainsKey('Scope'))) {
            $packageOption = if ($packageIdentity) { '-Identity ' + (ConvertTo-PraLiteral $packageIdentity) } else { '-Scope ' + $packageScope }
            Write-PraItem -Context $context -Status Warn -Icon Batch -Text ('This package was made for a part of its batch ({0}): the first server printed its command with that option. This run was not given it, so the run stops at the objects that were not verified. Add {0} to the command; nothing is applied from the package itself.' -f $packageOption)
        }
        if ((-not (Test-PraOrdinalIgnoreCaseEqual $effectiveMode 'Apply'))) { Write-PraItem -Context $context -Status Info -Text ('Preview: the package was verified and read from a private temporary folder, deleted at the end. Nothing was written to the backup folder' + $(if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Check') -and (Test-PraOrdinalIgnoreCaseEqual $Expect 'Retained')) { ' except the retention proof, which is written to the Outbox folder of the backup folder.' } else { '.' })) }
        $script:ImportedFolders = @($imported.Created)
        if ((Test-PraOrdinalIgnoreCaseEqual $effectiveMode 'Apply')) {
            # The console tells an imported batch from one converted here by this file (outside the batch folder, which travels with the package).
            $markerFolder = Join-Path $importRoot 'Imported'
            try {
            Initialize-PraPrivateFolder -Path $markerFolder
            [IO.File]::WriteAllText((Join-Path $markerFolder (([string]$imported.BatchId).ToLowerInvariant() + '.txt')), ('{0} {1}' -f $imported.Name, [DateTime]::UtcNow.ToString('o')), (New-Object Text.UTF8Encoding($false)))
            $ownFolder = Get-PraImportOwnFolder -Imported $imported
            foreach ($importedFolder in @($imported.Folders)) { try { Write-PraVerifiedMarker -BackupFolder $importRoot -FolderPath $importedFolder -Origin 'Package' -Sha256 ([string]$imported.Sha256) -Auth ([string]$script:ImportAuth) -Selection $(if ($ownFolder -and (Test-PraOrdinalIgnoreCaseEqual ([string]$importedFolder).TrimEnd('\') $ownFolder.TrimEnd('\'))) { [pscustomobject]@{ Identity = [string]$imported.Selection.Identity; Scope = [string]$imported.Selection.Scope; Kind = [string]$imported.Kind } } else { $null }) } catch { Write-PraLog -Context $context -Level Detail -Message ('The marker of a verified folder could not be written: ' + $_.Exception.Message) } }
            }
            finally { Register-PraImportMarker -Undo $script:ImportUndo }
        }
        $Batch = [string]$imported.BatchId
        if ($PSBoundParameters.ContainsKey('Batch')) { $PSBoundParameters['Batch'] = $Batch }
    }
    elseif ($ExpectedFingerprint) { Write-PraItem -Context $context -Status Warn -Text '-ExpectedFingerprint only applies when -Batch is a transfer package (.zip file): it is ignored in this run.' }

    $runCloud = $false; $cloudAction = $Action; $needCloudJournal = $false
    # ---------------------------------------------------------------------------------------------
    # FINALIZE - AD server, after the cloud phase of a Recover.
    # ---------------------------------------------------------------------------------------------
    if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Cleanup')) {
        Write-PraStep -Context $context -Title 'Items to clean up' -Icon Batch
        Invoke-PraCleanupAction
    }
    elseif ((Test-PraOrdinalIgnoreCaseEqual $Action 'Finalize')) {
        Write-PraStep -Context $context -Title 'Loading the Finalize package' -Icon Batch
        $finalizeEntries = @(Get-PraFinalizeInput)
        Send-PraPlanCount $finalizeEntries.Count
        $context.SourceBackupHash = $context.Source.Hash
        Write-PraItem -Context $context -Status Ok -Text ("Package {0}: {1} object(s) confirmed by Exchange Online, proofs verified" -f $context.BatchId, $finalizeEntries.Count)
        if (-not $context.Server) { $context.Server = Resolve-PraBatchServer ([string]$context.Proof.Receipt.Data.Server) }
        Write-PraStep -Context $context -Title 'Active Directory connection' -Icon Directory
        Initialize-PraDirectory $context
        Write-PraBatchOrigin -Source $context.Source -DomainRead
        $script:ImportUndo = $null
        Write-PraStep -Context $context -Title 'Planned restore' -Icon Plan
        $plans = @(foreach ($entry in $finalizeEntries) {
                if ($entry.Item.RestoreShared) {
                    if (-not $entry.Record.IsShared) { throw 'Finalize package: shared mailbox restore requested for a user mailbox.' }
                    $plan = New-PraPlan $context $entry.Record.ObjectGuid 'Recover' $entry.Record -RestoreRetention:$entry.Item.RestoreTag -CloudX500 ([string](Get-PraValue $entry.Item 'CloudX500' ''))
                }
                elseif ($null -ne (Get-PraValue $entry.Item 'CloudX500' $null)) {
                    # A user mailbox restored without the X500 of its cloud mailbox: the restore is computed again, with that address (and the tag when the package asks for it).
                    $plan = New-PraPlan $context $entry.Record.ObjectGuid 'Recover' $entry.Record -RestoreRetention:$entry.Item.RestoreTag -CloudX500 ([string]$entry.Item.CloudX500)
                }
                else { $plan = New-PraPlan $context $entry.Record.ObjectGuid 'RestoreTag' $entry.Record }
                Assert-PraFollowupState $context $plan $context.Proof
                $plan
            })
        $null = Show-PraPlanSummary $plans
        Invoke-PraAdPreview $context $plans
        Test-PraSyncAvailable
        if ($context.AllowMutation) { Confirm-PraApply ("Restore the on-premises attributes of {0} object(s) listed above?{1}" -f $plans.Count, (Get-PraWhereText)) }
        Write-PraStep -Context $context -Title 'Backup and Active Directory changes' -Icon Backup
        $receipt = Invoke-PraAdBatch $context $plans 'Finalize'
        if ($null -ne $receipt) {
            if ($replicate) { Write-PraStep -Context $context -Title 'Active Directory replication' -Icon Directory; Invoke-PraAdReplication $context $plans }
            Write-PraStep -Context $context -Title 'Entra Connect synchronisation' -Icon Sync; Invoke-PraSync $context
        }
        else {
            if ($replicate) { Skip-PraStep -Title 'Active Directory replication' -Reason (Get-PraSkipReason $plans.Count) -Icon Directory }
            Skip-PraStep -Title 'Entra Connect synchronisation' -Reason (Get-PraSkipReason $plans.Count)
        }
        if (-not $context.AllowMutation) { $context.NextSteps = @(Get-PraCommandLine -ActionName 'Finalize' -BatchId $(if ($script:PreviewPackage) { $script:PreviewPackage } else { $context.BatchId })) }
    }
    # ---------------------------------------------------------------------------------------------
    # CONVERT - finish the AD side of a batch whose AD changes are already made and verified (-Phase AD -Batch):
    # the Entra Connect synchronisation again, then the transfer package. AD is not written.
    # ---------------------------------------------------------------------------------------------
    elseif ((Test-PraOrdinalIgnoreCaseEqual $Action 'Convert') -and (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'AD') -and $Batch) {
        Write-PraStep -Context $context -Title 'Loading the batch of the AD phase' -Icon Batch
        $context.Source = Import-PraBackup $context (Get-PraBatchFile -Value $Batch -Operations @('Convert'))
        if (-not (Test-PraOrdinalEqual $context.Source.Data.Operation 'Convert')) { throw 'The batch to finish must be a Convert batch.' }
        if ($context.Source.Legacy) { throw 'This batch was written by an old version and has no AD proof (State file): it cannot be finished from here. Nothing was changed.' }
        $batchFolder = Split-Path $context.Source.Path -Parent
        if ($null -ne (Get-PraPackageIdentity) -and -not [string](Get-PraValue $context 'DomainSid' '')) { Read-PraDomainIdentity -Context $context -Server ([string]$context.Server) }
        Write-PraBatchOrigin -Source $context.Source -IdentityOnly -DomainRead
        $proofPath = Join-Path $batchFolder ('State-' + $context.Source.Data.BatchId + '.json')
        if (-not (Test-Path -LiteralPath $proofPath -PathType Leaf)) {
            if (Test-PraOrdinalEqual (Get-PraBatchApplyState -Folder $batchFolder -BatchId ([string]$context.Source.Data.BatchId) -SchemaVersion ([int](Get-PraValue $context.Source.Data 'SchemaVersion' 2))) 'NotApplied') {
                $short = Get-PraShortId ([string]$context.Source.Data.BatchId)
                $context.NextSteps = @(('Nothing was written to Active Directory by batch {0}: its folder {1} holds the backup only (no AD proof, no journal line of a write), because the run that made it stopped before its first write. You can delete that folder, or keep it as evidence. It is not a batch to finish.' -f $short, $batchFolder),
                    'To convert the objects, run the Convert again with the same selection (-Group, -SearchBase, -CsvPath or -Identity), the Preview first:',
                    (Get-PraCommandLine -ActionName 'Convert' -PhaseName 'AD' -ModeName 'Preview'))
                $context.NextOnFailure = $true; $context.NoChangeMade = $true; $context.CurrentIdentity = ''
                throw ('Batch {0} did not change Active Directory (it stopped before its first AD write), so there is nothing to finish. Nothing was changed.' -f $short)
            }
            throw 'This batch has no AD proof (State file): its AD changes were not verified, so it cannot be finished from here. Nothing was changed.'
        }
        $context.SourceBackupHash = $context.Source.Hash
        $context.Proof = Import-PraProof $context $proofPath $context.Source 'Convert'
        Assert-PraBatchNotRolledBack -ObjectGuid @($context.Proof.Data.Records | ForEach-Object { [string]$_.ObjectGuid })
        $context.BatchId = Get-PraShortId ([string]$context.Source.Data.BatchId)
        $context.PhaseFolders = @($batchFolder)
        # The preflight runs before any object is marked: a refused run has touched nothing and must not show objects as done.
        Test-PraSyncAvailable
        if ($context.Proof.Partial) { $script:Touched = Get-PraBatchTouchedSet }
        $provenIndex = Get-PraRecordIndex $context.Proof.Data.Records
        foreach ($record in @($context.Source.Data.Records)) {
            $provenCount = if ($null -eq (Find-PraRecord $provenIndex ([string]$record.ObjectGuid))) { 0 } elseif ($provenIndex.Duplicates.Contains([string]$record.ObjectGuid)) { 2 } else { 1 }
            if ($provenCount -ne 1 -and -not ($context.Proof.Partial -and $provenCount -eq 0)) { throw "Object not verified by the AD phase of this batch: $($record.SamAccountName). The batch cannot be finished from here. Nothing was changed." }
            $row = New-PraRow $context $record
            $row.BackupPath = $context.Proof.Receipt.Path
            if ($provenCount -eq 0) { Set-PraUnprovenRow -Row $row -Record $record -Reason 'not converted by this batch (it stopped at its first error before this object)'; continue }
            $row.ADVerified = $true; $row.ADApplied = $true
            $row.FinalStatus = if ($context.AllowMutation) { 'Success' } else { 'Planned' }
            $row.Detail = 'AD changes made and verified by an earlier run of this batch; they are not changed again.'
            $context.Rows.Add($row)
            # The journey of the object in the global report says what this run really did (it did not write AD).
            $context.CurrentIdentity = [string]$record.ObjectGuid
            Write-PraItem -Context $context -Status Info -Text 'AD changes made and verified by an earlier run of this batch; not changed again'
            $context.CurrentIdentity = ''
        }
        $convertedCount = $context.Rows.Count - $script:NotConverted.Count
        Send-PraPlanCount $convertedCount
        Write-PraItem -Context $context -Status Ok -Text ("Batch {0}: {1} object(s), AD changes already made and verified (they are not changed again), backup and proof checked" -f $context.BatchId, $convertedCount)
        $script:ImportUndo = $null
        if ($script:NotConverted.Count) {
            $script:PartialContinuation = New-PraPartialContinuation -Side 'AD' -Verified $convertedCount
            $leftOut = $script:NotConverted.Count - $script:MayBeChanged.Count
            if ($leftOut) { Write-PraItem -Context $context -Status Warn -Text ('{0} object(s) of this batch were not converted by it (it stopped at its first error): they are left out of this run, see the next steps.' -f $leftOut) }
            if ($script:MayBeChanged.Count) { Write-PraItem -Context $context -Status Warn -Text ('{0} object(s) may be partly changed (the batch stopped on them after a write was started): {1}. Roll the batch back to restore them, see the next steps.' -f $script:MayBeChanged.Count, (@($script:PartialContinuation.MayBeChanged) -join ', ')) }
        }
        if ($context.AllowMutation) {
            Confirm-PraApply ("Finish batch {0}? {1}A transfer package is written. AD is not changed again." -f $context.BatchId, $(if ($config.EntraConnect.Sync) { 'Entra Connect synchronises first. ' } else { '' }))
            $context.PhaseWriteFolder = $batchFolder
            $context.JournalPath = Join-Path $batchFolder ('Journal-' + $context.Source.Data.BatchId + '.jsonl')
            Write-PraStep -Context $context -Title 'Entra Connect synchronisation' -Icon Sync
            Invoke-PraSync $context -Resume
            Write-PraStep -Context $context -Title 'Creating the transfer package' -Icon Batch
            Publish-PraTransferPackage -Kind 'Convert' -BatchId ([string]$context.Source.Data.BatchId) -Folders @($batchFolder) -NextAction 'Convert' -NextPhase 'Cloud' -ReplaceOlder -BatchIdentity `
                -FallbackSteps @("Copy the folder $batchFolder to the Backups folder of the cloud server, then run there:",
                    (Get-PraCommandLine -ActionName 'Convert' -PhaseName 'Cloud' -BatchId $context.BatchId -KeepSelection -OtherServer))
        }
        else { $context.NextSteps = @(Get-PraCommandLine -ActionName 'Convert' -PhaseName 'AD' -BatchId $context.BatchId) }
    }
    # ---------------------------------------------------------------------------------------------
    # CONVERT - AD side (phase AD or Both).
    # ---------------------------------------------------------------------------------------------
    elseif ((Test-PraOrdinalIgnoreCaseEqual $Action 'Convert') -and (Test-PraOrdinalIn $effectivePhase @('Both','AD') -IgnoreCase)) {
        Write-PraStep -Context $context -Title 'Active Directory connection' -Icon Directory
        if ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Both')) { Test-PraCloudModuleAvailable }
        Initialize-PraDirectory $context -ValidateScope
        Write-PraStep -Context $context -Title 'Targets and planned changes' -Icon Plan
        $targets = @(Get-PraTarget $context $Identity $Scope $MaxObjects)
        if (-not $targets.Count -and -not [bool](Get-PraValue $context 'TargetsReported' $false)) { Write-PraItem -Context $context -Status Warn -Text 'No on-premises mailbox found in the scope: nothing to convert.' }
        $plans = @(foreach ($target in $targets) { New-PraPlan $context ([string]$target.ObjectGUID) 'Convert' })
        Send-PraPlanCount $plans.Count
        if ($plans.Count) {
            $null = Show-PraPlanSummary $plans
            Invoke-PraAdPreview $context $plans
        }
        if ($plans.Count) { Test-PraSyncAvailable }
        if ($context.AllowMutation -and $plans.Count) {
            $question = "Convert the {0} object(s) listed above? A backup is written first; then AD is changed{1}." -f $plans.Count, $(if ($config.EntraConnect.Sync) { ', Entra Connect synchronises' } else { '' })
            if ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Both')) { $question = $question.TrimEnd('.') + ' and Exchange Online is completed.' }
            Confirm-PraApply $question
        }
        if ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Both')) {
            if ($context.AllowMutation -and $plans.Count) {
                # Sign-in and identities are checked before the first AD write.
                Write-PraStep -Context $context -Title 'Exchange Online pre-check' -Icon Cloud
                $context.CurrentOperation = 'CloudPreflightBeforeAD'
                Import-Module (Join-Path $PSScriptRoot 'module\PRA.Cloud.psm1') -Force -ErrorAction Stop
                Initialize-PraCloudPreflight -Context $context -Rows @($plans | ForEach-Object { $_.Row })
                if ($context.Issues.Count) { throw 'Exchange Online pre-check failed: no AD change made.' }
            }
            else { Skip-PraStep -Title 'Exchange Online pre-check' -Reason (Get-PraSkipReason $plans.Count) }
        }
        Write-PraStep -Context $context -Title 'Backup and Active Directory changes' -Icon Backup
        $receipt = Invoke-PraAdBatch $context $plans 'Convert'
        if ($null -ne $receipt) {
            $context.PhaseWriteFolder = Split-Path $receipt.Path -Parent
            if ($replicate) { Write-PraStep -Context $context -Title 'Active Directory replication' -Icon Directory; Invoke-PraAdReplication $context $plans }
            Write-PraStep -Context $context -Title 'Entra Connect synchronisation' -Icon Sync
            $context.Source = $receipt
            $context.Proof = Import-PraProof $context $receipt.StatePath $receipt 'Convert'
            $context.BatchId = Get-PraShortId $receipt.Data.BatchId
            Invoke-PraSync $context
            if ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Both')) { Set-PraRowsAwaitCloud }
            # The Exchange Online part does not start when the synchronisation could not run: its mailboxes would not appear. The Next steps say how to go on.
            $runCloud = (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Both') -and ($null -eq (Get-PraValue $context 'SyncFailure' $null))
            if ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'AD')) {
                Write-PraStep -Context $context -Title 'Creating the transfer package' -Icon Batch
                Publish-PraTransferPackage -Kind 'Convert' -BatchId ([string]$receipt.Data.BatchId) -Folders @(Split-Path $receipt.Path -Parent) -NextAction 'Convert' -NextPhase 'Cloud' `
                    -FallbackSteps @("Copy the folder $(Split-Path $receipt.Path -Parent) to the Backups folder of the cloud server, then run there:",
                        (Get-PraCommandLine -ActionName 'Convert' -PhaseName 'Cloud' -BatchId $context.BatchId -KeepSelection -OtherServer))
            }
        }
        else {
            if ($replicate) { Skip-PraStep -Title 'Active Directory replication' -Reason (Get-PraSkipReason $plans.Count) -Icon Directory }
            Skip-PraStep -Title 'Entra Connect synchronisation' -Reason (Get-PraSkipReason $plans.Count)
            if ($plans.Count) { $context.NextSteps = @(Get-PraCommandLine -ActionName 'Convert' -PhaseName $(if ($Phase) { $Phase } else { '' }) -KeepFilters) + @(Get-PraList $context 'ContinueSteps') }
        }
    }
    # ---------------------------------------------------------------------------------------------
    # RECOVER - AD side (phase AD or Both).
    # ---------------------------------------------------------------------------------------------
    elseif ((Test-PraOrdinalIgnoreCaseEqual $Action 'Recover') -and (Test-PraOrdinalIn $effectivePhase @('Both','AD') -IgnoreCase)) {
        Write-PraStep -Context $context -Title 'Loading the Convert batch' -Icon Batch
        if ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Both')) { Test-PraCloudModuleAvailable }
        $context.Source = Import-PraBackup $context (Get-PraBatchFile -Value $Batch -Operations @('Convert'))
        if (-not (Test-PraOrdinalEqual $context.Source.Data.Operation 'Convert')) { throw 'Recover needs the original Convert batch.' }
        $applyState = Get-PraBatchApplyState -Folder (Split-Path $context.Source.Path -Parent) -BatchId ([string]$context.Source.Data.BatchId) -SchemaVersion ([int](Get-PraValue $context.Source.Data 'SchemaVersion' 2))
        if (Test-PraOrdinalEqual $applyState 'NotApplied') {
            $leftover = Split-Path $context.Source.Path -Parent
            $short = Get-PraShortId ([string]$context.Source.Data.BatchId)
            $context.NextSteps = @(('Batch {0} did not change Active Directory: its folder {1} holds the backup only (no AD proof, no journal line of a write), because the run that made it stopped before its first write. You can delete that folder, or keep it as evidence. It is not a batch to roll back.' -f $short, $leftover),
                'To convert the objects, run the Convert again with the same selection (-Group, -SearchBase, -CsvPath or -Identity), the Preview first:',
                (Get-PraCommandLine -ActionName 'Convert' -PhaseName 'AD' -ModeName 'Preview'))
            $context.NextOnFailure = $true; $context.NoChangeMade = $true; $context.CurrentIdentity = ''
            throw ('Recover stopped before any change: batch {0} did not change Active Directory (it stopped before its first AD write), so there is nothing to roll back.' -f $short)
        }
        $context.SourceBackupHash = $context.Source.Hash
        try { $null = Assert-PraJournalChain -Context $context -Path (Join-Path (Split-Path $context.Source.Path -Parent) ('Journal-' + [string]$context.Source.Data.BatchId + '.jsonl')) -Require:([bool]$config.Logging.RequireJournalChain) }
        catch { $context.NoChangeMade = $true; $context.NextOnFailure = $true; throw }
        $records = @(Select-PraSourceRecord $context.Source)
        $context.PhaseFolders = @(Split-Path $context.Source.Path -Parent)
        # A Convert batch that stopped at its first error converted only some objects: the rollback takes those, and the object that the batch stopped on (it may be partly changed).
        # The others were never touched by it, and may have been converted by another batch since: they are not rolled back.
        $sourceProof = Get-PraPartialSourceProof
        if ($null -ne $sourceProof) {
            $script:Touched = Get-PraBatchTouchedSet
            $proven = New-Object 'Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            if ([bool](Get-PraValue $sourceProof 'Unusable' $false)) {
                # The proof cannot be trusted: the journal says which objects the batch may have changed, and those are rolled back. A named object (-Identity) is rolled back on its own.
                $backupFolder = Split-Path $context.Source.Path -Parent
                $short = Get-PraShortId ([string]$context.Source.Data.BatchId)
                Write-PraItem -Context $context -Status Warn -Text ('The AD proof of batch {0} is marked partial but cannot be used ({1}): the journal of the batch decides which objects are rolled back.' -f $short, $sourceProof.Reason)
                if (-not $Identity -and ($script:TouchedSkipped -gt 0 -or -not $script:Touched.Count)) {
                    $first = $records | Select-Object -First 1
                    $journalDamaged = ($script:TouchedSkipped -gt 0)
                    $context.NextSteps = @(('The backup of batch {0} is {1}: it holds the original values of every object of the batch.' -f $short, $context.Source.Path),
                        'If you know that an object was converted by this batch, roll it back on its own (run the Preview, then the same command with -Mode Apply):',
                        ((Get-PraCommandLine -ActionName 'Recover' -ModeName 'Preview' -BatchId $short) + ' -Identity ' + (ConvertTo-PraLiteral ([string](Get-PraValue $first 'SamAccountName' 'user')))),
                        'Otherwise restore the attributes of the objects from that backup file by hand (the backups are the only way back), or copy the original State file and its .sha256 file back into the batch folder and run the same Recover again.')
                    if ($journalDamaged) { $context.NextSteps = @(('The journal of batch {0} has {1} line(s) that cannot be read: it may not name every object that the batch changed, so the rollback is not guessed.' -f $short, $script:TouchedSkipped)) + @($context.NextSteps) }
                    $context.NextOnFailure = $true; $context.NoChangeMade = $true; $context.CurrentIdentity = ''
                    if ($journalDamaged) { throw ('Recover of batch {0} cannot go on: its AD proof is partial but unusable ({1}) and {2} line(s) of its journal cannot be read, so the objects that the batch wrote cannot be told for certain. Nothing was changed.' -f $short, $sourceProof.Reason, $script:TouchedSkipped) }
                    throw ('Recover of batch {0} cannot go on: its AD proof is partial but unusable ({1}) and its journal lists no object that was written. Nothing was changed.' -f $short, $sourceProof.Reason)
                }
                if ($Identity) { foreach ($record in $records) { [void]$script:Touched.Add([string]$record.ObjectGuid) } }
            }
            else { foreach ($entry in @($sourceProof.Data.Records)) { [void]$proven.Add([string]$entry.ObjectGuid) } }
            $taken = New-Object 'Collections.Generic.List[object]'; $left = New-Object 'Collections.Generic.List[object]'
            foreach ($record in $records) { if ($proven.Contains([string]$record.ObjectGuid) -or $script:Touched.Contains([string]$record.ObjectGuid)) { $taken.Add($record) } else { $left.Add($record) } }
            foreach ($record in $left) {
                $row = New-PraRow $context $record
                $row.FinalStatus = 'Skipped'; $row.Detail = 'not converted by this batch (it stopped at its first error before this object): nothing to roll back'
                $context.Rows.Add($row); [void]$script:NotConverted.Add([string]$record.ObjectGuid)
                $context.CurrentIdentity = [string]$record.ObjectGuid
                Write-PraItem -Context $context -Status Skip -Text 'not converted by this batch: nothing to roll back'
                $context.CurrentIdentity = ''
            }
            $records = $taken.ToArray()
        }
        Send-PraPlanCount $records.Count
        Write-PraItem -Context $context -Status Ok -Text ("Convert batch {0}: {1} object(s) selected, backup and SHA-256 verified" -f (Get-PraShortId ([string]$context.Source.Data.BatchId)), $records.Count)
        Write-PraStep -Context $context -Title 'Active Directory connection' -Icon Directory
        Initialize-PraDirectory $context
        Write-PraBatchOrigin -Source $context.Source -DomainRead
        $script:ImportUndo = $null
        Write-PraStep -Context $context -Title 'Planned restore' -Icon Plan
        $plans = @(foreach ($record in $records) {
                $operation = if ($record.IsShared -and -not $context.KeepCloudShared) { 'Deprovision' } else { 'Recover' }
                New-PraPlan $context $record.ObjectGuid $operation $record -CheckDrift
            })
        if ($plans.Count) {
            $null = Show-PraPlanSummary $plans
            Invoke-PraAdPreview $context $plans
        }
        $drifted = New-Object 'Collections.Generic.List[object]'
        foreach ($plan in $plans) { if (@($plan.Drift).Count) { $drifted.Add($plan) } }
        if ($drifted.Count) {
            $context.CurrentOperation = 'Check-ObjectState'; $context.CurrentIdentity = ''
            Write-PraItem -Context $context -Status Warn -Icon Plan -Text ('{0} of the {1} object(s) changed since this batch left them (named above): the saved values are put back over what is there now. Read their PLANNED values before the Apply.' -f $drifted.Count, $plans.Count)
        }
        if ($plans.Count) { Test-PraSyncAvailable }
        if ($plans.Count) { Invoke-PraRetentionGate $plans }
        if ($context.AllowMutation -and $plans.Count) {
            Confirm-PraApply ("Roll back the {0} object(s) listed above?{1} Users get their on-premises attributes back; shared mailboxes are first deprovisioned in Exchange Online.{2}" -f $plans.Count, $(if ($drifted.Count) { ' {0} of them changed since the batch left them: their current values are overwritten.' -f $drifted.Count } else { '' }), (Get-PraWhereText))
        }
        if ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Both')) {
            if ($context.AllowMutation -and $plans.Count) {
                # The Exchange Online sign-in, tenant and targets are checked (read only) before the first AD write:
                # a cloud problem cannot leave AD restored and the cloud part undone.
                Write-PraStep -Context $context -Title 'Exchange Online pre-check' -Icon Cloud
                $context.CurrentOperation = 'CloudPreflightBeforeAD'
                Import-Module (Join-Path $PSScriptRoot 'module\PRA.Cloud.psm1') -Force -ErrorAction Stop
                Initialize-PraCloudPreflight -Context $context -Rows @($plans | ForEach-Object { $_.Row })
                if ($context.Issues.Count) { throw 'Exchange Online pre-check failed: no AD change made.' }
            }
            else { Skip-PraStep -Title 'Exchange Online pre-check' -Reason (Get-PraSkipReason $plans.Count) }
        }
        Write-PraStep -Context $context -Title 'Backup and Active Directory changes' -Icon Backup
        $receipt = Invoke-PraAdBatch $context $plans 'Recover'
        if ($null -ne $receipt) {
            $context.PhaseWriteFolder = Split-Path $receipt.Path -Parent
            if ($replicate) { Write-PraStep -Context $context -Title 'Active Directory replication' -Icon Directory; Invoke-PraAdReplication $context $plans }
            Write-PraStep -Context $context -Title 'Entra Connect synchronisation' -Icon Sync
            $context.Proof = Import-PraProof $context $receipt.StatePath $context.Source 'Recover'
            $context.BatchId = Get-PraShortId $receipt.Data.BatchId
            Invoke-PraSync $context
            if ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Both')) { Set-PraRowsAwaitCloud }
            $runCloud = (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Both') -and ($null -eq (Get-PraValue $context 'SyncFailure' $null))
            if ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'AD')) {
                Write-PraStep -Context $context -Title 'Creating the transfer package' -Icon Batch
                Publish-PraTransferPackage -Kind 'Recover' -BatchId ([string]$receipt.Data.BatchId) -Folders @((Split-Path $receipt.Path -Parent), (Split-Path $context.Source.Path -Parent)) -NextAction 'Recover' -NextPhase 'Cloud' `
                    -FallbackSteps @("Copy the folders $(Split-Path $receipt.Path -Parent) and $(Split-Path $context.Source.Path -Parent) to the Backups folder of the cloud server, then run there:",
                        (Get-PraCommandLine -ActionName 'Recover' -PhaseName 'Cloud' -BatchId $context.BatchId -KeepSelection -OtherServer))
            }
        }
        elseif ($plans.Count) {
            if ($replicate) { Skip-PraStep -Title 'Active Directory replication' -Reason (Get-PraSkipReason $plans.Count) -Icon Directory }
            $context.NextSteps = @(Get-PraCommandLine -ActionName 'Recover' -PhaseName $(if ($Phase) { $Phase } else { '' }) -BatchId $(if ($script:PreviewPackage) { $script:PreviewPackage } else { $Batch }) -KeepFilters)
        }
    }
    # ---------------------------------------------------------------------------------------------
    # CLOUD SIDE - Convert/Recover -Phase Cloud and Check.
    # ---------------------------------------------------------------------------------------------
    else {
        if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Check')) { $cloudAction = if ((Test-PraOrdinalIgnoreCaseEqual $Expect 'Deprovisioned')) { 'Recover' } else { 'Convert' } }
        $stepTitle = switch ($Action) { 'Check' { 'Objects to check' } 'Recover' { 'Loading the Recover batch' } default { 'Loading the batch of the AD phase' } }
        Write-PraStep -Context $context -Title $stepTitle -Icon Batch
        Test-PraCloudModuleAvailable
        if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Check') -and $Identity -and -not $Batch) {
            if ($Identity -match '@') { $record = [pscustomobject]@{ ObjectGuid = ''; SamAccountName = $Identity; UserPrincipalName = $Identity; IsShared = ((Test-PraOrdinalIgnoreCaseEqual $Scope 'SharedOnly')); ExpectedX500Note = 'identity given as a UPN, no Active Directory read: give the sAMAccountName or -Batch' } }
            else {
                Initialize-PraDirectory $context
                $user = Get-PraUser $context $Identity
                $record = [pscustomobject]@{ ObjectGuid = ([guid]$user.ObjectGUID).ToString(); SamAccountName = $user.SamAccountName; UserPrincipalName = $user.UserPrincipalName; IsShared = ((Test-PraOrdinalIn $user.msExchRecipientTypeDetails @(4, 34359738368) -IgnoreCase))
                    SourceAnchor = [pscustomobject]@{ ObjectGuid = [string](ConvertTo-PraImmutableId -Value $user.ObjectGUID); ConsistencyGuid = [string](ConvertTo-PraImmutableId -Value (Get-PraValue $user 'mS-DS-ConsistencyGuid' $null)) }
                    ExpectedX500 = [string[]]@(Get-PraExpectedX500 -LegacyExchangeDN ([string](Get-PraValue $user 'legacyExchangeDN' '')) -ProxyAddresses @($user.proxyAddresses)) }
            }
            $context.Rows.Add((New-PraRow $context $record))
            Write-PraItem -Context $context -Status Ok -Text ("{0} ({1})" -f $record.UserPrincipalName, $(if ($record.IsShared) { 'shared mailbox' } else { 'user mailbox' }))
        }
        else {
            # Which batch? Convert cloud phase and Check: the Convert batch. Recover cloud phase:
            # the Recover batch (proof of the AD part), its Convert source is found by its hash.
            $proofPath = ''
            if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Recover')) {
                $batchFile = Get-PraBatchFile -Value $Batch -Operations @('Recover','Convert')
                $batchData = Get-PraJsonHeader $batchFile @('Operation', 'BatchId')
                if (Test-PraOrdinalEqual $batchData.Operation 'Recover') {
                    $proofPath = Join-Path (Split-Path $batchFile -Parent) ('State-' + $batchData.BatchId + '.json')
                    $context.Source = Import-PraBackup $context (Find-PraConvertSource -Hash ([string](Get-PraJsonHeader $batchFile @('SourceBackupHash')).SourceBackupHash))
                    $context.BatchId = Get-PraShortId $batchData.BatchId
                }
                elseif ($context.AllowMutation) { throw "Batch $Batch is a Convert batch: the cloud phase of a Recover needs the batch printed by its AD phase (it proves that AD was restored)." }
                else { $context.Source = Import-PraBackup $context $batchFile; $context.BatchId = Get-PraShortId $batchData.BatchId }
            }
            else {
                $isCheck = (Test-PraOrdinalIgnoreCaseEqual $Action 'Check')
                $batchFile = Get-PraBatchFile -Value $Batch -Operations $(if ($isCheck) { @('Convert', 'Recover') } else { @('Convert') })
                $fromRecover = $false
                if ($isCheck) {
                    # A Recover batch ID given to Check: the Convert batch that it rolled back is the source (as in the cloud phase of a Recover).
                    $batchData = Get-PraJsonHeader $batchFile @('Operation', 'BatchId')
                    if (Test-PraOrdinalEqual $batchData.Operation 'Recover') {
                        $fromRecover = $true
                        $context.Source = Import-PraBackup $context (Find-PraConvertSource -Hash ([string](Get-PraJsonHeader $batchFile @('SourceBackupHash')).SourceBackupHash))
                        $context.BatchId = Get-PraShortId ([string]$batchData.BatchId)
                        Write-PraItem -Context $context -Status Info -Text ('Batch {0} is a Recover batch: the Convert batch {1} that it rolled back is checked.' -f $context.BatchId, (Get-PraShortId ([string]$context.Source.Data.BatchId)))
                        if (-not (Test-PraOrdinalIgnoreCaseEqual $Expect 'Deprovisioned')) { Write-PraItem -Context $context -Status Warn -Text 'The default expectation is Provisioned; to check a rollback, give -Expect Deprovisioned.' }
                    }
                }
                if (-not $fromRecover) {
                    $context.Source = Import-PraBackup $context $batchFile
                    $context.BatchId = Get-PraShortId ([string]$context.Source.Data.BatchId)
                    if (-not $context.Source.Legacy) { $proofPath = Join-Path (Split-Path $context.Source.Path -Parent) ('State-' + $context.Source.Data.BatchId + '.json') }
                }
            }
            if (-not (Test-PraOrdinalEqual $context.Source.Data.Operation 'Convert')) { throw 'The source of a cloud phase must be the original Convert batch.' }
            Write-PraBatchOrigin -Source $context.Source -IdentityOnly
            $context.SourceBackupHash = $context.Source.Hash
            $records = @(Select-PraSourceRecord $context.Source)
            if ($context.AllowMutation) {
                if (-not $proofPath) { throw 'This batch has no AD proof (State file): the cloud phase cannot write.' }
                $context.Proof = Import-PraProof $context $proofPath $context.Source $Action
                # The journal folder is created after the operator's confirmation (below), never before it.
                $needCloudJournal = $true
            }
            if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Convert')) {
                Assert-PraBatchNotRolledBack -ObjectGuid @($(if ($null -ne $context.Proof) { $context.Proof.Data.Records | ForEach-Object { [string]$_.ObjectGuid } } else { $records | ForEach-Object { [string]$_.ObjectGuid } }))
            }
            $script:SourcePartial = ((Test-PraOrdinalIgnoreCaseEqual $Action 'Recover') -and $null -ne $context.Proof -and $null -ne (Get-PraPartialSourceProof))
            if (($null -ne $context.Proof -and (Test-PraOrdinalIgnoreCaseEqual $Action 'Convert') -and $context.Proof.Partial) -or $script:SourcePartial) { $script:Touched = Get-PraBatchTouchedSet }
            $verifiedIndex = if ($null -ne $context.Proof) { Get-PraRecordIndex $context.Proof.Data.Records } else { $null }
            $plannedIndex = if ($null -ne $context.Proof) { Get-PraRecordIndex $context.Proof.Receipt.Data.Records } else { $null }
            foreach ($record in $records) {
                $row = New-PraRow $context $record
                $originalLicensing = Get-PraValue $record 'Licensing' $null
                $row.PreserveLicense = ((Test-PraOrdinalIgnoreCaseEqual $cloudAction 'Recover')) -and [bool](Get-PraValue $originalLicensing 'Enabled' $false) -and [bool](Get-PraValue $originalLicensing 'WasMember' $false)
                $row.PreserveCloudMailbox = Test-PraCloudMailboxKept -IsShared ([bool]$row.IsShared) -Operation $cloudAction -KeepCloudShared ([bool]$context.KeepCloudShared)
                $holders = Get-PraValue $record 'SharedPermissions' $null
                $row.SharedFullAccess = Get-PraValue $holders 'FullAccess' @(); $row.SharedSendAs = Get-PraValue $holders 'SendAs' @(); $row.SharedSendOnBehalf = Get-PraValue $holders 'SendOnBehalf' @()
                if ($null -ne $context.Proof) {
                    $verifiedRecord = Find-PraRecord $verifiedIndex ([string]$record.ObjectGuid)
                    $verifiedCount = if ($null -eq $verifiedRecord) { 0 } elseif ($verifiedIndex.Duplicates.Contains([string]$record.ObjectGuid)) { 2 } else { 1 }
                    if ($verifiedCount -eq 0 -and ($context.Proof.Partial -or $script:SourcePartial)) {
                        # Partial batch: this object was not converted by it (or may be partly changed); the cloud part leaves it out.
                        $row.BackupPath = $context.Proof.Receipt.Path
                        Set-PraUnprovenRow -Row $row -Record $record -Reason 'not converted by this batch (it stopped at its first error before this object)'
                        $row.CloudStatus = 'Skipped'
                        continue
                    }
                    if ($verifiedCount -ne 1) { throw "Object not verified by the AD phase of this batch: $($record.SamAccountName)" }
                    $row.ADVerified = $true; $row.DeproPending = (Test-PraOrdinalEqual $verifiedRecord.Operation 'Deprovision'); $row.BackupPath = $context.Proof.Receipt.Path
                    $provenPlan = Find-PraRecord $plannedIndex ([string]$record.ObjectGuid)
                    $row.PreserveCloudMailbox = [bool]$provenPlan.PreserveCloudMailbox; $row.PreserveLicense = [bool]$provenPlan.PreserveLicense
                    # The proxyAddresses that the AD phase of the Recover restored (a user mailbox): the cloud check tells from them whether the X500 of the cloud mailbox is missing on premises.
                    if ((Test-PraOrdinalEqual $verifiedRecord.Operation 'Recover')) {
                        $restored = Get-PraValue (Get-PraValue $provenPlan 'PlannedAttributes' $null) 'proxyAddresses' $null
                        if ($null -ne $restored -and [bool](Get-PraValue $restored 'Present' $false)) { $row.RestoredProxies = [string[]]@(@(Get-PraValue $restored 'Value' @()) | Where-Object { $null -ne $_ } | ForEach-Object { [string]$_ }) }
                    }
                }
                $context.Rows.Add($row)
            }
            $context.PhaseFolders = @(@(Split-Path $context.Source.Path -Parent) + $(if ($proofPath) { @(Split-Path $proofPath -Parent) } else { @() }))
            # The cloud phase of a Convert keeps what it did in the batch folder, so that the console can tell a finished batch from one that is still to do.
            if ($context.AllowMutation -and (Test-PraOrdinalIgnoreCaseEqual $Action 'Convert') -and (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Cloud')) { $context.PhaseWriteFolder = Split-Path $context.Source.Path -Parent }
            $convertedCount = $context.Rows.Count - $script:NotConverted.Count
            Send-PraPlanCount $convertedCount
            Write-PraItem -Context $context -Status Ok -Text ("Batch {0}: {1} object(s){2}" -f $context.BatchId, $convertedCount, $(if ($null -ne $context.Proof) { ', AD proof verified' } else { '' }))
            $script:ImportUndo = $null
            if ($script:NotConverted.Count -and (Test-PraOrdinalIgnoreCaseEqual $Action 'Convert')) {
                $script:PartialContinuation = New-PraPartialContinuation -Side 'Cloud' -Verified $convertedCount
                $leftOut = $script:NotConverted.Count - $script:MayBeChanged.Count
                if ($leftOut) { Write-PraItem -Context $context -Status Warn -Text ('{0} object(s) of this batch were not converted by it (it stopped at its first error): they are left out of this run, see the next steps.' -f $leftOut) }
                if ($script:MayBeChanged.Count) { Write-PraItem -Context $context -Status Warn -Text ('{0} object(s) may be partly changed (the batch stopped on them after a write was started): {1}. They are left out of this run, see the next steps.' -f $script:MayBeChanged.Count, (@($script:PartialContinuation.MayBeChanged) -join ', ')) }
            }
        }
        $runCloud = $true
    }

    # ---------------------------------------------------------------------------------------------
    # Exchange Online part (after the AD part in phase Both, or alone in phase Cloud / Check).
    # ---------------------------------------------------------------------------------------------
    $cloudRows = @($context.Rows | Where-Object { -not $script:NotConverted.Contains([string]$_.ObjectGuid) })
    if ($runCloud -and $cloudRows.Count -gt 0) {
        if ($context.Issues.Count) { throw 'Cloud part not started: the AD part has errors.' }
        $cloudTitle = switch ($cloudAction) { 'Recover' { 'Exchange Online: deprovisioning checks' } default { 'Exchange Online: mailboxes, licences and permissions' } }
        if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Check')) { $cloudTitle = 'Exchange Online checks' }
        Write-PraStep -Context $context -Title $cloudTitle -Icon Cloud
        # A preview of the cloud phase looks once: it never waits for the cloud.
        if (-not $context.AllowMutation -and (-not (Test-PraOrdinalIgnoreCaseEqual $Action 'Check'))) { $context.Once = $true }
        if ($context.AllowMutation -and (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Cloud') -and (Test-PraOrdinalIgnoreCaseEqual $Action 'Convert')) {
            $grants = 0; foreach ($row in $cloudRows) { $grants += @($row.SharedFullAccess).Count + @($row.SharedSendAs).Count + @($row.SharedSendOnBehalf).Count }
            Confirm-PraApply ("Complete {0} object(s) in Exchange Online (wait for the mailboxes, grant up to {1} shared mailbox permission(s))?" -f $cloudRows.Count, $grants)
        }
        elseif ($context.AllowMutation -and (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Cloud') -and (Test-PraOrdinalIgnoreCaseEqual $Action 'Recover')) {
            Confirm-PraApply ("Check the deprovisioning of {0} object(s) in Exchange Online, then package any final shared mailbox, tag and cloud X500 restoration for the AD server?" -f $cloudRows.Count)
        }
        if ($needCloudJournal) { Initialize-PraCloudJournal }
        Initialize-PraCloudAuthority
        if ((Test-PraOrdinalIgnoreCaseEqual $cloudAction 'Convert')) { Initialize-PraGrantSetting }
        Import-Module (Join-Path $PSScriptRoot 'module\PRA.Cloud.psm1') -Force -ErrorAction Stop
        if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Check') -and (Test-PraOrdinalIgnoreCaseEqual $Expect 'Retained')) { Invoke-PraRetentionCheck -Context $context -Rows $cloudRows; Save-PraRetentionProof -Rows $cloudRows }
        else { Invoke-PraCloudPhase -Context $context -Rows $cloudRows -Act $cloudAction }
        # Each grant checks the backup cheaply; a Convert that sent at least one (phase Cloud or Both) ends its grant work with one complete check.
        if ($context.AllowMutation -and (Test-PraOrdinalIn $effectivePhase @('Cloud','Both') -IgnoreCase) -and (Test-PraOrdinalIgnoreCaseEqual $Action 'Convert') -and [int](Get-PraValue $context 'GrantsSent' 0) -gt 0) {
            try {
                Assert-PraReceipt -Context $context -Receipt $context.Source -Full
                Write-PraItem -Context $context -Status Ok -Icon Backup -Text ('Backup of the batch checked in full after {0} permission grant(s)' -f [int]$context.GrantsSent)
            }
            catch {
                $context.NextSteps = @('The backup of this batch changed while the shared mailbox permissions were granted. Check the Backups folder of this server (nobody should write there during a run), then run the same command again, it reads the permissions first and grants only what is missing:',
                    (Get-PraCommandLine -ActionName $Action -PhaseName 'Cloud' -BatchId $(if ($script:PackageArgument) { $script:PackageArgument } elseif ($Batch) { $Batch } else { $context.BatchId }) -KeepFilters))
                $context.NextOnFailure = $true
                throw ('The final check of the backup failed after {0} grant(s): {1}' -f [int]$context.GrantsSent, $_.Exception.Message)
            }
        }
        $cloudErrors = @($context.Rows | Where-Object { Test-PraOrdinalEqual $_.CloudStatus 'Error' })
        $runErrors = @($cloudErrors | Where-Object { [bool](Get-PraValue $_ 'RunError' $false) }).Count
        $notExpected = $cloudErrors.Count - $runErrors
        if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Check') -and $notExpected -and -not $runErrors -and -not $context.CloudConnectFailed) {
            Write-PraItem -Context $context -Status Fail -Text ('Check finished: {0} object(s) not in the expected state. Nothing was changed.' -f $notExpected)
            $context.CheckFinished = $true
            $rerunCheck = Get-PraCommandLine -ActionName 'Check' -ModeName 'Preview' -BatchId $(if ($script:PreviewPackage) { $script:PreviewPackage } else { $Batch }) -KeepFilters
            if (Test-PraOrdinalIgnoreCaseEqual $Expect 'Retained') {
                $checkedGuid = [string](Get-PraValue $context 'RetentionPolicyGuid' '')
                $policyLabel = if ($checkedGuid) { ' (' + $checkedGuid + ')' } else { '' }
                $policyName = [string]$context.Config.Retention.PolicyName
                $detailCommand = if ($checkedGuid) { 'Connect-IPPSSession; Get-RetentionCompliancePolicy -Identity {0} -DistributionDetail | Format-List Name,Guid,Enabled,Mode,DistributionStatus,*Location*' -f (ConvertTo-PraLiteral $checkedGuid) }
                    elseif ($policyName) { 'Connect-IPPSSession; Get-RetentionCompliancePolicy -Identity {0} -DistributionDetail | Format-List Name,Guid,Enabled,Mode,DistributionStatus,*Location*' -f (ConvertTo-PraLiteral $policyName) }
                    else { 'Connect-IPPSSession; Get-RetentionCompliancePolicy | Format-Table Name,Guid' }
                $keepProof = @(Get-PraList $context 'NextSteps')
                $context.NextSteps = @(('The retention policy{0} does not hold, or could not be checked for, {1} mailbox(es) of this batch (named above). Look at what the policy covers: the mailbox must be in its scope and not excluded, and an adaptive scope can take several days to catch up. Read the policy with:' -f $policyLabel, $notExpected),
                    $detailCommand, 'Make the policy hold those mailboxes, then run the Check again (it writes a new retention proof):', $rerunCheck) + $keepProof
            }
            else {
                $context.NextSteps = @('If the Entra Connect sync has not run since the Active Directory changes, run it first (Start-ADSyncSyncCycle -PolicyType Delta on the Entra Connect server, or wait for the next automatic cycle, about 30 minutes), then run the Check again:', $rerunCheck)
            }
            $context.NextOnFailure = $true
        }
        elseif ($context.Issues.Count -or $cloudErrors.Count) {
            $isCheck = (Test-PraOrdinalIgnoreCaseEqual $Action 'Check')
            $throttled = [bool](Get-PraValue $context 'CloudThrottled' $false)
            $network = [bool](Get-PraValue $context 'NetworkFailure' $false) -or $throttled
            $unanswered = if ($throttled) { 'Microsoft 365 limited the requests of this run' } else { 'Microsoft 365 did not answer from this machine' }
            $whenAgain = if ($throttled) { 'in a few minutes' } else { 'when the connection works' }
            # The stop names the first object whose check failed.
            if (-not [int](Get-PraValue $context 'CloudNotReached' 0) -and -not (Test-PraOrdinalIn ([string]$context.CurrentOperation) @('Connect-MgGraph', 'Connect-ExchangeOnline'))) {
                $failedIssues = @($context.Issues.ToArray() | Where-Object { Test-PraOrdinalEqual ([string](Get-PraValue $_ 'Source' '')) 'Cloud' })
                if ($failedIssues.Count) {
                    $context.CurrentOperation = [string](Get-PraValue $failedIssues[0] 'Operation' $context.CurrentOperation)
                    $context.CurrentIdentity = [string](Get-PraValue $failedIssues[0] 'Identity' '')
                }
            }
            # What a refusal of a module (or of the execution policy) told to do stays in the Next steps: it is the fix, and the generic lines below only say to run the command again.
            $moduleAdvice = @(Get-PraList $context 'ModuleAdvice')
            $lead = if ($throttled) { 'Microsoft 365 limited the requests of this run' } elseif ($network) { 'Microsoft 365 did not answer' } elseif ($isCheck) { 'The Exchange Online check could not be done' } else { 'Exchange Online check failed' }
            if (-not $context.AllowMutation) {
                $again = if ($isCheck) { 'Check' } else { 'Preview' }
                $stop = '{0}. Nothing was changed. Run the {1} again.' -f $lead, $again
                $rerun = Get-PraCommandLine -ActionName $Action -PhaseName $(if ($isCheck) { '' } else { $effectivePhase }) -ModeName 'Preview' -BatchId $(if ($script:PreviewPackage) { $script:PreviewPackage } else { $Batch }) -KeepFilters
                $first = if ($network) { '{0}. Nothing was changed: run the {1} again {2}:' -f $unanswered, $again, $whenAgain } else { 'Nothing was changed. Fix the problem named above, then run the {0} again:' -f $again }
                $context.NextSteps = @($moduleAdvice) + @($first, $rerun)
                $context.NextOnFailure = $true
                throw $stop
            }
            $bothContinues = $false
            # The command is given as the operator typed it: the package path or the batch ID.
            $typedBatch = if ($script:PackageArgument) { $script:PackageArgument } elseif ($Batch) { $Batch } else { $context.BatchId }
            if ($network -and (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Cloud')) {
                $context.NextSteps = @($moduleAdvice) + @(('{0}. What this run already did is kept: run the same command again {1}:' -f $unanswered, $whenAgain), (Get-PraCommandLine -ActionName $Action -PhaseName 'Cloud' -BatchId $typedBatch -KeepFilters))
                $context.NextOnFailure = $true
            }
            elseif ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Cloud')) {
                # The objects did not reach the expected state in time: the Entra Connect sync is the usual reason. The cloud phase is meant to be run again.
                $waited = [int](Get-PraValue $context 'CloudNotReached' 0) -gt 0
                $cloudSteps = @($moduleAdvice)
                if ($waited) {
                    $cloudSteps += 'If the Entra Connect sync has not run since the Active Directory changes, run it first (Start-ADSyncSyncCycle -PolicyType Delta on the Entra Connect server, or wait for the next automatic cycle, about 30 minutes).'
                    $cloudSteps += 'What this run already did is kept: run the same command again:'
                }
                else { $cloudSteps += 'What this run already did is kept. Fix the problem named above, then run the same command again:' }
                $cloudSteps += Get-PraCommandLine -ActionName $Action -PhaseName 'Cloud' -BatchId $typedBatch -KeepFilters
                $context.NextSteps = $cloudSteps
                $context.NextOnFailure = $true
            }
            elseif ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Both') -and $context.BatchId -and $null -ne $context.Proof) {
                # The Active Directory part of the batch is written and verified (Convert or Recover): only the Exchange Online part is left, and the batch is continued by its ID.
                $bothContinues = $true
                $bothFirst = if ($network) { '{0}. What this run already did is kept (Active Directory is changed and verified): run the Exchange Online part {1}:' -f $unanswered, $whenAgain } else { 'What this run already did is kept (Active Directory is changed and verified). Fix the problem named above, then run the Exchange Online part:' }
                $context.NextSteps = @($moduleAdvice) + @($bothFirst, (Get-PraCommandLine -ActionName $Action -PhaseName 'Cloud' -BatchId $context.BatchId -KeepSelection))
                $context.NextOnFailure = $true
            }
            throw $(if ($bothContinues) { '{0}: the cloud part of this batch is not complete; Active Directory is done, see the next steps.' -f $lead } elseif ((Test-PraOrdinalIgnoreCaseEqual $Action 'Recover')) { '{0}: the cloud part of this batch is not complete, so the final restore and clean-up are not done; run it again with the same command.' -f $lead } else { '{0}: the cloud part of this batch is not complete; run it again with the same command.' -f $lead })
        }

        # Recover: shared mailboxes (deprovisioned in the cloud) and retention tags are restored after the cloud checks.
        if ((Test-PraOrdinalIgnoreCaseEqual $Action 'Recover')) {
            Write-PraStep -Context $context -Title 'Final restore of shared mailboxes and tags' -Icon Write
            if ($context.AllowMutation) {
                $tagged = @($cloudRows | Where-Object { [bool](Get-PraValue (Get-PraValue $_.BackupRec 'Retention' $null) 'Enabled' $false) })
                foreach ($row in $tagged | Where-Object PreserveCloudMailbox) {
                    $row.FinalStatus = 'Pending'; $row.Detail += ' | Cloud mailbox kept on purpose: the retention tag stays.'
                }
                $taggedSet = New-Object 'Collections.Generic.HashSet[object]' ([Collections.Generic.ReferenceEqualityComparer]::Instance)
                foreach ($taggedRow in $tagged) { [void]$taggedSet.Add($taggedRow) }
                $missingX500 = @($cloudRows | Where-Object { Test-PraCloudX500Missing $_ })
                if ($missingX500.Count) {
                    Write-PraItem -Context $context -Status Warn -Text ('{0} user mailbox(es) came back on premises without the X500 address of their cloud mailbox (the Entra Connect writeback did not bring it): the final restore adds it, read in Exchange Online. Check the export errors of the AD connector in Entra Connect (permission-issue on proxyAddresses).' -f $missingX500.Count)
                }
                $followup = @($cloudRows | Where-Object { -not $_.PreserveCloudMailbox -and ($_.DeproPending -or $taggedSet.Contains($_) -or (Test-PraCloudX500Missing $_)) })
                foreach ($row in $followup) { if (-not (Test-PraOrdinalEqual $row.CloudStatus 'Success') -or $row.DeprovisionConfirmed -ne $true -or $row.ADVerified -ne $true) { throw 'Cloud deprovisioning or AD proof not confirmed: restore and tag clean-up blocked.' } }
                if (-not $followup.Count) { Write-PraItem -Context $context -Status Skip -Text 'Nothing left to restore.' }
                elseif ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Cloud') -or $defer -or -not @(Get-Module -ListAvailable ActiveDirectory).Count) {
                    if ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Cloud')) { Write-PraItem -Context $context -Status Info -Text 'Cloud-only phase: final AD restoration is packaged for Finalize on the AD server.' }
                    elseif (-not $defer) { Write-PraItem -Context $context -Status Info -Text 'ActiveDirectory module not found on this server: the restore is packaged for the AD server.' }
                    Save-PraFinalizePackage $followup
                }
                else {
                    if (-not $context.Server) { $context.Server = Resolve-PraBatchServer ([string]$context.Proof.Receipt.Data.Server) }
                    Initialize-PraDirectory $context
                    Write-PraBatchOrigin -Source $context.Source -DomainRead
                    $plans = @(foreach ($row in $followup) {
                            $addX500 = ($row.DeproPending -or (Test-PraCloudX500Missing $row))
                            $operation = if ($addX500) { 'Recover' } else { 'RestoreTag' }
                            $cloudX500 = if ($addX500) { [string](Get-PraValue $row 'CloudX500' '') } else { '' }
                            $plan = New-PraPlan $context $row.ObjectGuid $operation $row.BackupRec -RestoreRetention -CloudX500 $cloudX500
                            Assert-PraFollowupState $context $plan $context.Proof
                            $row.DeproPending = $false; $plan.Row = $row
                            $plan
                        })
                    Invoke-PraAdPreview $context $plans
                    $null = Invoke-PraAdBatch $context $plans 'Finalize'
                    if ($replicate) { Invoke-PraAdReplication $context $plans }
                    Invoke-PraSync $context
                }
            }
            else { Write-PraItem -Context $context -Status Skip -Text 'Preview: nothing restored.' }
        }
        if (-not $context.AllowMutation -and (Test-PraOrdinalIn $Action @('Convert','Recover') -IgnoreCase) -and -not $context.NextSteps.Count) {
            $context.NextSteps = @(Get-PraCommandLine -ActionName $Action -PhaseName 'Cloud' -BatchId $(if ($script:PreviewPackage) { $script:PreviewPackage } else { $Batch }) -KeepFilters)
            # Objects not yet in the expected state: the Entra Connect sync is the usual reason, so it comes first.
            $notYet = [int](Get-PraValue $context 'NotYetExpected' 0)
            if ($notYet -gt 0) {
                $context.NextSteps = @(('{0} object(s) are not yet in the expected state in Exchange Online. If the Entra Connect sync has not run since the Active Directory changes, run it first (Start-ADSyncSyncCycle -PolicyType Delta on the Entra Connect server, or wait for the next automatic cycle, about 30 minutes), then run this Preview again.' -f $notYet), 'When the objects are ready, run the Apply:') + @($context.NextSteps)
            }
        }
    }
    elseif ($runCloud) { Write-PraItem -Context $context -Status Warn -Text 'No object to check in Exchange Online.' }

    # Steps announced but not run (preview, nothing to do) are shown as skipped, in their order.
    $syncFailure = Get-PraValue $context 'SyncFailure' $null
    $announced = @($steps)
    for ($i = [int]$context.StepIndex; $i -lt $announced.Count; $i++) {
        $skipReason = if ($null -ne $syncFailure) { 'Not run: the Entra Connect sync cycle could not run (see the next steps).' } else { Get-PraSkipReason ($context.Rows.Count -gt 0) }
        Skip-PraStep -Title $announced[$i] -Reason $skipReason
    }

    if ($context.AllowMutation -and (Test-PraOrdinalIgnoreCaseEqual $Action 'Convert') -and (Test-PraOrdinalIn $effectivePhase @('Both','Cloud') -IgnoreCase) -and $context.BatchId -and -not $context.Issues.Count -and $null -eq $syncFailure) {
        $context.NextSteps = @($(if ((Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Cloud')) { 'To roll back this batch later, on the AD server (Preview first, then the same command with -Mode Apply): ' + (Get-PraCommandLine -ActionName 'Recover' -PhaseName 'AD' -ModeName 'Preview' -BatchId $context.BatchId -OtherServer) } else { 'To roll back this batch later: ' + (Get-PraCommandLine -ActionName 'Recover' -ModeName 'Preview' -BatchId $context.BatchId) }))
    }

    # A Preview that already knows that the Apply will be refused says what to fix before it proposes the Apply.
    $applyBlockers = @(Get-PraList $context 'ApplyBlockers')
    if (-not $context.AllowMutation -and $applyBlockers.Count -and @(Get-PraList $context 'NextSteps').Count) {
        $context.NextSteps = @($applyBlockers | ForEach-Object { 'The Apply would be refused as things stand. First {0}.' -f $_ }) + @('Then run the Apply:') + @(Get-PraList $context 'NextSteps')
    }

    # The synchronisation could not run after the AD changes were verified: say plainly what is done and what to do (the transfer package, when there is one, follows).
    if ($null -ne $syncFailure) {
        $syncLines = @(
            ('AD is changed and verified. The Entra Connect sync did not run: {0}.' -f $syncFailure.Reason),
            ('Run a delta sync on {0} (Start-ADSyncSyncCycle -PolicyType Delta) or wait for the next automatic cycle (about 30 minutes).' -f $syncFailure.Server))
        if ((Test-PraOrdinalIn $Action @('Convert','Recover') -IgnoreCase) -and (Test-PraOrdinalIgnoreCaseEqual $effectivePhase 'Both') -and $context.BatchId) {
            $syncLines += ('Then continue this batch from here (it waits for the Exchange Online part to be ready): ' + (Get-PraCommandLine -ActionName $Action -PhaseName 'Cloud' -BatchId $context.BatchId -KeepSelection))
        }
        $context.NextSteps = @($syncLines) + @(Get-PraList $context 'NextSteps')
    }

    # The synchronisation is left to the operator (EntraConnect.Sync = $false): it comes before the copy of the package, in the same list.
    $syncNotRun = Get-PraValue $context 'SyncNotRun' $null
    if ($null -ne $syncNotRun -and $null -eq $syncFailure -and ([string](Get-PraValue $context 'HandOff' '') -or (Test-PraOrdinalIgnoreCaseEqual $Action 'Finalize'))) {
        $context.NextSteps = @(('Run a delta sync on {0} (Start-ADSyncSyncCycle -PolicyType Delta) or wait for the next automatic cycle (about 30 minutes).' -f $syncNotRun.Server)) + @(Get-PraList $context 'NextSteps')
    }

    # X500 addresses missing in Exchange Online (warning of the cloud phase): synchronise, then check again.
    $x500Missing = @(Get-PraList $context 'X500Missing')
    if ($x500Missing.Count) {
        $checkCommand = Get-PraCommandLine -ActionName 'Check' -ModeName 'Preview' -BatchId $(if ($script:PreviewPackage) { $script:PreviewPackage } else { $context.BatchId }) -KeepFilters
        $context.NextSteps = @(@(Get-PraList $context 'NextSteps') + ('X500 missing in Exchange Online for {0} object(s) (replies to old messages can bounce): run an Entra Connect synchronisation, then check again: {1}' -f $x500Missing.Count, $checkCommand))
    }

    # The objects of a partial batch that this run leaves out: how to convert them, or how to undo the batch.
    if ($null -ne $script:PartialContinuation) { $context.NextSteps = @(Get-PraList $context 'NextSteps') + @(Get-PraPartialRestStep $script:PartialContinuation) }
    $script:ImportUndo = $null
    $context.RunReachedEnd = $true
}
catch {
    $failure = $_; $failureOperation = $context.CurrentOperation
    # The audit starts here when the run stopped before reaching it (a configuration that cannot be read); an audit that failed is already reported.
    if (-not $context.TranscriptStarted -and -not $context.LogFile -and $context.LogFolder -and -not [bool](Get-PraValue $context 'AuditAttempted' $false)) {
        try { Initialize-PraAudit $context } catch { $retryMessage = $_.Exception.Message; if (-not @($context.Issues.ToArray() | Where-Object { ([string](Get-PraValue $_ 'Message' '')).Contains($retryMessage) }).Count) { $context.Issues.Add([pscustomobject]@{ Message = "Audit unavailable: $retryMessage"; Source = 'Audit' }) } }
    }
    $context.CurrentOperation = $failureOperation
    try {
        # The error may already be recorded by the module that raised it: then log the stop only.
        $known = @($context.Issues.ToArray() | Where-Object { ([string](Get-PraValue $_ 'Message' '')).Contains($failure.Exception.Message) }).Count -gt 0
        # The object is named by its UPN when the identity is the GUID of a row of the run.
        $stopObject = [string]$context.CurrentIdentity
        $stopRow = @($context.Rows | Where-Object { $stopObject -and (Test-PraOrdinalIgnoreCaseEqual ([string](Get-PraValue $_ 'ObjectGuid' '')) $stopObject) -and [string](Get-PraValue $_ 'UserPrincipalName' '') } | Select-Object -First 1)
        if ($stopRow.Count) { $stopObject = [string](Get-PraValue $stopRow[0] 'UserPrincipalName' '') }
        # A failure to connect concerns the service for every object: the stop names the service, not the last object of the list.
        $stopService = if (Test-PraOrdinalEqual ([string]$context.CurrentOperation) 'Connect-MgGraph') { 'Microsoft Graph' } elseif (Test-PraOrdinalEqual ([string]$context.CurrentOperation) 'Connect-ExchangeOnline') { 'Exchange Online' } else { '' }
        # Objects that did not reach the expected state in time are a failure of the whole list: the stop names their number, not the last object looked at.
        $stopCount = if (-not $stopService -and (Test-PraOrdinalEqual ([string]$context.CurrentOperation) 'CloudCheck') -and [int](Get-PraValue $context 'CloudNotReached' 0) -gt 0) { @($context.Rows | Where-Object { Test-PraOrdinalEqual ([string](Get-PraValue $_ 'CloudStatus' '')) 'Error' }).Count } else { 0 }
        $stopMessage = "Stopped at step '{0}' (operation {1}{2}): {3}" -f $context.CurrentPhase, $context.CurrentOperation, $(if ($stopService) { ', service ' + $stopService } elseif ($stopCount) { ', {0} object(s)' -f $stopCount } elseif ($stopObject) { ', object ' + $stopObject } else { '' }), $failure.Exception.Message
        Write-PraLog -Context $context -Message $stopMessage -Level $(if ($known -or [bool](Get-PraValue $context 'Cancelled' $false)) { 'Detail' } else { 'Error' })
        Write-PraLog -Context $context -Message ("ErrorId={0} | {1} | {2}" -f $failure.FullyQualifiedErrorId, $failure.InvocationInfo.PositionMessage, $failure.ScriptStackTrace) -Level Debug
    }
    catch { $context.Issues.Add([pscustomobject]@{ Message = $failure.Exception.Message; Source = 'Execution' }) }
    $context.ExitCode = 1
    Undo-PraRunImport
    # The domain controller refused the account before the first write: the summary says what is left on this server and how to run the step correctly.
    $notAppliedFolder = [string](Get-PraValue $context 'NotAppliedFolder' '')
    if ($notAppliedFolder) {
        try {
            $notAppliedSteps = @(('Nothing was written to Active Directory. The backup folder {0} is marked NOT-APPLIED: you can delete it, or keep it as evidence. It is not a batch to continue or to roll back.' -f $notAppliedFolder))
            if (@($script:ImportedFolders).Count) { $notAppliedSteps += ('The package was extracted to {0}: keep it for the next run, or delete it.' -f (@($script:ImportedFolders) -join ', ')) }
            if ($CsvPath -and -not $Batch) { $notAppliedSteps += ('Copy the file {0} (the -CsvPath of this run) to the domain controller {1}, to the folder where you run the command.' -f [IO.Path]::GetFileName($CsvPath), $context.Server) }
            $notAppliedSteps += ('Run the step again on the domain controller {0}, or with an account that has the right to write there (see Prerequisites). Run the Preview first, then the same command with -Mode Apply:' -f $context.Server)
            # The batch is named by its ID: the package is a file of this server, the batch exists on the AD server that wrote it; that server has its own configuration file.
            $otherBatch = if ($script:PackageArgument) { $script:PackageArgument } else { $Batch }
            try { $sourceId = [string](Get-PraValue (Get-PraValue (Get-PraValue $context 'Source' $null) 'Data' $null) 'BatchId' ''); if ($sourceId) { $otherBatch = Get-PraShortId $sourceId } } catch { $null = $_ }
            $notAppliedSteps += (Get-PraCommandLine -ActionName $Action -PhaseName $(if ($Phase) { $Phase } else { '' }) -ModeName 'Preview' -BatchId $otherBatch -KeepFilters -OtherServer)
            $context.NextSteps = $notAppliedSteps
        }
        catch { $null = $_ }
    }
    # A Check that cannot reach the domain controller changed nothing: it says how to run it again.
    if ((Get-PraValue $context 'DcUnreachable' $false) -and (Test-PraOrdinalIgnoreCaseEqual $Action 'Check')) {
        try {
            $context.NextSteps = @('Nothing was changed. Run the Check again from a machine that reaches the domain controller:', (Get-PraCommandLine -ActionName 'Check' -ModeName 'Preview' -KeepFilters -OtherServer),
                'Or give the UPN of the mailbox instead of the account name (no Active Directory read is needed):', ((Get-PraCommandLine -ActionName 'Check' -ModeName 'Preview' -KeepFilters) -replace "-Identity '[^']*'", "-Identity '<UPN>'"))
            $context.NextOnFailure = $true
        }
        catch { $null = $_ }
    }
}
finally {
    # The warning of the integrity check belongs to this run: the next run in the same console is checked and warned again.
    try { [AppDomain]::CurrentDomain.SetData('PRA.ChainOnlyWarned', $null) } catch { $null = $_ }
    # A run that ends without reaching the end of the main block and without an error (Ctrl+C, a closed window, a stop of the host) is never a success.
    $interrupted = $false
    if (-not [bool](Get-PraValue $context 'RunReachedEnd' $false) -and [int]$context.ExitCode -ne 1) {
        $interrupted = $true
        try {
            $where = "Stopped at step '{0}' (operation {1}{2}): the run was interrupted before it finished (Ctrl+C, a closed window or a stop of the host)." -f $context.CurrentPhase, $context.CurrentOperation, $(if ($context.CurrentIdentity) { ', object ' + $context.CurrentIdentity } else { '' })
            Write-PraLog -Context $context -Message $where -Level Error
        } catch { $null = $_ }
        $context.ExitCode = 1
    }
    Undo-PraRunImport
    Initialize-PraPermissionCache -Context $context
    if ([string](Get-PraValue $context 'PreviewStaging' '')) {
        try { [IO.Directory]::Delete($context.PreviewStaging, $true) } catch { try { Write-PraLog -Context $context -Message ('The temporary Preview folder could not be deleted: {0}' -f $_.Exception.Message) -Level Detail } catch { $null = $_ } }
    }
    if ($context.AllowMutation -and [string](Get-PraValue $context 'PhaseWriteFolder' '') -and -not [bool](Get-PraValue $context 'PhaseDataSaved' $false)) {
        try { $null = Save-PraPhaseData -Context $context -Folder $context.PhaseWriteFolder; $context.PhaseDataSaved = $true }
        catch { Write-PraLog -Context $context -Message ('The data for the global report could not be saved ({0}).' -f $_.Exception.Message) -Level Detail }
    }
    if (Get-Command Close-PraCloudSession -ErrorAction SilentlyContinue) {
        try { Close-PraCloudSession -Context $context } catch { Write-PraItem -Context $context -Status Warn -Text ('The sign-out of Microsoft 365 failed ({0}). What this run did is not affected. If a session is still open, close it: Disconnect-ExchangeOnline -Confirm:$false; Disconnect-MgGraph' -f ([string]$_.Exception.Message -replace '\s+', ' ')) }
    }
    # What a failed run proposes when no step set a more specific next step.
    try { $context.FallbackNext = @(Get-PraFallbackNext) }
    catch { $context.FallbackNext = @('Fix the problem named above, then run the same command again with the same options.') }
    Disable-PraProtection
    $result = Complete-PraRun -Context $context
    # A run whose pipeline was stopped gives its exit code to the process only through the host.
    if ($interrupted -and (Test-PraOwnEntryProcess)) { try { $Host.SetShouldExit([int]$result.ExitCode) } catch { $null = $_ } }
    if ($PassThru) { $result }
    exit $result.ExitCode
}

# SIG # Begin signature block
# MIImKgYJKoZIhvcNAQcCoIImGzCCJhcCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCA0siUTCq1/j813
# pxOREGRisVEsaqbnXk26os+kYJuFN6CCDW8wggZyMIIEWqADAgECAghkM1HTxzif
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
# AQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCCZsdyJ7UBy
# 4t1f5PaKc9PPnQS/oNOIAow6FtPAEzapSjANBgkqhkiG9w0BAQEFAASCAgBxEAkI
# xWBvxshF9tR5/AH2dXfrZBTt7EVoOkGP9as8MFL+mw2l3fyucrqZUECs+LiCB5CS
# cmM6QG8xKmFouMeoC5eUaARzWVt44g8TIpR3wlDwYOnP5c96HJffzJ1KF5kxaiqV
# n22sRvLwUBYSOYYGLM9MZAI+ErgY8SLhcRHV503KKJueL8f3nKqksKjaQYheqPjA
# SzlQUO11+cPIR2VIVIzvbbzwAEfo+GO57aHNUaBNb+3V2P6KsN+Y1pN79VryGHWy
# 8/fFcdIW9reEGXXNfwpbNrSUzJxYGiNsiTsGNnT45hLKnhQTSLByFeCJdYBZQapy
# 9845NxNI15/GKWwydK/Y/YZwarP4FfM8mTs3/uzf/vWwprtoUD1yDQiKkQkxWmjc
# qHGdlUySVQpTtVNoV+Rd460BaUIxOxLGc7REStE7VglhmirJQ5Do3ECFkp8VIoIC
# ZCcq0+mcNo7zp0+QePS2W510/u1R3L2nfGslAn2rsqu13JWUA+43W7fjwF39EIJx
# PY0AfCzGF2b1Ea4CASnH9OO8coSl8pw3rKdaEpHVEiB6cQ1Qlu0waSZBrLQShReB
# iTyqJRE0e+0rndSbhCr6plZcG12bkBABtm9xfYDsaQMX6oqdpAw1WvkQ494lefIS
# 6JSY1eWEBcJewIUoTGV3bbgyn6V98FxI7paMN6GCFM4wghTKBgorBgEEAYI3AwMB
# MYIUujCCFLYGCSqGSIb3DQEHAqCCFKcwghSjAgEDMQ0wCwYJYIZIAWUDBAIBMIGJ
# BgsqhkiG9w0BCRABBKB6BHgwdgIBAQYMKwYBBAGCqTABAwYBMDEwDQYJYIZIAWUD
# BAIBBQAEIAH/6jX7IlM1i7KRUngm/rO7HbFSkDWgELZEV3DTjdmlAghf9q1+Dgpr
# MBgPMjAyNzAxMDExMTQ5MDBaMAMCAQECEBsDgD6hNiX5jDOpPn5TW8mgghGnMIIE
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
# AQkQAQQwHAYJKoZIhvcNAQkFMQ8XDTI3MDEwMTExNDkwMFowKAYJKoZIhvcNAQk0
# MRswGTALBglghkgBZQMEAgGhCgYIKoZIzj0EAwIwLwYJKoZIhvcNAQkEMSIEIJOP
# whAOT6lwKOyJxY098GSbJc6r8Qj1fqahe2NBRzyIMIHIBgsqhkiG9w0BCRACLzGB
# uDCBtTCBsjCBrwQgV0/qF6r6XnxqK5sIyZixc15FCzhzykTmokygkw5j87AwgYow
# dqR0MHIxCzAJBgNVBAYTAlVTMQ4wDAYDVQQIDAVUZXhhczEQMA4GA1UEBwwHSG91
# c3RvbjERMA8GA1UECgwIU1NMIENvcnAxLjAsBgNVBAMMJVNTTC5jb20gVGltZXN0
# YW1waW5nIElzc3VpbmcgUlNBIENBIDICEFRD+De9Wu4YAYRyuFzajuMwCgYIKoZI
# zj0EAwIERzBFAiBo4uA8RJBqnmuQeiip6YofV1oqVwH3mOzi/pnTVW3OjQIhAIUH
# KpurUuwN/AuLXiVFpsa2yoeI7Ha/cjXvGYbJ05TW
# SIG # End signature block
