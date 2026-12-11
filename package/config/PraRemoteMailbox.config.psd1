#
#  PRA Remote Mailbox - configuration file
#  --------------------------------------------------------------------------
#  Author  : Nicolas Fabert
#  Version : 3.3.3
#
#  This file is read by Invoke-PraRemoteMailbox.ps1. It is a PowerShell data
#  file: text between quotes, $true / $false, numbers, and @( ) for lists.
#  Lines starting with # are comments. An unknown setting is refused
#  (spelling mistakes are detected).
#
#  Relative paths (.\Backups, .\logs ...) are relative to the tool folder. Inside the tool folder only
#  .\Backups, .\logs and .\reports are accepted for BackupFolder, Logging.Folder and Report.Folder (the signed
#  package must not receive other files); use a folder outside the tool folder for anything else.
#  Everything is set here; the command line only chooses the action
#  (see docs\PraRemoteMailbox-Guide.md, chapter 6).
#
#  Two-server setup: the AD server and the cloud server each have their copy
#  of this file, with the SAME Environment (a batch is only accepted by a
#  configuration of the same Environment).
#
@{
    # Label of this environment, used in the backup file names (letters, digits, - _ .).
    Environment      = 'PROD'

    # Domain controller used for EVERY read and write of a run (writable DC).
    # Recommended: always the same DC (the AD versions uSNChanged are per DC). '' = discovered.
    DomainController = ''

    # ---------------------------------------------------------------------
    # Which mailboxes are converted (Convert without -Identity).
    #   Auto  : every on-premises mailbox (homeMDB set) under SearchBase ('' = whole domain)
    #   OU    : every on-premises mailbox under SearchBase (SearchBase required)
    #   Group : members of GroupDN (recursive)
    #   Csv   : the objects listed in CsvPath (column Identity = UPN, sAMAccountName, DN or GUID)
    # System mailboxes (HealthMailbox*, SystemMailbox*, Microsoft Exchange*) are always excluded.
    # ---------------------------------------------------------------------
    Scope = @{
        Mode                   = 'OU'
        SearchBase             = ''
        GroupDN                = ''
        CsvPath                = ''             # e.g. '.\config\Targets.csv' (see Targets.sample.csv)
        IncludeShared          = $true          # shared mailboxes (msExchRecipientTypeDetails 4)
        IncludeRoom            = $false         # room mailboxes (16)
        IncludeEquip           = $false         # equipment mailboxes (32)
        ExcludeSamAccountNames = @()            # sAMAccountName never converted
    }

    # ---------------------------------------------------------------------
    # User mailboxes -> RemoteUserMailbox.
    # ---------------------------------------------------------------------
    Remote = @{
        RecipientType    = 1        # msExchRemoteRecipientType: 1 = provision a new cloud mailbox
        HandleArchives   = $true    # + 2 (archive) when the user has an on-premises archive
        ClearMailboxGuid = $true    # clear msExchMailboxGuid (a new, empty cloud mailbox is created)
    }

    # targetAddress of the remote mailbox: <alias>@RoutingDomain, or the existing proxy address in
    # this domain when AutoDetect finds one.
    Routing = @{
        AutoDetect    = $true
        RoutingDomain = ''
    }

    # Group-based licensing: users are added to this AD group (synchronised to Entra ID, it carries
    # the Exchange Online licence). Recover removes them again (unless they were already members).
    Licensing = @{
        Enabled = $true
        GroupDN = ''
    }

    # ---------------------------------------------------------------------
    # Shared mailboxes -> RemoteSharedMailbox (never licensed). Used when Scope.IncludeShared = $true.
    # ---------------------------------------------------------------------
    SharedMailbox = @{
        Enabled             = $true
        RemoteRecipientType = 97             # 97 = first provisioning of a shared mailbox; 99 = with archive
        # Where the FullAccess / SendAs holders are read (Exchange on-premises is not needed):
        #   AD              : ACEs of the shared mailbox object (FullAccess in msExchMailboxSecurityDescriptor,
        #                     SendAs in nTSecurityDescriptor); groups are expanded to their members
        #   Csv             : CsvPath, columns Shared,Group: the members of Group get FullAccess + SendAs
        #   CustomAttribute : the AD group whose <CustomAttribute> = name of the shared mailbox
        #   None            : FullAccess / SendAs not reproduced
        PermissionSource    = 'AD'
        CsvPath             = ''             # PermissionSource = Csv (see SharedPermissions.sample.csv)
        CustomAttribute     = 'extensionAttribute1'
        CaptureSendOnBehalf = $true          # SendOnBehalf from publicDelegates (any PermissionSource)
        GrantFullAccess     = $true          # grant the permissions in Exchange Online (Convert)
        GrantSendAs         = $true
        GrantSendOnBehalf   = $true
        AutoMapping         = $true          # FullAccess: the shared mailbox appears in Outlook
        # Accounts never reproduced as trustees (on top of SELF, SYSTEM and the admin groups).
        ExcludeTrusteeSamAccountNames = @('Administrator')
        # Recover: the cloud shared mailbox is deprovisioned before its on-premises attributes come
        # back (default). $true = keep the cloud shared mailbox (rare).
        KeepCloudSharedOnRecover = $false
        # Recover -Phase Cloud always writes a Finalize package; it never restores AD.
        # With -Phase Both, $true also defers final AD restoration to a separate Finalize run
        # (automatic when the ActiveDirectory module is not on this server).
        DeferOnPremRestore  = $false
    }

    # ---------------------------------------------------------------------
    # Optional forced Active Directory replication, before the Entra Connect synchronisation.
    #   ForceReplication = $true : each object changed in the run is pushed from the domain controller that was written to the other
    #                  writable domain controllers (Sync-ADObject), then read back there. A domain controller that does not confirm
    #                  is a warning that names it (the synchronisation still runs). Needs the right to replicate a single object
    #                  (normally Domain Admins). OFF by default; -ForceAdReplication or the checkbox of the window turn it on for one run.
    #   ReplicationTargets : optional list of domain controllers to restrict it to (for example the ones the Entra Connect connector reads);
    #                  empty = every other writable domain controller of the domain.
    # ---------------------------------------------------------------------
    Directory = @{
        ForceReplication              = $false
        ReplicationTargets            = @()
        ReplicationVerifyAttempts     = 6
        ReplicationVerifyDelaySeconds = 10
    }

    # ---------------------------------------------------------------------
    # Entra Connect synchronisation after the AD changes (Apply).
    #   Sync = $true : one cycle is run and the tool waits for its end before the cloud part.
    #                  On this server (ADSync module) or on Server through PowerShell remoting.
    #                  Checked before any AD change.
    #   Sync = $false: the operator runs it (Start-ADSyncSyncCycle -PolicyType Delta).
    # ---------------------------------------------------------------------
    EntraConnect = @{
        Sync           = $true
        Server         = ''    # '' = this server
        PolicyType     = 'Delta'
        TimeoutMinutes = 15
    }

    # ---------------------------------------------------------------------
    # Microsoft 365 tenant and sign-in (cloud part).
    #   Interactive : AppId and CertificateThumbprint empty; the administrator signs in
    #                 (UserPrincipalName = expected account, '' = any).
    #   Certificate : AppId + CertificateThumbprint of an app registration (unattended runs,
    #                 see the guide, annex C).
    # ---------------------------------------------------------------------
    Cloud = @{
        TenantId              = ''
        Organization          = ''
        AppId                 = ''
        CertificateThumbprint = ''
        UserPrincipalName     = ''
        CheckMailbox          = $true        # wait for the mailbox (Convert) / its removal (Recover)
        CheckLicense          = $true        # wait for a licence with Exchange enabled (users)
        MailboxCheckVia       = 'Exo'        # Exo (mailbox type in Exchange Online) or Graph (provisioning)
        RequiredSkuPartNumber = ''           # '' = any licence with Exchange; e.g. 'SPE_E3'
        IdentityCheck         = 'Anchor'     # Anchor = the Entra ID account must carry the AD source anchor (objectGUID or ms-DS-ConsistencyGuid); Off = accounts are found by UPN only
        RetryBudgetObjectSeconds = 180       # most seconds one object waits in retries of throttled or unreachable cloud calls (0 = no retry)
        RetryBudgetRunMinutes    = 30        # most minutes the whole run waits in retries; used up, the run stops cleanly (0 = no retry)
    }

    # Exchange Online module.
    Exo = @{
        MinModuleVersion        = '3.10.1'   # the module must be at least this version (the tool stops before any change otherwise)
        UseSubprocess           = $false     # $true = every Exchange Online call in a child PowerShell
        ChildStart              = 'Auto'     # how that child gets its script: Auto = through its standard input, or directly from the temporary file when the execution policy is AllSigned (the file start uses -ExecutionPolicy Bypass for that child only; a Group Policy cannot be overridden), with the temporary file as the fallback when the standard input start cannot run or is refused by the policy; Stdin = standard input only; File = the temporary file only. Any case. Used only with UseSubprocess
        DisableWAM              = $false     # $false (default) = interactive sign-in through the Windows broker (WAM); $true = browser sign-in instead, for Exchange Online and for Microsoft Graph
        GrantVerifyAttempts     = 13         # re-reads after ONE grant (never retried)
        GrantVerifyDelaySeconds = 10
    }

    # How long the cloud part waits (Entra Connect + Exchange Online provisioning can take 15-60 min).
    Polling = @{
        IntervalMinutes = 1
        TimeoutMinutes  = 60
    }

    # ---------------------------------------------------------------------
    # Retention tag: written at Convert so that an adaptive scope of a Purview retention policy
    # keeps the old mailbox (extensionAttributeN on-premises = CustomAttributeN in Exchange Online).
    # Recover restores the original value. PolicyGuid is used by -Action Check -Expect Retained and by the
    # retention check that comes before a Recover.
    #   CheckBeforeRecover = $true : before it removes the cloud mailboxes, a Recover (Preview and Apply, AD part) reads each mailbox that
    #                  carries the retention tag and checks that the retention policy holds it. The Apply STOPS, before any change, when a
    #                  mailbox is not covered or cannot be checked (for instance PolicyGuid is empty); the Preview says so and the Apply
    #                  is then refused. -AcceptRetentionRisk (a checkbox in the window) goes on for ONE run: the run says so in a warning.
    #   CheckBeforeRecover = $false: the check is off for every run. Each Recover says so once, in a warning; it never claims the check passed.
    #   ProofMaxAgeHours   : two-server setup. The AD server often cannot ask Exchange Online. A Check -Expect Retained -Batch <id> on the cloud
    #                  server writes a retention proof (RetentionProof-...json and its .sha256 file, in its Backups\Outbox folder). Copied to the
    #                  Backups\Inbox folder of the AD server, it stands in for the check of a Recover (phase AD) when it is intact, of this batch
    #                  and Environment, not older than this many hours (1 to 720), and covers every object of the Recover. Where Exchange Online
    #                  can be asked (phase Both, a certificate sign-in, or an interactive console) its answer decides and the proof is read only
    #                  when Exchange Online cannot be reached. The hours are the setting of the server that reads the proof (the AD server).
    #                  The proof must also be of the same Convert batch file and, when PolicyGuid is set here, of that policy. Only the NEWEST
    #                  proof of the batch counts; an older proof never completes it. Without PolicyGuid here the proof is accepted and the run prints
    #                  the policy GUID the proof names.
    #   RequireLiveCheck   : $true = a Recover never reads a retention proof: it goes on only when Exchange Online answers in the run itself (a certificate
    #                  sign-in, phase Both, or a person who signs in at a console without -Force). Without that answer the Apply stops before any change and says
    #                  how to give the run a way to sign in. $false (default) = the proof stands in as described above, and the run says what it accepted.
    #                  The window has a checkbox for one run.
    # ---------------------------------------------------------------------
    Retention = @{
        Enabled              = $true
        PolicyName           = 'PRA-Converted-Retention'
        PolicyGuid           = ''            # (Get-RetentionCompliancePolicy '<name>').Guid
        UseComplianceSession = $false        # find the GUID from PolicyName (interactive Connect-IPPSSession)
        CheckBeforeRecover   = $true         # $false = no retention check before a Recover
        ProofMaxAgeHours     = 24            # age limit of a retention proof from the cloud server (1 to 720 hours)
        RequireLiveCheck     = $false        # $true = a Recover never reads a retention proof: Exchange Online must answer in the run
        Tag = @{
            Enabled   = $true
            Attribute = 'extensionAttribute1'
            Value     = 'Converted'
        }
    }

    # Default phase when -Phase is not given: Both (one server does AD + cloud), AD or Cloud.
    Execution = @{
        Phase = 'Both'
    }

    # ---------------------------------------------------------------------
    # Files. Backups hold AD attribute values: keep them on a durable, protected volume and copy
    # them outside the server. Each batch is a private folder Backups\Batch-<id>.
    # Protection at rest (optional, OFF by default): the files that hold directory data are written as an AES-256-GCM envelope.
    #   Protect               : Off (default) | Certificate | Passphrase, in any letter case. What is protected: the backup files of Convert and Recover (the typed JSON and the raw capture),
    #                  the AD proof (State file), the Finalize manifest, the phase data of the global report and the transfer packages. NOT protected: the journal (it is appended line
    #                  by line), the logs, the reports, the retention proofs, the .sha256 and .auth files and the markers.
    #                  Files that are already there are never rewritten: a protected file and a clear file can sit side by side, and both are read.
    #   CertificateThumbprint : Protect = Certificate. The thumbprint of a certificate with an RSA key of 2048 bits or more, in CurrentUser\My or LocalMachine\My, with its private key
    #                  (the tool reads back what it writes). A random 256-bit key protects each file and is wrapped with the public key (RSA-OAEP, SHA-256).
    #   KeyFile               : Protect = Passphrase, unattended runs. The key file of 32 random bytes (create it with .\Invoke-PraRemoteMailbox.ps1 -NewAuthKeyFile <file>). Empty = the passphrase is
    #                  typed at a console twice (or given as -ProtectPassphrase, a SecureString) and a key is derived from it (PBKDF2-SHA-256, 600 000 iterations, a random salt).
    #   Losing the certificate (its private key), the key file or the passphrase means LOSING the backups, the proofs and the packages it protects: nothing can open them. Keep a copy of the key
    #   (the PFX file of the certificate with its password, or the key file) in a safe place away from the backups. The .sha256 files and the manifests hash the protected bytes, so a copy can be
    #   checked without the key. With two servers, the other server needs the same key to read the packages. The envelope protects the content; it does not prove who wrote it (use
    #   Transfer.Authenticate for that). A certificate whose private key cannot be exported is a warning: the files can then be read only on a computer that holds that key.
    # ---------------------------------------------------------------------
    Storage = @{
        BackupFolder          = '.\Backups'
        ForbiddenBackupRoots  = @()           # volumes where backups are refused (e.g. temporary disks 'D:\')
        Protect               = 'Off'
        CertificateThumbprint = ''
        KeyFile               = ''
    }
    # Logging. Every key after Folder is optional and a configuration without them behaves as before.
    #   WindowsEvents       : Auto (default) = one event in the Windows Application log (source PraRemoteMailbox) when an Apply starts, ends or fails, and one
    #                  for each safety override of the run (-AcceptRetentionRisk, -Force, -IgnoreProof, a protection turned off). The text holds identifiers and counts
    #                  only. The source is registered once, when the tool runs as administrator; without it, and without administrator rights, the run says so once and goes on.
    #                  Off = no event. Any case. A failed event never changes the result of the run.
    #   JournalChain        : $true = each new line of the batch journal also carries the SHA-256 of the line before it, so that an edited, cut or removed line is
    #                  seen when the journal is read. It is a seal against careless changes, not against someone who recomputes it. OFF by default; a journal
    #                  without the chain is read as before.
    #   RequireJournalChain : $true = a Recover stops, before it writes anything, when the chain of the batch journal is broken. $false (default) = one warning.
    #   TimestampOffset     : $true = each line of the text log carries the UTC offset of the local time (2026-01-31 14:05:09.123+01:00). OFF by default: the line format is unchanged.
    Logging = @{
        Folder              = '.\logs'       # one log + one transcript per run
        WindowsEvents       = 'Auto'
        JournalChain        = $false
        RequireJournalChain = $false
        TimestampOffset     = $false
    }
    Report = @{
        Enabled = $true                      # CSV + HTML report of each run
        Folder  = '.\reports'
    }

    # ---------------------------------------------------------------------
    # Protection of the folders of the run. At every start the tool reads (never changes) who can write to the package folder, the configuration
    # and list files, the backup folder with Inbox, Outbox and Finalize-*, the log and report folders, the folders of the modules and the PowerShell
    # folder, and who can read the backup, log and report folders. Anything outside SYSTEM, Administrators, the account that runs the tool and the
    # domain administrators is one warning with the icacls command that removes it.
    #   RequireProtectedFolders = $true : an Apply (never a Preview, never a Check) stops before it writes anything when the package, configuration,
    #                  list, backup, log or report folders are exposed; a Preview says that the Apply would stop. The folders of PowerShell and of the
    #                  modules are only warned about. The window has a checkbox for one run. OFF by default.
    #   AcceptedWriterSids : SIDs (S-1-5-...) that you accept as writers or readers, for example a group of your own administrators: they are not reported.
    #   AcceptedModuleFileHashes : SHA-256 values (64 hexadecimal characters, any letter case) of Microsoft.Graph.Authentication.Loader.dll, the one file of the Microsoft Graph
    #                  modules that Microsoft publishes unsigned (no file of Exchange Online is concerned). The tool pins the one of Microsoft.Graph.Authentication 2.41.1, 2.41.2 and 2.42.0.
    #                  With several Graph versions installed it takes the highest whose file is pinned or listed here. Only when none is, the error names the file and its
    #                  SHA-256: install a pinned version, or, after checking the file, put its SHA-256 here. A pinned version whose file differs is reinstalled, never listed. Empty by default.
    # ---------------------------------------------------------------------
    Security = @{
        RequireProtectedFolders = $false
        AcceptedWriterSids      = @()
        AcceptedModuleFileHashes = @()
    }

    # ---------------------------------------------------------------------
    # Files that travel between the two servers (transfer packages, retention proofs) and the batches they carry. Every check below warns first; each
    # Require setting turns one warning into a refusal, before anything is written. All of them are OFF by default, and a configuration without them
    # behaves as before. A package, a proof or a backup written by an older version is always accepted (it carries no tenant, no domain, no .auth file).
    #   RequireLocalOriginal = $true : a Finalize stops before it restores anything when a file that the AD server wrote itself (the Convert backup, the Recover backup, the AD proof)
    #                  differs, by content, from the original kept in this server's Backups\Batch-* folders, or has no original here (another server, a rebuilt Backups folder).
    #                  The comparison is the same for a package, a folder and the window, and only the Finalize makes it. The window has a checkbox for one run.
    #   RequireConfigMatch   = $true : a Recover or a Finalize stops before any write when the licence group, the retention tag or the domain controller
    #                  named by the batch is not the one of this configuration (a domain controller only when this run connects to the one the batch names).
    #   RequireSameDomain    = $true : a package, a backup or a retention proof that records another tenant (Cloud.TenantId) or another domain than this run knows
    #                  is refused, and so is a package whose domain cannot be compared because this run could not read the domain of its AD server.
    #                  Files of older versions record none and are accepted.
    #   Authenticate         = $true : a shared secret (a passphrase typed on each server, or a key file) protects the packages and the retention proofs: each one
    #                  is written with a .auth file (an HMAC-SHA-256 of what the file is) next to it, and each file read here is checked against it. A file
    #                  without a valid .auth file is a warning. BOTH servers hold the secret: the check proves that a holder of the secret made the file, not
    #                  which server did. It does not replace the comparison with the originals (RequireLocalOriginal). Nothing is stored: the passphrase is
    #                  typed at a console (or given as -AuthPassphrase, a SecureString), the key file is read when needed.
    #   RequireAuthentication = $true : like Authenticate, and a package, a retention proof or a Finalize folder without a valid .auth file is refused (a folder copied by hand can carry none, unless a
    #                  verified import left it or this server made it). Limit: a Batch-* folder copied by hand for the cloud phase or for Check -Batch is not checked for a .auth file. Implies Authenticate.
    #   KeyFile              : the key file of the shared secret ('' = the passphrase is typed). Create it with .\Invoke-PraRemoteMailbox.ps1 -NewAuthKeyFile <file>:
    #                  32 random bytes as base64 text, readable by the account that runs the tool, SYSTEM and Administrators only. Copy it to the
    #                  other server by a channel you trust and give it the same rights there. Anyone who holds the file can make files that pass the check.
    # ---------------------------------------------------------------------
    Transfer = @{
        RequireLocalOriginal  = $false
        RequireConfigMatch    = $false
        RequireSameDomain     = $false
        Authenticate          = $false
        RequireAuthentication = $false
        KeyFile               = ''
    }

    # Cleanup helper (.\Invoke-PraRemoteMailbox.ps1 -Action Cleanup): the Preview lists, -Mode Apply deletes after a typed word. Never automatic.
    #   OlderThanDays : a batch that is finished (rolled back and verified) is a candidate when it is older than this many days, and so are logs, transcripts, effective configurations, reports and
    #                  the other leftovers that are older than this. 1 to 3650. A batch that is not finished is never listed.
    Cleanup = @{
        OlderThanDays = 90
    }

    # The window (-Gui).
    #   NetworkProbes = Auto : the Setup page tests that Microsoft 365 can be reached (HTTPS requests to the sign-in and Exchange Online addresses) and, when
    #                  an Entra Connect server is set, that it can be used (a remote command). Off : none of these tests is made, the lights say so (use it on
    #                  an Active Directory server that must stay isolated). Auto or Off, in any letter case.
    Console = @{
        NetworkProbes = 'Auto'
    }
}
