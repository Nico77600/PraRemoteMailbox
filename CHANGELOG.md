# Changelog

All notable changes of PRA Remote Mailbox. Author: Nicolas Fabert. Versions follow `MAJOR.MINOR.PATCH`:
a MAJOR version changes the command line or the configuration file, a MINOR version adds a feature,
a PATCH version fixes a defect. The backup formats have their own version (see the guide, annex D).

## 3.3.4 — 2027-01-01

### Fixed
- The console can finish a batch whose directory part is done but whose Entra Connect sync did not run: the preview, the run and the check of the result now go through.
- Finishing a batch again after a failed sync replaces the package that the first run wrote, instead of stopping on "already exists". Only a package proved to be the one of the same batch is replaced; the run says so, and the next steps tell you to replace the copy that is already on the other server. An import that stops on the folder of the older package now says what to do.
- Importing a package no longer stops when an antivirus holds a file of it for a moment: the tool tries again for a few seconds, and otherwise says plainly what to do.
- The main buttons of the console keep the brand colour when the mouse is over them or pressed, in the light and the dark theme.
- The user guide names the report button as the console shows it: *Open report* or *Open global report*.

## 3.3.3 — 2026-12-11

### Changed
- Microsoft Graph 2.42.0 is accepted by the check of the modules: the SHA-256 of its unsigned loader is pinned, like the ones of 2.41.1 and 2.41.2. The minimum versions do not change.
- The README has a Quick start in five steps, and its links to *Minimum permissions* and *Two servers, one file* lead to the section that holds them.
- The CI uses PowerShell 7.6.11 and Pester 6.3.0.

## 3.3.2 — 2026-12-08

### Fixed
- Recover of a shared mailbox: Exchange Online can leave the deprovisioned object as a plain account (`User`, or `DisabledUser`) instead of a MailUser. The cloud check read only `Get-EXORecipient`, which does not list such an account, so it waited until its timeout and no final restore was ever packaged. For a shared mailbox, an absent mailbox with a `User`, `DisabledUser` or `MailUser` account, read with `Get-User -Filter`, now confirms the deprovisioning. A user mailbox must still come back as a MailUser.
- Recover: the cloud check reads the `LegacyExchangeDN` of the deprovisioned cloud mailbox (best effort, with `Get-User`), and the final restore (Finalize, or phase Both) adds it on premises as an X500 address when the Entra Connect writeback did not bring it. A shared mailbox gets it with its own final restore; a user mailbox gets a final restore only when the address is missing from what the AD phase restored, with a warning about the writeback. Replies to messages sent from the cloud during the disaster then keep working when the hybrid writeback of Entra Connect does not reach the object. A Finalize package carries the value in the optional `CloudX500` field of its items; a package written by an earlier version is still read.

### Changed
- Documentation: the README, the package README and the guides start with the prerequisites and the console, the usual way to use the tool; the command line comes second. A new *Special cases* table in the README, and the user guide splits its troubleshooting table by moment (opening the console, a preview or a run, packages and backups).
- Documentation: a server that cannot check the publisher's certificate (no Internet, as after a disaster) starts the console with `pwsh -ExecutionPolicy Bypass -STA -File .\Invoke-PraRemoteMailbox.ps1 -Gui`, so that no PowerShell window that the console opens is left waiting on its own. The tool still checks its own signatures and files at each start.

## 3.3.1 — 2026-12-02

### Fixed
- A UPN or a name with an apostrophe (`o'brien@contoso.com`) is read correctly in Exchange Online; in the retention check, one such object no longer makes the search of the 49 others fail.
- An interactive cloud sign-in that waits behind other windows is easier to find: a notice in the cloud window says where it waits, and `Exo.DisableWAM` now also covers Microsoft Graph (`$true` signs in through the browser for both; the Graph option is set for the sign-in only and put back afterwards, also after a window that was closed during the sign-in).
- A module of the same name and version found earlier in the module path can no longer run inside the tool: the files of Microsoft Graph and ExchangeOnlineManagement must have a valid Microsoft signature before they are imported, by the full path of the checked copy, in the process and in the Exchange Online child process. The check takes a few seconds, once per run. The one file that Microsoft publishes unsigned (the Graph loader) is accepted only by its SHA-256: pinned for Microsoft.Graph.Authentication 2.41.1 and 2.41.2, or listed in the new `Security.AcceptedModuleFileHashes`; with several Graph versions installed, the highest one that is usable is taken. The refusal names the folder and keeps its own Next steps (delete a copy that you did not install, or install the module again) in a Check, a Preview and an Apply.
- A batch ID that PowerShell reads as a number (`96829e48`, `00123456`) is quoted in the commands of the Next steps, so that the command works as printed.
- A transfer package that records another domain than the one the AD server reads is warned about, and refused with `Transfer.RequireSameDomain`, before any write; a run that could not read its own domain (or only the half of it that the package does not record) says so, and stops with `Transfer.RequireSameDomain`.

### Changed
- The plan warns once about the SendAs holders of a shared mailbox that come only from inheritance and are not reproduced.
- The CSV files show the control characters of a name as placeholders.
- The retention gate counts the objects without a mailbox as covered, in both of its messages.
- Guides: the interactive sign-in, the interactive sign-in under `AllSigned`, the check of the modules, and the replication right that takes effect once it has replicated.

## 3.3.0 — 2026-11-27

**PowerShell 7.6 is now required.** Windows PowerShell 5.1 and PowerShell 7.5 are refused before any code runs: install PowerShell 7.6 LTS before replacing the package folder. Files written by older versions are still read, every new setting is optional, and a new check warns before it refuses.

### Added
- Transfer packages: the fingerprint of a package (`-ExpectedFingerprint`), a comparison of a Finalize with the originals kept on the AD server, tenant and domain recorded in new files, and an optional shared secret (`Transfer.Authenticate`, a `.auth` file). Refusals exist only behind the `Transfer.Require...` settings or `-ExpectedFingerprint`.
- Optional protection of backups and packages at rest (`Storage.Protect`: AES-256-GCM, with a certificate, a key file or a passphrase).
- `-Action Cleanup`: lists the finished batches, the old logs and the reports, and deletes them only after you type a word.
- The Preview of the AD part reads the permissions of each object and warns when your account is likely to be refused.
- Windows events for each Apply and each safety override (`Logging.WindowsEvents`), the overrides recorded in the log, the summary and the report, the account in every journal line, and an optional hash chain of the journal (`Logging.JournalChain`).
- A package signed by the owner starts on an isolated server, without the public root certificate, with one warning, also kept in the log and the report of the run, while the signing certificate is valid.
- Start-up checks that warn: the versions and paths in use, who can write or read the folders of the tool (`Security.RequireProtectedFolders` makes an Apply refuse), and what the run will use.
- Optional strict settings, off by default: `Retention.RequireLiveCheck` (a Recover never reads a retention proof; Exchange Online must answer in the run) and `Logging.RequireJournalChain` (a Recover stops when the chain of the batch journal is broken). `Console.NetworkProbes = 'Off'` stops the network tests of the Setup page, for an Active Directory server that must stay isolated.
- The Exchange Online child process starts from its standard input, without a temporary script (`Exo.ChildStart`), and from a script file with `-ExecutionPolicy Bypass` for itself only under the `AllSigned` execution policy, after the tool checked the Microsoft signature of the installed module, with a clear error when a Group Policy enforces it; the HTML reports carry a Content-Security-Policy; an optional UTC offset in the text log (`Logging.TimestampOffset`).
- Guides: the quick rights, then the exact list; the versions; hardening; the data the tool writes and how to keep and delete it; removal; the network connections; the events; SECURITY.md with the supported versions, the verification of a release and the renewal of the signing certificate.
- Repository: CI on PowerShell 7.6 with pinned tools, a monthly dependency watch, a bill of materials and a source comparison for each release.

## 3.2.0 — 2026-11-22

### Added
- Batches of thousands of objects: planned, measured and documented for 5,000 objects per batch.
- Retention check before a Recover: it stops when a cloud mailbox is not held by the retention policy. `-AcceptRetentionRisk` (a checkbox in the console) accepts the risk for one run; `Retention.CheckBeforeRecover` turns the check off; on two servers the cloud server writes a retention proof that the AD server accepts for `Retention.ProofMaxAgeHours` hours.
- Cloud accounts are confirmed against Active Directory before any cloud write (`Cloud.IdentityCheck`); the cloud part now reads Microsoft Graph for every object, so `User.Read.All` is needed for every run.
- Throttled or unavailable Microsoft Graph and Exchange Online reads are retried with a budget per object and per run (`Cloud.RetryBudgetObjectSeconds`, `Cloud.RetryBudgetRunMinutes`).
- Console: **To do** and **Finished** sections in the batch lists, the retention checkbox and proof line on Recover, Ctrl+C in the terminal no longer stops the window, and the activity log keeps its last 2,000 lines.

### Changed
- The global report has no silent cap: full CSV files and a light HTML page that stays fast with thousands of objects.
- A Recover warns about objects changed since their batch, and *Deny* entries of a shared mailbox are reported.
- A phase can be run again from the same transfer package.

### Fixed
- A run that is interrupted (Ctrl+C, closed window) never ends as a success; a partly converted batch can be continued or rolled back.

## 3.1.4 — 2026-11-13

### Added
- Convert the members of an AD group for one run (`-Group <name or DN>`, or **AD group** in the console Task page): nested groups included, every member not converted listed with its reason.

### Fixed
- Every value you type or pick ignores letter case (parameters, configuration values, Environment, CSV, batch and package names).
- The install commands given by the tool and the guides work (one `Install-Module` per module).
- A run refused before any change shows 0 done and writes no global report; an answer "no" ends `RESULT: CANCELLED`. A Preview says "ready" and "planned", never "done".
- Every failed run ends with a next step and a command that works: refused options, a refused AD write, an unreachable domain controller, a cloud wait that timed out, an object already converted (its current batch).
- Two servers: copy the zip **and** its `.sha256` file; the rollback command after a cloud step is the AD phase.
- Plain messages for a failed Entra Connect cycle, a Check and the Exchange Online session check. The Setup page shows one "Cloud modules" light.
- A log folder that cannot be created is reported once, as one error.

## 3.1.2 — 2026-11-10

### Fixed
- The console no longer prints "unapproved verbs" warnings at start.
- Entra Connect: before a conversion the tool proves that your account can use the sync, and stops with nothing changed if not. A sync that fails after the AD changes ends "Pending" with the package and the exact next steps; `-Phase AD -Batch <id>` (in the console: Continue a batch) finishes such a batch, and a repeated conversion points to it.
- Minimum versions: Microsoft Graph 2.41.1 (one same version for all its modules) and ExchangeOnlineManagement 3.10.1. The tool checks them before any change and gives the exact install command, in the run and on the Setup page.
- A phase AD that ends with a package now exits 2 ("next step required"). A domain controller that refuses the account is told plainly and its empty backup folder is marked. A missing `-Action` stops at once.
- X500 control: the mailbox's own legacyExchangeDN is no longer reported missing, the wait says that the mailbox is ready, and the warning is simpler. Check and the cloud phases no longer need the conversion scope. A Preview started with a package prints the package in its Next steps. The console says in plain words when Microsoft 365 is blocked (firewall or proxy).

## 3.1.1 — 2026-11-09

Documentation only: no change to the tool itself.

### Changed
- User guide: the whole journey on one or two servers in one place (what to click, which file the tool writes, where to copy it),
  and how the batch ID links a move to its rollback weeks later.
- User guide: the cloud part of a two-server rollback, step by step with pictures.

## 3.1.0 — 2026-11-06

### Added
- **X500 control at Convert.** The AD phase now also reads `legacyExchangeDN` (read only, never written or restored) and
  records in the batch the X500 addresses the cloud mailbox must carry: `X500:<legacyExchangeDN>` plus the X500 addresses
  already in the on-premises `proxyAddresses`. Once the mailbox is ready, the cloud phase proves them in Exchange Online
  (the Entra `proxyAddresses` when the mailbox check goes through Graph), re-reads a few times for a synchronisation lag,
  and warns per mailbox when one is missing: replies to old messages and meeting updates could bounce (IMCEAEX NDR).
  The conversion stays done.
- The preview shows *X500 to verify after the conversion: N*; `-Action Check` and the console's *Check a mailbox* show
  the same comparison, read only. The warning is counted in the result, the reports and the Next steps.

### Changed
- A batch written before 3.1.0 has no expected list: the control is skipped with an information line, never a failure.
  The backup schema is unchanged (one more optional field per record).
- Phase detection tests the network: *AD + Cloud* is proposed only if Microsoft 365 answers from this server (HTTPS to the
  sign-in and Exchange Online endpoints, in the background); otherwise *AD*, with a new Setup light that says why.
- User guide clarified: which path is yours, what the cloud server is (a company machine, not a server in the cloud), where the
  phase shows on screen, the Complete a rollback screens, working links.

## 3.0.0 — 2026-11-05

**Breaking: PowerShell 7.5+ required.** Windows PowerShell 5.1 is refused before any code runs; use 2.x there.
Backups, proofs and Finalize packages written by 2.x restore unchanged. Includes the unpublished 2.2.0 and 2.3.0 work.

### Added
- **Guided console** (`-Gui`, English): Setup, Task, Verify, Run, Next steps. Run-only settings that never rewrite
  the configuration file, real step progress, and the journey of each mailbox.
- **Transfer package** for two-server runs: one verified zip to carry to the other server (`-Batch <zip>` or
  *Import package*).
- **Global report** (HTML and CSV) on the last server, following each object end to end, Convert and Recover.
- **Optional forced Active Directory replication** before the Entra Connect sync (off by default).
- **Signed package integrity**: the owner's timestamped signatures and a signed SHA256 manifest are checked
  before any code runs; no unsigned mode.
- Module manifest and root module; a plain-language user guide and a reference guide with minimum permissions.

### Changed
- Recover keeps the cloud X500 addresses written back by Entra Connect; Finalize accepts that writeback only.
- A server that can run both sides runs Phase Both by default; the runtime lives in the `package\` folder.
- High-volume HTML report (virtualized and filterable; tested with 100,000 rows).

### Fixed
- Parameter letter case (`-Action convert -Phase cloud`), interactive cloud sign-in from the window (WAM),
  read-only cloud pre-check before AD writes in Recover Phase Both, and ordinal string comparisons everywhere.

This version has offline validation only; no new live-tenant campaign has been performed.
The full detail of each change is in the reference guide and in the commit history.

## 2.1.0 — 2026-10-09

### Added
- **Direct target selection for Convert AD/Both:** configuration, OU (DN or read-only directory
  picker) and CSV (Identity column, comma/semicolon). Run-specific `-SearchBase`/`-CsvPath` overrides
  never rewrite the configuration; source/file changes invalidate Preview. Users and shared
  mailboxes continue through the same eligibility, duplicate and backup guards.
- **WPF window** (`-Gui`) for Convert, Recover, Finalize and Check, with explicit AD + cloud, AD-only
  and cloud-only execution. Native Fluent with PowerShell 7.5+; compatible WPF controls with Windows
  PowerShell 5.1. Every operation still runs the existing Windows PowerShell 5.1 engine.
- Preview before Apply, typed confirmation, batch selection, progress and activity, result rows,
  log/report access and the next-server handoff instructions. Changing the request or its input
  files invalidates the preview. A failed or incomplete preview never authorizes Apply.
- Optional structured JSONL events from the common module for the window; ordinary CLI output,
  reports, transcripts and backup formats stay unchanged. GUI module and XAML included in packaging.
- Offline GUI Pester suite and regressions for event/result coherence and split recovery.

### Changed
- **Recover -Phase Cloud now always packages final AD restoration**, even when ActiveDirectory is
  installed and `DeferOnPremRestore = $false`. Run Finalize on the AD server using the package printed
  in the result. Phase Both retains its existing inline restoration unless explicitly deferred.
- `-Gui` can run in either PowerShell edition; actual command-line operations still require Desktop.
  No GUI action runs live on startup, and the window cannot close while its engine is running.

### Fixed
- Large-batch receipt fingerprints and raw backup validation avoid redundant per-string
  PowerShell binding and regex callbacks. Structural hashes, raw XML bytes, live tamper checks
  and the existing memory/time watchdogs remain unchanged.
- The offline gate validates structured help metadata instead of matching localized headings.
  French and English help both pass, while a missing synopsis, insufficient examples or a missing
  real `WhatIf` parameter still fail the gate.

This version has offline validation only; no new live-tenant campaign has been performed.

## 2.0.1 — 2026-10-07

### Fixed
- **Scheduled task / `powershell.exe -File`:** Windows PowerShell 5.1 leaves `$PSScriptRoot` empty in the
  default values of `param()` when a script runs with `-File`. The default `-ConfigPath` of
  `Invoke-PraRemoteMailbox.ps1` (and `-Source` / `-Destination` of `tools\Build-Documentation.ps1`) was built
  there, so the script stopped at once with `Join-Path: Cannot bind argument to parameter 'Path' because it is an
  empty string`. The defaults are now resolved in the script body; an explicit `-ConfigPath` behaves as before.
  Found while building the scenario 2 tool (PRA Cloud Mailbox), whose Collect runs as a scheduled task.

### Tests
- New block "Scripts start with powershell.exe -File (scheduled task)": no `param()` default of the entry script
  or of the tools may read `$PSScriptRoot`, `$PSCommandPath` or `$MyInvocation`.

## 2.0.0 — 2026-10-01

Rewrite of the operator experience on the model of Purview DLP Report: one entry script driven by the
configuration file, a readable console, one guide. **The safety engine is unchanged** (backup before
any write, receipts and SHA-256, AD proofs, stop at the first error); backups written by 1.3.x are read
by 2.0.0 (tested in the lab: Recover of a 1.3.6 batch).

### Changed — command line and files (breaking)

| 1.3.6 | 2.0.0 |
|---|---|
| `PRA-RemoteMailbox.ps1` in `release\` | `Invoke-PraRemoteMailbox.ps1` at the root of the tool folder |
| `config\DRP-Config.psd1` | `config\PraRemoteMailbox.config.psd1` (English comments, unknown keys refused) |
| `-Action Convert\|Recover\|CloudCheck` | `-Action Convert\|Recover\|Finalize\|Check` |
| `-Mode Inventory\|Simulate\|Apply` (default Inventory) | `-Mode Preview\|Apply` (default Preview); `-WhatIf` = Preview |
| `-Phase Both\|AD\|Cloud\|Finalize\|TagCleanup` | `-Phase Both\|AD\|Cloud`, default `Execution.Phase`; Finalize is an action |
| `-BackupFile <path>` + `-StateFile <path>` | `-Batch <id>` (the 8 characters printed at the end of the previous step) or a path |
| `-MailboxScope` | `-Scope` |
| `-CloudCheckScope`, `-VerifyRetention` | `-Expect Provisioned\|Deprovisioned\|Retained` |
| `-SyncADConnect` | `EntraConnect.Sync` (default `$true`), local or remote (`EntraConnect.Server`) |
| `-DeferSharedRestore`, `-KeepCloudShared` | `SharedMailbox.DeferOnPremRestore`, `SharedMailbox.KeepCloudSharedOnRecover` |
| `-DomainController`, `-BackupDirectory`, `-LogPath`, `-TranscriptPath`, `-ReportDirectory`, `-NoReport`, `-IntervalMinutes`, `-TimeoutMinutes` | configuration only: `DomainController`, `Storage`, `Logging`, `Report`, `Polling` |
| `-SkipCloudCheck`, `-DeprovisionCloudShared` (obsolete aliases) | removed |
| `ADConnect.WaitForSync`, `SharedMailbox.VerifyTrusteeInCloud` (ignored by 1.3.x) | removed (the tool always waits; trustees are always checked) |
| exit code 0 also for Pending | 0 = done, 1 = failed, **2 = done, next step required** (Pending) |

### Added

- **One confirmation per run** after the plan is shown (instead of one prompt per AD write); `-Force` for unattended runs.
- **Batch IDs**: every Apply prints a short batch ID and the exact **next command**; `-Batch` finds the batch
  folder, its AD proof, and (cloud phase of a Recover) its Convert source by SHA-256.
- **Remote Entra Connect synchronisation** (`EntraConnect.Server`, PowerShell remoting) and a check of the
  synchronisation **before** the first AD write (1.3.x failed after the AD writes when ADSync was missing).
- Console in the style of Purview DLP Report: banner, numbered steps, compact before/after view (only the
  attributes that change), summary card with the result, the batch and the next step. Full values stay in the log.
- HTML report with tiles, status badges and a filter (`templates\Report.template.html`).
- The plan of a shared mailbox lists **who will get FullAccess, SendAs and SendOnBehalf** (first holders on
  screen, complete lists in the log), so that the permissions can be checked in Preview.
- **Permission entries of an account no longer in AD** ("Account Unknown": deleted, or another domain) are
  ignored and reported as **warnings** — yellow line in the console, `[WARN]` in the log, CSV column `Warnings`,
  *Warnings* tile and card in the HTML report, yellow summary card. 1.3.x stopped the whole batch on them.
  Warnings never change the exit code. The result object (`-PassThru`) has `WarningCount` and `Warnings`.
- Preview of a cloud phase: one pass, never waits; missing permissions are shown "to grant" (1.3.x reported an error).
- `tools\New-PraPackage.ps1` (delivery package with the environment values emptied) and
  `tools\Build-Documentation.ps1` (HTML guide).
- Single guide `docs\PraRemoteMailbox-Guide.md` / `.html` (replaces the operator guide, the technical
  documentation and the release notes of 1.3.x).
- `-PassThru`: returns the result object of the run (status, exit code, batch ID, next steps, paths) for
  scripts and orchestrators. Without it the tool writes nothing to the pipeline (1.3.x always did, which
  printed a raw object after the summary in an interactive console).

### Fixed

- **Certificate (app-only) sign-in to Exchange Online always failed**: the session guard compared
  `Get-ConnectionInformation.TenantID` with the tenant GUID, but app-only sessions report the organisation
  domain. The guard now accepts the configured `Cloud.Organization` (and checks the `AppId`). This is the
  "certificate returns UnAuthorized" blocker noted in the 1.3.4 pilot.
- The AD module no longer creates the `AD:` drive on a default domain controller at import.
- The PowerShell 5.1 transcript is readable again (one `Write-Host` per line).
- Before each FullAccess grant, Exchange Online answers "No permissions were found" (the normal answer when
  the right is not there yet). It was read with `-ErrorAction Stop`, so Windows PowerShell 5.1 wrote it in the
  transcript as a `TerminatingError` line that looked like a failure. It is now read through `-ErrorVariable`:
  no line in the transcript, and any other error still stops the run as before (lab T16: 0 such line).
- **Recover stopped on a normal transient state** (lab T17): right after the sync, while the cloud shared mailbox
  turned into a MailUser, Exchange Online briefly answered "object couldn't be found" (HTTP 404) for the
  recipient. The check took it as an error and stopped (nothing restored on-premises, safe, but the operator had
  to start again). This exact answer now means "not there yet": the check waits and reads again. Any other 404
  or error still stops.
- **Check (or Convert) after another run in the same console**: Microsoft Graph could not load next to the
  Exchange Online assemblies of the previous run and failed with an obscure `GetTokenAsync ... does not have an
  implementation`. The message now says what to do: run the tool in a new Windows PowerShell window.

### Code review 2026-09-30 — other findings

See the guide, annex F: dead settings, duplicated mode values, per-write prompts, implicit selection of the
"most recent" backup (removed), messages in two languages, 358-character lines, French/English mix. All
addressed in 2.0.0. No defect of the backup/proof engine was found.

### Validation

- Test gate on OPS01 (Windows PowerShell 5.1, Pester 6.0.0, PSScriptAnalyzer 1.25.0): **279 / 279 passed**,
  0 analyzer error (evidence `tests\evidence\gate\v2.0.0-release`). The 61 tests of the removed path options
  of 1.3.6 are replaced by tests of `-Batch` and of the confirmation (1.3.6: 325 tests).
- Lab campaign 2026-09-30 / 2026-10-01 on a lab Active Directory domain + a Microsoft 365 test tenant (real AD, Entra Connect and
  Exchange Online): 28 runs — Convert, Recover on one and two servers, Finalize, Check, Recover of a 1.3.6
  batch, shared mailbox permissions given to a group (nested group included), SendAs actually granted,
  SendOnBehalf (guide, annex B). 26 PASS; the 5 defects found (approval callback with `-Force` in a
  non-interactive process; certificate session guard; recipient 404 during the Recover check; Graph after
  Exchange Online in the same console; transcript lines) are fixed and covered by the gate.

## 1.3.x — 2026-09-07 to 2026-09-10 (summary)

| Version | Change |
|---|---|
| 1.3.6 | Exchange Online pre-check before the AD writes of a Convert (phase Both); bounded verification after one grant; invalid path characters reported precisely. |
| 1.3.5 | Shared mailboxes provisioned with `msExchRemoteRecipientType` 97 (99 with archive); 100/102 refused for a new Convert. |
| 1.3.4 | Capture of the declared properties of a native ADUser only. |
| 1.3.3 | Data-only CLIXML capture written and validated as a stream (backup schema 3), bounded permission cache: the out-of-memory of a 13 shared mailbox batch cannot happen any more. |
| 1.3.2 | Transcript start on hosts that create the file late. |
| 1.3.1 | Before / planned / verified values in the console and the log. |
| 1.3.0 | Backup of the whole batch **before** the first write, AD proofs, stop at the first error (fix of the 1.2.5 incident: the backup was written after the writes). |
| 1.2.5 | Original script (June 2026). |
