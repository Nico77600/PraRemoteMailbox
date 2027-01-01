---
title: PRA Remote Mailbox
subtitle: Administrator guide
version: 3.3.4
author: Nicolas Fabert
updated: 2027-01-01
runtime: PowerShell 7.6 (engine and window)
safety: Backup before every change
---

# PRA Remote Mailbox — Administrator guide

> When the on-premises Exchange servers are lost, **PRA Remote Mailbox** turns the on-premises mailboxes into **remote mailboxes**, so that every user gets a mailbox in **Exchange Online** within the hour — and rolls everything back when Exchange is available again. Only Active Directory is changed on-premises, and **every change is backed up first**.

> New here? Start with the [user guide]fPraRemoteMailbox-UserGuide.md): the same tool, one step after the other, with a picture for each step. This guide is the reference.

> [!IMPORTANT]
> Files downloaded from the Internet may be blocked by Windows and fail to run. Before using this project, unblock every file in the downloaded folder:
>
> ```powershell
> Get-ChildItem "C:\Chemin\Du\Dossier" -Recurse -File -Force | Unblock-File
> ```
>
> Replace the example path with the folder where you downloaded or extracted this project.
>
> The `Install-Module` commands in this documentation use `-Force`, so they also update or reinstall a module that is already installed. If an older version still conflicts, close every PowerShell window, open a new one (as administrator for `-Scope AllUsers`), run `Uninstall-Module <ModuleName> -AllVersions -Force`, then run the `Install-Module` command again.

```cards
target | What it does | **Convert**: on-premises mailbox → remote mailbox (AD attributes, licence group, Entra Connect, shared mailbox permissions in Exchange Online).
refresh | How to go back | **Recover** a Convert batch: original AD attributes, licence removed, cloud shared mailboxes removed before the on-premises ones come back.
shield | How it protects | Preview first; a complete, re-read **backup** of every object before the first write; the first error stops everything.
terminal | How it is used | One script, one configuration file, one short **batch ID** that links the steps together.
```

## Quick start

```steps
Check the prerequisites | **PowerShell 7.6** (`pwsh`), RSAT `ActiveDirectory`, `ExchangeOnlineManagement` 3.10.1+, `Microsoft.Graph.Authentication` and `Microsoft.Graph.Users` 2.41.1+ (one same version for both), installed for PowerShell 7 (chapter 4).
Edit the configuration | `config\PraRemoteMailbox.config.psd1`: scope, licence group, routing domain, Entra Connect server, tenant (chapter 6).
Open the console | `pwsh -STA -File .\Invoke-PraRemoteMailbox.ps1 -Gui` — the usual way: **Setup** (prerequisite lights), **Task**, **Verify** (Preview, then the confirmation word), **Run**, **Next steps**.
Or the command line | `.\Invoke-PraRemoteMailbox.ps1 -Action Convert` previews, **nothing is written**; `-Mode Apply` asks one confirmation, then backup, AD, sync, Exchange Online.
Keep the batch ID | The summary prints it (e.g. `efb9d60a`) with the next command: `-Action Recover -Batch efb9d60a` rolls the batch back.
```

> [!IMPORTANT]
> **A server that cannot check the publisher's certificate** (no Internet, no root certificate or no revocation list, as on a server rebuilt after a disaster): PowerShell may refuse the script, or a PowerShell window opened by the console may stay open on its own while the console waits. Start the console with `pwsh -ExecutionPolicy Bypass -STA -File .\Invoke-PraRemoteMailbox.ps1 -Gui`. The process-scope policy is inherited by the windows that the console opens, and the tool still verifies its own signatures and every file at each start ([Package integrity](#package-integrity)). A policy set by Group Policy wins over `-ExecutionPolicy`: see [Execution policy, publisher trust and application control](#execution-policy-publisher-trust-and-application-control).

> [!IMPORTANT]
> **Preview is the default.** Without `-Mode Apply` (or with `-WhatIf`) the tool only reads. With `-Mode Apply` it asks **one** confirmation after showing the plan; `-Force` skips it for unattended runs. No option ever skips a safety check.

> [!TIP]
> **Ready-to-use commands** — one user, a whole OU, only the shared mailboxes, a list, the roll-back: [chapter 8](#8-everyday-use), recipes 1 to 6.

The **window** opens with `pwsh -STA -File .\Invoke-PraRemoteMailbox.ps1 -Gui` (native Fluent theme).
It starts no operation automatically. The offline test gate checks every version. Live validation is recorded in [annex B](#annex-b--lab-test-campaign-2026-09-30) and in the README for the versions that had it: 3.3.1 was validated on a real lab with two servers. Replay the list of [annex B](#annex-b--lab-test-campaign-2026-09-30) in your own rehearsal before the real day.

> [!IMPORTANT]
> **PowerShell 7.6 is required.** PowerShell 7.6 LTS is the only supported PowerShell 7 line. Windows PowerShell 5.1 (`powershell.exe`) and PowerShell 7.5 or earlier are refused by `#Requires` before any code runs: install PowerShell 7.6 LTS (`winget install Microsoft.PowerShell`, or the MSI from https://aka.ms/powershell, with Microsoft Update) before the upgrade. The **2.2.x releases remain the Windows PowerShell 5.1 version**: keep them for a server that cannot have PowerShell 7; 2.2.x is no longer supported and receives no fix. **Backups, proofs and Finalize packages written by older versions are still read and restore unchanged** (same formats, [annex D](#annex-d--file-formats)), and the files written by 3.0.0 stay readable by 2.2.x (not the files written with `Storage.Protect`).

# Part I · Understand

<!-- icon: book -->
## 1. Project background

> **In short:** The tool exists because turning mailboxes into remote mailboxes by hand is slow and risky. This chapter says what is lost, what is kept, and why a tool is safer.

**The disaster scenario**

- The mailboxes of the organisation are hosted **on-premises** (Exchange Server, hybrid with Exchange Online).
- The disaster recovery plan (PRA) covers the **loss of the on-premises Exchange servers**: mail must work again quickly, without waiting for their reconstruction.
- **Active Directory and Entra Connect are still available**: the identities, groups and synchronisation work.
- The decision is to give every user a **new, empty mailbox in Exchange Online** and to recreate the access to the shared mailboxes. The content of the lost mailboxes is **not** migrated by this tool (it comes back from the Exchange recovery, or from a backup product).
- When Exchange is back, the objects are **rolled back** to their on-premises state.

**Why a tool**

Turning an on-premises mailbox into a remote mailbox means rewriting about ten Exchange attributes in AD, per object, in a precise way, for hundreds of objects, under stress. A wrong value or a lost value cannot be recovered without a backup: this happened with the first script (version 1.2.5), whose backup was written **after** the changes.

| Constraint | Value |
|---|---|
| Objects | user mailboxes, shared mailboxes (rooms and equipment possible) |
| Systems changed | Active Directory (attributes, licence group), Entra Connect (one sync cycle), Exchange Online (shared mailbox permissions) |
| Systems NOT needed | Exchange on-premises (it is down) |
| Servers | one server (AD + cloud), or two servers: an AD server and an isolated "cloud" server |
| Traceability | backups, journals, logs, transcripts and reports kept for every run |

<!-- icon: flow -->
## 2. How it works

> **In short:** Convert backs up, then changes Active Directory, then waits for Entra Connect and Exchange Online. Recover does the same in reverse, from the backup.

![One tool: from the settings file to the reports, and its four actions](images/readme-how-light.png)

![Convert and Recover, step by step](images/readme-flows-light.png)

### Convert

The default flow, on one server (`Execution.Phase = 'Both'`):

```flow
directory | Read AD | scope, attributes, permissions
arrow | Backup | JSON + CLIXML + SHA-256, re-read
target | Write AD | remote mailbox, licence group
arrow | Sync | one Entra Connect cycle
cloud | Exchange Online | mailbox, licence, permissions
```

| Step | What happens |
|---|---|
| **Preview** | Every object of the scope is read, checked (it must be an on-premises mailbox) and planned. The console shows what will change. |
| **Exchange Online pre-check** | (Apply, phase Both) sign-in, every target and every permission holder resolved in Exchange Online — before any AD write. |
| **Backup** | One private folder `Backups\Batch-<id>`: the typed values to restore (JSON), every AD value (CLIXML), their SHA-256, then everything is **re-read and compared** with the plan. |
| **AD changes** | Per object: current state re-checked, `Set-ADUser`, AD re-read, licence group, AD re-read. The **first error stops the batch**. |
| **Entra Connect** | One Delta cycle, local or on `EntraConnect.Server`; the tool waits for its end. Before the first AD write the tool proves that the synchronisation is possible **for the account that runs it** (an authenticated, read-only call to `Get-ADSyncScheduler`): otherwise the run stops with nothing written. A cycle that fails after the verified AD writes does not fail the run: [Pending, exit code 2](#exit-codes). |
| **Exchange Online** | The tool first confirms, for each object, that the Microsoft Entra ID account with its UPN is the account synchronised from this AD object ([chapter 3](#3-things-to-know)). It then waits (up to `Polling.TimeoutMinutes`) for the mailboxes and the licences, then grants FullAccess / SendAs / SendOnBehalf on the shared mailboxes and checks each grant. |
| **X500 control** | For each mailbox that is ready, the tool proves that it carries the X500 addresses recorded by the AD phase (next section). A missing one is a warning; the conversion stays done. |

### What changes in AD

| Attribute | User mailbox | Shared mailbox |
|---|---|---|
| `msExchRecipientTypeDetails` | 1 → **2147483648** (RemoteUserMailbox) | 4 → **34359738368** (RemoteSharedMailbox) |
| `msExchRemoteRecipientType` | → **1** (3 with archive) | → **97** (99 with archive) |
| `msExchRecipientDisplayType` | → -2147483642 | → -2147483642 |
| `targetAddress` | → `SMTP:alias@tenant.mail.onmicrosoft.com` | same |
| `proxyAddresses` | + `smtp:alias@tenant.mail.onmicrosoft.com` (Recover removes it again and **keeps** the cloud `X500:` address, see below) | same |
| `homeMDB`, `homeMTA`, `msExchHomeServerName`, `mDBUseDefaults`, `msExchMailboxGuid` | cleared | cleared |
| retention tag (`extensionAttribute1` by default) | → `Converted` | → `Converted` |
| licence group | **added** | never (a shared mailbox has no licence) |

### X500 addresses — replies to old messages keep working

Every message, meeting and cached Outlook entry (nickname cache, delegates, meeting organiser) addresses an on-premises mailbox by its `legacyExchangeDN` (internally an `IMCEAEX` address). Convert creates a **new** cloud mailbox. If that mailbox does not carry `X500:<legacyExchangeDN>` of the on-premises object, and the X500 addresses already in its `proxyAddresses` (older `legacyExchangeDN` values from earlier migrations), a reply to an old message, a meeting update or a cached recipient bounces with an `IMCEAEX` non-delivery report.

The tool **proves** this, per object, and never writes a cloud address:

1. **AD phase (Convert, phases AD and Both).** `legacyExchangeDN` is read with the other attributes (read only: it is not one of the managed attributes, is never written, restored or modified). The batch records, for each object, the list `ExpectedX500`: `X500:<legacyExchangeDN>` when it is not empty, then every `X500:` entry of the original `proxyAddresses`. Duplicates are removed (ordinal, ignoring case, on the whole value); each value is kept byte for byte. The preview shows *X500 to verify after the conversion: N* for each object. The field travels in the batch JSON and in the transfer package, so the cloud server on another machine has it.
2. **Cloud phase (Convert, phases Cloud and Both).** When the mailbox is ready (and its licence, and the shared mailbox permissions), the tool reads `EmailAddresses` of the mailbox in Exchange Online, or the Entra `proxyAddresses` when `Cloud.MailboxCheckVia` is `Graph`, and compares each expected value (ordinal, ignoring case, on the whole value). Exchange Online never lists the `LegacyExchangeDN` of a mailbox in its own `EmailAddresses`, although Entra Connect may have written `X500:<that value>` on premises while the object was still a MailUser: the tool also asks for the mailbox's own `LegacyExchangeDN` and counts `X500:<it>` as present (no false warning). While only these addresses are awaited, the log says *mailbox ready; X500 addresses not all visible yet, check N of 3*, never *Not ready yet*. All present: `X500: N of N present (legacyExchangeDN + older X500)`. Otherwise it re-reads, at the polling interval, up to **three reads in total** (the cloud value can lag one synchronisation; there is no long new wait), then writes ONE warning for the object: `X500 missing in Exchange Online: <values>`. It is a warning, not an error: the conversion stays done. The warning is counted in the run result, the HTML report, the global report (journey of the object) and the Next steps, which give the command to check again after an Entra Connect synchronisation.
3. **Check.** `-Action Check -Batch <id>` (or `-Identity <sAMAccountName>`, which reads AD) shows the same comparison, read only. An identity given as a UPN has no Active Directory read: the line says so and skips the control.
4. **Old batches.** A batch written before 3.1.0 has no `ExpectedX500`: the control is skipped with the information line *expected addresses not available (batch from 3.0.0 or older)*, never a failure. The field is validated like `KeptX500` when the batch is read (only strings starting with `X500:`, at most 2,000 values of at most 2,048 characters); a changed or invalid field makes the batch refused.

The control runs only when the mailbox check runs (`Cloud.CheckMailbox`). Recover is unchanged: it keeps the cloud X500 address written back on premises ([chapter 3](#3-things-to-know)).

### Shared mailbox permissions — where they come from

![Shared mailbox access: read in Active Directory, saved in the batch, every holder found in Exchange Online, granted once, read again](images/readme-permissions-light.png)

Exchange on-premises is down: the tool cannot ask it (`Get-MailboxPermission` is not available). It reads the permissions where Exchange keeps a copy in **Active Directory**, on the account of the shared mailbox itself (default `SharedMailbox.PermissionSource = 'AD'`):

| Right granted in Exchange Online | Read in AD (attribute of the shared mailbox account) | Written there on-premises by |
|---|---|---|
| **FullAccess** | `msExchMailboxSecurityDescriptor` — *Allow* entries with the FullAccess right | `Add-MailboxPermission -AccessRights FullAccess` |
| **SendAs** | `nTSecurityDescriptor` (the AD permissions of the account) — *Allow* entries with the extended right **Send As** | `Add-ADPermission -ExtendedRights Send-As`, or the Exchange admin center |
| **SendOnBehalf** | `publicDelegates` | `Set-Mailbox -GrantSendOnBehalfTo` |

```flow
directory | Read AD | 3 attributes of the shared mailbox
arrow | Clean up | groups → users, exclusions
batch | Backup | lists of UPNs in the batch
arrow | Pre-check | every holder found in Exchange Online
cloud | Grant | once, then re-read
```

1. Only explicit *Allow* entries are kept: inherited entries are ignored. When a shared mailbox has SendAs holders that come **only** from inheritance (an account that no explicit entry grants), the plan shows **one warning** for it, in the preview, the log and the `Warnings` column of the report: it names how many they are and says that the list is in the log, on the line `PERMISSIONS INHERITED SENDAS` of the object. An inherited entry that cannot be read is counted in the same warning as not resolved (one Detail line `PERMISSIONS INHERITED SENDAS UNRESOLVED` says which); it never stops the run. The run goes on; grant SendAs in Exchange Online after the conversion to the ones that must keep it. A *Deny* entry is not reproduced either (Exchange Online is given *Allow* entries only), but it is **reported as a warning** under the shared mailbox, with the accounts it refuses; when one of them is granted anyway (directly, or through a group that is expanded to its users), the warning names it: it gets the access in Exchange Online, and the permission must be removed there after the conversion if it has to stay denied.
2. System and administration accounts are never reproduced: SELF, `NT AUTHORITY\…`, `BUILTIN\…`, Domain / Enterprise / Schema Admins, Organization Management, Exchange Trusted Subsystem, Exchange Servers, Exchange Windows Permissions, Managed Availability Servers, Delegated Setup — plus the accounts listed in `SharedMailbox.ExcludeTrusteeSamAccountNames` (service accounts, for example).
3. A **group** is expanded to its users, nested groups included: Exchange Online receives one permission **per user** (UPN), never the group itself (lab T16). A user added to the group later does not get the access by itself.
4. An entry that points to an account **no longer in AD** ("Account Unknown": deleted account, or an account of another domain), or to an account that is **neither a user nor a group** (a computer, a managed service account, a foreign security principal; a mail contact among the `publicDelegates`), cannot be granted: it is **ignored and reported as a warning** — a yellow `▲` line under the shared mailbox, a `[WARN]` line in the log, the `Warnings` column of the CSV, and the *Warnings* tile and card of the HTML report. The run goes on and its exit code does not change. Every other holder must exist in AD with a UPN.
5. The lists are saved in the backup of the batch (`SharedPermissions` of each record): the proof of what was granted.
6. Apply (phase `Both`): **before any AD write**, every holder is looked up in Exchange Online. An unknown holder stops the run before AD is changed. A user still on-premises is fine: Entra Connect has synchronised it as a mail user.
7. When the cloud shared mailbox exists: `Add-MailboxPermission` (FullAccess, with `AutoMapping`), `Add-RecipientPermission` (SendAs), `Set-Mailbox -GrantSendOnBehalfTo` (SendOnBehalf). A permission already present is only verified; a missing one is granted **once**, then re-read until Exchange Online shows it. In a hybrid organisation, Entra Connect usually brings `publicDelegates` along with the mailbox: SendOnBehalf is then already there and only verified (lab T16).

**How to check before the Apply**: the preview prints, under each shared mailbox, `FullAccess to`, `SendAs to` and `SendOnBehalf to` with the first holders; the log of the run has the complete lists (lines `PERMISSIONS | …`). After the Apply, every grant is printed and the report shows `Permissions verified=6/6`.

**Other sources**, when the AD entries are not reliable:

| `PermissionSource` | Holders |
|---|---|
| `'Csv'` | file `SharedMailbox.CsvPath`, columns `Shared,Group` (see `config\SharedPermissions.sample.csv`): the members of `Group` get FullAccess **and** SendAs on `Shared` |
| `'CustomAttribute'` | the AD group whose `SharedMailbox.CustomAttribute` (e.g. `extensionAttribute5`) contains the name of the shared mailbox: its members get FullAccess and SendAs |
| `'None'` | no FullAccess / SendAs |

SendOnBehalf always comes from `publicDelegates` (set `CaptureSendOnBehalf = $false` to skip it). A Recover does not remove the cloud permissions one by one: they disappear with the cloud mailbox; Convert never changes the on-premises permissions.

### Recover

The way back, from the Convert batch:

```flow
batch | Convert batch | original values
arrow | AD | users restored, shared → MailUser
cloud | Exchange Online | mailboxes gone?
arrow | Final restore | shared + tags
check | Done | on-premises again
```

- **Users** get their original attributes back and leave the licence group (unless they were already members before Convert).
- **Shared mailboxes** are first **deprovisioned** in Exchange Online (`msExchRemoteRecipientType` 8, MailUser): their on-premises attributes come back only when Exchange Online confirms that the cloud mailbox is gone. Otherwise two mailboxes would exist for the same object.
- The **retention tag** keeps the value `Converted` until the cloud check, then gets its original value back.
- **Before anything is changed**, the Recover looks at what it is about to overwrite and at what it is about to remove:
  - An object whose managed attributes are neither in the state the Convert left them in nor in their original state (an address added during the disaster, a later Convert of the same object) is named in a warning in the Preview and the Apply: the saved values are put back over what is there now, and the confirmation question says how many objects are concerned. The `X500:` addresses that the hybrid writeback adds are not a difference.
  - Each mailbox that carries the retention tag must be **held by the retention policy** in Exchange Online. When one is not, or when that cannot be checked, the **Apply stops before any change**, with the reason and the commands to go on. The Preview shows the same answer as warnings and says that the Apply will be refused. `-AcceptRetentionRisk` (a checkbox in the console) goes on for one run, and the configuration file can turn the check off (*Retention* in [chapter 6](#6-configuration)).
- On two servers, the cloud server writes a **Finalize package** that the AD server applies (`-Action Finalize`).

### The actions

| Action | Purpose | Writes |
|---|---|---|
| `Convert` | on-premises mailbox → remote mailbox | AD, Entra Connect, Exchange Online permissions |
| `Recover` | roll back a Convert batch | AD, Entra Connect |
| `Finalize` | last step of a Recover on two servers | AD, Entra Connect |
| `Check` | is a mailbox provisioned / deprovisioned / retained? | nothing |
| `Cleanup` | lists, then deletes, what the tool left behind (finished batches, old logs and reports), see [chapter 10](#cleaning-up) | nothing in a Preview; in an Apply, deletes the listed files after you type `CLEANUP`; never automatic |

<!-- icon: lightbulb -->
## 3. Things to know

> **In short:** The backups are the only way back, the new cloud mailboxes are empty, and the first error stops everything.

![The four principles: backup before every change, preview first, stop at the first error, always reversible](images/readme-principles-light.png)

> [!WARNING]
> **The backups are the only way back.** A Recover restores what the Convert batch saved — nothing else. Keep the `Backups` folder on a durable, protected volume and copy it outside the server after each Apply. Never edit a backup: every file is checked by SHA-256 and a changed file is refused.

> [!CAUTION]
> **Convert creates new, empty mailboxes** in Exchange Online (`msExchMailboxGuid` is cleared). The content of the on-premises mailboxes is not moved. A Recover **deprovisions** the cloud mailboxes: mail received in the cloud during the disaster must be exported first if it has to be kept (or protected by a retention policy, see `Retention` in [chapter 6](#6-configuration)).
>
> What the lab showed after a deprovisioning: Exchange Online keeps the cloud mailbox **disconnected** (it is not listed as a soft-deleted mailbox), and a new Convert a few minutes later **reattached it with the same `ExchangeGuid`**. How long Exchange Online keeps it is not known, so **saving its content before a rollback stays the advice**. In Exchange Online, the synchronised mail user can have its object id as its `Name`: search by UPN, alias or address, never by `Name`.
>
> **The cloud X500 address is kept.** While an object is a remote mailbox, Entra Connect (Exchange hybrid writeback) adds an `X500:` address of the cloud mailbox to `proxyAddresses` and sets `msDS-ExternalDirectoryObjectId`. A Recover restores `proxyAddresses` as captured before the Convert **plus every `X500:` address that is on the object at that moment and was not in the original list**: nothing else is kept, the routing `smtp:` address added by Convert is still removed, no `X500:` is invented, and an address that was already original is not duplicated. Without it, a reply to a message sent from the cloud during the disaster, or a cached Outlook address, would bounce after the rollback. The Preview says *N cloud X500 address(es) kept*, and the batch records the list (`KeptX500`; a batch written before 3.0.0 has none). **Without the writeback:** the cloud check of the Recover also reads, with `Get-User`, the `LegacyExchangeDN` that the deprovisioned account keeps from its cloud mailbox, and the final restore (Finalize, or phase Both) adds `X500:<that value>` when it is not on the object already. A shared mailbox always has a final restore. A user mailbox is restored at the AD phase, before the cloud check: it gets a final restore only when the address is missing from what that phase restored, and the cloud phase then warns that the Entra Connect writeback did not bring it. The read is best effort: when `Get-User` fails, the check notes it and the deprovisioning is still confirmed. This covers an Entra Connect whose hybrid writeback does not reach the object (missing right of the connector account, for example). The value is read in Exchange Online, never made up; only an X.500 DN (`/o=...`) of at most 2048 characters without control character is accepted, and the Finalize package carries it in the optional `CloudX500` field of its items.

> [!NOTE]
> **Nothing is automatic after an error.** The first error stops the batch: no next object, no sync, no cloud write, and no automatic rollback. The journal of the batch (`Journal-<id>.jsonl`) says exactly which write was started, applied and verified. **The objects converted and verified before the error keep their AD proof:** the State file is written for them and marked *partial* (it says how many objects were planned). The objects that were not reached are *Pending*, never *skipped*. The Next steps give the exact commands: continue the converted objects (`-Phase AD -Batch <id>`, then `-Phase Cloud -Batch <id>` for the Exchange Online part), convert the others (fix the cause, then run a new Convert for those objects only: a converted object is refused by the same command, "already converted by batch ...", so with `-CsvPath` list only the others), or roll the whole batch back (`-Action Recover -Batch <id>`, Preview first). **Once the AD changes are made, a Convert is not run again** for the converted objects (see [Exit codes](#exit-codes)). A run that is stopped from outside (Ctrl+C, a closed console, a stop of the host) ends the same way: `RESULT: FAIL`, exit code 1, the stop named in the summary and the command that goes on, never `PASS`. When the stop came after Active Directory was changed, the Next steps count the objects that were really verified: if all of them were, they give the continuation (`-Action Convert -Phase AD -Batch <id>`: the verified objects are not changed again, it runs the synchronisation and writes the package) and the rollback; if not, only the rollback. A backup folder that a run left behind before its first AD write (no State file and no journal line of a write, or marked `NOT-APPLIED`) is not a batch to roll back: the console lists it as "Nothing was written to AD: nothing to roll back, not a batch to continue", and `Recover -Batch` refuses it before any change and says so. The exit code is given to the process only when the run is the entry of its own PowerShell process (`pwsh -File`, `-Command`, the console's child process): a command typed in an interactive window never closes that window. When every object of a batch was verified and the run stopped before the end, the AD proof written is the normal one (not partial). An Entra Connect sync that cannot run after the verified AD writes is not an error of the run (Pending, exit code 2, the transfer package is written).

> [!NOTE]
> **The cloud account is confirmed, never found by UPN alone.** A UPN can belong to another account in the cloud (a cloud-only account with the same UPN, or an account synchronised from another object when Entra ID gave the synchronised object another UPN). Before the tool reads or changes anything in the cloud for an object, it reads the Microsoft Entra ID account with that UPN and compares its `onPremisesImmutableId` with the **source anchor** that the AD phase recorded in the batch (`SourceAnchor`): the base64 text of the `objectGUID` and, when the object has one, of `ms-DS-ConsistencyGuid`. The account is the right one when it carries either text (they are compared exactly: they are machine identifiers, letter case counts). In phase `Both` this is part of the pre-check, before any AD write.
>
> A **different account**, a **cloud-only** account, **two accounts**, or an account synchronised under **another UPN** is an **error for that object**: nothing is read in Exchange Online for it and nothing is changed on it. The message says which case it is and what to do (give one of the two accounts another UPN, or remove the duplicate, then run the same command again). The Exchange Online object found by UPN must then carry the `ExternalDirectoryObjectId` of the confirmed account, in every read (recipient, mailbox, permissions, retention check); another object stops the call. For a shared mailbox the same check is made for **each trustee** of a permission to grant (the batch records their anchors, `SharedTrusteeAnchors`; a trustee without recorded anchors must at least be a synchronised account, not a cloud-only one), so that a permission is never granted to another person. An object that is not in Microsoft Entra ID yet is waited for like any object that is not ready.
>
> **Older batches and the records without an anchor.** A batch, backup or transfer package written before 3.2.0 has no `SourceAnchor`: the anchor is derived from the `ObjectGuid` of the record (the usual source anchor), and an error then says that the record is old. A tenant whose source anchor is neither the `objectGUID` nor `ms-DS-ConsistencyGuid` (or whose `ms-DS-ConsistencyGuid` differs from the `objectGUID` in a batch of an older version) can set `Cloud.IdentityCheck = 'Off'` after checking the accounts by hand: accounts are then found by UPN only, and the run says so once. A `Check -Identity <UPN>` has no AD record at all: the account is found by UPN with a warning, and no permission is ever granted for such a record. The retention check reads an **inactive** mailbox (its account is deleted) by UPN only, and says so with a warning. When the account of the object **is** confirmed, an inactive mailbox with the same UPN that carries another `ExternalDirectoryObjectId` belongs to an earlier account: the check says *not this object's mailbox*, that mailbox never decides the verdict, and the object is reported as having **no mailbox** to retain (the same visible warning as an object that has no mailbox in Exchange Online; the Recover goes on, nothing is retained for it). This is not an unverified object. An inactive mailbox that carries no `ExternalDirectoryObjectId` at all is a candidate found by UPN (with the same warning). Several candidates are told apart by the mailbox GUID that the batch recorded from Active Directory (`msExchMailboxGuid`, for an object that had an on-premises mailbox); when the record has none, or it matches none or several, the check stops (nothing tells which one is the object's) and the message gives the `Get-EXOMailbox -InactiveMailboxOnly` command that lists them. In the deprovisioning check of a Recover only an explicit *not found* for the object's id counts as an absent mailbox: any other error, a `404` that does not name the id included, is a failed read, never a confirmation.
>
> **Permissions are written with the confirmed id.** The Exchange Online object of a confirmed account is read with the `-ExternalDirectoryObjectId` parameter (recipient, mailbox, permissions), and a permission is written (`Add-MailboxPermission`, `Add-RecipientPermission`, `Set-Mailbox`) with the confirmed id of the mailbox and of the trustee in `-Identity`, `-User` and `-Trustee`. The UPN is used only for an object that has no confirmed account (`Cloud.IdentityCheck = 'Off'`). A grant that the run already sent (mailbox, right, trustee) is never sent again in the same run. If a later read does not show it, it is not counted as verified: the object ends *done with warnings*, and the warning names the permission to check by hand.

> [!NOTE]
> **Throttling and temporary failures do not end an object.** A read of Microsoft Graph or Exchange Online that fails with HTTP 408, 429, 502, 503, 504, a timeout or no answer at all is sent again (at most five tries, after the `Retry-After` of the answer, or 5, 10, 20, 40 seconds), within `Cloud.RetryBudgetObjectSeconds` for one object and `Cloud.RetryBudgetRunMinutes` for the whole run; every retry is in the log (Detail level). A throttled answer (429, 503) also **slows every following call of the run** (a pause that doubles up to 30 seconds and halves after each success), so that a batch of thousands of objects does not turn into thousands of refused calls. An object whose own budget is used up stays pending and is read again at the next check of the wait; only at the end of the wait is it an error ("Microsoft 365 could not be read"). When the budget of the **run** is used up, the cloud part stops with **one** error (not one per object), the objects not finished stay *Pending*, and the Next steps give the command to run again a few minutes later. Any other failure (a 4xx other than 408 and 429, a refusal, a bad answer) is **not** sent again. A grant is never sent again: the next run finds the permission already granted or grants it.

> [!TIP]
> **Two servers are supported.** If no single server reaches both Active Directory and Microsoft 365 (for example an AD server on an isolated network), run the AD part with `-Phase AD` on the AD server, copy the **transfer package** it writes (the `.zip` **and** its `.sha256` file, both in `Backups\Outbox\`, [chapter 10](#10-files-batches-proofs-and-packages)), and run `-Phase Cloud -Batch <package.zip>` on the **cloud server**. That is not a server hosted in the cloud: it is any Windows machine of the organisation that reaches Microsoft 365 through the Internet (server room or administrator workstation), with no access to AD. The summary of each step prints the command of the next one.

### Facts that every operator should know

These facts come from how Active Directory, Entra Connect and Exchange Online work. The tool cannot change them: it warns when it can see them.

- **One synchronisation cycle publishes everything that is waiting.** The Entra Connect cycle that the tool starts (`Start-ADSyncSyncCycle -PolicyType Delta`) sends every pending change of the whole directory to the cloud, not only the objects of the batch. A change that another administrator made, and that must not leave the organisation yet, goes with it.
- **A group becomes a list of people when the batch is planned.** The members of a group that holds a permission on a shared mailbox are read once, at the Convert, and each person gets the permission in Exchange Online. A person added to the group later does not get it. A person removed from the group later **keeps** it until you remove it in Exchange Online. The backup holds the list. A *Deny* entry is reported as a warning and is not reproduced ([chapter 2](#2-how-it-works)).
- **Give each environment its own `Environment` label.** A configuration accepts only the batches of its own `Environment`. A lab or a rehearsal that reuses `PROD` accepts the batches of production: choose another label for each ([chapter 6](#6-configuration)).
- **The application certificate is the key of the cloud side.** Whoever can use its private key signs in as the application, with a role that covers the recipients of the whole organisation. Create it for the one account that runs the tool, with a key that cannot be exported, renew it before it ends (add the new one to the application before you remove the old one), and remove it when the work is finished ([annex C](#annex-c--certificate-sign-in-application), [Removing the tool](#removing-the-tool)). A narrower role than Exchange Recipient Administrator exists (a custom role group, point 4 of *What the code cannot tell you* in [chapter 4](#4-prerequisites)); the project has not tested it with this tool.
- **Every override leaves a trace.** `-AcceptRetentionRisk`, `-IgnoreProof`, `-Force`, a check turned off in the configuration or from the console: each one is named in the log, the summary and the report (*Run settings changed*), and an Apply writes the Windows event 4200 for it ([Windows events](#windows-events)).
- **Check what the audit logs of your own directory and tenant record.** The tool writes with the rights of the account that runs it. Active Directory records those changes only when the auditing of directory service changes is on, and Exchange Online keeps the grants in its admin audit log for as long as your tenant keeps it. The project has not verified what your audit settings keep: check it once, and compare it with the journal of a batch (`Journal-<id>.jsonl`, [chapter 10](#10-files-batches-proofs-and-packages)).

# Part II · Set up

<!-- icon: checklist -->
## 4. Prerequisites

> **In short:** Install PowerShell 7.6 and three modules, then ask for the rights of the Permissions table. Nothing needs Domain Admin: the exact rights come from the code.

### Server or workstation

| Item | AD server (phase AD / Both) | Cloud server (phase Cloud / Both) |
|---|---|---|
| **PowerShell 7.6** LTS (`pwsh.exe`; Windows PowerShell 5.1 and PowerShell 7.5 or earlier are refused before any code runs) | required | required |
| RSAT module `ActiveDirectory` (loaded natively by PowerShell 7 on Windows 10 1809+ / Windows Server 2019+) | required | not required for phase Cloud; final AD restoration always runs separately |
| Entra Connect | the tool runs on the Entra Connect server (module `ADSync`, loaded through the Windows PowerShell compatibility layer), **or** WinRM to `EntraConnect.Server` (the cycle then runs in the Windows PowerShell 5.1 endpoint of that server) | — |
| `ExchangeOnlineManagement` **3.10.1** or later, installed for PowerShell 7 | phase Both | required |
| `Microsoft.Graph.Authentication` and `Microsoft.Graph.Users` **2.41.1** or later, **in one same version for both**, installed for PowerShell 7 | phase Both | required |
| Durable disk for `Backups` | required | required (copies of the batches) |

The **cloud server** is not a machine hosted in the cloud: it is any Windows machine of the organisation that can reach Microsoft 365 (Exchange Online and Microsoft Graph) through the Internet, in your own server room or an administrator workstation. It needs no access to Active Directory, no RSAT and no Entra Connect. It needs the rows of the *Cloud server* column, the same signed package folder, and a configuration file with the same `Environment`.

```powershell
# PowerShell 7.6 (pwsh), as administrator. winget install Microsoft.PowerShell installs PowerShell 7 if needed.
Install-WindowsFeature RSAT-AD-PowerShell                       # Windows Server (client: RSAT optional feature)
Install-Module ExchangeOnlineManagement -MinimumVersion 3.10.1 -Scope AllUsers -Force
Install-Module Microsoft.Graph.Authentication -MinimumVersion 2.41.1 -Scope AllUsers -Force     # one command per module: PowerShellGet refuses -MinimumVersion with several names
Install-Module Microsoft.Graph.Users -MinimumVersion 2.41.1 -Scope AllUsers -Force
```

> [!NOTE]
> Run the tool in a **new** PowerShell 7 window: it refuses an Exchange Online or Microsoft Graph session that already exists in the console (it must know which session it signs out).

**Window:** PowerShell 7.6 (.NET 10) supplies the native WPF Fluent controls; there is no other window. The window launches
every actual operation in a fresh **PowerShell 7.6** process (`pwsh.exe` of the window's own `$PSHOME`) on the same computer, under the
same Windows account; the child inherits `PSModulePath`.

**The modules are checked before they are imported.** PowerShell imports a module by name from the first folder of `$env:PSModulePath` that holds that name and that version, and some of those folders are writable by a user: a copy of the same name and version placed there would run inside the tool. Before the first cloud call of a run the tool therefore chooses each module by name and version as before (`ExchangeOnlineManagement`, `Microsoft.Graph.Authentication` and `Microsoft.Graph.Users`), checks that **every script and data file** of its folder (`.psd1`, `.psm1`, `.ps1`, `.ps1xml`) **and every `.dll` that PowerShell 7 loads** has a valid Authenticode signature whose certificate chain ends at a Microsoft root certificate (read by thumbprint, never by display text, so it works in any Windows language), and imports the module by the full path of its manifest, in this process and in the Exchange Online child process. The folders `ref` (reference assemblies), `netFramework` and `Dependencies\Desktop` (the copies for Windows PowerShell) are not loaded by PowerShell 7 and are not checked. Two files are accepted on another ground, each by its name and in its place: `Newtonsoft.Json.dll` signed by the .NET Foundation, and `Dependencies\Core\Microsoft.Graph.Authentication.Loader.dll`, which Microsoft publishes unsigned: it is accepted only when its SHA-256 is the one that the tool pins for that version of `Microsoft.Graph.Authentication` (2.41.1: `0A76238CDB6A063C6005ED3E0C608031ADE9D609DC6527D056E5540C4057888E`; 2.41.2: `FF5AD3B7E53047D15ECC85B6F78EC6E48B877EA453D537E57658CFD0B5EB9695`; 2.42.0: `40A453271746C64DC82BB7DB1CBFF66626EE4E64B1052453642855AEDBE44E69`) or one that you list in `Security.AcceptedModuleFileHashes`. When several Graph versions are installed, the tool takes the highest one that exists for both Graph modules, is at the minimum version or later, and whose loader is pinned or listed; a higher version that is not usable is skipped, with one Detail line in the log. When none is usable, the error says why. For a version that the tool does not know it names the file and its SHA-256: install a pinned version, or add that SHA-256 to the list after you have checked the file. For a pinned version whose file differs from the one Microsoft published, it names the folder and asks you to delete that copy if you did not install it (for example a copy placed earlier in `PSModulePath` than the installed one: installing the module again does not remove it), or else to reinstall the module from the PowerShell Gallery; it never asks you to list the file. A higher version that is skipped because its file differs from a pin of that very version is also a **warning** (on screen, counted, in the report) that names the folder; a skipped version that the tool does not know, or whose file cannot be read, is a Detail line of the log. A file that cannot be read makes its version unusable, so that an older usable version can be chosen. The list holds the loader only: no file of Exchange Online is hash-checked. A copy that is not validly signed stops the run before any cloud call, with an error that names its folder and Next steps (delete a copy that you did not install, or install the module again from the PowerShell Gallery; do not edit its files). The check takes a few seconds (about 3 to 4 seconds for the three modules on a busy workstation) and its verdict is kept for the run. If this computer does not trust the Microsoft root certificates, the tool cannot judge a module and says so: fix that first.

**Installing the modules for PowerShell 7.** `Install-Module` run in Windows PowerShell 5.1 installs under `WindowsPowerShell\Modules`, which PowerShell 7 does not search by default for modules without `Core` support. Run the `Install-Module` commands above from `pwsh`. The Windows PowerShell 5.1 copies of 2.x are not used by 3.0.0.

### Versions

| Component | Required | Recommended, and what to know |
|---|---|---|
| PowerShell | **7.6** (`pwsh.exe`): every runtime file refuses to start below it | **7.6 LTS**, which Microsoft supports until 14 November 2028. PowerShell 7.5 left support on 10 November 2026 and is refused. Install it with the MSI from https://aka.ms/powershell and **Microsoft Update** (or `winget`), and keep the current patch release: the tool warns at the start when its version is older than the first 7.6 release with a published security fix (7.6.8 today). The project does not bundle PowerShell. |
| `ExchangeOnlineManagement` | 3.10.1 or later (`Exo.MinModuleVersion`) | Microsoft states that 3.10.0 and later needs PowerShell 7.6 or later (the module ships .NET 10 assemblies): this is the reason for the PowerShell requirement of the whole tool. Test a newer version in a rehearsal before the real day. |
| `Microsoft.Graph.Authentication` and `Microsoft.Graph.Users` | 2.41.1 or later, **both in one same version** | Update the two together. |
| RSAT `ActiveDirectory` | Windows 10 1809 or later, Windows Server 2019 or later | A Windows that still receives its monthly security updates. |
| Entra Connect Sync (`ADSync`) | not checked by the tool | A version that Microsoft still supports, with its security updates. |
| Browser for the reports | a current desktop Microsoft Edge or Google Chrome (`DecompressionStream`) | The CSV files open in any program. |

The project runs its test gate on PowerShell 7.6, with the module versions pinned in its repository; the lab runs are in [annex B](#annex-b--lab-test-campaign-2026-09-30). Update PowerShell and the modules on your usual patch cycle, then run a Preview and an Apply on **one test mailbox**: that is the rehearsal that proves the new versions with your tenant.

### Permissions

![The rights to ask for: Active Directory, the Entra Connect server, Microsoft 365 Graph, Exchange Online](images/readme-rights-light.png)

> [!NOTE]
> This list is **derived from the code**: every cmdlet that the engine calls was read in `PRA.Directory.psm1`, `PRA.Cloud.psm1` and `PRA.Gui.Directory.ps1`, and each line names the place that justifies it (module and function of this source). What the code cannot tell is listed in *What the code cannot tell you* below: have it confirmed once in a lab, before the real day. A test (`tests\PraDocumentation.Tests.ps1`) fails if the Graph scope documented here differs from the one in the code, or if a cloud cmdlet of the code is missing from this chapter. The plain "ask your administrator" version is in the [user guide](PraRemoteMailbox-UserGuide.md#ask-your-administrator-for-these-rights).

#### Rights that work quickly (a rehearsal or a first run)

To try the tool, these broader rights work without a long review. They are **never required**: they give more than the tool needs. **Review them after the rehearsal**, and use the exact list below for the real day.

| Where | Quick right (broad) | Replaced, in the exact list, by |
|---|---|---|
| Active Directory | **Delegate Control** on the OU of the mailboxes, to the group of the operators: *Write all properties*, *Read all properties* and *Read permissions* on the **user** objects; and write `member` on the licence group | the ten attributes and one `extensionAttribute`, property by property |
| Entra Connect server | member of the local **Administrators** group | **ADSyncOperators** (and **Remote Management Users** for a remote server) |
| Microsoft Graph, interactive | **Global Reader**, and the consent to `User.Read.All` | the consent, and the smallest role that reads the licences of other users |
| Exchange Online, interactive | **Exchange Administrator** | **Exchange Recipient Administrator** (**View-Only Recipients** is enough for `Check`) |
| Application, unattended | the two application permissions, and the **Exchange Administrator** role for the service principal | the **Exchange Recipient Administrator** role, a narrower custom role group, or application RBAC scoped to the mailboxes in scope (not tested by the project) |

Every quick right includes the right that the exact list names: the tool calls no cmdlet that the exact list does not cover. Even for a rehearsal, delegate on the **OUs in scope**, never on the root of the domain.

#### The exact list (least privilege)

There is nothing to give to "everybody": the account that runs the **Active Directory** phases and the account (or application) that runs the **cloud** phases can be two different identities, one per server. The tables below are what the tool needs, and nothing more: they are the rights to give for the real day.

> [!IMPORTANT]
> **Delegate on the OUs that you convert, not on the root of the domain.** The delegation is part of the safety design: the tool writes only the ten attributes, and only on the objects where its account has the right, so the scope bounds what an altered batch file could change. The Exchange Online roles do not bound anything in that way, because they apply to the whole organisation: a Convert package that someone altered is limited by the identity check ([chapter 3](#3-things-to-know)) and by the role you give.

#### Active Directory (account that runs the phases AD, Both and Finalize)

| What the tool does | Cmdlet | Minimum right | Code |
|---|---|---|---|
| Writes a user or a shared mailbox object | `Set-ADUser -Replace / -Clear` | **Write property** on these 10 attributes of the user objects in scope: `homeMDB`, `homeMTA`, `msExchHomeServerName`, `msExchMailboxGuid`, `mDBUseDefaults`, `msExchRecipientDisplayType`, `msExchRecipientTypeDetails`, `msExchRemoteRecipientType`, `targetAddress`, `proxyAddresses` | `PRA.Directory.psm1`: `$script:AttributeKinds` (the list), `Invoke-PraAdBatch` (the write) |
| Writes the retention tag (Convert, restored by Recover/Finalize) | `Set-ADUser` | **Write property** on **one** `extensionAttributeN` (1 to 15; `extensionAttribute1` by default). Not needed when `Retention.Tag.Enabled = $false` | `PRA.Directory.psm1`: `Invoke-PraAdBatch` |
| Puts a user in / out of the licence group (users only; never shared mailboxes) | `Add-ADGroupMember`, `Remove-ADGroupMember` (`-Members <user GUID>`) | **Write property** on `member` of the **one licence group** (`Licensing.GroupDN`). Not needed when `Licensing.Enabled = $false` | `PRA.Directory.psm1`: `Invoke-PraAdBatch` |
| Reads the objects | `Get-ADUser` (`-Properties` the 10 attributes + `memberOf`, `uSNChanged`, `DisplayName`, `mail`, `mailNickname`, `msExchArchiveGUID`, and for the backup `*`, `msExchMailboxSecurityDescriptor`, `nTSecurityDescriptor`, `publicDelegates`) | **Read** on the user objects in scope, including **Read permissions** (needed to read `nTSecurityDescriptor`: SendAs holders) | `PRA.Directory.psm1`: `Get-PraUser`, `Get-PraTarget`, `Get-PraSharedPermission` |
| Reads groups and trustees | `Get-ADGroup`, `Get-ADGroupMember -Recursive`, `Get-ADObject -Filter objectSid` / `-Identity` | **Read** (default for authenticated users) | `PRA.Directory.psm1`: `Get-PraGroup`, `Resolve-PraGroup`, `Get-PraGroupMember`, `Expand-PraTrustee`, `Resolve-PraAclTrustee` |
| Finds the domain controller, the root and the OU | `Get-ADDomainController`, `Get-ADRootDSE`, `Get-ADObject`; `Get-ADOrganizationalUnit` (console OU list) | **Read** (default for authenticated users); Active Directory Web Services (TCP 9389) reachable on the domain controller | `PRA.Directory.psm1`: `Initialize-PraDirectory`, `Test-PraServerInDomain`; `PRA.Gui.Directory.ps1` (the OU list) |
| *Optional* forced replication (`Directory.ForceReplication`, **off by default**) | `Sync-ADObject -Object <DN> -Source <written DC> -Destination <DC>`, then `Get-ADUser` on each destination | The control access right **Replication synchronization** (*DS-Replication-Synchronize*) on the **root of the domain**, for each destination domain controller. The *access denied* message of the tool names the same right, *Replication Synchronization*. A newly granted right takes effect on a destination domain controller only once it has replicated to that domain controller: until then the push to it is refused with *access denied*. The licence group is replicated too (when `Licensing.Enabled`) | `PRA.Directory.psm1`: `Invoke-PraAdReplication` |

The tool never creates or deletes an AD object, never writes an ACL, never resets a password, and never writes any attribute other than those above. **Domain Admins is not required** by the code: only the rights of this table.

**Delegate them in plain steps** (a domain administrator does this once, on the OU that holds the mailboxes, to a dedicated group `CONTOSO\PRA-Operators` that contains the account of the operator):

1. Create the group `PRA-Operators` and put the operator account in it.
2. For the user objects: right-click the OU › **Delegate Control…** › the group › **Create a custom task to delegate** › **Only the following objects in the folder** › *User objects* › **Property-specific** › tick **Write** for the 10 attributes (and the one `extensionAttribute`). The same with `dsacls`, which is repeatable and can be reviewed:

```powershell
# Run as a domain administrator, in PowerShell 7, once. Change the OU, the group and the attribute of the retention tag to yours.
$ou  = 'OU=Mailboxes,DC=contoso,DC=com'
$who = 'CONTOSO\PRA-Operators'
foreach ($attribute in 'homeMDB', 'homeMTA', 'msExchHomeServerName', 'msExchMailboxGuid', 'mDBUseDefaults', 'msExchRecipientDisplayType',
                       'msExchRecipientTypeDetails', 'msExchRemoteRecipientType', 'targetAddress', 'proxyAddresses', 'extensionAttribute1') {
    dsacls $ou /I:S /G "${who}:WP;$attribute;user"
}
# The licence group: add and remove members (the attribute is member).
dsacls 'CN=PRA-Licence,OU=Groups,DC=contoso,DC=com' /G "${who}:WP;member"
# Only if you turn on Directory.ForceReplication: replicate a single object (root of the domain).
dsacls 'DC=contoso,DC=com' /G "${who}:CA;Replication synchronization"
```

3. Check the result: `dsacls $ou` lists the entries of the group. A right that has just been granted (the *Replication synchronization* right above in particular) takes effect on a domain controller only once the change has replicated to it: wait for the replication (or force it with `repadmin /syncall`) before the first run with `Directory.ForceReplication` on. Then run a **Preview** and an **Apply on one test mailbox** (user guide, Path 1) with this account.

#### Entra Connect server

| What the tool does | Cmdlet | Minimum right | Code |
|---|---|---|---|
| Checks, before the first AD write, that the account can use the synchronisation (read only, nothing is started) | `Get-ADSyncScheduler` (module `ADSync`), locally or through `Invoke-Command` (bounded time) | The same rights as the line below | `PRA.Directory.psm1`: `Test-PraSyncServer` |
| Waits for a running cycle, starts **one** cycle, waits for its end | `Get-ADSyncScheduler`, `Start-ADSyncSyncCycle -PolicyType Delta` (module `ADSync`; when the scheduler is suspended, the Next steps name `Set-ADSyncScheduler -SchedulerSuspended $false`, which the administrator runs) | Member of the local group **ADSyncOperators** (or local administrator) of the Entra Connect server | `PRA.Directory.psm1`: `$script:PraSyncCycle`, `Invoke-PraSync` |
| Does the same **remotely** (`EntraConnect.Server`) | `Invoke-Command -ComputerName <server>` (a job in the Windows PowerShell 5.1 endpoint) | The above, **plus** the right to open a remote session on that server: member of the local group **Remote Management Users** or of **Administrators**; WinRM (TCP 5985) reachable | `PRA.Directory.psm1`: `Invoke-PraSync`, `Start-PraSyncProbe` |

#### Microsoft Graph

| | Interactive sign-in (a person, Windows broker) | Certificate sign-in (application, nobody present) |
|---|---|---|
| **Delegated scopes requested by the code** | `User.Read.All` (the only scope: `Connect-MgGraph -Scopes 'User.Read.All'`, `PRA.Cloud.psm1`: `Connect-PraCloudSession`) | none (no scope is requested) |
| **Application permissions** | none | `User.Read.All` (Microsoft Graph, type *Application*) |
| **Admin consent** | **Yes, once**: an administrator accepts `User.Read.All` for the organisation the first time (the sign-in window shows *Permissions requested*) | **Yes**: *Grant admin consent* on the application registration |
| **What it reads** | `Get-MgUser -UserId <UPN> -Property id,userPrincipalName,onPremisesImmutableId,onPremisesSyncEnabled` (the account of each object and of each trustee, once per run; and `Get-MgUser -Filter "onPremisesImmutableId eq '<anchor>'"` only when the UPN does not give the right account); `Get-MgUser -UserId <UPN> -Property Id,UserPrincipalName` (pre-check); `Get-MgUser -Property assignedPlans, provisionedPlans, assignedLicenses`; `Get-MgUserLicenseDetail -UserId <UPN> -All` | the same calls |
| **Sign-in** | the admin who signs in needs a role that can read other users' licences: see *What the code cannot tell you* | `Connect-MgGraph -ClientId <AppId> -CertificateThumbprint <thumbprint> -TenantId <GUID>` (`PRA.Cloud.psm1`: `Connect-PraCloudSession`) |

The tool never writes anything through Microsoft Graph. **Since 3.2.0 it reads Microsoft Graph for every object** (shared mailboxes and runs without a licence check included), and for every trustee of a permission to grant, to confirm the account ([chapter 3](#3-things-to-know)): `User.Read.All` must be consented (delegated: the signing-in administrator; application: admin consent on the app registration) for every run of the cloud part, and the read is skipped only with `Cloud.IdentityCheck = 'Off'`. A refusal by Graph (403, insufficient privileges) stops the object with a message that names `User.Read.All` and the `Off` alternative; in phase Both the pre-check stops before any AD write. The account is read by its UPN once, then by its confirmed id. The licence and the provisioning are read for **user** mailboxes only (a shared mailbox has no licence and is checked through Exchange Online), and only when `Cloud.CheckLicense` is `$true` (the default) or `Cloud.MailboxCheckVia = 'Graph'`. Every Graph read is sent again after a temporary failure, within the retry budgets of the configuration.

#### Exchange Online

| What the tool does | Cmdlet | Code |
|---|---|---|
| Finds a recipient or a mailbox, its type, its holds; the object found by UPN must carry the `ExternalDirectoryObjectId` of the Entra ID account confirmed for the object | `Get-EXORecipient`, `Get-EXOMailbox` (also `-InactiveMailboxOnly`); `Get-User -Filter` for the Recover check of a shared mailbox that is no recipient any more | `PRA.Cloud.psm1`, Exchange Online worker: `Recipient`, `Mailbox` |
| Reads the FullAccess and SendAs holders of a shared mailbox | `Get-EXOMailboxPermission`, `Get-EXORecipientPermission` | worker: `Permission` |
| Reads the SendOnBehalf holders | `Get-Mailbox -Filter` (property `GrantSendOnBehalfTo`) | worker: `Permission` |
| **Grants** FullAccess (Convert, shared mailboxes only) | `Add-MailboxPermission -AccessRights FullAccess` | worker: the `Grant` operation |
| **Grants** SendAs | `Add-RecipientPermission -AccessRights SendAs` | worker: the `Grant` operation |
| **Grants** SendOnBehalf | `Set-Mailbox -GrantSendOnBehalfTo @{Add=...}` | worker: the `Grant` operation |
| *Optional* (`Retention.UseComplianceSession = $true`, interactive only): finds the GUID of the retention policy | `Connect-IPPSSession`, `Get-RetentionCompliancePolicy` | `PRA.Cloud.psm1`: `Resolve-PraRetentionPolicyGuid` |

There is **no** `Remove-*`, `New-*`, `Enable-*` or recovery cmdlet: a Recover never deletes a cloud mailbox by an Exchange Online call. The cloud mailbox disappears when Entra ID and Exchange Online process the AD change (the tool only waits and checks).

| | Interactive sign-in (a person) | Certificate sign-in (application) |
|---|---|---|
| **Role** | **Exchange Recipient Administrator** (Microsoft Entra role), or the Exchange Online role group **Recipient Management**. Read-only checks (`Check`) only: *View-Only Recipients* is enough | The application needs the **application permission** `Office 365 Exchange Online › Exchange.ManageAsApp` (admin consent) **and** the Entra role **Exchange Recipient Administrator** assigned to its service principal (a role that Microsoft lists as supported for app-only sign-in) |
| **Why this role** | it contains the *Mail Recipients* management role that carries `Add-MailboxPermission`, `Set-Mailbox` and the recipient reads | same roles; the access token carries the directory role |
| **Certificate** | none | in the **CurrentUser\My** store of the account that runs the tool (Microsoft: `-CertificateThumbprint` reads the user store), with its **private key**, **not expired** (the console's *Sign-in: Certificate* light checks the thumbprint, the expiry and the private key), created with a **CSP** key provider (a CNG key is refused by Exchange Online): [annex C](#annex-c--certificate-sign-in-application) |

#### What the code cannot tell you (have it confirmed in a lab)

These points depend on Microsoft services or on your directory, not on the code. They are **not invented here**: they are the best documented answer, marked for validation.

1. **The Entra role of the person for the Graph reads.** The code asks for `User.Read.All` (delegated). Which role the signed-in admin needs to read `assignedLicenses`, `assignedPlans` and `licenseDetails` of *other* users is decided by Microsoft Graph, not by this code. **Global Reader** is known to be sufficient and is the one to give; whether the *Exchange Recipient Administrator* role alone is enough must be tested: sign in with only that role and run **Check** on one user; an *Authorization_RequestDenied* means a reader role is missing.
2. **Which right replicates a single object.** The tool says *Replication Synchronization* in its *access denied* message (`PRA.Directory.psm1`: `Invoke-PraAdReplication`). Microsoft's protocol document for the `replicateSingleObject` operation ([MS-ADTS 3.1.1.3.3.18](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/d3d19d15-8427-4d4d-8256-d5fb11333292)) names the same control access right, **DS-Replication-Synchronize** (*Replication synchronization*, `1131f6ab-9c07-11d1-f79f-00c04fc2dcd2`), on the root of the naming context. The delegation above grants it. This has not been run with a delegated account yet. If *access denied* persists on a destination domain controller, add *Replicating Directory Changes* in the same way and report it.
3. **That an attribute-level *Write property* ACE is enough for every `msExch*` attribute** with `Set-ADUser` from a non-Exchange account. It is how Active Directory works, but it was validated in the lab with an administrator account only ([annex B](#annex-b--lab-test-campaign-2026-09-30)).
4. **The exact Exchange role of each cmdlet.** Check it in your tenant: `Get-ManagementRoleEntry "*\Add-MailboxPermission","*\Add-RecipientPermission","*\Set-Mailbox","*\Get-EXOMailbox"` lists the roles that carry each cmdlet; a custom role group with exactly those roles is a narrower alternative to *Exchange Recipient Administrator* (Microsoft, *Option 2: custom role groups* of the app-only authentication article).
5. **`ADSyncOperators` as the only membership** for `Get-ADSyncScheduler` / `Start-ADSyncSyncCycle`, and **Remote Management Users** for the remote session: Microsoft documentation, not exercised by the tests.
6. **How Exchange Online and Entra expose the X500 addresses.** The X500 control reads `EmailAddresses` (`Get-EXOMailbox -Properties EmailAddresses`) or, through Graph, `proxyAddresses`, and assumes that Entra Connect writes the on-premises `legacyExchangeDN` as an X500 address of the cloud object (the normal hybrid result). The lag (how many minutes a value takes to appear) and the property behaviour of your tenant are marked for lab validation; if the property is not returned, the control warns *could not be verified* instead of failing.
7. **The certificate store.** The console light looks in `CurrentUser\My` only, the store that Exchange Online (`Connect-ExchangeOnline -CertificateThumbprint`) reads: a thumbprint that exists only in `LocalMachine\My` shows a red light. A green light still does not prove that Exchange Online accepts the certificate (CSP key, application permission): the sign-in is proven by a **Check** on one mailbox.

Certificate sign-in for unattended runs: [annex C](#annex-c--certificate-sign-in-application).

### Accounts and their life cycle

This is a recommendation, never a requirement: the tool cannot see how you manage your accounts.

- **One named account for each side.** Use a dedicated, named administrator account for the Active Directory side and another for the cloud side. Do not share an account between people, and do not use a service account whose password is stored in a task or a script: the tool signs in with a person (the Windows account broker, or a browser) or with an application certificate whose key cannot be exported.
- **Rights for the window of the work.** The delegation in Active Directory, the membership of **ADSyncOperators** and the Entra roles are needed for the rehearsal, the real run and the rollback, and not in between. Give them through a group whose membership you add and remove (`PRA-Operators` above), or through the privileged-access feature of your tenant for the Entra roles, and remove them once the rollback is finished and verified.
- **The application follows the same window.** The certificate, the consent and the role of the application are created for the work, renewed before they end and removed afterwards ([Removing the tool](#removing-the-tool)).
- **When one person does both sides.** Keep the two identities apart: the Windows account that runs the tool holds the Active Directory rights only, and the operator signs in to Microsoft 365 with a different cloud account (the sign-in window asks for it; `Cloud.UserPrincipalName` names the expected one) that holds the cloud roles only. Do not give one account both sets of rights.

### Network connections

What the tool contacts itself, what its host and Windows may contact, and how to limit each.

| Who | Connects to | For | How to limit it |
|---|---|---|---|
| The tool, cloud part | `login.microsoftonline.com`, `graph.microsoft.com`, `outlook.office365.com` (HTTPS), and `ps.compliance.protection.outlook.com` when `Retention.UseComplianceSession` is on; the calls are made by the Microsoft modules | sign-in, reads, permission grants | Microsoft publishes the complete address lists of Microsoft Entra ID and Exchange Online: allow them on the **cloud server** only |
| The tool, Active Directory part | the domain controller (Active Directory Web Services, TCP 9389; LDAP; the replication ports when `Directory.ForceReplication` is on); the Entra Connect server (WinRM, TCP 5985) when `EntraConnect.Server` names another server | reads, writes, the synchronisation cycle | nothing to the Internet: this part runs on an isolated network |
| The console, Setup page | an HTTPS request (HEAD) to `login.microsoftonline.com` and `outlook.office365.com`; a remote command to `EntraConnect.Server` | the lights *Microsoft 365 reachable* and *Entra Connect sync* | `Console.NetworkProbes = 'Off'` ([chapter 6](#6-configuration)) |
| The tool, anything else | nothing: no update check, no telemetry, nothing sent to the author, and the reports hold no external resource | | |
| PowerShell (the host, not the tool) | Microsoft's update service (a check for a newer PowerShell) and the PowerShell telemetry endpoint | update notice, usage data | set the machine-wide variables `POWERSHELL_UPDATECHECK=Off` and `POWERSHELL_TELEMETRY_OPTOUT=1` on the servers (below). The project has not confirmed that a `pwsh -File` run starts the update check: the variables settle the question |
| Windows (the certificate chain engine) | the revocation lists of the publisher and timestamp certificates, and the Microsoft root update service | the check of the signature of the package | on an isolated server these cannot be reached: the tool accepts the pinned, timestamped publisher with one warning, or you install the root certificate ([Package integrity](#package-integrity)) |
| You (`Install-Module`, `winget`) | the PowerShell Gallery, the PowerShell release page | installing PowerShell and the modules | outside the tool: do it from a computer that has the access, then copy the modules |

```powershell
# As administrator, once per server: no update check and no usage data from PowerShell. New PowerShell processes read them.
[Environment]::SetEnvironmentVariable('POWERSHELL_UPDATECHECK', 'Off', 'Machine')
[Environment]::SetEnvironmentVariable('POWERSHELL_TELEMETRY_OPTOUT', '1', 'Machine')
```

<!-- icon: download -->
## 5. Installation

> **In short:** Copy the signed package to the server, unblock it, and put Backups on a safe disk. The package checks itself at every start.

1. Install PowerShell 7.6 on the server (`winget install Microsoft.PowerShell`, or the MSI of the PowerShell release page), then the modules for PowerShell 7 ([chapter 4](#4-prerequisites)). Copy the package folder (`PraRemoteMailbox-<version>`, the signed package built by `tools\New-PraPackage.ps1`, or the extracted release ZIP) to the server, for example `D:\PRA\PraRemoteMailbox`.
2. Unblock the files if they were downloaded: `Get-ChildItem D:\PRA\PraRemoteMailbox -Recurse -File -Force | Unblock-File`.
3. Put `Backups` on a durable volume (default: `.\Backups` in the tool folder; see `Storage.BackupFolder`).
4. Fill in the configuration ([chapter 6](#6-configuration)), then run a **Preview**: it checks the configuration, AD access and the scope without writing anything.

**Two servers**: install the same version on both, with a configuration of the **same `Environment`** (a batch is refused by a configuration of another `Environment`). The cloud server (any Windows machine that reaches Microsoft 365, see [chapter 4](#4-prerequisites)) needs only the cloud sections; the AD server needs the AD sections.

| Folder | Content |
|---|---|
| `Invoke-PraRemoteMailbox.ps1` | the only script to run |
| `PraRemoteMailbox.psd1`, `PraRemoteMailbox.psm1` | module manifest and root module: the script imports the manifest, which loads `PRA.Common` and `PRA.Directory` (`PRA.Cloud` and `PRA.Gui` are loaded only when needed) |
| `config\` | `PraRemoteMailbox.config.psd1` + CSV samples |
| `module\` | `PRA.Common` (console, log, configuration, reports, tool version), `PRA.Directory` (AD), `PRA.Backup` (capture), `PRA.Cloud` (Exchange Online, Graph), `PRA.Gui.psm1` and `PRA.Gui.xaml` (window), `PRA.Gui.Directory.ps1` (read-only OU list for the window, separate process), `Test-PackageIntegrity.ps1` (package verifier) |
| `templates\` | HTML report template |
| `docs\` | this guide (Markdown + HTML) and its images |
| `PackageIntegrity.psd1` | owner-signed manifest: SHA256 of every stable file |
| `README.md`, `LICENSE`, `CHANGELOG.md` | project information (`CHANGELOG.md` is added by the package builder and is hashed by the manifest) |
| `Backups\`, `logs\`, `reports\` | created by the runs; `Backups\`, `logs\` and `reports\` are created with a private ACL (current account, SYSTEM, Administrators; no inheritance) |

### Verify what you downloaded

Use the release ZIP of the [latest release](https://github.com/Nico77600/PraRemoteMailbox/releases/latest) (under *Assets*), never a copy from another place. Three checks, from the weakest to the strongest:

```powershell
# 1. The SHA-256 of the ZIP, to compare with the value in the release notes. A checksum that sits next to the file does not authenticate it.
Get-FileHash .\PraRemoteMailbox-<version>.zip -Algorithm SHA256

# 2. The attestation of the ZIP (GitHub CLI): this repository's workflow attested these exact bytes.
gh attestation verify .\PraRemoteMailbox-<version>.zip --repo Nico77600/PraRemoteMailbox

# 3. The signature of every signed file, after extracting the ZIP: each line must show the thumbprint of the owner.
Get-ChildItem .\PraRemoteMailbox-<version> -Recurse -File -Include *.ps1, *.psm1, *.psd1 |
    Where-Object { $_.DirectoryName -notlike '*\config' } | Get-AuthenticodeSignature |
    Select-Object @{ n = 'File'; e = { $_.Path } }, Status, @{ n = 'Thumbprint'; e = { $_.SignerCertificate.Thumbprint } }
```

The thumbprint must be `0F28E442889F17B5F4D251E8F96E7CC6E2C9C6D6`. The status is `Valid` where Windows trusts the publisher; on a computer without the public root it can read `UnknownError` with the right thumbprint (see *An isolated server* below). The tool repeats check 3 at every start and compares every other file with the signed manifest. A valid signature or attestation proves the origin and the integrity of the files, not the absence of vulnerabilities.

For a review, `tools\Compare-ReleaseSource.ps1` (in the repository) compares a ZIP with the commit of its tag, byte for byte, and says what that proves. Each release from 3.3.0 carries a bill of materials (`PraRemoteMailbox-<version>.zip.spdx.json`) and a dependency declaration (`PraRemoteMailbox-<version>-dependencies.md`): no third-party code is bundled, and the PowerShell and the modules that the tool requires are listed as required, not shipped. The process, the supported versions and the renewal of the signing certificate are in [SECURITY.md](https://github.com/Nico77600/PraRemoteMailbox/blob/main/SECURITY.md).

### Package integrity
The installed package is verified every time it starts. `module\Test-PackageIntegrity.ps1` and `PackageIntegrity.psd1` must carry the owner's timestamped Authenticode signature (certificate thumbprint `0F28E442889F17B5F4D251E8F96E7CC6E2C9C6D6`), every PowerShell file of the package must be signed by the same owner, and every stable file (modules, XAML, report template, sample CSV files, README, licence, change log, guide, images) must match the signed manifest. A changed, missing, duplicated, unexpected or reparse-point file stops `Invoke-PraRemoteMailbox.ps1`, the modules and the GUI helper **before** any import, window or operation. There is no unsigned mode, no switch and no environment variable to bypass it.
**Not** covered, on purpose: `config\PraRemoteMailbox.config.psd1` and the CSV lists you keep in `config\` (your data) and the generated `Backups\`, `logs\` and `reports\`. A signature detects a change; it does not stop the file system from being written.

A reparse point on the path of the package or inside it (junction, symbolic link, mount point) is refused, because it can send the tool to another place. The decision is made on the type of the reparse point, not on its mere presence: the cloud files of OneDrive, data deduplication and the Windows Overlay Filter (compact OS) do not redirect and are accepted, an unknown type is refused, and the signed manifest still detects any change of content. A cloud file that is not downloaded and cannot be downloaded now is named as such: reconnect the computer, or install the tool outside OneDrive.

**An isolated server.** On a computer that cannot build the certificate chain of the publisher (no Internet, no trusted root certificate or no revocation list, as on a server restored in a disaster), Windows reports the signature as *not trusted*. The tool then accepts the package on the conditions it checks itself, without the chain: the signature value and the digest of the text are valid, the signer is the pinned owner certificate (thumbprint above), the file ends with its signature block and holds nothing after it, and the timestamp is verified (its own signature is valid, it covers the signature value, and its time is inside the validity period of the signer certificate); the chain, read at the time of the timestamp, may only report an untrusted root, a partial chain or an unknown revocation status. One warning says so at the start; the run writes it again, for that run only, in its log, its summary and its report once the log is open (without printing it a second time), so that an unattended run keeps a record of it. A changed file, text added after the signature block, a changed signature value, another signer, a missing or invalid timestamp, a certificate that was expired or not yet valid when it signed, and any other certificate error are refused as before. The signer certificate must also be valid on the day of the check, because the timestamping authority cannot be trusted offline: after the certificate expires, this offline acceptance stops and a release re-signed with the current certificate is needed. To remove the warning, install the publisher root certificate on that computer. If you want the strict check, add the publisher to the Trusted Publishers and use the `AllSigned` execution policy.

### Execution policy, publisher trust and application control

The files of the package are signed and timestamped by the owner. What you see depends on the policy of the server:

| Policy of the server | What you see | What to do |
|---|---|---|
| `RemoteSigned` (the default of Windows Server) | A file downloaded from the Internet carries a mark, and PowerShell asks or refuses. | Unblock **the whole folder** once, every file and not only the scripts (the command is in the first box of this guide and in step 2 at the start of this chapter). |
| `AllSigned` | PowerShell checks the entry script **before** the tool starts and refuses a publisher that it does not trust: the tool cannot do that check for you. | Add the publisher to the Trusted Publishers of the machine, after checking the thumbprint (below). On a run without a console (a scheduled task) PowerShell cannot ask, so the publishers of the Microsoft modules that the tool loads must be trusted too: PowerShell itself, the Active Directory module, Microsoft Graph and ExchangeOnlineManagement (import their certificates in the Trusted Publishers once, from a window where you can answer the prompt). The temporary module that ExchangeOnlineManagement writes does not depend on that: the Exchange Online child process of `Exo.UseSubprocess` is started with `-ExecutionPolicy Bypass` for itself only (see `Exo.ChildStart`), except under a Group Policy. |
| Application control (WDAC, AppLocker) | It depends on your policy: a script that no rule allows does not run, or runs in Constrained Language mode. | Allow the publisher (its certificate or thumbprint), or the path of the package folder, in your rule. The project has not tested the tool in Constrained Language mode: rehearse under your own policy. |
| The server cannot build the chain of the publisher (no Internet, no root certificate, no revocation list) and the policy checks signatures | PowerShell refuses the entry script, or a PowerShell window that the console opens stays open on its own while the console waits. | Start the console with `pwsh -ExecutionPolicy Bypass -STA -File .\Invoke-PraRemoteMailbox.ps1 -Gui` (or the command line with `pwsh -ExecutionPolicy Bypass -File …`). The process scope is inherited by every child process of the console, and changes nothing on the server. The tool's own check of the signatures and of every file still runs at each start, so a changed file is still refused. Under a policy set by Group Policy (`MachinePolicy`, `UserPolicy`), `-ExecutionPolicy` has no effect: trust the publisher, or ask for an exception. |
| No Internet, or the public root certificate is missing | Windows says that the signature is *not trusted*. | Install the root certificate of the publisher (below), or accept the single warning: see *An isolated server* above. |

**Trust the publisher (AllSigned, application control).** On a computer that has the downloaded package:

```powershell
$certificate = (Get-AuthenticodeSignature .\Invoke-PraRemoteMailbox.ps1).SignerCertificate
$certificate.Thumbprint          # must be 0F28E442889F17B5F4D251E8F96E7CC6E2C9C6D6: stop if it is not
Export-Certificate -Cert $certificate -FilePath .\pra-publisher.cer
```

On the server, as administrator, after the same thumbprint check on the `.cer` file: `Import-Certificate -FilePath .\pra-publisher.cer -CertStoreLocation Cert:\LocalMachine\TrustedPublisher`.

**Install the root certificate on a server without Internet.** On a computer that can build the chain, list it: `$chain = [Security.Cryptography.X509Certificates.X509Chain]::new(); [void]$chain.Build($certificate); $chain.ChainElements.Certificate | Select-Object Subject, Thumbprint, NotAfter`. Export the last certificate of the list the same way, compare its thumbprint with the one that the certification authority publishes, and import it into `Cert:\LocalMachine\Root` of the server. Without it the tool still starts, on the conditions of *An isolated server*, with one warning.

**What is still open.** Whether the revocation of the signer certificate is checked on an isolated server is not settled: with no revocation list, the isolated acceptance takes an unknown revocation status as it is. A revocation is made known by the release notes and the security advisory of the project; renew the trust when a new signing certificate is announced ([SECURITY.md](https://github.com/Nico77600/PraRemoteMailbox/blob/main/SECURITY.md)).

> **Output folders.** `Storage.BackupFolder`, `Logging.Folder` and `Report.Folder` must be either a folder outside the package or, inside the package, exactly the canonical `Backups`, `logs` and `reports` folder (a sub-folder of its own canonical folder is accepted; the letter case of the name is not compared). Any other folder inside the package, such as `.\audit`, is refused with a clear message before a file is written, because the integrity check would reject the unexpected files at the next start. Choose an external path for a custom location. The test uses the physical location resolved by Windows: a `\\?\` prefix, an 8.3 name, a junction, a SUBST drive or an alias such as `C:\Documents and Settings` cannot hide the package (an accepted canonical folder is then used under its physical path), and a path whose location cannot be resolved is refused rather than assumed to be external.

### Hardening the host and the folders (recommended, never required)

The tool is a public script: it cannot choose your administration machine, your volume or your backup product, so everything here is a recommendation. At every start it **reads** the permissions of its own folders and warns about what it finds ([Protection of the folders](#protection-of-the-folders-optional)); it never changes them.

- **Where.** Put the package folder, `Backups`, `logs` and `reports` on a data volume that your disk encryption protects (BitLocker or your own product), not in a user profile, a synchronised folder or a share that other people can read.
- **Who can write.** Only administrators and the account that runs the tool should be able to write to the package folder, to `config\` and to the backup, log and report folders: whoever can write the package folder can replace the files of the next run. Write the rights with the **SID** of each account, so that the same command works on every language of Windows (`*S-1-5-18` is SYSTEM, `*S-1-5-32-544` is Administrators):

```powershell
# As administrator, on the folder that holds the tool and its data (never on the root of a volume).
$me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value     # the account that runs the tool, as a SID
icacls "D:\PRA" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*${me}:(OI)(CI)M"
icacls "D:\PRA"                                                         # read the result
```

- **`Backups\Inbox`.** An Apply creates it, with the same private rights as `Backups`. If you create it yourself, give it the same access as `Backups`: whoever can write to `Inbox` can drop a package or a retention proof there ([chapter 10](#10-files-batches-proofs-and-packages)).
- **The administration machine.** The tool changes production objects, so the machine that runs it is as sensitive as the rights of its account. Recommended: for the Active Directory side, a dedicated administration host (treat it as Tier 0 when the tool runs on a domain controller or on the Entra Connect server, because the account can change the directory and the synchronisation); for the cloud side, a hardened administration workstation that is not used for browsing or mail. The choice changes the risk, not the function: the tool runs the same everywhere, and two servers ([chapter 2](#2-how-it-works)) keep the directory host away from the Internet.
- **A writer of the package folder beats every control inside the tool.** The integrity check finds a changed file at every start, but it cannot protect itself from someone who can replace the whole folder. What does is the folder rights above and, where you want a guarantee, the `AllSigned` policy or an application control rule that accepts only the owner's signature ([Execution policy, publisher trust and application control](#execution-policy-publisher-trust-and-application-control)).

### Clocks

Keep the clocks of the AD server, the cloud server, the domain controller and the Entra Connect server on one time source: the domain time on a server that is joined to the domain, a documented source on an isolated one. The retention proof that the cloud server writes is refused when it is dated more than 5 minutes after the AD server's clock, and when it is older than `Retention.ProofMaxAgeHours`. The symptom is a message that says that a proof is *dated in the future*; the Next steps name the check (`w32tm /stripchart /computer:<other server> /samples:3 /dataonly`). The fix is the time source, not a larger setting. Certificates, the sign-in tokens and the synchronisation cycle depend on a correct time too.

### Removing the tool

Do this when the work is finished and the rollback is verified. The tool installs nothing outside its own folder, except the items marked *if you made it*.

| What | How |
|---|---|
| Scheduled tasks | The tool creates none. Remove those that you made for unattended runs (`Get-ScheduledTask`, look for an action that runs `Invoke-PraRemoteMailbox.ps1`, then `Unregister-ScheduledTask`). |
| The package folder | Delete it with its `Backups`, `logs` and `reports` when you no longer need them (next line). |
| The backups, the logs, the reports and every copy | `-Action Cleanup` lists and deletes the finished batches, the old logs and the reports ([chapter 10](#cleaning-up)). Copies on a share, on removable media, in a snapshot or in your backup product are yours to delete. **Deleting a file on a share, on an SSD or in a snapshot is not a secure erasure**: follow your own procedure for sensitive data. |
| The Windows event source | Registered once by the first Apply as administrator: `[System.Diagnostics.EventLog]::DeleteEventSource('PraRemoteMailbox')`. The events already written stay in the *Application* log until your policy clears it. |
| The application certificate (if you made it) | In `Cert:\CurrentUser\My` of the account that ran the tool: `Remove-Item Cert:\CurrentUser\My\<thumbprint> -DeleteKey`; delete the `.cer` file and any exported copy of the key. |
| The application and its consent (if you made it) | `az ad app delete --id <AppId>`, then check that the enterprise application and the assignment of the *Exchange Recipient Administrator* role are gone. |
| The Entra roles and the consent for the operators | Remove the roles that you gave for the work (*Exchange Recipient Administrator*, *Global Reader*) and the consent to `User.Read.All` if it was given only for the tool. |
| The delegated rights in Active Directory | `dsacls <OU> /R CONTOSO\PRA-Operators` removes every entry of the group on the OU, and the same on the licence group; then remove the group or its members. |
| The Entra Connect server | Remove the account from **ADSyncOperators**, and from **Remote Management Users** (SID `S-1-5-32-580`) or **Administrators** if you added it there. |

<!-- icon: settings -->
## 6. Configuration

> **In short:** One settings file says who is converted and which groups and servers are used. Change only the lines you need: a wrong or unknown line is refused.

Everything is set in `config\PraRemoteMailbox.config.psd1` — the command line only chooses the action. The file is a PowerShell data file: text between quotes, `$true` / `$false`, numbers, `@( )` for lists. **An unknown setting is refused** (a typing mistake never goes unnoticed). Relative paths are relative to the tool folder.

### Identity of the environment

| Setting | Meaning |
|---|---|
| `Environment` | Label used in the backup file names; a batch is only accepted by a configuration of the same `Environment`. |
| `DomainController` | The writable DC used for **every** read and write of a run. Keep it fixed: AD versions (`uSNChanged`) are per DC, and the final restore of a Recover must use the DC of the AD phase. |

### Scope — which mailboxes are converted

| Setting | Meaning |
|---|---|
| `Scope.Mode` | Only a new conversion (Convert, phase AD or Both, without `-Identity` or `-Batch`) needs it: `Check`, the cloud phases, `Recover` and `Finalize` never read the scope, so a server without it (the cloud server) works. If it is empty (for instance `OU` without `SearchBase`, the default file) a conversion stops with *Scope.Mode = OU requires Scope.SearchBase: no OU is set ... Fill it in the configuration file, or give -Identity, -CsvPath, -SearchBase or -Group for this run, or set Scope.Mode = Auto*. Values: `OU` (every on-premises mailbox under `SearchBase`), `Auto` (same, `SearchBase` optional = whole domain), `Group` (members of `GroupDN`, recursive), `Csv` (column `Identity` in `CsvPath`). |
| `Scope.IncludeShared`, `IncludeRoom`, `IncludeEquip` | Mailbox types included besides user mailboxes. |
| `Scope.ExcludeSamAccountNames` | Accounts never converted. System mailboxes are always excluded. |

`-Identity` converts one object instead of the scope, **whatever its type**: `-Scope` is ignored with `-Identity` on Convert (a user, a shared mailbox, a room or an equipment mailbox that the eligibility rules accept). `-Scope UsersOnly|SharedOnly` and `-MaxObjects N` narrow a run on the configured scope (a pilot, a first wave); `-Scope` still filters a batch for Recover, the cloud phase and Check.

### Conversion

| Setting | Meaning |
|---|---|
| `Remote.RecipientType` | `msExchRemoteRecipientType` of users: **1** (provision a mailbox) or **3** (provision a mailbox and its archive); any other value is refused. With 1, +2 is added automatically when the user has an on-premises archive and `HandleArchives = $true`. |
| `Remote.HandleArchives` | `$true` (default): add the archive bit (2) for a user who has an on-premises archive. |
| `Remote.ClearMailboxGuid` | `$true`: clear `msExchMailboxGuid`, a new empty cloud mailbox is created. |
| `Routing.RoutingDomain` | `tenant.mail.onmicrosoft.com` — domain of the `targetAddress`. `AutoDetect` reuses an existing proxy address in this domain. |
| `Licensing.Enabled` | `$true` (default): users are added to the licence group at Convert and removed again at Recover (unless they were members before). `$false`: the licence is handled outside the tool. |
| `Licensing.GroupDN` | AD group, synchronised to Entra ID, that carries the Exchange Online licence (group-based licensing). **Required** when `Licensing.Enabled = $true`. |

### Shared mailboxes

| Setting | Meaning |
|---|---|
| `SharedMailbox.Enabled` | `$true` (default): shared mailboxes are converted with their permissions (when `Scope.IncludeShared = $true`). `$false`: no permission is captured or granted. |
| `SharedMailbox.RemoteRecipientType` | 97 (first provisioning of a shared mailbox), 99 with archive. |
| `SharedMailbox.PermissionSource` | Where FullAccess / SendAs holders are read, without Exchange: `AD` (default: the copy Exchange keeps on the account), `Csv` (`Shared,Group`), `CustomAttribute` (a group tagged with the name of the mailbox), `None`. Groups are expanded to their users. Details: [chapter 2](#2-how-it-works), *Shared mailbox permissions*. |
| `CaptureSendOnBehalf` | SendOnBehalf holders from `publicDelegates`. |
| `GrantFullAccess`, `GrantSendAs`, `GrantSendOnBehalf`, `AutoMapping` | What is granted in Exchange Online. The values of `Enabled`, `PermissionSource` and the three `Grant...` settings in force at the Convert are **stored in the batch** (`GrantSettings`); the cloud phase of any server follows the batch. When the configuration of the cloud server differs, a warning names the values used (the batch's). A batch written before 3.2.0 has none: the configuration of the server is used, with a warning. A permission that the batch carries and the settings in force do not grant (old batch, or a batch converted with settings that grant none) is **never silent**: the run ends *done with warnings*, the warning names each permission (`FullAccess`, `SendAs`, `SendOnBehalf` and the trustee), and the report and the CSV say *to grant by hand* (the lists are also in the backup file). |
| `ExcludeTrusteeSamAccountNames` | Accounts never reproduced (e.g. service or admin accounts found in the ACLs). |
| `KeepCloudSharedOnRecover` | `$true` = Recover keeps the cloud shared mailbox (rare). |
| `DeferOnPremRestore` | With phase Both, `$true` defers final AD restoration to Finalize. Phase Cloud always packages it, regardless of this setting. |

### Entra Connect

| Setting | Meaning |
|---|---|
| `EntraConnect.Sync` | `$true`: after the AD writes, run one cycle and wait for its end. Checked **before** the first AD write, **with the account that runs the tool**: an authenticated, read-only call to the ADSync module of the server (`Test-WSMan` is not used: it does not authenticate). If the check fails, Apply stops with "Entra Connect sync will not be possible: ..." (the reason and what to do), before the confirmation, with no backup and no write; Preview reports the same text as a warning. `$false`: the operator synchronises. |
| `EntraConnect.Server` | Entra Connect server reached by PowerShell remoting (bounded time); empty = this server (ADSync module). The console tries it too, in the background, and shows the answer on the Entra Connect light of the Setup page. |
| `EntraConnect.PolicyType`, `TimeoutMinutes` | `Delta` (default) or `Initial`; how long to wait for the cycle. |

### Active Directory replication (optional)

The attributes are written on ONE domain controller. Entra Connect reads the domain controller it is attached to: if the change has not replicated there yet, the delta
synchronisation runs for nothing. When the replication delay of the domain is a problem, turn this option on; it is **off by default**.

| Setting | Meaning |
|---|---|
| `Directory.ForceReplication` | `$true`: a step **Active Directory replication** runs just before the Entra Connect step (Convert AD or Both, Recover AD or Both, Finalize). For each object changed in the run it calls `Sync-ADObject -Object <DN> -Source <written DC> -Destination <DC>` towards every other writable domain controller, then reads the changed attributes back on each of them and compares them with the expected state. Also `-ForceAdReplication` (one run) and the checkbox **Replicate Active Directory before the Entra Connect sync** in the run settings of the console (marked *modified*, part of the effective configuration and of the Preview guard). |
| `Directory.ReplicationTargets` | Optional list of domain controllers to restrict it to (for example the ones the Entra Connect connector reads). Empty = every other writable domain controller of the domain. |
| `Directory.ReplicationVerifyAttempts`, `ReplicationVerifyDelaySeconds` | Bounded read-back: 1..30 reads, 1..60 seconds apart (6 and 10 by default). One `progress` event per attempt, one `item` event per object and domain controller. |

A Preview never replicates (the step is only listed, as skipped, when the option is on). Nothing is silent: a domain controller that is unreachable, not approved or that does not
converge is a **warning that names it**; the synchronisation still runs, and the Next steps say that it may not have seen the change and how to run it again later
(`Start-ADSyncSyncCycle -PolicyType Delta` on the Entra Connect server). **Rights**: replicating a single object needs the right *Replication Synchronization* (the extended right DS-Replication-Synchronize) on the domain naming context
(normally Domain Admins); an *access denied* is reported with that sentence. The licence group (when `Licensing.Enabled`) is replicated and read back like the users. With an explicit `-Confirm`, PowerShell asks once per destination domain controller.

### Microsoft 365

| Setting | Meaning |
|---|---|
| `Cloud.TenantId`, `Cloud.Organization` | Tenant GUID and initial domain (`tenant.onmicrosoft.com`). Every session is checked against them. **When `Cloud.AppId` is set, both are required** (the tenant must be a GUID): the configuration is refused at load otherwise. |
| `Cloud.AppId` + `Cloud.CertificateThumbprint` | Certificate sign-in (unattended, [annex C](#annex-c--certificate-sign-in-application)). Both empty = interactive sign-in (`Cloud.UserPrincipalName` = expected account). |
| `Cloud.CheckMailbox`, `CheckLicense`, `MailboxCheckVia`, `RequiredSkuPartNumber` | What "ready" means for a user: mailbox (Exchange Online type, or Graph provisioning) and licence. `MailboxCheckVia` is `Exo` by default (mailbox type in Exchange Online) or `Graph` (provisioning). |
| `Cloud.IdentityCheck` | `Anchor` (default): the Entra ID account of every object, and of every trustee of a permission to grant, must carry the Active Directory source anchor (`onPremisesImmutableId` = base64 of the `objectGUID` or of `ms-DS-ConsistencyGuid`): another account, a cloud-only account or an ambiguous answer is an error for the object and nothing is changed on it ([chapter 3](#3-things-to-know)). `Off`: accounts are found by UPN only, with one notice per run; for a tenant whose source anchor is another attribute. Any letter case. |
| `Cloud.RetryBudgetObjectSeconds`, `Cloud.RetryBudgetRunMinutes` | How long a read of Microsoft Graph or Exchange Online that fails with 408, 429, 502, 503, 504, a timeout or no answer may wait in retries: at most `RetryBudgetObjectSeconds` seconds for one object (default 180, 0 to 3600) and `RetryBudgetRunMinutes` minutes for the whole run (default 30, 0 to 720). `0` = no retry. A run that used up its budget stops with one error and the command to run again; an object that used up its own stays pending until the wait ends. |
| `Exo.MinModuleVersion` | Oldest `ExchangeOnlineManagement` accepted (default `3.10.1`, which is also the lowest value used: a lower setting is raised to it). With an older module the tool stops before any change and gives the `Install-Module` command; `Exo.UseSubprocess` is the only way to the child process. The Microsoft Graph minimum (`2.41.1`, one same version for `Authentication` and `Users`) is fixed in the tool. |
| `Exo.DisableWAM` | `$false` (default): interactive sign-in through the Windows broker (WAM). `$true`: browser sign-in instead, for Exchange Online (`-DisableWAM`) and for Microsoft Graph (`Set-MgGraphOption -DisableLoginByWAM`). See [chapter 8](#8-everyday-use), *Cloud sign-in from the window*. |
| `Exo.GrantVerifyAttempts`, `GrantVerifyDelaySeconds` | After **one** grant, re-read up to N times (never granted twice). |
| `Exo.UseSubprocess` | Run every Exchange Online call in a child PowerShell 7 process (certificate only; automatic with a module older than `MinModuleVersion`). The log and the run settings say whether it is on. |
| `Exo.ChildStart` | How that child gets its script. `Auto` (default): through its standard input, so that there is no script file and no `-ExecutionPolicy Bypass` on its command line; but when the effective execution policy is `AllSigned` (any scope, read with `Get-ExecutionPolicy -List`), `Auto` starts the child directly from the temporary script file, because ExchangeOnlineManagement writes an unsigned temporary module (`%TEMP%\tmpEXO_*.psm1`) when it connects and that policy refuses it: the child started from the script file receives `-ExecutionPolicy Bypass` for itself only, which outranks an `AllSigned` set for the current user or the machine, and one warning says why, once per run. **Because that child no longer obeys the policy, the tool judges the module itself first (in every run, under any policy: see the paragraph on the checked modules in the prerequisites)**: it looks for the highest installed ExchangeOnlineManagement at `Exo.MinModuleVersion` or later and checks the signature of every script and data file of its folder (`.psd1`, `.psm1`, `.ps1`, `.ps1xml`) and of every `.dll` that PowerShell 7 loads (the folders `ref`, reference assemblies, and `netFramework`, the copies for Windows PowerShell, are not loaded). Each must be validly signed with a certificate chain that ends at a Microsoft root certificate (read by thumbprint, never by display text, so it works in any Windows language); the one exception is `Newtonsoft.Json.dll` signed by the .NET Foundation. The child then imports the module by its full path, with `-MinimumVersion`, and refuses to go on if the module it loaded is not that one. A module that is missing or not validly signed stops the run before any child starts, with an error and Next steps (install it again from the PowerShell Gallery); the check takes a few seconds and is kept for the run. A child started from its standard input that is refused by the policy at its sign-in (the error is recognised by its type, `PSSecurityException`, its category `SecurityError` or its error identifier, `UnauthorizedAccess` (or `FormatXmlUpdateException` and `TypesXmlUpdateException`, how PowerShell reports a Microsoft module whose format or type file the policy refuses when its publisher is not trusted), never by the words of its message, so it works in any Windows language) is started once more from the script file, with one warning; so is a child that never ran its script (no start marker: Constrained Language mode). A child that ran and failed for another reason, for example at the sign-in or while loading the module, is reported once, with no second start. The folder of the script file has a fresh random name, is created in one step with the private ACL and is refused when it already exists or is not owned by the account of the run. `Stdin`: standard input only, no second start (it cannot work under `AllSigned`: the error says so and says to use `Auto` or `File`). `File`: the temporary script file only. Any letter case. **When `AllSigned` comes from a Group Policy** (`MachinePolicy` or `UserPolicy`), a process parameter cannot override it: no value of `Exo.ChildStart` and no in-process connection can work on that computer, and the run stops with an error and Next steps that say to ask the administrator of the policy for an exception (`RemoteSigned` or less) for this computer, or to run the Exchange Online part on a computer where `AllSigned` is not enforced by Group Policy. The log says in one DETAIL line how the child started (*Exchange Online child process started from its standard input* or *from a temporary script file*), and again only when the way changes. The second start never happens after the child has signed in to Exchange Online, so no write is ever repeated. Used only with `Exo.UseSubprocess`. Without `Exo.UseSubprocess` (Exchange Online in the process of the tool) nothing can start from a script file: under `AllSigned` the same refusal stops the run with an error that says to set `Exo.UseSubprocess` to `$true` (certificate sign-in) or, under a Group Policy, to ask for the exception. |
| `Polling.IntervalMinutes`, `TimeoutMinutes` | How often (default 1 minute) and how long (default 60) the cloud part waits (15 to 60 minutes is common after a sync). |

### Retention

| Setting | Meaning |
|---|---|
| `Retention.Enabled` | `$true` (default): the retention tag is written at Convert and restored at Recover. |
| `Retention.PolicyName`, `PolicyGuid` | The Purview retention policy used by `-Action Check -Expect Retained` and by the retention check before a Recover (default name `PRA-Converted-Retention`; the policy is created outside the tool). `PolicyGuid` is used directly when set. |
| `Retention.UseComplianceSession` | `$true`: find the GUID from `PolicyName` through an interactive `Connect-IPPSSession`. |
| `Retention.ProofMaxAgeHours` | `24` (default), 1 to 720: how old a retention proof from the cloud server may be to stand in for the check on the AD server (see *Two servers* below). |
| `Retention.CheckBeforeRecover` | `$true` (default): before it removes the cloud mailboxes, a Recover reads each mailbox that carries the retention tag and checks that the retention policy holds it (see below). `$false`: no check, in every run; each Recover says so once, in a warning, and never claims that the check passed. |
| `Retention.RequireLiveCheck` | `$false` (default): the retention proof of the cloud server can stand in for the live answer of Exchange Online (see *Two servers* below). `$true`: a Recover never reads a proof; it goes on only when Exchange Online answers in the run itself (certificate sign-in, phase `Both`, or a person who signs in at a console without `-Force`). Otherwise the Apply stops before any change and says how to give the run a way to sign in. The console has a checkbox for one run (*Live retention check*). `-IgnoreProof` has no effect while it is on. |
| `Retention.Tag.Enabled`, `Attribute`, `Value` | The AD attribute (`extensionAttribute1` to `15`) and the value (`Converted`) written at Convert. |

`Retention.Tag` writes `Converted` in `extensionAttribute1` (by default) at Convert. In Exchange Online it becomes `CustomAttribute1`: an **adaptive scope** of a Purview retention policy can use it, so that the cloud mailbox is kept (inactive mailbox) when Recover deprovisions it. The policy itself is created outside the tool; `-Action Check -Expect Retained` checks the holds (`PolicyGuid`).

**The retention check before a Recover** (`Retention.CheckBeforeRecover`, on by default). A Recover removes the cloud mailboxes, so before the confirmation, in the Preview and in the Apply (phase `Both` or `AD`), it reads in Exchange Online each mailbox whose record carries the retention tag and checks that the policy of `Retention.PolicyGuid` holds it. From 20 objects, the **active** mailboxes that carry the tag are read **in bulk**: one server-side search for about 50 objects (`(CustomAttribute<N> -eq '<value>') -and ((UserPrincipalName -eq '<upn>') -or ...)`, so 100 searches for 5,000 objects instead of 5,000 reads), and each object is matched in memory by the Entra ID account confirmed for it, else by its UPN, when exactly one tagged active mailbox answers. Every other object (no tagged active mailbox, several, an inactive mailbox, an ambiguity) is read on its own, and the rules of that read decide: the two ways always give the same answer. No bulk read is made once a failure has stopped the reads. Microsoft Entra ID accounts are still confirmed one by one, and kept for the cloud part of a run in phase `Both`. The check has **its own retry budget** (`Cloud.RetryBudgetObjectSeconds`, `Cloud.RetryBudgetRunMinutes`): what it spends is not taken from the cloud part that follows. A mailbox with no cloud mailbox has nothing to retain: the run does not stop for it, but it says so with a **warning for each such object** (the first ten, all in the log) and one warning with their count, because a mailbox is expected after a Convert whose cloud part completed (the warning is only logged for an object whose cloud part is recorded as not completed). A mailbox kept on purpose (`SharedMailbox.KeepCloudSharedOnRecover`) is not read.

| Answer | Preview | Apply |
|---|---|---|
| Every mailbox is held | one line says so | goes on |
| A mailbox is **not held** (not in the policy, excluded, delete-only, an adaptive scope that has not caught up), or **cannot be checked** (`Retention.PolicyGuid` empty, Microsoft 365 not reachable from this server, the cloud modules missing) | warnings name the first ten mailboxes (all are in the log) and say that the Apply will be refused | **stops before any change**, exit code 1: the reason, then the commands to go on (the read-only `Check -Expect Retained` for each mailbox, the Preview again, the same Apply with `-AcceptRetentionRisk`, and the GUID lookup when `PolicyGuid` is empty) |
| `-AcceptRetentionRisk` is given | the Preview tells what it would accept | goes on; a **warning** names what is accepted (console, log, summary, report), and the run lists it among the run settings changed |

A Recover that **changes nothing in Active Directory** is not held by the check: when every object of the batch is already in the state of the backup (a batch that is already rolled back, and its Preview), the run removes no mailbox from Exchange Online, so it says in one line that there is no retention to check and goes on, without `-AcceptRetentionRisk`. As soon as **one** object still has to change, every object is checked as described above: a rollback that is only partly done is never released.

`-AcceptRetentionRisk` applies to **one run** and is never remembered; in the console it is a checkbox of the Recover page that stays ticked for Previews and is cleared once an Apply has run. It is accepted for the AD part of a Recover only; anywhere else the run says that it is ignored. The Next steps never carry it into a command to run again: it appears only in the line that says "to go on anyway". `Retention.CheckBeforeRecover = $false` turns the check off for every run: each Recover then prints one warning (`The retention check before a Recover is turned off`) and the settings of the report show it.

**Two servers: the retention proof.** The AD server often cannot reach Microsoft 365, so its Recover cannot read the retention. The cloud server reads it for it. The order is fixed: where the run can ask Exchange Online (phase `Both`, a certificate sign-in, or phase `AD` at an interactive console without `-Force`), **Exchange Online decides and the proof is not read**. Only when Exchange Online cannot be reached or asked on the AD part (a sign-in that fails for any reason: a refused or cancelled prompt, an error of the identity provider, a missing or invalid `Cloud.TenantId`, a missing certificate, a session that is already open; no answer; throttling or retry time used up; the cloud modules missing; the policy not named; or a run that cannot be interactive: `-Force`, a non-interactive host, the console) does the proof stand in, and only when **every** object that is not covered is unverified for that one reason. An answer about one object (a mailbox that is not held, another account, a mailbox that is not unique, an ambiguity between inactive mailboxes) blocks, and the proof is not read. Every object that carries the retention tag is checked, also one whose Exchange Online part of the Convert is not recorded as complete: the licence group that the Convert adds gives it a mailbox as soon as Entra Connect has synchronised, with or without that part, and the Recover removes the licence again; the run says so in one Info line, and an object that has no mailbox in Exchange Online passes as "no mailbox, nothing to retain". The warnings name the mailboxes concerned (the first ten, then how many more; the whole list is in the log). When a proof was read, the counts follow its verdicts: held, not held, unverified, not checked and not in the proof are counted apart. A **scheduled run** has no person to sign in: start it with `-NonInteractive` or `-Force` (or give it a certificate sign-in), so that it goes to the proof or to Exchange Online without a prompt. A run that cannot be interactive never starts an interactive sign-in: it goes straight to the proof. A mailbox that Exchange Online says is not held is never overruled by a proof.

1. On the cloud server (it needs the batch folder, as for any Check): `.\Invoke-PraRemoteMailbox.ps1 -Action Check -Batch <convert or recover batch> -Expect Retained`. The Check is read only, and it also writes the **retention proof** in `Backups\Outbox` of the backup folder (also when it was started from a transfer package with `-Batch <zip>`, which it reads in a temporary preview folder: the run prints the real path of the proof). Each failing line names its object, an object that has no mailbox in Exchange Online passes (it is shown as `no mailbox ... nothing to retain` and is not counted as an error), and the Next steps of a Check that finds mailboxes not held are about the retention policy (the command that reads it, then the Check again), not about the Entra Connect sync: `RetentionProof-<batch id>-<time>.json` and its `.sha256` file. The file holds the batch ID, the hash of the Convert batch file, the Environment, the time (UTC), the GUID of the policy that was checked and, for each object (ObjectGuid and UPN), its `Verdict` and the booleans `Covered` and `NoMailbox`, which always agree with it. `Covered` and `NoMailbox` (a mailbox that does not exist in Exchange Online has nothing to retain) are the two passing verdicts. `NotCovered` says that the policy does not hold the mailbox. `Unverified` says that this mailbox itself could not be checked (not unique, ambiguous between inactive mailboxes, an Entra ID account that is not the synchronised one, policy unknown, any error on that mailbox, a read that got no answer while the Check went on with the next mailbox). An inactive mailbox that belongs to an earlier account is not this object's mailbox: the object has no mailbox to retain, so its verdict is `NoMailbox`, not `Unverified`. `NotChecked` says that the Check stopped before it (retry time used up, Microsoft Graph refused, no network, throttling). `NotCovered`, `Unverified` and `NotChecked` all block. A proof without `Verdict` is not accepted: run the Check again.
2. Copy the two files, together, to `Backups\Inbox` of the AD server (the folder where it already looks for transfer packages).
3. On the AD server, when Exchange Online cannot be asked (see above), the Recover (`-Phase AD`) accepts the proof when all of these hold: its checksum matches its `.sha256` file; the file is at most 64 MB and is read once (the hash and the content are the same bytes); every entry has an `ObjectGuid` that is a GUID (or none) and a `Covered` and a `NoMailbox` that are `true` or `false`, and no object or UPN is listed twice; its batch ID is the one of the Convert batch being rolled back and its `SourceBackupHash` is the hash of that batch file; its Environment is the one of the configuration; its policy is `Retention.PolicyGuid` when the configuration sets one (a `Retention.PolicyGuid` that is not a GUID refuses every proof, and the Next steps say to correct it); when this server has no `Retention.PolicyGuid`, the proof is accepted and the policy GUID that the proof names is printed in the OK line and in the report, so that you can compare it with the policy you expect (the Next steps give `Connect-IPPSSession; Get-RetentionCompliancePolicy | Format-Table Name,Guid` when `Retention.PolicyName` is empty too); it is not older than `Retention.ProofMaxAgeHours` (default 24, from 1 to 720, the setting of **the server that reads the proof**) and not dated in the future (more than 5 minutes ahead: the clocks of the two servers differ; compare them with `Get-Date` on both, or `w32tm /stripchart /computer:<other server> /samples:3 /dataonly`); and it says `Covered` (or `NoMailbox`) for **every** object of the Recover. An object is found by its **ObjectGuid**; its UPN is used only for a proof entry that has no ObjectGuid, so the same UPN with another ObjectGuid is **not** covered. Letter case does not matter for the Environment or the UPNs. **The newest proof decides.** The newest proof of the batch is chosen by the time in its file name (ties by name); the copies of one proof (the same SHA-256, in `Inbox` and in the batch folder) count once; a proof whose name time differs from the time inside it, or whose name carries a time that does not exist (a renamed file), is refused (and still counts as the newest, so it blocks). The same name in two folders with different content is settled the same way every time: the copy that is valid and named after its content first, then the full path; the reason always gives the full path, and the Next steps say which damaged copy to delete. If the newest proof cannot be used (still being copied, damaged, without its `.sha256` file, dated in the future, too old, of another batch, Environment, batch file or policy), nothing is accepted and the Next steps say what to do (copy both files again and delete the damaged copy, compare the clocks, run the Check again, or, for another policy, put the same `Retention.PolicyGuid` on the two servers and run the full Check again, with the command that reads the GUID): an older proof never stands in for it. An incomplete newest proof is never completed by an older one: if it does not say `Covered` or `NoMailbox` for every object of the Recover, the run blocks, names the objects and the proof, and the step is to run the full Check again on the cloud server. The run then says `Retention: accepted from the retention proof …`, asks nothing more of Exchange Online, and **records the accepted proof** (file, SHA-256, creation time, policy GUID and number of objects) in the log, in the settings of the phase data and in the report (`Retention proof accepted`). An object that the proof says has no mailbox gets the same warning as a live answer. In any other case the Recover blocks as above, says why no proof was accepted, and the Next steps give the Check to run on the cloud server (the command is written for that server, without `-ConfigPath`), the folder where to bring the proof back, the Preview to run again and, last, the line that goes on anyway with `-AcceptRetentionRisk`. A Next step never tells you to bring a proof that the run would ignore: when Exchange Online answered, the steps are about the policy only.

**What the Recover says about its decision.** When Exchange Online answers, the run says so (*Retention route: Exchange Online answered live*). When a proof stands in, the run names the proof it used, its **fingerprint** (the first 20 characters of its SHA-256, in five groups of four, the same that the Check printed when it wrote the proof), its age, how many objects it covers and how many this Recover needs, and the route. It also warns, in the console, the log and the report, when the proof was used **because this configuration has no certificate sign-in** (`Cloud.AppId`), **because `-Force` was given** (a console run without `-Force` signs in and gets a live answer), or **while `Retention.PolicyGuid` is empty** (a proof that names any policy is then accepted: put the GUID in the configuration of both servers). When the newest proof blocks the Recover, the Next steps name that file, its folder and how to see who can write there (`icacls "<folder>"`), say to delete it with its `.sha256` file if it is not one of yours, and offer `-IgnoreProof '<file name>'` to leave it where it is and skip only that proof for one run, without `-AcceptRetentionRisk`. `Retention.RequireLiveCheck` turns the proof route off altogether. The skipped proof, the switch and every setting that relaxes a check are listed among the run settings changed. `-IgnoreProof` skips only a proof that the run **refuses** (damaged, of another batch, too old, ...); the next proof then decides, and the run prints which one. A proof the run can use is never skipped, so that an older proof never stands in for a usable newer one.

**The `.sha256` file is an integrity check, not a proof of origin.** Anyone who can write both files into `Backups\Inbox` (or `Outbox`) can make a proof that this server accepts. The control is the access to those folders: give write access to them only to the operators of the tool (the tool creates its private folders with that ACL; keep it, as for the `PhaseData-*` files). The proof does not replace the live check where Exchange Online can be asked: with phase `Both`, with a certificate sign-in, or at an interactive console, Exchange Online decides. The console shows, on the Recover task (AD part), for the objects that the Recover would check, whether a proof is found for the selected batch and how old it is, and whether this server needs it (it cannot sign in without a person) or reads it only when Exchange Online cannot be reached (certificate sign-in); the checkbox stays the override. The console's own Check tile checks one mailbox and writes no proof: use the command above.

### Files

| Setting | Meaning |
|---|---|
| `Storage.BackupFolder` | Backups (one private folder per batch). Durable, protected, copied outside the server. |
| `Storage.ForbiddenBackupRoots` | Volumes where a backup is refused (temporary disks). |
| `Storage.Protect`, `Storage.CertificateThumbprint`, `Storage.KeyFile` | Optional encryption of the backups, proofs, phase data and transfer packages (off by default). See *Protection of the files at rest*. |
| `Cleanup.OlderThanDays` | Age, in days (1 to 3650, default 90), from which a finished batch, a log, a transcript, a report or a generated configuration is listed by `-Action Cleanup` ([chapter 10](#cleaning-up)). |
| `Logging.Folder`, `Report.Folder`, `Report.Enabled` | One log + one transcript per run; CSV + HTML report per run. Inside the package only `.\logs` and `.\reports` are accepted; use an external path for another location. |
| `Execution.Phase` | Default of `-Phase`: `Both` on one server; `AD` or `Cloud` on the servers of a two-server setup. |

### Protection of the files at rest (optional)

The backups hold the attributes of directory objects, the proofs and the phase data name them, and a transfer package holds all of it. With `Storage.Protect` on, the tool writes these files as an **AES-256-GCM envelope**, so that a copy of the backup folder, a backup tape or a package left on a share does not give the data away. It is **off by default**: nothing changes until you turn it on, and the tool does not warn about it when it is off.

| Setting | Meaning |
|---|---|
| `Storage.Protect` | `Off` (default), `Certificate` or `Passphrase`, in any letter case. |
| `Storage.CertificateThumbprint` | With `Certificate`: the thumbprint of a certificate with an **RSA key of 2048 bits or more** and its **private key**, in `CurrentUser\My` or `LocalMachine\My` of the account that runs the tool (the tool reads back what it writes, so it needs the private key). Spaces and the invisible marks of a copy from the certificate window are accepted. Each file gets its own random 256-bit key, wrapped with the public key (RSA-OAEP, SHA-256). |
| `Storage.KeyFile` | With `Passphrase`, for unattended runs: a key file made with `.\Invoke-PraRemoteMailbox.ps1 -NewAuthKeyFile <file>` (32 random bytes, readable by the account, SYSTEM and Administrators only). Empty: the passphrase is typed at a console, twice when files are written (or given as `-ProtectPassphrase`, a `SecureString`), and a key is derived from it with PBKDF2-SHA-256 (600 000 iterations, a random salt kept in the file). |

**What is protected.** The backup of a Convert or a Recover (the typed JSON and the raw capture), the AD proof (`State-<id>.json`), the Finalize manifest, the phase data of the global report (`PhaseData-*.json` and `PhaseEvents-*.jsonl`) and the **transfer package** (the whole `.zip`; the files inside keep the protection they already had). **What is not**: the journals (they are written line by line), the logs, the reports, the retention proofs, the `.sha256` and `.auth` files and the markers. The log and the report name objects too: keep their folders protected ([Protection of the folders](#protection-of-the-folders-optional)).

**Reading.** Every reader accepts clear and protected files, side by side, so that nothing already on disk has to be converted: a clear backup of an older version loads as before. A protected file is read with the certificate named in its header (the tool looks for it by its thumbprint in the two stores, whatever `Storage.Protect` says), or with `Storage.KeyFile`, or with the passphrase. A protected file met without its key stops the run with a message that names the file and the key it needs. A file that was changed, cut or damaged is refused (the authentication tag of each 1 MiB chunk, the header and the end of the file are checked), and the message names it.

**Checksums.** The `.sha256` files, the manifest of a package and the receipts hash the file **as it is stored**, that is the protected bytes: a copy is checked, and a changed byte is found, without any key. The comparison of a Finalize with the originals kept on the AD server (`Transfer.RequireLocalOriginal`) compares the stored bytes first and, when they differ, the SHA-256 of the **clear content** of both files (two protected copies of one content do not have the same bytes). A file that this run cannot decrypt is reported as **not comparable**, never as different; with `Transfer.RequireLocalOriginal` that is a refusal that says which key to give.

> **Losing the certificate (its private key), the key file or the passphrase means losing the backups, the proofs and the packages it protects.** Nothing can open them, the tool included, and a rollback needs its backup. Export the certificate with its private key to a PFX file with a strong password (or copy the key file) and keep it in a safe place **away from the backups**, and test a restore before you rely on it. Do not keep the key next to the files it protects.

With the protection on, the Preview and the Check say which mode the run uses (the line *Protection of the files at rest is on*, and the row of **What this run will use**). An Apply stops before it writes anything when the key cannot be used (certificate missing, without an RSA key or without its private key; key file unreadable; no passphrase); a Preview says that it would. The window reads protected batches with a certificate or a key file; it has no keyboard for a typed passphrase, so use one of the two for the window and for scheduled runs.

**Limits.** A protected file is built in memory: a file above 1.5 GB is refused with a message (the largest raw capture and the largest package are far below, for thousands of objects). The nonce of each chunk is the nonce of the file combined with its number. The protection is for the data at rest: while the tool runs, the clear data is in its memory (a file is decrypted in memory to be read, and its buffers are cleared after use, but a memory dump, the page file or a hibernation file of the server can still hold them). An administrator of the server who can read the key can read the files.

**What the envelope proves.** It gives **confidentiality** (nobody without the key reads the file) and **integrity** (a changed, cut or reordered file is refused). It does **not** prove who wrote the file. With a certificate, anyone who holds the public certificate, which is not secret, can produce a valid envelope; with a key file or a passphrase, anyone who holds the key can. To know that a package comes from the other server of the project, use the shared secret of the transfer files (`Transfer.Authenticate`, the `.auth` file) and the fingerprint of the package, as for a clear package.

**Before the first protected file.** With the protection on, the run proves the key before it writes anything: with a certificate it wraps a random value with the public key and opens it with the private key; with a key file or a passphrase it derives the keys. It warns when the private key of the certificate **cannot be exported** (the files can then be read only on a computer that holds that key, so losing this server loses them unless the key exists elsewhere; the warning gives the commands to create an exportable certificate and to keep a copy). When two servers exchange packages, the other server needs the **same key** (the same certificate with its private key, the same key file, or the same passphrase): the Preview and the Check say so. A certificate that exists twice (in `CurrentUser\My` and in `LocalMachine\My`) is used with the copy that has a private key the account can open.

### Records of a run (optional)

Every key below is optional: a configuration without them behaves as before, and every one of them is off, or harmless, by default.

| Setting | Meaning |
|---|---|
| `Logging.WindowsEvents` | `Auto` (default): one event in the Windows *Application* log, source `PraRemoteMailbox`, when an Apply starts, when it ends or fails, and for each safety override of the run ([Windows events](#windows-events)). The source is registered once, when the tool runs as administrator. Without the source and without administrator rights the run says so in one warning and goes on without events. `Off`: no event and no warning. Any letter case. |
| `Logging.JournalChain` | `$true`: each new line of the batch journal also carries the SHA-256 of the line before it (`Prev`, `START` for the first line), so that a line that was edited, cut or removed shows when the journal is read. The chain detects accidental or casual edits only: anyone who can write to the journal can compute the whole chain again, and the removal of the last line is not seen, so protect the folder (see *Protection of the folders*) and compare the journal with the audit logs of Active Directory and Exchange Online. `$false` (default): no chain. A journal that already carries the chain keeps it whatever this setting says later, so that a run with the setting off, or turned off from the console, does not break it. A journal without a chain, such as every journal written by an older version, is read as before. A line cut by a crash or a power loss, after which the next line carries on the chain, is reported as a cut line (one warning), not as a broken chain. |
| `Logging.RequireJournalChain` | `$true`: a Recover (Preview and Apply) stops, before anything is written, when the chain of the batch journal is broken. `$false` (default): one warning names the lines. A journal without a chain never stops a Recover, and neither does a line cut by a crash alone. |
| `Logging.TimestampOffset` | `$true`: each line of the text log carries the UTC offset of its local time, for example `2026-01-31 14:05:09.123+01:00 [INFO  ] ...`. `$false` (default): the line format is unchanged. |

**The journal.** Each line of `Journal-<batch>.jsonl` names the account that wrote it (`Account`, the SID, never the name), the computer (`Computer`), the process (`ProcessId`) and the run (`RunId`), besides the time, the object, the operation and the status. Older lines have no such fields.

### Protection of the folders (optional)

At every start the tool **reads** (and never changes) who can write to the package folder, its `module` and `config` folders, the entry script, the configuration file and the CSV lists the run reads, the backup folder with `Inbox`, `Outbox` and `Finalize-*`, the log and report folders, the folders of the PowerShell modules the run uses and the PowerShell folder, and who can read the backup, log and report folders. Only the Allow entries that carry a write right are looked at (the access mask, not the name of a right); SYSTEM, Administrators, TrustedInstaller, Creator Owner, the account that runs the tool, Domain Admins and Enterprise Admins are trusted, and so is every SID of `Security.AcceptedWriterSids`. Anything else is **one warning**, with the accounts named by SID (a name is shown next to it for reading only) and the `icacls` command that removes the rights, written with `*SID` so that it works on any language of Windows. The owner of a folder can always change its permissions, so an owner outside the trusted set is reported too, unless an OWNER RIGHTS entry limits what the owner has. A Deny entry takes rights off an Allow entry of the same SID only when it comes first in the list, as Windows evaluates them. On a client edition of Windows, a folder made by another administrator can carry an explicit entry for that administrator (derived from CREATOR OWNER): if you trust that account, put its SID in `Security.AcceptedWriterSids`. The base configuration file given by `-BaseConfigPath` is checked wherever it is, and so are the 50 newest `Finalize-*` folders. A folder on a network share is reported as not assessed: check its share permissions yourself. The warning never changes the exit code and never stops a Preview or an Apply.

| Setting | Meaning |
|---|---|
| `Security.RequireProtectedFolders` | `$true`: an **Apply** (never a Preview, never a Check) stops before it writes anything when the package, configuration, list, backup, log or report folders are exposed, with the finding and the command that fixes it; a Preview still runs and says that the Apply would stop. The folders of PowerShell and of the modules stay warnings. `$false` (default): warning only. The console has a checkbox for one run (*Protected folders*). |
| `Security.AcceptedWriterSids` | List of SIDs (`S-1-5-32-549`, not names) that you accept; they are not reported. Empty by default. |
| `Security.AcceptedModuleFileHashes` | List of SHA-256 values (64 hexadecimal characters, any letter case) of the loader of the Microsoft Graph modules (the one file that Microsoft publishes unsigned) when the tool does not pin it yet (see *The modules are checked before they are imported*). Empty by default. |

An Apply creates `Backups\Inbox` with the same private rights as the other generated folders when it does not exist. A folder you made yourself is never changed: the check above reports it.

### Files that travel between the two servers (optional checks)

A transfer package, a retention proof and the batches they carry are files that cross a channel that the tool does not control. The tool always **warns** about what it can see (see *The transfer package* in [chapter 10](#10-files-batches-proofs-and-packages)); each setting below turns one of those warnings into a **refusal, before anything is written**. All of them are **off by default**, and a configuration without the `Transfer` section behaves as before. A package, a backup or a proof written by an older version carries none of the new information and is always accepted.

| Setting | Meaning |
|---|---|
| `Transfer.RequireLocalOriginal` | `$true`: a Finalize stops before it restores anything when a file that the AD server wrote itself and that the Finalize loads differs from the original kept in the `Backups\Batch-*` folders of this server, **or has no original here** (another server, an older version, a rebuilt `Backups` folder: that is what the key means). Off by default: both cases are warnings. The comparison is by content and is the same for a package, an extracted folder, a folder copied by hand and the console (see [chapter 10](#10-files-batches-proofs-and-packages)). The console has a checkbox for one run. |
| `Transfer.RequireConfigMatch` | `$true`: a Recover or a Finalize stops before it writes anything when the licence group or the retention tag that the batch names is not the one of this configuration, or when a Finalize without `DomainController` would connect, with your rights, to a domain controller that only the batch names and that the domain of this machine does not list (checked before the connection). The console has a checkbox. |
| `Transfer.RequireSameDomain` | `$true`: a package, a backup or a retention proof that records another tenant (`Cloud.TenantId`) or another domain than this run knows is refused. Files of older versions record neither and are accepted. The console has a checkbox. |
| `Transfer.Authenticate` | `$true`: the shared secret is on (see below). |
| `Transfer.RequireAuthentication` | `$true`: like `Authenticate`, and a package or a retention proof without a valid `.auth` file is refused. |
| `Transfer.KeyFile` | Path of the key file of the shared secret; empty (default) = the passphrase is typed (at a console only: never in a run with `-Force`, in a scheduled run or in the window, which has no keyboard for the engine). **With the console, use `Transfer.KeyFile`.** A relative path is relative to the tool folder. The console has a checkbox for `Transfer.RequireAuthentication`. |

**The shared secret (optional).** With `Transfer.Authenticate` on, each package and each retention proof is written with a `<file>.auth` file next to it: an HMAC-SHA-256 of what the file is (its kind, the `Environment`, the batch, its creation time and its SHA-256) under a key that only a holder of the secret can compute. The file that reads it checks the tag: valid is said in one line; **missing, unreadable or wrong is a warning**, and a refusal only with `Transfer.RequireAuthentication`. The key is either a **key file** (`Transfer.KeyFile`: 32 random bytes as base64 text, created with `.\Invoke-PraRemoteMailbox.ps1 -NewAuthKeyFile <file>` (no `-Action` is needed); the file is readable by the account that runs the tool, SYSTEM and Administrators only) or a **passphrase typed** on each server (asked once per run, twice when a file is written; or `-AuthPassphrase` as a `SecureString`). The passphrase and the key are never stored, never written to a log, a report, a file or a command line in clear; only a derivation is used (PBKDF2-HMAC-SHA-256, 600,000 iterations and a random salt per file, both written in the `.auth` file so that the count can be raised later). Copy the `.auth` file with the package or the proof (the Next steps then name three files).

> **What it proves, and what it does not.** **Both servers hold the same secret**, so a valid `.auth` file proves that **a holder of the key made the file**, not **which server** did. It does not replace the comparison with the originals (`Transfer.RequireLocalOriginal`) or the fingerprint check (`-ExpectedFingerprint`). It protects against a file that someone changed or made without the key. Whoever holds the key file or knows the passphrase can make files that pass: guard them like a password, and change them when an administrator leaves. A lost key does not lose a batch: turn `Transfer.RequireAuthentication` off in the configuration file and the files are accepted with a warning.

### The console

| Setting | Meaning |
|---|---|
| `Console.NetworkProbes` | `Auto` (default): the Setup page sends HTTPS requests to the Microsoft sign-in and Exchange Online addresses and, when `EntraConnect.Server` is set, a remote command to that server, to light the *Microsoft 365 reachable* and *Entra Connect sync* lights. `Off`: none of these requests is sent (use it on an Active Directory server that must stay isolated); the lights say that nothing was tested, and a run checks again before it changes anything. `Auto` and `Off` are accepted in any letter case. |
<!-- icon: key -->
## 7. Unattended execution

> **In short:** For a run with nobody present, the tool signs in with an application and a certificate, from a scheduled task.

For a run without a person at the keyboard (scheduled task, orchestrator):

0. Start PowerShell 7, never `powershell.exe`: the action of the scheduled task is `"C:\Program Files\PowerShell\7\pwsh.exe" -NoProfile -NonInteractive -File "D:\PRA\PraRemoteMailbox\Invoke-PraRemoteMailbox.ps1" -Action Convert -Mode Apply -Force` (adapt the path of `pwsh.exe`).

1. Certificate sign-in: create the application once ([annex C](#annex-c--certificate-sign-in-application)) and set `Cloud.AppId` + `Cloud.CertificateThumbprint`. The certificate must be in the **CurrentUser\My** store of the account that runs the tool.
2. Run with `-Mode Apply -Force` under a domain account that has the AD rights of [chapter 4](#4-prerequisites). `-Confirm:$false` is accepted as an equivalent for the single confirmation (an explicit `-Confirm`, with either value, skips it); use it only after a reviewed Preview.
3. Read the exit code: **0** done, **1** failed, **2** done but a next step is required (Pending objects). With `-PassThru`, the tool also returns the result object: `Status`, `ExitCode`, `BatchId`, `NextSteps`, the counters and the paths of the log and the reports (without `-PassThru`, nothing is written to the pipeline).
4. Do not run the task as SYSTEM with a certificate sign-in: the run warns about it when the configuration has `Cloud.AppId` and `Cloud.CertificateThumbprint` and the run signs in with that certificate: it has an Exchange Online part, or it is a Recover in the AD phase whose retention check (`Retention.CheckBeforeRecover`) asks Exchange Online (any other AD-only run, or a run without a certificate sign-in, says nothing about SYSTEM), because the certificate sign-in reads the `CurrentUser\My` store of the account that runs the tool (the store of SYSTEM is not the one of an administrator) and the token cache is not the one of your sessions. Use a dedicated account with the least rights, and check it first with a Preview started as that account.

```powershell
$r = & 'D:\PRA\PraRemoteMailbox\Invoke-PraRemoteMailbox.ps1' -Action Convert -Mode Apply -Force -PassThru
if ($r.ExitCode -eq 1) { throw "PRA Convert failed: $($r.Issues[0].Message)" }
$r.BatchId      # keep it: Recover -Batch <id>
```

# Part III · Use

<!-- icon: play -->
## 8. Everyday use

> **In short:** Use the console window, or copy a recipe. The routine never changes: preview, read, apply, keep the batch ID.

Everything else comes from the configuration file; the command line only says **what** to do this time.

| Parameter | Values | Use |
|---|---|---|
| `-Action` | `Convert`, `Recover`, `Finalize`, `Check` | required for command-line operations; mutually exclusive with `-Gui`. The value is **case-insensitive** for `-Action`, `-Mode`, `-Phase`, `-Scope` and `-Expect` (`convert`, `CLOUD`, `apply`): the script rewrites them to their official spelling before anything else, and the strict comparisons of the proofs and batches stay case-sensitive |
| `-Mode` | `Preview` (default), `Apply` | `Apply` writes, after one confirmation |
| `-Phase` | `Both`, `AD`, `Cloud` | Convert / Recover on two servers; default `Execution.Phase` |
| `-Batch` | batch ID (8 characters), path of the batch JSON, or **a transfer package `.zip`** (path, or the name of a file in `Backups\Inbox`, `Backups\Outbox` or the current folder) | Recover, `-Phase Cloud`, Finalize; optional for Check. Also accepted by `Convert -Phase AD` to finish a batch left without its synchronisation or package (no AD write, see [Exit codes](#exit-codes)). A package is verified, then extracted ([chapter 10](#10-files-batches-proofs-and-packages)) |
| `-Identity` | UPN, sAMAccountName, DN or GUID | one object only |
| `-SearchBase` | OU distinguished name | Convert AD/Both only; run-specific OU + child OUs, without changing configuration |
| `-CsvPath` | path of an Identity CSV | Convert AD/Both only; run-specific comma/semicolon list, without changing configuration |
| `-Group` | name (sAMAccountName or CN) or distinguished name of an AD group | Convert AD/Both only; run-specific: the members of the group, nested groups included, without changing configuration. Computers, contacts and users without an on-premises mailbox are listed as skipped, with the reason. Not with `-Identity`, `-SearchBase` or `-CsvPath`. A name that matches no group, or two groups, is refused |
| `-Scope` | `All` (default), `UsersOnly`, `SharedOnly` | filters the scope or the batch; **ignored by Convert with `-Identity`** |
| `-MaxObjects` | number (0 = no limit) | Convert: first N objects |
| `-Expect` | `Provisioned` (default), `Deprovisioned`, `Retained` | Check only |
| `-ConfigPath` | path | another configuration file (another environment) |
| `-BaseConfigPath` | path | set by the console when run settings were changed: `-ConfigPath` is then the effective copy and this is the file it was made from. The log, the result and the report list the settings that differ. Not needed on the command line |
| `-Force` | switch | Apply without the confirmation (unattended). An explicit `-Confirm` (with either value) also skips the single confirmation: `-Confirm:$false` behaves like `-Force`, a plain `-Confirm` replaces it with a PowerShell prompt for every write. Never skips a safety check. |
| `-Once` | switch | cloud checks: one pass, no wait |
| `-IgnoreProof` | file name or full path | Recover, AD part only: skips **one** retention proof, the one this name designates, as if the file was not there (see *Two servers: the retention proof*). Any letter case. Recorded in the log, the summary, the report and the run settings. Narrower than `-AcceptRetentionRisk`, which drops the check for every mailbox |
| `-ExpectedFingerprint` | `ABCD-EF01-2345-6789-ABCD` | with `-Batch <package>.zip`: the fingerprint that the other server printed for the package (20 hexadecimal characters, 80 bits, or the whole SHA-256; any letter case; the dashes are optional). Another package is refused before anything is written. Without it the tool only shows the fingerprint |
| `-NewAuthKeyFile` | path | creates the key file of the shared secret (`Transfer.KeyFile`) at that path, readable only by this account, SYSTEM and Administrators, and ends; never overwrites; no `-Action` needed |
| `-AuthPassphrase` | `SecureString` | with the shared secret (`Transfer.Authenticate`) and no `Transfer.KeyFile`, for an unattended run: the passphrase, never typed in clear on the command line (`$secret = Read-Host -AsSecureString`). At a console the tool asks for it itself |
| `-PassThru` | switch | also returns the result object ([chapter 7](#7-unattended-execution)) |
| `-Gui` | switch | opens the window; may be combined with `-ConfigPath`, not with an operation |
| `-WhatIf` / `-Verbose` | switches | `-WhatIf` = Preview; `-Verbose` shows the debug lines of the log |

**The routine is always the same**: run the command **without** `-Mode Apply` (preview: nothing is written), read the plan, run the **same** command **with** `-Mode Apply`, answer `Y`, and **note the batch ID** printed at the end — it is the key of the roll-back. The recipes below are complete: copy them, change the names.

### The console (WPF window)

![The console: the Run page of a conversion, when it is done (synthetic data, no live operation)](images/console-run-finished-light.png)

```powershell
# Native Fluent controls; the business engine runs in a separate pwsh.exe process.
pwsh -STA -File .\Invoke-PraRemoteMailbox.ps1 -Gui -ConfigPath .\config\PraRemoteMailbox.config.psd1
```

The console is a guided path of five pages, made for an operator under pressure: **Setup, Task, Verify, Run, Next steps**.
Opening it, reloading the configuration or picking a batch never connects to Active Directory or Microsoft 365; the engine does that, in its
own PowerShell 7.6 process, when you click **Preview** or **Run**. The language of the console is English.

| Page | What it shows | What it asks |
|---|---|---|
| **1. Setup** | the environment, what **this server can run** (AD, Cloud or both) and the prerequisite lights: RSAT ActiveDirectory, **Cloud modules** (one light for ExchangeOnlineManagement, 3.10.1 or later (`Exo.MinModuleVersion`), and Microsoft.Graph, `Authentication` and `Users` in one same version, 2.41.1 or later; green reads *Exchange Online 3.10.1, Microsoft Graph 2.41.1 (Authentication and Users)*; the red text says what is missing and gives the exact `Install-Module` commands), the Entra Connect synchronisation, and the sign-in (the certificate is looked up in `CurrentUser\My` (the store the sign-in reads; a thumbprint only in `LocalMachine\My` is red) with its expiry, or the Windows account broker). A fifth light, **Microsoft 365 reachable**, appears once the programs and the sign-in are in place: an HTTPS request (HEAD, port 443, through the default system proxy, 3 s) to `login.microsoftonline.com` and to `outlook.office365.com`, sent in the background (the window never waits; **Choose a task** stays grey for those few seconds). Any HTTP answer counts as reachable. The lights come from real detection (`Get-Module -ListAvailable`, the certificate stores, the network test); **Check again** runs it again | nothing when the lights are green: read three lines, click **Choose a task**. One compact line, *This run: PROD · dc02.contoso.com · All mailboxes · Certificate sign-in*, with **Change...** to open the run settings |
| **2. Task** | four tiles: **Move mailboxes to Exchange Online**, **Roll back a conversion**, **Complete a rollback** (only when a Finalize package exists) and **Check a mailbox**; then **On what?** | the object source of a new Convert (below), or the batch or transfer package to continue. The phase is inferred and explained: *What will happen on this server* |
| **3. Verify** | the plan in order, the settings used, then the result of the **Preview** in plain words (*12 mailboxes will be converted, 2 shared, 0 blocking*) and the grid of objects with what was found | **Preview** first; the confirmation word (any letter case) unlocks **Run** after an identical Preview. **Check** has no preview and no confirmation: it never writes |
| **4. Run** | the steps announced by the engine (the `plan` event) with a glyph per state, a counter, a bar per step and the elapsed time; **explicit waits** (Entra Connect synchronisation, grant verification, deprovisioning and mailbox polling: *attempt 4 / 13, next check in 7 s*); a status pill and an overall bar | nothing: while a wait runs, the detail pane says what is awaited, the attempt, the next check and how long it may take; click a step to read what it does, its objects, its warnings and errors in plain words and, collapsed, the technical message; click an object for its journey |
| **5. Next steps** | the transfer package to carry to the next server (below), the exact command, the result, the report and log, and the status of the batch (AD, Cloud, Finalize) | **Start a new task** |

![Setup: the prerequisite lights](images/console-setup-light.png)

![Setup: the run settings opened with Change](images/console-settings-light.png)

![Task: the four cards and the object source](images/console-task-light.png)

![Run: a wait of the Entra Connect synchronisation, with the attempt counter](images/console-run-waiting-light.png)

**Run settings** (page 1, *Change...*): Environment, domain controller, mailbox scope (`All`, users only, shared only), sign-in (certificate or
interactive Windows broker), tenant ID and organization. The cloud fields appear only when the chosen task needs the cloud. A value that differs from the
configuration file is marked **modified**, with **Reset**. **What you change applies to this run only and is never written to the file.** The window
writes an **effective configuration** (the file, plus your changes) in a private run folder (`logs\gui\run-<id>\effective.config.psd1`, same private ACL as
the other folders), the engine loads it with the same validation as any configuration (`Import-PraConfiguration`), and its SHA-256 is part of the Preview
guard: changing it, or the file it comes from, voids the Preview. The log and the result list the settings changed against the file
(`-BaseConfigPath`, see the table of this chapter). The **Environment** is a text field (suggestions: the environments seen in the batches of the backup folder).
When you pick a batch or a package, the Environment is **locked to the one of the batch**: a batch only continues in the environment where it started.

**The object source of a new Convert** is chosen on the Task page, never on Setup:

| Source | Selection |
|---|---|
| **Single identity (test)** (default) | one UPN, sAMAccountName, DN or GUID: the safest way to try a run |
| **Configured scope** | the `Scope` of the configuration file, shown read only |
| **OU** | its distinguished name, or **Pick an OU...** to browse the OUs of the configured DC (read in a separate PowerShell 7 process, when clicked); child OUs are included |
| **AD group** | the name (sAMAccountName or CN) or the distinguished name of a group; **Check** reads the group (read only) and shows its name and its number of members, nested groups included |
| **CSV** | a list with an `Identity` column (UPN, sAMAccountName, DN or GUID); comma and semicolon are supported |

The source is passed to the engine as `-Identity`, `-SearchBase`, `-Group` or `-CsvPath`; the configuration is **not rewritten**. Changing the source, the list or the CSV contents
voids the previous Preview. The list is revalidated and hashed before Run. AD still verifies the real object types and complete backups before writing.
**Users and shared mailboxes are supported:** use `All` (with `Scope.IncludeShared = $true`, the default), users only or shared only.

| Task | New or continue | Phase (inferred) | Needs |
|---|---|---|---|
| Move mailboxes | new batch | `Both` if this server can do AD and cloud and `Execution.Phase` is `Both`, otherwise `AD` | the object source |
| Move mailboxes | continue | `Cloud` | the Convert batch or package of the AD part |
| Roll back | new | like *new batch* | the original Convert batch |
| Roll back | continue | `Cloud` | the **Recover** batch or package (not the Convert one) |
| Complete a rollback | | AD only | the Finalize package |
| Check a mailbox | | `Cloud`, read only | one UPN |

**Continue a batch** lists the batches found in `Storage.BackupFolder` (of every environment) and the transfer packages waiting in
`<Storage.BackupFolder>\Inbox`, with their state. **Import package...** takes a `.zip` from anywhere: the console verifies it (all checks before any write, [chapter 10](#10-files-batches-proofs-and-packages)),
extracts it into `Storage.BackupFolder` and selects its batch. A package picked in the list is imported when you continue to the verification page.

A Convert batch whose proof is *partial* (it stopped at its first error: some objects were verified, the others were not converted) is labelled **Partial: k of n converted**, and *Continue a batch* offers it as *finish it here* (the synchronisation first, then the package, as the command line does): so is any batch whose journal has no Entra Connect entry that ended well when `EntraConnect.Sync` is on; the files of the global report (`PhaseData-...`, `PhaseEvents-...`) are not batches and are never listed. A Convert batch whose AD part is verified (it has its `State-<id>.json`) but whose Entra Connect sync did not end (the last `ADSync` line of its journal is `Failed`), or that has no package in `Backups\Outbox` on a server that cannot do the cloud part, is marked **finish it here** (orange). Selecting it makes the phase **AD** and runs `Convert -Phase AD -Batch <path>` ([Exit codes](#exit-codes)): the Entra Connect check, the synchronisation again, the package; Active Directory is not written and the cloud sign-in is not needed. The Next steps page of a run whose sync could not start puts the sync before the copy of the package. An engine refusal "already converted by batch ..." sent from the console names this path (Task, Continue a batch) instead of a command line.

**Sections of the list.** Each row says what the batch needs, with an icon in its status pill. Rows that **need attention** come first, in orange: *Partial: k of n converted*, *Cloud part pending: n objects not ready, run it again* (the last cloud run left objects not ready), *Cloud part stopped: run it again* (it failed or was cancelled) and the *finish it here* rows. The other batches that are still **to do** follow, in the accent colour (*AD part done, cloud part to do*, *AD rollback done, cloud part to do*, *Ready to finalize*). The **Finished** rows (green check) come last, are greyed and cannot be picked in *Continue a batch*, *Continue a rollback* or *Complete a rollback*: *Finished: cloud part done*, *Cloud part done: finalize on the AD server*, *Finalized: the directory is restored*. In *Roll back a conversion* a finished conversion is still a batch to roll back, and says *Finished · can be rolled back*. Above the list, **To do (n)**, **Finished (n)** and **All (n)** choose the section: the lists that continue a batch or finalize a rollback start on *To do*, the others on *All*, changing the mode puts the section back, and a section with nothing in it says why (for example *Nothing is left to do here: 3 finished and hidden*). The console reads this from the `PhaseData-*.json` files of the batch folder, which the cloud phase of a Convert (in the Convert batch folder), the cloud phase of a Recover (in the batch of the AD rollback) and the Finalize now leave there: the **last** cloud-side run of the batch decides (a later failed run reopens a finished batch), only the first 64 KB of each file are read, and the answer is kept while the file does not change. A batch with no such file (a batch of an earlier version, a folder copied by hand) is shown as still to do. A partial batch is never shown as finished, whatever its cloud part did. The letter case of the values in the file does not matter.

**Safety is unchanged.** Run is locked until a successful Preview of **exactly** the same request, files and configuration; the engine independently rereads the
directory, backs up and verifies the targets before every write. Type **CONVERT**, **RECOVER** or **FINALIZE** (any letter case, surrounding spaces
ignored). An errored, unfinished or empty preview does not unlock Run. The engine is never stopped by force and the window refuses to close while it runs.
**Expert mode** (collapsed at the bottom of Setup) holds what a normal run does not need: a manual phase, `MaxObjects`, `Expect`, `Once`, another
configuration file, and the equivalent command line.

**Pending is not failure and not completion** (exit code 2): do the next step the page tells you. The Next steps page of a failed run says what stopped, in plain words, and what to do.

#### Cloud sign-in from the window (WAM) and the child console

Each operation runs in its own PowerShell 7.6 **child process**, started by the window. The child is
the same engine as the command line; the window only reads its event file, its output and its exit code. Two
choices matter for the interactive Microsoft 365 sign-in (`Connect-ExchangeOnline`, `Connect-MgGraph`):

- **The Windows account broker (WAM) is on by default** (`Exo.DisableWAM = $false`, for Exchange Online and for Microsoft Graph). The broker needs a **parent window handle**. A child started with no
  console window (the former `CreateNoWindow`) has none, and the sign-in failed with an MSAL error and no
  window. Actions that can reach the cloud (Convert and Recover with phase `Both` or `Cloud`, and Check) are
  therefore started **with a new console window of their own** and **without** `-NonInteractive`. The window starts
  the child with `CreateProcess` and the `CREATE_NEW_CONSOLE` flag (bound in memory with the same Reflection.Emit
  technique as the physical-path check of `PRA.Common`: no compiler, no temporary DLL), while its three standard
  streams stay redirected to pipes. The child therefore does **not** share the console of the terminal that started
  the window: closing or hiding that terminal in the middle of an Apply cannot stop the engine, and the broker gets
  the window of the new console as its parent. The new console is titled *PRA Remote Mailbox - cloud sign-in*; it stays
  empty, because the engine's output goes to the window, not to that console, except for one line that says where an
  interactive sign-in is waiting.
- **The sign-in window may be hidden.** The Microsoft sign-in window can open behind other windows. The console window of the child shows one line that says so: look for the Microsoft window in the taskbar. If it never appears, use one of three ways out: set `Exo.DisableWAM = $true` (Exchange Online and Microsoft Graph then sign in through the browser instead of the broker), use the certificate sign-in ([annex C](#annex-c--certificate-sign-in-application)), or run the tool from the command line.
- **`AllSigned` and the interactive sign-in do not go together.** Exchange Online writes an unsigned temporary module when it
  connects, and the policy refuses it. Under `AllSigned` use the certificate sign-in
  ([annex C](#annex-c--certificate-sign-in-application)) with `Exo.UseSubprocess = $true`: the Exchange Online part then runs in a
  child process started for that purpose (see `Exo.ChildStart`).
- The child's **standard input is closed at once**, so a prompt receives an empty answer (end of file) instead of waiting
  for a keyboard, and the engine's own checks then refuse; this replaces `-NonInteractive`, which would also forbid
  the sign-in. AD-only children (phase `AD`, Finalize, the OU list) never sign in to the cloud and have no console
  window at all.

What to do: **leave the new console window open** (it can be minimised) while a cloud operation runs and accept the
Microsoft sign-in dialog. If the sign-in dialog cannot open, use the certificate sign-in ([annex C](#annex-c--certificate-sign-in-application)) or set
`Exo.DisableWAM = $true` (browser sign-in, Exchange Online and Microsoft Graph). The activity log shows the engine's own console lines as they arrive
(sign-in messages, waits, warnings), without repeating the events it already displays; the complete output is kept
in `logs\gui\<id>.stdout.txt` and `.stderr.txt` (the raw bytes of the child, in the console code page of the
computer). The activity log keeps the last 2,000 lines of a run: its header says where the complete log is (the file of the engine
once the run has ended).

**What the window leaves behind.** When it opens, the window removes what it left in `logs\gui` more than 30 days ago (the event and output
files of the runs, the results of the lookups, and the `run-...` folders with the effective copy of the configuration of a run); the logs and the reports of the engine are not in that folder and stay.
Ctrl+C typed in the console that started the window is not sent to the window (it would stop the window and its handlers): close the window, or wait for a run to end. The OU lookup (**Pick an OU...**)
stops after 60 seconds with a message when the domain controller does not answer, and the window can be closed again.
After a valid run, a step that was announced and not run is shown as skipped, not as waiting.

**Recover and the retention check.** On the Recover task, when the AD part runs on this server, the Task page shows a checkbox, *Go on even if the retention policy does not hold every mailbox, or if that cannot be checked (this run only)*. It is the window's form of `-AcceptRetentionRisk`: it stays ticked for Previews, changing it voids the Preview, and it is cleared once an Apply has run, so it covers one Apply only. The Preview of the Recover reports what the retention check found; tick the box only after reading it ([chapter 6](#retention)).

Why a child process and not the window's own session: a child keeps the cloud modules out of the window (Graph before Exchange Online),
keeps the operation atomic (the window cannot be closed mid-batch), leaves the
UI thread free, and means that no AD or cloud module is ever imported into the WPF host. The child's output
pipes are copied straight to those two files by `Stream.CopyToAsync` (pure .NET on the thread pool: no PowerShell
code ever runs on a background thread, and a child that prints more than a pipe buffer never blocks); the window's
timer only reads what has been written so far, through a second read-only stream of the file.

#### What the console decides for you (3.0.0)

- **The phase.** A server that can do the Active Directory side **and** the cloud side (role *AD + Cloud* on Setup: RSAT, the cloud programs **and** Microsoft 365 reachable from this server) runs a new Convert or Recover as **Phase Both** (the console names it *AD and cloud, on this server*): everything is done there, there is no
  transfer package and the Task page says so. The AD phase (which writes a package) or the Cloud phase only appears when the server can do one side only, which includes a server with every program but no access to Microsoft 365 (role *AD*, amber light, the Setup page says why); Expert mode can still force a phase.
- **Identity.** Under the Identity field, **Check** (also when the field loses the focus or Enter is pressed) shows the account that was resolved (display name, UPN, mailbox type) or says plainly that it
  was not found or is ambiguous. It is a read-only lookup made by a child process (25 s at most): the window never waits for Active Directory.
- **Run page.** A step that works object by object shows *1 / 2 objects* with a proportional bar as the objects complete; the steps of the whole batch (Entra Connect, replication, package, cloud wait) are in the
  journey of every object, marked *Whole batch*; the card shows the backup of the object. After an Apply, **Back** no longer leads to the verification (use *Start a new task* to run again); *Open log*
  and the report button are next to the status on the Next steps page: the button reads *Open global report* when the run ended the work and produced a global report, and *Open report* (the report of this run only) when the run handed a package over.
- **Run settings.** *Replicate Active Directory before the Entra Connect sync* is an ordinary run setting (see *Active Directory replication*). *Stop an Apply before it writes anything when a folder of the tool is exposed* is another, for one run (see *Protection of the folders*).
- **Folder permissions light.** The Setup page shows one light for who can change or read the folders of the tool: amber, with the command that removes the rights, when someone other than the trusted accounts can. It never blocks anything.
- **Network tests.** The lights *Microsoft 365 reachable* and *Entra Connect sync* send requests from this server; Console.NetworkProbes = Off turns them off.

### Recipe 1 — Convert one user

Nothing to change in the configuration: `-Identity` replaces the scope (UPN, sAMAccountName, DN or GUID).

```powershell
cd D:\PRA\PraRemoteMailbox
.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Identity jdupont@contoso.com               # 1. preview
.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Identity jdupont@contoso.com -Mode Apply   # 2. convert
```

The preview shows `jdupont  UserMailbox → RemoteUserMailbox · convert`, the attributes that change and `licence group … not member → member`. The Apply backs up the account, writes AD, adds it to the licence group, runs one Entra Connect cycle, then waits until Exchange Online shows a mailbox and a licence. The summary ends with:

```text
Batch       1d5ac20b
Next        To roll back this batch later: .\Invoke-PraRemoteMailbox.ps1 -Action Recover -Batch 1d5ac20b
```

To undo: recipe 5.

### Recipe 2 — Convert a whole OU (users and shared mailboxes)

1. In `config\PraRemoteMailbox.config.psd1`, section `Scope`:

```powershell
Scope = @{
    Mode                   = 'OU'
    SearchBase             = 'OU=Paris,OU=Sites,DC=contoso,DC=com'   # sub-OUs included
    GroupDN                = ''
    CsvPath                = ''
    IncludeShared          = $true      # also the shared mailboxes of the OU
    IncludeRoom            = $false
    IncludeEquip           = $false
    ExcludeSamAccountNames = @('svc-scan', 'test01')    # never converted
}
```

2. Then:

```powershell
.\Invoke-PraRemoteMailbox.ps1 -Action Convert                 # preview: every on-premises mailbox of the OU
.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Mode Apply     # convert them all, in one batch
```

Only **on-premises mailboxes** are taken: objects without an on-premises mailbox (already in Exchange Online, mail users, contacts) are ignored. For a first wave, add `-MaxObjects 10` (the first 10 by sAMAccountName). For the shared mailboxes, the preview also lists **who will get FullAccess, SendAs and SendOnBehalf** (see [shared mailbox permissions](#shared-mailbox-permissions-where-they-come-from)).

### Recipe 3 — Convert only the shared mailboxes

All the shared mailboxes of the configured scope (recipe 2), users excluded — for example a second wave after the users:

```powershell
.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Scope SharedOnly               # preview
.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Scope SharedOnly -Mode Apply   # convert
```

One shared mailbox only:

```powershell
.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Identity compta@contoso.com
.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Identity compta@contoso.com -Mode Apply
```

Shared mailboxes never get a licence. After the sync, the tool waits for the cloud shared mailbox, then grants each permission found in AD and re-reads it; every grant is printed (`compta@contoso.com: FullAccess granted to marie@contoso.com and verified`). The permission holders do **not** need to be converted first: a user still on-premises exists in Exchange Online as a synchronised mail user and can receive the permission (it is useful as soon as that user has a cloud mailbox). `-Scope SharedOnly` takes the shared mailboxes even when `IncludeShared = $false`; with `Scope.Mode = 'Csv'`, use a file that lists only shared mailboxes. The mirror option is `-Scope UsersOnly`.

### Recipe 4 — Convert a list of mailboxes or the members of a group

| Source | Configuration (`Scope`) |
|---|---|
| A CSV file | `Mode = 'Csv'`, `CsvPath = '.\config\Wave1.csv'` — one column `Identity` (UPN, sAMAccountName, DN or GUID), see `config\Targets.sample.csv`. Every line must be an on-premises mailbox, otherwise nothing is converted. |
| An AD group | `Mode = 'Group'`, `GroupDN = 'CN=PRA-Wave1,OU=Groups,DC=contoso,DC=com'` (nested groups included). |

The commands are those of recipe 2. To take a group for one run only, without writing it in the configuration file, give it on the command line (the console does the same with its source **AD group**):

```powershell
.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Group 'PRA-Wave1'
.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Group 'CN=PRA-Wave1,OU=Groups,DC=contoso,DC=com' -Mode Apply
```

The run says how many members the group has, nested groups included, and lists each member that is not converted with its reason (a computer, a contact, a user without an on-premises mailbox, a shared mailbox when shared mailboxes are not included, an excluded account). An empty group stops with nothing changed.

### Recipe 5 — Roll back (Recover)

Use the batch ID of the Convert (summary, report, or the folder name `Backups\Batch-<id>…`):

```powershell
.\Invoke-PraRemoteMailbox.ps1 -Action Recover -Batch 1d5ac20b                                       # preview of the roll-back
.\Invoke-PraRemoteMailbox.ps1 -Action Recover -Batch 1d5ac20b -Mode Apply                           # the whole batch
.\Invoke-PraRemoteMailbox.ps1 -Action Recover -Batch 1d5ac20b -Identity jdupont@contoso.com -Mode Apply   # one object of the batch
```

With **two servers**, a roll-back of part of a batch (`-Identity` or `-Scope`) names the same objects in the next phase: the commands printed for the cloud server (and then for the Finalize on the AD server) carry `-Identity <the object>` or `-Scope` as the run used them, quoted as data, so that each command works as printed. The cloud phase reads the whole batch and verifies only what the AD phase verified, so without the selection it stops at *Object not verified by the AD phase of this batch*. An identity typed as a distinguished name is printed as the account name of the object; an identity that no object of the batch carries is not printed. The scope is printed only by a run that filtered a batch with it (a Recover, the cloud phase of a Convert, a Check of a batch): the AD phase of a Convert chose its objects, and finishing a batch (`-Phase AD -Batch`) ignores the scope, so neither prints it. The same goes for the commands that continue a batch after a stop.

The package also carries that selection (the `Selection` of its manifest), and the tool never applies it by itself on the command line: a run that was given neither `-Identity` nor `-Scope` for a package made for part of its batch says so in one warning and names the option to add. The **console** reads it when you import the package (it is kept in the verified marker of the folder of the package's own batch, with the kind of the package; the Convert batch that a Recover package only brings along gets none, and the console applies the selection only to a batch of the kind of the package, for the run that reads that batch, never to the finish of a batch): for that rollback or batch it fills and fixes the objects and the scope of the run with the ones of the package (the window's scope does not apply), says so under the list (*This package was made for …*), shows them in *What this run will use*, and its Next step after a package names them. A batch whose package named nothing is run with the window's settings, as before.

Users get their original attributes back and leave the licence group. Shared mailboxes are first removed from Exchange Online; their on-premises attributes come back when Exchange Online confirms it (up to `Polling.TimeoutMinutes`), in the same run. Their on-premises permissions were never changed.

The Preview also checks that the retention policy holds the mailboxes that carry the retention tag; the Apply stops before any change when it does not (see *Retention* in [chapter 6](#retention)). To go on anyway, for this one run: `.\Invoke-PraRemoteMailbox.ps1 -Action Recover -Batch 1d5ac20b -Mode Apply -AcceptRetentionRisk`.

### Recipe 6 — Check, at any time

```powershell
.\Invoke-PraRemoteMailbox.ps1 -Action Check -Batch 1d5ac20b                          # are the mailboxes of the batch in Exchange Online?
.\Invoke-PraRemoteMailbox.ps1 -Action Check -Identity jdupont@contoso.com             # one mailbox
.\Invoke-PraRemoteMailbox.ps1 -Action Check -Batch 1d5ac20b -Expect Deprovisioned     # after a Recover
```

Read only. `-Batch` also takes the ID printed by a Recover: Check then reads the Convert batch that it rolled back (give `-Expect Deprovisioned`). Check waits for the expected state (up to `Polling.TimeoutMinutes`); add `-Once` for a single pass. Each wait line says what is awaited: a mailbox that is still on-premises never reaches the expected state without a Convert, so use `-Once` for it. A failed Check counts one error. It also shows whether the mailbox carries the X500 addresses recorded by the Convert (section *X500 addresses*, [chapter 2](#2-how-it-works)).

### Scenario C — Convert on two servers

![Two servers, two files to copy: the AD server writes a zip and its .sha256 file, you carry both, the cloud server finishes; a rollback has three parts and two packages](images/readme-transfer-light.png)

```steps
AD server | `.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Phase AD -Mode Apply` — backup, AD changes, sync. The summary prints the batch ID.
Copy | Copy the **two files** `Backups\Outbox\PRA-<Environment>-Convert-<id8>-for-Cloud.zip` **and** `PRA-<Environment>-Convert-<id8>-for-Cloud.zip.sha256` to the cloud server, into the same folder, anywhere. Without the `.sha256` file the package is refused. (Copying the whole `Batch-<id>` folder still works.)
Cloud server | `.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Phase Cloud -Batch '<package>.zip' -Mode Apply` — verifies and imports the package, waits for the mailboxes, grants the permissions. In the console: *Move mailboxes to Exchange Online*, *Continue*, **Import package...**.
```

### Scenario D — Recover on two servers

```steps
Cloud server | `-Action Check -Batch <convert id> -Expect Retained` — read only; writes the retention proof (`RetentionProof-<batch id>-<time>.json` and its `.sha256` file) in `Backups\Outbox`. Copy both files to `Backups\Inbox` of the AD server (the AD server accepts a proof for as many hours as its own `Retention.ProofMaxAgeHours` says, 24 by default). Without a proof, when it cannot ask Exchange Online itself, the AD server cannot read the retention and the next step is refused.
AD server | `-Action Recover -Phase AD -Batch <convert id> -Mode Apply` — users restored, shared mailboxes deprovisioned. Exit code 2: next step required.
Copy | Copy `PRA-<Environment>-Recover-<id8>-for-Cloud.zip` **and its `.sha256` file** to the cloud server, into the same folder: the package holds the new Recover batch **and** the original Convert batch.
Cloud server | `-Action Recover -Phase Cloud -Batch '<recover package>.zip' -Mode Apply` — checks the deprovisioning and writes the Finalize package `PRA-<Environment>-Finalize-<id8>-for-AD.zip`.
Copy back | Copy that zip **and its `.sha256` file** to the AD server.
AD server | `-Action Finalize -Batch '<finalize package>.zip' -Mode Apply` — restores the shared mailboxes and the retention tags.
```

Since 2.1.0, `-Phase Cloud` never performs the last AD restore itself, **even with RSAT installed**.
Phase Both retains inline restoration unless `DeferOnPremRestore` is enabled. Finalize is only
required when the result supplies a Finalize package (deferred shared attributes or retention tags).

### What you see

![The Verify page: the preview of a Convert, with the confirmation word typed](images/console-verify-light.png)

1. The **banner**: action, mode, scope, tenant, configuration and log file.
2. **Numbered steps**. In a preview, the steps that write are shown as skipped.
3. For each object: its type change (`UserMailbox → RemoteUserMailbox`) and **only the attributes that change** — green = added, yellow = changed, red = removed. For a shared mailbox, the holders that will get **FullAccess**, **SendAs** and **SendOnBehalf** in Exchange Online. The full before/after values and the complete lists of holders are in the log.
4. The **summary**: result, batch ID, backup, report, log, duration and the **next command**.

![The Next steps page at the end of a Convert](images/console-next-light.png)

### Exit codes

| Code | Meaning | What to do |
|---|---|---|
| 0 | Done (or preview without error): nothing is left to do | nothing |
| 1 | Failed — see `Error` in the summary | fix the cause, run the same command again — **only if nothing was changed yet** (the summary says so; the Entra Connect check, the backup and the first error all stop before or at the first write). After the AD changes, go on with the batch (see below) |
| 2 | Done, but objects are **Pending**: a phase AD that ends with a transfer package (the cloud part is still to do), or a sync that did not run (the last line of the log and of the run reads `RESULT: PENDING`; `RESULT: PASS` is exit code 0 and `RESULT: FAIL` exit code 1) | run the next step printed in the summary |

A `Convert` or `Recover` with `-Phase AD` therefore exits with **2** when it ends with a package: the batch is half done, and the console shows it as "Next step required", not as an error. When the tool did not run the Entra Connect sync (`EntraConnect.Sync = $false`, or a failure), the first numbered step is *Run a delta sync on the server (`Start-ADSyncSyncCycle -PolicyType Delta`) or wait for the next automatic cycle (about 30 minutes)*, before *Copy the package*.

**The Entra Connect sync could not run after the AD changes.** The AD part is made and verified, so the run does not fail: the objects are **Pending** (exit code 2), the transfer package is still written (phase AD) and the Next steps say it plainly: *AD is changed and verified. The Entra Connect sync did not run: reason. Run a delta sync on the server (`Start-ADSyncSyncCycle -PolicyType Delta`) or wait for the next automatic cycle (about 30 minutes)*, then carry the package to the cloud server. With phase Both the cloud part is **not** started (the mailboxes would not appear): run the sync, then continue the batch with `-Action Convert -Phase Cloud -Batch <id>` (it waits for the mailboxes, up to `Polling.TimeoutMinutes`). The journal of the batch has a line `ADSync` / `Failed`.

**Finish the AD side of a batch (`-Phase AD -Batch`).** For a batch whose AD changes are made and verified (it has its `State-<id>.json` proof) but that has no package or no synchronisation, for instance after a run of an older version that stopped at the sync:

```powershell
.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Phase AD -Mode Apply -Batch 490cc62e
```

The batch, its backup and its proof are checked in full; the Entra Connect check is made as for a conversion (it stops with nothing written if it fails); the synchronisation runs again; the transfer package is written. **Active Directory is not written** and the same objects are not converted twice. A Preview shows what would be done. A batch without proof is refused ("cannot be finished from here"). The same command is printed when a conversion is started again for an object that is already converted.

**The package of a batch that is finished again.** A run whose sync failed writes the package of its batch all the same, so that you may run the sync by hand and go on. The run that finishes the batch has later data, so its package takes the place of the first one, in `Backups\Outbox`, under the same name. The file that is there is replaced only when it is proved, with the check of the import and without its `.sha256` file (an interrupted run may have left none, or an older one), to be a valid package of the same kind, `Environment` and batch; any other file at that name is refused with a message that names it, and nothing is changed. The new package is written and checked under a temporary name before the older one is touched. Then, in this order: the `.auth` file of the older package is removed (this run writes a new one when the shared secret is on), the new `.zip` takes the place of the older one, the new `.sha256` file takes the place of the older one. The import decides by the `.sha256` file, so a run stopped between two of these steps leaves a package that the import refuses (its checksum file does not match), never one that it accepts with a wrong checksum; the same command run again repairs it. The behaviour is the same with the protection of the files at rest. Only this run asks for the replacement: the other runs that write a package (a new conversion, a rollback, a Finalize) still stop on a file that is already there. The run says in a warning that it replaced a package, and the first Next step tells you to replace the copy of the older package that is already on the other server, and never to keep both. If that server has already imported the older package, its import of the new one stops on the folder of the batch (`Transfer package: the folder … already exists and is different from the package`): the message gives the path of the folder and the Next steps give the command that moves it aside, then the import is run again.

**A partial batch.** A Convert stops at its first error. The objects verified before it have their AD proof, marked *partial* (the proof says how many objects were planned). `-Phase AD -Batch <id>` and `-Phase Cloud -Batch <id>` accept it: the objects of the proof are continued, and each other object of the backup is reported *not converted by this batch* (`Skipped`, one line each, a warning for the batch). The Next steps then say how to convert those objects (fix the cause, then a new Convert for them only: the converted ones are refused by the same command) or how to undo the batch. **The object the batch stopped on** may be partly changed (a write was started, the batch stopped before it was verified: the journal has a *Started* or *Applied* line for it). It is not in the list of objects to convert again: it is reported *may be partly changed* (`Pending`), and the Next steps give the rollback (`-Action Recover -Batch <id>`, Preview first), which restores it. The objects that were never touched are `Skipped`.

`-Action Recover -Batch <id>` of a partial batch takes **only** the objects of the proof and the object the batch stopped on; every other object of the backup is reported `Skipped` ("not converted by this batch": nothing to roll back), so an object that another batch converted since is not rolled back by this one. `-Action Check -Batch <id>` of a partial batch reports the objects that were never converted as *not as expected*.

**New Convert for the objects that are left.** With `-CsvPath`, the Next steps give a command with a CSV file that lists only the objects still to convert (same columns as your file, written in the log folder); with `-Identity`, `-SearchBase` or `-Group` the command keeps the filters: the converted objects are not eligible any more and are skipped. On the cloud server the AD-side commands are introduced by *On the AD server:* and are written without this server's configuration path.

**A Convert batch that a Recover rolled back, or started to roll back, cannot be resumed** (`-Phase AD -Batch` and the cloud phase refuse it: "Convert batch X cannot be resumed: Recover batch Y already rolled back objects of it"). A Recover that stopped before its proof counts too: its journal tells which objects it had started on; a journal that is missing counts for every object. On two servers the cloud server learns of the Recover only when the Recover package has been imported there: until then it cannot refuse.

### Windows events

An Apply writes **one event when it starts, one when it ends or fails, and one for each safety override** in the Windows *Application* log, source `PraRemoteMailbox` (`Logging.WindowsEvents`, [chapter 6](#records-of-a-run-optional)). Never one per object. A Preview and a Check write none. The text is English, made of `Key=Value` lines, and does not depend on the language of Windows: find the events by their number. They hold identifiers and counts only (run ID, batch ID, SID of the account, counts), never the name of a person, a mailbox or an object.

| Event ID | Level | When | Fields |
|---|---|---|---|
| 4100 | Information | An Apply starts (after its confirmation, or at once with `-Force`); the events 4200 of the overrides of the run follow it, and none is written for an Apply that is not confirmed | `Run`, `Action`, `Phase`, `Batch`, `Account`, `Version`, `Overrides` |
| 4101 | Information | An Apply ends (exit code 0 or 2) | the same, and `Status`, `ExitCode`, `Success`, `Error`, `Pending`, `Skipped`, `Warnings`, `Overrides` |
| 4102 | Error | An Apply fails (exit code 1), or stops after its start before its end could be written | the same as 4101, and `FirstErrorSource` and `Issues` (the number of errors) |
| 4200 | Warning | A safety override is used: `AcceptRetentionRisk`, `IgnoreProof`, `Force`, `IdentityCheckOff`, `RetentionCheckOff` or `Off:<setting>` (a protection of the configuration turned off for this run from the console) | `Override`, `Count` (objects concerned, 0 when not counted), `Origin` (`command line`, `console` or `file`) |

`Batch` is the first 8 characters of the batch of the run. A run that made a batch but ends without reporting one (an Apply that the domain controller refused before its first write, which leaves a backup folder marked NOT-APPLIED) still names it in 4101 and 4102; the field is empty only when the run knows no batch.

The same overrides are in the log, in the summary and in the report (*Run settings changed*), and the run settings of the report name the settings that steer a privileged action: the identity check, the permission source, the age limit of a retention proof, whether the retention policy is named, whether the Exchange Online child process is on, and whether the confirmation was skipped.

The source is registered the first time an Apply runs as administrator. On a server where nobody runs the tool as administrator, register it once from a window opened as administrator: `[System.Diagnostics.EventLog]::CreateEventSource('PraRemoteMailbox', 'Application')`. An event that cannot be written is one line in the log (level DETAIL) and nothing else: it never changes the result, the exit code or the errors of the run, and it is written after the log and journal lines, never before a write.

**Where the records are, and how to forward them.**

| Record | Where | Written |
|---|---|---|
| Windows events | *Application* log, source `PraRemoteMailbox`, ids 4100, 4101, 4102 and 4200 | by an Apply: start, end, failure, override |
| Log and transcript | `logs\PRA_<RunId>_<n>.log` and `.transcript.txt` | by every run, a Preview included |
| Journal of a batch | `Backups\Batch-<id>\Journal-<id>.jsonl`; the Exchange Online grants of a run: `Backups\<RunId>-cloud\CloudOperations.jsonl` | by an Apply, one line per write, with the `Account` (SID), the `Computer`, the `ProcessId` and the `RunId` |
| Reports | `reports\PRA_<RunId>_<n>.html` and `.csv`, and the global report | by every run |
| Exit code | `0` done, `1` failed, `2` done and a next step is required ([Exit codes](#exit-codes)); with `-PassThru`, the result object | by every run |

To send the events to a collector, use Windows Event Forwarding or the agent of your collector, with a filter on the source. A subscription of the Windows Event Collector takes this query (try it first on the server with `Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'PraRemoteMailbox' }`):

```xml
<QueryList><Query Id="0"><Select Path="Application">*[System[Provider[@Name='PraRemoteMailbox'] and (EventID=4100 or EventID=4101 or EventID=4102 or EventID=4200)]]</Select></Query></QueryList>
```

The log, the journals and the reports are files: collect them with your file collection, and protect them as the backups ([Data handling](#data-handling)). The events hold identifiers and counts only, so they can leave the server without leaking a name.

<!-- icon: chart -->
## 9. Reading the results

> **In short:** Every run writes a report that opens in a browser. Read the result, then the warnings, then the line of each person.

### The HTML report

![HTML report of one run (synthetic example data)](images/report-phase-light.png)

One page per run in `reports\`: tiles with the counters (including **Warnings**), the next step, the warnings of the run, one row per object, and the run errors. It is self-contained (no external resource, no network, no telemetry), and its own Content-Security-Policy forbids everything but its own inline script and style (default-src 'none'; the scripts and the style are named by their SHA-256), so that the page cannot load or send anything even if a text of the run held markup. It opens from a file (`file://`) in Microsoft Edge or Google Chrome as before.

The rows are stored in the page as compressed chunks of 20,000 rows (gzip, then base64: compression, **not** encryption; protect the file like the CSV). When the page opens it decodes **all** chunks at once (eager, not lazy; about 0.3 s for 50,000 rows on the test PC), then shows only the rows in view: the *Summary* grid (the eight columns above) and the *All 22 fields* grid never hold more than 200 data rows in the page, whatever the number of rows. Scroll, or use the keyboard (arrows, Page Up/Down, Home/End, Enter for all the fields of a row). Filters (status, type, action, six yes/no flags, ten text fields and a search over the 22 fields) combine with AND, always inspect every row and show the filtered counts; **Reset filters** clears them. **Export filtered CSV** writes every matching row with the 22 fields (semicolon, UTF-8 with BOM, every field quoted, a cell starting with `=`, `+`, `-` or `@` gets a leading `'`). The CSV written next to the report is unchanged and has the raw values. Warnings and run errors are listed 100 per page with their own filter; none is dropped.

Requirement: a current desktop Microsoft Edge or Google Chrome (the page needs `DecompressionStream`). Without it, without JavaScript, or if a chunk is missing or damaged, the page says so explicitly and displays no partial result; the run summary (tiles, next step) stays visible and the CSV with the same name holds every row. A report of 50,000 or 100,000 rows is for reading; Apply itself remains designed for the batch sizes of the guide.

### The global report (two servers, one report)

![Global report of a Convert across two servers (synthetic example data)](images/report-global-light.png)

![Global report of a rollback across three phases: Recover on the AD server, Recover on the cloud server, Finalize (synthetic example data)](images/report-global-recover-light.png)

With two servers, each side writes its own report (as before). The **last** server also writes ONE **global report** that follows every object from the first server to the last,
for Convert (AD, then Cloud) as for Recover (AD, Cloud, then Finalize), whatever the type of the objects (users, shared mailboxes, all):

- **How the data travels.** Each side that hands over to another, and the cloud phase that ends a Convert, keeps what it did in two files **inside the batch folder** (the batch folder it
  creates, or the Convert batch folder for the cloud phase of a Convert). `PhaseData-<time>-<phase>-<run>.json` holds the run (server, operator account, start and end, mode, tool version,
  the run settings that differ from the configuration file, the steps, the name of the run log) and one entry per object (readable name, type, final status, warnings, backup path).
  `PhaseEvents-<time>-<phase>-<run>.jsonl` holds, one JSON object per line, the steps of every object (status, time, message), the journey lines that name no object, the errors and the
  warnings. Each file has its `.sha256`, and the PhaseData file carries the SHA-256 of its events file, so that an events file that is swapped or changed is not used. Both files are **in
  the transfer package**, listed in `transfer.json` with their SHA-256 like every entry: a package whose phase data was changed is refused at import. The Finalize package also carries the
  earlier phases (Recover on the AD server, the original Convert as history). Phase data written by an earlier version (the steps inside the one JSON file) is still read.
- **What is written.** On the run that ends the chain (Both, the cloud phase of a Convert, the Finalize, a Recover cloud phase that needs no Finalize), in `reports\`:
  `PRA_<run>.global.html` and three CSV files next to the usual per-phase files: `.global.csv` (one line per object: `Verdict`, `Sides`, `Note`, `BackupPath`, `EventCount`, `RunSettings`...),
  `.global.events.csv` (one line per journey line: object, phase, step, status, time, message) and `.global.issues.csv` (one line per error or warning). The CSV files hold **everything**: no
  object, no journey line and no error or warning is left out of them. The page keeps its data compressed and shows it a piece at a time, so that it stays usable for thousands of objects. The
  summary is plain HTML: the totals, the side that is not available, what was left out (see below), the errors and warnings per phase, the **batch timeline** (each phase: server, operator, times,
  duration, status, mode, tool) and the **run settings changed** per phase. The objects are in a grid that keeps at most 200 rows in the page, with a search, a filter on the verdict and on the
  type, and the count of each verdict in the filter; a click (or Enter) on an object opens its **journey** in pages of 100 lines (side, step, status, time, message, the result of each phase
  last); the errors and warnings are in pages of 100 with a filter; the *Export* buttons give the filtered objects, or their journeys, as CSV. Adding `#object=<name or object GUID>` (any letter
  case) to the address opens a journey. Verdicts: *done*, *done with warnings*, *failed*, *pending*, *skipped*. An object present on one side only is shown explicitly (for example filtered out
  on the cloud side: *pending*, with the reason). Times are UTC. The page contains no external resource and needs a current desktop Microsoft Edge or Google Chrome to show its data; without
  script it still shows the summary, and the CSV files hold the rest. The console opens it from **Next steps** (*Open global report*); the CLI result has `GlobalHtmlReport`, `GlobalCsvReport`,
  `GlobalEventsCsvReport` and `GlobalIssuesCsvReport`, and the Next steps name their paths.
- **Nothing is cut silently.** What a limit leaves out is counted in the header of the phase data and shown in the card **Not everything was kept** of the page, with the phase, the count and where
  the complete data is (the log of that run, named in the card with the machine that wrote it). The limits are: more than 200,000 objects in one phase; more than 1,000,000 journey lines in one phase;
  a text longer than 300 characters (a step) or 2,000 characters (a detail), which ends with `...`; objects that would take the PhaseData file of a phase above 64 MB (the last objects of the list are left out, counted in the card, and their journey lines stay in the events file under their name); lines that would take the events file of a phase above 96 MB. An events file above 96 MB (or that, with the others read for the same report, would take more than 96 MB), and a PhaseData file above 256 MB (a file of 3.1.x holds its steps itself and has no events file; it is read up to that size), is **reported as not read**: the card says why and the phase is shown without its steps, errors and warnings. What to do: the complete data is in the log of that run (named in the card); to report on the phase anyway, move the PhaseData and PhaseEvents files of other phases out of the batch folder (the 96 MB is for all the events files of one report) and run the same command again. An events file that is missing,
  changed, without its `.sha256` or unreadable is not used: the phase is shown without its steps, errors and warnings, and the card says why. A line of an events file that is longer than 65,536
  characters or is not a JSON object is skipped and counted. **Errors and warnings have no limit**: every one is in the page, in the issues CSV and in the counts of the plain summary. At most
  200 PhaseData files of a folder are read for one report, the newest first, and the report says how many older ones were not read.
- **Older batches, folders copied by hand.** Without phase data (or with a file that fails its checksum, its schema or its Environment) the report is still written, and the missing side
  is listed as *not available (folder from an older version or copied manually)*; the verdicts then come from the sides that were carried.
- **Privacy.** Names, statuses and messages only: no secret, no token. The plain summary is HTML-encoded and the page script shows every value as text, never as markup; spreadsheet formulas are neutralised in
  the CSV, and a control character of a name (an escape sequence, a bell, a line break) is written as a visible placeholder such as <0x1B>, as in the console and the log, so that typing the file in a terminal runs nothing; the files are private like the other reports and backups.
- The `.sha256` next to a PhaseData file is an integrity check, not proof of origin: the protection against a changed file is the SHA-256 of every entry in `transfer.json`, verified at import; the report decides nothing from this data. The console only reads the header of a PhaseData file, to label a batch (cloud part done, pending, stopped, handed over), and only when its `.sha256` matches the file and the file names the batch of its folder and the Environment of that batch; a file that fails one of these counts as no data, and a file that cannot be opened just now is read again at the next refresh.
- **A cloud part completed by a later run.** When the cloud part of a phase Both run failed (objects not ready in time) and `-Phase Cloud -Batch <id>` completed it, the verdict of the object follows the later run: the cloud error of the earlier run stays in its journey as an *Earlier run* line and does not make the object *failed*.
- **Phase Both** uses the same layout (one phase). The per-phase HTML report also lists the run settings changed (the per-phase CSV keeps its 22 columns).

### Warnings

A warning never stops the run and never changes the exit code; it says that something was **left aside on purpose** and should be read. Today: the permission entries of a shared mailbox that point to an account no longer in AD or that is not a user or a group, and the *Deny* entries that are not reproduced ([chapter 2](#2-how-it-works)); the objects that a Recover finds changed since the batch left them, and the retention that a Recover accepted or did not check ([chapter 6](#retention)); and an X500 address missing in Exchange Online ([chapter 2](#2-how-it-works), *X500 addresses*). It is shown in four places: a yellow `▲` line in the console under the object, `[WARN]` in the log, the `Warnings` column of the CSV, and in the HTML report (*Warnings* tile, *Warnings* card, yellow mark on the row). The summary card of the console turns yellow and shows the last warnings.

![Report of a run with a warning on a shared mailbox (synthetic example data)](images/report-phase-warning-light.png)

### Checks made at the start of a run

Before anything is written, the log header records the version and the path of PowerShell, `ExchangeOnlineManagement`, `Microsoft.Graph.Authentication` and `Microsoft.Graph.Users`; the report repeats them in its footer. A block **What this run will use** (Preview and Apply confirmation, and the header of the report) lists the values that steer a privileged action, each with its source (the configuration file, the command line or the console): configuration file, environment, domain controller, mailbox scope, licence group, permission source, trustee exclusions, identity check, retention check and proof age, Entra Connect, tenant, application, backup, log and report folders, and whether protected folders are required. Every check below only warns; none changes the exit code, and none refuses the run.

| Warning | What it says and what to do |
|---|---|
| `PowerShell … is older than …, the first … release with a published security fix` | Update PowerShell. |
| PowerShell refuses `Invoke-PraRemoteMailbox.ps1`, or a PowerShell window opened by the console stays open on its own | the server cannot check the publisher's certificate and the execution policy checks signatures | start the console with `pwsh -ExecutionPolicy Bypass -STA -File .\Invoke-PraRemoteMailbox.ps1 -Gui`: see [Execution policy, publisher trust and application control](#execution-policy-publisher-trust-and-application-control) |
| `Package integrity: the certificate chain of the publisher cannot be built on this computer` | An isolated server: the package starts on the signature, the pinned signer and the timestamp, see *Package integrity*. The warning is also written in the log, the summary and the report of the run. |
| `No Windows event is written in this run: the event source PraRemoteMailbox is not registered` | Nobody ran the tool as administrator on this computer yet. Register the source once (command in *Windows events*) or set `Logging.WindowsEvents` to `Off`. The run goes on. |
| `The journal … ends a write that was cut at line …` | A crash or a power loss cut a line while it was written, and the next line carries on the chain. Nothing is blocked, not even with `Logging.RequireJournalChain`. If no run was interrupted, compare the journal with the audit logs. |
| `The chain of the journal … is broken at line …` | The optional journal chain (`Logging.JournalChain`) finds a line that was edited, cut or removed, or that another program wrote. The journal is read as it is; compare it with the audit logs. `Logging.RequireJournalChain` makes a Recover stop instead. |
| `The execution policy refused a PowerShell file of the Exchange Online module in the child process started from its standard input` | With `Exo.UseSubprocess` and `Exo.ChildStart` = `Auto`: the policy is `AllSigned` and ExchangeOnlineManagement wrote an unsigned temporary module. The child is started once more from a temporary script file with `-ExecutionPolicy Bypass` for that process only; nothing was sent to Exchange Online by the first start. Set `Exo.ChildStart = File` to skip the first start. |
| `The Exchange Online part cannot run on this computer: the execution policy AllSigned is set by Group Policy` | A Group Policy (`MachinePolicy` or `UserPolicy`) enforces `AllSigned`, and a process parameter cannot override it: no start mode and no in-process connection can work. Ask the administrator of the policy for an exception for this computer, or run the Exchange Online part on a computer where `AllSigned` is not enforced by Group Policy. Nothing was sent to Exchange Online. |
| `Exo.ChildStart = Stdin cannot work under the execution policy …` | The child started from its standard input was refused by the execution policy (`AllSigned`, usually): set `Exo.ChildStart` to `Auto` or `File`. The text ends with the type and the error identifier of the original error. |
| `… is not validly signed by Microsoft` (`ExchangeOnlineManagement`, `Microsoft.Graph.Authentication` or `Microsoft.Graph.Users`) | A file of the copy that PowerShell finds first has no valid Microsoft signature or was changed after it was signed, or a copy that you did not install sits earlier in `$env:PSModulePath` than the installed one (or the module is missing or too old): nothing was imported and nothing was sent to Microsoft 365. The error names the folder: delete a copy that you did not install, or install the module again from the PowerShell Gallery (the command is in the Next steps), and do not edit its files. |
| `Exchange Online cannot be reached in process under the execution policy …` | `Exo.UseSubprocess` is off and the policy refused a PowerShell file of the Exchange Online module in this process: set `Exo.UseSubprocess = $true` (certificate sign-in of the Cloud section). The text ends with the type and the error identifier of the original error. A security error under another policy than `AllSigned` that is not a refusal by the policy is reported as it is. |
| `The Exchange Online child process did not run from its standard input` | With `Exo.UseSubprocess`: the child never ran its script (no start marker): the execution policy is AllSigned or PowerShell is in Constrained Language mode. The child is started once more from a temporary script file in a private folder; nothing was sent to Exchange Online by the first start. |
| `Folder permissions: …` | See *Protection of the folders*. |
| `Protection of the files at rest is on (…)` | Information: the mode used by this run (`Storage.Protect`). Keep a copy of the key away from the backups: losing it means losing the files. |
| `N object(s) are likely to be refused by Active Directory when this is applied` | The Preview of the AD part found, in the security descriptor of an object, a *Deny* entry for the account that runs the tool (or one of its groups, by SID) on a property that the Apply writes, an object protected by AdminSDHolder (`adminCount = 1`), or an object that blocks inheritance and has no entry that lets the account write. See *Rights probe* below. Run `dsacls "<DN>"` on the first object, use an account that has the right, or change the entries before the Apply. |
| `-Verbose or -Debug is on` | The transcript and the log record the output of the Microsoft modules: do not share them without reading them. |
| `This run is started as SYSTEM` | See [chapter 7](#7-unattended-execution). |
| `Cloud.CertificateThumbprint does not look like a certificate thumbprint`, `Cloud.TenantId … is not a GUID`, `Cloud.Organization … does not look like the domain of the tenant` | A value that an older version accepted looks wrong: it is used as it is, and fails later if it is wrong. Copy it again. |
| `The backup … holds permission values of an unusual shape` | A shared-permission entry of a backup is not a UPN-like text (at most 320 characters) or a right holds more than 5000 entries. The backup is used as it is. |
| `The private key of the application certificate can be exported` and `The key file of the application certificate can be used by other accounts` | Anyone who runs as this account can copy the key, or other accounts can use it: create the certificate again with `-KeyExportPolicy NonExportable` ([annex C](#annex-c--certificate-sign-in-application)), or restrict the key file with the `icacls` command shown. |
| `Trustee … is a built-in account of the domain` | A shared mailbox gives access to a built-in account (RID 500, 516, 517, 520, 521, 526 or 527) that `SharedMailbox.ExcludeTrusteeSamAccountNames` does not name. That list holds names, and the name of the built-in administrator depends on the language of the domain: add the name shown if it must not receive access. The plan is unchanged. |

**Rights probe (Preview of the AD part).** While it builds the plan of an object, the tool reads its security descriptor (the same read as for the backup: nothing more is asked of the directory, apart from one query of the schema for the identifiers of the properties, once per run, and one read of the licence group) and evaluates the entries **in memory** against the SIDs of the account and of its groups. It lists, as warnings with the object and the reason, and in the **Warnings** column of the report: a *Deny* entry that covers a property the Apply writes (for every property, for that property, or for its property set); an object **protected by AdminSDHolder** (`adminCount = 1`: SDProp resets its permissions every hour and delegated rights are not inherited); and an object that **blocks inheritance** and has no entry that lets the account write the property. It never stops a run and never changes anything. **What it does not cover**: the privileges of the account (backup and restore rights), the *Self* and *Creator Owner* entries, the entries on the parents of an object that are not inherited into it, a property set the schema does not name, claims and conditional entries, a Deny-only group in the token, and the rights of the licence group beyond its `member` property. Two more limits make it a hint and not a verdict: the groups of the account are the domain groups of its token, so an entry that names a **local group** of the computer where the tool runs (a `BUILTIN` SID on a member server) is not matched; and the entries are read as a set, **without the order** in which Windows evaluates them, so a *Deny* can be reported although an explicit *Allow* that comes first in the descriptor wins (an inherited *Deny* against an explicit *Allow* on the object, for example). A property set that the schema does not name is not matched by its entries either. A schema that cannot be read leaves out the entries that name one property (the entries that cover every property are still evaluated). An object that is not listed can still be refused.

The *Deny* entries of a shared mailbox are named in the Preview and in the **Deny entries** line of the report header, with the accounts that are granted access anyway.
### Statuses

| FinalStatus | Meaning |
|---|---|
| `Planned` | Preview: this is what Apply would do. |
| `Success` | Done and verified (AD re-read; cloud state reached). |
| `AlreadyDone` | Nothing to change: the object was already in the expected state (counted as done). |
| `Pending` | AD done, waiting for another step (shared mailbox deprovisioning, Finalize, the Exchange Online part of phase Both), or not reached because the run stopped (an error, or a stop from outside). |
| `Error` | Stopped; see `Detail` and the log. |
| `Skipped` | Not processed: no applicable check, or not converted by a partial batch (it stopped at its first error before this object). |

### The CSV columns

`ObjectGuid`, `SamAccountName`, `UserPrincipalName`, `Action`, `IsShared`, `ADApplied` (an AD write was made), `ADVerified` (AD re-read matches), `GroupAction` (Added / Removed / Preserved), `BackupPath`, `LastOperation`, `CloudMailbox`, `CloudLicense`, `CloudStatus`, `CloudDetail`, `PreserveCloudMailbox`, `PreserveLicense`, `DeprovisionConfirmed`, `PermDetail` (permissions verified / to grant / trustees missing), `PermMissing`, `FinalStatus`, `Detail`, `Warnings` (e.g. permission entries ignored). Separator `;`, UTF-8.

> [!CAUTION]
> Logs, transcripts and reports contain AD values (addresses, DNs). Protect them like the backups; never publish them unfiltered.

<!-- icon: database -->
## 10. Files: batches, proofs and packages

> **In short:** Every move is a folder with a backup and a proof. Between two servers, one zip file carries it, with its `.sha256` file.

```text
Backups\
  Batch-efb9d60a75054b6b9cabefa418121934\          one batch = one Apply (private ACL)
    Recover-LAB-20260930_194723-efb9d60a.json       typed records: what is restored (schema 3)
    Recover-LAB-20260930_194723-efb9d60a.json.sha256
    Recover-LAB-20260930_194723-efb9d60a.clixml     every AD value of every object (data-only CLIXML)
    State-efb9d60a75054b6b9cabefa418121934.json     AD proof: objects verified after the writes (+ .sha256)
    Journal-efb9d60a75054b6b9cabefa418121934.jsonl  Started / Applied / Verified / Failed per write
  Finalize-3f2c90e1....\                           Finalize package (Recover on two servers)
  <RunId>-cloud\CloudOperations.jsonl              journal of the Exchange Online grants of a run
  Outbox\PRA-<Env>-<Kind>-<id8>-for-<Cloud|AD>.zip  transfer package written at each handover (+ .sha256)
  Inbox\                                           packages dropped here are listed by the console; an Apply creates it, private, when it is missing
logs\     PRA_<RunId>_<n>.log  and  .transcript.txt
reports\  PRA_<RunId>_<n>.csv  and  .html
```

- **Batch ID** = the first 8 characters of the folder name; `-Batch` accepts 8 characters or more, or the path of the JSON file.
- The **State** file is the proof that the AD part was done and verified: the cloud phase and Finalize refuse to write without it.
- Carry **one transfer package** (the zip and its `.sha256` file, below) between the servers; if you copy folders by hand instead, copy **whole folders**, never single files, and never rename them.
- Keep the batches at least until the Recover is finished and checked; then archive them with the logs, or clear them with the cleanup helper (below).

### The transfer package (one zip file, with its checksum file, from one server to the other)

At each **handover** of a two-server run (Convert or Recover with `-Phase AD`, and the cloud phase of a Recover that needs a final AD restore), an Apply writes **one zip file and its `.sha256` file**
in `<Storage.BackupFolder>\Outbox\` (a private folder like the backups), named after its purpose:

| File | Written by | To carry to |
|---|---|---|
| `PRA-<Environment>-Convert-<id8>-for-Cloud.zip` | Convert `-Phase AD` | the cloud server |
| `PRA-<Environment>-Recover-<id8>-for-Cloud.zip` | Recover `-Phase AD` (the new Recover batch **and** the original Convert batch) | the cloud server |
| `PRA-<Environment>-Finalize-<id8>-for-AD.zip` | Recover `-Phase Cloud` (the Finalize package) | the AD server |

A Preview with `-Batch <package.zip>` verifies the package and reads it from a private temporary folder under `logs\`, deleted at the end: nothing is written to the backup folder. The console imports a package off its window thread (a child process, with a busy state), bound to the Environment of the configuration (a package made for another Environment is refused, as on the command line), and extracts it through a staging folder renamed into place.

Each package also carries the **phase data** of the side that wrote it (the PhaseData file and its events file, see *The global report*), in the batch folder, listed and hashed like every other entry.

Each package is a standard ZIP (`System.IO.Compression`, entries in a fixed order) with its checksum file `<name>.zip.sha256` next to it. It holds the batch folders the other side needs
(JSON, data-only CLIXML, `.sha256` files, State proof, Finalize manifest) under their own folder names, and a `transfer.json` manifest: schema version, kind, `Environment`, creation time,
tool version, the **name, size and SHA-256 of every entry**, the next command (left out when it is longer than 1000 characters: the Next steps print it) and, when the run named the objects of the batch, a `Selection` with their `Identity` and `Scope`, read as data (an identity of at most 1024 characters without a control character, a scope that is `All`, `UsersOnly` or `SharedOnly`: what cannot be read, for example a scope of a later version, is left out with one warning and the package is used as it is; it is written only when the run names a part of what the next phase reads, that is for a Recover, for the cloud phase of a Convert and for a batch of more than one object; a package without it behaves as before). The folders in `Backups\` are written as before: they stay the source of truth, and **copying the folders by hand
still works** exactly as in 2.x. The summary and the console say: *copy these two files (the zip and its `.sha256` file) to the cloud (or AD) server, into the same folder, anywhere you like*. A package whose `.sha256` file is missing is refused with the name of the file to copy.

**Importing** is `-Batch <package.zip>` on the command line (a path, or the bare name of a file waiting in `Backups\Inbox`, `Backups\Outbox` or the current folder) or **Import package...** in the console.
The package is **verified completely before anything is written**:

- the `.sha256` file is present and equals the SHA-256 of the ZIP; `transfer.json` is present once, well formed, of a known kind and of the **same `Environment` as the configuration**;
- every entry is exactly `transfer.json` or `<Batch-...|Finalize-...>/<file>`: a path, a separator other than that one, `..`, a drive, a rooted or UNC name, a control character, a trailing dot or space, a reserved device name, an unexpected or duplicated name is **refused** (zip-slip), and so is a manifest entry that is missing;
- declared sizes equal the real ones, and the totals are bounded (at most 2000 entries, 2 GB per entry, 4 GB in all: room for a batch of 5,000 objects): a compression bomb is refused before it is read, with the message *the content is too large* or *an entry is too large*;
- the SHA-256 of **every entry** is computed from the stream and compared to the manifest, **before the first byte is written**.

Then each folder is extracted under `Storage.BackupFolder` with its original name, as a **private folder** (leaf-only ACL, like the backups). A folder that already exists with **identical** files is accepted
(importing twice is harmless, and so is running the cloud phase again from the same package); the files that a run writes into a batch folder afterwards (the proof `State-*`, the journal `Journal-*`, the report data
`PhaseData-*` and `PhaseEvents-*`, and the `.sha256` files) are kept as they are and are never replaced or supplied by a package; a folder with any different or missing file of the package, or any other extra file, is **refused**, and nothing is left half-extracted. The normal flow then continues and **every proof and hash check of the engine is unchanged**:
the package replaces the copy of the folders, not the verifications.

A package that passes its own checks but is refused afterwards, when the run loads it (an AD proof that does not match the backup, a file that differs from the originals with `Transfer.RequireLocalOriginal`, a backup that cannot be read), leaves **nothing** in the backup folder: the run removes exactly the files it extracted (checked by their SHA-256 against the package) and the folder they were in once it is empty, and puts back the markers of `Backups\Imported` as they were while they still hold what the import wrote, and says so in one line (*The package was taken back*). A folder that was already there is never deleted or changed, and a file that another run added or changed since the import (a journal, phase data) keeps its folder in place, with a warning that names it. A run that stops later (the domain controller, the confirmation) keeps the extracted folders for the next run, as before. A folder of the same batch that is already in `Backups` and is **not** the package (a leftover of an import that an older version refused, another package of the same batch, a copy by hand) is refused with its full name, and the Next steps give a `Move-Item` command that moves it aside to `Backups\Refused-<name>-<time>` (nothing is deleted) and the command to run again.

```powershell
.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Phase Cloud -Mode Apply -Batch 'PRA-PROD-Convert-490cc62e-for-Cloud.zip'
```

**Who made the package? Fingerprint, originals, tenant and domain.** The checksums above show that a package is complete and unchanged **since it was made**; they cannot show who made it, because anyone who can write the folder can write a package with its checksums made again. What the tool adds is information first, and a refusal only when you ask for one:

- **Fingerprint.** The server that writes a package prints its fingerprint (the first 20 characters of the SHA-256 of the zip, in five groups of four, for instance `3FA9-C21B-07DE-55A0-91C4`), and the server that reads it prints the fingerprint of what it received. Read the first one to the other operator **by another channel than the one the package travels on** (a call, a ticket), and compare; or give it to the import: `-ExpectedFingerprint 3fa9c21b07de55a091c4` (any letter case, the dashes are optional). A package with another fingerprint is refused before anything is written. The Next steps of the server that wrote the package repeat the fingerprint and give the command for the other server **with `-ExpectedFingerprint` already added**: read that line to the other operator, who runs it. Without `-ExpectedFingerprint` the fingerprint is information only. The console shows it in the run output, as the command line does.
- **The originals kept here.** The Finalize compares, **at the point where it loads its files** and before any restore or AD connection, what the AD server wrote itself with the originals kept in `Backups\Batch-*`, **by content** (SHA-256), the same way whether the input is a package, an extracted folder, a folder copied by hand or a console import. The files are the ones the Finalize really loads: it follows the manifest to the Convert backup and to the AD proof, the proof to the Recover backup, each backup to its raw capture, and takes the batch of each backup from the **parsed** backup, never from a guess in the text. **Written by the AD server (and compared):** the Convert backup, the Recover backup and the AD proof (`State-*`), each with its `.sha256` file and, for a backup, its raw capture. **Written by the cloud server (not comparable with an original kept here):** the Finalize manifest, its `.sha256` file and the report data (`PhaseData-*`, `PhaseEvents-*`). An original is a `.json`, `.clixml` or `.sha256` file under a `Batch-*` folder of the Backups folder; the folder that holds the loaded files is never an original of itself, and neither is a `Batch-*` folder extracted from an imported package (the run leaves a marker for it in `Imported`). **A `Batch-*` folder that someone copies back into the Backups folder by hand counts as an original**: guard the Backups folder as the backups themselves. A Finalize manifest is read by id only from a `Finalize-*` folder. Per file: an identical file under any `Batch-*` folder is a match; if the server holds `Batch-<that batch>` and no identical file is in it, the file is **different**; if the server holds neither, it has **no original**. Only when **every** such file matches does the run say that they are identical to the originals. A difference, or a file with no original, is a **warning**; `Transfer.RequireLocalOriginal` turns both into a refusal. What the cloud manifest asks for (the objects, the restore flags) is checked by the Finalize against the matched originals before anything is restored; the origin of the manifest itself is only proved by the shared secret when it is on. The same rule covers a Finalize **folder** copied by hand: no `.auth` file can come with a folder, so with `Transfer.RequireAuthentication` on it is refused, and with `Transfer.Authenticate` on it is a warning, unless this server made the folder or a verified import left it (the run keeps a small `Imported\<id>.verified.json` for that, with the full path of the folder and the SHA-256 of its manifest and of its AD proof; it counts only for that folder at that path with those hashes, and a later valid verification replaces a weaker one, never the other way). The packages of a Convert or a Recover that the AD server imports (`Convert -Phase AD -Batch <zip>`, `Recover -Phase AD -Batch <zip>`) are not compared with originals: only the Finalize is. **Limit:** `Transfer.RequireAuthentication` covers packages, retention proofs and Finalize folders; a `Batch-*` folder copied by hand and used by the cloud phase (`Convert -Phase Cloud`, `Recover -Phase Cloud`, `Check -Batch`) cannot carry a `.auth` file and is not checked for one: import the package to have it checked.
- **Tenant and domain.** These keys are **not authenticated**: a forged file can leave them out or copy them, so they catch a file that comes from another environment by mistake, not an attacker (only the shared secret, below, narrows that). A new backup, a new AD proof, a new package, a new Finalize manifest and a new retention proof record `TenantId` (when `Cloud.TenantId` is set), `DomainSid` and `DomainDnsRoot` (read from the domain controller). A file that records another tenant or domain than this run knows is a **prominent warning** (*made for another tenant / domain*); `Transfer.RequireSameDomain` turns it into a refusal. The domain of a run on the Active Directory server is read from the domain controller after a package is imported, so the domain that the package records (`DomainSid`, `DomainDnsRoot`) is compared with it at that point, before any write: a warning, and a refusal with `Transfer.RequireSameDomain`. When the run is connected to Active Directory but could not read its domain, or read only the half (the SID or the DNS name) that the package does not record, it cannot make that comparison: the run says so in a warning, and with `Transfer.RequireSameDomain` it stops before any write (a Preview says that the Apply would stop). A file of an older version records none and is accepted without a word. The keys are written by the tool. The cloud server has no domain controller to read: the Finalize package that it writes carries the domain that the Recover package it imported records, so that the AD server can compare it too. A Finalize package built from a cloud Recover that was run with a batch ID or a copied folder instead of the zip carries no domain, and it is then accepted like a package of an older version.
- **What the batch will use.** A Recover and a Finalize take the licence group, the retention tag and, for a Finalize on a server without `DomainController`, the domain controller from the stored batch. The run compares the licence group and the tag with the configuration and prints **one warning per difference**; the question of the confirmation names the licence group and the domain controller. The domain controller that only the batch names is checked **before** the run connects to it: a name that is not a host name is not used (the run discovers a domain controller itself), and a name that the domain of this machine does not list as one of its domain controllers is a warning and is not used either (another domain controller of the same domain is normal and says nothing). When the domain cannot answer, the run goes on with a warning, and stops before it connects with `Transfer.RequireConfigMatch`. The licence group is compared **by GUID** (the configured group is resolved once): a renamed group is the same group, and a record whose DN no longer belongs to its GUID is reported. `Transfer.RequireConfigMatch` turns these warnings into a stop before the first write. Setting `DomainController` in the configuration file always wins over the name in a batch.

A package that was written by the shared secret has a `.auth` file next to it: see *Files that travel between the two servers* in [chapter 6](#6-configuration).

### Carrying a package or a proof between the servers

**The limit, said plainly.** The `.sha256` file of a package, the hashes inside the zip file and the `.sha256` file of a retention proof detect **damage and careless edits**. They do **not** prove **who made** the package or the proof: anyone who can write to the folder where the file waits can write a package with its checksums computed again. This is the same limit as for the retention proof ([chapter 6](#retention)). Everything the tool adds is information first (the fingerprint, the comparison with the originals, the warnings), and a refusal only for what you switch on ([chapter 6](#files-that-travel-between-the-two-servers-optional-checks)). The channel is yours: the tool treats it as one that it does not control, and does not require a type of channel.

A procedure that fits any channel (recommended, never required):

1. **Use a channel that only the two operators can write to**: a share whose write access is limited to the two operators (never *Everyone* or a broad group), or removable media that the two operators hand over to each other.
2. **Keep the originals on the sending server.** Leave its `Backups` folder as it is: the Finalize compares the package with the files that this server wrote itself.
3. **Compare the fingerprint by another channel**, a call or a ticket, whenever the channel is not trusted, and give it to the import with `-ExpectedFingerprint`.
4. **Avoid carrying a proof.** With phase `Both`, or with a certificate sign-in, the retention check asks Exchange Online itself and no proof travels ([chapter 6](#retention)).
5. **Add the shared secret** (`Transfer.Authenticate`) when you want a check of origin on top of the checksum, and **the protection at rest** (`Storage.Protect`) when the package must not be readable on the way.
6. **Delete the copies** that you no longer need once the import is done (the share, the removable media), with your own procedure for sensitive data ([Data handling](#data-handling)).

### Cleaning up

`.\Invoke-PraRemoteMailbox.ps1 -Action Cleanup` lists what the tool left behind, and `-Mode Apply` deletes it. It is **never automatic**: no other action, no scheduled run and no `-Force` deletes anything. The Preview (the default) lists only: a table with the **path, the kind, the age, the size and the reason** of each item, then the totals; the Apply shows the same list, asks you to **type the word `CLEANUP`** (any letter case) and deletes the items one by one, with **one line in the log** for each. Any other answer, no console (a scheduled run, a redirected input) or `-Force` alone deletes nothing.

| Kind | What is listed | Marks that must agree with its name |
|---|---|---|
| Finished batch | a Convert batch **rolled back and verified** (the AD proof of a complete Recover batch restores every object of it), or that never wrote to Active Directory (`NOT-APPLIED.txt`), older than `Cleanup.OlderThanDays`, with the Recover batch and the Finalize folders that carry the proof; the Convert folder is deleted first | folder `Batch-<id>`, its backup file naming the same batch and Environment, its journal or proof |
| Log, transcript | `PRA_…_<8 hex>.log` and `.transcript.txt` older than `Cleanup.OlderThanDays` | the log holds the start of an audit; the transcript names itself |
| Report | `PRA_…` `.html` and `.csv` of the reports folder older than that | the page names the tool; the table starts with its header |
| Generated configuration | `logs\gui\run-<id>\effective.config.psd1` older than that | its first line |
| Preview folder | `logs\preview-<id>` older than **24 hours** | only the folders of a package inside |
| Exchange Online child | `praexo_<id>` files and folder in the temporary folder of the account, older than **24 hours** | the content of each file (the folder holds only `child.ps1`) |

**A batch is finished** only when it is proven: a Recover proof lists every object as restored, the phase data of the Recover records its cloud part as complete for every object, no shared mailbox or retention tag waits for its final restore (the Finalize that does it has its own proof, kept in a batch folder of the AD server), and every Finalize package of the batch has been applied. A proof or a manifest is read only when its `.sha256` file matches the file as it is stored. When one of these is not proven, the batch is kept and the list says `rollback not finished (cloud or Finalize pending)` with what is missing. If the folder of the Convert batch cannot be deleted, the folders that carry its proof are left alone and reported.

**Protected batches.** A batch written with `Storage.Protect` can be judged only by a run that has its key (`Storage.KeyFile`, `Storage.CertificateThumbprint`, or the passphrase given with `-ProtectPassphrase`). Without the key the batch is **kept untouched**, and the table and the log say why: *a protected backup (Storage.Protect) that this run cannot read without its key* with what is missing and the setting to give; run the Cleanup again with the key.

**Never listed**: a batch that is not finished (a Convert that is still in force, a Recover that restored only some objects or whose cloud part or final restore is not proven, a partial or missing proof, a proof that cannot be read), a folder or a file that has only the name, anything outside the backup, log and report folders of the configuration (the temporary files of the Exchange Online child excepted), and anything where a **reparse point** that redirects (junction, symbolic link, mount point) is on the way: the tag decides, as everywhere else in the tool. Every item is checked **again just before it is deleted**; one that changed since the list was made is left and counted. The files of the current run are never listed. The window keeps its own `logs\gui` folder (30 days). The console has no Cleanup page: it is a command-line action.

### Data handling

**What is written, and where.** The tool writes personal and access-control data about the people in scope, in clear text unless you turn on [the protection of the files at rest](#protection-of-the-files-at-rest-optional).

| Where | What it holds | Who should read it |
|---|---|---|
| `Backups\Batch-*` (backup, journal, proof) | **every attribute of every object of the batch**, as Active Directory returned it, with the two security descriptors of each object (`nTSecurityDescriptor`, `msExchMailboxSecurityDescriptor`) and the lists of holders of the shared mailboxes | the operators only |
| `Backups\Outbox`, `Backups\Inbox`, the transfer packages and the retention proofs | the same batches in a zip file; a proof names the objects (GUID, UPN) | the operators only; the channel is yours |
| `logs\` (log, transcript) | names, addresses, DNs and values of the objects, and the run settings; the transcript can hold more when `-Verbose` or `-Debug` was on | the operators, and the people who audit |
| `reports\` (HTML, CSV, global report) | one row per object and the **permission map of the shared mailboxes** (who has FullAccess, SendAs, SendOnBehalf) | the operators, and the people who decide |
| `logs\gui\` | the effective settings of the runs started from the console | deleted by the tool after 30 days |
| The Windows event log | identifiers and counts only, no name | whoever reads your event log |

**Protect them.** Keep `Backups`, `logs` and `reports` on a volume that your disk encryption protects (BitLocker or your own product), with read access limited to the operators (the tool creates them private: keep that, [chapter 5](#5-installation)). Back them up with **your own backup product, with its own encryption**, and never copy them to a share that ordinary users can read. When you want the tool itself to protect the backups and the packages, use `Storage.Protect` ([chapter 6](#protection-of-the-files-at-rest-optional)).

**How long to keep them.** Keep a batch until the rollback is finished **and verified**: the backup is the only way back. Then archive it as your policy says, or delete it: `-Action Cleanup` lists the finished batches, the old logs and the reports, and deletes them only when you type the word ([Cleaning up](#cleaning-up)). The tool deletes by itself only its own temporary files (the preview folder, the temporary folder of the Exchange Online child process, and the `logs\gui` folder of the window after 30 days); nothing else is ever deleted without your word. Set `Retention.ProofMaxAgeHours` to the length of your disaster window (default 24) so that a retention proof does not outlive it.

> [!NOTE]
> **Data protection.** The organisation that runs the tool is the **controller** of the data that the tool extracts and stores: the backups, the permission reports and the packages are personal and access-control data about its staff, and the purpose and the retention are for the organisation to decide and to justify (its register of processing, its disaster recovery plan). A tool that keeps every attribute of an object is more than a log of administrative actions. The project, for its part, receives nothing: the tool has no telemetry and sends no data to its author.

### Batch size

A batch of **5,000 objects** is supported. The checks that grew with the square of the batch (the backup fingerprint recomputed for every write, the searches of the whole batch for each object, the console reading every batch file at every refresh) are gone: what is done for one object costs the same in a batch of 50 and in a batch of 5,000.

- The backup is written once and read back once in full (the same pass validates the file and compares it with what was captured), with the SHA-256 of its files. Writing and reading the data-only CLIXML is the work that remains and it is linear: about 0.2 s per object for the whole backup, measured on a loaded workstation with synthetic users of 45 attributes (an object of your directory with more attributes costs more). Plan on roughly 18 minutes for the backup of 5,000 objects, and about 8 minutes each time a server reads the batch for the first time (the cloud server, Finalize).
- Each write checks the fields of the backup, the record of the object and the length and last write time of the files; the complete check runs when the backup is read, after every 200 such checks and before the AD proof is written. The AD proof is read in full once per run by the cloud phase; each permission grant then costs a comparison of stamps.
- The Active Directory part, the Entra Connect wait and the Exchange Online wait are not made faster by this: the AD part reads and re-reads each object several times (each write is preceded and followed by a read of the object), and the Entra Connect and Exchange Online waits are those of the services. The licence group is not read in full for each object: whether an object is a member comes from its own memberOf attribute, and a group of thousands of members is read once for the objects of a run. On the synthetic data, planning takes about 0.05 s per object, the AD part about 0.2 s per object after the backup (about 18 minutes for 5,000 objects), and reading the AD proof and the per-object checks of the cloud phase about 14 minutes for 5,000 objects.
- The console keeps what it read of each batch file while the file and its `.sha256` file are unchanged, so a refresh costs a listing of the folder. A reload after a new batch reads that batch only. A failure to read a file (a lock) is never kept, and the **Reload** link forgets everything the window kept about batch files and CSV files.
- The bounds that remain: a transfer package is refused above 2 GB for one entry and 4 GB in all (with the message *too large*); a phase keeps at most 200,000 objects and 1,000,000 journey lines, and drops no error or warning; the global report holds every object, every journey line and every error and warning, and names in a card what a limit left out; one events file, and all the events files of one report together, are at most 96 MB (measured on synthetic data: an events file of 50 MB, 141,000 lines for 5,000 objects, is read in about 50 s with 1.2 GB of memory, and the whole global report takes about 105 s and 3.3 GB; the memory is about 65 times the size of the events files, so the limit keeps the report within about 6 GB); a PhaseData file is read up to 256 MB (the writer keeps at most 64 MB) and the PhaseData files read for one report at most 256 MB together (a file that would pass it is not read: the report says so and gives the command to run again after the files of other batches are moved out of the batch folder). A Convert that sent permission grants (phase Cloud or Both) ends its grant work with one complete check of the backup.
- The global report, measured at 5,000 objects with 12 journey lines each (synthetic data, one workstation): writing the phase data takes about 20 s (2.8 MB for the header and the objects, 14 MB for the events file), and the report about 52 s (the model, a page of 0.6 MB and three CSV files of 1.6 MB, 15 MB and 0.03 MB). Version 3.1.4 took about 16 s and 84 s for a page of 18 MB with one table row for each journey line. In the browser the page keeps about 1,300 elements whatever the number of objects (at most 200 grid rows, 100 error rows and 100 journey rows), and decodes its data in a fraction of a second.
- `tools\Measure-PraScale.ps1` times these steps on synthetic data (no directory, no tenant, no network): `pwsh -File .\tools\Measure-PraScale.ps1 -Count 5000`. Run the heavy steps (`BackupSave`, `AdBatch`, `ProofImport`) with a smaller `-Count` first: they take hours at 5,000.

# Part IV · Maintain

<!-- icon: layers -->
## 11. Inside the tool

> **In short:** For developers: the order of the steps and the safety rules that no option can skip.

### Execution flow

```flow
terminal | Invoke-PraRemoteMailbox | action, mode, phase
arrow | PRA.Common | config, audit, console
directory | PRA.Directory | plans, backup, AD writes
arrow | PRA.Backup | CLIXML capture
cloud | PRA.Cloud | EXO, Graph, grants
```

The run state is one hashtable, the **context** (`$context`), created by the entry script and passed to every function: configuration, mode, the result rows, the run errors (`Issues`), the files produced, the current step, and two callbacks: `Approval` (ShouldProcess before every write) and, in the cloud phase, `AssertCloudAuthorization` (re-reads the AD proof before every Exchange Online grant).

### The safety contract

1. **Read everything, then write.** Every object of the batch is read and planned before the first write.
2. **Backup before the first write**, for the whole batch: typed JSON (what Recover restores), data-only CLIXML (every AD value), SHA-256, private folder, new files only, then **re-read and compared** with the plans. A failure at the 13th object stops before any write.
3. **Before each write**: no previous error, Apply mode, approval, backup unchanged (for each write: the fields of the backup in memory, the record of the object, and the length and last write time of its three files; the complete check, every record and the SHA-256 of the files, runs when the backup is read, after every 200 such checks and before the proof is written), and the object **re-read**: same `uSNChanged`, same DN, same values as in the backup. After each write: re-read of the expected values.
4. **First error = stop**: no next object, no sync, no cloud write, no automatic rollback. The journal records `Started` before and `Applied` after every write.
5. **Proofs**: the State file lists the objects verified; the cloud phase, Finalize and the sync refuse a batch without a valid proof, and Finalize refuses an object changed since the proof. One change is accepted: the writeback of Entra Connect, when the `X500:` addresses of `proxyAddresses` are the only difference from the list of the proof and every other managed attribute is as the proof left it (the list of kept addresses is then computed again).
6. **A cloud error is never "absent"**: deprovisioning is confirmed only when Exchange Online returns no mailbox **and** a MailUser recipient (for a shared mailbox, also a plain account: `User` or `DisabledUser`, read with `Get-User`; Exchange Online can leave a deprovisioned shared mailbox in that state). Only then are the shared mailboxes restored on-premises.
7. **Preview and Check never write** (AD, Entra Connect, Exchange Online); they still write their log, transcript and report.
8. **Strings are compared ordinally.** On PowerShell 7 (.NET, ICU) the usual comparison operators ignore zero-width and control characters (`"a" -ceq "a<U+0001>"` is true). Every comparison that guards integrity, identity or authorisation (hashes, GUIDs, `Environment`, `Operation`, file names, the `RawFormat` marker, codec type and XML names, trustees, the typed confirmation) is ordinal; a character that does not belong refuses the object instead of matching it. Ordinal does not mean case sensitive: every value an operator types or picks (parameters, configuration values, CSV columns and values, group, batch, folder and package names, addresses, `Environment`) ignores the letter case; hashes may be written in either case, and the case of the `SMTP:` prefix keeps its meaning (primary address). See the pitfalls table ([chapter 12](#12-modifying-the-tool)) and the limitations note below.

**Limitations of the ordinal comparison.** The ordinal rule applies to the runtime files of the package; the tests, the tools and the display-only sorts (lists shown in the window, the OU picker) keep the usual operators. `ValidateSet` still uses the culture comparison: the entry script and the window request refuse a value that has no ordinal match. Lists that the tool writes in a canonical order (permission holders, multi-valued attributes, batch order) are now sorted ordinally (upper-case before lower-case, by UTF-16 code unit), which can differ from the order written by 2.x under Windows PowerShell 5.1; the comparison of two states sorts both sides, so old backups still compare equal. Regular expressions are anchored with `\z` (not `$`, which also accepts a trailing line feed).

### Code map

| File | Content |
|---|---|
| `Invoke-PraRemoteMailbox.ps1` | Parameters, context, the four actions step by step, batch resolution (`Get-PraBatchFile`), one confirmation (`Confirm-PraApply`), Finalize package (`Save-PraFinalizePackage`, `Get-PraFinalizeInput`), the transfer package at each handover (`Publish-PraTransferPackage`) and its import by `-Batch <zip>` (`Resolve-PraTransferPackagePath`), the plan of steps, next-step hints. |
| `PraRemoteMailbox.psd1`, `PraRemoteMailbox.psm1` | Module manifest (`ModuleVersion`, `GUID`, `PowerShellVersion 7.6`, explicit `FunctionsToExport`, no wildcard) and root module (package check, then `PRA.Common` and `PRA.Directory`). `PRA.Cloud` stays on demand (Graph before Exchange Online in the dedicated process) and `PRA.Gui` is for `-Gui` only. |
| `module\PRA.Common.psm1` | 1 console theme · 2 console and log (`Write-PraBanner/Step/Item/Log/Summary`) · 3 configuration (`Import-PraConfiguration`, defaults = list of valid keys; `New-PraEffectiveConfiguration` writes the effective copy of one run) · 4 audit (log + transcript) · 5 results (`Get-PraOutcome`, CSV/HTML, `Complete-PraRun`) · transfer packages (`New-`, `Get-` and `Import-PraTransferPackage`: ZIP, manifest, verification before any write) · events (`Write-PraEvent`, `Write-PraProgress`). |
| `module\PRA.Directory.psm1` | 1 receipts and files · 2 directory reads (`Get-PraTarget`, `Get-PraUser`) · 3 attribute states and before/after display · 4 shared permissions from AD · 5 plans (`New-PraPlan`) · 6 backups and proofs · 7 writes (`Invoke-PraAdBatch`) · 8 Entra Connect (`Invoke-PraSync`). |
| `module\PRA.Backup.psm1` | Data-only CLIXML codec (write, stream-validate). |
| `module\PRA.Cloud.psm1` | Exchange Online worker (fixed commands, identity checks), sessions, pre-check, cloud phase (polling, grants), retention check. |
| `module\PRA.Gui.psm1`, `module\PRA.Gui.xaml` | The console: five pages (layout and Fluent theme in the XAML), real prerequisite detection, run settings and their effective configuration, task and batch/package lists, preview guard, confirmation, child-process supervision (cloud child: own console, `STARTUPINFOEX` with a handle list so that only its three pipe ends are inherited), and the run model built from the `PRA_EVENT_FILE` events (`plan`, `step`, `item`, `progress`, `result`). Notifying rows are `ExpandoObject`s: no compiled helper type. |
| `module\PRA.Gui.Directory.ps1` | Read-only OU list for the window, run in a separate PowerShell 7 process (AD only, no write). |
| `module\Test-PackageIntegrity.ps1` | Package verifier, run by the entry, the root module, every module and the GUI helper before they do anything. |

Environment variables read by the tool (all optional):

| Variable | Use |
|---|---|
| `PRA_ICONS` | `Emoji`, `Symbols` or `Ascii`: force the console icon set (the window sets `Ascii` for its child). |
| `PRA_ANSI` | `1`: colours as ANSI sequences (console captures for the documentation). |
| `PRA_EVENT_FILE` | Path of the JSONL event file; set by the window, it makes the engine emit start, plan, step, item, progress, summary and result events (the console builds its steps, waits and next steps from them). |
| `PRA_STOP_FILE` | Reserved name, **not read by the engine** in this version; the window removes it from the child's environment so that an inherited value can never matter. |

<!-- icon: wrench -->
## 12. Modifying the tool

> **In short:** For developers: where to change the code to manage one more attribute, another address or a new check.

The rule: **change the plan, never the guards.** The backup, the re-reads and the proofs work for any attribute listed in the plan.

### Manage one more AD attribute

1. Add it to `$script:AttributeKinds` in `PRA.Directory.psm1` with its type (`String`, `MultiString`, `Bytes`, `Bool`, `Int`, `Long`).
2. Set its target value in `New-PraPlan` (branch `Convert`, and `Deprovision` if needed). Recover restores it automatically from the backup.
3. Old batches do not contain it: `Assert-PraStoredRecord` refuses them for Recover. Decide explicitly (new backup schema, or keep old batches on the previous version).
4. Add a gate test ([chapter 13](#13-testing-a-change)) with a synthetic user having and not having the attribute.

### Change the routing address or the recipient types

`Get-PraRoutingAddress` (routing) and the `Convert` branch of `New-PraPlan` (types). Keep `msExchRemoteRecipientType` of shared mailboxes at 97/99: 100/102 mean "already migrated" and are refused.

### Add a cloud check

In `Invoke-PraCloudPhase` (`PRA.Cloud.psm1`): add the fact in `Get-PraGraphFact` or in the worker (`Mailbox`, `Recipient`), then include it in `$mbok` / `$licok`. A new Exchange Online **write** must go through `Invoke-PraPermissionGrant` (approval, proof, journal, one call, bounded re-read).

### Change the console or the report

Texts and icons: `PRA.Common.psm1`, region 1-2. The HTML report: `templates\Report.template.html` (markers `{{...}}`; the data is written by `Write-PraReportHtml`, which fills `{{DATA}}`; no change of the data format without changing the viewer script). The template is covered by the package integrity check. The CSV columns: `$script:RowFields`.

### PowerShell pitfalls met during the build

| Pitfall | Rule |
|---|---|
| The Windows PowerShell 5.1 transcript (2.x) wrote every `Write-Host -NoNewline` piece on its own line (kept as a rule: the transcript stays readable in every host) | one `Write-Host` per line, one colour per line (`Write-PraHost`) |
| PowerShell 7 on .NET (ICU) compares strings with the culture collation, which ignores zero-weight characters: `-eq`, `-ceq`, `-ne`, `-cne`, `-in`, `-cin`, `-contains`, `-like`, `switch`, `Group-Object`, `Select-Object -Unique`, `Sort-Object`, `.StartsWith(string)`, `.EndsWith(string)`, `.IndexOf(string)` and hash tables built on a culture comparer treat `"a"` and `"a<U+0001>"` as equal. Regular expressions, `.Contains(string)`, `[string]::Equals` and the default `Dictionary` / `HashSet` are ordinal. | for a hash, an identity, a name or a mode: `Test-PraOrdinalEqual`, `Test-PraOrdinalIgnoreCaseEqual`, `Test-PraOrdinalIn`, `Get-PraOrdinalSorted`, `Get-PraOrdinalUnique` (`PRA.Common`) or an explicit `[StringComparison]::Ordinal` / `OrdinalIgnoreCase`; never `-ceq`, `-cne`, `-cin`, `-cnotin` (a test refuses them in the runtime files) |
| `GetNewClosure()` copies the variables of the current scope, including parameters with validation attributes (an empty `[ValidateSet]` parameter throws) | create closures inside a small function (`New-PraApprovalCallback`) |
| `ShouldProcess` reads `$ConfirmPreference` of the calling scope | the approval closure sets it from `$context.ConfirmPreference` |
| App-only Exchange Online sessions report the organisation domain as `TenantID` | the session guard accepts `Cloud.Organization` + `AppId` |
| `Import-Module ActiveDirectory` creates an `AD:` drive on a default DC | `$env:ADPS_LoadDefaultDrive = 0` before the import |
| Files without BOM are read as ANSI by Windows PowerShell 5.1 (the BOM also makes an accidental run under 5.1 stop at `#Requires` with a readable message) | every `.ps1/.psm1/.psd1` is UTF-8 **with BOM** (checked by the gate) |
| `ConvertFrom-Json` of PowerShell 7 turns ISO 8601 strings into `[DateTime]` (`CapturedUtc`, `CreatedUtc`, `Utc`), so the byte-exact comparisons of the proofs fail | every read goes through `ConvertFrom-PraJson` (`-DateKind String`, PowerShell 7.6); a test refuses any other `ConvertFrom-Json` in `package\` |
| `[IO.Directory]::CreateDirectory(path, security)` and `GetAccessControl(path)` do not exist on .NET | `[IO.FileSystemAclExtensions]::Create` / `GetAccessControl` on a `DirectoryInfo` (the folder is still created with its private ACL) |
| `Export-Csv -Encoding UTF8` writes no BOM in PowerShell 7 (Excel then reads the `;` CSV as ANSI) | `-Encoding utf8BOM` for the CSV report |
| `Get-ADUser -Identity` does not search the UPN | exact, escaped LDAP filter (`Get-PraUser`) |
| With `-ErrorAction Stop`, Windows PowerShell 5.1 writes a `TerminatingError` line in the transcript even when the error is caught and expected (e.g. "No permissions were found" before a FullAccess grant) | read an expected error through `-ErrorAction SilentlyContinue -ErrorVariable` and check every record; anything else is thrown |
| `Get-EXORecipient -UserPrincipalName` answers an absent object with HTTP 404 (`ManagementObjectNotFoundException`), not with an empty result | only that exact answer, for that exact UPN, means "absent" (`MissingRecipient`); any other error stops |
| Exchange Online assemblies stay loaded in the console after a run; Microsoft Graph loaded later fails (`GetTokenAsync ... does not have an implementation`) | Graph is connected before EXO within a run; between runs, a clear message asks for a new window |

<!-- icon: beaker -->
## 13. Testing a change

> **In short:** The test gate runs without a directory or a tenant. Run it after every change.

### The gate (no directory, no tenant)

```powershell
pwsh -NoProfile -File .\tests\Invoke-TestGate.ps1   # in the repository; tests and tools are not part of the package
```

It checks every file (parse, UTF-8 BOM, help), runs PSScriptAnalyzer (PowerShell 7 compatibility profiles), then the Pester suites `tests\PraRemoteMailbox.Tests.ps1`, `tests\PraRemoteMailbox.Gui.Tests.ps1`, `tests\PackageIntegrity.Tests.ps1`, `tests\PraReport.Tests.ps1` and `tests\PraDocumentation.Tests.ps1` (the documentation suite checks pictures, names, the Graph scope and readability; the integrity logic on a controlled copy where only the signature call is substituted, plus the real package, which fails closed unless every file carries the valid owner signature): synthetic AD and ADSync modules, a synthetic cloud barrier, the **real** entry script in a separate PowerShell 7 process, and the WPF window without live connections. It proves in particular: no write before the complete backup, stop at the first error, no write in Preview/-WhatIf, no Apply without confirmation in a non-interactive process, memory bounds with 13 shared mailboxes × 500 trustees, proofs and Finalize packages, GUI phase/command boundaries and preview invalidation. Evidence: `tests\evidence\gate\<date>\` (`RESULT.txt`, `gate-result.json`, Pester XML).

Requirements: Pester 5 or later and PSScriptAnalyzer 1.25.0 (machine-wide modules). Every test is mandatory: a skipped or missing test fails the gate.

Release 3.0.0 (2026-11-05, signed and timestamped, PowerShell 7.5+): **764 tests, 764 passed**, 0 analyzer error, about 80 minutes under `pwsh` 7.6 (the analyzer lists 1263 non-error diagnostics, among them the 7.5 additions that the PowerShell 7.0 profiles do not know). The gate of 2.3.0 under Windows PowerShell 5.1 was 506 tests; the extra tests are the PowerShell 7 engine, the review fixes, the 54 tests of the ordinal comparisons (tag `Ordinal`), the replay of the 2.2.0 fixtures and the 25 tests of the documentation (`tests\PraDocumentation.Tests.ps1`: pictures, private names, permissions against the code, readability of the user guide).

Release 2.3.0 (2026-11-03, unreleased source, working tree **not yet signed**): **506 tests, 506 passed**, 0 analyzer error; the native-state test accepts the fail-closed state of the unsigned package. Run the gate from a Windows PowerShell whose `PSModulePath` does not start with the PowerShell 7 module folders (the tests start `powershell.exe` children that inherit it).

Release 2.0.0 (2026-10-01, OPS01): **279 tests, 279 passed**, 0 analyzer error, about 12 minutes — evidence `tests\evidence\gate\v2.0.0-release`. The only analyzer warnings on the delivered files are expected: `Write-Host` in the console module (14, by design) and `ConvertFrom-Markdown` in the documentation builder (6, PowerShell 7 tool). Compared with the 325 tests of 1.3.6, the 61 combinations of the removed path options (`-BackupFile`, `-StateFile`, `-LogPath`, `-TranscriptPath`, `-ReportDirectory`) are replaced by 9 tests of `-Batch` and of the confirmation.

### The documentation and its pictures

Two guides: the **user guide** (PraRemoteMailbox-UserGuide.md, plain words, one picture per step) and this **reference guide**. Both are built into one HTML file each, with a light and a dark theme:

```powershell
pwsh -NoProfile -File .\tools\New-DocumentationImages.ps1   # every picture, then the two HTML guides (needs Microsoft Edge)
pwsh -NoProfile -File .\tools\Build-Documentation.ps1       # only the HTML guides (the pictures are embedded)
```

No picture is drawn by hand. `tools\New-DocumentationImages.ps1` rebuilds them all from the repository: the **console** is the real window (PRA.Gui.psm1) driven against a synthetic engine (`tools\DocumentationImages\Show-ConsoleScreens.ps1` and `StubEngine.ps1`), with numbered callouts on what the operator clicks; the **reports** come from the real report code on synthetic phase data; the **diagrams** use the CSS of the built guides. The data is synthetic only (contoso.com, SRV-PRA01, CONTOSO\pra.operator, D:\PRA\PraRemoteMailbox, D:\PRA\Backups); the console harness stops if a real machine name, user name or local path reaches a window. **Run it again after any change of the console, of the reports or of the guides**, then commit the pictures with the guides. The suite `tests\PraDocumentation.Tests.ps1` checks that every picture used exists, has an alternative text and is in the integrity inventory, that no real name appears, that the documented Graph scope is the one of the code, and that the *Start here* part of the user guide stays short and simple.

### The lab campaign

After a change of the engine, repeat the campaign of [annex B](#annex-b--lab-test-campaign-2026-09-30) on the lab: Preview, Convert Apply (users + shared), Check, Recover on two servers (AD, Cloud with Finalize package, Finalize), plus a Recover of a batch written by the previous version.

# Annexes

<!-- icon: lifebuoy -->
## Annex A — Troubleshooting

> **In short:** The message you see, its cause, and what to do. The [user guide, chapter 7](PraRemoteMailbox-UserGuide.md#7-when-something-goes-wrong) (file `PraRemoteMailbox-UserGuide.html`) has the same in plainer words.

| Message | Cause | What to do |
|---|---|---|
| `Configuration: unknown setting X` | typing mistake or setting of another version | compare with [chapter 6](#6-configuration) |
| `Security.RequireProtectedFolders is on and N location(s) are not protected` | the option of [chapter 6](#6-configuration) is on and a folder of the tool can be changed or read by other accounts: the Apply stopped before it wrote anything | run the `icacls` commands of the message in a window opened as administrator, then start the same command again; or turn the option off |
| `Folder permissions: …` (warning) | other accounts can change or read a folder or a file of the tool | run the `icacls` command of the warning (every location is in the log), or list your own administrators in `Security.AcceptedWriterSids` |
| `The file '…' is protected and this run cannot read it` | the file was written with `Storage.Protect` and this run has not its key | the message says which: the certificate with the thumbprint it names and its private key (in `CurrentUser\My` or `LocalMachine\My` of this account), `Storage.KeyFile` set to the key file that protected it, or the passphrase (type it, or `-ProtectPassphrase`). A run does not need `Storage.Protect` to read; it needs the key |
| `The file '…' cannot be opened: the passphrase or the key file of this run is not the one that protected it` / `… was changed or damaged (its authentication tag does not match)` | another passphrase or key file, or a file that was changed, cut or damaged | give the right key; copy the file again from its source (the `.sha256` file tells whether the copy is the one that was written); a file that fails its tag is never used |
| `The file … is not readable with the current key: it is left out of the search for the batch of an object` | a search of the backup folder (the batch of an object, the Recover that rolled a batch back) met a protected file and this run has not its key | give the run the key that protects it (`Storage.KeyFile`, the certificate with its private key, or `-ProtectPassphrase`) and run again: a batch that only that file proves can be missed until then |
| `The private key of the certificate … cannot be exported` | a warning: the certificate works, but its private key exists only on this computer | create a certificate with an exportable key and keep a copy away from the backups (the warning gives the commands), or use a key file |
| `Storage.Protect = Certificate, but the certificate … is not in CurrentUser\My or LocalMachine\My` / `has no RSA key` / `has no private key available to this account` | the certificate of the setting cannot protect or read files here | import the certificate with its private key for this account, or fix the thumbprint; an Apply stops before it writes anything |
| `N file(s) cannot be compared with the originals kept on this server: a protected file cannot be read with the key of this run` | the Finalize found protected files that this run cannot decrypt: they are not known to differ | give the run the key (see above); with `Transfer.RequireLocalOriginal` the Finalize is refused until then |
| `Package integrity: reparse point that is not accepted (tag 0x…)` | the package is behind a junction, a symbolic link or a mount point, or a type of reparse point that the tool does not know | install the package in a plain folder, or in a OneDrive folder whose files are downloaded |
| `Batch <id> not found under ...` | the batch folder is not in `Storage.BackupFolder` | copy the whole `Batch-...` / `Finalize-...` folder there, or give the path of the JSON file |
| `Recover stopped before any change: the retention policy does not hold N mailbox(es) and M could not be checked` | the retention check before a Recover ([chapter 6](#retention)): a mailbox that carries the retention tag is not held by the policy, or Exchange Online could not be read, or `Retention.PolicyGuid` is empty | nothing was changed. Run the read-only `-Action Check -Batch <id> -Expect Retained` (the Next steps give it), fix the policy or the `PolicyGuid`, and run the Preview again. To go on anyway for one run, add `-AcceptRetentionRisk` to the Apply |
| `No retention proof stands in for the check: …` (warning of a Recover, AD part, on a server that cannot ask Exchange Online) | the proof written by the Check on the cloud server is missing, older than `Retention.ProofMaxAgeHours`, dated in the future (the clocks of the two servers differ), of another batch, copy of the batch file, Environment or policy, damaged (its SHA-256 does not match its `.sha256` file, an entry is not valid, an object is listed twice), or does not cover every object | run the `Check -Batch <id> -Expect Retained` of the Next steps on the cloud server, copy the two `RetentionProof-…` files to `Backups\Inbox` of this server, then run the Preview again. `-AcceptRetentionRisk` is the last resort |
| `N file(s) differ from the originals kept on this server, which holds the batch they name: …` or `N file(s) have no original on this server …` (warning) | a file that the AD server wrote itself and that the Finalize loads is not identical, by content, to the original kept in `Backups\Batch-*`, or this server holds no such original | compare with the `Batch-*` folder it came from, check the fingerprint with the other server, or copy the package again; `Transfer.RequireLocalOriginal` makes both a refusal |
| `The AD proof does not match this Convert backup` / `The AD proof does not match its backup` | a backup or a package was changed after the proof was made (even with its checksums made again), or the proof belongs to another batch (when a package is being read, what the run extracted is taken back, as long as another run has not used those files, and nothing else stays in the backup folder) | do not use these files: copy the transfer package again from the server that wrote it and compare its fingerprint with the one that server printed; for a batch folder that was not read from a package, restore the folder from a copy that you trust |
| `Transfer package: the folder … already exists and is different from the package: refused` | a folder of the same batch is in `Backups` and is not this package (an import that an older version refused, the older package of the same batch that this server imported before the other server finished the batch again, a copy by hand) | the message gives the path of the folder and the Next steps give the `Move-Item` command that moves it aside (nothing is deleted), then the command to run again; the new package carries the whole batch |
| `Transfer package: … already exists in the Outbox folder and is not replaced: …` (a warning; the Next steps fall back to the copy of the folder) | a run that finishes a batch again found at the name of its package a file that is not proved to be a package of the same kind, `Environment` and batch (damaged, another batch whose ID starts the same, a package of another `Environment`, or a protected package that this run cannot read) | nothing was changed; move the file, its `.sha256` file and its `.auth` file out of `Backups\Outbox` (keep them as evidence), then run the same command again |
| `Transfer package: the folder … could not be put in place: another program (often the antivirus) holds a file of it. Nothing was imported. Run the same command again.` | the import wrote the folder of the package in a private staging folder, and the last step, which gives it its final name, was refused for about 10 seconds because a program holds a file of it (an antivirus that scans what was just written); the step is tried again about ten times with growing waits (only for access denied, sharing violation and lock violation), and never when the destination exists | nothing was imported and the staging folder is swept by a later import; run the same command again, or ask for the folders of the tool (`Backups`) to be excluded from the real-time scan |
| `Transfer package: … could not be replaced (…)` | the older package is open in another program, or the folder refuses the change | the older package and its `.sha256` file are still in place; close the program, then run the same command again |
| `This package replaces the one that an earlier run wrote for this batch` (warning) | a batch was finished again after a run that had already written its package (the first run writes it even when the sync failed) | replace every copy of the earlier package on the other server (`.zip`, `.sha256`, `.auth`) by the new files, and never keep both |
| `The fingerprint of this package is …, not the one given with -ExpectedFingerprint` | the package that was read is not the one the other server announced | copy it again from the server that wrote it; the fingerprint to expect is in its Next steps and log |
| `This … records another tenant (or domain) than this run knows` (warning) | a backup, package or proof made for another tenant or domain | check the server and the configuration file; `Transfer.RequireSameDomain` makes it a refusal |
| `The batch changes the membership of the licence group …, and Licensing.GroupDN of this configuration is …` (warning) | the batch names a licence group (or retention tag, or domain controller) that is not the one of the configuration | read the group with the command of the message; correct the configuration or use the right batch; `Transfer.RequireConfigMatch` makes it a stop |
| `… has no .auth file`, `… does NOT match` (warning) | the shared secret is on and the file has no valid `.auth` file | copy the `.auth` file next to it; check that both servers use the same passphrase or key file; `Transfer.RequireAuthentication` makes it a refusal |
| `Retention.RequireLiveCheck is on: …` | the run could not ask Exchange Online and no proof is read | set the certificate sign-in, or run at a console without `-Force`, or turn the setting off |
| `N of the M object(s) changed since this batch left them` (warning) | a Recover found attributes that are neither as the Convert left them nor as they were before it (an address added during the disaster, a later Convert of the same object) | read the PLANNED values of the objects named above: the saved values are put back over what is there now. Nothing is blocked |
| `The Convert batch used by this Recover is not in ...` | cloud phase of a Recover without the original Convert batch | copy the `Batch-<convert id>` folder too |
| `Batch ... is a Convert batch: the cloud phase of a Recover needs the batch printed by its AD phase` | wrong ID | use the ID printed by `Recover -Phase AD` |
| `EntraConnect.Sync = $true but the ADSync module is not on this server` | AD part not on the Entra Connect server | set `EntraConnect.Server`, or run on the Entra Connect server, or `Sync = $false` |
| `Entra Connect sync will not be possible: this account has no right on X ...` | the check made before the first AD write was refused: the account cannot open a remote session on X, or cannot use `ADSync` there | give the account **Remote Management Users** (or **Administrators**) and **ADSyncOperators** on X, or set `EntraConnect.Sync = $false` and synchronise by hand. Nothing was changed |
| `Entra Connect sync will not be possible: X does not answer to PowerShell remoting` | wrong name in `EntraConnect.Server`, WinRM (TCP 5985) closed, firewall | fix the name or the access (`Test-WSMan X` shows the network part only). Nothing was changed |
| `AD is changed and verified. The Entra Connect sync did not run: ...` (Pending, exit code 2) | the check passed, then the cycle failed (right removed, server down, timeout, scheduler suspended); the Next steps give the first line of the message, the full technical message is in the log. For a suspended scheduler: run `Set-ADSyncScheduler -SchedulerSuspended $false` on the Entra Connect server, then the delta sync |
| `The RSAT ActiveDirectory module is not installed on this server: ...` | the AD part was started on a server without the RSAT feature Active Directory module | install the RSAT feature, or run the AD part on a server that has it | do not convert again: run a delta sync on the Entra Connect server, then carry the package (or `-Phase Cloud -Batch <id>`) as the Next steps say |
| `<account> is already converted by batch <id> (it is a remote mailbox now)` | a Convert was started again for an object that the batch `<id>` already converted | nothing is converted. To finish that batch (sync + package) run the command given in the Next steps: `-Action Convert -Phase AD -Mode Apply -Batch <id>` |
| `This batch has no AD proof (State file) ... cannot be finished from here` | `-Phase AD -Batch` on a batch that stopped before its first verified object (or a batch of an old version): no object of it is proven | nothing is finished from here. Put back what the batch changed with `-Action Recover -Batch <id>` (Preview first), then run a new Convert |
| `<n> object(s) of this batch were not converted by it (it stopped at its first error)` (warning; the objects are `Skipped`) | `-Phase AD -Batch` or `-Phase Cloud -Batch` of a **partial** batch: its AD proof lists only the objects verified before the first error | the converted objects are continued. For the others: fix the cause, then run a new Convert for those objects only (with `-CsvPath`, list only them), or roll the batch back (`-Action Recover -Batch <id>`, Preview first). The Next steps give the commands |
| `Convert batch <id> cannot be resumed: Recover batch <id> already rolled back objects of it` | `-Phase AD -Batch` or `-Phase Cloud -Batch` on a Convert batch that a Recover already rolled back | nothing is changed. To convert objects again, start a new Convert; to see what the rollback left, `-Action Check -Batch <recover id> -Expect Deprovisioned` |
| `Stopped at step ...: the run was interrupted before it finished (Ctrl+C, a closed window or a stop of the host)` (`RESULT: FAIL`, exit code 1) | the run was stopped from outside | read the Next steps: they continue the batch (or say how to undo it); what the run did is kept |
| `<mailbox>: <n> shared mailbox permission(s) not granted by the settings ... - to grant by hand: FullAccess <user>; ...` (warning, *done with warnings*) | the batch carries permissions that the settings in force do not grant: a batch written before 3.2.0 on a server whose configuration grants less, or a batch converted with settings that grant none | grant the listed permissions by hand (`Add-MailboxPermission`, `Add-RecipientPermission`, `Set-Mailbox -GrantSendOnBehalfTo`), or correct the settings and run the cloud phase again. Nothing else is wrong |
| `The shared mailbox permission settings of this server differ from the ones of the batch (...)` (warning) | the cloud server has another `SharedMailbox` configuration than the server that converted | nothing to do: the batch values are used, and the warning names them |
| `<UPN>: the Microsoft Entra ID account with this UPN is not the account synchronised from this Active Directory object (it is a cloud-only account / it is synchronised from another Active Directory object)` | the UPN of the AD object belongs to another account in the cloud: Entra ID gave the synchronised object another UPN, or a cloud-only account had the UPN first | nothing was changed on it, and nothing was read in Exchange Online. Give one of the two accounts another UPN so that Entra Connect synchronises the object under its own UPN, or leave the object out, then run the same command again. A record written by an older version says so: if the tenant uses another source anchor, check the account by hand and set `Cloud.IdentityCheck = 'Off'` |
| `<UPN>: the Microsoft Entra ID account with this UPN is synchronised, but its onPremisesImmutableId ...` | the account is synchronised but carries another anchor than the `objectGUID` or `ms-DS-ConsistencyGuid` of the record, or one that is not the base64 of a GUID: the tenant may use another source anchor (a mail or employee attribute, for example) | nothing was changed. Check by hand that the account is the one of the object, then set `Cloud.IdentityCheck = 'Off'` and run the same command again. Changing UPNs is not the answer here |
| `<UPN>: Microsoft Graph refused to read the Microsoft Entra ID account that confirms this object (HTTP 403)` | the identity check needs `User.Read.All` and the sign-in does not have it | give `User.Read.All` (delegated: the administrator consents; application: add it and grant admin consent), or set `Cloud.IdentityCheck = 'Off'`; run the same command again. Nothing was changed |
| `<UPN>: Microsoft Graph did not accept the sign-in (HTTP 401): the sign-in expired or was refused` | the Graph sign-in expired during a long run, or the certificate or application was refused | sign in again: run the same command again (a refusal of Graph, 401 or 403, stops the run once: ONE error, the objects not reached stay *Pending*, nothing is asked of Graph again) |
| `The sign-out of Microsoft 365 failed (...)` (warning) | a session could not be closed at the end of the run | what the run did is not affected, no object is an error; close a session that is still open with `Disconnect-ExchangeOnline -Confirm:$false; Disconnect-MgGraph` |
| `<UPN>: a shared mailbox permission could not be granted or verified (...)` | the grant step failed (for example a throttled answer after the Add): it is never repeated in the same run | run the cloud phase again later: it reads the permissions first and grants only what is missing |
| `<UPN>: the account synchronised from this Active Directory object is <other UPN> in Microsoft Entra ID, not <UPN>` | the account of the object has another UPN in the cloud | make the UPN in AD and in Entra ID the same, let Entra Connect synchronise, run the same command again |
| `<UPN>: Microsoft Entra ID returned 2 accounts for this UPN` / `... has 2 accounts that carry the source anchor of this Active Directory object` | duplicate accounts in Entra ID | remove the duplicate account, run the same command again |
| `Permissions on <shared mailbox> are not granted. <trustee>: the Microsoft Entra ID account ...` | a trustee of a permission is a cloud-only account or another account than the AD user | nothing was granted for this mailbox. Fix the UPN of the trustee account as for an object, then run the same command again |
| `The Exchange Online recipient / mailbox is not the Microsoft Entra ID account confirmed for this object: <UPN>` | Exchange Online returned another object than the account that was confirmed (the `ExternalDirectoryObjectId` differs) | nothing was changed. Wait for Exchange Online to settle and run the same command again; if it stays, ask for the object in Exchange Online |
| `<UPN>: the Microsoft Entra ID account is found by its UPN only: this object has no Active Directory identity in the record` (warning) | `-Action Check -Identity <UPN>` has no AD read | give the sAMAccountName, or `-Batch`, to have the account confirmed |
| `Microsoft 365 is limiting or not answering this run: the N minute(s) allowed for retries are used up ...` | the retries of the run used up `Cloud.RetryBudgetRunMinutes` (heavy throttling, or Microsoft 365 not answering) | what the run did is kept; the objects not finished stay *Pending*. Run the same command again in a few minutes (Next steps), or raise the budget |
| `<UPN>: Microsoft 365 kept limiting the requests or was unavailable (HTTP 429) and the retry time of this object is used up` | an object used up `Cloud.RetryBudgetObjectSeconds` until the end of the wait | run the same command again in a few minutes |
| `The AD proof of batch <id> is marked partial but cannot be used (...): the journal of the batch decides which objects are rolled back` (warning) | the State file of a partial Convert batch has no `.sha256`, was changed, or is damaged | Recover rolls back the objects that the journal shows as written (a Started or Applied line), and leaves the others alone. Put the original State file and its `.sha256` back to use the proof again |
| `Recover of batch <id> cannot go on: its AD proof is partial but unusable (...) and its journal lists no object that was written` | the same, and the journal of the batch is missing or empty | nothing was changed. The Next steps give the backup file, the Recover of one named object (`-Identity`), and the manual restore: the attributes of the objects are restored by hand from that backup file |
| `Recover of batch <id> cannot go on: its AD proof is partial but unusable (...) and <n> line(s) of its journal cannot be read` | the same, and the journal has a line that is damaged (not JSON, cut short, or without its Operation, Status and Target): it may hide a write, so the tool does not guess | nothing was changed. Name the objects yourself (`-Identity`, Preview first), or restore them by hand from the backup file. A Convert batch whose Recover journal has such a line is refused too (`cannot be resumed`: every object counts as rolled back) |
| `<n> line(s) of the file <csv> name no object of batch <id> (...): they are kept in the new file, check them` (warning) | the CSV of the objects left keeps every line that it cannot match to an object of the batch (for example an identity written as `DOMAIN\account`); a GUID matches in any form (braces, no dashes, any case) | check those lines; the lines of converted objects are left out and counted in an information line |
| `An Exchange Online session already exists in this console` | the console was used for EXO before | open a new PowerShell 7 window |
| `Microsoft Graph: found Microsoft.Graph.Authentication 2.40.0; Microsoft.Graph.Users 2.35.1. The tool needs both in one same version 2.41.1 or later` | the Graph modules installed are too old, or not in one same version (two versions of Graph in one session fail with *Assembly with same name is already loaded*) | run the commands of the message, one per module and both for the same version (`Install-Module Microsoft.Graph.Authentication -MinimumVersion 2.41.1 -Scope CurrentUser`, then `Install-Module Microsoft.Graph.Users -MinimumVersion 2.41.1 -Scope CurrentUser`; `-Scope AllUsers` needs a window opened as administrator). `Install-Module` refuses `-MinimumVersion` with several names. Nothing was changed. The tool imports both modules in that same version. The same text is on the Microsoft.Graph light of the Setup page |
| `ExchangeOnlineManagement: found 3.9.0; the tool needs 3.10.1 or later` | the module is too old | `Install-Module ExchangeOnlineManagement -MinimumVersion 3.10.1 -Scope CurrentUser` (`-Scope AllUsers` in a window opened as administrator). Nothing was changed |
| `Microsoft Graph 2.40.0 is already loaded in this PowerShell session` | an older Graph was loaded earlier in this window | close the window, start the tool in a new PowerShell 7 window |
| `Nothing was changed in AD. This account cannot write to <DC>: run the tool on that domain controller, or with an account that has the rights` | the domain controller refused the first write (for instance the account is `SYSTEM` of another server and `DomainController` names a remote domain controller) | run the tool on that domain controller, or with an account that has the rights ([chapter 4](#4-prerequisites)). The Next steps give the command to run there: the Preview first (with the batch ID, and without the configuration path of this server: the other server has its own), then the same command with `-Mode Apply`. The backup folder written before the refusal holds `NOT-APPLIED.txt`: it is not a batch to continue or to roll back, and is kept as a record |
| `Configuration: Scope.Mode = OU requires Scope.SearchBase: no OU is set` | a conversion (not a Check, not a cloud phase) without any source of mailboxes | fill `Scope.SearchBase` (or `GroupDN`, `CsvPath`) in the configuration file, or give `-Identity`, `-CsvPath`, `-SearchBase` or `-Group`, or set `Scope.Mode = Auto`. Nothing was changed |
| Next steps of a Preview started with a package (`-Batch <package.zip>`) | the Preview extracts nothing into the backup folder | the commands name the package itself (`-Batch '<package.zip>'`): run the same command with `-Mode Apply` |
| `-Action is missing: nothing was done` | the command has no `-Action` | always give `-Action Convert`, `Recover`, `Finalize`, `Check` or `Cleanup` (the tool no longer waits for an answer at a prompt) |
| `Microsoft Graph could not load an assembly in this console` | a module of this window already loaded an assembly that Microsoft Graph needs in another version | open a new PowerShell 7 window |
| `Transfer package: the .sha256 file next to the package is missing. Copy <name>.zip.sha256 from the Outbox folder of the AD server ...` | only the `.zip` was copied | copy `<name>.zip.sha256` from the `Backups\Outbox` folder of the server that wrote the package, into the same folder as the `.zip`, then run again |
| `The Apply would be refused as things stand. First ...` (Next step of a Preview) | the Preview already knows that the Apply will stop (the account has no right on the Entra Connect server, or the cloud modules are missing) | do what the line says, then run the Apply proposed after it |
| `<account>: not in the expected state: no mailbox in Exchange Online yet ...` (Check) | the object is still an on-premises mailbox, or the sync has not run: a Check only reads | run the Convert, or the sync, then Check again. `Check finished: N object(s) not in the expected state. Nothing was changed.` ends the run (the result card says `Check finished - N object(s) not in the expected state`); the technical states are in the log |
| `<account>: Microsoft 365 did not answer (network): <host>. Run again.` | Microsoft Graph or Exchange Online did not answer from this machine (network, proxy, firewall, a moment of unavailability). The technical text of the error is in the log only. A run error is counted as an error (`1 error(s)`), never as `not as expected`, which is only for objects that were read and compared | nothing was changed by a Preview or a Check: run it again (the Next steps give the command). After an Apply of a cloud phase (`-Phase Cloud`), run the same command again: what is done is kept and checked again. After an Apply of phase Both, the AD part is already made and verified and the same command would be refused: go on with `-Phase Cloud -Mode Apply -Batch <id>` (the Next steps give the command, for a Recover too) |
| `The domain controller <DC> does not answer from this machine (Active Directory Web Services, TCP 9389): ...` | the domain controller cannot be reached from this machine (a Check given an account name needs to read AD) | run the tool on a machine that reaches the domain controller, or give the UPN of the mailbox as `-Identity` (no AD read is needed). The raw error text is in the log. Nothing was changed |
| `N object(s) are not yet in the expected state in Exchange Online. If the Entra Connect sync has not run ...` (Next step of a cloud Preview) | the Preview looked once and the objects are not there yet, usually because the Entra Connect sync has not run since the AD changes | run the sync first, run the Preview again, then the Apply |
| `Exchange Online session: wrong tenant (...)` | signed in to another tenant, or `Cloud.Organization` wrong | fix `Cloud.TenantId` / `Cloud.Organization` |
| `uSNChanged changed: the object was modified since it was planned` | someone (or a sync) changed the object between plan and write | run the command again (a new plan is made) |
| `Finalize: use the domain controller of the proof` | `DomainController` differs from the DC of the Recover AD phase | set the same `DomainController` |
| `Expected state not reached (timeout or -Once)` | Exchange Online is slow (provisioning up to 60 min after a sync) | run the cloud phase again later (`-Phase Cloud -Batch <id>`); nothing is granted twice |
| `Permission ... trustees missing in Exchange Online` | a permission holder is not known in Exchange Online (not synchronised) | check that Entra Connect synchronises the holder, or exclude it (`ExcludeTrusteeSamAccountNames`) |
| `Trustee not found in Exchange Online at the pre-check: <upn>` | same, found before any AD write (phase Both) | same; nothing was written |
| `▲ <mailbox>: N permission entries ignored, account unknown in AD (deleted, or from another domain): FullAccess S-1-5-21-...` (warning) | a permission entry of the shared mailbox points to an account that no longer exists ("Account Unknown") | nothing to do: the other holders are granted. To clean the source: SendAs entries in *Active Directory Users and Computers* → account of the shared mailbox → *Security*; FullAccess entries are removed when Exchange is back (`Remove-MailboxPermission`). If the account belongs to **another domain** and must keep its access, grant it by hand in Exchange Online |
| `▲ <mailbox>: X500 missing in Exchange Online: X500:/o=...` (warning) | the cloud mailbox does not carry an older X500 address that the on-premises object had (the `legacyExchangeDN` of the mailbox itself is counted as present). The text says it is not serious: the mailbox works, and a reply to a very old message could bounce (`IMCEAEX`) until the address appears. The conversion itself is done | check that Entra Connect synchronises `proxyAddresses` and `legacyExchangeDN` for the object (a customised or filtered rule, an object not yet synchronised, an empty `legacyExchangeDN`), run a synchronisation, then `-Action Check -Batch <id>`. Nothing is written by the tool |
| `Trustee without UPN` / `Unsupported trustee type` | a holder is an account without UPN, or a contact / computer | give it a UPN, or exclude it (`ExcludeTrusteeSamAccountNames`) |
| `Apply needs a confirmation and this console cannot ask for one` | `-Mode Apply` in a non-interactive run | add `-Force` |

> [!TIP]
> Start with the **summary card**, then the **log** (`[ERROR]` lines, full before/after values with `[DETAIL]`), then the **journal** of the batch to see which write was started and applied.

<!-- icon: check -->
## Annex B — Lab test campaign 2026-09-30

> **In short:** What was tested in a lab, and what is still to replay for 3.0.0.

Lab Active Directory domain (two domain controllers DC01 and DC02, Entra Connect on SYNC01, Exchange servers stopped = disaster), Microsoft 365 test tenant, operator account `CONTOSO\pra-operator`, certificate sign-in. Objects of `OU=PRA-PILOT-OU`: `pra-user04`, `pra-user05` (user mailboxes), `pra-shared02`, `pra-shared03` (shared mailboxes, 3 FullAccess + 3 SendAs each).

All runs were made with the **real** script on `OPS01` (Windows PowerShell 5.1), against the real directory, the real Entra Connect server and the real tenant. Result: **28 runs**: 26 PASS, and 2 runs (T17, T18) that found defects 3 and 4, fixed since and covered by the gate (list below).

| # | Command (short form) | What was checked | Result |
|---|---|---|---|
| T1 | `-Action Convert` (Preview) | plan of the 4 objects of the scope, nothing written, report with "Planned" rows | PASS |
| T2a | `-Action Recover -Batch <1.3.6 batch> -Mode Apply -Force` | backward compatibility: Recover of a Convert batch written by **1.3.6** (`pra-user01`, `pra-shared01`), AD restore + sync + cloud | PASS after fixes 1 and 2 |
| T2b | `-Action Recover -Phase Cloud -Batch <id>` without the Convert batch | clear message naming the missing `Batch-<convert id>` folder, nothing written | PASS |
| T2c | `-Action Recover -Phase Cloud -Batch <id> -Mode Apply -Force` | cloud phase of the 1.3.6 Recover, on-premises restore made inline | PASS |
| T3 | `-Action Convert -Mode Apply -Force` (phase Both) | 2 users + 2 shared, 12 permissions: backup, AD writes and proofs, remote delta sync, licence group, provisioning wait, permissions re-granted and verified. Batch `1d5ac20b`, **10 min 16 s** | PASS |
| T4 | `-Action Check -Expect Provisioned` | the 4 mailboxes are cloud mailboxes, permissions present | PASS |
| T5a | `-Action Recover -Phase AD -Batch 1d5ac20b -Mode Apply -Force` | AD restore, proof, sync; **exit code 2** (cloud phase due). Batch `f4e7a0bd` | PASS |
| T5b | `-Phase Cloud -Batch 1d5ac20b` (negative), then `-Phase Cloud -Batch f4e7a0bd` with a "cloud server" configuration (`DeferOnPremRestore`) | the Convert ID is refused with the right ID to use; cloud phase OK and **Finalize package** `593c9c5f` written | PASS |
| T5c | `-Action Finalize -Batch 593c9c5f` (Preview, then Apply) | package and proof hashes verified, on-premises restore of the shared mailboxes | PASS |
| T6 | `-Action Finalize -Batch 593c9c5f -Mode Apply -Force` (replay) | idempotent: nothing to write, success | PASS |
| T7 | `-Action Convert -Phase AD -Identity pra-shared02 -Mode Apply -Force` | one object, AD part only. Batch `79f5a1e1`, exit code 2 | PASS |
| T8 | `-Action Convert -Phase Cloud -Batch 79f5a1e1` (Preview) | one pass, 3 permissions reported "to grant", no wait, nothing granted | PASS |
| T9 | `-Action Convert -Phase Cloud -Batch 79f5a1e1 -Mode Apply -Force` | provisioning wait, permissions granted and verified | PASS |
| T10 | `-Action Recover -Batch 79f5a1e1 -Mode Apply -Force` (phase Both, one server) | AD restore, sync, cloud phase and on-premises restore inline, **12 min 29 s** | PASS |
| T11 | `-Mode Apply` without `-Force` in a non-interactive process | stops **before the backup** with "Apply needs a confirmation", exit code 1, nothing written | PASS |
| T12 | `-Action Check -Expect Deprovisioned` | the objects are back on-premises | PASS |
| T13 | `-Action Convert` (Preview) | final plan of the 4 objects (run again on 2026-10-01 for the screenshot of [chapter 8](#8-everyday-use)) | PASS |
| T14 | `-Action Convert -Scope SharedOnly` (Preview, 2026-10-01) | only the 2 shared mailboxes; FullAccess / SendAs holders listed under each one, complete lists in the log | PASS |
| T15 | `-Action Convert -Identity pra-shared02` (Preview, 2026-10-01) after giving FullAccess + SendAs to a temporary account, then deleting it | the 2 entries of the deleted account are ignored: yellow line and yellow summary card, `[WARN]` in the log, CSV column `Warnings`, *Warnings* tile and card in the report; exit code 0; the permissions of `pra-shared02` were restored after the test | PASS |
| T16 | `-Action Convert -Identity pra-shared03` (Preview, then `-Mode Apply -Force`, 2026-10-01) after adding on `pra-shared03`: FullAccess for the group `PRA-Shared03-Team` (`pra-user01` + a nested group with `pra-user02`), SendOnBehalf for `pra-user01`, and removing its SendAs in Exchange Online | 9 permissions: the group becomes its 2 users (nested group included) and never gets a right itself; FullAccess **granted** and verified for 5 users, SendAs **granted** and verified for 3; SendOnBehalf already brought by Entra Connect, verified; an independent read of Exchange Online shows the same; **0 `TerminatingError` line** in the transcript. Batch `662e8b6d`, **8 min 48 s** | PASS |
| T17 | `-Action Recover -Batch 662e8b6d -Mode Apply -Force` | AD part and sync OK; at the first cloud check Exchange Online answered 404 "couldn't be found" for the mailbox that was turning into a MailUser: stop, nothing restored on-premises (defect 3) | defect found → fix 3 |
| T17b | `-Action Recover -Phase Cloud -Batch 8995dcbf -Mode Apply -Force`, after removing the T16 test material from the object | refused before any write: "the AD proof is out of date" (the object changed after the AD phase) | PASS (protection) |
| T17c | `-Action Recover -Batch 662e8b6d -Mode Apply -Force` (again) | AD already in the expected state (0 change, no sync), deprovisioning confirmed, on-premises restore (10 attributes) and sync. **4 min 24 s**, 0 `TerminatingError` line | PASS |
| T18 | `-Action Check -Expect Deprovisioned -Identity pra-shared03`, in the same process as T17 | Microsoft Graph cannot load after the Exchange Online assemblies of T17 (`GetTokenAsync ... does not have an implementation`) (defect 4) | defect found → fix 4 |
| T18b | same command in a new process | `pra-shared03` deprovisioned in Exchange Online (MailUser), back on-premises in AD | PASS |

Measured durations: delta sync on the Entra Connect server (remote) about **5 min 30 s**; cloud phase alone 28 s to 61 s once the objects are provisioned.

Defects found by the campaign and fixed in 2.0.0 (all now covered by the gate):

1. With `-Force`, the approval callback of the AD engine still called `ShouldProcess` with `ConfirmImpact High` → "Windows PowerShell is in NonInteractive mode" in the scheduled task, **before any write** (fail-closed). Fix: the single confirmation of the run sets `ConfirmPreference = None` for the callbacks.
2. The session guard compared the organisation domain of a certificate session with `Cloud.TenantId` and refused it (finding 1 of [annex F](#annex-f--code-review-2026-09-30)). Fix: the guard accepts `Cloud.Organization` and checks the `AppId`.
3. (T17) `Get-EXORecipient -UserPrincipalName` answers an absent object with HTTP 404 `ManagementObjectNotFoundException`. During the Recover cloud check, while the mailbox turns into a MailUser, this answer stopped the run (fail-closed). Fix: this exact answer, for this exact UPN, means "not there yet": the check waits and reads again; any other error still stops.
4. (T18) A run that needs Microsoft Graph after a run that used Exchange Online in the same console failed with an obscure `GetTokenAsync` error. Fix: a clear message asks for a new Windows PowerShell window ([annex A](#annex-a--troubleshooting)).
5. (transcripts of T3 and T9) Before each FullAccess grant, the normal "No permissions were found" answer appeared as a `TerminatingError` line in the transcript. Fix: read through `-ErrorVariable`; T16 and T17c: 0 such line.

The lab was left as before the tests: T16 test material removed (groups deleted, `msExchMailboxSecurityDescriptor` identical to its copy taken before the test, `publicDelegates` empty), `pra-shared03` back on-premises.

Lab fixes made before the campaign (outside the tool): domain controller `DC02` had not replicated from `DC01` since 2026-09-18 (Kerberos `0x80090322`, stale KDC ticket); fixed by purging the tickets of the computer account and forcing the replication. Account `CONTOSO\pra-operator` and the lab application ([annex C](#annex-c--certificate-sign-in-application)) were created for the campaign.

<!-- icon: key -->
### Lab revalidation of the PowerShell 7 engine (3.0.0)

3.0.0 has offline validation only (the gate, which replays the files written by the real 2.2.0 under Windows PowerShell 5.1: `tests\PraLegacyFixtures.Tests.ps1`, 23 checks on the fixtures frozen in `tests\fixtures\ps51-2.2.0`). Before any use in production, replay on the lab, with PowerShell 7.6:

1. **Prerequisites on each lab server:** `pwsh` 7.6, RSAT `ActiveDirectory` (`Get-Module ActiveDirectory -ListAvailable` shows `Core`), `ExchangeOnlineManagement` 3.10+ and `Microsoft.Graph` 2.x installed for PowerShell 7, the application certificate reachable.
2. **Restoration of a real 2.2.0 history (acceptance test of the compatibility promise):** Recover (AD phase, then cloud phase, then Finalize on two servers) of a Convert batch produced by 2.2.0 under Windows PowerShell 5.1 in the lab, and Check on that batch.
3. Convert Preview and Apply, users and shared mailboxes (FullAccess, SendAs, SendOnBehalf); Recover; Retention / RestoreTag; Finalize.
4. **Entra Connect:** a Delta cycle started **locally** on the Entra Connect server (`ADSync` loaded through the Windows PowerShell compatibility layer: check the `Result` and `SyncCycleInProgress` values), a cycle started **remotely** with `EntraConnect.Server` from the AD server, and `EntraConnect.Sync = $false`.
5. **Cloud:** certificate sign-in (Graph and Exchange Online); interactive sign-in with `Exo.DisableWAM = $true` (browser) and `$false` (WAM); Graph, then Exchange Online, then Graph again in the same pwsh window; `Exo.UseSubprocess = $true`; sign-out by `ConnectionId`.
6. A scheduled task `pwsh.exe -NoProfile -NonInteractive -File ... -Force` (confirmation, transcript, exit codes).
7. **Window:** Preview, Apply, OU browser, opening of the reports; interactive cloud sign-in from the window (console of the child).
8. **Reports:** the CSV opened in Excel (accents), the HTML report with a large volume.
9. Manual check of a capture written by 3.0.0: `Import-Clixml` for audit, and a Recover that reads it.
10. **Minimum permissions ([chapter 4](#4-prerequisites), *What the code cannot tell you*):** with an account that is **not** a Domain Admin and holds only the `dsacls` delegation of [chapter 4](#4-prerequisites), run a Preview and an Apply on one user and one shared mailbox, then a Recover (if an attribute is refused, note which). With `Directory.ForceReplication` on, check that *Replication synchronization* alone is enough on every destination domain controller. Sign in to Graph with only the Entra role *Exchange Recipient Administrator* and run **Check** (a refusal of the licence read means a reader role such as *Global Reader* is needed). For each cmdlet of the Exchange Online table, `Get-ManagementRoleEntry "*\<cmdlet>"` and confirm the role. Certificate sign-in with a certificate created by the [Annex C](#annex-c--certificate-sign-in-application) command (CSP provider) in `CurrentUser\My`.

## Annex C — Certificate sign-in (application)

> **In short:** How to sign in without a person: one application, one certificate, two permissions, one role.

Least privilege for unattended runs: one application, one certificate, two application permissions (`User.Read.All` for Microsoft Graph, `Exchange.ManageAsApp` for Exchange Online, both with admin consent) and one Entra role (Exchange Recipient Administrator) for its service principal. These are exactly the rows of the *Certificate sign-in* column of [chapter 4](#4-prerequisites), *Permissions*. The tool reads and grants nothing else through the application.

**What the certificate must be** (the console light *Sign-in: Certificate* checks the first three; Microsoft requires the last two for Exchange Online):

- in the **CurrentUser\My** store of the account that runs the tool (the console light looks in this store only; a certificate that is only in `LocalMachine\My` shows a red light);
- with its **private key** on this server;
- **not expired**: renew it before the date shown in the light (*valid until …*); add the new certificate to the application before removing the old one;
- created with a **CSP** key provider: a CNG key (the default of recent Windows) is refused by Exchange Online. The command below names the provider;
- the `.cer` (public part) is uploaded to the application; the private key never leaves the server.

```powershell
# 1. Certificate, in the store of the account that runs the tool (private key not exportable, CSP provider)
$cert = New-SelfSignedCertificate -Subject 'CN=PRA Remote Mailbox' -CertStoreLocation Cert:\CurrentUser\My `
    -Provider 'Microsoft Enhanced RSA and AES Cryptographic Provider' `
    -KeyExportPolicy NonExportable -KeySpec Signature -KeyLength 2048 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(1)
Export-Certificate -Cert $cert -FilePath .\pra-app.cer
$cert.Thumbprint                                   # -> Cloud.CertificateThumbprint
```

```powershell
# 2. Application (Azure CLI, Global Administrator or Privileged Role Administrator)
$app = az ad app create --display-name 'PRA Remote Mailbox' --sign-in-audience AzureADMyOrg --query appId -o tsv
az ad app credential reset --id $app --cert '@pra-app.cer' --append
$sp = az ad sp create --id $app --query id -o tsv
# Microsoft Graph: User.Read.All (application)
az ad app permission add --id $app --api 00000003-0000-0000-c000-000000000000 --api-permissions df021288-bdef-4463-88db-98f22de89214=Role
# Office 365 Exchange Online: Exchange.ManageAsApp (application)
az ad app permission add --id $app --api 00000002-0000-0ff1-ce00-000000000000 --api-permissions dc50a0fb-09a3-484d-be87-e023b12c6440=Role
az ad app permission admin-consent --id $app
# 3. Entra role Exchange Recipient Administrator for the service principal
az rest --method POST --url https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments `
    --body "{ \"roleDefinitionId\": \"31392ffb-586c-42d1-9346-e59415a2cc4e\", \"principalId\": \"$sp\", \"directoryScopeId\": \"/\" }"
$app                                               # -> Cloud.AppId
```

> [!NOTE]
> With certificate sign-in, Exchange Online identifies the session by the **organisation domain** and the **AppId**: `Cloud.Organization` must be the initial domain (`tenant.onmicrosoft.com`) and `Cloud.AppId` the application ID. To revoke: delete the certificate credential of the application (or the application).

> [!WARNING]
> **To validate in the lab.** The `-Provider` parameter (CSP key, not CNG) follows Microsoft's requirement for app-only sign-in in Exchange Online; it was added to this command in 3.0.0 and has not been replayed on a tenant. The command of the earlier versions used the default provider. If `Connect-ExchangeOnline` refuses the certificate, recreate it with the provider named above. Whether the Entra role *Exchange Recipient Administrator* alone covers every cmdlet of [chapter 4](#4-prerequisites) is also a point to confirm once ([chapter 4](#4-prerequisites), *What the code cannot tell you*).

<!-- icon: file -->
## Annex D — File formats

> **In short:** The formats of the files, so that old backups still restore.

| File | Format | Key fields |
|---|---|---|
| Backup `<Op>-<Env>-<date>-<id>.json` | schema **3** (schema 1 and 2 of 1.2.x/1.3.0-1.3.2 still read) | `Operation` (Convert, Recover, Finalize), `BatchId`, `Environment`, `Server`, `RawFile` + `RawHash`, `SourceBackupHash` (Recover/Finalize: SHA-256 of the Convert backup), `GrantSettings` (Convert: `Enabled`, `PermissionSource`, `GrantFullAccess`, `GrantSendAs`, `GrantSendOnBehalf` in force at the Convert), `Records[]` (`Attributes` = before, `PlannedAttributes` = after, `Licensing`, `Retention`, `SharedPermissions`, `CapturedUsnChanged`) |
| Capture `.clixml` | `PraDataOnlyClixml-v1` | every attribute returned by AD, closed descriptors (no native object) |
| Protected file (optional, `Storage.Protect`) | envelope version 1, any of the files above except the journals | the 7 bytes `PRAPROT`, version, mode (1 certificate, 2 passphrase, 3 key file), chunk size (1 MiB), a 12-byte nonce, then the thumbprint and the RSA-OAEP-wrapped key, or the 16-byte salt (with the iteration count for a typed passphrase), then 8 bytes that tell a wrong key from a changed file (the key of the chunks and the key of that check are two keys derived from the master key with HKDF-SHA-256, one label each); then chunks of AES-256-GCM (ciphertext and 16-byte tag), each authenticating the header, its number and whether it is the last. A clear file is read as before. |
| AD proof `State-<id>.json` | schema 2 | `Kind = ADVerified`, `BackupFile` + `BackupHash`, `Records[]` (`ObjectGuid`, `Operation`, `VerifiedUsnChanged`); a Convert batch that stopped at its first error has `Partial = true` and `PlannedCount` (the number of objects planned), and lists only the objects verified |
| Journal `Journal-<id>.jsonl` (AD) and `CloudOperations.jsonl` (cloud phase, folder `<RunId>-cloud`, created after the confirmation) | one JSON per line | `RunId`, `Utc`, `Target`, `Operation`, `Status`, `Detail`. Statuses: **Started**, **Applied**, **Verified** (a write and its re-read), **FailedOrIndeterminate** (AD write failed or unknown), **Failed** (cloud write failed), **Initialized** (cloud journal opened, no cloud write yet), **Completed** (Entra Connect cycle finished) |
| Finalize package manifest | schema 2, `Operation = RecoverFinalize` | `SourceBackupHash`, `StateHash`, `Items[]` (`RestoreShared`, `RestoreTag`, `DeprovisionConfirmed`) |

3.1.0 adds one optional field to each record of a Convert backup, `ExpectedX500` (the X500 addresses to verify in Exchange Online); a backup without it is read as before.

3.2.0 adds two optional fields to each record of a Convert backup: `SourceAnchor` (`ObjectGuid` and `ConsistencyGuid`: the base64 `onPremisesImmutableId` texts of the object, `ConsistencyGuid` empty when the object has no `ms-DS-ConsistencyGuid`) and `SharedTrusteeAnchors` (for a shared mailbox, the anchors of each trustee by UPN, `ms-DS-ConsistencyGuid` first). `SharedTrusteeAnchorsIncomplete` (a boolean) is `true` when the schema could not be read for the trustees: a trustee then only has to be a synchronised account. A backup, batch or transfer package without them is read as before: the anchor is then derived from the `ObjectGuid` of the record (trustees: no anchor, a synchronised account is required).

An Apply that imports a transfer package also writes a small text file `Backups\Imported\<batch id>.txt` (the package name and the time), outside the batch folder. The console reads it to tell a batch imported on this server from one converted here: only the second is offered "finish it here" (AD part first), and only on a server that can run the AD part.

Every JSON has a `.sha256` file; a mismatch is refused. **Version 2.0.0 reads the batches of 1.3.x** (tested: Recover of a 1.3.6 Convert batch in the lab).

**The formats did not change in 3.0.0** (backup schema 3, `PraDataOnlyClixml-v1`, proof schema 2, Finalize manifest schema 2). The codec writes the same bytes under PowerShell 7 and under Windows PowerShell 5.1 (by design; `tests\PraLegacyFixtures.Tests.ps1` replays, in the gate, backups, proofs and a Finalize package written by the real 2.2.0 under Windows PowerShell 5.1 and frozen in `tests\fixtures\ps51-2.2.0`), and every hash is a hash of the file bytes, so a backup, a proof or a Finalize package produced by 2.x is read, verified and restored by 3.0.0 without conversion. The JSON written by PowerShell 7 is formatted differently (2-space indentation, no Unicode escapes for the characters `<`, `>`, `&` and the apostrophe) but is the same JSON; 2.2.x reads it. One cosmetic difference in new files: the order of the multi-value lists is an ordinal sort (upper-case before lower-case, by UTF-16 code unit), where 2.x wrote the culture-aware order of Windows PowerShell 5.1; the comparisons sort both sides again, so no check depends on it. The CSV report keeps its UTF-8 BOM, as in 2.x.

<!-- icon: tag -->
## Annex E — Versioning and upgrade from 1.3.6

> **In short:** What changed between versions and how to upgrade.

**Which versions are supported.** Only the **latest release** receives fixes. A fix is a new version that replaces the package folder: the files of a published release never change. To be told of a new version or of a security advisory, watch the repository on GitHub (releases and security advisories); once a newer version is out, the notes of the replaced release start with a notice that it is not the latest. Older versions, the 2.2.x line included, receive no fix. No support period is promised: this is a personal project, provided AS-IS ([SECURITY.md](https://github.com/Nico77600/PraRemoteMailbox/blob/main/SECURITY.md)).

**From 2.x to 3.0.0.** Install PowerShell 7.6 and the AD, Exchange Online and Graph modules for PowerShell 7 ([chapter 4](#4-prerequisites)); replace the package folder; keep `Backups\` and the configuration file (same format; nothing to change); run the commands with `pwsh` (and change the action of scheduled tasks from `powershell.exe` to `pwsh.exe`, [chapter 7](#7-unattended-execution)). Windows PowerShell 5.1 and PowerShell 7.5 or earlier are refused before any code runs. The 2.2.x package remains the Windows PowerShell 5.1 version and is the fallback on a server that cannot have PowerShell 7; both versions read the backups of the other.

- **One source**: `$script:ToolVersion` in `module\PRA.Common.psm1`, exported as `Get-PraToolVersion`. The entry script (run context, report, audit, log), the window (title) and the package builder (`tools\New-PraPackage.ps1`, which reads that line as text) take the version from it. Nothing else in the code carries a version literal.
- **Literals that cannot be computed** (the signature and the manifest hash the exact bytes, so a comment cannot be generated at run time). Change them together with the source, in the same commit; `tests\PraRemoteMailbox.Tests.ps1` fails if one differs:
  - `ModuleVersion` of `PraRemoteMailbox.psd1` (a test compares it with `Get-PraToolVersion` and with the top entry of `CHANGELOG.md`);
  - `Version : x.y.z` in the help `.NOTES` of `Invoke-PraRemoteMailbox.ps1`, `PraRemoteMailbox.psm1`, and in the header of `module\PRA.Common.psm1`, `PRA.Directory.psm1`, `PRA.Backup.psm1`, `PRA.Cloud.psm1`, `PRA.Gui.psm1`, `PRA.Gui.Directory.ps1`, `config\PraRemoteMailbox.config.psd1` and `templates\Report.template.html` (signed or hashed files);
  - the sample banner in the help of `Write-PraBanner` (`vx.y.z`, `PRA.Common.psm1`) and the first line of `PackageIntegrity.psd1` (comment, regenerated with the manifest);
  - `version:` in the front matter of this guide, and the generated `docs\PraRemoteMailbox-Guide.html` (rebuild it);
  - `README.md` (package and repository) and the `CHANGELOG.md` heading;
  - the repository-only headers `Version` of `tools\New-PraPackage.ps1`, `tools\Build-Documentation.ps1`, `tests\Invoke-TestGate.ps1`, `tests\IntegrityFixture.ps1`, `tests\PackageIntegrity.Tests.ps1`, `tests\PraRemoteMailbox.Tests.ps1`, `tests\PraReport.Tests.ps1`.
- Release checklist: gate PASS · lab campaign ([annex B](#annex-b--lab-test-campaign-2026-09-30)) · `pwsh tools\New-DocumentationImages.ps1` (PowerShell 7.6, Microsoft Edge, documentation only: every picture of the README and the guides, then the two HTML guides) · **owner signature and manifest (below)** · `tools\New-PraPackage.ps1` · git tag `vX.Y.Z`.
- **Signature and manifest after a change.** Editing a signed or hashed file invalidates its signature or hash, and the package then refuses to start (by design). The owner (1) signs, with the timestamp, every PowerShell file of the inventory (`Invoke-PraRemoteMailbox.ps1`, `PraRemoteMailbox.psd1`, `PraRemoteMailbox.psm1`, `module\PRA.Common.psm1`, `PRA.Directory.psm1`, `PRA.Backup.psm1`, `PRA.Cloud.psm1`, `PRA.Gui.psm1`, `PRA.Gui.Directory.ps1`, `Test-PackageIntegrity.ps1`); (2) regenerates `PackageIntegrity.psd1` with the SHA256 of **every** inventory file taken from the final signed bytes (the hash of a signed script includes its signature block, so it cannot be computed before signing), then signs the manifest; (3) runs the gate and `tools\New-PraPackage.ps1`. The gate and the Pester suites also pass on an unsigned working tree (the native-state tests accept the fail-closed state); `tools\New-PraPackage.ps1` and the CI *Package* stage refuse an unsigned or changed source.

**From 3.1.x to 3.2.0.** The configuration file keeps working (new optional settings: `Cloud.IdentityCheck`, `Cloud.RetryBudgetObjectSeconds`, `Cloud.RetryBudgetRunMinutes`, `Retention.CheckBeforeRecover` and `Retention.ProofMaxAgeHours`). **A Recover now checks retention first** and stops when it is not covered: see the Retention section for `-AcceptRetentionRisk` and the retention proof of a two-server setup. **3.2.0 reads Microsoft Graph for every object**, shared mailboxes and runs without a licence check included, to confirm the account of the object and of each trustee: the permission `User.Read.All` (delegated, with the consent of the signing-in administrator; or application, with admin consent) must therefore be in place for every run of the cloud part, not only for the licence checks. A refusal by Graph (403, insufficient privileges) stops the object with a message that names the permission. The alternative is `Cloud.IdentityCheck = 'Off'`, which finds the accounts by UPN only and reads nothing for this purpose (a tenant whose source anchor is neither the `objectGUID` nor `ms-DS-ConsistencyGuid` needs it). Batches and backups of 3.1.x are read as before.

**From 3.2.x to 3.3.0.** **PowerShell 7.6 is required**: Windows PowerShell 5.1 and PowerShell 7.5 are refused before any code runs, so install PowerShell 7.6 LTS ([chapter 4](#versions)) before you replace the package folder. Nothing else is imposed: the backups, the proofs, the packages and the configuration files of 3.2.x and of every older version are read as before, and every new setting is optional (a configuration without them behaves as 3.2.0, a new check warns first, and a refusal exists only behind a setting that you switch on). The new settings are `Transfer.*`, `Storage.Protect`, `Storage.CertificateThumbprint`, `Storage.KeyFile`, `Security.*`, `Cleanup.OlderThanDays`, `Logging.WindowsEvents`, `Logging.JournalChain`, `Logging.RequireJournalChain`, `Logging.TimestampOffset`, `Retention.RequireLiveCheck`, `Exo.ChildStart` and `Console.NetworkProbes` ([chapter 6](#6-configuration)). What you will notice: the log header lists the versions and paths in use; an Apply run as administrator registers the Windows event source (`Logging.WindowsEvents = 'Off'` prevents it); a warning names a folder that other accounts can write or read, with the command that closes it; the Preview of the AD part warns of the objects that Active Directory is likely to refuse; `-Action Cleanup` is new; and the HTML reports carry a Content-Security-Policy.

**From 3.3.0 to 3.3.1.** Replace the package folder; one optional setting is new, `Security.AcceptedModuleFileHashes` (empty by default), and no other setting is changed. Each run now spends a few seconds checking the files of the Microsoft modules before it imports them. The Exchange Online module is checked before the first sign-in of the run, so that a refused copy stops the run before the Graph sign-in too. With `Exo.DisableWAM = $true`, the Microsoft Graph option `DisableLoginByWAM` (kept by the Graph module in `.mg\mg.graphoptions.json` of your profile) is set for the sign-in only and put back to its previous value afterwards. During the sign-in the previous value is also kept in the small file `pra-graphoption-restore.json` of the same folder: if the window is closed before the sign-in ends, the next cloud sign-in of the tool puts the option back from that file and deletes it (one Detail line in the log). A file that is still there because the option could not be put back is never overwritten: the option is left as it is for the run, with a Detail line.

**From 3.3.1 to 3.3.2.** Replace the package folder; no setting is new or changed, and the backups, proofs, batches and packages of 3.3.1 and older versions are read as before. A Finalize package written by 3.3.2 may carry a `CloudX500` field in its items: run that Finalize with 3.3.2. The cloud check of a Recover now also uses `Get-User`, which the Exchange Online roles that already allow `Get-EXORecipient` and `Get-EXOMailbox` include.

**From 3.3.2 to 3.3.3.** Replace the package folder; no setting is new or changed, and the backups, proofs, batches and packages of 3.3.2 and older versions are read as before. The check of the modules now accepts Microsoft Graph 2.42.0: its loader is pinned like the ones of 2.41.1 and 2.41.2.

**From 3.3.3 to 3.3.4.** Replace the package folder; no setting is new or changed, and the backups, proofs, batches and packages of 3.3.3 and older versions are read as before. The run that finishes a batch again (-Phase AD -Batch) now replaces the package of that batch that an earlier run left in Backups\Outbox, when the file is proved to be that package; the Next steps ask you to replace the copy that is already on the other server.

**From 1.3.6**: keep the old `Backups` folders; copy the values of `DRP-Config.psd1` into the new file (same sections; `ADConnect` → `EntraConnect`; `BackupFolder/LogFolder/ReportFolder` → `Storage/Logging/Report`; `Safety` → `Storage.ForbiddenBackupRoots`); keep the same `Environment` to use the old batches. Command mapping: see `CHANGELOG.md` (table "Changed").

<!-- icon: search -->
## Annex F — Code review 2026-09-30

> **In short:** The review of the code and what was fixed.

Review of version 1.3.6 (script 513 lines, four modules 3,386 lines, gate 325 tests) before the 2.0.0 rewrite.

| # | Finding | Impact | 2.0.0 |
|---|---|---|---|
| 1 | Certificate sign-in to Exchange Online always refused by the session guard (TenantID of an app-only session = organisation domain) | cloud phase impossible unattended; explains the "UnAuthorized" blocker of the 1.3.4 pilot | **fixed** ([annex C](#annex-c--certificate-sign-in-application)) |
| 2 | Missing ADSync detected **after** the AD writes | batch half done (AD written, no sync, no cloud) — seen in the E2E pilot | checked before the first write; remote sync added |
| 3 | One ShouldProcess prompt per AD write and per grant (ConfirmImpact High) | dozens of prompts for a batch; operators used `-Force` blindly | one confirmation after the plan |
| 4 | `-BackupFile` / `-StateFile` long paths, implicit choice of "the most recent backup" | copy/paste errors (a line break in a path stopped a Recover on 09-09) | short batch IDs, explicit, proof and source found automatically |
| 5 | Two modes that do the same thing (Inventory / Simulate), three ways to say "do not write" | confusion | Preview + `-WhatIf` |
| 6 | Settings read but ignored (`WaitForSync`, `VerifyTrusteeInCloud`), obsolete switches kept | misleading configuration | removed; unknown keys refused |
| 7 | Preview of a cloud phase reported missing permissions as errors and waited up to 60 min | preview unusable before an Apply | one pass, "to grant" |
| 8 | Console: every AD read and memory probe on screen, French/English mix, 358-character lines | unreadable runs, hard to maintain | compact console, English, details in the log |
| 9 | Two operator documents (guide + technical documentation, 210 KB) plus release notes and many session notes | no single reference | this guide |
| 10 | Exit code 0 for Pending | an orchestrator cannot see that a next step is due | exit code 2 |
| 11 | `Disconnect-ExchangeOnline` message on stdout of the child process (subprocess mode) | would break the one-line JSON protocol of the child | output suppressed |

No defect was found in the backup, receipt and proof engine; its logic is unchanged in 2.0.0 and covered by the gate.
