<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="package/docs/images/readme-banner-dark.png">
    <img alt="PRA Remote Mailbox: when the on-premises Exchange servers are lost, gives every user a mailbox in Exchange Online and rolls everything back when Exchange is available again" src="package/docs/images/readme-banner-light.png">
  </picture>
</p>

<p align="center">
  <a href="https://nico77600.github.io/PraRemoteMailbox/"><b>Website</b></a> &nbsp;&middot;&nbsp;
  <a href="#before-you-start"><b>Before you start</b></a> &nbsp;&middot;&nbsp;
  <a href="#get-started"><b>Get started</b></a> &nbsp;&middot;&nbsp;
  <a href="#special-cases"><b>Special cases</b></a> &nbsp;&middot;&nbsp;
  <a href="#how-it-works"><b>How it works</b></a> &nbsp;&middot;&nbsp;
  <a href="#convert-and-recover"><b>Convert and Recover</b></a> &nbsp;&middot;&nbsp;
  <a href="#console"><b>Console</b></a> &nbsp;&middot;&nbsp;
  <a href="#reports"><b>Reports</b></a> &nbsp;&middot;&nbsp;
  <a href="#requirements"><b>Requirements</b></a> &nbsp;&middot;&nbsp;
  <a href="package/docs/PraRemoteMailbox-UserGuide.md"><b>User guide</b></a> &nbsp;&middot;&nbsp;
  <a href="package/docs/PraRemoteMailbox-Guide.md"><b>Reference guide</b></a>
</p>

<p align="center">
  <a href="https://github.com/Nico77600/PraRemoteMailbox/releases/latest"><img alt="Download the latest release" src="https://img.shields.io/github/v/release/Nico77600/PraRemoteMailbox?label=Download%20the%20latest%20release&amp;style=for-the-badge"></a>
</p>

<p align="center">
  <a href="https://nico77600.github.io/PraRemoteMailbox/#tutorials"><b>Watch the tutorials</b></a>: every step in the console and on the command line, about a minute each.
</p>

> [!TIP]
> **Download the latest release.** Open the [latest release](https://github.com/Nico77600/PraRemoteMailbox/releases/latest) and download **`PraRemoteMailbox-3.3.4.zip`** under *Assets* (its SHA-256 is in the release notes). That ZIP is the signed tool, with the HTML guides. Do not use the **Source code** archives or the green **Code** button: they are a copy of the repository, not the release package.

> [!CAUTION]
> Convert creates **new, empty** mailboxes in Exchange Online: the content of the on-premises mailboxes is not moved. A Recover deprovisions the cloud mailboxes: export first what was received in the cloud during the disaster, or protect it with a retention policy. A Recover checks that retention first and stops when it does not hold.

## Before you start

| You need | Notes |
|---|---|
| **Active Directory and Entra Connect** that still work | Exchange on-premises may be down. Both lost too: use [PRA Cloud Mailbox](https://github.com/Nico77600/PraCloudMailbox). |
| **PowerShell 7.6** (`pwsh.exe`) | `winget install Microsoft.PowerShell`. Windows PowerShell 5.1 and PowerShell 7.5 are refused. |
| **The modules, for PowerShell 7** | RSAT `ActiveDirectory` on the AD server; `ExchangeOnlineManagement` 3.10.1+, `Microsoft.Graph.Authentication` and `Microsoft.Graph.Users` 2.41.1+ (one same version) on the cloud server. Commands in step 2 below. |
| **Your rights** | No Domain Admin, no Global Administrator: see *Minimum permissions* under [Requirements](#requirements). |
| **A licence group** | It gives Exchange Online to the users. Shared mailboxes need no licence. |
| **One server, or two** | One server that reaches Active Directory and Microsoft 365, or an AD server plus a **cloud server**: any Windows machine of yours with Internet access. |
| **The release ZIP, unblocked** | Windows blocks downloaded files: unblock the whole folder (step 2). |
| **A safe place for the backups** | A protected volume that survives the disaster. The backups are the only way back. |

## Get started

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="package/docs/images/readme-path-dark.png">
  <img alt="The guided path. Set up once: 1 get your rights, 2 put the tool on the server, 3 fill in the settings file, 4 open the console. Then branch A, move mailboxes to the cloud: 5 try one mailbox, 6 move everyone, 7 read the report. Or branch B, go back: 5 roll back, 6 complete the rollback on two servers, 7 read the report" src="package/docs/images/readme-path-light.png">
</picture>

The **console** is the normal way to use the tool. Set it up once (**1 to 4**), then follow the pages. The [user guide](package/docs/PraRemoteMailbox-UserGuide.md) explains each step with a picture, in plain words.

```powershell
# 1 · Get your rights: give the table "Minimum permissions" below to your administrator.

# 2 · As administrator, in PowerShell 7.6: extract the release ZIP to D:\PRA\PraRemoteMailbox, unblock it, install the modules
Get-ChildItem D:\PRA\PraRemoteMailbox -Recurse -File -Force | Unblock-File
Install-Module ExchangeOnlineManagement -MinimumVersion 3.10.1 -Scope AllUsers -Force
Install-Module Microsoft.Graph.Authentication -MinimumVersion 2.41.1 -Scope AllUsers -Force   # one module per command
Install-Module Microsoft.Graph.Users -MinimumVersion 2.41.1 -Scope AllUsers -Force

# 3 · Fill in the settings: scope, licence group, routing domain, Entra Connect server, tenant
notepad D:\PRA\PraRemoteMailbox\config\PraRemoteMailbox.config.psd1

# 4 · Open the console
pwsh -STA -File D:\PRA\PraRemoteMailbox\Invoke-PraRemoteMailbox.ps1 -Gui
```

The server cannot check the certificate of the publisher, or a console window stays open alone? See [Special cases](#special-cases).

**In the console**, five pages, from left to right:

1. **Setup**: every light green or grey. A red light says what is missing.
2. **Task**: choose **Move mailboxes to Exchange Online** (A) or **Roll back a conversion** (B). Start with **Single identity (test)**: one mailbox first, always.
3. **Verify**: **Preview** (nothing is written), type the confirmation word, then the red button.
4. **Run**: the steps, their waits and their warnings.
5. **Next steps**: the result, the report, the batch ID to write down, and the next step. On two servers it names the one file to carry to the other server.

<details>
<summary><b>What you see</b> · Setup, Task, Verify, Run, Next steps for one test mailbox</summary>
<br>
<table>
  <tr>
    <td width="50%" valign="top"><picture><source media="(prefers-color-scheme: dark)" srcset="package/docs/images/console-setup-dark.png"><img alt="The Setup page of the console: the environment, what this server can run, and the prerequisite lights, all green" src="package/docs/images/console-setup-light.png"></picture><br><sub><b>Setup</b> &middot; one light per prerequisite</sub></td>
    <td width="50%" valign="top"><a href="package/docs/images/console-task-light.png"><img alt="The Task page: the card Move mailboxes to Exchange Online, the object source Single identity (test)" src="package/docs/images/console-task-light.png"></a><br><sub><b>Task</b> &middot; what to do, and on what: one test identity first</sub></td>
  </tr>
  <tr>
    <td width="50%" valign="top"><a href="package/docs/images/console-verify-light.png"><img alt="The Verify page: one mailbox will be converted, nothing blocking; the confirmation word typed" src="package/docs/images/console-verify-light.png"></a><br><sub><b>Verify</b> &middot; the preview in plain words, then the confirmation word</sub></td>
    <td width="50%" valign="top"><a href="package/docs/images/console-next-light.png"><img alt="The Next steps page: the result, the batch, the buttons Open global report and Open log" src="package/docs/images/console-next-light.png"></a><br><sub><b>Next steps</b> &middot; the result, the report, the next step</sub></td>
  </tr>
</table>
</details>

<details>
<summary><b>Command line</b> · the same path without the console (scripts, scheduled tasks)</summary>

```powershell
cd D:\PRA\PraRemoteMailbox
# A · Move: one mailbox first (Preview, then Apply), then the scope of the settings file
.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Identity alice.vance@contoso.com
.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Identity alice.vance@contoso.com -Mode Apply
.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Mode Apply
#     Two servers: the AD part, then ONE zip file to carry to the cloud server
.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Phase AD -Mode Apply
.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Phase Cloud -Batch 'PRA-PROD-Convert-490cc62e-for-Cloud.zip' -Mode Apply

# B · Go back, with the batch ID of the Convert
.\Invoke-PraRemoteMailbox.ps1 -Action Recover -Batch 490cc62e -Mode Apply
#     Two servers: Recover on the AD server, then on the cloud server, then Finalize on the AD server (each package has its own ID)
.\Invoke-PraRemoteMailbox.ps1 -Action Recover -Phase AD -Batch 490cc62e -Mode Apply
.\Invoke-PraRemoteMailbox.ps1 -Action Recover -Phase Cloud -Batch 'PRA-PROD-Recover-5ad39f71-for-Cloud.zip' -Mode Apply
.\Invoke-PraRemoteMailbox.ps1 -Action Finalize -Batch 'PRA-PROD-Finalize-b7d41a9c-for-AD.zip' -Mode Apply

# Check one mailbox at any time (read only)
.\Invoke-PraRemoteMailbox.ps1 -Action Check -Identity alice.vance@contoso.com
```

Without `-Mode Apply` the tool only reads. Every Apply prints the batch ID and the exact next command.
</details>

## Special cases

| Situation | What you see | What to do |
|---|---|---|
| **The server cannot check the certificate of the publisher**: no Internet, no root certificate or no revocation list, as on a server rebuilt after a disaster | PowerShell refuses the script, or a PowerShell window stays open on its own (an orphan window) while the console waits | Open the console with **`pwsh -ExecutionPolicy Bypass -STA -File D:\PRA\PraRemoteMailbox\Invoke-PraRemoteMailbox.ps1 -Gui`**. Bypass applies to this window and to the windows it opens, nothing else. The tool still checks its own signature and every file at each start, and refuses a changed file. |
| The execution policy is set by **Group Policy** | `-ExecutionPolicy Bypass` changes nothing | Trust the publisher on the server, or ask for an exception: [reference guide, chapter 5](package/docs/PraRemoteMailbox-Guide.md#execution-policy-publisher-trust-and-application-control). |
| **AllSigned**, with Internet | PowerShell asks whether to run software from this publisher | Add the publisher to the Trusted Publishers once, after checking the thumbprint ([SECURITY.md](SECURITY.md)). |
| Files **still blocked** | *cannot be loaded*, or a security warning for each file | Unblock the whole folder again (step 2). |
| An orange line *Package integrity: the certificate chain of the publisher cannot be built* | The tool starts anyway | Normal on an isolated server: the signature itself is valid. Installing the root certificate removes the line. |
| The **sign-in window** does not appear | A run waits at the Microsoft sign-in | Look in the taskbar for the window *PRA Remote Mailbox - cloud sign-in*: the sign-in may be behind it. Or set `Exo.DisableWAM = $true` for a browser sign-in. |
| **Two servers**: no server reaches both Active Directory and Microsoft 365 | The Setup page says **AD** or **Cloud** | Normal: run each part on its server and carry one zip file (see *Two servers, one file* under [How it works](#how-it-works)). |
| **No one at the keyboard** (scheduled task) | No prompt can be answered | Certificate sign-in and `-Force`: [reference guide, chapter 7](package/docs/PraRemoteMailbox-Guide.md#7-unattended-execution). |

## Why

In a hybrid organisation, a mailbox hosted on-premises is only a *mail user* for Exchange Online. If the on-premises Exchange servers are lost (ransomware, site loss, corrupted databases), these users have no mailbox at all, and a normal migration is impossible: moving a mailbox needs the on-premises servers. As long as **Active Directory and Entra Connect** still work, the fastest way back to e-mail is a **new, empty mailbox in Exchange Online** for each user, and the access to the shared mailboxes recreated. *PRA* stands for *Plan de Reprise d'Activité*, the disaster recovery plan.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="package/docs/images/readme-why-dark.png">
  <img alt="Three ideas: the mail servers of the company are lost; the tool gives each person a new, empty mailbox in the cloud; when the old servers work again, the tool puts everything back as the backup says" src="package/docs/images/readme-why-light.png">
</picture>

Done by hand, this means rewriting about ten Exchange attributes per object in Active Directory, for hundreds of objects, under stress, and keeping every original value to come back later. This tool does it in a planned, verified and **reversible** way.

**Author:** Nicolas Fabert · **Version:** 3.3.4, 2027-01-01 ([changelog](CHANGELOG.md)).

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="package/docs/images/readme-how-dark.png">
  <img alt="The settings file is read by Invoke-PraRemoteMailbox.ps1, which backs up then writes Active Directory, runs an Entra Connect cycle and checks Exchange Online, then writes the batch and the reports; four actions: Convert, Recover, Finalize and Check" src="package/docs/images/readme-how-light.png">
</picture>

- **Signed package.** The runtime lives in `package\` (same layout as the extracted release ZIP). Every runtime file authenticates the owner-signed manifest before it runs; a changed, missing or unexpected stable file stops the tool before any import or operation. The configuration and your CSV lists are data, outside that check. There is no unsigned mode. The tool refuses to run from any tree whose files are not signed by the owner: use a signed release package. Backup, log and report folders inside the package are limited to the canonical `Backups`, `logs` and `reports`. See [package/README.md](package/README.md).
- **One script, one configuration file.** The scope is one object (`-Identity`), an OU, the members of an AD group or a CSV list — users only, shared mailboxes only, or both.
- **Preview by default.** Without `-Mode Apply` the tool only reads. With `-Mode Apply` it shows the plan and asks **one** confirmation (`-Force` for unattended runs).
- **X500 control.** The batch records the X500 addresses (`legacyExchangeDN` and older X500) that the cloud mailbox must carry; the cloud phase proves them and warns if one is missing, because replies to old messages would otherwise bounce.
- **One batch ID** links the steps: every Apply prints it with the exact next command, and `-Action Recover -Batch <id>` rolls the batch back.
- **One or two servers**: everything from one server that reaches both Active Directory and Microsoft 365, or the AD part on the AD server and the cloud part on a **cloud server**. The cloud server is not a server hosted in the cloud: it is any Windows machine of your organisation that reaches Microsoft 365 through the Internet, with no access to Active Directory.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="package/docs/images/readme-principles-dark.png">
  <img alt="Design principles: backup before any write, preview first, stop at the first error, reversible" src="package/docs/images/readme-principles-light.png">
</picture>

### Two servers, one file

Between two servers, an Apply writes **one transfer package** (`Backups\Outbox\PRA-<Env>-<Kind>-<id8>-for-<Cloud|AD>.zip` with its checksum file). Copy that single file to the other server and use **Import package...** (or `-Batch <package.zip>`): the package is verified completely, including every entry hash, before anything is written. The last server writes **one global report** that follows each object from the first server to the last. The [user guide](package/docs/PraRemoteMailbox-UserGuide.md#the-whole-journey) shows the whole journey, move then rollback, on one or two servers: what to click, which file the tool writes and where to copy it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="package/docs/images/readme-transfer-dark.png">
  <img alt="Two servers, one file. Move the mailboxes: the AD server writes one zip file, you carry it, the cloud server finishes and writes the global report. Go back: the AD server, then the cloud server, then the AD server again, with a Recover package and a Finalize package" src="package/docs/images/readme-transfer-light.png">
</picture>

## Convert and Recover

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="package/docs/images/readme-flows-dark.png">
  <img alt="Convert: read AD, backup, write AD, Entra Connect sync, Exchange Online. Recover: from the Convert batch, AD restored, Exchange Online check, final restore of the shared mailboxes, on-premises again" src="package/docs/images/readme-flows-light.png">
</picture>

What a Convert changes in Active Directory (a Recover puts the saved values back):

| Attribute | User mailbox | Shared mailbox |
|---|---|---|
| `msExchRecipientTypeDetails` | 1 → **2147483648** (RemoteUserMailbox) | 4 → **34359738368** (RemoteSharedMailbox) |
| `msExchRemoteRecipientType` | → **1** (3 with archive) | → **97** (99 with archive) |
| `msExchRecipientDisplayType` | → -2147483642 | → -2147483642 |
| `targetAddress` · `proxyAddresses` | → `SMTP:alias@tenant.mail.onmicrosoft.com` · + routing address | same |
| `homeMDB`, `homeMTA`, `msExchHomeServerName`, `mDBUseDefaults`, `msExchMailboxGuid` | cleared | cleared |
| retention tag (`extensionAttribute1` by default) | → `Converted` | → `Converted` |
| licence group | **added** | never |

### Shared mailbox permissions

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="package/docs/images/readme-permissions-dark.png">
  <img alt="Shared mailbox access: read in Active Directory, saved in the batch, every holder found in Exchange Online, each right granted once then read again; FullAccess from msExchMailboxSecurityDescriptor, SendAs from the Send As right, SendOnBehalf from publicDelegates" src="package/docs/images/readme-permissions-light.png">
</picture>

Exchange on-premises is down, so the tool reads the permissions where Exchange keeps a copy: on the account of the shared mailbox in Active Directory. The preview lists who will get each right; the log has the complete lists. A permission already present in Exchange Online is only verified, never added twice.

## Console

Open the console with `pwsh -STA -File .\package\Invoke-PraRemoteMailbox.ps1 -Gui` (native Fluent theme, PowerShell 7.6, English). It starts no operation by itself; every operation runs the existing engine in a separate **PowerShell 7.6** process (the same `pwsh.exe`).

The console is a guided path of five pages: **Setup** (the environment, what this server can run, the prerequisite lights from real detection, one line of run settings), **Task** (move mailboxes, roll back, complete a rollback, check a mailbox, on what: one identity to test first, the configured scope, an OU or a CSV, or a batch or package to continue), **Verify** (the Preview in plain words, then the confirmation word in any letter case), **Run** (the steps announced by the engine, with their waits and warnings in plain words; click a step or an object) and **Next steps**. The batch lists show what is **To do** and what is **Finished**. Run settings changed in the window apply to that run only, through a guarded effective copy of the configuration: the file is never rewritten. See the [reference guide, chapter 8](package/docs/PraRemoteMailbox-Guide.md#8-everyday-use).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="package/docs/images/console-run-finished-dark.png">
  <img alt="The Run page of a finished conversion: six green steps, the objects of the selected step, and the journey and backup of one mailbox" src="package/docs/images/console-run-finished-light.png">
</picture>

## Reports

Every run writes a log, a PowerShell transcript, a CSV and an HTML report. Exit codes: 0 = done, 1 = failed, 2 = done, next step required.

<table>
  <tr>
    <td width="50%" valign="top"><a href="package/docs/images/report-phase-light.png"><img alt="The HTML report of one run: the word Success, the counters, and one line per person" src="package/docs/images/report-phase-light.png"></a><br><sub><b>HTML report</b> &middot; counters, next step, then virtualized, filterable rows (tested to 100,000 rows, at most 200 rows in the page) with a filtered CSV export; needs current desktop Edge or Chrome</sub></td>
    <td width="50%" valign="top"><a href="package/docs/images/report-phase-warning-light.png"><img alt="The HTML report of a run with a warning on a shared mailbox, and the list of warnings below the table" src="package/docs/images/report-phase-warning-light.png"></a><br><sub><b>Warnings</b> &middot; something was left aside on purpose: shown in the console, the log, the CSV and the report</sub></td>
  </tr>
  <tr>
    <td width="50%" valign="top"><a href="package/docs/images/report-global-light.png"><img alt="The global report of a Convert across two servers: the times of the AD server and of the cloud server, then every person from end to end" src="package/docs/images/report-global-light.png"></a><br><sub><b>Global report</b> &middot; on two servers, the last server writes one report that follows each object from the first server to the last, with every object in full CSV files and a light HTML page</sub></td>
    <td width="50%" valign="top"><a href="package/docs/images/report-global-recover-light.png"><img alt="The global report of a rollback across three phases: Recover on the AD server, Recover on the cloud server, Finalize" src="package/docs/images/report-global-recover-light.png"></a><br><sub><b>Rollback</b> &middot; Recover on the AD server, Recover on the cloud server, then Finalize, in one report</sub></td>
  </tr>
</table>

## Requirements

| Item | Requirement |
|---|---|
| Scenario | Hybrid Exchange organisation (Exchange Server + Exchange Online) synchronised by **Entra Connect**. Exchange on-premises is not needed (it is down); Active Directory and Entra Connect must work (both lost: [PRA Cloud Mailbox](https://github.com/Nico77600/PraCloudMailbox)) |
| PowerShell | **PowerShell 7.6** (`pwsh.exe`) for the operations and the window. Windows PowerShell 5.1 and PowerShell 7.5 or earlier are refused (use the 2.2.x release on Windows PowerShell 5.1; 2.2.x is no longer supported and receives no fix) |
| Modules | RSAT `ActiveDirectory` (native in PowerShell 7 on Windows 10 1809+ / Windows Server 2019+), `ExchangeOnlineManagement` 3.10.1 or later and `Microsoft.Graph.Authentication` / `Microsoft.Graph.Users` 2.41.1 or later (both Graph modules in one same version), installed **for PowerShell 7**; `ADSync` on the Entra Connect server (loaded through the Windows PowerShell compatibility layer when used locally) |
| Licences | A licence group that gives Exchange Online to the users (shared mailboxes need no licence) |
| Console | Windows Terminal for emoji and colours; the classic console shows symbols |

The supported and recommended versions (PowerShell 7.6 LTS and its patch level, the modules, RSAT, Entra Connect Sync, the browser) are listed in the [reference guide, chapter 4](package/docs/PraRemoteMailbox-Guide.md#versions).

### Minimum permissions

Derived from the code, not from habit: no Domain Admin, no Global Administrator. The exact table, with the place in the code that justifies each line and the commands to delegate, is in the [reference guide, chapter 4](package/docs/PraRemoteMailbox-Guide.md#permissions).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="package/docs/images/readme-rights-dark.png">
  <img alt="The rights to ask for: Active Directory, the Entra Connect server, Microsoft 365 Graph, Exchange Online" src="package/docs/images/readme-rights-light.png">
</picture>

| Where | Minimum |
|---|---|
| Active Directory | **Write property** on 10 Exchange attributes (`homeMDB`, `homeMTA`, `msExchHomeServerName`, `msExchMailboxGuid`, `mDBUseDefaults`, `msExchRecipientDisplayType`, `msExchRecipientTypeDetails`, `msExchRemoteRecipientType`, `targetAddress`, `proxyAddresses`) and one `extensionAttribute` (retention tag) of the objects in scope; **write** `member` of the licence group; **read** of the objects and their security descriptors. Optional forced replication: *Replication synchronization* on the domain |
| Entra Connect server | **ADSyncOperators** (or local administrator); WinRM access when remote |
| Microsoft Graph, interactive | Delegated `User.Read.All` (consent once), and a role that can read users (for example Global Reader) |
| Microsoft Graph, certificate | Application permission `User.Read.All` (admin consent) |
| Exchange Online, interactive | **Exchange Recipient Administrator** (or the role group Recipient Management) |
| Exchange Online, certificate | Application permission `Exchange.ManageAsApp` (admin consent) and the Entra role **Exchange Recipient Administrator** for the application; a CSP certificate in `CurrentUser\My` (reference guide, annex C) |

To try the tool, the guide first lists broader rights that work quickly: they are never required, and they are to be reviewed after the rehearsal; the table above is the exact list for the real day. A few points depend on Microsoft services and are flagged for a lab check in the reference guide (*What the code cannot tell you*).

## Quick start

The short version of [Get started](#get-started), once the rights are given. PowerShell 7.6; one server, or the AD server and the cloud server.

1. **Get the rights.** Give the table *Minimum permissions* under [Requirements](#requirements) to your administrator: no Domain Admin, no Global Administrator.
2. **Put the tool on the server.** Download `PraRemoteMailbox-3.3.4.zip` from the [latest release](https://github.com/Nico77600/PraRemoteMailbox/releases/latest), extract it, unblock the folder, and install the modules for PowerShell 7 (the exact commands are in [Get started](#get-started)). On two servers, do it on both.
3. **Fill in the settings file** `config\PraRemoteMailbox.config.psd1`: scope, licence group, routing domain, Entra Connect server, tenant.
4. **Open the console** with `pwsh -STA -File .\Invoke-PraRemoteMailbox.ps1 -Gui` and make every light of the Setup page green. A server that cannot check the publisher's certificate: see [Special cases](#special-cases).
5. **Try one mailbox first**: choose *Single identity (test)*, read the Preview, type the confirmation word, then run. Read the [report](#reports), then go on with the scope of the settings file, or choose *Roll back a conversion* to go back ([Convert and Recover](#convert-and-recover)).

## Documentation

The `package` folder of this repository holds exactly the files needed to run PRA Remote Mailbox, with both guides. The zip of each [release](https://github.com/Nico77600/PraRemoteMailbox/releases) contains the same run-time files with the HTML guides; `.\tools\New-PraPackage.ps1` builds that zip content from the repository.

| Guide | Content |
|---|---|
| **[User guide](package/docs/PraRemoteMailbox-UserGuide.md)** | **The guided path in plain words**, written for someone who has never used the tool: a checklist before you start, the rights to ask for, set up once (**1 to 4**), then **A · Move mailboxes** (one test mailbox, everyone on one server, everyone on two servers) and **B · Go back** (roll back, complete the rollback). A picture for each step, what you should see and what to do if not, a table of the common messages, and a picture dictionary. |
| **[Reference guide](package/docs/PraRemoteMailbox-Guide.md)** | Everything else: the disaster scenario, what changes in Active Directory, the shared mailbox permissions, the versions, the rights (quick, then exact), the accounts and the network connections, installation and hardening, configuration, unattended execution with a certificate, ready-to-use recipes, the Windows events and exit codes, the reports, the files and the handling of the data, removal, troubleshooting, the internals, how to modify and test the tool, and the lab test campaign. |

Both guides also exist as a single HTML file with a light and a dark theme (`package/docs/PraRemoteMailbox-UserGuide.html`, `package/docs/PraRemoteMailbox-Guide.html`): download them and open them locally, or use the copies in the release zip. The pictures are generated from synthetic data by `tools\New-DocumentationImages.ps1`.

## Tests

```powershell
# PowerShell 7.6 (pwsh), like the tool; Pester 5+ and PSScriptAnalyzer 1.25.0 installed
pwsh -NoProfile -File .\tests\Invoke-TestGate.ps1     # no directory, no tenant needed
```

The gate runs the real entry script against a synthetic Active Directory, Entra Connect and Exchange Online: no write before the complete backup, stop at the first error, no write in Preview, no Apply without confirmation, memory bounds, proofs and Finalize packages. It also exercises WPF selection, Preview/Apply guards and OU/CSV targeting, and checks the documentation (pictures, names, the Graph scope documented against the one of the code). Earlier versions were validated on a real Active Directory, Entra Connect and Microsoft 365 tenant (reference guide, annex B); **3.3.1 was validated on a real lab** with two servers. Files written by the real 2.2.0 under Windows PowerShell 5.1 are replayed by the gate (`tests\PraLegacyFixtures.Tests.ps1`, fixtures frozen in `tests\fixtures\ps51-2.2.0`). `tools\Build-Documentation.ps1` and `tools\New-DocumentationImages.ps1`, which rebuild the HTML guides and the pictures on a workstation, need PowerShell 7.6 (and Microsoft Edge for the pictures).

## Security and support

- **Supported version.** Only the latest release receives fixes. A fix is a new version that replaces the package folder; watch the releases and the security advisories of this repository to be told. No support period is promised: this is a personal project, provided AS-IS.
- **Verify what you download.** The files in the ZIP are signed by their owner; the ZIP is attested and comes with a bill of materials. The checks, the thumbprint of the signing certificate and the renewal of the certificate are in [SECURITY.md](SECURITY.md); the commands are in the [reference guide, chapter 5](package/docs/PraRemoteMailbox-Guide.md#verify-what-you-downloaded).
- **Report a vulnerability** privately through the Security tab of this repository. Reports go to the maintainer only, and contributions (pull requests) are not accepted.
- **Your data.** The organisation that runs the tool is the controller of the data that the tool extracts and stores (a backup of every attribute of the users in scope with their security descriptors, the permission reports, the packages). Keep it protected and delete it once the rollback is verified: [reference guide, chapter 10](package/docs/PraRemoteMailbox-Guide.md#data-handling).

## License

[MIT](LICENSE).

## Disclaimer

This Script is a Personal project.
It's provided "AS-IS". It's not an official Microsoft product so no support can be expected from Microsoft.

As any scripts you must read carefully the documentation and test it first in a Test environment before any run in Production.

The tool changes production objects in Active Directory and creates mailboxes in Exchange Online: run the preview, review the plan, keep the backups and test in a lab before using it in a real disaster.
