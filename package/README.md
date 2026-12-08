# PRA Remote Mailbox

When the on-premises Exchange servers are lost, gives every user a mailbox in Exchange Online and rolls everything back when Exchange is available again. PowerShell 7.6 engine, used through its console (a WPF window) or the command line. Author: Nicolas Fabert. Version 3.3.2.

This folder contains everything needed to run the tool: `Invoke-PraRemoteMailbox.ps1`, its modules and WPF window, the configuration and CSV samples, the report template and the two guides (user guide and reference guide). Tests and build tools stay outside it, in the repository.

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

## Requirements

- PowerShell 7.6 (`pwsh.exe`) for the operations and the window. Windows PowerShell 5.1 and PowerShell 7.5 or earlier are refused; the 2.2.x releases are the Windows PowerShell 5.1 version, no longer supported and without any fix. Backups written by 2.x restore unchanged.
- RSAT `ActiveDirectory`, `ExchangeOnlineManagement` 3.10.1 or later, `Microsoft.Graph.Authentication` and `Microsoft.Graph.Users` 2.41.1 or later (both in one same version), installed for PowerShell 7.
- A hybrid Exchange organisation synchronised by Entra Connect, and the minimum permissions listed in the [reference guide, chapter 4](docs/PraRemoteMailbox-Guide.md#4-prerequisites) (derived from the code; the plain version is in the [user guide, chapter 2](docs/PraRemoteMailbox-UserGuide.md#2-before-you-start)).
- Windows Terminal for emoji and colours.
- The supported and recommended versions of PowerShell and of the modules: [reference guide, chapter 4](docs/PraRemoteMailbox-Guide.md#versions).
- To read the HTML report: a current desktop Microsoft Edge or Google Chrome (the report is compressed and needs `DecompressionStream`; the CSV with the same name works everywhere).

## Quick start

The console is the usual way to use the tool. In PowerShell 7.6, in this folder:

```powershell
Get-ChildItem . -Recurse -File -Force | Unblock-File   # once: Windows blocks downloaded files
notepad .\config\PraRemoteMailbox.config.psd1           # scope, licence group, routing domain, Entra Connect, tenant
pwsh -STA -File .\Invoke-PraRemoteMailbox.ps1 -Gui      # the console: Setup, Task, Verify, Run, Next steps
```

**The server cannot check the publisher's certificate** (no Internet, as on a server rebuilt after a disaster): PowerShell may refuse the script, or a PowerShell window may stay open on its own while the console waits. Start the console with `pwsh -ExecutionPolicy Bypass -STA -File .\Invoke-PraRemoteMailbox.ps1 -Gui`. The tool still checks its own signatures and every file at each start. A policy set by Group Policy wins over `-ExecutionPolicy`: see the [reference guide, chapter 5](docs/PraRemoteMailbox-Guide.md#execution-policy-publisher-trust-and-application-control).

The same work from the command line (Preview unless `-Mode Apply`):

```powershell
.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Identity jdupont@contoso.com   # preview: nothing is written
.\Invoke-PraRemoteMailbox.ps1 -Action Convert -Mode Apply                     # backup, AD, sync, Exchange Online
.\Invoke-PraRemoteMailbox.ps1 -Action Recover -Batch 1d5ac20b -Mode Apply     # roll a batch back
.\Invoke-PraRemoteMailbox.ps1 -Action Check -Identity jdupont@contoso.com     # provisioned or not in Exchange Online
```

Keep the `Backups` folder on a durable, protected volume: the backups are the only way back.

## Package integrity

The tool runs only from a package signed by its owner. `module\Test-PackageIntegrity.ps1` and `PackageIntegrity.psd1` must carry a valid, timestamped signature of `0F28E442889F17B5F4D251E8F96E7CC6E2C9C6D6`; every PowerShell file must be signed by the same owner; every stable file (modules, XAML, template, sample CSV files, README, licence, change log, guide, images) must match the signed manifest. The entry script, each module and the GUI helper check this first. A changed, missing, duplicated, unexpected or reparse-point file stops the tool before any import, window or operation. There is no unsigned mode, switch or environment bypass; do not disable your execution policy or this check to clear an error.

Edit only `config\PraRemoteMailbox.config.psd1` and your own CSV lists in `config\`: they are data, outside the check, like the generated `Backups`, `logs` and `reports` folders. A signature detects a change; it does not stop the file system from being written.

Output folders: `Storage.BackupFolder`, `Logging.Folder` and `Report.Folder` must be either a folder outside the package or, inside the package, exactly the canonical `Backups`, `logs` and `reports` folder (a sub-folder of its own canonical folder is accepted; the letter case of the name is not compared). Any other folder inside the package, such as `.\audit`, is refused with a clear message before a file is written, because the integrity check would reject the unexpected files at the next start. The check uses the physical location resolved by Windows (`\\?\` prefix, junction, SUBST, 8.3 name and legacy aliases included) and refuses a path it cannot resolve. Choose an external path for a custom location.

## Content

| Item | Role |
|---|---|
| `Invoke-PraRemoteMailbox.ps1` | Entry script. |
| `module\` | Modules, WPF window (`PRA.Gui.xaml`), direct GUI helper and the integrity verifier. |
| `config\` | Configuration to fill in and the two CSV samples. |
| `templates\` | HTML report template. |
| `docs\` | User guide and reference guide, Markdown and self-contained HTML, with images. |
| `PraRemoteMailbox.psd1`, `PraRemoteMailbox.psm1` | Module manifest and root module (loaded by the script). |
| `PackageIntegrity.psd1` | Owner-signed manifest of the stable files. |
| `README.md` | This package readme. |
| `LICENSE` | MIT license. |
| `CHANGELOG.md` | Change log (added to release packages by the package builder). |

## Security and support

Only the latest release receives fixes: a fix is a new version that replaces this folder. Watch the releases and the security advisories of https://github.com/Nico77600/PraRemoteMailbox to be told. Report a vulnerability privately through the Security tab of that repository (reports go to the maintainer only); contributions (pull requests) are not accepted. The organisation that runs the tool is the controller of the data that it extracts and stores: see [chapter 10 of the reference guide](docs/PraRemoteMailbox-Guide.md#data-handling).

## Documentation

- [User guide](docs/PraRemoteMailbox-UserGuide.md) - the guided path in plain words, one picture per step; also `docs/PraRemoteMailbox-UserGuide.html`, a single file to open locally
- [Reference guide](docs/PraRemoteMailbox-Guide.md) - everything else, including the exact minimum permissions; also `docs/PraRemoteMailbox-Guide.html`

Project page, releases and change log: https://github.com/Nico77600/PraRemoteMailbox

License: [MIT](LICENSE).

## Disclaimer

This Script is a Personal project.
It's provided "AS-IS". It's not an official Microsoft product so no support can be expected from Microsoft.

As any scripts you must read carefully the documentation and test it first in a Test environment before any run in Production.

The tool changes production objects in Active Directory and creates mailboxes in Exchange Online: run the preview, review the plan, keep the backups and test in a lab before using it in a real disaster.
