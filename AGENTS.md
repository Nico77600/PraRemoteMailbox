# Development and publication

## Development

- Preserve existing test, packaging, installation, and local deployment procedures.
- Run the project's existing validation commands before promoting a change.
- Keep private configuration, credentials, customer data, and backup files out of commits and release packages.
- Commits carry only the repository owner's identity. Do not add co-author trailers for assistants or tools.
- Preview public changes and obtain the repository owner's approval before publishing.

## Changes to main

1. Fetch public main and prepare a short-lived branch from the current public history.
2. Include only the intended changes; do not import private development history.
3. Push the branch, open a pull request targeting main, and review the diff and available checks.
4. Merge the pull request. The initial solo-maintainer baseline requires no second-person approval.
5. Refresh the public clone after merging without discarding unrelated local changes.

Direct pushes, force pushes, and deletion of public main are prohibited. Do not bypass or weaken repository rules. New required CI checks and Git commit-signing requirements must be established and approved before they become blocking.

## Releases

1. Use a new version and create its v-prefixed tag on the intended commit already merged into public main.
2. Never move, delete, or reuse an existing version tag.
3. Use the existing packaging procedure on the reviewed release source. Complete any configured signing before packaging.
4. Create a draft release and upload all intended assets before publication. Check the tag, commit, version, asset inventory, and hashes.
5. Publish the complete draft. Published assets are immutable; a correction requires a new version.
6. If configured, confirm the attestation workflow succeeds for the distributed files. A source-only fallback does not attest a missing release ZIP.
7. After publishing, add this notice at the top of the release notes of the version it replaces (the release body stays editable; its tag and assets do not change):

   ```markdown
   > [!WARNING]
   > **This is not the latest version.** Download the current one from the [latest release](https://github.com/Nico77600/PraRemoteMailbox/releases/latest).
   ```

## Security and recovery

Keep secret scanning and push protection enabled. Do not routinely bypass alerts. Dependency scanning is not a replacement for the project's tests and analysis. Follow SECURITY.md for sensitive reports. Maintain versioned backups of public Git history, release assets, and settings outside the repository; keep an additional copy off the development machine.

For a new public repository, configure these branch/tag protections and future-release immutability before the first release. Enable dependency graph, Dependabot alerts, secret scanning, push protection, and private vulnerability reporting. Personal-account repositories do not automatically inherit these settings. Automatic merges and automated dependency-update pull requests are not part of this baseline.

## CI and provenance

GitHub Actions runs the existing tests and package builder on a disposable Windows runner using the project's configured PowerShell edition. It does not connect to the development lab or use publication credentials. CI helpers live under .github/scripts and are not part of the runtime package.

PowerShell syntax and analyzer execution must succeed. PSScriptAnalyzer diagnostics and CodeQL findings are initially advisory, not automatically fixed. CodeQL analyzes workflows and, where configured, C# sources; it does not analyze PowerShell. An unsuccessful scan is not evidence of security or complete coverage.

Required validation checks are enabled only after successful GitHub runs. Do not bypass them or weaken existing tests to publish. If a check fails, inspect its evidence and address the cause.

The release attestation workflow does not build or execute repository code. It attests the actual published ZIP bytes; it does not prove their original build. Manual attestation must run from the default branch with an explicit existing release tag. Missing releases or ZIPs fail explicitly; no source archive is substituted.

Actions are pinned to full commit IDs, each with its exact release tag in a comment on the same line. Updates require review of the action source and an explicit pin change, and the repository's allowed-actions list names the same commits. Repository policies may reject unpinned or unapproved actions; never relax them to merge a contribution.

The CI PowerShell, Pester and PSScriptAnalyzer are pinned in .github/ci-pins.json: the version and the hash of the official archive or package change together, in one commit. The module that a test reads (Microsoft.Graph.Authentication 2.41.1, whose real unsigned loader a test checks) is pinned the same way in its "testModules" list, at that exact version on purpose: the monthly watch does not report a newer release of it, and the CI installs it so that the test runs and is never skipped. CI runs on PowerShell 7.6, the only PowerShell 7 line the tool supports. A monthly workflow compares the pins and the declared minimum versions with the public sources and reports; it fails only when a pinned version is named by an advisory, the support of the pinned PowerShell line has ended, or a pinned action commit is no longer the commit of its tag. It opens no issue and no pull request.

tools/New-Sbom.ps1 writes the bill of materials and the dependency declaration of a release ZIP at packaging time (the CI Package stage runs it on the built package and checks the result), and tools/Compare-ReleaseSource.ps1 compares a release ZIP with the source committed in git, byte for byte.
