#
#  PRA Remote Mailbox - module manifest
#  --------------------------------------------------------------------------
#  Author  : Nicolas Fabert
#  Version : see ModuleVersion (single source: Get-PraToolVersion of PRA.Common; a test checks both and the CHANGELOG)
#
#  Imported by Invoke-PraRemoteMailbox.ps1, by the window (PRA.Gui) and by the direct GUI helper
#  (module\PRA.Gui.Directory.ps1) with: Import-Module <package>\PraRemoteMailbox.psd1 -Force
#
#  What the root module (PraRemoteMailbox.psm1) loads: PRA.Common and PRA.Directory (which loads PRA.Backup). The other
#  parts keep their on-demand import, on purpose:
#    - module\PRA.Cloud.psm1 is imported only when the cloud phase needs it (in the dedicated process the Microsoft Graph
#      modules load before ExchangeOnlineManagement);
#    - module\PRA.Gui.psm1 is imported only for -Gui.
#  A manifest cannot express a conditional load order, so those two are not NestedModules.
#
#  FunctionsToExport is the list of the functions that the entry script, the window, the GUI helper, PRA.Cloud, PRA.Backup
#  and PRA.Directory call across module boundaries (a test recomputes it from the code). The other functions stay internal.
#
@{
    RootModule            = 'PraRemoteMailbox.psm1'
    ModuleVersion         = '3.3.3'
    GUID                  = '1d97585b-d077-4d74-bf10-4e36d16308b6'
    Author                = 'Nicolas Fabert'
    Description           = 'PRA Remote Mailbox: disaster-recovery tool for an Exchange hybrid environment. Converts on-premises mailboxes to remote mailboxes and back (Active Directory and Exchange Online), with a backup before every write, a proof after it, a guided console and a transfer package between the Active Directory server and the cloud server.'
    PowerShellVersion     = '7.6'
    CompatiblePSEditions  = @('Core')

    # Functions called by Invoke-PraRemoteMailbox.ps1, the window and the other modules. The other functions stay internal.
    FunctionsToExport     = @(
        # Console, log, audit and run result (PRA.Common)
        'Write-PraBanner', 'Write-PraStep', 'Write-PraItem', 'Write-PraHost', 'Write-PraLog', 'Write-PraEvent', 'Write-PraProgress', 'Initialize-PraAudit', 'Complete-PraRun',
        # Configuration, paths and CSV (PRA.Common)
        'Import-PraConfiguration', 'Test-PraScopeConfiguration', 'New-PraEffectiveConfiguration', 'Get-PraConfigurationDifference', 'Resolve-PraPath', 'Read-PraCsvText', 'Read-PraTargetCsv', 'Get-PraTargetOverride', 'Get-PraToolVersion', 'Get-PraCloudModuleReport', 'Get-PraValue', 'Get-PraList', 'ConvertTo-PraBatchArgument',
        # Ordinal helpers, JSON and native calls (PRA.Common)
        'Test-PraOrdinalEqual', 'Test-PraOrdinalIgnoreCaseEqual', 'Test-PraOrdinalIn', 'Test-PraOrdinalIgnoreCaseIn', 'Get-PraOrdinalSorted', 'Get-PraOrdinalUnique', 'New-PraRecordIndex', 'Get-PraRecordIndex', 'Find-PraRecord', 'ConvertTo-PraImmutableId', 'Get-PraSourceAnchor', 'Compare-PraX500Address', 'ConvertFrom-PraJson', 'Get-PraNativeProcessApi', 'Get-PraUnsignedFileAdvice', 'Write-PraGraphSkippedNotice', 'Get-PraPinnedModuleFileHash', 'Write-PraConsoleNotice', 'Get-PraWin32ErrorText', 'Test-PraOwnEntryProcess',
        # Private folders, phase data and transfer package (PRA.Common)
        'New-PraPrivateDirectorySecurity', 'Initialize-PraPrivateFolder', 'Register-PraObjectName', 'Register-PraObjectBackup', 'Save-PraPhaseData', 'Copy-PraPhaseData', 'Copy-PraPhaseFile', 'Test-PraBatchSideFile', 'Write-PraRetentionProof', 'Get-PraRetentionProof', 'Test-PraRetentionCheckRecord', 'Test-PraCloudMailboxKept', 'Get-PraBatchApplyState', 'Get-PraConvertCloudDone', 'Get-PraTransferPackageName', 'Get-PraTransferPackage', 'New-PraTransferPackage', 'Import-PraTransferPackage',
        # Run environment checks (PRA.Common)
        'Get-PraPhysicalPath', 'Write-PraRuntimeReport', 'Write-PraRunWarning', 'Add-PraOverride', 'Initialize-PraWindowsEvent', 'Write-PraApplyStarted', 'Get-PraFolderExposure', 'Write-PraFolderExposure', 'Format-PraExposureRefusal', 'Initialize-PraInboxFolder', 'Write-PraRunSetting', 'Write-PraCertificateWarning', 'Format-PraFingerprint', 'Test-PraPackageOrigin', 'Get-PraRunIdentity', 'Get-PraIdentityDifference', 'New-PraAuthKeyFile', 'Write-PraAuthSidecar', 'Test-PraAuthPassphraseEqual', 'Get-PraAuthVerdict', 'Get-PraKeyFileExposure', 'Write-PraVerifiedMarker', 'Test-PraVerifiedMarker', 'Get-PraFinalizeOriginalComparison', 'Get-PraOriginalFinding', 'ConvertTo-PraSafeText', 'New-PraProtection', 'Enable-PraProtection', 'Disable-PraProtection', 'Get-PraProtection', 'Test-PraProtectionOn', 'Get-PraProtectionLabel', 'Test-PraProtectionKey', 'Write-PraProtectedFile', 'Test-PraProtectedFile', 'Open-PraContentStream', 'Read-PraFileText', 'Read-PraFileHead', 'Get-PraCleanupCandidate', 'Invoke-PraCleanup', 'Format-PraCleanupSize', 'Get-PraImportSelection', 'Get-PraImportOwnFolder', 'Get-PraImportMarkerPath', 'New-PraImportUndo', 'Register-PraImportMarker', 'Undo-PraImport', 'Test-PraCertificateSignIn',
        # Active Directory, backup and proof (PRA.Directory)
        'Initialize-PraDirectory', 'Read-PraDomainIdentity', 'Test-PraBatchOrigin', 'Get-PraBatchServerFinding', 'Test-PraServerInDomain', 'Initialize-PraPermissionCache', 'Get-PraUser', 'Resolve-PraGroup', 'Get-PraGroupMember', 'Get-PraExpectedX500', 'Test-PraCloudX500Value', 'Get-PraTarget', 'Find-PraRecoverOfBatch', 'Get-PraJournalTouchedObject', 'Assert-PraJournalChain', 'New-PraRow', 'New-PraPlan', 'Invoke-PraAdPreview', 'Invoke-PraAdBatch', 'Invoke-PraAdReplication', 'Invoke-PraSync', 'Test-PraSyncServer', 'Start-PraSyncProbe', 'Import-PraBackup', 'Import-PraProof', 'Assert-PraReceipt', 'Assert-PraCloudProofObject', 'Assert-PraFollowupState', 'Get-PraHash', 'Write-PraImmutableFile', 'New-PraPrivateDirectory', 'Write-PraJournal', 'Test-PraPlanChange'
    )
    CmdletsToExport       = @()
    VariablesToExport     = @()
    AliasesToExport       = @()
}
