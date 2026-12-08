@{
    # Module manifest for HuntKit - shared helpers for azure-hybrid-threat-hunting.
    RootModule        = 'HuntKit.psm1'
    ModuleVersion     = '1.0.0'
    GUID              = '5d3c8e2a-7b41-4f0e-9a6d-2c1f8b9e4a70'
    Author            = 'Pat Campbell'
    Description       = 'Case folders, hashed evidence export, KQL file loading and Graph paging for Azure / Microsoft hybrid threat hunting.'
    PowerShellVersion = '7.2'
    FunctionsToExport = @(
        'Import-HuntConfig', 'New-HuntCase', 'Write-HuntLog', 'Export-HuntResult',
        'Get-HuntKqlFile', 'ConvertFrom-HuntSecureToken', 'Assert-HuntModule', 'Invoke-HuntGraphPaged'
    )
    CmdletsToExport   = @()
    VariablesToExport = @()
    AliasesToExport   = @()
}
