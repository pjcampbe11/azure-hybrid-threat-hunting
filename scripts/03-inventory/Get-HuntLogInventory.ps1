#Requires -Version 7.2
<#
.SYNOPSIS
    Answers "where do my logs live, and what's missing?" for the Sentinel workspace and the subscription.

.DESCRIPTION
    Hunting fails quietly when a log source isn't collected: the query returns nothing and that
    looks like "clean". This script builds a coverage picture in four parts:

      1. Tables with data   - the Usage table in the workspace: billable volume per table over
                              the lookback. Cheap to query (Usage is a small summary table).
      2. Expected vs found  - compares against a list of tables a hybrid estate should have
                              (Entra, Azure, M365, Windows, ADFS, AKS, XDR) and flags gaps.
      3. Entra diagnostic   - which Entra log categories are streamed and where
         settings             (REST: providers/microsoft.aadiam/diagnosticSettings).
      4. Resource diagnostic- every resource in the subscription that SUPPORTS diagnostic settings
         settings             but has none pointing at a Log Analytics workspace. Key Vaults,
                              AKS clusters, storage, NSGs and SQL are the usual blind spots.

    Read-only. Output: case folder with one CSV/JSON per part plus a summary in the log.

.PARAMETER Lookback
    Window for the Usage query. Default 30d.

.PARAMETER SkipResourceScan
    Skip part 4 (it makes one ARM call per resource and can take minutes in large subscriptions).

.EXAMPLE
    ./Get-HuntLogInventory.ps1 -Lookback 14d
#>
[CmdletBinding()]
param(
    [ValidatePattern('^\d+d$')][string]$Lookback = '30d',
    [switch]$SkipResourceScan,
    [string]$ConfigPath
)

Import-Module (Join-Path $PSScriptRoot '../../modules/HuntKit/HuntKit.psd1') -Force
$cfg  = if ($ConfigPath) { Import-HuntConfig -Path $ConfigPath } else { Import-HuntConfig }
Assert-HuntModule -Name 'Az.OperationalInsights', 'Az.Monitor', 'Az.Resources'
$null = New-HuntCase -CaseName 'log-inventory'

# --- 1. Which tables actually receive data --------------------------------------------------
# Usage.Quantity is in MB. IsBillable filters out free tables only if you want; we keep both.
$usageKql = @"
Usage
| where TimeGenerated > ago($Lookback)
| summarize MB = round(sum(Quantity), 1), LastSeen = max(TimeGenerated), Solution = take_any(Solution) by DataType
| order by MB desc
"@
$usage = (Invoke-AzOperationalInsightsQuery -WorkspaceId $cfg.WorkspaceId -Query $usageKql -ErrorAction Stop).Results
Export-HuntResult -InputObject $usage -Name '1_tables_with_data' | Out-Null

# --- 2. Expected tables for a hybrid estate -------------------------------------------------
# Grouped by the connector or setting that feeds them, so a gap points to the fix.
$expected = [ordered]@{
    'SigninLogs'                      = 'Entra ID diagnostic setting: SignInLogs'
    'AADNonInteractiveUserSignInLogs' = 'Entra ID diagnostic setting: NonInteractiveUserSignInLogs'
    'AADServicePrincipalSignInLogs'   = 'Entra ID diagnostic setting: ServicePrincipalSignInLogs'
    'AADManagedIdentitySignInLogs'    = 'Entra ID diagnostic setting: ManagedIdentitySignInLogs'
    'AuditLogs'                       = 'Entra ID diagnostic setting: AuditLogs'
    'AADUserRiskEvents'               = 'Entra ID diagnostic setting: UserRiskEvents (P2)'
    'AADRiskyUsers'                   = 'Entra ID diagnostic setting: RiskyUsers (P2)'
    'MicrosoftGraphActivityLogs'      = 'Entra ID diagnostic setting: MicrosoftGraphActivityLogs'
    'ADFSSignInLogs'                  = 'Entra ID diagnostic setting: ADFSSignInLogs (needs Connect Health agent on AD FS)'
    'AzureActivity'                   = 'Sentinel connector: Azure Activity (subscription diagnostic setting / policy)'
    'SecurityEvent'                   = 'Sentinel connector: Windows Security Events via AMA (DCR)'
    'Event'                           = 'AMA DCR: Windows event logs (System/Application/AD FS Admin)'
    'OfficeActivity'                  = 'Sentinel connector: Microsoft 365 (formerly Office 365)'
    'SecurityAlert'                   = 'Sentinel connectors for Defender products / Defender XDR'
    'SecurityIncident'                = 'Microsoft Sentinel (created automatically)'
    'AKSAuditAdmin'                   = 'AKS diagnostic setting: kube-audit-admin (resource-specific mode)'
    'AKSControlPlane'                 = 'AKS diagnostic setting: kube-apiserver etc. (resource-specific mode)'
    'StorageBlobLogs'                 = 'Storage account (blob service) diagnostic setting'
    'AzureDiagnostics'                = 'Legacy-mode diagnostic settings (Key Vault, NSG, etc.)'
    'Syslog'                          = 'Sentinel connector: Syslog via AMA'
    'CommonSecurityLog'               = 'Sentinel connector: CEF via AMA (firewalls, proxies)'
    'DeviceProcessEvents'             = 'Defender XDR connector: stream Defender for Endpoint raw events (optional; advanced hunting has 30 days anyway)'
}
$found = @($usage.DataType)
$gaps = foreach ($t in $expected.Keys) {
    [pscustomobject]@{
        Table    = $t
        Present  = $found -contains $t
        FedBy    = $expected[$t]
    }
}
Export-HuntResult -InputObject $gaps -Name '2_expected_vs_found' | Out-Null
foreach ($g in $gaps | Where-Object { -not $_.Present }) {
    Write-HuntLog "MISSING $($g.Table) -> $($g.FedBy)" -Level WARN
}

# --- 3. Entra ID diagnostic settings --------------------------------------------------------
# Tenant-level setting, so it's addressed from the provider root, not a subscription.
$aad = Invoke-AzRestMethod -Method GET -Path '/providers/microsoft.aadiam/diagnosticSettings?api-version=2017-04-01-preview'
if ($aad.StatusCode -eq 200) {
    $settings = ($aad.Content | ConvertFrom-Json).value
    $rows = foreach ($s in $settings) {
        foreach ($l in $s.properties.logs) {
            [pscustomobject]@{
                Setting     = $s.name
                Category    = $l.category
                Enabled     = $l.enabled
                Workspace   = $s.properties.workspaceId
                StorageAcct = $s.properties.storageAccountId
                EventHub    = $s.properties.eventHubAuthorizationRuleId
            }
        }
    }
    Export-HuntResult -InputObject $rows -Name '3_entra_diagnostic_settings' | Out-Null
} else {
    Write-HuntLog "Entra diagnostic settings not readable (HTTP $($aad.StatusCode)). Needs Security Administrator or Global Reader on the tenant + Reader at '/'." -Level WARN
}

# --- 4. Azure resources with no diagnostic setting -> Log Analytics -------------------------
if (-not $SkipResourceScan) {
    Set-AzContext -Subscription $cfg.SubscriptionId | Out-Null
    # Resource types worth logging for security. Extend as needed.
    $types = 'Microsoft.KeyVault/vaults', 'Microsoft.ContainerService/managedClusters',
             'Microsoft.Storage/storageAccounts', 'Microsoft.Network/networkSecurityGroups',
             'Microsoft.Sql/servers', 'Microsoft.Web/sites', 'Microsoft.Network/azureFirewalls',
             'Microsoft.Network/applicationGateways', 'Microsoft.Automation/automationAccounts',
             'Microsoft.Logic/workflows', 'Microsoft.CognitiveServices/accounts'
    $resources = Get-AzResource | Where-Object { $types -contains $_.ResourceType }
    $diagRows = foreach ($r in $resources) {
        # Storage diagnostic settings live on each service (blob/file/queue/table), not the account.
        $target = if ($r.ResourceType -eq 'Microsoft.Storage/storageAccounts') { "$($r.ResourceId)/blobServices/default" } else { $r.ResourceId }
        $ds = Get-AzDiagnosticSetting -ResourceId $target -ErrorAction SilentlyContinue
        $toLaw = @($ds | Where-Object { $_.WorkspaceId })
        [pscustomobject]@{
            Name          = $r.Name
            Type          = $r.ResourceType
            ResourceGroup = $r.ResourceGroupName
            DiagSettings  = @($ds).Count
            ToLogAnalytics= $toLaw.Count -gt 0
            Workspace     = ($toLaw.WorkspaceId | Select-Object -First 1)
        }
    }
    Export-HuntResult -InputObject $diagRows -Name '4_resource_diagnostic_coverage' | Out-Null
    $blind = @($diagRows | Where-Object { -not $_.ToLogAnalytics })
    Write-HuntLog "$($blind.Count) of $(@($diagRows).Count) security-relevant resources send nothing to Log Analytics." -Level ($blind.Count ? 'FINDING' : 'INFO')
}

Write-HuntLog 'Inventory complete.'
