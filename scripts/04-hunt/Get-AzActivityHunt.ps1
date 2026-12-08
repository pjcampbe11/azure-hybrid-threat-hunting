#Requires -Version 7.2
<#
.SYNOPSIS
    Hunts the Azure control plane (Activity log) for attacker-favoured operations, without needing Sentinel.

.DESCRIPTION
    The Azure Activity log records every write/delete/action through Azure Resource Manager
    (portal, CLI, PowerShell, Terraform, SDKs) for 90 days, whether or not you export it.
    Get-AzActivityLog reads it straight from ARM.

    Operations hunted (Resource provider/operation names as ARM records them):
      Microsoft.Authorization/roleAssignments/write          privilege grants / persistence
      Microsoft.Authorization/elevateAccess/action           Global Admin took User Access Administrator at root "/"
      Microsoft.Compute/virtualMachines/runCommand/action    code execution on VMs (classic Run Command)
      Microsoft.Compute/virtualMachines/runCommands/write    code execution on VMs (managed Run Command)
      Microsoft.Compute/virtualMachines/extensions/write     Custom Script Extension = code execution
      Microsoft.Compute/disks/beginGetAccess/action          disk SAS export (data theft)
      Microsoft.Compute/snapshots/write                      snapshot (often before export)
      Microsoft.Insights/diagnosticSettings/delete           logging disabled
      Microsoft.Network/networkSecurityGroups/securityRules/write   firewall opened
      Microsoft.KeyVault/vaults/accessPolicies/write         Key Vault access added (legacy model)
      Microsoft.Storage/storageAccounts/listKeys/action      storage key read = full data access
      Microsoft.ContainerService/managedClusters/listClusterAdminCredential/action  AKS admin kubeconfig
      Microsoft.Resources/deployments/write                  ARM deployments (watch for unusual callers)

    Results are grouped by caller and IP so one compromised identity stands out.

.EXAMPLE
    ./Get-AzActivityHunt.ps1 -Days 14
.EXAMPLE
    ./Get-AzActivityHunt.ps1 -Caller attacker@contoso.com -Days 30
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 90)][int]$Days = 7,
    [string]$Caller,
    [string]$ConfigPath
)

Import-Module (Join-Path $PSScriptRoot '../../modules/HuntKit/HuntKit.psd1') -Force
$cfg = if ($ConfigPath) { Import-HuntConfig -Path $ConfigPath } else { Import-HuntConfig }
Assert-HuntModule -Name 'Az.Monitor'
Set-AzContext -Subscription $cfg.SubscriptionId | Out-Null
$null = New-HuntCase -CaseName 'azure-activity-hunt'

$ops = @(
    'Microsoft.Authorization/roleAssignments/write',
    'Microsoft.Authorization/elevateAccess/action',
    'Microsoft.Compute/virtualMachines/runCommand/action',
    'Microsoft.Compute/virtualMachines/runCommands/write',
    'Microsoft.Compute/virtualMachines/extensions/write',
    'Microsoft.Compute/disks/beginGetAccess/action',
    'Microsoft.Compute/snapshots/write',
    'Microsoft.Insights/diagnosticSettings/delete',
    'Microsoft.Network/networkSecurityGroups/securityRules/write',
    'Microsoft.KeyVault/vaults/accessPolicies/write',
    'Microsoft.Storage/storageAccounts/listKeys/action',
    'Microsoft.ContainerService/managedClusters/listClusterAdminCredential/action',
    'Microsoft.Resources/deployments/write'
)

$start = (Get-Date).AddDays(-$Days)
$logArgs = @{ StartTime = $start; EndTime = (Get-Date); MaxRecord = 100000; WarningAction = 'SilentlyContinue' }
if ($Caller) { $logArgs.Caller = $Caller }
Write-HuntLog "Reading activity log since $($start.ToString('u')) $(if ($Caller) { "for caller $Caller" })"
$events = Get-AzActivityLog @logArgs

# OperationName.Value holds the provider/operation string; match case-insensitively.
$hits = $events | Where-Object { $ops -contains $_.OperationName.Value -or $ops -contains $_.Authorization.Action } |
    Select-Object @{ n = 'TimeUtc'; e = { $_.EventTimestamp.ToUniversalTime() } },
                  @{ n = 'Operation'; e = { $_.OperationName.Value } },
                  @{ n = 'Status'; e = { $_.Status.Value } },
                  Caller,
                  @{ n = 'CallerIp'; e = { $_.HttpRequest.ClientIpAddress } },
                  ResourceGroupName,
                  ResourceId,
                  CorrelationId,
                  @{ n = 'Claims_appid'; e = { try { $_.Claims.Content['appid'] } catch { $null } } }

# Only "Succeeded"/"Started" rows matter for impact; keep all for context but count successes.
Export-HuntResult -InputObject $hits -Name 'activity_suspicious_operations' | Out-Null
$byCaller = $hits | Where-Object Status -in 'Succeeded', 'Started', 'Accepted' |
            Group-Object Caller, CallerIp, Operation | Sort-Object Count -Descending |
            Select-Object Count, @{ n = 'Caller|IP|Operation'; e = { $_.Name } }
Export-HuntResult -InputObject $byCaller -Name 'activity_by_caller_ip_operation' | Out-Null
$byCaller | Select-Object -First 20 | ForEach-Object { Write-HuntLog "$($_.Count)x $($_.'Caller|IP|Operation')" -Level FINDING }
