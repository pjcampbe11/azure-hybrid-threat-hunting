#Requires -Version 7.2
<#
.SYNOPSIS
    Deletes the lab resource group - but only if it carries the Purpose=threat-hunting-lab tag.

.DESCRIPTION
    Deleting a resource group removes everything in it permanently (VMs, disks, Key Vault,
    workspace). Safety checks before anything is deleted:
      1. The RG must exist and be tagged Purpose = threat-hunting-lab (set by New-HuntLabEnvironment.ps1).
      2. The resource list is printed so you see exactly what goes.
      3. ConfirmImpact High: PowerShell asks for confirmation unless you pass -Confirm:$false.
    Key Vault soft-delete keeps the vault recoverable for its retention period; pass -PurgeKeyVault
    to purge it too (needed if you want to reuse the same vault name).

.EXAMPLE
    ./Remove-HuntLabEnvironment.ps1 -WhatIf
.EXAMPLE
    ./Remove-HuntLabEnvironment.ps1
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [switch]$PurgeKeyVault,
    [string]$ConfigPath
)

Import-Module (Join-Path $PSScriptRoot '../../modules/HuntKit/HuntKit.psd1') -Force
$cfg = if ($ConfigPath) { Import-HuntConfig -Path $ConfigPath } else { Import-HuntConfig }
Set-AzContext -Subscription $cfg.SubscriptionId | Out-Null
$rgName = $cfg.Lab.ResourceGroup

$rg = Get-AzResourceGroup -Name $rgName -ErrorAction SilentlyContinue
if (-not $rg) { Write-Host "Resource group $rgName not found - nothing to delete."; return }
if ($rg.Tags.Purpose -ne 'threat-hunting-lab') { throw "RG $rgName isn't tagged Purpose=threat-hunting-lab. Not deleting." }

$res = Get-AzResource -ResourceGroupName $rgName | Sort-Object ResourceType
Write-Host "`nResources in $rgName that will be PERMANENTLY deleted:" -ForegroundColor Yellow
$res | Format-Table Name, ResourceType -AutoSize
$kvNames = @($res | Where-Object ResourceType -eq 'Microsoft.KeyVault/vaults' | ForEach-Object Name)

if ($PSCmdlet.ShouldProcess($rgName, "Delete resource group and $($res.Count) resources")) {
    Remove-AzResourceGroup -Name $rgName -Force | Out-Null
    Write-Host "Deleted $rgName." -ForegroundColor Green
    if ($PurgeKeyVault) {
        foreach ($kv in $kvNames) {
            Remove-AzKeyVault -VaultName $kv -Location $cfg.Lab.Location -InRemovedState -Force -ErrorAction SilentlyContinue
            Write-Host "Purged soft-deleted vault $kv."
        }
    }
}
