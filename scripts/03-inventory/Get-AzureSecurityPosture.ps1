#Requires -Version 7.2
<#
.SYNOPSIS
    Fast attack-surface snapshot of an Azure subscription, the things hunters check first.

.DESCRIPTION
    Read-only checks:
      * Defender for Cloud plans    which workload protections are on (Servers, Storage, Key Vault,
                                    Resource Manager, Containers, ...). An "off" plan means no alerts
                                    from that layer.
      * Internet-exposed VMs        VMs with a public IP, and NSG rules allowing 3389/22/5985/5986
                                    from Any / Internet / 0.0.0.0/0.
      * Storage                     accounts that allow public blob access or shared key auth.
      * Key Vault                   vaults using legacy access policies instead of Azure RBAC, and
                                    vaults with public network access fully open.
      * Privileged RBAC             Owner / Contributor / User Access Administrator assignments at
                                    subscription scope, with principal type (watch for guests and
                                    service principals).
      * Managed identities          VMs with a managed identity (an attacker on the VM can get its token
                                    from IMDS at 169.254.169.254) and what that identity can touch.

.EXAMPLE
    ./Get-AzureSecurityPosture.ps1
#>
[CmdletBinding()]
param([string]$ConfigPath)

Import-Module (Join-Path $PSScriptRoot '../../modules/HuntKit/HuntKit.psd1') -Force
$cfg = if ($ConfigPath) { Import-HuntConfig -Path $ConfigPath } else { Import-HuntConfig }
Assert-HuntModule -Name 'Az.Security', 'Az.Network', 'Az.Compute', 'Az.Resources', 'Az.Storage', 'Az.KeyVault'
Set-AzContext -Subscription $cfg.SubscriptionId | Out-Null
$null = New-HuntCase -CaseName 'azure-posture'
$subScope = "/subscriptions/$($cfg.SubscriptionId)"

# --- Defender for Cloud plans ---------------------------------------------------------------
$plans = Get-AzSecurityPricing | Select-Object Name, PricingTier, SubPlan, FreeTrialRemainingTime
Export-HuntResult -InputObject $plans -Name 'defender_plans' | Out-Null
$plans | Where-Object PricingTier -ne 'Standard' | ForEach-Object { Write-HuntLog "Defender plan OFF: $($_.Name)" -Level FINDING }

# --- Management ports open to the internet --------------------------------------------------
$mgmtPorts   = '22', '3389', '5985', '5986'
$openSources = '*', 'Internet', '0.0.0.0/0', 'Any'
$nsgRows = foreach ($nsg in Get-AzNetworkSecurityGroup) {
    foreach ($rule in $nsg.SecurityRules | Where-Object { $_.Direction -eq 'Inbound' -and $_.Access -eq 'Allow' }) {
        $srcOpen = @($rule.SourceAddressPrefix) | Where-Object { $openSources -contains $_ }
        if (-not $srcOpen) { continue }
        # Port can be '*', a single port, or a range like '3380-3400'.
        foreach ($p in @($rule.DestinationPortRange)) {
            $hit = $p -eq '*' -or ($mgmtPorts | Where-Object {
                if ($p -match '^(\d+)-(\d+)$') { [int]$_ -ge [int]$Matches[1] -and [int]$_ -le [int]$Matches[2] } else { $_ -eq $p }
            })
            if ($hit) {
                [pscustomobject]@{ NSG = $nsg.Name; ResourceGroup = $nsg.ResourceGroupName; Rule = $rule.Name; Port = $p; Source = ($srcOpen -join ','); Priority = $rule.Priority }
            }
        }
    }
}
Export-HuntResult -InputObject $nsgRows -Name 'nsg_mgmt_ports_open_to_internet' | Out-Null
if ($nsgRows) { Write-HuntLog "$(@($nsgRows).Count) NSG rule(s) expose management ports to the internet." -Level FINDING }

# Public IPs attached to VM NICs.
$pips = Get-AzPublicIpAddress | Where-Object { $_.IpConfiguration.Id -match '/networkInterfaces/' }
$vmPip = foreach ($p in $pips) {
    [pscustomobject]@{ PublicIp = $p.IpAddress; Name = $p.Name; Nic = ($p.IpConfiguration.Id -split '/')[8]; ResourceGroup = $p.ResourceGroupName }
}
Export-HuntResult -InputObject $vmPip -Name 'vm_public_ips' | Out-Null

# --- Storage --------------------------------------------------------------------------------
$sa = Get-AzStorageAccount | Select-Object StorageAccountName, ResourceGroupName, AllowBlobPublicAccess,
      AllowSharedKeyAccess, MinimumTlsVersion, @{ n = 'PublicNetworkAccess'; e = { $_.PublicNetworkAccess } }
Export-HuntResult -InputObject $sa -Name 'storage_accounts' | Out-Null
$sa | Where-Object AllowBlobPublicAccess | ForEach-Object { Write-HuntLog "Storage allows public blob access: $($_.StorageAccountName)" -Level FINDING }

# --- Key Vault ------------------------------------------------------------------------------
$kv = foreach ($v in Get-AzKeyVault) {
    $d = Get-AzKeyVault -VaultName $v.VaultName -ResourceGroupName $v.ResourceGroupName
    [pscustomobject]@{
        Vault               = $d.VaultName
        RbacAuthorization   = $d.EnableRbacAuthorization
        AccessPolicies      = @($d.AccessPolicies).Count
        PublicNetworkAccess = $d.PublicNetworkAccess
        PurgeProtection     = $d.EnablePurgeProtection
    }
}
Export-HuntResult -InputObject $kv -Name 'key_vaults' | Out-Null

# --- Privileged Azure RBAC at subscription scope --------------------------------------------
$priv = Get-AzRoleAssignment -Scope $subScope |
        Where-Object { $_.Scope -eq $subScope -and $_.RoleDefinitionName -in 'Owner', 'Contributor', 'User Access Administrator', 'Role Based Access Control Administrator' } |
        Select-Object RoleDefinitionName, DisplayName, SignInName, ObjectType, ObjectId
Export-HuntResult -InputObject $priv -Name 'privileged_rbac_subscription' | Out-Null
$priv | Where-Object { $_.SignInName -match '#EXT#' } | ForEach-Object { Write-HuntLog "Guest with $($_.RoleDefinitionName) on subscription: $($_.SignInName)" -Level FINDING }

# --- VMs with managed identities ------------------------------------------------------------
$mi = foreach ($vm in Get-AzVM) {
    if (-not $vm.Identity) { continue }
    $roles = Get-AzRoleAssignment -ObjectId $vm.Identity.PrincipalId -ErrorAction SilentlyContinue
    [pscustomobject]@{
        VM            = $vm.Name
        IdentityType  = $vm.Identity.Type
        PrincipalId   = $vm.Identity.PrincipalId
        Roles         = ($roles | ForEach-Object { "$($_.RoleDefinitionName) @ $($_.Scope)" }) -join ' ; '
    }
}
Export-HuntResult -InputObject $mi -Name 'vm_managed_identities' | Out-Null
Write-HuntLog 'Posture snapshot complete.'
