#Requires -Version 7.2
<#
.SYNOPSIS
    Installs the PowerShell modules this repo uses, for the current user only.

.DESCRIPTION
    Module                         Used for
    -----------------------------  -----------------------------------------------------------
    Az.Accounts                    Sign-in to Azure (Connect-AzAccount, Get-AzAccessToken)
    Az.Resources                   RBAC role assignments, resource queries
    Az.OperationalInsights         Running KQL against Log Analytics / Sentinel workspaces
    Az.Monitor                     Activity log, diagnostic settings
    Az.Security                    Defender for Cloud plan status (Get-AzSecurityPricing)
    Az.Compute / Az.Network        VMs, Run Command, NSGs, Bastion (posture checks, triage, lab)
    Az.Storage / Az.KeyVault       Storage and Key Vault posture checks, lab admin passwords
    Microsoft.Graph.Authentication Connect-MgGraph + Invoke-MgGraphRequest (all Graph calls)
    Microsoft.Graph.Identity.SignIns / .Reports / .Groups / .Identity.DirectoryManagement /
    .Applications                  Entra sign-ins, audit logs, groups, directory roles, app registrations
    ExchangeOnlineManagement       Search-UnifiedAuditLog fallback, mailbox config checks
    PSScriptAnalyzer               Linting this repo (tests/Test-RepoSyntax.ps1)

    The retired AzureAD and MSOnline modules are NOT installed. Microsoft has deprecated them;
    everything they did is done here through Microsoft Graph PowerShell.

    On-premises modules (ActiveDirectory, ADFS, ADSync, Exchange Management Shell) come with the
    server roles / RSAT and are not installed from the Gallery.

.PARAMETER Minimal
    Skips the linting module (PSScriptAnalyzer).

.EXAMPLE
    ./Install-HuntPrereqs.ps1
#>
[CmdletBinding()]
param([switch]$Minimal)

$core = @(
    'Az.Accounts', 'Az.Resources', 'Az.OperationalInsights', 'Az.Monitor', 'Az.Security', 'Az.Storage', 'Az.KeyVault', 'Az.Compute', 'Az.Network',
    'Microsoft.Graph.Authentication', 'Microsoft.Graph.Identity.SignIns', 'Microsoft.Graph.Reports',
    'Microsoft.Graph.Groups', 'Microsoft.Graph.Identity.DirectoryManagement', 'Microsoft.Graph.Applications',
    'ExchangeOnlineManagement'
)
$extra = @('PSScriptAnalyzer')
$wanted = if ($Minimal) { $core } else { $core + $extra }

# Trust PSGallery for this session's installs only if it isn't trusted already.
# This doesn't change the machine-wide setting.
foreach ($name in $wanted) {
    $have = Get-Module -ListAvailable -Name $name | Sort-Object Version -Descending | Select-Object -First 1
    if ($have) {
        Write-Host "[ok]      $name $($have.Version)" -ForegroundColor Green
        continue
    }
    Write-Host "[install] $name" -ForegroundColor Yellow
    # -Scope CurrentUser avoids needing admin rights; -Repository pins the source to PSGallery.
    Install-Module -Name $name -Scope CurrentUser -Repository PSGallery -AllowClobber -Force -ErrorAction Stop
}

# Warn if the retired modules are still loaded, because their cmdlets can shadow or confuse output.
foreach ($old in 'AzureAD', 'AzureADPreview', 'MSOnline') {
    if (Get-Module -ListAvailable -Name $old) {
        Write-Warning "$old is installed. It is deprecated; use Microsoft Graph PowerShell instead. Consider: Uninstall-Module $old"
    }
}
Write-Host "`nDone. Next: copy config/hunt.config.example.psd1 to config/hunt.config.psd1, then run scripts/01-connect/Connect-HuntSession.ps1" -ForegroundColor Cyan
