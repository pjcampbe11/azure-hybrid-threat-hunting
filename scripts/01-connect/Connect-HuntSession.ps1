#Requires -Version 7.2
<#
.SYNOPSIS
    Signs in to Azure, Microsoft Graph and (optionally) Exchange Online with read-only hunting scopes.

.DESCRIPTION
    Three separate sign-ins, because these are three separate APIs with their own tokens:

      1. Azure Resource Manager (Connect-AzAccount)
         - Log Analytics / Sentinel KQL, activity log, RBAC, VMs, Run Command
         - Permission comes from Azure RBAC roles (Microsoft Sentinel Reader, Log Analytics Reader ...)

      2. Microsoft Graph (Connect-MgGraph)
         - Entra sign-in/audit logs, Defender XDR advanced hunting (runHuntingQuery),
           Purview audit search (security/auditLog/queries)
         - Permission comes from Graph scopes PLUS a directory or Defender role
           (for example Security Reader). A scope alone is not enough.

      3. Exchange Online (Connect-ExchangeOnline) - only with -IncludeExchangeOnline
         - Search-UnifiedAuditLog fallback, mailbox forwarding / inbox rule checks
         - Needs the View-Only Audit Logs or Audit Logs role in Exchange Online.

    Interactive sign-in is the default. With -UseApp the script uses the certificate-based
    app registration from the config (HuntAppId + HuntCertThumbprint). Client secrets aren't
    supported on purpose: a secret in a script file is a credential waiting to leak.

.PARAMETER UseApp
    Use the app registration + certificate from config instead of an interactive sign-in.

.PARAMETER IncludeExchangeOnline
    Also connect to Exchange Online PowerShell.

.PARAMETER UseDeviceCode
    Use device-code sign-in (for jump boxes without a browser).

.EXAMPLE
    ./Connect-HuntSession.ps1
.EXAMPLE
    ./Connect-HuntSession.ps1 -IncludeExchangeOnline -UseDeviceCode
#>
[CmdletBinding()]
param(
    [switch]$UseApp,
    [switch]$IncludeExchangeOnline,
    [switch]$UseDeviceCode,
    [string]$ConfigPath
)

Import-Module (Join-Path $PSScriptRoot '../../modules/HuntKit/HuntKit.psd1') -Force
$cfg = if ($ConfigPath) { Import-HuntConfig -Path $ConfigPath } else { Import-HuntConfig }
Assert-HuntModule -Name 'Az.Accounts', 'Microsoft.Graph.Authentication'

# --- 1. Azure Resource Manager --------------------------------------------------------------
$azArgs = @{ TenantId = $cfg.TenantId; SubscriptionId = $cfg.SubscriptionId; ErrorAction = 'Stop' }
if ($UseApp) {
    $azArgs.ServicePrincipal      = $true
    $azArgs.ApplicationId         = $cfg.HuntAppId
    $azArgs.CertificateThumbprint = $cfg.HuntCertThumbprint
} elseif ($UseDeviceCode) {
    $azArgs.UseDeviceAuthentication = $true
}
Connect-AzAccount @azArgs | Out-Null
$ctx = Get-AzContext
Write-Host "[Azure]  $($ctx.Account.Id) -> subscription $($ctx.Subscription.Name)" -ForegroundColor Green

# --- 2. Microsoft Graph ---------------------------------------------------------------------
# Read-only scopes used across the repo. Each one is the least-privileged scope for its API:
#   AuditLog.Read.All         Entra sign-in + directory audit logs
#   Directory.Read.All        users, groups, apps, service principals, role assignments
#   ThreatHunting.Read.All    Defender XDR advanced hunting (POST /security/runHuntingQuery)
#   AuditLogsQuery.Read.All   Purview unified audit search (/security/auditLog/queries)
#   SecurityEvents.Read.All   Defender alerts/incidents (alerts_v2, incidents)
#   IdentityRiskyUser.Read.All / IdentityRiskEvent.Read.All  Entra ID Protection
#   Policy.Read.All           Conditional Access, auth method and federation policies
$scopes = @(
    'AuditLog.Read.All', 'Directory.Read.All', 'ThreatHunting.Read.All', 'AuditLogsQuery.Read.All',
    'SecurityEvents.Read.All', 'IdentityRiskyUser.Read.All', 'IdentityRiskEvent.Read.All', 'Policy.Read.All'
)
$mgArgs = @{ TenantId = $cfg.TenantId; NoWelcome = $true; ErrorAction = 'Stop' }
if ($UseApp) {
    # App-only: scopes come from the app's admin-consented application permissions, not -Scopes.
    $mgArgs.ClientId              = $cfg.HuntAppId
    $mgArgs.CertificateThumbprint = $cfg.HuntCertThumbprint
} else {
    $mgArgs.Scopes = $scopes
    if ($UseDeviceCode) { $mgArgs.UseDeviceCode = $true }
}
Connect-MgGraph @mgArgs
$mg = Get-MgContext
Write-Host "[Graph]  $($mg.Account ?? $mg.AppName) scopes: $($mg.Scopes -join ', ')" -ForegroundColor Green

# --- 3. Exchange Online (optional) ----------------------------------------------------------
if ($IncludeExchangeOnline) {
    Assert-HuntModule -Name 'ExchangeOnlineManagement'
    $exoArgs = @{ ShowBanner = $false; ErrorAction = 'Stop' }
    if ($UseApp) {
        # App-only EXO needs the tenant's initial domain as -Organization; read it from Graph.
        $org = (Invoke-MgGraphRequest -Method GET -Uri 'v1.0/organization' -OutputType PSObject).value[0]
        $initial = ($org.verifiedDomains | Where-Object isInitial).name
        $exoArgs.AppId                 = $cfg.HuntAppId
        $exoArgs.CertificateThumbprint = $cfg.HuntCertThumbprint
        $exoArgs.Organization          = $initial
    } elseif ($UseDeviceCode) {
        $exoArgs.Device = $true
    }
    Connect-ExchangeOnline @exoArgs
    Write-Host '[EXO]    connected' -ForegroundColor Green
}

Write-Host "`nNext: scripts/00-setup/Test-HuntAccess.ps1 to see which data sources this identity can actually read." -ForegroundColor Cyan
