#Requires -Version 7.2
<#
.SYNOPSIS
    Creates a read-only app registration with certificate auth for scheduled / unattended hunts.

.DESCRIPTION
    What it does:
      1. Creates a self-signed certificate in the current user's store (or uses one you pass).
      2. Creates an app registration + service principal named "<Name>".
      3. Uploads ONLY the certificate's public key. No client secret is ever created.
      4. Requests these Microsoft Graph APPLICATION permissions (read-only):
           ThreatHunting.Read.All    Defender XDR advanced hunting
           AuditLog.Read.All         Entra sign-in and directory audit logs
           AuditLogsQuery.Read.All   Purview unified audit log search
           SecurityEvents.Read.All   Defender alerts and incidents
           Directory.Read.All        users, groups, apps, role assignments
      5. Gives the service principal "Microsoft Sentinel Reader" + "Log Analytics Reader"
         on the Sentinel workspace resource group.

    What it does NOT do:
      * It doesn't grant admin consent. A Privileged Role Administrator or Global Administrator
        must review the permissions and grant consent in the Entra admin center
        (App registrations > <Name> > API permissions > Grant admin consent). This keeps a human
        in the loop for tenant-wide read access.

    Protect this app like any other privileged identity:
      * Watch its sign-ins in AADServicePrincipalSignInLogs (kql/sentinel/identity has a query).
      * Add a Conditional Access policy for workload identities limiting it to your runner's IPs
        (needs Workload Identities Premium).
      * Rotate the certificate before it expires (default 12 months here).

.EXAMPLE
    ./New-HuntAppRegistration.ps1 -Name 'app-threathunt-readonly' -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [string]$Name = 'app-threathunt-readonly',
    [int]$CertValidityMonths = 12,
    [string]$ConfigPath
)

Import-Module (Join-Path $PSScriptRoot '../../modules/HuntKit/HuntKit.psd1') -Force
$cfg = if ($ConfigPath) { Import-HuntConfig -Path $ConfigPath } else { Import-HuntConfig }
Assert-HuntModule -Name 'Az.Resources', 'Microsoft.Graph.Applications'

Connect-MgGraph -TenantId $cfg.TenantId -Scopes 'Application.ReadWrite.All' -NoWelcome

# Microsoft Graph's own app ID is the same in every tenant.
$graphAppId = '00000003-0000-0000-c000-000000000000'
$graphSp    = Get-MgServicePrincipal -Filter "appId eq '$graphAppId'"
$wanted     = 'ThreatHunting.Read.All', 'AuditLog.Read.All', 'AuditLogsQuery.Read.All',
              'SecurityEvents.Read.All', 'Directory.Read.All'

# Look up the GUID of each application permission (appRole) by its name.
$resourceAccess = foreach ($perm in $wanted) {
    $role = $graphSp.AppRoles | Where-Object { $_.Value -eq $perm -and $_.AllowedMemberTypes -contains 'Application' }
    if (-not $role) { throw "Graph app role '$perm' not found." }
    @{ Id = $role.Id; Type = 'Role' }   # Type 'Role' = application permission
}

if (-not $PSCmdlet.ShouldProcess($Name, "Create app registration with: $($wanted -join ', ')")) { return }

# --- Certificate ----------------------------------------------------------------------------
# New-SelfSignedCertificate exists on Windows only. On Linux/macOS create the cert with openssl
# and pass the public .cer to KeyCredentials instead.
if (-not $IsWindows) { throw 'Run on Windows to create the certificate, or adapt the cert section for openssl.' }
$cert = New-SelfSignedCertificate -Subject "CN=$Name" -CertStoreLocation 'Cert:\CurrentUser\My' `
        -KeyExportPolicy NonExportable -KeySpec Signature -KeyLength 2048 -KeyAlgorithm RSA `
        -HashAlgorithm SHA256 -NotAfter (Get-Date).AddMonths($CertValidityMonths)
Write-Host "[cert]  $($cert.Thumbprint) (private key is non-exportable and stays on this machine)" -ForegroundColor Green

# --- App + service principal ----------------------------------------------------------------
$app = New-MgApplication -DisplayName $Name -SignInAudience 'AzureADMyOrg' `
       -RequiredResourceAccess @(@{ ResourceAppId = $graphAppId; ResourceAccess = $resourceAccess }) `
       -KeyCredentials @(@{ Type = 'AsymmetricX509Cert'; Usage = 'Verify'; Key = $cert.RawData; DisplayName = "CN=$Name" })
$sp  = New-MgServicePrincipal -AppId $app.AppId
Write-Host "[app]   $Name appId=$($app.AppId) spObjectId=$($sp.Id)" -ForegroundColor Green

# --- Azure RBAC for KQL against the workspace -----------------------------------------------
# A brand new service principal can take a few seconds to replicate; retry briefly.
$rgScope = "/subscriptions/$($cfg.SubscriptionId)/resourceGroups/$($cfg.WorkspaceResourceGroup)"
foreach ($role in 'Microsoft Sentinel Reader', 'Log Analytics Reader') {
    for ($i = 1; $i -le 6; $i++) {
        try {
            New-AzRoleAssignment -ObjectId $sp.Id -Scope $rgScope -RoleDefinitionName $role -ObjectType ServicePrincipal -ErrorAction Stop | Out-Null
            Write-Host "[azure] $Name += $role" -ForegroundColor Green
            break
        } catch {
            if ($i -eq 6) { throw }
            Start-Sleep -Seconds 10
        }
    }
}

Write-Host @"

Next steps:
  1. Admin consent: Entra admin center > App registrations > $Name > API permissions > Grant admin consent.
  2. Put these in config/hunt.config.psd1:
       HuntAppId          = '$($app.AppId)'
       HuntCertThumbprint = '$($cert.Thumbprint)'
  3. Test: ./scripts/01-connect/Connect-HuntSession.ps1 -UseApp ; ./scripts/00-setup/Test-HuntAccess.ps1
  4. For Exchange Online app-only (Search-UnifiedAuditLog), also add the Office 365 Exchange Online
     'Exchange.ManageAsApp' permission and an Exchange RBAC role such as View-Only Audit Logs.
"@ -ForegroundColor Cyan
