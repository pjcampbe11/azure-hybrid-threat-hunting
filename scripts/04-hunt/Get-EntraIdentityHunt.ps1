#Requires -Version 7.2
<#
.SYNOPSIS
    Identity-focused hunt through Microsoft Graph: one user's footprint, or tenant-wide persistence checks.

.DESCRIPTION
    Works even when Entra logs are NOT streamed to Sentinel, because it reads Entra directly.
    Graph keeps sign-in and audit logs for 30 days on P1/P2 tenants (7 days on free); for longer
    history you need the Log Analytics copy.

    Mode -User <upn>  (scoping a suspected compromised account)
      * interactive sign-ins (IP, location, app, client, CA result, MFA detail, risk)
      * directory audit events where the user was the actor or the target
      * registered authentication methods (attackers add their own phone/authenticator/FIDO key)
      * owned and registered devices, owned apps, OAuth grants the user consented to
      * group and directory role memberships
      * ID Protection risk state and detections

    Mode -Tenant  (persistence sweep)
      * service principals / apps with credentials added in the lookback
      * new OAuth2 permission grants (delegated consent) and app role assignments (app permissions)
      * changes to federation / domain authentication (AD FS trust tampering, "Golden SAML" prep)
      * privileged role assignments made in the lookback
      * Conditional Access policy changes
      * risky users at high risk

    Read-only. Graph scopes from Connect-HuntSession.ps1 cover all calls.

.EXAMPLE
    ./Get-EntraIdentityHunt.ps1 -User jdoe@contoso.com -Days 14
.EXAMPLE
    ./Get-EntraIdentityHunt.ps1 -Tenant -Days 30
#>
[CmdletBinding(DefaultParameterSetName = 'User')]
param(
    [Parameter(Mandatory, ParameterSetName = 'User')][string]$User,
    [Parameter(Mandatory, ParameterSetName = 'Tenant')][switch]$Tenant,
    [ValidateRange(1, 30)][int]$Days = 7,
    [string]$ConfigPath
)

Import-Module (Join-Path $PSScriptRoot '../../modules/HuntKit/HuntKit.psd1') -Force
$cfg = if ($ConfigPath) { Import-HuntConfig -Path $ConfigPath } else { Import-HuntConfig }
if (-not (Get-MgContext)) { throw 'Not signed in to Graph. Run scripts/01-connect/Connect-HuntSession.ps1 first.' }
$since = (Get-Date).ToUniversalTime().AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ')

# Small wrapper: run a paged Graph GET, save it, never let one failure stop the rest.
function Save-Graph([string]$Name, [string]$Uri, [int]$MaxPages = 20) {
    try {
        $rows = Invoke-HuntGraphPaged -Uri $Uri -MaxPages $MaxPages
        Export-HuntResult -InputObject $rows -Name $Name | Out-Null
        return $rows
    } catch {
        Write-HuntLog "$Name failed: $($_.ErrorDetails.Message ?? $_.Exception.Message)" -Level WARN
        return @()
    }
}

if ($PSCmdlet.ParameterSetName -eq 'User') {
    $null = New-HuntCase -CaseName "entra-user-$($User.Split('@')[0])"
    $u = Invoke-MgGraphRequest -Method GET -Uri "v1.0/users/$User`?`$select=id,displayName,userPrincipalName,accountEnabled,createdDateTime,onPremisesSyncEnabled,onPremisesDistinguishedName,lastPasswordChangeDateTime,userType" -OutputType PSObject
    Export-HuntResult -InputObject @($u) -Name 'user_profile' | Out-Null
    $id = $u.id
    Write-HuntLog "User $($u.userPrincipalName) id=$id synced-from-AD=$($u.onPremisesSyncEnabled) pwdChanged=$($u.lastPasswordChangeDateTime)"

    # Sign-ins: OData filter on userId is indexed and fast.
    $signIns = Save-Graph 'signins_interactive' "v1.0/auditLogs/signIns?`$filter=userId eq '$id' and createdDateTime ge $since&`$top=500"
    $signIns | Group-Object ipAddress | Sort-Object Count -Descending | Select-Object -First 15 |
        ForEach-Object { Write-HuntLog "sign-in IP $($_.Name) x$($_.Count)" }

    Save-Graph 'audit_initiated_by_user' "v1.0/auditLogs/directoryAudits?`$filter=initiatedBy/user/id eq '$id' and activityDateTime ge $since" | Out-Null
    Save-Graph 'audit_targeting_user'   "v1.0/auditLogs/directoryAudits?`$filter=targetResources/any(t:t/id eq '$id') and activityDateTime ge $since" | Out-Null
    Save-Graph 'auth_methods'           "v1.0/users/$id/authentication/methods" | Out-Null
    Save-Graph 'owned_devices'          "v1.0/users/$id/ownedDevices" | Out-Null
    Save-Graph 'registered_devices'     "v1.0/users/$id/registeredDevices" | Out-Null
    Save-Graph 'owned_objects'          "v1.0/users/$id/ownedObjects" | Out-Null
    Save-Graph 'oauth2_grants'          "v1.0/users/$id/oauth2PermissionGrants" | Out-Null
    Save-Graph 'member_of_transitive'   "v1.0/users/$id/transitiveMemberOf" | Out-Null
    Save-Graph 'risk_detections'        "v1.0/identityProtection/riskDetections?`$filter=userId eq '$id'" | Out-Null
    try {
        $risk = Invoke-MgGraphRequest -Method GET -Uri "v1.0/identityProtection/riskyUsers/$id" -OutputType PSObject
        Export-HuntResult -InputObject @($risk) -Name 'risky_user_state' | Out-Null
        Write-HuntLog "Risk: level=$($risk.riskLevel) state=$($risk.riskState)" -Level ($risk.riskLevel -in 'medium', 'high' ? 'FINDING' : 'INFO')
    } catch { Write-HuntLog 'User not in riskyUsers (or no P2).' }
}
else {
    $null = New-HuntCase -CaseName 'entra-tenant-persistence'

    # Directory audit categories/activity names below are the ones Entra writes; filtering on
    # activityDisplayName keeps each call small.
    $activities = [ordered]@{
        'sp_credentials_added'   = "activityDisplayName eq 'Add service principal credentials'"
        'consent_to_application' = "activityDisplayName eq 'Consent to application'"
        'app_role_assigned_sp'   = "activityDisplayName eq 'Add app role assignment to service principal'"
        'delegated_grant_added'  = "activityDisplayName eq 'Add delegated permission grant'"
        'role_member_added'      = "activityDisplayName eq 'Add member to role'"
        'federation_settings'    = "activityDisplayName eq 'Set federation settings on domain'"
        'domain_authentication'  = "activityDisplayName eq 'Set domain authentication'"
        'domain_added_verified'  = "activityDisplayName eq 'Verify domain'"
        'ca_policy_updated'      = "activityDisplayName eq 'Update conditional access policy'"
        'ca_policy_deleted'      = "activityDisplayName eq 'Delete conditional access policy'"
    }
    foreach ($k in $activities.Keys) {
        $rows = Save-Graph $k "v1.0/auditLogs/directoryAudits?`$filter=$($activities[$k]) and activityDateTime ge $since"
        if (@($rows).Count) { Write-HuntLog "$k : $(@($rows).Count) event(s)" -Level FINDING }
    }
    # App secret/cert changes: Microsoft's activity name contains an en dash and a trailing space
    # ("Update application – Certificates and secrets management "), which is easy to get wrong in
    # an OData filter. Pull the ApplicationManagement category and match the text client-side.
    $appMgmt = Invoke-HuntGraphPaged -Uri "v1.0/auditLogs/directoryAudits?`$filter=category eq 'ApplicationManagement' and activityDateTime ge $since" -MaxPages 50
    $secrets = @($appMgmt | Where-Object { $_.activityDisplayName -match 'Certificates and secrets management' })
    Export-HuntResult -InputObject $secrets -Name 'app_secrets_certs' | Out-Null
    if ($secrets.Count) { Write-HuntLog "app_secrets_certs : $($secrets.Count) event(s)" -Level FINDING }

    # Current federation configuration per federated domain: compare signing cert and issuer
    # against what your AD FS farm actually publishes. An unexpected second signing cert is a red flag.
    $domains = Invoke-HuntGraphPaged -Uri 'v1.0/domains'
    $fed = foreach ($d in $domains | Where-Object { $_.authenticationType -eq 'Federated' }) {
        try {
            $cfgs = Invoke-HuntGraphPaged -Uri "v1.0/domains/$($d.id)/federationConfiguration"
            foreach ($c in $cfgs) {
                [pscustomobject]@{
                    Domain                = $d.id
                    IssuerUri             = $c.issuerUri
                    PassiveSignInUri      = $c.passiveSignInUri
                    SigningCertificate    = ($c.signingCertificate ?? '').Substring(0, [Math]::Min(40, ($c.signingCertificate ?? '').Length)) + '...'
                    NextSigningCertificate= [bool]$c.nextSigningCertificate
                    FederatedIdpMfaBehavior = $c.federatedIdpMfaBehavior
                }
            }
        } catch { Write-HuntLog "federationConfiguration for $($d.id) failed: $($_.Exception.Message)" -Level WARN }
    }
    Export-HuntResult -InputObject $fed -Name 'federated_domains_config' | Out-Null

    Save-Graph 'risky_users_high' "v1.0/identityProtection/riskyUsers?`$filter=riskLevel eq 'high'" | Out-Null
}
Write-HuntLog 'Entra hunt complete.'
