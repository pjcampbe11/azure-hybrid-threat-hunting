#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Collects AD FS configuration and audit events for hunting. Run ON an AD FS server (primary node).

.DESCRIPTION
    Why AD FS matters: in a federated hybrid tenant, Entra ID trusts whatever AD FS signs. An
    attacker who steals the token-signing certificate's private key can mint SAML tokens for any
    user, with any claims (including MFA done), without touching a password - "Golden SAML"
    (MITRE T1606.002). An attacker with AD FS admin rights can also add a relying party or a
    claim rule that quietly issues extra claims. Neither shows up as a failed sign-in.

    What this collects (read-only):
      1. Farm properties       AuditLevel (must be Verbose for full events), AutoCertificateRollover,
                               ExtranetLockout settings, the federation service name/identifier
      2. Certificates          token-signing / token-decrypting / service-communications: thumbprint,
                               validity, primary flag. Compare with Entra's federationConfiguration
                               (Get-EntraIdentityHunt.ps1 -Tenant) - they must match.
      3. Relying party trusts  every RP with creation/last-update time, enabled state, and full
                               issuance/authorization rules (look for recently added RPs and rules
                               that issue role / MFA claims unconditionally)
      4. Claims provider trusts and endpoints that are enabled (especially WS-Trust "usernamemixed"
                               endpoints, a common password-spray target through the proxy)
      5. Security log events from source "AD FS Auditing" (needs audits enabled - see below):
           1200 token issued        1201 token issue failed
           1202 fresh credential OK 1203 fresh credential failed (spray / lockout)
           1204/1205 password change  1206/1207 sign-out
      6. AD FS Admin log (errors/warnings) - certificate and configuration problems
      7. Local admins on the AD FS server (anyone here can export the signing key)

    Enable full auditing first if it isn't on (as documented by Microsoft):
      Set-AdfsProperties -AuditLevel Verbose
      auditpol.exe /set /subcategory:"Application Generated" /failure:enable /success:enable
      + the AD FS service account needs the "Generate security audits" user right
      + in AD FS Management > Edit Federation Service Properties > Events: Success + Failure audits

    Best signal sources for Golden SAML, in order:
      * Defender for Identity sensor on the AD FS servers (alerts: "Suspected AD FS DKM key read",
        "Possible Golden SAML attack")
      * Entra sign-ins with a federated token issuer that have no matching AD FS 1200/1202 event
        (kql/sentinel/hybrid/adfs-tokens-without-adfs-event.kql)

.PARAMETER Days
    How far back to read event logs. Default 7.

.PARAMETER OutputPath
    Folder for the results. Default: .\adfs-hunt-<computer>-<timestamp>

.EXAMPLE
    .\Get-AdfsHuntData.ps1 -Days 14
.EXAMPLE
    # From an admin workstation (WinRM):
    Invoke-Command -ComputerName adfs01 -FilePath .\Get-AdfsHuntData.ps1 -ArgumentList 7
#>
[CmdletBinding()]
param(
    [int]$Days = 7,
    [string]$OutputPath = (Join-Path (Get-Location) ("adfs-hunt-{0}-{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss')))
)

# Written for Windows PowerShell 5.1 because the ADFS module ships for it.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
function Save([object[]]$Data, [string]$Name) {
    # CSV for Excel, JSON for nested fields, SHA-256 line for the manifest.
    $csv = Join-Path $OutputPath "$Name.csv"; $json = Join-Path $OutputPath "$Name.json"
    $Data | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8
    $Data | ConvertTo-Json -Depth 6 | Set-Content -Path $json -Encoding UTF8
    foreach ($f in $csv, $json) {
        "{0},{1}" -f (Split-Path $f -Leaf), (Get-FileHash $f -Algorithm SHA256).Hash | Add-Content (Join-Path $OutputPath 'manifest.csv')
    }
    Write-Host ("[saved] {0} ({1} rows)" -f $Name, @($Data).Count)
}

if (-not (Get-Module -ListAvailable -Name ADFS)) { throw 'ADFS module not found - run this on an AD FS server.' }
Import-Module ADFS

# 1. Farm properties -------------------------------------------------------------------------
$props = Get-AdfsProperties
Save @($props | Select-Object HostName, Identifier, AuditLevel, AutoCertificateRollover,
        CertificateGenerationThreshold, CertificatePromotionThreshold, ExtranetLockoutEnabled,
        ExtranetLockoutThreshold, ExtranetObservationWindow, EnableExtranetLockout*,
        LogLevel, CurrentFarmBehavior) 'farm_properties'
if ("$($props.AuditLevel)" -ne 'Verbose') {
    Write-Warning "AuditLevel is '$($props.AuditLevel)'. Set-AdfsProperties -AuditLevel Verbose for full hunting data."
}

# 2. Certificates ----------------------------------------------------------------------------
$certs = Get-AdfsCertificate | ForEach-Object {
    [pscustomobject]@{
        CertificateType = $_.CertificateType
        IsPrimary       = $_.IsPrimary
        Thumbprint      = $_.Thumbprint
        Subject         = $_.Certificate.Subject
        NotBefore       = $_.Certificate.NotBefore
        NotAfter        = $_.Certificate.NotAfter
        StoreLocation   = $_.StoreLocation
    }
}
Save @($certs) 'certificates'
$signing = @($certs | Where-Object { $_.CertificateType -eq 'Token-Signing' })
if ($signing.Count -gt 2) { Write-Warning "More than two token-signing certificates present - review each one." }

# 3. Relying party trusts --------------------------------------------------------------------
$rps = Get-AdfsRelyingPartyTrust | ForEach-Object {
    [pscustomobject]@{
        Name                    = $_.Name
        Enabled                 = $_.Enabled
        Identifier              = ($_.Identifier -join ' ; ')
        WhenCreated             = $_.WhenCreated
        LastUpdateTime          = $_.LastUpdateTime
        AccessControlPolicyName = $_.AccessControlPolicyName
        IssuanceTransformRules  = $_.IssuanceTransformRules
        IssuanceAuthorizationRules = $_.IssuanceAuthorizationRules
        AdditionalAuthenticationRules = $_.AdditionalAuthenticationRules
        SignatureAlgorithm      = $_.SignatureAlgorithm
        EncryptClaims           = $_.EncryptClaims
    }
}
Save @($rps) 'relying_party_trusts'
$recent = @($rps | Where-Object { $_.WhenCreated -gt (Get-Date).AddDays(-$Days) -or $_.LastUpdateTime -gt (Get-Date).AddDays(-$Days) })
foreach ($r in $recent) { Write-Warning ("RP created/changed in the last {0} days: {1}" -f $Days, $r.Name) }

# 4. Claims providers and enabled endpoints --------------------------------------------------
Save @(Get-AdfsClaimsProviderTrust | Select-Object Name, Enabled, Identifier, AcceptanceTransformRules) 'claims_provider_trusts'
Save @(Get-AdfsEndpoint | Where-Object { $_.Enabled } | Select-Object AddressPath, Protocol, SecurityMode, Proxy, Enabled) 'endpoints_enabled'

# 5. AD FS audit events from the Security log ------------------------------------------------
$start = (Get-Date).AddDays(-$Days)
$ids = 1200, 1201, 1202, 1203, 1204, 1205, 1206, 1207
try {
    $ev = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; ProviderName = 'AD FS Auditing'; Id = $ids; StartTime = $start } -ErrorAction Stop
} catch { $ev = @(); Write-Warning "No 'AD FS Auditing' events found ($($_.Exception.Message)). Is auditing enabled?" }
$audit = foreach ($e in $ev) {
    # Event XML payload: the first Data element is an XML document with the request details.
    $x = [xml]$e.ToXml()
    $data = @($x.Event.EventData.Data | ForEach-Object { $_.'#text' })
    $ip = $null; $user = $null; $rp = $null; $err = $null
    $inner = $data | Where-Object { $_ -match '^<\?xml|^<AuditBase' } | Select-Object -First 1
    if ($inner) {
        try {
            $ix = [xml]$inner
            $user = $ix.SelectSingleNode("//*[local-name()='UserId']").InnerText
            $rp   = $ix.SelectSingleNode("//*[local-name()='RelyingParty']").InnerText
            $ip   = $ix.SelectSingleNode("//*[local-name()='IpAddress']").InnerText
            $err  = $ix.SelectSingleNode("//*[local-name()='ErrorCode']").InnerText
        } catch { }
    }
    [pscustomobject]@{ TimeCreated = $e.TimeCreated; Id = $e.Id; User = $user; RelyingParty = $rp; ClientIp = $ip; ErrorCode = $err; ActivityId = $e.ActivityId }
}
Save @($audit) 'adfs_audit_events'
# Quick spray indicator: many failing users from one IP.
$audit | Where-Object Id -eq 1203 | Group-Object ClientIp | Where-Object { @($_.Group.User | Select-Object -Unique).Count -ge 10 } |
    ForEach-Object { Write-Warning ("Possible spray: {0} distinct users failed from {1}" -f @($_.Group.User | Select-Object -Unique).Count, $_.Name) }

# 6. AD FS Admin log -------------------------------------------------------------------------
try {
    Save @(Get-WinEvent -FilterHashtable @{ LogName = 'AD FS/Admin'; Level = 1, 2, 3; StartTime = $start } -ErrorAction Stop |
           Select-Object TimeCreated, Id, LevelDisplayName, Message) 'adfs_admin_log_warnings'
} catch { Write-Host 'No AD FS/Admin warnings or errors in range.' }

# 7. Local administrators --------------------------------------------------------------------
Save @(Get-LocalGroupMember -Group Administrators | Select-Object Name, ObjectClass, PrincipalSource) 'local_admins'

Write-Host "`nDone. Output: $OutputPath" -ForegroundColor Green
