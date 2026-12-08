#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Hunts on-premises Active Directory for privilege changes and common attack paths.

.DESCRIPTION
    Uses only LDAP reads through the ActiveDirectory module (RSAT). Run from an admin workstation
    or a DC as a domain user; most reads don't need admin rights.

    Checks:
      1. Privileged group membership with WHEN each member was added. Uses replication metadata
         (Get-ADReplicationAttributeMetadata -ShowAllLinkedValues on the 'member' attribute), which
         keeps add/remove times even if nobody enabled auditing.
      2. AdminSDHolder ACL - extra ACEs here get stamped onto every protected account every hour
         (classic persistence).
      3. Kerberoastable users - user accounts with SPNs (offline password cracking target).
      4. AS-REP roastable users - DoesNotRequirePreAuth.
      5. Unconstrained delegation on non-DC computers and users.
      6. Accounts created in the window, and accounts whose password never expires with adminCount=1.
      7. Who can DCSync - non-default principals holding the replication extended rights on the
         domain root (DS-Replication-Get-Changes / -All). The Entra Connect AD DS connector account
         is expected here when password hash sync is on; anything else is a finding.
      8. AD FS DKM container ACL - who can read the key used to protect the AD FS token-signing key.

.EXAMPLE
    .\Get-ADPrivilegedChanges.ps1 -Days 30
#>
[CmdletBinding()]
param(
    [int]$Days = 30,
    [string]$Server,
    [string]$OutputPath = (Join-Path (Get-Location) ("ad-hunt-{0}" -f (Get-Date -Format 'yyyyMMdd-HHmmss')))
)

$ErrorActionPreference = 'Continue'
Import-Module ActiveDirectory
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
function Save([object[]]$Data, [string]$Name) {
    $csv = Join-Path $OutputPath "$Name.csv"; $json = Join-Path $OutputPath "$Name.json"
    $Data | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8
    $Data | ConvertTo-Json -Depth 5 | Set-Content -Path $json -Encoding UTF8
    foreach ($f in $csv, $json) { "{0},{1}" -f (Split-Path $f -Leaf), (Get-FileHash $f -Algorithm SHA256).Hash | Add-Content (Join-Path $OutputPath 'manifest.csv') }
    Write-Host ("[saved] {0} ({1} rows)" -f $Name, @($Data).Count)
}
$common = @{}
if ($Server) { $common.Server = $Server }
$domain = Get-ADDomain @common
$dn     = $domain.DistinguishedName
$dc     = if ($Server) { $Server } else { $domain.PDCEmulator }
$since  = (Get-Date).AddDays(-$Days)

# 1. Privileged groups with member-added times ----------------------------------------------
$groups = 'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators',
          'Backup Operators', 'Server Operators', 'Print Operators', 'DnsAdmins', 'Group Policy Creator Owners',
          'Cert Publishers', 'Key Admins', 'Enterprise Key Admins'
$membership = foreach ($g in $groups) {
    $grp = Get-ADGroup -Filter "Name -eq '$g'" @common
    if (-not $grp) { continue }
    Get-ADReplicationAttributeMetadata -Object $grp.DistinguishedName -Server $dc -ShowAllLinkedValues -Properties member |
        Where-Object { $_.AttributeName -eq 'member' } |
        ForEach-Object {
            [pscustomobject]@{
                Group         = $g
                Member        = $_.AttributeValue
                FirstAdded    = $_.FirstOriginatingCreateTime
                LastChanged   = $_.LastOriginatingChangeTime
                # LastOriginatingDeleteTime is set (not 1601) when the member was removed.
                Removed       = ($_.LastOriginatingDeleteTime -and $_.LastOriginatingDeleteTime.Year -gt 1601)
            }
        }
}
Save @($membership) 'privileged_group_membership'
$membership | Where-Object { $_.LastChanged -gt $since } | ForEach-Object {
    Write-Warning ("{0}: {1} {2} at {3}" -f $_.Group, $(if ($_.Removed) { 'REMOVED' } else { 'ADDED/CHANGED' }), $_.Member, $_.LastChanged)
}

# 2. AdminSDHolder ACL -----------------------------------------------------------------------
$sdh = "AD:\CN=AdminSDHolder,CN=System,$dn"
Save @((Get-Acl -Path $sdh).Access | Select-Object IdentityReference, ActiveDirectoryRights, AccessControlType, ObjectType, IsInherited) 'adminsdholder_acl'

# 3-4. Roastable accounts --------------------------------------------------------------------
Save @(Get-ADUser -Filter 'ServicePrincipalName -like "*"' -Properties ServicePrincipalName, PasswordLastSet, AdminCount, Enabled @common |
       Select-Object SamAccountName, Enabled, AdminCount, PasswordLastSet, @{ n = 'SPNs'; e = { $_.ServicePrincipalName -join ';' } }) 'kerberoastable_users'
Save @(Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true' -Properties DoesNotRequirePreAuth, Enabled @common |
       Select-Object SamAccountName, Enabled) 'asrep_roastable_users'

# 5. Unconstrained delegation (DCs have it by design, so exclude them) ----------------------
$dcs = (Get-ADDomainController -Filter * @common).ComputerObjectDN
Save @(Get-ADComputer -Filter 'TrustedForDelegation -eq $true' -Properties TrustedForDelegation, OperatingSystem @common |
       Where-Object { $dcs -notcontains $_.DistinguishedName } | Select-Object Name, OperatingSystem, DistinguishedName) 'unconstrained_delegation_computers'
Save @(Get-ADUser -Filter 'TrustedForDelegation -eq $true' -Properties TrustedForDelegation @common | Select-Object SamAccountName) 'unconstrained_delegation_users'

# 6. New accounts and risky admin flags ------------------------------------------------------
# Single quotes on purpose: the AD provider resolves $since itself and compares it as a DateTime.
Save @(Get-ADUser -Filter 'whenCreated -ge $since' -Properties whenCreated, AdminCount, Enabled @common |
       Select-Object SamAccountName, whenCreated, AdminCount, Enabled, DistinguishedName) 'users_created_in_window'
Save @(Get-ADUser -Filter 'AdminCount -eq 1 -and PasswordNeverExpires -eq $true' -Properties AdminCount, PasswordNeverExpires, PasswordLastSet @common |
       Select-Object SamAccountName, PasswordLastSet) 'admins_password_never_expires'

# 7. DCSync rights on the domain root --------------------------------------------------------
$replGuids = @{
    '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2' = 'DS-Replication-Get-Changes'
    '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2' = 'DS-Replication-Get-Changes-All'
    '89e95b76-444d-4c62-991a-0facbeda640c' = 'DS-Replication-Get-Changes-In-Filtered-Set'
}
$dcsync = (Get-Acl -Path "AD:\$dn").Access |
    Where-Object { $_.ObjectType -and $replGuids.ContainsKey($_.ObjectType.Guid) -and $_.AccessControlType -eq 'Allow' } |
    Select-Object IdentityReference, @{ n = 'Right'; e = { $replGuids[$_.ObjectType.Guid] } }, IsInherited
Save @($dcsync) 'dcsync_rights'
# Expected holders vary by language/domain; these well-known names cover most English domains.
$expected = 'Domain Controllers', 'Enterprise Domain Controllers', 'Administrators', 'Enterprise Read-only Domain Controllers', 'MSOL_', 'Enterprise Admins'
$dcsync | Where-Object { $id = "$($_.IdentityReference)"; -not ($expected | Where-Object { $id -match [regex]::Escape($_) }) } |
    ForEach-Object { Write-Warning "Non-default DCSync right: $($_.IdentityReference) -> $($_.Right)" }

# 8. AD FS DKM container ACL -----------------------------------------------------------------
# The AD FS DKM key lives under CN=ADFS,CN=Microsoft,CN=Program Data,<domain>. Anyone who can
# read its thumbnailPhoto attribute can decrypt the AD FS token-signing key.
$adfsRoot = "CN=ADFS,CN=Microsoft,CN=Program Data,$dn"
try {
    $containers = Get-ADObject -SearchBase $adfsRoot -SearchScope Subtree -Filter 'objectClass -eq "contact" -or objectClass -eq "container"' @common
    $dkm = foreach ($c in $containers) {
        (Get-Acl -Path "AD:\$($c.DistinguishedName)").Access | Where-Object { $_.ActiveDirectoryRights -match 'GenericAll|ReadProperty|GenericRead' -and $_.AccessControlType -eq 'Allow' } |
            Select-Object @{ n = 'Object'; e = { $c.DistinguishedName } }, IdentityReference, ActiveDirectoryRights, IsInherited
    }
    Save @($dkm) 'adfs_dkm_acl'
} catch { Write-Host 'No AD FS DKM container found (domain may not host AD FS).' }

Write-Host "`nDone. Output: $OutputPath" -ForegroundColor Green
