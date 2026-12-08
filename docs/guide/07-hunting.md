# 10. Hunting method

## 10.1 The loop

{{diagram:loop}}

1. **Hypothesis.** One sentence an analyst could prove wrong: "An attacker with Contributor on the production subscription has used Run Command to execute code on a VM with a privileged managed identity in the last 30 days." Sources: threat intel, a recent incident elsewhere, a gap found by the coverage check, a MITRE ATT&amp;CK technique relevant to your estate.
2. **Data check.** Which tables answer it, and do they have data for the window? (`Get-HuntLogInventory.ps1`). If not, the first finding is a logging gap - write it down and fix it.
3. **Query.** Start broad, aggregate, then drill in. Prefer summaries (counts per caller/IP/resource) over raw rows.
4. **Analyse.** Stack (rare across hosts or users), compare to baseline (first seen), look for sequences, look for things that should be there and aren't.
5. **Pivot.** Every hit has entities: user, IP, app ID, host, resource ID. Pivot across planes: an Azure caller → their sign-ins → their Graph activity → their mailbox rules.
6. **Conclude and hand over.** Benign (document the tuning), suspicious (escalate as an incident with the evidence folder), or a detection opportunity (turn the query into an analytics rule or custom detection).

## 10.2 Pivots that cross the hybrid boundary

| You have | Pivot to | Using |
|---|---|---|
| Entra user (UPN / object ID) | AD account | `onPremisesSamAccountName`, `onPremisesDistinguishedName` (Graph), `IdentityInfo` |
| Entra sign-in `CorrelationId` / `UniqueTokenIdentifier` | Graph API calls made with that token | `MicrosoftGraphActivityLogs.SignInActivityId` |
| Azure `Caller` (UPN or app ID) | Entra sign-ins for that identity | `SigninLogs` / `AADServicePrincipalSignInLogs` |
| Azure VM | Its managed identity's sign-ins and role use | `AADManagedIdentitySignInLogs`, `AzureActivity` with `Caller` = identity object ID |
| MDE `DeviceName` | AD computer, Entra device, Azure VM | `DeviceInfo`, `IdentityInfo`, ARM |
| AD FS event user | Entra sign-ins with `TokenIssuerType` AD FS | `adfs-tokens-without-adfs-event.kql` |
| Mail `NetworkMessageId` | Clicks, post-delivery actions | `UrlClickEvents`, `EmailPostDeliveryEvents` |

## 10.3 Turning hunts into detections

A query that found something real, or that runs clean but would catch a real attack, should become persistent:

* **Sentinel**: publish as a hunting query (`scripts/08-content/Publish-SentinelHuntingQueries.ps1`), then promote stable ones to scheduled analytics rules.
* **Defender XDR**: custom detection rules on advanced hunting queries (Graph `detectionRule` resources or the portal).
* Record the tuning decisions (allow-listed callers, thresholds) in the query header's `Tuning:` line, so the next analyst knows why.

# 11. Hunting playbooks

Each playbook: what the attack looks like, where the evidence is, the repo query, and what to do with a hit.

## 11.1 Entra ID: credential attacks

**Password spray.** Many users, few attempts each, from a small set of IPs; error codes 50126 (bad password), 50053 (smart lockout). Query: `kql/sentinel/identity/entra-password-spray.kql` - it also lists any *successful* sign-ins from the same IPs, which is what turns a spray into an incident. For federated users the failures are on AD FS instead: `kql/sentinel/hybrid/adfs-password-spray.kql` and AD FS 1203 events.

**MFA fatigue.** Repeated push prompts until the user accepts. Result 500121 several times, then success. Query: `entra-mfa-fatigue.kql`. With number matching enforced, look instead for a success from an IP different from the failures.

**Token theft / AiTM.** Successful sign-in with MFA from an unfamiliar IP (often hosting/VPS ASNs) followed within minutes by non-interactive sign-ins and Graph/EXO activity from yet another IP, and by inbox rule creation. Queries: `entra-signin-new-country-privileged.kql`, `entra-risky-user-with-success.kql` (look for `anomalousToken`, `unfamiliarFeatures`), `xdr/cloudapps/inbox-rule-from-new-ip.kql`.

**On a hit:** revoke sessions (`Revoke-MgUserSignInSession`), reset password, review and remove MFA methods registered in the window, remove inbox rules and forwarding, check consent grants.

## 11.2 Entra ID: persistence and privilege

| Technique | Evidence | Query |
|---|---|---|
| Credential added to an app / SP (T1098.001) | `AuditLogs` "Add service principal credentials", "Update application – Certificates and secrets management" | `entra-app-credential-added.kql` |
| Illicit consent grant (T1528) | "Consent to application" with scopes | `entra-oauth-consent.kql`, `xdr/cloudapps/oauth-app-high-privilege.kql` |
| Role assignment (T1098.003) | "Add member to role", PIM activations | `entra-privileged-role-assignment.kql` |
| Federation tampering (T1484.002) | "Set federation settings on domain", "Set domain authentication" | `entra-federation-settings-changed.kql` |
| Directory recon via Graph (T1087.004) | Bulk GETs on /users, /groups, /servicePrincipals | `graph-api-enumeration.kql` |
| MFA method added for persistence | "User registered security info" from an attacker IP | `Get-EntraIdentityHunt.ps1 -User` (auth methods + audit) |

`Get-EntraIdentityHunt.ps1 -Tenant -Days 30` runs the persistence sweep over Graph even when Entra logs aren't in Sentinel, and dumps each federated domain's current federation configuration.

## 11.3 Hybrid identity: AD FS, Entra Connect, AD

**Golden SAML.** Signals, strongest first:

1. Defender for Identity alerts on the AD FS servers: *Suspected AD FS DKM key read*, *Possible Golden SAML attack*, *Abnormal AD FS authentication using a suspicious certificate*.
2. Federated sign-ins in Entra with no AD FS 1200/1202 event for that user around that time: `kql/sentinel/hybrid/adfs-tokens-without-adfs-event.kql`; in Defender, compare `EntraIdSignInEvents` (`TokenIssuerType`) with `IdentityLogonEvents` (`Protocol` contains Adfs).
3. Unexpected readers of the DKM container (`Get-ADPrivilegedChanges.ps1` > `adfs_dkm_acl`), unexpected local admins on AD FS (`Get-AdfsHuntData.ps1` > `local_admins`), more than two token-signing certificates, or a signing certificate in Entra's `federationConfiguration` that doesn't match AD FS.

**On a hit:** this is a tenant compromise. Rotate the token-signing certificate *twice* (so the stolen key is no longer the current or next), revoke refresh tokens for all users, investigate how AD FS was reached, and seriously consider moving to cloud authentication.

**Entra Connect abuse.** DCSync by the connector account from a host that isn't the Entra Connect server; sync-identity sign-ins from elsewhere; new custom sync rules; password resets of cloud admins by the sync identity. Queries: `dcsync-replication-from-non-dc.kql`, `entra-sync-account-anomaly.kql`; collector: `Get-EntraConnectHuntData.ps1`.

**Classic AD.** Kerberoasting (`ad-kerberoasting-rc4.kql`), privileged group changes (`ad-privileged-group-changes.kql`, `xdr/identity/mdi-privileged-group-changes.kql`), LDAP recon (`xdr/identity/mdi-ldap-recon.kql`), and the replication-metadata view of every privileged group's membership history (`Get-ADPrivilegedChanges.ps1`), which works even where auditing was never enabled.

## 11.4 Azure control plane

| Technique | Evidence | Query |
|---|---|---|
| Privilege escalation via RBAC | `roleAssignments/write`, `elevateAccess/action` | `azure-role-assignment-changes.kql`, `Get-AzActivityHunt.ps1` |
| Code execution on VMs (T1651) | `runCommand/action`, `runCommands/write`, `extensions/write` | `azure-vm-run-command.kql` |
| Defense evasion | Diagnostic setting / DCR / workspace deletes, Defender plan changes | `azure-logging-tampering.kql` |
| Data access primitives | `listKeys`, disk/snapshot `beginGetAccess`, AKS `listClusterAdminCredential` | `azure-data-exfil-primitives.kql` |
| Secret theft | First-time `SecretGet` callers per vault | `keyvault-secret-access-anomaly.kql` |

`Get-AzActivityHunt.ps1` covers the same operations straight from the 90-day Activity log, so it works in subscriptions that were never connected to Sentinel - common in the "shadow" subscriptions attackers like.

**Managed identity pivot.** Run Command on a VM → that VM's managed identity calls ARM or Key Vault. Join `azure-vm-run-command.kql` hits to `AADManagedIdentitySignInLogs` for the VM's identity within the next hour.

## 11.5 AKS

`aks-exec-into-pod.kql` (interactive access to running containers), `aks-rbac-escalation.kql` (bindings to `cluster-admin`), `aks-anonymous-or-failed-auth.kql` (API probing). Combine with Defender for Containers alerts and the `listClusterAdminCredential` operation in `AzureActivity`.

## 11.6 Microsoft 365

| Technique | Query / script |
|---|---|
| BEC inbox rules | `m365/exo-inbox-rule-suspicious.kql`, `xdr/cloudapps/inbox-rule-from-new-ip.kql` |
| External forwarding | `m365/exo-external-forwarding.kql` |
| Mass download | `m365/sharepoint-mass-download.kql` |
| Phish delivered + clicked | `xdr/email/phish-delivered-and-clicked.kql` |
| Full UAL for a user / IP | `Search-UnifiedAuditLogHunt.ps1 -UserPrincipalName ... -Days 30` |
| What a compromised session read | `Search-UnifiedAuditLogHunt.ps1 -Operations MailItemsAccessed -UserPrincipalName ...` |

## 11.7 Exchange Server

`scripts/05-hybrid/Get-ExchangeOnPremHunt.ps1` sweeps: mailbox export requests and who holds *Mailbox Import Export*; the admin audit log with high-risk cmdlets flagged; external forwarding; transport rules that BCC or redirect; `.aspx/.ashx` files created or changed under OWA/ECP/aspnet_client (web shells, with SHA-256); IIS lines matching the Autodiscover + PowerShell request pattern; hybrid configuration and connectors. On the endpoint side, `xdr/endpoint/exchange-iis-webshell-children.kql` finds `w3wp.exe` / `UMWorkerProcess.exe` spawning shells - the single most reliable sign of Exchange exploitation.

## 11.8 Endpoints and servers

| Technique | Query |
|---|---|
| Encoded / download-cradle PowerShell | `sentinel/endpoint/encoded-powershell.kql`, `xdr/endpoint/lolbin-download-execute.kql` |
| Credential dumping | `xdr/endpoint/lsass-access.kql` |
| Persistence via services / tasks | `sentinel/endpoint/service-or-task-created.kql` |
| Lateral movement (WMI/WinRM/services) | `xdr/endpoint/remote-exec-lateral.kql` |
| Log clearing | `sentinel/endpoint/security-log-cleared.kql` |

For a host you want to look inside, use chapter 12.

## 11.9 Running a playbook end to end

```powershell
./scripts/01-connect/Connect-HuntSession.ps1 -IncludeExchangeOnline
./scripts/03-inventory/Get-HuntLogInventory.ps1                       # do we have the data?
./scripts/04-hunt/Invoke-SentinelHunt.ps1 -Path ./kql/sentinel -Lookback 30d
./scripts/04-hunt/Invoke-XdrAdvancedHunt.ps1 -Path ./kql/xdr -Lookback 30d
./scripts/04-hunt/Get-EntraIdentityHunt.ps1 -Tenant -Days 30
./scripts/04-hunt/Get-AzActivityHunt.ps1 -Days 90
# each run's _summary.csv lists which queries returned rows; start with the rarest, highest-impact ones
```
