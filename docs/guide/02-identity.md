# 2. Identity components

## 2.1 Microsoft Entra ID

Entra ID (formerly Azure AD) is the tenant: the directory of users, groups, devices, applications and service principals, plus the token service that issues OAuth 2.0 / OpenID Connect / SAML tokens for Microsoft 365, Azure and every app integrated with it.

### Objects that matter for hunting

| Object | What it is | Hunting angle |
|---|---|---|
| **User** | Cloud-only or synced from AD (`onPremisesSyncEnabled = true`) | Sign-in anomalies, MFA method changes, role grants |
| **Group** | Security / M365 groups; *role-assignable* groups can hold Entra roles | Membership changes to role-assignable groups are role changes |
| **Application (app registration)** | The definition of an app, in its home tenant | Credentials (secrets/certs) added to it; redirect URI changes |
| **Service principal (enterprise app)** | The app's instance in *your* tenant; what actually signs in and holds permissions | Application permissions (app roles) like `Mail.ReadWrite`, `RoleManagement.ReadWrite.Directory`; delegated consent grants |
| **Managed identity** | A service principal Azure manages for a resource (VM, Function, Logic App) | Token theft from a compromised VM via IMDS; over-privileged role assignments |
| **Device** | Entra-registered / joined / hybrid-joined | Attackers register devices to satisfy "compliant device" CA or to get a Primary Refresh Token |
| **Directory role** | Global Administrator, Privileged Role Administrator, Application Administrator, Hybrid Identity Administrator... | Any assignment is a control-plane event |

### Tokens and why passwords aren't the whole story

After a successful sign-in, Entra issues an access token (short-lived, ~60-90 minutes), a refresh token (long-lived) and for Windows devices a Primary Refresh Token. Adversary-in-the-middle (AiTM) phishing kits proxy the real sign-in page, capture the session cookie after MFA, and replay it. The victim's password and MFA both worked correctly; the attacker simply holds the result. Defences and hunts therefore look at **token use**, not only at sign-ins: unfamiliar IPs using an existing session, sign-ins with `anomalousToken` risk, non-interactive sign-ins from new locations, and Graph API activity that doesn't match the user's normal client.

### Security features you'll see in logs

| Feature | What it does | Log evidence |
|---|---|---|
| **Conditional Access (CA)** | Policy engine: require MFA / compliant device / location / risk level per app and user | `ConditionalAccessPolicies` column in sign-in logs (which policies applied, success/failure/notApplied) |
| **Privileged Identity Management (PIM)** | Makes role assignments *eligible*, activated just-in-time with MFA and justification | `AuditLogs` operations ending "(PIM activation)" |
| **ID Protection** (P2) | Risk scoring for users and sign-ins: leaked credentials, impossible travel, anomalous token, password spray, etc. | `AADUserRiskEvents`, `AADRiskyUsers`, `RiskLevelDuringSignIn` |
| **Authentication methods** | MFA, FIDO2, Authenticator, Temporary Access Pass, Windows Hello | `AuditLogs` "User registered security info", "Admin registered security info" |
| **Workload identities premium** | CA and risk for service principals | `AADServicePrincipalSignInLogs`, `AADServicePrincipalRiskEvents` |

## 2.2 On-premises Active Directory

Still the source of truth for most enterprise identities. Everything you know about AD attack paths still applies (Kerberoasting, AS-REP roasting, delegation abuse, ACL abuse, DCSync, Golden/Silver tickets, AD CS abuse). In hybrid, two things change:

* **The blast radius extends to the cloud.** A synced Domain Admin isn't a Global Admin by default, but whoever owns AD can usually reach the Entra Connect server, AD FS, or synced accounts that hold cloud roles. Microsoft recommends cloud-only accounts for Entra privileged roles for exactly this reason.
* **Some attacks now leave their best evidence in the cloud.** A Golden SAML token is only visible in Entra sign-in logs (federated sign-in with no AD FS event behind it).

Hunting sources: DC Security logs (4624/4625/4768/4769/4776/4662/5136/4728/4732/4756...), Defender for Identity (`Identity*` tables and alerts), and LDAP reads of the directory itself (`Get-ADPrivilegedChanges.ps1`).

## 2.3 Entra Connect Sync and Cloud Sync

**Entra Connect Sync** is the Windows server application (with a SQL LocalDB or SQL Server database) that reads AD and writes users, groups, devices and password hashes to Entra ID, and optionally writes back passwords, groups and devices. **Entra Cloud Sync** is the lighter alternative: a provisioning agent on-premises with the sync engine running in the cloud.

What makes the Entra Connect server Tier 0:

* **The AD DS connector account** (often named `MSOL_<id>`) is granted *Replicating Directory Changes* and *Replicating Directory Changes All* on the domain when password hash sync is on. That's exactly the right DCSync needs.
* **The cloud side** historically used the "On-Premises Directory Synchronization Service Account" (`Sync_<server>_<id>@tenant.onmicrosoft.com`), which holds the Directory Synchronization Accounts role. Microsoft has moved Entra Connect to a dedicated first-party application ("Microsoft Entra AD Synchronization Service") with application-based authentication. Microsoft states customers must run **Entra Connect 2.6.84.0 or later and configure application-based authentication by April 7, 2027**, or all synchronization fails.
* **Password writeback** lets cloud-side password resets change AD passwords - a cloud-to-on-prem path.
* **Sync rules** decide which attributes flow. A malicious custom rule can, for example, set attributes that grant access in downstream apps.

Hunts: sync account sign-ins from anywhere other than the sync servers (`entra-sync-account-anomaly.kql`), DCSync from accounts other than the expected connector (`dcsync-replication-from-non-dc.kql`), custom sync rules and run-history anomalies (`Get-EntraConnectHuntData.ps1`).

## 2.4 AD FS (Active Directory Federation Services)

An AD FS farm is one or more Windows servers that issue signed security tokens. In a federated Microsoft 365 tenant, Entra ID has a *federation trust* with AD FS: for a federated domain (`contoso.com`), Entra ID trusts any token signed by the AD FS **token-signing certificate** that's registered on that domain.

{{diagram:goldensaml}}

Key internals for hunters:

| Component | Detail |
|---|---|
| **Token-signing certificate** | Private key signs every token. Normally self-generated by AD FS with automatic rollover (`AutoCertificateRollover`). The private key is stored encrypted in the AD FS configuration database. |
| **DKM (Distributed Key Manager) key** | The key that encrypts the signing key. Stored in AD under `CN=ADFS,CN=Microsoft,CN=Program Data,<domain>` (in the `thumbnailPhoto` attribute of a contact object). Anyone who can read it plus the config DB can decrypt the signing key. |
| **Configuration database** | Windows Internal Database (WID) or SQL Server. Holds relying party trusts, claim rules, and the encrypted signing key. |
| **Relying party trusts (RPs)** | Each app that accepts AD FS tokens. "Microsoft Office 365 Identity Platform" is the RP for Entra ID. Each has issuance transform / authorization rules written in the AD FS claim rule language. |
| **Web Application Proxy (WAP)** | DMZ reverse proxy that publishes AD FS to the internet. Extranet lockout lives here. |
| **Audit events** | With `AuditLevel Verbose` and "Application Generated" auditing: 1200 (token issued), 1201 (token failed), 1202 (fresh credential validated), 1203 (fresh credential failed), 1204-1207 (password change, sign-out). Source: "AD FS Auditing" in the Security log. |

Attacks on AD FS, roughly in order of impact:

1. **Golden SAML (T1606.002).** Steal the signing key (needs admin on an AD FS server, or the DKM key + DB contents) and forge tokens for any user, including claims that MFA was performed. Signs of it: Entra federated sign-ins with no corresponding AD FS 1200/1202 event; Defender for Identity alerts "Suspected AD FS DKM key read" and "Possible Golden SAML attack"; AD FS service account or DKM container read by unexpected accounts.
2. **Federation trust tampering.** With Global Admin / Hybrid Identity Admin, an attacker adds their own signing certificate to a federated domain or converts a domain to federated with their own IdP (`Set domain authentication`, `Set federation settings on domain` in `AuditLogs`).
3. **Rogue relying party or claim rule.** An RP that issues privileged role claims unconditionally, or a modified rule on the Office 365 RP.
4. **Password spray via WAP**, often against the WS-Trust `usernamemixed` endpoint, which accepts username/password without browser interaction. Watch 1203 events and `ADFSSignInLogs` failures.

Collection: `Get-AdfsHuntData.ps1` (config, certs, RPs, events), `Get-ADPrivilegedChanges.ps1` (DKM ACL), Entra side via `Get-EntraIdentityHunt.ps1 -Tenant` (`federationConfiguration` per domain - compare its signing certificate with `Get-AdfsCertificate`).

<div class="callout tip"><b>In the portal.</b> Entra admin center &gt; Entra ID &gt; Monitoring &amp; health &gt; Sign-in logs, add the filter "Token issuer type" = AD Federation Services. Microsoft's screenshots: <a href="https://learn.microsoft.com/entra/identity/monitoring-health/concept-sign-ins">What are Microsoft Entra sign-in logs?</a> and <a href="https://learn.microsoft.com/windows-server/identity/ad-fs/troubleshooting/ad-fs-tshoot-logging">Troubleshoot AD FS with events and logging</a>.</div>

## 2.5 Identity attack paths that cross the boundary

| Direction | Path | Primary evidence |
|---|---|---|
| On-prem → cloud | Compromise AD FS, forge tokens | Entra sign-ins (federated, no AD FS event), MDI AD FS alerts |
| On-prem → cloud | Compromise Entra Connect, reset a synced admin's password or extract sync credentials | Entra Connect server events, sync account sign-ins, `AuditLogs` password resets by the sync identity |
| On-prem → cloud | Compromise a synced user that holds a cloud role | Sign-ins, role usage in `AuditLogs` |
| Cloud → on-prem | Global Admin uses password writeback / device writeback to affect AD | `AuditLogs` reset events with writeback; AD 4724 on DCs |
| Cloud → on-prem | Azure admin runs code on a hybrid server (Azure Arc or an Azure-hosted DC) via Run Command / extensions | `AzureActivity` runCommand / extensions writes |
| Cloud → on-prem | Intune / Defender for Endpoint admin pushes scripts or live response to on-prem devices | Intune audit logs, MDE action center, UAL `RunLiveResponseSession` |

The last two rows are often missed. Azure Arc-enabled servers, Intune-managed servers and Azure-hosted domain controllers mean that an Azure or Intune admin role is effectively Tier 0.
