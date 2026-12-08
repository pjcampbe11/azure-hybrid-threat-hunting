# 6. Where the logs live

## 6.1 Three ways logs get into Sentinel

{{diagram:pipeline}}

| Mechanism | Used for | Configured where | Gotchas |
|---|---|---|---|
| **Diagnostic settings** | Entra ID logs (tenant-level setting), Azure Activity (subscription), Azure resource logs (per resource) | Entra admin center > Diagnostic settings; resource > Monitoring > Diagnostic settings; or Azure Policy at scale | Each resource needs its own setting. "Azure diagnostics" vs "resource-specific" destination mode decides the table name. Nothing is backfilled - events before the setting existed are gone |
| **Azure Monitor Agent + data collection rules** | Windows event logs, Syslog, CEF, text logs, IIS logs from VMs and servers (non-Azure servers need Azure Arc first) | DCR resources; Sentinel connector pages create them for you | Windows Security events via the Sentinel connector go to `SecurityEvent`; via a generic DCR "Windows Event Logs" source to `Event`; forwarded events (WEF) to `WindowsEvent` - and built-in rules expect `SecurityEvent` |
| **Connectors (service-to-service / API)** | Microsoft 365, Defender XDR, Defender for Cloud, threat intel, third-party SaaS | Sentinel > Data connectors (Defender portal: Setup &amp; configuration > Data management) | Defender XDR raw events are billable when streamed; alerts/incidents aren't |

## 6.2 The master table

The companion repo's `docs/log-source-map.md` has the full version. The tables you'll query most:

| Table | Source | Contains | Hunt for |
|---|---|---|---|
| `SigninLogs` | Entra | Interactive user sign-ins | Spray, MFA fatigue, new locations, legacy auth |
| `AADNonInteractiveUserSignInLogs` | Entra | Token refreshes by clients on behalf of users | Token replay from new IPs, AiTM aftermath |
| `AADServicePrincipalSignInLogs` | Entra | App sign-ins with secret/cert | Abused app credentials |
| `AADManagedIdentitySignInLogs` | Entra | Managed identity token requests | IMDS token theft |
| `AuditLogs` | Entra | Directory changes | Roles, apps, consent, federation, CA, MFA methods |
| `AADUserRiskEvents`, `AADRiskyUsers` | ID Protection | Risk detections | Leaked creds, anomalous token |
| `MicrosoftGraphActivityLogs` | Entra | Every Graph API request | Recon (AzureHound/ROADtools), mailbox access via Graph |
| `ADFSSignInLogs` | Connect Health | AD FS sign-ins seen in Entra | AD FS spray |
| `AzureActivity` | Azure | Management plane | RBAC, Run Command, logging tampering, key listing |
| `AzureDiagnostics` / resource tables | Azure resources | Data plane | Key Vault reads, storage access, firewall |
| `AKSAudit`, `AKSAuditAdmin` | AKS | Kubernetes API audit | exec, RBAC changes |
| `SecurityEvent` | Windows (AMA) | Security log | Logons, Kerberos, group changes, process creation, AD FS audit |
| `Event` | Windows (AMA) | System/Application/other channels | 7045 services, PowerShell 4104 |
| `OfficeActivity` | Microsoft 365 | Exchange/SharePoint/Teams audit | Inbox rules, forwarding, downloads |
| `SecurityAlert`, `SecurityIncident` | All products | Alerts and incidents | Context, pivot starting points |
| `Device*` | MDE | Endpoint telemetry | Execution, persistence, lateral movement |
| `Identity*` | MDI | AD/AD FS auth and changes | Recon, privileged group changes, AD FS logons |
| `EntraIdSignInEvents` | Entra (AH) | Sign-ins with device/risk context | Federated token issuer, risk |
| `Email*`, `UrlClickEvents` | MDO | Mail and clicks | Phish delivered and clicked |
| `CloudAppEvents` | MDA | SaaS activity incl. M365 | Inbox rules from new IPs, OAuth abuse |

## 6.3 Verify coverage before you hunt

An empty result is only meaningful if the data exists. Before any hunt, run `scripts/03-inventory/Get-HuntLogInventory.ps1`. It:

1. Queries the `Usage` table for volume and last-seen time per table (cheap).
2. Compares against the list of tables a hybrid estate should have and prints what's missing and which setting feeds it.
3. Reads the tenant's Entra diagnostic settings through ARM (`providers/microsoft.aadiam/diagnosticSettings`).
4. Lists every security-relevant Azure resource (Key Vault, AKS, storage, NSGs, SQL, App Service, firewalls, Logic Apps...) without a diagnostic setting to Log Analytics.

Then confirm Windows audit policy on the sources that matter: process creation with command line, Kerberos service ticket operations, directory service changes, security group management, AD FS "Application Generated". Chapter 13's `Enable-LabAuditing.ps1` shows the full set.

## 6.4 Retention

| Source | Default if you do nothing |
|---|---|
| Entra sign-in / audit (portal, Graph) | 30 days (P1/P2), 7 days (free) |
| Azure Activity log | 90 days |
| Defender advanced hunting | 30 days |
| Purview Audit | 180 days (Standard) |
| Sentinel workspace | 90 days included on the analytics tier; extend per table, or move to the data lake tier |
| Windows event logs | Until the log wraps - often hours on a busy DC |
| Exchange message tracking | 30 days / size cap (circular) |

The gap between "30 days in the source" and "incident discovered on day 45" is the most common reason an investigation can't find the initial access. Export Entra logs and the Activity log to the workspace on day one.

# 7. Access, roles and permissions

## 7.1 Three permission systems

{{diagram:permissions}}

1. **Azure RBAC** governs the Log Analytics workspace, Sentinel resources, and all Azure resources. Granted at a scope (MG/subscription/RG/resource).
2. **Microsoft Entra roles** govern the directory and, until unified RBAC is activated for a workload, access to Defender and Purview data. Granted tenant-wide (or per administrative unit).
3. **Defender XDR unified RBAC** governs Defender data and actions (advanced hunting, device actions, live response) and can govern Sentinel data in the Defender portal. Custom roles scoped by data source and device group.

Apps add a fourth layer: **Microsoft Graph application permissions** (and Defender for Endpoint API permissions), granted with admin consent.

## 7.2 Least-privilege hunting roles

| Need | Role | System |
|---|---|---|
| Query Sentinel tables, view incidents | Microsoft Sentinel Reader | Azure RBAC (workspace RG) |
| Query non-Sentinel workspace tables | Log Analytics Reader | Azure RBAC |
| Manage incidents | Microsoft Sentinel Responder | Azure RBAC |
| Write rules, hunting queries | Microsoft Sentinel Contributor | Azure RBAC |
| Advanced hunting | Custom role with *Security data basics (read)* | Defender unified RBAC |
| Entra logs via Graph | Security Reader or Reports Reader / Global Reader | Entra |
| Unified audit log | View-Only Audit Logs (Exchange Online) / Purview audit role | Exchange / Purview |
| Read Azure config & Activity log | Reader | Azure RBAC |
| Sentinel data lake: read all workspaces | Security Reader / Security Operator / Global Reader | Entra |

Microsoft maps Sentinel's built-in roles onto unified RBAC: Sentinel Reader = *Security data basics (read)*; Responder adds *Alerts (manage)* and *Response (manage)*; Contributor adds *Detection tuning (manage)*. Playbook Operator, Automation Contributor and Workbook Contributor stay in Azure RBAC.

`scripts/02-access/New-HuntRbacModel.ps1` creates role-assignable groups (Hunters / Responders / Engineers) and assigns the Azure and Entra roles; it prints the Defender unified RBAC steps, which are done in the portal. Make the assignments PIM-eligible in production.

## 7.3 An identity for automated hunts

`scripts/02-access/New-HuntAppRegistration.ps1` creates an app registration that:

* uses a **certificate** with a non-exportable private key (no client secrets),
* requests read-only Graph application permissions: `ThreatHunting.Read.All`, `AuditLog.Read.All`, `AuditLogsQuery.Read.All`, `SecurityEvents.Read.All`, `Directory.Read.All`,
* gets Microsoft Sentinel Reader + Log Analytics Reader on the workspace RG,
* and **doesn't** grant admin consent - a Privileged Role Administrator reviews and consents.

Treat it like any privileged identity: monitor it in `AADServicePrincipalSignInLogs`, restrict it with workload identity Conditional Access to your runner's IPs, rotate the certificate.

## 7.4 Reaching Tier 0 servers safely

Collecting from domain controllers, AD FS and Entra Connect requires local admin - unless you use **Just Enough Administration (JEA)**. `scripts/06-remote/New-HuntJeaEndpoint.ps1` registers an endpoint where members of one group can run exactly one function (the triage collector) plus three read-only cmdlets, as a temporary virtual account, with full transcription. Per Microsoft's JEA documentation, a function defined in a role capability runs in the system's default language mode and can call commands not visible to the user, while the session itself is `NoLanguage`.

Other rules for Tier 0 collection:

* Run collection from a privileged access workstation, not your daily laptop.
* Use Kerberos. Don't enable CredSSP (it leaves a reusable credential on the target).
* Prefer channels that don't need admin on the box: Defender for Identity data, Defender for Endpoint advanced hunting and live response, logs already in Sentinel.
