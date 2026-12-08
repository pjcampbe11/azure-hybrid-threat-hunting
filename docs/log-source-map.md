# Log source map

Where each log lives, how long it's kept by default, how to get it into Sentinel, and which table
to query. "Native" retention is what the source keeps without any export.

## Identity

| Source | Native location & retention | Into Sentinel via | Table(s) |
|---|---|---|---|
| Entra interactive sign-ins | Entra admin center / Graph `auditLogs/signIns`; 30 days (P1/P2), 7 days (free) | Entra ID diagnostic setting | `SigninLogs` |
| Entra non-interactive sign-ins | same | same | `AADNonInteractiveUserSignInLogs` |
| Service principal / managed identity sign-ins | same | same | `AADServicePrincipalSignInLogs`, `AADManagedIdentitySignInLogs` |
| Entra audit | Graph `auditLogs/directoryAudits` | same | `AuditLogs` |
| ID Protection | Graph `identityProtection/*` (P2) | `RiskyUsers`, `UserRiskEvents`, ... categories | `AADRiskyUsers`, `AADUserRiskEvents`, `AADServicePrincipalRiskEvents` |
| Microsoft Graph API calls | Not kept unless exported | `MicrosoftGraphActivityLogs` category | `MicrosoftGraphActivityLogs` |
| AD FS sign-ins (cloud view) | Entra Connect Health (agent on AD FS) | `ADFSSignInLogs` category | `ADFSSignInLogs` |
| AD FS audit (on-prem) | Security log on each AD FS server, source "AD FS Auditing" (1200-1207) | AMA DCR (Security log) | `SecurityEvent` |
| AD domain controllers | Security log on each DC | AMA DCR "Windows Security Events via AMA" | `SecurityEvent` |
| Defender for Identity | Defender portal, 30 days in advanced hunting | Defender XDR connector (optional raw stream) | `Identity*` tables, `AlertInfo` |
| Entra (advanced hunting copy) | Defender portal, 30 days | - | `EntraIdSignInEvents`, `EntraIdSpnSignInEvents` |

## Azure

| Source | Native location & retention | Into Sentinel via | Table(s) |
|---|---|---|---|
| Activity log (control plane) | Per subscription, 90 days | Subscription diagnostic setting / Azure Activity connector | `AzureActivity` |
| Resource logs (data plane) | Not kept unless a diagnostic setting exists | Diagnostic setting per resource (or Azure Policy at scale) | Resource-specific tables (e.g. `StorageBlobLogs`, `AKSAudit`) or `AzureDiagnostics` |
| Key Vault | resource logs | diagnostic setting | `AzureDiagnostics` (legacy) or `AZKVAuditLogs` |
| AKS control plane | resource logs | diagnostic setting, resource-specific mode | `AKSAudit`, `AKSAuditAdmin`, `AKSControlPlane` |
| NSG flow logs / VNet flow logs | Storage account | Traffic Analytics | `NTANetAnalytics` |
| Defender for Cloud alerts | Defender for Cloud | Defender for Cloud / Defender XDR connector | `SecurityAlert` |
| VM guest OS (Windows) | Event logs on the VM | AMA + DCR | `SecurityEvent`, `Event`, `WindowsEvent` (forwarded) |
| VM guest OS (Linux) | syslog | AMA + DCR (Syslog via AMA) | `Syslog` |

## Microsoft 365

| Source | Native location & retention | Into Sentinel via | Table(s) |
|---|---|---|---|
| Unified audit log | Purview Audit; 180 days (Standard), 1 year+ (Premium) | Microsoft 365 connector (Exchange, SharePoint, Teams only) | `OfficeActivity` |
| Full UAL incl. Entra, Power Platform, Copilot | Purview Audit | Graph Audit Search API / `Search-UnifiedAuditLog` (no native table) | - |
| Defender for Office 365 | Defender portal, 30 days | Defender XDR connector | `EmailEvents`, `EmailUrlInfo`, `UrlClickEvents`, ... |
| Defender for Cloud Apps | Defender portal, 30 days | Defender XDR connector | `CloudAppEvents` |

## Endpoint

| Source | Native location & retention | Into Sentinel via | Table(s) |
|---|---|---|---|
| Defender for Endpoint | Defender portal; 30 days in advanced hunting, 180 days in the device timeline | Defender XDR connector (raw events optional, billable) | `Device*` |
| Windows event logs | on-host | AMA | `SecurityEvent`, `Event` |
| Live response / investigation package | on demand | - | files |

## On-premises servers

| Source | Where | How to collect |
|---|---|---|
| Exchange message tracking | `%ExchangeInstallPath%TransportRoles\Logs\MessageTracking` (each transport server) | `Get-MessageTrackingLog` (`Get-ExchangeOnPremHunt.ps1`) |
| Exchange admin audit | Arbitration mailbox | `Search-AdminAuditLog` |
| Exchange mailbox audit | Hidden folder in each mailbox | `Search-MailboxAuditLog` |
| IIS logs (OWA/ECP/EWS) | `C:\inetpub\logs\LogFiles` | `Get-ExchangeOnPremHunt.ps1`, or AMA custom text log |
| Entra Connect | `%ProgramData%\AADConnect` traces, Application log, ADSync database | `Get-EntraConnectHuntData.ps1` |
| AD FS config | AD FS configuration database (WID/SQL) | `Get-AdfsHuntData.ps1` |

## Retention in Sentinel

Analytics tier: interactive queries, default 90 days free retention for Sentinel-enabled
workspaces, extendable. Data lake tier: cheap long-term storage queried with KQL jobs and
notebooks. Set per table in the Defender portal (Settings > Microsoft Sentinel > Tables).
