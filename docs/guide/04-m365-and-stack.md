# 4. Microsoft 365 and Exchange

## 4.1 Exchange Online

The most attacked workload in Microsoft 365, because mail is where money moves. Business email compromise (BEC) follows a predictable pattern: credential or token theft, then **inbox rules** to hide replies (move to RSS Feeds / Archive / Conversation History, or delete messages containing "invoice", "payment", "hacked"), sometimes **forwarding** to an external address, then fraudulent payment instructions from the real mailbox.

Evidence sources:

| Evidence | Where |
|---|---|
| Rule and forwarding changes | Unified audit log (`New-InboxRule`, `Set-InboxRule`, `UpdateInboxRules`, `Set-Mailbox`), `OfficeActivity`, `CloudAppEvents` |
| What the attacker read | `MailItemsAccessed` audit records (Audit Premium / E5; enabled by default for licensed users) |
| Searches the attacker ran | `SearchQueryInitiatedExchange` (Audit Premium) |
| Mail sent/received | Message trace in the Exchange admin center; `EmailEvents` (Defender for Office 365) |
| Delegate access | `Add-MailboxPermission`, `Add-RecipientPermission` in the UAL |

## 4.2 SharePoint, OneDrive and Teams

File downloads (`FileDownloaded`, `FileSyncDownloadedFull`), sharing links (`AnonymousLinkCreated`, `SharingInvitationCreated`), and searches. Mass download right after a suspicious sign-in is the classic exfiltration signal (`sharepoint-mass-download.kql`). Teams messages can deliver phishing from external tenants; Defender for Office 365 covers Teams with `MessageEvents` / `MessageUrlInfo` in advanced hunting.

## 4.3 The unified audit log (Purview Audit)

One audit trail for Exchange, SharePoint, OneDrive, Teams, Entra, Power Platform, Copilot, Defender response actions and more. Retention: 180 days on Audit (Standard), longer with Audit (Premium) retention policies.

Two ways to query it programmatically (both in `Search-UnifiedAuditLogHunt.ps1`):

| Method | How | Notes |
|---|---|---|
| **Microsoft Graph Audit Search API** | `POST /security/auditLog/queries`, poll, then read `/records` | Asynchronous; permission `AuditLogsQuery.Read.All` or per-workload `AuditLogsQuery-<Workload>.Read.All`; searches are themselves audited |
| **`Search-UnifiedAuditLog`** | Exchange Online PowerShell | Synchronous paging with `SessionId` + `ReturnLargeSet` (up to 50,000 per search); needs View-Only Audit Logs / Audit Logs role; Microsoft notes searches made this way aren't audited |

Sentinel's Microsoft 365 connector writes only Exchange, SharePoint and Teams records to `OfficeActivity`. Everything else stays in Purview unless you pull it.

## 4.4 Exchange Server (on-premises, hybrid)

Covered in chapter 1.5 for context. Logs that only exist on the server:

| Log | Location / cmdlet | Hunting use |
|---|---|---|
| Message tracking | `Get-MessageTrackingLog` (each transport server keeps its own) | Mail flow forensics, data exfiltration by mail |
| Admin audit log | `Search-AdminAuditLog` (90 days default, configurable on-prem) | Every non-Get cmdlet: export requests, permission grants, transport rules |
| Mailbox audit log | `Search-MailboxAuditLog` | Owner/delegate/admin actions on a mailbox |
| IIS logs | `C:\inetpub\logs\LogFiles\W3SVC*` | Exploitation attempts against OWA/ECP/EWS/Autodiscover |
| HttpProxy logs | `%ExchangeInstallPath%Logging\HttpProxy` | Per-protocol proxy logs, useful for SSRF-style exploitation |
| File system | `FrontEnd\HttpProxy\owa\auth`, `ecp\auth`, `inetpub\wwwroot\aspnet_client` | Web shells |

Keep the servers on a supported build (Exchange Server Subscription Edition is the current on-premises version), run Microsoft's Exchange Health Checker, and keep the Exchange Emergency Mitigation service enabled.

# 5. The Microsoft security stack

## 5.1 How the products fit together

{{diagram:stack}}

| Product | What it sees | Where you hunt it | Native retention |
|---|---|---|---|
| **Defender for Endpoint (MDE)** | Process, file, network, registry, logon events from the sensor on Windows, macOS, Linux, mobile | Advanced hunting `Device*` tables | 30 days (advanced hunting) / 180 days device timeline |
| **Defender for Identity (MDI)** | AD authentication and directory traffic from sensors on DCs, AD FS, AD CS, Entra Connect | `IdentityLogonEvents`, `IdentityDirectoryEvents`, `IdentityQueryEvents` | 30 days |
| **Defender for Office 365 (MDO)** | Email, URLs, attachments, Teams messages | `Email*`, `UrlClickEvents`, `Message*` | 30 days |
| **Defender for Cloud Apps (MDA)** | SaaS activity via API connectors (incl. Microsoft 365), OAuth app governance | `CloudAppEvents`, `OAuthAppInfo` | 30 days |
| **Entra ID Protection** | Identity risk | `EntraIdSignInEvents`, `AADUserRiskEvents` | 30 days AH / as configured in LA |
| **Defender for Cloud** | Azure/AWS/GCP workloads, posture | Alerts → `SecurityAlert` / Defender incidents | - |
| **Microsoft Sentinel** | Anything you connect: all of the above plus Azure, on-prem, third-party | Log Analytics workspace (analytics tier), Sentinel data lake | 90 days included; configurable to years |
| **Purview Audit** | Microsoft 365 activity | Purview / Graph / EXO PowerShell | 180 days+ |

**Defender XDR** is the umbrella: incidents correlate alerts from all Defender products, advanced hunting queries all their tables together, and automatic attack disruption can contain users and devices.

## 5.2 Microsoft Sentinel

A cloud SIEM/SOAR built on a Log Analytics workspace.

| Piece | What it is |
|---|---|
| **Workspace** | The Log Analytics workspace Sentinel is enabled on. Tables, retention, access. Data stays here whichever portal you use |
| **Data connectors** | Diagnostic-setting based (Entra, Azure Activity), service-to-service (Microsoft 365, Defender XDR), agent-based (Windows Security Events via AMA, Syslog/CEF via AMA), API/codeless (third-party SaaS) |
| **Content hub / solutions** | Packages of connectors, parsers, analytics rules, hunting queries, workbooks |
| **Analytics rules** | Scheduled or NRT KQL that creates alerts/incidents |
| **Hunting** | Saved hunting queries (saved searches with category "Hunting Queries"), bookmarks, livestream, hunts |
| **UEBA** | Behaviour analytics: `BehaviorAnalytics`, `IdentityInfo`, entity pages |
| **Watchlists** | CSV lookup tables (`_GetWatchlist('name')`) - VIPs, Tier 0 servers, known admin IPs |
| **Automation / playbooks** | Automation rules + Logic Apps |
| **Data lake** | Low-cost long-term tier with KQL jobs and notebooks, sharing a single copy of data with the analytics tier |

### The move to the Defender portal

<div class="callout warn"><b>Date to plan around: March 31, 2027.</b> Microsoft states that after this date Microsoft Sentinel is no longer supported in the Azure portal and is available only in the Microsoft Defender portal (security.microsoft.com). The original date was July 2026; Microsoft extended it. New Sentinel customers since July 2025 are onboarded to the Defender portal automatically. Redirection doesn't change workspaces, data or billing.</div>

What changes for a hunter: navigation (Sentinel's pages appear under Investigation &amp; response, Threat intelligence, Setup &amp; configuration), advanced hunting can query Sentinel tables alongside Defender tables in one place, and unified RBAC can govern access. What doesn't change: the workspace, its tables and its KQL. Scripts in the companion repo query the workspace directly and are unaffected.

<div class="callout tip"><b>In the portal.</b> Defender portal &gt; Investigation &amp; response &gt; Hunting &gt; Advanced hunting. Navigation map and Microsoft's screenshots: <a href="https://learn.microsoft.com/azure/sentinel/microsoft-sentinel-defender-portal">Microsoft Sentinel in the Microsoft Defender portal</a>.</div>

## 5.3 Advanced hunting vs Log Analytics

| | Defender advanced hunting | Sentinel / Log Analytics |
|---|---|---|
| Data | Defender XDR tables (+ Sentinel tables when onboarded to the Defender portal) | Whatever you've connected |
| History | 30 days for Defender tables | Your retention (90 days+; data lake for years) |
| Time column | `Timestamp` | `TimeGenerated` |
| API | Graph `POST /security/runHuntingQuery` (`ThreatHunting.Read.All`) | Log Analytics query API / `Invoke-AzOperationalInsightsQuery` |
| Limits | 100,000 rows, 50 MB, 3 min, per-tenant CPU quota | 500,000 rows, ~100 MB, longer timeout |
| Cost | Included | Ingestion cost for raw Defender data if you stream it |

A common design: keep raw Defender data in Defender (30 days, free), stream only alerts and selected tables (for example `DeviceLogonEvents`, `DeviceProcessEvents` from Tier 0) to Sentinel for long retention.

## 5.4 API retirements to know

| Retired / changing | Replacement | Date |
|---|---|---|
| Defender XDR advanced hunting API (`api.security.microsoft.com/api/advancedhunting/run`) and MDE advanced queries API | Graph `runHuntingQuery` | Retirement began January 2026; Microsoft says the older APIs stop returning data February 1, 2027 |
| `AADSignInEventsBeta` / `AADSpnSignInEventsBeta` tables | `EntraIdSignInEvents` / `EntraIdSpnSignInEvents` | Replaced; check the schema-changes page for current status |
| Azure AD Graph API | Microsoft Graph | Fully retired after August 31, 2025 |
| AzureAD, AzureADPreview, MSOnline PowerShell | Microsoft Graph PowerShell | Deprecated |
| Log Analytics agent (MMA/OMS) | Azure Monitor Agent | Retired |
