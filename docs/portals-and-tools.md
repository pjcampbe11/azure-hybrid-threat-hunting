# Portals, endpoints and tools

## Portals

| Portal | URL | What you do there |
|---|---|---|
| Microsoft Defender portal | https://security.microsoft.com | Incidents, advanced hunting, Sentinel (the only Sentinel UI after March 31, 2027), device response, Defender for Identity / Office / Cloud Apps / Endpoint settings, unified RBAC |
| Azure portal | https://portal.azure.com | Subscriptions, resources, Log Analytics workspaces, diagnostic settings, Azure RBAC, Defender for Cloud, Bastion, Run Command |
| Microsoft Entra admin center | https://entra.microsoft.com | Users, groups, apps, Conditional Access, PIM, sign-in/audit logs, diagnostic settings, ID Protection, Entra Connect Health |
| Microsoft Purview portal | https://purview.microsoft.com | Audit (unified audit log search), eDiscovery, retention |
| Exchange admin center | https://admin.exchange.microsoft.com | Mail flow, mailboxes, message trace (Exchange Online) |
| Microsoft 365 admin center | https://admin.microsoft.com | Licensing, Message center (service change notices) |
| Microsoft Defender for Cloud | inside the Azure portal (moving into the Defender portal) | Plans, recommendations, alerts, JIT VM access |

## API endpoints

| API | Base URL | Token resource | Used for |
|---|---|---|---|
| Azure Resource Manager | `https://management.azure.com` | `https://management.azure.com` | Everything Azure, Activity log, diagnostic settings, Sentinel resources |
| Log Analytics query | `https://api.loganalytics.io/v1/workspaces/{id}/query` | `https://api.loganalytics.io` | KQL against the workspace (what `Invoke-AzOperationalInsightsQuery` calls) |
| Microsoft Graph | `https://graph.microsoft.com/v1.0` | `https://graph.microsoft.com` | Entra, advanced hunting (`/security/runHuntingQuery`), audit search (`/security/auditLog/queries`), incidents/alerts |
| Defender for Endpoint | `https://api.security.microsoft.com/api` | `https://api.securitycenter.microsoft.com` | Machines, machine actions, live response, investigation packages |

## PowerShell modules

| Module | Key cmdlets for hunters |
|---|---|
| Az.Accounts | `Connect-AzAccount`, `Get-AzAccessToken`, `Invoke-AzRestMethod` |
| Az.OperationalInsights | `Invoke-AzOperationalInsightsQuery`, `Get-AzOperationalInsightsWorkspace` |
| Az.Monitor | `Get-AzActivityLog`, `Get-AzDiagnosticSetting` |
| Az.Resources | `Get-AzRoleAssignment`, `New-AzRoleAssignment`, `Get-AzResource` |
| Az.Compute | `Set-AzVMRunCommand`, `Get-AzVMRunCommand`, `Invoke-AzVMRunCommand` |
| Az.Security | `Get-AzSecurityPricing`, `Get-AzSecurityAlert` |
| Microsoft.Graph.Authentication | `Connect-MgGraph`, `Invoke-MgGraphRequest`, `Find-MgGraphCommand`, `Find-MgGraphPermission` |
| Microsoft.Graph.Reports / .Identity.SignIns | `Get-MgAuditLogSignIn`, `Get-MgAuditLogDirectoryAudit`, `Get-MgRiskyUser` |
| Microsoft.Graph.Security | `Get-MgSecurityIncident`, `Get-MgSecurityAlertV2`, audit log query cmdlets |
| ExchangeOnlineManagement | `Connect-ExchangeOnline`, `Search-UnifiedAuditLog`, `Get-InboxRule`, `Get-Mailbox` |
| ActiveDirectory (RSAT) | `Get-ADUser`, `Get-ADGroup`, `Get-ADReplicationAttributeMetadata`, `Get-ADObject` |
| ADFS (on AD FS servers) | `Get-AdfsProperties`, `Get-AdfsCertificate`, `Get-AdfsRelyingPartyTrust`, `Set-AdfsProperties -AuditLevel Verbose` |
| ADSync (on Entra Connect) | `Get-ADSyncConnector`, `Get-ADSyncScheduler`, `Get-ADSyncRule`, `Get-ADSyncRunProfileResult` |
| Exchange Management Shell | `Get-MessageTrackingLog`, `Search-AdminAuditLog`, `Search-MailboxAuditLog`, `Get-MailboxExportRequest` |

Not to use any more: **AzureAD**, **AzureADPreview**, **MSOnline** (deprecated), the Log Analytics agent
(MMA, retired), the legacy advanced hunting APIs (retired).

## Query languages

| Language | Where |
|---|---|
| KQL (Kusto Query Language) | Log Analytics, Sentinel, Defender advanced hunting, Azure Data Explorer, Sentinel data lake, Azure Resource Graph (a subset) |
| OData `$filter` | Microsoft Graph (`createdDateTime ge 2026-12-01T00:00:00Z`) |
| OPATH | Exchange `-Filter` parameters |
| LDAP filter / AD PowerShell filter | Active Directory |
| XPath | Windows event log filters in DCRs and `Get-WinEvent -FilterXPath` |

## Other tools worth having

| Tool | Use |
|---|---|
| Azure CLI (`az`) | Same ARM surface as Az PowerShell; `az monitor log-analytics query`, `az vm run-command` |
| Azure Resource Graph Explorer | KQL over resource *configuration* across subscriptions (exposed VMs, public storage) |
| Microsoft Graph Explorer | Trying Graph calls and seeing required permissions |
| VS Code + Kusto / PowerShell extensions | Editing KQL and scripts; Sentinel data lake notebooks |
| Exchange Health Checker (Microsoft, GitHub) | Exchange Server patch/config assessment |
| Microsoft-Extractor-Suite / similar open-source collectors | Bulk M365/Entra evidence collection during IR |
