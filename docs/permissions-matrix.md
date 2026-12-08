# Permissions matrix

Least-privilege access for each hunting task. Three systems grant access and they don't inherit
from each other:

* **Azure RBAC** - scoped to management group / subscription / resource group / resource. Covers
  Log Analytics, Sentinel, Azure resources, the Activity log.
* **Microsoft Entra roles** - tenant-wide (or administrative unit). Cover Entra logs, and Defender /
  Purview workloads that haven't moved to unified RBAC.
* **Defender XDR unified RBAC** - custom roles in the Defender portal, scoped by data source and
  device group. Cover advanced hunting, response actions, live response, and Sentinel data in the
  Defender portal.

Apps (unattended) also need **Microsoft Graph application permissions** with admin consent.

## Read / hunt

| Task | User needs | App needs | Script |
|---|---|---|---|
| Run KQL on the Sentinel workspace | Microsoft Sentinel Reader **or** Log Analytics Reader on the workspace RG | Same, assigned to the service principal | `Invoke-SentinelHunt.ps1` |
| Read only some tables | Log Analytics granular RBAC (table-level / row-level conditions) | Same | - |
| Defender XDR advanced hunting | Unified RBAC: Security operations > Security data > *Security data basics (read)*; or Entra Security Reader / Security Operator / Global Reader | Graph `ThreatHunting.Read.All` (application) | `Invoke-XdrAdvancedHunt.ps1` |
| Entra sign-in logs (Graph) | Reports Reader, Security Reader or Global Reader + `AuditLog.Read.All` | `AuditLog.Read.All` | `Get-EntraIdentityHunt.ps1` |
| Entra directory audit (Graph) | Same as above | `AuditLog.Read.All` | `Get-EntraIdentityHunt.ps1` |
| ID Protection risky users / detections | Security Reader + `IdentityRiskyUser.Read.All`, `IdentityRiskEvent.Read.All` (Entra ID P2) | Same, application | `Get-EntraIdentityHunt.ps1` |
| Unified audit log via Graph | `AuditLogsQuery.Read.All` (or per-workload `AuditLogsQuery-*.Read.All`) + an audit role in Purview | Same, application | `Search-UnifiedAuditLogHunt.ps1` |
| Unified audit log via EXO PowerShell | View-Only Audit Logs or Audit Logs (Exchange Online RBAC) | `Exchange.ManageAsApp` + Exchange role | `Search-UnifiedAuditLogHunt.ps1 -Method ExchangeOnline` |
| Azure Activity log | Reader on the subscription | Reader | `Get-AzActivityHunt.ps1` |
| Defender for Cloud plan status | Security Reader (Azure) or Reader | Same | `Get-AzureSecurityPosture.ps1` |
| Entra diagnostic settings | Security Administrator or Global Reader (tenant) | - | `Get-HuntLogInventory.ps1` |
| Resource diagnostic settings | Reader / Monitoring Reader on the resources | Same | `Get-HuntLogInventory.ps1` |
| Sentinel data lake (KQL / notebooks) | Entra Security Reader / Security Operator / Global Reader for all workspaces, or workspace-level Log Analytics Reader / Sentinel Reader | - | - |

## Respond / change

| Task | Needs | Script |
|---|---|---|
| Manage Sentinel incidents | Microsoft Sentinel Responder | - |
| Create analytics rules, hunting queries, workbooks | Microsoft Sentinel Contributor (+ Workbook Contributor for workbooks) | `Publish-SentinelHuntingQueries.ps1` |
| Run playbooks manually | Microsoft Sentinel Playbook Operator | - |
| Collect MDE investigation package | Defender role with *Alerts investigation*; API `Machine.CollectForensics` | `Invoke-MdeResponseAction.ps1` |
| MDE live response (run library script) | Defender role with *Live response (advanced)* to run scripts; API `Machine.LiveResponse` | `Invoke-MdeResponseAction.ps1` |
| Azure VM Run Command | Virtual Machine Contributor, or custom role with `Microsoft.Compute/virtualMachines/runCommands/write` | `Invoke-AzVMTriage.ps1` |
| WinRM triage on servers | Local admin, or membership in the JEA endpoint's group | `Invoke-RemoteTriage.ps1` |
| Create groups and role assignments | Groups Administrator + Privileged Role Administrator (Entra); Owner or User Access Administrator (Azure) | `New-HuntRbacModel.ps1` |
| Create the hunt app registration | Application Administrator; admin consent by Privileged Role Administrator / Global Administrator | `New-HuntAppRegistration.ps1` |

## On-premises

| Source | Read access |
|---|---|
| AD (LDAP reads, replication metadata) | Any domain user for most reads; Domain Admin not needed |
| DC Security log | Event Log Readers on the DC, or local admin / JEA |
| AD FS config + Security log | Local admin on AD FS (ADFS cmdlets require it) |
| Entra Connect (ADSync cmdlets) | ADSyncAdmins / local admin on the Entra Connect server |
| Exchange Server | Organization Management, or *View-Only Organization Management* + *Audit Logs* roles |

## Tiering reminder

AD FS servers, Entra Connect servers and domain controllers are all **Tier 0**. Anyone with admin
on them can become Domain Admin or Global Administrator. Hunt there through JEA or from a
privileged access workstation, never from a daily-use laptop.
