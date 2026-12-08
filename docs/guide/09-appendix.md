# Appendix A. Repo map

| Script | Chapter | Changes anything? |
|---|---|---|
| `scripts/00-setup/Install-HuntPrereqs.ps1` | 8 | Installs modules (current user) |
| `scripts/00-setup/Test-HuntAccess.ps1` | 7, 8 | No |
| `scripts/01-connect/Connect-HuntSession.ps1` | 8 | No |
| `scripts/02-access/New-HuntRbacModel.ps1` | 7 | Yes - groups and role assignments (`-WhatIf`) |
| `scripts/02-access/New-HuntAppRegistration.ps1` | 7 | Yes - app, cert, RBAC (`-WhatIf`) |
| `scripts/03-inventory/Get-HuntLogInventory.ps1` | 6 | No |
| `scripts/03-inventory/Get-AzureSecurityPosture.ps1` | 3 | No |
| `scripts/04-hunt/Invoke-SentinelHunt.ps1` | 9, 11 | No |
| `scripts/04-hunt/Invoke-XdrAdvancedHunt.ps1` | 9, 11 | No |
| `scripts/04-hunt/Search-UnifiedAuditLogHunt.ps1` | 4, 11 | No (creates an audit search job) |
| `scripts/04-hunt/Get-EntraIdentityHunt.ps1` | 2, 11 | No |
| `scripts/04-hunt/Get-AzActivityHunt.ps1` | 3, 11 | No |
| `scripts/05-hybrid/Get-AdfsHuntData.ps1` | 2, 11 | No |
| `scripts/05-hybrid/Get-EntraConnectHuntData.ps1` | 2, 11 | No |
| `scripts/05-hybrid/Get-ExchangeOnPremHunt.ps1` | 4, 11 | No |
| `scripts/05-hybrid/Get-ADPrivilegedChanges.ps1` | 2, 11 | No |
| `scripts/06-remote/collectors/Get-HostTriage.ps1` | 12 | No |
| `scripts/06-remote/Invoke-RemoteTriage.ps1` | 12 | No |
| `scripts/06-remote/New-HuntJeaEndpoint.ps1` | 7, 12 | Yes - registers a session configuration |
| `scripts/06-remote/Invoke-AzVMTriage.ps1` | 12 | Creates/removes a Run Command resource |
| `scripts/06-remote/Invoke-MdeResponseAction.ps1` | 12 | Yes - Defender machine action (confirms) |
| `scripts/07-lab/New-HuntLabEnvironment.ps1` | 13 | Yes - builds the lab |
| `scripts/07-lab/Remove-HuntLabEnvironment.ps1` | 13 | Yes - deletes the lab RG (tag-checked) |
| `scripts/08-content/Publish-SentinelHuntingQueries.ps1` | 10 | Yes - saved searches |

# Appendix B. Windows event IDs for hybrid hunting

| ID | Log | Meaning | Where it matters |
|---|---|---|---|
| 4624 / 4625 | Security | Logon success / failure (type 3 network, 10 RDP) | All servers |
| 4648 | Security | Logon with explicit credentials | Lateral movement |
| 4672 | Security | Special privileges assigned | Admin logons |
| 4688 | Security | Process created (with command line if enabled) | All |
| 4697 / 7045 | Security / System | Service installed | Persistence, PsExec-style |
| 4698 / 4702 | Security | Scheduled task created / updated | Persistence |
| 4720 / 4738 | Security | User created / changed | DCs |
| 4728 / 4732 / 4756 | Security | Member added to global / local / universal group | DCs |
| 4662 | Security | Operation on a directory object (DCSync GUIDs) | DCs (needs SACL) |
| 5136 | Security | Directory object modified | DCs |
| 4768 / 4769 / 4776 | Security | Kerberos TGT / service ticket / NTLM validation | DCs |
| 1102 / 4719 | Security | Log cleared / audit policy changed | All |
| 4104 | PowerShell Operational | Script block logged | All |
| 1200 / 1201 | Security (AD FS Auditing) | Token issued / failed | AD FS |
| 1202 / 1203 | Security (AD FS Auditing) | Fresh credential validated / failed | AD FS |
| 1204-1207 | Security (AD FS Auditing) | Password change, sign-out | AD FS |
| 4870-4896 | Security | Certificate Services events | AD CS |

# Appendix C. Dates and changes to track

| Date | Change |
|---|---|
| Aug 31, 2025 | Azure AD Graph fully retired |
| Jan 2026 → Feb 1, 2027 | Legacy Defender advanced hunting APIs retiring; stop returning data Feb 1, 2027 |
| Mar 31, 2027 | Microsoft Sentinel no longer supported in the Azure portal; Defender portal only |
| Apr 7, 2027 | Entra Connect must be 2.6.84.0+ with application-based authentication or sync fails |
| Ongoing | AzureAD / MSOnline PowerShell deprecated; MMA retired; `AADSignInEventsBeta` → `EntraIdSignInEvents` |

# Appendix D. Microsoft references

All on learn.microsoft.com unless noted. These pages also carry Microsoft's current portal screenshots.

* Microsoft Sentinel in the Defender portal - azure/sentinel/microsoft-sentinel-defender-portal
* Sentinel roles and permissions - azure/sentinel/roles
* Map Sentinel roles to unified RBAC - defender-xdr/compare-rbac-roles
* Advanced hunting schema - defender-xdr/advanced-hunting-schema-tables
* Graph security API, runHuntingQuery - graph/api/security-security-runhuntingquery
* Audit Search API (auditLogQuery) - graph/api/resources/security-auditlogquery
* Entra sign-in logs - entra/identity/monitoring-health/concept-sign-ins
* Entra diagnostic settings log options - entra/identity/monitoring-health/concept-diagnostic-settings-logs-options
* Microsoft Graph activity logs - graph/microsoft-graph-activity-logs-overview
* ID Protection risk data export - entra/id-protection/howto-export-risk-data
* AD FS events and logging - windows-server/identity/ad-fs/troubleshooting/ad-fs-tshoot-logging
* Defender for Identity on AD FS / Entra Connect - defender-for-identity/deploy/active-directory-federation-services
* Defender for Identity Windows event auditing - defender-for-identity/deploy/configure-windows-event-collection
* Entra Connect prerequisites and hardening - entra/identity/hybrid/connect/how-to-connect-install-prerequisites
* Entra Connect hardening update - entra/identity/hybrid/connect/harden-update-ad-fs-pingfederate
* Security operations for infrastructure - entra/architecture/security-operations-infrastructure
* Windows Security event sets for Sentinel - azure/sentinel/windows-security-event-id-reference
* AMA Windows event collection - azure/azure-monitor/vm/data-collection-windows-events
* AKS monitoring and resource logs - azure/aks/monitor-aks
* Managed Run Command (Windows) - azure/virtual-machines/windows/run-command-managed
* MDE live response API - defender-endpoint/api/run-live-response
* MDE collect investigation package API - defender-endpoint/api/collect-investigation-package
* JEA role capabilities - powershell/scripting/security/remoting/jea/role-capabilities
* Exchange message tracking - exchange/mail-flow/transport-logs/message-tracking
* Exchange admin audit logging - exchange/policy-and-compliance/admin-audit-logging/admin-audit-logging
* Migrate to Microsoft Graph PowerShell - powershell/microsoftgraph/migration-steps
* Trusted launch for Azure VMs - azure/virtual-machines/trusted-launch
* VM admin access design (Bastion, JIT) - azure/networking/design-guide/developer-admin-access
