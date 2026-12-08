# 3. Azure components that matter for security

## 3.1 The resource hierarchy

{{diagram:hierarchy}}

| Level | What it is | Security notes |
|---|---|---|
| **Entra tenant** | Identity boundary; one tenant can own many subscriptions | Global Admin can elevate to *User Access Administrator* on the root management group (`Microsoft.Authorization/elevateAccess/action`) - hunt for it |
| **Management group** | Folders of subscriptions; Azure Policy and RBAC inherit downward | A role at the root MG applies to every subscription |
| **Subscription** | Billing and isolation boundary; has its own Activity log | Owner here = owner of everything inside |
| **Resource group** | Lifecycle container | Microsoft recommends granting Sentinel roles at the RG holding the workspace |
| **Resource** | VM, storage account, Key Vault, AKS cluster, Log Analytics workspace... | Each has its own data plane and its own (optional) resource logs |

All management requests, from the portal, CLI, PowerShell, Terraform or SDKs, go through **Azure Resource Manager (ARM)** at `management.azure.com`. ARM authorizes them with Azure RBAC and writes them to the **Activity log**. This is why `AzureActivity` is the backbone of Azure hunting.

## 3.2 Azure RBAC

A role assignment = **security principal** (user, group, service principal, managed identity) + **role definition** (a list of allowed actions / data actions) + **scope**. Assignments are additive.

| Role | Why it matters |
|---|---|
| Owner | Full control, including granting access |
| User Access Administrator / Role Based Access Control Administrator | Can grant any role - privilege escalation in one step |
| Contributor | Full control of resources except access. Can run code on every VM (Run Command), read storage keys, deploy anything |
| Virtual Machine Contributor | Run Command and extensions on VMs = SYSTEM on those VMs |
| Key Vault Administrator / Secrets Officer | Secret access (if the vault uses RBAC mode) |
| Storage Account Contributor | `listKeys` = full data access to the account |
| Azure Kubernetes Service Cluster Admin Role | Download cluster-admin kubeconfig |

**Hunting implication:** "Contributor" is not a harmless role. Many escalation paths in Azure are a Contributor running code on a VM that has a privileged managed identity.

## 3.3 Managed identities and IMDS

A VM with a managed identity can request tokens for that identity from the Instance Metadata Service at `http://169.254.169.254/metadata/identity/oauth2/token` without any secret. Anyone who gets code execution on the VM gets that identity's permissions. Hunt by:

* Inventorying which VMs have identities and what roles those identities hold (`Get-AzureSecurityPosture.ps1` > `vm_managed_identities`)
* Watching `AADManagedIdentitySignInLogs` for identities requesting tokens for resources they don't normally use
* Correlating Run Command or extension writes on a VM with new activity by that VM's identity

## 3.4 Networking

| Component | Purpose | Security logging |
|---|---|---|
| **Virtual network (VNet) / subnets** | Private address space | VNet flow logs (successor to NSG flow logs) to storage, Traffic Analytics into Log Analytics |
| **Network security group (NSG)** | Stateful 5-tuple allow/deny on subnets/NICs | Rule changes in `AzureActivity` |
| **Azure Firewall** | Central L3-L7 firewall, threat intel, IDPS (Premium) | Resource logs (application, network, DNS proxy, IDPS) |
| **Azure Bastion** | Browser-based RDP/SSH to VMs without public IPs | Bastion audit logs (resource log) |
| **Just-in-time (JIT) VM access** | Defender for Servers P2 feature: management ports closed until requested | JIT requests in `AzureActivity` |
| **Private endpoints** | PaaS services on private IPs | DNS and flow logs |
| **Public IP addresses** | Internet exposure | Inventory: `Get-AzureSecurityPosture.ps1` |

Microsoft's guidance is blunt: never allow RDP (3389) or SSH (22) inbound from `0.0.0.0/0`. Use Bastion, VPN, or JIT.

## 3.5 Compute

**Virtual machines.** Run Command (classic: `runCommand/action`; managed: `runCommands` child resource) and VM extensions (Custom Script Extension) run code as SYSTEM/root, driven from ARM. Both are logged in `AzureActivity` and are a favourite of attackers who obtain Contributor. **Trusted launch** (Secure Boot + vTPM + boot integrity monitoring) is the default for new Gen2 VMs. **Azure Monitor Agent** (AMA) with **data collection rules** (DCRs) is how guest OS logs reach Log Analytics; the old Log Analytics agent (MMA) is retired.

**Azure Arc.** Extends ARM to servers anywhere. An Arc-enabled on-premises server can receive Run Command and extensions from Azure - so Azure RBAC on Arc resources is a path to on-premises servers.

## 3.6 Storage and Key Vault

**Storage accounts** have two authorization models: Entra ID (RBAC data roles, logged with the identity) and **shared key / SAS** (anyone with the key or token). `listKeys` in the Activity log means someone got full access. Turn off shared key access where possible. Data-plane logs (`StorageBlobLogs`, `StorageFileLogs`...) only exist if diagnostic settings are configured on each service.

**Key Vault** holds secrets, keys and certificates. Prefer the Azure RBAC permission model over legacy access policies (access policy changes are management-plane writes anyone with Contributor can make on older vaults). Data-plane operations (`SecretGet`, `KeyDecrypt`...) need a diagnostic setting; then they land in `AzureDiagnostics` (or the resource-specific table). Defender for Key Vault adds anomaly alerts.

## 3.7 Azure Kubernetes Service (AKS)

Three layers of identity: Azure RBAC on the cluster resource, Kubernetes RBAC inside the cluster (optionally backed by Entra ID / Azure RBAC for Kubernetes), and the workload identities pods use.

Control plane logs are **resource logs**. They exist only with a diagnostic setting, and in resource-specific mode they go to:

| Category | Table | Notes |
|---|---|---|
| kube-audit | `AKSAudit` | Every API request including get/list. Very high volume - Microsoft suggests Basic plan or using kube-audit-admin instead |
| kube-audit-admin | `AKSAuditAdmin` | Same minus get/list. The usual hunting table |
| kube-apiserver, controller-manager, scheduler, guard, ... | `AKSControlPlane` | Diagnostics; `guard` covers Entra / Azure RBAC authorization |

Hunts: `kubectl exec`/`attach` (`aks-exec-into-pod.kql`), RBAC binding changes especially to `cluster-admin` (`aks-rbac-escalation.kql`), anonymous or failing API access (`aks-anonymous-or-failed-auth.kql`), and in `AzureActivity` the `listClusterAdminCredential` action. **Defender for Containers** adds runtime threat detection, image vulnerability assessment and Kubernetes posture.

## 3.8 Microsoft Defender for Cloud

Defender for Cloud is Microsoft's CNAPP: posture management (CSPM, recommendations, secure score, attack paths) plus workload protection plans that generate alerts:

| Plan | Protects | Typical alerts |
|---|---|---|
| Defender for Servers (P1/P2) | Windows/Linux VMs in Azure, AWS, GCP, on-prem via Arc. P2 includes JIT, file integrity monitoring, DNS alerts | Includes Defender for Endpoint onboarding |
| Defender for Storage | Blob, Files, ADLS | Malware upload, anomalous access, SAS misuse, data exfiltration |
| Defender for Key Vault | Key Vault | Unusual access, access from Tor/suspicious IP |
| Defender for Resource Manager | ARM operations | Suspicious management operations, known attacker toolkits (e.g. MicroBurst) |
| Defender for Containers | AKS, EKS, GKE, registries | Runtime threats, privileged containers, image vulns |
| Defender for Databases / App Service / APIs / AI services | Respective services | Injection, anomalous access, prompt attacks |

Plans are enabled per subscription. **An "off" plan means no alerts from that layer.** `Get-AzureSecurityPosture.ps1` lists plan status. Defender for Cloud is also moving into the Defender portal; alerts already flow into Defender XDR incidents.
