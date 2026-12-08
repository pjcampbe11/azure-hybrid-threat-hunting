# How to use this guide

This guide is for people who hunt threats, or are about to, in organizations that run on Microsoft: Entra ID and Microsoft 365 in the cloud, workloads in Azure, and a long tail of on-premises Active Directory, AD FS, Exchange Server and Windows servers that never went away. That mix is the normal state of a large enterprise, and it's where most real intrusions happen. Attackers move between the halves because the seams are where logging and ownership are weakest.

It's written in the order you need it on a new engagement:

1. **Understand the landscape** (chapters 1-5). What each component is, how they connect, which parts are Tier 0, and where an attacker gets leverage.
2. **Find the logs** (chapter 6). For each component: where its logs live natively, how long they're kept, how they get into Sentinel, and the table name you query.
3. **Get the right access** (chapter 7). The three permission systems, the least-privilege roles for hunting, and how to handle Tier 0 servers.
4. **Use the tools** (chapters 8-9). Portals, APIs, PowerShell modules and KQL.
5. **Hunt** (chapters 10-11). Method first, then playbooks by attack surface, each tied to a query in the companion repo.
6. **Collect from hosts** (chapter 12). WinRM, JEA, Azure Run Command and Defender live response, and when to use which.
7. **Practise** (chapter 13). Build a hybrid lab in Azure with the repo's automation.

**Companion repo.** Every query and script mentioned here is in `azure-hybrid-threat-hunting/`. File names appear like this: `kql/sentinel/identity/entra-password-spray.kql`. The appendix maps every script to its chapter.

**Screenshots.** Microsoft changes portal layouts often, and in 2026-2027 the biggest change of all is happening: Sentinel is leaving the Azure portal. Rather than freeze screenshots that will be wrong in months, each "In the portal" box gives the navigation path and a link to the Microsoft Learn page that carries Microsoft's own current screenshots.

<div class="callout note"><b>Dates in this guide.</b> Facts were checked against Microsoft Learn in December 2026. Where a date matters (retirements, deadlines), it's stated with the date. Check the linked page before relying on it for a deadline.</div>

# 1. The hybrid Microsoft landscape

## 1.1 The big picture

A typical enterprise Microsoft estate has four layers that matter to a hunter:

{{diagram:landscape}}

| Layer | Main components | What an attacker wants from it |
|---|---|---|
| **Identity** | Microsoft Entra ID (tenant), on-premises Active Directory, AD FS, Entra Connect Sync / Cloud Sync | Accounts, tokens, roles. Identity is the control plane for everything else. |
| **Cloud infrastructure** | Azure subscriptions, resource groups, VMs, storage, Key Vault, AKS, networking | Compute to run code, data to steal, managed identities to pivot with |
| **Collaboration / SaaS** | Exchange Online, SharePoint/OneDrive, Teams, plus on-premises Exchange in hybrid mode | Mail and files (BEC, extortion), a foothold via phishing |
| **Security tooling** | Defender XDR (Endpoint, Identity, Office 365, Cloud Apps), Defender for Cloud, Microsoft Sentinel, Purview Audit | Blind it: disable logging, add exclusions, delete rules |

The layers are tied together by identity. One Entra ID tenant authenticates users to Microsoft 365 and to Azure. Usually the same people and service accounts exist on-premises in AD and are synchronized up by Entra Connect. If the organization federates authentication, AD FS on-premises vouches for users to the cloud. A compromise in one layer is rarely contained there.

## 1.2 Control plane, management plane, data plane

The single most useful mental model for hunting in Microsoft environments is to separate **who controls things** from **what the things do**:

| Plane | Azure example | M365 example | On-prem example | Where it's logged |
|---|---|---|---|---|
| **Identity / control plane** | Entra roles, Azure RBAC role assignments | Global Admin, Exchange Admin | Domain Admins, AdminSDHolder, GPOs | Entra `AuditLogs`, `AzureActivity`, DC Security log |
| **Management plane** | ARM operations: create VM, change NSG, list storage keys | Set-Mailbox, transport rules | Server config, service installs | `AzureActivity`, unified audit log, server event logs |
| **Data plane** | Read a blob, get a Key Vault secret, kubectl exec | Read a mailbox item, download a file | File access, process execution | Resource logs (only if enabled!), `MailItemsAccessed`, EDR |

Two rules follow from this table and they shape the whole guide:

1. **Management plane activity in Azure is always logged** (the Activity log is on by default, 90 days). **Data plane activity usually isn't** until someone creates a diagnostic setting for that resource. "Who read the secret from Key Vault?" has no answer if nobody turned on Key Vault logging.
2. **Control plane changes are the highest-value hunts.** A new role assignment, a new federation certificate, a new credential on an app: each is rare, high-impact, and logged in a small table you can afford to scan often.

## 1.3 Tier 0 in a hybrid world

Microsoft's enterprise access model splits assets into the **control plane** (formerly Tier 0), management plane, and data/workload plane. In a hybrid estate the control plane is bigger than people think. Microsoft's own guidance names these as control-plane / Tier 0 assets:

* Domain controllers and the AD database
* **AD FS servers** (they hold the token-signing key that Entra ID trusts)
* **Entra Connect servers** (the AD connector account can usually replicate password hashes; the cloud side can write to Entra)
* AD CS certificate authorities used for authentication
* Global Administrators, Privileged Role Administrators, Hybrid Identity Administrators
* Anything that can manage the above: their hypervisors, backup systems, the Azure subscription they run in, the PAWs admins use

{{diagram:tier0}}

**Why hunters care.** Two practical consequences:

* **Hunt here first.** A finding on a Tier 0 asset is by definition a domain- or tenant-level incident.
* **Don't make your hunting a new path to Tier 0.** If your collection account is a local admin on every AD FS and Entra Connect server and is also used from your normal laptop, you've built the attacker a bridge. Chapter 7 covers JEA and PAW-based collection.

## 1.4 How the pieces authenticate

Hybrid identity is where most cross-boundary attacks happen, so it's worth being precise about the three ways a synchronized user proves who they are to Entra ID:

| Method | How sign-in works | What's on-premises | Main attacker opportunity |
|---|---|---|---|
| **Password hash sync (PHS)** | Entra ID checks a hash of the AD password hash that Entra Connect synced up | Entra Connect server | Compromise of the Entra Connect server (DCSync rights via its AD connector account); offline cracking if hashes are taken from AD |
| **Pass-through authentication (PTA)** | Entra ID hands the password to an on-prem PTA agent, which checks it against AD | PTA agents (often on the Entra Connect server) | A malicious or tampered PTA agent can accept any password or harvest them |
| **Federation (AD FS)** | Entra ID redirects to AD FS; AD FS authenticates against AD and issues a signed SAML/WS-Fed token that Entra ID trusts | AD FS farm + Web Application Proxy in the DMZ | Steal the token-signing key and forge tokens for anyone ("Golden SAML"); add a rogue relying party or claim rule; password spray through the WAP |

Microsoft's position for years has been to move off federation to cloud authentication (PHS, with PTA as an option) and to keep PHS turned on even with federation, because it enables leaked-credential detection and gives a fallback. Many organizations still federate, often because of third-party MFA or legacy relying parties on the same AD FS farm. Treat any AD FS farm you find as a priority hunting target.

{{diagram:authflows}}

## 1.5 What "hybrid Exchange" means

When an organization moved mailboxes to Exchange Online but kept one or more Exchange Servers on-premises, it's running Exchange hybrid. The on-premises servers remain because recipients are still managed from AD (the "last Exchange server" problem), because some mailboxes or relays stay on-premises, or simply because nobody finished the migration.

For the hunter, that on-premises Exchange server is important for three reasons:

1. It's internet-facing (OWA, ECP, EWS, Autodiscover, ActiveSync), and Exchange has been the entry point for several mass-exploitation waves (ProxyLogon, ProxyShell, ProxyNotShell).
2. It runs with powerful AD rights (the Exchange Windows Permissions group historically could modify domain ACLs).
3. Its logs are on the box: message tracking, admin audit, mailbox audit and IIS logs don't flow to the cloud unless you ship them.

Chapter 11.7 has the Exchange Server hunts.
