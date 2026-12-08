# Threat Hunting in Azure and Microsoft Hybrid Environments

A working toolkit for hunting across a typical enterprise Microsoft estate: Entra ID, Azure,
Microsoft 365, Defender XDR and Microsoft Sentinel in the cloud, plus on-premises Active Directory,
AD FS federation, Entra Connect sync and Exchange Server on the ground.

It comes with a practitioner's guide (PDF) that explains the architecture, where every log lives,
which role you need to read it, and how to hunt in it. This repo is the hands-on half: scripts,
KQL and a lab you can build.

```
                 ┌──────────────────────── Microsoft cloud ─────────────────────────┐
  Users/devices  │  Entra ID ── sign-ins, audit, risk ──┐                            │
       │         │  Azure (ARM) ── activity, resource logs ─┤─► Log Analytics ─► Sentinel
       │         │  Microsoft 365 ── unified audit log ─────┘      workspace     (Defender portal)
       │         │  Defender XDR (MDE/MDI/MDO/MDCA) ── advanced hunting (30 days)    │
       │         └───────────▲───────────────────────▲─────────────────────────────┘
       │                     │ sync / federation      │ AMA, MDE, MDI sensors
  ┌────┴──── On-premises ────┴───────────────────────┴──────────────────────────────┐
  │  Active Directory · AD FS farm (+WAP) · Entra Connect · Exchange Server · servers  │
  └──────────────────────────────────────────────────────────────────────────────────┘
```

## What's in here

| Folder | What it does |
|---|---|
| `modules/HuntKit` | Shared helpers: config loading, case folders, CSV/JSON export with SHA-256 manifest, KQL file loading with lookback override, Graph paging |
| `config/` | `hunt.config.example.psd1` - copy to `hunt.config.psd1` and fill in tenant, subscription, workspace and server names |
| `scripts/00-setup` | Install modules; test what your identity can actually read |
| `scripts/01-connect` | One sign-in for Azure, Microsoft Graph and (optionally) Exchange Online with read-only scopes |
| `scripts/02-access` | Build hunter/responder/engineer groups with least-privilege Azure RBAC + Entra roles; create a certificate-only read-only app for unattended hunts |
| `scripts/03-inventory` | "Where do my logs live and what's missing?" plus an Azure attack-surface snapshot |
| `scripts/04-hunt` | Run KQL against Sentinel and Defender XDR; search the unified audit log; Entra identity hunt; Azure activity hunt |
| `scripts/05-hybrid` | Collectors for AD FS, Entra Connect, Exchange Server and Active Directory (Windows PowerShell 5.1) |
| `scripts/06-remote` | Host triage over WinRM, JEA, Azure Run Command, and Defender for Endpoint live response |
| `scripts/07-lab` | Build and tear down a hybrid hunting lab in Azure (DC, AD FS, member server, Win11, Sentinel, AMA) |
| `scripts/08-content` | Publish the repo's KQL as Sentinel hunting queries |
| `kql/sentinel` | 29 Log Analytics hunts: identity, Azure, hybrid, endpoint, M365, AKS |
| `kql/xdr` | 11 advanced hunting queries: endpoint, identity, email, cloud apps |
| `docs/guide/` | The practitioner's guide: PDF (clickable contents + bookmarks), Markdown source, and `build/build_guide.py` to rebuild it |
| `docs/` | Permissions matrix, log source map, portal/tool reference, KQL cheat sheet |
| `tests/` | Parser + PSScriptAnalyzer + KQL header checks |

## Quick start

```powershell
# 1. Modules (current user, from PSGallery). PowerShell 7.2+ on your admin workstation.
./scripts/00-setup/Install-HuntPrereqs.ps1

# 2. Config
Copy-Item ./config/hunt.config.example.psd1 ./config/hunt.config.psd1
# edit TenantId, SubscriptionId, WorkspaceId, WorkspaceName, WorkspaceResourceGroup, server names

# 3. Sign in (add -IncludeExchangeOnline for the UAL fallback, -UseDeviceCode on a jump box)
./scripts/01-connect/Connect-HuntSession.ps1

# 4. See what you can read before you hunt
./scripts/00-setup/Test-HuntAccess.ps1
./scripts/03-inventory/Get-HuntLogInventory.ps1

# 5. Hunt
./scripts/04-hunt/Invoke-SentinelHunt.ps1   -Path ./kql/sentinel/identity -Lookback 14d
./scripts/04-hunt/Invoke-XdrAdvancedHunt.ps1 -Path ./kql/xdr -Lookback 7d
./scripts/04-hunt/Get-EntraIdentityHunt.ps1 -Tenant -Days 30
./scripts/04-hunt/Get-AzActivityHunt.ps1    -Days 30
```

Every run writes to `output/<case>_<UTC timestamp>/` with `huntlog.txt` (who ran what, when) and
`manifest.csv` (SHA-256 of every output file).

## Permissions at a glance

Access comes from three separate systems. Missing one usually shows up as empty results, not an error.

| To read | You need | Where it's granted |
|---|---|---|
| Sentinel / Log Analytics tables | Microsoft Sentinel Reader (or Log Analytics Reader) on the workspace RG | Azure RBAC |
| Azure activity log, resource config | Reader on the subscription | Azure RBAC |
| Entra sign-in / audit logs (Graph) | `AuditLog.Read.All` + Reports Reader / Security Reader | Graph scope + Entra role |
| Defender XDR advanced hunting | `ThreatHunting.Read.All` + Defender unified RBAC "Security data basics (read)" (or Security Reader) | Graph scope + Defender RBAC |
| Unified audit log | `AuditLogsQuery.Read.All`, or View-Only Audit Logs in Exchange Online | Graph scope / Exchange RBAC |
| AD FS / Entra Connect / DCs | Local admin, or a JEA endpoint (`New-HuntJeaEndpoint.ps1`) | Windows / AD |

Full table: [`docs/permissions-matrix.md`](docs/permissions-matrix.md).

## Safety rules built into the scripts

* Hunting scripts are read-only. Anything that changes state (`02-access`, `06-remote/Invoke-MdeResponseAction.ps1`,
  `06-remote/New-HuntJeaEndpoint.ps1`, `07-lab`, `08-content`) supports `-WhatIf` and asks for confirmation.
* No client secrets anywhere. Unattended runs use a certificate-bound app registration that still needs
  a human to grant admin consent.
* Lab passwords are generated, stored only in Key Vault, and passed to VMs only as Run Command protected parameters.
* Lab teardown refuses to delete a resource group that isn't tagged `Purpose=threat-hunting-lab`.
* Your own triage (Run Command, WinRM, live response) shows up in the same logs the hunts read.
  Tell the SOC before you run it and use the default `huntkit-*` names so it's easy to filter.

## Things that changed recently (and how this repo handles them)

| Change | Impact | Here |
|---|---|---|
| Sentinel in the Azure portal ends **March 31, 2027**; Defender portal only after that | Portal paths change; data stays in the Log Analytics workspace | Scripts query the workspace directly, so they work either way |
| Legacy advanced hunting APIs retired (stop returning data **Feb 1, 2027**) | Old `api.security.microsoft.com/api/advancedhunting/run` integrations break | Uses Graph `POST /security/runHuntingQuery` only |
| `AADSignInEventsBeta` replaced by `EntraIdSignInEvents` | Old table name in queries | KQL uses `EntraIdSignInEvents` |
| AzureAD / MSOnline PowerShell deprecated | Old scripts fail | Microsoft Graph PowerShell only |
| Log Analytics agent (MMA) retired | Old agent-based collection | Azure Monitor Agent + data collection rules |
| Entra Connect must be **2.6.84.0+** with app-based auth by **April 7, 2027** | Sync stops on older builds | `Get-EntraConnectHuntData.ps1` flags the version |

## Rebuilding the guide

```bash
pip install markdown pypdf      # plus Google Chrome or Chromium on PATH
python3 docs/guide/build/build_guide.py
```

## Verifying the repo

```powershell
./tests/Test-RepoSyntax.ps1
```

## Disclaimer

Run these only against environments you're authorized to investigate. Test in the lab first.
