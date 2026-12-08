# 12. Remote collection from hosts

## 12.1 Choosing a channel

| Channel | Works when | Needs | Leaves on target | Logged as | Repo script |
|---|---|---|---|---|---|
| **PowerShell remoting (WinRM)** | You have network reach to TCP 5985/5986 | Local admin, or JEA endpoint membership | Nothing (script streamed in memory) | 4624 type 3, WinRM operational log, PowerShell 4104 | `Invoke-RemoteTriage.ps1` |
| **JEA endpoint** | Same as WinRM | Group membership mapped to a role capability | Transcript on the target | Above + JEA transcript | `New-HuntJeaEndpoint.ps1` |
| **Azure Run Command** | Azure VM (or Arc server) with the VM agent; no inbound ports | `runCommands/write` (VM Contributor or custom) | Run Command resource until removed; script in the agent's working folder | `AzureActivity` | `Invoke-AzVMTriage.ps1` |
| **Defender for Endpoint live response** | Device onboarded to MDE P2; anywhere with internet | Defender role with live response; script in the library | Files put by `putfile` until reboot | Defender Action center, UAL `RunLiveResponseApi` | `Invoke-MdeResponseAction.ps1` |
| **MDE investigation package** | As above | *Alerts investigation* | Nothing you add | Action center, UAL `CollectInvestigationPackage` | `Invoke-MdeResponseAction.ps1 -Action CollectPackage` |

Rules of thumb: Defender channels first for endpoints (no admin creds exposed, works through NAT). Run Command for Azure VMs not in MDE. WinRM/JEA for on-premises servers, from a PAW.

## 12.2 One collector, every channel

`scripts/06-remote/collectors/Get-HostTriage.ps1` is written once and runs unchanged over all four channels: Windows PowerShell 5.1, no dependencies, read-only, nothing written to disk, one compressed JSON document to stdout. It collects host info, processes with command lines and owners, TCP connections with owning process, non-Microsoft services, non-Microsoft scheduled tasks with actions, Run keys / Winlogon / IFEO debuggers, WMI event subscriptions, local admins, Defender state and exclusions, selected Security/System/PowerShell events, and recently created executables and scripts in user-writable paths with SHA-256.

`Invoke-RemoteTriage.ps1` fans it out over WinRM with a throttle, saves each host's JSON with a hash, flattens processes/network/persistence across hosts, and **stacks** them: anything present on only one host (or under 10% of hosts) goes to `*_rare.csv`. Stacking is the fastest way to find the odd binary or scheduled task on 200 servers.

## 12.3 Azure Run Command details

* Classic (`Invoke-AzVMRunCommand`) returns only the last 4 KB of output. Managed Run Command (`Set-AzVMRunCommand`) can stream stdout/stderr to append blobs (`-OutputBlobUri`, `-ErrorBlobUri`), which `Invoke-AzVMTriage.ps1` uses with 4-hour SAS URLs.
* Pass secrets only in `-ProtectedParameter`.
* Always `Remove-AzVMRunCommand` afterwards.
* Your triage shows up in `azure-vm-run-command.kql`. Tell the SOC and use the `huntkit-*` name.

## 12.4 Live response details

* Upload scripts to the library first (Settings > Endpoints > Live response > Library). The API runs library scripts only.
* `RunScript` times out after 10 minutes. Results come back through `GetLiveResponseResultDownloadLink(index=n)`, valid 30 minutes.
* Devices onboarded as high-value assets can have live response scripts disabled by design.
* Every action is audited; that's a feature, keep your comment meaningful ("INC-1234 scoping").

# 13. Building a hunting lab in Azure

## 13.1 What you get

{{diagram:lab}}

`scripts/07-lab/New-HuntLabEnvironment.ps1` builds, in stages you can run separately:

| Stage | Creates |
|---|---|
| Network | Resource group (tagged Owner/Purpose/ExpiresOn), VNet `10.50.0.0/16`, server and client subnets with NSGs (RDP only from the Bastion subnet, explicit deny from Internet), `AzureBastionSubnet` and Bastion |
| Logging | Log Analytics workspace, Microsoft Sentinel onboarding, a DCR sending the Security log to `SecurityEvent` and System / PowerShell Operational / AD FS Admin / Defender channels to `Event` |
| Vms | Key Vault (RBAC mode) with a generated admin password; `dc01`, `adfs01`, `srv01` (Windows Server 2022 Azure Edition) and `ws01` (Windows 11 Enterprise) with static IPs, Trusted launch, system-assigned identity, managed boot diagnostics, AMA + DCR association, auto-shutdown |
| Domain | Promotes `dc01` (new forest), switches VNet DNS to the DC, joins the members, applies the audit policy |
| Adfs | Lab AD FS farm on `adfs01` with a gMSA, self-signed certificate and Verbose auditing |

Guest-side scripts in `scripts/07-lab/guest/` run through managed Run Command with passwords as protected parameters.

## 13.2 VM best practice, and why

| Practice | Reason |
|---|---|
| No public IPs; Bastion or JIT for admin access | Internet-exposed RDP/SSH is brute-forced within minutes of creation |
| Trusted launch (Secure Boot + vTPM) | Protects against bootkits/rootkits; enables boot integrity monitoring with Defender for Cloud |
| System-assigned managed identity, no secrets on disk | AMA authenticates with it; nothing to steal from config files |
| AMA + DCR, not the old agent | MMA is retired; DCRs filter at source to control cost |
| Audit policy + command-line logging + script block logging | Without them most endpoint hunts have no data |
| Auto-shutdown and ExpiresOn tags | Labs get forgotten; forgotten labs get compromised and cost money |
| Key Vault for credentials, RBAC mode | Password never printed or stored in scripts |
| Separate lab subscription | Keeps lab experiments out of production RBAC and logs |

Add for a fuller lab: Defender for Servers on the lab subscription only (JIT, MDE onboarding), a Defender for Identity sensor on `dc01` and `adfs01`, Entra Connect on `srv01` against a test tenant, and Sysmon.

## 13.3 Running it

```powershell
./scripts/07-lab/New-HuntLabEnvironment.ps1 -Stage Network -WhatIf   # read the plan
./scripts/07-lab/New-HuntLabEnvironment.ps1                          # full build (~60-90 min)
./scripts/07-lab/New-HuntLabEnvironment.ps1 -Stage Adfs              # re-run one stage
./scripts/07-lab/Remove-HuntLabEnvironment.ps1                       # tear down (tag-checked, confirms)
```

Then generate activity to hunt: password spray against a test account, Kerberoast a service account with an SPN, add a user to Domain Admins, create a scheduled task, run encoded PowerShell on `ws01`, and run Run Command against `srv01`. Run the matching queries and confirm each one fires. A query that you've never seen fire is a guess, not a detection.

<div class="callout warn"><b>Cost.</b> Bastion bills hourly whether or not you connect, and VMs bill while running. Use -NoBastion if you'll connect another way, keep auto-shutdown on, and tear the lab down when you're done.</div>
