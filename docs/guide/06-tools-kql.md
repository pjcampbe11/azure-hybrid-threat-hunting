# 8. Tools, portals and connecting

## 8.1 Portals

| Portal | URL | Use it for |
|---|---|---|
| Microsoft Defender portal | security.microsoft.com | Incidents, advanced hunting, Sentinel (only UI after March 31, 2027), device actions, MDI/MDO/MDA, unified RBAC |
| Azure portal | portal.azure.com | Resources, Log Analytics, diagnostic settings, Azure RBAC, Defender for Cloud, Bastion |
| Microsoft Entra admin center | entra.microsoft.com | Users, apps, CA, PIM, sign-in/audit logs, ID Protection, Connect Health |
| Microsoft Purview portal | purview.microsoft.com | Audit search, eDiscovery |
| Exchange admin center | admin.exchange.microsoft.com | Message trace, mailboxes, mail flow rules |

## 8.2 APIs behind the portals

| API | Endpoint | Token audience | Repo usage |
|---|---|---|---|
| Azure Resource Manager | management.azure.com | `https://management.azure.com` | `Invoke-AzRestMethod` for DCRs, Sentinel onboarding, diagnostic settings, saved searches |
| Log Analytics query | api.loganalytics.io | `https://api.loganalytics.io` | `Invoke-AzOperationalInsightsQuery` |
| Microsoft Graph | graph.microsoft.com | `https://graph.microsoft.com` | Entra, `runHuntingQuery`, `auditLog/queries` |
| Defender for Endpoint | api.security.microsoft.com | `https://api.securitycenter.microsoft.com` | Machine actions, live response, investigation packages |

## 8.3 PowerShell

PowerShell 7.2+ for the cloud scripts (cross-platform, `??`, `-Parallel`). Windows PowerShell 5.1 for on-server collectors, because the ADFS, ADSync and Exchange modules are built for it. The repo marks each file with `#Requires -Version`.

| Module | For |
|---|---|
| `Az.*` (Accounts, Resources, OperationalInsights, Monitor, Security, Compute, Network, Storage, KeyVault) | Azure |
| `Microsoft.Graph.*` (Authentication + SignIns/Reports/Groups/DirectoryManagement/Applications/Security) | Entra, Defender via Graph |
| `ExchangeOnlineManagement` | UAL fallback, mailbox config |
| `ActiveDirectory` (RSAT), `ADFS`, `ADSync`, Exchange Management Shell | On-premises |
| `PSScriptAnalyzer` | Linting |

Don't use **AzureAD**, **AzureADPreview** or **MSOnline** - Microsoft has deprecated them. Use `Find-MgGraphCommand` and `Find-MgGraphPermission` to translate old scripts.

### Connecting

`scripts/01-connect/Connect-HuntSession.ps1` does three sign-ins because these are three separate token audiences:

```powershell
Connect-AzAccount -TenantId $tid -Subscription $sub            # ARM + Log Analytics
Connect-MgGraph   -TenantId $tid -Scopes 'AuditLog.Read.All','ThreatHunting.Read.All',
                  'AuditLogsQuery.Read.All','Directory.Read.All' -NoWelcome
Connect-ExchangeOnline -ShowBanner:$false                       # optional
```

Then `scripts/00-setup/Test-HuntAccess.ps1` makes one tiny read per data source and prints PASS/FAIL with the error, so permission gaps show up before the hunt.

### Calling the hunting APIs directly

```powershell
# Sentinel / Log Analytics
$r = Invoke-AzOperationalInsightsQuery -WorkspaceId $ws -Query 'SigninLogs | take 10'
$r.Results

# Defender XDR advanced hunting through Graph (old APIs are retired)
$body = @{ Query = 'DeviceInfo | take 10'; Timespan = 'P7D' } | ConvertTo-Json
Invoke-MgGraphRequest -Method POST -Uri 'v1.0/security/runHuntingQuery' -Body $body `
    -ContentType 'application/json' -OutputType PSObject

# Azure Activity log straight from ARM (no Sentinel needed, 90 days)
Get-AzActivityLog -StartTime (Get-Date).AddDays(-7) -MaxRecord 10000 |
    Where-Object { $_.OperationName.Value -like '*roleAssignments/write' }
```

## 8.4 Evidence handling

Every repo script writes to `output/<case>_<UTC timestamp>/`, logs each action with UTC time and operator to `huntlog.txt`, and records a SHA-256 for every file in `manifest.csv`. On-server collectors do the same in their own folder. Keep exports in a restricted location; they contain personal data.

# 9. KQL for hunters

KQL is the language of Log Analytics, Sentinel, Defender advanced hunting, Azure Data Explorer, the Sentinel data lake and (a subset) Azure Resource Graph. A query is a table followed by a pipeline of operators.

```kusto
let lookback = 7d;
SigninLogs
| where TimeGenerated > ago(lookback)        // time first: biggest saving
| where ResultType in ("50126", "50053")     // then cheap filters
| summarize Users = dcount(UserPrincipalName), Attempts = count()
    by IPAddress, bin(TimeGenerated, 1h)
| where Users >= 10
| order by Users desc
```

## 9.1 Operators that do most of the work

| Need | Use | Tip |
|---|---|---|
| Term match | `has`, `has_any`, `has_all` | Indexed. Prefer over `contains` |
| Substring / regex | `contains`, `matches regex`, `extract()` | Verbatim strings: `@'\\Temp\\'` |
| Aggregate | `summarize count(), dcount(), make_set(x, N), arg_max()` | Always cap `make_set` |
| Time buckets | `bin(TimeGenerated, 1h)` | |
| Arrays / JSON | `mv-expand`, `mv-apply`, `parse_json`, `tostring()` | Cast dynamic before comparing |
| Joins | `join kind=inner / leftouter / leftanti` | Filter both sides by time first |
| Multiple tables | `union isfuzzy=true A, B` | Skips missing tables |
| Optional columns | `column_ifexists("x", "")` | Avoids errors when a column hasn't appeared yet |
| Lookups | `_GetWatchlist('Tier0Servers')`, `lookup` | Keep Tier 0 lists in watchlists |

## 9.2 Four hunting patterns

**Burst** - many distinct targets from one source in a window (spray, scanning, enumeration):

```kusto
T | summarize Targets = dcount(Target) by Source, bin(TimeGenerated, 1h) | where Targets > 20
```

**First seen** - compare recent activity to a baseline (new admin IP, new caller on a Key Vault):

```kusto
let recent = 1d; let baseline = 14d;
let known = T | where TimeGenerated between (ago(baseline) .. ago(recent)) | distinct Key;
T | where TimeGenerated > ago(recent) | join kind=leftanti known on Key
```

**Sequence** - A followed by B for the same entity (risk then success, consent then mail access):

```kusto
A | project UserId, TA = TimeGenerated
| join kind=inner (B | project UserId, TB = TimeGenerated) on UserId
| where TB between (TA .. TA + 30m)
```

**Absence** - something that should have a partner doesn't (Golden SAML: federated sign-in with no AD FS event). See `kql/sentinel/hybrid/adfs-tokens-without-adfs-event.kql`.

## 9.3 Limits and cost

* Log Analytics: up to 500,000 rows and roughly 100 MB per result. Summarize in KQL.
* Advanced hunting: 30 days, 100,000 rows, 50 MB, 3-minute timeout, and a per-tenant CPU quota measured in 15-minute cycles (HTTP 429 when exceeded).
* Basic/Auxiliary/data lake tables bill per GB scanned. Keep time ranges tight.
* Defender tables use `Timestamp`; Log Analytics tables use `TimeGenerated`. Some Entra columns are strings (`ResultType == "0"`), some ints (`ErrorCode == 0` in `EntraIdSignInEvents`).

The repo's `docs/kql-cheatsheet.md` is a one-page version of this chapter.
