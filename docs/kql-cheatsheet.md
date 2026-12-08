# KQL cheat sheet for hunters

## Shape of a query

```kusto
let lookback = 7d;                       // variables first
SigninLogs                               // table
| where TimeGenerated > ago(lookback)    // time filter FIRST (biggest cost saving)
| where ResultType == "0"                // then cheap equality filters
| extend Country = tostring(LocationDetails.countryOrRegion)   // derive columns
| summarize Count = count(), IPs = make_set(IPAddress, 20) by UserPrincipalName, Country
| where Count > 5
| order by Count desc
```

Advanced hunting uses `Timestamp`; Log Analytics uses `TimeGenerated`.

## Operators you'll use every day

| Need | Operator | Note |
|---|---|---|
| Fast whole-term match | `has`, `has_any`, `!has` | Indexed; prefer over `contains` |
| Substring | `contains`, `contains_cs` | Slower, no index |
| Exact / case-insensitive equal | `==`, `=~`, `in`, `in~` | |
| Regex | `matches regex`, `extract()` | Use verbatim strings: `@'\\temp\\'` |
| Count / distinct | `count()`, `dcount()`, `countif()` | `dcount` is approximate (fine for hunting) |
| Collect values | `make_set(x, N)`, `make_list()` | Always give N to cap size |
| Latest row per key | `summarize arg_max(TimeGenerated, *) by Key` | |
| Time buckets | `bin(TimeGenerated, 1h)` | |
| Expand arrays | `mv-expand`, `mv-apply` | `mv-apply` lets you filter inside the array |
| JSON | `parse_json()`, `tostring(obj.field)`, `bag_pack()` | Dynamic columns need `tostring()` before comparing |
| Joins | `join kind=inner / leftouter / leftanti` | Put the smaller table on the left; filter both sides by time first |
| Combine tables | `union isfuzzy=true A, B` | `isfuzzy` skips tables that don't exist |
| Missing column safety | `column_ifexists("col", "")` | |
| Baseline vs recent | `between (ago(15d) .. ago(1d))` then `leftanti` | "first seen" hunts |
| Rare across hosts | `summarize dcount(DeviceName) by X | where dcount_ < 3` | stacking |

## Patterns

**First seen** (new caller/IP/process compared to a baseline):
```kusto
let recent = 1d; let baseline = 14d;
let known = T | where TimeGenerated between (ago(baseline) .. ago(recent)) | distinct Key;
T | where TimeGenerated > ago(recent) | join kind=leftanti known on Key
```

**Burst** (many distinct targets from one source in a window):
```kusto
T | summarize Targets = dcount(Target) by Source, bin(TimeGenerated, 1h) | where Targets > 20
```

**Sequence** (A then B within N minutes, same entity):
```kusto
A | project UserId, TA = TimeGenerated
| join kind=inner (B | project UserId, TB = TimeGenerated) on UserId
| where TB between (TA .. TA + 30m)
```

## Cost and limits

* Log Analytics: results up to 500,000 rows / ~100 MB; long queries time out. Summarize, don't dump.
* Advanced hunting: 30 days, 100,000 rows, 50 MB, 3-minute timeout, per-tenant CPU quota (HTTP 429 when exceeded).
* Querying Basic/Auxiliary (data lake) tables is billed per GB scanned - keep time ranges tight.
