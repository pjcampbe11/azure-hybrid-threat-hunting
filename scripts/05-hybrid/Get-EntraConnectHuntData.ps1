#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Collects Microsoft Entra Connect Sync configuration and activity. Run ON the Entra Connect server.

.DESCRIPTION
    Microsoft says to treat the Entra Connect server as Tier 0 / control plane, the same as a
    domain controller. Why: its AD DS connector account usually has "Replicate Directory Changes"
    rights (password hash sync needs them), so whoever controls this box can DCSync the domain,
    and its cloud sync identity can write to Entra ID. It is a bridge an attacker can cross in
    either direction (on-prem -> cloud or cloud -> on-prem with password writeback).

    What this collects (read-only):
      1. Connectors              names, types, and the account each one uses
      2. Global settings         password hash sync, password writeback, device writeback,
                                 seamless SSO and other features on/off
      3. Scheduler               sync cycle state, staging mode, last/next run
      4. Run history             recent run profile results (errors, export counts). A sudden burst
                                 of exports or deletes can mean someone changed sync rules or scope.
      5. Custom sync rules       rules not marked as Microsoft-standard (attackers add rules to flow
                                 attributes or change scoping)
      6. Local administrators    and members of the ADSyncAdmins / ADSyncOperators groups
      7. Event logs              Application log entries from Directory Synchronization / ADSync
                                 sources, plus 4624 logons to this server
      8. Installed version       must be 2.6.84.0 or later before April 7, 2027 (Microsoft's
                                 hardening change to app-based authentication), or sync stops

.EXAMPLE
    .\Get-EntraConnectHuntData.ps1 -Days 14
#>
[CmdletBinding()]
param(
    [int]$Days = 7,
    [string]$OutputPath = (Join-Path (Get-Location) ("aadconnect-hunt-{0}-{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss')))
)

$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
function Save([object[]]$Data, [string]$Name) {
    $csv = Join-Path $OutputPath "$Name.csv"; $json = Join-Path $OutputPath "$Name.json"
    $Data | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8
    $Data | ConvertTo-Json -Depth 6 | Set-Content -Path $json -Encoding UTF8
    foreach ($f in $csv, $json) { "{0},{1}" -f (Split-Path $f -Leaf), (Get-FileHash $f -Algorithm SHA256).Hash | Add-Content (Join-Path $OutputPath 'manifest.csv') }
    Write-Host ("[saved] {0} ({1} rows)" -f $Name, @($Data).Count)
}

if (-not (Get-Module -ListAvailable -Name ADSync)) { throw 'ADSync module not found - run this on the Entra Connect server.' }
Import-Module ADSync

# 1. Connectors ------------------------------------------------------------------------------
Save @(Get-ADSyncConnector | Select-Object Name, Type, Identifier, ConnectivityParameters,
        @{ n = 'Account'; e = { ($_.ConnectivityParameters | Where-Object Name -match 'UserName|forest-login-user' | Select-Object -First 1).Value } },
        LastModificationTime) 'connectors'

# 2. Global settings (feature flags) ---------------------------------------------------------
$gs = Get-ADSyncGlobalSettings
Save @($gs.Parameters | Select-Object Name, Value) 'global_settings'

# 3. Scheduler -------------------------------------------------------------------------------
$sch = Get-ADSyncScheduler
Save @($sch) 'scheduler'
if ($sch.StagingModeEnabled) { Write-Host 'Server is in STAGING mode.' -ForegroundColor Yellow }

# 4. Run history -----------------------------------------------------------------------------
# Get-ADSyncRunProfileResult exists in current ADSync builds; older builds need the Synchronization
# Service Manager UI, so this is wrapped.
try {
    $runs = Get-ADSyncRunProfileResult -NumberRequested 200 |
            Where-Object { $_.StartDate -gt (Get-Date).AddDays(-$Days) } |
            Select-Object StartDate, EndDate, ConnectorName, RunProfileName, Result,
                          @{ n = 'Adds'; e = { $_.RunStepResults.StageAdd } },
                          @{ n = 'Deletes'; e = { $_.RunStepResults.StageDelete } },
                          @{ n = 'ExportAdds'; e = { $_.RunStepResults.ExportAdd } },
                          @{ n = 'ExportDeletes'; e = { $_.RunStepResults.ExportDelete } }
    Save @($runs) 'run_history'
} catch { Write-Warning "Run history not available via cmdlet: $($_.Exception.Message)" }

# 5. Sync rules - flag non-standard ones -----------------------------------------------------
$rules = Get-ADSyncRule | Select-Object Name, Direction, Precedence, Disabled, IsStandardRule, IsLegacyCustomRule,
         @{ n = 'Connector'; e = { $_.Connector } }, ImmutableTag
Save @($rules) 'sync_rules'
$custom = @($rules | Where-Object { -not $_.IsStandardRule })
if ($custom.Count) { Write-Warning "$($custom.Count) custom (non-standard) sync rules - review each one." }

# 6. Who can administer this server / sync ---------------------------------------------------
$groups = 'Administrators', 'ADSyncAdmins', 'ADSyncOperators', 'ADSyncBrowse', 'ADSyncPasswordSet'
$members = foreach ($g in $groups) {
    try { Get-LocalGroupMember -Group $g -ErrorAction Stop | Select-Object @{ n = 'Group'; e = { $g } }, Name, ObjectClass, PrincipalSource } catch { }
}
Save @($members) 'privileged_local_groups'

# 7. Events ----------------------------------------------------------------------------------
$start = (Get-Date).AddDays(-$Days)
try {
    Save @(Get-WinEvent -FilterHashtable @{ LogName = 'Application'; ProviderName = 'Directory Synchronization', 'ADSync'; StartTime = $start } -ErrorAction Stop |
           Where-Object { $_.Level -le 3 } | Select-Object TimeCreated, ProviderName, Id, LevelDisplayName, Message) 'app_log_sync_warnings'
} catch { Write-Host 'No sync warnings/errors in range.' }
try {
    $logons = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624; StartTime = $start } -ErrorAction Stop |
        ForEach-Object {
            $x = [xml]$_.ToXml(); $d = @{}
            $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
            # Logon types 2 (interactive), 3 (network), 10 (RDP) are the interesting ones here.
            if ($d.LogonType -in '2', '3', '10') {
                [pscustomobject]@{ Time = $_.TimeCreated; User = "$($d.TargetDomainName)\$($d.TargetUserName)"; LogonType = $d.LogonType; SourceIp = $d.IpAddress; Process = $d.ProcessName }
            }
        }
    Save @($logons) 'logons_4624'
} catch { Write-Warning "Security log read failed: $($_.Exception.Message)" }

# 8. Version ---------------------------------------------------------------------------------
$ver = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Azure AD Connect' -ErrorAction SilentlyContinue).Version
Save @([pscustomobject]@{ Computer = $env:COMPUTERNAME; EntraConnectVersion = $ver }) 'version'
if ($ver -and ([version]$ver -lt [version]'2.6.84.0')) {
    Write-Warning "Entra Connect $ver is below 2.6.84.0. Upgrade and configure application-based authentication before April 7, 2027."
}
Write-Host "`nDone. Output: $OutputPath" -ForegroundColor Green
