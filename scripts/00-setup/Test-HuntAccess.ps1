#Requires -Version 7.2
<#
.SYNOPSIS
    Checks, data source by data source, what the signed-in identity can actually read.

.DESCRIPTION
    Run this after Connect-HuntSession.ps1. Each check makes one small read-only call and
    reports PASS / FAIL with the reason, so you find permission gaps before a real hunt
    instead of in the middle of one.

    Check                         Call made                                        Needs
    ----------------------------  -----------------------------------------------  ---------------------------------------
    Azure RBAC on workspace       Get-AzRoleAssignment (own assignments)           any read role
    Log Analytics query           "SigninLogs | take 1" etc. per table             Log Analytics Reader / Sentinel Reader
    Entra sign-in logs (Graph)    GET auditLogs/signIns?$top=1                     AuditLog.Read.All + Reports/Security Reader
    Entra directory audit         GET auditLogs/directoryAudits?$top=1             AuditLog.Read.All
    XDR advanced hunting          POST security/runHuntingQuery (tiny query)       ThreatHunting.Read.All + Security Reader
    Purview audit search          GET security/auditLog/queries?$top=1             AuditLogsQuery.Read.All + audit role
    ID Protection                 GET identityProtection/riskyUsers?$top=1         IdentityRiskyUser.Read.All (P2)

.EXAMPLE
    ./Test-HuntAccess.ps1
#>
[CmdletBinding()]
param([string]$ConfigPath)

Import-Module (Join-Path $PSScriptRoot '../../modules/HuntKit/HuntKit.psd1') -Force
$cfg = if ($ConfigPath) { Import-HuntConfig -Path $ConfigPath } else { Import-HuntConfig }

$results = [System.Collections.Generic.List[object]]::new()
function Add-Check([string]$Name, [scriptblock]$Test) {
    # Each check runs in its own try/catch so one failure never stops the rest.
    try {
        $detail = & $Test
        $results.Add([pscustomobject]@{ Check = $Name; Result = 'PASS'; Detail = "$detail" })
    } catch {
        # Graph and ARM errors put the useful text in different places; take the first non-empty one.
        $err = $_
        $msg = [string](@($err.ErrorDetails.Message, $err.Exception.Message) | Where-Object { $_ } | Select-Object -First 1)
        if (-not $msg) { $msg = 'unknown error' }
        $msg = $msg -replace '\s+', ' '
        $results.Add([pscustomobject]@{ Check = $Name; Result = 'FAIL'; Detail = $msg.Substring(0, [Math]::Min(220, $msg.Length)) })
    }
}

# --- Azure side -----------------------------------------------------------------------------
$wsScope = "/subscriptions/$($cfg.SubscriptionId)/resourceGroups/$($cfg.WorkspaceResourceGroup)"
Add-Check 'Azure RBAC on workspace RG' {
    $me = (Get-AzContext).Account.Id
    $ra = Get-AzRoleAssignment -Scope $wsScope -ErrorAction Stop |
          Where-Object { $_.SignInName -eq $me -or $_.DisplayName -eq $me }
    if (-not $ra) { 'No direct assignment found (may be inherited through a group - the query checks below are the real test)' }
    else { ($ra.RoleDefinitionName | Sort-Object -Unique) -join ', ' }
}

# One tiny query per key table. "take 1" keeps cost and time near zero.
$tables = 'SigninLogs', 'AADNonInteractiveUserSignInLogs', 'AuditLogs', 'AzureActivity',
          'SecurityEvent', 'OfficeActivity', 'MicrosoftGraphActivityLogs', 'ADFSSignInLogs',
          'AADUserRiskEvents', 'AKSAuditAdmin', 'SecurityAlert'
foreach ($t in $tables) {
    Add-Check "LA table $t" {
        $r = Invoke-AzOperationalInsightsQuery -WorkspaceId $cfg.WorkspaceId -Query "$t | where TimeGenerated > ago(7d) | take 1" -ErrorAction Stop
        if (@($r.Results).Count -gt 0) { 'rows in last 7d' } else { 'query OK but no rows in 7d (connector not enabled?)' }
    }
}

# --- Graph side -----------------------------------------------------------------------------
Add-Check 'Graph: Entra sign-in logs' {
    $r = Invoke-MgGraphRequest -Method GET -Uri 'v1.0/auditLogs/signIns?$top=1' -OutputType PSObject
    "$(@($r.value).Count) row(s)"
}
Add-Check 'Graph: Entra directory audit' {
    $r = Invoke-MgGraphRequest -Method GET -Uri 'v1.0/auditLogs/directoryAudits?$top=1' -OutputType PSObject
    "$(@($r.value).Count) row(s)"
}
Add-Check 'Graph: XDR advanced hunting' {
    $body = @{ Query = 'DeviceInfo | take 1'; Timespan = 'P1D' } | ConvertTo-Json
    $r = Invoke-MgGraphRequest -Method POST -Uri 'v1.0/security/runHuntingQuery' -Body $body -ContentType 'application/json' -OutputType PSObject
    "$(@($r.results).Count) row(s)"
}
Add-Check 'Graph: Purview audit search' {
    $r = Invoke-MgGraphRequest -Method GET -Uri 'v1.0/security/auditLog/queries?$top=1' -OutputType PSObject
    'endpoint reachable'
}
Add-Check 'Graph: ID Protection risky users' {
    $r = Invoke-MgGraphRequest -Method GET -Uri 'v1.0/identityProtection/riskyUsers?$top=1' -OutputType PSObject
    "$(@($r.value).Count) row(s)"
}

$results | Format-Table -AutoSize -Wrap
$fail = @($results | Where-Object Result -eq 'FAIL').Count
Write-Host "$($results.Count - $fail) passed, $fail failed. See docs/permissions-matrix.md for the role behind each check." -ForegroundColor ($fail ? 'Yellow' : 'Green')
