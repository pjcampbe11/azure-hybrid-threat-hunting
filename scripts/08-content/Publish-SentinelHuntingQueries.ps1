#Requires -Version 7.2
<#
.SYNOPSIS
    Publishes the repo's kql/sentinel queries as Microsoft Sentinel hunting queries in the workspace.

.DESCRIPTION
    Sentinel hunting queries are stored as Log Analytics "saved searches" with
    Category = "Hunting Queries". Once published they appear under Microsoft Sentinel > Hunting
    (in the Defender portal and the Azure portal), where analysts can run them all at once,
    bookmark results and promote them to analytics rules.

    Each .kql header becomes metadata:
      // Title:  -> displayName
      // MITRE:  -> tag "techniques" (comma separated, e.g. T1110.003)
      // Description: -> tag "description"
    The query text is published unchanged (including its "let lookback" line).

    The saved search ID is derived from the file name (lower-case, "huntkit-" prefix), so
    re-running updates the same objects instead of creating duplicates.

    Needs Microsoft Sentinel Contributor (or Log Analytics Contributor) on the workspace.

.EXAMPLE
    ./Publish-SentinelHuntingQueries.ps1 -WhatIf
.EXAMPLE
    ./Publish-SentinelHuntingQueries.ps1 -Path ../../kql/sentinel/hybrid
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string]$Path = (Join-Path $PSScriptRoot '../../kql/sentinel'),
    [string]$ConfigPath
)

Import-Module (Join-Path $PSScriptRoot '../../modules/HuntKit/HuntKit.psd1') -Force
$cfg = if ($ConfigPath) { Import-HuntConfig -Path $ConfigPath } else { Import-HuntConfig }
$ws  = "/subscriptions/$($cfg.SubscriptionId)/resourceGroups/$($cfg.WorkspaceResourceGroup)/providers/Microsoft.OperationalInsights/workspaces/$($cfg.WorkspaceName)"

foreach ($f in Get-ChildItem -Path $Path -Filter *.kql -Recurse) {
    $q   = Get-HuntKqlFile -Path $f.FullName
    $id  = 'huntkit-' + ($f.BaseName.ToLower() -replace '[^a-z0-9-]', '-')
    $tags = @()
    if ($q.Meta.MITRE)       { $tags += @{ name = 'techniques';  value = ($q.Meta.MITRE -replace '\s', '') } }
    if ($q.Meta.Description) { $tags += @{ name = 'description'; value = $q.Meta.Description } }
    $tags += @{ name = 'source'; value = 'azure-hybrid-threat-hunting' }
    $body = @{
        properties = @{
            category    = 'Hunting Queries'
            displayName = ($q.Meta.Title ?? $f.BaseName)
            query       = $q.Query
            version     = 2
            tags        = $tags
        }
    } | ConvertTo-Json -Depth 6

    if ($PSCmdlet.ShouldProcess($id, 'Create/update Sentinel hunting query')) {
        $r = Invoke-AzRestMethod -Method PUT -Path "$ws/savedSearches/$id`?api-version=2020-08-01" -Payload $body
        $ok = $r.StatusCode -in 200, 201
        Write-Host ("[{0}] {1} -> {2}" -f ($ok ? 'ok' : "HTTP $($r.StatusCode)"), $f.Name, $id) -ForegroundColor ($ok ? 'Green' : 'Red')
        if (-not $ok) { Write-Host $r.Content -ForegroundColor DarkRed }
    }
}
