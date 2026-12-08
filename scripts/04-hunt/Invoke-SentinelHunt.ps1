#Requires -Version 7.2
<#
.SYNOPSIS
    Runs one or many .kql hunting queries against the Sentinel / Log Analytics workspace and saves results.

.DESCRIPTION
    Point it at a single .kql file or a folder (for example kql/sentinel/identity). For each file:
      1. Reads the header (Title / Tables / MITRE) and optionally overrides "let lookback = ...;".
      2. Runs it with Invoke-AzOperationalInsightsQuery against the workspace in config.
      3. Saves the rows to the case folder (CSV + JSON + SHA-256 manifest).
      4. Logs a FINDING line for any query that returned rows.

    Why Log Analytics and not the Defender portal API?
      Sentinel's data lives in the Log Analytics workspace whichever portal you use. Querying the
      workspace directly works the same before and after the move to the Defender portal
      (Azure portal support for Sentinel ends March 31, 2027).

    Query limits to know (Azure Monitor): up to 500,000 rows / ~100 MB per result, and long
    queries time out (raise -WaitSeconds). Summarize in KQL rather than pulling raw rows.

.PARAMETER Path
    A .kql file or a folder of them (searched recursively).

.PARAMETER Lookback
    Overrides the lookback in every file, e.g. 1d, 14d, 90d. Default: config DefaultLookback.

.PARAMETER CaseName
    Name for the output folder. Default: sentinel-hunt.

.EXAMPLE
    ./Invoke-SentinelHunt.ps1 -Path ../../kql/sentinel/identity -Lookback 14d
.EXAMPLE
    ./Invoke-SentinelHunt.ps1 -Path ../../kql/sentinel/azure/azure-role-assignment-changes.kql
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [ValidatePattern('^\d+(m|h|d)$')][string]$Lookback,
    [string]$CaseName = 'sentinel-hunt',
    [int]$WaitSeconds = 300,
    [string]$ConfigPath
)

Import-Module (Join-Path $PSScriptRoot '../../modules/HuntKit/HuntKit.psd1') -Force
$cfg = if ($ConfigPath) { Import-HuntConfig -Path $ConfigPath } else { Import-HuntConfig }
Assert-HuntModule -Name 'Az.OperationalInsights'
if (-not $Lookback) { $Lookback = $cfg.DefaultLookback }
if (-not (Get-AzContext)) { throw 'Not signed in to Azure. Run scripts/01-connect/Connect-HuntSession.ps1 first.' }

$files = if (Test-Path $Path -PathType Container) { Get-ChildItem -Path $Path -Filter *.kql -Recurse } else { Get-Item $Path }
if (-not $files) { throw "No .kql files at $Path" }
$null = New-HuntCase -CaseName $CaseName
Write-HuntLog "Workspace $($cfg.WorkspaceId); lookback $Lookback; $(@($files).Count) queries."

$summary = foreach ($f in $files) {
    $q = Get-HuntKqlFile -Path $f.FullName -Lookback $Lookback
    $title = $q.Meta.Title ?? $f.BaseName
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        $res  = Invoke-AzOperationalInsightsQuery -WorkspaceId $cfg.WorkspaceId -Query $q.Query -Wait $WaitSeconds -ErrorAction Stop
        $rows = @($res.Results)
        $n    = Export-HuntResult -InputObject $rows -Name $f.BaseName
        if ($n -gt 0) { Write-HuntLog "$title -> $n row(s)" -Level FINDING }
        $status = 'OK'
    } catch {
        # The most common causes: a table that doesn't exist in this workspace (connector not
        # enabled) or a column renamed by Microsoft. Log it and keep going.
        $n = 0; $status = "ERROR: $($_.Exception.Message -replace '\s+', ' ')"
        Write-HuntLog "$title failed: $status" -Level ERROR
    }
    [pscustomobject]@{
        Query   = $f.BaseName
        Title   = $title
        MITRE   = $q.Meta.MITRE
        Tables  = $q.Meta.Tables
        Rows    = $n
        Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
        Status  = $status
    }
}
Export-HuntResult -InputObject $summary -Name '_summary' | Out-Null
$summary | Sort-Object Rows -Descending | Format-Table Query, Rows, Seconds, Status -AutoSize
