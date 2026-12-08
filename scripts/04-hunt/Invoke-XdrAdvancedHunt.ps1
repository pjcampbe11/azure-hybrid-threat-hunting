#Requires -Version 7.2
<#
.SYNOPSIS
    Runs .kql files against Microsoft Defender XDR advanced hunting through Microsoft Graph.

.DESCRIPTION
    Advanced hunting holds the Defender tables: Device* (Defender for Endpoint), Identity*
    (Defender for Identity), Email* / UrlClickEvents (Defender for Office 365), CloudAppEvents
    (Defender for Cloud Apps), EntraIdSignInEvents, AlertInfo / AlertEvidence and more. When a
    Sentinel workspace is onboarded to the Defender portal, the same endpoint can also query
    Sentinel tables.

    API used: POST https://graph.microsoft.com/v1.0/security/runHuntingQuery
      body: { "Query": "<kql>", "Timespan": "P30D" }
      permission: ThreatHunting.Read.All (delegated or application)
      AND for a user: a Defender XDR unified RBAC role with advanced hunting, or the Entra roles
      Security Reader / Security Operator / Security Administrator / Global Reader.

    The older endpoints (api.security.microsoft.com/api/advancedhunting/run and
    api.securitycenter.microsoft.com/api/advancedqueries/run) are retired - Microsoft says they
    stop returning data on February 1, 2027. This script uses only the Graph endpoint.

    Limits (Microsoft documentation): 30 days of data, 100,000 rows, 50 MB per result, at least
    45 calls/minute per tenant, 3-minute timeout per query, and a per-tenant CPU quota that
    returns HTTP 429 when used up. The script retries 429s after a pause.

    Column naming: advanced hunting uses Timestamp; Log Analytics uses TimeGenerated. Files under
    kql/xdr use Timestamp.

.PARAMETER Path
    A .kql file or a folder of them.

.PARAMETER Lookback
    Overrides "let lookback = ...;" in each file. Max useful value is 30d.

.EXAMPLE
    ./Invoke-XdrAdvancedHunt.ps1 -Path ../../kql/xdr/endpoint -Lookback 7d
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Path,
    [ValidatePattern('^\d+(m|h|d)$')][string]$Lookback,
    [string]$CaseName = 'xdr-hunt',
    [int]$MaxRetries = 3,
    [string]$ConfigPath
)

Import-Module (Join-Path $PSScriptRoot '../../modules/HuntKit/HuntKit.psd1') -Force
$cfg = if ($ConfigPath) { Import-HuntConfig -Path $ConfigPath } else { Import-HuntConfig }
Assert-HuntModule -Name 'Microsoft.Graph.Authentication'
if (-not (Get-MgContext)) { throw 'Not signed in to Graph. Run scripts/01-connect/Connect-HuntSession.ps1 first.' }
if (-not $Lookback) { $Lookback = $cfg.DefaultLookback }

# Graph's Timespan is ISO 8601. Convert 7d -> P7D, 12h -> PT12H. The KQL "let lookback" line
# filters inside the query; Timespan caps what the service scans. Both are set so they agree.
function ConvertTo-IsoDuration([string]$kql) {
    $n = [int]($kql -replace '\D', '')
    switch -Regex ($kql) {
        'd$' { return "P$([math]::Min($n,30))D" }
        'h$' { return "PT${n}H" }
        'm$' { return "PT${n}M" }
    }
}
$timespan = ConvertTo-IsoDuration $Lookback

$files = if (Test-Path $Path -PathType Container) { Get-ChildItem -Path $Path -Filter *.kql -Recurse } else { Get-Item $Path }
$null = New-HuntCase -CaseName $CaseName
Write-HuntLog "Defender XDR advanced hunting via Graph; lookback $Lookback ($timespan); $(@($files).Count) queries."

$summary = foreach ($f in $files) {
    $q = Get-HuntKqlFile -Path $f.FullName -Lookback $Lookback
    $title = $q.Meta.Title ?? $f.BaseName
    $body  = @{ Query = $q.Query; Timespan = $timespan } | ConvertTo-Json -Depth 3
    $status = 'OK'; $n = 0
    for ($attempt = 1; $attempt -le $MaxRetries; $attempt++) {
        try {
            # charset=utf-8 matters when queries contain non-ASCII lookalike characters.
            $resp = Invoke-MgGraphRequest -Method POST -Uri 'v1.0/security/runHuntingQuery' `
                    -Body $body -ContentType 'application/json; charset=utf-8' -OutputType PSObject -ErrorAction Stop
            $n = Export-HuntResult -InputObject @($resp.results) -Name $f.BaseName
            if ($n -gt 0) { Write-HuntLog "$title -> $n row(s)" -Level FINDING }
            break
        } catch {
            $code = $_.Exception.Response.StatusCode.value__
            if ($code -eq 429 -and $attempt -lt $MaxRetries) {
                # CPU quota is measured in 15-minute cycles; a short wait usually isn't enough
                # for heavy queries, so back off progressively.
                $wait = 60 * $attempt
                Write-HuntLog "429 (quota) on '$title'; waiting $wait s (attempt $attempt/$MaxRetries)." -Level WARN
                Start-Sleep -Seconds $wait
                continue
            }
            $status = "ERROR $code : $($_.ErrorDetails.Message ?? $_.Exception.Message)" -replace '\s+', ' '
            Write-HuntLog "$title failed: $status" -Level ERROR
            break
        }
    }
    [pscustomobject]@{ Query = $f.BaseName; Title = $title; MITRE = $q.Meta.MITRE; Rows = $n; Status = $status }
}
Export-HuntResult -InputObject $summary -Name '_summary' | Out-Null
$summary | Sort-Object Rows -Descending | Format-Table Query, Rows, Status -AutoSize
