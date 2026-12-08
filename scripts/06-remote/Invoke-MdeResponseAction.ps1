#Requires -Version 7.2
<#
.SYNOPSIS
    Defender for Endpoint response actions by API: collect an investigation package, or run a library
    script with live response, then download the result.

.DESCRIPTION
    For devices onboarded to Defender for Endpoint (Plan 2), the sensor gives you a remote
    channel that needs no WinRM, no VPN and no inbound port: actions are queued in the cloud
    and the sensor picks them up.

    Actions supported here:
      CollectPackage  POST /api/machines/{id}/collectInvestigationPackage
                      then GET /api/machineactions/{actionId}/getPackageUri to download the zip
                      (autoruns, processes, network, prefetch, scheduled tasks, event logs ...)
                      Permission: Machine.CollectForensics
      RunScript       POST /api/machines/{id}/runliveresponse with a RunScript command for a script
                      already uploaded to the live response library (e.g. Get-HostTriage.ps1),
                      then GET .../GetLiveResponseResultDownloadLink(index=0)
                      Permission: Machine.LiveResponse. Library scripts must be uploaded in the
                      portal (Settings > Endpoints > Live response library) or via the library API.

    Every action is recorded in the Defender Action center and in the unified audit log
    (CollectInvestigationPackage, RunLiveResponseApi), so it's attributable.

    Token: Get-AzAccessToken for resource https://api.securitycenter.microsoft.com. Your user needs
    a Defender role that allows the action (Alerts investigation / Live response) and access to
    the device's device group.

    This script makes a change on the device (runs a collection), so it asks for confirmation.

.EXAMPLE
    ./Invoke-MdeResponseAction.ps1 -DeviceName ws-042 -Action CollectPackage -Comment 'INC-1234 scoping'
.EXAMPLE
    ./Invoke-MdeResponseAction.ps1 -DeviceName ws-042 -Action RunScript -ScriptName Get-HostTriage.ps1 -ScriptArgs '-Days 3' -Comment 'INC-1234'
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][string]$DeviceName,
    [Parameter(Mandatory)][ValidateSet('CollectPackage', 'RunScript')][string]$Action,
    [Parameter(Mandatory)][string]$Comment,
    [string]$ScriptName,
    [string]$ScriptArgs = '',
    [int]$TimeoutMinutes = 30,
    [string]$ConfigPath
)

Import-Module (Join-Path $PSScriptRoot '../../modules/HuntKit/HuntKit.psd1') -Force
$cfg = if ($ConfigPath) { Import-HuntConfig -Path $ConfigPath } else { Import-HuntConfig }
if ($Action -eq 'RunScript' -and -not $ScriptName) { throw '-ScriptName is required for RunScript.' }
$caseRoot = New-HuntCase -CaseName "mde-$Action-$DeviceName"

$api   = 'https://api.security.microsoft.com/api'
$token = ConvertFrom-HuntSecureToken (Get-AzAccessToken -ResourceUrl 'https://api.securitycenter.microsoft.com' -TenantId $cfg.TenantId)
$hdr   = @{ Authorization = "Bearer $token"; 'Content-Type' = 'application/json' }

# Resolve device name -> machine id. computerDnsName may be the FQDN, so match on startswith.
$m = (Invoke-RestMethod -Uri "$api/machines?`$filter=startswith(computerDnsName,'$DeviceName')" -Headers $hdr).value | Select-Object -First 1
if (-not $m) { throw "Device '$DeviceName' not found in Defender for Endpoint." }
Write-HuntLog "Device $($m.computerDnsName) id=$($m.id) health=$($m.healthStatus) lastSeen=$($m.lastSeen)"

if (-not $PSCmdlet.ShouldProcess($m.computerDnsName, "MDE $Action")) { return }

if ($Action -eq 'CollectPackage') {
    $act = Invoke-RestMethod -Method POST -Uri "$api/machines/$($m.id)/collectInvestigationPackage" -Headers $hdr -Body (@{ Comment = $Comment } | ConvertTo-Json)
} else {
    $body = @{
        Comment  = $Comment
        Commands = @(@{ type = 'RunScript'; params = @(@{ key = 'ScriptName'; value = $ScriptName }, @{ key = 'Args'; value = $ScriptArgs }) })
    } | ConvertTo-Json -Depth 5
    $act = Invoke-RestMethod -Method POST -Uri "$api/machines/$($m.id)/runliveresponse" -Headers $hdr -Body $body
}
Write-HuntLog "Machine action $($act.id) queued ($($act.type))."

# Poll the machine action until it finishes.
$deadline = (Get-Date).AddMinutes($TimeoutMinutes)
do {
    Start-Sleep -Seconds 20
    $st = Invoke-RestMethod -Uri "$api/machineactions/$($act.id)" -Headers $hdr
    Write-HuntLog "status: $($st.status)"
} while ($st.status -in 'Pending', 'InProgress' -and (Get-Date) -lt $deadline)
if ($st.status -ne 'Succeeded') { throw "Action ended with status '$($st.status)'. Check the Action center." }

# Download the result. Links are short-lived; use immediately.
if ($Action -eq 'CollectPackage') {
    $link = (Invoke-RestMethod -Uri "$api/machineactions/$($act.id)/getPackageUri" -Headers $hdr).value
    $file = Join-Path $caseRoot "$DeviceName-investigation-package.zip"
} else {
    $link = (Invoke-RestMethod -Uri "$api/machineactions/$($act.id)/GetLiveResponseResultDownloadLink(index=0)" -Headers $hdr).value
    $file = Join-Path $caseRoot "$DeviceName-$ScriptName-result.json"
}
Invoke-WebRequest -Uri $link -OutFile $file
[pscustomobject]@{ File = (Split-Path $file -Leaf); SHA256 = (Get-FileHash $file -Algorithm SHA256).Hash } |
    Export-Csv -Path (Join-Path $caseRoot 'manifest.csv') -Append -NoTypeInformation
Write-HuntLog "Saved $file"
