#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Registers a Just Enough Administration (JEA) endpoint named "HuntTriage" on THIS server.

.DESCRIPTION
    Problem JEA solves: hunters need to run read-only collection on Tier 0 servers (DCs, AD FS,
    Entra Connect), but giving them local admin on Tier 0 makes every hunter account a Tier 0
    target. A JEA endpoint lets members of one AD group connect over WinRM and run only the
    commands listed in a role capability, as a temporary virtual account, with every command
    transcribed.

    What gets created:
      C:\Program Files\WindowsPowerShell\Modules\HuntJEA\RoleCapabilities\HuntReader.psrc
        - makes one function visible (Get-HuntHostTriage = the collector) plus three read-only cmdlets
      C:\ProgramData\HuntJEA\HuntTriage.pssc
        - SessionType RestrictedRemoteServer (no language, no providers by default)
        - RunAsVirtualAccount (local admin-equivalent token, only inside this session,
          so the collector can read the Security log and all processes)
        - TranscriptDirectory C:\ProgramData\HuntJEA\Transcripts (every command logged)
        - RoleDefinitions: <HunterGroup> -> HuntReader

    IMPORTANT trade-off: Invoke-Command -FilePath sends a script, which needs the language mode
    the script uses. RestrictedRemoteServer runs in NoLanguage mode, so the full collector can't run
    as a script through JEA. Two options:
      a) (default here) expose a single function "Get-HuntHostTriage" inside the role capability
         that contains the collector. Hunters call:  Invoke-Command -ConfigurationName HuntTriage
         -ScriptBlock { Get-HuntHostTriage -Days 3 }
      b) use a normal session config for the collector and keep JEA for interactive checks.
    This script implements (a) by embedding the collector's text as a function body.

    Test after registering:
      Invoke-Command -ComputerName <this server> -ConfigurationName HuntTriage -ScriptBlock { Get-Command }
      Invoke-Command -ComputerName <this server> -ConfigurationName HuntTriage -ScriptBlock { Get-HuntHostTriage -Days 1 }

.PARAMETER HunterGroup
    Domain group allowed to connect, e.g. CORP\SG-SecOps-Hunters.

.EXAMPLE
    .\New-HuntJeaEndpoint.ps1 -HunterGroup 'CORP\SG-SecOps-Hunters'
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory)][string]$HunterGroup,
    [string]$EndpointName = 'HuntTriage',
    [string]$CollectorPath = (Join-Path $PSScriptRoot 'collectors\Get-HostTriage.ps1')
)

$moduleRoot = 'C:\Program Files\WindowsPowerShell\Modules\HuntJEA'
$rcDir      = Join-Path $moduleRoot 'RoleCapabilities'
$dataDir    = 'C:\ProgramData\HuntJEA'
$psrc       = Join-Path $rcDir 'HuntReader.psrc'
$pssc       = Join-Path $dataDir "$EndpointName.pssc"

if (-not (Test-Path $CollectorPath)) { throw "Collector not found at $CollectorPath" }
if (-not $PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Register JEA endpoint '$EndpointName' for $HunterGroup")) { return }

New-Item -ItemType Directory -Path $rcDir, (Join-Path $dataDir 'Transcripts') -Force | Out-Null
# A role capability file must sit in a module's RoleCapabilities folder; an empty .psm1 + manifest
# make the folder a valid module.
if (-not (Test-Path (Join-Path $moduleRoot 'HuntJEA.psd1'))) {
    New-Item -ItemType File -Path (Join-Path $moduleRoot 'HuntJEA.psm1') -Force | Out-Null
    New-ModuleManifest -Path (Join-Path $moduleRoot 'HuntJEA.psd1') -RootModule 'HuntJEA.psm1'
}

# Embed the collector as a function. Its #Requires line is stripped (not valid inside a function body).
$collectorBody = (Get-Content $CollectorPath -Raw) -replace '(?m)^#Requires.*$', ''
# Per Microsoft's JEA docs, the body of a function defined in FunctionDefinitions runs in the
# system's default language mode and can call commands that aren't visible to the user. So the
# user only needs to SEE the function, plus a few read-only cmdlets for quick interactive checks.
# Keep this list short and never add wildcards, Start-Process, Invoke-Expression or *-Item writes.
New-PSRoleCapabilityFile -Path $psrc `
    -Description 'Read-only threat hunting triage' `
    -VisibleCmdlets 'Microsoft.PowerShell.Management\Get-Process', 'Microsoft.PowerShell.Management\Get-Service',
                    'NetTCPIP\Get-NetTCPConnection' `
    -VisibleFunctions 'Get-HuntHostTriage' `
    -FunctionDefinitions @{ Name = 'Get-HuntHostTriage'; ScriptBlock = [scriptblock]::Create($collectorBody) }

New-PSSessionConfigurationFile -Path $pssc `
    -SessionType RestrictedRemoteServer `
    -RunAsVirtualAccount `
    -TranscriptDirectory (Join-Path $dataDir 'Transcripts') `
    -RoleDefinitions @{ $HunterGroup = @{ RoleCapabilities = 'HuntReader' } } `
    -LanguageMode NoLanguage

# Test-PSSessionConfigurationFile catches syntax problems before registration.
if (-not (Test-PSSessionConfigurationFile -Path $pssc)) { throw "Invalid session configuration file $pssc" }
Register-PSSessionConfiguration -Name $EndpointName -Path $pssc -Force | Out-Null
Write-Host "Registered JEA endpoint '$EndpointName'. Transcripts: $dataDir\Transcripts" -ForegroundColor Green
Write-Host "Note: WinRM restarts after registration; existing remote sessions on this server drop." -ForegroundColor Yellow
