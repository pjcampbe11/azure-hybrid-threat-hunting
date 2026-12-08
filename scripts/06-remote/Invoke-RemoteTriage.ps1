#Requires -Version 7.2
<#
.SYNOPSIS
    Runs the host triage collector on many Windows machines at once over PowerShell remoting (WinRM).

.DESCRIPTION
    Remote PowerShell for hunting, done safely:

      * Ships collectors/Get-HostTriage.ps1 with Invoke-Command -FilePath. Nothing is copied to
        disk on the target, and the collector only reads.
      * Fans out in parallel (-ThrottleLimit) and saves one JSON per host in the case folder,
        plus a flattened processes/network/persistence CSV across all hosts for stacking.
      * Supports a JEA endpoint (-ConfigurationName) so hunters can run the collector without
        being local admins. See New-HuntJeaEndpoint.ps1.
      * Uses Kerberos by default. Don't enable CredSSP for this: it leaves a reusable
        credential on the target, which is exactly what an attacker on that box wants.

    Stacking: once you have many hosts, rare = interesting. The script counts how many hosts
    have each (process path), (service path), (task action) and (run key value), and writes
    the rarest ones to *_rare.csv.

    Prereqs on targets: WinRM enabled (Enable-PSRemoting, on by default on Windows Server),
    TCP 5985/5986 reachable from your admin host, and your account allowed by the session config.

.PARAMETER ComputerName
    Targets. Default: all hybrid servers listed in config (AD FS, Entra Connect, Exchange, DCs).

.PARAMETER ConfigurationName
    Session configuration (JEA endpoint) to connect to. Default: Microsoft.PowerShell.

.PARAMETER UseSSL
    Use HTTPS (5986).

.EXAMPLE
    ./Invoke-RemoteTriage.ps1 -ComputerName srv01, srv02 -Days 3
.EXAMPLE
    ./Invoke-RemoteTriage.ps1 -ConfigurationName HuntTriage -Credential (Get-Credential)
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [int]$Days = 3,
    [string]$ConfigurationName = 'Microsoft.PowerShell',
    [pscredential]$Credential,
    [switch]$UseSSL,
    [int]$ThrottleLimit = 16,
    [string]$CaseName = 'remote-triage',
    [string]$ConfigPath
)

Import-Module (Join-Path $PSScriptRoot '../../modules/HuntKit/HuntKit.psd1') -Force
$cfg = if ($ConfigPath) { Import-HuntConfig -Path $ConfigPath } else { Import-HuntConfig }
if (-not $ComputerName) {
    $ComputerName = @($cfg.AdfsServers) + @($cfg.EntraConnectServers) + @($cfg.ExchangeServers) + @($cfg.DomainControllers) |
                    Where-Object { $_ } | Select-Object -Unique
}
$collector = Join-Path $PSScriptRoot 'collectors/Get-HostTriage.ps1'
$caseRoot  = New-HuntCase -CaseName $CaseName
Write-HuntLog "Triage on $($ComputerName.Count) host(s) via WinRM, session config '$ConfigurationName'."

$icm = @{
    ComputerName      = $ComputerName
    FilePath          = $collector
    ArgumentList      = @($Days)
    ConfigurationName = $ConfigurationName
    ThrottleLimit     = $ThrottleLimit
    ErrorAction       = 'SilentlyContinue'
    ErrorVariable     = 'remoteErrors'
}
if ($Credential) { $icm.Credential = $Credential }
if ($UseSSL)     { $icm.UseSSL = $true }

# Each returned string carries PSComputerName so we know which host it came from.
$results = Invoke-Command @icm
foreach ($e in $remoteErrors) { Write-HuntLog "$($e.TargetObject): $($e.Exception.Message)" -Level ERROR }

$parsed = foreach ($r in $results) {
    $hostName = $r.PSComputerName
    $file = Join-Path $caseRoot "triage_$hostName.json"
    # Save the raw JSON exactly as received, then hash it.
    Set-Content -Path $file -Value "$r" -Encoding utf8
    [pscustomobject]@{ File = (Split-Path $file -Leaf); SHA256 = (Get-FileHash $file -Algorithm SHA256).Hash } |
        Export-Csv -Path (Join-Path $caseRoot 'manifest.csv') -Append -NoTypeInformation
    [pscustomobject]@{ Host = $hostName; Data = ("$r" | ConvertFrom-Json -Depth 8) }
}
Write-HuntLog "Collected from $(@($parsed).Count) host(s)."

# --- Flatten for cross-host analysis --------------------------------------------------------
$procs = foreach ($p in $parsed) { foreach ($x in @($p.Data.processes)) { [pscustomobject]@{ Host = $p.Host; Name = $x.name; Path = $x.path; Cmd = $x.cmd; Owner = $x.owner; Parent = $x.ppid } } }
$nets  = foreach ($p in $parsed) { foreach ($x in @($p.Data.network))   { [pscustomobject]@{ Host = $p.Host; State = $x.state; Local = $x.local; Remote = $x.remote; Process = $x.process } } }
$pers  = foreach ($p in $parsed) {
    foreach ($x in @($p.Data.services)) { [pscustomobject]@{ Host = $p.Host; Type = 'service';  Item = $x.name; Value = $x.path } }
    foreach ($x in @($p.Data.tasks))    { [pscustomobject]@{ Host = $p.Host; Type = 'task';     Item = $x.path; Value = ($x.actions -join ' | ') } }
    foreach ($x in @($p.Data.runkeys))  { [pscustomobject]@{ Host = $p.Host; Type = 'runkey';   Item = "$($x.key)\$($x.name)"; Value = $x.value } }
}
Export-HuntResult -InputObject $procs -Name 'all_processes'   | Out-Null
Export-HuntResult -InputObject $nets  -Name 'all_network'     | Out-Null
Export-HuntResult -InputObject $pers  -Name 'all_persistence' | Out-Null

# --- Stacking: least common across hosts ----------------------------------------------------
$hostCount = @($parsed).Count
if ($hostCount -ge 3) {
    $rareProc = $procs | Where-Object Path | Group-Object Path | Where-Object { @($_.Group.Host | Select-Object -Unique).Count -le [math]::Max(1, [math]::Floor($hostCount * 0.1)) } |
                Select-Object @{ n = 'Hosts'; e = { (@($_.Group.Host | Select-Object -Unique)) -join ',' } }, @{ n = 'Path'; e = { $_.Name } }
    $rarePers = $pers | Group-Object Value | Where-Object { @($_.Group.Host | Select-Object -Unique).Count -eq 1 } |
                Select-Object @{ n = 'Host'; e = { $_.Group[0].Host } }, @{ n = 'Type'; e = { $_.Group[0].Type } }, @{ n = 'Item'; e = { $_.Group[0].Item } }, @{ n = 'Value'; e = { $_.Name } }
    Export-HuntResult -InputObject $rareProc -Name 'processes_rare' | Out-Null
    Export-HuntResult -InputObject $rarePers -Name 'persistence_rare' | Out-Null
}
Write-HuntLog 'Triage complete.'
