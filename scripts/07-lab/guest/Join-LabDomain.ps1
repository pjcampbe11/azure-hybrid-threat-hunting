<#
.SYNOPSIS
    (Runs INSIDE a member VM via Run Command as SYSTEM.) Points DNS at the DC and joins the domain.
#>
param(
    [Parameter(Mandatory)][string]$DomainName,
    [Parameter(Mandatory)][string]$DcIp,
    [Parameter(Mandatory)][string]$JoinUser,
    [Parameter(Mandatory)][string]$JoinPassword
)
$ErrorActionPreference = 'Stop'
# The VNet DNS change applies at next DHCP renew; set it on the adapter now so the join works immediately.
Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses $DcIp }
Clear-DnsClientCache
$cred = [pscredential]::new($JoinUser, (ConvertTo-SecureString $JoinPassword -AsPlainText -Force))
Add-Computer -DomainName $DomainName -Credential $cred -Force
shutdown.exe /r /t 30 /c "Lab: domain join"
Write-Output "$env:COMPUTERNAME joined $DomainName; rebooting in 30s."
