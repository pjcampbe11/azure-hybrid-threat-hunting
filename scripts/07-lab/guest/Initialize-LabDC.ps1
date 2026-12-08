<#
.SYNOPSIS
    (Runs INSIDE dc01 via Run Command as SYSTEM.) Installs AD DS and creates a new forest.

.DESCRIPTION
    -NoRebootOnCompletion + a delayed restart lets Run Command report success before the reboot,
    instead of the VM agent losing the result mid-reboot.
    The DNS server role is installed with the forest; its default forwarder behaviour (root hints)
    is replaced with a forwarder to Azure DNS (168.63.129.16) after reboot by a one-time task.
#>
param(
    [Parameter(Mandatory)][string]$DomainName,
    [Parameter(Mandatory)][string]$SafeModePassword
)
$ErrorActionPreference = 'Stop'
Install-WindowsFeature AD-Domain-Services, DNS -IncludeManagementTools | Out-Null
$dsrm = ConvertTo-SecureString $SafeModePassword -AsPlainText -Force
$netbios = $DomainName.Split('.')[0].ToUpper()
Install-ADDSForest -DomainName $DomainName -DomainNetbiosName $netbios -SafeModeAdministratorPassword $dsrm `
    -InstallDns -ForestMode WinThreshold -DomainMode WinThreshold -NoRebootOnCompletion -Force | Out-Null

# One-shot startup task: set the DNS forwarder to Azure DNS, then delete itself.
$cmd = "Add-DnsServerForwarder -IPAddress 168.63.129.16 -PassThru; Unregister-ScheduledTask -TaskName 'LabDnsForwarder' -Confirm:`$false"
$action  = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -ExecutionPolicy Bypass -Command `"$cmd`""
$trigger = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName 'LabDnsForwarder' -Action $action -Trigger $trigger -User 'SYSTEM' -RunLevel Highest -Force | Out-Null

shutdown.exe /r /t 60 /c "Lab: completing AD DS promotion"
Write-Output "AD DS forest $DomainName installed; rebooting in 60s."
