<#
.SYNOPSIS
    (Runs INSIDE each lab VM.) Turns on the Windows logging that the hunting queries rely on.

.DESCRIPTION
    Default Windows auditing misses most of what hunters need. This sets:
      * Advanced audit policy subcategories (success/failure as noted)
          Process Creation (S)            -> 4688, with command line (registry setting below)
          Logon / Logoff / Special Logon  -> 4624/4625/4634/4672
          Credential Validation, Kerberos Authentication Service / Service Ticket Operations
                                          -> 4776, 4768, 4769 (Kerberoasting shows as RC4 4769s)
          Security Group Management, User Account Management -> 4728/4732/4756, 4720/4738
          Directory Service Changes (DC)  -> 5136
          Other Object Access Events      -> 4698/4702 scheduled tasks
          Security System Extension       -> 4697 service installed
          Audit Policy Change             -> 4719
          Application Generated           -> AD FS 1200/1202/1203 (on adfs01)
      * "Include command line in process creation events" (ProcessCreationIncludeCmdLine_Enabled)
      * PowerShell Script Block Logging (4104) and Module Logging (4103)
      * Force advanced audit policy to override legacy category policy (SCENoApplyLegacyAuditPolicy)
      * Security log size 1 GB so events survive until AMA ships them

    In production, set the same through Group Policy (Advanced Audit Policy Configuration) so it
    can't drift. Sysmon adds richer process/network/registry events; deploy it separately if you
    want it (it isn't downloaded here).
#>
$ErrorActionPreference = 'Continue'
$sub = @{
    'Process Creation'                    = '/success:enable'
    'Logon'                               = '/success:enable /failure:enable'
    'Logoff'                              = '/success:enable'
    'Special Logon'                       = '/success:enable'
    'Credential Validation'               = '/success:enable /failure:enable'
    'Kerberos Authentication Service'     = '/success:enable /failure:enable'
    'Kerberos Service Ticket Operations'  = '/success:enable /failure:enable'
    'Security Group Management'           = '/success:enable'
    'User Account Management'             = '/success:enable /failure:enable'
    'Computer Account Management'         = '/success:enable'
    'Directory Service Changes'           = '/success:enable'
    'Directory Service Access'            = '/success:enable /failure:enable'
    'Other Object Access Events'          = '/success:enable /failure:enable'
    'Security System Extension'           = '/success:enable'
    'Audit Policy Change'                 = '/success:enable'
    'Authentication Policy Change'        = '/success:enable'
    'Sensitive Privilege Use'             = '/success:enable /failure:enable'
    'Application Generated'               = '/success:enable /failure:enable'
}
foreach ($k in $sub.Keys) {
    # auditpol takes /success:enable and /failure:enable as separate arguments.
    $argList = @('/set', "/subcategory:$k") + ($sub[$k] -split ' ')
    & auditpol.exe @argList | Out-Null
}

$lsa = 'HKLM:\System\CurrentControlSet\Control\Lsa'
Set-ItemProperty -Path $lsa -Name 'SCENoApplyLegacyAuditPolicy' -Value 1 -Type DWord

$audit = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item -Path $audit -Force | Out-Null
Set-ItemProperty -Path $audit -Name 'ProcessCreationIncludeCmdLine_Enabled' -Value 1 -Type DWord

$ps = 'HKLM:\Software\Policies\Microsoft\Windows\PowerShell'
New-Item -Path "$ps\ScriptBlockLogging" -Force | Out-Null
Set-ItemProperty -Path "$ps\ScriptBlockLogging" -Name 'EnableScriptBlockLogging' -Value 1 -Type DWord
New-Item -Path "$ps\ModuleLogging\ModuleNames" -Force | Out-Null
Set-ItemProperty -Path "$ps\ModuleLogging" -Name 'EnableModuleLogging' -Value 1 -Type DWord
Set-ItemProperty -Path "$ps\ModuleLogging\ModuleNames" -Name '*' -Value '*' -Type String

& wevtutil.exe sl Security /ms:1073741824
Write-Output "Audit policy applied on $env:COMPUTERNAME"
& auditpol.exe /get /category:* | Select-String 'Process Creation|Kerberos Service Ticket|Application Generated'
