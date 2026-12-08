#Requires -Version 7.2
<#
.SYNOPSIS
    Creates hunter / responder / engineer security groups and gives each one least-privilege access.

.DESCRIPTION
    Access in a Microsoft security estate comes from THREE separate permission systems. A hunter
    usually needs something from all three, and missing any one shows up as "no results" rather
    than a clear error. This script builds the Azure RBAC and Entra role pieces; the Defender XDR
    unified RBAC piece is done in the Defender portal (steps printed at the end).

      System                     Where it applies                          Granted to the groups below
      -------------------------  ----------------------------------------  ----------------------------
      Azure RBAC                 Sentinel workspace, Log Analytics,        Microsoft Sentinel Reader /
                                 Azure resources, activity log             Responder / Contributor,
                                                                           Log Analytics Reader, Reader
      Microsoft Entra roles      Entra logs via Graph, Defender portal     Security Reader / Security
                                 (if unified RBAC isn't on), Purview audit Operator (role-assignable group)
      Defender XDR unified RBAC  Advanced hunting, device actions, live    Custom role (portal only)
                                 response, Sentinel data in Defender portal

    Groups created (names can be changed with -Prefix):
      <Prefix>-Hunters     read everything, change nothing
      <Prefix>-Responders  Hunters + manage incidents
      <Prefix>-Engineers   Responders + edit analytics rules, hunting queries, workbooks

    Role assignments are made at the RESOURCE GROUP that holds the Sentinel workspace. Microsoft
    recommends this scope so that playbooks and workbooks in the same RG are covered too.

    Everything supports -WhatIf. Run with -WhatIf first and read the plan.

    For production, prefer PIM: make these assignments *eligible* instead of active so people
    activate with MFA and a reason. This script makes active assignments because PIM for groups
    needs Entra ID P2 / Governance licensing that not every lab has; the -Eligible note at the
    end shows where to switch.

.PARAMETER Prefix
    Name prefix for the groups. Default: SG-SecOps.

.EXAMPLE
    ./New-HuntRbacModel.ps1 -WhatIf
.EXAMPLE
    ./New-HuntRbacModel.ps1 -Prefix SG-Hunt -Confirm:$false
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param(
    [string]$Prefix = 'SG-SecOps',
    [string]$ConfigPath
)

Import-Module (Join-Path $PSScriptRoot '../../modules/HuntKit/HuntKit.psd1') -Force
$cfg = if ($ConfigPath) { Import-HuntConfig -Path $ConfigPath } else { Import-HuntConfig }
Assert-HuntModule -Name 'Az.Resources', 'Microsoft.Graph.Groups', 'Microsoft.Graph.Identity.DirectoryManagement'

# Creating groups and role assignments needs write scopes. Ask for them only in this script.
Connect-MgGraph -TenantId $cfg.TenantId -Scopes 'Group.ReadWrite.All', 'RoleManagement.ReadWrite.Directory' -NoWelcome

$rgScope = "/subscriptions/$($cfg.SubscriptionId)/resourceGroups/$($cfg.WorkspaceResourceGroup)"

# Role plan: group suffix -> Azure roles at the Sentinel RG, and Entra directory role.
$plan = [ordered]@{
    'Hunters'    = @{ Azure = @('Microsoft Sentinel Reader', 'Log Analytics Reader');           Entra = 'Security Reader' }
    'Responders' = @{ Azure = @('Microsoft Sentinel Responder', 'Log Analytics Reader');        Entra = 'Security Operator' }
    'Engineers'  = @{ Azure = @('Microsoft Sentinel Contributor', 'Log Analytics Reader',
                               'Workbook Contributor');                                       Entra = 'Security Operator' }
}

foreach ($suffix in $plan.Keys) {
    $name = "$Prefix-$suffix"

    # --- 1. Group. IsAssignableToRole must be set at creation; it can't be added later. ------
    $group = Get-MgGroup -Filter "displayName eq '$name'" -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $group -and $PSCmdlet.ShouldProcess($name, 'Create role-assignable security group')) {
        $group = New-MgGroup -DisplayName $name -MailEnabled:$false -MailNickname ($name -replace '[^A-Za-z0-9]', '') `
                             -SecurityEnabled -IsAssignableToRole -Description "Threat hunting access tier: $suffix"
        Write-Host "[group]  created $name ($($group.Id))" -ForegroundColor Green
    } elseif ($group) {
        Write-Host "[group]  exists  $name" -ForegroundColor Gray
    }
    if (-not $group) { continue }   # -WhatIf path: nothing more to assign

    # --- 2. Azure RBAC at the Sentinel resource group ---------------------------------------
    foreach ($role in $plan[$suffix].Azure) {
        $exists = Get-AzRoleAssignment -ObjectId $group.Id -Scope $rgScope -RoleDefinitionName $role -ErrorAction SilentlyContinue
        if ($exists) { Write-Host "[azure]  $name already has '$role'" -ForegroundColor Gray; continue }
        if ($PSCmdlet.ShouldProcess("$name @ $rgScope", "Assign Azure role '$role'")) {
            New-AzRoleAssignment -ObjectId $group.Id -Scope $rgScope -RoleDefinitionName $role -ObjectType Group | Out-Null
            Write-Host "[azure]  $name += $role" -ForegroundColor Green
        }
    }

    # --- 3. Entra directory role (tenant-wide) ----------------------------------------------
    $roleName = $plan[$suffix].Entra
    $roleDef  = Get-MgRoleManagementDirectoryRoleDefinition -Filter "displayName eq '$roleName'"
    $already  = Get-MgRoleManagementDirectoryRoleAssignment -Filter "principalId eq '$($group.Id)' and roleDefinitionId eq '$($roleDef.Id)'"
    if ($already) { Write-Host "[entra]  $name already has '$roleName'" -ForegroundColor Gray; continue }
    if ($PSCmdlet.ShouldProcess($name, "Assign Entra role '$roleName' (directory scope '/')")) {
        # To make this PIM-eligible instead of active, use
        # New-MgRoleManagementDirectoryRoleEligibilityScheduleRequest with Action 'adminAssign'.
        New-MgRoleManagementDirectoryRoleAssignment -PrincipalId $group.Id -RoleDefinitionId $roleDef.Id -DirectoryScopeId '/' | Out-Null
        Write-Host "[entra]  $name += $roleName" -ForegroundColor Green
    }
}

Write-Host @"

Manual step - Defender XDR unified RBAC (not scriptable with supported, GA cmdlets):
  1. security.microsoft.com > System > Permissions > Microsoft Defender XDR > Roles > Create custom role
  2. Hunters    : Security operations > Security data basics (read)
                  (this one permission covers advanced hunting and read access to Sentinel data
                   in the Defender portal)
  3. Responders : + Alerts (manage), Response (manage), Live response (basic)
  4. Engineers  : + Detection tuning (manage); Live response (advanced) only if they need to run scripts
  5. Assign each role to the matching $Prefix-* group and pick the data sources it covers.
  Until unified RBAC is activated for a workload, the Entra roles above still apply to it.
"@ -ForegroundColor Cyan
