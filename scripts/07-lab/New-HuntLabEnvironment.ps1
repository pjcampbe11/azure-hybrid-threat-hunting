#Requires -Version 7.2
<#
.SYNOPSIS
    Builds a small hybrid threat-hunting lab in Azure: AD domain, AD FS, member server, Windows 11
    client, Sentinel workspace, Azure Monitor Agent with a security-event DCR, Bastion, no public IPs.

.DESCRIPTION
    Built in stages so you can stop, check and resume (-Stage):

      Network   resource group, VNet + subnets, NSGs, Bastion
      Logging   Log Analytics workspace, Microsoft Sentinel onboarding, data collection rule
                (Windows Security events "All events" + System + AD FS Admin + PowerShell Operational)
      Vms       Key Vault (RBAC mode) with a generated admin password, then the VMs
      Domain    promote dc01, point the VNet DNS at it, join the members, apply audit policy
      Adfs      install a lab AD FS farm on adfs01 (self-signed cert, gMSA) with Verbose auditing
      All       everything above in order (default)

    VM baseline - what "best practice" means here and why:
      * No public IPs. Admin access only through Azure Bastion (or JIT if you add Defender for
        Servers Plan 2). Microsoft warns never to allow 3389/22 from 0.0.0.0/0.
      * Trusted launch: Secure Boot + vTPM on Gen2 images, protecting against bootkits/rootkits.
      * System-assigned managed identity: needed by the Azure Monitor Agent; no secrets on disk.
      * Azure Monitor Agent (AMA) + data collection rule. The legacy Log Analytics agent (MMA) is
        retired; Sentinel's "Windows Security Events via AMA" connector writes to SecurityEvent.
      * Managed boot diagnostics (serial console works without a storage account).
      * Auto-shutdown at the configured time to cap cost.
      * Every resource tagged Owner / Purpose / ExpiresOn so it can be found and cleaned up.
      * Admin password generated here, stored only in Key Vault, never printed.

    Inside the VMs (guest/*.ps1, run through managed Run Command):
      * Advanced audit policy for process creation with command line, logon, Kerberos,
        directory service changes, scheduled tasks, services; PowerShell script block and module
        logging. Without these the hunts in kql/sentinel/endpoint have nothing to read.

    Cost guide (pay-as-you-go, approximate, check the pricing calculator): 4 x D2s_v5 VMs running
    8 h/day plus Bastion Basic and light log ingestion is typically tens of US dollars per week.
    Bastion bills hourly whether or not you connect; use -NoBastion and Remove-HuntLabEnvironment.ps1
    when you're done.

    Use a separate lab subscription if you can. Nothing here touches existing resources; the
    script refuses to run if the target resource group exists without the lab Purpose tag.

.EXAMPLE
    ./New-HuntLabEnvironment.ps1 -Stage Network -WhatIf
.EXAMPLE
    ./New-HuntLabEnvironment.ps1                       # full build
.EXAMPLE
    ./New-HuntLabEnvironment.ps1 -Stage Domain         # resume after the VMs exist
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [ValidateSet('All', 'Network', 'Logging', 'Vms', 'Domain', 'Adfs')][string]$Stage = 'All',
    [string]$DomainName = 'huntlab.local',
    [switch]$NoBastion,
    [int]$ExpiresInDays = 14,
    [string]$ConfigPath
)

Import-Module (Join-Path $PSScriptRoot '../../modules/HuntKit/HuntKit.psd1') -Force
$cfg = if ($ConfigPath) { Import-HuntConfig -Path $ConfigPath } else { Import-HuntConfig }
Assert-HuntModule -Name 'Az.Resources', 'Az.Network', 'Az.Compute', 'Az.KeyVault', 'Az.OperationalInsights'
Set-AzContext -Subscription $cfg.SubscriptionId | Out-Null
$lab = $cfg.Lab
$rg  = $lab.ResourceGroup
$loc = $lab.Location
$sub = $cfg.SubscriptionId
$guest = Join-Path $PSScriptRoot 'guest'

# Names derive from the RG so two labs can live side by side.
$n = @{
    VNet      = "vnet-$rg"; NsgServers = "nsg-$rg-servers"; NsgClients = "nsg-$rg-clients"
    Bastion   = "bas-$rg";  BastionPip = "pip-bas-$rg"
    Workspace = "law-$rg";  Dcr = "dcr-$rg-windows-security"
}
# Key Vault names are global, 3-24 chars, letters/digits/hyphens. Base on the RG + 4 random digits.
$kvBase = 'kv-' + ($rg -replace '[^A-Za-z0-9-]', '')
$n.KeyVault = $kvBase.Substring(0, [Math]::Min(19, $kvBase.Length)) + '-' + (Get-Random -Minimum 1000 -Maximum 9999)
$tags = @{ Owner = $lab.Owner; Purpose = 'threat-hunting-lab'; ExpiresOn = (Get-Date).AddDays($ExpiresInDays).ToString('yyyy-MM-dd') }

# Lab VMs. dc01 gets a fixed IP because everything else uses it for DNS.
$vms = @(
    @{ Name = 'dc01';   Subnet = 'snet-servers'; Ip = '10.50.1.4'; Pub = 'MicrosoftWindowsServer';  Offer = 'WindowsServer'; Sku = '2022-datacenter-azure-edition' },
    @{ Name = 'adfs01'; Subnet = 'snet-servers'; Ip = '10.50.1.5'; Pub = 'MicrosoftWindowsServer';  Offer = 'WindowsServer'; Sku = '2022-datacenter-azure-edition' },
    @{ Name = 'srv01';  Subnet = 'snet-servers'; Ip = '10.50.1.6'; Pub = 'MicrosoftWindowsServer';  Offer = 'WindowsServer'; Sku = '2022-datacenter-azure-edition' },
    @{ Name = 'ws01';   Subnet = 'snet-clients'; Ip = '10.50.2.4'; Pub = 'MicrosoftWindowsDesktop'; Offer = 'windows-11';    Sku = 'win11-24h2-ent' }
)

function Invoke-Guest([string]$Vm, [string]$Script, [hashtable]$Params = @{}, [hashtable]$Protected = @{}) {
    # Managed Run Command: parameters go in clear, ProtectedParameter values are encrypted in
    # transit and not returned by Get-AzVMRunCommand. Passwords always go in -ProtectedParameter.
    $p  = @($Params.GetEnumerator()    | ForEach-Object { @{ Name = $_.Key; Value = "$($_.Value)" } })
    $pp = @($Protected.GetEnumerator() | ForEach-Object { @{ Name = $_.Key; Value = "$($_.Value)" } })
    $name = 'lab-' + [IO.Path]::GetFileNameWithoutExtension($Script).ToLower()
    Write-HuntLog "Run Command $name on $Vm"
    $rc = @{ ResourceGroupName = $rg; VMName = $Vm; Location = $loc; RunCommandName = $name; ScriptLocalPath = (Join-Path $guest $Script); TimeoutInSecond = 3600 }
    if ($p.Count)  { $rc.Parameter = $p }
    if ($pp.Count) { $rc.ProtectedParameter = $pp }
    Set-AzVMRunCommand @rc | Out-Null
    $r = Get-AzVMRunCommand -ResourceGroupName $rg -VMName $Vm -RunCommandName $name -Expand InstanceView
    Write-HuntLog "$Vm $name -> $($r.InstanceView.ExecutionState) exit $($r.InstanceView.ExitCode)"
    if ($r.InstanceView.ExecutionState -ne 'Succeeded') { Write-HuntLog "stderr: $($r.InstanceView.Error)" -Level ERROR }
    Remove-AzVMRunCommand -ResourceGroupName $rg -VMName $Vm -RunCommandName $name | Out-Null
}

function Get-LabSecret {
    # Read the admin password back from Key Vault as a SecureString (never as plain text on screen).
    $kv = Get-AzKeyVault -ResourceGroupName $rg | Select-Object -First 1
    if (-not $kv) { throw 'No Key Vault in the lab RG; run -Stage Vms first.' }
    (Get-AzKeyVaultSecret -VaultName $kv.VaultName -Name 'lab-admin-password').SecretValue
}

$null = New-HuntCase -CaseName 'lab-build'

# ============================================================================================
if ($Stage -in 'All', 'Network') {
    $existing = Get-AzResourceGroup -Name $rg -ErrorAction SilentlyContinue
    if ($existing -and $existing.Tags.Purpose -ne 'threat-hunting-lab') { throw "RG '$rg' exists and isn't tagged Purpose=threat-hunting-lab. Refusing to build into it." }
    if ($PSCmdlet.ShouldProcess($rg, 'Create network (VNet, NSGs, Bastion)')) {
        New-AzResourceGroup -Name $rg -Location $loc -Tag $tags -Force | Out-Null

        # NSGs: Azure's default rules already deny inbound from the internet; the explicit deny makes
        # intent visible and survives someone adding a broad allow at a higher number by mistake.
        $denyInet = New-AzNetworkSecurityRuleConfig -Name 'deny-internet-inbound' -Priority 4000 -Direction Inbound -Access Deny `
                    -Protocol * -SourceAddressPrefix Internet -SourcePortRange * -DestinationAddressPrefix * -DestinationPortRange *
        $allowBas = New-AzNetworkSecurityRuleConfig -Name 'allow-bastion-rdp' -Priority 200 -Direction Inbound -Access Allow `
                    -Protocol Tcp -SourceAddressPrefix '10.50.250.0/26' -SourcePortRange * -DestinationAddressPrefix * -DestinationPortRange 3389
        $nsgS = New-AzNetworkSecurityGroup -Name $n.NsgServers -ResourceGroupName $rg -Location $loc -SecurityRules $allowBas, $denyInet -Tag $tags -Force
        $nsgC = New-AzNetworkSecurityGroup -Name $n.NsgClients -ResourceGroupName $rg -Location $loc -SecurityRules $allowBas, $denyInet -Tag $tags -Force

        $subnets = @(
            New-AzVirtualNetworkSubnetConfig -Name 'snet-servers' -AddressPrefix '10.50.1.0/24' -NetworkSecurityGroup $nsgS
            New-AzVirtualNetworkSubnetConfig -Name 'snet-clients' -AddressPrefix '10.50.2.0/24' -NetworkSecurityGroup $nsgC
            New-AzVirtualNetworkSubnetConfig -Name 'AzureBastionSubnet' -AddressPrefix '10.50.250.0/26'   # name is mandatory, /26 minimum
        )
        $vnet = New-AzVirtualNetwork -Name $n.VNet -ResourceGroupName $rg -Location $loc -AddressPrefix $lab.AddressSpace -Subnet $subnets -Tag $tags -Force
        Write-HuntLog "VNet $($n.VNet) ready."

        if (-not $NoBastion) {
            $pip = New-AzPublicIpAddress -Name $n.BastionPip -ResourceGroupName $rg -Location $loc -Sku Standard -AllocationMethod Static -Tag $tags -Force
            New-AzBastion -Name $n.Bastion -ResourceGroupName $rg -PublicIpAddressRgName $rg -PublicIpAddressName $pip.Name `
                          -VirtualNetworkRgName $rg -VirtualNetworkName $vnet.Name -Sku Basic | Out-Null
            Write-HuntLog "Bastion $($n.Bastion) ready (billed hourly)."
        }
    }
}

# ============================================================================================
if ($Stage -in 'All', 'Logging' -and $PSCmdlet.ShouldProcess($rg, 'Create Log Analytics, Sentinel, DCR')) {
    $law = Get-AzOperationalInsightsWorkspace -ResourceGroupName $rg -Name $n.Workspace -ErrorAction SilentlyContinue
    if (-not $law) {
        $law = New-AzOperationalInsightsWorkspace -ResourceGroupName $rg -Name $n.Workspace -Location $loc -Sku PerGB2018 -RetentionInDays 30 -Tag $tags
    }
    # Sentinel onboarding is a single child resource on the workspace.
    $onb = Invoke-AzRestMethod -Method PUT -Path "$($law.ResourceId)/providers/Microsoft.SecurityInsights/onboardingStates/default?api-version=2024-03-01" -Payload '{"properties":{}}'
    Write-HuntLog "Sentinel onboarding HTTP $($onb.StatusCode)"

    # Data collection rule. Security log -> SecurityEvent (via Microsoft-SecurityEvent stream),
    # other channels -> Event table. XPath "Security!*" = all events in the Security log.
    $dcr = @{
        location   = $loc
        tags       = $tags
        kind       = 'Windows'
        properties = @{
            dataSources  = @{
                windowsEventLogs = @(
                    @{ name = 'securityAll'; streams = @('Microsoft-SecurityEvent'); xPathQueries = @('Security!*') },
                    @{ name = 'opsLogs'; streams = @('Microsoft-Event'); xPathQueries = @(
                        'System!*[System[(Level=1 or Level=2 or Level=3) or (EventID=7045)]]',
                        'Microsoft-Windows-PowerShell/Operational!*[System[(EventID=4103 or EventID=4104)]]',
                        'AD FS/Admin!*',
                        'Microsoft-Windows-Windows Defender/Operational!*[System[(Level=1 or Level=2 or Level=3)]]'
                    ) }
                )
            }
            destinations = @{ logAnalytics = @(@{ name = 'law'; workspaceResourceId = $law.ResourceId }) }
            dataFlows    = @(
                @{ streams = @('Microsoft-SecurityEvent'); destinations = @('law') },
                @{ streams = @('Microsoft-Event'); destinations = @('law') }
            )
        }
    } | ConvertTo-Json -Depth 10
    $dcrPath = "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.Insights/dataCollectionRules/$($n.Dcr)?api-version=2022-06-01"
    $res = Invoke-AzRestMethod -Method PUT -Path $dcrPath -Payload $dcr
    if ($res.StatusCode -notin 200, 201) { throw "DCR create failed: $($res.Content)" }
    Write-HuntLog "DCR $($n.Dcr) ready."
}

# ============================================================================================
if ($Stage -in 'All', 'Vms' -and $PSCmdlet.ShouldProcess($rg, 'Create Key Vault and lab VMs')) {
    $me = (Get-AzContext).Account.Id
    $kv = Get-AzKeyVault -ResourceGroupName $rg | Select-Object -First 1
    if (-not $kv) {
        $kv = New-AzKeyVault -Name $n.KeyVault -ResourceGroupName $rg -Location $loc -EnableRbacAuthorization -Tag $tags
        $myId = (Get-AzADUser -UserPrincipalName $me).Id
        New-AzRoleAssignment -ObjectId $myId -RoleDefinitionName 'Key Vault Secrets Officer' -Scope $kv.ResourceId | Out-Null
        # Generate a 24-char password with all four character classes. RNG-backed.
        $chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%^*-_=+'.ToCharArray()
        $bytes = [byte[]]::new(24); [Security.Cryptography.RandomNumberGenerator]::Fill($bytes)
        $pw = -join ($bytes | ForEach-Object { $chars[$_ % $chars.Length] })
        $pw = 'Aa1!' + $pw.Substring(4)   # guarantee complexity
        $secure = ConvertTo-SecureString $pw -AsPlainText -Force; Remove-Variable pw
        # RBAC can take a minute to apply to the data plane.
        for ($i = 0; $i -lt 12; $i++) {
            try { Set-AzKeyVaultSecret -VaultName $kv.VaultName -Name 'lab-admin-password' -SecretValue $secure -ErrorAction Stop | Out-Null; break }
            catch { Start-Sleep 10 }
        }
        Write-HuntLog "Admin password stored in Key Vault $($kv.VaultName) as 'lab-admin-password'."
    }
    $cred = [pscredential]::new('labadmin', (Get-LabSecret))
    $vnet = Get-AzVirtualNetwork -Name $n.VNet -ResourceGroupName $rg
    $dcrId = "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.Insights/dataCollectionRules/$($n.Dcr)"

    foreach ($v in $vms) {
        if (Get-AzVM -ResourceGroupName $rg -Name $v.Name -ErrorAction SilentlyContinue) { Write-HuntLog "$($v.Name) exists, skipping."; continue }
        $subnet = $vnet.Subnets | Where-Object Name -eq $v.Subnet
        $nic = New-AzNetworkInterface -Name "nic-$($v.Name)" -ResourceGroupName $rg -Location $loc -SubnetId $subnet.Id -PrivateIpAddress $v.Ip -Tag $tags -Force

        $cfgVm = New-AzVMConfig -VMName $v.Name -VMSize $lab.VmSize -IdentityType SystemAssigned -Tags $tags
        $cfgVm = Set-AzVMOperatingSystem -VM $cfgVm -Windows -ComputerName $v.Name -Credential $cred -ProvisionVMAgent -EnableAutoUpdate
        $cfgVm = Set-AzVMSourceImage -VM $cfgVm -PublisherName $v.Pub -Offer $v.Offer -Skus $v.Sku -Version latest
        $cfgVm = Set-AzVMOSDisk -VM $cfgVm -Name "osdisk-$($v.Name)" -CreateOption FromImage -StorageAccountType StandardSSD_LRS -DeleteOption Delete
        $cfgVm = Add-AzVMNetworkInterface -VM $cfgVm -Id $nic.Id -DeleteOption Delete
        $cfgVm = Set-AzVMBootDiagnostic -VM $cfgVm -Enable            # managed storage
        $cfgVm = Set-AzVMSecurityProfile -VM $cfgVm -SecurityType TrustedLaunch
        $cfgVm = Set-AzVMUefi -VM $cfgVm -EnableVtpm $true -EnableSecureBoot $true
        New-AzVM -ResourceGroupName $rg -Location $loc -VM $cfgVm | Out-Null
        Write-HuntLog "VM $($v.Name) created (Trusted launch, no public IP)."

        # Azure Monitor Agent + DCR association.
        Set-AzVMExtension -ResourceGroupName $rg -VMName $v.Name -Location $loc -Name 'AzureMonitorWindowsAgent' `
            -Publisher 'Microsoft.Azure.Monitor' -ExtensionType 'AzureMonitorWindowsAgent' -TypeHandlerVersion '1.0' `
            -EnableAutomaticUpgrade $true | Out-Null
        $vmId = (Get-AzVM -ResourceGroupName $rg -Name $v.Name).Id
        $assoc = @{ properties = @{ dataCollectionRuleId = $dcrId; description = 'huntlab security events' } } | ConvertTo-Json -Depth 4
        Invoke-AzRestMethod -Method PUT -Path "$vmId/providers/Microsoft.Insights/dataCollectionRuleAssociations/dcra-security?api-version=2022-06-01" -Payload $assoc | Out-Null

        # Auto-shutdown (DevTest Labs schedule resource works for any VM).
        $sched = @{
            location   = $loc
            properties = @{
                status = 'Enabled'; taskType = 'ComputeVmShutdownTask'
                dailyRecurrence = @{ time = $lab.AutoShutdownAt }; timeZoneId = $lab.TimeZone
                targetResourceId = $vmId; notificationSettings = @{ status = 'Disabled' }
            }
        } | ConvertTo-Json -Depth 5
        Invoke-AzRestMethod -Method PUT -Path "/subscriptions/$sub/resourceGroups/$rg/providers/Microsoft.DevTestLab/schedules/shutdown-computevm-$($v.Name)?api-version=2018-09-15" -Payload $sched | Out-Null
    }
}

# ============================================================================================
if ($Stage -in 'All', 'Domain' -and $PSCmdlet.ShouldProcess($rg, "Create AD domain $DomainName and join members")) {
    $secret = Get-LabSecret
    $plain  = [System.Net.NetworkCredential]::new('', $secret).Password   # only for ProtectedParameter
    Invoke-Guest -Vm 'dc01' -Script 'Initialize-LabDC.ps1' -Params @{ DomainName = $DomainName } -Protected @{ SafeModePassword = $plain }
    Write-HuntLog 'Waiting 8 minutes for dc01 to reboot and finish promotion...'
    Start-Sleep -Seconds 480

    # From now on the VNet uses the DC for DNS (it forwards everything else to Azure DNS).
    $vnet = Get-AzVirtualNetwork -Name $n.VNet -ResourceGroupName $rg
    $vnet.DhcpOptions.DnsServers = @('10.50.1.4')
    $vnet | Set-AzVirtualNetwork | Out-Null

    foreach ($v in $vms | Where-Object Name -ne 'dc01') {
        Invoke-Guest -Vm $v.Name -Script 'Join-LabDomain.ps1' -Params @{ DomainName = $DomainName; DcIp = '10.50.1.4'; JoinUser = "$($DomainName.Split('.')[0])\labadmin" } -Protected @{ JoinPassword = $plain }
    }
    Start-Sleep -Seconds 180
    foreach ($v in $vms) { Invoke-Guest -Vm $v.Name -Script 'Enable-LabAuditing.ps1' }
    Remove-Variable plain
}

# ============================================================================================
if ($Stage -in 'All', 'Adfs' -and $PSCmdlet.ShouldProcess('adfs01', 'Install lab AD FS farm')) {
    $plain = [System.Net.NetworkCredential]::new('', (Get-LabSecret)).Password
    Invoke-Guest -Vm 'adfs01' -Script 'Install-LabAdfs.ps1' -Params @{ DomainName = $DomainName; FederationServiceName = "sts.$DomainName" } `
                 -Protected @{ AdminUser = "$($DomainName.Split('.')[0])\labadmin"; AdminPassword = $plain }
    Remove-Variable plain
}

Write-HuntLog @"
Lab stage '$Stage' complete.
 - Connect: Azure portal > $rg > a VM > Connect > Bastion (user labadmin, password from Key Vault secret 'lab-admin-password').
 - Sentinel: Defender portal > Microsoft Sentinel > workspace $($n.Workspace). Install the 'Windows Security Events' solution so
   built-in content recognises the AMA data.
 - Recommended next: enable Defender for Servers on the lab subscription only, onboard the VMs to Defender for Endpoint,
   and install a Defender for Identity sensor on dc01 and adfs01 for the identity hunts.
 - Tear down: ./Remove-HuntLabEnvironment.ps1
"@
