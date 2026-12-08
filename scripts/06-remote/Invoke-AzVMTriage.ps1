#Requires -Version 7.2
<#
.SYNOPSIS
    Runs the host triage collector on Azure VMs with managed Run Command - no WinRM, no inbound ports.

.DESCRIPTION
    Azure Run Command executes a script inside a VM through the VM agent, driven from the Azure
    control plane. It works when the VM has no public IP and no line of sight from your admin
    host, which makes it the default remote-execution channel for cloud VMs.

    Output size: the Run Command instance view keeps only the last 4 KB of output. The triage
    JSON is bigger, so this script sends stdout/stderr to append blobs in a storage account you
    name (-OutputBlobUri / -ErrorBlobUri), then downloads them.

    Flow per VM:
      1. Create two append-blob SAS URLs (write-only for the VM, valid 4 hours).
      2. Set-AzVMRunCommand -ScriptLocalPath collector -OutputBlobUri -ErrorBlobUri -AsyncExecution:$false
      3. Download the output blob, save + hash it in the case folder.
      4. Remove-AzVMRunCommand so the script isn't left attached to the VM.

    Permissions: Virtual Machine Contributor (or a custom role with
    Microsoft.Compute/virtualMachines/runCommands/write) on the VMs, and Storage Blob Data
    Contributor or account key access on the storage account.

    Detection note: this generates the exact Activity log events that the hunt in
    Get-AzActivityHunt.ps1 / azure-vm-run-command.kql flags (runCommands/write). Tell the SOC
    before you run it, and use a recognizable RunCommandName (default 'huntkit-triage').

.EXAMPLE
    ./Invoke-AzVMTriage.ps1 -ResourceGroupName rg-prod -VMName web01, web02 -StorageAccountName sthunttriage -StorageResourceGroup rg-secops
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)][string]$ResourceGroupName,
    [Parameter(Mandatory)][string[]]$VMName,
    [Parameter(Mandatory)][string]$StorageAccountName,
    [Parameter(Mandatory)][string]$StorageResourceGroup,
    [string]$Container = 'huntkit-triage',
    [int]$Days = 3,
    [string]$RunCommandName = 'huntkit-triage',
    [string]$ConfigPath
)

Import-Module (Join-Path $PSScriptRoot '../../modules/HuntKit/HuntKit.psd1') -Force
$cfg = if ($ConfigPath) { Import-HuntConfig -Path $ConfigPath } else { Import-HuntConfig }
Assert-HuntModule -Name 'Az.Compute', 'Az.Storage'
Set-AzContext -Subscription $cfg.SubscriptionId | Out-Null
$caseRoot  = New-HuntCase -CaseName 'azvm-triage'
$collector = Join-Path $PSScriptRoot 'collectors/Get-HostTriage.ps1'

# Storage context: uses your Entra identity (no account key) when you have a data-plane role.
$ctx = (Get-AzStorageAccount -ResourceGroupName $StorageResourceGroup -Name $StorageAccountName).Context
if (-not (Get-AzStorageContainer -Name $Container -Context $ctx -ErrorAction SilentlyContinue)) {
    New-AzStorageContainer -Name $Container -Context $ctx -Permission Off | Out-Null
}

foreach ($vm in $VMName) {
    if (-not $PSCmdlet.ShouldProcess($vm, "Run read-only triage collector via Run Command '$RunCommandName'")) { continue }
    $stamp   = Get-Date -Format 'yyyyMMddHHmmss'
    $outName = "$vm-$stamp-out.json"; $errName = "$vm-$stamp-err.txt"
    # SAS: racw = read, add (append), create, write - the minimum an append blob needs.
    $expiry = (Get-Date).AddHours(4)
    $outUri = New-AzStorageBlobSASToken -Container $Container -Blob $outName -Permission racw -ExpiryTime $expiry -Context $ctx -FullUri
    $errUri = New-AzStorageBlobSASToken -Container $Container -Blob $errName -Permission racw -ExpiryTime $expiry -Context $ctx -FullUri

    $location = (Get-AzVM -ResourceGroupName $ResourceGroupName -Name $vm).Location
    Write-HuntLog "Run Command on $vm ..."
    try {
        Set-AzVMRunCommand -ResourceGroupName $ResourceGroupName -VMName $vm -Location $location `
            -RunCommandName $RunCommandName -ScriptLocalPath $collector `
            -Parameter @(@{ Name = 'Days'; Value = "$Days" }) `
            -OutputBlobUri $outUri -ErrorBlobUri $errUri -TimeoutInSecond 1800 -ErrorAction Stop | Out-Null

        $state = Get-AzVMRunCommand -ResourceGroupName $ResourceGroupName -VMName $vm -RunCommandName $RunCommandName -Expand InstanceView
        Write-HuntLog "$vm execution state: $($state.InstanceView.ExecutionState) exit=$($state.InstanceView.ExitCode)"

        $local = Join-Path $caseRoot "triage_$vm.json"
        Get-AzStorageBlobContent -Container $Container -Blob $outName -Destination $local -Context $ctx -Force | Out-Null
        [pscustomobject]@{ File = (Split-Path $local -Leaf); SHA256 = (Get-FileHash $local -Algorithm SHA256).Hash } |
            Export-Csv -Path (Join-Path $caseRoot 'manifest.csv') -Append -NoTypeInformation
    } catch {
        Write-HuntLog "$vm failed: $($_.Exception.Message)" -Level ERROR
    } finally {
        # Always detach the run command resource from the VM.
        Remove-AzVMRunCommand -ResourceGroupName $ResourceGroupName -VMName $vm -RunCommandName $RunCommandName -ErrorAction SilentlyContinue | Out-Null
    }
}
Write-HuntLog 'Azure VM triage complete. Feed the JSON files to the same stacking logic as Invoke-RemoteTriage.ps1 if needed.'
