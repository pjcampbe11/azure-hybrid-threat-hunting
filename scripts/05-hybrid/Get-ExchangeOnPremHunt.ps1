#Requires -Version 5.1
<#
.SYNOPSIS
    Hunts an on-premises Exchange Server (2016 / 2019 / Subscription Edition) for compromise indicators.

.DESCRIPTION
    Run from the Exchange Management Shell on an Exchange server (or a session that has loaded
    the Exchange snap-in/remote session), as a member of Organization Management or with the
    Audit Logs + View-Only Organization Management roles.

    Why on-prem Exchange matters in a hybrid tenant: it is internet-facing (OWA/ECP/EWS/
    Autodiscover), runs with high AD privileges, and has been the entry point for several
    mass-exploitation campaigns (ProxyLogon, ProxyShell, ProxyNotShell). In hybrid mode it also
    holds the hybrid configuration and connectors to Exchange Online.

    Checks (read-only):
      1. Mailbox export / import requests and who holds "Mailbox Import Export" (data theft path)
      2. Admin audit log - every non-Get cmdlet run by admins in the window
      3. Mail forwarding - mailboxes forwarding to external SMTP addresses
      4. Transport rules - BCC/redirect rules (silent mail copying)
      5. Message tracking - optional, for a sender/recipient/subject you pass
      6. Web shell sweep - .aspx/.ashx files created/changed in the window under the OWA/ECP and
                           aspnet_client paths that past campaigns used
      7. IIS log sweep   - autodiscover.json requests that mention "powershell" (the
                           ProxyShell / ProxyNotShell request pattern) and POSTs to unusual .aspx
      8. Hybrid config  - Get-HybridConfiguration + send/receive connectors (unexpected connectors
                           can relay mail out)

    Also run Microsoft's Exchange Health Checker and the Exchange On-premises Mitigation /
    Emergency Mitigation service status; links are in docs/README.

.EXAMPLE
    .\Get-ExchangeOnPremHunt.ps1 -Days 14
.EXAMPLE
    .\Get-ExchangeOnPremHunt.ps1 -Days 3 -TrackSender attacker@evil.example -SkipIisLogs
#>
[CmdletBinding()]
param(
    [int]$Days = 7,
    [string]$TrackSender,
    [string]$TrackRecipient,
    [switch]$SkipIisLogs,
    [string]$OutputPath = (Join-Path (Get-Location) ("exchange-hunt-{0}-{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss')))
)

$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
function Save([object[]]$Data, [string]$Name) {
    $csv = Join-Path $OutputPath "$Name.csv"; $json = Join-Path $OutputPath "$Name.json"
    $Data | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8
    $Data | ConvertTo-Json -Depth 5 | Set-Content -Path $json -Encoding UTF8
    foreach ($f in $csv, $json) { "{0},{1}" -f (Split-Path $f -Leaf), (Get-FileHash $f -Algorithm SHA256).Hash | Add-Content (Join-Path $OutputPath 'manifest.csv') }
    Write-Host ("[saved] {0} ({1} rows)" -f $Name, @($Data).Count)
}

if (-not (Get-Command Get-ExchangeServer -ErrorAction SilentlyContinue)) {
    throw 'Exchange cmdlets not loaded. Run from the Exchange Management Shell.'
}
$start = (Get-Date).AddDays(-$Days)
$end   = Get-Date

# 1. Mailbox export requests + who can create them ------------------------------------------
Save @(Get-MailboxExportRequest -ErrorAction SilentlyContinue | Get-MailboxExportRequestStatistics -ErrorAction SilentlyContinue |
       Select-Object Name, SourceMailbox, FilePath, Status, RequestQueue, QueuedTimestamp, CompletionTimestamp) 'mailbox_export_requests'
Save @(Get-ManagementRoleAssignment -Role 'Mailbox Import Export' -GetEffectiveUsers -ErrorAction SilentlyContinue |
       Select-Object EffectiveUserName, RoleAssigneeName, RoleAssigneeType, AssignmentMethod) 'mailbox_import_export_holders'

# 2. Admin audit log (non-Get cmdlets) -------------------------------------------------------
$aal = Search-AdminAuditLog -StartDate $start -EndDate $end -ResultSize 5000 |
       Select-Object RunDate, Caller, CmdletName, ObjectModified, Succeeded,
                     @{ n = 'Parameters'; e = { ($_.CmdletParameters | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join '; ' } }
Save @($aal) 'admin_audit_log'
# Cmdlets frequently abused after compromise.
$hot = 'New-MailboxExportRequest', 'Add-MailboxPermission', 'Add-ADPermission', 'New-ManagementRoleAssignment',
       'Set-Mailbox', 'New-TransportRule', 'Set-TransportRule', 'New-InboxRule', 'Set-OwaVirtualDirectory',
       'Set-OabVirtualDirectory', 'New-SendConnector', 'Set-ReceiveConnector'
$aal | Where-Object { $hot -contains $_.CmdletName } | ForEach-Object { Write-Warning ("{0} {1} by {2} on {3}" -f $_.RunDate, $_.CmdletName, $_.Caller, $_.ObjectModified) }

# 3. Forwarding to external addresses --------------------------------------------------------
Save @(Get-Mailbox -ResultSize Unlimited -Filter "ForwardingSmtpAddress -ne `$null -or ForwardingAddress -ne `$null" |
       Select-Object PrimarySmtpAddress, ForwardingSmtpAddress, ForwardingAddress, DeliverToMailboxAndForward) 'mailbox_forwarding'

# 4. Transport rules that copy or redirect mail ----------------------------------------------
Save @(Get-TransportRule | Where-Object { $_.BlindCopyTo -or $_.RedirectMessageTo -or $_.AddToRecipients -or $_.CopyTo } |
       Select-Object Name, State, Priority, WhenChanged, BlindCopyTo, RedirectMessageTo, AddToRecipients, CopyTo, Description) 'transport_rules_copying_mail'

# 5. Message tracking (optional) -------------------------------------------------------------
if ($TrackSender -or $TrackRecipient) {
    $mt = @{ Start = $start; End = $end; ResultSize = 'Unlimited' }
    if ($TrackSender)    { $mt.Sender = $TrackSender }
    if ($TrackRecipient) { $mt.Recipients = $TrackRecipient }
    # Query every transport server, not just this one: each keeps its own tracking logs.
    $tracking = Get-TransportService | ForEach-Object { Get-MessageTrackingLog -Server $_.Name @mt } |
        Select-Object Timestamp, ServerHostname, EventId, Source, Sender, @{ n = 'Recipients'; e = { $_.Recipients -join ';' } },
                      MessageSubject, MessageId, ClientIp, OriginalClientIp, TotalBytes
    Save @($tracking) 'message_tracking'
}

# 6. Web shell sweep -------------------------------------------------------------------------
# $exinstall is set by the Exchange Management Shell; fall back to the registry.
$exPath = $env:ExchangeInstallPath
if (-not $exPath) { $exPath = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup' -ErrorAction SilentlyContinue).MsiInstallPath }
$roots = @(
    (Join-Path $exPath 'FrontEnd\HttpProxy\owa\auth'),
    (Join-Path $exPath 'FrontEnd\HttpProxy\ecp\auth'),
    (Join-Path $exPath 'ClientAccess\ecp'),
    (Join-Path $exPath 'ClientAccess\Owa'),
    'C:\inetpub\wwwroot\aspnet_client'
) | Where-Object { $_ -and (Test-Path $_) }
$shells = foreach ($r in $roots) {
    Get-ChildItem -Path $r -Recurse -Include *.aspx, *.ashx, *.asmx -File -ErrorAction SilentlyContinue |
        Where-Object { $_.CreationTime -gt $start -or $_.LastWriteTime -gt $start } |
        Select-Object FullName, Length, CreationTime, LastWriteTime,
                      @{ n = 'SHA256'; e = { (Get-FileHash $_.FullName -Algorithm SHA256).Hash } }
}
Save @($shells) 'webshell_candidates'
if (@($shells).Count) { Write-Warning "$(@($shells).Count) script file(s) created/changed under OWA/ECP/aspnet_client in the window - review each one." }

# 7. IIS log sweep ---------------------------------------------------------------------------
if (-not $SkipIisLogs) {
    $iisDir = 'C:\inetpub\logs\LogFiles'
    $patterns = 'autodiscover\.json.*powershell', 'POST /owa/auth/[^ ]+\.aspx', 'POST /ecp/[^ ]+\.aspx.*\s200\s'
    $iisHits = Get-ChildItem -Path $iisDir -Recurse -Filter *.log -ErrorAction SilentlyContinue |
        Where-Object LastWriteTime -gt $start |
        Select-String -Pattern $patterns -ErrorAction SilentlyContinue |
        Select-Object @{ n = 'File'; e = { $_.Path } }, LineNumber, @{ n = 'Line'; e = { $_.Line.Substring(0, [Math]::Min(500, $_.Line.Length)) } }
    Save @($iisHits) 'iis_suspicious_requests'
}

# 8. Hybrid configuration and connectors -----------------------------------------------------
Save @(Get-HybridConfiguration -ErrorAction SilentlyContinue | Select-Object Domains, OnPremisesSmartHost, Features, WhenChanged) 'hybrid_configuration'
Save @(Get-SendConnector | Select-Object Name, Enabled, AddressSpaces, SmartHosts, WhenChanged, WhenCreated) 'send_connectors'
Save @(Get-ReceiveConnector | Select-Object Identity, Enabled, Bindings, RemoteIPRanges, PermissionGroups, AuthMechanism, WhenChanged, WhenCreated) 'receive_connectors'

Write-Host "`nDone. Output: $OutputPath" -ForegroundColor Green
