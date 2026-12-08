#Requires -Version 7.2
<#
.SYNOPSIS
    Searches the Microsoft 365 unified audit log (Purview Audit) for a user, IP, or set of operations.

.DESCRIPTION
    The unified audit log (UAL) is the record for Exchange Online, SharePoint/OneDrive, Teams,
    Entra, Power Platform, Copilot and Defender response actions. Sentinel's OfficeActivity table
    only carries part of it (Exchange, SharePoint, Teams), so for a full picture you query the UAL
    directly.

    Two methods, chosen with -Method:

      Graph (default)  Purview Audit Search API - asynchronous
        POST  /v1.0/security/auditLog/queries           create a search job
        GET   /v1.0/security/auditLog/queries/{id}      poll until status = succeeded
        GET   /v1.0/security/auditLog/queries/{id}/records   read results (paged)
        Permission: AuditLogsQuery.Read.All (or a per-workload AuditLogsQuery-*.Read.All).
        Searches made this way are themselves audited (AuditSearchCreated etc.).

      ExchangeOnline   Search-UnifiedAuditLog cmdlet (Exchange Online PowerShell)
        Uses SessionId + ReturnLargeSet to page up to 50,000 rows per search.
        Needs the View-Only Audit Logs or Audit Logs role in Exchange Online.
        Note: searches made with Search-UnifiedAuditLog are not themselves audited.

    Common hunting operations (pass with -Operations):
      New-InboxRule, Set-InboxRule, UpdateInboxRules     mailbox rule persistence / hiding mail
      Set-Mailbox (ForwardingSmtpAddress)                external forwarding
      MailItemsAccessed                                  what a compromised session read (E5/Audit Premium)
      Add-MailboxPermission, Add-RecipientPermission      delegate access
      FileDownloaded, FileSyncDownloadedFull             SharePoint/OneDrive bulk download
      Consent to application., Add service principal.    OAuth / app persistence (Entra records)
      SearchQueryInitiatedExchange / ...SharePoint       attacker searching for "password", "invoice" ...

.EXAMPLE
    ./Search-UnifiedAuditLogHunt.ps1 -UserPrincipalName jdoe@contoso.com -Days 14
.EXAMPLE
    ./Search-UnifiedAuditLogHunt.ps1 -Operations New-InboxRule,Set-InboxRule,UpdateInboxRules -Days 30
.EXAMPLE
    ./Search-UnifiedAuditLogHunt.ps1 -IpAddress 203.0.113.50 -Method ExchangeOnline
#>
[CmdletBinding()]
param(
    [string[]]$UserPrincipalName,
    [string[]]$IpAddress,
    [string[]]$Operations,
    [ValidateRange(1, 180)][int]$Days = 7,
    [ValidateSet('Graph', 'ExchangeOnline')][string]$Method = 'Graph',
    [int]$PollSeconds = 30,
    [int]$TimeoutMinutes = 60,
    [string]$CaseName = 'ual-hunt',
    [string]$ConfigPath
)

Import-Module (Join-Path $PSScriptRoot '../../modules/HuntKit/HuntKit.psd1') -Force
$cfg = if ($ConfigPath) { Import-HuntConfig -Path $ConfigPath } else { Import-HuntConfig }
if (-not ($UserPrincipalName -or $IpAddress -or $Operations)) {
    throw 'Give at least one filter: -UserPrincipalName, -IpAddress or -Operations. An unfiltered UAL pull is huge.'
}
$null  = New-HuntCase -CaseName $CaseName
$end   = (Get-Date).ToUniversalTime()
$start = $end.AddDays(-$Days)
Write-HuntLog "UAL search via $Method, $($start.ToString('u')) -> $($end.ToString('u'))"

if ($Method -eq 'Graph') {
    Assert-HuntModule -Name 'Microsoft.Graph.Authentication'
    # Build the search job. Only non-empty filters are sent.
    $job = [ordered]@{
        '@odata.type'       = '#microsoft.graph.security.auditLogQuery'
        displayName         = "huntkit-$CaseName-$(Get-Date -Format yyyyMMddHHmmss)"
        filterStartDateTime = $start.ToString('o')
        filterEndDateTime   = $end.ToString('o')
    }
    if ($UserPrincipalName) { $job.userPrincipalNameFilters = @($UserPrincipalName) }
    if ($IpAddress)         { $job.ipAddressFilters         = @($IpAddress) }
    if ($Operations)        { $job.operationFilters         = @($Operations) }

    $created = Invoke-MgGraphRequest -Method POST -Uri 'v1.0/security/auditLog/queries' `
               -Body ($job | ConvertTo-Json -Depth 4) -ContentType 'application/json' -OutputType PSObject
    Write-HuntLog "Search job $($created.id) created; polling every $PollSeconds s."

    # Searches are queued server-side and can take minutes to tens of minutes.
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    do {
        Start-Sleep -Seconds $PollSeconds
        $state = Invoke-MgGraphRequest -Method GET -Uri "v1.0/security/auditLog/queries/$($created.id)" -OutputType PSObject
        Write-HuntLog "status: $($state.status)"
    } while ($state.status -in 'notStarted', 'running' -and (Get-Date) -lt $deadline)

    if ($state.status -ne 'succeeded') { throw "Search ended with status '$($state.status)'. Job id $($created.id) - you can re-check it later." }

    $records = Invoke-HuntGraphPaged -Uri "v1.0/security/auditLog/queries/$($created.id)/records" -MaxPages 500
    # Flatten the most useful fields; keep the full auditData blob for the JSON copy.
    $rows = foreach ($r in $records) {
        [pscustomobject]@{
            CreatedDateTime   = $r.createdDateTime
            Service           = $r.service
            Operation         = $r.operation
            UserPrincipalName = $r.userPrincipalName
            ClientIP          = $r.clientIp
            ObjectId          = $r.objectId
            RecordType        = $r.auditLogRecordType
            AuditData         = ($r.auditData | ConvertTo-Json -Depth 8 -Compress)
        }
    }
} else {
    Assert-HuntModule -Name 'ExchangeOnlineManagement'
    if (-not (Get-Command Search-UnifiedAuditLog -ErrorAction SilentlyContinue)) {
        throw 'Not connected to Exchange Online. Run Connect-HuntSession.ps1 -IncludeExchangeOnline.'
    }
    # SessionId ties the pages of one search together; ReturnLargeSet allows paging past 5,000.
    $session = [guid]::NewGuid().ToString()
    $params  = @{ StartDate = $start; EndDate = $end; SessionId = $session; SessionCommand = 'ReturnLargeSet'; ResultSize = 5000 }
    if ($UserPrincipalName) { $params.UserIds    = $UserPrincipalName }
    if ($IpAddress)         { $params.IPAddresses = $IpAddress }
    if ($Operations)        { $params.Operations  = $Operations }
    $all = [System.Collections.Generic.List[object]]::new()
    do {
        $page = @(Search-UnifiedAuditLog @params)
        $page | ForEach-Object { $all.Add($_) }
        Write-HuntLog "page: $($page.Count) (total $($all.Count))"
        # ResultCount on each row is the full total for the session.
    } while ($page.Count -gt 0 -and $all.Count -lt ($page[0].ResultCount) -and $all.Count -lt 50000)
    $rows = foreach ($r in $all) {
        $ad = $r.AuditData | ConvertFrom-Json
        [pscustomobject]@{
            CreatedDateTime   = $r.CreationDate
            Service           = $ad.Workload
            Operation         = $r.Operations
            UserPrincipalName = $r.UserIds
            ClientIP          = $ad.ClientIP
            ObjectId          = $ad.ObjectId
            RecordType        = $r.RecordType
            AuditData         = $r.AuditData
        }
    }
}

$n = Export-HuntResult -InputObject $rows -Name 'ual_records'
# Quick pivot for the analyst: operations by user and IP.
$pivot = $rows | Group-Object Operation, UserPrincipalName, ClientIP | Sort-Object Count -Descending |
         Select-Object Count, @{ n = 'Operation|User|IP'; e = { $_.Name } }
Export-HuntResult -InputObject $pivot -Name 'ual_pivot_operation_user_ip' | Out-Null
Write-HuntLog "$n audit records collected." -Level ($n ? 'FINDING' : 'INFO')
