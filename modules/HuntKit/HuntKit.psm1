#Requires -Version 7.2
<#
.SYNOPSIS
    HuntKit - shared helper functions used by every script in this repo.

.DESCRIPTION
    Every hunting script imports this module so that the same rules apply everywhere:
      * one config file (config/hunt.config.psd1) holds tenant, subscription and workspace IDs
      * every result is written to a timestamped case folder as CSV and JSON
      * every output file gets a SHA-256 hash in a manifest, so the evidence can be verified later
      * every action is written to a run log, so a reviewer can see what was queried, when and by whom
      * KQL files keep a "let lookback = 7d;" line that scripts can override without editing the file

    Nothing in this module changes anything in a tenant. It only reads config, writes local files
    and converts tokens.

.NOTES
    Import with:  Import-Module "$PSScriptRoot/../../modules/HuntKit/HuntKit.psd1" -Force
#>

Set-StrictMode -Version Latest

# Module-level state. $script: scope keeps these private to the module but shared by its functions.
$script:HuntLogPath   = $null     # full path of the run log for the current case
$script:HuntCaseRoot  = $null     # folder that holds every output for the current case

function Import-HuntConfig {
    <#
    .SYNOPSIS
        Loads config/hunt.config.psd1 (or a path you pass) and returns it as a hashtable.
    .DESCRIPTION
        A .psd1 data file is used instead of JSON because Import-PowerShellDataFile refuses to run
        code, so a config file can't be used to slip commands into a hunt.
        If the file is missing, the error tells you to copy the example file.
    #>
    [CmdletBinding()]
    param(
        # Default: config/hunt.config.psd1 two folders above this module.
        [string]$Path = (Join-Path $PSScriptRoot '../../config/hunt.config.psd1')
    )
    $resolved = Resolve-Path -Path $Path -ErrorAction SilentlyContinue
    if (-not $resolved) {
        throw "Config not found at '$Path'. Copy config/hunt.config.example.psd1 to config/hunt.config.psd1 and fill in your IDs."
    }
    # Import-PowerShellDataFile only allows literals (strings, numbers, arrays, hashtables).
    $cfg = Import-PowerShellDataFile -Path $resolved
    # Light validation: GUID-shaped values are checked so typos fail early instead of mid-hunt.
    foreach ($key in 'TenantId', 'SubscriptionId', 'WorkspaceId') {
        if ($cfg.ContainsKey($key) -and $cfg[$key] -and ($cfg[$key] -notmatch '^[0-9a-fA-F-]{36}$')) {
            throw "Config value '$key' = '$($cfg[$key])' is not a GUID."
        }
    }
    return $cfg
}

function New-HuntCase {
    <#
    .SYNOPSIS
        Creates the case folder that every later output goes into, and starts the run log.
    .DESCRIPTION
        Folder layout:  <OutputRoot>/<CaseName>_<yyyyMMdd-HHmmss>/
        The run log (huntlog.txt) records who ran what, from which machine, in UTC.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$CaseName,
        [string]$OutputRoot = (Join-Path $PSScriptRoot '../../output')
    )
    # Strip characters that break file paths on Windows or Linux.
    $safeName = ($CaseName -replace '[^A-Za-z0-9._-]', '_')
    $stamp    = (Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')
    $script:HuntCaseRoot = Join-Path $OutputRoot "${safeName}_$stamp"
    New-Item -ItemType Directory -Path $script:HuntCaseRoot -Force | Out-Null
    $script:HuntLogPath = Join-Path $script:HuntCaseRoot 'huntlog.txt'
    Write-HuntLog "Case '$CaseName' opened by $([Environment]::UserName) on $([Environment]::MachineName)."
    return $script:HuntCaseRoot
}

function Write-HuntLog {
    <#
    .SYNOPSIS
        Writes one timestamped (UTC) line to the console and to the case run log.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO', 'WARN', 'ERROR', 'FINDING')][string]$Level = 'INFO'
    )
    $line = '{0} [{1}] {2}' -f (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'), $Level, $Message
    # Colour only affects the console; the log file stays plain text.
    $colour = @{ INFO = 'Gray'; WARN = 'Yellow'; ERROR = 'Red'; FINDING = 'Cyan' }[$Level]
    Write-Host $line -ForegroundColor $colour
    if ($script:HuntLogPath) { Add-Content -Path $script:HuntLogPath -Value $line -Encoding utf8 }
}

function Export-HuntResult {
    <#
    .SYNOPSIS
        Saves a result set as CSV + JSON in the case folder and records both hashes in manifest.csv.
    .DESCRIPTION
        CSV is easy to open in Excel; JSON keeps nested fields (for example AuditData or
        AdditionalFields) intact. The SHA-256 manifest lets you prove later that a file
        wasn't changed after collection.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][AllowNull()][object[]]$InputObject,
        [Parameter(Mandatory)][string]$Name,
        [string]$CaseRoot = $script:HuntCaseRoot
    )
    if (-not $CaseRoot) { throw 'No case folder. Call New-HuntCase first.' }
    $safe  = ($Name -replace '[^A-Za-z0-9._-]', '_')
    $csv   = Join-Path $CaseRoot "$safe.csv"
    $json  = Join-Path $CaseRoot "$safe.json"
    $rows  = @($InputObject | Where-Object { $null -ne $_ })

    # Depth 10 keeps nested Graph/KQL dynamic columns readable instead of "System.Object[]".
    $rows | ConvertTo-Json -Depth 10 | Set-Content -Path $json -Encoding utf8
    if ($rows.Count -gt 0) {
        $rows | Export-Csv -Path $csv -NoTypeInformation -Encoding utf8
    } else {
        Set-Content -Path $csv -Value '' -Encoding utf8
    }

    # Append both files to the manifest (create it with a header the first time).
    $manifest = Join-Path $CaseRoot 'manifest.csv'
    foreach ($f in $csv, $json) {
        $hash = (Get-FileHash -Path $f -Algorithm SHA256).Hash
        [pscustomobject]@{
            File        = Split-Path $f -Leaf
            SHA256      = $hash
            Rows        = $rows.Count
            CollectedAt = (Get-Date).ToUniversalTime().ToString('o')
        } | Export-Csv -Path $manifest -Append -NoTypeInformation -Encoding utf8
    }
    Write-HuntLog "Saved $($rows.Count) rows -> $safe.csv / $safe.json"
    return $rows.Count
}

function Get-HuntKqlFile {
    <#
    .SYNOPSIS
        Reads a .kql file, optionally overrides its lookback, and returns its metadata + query text.
    .DESCRIPTION
        Every .kql file in kql/ starts with a comment header, for example:
            // Title:   Password spray against Entra ID
            // Tables:  SigninLogs
            // MITRE:   T1110.003
        and a line such as:  let lookback = 7d;
        Keeping the lookback as real KQL means the file still runs as-is when pasted into the
        portal. This function swaps the value when -Lookback is passed.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        # Any KQL timespan literal: 1h, 12h, 7d, 30d ...
        [ValidatePattern('^\d+(ms|s|m|h|d)$')][string]$Lookback
    )
    $text = Get-Content -Path $Path -Raw
    $meta = [ordered]@{ File = (Split-Path $Path -Leaf) }
    # Pull "// Key: value" pairs from the header into a metadata hashtable.
    foreach ($m in [regex]::Matches($text, '(?m)^//\s*(Title|Tables|MITRE|Platform|Description|Tuning):\s*(.+)$')) {
        $meta[$m.Groups[1].Value] = $m.Groups[2].Value.Trim()
    }
    if ($Lookback) {
        # Replace only the first "let lookback = <value>;" so other let statements are untouched.
        $regex = [regex]'(?m)^let\s+lookback\s*=\s*[^;]+;'
        if ($regex.IsMatch($text)) {
            $text = $regex.Replace($text, "let lookback = $Lookback;", 1)
        } else {
            Write-HuntLog "$($meta.File) has no 'let lookback' line; -Lookback ignored." -Level WARN
        }
    }
    [pscustomobject]@{ Meta = [pscustomobject]$meta; Query = $text }
}

function ConvertFrom-HuntSecureToken {
    <#
    .SYNOPSIS
        Returns a plain bearer token string from Get-AzAccessToken output, whatever the Az version.
    .DESCRIPTION
        Az.Accounts 2.x/3.x returned .Token as a string. Newer versions return a SecureString.
        REST calls need the plain string, held only in memory for the call.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)]$AccessToken)
    $tok = $AccessToken.Token
    if ($tok -is [securestring]) {
        return [System.Net.NetworkCredential]::new('', $tok).Password
    }
    return [string]$tok
}

function Assert-HuntModule {
    <#
    .SYNOPSIS
        Fails early with an install hint if a required PowerShell module is missing.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$Name)
    foreach ($n in $Name) {
        if (-not (Get-Module -ListAvailable -Name $n)) {
            throw "Module '$n' is not installed. Run scripts/00-setup/Install-HuntPrereqs.ps1 (or Install-Module $n -Scope CurrentUser)."
        }
    }
}

function Invoke-HuntGraphPaged {
    <#
    .SYNOPSIS
        Calls a Microsoft Graph GET endpoint and follows @odata.nextLink until all pages are read.
    .DESCRIPTION
        Uses Invoke-MgGraphRequest, so it reuses the Connect-MgGraph session and its scopes.
        -MaxPages stops runaway pulls on very large tenants.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Uri,
        [int]$MaxPages = 50
    )
    $all  = [System.Collections.Generic.List[object]]::new()
    $next = $Uri
    $page = 0
    while ($next -and $page -lt $MaxPages) {
        $resp = Invoke-MgGraphRequest -Method GET -Uri $next -OutputType PSObject
        if ($resp.PSObject.Properties.Name -contains 'value') { $resp.value | ForEach-Object { $all.Add($_) } }
        $next = if ($resp.PSObject.Properties.Name -contains '@odata.nextLink') { $resp.'@odata.nextLink' } else { $null }
        $page++
    }
    if ($next) { Write-HuntLog "Stopped after $MaxPages pages; more data exists at $Uri." -Level WARN }
    return $all
}

Export-ModuleMember -Function Import-HuntConfig, New-HuntCase, Write-HuntLog, Export-HuntResult,
    Get-HuntKqlFile, ConvertFrom-HuntSecureToken, Assert-HuntModule, Invoke-HuntGraphPaged
