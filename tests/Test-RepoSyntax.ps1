#Requires -Version 7.2
<#
.SYNOPSIS
    Parses every PowerShell file in the repo with the real PowerShell parser, then runs PSScriptAnalyzer.

.DESCRIPTION
    Run this before committing and after editing any script. It doesn't connect to anything.
      1. [System.Management.Automation.Language.Parser]::ParseFile - catches syntax errors exactly
         as PowerShell sees them.
      2. Invoke-ScriptAnalyzer (if installed) at Error and Warning severity, excluding rules that
         conflict with this repo's style on purpose:
           PSAvoidUsingWriteHost  - scripts print coloured progress for the analyst on purpose
           PSUseShouldProcessForStateChangingFunctions - internal helper functions only
      3. Checks that every .kql file has the header fields and a "let lookback" line, because
         the hunting scripts depend on both.

.EXAMPLE
    ./tests/Test-RepoSyntax.ps1
#>
[CmdletBinding()]
param()

$root = Split-Path $PSScriptRoot -Parent
$psFiles = Get-ChildItem -Path $root -Recurse -Include *.ps1, *.psm1, *.psd1 -File
$failed = 0

Write-Host "== Parser: $($psFiles.Count) files ==" -ForegroundColor Cyan
foreach ($f in $psFiles) {
    $tokens = $null; $errors = $null
    [System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errors) | Out-Null
    if ($errors) {
        $failed++
        foreach ($e in $errors) { Write-Host ("  {0}:{1}  {2}" -f $f.Name, $e.Extent.StartLineNumber, $e.Message) -ForegroundColor Red }
    }
}

if (Get-Module -ListAvailable PSScriptAnalyzer) {
    Write-Host '== PSScriptAnalyzer ==' -ForegroundColor Cyan
    $issues = Invoke-ScriptAnalyzer -Path $root -Recurse -Severity Error, Warning `
              -ExcludeRule PSAvoidUsingWriteHost, PSUseShouldProcessForStateChangingFunctions
    $issues | Sort-Object ScriptName, Line | Format-Table Severity, ScriptName, Line, RuleName, Message -AutoSize -Wrap
    $failed += @($issues | Where-Object Severity -eq 'Error').Count
} else {
    Write-Host 'PSScriptAnalyzer not installed - skipping lint (Install-Module PSScriptAnalyzer -Scope CurrentUser).' -ForegroundColor Yellow
}

Write-Host '== KQL headers ==' -ForegroundColor Cyan
foreach ($k in Get-ChildItem -Path (Join-Path $root 'kql') -Recurse -Filter *.kql) {
    $t = Get-Content $k.FullName -Raw
    $missing = @('Title', 'Tables', 'MITRE', 'Description' | Where-Object { $t -notmatch "(?m)^//\s*$($_):" })
    if ($t -notmatch '(?m)^let lookback\s*=\s*\d+[dhm];') { $missing += 'let lookback' }
    if ($missing) { $failed++; Write-Host "  $($k.Name): missing $($missing -join ', ')" -ForegroundColor Red }
}

if ($failed) { Write-Host "`n$failed problem(s) found." -ForegroundColor Red; exit 1 }
Write-Host "`nAll checks passed." -ForegroundColor Green
