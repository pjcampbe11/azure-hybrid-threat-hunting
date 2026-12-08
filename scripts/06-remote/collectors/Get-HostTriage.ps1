#Requires -Version 5.1
<#
.SYNOPSIS
    Read-only Windows host triage collector. Writes ONE compressed JSON document to standard output.

.DESCRIPTION
    Designed to be shipped to a host by any remote execution channel and run there unchanged:
      * WinRM / PowerShell remoting   Invoke-RemoteTriage.ps1  (Invoke-Command -FilePath)
      * Azure VM Run Command          Invoke-AzVMTriage.ps1    (Set-AzVMRunCommand -ScriptLocalPath)
      * Defender for Endpoint live response  upload to the library, then "run Get-HostTriage.ps1"
    Because of that it has no dependencies, runs on Windows PowerShell 5.1, and writes nothing to
    disk on the target. It only reads.

    Sections collected (each wrapped in try/catch so one failure doesn't lose the rest):
      host           name, OS, boot time, domain, logged-on users
      processes      PID, parent PID, name, path, command line, owner, start time
      network        TCP connections in Listen/Established with the owning process
      services       non-Microsoft-path services, auto-start, with binary path
      tasks          scheduled tasks with their actions (command + arguments) and author
      runkeys        HKLM/HKCU Run, RunOnce, Winlogon Shell/Userinit, IFEO debuggers
      wmi            WMI event subscriptions (filters, consumers, bindings) - fileless persistence
      localadmins    members of the local Administrators group
      defender       Microsoft Defender AV state, exclusions (attackers add exclusions to hide tools)
      events         last N days of: 4624 (type 3/10), 4625, 4648, 4672, 4688, 4697, 4698, 4720,
                     4732, 1102 (log cleared), 7045 (service installed), 4104 (PowerShell script
                     block - only blocks with suspicious keywords, to keep size down)
      recentfiles    .exe/.dll/.ps1/.bat/.vbs/.js/.hta created in the window in user-writable paths

.PARAMETER Days
    Event and file lookback. Default 3.

.PARAMETER MaxEvents
    Cap per event ID so the output stays small enough for Run Command blobs. Default 300.
#>
[CmdletBinding()]
param(
    [int]$Days = 3,
    [int]$MaxEvents = 300
)

$ErrorActionPreference = 'SilentlyContinue'
$since = (Get-Date).AddDays(-$Days)
$out = [ordered]@{ collectorVersion = '1.0'; collectedUtc = (Get-Date).ToUniversalTime().ToString('o'); errors = @() }

function Invoke-Section([string]$Name, [scriptblock]$Body) {
    # Run one section; record the error message instead of failing the whole collection.
    try { $out[$Name] = & $Body } catch { $out.errors += "$Name : $($_.Exception.Message)" }
}

Invoke-Section 'host' {
    $os = Get-CimInstance Win32_OperatingSystem
    $cs = Get-CimInstance Win32_ComputerSystem
    [ordered]@{
        name     = $env:COMPUTERNAME
        domain   = $cs.Domain
        os       = $os.Caption
        build    = $os.BuildNumber
        lastBoot = $os.LastBootUpTime.ToUniversalTime().ToString('o')
        users    = @((Get-CimInstance Win32_LoggedOnUser | ForEach-Object { $_.Antecedent.Name } | Select-Object -Unique))
    }
}

Invoke-Section 'processes' {
    Get-CimInstance Win32_Process | ForEach-Object {
        $owner = $null
        $o = Invoke-CimMethod -InputObject $_ -MethodName GetOwner
        if ($o -and $o.User) { $owner = "$($o.Domain)\$($o.User)" }
        [ordered]@{
            pid = $_.ProcessId; ppid = $_.ParentProcessId; name = $_.Name; path = $_.ExecutablePath
            cmd = $_.CommandLine; owner = $owner
            start = if ($_.CreationDate) { $_.CreationDate.ToUniversalTime().ToString('o') } else { $null }
        }
    }
}

Invoke-Section 'network' {
    # Map PID -> name once instead of per connection.
    $names = @{}; Get-Process | ForEach-Object { $names[$_.Id] = $_.ProcessName }
    Get-NetTCPConnection -State Listen, Established | ForEach-Object {
        [ordered]@{
            state = "$($_.State)"; local = "$($_.LocalAddress):$($_.LocalPort)"; remote = "$($_.RemoteAddress):$($_.RemotePort)"
            pid = $_.OwningProcess; process = $names[[int]$_.OwningProcess]
        }
    }
}

Invoke-Section 'services' {
    Get-CimInstance Win32_Service | Where-Object {
        $_.PathName -and $_.PathName -notmatch '(?i)\\Windows\\(System32|SysWOW64|servicing)\\' -and $_.PathName -notmatch '(?i)\\Program Files'
    } | ForEach-Object { [ordered]@{ name = $_.Name; display = $_.DisplayName; state = $_.State; start = $_.StartMode; path = $_.PathName; account = $_.StartName } }
}

Invoke-Section 'tasks' {
    Get-ScheduledTask | Where-Object { $_.TaskPath -notmatch '^\\Microsoft\\' } | ForEach-Object {
        [ordered]@{
            path = "$($_.TaskPath)$($_.TaskName)"; state = "$($_.State)"; author = $_.Author
            actions = @($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() })
            principal = $_.Principal.UserId
        }
    }
}

Invoke-Section 'runkeys' {
    $keys = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
            'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run',
            'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce'
    $rows = foreach ($k in $keys) {
        $p = Get-ItemProperty -Path $k
        if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { [ordered]@{ key = $k; name = $_.Name; value = "$($_.Value)" } } }
    }
    $wl = Get-ItemProperty 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $rows += [ordered]@{ key = 'Winlogon'; name = 'Shell'; value = $wl.Shell }
    $rows += [ordered]@{ key = 'Winlogon'; name = 'Userinit'; value = $wl.Userinit }
    # Image File Execution Options "Debugger" hijacks (e.g. sethc.exe -> cmd.exe).
    Get-ChildItem 'HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' | ForEach-Object {
        $d = (Get-ItemProperty $_.PSPath).Debugger
        if ($d) { $rows += [ordered]@{ key = 'IFEO'; name = $_.PSChildName; value = $d } }
    }
    $rows
}

Invoke-Section 'wmi' {
    [ordered]@{
        filters   = @(Get-CimInstance -Namespace root\subscription -ClassName __EventFilter | ForEach-Object { [ordered]@{ name = $_.Name; query = $_.Query } })
        consumers = @(Get-CimInstance -Namespace root\subscription -ClassName __EventConsumer | ForEach-Object { [ordered]@{ name = $_.Name; class = $_.CimClass.CimClassName; cmd = $_.CommandLineTemplate; script = $_.ScriptText } })
        bindings  = @(Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding | ForEach-Object { [ordered]@{ filter = "$($_.Filter)"; consumer = "$($_.Consumer)" } })
    }
}

Invoke-Section 'localadmins' {
    # Get-LocalGroupMember can fail on orphaned SIDs; fall back to ADSI.
    try { @(Get-LocalGroupMember -Group Administrators -ErrorAction Stop | ForEach-Object { "$($_.Name)" }) }
    catch { @(([ADSI]"WinNT://./Administrators,group").psbase.Invoke('Members') | ForEach-Object { $_.GetType().InvokeMember('Name', 'GetProperty', $null, $_, $null) }) }
}

Invoke-Section 'defender' {
    $s = Get-MpComputerStatus; $p = Get-MpPreference
    [ordered]@{
        rtp = $s.RealTimeProtectionEnabled; tamper = $s.IsTamperProtected; amRunning = $s.AMRunningMode
        sigAgeDays = $s.AntivirusSignatureAge
        exclusionPath = @($p.ExclusionPath); exclusionProcess = @($p.ExclusionProcess); exclusionExtension = @($p.ExclusionExtension)
    }
}

Invoke-Section 'events' {
    $spec = @(
        @{ LogName = 'Security'; Id = 4624, 4625, 4648, 4672, 4688, 4697, 4698, 4720, 4732, 1102 },
        @{ LogName = 'System';   Id = 7045 },
        @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104 }
    )
    $suspicious = '(?i)(frombase64string|downloadstring|invoke-expression|iex\s|net\.webclient|-enc\s|amsi|reflection\.assembly|mimikatz|invoke-shellcode|bypass)'
    foreach ($sp in $spec) {
        foreach ($id in $sp.Id) {
            Get-WinEvent -FilterHashtable @{ LogName = $sp.LogName; Id = $id; StartTime = $since } -MaxEvents $MaxEvents | ForEach-Object {
                $msg = $_.Message
                if ($id -eq 4104 -and $msg -notmatch $suspicious) { return }   # keep only suspicious script blocks
                if ($id -eq 4624 -and $msg -notmatch 'Logon Type:\s+(3|10)\b') { return }  # network + RDP only
                [ordered]@{ log = $sp.LogName; id = $id; time = $_.TimeCreated.ToUniversalTime().ToString('o'); msg = $msg.Substring(0, [Math]::Min(1200, $msg.Length)) }
            }
        }
    }
}

Invoke-Section 'recentfiles' {
    $roots = @("$env:SystemDrive\Users", "$env:ProgramData", "$env:SystemRoot\Temp", "$env:SystemDrive\PerfLogs")
    foreach ($r in $roots) {
        Get-ChildItem -Path $r -Recurse -File -Force -Include *.exe, *.dll, *.ps1, *.bat, *.vbs, *.js, *.hta, *.scr -ErrorAction SilentlyContinue |
            Where-Object { $_.CreationTime -gt $since } | Select-Object -First 500 | ForEach-Object {
                [ordered]@{ path = $_.FullName; size = $_.Length; created = $_.CreationTime.ToUniversalTime().ToString('o'); sha256 = (Get-FileHash $_.FullName -Algorithm SHA256).Hash }
            }
    }
}

# One line of compressed JSON. Depth 6 is enough for every section above.
$out | ConvertTo-Json -Depth 6 -Compress
