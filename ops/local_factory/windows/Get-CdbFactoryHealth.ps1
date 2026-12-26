#Requires -Version 7.2
<#
.SYNOPSIS
  Read-only health check of the local automation computer.
.DESCRIPTION
  Looks at scheduled jobs, power and restarts, publisher runs, security state, secure connections, alerts, backups, disk
  and tools, and ends with a list of findings. It starts, stops, installs and changes nothing. The only file that it
  writes is its own report. It never prints the arguments of a job or the value of a variable, and it masks the user
  name, the computer name, mail and IP addresses and anything that looks like a key.
  tests/test_factory_health.py checks that only the reviewed commands are used.
#>
[CmdletBinding()]
param(
    [string]$Root = 'C:\CDB',
    [string]$Repo = 'C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM',
    [string]$HealthUrl = 'https://intel.cyberdudebivash.com/api/health',
    [int]$Days = 7,
    [string]$ReportDir = 'C:\CDB\tmp'
)
$ErrorActionPreference = 'Stop'
$Now = Get-Date
$Since = $Now.AddDays(-$Days)
$Lines = [Collections.Generic.List[string]]::new()
$Findings = [Collections.Generic.List[object]]::new()

function Say([string]$Text) { $Lines.Add($Text) }
function Find([string]$Level, [string]$Text) { $Findings.Add([pscustomobject]@{ Level = $Level; Text = $Text }) }
function Section([string]$SectionName, [scriptblock]$SectionBody) {
    Write-Host "Checking: $SectionName"
    Say ''
    Say "== $SectionName =="
    try { . $SectionBody } catch { Say "NOT CHECKED: $($_.Exception.Message)"; Find 'UNKNOWN' "$SectionName could not be checked completely" }
}
function Protect([string]$Text) {
    foreach ($Name in $env:USERNAME, $env:COMPUTERNAME) {
        if ($Name -and $Name.Length -gt 2) { $Text = $Text -replace "(?i)(?<![A-Za-z0-9])$([regex]::Escape($Name))(?![A-Za-z0-9])", '<name>' }
    }
    $Text = $Text -replace '(?i)\b[\w.+-]+@[\w-]+\.[\w.-]+', '<mail>'
    $Text = $Text -replace '\b\d{6,}:[\w-]{20,}', '<key>'
    $Text = $Text -replace '(?i)\b(token|secret|password|passwd|pwd|api[_-]?key|authorization|bearer)\b\s*[=:]\s*(?:bearer\s+)?\S+', '$1=<key>'
    $Text = $Text -replace '(?i)(\bbearer|(?<!\w)--?[\w-]*(?:token|secret|password|key))\s+\S+', '$1 <key>'
    $Text = $Text -replace '\b(?:sk|ghp|gho|ghs|github_pat|cfat|cfut|xox[a-z])[-_][\w-]{8,}', '<key>'
    $Text = $Text -replace '(?<![\w-])[A-Za-z0-9_-]{36,}(?![\w-])', '<key>'
    $Text -replace '\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b', '<address>'
}
function Ago($When) {
    if (-not $When -or ([datetime]$When).Year -lt 2001) { return 'never' }
    $Span = $Now - [datetime]$When
    if ($Span.TotalHours -lt 2) { "$([int]$Span.TotalMinutes) min ago" } elseif ($Span.TotalDays -lt 2) { "$([int]$Span.TotalHours) h ago" } else { "$([int]$Span.TotalDays) days ago" }
}
function Events([hashtable]$Filter) {
    # No match and a switched-off log both mean an empty list; access problems are reported.
    try { @(Get-WinEvent -FilterHashtable ($Filter + @{ StartTime = $Since }) -MaxEvents 2000) }
    catch { if ("$($_.FullyQualifiedErrorId)" -match 'NoMatchingEventsFound') { @() } else { throw } }
}
function Reg([string]$Path, [string]$Name) { (Get-ItemProperty -Path $Path -ErrorAction SilentlyContinue).$Name }
function Minutes([string]$Iso) { if ($Iso) { [Xml.XmlConvert]::ToTimeSpan($Iso).TotalMinutes } }

Section 'Rights' {
    $Admin = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
    Say "Elevated window: $Admin"
    if (-not $Admin) { Find 'UNKNOWN' 'The window was not elevated, so some jobs and settings can be missing' }
}

Section 'Computer' {
    $Os = Get-CimInstance Win32_OperatingSystem
    Say "Windows: $($Os.Caption) build $($Os.BuildNumber)"
    Say "Last start: $($Os.LastBootUpTime.ToString('s')) ($(Ago $Os.LastBootUpTime))"
    $Total = $Os.TotalVisibleMemorySize / 1MB; $Free = $Os.FreePhysicalMemory / 1MB
    Say ('Memory: {0:n1} GB, free {1:n1} GB' -f $Total, $Free)
    if ($Free / $Total -lt 0.1) { Find 'WARN' ('Only {0:n1} GB of memory is free' -f $Free) }
    Say "Processor load: $((Get-CimInstance Win32_Processor | Measure-Object LoadPercentage -Average).Average) %"
    Say "Battery present: $(@(Get-CimInstance Win32_Battery).Count -gt 0)"
    foreach ($Disk in Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3') {
        if (-not $Disk.Size) { continue }
        $Part = $Disk.FreeSpace / $Disk.Size
        Say ('Disk {0} {1:n0} GB, free {2:n0} GB ({3:p0})' -f $Disk.DeviceID, ($Disk.Size / 1GB), ($Disk.FreeSpace / 1GB), $Part)
        if ($Part -lt 0.05) { Find 'CRITICAL' "Disk $($Disk.DeviceID) is almost full" } elseif ($Part -lt 0.15) { Find 'WARN' "Disk $($Disk.DeviceID) has less than 15 % free" }
    }
}

Section 'Sleep and power' {
    foreach ($Item in @('SUB_SLEEP', 'STANDBYIDLE', 'Sleep after'), @('SUB_SLEEP', 'HIBERNATEIDLE', 'Hibernate after'), @('SUB_BUTTONS', 'LIDACTION', 'Closing the lid')) {
        $Hex = @(powercfg.exe /qh SCHEME_CURRENT $Item[0] $Item[1] | Select-String '0x[0-9a-fA-F]{8}\s*$' | ForEach-Object { [Convert]::ToInt64($_.Matches[0].Value.Trim(), 16) }) | Select-Object -Last 2
        if (@($Hex).Count -ne 2) { Say "$($Item[2]): not available"; continue }
        if ($Item[1] -eq 'LIDACTION') {
            $Lid = 'nothing', 'sleep', 'hibernate', 'shut down'
            Say "$($Item[2]): plugged in = $($Lid[$Hex[0]]), battery = $($Lid[$Hex[1]])"
            if ($Hex[0]) { Find 'WARN' "Closing the lid while plugged in makes the computer $($Lid[$Hex[0]])" }
        } else {
            $Show = { param($S) if ($S) { "$([int]($S / 60)) min" } else { 'never' } }
            Say "$($Item[2]): plugged in = $(& $Show $Hex[0]), battery = $(& $Show $Hex[1])"
            if ($Hex[0]) { Find 'CRITICAL' "$($Item[2]) $([int]($Hex[0] / 60)) min while plugged in: all jobs stop then" }
        }
    }
}

Section "Restarts and crashes, last $Days days" {
    $Power = Events @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41, 42, 506 }
    $Hard = @($Power | Where-Object Id -EQ 41); $Sleep = @($Power | Where-Object Id -EQ 42)
    Say "Stopped without a proper shutdown: $($Hard.Count); went to sleep: $($Sleep.Count); standby with the screen off: $(@($Power | Where-Object Id -EQ 506).Count)"
    foreach ($Event in $Hard | Select-Object -First 5) { Say "  hard stop, back at $($Event.TimeCreated.ToString('s'))" }
    if ($Hard.Count) { Find 'WARN' "$($Hard.Count) stop(s) without a proper shutdown" }
    if ($Sleep.Count) { Find 'WARN' "The computer went to sleep $($Sleep.Count) time(s)" }
    $Boots = @(Events @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-General'; Id = 12 })
    Say "Starts: $($Boots.Count)"
    foreach ($Event in $Boots | Select-Object -First 8) { Say "  started $($Event.TimeCreated.ToString('s'))" }
    $Crash = @(Events @{ LogName = 'Application'; ProviderName = 'Application Error'; Id = 1000 } | Where-Object { $_.Properties.Count } | Group-Object { [string]$_.Properties[0].Value } | Sort-Object Count -Descending)
    foreach ($Group in $Crash | Select-Object -First 8) { Say "  program crash: $($Group.Name) x$($Group.Count)" }
    foreach ($Group in $Crash | Where-Object Name -Match '^(python|pwsh|powershell|node|git)') { Find 'WARN' "$($Group.Name) crashed $($Group.Count) time(s)" }
}

Section 'Windows updates' {
    $Pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
    Say "Restart waiting: $Pending"
    if ($Pending) { Find 'WARN' 'Windows is waiting for a restart and can choose the time itself' }
    $Ux = 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\UX\Settings'
    Say "Active hours: $(Reg $Ux 'ActiveHoursStart') to $(Reg $Ux 'ActiveHoursEnd')"
    $Fix = Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn | Select-Object -Last 1
    Say "Newest update: $($Fix.HotFixID) ($(Ago $Fix.InstalledOn))"
    if ($Fix -and ($Now - $Fix.InstalledOn).TotalDays -gt 45) { Find 'WARN' 'No Windows update in the last 45 days' }
}

$Scripts = @{}
Section 'Scheduled jobs' {
    $Tasks = @(Get-ScheduledTask | Where-Object { $_.TaskName -match '^(CDB|SENTINEL)' } | Sort-Object TaskName)
    if (-not $Tasks.Count) { Find 'CRITICAL' 'No CDB or SENTINEL job was found'; return }
    $Off = @($Tasks | Where-Object { "$($_.State)" -eq 'Disabled' })
    Say "$($Tasks.Count) jobs, $($Off.Count) switched off"
    foreach ($Task in $Tasks) {
        $Info = $Task | Get-ScheduledTaskInfo
        $Set = $Task.Settings
        $Logon = "$($Task.Principal.LogonType)"
        $Every = @($Task.Triggers | ForEach-Object { Minutes $_.Repetition.Interval } | Where-Object { $_ } | Sort-Object)[0]
        $Kinds = @($Task.Triggers | ForEach-Object { "$($_.CimClass.CimClassName)" -replace '^MSFT_Task|Trigger$' }) -join '+'
        $Code = [int64]$Info.LastTaskResult
        $On = "$($Task.State)" -ne 'Disabled'
        Say ''
        Say "$($Task.TaskName) | $($Task.State) | every $(if ($Every) { "$Every min" } else { '-' }) | last $(Ago $Info.LastRunTime) result $Code (0x$('{0:X}' -f $Code)) | missed $($Info.NumberOfMissedRuns)"
        Say "   sign-in=$Logon rights=$($Task.Principal.RunLevel) triggers=$Kinds catch-up=$($Set.StartWhenAvailable) wake=$($Set.WakeToRun) blocked-on-battery=$($Set.DisallowStartIfOnBatteries) limit=$($Set.ExecutionTimeLimit) retries=$($Set.RestartCount)"
        foreach ($Action in $Task.Actions) {
            foreach ($Match in [regex]::Matches("$($Action.Execute) $($Action.Arguments)", '(?i)[a-z]:\\[^"''|<>*?;:=]+?\.(?:ps1|py|cmd|bat|mjs|cjs|js|vbs|exe)(?![\w.])')) {
                $File = $Match.Value; $There = Test-Path -LiteralPath $File
                Say "   file: $File$(if (-not $There) { '  MISSING' })"
                if (-not $There -and $On) { Find 'CRITICAL' "$($Task.TaskName) uses a file that is not there: $File" }
                if ($File -notmatch '\.exe$' -and $On) { $Scripts[$File.ToLowerInvariant()] = @($Scripts[$File.ToLowerInvariant()]) + $Task.TaskName | Where-Object { $_ } }
            }
        }
        if (-not $On) { continue }
        # 0x41300-0x41303 and 0x41325: ready, running, disabled, not yet run, queued
        if ($Code -ne 0 -and $Code -notin 267008, 267009, 267010, 267011, 267045) { Find 'WARN' "$($Task.TaskName) ended with code $Code (0x$('{0:X}' -f $Code)) $(Ago $Info.LastRunTime)" }
        if ($Every -and ($Now - [datetime]$Info.LastRunTime).TotalMinutes -gt 2 * $Every + 10) { Find 'CRITICAL' "$($Task.TaskName) should run every $Every min but last ran $(Ago $Info.LastRunTime)" }
        if (-not $Every -and -not $Info.NextRunTime -and $Kinds -notmatch 'Boot|Logon|Event') { Say '   no next run: starts only when something else starts it' }
        if ($Every) {
            if ($Logon -match '^Interactive$') { Find 'WARN' "$($Task.TaskName) stops when you sign out or the computer restarts" }
            if (-not $Set.StartWhenAvailable) { Find 'INFO' "$($Task.TaskName) does not catch up after a missed run" }
            if ($Set.DisallowStartIfOnBatteries) { Find 'INFO' "$($Task.TaskName) does not start on battery" }
        }
    }
    foreach ($Task in $Off) { Find 'INFO' "$($Task.TaskName) is switched off" }
    Say ''
    foreach ($Script in $Scripts.Keys | Sort-Object) { if (@($Scripts[$Script]).Count -gt 1) { Say "Same script in several jobs: $Script = $($Scripts[$Script] -join ', ')"; Find 'INFO' "Several jobs use $(($Script -split '\\')[-1]): $($Scripts[$Script] -join ', ')" } }
}

Section "Publisher runs, last $Days days" {
    $Log = Join-Path $Root 'ops\logs\p0_autopilot.log'
    $Runs = @(foreach ($Line in Get-Content -LiteralPath $Log -Tail 40000) {
            if ($Line -match '^\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ)\] (START|DONE|FATAL|SKIP)\b(.*)') {
                $At = [datetime]::Parse($Matches[1], [cultureinfo]::InvariantCulture, 'AdjustToUniversal')
                if ($At -ge $Since.ToUniversalTime()) { [pscustomobject]@{ At = $At; Kind = $Matches[2]; Rest = $Matches[3] } }
            }
        })
    foreach ($Kind in 'START', 'DONE', 'SKIP', 'FATAL') { Say "${Kind}: $(@($Runs | Where-Object Kind -EQ $Kind).Count)" }
    foreach ($Run in $Runs | Where-Object Kind -EQ 'FATAL' | Select-Object -Last 5) { $Text = $Run.Rest.Trim(); Say "  FATAL $($Run.At.ToString('s'))Z $($Text.Substring(0, [math]::Min(200, $Text.Length)))" }
    $Done = @($Runs | Where-Object Kind -EQ 'DONE' | Sort-Object At)
    if (-not $Done.Count) { Find 'CRITICAL' "The publisher finished no run in $Days days"; return }
    $Gaps = @(for ($I = 1; $I -lt $Done.Count; $I++) { [pscustomobject]@{ From = $Done[$I - 1].At; Hours = ($Done[$I].At - $Done[$I - 1].At).TotalHours } })
    $Gaps += [pscustomobject]@{ From = $Done[-1].At; Hours = ($Now.ToUniversalTime() - $Done[-1].At).TotalHours }
    foreach ($Gap in $Gaps | Where-Object Hours -GT 1.5 | Sort-Object Hours -Descending | Select-Object -First 8) { Say ('  no finished run for {0:n1} h from {1}Z' -f $Gap.Hours, $Gap.From.ToString('s')) }
    $Stale = @($Gaps | Where-Object Hours -GT 6).Count; $Fatal = @($Runs | Where-Object Kind -EQ 'FATAL').Count
    if ($Stale) { Find 'CRITICAL' "$Stale time(s) with more than 6 h between finished publisher runs" }
    if ($Fatal) { Find 'WARN' "$Fatal publisher run(s) ended with FATAL" }
}

Section 'Security' {
    $Smart = Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Policy' 'VerifiedAndReputablePolicyState'
    Say "Smart App Control: $(switch ($Smart) { 0 { 'off' } 1 { 'on' } 2 { 'evaluation' } default { 'not available' } })"
    $Blocked = @(Events @{ LogName = 'Microsoft-Windows-CodeIntegrity/Operational'; Id = 3077 } | ForEach-Object { if ($_.Message -match '(?s)attempted to load\s+(\S.*?\.(?:exe|dll|node|sys|pyd))') { ($Matches[1] -split '\\')[-1] } } | Group-Object | Sort-Object Count -Descending)
    foreach ($Group in $Blocked | Select-Object -First 12) { Say "  blocked by Windows: $($Group.Name) x$($Group.Count)" }
    if ($Blocked.Count) { Find 'WARN' "Windows blocked $($Blocked.Count) different unsigned program file(s): $(($Blocked.Name | Select-Object -First 5) -join ', ')" }
    $Defender = Get-MpComputerStatus
    Say "Defender: real-time=$($Defender.RealTimeProtectionEnabled) tamper=$($Defender.IsTamperProtected) definitions $($Defender.AntivirusSignatureAge) day(s) old"
    if (-not $Defender.RealTimeProtectionEnabled) { Find 'CRITICAL' 'Defender real-time protection is off' }
    if ($Defender.AntivirusSignatureAge -gt 3) { Find 'WARN' "Defender definitions are $($Defender.AntivirusSignatureAge) days old" }
    $Threats = @(Get-MpThreatDetection | Where-Object { $_.InitialDetectionTime -ge $Since }); Say "Defender detections: $($Threats.Count)"
    if ($Threats.Count) { Find 'WARN' "$($Threats.Count) Defender detection(s): look at Protection history" }
    foreach ($Wall in Get-NetFirewallProfile) { Say "Firewall $($Wall.Name): $($Wall.Enabled)"; if ("$($Wall.Enabled)" -ne 'True') { Find 'WARN' "Firewall is off for $($Wall.Name) networks" } }
}

Section 'Disk encryption' {
    $Volume = Get-CimInstance -Namespace 'root\cimv2\Security\MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume | Where-Object DriveLetter -EQ $env:SystemDrive
    Say "System disk protected: $($Volume.ProtectionStatus -eq 1)"
    if ($Volume.ProtectionStatus -ne 1) { Find 'WARN' 'The system disk is not encrypted, and this computer holds production keys' }
}

Section 'Secure connections' {
    try { $Code = (Invoke-WebRequest -Uri $HealthUrl -TimeoutSec 20 -UserAgent 'cdb-factory-health/1').StatusCode; Say "Windows TLS: works ($Code)" }
    catch { $Text = $_.Exception; while ($Text.InnerException) { $Text = $Text.InnerException }; Say "Windows TLS: FAILS ($($Text.Message))"; Find 'WARN' 'Secure connections made by Windows itself fail; Python and Node may still work' }
    $Suites = @(Get-TlsCipherSuite)
    Say "Cipher suites: $($Suites.Count), TLS 1.3: $(@($Suites | Where-Object Name -Match '^TLS_(AES|CHACHA)').Count)"
    Say "Cipher or curve policy set: $(Test-Path 'HKLM:\SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002')"
    Say "Curves: $((Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\SSL\00010002' 'EccCurves') -join ', ')"
    Say "FIPS mode: $(Reg 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy' 'Enabled')"
    $Base = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL'
    foreach ($Kind in 'Protocols', 'Ciphers', 'Hashes', 'KeyExchangeAlgorithms') {
        foreach ($Key in Get-ChildItem -Path "$Base\$Kind" -Recurse -ErrorAction SilentlyContinue) {
            $Value = Get-ItemProperty -Path $Key.PSPath
            if ($null -ne $Value.Enabled -or $null -ne $Value.DisabledByDefault) { Say "  changed: $($Key.Name -replace '^.*SCHANNEL\\') Enabled=$($Value.Enabled) DisabledByDefault=$($Value.DisabledByDefault)" }
        }
    }
    $Ask = "import sys,urllib.request as u; print(u.urlopen(u.Request(sys.argv[1],headers={'User-Agent':'cdb-factory-health/1'}),timeout=20).status)"
    $Python = python -I -c $Ask $HealthUrl 2>&1 | Select-Object -Last 1
    Say "Python TLS: $Python"; if ("$Python" -ne '200') { Find 'CRITICAL' 'Python cannot reach the live site' }
    $Node = node -e "fetch(process.argv[1],{signal:AbortSignal.timeout(20000)}).then(r=>console.log(r.status),e=>console.log(e.message))" $HealthUrl 2>&1 | Select-Object -Last 1
    Say "Node TLS: $Node"; if ("$Node" -ne '200') { Find 'WARN' 'Node cannot reach the live site' }
}

Section 'Clock' {
    $Offset = python -I -c "import sys,time,email.utils as e,urllib.request as u; r=u.urlopen(u.Request(sys.argv[1],headers={'User-Agent':'cdb-factory-health/1'}),timeout=20); print(round(time.time()-e.parsedate_to_datetime(r.headers['Date']).timestamp()))" $HealthUrl 2>&1 | Select-Object -Last 1
    Say "Difference from the live site: $Offset s"
    if ("$Offset" -match '^-?\d+$' -and [math]::Abs([int]$Offset) -gt 30) { Find 'WARN' "The clock is $Offset seconds off" }
    Say "Time service: $((Get-Service W32Time).Status) / $((Get-Service W32Time).StartType)"
}

Section 'Alerts' {
    # Only "set" or "not set". A job that runs under another account can have its own variables.
    $Ready = foreach ($Name in 'TELEGRAM_OPS_BOT_TOKEN', 'TELEGRAM_OPS_CHAT_ID') {
        $Set = [bool]([Environment]::GetEnvironmentVariable($Name, 'Machine') -or [Environment]::GetEnvironmentVariable($Name, 'User'))
        Say "${Name}: $(if ($Set) { 'set' } else { 'not set' })"; $Set
    }
    if ($Ready -contains $false) { Find 'CRITICAL' 'The alert channel is not set up for this account, so a failure may not reach you' }
}

Section 'Backups and disk use' {
    $Backups = @(Get-ChildItem -Path (Join-Path $Root 'ops\backups') -Directory -Recurse -Depth 1 -ErrorAction SilentlyContinue | Sort-Object LastWriteTime)
    Say "Backup folders: $($Backups.Count), newest $(if ($Backups.Count) { Ago $Backups[-1].LastWriteTime } else { 'none' })"
    Find 'INFO' 'The backups found are on this computer. Whether a copy exists elsewhere cannot be seen from here'
    $Clock = [Diagnostics.Stopwatch]::StartNew()
    $Option = [IO.EnumerationOptions]@{ RecurseSubdirectories = $true; IgnoreInaccessible = $true; AttributesToSkip = 'ReparsePoint' }
    foreach ($Folder in Get-ChildItem -LiteralPath $Root -Directory) {
        $Bytes = 0L; $Count = 0; $Cut = ''; $End = $Clock.Elapsed.TotalSeconds + 8
        foreach ($File in $Folder.EnumerateFiles('*', $Option)) { $Bytes += $File.Length; $Count++; if ($Count % 500 -eq 0 -and $Clock.Elapsed.TotalSeconds -gt $End) { $Cut = ' or more (counting stopped)'; break } }
        Say ('  {0}: {1:n1} GB, {2} files{3}' -f $Folder.Name, ($Bytes / 1GB), $Count, $Cut)
        if ($Folder.Name -eq 'tmp' -and $Bytes -gt 5GB) { Find 'INFO' ('Temporary files use {0:n1} GB' -f ($Bytes / 1GB)) }
    }
}

Section 'Code folder and tools' {
    $env:GIT_NO_LAZY_FETCH = '1'; $env:GIT_TERMINAL_PROMPT = '0'    # for this process only: no network, no questions
    Say "Commit: $(git -C $Repo --no-optional-locks rev-parse --short=12 HEAD 2>&1 | Select-Object -Last 1), branch $(git -C $Repo --no-optional-locks rev-parse --abbrev-ref HEAD 2>&1 | Select-Object -Last 1)"
    $Changed = @(git -C $Repo --no-optional-locks status --porcelain --untracked-files=no 2>$null)
    Say "Changed files in the code folder: $($Changed.Count)"
    Say "PowerShell $($PSVersionTable.PSVersion)"
    foreach ($Tool in 'python', 'node', 'git') { Say "${Tool}: $(& $Tool --version 2>&1 | Select-Object -Last 1)" }
}

$Order = 'CRITICAL', 'WARN', 'UNKNOWN', 'INFO'
$Head = @("CDB FACTORY HEALTH CHECK v1, $($Now.ToUniversalTime().ToString('s'))Z, read-only", '', '== Findings ==')
foreach ($Level in $Order) { foreach ($Item in $Findings | Where-Object Level -EQ $Level) { $Head += "[$Level] $($Item.Text)" } }
$Counts = ($Order | ForEach-Object { $Level = $_; "$Level=$(@($Findings | Where-Object Level -EQ $Level).Count)" }) -join ' '
$Text = Protect ((($Head + $Lines) -join "`n") + "`n")
$Report = Join-Path $ReportDir "factory-health-$($Now.ToString('yyyyMMdd-HHmmss')).txt"
Set-Content -LiteralPath $Report -Value $Text -Encoding utf8
Write-Host ''
Write-Host (Protect ($Head -join "`n"))
Write-Host ''
Write-Host "HEALTH CHECK DONE. Nothing was changed. $Counts"
Write-Host "Report: $Report"
