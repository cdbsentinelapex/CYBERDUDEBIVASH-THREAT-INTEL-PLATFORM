<#
.SYNOPSIS
  READ-ONLY snapshot of every process plus the CDB-APEX-* scheduled-task definitions, for process-lifecycle diagnosis.

.DESCRIPTION
  Emits one JSON document (schema cdb_process_inventory_raw/1) that `cli.py proc-inventory` classifies (parent/ancestry, age, orphan evidence,
  start cadence per command-line fingerprint, task overlap/lifetime findings).

  This script ONLY READS. It does not terminate, signal, start, stop, enable, disable or modify any process or task, and it never reads environment
  variables. Command lines are secret-scrubbed and truncated here and again by the classifier. Processes owned by other users may show no command
  line unless you run it with rights to read them; the classifier then marks them COMMAND_LINE_UNAVAILABLE instead of guessing.

  The active R14 intelligence generation is never touched: nothing here can touch any process.

.PARAMETER OutFile          Write the JSON to this path (UTF-8, no BOM) instead of stdout.
.PARAMETER MaxCommandLine   Truncate each command line to this many characters (default 400).
.EXAMPLE
  powershell -NoProfile -File .\Get-CdbProcessInventory.ps1 -OutFile C:\CDB\diag\cdb-proc-raw.json
  python -I -B ops\local_factory\cli.py proc-inventory --input C:\CDB\diag\cdb-proc-raw.json
#>
[CmdletBinding()]
param(
    [string]$OutFile = '',
    [ValidateRange(80, 2000)] [int]$MaxCommandLine = 400
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'

function ConvertTo-UtcIso($d) {
    if ($d -and $d.Year -gt 2000) { return $d.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
    return $null
}
function Get-Prop($o, [string]$n) {
    if ($null -ne $o -and $o.PSObject.Properties[$n]) { return $o.PSObject.Properties[$n].Value }
    return $null
}
function Hide-Secrets($s) {
    if ([string]::IsNullOrEmpty($s)) { return $null }
    $s = [regex]::Replace([string]$s, '(?i)(api[_-]?key|secret|token|password|passwd|authorization)(\s*[=:]\s*)(\S+)', '$1$2[REDACTED]')
    $s = [regex]::Replace($s, '(?i)bearer\s+\S+', 'Bearer [REDACTED]')
    if ($s.Length -gt $MaxCommandLine) { $s = $s.Substring(0, $MaxCommandLine) }
    return $s
}

$procs = @(Get-CimInstance -ClassName Win32_Process | ForEach-Object {
    [pscustomobject]@{
        pid     = [int]$_.ProcessId
        ppid    = [int]$_.ParentProcessId
        name    = [string]$_.Name
        created = (ConvertTo-UtcIso (Get-Prop $_ 'CreationDate'))
        cmd     = (Hide-Secrets (Get-Prop $_ 'CommandLine'))
    }
})

$tasks = @(Get-ScheduledTask | Where-Object { $_.TaskName -like 'CDB-APEX-*' } | ForEach-Object {
    $t = $_
    $i = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath
    [pscustomobject]@{
        name      = [string]$t.TaskName
        state     = [string]$t.State
        enabled   = [bool]$t.Settings.Enabled
        principal = [pscustomobject]@{ user = [string]$t.Principal.UserId; logon = [string]$t.Principal.LogonType; run_level = [string]$t.Principal.RunLevel }
        settings  = [pscustomobject]@{
            multiple_instances   = [string]$t.Settings.MultipleInstances
            execution_time_limit = [string]$t.Settings.ExecutionTimeLimit
            restart_count        = [int]$t.Settings.RestartCount
            restart_interval     = [string]$t.Settings.RestartInterval
        }
        actions   = @($t.Actions | ForEach-Object {
            [pscustomobject]@{ execute = [string](Get-Prop $_ 'Execute'); arguments = (Hide-Secrets (Get-Prop $_ 'Arguments')); working_directory = [string](Get-Prop $_ 'WorkingDirectory') }
        })
        triggers  = @($t.Triggers | ForEach-Object {
            $rep = Get-Prop $_ 'Repetition'
            [pscustomobject]@{ kind = [string]$_.CimClass.CimClassName; enabled = [bool](Get-Prop $_ 'Enabled'); repetition_interval = $(if ($rep) { [string](Get-Prop $rep 'Interval') } else { $null }) }
        })
        last_run    = (ConvertTo-UtcIso $i.LastRunTime)
        last_result = [int64]$i.LastTaskResult
        next_run    = (ConvertTo-UtcIso $i.NextRunTime)
    }
})

$doc = [pscustomobject]@{
    schema       = 'cdb_process_inventory_raw/1'
    collected_at = (ConvertTo-UtcIso (Get-Date))
    host         = [string][System.Net.Dns]::GetHostName()
    processes    = $procs
    tasks        = $tasks
}
$json = ConvertTo-Json -InputObject $doc -Depth 8 -Compress
if ($OutFile) {
    [System.IO.File]::WriteAllText($OutFile, $json, (New-Object System.Text.UTF8Encoding($false)))
    "WROTE $OutFile ($($procs.Count) processes, $($tasks.Count) tasks)"
} else {
    $json
}
