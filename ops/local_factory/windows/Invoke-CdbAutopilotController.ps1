<#
.SYNOPSIS
  CYBERDUDEBIVASH SENTINEL APEX local autopilot controller: a READ-ONLY, fail-closed observer.

.DESCRIPTION
  Evaluates the local automation factory every run and writes ONE status document plus one log line. It never
  publishes, never lifts or edits a hold, never deletes a backup and never reads or prints a credential.

  Contract (pinned by tests/test_local_autopilot_controller_contract.py, documented in
  docs/ops/AUTOPILOT_CONTROLLER_AND_SLA_403_HANDOFF.md):

  * HOLD.json is only ever READ (-HoldFile). A missing, unreadable or different hold is an alert, never a fix.
  * It does NOT write <Repo>\dist\deployment_manifest.json. That filename belongs to scripts/build_dist_artifact.py
    (schema sentinel_apex_deployment_manifest_v1); an earlier controller overwrote it with a foreign document, which
    scripts/p0_pages_report_parity_preflight.py reports as PAGES_MANIFEST_INVALID / FOREIGN_ARTIFACT_LIST_SCHEMA.
    The artifact digest goes to <StateDir>\hold_artifact_digest.json (schema cdb_hold_artifact_digest/1).
  * A failing git is an alert (REPO_GIT_FAILED), never "clean". Every alert carries a stable Code and a Class.
  * Status/digest/index files are written atomically (temp file, flush to disk, replace) with deterministic key order.
  * Dirty-tree snapshots are content-fingerprinted: an unchanged tree is not re-copied (idempotent).
  * The single-writer lock is created exclusively (CreateNew); the scheduler's IgnoreNew policy remains the primary guard.
  * Exit 0 = the evaluation completed (GREEN or ALERT are DATA, read controller_status.json). Exit 1 = the controller
    itself failed; it still writes status AUTOPILOT_CONTROLLER_ERROR so a stale GREEN can never be mistaken for health.

.PARAMETER HoldFile
  Path of the active HOLD.json (<StateDir>\HOLD.json of the portable pipeline). Empty = the direct hold check is
  reported in checks_skipped instead of being guessed.
.PARAMETER SkipScheduledTasks
  Skip the Windows Task Scheduler checks (dry runs and tests on a non-Windows host).
.PARAMETER StateDir
  Defaults to <OpsRoot>\state. Point -StateDir/-LogDir at a temp folder for a side-by-side dry run.
#>
[CmdletBinding()]
param(
  [string]$Repo     = 'C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM',
  [string]$OpsRoot  = 'C:\CDB\ops',
  [string]$StateDir = '',
  [string]$LogDir   = '',
  [string]$HoldId   = 'hold-20261219T165613Z-3f6f547e',
  [string]$HoldFile = '',
  [int]$PulseMaxAgeSeconds = 3600,
  [int]$SlaMaxAgeSeconds   = 3600,
  [switch]$SkipScheduledTasks
)

$ErrorActionPreference = 'Stop'
$ControllerVersion = '2.0.0'
if (-not $StateDir) { $StateDir = Join-Path $OpsRoot 'state' }
if (-not $LogDir)   { $LogDir   = Join-Path $OpsRoot 'logs' }
$LockDir      = Join-Path $OpsRoot 'locks'
$LockPath     = Join-Path $LockDir 'cdb_controller.lock'
$SnapshotRoot = Join-Path $OpsRoot 'backups\controller_snapshots'
$StatusPath   = Join-Path $StateDir 'controller_status.json'
$LogPath      = Join-Path $LogDir 'autopilot_controller.log'
$CoreTasks    = @('CDB-Edge-Canary', 'CDB-APEX-FACTORY-CYCLE-V1', 'CDB-Factory-Autopilot-Daemon', 'CDB-P0-Autopilot')
# name -> code prefix; max_age_minutes and ok_results come from config/factory/jobs.json (watched_tasks) when present.
$IngestTasks  = @{ 'CDB-APEX-NVD-INGEST-V1' = @{ Prefix = 'NVD_INGEST'; MaxAgeMinutes = 240 }; 'CDB-APEX-KEV-DELTA-V1' = @{ Prefix = 'KEV_DELTA'; MaxAgeMinutes = 480 } }
$DigestTargets = @('api\feed.json', 'api\v1\intel\apex.json', 'api\v1\intel\latest.json', 'api\v1\intel\manifest.json', 'api\v1\intel\top10.json', 'feed.json', 'reports\public_api_sanitization_audit.json')

# Alert registry (single source for Class / Severity / legacy Kind). Every Add-Alert code must be listed here.
# 'Code' = @(Class, Severity, LegacyKind)  -- LegacyKind preserves the v1 controller_status.json "Kind" values.
$AlertRegistry = @{
  'CONTROLLER_INTERNAL_ERROR' = @('CONTROLLER', 'critical', 'CONTROLLER_ERROR')
  'DAEMON_STDERR_NONEMPTY'    = @('CONTROLLER', 'warn',     'DAEMON_STDERR')
  'TASK_MISSING'              = @('TASK',       'critical', 'TASK_MISSING')
  'TASK_NOT_READY'            = @('TASK',       'critical', 'TASK_STATE')
  'TASK_EXIT_NONZERO'         = @('TASK',       'critical', 'TASK_EXIT')
  'TASK_MISSED_RUNS'          = @('TASK',       'warn',     'TASK_MISSED')
  'NVD_INGEST_EXIT_NONZERO'   = @('STALE_DATA', 'critical', 'TASK_EXIT')
  'NVD_INGEST_STALE'          = @('STALE_DATA', 'critical', 'TASK_STALE')
  'KEV_DELTA_EXIT_NONZERO'    = @('STALE_DATA', 'critical', 'TASK_EXIT')
  'KEV_DELTA_STALE'           = @('STALE_DATA', 'critical', 'TASK_STALE')
  'SLA_STATUS_MISSING'        = @('SLA',        'critical', 'SLA_GATE')
  'SLA_STATUS_STALE'          = @('SLA',        'critical', 'SLA_GATE')
  'SLA_GATE_FAILED'           = @('SLA',        'critical', 'SLA_GATE')
  'SLA_HEARTBEAT_AUTH_403'    = @('AUTH',       'critical', 'SLA_GATE')
  'HOLD_FILE_ABSENT'          = @('HOLD',       'critical', 'HOLD_GATE')
  'HOLD_FILE_UNREADABLE'      = @('HOLD',       'critical', 'HOLD_GATE')
  'HOLD_ID_MISMATCH'          = @('HOLD',       'critical', 'HOLD_GATE')
  'HOLD_PULSE_MISSING'        = @('HOLD',       'critical', 'HOLD_GATE')
  'HOLD_PULSE_INACTIVE'       = @('HOLD',       'critical', 'HOLD_GATE')
  'HOLD_PULSE_UNPINNED'       = @('HOLD',       'critical', 'HOLD_GATE')
  'HOLD_PULSE_STALE'          = @('HOLD',       'critical', 'HOLD_GATE')
  'PARITY_TELEMETRY_MISSING'  = @('PARITY',     'critical', 'PARITY_SKEW')
  'PARITY_SKEW'               = @('PARITY',     'critical', 'PARITY_SKEW')
  'FOREIGN_DIST_MANIFEST'     = @('PARITY',     'critical', 'PARITY_SKEW')
  'REPO_GIT_FAILED'           = @('REPO',       'critical', 'DIRTY_DRIFT')
  'DIRTY_DRIFT'               = @('REPO',       'warn',     'DIRTY_DRIFT')
}
$Alerts = [System.Collections.Generic.List[object]]::new()
$Skipped = [System.Collections.Generic.List[string]]::new()

function Add-Alert {
  param([Parameter(Mandatory)][string]$Code, [Parameter(Mandatory)][string]$Target, [string]$Detail = '')
  $reg = $AlertRegistry[$Code]
  if (-not $reg) { throw "unregistered alert code: $Code" }
  if ($Detail.Length -gt 300) { $Detail = $Detail.Substring(0, 300) }
  $Alerts.Add([ordered]@{ Code = $Code; Class = $reg[0]; Severity = $reg[1]; Kind = $reg[2]; Target = $Target; Detail = $Detail })
}

function Write-CdbJsonAtomic {
  param([Parameter(Mandatory)][string]$TargetPath, [Parameter(Mandatory)]$Payload, [int]$Depth = 6)
  if ([string]::IsNullOrWhiteSpace($TargetPath)) { throw 'TargetPath is empty' }
  $dir = [System.IO.Path]::GetDirectoryName($TargetPath)
  if ($dir -and -not [System.IO.Directory]::Exists($dir)) { [System.IO.Directory]::CreateDirectory($dir) | Out-Null }
  $tmp = "$TargetPath.tmp.$PID"
  try {
    $json  = ConvertTo-Json -InputObject $Payload -Depth $Depth
    $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($json)
    $fs = [System.IO.File]::Open($tmp, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    try { $fs.Write($bytes, 0, $bytes.Length); $fs.Flush($true) } finally { $fs.Dispose() }
    [System.IO.File]::Move($tmp, $TargetPath, $true)
  } finally {
    if ([System.IO.File]::Exists($tmp)) { [System.IO.File]::Delete($tmp) }
  }
}

function Read-JsonOrNull {
  param([Parameter(Mandatory)][string]$Path)
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
  try { return (Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json) } catch { return $null }
}

function ConvertTo-UtcOrNull {
  # ConvertFrom-Json may already hand back a [DateTime]; otherwise parse an ISO-8601 string. Null = unparsable (fail closed).
  param($Value)
  if ($Value -is [DateTime]) { return $Value.ToUniversalTime() }
  if ($null -eq $Value) { return $null }
  $dt = [DateTime]::MinValue
  $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal -bor [System.Globalization.DateTimeStyles]::AdjustToUniversal
  if ([DateTime]::TryParse([string]$Value, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$dt)) { return $dt }
  return $null
}

# -- single-writer lock (exclusive create; stale = owner process gone or older than MaxAge) ---------------------------------
function Test-LockStale {
  param([string]$Path, [int]$MaxAgeSeconds)
  try {
    $meta = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    $proc = Get-Process -Id ([int]$meta.pid) -ErrorAction SilentlyContinue
    $age  = ([DateTime]::UtcNow - (ConvertTo-UtcOrNull $meta.started_utc)).TotalSeconds
    return (-not $proc) -or ($age -gt $MaxAgeSeconds)
  } catch {
    # unreadable: a lock still being written by its creator is seconds old; an old unreadable one is debris
    $mtime = (Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue).LastWriteTimeUtc
    return ($null -ne $mtime) -and (([DateTime]::UtcNow - $mtime).TotalSeconds -gt 60)
  }
}

function Enter-ControllerLock {
  param([string]$Path, [int]$MaxAgeSeconds = 900)
  [System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($Path)) | Out-Null
  for ($attempt = 0; $attempt -lt 2; $attempt++) {
    try {
      $fs = [System.IO.File]::Open($Path, [System.IO.FileMode]::CreateNew, [System.IO.FileAccess]::Write, [System.IO.FileShare]::Read)
      try {
        $meta  = ConvertTo-Json -InputObject ([ordered]@{ pid = $PID; started_utc = [DateTime]::UtcNow.ToString('o'); machine = $env:COMPUTERNAME }) -Compress
        $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($meta)
        $fs.Write($bytes, 0, $bytes.Length); $fs.Flush($true)
      } finally { $fs.Dispose() }
      return $true
    } catch [System.IO.IOException] {
      if ($attempt -gt 0) { return $false }
      if (-not (Test-LockStale -Path $Path -MaxAgeSeconds $MaxAgeSeconds)) { return $false }
      $debris = "$Path.stale.$PID"
      try { [System.IO.File]::Move($Path, $debris) } catch { return $false }   # another instance won the takeover
      Remove-Item -LiteralPath $debris -Force -ErrorAction SilentlyContinue
    }
  }
  return $false
}

function Exit-ControllerLock {
  param([string]$Path)
  try {
    $meta = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
    if ([int]$meta.pid -eq $PID) { Remove-Item -LiteralPath $Path -Force }   # never remove a lock another process now owns
  } catch { }
}

# -- git: failure is an alert, never "clean" ------------------------------------------------------------------------------
function Get-GitDirtyEntries {
  $errFile = [System.IO.Path]::GetTempFileName()
  try {
    $raw = (& git -C $Repo -c core.quotepath=false status --porcelain=v1 -z 2> $errFile) -join ''
    if ($LASTEXITCODE -ne 0) {
      $msg = (Get-Content -LiteralPath $errFile -Raw -ErrorAction SilentlyContinue)
      if ($msg -match 'dubious ownership') { $msg = 'dubious ownership: run the task as the repository owner or add the repo to safe.directory for this account' }
      return @{ Ok = $false; Detail = ("git exit {0}: {1}" -f $LASTEXITCODE, ([string]$msg).Trim()); Entries = @() }
    }
    $parts = $raw.Split([char]0, [System.StringSplitOptions]::RemoveEmptyEntries)
    $entries = [System.Collections.Generic.List[object]]::new()
    for ($i = 0; $i -lt $parts.Count; $i++) {
      $e = $parts[$i]
      if ($e.Length -lt 4) { continue }
      $xy = $e.Substring(0, 2)
      if ($xy[0] -eq 'R' -or $xy[0] -eq 'C' -or $xy[1] -eq 'R' -or $xy[1] -eq 'C') { $i++ }   # a rename/copy is followed by its origin path
      $entries.Add([ordered]@{ Status = $xy.Trim(); Path = $e.Substring(3) })
    }
    return @{ Ok = $true; Detail = ''; Entries = $entries }
  } finally {
    Remove-Item -LiteralPath $errFile -Force -ErrorAction SilentlyContinue
  }
}

function Get-EntryFingerprint {
  # Content identity of one dirty path: SHA-256 of a file, or the sorted (relative path, length) listing of a directory.
  param([string]$Rel)
  $full = Join-Path $Repo ($Rel -replace '/', '\')
  if (Test-Path -LiteralPath $full -PathType Leaf) { return (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant() }
  if (Test-Path -LiteralPath $full -PathType Container) {
    $rows = Get-ChildItem -LiteralPath $full -Recurse -File -Force -ErrorAction SilentlyContinue | Select-Object -First 5000 |
      ForEach-Object { '{0}|{1}' -f $_.FullName.Substring($full.Length), $_.Length } | Sort-Object
    $sha = [System.Security.Cryptography.SHA256]::Create()
    return (($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes(($rows -join "`n"))) | ForEach-Object { $_.ToString('x2') }) -join '')
  }
  return 'absent'
}

function Save-DirtySnapshot {
  # Copies the dirty paths once per distinct content set. Never deletes anything.
  param($Entries)
  $descriptors = foreach ($e in $Entries) { '{0}|{1}|{2}' -f $e.Status, $e.Path, (Get-EntryFingerprint -Rel $e.Path) }
  $sha = [System.Security.Cryptography.SHA256]::Create()
  $fingerprint = (($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes((($descriptors | Sort-Object) -join "`n"))) | ForEach-Object { $_.ToString('x2') }) -join '')
  $indexPath = Join-Path $StateDir 'dirty_snapshot_index.json'
  $index = Read-JsonOrNull -Path $indexPath
  if ($index -and $index.fingerprint -eq $fingerprint) { return [ordered]@{ fingerprint = $fingerprint; snapshot = [string]$index.snapshot; created = $false } }
  $name = 'dirty_{0}' -f [DateTime]::UtcNow.ToString('yyyyMMdd_HHmmss')
  $snapDir = Join-Path $SnapshotRoot $name
  New-Item -ItemType Directory -Path $snapDir -Force | Out-Null
  foreach ($e in $Entries) {
    $rel = ($e.Path -replace '/', '\')
    $src = Join-Path $Repo $rel
    if (Test-Path -LiteralPath $src) {
      $dst = Join-Path $snapDir $rel
      New-Item -ItemType Directory -Path (Split-Path $dst -Parent) -Force | Out-Null
      Copy-Item -LiteralPath $src -Destination $dst -Recurse -Force
    }
  }
  Write-CdbJsonAtomic -TargetPath $indexPath -Payload ([ordered]@{ schema = 'cdb_dirty_snapshot_index/1'; fingerprint = $fingerprint; snapshot = $name; entry_count = @($Entries).Count; at_utc = [DateTime]::UtcNow.ToString('o') }) -Depth 4
  return [ordered]@{ fingerprint = $fingerprint; snapshot = $name; created = $true }
}

# -- evaluation ------------------------------------------------------------------------------------------------------------
function Test-ScheduledTasks {
  $watched = @{}
  $jobs = Read-JsonOrNull -Path (Join-Path $Repo 'config\factory\jobs.json')
  if ($jobs -and $jobs.settings -and $jobs.settings.watched_tasks) { foreach ($w in $jobs.settings.watched_tasks) { $watched[[string]$w.name] = $w } }
  foreach ($name in $CoreTasks) {
    $t = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    $i = Get-ScheduledTaskInfo -TaskName $name -ErrorAction SilentlyContinue
    if (-not $t -or -not $i) { Add-Alert -Code 'TASK_MISSING' -Target $name -Detail 'Not found'; continue }
    if ($t.State -ne 'Ready') { Add-Alert -Code 'TASK_NOT_READY' -Target $name -Detail "State=$($t.State)" }
    if ($i.LastTaskResult -ne 0) { Add-Alert -Code 'TASK_EXIT_NONZERO' -Target $name -Detail "Result=$($i.LastTaskResult)" }
    if ($i.NumberOfMissedRuns -gt 0) { Add-Alert -Code 'TASK_MISSED_RUNS' -Target $name -Detail "Missed=$($i.NumberOfMissedRuns)" }
  }
  foreach ($name in ($IngestTasks.Keys | Sort-Object)) {
    $prefix = $IngestTasks[$name].Prefix
    $maxAge = $IngestTasks[$name].MaxAgeMinutes
    $okResults = @(0)
    if ($watched.ContainsKey($name)) {
      if ($watched[$name].max_age_minutes) { $maxAge = [int]$watched[$name].max_age_minutes }
      if ($watched[$name].ok_results) { $okResults = @($watched[$name].ok_results | ForEach-Object { [int64]$_ }) }
    }
    $t = Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue
    $i = Get-ScheduledTaskInfo -TaskName $name -ErrorAction SilentlyContinue
    if (-not $t -or -not $i) { Add-Alert -Code 'TASK_MISSING' -Target $name -Detail 'Not found'; continue }
    if ($t.State -eq 'Disabled') { Add-Alert -Code 'TASK_NOT_READY' -Target $name -Detail 'State=Disabled' }
    if ($okResults -notcontains [int64]$i.LastTaskResult) { Add-Alert -Code "${prefix}_EXIT_NONZERO" -Target $name -Detail "Result=$($i.LastTaskResult)" }
    $ageMin = ([DateTime]::Now - $i.LastRunTime).TotalMinutes
    if ($ageMin -gt $maxAge) { Add-Alert -Code "${prefix}_STALE" -Target $name -Detail ("last_run_age_min={0:N0} max={1}" -f $ageMin, $maxAge) }
  }
}

function Test-SlaStatus {
  $sla = Read-JsonOrNull -Path (Join-Path $StateDir 'sla_status.json')
  if (-not $sla) { Add-Alert -Code 'SLA_STATUS_MISSING' -Target 'sla_status.json' -Detail 'absent or unreadable'; return }
  $errText = ''
  if ($sla.errors) { $errText = ConvertTo-Json -InputObject $sla.errors -Depth 4 -Compress }
  $auth = ($errText -match '\b403\b|Forbidden|admin.?secret|ADMIN_SECRET|EDGE_FORBIDDEN_NOT_WORKER')
  if ($auth) {
    $found = [regex]::Matches($errText, 'ADMIN_SECRET_HEADER_MISSING|ADMIN_SECRET_HEADER_WRONG|ADMIN_SECRET_REJECTED_LEGACY_WORKER|ADMIN_SECRET_REJECTED|EDGE_FORBIDDEN_NOT_WORKER') | ForEach-Object { $_.Value } | Select-Object -Unique
    Add-Alert -Code 'SLA_HEARTBEAT_AUTH_403' -Target 'sla_status.json' -Detail ('worker_codes=' + ($(if ($found) { $found -join ',' } else { 'none_reported' })))
  }
  if (-not $sla.ok -or ($sla.errors -and @($sla.errors).Count -gt 0)) {
    if (-not $auth) { Add-Alert -Code 'SLA_GATE_FAILED' -Target 'sla_status.json' -Detail "ok=$($sla.ok) errors=$(@($sla.errors).Count)" }
  }
  if ($null -eq $sla.age_s -or [double]$sla.age_s -gt $SlaMaxAgeSeconds) { Add-Alert -Code 'SLA_STATUS_STALE' -Target 'sla_status.json' -Detail "age_s=$($sla.age_s) max=$SlaMaxAgeSeconds" }
}

function Test-Hold {
  param($Pulse)
  if ($HoldFile) {
    if (-not (Test-Path -LiteralPath $HoldFile -PathType Leaf)) {
      Add-Alert -Code 'HOLD_FILE_ABSENT' -Target 'HOLD.json' -Detail 'expected hold file is not present: confirm it was resolved through the hold-resolve procedure'
    } else {
      try {
        $doc = Get-Content -LiteralPath $HoldFile -Raw | ConvertFrom-Json
        if ([string]$doc.hold_id -ne $HoldId) { Add-Alert -Code 'HOLD_ID_MISMATCH' -Target 'HOLD.json' -Detail "expected=$HoldId actual=$($doc.hold_id)" }
      } catch { Add-Alert -Code 'HOLD_FILE_UNREADABLE' -Target 'HOLD.json' -Detail 'present but not parseable' }
    }
  } else { $Skipped.Add('hold_file') }
  if (-not $Pulse) { Add-Alert -Code 'HOLD_PULSE_MISSING' -Target 'factory_pulse.json' -Detail 'absent or unreadable'; return }
  if (-not $Pulse.hold_active -or $Pulse.hold_id -ne $HoldId -or $Pulse.writer_verdict -ne 'HOLD_ACTIVE') {
    Add-Alert -Code 'HOLD_PULSE_INACTIVE' -Target 'factory_pulse.json' -Detail "hold_id=$($Pulse.hold_id) verdict=$($Pulse.writer_verdict)"
  }
  if (-not $Pulse.git_head_pinned) { Add-Alert -Code 'HOLD_PULSE_UNPINNED' -Target 'factory_pulse.json' -Detail 'git_head_pinned is false' }
  $at = ConvertTo-UtcOrNull $Pulse.at_utc
  if ($null -eq $at -or ([DateTime]::UtcNow - $at).TotalSeconds -gt $PulseMaxAgeSeconds) { Add-Alert -Code 'HOLD_PULSE_STALE' -Target 'factory_pulse.json' -Detail "at_utc=$($Pulse.at_utc) max_age_s=$PulseMaxAgeSeconds" }
}

function Test-DistManifestOwnership {
  # An earlier controller wrote its own document here. Detect, never delete: the operator moves it aside (see the handoff).
  $path = Join-Path $Repo 'dist\deployment_manifest.json'
  $doc = Read-JsonOrNull -Path $path
  if ($doc -and -not $doc.files -and $doc.artifacts) { Add-Alert -Code 'FOREIGN_DIST_MANIFEST' -Target 'dist/deployment_manifest.json' -Detail 'artifact-list document, not sentinel_apex_deployment_manifest_v1' }
}

function Write-HoldArtifactDigest {
  $entries = foreach ($rel in $DigestTargets) {
    $full = Join-Path $Repo $rel
    if (Test-Path -LiteralPath $full -PathType Leaf) {
      [ordered]@{ path = ($rel -replace '\\', '/'); bytes = (Get-Item -LiteralPath $full).Length; sha256 = (Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant() }
    }
  }
  $entries = @($entries)
  if ($entries.Count -gt 0) {
    Write-CdbJsonAtomic -TargetPath (Join-Path $StateDir 'hold_artifact_digest.json') -Depth 6 -Payload ([ordered]@{
      schema = 'cdb_hold_artifact_digest/1'; generated_at_utc = [DateTime]::UtcNow.ToString('o'); hold_id = $HoldId; hold_enforced = $true
      artifact_count = $entries.Count; artifacts = $entries })
  }
}

function Invoke-Evaluation {
  $git = Get-GitDirtyEntries
  $dirtyCount = @($git.Entries).Count
  if (-not $git.Ok) {
    Add-Alert -Code 'REPO_GIT_FAILED' -Target 'repo' -Detail $git.Detail
  } elseif ($dirtyCount -gt 0) {
    [void](Save-DirtySnapshot -Entries $git.Entries)
  }
  Write-HoldArtifactDigest
  Test-DistManifestOwnership
  if ($SkipScheduledTasks) { $Skipped.Add('scheduled_tasks') } else { Test-ScheduledTasks }
  Test-SlaStatus
  $pulse  = Read-JsonOrNull -Path (Join-Path $StateDir 'factory_pulse.json')
  $parity = Read-JsonOrNull -Path (Join-Path $StateDir 'catalog_parity_telemetry.json')
  Test-Hold -Pulse $pulse
  if (-not $parity) { Add-Alert -Code 'PARITY_TELEMETRY_MISSING' -Target 'catalog_parity_telemetry.json' -Detail 'absent or unreadable' }
  elseif ($pulse -and ($pulse.at_utc -ne $parity.checked_at_utc)) { Add-Alert -Code 'PARITY_SKEW' -Target 'catalog_parity_telemetry.json' -Detail "pulse=$($pulse.at_utc) parity=$($parity.checked_at_utc)" }
  if ($git.Ok -and $pulse -and ([int]$pulse.git_dirty_count -ne $dirtyCount)) { Add-Alert -Code 'DIRTY_DRIFT' -Target 'repo' -Detail "pulse=$($pulse.git_dirty_count) actual=$dirtyCount" }
  $errPath = Join-Path $LogDir 'daemon_last_run.err'
  if (Test-Path -LiteralPath $errPath) { $len = (Get-Item -LiteralPath $errPath).Length; if ($len -gt 0) { Add-Alert -Code 'DAEMON_STDERR_NONEMPTY' -Target 'daemon_last_run.err' -Detail "bytes=$len" } }
  return $dirtyCount
}

function Write-Status {
  param([string]$Status, [int]$DirtyCount)
  $byClass = [ordered]@{}
  foreach ($a in ($Alerts | Sort-Object { $_.Class })) { $byClass[$a.Class] = 1 + [int]$byClass[$a.Class] }
  Write-CdbJsonAtomic -TargetPath $StatusPath -Depth 6 -Payload ([ordered]@{
    schema = 'cdb_autopilot_controller_status/2'; controller_version = $ControllerVersion
    checked_at_utc = [DateTime]::UtcNow.ToString('o'); status = $Status; hold_id = $HoldId
    dirty_count = $DirtyCount; alert_count = $Alerts.Count; alerts_by_class = $byClass
    checks_skipped = @($Skipped | Sort-Object -Unique); alerts = @($Alerts) })
  $codes = (@($Alerts | ForEach-Object { $_.Code } | Sort-Object -Unique)) -join ','
  $line = '[{0}] {1} alerts={2} dirty={3} codes={4}' -f [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'), $Status, $Alerts.Count, $DirtyCount, $(if ($codes) { $codes } else { 'none' })
  [System.IO.Directory]::CreateDirectory($LogDir) | Out-Null
  Add-Content -LiteralPath $LogPath -Value $line -Encoding utf8NoBOM
}

# -- main --------------------------------------------------------------------------------------------------------------------
$exitCode = 0
$locked = $false
try {
  foreach ($d in @($StateDir, $LogDir, $LockDir, $SnapshotRoot)) { New-Item -ItemType Directory -Path $d -Force | Out-Null }
  $locked = Enter-ControllerLock -Path $LockPath -MaxAgeSeconds 900
  if ($locked) {
    Get-ChildItem -Path $StateDir -Filter '*.tmp*' -File -ErrorAction SilentlyContinue |
      Where-Object { $_.LastWriteTimeUtc -lt [DateTime]::UtcNow.AddMinutes(-10) } | Remove-Item -Force -ErrorAction SilentlyContinue
    $dirty  = [int](@(Invoke-Evaluation)[-1])
    $status = if ($Alerts.Count -eq 0) { 'AUTOPILOT_GREEN' } else { 'AUTOPILOT_ALERT' }
    Write-Status -Status $status -DirtyCount $dirty
  } else {
    # Expected under the scheduler's IgnoreNew policy; recorded so a permanently busy lock is visible in the log.
    Add-Content -LiteralPath $LogPath -Value ('[{0}] CONTROLLER_LOCK_BUSY' -f [DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')) -Encoding utf8NoBOM
  }
} catch {
  Add-Alert -Code 'CONTROLLER_INTERNAL_ERROR' -Target 'controller' -Detail ('{0}: {1}' -f $_.Exception.GetType().Name, $_.Exception.Message)
  try { Write-Status -Status 'AUTOPILOT_CONTROLLER_ERROR' -DirtyCount -1 } catch { }
  $exitCode = 1
} finally {
  if ($locked) { Exit-ControllerLock -Path $LockPath }
}
exit $exitCode
