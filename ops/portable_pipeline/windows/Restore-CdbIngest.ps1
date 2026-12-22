#Requires -Version 7.2
<#
.SYNOPSIS
  Restore stalled intelligence ingestion (stages 1-4) on the factory host. NEVER publishes.

.DESCRIPTION
  A run that dies mid-slot leaves a RUNNING record in the slot ledger. The next `ingest` recovers it by itself, but a scheduler that
  skips catch-up because of that very record never starts one. This script runs that native ingest once.

  Default is a rehearsal: `ingest --dry-run` against a private copy of state (it does fetch from the intelligence sources).
  -Apply backs up the state records, then runs the real ingest, which commits one new state generation.
  Both modes write report.txt: writer status before and after, the age of the local feed files, and redacted copies of the host
  publisher and daemon scripts. Nothing here touches Cloudflare, scheduled tasks, ACLs or running processes.

.PARAMETER Repo       Checkout to build the ingest from (default: the checkout holding this script). HEAD is exported.
.PARAMETER FeedRepo   Checkout the live publisher writes into; only read, to report feed age (default: -Repo).
.PARAMETER StateDir   Live single-writer state directory.
.PARAMETER WorkRoot   Workspaces, backups and reports.
.PARAMETER PythonExe  Python 3.11+ (default: C:\cdb\venv\Scripts\python.exe, else py -3, else python).
.PARAMETER Apply      Commit for real.
#>
[CmdletBinding()]
param(
    [string]$Repo = (Resolve-Path (Join-Path $PSScriptRoot '../../..')).Path,
    [string]$FeedRepo,
    [string]$StateDir = 'C:\CDB\factory-live\portable\state',
    [string]$WorkRoot = (Join-Path ($env:LOCALAPPDATA ?? [System.IO.Path]::GetTempPath()) 'CDB-RESTORE'),
    [string]$OpsDir = 'C:\CDB\ops',
    [string]$PythonExe,
    [switch]$Apply
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false      # pipeline exit codes are read explicitly

if (-not $FeedRepo) { $FeedRepo = $Repo }
if (-not (Test-Path -LiteralPath $StateDir -PathType Container)) { throw "STATE_DIR_MISSING=$StateDir" }
if (Test-Path -LiteralPath (Join-Path $StateDir 'HOLD.json')) { throw "HOLD_ACTIVE: review $(Join-Path $StateDir 'HOLD.json') first; this script never clears a hold." }

if ($PythonExe) { $py = @($PythonExe) }
elseif (Test-Path -LiteralPath 'C:\cdb\venv\Scripts\python.exe') { $py = @('C:\cdb\venv\Scripts\python.exe') }
elseif (Get-Command py -ErrorAction SilentlyContinue) { $py = @('py', '-3') }
else { $py = @('python') }

$run = Join-Path $WorkRoot ((Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'))
New-Item -ItemType Directory -Force -Path $run | Out-Null
$report = Join-Path $run 'report.txt'
function Add-Report([string]$Text) { Add-Content -LiteralPath $report -Value $Text -Encoding utf8; Write-Host $Text }

function Invoke-Py([string[]]$PyArgs) {
    $argv = @($py) + $PyArgs
    $out = & $argv[0] @($argv[1..($argv.Count - 1)]) 2>>(Join-Path $run 'stderr.log')
    return @{ Code = $LASTEXITCODE; Text = ($out -join "`n") }
}
function Invoke-Cdb([string]$Launcher, [string[]]$CliArgs) {
    $r = Invoke-Py (@('-B', $Launcher) + $CliArgs)
    try { $r.Doc = $r.Text | ConvertFrom-Json } catch { throw "NO_JSON_FROM_$($CliArgs[0]) (exit $($r.Code)); see $(Join-Path $run 'stderr.log')" }
    return $r
}
function Add-WriterStatus([string]$Label, [string]$Launcher) {
    $r = Invoke-Cdb $Launcher @('writer-status', '--state-dir', $StateDir)
    $verdict = $r.Doc.PSObject.Properties['verdict'] ?? $r.Doc.summary.PSObject.Properties['verdict']
    Add-Report "$Label verdict=$($verdict.Value)"
    Add-Report $r.Text
    return $verdict.Value
}
function Get-Redacted([string]$Text) {
    $Text = $Text -replace '(?i)((?:token|secret|passw(?:or)?d|api[_-]?key|authorization|bearer)\w*["'']?\s*[=:]\s*)(["''])[^"'']*\2', '$1$2<REDACTED>$2'
    return $Text -replace '[A-Za-z0-9+/=_-]{32,}', '<REDACTED>'
}

$launcher = Join-Path $Repo 'ops/portable_pipeline/launch.py'
$mode = $Apply ? 'APPLY' : 'REHEARSAL'
Add-Report "=== CDB INGEST RESTORE ($mode) $((Get-Date).ToUniversalTime().ToString('o')) ==="

$before = Add-WriterStatus 'WRITER_STATUS_BEFORE' $launcher
if ($before -eq 'WRITER_ACTIVE') { throw 'WRITER_ACTIVE: another pipeline run holds the lock; wait for it to finish.' }

$prep = Invoke-Cdb $launcher @('prepare-workspace', '--repo', $Repo, '--commit', 'HEAD', '--root', (Join-Path $run 'ws'))
if ($prep.Code -ne 0) { Add-Report $prep.Text; throw "WORKSPACE_PREPARE_FAILED exit=$($prep.Code)" }

$ingestArgs = @('ingest', '--state-dir', $StateDir, '--workspace', (Join-Path $run 'ws'), '--idempotent-ok')
if ($Apply) {
    $backup = Join-Path $run 'state-backup'
    New-Item -ItemType Directory -Force -Path (Join-Path $backup 'state') | Out-Null
    foreach ($rel in 'fence.json', 'slot_ledger.json', 'state/current.json') {
        $src = Join-Path $StateDir $rel
        if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination (Join-Path $backup $rel) }
    }
    Add-Report "STATE_BACKUP=$backup"
} else { $ingestArgs += '--dry-run' }

$ingest = Invoke-Cdb $launcher $ingestArgs
Add-Report "INGEST_EXIT=$($ingest.Code)"
Add-Report $ingest.Text

$null = Add-WriterStatus 'WRITER_STATUS_AFTER' $launcher
$installed = 'C:\CDB\factory-live\ops\portable_pipeline\launch.py'
if (Test-Path -LiteralPath $installed) {
    try { $null = Add-WriterStatus 'WRITER_STATUS_AS_INSTALLED_FACTORY_SEES_IT' $installed } catch { Add-Report "INSTALLED_FACTORY_STATUS_FAILED=$($_.Exception.Message)" }
}

# Is the public feed actually new, or only re-stamped? Compare the file's generated_at with its newest advisory.
$probe = @'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8-sig"))
items = d if isinstance(d, list) else d.get("items", [])
dates = sorted(str(i.get("published") or i.get("published_at") or i.get("timestamp") or "") for i in items if isinstance(i, dict))
print(f"items={len(items)} generated_at={None if isinstance(d, list) else d.get('generated_at')} newest_item={dates[-1] if dates else None}")
'@
foreach ($rel in 'api/v1/intel/latest.json', 'api/feed.json') {
    $path = Join-Path $FeedRepo $rel
    if (-not (Test-Path -LiteralPath $path)) { Add-Report "FEED $rel MISSING"; continue }
    $argv = @($py) + @('-I', '-', $path)
    Add-Report "FEED $rel $($probe | & $argv[0] @($argv[1..($argv.Count - 1)]))"
}

foreach ($name in 'p0_autopilot.ps1', 'cdb_factory_autopilot.ps1') {
    $path = Join-Path $OpsDir $name
    if (Test-Path -LiteralPath $path) { Add-Report "`n=== $name (redacted) ===`n$(Get-Redacted (Get-Content -LiteralPath $path -Raw))" }
    else { Add-Report "HOST_SCRIPT_MISSING=$path" }
}

Write-Host "`nREPORT=$report"
Write-Host "PUBLISHED=NO"
exit $ingest.Code
