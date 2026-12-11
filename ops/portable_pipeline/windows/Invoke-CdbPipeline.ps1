#Requires -Version 7.2
<#
.SYNOPSIS
  PowerShell 7 adapter for the portable intelligence pipeline: one repository cycle, stages 1-10, NEVER publishes.

.DESCRIPTION
  Runs, in order, the Python commands that already implement each stage (this script adds no pipeline logic):

     slot -> prepare-workspace -> ingest (1-4) -> stages-run (5-8) -> build-candidate (9) -> admit --reserve (10, read side)

  and stops at a sealed, hash-verified candidate. Publication (R2 / KV / Pages / git), `admission-confirm`, `verify-published` (11) and
  the post-publication customer verification belong to the protected publication authority (Codex); this script prints exactly what
  that authority needs (candidate path, manifest sha256, reservation) and exits 10 = PREPARED_NOT_PUBLISHED.

  Credential rules: this script reads, stores and logs NO credential. NVD_API_KEY (optional) is inherited by NAME from the process
  environment, exactly as the Python side reads it. Do not pass secrets as parameters.

  Exit codes are the portable pipeline contract (ops/portable_pipeline/exitcodes.py; mirrored in $ExitCodes below and verified by
  tests/test_portable_windows_adapter.py). HOLD codes (6, 7, 11, 12) create <StateDir>\HOLD.json and must never be retried automatically.

.PARAMETER Repo          Certified repository checkout (the exact commit to build must exist here).
.PARAMETER Commit        Revision to export (default HEAD; recorded as a full SHA).
.PARAMETER StateDir      Host-owned state directory (single writer; holds generations, slot ledger, fence).
.PARAMETER WorkRoot      Root for workspaces and stage-run directories.
.PARAMETER Mode          Fresh (default) or StaleBaselineObservation (needs -AuthorizationRef; can never yield a publishable candidate).
.PARAMETER AuthorizationRef  Observation mode only: the owner's separate written authorization (reference text, no secrets).
.PARAMETER StagesHost    Wsl (default; stages 5-8 run bash steps, which need POSIX) or Native (requires bash on PATH; NOT supported on Windows by the step engine).
.PARAMETER WslDistro     WSL distribution that has python3 >= 3.11, git, node 22 and the repository dependencies installed.
.PARAMETER PythonExe     Windows Python 3.11+ for stages 1-4 and 9-10 (default: py -3).
.PARAMETER StopAfter     Ingest | Stages | Candidate | Admission (default Admission).
.PARAMETER PlanOnly      Run only `slot` and `stages-plan` (offline, no state touched) and exit 0.
.PARAMETER AllowColdStart  Pass --allow-cold-start to ingest (first adoption only).
.PARAMETER ConfigFile    Optional portable pipeline JSON config (unknown keys are errors).
.PARAMETER StageVenv     Path (as the stage host sees it, e.g. ~/.cdb/stage-venv inside WSL) of the isolated venv stages 5-8 run in. Its bin goes first on the step PATH.
                         Without it the steps use the host python3 as is; runtime-check then blocks on anything that python3 cannot import in the step sandbox.
.PARAMETER AutoRecoverHold  When HOLD.json exists, run the bounded `hold-recover` first (OFF by default). The Python side archives the hold ONLY for an owner-approved automatic class whose preconditions all hold
                         (no production write, no live writer, no open reservation, class predicate met, retry budget left); a security-critical or unclassified hold is never recovered this way.
                         See docs/ops/PORTABLE_PIPELINE_CODEX_HANDOFF.md section 23.
.PARAMETER BootstrapStageVenv  Build or repair -StageVenv first (idempotent, unprivileged, pins from requirements.txt; no change and no network when it is already ready).
.PARAMETER ReceiptPath   Where the execution receipt (cdb_adapter_receipt/1) is written (default: $env:CDB_RECEIPT_PATH, else <WorkRoot>/receipts/<RunId>/adapter-receipt.json). A RUNNING marker is written first and a FINISHED
                         receipt (exit code, reason, SHA-256 of the printed result document) BEFORE the result is printed. A caller that sees exit 0 / no stdout / no FINISHED receipt must treat the run as FAILED:
                         ops/local_factory/receipts.py is the verifier. If the receipt cannot be written this script exits 1 (RECEIPT_WRITE_FAILED); it never exits with a receipt-less outcome.
.PARAMETER StageRoot     OPT-IN performance layout (default: off, nothing changes). An ABSOLUTE POSIX directory on the WSL native filesystem (ext4), e.g. /home/<user>/cdb-stage, as the stage host sees it.
                         When set, the publisher workspace (the sealed whole-tree export, ~26k files) is prepared there and stages 5-8 run on it with their run directory there as well, so the seal
                         hashing, the workspace verification, the sealed copy and the ~200 job steps stop going through the Windows drive (drvfs). Requires -StagesHost Wsl; /mnt/* is refused.
                         Everything the protected authority consumes is unchanged: -StateDir stays on the Windows drive and build-candidate, verify-candidate and admit still run under Windows
                         Python, so the Fence, the candidate and the reservation are written by the same executable as before; they read the ext4 workspace and stage evidence through the
                         \\wsl.localhost UNC path that `wslpath -w` returns. Safe characters only (letters, digits, . _ - /). See docs/ops/PORTABLE_PIPELINE_WSL_EXT4_STAGE.md.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Repo,
    [string]$Commit = 'HEAD',
    [Parameter(Mandatory)][string]$StateDir,
    [Parameter(Mandatory)][string]$WorkRoot,
    [ValidateSet('Fresh', 'StaleBaselineObservation')][string]$Mode = 'Fresh',
    [string]$AuthorizationRef,
    [ValidateSet('Wsl', 'Native')][string]$StagesHost = 'Wsl',
    [string]$WslDistro,
    [string]$PythonExe,
    [ValidateSet('Ingest', 'Stages', 'Candidate', 'Admission')][string]$StopAfter = 'Admission',
    [switch]$PlanOnly,
    [switch]$AllowColdStart,
    [string]$ConfigFile,
    [string]$StageVenv,
    [switch]$BootstrapStageVenv,
    [switch]$AutoRecoverHold,
    [string]$StageRoot,
    [string]$ReceiptPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# --- exit-code contract: keep identical to ops/portable_pipeline/exitcodes.py (a repository test enforces it) ---------------------
$ExitCodes = [ordered]@{
    OK = 0; INTERNAL = 1; USAGE = 2; LOCKED = 3; PREFLIGHT_BLOCKED = 4; COLLECTION_BLOCKED = 5; POLICY_VIOLATION = 6; INTEGRITY_FAILURE = 7
    TIMEOUT = 8; RETRIES_EXHAUSTED = 9; PREPARED_NOT_PUBLISHED = 10; ADMISSION_DENIED = 11; PARTIAL_PUBLICATION = 12; VERIFICATION_FAILED = 13
}
$HoldCodes = @(6, 7, 11, 12)

$Launcher = Join-Path $Repo 'ops/portable_pipeline/launch.py'
$RunId = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$LogDir = Join-Path $WorkRoot "logs/$RunId"
$Summary = [ordered]@{ schema = 'cdb_windows_adapter_result/1'; run_id = $RunId; mode = $Mode; published = $false; steps = @(); candidate = $null }

# --- execution receipt (fail closed) ---------------------------------------------------------------------------------------------
# A RUNNING marker is written before any work; the FINISHED receipt is written before the result document is printed. Anything that consumes this adapter's outcome
# (the factory engine, the recovery script) verifies the receipt, so "exit 0 and no document" can never be mistaken for a production cycle.
$script:ReceiptFinalizing = $false
function Get-CanonicalSha256([string]$Text) {
    $canon = ($Text -replace "`r`n", "`n").TrimEnd()
    $bytes = (New-Object System.Text.UTF8Encoding($false)).GetBytes($canon)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([System.BitConverter]::ToString($sha.ComputeHash($bytes)) -replace '-', '').ToLowerInvariant() } finally { $sha.Dispose() }
}
function Get-IsoNow { return (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'") }
function Write-AtomicText([string]$Path, [string]$Text) {
    $dir = Split-Path -Parent $Path
    if ($dir) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $tmp = "$Path.$PID.tmp"
    [System.IO.File]::WriteAllText($tmp, $Text, (New-Object System.Text.UTF8Encoding($false)))
    [System.IO.File]::Move($tmp, $Path, $true)
}
function Write-FallbackAndExit([string]$Why) {
    # Last resort when no receipt can be written: a machine-readable failure on stdout and exit 1 (never exit 0, never silence).
    [ordered]@{ schema = 'cdb_windows_adapter_result/1'; run_id = $RunId; published = $false; exit_code = 1; exit_name = 'INTERNAL'; reason = $Why } | ConvertTo-Json -Compress
    exit 1
}
try {
    if (-not $ReceiptPath) { $ReceiptPath = $env:CDB_RECEIPT_PATH }
    if (-not $ReceiptPath) { $ReceiptPath = Join-Path $WorkRoot "receipts/$RunId/adapter-receipt.json" }
    $ResultPath = "$ReceiptPath.result.json"
    $Receipt = [ordered]@{
        schema = 'cdb_adapter_receipt/1'; state = 'RUNNING'; run_id = $RunId; started_at = (Get-IsoNow); published = $false; result_path = $ResultPath
        adapter = [ordered]@{ script = $PSCommandPath; sha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()
                              ps_version = $PSVersionTable.PSVersion.ToString(); ps_edition = $PSVersionTable.PSEdition
                              os = [System.Runtime.InteropServices.RuntimeInformation]::OSDescription; user = [Environment]::UserName; pid = $PID; cwd = (Get-Location).Path }
        invocation = [ordered]@{ repo = $Repo; commit = $Commit; mode = $Mode; stop_after = $StopAfter; plan_only = [bool]$PlanOnly; stages_host = $StagesHost
                                 bound_parameters = @($PSBoundParameters.Keys | Sort-Object) }
    }
    Write-AtomicText $ReceiptPath ($Receipt | ConvertTo-Json -Depth 6)
} catch { Write-FallbackAndExit "RECEIPT_WRITE_FAILED: could not write the RUNNING marker: $($_.Exception.Message)" }

$WslArgs = if ($WslDistro) { @('-d', $WslDistro) } else { @() }

function Get-Prop($Object, [string]$Name) {
    # Strict-mode safe property read: $null when the property (or the object) is absent.
    if ($null -eq $Object) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

function Write-Result([int]$Code, [string]$Reason) {
    if ($script:ReceiptFinalizing) { Write-FallbackAndExit "RECEIPT_WRITE_FAILED: the result could not be finalised ($Reason)" }
    $script:ReceiptFinalizing = $true
    $Summary.exit_code = $Code
    $Summary.exit_name = ($ExitCodes.GetEnumerator() | Where-Object { $_.Value -eq $Code } | Select-Object -First 1).Key
    $Summary.reason = $Reason
    $Summary.published = $false                                   # this adapter never publishes
    $json = $Summary | ConvertTo-Json -Depth 8
    try {
        Write-AtomicText $ResultPath $json
        $Receipt.state = 'FINISHED'; $Receipt.finished_at = (Get-IsoNow); $Receipt.exit_code = $Code; $Receipt.exit_name = $Summary.exit_name; $Receipt.reason = $Reason
        $Receipt.result_sha256 = (Get-CanonicalSha256 $json)
        Write-AtomicText $ReceiptPath ($Receipt | ConvertTo-Json -Depth 6)
    } catch { Write-FallbackAndExit "RECEIPT_WRITE_FAILED: $($_.Exception.Message)" }
    $json
    exit $Code
}

# Any terminating error that no step handled is still a recorded, non-zero outcome (never a silent exit).
trap {
    $why = "UNHANDLED_EXCEPTION: $($_.Exception.GetType().Name): $($_.Exception.Message)"
    if ($script:ReceiptFinalizing) { Write-FallbackAndExit $why }
    Write-Result $ExitCodes.INTERNAL $why
}

function Stop-OnHold([int]$Code, [string]$Where, $Doc) {
    if ($HoldCodes -contains $Code) {
        New-Item -ItemType Directory -Force -Path $StateDir | Out-Null
        [ordered]@{ schema = 'cdb_hold/1'; at = (Get-Date).ToUniversalTime().ToString('o'); run_id = $RunId; step = $Where; exit_code = $Code
                    reason = (Get-Prop $Doc 'reason'); detail = (Get-Prop $Doc 'detail') } | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $StateDir 'HOLD.json') -Encoding utf8NoBOM
        # Classify and persist the hold (cdb_hold/2: stage, root-cause class, evidence hashes, production-write and reconciliation state, authority, retry budget). The minimal marker above
        # already blocks the next run, so a failure here leaves a legacy hold that the Python side reads as UNCLASSIFIED (security-critical): never weaker than before.
        try {
            $hr = @('hold-record', '--state-dir', $StateDir, '--run-id', $RunId, '--step', $Where, '--exit-code', "$Code")
            if ($Summary.Contains('slot') -and $Summary['slot']) { $hr += @('--slot', "$($Summary['slot'])") }
            if ($Summary.Contains('workspace') -and $Summary['workspace'] -and $Summary['workspace'].Contains('commit') -and $Summary['workspace']['commit']) { $hr += @('--commit', "$($Summary['workspace']['commit'])") }
            $resultFile = Join-Path $LogDir "$Where.result.json"
            $stderrFile = Join-Path $LogDir "$Where.stderr.log"
            if (Test-Path -LiteralPath $resultFile) { $hr += @('--result-json', $resultFile) }
            if (Test-Path -LiteralPath $stderrFile) { $hr += @('--stderr-log', $stderrFile) }
            $null = Invoke-Cdb 'hold-record' $hr
        } catch { $Summary.hold_record_error = "$($_.Exception.Message)" }
    }
}

function Resolve-Python {
    if ($PythonExe) { return @($PythonExe) }
    if (Get-Command py -ErrorAction SilentlyContinue) { return @('py', '-3') }
    if (Get-Command python -ErrorAction SilentlyContinue) { return @('python') }
    throw 'no Python 3.11+ found (pass -PythonExe)'
}

function Invoke-Cdb {
    <# Runs one pipeline command. Returns @{ Code; Doc }. stdout must be EXACTLY one JSON document; stderr is kept as a log file. #>
    param([Parameter(Mandatory)][string]$Step, [Parameter(Mandatory)][string[]]$CliArgs, [switch]$ViaWsl)
    New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
    $err = Join-Path $LogDir "$Step.stderr.log"
    if ($ViaWsl) {
        $argv = @('wsl.exe') + $WslArgs + @('--', 'python3', '-B', (ConvertTo-HostPath $Launcher)) + $CliArgs
    } else {
        $argv = @(Resolve-Python) + @('-B', $Launcher) + $CliArgs
    }
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $stdout = & $argv[0] @($argv[1..($argv.Count - 1)]) 2>$err
    $code = $LASTEXITCODE
    $sw.Stop()
    $text = ($stdout -join "`n")
    # The full result document is evidence too (stderr alone lost the exact failing module on run 20261208T173156Z): keep it next to the stderr log.
    $resultFile = Join-Path $LogDir "$Step.result.json"
    [System.IO.File]::WriteAllText($resultFile, $text, (New-Object System.Text.UTF8Encoding($false)))
    try { $doc = $text | ConvertFrom-Json -Depth 32 } catch { $doc = [pscustomobject]@{ reason = 'NON_JSON_STDOUT'; detail = $text.Substring(0, [Math]::Min(300, $text.Length)) }; if ($code -eq 0) { $code = $ExitCodes.INTERNAL } }
    $Summary.steps += [ordered]@{ step = $Step; exit_code = $code; reason = (Get-Prop $doc 'reason'); detail = (Get-Prop $doc 'detail'); stderr_log = $err; result_json = $resultFile; seconds = [Math]::Round($sw.Elapsed.TotalSeconds, 1) }
    return @{ Code = $code; Doc = $doc }
}

function ConvertTo-HostPath([string]$WindowsPath) {
    # Windows path -> the path the stage host sees (identity for Native).
    if ($StagesHost -ne 'Wsl') { return $WindowsPath }
    return (& wsl.exe @WslArgs -- wslpath -a ($WindowsPath -replace '\\', '/')).Trim()
}

function ConvertFrom-HostPath([string]$HostPath) {
    if ($StagesHost -ne 'Wsl') { return $HostPath }
    return (& wsl.exe @WslArgs -- wslpath -w $HostPath).Trim()
}

function Assert-Ok([hashtable]$R, [string]$Step) {
    if ($R.Code -ne $ExitCodes.OK) {
        Stop-OnHold $R.Code $Step $R.Doc
        $Summary.failed_step = $Step
        Write-Result $R.Code "$Step -> $(Get-Prop $R.Doc 'reason')"
    }
}

# --- argument sanity (before any process is started) --------------------------------------------------------------------------
if (-not (Test-Path -LiteralPath $Launcher)) { Write-Result $ExitCodes.USAGE "launcher not found: $Launcher" }
if ($Mode -eq 'StaleBaselineObservation' -and [string]::IsNullOrWhiteSpace($AuthorizationRef)) { Write-Result $ExitCodes.POLICY_VIOLATION 'OBSERVATION_UNAUTHORIZED: -AuthorizationRef is required' }
if ($Mode -eq 'Fresh' -and $AuthorizationRef) { Write-Result $ExitCodes.USAGE '-AuthorizationRef is only meaningful with -Mode StaleBaselineObservation' }
if (Test-Path -LiteralPath (Join-Path $StateDir 'HOLD.json')) {
    # Bounded automatic recovery is opt-in (-AutoRecoverHold) and the Python side decides. It archives the hold (never deletes it) ONLY for an owner-approved automatic class whose
    # preconditions all hold; anything else remains a hold and this run stops with the reason. `hold-status` prints the class, the evidence and the authority that must resolve it.
    $holdCleared = $false
    if ($AutoRecoverHold) {
        $rh = Invoke-Cdb 'hold-recover' @('hold-recover', '--state-dir', $StateDir)
        if ($rh.Code -eq $ExitCodes.INTEGRITY_FAILURE) { Write-Result $ExitCodes.INTEGRITY_FAILURE "HOLD_TAMPERED: HOLD.json or the hold journal changed after it was recorded (hold-status)" }
        $holdCleared = ($rh.Code -eq $ExitCodes.OK -and (Get-Prop $rh.Doc 'reason') -in @('RECOVERED', 'NO_ACTIVE_HOLD', 'RECOVERY_COMPLETED_AFTER_INTERRUPTION'))
    }
    if (-not $holdCleared) { Write-Result $ExitCodes.LOCKED "HOLD.json exists in ${StateDir}: an operator must resolve the previous hold first (hold-status shows its class, evidence and required authority)" }
}
if ($BootstrapStageVenv -and [string]::IsNullOrWhiteSpace($StageVenv)) { Write-Result $ExitCodes.USAGE '-BootstrapStageVenv needs -StageVenv' }
if ($StageRoot) {
    # The ext4 layout is a placement choice for stages 5-8 only. It must be a real WSL-native absolute path: a /mnt/<drive> path IS the Windows drive again (no gain, same hazards),
    # a relative or ~ path would be resolved differently by each tool, and anything outside the safe set would be re-split by the wsl.exe command line.
    if ($StagesHost -ne 'Wsl') { Write-Result $ExitCodes.USAGE '-StageRoot needs -StagesHost Wsl' }
    if ($StageRoot -notmatch '^/[A-Za-z0-9._/-]+$' -or $StageRoot -match '(^|/)\.\.(/|$)') { Write-Result $ExitCodes.USAGE "-StageRoot must be an absolute POSIX path of letters, digits, '.', '_', '-' and '/' with no '..' segment: $StageRoot" }
    if ($StageRoot -match '^/mnt(/|$)') { Write-Result $ExitCodes.USAGE "-StageRoot is on a Windows drive mount ($StageRoot): use a directory on the WSL native filesystem, e.g. /home/<user>/cdb-stage" }
    $StageRoot = $StageRoot.TrimEnd('/')
    if ([string]::IsNullOrEmpty($StageRoot)) { Write-Result $ExitCodes.USAGE '-StageRoot must not be the filesystem root' }
}
$cfg = if ($ConfigFile) { @('--config', $ConfigFile) } else { @() }
$VenvArgs = if ($StageVenv) { @('--stage-venv', $StageVenv) } else { @() }
$Summary.stage_venv = if ($StageVenv) { $StageVenv } else { $null }
$Summary.stage_root = if ($StageRoot) { $StageRoot } else { $null }

# --- slot + offline plan (no state touched) -------------------------------------------------------------------------------------
$r = Invoke-Cdb 'slot' (@('slot') + $cfg)
Assert-Ok $r 'slot'
$Slot = $r.Doc.slot
$Summary.slot = $Slot
$Summary.slot_phase = $r.Doc.phase
$r = Invoke-Cdb 'stages-plan' @('stages-plan', '--repo', $Repo, '--commit', $Commit)
Assert-Ok $r 'stages-plan'
$Summary.stage_plan = $r.Doc.summary.counts
if ($PlanOnly) { Write-Result $ExitCodes.OK 'PLAN_ONLY' }

# --- stage-host runtime readiness (read-only, seconds): the interpreter that will run stages 5-8 must be able to import what the steps import -------------
# Host evidence: a missing module in a continue-on-error step (step 46, defusedxml) was counted as a pass after a ~25 min run. Exit 4 here costs nothing.
# The check imports in the SAME environment the steps get (private HOME, scrubbed PATH, the stage venv first), so a `pip install --user` cannot satisfy it.
if ($StopAfter -notin @('Ingest') -and $Mode -eq 'Fresh') {
    if ($BootstrapStageVenv) {
        $r = Invoke-Cdb 'stage-venv' @('stage-venv', '--repo', (ConvertTo-HostPath $Repo), '--commit', $Commit, '--venv', $StageVenv) -ViaWsl:($StagesHost -eq 'Wsl')
        Assert-Ok $r 'stage-venv'
    }
    $r = Invoke-Cdb 'runtime-check' (@('runtime-check', '--repo', (ConvertTo-HostPath $Repo), '--commit', $Commit) + $VenvArgs) -ViaWsl:($StagesHost -eq 'Wsl')
    Assert-Ok $r 'runtime-check'
}

# --- workspace ----------------------------------------------------------------------------------------------------------------------
$WsRoot = Join-Path $WorkRoot 'workspaces'
$r = Invoke-Cdb 'prepare-workspace' @('prepare-workspace', '--repo', $Repo, '--commit', $Commit, '--root', $WsRoot, '--keep', '3')
Assert-Ok $r 'prepare-workspace'
$Workspace = $r.Doc.summary.workspace
$Summary.workspace = [ordered]@{ path = $Workspace; commit = $r.Doc.summary.commit; tree = $r.Doc.summary.tree }

# --- stages 1-4 (committed state generation) ---------------------------------------------------------------------------------------
if ($Mode -eq 'Fresh') {
    $ingestArgs = @('ingest', '--workspace', $Workspace, '--state-dir', $StateDir, '--slot', $Slot, '--idempotent-ok') + $cfg
    if ($AllowColdStart) { $ingestArgs += '--allow-cold-start' }
    $r = Invoke-Cdb 'ingest' $ingestArgs
    Assert-Ok $r 'ingest'
    $IngestEvidence = Get-Prop $r.Doc 'evidence_path'
    if (-not $IngestEvidence) {
        # --idempotent-ok on an already committed slot: use that slot's committed ingest evidence (the newest file; its hash is recomputed here)
        $latest = Get-ChildItem -LiteralPath (Join-Path $StateDir "evidence/$Slot") -Filter 'ingest-*.json' -ErrorAction SilentlyContinue | Sort-Object Name | Select-Object -Last 1
        if (-not $latest) { Write-Result $ExitCodes.PREFLIGHT_BLOCKED "no committed ingest evidence found for slot $Slot" }
        $IngestEvidence = $latest.FullName
    }
    $IngestEvidenceSha = (Get-FileHash -LiteralPath $IngestEvidence -Algorithm SHA256).Hash.ToLowerInvariant()
    $Summary.ingest = [ordered]@{ status = $r.Doc.status; generation = (Get-Prop $r.Doc.summary 'state_generation'); evidence = $IngestEvidence; evidence_sha256 = $IngestEvidenceSha }
    if ($StopAfter -eq 'Ingest') { Write-Result $ExitCodes.OK 'STOPPED_AFTER_INGEST' }
}

# --- publisher workspace (stages 5-9) -------------------------------------------------------------------------------------------------
# The publisher job expects a full-checkout layout (VERSION, api/, config/, scripts/, agent/ ...). The ingest workspace above is deliberately sparse, so
# stages 5-9 get their OWN sealed whole-tree export of the SAME commit (ingest writes data/ into its workspace; a whole-tree seal would flag that).
# `reports/` (tens of thousands of generated files) is left out: it is a generated artefact, rebuilt from the committed manifest by the stages themselves.
# Evidence binding is by commit equality, so both workspaces are interchangeable for build-candidate and admission.
# -StageRoot (opt-in): the SAME command, run by the stage host (WSL) against a native ext4 directory; its result paths are stage-host paths and are mapped back below.
$PubRoot = if ($StageRoot) { "$StageRoot/workspaces/publisher" } else { Join-Path $WsRoot 'publisher' }
$PubRepo = if ($StageRoot) { ConvertTo-HostPath $Repo } else { $Repo }
$r = Invoke-Cdb 'prepare-workspace-publisher' @('prepare-workspace', '--repo', $PubRepo, '--commit', $Commit, '--root', $PubRoot, '--keep', '2', '--whole-tree', '--exclude', 'reports', '--max-mb', '1024') -ViaWsl:([bool]$StageRoot)
Assert-Ok $r 'prepare-workspace-publisher'
if ($r.Doc.summary.commit -ne $Summary.workspace.commit) {
    Stop-OnHold $ExitCodes.INTEGRITY_FAILURE 'prepare-workspace-publisher' ([pscustomobject]@{ reason = 'WORKSPACE_COMMIT_MISMATCH'; detail = "publisher $($r.Doc.summary.commit) vs ingest $($Summary.workspace.commit)" })
    Write-Result $ExitCodes.INTEGRITY_FAILURE "publisher workspace commit $($r.Doc.summary.commit) differs from ingest workspace commit $($Summary.workspace.commit)"
}
$PubWorkspaceHost = $r.Doc.summary.workspace                                  # as the stage host sees it
# `path` keeps meaning "a path this Windows process can open": under -StageRoot it is the UNC path wslpath -w returns (build-candidate / admit read the workspace through it).
$PubWorkspace = if ($StageRoot) { ConvertFrom-HostPath $PubWorkspaceHost } else { $PubWorkspaceHost }
$Summary.publisher_workspace = [ordered]@{ path = $PubWorkspace; commit = $r.Doc.summary.commit; tree = $r.Doc.summary.tree; files = $r.Doc.summary.files
                                           location = $(if ($StageRoot) { 'wsl_ext4' } else { 'windows_drive' }); stage_host_path = $PubWorkspaceHost }

# --- stages 5-8 ------------------------------------------------------------------------------------------------------------------------
$StageOutHost = if ($StageRoot) { "$StageRoot/stage-runs/$Slot-$RunId" } else { ConvertTo-HostPath (Join-Path $WorkRoot "stage-runs/$Slot-$RunId") }
$StageWsHost = if ($StageRoot) { $PubWorkspaceHost } else { ConvertTo-HostPath $PubWorkspace }
$stageArgs = @('stages-run', '--workspace', $StageWsHost, '--state-dir', (ConvertTo-HostPath $StateDir), '--slot', $Slot,
               '--repo', (ConvertTo-HostPath $Repo), '--out', $StageOutHost)
$stageArgs += $VenvArgs
if ($Mode -eq 'StaleBaselineObservation') { $stageArgs += @('--mode', 'stale_baseline_observation', '--authorization-ref', $AuthorizationRef) }
$r = Invoke-Cdb 'stages-run' $stageArgs -ViaWsl:($StagesHost -eq 'Wsl')
$ss = Get-Prop $r.Doc 'summary'
$Summary.stages = [ordered]@{ status = (Get-Prop $ss 'status'); mode = (Get-Prop $ss 'mode'); evidence = (Get-Prop $ss 'evidence_path'); evidence_sha256 = (Get-Prop $ss 'evidence_sha256')
                              staging = (Get-Prop $ss 'staging_path'); protected_handoff_steps = (Get-Prop $ss 'protected_handoff_steps')
                              observations = (Get-Prop $ss 'observations') }       # cdb_stage_observations/1 findings: the same text whatever filesystem the stages ran on
if ($Mode -eq 'StaleBaselineObservation') {
    # An observation is reviewer evidence only: exit 10 (prepared) is expected; anything else is reported as is. No candidate is admitted.
    if ($r.Code -ne $ExitCodes.PREPARED_NOT_PUBLISHED) { Assert-Ok $r 'stages-run' }
    Write-Result $ExitCodes.PREPARED_NOT_PUBLISHED 'OBSERVATION_RECORDED_NOT_PUBLISHABLE'
}
Assert-Ok $r 'stages-run'
if ($StopAfter -eq 'Stages') { Write-Result $ExitCodes.OK 'STOPPED_AFTER_STAGES' }

# --- stage 9: seal the candidate (exit 10 = prepared, NOT published) ---------------------------------------------------------------
$StageEvidence = ConvertFrom-HostPath $r.Doc.summary.evidence_path
$StageEvidenceSha = $r.Doc.summary.evidence_sha256
$Staging = ConvertFrom-HostPath $r.Doc.summary.staging_path
$buildArgs = @('build-candidate', '--workspace', $PubWorkspace, '--state-dir', $StateDir, '--staging', $Staging, '--slot', $Slot,
               '--ingest-evidence', $IngestEvidence, '--ingest-evidence-sha256', $IngestEvidenceSha,
               '--stage-evidence', $StageEvidence, '--stage-evidence-sha256', $StageEvidenceSha) + $cfg
$r = Invoke-Cdb 'build-candidate' $buildArgs
if ($r.Code -ne $ExitCodes.PREPARED_NOT_PUBLISHED) { Assert-Ok $r 'build-candidate' }
$Cand = $r.Doc.summary
$Summary.candidate = [ordered]@{ path = $Cand.candidate_path; id = $Cand.candidate_id; manifest_sha256 = $Cand.manifest_sha256; slot = $Cand.slot; expires_at = $Cand.expires_at
                                 publishable = $Cand.publishable; mode = $Cand.mode; stage_evidence_sha256 = $Cand.stage_evidence_sha256 }
if ($StopAfter -eq 'Candidate') { Write-Result $ExitCodes.PREPARED_NOT_PUBLISHED 'CANDIDATE_PREPARED_NOT_PUBLISHED' }

# --- stage 10, read side: default-deny admission with a reservation (the authority publishes; this only reserves) ---------------------------
$r = Invoke-Cdb 'verify-candidate' @('verify-candidate', '--candidate', $Cand.candidate_path)
Assert-Ok $r 'verify-candidate'
# The evidence file is written OUTSIDE the sealed candidate (an extra file inside would break its manifest) by Python as UTF-8 without BOM. It is evidence, never publication authority.
$AdmissionDir = Join-Path $WorkRoot "admission/$Slot-$RunId"
New-Item -ItemType Directory -Force -Path $AdmissionDir | Out-Null
$EvidenceOut = Join-Path $AdmissionDir 'admission-evidence.json'
$r = Invoke-Cdb 'admit' @('admit', '--candidate', $Cand.candidate_path, '--state-dir', $StateDir, '--workspace', $PubWorkspace, '--expect-slot', $Slot, '--reserve', '--evidence-out', $EvidenceOut)
Assert-Ok $r 'admit'
if (-not (Test-Path -LiteralPath $EvidenceOut)) {
    # A reservation was just taken: the hold below carries the transaction state so it is reconciled, not forgotten.
    Stop-OnHold $ExitCodes.ADMISSION_DENIED 'admit' ([pscustomobject]@{ reason = 'ADMIT_ALLOW_WITHOUT_EVIDENCE_FILE'; detail = 'admit returned ALLOW but wrote no evidence file' })
    Write-Result $ExitCodes.ADMISSION_DENIED 'admit -> ALLOW without an evidence file: treated as denied'
}
$Summary.admission = [ordered]@{ decision = $r.Doc.summary.decision; reservation = $r.Doc.summary.reservation; evidence_path = $EvidenceOut
                                 evidence_sha256 = (Get-FileHash -LiteralPath $EvidenceOut -Algorithm SHA256).Hash.ToLowerInvariant(); evidence_valid_until = (Get-Prop (Get-Prop $r.Doc.summary 'evidence') 'valid_until') }
$Summary.next = 'Hand the candidate, the reservation and the evidence file to the protected publication authority. Immediately before its FIRST customer-visible write it runs verify-admission (--expect-worker-commit from its own deployment record); after it publishes: admission-confirm, then verify-published (stage 11), then post-publication customer verification. Admission evidence is not publication authority.'
Write-Result $ExitCodes.PREPARED_NOT_PUBLISHED 'ADMITTED_NOT_PUBLISHED'
