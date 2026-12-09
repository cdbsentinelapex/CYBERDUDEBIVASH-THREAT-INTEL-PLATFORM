#Requires -Version 7.2
<#
.SYNOPSIS
  CDB host recovery procedure v3.0.0 (supersedes the v1 phases A-K block in docs/ops/P0_RECOVERY_EXECUTION_PROCEDURE.md).
  One script, four explicit modes. It never publishes, never creates a publisher, never synthesizes an authorization, and never prints, stores or accepts a credential value.

.DESCRIPTION
  Mode Audit      Read-only. Clocks, git, stage runtime, slot, identity-aware production observation, writer exclusion, authority-caller inspection, host coordination.
                  Writes an evidence ledger and a go/no-go (audit.json). Changes nothing on the host except its own evidence directory.
  Mode Prepare    Authorized candidate preparation. Repeats the Audit gates as hard stops, then (a) downloads ONLY the missing objects of the commit export, (b) builds the stage venv
                  if it is not ready, (c) runs ONE genuine cycle through the existing adapter, (d) binds the hand-over to what the adapter actually executed.
                  It mutates: git object store, stage venv, state generation, candidate, admission reservation. It never publishes (exit 10 = PREPARED_NOT_PUBLISHED).
  Mode Verify     Read-only post-publication verification. Identity-aware (anonymous / registered-unpaid / paid), authenticated freshness from the EXACT health route, byte-for-byte
                  read-back with the paid identity for restricted files. Writes verify.json. It never records PUBLISHED.
  Mode Reconcile  The ONLY mode that records PUBLISHED (admission-confirm). It mutates the local admission ledger and says so. Idempotent: a reservation that is already
                  reconciled is reported and left alone. Requires the hand-over, a fresh Verify result bound to it, the protected authority's publication receipt and a typed
                  confirmation of the reservation id.

  Credentials (protected custody only; never a parameter, never printed, never written):
    CDB_VERIFY_PAID_KEY     an approved PAID customer key        (positive paid delivery, authenticated freshness, restricted byte read-back)
    CDB_VERIFY_UNPAID_KEY   an approved registered-UNPAID key    (entitlement_required refusal)
  Administrative access is NOT exercised here: the protected operator owns it. It is reported as NOT_RUN, never as passed.

  Exit codes are the pipeline contract: 0 OK, 2 USAGE, 3 LOCKED (writer active), 4 PREFLIGHT_BLOCKED, 7 INTEGRITY_FAILURE, 10 PREPARED_NOT_PUBLISHED, 11 ADMISSION_DENIED,
  12 PARTIAL_PUBLICATION, 13 VERIFICATION_FAILED. A native step that fails with a contract code passes that code through; anything else is 1.

  Run it from a checkout of the reviewed revision (it needs the v3 launcher subcommands): git -C <Repo> fetch --no-tags origin <branch>, then
  git -C <Repo> switch --detach <Commit>. This script never switches, resets, stashes, cleans or force-anything.

.PARAMETER Mode                 Audit | Prepare | Verify | Reconcile.
.PARAMETER Commit               Full 40-hex source revision (Audit, Prepare). HEAD of -Repo must already be this commit.
.PARAMETER ExpectWorkerCommit   The commit the DEPLOYED Worker was built from, copied from the protected authority's own deployment record (Prepare).
.PARAMETER AuthorityCallerPath  Exact path of the protected final-admission caller script (Prepare; never searched for).
.PARAMETER OperatorAcknowledgesAuthorityReady
                                Explicit operator acknowledgement that the protected authority is staffed and ready NOW. It is recorded as ACKNOWLEDGED_NOT_VERIFIED. Never set for you.
.PARAMETER AcceptUnauthenticatedGenerationEvidence
                                Prepare only: proceed although no paid identity was available to read the production generation. Recorded as DEGRADED and carried into the hand-over.
.PARAMETER HandoffFile          handoff.json written by Prepare (Verify, Reconcile).
.PARAMETER HandoffSha256        Optional 64-hex pin of the hand-over file (Verify, Reconcile).
.PARAMETER VerifyEvidenceFile   verify.json written by Verify (Reconcile).
.PARAMETER PublicationReceiptFile
                                The protected authority's own publication receipt file (Reconcile). Bound by identifiers and SHA-256; its authenticity is the authority's mechanism.
.PARAMETER ConfirmReservation   The reservation id, typed (Reconcile). Must equal the hand-over's reservation.
.PARAMETER IncludeAnonymousProjectionProbe
                                Verify: also run scripts/verify_customer_delivery.py (anonymous FREE-projection parity). Advisory; it cannot establish paid delivery.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Audit', 'Prepare', 'Verify', 'Reconcile')][string]$Mode,
    [ValidatePattern('^([0-9a-f]{40})?$')][string]$Commit = '',
    [string]$Repo = 'C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM',
    [string]$DataRoot = 'C:\CDB\factory-live\portable',
    [string]$PythonExe = 'C:\cdb\venv\Scripts\python.exe',
    [string]$PwshExe = 'C:\Program Files\PowerShell\7\pwsh.exe',
    [string]$Distro = 'Ubuntu-24.04',
    [ValidatePattern('^([0-9a-f]{40})?$')][string]$ExpectWorkerCommit = '',
    [string]$AuthorityCallerPath = '',
    [switch]$OperatorAcknowledgesAuthorityReady,
    [switch]$AcceptUnauthenticatedGenerationEvidence,
    [string]$HandoffFile = '',
    [ValidatePattern('^([0-9a-f]{64})?$')][string]$HandoffSha256 = '',
    [string]$VerifyEvidenceFile = '',
    [string]$PublicationReceiptFile = '',
    [ValidatePattern('^([0-9a-f]{32})?$')][string]$ConfirmReservation = '',
    [switch]$IncludeAnonymousProjectionProbe,
    [ValidateRange(1, 600)][int]$ClockToleranceSeconds = 120,
    [ValidateRange(5, 60)][int]$MinWindowMinutes = 10,
    [ValidateRange(1, 59)][int]$VerifyFreshnessMinutes = 30,
    [ValidateRange(18, 30)][int]$ExpectedNodeMajor = 22
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false

# ---- 0. fixed facts of this run (each is checked; a wrong value stops the run, nothing is guessed) ----
$ScriptVersion = '3.0.0'
$HandoffSchema = 'cdb_recovery_handoff/2'
$VerifySchema = 'cdb_recovery_verify/1'
$SecretNames = @('CDB_VERIFY_PAID_KEY', 'CDB_VERIFY_UNPAID_KEY')
$ContractCodes = @(2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13)
$HoldCodes = @(6, 7, 11, 12)
$script:ExitCode = 1
$script:Blockers = [System.Collections.Generic.List[string]]::new()
$script:Facts = [ordered]@{}
$Ledger = [System.Collections.Generic.List[object]]::new()
$Stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$Evidence = Join-Path $DataRoot ('recovery\' + $Stamp + '-' + $Mode)
$State = Join-Path $DataRoot 'state'
$Work = Join-Path $DataRoot 'work'
$Launcher = Join-Path $Repo 'ops\portable_pipeline\launch.py'
$Adapter = Join-Path $Repo 'ops\portable_pipeline\windows\Invoke-CdbPipeline.ps1'
$Inspector = Join-Path $Repo 'ops\portable_pipeline\windows\Inspect-ProtectedAdmissionContract.ps1'
$Verifier = Join-Path $Repo 'scripts\restricted_surface_verify.py'
$Delivery = Join-Path $Repo 'scripts\verify_customer_delivery.py'
$FactoryCli = Join-Path $Repo 'ops\local_factory\cli.py'
$Cfg = Join-Path $Repo 'config\portable_pipeline.json'
$PreviousGitPrompt = $env:GIT_TERMINAL_PROMPT
$env:GIT_TERMINAL_PROMPT = '0'

function Get-Prop($Object, [string]$Name) {
    if ($null -eq $Object) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

function Get-Items($Value) {
    # Null-safe array read: nothing for $null, otherwise each element (so @(Get-Items ...) is never a one-element array holding $null).
    if ($null -eq $Value) { return }
    foreach ($i in @($Value)) { $i }
}

function Assert-NoSecret([string]$Text, [string]$Where) {
    foreach ($n in $SecretNames) {
        $v = [Environment]::GetEnvironmentVariable($n)
        if ((-not [string]::IsNullOrEmpty($v)) -and ($v.Length -ge 8) -and $Text.Contains($v)) {
            throw ('SECRET_IN_EVIDENCE: the value of ' + $n + ' appeared in ' + $Where + '. Nothing was written.')
        }
    }
}

function Save-Text([string]$Name, [string]$Text) {
    Assert-NoSecret $Text $Name
    [System.IO.File]::WriteAllText((Join-Path $Evidence $Name), $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Add-Phase([string]$Phase, [string]$Status, [string]$Detail) {
    Assert-NoSecret $Detail ('phase ' + $Phase)
    $Ledger.Add([ordered]@{
        phase = $Phase
        status = $Status
        at = (Get-Date).ToUniversalTime().ToString('o')
        detail = $Detail
    })
    Write-Host ('[{0}] {1}: {2}' -f $Phase, $Status, $Detail)
}

function Stop-Run([int]$Code, [string]$Reason, [string]$Detail) {
    $script:ExitCode = $Code
    Add-Phase 'STOP' $Reason $Detail
    throw ($Reason + ': ' + $Detail)
}

function Block-Run([int]$Code, [string]$Reason, [string]$Detail) {
    # Audit collects every blocker. Prepare, Verify and Reconcile stop at the first one: a gate is a gate.
    if ($Mode -eq 'Audit') {
        $script:Blockers.Add($Reason)
        Add-Phase 'BLOCKED' $Reason $Detail
        return
    }
    Stop-Run $Code $Reason $Detail
}

function Convert-ChildCode([int]$Code) {
    if ($ContractCodes -contains $Code) { return $Code }
    return 1
}

function ConvertTo-Instant($Value) {
    $r = [DateTimeOffset]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal
    if (($null -ne $Value) -and [DateTimeOffset]::TryParse([string]$Value, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$r)) { return $r }
    return $null
}

function Invoke-Capture {
    param([Parameter(Mandatory)][string]$Step, [Parameter(Mandatory)][string]$Exe, [string[]]$Arguments = @(), [int[]]$OkCodes = @(0), [switch]$Soft)
    $err = Join-Path $Evidence ($Step + '.stderr.log')
    $out = & $Exe @Arguments 2>$err
    $code = $LASTEXITCODE
    $text = ($out -join "`n")
    Save-Text ($Step + '.result.json') $text
    if (Test-Path -LiteralPath $err) {
        $errText = Get-Content -Raw -LiteralPath $err
        if ($null -ne $errText) {
            try {
                Assert-NoSecret $errText ($Step + '.stderr.log')
            } catch {
                Remove-Item -LiteralPath $err -Force
                throw
            }
        }
    }
    $doc = $null
    try { $doc = $text | ConvertFrom-Json -Depth 32 } catch { $doc = $null }
    $res = [pscustomobject]@{ Code = $code; Doc = $doc; Text = $text; Summary = (Get-Prop $doc 'summary'); Reason = (Get-Prop $doc 'reason') }
    if (($OkCodes -notcontains $code) -and (-not $Soft)) {
        Stop-Run (Convert-ChildCode $code) ($Step.ToUpperInvariant() + '_FAILED') ('exit code ' + $code + ', reason ' + $res.Reason + '. Evidence: ' + $Evidence)
    }
    return $res
}

function Invoke-Native {
    param([Parameter(Mandatory)][string]$Label, [Parameter(Mandatory)][string]$Exe, [string[]]$Arguments = @(), [int[]]$OkCodes = @(0))
    $raw = @(& $Exe @Arguments 2>&1)
    $code = $LASTEXITCODE
    $lines = @($raw | ForEach-Object { "$_" })
    $text = ($lines -join "`n")
    Save-Text ($Label + '.txt') $text
    if ($OkCodes -notcontains $code) {
        Stop-Run (Convert-ChildCode $code) ($Label.ToUpperInvariant() + '_FAILED') ('exit code ' + $code + ': ' + $text.Substring(0, [Math]::Min(600, $text.Length)))
    }
    return [pscustomobject]@{ Code = $code; Text = $text; Lines = $lines }
}

function ConvertTo-HostPath([string]$WindowsPath) {
    $r = Invoke-Native 'wslpath-a' 'wsl.exe' @('-d', $Distro, '--', 'wslpath', '-a', ($WindowsPath -replace '\\', '/'))
    return $r.Text.Trim()
}

function ConvertFrom-HostPath([string]$HostPath) {
    $r = Invoke-Native 'wslpath-w' 'wsl.exe' @('-d', $Distro, '--', 'wslpath', '-w', $HostPath)
    return $r.Text.Trim()
}

function Invoke-Cli {
    # The pipeline launcher under the Windows interpreter (state, candidate and reservation are always written by this one executable).
    param([Parameter(Mandatory)][string]$Step, [Parameter(Mandatory)][string[]]$CliArgs, [int[]]$OkCodes = @(0), [switch]$Soft)
    return Invoke-Capture -Step $Step -Exe $PythonExe -Arguments (@('-B', $Launcher) + $CliArgs) -OkCodes $OkCodes -Soft:$Soft
}

function Invoke-CliWsl {
    # The same launcher under the stage host (WSL) interpreter: the runtime that will actually run stages 5-8.
    param([Parameter(Mandatory)][string]$Step, [Parameter(Mandatory)][string[]]$CliArgs, [int[]]$OkCodes = @(0), [switch]$Soft)
    $argv = @('-d', $Distro, '--', 'python3', '-B', (ConvertTo-HostPath $Launcher)) + $CliArgs
    return Invoke-Capture -Step $Step -Exe 'wsl.exe' -Arguments $argv -OkCodes $OkCodes -Soft:$Soft
}

function Get-IdentityFlags {
    $paid = -not [string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable('CDB_VERIFY_PAID_KEY'))
    $unpaid = -not [string]::IsNullOrEmpty([Environment]::GetEnvironmentVariable('CDB_VERIFY_UNPAID_KEY'))
    return [pscustomobject]@{ Paid = $paid; Unpaid = $unpaid }
}

function Initialize-Run {
    foreach ($p in @($Repo, $PythonExe, $PwshExe, $Launcher, $Adapter, $Inspector, $Verifier, $Cfg)) {
        if (-not (Test-Path -LiteralPath $p)) { Stop-Run 4 'MISSING_ON_HOST' $p }
    }
    if (($Repo -match '\s') -or ($DataRoot -match '\s')) { Stop-Run 2 'PATHS_WITH_SPACES' 'paths with spaces are not supported by this procedure' }
    if ((@('Audit', 'Prepare') -contains $Mode) -and ($Commit -eq '')) { Stop-Run 2 'COMMIT_REQUIRED' ('-Commit (a full 40-hex SHA) is required in mode ' + $Mode) }
    $null = Get-Command git -ErrorAction Stop
    $PyVersion = (Invoke-Native 'init-python-version' $PythonExe @('-I', '-B', '-c', 'import sys;print(sys.version.split()[0])')).Text.Trim()
    foreach ($sub in @('writer-status', 'admission-status', 'handoff-bind', 'git-readiness', 'deployment-parity', 'verify-published')) {
        $h = Invoke-Capture -Step ('init-tooling-' + $sub) -Exe $PythonExe -Arguments @('-B', $Launcher, $sub, '--help') -Soft
        if ($h.Code -ne 0) { Stop-Run 4 'TOOLS_TOO_OLD' ('this checkout has no launcher subcommand ' + $sub + '. Switch the repository to the reviewed v3 revision first (see the header). Nothing was changed.') }
    }
    $flags = Get-IdentityFlags
    $script:Facts['script_version'] = $ScriptVersion
    $script:Facts['script_sha256'] = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $script:Facts['mode'] = $Mode
    $script:Facts['commit'] = $Commit
    $script:Facts['powershell'] = $PSVersionTable.PSVersion.ToString()
    $script:Facts['windows_python'] = $PyVersion
    $script:Facts['paid_identity_supplied'] = $flags.Paid
    $script:Facts['unpaid_identity_supplied'] = $flags.Unpaid
    Add-Phase '0' 'OK' ('mode {0}, script {1}, PowerShell {2}, Windows Python {3}, paid identity {4}, unpaid identity {5}, evidence {6}' -f $Mode, $ScriptVersion, $PSVersionTable.PSVersion, $PyVersion, $flags.Paid, $flags.Unpaid, $Evidence)
}

# ---- A. clocks: Windows UTC, WSL UTC and the UTC of both Python interpreters must agree ----
function Test-Clocks {
    $win = [DateTimeOffset]::UtcNow
    $wslText = (Invoke-Native 'A-wsl-clock' 'wsl.exe' @('-d', $Distro, '--', 'date', '-u', '+%Y-%m-%dT%H:%M:%SZ')).Text.Trim()
    $pyCode = 'import datetime;print(datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))'
    $winPy = (Invoke-Native 'A-windows-python-clock' $PythonExe @('-I', '-B', '-c', $pyCode)).Text.Trim()
    $wslPy = (Invoke-Native 'A-wsl-python-clock' 'wsl.exe' @('-d', $Distro, '--', 'python3', '-c', $pyCode)).Text.Trim()
    $instants = @($win, (ConvertTo-Instant $wslText), (ConvertTo-Instant $winPy), (ConvertTo-Instant $wslPy))
    if (@($instants | Where-Object { $null -eq $_ }).Count -gt 0) { Block-Run 4 'CLOCK_UNREADABLE' ('wsl [' + $wslText + '] windows-python [' + $winPy + '] wsl-python [' + $wslPy + ']') }
    $ticks = @($instants | ForEach-Object { $_.UtcTicks })
    $skew = (($ticks | Measure-Object -Maximum).Maximum - ($ticks | Measure-Object -Minimum).Minimum) / [double][TimeSpan]::TicksPerSecond
    $script:Facts['clock_skew_seconds'] = [Math]::Round($skew, 1)
    $script:Facts['local_time_zone'] = [TimeZoneInfo]::Local.Id
    if ($skew -gt $ClockToleranceSeconds) { Block-Run 4 'CLOCK_SKEW' ('{0:N0} s between Windows, WSL and the two Python UTC clocks (limit {1}). Fix the clock (for example wsl --shutdown after resume): this procedure never changes a clock.' -f $skew, $ClockToleranceSeconds) }
    Add-Phase 'A' 'OK' ('UTC {0}, max skew {1:N1} s over 4 clocks, local zone {2}' -f $win.ToString('o'), $skew, [TimeZoneInfo]::Local.Id)
}

# ---- B. git: tracked + untracked + worktrees + effective TLS + clone shape + the MINIMUM object set (never the full history) ----
function Test-Git {
    param([switch]$Remediate)
    $g = Invoke-Cli -Step 'B-git-readiness' -CliArgs @('git-readiness', '--repo', $Repo, '--commit', $Commit) -Soft
    $s = $g.Summary
    $reasons = @(Get-Items (Get-Prop $s 'reasons'))
    $remediable = @($reasons | Where-Object { $_ -like 'OBJECTS_MISSING:*' })
    $hard = @($reasons | Where-Object { $_ -notlike 'OBJECTS_MISSING:*' })
    $script:Facts['git'] = [ordered]@{ head = (Get-Prop $s 'head'); branch = (Get-Prop $s 'branch'); head_is_requested_commit = (Get-Prop $s 'head_is_requested_commit'); reasons = $reasons
                                       worktrees = (Get-Prop (Get-Prop $s 'worktrees') 'count'); untracked = (Get-Prop (Get-Prop $s 'worktree') 'untracked'); promisor_remote = (Get-Prop (Get-Prop $s 'clone_shape') 'promisor_remote')
                                       tls_overrides = @(Get-Items (Get-Prop (Get-Prop $s 'tls') 'environment_overrides_present')) }
    if ((Get-Prop $s 'head_is_requested_commit') -ne $true) {
        Block-Run 4 'HEAD_NOT_THE_REQUESTED_COMMIT' ('HEAD is ' + (Get-Prop $s 'head') + ', not ' + $Commit + '. Switch it yourself (non-destructive): git -C ' + $Repo + ' fetch --no-tags origin <branch>  then  git -C ' + $Repo + ' switch --detach ' + $Commit + '. This procedure never switches, resets, stashes or cleans.')
    }
    foreach ($r in $hard) { Block-Run 4 ('GIT_' + (($r -split ':')[0])) ('git-readiness reported ' + $r + ' (see B-git-readiness.result.json). Operator data is never touched.') }
    if (($remediable.Count -gt 0) -and $Remediate) {
        $m = Invoke-Cli -Step 'B-git-materialize' -CliArgs @('git-readiness', '--repo', $Repo, '--commit', $Commit, '--materialize') -Soft
        if ($m.Code -ne 0) { Block-Run 4 'GIT_OBJECT_RETRIEVAL_FAILED' ('bounded retrieval of the missing export objects failed: ' + (Get-Prop (Get-Prop $m.Summary 'materialize') 'reason') + '. Nothing else was changed.') }
        Add-Phase 'B' 'MATERIALIZED' ('missing export objects fetched (' + $remediable[0] + ' before); TLS verification stayed on')
    } elseif ($remediable.Count -gt 0) {
        Block-Run 4 'GIT_OBJECTS_MISSING' ($remediable[0] + ' export object(s) are not local; Prepare downloads exactly these (bounded) and nothing else')
    }
    $w = Invoke-CliWsl -Step 'B-git-readiness-wsl' -CliArgs @('git-readiness', '--repo', (ConvertTo-HostPath $Repo), '--commit', $Commit) -Soft
    $wr = @(Get-Items (Get-Prop $w.Summary 'reasons') | Where-Object { $_ -notlike 'OBJECTS_MISSING:*' })
    if ($wr.Count -gt 0) { Block-Run 4 'WSL_GIT_NOT_READY' ('WSL git reports ' + ($wr -join ', ') + ' for the same repository (see B-git-readiness-wsl.result.json)') }
    Add-Phase 'B' 'OK' ('HEAD {0}, branch [{1}], worktrees {2}, untracked {3}, TLS verification on, WSL git agrees' -f (Get-Prop $s 'head'), (Get-Prop $s 'branch'), (Get-Prop (Get-Prop $s 'worktrees') 'count'), (Get-Prop (Get-Prop $s 'worktree') 'untracked'))
}

# ---- C. stage runtime: the real contract (venv fingerprint + step-environment probe at THIS commit), not a version regex ----
function Test-Runtime {
    param([switch]$Remediate)
    $user = (Invoke-Native 'C-wsl-user' 'wsl.exe' @('-d', $Distro, '--', 'id', '-un')).Text.Trim()
    $wslHome = (Invoke-Native 'C-wsl-home' 'wsl.exe' @('-d', $Distro, '--', 'printenv', 'HOME')).Text.Trim()
    if ($wslHome -notmatch '^/(home/[A-Za-z0-9._-]+|root)$') { Block-Run 4 'WSL_HOME_UNEXPECTED' ('HOME is ' + $wslHome) }
    $py = (Invoke-Native 'C-wsl-python' 'wsl.exe' @('-d', $Distro, '--', 'python3', '--version')).Text.Trim()
    $node = (Invoke-Native 'C-wsl-node' 'wsl.exe' @('-d', $Distro, '--', 'node', '--version')).Text.Trim()
    if ($node -notmatch ('^v' + $ExpectedNodeMajor + '\.')) { Block-Run 4 'NODE_MAJOR_UNSUPPORTED' ('the gateway predicates run under Node ' + $ExpectedNodeMajor + ' (the repository workflows declare it); found ' + $node) }
    $script:StageVenv = $wslHome + '/.cdb/stage-venv'
    $repoWsl = ConvertTo-HostPath $Repo
    $v = Invoke-CliWsl -Step 'C-stage-venv-check' -CliArgs @('stage-venv', '--repo', $repoWsl, '--commit', $Commit, '--venv', $script:StageVenv, '--check-only') -Soft
    if ($v.Code -ne 0) {
        if ($Remediate) {
            $v = Invoke-CliWsl -Step 'C-stage-venv-build' -CliArgs @('stage-venv', '--repo', $repoWsl, '--commit', $Commit, '--venv', $script:StageVenv)
        } else {
            Block-Run 4 'STAGE_VENV_NOT_READY' ('stage-venv --check-only: ' + $v.Reason + '. Prepare builds it (idempotent, unprivileged, pins from requirements.txt at this commit).')
        }
    }
    $rt = Invoke-CliWsl -Step 'C-runtime-check' -CliArgs @('runtime-check', '--repo', $repoWsl, '--commit', $Commit, '--stage-venv', $script:StageVenv) -Soft
    if ($rt.Reason -ne 'RUNTIME_READY') { Block-Run 4 'RUNTIME_NOT_READY' ('runtime-check reported ' + $rt.Reason + ' (exit ' + $rt.Code + ')') }
    $script:Facts['runtime'] = [ordered]@{ wsl_user = $user; wsl_home = $wslHome; python = $py; node = $node; stage_venv = $script:StageVenv; venv_status = $v.Reason; runtime_check = $rt.Reason }
    Add-Phase 'C' 'OK' ('WSL user {0}, HOME {1}, {2}, node {3}, venv {4} ({5}), runtime-check {6}' -f $user, $wslHome, $py, $node, $script:StageVenv, $v.Reason, $rt.Reason)
}

# ---- D. the slot the resolver selects NOW (the adapter resolves again; the executed slot is what binds, see Prepare) ----
function Resolve-PreflightSlot {
    $slot = Invoke-Cli -Step 'D-slot' -CliArgs @('slot', '--config', $Cfg)
    $status = Invoke-Cli -Step 'D-status' -CliArgs @('status', '--state-dir', $State)
    $script:PreflightSlot = [string](Get-Prop $slot.Doc 'slot')
    $row = Get-Prop (Get-Prop $status.Doc 'recent_slots') $script:PreflightSlot
    $script:Facts['slot'] = [ordered]@{ preflight = $script:PreflightSlot; phase = (Get-Prop $slot.Doc 'phase'); next_slot_start_utc = (Get-Prop $slot.Doc 'next_slot_start_utc'); ledger_status = (Get-Prop $row 'status')
                                        state_generation = (Get-Prop $status.Doc 'current_generation') }
    if ((Get-Prop $row 'status') -eq 'COMMITTED') {
        Block-Run 4 'SLOT_ALREADY_COMMITTED' ('slot ' + $script:PreflightSlot + ' is already COMMITTED; an already-committed historical slot is never reused to bypass acquisition. Next slot starts ' + (Get-Prop $slot.Doc 'next_slot_start_utc'))
    }
    Add-Phase 'D' 'OK' ('preflight slot {0} phase {1} ledger status [{2}] state generation {3}' -f $script:PreflightSlot, (Get-Prop $slot.Doc 'phase'), (Get-Prop $row 'status'), (Get-Prop $status.Doc 'current_generation'))
}

# ---- E. identity-aware production observation (reuses scripts/restricted_surface_verify.py; no wildcard route selection, no universal HTTP 200) ----
function Invoke-IdentityProbe {
    param([Parameter(Mandatory)][string]$Step)
    $receiptPath = Join-Path $Evidence ($Step + '.receipt.json')
    $r = Invoke-Capture -Step $Step -Exe $PythonExe -Arguments @('-I', '-B', $Verifier, '--out', $receiptPath) -OkCodes @(0, 2) -Soft
    if (($r.Code -ne 0) -and ($r.Code -ne 2)) { Stop-Run 4 'IDENTITY_PROBE_UNUSABLE' ('restricted_surface_verify exited ' + $r.Code) }
    if ($null -eq $r.Doc) { Stop-Run 4 'IDENTITY_PROBE_UNUSABLE' 'the verifier printed no JSON receipt' }
    return $r.Doc
}

function Get-FailedChecks($Receipt) {
    return @(Get-Items (Get-Prop $Receipt 'checks') | Where-Object { (Get-Prop $_ 'result') -eq 'FAIL' })
}

function Observe-Production {
    $rec = Invoke-IdentityProbe -Step 'E-identity-probe'
    $failed = Get-FailedChecks $rec
    $anon = Get-Prop $rec 'anonymous_health'
    $auth = Get-Prop $rec 'health'
    $rejected = @($failed | Where-Object { [string](Get-Prop $_ 'detail') -like '*credential_rejected=True*' }).Count
    $generation = $null
    $evidenceKind = 'NONE'
    if ($null -ne (Get-Prop $auth 'generated_at')) {
        $generation = [string](Get-Prop $auth 'generated_at')
        $evidenceKind = 'AUTHENTICATED'
    } elseif ($null -ne (Get-Prop $anon 'generated_at')) {
        $generation = [string](Get-Prop $anon 'generated_at')
        $evidenceKind = 'ANONYMOUS_PROJECTION'
    }
    $script:ProductionGeneration = $generation
    $script:ProductionEvidence = $evidenceKind
    $script:Facts['production'] = [ordered]@{ verdict = (Get-Prop $rec 'verdict'); anonymous_boundary_verified = (Get-Prop $rec 'anonymous_boundary_verified'); paid_access_verified = (Get-Prop $rec 'paid_access_verified')
                                              unpaid_refusal_verified = (Get-Prop $rec 'unpaid_refusal_verified'); authenticated_freshness_verified = (Get-Prop $rec 'authenticated_freshness_verified')
                                              anonymous_health_http = (Get-Prop $anon 'http'); anonymous_health_status = (Get-Prop $anon 'status'); generation = $generation; generation_evidence = $evidenceKind
                                              administrative_access = 'NOT_RUN: owned by the protected operator'; failed_checks = @($failed | ForEach-Object { [string](Get-Prop $_ 'check') }) }
    Add-Phase 'E' 'OBSERVED' ('verdict {0}; anonymous boundary {1}; paid {2}; unpaid {3}; authenticated freshness {4}; anonymous /api/health HTTP {5} status {6}; generation [{7}] via {8}; failed checks: {9}' -f (Get-Prop $rec 'verdict'), (Get-Prop $rec 'anonymous_boundary_verified'), (Get-Prop $rec 'paid_access_verified'), (Get-Prop $rec 'unpaid_refusal_verified'), (Get-Prop $rec 'authenticated_freshness_verified'), (Get-Prop $anon 'http'), (Get-Prop $anon 'status'), $generation, $evidenceKind, (($failed | ForEach-Object { [string](Get-Prop $_ 'check') }) -join ' | '))
    if ((Get-Prop $rec 'anonymous_boundary_verified') -ne $true) {
        Block-Run 4 'CONTAINMENT_NOT_VERIFIED' ('an anonymous check failed: ' + (($failed | ForEach-Object { [string](Get-Prop $_ 'check') }) -join ' | ') + ' (see E-identity-probe.receipt.json). An anonymous 200 on restricted intelligence, an unsafe refusal or a public commercial route that is down all stop here. No new intelligence is prepared or published until the protected containment deployment is verified.')
    }
    if ($rejected -gt 0) { Block-Run 4 'PAID_CREDENTIAL_REJECTED' 'the gateway rejected the supplied CDB_VERIFY_PAID_KEY (HTTP 401): it is not an approved entitlement. Obtain a valid probe identity from protected custody.' }
    return $rec
}

# ---- F. writer exclusion: local atomic evidence (native locks, fence, reservation, slot ledger, hold, serving pointer) plus the production generation; never anonymous HTTP outcomes ----
function Test-WriterExclusion {
    $args2 = @('writer-status', '--state-dir', $State, '--production-evidence', $script:ProductionEvidence)
    if ($null -ne $script:ProductionGeneration) { $args2 += @('--production-generated-at', $script:ProductionGeneration) }
    $w = Invoke-Cli -Step 'F-writer-status' -CliArgs $args2
    $verdict = [string](Get-Prop $w.Summary 'verdict')
    $script:Facts['writer'] = [ordered]@{ verdict = $verdict; reasons = @(Get-Items (Get-Prop $w.Summary 'blocking_reasons')); locks = (Get-Prop $w.Summary 'locks'); fence_token = (Get-Prop (Get-Prop $w.Summary 'fence') 'token') }
    if ($verdict -eq 'WRITER_ACTIVE') { Block-Run 3 'WRITER_ACTIVE' ('a native lock or a RUNNING slot is held: ' + ((@(Get-Items (Get-Prop $w.Summary 'blocking_reasons'))) -join ', ') + '. This procedure never stops another process.') }
    if (@('CLEAR', 'CLEAR_COLD_START') -notcontains $verdict) { Block-Run 4 $verdict ((@(Get-Items (Get-Prop $w.Summary 'blocking_reasons'))) -join ', ') }
    if ($script:ProductionEvidence -ne 'AUTHENTICATED') {
        if (($Mode -eq 'Prepare') -and (-not $AcceptUnauthenticatedGenerationEvidence)) {
            Block-Run 4 'AUTHENTICATED_GENERATION_EVIDENCE_REQUIRED' 'no paid identity read the production generation (set CDB_VERIFY_PAID_KEY from protected custody), or pass -AcceptUnauthenticatedGenerationEvidence to proceed on local evidence only (recorded as DEGRADED in the hand-over).'
        }
        Add-Phase 'F' 'DEGRADED' ('production generation evidence is ' + $script:ProductionEvidence + ', not AUTHENTICATED: writer exclusion rests on local atomic evidence')
    }
    $others = @(Get-CimInstance Win32_Process | Where-Object { ($_.ProcessId -ne $PID) -and $_.CommandLine -and ($_.CommandLine -match 'Invoke-CdbPipeline|portable_pipeline[\\/]launch\.py|ops[\\/]local_factory') })
    if ($others.Count -gt 0) { Block-Run 3 'OTHER_PIPELINE_PROCESS_RUNNING' ('process id(s) ' + (($others | ForEach-Object { $_.ProcessId }) -join ', ') + ' on Windows. Wait for it: nothing is terminated.') }
    $wslBusy = Invoke-Native 'F-wsl-processes' 'wsl.exe' @('-d', $Distro, '--exec', 'pgrep', '-af', '[l]aunch\.py') -OkCodes @(0, 1)
    if ($wslBusy.Code -eq 0) { Block-Run 3 'OTHER_PIPELINE_PROCESS_RUNNING_IN_WSL' $wslBusy.Text }
    Add-Phase 'F' 'OK' ('writer verdict {0}; no other pipeline process; production generation evidence {1}' -f $verdict, $script:ProductionEvidence)
}

# ---- G. authority readiness: what this host CAN verify, and an explicit list of what it cannot ----
function Test-AuthorityReadiness {
    $verified = [System.Collections.Generic.List[string]]::new()
    if ($AuthorityCallerPath -eq '') {
        if ($Mode -eq 'Prepare') {
            Block-Run 4 'AUTHORITY_CALLER_PATH_REQUIRED' 'pass the exact path of the protected final-admission caller (-AuthorityCallerPath); it is never searched for'
        } else {
            Add-Phase 'G' 'NOT_INSPECTED' 'no -AuthorityCallerPath: the protected caller was neither inspected nor verified (Prepare requires it)'
        }
    } else {
        $inspection = Join-Path $Evidence 'G-protected-inspection.json'
        $null = Invoke-Capture -Step 'G-inspect-caller' -Exe $PwshExe -Arguments @('-NoProfile', '-NonInteractive', '-File', $Inspector, '-CallerPath', $AuthorityCallerPath, '-OutFile', $inspection)
        $ins = Get-Content -Raw -LiteralPath $inspection | ConvertFrom-Json -Depth 32
        $caller = Get-Prop $ins 'caller'
        if ((Get-Prop $caller 'exists') -ne $true) { Block-Run 4 'AUTHORITY_CALLER_ABSENT' $AuthorityCallerPath }
        elseif ((Get-Prop $caller 'matches_recorded') -ne $true) { Block-Run 4 'AUTHORITY_CALLER_NOT_THE_RECORDED_ONE' 'the caller script hash differs from the recorded one: it is not the reviewed protected caller' }
        elseif ([int](Get-Prop $caller 'parse_error_count') -ne 0) { Block-Run 4 'AUTHORITY_CALLER_DOES_NOT_PARSE' ('parse errors: ' + (Get-Prop $caller 'parse_error_count')) }
        else { $verified.Add('protected caller present, equals the recorded SHA-256 and parses') }
        $script:ProtectedInspection = $inspection
    }
    if ($ExpectWorkerCommit -eq '') {
        if ($Mode -eq 'Prepare') {
            Block-Run 4 'DEPLOYED_WORKER_COMMIT_REQUIRED' 'pass -ExpectWorkerCommit exactly as the protected authority recorded it (its own deployment record), never one read from this machine'
        } else {
            Add-Phase 'G' 'NOT_INSPECTED' 'no -ExpectWorkerCommit: deployed Worker parity was not checked (Prepare requires it)'
        }
    } else {
        $dp = Invoke-Cli -Step 'G-deployment-parity' -CliArgs @('deployment-parity', '--repo', $Repo, '--expect-worker-commit', $ExpectWorkerCommit) -Soft
        if ($dp.Code -ne 0) { Block-Run 4 'DEPLOYED_WORKER_PARITY_NOT_ESTABLISHED' ((@(Get-Items (Get-Prop $dp.Summary 'reasons'))) -join ', ') }
        else { $verified.Add('gateway Worker sources at this checkout equal those at the deployed Worker commit') }
    }
    if (($Mode -eq 'Prepare') -and (-not $OperatorAcknowledgesAuthorityReady)) {
        Block-Run 4 'OPERATOR_ACKNOWLEDGEMENT_REQUIRED' 'pass -OperatorAcknowledgesAuthorityReady only after the protected authority confirms it is staffed and ready NOW (it is recorded as an acknowledgement, not as evidence)'
    }
    $unverifiable = @(
        'protected operator availability: ACKNOWLEDGED_NOT_VERIFIED (protected authority)',
        'correct production writer and target: ACKNOWLEDGED_NOT_VERIFIED (protected authority)',
        'required role receipts: ACKNOWLEDGED_NOT_VERIFIED (protected authority)',
        'release grant: ACKNOWLEDGED_NOT_VERIFIED (protected authority; never fabricated here)',
        'rollback availability: ACKNOWLEDGED_NOT_VERIFIED (protected authority)',
        'resource and financial evidence producers: ACKNOWLEDGED_NOT_VERIFIED (protected authority)',
        'current transaction state of the production writer: ACKNOWLEDGED_NOT_VERIFIED (protected authority)')
    $script:Facts['authority_readiness'] = [ordered]@{ verified_here = @($verified); acknowledged_not_verified = $unverifiable; operator_acknowledged = [bool]$OperatorAcknowledgesAuthorityReady }
    $gStatus = $(if ($verified.Count -gt 0) { 'OK' } else { 'NOT_INSPECTED' })
    Add-Phase 'G' $gStatus ('verified here: [{0}]; acknowledged, NOT verified: {1} item(s) (the authority owns them)' -f (@($verified) -join '; '), $unverifiable.Count)
}

# ---- H. host coordination: scheduled tasks (reported; a RUNNING one blocks) ----
function Test-HostCoordination {
    $tasks = @(Get-ScheduledTask -TaskName 'CDB-APEX-*' -ErrorAction SilentlyContinue)
    $rows = @()
    foreach ($t in $tasks) {
        $rows += ('{0}={1}' -f $t.TaskName, $t.State)
        if ([string]$t.State -eq 'Running') { Block-Run 3 'SCHEDULED_TASK_RUNNING' ($t.TaskName + ' is running now. Wait for it: single-writer fencing would stop one of the two runs anyway, and nothing is terminated.') }
    }
    $script:Facts['scheduled_tasks'] = $rows
    Add-Phase 'H' 'OK' ('{0} CDB-APEX task(s): {1}' -f $tasks.Count, ($rows -join ', '))
}

function Invoke-Preflight {
    param([switch]$Remediate)
    Test-Clocks
    Test-Git -Remediate:$Remediate
    Test-Runtime -Remediate:$Remediate
    Resolve-PreflightSlot
    $null = Observe-Production
    Test-WriterExclusion
    Test-AuthorityReadiness
    Test-HostCoordination
}

function Write-Json([string]$Name, $Object) {
    $text = $Object | ConvertTo-Json -Depth 12
    Save-Text $Name $text
    return (Get-FileHash -LiteralPath (Join-Path $Evidence $Name) -Algorithm SHA256).Hash.ToLowerInvariant()
}

# ---- MODE: Audit (read-only) ----
function Invoke-Audit {
    Invoke-Preflight
    $ready = ($script:Blockers.Count -eq 0)
    $doc = [ordered]@{ schema = 'cdb_recovery_audit/1'; at = (Get-Date).ToUniversalTime().ToString('o'); read_only = $true; ready_for_prepare = $ready; blockers = @($script:Blockers); facts = $script:Facts }
    $sha = Write-Json 'audit.json' $doc
    Add-Phase 'AUDIT' $(if ($ready) { 'READY_FOR_PREPARE' } else { 'NOT_READY' }) ('{0} blocker(s): {1}; audit.json sha256 {2}' -f $script:Blockers.Count, (@($script:Blockers) -join ', '), $sha)
    $script:ExitCode = $(if ($ready) { 0 } else { 4 })
}

# ---- MODE: Prepare (authorized candidate preparation; mutates the object store, venv, state, candidate and reservation; never publishes) ----
function Invoke-Prepare {
    Invoke-Preflight -Remediate
    $null = Invoke-Cli -Step 'P1-selftest' -CliArgs @('selftest')
    $baseline = Invoke-Cli -Step 'P1-commercial-baseline' -CliArgs @('commercial-baseline', '--repo', $Repo, '--commit', $Commit, '--require-all')
    Add-Phase 'P1' 'OK' ('offline selftest passed; R10 commercial baseline ' + $baseline.Reason)
    $adapterArgs = @('-NoProfile', '-NonInteractive', '-File', $Adapter, '-Repo', $Repo, '-Commit', $Commit, '-StateDir', $State, '-WorkRoot', $Work, '-PythonExe', $PythonExe, '-StagesHost', 'Wsl', '-WslDistro', $Distro, '-StageVenv', $script:StageVenv, '-ConfigFile', $Cfg)
    $cycle = Invoke-Capture -Step 'P2-cycle-summary' -Exe $PwshExe -Arguments $adapterArgs -OkCodes @(10) -Soft
    $adapterDoc = $cycle.Doc
    if ($cycle.Code -ne 10) {
        if ($HoldCodes -contains $cycle.Code) { $null = Invoke-Cli -Step 'P2-hold-status' -CliArgs @('hold-status', '--state-dir', $State) -Soft }
        Stop-Run (Convert-ChildCode $cycle.Code) 'CYCLE_DID_NOT_REACH_PREPARED' ('exit ' + $cycle.Code + ' ' + (Get-Prop $adapterDoc 'exit_name') + ': ' + (Get-Prop $adapterDoc 'reason') + ' (failed step ' + (Get-Prop $adapterDoc 'failed_step') + '). Evidence: ' + $Evidence + ' and ' + $Work + '\logs')
    }
    $adapterFile = Join-Path $Evidence 'P2-cycle-summary.result.json'
    $bind = Invoke-Cli -Step 'P3-handoff-bind' -CliArgs @('handoff-bind', '--adapter-result', $adapterFile, '--state-dir', $State, '--commit', $Commit, '--preflight-slot', $script:PreflightSlot, '--min-window-minutes', [string]$MinWindowMinutes, '--out', (Join-Path $Evidence 'P3-binding.json')) -Soft
    if ($bind.Code -ne 0) { Stop-Run 4 'HANDOFF_BINDING_FAILED' ((@(Get-Items (Get-Prop $bind.Summary 'reasons'))) -join ', ') }
    $b = Get-Prop $bind.Summary 'bound'
    $win = Get-Prop $bind.Summary 'window'
    if ([bool](Get-Prop $b 'slot_rollover')) { Add-Phase 'P3' 'SLOT_ROLLOVER' ('the adapter executed slot ' + (Get-Prop $b 'executed_slot') + ' after preflight slot ' + (Get-Prop $b 'preflight_slot') + ': the hand-over binds the EXECUTED slot') }
    $cand = Get-Prop $adapterDoc 'candidate'
    $adm = Get-Prop $adapterDoc 'admission'
    $candPath = [string](Get-Prop $cand 'path')
    $payloadFeed = Join-Path $candPath 'payload\api\feed.json'
    $null = Invoke-Cli -Step 'P4-verify-candidate' -CliArgs @('verify-candidate', '--candidate', $candPath)
    $null = Invoke-Cli -Step 'P4-verify-surfaces' -CliArgs @('verify-surfaces', '--candidate', $candPath)
    $null = Invoke-Cli -Step 'P4-verify-serving' -CliArgs @('verify-serving', '--canonical', $payloadFeed, '--candidate', $candPath, '--require-certification')
    $evidenceFile = [string](Get-Prop $adm 'evidence_path')
    $pubWorkspace = [string](Get-Prop (Get-Prop $adapterDoc 'publisher_workspace') 'path')
    $dry = Invoke-Cli -Step 'P4-verify-admission-dry-run' -CliArgs @('verify-admission', '--candidate', $candPath, '--state-dir', $State, '--evidence', $evidenceFile, '--reservation', ([string](Get-Prop $adm 'reservation')), '--expect-worker-commit', $ExpectWorkerCommit, '--parity-repo', $Repo, '--workspace', $pubWorkspace, '--no-mark') -Soft
    if ($dry.Code -ne 0) { Stop-Run 11 'ADMISSION_DRY_RUN_DENIED' ('verify-admission --no-mark: ' + $dry.Reason + '. The candidate is not handed over. The reservation stays outstanding until an operator decides (admission-status, admission-resolve).') }
    $stageEvidence = ConvertFrom-HostPath ([string](Get-Prop (Get-Prop $adapterDoc 'stages') 'evidence'))
    $matrixOut = Join-Path $Evidence 'P5-handoff-matrix.json'
    $matrixArgs = @('handoff-matrix', '--workspace', $pubWorkspace, '--state-dir', $State, '--slot', ([string](Get-Prop $b 'executed_slot')), '--ingest-evidence', ([string](Get-Prop (Get-Prop $adapterDoc 'ingest') 'evidence')), '--stage-evidence', $stageEvidence, '--candidate', $candPath, '--admission-evidence', $evidenceFile, '--out', $matrixOut)
    if ($script:ProtectedInspection) { $matrixArgs += @('--protected-inspection', $script:ProtectedInspection) }
    $null = Invoke-Cli -Step 'P5-handoff-matrix' -OkCodes @(0, 10) -CliArgs $matrixArgs
    $handoff = [ordered]@{
        schema = $HandoffSchema
        prepared_at = (Get-Date).ToUniversalTime().ToString('o')
        published = $false
        script_version = $ScriptVersion
        script_sha256 = $script:Facts['script_sha256']
        commit = $Commit
        run_id = Get-Prop $adapterDoc 'run_id'
        executed_slot = Get-Prop $b 'executed_slot'
        preflight_slot = Get-Prop $b 'preflight_slot'
        slot_rollover = [bool](Get-Prop $b 'slot_rollover')
        state_generation = Get-Prop $b 'state_generation'
        served_generation_at = Get-Prop $b 'served_generation_at'
        served_item_count = Get-Prop $b 'served_item_count'
        publication_generation_id = Get-Prop $b 'publication_generation_id'
        candidate_id = Get-Prop $b 'candidate_id'
        candidate_path = $candPath
        manifest_sha256 = Get-Prop $b 'manifest_sha256'
        stage_evidence_sha256 = Get-Prop $b 'stage_evidence_sha256'
        reservation = Get-Prop $b 'reservation_id'
        admission_evidence = $evidenceFile
        admission_evidence_sha256 = Get-Prop $b 'admission_evidence_sha256'
        window_ends_at = Get-Prop $win 'ends_at'
        window_binding_limit = Get-Prop $win 'binding_limit'
        window_minutes_left = Get-Prop $win 'minutes_left'
        expect_worker_commit = $ExpectWorkerCommit
        production_generation_evidence = $script:ProductionEvidence
        degraded = @($(if ($script:ProductionEvidence -ne 'AUTHENTICATED') { 'WRITER_EXCLUSION_WITHOUT_AUTHENTICATED_GENERATION' }))
        authority_readiness = $script:Facts['authority_readiness']
        handoff_matrix = $matrixOut
        publisher_workspace = $pubWorkspace
        logs = (Join-Path $Work ('logs\' + (Get-Prop $adapterDoc 'run_id')))
    }
    $handoffSha = Write-Json 'handoff.json' $handoff
    Add-Phase 'P6' 'HANDOFF_READY' ('hand-over {0} sha256 {1}; publication window ends {2} (limit: {3}, {4} min left)' -f (Join-Path $Evidence 'handoff.json'), $handoffSha, (Get-Prop $win 'ends_at'), (Get-Prop $win 'binding_limit'), (Get-Prop $win 'minutes_left'))
    Write-Host ''
    Write-Host 'HAND OVER TO THE PROTECTED PUBLICATION AUTHORITY. It runs verify-admission (marking) with its own Worker commit immediately before its first write. NOTHING WAS PUBLISHED.'
    Write-Host ('Next: Invoke-CdbRecovery.ps1 -Mode Verify -HandoffFile ' + (Join-Path $Evidence 'handoff.json') + ' -HandoffSha256 ' + $handoffSha)
    $script:ExitCode = 10
}

function Read-Handoff {
    if ($HandoffFile -eq '' -or -not (Test-Path -LiteralPath $HandoffFile)) { Stop-Run 2 'HANDOFF_FILE_REQUIRED' 'pass -HandoffFile (the handoff.json written by Prepare)' }
    $sha = (Get-FileHash -LiteralPath $HandoffFile -Algorithm SHA256).Hash.ToLowerInvariant()
    if (($HandoffSha256 -ne '') -and ($sha -ne $HandoffSha256)) { Stop-Run 7 'HANDOFF_DIGEST_MISMATCH' 'the hand-over file differs from the pinned SHA-256' }
    $h = Get-Content -Raw -LiteralPath $HandoffFile | ConvertFrom-Json -Depth 32
    if ((Get-Prop $h 'schema') -ne $HandoffSchema) { Stop-Run 2 'HANDOFF_SCHEMA_UNSUPPORTED' ('expected ' + $HandoffSchema + '; a v1 hand-over is not accepted: it did not bind the executed slot') }
    $script:HandoffSha = $sha
    return $h
}

# ---- MODE: Verify (read-only) ----
function Invoke-Verify {
    $h = Read-Handoff
    $candPath = [string](Get-Prop $h 'candidate_path')
    $null = Invoke-Cli -Step 'V0-verify-candidate' -CliArgs @('verify-candidate', '--candidate', $candPath)
    $flags = Get-IdentityFlags
    # V1 identity-aware: anonymous refused (401), unpaid refused (403), paid delivered (200 + schema). An anonymous 401/403 never fails availability; an anonymous 200 on restricted data always fails security.
    $rec = Invoke-IdentityProbe -Step 'V1-identity-probe'
    $failed = Get-FailedChecks $rec
    $security = (Get-Prop $rec 'anonymous_boundary_verified') -eq $true
    # V2 authenticated freshness from the EXACT health route, bound to the candidate's own served generation (feed generated_at), not to build or commit times.
    $health = Get-Prop $rec 'health'
    $anon = Get-Prop $rec 'anonymous_health'
    $anonOk = (([int](Get-Prop $anon 'http')) -eq 200) -and ((Get-Prop $anon 'status') -eq 'ok')
    $genOk = $false
    $countOk = $false
    if ($null -ne $health) {
        $served = ConvertTo-Instant (Get-Prop $h 'served_generation_at')
        $live = ConvertTo-Instant (Get-Prop $health 'generated_at')
        $genOk = (($null -ne $served) -and ($null -ne $live) -and ($served -eq $live))
        $countOk = (($null -ne (Get-Prop $health 'advisory_count')) -and ($null -ne (Get-Prop $h 'served_item_count')) -and ([int](Get-Prop $health 'advisory_count') -eq [int](Get-Prop $h 'served_item_count')))
    }
    $fresh = ((Get-Prop $rec 'authenticated_freshness_verified') -eq $true) -and $genOk -and $countOk
    # V3 byte-for-byte read-back; restricted files need the paid identity, public files are read anonymously exactly as a customer would.
    $pubArgs = @('verify-published', '--candidate', $candPath, '--evidence-out', (Join-Path $Evidence 'V3-verify-published.json'))
    if ($flags.Paid) { $pubArgs += @('--credential-env', 'CDB_VERIFY_PAID_KEY') }
    $pub = Invoke-Cli -Step 'V3-verify-published' -CliArgs $pubArgs -OkCodes @(0, 12, 13) -Soft
    $pubStatus = [string](Get-Prop $pub.Doc 'status')
    $pubDetail = [string](Get-Prop $pub.Summary 'reason')
    $pubExposed = @(Get-Items (Get-Prop (Get-Prop $pub.Summary 'identity') 'restricted_exposed'))
    $baseline = Invoke-Cli -Step 'V4-commercial-baseline' -CliArgs @('commercial-baseline', '--tree', (Join-Path $candPath 'payload')) -Soft
    $adm = Invoke-Cli -Step 'V5-admission-status' -CliArgs @('admission-status', '--state-dir', $State, '--reservation', [string](Get-Prop $h 'reservation'), '--candidate-id', [string](Get-Prop $h 'candidate_id'))
    $projection = $null
    if ($IncludeAnonymousProjectionProbe) {
        $projection = Invoke-Capture -Step 'V6-anonymous-projection' -Exe $PythonExe -Arguments @('-I', '-B', $Delivery) -OkCodes @(0, 1) -Soft
    }
    $tasks = @(Get-ScheduledTask -TaskName 'CDB-APEX-*' -ErrorAction SilentlyContinue)
    $verdict = 'NOT_LIVE'
    if (-not $security) { $verdict = 'SECURITY_FAIL' }
    elseif ($pubExposed.Count -gt 0) { $verdict = 'SECURITY_FAIL' }
    elseif (-not $anonOk) { $verdict = 'NOT_LIVE' }
    elseif (-not $flags.Paid) { $verdict = 'LIVE_PUBLIC_ONLY_IDENTITY_PENDING' }
    elseif ($fresh -and ($pubStatus -eq 'VERIFIED') -and ((Get-Prop $rec 'paid_access_verified') -eq $true)) { $verdict = 'LIVE_VERIFIED_PAID' }
    $admState = [string](Get-Prop $adm.Summary 'state')
    $out = [ordered]@{
        schema = $VerifySchema
        observed_at = (Get-Date).ToUniversalTime().ToString('o')
        read_only = $true
        verdict = $verdict
        handoff_sha256 = $script:HandoffSha
        candidate_id = Get-Prop $h 'candidate_id'
        reservation = Get-Prop $h 'reservation'
        security_boundary_verified = $security
        paid_access_verified = (Get-Prop $rec 'paid_access_verified')
        unpaid_refusal_verified = (Get-Prop $rec 'unpaid_refusal_verified')
        administrative_access = 'NOT_RUN: owned by the protected operator'
        authenticated_freshness_verified = (Get-Prop $rec 'authenticated_freshness_verified')
        served_generation_matches_candidate = $genOk
        served_count_matches_candidate = $countOk
        byte_readback = [ordered]@{ status = $pubStatus; reason = $pubDetail; restricted_exposed = $pubExposed; exit_code = $pub.Code; identity = (Get-Prop $pub.Summary 'identity') }
        failed_checks = @($failed | ForEach-Object { [string](Get-Prop $_ 'check') })
        r10_commercial_baseline = $baseline.Reason
        admission_state = $admState
        ready_to_reconcile = (($verdict -eq 'LIVE_VERIFIED_PAID') -and ($admState -eq 'OUTSTANDING'))
        already_reconciled = ($admState -eq 'CONSUMED')
        anonymous_projection_probe = $(if ($null -ne $projection) { [ordered]@{ exit_code = $projection.Code; verdict = (Get-Prop $projection.Doc 'verdict'); http_error = (Get-Prop $projection.Doc 'http_error') } } else { 'NOT_RUN' })
        scheduled_tasks = @($tasks | ForEach-Object { $_.TaskName + '=' + $_.State })
        not_established_here = @('CUSTOMER ACCEPTED (needs approved identities and the authority receipts)', 'AUTONOMOUSLY CERTIFIED (needs three consecutive unattended cycles)')
    }
    $sha = Write-Json 'verify.json' $out
    Add-Phase 'V' $verdict ('security boundary {0}; paid {1}; unpaid {2}; authenticated freshness {3}; generation match {4}; count match {5}; byte read-back {6}; admission {7}; verify.json sha256 {8}' -f $security, (Get-Prop $rec 'paid_access_verified'), (Get-Prop $rec 'unpaid_refusal_verified'), (Get-Prop $rec 'authenticated_freshness_verified'), $genOk, $countOk, $pubStatus, $admState, $sha)
    $script:ExitCode = 13
    if ($verdict -eq 'LIVE_VERIFIED_PAID') { $script:ExitCode = 0 }
    if ($verdict -eq 'SECURITY_FAIL') { $script:ExitCode = 6 }
}

# ---- MODE: Reconcile (STATE-MUTATING: records PUBLISHED in the local admission ledger; idempotent) ----
function Invoke-Reconcile {
    $h = Read-Handoff
    $reservation = [string](Get-Prop $h 'reservation')
    if ($ConfirmReservation -ne $reservation) { Stop-Run 2 'RESERVATION_CONFIRMATION_MISMATCH' 'type the reservation id from the hand-over to confirm that you intend to record PUBLISHED (-ConfirmReservation)' }
    if ($VerifyEvidenceFile -eq '' -or -not (Test-Path -LiteralPath $VerifyEvidenceFile)) { Stop-Run 2 'VERIFY_EVIDENCE_REQUIRED' 'pass -VerifyEvidenceFile (the verify.json of a Verify run on this hand-over)' }
    $v = Get-Content -Raw -LiteralPath $VerifyEvidenceFile | ConvertFrom-Json -Depth 32
    $verifySha = (Get-FileHash -LiteralPath $VerifyEvidenceFile -Algorithm SHA256).Hash.ToLowerInvariant()
    if ((Get-Prop $v 'schema') -ne $VerifySchema) { Stop-Run 2 'VERIFY_EVIDENCE_SCHEMA' ('expected ' + $VerifySchema) }
    if ((Get-Prop $v 'handoff_sha256') -ne $script:HandoffSha) { Stop-Run 7 'VERIFY_EVIDENCE_NOT_BOUND_TO_THIS_HANDOFF' 'verify.json was produced for a different hand-over file' }
    if ((Get-Prop $v 'candidate_id') -ne (Get-Prop $h 'candidate_id')) { Stop-Run 7 'VERIFY_EVIDENCE_CANDIDATE_MISMATCH' 'verify.json names a different candidate' }
    if ((Get-Prop $v 'verdict') -ne 'LIVE_VERIFIED_PAID') { Stop-Run 4 'PUBLICATION_NOT_VERIFIED_LIVE' ('the Verify verdict is ' + (Get-Prop $v 'verdict') + ': PUBLISHED is never recorded on a hope') }
    $observed = ConvertTo-Instant (Get-Prop $v 'observed_at')
    if (($null -eq $observed) -or (([DateTimeOffset]::UtcNow - $observed).TotalMinutes -gt $VerifyFreshnessMinutes)) { Stop-Run 4 'VERIFY_EVIDENCE_STALE' ('verify.json is older than ' + $VerifyFreshnessMinutes + ' minutes (or unreadable): run Verify again; evidence is never extended') }
    if ($PublicationReceiptFile -eq '' -or -not (Test-Path -LiteralPath $PublicationReceiptFile)) { Stop-Run 2 'PUBLICATION_RECEIPT_REQUIRED' 'pass -PublicationReceiptFile (the protected authority''s own publication receipt)' }
    $receiptInfo = Get-Item -LiteralPath $PublicationReceiptFile
    if ($receiptInfo.Length -gt 1048576) { Stop-Run 7 'PUBLICATION_RECEIPT_TOO_LARGE' 'the receipt file exceeds 1 MiB' }
    $receiptText = Get-Content -Raw -LiteralPath $PublicationReceiptFile
    if ((-not $receiptText.Contains($reservation)) -or (-not $receiptText.Contains([string](Get-Prop $h 'candidate_id')))) { Stop-Run 4 'PUBLICATION_RECEIPT_NOT_BOUND' 'the receipt names neither this reservation nor this candidate' }
    $receiptSha = (Get-FileHash -LiteralPath $PublicationReceiptFile -Algorithm SHA256).Hash.ToLowerInvariant()
    $st = Invoke-Cli -Step 'R1-admission-status-before' -CliArgs @('admission-status', '--state-dir', $State, '--reservation', $reservation, '--candidate-id', [string](Get-Prop $h 'candidate_id'))
    $state = [string](Get-Prop $st.Summary 'state')
    if ($state -eq 'CONSUMED') {
        Add-Phase 'R' 'ALREADY_RECONCILED' ('reservation ' + $reservation + ' is already CONSUMED (confirmed PUBLISHED at ' + (Get-Prop $st.Summary 'consumed_at') + '). Nothing was changed.')
        $script:ExitCode = 0
        return
    }
    if ($state -ne 'OUTSTANDING') { Stop-Run 4 'RESERVATION_NOT_RECONCILABLE' ('reservation state is ' + $state + ' (' + (Get-Prop $st.Summary 'reason') + '): an operator decides with admission-status and admission-resolve') }
    Add-Phase 'R' 'MUTATING' 'recording PUBLISHED in the local admission ledger (admission-confirm); this consumes the candidate and advances the slot'
    $detail = 'receipt sha256 ' + $receiptSha.Substring(0, 16) + ' verify sha256 ' + $verifySha.Substring(0, 16)
    $c = Invoke-Cli -Step 'R2-admission-confirm' -CliArgs @('admission-confirm', '--state-dir', $State, '--reservation', $reservation, '--outcome', 'PUBLISHED', '--detail', $detail) -OkCodes @(0, 11) -Soft
    $after = Invoke-Cli -Step 'R3-admission-status-after' -CliArgs @('admission-status', '--state-dir', $State, '--reservation', $reservation, '--candidate-id', [string](Get-Prop $h 'candidate_id'))
    $afterState = [string](Get-Prop $after.Summary 'state')
    if ($c.Code -eq 11) {
        if (($c.Reason -eq 'PUBLISHED_WITHOUT_PRE_PUBLICATION_VERIFICATION') -and ($afterState -eq 'CONSUMED')) {
            Add-Phase 'R' 'RECORDED_WITH_VIOLATION' 'PUBLISHED was recorded, but a customer-visible write was not preceded by verify-admission for this reservation. This is a HOLD condition for an operator.'
            $script:ExitCode = 11
            return
        }
        if (($c.Reason -eq 'UNKNOWN_RESERVATION') -and ($afterState -eq 'CONSUMED')) {
            Add-Phase 'R' 'CONCURRENT_RECONCILIATION' 'the protected publisher (or another process) confirmed this reservation first: nothing further was changed'
            $script:ExitCode = 0
            return
        }
        Stop-Run 11 'ADMISSION_CONFIRM_DENIED' ('admission-confirm: ' + $c.Reason + ', state afterwards ' + $afterState)
    }
    if ($afterState -ne 'CONSUMED') { Stop-Run 7 'CONFIRMATION_NOT_VISIBLE' ('admission-confirm returned OK but the reservation state is ' + $afterState) }
    Add-Phase 'R' 'PUBLISHED_RECORDED' ('reservation ' + $reservation + ' reconciled; receipt ' + $receiptSha.Substring(0, 16) + ', verify ' + $verifySha.Substring(0, 16))
    $script:ExitCode = 0
}

$script:StageVenv = ''
$script:PreflightSlot = ''
$script:ProductionGeneration = $null
$script:ProductionEvidence = 'NONE'
$script:ProtectedInspection = ''
$script:HandoffSha = ''

try {
    New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
    Initialize-Run
    if ($Mode -eq 'Audit') { Invoke-Audit }
    if ($Mode -eq 'Prepare') { Invoke-Prepare }
    if ($Mode -eq 'Verify') { Invoke-Verify }
    if ($Mode -eq 'Reconcile') { Invoke-Reconcile }
} catch {
    Write-Host ('STOPPED: ' + $_.Exception.Message)
    if ($script:ExitCode -eq 0) { $script:ExitCode = 1 }
} finally {
    $env:GIT_TERMINAL_PROMPT = $PreviousGitPrompt
    try {
        $summary = [ordered]@{ schema = 'cdb_recovery_ledger/1'; script_version = $ScriptVersion; mode = $Mode; exit_code = $script:ExitCode; facts = $script:Facts; phases = $Ledger }
        $text = $summary | ConvertTo-Json -Depth 12
        Assert-NoSecret $text 'phases.json'
        [System.IO.File]::WriteAllText((Join-Path $Evidence 'phases.json'), $text, (New-Object System.Text.UTF8Encoding($false)))
        Write-Host ('phase ledger: ' + (Join-Path $Evidence 'phases.json') + ' (exit code ' + $script:ExitCode + ')')
    } catch {
        Write-Host ('LEDGER NOT WRITTEN: ' + $_.Exception.Message)
    }
}
exit $script:ExitCode
