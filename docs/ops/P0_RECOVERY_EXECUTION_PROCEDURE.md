# P0 recovery execution procedure (CDB-GPEC-001): one consolidated PowerShell procedure, phases A to K

> **DEPRECATED (9 Dec 2026) - do not run the phases A to K block below. Use [`P0_RECOVERY_PROCEDURE_V3.md`](P0_RECOVERY_PROCEDURE_V3.md) and `ops/portable_pipeline/windows/Invoke-CdbRecovery.ps1`.** This text is kept unchanged for the record and for its test (deprecation, not deletion; removal after the first successful v3 host run and the next milestone). Replacement: the v3 script, four modes (Audit, Prepare, Verify, Reconcile). Why it must not be run: it treats any HTTP 200 as health (anonymous 200 is now either a public projection or a leak), infers writer exclusion and freshness from anonymous HTTP, verifies the candidate at `api\feed.json` and binds the hand-over to the preflight slot rather than the executed one, bounds the window by candidate expiry alone, takes `$AuthorityReady = $true` as readiness, calls `admission-confirm` without an idempotence check, and assumes `verify-published` can read every file anonymously. The full defect table with the executed proof for each correction is section 3 of the v3 document.

Owner of this document: Claude Code (repository side). Owner of execution: the authorized host operator. Owner of publication, role receipts, writer control, release grants, production deployment and authorized read-back: the protected publication authority (Codex). **Nothing in this procedure publishes, deploys, changes a production resource, creates or reads a credential, or dispatches a GitHub Actions workflow.** It ends at a sealed, admitted, reserved candidate (`PREPARED_NOT_PUBLISHED`, exit 10) and a hand-over file. A second mode (`Verify`) runs only after the authority reports that it published.

Status of this procedure: **IMPLEMENTED; structurally TESTED OFFLINE (`tests/test_portable_recovery_procedure.py`); NOT RUN ON THE HOST.** It could not be parsed by a real PowerShell in the repository sandbox (no `pwsh`; the download is policy-denied there), so the test checks structure, every `launch.py` call against the real argument parser and every adapter parameter against its declared parameter block, not PowerShell semantics. The script is written in a deliberately small subset of the language (no semicolons, no here-strings, ASCII only) to keep that residual risk low. The first host run is the verification.

## 1. Decisions this procedure encodes (each is a choice, so it is stated)

| Decision | Choice | Why |
|---|---|---|
| Commit to build | `8c8b6e6b092ed6d34807acc78a8ea1801df6ced2` (the P0-H hold-classification commit, already on `origin/main`) | The last commit whose seven pinned Worker sources are byte-identical to the deployed R10 build `91d4c53bc5fe53196277e133c18d8be02a8c0867`. Admission refuses any later commit (the task 36 access-control change, `659cd7919`, alters `workers/intel-gateway/src/index.js`) until the protected authority deploys that Worker and advances the parity reference. The three Worker-pin tests pass at this commit and fail on `main`, each for that reason (evidence matrix). |
| Optional recovery line | Branch `cdb-recovery-pre-task36`, **pushed** (tip `a5ce76b2d9d102b1f1c812661561859fd75a3148`, a child of the pinned `d7993d876f1ecc9f082547c2e4bb895748abb7cd`) = this commit + the pipeline-only commits (P0-I observations, task 32, P0-E, P0-H step 181, one scope-guard entry, this procedure and its test). It differs from `main` by exactly task 36's files plus its own copy of this document and test. | Adds stage-evidence observations (they explain a blocked step 160 in the run summary), per-step timing, UTC log labels and a filesystem-independent step 181. None of it is needed to get a candidate. To use it, run the copy of this procedure that lives on that branch (`docs/ops/P0_RECOVERY_EXECUTION_PROCEDURE.md` at `a5ce76b2d`): it pins `d7993d876f1ecc9f082547c2e4bb895748abb7cd`, fetches it from that branch and switches to it detached, so it never moves your `main` (which holds task 36). Run exactly one of the two variants; this copy builds the bare `8c8b6e6b0`. |
| Stage placement | Windows drive (the default). `-StageRoot` is **not used** | The ext4 layout is implemented and tested offline but has never run on the host. Step 181 no longer changes verdict with the filesystem on the optional line, but the layout stays disabled until its first timed run. |
| Step 181 | Stays a `RUN` step | It is `continue-on-error` and not mandatory. Its convergence domain needs evidence that exists only after a probed deployment; reclassifying the step needs an approved new version of the stage-rules contract and is a protected-authority decision. Missing evidence is never a pass: the observations read `NOT_EVALUATED`. |
| TLS | Verification stays ON everywhere. When the default backend (schannel) fails, the procedure retries each git command with `-c http.sslBackend=openssl` (per command, nothing persisted). No `http.sslVerify=false`, no global or system config, no `safe.directory=*`, no promisor-remote removal, no `extensions.worktreeConfig` change | The host evidence: every HTTPS git operation failed under schannel with `SEC_E_INVALID_PARAMETER` and succeeded under OpenSSL. |
| Checkout | Fast-forward only (`merge --ff-only`). A dirty tree, a diverged branch or a HEAD that is ahead of the commit stops the run with nothing changed | Never force-reset, never force-remove a worktree, never discard the operator's changes. |
| Writers | Stop on `HOLD.json`, on another pipeline or factory process (Windows and WSL), and on a production generation that is newer than local state | The pipeline's own fence is the real guard; these checks fail early and explain. |

## 2. Operator-only actions (this procedure never does them)

1. Tell the protected authority to be ready **before** starting, then set `$AuthorityReady = $true` in the terminal (phase G stops without it). A candidate is valid for 60 minutes after it is built (`candidate_max_age_minutes`); the stage phase alone took about 26 minutes on the last host run.
2. Everything in phase J and K that needs the authority: publication, `verify-admission` (it needs the Worker commit from the authority's own deployment record), role receipts, release grants, writer control.
3. Paid and unpaid customer acceptance (phase K): it needs approved paid and unpaid identities held in the protected credential custody and never typed into a command line. No admin credential substitutes for them. The restricted-surface verifier (`scripts/restricted_surface_verify.py`, `Read-Host -MaskInput`) only exists from task 36 on, so it applies after that deployment.
4. Task 36 deployment: only through the protected deployment authority, after identifying the real Worker names (`wrangler.toml` says `sentinel-apex-gateway`; the R10 record names the protected showcase Worker, see `CODEX_EXECUTION_PROMPT.md` item 4, which this repository never deploys or modifies; production answers as `cdb-intel-gateway`) and evaluating which restricted intelligence artifacts a fresh publication would newly expose. The parity reference advances only after a verified deployment.
5. Running phases B to E as the **factory** identity (scheduled-task principal) as well as the operator. The script prints the current identity; it cannot switch identity.
6. If WSL git reports dubious ownership for the repository, the exact-path fix is `git config --global --add safe.directory /mnt/c/CDB/repos/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM` (run inside the distro, once per identity). Never `*`.
7. Optional, reversible, narrowest scope: make the OpenSSL backend persistent for this repository only, so unattended fetches work for every identity and every child process. It preserves TLS verification and is read by WSL git only on network operations (the pipeline's WSL steps read local objects only, and phase D proves none is missing):

```powershell
git -C 'C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM' config --local http.sslBackend openssl
git -C 'C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM' config --local --get http.sslBackend
```

   Undo: `git -C <repo> config --local --unset http.sslBackend`.

## 3. How to run

1. Open `pwsh` (7.2+; the prompt in `C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM` is fine). Do not use Windows PowerShell 5.1.
2. Confirm with the authority, then type `$AuthorityReady = $true`.
3. Paste the whole block below. It is paste-safe: it never prompts.
4. It prints one line per phase and writes every command's result and stderr to `C:\CDB\factory-live\portable\recovery\<UTC stamp>\` plus a `phases.json` ledger. The cycle itself prints nothing for roughly 30 to 45 minutes; watch `C:\CDB\factory-live\portable\work\logs\<run id>\` from a second window.
5. After the authority reports publication, type `$Mode = 'Verify'` and `$HandoffFile = '<the handoff.json path the first run printed>'`, then paste the block again.

```powershell
# ==== CDB-GPEC-001 P0 recovery procedure (PowerShell 7.2+). Prepare: phases A-I, never publishes. Verify: phases J-K, read-only. ====
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
if ($PSVersionTable.PSVersion -lt [version]'7.2') { throw ('PowerShell 7.2 or newer is required; this is ' + $PSVersionTable.PSVersion) }
if (-not (Test-Path variable:Mode)) { $Mode = 'Prepare' }
if (-not (Test-Path variable:AuthorityReady)) { $AuthorityReady = $false }
if (-not (Test-Path variable:HandoffFile)) { $HandoffFile = '' }
if (-not (Test-Path variable:ReuseCommittedSlot)) { $ReuseCommittedSlot = $false }
if ($Mode -notin @('Prepare', 'Verify')) { throw 'Mode must be Prepare or Verify' }

# ---- 0. fixed facts of this host (each is checked; a wrong value stops the run, nothing is guessed) ----
$Repo = 'C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM'
$Commit = '8c8b6e6b092ed6d34807acc78a8ea1801df6ced2'
$Data = 'C:\CDB\factory-live\portable'
$Py = 'C:\cdb\venv\Scripts\python.exe'
$Pwsh = 'C:\Program Files\PowerShell\7\pwsh.exe'
$Distro = 'Ubuntu-24.04'
$ClockToleranceSeconds = 120
$NewerGenerationToleranceMinutes = 180
$State = Join-Path $Data 'state'
$Work = Join-Path $Data 'work'
$Launcher = Join-Path $Repo 'ops\portable_pipeline\launch.py'
$Adapter = Join-Path $Repo 'ops\portable_pipeline\windows\Invoke-CdbPipeline.ps1'
$Cfg = Join-Path $Repo 'config\portable_pipeline.json'
$Stamp = (Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ')
$Evidence = Join-Path $Data ('recovery\' + $Stamp)
foreach ($p in @($Repo, $Py, $Pwsh, $Launcher, $Adapter, $Cfg)) {
    if (-not (Test-Path -LiteralPath $p)) { throw ('missing on this host: ' + $p) }
}
if ($Commit -notmatch '^[0-9a-f]{40}$') { throw 'Commit must be a full 40-hex SHA' }
if (($Repo -match '\s') -or ($Data -match '\s')) { throw 'paths with spaces are not supported by this procedure' }
New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
$Ledger = [System.Collections.Generic.List[object]]::new()
$AuthorityReadyAtStart = $AuthorityReady
$AuthorityReady = $false
$PreviousGitPrompt = $env:GIT_TERMINAL_PROMPT
$env:GIT_TERMINAL_PROMPT = '0'

function Get-Prop($Object, [string]$Name) {
    if ($null -eq $Object) { return $null }
    $p = $Object.PSObject.Properties[$Name]
    if ($null -eq $p) { return $null }
    return $p.Value
}

function Add-Phase([string]$Phase, [string]$Status, [string]$Detail) {
    $Ledger.Add([ordered]@{
        phase = $Phase
        status = $Status
        at = (Get-Date).ToUniversalTime().ToString('o')
        detail = $Detail
    })
    Write-Host ('[{0}] {1}: {2}' -f $Phase, $Status, $Detail)
}

function Invoke-Native {
    param([Parameter(Mandatory)][string]$Label, [Parameter(Mandatory)][string]$Exe, [string[]]$Arguments = @(), [int[]]$OkCodes = @(0))
    $raw = @(& $Exe @Arguments 2>&1)
    $code = $LASTEXITCODE
    $lines = @($raw | ForEach-Object { "$_" })
    $text = ($lines -join "`n")
    Set-Content -LiteralPath (Join-Path $Evidence ($Label + '.txt')) -Value $text -Encoding utf8NoBOM
    if ($OkCodes -notcontains $code) {
        throw ('{0}: exit code {1}. {2}' -f $Label, $code, $text.Substring(0, [Math]::Min(1500, $text.Length)))
    }
    return [pscustomobject]@{
        Code = $code
        Text = $text
        Lines = $lines
    }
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
    param([Parameter(Mandatory)][string]$Step, [Parameter(Mandatory)][string[]]$CliArgs, [switch]$ViaWsl, [int[]]$OkCodes = @(0))
    $err = Join-Path $Evidence ($Step + '.stderr.log')
    if ($ViaWsl) {
        $argv = @('wsl.exe', '-d', $Distro, '--', 'python3', '-B', (ConvertTo-HostPath $Launcher)) + $CliArgs
    } else {
        $argv = @($Py, '-B', $Launcher) + $CliArgs
    }
    $out = & $argv[0] @($argv[1..($argv.Count - 1)]) 2>$err
    $code = $LASTEXITCODE
    $text = ($out -join "`n")
    [System.IO.File]::WriteAllText((Join-Path $Evidence ($Step + '.result.json')), $text, (New-Object System.Text.UTF8Encoding($false)))
    $doc = $null
    try { $doc = $text | ConvertFrom-Json -Depth 32 } catch { $doc = $null }
    if ($OkCodes -notcontains $code) {
        throw ('{0}: exit code {1}, reason {2}. Evidence: {3}' -f $Step, $code, (Get-Prop $doc 'reason'), $Evidence)
    }
    return [pscustomobject]@{
        Code = $code
        Doc = $doc
        Text = $text
    }
}

function ConvertTo-Instant($Value) {
    $r = [DateTimeOffset]::MinValue
    $styles = [System.Globalization.DateTimeStyles]::AssumeUniversal
    if (($null -ne $Value) -and [DateTimeOffset]::TryParse([string]$Value, [System.Globalization.CultureInfo]::InvariantCulture, $styles, [ref]$r)) { return $r }
    return $null
}

function Get-Oid($Result) {
    return ($Result.Lines | Where-Object { $_ -match '^[0-9a-f]{40}$' } | Select-Object -First 1)
}

try {
if ($Mode -eq 'Prepare') {

# ---- A. realtime production audit (anonymous, read-only) and writer exclusion ----
$ObsFile = Join-Path $Evidence 'A-production-observation.json'
$null = Invoke-Cli -Step 'A-gateway-probe' -CliArgs @('gateway-probe', '--out', $ObsFile)
$Obs = Get-Content -Raw -LiteralPath $ObsFile | ConvertFrom-Json -Depth 32
$ObsList = Get-Prop $Obs 'observations'
if ($null -eq $ObsList) { throw 'the production observation holds no observations' }
$Codes = @{}
foreach ($o in @($ObsList)) {
    $code = [int](Get-Prop $o 'http_status')
    $Codes[[string](Get-Prop $o 'route')] = $code
    Write-Host ('  {0,-34} HTTP {1}  {2}' -f (Get-Prop $o 'route'), $code, (Get-Prop $o 'body' | ConvertTo-Json -Compress -Depth 4))
}
$NotOk = @($Codes.Values | Where-Object { $_ -ne 200 })
$Class503 = @($Codes.Values | Where-Object { $_ -eq 503 }).Count
$ClassAuth = @($Codes.Values | Where-Object { ($_ -eq 401) -or ($_ -eq 403) }).Count
if ($NotOk.Count -eq 0) { throw 'production already answers 200 on every probed route: do not start a second writer. Nothing was changed.' }
if ($ClassAuth -gt 0) { Write-Warning ('{0} route(s) answer 401 or 403: that is access control, not freshness. Investigate before publishing.' -f $ClassAuth) }
Add-Phase 'A' 'OBSERVED' ('routes not 200: {0} (503: {1}, 401/403: {2}); evidence {3}' -f $NotOk.Count, $Class503, $ClassAuth, $ObsFile)
if (Test-Path -LiteralPath (Join-Path $State 'HOLD.json')) {
    $null = Invoke-Cli -Step 'A-hold-status' -CliArgs @('hold-status', '--state-dir', $State) -OkCodes @(0, 1, 2, 3, 6, 7, 11, 12)
    throw ('HOLD.json exists in ' + $State + ': an operator resolves it first (see A-hold-status.result.json). Nothing was changed.')
}
$St = (Invoke-Cli -Step 'A-status' -CliArgs @('status', '--state-dir', $State)).Doc
Add-Phase 'A' 'STATE' ('generation {0}, slot {1}, committed {2}, fence {3}' -f (Get-Prop $St 'current_generation'), (Get-Prop $St 'generation_slot'), (Get-Prop $St 'generation_committed_at'), (Get-Prop $St 'fence_token'))
$HealthRow = $null
foreach ($o in @($ObsList)) { if ([string](Get-Prop $o 'route') -like '*health*') { $HealthRow = $o } }
$ProdGen = ConvertTo-Instant (Get-Prop (Get-Prop (Get-Prop $HealthRow 'body') 'intelligence') 'generated_at')
$LocalGen = ConvertTo-Instant (Get-Prop $St 'generation_committed_at')
if (($null -ne $ProdGen) -and ($null -ne $LocalGen) -and ($ProdGen -gt $LocalGen.AddMinutes($NewerGenerationToleranceMinutes))) {
    throw ('production serves a generation ({0}) newer than local state ({1}) by more than {2} minutes: another writer published. Reconcile before anything else.' -f $ProdGen.ToString('o'), $LocalGen.ToString('o'), $NewerGenerationToleranceMinutes)
}
$Others = @(Get-CimInstance Win32_Process | Where-Object { ($_.ProcessId -ne $PID) -and $_.CommandLine -and ($_.CommandLine -match 'Invoke-CdbPipeline|portable_pipeline[\\/]launch\.py|ops[\\/]local_factory') })
if ($Others.Count -gt 0) { throw ('another pipeline or factory process is running on Windows: ' + (($Others | ForEach-Object { $_.ProcessId }) -join ', ') + '. Wait for it: this procedure never stops another process.') }
$WslBusy = Invoke-Native 'A-wsl-processes' 'wsl.exe' @('-d', $Distro, '--exec', 'pgrep', '-af', '[l]aunch\.py') -OkCodes @(0, 1)
if ($WslBusy.Code -eq 0) { throw ('a pipeline process is running inside WSL: ' + $WslBusy.Text) }
Add-Phase 'A' 'OK' 'no hold, no other writer process, production generation not newer than local state'

# ---- B. git execution readiness on Windows (TLS verification stays on) ----
$git = (Get-Command git -ErrorAction Stop).Source
$null = Invoke-Native 'B-git-version' $git @('--version')
$Tls = Invoke-Native 'B-git-tls-config' $git @('-C', $Repo, 'config', '--show-origin', '--get-regexp', '^http\.(sslbackend|sslverify|sslcainfo)$') -OkCodes @(0, 1)
if ($Tls.Text -match '(?im)sslverify\s+false') { throw 'http.sslVerify is false in this repository configuration: TLS verification must be on. Nothing was changed.' }
$null = Invoke-Native 'B-git-clone-shape' $git @('-C', $Repo, 'config', '--get-regexp', '^(remote\..*\.(promisor|partialclonefilter)|core\.sparsecheckout|extensions\.(partialclone|worktreeconfig))$') -OkCodes @(0, 1)
$GitTls = @()
$Reach = @(& $git -C $Repo ls-remote origin refs/heads/main 2>&1)
$ReachCode = $LASTEXITCODE
if ($ReachCode -ne 0) {
    $GitTls = @('-c', 'http.sslBackend=openssl')
    $Reach = @(& $git -C $Repo @GitTls ls-remote origin refs/heads/main 2>&1)
    $ReachCode = $LASTEXITCODE
    if ($ReachCode -ne 0) { throw ('git cannot reach origin with the default or the OpenSSL backend: ' + (($Reach | ForEach-Object { "$_" }) -join ' ')) }
    Add-Phase 'B' 'WORKAROUND' 'default TLS backend failed; per-command http.sslBackend=openssl works with verification on (nothing persisted)'
} else {
    Add-Phase 'B' 'OK' 'git reaches origin with the default TLS backend'
}

# ---- C. recovery checkout: inspect, materialize objects, fast-forward only ----
$Head = Get-Oid (Invoke-Native 'C-head' $git @('-C', $Repo, 'rev-parse', 'HEAD'))
$Branch = (Invoke-Native 'C-branch' $git @('-C', $Repo, 'symbolic-ref', '-q', '--short', 'HEAD') -OkCodes @(0, 1)).Text.Trim()
$Dirty = @((Invoke-Native 'C-status' $git @('-C', $Repo, 'status', '--porcelain=v1', '--untracked-files=no')).Lines | Where-Object { $_ -match '^[ MADRCTU?!]{2} ' })
$null = Invoke-Native 'C-worktrees' $git @('-C', $Repo, 'worktree', 'list', '--porcelain')
Add-Phase 'C' 'INSPECTED' ('branch [{0}] HEAD {1}, tracked modifications {2}' -f $Branch, $Head, $Dirty.Count)
if ($Dirty.Count -gt 0) { throw ('the checkout has tracked modifications (' + $Dirty.Count + '). This procedure never resets, stashes or discards: an operator decides. Nothing was changed.') }
$HaveCommit = Invoke-Native 'C-have-commit' $git @('-C', $Repo, 'cat-file', '-e', ($Commit + '^{commit}')) -OkCodes @(0, 1, 128)
if ($HaveCommit.Code -ne 0) {
    $null = Invoke-Native 'C-fetch-main' $git (@('-C', $Repo) + $GitTls + @('fetch', '--no-tags', 'origin', 'main'))
}
$null = Invoke-Native 'C-have-commit-after' $git @('-C', $Repo, 'cat-file', '-e', ($Commit + '^{commit}'))
$Listing = Invoke-Native 'C-missing-before' $git @('-C', $Repo, 'rev-list', '--objects', '--missing=print', $Commit)
$Missing = @($Listing.Lines | Where-Object { $_.StartsWith('?') } | ForEach-Object { $_.Substring(1) })
$BatchSize = 400
$BatchCount = [int][Math]::Ceiling($Missing.Count / $BatchSize)
$BatchIndex = @()
if ($BatchCount -gt 0) { $BatchIndex = @(0..($BatchCount - 1)) }
foreach ($k in $BatchIndex) {
    $From = $k * $BatchSize
    $To = [Math]::Min($From + $BatchSize, $Missing.Count) - 1
    $Slice = @($Missing[$From..$To])
    $null = Invoke-Native 'C-materialize' $git (@('-C', $Repo) + $GitTls + @('fetch', '--no-tags', '--no-write-fetch-head', '--recurse-submodules=no', '--filter=blob:none', 'origin') + $Slice)
}
$After = Invoke-Native 'C-missing-after' $git @('-C', $Repo, 'rev-list', '--objects', '--missing=print', $Commit)
$StillMissing = @($After.Lines | Where-Object { $_.StartsWith('?') }).Count
if ($StillMissing -ne 0) { throw ($StillMissing.ToString() + ' object(s) of the recovery commit are still missing after the fetch. Nothing was changed.') }
Add-Phase 'C' 'OBJECTS' ('{0} missing object(s) fetched; 0 missing now' -f $Missing.Count)
if ($Head -ne $Commit) {
    $Ancestor = Invoke-Native 'C-ancestor' $git @('-C', $Repo, 'merge-base', '--is-ancestor', $Head, $Commit) -OkCodes @(0, 1)
    if ($Ancestor.Code -ne 0) { throw ('HEAD ' + $Head + ' is not an ancestor of ' + $Commit + ' (diverged or ahead). Nothing was changed; an operator decides.') }
    $null = Invoke-Native 'C-fast-forward' $git (@('-C', $Repo) + $GitTls + @('merge', '--ff-only', $Commit))
    $Head = Get-Oid (Invoke-Native 'C-head-after' $git @('-C', $Repo, 'rev-parse', 'HEAD'))
}
if ($Head -ne $Commit) { throw ('HEAD is ' + $Head + ', expected ' + $Commit) }
Add-Phase 'C' 'OK' ('checkout is at ' + $Commit)

# ---- D. the same repository through WSL git (the stage host) ----
$RepoWsl = ConvertTo-HostPath $Repo
$WslHead = Get-Oid (Invoke-Native 'D-wsl-head' 'wsl.exe' @('-d', $Distro, '--', 'git', '-C', $RepoWsl, 'rev-parse', 'HEAD'))
if ($WslHead -ne $Commit) { throw ('WSL git reads HEAD ' + $WslHead + ', Windows git reads ' + $Commit) }
$WslList = Invoke-Native 'D-wsl-missing' 'wsl.exe' @('-d', $Distro, '--', 'git', '-C', $RepoWsl, 'rev-list', '--objects', '--missing=print', $Commit)
$WslMissing = @($WslList.Lines | Where-Object { $_.StartsWith('?') }).Count
if ($WslMissing -ne 0) { throw ('WSL git sees ' + $WslMissing + ' missing object(s) of the commit') }
Add-Phase 'D' 'OK' ('WSL git at {0} reads the same HEAD and every object (identity {1})' -f $RepoWsl, [System.Security.Principal.WindowsIdentity]::GetCurrent().Name)

# ---- E. WSL runtime: real HOME, isolated stage venv, runtime readiness ----
$WslHome = (Invoke-Native 'E-wsl-home' 'wsl.exe' @('-d', $Distro, '--', 'printenv', 'HOME')).Text.Trim()
if ($WslHome -notmatch '^/(home/[A-Za-z0-9._-]+|root)$') { throw ('unexpected WSL HOME: ' + $WslHome) }
$StageVenv = $WslHome + '/.cdb/stage-venv'
$PyVersion = (Invoke-Native 'E-wsl-python' 'wsl.exe' @('-d', $Distro, '--', 'python3', '--version')).Text.Trim()
$NodeVersion = (Invoke-Native 'E-wsl-node' 'wsl.exe' @('-d', $Distro, '--', 'node', '--version')).Text.Trim()
if ($PyVersion -notmatch 'Python 3\.(1[1-9]|[2-9][0-9])') { throw ('the stage host needs Python 3.11 or newer: ' + $PyVersion) }
if ($NodeVersion -notmatch '^v22\.') { throw ('the stage host needs Node 22: ' + $NodeVersion) }
$Venv = Invoke-Cli -Step 'E-stage-venv' -ViaWsl -CliArgs @('stage-venv', '--repo', $RepoWsl, '--commit', $Commit, '--venv', $StageVenv)
$Runtime = Invoke-Cli -Step 'E-runtime-check' -ViaWsl -CliArgs @('runtime-check', '--repo', $RepoWsl, '--commit', $Commit, '--stage-venv', $StageVenv)
if ([string](Get-Prop $Runtime.Doc 'reason') -ne 'RUNTIME_READY') { throw ('runtime-check did not report RUNTIME_READY: ' + (Get-Prop $Runtime.Doc 'reason')) }
Add-Phase 'E' 'OK' ('{0}; WSL HOME {1}; node {2}; venv {3} ({4}); RUNTIME_READY' -f $PyVersion, $WslHome, $NodeVersion, $StageVenv, (Get-Prop $Venv.Doc 'reason'))

# ---- F. clock, timezone and the eligible slot ----
$WinUtc = [DateTimeOffset]::UtcNow
$WslClock = (Invoke-Native 'F-wsl-clock' 'wsl.exe' @('-d', $Distro, '--', 'date', '-u', '+%Y-%m-%dT%H:%M:%SZ')).Text.Trim()
$WslUtc = ConvertTo-Instant $WslClock
if ($null -eq $WslUtc) { throw ('cannot read the WSL clock: ' + $WslClock) }
$Skew = [Math]::Abs(($WinUtc - $WslUtc).TotalSeconds)
if ($Skew -gt $ClockToleranceSeconds) { throw ('Windows UTC and WSL UTC differ by {0:N0} s (limit {1}). Fix the clock (for example wsl --shutdown after resume); this procedure never changes a clock.' -f $Skew, $ClockToleranceSeconds) }
$SlotDoc = (Invoke-Cli -Step 'F-slot' -CliArgs @('slot', '--config', $Cfg)).Doc
$Slot = [string](Get-Prop $SlotDoc 'slot')
$SlotRow = Get-Prop (Get-Prop $St 'recent_slots') $Slot
if ((Get-Prop $SlotRow 'status') -eq 'COMMITTED') {
    if (-not $ReuseCommittedSlot) { throw ('slot ' + $Slot + ' is already COMMITTED (last finished ' + (Get-Prop $SlotRow 'last_finished_at') + '). Its generation is older than a new acquisition; set $ReuseCommittedSlot = $true only if that is acceptable.') }
}
Add-Phase 'F' 'OK' ('UTC {0}, WSL skew {1:N1} s, local zone {2}, slot {3} phase {4}' -f $WinUtc.ToString('o'), $Skew, [TimeZoneInfo]::Local.Id, $Slot, (Get-Prop $SlotDoc 'phase'))

# ---- G. protected publication readiness (before the candidate clock starts) ----
$null = Invoke-Cli -Step 'G-selftest' -CliArgs @('selftest')
$Baseline = Invoke-Cli -Step 'G-commercial-baseline' -CliArgs @('commercial-baseline', '--repo', $Repo, '--commit', $Commit, '--require-all')
if (-not $AuthorityReadyAtStart) { throw 'the protected publication authority has not confirmed readiness: type $AuthorityReady = $true after it does, then paste this block again. Nothing was built.' }
Add-Phase 'G' 'OK' ('commercial baseline {0}; authority readiness confirmed by the operator' -f (Get-Prop $Baseline.Doc 'reason'))

# ---- H. one genuine native cycle (no StageRoot, no PlanOnly, no StopAfter; expected exit 10) ----
$AdapterArgs = @('-NoProfile', '-NonInteractive', '-File', $Adapter, '-Repo', $Repo, '-Commit', $Commit, '-StateDir', $State, '-WorkRoot', $Work, '-PythonExe', $Py, '-StagesHost', 'Wsl', '-WslDistro', $Distro, '-StageVenv', $StageVenv, '-BootstrapStageVenv', '-ConfigFile', $Cfg)
$CycleOut = & $Pwsh @AdapterArgs
$CycleCode = $LASTEXITCODE
$CycleText = ($CycleOut -join "`n")
Set-Content -LiteralPath (Join-Path $Evidence 'H-cycle-summary.json') -Value $CycleText -Encoding utf8NoBOM
$Cycle = $null
try { $Cycle = $CycleText | ConvertFrom-Json -Depth 32 } catch { $Cycle = $null }
if ($CycleCode -ne 10) {
    Add-Phase 'H' 'FAILED' ('exit {0} {1}: {2} (failed step {3})' -f $CycleCode, (Get-Prop $Cycle 'exit_name'), (Get-Prop $Cycle 'reason'), (Get-Prop $Cycle 'failed_step'))
    if (@(6, 7, 11, 12) -contains $CycleCode) {
        $null = Invoke-Cli -Step 'H-hold-status' -CliArgs @('hold-status', '--state-dir', $State) -OkCodes @(0, 1, 2, 3, 6, 7, 11, 12)
    }
    throw ('the cycle did not reach PREPARED_NOT_PUBLISHED. Evidence: ' + $Evidence + ' and ' + $Work + '\logs')
}
if ((Get-Prop $Cycle 'published') -ne $false) { throw 'the adapter summary does not say published=false' }
$Cand = Get-Prop $Cycle 'candidate'
$Adm = Get-Prop $Cycle 'admission'
$Wk = Get-Prop $Cycle 'workspace'
if ((Get-Prop $Wk 'commit') -ne $Commit) { throw ('the cycle built ' + (Get-Prop $Wk 'commit') + ', not ' + $Commit) }
$Expires = ConvertTo-Instant (Get-Prop $Cand 'expires_at')
$MinutesLeft = if ($null -eq $Expires) { -1 } else { [Math]::Round(($Expires - [DateTimeOffset]::UtcNow).TotalMinutes, 1) }
Add-Phase 'H' 'PREPARED_NOT_PUBLISHED' ('run {0}, slot {1}, generation {2}, candidate {3}, expires {4} ({5} min left)' -f (Get-Prop $Cycle 'run_id'), (Get-Prop $Cycle 'slot'), (Get-Prop (Get-Prop $Cycle 'ingest') 'generation'), (Get-Prop $Cand 'id'), (Get-Prop $Cand 'expires_at'), $MinutesLeft)
if ($MinutesLeft -lt 20) { Write-Warning 'less than 20 minutes of candidate validity remain: the authority may have to wait for a rebuild from fresh acquisition (an expired candidate is never extended).' }

# ---- I. independent verification and the hand-over file ----
$CandPath = [string](Get-Prop $Cand 'path')
$Canonical = Join-Path $CandPath 'api\feed.json'
$null = Invoke-Cli -Step 'I-verify-candidate' -CliArgs @('verify-candidate', '--candidate', $CandPath)
$null = Invoke-Cli -Step 'I-verify-surfaces' -CliArgs @('verify-surfaces', '--candidate', $CandPath)
$null = Invoke-Cli -Step 'I-verify-serving' -CliArgs @('verify-serving', '--canonical', $Canonical, '--candidate', $CandPath, '--require-certification')
$EvidenceFile = [string](Get-Prop $Adm 'evidence_path')
$EvidenceSha = (Get-FileHash -LiteralPath $EvidenceFile -Algorithm SHA256).Hash.ToLowerInvariant()
if ($EvidenceSha -ne [string](Get-Prop $Adm 'evidence_sha256')) { throw 'the admission evidence file hash differs from the adapter summary' }
$StageEvidenceWin = ConvertFrom-HostPath ([string](Get-Prop (Get-Prop $Cycle 'stages') 'evidence'))
$IngestEvidence = [string](Get-Prop (Get-Prop $Cycle 'ingest') 'evidence')
$PubWorkspace = [string](Get-Prop (Get-Prop $Cycle 'publisher_workspace') 'path')
$MatrixOut = Join-Path $Evidence 'I-handoff-matrix.json'
$null = Invoke-Cli -Step 'I-handoff-matrix' -OkCodes @(0, 10) -CliArgs @('handoff-matrix', '--workspace', $PubWorkspace, '--state-dir', $State, '--slot', $Slot, '--ingest-evidence', $IngestEvidence, '--stage-evidence', $StageEvidenceWin, '--candidate', $CandPath, '--admission-evidence', $EvidenceFile, '--out', $MatrixOut)
$Handoff = [ordered]@{
    schema = 'cdb_recovery_handoff/1'
    prepared_at = (Get-Date).ToUniversalTime().ToString('o')
    published = $false
    run_id = Get-Prop $Cycle 'run_id'
    commit = $Commit
    slot = $Slot
    generation = Get-Prop (Get-Prop $Cycle 'ingest') 'generation'
    candidate_path = $CandPath
    candidate_id = Get-Prop $Cand 'id'
    manifest_sha256 = Get-Prop $Cand 'manifest_sha256'
    candidate_expires_at = Get-Prop $Cand 'expires_at'
    stage_evidence_sha256 = Get-Prop $Cand 'stage_evidence_sha256'
    reservation = Get-Prop $Adm 'reservation'
    admission_evidence = $EvidenceFile
    admission_evidence_sha256 = $EvidenceSha
    admission_evidence_valid_until = Get-Prop $Adm 'evidence_valid_until'
    stage_observations = Get-Prop (Get-Prop $Cycle 'stages') 'observations'
    handoff_matrix = $MatrixOut
    publisher_workspace = $PubWorkspace
    logs = Join-Path $Work ('logs\' + (Get-Prop $Cycle 'run_id'))
}
$HandoffOut = Join-Path $Evidence 'handoff.json'
$Handoff | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $HandoffOut -Encoding utf8NoBOM
$HandoffSha = (Get-FileHash -LiteralPath $HandoffOut -Algorithm SHA256).Hash.ToLowerInvariant()
Add-Phase 'I' 'HANDOFF_READY' ('hand-over file {0} sha256 {1}' -f $HandoffOut, $HandoffSha)
Write-Host ''
Write-Host 'HAND OVER TO THE PROTECTED PUBLICATION AUTHORITY (it runs verify-admission with its own Worker commit immediately before its first write):'
$Handoff | ConvertTo-Json -Depth 12 | Write-Host
Write-Host ('NOTHING WAS PUBLISHED. When the authority reports publication, type: $Mode = ''Verify'' and $HandoffFile = ''' + $HandoffOut + ''' then paste this block again.')

}
if ($Mode -eq 'Verify') {

# ---- J. after publication by the authority: read-only live verification, then record ----
if (-not (Test-Path -LiteralPath $HandoffFile)) { throw 'set $HandoffFile to the handoff.json written by the Prepare run' }
$H = Get-Content -Raw -LiteralPath $HandoffFile | ConvertFrom-Json -Depth 32
if ((Get-Prop $H 'schema') -ne 'cdb_recovery_handoff/1') { throw 'not a recovery hand-over file' }
$CandPath = [string](Get-Prop $H 'candidate_path')
$Reservation = [string](Get-Prop $H 'reservation')
$LiveFile = Join-Path $Evidence 'J-live-observation.json'
$null = Invoke-Cli -Step 'J-gateway-probe' -CliArgs @('gateway-probe', '--out', $LiveFile)
$Live = Get-Content -Raw -LiteralPath $LiveFile | ConvertFrom-Json -Depth 32
$LiveCodes = @{}
foreach ($o in @(Get-Prop $Live 'observations')) {
    $LiveCodes[[string](Get-Prop $o 'route')] = [int](Get-Prop $o 'http_status')
    Write-Host ('  {0,-34} HTTP {1}' -f (Get-Prop $o 'route'), (Get-Prop $o 'http_status'))
}
if (@($LiveCodes.Values | Where-Object { $_ -ne 200 }).Count -gt 0) { throw 'not every probed route answers 200 yet: the publication is not live. Nothing was recorded.' }
$CandidateFeed = Get-Content -Raw -LiteralPath (Join-Path $CandPath 'api\feed.json') | ConvertFrom-Json -Depth 32
$ServedRow = @(@(Get-Prop $Live 'observations') | Where-Object { [string](Get-Prop $_ 'route') -like '*health*' }) | Select-Object -First 1
Add-Phase 'J' 'LIVE' ('all probed routes 200; candidate feed generated_at {0}; /api/health intelligence generated_at {1}' -f (Get-Prop $CandidateFeed 'generated_at'), (Get-Prop (Get-Prop (Get-Prop $ServedRow 'body') 'intelligence') 'generated_at'))
$null = Invoke-Cli -Step 'J-verify-published' -CliArgs @('verify-published', '--candidate', $CandPath, '--evidence-out', (Join-Path $Evidence 'J-verify-published.json'))
$null = Invoke-Cli -Step 'J-admission-confirm' -CliArgs @('admission-confirm', '--state-dir', $State, '--reservation', $Reservation, '--outcome', 'PUBLISHED')
$null = Invoke-Cli -Step 'J-commercial-baseline' -CliArgs @('commercial-baseline', '--repo', $Repo, '--require-all')
$Delivery = Invoke-Native 'J-customer-delivery' $Py @('-I', '-B', (Join-Path $Repo 'scripts\verify_customer_delivery.py'))
Add-Phase 'J' 'VERIFIED' 'byte-for-byte fetch-back VERIFIED, then PUBLISHED recorded; R10 commercial baseline intact; anonymous delivery probe passed'

# ---- K. acceptance and autonomous-operation readiness (read-only inspection; the rest is operator-only) ----
$Tasks = @(Get-ScheduledTask -TaskName 'CDB-APEX-*' -ErrorAction SilentlyContinue)
foreach ($t in $Tasks) { Write-Host ('  task {0,-40} {1}  principal {2}' -f $t.TaskName, $t.State, $t.Principal.UserId) }
$FactoryStatus = Invoke-Native 'K-factory-status' $Py @('-I', '-B', (Join-Path $Repo 'ops\local_factory\cli.py'), 'status') -OkCodes @(0, 1, 2, 3)
Add-Phase 'K' 'INSPECTED' ('{0} CDB-APEX task(s) registered; factory status saved to K-factory-status.txt' -f $Tasks.Count)
Write-Host 'CUSTOMER ACCEPTED requires, outside this script: (1) approved paid and unpaid identities from protected custody, never on a command line, (2) the authority''s role receipts, (3) three consecutive unattended cycles for AUTONOMOUSLY CERTIFIED.'

}
} finally {
    $AuthorityReady = $false
    $env:GIT_TERMINAL_PROMPT = $PreviousGitPrompt
    $Ledger | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $Evidence 'phases.json') -Encoding utf8NoBOM
    Write-Host ('phase ledger: ' + (Join-Path $Evidence 'phases.json'))
}
```

## 4. Phase map and stop conditions

| Phase | What it does | Stops (nothing changed unless stated) when |
|---|---|---|
| A | `gateway-probe` (anonymous, five public routes), per-route status class (503 / 401 / 403 / 200); `status`; `HOLD.json`; other writers on Windows (CIM) and in WSL (`pgrep`) | all routes already 200; a hold; another process; production generation newer than local state by more than 180 min |
| B | git version, TLS keys (`sslBackend`, `sslVerify`, `sslCAInfo`; no URL or header is printed), partial-clone/sparse shape, a read-only `ls-remote`; the default backend first, then OpenSSL per command | `http.sslVerify=false`; origin unreachable with either backend |
| C | checkout inspection (branch, HEAD, tracked modifications, worktrees); fetch `origin main` if the commit is missing; list the commit's missing objects (`rev-list --objects --missing=print`), fetch exactly those in batches of 400 with the same arguments git's own lazy fetch uses; fast-forward (`merge --ff-only`) | tracked modifications; objects still missing; HEAD not an ancestor of the commit |
| D | WSL git reads the same HEAD and has no missing object (proves the stage host's own git works on this repository, as the identity running the script) | HEAD differs; any object missing; dubious ownership (the error text names it) |
| E | real WSL `$HOME`, Python >= 3.11, Node 22, `stage-venv` (idempotent, unprivileged, no `--user`, no global install), `runtime-check` must say `RUNTIME_READY` | any of those |
| F | Windows vs WSL UTC skew (limit 120 s), local zone, eligible slot, slot ledger | skew; the slot is already `COMMITTED` unless `$ReuseCommittedSlot = $true` |
| G | `selftest`, `commercial-baseline --require-all`, the operator's authority-readiness flag | not ready; nothing is built |
| H | the adapter with `-Repo -Commit -StateDir -WorkRoot -PythonExe -StagesHost Wsl -WslDistro -StageVenv -BootstrapStageVenv -ConfigFile`; **no** `-StageRoot`, `-PlanOnly`, `-StopAfter`, `-AutoRecoverHold`; exit code read immediately | exit other than 10 (HOLD codes 6, 7, 11, 12 also run `hold-status`) |
| I | `verify-candidate`, `verify-surfaces`, `verify-serving --require-certification`, evidence hash recomputed, `handoff-matrix`, `handoff.json` | any check fails |
| J (Verify mode) | all five routes 200, then `verify-published` (fetches every object of the candidate back from production and compares bytes), and only then `admission-confirm --outcome PUBLISHED`, `commercial-baseline`, the anonymous delivery probe | a route is not 200, or the fetch-back does not verify (nothing is recorded: a false `PUBLISHED` would hide a failed write) |
| K (Verify mode) | read-only: registered `CDB-APEX-*` tasks with their principals, factory `status` | never fails the run; the rest is operator-only (section 2) |

## 5. Expected artefacts (what to send back)

`phases.json`, `H-cycle-summary.json`, `handoff.json`, `I-handoff-matrix.json`, `A-production-observation.json`, the `C-*` and `D-*` git listings, `E-runtime-check.result.json`, and the adapter logs under `work\logs\<run id>\`. The summary's `stages.observations` carries the step-160/181 findings in plain words when a stage is blocked.

## 6. Rollback

* Phases A to G change nothing except the evidence directory, the local object database (fetched objects) and, in C, a fast-forward of the checked-out branch (undo: `git reset --keep <previous HEAD>` by an operator; the previous HEAD is in `C-head.txt`).
* H: `launch.py rollback-state --state-dir <state>` returns to the previous committed generation (never touches R2). An unpublished candidate is simply left to expire.
* J: `admission-resolve` (see `FRESH_GENERATION_RUNBOOK.md` section 9).

## 7. What is not verified

No host execution of this procedure, of tasks 32 or 36, of drvfs/9p behaviour, of a genuine cycle, a candidate, an admission, a publication, paid-customer access, the deployed Worker's identity, cross-runtime locking (the Windows `msvcrt` lock and the WSL `flock` are not guaranteed to exclude each other over drvfs; the fence token and the process checks above are defence in depth), the factory's installed state, or the stage venv. `AUTONOMOUSLY CERTIFIED` needs three consecutive unattended cycles and is not claimed.
