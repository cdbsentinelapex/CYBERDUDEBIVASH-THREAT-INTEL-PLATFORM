# Hold reconciliation: a hold that was moved instead of resolved

Status: implemented and tested offline. Nothing here has run on the production host, and nothing here publishes or deploys.

## The problem

`hold-resolve` ends the hold in `<StateDir>\HOLD.json`. If someone moves that file away by hand:

- the journal still has `RECORDED` and never gets `RESOLVED`;
- `hold-resolve` answers `NO_ACTIVE_HOLD` with exit 0, although nothing was resolved;
- a release check that only searches for `HOLD.json` passes.

`hold-20261219T165613Z-3f6f547e` is in that state.

## What the hold is

A hold ID ends in the first 8 hex characters of `sha256("<step>|<exit code>|<reason>")` (`holds.py`, `record`). `3f6f547e` is `stages-run|7|FAILED`.

| Question | Answer |
|---|---|
| Failed predicate | `stages-run` ended `FAILED`, exit 7: at least one mandatory publisher step failed |
| Class | `PUBLISHER_STAGE_FAILURE`. Not security-critical |
| Authority | `HOST_OPERATOR`: a named person, a typed confirmation and evidence |
| Protected receipt | Not required for this class |
| Which step failed | In the run's `stages-run.result.json` on the host. `hold-reconcile` prints it after checking the file's hash |

The class follows from the code. The host record confirms it: `hold-reconcile` classifies the file again and fails if its hash differs from the journal.

## The commands

| Command | Effect |
|---|---|
| `hold-ledger` | Read-only gate. Exit 0 only if the journal verifies, no hold is active and every journaled hold is closed |
| `hold-reconcile` | Read-only. Shows the failed step, class, authority and what is still missing |
| `hold-reconcile --apply` | Writes one new file, `holds\reconciliations\<hold id>.json` |

`--apply` never recreates `HOLD.json`, never writes the journal and never touches the moved file. All of these must hold:

1. The moved file hashes to the value the journal recorded.
2. The journal chain verifies, and the hold is not closed already.
3. No hold is active, no writer is running, and no transaction is open or blocked for the held slot.
4. For a publisher-stage failure: the evidence is the `stages-run.result.json` of a later, COMPLETE, fresh-baseline run, and its stage evidence still has the recorded hash. A written note is not accepted.
5. If the same failure on the same commit was resolved before, the later run is on a different commit.
6. For a protected class only: a receipt authenticated by the host verifier.

Rule 5 differs from native `hold-resolve`, which always refuses a repeat and says "change the code or the input". Here a complete run on changed code counts as that change.

## The host verifier (protected classes only)

Contract: `<StateDir>\hold_resolution_verifier.json`, exactly `schema`, `argv`, `timeout_s`. Placeholders are `${RECEIPT}`, `${HOLD_ID}` and `${HOLD_SHA256}`. There is no shell and the environment is scrubbed. Exit 0 means authenticated.

`ops/portable_pipeline/resolution_verifier.py` is a tested reference implementation. It checks an OpenSSH detached signature (`<receipt>.sig`, namespace `cdb-hold-resolution`) against an `allowed_signers` file pinned by SHA-256. The signing principal must be the receipt's authority.

It ships disabled. The repository contains no key, no `allowed_signers` file and no configuration. Only the owner can enrol a key. The hold above does not need it.

## Procedure (PowerShell 7)

Use one window and stop at the first error. Steps 1 to 3 change nothing in the live state directory.

### 1. Get the tool in its own folder

Set `$ToolSha` to the reviewed commit that contains this file. This does not touch the qualified checkout or the publishing checkout.

```powershell
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$Remote = 'https://github.com/cdbsentinelapex/CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM.git'
if ($ToolSha -notmatch '^[0-9a-f]{40}$') { throw 'Set $ToolSha to the reviewed 40-character commit first' }
$Tool = "C:\CDB\tmp\hold-tool-$($ToolSha.Substring(0,12))"
if (Test-Path -LiteralPath $Tool) { throw "$Tool exists already" }
git init -q $Tool
git -C $Tool sparse-checkout set --no-cone '/ops/'
git -C $Tool -c http.sslBackend=openssl fetch -q --depth 1 $Remote $ToolSha
if ($LASTEXITCODE -ne 0) { throw 'fetch failed' }
git -C $Tool -c advice.detachedHead=false checkout -q FETCH_HEAD
if ((git -C $Tool rev-parse HEAD).Trim() -cne $ToolSha) { throw 'TOOL_IDENTITY_FAILURE' }
'TOOL_IDENTITY=PASS'
```

### 2. Read-only assessment

```powershell
$Py = 'C:\cdb\venv\Scripts\python.exe'
$State = 'C:\CDB\factory-live\portable\state'
$HoldId = 'hold-20261219T165613Z-3f6f547e'
$HoldFile = 'C:\CDB\ops\archive\holds\HOLD_hold-20261219T165613Z-3f6f547e_20261220T131247Z.json'
$Search = 'C:\CDB\factory-live\portable\work', 'C:\CDB\trial', 'C:\CDB\tmp' | Where-Object { Test-Path -LiteralPath $_ }
$Launch = Join-Path $Tool 'ops\portable_pipeline\launch.py'
$Out = "C:\CDB\tmp\hold-review-$((Get-Date).ToUniversalTime().ToString('yyyyMMddTHHmmssZ'))"
New-Item -ItemType Directory -Path $Out | Out-Null
function Invoke-HoldTool([string]$Name, [string[]]$ToolArgs) {
  $text = (& $Py -B $Launch @ToolArgs 2>"$Out\$Name.stderr.log") -join "`n"
  $code = $LASTEXITCODE
  [IO.File]::WriteAllText("$Out\$Name.json", $text)
  if (-not $text) { throw "NO_OUTPUT exit=$code; see $Out\$Name.stderr.log" }
  $doc = $text | ConvertFrom-Json -Depth 40
  Write-Host "$($Name.ToUpperInvariant()) exit=$code reason=$($doc.reason)"
  return $doc
}
$JournalBefore = (Get-FileHash -LiteralPath "$State\holds\journal.jsonl").Hash
$L = Invoke-HoldTool 'ledger-before' @('hold-ledger', '--state-dir', $State)
$L.summary.holds | Format-Table seq, hold_id, class, status, closed_by -AutoSize
$A = Invoke-HoldTool 'assess' (@('hold-reconcile', '--state-dir', $State, '--hold-id', $HoldId, '--hold-file', $HoldFile) + @($Search | ForEach-Object { '--search'; $_ }))
$A.summary.checks | Format-Table name, ok, detail -Wrap
$A.summary.hold | Format-List class, required_authority, security_critical, production_write, reconciliation_required
$A.summary.failed_predicate | Format-List step, exit_code, reason, detail, stage_result
$A.summary.failed_predicate.failed_steps | Format-Table index, name, stage, status, outcome_class -Wrap
$A.summary.candidate_runs | Format-List ok, path, commit, slot, finished_at, reasons
```

Read the result:

- `required_authority` is not `HOST_OPERATOR`, or the reason is `HOLD_TAMPERED`: stop. Do not continue.
- A candidate run shows `ok : True`: set `$Evidence` to its `path` and go to step 4.
- No candidate qualifies: the failed stage is not proven fixed. Do step 3.
- A reason `STAGE_EVIDENCE_UNREADABLE` with a WSL path: find the same file from Windows and add `--stage-evidence <path>`. Its hash still has to match.

### 3. Only if no run qualifies: one isolated run

This runs stages 1 to 8 on a private copy of the state, from the qualified checkout. It fetches public intelligence sources. It does not publish. `$Repo` is the qualified checkout; the WSL values are the ones in `config/factory/jobs.json`.

```powershell
$Repo = 'C:\CDB\repos\TIP-P0-RELEASE-20261224-104500'
$W = Invoke-HoldTool 'writer' @('writer-status', '--state-dir', $State)
if ($W.summary.verdict -ne 'CLEAR') { throw "WRITER_NOT_CLEAR=$($W.summary.verdict)" }
$Iso = "$Out\isolated"
New-Item -ItemType Directory -Path $Iso | Out-Null
Copy-Item -LiteralPath $State -Destination "$Iso\state" -Recurse
& 'C:\Program Files\PowerShell\7\pwsh.exe' -NoProfile -NonInteractive -File "$Repo\ops\portable_pipeline\windows\Invoke-CdbPipeline.ps1" `
  -Repo $Repo -StateDir "$Iso\state" -WorkRoot "$Iso\work" -PythonExe $Py -StagesHost Wsl -WslDistro 'Ubuntu-24.04' `
  -StageVenv '~/.cdb/stage-venv' -ConfigFile "$Repo\config\portable_pipeline.json" -StopAfter Stages
"ISOLATED_RUN_EXIT=$LASTEXITCODE"
$Evidence = (Get-ChildItem "$Iso\work\logs" -Recurse -Filter 'stages-run.result.json' | Select-Object -First 1).FullName
```

Exit 0 means the stage now passes. Any other exit means the failure is still there: fix it, and leave the hold open. A failed run leaves a `HOLD.json` in the isolated copy, which release gates will find. That is correct.

### 4. Reconcile

The first command only checks. The second writes the record, after you type the hold ID.

```powershell
$Common = @('hold-reconcile', '--state-dir', $State, '--hold-id', $HoldId, '--hold-file', $HoldFile, '--evidence', $Evidence)
$R = Invoke-HoldTool 'ready' $Common
$R.summary.checks | Format-Table name, ok, detail -Wrap
if ($R.reason -cne 'READY_FOR_OPERATOR_RECONCILIATION') { throw "NOT_READY=$($R.reason) blocked_by=$($R.summary.blocked_by -join ',')" }
```

```powershell
$Operator = Read-Host 'Your name, as the operator closing this hold'
$Typed = Read-Host "Type the hold ID to close it ($HoldId)"
$C = Invoke-HoldTool 'reconcile' ($Common + @('--apply', '--operator', $Operator, '--confirm-hold-id', $Typed))
if ($C.reason -cne 'RECONCILED') { throw "NOT_RECONCILED=$($C.reason)" }
```

### 5. The release gate

Run this before every production write. It replaces "no `HOLD.json` was found" as the only hold check.

```powershell
$G = Invoke-HoldTool 'ledger-gate' @('hold-ledger', '--state-dir', $State)
if ($G.reason -cne 'HOLDS_CLEAR') { throw "HOLDS_NOT_CLEAR: $($G.summary.blockers -join '; ')" }
if ((Get-FileHash -LiteralPath "$State\holds\journal.jsonl").Hash -cne $JournalBefore) { throw 'JOURNAL_CHANGED: another pipeline run wrote to it; review before release' }
$Loose = @(Get-ChildItem C:\CDB -Recurse -Filter HOLD.json -ErrorAction SilentlyContinue)
if ($Loose.Count) { throw "HOLD.json exists: $($Loose.FullName -join ', ')" }
'HOLD_ADMISSION=PASS'
```

`HOLD_ADMISSION=PASS` is one input. It does not authorize a release.

## Undo

Move `holds\reconciliations\<hold id>.json` out of the state directory. `hold-ledger` then reports the hold as open again. Nothing else changed.

## Limits

- Records detect edits. They cannot prove anything against someone who can rewrite the whole state directory.
- The operator's name is typed, not authenticated, exactly as in native `hold-resolve`.
