# Fresh-generation handoff (recovery v3.0.2): one consolidated Windows procedure

Owner of this document: Claude Code (repository side). Owner of execution: the authorized host operator. Owner of publication, role receipts, writer control, release grants, production deployment, cache purge and authorized read-back: the protected publication authority (Codex). **Nothing in this procedure publishes, deploys, changes a production resource, dispatches a GitHub Actions workflow, reads a credential value into evidence, or fabricates an admission receipt.**

Status vocabulary used throughout: IMPLEMENTED (in a branch), TESTED (a named test passed, with the environment), MERGED, DEPLOYED, VERIFIED (observed in production). This document is IMPLEMENTED; the procedure it describes has **not been run**.

## 1. Two commits that must not be confused

| Name | Meaning | Value |
|---|---|---|
| **Worker commit** (`$worker`) | The commit the live gateway Worker was built from. It comes from the protected authority's own deployment record. | `4d950e360ec325ce33f350261e9f16675b213c1a` (live `deploy_commit_sha`; deployment `cdb-local-20261210T094604Z-ec1d2ba5`; Cloudflare version `1b539834-7bf8-4742-aa4b-5327c4b572bc`; gateway 201.0). Confirm it against the authority's release receipt before use: this repository can read the live stamp, not the authority's record. |
| **Preparation commit** (`$prep`) | The commit the host runs the pipeline from: the `main` commit that contains recovery v3.0.2. It contains recovery-only changes, so it is NOT equal to `$worker`. | Set by the operator after the v3.0.2 pull request is merged: the 40-hex `origin/main` commit. |

**Worker-tree parity.** The v3.0.2 change set touches no file under `workers/`. At `$worker` the Worker tree `workers/intel-gateway` is `a52abfb92146eb932b054e061a99e5bf7ccd6378`; at `$prep` it must be the same tree id. Two independent checks follow (section 2, step 1): the whole-tree id comparison below, and the recovery script's own gate-source parity (`-ExpectWorkerCommit`, `gateway_gate.deployed_parity`, which compares the digests of the Worker modules the admission gate judges with). If either differs, **stop**: the preparation commit would be judged with Worker sources that differ from the deployed ones.

## 2. The procedure (PowerShell 7.2 or later, run from the Windows host)

Run each step in order. A step that fails stops the procedure; nothing here retries, resets, stashes, cleans or forces. Replace only the values marked `REQUIRED`; each is checked before use.

```powershell
# ---------- values (REQUIRED ones must be filled; nothing proceeds on a placeholder) ----------
$repo   = 'C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM'
$script = Join-Path $repo 'ops\portable_pipeline\windows\Invoke-CdbRecovery.ps1'
$native = Join-Path $repo 'ops\portable_pipeline\windows\Test-CdbRecoveryNative.ps1'
$worker = '4d950e360ec325ce33f350261e9f16675b213c1a'   # deployed Worker commit: confirm against the authority's release receipt
$prep   = 'REQUIRED: 40-hex origin/main commit that contains recovery v3.0.2'
$caller = 'REQUIRED: exact path of the protected final-admission caller, given by the protected operator'
foreach ($v in @(@('worker', $worker), @('prep', $prep))) { if ($v[1] -notmatch '^[0-9a-f]{40}$') { throw ('$' + $v[0] + ' must be a full 40-hex commit') } }
if (-not (Test-Path -LiteralPath $caller -PathType Leaf)) { throw 'the protected caller path is not a file: do not guess it' }
```

**Step 1 - Synchronize the reviewed revision and prove Worker-tree parity** (read-only except moving HEAD with a non-destructive `switch --detach`; it refuses to run over local changes):

```powershell
git -C $repo fetch --no-tags origin main;                 if ($LASTEXITCODE -ne 0) { throw 'fetch failed' }
$originMain = (git -C $repo rev-parse origin/main).Trim()
if ($originMain -ne $prep) { throw ('origin/main is ' + $originMain + ', not the reviewed preparation commit ' + $prep) }
if ((git -C $repo status --porcelain).Count -ne 0) { throw 'the working tree has changes: resolve them yourself; this procedure never cleans' }
git -C $repo switch --detach $prep;                       if ($LASTEXITCODE -ne 0) { throw 'switch failed' }
$treePrep = (git -C $repo rev-parse "${prep}:workers/intel-gateway").Trim()
$treeLive = (git -C $repo rev-parse "${worker}:workers/intel-gateway").Trim()
'Worker tree at preparation commit: ' + $treePrep
'Worker tree at deployed commit:    ' + $treeLive
if (($treePrep -ne $treeLive) -or ($treeLive -ne 'a52abfb92146eb932b054e061a99e5bf7ccd6378')) { throw 'Worker tree differs from the deployed Worker: STOP and report; do not prepare' }
```

**Step 2 - Verify the native V3.0.2 fixtures and the script identity:**

```powershell
(Get-FileHash -LiteralPath $script -Algorithm SHA256).Hash.ToLowerInvariant()   # expect 931161ee95e790aa399c6dba659b125d1d961ddb9a3e06d881f09b6e1bfe8005
(Get-FileHash -LiteralPath $native -Algorithm SHA256).Hash.ToLowerInvariant()   # expect 875b87818bf530e24ec7036fbcfe0039f528f798ba81b5671934b82b40d4b930
pwsh -NoProfile -File $native                                                   # expect: FIXTURES: passed 87, FAILED: 0   (exit 0)
if ($LASTEXITCODE -ne 0) { throw 'native fixtures failed: do not run Audit or Prepare; report the FAIL lines and their detail text' }
```

If a digest differs, `main` has changed these files since this document was written: compare against the reviewed pull request before trusting either number.

**Step 3 - Final host Audit** (read-only; writes only `<DataRoot>\recovery\<stamp>-Audit`). Supply the authority inputs so Audit inspects them; the probe keys are optional here and are read only from this terminal's environment, never a parameter:

```powershell
$env:CDB_VERIFY_PAID_KEY = Read-Host 'paid probe key (blank to skip)' -MaskInput        # from protected custody; removed below
$env:CDB_VERIFY_UNPAID_KEY = Read-Host 'unpaid probe key (blank to skip)' -MaskInput
pwsh -NoProfile -File $script -Mode Audit -Commit $prep -ExpectWorkerCommit $worker -AuthorityCallerPath $caller
$auditExit = $LASTEXITCODE
Remove-Item Env:CDB_VERIFY_PAID_KEY, Env:CDB_VERIFY_UNPAID_KEY -ErrorAction SilentlyContinue
$audit = Get-ChildItem (Join-Path 'C:\CDB\factory-live\portable' 'recovery') -Directory | Where-Object Name -like '*-Audit' | Sort-Object Name | Select-Object -Last 1
$a = Get-Content -Raw -LiteralPath (Join-Path $audit.FullName 'audit.json') | ConvertFrom-Json -Depth 32
'exit ' + $auditExit + '; ready_for_prepare=' + $a.ready_for_prepare + '; blockers=[' + (@($a.blockers) -join ', ') + ']; scope=' + $a.readiness.scope
'admission verified by Audit: ' + $a.readiness.production_admission_verified + ' (Audit never verifies it)'
```

Proceed only when `ready_for_prepare` is `True` and `blockers` is empty. **Audit exit 0 means host prerequisites only**: it does not verify protected admission, role receipts, a release grant or publication authorization. Production health still being HTTP 503 at this point is expected.

**Step 4 - Prepare a genuine fresh candidate** (mutates the git object store, stage venv if needed, state generation, candidate and admission reservation; **never publishes**). Run it only when the protected authority has confirmed, now, that writer control, signing custody and a release grant are in place and that it is staffed to take the hand-over inside the windows below. The acknowledgement switch is an operator statement; it is not defaulted or scripted:

```powershell
if ((Read-Host 'Type YES only if the protected authority has confirmed it is ready and staffed NOW') -cne 'YES') { throw 'authority readiness not confirmed: Prepare is not run' }
pwsh -NoProfile -File $script -Mode Prepare -Commit $prep -ExpectWorkerCommit $worker -AuthorityCallerPath $caller -OperatorAcknowledgesAuthorityReady
$prepareExit = $LASTEXITCODE      # 10 = PREPARED_NOT_PUBLISHED. Anything else is a stop: read the named reason, change nothing by hand.
```

Prepare repeats every Audit gate as a hard stop (one gate, one stop), takes one slot, runs one genuine cycle through the existing adapter, re-verifies the candidate, runs a non-marking `verify-admission` dry run, and writes `handoff.json`. It prints the hand-over path, its SHA-256 and the end of the publication window. If any gate fails it stops and no candidate is handed over. A candidate whose window has lapsed is never refreshed in place or reused: rerun Prepare.

**Step 5 - Hand the candidate to the protected authority** (the operator transfers; the authority publishes). Give the authority exactly the values Prepare printed and `handoff.json` holds: the hand-over file and its SHA-256, the candidate path, the admission evidence path and SHA-256, the reservation id, the state directory and the evidence/reservation/candidate end times. The windows are the ones in the hand-over: admission evidence is valid for at most 15 minutes by default, the reservation for 30 minutes, and never beyond the candidate's own expiry or the Worker's 6-hour freshness window. The authority's obligations are listed in section 3. **If a window lapses before its first customer-visible write, nothing is published and Prepare is rerun; stale evidence is invalid by design.**

**Step 6 - Verify production delivery, then reconcile** (only after the authority reports that it published). Verify is read-only and identity-aware; it never records PUBLISHED. Reconcile is the only mode that records PUBLISHED, and only behind the authority's publication receipt and a typed reservation id:

```powershell
$handoff = 'REQUIRED: the handoff.json path printed by Prepare'; $handoffSha = 'REQUIRED: the SHA-256 printed by Prepare'
$env:CDB_VERIFY_PAID_KEY = Read-Host 'paid probe key' -MaskInput; $env:CDB_VERIFY_UNPAID_KEY = Read-Host 'unpaid probe key' -MaskInput
pwsh -NoProfile -File $script -Mode Verify -HandoffFile $handoff -HandoffSha256 $handoffSha
$verifyExit = $LASTEXITCODE       # 0 = LIVE_VERIFIED_PAID; 6 = SECURITY_FAIL (restricted content exposed: HOLD and escalate); 13 = verification failed
Remove-Item Env:CDB_VERIFY_PAID_KEY, Env:CDB_VERIFY_UNPAID_KEY -ErrorAction SilentlyContinue
if ($verifyExit -eq 0) {
    $verifyFile = 'REQUIRED: verify.json path printed by Verify'; $receipt = 'REQUIRED: the authority publication receipt file'
    pwsh -NoProfile -File $script -Mode Reconcile -HandoffFile $handoff -HandoffSha256 $handoffSha -VerifyEvidenceFile $verifyFile -PublicationReceiptFile $receipt -ConfirmReservation (Read-Host 'type the reservation id')
}
```

## 3. What the protected authority must provide and do (not replaceable by this repository)

1. **Readiness before Prepare:** exclusive writer control (no other writer active), signing custody, an owner-approved release grant bound to the current slot, role receipts, and an authenticated admission path. None of these is visible to or verified by the recovery script; Audit reports them as outstanding or `NOT_INSPECTED`.
2. **Its own Worker commit:** `--expect-worker-commit` for `verify-admission` comes from the authority's release receipt for the deployed Worker, never from this host. It should equal `$worker` above; a difference is a stop.
3. **Verify, then write:** run `verify-admission` (marking) immediately before the first customer-visible write (`docs/ops/PORTABLE_PIPELINE_CODEX_HANDOFF.md` section 17.4), proceed only on exit 0, and do not re-run `admit --reserve` for the same slot.
4. **Publication and cache:** perform the publication, the targeted cache purge and the authorized read-back (R2 publication, generation parity, freshness, reports, authenticated paid delivery); return the publication receipt that Reconcile consumes.
5. **Report the outcome:** `admission-confirm` as `PUBLISHED`, `FAILED` or `PARTIAL`. `PARTIAL` is a HOLD that blocks the slot until an operator resolves it.

## 4. Stop conditions (all are stops, none is retried automatically)

| Signal | Meaning | Action |
|---|---|---|
| Step 1 tree mismatch | The preparation commit changes the Worker | Stop; report both tree ids; do not prepare |
| Native fixtures not 87/0 or a digest differs | The reviewed recovery files are not what is on disk | Stop; send the `FAIL` lines with their `detail:` text |
| Audit blocker present | A host prerequisite is not met (for example `WSL_GIT_NOT_READY`) | Resolve that one prerequisite; rerun Audit; do not Prepare |
| Prepare exit other than 10 | A hard gate stopped the run | Stop; the named reason is the cause; change nothing by hand |
| Verify exit 6 | Restricted intelligence reachable without entitlement | HOLD publication path and escalate to the authority immediately |
| Window lapsed | Evidence or reservation expired before the first write | Rerun Prepare; never reuse |

## 5. Not established by this document

That the protected authority is ready, that fresh intelligence exists, that anything is published, that customers can read fresh reports, or that the unattended local factory runs reliably. Each is established only by the evidence named above and by the authority's own receipts. Production remains degraded (`/api/health` HTTP 503, intelligence stale) until a genuine fresh generation is published and verified.
