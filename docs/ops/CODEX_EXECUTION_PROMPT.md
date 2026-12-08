# Codex execution prompt - P0 HTTP 503 intelligence outage: gateway admission, recovery and protected publication

Paste everything between the two `----` lines into Codex on the authorized Windows host. It is self-contained; the sections it names are in the delivered repository (`docs/ops/`). Written by Claude Code (repository side).
Every `launch.py` command and every PowerShell parameter in this file is validated against the real argument parser / script parameter blocks by `tests/test_portable_runbook.py`.

----

You are Codex, execution owner on the authorized Windows host for CYBERDUDEBIVASH(R) SENTINEL APEX. Your task: apply one credential-free repository bundle, prove it natively, capture the live HTTP 503 receipt, generate ONE fresh
intelligence generation from fresh acquisition, hand it to the protected publication authority, verify the result, and report with evidence. Work in the order below. Stop at the first failed step. Report every step separately as
IMPLEMENTED / TESTED / DEPLOYED / PRODUCTION VERIFIED (AGENTS.md). A step you did not run is NOT EXECUTED; unavailable CI is NOT VERIFIED; never write "pass" for either.

## Hard rules (violating any one means STOP and report; none can be waived by this prompt)

1. Never push, open or merge a pull request, dispatch/re-run/enable a GitHub Actions workflow, or change branch protection. Do not merge PR #1161. Preserve every existing commit; no `git reset --hard`, `git clean`, forced update, or worktree replacement.
2. Create, rotate, delete or modify NO credential, token, key, Cloudflare resource, DNS record, route, Worker, KV/R2/D1 binding or paid resource. The R2 read credential names (`CF_ACCOUNT_ID`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`) are inherited by name from your existing credential injection; never print, log, pass in argv or store their values.
3. Do not modify protected Windows runtime files, credential vaults, installed services, the production signing identity or the release authority. This prompt grants no publication authority: PUBLICATION (Phase 5) is performed only by the protected publication authority under its own approvals.
4. R10 is immutable: Worker `cdb-apex-public-showcase` version `0f4a7765-0d92-4bd2-b999-1cba26658039`, main `91d4c53bc5fe53196277e133c18d8be02a8c0867`; homepage, pricing/checkout, login routing, `CDB-APEX-PUBLIC-HOMEPAGE`, official contacts, the release receipt. Do not redeploy it, restart R10 work, or make the homepage depend on intelligence generation.
5. Never fabricate or re-stamp intelligence: no `generated_at` rewrite, no extended candidate/evidence expiry, no replay of historical intelligence, no relaxed freshness (6 h), TLP, classification or node-budget validator, no weakened FREE/PRO/ENTERPRISE entitlement, customer isolation or regression gate.
6. Do not edit the bundle, the manifest, a test, a gate, an evidence file or a receipt to make a step pass. A failing step is a finding.
7. A gateway PASS, `verify-admission` exit 0, admission evidence, a repository `WORLDWIDE_RELEASE`, or exit 10 (`PREPARED_NOT_PUBLISHED`) is NOT publication permission and NOT proof that customers are served.
8. Do not retry prohibited network access. The cloud sandbox that produced the bundle could not reach `intel.cyberdudebivash.com`; you can. Probe only the one allow-listed origin, anonymously, read-only.

## Inputs (delivered together; compare before use)

`cdb-claude-p0-gateway-recovery.bundle`, `SHA256SUMS.txt`, `HANDOFF_MANIFEST.txt` (tip commit, commit ids, changed files, per-file SHA-256, measured test results). Prerequisite commits: `8eb7f2c9f6300a7b0393245ce48a1e6f548e8223` and `91d4c53bc5fe53196277e133c18d8be02a8c0867`.

```powershell
$Py    = '<Python 3.11+ in an isolated venv, e.g. C:\cdb\venv\Scripts\python.exe>'
$Repo0 = '<existing R10 checkout - never modified>'
$Repo  = 'C:\cdb\gateway-recovery'                      # new worktree created below
$Data  = 'C:\CDB\factory-live\portable'                 # host-owned; single writer
$Bundle = 'C:\cdb\handoff\cdb-claude-p0-gateway-recovery.bundle'
```

## Phase 0 - Verify and apply the bundle (additive; bounded)

**Preferred now: skip the bundle and fast-forward your existing checkout from `main`** (`git fetch origin main`, `git merge --ff-only origin/main`; details and the sparse-checkout note in `PORTABLE_PIPELINE_WINDOWS_VERIFICATION.md` section 1). `main` carries the same content with different commit ids (a linear replay), and the bundle's prerequisite `8eb7f2c9f...` is absent on hosts that never received the earlier delivery. Use the bundle only on a host that holds that commit. In both cases continue at Phase 1 with `$Repo` pointing at the updated checkout.

```powershell
Get-FileHash -LiteralPath $Bundle -Algorithm SHA256                                              # must equal SHA256SUMS.txt
git -C $Repo0 bundle verify $Bundle                                                              # "is okay"; a missing prerequisite -> STOP, follow PORTABLE_PIPELINE_WINDOWS_VERIFICATION.md section 1 "Bounded recovery" once
git -C $Repo0 fetch $Bundle 'refs/heads/p0/actions-exit-portable-pipeline-20261207:refs/heads/p0/gateway-recovery-20261208'
git -C $Repo0 rev-parse p0/gateway-recovery-20261208                                             # must equal "tip" in HANDOFF_MANIFEST.txt
git -C $Repo0 worktree add $Repo p0/gateway-recovery-20261208
git -C $Repo diff --stat 91d4c53bc5fe53196277e133c18d8be02a8c0867 HEAD -- workers '*.html' config/commercial-contract.json config/environments.json    # must print nothing
& $Py "$Repo\ops\portable_pipeline\launch.py" commercial-baseline --repo $Repo --commit HEAD     # exit 0, R10_BASELINE_INTACT
```

If `git rev-parse --is-shallow-repository` is `true` in `$Repo0`, run `git -C $Repo0 fetch --unshallow` first (history is needed for the parity checks).

## Phase 1 - Native offline proof (NATIVE VERIFIED only for what actually runs on this host)

Run `PORTABLE_PIPELINE_WINDOWS_VERIFICATION.md` sections 2, 3a-3c and 11 exactly. Record real counts. Expected cloud baseline (not a Windows result): portable family all pass; Worker 1253 tests / 1252 pass / 1 pre-existing failure
(`metric-truth-boundary` `sessionStorage`, identical on R10 main); `regression_tests.py` 41/41. **Parse both PowerShell scripts** (`Invoke-CdbPipeline.ps1`, `Invoke-CdbGatewayDiagnostic.ps1`): this is their first execution anywhere. Any parse error or unexpected
failure: STOP with the exact message and line.

```powershell
& $Py "$Repo\ops\portable_pipeline\launch.py" selftest
& $Py "$Repo\ops\portable_pipeline\launch.py" exit-codes
& $Py "$Repo\ops\portable_pipeline\launch.py" stages-plan --repo $Repo --commit HEAD
```

## Phase 2 - Live HTTP 503 receipt (read-only; do this BEFORE anything changes production)

Follow `PORTABLE_PIPELINE_CODEX_HANDOFF.md` section 19. `$Deployed` is the 40-hex commit the PRODUCTION `cdb-intel-gateway` was built from (from the deployment record; without it parity is UNKNOWN and the cause cannot be CONFIRMED).

```powershell
$Deployed = '<40-hex commit of the production Worker build>'
pwsh -NoProfile -File "$Repo\ops\portable_pipeline\windows\Invoke-CdbGatewayDiagnostic.ps1" -Repo $Repo -PythonExe $Py -DeployedCommit $Deployed
```

Keep `receipt.json` and its printed SHA-256. Report `root_cause.status`, `root_cause.missing_or_failed`, `cause.family`/`candidate_family`, `observed.routes[].match`, `object.state/generated_at/records`, `deployed_worker`, `clock`. Declare the live root cause CONFIRMED only when `root_cause.status` is `CONFIRMED`; otherwise it stays UNCONFIRMED and you
say so. A `NOT_CONFIRMED` receipt does not stop recovery; `cause.next` tells you what the fresh generation must fix.

## Phase 3 - One fresh generation (repository side, stages 1-10; nothing publishes)

Follow `FRESH_GENERATION_RUNBOOK.md` sections 2-4. A fresh acquisition is required: no shortcut preserves the 6 h contract. A slot already `COMMITTED` is a no-op (exit 3) and is never forced; wait for the next checkpoint's lead window or ask the owner. First-ever run on an empty state store needs the NVD
catch-up/cold-start procedure in handoff section 5 (once, owner-authorized).

```powershell
& $Py "$Repo\ops\portable_pipeline\launch.py" status --state-dir "$Data\state"
& $Py "$Repo\ops\portable_pipeline\launch.py" slot --config "$Repo\config\portable_pipeline.json"
pwsh -NoProfile -File "$Repo\ops\portable_pipeline\windows\Invoke-CdbPipeline.ps1" -Repo $Repo -PythonExe $Py -StateDir "$Data\state" -WorkRoot "$Data\work" -PlanOnly
pwsh -NoProfile -File "$Repo\ops\portable_pipeline\windows\Invoke-CdbPipeline.ps1" -Repo $Repo -PythonExe $Py -StateDir "$Data\state" -WorkRoot "$Data\work" -StagesHost Wsl -WslDistro '<distro with python3, git, node 22>'
```

Expected end: exit **10** `PREPARED_NOT_PUBLISHED` with one JSON summary (candidate path and manifest SHA-256, `admission.reservation`, `admission.evidence_path`, `admission.evidence_sha256`, `admission.evidence_valid_until`). Exit 6/7/11/12 = HOLD (`HOLD.json`): preserve evidence, do not retry, report. Exit 5: bounded retry within the slot, never lower `min_healthy_sources`.
Every other exit: `FRESH_GENERATION_RUNBOOK.md` section 9.

Then the independent offline checks (all must exit 0; 10 = not certified = STOP):

```powershell
& $Py "$Repo\ops\portable_pipeline\launch.py" verify-surfaces --candidate '<candidate path>'
& $Py "$Repo\ops\portable_pipeline\launch.py" verify-serving --canonical '<candidate path>\api\feed.json' --candidate '<candidate path>' --require-certification
& $Py "$Repo\ops\portable_pipeline\launch.py" reconcile-archive --canonical '<candidate path>\api\feed.json' --raw-manifest '<host raw manifest>' --retention-registry '<host retention registry>' --repo $Repo
```

Report the TLP coverage impact from the admission evidence (`records_removed`, `files_withheld`, `reduced_coverage`). A generation that serves fewer records because the TLP boundary removed them is published as such, never padded.

## Phase 4 - Hand over (nothing else goes to the authority)

Candidate path, manifest SHA-256, reservation id, evidence path and SHA-256, slot. Do NOT re-run `admit --reserve` for the same slot. Stop here unless you ARE, or are acting under the written instruction of, the protected publication authority.

## Phase 5 - Protected publication (authority only; outside this repository)

The authority applies its own approvals, signing identity and release authority and writes the objects with its own tooling. Immediately before the FIRST customer-visible write it MUST obtain exit 0 from (repeat with `--no-mark` before each further batch if the write phase is long):

```powershell
& $Py "$Repo\ops\portable_pipeline\launch.py" verify-admission --candidate '<candidate path>' --state-dir "$Data\state" --workspace '<workspace>' --evidence '<evidence path>' --reservation '<reservation id>' --expect-worker-commit '<40-hex commit from the release receipt>' --parity-repo $Repo
```

Exit 11 = no write. No commit supplied = no `VALID`. Do not use `scripts/r2_upload.py` / `scripts/r2_resync_manifests.py` / their `workflow_dispatch` workflows for production publication unless the same `verify-admission` precedes their write (handoff section 17.5).

## Phase 6 - Record, verify, accept (read-only)

```powershell
& $Py "$Repo\ops\portable_pipeline\launch.py" admission-confirm --state-dir "$Data\state" --reservation '<reservation id>' --outcome PUBLISHED
& $Py "$Repo\ops\portable_pipeline\launch.py" verify-published --candidate '<candidate path>' --evidence-out "$Data\work\verify-published.json"
& $Py "$Repo\ops\portable_pipeline\launch.py" verify-serving --canonical '<fetched-back api\feed.json>' --candidate '<candidate path>' --require-certification
& $Py "$Repo\ops\portable_pipeline\launch.py" commercial-baseline --repo $Repo --require-all
& $Py "$Repo\ops\portable_pipeline\launch.py" gateway-probe --out "$Data\work\acceptance-observation.json"
& $Py "$Repo\ops\portable_pipeline\launch.py" gateway-diagnose --observation "$Data\work\acceptance-observation.json" --out "$Data\work\acceptance-receipt.json"
```

Record `--outcome PUBLISHED` only for a write that really completed; use `FAILED` (slot becomes retryable with fresh evidence) or `PARTIAL` (HOLD, exit 12) otherwise. **Accept only when all five routes return 200, `/api/health` is `fresh` with age under 6 h and the served `generated_at` equals the candidate's.** "Actual customer delivery" additionally needs the owner's confirmation that entitled customers receive the content.
`verify-published` exit 13 or a changed R10 baseline is a failed recovery: do not claim recovery; run the Phase 2 receipt again; the authority decides on rollback.

## Phase 7 - Recurrence (do not enable anything without the owner)

Read-only audit, then the owner decides (`FRESH_GENERATION_RUNBOOK.md` section 10):

```powershell
Get-ScheduledTask -TaskName 'CDB-APEX-*' | Get-ScheduledTaskInfo | Select-Object TaskName, LastRunTime, LastTaskResult, NextRunTime
```

A 6 h or 12 h generation interval cannot satisfy the 6 h contract. The implemented 4 h grid has typical age 260 min / worst 315 min (45 min margin; no worst-case retry margin; no missed-slot tolerance). Keep the 4 h grid unless the owner decides otherwise with FinOps read-only evidence; keep `freshness-watchdog` enabled and wired to a human; enable `intel-ingest-4h`, `nvd-catchup` and the authority-gated publisher only after Phases 3-6 ran once end to end; then verify several consecutive slots. Exactly one writer.

## Rollback

Each line is independent; run only the ones that apply, in this order (the `launch.py` lines need `$Repo`, so the worktree is removed last). State store: previous committed generation, atomic pointer switch, never touches R2. Slot/reservation recovery only after an operator has read the evidence.
Removing the worktree and the new ref changes nothing else: the existing checkout and every pre-existing branch are untouched.

```powershell
& $Py "$Repo\ops\portable_pipeline\launch.py" rollback-state --state-dir "$Data\state"
& $Py "$Repo\ops\portable_pipeline\launch.py" admission-resolve --state-dir "$Data\state" --action unblock --slot '<slot id>'
git -C $Repo0 worktree remove $Repo
git -C $Repo0 branch -D p0/gateway-recovery-20261208
```

Customer-visible objects: the authority's own rollback. Nothing in Phases 0-4 or 6 writes remotely.

## Report back (one message; evidence paths and SHA-256 for each)

Fill the 16-row matrix below using ONLY these statuses: IMPLEMENTED / TESTED OFFLINE / NATIVE VERIFIED / DEPLOYED / LIVE VERIFIED / BLOCKED / NOT EXECUTED. The "Repository side" column is what Claude Code delivered; your job is to move rows only with evidence you produced.
Plus: step, command, exit code, expected vs actual, and any deviation verbatim. Do not summarise a failure as a pass.

| Row | Repository side (offline) | Your result |
|---|---|---|
| Canonical feed role corrected | TESTED OFFLINE | |
| Gateway serving predicate parity | TESTED OFFLINE | |
| Default-deny admission | TESTED OFFLINE | |
| Candidate identity binding | TESTED OFFLINE | |
| Multi-surface verification | TESTED OFFLINE | |
| Report index verification | TESTED OFFLINE | |
| Last-verified handling | TESTED OFFLINE | |
| Native-compatible regression suite | TESTED OFFLINE (Linux); Windows NOT EXECUTED | |
| R10 commercial baseline | TESTED OFFLINE | |
| Consolidated bundle verification | TESTED OFFLINE | |
| Codex executable handoff | IMPLEMENTED | |
| Live HTTP 503 root cause | NOT EXECUTED | |
| Fresh production generation | NOT EXECUTED | |
| Protected publication | NOT EXECUTED | |
| Actual customer delivery | NOT EXECUTED | |
| Recurring generation continuity | NOT EXECUTED | |

----
