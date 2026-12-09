# Fresh-generation runbook and recurrence plan (P0 HTTP 503 intelligence outage)

Owner of this document: Claude Code (repository side). Owner of execution: Codex / the authorized Windows host operator. Owner of publication: the protected publication authority (release authority, signing identity, credentials).
Status labels follow `AGENTS.md` and are reported separately: **IMPLEMENTED / TESTED OFFLINE / NATIVE VERIFIED / DEPLOYED / LIVE VERIFIED**. Nothing in this file has been executed against production; no live recovery is claimed.

Hard rules that apply to every step (they are why this runbook is shaped as it is):

* A fresh generation comes from **fresh acquisition**. Never re-stamp `generated_at` on old data, never extend a candidate's or evidence's expiry, never relax a freshness/classification/node-budget validator, never replay historical intelligence.
* The 6 h public freshness contract (`config/public_freshness_contract.json`: `max_public_manifest_age_hours = 6`, 3 h future skew) is fixed; the Worker enforces it with its own code.
* This repository's commands prepare, verify and record; they **never publish**. Steps 7-8 belong to the protected authority and need its own authorization.
* No credential is created, changed or printed; no Cloudflare resource is created or modified; no GitHub Actions workflow is dispatched or re-enabled.
* Every command below is validated against the real argument parser by `tests/test_portable_runbook.py` (a flag that does not exist, or a missing required flag, fails the build).

## 0. Variables (PowerShell 7 on the authorized host; no Bash-only syntax)

```powershell
$Py   = '<factory python 3.11+>'                       # e.g. the interpreter the Local Factory already uses
$Repo = '<certified checkout that contains the applied bundle>'
$Data = 'C:\CDB\factory-live\portable'                  # host-owned; single writer
$Sha  = (git -C $Repo rev-parse HEAD)                  # the commit that will be built; compare with the handoff manifest before continuing
```

## 1. Preserve the outage evidence before changing anything (read-only)

The 503 receipt must describe the outage as it is, not as it will be after recovery. Run section 19 of `docs/ops/PORTABLE_PIPELINE_CODEX_HANDOFF.md` first:

```powershell
pwsh -NoProfile -File "$Repo\ops\portable_pipeline\windows\Invoke-CdbGatewayDiagnostic.ps1" -Repo $Repo -PythonExe $Py -DeployedCommit '<40-hex commit of the production Worker build>'
```

Keep `receipt.json` (its SHA-256 is printed). `root_cause.status` is `CONFIRMED` only with all seven basis conditions; otherwise `NOT_CONFIRMED` and the live cause stays UNCONFIRMED. Either way continue: the receipt's `cause.family` selects what the fresh generation must fix.

## 2. Preconditions

```powershell
& $Py "$Repo\ops\portable_pipeline\launch.py" selftest
& $Py "$Repo\ops\portable_pipeline\launch.py" status --state-dir "$Data\state"
& $Py "$Repo\ops\portable_pipeline\launch.py" slot --config "$Repo\config\portable_pipeline.json"
```

* `selftest` must print `"ok": true`. `status` must show no unresolved HOLD; if `"$Data\state\HOLD.json"` exists an operator resolves it first (exit codes 6, 7, 11, 12 are HOLD codes: never retried automatically).
* `slot` prints the target checkpoint (00/04/08/12/16/20 IST), its phase and the freshness budget. For recovery outside the lead window the run targets the **latest checkpoint** explicitly (`--slot`, phase `EXPLICIT`); a slot that is already `COMMITTED` is a no-op by design (exit 3 `SLOT_ALREADY_COMMITTED`) and is never forced: its sources were acquired for that slot, re-stamping them would be the prohibited "regenerate timestamps". Wait for the next checkpoint's 45-minute lead window instead, or ask the owner.
* First adoption of an empty state store (cold start) and the NVD backlog: follow sections 5 of the handoff (`nvd-recover`, `--seed-from`, `--allow-cold-start` once). A cold run is otherwise refused because it would replace the public feed with a near-empty one.

## 3. Acquire, generate, build and admit (repository side, stages 1-10) - one command

```powershell
pwsh -NoProfile -File "$Repo\ops\portable_pipeline\windows\Invoke-CdbPipeline.ps1" -Repo $Repo -PythonExe $Py -StateDir "$Data\state" -WorkRoot "$Data\work" -PlanOnly
pwsh -NoProfile -File "$Repo\ops\portable_pipeline\windows\Invoke-CdbPipeline.ps1" -Repo $Repo -PythonExe $Py -StateDir "$Data\state" -WorkRoot "$Data\work" -StagesHost Wsl -WslDistro '<distro with python3, git, node 22>'
```

The first line is offline and touches no state. The second runs, in order: `slot` -> `prepare-workspace` (sealed exact-commit export) -> `ingest` (stages 1-4: bounded NVD catch-up, multi-source collection, diversity shaping, one committed state generation) ->
`stages-run` (stages 5-8: the repository's own generators, policy and integrity steps; credential/write steps are never executable) -> `build-candidate` (stage 9, sealed, expiring) -> `verify-candidate` -> `admit --reserve --evidence-out` (stage 10).
It ends with exit **10 `PREPARED_NOT_PUBLISHED`** and one JSON summary: candidate path and manifest SHA-256, `admission.reservation`, `admission.evidence_path`, `admission.evidence_sha256`, `admission.evidence_valid_until`.
Any other exit stops the run (see section 9). A candidate expires after `candidate_max_age_minutes` (60); an expired candidate is rebuilt from fresh acquisition, never extended.

**Optional, off by default: `-StageRoot /home/<user>/cdb-stage`** prepares the publisher workspace and runs stages 5-8 on the WSL ext4 filesystem instead of the Windows drive (the 14-minute pre-step phase of the drvfs run). `-StateDir`, `ingest`, `build-candidate`, `verify-candidate` and `admit` are unchanged and still run under Windows Python. Every step's wall time is recorded in the summary (`steps[].seconds`). Do not enable it for the scheduled job until the step 181 disposition is decided (it changes verdict on ext4) and one host run has been measured: `docs/ops/PORTABLE_PIPELINE_WSL_EXT4_STAGE.md`.

The individual stages (for reference; the adapter runs exactly these):

```powershell
& $Py "$Repo\ops\portable_pipeline\launch.py" prepare-workspace --repo $Repo --commit $Sha --root "$Data\workspaces" --keep 3
& $Py "$Repo\ops\portable_pipeline\launch.py" ingest --workspace "$Data\workspaces" --state-dir "$Data\state" --slot '<slot id from step 2>' --config "$Repo\config\portable_pipeline.json" --idempotent-ok
& $Py "$Repo\ops\portable_pipeline\launch.py" stages-run --workspace '<workspace>' --state-dir "$Data\state" --slot '<slot id>' --repo $Repo --out "$Data\work\stage-runs\<slot>"
& $Py "$Repo\ops\portable_pipeline\launch.py" build-candidate --workspace '<workspace>' --state-dir "$Data\state" --staging '<staging path from stages-run>' --slot '<slot id>' --ingest-evidence '<ingest evidence>' --ingest-evidence-sha256 '<sha256>' --stage-evidence '<stage evidence>' --stage-evidence-sha256 '<sha256>'
& $Py "$Repo\ops\portable_pipeline\launch.py" verify-candidate --candidate '<candidate path>'
& $Py "$Repo\ops\portable_pipeline\launch.py" admit --candidate '<candidate path>' --state-dir "$Data\state" --workspace '<workspace>' --expect-slot '<slot id>' --reserve --evidence-out "$Data\work\admission\<slot>\admission-evidence.json"
```

## 4. Independent offline verification of the candidate (read-only; run before handing it over)

```powershell
& $Py "$Repo\ops\portable_pipeline\launch.py" verify-surfaces --candidate '<candidate path>'
& $Py "$Repo\ops\portable_pipeline\launch.py" verify-serving --canonical '<candidate path>\api\feed.json' --candidate '<candidate path>' --require-certification
& $Py "$Repo\ops\portable_pipeline\launch.py" reconcile-archive --canonical '<candidate path>\api\feed.json' --raw-manifest '<host raw manifest>' --retention-registry '<host retention registry>' --repo $Repo
```

* `verify-surfaces`: one generation, consistent surfaces, an honest report index, generation pointers, no replay (also part of `admit`). Exit 0 required.
* `verify-serving --require-certification`: the Worker's own predicates judge every served object (`gateway_gate`), identity/TLP/skew across surfaces. Exit 0 required; 10 = not certified (stop).
* `reconcile-archive`: provenance of every canonical record against the raw manifest / archive / retention registry (section 14 of the handoff). Exit 0 = `CERTIFIED`; 10 = `DIAGNOSTIC_NOT_CERTIFIED` (stop, report `certification_blockers`); 6/7 = HOLD.
* The TLP coverage impact (`records_removed`, `files_withheld`, `reduced_coverage`) is in the admission evidence. A generation that serves fewer records because the TLP boundary removed them is **published as such**, never padded or downgraded to look complete.

## 5. Hand over to the protected publication authority

Hand over, and nothing else: candidate path, manifest SHA-256, reservation id, evidence path and SHA-256, the slot. The authority applies its own approvals, signing identity and release authority (unchanged; mandatory; none of it is read or replaced here).
Admission evidence and a gateway PASS are **not** publication permission.

## 6. Immediately before the first customer-visible write (authority; exit 0 or STOP)

```powershell
& $Py "$Repo\ops\portable_pipeline\launch.py" verify-admission --candidate '<candidate path>' --state-dir "$Data\state" --workspace '<workspace>' --evidence '<evidence path>' --reservation '<reservation id>' --expect-worker-commit '<40-hex commit from the release receipt>' --parity-repo $Repo
```

Exit 0 = `VALID` at this moment (real Worker predicates re-run at the current clock; evidence unexpired; deployed-Worker source parity). Exit 11 = STOP, no write. No commit supplied means no `VALID`. If the write phase is long, repeat with `--no-mark` before each further batch.

## 7. Publication (protected authority only - outside this repository)

The authority writes the candidate's objects with its own tooling and credentials. This runbook does not contain, call or wrap that step. Do not use `scripts/r2_upload.py` / `scripts/r2_resync_manifests.py` / the `workflow_dispatch` workflows that call them for production publication unless the same `verify-admission` precedes their write (handoff section 17.5).

## 8. Record, verify, and accept

```powershell
& $Py "$Repo\ops\portable_pipeline\launch.py" admission-confirm --state-dir "$Data\state" --reservation '<reservation id>' --outcome PUBLISHED
& $Py "$Repo\ops\portable_pipeline\launch.py" verify-published --candidate '<candidate path>' --evidence-out "$Data\work\verify-published.json"
& $Py "$Repo\ops\portable_pipeline\launch.py" verify-serving --canonical '<fetched-back api\feed.json>' --candidate '<candidate path>' --require-certification
& $Py "$Repo\ops\portable_pipeline\launch.py" commercial-baseline --repo $Repo --require-all
```

Use `--outcome FAILED` (the slot becomes retryable with fresh evidence) or `--outcome PARTIAL` (HOLD, exit 12: an operator decides) when the write did not complete. Record `PUBLISHED` only for a write that really completed; hiding a publication invites a duplicate.

* `verify-published` fetches back every object of the candidate from the production origin and compares bytes. Exit 0 = `VERIFIED`; 12 = `PARTIAL`; 13 = failed.
  Since the restricted-surface policy (1.1.0), candidate paths that the gateway refuses anonymously by design (`api/reports/{index,latest,stats}.json` and `reports/**` except the retired sitemap) are no longer readable without an identity: without `--credential-env <NAME>` (the NAME of an environment variable holding an approved paid key, never the key) they report `IDENTITY_PENDING` and the run exits 13; an anonymous 200 on one of them fails security (`RESTRICTED_PATH_ANONYMOUSLY_READABLE`). The corrected host procedure is `P0_RECOVERY_PROCEDURE_V3.md`.
* `commercial-baseline --require-all` re-proves the R10 commercial baseline (homepage, pricing, login routing, contacts) is untouched by the publication. A publication that changes it is a regression, not a recovery.

Live acceptance (read-only; repeat `gateway-probe` until stable, then keep the receipt):

```powershell
& $Py "$Repo\ops\portable_pipeline\launch.py" gateway-probe --out "$Data\work\acceptance-observation.json"
& $Py "$Repo\ops\portable_pipeline\launch.py" gateway-diagnose --observation "$Data\work\acceptance-observation.json" --out "$Data\work\acceptance-receipt.json"
```

Accept only when **all five routes return 200**, `/api/health` reports `fresh` with an age under 6 h, and the served `generated_at` equals the candidate's. The existing read-only checks `scripts\verify_customer_delivery.py` (no credentials, no writes) and `scripts\public_feed_freshness_gate.py` (writes its report under the checkout: run it in a scratch checkout) may be run as secondary evidence.
**LIVE VERIFIED** applies to what these observed. "Actual customer delivery" additionally requires the owner's confirmation that entitled customers receive the content; no document here substitutes for it.

## 9. When a step fails

| Exit | Meaning | Action |
|---|---|---|
| 3 `LOCKED` | another process owns the state directory, or the slot is already committed | do nothing; never delete a lock; wait or ask |
| 4 `PREFLIGHT_BLOCKED` | prerequisites missing (cold state, no workspace, unsafe budget) | fix the named prerequisite |
| 5 `COLLECTION_BLOCKED` | too few healthy sources / required source down / nothing new | wait and retry within the slot's attempt limit (3); never lower `min_healthy_sources` |
| 6, 7, 11, 12 HOLD | policy violation, integrity failure, admission denied, partial publication | `HOLD.json` is written and classified; preserve evidence; run `hold-status` (class, evidence, transaction state, required authority); only an owner-approved freshness or lock-contention hold can be recovered automatically (`hold-recover`); everything else is resolved by the named authority (handoff doc section 23) |
| 8 / 9 | timeout / retries exhausted | no state was committed (8); an operator decides on (9) |
| 10 `PREPARED_NOT_PUBLISHED` | expected end of section 3 | continue at section 4 |
| 13 `VERIFICATION_FAILED` | fetch-back differs from the candidate | do not claim recovery; run section 1's receipt again; the authority decides on rollback |

Rollback of repository-side state: `rollback-state --state-dir "$Data\state"` (previous committed generation, atomic pointer switch; never touches R2). Rollback of customer-visible objects belongs to the authority's own rollback. Slot/reservation recovery: `admission-resolve --state-dir "$Data\state" --action unblock --slot '<slot id>'` after the operator has inspected the evidence.

```powershell
& $Py "$Repo\ops\portable_pipeline\launch.py" rollback-state --state-dir "$Data\state"
& $Py "$Repo\ops\portable_pipeline\launch.py" admission-resolve --state-dir "$Data\state" --action unblock --slot '<slot id>'
```

## 10. Recurrence: can the schedule keep the feed inside the 6 h contract?

All figures below are arithmetic over the repository's own constants (`ops/portable_pipeline/slots.py` `DEFAULTS` and `freshness_budget`, `config/factory/jobs.json`); `tests/test_portable_runbook.py` recomputes every number and fails if this table drifts. They are budgets, not measurements: **no production duration has been measured** (acquisition, generation and publication wall-clock on the real host are unknown until the runs in section 3 have executed on it).

Defaults: lead 45 min (a run may start before the checkpoint), build deadline 40 min, publish deadline 30 min after the checkpoint, contract limit 360 min, required worst-case margin 30 min.

| Generation interval | Worst-case customer-visible age (min) | Margin to the 360 min limit | Inside the contract with the required 30 min margin? | Survives ONE wholly missed slot (worst-case age) | Minutes per cycle certainly older than 6 h (typical / worst) |
|---|---|---|---|---|---|
| 60 min | 135 | 225 | yes | yes (195) | 0 / 0 |
| 120 min | 195 | 165 | yes | yes (315) | 0 / 0 |
| 180 min | 255 | 105 | yes | **no** (435) | 0 / 0 |
| 240 min (the implemented grid) | 315 | 45 | yes | **no** (555) | 0 / 0 |
| 360 min | 435 | -75 | **no** | **no** (795) | 20 / 75 |
| 720 min | 795 | -435 | **no** | **no** (1515) | 380 / 435 |

Each row is recomputed by the test from `freshness_budget` (worst = interval + 30 + 45; typical = interval + 20); the conclusions that follow are what matter:

1. **A 6 h or 12 h generation interval cannot satisfy a 6 h freshness contract.** At 12 h the object is stale for more than half of every cycle even when every run succeeds. The contract bounds the *age at the moment the successor lands*, which is the interval plus latency, not the interval alone.
2. The implemented 4 h grid (`CHECKPOINT_HOURS_IST = 00/04/08/12/16/20`) is the only grid the code supports. Its typical age is 260 min and its worst-case age 315 min, i.e. **45 min of worst-case margin and no margin for a retry or a missed slot**:
   a first attempt that fails and is retried after the first backoff (15 min) delays the successor by up to 15 + 40 = 55 min, which is inside the margin in the typical case (260 + 55 = 315) and 10 min over the limit in the worst case (315 + 55 = 370); a wholly missed slot lets the previous generation age past 6 h
   (worst 2 x 240 + 75 = 555 min) so the Worker returns 503 `intelligence_stale` for the rest of that window until the next generation lands. That is **fail-closed by design**, not a defect: the gateway correctly refuses stale intelligence.
3. Therefore the 4 h grid sustains the contract only while **every** slot succeeds on time or on the first retry. Tolerating one wholly missed slot needs `(1 + 1) x interval + 75 <= 330`, i.e. an interval of at most 127 min (the 2 h row); tolerating two needs at most 85 min. A different grid is a code change to `slots.CHECKPOINT_HOURS_IST` plus the job interval and a new Cloudflare/NVD capacity review; it is an **owner decision, not made here**.
4. Capacity and quotas: generations per day are 6 at 4 h and 12 at 2 h. The repository fixes the bounded per-run consumption (NVD: at most 60 requests and 900 s per run; 5000 items; stage ceilings in `config/portable_pipeline.json`), but **the Cloudflare R2 operation and Workers request quotas and the current usage are not in the repository** (only the guard flags are, `config/cloudflare_shared_account_zero_overage.json`).
   Do not assume headroom: use the existing read-only evidence flow (`finops-request` then `finops-evaluate`, `docs/ops/CLOUDFLARE_READ_FINOPS_EVIDENCE_REQUEST.md`) before any change that increases the number of writes. No paid resource is required by the 4 h plan; none is requested.

### 10.1 Windows scheduling audit (what the repository can and cannot prove)

| Item | Evidence in the repository | Status |
|---|---|---|
| `freshness-watchdog` (read-only probe of `/api/health` every 10 min; makes the publish job due 120 min before the limit) | `config/factory/jobs.json`: `enabled: true`, `class: read_only` | IMPLEMENTED; whether the Windows task is registered and running on the host is **NOT VERIFIED** |
| `intel-cycle-4h` (the unattended publisher) | `config/factory/jobs.json`: `enabled: false`, `class: publish`, `requires_authority: true`, contains `@@` placeholders: **a template; it cannot run** | NOT EXECUTED; enabling it is the owner/Codex decision |
| `intel-ingest-4h`, `nvd-catchup` (repository-side generation, never publish) | `ops/portable_pipeline/windows/factory-jobs.portable-ingest.example.json`: `enabled: false`, `lock_group: publisher-cycle`, not merged into `config/factory/jobs.json` | IMPLEMENTED (example), NOT EXECUTED |
| Task Scheduler tasks `CDB-APEX-FACTORY-FAST-V1` / `CDB-APEX-FACTORY-CYCLE-V1` | `ops/local_factory/windows/Register-CdbFactoryTasks.ps1` (plan-only unless `-Apply`) | host state **NOT VERIFIED** |

Read-only audit to run on the host (changes nothing; no password is requested):

```powershell
Get-ScheduledTask -TaskName 'CDB-APEX-*' | Get-ScheduledTaskInfo | Select-Object TaskName, LastRunTime, LastTaskResult, NextRunTime
Get-ScheduledTask -TaskName 'CDB-APEX-*' | Select-Object TaskName, State
```

### 10.2 GitHub Actions audit (what the repository proves)

* 76 workflow files; **3 active `schedule:` cron lines**, all weekly CI/security jobs (`repository-integrity-check.yml`, `sast-security-scan.yml`, `sbom-generation.yml`); **none writes intelligence objects**. The generation of customer data is not scheduled on GitHub Actions in this tree.
* The seven workflows that reference the R2 writers (`generate-and-sync`, `sentinel-apex`, `sovereign-platform`, `automated-backup`, `weekly-threat-brief`, `r2-finops-regression-gate`, `p0-r2-stix-manifest-diagnostic`) are **`workflow_dispatch` / `workflow_call` only**: no automatic trigger. Whether any of them is enabled in GitHub's UI, and whether anyone dispatched one, is not knowable from the repository; the control is the owner's Actions restriction. This runbook dispatches and enables nothing.

### 10.3 No duplicate writers

One writer by construction: the repository side holds a single-writer fence and a slot ledger (one committed generation per slot; replay of an older or equal generation is denied), and the factory jobs share one lock group (`publisher-cycle`) so `nvd-catchup` can never overlap ingestion. The publication side must stay a single authority.
The only other known writers of `api/v1/intel/latest.json` are the `workflow_dispatch` paths above (handoff section 17.5); they must stay disabled for production publication, or be preceded by the same `verify-admission`, so that two writers can never alternate stale and fresh objects.

### 10.4 Recommendation (for the owner; nothing was changed)

1. Recover now with sections 1-8 at the next possible checkpoint (a fresh acquisition is required; there is no shortcut that preserves the contract).
2. Keep the 4 h grid as the baseline: it is the only supported grid and its budget is inside the contract (typical 260 min, worst 315 min), with the explicit understanding that it has **no worst-case retry margin and no missed-slot tolerance**.
3. Keep the read-only `freshness-watchdog` enabled and wire its alert to a human channel; it is the compensating control that makes a missed slot visible within 10 minutes, long before customers see 503.
4. Enable `intel-ingest-4h` + `nvd-catchup` + the authority-gated publisher only after sections 1-8 have run once end to end on the host; then verify the recurrence over several consecutive slots (**NOT EXECUTED; no recurring continuity is claimed**).
5. If one-missed-slot tolerance is required, evaluate the 2 h grid with the FinOps read-only evidence first (section 10, item 4).
