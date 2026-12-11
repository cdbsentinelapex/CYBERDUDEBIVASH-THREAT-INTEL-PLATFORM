# Local Automation Factory — production-publisher parity (execution receipts + default-deny publication transaction)

**Status: IMPLEMENTED and TESTED OFFLINE. NOT run on the Windows host. NOTHING published. NOT DEPLOYED.**
Public evidence at the time of writing (read-only GET, 2026-12-11T10:51Z): `/api/health` = `degraded / intelligence_stale`, `intelligence.generated_at = 2026-12-07T02:19:14Z`, `age_seconds = 376366`.
This change restores no customer data by itself: it removes two defects that made unattended local operation unsafe and defines the one supported route from a sealed candidate to the existing R2 writers.

## 1. Defect 1 — "exit 0, no result document"

| Question | Finding (evidence) |
|---|---|
| What judged a step a success? | `ops/local_factory/engine.py::_run_step`: **exit code ∈ `ok_exit_codes` only**. Nothing required a document, so a step that accepts 0 (or any code) was a success on silence. |
| What did the scheduled task report? | `cli.py tick` returned 0 whatever the jobs did (by design: "a job failing is state"). The Task Scheduler's *Last Run Result* therefore never showed a failed or held cycle. |
| Could the adapter itself exit 0 silently? | Measured under real PowerShell 7.4.6: `-File` keeps the script's exit code (10) and stdout; `-Command "& script"` turns 10 into **1**, not 0; `Start-Process -Wait` **without `-PassThru`/redirection** leaves `$LASTEXITCODE` unset (reads as 0) and captures no stdout — the signature of the host observation. This is a *candidate* cause; it cannot be reproduced from the repository, and **the root cause on the host is NOT proven**. The fix does not depend on it. |
| Fix | The adapter now writes `cdb_adapter_receipt/1` itself: a `RUNNING` marker before any work (script path + **SHA-256 of the script that ran**, PowerShell version/edition, OS, user, pid, cwd, bound parameter *names*) and a `FINISHED` receipt (exit code/name, reason, `published=false`, SHA-256 of the result document) **before** the result is printed. A top-level `trap` records any unhandled error as exit 1; if the receipt cannot be written the script exits 1 with `RECEIPT_WRITE_FAILED` — never a receipt-less outcome. |
| Verifier | `ops/local_factory/receipts.py` (stdlib only) and `portable_pipeline verify-receipt`: unknown exit code, missing/oversized/non-strict/duplicate-key receipt, `RUNNING` state, receipt-vs-process exit mismatch (a launcher that converted the code), `published != false`, result/stdout hash mismatch, empty stdout, stale receipt, wrong run id, wrong adapter digest, exit 0 outside `PLAN_ONLY`/`STOPPED_AFTER_*`, unaccepted exit code, incomplete/unpublishable/expired candidate, admission without reservation — **all fail closed**. |
| Factory | New optional step key `receipt: {"kind": "adapter/1", "accepted_exit_codes": [10]}`. The engine allocates a unique per-attempt path (`CDB_RECEIPT_PATH`), and an "ok" exit becomes **HOLD** (parked, no automatic retry, critical alert) unless the receipt verifies. Steps without the key behave exactly as before. |
| Scheduled task | `tick --strict-exit` (opt-in): exit **20** = a job this tick ran failed/timed out, **21** = a job is in HOLD. `Register-CdbFactoryTasks.ps1 -StrictExit` registers the ticks that way so *Last Run Result* shows it. Default stays 0. |
| Callers outside the factory | `python launch.py verify-receipt --receipt <adapter-receipt.json> --exit-code <observed> --stdout-file <captured stdout>`; exit 7 = not trustworthy. The digest-pinned `Invoke-CdbRecovery.ps1` is **not edited**; it already demands exit 10. |

## 2. Defect 2 — no supported local publication path

**Reusable protected transaction writer: none exists in the repository.** Searched `scripts/` and `ops/`: `publish_generated_commit.py` is the metadata PR; `p0_release_certify.py` and `cloudflare_shared_account_release_gate.py` are read-only; the historical emergency caller (`Invoke-SentinelApexFinalAdmission.ps1`) exists only on the host and needs an obsolete plan digest, 500 reviewed rows and seven revisions. It is preserved untouched; no historical receipt is reused, edited or repurposed. The R2 writers themselves are reusable, and that is what this change composes.

### 2.1 Run #271 production writes → local treatment (step names are stable; indices are from `sentinel-apex.yml` at this checkout, `generate-and-sync` job)

| Workflow step | Writes? | Local treatment |
|---|---|---|
| 6 / 56 / 140 / 186 state download/upload (R2) | state | replaced by the host `StateStore` (unchanged) |
| 78 STAGE 3.5 R2 Upload (`r2_upload.py`) | **yes** | **`upload` writer**, run over the sealed payload only |
| 79 STAGE 3.6 R2 Upload Integrity Verifier (`r2_upload_verifier.py`) | read | **`upload-verify`**, hard stop |
| 80 STAGE 3.5a Bounded 24h Report Publisher (`r2_report_publisher.py`) | **yes** | **`report-publish`** (sole writer of report keyspaces; cost guard unchanged) |
| 81 STAGE 3.5a.1 pre-integrity catalog refresh | local | already part of the sealed payload (stages 5–8); **not regenerated after approval** |
| 82 STAGE 3.5.1 R2 Reports Index Integrity Gate (`r2_reports_integrity.py`) | **yes** (catalog) | **`reports-integrity`** |
| 85 STAGE 3.7 Bust Worker KV Cache | purge | **protected authority** (targeted purge; not performed here) |
| 120/121 STAGE 3.93.5/3.93.6 validate + R2 Re-sync (`r2_resync_manifests.py`) | **yes** | **`final-resync`** (incl. the paid `latest_pro.json` only when the grant says `paid_final_sync`) |
| 139 STAGE 4.1 Final R2 Full Sync | **yes** | same writer/destinations as 3.93.6 (one run in this transaction) |
| 144/145 STAGE 5.4.0c/d post-barrier publish + catalog refresh | **yes** | **not in v1** — would regenerate content after sealing; open item G-A |
| 191 STAGE 5.9.6 P40 Late R2 Sync | **yes** | P40 artifacts are covered when the sealed payload carries them (`build_upload_plan` maps them); the *late* re-sync is open item G-B |
| `main_ai_tracker_only` (owned by `generate-and-sync.yml` by design) | yes | **excluded** by the writer itself; open item G-C |
| 137 STAGE 4 Git Sync, 183/184 telemetry | repo/other | **not run** (metadata PR, never customer content) |
| **162 STAGE 5 Deploy to GitHub Pages** | **public exposure** | **must NOT run** (paid-only; no Pages, no alternate endpoint). Asserted by test. |
| 156 Release Verdict, 163–178 smoke/convergence/fetch-back | read | protected authority + `customer_report_fetchback_probe.mjs` with the paid test identity (OD-8); anonymous/unpaid denial checks stay |

### 2.2 Sealed candidate → admitted objects (exact, from the writers' own tables)

`portable_pipeline publication-plan --candidate <dir> --repo <repo> --work-dir <dir> [--plan-out plan.json]` (offline, read-only toward production):

1. re-verifies the candidate (hash, id, no extra/missing file), `publishable`, `fresh_baseline`, unexpired;
2. builds a **publication root** = repository `scripts/` + `config/` + the sealed payload, byte-verified (a payload file under `scripts/` or `config/` is refused);
3. evaluates, inside that root, the writers' **own** tables — `r2_upload.build_upload_plan()` (bucket `sentinel-apex-data`), `r2_resync_manifests.RESYNC_FILES`, and the report publisher's layout (`reports/**/*.html` → `sentinel-apex-reports`; `reports/pdf/*.pdf` → `sentinel-apex-data`) — and keeps only objects whose source is a sealed candidate file, with the sealed SHA-256/size;
4. emits `plan_sha256` over (candidate id, manifest sha, stage order, every stage/bucket/key/sha). Files no writer maps (e.g. `index.html`) are listed as `unmapped`, never uploaded.

Because the writers run **inside the root**, they physically cannot upload an object outside the admitted candidate, and nothing is regenerated after approval. Budgets (`r2_cost_guard`: writes/list/uploads/deletions per run, `PRE_REVENUE_COST_MODE`) are read from the host environment by name and enforced by the writers exactly as in CI; the plan adds transaction ceilings (5000 objects, 512 MiB) and per-stage timeouts (upload 30 min, verify 10, reports 40, integrity 15, resync 15).

### 2.3 The transaction — `portable_pipeline publication-run` (default-deny)

Order: candidate verify → plan → **protected grant** → `verify-admission` (marks the reservation) → grant **consumed** → writers one at a time (`upload` → `upload-verify` → `report-publish` → `reports-integrity` → `final-resync`), first failure stops.

Protected grant `cdb_publication_grant/1` (issued by the protected authority — **a proposed interface; the issuer is outside this repository and needs owner/protected-authority acceptance**): `grant_id`, `issued_at`, `expires_at` (≤ 30 min), `candidate_id`, `manifest_sha256`, `plan_sha256`, `reservation_id`, `worker_commit` (40-hex, from the authority's deployment record; used as `--expect-worker-commit`), `single_use: true`, `max_objects`, `max_bytes`, `stages`, `paid_final_sync`. It must sit in a protected directory that **this identity cannot write** (otherwise it could mint its own grant → refused), be consumed in an append-only ledger *before* the first write (a crash cannot allow a replay), and bind every field above or the transaction refuses (exit 4 missing, 11 invalid).

What it never does: confirm `PUBLISHED` (that stays the single existing reconciliation after paid-customer fetch-back — `Invoke-Reconcile`), purge cache, deploy Pages/Workers, push git, dispatch Actions, print or store a credential (names only: `CF_ACCOUNT_ID`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `CF_R2_REPORTS_KEY_ID`, `CF_R2_REPORTS_SECRET_KEY` + budget names; everything else is dropped). A writer failure after the first write records `PARTIAL` through the existing `admission-confirm` (exit 12 = HOLD; the recovery transaction, never a blind retry). Exit codes: 0 writes complete (`WRITES_COMPLETE_PENDING_CUSTOMER_VERIFICATION`), 10 dry run (`--dry-run` verifies plan, grant and a non-marking admission and writes/consumes nothing), 3 locked, 4 blocked before any write, 7/11 refused, 12 partial.

Writer-owned report-publisher state (`data/cache/r2_report_publish_state.json`) is carried between cycles in `<state>/publication/carry/` (never an upload source).

## 3. Factory wiring and the 4 h / 6 h objective

* `intel-prepare-4h` (disabled): now carries the receipt spec — unattended generation, candidate + reservation, no publication.
* **`intel-cycle-portable-4h`** (new, disabled, `class: publish`, `requires_authority: true`, lock group `publisher-cycle`): `prepare-candidate` → `publish-transaction` → `verify-live-freshness`. One job, because admission evidence lives ~15 min and the reservation 30 min — a scheduler tick between prepare and publish would expire them. Enable **either** this job **or** `intel-prepare-4h`, never both.
* The shipped release authority stays `schema_version=1 / release_authorized=false / mode=deny_all`; `allow_modes` stays `[]`, so this job **cannot run** until the owner decides otherwise. That is deliberate (no unrestricted standing grant). **Decision needed (OD-9):** unattended publication requires (a) an owner-approved scheduled mode in layer 1 and (b) an automated *protected* grant issuer (separate identity, writes only `<candidate_id>.grant.json` under policy: current slot, plan under budget, Worker parity verified, spend within caps). Until then the supported path is operator-issued grants (below) after factory-prepared candidates.
* Headroom (budgets, **not measured runtimes** — G1 stays open): prepare ≤ 60 min (adapter budget; slot build deadline 40 min) + grant wait ≤ 10 min + writers ≤ 110 min worst case (30+10+40+15+15) ⇒ ≤ 3 h 0 min worst case inside the 4 h cadence, leaving ≥ 60 min recovery headroom before the next slot and ≥ 3 h of the 6 h freshness window after the worst-case publish; the realistic cycle is far shorter. Candidate max age 60 min and evidence TTL 15 min bound prepare→publish latency.

## 4. Windows commands (owner/operator; none were executed here)

```powershell
# 0. read-only: confirm the new adapter is the one that runs (digest of the script the factory will start)
Get-FileHash -Algorithm SHA256 "$Repo\ops\portable_pipeline\windows\Invoke-CdbPipeline.ps1"
# 1. any direct adapter run: verify the receipt BEFORE believing the outcome
& "C:\Program Files\PowerShell\7\pwsh.exe" -NoProfile -NonInteractive -File "$Repo\ops\portable_pipeline\windows\Invoke-CdbPipeline.ps1" -Repo $Repo -StateDir $State -WorkRoot $Work ... > "$Work\last-stdout.json"
$code = $LASTEXITCODE
& C:\cdb\venv\Scripts\python.exe -I -B "$Repo\ops\portable_pipeline\launch.py" verify-receipt --receipt (Get-ChildItem "$Work\receipts" -Recurse -Filter adapter-receipt.json | Sort LastWriteTime | Select -Last 1).FullName --exit-code $code --stdout-file "$Work\last-stdout.json"
# 2. scheduled ticks that expose failures (plan first; -Apply is an explicit owner action)
.\ops\local_factory\windows\Register-CdbFactoryTasks.ps1 -RepoRoot $Repo -StrictExit
# 3. offline publication plan for a prepared candidate (read-only)
& C:\cdb\venv\Scripts\python.exe -I -B "$Repo\ops\portable_pipeline\launch.py" publication-plan --candidate $Cand --repo $Repo --work-dir "$Work\publication" --plan-out "$Work\plan.json"
# 4. dry run with a protected grant in place: proves the transaction would proceed; writes and consumes nothing (exit 10)
... publication-run --prepared-receipt-dir <receipts dir> --repo $Repo --state-dir $State --work-dir "$Work\publication" --grant-dir C:\ProgramData\CDB-APEX\publication-grants-v1 --dry-run
```

Grant directory ACL (protected issuer writes, the factory identity only reads): `icacls C:\ProgramData\CDB-APEX\publication-grants-v1 /inheritance:r /grant "SYSTEM:(OI)(CI)F" "<issuer>:(OI)(CI)M" "<factory worker>:(OI)(CI)RX"`.

## 5. Not claimed / open

| Item | State |
|---|---|
| Real host runtime and the cause of the observed silent exit 0 | **unmeasured / unproven**; hardening is independent of it |
| Any production write by this code | **never executed against R2/Cloudflare** (no credentials, network blocked); writers are exercised through a recording fake and the real destination tables |
| Grant issuer, OD-8 test identities (paid/unpaid), cache purge, paid-customer fetch-back, `Invoke-Reconcile` | protected-authority/host actions, unchanged and still required |
| G-A/G-B/G-C (post-barrier publish, late P40 sync, AI tracker) | not part of v1 |
| `PUBLISHED`, `DEPLOYED`, `WORLDWIDE RELEASE COMPLETE` | **not claimed** |

Rollback: every change is additive. Revert the PR; remove `receipt` keys and the new job from `config/factory/jobs.json`; re-register ticks without `-StrictExit`. No schema, auth, billing, Worker, KV/D1/R2 or Pages change; the shipped authority state is untouched.

See also: `FACTORY_PROCESS_LIFECYCLE.md` — the process-lifecycle defect (95 concurrent PowerShell processes): bounded/tree-killed PowerShell calls, one writer per tick lane, tick receipts and the read-only process inventory.
