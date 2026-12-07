# Portable pipeline — Codex integration contract (ingestion, NVD backlog recovery, 4-hour orchestration)

Owner of this document: Claude Code (repository side). Owner of execution: Codex (protected Windows runtime, local publisher, credential custody, publication admission).
Status labels follow `AGENTS.md`: **IMPLEMENTED / TESTED / DEPLOYED / PRODUCTION VERIFIED** are reported separately.

| Item | IMPLEMENTED | TESTED (cloud, offline, deterministic) | TESTED on Windows | DEPLOYED | PRODUCTION VERIFIED |
|---|---|---|---|---|---|
| `prepare-workspace` / `verify-workspace` (sealed sparse exact-commit export) | yes | yes | **no** | no | no |
| `nvd-recover` (bounded, resumable NVD catch-up) | yes | yes | **no** | no | no |
| `ingest` (collect → normalize → dedup → enrich → diversity-shape → commit one state generation) | yes | yes | **no** | no | no |
| `slot`, `status`, `rollback-state`, `selftest`, `exit-codes` | yes | yes | **no** | no | no |
| Single-writer fencing, slot ledger, bounded retries, watchdog | yes | yes | **no** (uses the Local Factory's own `FileLock`, `msvcrt` branch untested here) | no | no |
| `build-candidate`, `verify-candidate`, `admit`, `admission-confirm`, `admission-resolve`, `verify-published` (stages 9–12, see section 9) | yes | **tests written, NOT YET EXECUTED** (the verification shell was unavailable when they were written; run them before relying on any of this) | **no** | no | no |
| Stages 5–8 (artifact generation, customer reports/dashboard feeds, TLP/entitlement/quality policy, full integrity chain) | **not delivered** — the generation chain still lives in the workflows; `config/workflow_execution_registry.json` records what is ported | — | — | — | — |
| `registry` (workflow execution registry + coverage matrix, section 10) | yes | **tests written, NOT YET EXECUTED** | n/a | n/a | n/a |
| `finops-request`, `finops-evaluate` (offline Cloudflare read-only admission evidence, section 10) | yes | **tests written, NOT YET EXECUTED** | n/a | n/a | n/a |

Nothing here publishes. **Exit 0 from `ingest` means "a healthy state generation was durably committed for this slot", never "customers see it".** Every result JSON carries `"published": false`.

## 1. Division of responsibility (no overlap)

| Concern | Claude (this repo) | Codex (host) |
|---|---|---|
| Exact-commit export, hash seal, tamper detection | `prepare-workspace`, `verify-workspace` | choose the certified commit; run it |
| NVD checkpoint, windows, budgets, convergence, integrity rejection | `nvd-recover`, `ingest` | run it; supply `NVD_API_KEY` env var; decide `--adopt-since` |
| Source collection, dedup, diversity gate, backlog shaping | `ingest` | run it |
| State generations, rollback pointer | `StateStore` | choose `--state-dir`; back it up; seed first-run state from R2 (credential custody) |
| Slot identity (IST grid), duplicate/retry bounds, single-writer fence | `slot`, `Fence`, `SlotLedger` | schedule; never run two writers on one state dir |
| Windows Job Object / process priority / Task Scheduler wiring | — (documented) | owns |
| Publication, admission, R2/KV/Pages writes, fetch-back | **never** | owns |

## 2. How to invoke (Windows-compatible, no shell strings)

The Local Factory runs argv with `cwd=<repo>` and drops `PYTHONPATH`, so use the launcher **script path**, not `-m`:

```powershell
# $Py = the python the factory already uses (3.10+; developed on 3.13)
& $Py ops\portable_pipeline\launch.py <command> [arguments]
```

* **stdout** = exactly one JSON document. **stderr** = human logs. Parse stdout only.
* **Exit code** = section 4. The JSON also carries `exit_name`, `reason`, `status`, `slot`, `evidence_path`, `evidence_sha256`, `summary`, `limits`.
* No secret is accepted on argv. The only credentials read are environment variables **by name**: `NVD_API_KEY` (optional; faster pacing), `ABUSECH_AUTH_KEY` (URLhaus), plus whatever the existing collectors already read. Values never reach evidence, state or logs (asserted by `test_api_key_never_reaches_evidence_state_or_result`).
* Config: `config/portable_pipeline.json` (strict; unknown or duplicate keys are exit 2). Built-in defaults are identical (asserted).

| Command | Required arguments | Optional | Effect |
|---|---|---|---|
| `prepare-workspace` | `--repo`, `--commit`, and `--dest` **or** `--root` | `--path` (repeatable; default `scripts agent config ops`), `--keep N`, `--max-mb` | Sparse export of that commit (a full export is ~3 GB because of `reports/`), sealed with per-file SHA-256. `--root` creates `ws-<sha12>-<stamp>`, atomically updates `<root>/current.json`, prunes old ones (never the current/previous) |
| `verify-workspace` | `--workspace` (dir or root) | | Re-hash; exit 7 if modified/missing/unexpected files |
| `nvd-recover` | `--workspace`, `--state-dir` | `--config`, `--adopt-since`, `--seed-from`, `--evidence-out`, `--no-rlimits` | Advance the NVD checkpoint only. Touches nothing that is published. Safe to repeat |
| `ingest` | `--workspace`, `--state-dir` | `--config`, `--slot`, `--adopt-since`, `--seed-from`, `--allow-cold-start`, `--dry-run`, `--idempotent-ok`, `--evidence-out`, `--no-rlimits` | Stages 1–4 for one slot; commits one state generation if (and only if) the collection evidence is HEALTHY |
| `status` | `--state-dir` | | Read-only snapshot (generation, fence token, last slots, NVD checkpoint/backlog hours, current target slot) |
| `rollback-state` | `--state-dir` | | Operator action: re-point at the previous generation |
| `slot` | | `--config`, `--now` | Target slot, phase and freshness-budget arithmetic |
| `selftest` | | `--workspace` | Offline synthetic end-to-end check. Never touches host state or the network. **Run it first on Windows.** |
| `exit-codes` | | | The table below as JSON |

Workspace rules enforced by `ingest`/`nvd-recover` (fail closed): a sealed workspace whose files still hash to the seal (else exit 7 `WORKSPACE_TAMPERED`); never a git checkout (`WORKSPACE_IS_CHECKOUT`); never a synthetic test workspace (`WORKSPACE_SYNTHETIC`).

## 3. State directory layout (host-owned, single writer)

```
<state-dir>/
  pipeline.lock                 OS advisory lock (Local Factory FileLock; released by the OS if the process dies)
  fence.json                    monotonic fence token (+owner, pid, time)
  slot_ledger.json              per slot: attempts, status NEW|RUNNING|INTERRUPTED|BLOCKED|COMMITTED, reason, evidence sha256
  state/current.json            pointer -> generations/gNNNNNNNN-<slot>/ (immutable; last 4 kept)
  state/generations/...         feed_state.json, processed_intel.json, stix/feed_manifest.json, feed_manifest.json, nvd_admitted.json
  nvd/checkpoint.json           NVD checkpoint (advances only after a durable, hash-verified, in-window segment)
  nvd/segments/                 recovered CVE segments (resumable; corrupt segments are re-fetched, never trusted)
  evidence/<slot>/ingest-<token>.json, evidence/nvd-recover/nvd-<token>.json
```

The NVD admitted-ledger is part of the committed generation on purpose: a CVE can never be recorded as "admitted" unless the manifest containing it was committed (regression test `test_admitted_ledger_commits_with_the_generation_so_blocked_runs_lose_no_cves`).

## 4. Exit-code contract

| Code | Name | Meaning | Retry? |
|---|---|---|---|
| 0 | OK | stage completed; for `ingest`: generation committed (or `--idempotent-ok` duplicate) | — |
| 1 | INTERNAL | defect in the pipeline; evidence written when possible | investigate |
| 2 | USAGE | bad arguments/config/timestamp/slot; nothing changed | fix input |
| 3 | LOCKED | another process owns the state dir, **or** (without `--idempotent-ok`) slot already committed (`reason` says which) | later |
| 4 | PREFLIGHT_BLOCKED | no usable workspace, cold state, unsafe budget; nothing collected | fix prerequisite |
| 5 | COLLECTION_BLOCKED | ran, evidence BLOCKED (too few healthy sources, no new intelligence, diversity, NVD backlog over horizon, NVD stalled for `nvd-recover`) | yes, next tick (bounded) |
| 6 | POLICY_VIOLATION | **HOLD** | no — operator |
| 7 | INTEGRITY_FAILURE | **HOLD** — tampered workspace, shrinking state, NVD provider integrity violation | no — operator |
| 8 | TIMEOUT | wall-clock ceiling hit; nothing committed | yes |
| 9 | RETRIES_EXHAUSTED | slot used its `max_attempts_per_slot` (3) | operator |
| 10–13 | PREPARED_NOT_PUBLISHED / ADMISSION_DENIED / PARTIAL_PUBLICATION / VERIFICATION_FAILED | reserved for stages 5–12 (not yet emitted) | — |

`hold_exit_codes` for factory steps: ingest `[6, 7]`, nvd-recover `[7]` (codes 11 and 12 will be added with the publication-side stages).

## 5. The 26-hour NVD backlog — exact catch-up procedure (Codex executes; nothing here has run against live NVD)

Checkpoint start is resolved in this order: own checkpoint → `--adopt-since` → `nvd_cve.last_seen` in the seeded `feed_state.json` → 48 h lookback seed. `--adopt-since` outranks the feed-state cursor, so pass the **last time NVD was genuinely polled successfully** minus ~30 min of overlap (duplicates are absorbed by dedup; gaps are not recoverable). Windows are contiguous (`pubStartDate < pubEndDate`), 6 h wide, halved automatically if a window overflows the page cap, bounded by `max_windows=12`, `max_requests=60`, `max_items=5000`, `max_wall_seconds=900`, paced at 6.5 s/request keyless (0.7 s with `NVD_API_KEY`), `Retry-After` honoured. A 26 h backlog is ~5 windows ≈ 5–10 requests ≈ **one run keyless** (≈ 1–2 min), unless NVD pages deeply.

```powershell
$Py   = '<factory python>'
$Repo = '<certified checkout>'                       # the commit that contains ops\portable_pipeline
$Data = 'C:\CDB\factory-live\portable'
& $Py ops\portable_pipeline\launch.py selftest                          # must print "ok": true, exit 0
& $Py ops\portable_pipeline\launch.py prepare-workspace --repo $Repo --commit <certified-sha> --root "$Data\workspaces"
$since = '2026-12-06T04:00:00Z'                      # last confirmed-good NVD poll, UTC, minus ~30 min
do {
  $json = & $Py ops\portable_pipeline\launch.py nvd-recover --workspace "$Data\workspaces" --state-dir "$Data\state" --adopt-since $since
  $rc = $LASTEXITCODE; $r = $json | ConvertFrom-Json
  "{0} backlog={1}h eta_runs={2} requests={3}" -f $r.reason, $r.summary.backlog_hours_after, $r.summary.eta_runs, $r.summary.requests_used
} while ($rc -eq 0 -and $r.reason -ne 'CONVERGED')
# rc 5 = NVD stalled/stuck (outage; checkpoint held, resumable) ; rc 7 = provider integrity violation (HOLD, inspect evidence)
```

Afterwards the next `ingest` admits the recovered CVEs **diversity-shaped**: at most `target_dominance_pct=45` of the manifest from NVD (the enforcer's own threshold, read from `scripts/source_diversity_enforcer.py`), at most 500 per run, severity then recency first; the rest stay deferred and drain on later runs (expiry 72 h). The checkpoint therefore converges in one pass while publication stays diverse.

First adoption only (state store empty): seed the host-fetched last-known state files, then run once with the cold-start override:

```powershell
& $Py ops\portable_pipeline\launch.py ingest --workspace "$Data\workspaces" --state-dir "$Data\state" --config "$Repo\config\portable_pipeline.json" --seed-from "<dir with data\stix\feed_manifest.json, data\processed_intel.json, data\cache\feed_state.json>" --allow-cold-start --dry-run
```

Drop `--dry-run` for the real commit once the dry-run evidence looks right. After that, never pass `--allow-cold-start` (a cold run is refused because it would replace the public feed with a near-empty one; a manifest that shrinks is exit 7 `STATE_SHRANK` and is not committed).

## 6. Four-hour orchestration

Checkpoints 00:00 / 04:00 / 08:00 / 12:00 / 16:00 / 20:00 IST. A run belongs to the checkpoint whose 45-minute lead window it starts in (`EARLY_START`), else to the latest checkpoint (`ON_TIME` ≤ 15 min late, `CATCHUP` ≤ 120 min, `LATE`). Slot id `YYYYMMDDTHHMMIST` is the idempotency key: one committed generation per slot; a repeat is a no-op (`--idempotent-ok`) and a failing slot is retried at most 3 times.

Freshness budget (arithmetic, not a promise — `slot` prints it): typical customer-visible age ≈ 260 min, worst ≈ 315 min against the 360 min fail-closed contract. **"Never older than 4 h" is unattainable with a 4 h cycle and non-zero latency**; the attainable guarantee is that figure, enforced by the budget check (exit 4 if a config would break it).

Ready-to-use Local Factory jobs (validated against `ops/local_factory/registry.py` by `test_example_jobs_validate_against_the_real_factory_registry_both_disabled_and_enabled`): `ops/portable_pipeline/windows/factory-jobs.portable-ingest.example.json` — `intel-ingest-4h` (prepare-workspace → ingest, interval 240, lock group `publisher-cycle`) and `nvd-catchup` (hourly bounded advance). Both are `class: generate`, `enabled: false`, **not merged into `config/factory/jobs.json`** (that file and the disabled `intel-cycle-4h` publisher template are yours). Enabling is a Codex/owner decision.

Resource ceilings: process wall clock 2400 s (watchdog writes the timeout result, flushes stdout, exits 8, nothing committed); POSIX rlimits (address space 2 GiB, CPU, file size, open files) — **on Windows rlimits do not exist: wrap the process in a Job Object (memory/CPU/process-count) and pass `--no-rlimits`**; the module reports what it could not apply in `limits.skipped`.

## 7. Failure and recovery

| Situation | Behaviour |
|---|---|
| Process killed mid-run | OS releases the lock; ledger `RUNNING` → `INTERRUPTED` on next run (attempt counted); state pointer unchanged; NVD checkpoint only ever at a durable segment boundary |
| Source down / hung | isolated per source (timeout, private `FeedState` snapshot — a late thread can't advance a cursor); stage blocks only if < 3 healthy sources, a required source is unhealthy, nothing new was added, or diversity fails |
| NVD down | `nvd_cve` unhealthy, other sources still publish a healthy generation; checkpoint held; blocks only if backlog > 72 h |
| NVD returns out-of-window / future / duplicate-id / bad-metadata records | segment rejected, checkpoint held, `ingest` warns, `nvd-recover` exits 7 (HOLD) |
| Bad generation committed | `rollback-state` (previous generation, atomic pointer switch) |
| Tampered workspace | exit 7 before any code from it is imported |

## 8. Tests (all offline, deterministic, cloud-executed)

`python -m pytest tests/test_portable_*.py` → the last run that completed was **116 passed** (before the stage 9–12, state-store, registry and FinOps tests were added; those new test files have been written but not yet executed, so no total is claimed for them): NVD recovery (26 h convergence, window halving, budgets, rate-limit/`Retry-After`, integrity rejection, crash-resume, corrupt segment, deep-backlog override, stuck evidence, parity with production `ingest_nvd_cves`), collection (source failure, hung source, zero output, no-new-intelligence, concentration, NVD shaping/drain without replay, two workspaces per process), slots/freshness arithmetic, ingest (cold state, duplicate slot, lock contention, bounded retries, interrupted attempt, dry-run purity, shrink guard, secret hygiene, admitted-ledger atomicity), workspace sealing/hostile archives, CLI contract, example factory jobs.

**Not tested here and required on the Windows host / live:** execution under PowerShell 7 and Task Scheduler, `msvcrt` lock branch, Job Object ceilings, real NVD/CISA/GitHub/abuse.ch/RSS collection (this cloud's egress proxy returns 403 for those hosts), seeding state from R2, publication, customer fetch-back.

## 9. Stages 9–12: candidate, admission, fetch-back (read side only; nothing publishes)

All commands print one JSON document on stdout (`cdb_cli_result/1`) with `"published": false`, and use the exit codes in section 4.

| Stage | Command | Key arguments | Exit |
|---|---|---|---|
| 9 | `build-candidate` | `--workspace --state-dir --staging <public tree> --slot <id> --ingest-evidence <file> [--ingest-evidence-sha256 <hex>]` | `10` = prepared, **not published** (never a customer success); `5` = candidate not publishable (synthetic/unhealthy evidence); `4` = slot not committed / prerequisite missing; `6` = TLP/policy violation (HOLD); `7` = integrity failure (evidence hash, workspace seal or commit mismatch, unsafe artifact; HOLD); `3` = another process owns the state directory |
| 9 | `verify-candidate` | `--candidate <dir>` | `0` / `7` if any byte differs from the manifest |
| 10 | `admit` | `--candidate --state-dir [--workspace] [--expect-slot] [--reserve]` | `0` = default-deny checks passed (a reservation is recorded with `--reserve`); `11` = denied (HOLD) |
| 10 | `admission-confirm` | `--state-dir --reservation <id> --outcome PUBLISHED\|FAILED\|PARTIAL` | `12` on PARTIAL (HOLD: blocks the slot until `admission-resolve`) |
| 10 | `admission-resolve` | `--state-dir --slot --action unblock\|release` | operator action |
| 11 | `verify-published` | `--candidate [--base-url https://intel.cyberdudebivash.com] [--attempts 6] [--wait-s 60]` | `0` verified by hash, `12` partial, `13` failed; **needs network, so it only runs on the host** |

Rules the code enforces: the candidate carries payload + manifest + manifest hash and an expiry (`slots.candidate_max_age_minutes`); an unconfirmed reservation blocks its slot; the freshness limit comes from `config/public_freshness_contract.json`, not an environment override; TLP boundary sanitising reuses `scripts/tlp_public_boundary.py`. The protected publication authority (Codex) performs the actual publication between `admit` and `verify-published`, then reports with `admission-confirm`. **Recovery is not complete until an independently generated publication passes your authorised production execution and `verify-published` returns 0.**

## 10. Registry and Cloudflare FinOps evidence (offline)

* `python3 ops/portable_pipeline/launch.py registry [--out f.json] [--matrix-out docs/ops/WORKFLOW_COVERAGE_MATRIX.md] [--check-matrix <file>]` builds `config/workflow_execution_registry.json` (curated judgement) merged with facts derived from every workflow file, and exits 4 on any gap (unclassified workflow, unknown vocabulary, a claimed replacement whose files or enabled factory job do not exist, a blocked entry that does not say what blocks it). The matrix file is generated, not hand-written; it has not been generated yet because the shell was unavailable.
* `finops-request` / `finops-evaluate` implement the offline half of the bounded read-only Cloudflare admission; see `docs/ops/CLOUDFLARE_READ_FINOPS_EVIDENCE_REQUEST.md`. **No live Cloudflare evidence exists yet, no reviewer receipt has been issued, and the `CURRENT_GENERATION_READ_FINOPS` contract text is not in this repository.**
