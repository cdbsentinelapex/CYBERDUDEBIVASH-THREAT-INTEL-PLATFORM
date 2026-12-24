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
| `build-candidate`, `verify-candidate`, `admit`, `admission-confirm`, `admission-resolve`, `verify-published` (stages 9–12, see section 9) | yes | yes (executed; see section 8 for the count) — `verify-published` against a fake origin only | **no** | no | no |
| Stages 5–8 `stages-plan`, `stages-run` + stage evidence + generation-bound candidates (section 11) | yes | yes — plan of the REAL publisher job (every step classified, no credential/write step executable) and the executor over a synthetic publisher; **never executed over real committed state** | **no** | no | no |
| PowerShell 7 adapter `windows/Invoke-CdbPipeline.ps1` (section 12) | yes | static contract tests only (exit-code table, CLI flags, cannot publish); **never parsed or run by PowerShell** (no `pwsh` in the cloud container) | **no** | no | no |
| Independent CI certification (`ops/independent_ci`, section 13) | yes | yes — 77 offline tests; real exact-commit run of PR #1161's gates: four of five gates PASSED, one has no verdict (browser download blocked in the cloud) (see `INDEPENDENT_CI_PR1161_RECORD.md`) | **no** | no | no |
| `registry` (workflow execution registry + coverage matrix, section 10) | yes | yes (executed) | n/a | n/a | n/a |
| `finops-request`, `finops-evaluate` (offline Cloudflare read-only admission evidence, section 10) | yes | yes (executed) | n/a | n/a | n/a |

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
| 10 | PREPARED_NOT_PUBLISHED | `build-candidate` sealed a candidate; `stages-run --mode stale_baseline_observation` recorded an observation. **Never a publication success** | — |
| 11–13 | ADMISSION_DENIED / PARTIAL_PUBLICATION / VERIFICATION_FAILED | `admit` denied (**HOLD**); `admission-confirm PARTIAL` / `verify-published` partial (**HOLD**); `verify-published` mismatch | operator / authority |

`stages-run` maps a failed stage to the same contract: stage 5/6 failure or NOT_VERIFIED → `5`; stage 7 (TLP/entitlement/quality policy) failure → `6` HOLD; stage 8 (integrity chain) failure → `7` HOLD; timeout → `8`; observation that completed → `10`.

`hold_exit_codes` for factory steps: ingest `[6, 7]`, nvd-recover `[7]`, stages-run `[6, 7]`, admit `[11]`, admission-confirm/verify-published `[12]`.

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

**Observed on the host (2026-12-08, dry-run, no seed): an unseeded cold start re-acquires the entire CISA KEV catalogue.** The ingestor emits every KEV entry as new (1815 items, 90 % of the 2014-entry manifest) and, by its v161.3 design, stamps each item's `timestamp` with the processing time while `published_at` keeps the CISA `dateAdded`. That is historical intelligence presented as current, and it is far above the 45 % dominance threshold. Read the dry-run result JSON first (`collection` status, `diversity`, `reasons`): the gate did block it on the host (2026-12-08 dry-run: exit 5 `COLLECTION_BLOCKED`, `source nvd.nist.gov holds 90.12% (max 50.0%); entropy 0.614 bits below 2.0; 4 sources (min 10)`), so do **not** run the real cold start unseeded. Any successful first generation also needs the RSS sources: the enforcer requires 10 distinct sources, and without them a run has about four (`collect.read_rss_feeds` reads the feed list without `CDB_JWT_SECRET`; the ingestion process must never be given that signing secret). The safe forms are (1) seed the last-known-good `feed_state.json`, `processed_intel.json` and manifest with `--seed-from` so only items newer than each source's `last_seen` are admitted, or (2) an owner-approved bounded lookback for first-seen sources (not implemented; it changes what a first run publishes, so it is the owner's decision).

**Where the seed comes from (found on the host, 2026-12-08): R2, not git.** The state files stopped being committed to `main` on 2026-08-26 (the branch ruleset rejects direct pushes; `scripts/r2_state_sync.py` documents the migration, and the last tracked versions in git are that frozen date). The authoritative cross-run state is in the R2 bucket `sentinel-apex-data`; download these four objects, read-only, into a new folder laid out as the pipeline expects, and pass that folder to `--seed-from`: `data/cache/feed_state.json` -> `data/cache/feed_state.json`; `data/processed_intel.json` -> `data/processed_intel.json`; `intel/feed_manifest.json` -> `data/stix/feed_manifest.json`; `data/feed_manifest.json` -> `data/feed_manifest.json`. Do not seed from the August git copies (they would reopen about three months of source history), from a dry-run workspace (it holds the replayed KEV catalogue), or from the tiny `feed_manifest.json` stubs in QA folders. With a seeded `data/stix/feed_manifest.json` the run is not cold, so **omit `--allow-cold-start`**: if the seed is missing the run then stops with `COLD_STATE` instead of silently doing an unseeded first run. The seeded `feed_state.json` also supplies the NVD start (`nvd_cve.last_seen`), so `--adopt-since` is only needed to override it.

**Diversity is a ratchet at ingest and a hard gate at the candidate.** The enforcer's thresholds (max 50 % from one source, entropy >= 2.0 bits, >= 10 sources) govern the published surface, `data/feed_manifest.json`; the raw ingestion list (`data/stix/feed_manifest.json`) is a 5000-item working buffer that legitimately starts out NVD-heavy. The seeded host dry-run showed the failure mode of judging the buffer absolutely: it was 89.9 % `nvd_cve` before the run, the run lowered it to 78.68 %, the gate blocked, a blocked run commits nothing, so it could never recover. `ingest` therefore compares the run with the state it inherited (`diversity.assess`): a violation that is new, or that the run made worse, still blocks (`diversity_gate: BLOCK`); a violation that was inherited and not worsened proceeds with a `HEALING` warning that names it; an empty or cold prior state always blocks. Separately, `candidate.build` evaluates `data/feed_manifest.json` against the enforcer's own thresholds and, with `candidate.require_diversity: true` (the shipped config), refuses to mark the candidate publishable on `DIVERSITY_FAIL` or `DIVERSITY_NOT_EVALUATED`, so nothing non-diverse reaches the publication authority. The dry-run result JSON now carries `diversity_gate`; read it with `collection`, `reasons` and `warnings`.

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

`python3 -m pytest tests/test_portable_*.py` → **255 passed** in the cloud container (Python 3.13; this includes stages 9–12, state store, registry, FinOps, stages 5–8 and the adapter contract tests): NVD recovery (26 h convergence, window halving, budgets, rate-limit/`Retry-After`, integrity rejection, crash-resume, corrupt segment, deep-backlog override, stuck evidence, parity with production `ingest_nvd_cves`), collection (source failure, hung source, zero output, no-new-intelligence, concentration, NVD shaping/drain without replay, two workspaces per process), slots/freshness arithmetic, ingest (cold state, duplicate slot, lock contention, bounded retries, interrupted attempt, dry-run purity, shrink guard, secret hygiene, admitted-ledger atomicity), workspace sealing/hostile archives, CLI contract, example factory jobs.

**Not tested here and required on the Windows host / live:** parsing and execution of `Invoke-CdbPipeline.ps1` under PowerShell 7, WSL2 hand-over of stages 5–8, execution of stages 5–8 over a real committed state generation, execution under PowerShell 7 and Task Scheduler, `msvcrt` lock branch, Job Object ceilings, real NVD/CISA/GitHub/abuse.ch/RSS collection (this cloud's egress proxy returns 403 for those hosts), seeding state from R2, publication, customer fetch-back.

## 9. Stages 9–12: candidate, admission, fetch-back (read side only; nothing publishes)

All commands print one JSON document on stdout (`cdb_cli_result/1`) with `"published": false`, and use the exit codes in section 4.

| Stage | Command | Key arguments | Exit |
|---|---|---|---|
| 9 | `build-candidate` | `--workspace --state-dir --staging <public tree> --slot <id> --ingest-evidence <file> [--ingest-evidence-sha256 <hex>]` | `10` = prepared, **not published** (never a customer success); `5` = candidate not publishable (synthetic/unhealthy evidence); `4` = slot not committed / prerequisite missing; `6` = TLP/policy violation (HOLD); `7` = integrity failure (evidence hash, workspace seal or commit mismatch, unsafe artifact; HOLD); `3` = another process owns the state directory |
| 9 | `verify-candidate` | `--candidate <dir>` | `0` / `7` if any byte differs from the manifest |
| 10 | `admit` | `--candidate --state-dir [--workspace] [--expect-slot] [--reserve] [--node]` | `0` = default-deny checks passed **including the gateway Worker's own serving predicates (section 16.5)** (a reservation is recorded with `--reserve`); `11` = denied (HOLD) |
| 10 | `admission-confirm` | `--state-dir --reservation <id> --outcome PUBLISHED\|FAILED\|PARTIAL` | `12` on PARTIAL (HOLD: blocks the slot until `admission-resolve`) |
| 10 | `admission-resolve` | `--state-dir --slot --action unblock\|release` | operator action |
| 11 | `verify-published` | `--candidate [--base-url https://intel.cyberdudebivash.com] [--attempts 6] [--wait-s 60]` | `0` verified by hash, `12` partial, `13` failed; **needs network, so it only runs on the host** |

Rules the code enforces: the candidate carries payload + manifest + manifest hash and an expiry (`slots.candidate_max_age_minutes`); an unconfirmed reservation blocks its slot; the freshness limit comes from `config/public_freshness_contract.json`, not an environment override; TLP boundary sanitising reuses `scripts/tlp_public_boundary.py`. The protected publication authority (Codex) performs the actual publication between `admit` and `verify-published`, then reports with `admission-confirm`. **Recovery is not complete until an independently generated publication passes your authorised production execution and `verify-published` returns 0.**

## 10. Registry and Cloudflare FinOps evidence (offline)

* `python3 ops/portable_pipeline/launch.py registry [--out f.json] [--matrix-out docs/ops/WORKFLOW_COVERAGE_MATRIX.md] [--check-matrix <file>]` builds `config/workflow_execution_registry.json` (curated judgement) merged with facts derived from every workflow file, and exits 4 on any gap (unclassified workflow, unknown vocabulary, a claimed replacement whose files or enabled factory job do not exist, a blocked entry that does not say what blocks it). The matrix file `docs/ops/WORKFLOW_COVERAGE_MATRIX.md` is generated, not hand-written (`registry --matrix-out`; a test fails if it is stale).
* `finops-request` / `finops-evaluate` implement the offline half of the bounded read-only Cloudflare admission; see `docs/ops/CLOUDFLARE_READ_FINOPS_EVIDENCE_REQUEST.md`. **No live Cloudflare evidence exists yet, no reviewer receipt has been issued, and the `CURRENT_GENERATION_READ_FINOPS` contract text is not in this repository.**

## 11. Stages 5–8: artifact generation, reports/feeds, policy, integrity (`stages-plan`, `stages-run`)

**Design.** The publisher job (`.github/workflows/sentinel-apex.yml`, job `generate-and-sync`, 195 steps) stays the single source of truth for WHAT
runs. Nothing is re-implemented. `config/portable_pipeline_stages.json` classifies every step by name (first rule wins; a step no rule covers makes the plan
fail closed, `UNCLASSIFIED_STEP`). A step is **automatically demoted** to `PROTECTED_HANDOFF` when it references a non-optional secret or matches an external-write
pattern (R2/KV/git/Pages/webhooks), whatever its rule says — the invariant is asserted over all real steps by a test.

| Disposition | Meaning | Steps at the reviewed workflow blob |
|---|---|---|
| `RUN` | executed VERBATIM (bash) by `ops/independent_ci` inside a sealed COPY of the workspace re-seeded from the committed state generation; scrubbed env, no secrets, process-group timeouts, log caps | 146 (stage 5: 34, 6: 22, 7: 43, 8: 47) |
| `PROTECTED_HANDOFF` | needs credentials or writes to a customer-visible system: listed in the evidence, **never executed here** | 26 (table below) |
| `HOST_REPLACED` | GitHub-runner specifics (disk, checkout, lock, secret validation…): replaced by the sealed workspace, fence, host toolchain | 12 |
| `PORTED` | stages 1–4: `ingest` | 4 |
| `POST_PUBLICATION` | only meaningful against the deployed origin: `verify-published` (stage 11) and your post-publication customer verification | 7 |

`python3 ops/portable_pipeline/launch.py stages-plan [--steps] [--out plan.json]` is offline (exit `0` plan OK, `4` plan blocked). `review_current` is `false` whenever the
workflow differs from the blob the rules were reviewed against (`reviewed_workflow_blob_sha256`): re-read the diff and update the rules and the blob together.

```bash
python3 ops/portable_pipeline/launch.py stages-run --workspace <sealed ws> --state-dir <state> --slot 20261207T1200IST --repo <repo> \
    [--out <run dir>] [--mode fresh_baseline|stale_baseline_observation] [--authorization-ref <text>] [--authorization-file <f>] [--timeout-scale 1.0-3.0] [--budget-minutes N]
```

* Requires: POSIX bash (Linux/WSL2), Python 3.11+, Node 22 and the repository's dependencies installed (workflow step 3: `requirements.txt` plus PyYAML/requests/feedparser), git ≥ 2.30. The state directory must hold a committed generation for the slot (fresh mode); the single-writer fence is held for the run (`3` = LOCKED).
* Output: `<out>/stage-evidence.json` (`cdb_stage_evidence/1`: workspace commit/tree/listing, state generation + file hashes, plan/rules/workflow hashes, per-step status with log SHA-256, `job_env_withheld` (names only), `secrets_granted_by_name`, `protected_handoff[]`, `post_publication[]`, `staging.listing_sha256`) and `<out>/staging/` (the `dist/` tree). `published` and `evidence_is_publication_authorization` are always `false`.
* `COMPLETE` requires: no failed step, no unsupported/timeout/error step, at least one passing step in EACH of stages 5, 6, 7, 8, and a non-empty `dist/`. Anything else is `FAILED` or `NOT_VERIFIED`; nothing is staged.
* `build-candidate --stage-evidence <file> [--stage-evidence-sha256 <hex>]` binds the candidate to the evidence: slot, workspace commit, status `COMPLETE`, the **state generation the ingest committed**, and the staging tree hash must all match (`7` `STAGE_EVIDENCE_REJECTED` otherwise). The manifest gains `mode`, `observation_authorization`, `stages{evidence_sha256, plan_sha256, state_generation, staging_listing_sha256}`. `candidate.require_stage_evidence` (default `false` = pre-stages contract) makes a candidate without stage evidence unpublishable (`NO_STAGE_EVIDENCE`); turn it on once stages 5–8 are qualified on your host.
* **Stale-baseline observation** (`--mode stale_baseline_observation`, separately authorized by the owner, `--authorization-ref` mandatory, exit `6` without it): runs over whatever baseline exists, labels every artifact, exits `10`, and any candidate built from it carries `STALE_BASELINE_OBSERVATION` and **can never be publishable**. Use it only to observe what the generation chain produces from an old baseline; never to publish. A fresh run still needs the ingest-committed generation: the pipeline never relabels stale intelligence as fresh.

### Protected-handoff steps (the publication authority performs or replaces these; ordering is the workflow's)

| # | Step | Why not executed here |
|---|---|---|
| 5 | Download Intel State from R2 | R2 state transfer (replaced by StateStore generations; see gap G2 for the premium baseline) |
| 31 | STAGE 3.1.1 - v149 P4: SIEM + Enterprise webhook delivery | writes to R2 / KV / git / Pages / webhooks, or needs their credentials |
| 41 | STAGE 3.1.9 - Real OSINT IOC Enrichment (real_osint_ioc_enricher v184.0) | needs OTX_API_KEY, THREATFOX_API_KEY (optional enrichment source; see gap G3) |
| 46 | STAGE 3.1.13 - Multi-Source Intelligence Collector (v184.0 -- source diversity) | needs GH_TOKEN, OTX_API_KEY (optional enrichment source; see gap G3) |
| 47 | STAGE 3.1.14 - OSV.dev CVSS Fallback Enricher (v184.0 -- GAP-003) | needs GH_TOKEN (optional enrichment source; see gap G3) |
| 48 | STAGE 3.1.15 - Exploit Maturity Enricher (v184.0 -- GAP-010) | needs GH_TOKEN (optional enrichment source; see gap G3) |
| 53 | STAGE 3.1.18d - Premium baseline state from R2 (F26) | R2 state transfer (replaced by StateStore generations; see gap G2 for the premium baseline) |
| 55 | STAGE 3.1.19b - Premium baseline state to R2 (F26) | R2 state transfer (replaced by StateStore generations; see gap G2 for the premium baseline) |
| 74 | STAGE 3.4.10b - Commercial Source Exposure Enrichment (v1.0.0) | writes to R2 / KV / git / Pages / webhooks, or needs their credentials |
| 77 | STAGE 3.5 - Upload Intel to Cloudflare R2 (MANDATORY) | writes to R2 / KV / git / Pages / webhooks, or needs their credentials |
| 78 | STAGE 3.6 - R2 Upload Integrity Verifier (HARD FAIL) | writes to R2 / KV / git / Pages / webhooks, or needs their credentials |
| 79 | STAGE 3.5a - Bounded 24h Report Publisher (P0 R2 Cost Fix) | writes to R2 / KV / git / Pages / webhooks, or needs their credentials |
| 81 | STAGE 3.5.1 - R2 Reports Index Integrity Gate (v1.0 P0 Permanent Fix) | writes to R2 / KV / git / Pages / webhooks, or needs their credentials |
| 82 | STAGE 3.6a - RX-PUB-A0 Reports Artifact Identity Verifier (observability bake-in) | writes to R2 / KV / git / Pages / webhooks, or needs their credentials |
| 84 | STAGE 3.7 - Bust Worker KV Cache | writes to R2 / KV / git / Pages / webhooks, or needs their credentials |
| 120 | STAGE 3.93.6 - R2 Re-sync Final API Manifests (v184.0 CRITICAL FIX) | writes to R2 / KV / git / Pages / webhooks, or needs their credentials |
| 137 | STAGE 4 - Git Sync (persist metadata review PR) | writes to R2 / KV / git / Pages / webhooks, or needs their credentials |
| 138 | STAGE 4.1 - Final R2 Full Sync (v184.0 -- post-git-push complete feed) | writes to R2 / KV / git / Pages / webhooks, or needs their credentials |
| 139 | Upload Intel State to R2 (final, post-enrichment) | R2 state transfer (replaced by StateStore generations; see gap G2 for the premium baseline) |
| 143 | STAGE 5.4.0c - Post-Barrier Report Publish | writes to R2 / KV / git / Pages / webhooks, or needs their credentials |
| 144 | STAGE 5.4.0d - Refresh Customer Reports Catalog | writes to R2 / KV / git / Pages / webhooks, or needs their credentials |
| 155 | P0 - Report Publishing Release Verdict | writes to R2 / KV / git / Pages / webhooks, or needs their credentials |
| 161 | STAGE 5 - Deploy to GitHub Pages | writes to R2 / KV / git / Pages / webhooks, or needs their credentials |
| 182 | STAGE 5.8.4b - Governance Telemetry Persistence (v184.0) | matched an external-write pattern (r2); demoted conservatively, review |
| 185 | Upload Intel State to R2 (post-manifest-repair, final) | R2 state transfer (replaced by StateStore generations; see gap G2 for the premium baseline) |
| 190 | STAGE 5.9.6 - P40.0 Late R2 Sync | writes to R2 / KV / git / Pages / webhooks, or needs their credentials |

### Gaps that block calling stages 5–8 "complete" (none is hidden by a green test)

* **G1 — never run over real committed state.** The classification is verified against the real workflow; execution is verified over a synthetic publisher. Run `stages-run` on the Windows host (WSL2) in observation mode first and record duration against `budget_minutes` (60) and the slot build deadline (`slots.build_deadline_minutes` = 40): **the real runtime is unmeasured and may require re-deriving the cadence.**
* **G2 — premium baseline state.** `api/feed.baseline.json` is R2-authoritative (steps 53/55) and is **not** in `StateStore.TRACKED`; the host must seed it into the workspace before `stages-run` or the premium baseline engine (step 54, RUN) starts cold. Adding it to the state store is a state-schema change and was not made unilaterally.
* **G3 — optional enrichment sources.** Steps 41, 46, 47, 48 (and 74, 31) need per-source keys (OTX, ThreatFox, GH token, Shodan…). They are handoff, so enrichment from those sources is **absent** unless the protected runtime runs them or the owner decides to grant specific keys by name (`optional_secrets` in the rules file; `NVD_API_KEY` is the only one granted today). The original steps are best-effort, but customer-visible enrichment depth differs: the owner should confirm that is acceptable.
* **G4 — catalog and post-publication dependencies.** Step 144 (reports catalog refresh) and the R2 report publishers (79, 143) are handoff; the dist built by step 152 reflects the catalog as it exists in the workspace. Stage 11 (`verify-published`) is the only check that the deployed origin matches the candidate.
* **G5 — `run_pipeline.py`** (step 22) is marked PORTED to stages 1–4 only for what `ingest` covers; its other responsibilities are not claimed.
* **G6 — step 182** was demoted by the external-write pattern (`r2`); review whether it is actually local telemetry.

## 12. PowerShell 7 adapter and Windows verification

`ops/portable_pipeline/windows/Invoke-CdbPipeline.ps1` runs `slot → stages-plan → prepare-workspace → ingest → stages-run → build-candidate → verify-candidate → admit --reserve` and
stops at exit `10` (prepared, **not published**). It adds no pipeline logic, handles no credential (NVD_API_KEY is inherited by name), parks HOLD codes in `<StateDir>\HOLD.json`
(a later run refuses to start until an operator removes it), and never calls `admission-confirm`, `verify-published` or any publication step. Stages 5–8 run through
`wsl.exe` (`-StagesHost Wsl`, default) because the steps are bash; the Python step engine returns `UNSUPPORTED_HOST` on native Windows.
Optional `-StageRoot <absolute WSL path>` (off by default) runs the publisher workspace and the stage run on the WSL ext4 filesystem; the state directory and every step the protected authority consumes (`build-candidate`, `verify-candidate`, `admit`) stay on Windows Python unchanged. See `docs/ops/PORTABLE_PIPELINE_WSL_EXT4_STAGE.md`.
**Not parsed or executed by PowerShell here.** The step-by-step Windows procedure and the evidence to send back is `docs/ops/PORTABLE_PIPELINE_WINDOWS_VERIFICATION.md`.

## 13. Independent CI certification

`docs/ops/INDEPENDENT_CI_CERTIFICATION.md` (commands, schemas, exit codes, key custody, fail-closed rules) and `docs/ops/INDEPENDENT_CI_PR1161_RECORD.md` (the real exact-commit run).
It uses no GitHub service, creates no status check, and ships with an EMPTY trust store: no attestation is binding until the owner adds a key.

## 14. Archive reconciliation and post-publication serving verification (`reconcile-archive`, `verify-serving`)

Both commands are offline, read-only, credential-free and never publish (`"published": false`). They read local files the protected runtime hands over and write nothing
unless `--out` is given. No record content is printed; reports carry ids, counts, reason codes and SHA-256 values only.

### 14.1 Diagnosis (source-supported)

* The repository contains **no** validator that requires an enriched canonical id to be a direct member of the raw ingestion manifest. The check you ran is the protected
  Windows diagnostic; this section explains why that requirement is not the repository's contract and replaces it with one that is.
* Two manifests exist by design: the **raw accumulated ingestion manifest** (`data/stix/feed_manifest.json` locally, R2 `intel/feed_manifest.json`; a flat list written by
  `run_pipeline`/`multi_source_collector`) and the **EII-enriched legacy manifest** (`data/feed_manifest.json`, a dict envelope). The **canonical feed** `api/feed.json` is the
  enriched, quality-filtered view that the four served surfaces (`latest`, `latest_pro`, `apex`, `top10`) are cut from. The raw manifest is a full-history superset, the feed a
  filtered projection, so "canonical id absent from the raw manifest" is documented drift (id-scheme differences between generators, bulletins that never enter the manifest,
  pending manifest sync - see `scripts/api_dashboard_contract_validator.py`), not by itself proof of a defect.
* The authority that an advisory was ingested and is still retained is the persistence registry (`scripts/intel_persistence_engine.py`): `intel_id = stix_id or id`, registry keyed by
  `_dedupe_hash` (stix_id/id, title[:200], source_url/link, sorted cves[:5]), `_content_hash` (stix_id/id, title[:200], source_url/link, timestamp[:10]), retention days from
  severity or permanent by keyword. **It is metadata. It never proves the archived payload bytes.**

### 14.2 The contract implemented (`ops/portable_pipeline/reconcile.py`)

Every canonical record must reach exactly one provenance, strongest first, or be rejected:

| Provenance | Evidence | Payload integrity |
|---|---|---|
| `RAW_BOUND` / `ARCHIVE_BOUND` | the same advisory key in the raw manifest or a supplied archive file; complete identity (id, title, source reference, date, CVE set) unchanged; every other difference is an enrichment category or an operator-allowed field | proven |
| `RETENTION_BOUND` | no payload anywhere, but a registry entry for the **same entry**: the intel_id AND the dedupe fingerprint (recomputed with the engine's own function from the record, never trusted from the record) AND the content fingerprint agree, and the entry passes the engine's retention policy (days match severity, permanence not downgraded, not expired) | **UNPROVEN - never certifies** |
| rejected | `MISSING`, `AMBIGUOUS_*`, `IDENTITY_*`, `CVE_IDENTITY_CHANGED`, `MISSING_SOURCE_IDENTITY`, `UPSTREAM_MISSING_SOURCE_IDENTITY`, TLP codes, retention codes, `DUPLICATE_CANONICAL_ID` | - |

Effective TLP is the platform's own `scripts/tlp_policy.py` (primary label, secondary `tlp_label`, evidence/merge component labels, free-text classification, the operator's
legacy-WHITE migration switch, approved first-party collectors). An upstream with a missing/invalid label, conflicting duplicate upstream labels, or a canonical label weaker than
its upstream is rejected. Unmigrated legacy `TLP:WHITE` is treated as unverifiable exactly as the publisher treats it.

Verdicts (never conflated): `CERTIFIED` (only when evidence is complete: all inputs hash-bound with valid 64-hex digests, every record payload-bound, no unclassified content
modification) · `DIAGNOSTIC_NOT_CERTIFIED` (valid but incomplete; `certification_blockers` names why: `PAYLOAD_UNPROVEN`, `UNCLASSIFIED_CONTENT_MODIFICATION`, `INPUT_HASHES_UNBOUND`)
· `REJECTED`. Exit codes: `0` certified, `10` diagnostic (or `7` with `--require-certification`), `6` policy violation (TLP/retention), `7` integrity failure, `2` usage or malformed digest.

### 14.3 Serving verification (`ops/portable_pipeline/serving.py`)

Certification requires all four surfaces supplied and non-empty, every served object bound to a valid SHA-256 (use `--candidate`: all expected hashes come from ONE verified candidate
manifest), a strict ISO `generated_at` on every surface within `--max-skew-s` (default 900 s), `latest`/`pro`/`apex` equal to the canonical feed's advisories, `top10` a non-empty
subset of at most `--top-n`, complete advisory identity including the CVE set, and effective TLP never weaker than the canonical row. Entitlement shaping (FREE cap, field stripping)
remains the Worker's authority and is not evaluated or relaxed.

### 14.4 What was and was not established

* IMPLEMENTED and TESTED offline (`tests/test_portable_reconcile.py`, `tests/test_portable_serving.py`, `tests/test_portable_package_tracked.py`): synthetic fixtures only, built with the engine's own fingerprint functions.
* **Nothing was run against production data.** The outcome for the 14 canonical ids absent from the raw manifest is unknown until the command is run on the Windows host with the real inputs (`docs/ops/PORTABLE_PIPELINE_WINDOWS_VERIFICATION.md` section 7). The expected shape if every one of them is retained is `DIAGNOSTIC_NOT_CERTIFIED` with `retention_bound_only.count = 14` and blocker `PAYLOAD_UNPROVEN`: retention metadata is accepted as same-entry evidence that the advisory was ingested and retained, but the archived bytes remain unproven until an archive file containing them is supplied (`--archive`).
* DEPLOYED: no. PRODUCTION VERIFIED: no.
* Open decision for the owner: the CVE set is treated as part of identity (the persistence fingerprint includes it), so an enrichment step that legitimately adds CVEs would be rejected as `CVE_IDENTITY_CHANGED` rather than silently accepted. If production enrichment does that, the answer is an explicit, recorded `--allow-field` decision, not a relaxed default.

## 15. R10 commercial baseline (protected) and the HTTP 503 recovery boundary

**Owner directive (8 Dec 2026): the R10 commercial release is a protected, known-good production baseline and the official homepage permanently serves the commercial dashboard.** The
recovery work must not revert it, replace the eight approved assets, touch the `cdb-apex-public-showcase` Worker, its eight path routes or the `CDB-APEX-PUBLIC-HOMEPAGE` rewrite, or treat a
200 on the homepage as backend health. Nothing in this repository was changed to do any of that.

### 15.1 Baseline verified against the repository

The fetched merged commit `91d4c53bc5fe53196277e133c18d8be02a8c0867` has tree `cd91919e4ef68c2e70fee6d839216d19a411f373` (as stated) and **all eight approved blob SHAs match it exactly**
(`public.html`, `pricing.html`, `get-api-key.html`, `contact-enterprise.html`, `upgrade.html`, `login.html`, `api-key-manager.html`, `api-docs.html`). The table is pinned in
`ops/portable_pipeline/commercial_baseline.py` and in `tests/test_portable_commercial_baseline.py`.

### 15.2 What could have regressed it (audit result) and what now prevents it

| Finding | Evidence | Action |
|---|---|---|
| This branch is based on pre-R10 `ff4eeb0ce`: **7 of 8 assets differ from the approved blobs and `public.html` is absent** | `commercial-baseline --commit HEAD` -> exit 6, regressed = 7 files, absent = `public.html` | The branch changes none of the eight (diff vs its base is empty), and the R10 delta applies to it with **0 conflicts**, after which all eight hashes equal the approved ones. **Do not deploy the showcase Worker or an asset directory cut from this branch; merge/rebase R10 main first** and run the guard on the resulting commit. |
| `scripts/build_dist_artifact.py` copies every root `*.html` into `dist`, the stage plan copies `dist` into the candidate staging tree | `build_dist_artifact.py` header + `stages.py` staging copy | A candidate payload carrying a protected asset that differs from the approved blob is now **not publishable** (`COMMERCIAL_BASELINE_REGRESSION`); the existing admission default-deny refuses it. Absent assets are allowed (the intelligence publisher does not own those pages). |
| Anything that edits the Worker, its routes or the rewrite rule | grep of workflows/scripts/ops/workers for the Worker name, the rule name, Cloudflare rulesets and routes | None found on this branch. `scripts/apply_security_headers_rule.py` writes only the `http_response_headers_transform` phase. The Worker is deployed from the owner's Windows host, outside the repository, so the repository can only make a regression detectable before deployment (below). |

New read-only command, exit `0` intact / `6` regression or missing asset / `2` usage:
`launch.py commercial-baseline --commit <sha>` (all eight required) or `--tree <dir> [--require-all]`. It never deploys, publishes or writes.

### 15.3 Source-supported contract of the HTTP 503 (what recovery must produce)

`workers/intel-gateway/src/index.js` fails closed. `/api/health` is HTTP 200 only when the R2 object `LATEST_JSON_KEY` exists, is structurally valid, is inside the one canonical freshness
window (`freshness-contract.js`) **and** passes the public TLP verification (`publicTlpJsonVerified`); otherwise 503 with a machine-readable `reason` (including
`public_classification_unverified`). `/api/v1/intel/latest.json`, `/api/feed.json`, the premium manifests and the report index return 503 (`verified_intelligence_unavailable`, "Feed not
available", `feed_unavailable`) under the same conditions. So the 503 is the Worker correctly refusing to serve a missing, stale or classification-unverified generation. The recovery target is a
**fresh, TLP-verified, certified generation published by the protected publication authority** (this repository's offline side: ingest -> stages 5-8 -> sealed candidate -> admission ->
`verify-published` -> `reconcile-archive` -> `verify-serving`), not a Worker change, not a homepage change and not a fabricated 200.

### 15.4 Integration finding fixed

Run together, the whole `tests/test_portable_*` family followed by R10's `tests/test_customer_ready_latest.py` failed 4 tests that pass alone and on a pure R10 checkout: the portable loader evicts
cross-checkout helper modules from `sys.modules` (correct inside its dedicated process), which in a shared pytest session left R10's tests with a second copy of a helper. `tests/conftest.py` now restores
the module table after each `test_portable_*` module (scoped by file name). On the R10-integrated tree the combined run is 438 passed.

### 15.5 Not verified here (kept separate)

* **Live production state**: the cloud sandbox's network policy refuses `intel.cyberdudebivash.com`, so the live homepage, the 15/15 route parity, `/api/health` and the feed endpoints were **not** observed by this work.
* **Not established by any offline work**: real customer login/session lifecycle, subscription-based authorization of every premium resource, tenant isolation, expiry/revocation, payment-to-entitlement fulfilment, enterprise-enquiry mail delivery, direct legacy-endpoint confidentiality, multi-region browser acceptance, Community keyless-contract preservation. These stay owner/Codex acceptance gates on the Windows host with real credentials; the commercial deployment evidence under `C:\Users\Administrator\AppData\Local\CDB-APEX-COMMERCIAL-R10-b53c695df6d940c08ff134a5f4fbacb9\` was neither read nor touched.

## 16. Gateway serving gate: certify only what the Worker will actually serve (P0 HTTP 503 outage)

### 16.1 The gap this closes

`verify-serving` (section 14) proved the four served surfaces describe the same advisories of one generation. It did **not** ask the question that decides the outage: *would the gateway
Worker serve these bytes?* The Worker fails closed on predicates stricter than the pipeline's TLP rule ("never weaker than the canonical row"): every node of the document must be exactly
`TLP:CLEAR`, an advisory-like node without an explicit label fails the whole document, the document must be inside the 100,000-node / 40-level budget, `generated_at` must be strict ISO and
inside the 6 h window (3 h future skew), `count` must equal `items.length` and ids must be unique non-empty strings. A consistent, certified release of `TLP:GREEN` rows - or of a generation
that has aged past 6 h by the time it is published - would therefore have received `CERTIFIED` and still produced HTTP 503. That is a green certificate over an outage, so it is closed here.

### 16.2 What was built (additive; nothing in the Worker or the existing diagnostic was modified)

| Piece | Role |
|---|---|
| `scripts/p0_r2_public_feed_diagnostic.mjs` (existing, unchanged) | The repository's SSOT for the Worker read boundary; already run by `r2_upload.py`/`r2_resync_manifests.py` before any R2 PUT. **Reused, not duplicated.** |
| `ops/portable_pipeline/gateway_gate.mjs` (new, ~130 lines) | Delegating adapter. Imports the real `publicTlpJsonVerified`, `evaluatePublicIntelligence`, `denyNonFreshLiveFeed`, `denyNonFreshPremiumManifest` and the existing diagnostic's `auditPublicFeedDocument`, and calls them **in the route handlers' order** (latest/pro: TLP then freshness; top10: canonical freshness, TLP, own freshness; apex: TLP then canonical+premium freshness; health: evaluation AND TLP). Fixed clock (`--now-ms`), local files only, sanitised output (reason codes, statuses, counts, ages - never ids, titles, URLs, paths or parser text). No constant is mirrored: limits are imported from the Worker. |
| `ops/portable_pipeline/gateway_gate.py` (new) | Runs the adapter (args list, no shell, scrubbed environment with no credential, 90 s bound), reduces its output to certification inputs, and records the SHA-256 of every Worker module, the route handlers (`index.js`) and the diagnostic script that defined the verdict (and of the adapter itself). |
| `serving.verify_serving(..., gateway=None)` / `verify-serving` | New optional evidence. Absent, unavailable, wrong-schema or partial evidence is the blocker `GATEWAY_PREDICATE_UNEVALUATED` (never a pass). A refused surface is a rejection: `GATEWAY_TLP_UNVERIFIED` (policy violation, exit 6), `GATEWAY_NOT_SERVABLE` (stale / future / missing or invalid `generated_at` / count mismatch / duplicate or missing ids / empty / unreadable; integrity failure, exit 7), `GATEWAY_PUBLICATION_STANDARD_FAILED` (canonical/latest only: the same bar `r2_upload.py` enforces before any PUT - <= 1 MiB, no unlabeled or non-CLEAR top-level record). New flags: `--node`, `--no-gateway-check` (explicit opt-out; the verdict then cannot be `CERTIFIED`). |

Behaviour change to know about (Level 1 correctness over Level 3 compatibility, disclosed): a `verify-serving` run that used to be `CERTIFIED` on `TLP:GREEN`/stale/unlabeled bytes is now
`REJECTED`, and a run without Node or without `--repo` Worker sources is `DIAGNOSTIC_NOT_CERTIFIED`. The report schema is unchanged and only gains keys (`gateway`, per-surface `gateway`).

### 16.3 What it does and does not establish

* **IMPLEMENTED and TESTED offline** (`tests/test_portable_gateway_gate.py`, 48 tests that execute the real Worker modules under Node, plus the updated `tests/test_portable_serving.py`):
  inclusive 6 h boundary and 3 h skew, strict ISO, calendar roll-over, string `count`, duplicate/missing ids, every non-CLEAR shape (including nested unlabeled advisories and `classification`),
  the 2026-10-14 node-budget incident shape, the body budget, top10/apex dependence on the canonical feed, unreadable inputs without leaking content, scrubbed environment, and agreement with the
  existing publisher preflight on `latest.json`. The real sealed-candidate test certifies a pipeline-built payload through the real Worker predicates.
* **It proves the Worker's predicates, at a given instant, over bytes you supply.** It does not read R2, call the Worker, check authentication/entitlement shaping or tenant isolation, or prove
  a paid-customer flow. `/api/feed.json`, the report index and `last-verified` are not yet modelled (their handlers were not part of this change).
* **Repository-tracked snapshots are not a recovery source.** Run offline over the checked-in `api/v1/intel/{latest,apex,top10}.json` (generation `2026-08-26T09:55:27Z`, 109 records): at the
  generation's own time every route is `503 public_classification_unverified` (the tracked copies still carry non-CLEAR labels - the public boundary is applied when a *publication* is built, not in
  the working feed), and at the current time they are additionally `intelligence_stale`. Re-uploading them would be refused by the Worker and would also be historical replay, which is prohibited.
  This says nothing about what production R2 currently holds.
* **DEPLOYED: no. PRODUCTION VERIFIED: no.** Whether production's current R2 object fails on the node budget, TLP, freshness or something else is **unknown until the operator runs the diagnostic
  below on a protected snapshot**; this sandbox cannot reach the production origin (CONNECT 403) and no credential was used.

### 16.4 Reading the production 503 with one local command (operator, protected context)

Download the single R2 object `api/v1/intel/latest.json` to a protected temp file with an already-authorised credential **outside** this process, then:

```powershell
node $Repo\ops\portable_pipeline\gateway_gate.mjs --now-ms ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) --surface latest=<temp>\latest.json
```

`surfaces.latest.reason` is the Worker's own reason code (`intelligence_stale`, `public_classification_unverified`, `publication_count_mismatch`, ...); `repo_publication_budget` names the root-cause
family and whether the node/body budget is exceeded; `health` is what `/api/health` would say. Decision matrix (do not weaken any validator):

| `latest.reason` | Meaning | Recovery (protected authority) |
|---|---|---|
| `intelligence_stale` / `generated_at_*` | the stored generation is old/invalid | publish a fresh certified generation; the freshness window is not negotiable |
| `public_classification_unverified` | a non-CLEAR or unlabeled node, or the node budget | regenerate through the TLP public boundary; `publication_standard.node_budget_exceeded` distinguishes the 2026-10-14 shape |
| `publication_count_mismatch`, `invalid_intelligence_items`, `no_intelligence_items`, `invalid_feed_structure` | structurally invalid publication | regenerate; fix the producer, not the Worker |
| status 200 for `latest` but the live endpoint still 503 | the Worker is reading a different object/key, or auth/R2 binding failed | `/api/health` `checks` as an authenticated operator; not a content problem |

### 16.5 Admission now requires the gate (owner-approved change to stage 10)

**Why.** A candidate is sealed `publishable` by checks that never ask the Worker anything: its freshness stamp is read from `api/feed_manifest.json`, the TLP boundary is applied per record, and
nothing measures the node budget or the count/id integrity of the objects the Worker will actually read. Probed offline with the real boundary and the real Worker modules: a candidate whose
`feed_manifest.json` was fresh but whose `latest.json` was 7 h old, one whose `latest.json` carried a wrong `count`, and one that was fresh, all `TLP:CLEAR` and over the node budget (the 2026-10-14
incident shape) were **all sealed publishable and would have been ALLOWED**, then answered with HTTP 503 in production. They are now denied before a reservation exists.

**Contract (new check `worker_serving_gate`, default deny).** After the candidate's integrity is verified, `admission._worker_gate` runs `gateway_gate` over the candidate's own payload at the admission
instant, read-only, offline, no credential:

| Rule | Result |
|---|---|
| `api/v1/intel/latest.json` not in the candidate (the Worker's one canonical object: health, `/api/feed.json`, top10 and apex all depend on it) | DENY `WORKER_GATE_NOT_IN_CANDIDATE:latest` (Node is not run) |
| `latest`, and `pro` (`latest_pro.json`), `apex`, `top10` when present, evaluated by the Worker's own predicates | any HTTP 503 verdict: DENY `WORKER_WOULD_REFUSE:<role>:<worker reason>` (e.g. `intelligence_stale`, `publication_count_mismatch`, `public_classification_unverified`, `premium_manifest_stale`) |
| `latest` fails the repository publication standard (the bar `r2_upload.py` applies before any PUT: <= 1 MiB, no unlabeled or non-CLEAR top-level record) | DENY `WORKER_GATE_PUBLICATION_STANDARD:<family>` |
| Node cannot run, Worker sources absent from the checkout, adapter output invalid, or an object could not be judged | DENY `WORKER_GATE_UNEVALUATED:<reason>` - **absence of evidence is never admission**; `checks.worker_serving_gate = NOT_VERIFIED` |
| synthetic candidate | already denied (`SYNTHETIC_CANDIDATE`); the Worker is not consulted |
| roles a candidate does not ship (`pro`/`apex`/`top10`) | not a denial; listed in `worker_gate.absent_roles` so the authority knows what was not evaluated (the Worker would keep serving whatever R2 already holds for them) |

A denied candidate is never reserved. The decision gains `worker_gate` (per-role HTTP status/gate/reason/records, absent roles, evaluation state and the SHA-256 of the four Worker/diagnostic sources that
defined the verdict) and carries reason codes only - no ids, titles, URLs or paths. New optional config key `admission.node_executable` (default `node`) and CLI flag `admit --node <path>`; there is **no
opt-out flag** and no parameter a production caller can use to substitute the verdict (the function is module-level only so tests can replace it).

**What changed besides admission (found while doing this; disclosed).** The previous section's `verify-serving` handed the repository's bare-list `api/feed.json` to the Worker gate as a "canonical"
object. The Worker's `/api/feed.json` route reads R2 `latest.json`, not that file, so a real release would have been refused for the list's *shape*. `verify-serving` no longer judges `--canonical` as a
live object (it still binds its hash and membership); `latest` is the Worker's canonical object and is required whenever any surface is evaluated; `top10`/`apex` verdicts without it are *not evaluated* (a
blocker), never a refusal and never a pass. `gateway_gate.evaluate(repo=...)` is deprecated and ignored: the Worker sources that define the verdict are those of the checkout that holds the package.

**Residual limits.** The gate proves the Worker's predicates over the candidate bytes at admission time; it does not prove R2 receives those bytes (`verify-published` does), that the paid tiers shape
entitlements correctly, or that the Worker deployed in production is the same source as this checkout (compare `worker_sources` digests with the deployed commit). The gate runs inside the admission
lock with a 90 s bound; a hung Node therefore delays other publishers' `ADMISSION_BUSY` retries for at most that long.

## 17. Admission evidence and the publication-time gate (`admit --evidence-out`, `verify-admission`)

### 17.1 What a gateway PASS is, and is not

A gateway PASS says: *at instant T the Worker's own predicates accepted these exact bytes.* It is **evidence**. It is not permission. Every artifact below carries `authorizes_publication: false`
and `publishes: false`; the protected publication authorization (owner approval, signing identity, release authority) stays mandatory and is neither read nor replaced by anything here.

### 17.2 The evidence record (`cdb_admission_evidence/1`, `ops/portable_pipeline/evidence.py`)

Issued only when admission is ALLOW. It is bound to: `candidate_id` and the SHA-256 of the sealed manifest; slot and fence token; the SHA-256 of each served object **as the Worker adapter parsed it**
(and it must equal the candidate's sealed hash, so the gate cannot have judged different bytes); the generation (payload stamp, the canonical object's own `generated_at`, and a deterministic
`generation.id`); the SHA-256 of every Worker source the verdict came from (modules, `index.js`, diagnostic script, adapter); the TLP coverage impact (`records_removed`, `files_withheld`,
`reduced_coverage` - recorded, never hidden); `evaluated_at` and `valid_until`. `valid_until` is the **earliest** of `evaluated_at + evidence_ttl_minutes` (default 15), the candidate's expiry, and the
instant the canonical object leaves the Worker's 6 h window. The record is self-hashed; the hash is stored in the ledger reservation under the admission lock, so an edited or invented record does not
match. No advisory ids, titles, URLs or paths appear in it.

### 17.3 `verify-admission` (the publication-time gate)

Run **immediately before the first customer-visible write**. It trusts nothing it is handed and re-does the work at that moment: reservation exists, is live, and anchors this evidence; evidence is intact,
not from the future and not expired; a full re-evaluation of the candidate runs the **real Worker predicates again at the current clock** (so a candidate that aged past 6 h while waiting is refused by
the Worker's own code); the fresh result must agree with the evidence on every identity field; the ledger clock must not be ahead of the host clock (beyond `clock_skew_seconds`, default 120);
and `--expect-worker-commit` must name the commit the **deployed** Worker was built from, with the gate's Worker sources byte-identical to that commit's (`--parity-repo` points at the clone that
holds it; a shallow clone that lacks the commit cannot establish parity and the result is INVALID). **No commit supplied means no VALID**: the pipeline cannot learn what is deployed on its own, so the production
authority must take the commit from its own deployment record (release receipt), never from this machine. Exit 0 = VALID, 11 = INVALID. There is no `--now`.

`admission-confirm --outcome PUBLISHED` after a customer-visible write that was **not** preceded by a successful `verify-admission` for that reservation is recorded exactly as it happened (hiding it would
invite a duplicate publication) **and** reported as `RECORDED_WITH_VIOLATION` with exit 11 (a HOLD), and persisted in the ledger as `unverified_publications`. That is detection, not prevention:
prevention is the authority calling the gate. `admission-resolve --action reset_clock_floor` is the recorded operator action for a ledger whose clock floor a wrong host clock ratcheted forward.

### 17.4 Exact integration for the protected publication authority (Codex)

```
admit --candidate C --state-dir S --workspace W --expect-slot SLOT --reserve --evidence-out E     # exit 0 or STOP (11)
  ... the authority's own approvals / signing / release authority (unchanged, mandatory) ...
verify-admission --candidate C --state-dir S --workspace W --evidence E --reservation R --expect-worker-commit <deployed commit from the release receipt> [--parity-repo P]   # exit 0 or STOP (11)
  ... FIRST customer-visible write happens only after this exit 0 and only if the authority's own authorization is still valid ...
admission-confirm --state-dir S --reservation R --outcome PUBLISHED|FAILED|PARTIAL
verify-published ...     # fetch-back, then verify-serving --candidate C --require-certification
```

`windows/Invoke-CdbPipeline.ps1` now performs the first line itself (`admit --reserve --evidence-out <WorkRoot>\admission\<slot>-<run id>\admission-evidence.json`, written outside the sealed candidate) and prints `admission.reservation`,
`admission.evidence_path`, `admission.evidence_sha256` and `admission.evidence_valid_until`; the authority starts at `verify-admission` and must NOT re-run `admit --reserve` for the same slot.

Do not wrap, cache or reorder: a stale `verify-admission` result is worth nothing. If the write phase is long, run `verify-admission --no-mark` again before each further batch that would change a customer-visible
object. Nothing in the active protected authority was modified; this is an integration the owner/Codex applies in their own change.

### 17.5 Secondary publication paths (honest enumeration; none is gated by this change)

`rg` over `scripts/` and `.github/workflows/` finds two writers of the R2 object `api/v1/intel/latest.json` that do not go through this package: `scripts/r2_upload.py` (own preflight: TLP label, 1 MiB, node
budget via the diagnostic) and `scripts/r2_resync_manifests.py`. They are referenced by `generate-and-sync.yml`, `sentinel-apex.yml`, `sovereign-platform.yml`, `automated-backup.yml`,
`weekly-threat-brief.yml`, `r2-finops-regression-gate.yml` and `p0-r2-stix-manifest-diagnostic.yml`. This repository cannot tell which of those workflows are enabled on GitHub. The control that keeps them from
bypassing the gate is the owner's Actions restriction: **do not re-enable any of them for production publication until the same `verify-admission` call precedes their write**. `scripts/public_feed_freshness_gate.py`
and `scripts/verify_customer_delivery.py` are post-publication checks, not gates.

### 17.6 Limits

The evidence anchor is the local ledger; someone who can write the state directory can forge a reservation, which is the same trust boundary as the ledger itself (state-dir access belongs to the protected
authority). There is no signing key here and none was created. Library callers may pass a `now` (a test seam); the CLI cannot, and the ledger clock floor catches a clock that regressed below earlier recorded
instants. Deployed parity covers the Worker **sources**; it does not cover Cloudflare bindings, secrets or runtime configuration, which only the deployment record and a live read-back can establish.

## 18. Multi-surface integrity before publication (`ops/portable_pipeline/surfaces.py`, `verify-surfaces`, part of `admit`)

The Worker judges one object at a time. Admission now also asks whether everything a candidate would put in front of customers describes **one consistent generation**:

| Check | Source of truth | Denial codes (reason counts only; never ids/titles/paths) |
|---|---|---|
| served surfaces carry the canonical feed's advisories, unchanged identity, TLP never weaker, one generation window (`surface_skew_seconds`, default 900) | **reuses** `serving.verify_serving` over the candidate's own payload (no re-implementation; the missing-inventory blockers of a *full release certification* are not applied) | `SURFACE_<serving code>` (e.g. `SURFACE_EXTRA_IN_SURFACE`, `SURFACE_MISSING_FROM_SURFACE`, `SURFACE_CROSS_GENERATION_SNAPSHOTS`, `SURFACE_COUNT_MISMATCH`, `SURFACE_MISSING_SOURCE_IDENTITY`), `SURFACE_CANONICAL_FEED_MISSING`, `SURFACE_CANONICAL_OBJECT_MISSING`, `SURFACE_UNEVALUATED` |
| report index `api/reports/index.json` (the Worker's catalog route trusts it and applies no freshness predicate) | structure/counts/ids/`path`/`url`/`year_month` consistency; stored-object classification walk by the **Worker's own** `publicTlpJsonVerified` (adapter role `reports`) | `REPORT_INDEX_STRUCTURE`, `_GENERATED_AT_INVALID`, `_GENERATED_AT_IN_FUTURE`, `_COUNT_MISMATCH`, `_TOTAL_INCONSISTENT`, `_DUPLICATE_ID`, `_ENTRY_ID_INVALID`, `_ENTRY_INCONSISTENT`, `_MISSING` (reports shipped, no index), `WORKER_WOULD_REFUSE:reports:*` |
| index-to-object consistency | for every month directory the candidate itself ships: each listed report exists with the recorded `file_size` | `REPORT_INDEX_MISSING_REFERENCED_REPORT`, `REPORT_INDEX_FILE_SIZE_MISMATCH` |
| generation pointers | sealed stamp vs canonical object (`surface_skew_seconds`); report index vs canonical object (`index_skew_seconds`, default 21600) | `GENERATION_POINTER_MISMATCH`, `GENERATION_POINTER_INDEX_MISMATCH`, `GENERATION_POINTER_UNBOUND` |
| historical replay | ledger `last_published_generation_at` (set only by `admission-confirm PUBLISHED`) | `GENERATION_REGRESSION` (older), `GENERATION_ALREADY_PUBLISHED` (equal) |

What it deliberately does **not** claim: entries for months the candidate does not ship refer to reports already in R2; they cannot be proven offline, so they are **counted** (`external_references`), never assumed good
and never dropped, and `would_be_withheld_by_worker` discloses how many index entries have no advisory in any served feed (the Worker's catalog withholds those). Raw/enriched manifests, archive records and the
retention registry are state, not candidate payload: they are verified by `reconcile-archive` (section 14) and appear in the fresh-generation runbook before the candidate is built. `last-verified` and
`/api/feed.json` are derived by the Worker from the canonical object and are covered by the per-route verdicts of the gate (`docs/ops/GATEWAY_SERVING_CONTRACT.md`).

Behaviour change (Level 1 correctness over Level 3, disclosed): candidates whose served rows lack source identity, whose sealed stamp is not the canonical object's generation, or that carry a report index inconsistent with
their own payload were admissible before and are denied now; existing admission fixtures were made realistic accordingly. Interrupted publication and retry are ledger properties covered by tests: an unconfirmed
reservation blocks its slot until an operator releases it (its evidence dies with it), `FAILED` frees the slot for an idempotent retry with fresh evidence, `PUBLISHED` can never repeat.


## 19. Live HTTP 503 diagnostic (read-only, authorized Windows host): `gateway-probe`, `gateway-fetch-object`, `gateway-diagnose`

**Status: IMPLEMENTED, TESTED OFFLINE. NOT EXECUTED against production** (the cloud sandbox cannot reach `intel.cyberdudebivash.com` and holds no R2 credential; PowerShell cannot be run in the cloud container). **The live root
cause of the outage is therefore UNCONFIRMED until this procedure has produced a receipt on the authorized host.** No document in this repository may be cited as confirming it.

What it does, and only this: observe what customers get on the five canonical-dependent routes, read the ONE R2 object the Worker reads, run the Worker's own predicates (through Node, `gateway_gate`) on that object at the
observation instant and at the receipt instant, and write one compact machine-readable receipt (`cdb_gateway_diagnostic_receipt/1`). It writes nothing remote, publishes nothing, deploys nothing, changes no Cloudflare
resource and no credential, and the receipt never authorizes anything.

### 19.1 Preconditions (all on the authorized host; nothing here is created by the procedure)

| Need | Detail |
|---|---|
| Bundle applied | the consolidated bundle (this section's commit) in a checkout `$Repo`; `git rev-parse HEAD` printed and compared with the handoff manifest |
| PowerShell 7.2+, Python 3.11+, Node 22 | `pwsh --version`; `py -3 --version`; `node --version` |
| AWS CLI v2 | the CLI the repository's own R2 helpers already use (`scripts/r2_reports_verifier.py`); used only for `head-object` and `get-object` |
| R2 read credential in the process environment | `CF_ACCOUNT_ID`, `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, supplied by the host's EXISTING credential injection (the same one the existing R2 verifiers run under). The script checks the NAMES only; values are never read into output, logs, argv or the receipt. No credential is created, rotated or stored by this procedure. Absent names -> the object read is skipped and the receipt says `CREDENTIALS_NOT_IN_ENVIRONMENT` |
| Deployed Worker commit | the 40-hex commit the PRODUCTION Worker was built from, from the deployment record (not discoverable from the cloud sandbox). Without it Worker parity is UNKNOWN and the cause can never be CONFIRMED |

### 19.2 Run (PowerShell 7; one command; no redirection of JSON)

```powershell
$Repo = 'C:\path\to\certified\checkout'          # the checkout the bundle was applied to
$Deployed = '<40-hex commit of the production Worker build>'
pwsh -NoProfile -File "$Repo\ops\portable_pipeline\windows\Invoke-CdbGatewayDiagnostic.ps1" -Repo $Repo -DeployedCommit $Deployed
# optional: -StateDir <portable pipeline state dir> adds upstream publication facts (read only); -ProbeOnly skips the object read; -NodeExe / -PythonExe override discovery
```

Output directory: `%LOCALAPPDATA%\CDB-APEX-GATEWAY-DIAGNOSTIC\<UTC run id>\` (refused if inside the repository or a system directory): `observation.json`, `object-meta.json`, `receipt.json`, per-step `*.stderr.log`.
The private copy of the stored object (`latest.object.private`) is **deleted on every exit path** unless `-KeepObjectCopy` is given; it is never opened by the script. All JSON is written by Python as UTF-8 **without BOM**:
never `>` / `Out-File` / `Set-Content` those files (Windows PowerShell 5.1 would write UTF-16, which the Worker predicates reject as `ENCODING_UTF16_LOCAL_COPY`).
The script's own stdout is one JSON document (`cdb_windows_gateway_diagnostic_result/1`) with the receipt path, its SHA-256, `root_cause` and the failed/unknown conditions; exit 0 means "a receipt was written" (read it), 4 =
preflight, 2 = usage, 1 = internal.

The three steps can be run separately with the same flags (`python ops\portable_pipeline\launch.py gateway-probe --out ...`, `gateway-fetch-object --object-out ... --meta-out ...`, `gateway-diagnose --observation ... --object-file ... --object-meta ... --deployed-commit ... --parity-repo ... --out ...`).
To evaluate any local JSON copy with the Worker's own predicates directly (current instant computed on the host, not typed):

```powershell
$NowMs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
node "$Repo\ops\portable_pipeline\gateway_gate.mjs" --now-ms $NowMs --surface "latest=$env:LOCALAPPDATA\CDB-APEX-GATEWAY-DIAGNOSTIC\<run id>\latest.object.private"
```

### 19.3 What the receipt distinguishes (every field is a token, count, age, timestamp or hash; never an advisory id, title, URL, IOC, path, body or credential)

| Receipt field | Meaning |
|---|---|
| `observed.routes[]` | per route: observed HTTP status, the Worker's own reason code, the generation stamp the Worker reported, the status/reason the Worker's predicates predict for the stored object AT THE OBSERVATION INSTANT, and `match`: `REPRODUCED`, `STATUS_DIFFERS`, `REASON_DIFFERS`, `REASON_NOT_OBSERVED`, `TRANSPORT_ERROR`, `NOT_EVALUATED` |
| `object` | `state` (`present`/`missing`/`empty`/`fetch_failed`/`not_supplied`/`unparseable`), `sha256`, `bytes`, `generated_at`, `records`, R2 `last_modified`, `encoding_assessment` (stored object UTF-16 vs a mangled local copy, decided from the head-object size) |
| `verdict_at_observation` / `verdict_now` | the Worker's verdict for each modelled route at the two instants (a fresh object can be stale ten minutes later) |
| `cause.family` | `OBJECT_STALE`, `OBJECT_FUTURE_DATED`, `OBJECT_GENERATED_AT_INVALID`, `OBJECT_STRUCTURE_INVALID`, `CLASSIFICATION_REJECTED`, `NODE_BUDGET_EXCEEDED`, `OBJECT_UNAVAILABLE_TO_WORKER`, `OBJECT_MISSING`, `OBJECT_EMPTY`, `OBJECT_UNPARSEABLE`, `LAST_VERIFIED_SNAPSHOT_EXPIRED`, `OBJECT_SERVABLE_NOW` (production refuses what the code would serve: look at deployment/binding/caches), `UNKNOWN_REASON`, `UNEVALUATED`; `cause.next` is the safe next action |
| `deployed_worker` | `OK` / `DIFFERS` / `UNVERIFIABLE` / `NOT_SUPPLIED`: whether the Worker source digests of THIS checkout equal the digests at the deployed commit (`git show <commit>:<file>`) |
| `clock` | host-vs-origin skew from the response `Date` header; trusted only within 120 s |
| `upstream` | read-only ledger facts (unresolved reservations, blocked slots, last published generation age) and, at most, a `hypothesis` (`PUBLICATION_HELD_OR_INTERRUPTED`, `NO_RECENT_PUBLICATION_RECORDED`); never a finding |
| `root_cause` | **`CONFIRMED` only if all seven `basis` conditions are `PASS`**: a live refusal was observed; the object evidence is complete; the object was not modified after the observation; the Worker predicates reproduce EVERY observed route's status and reason; the deployed Worker has the same source; the clock is trusted; the inputs are live, not synthetic. Anything else is `NOT_CONFIRMED` with `missing_or_failed` listed, and `family` is null (the hypothesis stays visible as `candidate_family`) |

Nothing a receipt says moves a status in the evidence matrix by itself: "Live HTTP 503 root cause" becomes LIVE VERIFIED only from a receipt with `root_cause.status == "CONFIRMED"` produced on the authorized host. A
`missing`-object receipt cannot reach CONFIRMED by design (nothing proves the key was absent at the observation instant): treat it as strong evidence, then re-probe after the fix.

### 19.4 Safety properties (each is a test in `tests/test_portable_diagnose.py`)

* anonymous `GET` only, one allow-listed `https` origin (`intel.cyberdudebivash.com`), no cookie, no `Authorization`, no customer identity; any other origin, scheme, port, embedded credential, path or query is refused;
* the stored object is read with `head-object` and `get-object` only (the module contains no other S3 verb); bucket and key are derived from the Worker's own `wrangler.toml` (`INTEL_R2`, `[env.production]` and top level must agree) and `LATEST_JSON_KEY`;
* credentials travel in the child process environment only (scrubbed allowlist plus the three names), never in argv; the AWS CLI's error text is never kept (closed reason set);
* response bodies are reduced to a whitelist of closed-alphabet tokens, bounded numbers and strict ISO stamps; unknown routes and fields are dropped and reported, never trusted;
* a failed object read is `UNEVALUATED`, never a finding; a transport error on a route is `TRANSPORT_ERROR`, never "reproduced"; a receipt built with `--now` or `--synthetic-inputs` can never confirm.

## 20. Regression baseline, customer-security matrix and pre-existing failures (measured in the cloud sandbox; none of it is a production result)

| Suite (command) | Result at this commit | Same suite on pure R10 main `91d4c53bc` | Verdict |
|---|---|---|---|
| `pytest tests/test_portable*.py` (portable family incl. gateway gate, admission evidence, surfaces, diagnostic, runbook, commercial baseline, customer-security matrix) | **689 pass, 0 fail** (23 files) plus `tests/test_independent_ci_*.py` 77 pass | n/a (new) | TESTED OFFLINE |
| `cd workers/intel-gateway && node --test --test-reporter=tap src/__tests__/*.test.js src/__tests__/*.test.mjs` (must run from that directory: three contract tests read `src/index.js` relative to it; 1253 Worker tests: auth, entitlement, tenants, freshness, TLP, cache isolation) | **1252 pass, 1 fail** | the same 1 fails | **no regression; one pre-existing failure** |
| R10 / commercial / freshness / publication Python subset (`tests/test_p0_*`, `test_commercial*`, `test_enterprise_homepage`, `test_homepage*`, `test_ecosystem_showcase_p0`, `test_customer_ready_latest`, `test_*freshness*`, `test_*gateway*`, `test_*tlp*` ...) | 104 files: **1267 pass, 4 fail, 1 error** | the same 104 files on a throwaway `91d4c53bc` worktree: 1267 pass, the same 4 fail, the same 1 error | **no regression; pre-existing** |
| `python scripts/regression_tests.py` | **41 / 41 PASS** (the `21/21` in `CLAUDE.md` predates the suite's growth) | not re-run | pass |
| `python scripts/p33_production_certification.py` / `ci_stats_extract.py p33` | `WORLDWIDE_RELEASE`, 0 blockers / `WORLDWIDE_RELEASE 0 5 21 26` | not re-run | **repository gate only; it does not mean the platform is released worldwide**. The script rewrites `data/quality/p33_certification_report.json`; that file was restored with `git checkout --` |
| `commercial-baseline --commit HEAD` | `R10_BASELINE_INTACT` (all 8 blobs equal the approved ids, independently confirmed with `git rev-parse HEAD:<file>`) | intact | pass |
| `git diff 91d4c53bc HEAD --name-only` | only `ops/portable_pipeline/`, `ops/independent_ci/`, `tests/`, `docs/ops/`, 4 portable config files, 4 retired-schedule workflow edits, `.gitignore`; **no `workers/`, no HTML page, no commercial config** | n/a | R10 untouched (enforced by `tests/test_portable_commercial_security.py`) |

### 20.1 Pre-existing failures (identical on R10 main; NOT caused by, and NOT fixed by, this work)

Left untouched deliberately: fixing them means editing a protected R10 asset or changing a test's expectation, both of which are owner decisions.

1. **Worker test `metric-truth-boundary.test.js` "landing and enterprise dashboards keep raw credentials out of persistent storage ..."**. It asserts that `api-key-manager.html` contains no `sessionStorage.getItem('sentinel_token'...)`. The owner-approved R10 `api-key-manager.html` (blob `883395e0...`) reads the session token from `sessionStorage` (line 856). **Customer-security finding for the owner**: either the approved page stores the token in tab-scoped session storage on purpose (then the older test is out of date and should be amended in a reviewed change) or the page should hold it in memory only. Decision: owner. Nothing here changed either file.
2. **Python**: `test_p0_ai_insight_evidence_boundaries.py::test_sector_risk_claims_are_questions_not_fake_ranked_exposure`, `test_p0_publish_window_race_and_stale_manifest_guard.py::TestStaleManifestGuard::test_stage_3_5_plan_excludes_stale_intel_manifests`, `test_p0_publisher_otel_and_ui_parity.py::P0PublisherRecoveryContract::test_new_public_surfaces_registered`, `test_dashboard_freshness_contract.py::TestAvgRiskScoreNaNGuard::test_fill_metrics_guards_against_nan_contribution`, and a collection error in `test_p0_gumroad_entitlement_zero_trust.py` (`httpx` is not installed in the sandbox; install it where the suite is run).
3. A whole-directory `pytest tests` aborts at collection (`tests/test_backup_kv_to_r2_parallel_fetch.py` imports a script that calls `sys.exit(1)` without its CI environment). Run suites by file list, as above.

Running those suites also rewrites two tracked data files (`data/health/report_continuity_barrier.json`, `data/quality/intel_quality_report.json`); they were restored with `git checkout --` and are not part of any commit here.

### 20.2 The customer-security matrix (`tests/test_portable_commercial_security.py`)

Seven checklist rows, 40 named Worker tests executed under real Node (anonymous premium denial; invalid and revoked credentials; expired and cancelled subscriptions; tenant and customer isolation; diagnostics and credential privacy; the Community keyless contract; unweakened freshness/TLP fail-closed), each of which must exist and pass. A probe that raised the Worker's freshness window from 6 h to 7 h
(temporarily, reverted at once, `git status` clean) failed the matrix row and five gateway-gate tests, proving the rows execute real code.

Not covered by anything in this repository (owner/Codex acceptance on the Windows host): the `cdb-apex-public-showcase` Worker itself (its source is not here: homepage aliases, the absence of a broad rewrite, the eight path routes and login/account route distinctness can only be proven by probing it), real browser sessions, real payment-to-entitlement fulfilment, live subscription expiry/revocation against production KV, and the live homepage. This branch is proven NOT to have modified any of them.

## 21. Delivery: where everything is

| Document | Purpose |
|---|---|
| `docs/ops/CODEX_EXECUTION_PROMPT.md` | the standalone, ordered, executable instruction set for Codex (apply bundle, native proof, live receipt, fresh generation, handover, `verify-admission`, acceptance, recurrence, rollback, report template) |
| `docs/ops/PORTABLE_PIPELINE_WINDOWS_VERIFICATION.md` | bundle application (additive, bounded recovery) and native Windows regression commands (sections 1, 2, 11) |
| `docs/ops/FRESH_GENERATION_RUNBOOK.md` | the parser-validated recovery runbook and the recurrence/cadence analysis |
| `docs/ops/GATEWAY_RECOVERY_EVIDENCE_MATRIX.md` | the 16-row status matrix (permitted statuses only; nothing NATIVE VERIFIED, DEPLOYED or LIVE VERIFIED) |
| section 19 / section 17.4 of this file | the live 503 diagnostic and the exact admission integration for the protected publication authority |

The bundle is `cdb-claude-p0-gateway-recovery.bundle` (incremental over `8eb7f2c9f6300a7b0393245ce48a1e6f548e8223` and `91d4c53bc5fe53196277e133c18d8be02a8c0867`), delivered with `SHA256SUMS.txt` and `HANDOFF_MANIFEST.txt`.

## 22. Protected-admission handoff matrix (`handoff-matrix`) and the read-only contract inspector

`python3 ops/portable_pipeline/launch.py handoff-matrix [--workspace W] [--state-dir S] [--slot SLOT] [--ingest-evidence F] [--stage-evidence F] [--candidate DIR] [--admission-evidence F] [--protected-inspection F] [--out matrix.json] [--require-ready]`
prints one `cdb_protected_handoff_matrix/1` document (exit 0; `--require-ready` exits 4 while a portable-owned prerequisite is unmet). It is read-only, publishes nothing and grants nothing
(`authorizes_publication`, `synthesizes_authorization`, `ready_for_publication` are always false). Every row has the owner's ten columns: required artifact, actual producer, authorized owner, required schema,
required path, current availability, digest requirement, freshness requirement, dependency, next executable action - plus `basis`, `source_ref` and `blocked_by`.

* **`REPO_SOURCE` rows (this repository's artifacts):** workspace seal, ingest evidence, state generation, stage evidence, candidate, admission evidence, ledger reservation. Availability is computed from the actual bytes at
  the paths you name, with the existing verifiers (`workspace.verify`, `stages.check_evidence`, `candidate.verify`, `evidence.self_check`); freshness is judged at the clock given. Nothing is searched for: a path you do not name is `NOT_CHECKED`.
* **Protected rows (`OWNER_OBSERVATION` / `UNVERIFIED`):** the final-admission caller, the runtime root, the case root, the preparation index, the interpreter identity, role receipts, release authorization, authenticated
  admission, writer control, the publication transaction and the production read-back, plus the deployed Worker commit. **Their contract is not in this repository**, so every cell the repository cannot establish says
  `UNVERIFIED` with the reason, and the facts the owner observed (caller parameters and last SHA-256, "1 of 15" / "0 of 15" expected paths, zero preparation-index candidates, authenticated admission not verified, zero
  production writes) are recorded as observations, not re-observed. No producer, owner or schema is inferred from a path name. The authoritative producer of each missing prerequisite is established by reading the caller's own source:

```powershell
pwsh -NoProfile -File ops\portable_pipeline\windows\Inspect-ProtectedAdmissionContract.ps1 -CallerPath <exact path of Invoke-SentinelApexFinalAdmission.ps1> -OutFile $Data\protected-inspection.json
& $Py ops\portable_pipeline\launch.py handoff-matrix --protected-inspection $Data\protected-inspection.json --out $Data\handoff-matrix.json
```

The inspector hashes the caller (revalidating the last recorded SHA-256 instead of assuming it unchanged), parses it without executing anything, records its parameter block and every string literal that looks like a file
reference, and tests whether each exists under the runtime root or the case directory (SHA-256 and size of an existing file; a directory is only reported). It never searches for the caller, enumerates a directory, reads any
other file's content, touches the network or an environment variable, or writes anywhere but `-OutFile` (a test asserts each of those on the script text, and runs it under PowerShell 7 when available). It states its own
limit: **paths the caller assembles from variables are not evaluated**, so a path built at run time will not appear. A relative literal is tried under both roots and counts as present if either has it.

What the matrix does and does not decide: `ready_for_protected_admission` means every portable-owned prerequisite is `PRESENT_VALID` - the protected authority may start. It is never a permission: role receipts, an approved
release authorization, authenticated admission and writer control are the protected authority's, and a preparation-only permission is never read as publication permission. If the existing grant is bound to the obsolete
emergency transaction, the way forward is an independently approved successor contract through the existing authority, never an edit of a pinned contract.

## 23. Hold classification, bounded recovery and authenticated resolution (`hold-record` / `hold-status` / `hold-recover` / `hold-resolve`)

`<StateDir>\HOLD.json` used to be a bare marker that blocked every later run until someone moved the file by hand. It is now a persistent, classified record (`cdb_hold/2`, `ops/portable_pipeline/holds.py`). The adapter writes
the minimal marker first and then classifies it through `hold-record`, so a failure to classify leaves a legacy hold that is read as `UNCLASSIFIED` (security-critical): never weaker than before. Nothing in this section publishes,
reads a credential or grants authority (`synthesizes_authorization` is always false).

### 23.1 What every hold records

run identity (run id, slot, commit) - the exact failed stage (step, exit code, reason, reason list) - the root-cause class - evidence (path, SHA-256 and size of the failed command's result document and stderr log) -
whether a production write was attempted: `NO` (provable: a pre-admission step, or an admission with no write evidence), `YES` (exit 12, or the admission ledger records a partial, unverified or completed publication for the slot),
`POSSIBLE` (a publication-side step, or a reservation verified for publication and never confirmed) or `UNKNOWN` (never guessed) - whether transaction reconciliation is required (any write that is not `NO`, an open reservation or
blocked slot for the held slot, an unreadable ledger, partial publication, transaction state) - whether automatic recovery is permitted - the retry budget (with usage from the journal) - the required authority - `resolution`
(null until the hold ends).

### 23.2 Classes and who ends them

| Class | Typical cause | Family / authority | Automatic? |
|---|---|---|---|
| `UNCLASSIFIED` | legacy `cdb_hold/1`, unreadable file, unknown schema or exit code | protected / `OPERATOR_REVIEW` | never |
| `CREDENTIAL_CUSTODY` | `ARTIFACT_UNSAFE` naming a secret pattern | protected / `CREDENTIAL_CUSTODIAN` | never |
| `ARTIFACT_INTEGRITY` | hash mismatch, tampered workspace, unsafe archive, shrinking state, candidate integrity, inconsistent surfaces | protected / `INTEGRITY_REVIEW` | never |
| `PARTIAL_PUBLICATION` | exit 12 | protected / `PUBLICATION_AUTHORITY` | never |
| `WRITER_EXCLUSION` | stale fence token | protected / `WRITER_CONTROL_AUTHORITY` | never |
| `TRANSACTION_STATE` | slot replay/republish/blocked, unresolved reservation, consumed candidate, generation regression | protected / `PUBLICATION_AUTHORITY` | never |
| `RELEASE_POLICY_VIOLATION` | exit 6 (TLP, entitlement, provenance, quality) | protected / `RELEASE_POLICY_OWNER` | never |
| `RELEASE_AUTHORIZATION` | synthetic or non-publishable candidate, Worker gate refusal, any unmapped admission reason | protected / `RELEASE_AUTHORITY` | never |
| `CLOCK_INTEGRITY` | clock behind the ledger, future-dated data | host / `HOST_OPERATOR` | never |
| `PUBLISHER_STAGE_FAILURE` | exit 7 from `stages-run` that is not tampering (a deterministic step failure) | host / `HOST_OPERATOR`, with a recurrence guard | never |
| `PLATFORM_PREREQUISITE` | freshness contract, Worker gate or surface check could not be evaluated | host / `HOST_OPERATOR` | never |
| `DATA_FRESHNESS` | `PAYLOAD_STALE`, `CANDIDATE_EXPIRED` | automatic, owner-approved | bounded |
| `LOCK_CONTENTION` | `ADMISSION_BUSY` | automatic, owner-approved | bounded |

A denial with several reasons takes the most severe class and is automatic only if EVERY reason is. Family, authority and budget come from the class table in code, never from the file's own claims; a recorded class that differs from
the one current code derives is `class_drift` and the stricter wins.

### 23.3 Bounded automatic recovery (`hold-recover`)

Off until the owner creates `<StateDir>\hold_recovery_approval.json` (`cdb_hold_recovery_approval/1`: exactly `schema`, `approved_classes` (automatic classes only; a security class is rejected), `approved_by`, `approved_at`,
`expires_at`; at most 30 days). There is deliberately no command that writes it. With it, `hold-recover` archives the hold only when ALL of these are true now, and reports every check either way: the journal verifies and the
file hash equals the one journaled when it was recorded - the class is automatic and not drifted - the owner approval is valid and names the class - production write `NO` and reconciliation not required - `pipeline.lock` and
`admission.lock` are free (OS locks, released at process death; PIDs are never probed) - no reservation is open anywhere and nothing is blocked or in flight - the class predicate holds (`DATA_FRESHNESS`: a newer slot than the held
one has started; `LOCK_CONTENTION`: the locks are free) - the budget is not spent (1 per deterministic fingerprint = stage + exit + class + reasons + commit; 3 per 24 h). The same failure recurring is therefore always a human
decision. `--dry-run` evaluates and changes nothing. The adapter calls it only under `-AutoRecoverHold` (off by default; the shipped job does not pass it).

### 23.4 Authenticated and operator resolution (`hold-resolve`)

Always archives (`holds\archive\<hold_id>__<stamp>.hold.json` = the original bytes, `.resolution.json` = hash, class and resolution); never deletes; needs `--hold-id` repeated in `--confirm-hold-id` (a typed confirmation: the
factory registry never carries it, and a test asserts that), `--operator` and `--evidence` (hashed, not copied), no live writer, and the transaction for the held slot reconciled (for partial publication that means the owner's existing
`admission-resolve --action unblock` has run). **Host classes:** that is enough. A `PUBLISHER_STAGE_FAILURE` that returns with the same stage, reasons AND commit cannot be resolved twice. **Protected classes** also need `--receipt`,
a `cdb_hold_resolution_receipt/1` (exactly `schema`, `hold_id`, `hold_sha256`, `authority`, `resolution`, `issuer`, `issued_at`, `evidence_refs`) bound to this hold's id, its exact bytes and the required authority, issued after the
hold and at most 7 days ago, **and** the host-owned verifier `<StateDir>\hold_resolution_verifier.json` (`cdb_hold_resolution_verifier/1`: `argv`, `timeout_s`; placeholders `${RECEIPT}`, `${HOLD_ID}`, `${HOLD_SHA256}`; no shell,
scrubbed environment, exit 0 = authenticated) must return 0. **That verifier is the extension point for the protected authority's own receipt authentication: its contract is not in this repository (UNVERIFIED), so without it
the answer is `RESOLUTION_VERIFIER_NOT_CONFIGURED` and the hold stays.**

A hold whose `HOLD.json` was moved away without this command stays open in the journal, although `hold-resolve` answers `NO_ACTIVE_HOLD`. `hold-ledger` detects that and `hold-reconcile` closes it with a
separate record: see `HOLD_RECONCILIATION_RUNBOOK.md`, which also describes the disabled reference verifier `resolution_verifier.py`.

### 23.5 Evidence, journal and limits

`holds\journal.jsonl` is append-only; each line carries its own digest and the previous line's, so editing, deleting or reordering any line (the last included) is detected. It is tamper-evident for partial edits; a party who can
rewrite the whole state directory consistently is outside what a file on that directory can prove (the directory is the host's single-writer store). An edited `HOLD.json`, or a hold with no journal record, is not recovered
(`HOLD_TAMPERED`, exit 7). Exit codes: 0 ok / nothing to do, 2 usage, 3 busy or hold already active, 4 not permitted, 7 tampered.

```powershell
& $Py ops\portable_pipeline\launch.py hold-status --state-dir $Data\state      # read-only: class, evidence, transaction state, verdict, approval, journal integrity
& $Py ops\portable_pipeline\launch.py hold-recover --state-dir $Data\state --dry-run
```

Not done here: the Local Factory engine parks a job on a HOLD exit code independently of `HOLD.json`, so after a recovery the job needs one `local_factory reset <job>`. Automating that needs an engine change (a new builtin and
registry settings) and is a separate, explicit step.
