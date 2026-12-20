# CYBERDUDEBIVASH SENTINEL APEX - Autopilot controller, SLA heartbeat 403 and parity preflight handoff

Status: handoff for the local Windows operator (PowerShell 7.6.x, SYSTEM scheduler) and the Cloudflare operator.
Active hold: `hold-20261219T165613Z-3f6f547e` stays **fail-closed**. Nothing in this change lifts, edits, bypasses or
weakens `HOLD.json`, `DENY_ALL` or any release gate. No secret value is read, printed, logged or committed by this change.

## 0. How to read the evidence tags

| Tag | Meaning |
|---|---|
| `[VERIFIED IN REPO]` | Read in this repository and/or reproduced by a test run in the cloud lane. |
| `[PATCHED IN PR]` | Changed by this pull request; the covering test is named. |
| `[CODE/CONFIG FIX READY]` | Written and statically tested here, but it can only be executed on the operator's host. |
| `[REQUIRES LOCAL/CLOUDFLARE RUNTIME]` | Cannot be known from the repository (host files, Task Scheduler, Cloudflare dashboard, live secrets). |

The cloud lane has no PowerShell: the controller below is statically contract-tested only. Its first real run is on the
operator host (section 5). Nothing here claims a live outcome that was not observed.

## 1. Architecture and gap audit

| # | Finding | Tag |
|---|---|---|
| 1 | The only Worker code path that answers `403` to `POST /api/sla/ping` is `handleSLAPing` in `workers/intel-gateway/src/sla-monitor.js`. It authenticates the `X-Admin-Secret` header against the `WORKER_ADMIN_SECRET` binding. The previous body was identical for four different causes (no header, `X-Admin-Key` sent instead, wrong value, binding unset), so the operator could not tell them apart. `X-Admin-Key` / `ADMIN_SECRET` belongs to `/api/admin/*` and `cache/bust` only. | `[VERIFIED IN REPO]` |
| 2 | The 403 body now carries a stable `code` and a fixed `hint` (additive; status, message and legacy fields unchanged). The exact internal reason (header missing / wrong header / value mismatch / binding unset) goes to the Worker log only, and "wrong value" and "binding unset" deliberately share one external code so the response is not a configuration oracle. | `[PATCHED IN PR]` `workers/intel-gateway/src/__tests__/sla-ping-denial-contract.test.js` |
| 3 | `scripts/sla_heartbeat.py` surfaced a 403 as a bare `PermissionError`. It now classifies it (`HeartbeatAuthError`, codes in section 3), prints `::error::SLA_HEARTBEAT_AUTH_DENIED code=... -- hint` with fixed text only (no response echo) and still exits 2. | `[PATCHED IN PR]` `tests/test_sla_heartbeat.py` |
| 4 | Outside GitHub Actions the prober used the constant `probe_id` `gh-local-1`; the Worker de-duplicates on `probe_id`, so every local heartbeat after the first was silently dropped. It is now `local-<instant>-<pid>`. `save_pending` is now atomic (temp + fsync + `os.replace`). | `[PATCHED IN PR]` `tests/test_sla_heartbeat.py` |
| 5 | The earlier local controller overwrote `dist/deployment_manifest.json` with `{generated_at_utc, hold_id, hold_enforced, artifact_count, artifacts[]}`. That filename is owned by `scripts/build_dist_artifact.py` (schema `sentinel_apex_deployment_manifest_v1`, `files{path:{sha256,size}}`). `scripts/p0_pages_report_parity_preflight.py` rejects the foreign document with `PAGES_MANIFEST_INVALID` (reproduced). | `[VERIFIED IN REPO]` |
| 6 | The preflight keeps every existing `reason_code`, and now adds `manifest_diagnosis` (`MANIFEST_NOT_OBJECT`, `SCHEMA_ID_UNEXPECTED`, `FOREIGN_ARTIFACT_LIST_SCHEMA`, `MANIFEST_FILES_MISSING`, `MANIFEST_FILES_NOT_OBJECT`) and `failed_artifact` (`catalog` / `manifest` / `selection`) so the blocker names its own cause. Absent or unparsable manifests still report `CATALOG_IO_ERROR` / `CATALOG_JSON_INVALID`. | `[PATCHED IN PR]` `tests/test_p0_pages_report_parity_preflight.py::ManifestDiagnosisTests` |
| 7 | `data/health/report_continuity_barrier.json` (tracked) was dirtied by the test suite: `tests/test_report_continuity_barrier_metrics.py` ran `generate_intel_reports.py --only-missing` with the repo as cwd and the script wrote the tracked file (the committed copy already contains fixture data, e.g. `/tmp/tmp.../feed_manifest.json`). The script now honours `CDB_BARRIER_REPORT_PATH` (default behaviour unchanged). The same write happens from about 20 test files that run `generate_intel_reports.py` (a full-suite run reproduced the dirty file), so `tests/conftest.py` sets that variable to a session-private file for the whole pytest session (an explicit caller value wins; production never sets it). | `[PATCHED IN PR]` `tests/test_report_continuity_barrier_metrics.py::TestBarrierReportIsolation`; after the change the 20 generator-invoking test files (1368 passed) left `git status` clean |
| 8 | `data/quality/p0_r44_publication_boundary.json` is written on every run by `finalize_public_feed` (`scripts/p0_r44_publication_boundary.py`, called from `r2_upload.py` and `generate_api_manifests.py`) and was never tracked in any ref, so it is a permanent untracked path. It is now git-ignored (a per-run artifact, not source). | `[PATCHED IN PR]` `.gitignore` |
| 9 | Tracked `api/feed.json` (109 records) and `feed.json` (79 records) differ at HEAD although `finalize_public_feed` documents them as identical copies. Not changed here (production content, owner decision). | `[VERIFIED IN REPO]` - audit note only |
| 10 | The committed `data/health/report_continuity_barrier.json` still holds fixture data. It is not rewritten here; whether to untrack it (`git rm --cached`) is an owner decision. | `[VERIFIED IN REPO]` - owner decision |
| 11 | Branding policy conflict: the requested rule ("prefix CYBERDUDEBIVASH before SENTINEL APEX") is the **opposite** of what `scripts/sentinel-branding.cjs` enforces in CI (`sentinel-branding-check.yml`: canonical name starts with `SENTINEL APEX`, parent brand shown as "Powered By CYBERDUDEBIVASH ECOSYSTEM"). Not changed; reconcile the gate and the policy in one dedicated PR. The SLA certificate title in `sla-monitor.js` is unprefixed and not test-pinned. | `[VERIFIED IN REPO]` - owner decision |
| 12 | Edge 403s: if a 403 does not carry the Worker's JSON shape (no `X-Sentinel-Version`, no `error:true`), it did not come from `handleSLAPing`. The prober labels it `EDGE_FORBIDDEN_NOT_WORKER`. Whether a Cloudflare WAF rule, Bot Fight Mode or Access policy is responsible cannot be known from the repo. | `[REQUIRES LOCAL/CLOUDFLARE RUNTIME]` |
| 12a | The full suite also rewrites four other tracked files as a side effect: `data/blogger_processed.json`, `data/governance/dedup_telemetry.json`, `data/quality/direct_push_inventory.json`, `data/quality/intel_quality_report.json`. They were restored after the run and are not part of this PR; isolating them is a follow-up (same pattern as finding 7). | `[VERIFIED IN REPO]` - follow-up |
| 13 | Not in the repository and therefore not audited: the local `C:\CDB\ops\cdb_autopilot_controller.ps1`, `cdb_atomic.ps1`, `CDB-Factory-SLA.py`, `apex_nvd_ingest_v1.py` (`NVD_PARTIAL_HOLD`, `LAG_MIN`, `OUTBOX`), the actual `HOLD.json` location, and the schemas of `factory_pulse.json`, `sla_status.json`, `catalog_parity_telemetry.json`. | `[REQUIRES LOCAL/CLOUDFLARE RUNTIME]` |

## 2. What changed (file ledger)

| File | Change |
|---|---|
| `workers/intel-gateway/src/sla-monitor.js` | Coded 403 (`code`, `hint`, `rid`), log-only reason, exports `SLA_PING_DENIAL_CODES`, `slaPingDenial`. |
| `workers/intel-gateway/src/__tests__/sla-ping-denial-contract.test.js` | New: auth-header contract, no secret/oracle leakage, status/message backward compatibility. |
| `scripts/sla_heartbeat.py`, `tests/test_sla_heartbeat.py` | Classified 403, unique local `probe_id`, atomic pending file; cross-check that the Python codes equal the codes parsed from `sla-monitor.js`. |
| `scripts/p0_pages_report_parity_preflight.py`, `tests/test_p0_pages_report_parity_preflight.py` | Additive manifest diagnosis. No `reason_code` changed. |
| `scripts/generate_intel_reports.py`, `tests/test_report_continuity_barrier_metrics.py`, `tests/conftest.py` | Barrier report path override (`CDB_BARRIER_REPORT_PATH`) and its session-wide test isolation. |
| `.gitignore` | Ignore the per-run `p0_r44_publication_boundary.json`. |
| `ops/local_factory/windows/Invoke-CdbAutopilotController.ps1` | New read-only fail-closed controller v2.0.0 (section 4). Not wired to any scheduler by this PR. |
| `tests/test_local_autopilot_controller_contract.py` | Static contract tests plus `pwsh`-gated execution tests (skipped where PowerShell is absent). |
| `docs/ops/AUTOPILOT_CONTROLLER_AND_SLA_403_HANDOFF.md` | This document. |

Backward compatibility: no route, export, response field, schema, KV/D1/R2 structure, auth rule or workflow was
removed or changed. `[VERIFIED IN REPO]` (`src/__tests__/sla-monitor.test.js` and `cache-bust-admin.test.js` pass unchanged.)

## 3. SLA heartbeat 403 triage

Header contract (unchanged): administrative API `X-Admin-Key` = `ADMIN_SECRET`; SLA heartbeat `X-Admin-Secret` = `WORKER_ADMIN_SECRET`.

| Code (prober output / Worker body) | Meaning | Fix |
|---|---|---|
| `ADMIN_SECRET_HEADER_MISSING` | The request had no `X-Admin-Secret` header. | Caller must send `X-Admin-Secret`. |
| `ADMIN_SECRET_HEADER_WRONG` | `X-Admin-Key` was sent instead (the `ADMIN_SECRET` credential was used on the wrong route). | Use the `WORKER_ADMIN_SECRET` credential in `X-Admin-Secret`. |
| `ADMIN_SECRET_REJECTED` | The value was not accepted: the caller's secret differs from the Worker's `WORKER_ADMIN_SECRET`, **or** the Worker has no such binding. The two are intentionally indistinguishable to the caller. | Compare the secret **names** with `wrangler secret list` (section 6); re-set the Worker secret and the caller's copy from the same source. Never paste the value anywhere. |
| `ADMIN_SECRET_REJECTED_LEGACY_WORKER` | A 403 with the old message and no code: the deployed Worker predates this change. | Deploy the current Worker, re-run, read the precise code. |
| `EDGE_FORBIDDEN_NOT_WORKER` | The 403 was not produced by `handleSLAPing`. | Cloudflare dashboard, Security Events for `/api/sla/ping` (WAF custom rule, Bot Fight Mode, Access, rate limiting). |
| `FORBIDDEN_UNCLASSIFIED_WORKER_RESPONSE` | Worker-shaped 403 with an unknown body. | Inspect `wrangler tail` for the `rid` in the body. |
| `ADMIN_SECRET_REJECTED_UNCLASSIFIED` | A plain `PermissionError` without a classification. | Treat as `ADMIN_SECRET_REJECTED` until classified. |

The Worker also logs one structured line per denial: `{"event":"sla_ping_auth_denied","reason":...,"code":...,"rid":...}`
where `reason` is one of `header_missing`, `wrong_header_x_admin_key`, `value_mismatch`, `binding_unset`. `[REQUIRES LOCAL/CLOUDFLARE RUNTIME]`
to read it (`wrangler tail`, section 6).

## 4. Local autopilot controller v2.0.0 (`[CODE/CONFIG FIX READY]`)

`ops/local_factory/windows/Invoke-CdbAutopilotController.ps1` evaluates the factory and writes **one** status document
(`<StateDir>\controller_status.json`, schema `cdb_autopilot_controller_status/2`, v1 keys preserved) plus one log line.
It is read-only toward every release surface: it only ever *reads* `HOLD.json`, never writes
`dist\deployment_manifest.json`, never deletes a backup, never reads or prints a credential, and uses no network.

Exit code: `0` = the evaluation completed (the status is `AUTOPILOT_GREEN` or `AUTOPILOT_ALERT` - alerts are data); `1` = the
controller itself failed, and it still writes status `AUTOPILOT_CONTROLLER_ERROR` so a stale GREEN cannot be mistaken for health.

Alert taxonomy (the registry in the script is the single source; the contract test fails if a code is emitted but not
registered, or registered but not listed here):

| Code | Class | Severity | Raised when |
|---|---|---|---|
| `CONTROLLER_INTERNAL_ERROR` | CONTROLLER | critical | The controller threw; status is `AUTOPILOT_CONTROLLER_ERROR`, exit 1. |
| `DAEMON_STDERR_NONEMPTY` | CONTROLLER | warn | `logs\daemon_last_run.err` is non-empty. |
| `TASK_MISSING` | TASK | critical | A watched Task Scheduler task does not exist. |
| `TASK_NOT_READY` | TASK | critical | A core task is not `Ready`, or an ingest task is `Disabled`. |
| `TASK_EXIT_NONZERO` | TASK | critical | A core task's `LastTaskResult` is not 0. |
| `TASK_MISSED_RUNS` | TASK | warn | `NumberOfMissedRuns` > 0 on a core task. |
| `NVD_INGEST_EXIT_NONZERO` | STALE_DATA | critical | `CDB-APEX-NVD-INGEST-V1` last result is not in `ok_results` (default `[0]`). |
| `NVD_INGEST_STALE` | STALE_DATA | critical | NVD ingest last run older than `max_age_minutes` (240; `config/factory/jobs.json` wins). |
| `KEV_DELTA_EXIT_NONZERO` | STALE_DATA | critical | `CDB-APEX-KEV-DELTA-V1` last result not in `ok_results`. |
| `KEV_DELTA_STALE` | STALE_DATA | critical | KEV delta last run older than `max_age_minutes` (480). |
| `SLA_STATUS_MISSING` | SLA | critical | `sla_status.json` absent or unreadable. |
| `SLA_STATUS_STALE` | SLA | critical | `age_s` missing or above `-SlaMaxAgeSeconds`. |
| `SLA_GATE_FAILED` | SLA | critical | SLA status not ok for a non-authentication reason. |
| `SLA_HEARTBEAT_AUTH_403` | AUTH | critical | SLA errors mention 403 / Forbidden / admin secret; detail lists any Worker codes found (section 3). |
| `HOLD_FILE_ABSENT` | HOLD | critical | `-HoldFile` was given and the file is gone (never "fixed": resolve only through the hold-resolve procedure). |
| `HOLD_FILE_UNREADABLE` | HOLD | critical | `HOLD.json` present but not parseable. |
| `HOLD_ID_MISMATCH` | HOLD | critical | `HOLD.json` `hold_id` differs from `-HoldId`. |
| `HOLD_PULSE_MISSING` | HOLD | critical | `factory_pulse.json` absent or unreadable. |
| `HOLD_PULSE_INACTIVE` | HOLD | critical | Pulse is not `hold_active` for `-HoldId` with `writer_verdict` `HOLD_ACTIVE`. |
| `HOLD_PULSE_UNPINNED` | HOLD | critical | Pulse `git_head_pinned` is false. |
| `HOLD_PULSE_STALE` | HOLD | critical | Pulse `at_utc` unparsable or older than `-PulseMaxAgeSeconds`. |
| `PARITY_TELEMETRY_MISSING` | PARITY | critical | `catalog_parity_telemetry.json` absent or unreadable. |
| `PARITY_SKEW` | PARITY | critical | Pulse `at_utc` differs from parity `checked_at_utc`. |
| `FOREIGN_DIST_MANIFEST` | PARITY | critical | `dist\deployment_manifest.json` is an artifact-list document, not `sentinel_apex_deployment_manifest_v1`. |
| `REPO_GIT_FAILED` | REPO | critical | `git status` failed (for example SYSTEM "dubious ownership"). A failing git is never reported as clean. |
| `DIRTY_DRIFT` | REPO | warn | Pulse `git_dirty_count` differs from the actual count. |

Safeguards: exclusive `CreateNew` single-writer lock with stale takeover by rename and own-pid release; atomic JSON writes
(temp, flush to disk, replace) with deterministic key order; dirty-tree snapshots are fingerprint-deduplicated (an unchanged
tree is not copied again) and are never deleted; the artifact digest is written to `<StateDir>\hold_artifact_digest.json`
(schema `cdb_hold_artifact_digest/1`), never to the build manifest.

## 5. Local PowerShell 7.6.x commands (operator host)

Run these on the host in an elevated PowerShell 7 prompt. Nothing below edits `HOLD.json`.

### 5.1 Parse check and side-by-side dry run (no scheduler change)

```powershell
$src = 'C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM\ops\local_factory\windows\Invoke-CdbAutopilotController.ps1'
$errs = $null; [void][System.Management.Automation.Language.Parser]::ParseFile($src, [ref]$null, [ref]$errs); $errs
```

```powershell
$dry = Join-Path $env:TEMP 'cdb_ctl_dry'
pwsh -NoProfile -File $src -StateDir "$dry\state" -LogDir "$dry\logs" -SkipScheduledTasks; "exit=$LASTEXITCODE"
Get-Content "$dry\state\controller_status.json" -Raw
```

Locate the real hold file once, then pass it with `-HoldFile` (an absent `-HoldFile` is reported under `checks_skipped`, not guessed):

```powershell
Get-ChildItem C:\CDB -Recurse -Filter HOLD.json -ErrorAction SilentlyContinue | Select-Object FullName, Length, LastWriteTime
```

### 5.2 Move the foreign manifest aside (do not delete) and rebuild the canonical one

```powershell
$repo = 'C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM'
$m = Join-Path $repo 'dist\deployment_manifest.json'
if ((Get-Content $m -Raw | ConvertFrom-Json).artifacts) {
  $keep = 'C:\CDB\ops\backups\controller_snapshots\foreign_manifest_' + (Get-Date -Format yyyyMMdd_HHmmss) + '.json'
  New-Item -ItemType Directory -Force (Split-Path $keep) | Out-Null
  Move-Item -LiteralPath $m -Destination $keep
}
python "$repo\scripts\build_dist_artifact.py" --help   # confirm the arguments your pipeline uses, then run the same invocation
python "$repo\scripts\p0_pages_report_parity_preflight.py"
```

Expected: the preflight prints `manifest_diagnosis` / `failed_artifact` instead of an opaque `PAGES_MANIFEST_INVALID`. Any remaining
blocker is then a real parity or selection defect and is reported with its own `reason_code`. `[REQUIRES LOCAL/CLOUDFLARE RUNTIME]`

### 5.3 Cutover (only after the dry run is clean) and Rollback

Keep the old script; the cutover is a Task Scheduler action change, not a file replacement.

```powershell
Copy-Item 'C:\CDB\ops\cdb_autopilot_controller.ps1' 'C:\CDB\ops\cdb_autopilot_controller.ps1.pre_v2.bak'   # keep, never delete
$a = New-ScheduledTaskAction -Execute 'pwsh.exe' -Argument ('-NoProfile -ExecutionPolicy Bypass -File "' + $src + '" -HoldFile "<path from 5.1>"')
Set-ScheduledTask -TaskName 'CDB-Autopilot-Controller' -Action $a
```

**Rollback** (restores the previous controller exactly; nothing in the repo needs reverting):

```powershell
$a = New-ScheduledTaskAction -Execute 'pwsh.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File "C:\CDB\ops\cdb_autopilot_controller.ps1"'
Set-ScheduledTask -TaskName 'CDB-Autopilot-Controller' -Action $a
```

Repository rollback is a plain revert of this pull request; no data, schema, KV, D1 or R2 state is touched by it.

### 5.4 Post-08:35:08 AM IST scheduled-run check

```powershell
Get-ScheduledTaskInfo -TaskName 'CDB-Autopilot-Controller' | Format-List LastRunTime, LastTaskResult, NextRunTime, NumberOfMissedRuns
Get-Content 'C:\CDB\ops\state\controller_status.json' -Raw
Get-Content 'C:\CDB\ops\logs\autopilot_controller.log' -Tail 5
```

Pass criteria: `LastTaskResult` = 0 and the log line is `AUTOPILOT_GREEN` (or `AUTOPILOT_ALERT` with only the alert codes you
expect). Then run the same task as SYSTEM (`Start-ScheduledTask`) and re-read the status: a `REPO_GIT_FAILED` with "dubious
ownership" means the repository belongs to a different account than SYSTEM; run the task as the repository owner or add the
repo to that account's `safe.directory`. Do not weaken the check. `[REQUIRES LOCAL/CLOUDFLARE RUNTIME]`

### 5.5 `CDB-APEX-NVD-INGEST-V1` exit-1 triage

Facts supplied by the operator (not verifiable here): `NVD_PARTIAL_HOLD`, checkpoint `2026-12-18T14:14:52.745Z`,
`LAG_MIN=2186.5`, `OUTBOX=34570`, SQLite headroom 159.04 of 256 MB. The ingest script is local-only, so the meaning of
`NVD_PARTIAL_HOLD` is not asserted here.

```powershell
Get-ScheduledTaskInfo -TaskName 'CDB-APEX-NVD-INGEST-V1' | Format-List LastRunTime, LastTaskResult, NextRunTime
(Get-ScheduledTask -TaskName 'CDB-APEX-NVD-INGEST-V1').Actions | Format-List Execute, Arguments, WorkingDirectory   # locate the ingest script and its log directory
```

Then read the newest ingest log for the line that carries `NVD_PARTIAL_HOLD`, `LAG_MIN` and `OUTBOX`, and compare the checkpoint with
the current time. Do not clear the outbox or the checkpoint by hand; the ingest script owns them.

The v2 controller now watches both ingest tasks: `NVD_INGEST_EXIT_NONZERO` / `NVD_INGEST_STALE` (and the `KEV_DELTA_*` pair) are raised
from Task Scheduler's last result and last-run age, using `watched_tasks` in `config/factory/jobs.json` (`max_age_minutes`, `ok_results`) as the source.
A non-zero exit that your ingest script documents as a deliberate partial-hold can be declared in `ok_results` there (a reviewed
config change), never by editing the controller.

### 5.6 Diagnosing the `cdb_atomic.ps1` parameter-set error

The earlier diagnostic `(Get-Command ...).ParameterSets | Format-List ... .Parameters.Keys` was malformed. Use:

```powershell
. 'C:\CDB\ops\lib\cdb_atomic.ps1'   # adjust to the real path
Get-Command Write-JsonAtomic, Enter-CdbPidLock -Syntax
(Get-Command Write-JsonAtomic).Parameters.Keys
```

The v2 controller does not depend on `cdb_atomic.ps1`; it carries its own atomic writer and exclusive lock.

## 6. Wrangler / Cloudflare verification (`[REQUIRES LOCAL/CLOUDFLARE RUNTIME]`)

Secret **names** only; never print values.

```bash
cd workers/intel-gateway
npx wrangler secret list --env production      # expect ADMIN_SECRET, WORKER_ADMIN_SECRET, GUMROAD_WEBHOOK_SECRET by name
npx wrangler tail sentinel-apex-gateway --env production --format json --search sla_ping_auth_denied
```

Then run one prober cycle from a shell that already holds the secret in its environment (`WORKER_ADMIN_SECRET`; `SLA_TARGET` optional):

```bash
python scripts/sla_heartbeat.py
```

Read the `::error::SLA_HEARTBEAT_AUTH_DENIED code=...` line against section 3. If the code is `EDGE_FORBIDDEN_NOT_WORKER`, the Worker was
never reached: inspect Cloudflare Security Events and Access policies for `/api/sla/ping` (and do not rotate secrets for it).

Deploy of the Worker change goes through the repository's existing authorised deployment workflow only; this PR does not deploy.

## 7. Release readiness ledger

| Item | Verdict | Evidence |
|---|---|---|
| Worker SLA ping denial contract | PASS | `node --test` in `workers/intel-gateway`: `sla-ping-denial-contract.test.js`, `sla-monitor.test.js`, `cache-bust-admin.test.js` - 39 tests, 39 pass. |
| SLA heartbeat prober | PASS | `pytest tests/test_sla_heartbeat.py` - 40 passed. |
| Parity preflight diagnosis | PASS | `pytest tests/test_p0_pages_report_parity_preflight.py` - 15 passed, 4 subtests passed (`tests/test_portable_observations.py`, the other consumer of the manifest name, also passes; the five touched or related Python test files together: 114 passed, 7 skipped, 4 subtests). |
| Barrier report isolation | PASS | `pytest tests/test_report_continuity_barrier_metrics.py` - 6 passed; tracked `report_continuity_barrier.json` stays unmodified. |
| Controller static contract | PASS | `pytest tests/test_local_autopilot_controller_contract.py` - 15 passed, 7 skipped; the 7 skipped are the `pwsh`-gated execution tests (no PowerShell in the cloud lane), whose first real run is on the host. |
| Controller execution on Windows | BLOCKED-BY-RUNTIME | Needs PowerShell 7.6.x on the host (sections 5.1 to 5.4). |
| Full Python suite | PASS for this change; 15 pre-existing failures + 2 environment errors | `python3 -m pytest tests -q -p no:cacheprovider --continue-on-collection-errors` -> 9719 passed, 15 failed, 40 skipped, 2 errors, 222 subtests passed. The same 15 tests fail on a pristine `HEAD` worktree (identical set): `test_v27_modules` / `test_v29_modules` (async tests, `pytest-asyncio` absent), `test_v201_surface_convergence::test_every_workflow_display_name_is_v201`, and `test_portable_commercial_security::...unmodified_r10_source` (git exit 128: the R10 commit is not present in this shallow clone; that test does not read `sla-monitor.js`). The 2 collection errors are `ModuleNotFoundError: httpx` (`tests/platform_services/test_billing_engine.py`, `tests/test_p0_gumroad_entitlement_zero_trust.py`). `boto3` was installed in the container only so the backup-related tests could be collected. `tests/test_actions_lean_profile.py` and `tests/test_cdb_safe_http.py` pass. Tracked `data/health/report_continuity_barrier.json` stayed clean. |
| Worker node suite | PASS | `node --test src/__tests__/*.test.js` in `workers/intel-gateway`: 1294 tests, 1294 pass, 0 fail. |
| Repo regression gate | PASS | `python3 scripts/regression_tests.py` - 41 PASS, 0 FAIL of 41. (The 21-test figure in `CLAUDE.md` is stale; the suite now has 41.) |
| P33 certification | PASS | `python3 scripts/p33_production_certification.py` - `WORLDWIDE_RELEASE`, 0 blockers, 21/26 passed, 5 warnings; `python3 scripts/ci_stats_extract.py p33` -> `WORLDWIDE_RELEASE 0 5 21 26`. The run rewrote the tracked report timestamp, which was restored, so it is not part of this PR. |
| Live SLA heartbeat 403 root cause | BLOCKED-BY-RUNTIME | Run section 6; the code names the cause. |
| NVD ingest `NVD_PARTIAL_HOLD` / exit 1 | BLOCKED-BY-RUNTIME | Section 5.5. |
| Pages report-parity preflight on the host | BLOCKED-BY-RUNTIME | Section 5.2; the historical `CATALOG_EMPTY` (2026-12-08) in `GATEWAY_RECOVERY_EVIDENCE_MATRIX.md` is a different, older blocker. |
| Active hold `hold-20261219T165613Z-3f6f547e` | HELD (unchanged, fail-closed) | Not lifted or touched. |
| Branding policy (CYBERDUDEBIVASH prefix) | OPEN - owner decision | Conflicts with `scripts/sentinel-branding.cjs` (finding 11). |

## 8. Owner decisions left open

1. Branding: adopt "CYBERDUDEBIVASH SENTINEL APEX" as the canonical display name **and** update `sentinel-branding.cjs` plus its workflow in the same PR, or keep the current gate.
2. Untrack the fixture-polluted `data/health/report_continuity_barrier.json` (`git rm --cached`) or regenerate it from a real run.
3. Resolve the divergence between tracked `api/feed.json` (109 records) and `feed.json` (79 records).
4. Cut the scheduler over to the repository controller (section 5.3) or keep the host script; either way the rollback above is one command.
5. Run the scheduled controller as the repository owner, or register the repo under `safe.directory` for SYSTEM.
6. Only after section 6: decide whether a Cloudflare WAF or Access rule needs adjusting for `/api/sla/ping`.
