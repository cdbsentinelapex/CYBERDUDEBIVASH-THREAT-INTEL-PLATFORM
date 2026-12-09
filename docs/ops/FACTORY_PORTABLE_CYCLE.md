# Portable cycle inside the existing local factory (`intel-prepare-4h`)

Status as of 2026-12-08. **Nothing in this document is INSTALLED, enabled or running.** It describes what is IMPLEMENTED and TESTED OFFLINE in the
repository and the exact steps that turn it into something installed. Evidence levels used: IMPLEMENTED / TESTED OFFLINE / NATIVE VERIFIED / INSTALLED /
DEPLOYED / LIVE VERIFIED / NOT EXECUTED. The factory never publishes, never holds a publication credential and never issues release authority.

## What is reused and what was added

| Concern | Reused (unchanged) | Added (additive, default behaviour unchanged) |
|---|---|---|
| Scheduler, durable state, single-flight, catch-up, backoff, HOLD, STOP, alerts, freshness watchdog | `ops/local_factory` (SQLite state, file locks, `tick --lane`) | step field `ok_exit_codes` (default `[0]`) |
| One cycle, stages 1-10 (read side) | `ops/portable_pipeline/windows/Invoke-CdbPipeline.ps1` -> slot ledger, fence, ingest (sparse workspace), a second whole-tree publisher workspace of the same commit, `stages-run` (WSL), `build-candidate`, `admit --reserve`; ends exit 10 `PREPARED_NOT_PUBLISHED` | job `intel-prepare-4h` in `config/factory/jobs.json`, **`enabled: false`** |
| Registration | `Register-CdbFactoryTasks.ps1` (plan-only unless `-Apply`; touches only `CDB-APEX-FACTORY-*`) | boot / logon, resume-from-sleep and network-connected triggers (`-NoWakeTriggers` opts out) |
| Process containment | `procs.run_argv` (no shell, env allowlist, timeout) | Windows Job Object: kill-on-close always; optional whole-tree `memory_mb` / `max_processes` per step (refused, never ignored, if unenforceable) |
| Publication | the protected publication authority (not this repository) | nothing: the job stops at the admitted, reserved candidate |

The earlier `intel-ingest-4h` / `nvd-catchup` examples in `ops/portable_pipeline/windows/factory-jobs.portable-ingest.example.json` are **deprecated in
favour of `intel-prepare-4h`** (they stop after stage 4 and `nvd-catchup` would be a second, independent NVD requester). They stay in place until the
migration is confirmed; do not enable both.

## Schedule matrix (shipped definitions, not an installed schedule)

| Item | Cadence | State |
|---|---|---|
| `CDB-APEX-FACTORY-FAST-V1` (lane `fast`) | every 5 min, + boot/logon, resume, network triggers | IMPLEMENTED; not registered |
| `CDB-APEX-FACTORY-CYCLE-V1` (lane `cycle`) | every 15 min, + the same triggers | IMPLEMENTED; not registered |
| `freshness-watchdog` | 10 min (one read-only GET of `/api/health`) | enabled in the registry; runs only once the FAST task is registered |
| `automation-task-health`, `actions-usage-guard` | 30 min, 60 min (the latter makes one read-only GitHub API call) | same |
| `intel-prepare-4h` | 240 min on the IST grid (00/04/08/12/16/20), lock group `publisher-cycle` | IMPLEMENTED, TESTED OFFLINE; **disabled** |
| `intel-cycle-4h` (publish template) | 240 min | unchanged: disabled, `@@` placeholder, requires owner-set release authority |

Cadence reasoning: the contract is 6 h. A 4 h grid with the configured stage budgets gives a typical age of about 260 min and a worst case of about 315 min
at publication (computed from configuration, not observed). The only duration measured on the host so far is stages 1-4: a seeded dry-run took about 2 min 33 s wall (log timestamps 13:08:04 to
13:10:37 host-local). Stages 5-8, candidate build, admission and the protected hand-over are **not measured**, so a 3 h interval is not adopted: it would
double the metered NVD/RSS traffic without a measurement that it is needed. Re-evaluate after three observed cycles.

## What happens when the laptop returns (implemented behaviour; NOT EXECUTED on the host)

1. A trigger fires (boot, resume, network connected, or the 5/15-minute repeat); `StartWhenAvailable` additionally runs a missed repeat. The tick never trusts
   delivery of any one event: it reads durable state and runs only what is due, once (a 26 h outage is one catch-up run, not a backlog).
2. `IgnoreNew`, per-job and per-lock-group file locks and the pipeline's fence token make duplicate triggers harmless; a dead process releases its OS lock.
3. `Invoke-CdbPipeline.ps1` resolves the slot (`ON_TIME` / `CATCHUP` / `LATE`), refuses to start over a `HOLD.json`, and `ingest --idempotent-ok` turns a repeat
   of a committed slot into a no-op. Seeded cursors (`feed_state.json`) mean only items newer than each source's `last_seen` are admitted: no catalogue replay.
4. Exit 10 is success for this step. Exit 6, 7, 11, 12 are HOLD (park, preserve evidence, no automatic retry). Anything else is a failure with backoff
   `[15, 45]` min and parking after 2 consecutive failures; `reset JOB` is an explicit operator action.
5. The protected publication authority takes the admitted candidate from there. **No automatic publication exists in this repository.** Making that recurring
   needs a reviewable, time-boxed, scope-limited release authority created by the owner (`settings.authority.allow_modes` stays empty until then).

## Enablement checklist (ordered; each item is an operator or protected-authority action)

- [x] (done on the host 2026-12-08, main `6f3c09575`) Host: `git fetch origin main; git merge --ff-only origin/main`, then extract the repository files the factory reads (the install is a sparse extract, see `LOCAL_FACTORY_SCHEDULER.md`).
- [x] (`cli.py selftest` = SELFTEST_PASS incl. the Job Object probe, 2026-12-08; the full `Test-CdbFactory.ps1` smoke, with its dry-run ticks, has not been run) `Test-CdbFactory.ps1 -RepoRoot <extract>` -> `FACTORY_SMOKE_PASS`. Its `selftest` step now also runs the real-process Job Object probe on Windows.
- [~] (provisioned and `stages-plan` verified 2026-12-08; the non-interactive scheduled-task check below is still open) WSL `Ubuntu-24.04`: Node 22, `PyYAML`, `requests`, `feedparser==6.0.11`; `stages-plan` runs inside WSL. Distro registrations are per Windows user: the account that will run the task must see the distro, and `wsl.exe -d Ubuntu-24.04 -- python3 --version` must work from a *non-interactive* scheduled task (not assumed; verify).
- [x] (selftest found `pwsh.EXE` at that path; the registration script `Test-Path`-checked the venv python, 2026-12-08) Confirm `C:\Program Files\PowerShell\7\pwsh.exe` and `C:\cdb\venv\Scripts\python.exe` are the real absolute paths (they are written into the job; `(Get-Command pwsh).Source`).
- [ ] First real ingest commit, once, by hand, **local state only** (never publishes; reversible with `launch.py rollback-state`): the same command as the seeded dry-run without `--dry-run`, with `--seed-from $Seed`, **without** `--allow-cold-start`. Record the seed hash listing.
- [ ] Host (WSL, once, unprivileged): `python3 -B <repo>/ops/portable_pipeline/launch.py stage-venv --repo <repo> --venv ~/.cdb/stage-venv` (or run the adapter with `-StageVenv ~/.cdb/stage-venv -BootstrapStageVenv`). Do NOT use `pip install --user` or `--break-system-packages`: stage steps run with a private HOME and cannot see them. `--repo` may be a sparse checkout: dependency analysis reads the COMMIT (exported in the publisher layout), never the working tree. Then `runtime-check --stage-venv ~/.cdb/stage-venv` must exit 0 (`RUNTIME_READY`); resolve `HOLD.json` after reviewing it; re-run `-StopAfter Stages -StageVenv ~/.cdb/stage-venv`. Expected: step 46 passes and records provenance-bearing items; whether step 160 passes depends on genuinely fresh items existing, not on any change to the gate. The shipped `intel-prepare-4h` job now passes `-StageVenv ~/.cdb/stage-venv -BootstrapStageVenv` (local change, not pushed; `~` is resolved by the stage host for the identity that runs the task, and a Windows user's WSL distro registration, hence HOME, is per user, so the factory account gets its own venv). The host's sparse extract must be refreshed for the job to change there; the job stays disabled.
- [ ] First full `stages-run` with the orchestrator bridges (feed sync 3.9, reports 3.6; see `GATEWAY_RECOVERY_EVIDENCE_MATRIX.md`): expected to clear steps 95 and 166 and to change 154; the next failing layer, if any, is the evidence for the next step. Step 181 (reads the outcome of `POST_PUBLICATION` step 176) and step 159 (protected-phase placement) are owner/Codex decisions and are not weakened here.
- [ ] `Register-CdbFactoryTasks.ps1 -RepoRoot <extract> -DataDir C:\CDB\factory-live` (plan), then `-Apply -RunAsUser '<machine>\CDB-APEX-Worker'`. `${DATA}\portable\state` then equals the state directory used by hand, so there is one fence and one ledger.
- [ ] Decide what happens to the existing `CDB-APEX-NVD-INGEST-V1` and `CDB-APEX-KEV-DELTA-V1` tasks: while they run alongside `intel-prepare-4h`, NVD and KEV are requested twice. This repository does not modify them.
- [ ] Give the worker account the credential **names** the job passes by name (`NVD_API_KEY`, optionally `ABUSECH_AUTH_KEY`, `GITHUB_TOKEN`) through the existing custody mechanism. `CDB_JWT_SECRET` and every publication credential must not be given to it.
- [ ] Owner flips `intel-prepare-4h.enabled` to `true`; run `python -I -B ops\local_factory\cli.py status`, then watch three consecutive eligible cycles before calling anything unattended.

## Rollback

- Stop one job: create `STOP-intel-prepare-4h` in the factory data directory (or set `enabled: false`); `STOP` halts everything (semantics: the STOP controls in `LOCAL_FACTORY_SCHEDULER.md`).
- Remove the scheduling: unregister only `CDB-APEX-FACTORY-FAST-V1` and `CDB-APEX-FACTORY-CYCLE-V1` (the script never unregisters; nothing else is touched).
- Undo a state generation: `launch.py rollback-state` (refuses without history). Re-register with `-NoWakeTriggers` to return to repeat-only triggers.

## Objectives and limits (targets, not measurements)

- **Customer-visible maximum without a new publication: 6 h**, by the gateway's fail-closed contract. Beyond it the product returns 503 `intelligence_stale` by design. No Cloudflare-side executor of the Python pipeline exists, no approved zero-cost mechanism that produces fresh intelligence while the host is down was found, and serving expired intelligence with a historical label would be a contract change the gateway does not make today. That window is the remaining availability limitation.
- **RTO target** after host and network return: a prepared, admitted candidate within about one hour (trigger delay under a minute, stages 1-4 about 3 min measured, stages 5-10 unmeasured), then the protected authority's own approval time. **RPO**: no source item is lost inside each source's cursor window; NVD recovery is bounded by `max_backlog_days: 7` and deferred records expire after 72 h.
- A single laptop remains a single point of failure; this design reduces time-to-recover, it does not remove the outage.
