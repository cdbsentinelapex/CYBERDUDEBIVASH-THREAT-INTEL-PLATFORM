# Local Automation Factory — process lifecycle (P0 additional defect)

Status: **IMPLEMENTED and TESTED OFFLINE in this repository. NOT run on the Windows host. Nothing is published or deployed. The host root cause of the
95 PowerShell processes is NOT proven** — this change removes every repository-side way the factory could create or orphan a PowerShell process, adds
the evidence needed to attribute the ones already on the host, and kills nothing.

Companion to `FACTORY_PUBLISHER_PARITY.md` (generation → R2 publication parity with run #271). Parity objective unchanged.

## 1. Observation to explain

The host inventory shows 95 concurrent PowerShell processes: 50 started on 10 December and 45 on 11 December, many at ~5-minute intervals.
Arithmetic worth keeping: 50 and 45 starts at 5-minute spacing is about 4 hours of cadence per day, not a full day (a full day would be 288). So the launcher
ran in a window, or only some launches leaked. That narrows the search; it does not identify the launcher.

## 2. Investigation — what the repository can and cannot explain

| Question | Finding | Evidence level |
|---|---|---|
| Does the factory tick spawn PowerShell every 5 minutes? | **No.** The tasks run `python.exe` directly (`Register-CdbFactoryTasks.ps1`: `-Execute $PythonExe`). The fast tick starts PowerShell only from `automation-task-health` (every 30 min, one call) and from `scheduled_task` steps (only in jobs that are disabled). Maximum from the factory: 1 launch per 30 min. | CONFIRMED by code + registry |
| Can the factory's own PowerShell calls be orphaned? | **Yes, two ways, both fixed.** (a) `winsched.default_ps` used `subprocess.run(timeout=120)`: on timeout it kills only the direct child (not its children), and on Windows it then blocks reading the pipes for as long as any grandchild holds them open. It also left stdin inherited. (b) It ran outside the Job Object, so a terminated tick (Task Scheduler time limit, reboot) left its PowerShell behind. | CONFIRMED by code (CPython semantics); not observed on the host |
| Did waiting on a task create many launches? | Yes: `run_and_wait` polled every 5 s with one PowerShell launch per poll (a 15-minute wait = 180 launches, sequential, not concurrent). Fixed by back-off (5 s → 15 s → 30 s: ≤ ~49 launches). | CONFIRMED by code |
| Can two ticks of one lane overlap? | The scheduler setting is correct (`MultipleInstances IgnoreNew`, `ExecutionTimeLimit` 20 / 360 min, no `-NoExit`). It does not cover a manual `cli.py tick`, a re-registered task, or racing triggers. Jobs were already serialised by per-job and per-group locks; ticks were not. Added a lane-level lock. | CONFIRMED by code |
| Does a killed or crashed tick leave a trace? | No (default tick exits 0, prints to a pipe nobody reads). Added a RUNNING → FINISHED tick receipt that a killed tick leaves as RUNNING and the next tick reports. | CONFIRMED by code |
| What launches the 5-minute cadence on the host? | **Not determinable from the repository.** The other host tasks (`CDB-APEX-GUARDIAN-V1` 15 min, `INTEL-FRESHNESS-V1`, `NVD-INGEST-V1`, `KEV-DELTA-V1`, `Invoke-CdbApexContinuity.ps1`) are not in this repo; their action, policy, time limit and children cannot be read from here. Whether the factory tasks are registered on the host at all is also unknown from here. | **UNVERIFIED** — the inventory below answers it |

## 3. What changed (additive; no engine or contract modified)

| Change | File | Effect |
|---|---|---|
| Bounded PowerShell calls | `ops/local_factory/winsched.py` (uses `procs.run_argv`) | No shell, env allowlist, **stdin = NUL**, hard 60 s cap, **whole-tree kill** on timeout, Windows **Job Object (KILL_ON_JOB_CLOSE)** so nothing outlives the call even if the tick is terminated. Result delimiters make host noise unable to corrupt the JSON. A `cdb-factory-owned winsched` marker is the first line of every script, so the process is attributable in an inventory. |
| Structured PowerShell failures | `winsched.PowerShellError` (`NO_POWERSHELL`, `START_FAILED`, `TIMEOUT`, `NONZERO_EXIT`, `NO_RESULT`) | Still a `RuntimeError`, so existing callers and the task-health alert path are unchanged; the code now appears in the alert text. |
| Poll back-off | `TaskControl.poll_interval` | 5 s while starting, 15 s after 60 s, 30 s after 300 s. The "did not start within 90 s" rule is unchanged. |
| Single writer per lane + tick receipt | `ops/local_factory/lifecycle.py`, `cli.run_tick` | Second tick of a lane returns `TICK_LOCKED` immediately (exit 0, journal `tick_overlap_skipped`). `receipts/ticks/<lane>.json` (`cdb_tick_receipt/1`) is written RUNNING before any work and FINISHED (exit code/name, per-job status) **before the report is printed**. A RUNNING receipt found by the next tick is journalled as `tick_previous_unfinished` and carried into the new receipt. `status` now includes both lanes' receipts. Default exit codes are unchanged; `--strict-exit` (20/21) from the parity change makes the Task Scheduler result reflect it. Dry-run takes no lock and writes no receipt. |
| Read-only inventory | `ops/local_factory/windows/Get-CdbProcessInventory.ps1`, `ops/local_factory/proclife.py`, `cli.py proc-inventory` | Snapshot of all processes and the CDB-APEX task definitions → classification, orphan evidence, start cadence per command-line fingerprint, task-policy findings. **Cannot terminate anything** (tests assert the collector and classifier contain no kill path). |
| Host probe | `cli.py selftest` (Windows) | `PowerShell calls are bounded`: a hung PowerShell that has started a child is stopped at its deadline and the child is gone (uses only processes it started). |
| Run #271-parity wiring | `procs.run_argv(tail_bytes=…)` | One optional parameter (default unchanged). |

Deliberately **not** changed: scheduled-task registration settings (they are already `IgnoreNew` and bounded — verified by a test), release authority, any
pinned contract, the active R14 generation, and any host task outside this repository.

### Protecting the active R14 generation

Classification is structural, not heuristic-by-age. A process is `PROTECTED_ACTIVE_GENERATION` — and can never be an orphan candidate, however old —
if its own command line, or the command line of any **live** ancestor, names the pipeline, the factory, a publication run, or `R14`
(`Invoke-CdbPipeline`, `portable_pipeline`, `local_factory`, `launch.py`, `stages-run`, `run-pipeline`, `publication-run`, `R14`, `generate-intel`,
`sentinel_blogger`). Over-protecting is the safe direction. An orphan needs *all* of: parent provably gone (absent, or the pid reused by a younger
process), age ≥ 60 min, and not protected. Even then it is only a **candidate** for per-pid owner review.

## 4. Native Windows acceptance (read-only first; nothing here terminates a process)

Run from a checkout that contains this change (after merge, or a separate fresh checkout of the PR branch). Do not modify the isolated recovery checkout
`C:\CDB\repos\cdb-cycle-ac4cadcbc`, and do not stop or restart the active R14 generation.

```powershell
$Repo = '<checkout that contains this change>'
$Py   = 'C:\Program Files\CDB-APEX-Python314\python.exe'
New-Item -ItemType Directory -Force -Path C:\CDB\diag | Out-Null
```

**A. Inventory of what is running now (read-only).**

```powershell
powershell -NoProfile -NonInteractive -File "$Repo\ops\local_factory\windows\Get-CdbProcessInventory.ps1" -OutFile C:\CDB\diag\cdb-proc-raw.json
& $Py -I -B "$Repo\ops\local_factory\cli.py" proc-inventory --input C:\CDB\diag\cdb-proc-raw.json --out C:\CDB\diag\cdb-proc-classified.json | Out-Null
$d = Get-Content C:\CDB\diag\cdb-proc-classified.json -Raw | ConvertFrom-Json
$d.totals; $d.by_classification; $d.by_start_day_utc; $d.by_owner; $d.by_parent
$d.cadence | Select-Object -First 5 | Format-List
$d.task_findings | Format-Table -AutoSize
"protected pids: $($d.protected_pids -join ', ')"
"orphan candidates: $($d.orphan_candidate_pids.Count)"
```

How to read it: `cadence[0].dominant_gap_s = 300` with a large `count` is the 5-minute launcher; `by_owner` and `cadence[0].fingerprint` name it;
`by_parent` shows whether the shells are children of a live process or of nothing; `task_findings` lists any task whose overlap policy
(`OVERLAP_POLICY`), lifetime (`NO_TIME_LIMIT`, `EXCESSIVE_TIME_LIMIT`) or action (`SHELL_NOEXIT`, `SHELL_NO_SCRIPT`) explains accumulation.
Processes owned by other users may show no command line without sufficient rights; they are reported as `COMMAND_LINE_UNAVAILABLE`, never guessed.

**B. Bounded-lifetime proof for the factory's own PowerShell (starts and kills only its own probe processes).**

```powershell
& $Py -I -B "$Repo\ops\local_factory\cli.py" --repo $Repo --data C:\CDB\diag\factory-selftest selftest
```

Expected on the host: `PASS  PowerShell calls are bounded (hung call and its child are killed)  hung call stopped after ~10s; child <pid> gone (containment: job-object)`
and `SELFTEST_PASS`.

**C. Tick receipts after the tasks have run with the new code** (only once the registered `RepoRoot` has been updated to a checkout containing this change).

```powershell
& $Py -I -B "$Repo\ops\local_factory\cli.py" --repo $Repo status | ConvertFrom-Json | Select-Object -ExpandProperty tick_receipts
```

Expected: `state = FINISHED`, a recent `finished_at`, `exit_name = OK` (or `STRICT_*` when registered with `-StrictExit`). `state = RUNNING` with an old
`started_at` and no live pid is a tick that was killed; the next tick journals `tick_previous_unfinished`.

**D. Re-run A one hour later.** Acceptance: every shell with owner `factory:winsched` is `YOUNG` or gone (≤ 1 launch per 30 min from the factory); no
`ORPHAN_CANDIDATE` with that owner; `by_classification` no longer grows. If it still grows, `cadence[0]` and `by_owner` identify the launcher outside this
repository, and the fix belongs to that task's definition (policy/time limit/action), which only the owner can change.

**The 95 existing processes.** The inventory classifies them; this change does not terminate any of them. Once A shows which are `ORPHAN_CANDIDATE`
(parent proven gone, not protected, attributed to a named task), I will prepare a per-pid, read-before-act command for the owner to approve. Nothing
terminates a process by category, by name, or by age alone.

## 5. Tests (`tests/test_local_factory_lifecycle.py`)

* A hung call is stopped at its deadline **together with the child it started** (real processes, real runner); a normal call returns the delimited result;
  the timeout is capped at 60 s; the task name travels in the environment only; every failure carries a code and is still a `RuntimeError`.
* With real PowerShell 7 (when available): the wrapped script runs, a `Start-Sleep` is killed at its deadline, a terminating error is a non-zero exit, and
  every internal script and the collector parse.
* Poll back-off bounds a 15-minute wait to ≤ 51 launches.
* A second tick of a lane runs nothing; lanes are independent; the lock is released after a normal end and after a crash; the receipt is RUNNING while the
  tick runs and FINISHED with per-job status; an unfinished predecessor is reported; strict codes are recorded; dry-run leaves no trace; a real engine tick is
  unchanged.
* Inventory: the active generation, its children and an old orphaned generation process are protected at any age; pid reuse is not a live parent;
  50 five-minute-cadence orphans are attributed to their task with `dominant_gap_s = 300`; secrets in command lines are redacted; task-policy findings;
  the collector and classifier contain no kill path.
* The shipped registration stays `IgnoreNew`, bounded and shell-free; fast-lane worst case < the 20-minute limit; no cycle job outlives its 360-minute limit.

## 6. Rollback

The change is additive. Reverting the commit restores `subprocess.run` in `winsched.py`, removes `lifecycle.py`, `proclife.py`, the collector and the
`proc-inventory` command, and `cli.py tick` returns to the unlocked pass; no data format, registry key, scheduled-task registration, or authority state is
touched. `receipts/ticks/*.json` are plain files and can be deleted.

## 7. Not done / owner decisions

* The 5-minute launcher is **unidentified** until inventory A is run on the host (§2, last row).
* Host tasks outside this repository are not modified; if inventory A shows one with `OVERLAP_POLICY`, `NO_TIME_LIMIT` or `SHELL_NOEXIT`, correcting it is an
  owner action on that task.
* Terminating any existing process is a separate, owner-approved, per-pid action (§4).
* Not claimed: DEPLOYED, PUBLISHED, or WORLDWIDE RELEASE COMPLETE. Production intelligence remains stale until the protected publication authority publishes.
