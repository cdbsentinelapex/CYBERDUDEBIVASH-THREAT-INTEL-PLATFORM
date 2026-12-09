# Portable pipeline: opt-in WSL ext4 stage placement (`-StageRoot`)

Task 32. Status: **implemented in the adapter, tested offline, NOT measured on the host, NOT enabled anywhere.** The default flow is unchanged.

## 1. Why

Host evidence (run 2, 2026-12-08, drvfs): about **14 minutes before the first step starts** (sealing and hashing the publisher workspace, about 26k files, then the sealed copy `stages-run` makes of it), then
about **12 minutes of steps**. Every one of those files is read or written through the Windows drive: from WSL over drvfs (9p) for `stages-run`, and by Windows Python on NTFS for the sealing. The step engine, the seal and the
copy are POSIX-native work; they belong on the WSL ext4 filesystem. The split of the 14 minutes between the Windows-side seal hashing and the WSL-side verify and copy was never measured, which is why the adapter now
records a wall time for every step (section 6) and why this change is opt-in until there is a host number.

## 2. What moves and what does not

| Item | Default (unchanged) | With `-StageRoot /home/<user>/cdb-stage` |
|---|---|---|
| Publisher workspace (`prepare-workspace-publisher`, whole tree, sealed) | Windows Python, `<WorkRoot>\workspaces\publisher` | **WSL**, `<StageRoot>/workspaces/publisher` (ext4) |
| `stages-run` workspace, sealed copy, run directory, staging, stage evidence | WSL, on the Windows drive | WSL, **on ext4**: `<StageRoot>/stage-runs/<slot>-<run id>` |
| `-StateDir` (state generations, slot ledger, Fence, HOLD, candidates, reservations) | Windows drive, host-owned | **unchanged** (Windows drive) |
| `ingest` and its sparse workspace | Windows Python | unchanged |
| `build-candidate`, `verify-candidate`, `admit --reserve` | Windows Python | **unchanged: still Windows Python**; they read the ext4 workspace, stage evidence and staging tree through the UNC path `wslpath -w` returns |
| Logs, admission evidence file | `<WorkRoot>` | unchanged |

The reason the last three stay on Windows: the Fence, the sealed candidate, the slot ledger and the admission reservation are protected-authority inputs. They are written by the same executable on the same OS as
before, into the host-owned state directory, so nothing the authority verifies can differ by layout (section 4, test 3). Running them from WSL would put a candidate directory rename on drvfs and extend
the WSL-side Fence beyond `stages-run`, for a gain nobody has measured.

## 3. Proof Before Change (CLAUDE.md)

| Field | Entry |
|---|---|
| Objective | Take the stage phase's file work (seal, verify, copy, steps) off the Windows drive, without altering any artifact the protected authority consumes. |
| Affected files | `ops/portable_pipeline/windows/Invoke-CdbPipeline.ps1` (one new optional parameter, per-step wall time, additive summary keys), `tests/test_portable_windows_adapter.py` (new tests appended), `tests/test_portable_stage_placement.py` (new), this document, `docs/ops/FRESH_GENERATION_RUNBOOK.md` and `docs/ops/GATEWAY_RECOVERY_EVIDENCE_MATRIX.md` (one paragraph / row each). No Python module, no config, no Worker file. |
| Existing engine reused | `prepare-workspace`, `stages-run`, `build-candidate`, `verify-candidate`, `admit` (the existing CLI commands, called with the same arguments); `ConvertTo-HostPath` / `ConvertFrom-HostPath`; `Invoke-Cdb -ViaWsl`. |
| Evidence that modification is required | Task 32; host timing above; the adapter was the only place that decides where the stage phase runs. |
| Risk classification | LOW (opt-in, default byte-for-byte the previous expressions; no Python change) with a MEDIUM operational caveat for the first host run (section 5). |
| Expected regression risk | Default flow: none intended (every placement decision falls back to the previous expression; pinned by tests). Opt-in flow: the Windows readers of the ext4 workspace (section 5). |
| Rollback | Omit `-StageRoot`. To remove the code, revert the commit; nothing else references the parameter. The ext4 directory can be deleted with `rm -rf` inside WSL. |

### Blast radius

| Dimension | Assessment |
|---|---|
| Files | the adapter script plus tests and docs above |
| Imports / Routes / Dashboards / APIs / Data schema | none (no Python, Worker, HTML, KV, D1 or R2 touched) |
| CI stages / workflows | none (no GitHub Actions involved) |
| Certification reports | none |
| Consumers of the adapter's JSON | `cdb_windows_adapter_result/1` keeps its schema id; keys are only added (`stage_root`, `publisher_workspace.location`, `publisher_workspace.stage_host_path`, `steps[].seconds`, `stages.observations`); `publisher_workspace.path` keeps meaning "a path this Windows process can open" |
| Factory job (`config/factory/jobs.json`) | **not changed**: the scheduled job does not pass `-StageRoot` |
| Expected risk | LOW |

## 4. What is proven offline (and what is not)

`tests/test_portable_stage_placement.py` (Linux, no network):

1. The workspace seal and the stage evidence (workspace commit/tree/listing hash, plan hash, step statuses, accounting classes, observation findings, staged file names) are identical for a workspace sealed
   next to the state directory and one sealed in a deeper, unrelated tree.
2. The only absolute paths a stage evidence document contains are `evidence_path` and `staging.path`, the two the adapter maps back with `wslpath -w`. A third would reach Windows unmapped.
3. A candidate built from either workspace with the same staging tree and clock has the **same manifest SHA-256**, verifies, and records no workspace path.

`tests/test_portable_windows_adapter.py` (static, no `pwsh` in the cloud environment): the `-StageRoot` validation (absolute POSIX path of `[A-Za-z0-9._/-]`, no `..`, nothing under `/mnt`, not the root, WSL stage host
required) is exercised from the patterns in the script text against a table of accepted and refused values; validation happens before any process starts and fails as usage (exit 2, never a hold); every placement decision
falls back to the previous expression; `build-candidate`, `verify-candidate`, `admit`, `ingest` and the state directory never see the ext4 path; the summary changes are additive. Three mutations of the script
(`-ViaWsl` on `build-candidate`, a weakened `/mnt` check, the state directory replaced by the stage root) are each caught.

**Not proven here:** PowerShell parsing/execution of the script (no `pwsh` available; the previous adapter changes were also qualified on the host), drvfs / 9p / UNC behaviour, any host timing, `wslpath -w` output for the
distro, WSL-side `git` reading the Windows-owned repository for `prepare-workspace` (the same access `runtime-check --repo` already needs).
For scale only, on this Linux ext4 sandbox (NOT the host): preparing the same whole-tree workspace (26,051 files, 346 MB) took 6.1 s, `verify-workspace` 1.2 s, a full copy 0.7 s.

## 5. Risks and decisions for the owner

1. **Step 181 no longer changes verdict with the filesystem (P0-H, local change, not pushed).** The repository tracks `DEPLOYMENT_CONFIDENCE_SCORE.json` (a `PENDING_FIRST_RUN` placeholder) and the Global Release
   Orchestration gate read `deployment_confidence_score.json`. Before the change, the same commit gave `HARD_FAIL` / `RELEASE_BLOCKED` on the host's case-insensitive NTFS (the placeholder was opened under the
   lower-case name) and `RELEASE_DEGRADED`, exit 0, on ext4 (the file looked absent). `check_deployment_convergence` now finds its evidence by real directory entry (`scripts/global_release_orchestrator.py`,
   `_locate_score_file`): the exact lower-case file the validator writes wins; a case variant is read only when it is the sole entry (what the validator overwrote on NTFS); and a file whose classification is
   `PENDING_FIRST_RUN` is the tracked baseline, reported as `CONVERGENCE / score_present` **WARN** "convergence not yet run", the same check and status an absent file always produced. Real evidence under either
   name is still judged (`HARD_FAIL` for a failing or incomplete score, `PASS` only for stable evidence). Consequences: NTFS and ext4 give one verdict, so the accounting class no longer depends on `-StageRoot`;
   step 181 passing means that the other seven domains (release identity, manifest, artifact sync, rollback, concurrency, cache propagation, synchronization) found no hard failure in the sealed export,
   **not** that the release converged: the stage observations carry `deployment_convergence: NOT_EVALUATED` and `RELEASE_GOVERNANCE_CONVERGENCE_UNPROVEN` in both layouts, and that evidence exists only after a probed deployment by the protected authority.
   The orchestrator's own docstring says it "runs AFTER deployment", so whether step 181 as a whole belongs in `POST_PUBLICATION` is a real question for the owner and the protected authority, not for this change:
   moving it needs an approved new version of the stage-rules contract (`cdb_portable_stage_rules`), would drop seven domains that do compare the export against the SSOT before publication, and "go green by
   reclassifying" is exactly what the mandate forbids; it stays `RUN` until that decision is made. Not done, deliberately: an absent score file is not turned into a hard failure (it is a post-deployment artifact, so that would block every pre-publication run on a fresh checkout and every Actions-era
   consumer of this script), the step is not moved to `POST_PUBLICATION` (it would drop its pre-publication domains), and no `continue-on-error` is involved. The placeholder, the validator and the stage rules
   are untouched. `-StageRoot` remains disabled by default and is still not enabled in the factory: it needs the host timing run first (risk 2).
2. **First host run reads the ext4 workspace over a UNC path.** `build-candidate` re-verifies the whole workspace (one hashing pass) and hashes the staging tree through `\\wsl.localhost\...`. That is one 9p pass instead
   of a Windows-drive pass; its cost is unmeasured. `steps[].seconds` for `build-candidate` is the number to read. If it is slow, the follow-up is a WSL-side `build-candidate` (it already runs `stages-run` under the
   Fence from WSL), which needs a decision on writing the candidate across drvfs (directory rename) and is not part of this change.
3. **Locks across the Windows/WSL boundary (pre-existing, not widened).** `ingest` takes `pipeline.lock` with `msvcrt.locking` and `stages-run` with `flock` over drvfs; the two are not guaranteed to exclude each other.
   This change adds no new WSL-side lock holder (`build-candidate` stays on Windows). The fence token in `fence.json` remains the defence in depth. Do not run two adapters against one `-StateDir`.
4. **The WSL distro must be reachable from Windows.** Opening the UNC path starts a stopped distro; a distro that is shut down or unregistered mid-run makes `build-candidate` fail with a normal non-zero result
   (nothing is published).
5. **Disk growth.** Each cycle leaves a stage-run directory (evidence, staging, logs) on ext4; `prepare-workspace --keep 2` bounds the workspaces only. The same growth exists on the Windows drive today, but a WSL
   VHDX does not shrink by itself. Stage evidence is audit evidence (a candidate records its hash), so it is not deleted automatically; the owner decides retention.
6. Passing a `~` or relative path is refused on purpose: `wsl.exe` may hand the command line to a shell, and each tool could resolve it differently. Use the absolute path (`wsl.exe -- printenv HOME` gives the prefix).

## 6. Operator procedure (host)

```powershell
# once: the directory must exist on the WSL native filesystem, not under /mnt
wsl.exe -d '<distro>' -- mkdir -p /home/<user>/cdb-stage
$Out = pwsh -NoProfile -File "$Repo\ops\portable_pipeline\windows\Invoke-CdbPipeline.ps1" -Repo $Repo -PythonExe $Py -StateDir "$Data\state" -WorkRoot "$Data\work" `
          -StagesHost Wsl -WslDistro '<distro>' -StageVenv '/home/<user>/.cdb/stage-venv' -StageRoot '/home/<user>/cdb-stage' | ConvertFrom-Json
$Out.steps | Select-Object step, exit_code, seconds | Format-Table          # per-step wall time (also in each run's summary JSON)
$Out.publisher_workspace | Format-List                                      # location = wsl_ext4, stage_host_path, path (UNC)
$Out.stages.observations | Format-List                                      # findings, convergence state: compare with a default-layout run
```

Acceptance for the first host run: exit 10 `PREPARED_NOT_PUBLISHED` as before; `publisher_workspace.location` is `wsl_ext4`; `verify-candidate` passes; compare `prepare-workspace-publisher` + `stages-run` +
`build-candidate` seconds with the drvfs run (14 min + 12 min); the candidate's `stages.accounting` differs from a default-layout run only in step 181 (section 5, item 1). Record the numbers in the evidence matrix.
