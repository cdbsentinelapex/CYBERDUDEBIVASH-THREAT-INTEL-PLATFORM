# Bounded git readiness: read-only status, specific failure classes, bounded diagnostics (2026-12-10)

Scope: `ops/portable_pipeline/recovery_gate.py` (`_git`, `git_readiness`) and the `git-readiness` CLI option. Nothing else.
Status: IMPLEMENTED and TESTED in this change. NOT merged, NOT yet run on the Windows host. The host root cause is **not yet confirmed**; this change makes the next Audit name it.

## 1. What was wrong (verified from source and by experiment)

| Weakness | Evidence | Effect on the host Audit |
|---|---|---|
| `git status` is not read-only by default | Experiment: on a checkout whose tracked file has a stale mtime, plain `git status` **rewrites `.git/index`** (hash changed); `GIT_OPTIONAL_LOCKS=0` does not | The "read-only" readiness probe wrote to the repository and took `index.lock`, racing any other git process on the same checkout |
| One 120 s budget for every command | `GIT_TIMEOUT_SECONDS = 120`; only `status` stats the worktree (about 45 000 tracked paths reached through `/mnt/c`, DrvFs); `rev-parse`, `ls-tree`, `rev-list`, `worktree list` are cheap | The one expensive command shared the cheap commands' budget |
| Timeout and OS errors were erased | `TimeoutExpired` and `OSError` both became `(127, "", ...)` | A timeout was indistinguishable from "git missing" |
| The status caller discarded stderr | `code_s, status, _ = _git(...)` | Only the bare reason `STATUS_UNREADABLE` survived; the operator could not tell timeout from ownership from corruption |
| An unreadable `HEAD` was silent | `head = ""` with no reason | A failed `rev-parse` produced no reason at all |

The observed host result (`WSL_GIT_NOT_READY / STATUS_UNREADABLE`, while `ls-tree` and `rev-list` evidently worked because no `OBJECT_LISTING_FAILED` was reported) is consistent with a `status`-only failure. The leading hypothesis is the 120 s budget over DrvFs. That is a hypothesis, not a finding.

## 2. What changed

* `_git_ex` (new core) returns code, stdout, bounded stderr detail, failure class, elapsed and timeout. `_git` is now a thin wrapper that returns the **same `(code, stdout, stderr)` 3-tuple** as before (timeouts and OS errors still give `(127, "", ExceptionClassName)`), so every existing caller is unchanged.
* `git_readiness` runs **every** command with `GIT_OPTIONAL_LOCKS=0` and `GIT_TERMINAL_PROMPT=0`. A held `.git/index.lock` is left untouched.
* `git status` gets its own budget: default `max(timeout, 600 s)`, clamped to 1-1800 s. The cheap commands keep 120 s.
* Failures are classified from the native message and exit status: `TIMEOUT`, `GIT_EXECUTABLE_MISSING`, `OS_ERROR`, `DUBIOUS_OWNERSHIP`, `INDEX_LOCKED`, `NOT_A_REPOSITORY`, `INDEX_CORRUPT`, `NO_SPACE`, `FILESYSTEM_IO`, `PERMISSION_DENIED`, `REPOSITORY_CORRUPT`, `UNSUPPORTED_GIT`, else `GIT_EXIT_<code>`.
* Reasons become `STATUS_UNREADABLE:<CLASS>` and (new) `HEAD_UNREADABLE:<CLASS>`. The Windows script already prints the full reason list in `WSL_GIT_NOT_READY` and writes `B-git-readiness-wsl.result.json`, so the class reaches the operator **without editing the digest-pinned PowerShell script** (it is unchanged).
* The result carries `diagnostics`: `git_optional_locks`, both budgets, per-command `failed_commands` (command, class, exit code, elapsed, timeout, exception type, detail) and `status` (ok, elapsed, timeout, class).
* Diagnostic text is bounded (3 lines, 160 characters each), control characters are stripped, and URL userinfo, `ghp_`/`gho_`/`ghu_`/`ghs_`/`ghr_`/`github_pat_` tokens and `Authorization`/`Bearer` values are redacted. It never lists object ids.
* `git-readiness --status-timeout-seconds N` (optional, diagnostic) overrides the status budget. It is clamped to 1800 s and a timeout still fails closed.

## 3. What did not change (fail-closed preserved)

`TRACKED_CHANGES:n`, `UNTRACKED_IN_EXECUTION_PATHS:n`, `COMMIT_OBJECT_ABSENT`, `COMMIT_NOT_A_FULL_SHA`, `OBJECT_LISTING_FAILED`, `GIT_UNAVAILABLE`, `TLS_VERIFICATION_DISABLED`, `OBJECTS_MISSING:n` and `OBJECT_SET_TOO_LARGE:n` are unchanged, and any failed `status` still blocks. The status budget is longer, never unbounded, and a timeout is a block. `materialize` is untouched. No reset, clean, stash or switch is added anywhere.

## 4. Operator reading guide (Windows host, read-only)

After the next Audit, open `B-git-readiness-wsl.result.json` (and `B-git-readiness.result.json` for the native side) and read `summary.diagnostics.status` and `summary.reasons`:

| Reason | Meaning | Operator action (yours, not the pipeline's) |
|---|---|---|
| `STATUS_UNREADABLE:TIMEOUT` | `git status` exceeded its budget; `diagnostics.status.elapsed_seconds` shows how long | Measure once with `--status-timeout-seconds 1800`; if it completes, the checkout is just slow over `/mnt/c`: run the stage phase from the WSL ext4 workspace (already the design) and treat the native result as the readiness evidence |
| `...:DUBIOUS_OWNERSHIP` | git refuses a repository owned by another user | Add that one path as a `safe.directory` for the WSL user only; do not use a wildcard |
| `...:INDEX_LOCKED` | another git process holds `.git/index.lock` | Find and finish that process; do not delete the lock while it runs |
| `...:INDEX_CORRUPT` / `REPOSITORY_CORRUPT` | the index or an object is damaged | Do not repair in place; create a fresh isolated checkout of the recorded commit |
| `...:FILESYSTEM_IO`, `NO_SPACE`, `PERMISSION_DENIED` | the volume refused the read | Fix the volume or permission; rerun Audit |
| `HEAD_UNREADABLE:<CLASS>` | `rev-parse HEAD` failed | Same class table |
| `...:GIT_EXIT_<n>` | unclassified; `diagnostics.failed_commands[].detail` has the bounded native text | Send that block back |

To measure without code, run on the WSL side (read-only, no index write): `git -C <repo> --no-optional-locks status --porcelain=v1 --untracked-files=no` timed with the shell's `time`. The fixed `git_readiness` is in the recovery checkout only after this change is merged and a cycle checkout of that commit is created.

## 5. Proof Before Change

| Field | Entry |
|---|---|
| Objective | Make the readiness probe truly read-only, bounded and specific, preserving every integrity check |
| Affected files | `ops/portable_pipeline/recovery_gate.py`, `ops/portable_pipeline/cli.py` (one optional argument), `tests/test_portable_git_readiness_diagnostics.py` (new), this document |
| Existing engine reused | `git_readiness`, `_git` (same contract), `materialize` untouched, CLI `_result` envelope |
| Evidence modification is required | Operator-reported `WSL_GIT_NOT_READY / STATUS_UNREADABLE` with no cause; source shows 120 s budget, discarded stderr, code 127 conflation; experiment shows index rewrite |
| Risk | LOW: ops-only Python, no Worker, no data schema, no workflow, no PowerShell change |
| Expected regression risk | Reason strings gain a `:<CLASS>` suffix. The Windows script matches only `OBJECTS_MISSING:*` by prefix and maps others to `GIT_<prefix before ':'>`, so `STATUS_UNREADABLE` still maps to `GIT_STATUS_UNREADABLE`; a test asserts this |
| Rollback | Revert this commit; the old `_git` contract was preserved so nothing else depends on the new core |

Blast radius: Files 4. Imports: `cli.py` (five lazy imports of `recovery_gate`) and `tests/test_portable_recovery_v3.py`; `_git` is used only inside `recovery_gate` itself (3-tuple unchanged). Routes: none. Dashboards: none. CI stages: none. Certification reports: none (`data/quality` untouched). APIs: none. Data schema: none. Workflows: none. Risk LOW.

## 6. Reuse Report

| Metric | Result |
|---|---|
| Existing engines reused | `git_readiness`, `_git`, `_result`, existing `Invoke-CliWsl` path |
| Routes extended / duplicated | 0 / 0 |
| New engines | 0 (helpers inside the existing module) |
| Duplicate engines or routes | 0 |
| Backward compatibility | PASS (`_git` 3-tuple, PowerShell script and pins unchanged) |
| Regression | portable suite 1264 pass, 7 skipped, 4 fail: the same 4 R10 Worker-parity guards that fail on clean main; new file 33 tests; regression 41/41; P33 WORLDWIDE_RELEASE, 0 blockers |
