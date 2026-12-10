# P0 recovery procedure v3 (CDB-SAP-P0-R11-EMERGENCY-FINAL-V3, Article 24)

One versioned PowerShell script, four explicit modes: `ops/portable_pipeline/windows/Invoke-CdbRecovery.ps1` (script version **3.0.2**, SHA-256 `931161ee95e790aa399c6dba659b125d1d961ddb9a3e06d881f09b6e1bfe8005`; the v3.0.1 script, `23b4fa1e1361ada8a597cdf02c9fb6be030cfa2be7dafa3fb4a6d47934131bf4` at commit `4d950e360ec325ce33f350261e9f16675b213c1a`, is superseded by section 0.1; the v3.0.0 script, `6b1e2421c6d0c411546a907aacb7a9b8cf0e3e6e158d38c8d19e9bbf36cab932` at commit `c7a0e285ee4b84ebe9fcbb9575d8cbaf0bf7b446`, is superseded by the hotfix described in section 0 and is kept in history).

Owner of this document: Claude Code (repository side). Owner of execution: the authorized host operator. Owner of publication, role receipts, writer control, release grants, production deployment and authorized read-back: the protected publication authority (Codex). **Nothing in this procedure publishes, deploys, changes a production resource, creates or reads a credential value into evidence, or dispatches a GitHub Actions workflow.**

**Status (v3.0.2): v3.0.1 was run on the Windows host (operator-reported): the native fixture suite passed every scenario except one fixture-context defect (section 0.1), which v3.0.2 corrects. v3.0.2 passes all 87 native fixtures on PowerShell 7.6.11 (Linux) and is NOT YET RUN on the Windows host. The operator reports that a host Audit of v3.0.1 completed and wrote `audit.json` (section 0.1). v3.0.2 becomes host-verified only when `Test-CdbRecoveryNative.ps1` passes on the host and a v3.0.2 Audit completes there.**

**Status of v3.0.1 as originally written, kept for the record: native parse PASS and `RUNTIME_READY` were observed by the operator on the host for v3.0.0; the first native Audit of v3.0.0 failed (section 0); v3.0.1 corrects that defect and is TESTED OFFLINE ONLY (text-level structure tests, a Python contract model, and a PowerShell fixture script that has NOT yet been run). It becomes native-verified only when `Test-CdbRecoveryNative.ps1` passes on the host and a native Audit completes.**

**Original v3.0.0 status, kept for the record: IMPLEMENTED; decisions TESTED OFFLINE (executed Python under pytest); script STRUCTURE and its CONTRACT with the launcher TESTED OFFLINE (text-level); NOT NATIVELY PARSED; NOT RUN ON THE HOST.** The repository sandbox has no PowerShell and policy denies installing one, so the script has never been parsed or executed by a real `pwsh`. It is written in the same deliberately small language subset as v1 (ASCII, no `;` between statements, no here-strings, every native call followed by `$LASTEXITCODE`) and every decision that can cost a publication window or leak restricted intelligence lives in Python (`ops/portable_pipeline/recovery_gate.py`, `verify.py`) where it is executed by the tests. The first host run is the native verification, and the operator should expect to find a PowerShell-semantics defect the text-level tests cannot see.

**Do not run the v1 block (`docs/ops/P0_RECOVERY_EXECUTION_PROCEDURE.md`, phases A to K). It is deprecated by this document** (section 3).

## 0. v3.0.1 hotfix (native Audit defect of v3.0.0)

**Observed on the host (PowerShell 7.6.11, v3.0.0, source revision `c7a0e285ee4b84ebe9fcbb9575d8cbaf0bf7b446`):** native parse PASS; runtime environment `RUNTIME_READY`; Audit then reported `CLOCK_UNREADABLE` (the four clocks actually differed by about one second) and stopped with `The property 'UtcTicks' cannot be found on this object`, exit 1, no `audit.json`.

| # | Defect in v3.0.0 | Correction in v3.0.1 |
|---|---|---|
| 1 | `Invoke-Native` ran `& $Exe @Arguments 2>&1`: WSL configuration warnings on stderr were merged into the machine-readable value. | stdout is the value; stderr goes to its own file `<label>.stderr.log` (kept as diagnostic evidence), is scanned for the exact secret values (raw and NUL-stripped; a tainted file is removed) and is never parsed. NUL padding (UTF-16 text decoded as a single-byte code page) and CR are stripped. The native exit code and the pipeline contract-code pass-through are unchanged; the failure detail now names stdout and stderr separately. A failed launch is reported instead of crashing. New `-Soft` switch for callers that classify a failing code themselves. |
| 2 | `Test-Clocks` recorded `CLOCK_UNREADABLE` but, because Audit's `Block-Run` returns, continued into `$_.UtcTicks` on a null instant. | All four samples are read and validated before any property of any sample is touched. A clock sample is the ONE stdout line that is an exact `yyyy-MM-ddTHH:mm:ssZ` instant (strict `TryParseExact`; zero or several candidate lines, a non-zero exit code, a missing `Z`, an offset, fractional seconds or an impossible value are all unreadable). An invalid sample records `CLOCK_UNREADABLE` (and `facts.clock_check`), ends the phase and is never reported OK. Excessive skew records `CLOCK_SKEW` and likewise ends the phase. Tolerance (120 s) is unchanged. |
| 3 | In Prepare/Verify/Reconcile the gates must still stop. | Unchanged: `Block-Run` calls `Stop-Run` outside Audit, so an unreadable clock, skew or any other gate is a hard stop (exit 4) before any candidate is admitted. |
| 4 | Other machine-readable consumers shared the same defect class (`wslpath -a/-w`, `id -un`, `printenv HOME`, `python3 --version`, `node --version`, the Windows interpreter version, the `pgrep` detail). | Every consumer reads stdout only and accepts exactly one validated line, else a named blocker (`WSLPATH_UNREADABLE`, `WSL_USER_UNREADABLE`, `WSL_HOME_UNEXPECTED`, `WSL_PYTHON_UNREADABLE`, `WSL_NODE_UNREADABLE`, `WINDOWS_PYTHON_VERSION_UNREADABLE`); the phase ends before anything is built on the value. A missing `git` executable is the classified prerequisite `MISSING_ON_HOST`. |
| 5 | After `Block-Run` in Audit, phases B, C, D, F, G and H still ended with `Add-Phase ... 'OK'`. | Each phase records how many blockers existed on entry and is reported `NOT_PASSED` (never OK) if it added one. |
| 6 | A `Stop-Run` inside an Audit phase aborted the run: no `audit.json`. | Audit runs phase 0 and phases A-H through a guard: a controlled stop becomes a blocker, the phase is reported `ABORTED`, and Audit continues with the next phase (after an aborted initialization no later phase is trusted). An unexpected PowerShell error is a blocker `UNEXPECTED_ERROR_IN_PHASE_<x>` AND marks a script fault (exit 1, not 4). A `SECRET_IN_EVIDENCE` stop is never absorbed. `audit.json` is always written; the exit code is never 0 unless there is no blocker. |
| 7 | Audit readiness could be read as verified production admission. | `audit.json` has a `readiness` object: `scope = HOST_PREREQUISITES_ONLY`, `host_prerequisites_met`, `prepare_inputs_outstanding` (the authority inputs Prepare will additionally require: `AuthorityCallerPath`, `ExpectWorkerCommit`, `OperatorAcknowledgesAuthorityReady`), and `production_admission_verified`, `authority_receipts_verified`, `release_grant_verified`, `publication_authorized`, all `false`. Phase G is never plain `OK`: `NOT_INSPECTED`, `PARTIALLY_INSPECTED_ADMISSION_NOT_VERIFIED` or `INSPECTED_ADMISSION_NOT_VERIFIED`. The final Audit phase is `HOST_READY_FOR_PREPARE` only when no blocker exists and every authority input was supplied and inspected; otherwise `HOST_PREREQUISITES_MET_AUTHORITY_INPUTS_OUTSTANDING` (exit 0 still means only "no host blocker") or `NOT_READY`. The v3.0.0 keys `ready_for_prepare`, `blockers`, `facts` and the hand-over's `authority_readiness` keys are preserved (additive change). |

Verification. Offline: `tests/test_portable_recovery_v301.py` (text-level proof that each correction is present and ordered, plus a Python contract model of the clock-sample rule that takes its regular expression and format string from the script) and the unchanged v3.0.0 structural suite. **Native: `ops/portable_pipeline/windows/Test-CdbRecoveryNative.ps1` loads the real function definitions through the PowerShell parser and exercises them with real child processes that write stdout and stderr separately, with canned clock results (valid, warning next to a valid sample, empty, malformed, ambiguous, failed, all-unreadable, 60 s and 600 s skew), with the Prepare hard stops, and with Audit completion. v3.0.1 was written without PowerShell in the build environment and its first host run found the defect in section 0.1. v3.0.2 was run by the author on PowerShell 7.6.11 (Linux): 87 passed, 0 failed. It has NOT yet been run on the Windows host; run it there first.**

```powershell
$repo = 'C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM'
pwsh -NoProfile -File "$repo\ops\portable_pipeline\windows\Test-CdbRecoveryNative.ps1"    # expect: FIXTURES: passed <n>, FAILED: 0
```

## 0.1 v3.0.2 hotfix (native fixture defect of v3.0.1)

**Observed on the host (operator-reported; PowerShell 7.6.11, v3.0.1, `main` `4d950e360ec325ce33f350261e9f16675b213c1a`):** SHA-256 integrity, native process handling, stderr/stdout isolation, clock parsing, secret protection and guarded-phase handling PASSED. One scenario failed: `FAIL Invoke-Audit: audit.json is written when initialization aborts`, then `Test-CdbRecoveryNative.ps1:270 ... Cannot find ... audit.json` and `NATIVE_RECOVERY_FIXTURES_FAILED`. The fixture captured the exception in `$m` and never displayed it. **Also operator-reported: an actual host Audit of v3.0.1 completed and wrote `audit.json`** (clock synchronization PASS, runtime `RUNTIME_READY`, stage venv unchanged, writer exclusion CLEAR, protected caller integrity PASS, deployed Worker source parity PASS, one host blocker `WSL_GIT_NOT_READY` / `STATUS_UNREADABLE` that the operator is resolving separately, production health HTTP 503, paid and unpaid identities not supplied).

**Exposed exception (reproduced on PowerShell 7.6.11, Linux; the evidence directory was empty):** `Cannot bind argument to parameter 'LiteralPath' because it is an empty string.`

| # | Defect | Correction in v3.0.2 |
|---|---|---|
| 1 | **Root cause.** `$PSCommandPath` is EMPTY inside a function that was not created from the script file. The native fixture loads the real function definitions through the PowerShell parser and `[scriptblock]::Create`, and overrides `Initialize-Run` (the only place that set `script_sha256`) to abort. `Invoke-Audit` therefore reached its fallback `Get-FileHash -LiteralPath $PSCommandPath`, which threw before `Write-Json 'audit.json'`: no evidence document. | `$ScriptFile = $PSCommandPath` is read ONCE at script scope. New `Get-ScriptSha256` is the only place the script is hashed: it validates `$ScriptFile` (non-empty, an existing file) and otherwise stops with `SCRIPT_IDENTITY_UNREADABLE` (exit 4, a controlled stop). `Initialize-Run` and Audit's fallback both call it; no function reads `$PSCommandPath`. The fixture binds `$ScriptFile` to its `-ScriptPath` argument, loads the real helper, and asserts the recorded identity is the SHA-256 of the real script and is not the harness's own hash. |
| 2 | **Latent, same path.** Audit's identity fallback was outside every guard, so an unreadable script file would also have cost Audit its `audit.json`. | The fallback is guarded: an identity that cannot be established records `script_sha256 = UNAVAILABLE` (a marker, never a placeholder digest and never another file's hash), the blocker `SCRIPT_IDENTITY_UNREADABLE` and a `BLOCKED` phase entry; a controlled stop is exit 4, an unexpected error while hashing is also a script fault (exit 1); a `SECRET_IN_EVIDENCE` stop is never absorbed. `audit.json` is always written. Prepare, Verify and Reconcile run `Initialize-Run` unguarded: an unestablished identity still stops them at once (exit 4). |
| 3 | **Harness.** After a failed assertion the fixture read `audit.json` unconditionally under `$ErrorActionPreference = 'Stop'` and crashed, hiding the three following Audit scenarios (they share the same override and the same cause). Mutation testing of the new fixture found a second harness fault of the same kind (an unset variable under strict mode ended the run instead of failing the assertion); it is fixed. | `Assert-That` takes an optional detail that is printed on failure; every Audit scenario prints the captured exception (`exception=[...]`), the exit code and whether `audit.json` exists; `audit.json` is read through one guarded `Read-Audit`; per-scenario state is reset. The harness fails closed (exit 2) if a function it must test is missing. |

**Investigated and not defective:** generic-list-to-array conversion (`@($script:Aborts)` serialises as a JSON array even with one entry: asserted on the raw JSON), receipt serialization (`audit.json` is parsed and every readiness field asserted), and error propagation (a controlled stop is a blocker with exit 4; an unexpected error is a blocker `UNEXPECTED_ERROR_IN_PHASE_<x>` with exit 1; a `SECRET_IN_EVIDENCE` stop is never absorbed).

**Scope of the defect.** Run as an actual file, `Invoke-CdbRecovery.ps1` resolves `$PSCommandPath`, and the operator's host Audit of v3.0.1 completed (above). The author also ran v3.0.1 and v3.0.2 end to end in Audit mode on PowerShell 7.6.11 (Linux): both wrote `audit.json`, and v3.0.2 recorded its own digest. The failure was in the fixture's extraction context; v3.0.2 also closes the latent gap in row 2 and validates the identity path.

**Acceptance (each is an assertion in `Test-CdbRecoveryNative.ps1`):** initialization abort gives a valid `audit.json` and exit code 4; a missing recovery source gives the blocker `SCRIPT_IDENTITY_UNREADABLE`, exit code 4 and `audit.json`; an unexpected phase failure gives structured blocked evidence and exit code 1; a successful host Audit gives exit 0 with `production_admission_verified`, `authority_receipts_verified`, `release_grant_verified` and `publication_authorized` all `false`; secret-tainted evidence is refused and never written; Prepare keeps every hard stop (`Block-Run` still stops outside Audit; an unestablished identity is a hard stop in Prepare).

**Verification performed by the author.** PowerShell 7.6.11 (Linux): `Test-CdbRecoveryNative.ps1` **87 passed, 0 failed**. Self-proofs, on temporary copies of the script with the correction reverted: the v3.0.1 behaviour (helper reads `$PSCommandPath`, unguarded fallback) gives **64 passed, 23 failed**, shows the exception above and finishes without crashing; the same with Audit's guard kept gives **73 passed, 14 failed** (`audit.json` is still written, and the fixture still refuses the missing identity as a pass). `tests/test_portable_recovery_v302.py` holds the structural assertions and these native self-proofs. Digests: `Invoke-CdbRecovery.ps1` `931161ee95e790aa399c6dba659b125d1d961ddb9a3e06d881f09b6e1bfe8005`; `Test-CdbRecoveryNative.ps1` `875b87818bf530e24ec7036fbcfe0039f528f798ba81b5671934b82b40d4b930`. **Not performed: a run of the v3.0.2 files on the Windows host.** Nothing in this hotfix publishes, deploys, changes a production resource or claims protected admission.

```powershell
$repo = 'C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM'
pwsh -NoProfile -File "$repo\ops\portable_pipeline\windows\Test-CdbRecoveryNative.ps1"    # expect: FIXTURES: passed 87, FAILED: 0
```

## 1. Proof Before Change

| Field | Entry |
|---|---|
| Objective | Replace the v1 host procedure, which treats any HTTP 200 as health, infers writer exclusion from anonymous HTTP, hands over a slot and generation it did not execute, and cannot verify delivery now that restricted intelligence is (correctly) refused anonymously, with a corrected, identity-aware, idempotent procedure that separates observation from the one state-mutating command. |
| Affected files | NEW `ops/portable_pipeline/recovery_gate.py`, NEW `ops/portable_pipeline/windows/Invoke-CdbRecovery.ps1`, NEW `tests/test_portable_recovery_v3.py`, `tests/test_portable_recovery_v3_script.py`, `tests/test_portable_verify_identity.py`, NEW this document. EDITED (additive) `ops/portable_pipeline/cli.py` (5 new read-only sub-commands, `verify-published --credential-env`, one corrected summary filter), `ops/portable_pipeline/verify.py` (identity-aware fetch-back), `scripts/restricted_surface_verify.py` (authenticated freshness), `tests/test_restricted_surface_verify.py` (fixture + scenarios), `docs/ops/P0_RECOVERY_EXECUTION_PROCEDURE.md` (deprecation banner only). |
| Existing engine reused (called, not re-implemented) | `Fence`, `SlotLedger`, `admission.Ledger`/`confirm`/`verify_admission`, `holds.report`, `candidate.verify`, `evidence.self_check`, `state.StateStore`, `gateway_gate.deployed_parity` (the one parity rule), `local_factory.locking.FileLock` (the one lock), `restricted_surface_verify.py`, `Inspect-ProtectedAdmissionContract.ps1`, `Invoke-CdbPipeline.ps1`, `stage-venv`, `runtime-check`, `handoff-matrix`, `commercial-baseline`, `verify_customer_delivery.py`. |
| Evidence modification is required | Mandate Article 9 (J1-J4), 10, 11, 12, 13, 14, 24; the v1 defect table in section 3, each row traced to a line of v1 or to a run on the host. |
| Risk classification | **LOW.** No Worker, D1, KV, R2, auth, billing or workflow file changes. Every CLI addition is a new sub-command or a new optional flag; existing sub-commands keep their output (one exception, below). |
| Expected regression risk | `verify-published` previously treated every candidate file as public. Restricted paths now report `IDENTITY_PENDING` (exit 13) without an identity instead of `UNREACHABLE`/`MISSING_OR_BLOCKED`. That is the intended correction and no automated caller depended on the old value (the only callers are v1 phase K and the factory documentation). The `unmatched` list of its summary previously listed every status other than `MATCH`; it now lists those other than `MATCH`, `PROTECTED_MATCH` and `RETIRED_GONE` (without that correction a fully verified candidate would have listed its own protected files as unmatched). No automated caller exists: `verify-published` is referenced by `handoff.py` and `holds.py` as text and a step name, by v1 phase K, and by `FRESH_GENERATION_RUNBOOK.md` (a note is added there). |
| Rollback plan | Revert the commit. v1 stays in place, deprecated, and still passes its own test. Nothing on the host changes unless the operator runs Prepare (git objects, stage venv, state generation, candidate, reservation) or Reconcile (ledger); both are recoverable with the pipeline's existing `rollback-state`, `admission-resolve` and `hold-*` commands, which this script never calls. |

### Blast radius (nine dimensions)

| Dimension | Assessment |
|---|---|
| Files | Section 1 above. |
| Imports | `recovery_gate` is imported only by `cli.py` (lazily, inside the five new commands). `verify.py` is imported by `cli.py`, `admission.py` (`DEFAULT_SERVING_PATHS`, unchanged) and tests. |
| Routes | None. No Worker route is added, changed or called with new semantics. |
| Dashboards | None. |
| CI stages | None. No GitHub Actions workflow is added or edited. |
| Certification reports | None. `data/quality/*` untouched. |
| APIs | `/api/health` is only READ (exact route, paid identity, `private, no-store`). |
| Data schema | None. The admission ledger gains no key; `admission-confirm` is unchanged and called only by Reconcile. |
| Workflows | None. |
| Expected risk | LOW. |

## 2. The four modes

Run from a checkout of the reviewed revision. The script needs the v3 launcher sub-commands, so it first checks that this checkout has them (`TOOLS_TOO_OLD` otherwise, nothing changed). It never switches, resets, stashes, cleans or force-anything; the operator moves HEAD with a non-destructive command:

```powershell
git -C C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM fetch --no-tags origin cdb-procedure-v3
git -C C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM switch --detach <reviewed-40-hex-commit>
```

| Mode | Mutates | What it does | Exit |
|---|---|---|---|
| `Audit` | Only its own evidence directory `<DataRoot>\recovery\<stamp>-Audit` | Clocks, git readiness, stage runtime, preflight slot, identity-aware production observation, writer exclusion, authority readiness (what it can verify and an explicit list of what it cannot), host coordination. Collects EVERY blocker and writes `audit.json`. | 0 ready, 4 not |
| `Prepare` | Git object store (only the missing export objects), stage venv (if not ready), state generation, candidate, admission reservation | Repeats the Audit gates as hard stops, then one genuine cycle through the existing adapter, hand-over binding, candidate re-verification, a non-marking `verify-admission` dry run, `handoff-matrix`, `handoff.json`. **Never publishes.** | 10 `PREPARED_NOT_PUBLISHED` |
| `Verify` | Only its own evidence directory | Read-only, identity-aware post-publication verification. Writes `verify.json`. **Never records PUBLISHED.** | 0 `LIVE_VERIFIED_PAID`, 6 `SECURITY_FAIL`, else 13 |
| `Reconcile` | The local admission ledger (and says so before doing it) | The ONLY mode that runs `admission-confirm --outcome PUBLISHED`, idempotently, behind a typed confirmation of the reservation id, a fresh (30 min) Verify result bound to this hand-over and candidate with verdict `LIVE_VERIFIED_PAID`, the authority's publication receipt (bound by reservation and candidate identifiers and by SHA-256) and an `admission-status` read. | 0, or 11 on a recorded violation |

```powershell
$s = 'C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM\ops\portable_pipeline\windows\Invoke-CdbRecovery.ps1'
$c = '<the reviewed 40-hex commit that HEAD of the repository is on>'

# 1. Audit (read-only). Safe to run now; before the containment deployment it will report CONTAINMENT_NOT_VERIFIED, which is the truth.
pwsh -NoProfile -File $s -Mode Audit -Commit $c

# 2. Prepare: only after the Audit shows no blocker (audit.json ready_for_prepare = true; readiness.scope is HOST_PREREQUISITES_ONLY) AND the protected authority confirms it is staffed and ready NOW.
pwsh -NoProfile -File $s -Mode Prepare -Commit $c -ExpectWorkerCommit <from the authority's own deployment record> `
    -AuthorityCallerPath <exact path of the protected final-admission caller> -OperatorAcknowledgesAuthorityReady

# 3. After the protected authority reports that it published: Verify, then Reconcile.
pwsh -NoProfile -File $s -Mode Verify -HandoffFile <handoff.json> -HandoffSha256 <printed by Prepare>
pwsh -NoProfile -File $s -Mode Reconcile -HandoffFile <handoff.json> -HandoffSha256 <...> -VerifyEvidenceFile <verify.json> `
    -PublicationReceiptFile <the authority's receipt> -ConfirmReservation <the reservation id, typed>
```

### Credential custody

`CDB_VERIFY_PAID_KEY` (an approved paid customer key) and `CDB_VERIFY_UNPAID_KEY` (an approved registered-unpaid key) are read **only from the environment of the current terminal**, set from the protected custody without echo, and removed afterwards:

```powershell
$env:CDB_VERIFY_PAID_KEY = Read-Host 'paid probe key' -MaskInput
# ... run Audit / Verify ...
Remove-Item Env:CDB_VERIFY_PAID_KEY
```

The script has no credential parameter, puts no value on any command line, makes no HTTP request itself (the verifier and `verify-published` send the key only as a request header to the one allow-listed host), and scans every file it writes and every child's captured output for the exact value before keeping it (the evidence files the child tools write themselves are proven credential-free by `test_the_credential_value_is_never_serialised...` and `test_the_receipt_never_contains_a_credential_value`). If the value appears, the run stops with nothing written. No admin credential substitutes for a paid one, and administrative access is **not exercised here**: the verdict reports it as `NOT_RUN`.

## 3. Why v1 is deprecated (defect table)

| # | v1 defect | v3 correction | Executed proof |
|---|---|---|---|
| D1 | Health was "HTTP 200 on a route". Anonymous 200 now means either a public projection or a leak. | `restricted_surface_verify.py` is identity-aware: anonymous 401 is REQUIRED on restricted routes and never an availability failure; an anonymous 200 with restricted data is a security FAIL; the paid identity must receive the schema and a private, no-store response. | `test_restricted_surface_verify.py` (31) |
| D2 | Freshness was inferred anonymously (`/api/health`, public projection: no counts, no policy). | Authenticated freshness from the EXACT route `/api/health` with the paid identity: 200, not the public view, `status ok`, `intelligence.status fresh`, tz-aware `generated_at` inside the contract window, `advisory_count >= 1`, private. A stale 503 is a FAIL with its evidence kept. No key = `SKIPPED`, never "fresh". | `test_a_stale_503...`, `test_each_authenticated_freshness_defect_is_caught`, `test_without_a_paid_identity_freshness_is_SKIPPED...` |
| D3 | Phase A writer exclusion inferred from anonymous HTTP outcomes and a process list. | `writer-status`: native locks (probed without creating a lock file), fence, outstanding reservations, blocked slots, hold, interrupted transaction, serving pointer and an authenticated production generation newer than the local publication. Process scans remain as a second, non-authoritative signal; nothing is ever terminated. | `test_a_native_lock_held...`, `test_an_interrupted_transaction...`, `test_a_running_slot_under_a_held_native_lock...`, `test_an_authenticated_generation_newer...` |
| D4 | `$AuthorityReady = $true` treated as readiness. | What the host CAN verify (caller present, equals the recorded SHA-256 and parses; deployed Worker parity) is verified. The rest is listed as `ACKNOWLEDGED_NOT_VERIFIED` (operator availability, writer and target, role receipts, release grant, rollback, resource/financial evidence, production transaction state). `-OperatorAcknowledgesAuthorityReady` is an explicit acknowledgement and is recorded as such. | script structure test; `test_an_incorrect_deployed_revision...` |
| D5 | The candidate was verified at `api\feed.json` and bound to the PREFLIGHT slot. | The hand-over binds the slot, candidate, manifest SHA-256, admission evidence and generation the adapter EXECUTED; a slot rollover between preflight and execution is detected and recorded; an already-committed historical slot is never reused (`DUPLICATE` ingest is refused). | `test_slot_rollover_binds_the_EXECUTED_slot...`, `test_a_duplicate_ingest...` |
| D6 | Candidate expiry alone bounded the window. | The window is the earliest of candidate expiry (60 min), reservation expiry (30 min) and admission-evidence validity (15 min). A hand-over with fewer than `-MinWindowMinutes` (10) left is refused; an ended window is refused. | `test_a_window_that_has_ended...`, `test_an_expired_candidate...`, `test_the_window_is_the_earliest...` |
| D7 | Two different digests were conflated (the adapter reports the evidence FILE digest; the reservation anchors the digest embedded in the sealed evidence). | `bind_handoff` reads the evidence file, self-checks it, and binds each digest to its own counterpart. (Found while writing the v3 fixtures: a fixture that makes them equal hides the real binding.) | `test_the_admission_evidence_file_is_bound...`, `test_a_tampered_or_foreign_or_missing...` |
| D8 | Health generation was compared to build or commit time. | Compared to the served object the Worker actually reads (`api/v1/intel/latest.json`: its `generated_at` and valid-id item count). The freshness file stamp (`feed_manifest.json`) is a different object with different semantics and is recorded, never compared. | `test_the_served_generation_is_the_object_the_health_route_reads...` |
| D9 | `verify-published` assumed anonymous reads of every file. | Restricted candidate paths: anonymous 200 = `PROTECTED_EXPOSED` (body discarded, never compared), 401/403 = required, then an authenticated byte-for-byte read-back with the paid identity (`PROTECTED_MATCH`/`DIFFERENT`/`CREDENTIAL_REJECTED`); retired paths must be 410. The Python classification is pinned member-for-member to the Worker policy. | `test_portable_verify_identity.py` (13) |
| D10 | Observation and mutation shared a phase; a double confirmation was an error (`admission.confirm` pops the reservation). | Verify is read-only. Reconcile reads `admission-status` first: `CONSUMED` = reported and left alone; `OUTSTANDING` = confirm; a concurrent confirmation or a recorded violation is classified, never retried. | `test_a_reservation_is_outstanding_then_consumed_and_a_repeat...`, structure tests |
| D11 | Git: full-history traversal, untracked files blocked or ignored, TLS overrides invisible. | `git-readiness`: tracked and untracked inspection (untracked blocks only under execution paths; operator data elsewhere is reported and preserved), worktrees, effective TLS including inherited environment overrides, clone shape, and the MINIMUM object set (the commit's own tree minus `reports/`, never history). Retrieval is bounded batches; verification stays on; one per-command OpenSSL retry; nothing persisted. | `test_a_partial_clone_needs_only...`, `test_materialize_fetches_exactly...`, `test_a_partial_clone_retrieval_failure...`, TLS tests |
| D12 | Runtime was a version regex. | WSL user and HOME, Node major, `stage-venv --check-only`, `runtime-check` at THIS commit, and the Windows, WSL and both Python UTC clocks (tolerance 120 s, never changed by the script). | script structure tests; existing runtime tests |

## 4. Gate map

| Mandate item | Where it is implemented | Where it is proven |
|---|---|---|
| Art. 9 J1 route-specific identity | `scripts/restricted_surface_verify.py` (E, V1), `verify.py` | `test_restricted_surface_verify.py`, `test_portable_verify_identity.py` |
| Art. 9 J2 authenticated freshness, exact route | `verify_authenticated_freshness`; Verify V2 binds to the candidate's served object | `test_restricted_surface_verify.py`, `test_portable_recovery_v3.py` |
| Art. 9 J3 `verify-published` / `verify_customer_delivery.py` assumptions | `verify.py`; the delivery script is optional, advisory and cannot establish paid delivery (`-IncludeAnonymousProjectionProbe`) | `test_portable_verify_identity.py` |
| Art. 9 J4 observation vs mutation, idempotent confirm | Verify vs Reconcile; `admission-status` | `test_portable_recovery_v3.py`, `test_portable_recovery_v3_script.py` |
| Art. 10 Phase A | `writer-status`, Test-WriterExclusion | `test_portable_recovery_v3.py` |
| Art. 11 authority readiness | Test-AuthorityReadiness | script structure tests |
| Art. 12 git safety | `git-readiness`, Test-Git | `test_portable_recovery_v3.py` |
| Art. 13 runtime, clock, slot | Test-Clocks, Test-Runtime, Resolve-PreflightSlot, `bind_handoff` | `test_portable_recovery_v3.py` |
| Art. 14 tests and native-parse honesty | this document's status line | `test_portable_recovery_v3_script.py` (docstring states what it is not) |
| Art. 24 one versioned script, four modes, sanitized ledger | `Invoke-CdbRecovery.ps1`; `phases.json` (`cdb_recovery_ledger/1`), `audit.json`, `handoff.json` (`cdb_recovery_handoff/2`), `verify.json` (`cdb_recovery_verify/1`) | structure and contract tests |

### The fifteen scenarios

| # | Scenario | Executed test |
|---|---|---|
| 1 | Anonymous denial | `test_anonymous_refusal_of_restricted_files_is_required_and_is_identity_pending...`, `test_403_is_the_same_required_refusal_as_401`, `test_each_anonymous_weakness_is_caught` |
| 2 | Paid 200 | `test_policy_deployed_with_an_approved_paid_identity_verifies_real_schemas`, `test_an_approved_paid_identity_reads_the_restricted_files_back_byte_for_byte` |
| 3 | Anonymous restricted 200 rejected | `test_an_anonymous_200_on_a_restricted_path_fails_security...`, `test_the_current_audited_pre_policy_behaviour_is_NOT_verified` |
| 4 | Stale 503 | `test_a_stale_503_from_the_health_route_is_a_freshness_failure_with_its_evidence_kept` |
| 5 | Invalid credentials | `test_a_rejected_credential_is_reported_as_such...`, `test_a_credential_the_gateway_rejects_is_reported_as_rejected_not_missing` |
| 6 | Missing authenticated evidence | `test_without_a_paid_identity_freshness_is_SKIPPED_and_never_claimed`, `test_an_authenticated_generation_newer...` (anonymous projection is recorded as corroboration only) |
| 7 | Reservation reconciliation | `test_a_reservation_is_outstanding_then_consumed...`, `test_reconcile_is_gated_idempotent_and_orders_status_before_the_mutation` |
| 8 | Duplicate confirmation | `test_a_reservation_is_outstanding_then_consumed_and_a_repeat_confirmation_is_a_hold_not_a_noop` |
| 9 | Slot rollover | `test_slot_rollover_binds_the_EXECUTED_slot_never_the_preflight_slot` |
| 10 | Missing candidate digest | `test_a_missing_digest_is_refused` (candidate, stage evidence, admission evidence) |
| 11 | Expired candidate | `test_an_expired_candidate_is_refused_even_when_the_reservation_itself_is_still_open` |
| 12 | Incorrect deployed revision | `test_deployed_revision_parity_delegates_to_the_one_rule_and_reports_each_failure`, `test_an_incorrect_deployed_revision_is_judged_by_the_real_parity_rule` |
| 13 | Active writer | `test_a_native_lock_held_by_another_writer_blocks_and_the_probe_never_creates_a_lock` |
| 14 | Partial-clone retrieval failure | `test_a_partial_clone_retrieval_failure_is_reported_with_its_batch_and_nothing_is_persisted` |
| 15 | Failed prerequisites | Python side executed: `test_git_readiness_*`, `test_tracked_changes_block...`, `test_an_untracked_file_under_an_execution_path_blocks...`. PowerShell control flow (`Stop-Run`/`Block-Run`, `TOOLS_TOO_OLD`, `HEAD_NOT_THE_REQUESTED_COMMIT`) is covered **structurally only**, not executed. |

Mutation check performed while building the structure tests: twelve deliberately broken copies of the script (a dropped required flag, an unknown flag, `admission-confirm` inside Verify, remediation inside Audit, a lost `$LASTEXITCODE`, `;` chaining, a credential parameter, `git reset`, `-SkipCertificateCheck`, a recursive delete, `Stop-Process`, a renamed hand-over key) are each rejected by a test. The recursive delete was initially missed; the test was tightened until it was caught.

## 5. Exit codes

The script passes through the pipeline contract (`ops/portable_pipeline/exitcodes.py`): 0 OK, 2 USAGE, 3 LOCKED (a writer is active), 4 PREFLIGHT_BLOCKED, 7 INTEGRITY_FAILURE, 10 PREPARED_NOT_PUBLISHED, 11 ADMISSION_DENIED (a recorded violation or a denied confirmation), 12 PARTIAL_PUBLICATION, 13 VERIFICATION_FAILED, plus 6 (POLICY_VIOLATION) for `SECURITY_FAIL`. A native step that fails with a contract code passes that code through; anything else is 1. The hold codes (6, 7, 11, 12) are the factory job's; when the adapter returns one the script reads `hold-status` and stops.

## 6. What this procedure cannot establish

It cannot establish that the protected authority is ready, that a role receipt or release grant exists, that the production writer and target are correct, or that rollback is available (all `ACKNOWLEDGED_NOT_VERIFIED`, never fabricated). `LIVE_VERIFIED_PAID` is **not** `CUSTOMER ACCEPTED` (that needs approved identities exercised by their owners and the authority receipts) and certainly not `AUTONOMOUSLY CERTIFIED` (three consecutive unattended cycles). Verify says so in `not_established_here`.

Prepare cannot succeed until the protected authority has deployed the containment Worker, because admission refuses a checkout whose gateway sources differ from the deployed Worker's (`DEPLOYED_WORKER_PARITY_DIFFERS`). That is by design: containment precedes publication.

## 7. Known test-suite state at this revision

`tests/test_portable_*.py` + `tests/test_restricted_surface_verify.py`: 1204 passed, 2 skipped, 3 failed. The 3 failures (`test_this_branchs_worker_sources_equal_the_r10_main_commit_when_the_clone_holds_it`, `test_this_branch_touches_no_worker_commercial_asset_or_route_configuration`, `test_the_gateway_worker_source_used_by_the_gate_is_the_unmodified_r10_source`) are the Worker-pin tests: they fail identically on the containment commit this branch is built on, because that commit intentionally changes `workers/intel-gateway/src/`. They are NOT edited, skipped or re-pinned here; they pass again when the protected authority deploys the Worker and advances the parity reference.

## 8. Reuse Report

| Metric | Result |
|---|---|
| Existing engines reused (called, not re-implemented) | 15 (Proof table) |
| Existing API routes extended | 0 (no route involved) |
| Existing dashboards extended | 0 |
| New engines introduced | 1 read-only decision module, `recovery_gate.py`, justified by the gap analysis (no module answered "is another writer in the way", "is this reservation still outstanding", "does this hand-over bind what was executed"); it composes `Fence`, `SlotLedger`, `Ledger`, `holds`, `candidate`, `evidence`, `StateStore`, `FileLock` |
| Duplicate engines introduced | 0 |
| Duplicate routes introduced | 0 |
| Backward compatibility preserved | PASS (new sub-commands and an optional flag; one summary filter corrected, see the Proof table) |
| Certification chain intact | PASS (untouched) |
| Regression suite | portable family 1204 passed / 3 known pin failures (section 7) |
