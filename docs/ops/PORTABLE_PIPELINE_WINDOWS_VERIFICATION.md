# Windows host verification procedure (Codex)

Everything below is **NOT TESTED** — the repository side had no Windows host and no `pwsh`. Each step states the expected result; any deviation is a finding to send
back, not something to work around. No step publishes, uses a GitHub Action, or needs a credential other than the optional `NVD_API_KEY`.

Conventions: `$Repo` = the certified checkout (full history), `$State` = host state directory (single writer), `$Work` = workspaces/stage runs/logs,
`$Py` = Windows Python 3.11+. Run from `$Repo`.

## 0. Prerequisites

| Need | Check |
|---|---|
| PowerShell 7.2+ | `pwsh -NoProfile -Command '$PSVersionTable.PSVersion'` |
| Windows Python 3.11+ (stages 1–4, 9–10) | `& $Py --version` |
| Ingestion dependencies in that Windows venv (stages 1–4 run natively) | `& $Py -m pip install PyYAML requests feedparser==6.0.11`, then `& $Py -c "import feedparser; print(feedparser.__version__)"` must print `6.0.11`. **Python 3.13 or newer needs 6.0.11:** `feedparser==6.0.10` (the CI pin) imports the `cgi` module that Python 3.13 removed, `pip` still succeeds, and the ingestor then reports `feedparser not installed` and silently skips every RSS source |
| WSL2 distro with python3 ≥ 3.11, git ≥ 2.30, node 22, bash | `wsl.exe -- bash -lc 'python3 --version; git --version; node --version'` |
| Dependencies inside WSL as in workflow step 3 | `wsl.exe -- bash -lc 'cd <repo-in-wsl> && python3 -m pip install -r requirements.txt PyYAML==6.0.1 requests==2.34.2 feedparser==6.0.10'` |
| Full repository history for the independent CI gates | `git rev-parse --is-shallow-repository` → `false` |

## 1. Apply the integration bundle (credential-free; preserves all local commits)

**Current path: `main`.** The delivery was pushed to `main` as a linear replay (the repository ruleset forbids merge commits), so the commit ids differ from the bundle's; the content is identical (tree `c76bc57f7cef8ff38987d2dcf78a6df2de3bea8a` at `0a53e55b4ee70b144fbfd24f8ff948c801f94b96`). On a host without the previous delivery (prerequisite `8eb7f2c9f...` absent: `bundle verify` reports a missing prerequisite) use this, not the bundle:

```powershell
git status --short                                  # must print nothing; commit or stash your own work first (no reset, no clean)
git fetch origin main
git merge --ff-only origin/main                     # refuses unless a pure fast-forward
git sparse-checkout list                            # only if core.sparseCheckout is true: selftest and the native suites need ops, tests, docs, workers, config and scripts
git sparse-checkout add ops tests docs workers config scripts
```

The bundle below stays valid for hosts that already hold `8eb7f2c9f...` and have no GitHub access.

The current delivery is ONE incremental bundle, `cdb-claude-p0-gateway-recovery.bundle`, delivered with `SHA256SUMS.txt` and `HANDOFF_MANIFEST.txt` (commit ids, changed files, the SHA-256 of every
delivered file recomputed from the delivered bytes, and the measured test results). It supersedes the earlier bundles (`cdb-claude-p0-portable-ci`, `...-gateway-serving-gate`, `...-gateway-admission-gate`): it contains
everything they did, provided the two prerequisite commits are present. It carries no credential, no customer data, no private payload and no signing key.

Prerequisites (the bundle is incremental over exactly these two commits; `git bundle verify` fails if either is missing):

| Commit | Meaning |
|---|---|
| `8eb7f2c9f6300a7b0393245ce48a1e6f548e8223` | previous tip of `p0/actions-exit-portable-pipeline-20261207` (portable pipeline, NVD recovery, slots, reconciliation) |
| `91d4c53bc5fe53196277e133c18d8be02a8c0867` | R10 `main` (the protected commercial baseline; already on the host that deployed R10) |

```powershell
$Bundle = 'C:\cdb\handoff\cdb-claude-p0-gateway-recovery.bundle'
Get-FileHash -LiteralPath $Bundle -Algorithm SHA256                                     # must equal the line in SHA256SUMS.txt (case-insensitive)
git -C $Repo bundle verify $Bundle                                                      # must print "... is okay"; "missing prerequisite" => stop, see "Bounded recovery"
# Fetch into a NEW ref. Never into the existing branch, never forced: nothing already on the host is replaced.
git -C $Repo fetch $Bundle 'refs/heads/p0/actions-exit-portable-pipeline-20261207:refs/heads/p0/gateway-recovery-20261208'
git -C $Repo merge-base --is-ancestor 8eb7f2c9f6300a7b0393245ce48a1e6f548e8223 p0/gateway-recovery-20261208; $LASTEXITCODE   # 0
git -C $Repo merge-base --is-ancestor 91d4c53bc5fe53196277e133c18d8be02a8c0867 p0/gateway-recovery-20261208; $LASTEXITCODE   # 0
git -C $Repo rev-parse p0/gateway-recovery-20261208                                     # must equal "tip" in HANDOFF_MANIFEST.txt
git -C $Repo log --oneline 8eb7f2c9f6300a7b0393245ce48a1e6f548e8223..p0/gateway-recovery-20261208   # the commits in HANDOFF_MANIFEST.txt
git -C $Repo diff --stat 91d4c53bc5fe53196277e133c18d8be02a8c0867 p0/gateway-recovery-20261208 -- workers '*.html' config/commercial-contract.json config/environments.json   # must print nothing: no Worker, page or commercial contract differs from R10
```

Nothing is merged, checked out over a dirty tree, reset or pushed by this. Review the new ref, then decide how to adopt it (for example `git switch -c <name> p0/gateway-recovery-20261208`).

**Bounded recovery (at most one pass; each step has one meaning):**

1. `Get-FileHash` differs from `SHA256SUMS.txt` -> the file was damaged or replaced in transit. Do not apply it. Re-copy once; if it still differs, report both hashes and stop.
2. `bundle verify` reports a missing prerequisite -> run `git -C $Repo cat-file -t <sha>` for each of the two commits. A missing `91d4c53bc...` means the checkout is not the R10 host checkout: use the one that is. A missing `8eb7f2c9f...` means the previous delivery was never applied: apply the delivery whose manifest lists that commit as its tip first, then repeat this section once.
   Never `git reset --hard`, `git clean`, `git push --force`, or replace the worktree to make a prerequisite appear.
3. The checkout is shallow (`git rev-parse --is-shallow-repository` -> `true`) -> the bundle itself applies, but the independent CI gates and `git show <commit>:<file>` parity checks need history: `git -C $Repo fetch --unshallow` (read-only against the remote you already use; no credential is created) or use the full clone.
4. `fetch` refuses with "refusing to fetch into current branch" -> you named the checked-out branch; use the new ref above.
5. Anything else -> keep the output verbatim and report it; do not edit the bundle, the manifest or the repository to continue.

Windows-specific hazards, all pinned by tests or handled by the code: JSON written by this package is UTF-8 without a BOM; never redirect a command's output with `>` or `Out-File` in Windows PowerShell 5 / pwsh without `-Encoding utf8NoBOM`
(an object copy saved as UTF-16 is rejected as `ENCODING_UTF16_LOCAL_COPY`); use `--out` and `-OutDir` options instead of redirection. Keep the work, state and diagnostic directories OUTSIDE the repository and outside protected runtime
directories (the diagnostic refuses the repository, `%windir%`, `%ProgramFiles%`, `%ProgramFiles(x86)%` and `%ProgramData%`; keep every directory away from credential vaults, installed services and the signing identity yourself - the script cannot know where they are). Use an isolated virtual environment for Python (`py -3.11 -m venv C:\cdb\venv`) and the Node on `PATH` (18+); do not install packages
into the Python used by installed services.

## 2. Offline checks (expected: all exit 0)

```powershell
& $Py ops\portable_pipeline\launch.py selftest                                           # exit 0, "ok": true
& $Py ops\portable_pipeline\launch.py exit-codes                                         # 14 codes; hold_codes [6,7,11,12]
& $Py ops\portable_pipeline\launch.py stages-plan --repo $Repo --commit HEAD            # exit 0; counts RUN/PROTECTED_HANDOFF/HOST_REPLACED/PORTED/POST_PUBLICATION
& $Py ops\portable_pipeline\launch.py registry --repo $Repo --check-matrix docs\ops\WORKFLOW_COVERAGE_MATRIX.md   # exit 0, "ok": true
& $Py -m pytest tests\test_portable_stages.py tests\test_portable_windows_adapter.py -q  # all pass on Windows too; tests that need bash are skipped (os.name == 'nt')
```

## 3. The PowerShell adapter (first execution anywhere)

```powershell
# 3a. Parse check - must print 0 errors
pwsh -NoProfile -Command '$e=$null;$t=$null;[void][System.Management.Automation.Language.Parser]::ParseFile("ops\portable_pipeline\windows\Invoke-CdbPipeline.ps1",[ref]$t,[ref]$e);"parse errors: $($e.Count)";$e|%{$_.Message+" @"+$_.Extent.StartLineNumber}'
# 3b. Plan only (offline; touches no state): exit 0 and one JSON document on stdout
pwsh -NoProfile -File ops\portable_pipeline\windows\Invoke-CdbPipeline.ps1 -Repo $Repo -StateDir $State -WorkRoot $Work -PlanOnly
# 3c. Refusals (each must exit as stated, with no state created)
pwsh -NoProfile -File ops\portable_pipeline\windows\Invoke-CdbPipeline.ps1 -Repo $Repo -StateDir $State -WorkRoot $Work -Mode StaleBaselineObservation   # exit 6 OBSERVATION_UNAUTHORIZED
pwsh -NoProfile -File ops\portable_pipeline\windows\Invoke-CdbPipeline.ps1 -Repo $Repo -StateDir $State -WorkRoot $Work -AuthorizationRef x             # exit 2
```

If 3a reports errors, send the messages with line numbers; the script is ASCII and uses only PowerShell 7 syntax, but this is the first parse.

## 4. WSL hand-over of stages 5–8 (read-only plan, then one observation)

```powershell
wsl.exe -- python3 -B <repo-in-wsl>/ops/portable_pipeline/launch.py stages-plan --commit HEAD        # same counts as step 2
```

Then, **only with the owner's separate written authorization** (reference text goes in `-AuthorizationRef`, no secrets), one observation run over the current baseline:

```powershell
pwsh -NoProfile -File ops\portable_pipeline\windows\Invoke-CdbPipeline.ps1 -Repo $Repo -StateDir $State -WorkRoot $Work `
     -Mode StaleBaselineObservation -AuthorizationRef '<owner authorization reference>' -WslDistro <distro>
```

Expected: exit `10`, `reason OBSERVATION_RECORDED_NOT_PUBLISHABLE`, `published false`, no candidate, no admission. Send back
`$Work\stage-runs\<slot>-*\stage-evidence.json` and note: total `duration_s` versus `budget_minutes` (60) and `slots.build_deadline_minutes` (40); every step whose status is not `PASSED`
(the `failed_steps` list); `problems[]`; `warnings[]`; whether WSL path translation worked for `--state-dir` on a Windows drive (the fence lock lives there — if it misbehaves, put `$State` inside the WSL filesystem and
run the whole adapter with `-StagesHost Wsl` from there).

## 5. Fresh baseline (after your NVD backlog catch-up has converged and a generation exists)

```powershell
pwsh -NoProfile -File ops\portable_pipeline\windows\Invoke-CdbPipeline.ps1 -Repo $Repo -StateDir $State -WorkRoot $Work -WslDistro <distro>
```

Expected: exit `10` (`ADMITTED_NOT_PUBLISHED`), the JSON shows `candidate.path/id/manifest_sha256`, `candidate.publishable true`, `stages.status COMPLETE`, `admission.decision ALLOW` with a reservation.
HOLD exits (6, 7, 11, 12) create `$State\HOLD.json`; do not retry them automatically. Hand the candidate to the protected publication authority; after it publishes call
`admission-confirm`, then `verify-published` (stage 11), then your post-publication customer verification. **Do not treat exit 10 as published.**

## 6. Independent CI on the Windows host (inside WSL2)

```bash
python3 ops/independent_ci/launch.py plan --repo . --candidate origin/p0/publisher-customer-ready-convergence-20261207 --base origin/main
python3 ops/independent_ci/launch.py certify --repo . --candidate <sha> --base <sha> --out /var/cdb/ci-evidence/<sha12> --signing-key <key outside the repo>
python3 ops/independent_ci/launch.py verify --attestation /var/cdb/ci-evidence/<sha12>/attestation.json --repo . --evidence-dir /var/cdb/ci-evidence/<sha12> --expect-commit <sha>
```

Cloud result for PR #1161 (see `docs/ops/INDEPENDENT_CI_PR1161_RECORD.md`): `access_governance`, `gateway_js_sast`, `r2_finops_regression` PASSED, and
`intel_gateway_regression` PASSED when run alone (it needs the pinned commit `6ac0385d658035ec53b98b5476dbc7af30887426` fetched first and ~6 minutes
of an otherwise idle 16 GB host). `report_generator_regression` has no verdict: it downloads a Playwright browser, which the cloud blocks. Running the full
five-gate certification on this Windows host (WSL2) with network access is what turns "4 of 5 passed, 1 unverified" into a certifiable result.
Native Windows returns exit `25` by design; WSL2 or Linux only.

## 7. Archive reconciliation and serving verification (offline, read-only, credential-free)

Run on the Windows host with the real inputs. Nothing here fetches, publishes, signs or writes into the repository. Expected digests must come from the independent
record taken when the objects were retrieved (your existing OBJECT_HASHES step), **not** recomputed from the same files just before this run - a digest recomputed from the
file under test binds nothing.

```powershell
$Py = '<python 3.10+>'; $Repo = '<certified checkout>'; $In = '<read-only evidence directory>'
# 7a. canonical feed vs raw manifest vs persistent archive vs retention registry (the 118 / 4,866 / 14-missing question)
& $Py $Repo\ops\portable_pipeline\launch.py reconcile-archive --repo $Repo `
  --canonical $In\api\feed.json --raw-manifest $In\raw\feed_manifest.json --retention-registry $In\intelligence_repository\intel_retention_registry.json `
  --expect-sha256 canonical=<64-hex> --expect-sha256 raw-manifest=<64-hex> --expect-sha256 retention-registry=<64-hex> `
  --out $In\reconcile_report.json
# add every archive file that holds payloads:  --archive <file> --expect-sha256 archive:<file name>=<64-hex>
# 7b. the four served surfaces (paid surfaces are local snapshots you already hold; no token is read or needed)
& $Py $Repo\ops\portable_pipeline\launch.py verify-serving --repo $Repo --canonical $In\api\feed.json `
  --surface latest=$In\latest.json --surface pro=$In\latest_pro.json --surface apex=$In\apex.json --surface top10=$In\top10.json `
  --candidate <verified candidate dir>   # or: --expect-sha256 NAME=<64-hex> for each of canonical, latest, pro, apex, top10
```

Exit `0` = certified; `10` = valid but not certified (read `summary.certification_blockers`); `6` = TLP/retention policy violation; `7` = integrity failure (missing/changed/ambiguous
record, hash mismatch, cross-generation snapshots); `2` = unusable input or malformed digest. Add `--require-certification` to make exit `10` fail with `7`.

Report back for 7a: `verdict`, `certification_blockers`, `provenance_counts`, `retention_bound_only.count`, `reject_reason_counts`, `unclassified_differences`, `input_hashes` statuses. If the 14
records come back `RETENTION_BOUND`, that is *retained, payload unproven*: supply the archive file that holds them and re-run before treating the payloads as verified. Do not edit a
record, the registry or the evidence to change the verdict.

## 8. R10 commercial baseline guard (before ANY deployment or publication)

The showcase Worker is deployed from this Windows host, outside the repository. Before the R10.2 runner (or any later Wrangler deploy) uses a commit or asset directory, and before a candidate
is admitted, prove it does not regress the protected commercial baseline. Read-only; deploys and publishes nothing.

```powershell
& $Py $Repo\ops\portable_pipeline\launch.py commercial-baseline --repo $Repo --commit <the commit the deploy is cut from>        # exit 0 required (all eight assets present and approved)
& $Py $Repo\ops\portable_pipeline\launch.py commercial-baseline --tree <wrangler asset directory> --require-all                  # exit 0 required
& $Py $Repo\ops\portable_pipeline\launch.py commercial-baseline --tree <candidate dir>\payload                                  # exit 0 required (absent assets are fine for a candidate)
```

Expected for the `p0/actions-exit-portable-pipeline-20261207` branch **before** R10 main is merged into it: exit `6` (seven regressed assets, `public.html` absent) - that is correct and means
"do not deploy from this commit". Expected for `91d4c53bc5fe53196277e133c18d8be02a8c0867` and for this branch after R10 main is merged: exit `0`, `checked: 8`.
Do not edit the approved table, an asset or the evidence to turn exit 6 into 0; a legitimate commercial change needs its own reviewed approval.

## 9. Gateway serving gate (the P0 HTTP 503): would the Worker serve these bytes?

`verify-serving` now also runs the gateway Worker's **own** predicates (real Node execution of `freshness-contract.js`, `stale-feed-policy.js`, `intel-static-proxy.js` and the existing
`scripts/p0_r2_public_feed_diagnostic.mjs`). Node 18+ must be on `PATH` (or pass `--node <path>`); without it the verdict is `DIAGNOSTIC_NOT_CERTIFIED` with `GATEWAY_PREDICATE_UNEVALUATED`.
Read-only, no network, no credential (the adapter runs with a scrubbed environment).

```powershell
# 9a. certification of a prepared candidate now includes "the Worker would serve it" (use --now = the intended publication time, not a stale one)
& $Py $Repo\ops\portable_pipeline\launch.py verify-serving --repo $Repo --canonical <candidate>\payload\api\feed.json --candidate <candidate> `
  --surface latest=<candidate>\payload\api\v1\intel\latest.json --surface pro=<candidate>\payload\api\v1\intel\latest_pro.json `
  --surface apex=<candidate>\payload\api\v1\intel\apex.json --surface top10=<candidate>\payload\api\v1\intel\top10.json --require-certification
# 9b. diagnose the CURRENT production object (download api/v1/intel/latest.json to a protected temp file with an authorised credential OUTSIDE this process; delete it afterwards)
node $Repo\ops\portable_pipeline\gateway_gate.mjs --now-ms ([DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()) --surface latest=<temp>\latest.json
```

Exit codes for 9a: `0` certified; `6` a surface carries a label the Worker refuses (`GATEWAY_TLP_UNVERIFIED`); `7` the Worker would refuse for freshness/structure/count/ids or the bytes
are unreadable (`GATEWAY_NOT_SERVABLE`) or the publication standard fails; `10` (`7` with `--require-certification`) Worker evidence missing. 9b always exits `0` when it ran; read
`surfaces.latest.status/reason/gate` and `health`. Send back the JSON (it contains reason codes, counts and ages only - no advisory content, ids, URLs or paths).

### 9c. Admission now runs the same gate (default deny)

`admit` evaluates the candidate's own `api/v1/intel/latest.json` (required) and `latest_pro.json` / `apex.json` / `top10.json` (when shipped) with the Worker's predicates at the admission instant.
A candidate the Worker would answer with HTTP 503 is denied (exit `11`, HOLD) before a reservation exists; Node missing is also a denial.

```powershell
& $Py $Repo\ops\portable_pipeline\launch.py admit --candidate <candidate> --state-dir $State --workspace $Ws --expect-slot <slot> --reserve [--node <path to node.exe>]
```

Read `worker_gate` in the JSON: `roles.<role>.http_status/gate/reason`, `absent_roles`, `evaluated`, `unavailable_reason`, and `worker_sources` (SHA-256 of the Worker modules that defined the verdict - compare
with the commit deployed to `cdb-intel-gateway`). Reasons you may see: `WORKER_GATE_NOT_IN_CANDIDATE:latest`, `WORKER_WOULD_REFUSE:<role>:<worker reason>`, `WORKER_GATE_PUBLICATION_STANDARD:<family>`,
`WORKER_GATE_UNEVALUATED:<reason>`. Do not weaken a validator to turn a denial into an admission; regenerate the generation.

## 10. What to send back

`HANDOFF` findings as a list of: step, command, exit code, expected vs actual, and the evidence file paths/SHA-256. A step that fails is a finding, not a reason to edit the evidence,
the rules file, a gate or a test to make it pass.

## 11. Native regression commands (PowerShell 7, Windows Python in an isolated venv, Windows Node) - run after applying the bundle

Nothing here needs a credential, a network connection to production, or WSL. Run from `$Repo` on the new ref. Record the real counts; the cloud-measured baseline is in `PORTABLE_PIPELINE_CODEX_HANDOFF.md` section 20.

```powershell
# Portable pipeline family (explicit file list: a whole-directory `pytest tests` aborts at collection on a pre-existing, unrelated import).
$Files = @(Get-ChildItem -LiteralPath tests -Filter 'test_portable_*.py' | ForEach-Object { $_.FullName })
& $Py -m pytest -q --strict-markers -p no:cacheprovider @Files
# Gateway Worker suite (auth, entitlements, tenants, freshness, TLP; real Node). Cloud baseline: 1253 tests, 1252 pass, 1 pre-existing failure (section 20.1).
# It MUST run from workers\intel-gateway: three contract tests read src\index.js relative to the working directory (from anywhere else they fail with ENOENT: measured 1241 tests / 4 failures - not a regression, a wrong directory).
Push-Location (Join-Path $Repo 'workers\intel-gateway')
try {
    $Js = @(Get-ChildItem -LiteralPath 'src\__tests__' -File | Where-Object { $_.Name -match '\.test\.(js|mjs)$' } | ForEach-Object { Join-Path 'src\__tests__' $_.Name })
    node --test --test-reporter=tap @Js
} finally { Pop-Location }
# Repository gates
& $Py scripts\regression_tests.py                                        # cloud baseline: 41/41 PASS
& $Py ops\portable_pipeline\launch.py commercial-baseline --repo $Repo --commit HEAD   # R10_BASELINE_INTACT, exit 0
```

Native Windows differences that are expected and not defects: tests that need `bash` are skipped (`os.name == 'nt'`); the PowerShell adapters are exercised only by their static contract tests in the cloud, so **this section is the first time they run** -
parse both scripts (`Invoke-CdbPipeline.ps1`, `Invoke-CdbGatewayDiagnostic.ps1`) with the parser one-liner in section 3a and report any error with its line number. Running these suites rewrites two tracked data files
(`data/health/report_continuity_barrier.json`, `data/quality/intel_quality_report.json`) and `scripts/p33_production_certification.py` rewrites `data/quality/p33_certification_report.json`; restore them with
`git checkout -- <file>` and do not commit them.

The ordered recovery procedure that follows a green run of this section is `docs/ops/CODEX_EXECUTION_PROMPT.md`.
