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
| WSL2 distro with python3 ≥ 3.11, git ≥ 2.30, node 22, bash | `wsl.exe -- bash -lc 'python3 --version; git --version; node --version'` |
| Dependencies inside WSL as in workflow step 3 | `wsl.exe -- bash -lc 'cd <repo-in-wsl> && python3 -m pip install -r requirements.txt PyYAML==6.0.1 requests==2.34.2 feedparser==6.0.10'` |
| Full repository history for the independent CI gates | `git rev-parse --is-shallow-repository` → `false` |

## 1. Apply the integration bundle (credential-free; preserves all local commits)

```powershell
git -C $Repo bundle verify C:\cdb\handoff\cdb-claude-p0-portable-ci.bundle          # must print "... is okay"
Get-FileHash C:\cdb\handoff\cdb-claude-p0-portable-ci.bundle -Algorithm SHA256         # compare with SHA256SUMS.txt
git -C $Repo fetch C:\cdb\handoff\cdb-claude-p0-portable-ci.bundle 'refs/heads/p0/actions-exit-portable-pipeline-20261207:refs/heads/p0/actions-exit-portable-pipeline-20261207'
git -C $Repo log --oneline -12 p0/actions-exit-portable-pipeline-20261207                 # the commits listed in HANDOFF_MANIFEST.txt, in order
```

Nothing is merged or pushed by this. Review the branch, then decide. The same changes exist as `*.patch` (`git am`) if a bundle is inconvenient.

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

## 7. What to send back

`HANDOFF` findings as a list of: step, command, exit code, expected vs actual, and the evidence file paths/SHA-256. A step that fails is a finding, not a reason to edit the evidence,
the rules file, a gate or a test to make it pass.
