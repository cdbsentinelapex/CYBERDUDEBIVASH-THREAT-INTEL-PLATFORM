# Protected publication authority activation: readiness contract, receipt template and exact Prepare commands (R13 recovery commit)

Owner of this document: Claude Code (repository side). Owner of every protected action named below: the protected publication authority (Codex) and the owner. **Nothing here publishes, deploys, purges, changes authority state, creates a credential, reads a secret value or dispatches a GitHub Actions workflow.** It records what was observed, what is still unproven, and the exact operator and authority steps that remain.

Status vocabulary: IMPLEMENTED, TESTED, MERGED, DEPLOYED, VERIFIED (observed in production). `ACKNOWLEDGED_NOT_VERIFIED` means the recovery script records a protected item as the authority's responsibility and never proves it.

## 1. Proof Before Change and blast radius

| Field | Entry |
|---|---|
| Objective | Give the operator and the authority one exact, ordered, secret-free path from `deny_all` to `Invoke-CdbRecovery.ps1 -Mode Prepare`, and a receipt contract the authority fills in. |
| Affected files | This document only. No code, workflow, Worker, pin or script is changed. |
| Existing engine reused | `Invoke-CdbRecovery.ps1` (v3.0.2, digest-pinned), `deployment-parity` / `gateway_gate.deployed_parity`, `restricted_surface_verify.py`, `POST /api/admin/keys` (existing admin mechanism). None re-implemented. |
| Evidence the change is required | The owner's activation mandate asks for exact local commands and a protected readiness receipt. `FRESH_GENERATION_HANDOFF_V302_20261210.md` step 1 hard-codes the pre-R12 Worker commit and gateway tree (section 3 below), so it would stop falsely against the deployed Worker. |
| Risk / regression | LOW. Documentation only; no import, route, dashboard, CI stage, certification report, API, schema or workflow touches it. |
| Rollback | Revert this one file. |

## 2. What was observed (evidence ladder)

| Item | State | Evidence and limit |
|---|---|---|
| Deployed Worker commit | **VERIFIED publicly, not against the authority's receipt** | Anonymous `GET /api/health/live` at 2026-12-11T05:27Z returned `deploy_commit_sha` `ac4cadcbc63f6a8eab616c1eaf6bd6e8f6a7e2a4`, `version` 201.0, `Cache-Control: no-store`. This agrees with the commit you gave. The authority's release receipt remains the authoritative record. |
| Gateway source parity | **TESTED (read-only, in a clean clone)** | `git rev-parse <commit>:workers/intel-gateway` is `fb97c068e727ab0e4bc4a2807a6c2ef367670845` at both `ac4cadcb` and the recovery commit `98ded50e`; `ac4cadcb` is an ancestor of `98ded50e`; the two later commits (#1179, #1180) touch no file under `workers/`. `portable_pipeline deployment-parity --expect-worker-commit ac4cadcb…` returned `DEPLOYMENT_PARITY_HOLDS`, `differing` empty, `unverifiable` empty. |
| Anonymous restricted-surface boundary | **VERIFIED (anonymous only)** | `scripts/restricted_surface_verify.py` with no credential: 68 PASS, 0 FAIL, 94 SKIPPED, verdict `ANONYMOUS_BOUNDARY_VERIFIED_ONLY`. Paid and unpaid behaviour was **not** exercised. |
| Customer delivery | **NOT VERIFIED; production is still stale** | Anonymous `GET /api/health` (public projection): `status` degraded, `reason` `intelligence_stale`, `generated_at` 2026-12-07T02:19:14Z, `age_seconds` 356825 at observation, against a 6 h maximum. Nothing fresh has been published. |
| Authority state `deny_all`, `release_authorized: false` | **Given by the owner; not inspected** | The authority state files are on the Windows host and no host folder is attached to this session. They are not in this repository. `deny_all` is the correct default-deny state and is not changed or worked around here. |
| Host Audit PASS, 87/87 native fixtures | **Given by the owner; not independently verified** | The Windows scripts are byte-identical at `98ded50e` to the reviewed v3.0.2 files (section 5, step A2). |
| Signing custody, exclusive writer control, resource admission, role receipts, release grant, rollback availability | **UNVERIFIED by construction** | The authority contract is not in this repository (`PORTABLE_PIPELINE_CODEX_HANDOFF.md` section 17; `handoff.py` rows `protected.*`). Only the authority can produce these. See section 6. |
| Verification identities | **NOT PROVISIONED; I hold neither key** | Section 4. |

## 3. Corrections to the V3.0.2 handoff values (do not copy its Step 1 constants)

| Item | V3.0.2 handoff (pre-R12) | Use now |
|---|---|---|
| Worker commit `$worker` | `4d950e360ec325ce33f350261e9f16675b213c1a` | `ac4cadcbc63f6a8eab616c1eaf6bd6e8f6a7e2a4` (confirm against the authority's release receipt) |
| Preparation commit `$prep` | "origin/main that contains v3.0.2" | `98ded50e0bf1ecadf28f0e4421aff276a61b924c` (pinned; does not move) |
| Expected `workers/intel-gateway` tree | `a52abfb92146eb932b054e061a99e5bf7ccd6378` (that was the tree at `4d950e36`) | `fb97c068e727ab0e4bc4a2807a6c2ef367670845` |
| Sync check | `origin/main == $prep` | `$prep` is an ancestor of `origin/main`. This document's own merge advances `main`; the pin must not. Prepare runs from a detached checkout of exactly `$prep`. |

Run verbatim, the old Step 1 throws "Worker tree differs from the deployed Worker" against the deployed R12 Worker. That is a stale constant in the procedure, not a defect in the Worker or the script. The Worker-parity pins in `commercial_baseline.py` are the R10 identity and are intentionally unchanged (not advanced before a verified deployment).

## 4. The two first-party verification identities

The restricted-surface policy (version 1.2.0) is **tier-based**: `isPaidEntitled` is true only for tier PRO, ENTERPRISE or MSSP with a key; a FREE key is registered-unpaid and receives `403 entitlement_required`; anonymous receives `401 authentication_required`; **an admin secret is not an entitlement**.

| Identity | Required behaviour | Existing mechanism | Who may do it |
|---|---|---|---|
| paid-entitled (`CDB_VERIFY_PAID_KEY`) | 200 on every restricted route; used for authenticated paid read-back | Either a genuine paid subscription (Razorpay/Gumroad/enterprise PO via the revenue engine), or an operator-issued verification key through `POST /api/admin/keys` with tier `PRO` | Protected operator holding the admin secret. **Owner decision needed (OD-8):** whether an operator-issued PRO verification key counts as "paid-entitled" for acceptance. It satisfies the Worker's tier predicate; it is not a sale and must never be recorded as revenue or payment evidence. |
| registered-unpaid (`CDB_VERIFY_UNPAID_KEY`) | 403 `entitlement_required` on every restricted route | `POST /api/admin/keys` with tier `FREE` (a registered key with no entitlement) | Protected operator |

Both keys are dedicated to verification (own `customer_id`, own label), short-lived (`expires_in_days`), revocable (`PATCH /api/admin/keys/{key}/status`, `DELETE /api/admin/keys/{key}`), and the creation is audit-logged by the Worker (`api_key_created`). I do not hold the admin secret and must not be given it in chat. The operator runs this in its own PowerShell 7 terminal; the admin secret and both returned keys stay in process memory and are never printed or placed on a command line:

```powershell
$base = 'https://intel.cyberdudebivash.com'
$adm  = Read-Host 'admin secret (protected custody)' -MaskInput
$new  = {
    param($tier, $id)
    $body = @{ tier = $tier; customer_id = $id; label = 'first-party release verification'; expires_in_days = 7 } | ConvertTo-Json -Compress
    Invoke-RestMethod -Method Post -Uri "$base/api/admin/keys" -Headers @{ 'X-Admin-Key' = $adm } -ContentType 'application/json' -Body $body
}
$p = & $new 'PRO'  'cdb-first-party-verify-paid'
$u = & $new 'FREE' 'cdb-first-party-verify-unpaid'
$adm = $null
if ($p.tier -ne 'PRO' -or $u.tier -ne 'FREE') { throw 'unexpected tier returned: stop and revoke both keys' }
$env:CDB_VERIFY_PAID_KEY = $p.key; $env:CDB_VERIFY_UNPAID_KEY = $u.key
'paid   expires ' + $p.expires_at + ' (' + $p.key.Substring(0, 8) + '...)'
'unpaid expires ' + $u.expires_at + ' (' + $u.key.Substring(0, 9) + '...)'
# Move both values into the protected custody store the owner uses for first-party secrets NOW; the environment variables die with this terminal.
$p = $null; $u = $null
```

Stop and escalate rather than retry if the call returns anything other than 201 (a 503 `Strong consistency authority unavailable` means no key was created). The first anonymous-then-keyed check is `scripts/restricted_surface_verify.py` (section 5, step E1), which fails if either identity behaves wrongly.

## 5. Exact commands

All commands are PowerShell 7.2+ on the Windows host, from a terminal that is **not** elevated unless the host already requires it. Nothing here cleans, resets, stashes, forces or retries.

**Step A1 - Values, then synchronize to the pinned commit and prove Worker-tree parity** (read-only except a non-destructive detached switch; it refuses to run over local changes):

```powershell
$repo   = 'C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM'
$script = Join-Path $repo 'ops\portable_pipeline\windows\Invoke-CdbRecovery.ps1'
$native = Join-Path $repo 'ops\portable_pipeline\windows\Test-CdbRecoveryNative.ps1'
$prep   = '98ded50e0bf1ecadf28f0e4421aff276a61b924c'
$worker = 'ac4cadcbc63f6a8eab616c1eaf6bd6e8f6a7e2a4'   # confirm against the authority's release receipt, never from this machine
$tree   = 'fb97c068e727ab0e4bc4a2807a6c2ef367670845'
$caller = 'REQUIRED: exact path of Invoke-SentinelApexFinalAdmission.ps1, given by the protected operator'
if (-not (Test-Path -LiteralPath $caller -PathType Leaf)) { throw 'the protected caller path is not a file: do not guess it' }
git -C $repo fetch --no-tags origin main;                       if ($LASTEXITCODE -ne 0) { throw 'fetch failed' }
git -C $repo merge-base --is-ancestor $prep origin/main;        if ($LASTEXITCODE -ne 0) { throw 'the pinned commit is not on origin/main' }
if (@(git -C $repo status --porcelain).Count -ne 0) { throw 'the working tree has changes: resolve them yourself; this procedure never cleans' }
git -C $repo switch --detach $prep;                             if ($LASTEXITCODE -ne 0) { throw 'switch failed' }
if ((git -C $repo rev-parse HEAD).Trim() -ne $prep) { throw 'HEAD is not the pinned commit' }
$treePrep = (git -C $repo rev-parse "${prep}:workers/intel-gateway").Trim()
$treeLive = (git -C $repo rev-parse "${worker}:workers/intel-gateway").Trim()
'tree at preparation commit: ' + $treePrep; 'tree at deployed commit:    ' + $treeLive
if (($treePrep -ne $treeLive) -or ($treeLive -ne $tree)) { throw 'Worker tree differs from the deployed Worker: STOP and report both ids; do not prepare' }
```

**Step A2 - Script identity and native fixtures** (a digest mismatch means the reviewed files are not what is on disk; stop):

```powershell
(Get-FileHash -LiteralPath $script -Algorithm SHA256).Hash.ToLowerInvariant()   # expect 931161ee95e790aa399c6dba659b125d1d961ddb9a3e06d881f09b6e1bfe8005
(Get-FileHash -LiteralPath $native -Algorithm SHA256).Hash.ToLowerInvariant()   # expect 875b87818bf530e24ec7036fbcfe0039f528f798ba81b5671934b82b40d4b930
pwsh -NoProfile -File $native                                                   # expect: FIXTURES: passed 87, FAILED: 0   (exit 0)
if ($LASTEXITCODE -ne 0) { throw 'native fixtures failed: do not run Audit or Prepare; report the FAIL lines and their detail text' }
```

**Step A3 - Audit on the new source** (read-only; host prerequisites only; keys optional here and only from this terminal's environment):

```powershell
pwsh -NoProfile -File $script -Mode Audit -Commit $prep -ExpectWorkerCommit $worker -AuthorityCallerPath $caller
$auditExit = $LASTEXITCODE
$audit = Get-ChildItem (Join-Path 'C:\CDB\factory-live\portable' 'recovery') -Directory | Where-Object Name -like '*-Audit' | Sort-Object Name | Select-Object -Last 1
$a = Get-Content -Raw -LiteralPath (Join-Path $audit.FullName 'audit.json') | ConvertFrom-Json -Depth 32
'exit ' + $auditExit + '; ready_for_prepare=' + $a.ready_for_prepare + '; blockers=[' + (@($a.blockers) -join ', ') + ']; scope=' + $a.readiness.scope
```

Proceed only when `ready_for_prepare` is `True` and `blockers` is empty. Audit exit 0 does **not** verify admission, role receipts, a release grant or publication authorization.

**Step B - Protected authority (not runnable by this repository).** The authority, in its own change record, performs the transition and produces the receipt in section 6. At minimum: (1) moves its authority state from `deny_all` to a scoped, time-boxed release mode (an owner or authority action; nobody else edits it, and no one flips `release_authorized` by hand); (2) confirms exclusive writer control and that the other writers listed in `PORTABLE_PIPELINE_CODEX_HANDOFF.md` section 17.5 stay disabled; (3) confirms signing custody, resource admission and role receipts; (4) records its own deployed-Worker commit; (5) confirms the operator is staffed now. The grant is bound to the reserved slot only after Prepare creates the reservation (Phase 2 of the receipt).

**Step C - Prepare, only after the Phase 1 receipt is signed and its `valid_until_utc` is in the future.** Prepare mutates the git object store, stage venv, state generation, candidate and admission reservation. It never publishes. Evidence lasts 15 minutes by default and the reservation 30, so run it only while the authority is staffed; **do not run Prepare while the authority is still `deny_all`**: it would produce a candidate that cannot be published and a window that lapses.

```powershell
if ((Read-Host 'Type YES only if the protected authority has delivered a signed Phase 1 readiness receipt that is valid NOW') -cne 'YES') { throw 'authority readiness not confirmed: Prepare is not run' }
pwsh -NoProfile -File $script -Mode Prepare -Commit $prep -ExpectWorkerCommit $worker -AuthorityCallerPath $caller -OperatorAcknowledgesAuthorityReady
$prepareExit = $LASTEXITCODE      # 10 = PREPARED_NOT_PUBLISHED. Anything else is a stop: read the named reason, change nothing by hand.
```

**Step D - Hand over** exactly the values Prepare printed and `handoff.json` holds (hand-over file path and SHA-256, candidate path, admission evidence path and SHA-256, reservation id, `evidence_valid_until`). The authority starts at `verify-admission` (marking) with its own deployed-Worker commit, must not re-run `admit --reserve` for the slot, writes only after exit 0, then reports `admission-confirm` as `PUBLISHED`, `FAILED` or `PARTIAL`, does the targeted purge from `CACHE_PURGE_INVENTORY_20261210.md` section 3 and returns its publication receipt. A lapsed window is a rerun of Prepare, never a reuse.

**Step E1 - Verification (read-only, identity-aware), after the authority reports publication.** Set the two keys from custody into this terminal (never as parameters), then:

```powershell
$env:CDB_VERIFY_PAID_KEY = Read-Host 'paid probe key' -MaskInput; $env:CDB_VERIFY_UNPAID_KEY = Read-Host 'unpaid probe key' -MaskInput
$handoff = 'REQUIRED: the handoff.json path printed by Prepare'; $handoffSha = 'REQUIRED: the SHA-256 printed by Prepare'
pwsh -NoProfile -File $script -Mode Verify -HandoffFile $handoff -HandoffSha256 $handoffSha
$verifyExit = $LASTEXITCODE       # 0 = LIVE_VERIFIED_PAID; 6 = SECURITY_FAIL (restricted content reachable: HOLD and escalate); 13 = verification failed
Remove-Item Env:CDB_VERIFY_PAID_KEY, Env:CDB_VERIFY_UNPAID_KEY -ErrorAction SilentlyContinue
```

**Step E2 - Reconcile** (the only mode that records PUBLISHED; it needs the authority's publication receipt and a typed reservation id):

```powershell
if ($verifyExit -eq 0) {
    $verifyFile = 'REQUIRED: verify.json path printed by Verify'; $receipt = 'REQUIRED: the authority publication receipt file'
    pwsh -NoProfile -File $script -Mode Reconcile -HandoffFile $handoff -HandoffSha256 $handoffSha -VerifyEvidenceFile $verifyFile -PublicationReceiptFile $receipt -ConfirmReservation (Read-Host 'type the reservation id')
}
```

Acceptance for customers needs more than the exit code: an authenticated paid read-back of the **new** reports (`CDB_REPORT_PROBE_API_KEY` in `scripts/deployment_convergence_validator.py` classifies `DELIVERED_AUTHENTICATED`). A generation can publish its feed yet deliver zero customer-ready reports, as run 47729891725 did.

## 6. Protected readiness receipt (template to be produced and signed by the authority)

This is a contract for the authority's own record, **not produced by Claude and not enforced by code in this repository**. Every value below is a placeholder. No secret, key, token or private key material belongs in it: only identifiers, fingerprints, timestamps and references.

```json
{
  "receipt_kind": "cdb_protected_readiness_receipt (template; not a code-enforced schema)",
  "status": "NOT_PRODUCED",
  "produced_by": "protected publication authority (role and operator id)",
  "produced_at_utc": null,
  "valid_until_utc": null,
  "phase_1_before_prepare": {
    "recovery_commit": "98ded50e0bf1ecadf28f0e4421aff276a61b924c",
    "authority_state": {
      "before": { "mode": "deny_all", "release_authorized": false },
      "after": { "mode": null, "release_authorized": null, "scope": null, "not_before_utc": null, "not_after_utc": null },
      "changed_by": null,
      "change_record_ref": null
    },
    "writer_control": { "exclusive_writer": null, "other_writers_disabled": null, "evidence_ref": null },
    "signing_custody": { "available_now": null, "custodian": null, "public_key_fingerprint": null },
    "resource_admission": { "no_new_paid_resource": null, "financial_evidence_ref": null, "quota_evidence_ref": null },
    "deployed_worker": {
      "commit": "ac4cadcbc63f6a8eab616c1eaf6bd6e8f6a7e2a4",
      "release_receipt_ref": null,
      "deployment_id": null,
      "version_id": null,
      "routes_attached": null,
      "observed_public_deploy_commit_sha": null
    },
    "role_receipts": [ { "role": null, "receipt_ref": null } ],
    "rollback": { "available": null, "previous_generation_ref": null, "rollback_owner": null },
    "verification_identities": {
      "paid": { "tier": "PRO|ENTERPRISE|MSSP", "issued_via": null, "audit_log_ref": null, "expires_at_utc": null, "in_protected_custody": null, "classification_approved_by_owner": null },
      "unpaid": { "tier": "FREE", "issued_via": null, "audit_log_ref": null, "expires_at_utc": null, "in_protected_custody": null }
    },
    "operator_staffed_now": null,
    "signature_ref": null
  },
  "phase_2_after_prepare_before_first_write": {
    "reservation_id": null,
    "candidate_sha256": null,
    "handoff_sha256": null,
    "admission_evidence_sha256": null,
    "release_grant": { "grant_id": null, "bound_to_reservation_id": null, "scope": "single publication of the bound candidate", "expires_at_utc": null },
    "verify_admission_marking_exit": null,
    "signature_ref": null
  }
}
```

| Receipt item | Who can verify it | What this repository can check |
|---|---|---|
| Authority state transition | Authority / owner only | Nothing: files are on the host, outside this repository |
| Exclusive writer control, signing custody, resource admission, role receipts, rollback | Authority only | Nothing (`ACKNOWLEDGED_NOT_VERIFIED`) |
| Deployed Worker commit | Authority's release receipt; public `deploy_commit_sha` corroborates | Gateway source parity via `deployment-parity` (section 2) |
| Release grant bound to the reservation | Authority only; exists only after Prepare | `verify-admission` re-checks reservation, evidence, clock and Worker parity at the moment of writing |
| Identities | Operator (issues), authority (custody) | `restricted_surface_verify.py` proves behaviour, never entitlement history |

## 7. Stop conditions (all are stops; none is retried automatically)

| Signal | Action |
|---|---|
| Tree mismatch in step A1, digest mismatch or fixtures not 87/0 in A2 | Stop; report the ids or `FAIL` lines; do not prepare |
| Audit blocker present | Resolve that one prerequisite; rerun Audit; do not Prepare |
| Phase 1 receipt absent, expired, unsigned or still `deny_all` | Do not run Prepare |
| Prepare exit other than 10 | The named reason is the cause; change nothing by hand |
| `verify-admission` not exit 0, or the window lapsed | The authority does not write; rerun Prepare; never reuse evidence |
| Verify exit 6 | Hold publication, escalate to the authority immediately |
| Any request for an admin secret, key or Cloudflare credential in chat | Refuse; use protected custody |

## 8. Not established by this document

That the authority is ready, that the identities exist, that fresh intelligence exists, that anything is published, or that customers can read fresh reports. Production remains degraded (`/api/health` stale, 503 for authenticated callers) until a genuine fresh generation is published and an authenticated paid read-back of the new reports passes.
