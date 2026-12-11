# Protected one-shot publication: authorization model, ledger contract, expired-reservation resolution and exact commands (R13 recovery commit)

Owner of this document: Claude Code (repository side). Owner of every protected action named below: the protected publication authority (Codex) and the owner. **Nothing here publishes, deploys, purges, edits `authority-state.json`, creates a credential, reads a secret value or dispatches a GitHub Actions workflow.** It records what was observed, what is still unproven, and the exact operator and authority steps that remain.

Status vocabulary: IMPLEMENTED, TESTED, MERGED, DEPLOYED, VERIFIED (observed in production). `UNVERIFIED` means the repository cannot see it; only the host or the protected authority can.

**Revision 2 (owner correction).** Revision 1 of this file told the authority to move its state out of `deny_all`, used the original repository path, printed key prefixes and left two writers of PUBLISHED. All four are corrected here: section 2 (the scheduled state stays `deny_all`), section 5 (the isolated checkout), section 6 (no key material is ever printed), section 3 (one writer per reservation).

## 1. Proof Before Change and blast radius

| Field | Entry |
|---|---|
| Objective | One exact, secret-free path from the accepted R13 baseline to one authorized one-shot publication, authenticated paid read-back and a single reconciled ledger transition. |
| Affected files | This document only. No code, workflow, Worker, pin, script or authority state. |
| Existing engines reused | `Invoke-CdbRecovery.ps1` v3.0.2 (digest-pinned), `Inspect-ProtectedAdmissionContract.ps1`, `admission-status` / `admission-confirm` / `admission-resolve`, `restricted_surface_verify.py`, `POST /api/admin/keys`. Nothing re-implemented. |
| Evidence the change is required | The owner's R13 correction: revision 1 assumed the scheduled authority must change, pointed at the index-locked checkout, printed credential prefixes and left PUBLISHED ambiguous. |
| Risk / regression | LOW (documentation). |
| Rollback | Revert this file. |

## 2. Three different things that must not be confused

| # | Layer | What it is | Required state for this recovery | Where its contract lives |
|---|---|---|---|---|
| 1 | **Scheduled publication authority** | The standing, default-deny state that stops unattended or scheduled publication. Historical guarded one-shot publication and customer-acceptance implementations require it to stay `schema_version=1`, `release_authorized=false`, `mode=deny_all`. | **Unchanged before, during and after.** Never edited by hand, never flipped to enable a release. | Host. In this repository only the local-factory reader `ops/local_factory/controls.py` (`authority_decision`: default deny, `allow_modes` ships empty, missing or unreadable mode is blocked). The recovery tooling never reads or writes it (no reference to `authority-state`, `release_authorized` or `deny_all` in the recovery script or package). |
| 2 | **Transaction-specific protected publication grant** | A separate, one-shot authorization for exactly one publication: this case, this preparation index, this interpreter identity, this candidate and reservation. Produced and signed by the protected authority, consumed once. | Exists, valid, bound to this transaction, produced by the authority after it has seen the prepared candidate. | Host and the protected caller. **Not in this repository** (`handoff.py` rows `protected.role_receipts`, `protected.release_authorization`, `protected.writer_control` are `UNVERIFIED` by construction). |
| 3 | **Portable candidate admission and reservation** | The repository's ledger (`admission_ledger.json`): `admit --reserve`, `verify-admission`, `admission-confirm`. Its own docstring: "This admission does not authorize publication." It proves the gateway evidence still holds and prevents duplicate or lost publication. | Reservation outstanding and unexpired at the moment of the first write. | `ops/portable_pipeline/admission.py`, `recovery_gate.py`, `PORTABLE_PIPELINE_CODEX_HANDOFF.md` section 17. |

Consequences:

- `-OperatorAcknowledgesAuthorityReady` means "the protected authority has confirmed the **transaction** path (layer 2) is ready and staffed now". It does **not** mean the scheduled state (layer 1) was opened, and Prepare does not check layer 1 at all.
- Layer 3 never substitutes for layer 2, and neither replaces layer 1 staying closed. A `VALID` from `verify-admission` authorizes nothing.
- **Does the current protected caller use this same model?** The repository cannot say. It records only the caller's parameter names (`CaseDirectory`, `PythonSha256`, `PrepareIndexSha256`, `PrepareOnly`), which carry no grant or authority-state path. That fits a model where those files are resolved inside the caller, but it is an inference, not evidence. The read-only discovery block in section 7 answers it from the caller's own source. Until it is answered, treat `deny_all` as a precondition that must hold, never as something to change.

## 3. The ledger contract (exact, from `admission.py`, `recovery_gate.py` and `Invoke-Reconcile`)

State per reservation, as `admission-status` reports it (read-only): `OUTSTANDING` (with an `expired` flag), `CONSUMED`, `PARTIAL_BLOCKED`, `UNKNOWN`.

| Action | Effect | Guards |
|---|---|---|
| `admit --reserve --evidence-out` (run inside Prepare) | Writes one reservation for the slot (default life 30 min) and evidence valid 15 min. Prepare prints the reservation id, evidence path, hash and `valid_until`. | Refused while the slot holds an unresolved reservation (`RESERVATION_UNRESOLVED`), is blocked, was already published, or the candidate or payload is stale (candidate max age 60 min, Worker window 6 h). |
| `verify-admission` (marking) | Re-checks everything at that moment and marks the reservation as pre-publication verified. Authorizes nothing. | `RESERVATION_EXPIRED` or `EVIDENCE_EXPIRED` makes it INVALID (exit 11): the authority must not write. |
| `admission-confirm --outcome PUBLISHED` | **Pops** the reservation, consumes the candidate, advances `last_published_slot` and generation. Irreversible by any supported action. | Works on an expired reservation. Without a marking `verify-admission` for this reservation it is recorded anyway but reported as `RECORDED_WITH_VIOLATION` (exit 11, a HOLD). |
| a **second** `admission-confirm` | `UNKNOWN_RESERVATION`, exit 11. Nothing changes. | Always read `admission-status` first; confirm only an `OUTSTANDING` reservation. |
| `admission-confirm --outcome FAILED` | Pops the reservation and frees the slot (nothing reached customers). | |
| `admission-confirm --outcome PARTIAL` | Blocks the slot for an operator (exit 12). | |
| `admission-resolve --action release` | Removes an unresolved reservation; recorded in `operator_actions`. | Only when nothing customer-visible was written (section 4). |
| `admission-resolve --action unblock` | Clears a `PARTIAL` block. | Only after the public objects were reconciled by the authority. |
| `Invoke-CdbRecovery.ps1 -Mode Reconcile` | Requires a `LIVE_VERIFIED_PAID` verify file (younger than 30 min) bound to this hand-over and candidate, plus the authority's publication receipt naming the reservation and candidate, and the typed reservation id. If the ledger already says `CONSUMED` it changes nothing (`ALREADY_RECONCILED`); if the authority confirmed first it changes nothing (`CONCURRENT_RECONCILIATION`); otherwise it calls `admission-confirm --outcome PUBLISHED` once. | `RESERVATION_NOT_RECONCILABLE` if the state is anything other than `OUTSTANDING` or `CONSUMED`. It does not check expiry: an expired but still `OUTSTANDING` reservation is reconcilable. |

**One writer of PUBLISHED per reservation.** PUBLISHED records a customer-visible write, so it is recorded after the authority's first successful write that followed a marking `verify-admission` exit 0, never before the write, never in a `PrepareOnly` or dry run, never on a hope.

1. If the protected caller itself calls `admission-confirm` after its write (it is expected to, per section 17.4; section 7 block D2 shows whether it does), nobody else confirms. Reconcile then finds `CONSUMED` and records nothing.
2. If it does not, Reconcile is the single writer, and only behind `LIVE_VERIFIED_PAID` and the receipt.
3. Never run a manual `admission-confirm --outcome PUBLISHED` while either of the above can still happen. Before any manual confirm, `admission-status` must show `OUTSTANDING`.
4. The authority records `FAILED` or `PARTIAL` itself as soon as it knows; Reconcile never records them.

**A premature or duplicate PUBLISHED.** A premature PUBLISHED (recorded when nothing reached customers) burns the candidate and its slot: `slot_not_republished` and `CANDIDATE_CONSUMED` refuse them permanently, and no supported action un-consumes. Do not hand-edit `admission_ledger.json`. Recovery is a new genuine candidate in the next 4-hour IST checkpoint (00, 04, 08, 12, 16, 20); its generation is newer, so `generation_advances` passes. A duplicate confirm is harmless to the ledger (`UNKNOWN_RESERVATION`, exit 11) but is a HOLD signal: run `admission-status` and the ledger summary (block D5) before anything else.

## 4. Expired or unresolved reservation: resolve, do not rerun Prepare

An unconfirmed reservation, **expired or not**, blocks its slot until an operator resolves it, so a plain Prepare rerun is refused (`RESERVATION_UNRESOLVED`); and in the same slot the adapter would reuse the already committed ingest (`--idempotent-ok`) rather than acquire anything new. Neither is a recovery. Use the supported mechanism:

```powershell
$repo     = 'C:\CDB\repos\cdb-cycle-ac4cadcbc'
$py       = 'C:\cdb\venv\Scripts\python.exe'
$launcher = Join-Path $repo 'ops\portable_pipeline\launch.py'
$state    = 'C:\CDB\factory-live\portable\state'
$reservation = 'REQUIRED: reservation id from Prepare or handoff.json'
$candidate   = 'REQUIRED: candidate id from handoff.json'
& $py -B $launcher admission-status --state-dir $state --reservation $reservation --candidate-id $candidate     # read-only
```

| `admission-status` shows | And the authority's own record says | Do |
|---|---|---|
| `OUTSTANDING`, `expired: true` | No customer-visible write happened for this reservation | `& $py -B $launcher admission-resolve --state-dir $state --slot <slot from the status> --action release`. Recorded in `operator_actions`. Then make a **deliberate** decision (below). |
| `OUTSTANDING`, `expired: true` | A complete write happened | `admission-confirm --outcome PUBLISHED` **once** if the caller did not (it will report the unverified-publication HOLD if no marking `verify-admission` preceded the write), then Verify and Reconcile. **Never `release`**: it forgets the reservation and permits a duplicate publication of the slot. |
| `OUTSTANDING` | A partial write | `admission-confirm --outcome PARTIAL` (blocks the slot), the authority reconciles the public objects, then `admission-resolve --action unblock`. |
| `CONSUMED` | anything | Already confirmed once. Change nothing; run Verify. |
| `PARTIAL_BLOCKED` or `UNKNOWN` | | Stop; read block D5 and escalate. |

After a `release` the evidence (15 min) is expired and the old hand-over names a reservation that no longer exists. Whether the same candidate can be re-admitted (`admit --reserve --evidence-out`) depends on that candidate still being within its 60-minute life and the Worker's 6-hour window; `admit` states the exact refusal, so run it only as the owner's decision, not automatically. Otherwise the next step is a new genuine cycle, in the next checkpoint if this one is already committed. There is no supported mode that re-binds a hand-over to a new reservation other than a fresh Prepare, which is why the window below is planned, not retried.

## 5. Accepted baseline and what is not repeated

Accepted by the owner and **not repeated here**: recovery source `98ded50e0bf1ecadf28f0e4421aff276a61b924c`; deployed Worker `ac4cadcbc63f6a8eab616c1eaf6bd6e8f6a7e2a4`; gateway tree `fb97c068e727ab0e4bc4a2807a6c2ef367670845`; the isolated recovery checkout `C:\CDB\repos\cdb-cycle-ac4cadcbc`; Windows Audit exit 0 with zero blockers; native fixtures 87/87; Worker regression 2103/2103; focused regression 87/87. No checkout synchronization, fixture run, Worker build or deployment is required or described.

Independently observed by Claude (read-only, 2026-12-11): the public `/api/health/live` reports `deploy_commit_sha` `ac4cadcb…`; `deployment-parity` holds between that commit and the recovery commit; the anonymous restricted-surface boundary passes (68 PASS, 0 FAIL, 94 SKIPPED, `ANONYMOUS_BOUNDARY_VERIFIED_ONLY`); production is still stale (`generated_at` 2026-12-07T02:19:14Z).

**Use the isolated checkout everywhere.** `Invoke-CdbRecovery.ps1` defaults `-Repo` to the original, index-locked repository, so every invocation below passes `-Repo` explicitly, and the script is run from the isolated checkout. `-DataRoot` keeps its default `C:\CDB\factory-live\portable` unless this host differs.

## 6. Verification identities (OD-8)

**Owner policy to approve (recommended).** An operator-issued PRO first-party QA identity may qualify for technical entitlement and customer-delivery verification, subject to owner approval. It is **not** evidence of a paid sale, payment settlement or collected revenue, and must never be recorded as any of them. The restricted-surface policy (1.2.0) is tier-based: PRO, ENTERPRISE or MSSP is entitled, a FREE key receives `403 entitlement_required`, anonymous receives `401`, and an admin secret is not an entitlement.

1. **Reuse first.** If protected custody already holds an approved first-party paid and a registered-unpaid verification key, use them. Check their behaviour only through the environment and the existing verifier (the keys are never parameters, never printed, never partly printed; `$repo` and `$py` are the values set in section 4):

```powershell
$env:CDB_VERIFY_PAID_KEY = Read-Host 'paid verification key (custody)' -MaskInput
$env:CDB_VERIFY_UNPAID_KEY = Read-Host 'unpaid verification key (custody)' -MaskInput
& $py -I (Join-Path $repo 'scripts\restricted_surface_verify.py') --base-url https://intel.cyberdudebivash.com --out (Join-Path $env:TEMP 'restricted_surface_receipt.json')
Remove-Item Env:CDB_VERIFY_PAID_KEY, Env:CDB_VERIFY_UNPAID_KEY -ErrorAction SilentlyContinue
```

Expected: `BOUNDARY_AND_PAID_ACCESS_VERIFIED`, 0 failed, and the unpaid refusal verified. A key that behaves otherwise is not an identity to use.

2. **Otherwise, a proposal for the owner to approve** (nothing is created until the protected operator runs it): two dedicated, short-lived, audited, revocable keys through the existing admin mechanism, `POST /api/admin/keys` (tier `PRO` and tier `FREE`, own `customer_id`, `expires_in_days` of 7, audit action `api_key_created`). I hold no admin secret and must not be given it in chat. The operator runs this in its own PowerShell 7 terminal; the admin secret and both keys stay in process memory and **nothing derived from a key is printed**:

```powershell
$adm = Read-Host 'admin secret (protected custody)' -MaskInput
$new = {
    param($tier, $id)
    $body = @{ tier = $tier; customer_id = $id; label = 'first-party release verification'; expires_in_days = 7 } | ConvertTo-Json -Compress
    Invoke-RestMethod -Method Post -Uri 'https://intel.cyberdudebivash.com/api/admin/keys' -Headers @{ 'X-Admin-Key' = $adm } -ContentType 'application/json' -Body $body
}
$p = & $new 'PRO'  'cdb-first-party-verify-paid'
$u = & $new 'FREE' 'cdb-first-party-verify-unpaid'
$adm = $null
if ($p.tier -ne 'PRO' -or $u.tier -ne 'FREE') { throw 'unexpected tier returned: stop and revoke both keys' }
$env:CDB_VERIFY_PAID_KEY = $p.key; $env:CDB_VERIFY_UNPAID_KEY = $u.key
'issued: paid expires ' + $p.expires_at + '; unpaid expires ' + $u.expires_at
$p = $null; $u = $null
# Move both values into the protected custody store NOW; the environment variables die with this terminal. Then run the check above.
```

Stop and escalate on anything other than HTTP 201 (a 503 `Strong consistency authority unavailable` means no key was created). Revoke through `PATCH /api/admin/keys/{key}/status` or `DELETE /api/admin/keys/{key}` when verification is done or on any doubt.

## 7. Protected artifacts that must exist on the host, and the shortest supported procedure

| Artifact | Needed by | Produced by | Repository can verify it? |
|---|---|---|---|
| Scheduled authority state (`schema_version=1`, `release_authorized=false`, `mode=deny_all`) | Precondition, unchanged | Owner (exists) | No: read-only on the host (D3) |
| Case directory | `-CaseDirectory` | Protected authority | Partly: the existing inspector reports which referenced files exist (D1) |
| Interpreter identity hash | `-PythonSha256` | The caller names which interpreter it pins; the operator computes its SHA-256 | No; D1 and D2 show the parameter and the code that uses it |
| Preparation index and its SHA-256 | `-PrepareIndexSha256` | **UNVERIFIED producer** (`handoff.py`); the optional `-PrepareOnly` switch suggests the caller's own preparation phase | No |
| Transaction release grant (one-shot), role receipts, signatures, signing custody, exclusive writer control, resource admission | The single publication run | Protected authority | No |
| Candidate, admission evidence and its SHA-256, reservation id, `handoff.json` and its SHA-256 | The authority | The portable `Prepare` | **Yes**: produced and validated by repository tooling |
| Deployed Worker commit from the release receipt | `verify-admission --expect-worker-commit` | Authority | Public `deploy_commit_sha` corroborates (section 5) |
| Two verification identities | Verify and Reconcile | Operator custody (section 6) | Behaviour yes, entitlement history no |

**D. Read-only discovery of the protected contract** (the shortest way to turn the `UNVERIFIED` rows into facts). It executes nothing it inspects, writes only under the output folder, never reads file contents other than the caller script and the three non-secret authority-state fields, and prints no secret.

```powershell
$repo    = 'C:\CDB\repos\cdb-cycle-ac4cadcbc'
$caller  = 'C:\CDB\P0-CODEX-RECOVERY\successor-v3\Invoke-SentinelApexFinalAdmission.ps1'
$pkg     = 'C:\CDB\P0-CODEX-RECOVERY\successor-v3\p0-admin-recovery-package'
$case    = 'REQUIRED: the CURRENT protected case directory (the recorded one is C:\Users\Administrator\CDB-P0-RELEASE-CASE-5b21d93cc348433a9391ca2caf95e26d)'
$authState = 'REQUIRED: exact path of the scheduled authority-state.json (read it; never edit it)'
$out     = 'C:\CDB\factory-live\portable\recovery\authority-discovery'
New-Item -ItemType Directory -Force -Path $out | Out-Null

# D1: the existing inspector: parameter block, every file the caller names, which exist (SHA-256 for files up to 64 MiB), no execution
pwsh -NoProfile -File (Join-Path $repo 'ops\portable_pipeline\windows\Inspect-ProtectedAdmissionContract.ps1') -CallerPath $caller -CaseDirectory $case -OutFile (Join-Path $out 'protected-inspection.json')

# D2: which model words appear in the caller, and where (keyword and line numbers only, no line text)
$kw = 'authority-state','schema_version','release_authorized','deny_all','grant','signature','receipt','admission-confirm','verify-admission','admit','PrepareOnly','PrepareIndexSha256','PythonSha256','CaseDirectory'
$src = Get-Content -LiteralPath $caller
foreach ($k in $kw) { $n = @(for ($i = 0; $i -lt $src.Count; $i++) { if ($src[$i] -match [regex]::Escape($k)) { $i + 1 } }); $k + ': ' + $(if ($n.Count) { 'lines ' + (($n | Select-Object -First 12) -join ',') } else { 'absent' }) }

# D3: the scheduled authority state: three non-secret fields, hash and time. Expect 1 / False / deny_all.
$a = Get-Content -Raw -LiteralPath $authState | ConvertFrom-Json
'schema_version=' + $a.schema_version + ' release_authorized=' + $a.release_authorized + ' mode=' + $a.mode
(Get-FileHash -LiteralPath $authState -Algorithm SHA256).Hash.ToLowerInvariant(); (Get-Item -LiteralPath $authState).LastWriteTimeUtc.ToString('o')

# D4: inventory of the operator package and the case directory: names, sizes, times, SHA-256 (no contents), first 300 files each
foreach ($root in @($pkg, $case)) {
    $rows = foreach ($f in (Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue | Select-Object -First 300)) {
        [pscustomobject]@{ path = $f.FullName.Substring($root.Length); bytes = $f.Length; mtime_utc = $f.LastWriteTimeUtc.ToString('o'); sha256 = $(if ($f.Length -le 64MB) { (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant() } else { 'SKIPPED_TOO_LARGE' }) }
    }
    $rows | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath (Join-Path $out ('inventory-' + (Split-Path $root -Leaf) + '.json')) -Encoding utf8
}

# D5: the portable admission ledger, ids and counts only
function N($o) { if ($null -eq $o) { 0 } else { @($o.PSObject.Properties).Count } }
$l = Get-Content -Raw -LiteralPath 'C:\CDB\factory-live\portable\state\admission_ledger.json' | ConvertFrom-Json -Depth 16
'last_published_slot=' + $l.last_published_slot + '; reservations=' + (N $l.reservations) + '; blocked_slots=' + (N $l.blocked_slots) + '; consumed=' + (N $l.consumed) + '; unverified_publications=' + @($l.unverified_publications | Where-Object { $_ }).Count + '; operator_actions=' + @($l.operator_actions | Where-Object { $_ }).Count
if ($l.reservations) { foreach ($r in $l.reservations.PSObject.Properties) { 'reservation slot=' + $r.Name + ' id=' + $r.Value.reservation_id + ' expires_at=' + $r.Value.expires_at + ' pre_publication_verified=' + [bool]($r.Value.verified_evidence_sha256 -and $r.Value.verified_evidence_sha256 -eq $r.Value.evidence_sha256) } }
```

Return the printed lines and the three files under `$out` (they hold names, sizes and hashes, no secrets). From them the exact caller command is finalized; its value placeholders are not guessed.

**Shortest supported procedure, in order** (steps marked * depend on the answer to D):

1. Run block D (read-only). It tells whether the caller keeps `deny_all` and uses a separate grant, whether it calls `admission-confirm`, what `PrepareOnly` does, and which artifacts are missing.
2. Section 6: reuse or, with owner approval, issue the two identities.
3. Pre-stage everything that does not depend on the candidate: case directory, interpreter hash, the grant request, the operator and the authority staffed. Evidence lives 15 minutes and the reservation 30, so nothing waits for a person after step 4.
4. Prepare, from the isolated checkout, only when the authority confirms the transaction path (layer 2) is ready now. The scheduled state is **not** changed for this:

```powershell
$repo   = 'C:\CDB\repos\cdb-cycle-ac4cadcbc'
$script = Join-Path $repo 'ops\portable_pipeline\windows\Invoke-CdbRecovery.ps1'
$prep   = '98ded50e0bf1ecadf28f0e4421aff276a61b924c'
$worker = 'ac4cadcbc63f6a8eab616c1eaf6bd6e8f6a7e2a4'   # confirm against the authority's release receipt
$caller = 'C:\CDB\P0-CODEX-RECOVERY\successor-v3\Invoke-SentinelApexFinalAdmission.ps1'
if ((Read-Host 'Type YES only if the protected authority confirms the one-shot transaction grant path is ready and staffed NOW') -cne 'YES') { throw 'not confirmed: Prepare is not run' }
pwsh -NoProfile -File $script -Mode Prepare -Repo $repo -Commit $prep -ExpectWorkerCommit $worker -AuthorityCallerPath $caller -OperatorAcknowledgesAuthorityReady
$prepareExit = $LASTEXITCODE      # 10 = PREPARED_NOT_PUBLISHED. Anything else is a stop: read the named reason; do not rerun; use section 4 if a reservation exists.
```

5.\* The protected one-shot run, by the authority, using only artifacts it produced: its preparation phase over the candidate (the index, whose SHA-256 becomes `-PrepareIndexSha256`), the interpreter hash, the case directory and its transaction grant bound to the reservation. Shape, inferred from the parameter names only and to be confirmed against D1 and D2 before anything is run: `Invoke-SentinelApexFinalAdmission.ps1 -CaseDirectory <case> -PythonSha256 <interpreter sha256> -PrepareIndexSha256 <index sha256>`, with `-PrepareOnly` for the preparation phase. Nobody runs the caller until the owner has read what it does; I do not supply or invent a grant, signature, receipt or index.
6. The authority runs `verify-admission` (marking) with its own deployed-Worker commit immediately before the first write, writes only after exit 0, runs the targeted purge from `CACHE_PURGE_INVENTORY_20261210.md` section 3, and records the outcome **once** (section 3).
7. Verify (read-only, both identities), then Reconcile (idempotent), with the isolated checkout and `-Repo`:

```powershell
$env:CDB_VERIFY_PAID_KEY = Read-Host 'paid verification key (custody)' -MaskInput; $env:CDB_VERIFY_UNPAID_KEY = Read-Host 'unpaid verification key (custody)' -MaskInput
$handoff = 'REQUIRED: handoff.json path printed by Prepare'; $handoffSha = 'REQUIRED: the SHA-256 printed by Prepare'
pwsh -NoProfile -File $script -Mode Verify -Repo $repo -HandoffFile $handoff -HandoffSha256 $handoffSha
$verifyExit = $LASTEXITCODE       # 0 = LIVE_VERIFIED_PAID; 6 = restricted content reachable: HOLD and escalate; 13 = verification failed
Remove-Item Env:CDB_VERIFY_PAID_KEY, Env:CDB_VERIFY_UNPAID_KEY -ErrorAction SilentlyContinue
if ($verifyExit -eq 0) {
    $verifyFile = 'REQUIRED: verify.json path printed by Verify'; $receipt = 'REQUIRED: the authority publication receipt file'
    pwsh -NoProfile -File $script -Mode Reconcile -Repo $repo -HandoffFile $handoff -HandoffSha256 $handoffSha -VerifyEvidenceFile $verifyFile -PublicationReceiptFile $receipt -ConfirmReservation (Read-Host 'type the reservation id')
}
```

Worldwide release is **not** complete at a Verify or Reconcile exit code. It needs genuine fresh intelligence and **new** reports read by an authenticated paid customer identity (`scripts/deployment_convergence_validator.py` with `CDB_REPORT_PROBE_API_KEY` classifies `DELIVERED_AUTHENTICATED`; a generation can publish its feed yet deliver no customer-ready report, as run 47729891725 did).

## 8. Protected readiness receipt (template for the authority; not produced by Claude, not enforced by code)

Every value is a placeholder. No secret, key, token or private key material belongs in it: only identifiers, fingerprints, timestamps and references.

```json
{
  "receipt_kind": "cdb_protected_readiness_receipt (template; not a code-enforced schema)",
  "status": "NOT_PRODUCED",
  "produced_by": "protected publication authority (role and operator id)",
  "produced_at_utc": null,
  "valid_until_utc": null,
  "phase_1_before_prepare": {
    "recovery_commit": "98ded50e0bf1ecadf28f0e4421aff276a61b924c",
    "scheduled_authority_state_observed": { "schema_version": null, "release_authorized": null, "mode": null, "sha256": null, "required": "1 / false / deny_all, unchanged by this transaction", "read_only_observation_ref": null },
    "transaction_grant_path_ready": { "ready_and_staffed_now": null, "grant_issuer": null, "case_directory_ref": null, "interpreter_sha256": null },
    "writer_control": { "exclusive_writer": null, "other_writers_disabled": null, "evidence_ref": null },
    "signing_custody": { "available_now": null, "custodian": null, "public_key_fingerprint": null },
    "resource_admission": { "no_new_paid_resource": null, "financial_evidence_ref": null, "quota_evidence_ref": null },
    "deployed_worker": { "commit": "ac4cadcbc63f6a8eab616c1eaf6bd6e8f6a7e2a4", "release_receipt_ref": null, "deployment_id": null, "version_id": null, "routes_attached": null },
    "role_receipts": [ { "role": null, "receipt_ref": null } ],
    "rollback": { "available": null, "previous_generation_ref": null, "rollback_owner": null },
    "verification_identities": {
      "policy": "OD-8: technical entitlement and delivery verification only; not a sale, settlement or revenue",
      "owner_approval_ref": null,
      "paid": { "tier": null, "source": "existing custody | admin issuance", "audit_log_ref": null, "expires_at_utc": null, "in_protected_custody": null },
      "unpaid": { "tier": "FREE", "source": null, "audit_log_ref": null, "expires_at_utc": null, "in_protected_custody": null }
    },
    "signature_ref": null
  },
  "phase_2_after_prepare_before_first_write": {
    "reservation_id": null,
    "slot": null,
    "reservation_expires_at_utc": null,
    "candidate_sha256": null,
    "handoff_sha256": null,
    "admission_evidence_sha256": null,
    "preparation_index_sha256": null,
    "transaction_grant": { "grant_id": null, "bound_to": ["reservation_id", "candidate_sha256", "preparation_index_sha256", "interpreter_sha256"], "single_use": true, "expires_at_utc": null },
    "verify_admission_marking_exit": null,
    "outcome_writer": "protected caller | Reconcile (exactly one)",
    "scheduled_authority_state_after": { "mode": null, "release_authorized": null, "sha256": null, "must_equal_before": true },
    "signature_ref": null
  }
}
```

## 9. Stop conditions (all are stops; none is retried automatically)

| Signal | Action |
|---|---|
| D3 shows anything other than `1 / False / deny_all`, or its hash changed between the two observations | Stop; do not publish; the owner decides. Nobody edits the file. |
| D2 or D1 shows the caller does not follow the model in section 2 | Stop; send the output; the procedure is re-derived, not guessed. |
| Prepare exit other than 10 | The named reason is the cause. Do not rerun; if a reservation exists, section 4. |
| `verify-admission` not exit 0, or the window lapsed | The authority does not write. Section 4 (`release` only if nothing was written). |
| `admission-status` not `OUTSTANDING` before a manual confirm | Do not confirm. |
| Verify exit 6 | Hold publication, escalate to the authority immediately. |
| Any request for an admin secret, key or Cloudflare credential in chat | Refuse; use protected custody. |

## 10. Not established by this document

That the caller follows the section 2 model, that any protected artifact exists, that the identities exist, that fresh intelligence exists, that anything is published, or that customers can read fresh reports. Production remains degraded until a genuine fresh generation is published and an authenticated paid read-back of the **new** reports passes.
