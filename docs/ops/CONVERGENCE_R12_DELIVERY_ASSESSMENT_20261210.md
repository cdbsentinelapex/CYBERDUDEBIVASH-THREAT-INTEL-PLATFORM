# Publisher run 47729891725 and the paid-only gateway: what failed, what R12 changes, what was corrected (2026-12-10)

Scope: `scripts/deployment_convergence_validator.py` (STAGE 5.8.1c) and its tests. Nothing else.
Status: IMPLEMENTED and TESTED here. NOT merged, NOT deployed, and nothing in this document is evidence that any paying customer received a fresh report.

## 1. Verdict

| Question | Answer |
|---|---|
| Why did run 47729891725 fail at STAGE 5.8.1c? | Genuine non-delivery: all 15 sampled current-window reports were denied by the Worker's publication gate (HTTP 404, `customer_ready` false), so no report was ever delivered. It predates the paid-only containment, so it is **not** an entitlement artifact. |
| Is the validator compatible with the deployed R12 gateway? | **No, not without a credential.** Anonymous reads of `/reports/**` and the report catalog are refused (401/403) by design. The validator had no way to carry an entitled key, and it reported the refusal as a generic failure that read like the 2026-12-07 gate denial. |
| Does an anonymous 401/403 count as delivery? | Never. Only an HTTP 200 counts, and only a 200 obtained **with an entitled key** is delivery to a paying customer. Fail-closed behaviour is unchanged. |
| What changed? | The validator can use an approved paid key from the environment, and it now names the four non-delivered outcomes apart (section 4) and records why the gate withheld a report. |
| What is still required for the primary acceptance (fresh reports reaching paying customers)? | A genuine admissible generation, published by the protected authority, then authenticated paid read-back on the real schema (section 6). This change supplies none of that. |

## 2. Evidence from the historical job (run 47729891725, job 146336603859, 2026-12-07)

Workflow `.github/workflows/sentinel-apex.yml`, trigger `schedule`, head `13efdd7b50fa97369e633f55c91da356a814b3c8`, job `generate-and-sync`. Every step succeeded until STAGE 5.8.1c; "P0 - Customer-ready report fetch-back (HARD FAIL)" and stages 5.9.x were then skipped.

| Observation (log line) | Reading |
|---|---|
| Stage 3.9: `candidates=4889 eligible=116 withheld=4738` (`PREWRITE_DENIED` 4589, `RESTRICTED_UPSTREAM_LABEL` 83, `RESTRICTED_LABEL` 5) | The generation filter already withholds the large majority; 118 feed records were published |
| R2 publisher: `PUT 72/72 ok, DELETE 16/16 ok`, later `PUT 9/9 ok` | Objects were written |
| RX-PUB-A0: R2 `verified=34 mismatch/missing=82`; public HTTP `verified=0 expected-denial=86 mismatch/missing=27` (observability only, `--enforce` not set) | The pipeline itself recorded that no current report was publicly verified |
| Report evidence: `catalog_report_count 34`, `pages_report_count 114`, `delivery_certified false`, `production_delivery_verified false` | Feed parity only, never customer-certified |
| Phase 1/2: `/` and `/api/feed.json` HTTP 200 (this was **before** containment) | CDN was live |
| Phase 3: 15 current-window `reports/2026/12/intel--<id>.html` URLs, **all HTTP 404**, each confirmed by the publication-status verdict as `customer_ready` false | Reports were deliberately withheld: not customer-ready |
| Phase 3 verdict: `P0 NO_CUSTOMER_READY_REPORT_DELIVERED`; Phase 4 skipped; Phase 5: live ready-only catalog selected 2 historical reports, both HTTP 200 | Only 2 customer-ready reports existed; none of the new ones |
| Score 70.0, `DEPLOYMENT_FAILED`, `[HARD_FAIL] CONVERGENCE / release_authorization` | The failure is real and correctly fail-closed |

**What the log cannot say:** *which* gate rule withheld the 15 reports (P20/P21/P23/P25/P26). The verdict endpoint returns `state` and `reason_codes`, but the validator discarded them. Section 3 closes that gap so the next run states the cause.

## 3. Compatibility with the deployed gateway (restricted-surface policy)

| Probe | Anonymous response under the policy | Before this change | After |
|---|---|---|---|
| `/` | 200, public | counted | unchanged |
| `/api/feed.json` (HEAD) | 401 (restricted) | counted as CDN-delivered (liveness only) | unchanged for scoring; now marked `auth_refused`; with a key it reads 200 |
| `/api/reports/index.json` (the ready-only catalog the selection uses) | 401 | failed as a generic `HTTP Error`; selection returned no cohort; Phase 3 reported only `NO_CANONICAL_LATEST_REPORT_EVIDENCE` | named `RESTRICTED_CREDENTIAL_REQUIRED` (or `ENTITLED_CREDENTIAL_REJECTED` when a key was sent) and carried into the Phase 3 message |
| `/reports/**` (HEAD) | 401 | `success` true (CDN delivered) but never 200, so Phase 3 said `NO_CUSTOMER_READY_REPORT_DELIVERED`, indistinguishable from a gate denial | `delivery_class=RESTRICTED_CREDENTIAL_REQUIRED`; a rejected key is `ENTITLED_CREDENTIAL_REJECTED`; a valid key's 200 is `DELIVERED_AUTHENTICATED` |
| `/api/v1/reports/{id}/publication-status` | 200, public read-only verdict | used for gate classification | unchanged; the verdict's `state` and `reason_codes` are now kept (bounded, allowlisted) |

## 4. The four non-delivered outcomes, and the one delivered outcome

`classify_report_delivery()` reads only the report probes. Its vocabulary is the one `scripts/customer_report_fetchback_probe.mjs` already uses.

| `delivery_class` | Meaning | Is it delivery? | Who acts |
|---|---|---|---|
| `DELIVERED_AUTHENTICATED` | a report returned 200 to a request that carried an entitled key | **Yes, to a paying customer** | none |
| `DELIVERED_ANONYMOUS` | a 200 with no key (the pre-policy behaviour, unchanged) | Counted as before; under the paid-only policy this is itself an exposure that `scripts/restricted_surface_verify.py` must flag | owner/authority |
| `RESTRICTED_CREDENTIAL_REQUIRED` | refused anonymously, no key supplied | **No: boundary confirmed, delivery unverified** (fail closed) | supply an approved paid key from protected custody |
| `ENTITLED_CREDENTIAL_REJECTED` | refused although an entitled key was sent | **No: a genuine customer-delivery failure** | protected authority: key state, entitlement, gateway |
| `NO_CUSTOMER_READY_REPORT_DELIVERED` | every sampled report was gate-denied (404); now with `gate_reasons=<code>x<count>` | **No: generation/publication failure** | generation owner, using the named reasons |
| `DELIVERY_UNVERIFIED` | transient, unprobed, or no sample | No | rerun within budget |

Phase 3 still succeeds only when a real 200 was seen, so every non-delivered class keeps the run at `DEPLOYMENT_FAILED`. The change makes the cause actionable; it does not make any of them pass.

## 5. What changed in the code

* One place attaches the key: `_platform_open`, **after** its existing origin allowlist (HTTPS, `intel.cyberdudebivash.com`, no userinfo/query/fragment, fixed route set) and with redirects still disabled. The key goes only to `/api/feed.json`, `/api/reports/index.json` and `/reports/**/*.html`; never to `/` or the publication-status route.
* Source: environment variable `CDB_REPORT_PROBE_API_KEY` (the same variable and the same shape check as the Node fetch-back probe: printable ASCII, 8-256 characters, no whitespace). A malformed value is treated as absent. The key is never logged, stored in a result, or placed in the confidence report. `ADMIN_SECRET` is not accepted: an operator secret is not an entitlement.
* `ProbeResult` gains `auth_refused` and `authenticated` (defaulted, so every existing constructor call is unchanged).
* `_fetch_live_customer_ready_catalog` converts a 401/403 into a named `RuntimeError` instead of a transport error; 5xx still propagates unchanged.
* Phase 3 appends `delivery_class=...` (and `gate_reasons=...` for gate denials) to its message; the existing `positive_report_200=` text is preserved.
* Gate denials record `state` and up to eight `reason_codes` from the same public verdict that already decided the denial.

Not changed: the workflow, the gateway and its policy, any pin, scoring weights, thresholds, the exit codes, the request budget, `_has_delivered_report_200`, and the anonymous behaviour of every route.

## 6. Shortest executable path to a genuine, admissible generation and to paying-customer delivery

Nothing below can be performed from this repository or by this session; each step has an owner. The recovery host is already prepared (isolated checkout, V3.0.2 source integrity, Worker-tree parity); the open item on the host is the git-readiness blocker addressed by the separate git-readiness change.

| # | Step | Owner | Exit evidence |
|---|---|---|---|
| 1 | Merge the git-readiness change, take a fresh isolated checkout of the merged commit, rerun Audit | owner, Windows operator | `B-git-readiness-wsl.result.json` names the class (`diagnostics.status`); Audit has no blocker |
| 2 | Prepare: produce the candidate (`verify-surfaces`, `verify-serving --require-certification`, `reconcile-archive` exit 0) | Windows operator | candidate, admission evidence, reservation |
| 3 | Writer control, role receipts, release grant, then `verify-admission --expect-worker-commit <deployed Worker commit>` immediately before the first write | protected authority | `verify-admission` exit 0 |
| 4 | Publish, targeted cache purge, `admission-confirm --outcome PUBLISHED` | protected authority | publication receipt |
| 5 | `verify-published --credential-env` (paid key from custody), `gateway-probe`, `gateway-diagnose` | protected authority with operator | all routes 200, `/api/health` fresh under 6 h, served `generated_at` equals the candidate's |
| 6 | Authenticated paid read-back **of new reports** on the real schema; optionally `deployment_convergence_validator.py` with `CDB_REPORT_PROBE_API_KEY` set in the environment (a local run that only reads production and writes `deployment_confidence_score.json` into its working directory: no Actions dispatch, no writer) | protected authority, owner | `delivery_class=DELIVERED_AUTHENTICATED` on current-window reports, or the named reason when not |
| 7 | Owner confirmation that entitled customers receive the content | owner | explicit confirmation |

Condition that the 2026-12-07 run shows is not automatic: a generation can publish 118 feed records and still deliver **zero** customer-ready reports. Step 6 is the check that distinguishes the two, which is why a green workflow or a healthy `/api/health` is not the acceptance.

## 7. Not established

That R11/R12 are deployed (stated by the owner, not verified here), that the protected authority is ready, that fresh intelligence exists, that anything new is published, or that any customer has received a report. The validator probes reports with HTTP HEAD; that an entitled key's HEAD mirrors its GET on `/reports/**` is assumed, not verified here, so `verify-published --credential-env` (GET, real schema) remains the authoritative read-back. Worker-parity pins stay at their current values until a verified deployment record exists.

## 8. Proof Before Change, blast radius, reuse

| Field | Entry |
|---|---|
| Objective | Distinguish a legitimate anonymous refusal from a failed authenticated delivery; make the gate's reason visible; never weaken fail-closed behaviour |
| Affected files | `scripts/deployment_convergence_validator.py`, `tests/test_convergence_delivery_classes.py` (new), this document |
| Existing engine reused | `_platform_open` allowlist, `query_publication_status` (the single authority for the verdict), `_has_delivered_report_200` (unchanged), the Node probe's verdict vocabulary and credential shape |
| Evidence modification is required | Historical log (all 15 samples gate-denied, reason not recorded); source (catalog and report probes cannot carry a key; 401/403 collapsed into generic failures); policy (`/reports/**` and the catalog are restricted) |
| Risk | LOW: one script, anonymous behaviour of every route unchanged, additive fields |
| Rollback | Revert the single commit |

Blast radius: Files 3. Imports: `scripts/report_url_canary.py` (`query_publication_status`), `scripts/p0_pages_report_parity_preflight.py` (`_chronology_block_reason`), 15 other test modules (all pass). Routes: none. Dashboards: none. CI stages: STAGE 5.8.1c (workflow untouched). Certification reports: `deployment_confidence_score.json` gains message text only (same keys). APIs: none. Data schema: none. Workflows: none edited. Risk LOW.

| Reuse metric | Result |
|---|---|
| Existing engines reused | 5 |
| New engines | 0 |
| Duplicate engines or routes | 0 / 0 |
| Backward compatibility | PASS (291 validator-related tests pass, including every pre-existing convergence test) |
| Regression | portable suite 1231 pass, 7 skipped, 4 fail (the same four R10 Worker-parity guards that fail on clean main); regression 41/41; P33 WORLDWIDE_RELEASE, 0 blockers |
