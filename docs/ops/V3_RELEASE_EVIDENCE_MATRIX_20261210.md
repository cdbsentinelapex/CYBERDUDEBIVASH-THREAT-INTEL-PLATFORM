# V3 release evidence matrix (CDB-SAP-P0-R11-EMERGENCY-FINAL-V3, Art. 19 and Art. 25)

Prepared 2026-12-10 from the sandbox only. **No production write, deployment, publication, credential use or Cloudflare call was made by this document's author.** The operator ran host and deployment steps that this sandbox could not observe; they are reconciled in section 0A, which supersedes any earlier statement below that conflicts with it.
Classifications are the mandate's: IMPLEMENTED, TESTED OFFLINE, INTEGRATED, NATIVE VERIFIED, ADMITTED, DEPLOYED, PUBLISHED, LIVE VERIFIED,
CUSTOMER ACCEPTED, AUTONOMOUSLY CERTIFIED, BLOCKED. A gate carries the *highest* classification the evidence supports; "prepared" is never "executed".
Offline P33 `WORLDWIDE_RELEASE` is reported in §4 and is **not** used as a substitute for any gate or decision below (Art. 25).

Rung definitions used throughout (a rung is claimed only with an execution receipt of that kind; no rung is inferred from a lower one):

| Rung | Meaning here |
|---|---|
| IMPLEMENTED | The change or document exists in a commit. |
| TESTED OFFLINE | Automated tests or builds in the sandbox pass against it. No production system was touched. |
| INTEGRATED | Merged into the **local** consolidated release candidate (`cdb-release-candidate`). That branch is **not** on `main` and **not** on the remote; "integrated" never means merged to `main`. |
| NATIVE VERIFIED | Executed on the real target platform (Windows host, real browser) with a receipt. |
| ADMITTED | The protected authority issued an admission receipt. |
| DEPLOYED | The protected authority deployed it and issued a deployment receipt. |
| PUBLISHED | Published through the authorised publication path. |
| LIVE VERIFIED | Observed on the production origin by authorised read-back. Anonymous probes are reported as partial at most. |
| CUSTOMER ACCEPTED | A paid-customer flow accepted on production. |

## 0A. Reconciliation with the operator's host and production observations (supersedes conflicting statements elsewhere in this document)

Source of every row below: **the authorized Windows operator's report of 2026-12-10, relayed by the owner. The author of this document did not observe these facts and could not re-verify them from the sandbox** (no host access, no Cloudflare access). They are recorded as *operator-reported*, not as independently verified, and no rung above INTEGRATED is claimed from them by this document.

| Operator-reported fact | Where it supersedes this document |
|---|---|
| Git archive hydration succeeded; exact-commit export of 26,083 source files; isolated WSL Python environment; Python 3.12.3; pinned stage dependencies installed; `pip check` clean; `runtime-check` = `RUNTIME_READY` (exit 0); 145/145 Python stage references resolved. | The runtime rows ("not run on the host", "stage venv not built") are historical. |
| Native PowerShell 7.6.11 parse of `Invoke-CdbRecovery.ps1` v3.0.0: PASS; script SHA-256 verification: PASS. | G18: native parse is no longer BLOCKED for v3.0.0. |
| The first native **Audit** of v3.0.0 (`c7a0e285ee4`) FAILED: `CLOCK_UNREADABLE`, then "The property 'UtcTicks' cannot be found on this object", exit 1. The clocks actually differed by about one second; WSL configuration warnings on stderr had been merged into the timestamp stdout by `Invoke-Native` (`2>&1`), and `Test-Clocks` fell through into a null instant in Audit mode. | G18. Corrected by the v3.0.1 hotfix `c65d908f55c5` (script SHA-256 `23b4fa1e1361ada8a597cdf02c9fb6be030cfa2be7dafa3fb4a6d47934131bf4`), TESTED OFFLINE only; its native fixtures (`Test-CdbRecoveryNative.ps1`) have **not yet been run**, and a native v3.0.1 Audit has not yet completed. |
| An initial production containment Worker deployment was made: Cloudflare version `6a5917de-f5dd-44d6-bce6-1e2a2c06687e`. | G03 and the "security containment" row: containment is **partially deployed**, not "not deployed". |
| Post-deployment HTTP observations: `/`, `/public.html`, `/pricing.html`, `/login.html` 200; `/api/health/live` 200; `/api/reports/index.json`, `/api/reports/latest.json`, `/api/reports/stats.json`, `/api/v1/cve/live`, `/api/v1/news/feed`, `/api/news/feed` **401**; `/reports/sitemap.xml` **410**; `/api/health`, `/api/feed.json`, `/api/v1/intel/latest.json`, `/api/watchdog/brief` **503**. Production generation remains `2026-12-07T02:19:14Z`. | The 04:03Z-05:59Z anonymous-200 observations of the report catalog, stats and sitemap are **pre-deployment** and superseded. |
| The deployed gateway reports `deploy_commit_sha=development`, `deploy_run_id=local`. | **Immutable deployed-source provenance is not established.** Worker-parity pins must not advance until deployment identity, source provenance and artifact parity are independently verified. |

What remains of containment after the initial deployment (kept distinct, none of it is deployed): (1) the newer Watchdog brief restriction and the policy/verifier changes on `cdb-containment-watchdog` (PR #1166); (2) reconciliation of the observed four-hour edge-cache lifetime (targeted purge inventory and post-purge verification, `docs/ops/RESTRICTED_SURFACE_ACCESS_POLICY.md`); (3) the remaining paid-only intelligence-bearing routes to be re-verified with anonymous / registered-unpaid / paid / expired / invalid identities; (4) protected deployment provenance (the `development`/`local` identity above).

Pull requests (all drafts against `main` `3923ddb25605`, opened under the owner's scoped authorization; no Actions were dispatched; the `main` ruleset requires linear history and declares no required status checks): #1166 `cdb-containment-watchdog`, #1167 `cdb-procedure-v3` (includes the v3.0.1 hotfix; stacked on two containment commits), #1168 `cdb-r11-decision-c`, #1169 `cdb-deps-triage`. The consolidated release candidate is **not** merged wholesale.

## 0. Proof Before Change (this document)

| Field | Entry |
|---|---|
| Objective | One auditable record of every Art. 25 gate, the five distinct release decisions, and the Art. 19 regression/collection results |
| Affected files | `docs/ops/V3_RELEASE_EVIDENCE_MATRIX_20261210.md` (new, documentation only) |
| Existing engine reused | None changed; cites existing reports and tests |
| Evidence modification is required | Mandate Art. 19 (precise counts, assertion-change review), Art. 25 (G01–G36), Art. 26 (item 29) |
| Risk | LOW — documentation; no code, route, schema, auth, payment, Worker or workflow touched |
| Regression risk | None (not imported by any code or test) |
| Rollback | `git revert` the commit |

## 1. The five release decisions (kept distinct)

| Decision | Disposition | Evidence | What moves it |
|---|---|---|---|
| **Security containment** | **NOT RELEASED** — initial containment Worker **deployed by the operator (operator-reported; see §0A; provenance `development`/`local`, not established)**; Watchdog patch, cache reconciliation, remaining paid-only surfaces and provenance corrections IMPLEMENTED/TESTED OFFLINE, not DEPLOYED | **Pre-deployment, superseded by §0A:** Live 2026-12-10T04:03Z: `/api/reports/index.json`, `latest.json`, `stats.json` and `/reports/sitemap.xml` still answer **200 anonymously**; `/api/watchdog/brief` is 503 `intelligence_degraded`, i.e. the Watchdog gate (policy 1.1.0) is not deployed | Protected authority deploys the containment commit, then the identity-aware check (`Invoke-CdbRecovery.ps1 -Mode Verify`, J1–J4) |
| **Commercial R11** | **NOT RELEASED** — IMPLEMENTED, TESTED OFFLINE, MERGED TO `main` (a99fd6dfe2b content); decision C not on `main`; not ADMITTED or DEPLOYED | `GET /` is 9,112 bytes, git blob `40ab253e…`, **byte-identical to the approved R10 baseline**; R11 staged blob `92f55516…` is not live; `/r11/staged/public.html` is 404. PR #1165 was marked ready and **merged by the owner at 2026-12-10T05:58:22Z** (squash commit `3923ddb25605…` on `main`). The merged tree is identical to the PR head `a99fd6dfe2b`, i.e. it does **not** contain decision C (telephone withheld) or the brand-test fix, so the staged R11 pages on `main` still carry the unverified telephone/WhatsApp links until that delta lands. Nothing was deployed by the merge: at 05:59Z `GET /` is still the R10 blob and `/r11/staged/public.html` is 404 | Land the decision-C delta (local branch `cdb-r11-decision-c`) **before any promotion**; protected authority admits and deploys; read-back of the eight pages |
| **Intelligence restoration** | **NOT RESTORED** | `/api/health` 503 `intelligence_stale`; `age_seconds` 265,502 (≈ 73.7 h against a 21,600 s limit); served generation `2026-12-07T02:19:14Z`; `/api/feed.json`, `/api/v1/intel/latest.json`, `/api/preview` 503 | Genuine acquisition → candidate → protected admission → authorised publication → authenticated read-back |
| **Paid-customer acceptance** | **NOT VERIFIED** | No approved paid/unpaid probe identity is available to this session | Operator supplies `CDB_VERIFY_PAID_KEY` / `CDB_VERIFY_UNPAID_KEY` through protected custody; Verify mode J3/J4 |
| **Sustained autonomous continuity** | **NOT CERTIFIED** | 0 unattended production cycles; the factory has not been activated on the host | Host activation; three consecutive eligible unattended cycles (G35) |

Re-observed read-only at 2026-12-10T04:41:41Z (sandbox probe transcript; not stored in the repository, so the values are reproduced inline): unchanged. `/api/health` 503 `intelligence_stale`, `age_seconds` 267,754 (≈ 74.4 h),
generation `2026-12-07T02:19:14Z`; `/api/feed.json` 503; `/api/watchdog/brief` 503; `/api/reports/index.json`, `/api/reports/stats.json`, `/reports/sitemap.xml` 200;
`GET /` 9,112 bytes, git blob `40ab253e…` (R10).

Re-observed after the PR #1165 merge at 05:59Z: `GET /` unchanged (R10 blob `40ab253e…`), `/r11/staged/public.html` 404, `/api/health` 503 `intelligence_stale`, `age_seconds` 272,398, `/api/watchdog/brief` 503. The merge deployed nothing.

Re-observed again at 2026-12-10T05:12Z and 05:28Z: `/api/health` 503 `intelligence_stale`, `age_seconds` 269,606 then 270,528 (about 75.1 h), generation `2026-12-07T02:19:14Z`, 118 advisories; `/api/watchdog/brief` 503 `intelligence_degraded`; `GET /` still the R10 blob. The outage is growing by one hour per hour.

**Final production disposition (G36): NOT RELEASED WORLDWIDE.** The outage persists, R10 is serving, restricted catalog routes are still anonymous.

## 2. Gate matrix G01–G36

| Gate | Classification | Evidence (file / observation) | Missing / owner |
|---|---|---|---|
| G01 Actual production identity | **BLOCKED** (partial) | Anonymous probes (sandbox transcript, not in the repository; values reproduced inline): `/api/health/live` reports `deploy_commit_sha:"development"`, `deploy_run_id:"local"`, so the deployed bundle cannot be tied to a commit from outside; `GET /` equals R10 blob `40ab253e…` | Cloudflare account/Worker/version identity: protected authority |
| G02 Restricted route inventory | **IMPLEMENTED, TESTED OFFLINE** | `docs/ops/RESTRICTED_SURFACE_ACCESS_POLICY.md` §4 (policy 1.1.0 adds the Watchdog brief), `scripts/restricted_surface_verify.py`, `tests/test_restricted_surface_verify.py`, `restricted-surface-policy.test.js` | Live confirmation after deployment |
| G03 Containment deployed | **PARTIALLY DEPLOYED (operator-reported, not independently verified; provenance not established)** — remainder BLOCKED | Initial containment Worker version `6a5917de-f5dd-44d6-bce6-1e2a2c06687e` per §0A; the Watchdog brief patch and the rest are on `cdb-containment-watchdog` (PR #1166), not deployed; `deploy_commit_sha=development` | Protected authority |
| G04 Anonymous exposure resolved | **BLOCKED** | Live: catalog routes 200 anonymous. At 2026-12-10T05:27Z `index.json`/`stats.json` carry `cache-control: public, max-age=14400` with `cf-cache-status: HIT`; `latest.json` `public, max-age=300` | Deploy G03; owner decisions OD-1..OD-4 (below) |
| G05 Direct-origin bypass | **BLOCKED** | Policy §11: static report pages on the Pages origin are **not** closed by the Worker patch; 22,433 committed reports are in a public repository | Owner decision on origin/repository exposure |
| G06 Cache confidentiality | **TESTED OFFLINE** (live BLOCKED) | Restricted handlers assert `private, no-store`/`Vary` in the Worker suite. **Live is not that**: at 2026-12-10T05:27Z the catalog routes are served from the Cloudflare edge (`cf-cache-status: HIT`, `public, max-age=14400` on `index.json` and `stats.json`). Earlier probes this session recorded `private, no-store`; the difference could not be explained from outside, so the later, stricter observation governs. After deployment the edge copies must be purged and re-checked (policy §10 step 5, now marked required). Shared-cache behaviour with two identities not verified | Deploy; purge; Verify mode J1–J4 |
| G07 Paid entitlement | **BLOCKED** (offline suites pass) | Worker auth/entitlement suites pass (§4); no live identity | Operator-supplied probe identities |
| G08 R11 final PR reviewed and integrated | **MERGED TO `main`** (owner, 2026-12-10T05:58:22Z, squash `3923ddb25605`); **decision-C delta not on `main`** | PR #1165 head `a99fd6dfe2b`; merged tree identical to it. The two later commits (`c36c26d7d10` decision C, `f5a56400002` brand test) are re-based onto the new `main` as local branch `cdb-r11-decision-c` (`49fcfa06fe8`; its tree is identical to `f5a56400002`, so the content already tested is unchanged) | Owner: push and review `cdb-r11-decision-c` as a new PR |
| G09 Commercial regression tests | **TESTED OFFLINE** | `test_r11_commercial_staging`, `test_portable_commercial_baseline`, `test_checkout_experience`, `test_public_brand_identity` etc. pass in the final run (§4); the 2 commercial *Worker-parity* pins fail by design until deployment (§4.3) | — |
| G10 Browser/responsive acceptance | **NATIVE VERIFIED for Chromium 158 only** | `docs/ops/COMMERCIAL_R11_STAGING.md` §3/§evidence: 7 staged pages × 12 widths (320–1920), no horizontal scroll, axe-core 4.14.1 = 0 violations (desktop and homepage menu-open), F1 keyboard and F2 TOC checks. **Firefox, WebKit/Safari, iOS, Android, live flows: BLOCKED** (`V3_COMMERCIAL_HANDOFFS_20261210.md` §5) | Cross-browser runs on a host that has them; no WCAG conformance claim |
| G11 Contact policy | **IMPLEMENTED, TESTED OFFLINE** (on branch `cdb-r11-decision-c` only; **`main` still carries the pre-decision-C staged pages**) | Decision C: canonical `contact@cyberdudebivash.in`; telephone withheld from newly promoted assets (0 `tel:`/WhatsApp in the seven staged pages, was 49); no existing operational channel changed or invented | Owner to confirm or decline the phone |
| G12 Commercial functionality | **TESTED OFFLINE** (live BLOCKED) | `verify_commercial_contract.py` 5,782 checks, 0 failed on the staged pages; scripts, forms, link targets, ids and every price asserted identical to R10. Checkout/login/API-key flows on the live origin not exercised | Live functional acceptance after promotion |
| G13 R11 promotion admitted | **BLOCKED** | No admission exists | Protected authority |
| G14 R11 deployment verified | **BLOCKED** | Live `GET /` is the R10 blob | Protected authority + read-back of eight pages |
| G15 R10 rollback readiness | **TESTED OFFLINE** | R10 blobs pinned in `commercial_baseline.APPROVED` and asserted byte-identical; promotion procedure §rollback; R10 is what is serving | — |
| G16 Critical/High alerts triaged | **IMPLEMENTED** | `docs/ops/DEPENDABOT_TRIAGE_20261209.md`: 79 open alerts reconciled to the mandate (8/26/37/8); per-advisory table plus a 34-row per-alert appendix (Appendix A, 10 review fields) for the Critical/High set; reachability analysed manually because GitHub's `reachability.verdict` is `disabled` on every alert | — |
| G17 Release-blocking vulnerabilities resolved | **IMPLEMENTED** (closure on GitHub unverified) | `ad08e401ea9`: `next` 16.3.3→16.4.5, `ws` override 8.23.0, lock-only updates (sharp, follow-redirects, source-map-js, cross-spawn), web3-api `cross-spawn` 7.1.2; `next build` 112 static pages, route set identical to `main` (triage §8.1). Of the 34 Critical/High alerts, 22 are out of range at `ad08e401ea9` and 12 (High, Worker lockfiles) remain as D-1. Expected to close 46 alerts on re-scan (8 Critical, 14 High, 22 Moderate, 2 Low); 33 remain (12 High undici/sharp pinned exactly by `miniflare` via `wrangler`, deferred D-1..D-3), none judged release-blocking | Push, GitHub re-scan; gated wrangler bump |
| G18 PowerShell corrected, parsed natively | **v3.0.0: native parse PASS (operator-reported) but native Audit FAILED; v3.0.1 hotfix IMPLEMENTED; on the host its native fixtures passed except one fixture-context defect (operator-reported); v3.0.2 hotfix IMPLEMENTED, native fixtures 87/87 PASS on PowerShell 7.6.11 (Linux); NOT YET RUN on the Windows host; the operator reports a host Audit of v3.0.1 completed and wrote `audit.json` (one host blocker, WSL Git readiness, being resolved separately)** | v3.0.0 SHA-256 `6b1e2421c6d0c411546a907aacb7a9b8cf0e3e6e158d38c8d19e9bbf36cab932` (`c7a0e285ee4`, superseded); **v3.0.1** `c65d908f55c5`, SHA-256 `23b4fa1e1361ada8a597cdf02c9fb6be030cfa2be7dafa3fb4a6d47934131bf4`; `tests/test_portable_recovery_v301.py` (43 tests; native test skipped without `pwsh`); **v3.0.2** SHA-256 `931161ee95e790aa399c6dba659b125d1d961ddb9a3e06d881f09b6e1bfe8005` (`docs/ops/P0_RECOVERY_PROCEDURE_V3.md` section 0.1), `tests/test_portable_recovery_v302.py`. | Operator runs `Test-CdbRecoveryNative.ps1` then a native Audit (commands in the hand-off message) |
| G19 Windows and WSL runtime | **BLOCKED** | Host-dependent; earlier host observations are in `GATEWAY_RECOVERY_EVIDENCE_MATRIX.md`; WSL ext4 StageRoot deliberately **not** activated (owner decision F) | Operator runs Audit mode |
| G20 Protected authority readiness | **BLOCKED** | Codex-owned; verifiable only from its receipts (Art. 11) | Protected authority |
| G21 Genuine current intelligence | **BLOCKED** | No acquisition has run since the outage; sandbox egress denies feed hosts (e.g. `www.cisa.gov` 403 from the proxy) | Host cycle |
| G22 Provenance and diversity | **IMPLEMENTED, TESTED OFFLINE** | Source-native provenance, eligibility funnel, diversity checks and their tests; nothing live to evaluate | Genuine cycle |
| G23 Current feed and report catalog | **BLOCKED** | Live catalog `generated_at` 2026-12-07T02:21:12Z | Publication |
| G24 Mandatory governance | **TESTED OFFLINE** | §4: regression suite and offline P33; explicitly not a production decision | — |
| G25 Fresh complete candidate | **BLOCKED** | None prepared (needs G21–G24 on live data) | Host cycle |
| G26 Protected admission | **BLOCKED** | — | Protected authority |
| G27 Authorised publication | **BLOCKED** | — | Protected authority |
| G28 Read-back and pointer verification | **BLOCKED** | — | Authorised read-back |
| G29 Authenticated freshness | **BLOCKED** | Live age ≈ 73.7 h | G27/G28 |
| G30 HTTP 503 resolved | **BLOCKED** | Live 503 `intelligence_stale` | G27–G29 |
| G31 Paid-customer operations | **BLOCKED** | — | Probe identities |
| G32 Customer security and tenant isolation | **TESTED OFFLINE** (live BLOCKED) | Worker suite (auth, entitlement, tenant isolation) passes | Live J1–J4 |
| G33 Factory installed and active | **IMPLEMENTED** (not active) | Portable ingest job registered in the existing factory registry, disabled until the owner enables it | Host activation |
| G34 Automatic operational recovery | **TESTED OFFLINE** | 38-scenario failure-injection matrix mapped to real tests | Live observation |
| G35 Three unattended cycles | **BLOCKED** | 0 cycles | Time and G33 |
| G36 Final disposition | **Recorded: NOT RELEASED WORLDWIDE** | §1 | — |

Operator native parse (G18), run from the repository root in PowerShell 7 or Windows PowerShell:

```powershell
$t=$null;$e=$null;[System.Management.Automation.Language.Parser]::ParseFile("$PWD\ops\portable_pipeline\windows\Invoke-CdbRecovery.ps1",[ref]$t,[ref]$e)|Out-Null;"{0} parse errors" -f $e.Count
(Get-FileHash .\ops\portable_pipeline\windows\Invoke-CdbRecovery.ps1 -Algorithm SHA256).Hash
```

Expected: `0 parse errors` and the SHA-256 above. Only then may G18 be called NATIVE VERIFIED.

### 2.1 Evidence ladder per gate

Each row describes the capability or artifact behind the gate, not the gate's pass/fail (that is the Classification in §2). `Y` = reached with evidence, `P` = partial (see note), `N` = not reached, `–` = rung does not apply to this gate. The highest rung is the last `Y` in order; a `P` never counts as reached.

| Gate | IMPL | TEST OFFLINE | INTEG | NATIVE | ADMIT | DEPLOY | PUBLISH | LIVE | CUSTOMER | Highest rung reached | Note |
|---|---|---|---|---|---|---|---|---|---|---|---|
| G01 Actual production identity | – | – | – | – | N | N | – | P | – | none (partial: LIVE VERIFIED) | Anonymous only: `GET /` equals the R10 blob; commit identity is not externally observable |
| G02 Restricted route inventory | Y | Y | Y | – | N | N | – | N | – | INTEGRATED | Policy 1.1.0 + verifier + tests |
| G03 Containment deployed | Y | Y | Y | – | N | N | – | N | – | INTEGRATED | The Watchdog patch is not deployed; the initial containment deployment is operator-reported only (§0A), so no DEPLOYED rung is claimed here |
| G04 Anonymous exposure resolved | Y | Y | Y | – | N | N | – | N | – | INTEGRATED | Catalog routes still 200 anonymous live |
| G05 Direct-origin bypass | N | N | N | – | N | N | – | N | – | none | Analysis only (policy §11); no mitigation exists |
| G06 Cache confidentiality | Y | Y | Y | – | N | N | – | N | – | INTEGRATED | Live edge serves the catalog publicly (`HIT`, 14,400 s): the confidentiality property is **not** present live; two-identity check not run |
| G07 Paid entitlement | Y | Y | Y | – | N | N | – | N | N | INTEGRATED | Existing code and suites; no live identity |
| G08 R11 PR reviewed and integrated | Y | Y | Y | – | N | N | – | N | – | INTEGRATED | PR #1165 merged to `main` by the owner (a99fd6dfe2b content); decision-C delta only on a local branch |
| G09 Commercial regression tests | Y | Y | Y | – | N | N | – | N | – | INTEGRATED | Two Worker-parity pins fail by design until deployment |
| G10 Browser/responsive acceptance | Y | Y | Y | P | N | N | – | N | N | INTEGRATED (partial: NATIVE VERIFIED) | NATIVE partial: Chromium 158 only; Firefox, WebKit, iOS, Android not run |
| G11 Contact policy | Y | Y | Y | – | N | N | – | N | – | INTEGRATED | Decision C is on the local `cdb-r11-decision-c` branch only; `main` has the pre-decision-C staged pages |
| G12 Commercial functionality | Y | Y | Y | – | N | N | – | N | N | INTEGRATED | Contract verified on staged pages only |
| G13 R11 promotion admitted | – | – | – | – | N | N | – | – | – | none | No admission exists |
| G14 R11 deployment verified | – | – | – | – | N | N | – | N | – | none | Live `GET /` is R10 |
| G15 R10 rollback readiness | Y | Y | Y | – | – | – | – | P | – | INTEGRATED (partial: LIVE VERIFIED) | R10 observed serving; the rollback action itself was not exercised |
| G16 Critical/High alerts triaged | Y | – | Y | – | – | – | – | – | – | INTEGRATED | Analysis document; per-alert appendix |
| G17 Release-blocking vulns resolved | Y | Y | Y | – | – | N | – | N | – | INTEGRATED | Frontend not deployed by any repo workflow; GitHub re-scan not run |
| G18 PowerShell parsed natively | Y | Y | Y | N | N | – | – | – | – | INTEGRATED | No `pwsh` in the sandbox |
| G19 Windows and WSL runtime | Y | Y | Y | P | N | – | – | – | – | INTEGRATED (partial: NATIVE VERIFIED) | NATIVE partial: earlier script versions only; v3 not run on the host |
| G20 Protected authority readiness | – | – | – | – | N | – | – | N | – | none | Codex-owned; receipts only |
| G21 Genuine current intelligence | Y | Y | Y | N | N | – | N | N | – | INTEGRATED | Capability exists; no genuine acquisition has run |
| G22 Provenance and diversity | Y | Y | Y | N | N | – | – | N | – | INTEGRATED | Nothing live to evaluate |
| G23 Current feed and report catalog | Y | Y | Y | N | N | – | N | N | – | INTEGRATED | Live catalog is the 2026-12-07 generation (see 2.2) |
| G24 Mandatory governance | Y | Y | Y | – | – | – | – | – | – | INTEGRATED | Offline P33 is not a production decision |
| G25 Fresh complete candidate | Y | Y | Y | N | N | – | – | – | – | INTEGRATED | Capability only; **no candidate exists** |
| G26 Protected admission | – | – | – | – | N | – | – | – | – | none |  |
| G27 Authorised publication | – | – | – | – | N | – | N | – | – | none |  |
| G28 Read-back and pointer verification | – | – | – | – | – | – | – | N | – | none |  |
| G29 Authenticated freshness | – | – | – | – | – | – | – | N | – | none | Live age about 74.9 h |
| G30 HTTP 503 resolved | – | – | – | – | – | – | – | N | – | none | Live 503 `intelligence_stale` |
| G31 Paid-customer operations | – | – | – | – | – | – | – | N | N | none | No probe identities |
| G32 Customer security and tenant isolation | Y | Y | Y | – | N | N | – | N | – | INTEGRATED | Worker suite only |
| G33 Factory installed and active | Y | Y | Y | N | – | – | – | – | – | INTEGRATED | Registered, disabled; not activated on the host |
| G34 Automatic operational recovery | Y | Y | Y | N | – | – | – | N | – | INTEGRATED | 38-scenario matrix mapped to tests |
| G35 Three unattended cycles | N | N | N | N | – | – | – | N | N | none | 0 cycles |
| G36 Final disposition | – | – | – | – | – | – | – | – | – | none | Recorded: NOT RELEASED WORLDWIDE |

Rungs reached anywhere on the ladder: IMPLEMENTED, TESTED OFFLINE and INTEGRATED (local candidate only). **No gate has reached ADMITTED, DEPLOYED, PUBLISHED, LIVE VERIFIED or CUSTOMER ACCEPTED**, and NATIVE VERIFIED is partial for G10 and G19 only.


### 2.2 Live report-catalog observations (read-only, anonymous)

| Observation (2026-12-10) | Value |
|---|---|
| `/api/reports/index.json` `generated_at` | `2026-12-07T02:21:12Z` |
| `/api/reports/index.json` `validated_at` | **Equal to the request time of each probe** (05:12:38.648Z in this session's probe; 04:45:25.596Z in an independent observation). It is a per-request stamp and is **not** publication or freshness evidence. A newer `validated_at` does not mean a fresh publication. |
| `index.json` counts | `total_candidates` 34, `customer_ready_count` / `reports_listed` 17, `withheld_count` 17 |
| `/api/reports/stats.json` | `total_reports` 39, `last_generated` `2026-12-07T01:29:30Z` |
| Coherence | `index.json` (34 / 17 / 17) and `stats.json` (39) disagree, and their generation stamps differ. `report_catalog_chronology_precheck()` is designed to publish index, latest and stats as one generation or none; the live trio is not consistent with that having been the last publication. The cause cannot be determined without publisher receipts or R2 access, which this session does not have. |
| Access | All three answered **200 anonymously**. At 05:27Z `index.json` and `stats.json` were `public, max-age=14400` with `cf-cache-status: HIT`; `latest.json` `public, max-age=300`. (The 04:03Z and 04:41Z probes had recorded `private, no-store` for these routes; the cause of the difference cannot be established from outside.) That is the G04 containment item, separate from the staleness, and it makes the post-deploy cache purge **required**: a missed purge can leave pre-policy copies at the edge for up to four hours. |

## 3. Open owner decisions that gate the matrix

| ID | Decision | Gates |
|---|---|---|
| OD-1 | Anonymous classification of the FREE feed projections | G04 |
| OD-2 | The `ai-feed` teaser | G04 |
| OD-3 | `/api/v1/cve/stats` | G04 |
| OD-4 | Detection-rules manifest | G04 |
| OD-5 | `test_every_workflow_display_name_is_v201`: three newer manual/disabled workflows do not carry `v201.0` in `name:` (`p0-eicc-premerge-gate.yml`, `p0-r19-live-intel-release-truth.yml`, `sentinel-branding-check.yml`). The mandate forbids renaming disabled workflows to satisfy obsolete naming assertions, so the test is left failing; retire the convention or rename (owner) | G09/G24 |
| OD-6 | Public-repository exposure of 22,433 committed report files | G05 |
| OD-7 | Phone number (decision C): confirm or decline | G11 |
| OD-8 | If the former literal in `watchdog-canary.test.js` was ever a real key it is in git history; treat as exposed and rotate (protected custody) | G04 hygiene |

## 4. Art. 19 regression and collection results

Environment: sandbox, scratch venv with **only repo-declared pins** installed (boto3 1.35.99, botocore 1.35.99, httpx, fastapi 0.141.1,
starlette, pydantic 2.13.4, python-multipart, stripe 7.11.0, structlog, opentelemetry-*, prometheus-fastapi-instrumentator,
pydantic-settings, pytest-asyncio, networkx). No arbitrary dependency was installed. `www.cisa.gov` is proxy-denied, so a few tests that
attempt a network call exercise their offline fallback.

### 4.1 Counts

| Run | Tree | Collected | Passed | Failed | Skipped | Collection errors |
|---|---|---|---|---|---|---|
| A. Pristine `origin/main` (`390dc5914fa`), plain `pytest tests` after the collection fix | main | 9,250 | — | — | — | 0 (before the fix: 3 sibling-import errors; whole-suite abort on missing `boto3`) |
| B. Integrated candidate before this session's test corrections (`dfe47f89c57`) | rc | 9,410 | 9,350 | **43** | 17 | 0 |
| C. Integrated candidate with corrections, before the containment merge (`3c28e45a991`) | rc | 9,412 | 9,390 | **5** | 17 | 0 |
| D. Earlier integrated candidate `6553c576d87` | rc | 9,412 | 9,391 | **4** | 17 | 0 |
| E. **Final integrated candidate** `68a3158bbfa6eca5805d3ca2310a2ea9e3fd3595` (rebuilt from the final branch tips; 218 subtests passed; 727 s; 0 collection errors) | rc | 9,412 | 9,391 | **4** | 17 | 0 |

All 43 failures of run B also fail on pristine main with the same environment, so **the merged work introduced 0 failures**. Run E's
failure list (identical to run D's) is the residual in §4.3. Two earlier attempts to run this tree were stopped by me and are **not counted**: one overlapped a disk-full condition caused by creating a second checkout, the other was superseded by a docs-only rebuild. Run E is a clean, complete run. The release-candidate HEAD recorded in the hand-off message is run E's tree plus later documentation-only merges (its diff against `68a3158bbfa` touches `docs/ops/` files only).

Other suites on the final tree:

| Suite | Result |
|---|---|
| Worker node suite (`cd workers/intel-gateway && node --test src/__tests__/*.test.js src/__tests__/*.test.mjs`), re-run on `68a3158bbfa` | 1,286 tests, 1,286 pass, 0 fail, 0 skipped (run from `workers/intel-gateway`; run from the repository root three tests report ENOENT because they open `src/index.js` relative to the working directory, which is a harness artefact, not a defect) |
| `scripts/regression_tests.py` | 41 PASS, 0 FAIL of 41 (the "21/21" in `CLAUDE.md` is stale; the suite has 41 tests) |
| `scripts/p33_production_certification.py` (offline) | `WORLDWIDE_RELEASE`, 21/26 gates passed, 5 warnings, **0 blockers** (warnings: confidence range on 30 items, MITRE coverage 43.1 %, IOC coverage 4.6 %, detection-bundle coverage 0.0 %, TTP coverage 43.1 %). Offline certification of the committed data; **not** a production decision |
| Per-suite groups on `68a3158bbfa` (second checkout) | R11 staging `test_r11_commercial_staging.py` **83 pass**; `test_checkout_experience` + `test_public_brand_identity` **18 pass**; `test_portable_commercial_baseline` **12 pass**; recovery v3 + identity + procedure (`test_portable_recovery_v3*.py`, `test_portable_verify_identity.py`, `test_portable_recovery_procedure.py`) **124 pass**; restricted-surface (`test_restricted_surface_verify.py`, `test_marketplace_key_secrecy.py`) **56 pass, 1 skipped** (no local marketplace state); all 36 `test_portable_*.py` files **1,173 pass, 3 fail (the §4.3 Worker-parity pins), 2 skipped (PowerShell 7 absent)**; factory (`tests/*factory*.py`) **151 pass**; report renderer + dossier (`test_generate_intel_reports*.py`, `test_p0_ai_insight_evidence_boundaries.py`, `test_dossier_integrity_p0_721.py`) **243 pass, 2 skipped** (TLP-restricted fixtures). No pytest file is named for dependencies; the dependency change is validated by the frozen installs and builds below and by the three Worker-parity pins in §4.3 |
| Commercial contract verifier (`python3 scripts/verify_commercial_contract.py`) on `68a3158bbfa` | **5,782 checks, 0 failed** |
| `platform/frontend` (`pnpm install --frozen-lockfile --ignore-scripts`, `next build`) | OK; 112 static pages (measured on the dependency branch) |
| `web3-api` (`npm ci --ignore-scripts`, `node --check server.js`) | OK; jest finds no tests (exit 0) |

### 4.2 How the 43 were resolved (root cause verified against the product code for each)

| Count | Family | Root cause | Resolution |
|---|---|---|---|
| 13 | `test_v27_modules` ×6, `test_v29_modules` ×7 | Repo-declared `pytest-asyncio` / `networkx` not installed | Environment only; installed from `requirements_v25/v27/v29`; both files pass (57) |
| 9 | `test_r2_state_migration_wiring` | Tests took the **first** job of `sentinel-apex.yml`; a 2-step `capture-prior-receipt` job now precedes the 195-step orchestrator `generate-and-sync` | Select the orchestrator by step count; one assertion also accepts `!cancelled()` and requires `continue-on-error`. **No workflow edited** |
| 2 | `test_frontend_api_coverage_gate` | Same first-job assumption | Same fix |
| 3 | `test_generate_intel_reports_financial_impact` | The report builder's severity-derived deadline wording was replaced by `_public_report_action_contract` (P0 #721) | Assertions repointed to the live directives; the false-like-KEV negative test had become vacuous and now asserts the live KEV directive is absent (positive control verified) |
| 4 | `test_dashboard_single_source` ×3, `test_customer_metric_integrity` ×1 | R10 loads `/js/<n>.js?v=<sha256[:12]>`; tests pinned the bare tag | Regex with optional `?v=<hex>`; removal, wrong path or non-hex token still fails (verified) |
| 1 | `test_p0_publish_window_race_and_stale_manifest_guard` | `build_upload_plan()` publishes the three report-catalog keys as one coherent generation and withholds all three unless the precheck passes (intended, fail-closed); the test supplied only `index.json` | Test isolates the stale-manifest filter; a new test asserts the fail-closed behaviour; the precheck keeps `test_r2_report_catalog_contract_gate.py` |
| 1 | `test_p0_ai_insight_evidence_boundaries` | Fixture is a SQL-injection CVE; "customer asset inventory" belongs to the generic branch | Asserts the two real questions plus the "No customer-environment exposure" disclaimer |
| 1 | `test_dashboard_freshness_contract` | The snapshot's guard is now strict decimal parse + `Number.isFinite` + range 0..10 (stricter than `isFinite`) | Asserts that guard and that no other path adds to the sum |
| 1 | `test_customer_onboard_control_plane` | The package text is hard-wrapped; "data-residency guarantee" split across a newline | Compare on normalised whitespace; asserts the full disclaimer |
| 1 | `test_true_intel_ingestor_p40` | Hard-coded 2026-08 timestamps fell outside the ingestor's 120-day window from 2026-12-04 (`NVD_RECONCILIATION_REQUIRED`, correct product behaviour) | Timestamps derived from the clock |
| 1 | `test_deploy_provenance_contract` | Pinned `SHA="\${GITHUB_SHA}"`; with the backslash the script assigns literal text and its own 40-hex check always fails | Pins the correct unescaped form; all other assertions unchanged |
| 1 | `test_global_release_hardening` | Asserted the push/cron triggers the owner retired on 2026-12-02 (strict profile v2), contradicting the passing `test_actions_lean_profile` | Replaced by: manual-only, no automatic trigger re-added, migration target recorded in the registry and ledger |
| 1 | `test_marketplace_key_secrecy` | `watchdog-canary.test.js` tracked a key-shaped literal (never printed here) | Marker assembled at runtime from a clearly synthetic value; leak regex derived from it (full and partial leaks still detected, verified); scan unweakened |
| 3 | Worker-parity pins: `test_portable_admission_evidence::…worker_sources_equal_the_r10_main_commit…`, `test_portable_commercial_security::…gateway_worker_source…unmodified_r10_source` and `…touches_no_worker_commercial_asset_or_route_configuration` | They pin the Worker sources and branch scope to the R10 main commit; main itself has moved past it, and the containment commit changes Worker source | **Left failing by instruction** ("reconcile Worker pins only after actual protected deployment"); not edited |
| 1 | `test_v201_surface_convergence::test_every_workflow_display_name_is_v201` | Three newer manual/disabled workflows do not carry `v201.0` in `name:` | **Left failing by instruction** (do not rename disabled workflows to satisfy an obsolete naming assertion); OD-5 |

Sum: 13+9+2+3+4+1+1+1+1+1+1+1+1+3+1 = 43. Of these, 39 are resolved and 4 remain (§4.3).

Also failing on pristine main, fixed earlier in PR #1165's commit `a99fd6dfe2b` (not among the 43 because the candidate already contains it):
`test_dossier_integrity_p0_721` (4 on main), `test_v201_surface_convergence::test_feed_panels_accept_a_raw_array…` (the `?v=` class),
`test_public_brand_identity` (2 on main; the original `>= 4` was never satisfiable on source and branding is applied at **build** time, not at the edge).
Collection: three NVD/CISA tests imported a sibling test module by bare name, which broke plain `pytest` collection; each now inserts its own
directory into `sys.path` before the import (plain: 21 pass, with the sibling modules in one session: 51).

### 4.3 Residual failures on the final tree (not edited, by instruction; unchanged in run E)

| Test | Cause | Why it is left |
|---|---|---|
| `test_portable_admission_evidence::test_this_branchs_worker_sources_equal_the_r10_main_commit_when_the_clone_holds_it` | Pins the Worker sources to the R10 main commit. Main has already moved past it, and the containment commit changes Worker source on purpose | Mandate Art. 19: reconcile Worker pins **only after actual protected deployment**; editing the pin would hide the fact that no deployment has happened |
| `test_portable_commercial_security::test_the_gateway_worker_source_used_by_the_gate_is_the_unmodified_r10_source` | Same pin, gate variant | Same |
| `test_portable_commercial_security::test_this_branch_touches_no_worker_commercial_asset_or_route_configuration` | Branch-scope guard: any change under `workers/` or outside its allow-list fails. The candidate intentionally includes the containment Worker change, the R11 pages (their own allow-list entry is the F8 one) and the Art. 18 dependency files | Guard describes the earlier recovery branch; it must be re-scoped by the owner when the work is admitted |
| `test_v201_surface_convergence::test_every_workflow_display_name_is_v201` | `p0-eicc-premerge-gate.yml`, `p0-r19-live-intel-release-truth.yml`, `sentinel-branding-check.yml` carry no `v201.0` in `name:` | Mandate: do not change disabled workflow identities merely to satisfy obsolete naming assertions; OD-5 |

None of the four is a customer-facing defect and none was introduced by the work in this candidate (all four fail on pristine main). They are reported, not excluded or edited.

### 4.4 Skipped tests (17)

17 skipped, none introduced by this work; each is a precondition, not a hidden failure:

| Count | Test | Reason |
|---|---|---|
| 6 | `test_stix_schema.py:210` | `data/stix/feed_manifest.json` is generated at runtime and not in VCS |
| 2 | `test_stix_schema.py:173,183` | `stix2` library not installed (not installed here; not a repo-pinned dependency of the tested path) |
| 1 | `test_bounded_rss_fetch.py:120` | `feedparser` not installed |
| 1 | `test_ci_consolidation.py:149` | `actionlint` not installed |
| 2 | `test_portable_handoff.py:316`, `test_portable_holds.py:827` | **PowerShell 7 not available in the sandbox**: the two native-adapter tests are not run here (same gap as G18) |
| 2 | `test_dossier_integrity_p0_721.py:923,934` | The eight dossier source records are TLP-restricted and deliberately not in this public repository; golden fixtures absent |
| 1 | `test_dashboard_single_source.py:246` | `EICC_DATA_URLS` no longer in `index.html` (regression simulation target removed by design) |
| 1 | `test_cdb_safe_http.py:94` | The helper itself is the single audited call |
| 1 | `test_marketplace_key_secrecy.py:149` | No local marketplace state (expected on a fresh clone) |

### 4.5 Assertion-change review (mandate: dossier integrity, branding, and every other change)

A change is accepted only if (1) the old assertion is shown to be stale against the product source, (2) the new assertion checks the same guarantee
or a stricter one, and (3) a negative control shows it still fails when the guarantee is broken.

| Test | Old assertion | Why stale (source) | New assertion | Guarantee |
|---|---|---|---|---|
| dossier TLP policy | `first_party_public_sources == []` | #1159 added exactly two reviewed first-party public sources through the documented migration mechanism | pins exactly (`nist nvd`, `nvd_metadata_v1`) and (`cisa kev`, `cisa_kev_v1`), hosts non-empty, `legacy_white_treated_as_clear` False; the default-deny/fail-closed assertions are unchanged | **Stricter** (any third source fails) |
| dossier KEV/priority ×3 | "IMMEDIATE PATCH REQUIRED", "PRIORITY NOT DETERMINED" | `generate_intel_reports.py` / `report_enhancer.py` emit "PATCH IMMEDIATELY", "priority not determined", "KEV status not verified", "(absence does not prove no exploitation)" | those real strings | Same: no fabricated deadline; KEV directive only on KEV evidence |
| brand identity | `>= 4` on source | Unsatisfiable; branding is a build step | source `>= 2` + built-page test | **Stricter** (tests the artefact customers receive) |
| checkout contacts | two hard-coded addresses (one the retired personal address) | Owner policy: one canonical channel set, held in `config/commercial-contract.json` (`contact`) | read from the SSOT; additionally asserts the legacy personal address is absent | **Stricter**; no duplicated constant |
| script-tag assertions ×5 tests | bare `<script src="/js/x.js"></script>` | R10 cache-busting `?v=<sha256[:12]>` (`scripts/homepage_source.py`) | optional `?v=<hex>` regex | Same (path is the guarantee); negative control verified |
| financial impact ×3 + false-like KEV | retired strings | `_public_report_action_contract` | live strings; vacuous negative made real | Same / **stricter** |
| NaN guard | exact JS spelling | strict-decimal + range guard | structural regex | **Stricter** |
| R2 wiring ×9, coverage gate ×2 | first job | orchestrator is the 195-step job | job by step count | Same (step ordering still asserted) |
| deploy provenance | `\${GITHUB_SHA}` | broken shell | `${GITHUB_SHA}` | **Stricter** (pins a working script) |
| customer certification | push + cron | owner retired both (2026-12-02) | manual-only + registry/ledger record | Different, owner-aligned; tracks the migration instead of the retired trigger |
| key secrecy canary | literal | tracked key-shaped value | runtime-assembled synthetic | Same; scan unweakened |
| `test_portable_commercial_security` allow-list | n/a | R11 adds `commercial/r11/` and its builder (F8) | allow-list entry | `protected` assertion unchanged |
| key-manager `metric-truth-boundary.test.js` | `doesNotMatch sessionStorage.(set\|get)Item('sentinel_token…')` and the old failure wording | R10 (#1163) restores a session from the login JWT that `login.html` keeps in sessionStorage (tab-scoped) | no `localStorage`, no `sessionStorage.setItem`, the restore path goes only through `authenticateCredential(token, true)` with a server-verified JWT (`requireJwt && verdict.jwt !== true`), and on any failure the token is cleared and the gate is shown again | **Stricter** (states the property instead of a string) |

## 5. Push set (pushed on the owner's explicit instructions, never forced; see §0A for the PR numbers)

| Branch | Tip | Contents | Note |
|---|---|---|---|
| `cdb-containment-watchdog` | `25fb7b82db8` pushed; `9ea7afa32a7` local | Watchdog brief gate, policy 1.1.0, key-manager and canary test corrections; `9ea7afa32a7` is a docs-only correction (the post-deploy cache purge is required) | **`9ea7afa32a7` pushed** (fast-forward, verified with `git ls-remote`); draft PR #1166 opened under the owner's scoped authorization. Worker change: deploy only via the protected authority |
| `cdb-r11-decision-c` | `49fcfa06fe8` | `main` (`3923ddb25605`) + decision C + brand-test fix; tree identical to the earlier `f5a56400002` | Replaces the earlier plan to fast-forward `cdb-r11-final`: that PR is merged, so `f5a56400002` must **not** be pushed to it. **Pushed** (new branch, no force); draft PR #1168 |
| `cdb-procedure-v3` | `c65d908f55c5` (v3.0.0 was `c7a0e285ee4`) | `Invoke-CdbRecovery.ps1` v3.0.1 hotfix + procedure doc + native fixtures | **Pushed** (fast-forward, no force); draft PR #1167. v3.0.0 native parse PASS and native Audit FAIL are operator-reported (§0A); v3.0.1 is not yet native-verified |
| `cdb-deps-triage` | `2a32e457daf` (dependency change `ad08e401ea9` + per-alert appendix) | Dependabot triage + minimal dependency corrections | `test_portable_commercial_security` branch-scope guard lists allowed paths; the dependency files are owner-authorised by Art. 18 and fall outside that old allow-list. **Pushed** (no force); draft PR #1169 |
| `cdb-v3-closeout` | the branch tip (its SHA is given in the hand-off message; a document cannot contain its own commit id) | Test corrections, collection fix, handoffs, this matrix | Tests and docs only |

`cdb-release-candidate` is a local integration used to measure the combined result; **it is not for push** and is not on `main`. Its HEAD is given in the hand-off message (the earlier measured tip was `6553c576d87`).

## 6. Rollback

Every change is additive to tests, docs, or a single reviewed dependency/Worker policy commit. Revert by branch: `git revert <sha>`; for the dependency
branch restore `platform/frontend/{package.json,pnpm-lock.yaml}` and `web3-api/package-lock.json` from `origin/main`. R10 remains the serving
baseline throughout; the Worker and commercial pages are changed only by the protected authority.

## 7. Reuse Report

| Metric | Result |
|---|---|
| Existing P-layer engines reused (called, not re-implemented) | All (no engine changed) |
| Existing API routes extended | 0 new; policy 1.1.0 extends the existing restricted-surface table |
| New engines introduced | 0 in this document's branch |
| Duplicate engines / routes introduced | **0 / 0** |
| Backward compatibility preserved | PASS (tests, docs and reviewed dependency lock changes only on this branch) |
| Certification chain intact | PASS (P33 `WORLDWIDE_RELEASE`, 0 blockers; `ci_stats_extract.py p33` returns `WORLDWIDE_RELEASE 0 5 21 26`) |
| Regression suite | 41 PASS, 0 FAIL of 41 |

## 8. Document identity

| Document | Repository path |
|---|---|
| This matrix | `docs/ops/V3_RELEASE_EVIDENCE_MATRIX_20261210.md` |
| Commercial hand-offs | `docs/ops/V3_COMMERCIAL_HANDOFFS_20261210.md` |
| Dependabot per-alert review | `docs/ops/DEPENDABOT_TRIAGE_20261209.md` (on `cdb-deps-triage`) |
| Recovery procedure | `docs/ops/P0_RECOVERY_PROCEDURE_V3.md` and `ops/portable_pipeline/windows/Invoke-CdbRecovery.ps1` (on `cdb-procedure-v3`) |

A file cannot contain its own commit id or SHA-256. The source revision and the SHA-256 of each document are given in the hand-off message and can be re-derived
with `git rev-parse <branch>` and `git show <branch>:<path> | sha256sum`. The recovery script digest recorded in G18 is
`6b1e2421c6d0c411546a907aacb7a9b8cf0e3e6e158d38c8d19e9bbf36cab932` for v3.0.0 (superseded); the v3.0.1 digest is `23b4fa1e1361ada8a597cdf02c9fb6be030cfa2be7dafa3fb4a6d47934131bf4` at `c65d908f55c5` (superseded); the v3.0.2 digest is `931161ee95e790aa399c6dba659b125d1d961ddb9a3e06d881f09b6e1bfe8005`.
