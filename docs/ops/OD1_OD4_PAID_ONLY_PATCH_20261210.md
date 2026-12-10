# OD-1..OD-4 paid-only intelligence boundary: restricted-surface policy 1.2.0 (2026-12-10)

Status ladder, stated plainly: **IMPLEMENTED and TESTED in this branch. NOT MERGED. NOT DEPLOYED. NOT VERIFIED on production.** Nothing in this change publishes, deploys, purges
or touches a credential, a KV namespace, a D1 database or an R2 bucket. Production behaviour changes only when the protected authority deploys the reviewed Worker.

Base: `main` `4d950e360ec325ce33f350261e9f16675b213c1a` (deployment transaction `cdb-local-20261210T094604Z-ec1d2ba5`, Worker version `1b539834-7bf8-4742-aa4b-5327c4b572bc`, gateway 201.0).
Companion to `docs/ops/RESTRICTED_SURFACE_ACCESS_POLICY.md` (section 19 records this amendment) and `docs/ops/PAID_ONLY_BOUNDARY_AUDIT_20261210.md` (finding F6).

## 1. Proof Before Change

| Field | Entry |
|---|---|
| Objective | Resolve the four open owner classifications OD-1..OD-4 (policy 18.3) as **paid-only**: 24 additional exact routes answer an anonymous caller 401 and a registered-but-unpaid caller 403, answer PRO / ENTERPRISE / MSSP exactly as before, and are never stored in or replayed from a shared cache. Public commercial pages, acquisition, onboarding, pricing and payment are untouched. |
| Affected files | Policy and planes: `workers/intel-gateway/src/restricted-surface-policy.js`, `cors-policy.js`, `first-party-plane.js`, `config/cors_public_wildcard_allowlist.json`. Verifier: `scripts/restricted_surface_verify.py`. Portable-pipeline consumers: `ops/portable_pipeline/diagnose.py`, `ops/portable_pipeline/verify.py`. Tests: 1 new Worker file, 13 existing Worker test files, 4 Python test files (section 5). Docs: this file and policy section 19. **`workers/intel-gateway/src/index.js` is not modified.** |
| Existing engine reused | The single enforcement point already in `index.js` `handleRequest` (`classifySurface` / `evaluateRestrictedAccess` after `resolveAuth()`), `READ_ROUTE_ALIASES` canonicalisation, `isEdgeCacheableRequest` (excludes restricted surfaces from shared-cache read and write), `requiresPrivateDelivery` / `enforcePrivateDelivery`, `isPaidEntitled`. The change is **data**: 24 entries in `RESTRICTED_EXACT_SURFACES` plus the removal of the same paths from two allow-lists that must be disjoint from it. |
| Evidence the modification is required | The owner's classification of OD-1..OD-4 (mandate P0-B). Without it, each route starts serving a FREE projection anonymously the moment the feed is fresh (`PAID_ONLY_BOUNDARY_AUDIT_20261210.md` F6). The two allow-lists are pinned disjoint from the policy by `tests/test_public_repo_zero_trust_gates.py`, so they must change in the same commit. |
| Risk classification | Code change: **LOW** (data only, no new branch in the request path). Consumer impact: **MEDIUM and owner-intended** (every anonymous caller of these routes now receives 401; section 6). Re-scoped by keeping `index.js`, auth, billing, D1/KV/R2 and the handlers untouched. |
| Expected regression risk | Anonymous front-end tiles and anonymous CI/ops probes of the 24 routes (section 6). Existing tests that pinned "anonymous reaches the handler" (46 tests, section 5). Nothing else: public routes, paid routes and the Watchdog session path are pinned by new tests. |
| Rollback plan | Revert this PR and redeploy; or the protected authority rolls the Worker back to version `1b539834-7bf8-4742-aa4b-5327c4b572bc`. No data migration, no KV/R2/D1 change, nothing to purge on rollback (refusals are `no-store`). |

## 2. What changes (policy 1.1.0 to 1.2.0)

`RESTRICTED_EXACT_SURFACES` grows from 7 to 31 entries. Surface ids appear in the audit record of a credentialed refusal.

| Owner id | Routes (anonymous 401, unpaid 403) | Surface id |
|---|---|---|
| OD-1 | `/api/feed.json`, `/api/feed`, `/feed.json` | `intel_feed` |
| OD-1 | `/latest.json`, `/api/v1/intel/latest.json` | `intel_latest` |
| OD-1 | `/api/preview`, `/api/preview/` | `intel_preview` |
| OD-1 | `/api/v1/intel/stats`, `/api/v1/stats` (same handler) | `intel_stats` |
| OD-1 | `/api/v1/intel/apex.json` (alias `/api/v1/intel/apex`), `/api/v1/intel/ai_summary.json` (alias `/api/v1/intel/ai_summary`) | `intel_apex`, `intel_ai_summary` |
| OD-1 | `/api/v1/intel/{defcon,campaigns,ransomware,apt,epss,pulse,darkweb}` | `intel_<name>` |
| OD-1 | `/api/v1/intel/cybermap`, `/api/v1/geo/cybermap` (same handler) | `intel_cybermap` |
| OD-2 | `/api/ai-feed/live`, `/api/ai-feed/health` | `ai_feed_live`, `ai_feed_health` |
| OD-3 | `/api/v1/cve/stats` | `cve_stats` |
| OD-4 | `/api/v1/intel/detection_rules_manifest.json` | `detection_rules_manifest` |

Removed from the anonymous planes in the same commit (they must stay disjoint from the policy): 19 paths from `PUBLIC_EXACT_PATHS` and `config/cors_public_wildcard_allowlist.json` (42 to 23 entries), 18 paths from `FIRST_PARTY_READ_PATHS`.
`RESTRICTED_SURFACE_POLICY_VERSION` is `1.2.0` (additive; every exported symbol preserved).

Behaviour on every route above, asserted through the real router (no auth stubs):

| Caller | Answer |
|---|---|
| anonymous | 401 `authentication_required`, `Cache-Control: no-store`, no wildcard CORS, no content, **zero R2 reads, no KV, no quota, no audit write** |
| registered key, no paid entitlement | 403 `entitlement_required` with the upgrade path only |
| invalid or expired credential | 401 (429/503 where the credential check itself says so), never the feed |
| administrator secret only | 401: the admin secret is not an entitlement |
| PRO / ENTERPRISE / MSSP | unchanged handler answer; `private, no-store`; never shared-cacheable; never stored for replay |
| paid Cyber Watchdog session token (`aud cdb-watchdog`) | still reads `/api/ai-feed/live`; refused on every other route in the set |
| `OPTIONS` | allowed, no content, no wildcard grant |
| spelling variants (trailing slash, case, `//`, percent-encoding) | the router matches exact paths, so none reaches a handler; a sweep test proves none returns intelligence |
| a copy stored in the shared edge cache before the policy | not read for these paths (`isEdgeCacheableRequest`); proven by a test that seeds one |

## 3. Blast radius (nine dimensions)

| Dimension | Assessment |
|---|---|
| Files | Section 1. No change under `functions/`, `wrangler.toml`, billing, auth or any P-layer handler. |
| Imports | `restricted-surface-policy.js` is zero-import. Importers: `index.js`, `first-party-plane.js`, `cors-policy.js` tests, the new test file. Exports unchanged. |
| Routes | The 24 routes of section 2 (31 with the earlier 7). Every other route is byte-identical in behaviour. |
| Dashboards | Anonymous pages that fetch these routes now receive 401 (section 6). The R11 homepage and the commercial and onboarding pages do not fetch them. |
| CI stages | `intel-gateway-regression-gate.yml` runs the Worker suite and 14 other node test sets: all pass (section 7). Anonymous probes in deploy/post-deploy scripts are listed in section 6. |
| Certification reports | `p33_certification_report.json` chain unchanged: WORLDWIDE_RELEASE, 0 blockers. |
| APIs | Response shape for entitled callers unchanged. New refusal envelope is the existing policy envelope. |
| Data schema | None. No KV key, D1 table or R2 object is read or written differently. |
| Workflows | None edited. GitHub Actions stay disabled; nothing was dispatched. |

## 4. Why the preview route needs a note

`/api/preview` is **tier-agnostic by design**: a PRO caller receives the same FREE-masked teaser page (`_tier: "FREE"`, masked IOCs, upgrade block). Making it paid-only does not turn it into a richer product for paying customers.
Whether `/api/preview` should be paid-only at all, or an approved public sample, is a product decision recorded as OD-6 (section 8); the owner listed it under OD-1, so it is gated here.

## 5. Test-contract updates (not weakened, not skipped, none deleted)

46 existing Worker tests pinned the old behaviour (an anonymous or FREE caller reaches the handler). Each is re-targeted to the new contract, keeping every fail-closed invariant on the paid leg and adding the anonymous refusal as an explicit assertion.

| Class | What it means | Files (tests) |
|---|---|---|
| A. identity re-target | The handler invariant is tier-agnostic; it is exercised as a PRO caller. Public `max-age` assertions became `private, no-store` and "no public directive". | `preview-freshness-truth.test.js` (10), `preview-pagination.test.js` (6) |
| B. FREE projection / memo / shared-cache assertions | The FREE branch of the feed handler (and `_FEED_MEMO`) is **retained and unreachable on these routes** (deprecation, not deletion; removal is an owner decision). The tests now pin: anonymous refused with zero R2 `get`/`head`, no memo touched, paid body byte-identical to an oracle composed from the same helpers, version change visible immediately to a paid caller. | `feed-free-tier-memo.test.js` (12), `customer-cache-isolation.test.mjs` (1), `watchdog-e2e.test.js` cache tests (2), `ai-threat-feed.test.js` (2), `free-tier-ioc-entitlement.test.js` (1) |
| C. fail-closed invariants on the paid leg | Stale / TLP-restricted / unlabelled / malformed / missing-clock still answer 503 for a PRO caller; the anonymous leg asserts 401 and that no item text or freshness state is observable. | `apex-inline-tlp-provenance.test.js` (3), `health-freshness-contract.test.js` (3), `last-verified-snapshot.test.js` (2), `watchdog-e2e.test.js` (4) |

Also updated because they pinned the old classification (not behaviour): `cors-policy.test.js` (public-route examples now use `/api/pricing`; plus one new disjointness test), `first-party-plane.test.js`, `restricted-surface-policy.test.js`.
`tests/test_portable_commercial_security.py` maps controls to test titles; four titles it referenced were renamed, and the "Community (FREE, keyless) contract" row is re-labelled so it no longer claims a keyless FREE feed projection.

New: `restricted-surface-od1-od4.test.js` (17 tests: classification, plane disjointness, every route x {anonymous, FREE key, invalid, expired, admin-only}, status mapping, paid never refused or cacheable, Watchdog token scope, pre-policy cache entry, no replay, no quota/audit spend on refusal, spelling sweep, public commercial routes stay public, unclassified siblings unchanged, OPTIONS). 12 of 17 fail against the pre-change source (mutation-proven); the 5 that pass there are the "paid still works / public stays public" controls. Python: hollow-200 rejection per surface, paid-schema rules and route table in `restricted_surface_verify.py`; consumer tests in section 6.

## 6. Consumers that see a different answer after deployment

Owner-intended; listed so none is a surprise.

| Consumer | Effect | Action |
|---|---|---|
| Anonymous front-end pages that fetch the routes: `index.html`, `command-floor.html` (14 of the 24 new routes; it already calls 3 earlier-gated routes), `cyber-watchdog.html`, `dashboard.html`, `executive-dashboard.html`, `enterprise-trust-dashboard.html`, `customer-value-dashboard.html`, the `dashboard/*.html` set, `js/api_adapter.js`, `js/apex-dashboard-snapshot.js`, `js/card_renderer_integration.js`, `js/dashboard-evidence-bridge.js` (77 files mention a gated route; many are curl examples) | live tiles show their degraded state on 401 | Deploy the R11 homepage (no script, no gated call) **with or before** the gateway release. Optional follow-up PR: attach the customer's `sentinel_token` in the shared fetch helper so signed-in customers keep live tiles. |
| Checkout and onboarding code: `js/checkout.js`, `upgrade.html`, `pricing.html`, `login.html`, `api-key-manager.html` (and `developer-portal.html`, `customer/api-keys.html`) | none at runtime: none of the eight R11 commercial pages fetches a gated route (checked 2026-12-10 by loading `RESTRICTED_EXACT_SURFACES` from this branch and searching the eight R11 blobs on `main`: only `get-api-key.html`, `api-key-manager.html` and `api-docs.html` mention one, as documentation text or a `curl` example, never a `fetch`) | none for behaviour; **see OD-7 in section 8 for the copy** |
| **Customer-facing documentation text** in `get-api-key.html` (keyless Free-tier `curl` of `/api/v1/intel/latest.json`), `api-docs.html` ("Community public feed: no API key required (50 requests/day)" with a keyless `GET /api/feed` example), `api-key-manager.html` (keyless Free-tier wording) | **the copy becomes untrue for these routes once this patch is deployed**: a Free-tier customer who follows the page gets 401 `authentication_required`. Identical wording is live today in R10 and is in R11; neither release introduced it, this patch makes it inaccurate. (An earlier revision of this row said these pages only show `X-API-Key` examples; that was wrong for the three pages named here and is corrected.) | **owner decision OD-7 (section 8)**; no page is changed by this branch |
| Anonymous ops probes: `scripts/post_deploy_smoke_test.py`, `post_deploy_validator.py`, `deployment_canary.py`, `public_feed_freshness_gate.py`, `p0_release_certify.py`, `sentinel_observability_engine.py`, `deployment_convergence_validator.py`, three disabled workflows | will read 401 and may report FAIL | Run them with a paid identity from protected custody, or use `scripts/restricted_surface_verify.py`. |
| `ops/portable_pipeline/diagnose.py` | an anonymous probe of `/api/feed.json` and `/api/v1/intel/latest.json` used to be compared with a predicted 503; a 401 would have become `STATUS_DIFFERS` and `FAIL` the reproduction | **Changed (additive):** such a 401/403 is `REFUSED_BY_ACCESS_POLICY`, excluded from the verdict; `/api/health` stays the anonymous evidence. A 401 on a public route, or a 200 where a refusal is predicted, is still a contradiction. Two tests. |
| `ops/portable_pipeline/verify.py` (fetch-back) | an anonymous 401/403 on a candidate file that is a paid feed path would have been `MISSING_OR_BLOCKED` | **Changed (additive):** it is `IDENTITY_PENDING` (needs the paid read-back) and `PROTECTED_MATCH` / `CREDENTIAL_REJECTED` with an identity. An anonymous **200** keeps its byte comparison exactly as before (not flagged). Parity with the JS policy is pinned. Six tests. |
| `ops/portable_pipeline/serving.py`, `live_read.py` | none: serving is offline; `live_read` feeds `diagnose` | none |

## 7. Validation (run in this branch, 2026-12-10)

| Check | Result |
|---|---|
| Worker suite, CI command `cd workers/intel-gateway && node --test "src/**/*.test.js" "src/**/*.test.mjs"` | **2094 tests, 2094 pass, 0 fail** (clean `main` `4d950e36` with the same command: 2074 / 2074; difference = +20 new tests; the mandate's 2,083 was not reproducible with this command, same node 22) |
| 14 other node test sets from `intel-gateway-regression-gate.yml` (`js/__tests__`, `tests/api-docs-public-feed-contract`, report fetch-back, billing and watchdog canaries, ...) | 426 tests, 0 fail |
| Python: `tests/test_portable_*.py`, `test_restricted_surface_verify.py`, `test_public_repo_zero_trust_gates.py`, `test_deployment_health_contract.py` | **1,426 passed, 3 skipped, 4 failed** (clean `main`: 1,398 passed, 3 skipped, 4 failed; +28 tests). The only failures are the **same 4 R10 Worker-parity guards that fail on clean `main`** (identical test ids) (they compare `workers/` and `config/cors_public_wildcard_allowlist.json` with the R10 commit and cannot pass until the Worker-parity pins advance after a verified deployment; the pins were deliberately not touched) |
| `python3 scripts/p33_production_certification.py` | WORLDWIDE_RELEASE, 0 blockers |
| `python3 scripts/regression_tests.py` | 41 PASS, 0 FAIL |
| `python3 scripts/ci_stats_extract.py p33` | `WORLDWIDE_RELEASE 0 5 21 26` |
| Mutation check on the new Worker test file against the pre-change source | 12 of 17 fail, the 5 controls pass |
| Conflict markers, hard-coded secrets in the diff | none |

## 8. What remains open (not decided here, not hidden)

**OD-6, unclassified siblings.** Not on the owner's list, not gated, behaviour unchanged. Each answers anonymously with the same stored feed data once fresh; the owner should classify them: `/api/v1/intel/top10.json`, `/api/v1/intel/last-verified.json` (a deliberate labelled stale-snapshot surface), `weekly_brief.json`, `ai_index.json`, `nexus/genesis/cortex/quantum/sovereign_output.json`, `/api/platform/stats`, `/api/metrics`, `/api/ai/tracker.json`, `/api/watchdog/health`. Each is one entry in `RESTRICTED_EXACT_SURFACES` plus the verifier row if gated; a test pins today's classification so a change is visible in review.

**OD-7, Free-tier documentation copy (new 2026-12-10, found while preparing the R11 deployment handoff).** `config/commercial-contract.json` defines the FREE tier as keyless (30 requests/minute, 50/day, `api_keys: 0`, and the two free-key routes answer 410), and the R11 builder derives the tier feature "Keyless community access" from it. With OD-1..OD-4 applied, the intelligence routes that tier used to read anonymously refuse anonymous callers. Three commercial pages still instruct a keyless call to those routes (`get-api-key.html` section "Start free", `api-docs.html` `GET /api/feed` and its curl, `api-key-manager.html` Free-tier line). **Not decided here and not edited here**: the Free-tier definition is an owner-controlled commercial contract, and changing the pages changes their pinned blobs (a reviewed edit to `commercial_baseline.APPROVED`, a rebuilt staged set and a new deployment). Options for the owner: (A) ratify paid-only and approve a copy-only correction release that removes the keyless-feed claims and points the Free tier at the routes that stay public (`/api/health`, `/api/pricing`, the offer routes); (B) re-open OD-1 for a bounded public Free sample, which this patch does not provide. Sequencing: the gateway release is not blocked by this (it is fail-closed and must precede the first fresh publication); the copy release should ship with or immediately after it, and until it does the mismatch is a known, documented customer-experience defect, not a security one. Exact page evidence is in `docs/ops/R11_COMMERCIAL_DEPLOYMENT_HANDOFF_20261210.md` (delivered by the separate R11 deployment-handoff pull request).

**Repository-backed disclosure (outside any Worker).** `PAID_ONLY_BOUNDARY_AUDIT_20261210.md` F1 to F4 and F7 stand: the repository is public, tracks 45,153 report files, root feed files, `api/**` data and tenant-shaped files. A 401 from the gateway does not protect a file that `raw.githubusercontent.com` serves. Rewriting history or changing repository visibility is **not** done here and needs explicit owner authorization.

**Not claimed.** Production behaviour is not observed; a fresh publication is not yet made; entitled read-back needs a paid key from protected custody (`CDB_VERIFY_PAID_KEY`), which this environment does not hold.

## 9. Protected-authority deployment procedure (documentation only; nothing here is executed by Claude)

1. Admit this PR's merge commit through the existing protected admission. Do not pin the Worker-parity constants (`ops/portable_pipeline/commercial_baseline.py`) before the deployment is verified.
2. **Order:** deploy the R11 homepage and commercial assets (separate handoff) with or before this Worker. Deploy this Worker **before the first fresh publication**, otherwise a fresh feed is briefly served anonymously.
3. Deploy the reviewed Worker through the protected authority's own path (no unrestricted `wrangler`).
4. Cache: record the zone cache configuration first (`CACHE_PURGE_INVENTORY_20261210.md` step 0). The Worker no longer reads a stored copy for these paths, so the purge below closes zone-level layers only. Targeted exact URLs to **add** to its section 3 (host `intel.cyberdudebivash.com`, never zone-wide): `/api/feed.json`, `/api/feed`, `/feed.json`, `/latest.json`, `/api/v1/intel/latest.json`, `/api/preview`, `/api/preview/`, `/api/v1/intel/stats`, `/api/v1/stats`, `/api/v1/intel/apex.json`, `/api/v1/intel/apex`, `/api/v1/intel/ai_summary.json`, `/api/v1/intel/ai_summary`, `/api/v1/intel/{defcon,campaigns,ransomware,apt,epss,pulse,darkweb,cybermap}`, `/api/v1/geo/cybermap`, `/api/ai-feed/live`, `/api/ai-feed/health`, `/api/v1/cve/stats`, `/api/v1/intel/detection_rules_manifest.json`, plus any query-string variant the zone caches.
5. Acceptance, read-only, identities from protected custody (never on a command line):

```bash
CDB_VERIFY_PAID_KEY="$PAID" CDB_VERIFY_UNPAID_KEY="$UNPAID" python3 scripts/restricted_surface_verify.py --base-url https://intel.cyberdudebivash.com --out restricted_surface_receipt.json
```

   Expect `BOUNDARY_AND_PAID_ACCESS_VERIFIED`: all 31 routes 401 anonymous, 403 unpaid, 200 with real non-hollow data for the paid key (a fresh feed is required for that last part), `no-store`, no shared-cache replay.
6. Direct-origin check: confirm the Pages hostname and `raw.githubusercontent.com` are covered by the owner's decision on section 8, because the Worker cannot close them.
7. Rollback: Worker version `1b539834-7bf8-4742-aa4b-5327c4b572bc`, or revert this PR.

## 10. Reuse Report

| Metric | Result |
|---|---|
| Existing engines reused (called, not re-implemented) | enforcement block, `classifySurface`, `evaluateRestrictedAccess`, `isEdgeCacheableRequest`, `requiresPrivateDelivery`, `READ_ROUTE_ALIASES`, `isPaidEntitled`; verifier schema checks; diagnose and verify classification |
| Existing routes extended (not duplicated) | 24 policy entries on existing routes; no new route |
| New engines | 0 |
| Duplicate engines / duplicate routes | **0 / 0** |
| Backward compatibility | PASS: exports, entitled response shapes, public routes, auth, billing unchanged; FREE handler branch retained (deprecated, unreachable on gated routes) |
| Certification chain | PASS: p33 WORLDWIDE_RELEASE, 0 blockers; regression 41 PASS |
| Constitution checks | Proof table, blast radius, deprecation-not-deletion, additive-only, no secrets, no schema/auth/payment change: done |
