# Restricted-surface access policy — implementation record (task 36)

**Status: LOCAL PATCH, TESTED OFFLINE, NOT DEPLOYED.** Nothing in this document is live. The live origin was probed once, anonymously, before the change
(section 12) and still serves every restricted route publicly. Deployment is the protected deployment authority's act, in the order in section 14.

Owner policy implemented (mandate section 12, resolved — not re-asked): *the public homepage is a commercial acquisition surface; the full threat
intelligence dashboard, restricted reports, intelligence feeds, private intelligence products and premium services are for authenticated customers with
the applicable paid entitlement. TLP:CLEAR is a redistribution label; it does not grant anonymous access under the commercial entitlement model.*

## 1. Proof Before Change

| Field | Entry |
|---|---|
| **Objective** | Make the report catalog, report statistics, report pages, live CVE feed and news feed require a paid entitlement **server-side**; reduce anonymous `/api/health` to a liveness-grade projection without hiding an outage; stop advertising restricted reports as public; migrate every first-party consumer that depended on the old anonymous detail. |
| **Affected files** | Worker: `restricted-surface-policy.js` (new), `index.js`, `first-party-plane.js`, `cors-policy.js`; config: `cors_public_wildcard_allowlist.json`; consumers: `deployment_health_contract.py`, `self_healing_engine.py`, `stress_test_suite.py`, `rollback_authority.py`, `p0_r19_live_release_truth.py`, `verify_customer_delivery.py`, `customer_report_fetchback_probe.mjs`; workflows: `master-deployment-orchestrator.yml` (Gate 1), `sentinel-apex.yml` (fetch-back step env only); static: `status.html`, `observability.html`, `index.html`, `cves.html`, `robots.txt`, `sitemap-index.xml`; new tool: `scripts/restricted_surface_verify.py`; tests listed in section 13. |
| **Existing engine reused** | `resolveAuth` (unchanged — the policy consumes its result), `evaluatePublicIntelligence` and the health handler's own status/reason computation (the projection is derived from the handler's envelope, not recomputed), `deployment_health_contract.fetch_json`/`evaluate_health`, `public_freshness_contract`, `watchdog-harness`. `evaluateKeyRecordAccess`, `resolveEntitlement`, `enforceTierGate`, TIERS and every payment/billing path are **not touched**. |
| **Evidence modification is required** | Mandate sections 12–14 (explicit). Audited live behaviour (section 12): all six restricted routes anonymous `200`, wildcard CORS, `/reports/sitemap.xml` `200`, `/api/health` full inventory/policy fields. |
| **Risk classification** | **MEDIUM** (touches the router's early path and one hot handler; no schema, auth, payment or KV/D1/R2 change). Reduced from HIGH by: one early guard, zero re-implemented engines, exact-path allowlist classification, deny-by-construction for paths it does not name. |
| **Expected regression risk** | (a) anonymous consumers of the six routes now get 401 — inventoried in sections 7–9; (b) consumers of anonymous `/api/health` detail — migrated, section 8; (c) shared-cache stale entries written before deploy — section 10. |
| **Rollback plan** | Section 15. |

## 2. Production blast radius (nine dimensions)

| Dimension | Assessment |
|---|---|
| Files | Section 1 list. `index.js` change is: 1 appended import, 1 early guard block, 1 health-handler branch + projection call, sitemap handler body, `Cache-Control` of the restricted handlers, `isEdgeCacheableRequest` one clause. No existing import reordered or removed. |
| Imports | Only `index.js` imports the new module (zero-import leaf). `cors-policy.js` / `first-party-plane.js` lose entries; their exported names are unchanged (`PUBLIC_REPORTS_PREFIX` was a module-private constant, removal pinned by a test). |
| Routes | Restricted: `/api/reports/index.json`, `/api/reports/latest.json`, `/api/reports/stats.json`, `/api/v1/cve/live`, `/api/v1/news/feed`, `/api/news/feed`, `/reports/**` (except `/reports/sitemap.xml` and `/reports/pdf/**`, which keep their own handlers). Retired: `/reports/sitemap.xml` → 410. Reduced view: `/api/health`. Unchanged: `/api/health/live`, `/api/feed.json`, `/api/v1/intel/latest.json`, `/api/preview`, `/api/pricing`, `/api/watchdog/offer`, `/api/ai-feed/offer`, publication-status. |
| Dashboards | `index.html` (reports tab, CVE widget), `cves.html`, `status.html`, `observability.html` changed to honest locked/restricted states. Other pages that read these routes (`command-floor.html`, `js/sentinel-live-feeds.js`, `enterprise-trust-dashboard.html`, `js/homepage-dashboard-engine.js`) already treat non-200 as unavailable and are unchanged — see section 9. |
| CI stages | `master-deployment-orchestrator.yml` Gate 1; `sentinel-apex.yml` "P0 – Customer-ready report fetch-back". No stage added, removed or renumbered. |
| Certification reports | None regenerated. No `data/quality/*.json` is produced or chained by the touched components. |
| APIs | Response **shape** of every route that still answers 200 is unchanged (customer/operator health envelope, restricted routes for paid callers). New refusal bodies are additive (`authentication_required`, `entitlement_required`). |
| Data schema | None. No KV key, D1 table, R2 key or cache-key structure changed. Denied anonymous requests write no rate-limit or audit KV; credentialed refusals write one existing-format audit record without the credential. |
| Workflows | Section 8 table. One new optional secret (`CDB_REPORT_PROBE_API_KEY`) and one existing secret (`ADMIN_SECRET`) wired into two steps. |

## 3. Authorization model

Anonymous = no credential. Registered-unpaid = a credential `resolveAuth` accepts but whose tier is FREE. Paid = tier `PRO`, `ENTERPRISE` or `MSSP` with no
`auth.error`. The decision is `isPaidEntitled(auth)` in `restricted-surface-policy.js` — it reads only what `resolveAuth` already established (so
`cancelled`/`refunded`/`suspended`/`expired` subscription states, rejected and rate-limited credentials are decided by the existing lifecycle code, not
re-implemented). **`ADMIN_SECRET` is not an input to entitlement**: an administrator is not a paid customer and cannot stand in for one.

| Caller | Restricted route | Status | Body | Headers |
|---|---|---|---|---|
| anonymous | any restricted | **401** | `{"error":"authentication_required"}` + commercial links only | `WWW-Authenticate: Bearer realm="sentinel-apex"`, `Cache-Control: no-store`, `Vary: Authorization, X-API-Key, X-Sentinel-Key`, `X-Robots-Tag: noindex, noarchive`, no wildcard CORS |
| registered-unpaid | any restricted | **403** | `entitlement_required` / `paid_plan_required` | same |
| rejected / expired / revoked credential | any restricted | **401** with the existing reason (rate-limited → 429; auth backend down → 503 + `Retry-After`) | no catalog data | same |
| paid | restricted | **200**, unchanged body | — | `Cache-Control: private, no-store` (+ `Vary`) |
| any | `OPTIONS` | allowed (CORS preflight handled by the existing layer) | — | — |

The denial body discloses no candidate count, withheld count, source diagnostic, release policy or infrastructure detail. A non-existent report page is
refused exactly like an existing one (the guard runs before any R2 lookup), so the gate is not an existence oracle.

**Deny-by-construction.** Classification is an exact-path allowlist (`classifySurface`); a path the policy does not name is unaffected, so the guard cannot
widen into unrelated routes, and the frozen `APPROVED_PUBLIC_SAMPLES = []` means a public marketing sample can only appear through an explicit,
separately approved code change.

## 4. Surface inventory (current → required)

| Surface | Observed live (pre-change) | Required | After this patch |
|---|---|---|---|
| `/api/reports/index.json`, `/latest.json` | 200 anonymous, wildcard CORS, public cache | paid only | 401 / 403 / paid 200 `private` |
| `/api/reports/stats.json` | 200 anonymous | paid only | same |
| `/api/v1/cve/live` | 200 anonymous | paid only | same |
| `/api/v1/news/feed`, `/api/news/feed` | 200 anonymous | paid only | same |
| `/reports/**` pages | 200 anonymous (R2 / Pages) | paid only | gated at the Worker (see 11 for the Pages origin) |
| `/reports/sitemap.xml` | 200, 17 report URLs | not advertised | **410 Gone**, no R2/catalog read |
| `/api/health` | full detail (counts, last sync, feed index, policy) | detail for operators/customers only; truthful status | three views, section 6 |
| `/api/watchdog/offer` | 200 anonymous | owner listed it as inconsistent | **kept public (commercial offer)** — OWNER DECISION required to gate; one-line move in `PUBLIC_COMMERCIAL_SURFACES` |
| `/api/feed.json`, `/api/v1/intel/latest.json` | 200 anonymous FREE projection | **not in the owner's list** | untouched (see 16) |
| `/api/preview`, `/api/pricing`, `/api/ai-feed/offer` | public | acquisition surface | untouched |

## 5. Shared-cache and customer-privacy safety

* `isEdgeCacheableRequest` was already "GET ∧ CORS bucket PUBLIC ∧ not credentialed". The five exact paths and the `/reports/` prefix are removed from the
  PUBLIC bucket (`cors-policy.js`, `cors_public_wildcard_allowlist.json`, `first-party-plane.js`) **and** an explicit `!isRestrictedSurface(path)` clause makes
  the exclusion independent of the CORS table. Two independent mechanisms; a test disables neither.
* `edgeCache.match` runs *before* the handler, so an entry stored before this change would otherwise be served to anonymous callers. A test seeds a pre-policy
  entry and asserts it is **not** served; the production-side equivalent is the purge in section 10.
* Restricted handlers now emit `private, no-store` + `Vary` for every caller; `/reports/**` R2 hits likewise. Paid responses are therefore never stored by a
  shared cache, and a customer's response is never replayed to another caller.

## 6. `/api/health` — three views, one truth

| View | Who | Content |
|---|---|---|
| **operator** | `ADMIN_SECRET` (`X-Admin-Key`, constant-time compare) | full detail incl. operator-only fields (unchanged) |
| **customer** | any paid credential | the envelope this endpoint returned before the policy, byte-for-byte shape, `private, no-store` |
| **anonymous / registered-unpaid** | everyone else | `status`, `service`, `version`, coarse `reason` when not ok, `platform_reachable`, `intelligence_available`, `intelligence{status,generated_at,age_seconds}`, `checks{gateway,worker_runtime,intelligence_available,intelligence_freshness}`, `view:"public"`, `generated_at` |

Withheld anonymously: `advisory_count`, `critical_count`, `kev_confirmed`, `last_sync`, `feed_index`, `max_age_seconds`, `publication_integrity`, and the
fine-grained reasons (collapsed to `intelligence_stale` / `intelligence_unavailable` / `intelligence_unverified`).

**Truthful status is invariant:** HTTP status and `status` are computed once by the existing handler and are identical in all three views (`503` for stale,
unavailable, empty, TLP-withheld). Five feed states × three views are asserted equal. The anonymous view never returns a 200 to mask an outage, and
`/api/health/live` (pure liveness) is untouched.

## 7. Health-consumer inventory and migration (mandate section 13)

Inventory method: repository-wide search for `/api/health` plus the seven withheld field names, then reading every hit for what it actually consumes.

| # | Consumer | Consumed | Auth capability today | Migration | Test |
|---|---|---|---|---|---|
| 1 | `master-deployment-orchestrator.yml` Gate 1 (deploy gate) | `advisory_count` (minimum 10) and echoed the whole body into logs | none; repo secret `ADMIN_SECRET` exists and is used by 7 other workflows | step now has `ADMIN_SECRET` env and reads the count from the **operator view** via `deployment_health_contract.py --operator-advisory-count`; body no longer echoed; **unmeasured ⇒ gate FAILS** (never a fabricated count, never a pass) | `test_orchestrator_gate_1_…` |
| 2 | `scripts/self_healing_engine.py` | `advisory_count` → would have read `0` and **dispatched a pipeline-rebuild workflow** | `ADMIN_SECRET` env already used by `check_ai_hydration` | operator read; unmeasured returns `measured:false`, **no recovery dispatched**, check reports `UNMEASURED` rather than DEGRADED | `test_self_healing_never_dispatches_…` |
| 3 | `scripts/stress_test_suite.py` | `advisory_count` consistency across 3 calls (would have compared three fabricated zeros as "consistent") | env | operator read when available; otherwise `count_measured:false` and the detail says so | `test_stress_manifest_resilience_…` |
| 4 | `scripts/rollback_authority.py` | `advisories` recorded into the rollback fingerprint | env | operator read; unmeasured recorded as `None`, never `0` | `test_rollback_fingerprint_records_unmeasured_…` |
| 5 | `scripts/p0_r19_live_release_truth.py` | `publication_integrity`, `max_age_seconds` | credential-free **by design** | judges the anonymous projection: `status ok` ∧ freshness `fresh` ∧ `intelligence_available`; six-hour bound judged against its own `MAX_AGE_SECONDS`; full envelope keeps the strict checks | 4 new tests |
| 6 | `scripts/verify_customer_delivery.py` | `advisory_count` parity vs the two feeds | credential-free **by design** | anonymous view: parity = feed ↔ latest ↔ health generation; basis recorded `WITHHELD_BY_ANONYMOUS_HEALTH_VIEW`; non-anonymous views must still carry and match the count | 4 new tests |
| 7 | `status.html` (public) | `advisory_count`, `kev_confirmed`, `last_sync` | anonymous browser | renders only fields the served view carries; sync time falls back to `intelligence.generated_at`; no placeholder dashes | syntax-checked |
| 8 | `observability.html` (public) | `publication_integrity`, `feed_index`, `advisory_count`, `last_sync` | anonymous browser | withheld fields render **RESTRICTED** (neutral), never UNKNOWN/ERROR, so the page can no longer report "Platform Degraded" because a field was withheld | syntax-checked |
| 9 | `deployment_health_contract.py` + 6 callers (`deployment_canary`, `post_rollback_canary`, `post_deploy_validator`, `canary_contract_validator`, `feed_contract_validator`, `rollback_authority`) | status / reason / freshness | anonymous | `evaluate_health` accepts the `view:"public"` projection with its coarse vocabulary, **rejects** a projection that still leaks inventory, and still validates the legacy/customer envelope (so a rollback canary can judge an older Worker) | 30+ new/updated tests incl. real-Worker run |
| 10 | `intel_freshness_guard.py`, `instagram_live_demo_preflight.py`, `sla_heartbeat.py`, `js/apex-dashboard-snapshot.js`, SDK `HealthStatus`, `agent/monitoring/status_page.py`, `golden_baseline_system.py` | HTTP status, `status`, `intelligence.status/age_seconds/generated_at`, `version` — all retained | anonymous | **no change required** (verified field by field; the snapshot already treats `max_age_seconds` as nullable) | existing suites |
| 11 | `admin.html` | operator fields | already sends `X-Admin-Key` | none | — |

Authentication capability summary: browsers and credential-free certifiers have **no** credential and therefore consume only the retained fields; operational
scripts and the deploy gate hold `ADMIN_SECRET` and read the operator view; no consumer was given a customer key.

## 8. Report-catalog consumers

| Consumer | Behaviour change |
|---|---|
| `scripts/customer_report_fetchback_probe.mjs` (publisher "HARD FAIL" step) | An anonymous 401/403 is now `RESTRICTED_CATALOG_ENTITLED_CREDENTIAL_REQUIRED`, exit 2 (fail-closed, `access_control_confirmed:true`). With `CDB_REPORT_PROBE_API_KEY` (an independently approved **paid** key — never `ADMIN_SECRET`) it reads as a customer and certifies only `ENTITLED_REPORT_SAMPLE_PASS_NOT_CUSTOMER_RELEASE`. Credential sent only to the approved fixed paths, redirects disabled, never reflected into output; malformed values are not sent. Anonymous behaviour is byte-identical when no credential is given (policy rollback stays compatible). |
| `ops/portable_pipeline` (`surfaces.py`, `gateway_gate.mjs`, `diagnose.py`) | Read the pipeline's **local** artifacts and the unaffected live routes (`/api/health` retained fields, `latest`, `feed`, `platform/stats`, `last-verified`); no HTTP read of a restricted route. No change needed. |
| `tlp_exposure_inventory.py`, `deployment_convergence_validator.py` | Record/handle HTTP status; a 401 on a report URL is the access boundary working (the validator already treats gate rejection as such). No change. |
| Build/maintenance scripts reading `api/reports/index.json` | Read the repository/R2 object directly, not the Worker route. No change. |

## 9. Frontends that called the restricted routes anonymously

Findings, not assumptions — every page that fetches a now-restricted route was read for what it renders on a non-200:

| Page | Before this patch on a 401 | After |
|---|---|---|
| `index.html` reports tab | "catalog unavailable", a link to the (now 401) API, three retry loops | locked state with *View plans* / *Sign in*, restricted API links hidden, **no retries**, badge 🔒 |
| `index.html` and `cves.html` CVE widget | `index.html` parsed the 401 JSON as **"zero CVEs"** (silently wrong); `cves.html` said "check network" | explicit "available to subscribed customers" locked row |
| `js/sentinel-live-feeds.js` | `apiFetch` returns null → news shows "temporarily unavailable"; reports registry skipped | unchanged — honest, no fabricated data |
| homepage news ticker | falls through to third-party RSS and then a labelled "SAMPLE INTEL" fallback | unchanged. **Owner decision:** that labelled sample is pre-existing marketing content; under "any public marketing sample must be explicitly classified and separately approved" it should be reviewed |
| `command-floor.html`, `enterprise-trust-dashboard.html`, `js/homepage-dashboard-engine.js` | treat non-200 as degraded/unavailable | unchanged |

**Not done, on purpose:** the homepage scripts send **no customer credential** with these fetches, so a signed-in paid customer viewing the homepage would
also see the locked state. Attaching the customer's key to those requests is an authentication-plumbing change on the browser side and was not made
under "zero auth changes". The authenticated product surfaces (customer dashboard, API) are unaffected. This is the one product gap the owner should
schedule.

## 10. Indexing, SEO and de-indexing (mandate section 14)

Authorization is the access control. `robots.txt` and `noindex` are **not** relied on; they only stop advertising.

Done in this patch: `/reports/sitemap.xml` removed from `robots.txt` and `sitemap-index.xml`; the route answers 410 with no URLs; no static sitemap lists a
`/reports/` URL (asserted); landing, pricing and product pages in `sitemap.xml` are untouched. Denial responses carry `X-Robots-Tag: noindex, noarchive`.

**Targeted de-indexing procedure — prepared, not executed** (needs the owner's Search Console / Bing Webmaster / Cloudflare access):

1. *Before deploy*: capture the final list of report URLs (the 17 from the retired sitemap and any `/reports/**` URL in the catalog) with an authorized read, so the removal list is exact.
2. *Deploy* (section 14). Crawlers now receive 401 for those URLs and 410 for the sitemap.
3. *Google Search Console*: Removals → New request → **Temporarily remove URL** for each captured URL, or the prefix `https://intel.cyberdudebivash.com/reports/`; **remove `/reports/sitemap.xml` from Sitemaps**.
4. *Bing Webmaster Tools*: Block URLs / Content Removal for the same list; submit the updated `sitemap-index.xml`.
5. *Cloudflare*: purge by prefix/URL for `/reports/*` and the five API paths (clears pre-policy edge copies). Needs a token with Cache Purge — protected authority. **The purge is required, not optional.** A read-only probe on 2026-12-10T05:27Z observed `/api/reports/index.json` and `/api/reports/stats.json` answering `cache-control: public, max-age=14400` with `cf-cache-status: HIT`, and `/api/reports/latest.json` `public, max-age=300`. A missed purge can therefore keep a pre-policy copy at the edge for up to four hours for those two paths, not five minutes. After the purge, request each of the five paths and `/reports/sitemap.xml` without credentials and require 401/403/410 and **no** `cf-cache-status: HIT` carrying the old body. (Earlier probes in the same session recorded `private, no-store` on these routes; whether the edge behaviour changed in between, or those probes differed in a request attribute, cannot be determined from outside, so the stricter reading is used.)
6. *Wayback / third-party archives*: request exclusion for the prefix if desired.
7. *Verify* after 7 and 30 days: `site:intel.cyberdudebivash.com/reports` and the Search Console coverage report.

**Limits, stated plainly:** gating cannot retract a copy already downloaded, cached by a third party, indexed, or held in an LLM training set. Those require the removal channels above and may never be complete.

## 11. Static report pages on the Pages origin — NOT closed by this patch

`reports/**/*.html` (tens of thousands of committed files) are served by GitHub Pages. The Worker route `intel.cyberdudebivash.com/reports/*` (declared in
`wrangler.toml`) now gates them **if that route is attached in production** — the file's own comment says route attachment has failed before for lack of a
token permission. Two things the protected authority must confirm or do; the Worker cannot:

* that `intel.cyberdudebivash.com/reports/*` is actually bound to the Worker (otherwise `/reports/**` never reaches the gate);
* that the Pages artifact stops publishing `reports/**` (or the repository's Pages origin hostnames stop serving it) — the Worker cannot protect a request that
  reaches the Pages origin directly (for example the `github.io` hostname).

`_headers` still labels `/reports/*` `X-Intel-Classification: TLP-CLEAR`; that header describes redistribution and grants nothing, and is left for the
protected authority to review with the artifact change.

## 12. Evidence

**Live baseline (anonymous, 12 GETs, before any deployment)** — `restricted_surface_verify.py` against `https://intel.cyberdudebivash.com`:
`NOT_VERIFIED`, 9 failed / 2 passed / 12 skipped. All six restricted routes `200` (five with wildcard CORS; the three catalog/statistics rows `Cache-Control: no-store`, the CVE and news rows without it); `/reports/sitemap.xml` `200`; `/api/health` `503 degraded` carrying
`advisory_count`, `critical_count`, `feed_index`, `kev_confirmed`, `last_sync` etc.; `/api/pricing` and `/api/watchdog/offer` `200`. Receipt:
`/tmp/claude-0/s/087766283170/scratchpad/live_baseline_predeploy.json` (not a repository file). The live outage (`503`) is unchanged by this task.

**Offline tests** (section 13) — Worker suite, targeted Python suites and Node tests; negative control: with the gate disabled 7 of the 20 new Worker tests
fail, with it restored all pass.

**Not verified, by construction:** paid access on the live origin (no independently approved paid identity was provided; the earlier key was rejected as
`invalid_key` and is not reused as proof), registered-unpaid refusal, header behaviour of the deployed Worker, Pages-origin exposure, third-party caches.

## 13. Tests

| Area | Files | Result |
|---|---|---|
| Worker (node:test) | `restricted-surface-policy.test.js` (new, 20), `health-freshness-contract.test.js` (52), `first-party-plane.test.js` (16), `reports-sitemap.test.js` + `report-catalog-source-parity.test.js` (14) and the whole gateway suite | 1281 tests, 1280 pass, 1 fail (the pre-existing `metric-truth-boundary` failure below) |
| Python | `test_deployment_health_contract.py`, `test_p0_r19_live_release_truth.py`, `test_verify_customer_delivery.py`, `test_seo_crawl_surface.py`, `test_public_repo_zero_trust_gates.py`, `test_restricted_surface_verify.py` (new, 17), full suite | Full run before the commit: 63 failed / 8944 passed / 17 skipped / 2 errors. Every file that held a failure was then re-run on the base commit (48 failed + 2 errors) and on this commit (49 failed + 2 errors). The difference is exactly one test, the pinned R10 parity interlock (section 14, step 0). The 13 other apparent regressions were two protected-asset checksum tests (fixed: `index.html` baseline updated, only that entry) and twelve portable tests that compare Worker sources with HEAD (clear once committed) |
| Node | `customer-report-fetchback-probe.test.mjs` | 43 / 43 |
| Governance | `entitlement_resource_drift_gate.py` and the repo gates in `CLAUDE.md` | `entitlement_resource_drift_gate.py` PASS; `p33_production_certification.py` WORLDWIDE_RELEASE, 0 blockers; `regression_tests.py` 41/41 PASS; `ci_stats_extract.py p33` → `WORLDWIDE_RELEASE 0 5 21 26`; `frontend_integrity.py verify` PASS |

The one test that differs from the base is the R10 parity interlock (section 14, step 0), by design. Pre-existing failures, identical on the base commit and not touched: Worker `metric-truth-boundary` "landing and enterprise dashboards keep raw credentials…";
`test_dashboard_freshness_contract::TestAvgRiskScoreNaNGuard`; the environment-only collection errors (`boto3`, `httpx` not installed).

## 14. Deployment (protected authority only)

**Step 0 — the Worker-parity interlock (read before pushing this commit to the host that runs the publication cycle).** The portable admission gate requires the Worker sources of the checkout it runs from to be byte-identical to the commit the *deployed* Worker was built from (`gateway_gate.deployed_parity`; `workers/intel-gateway/src/index.js` is one of the pinned sources because a handler change is a verdict change). This patch is the first Worker source change since the R10 main commit `91d4c53bc5fe53196277e133c18d8be02a8c0867`, so on a checkout that contains it, admission against the currently deployed R10 Worker reports `DEPLOYED_WORKER_PARITY_DIFFERS` (`index.js`) and fails closed. That is the interlock working as designed, and it is why `tests/test_portable_admission_evidence.py::test_this_branchs_worker_sources_equal_the_r10_main_commit_when_the_clone_holds_it` fails on this commit and passes on the base. Nothing was changed to silence it, and the pin was not advanced. The gate adapter and the admission tests that exercise the real Worker predicates pass against the modified `index.js`. Consequences:

* Do **not** use a checkout containing this commit for the outage-restoring publication run until the Worker has been deployed by the protected authority **and** the protected operator supplies the new deployed commit as the parity reference. Keep that run on a checkout whose Worker sources equal the deployed commit (the R10 main commit today).
* After the protected deployment, advancing the pinned reference to the deployed commit is a protected-operator action (it changes what "deployed" means); it is deliberately not done here.

Everything below is compatible in both directions, so apart from step 0 the order is not safety-critical; this order minimises the window in which a consumer sees an unexpected shape:

1. **Provision** (owner): confirm `ADMIN_SECRET` is available to `master-deployment-orchestrator.yml`; optionally create `CDB_REPORT_PROBE_API_KEY` from an independently approved paid identity. Without it the two gates fail closed with explicit reasons — they do not pass.
2. **Capture** the report URL list for de-indexing (section 10 step 1) while the origin is still readable.
3. **Static + consumers** (compatible with the old Worker, tested): robots/sitemap-index, status/observability/index/cves, scripts, workflows.
4. **Worker** via the protected deployment transaction.
5. **Purge** shared caches (section 10 step 5).
6. **Verify**: `python3 scripts/restricted_surface_verify.py` (anonymous), then with `CDB_VERIFY_PAID_KEY` / `CDB_VERIFY_UNPAID_KEY` exported from an **approved paid** and a **registered-unpaid** identity (never an admin secret). Required: `BOUNDARY_AND_PAID_ACCESS_VERIFIED`, 0 failed, 0 skipped. The tool prints no credential.
7. Search-engine removals (section 10).

Operator commands for step 6 (keys are read from the environment only — never pass them on a command line, never paste them into chat or a ticket):

```powershell
# Windows PowerShell 7 — anonymous boundary only (safe to run any time; 12 read-only GETs)
python scripts\restricted_surface_verify.py --out restricted_surface_receipt.json

# with independently approved identities (enter the values at the prompt; they are not echoed or stored)
$env:CDB_VERIFY_PAID_KEY   = Read-Host -MaskInput "approved PAID customer key"
$env:CDB_VERIFY_UNPAID_KEY = Read-Host -MaskInput "registered-UNPAID key"
python scripts\restricted_surface_verify.py --out restricted_surface_receipt.json
Remove-Item Env:CDB_VERIFY_PAID_KEY, Env:CDB_VERIFY_UNPAID_KEY
```

```bash
# bash
python3 scripts/restricted_surface_verify.py --out restricted_surface_receipt.json
```

Exit `0` = verified, `2` = not verified, `3` = misuse. `ANONYMOUS_BOUNDARY_VERIFIED_ONLY` means paid access was **not** exercised and must not be reported as customer verification.

## 15. Rollback

* Worker: redeploy the previous version through the existing rollback authority. **This re-exposes the restricted routes** — it is a security regression and should be the owner's explicit decision, not an automatic reflex.
* Static / consumers: `git revert` the commit. Consumers need no rollback to work against the old Worker: `evaluate_health` still validates the legacy envelope, the fetch-back probe's anonymous path is unchanged, `p0_r19` and `verify_customer_delivery` keep their strict paths for non-anonymous views, and the pages render whichever fields they receive.
* Selective: move one path out of `RESTRICTED_EXACT_SURFACES` (and, if it must be public again, back into `PUBLIC_EXACT_PATHS` and the wildcard allowlist — the zero-trust parity test will force both) without touching the rest.

## 16. Owner decisions and open items

1. `/api/watchdog/offer` — listed by the owner as inconsistent, kept public because it is a commercial offer; confirm or gate (one entry).
2. `/api/feed.json`, `/api/v1/intel/latest.json` — anonymous FREE projections, not in the owner's list; confirm they remain the acquisition sample. If they are gated later, the count consumers in section 7 already read the operator view, but `verify_customer_delivery.py` and `p0_r19` (credential-free) would need an approved credential.
3. Homepage credential plumbing (section 9) — paid customers on the homepage see the locked state until the browser sends their key.
4. Pages-origin exposure (section 11) and the `_headers` classification label.
5. The homepage "SAMPLE INTEL" fallback — review as a marketing sample.
6. Independently approved paid and registered-unpaid identities for live verification.
7. Sequencing against the outage restoration (section 14, step 0): which checkout runs the publication cycle while the Worker still equals the R10 main commit, and who advances the pinned parity reference once this Worker is deployed.
7. Static sitemaps list `threats.html`, `cves.html`, `kev.html`, `iocs.html` — app shells that now render locked states; confirm they should stay indexed as acquisition pages.

## 17. Engineering Constitution — Reuse Report

| Metric | Result |
|---|---|
| Existing engines reused (called, not re-implemented) | `resolveAuth` result, the health handler's computed envelope/status, `evaluate_health`/`fetch_json`/`public_freshness_contract`, `watchdog-harness.js` Worker test harness |
| Existing routes extended (not duplicated) | `/api/health` (view selection), `/reports/sitemap.xml` (retired in place), the six restricted handlers (headers only) |
| Existing dashboards extended | `status.html`, `observability.html`, `index.html`, `cves.html` |
| New engines introduced | 2, both justified by gap analysis: `restricted-surface-policy.js` (no module owned a path→entitlement classification; the existing tier gate is per-resource and shadow-only) and `scripts/restricted_surface_verify.py` (no existing script checks the access matrix) |
| Duplicate engines / duplicate routes | **0 / 0** |
| Backward compatibility | PASS — shapes of all still-200 responses unchanged; legacy health envelope still validates; anonymous probe path unchanged |
| Auth / payment / D1 / KV / R2 changes | none |
| Deprecated, not deleted | `reports-sitemap.js` / `buildReportsSitemapXml` retained, unused, marked deprecated; removal after the migration window |

## 18. Amendment 1.1.0 — Cyber Watchdog brief, route inventory, direct-origin findings (9 Dec 2026)

Owner decision D (CDB-SAP-P0-R11-EMERGENCY-FINAL-V3): `/api/watchdog/brief` must not deliver restricted intelligence anonymously.

### 18.1 Proof Before Change

| Field | Entry |
|---|---|
| Objective | Refuse anonymous and registered-unpaid callers on `/api/watchdog/brief`, server-side, with the existing policy module |
| Affected files | `restricted-surface-policy.js` (one entry, version 1.1.0), `first-party-plane.js` (one entry removed), `scripts/restricted_surface_verify.py` (route + real-data schema), `dashboard.html` (sends the signed-in token, honest 401/403 text), tests, this document |
| Existing engine reused | `evaluateRestrictedAccess` / `isPaidEntitled` and the existing call site in `handleRequest` (no new auth path); `routeWatchdog`, `buildWatchdogBrief` untouched |
| Evidence the change is required | Observed: the brief's FREE projection (up to 8 story rows: title, severity, source, priority band and score) is documented "public read, tier-redacted" (`docs/cyber-watchdog-api.md`) and is on the anonymous web plane. Today it answers 503 only because the feed is stale; the first fresh publication would serve it anonymously. |
| Risk | LOW–MEDIUM: one route, paid callers unchanged (session tokens carry `key` + paid `tier`, verified by test) |
| Rollback | revert the commit, or remove the one entry (the zero-trust parity test forces the plane entry back too) |

### 18.2 Behaviour after the change (all asserted by tests, 25 policy tests)

| Caller | `/api/watchdog/brief` |
|---|---|
| anonymous | 401 `authentication_required`, `no-store`, no feed content, no freshness or counts, no ledger/scheduler/quota write |
| registered unpaid (FREE key) | 403 `entitlement_required` |
| invalid / expired credential | 401 |
| administrator secret alone | 401 (not an entitlement) |
| PRO / ENTERPRISE / MSSP key | 200, tier-shaped, `no-store` |
| paid Watchdog session token | 200 on `/api/watchdog/*`; still refused on every other restricted route |
| `/api/watchdog/offer`, `/api/watchdog/health` | unchanged, public (commercial offer; freshness status) |

HEAD is refused like GET. `isFirstPartyRead()` already excludes credentialed requests, so paid Watchdog clients and the poller never used the anonymous plane.

### 18.3 Anonymous route inventory, observed 2026-12-09T15:30–15:36Z (read-only GET, no credential)

| Route | Observed | Classification | Action |
|---|---|---|---|
| `/api/reports/index.json`, `latest.json`, `stats.json`; `/reports/sitemap.xml`; a direct `/reports/**` page; `/api/v1/cve/live`; `/api/v1/news/feed`; `/api/news/feed` | **200** | restricted | closed by policy 1.0.0 once deployed |
| `/api/watchdog/brief` | 503 (stale); would be 200 FREE projection when fresh | restricted | **closed by 1.1.0 once deployed** |
| `/api/feed.json`, `/feed.json`, `/latest.json`, `/api/feed`, `/api/v1/intel/latest.json`, `/api/preview`, `/api/v1/intel/{stats,apex.json,ai_summary.json,defcon,campaigns,ransomware,apt,epss,pulse,darkweb,cybermap}` | 503 (stale); FREE/masked projection when fresh | **owner classification required (OD-1)** | **gated paid-only by policy 1.2.0 (section 19; implemented, not deployed)** |
| `/api/ai-feed/live`, `/api/ai-feed/health` | 503 (stale); `live` = FREE "locked cards" teaser when fresh | **owner classification required (OD-2)**: same class as the brief | **gated paid-only by policy 1.2.0 (section 19)** |
| `/api/v1/cve/stats` | **200**, 185 B, severity counts over a 7-day NVD window, `public, max-age=60` | aggregate of public NVD data; sibling of two restricted surfaces | **OD-3**: gate or approve as public sample; `command-floor.html` consumes it; **gated paid-only by policy 1.2.0 (section 19)** |
| `/api/v1/intel/detection_rules_manifest.json` | **200**, 25 KB, 4 Sigma/YARA/Suricata rules, generated 2026-08-26, `public, max-age=120` | detection content; not on the owner's list | **OD-4**; **gated paid-only by policy 1.2.0 (section 19)** |
| `/api/watchdog/health`, `/api/ai-feed/offer`, `/api/watchdog/offer`, `/api/pricing`, `/api/health/live`, `/api/health` (projection) | 200 / 503 | public status or commercial | unchanged |
| `/api/account/usage`, `/api/admin/health`, `/api/reports/list` | 401 / 403 / 403 | authenticated | unchanged |

OD-1..OD-4 are **pre-publication gates**: each starts serving new content anonymously the moment the feed is fresh. Each is a one-line entry in `RESTRICTED_EXACT_SURFACES` (plus its plane entry and the verifier row) if the owner decides to gate it.

### 18.4 Direct-origin findings (a Worker policy cannot close these)

* The Worker route `intel.cyberdudebivash.com/reports/*` **is attached in production**: a direct report page answers with Worker headers (`cache-control: private, no-store`, per-object `etag`), not Pages headers. The policy therefore applies to that path once deployed.
* **The repository is public** (`visibility: public`, anonymous `github.com` 200). It commits **22,433 report HTML files** (`reports/2026/07`: 7,359; `reports/2026/08`: 15,074) and 256 `api/**/*.json` files including `api/feed.baseline.json` (11.2 MB). A committed report is readable anonymously at `raw.githubusercontent.com` (HEAD 200 observed on a real file) and at `github.com/.../blob/main/...`, while the same path on the production host answers 404. No Worker, Pages or cache setting changes that.
* The GitHub Pages configuration and its hostnames could not be read (the REST path is not permitted through this session's proxy), so whether the Pages origin serves `reports/**` directly is **unverified**.
* Already-downloaded or mirrored copies cannot be recalled.

Owner options (none executed, none is mine to decide): (a) make the repository private; (b) remove `reports/**` and the feed baselines from the tree and stop publishing them to Pages — history stays public unless rewritten, which is a separate, destructive, owner-approved operation; (c) accept the committed historical corpus as public marketing archive and say so explicitly. Whatever is chosen, the **retired static `/reports/` sitemap and the policy** do not apply to this channel.

### 18.5 Deployment note (additive to section 14)

Deploy the 1.1.0 Worker **before** the first fresh publication and before or together with R11: the current homepage board calls the brief anonymously and would render "DEGRADED" on a 401; the R11 homepage has no script and no such call. After deployment run `scripts/restricted_surface_verify.py` with approved identities (anonymous and unpaid need no secret; paid needs a key from protected custody) and require a FRESH brief for paid acceptance.

### 18.6 Reuse Report

0 new engines, 0 duplicate engines, 0 duplicate routes. Auth, payment, D1/KV/R2: no change. Existing exports preserved; `RESTRICTED_SURFACE_POLICY_VERSION` 1.0.0 → 1.1.0 (additive).

## 19. Amendment 1.2.0 - OD-1..OD-4 resolved as paid-only (10 Dec 2026)

Status: **IMPLEMENTED and TESTED in a reviewed branch; NOT MERGED, NOT DEPLOYED, NOT VERIFIED on production.** Full record (Proof Before Change, blast radius, test-contract updates, consumer list, deployment and rollback): `docs/ops/OD1_OD4_PAID_ONLY_PATCH_20261210.md`.

* **Owner decision applied.** The four gates left open in section 18.3 are classified paid-only: 24 further exact routes (the OD-1 feed/latest/preview/stats/derived-product set, OD-2 `/api/ai-feed/live` and `/api/ai-feed/health`, OD-3 `/api/v1/cve/stats`, OD-4 `/api/v1/intel/detection_rules_manifest.json`, with their router aliases) join the seven already restricted. `RESTRICTED_EXACT_SURFACES` has 31 entries; `RESTRICTED_SURFACE_POLICY_VERSION` is `1.2.0`.
* **Same behaviour as every other restricted surface** (sections 5 and 18.2): anonymous 401 `authentication_required`; registered-but-unpaid 403 `entitlement_required`; invalid or expired credential refused; the administrator secret is not an entitlement; PRO, ENTERPRISE and MSSP unchanged; refusals and paid responses `no-store` / `private` and never stored in or replayed from a shared cache; a refused anonymous request spends no R2 read, quota or audit write.
* **Plane disjointness kept.** The 19 paths that were wildcard-CORS public (`PUBLIC_EXACT_PATHS` and `config/cors_public_wildcard_allowlist.json`, 42 to 23 entries) and the 18 on the anonymous first-party plane were removed in the same change; `tests/test_public_repo_zero_trust_gates.py` pins the disjointness.
* **Not changed.** `index.js`, auth, billing, payment, D1/KV/R2, the public commercial and onboarding routes (`/api/pricing`, `/api/ai-feed/offer`, `/api/watchdog/offer`, `/api/health/live`, the `/api/health` projection), and the FREE branch of the feed handler (retained, unreachable on these routes; deprecation, not deletion).
* **Owner decisions still open (OD-6).** Unclassified siblings that answer anonymously with the same stored feed data once fresh: `/api/v1/intel/top10.json`, `last-verified.json` (a deliberate labelled stale snapshot), `weekly_brief.json`, `ai_index.json`, the five `*_output.json` product files, `/api/platform/stats`, `/api/metrics`, `/api/ai/tracker.json`, `/api/watchdog/health`. Repository-backed disclosure (section 18.4, `PAID_ONLY_BOUNDARY_AUDIT_20261210.md` F1 to F4, F7) is outside any Worker and needs explicit owner authorization (no history rewrite or visibility change was made).
* **Deployment note (additive to 14 and 18.5).** Deploy the R11 homepage with or before this Worker (the old homepage and dashboards call these routes anonymously and would show their degraded state), and deploy this Worker before the first fresh publication. Acceptance: `scripts/restricted_surface_verify.py` with approved identities; the route table and paid-schema rules there were extended to all 31 routes.
* **Reuse Report.** 0 new engines, 0 duplicate engines, 0 duplicate routes; 24 data entries on existing routes.
