# Gateway serving contract: which object each route reads and which predicate decides it

**Source of truth: `workers/intel-gateway/src/index.js` and the modules it imports, read at the commit that contains this file.** Line numbers are the lines at that commit
(`grep -n` them again after any Worker change). This document is a map of the code, not a specification of intent: where the code behaves in a way the owner may not expect,
it says so under "Findings" and changes nothing. Nothing in the Worker was modified to produce it.

The pipeline's gate (`ops/portable_pipeline/gateway_gate.mjs`) imports the real modules named in the last column and evaluates them in the order of the handler, so the verdicts below
are *executed*, not mirrored. Routes marked **not modelled** are documented only; the gate says nothing about them.

## 1. The one canonical object

R2 key `api/v1/intel/latest.json` (`LATEST_JSON_KEY`, index.js:231) is read by every live intelligence route. **The repository's `api/feed.json` is a different artifact** (a bare JSON
list in the working tree); the Worker's `/api/feed.json` route does not read it. A bare list is therefore never evidence that the Worker will serve a feed, and the gate never judges one.

| Role | R2 key | Shipped by a candidate as |
|---|---|---|
| canonical latest (public) | `api/v1/intel/latest.json` | `payload/api/v1/intel/latest.json` |
| PRO latest | `api/v1/intel/latest_pro.json` (`LATEST_PRO_JSON_KEY`) | `payload/api/v1/intel/latest_pro.json` |
| top10 | `api/v1/intel/top10.json` | `payload/api/v1/intel/top10.json` |
| apex (premium manifest) | `api/v1/intel/apex.json` (`APEX_JSON_KEY`) | `payload/api/v1/intel/apex.json` |
| ai_summary (premium manifest) | `api/v1/intel/ai_summary.json` (`AI_SUMMARY_KEY`) | not modelled |
| report catalog | `api/reports/index.json` (`REPORTS_KEY`) | `payload/api/reports/index.json` |
| report pages | `REPORTS_R2` bucket, key `reports/YYYY/MM/<id>.html` | `payload/reports/...` (only what the run ships) |
| feed manifest (id fallback) | `intel/feed_manifest.json` (`FEED_MANIFEST_FALLBACK_KEY`) | not modelled |

## 2. Route table

| Route | Handler | Reads | Predicates, in the handler's order | Failure | Modelled |
|---|---|---|---|---|---|
| `/api/health` | index.js:7172 (`evaluatePublicIntelligence`) | latest | `evaluatePublicIntelligence` (structure, count, unique ids, 6 h window) **then** `publicTlpJsonVerified` | 503 `reason` = Worker code, or `public_classification_unverified` | **yes** (`routes["/api/health"]`) |
| `/api/v1/intel/latest.json` (FREE) | index.js:7362 | latest | `publicTlpJsonVerified` **then** `denyNonFreshLiveFeed`; then tier projection | 503 `verified_intelligence_unavailable` / `live_intelligence_unavailable` | **yes** |
| `/api/v1/intel/latest.json` (PRO/ENTERPRISE/MSSP) | index.js:7366 | `latest_pro` if present **else** latest | same two predicates on the object actually read | 503; `Feed not available` if neither object exists | **yes** (`pro` role) |
| `/api/feed.json`, `/api/feed`, `/feed.json` | index.js:7912 | latest (never `latest_pro`) | `publicTlpJsonVerified` **then** `denyNonFreshLiveFeed` (+ `publicationEnvelope` metadata); memoised per R2 etag but freshness re-runs every request | 503 | **yes** (same verdict as latest) |
| `/api/platform/stats` | index.js:7437 | latest | `denyNonFreshLiveFeed` **then** `publicTlpJsonVerified` (order differs from every route above) | 503 | **yes** |
| `/api/v1/intel/top10.json` | index.js:7409 | latest **and** `top10.json` | `denyNonFreshLiveFeed(latest)` first; then `publicTlpJsonVerified(top10)`; then `denyNonFreshLiveFeed(top10)`. Falls back to the top 10 of latest when `top10.json` is absent | 503 | **yes** (`top10` role; needs the latest object) |
| `/api/v1/intel/apex.json`, `/api/v1/intel/ai_summary.json` | `servePremiumIntelManifest` index.js:2593 | latest + premium key | `publicTlpJsonVerified(premium)` then `denyNonFreshPremiumManifest(latest, premium)` (canonical freshness first, then the premium object's **own** `generated_at`); tier masking after | 503 | **yes** for apex; ai_summary not modelled |
| `/api/v1/intel/last-verified.json` | index.js:7399 → `last-verified-snapshot.js` | latest | `buildLastVerifiedSnapshot(latest, {tlpVerified})`: TLP must verify; the publication must pass its own contract checks; **a stale publication younger than 720 h is served with HTTP 200 labelled `stale: true`**; older -> 503 `snapshot_expired` | 503 | **yes** (`routes["/api/v1/intel/last-verified.json"]`, real module) |
| `/api/reports/index.json`, `/api/reports/latest.json` | index.js:7750 / 7723 → `buildCertifiedReportsFeed` index.js:1395 | `api/reports/index.json`, then each report's advisory resolved from `latest_pro`, `latest`, `top10`, `apex`, `feed_manifest` (`_resolveFeedItemsById` index.js:1337) | **no freshness predicate.** Each entry is kept only if its advisory resolves **and** carries an explicit `tlp`/`tlp_label` that verifies **and** its certification is `CUSTOMER_READY`; everything else is `WITHHELD`. A missing/empty catalog falls back to computing from latest (still HTTP 200) | 200 with fewer (or zero) reports; never 503 for staleness | **partly**: pipeline checks catalog shape, uniqueness, generation pointer and shipped-file existence; the withholding logic (certification KV) is not importable and not modelled |
| `/api/reports/stats.json` | index.js:7775 | catalog | not modelled | | no |
| `/reports/**` (HTML) | index.js:8005 | `REPORTS_R2` | advisory must resolve via `findItemBySlug`, carry explicit valid `TLP:CLEAR`, and pass `evaluatePublicationGate(...).customer_ready`; otherwise **404** (`anonymous_publication_unverified`). No freshness predicate | 404 | no (shipped-file existence only) |
| `/reports/pdf/**` | index.js:7993 `routeAdvisoryPdf` | advisory + REPORTS_R2 | public TLP + `customer_ready` + PRO/ENTERPRISE/MSSP entitlements (`intel_manifest_full`, `report_full`) | 401/403/404 | no |
| `/taxii/`, `/taxii` | index.js:3768 | none | static discovery document, no auth | | no |
| `/taxii/collections/**` | index.js:3785 / 3807 | R2 `stix/bundle-<collection>.json` if present, else latest items filtered by `isCustomerReady` | auth + entitlement (`taxii_access`, `taxii_kev`). **No `publicTlpJsonVerified` and no freshness predicate on either path** | 401/403 | no |
| `/api/v1/intel/weekly_brief.json`, `ai_index.json`, `detection_rules_manifest.json`, `nexus_output.json`, ... | `handleIntelStaticProxy` (intel-static-proxy.js) | their own R2 keys | `publicTlpJsonVerified`, 1 MiB body cap, weekly brief must be the current ISO week | 503 `verified_intelligence_unavailable` | no |
| cached live feeds (`/feed.json`, `/latest.json`, `/api/feed`, `/api/feed.json`, `/api/v1/intel/latest.json`) | `cachedLiveFeedIsPublishable` index.js:9733 | edge cache entry | re-runs `publicTlpJsonVerified` and `denyNonFreshLiveFeed` on every cache hit | miss -> origin | covered by the same predicates |

## 3. The predicate functions (all imported by the gate; none re-implemented)

| Predicate | Module | Contract |
|---|---|---|
| `evaluatePublicIntelligence` | `freshness-contract.js` | valid object with `items` array; at least one valid item; `count` (when present) is a safe integer equal to `items.length`; item ids non-empty, unique strings; strict ISO-8601 `generated_at` with explicit offset; age <= 6 h (inclusive); not more than 3 h in the future |
| `denyNonFreshLiveFeed` | `stale-feed-policy.js` | `null` only when the evaluation above is healthy |
| `denyNonFreshPremiumManifest` | `stale-feed-policy.js` | canonical feed must be non-denied **and** the premium manifest's own `generated_at` must be fresh |
| `publicTlpJsonVerified` | `intel-static-proxy.js` | every node with `tlp`/`tlp_label` is exactly `TLP:CLEAR` (trimmed, case-insensitive); `classification` TLP tokens are CLEAR; an advisory-like node (string `title` + any of `id`, `advisory_id`, `intel_id`, `report_url`, `internal_report_url`, `cve_id`, `stix_id`, `cve_ids`, `threat_id`) **without an explicit label fails the whole document**; at most 100,000 visited values and depth 40; a scalar/null document fails |
| `buildLastVerifiedSnapshot` | `last-verified-snapshot.js` | see the route table |

The 1 MiB body cap is enforced by the static proxy, **not** by the latest/feed/health handlers. The repository applies it to `latest.json` as a *publication standard* (`scripts/r2_upload.py`
refuses to upload a larger one), so the gate reports it separately (`publication_standard`) and admission denies on it, but it is not a Worker verdict.

## 4. Findings from reading the code (reported, not changed)

1. **Only the live routes enforce freshness.** The report catalog, report pages, PDFs, TAXII and the static proxy objects do not call `denyNonFreshLiveFeed`. During an outage in which `latest.json`
   went stale, those routes keep serving what R2 holds; the 503 is confined to the routes in the first block of the table. Recovering `latest.json` therefore fixes the 503 but says nothing
   about whether the report catalog or TAXII content is current.
2. **TAXII serves a pre-built `stix/bundle-<collection>.json` verbatim** to authorised PRO/ENTERPRISE callers with no TLP or freshness verification (the Worker's own comment calls this a
   "separate Python CI stage" boundary). Whatever writes that key must apply the TLP policy; this repository's candidate carries no such object, so the gate cannot check it.
3. **`/api/v1/intel/last-verified.json` is a deliberate degraded mode**: with `latest.json` stale (<= 720 h) it returns HTTP 200 labelled stale. A customer dashboard wired to it will look
   alive during an outage; that is not evidence the live feed is healthy.
4. **`/api/platform/stats` checks freshness before classification; every other route checks classification first.** For a stale *and* non-CLEAR object the reported reason therefore differs by route.
5. **`latest_pro.json` is optional for the Worker** (PRO falls back to `latest.json`), so a candidate that does not ship it is not denied; it is listed as an absent role.
6. **The report catalog withholds silently.** Entries whose advisory has rotated out of the (about 100-item) feeds are `WITHHELD` unless a certification record was persisted earlier; the
   catalog's `total_reports` (historic size) legitimately exceeds what is listed.

## 5. What the pipeline can and cannot prove from this map

* It can prove, for the bytes of a candidate at a stated instant, what the **modelled** routes above would answer, using the Worker's own code.
* It cannot prove what R2 currently holds (`verify-published` and the live diagnostic do), what is deployed (`worker_sources` + `--expect-worker-commit` parity), the certification state of the
  report catalog, or any entitlement/tenant behaviour (covered by the Worker's own test suites, which are run separately).

## 6. Stored report index (`api/reports/index.json`)

Not served as stored: `buildCertifiedReportsFeed` (index.js) re-derives the catalog and withholds entries whose advisory cannot be resolved with an explicit verifying TLP; no freshness predicate applies to this route.
The gate's `reports` role therefore runs only the Worker's own `publicTlpJsonVerified` over the stored object (the public static-artifact standard); freshness-like consistency (generation pointers, counts, index-to-object
references) is `surfaces.py`'s job and is reported as such, never as a Worker verdict.

