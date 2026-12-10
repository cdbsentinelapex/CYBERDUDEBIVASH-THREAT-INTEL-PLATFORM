# Cache reconciliation, targeted purge inventory and post-purge verification (restricted surfaces)

Status: **PREPARED, NOT EXECUTED.** Nothing in this document purges, deploys or changes a production resource. The protected authority executes the admitted transaction; the
read-only probes below may be run by anyone with the base URL. Companion to `docs/ops/RESTRICTED_SURFACE_ACCESS_POLICY.md` (section 10, step 5).

## 1. What is known about the observed four-hour lifetime, and what is not

| Fact | Source | Evidence class |
|---|---|---|
| On 2026-12-10 05:27Z, before the operator's containment deployment, `/api/reports/index.json` and `/api/reports/stats.json` answered `cache-control: public, max-age=14400` with `cf-cache-status: HIT`; `latest.json` answered `public, max-age=300`. | Anonymous read-only probe (earlier in this engagement) | observed |
| After the operator's initial containment deployment (Cloudflare version `6a5917de-f5dd-44d6-bce6-1e2a2c06687e`) the same three routes, `/api/v1/cve/live`, `/api/v1/news/feed` and `/api/news/feed` answer 401 and `/reports/sitemap.xml` answers 410. | Operator-reported | reported, not independently verified |
| The Worker's own edge cache (`caches.default`) stores a response for **300 s** (`EDGE_CACHE_TTL_SECONDS = 300`, `workers/intel-gateway/src/index.js`), and writes `Cache-Control: public, max-age=<edge ttl>` on the stored copy. | Source | proven from source |
| The literal `14400` does not occur in the Worker source, in `_headers` or in `wrangler.toml`. `_headers` gives `/reports/*` `public, max-age=3600` and `/api/*` `no-store`. | Source | proven from source |
| `js/homepage-dashboard-engine.js` already records that `/service-worker.js` is served with `Cache-Control: max-age=14400`: 4 h is the Cloudflare zone default Browser Cache TTL applied to cached static assets. | Source comment | consistent with a zone-level layer |
| The `isEdgeCacheableRequest` guard excludes every restricted path, so the patched Worker never **reads** a `caches.default` entry for those paths, whatever was stored before. | Source + `restricted-surface-policy.test.js` | proven from source and test |

**Conclusion.** The four-hour lifetime did not come from the Worker's own 300 s cache. It is produced by a layer outside the repository's Worker code: a Cloudflare zone setting
(Cache Rule, Page Rule, Edge Cache TTL or Browser Cache TTL) or the Pages origin sitting behind the `reports/*` route. The repository cannot show which. **Cause: unestablished.**
The post-deployment 401s show the deployed Worker answers before any such copy for the probed URLs, but a stored copy may still exist for URL variants that were not probed (query
strings, trailing slash, other `Accept-Encoding`/`Origin` variants, the Pages origin hostname). That residual is what the purge and the checks below close.

## 2. Step 0 - read the cache configuration (read-only, protected authority or any dashboard viewer)

Record, with a screenshot or an API read that changes nothing, for the zone `cyberdudebivash.com`:

1. Caching > Cache Rules / Page Rules matching `intel.cyberdudebivash.com/api/*`, `/reports/*`, `/*.json`.
2. Caching > Configuration: Browser Cache TTL, Edge Cache TTL (expect the 4 h value if the layer is the zone default).
3. Workers Routes: the route list for `intel.cyberdudebivash.com` (`/api/*`, `/reports/*`, `/feed.json`, `/latest.json`, `/taxii/*`, `/auth/*` per `wrangler.toml`) is attached to the deployed Worker.
4. The cache plan tier, because **purge by prefix is not available on every plan**; if it is not, section 3 uses exact URLs plus a bypass rule, never "purge everything".

## 3. Exact purge inventory (targeted; "purge everything" is NOT authorized)

Origin: `https://intel.cyberdudebivash.com`. Cloudflare purge by URL (up to 30 per request) with these exact keys. Each entry lists the variants that form separate cache keys.

| # | Exact URL | Why |
|---|---|---|
| 1 | `/api/reports/index.json` | report catalog (observed HIT, max-age 14400) |
| 2 | `/api/reports/latest.json` | report catalog (observed max-age 300) |
| 3 | `/api/reports/stats.json` | report statistics (observed HIT, max-age 14400) |
| 4 | `/api/v1/cve/live` | live CVE feed |
| 5 | `/api/v1/news/feed` | news feed |
| 6 | `/api/news/feed` | news feed |
| 7 | `/api/watchdog/brief` | Watchdog brief (paid-only under policy 1.1.0) |
| 8 | `/reports/sitemap.xml` | retired; must be 410, never a cached 200 with 17 report URLs |
| 9 | `/api/health` | pre-policy full-detail health copy |
| 10 | `/api/health/` | trailing-slash variant of 9 |
| 11 | `/reports/` (and `/reports`) | prefix landing |

Plus, **only if Step 0 shows the zone caches them**: every `/reports/<yyyy>/<mm>/intel--<id>.html` page. The repository holds 45,153 such files, so the exact URL list is derived, not typed:
`git ls-files reports | grep '\.html$'` at the Pages-artifact commit, plus the 17 URLs captured from the retired sitemap before deployment (policy section 10, step 1). Where the plan supports
**purge by prefix**, use the single prefix `intel.cyberdudebivash.com/reports/` (it is bounded to this one path and host). Where it does not, the protected authority adds a Cache Rule
"bypass cache" for `intel.cyberdudebivash.com/reports/*` (a configuration change, to be admitted like any other) and waits the maximum configured TTL (4 h upper bound from section 1)
before claiming the pre-policy copies gone.

Out of scope, deliberately untouched: `/api/pricing`, `/api/watchdog/offer`, `/api/feed.json`, `/api/v1/intel/latest.json`, `/`, `/pricing.html`, `/login.html`, `/public.html` (public acquisition and the
degraded-but-truthful 503 surfaces). No zone-wide, tag-wide or host-wide purge.

Browser caches and third-party copies cannot be purged; they are bounded by the `no-store`/`private` headers now on every restricted response and by the removal channels in policy section 10.

## 4. Post-purge verification (run after the protected authority reports the purge done)

### 4.1 Anonymous, read-only, no credential (any operator)

For each URL in rows 1-10 run two requests: the plain URL and a cache-key-busted copy.

```powershell
$base = 'https://intel.cyberdudebivash.com'
$paths = '/api/reports/index.json','/api/reports/latest.json','/api/reports/stats.json','/api/v1/cve/live','/api/v1/news/feed','/api/news/feed','/api/watchdog/brief','/reports/sitemap.xml','/api/health'
foreach ($p in $paths) {
  foreach ($suffix in '', ('?cdbprobe=' + [guid]::NewGuid().ToString('n'))) {
    $r = Invoke-WebRequest -Uri ($base + $p + $suffix) -SkipHttpErrorCheck -MaximumRedirection 0 -Method Get
    '{0}{1} -> {2} cache-control=[{3}] cf-cache-status=[{4}] age=[{5}]' -f $p, $suffix, [int]$r.StatusCode, ($r.Headers['Cache-Control'] -join ','), ($r.Headers['cf-cache-status'] -join ','), ($r.Headers['Age'] -join ',')
  }
}
```

Expected: 401 for rows 1-7 (410 for row 8; 503 or 200 with the **public** projection for row 9), `Cache-Control: no-store` (or `private`), **no `cf-cache-status: HIT`, no `Age` header**, and the plain and the busted request
**identical in status**. A plain request that returns 200/HIT while the busted one returns 401 proves a surviving pre-policy copy: the purge is not complete.

**Limit of the busted-query probe (observed 2026-12-10T07:23Z, anonymous, read-only).** On the Worker's API routes (rows 1-7, 9) the busted and the plain request are answered identically by the Worker with no
`cf-cache-status`, so the discriminator works there. On the **static public pages** (`/`, `/public.html`, `/pricing.html`, `/login.html`) a random `?cdbprobe=` still returned `cf-cache-status: HIT`: the
cache key evidently ignores the query string on that path, so a busted URL is **not** proof of a fresh origin fetch for static pages and for `/reports/*`. For those, do not rely on the busted request: use the purge
receipt, the `cf-cache-status`/`Age` of the exact URL after the purge (first request after a purge must be `MISS` or `EXPIRED`), and the Step 0 configuration capture (a Cache Rule that ignores the query string).
The pages are public commercial assets, so a surviving copy there is not a confidentiality finding; it matters for `/reports/*`, where the exact-URL list in section 3 is the control.

### 4.2 Identity matrix (existing verifier, credentials only from protected custody via the environment)

```powershell
# CDB_VERIFY_PAID_KEY and CDB_VERIFY_UNPAID_KEY are set from protected custody without echo, then removed (never a parameter).
python -I -B scripts\restricted_surface_verify.py --out C:\CDB\factory-live\portable\recovery\restricted-surface-post-purge.json
```

| Identity | Expected on every restricted route | Verified by |
|---|---|---|
| anonymous | 401 `authentication_required`, `no-store`, no wildcard CORS | `restricted_surface_verify.py` (always) |
| registered-unpaid | 403 `entitlement_required` | `restricted_surface_verify.py` with `CDB_VERIFY_UNPAID_KEY` |
| paid | 200 with the real schema, `private, no-store` | `restricted_surface_verify.py` with `CDB_VERIFY_PAID_KEY` |
| invalid credential | 401 with the existing reason, no catalog data | one request with an obviously invalid key string (not a secret) |
| expired / cancelled / revoked | 401 or 403 per the existing lifecycle code, never 200 | needs an approved expired identity from custody; otherwise **reported NOT RUN, never PASS** |

Cross-identity isolation: request the same URL as paid, then anonymous, then paid again, within one minute; the anonymous response must not equal the paid body and must not carry the paid response's `ETag`.

### 4.3 Receipt

Attach the output of 4.1, the verifier receipt of 4.2 and the Step 0 configuration capture to the protected authority's deployment record. Containment is **VERIFIED** only when 4.1 shows no surviving copy,
4.2 anonymous/unpaid/paid all pass, and the deployed Worker's identity (commit, run, artifact digest) is independently established (the deployment observed on 2026-12-10 reports
`deploy_commit_sha=development`, `deploy_run_id=local`, so provenance is **not** established). Worker-parity pins advance only after that, never to make a test green.

## 5. Owners and exit criteria

| Item | Owner | Exit criterion |
|---|---|---|
| Step 0 configuration capture | protected authority | the four items in section 2 recorded |
| Targeted purge (section 3) | protected authority (needs a Cache Purge token) | purge receipt listing exactly the section 3 URLs/prefix |
| Post-purge checks (section 4) | operator + protected authority | 4.1 clean, 4.2 anonymous/unpaid/paid pass, expired identity pass or explicitly NOT RUN |
| Deployment provenance | protected authority | deployed commit/artifact digest recorded; pins advanced afterwards |
