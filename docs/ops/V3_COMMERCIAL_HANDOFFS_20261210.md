# V3 commercial hand-offs — F3, F4, F7, service worker, browser coverage

Date: 2026-12-10 · Mandate: CDB-SAP-P0-R11-EMERGENCY-FINAL-V3, Art. 16 and Art. 17
Status: **HAND-OFF / PROCEDURE. Nothing here was executed against Cloudflare, GitHub Pages or any
production system.** Observations below are anonymous, read-only GETs made 2026-12-10T04:0xZ.

## 0. Fresh production observation relevant to these items

| Observation (anonymous, read-only) | Result |
|---|---|
| `GET /` body | 9,112 bytes, git blob sha1 `40ab253e8d637201d639665bddfd0dd9272363b9` — **byte-identical to the approved R10 baseline `public.html`** (`commercial/r11/staged/MANIFEST.json`, `r10_blob_sha1`). The R11 staged homepage (blob `92f5551624729f79fa45a2ab6fb85f39958b276a`, 31,403 bytes) is **not live**. |
| `GET /` response headers | `server: cloudflare`, `cf-cache-status: HIT`, `content-security-policy: default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; object-src 'none'` (also present as a `<meta>`). |
| `GET /r11/staged/public.html` | 404 (staged assets are not published, as intended). |
| `GET /api/health` | 503, `reason: intelligence_stale`, `intelligence.age_seconds: 265502` (≈ 73.7 h against a 21,600 s limit), `generated_at` of the served generation `2026-12-07T02:19:14Z`. |

## 1. F3 — Cloudflare-injected Web Analytics beacon (operator procedure)

Owner decision E: **do not weaken the CSP; no paid analytics.** The fix is therefore to stop the edge
injecting the beacon, not to allow it. Nothing in the repository injects it, so nothing in the repository changes.

| | |
|---|---|
| Symptom | In a real browser the strict CSP blocks `https://static.cloudflareinsights.com/beacon.min.js`, producing a console error on the live and staged homepage. |
| Cause | Cloudflare Web Analytics "automatic setup" injects the beacon into proxied HTML responses. |
| Cost | None (disabling is free; no analytics product is added). |
| Who | An operator with Cloudflare dashboard access to the zone that serves `intel.cyberdudebivash.com`. Claude has no Cloudflare access and did not perform this. |

**Steps.** The dashboard labels move between releases; the intent is stated so the operator can map it
(*unverified here — read the current Cloudflare Web Analytics documentation before acting*):

1. Record the *before* state with a real browser, not `curl`: a plain `curl` of `/` and `/pricing.html`
   showed **0** occurrences of `cloudflareinsights` and `data-cf-beacon` (observed today), so a server-side
   grep is **not** a reliable baseline. Use the console of a headless Chromium load of `/` and note the
   `Refused to load the script 'https://static.cloudflareinsights.com/beacon.min.js'` CSP message.
2. In the Cloudflare dashboard, open Web Analytics for the account, find the site/hostname
   `intel.cyberdudebivash.com`, and turn off automatic injection (or delete that Web Analytics site).
   Do **not** edit the page CSP and do **not** add a `script-src`/`connect-src` allowance.
3. Purge nothing broadly. If the beacon persists after a few minutes, purge the single URL `/` only.
4. *After* state: reload `/` in Chromium; the CSP console error must be gone and the page unchanged.

**Rollback:** re-enable automatic setup for the same site. No repository change to revert.
**Acceptance evidence to return:** the before/after console transcript (one line each) and the time.
**Not claimed:** that the beacon is currently injected on every page — only the console error recorded in the
R11 verification is evidence for it.

## 2. F4 — public static-asset caching and `Permissions-Policy` (hand-off to the protected authority)

* **Where the headers are decided is not in this repository.** The repository's own `_headers` file states
  (hardening-pass finding of 2026-09-01) that the static site is served from GitHub Pages behind the Cloudflare
  proxy, that GitHub Pages ignores `_headers`, and that API routes get `Permissions-Policy` from
  `workers/intel-gateway/src/index.js` (`SECURITY_HEADERS`) while static pages do not pass through that Worker.
  The live homepage today carries `cache-control: no-store`-class behaviour on HTML (`pricing.html` →
  `cache-control: no-store`) and no `Permissions-Policy`.
* **Proposed change (for whoever controls the Cloudflare zone / the Worker that fronts the static site):**
  1. `Permissions-Policy: geolocation=(), camera=(), microphone=(), payment=(), usb=()` on public HTML — the
     same value the gateway already uses, so there is one policy.
  2. A short public cache for **public, non-personalised, versioned static assets only** (CSS, JS, fonts,
     images, the two files the service worker precaches). HTML stays `no-cache`/`no-store`.
  3. **Never** shared-cache `/api/*`, `/reports/*`, `/dashboard*`, account, key-manager, or anything that varies by
     credential. `/api/v1/cve/live` (`public, max-age=60`) and the news feeds (`public, max-age=300`) are existing public
     behaviour and are unchanged.
* **Verification after the change (read-only):** `curl -sSI` of one public asset and one HTML page; confirm
  `cache-control`, `permissions-policy`, and that a request with an `Authorization` header to a restricted route still
  answers `private, no-store`.
* **Not done:** no file in this repository was changed for F4. Adding rules to `_headers` would not take effect on
  GitHub Pages and would suggest a protection that is not there.

## 3. F7 — sitemap `lastmod` (hand-off to the build that owns `sitemap.xml`)

* **Evidence.** `sitemap.xml` has 49 URLs with `lastmod` between 2026-09-24 and 2026-09-27. For **all 49**
  that map to a file in the repository, the file's last commit date is later than its `lastmod` (for example
  `index.html` 2026-09-27 vs last change 2026-12-09; `pricing.html` 2026-09-25 vs 2026-12-08). The sitemap is
  stale because it has not been regenerated, not because pages were unchanged.
* **Generator defect to avoid copying.** `scripts/seo_domination.py` (`generate_sitemap`, static-page loop) stamps
  **every** static page with `now` on each run. Regenerating with it would make all pages look freshly
  modified — exactly what the mandate forbids ("do not update dates simply to simulate content freshness").
* **Required behaviour for the owning build:** for a static page, `lastmod` = the date of the last commit that
  changed that file's content (`git log -1 --format=%cs -- <file>`), or a content-hash ledger that advances the
  date only when the bytes change. Reports keep `published_at`. Staged R11 pages get their dates when promoted,
  from the promotion commit.
* **Not done:** `scripts/seo_domination.py` and `sitemap.xml` are untouched here (a workflow-adjacent generator with
  unknown schedule owners; changing it is a separate, reviewed change). A commit date is a *proxy* for content
  change — a mass-reformat commit would also advance it — so the hash-ledger form is the stricter option.

## 4. Service worker (`service-worker.js`) — finding for the restricted-surface policy

Read in full (162 lines). It is relevant to confidentiality because a worker that caches API responses could
re-serve restricted intelligence to a later user of the same browser.

| Behaviour | Evidence in the file |
|---|---|
| Caches exactly two same-origin assets | `STATIC_ASSETS = ['/manifest.json', '/assets/sentinel-apex-thumbnail.jpg']`; only paths in that set go through `cache.put`. |
| Everything else is network-only | final handler: `event.respondWith(fetch(request, { cache: 'no-store' }))`; non-GET requests pass straight through; cross-origin requests are not intercepted. |
| `/api/v1/intel/stats` is fetched `no-store`, rewritten in memory (`last_sync` ← `last_feed_sync_utc`), returned with `Cache-Control: no-store`, **never stored** | `fetchDashboardStats`. |

**Conclusion:** the service worker does not persist restricted or authenticated API responses, so it is not an
additional confidentiality channel for the surfaces in `RESTRICTED_SURFACE_ACCESS_POLICY.md`. Observation (no
action): the stats rewrite changes what the browser displays as `last_sync`; it is a display normalisation of a
public endpoint, not a freshness decision, and the server-side 503 predicate is unaffected.
*Intended insertion:* one bullet under §18.4 of the policy when the containment branch is next amended; it is
recorded here so the finding is not lost and no cross-branch doc edit is needed.

## 5. Cross-browser and device coverage (Art. 16) — actual evidence gap

| Target | Status |
|---|---|
| Chromium (desktop, mobile and tablet viewports) | Covered by the R11 verification harness (see `COMMERCIAL_R11_STAGING.md` §8). |
| Firefox, WebKit | **Not available**: the sandbox ships only `chromium` and `chromium_headless_shell` under `/opt/pw-browsers`. Not installed (no arbitrary installs). **Evidence gap.** |
| Actual Safari / iOS / Android | **Not available** here. **Evidence gap.** |
| Login, registration, Get API Key, key manager, upgrade, enterprise enquiry, purchase and provisioning | Static structure and handlers are covered offline; **live functional flows were not exercised** — they need approved non-destructive credentials and a deployed Worker, and the mandate forbids real charges and unauthorised customer mutation. |
| WCAG | axe-style checks plus the F1/F2 keyboard checks only; **no conformance claim** is made. |

Operator action: run the existing R11 verification harness on a host that has Firefox and WebKit through
Playwright, plus a manual Safari/iOS/Android pass, against the staged assets before promotion.

## 6. Evidence ladder for the items in this document

Rung meanings are those defined in `V3_RELEASE_EVIDENCE_MATRIX_20261210.md` (a rung is claimed only with an execution receipt of that kind; INTEGRATED means merged into the
**local** release candidate, never into `main`). `Y` reached, `P` partial, `N` not reached, `–` does not apply.

| Item | What exists | IMPL | TESTED OFFLINE | INTEG | NATIVE | ADMITTED | DEPLOYED | PUBLISHED | LIVE | CUSTOMER | Highest rung |
|---|---|---|---|---|---|---|---|---|---|---|---|
| F3 Web Analytics beacon | Operator procedure only; nothing executed against Cloudflare | N | – | Y (document) | N | – | N | – | N | – | Document integrated; procedure **not executed** |
| F4 static-asset caching / `Permissions-Policy` | Hand-off to the protected authority; no file in this repository was changed | N | – | Y (document) | – | N | N | – | N | – | Document integrated; nothing implemented |
| F7 sitemap `lastmod` | Hand-off to the build that owns `sitemap.xml` | N | – | Y (document) | – | N | N | – | N | – | Document integrated; nothing implemented |
| Service worker finding | Analysis recorded for the restricted-surface policy; no code changed | N | – | Y (document) | – | – | N | – | N | – | Document integrated; finding only |
| Cross-browser and device coverage | Chromium 158 harness results in `COMMERCIAL_R11_STAGING.md`; Firefox, WebKit, iOS, Android not run | Y | Y | Y | P (Chromium 158 only) | N | N | – | N | N | INTEGRATED (native partial) |
