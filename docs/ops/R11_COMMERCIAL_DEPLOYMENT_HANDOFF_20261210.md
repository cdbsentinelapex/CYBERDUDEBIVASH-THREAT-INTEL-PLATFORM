# R11 commercial assets: protected deployment handoff (2026-12-10)

Status: **handoff for the protected deployment authority. Nothing here was deployed, purged or published, and nothing here authorizes any of it.** R11 is merged, **not deployed, not live-verified, not customer-accepted**. This document fixes the exact artifact set, the checks that prove "deployed", the customer journeys that must survive, and the interlocks with the gateway release, so that no step is mistaken for another.

It composes with and does not repeat: `COMMERCIAL_R11_STAGING.md` sections 10.4 (live verification table) and 11 (promotion record, hashes, rollback), `GATEWAY_RELEASE_HANDOFF_20261210.md` (gateway release, ordering), `CACHE_PURGE_INVENTORY_20261210.md` (purge mechanics), `V3_COMMERCIAL_HANDOFFS_20261210.md` (F3 beacon, F4, F7).

## 0. Evidence ladder for R11 (what is true, and what is not)

| Rung | State | Evidence |
|---|---|---|
| IMPLEMENTED | yes | eight pages in `commercial/r11/staged/`, builder `scripts/build_r11_commercial.py` |
| TESTED OFFLINE / NATIVE (Chromium only) | yes | `COMMERCIAL_R11_STAGING.md` 11.4: contract verifier 5,811 checks 0 failed; checkout verifier 104 PASS 0 FAIL; axe 0 violations; no Firefox/WebKit/Safari/iOS |
| MERGED | yes | #1173, squash `904ae8c5a46`; `main` is `4d950e360ec325ce33f350261e9f16675b213c1a` |
| DEPLOYED | **no** | observed 2026-12-10T15:58Z to 16:06Z: all nine asset URLs still serve the R10 blobs (section 2) |
| LIVE VERIFIED | **no** | needs section 6 on the live origin |
| CUSTOMER ACCEPTED | **no** | needs the human acceptance rows of section 6 |

Worker identity pins in `ops/portable_pipeline/commercial_baseline.py` (`MERGED_COMMIT`, `GIT_TREE`, `WORKER_VERSION`) are still the **R10** identity and stay that way until a verified deployment record exists (section 9).

## 1. Release unit and artifact identity

One release unit: the nine URLs below, from one commit of `main`. The gateway (`sentinel-apex-gateway`) is a **different** release unit and is not touched.

| Deployed URL | Source file at the release commit | R11 git blob (deploy) | R11 SHA-256 | bytes | R10 blob (rollback) |
|---|---|---|---|---|---|
| `/` and `/public.html` | `public.html` | `92f5551624729f79fa45a2ab6fb85f39958b276a` | `e2073bf3413945e4af760dae4bb4bc3143e7ab17ccf166c65ede1fd1217060cb` | 31403 | `40ab253e8d637201d639665bddfd0dd9272363b9` |
| `/upgrade.html` | `upgrade.html` | `5c99aaf3f84251a48e83bb0f86fc285f57b923ac` | `b9a35a2ee2cf75e7e2e5f61fe013432818704bb266ffb45d09dcf033a55c30e9` | 77483 | `cacaf6ec5e6d86ac2fd6c3175a4e7990db5007c3` |
| `/pricing.html` | `pricing.html` | `141bcd7b479b01d7cb89476e571778aa55f3b13d` | `72585a91a6fb4d1e3f15a734ca6a23bb27d7e20b12d05122f624f0f61a1ed02a` | 43465 | `94a81add407b2bcd9cd214fdf179661395ef6c53` |
| `/get-api-key.html` | `get-api-key.html` | `a4283d67778fb4837149082e9bca0f41e322fb17` | `47b522a56400ce7c4eef96aa790dd97d2c3a8ac0a0df39f8ed8dd3c15cc9df2e` | 38856 | `a81a993498bba656766187f5ab004da48b1049bc` |
| `/contact-enterprise.html` | `contact-enterprise.html` | `b1a7ce6b77fc2a9231aa210a7233afd1c2c74f9e` | `10e37494b860275a7fb05f91771c118fd5b45980c5bd74b13ecdc834f2284044` | 35551 | `1f438bf1693ea065482482f1ff5f6ae78f917e38` |
| `/login.html` | `login.html` | `08a3758211d245b6ae4b74a91975d97a0ad830a3` | `ded3f31aa8f76d031996ec9133a9f3db7589e79ef1c9d0594e2ce0ce41310b30` | 29933 | `5cae8d2e7e94e83ec537a94db8aeb27ef5c2f3c8` |
| `/api-key-manager.html` | `api-key-manager.html` | `9fc78f0ee0d32069b45b714c5e1c8b0c05cf4d12` | `97c48645a162a3705b6a5b1deb426c0641f9f8674306e47a92a04eef2e13313c` | 82985 | `883395e01b3612cd85e09b6f29b68f7ac10bb6c9` |
| `/api-docs.html` | `api-docs.html` | `be8c8c41cc45d983e9e2acdd2832cc3bdaee675b` | `099c960d27d2f0c3db8cd02cb0192e8fd33bea7f7cda3aa83c0a00110271e375` | 46264 | `6d2e76f2ea9ef2b30908999b04643b14ee937857` |

The single source of truth is `commercial/r11/staged/MANIFEST.json`; this table is a copy and the manifest wins. Verified today on `main` `4d950e36`: `git rev-parse 4d950e36:<page>` equals every R11 blob above, and `commercial_baseline.check_commit(".", "4d950e36...", require_all=True)` returns `ok`, release `R11`, `identity_release` `R10`, 8 checked, 0 regressed, 0 absent.

**The release commit is the full 40-hex SHA of `main` at the moment of release**, recorded by the authority. A branch, tag, `HEAD` or a working copy is not an identity. If `main` moved after `4d950e36`, the nine blobs above must still equal `git rev-parse <SHA>:<page>` (the check below enforces it).

## 2. Live baseline observed before any R11 deployment (anonymous, read-only GET, 2026-12-10T15:58Z to 16:06Z)

Produced by `commercial/r11/tools/live_parity_check.py` (section 5.2; this change adds it). The JSON receipt is a point-in-time observation and is not committed; re-run the tool for a current one.

| URL | Verdict | Served blob (first 12) | Edge cache | Withheld contact strings in body* |
|---|---|---|---|---|
| `/` | R10 | `40ab253e8d63` | HIT, `cache-control: no-store` | 7 |
| `/public.html` | R10 | `40ab253e8d63` | HIT, `no-store` | 7 |
| `/upgrade.html` | R10 | `cacaf6ec5e6d` | HIT, `no-store` | 9 |
| `/pricing.html` | R10 | `94a81add407b` | HIT, `no-store` | 7 |
| `/get-api-key.html` | R10 | `a81a993498bb` | HIT, `no-store` | 8 |
| `/contact-enterprise.html` | R10 | `1f438bf1693e` | HIT, `no-store` | 8 |
| `/login.html` | R10 | `5cae8d2e7e94` | HIT, `no-store` | 3 |
| `/api-key-manager.html` | R10 | `883395e01b36` | HIT, `no-store` | 6 |
| `/api-docs.html` | R10 | `6d2e76f2ea9e` | HIT, `no-store` | 3 |

\* occurrences of `8179881447`, `wa.me`, `tel:` summed. The approved R11 pages carry **none**: until R11 is deployed, the live site still publishes the unverified telephone and WhatsApp links that owner decisions C and B withhold.

Observations that change how "deployed" must be proven (all observed, none of the causes established by this repository):

1. **`HIT` with `no-store`.** The edge answers `cf-cache-status: HIT` while the origin header is `cache-control: no-store`, so a cache layer outside the repository stores these pages despite the header. A deployment is not visible until the exact URLs are purged (section 5.3); do not read `no-store` as "uncached".
2. **The edge adds bytes for browser-style requests only.** With `Accept: */*` every asset equals the R10 blob. With `Accept: text/html` each answer is 367 bytes longer: one `<script type="module" src="https://static.cloudflareinsights.com/beacon.min.js/..." data-cf-beacon=...>` element (Cloudflare Web Analytics automatic injection, finding F3 in `V3_COMMERCIAL_HANDOFFS_20261210.md`). Consequences: byte parity must be judged on the identity request (`Accept: */*`), the browser view must be recorded separately, and `V3` section 1's note that a plain `curl` shows no beacon is explained (it sends `Accept: */*`). `upgrade.html` carries only `frame-ancestors 'none'` as its CSP, so on the **checkout page** this third-party script is not blocked by policy in a real browser. Disabling it is the F3 operator step (owner decision E: do not weaken the CSP); it is not performed here.
3. **The extensionless routes are a different origin path with different bytes.** `/pricing`, `/upgrade`, `/get-api-key`, `/contact-enterprise`, `/login`, `/api-key-manager`, `/api-docs` answer 200 with bodies that equal neither R10 nor R11 (`cf-cache-status: DYNAMIC`, `cache-control: max-age=600`), carry Cloudflare Email Address Obfuscation markers (`data-cfemail`, `/cdn-cgi/l/email-protection`: a per-request cipher, so these bytes can never be pinned and the support address appears only after Cloudflare script runs), and `/login` equals the repository revision `c7abef74771` (2026-12-07) in this shallow clone while the other six match no revision available here. `/index.html` equals the homepage asset. The commercial calls to action inside the eight R11 pages are `.html` URLs (`COMMERCIAL_R11_STAGING.md` 10.4 row 5), so the journey in section 3 stays on the asset URLs; the only extensionless internal links found in the eight pages are `/dashboard` (`get-api-key.html`, answers 200, not part of this release unit), `/security.txt` and `/favicon.ico`. The aliases matter for search engines, bookmarks and external links. **Which origin serves them, and whether a rebuild converges them to R11, is not knowable from the repository** (the repository records the commercial assets as the Worker's static bundle in `commercial_baseline.py` and the production static site as GitHub Pages behind Cloudflare in `_headers`; both statements exist, so the authority must identify the actual serving path of each URL family before choosing the deploy path).
4. `GET /api/pricing` answers 200 with the keys `checkout`, `currency`, `status`, `tiers`, `unit` (`upgrade.html` reads it; unchanged by this release). `GET /api/health` answers 503 `intelligence_stale`, age 308,370 s at 15:58Z, generated `2026-12-07T02:19:14Z`: a different outage, not touched by this release (section 7).

## 3. What must not break: checkout and onboarding preservation contract

This release changes bytes in static pages only. It changes no Worker, route, authentication, entitlement, payment, Razorpay, Gumroad, webhook, D1/KV/R2 or workflow.

| Journey | Entry URL | R11 behaviour that must hold | Evidence available now | Evidence still required |
|---|---|---|---|---|
| Checkout (Razorpay subscription, Gumroad) | `/upgrade.html?plan=pro` | page logic, plan ids, `/api/pricing` reads and activation state machine unchanged; the three contact surfaces show the email only (decision B) | stubbed-network verifier on the staged bytes: 104 PASS, 0 FAIL (`render-test/verify_upgrade_checkout.js`) | the same verifier on the **served** bytes; one owner-run Razorpay test-mode or small live subscription end to end |
| Plan selection | `/pricing.html` | plan buttons go to `/upgrade.html?plan=pro`, `/contact-enterprise.html`, `/mssp.html`; every displayed price asserted equal to `config/commercial-contract.json` | `verify_commercial_contract.py` 5,811 checks, 0 failed | served-bytes parity (section 6) |
| Community onboarding | `/get-api-key.html?plan=community` | page loads, plan switch works, copy matches contract; its link to `/dashboard` (outside this release unit) still answers 200. **Known copy conflict with the paid-only gateway patch: section 4** | static handlers tested offline | live render; owner decision OD-7 |
| Sign-in / key management | `/login.html`, `/api-key-manager.html` | forms post only to their existing endpoints; sidebar entries are buttons (F1) | endpoint sets compared, below | a human sign-in with a non-production account; no real customer data used by any verifier |
| Enterprise enquiry | `/contact-enterprise.html` | enquiry channel `contact@cyberdudebivash.in`; form target unchanged | offline scan; contact-honesty scan | one enquiry sent and answered (gate G1) |
| Assisted payment | note on `/upgrade.html` | email-only note; access provisioned only after payment verification, by the business | `COMMERCIAL_R11_STAGING.md` 11.2 | the mailbox check (gate G1) |
| API documentation | `/api-docs.html` | examples and parameters as before. **Known copy conflict: section 4** | offline | OD-7 |

Method and result of the endpoint comparison (this change): every `/api/…`, `/auth/…`, `/taxii/…` path string in each of the eight pages was extracted from the R10 blob (`d19b16f2c76`) and from the R11 blob (`main`) and the sets compared. **Identical for all eight pages** (counts R10/R11: `upgrade` 5/5, `get-api-key` 3/3, `login` 7/7, `api-key-manager` 20/20, `api-docs` 30/30, the other three 0/0, nothing added, nothing removed). This shows the pages reference the same backend paths; it does not show those backends behave, and a path built at run time from parts would not be seen.

## 4. Interlocks with the gateway release (PR "OD-1..OD-4 paid-only", policy 1.2.0) and with publication

| # | Interlock | Rule | Why |
|---|---|---|---|
| IL-1 | R11 before or with the gateway containment | the R10 homepage board calls the Watchdog brief anonymously and renders DEGRADED on a 401; the R11 homepage has no such call | `GATEWAY_RELEASE_HANDOFF` section 3.5 |
| IL-2 | gateway before the first fresh publication | publishing first would serve the newly fresh feed anonymously until the gateway is deployed | same |
| IL-3 | R11 does not wait for the OD patch, and the OD patch does not wait for R11 | independent units; each has its own rollback. The R11 pages call **no** gated route at run time | section 4.1 |
| IL-4 | Worker-parity pins | not advanced by this release; advanced only by a reviewed follow-up after a **verified** deployment record | CLAUDE.md pin rules; four guards fail on clean `main` until then |

### 4.1 New finding: keyless Free-tier copy versus paid-only (decision OD-7, not decided here)

Checked 2026-12-10 by loading the 31 `RESTRICTED_EXACT_SURFACES` of the OD patch and searching the eight R11 blobs on `main`: **no page fetches a gated route** (a path assembled at run time from parts would not be found by this search), so no page is expected to break at run time. Three pages still tell a Free-tier customer to call routes that the OD patch makes paid-only:

| Page (R11 = R10 wording, live today) | Text | Gated route |
|---|---|---|
| `get-api-key.html`, "Start free" | "The Free tier is keyless. Call the API without a key: 30 requests/minute and 50/day per network" and `curl https://intel.cyberdudebivash.com/api/v1/intel/latest.json` | `intel_latest` |
| `api-docs.html`, quick start and `GET /api/feed` | "# Community public feed: no API key required (50 requests/day)." with `curl ".../api/feed?limit=5&severity=CRITICAL"` | `intel_feed` |
| `api-key-manager.html` | "keyless: call the API without a key, 30 requests per minute and 50 ..." | wording only (its `curl` uses a Bearer key) |

`upgrade.html` ("anonymous access to the public endpoints") and `public.html` ("Keyless community access") are not contradicted: the routes that stay public (`/api/health`, `/api/pricing`, the offer routes) remain keyless. The wording is **identical in live R10**, so R11 does not introduce it; deploying the OD patch makes it inaccurate. Today the same `curl` already returns 503 (stale), so no customer currently receives the content either way.

This is an owner-controlled commercial contract (FREE is keyless, `api_keys: 0`; the builder derives "Keyless community access" from it), and changing the pages changes pinned blobs. Not edited here. Options: **(A)** ratify paid-only and authorize a copy-only correction release (pages rebuilt, `commercial_baseline.APPROVED` re-pointed by a reviewed edit, a second protected deployment with the same section 5 procedure); **(B)** re-open OD-1 for a bounded public Free sample, which the OD patch does not provide. Recommended sequencing: deploy R11 now (the copy is no worse than today), deploy the gateway before the first fresh publication, and ship the (A) correction with or immediately after the gateway; until then the mismatch is a documented customer-experience defect, not a security one.

## 5. Protected deployment procedure

Gates, all required; any failure is a STOP:

| Gate | Requirement | Owner |
|---|---|---|
| G0 | authorization on record naming the release SHA, the target and the action (a chat message, PR event or notification is not one) | owner / authority |
| G1 | assisted-payment mailbox: send "assisted payment test" from an external mailbox to `contact@cyberdudebivash.in`, get a human reply, and confirm nobody relies on WhatsApp for in-flight assisted payments (`COMMERCIAL_R11_STAGING.md` 11.2) | owner |
| G2 | rollback target recorded read-only **before** any change: current version id and deployment time of the serving target | authority |
| G3 | serving path identified per URL family (asset URLs, extensionless aliases) from the Cloudflare account, not assumed or guessed; no unrestricted `wrangler`, no guessed Worker target | authority |
| G4 | decision on the F3 beacon recorded (disable automatic injection, or accept the browser-view delta and say so in the receipt) | owner |
| G5 | `check_commit` and the builder drift gate pass at the release SHA (5.1) | authority |

### 5.1 Pre-deployment checks (offline, at the release SHA, from a clean checkout)

```bash
git rev-parse HEAD
git status --porcelain
python -I -c "import sys,json; sys.path.insert(0,'.'); from ops.portable_pipeline import commercial_baseline as cb; r=cb.check_commit('.','HEAD',require_all=True); print(json.dumps({k:r[k] for k in ('ok','release','identity_release','checked','regressed','absent')}))"
python scripts/build_r11_commercial.py --check
```

Expected: the full SHA, empty status, `ok` true / `R11` / `R10` / 8 / `[]` / `[]`, and `{"drift": []}`.

### 5.2 Deploy and parity check

1. Deploy exactly the nine URLs from the release SHA as a single versioned change to the target identified by G3. No other asset, binding, route or secret changes. Record the new version id and deployment id.
2. Purge exactly the URLs in 5.3, then run the read-only parity tool (anonymous GET only, loopback or https only, no credentials, no payment):

```bash
python commercial/r11/tools/live_parity_check.py https://intel.cyberdudebivash.com --aliases --out r11-live-parity.json
```

Exit 0 means every one of the nine asset URLs equals the R11 blob on the identity request. `--require-aliases` also gates on the extensionless routes. Verdicts: `R11` deployed and matching; `R10` not deployed or rolled back; `OTHER` something else is served (diff it and record the cause before any parity claim, never claim parity on a normalised copy); `REDIRECT`/`ERROR` not parity. The `browser_view` field records the edge delta for `Accept: text/html` and whether it is exactly one Cloudflare beacon element.

### 5.3 Cache purge (exact URLs only; "purge everything" is not authorized)

Required, ten URLs on `https://intel.cyberdudebivash.com`: the nine asset URLs (`/`, `/public.html`, `/upgrade.html`, `/pricing.html`, `/get-api-key.html`, `/contact-enterprise.html`, `/login.html`, `/api-key-manager.html`, `/api-docs.html`) plus `/index.html`, which serves the same homepage asset. Conditional, only if section 2 observation 3 shows the aliases are cached or the authority decides to converge them: the seven extensionless routes. Query-string variants are not separate purge targets here; follow `CACHE_PURGE_INVENTORY_20261210.md` section 1 and the correction it cites rather than assuming a cache-busting query discriminates. Browser and third-party copies cannot be purged. This list is for the commercial pages; the gateway's inventory in `CACHE_PURGE_INVENTORY_20261210.md` section 3 is a different list and still excludes these pages.

## 6. Post-deployment acceptance (anonymous; no payment, no real customer data)

| # | Check | Expected | Automatable |
|---|---|---|---|
| A1 | 5.2 parity tool | exit 0; nine `R11` | yes |
| A2 | `withheld_contact_strings` on all nine assets | all zero (`8179881447`, `wa.me`, `tel:`) | yes (same receipt) |
| A3 | `browser_view` | at most the single Cloudflare beacon element; any other delta is recorded as an exception | yes |
| A4 | checkout verifier on the **served** bytes: save `/upgrade.html` fetched with `Accept: */*`, then `UPGRADE_HTML=<saved file> node render-test/verify_upgrade_checkout.js` (needs `PLAYWRIGHT_BROWSERS_PATH`, `NODE_PATH`) | 104 PASS, 0 FAIL | yes |
| A5 | audit harness `node commercial/r11/tools/audit/audit.js https://intel.cyberdudebivash.com <outdir> live-r11` | no horizontal scroll at 320 to 1920; axe 0 violations per page; console errors only the documented third-party hosts (the beacon is one if G4 left it) | yes |
| A6 | rows 2, 4 to 10 of `COMMERCIAL_R11_STAGING.md` 10.4 (homepage routing, keyboard, CTAs, forms render, contact honesty, no internal disclosure, claims, CSP) | as stated there | partly |
| A7 | `GET /api/pricing` | 200, same keys and plan data as before the deploy (read-only) | yes |
| A8 | extensionless routes (informational) | recorded verdicts; a convergence to R11 or a documented different origin; the email obfuscation recorded | yes |
| A9 | **human acceptance** | owner completes one Razorpay test-mode or small live subscription (checkout opens, payment authorised, signed notification received, key activated), one Community key request, one sign-in, one enterprise enquiry answered | **no** |
| A10 | `GET /api/health` | **unchanged by this release**: still 503 `intelligence_stale` until a fresh generation is published; do not report it as an R11 defect or as recovery | yes |

Only A1 to A8 on the live origin may be called LIVE VERIFIED. CUSTOMER ACCEPTED additionally needs A9, which no verifier here exercises.

## 7. Rollback (never touches the gateway)

1. Fastest: redeploy the version id recorded at G2. No repository change.
2. Repository: `git revert` the squash commit `904ae8c5a46` (restores the eight R10 pages and the R10 table; `PREVIOUS_RELEASE` keeps it).
3. After either: purge the 5.3 URLs again and run 5.2. **Expected after a correct rollback: nine `R10` verdicts and exit 1**, which is the confirmation, not a failure. `check_commit(".", "HEAD", require_all=True)` must be ok against the restored table.
4. A rollback restores the live publication of the unverified telephone and WhatsApp links (section 2). It is a conscious owner decision, not a neutral default.

## 8. Open items, owners and exit criteria

| Item | Owner | Exit criterion |
|---|---|---|
| Authorization (G0) | owner / authority | recorded, naming the release SHA |
| Mailbox gate (G1) | owner | test message answered by a human; WhatsApp dependency answered |
| Serving path of asset URLs and aliases (G3) | authority | recorded per URL family; deploy target named |
| OD-7 Free-tier copy | owner | option A or B chosen; if A, a copy-only release authorized |
| F3 beacon on the checkout page (G4) | owner / Cloudflare operator | automatic injection disabled (or accepted in writing); after-state `browser_view` shows no delta |
| Alias convergence | authority | extensionless routes equal R11 or are documented as a separate origin |
| Pin advance after verified deployment | authority records, reviewed edit | `MERGED_COMMIT`, `GIT_TREE`, `WORKER_VERSION` updated from the recorded deployment, never guessed |
| Cross-browser (Firefox, WebKit, Safari, iOS, Android) | owner | not available in this environment; manual pass or a host with those browsers |

## 9. What this document and its tool do not establish

Nothing here changes a customer-visible state. The parity tool proves what one anonymous request received at one time. It does not prove that payment, key activation, sign-in or enquiry work, that Razorpay or Gumroad is configured, that the authority's own readiness (signing custody, release authorization) is in place, or that the intelligence feed is recovered.

## 10. Reuse Report and validation

| Metric | Result |
|---|---|
| Existing engines reused | `commercial/r11/staged/MANIFEST.json` as the single source of truth (read, not copied), `commercial_baseline.check_commit`, the builder drift gate, the checkout verifier and audit harness (referenced, not changed) |
| New engines / duplicate engines / duplicate routes | 1 read-only tool (`commercial/r11/tools/live_parity_check.py`, no existing live-parity tool existed) / 0 / 0 |
| Files added | this document, the tool, `tests/test_r11_live_parity_tool.py` (20 tests, loopback server only) |
| Files modified | none under `workers/`, `ops/`, `config/`, `scripts/`, pages or workflows |
| Worker, auth, payment, D1/KV/R2, workflow, pin changes | none |
| Backward compatibility | PASS (additive) |
