# R11 commercial staging (workstream A) — STAGED, NOT DEPLOYED

Mandate: CDB-SAP-P0-GLOBAL-PRODUCTION-001, objective P0-A (public commercial transformation). Status vocabulary is Article 42's.

| Item | Status |
|---|---|
| New homepage (`commercial/r11/staged/public.html`, built from `commercial/r11/src` + `config/commercial-contract.json`) | IMPLEMENTED, TESTED OFFLINE |
| Seven R10 pages with exact asserted patches (pricing, login, get-api-key, contact-enterprise, api-key-manager, api-docs) | IMPLEMENTED, TESTED OFFLINE |
| Browser audit (Chromium 158, 12 widths, axe-core 4.14.1) | NATIVE VERIFIED for Chromium on the staged bytes only |
| Firefox / WebKit / real Safari / iOS | NOT STARTED (this environment has Chromium only; WebKit is not Safari) |
| Admission, deployment, publication, live verification | NOT STARTED — owner approval and the protected deployment authority are prerequisites |

`upgrade.html` needed no change: it was clean at baseline (0 axe nodes, no overflow, existing `<main>`), so it is intentionally **not** in the staged set.

## 1. Proof Before Change

| Field | Entry |
|---|---|
| Objective | Premium, responsive, accessible public commercial surface without touching the protected R10 baseline, any checkout/auth/API behaviour, or the intelligence outage path |
| Affected files | New only: `commercial/r11/{src,staged,tools}/**`, `scripts/build_r11_commercial.py`, `tests/test_r11_commercial_staging.py`, this document. **No existing file is modified.** |
| Existing engine reused | `ops/portable_pipeline/commercial_baseline` (`APPROVED`, `matches`) to prove each staged page derives from the approved R10 bytes; `config/commercial-contract.json` as the only source of tiers, prices, quotas and forbidden claims; `scripts/verify_commercial_contract.py` as the drift gate |
| Evidence modification is required | Owner mandate P0-A; baseline audit of the live pages (table in §3): horizontal scroll at ≤430 px on 4 pages (≤1024 px on api-docs), 207 colour-contrast nodes, missing/duplicate landmarks, no heading on api-key-manager |
| Risk | LOW for this repository (nothing is served from it). Promotion is MEDIUM (customer-facing, see §6) and is a separate, approved step |
| Expected regression risk | None to R10 (never written; asserted by test). Promotion risk: layout/contrast changes on live pages; scripts, forms, link targets, ids and every displayed price are asserted identical |
| Rollback | Nothing to roll back here (additive files). After promotion: restore the eight approved blobs (`git revert` of the promotion commit + redeploy via the protected authority), §6 |

### Blast radius

| Dimension | Assessment |
|---|---|
| Files / imports / routes | New files only; imports `commercial_baseline` read-only. No route is added or changed |
| Dashboards / APIs / data schema | None. No KV/D1/R2 structure, no `/api/**` response, no auth, no billing |
| CI stages / workflows / certification reports | None touched. No GitHub Actions workflow is added (Article 11 / Actions policy) |
| Existing tests | `verify_commercial_contract.py` scans every `*.html` (rglob): it passes with the staged files present (5 579 checks, 0 failed). Existing commercial test set (12 files, 947 tests) — see §4 for the three failures that exist on `main` without R11 |
| Expected risk | LOW |

## 2. Architecture

```
R10 root assets (8, pinned by git blob in commercial_baseline.APPROVED)  ── never written ──┐
config/commercial-contract.json (SSOT: tiers, prices, quotas, forbidden claims) ──┐         │
commercial/r11/src/public.{css,tmpl.html} ────────────────────────────────────────┤         │
scripts/build_r11_commercial.py  (deterministic; refuses a non-approved R10 source) ◄─────────┘
        │  public.html = template + contract;  other pages = R10 bytes + asserted text patches
        ▼
commercial/r11/staged/*.html + MANIFEST.json   status STAGED_NOT_DEPLOYED, sha256 + git blob sha1 + r10 blob per file
```

* `python3 scripts/build_r11_commercial.py` rebuilds; `--check` fails on any drift (used by the tests; no CI service is involved).
* Each patch is `sub1` (exactly one match), `subn`/`recolor` (an asserted match count) or `add_css`. A page edited upstream, or a patch that no longer applies
  cleanly, stops the build instead of producing an unreviewed page.
* The homepage keeps the R10 content-security policy byte for byte (`default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; object-src 'none'`):
  no script, no image, no font, no network request. Navigation and FAQ use `<details>`; icons are inline SVG; structured data is an inert `application/ld+json` block.
* The staged directory is named `staged`, not `dist`, because the repository `.gitignore` ignores `dist/`.

### What the homepage changes
Navigation (products, use cases, integrations, plans, FAQ, enterprise, sign in) → value proposition and three revenue CTAs (explore free access, compare plans, talk to
sales) → how the service works → built-around standards (STIX 2.1, TAXII 2.1, MITRE ATT&CK, CISA KEV, EPSS, TLP — descriptions of formats, not endorsements) →
products/services → use cases → integrations → plans generated from the contract → enterprise → security and compliance posture (explicitly *not* certified) → FAQ →
support and footer. Mobile-first (320 px up), reduced-motion, forced-colors and print styles, one `<h1>`, skip link, landmarks, canonical, Open Graph, JSON-LD
(Organization, WebSite only; no rating, review, award or price markup because none is verifiable from the page).

Deliberately absent: customer counts, logos, testimonials, awards, certifications, uptime promises, fabricated statistics, JavaScript alerts, invented checkout
providers or prices. The only prices on the page are the contract's, the only limits are the contract's.

### What the seven page patches change (and do not)
Only: wrap rules for header/nav rows at ≤640–768 px, `min-width:0`/`overflow-wrap` for grid and code content, landmark attributes (`<main>`/`role`), one
visually hidden `<h1>`, `role=status` on the toast, an accessible name on the sidebar, `color:` literal swaps to AA-passing values, link affordance (underline / default
blue → readable blue). Asserted unchanged by test: every `<script>` block byte for byte, `<form>` count, every `href`/`src`/`action`/`on*`/`name`/`type`/`value`/`data-plan`
value, every `id`, every displayed price, and the **visible text of every page** (the one permitted addition is the hidden "API key manager" heading).

## 3. Measured results (Chromium 158, anonymous GET only)

Baseline = the live pages on 2026-12-09. Staged = the bytes in `commercial/r11/staged`, served on `127.0.0.1` over the unchanged repository root.

| Page | Baseline horizontal scroll at widths | Baseline axe nodes (rule: nodes) | Staged scroll | Staged axe |
|---|---|---|---|---|
| public.html | none | 0 | none | 0 |
| pricing.html | none | color-contrast 57, landmark-one-main 1, link-in-text-block 1, region 10 | none | 0 |
| login.html | 320–430 | color-contrast 23, landmark-one-main 1, link-in-text-block 2, region 14 | none | 0 |
| get-api-key.html | 320–430 | color-contrast 37, landmark-one-main 1, region 8 | none | 0 |
| contact-enterprise.html | none (nav clipped at ≤640, fixed `height:56px`) | color-contrast 57, landmark-one-main 1, link-in-text-block 2, region 15 | none | 0 |
| upgrade.html | none | 0 | none (unchanged) | 0 |
| api-key-manager.html | 320–430 | color-contrast 9, landmark-one-main 1, page-has-heading-one 1, region 7 | none | 0 |
| api-docs.html | 320–1024 (up to 1 140 px wide) | color-contrast 24, landmark-one-main 1, landmark-unique 1, region 131, scrollable-region-focusable 2 | none | 0 |

Widths tested: 320, 360, 375, 390, 412, 430, 768, 820, 1024, 1280, 1440, 1920. axe ran at 1280 and, for the homepage, again with the mobile menu open (closed
`<details>` hides its links from axe, which had masked a contrast defect in the first draft). Also fixed because the screenshots showed them: the get-api-key
upgrade banner collapsing the message to one word per line at 390 px, the api-docs COPY button overlapping the first code line, and pricing having no navigation at ≤768 px.

Limits of these numbers — read before quoting them:
* Automated rules cover part of WCAG 2.2 AA. This is **not** a conformance claim or certification. Keyboard use of the homepage was reasoned from markup (native
  `<details>`/links/buttons), not exercised with a screen reader.
* Sandbox timings (LCP 60–110 ms, TTFB 2–3 ms) are `localhost` lab values with no network or CDN; they say nothing about field LCP/INP/CLS. CLS was not
  separately instrumented. Field data (CrUX/RUM) does not exist for the staged pages.
* Console errors on pricing/get-api-key/contact-enterprise/upgrade in the staged runs are third-party hosts the sandbox blocks (formspree, razorpay, gumroad); they are
  unchanged R10 behaviour.
* Chromium only. No Firefox, no WebKit, no Safari/iOS result exists.

## 4. Tests

`python3 -m pytest tests/test_r11_commercial_staging.py` → 47 passed (staged set equals a fresh build and `--check` reports no drift; R10 root assets still the approved
blobs; manifest binds each page to its R10 blob; contract verifier passes with staged files present; homepage CSP identical to R10, no executable script / handler /
`alert(` / external load, prices and limits equal the contract, no forbidden or unverifiable claims, anchors and internal links resolve, JSON-LD limited to verifiable
facts; per patched page: scripts and link/form attributes identical, ids and prices preserved, one main landmark, inert override sheet, visible copy unchanged, colour
changes limited to the declared set). Nine deliberate mutations (price edit, injected script, forbidden claim, `alert`, copy edit, retargeted link, removed landmark,
price drift, undeclared colour) were each caught by the specific test that should catch them.

Existing commercial tests run against the same tree: 944 passed, **3 failed — all three fail on `origin/main` without any R11 file** (re-run with R11 removed for the first):
1. `test_checkout_experience::test_assisted_note_is_verbatim_with_both_contacts_and_no_controls` — the test expects `bivash@cyberdudebivash.com`, the approved R10
   `upgrade.html` shows `+91 8179881447`. A test/baseline disagreement about the contact policy; **owner decision** (edit the guard or the page). Not touched here.
2. `test_portable_commercial_security::test_this_branch_touches_no_worker_commercial_asset_or_route_configuration` and 3. `…::test_the_gateway_worker_source_used_by_the_gate_is_the_unmodified_r10_source` —
   `main` carries the restricted-surface Worker change (`659cd7919`), so the Worker is not R10. This is the known worker-parity interlock, unrelated to R11.

The full `tests/` directory cannot be collected in this sandbox (several modules call `sys.exit(1)` at import when credentials are absent), so interference by the new
HTML files was checked differently: all 65 test files that walk the tree for `*.html`/`*.js`/`scripts/` were run one by one on the R11 commit. Besides the three tests above,
three more files fail, with **identical counts on the pre-R11 base commit `6fb03283e`** (run in a clean worktree): `test_dossier_integrity_p0_721.py` (4 failed),
`test_public_brand_identity.py` (2 failed), `test_v201_surface_convergence.py` (2 failed). They are existing `main` defects, not caused by or fixed by R11; they are
reported, not edited. `scripts/regression_tests.py` and the P33 certification were not run for this change (R11 touches neither the Worker nor any P-layer).
## 5. Not fixed, and why (all are decisions or changes outside a markup/CSS-only staging)

| # | Finding | Why not fixed here |
|---|---|---|
| F1 | `api-key-manager.html` sidebar items are `div[onclick]`: not reachable or operable by keyboard (WCAG 2.1.1) | Needs script/markup behaviour change on an authenticated tool; separate reviewed change |
| F2 | `api-docs.html` hides the section sidebar at ≤768 px, so mobile readers have no table of contents | Needs new markup; follow-up |
| F3 | Homepage CSP blocks the Cloudflare Web Analytics beacon that the edge injects (console error live and staged) | Fix is either an owner-approved CSP loosening (`script-src`/`connect-src` for the beacon) or turning the auto-injection off in Cloudflare. Neither is done; the CSP is not loosened here |
| F4 | Live public pages are served `cache-control: no-store` and without `Permissions-Policy` | Worker/Cloudflare configuration; protected authority only. Repeat-visit performance would improve with a short public cache for static marketing pages |
| F5 | Hard-coded counters in approved R10 copy: `login.html` "22,433 published intelligence reports", `api-docs.html` "74 live intel feeds … 2,600+ reports"; `api-key-manager.html` "GOD-MODE" badge and "v184.0" next to a "v201.0" footer. Live `/api/health` reports 118 advisories | Copy of protected R10 assets; owner decision. They conflict with the "no fixed promotional counters" stance of `pricing.html` |
| F6 | `get-api-key.html` links `/dashboard` (no such file in the repository; may be a Worker route) | Verify live; not changed |
| F7 | `sitemap.xml` `lastmod` values are from September; staged pages are not yet in any sitemap change | Refresh at promotion, by the build that owns the sitemap |
| F8 | Guard tests allow-list recovery-branch paths (`test_portable_commercial_security`): `commercial/r11/**` and `scripts/build_r11_commercial.py` are not on it | Allow-list additions are owner-approved edits (see the dated entries in that test); not made |

## 6. Promotion (owner-approved, protected authority only)

Nothing below has been done. The owner's directive of 8 Dec protects the R10 commercial baseline: a legitimate change needs a reviewed edit of
`commercial_baseline.APPROVED` and owner approval. This repository does not deploy.

1. Owner reviews `commercial/r11/staged/*.html` and `MANIFEST.json` (per-file sha256 and git blob sha1) and decides F3, F5, F6 and the `upgrade` contact-policy test.
2. A reviewed commit copies the six patched pages and `public.html` to the repository root and updates the seven `APPROVED` blob entries (the pinned table is the
   gate; do not edit digests or guards to go green; add the owner-approval note beside each entry as the existing entries do). `upgrade.html` is unchanged.
3. Re-run: `python3 scripts/build_r11_commercial.py --check` (against the new root, or retire the staged copy), `python3 scripts/verify_commercial_contract.py`, the
   commercial test set, and `node commercial/r11/tools/audit/audit.js` against the candidate.
4. The protected deployment authority (not this session, no unrestricted wrangler, no guessed Worker target — the showcase Worker's name is not in the repository)
   deploys the assets. Pages are served by the showcase Worker; the homepage alias `/` → `public.html` is unchanged.
5. Live verification, read-only and bounded: `node audit.js https://intel.cyberdudebivash.com …` against all eight pages, headers, then field metrics only once
   enough real traffic exists. Only then may the pages be called LIVE VERIFIED.
6. **Rollback:** revert the promotion commit (restores the eight approved blobs; `commercial_baseline.check_tree` confirms them) and redeploy through the same
   authority. Cloudflare cache purge is the authority's step. The staged directory remains for re-review.

### SEO and de-indexing plan (not executed)
* Titles, descriptions, canonical, Open Graph and JSON-LD are in the staged homepage; sitemap `lastmod` refresh and robots review belong to promotion (F7).
* Previously public restricted report URLs: the server-side gate in `workers/intel-gateway/src/restricted-surface-policy.js` (on `main`, **not deployed**) must be
  live first so these URLs answer 401/403 and carry `X-Robots-Tag: noindex`; remove them from the sitemap; do **not** use `robots.txt Disallow` to de-index (it
  prevents crawlers from seeing `noindex`); the owner submits removal requests in Search Console for URLs already indexed. Verify by anonymous `GET`.

## 7. Reuse report

| Metric | Result |
|---|---|
| Existing engines reused (called, not re-implemented) | `commercial_baseline` (APPROVED/matches), `config/commercial-contract.json`, `verify_commercial_contract.py` |
| Existing routes extended / dashboards extended | 0 / 0 (no route or dashboard is touched) |
| New engines | 1 builder (`scripts/build_r11_commercial.py`) — no existing generator produces the staged pages |
| Duplicate engines / duplicate routes | 0 / 0 |
| Backward compatibility | PASS (no existing file modified; R10 blobs asserted) |

## 8. Final reconciliation — CDB-SAP-P0-R11-FINAL-EXECUTION (2026-12-09)

**Status: STAGED, NOT DEPLOYED.** Nothing in this section is live. The live origin was re-audited anonymously on 2026-12-09T14:42:26Z (20:12:26 IST): all eight
commercial pages still serve the R10 blobs (`public.html` 40ab253e…, `pricing.html` 94a81add…, `get-api-key.html` a81a9934…, `contact-enterprise.html` 1f438bf1…,
`upgrade.html` cacaf6ec…, `login.html` 5cae8d2e…, `api-key-manager.html` 883395e0…, `api-docs.html` 6d2e76f2…) and `commercial/r11/staged/*` answers 404 on the origin.

### 8.1 Proof Before Change (this reconciliation)

| Field | Entry |
|---|---|
| Objective | Apply the owner's article-4 commercial policy to the staged R11 set; close the residual functional findings F1 and F2; resolve the contact, claims, branding and test findings through one reviewed change. |
| Affected files | `config/commercial-contract.json` (additive `contact` block), `scripts/build_r11_commercial.py`, `commercial/r11/src/public.tmpl.html`, `commercial/r11/staged/*` (regenerated), tests: `test_r11_commercial_staging.py`, `test_checkout_experience.py`, `test_dossier_integrity_p0_721.py`, `test_public_brand_identity.py`, `test_v201_surface_convergence.py`, `test_portable_commercial_security.py` (allow-list only). |
| Existing engine reused | `commercial_baseline.APPROVED/matches`, the contract verifier, the R11 deterministic builder and its drift gate. No second generator. |
| Evidence modification is required | Owner policy article 4 (contact, counters, branding, version, GOD-MODE), article 5 (F1, F2), article 10 (obsolete expectations), finding F8. |
| Risk classification | LOW. No R10 root asset, Worker, route, auth, payment, D1/KV/R2 or CSP change. The only executable-code delta is one `aria-current` attribute set inside the existing `showPage()` (declared and asserted in the tests). |
| Rollback plan | `git revert` this commit; R10 is untouched and remains the served and pinned baseline. |

### 8.2 Findings F1–F8 — disposition

| # | Finding | Owner decision applied | Change (staged) | Status |
|---|---|---|---|---|
| F1 | `api-key-manager` sidebar was `div[onclick]` — not focusable, no role | accessible navigation using the existing components | 12 `<button type="button">` with the *same* handlers, labels and order; visible `:focus-visible` ring; `aria-current="page"` moves with the active section; decorative icons `aria-hidden`; sidebar stays reachable ≤768 px as a wrapping 44 px-target strip (R10 hid it) | **FIXED + browser-verified (Chromium)** |
| F2 | `api-docs` sidebar hidden ≤768 px, no mobile table of contents | accessible mobile navigation, no uncontrolled JS | native `<details><summary>On this page</summary>` carrying exactly the sidebar's 26 links, shown ≤768 px only; no script | **FIXED + browser-verified (Chromium)** |
| F3 | homepage CSP blocks the Cloudflare Web Analytics beacon | do not weaken the no-script CSP; disable the nonessential beacon | none in the repo (the beacon is injected by Cloudflare, not by the page). **Operator action:** disable Web Analytics auto-injection for `intel.cyberdudebivash.com` in the Cloudflare dashboard (no cost). The CSP is unchanged and asserted by test. | **OWNER/OPERATOR ACTION** |
| F4 | `no-store` on public pages; no Permissions-Policy | optimise public immutable assets only; never shared-cache private content | `no-store` is correct for authenticated pages and conservative for public ones. A public-asset cache policy and a `Permissions-Policy` header are **headers of the public commercial site's Worker** (its source is not in this repository) — not expressible in static HTML. Recorded for the protected authority. | **BLOCKED ON WORKER SOURCE** |
| F5 | unsupported counters, "GOD-MODE", inconsistent versions, brand variants | remove/replace with truthful capability statements; one brand; coherent version | login "22,433 published intelligence reports" → "Real-time threat intelligence for security teams, powered by SENTINEL APEX AI."; api-docs "74 live intel feeds … 2,600+ reports" → "Live intelligence feeds …"; api-key-manager `GOD-MODE` badge removed and the `v184.0` badge now `v201.0` (matches `/api/health` `version`); login's static "— LIVE" status badge removed (not verifiable while the feed is stale); developer-comment revision labels (`v184.0/v185.0`) removed; every page carries `CYBERDUDEBIVASH® SENTINEL APEX™` in its title and primary brand mark | **FIXED** |
| F6 | `get-api-key` links `/dashboard` | inspect the real route; require auth and entitlement at the destination | `/dashboard` **is a real route**: the Pages-origin account console (`dashboard.html`) behind the Worker. The HTML is a static shell with **no customer data**; it authenticates through `POST /auth/login` and manages keys through `GET/POST/DELETE /auth/keys` with a Bearer JWT, so entitlement is enforced at the API, where an anonymous `GET /api/account/usage` answers 401. It is an account console for any registered key (free included), **not** the paid intelligence dashboard. No duplicate dashboard was created; the link is correct. One unlisted surface to decide: the shell calls `GET /api/watchdog/brief?limit=1` anonymously (503 while stale; would answer 200 when fresh) — owner decision recorded in the restricted-surface record §16. | **VERIFIED, NO CHANGE** |
| F7 | `sitemap.xml` `lastmod` stale | — | not an R11 asset (generated, Pages origin); refresh happens with the next sitemap build after promotion | **DEFERRED (not blocking)** |
| F8 | guard allow-list lacks `commercial/r11/**` | owner-approved additions only | `commercial/r11/` and `scripts/build_r11_commercial.py` added to the allow-list with an owner-directed comment; the `protected` assertion is unchanged | **FIXED** |

**Contact policy (one reviewed source of truth).** `config/commercial-contract.json` has an additive `contact` block: canonical email `contact@cyberdudebivash.in`; the
legacy personal address is listed as `non_authoritative_channels` and appears on no staged page and no R10 page. **Superseded 9 Dec (owner decision C, see §9): the phone
`+91 8179881447` is now `unverified_owner_confirmation_required` and `publish_phone: false`, and is withheld from every staged asset.** The R11 tests derive the allowed
channels from the contract; `test_checkout_experience` reads the same block. The block is Intel-local: `verify_commercial_contract.py --sync` must preserve it (noted inside the block).

### 8.3 Verification (this reconciliation)

| Check | Result |
|---|---|
| `tests/test_r11_commercial_staging.py` | 76 passed (47 before; +29 for contact policy, claims, branding, F1, F2, declared script/attribute/copy deltas) |
| Builder drift gate `build_r11_commercial.py --check` | `{"drift": []}` |
| `verify_commercial_contract.py` (staged pages present) | 5,782 checks, 0 failed |
| Browser audit, 7 staged pages × 12 widths (320–1920), Chromium 158 | no horizontal scroll at any width; axe-core 4.14.1 = 0 violations on every page, desktop |
| F1 keyboard (1280 and 390 px) | 12/12 items are `BUTTON`; Tab reaches the sidebar (4th stop); 3 px focus outline; Enter and Space activate; exactly one `aria-current`; focus retained; targets 40 px desktop / 54 px mobile |
| F2 (1280, 820, 768, 390, 320 px) | TOC hidden ≥ 820, shown ≤ 768; `summary` focusable (2 px outline); Enter opens; first link reached and followed to `#quickstart`; 26 links = sidebar's 26; no overflow |
| `scripts/regression_tests.py` | **41 PASS, 0 FAIL of 41** (the "21/21" in `CLAUDE.md` is stale: the suite has 41 tests) |
| `scripts/p33_production_certification.py` / `ci_stats_extract.py p33` | WORLDWIDE_RELEASE, 0 blockers / `WORLDWIDE_RELEASE 0 5 21 26` |

**Not established:** Firefox and WebKit rendering (unavailable in the build sandbox; Chromium only, and no claim about Safari/iOS is made), field Core Web Vitals,
WCAG 2.2 AA *conformance* (automated rules plus the keyboard checks above cover a subset), screen-reader output, and anything about the deployed origin.

### 8.4 Pre-existing failures — classification

| Group | Failing before | Now | Classification | Evidence / action |
|---|---|---|---|---|
| `test_checkout_experience` | 1 | 0 | **obsolete expectation** | The R10 page already follows the owner policy (canonical email + business phone); the test still demanded the retired personal address. Test now reads the contract's `contact` block and asserts the legacy address is absent. |
| `test_public_brand_identity` | 2 | 0 | **obsolete expectation** (both) | (a) `scripts/sentinel-branding.test.cjs` names the retired identity only inside a negative assertion → allow-listed as the sanitizer's own fixture; (b) the visible footer identity and builder attribution are injected at the edge (`data-sentinel-attribution`, observed on the live origin), so the source carries the two JSON-LD identities. |
| `test_dossier_integrity_p0_721` | 4 | 0 | **obsolete expectation** (copy drift) — safety semantics re-verified by rendering | Renderer says "priority not determined …" (sentence case), "PATCH IMMEDIATELY — CISA KEV listing confirmed", "KEV: Not verified in this record" and "No KEV listing found (absence does not prove no exploitation)". Each assertion now checks the safety property (never a routine/all-clear reading; every no-listing statement carries the caveat). The TLP policy now ships two *reviewed* first-party sources (#1159); the test asserts exactly those, default-deny and fail-closed loading unchanged. |
| `test_v201_surface_convergence` | 2 | 1 | 1 fixed; 1 **unrelated historical** | The snapshot `<script>` carries a cache-busting `?v=…` (fixed). Three workflows added in #1159 lack `v201.0` in their `name:` (`p0-eicc-premerge-gate`, `p0-r19-live-intel-release-truth`, `sentinel-branding-check`). Renaming a workflow changes its status-check name, so it is **left to the owner**; the repository is leaving Actions. Not a release blocker. |
| `test_portable_commercial_security` | 2 | 2 | **intentional undeployed drift** | `index.js` and the restricted-surface files differ from the R10 pin because the access-control Worker change is committed but **not deployed**. Passing them requires the protected deployment and then the protected operator advancing `R10_MAIN` — not done here, by design. |
| Collection | 6 of 409 files do not collect individually | unchanged | **environment limitation (3) + invocation-dependent test layout (3)** | `boto3` ×2 and `httpx` ×1 are not installed in this sandbox. Three NVD/CISA test files import a sibling test module by bare name and collect only with `tests/` on the path: with `PYTHONPATH=tests` all 21 pass. A whole-suite `pytest tests` therefore aborts in an environment without those packages; per-file runs are the reliable gate. |

### 8.5 Promotion changeset (prepared, not applied)

Promotion is a separate reviewed commit by the owner's instruction, executed only through the protected deployment authority. **Nothing below was applied.**

1. Owner approves the staged copy. The telephone is **withheld** (§9); the owner may confirm it later with the one-switch procedure in §9.2.
2. One reviewed commit: copy `commercial/r11/staged/*` over the seven root pages and replace those seven `commercial_baseline.APPROVED` values with the staged blobs; keep `upgrade.html` (unchanged, `cacaf6ec…`). Set `RELEASE = "R11"` and record the R10 values in a `PREVIOUS_RELEASE` table so R10 stays recoverable. No digest is forced; `tests/test_r11_commercial_staging.py::test_r10_root_assets_are_still_the_approved_blobs` is re-pointed in the same commit.

   | Page | R11 git blob (`MANIFEST.json`) |
   |---|---|
   | `public.html` | `92f5551624729f79fa45a2ab6fb85f39958b276a` |
   | `pricing.html` | `141bcd7b479b01d7cb89476e571778aa55f3b13d` |
   | `get-api-key.html` | `a4283d67778fb4837149082e9bca0f41e322fb17` |
   | `contact-enterprise.html` | `b1a7ce6b77fc2a9231aa210a7233afd1c2c74f9e` |
   | `login.html` | `08a3758211d245b6ae4b74a91975d97a0ad830a3` |
   | `api-key-manager.html` | `9fc78f0ee0d32069b45b714c5e1c8b0c05cf4d12` |
   | `api-docs.html` | `be8c8c41cc45d983e9e2acdd2832cc3bdaee675b` |

3. The protected deployment authority identifies the *actual* Worker, static-asset target and route bindings (they are not recorded in this repository and are not assumed), deploys from that commit, and supplies the new Worker version id.
4. Verification on the live origin: for each of the eight pages the served bytes' git blob id equals the table above; `upgrade.html` still equals `cacaf6ec…`; anonymous 200 on each; CSP header unchanged; then the Art. 7/8 browser and journey checks against the live host.
5. Rollback: redeploy the previous Worker version through the existing rollback authority (R10), or `git revert` the promotion commit and redeploy. R10 blobs remain in `PREVIOUS_RELEASE`.
6. **Coordination with the intelligence publication.** The commercial pages are served by a different Worker from the intelligence gateway, and the publication candidate's payload does not carry them (`commercial_baseline.check_tree` treats an absent asset as fine for a candidate), so neither release unit invalidates the other's parity **provided the promotion commit does not touch the seven pinned gateway sources** (`workers/intel-gateway/src/...`). Keep the two commits independent.

### 8.6 Reuse report (this reconciliation)

| Metric | Result |
|---|---|
| Existing engines reused | `commercial_baseline`, the contract verifier, the R11 builder (extended, not duplicated) |
| New engines / duplicate engines / duplicate routes | 0 / 0 / 0 |
| Backward compatibility | PASS — no R10 root asset, route, Worker, auth, payment or storage change |
| Deprecated, not deleted | none |
| Regression suite | 41/41 PASS; P33 WORLDWIDE_RELEASE, 0 blockers |

## 9. Owner decision C (9 Dec 2026): email-first contact, telephone withheld

### 9.1 What changed

| Item | Result |
|---|---|
| Contract | `contact.phone_status` = `unverified_owner_confirmation_required`; new `contact.publish_phone` = `false`; the stored number and the `tel:`/WhatsApp URIs are kept so confirmation is one edit |
| Builder | `PHONE_WITHHOLD` rules run after the page patches **only while `publish_phone` is not `true`**; each rule asserts its match count and the build fails if any `8179881447`, `tel:` or `wa.me` survives; the homepage JSON-LD omits `telephone` |
| Staged assets | 0 telephone, `tel:` or WhatsApp references in all seven pages (was 49). The homepage contact list, "Call support" button, legal line and structured data are email-only; pricing's "Talk to Sales" WhatsApp button became an email CTA; the key manager's WhatsApp button was removed (its Email Support button remains); the checkout-help line in `get-api-key` names the email only |
| Determinism | with `publish_phone` forced to `true` the builder reproduces the previous staged bytes (`a99fd6dfe2b`) exactly — verified |
| Not touched | `upgrade.html` (R10, not in the R11 set): its assisted-payment note still names the number. That is an **existing operational support channel**; it is unchanged and a dependency check (who answers it, which assisted-payment flows rely on it) is required before anyone changes it. Also untouched: `agent/config.py`, `CUSTOMER_SUCCESS_FRAMEWORK.md`, any Worker/checkout code |

### 9.2 If the owner confirms the number

1. In `config/commercial-contract.json` set `contact.publish_phone` to `true` and `contact.phone_status` to `owner_confirmed`.
2. `python3 scripts/build_r11_commercial.py` then `python3 -m pytest tests/test_r11_commercial_staging.py`.
3. Review the diff; the staged set then carries the phone exactly as in the earlier reviewed build.

### 9.3 Consequence at promotion

R10 pages currently show the number and a WhatsApp CTA on pricing, get-api-key, the key manager and the enterprise page. Promoting R11 removes those CTAs from those pages. The owner (or the support owner) must confirm that nothing operational depends on those links before the promotion commit is approved.

### 9.4 Verification

R11 staging tests 83/83 (new: every staged asset free of telephone/WhatsApp while unconfirmed; declared copy, link, script and colour deltas), builder drift gate clean, contract verifier 5,782 checks / 0 failed, `test_checkout_experience` pass.

### 9.5 New staged blobs

| Page | Git blob |
|---|---|
| `public.html` | `92f5551624729f79fa45a2ab6fb85f39958b276a` |
| `pricing.html` | `141bcd7b479b01d7cb89476e571778aa55f3b13d` |
| `get-api-key.html` | `a4283d67778fb4837149082e9bca0f41e322fb17` |
| `contact-enterprise.html` | `b1a7ce6b77fc2a9231aa210a7233afd1c2c74f9e` |
| `login.html` | `08a3758211d245b6ae4b74a91975d97a0ad830a3` |
| `api-key-manager.html` | `9fc78f0ee0d32069b45b714c5e1c8b0c05cf4d12` |
| `api-docs.html` | `be8c8c41cc45d983e9e2acdd2832cc3bdaee675b` |

### 9.6 Reuse Report

0 new engines, 0 duplicate engines, 0 duplicate routes; no R10 asset, Worker, auth, payment or storage change; additive contract key; R10 pins untouched.

## 10. Promotion rehearsal and protected deployment procedure (2026-12-10)

> **Superseded in part by section 11 (2026-12-10).** Where sections 8.5, 10.2, 10.3 and 10.6 item 1 say seven pages and `upgrade.html` unchanged, section 11 governs: the promotion covers **eight** pages, `upgrade.html` included, and the patch described in 10.2 is replaced by the pull request recorded in section 11.

**Status: PREPARED, NOT APPLIED, NOT DEPLOYED.** Section 8.5 listed the steps. This section records the rehearsal that was run to make them exact, and the verification the protected deployment authority performs.
The reviewed promotion commit exists as a patch (below) and is **not** on any pushed branch: it needs the owner's approval. Decision C is already on `main` (PR 1168, squash commit `7e84853c40b`), and `git apply --check` of the patch passes on `main` at `081064f4319` (checked 2026-12-10).

### 10.1 Rehearsal (throwaway worktree on the decision-C tip `49fcfa06fe8`; nothing pushed)

| Step | Result |
|---|---|
| Copy the 7 staged pages over the root; re-point 7 `APPROVED` blobs to the staged blobs | `commercial_baseline.check_tree(root, require_all=True)` = ok, 8 checked, 0 regressed, 0 absent |
| `scripts/verify_commercial_contract.py` on the promoted tree | 5,782 checks, 0 failed |
| Commercial suites **without** adapting any test (the raw mechanical promotion) | 19 failures in 3 files: 15 in `test_r11_commercial_staging` (they derive R10 -> R11 from the root bytes, which are no longer R10), 2 pin tests that encode "the table is the R10 table", and the 2 known Worker-parity pins |
| Same suites after the reviewed re-points listed in 10.2 | **146 passed, 2 failed** (only the Worker-parity pins `test_this_branch_touches_no_worker_commercial_asset_or_route_configuration` and `test_the_gateway_worker_source_used_by_the_gate_is_the_unmodified_r10_source`) |
| Builder drift gate `build_r11_commercial.py --check` on the promoted tree | `{"drift": []}` |

The two remaining failures are not caused by promotion: `workers/intel-gateway/src/index.js` and the restricted-surface files already differ from the R10 pin on `main` because the Watchdog Worker change is committed and not deployed.
They are resolved only when the protected operator advances the Worker reference after a **verified** deployment (identity, source provenance, artifact parity) - not by editing the pin to go green.

### 10.2 The exact promotion commit (11 files, +526/-182)

Patch: `git format-patch` of local commit `f1962fd34640be64d7ef805ea7246b41d56690d9`; patch SHA-256 `5b5ae477db4dfb5f721c03ba174dbda80a7db1972b3d1a469577bf82c2c2bb0e`; `git apply --check` passes on the decision-C tip.
Decision C is on `main`, so after the owner's approval: `git switch -c cdb-r11-promotion origin/main && git am r11-promotion-prepared.patch` (authored against `49fcfa06fe8`, whose content equals the squashed `7e84853c40b`; use `git am --3way` if `main` has moved).

| File | Change |
|---|---|
| `public.html`, `pricing.html`, `get-api-key.html`, `contact-enterprise.html`, `login.html`, `api-key-manager.html`, `api-docs.html` | replaced byte for byte by the staged copy (blobs in 10.3). `upgrade.html` is **not** changed |
| `ops/portable_pipeline/commercial_baseline.py` | `RELEASE = "R11"`; `APPROVED` = the seven staged blobs + unchanged `upgrade.html`; new `PREVIOUS_RELEASE` holds the superseded R10 table verbatim (rollback is a data edit); new `IDENTITY_RELEASE = "R10"` and an additive `identity_release` key in every report. `MERGED_COMMIT`, `GIT_TREE`, `WORKER_VERSION` stay the **R10** deployment identity because the Worker-parity guards reference them; the R11 identity is recorded by a follow-up reviewed edit once the authority has merged and deployed - never guessed |
| `scripts/build_r11_commercial.py` | derives the R10 source from the pinned R10 blob in git when the root has been promoted (fails closed if the blob is unreadable); manifest `r10_blob_sha1` comes from `PREVIOUS_RELEASE`; staged bytes are unchanged (drift gate clean) |
| `tests/test_r11_commercial_staging.py` | the old "root == R10" assertion became "root == promoted R11 blobs == staged blobs, and every R10 blob is still readable from git"; the manifest and "not byte-identical to R10" assertions read `PREVIOUS_RELEASE` |
| `tests/test_portable_commercial_baseline.py` | inventory test pins the R11 table, the R10 table (verbatim handover), that `upgrade.html` is the only unchanged page, and that the identity is labelled R10; the candidate-manifest assertion expects release `R11` |

Not relaxed: no digest, guard or allow-list was edited to pass; no workflow was renamed.

### 10.3 Pages the authority deploys (git blob ids; the rollback column is the R10 blob in `PREVIOUS_RELEASE`)

| Page | R11 blob (deploy) | R10 blob (rollback) |
|---|---|---|
| `public.html` | `92f5551624729f79fa45a2ab6fb85f39958b276a` | `40ab253e8d637201d639665bddfd0dd9272363b9` |
| `pricing.html` | `141bcd7b479b01d7cb89476e571778aa55f3b13d` | `94a81add407b2bcd9cd214fdf179661395ef6c53` |
| `get-api-key.html` | `a4283d67778fb4837149082e9bca0f41e322fb17` | `a81a993498bba656766187f5ab004da48b1049bc` |
| `contact-enterprise.html` | `b1a7ce6b77fc2a9231aa210a7233afd1c2c74f9e` | `1f438bf1693ea065482482f1ff5f6ae78f917e38` |
| `login.html` | `08a3758211d245b6ae4b74a91975d97a0ad830a3` | `5cae8d2e7e94e83ec537a94db8aeb27ef5c2f3c8` |
| `api-key-manager.html` | `9fc78f0ee0d32069b45b714c5e1c8b0c05cf4d12` | `883395e01b3612cd85e09b6f29b68f7ac10bb6c9` |
| `api-docs.html` | `be8c8c41cc45d983e9e2acdd2832cc3bdaee675b` | `6d2e76f2ea9ef2b30908999b04643b14ee937857` |
| `upgrade.html` (unchanged) | `cacaf6ec5e6d86ac2fd6c3175a4e7990db5007c3` | same |

### 10.4 Protected deployment procedure (executed by the protected authority; the commercial site must stay available throughout)

1. **Preconditions (all must be true):** decision C merged; owner approval recorded for the promotion commit; the owner has answered the two decisions in 10.6; the containment Worker for the *intelligence* gateway is a separate release unit and is **not** bundled here - the promotion commit touches none of the seven pinned gateway sources.
2. **Identify the target, do not assume it.** The baseline module records `cdb-apex-public-showcase` as the R10-approved Worker name; the authority confirms the Worker name, static-asset binding and route bindings from the Cloudflare account and records the **current** version id as the rollback target before changing anything. No guessed target, no unrestricted wrangler.
3. **Build from the merge commit, not from a working copy:** `git rev-parse HEAD:<page>` for the eight pages must equal the 10.3 deploy column (`commercial_baseline.check_commit(repo, "HEAD", require_all=True)` reports ok).
4. **Deploy** from that commit (single versioned deployment; no other asset changes) and record the new Worker version id and the commit.
5. **Verification gate on the live origin** - anonymous `GET` only, bounded, run by the authority:

| # | Check | Expected |
|---|---|---|
| 1 | each of the eight pages returns 200; served bytes -> `git hash-object --stdin` | equals the 10.3 deploy blob. If a page differs, diff it: an edge-injected snippet (e.g. a Cloudflare beacon, `data-sentinel-attribution`) must be identified and recorded as an exception **before** parity is claimed; never claim parity on a normalised copy |
| 2 | `GET /` and `GET /public.html` | `/` still routes to the homepage (same title and single `<h1>` as `public.html`); no redirect loop; status 200 |
| 3 | `node commercial/r11/tools/audit/audit.js https://intel.cyberdudebivash.com <outdir> live-r11` (installs from `commercial/r11/tools/audit/package.json`) | no horizontal scroll at 320/360/375/390/412/430 (phones), 768/820/1024 (tablets), 1280/1440/1920 (desktop); axe-core 0 violations per page; no console error other than the documented third-party hosts |
| 4 | keyboard: Tab order reaches skip link, navigation, primary CTA on `public.html`; `api-key-manager.html` sidebar entries are `BUTTON` and operable with Enter/Space; `api-docs.html` shows the "On this page" disclosure at <= 768 px | as in 8.2 (F1, F2), now on the live bytes |
| 5 | CTAs: `public.html` -> `/get-api-key.html?plan=community`, `/pricing.html`, `/contact-enterprise.html`, `/login.html`; plan buttons -> `/upgrade.html?plan=pro`, `/contact-enterprise.html`, `/mssp.html` | each returns 200 (or the page's existing documented behaviour) |
| 6 | login / pricing / API / enterprise enquiries | `login.html` form posts only to its existing endpoint; `contact-enterprise.html` shows the enquiry channel `contact@cyberdudebivash.in` and its existing form target is unchanged; **no submission of real customer data and no payment is made by the verifier** - a human checks the forms render and the targets are as before |
| 7 | contact honesty: none of the seven R11 pages contains `8179881447`, `tel:` or `wa.me`; `contact@cyberdudebivash.in` is present on public, pricing, get-api-key, contact-enterprise, api-key-manager, api-docs | matches the offline scan run on the staged bytes on 2026-12-10 (0 phone/WhatsApp references, 1-6 email references per page) |
| 8 | no internal disclosure: no `localhost`, `127.0.0.1`, `workers.dev`, "GOD-MODE", placeholder or revision labels in the served pages | offline scan of the staged bytes found none |
| 9 | claims: pages state only contract prices/limits; no customer counts, logos, awards, certifications, uptime promises | asserted at build by `test_r11_commercial_staging.py`; spot-check live |
| 10 | headers: `Content-Security-Policy` on `public.html` unchanged (no-script CSP) | identical to the R10 header recorded before the deploy |

6. **Record** the version id, commit, the table above with timestamps and the audit JSON. Only with this evidence may the pages be called LIVE VERIFIED; "customer accepted" additionally needs real enquiries and checkouts working end to end, which this verifier does not exercise.
7. **Rollback** (any failed row, or owner request): redeploy the recorded previous Worker version (fastest, no repository change); then, if the repository must follow, `git revert` the promotion commit. `PREVIOUS_RELEASE` keeps the R10 table and `check_commit` against it confirms the restored blobs. Cache purge of the eight page URLs is the authority's step; the pages are public, so a targeted purge of exactly those URLs is sufficient.

### 10.5 Failure modes considered

| Risk | Mitigation |
|---|---|
| Promotion commit also changes a pinned gateway source | the patch touches none (11 files listed in 10.2); `test_portable_commercial_security` would flag it |
| R10 blob unreadable later (shallow clone, pruned history) | `load_r10` fails closed; the promotion test asserts the blobs are readable now; the authority keeps the previous Worker version id as the primary rollback |
| Edge layer modifies served HTML so blob parity cannot hold | row 1 requires the diff to be identified and recorded, not hidden |
| Customer contact path lost | email is the single published channel by owner decision C; 10.6 item 1 covers the one remaining telephone/WhatsApp surface |
| Operators confuse `identity_release` | every report states it; the R11 identity is added only after the real deploy |

### 10.6 Owner decisions that gate the promotion

1. **`upgrade.html` still publishes `+91 8179881447` and a WhatsApp link** (three places: the assisted-payment note, the support line, the floating button). It is the R10 checkout page, outside the R11 set, and is an existing operational support channel for assisted payments. The telephone is unverified under the current directive, so after promotion the site would withhold the number everywhere **except** the checkout page. Options: (a) owner confirms the number (one-switch procedure in 9.2, then the R11 set may keep it); (b) the owner approves adding `upgrade.html` to the R11 set with a text-only withholding patch, after confirming who answers assisted payments; (c) accept the checkout-only exception in writing. Not changed here because it is the paid-checkout page.
2. The promotion removes the WhatsApp CTAs from pricing, get-api-key, the key manager and the enterprise page (9.3): confirm that no sales or support process depends on them.

### 10.7 Reuse Report (this section)

| Metric | Result |
|---|---|
| Existing engines reused | `commercial_baseline` (extended additively), the R11 builder (extended), `verify_commercial_contract.py`, the audit harness |
| New engines / duplicate engines / duplicate routes | 0 / 0 / 0 |
| Backward compatibility | PASS - no route, Worker, auth, payment or storage change; report shape gained one additive key in the prepared commit only |
| Certification chain | untouched (no P-layer file changed) |

## 11. Promotion record (2026-12-10, owner decisions C and B)

**Status: PROMOTED IN THE REPOSITORY BY THIS CHANGE, NOT DEPLOYED.** Production deployment is a separately authorized protected transaction. Base: `main` at `d19b16f2c76fff2b55cc1560da73273ceb76c5a2`.

### 11.1 What the change is (two commits, so each can be reviewed and reverted alone)

1. **Stage `upgrade.html`** (owner decision B): the checkout page joins the R11 set for one purpose, withholding the unverified telephone and WhatsApp links. `config/commercial-contract.json` has its `phone_attestation` text updated; the builder, tests and `commercial/r11/staged/*` follow.
2. **Promote the eight pages**: root pages = staged pages; `commercial_baseline.RELEASE = "R11"` and `APPROVED` = the eight blobs below; the complete R10 table is preserved verbatim in `PREVIOUS_RELEASE`; the builder reads the R10 source from the pinned blob in git once the root is promoted; the pin tests are re-pointed, none relaxed. Reverting commit 2 alone returns to "staged, R10 served".

Commit 2 also carries one **dependent pipeline-gate change**, found by the full regression rather than by the page checks: `scripts/validate_monetization.py` is STAGE 5.7 of the publication pipeline (a non-zero exit blocks every downstream publication) and it demanded the withheld WhatsApp number on `upgrade.html`. Promoting the page without changing the gate would have frozen publication. The gate now reads `config/commercial-contract.json` `contact.publish_phone` (the same single source of truth the other tests use): while the telephone is unpublished it requires the canonical mailbox on the checkout page **and** requires the number to be absent; once the owner publishes the number the historical requirement applies again; a missing, unreadable or malformed contract fails closed to the historical requirement. Every other check in the gate (GSTIN, the manual-payment absence checks, Razorpay/Gumroad markers, BOM, mojibake, JS syntax, Worker auth enforcement) is unchanged. `tests/test_monetization_support_channel_contract.py` pins all three branches.

The deployed Worker identity pins (`MERGED_COMMIT`, `GIT_TREE`, `WORKER_VERSION`, all R10) are **not** advanced; every baseline report now carries `identity_release: "R10"` so nobody reads them as R11. They are recorded by a follow-up reviewed edit after the protected authority has merged and deployed. The two Worker-parity pins and the 3 other known pins are untouched.

### 11.2 Assisted-payment journey: inspected and preserved

| Surface on `upgrade.html` | R10 | R11 |
|---|---|---|
| Assisted-payment note (`#assisted-payments`, below both automated checkouts) | "...may be arranged by contacting contact@cyberdudebivash.in **or +91 8179881447**. Access is provisioned only after payment verification." | same sentence with the email only; second paragraph ("not part of the automated checkout") unchanged |
| Support line under the API quick-start | WhatsApp link **and** email | email |
| Side-column support card (`.wa-cta`) | WhatsApp deep link "Sales & checkout support: +91 8179881447" | `mailto:contact@cyberdudebivash.in?subject=SENTINEL APEX checkout support`, same sub-text |

What the journey is, from the page and the repository: a customer who cannot use Razorpay (or Gumroad) reads the note, contacts the business, a person arranges the payment outside the page (crypto, Paytm, PayPal, UPI, Amazon Pay, bank NEFT) and access is provisioned **only after payment verification**, by the business. The page's own controller comment states assisted payments are "a contact note, never a checkout path, and never provision access from this page"; no repository code, Worker route or form carries an assisted-payment flow (searched: `workers/`, `agent/`, `scripts/`, tests). The email address was already present in all three places. The change therefore removes a contact *variant*, not a mechanism; Razorpay subscription creation, signed-notification activation, the Gumroad gate, the key reveal, the redirect and confirmation states, the refund and tax copy and every price are byte-identical (scripts identical, no `<form>`, identical ids).

**Not verifiable from the repository, so it is an owner action before deployment (gate G1):** that `contact@cyberdudebivash.in` is monitored by whoever arranges assisted payments, with a reply path for each method named in the note. Suggested check: send a test message from an external mailbox with the subject "assisted payment test" and confirm a human reply; confirm nobody relies on WhatsApp for in-flight assisted payments (existing conversations are not affected by a page change, but customers will no longer be offered that channel).

### 11.3 Artifact hashes (root pages after this change = `commercial/r11/staged/*`; verified against `MANIFEST.json`, `git hash-object` and SHA-256)

| Page | R11 git blob | R11 SHA-256 | bytes | R10 blob (rollback) |
|---|---|---|---|---|
| `public.html` | `92f5551624729f79fa45a2ab6fb85f39958b276a` | `e2073bf3413945e4af760dae4bb4bc3143e7ab17ccf166c65ede1fd1217060cb` | 31403 | `40ab253e8d637201d639665bddfd0dd9272363b9` |
| `upgrade.html` | `5c99aaf3f84251a48e83bb0f86fc285f57b923ac` | `b9a35a2ee2cf75e7e2e5f61fe013432818704bb266ffb45d09dcf033a55c30e9` | 77483 | `cacaf6ec5e6d86ac2fd6c3175a4e7990db5007c3` |
| `pricing.html` | `141bcd7b479b01d7cb89476e571778aa55f3b13d` | `72585a91a6fb4d1e3f15a734ca6a23bb27d7e20b12d05122f624f0f61a1ed02a` | 43465 | `94a81add407b2bcd9cd214fdf179661395ef6c53` |
| `get-api-key.html` | `a4283d67778fb4837149082e9bca0f41e322fb17` | `47b522a56400ce7c4eef96aa790dd97d2c3a8ac0a0df39f8ed8dd3c15cc9df2e` | 38856 | `a81a993498bba656766187f5ab004da48b1049bc` |
| `contact-enterprise.html` | `b1a7ce6b77fc2a9231aa210a7233afd1c2c74f9e` | `10e37494b860275a7fb05f91771c118fd5b45980c5bd74b13ecdc834f2284044` | 35551 | `1f438bf1693ea065482482f1ff5f6ae78f917e38` |
| `login.html` | `08a3758211d245b6ae4b74a91975d97a0ad830a3` | `ded3f31aa8f76d031996ec9133a9f3db7589e79ef1c9d0594e2ce0ce41310b30` | 29933 | `5cae8d2e7e94e83ec537a94db8aeb27ef5c2f3c8` |
| `api-key-manager.html` | `9fc78f0ee0d32069b45b714c5e1c8b0c05cf4d12` | `97c48645a162a3705b6a5b1deb426c0641f9f8674306e47a92a04eef2e13313c` | 82985 | `883395e01b3612cd85e09b6f29b68f7ac10bb6c9` |
| `api-docs.html` | `be8c8c41cc45d983e9e2acdd2832cc3bdaee675b` | `099c960d27d2f0c3db8cd02cb0192e8fd33bea7f7cda3aa83c0a00110271e375` | 46264 | `6d2e76f2ea9ef2b30908999b04643b14ee937857` |

Seven of the eight blobs are unchanged from section 10.3; only `upgrade.html` is new.

### 11.4 Verification obtained on this tree (offline / local browser; nothing deployed)

| Check | Result |
|---|---|
| `build_r11_commercial.py --check` | `{"drift": []}` |
| `commercial_baseline.check_tree(root, require_all=True)` | ok, 8 checked, 0 regressed |
| R11 staging tests (now incl. `upgrade.html`) | 92 passed before promotion; re-pointed set passes after |
| `verify_commercial_contract.py` | 5,811 checks, 0 failed |
| `validate_monetization.py` (pipeline STAGE 5.7) | before the gate change: 1 critical error (WhatsApp number required on `upgrade.html`); after: 59 passed, 1 warning (pre-existing: `data/stix/feed_manifest.json` not found), 0 errors, `GATE: PASS` |
| Real-browser checkout verifier `render-test/verify_upgrade_checkout.js` (Chromium, every network edge stubbed, no real payment) | **104 PASS, 0 FAIL**: Razorpay subscription path, every pre-payment failure and retry, activation state machine, Gumroad gating, deep links, no manual-payment UI, assisted note (email only), layouts 320-1280, keyboard, no `alert()`, no page error |
| Browser audit of `upgrade.html` (12 widths 320-1920, axe-core WCAG 2.0/2.1/2.2 A+AA + best-practice) | no horizontal scroll at any width, 0 axe violations, one `<h1>`, 4 landmarks, title `Checkout - CYBERDUDEBIVASH(R) SENTINEL APEX(TM)`; console errors are only third-party hosts the sandbox blocks and one local 404 |
| Offline scan of the eight pages | 0 occurrences of `8179881447`, `tel:`, `wa.me`, `GOD-MODE`, `localhost`, `workers.dev` |

Limits: Chromium only (no Firefox, WebKit, Safari, iOS); automated rules do not establish WCAG conformance; no field Core Web Vitals; the stubbed checkout proves the page logic, **not** that the live Razorpay account, plan ids, webhooks or Gumroad products work (that needs the live acceptance below).

### 11.5 Protected deployment: changes to the section 10.4 procedure

* **Pages:** eight, the table in 11.3. `check_commit(repo, "HEAD", require_all=True)` on the merge commit must report ok before building.
* **Additional gate G1 (owner, before deploy):** the assisted-payment mailbox check in 11.2.
* **Additional live checks for `upgrade.html`** (anonymous, no payment made):
  1. served bytes -> `git hash-object --stdin` equals `5c99aaf3...b923ac`; any difference is diffed and recorded (edge injection) before parity is claimed;
  2. save the served bytes and run the checkout verifier on exactly those bytes: `UPGRADE_HTML=<saved file> node render-test/verify_upgrade_checkout.js` (needs `PLAYWRIGHT_BROWSERS_PATH`, `NODE_PATH`; expect 104 PASS, 0 FAIL);
  3. the three contact surfaces show the email only, no `tel:`/`wa.me`;
  4. `GET /api/pricing` still reports the Razorpay plans and the Gumroad availability flag the page reads (unchanged Worker; read-only);
  5. **human acceptance, not automatable here:** one Razorpay test-mode or small live subscription end to end by the owner (checkout opens, payment authorised, signed notification received, API key activated), and one assisted-payment enquiry email answered.
* Everything else (blob parity of the other seven pages, widths, keyboard, CTAs, enquiries, contact honesty, claims, CSP, cache purge of exactly the eight page URLs) is section 10.4.

### 11.6 Rollback

1. Fastest: redeploy the recorded previous Worker version (the page set is part of the Worker's static bundle).
2. Repository: `git revert` the squash commit of this change (restores the eight R10 pages, the R10 baseline table and the builder's root-based derivation). Reverting only commit 2 keeps the staged set and returns to "R10 served".
3. After either, `commercial_baseline.check_commit(repo, "HEAD", require_all=True)` must be ok against the restored table, and the eight page URLs are purged by the authority.
4. Rollback never touches the intelligence gateway or its access policy; the two release units stay independent.

### 11.7 Reuse Report (section 11)

| Metric | Result |
|---|---|
| Existing engines reused | `commercial_baseline` (extended additively: `PREVIOUS_RELEASE`, `IDENTITY_RELEASE`, one report key), the R11 builder (extended), `verify_commercial_contract.py`, the checkout verifier and audit harness |
| New engines / duplicate engines / duplicate routes | 0 / 0 / 0 |
| Worker, auth, payment, Razorpay, subscription, D1/KV/R2, workflow changes | none |
| Backward compatibility | PASS; the only interface change is one additive key in baseline reports |
