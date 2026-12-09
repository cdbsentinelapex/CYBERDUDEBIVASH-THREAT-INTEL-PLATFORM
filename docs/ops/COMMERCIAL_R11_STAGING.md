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
