# CYBERDUDEBIVASH SENTINEL APEX presentation branding — proof before change

## Policy update 2026-12-20 — CYBERDUDEBIVASH prefix (supersedes the 2026-10-05 display rule)

Owner instruction (2026-12-20): prefix **CYBERDUDEBIVASH** before every SENTINEL APEX reference across UIs, docs, APIs and commercial
listings. The 2026-10-05 instruction below ("SENTINEL APEX product names" with the parent brand only in the footer) is superseded; it is kept
as history. The footer attribution `Powered By CYBERDUDEBIVASH ECOSYSTEM®` is unchanged.

### Proof before change (this update)

| Field | Evidence |
| --- | --- |
| Objective | The one build-time presentation boundary (`scripts/sentinel-branding.cjs`, run by `scripts/build_dist_artifact.py` before checksums) renders the product as `CYBERDUDEBIVASH SENTINEL APEX`; public AI-search metadata and the PWA `name` agree. |
| Affected files | `scripts/sentinel-branding.cjs`, `scripts/sentinel-branding.test.cjs`, `scripts/build_dist_artifact.py` (one argument), `llms.txt`, `llms-full.txt`, `manifest.json` (`name` only), `tests/test_public_brand_identity.py`, this document. |
| Why not a repository-wide replace | 52,694 tracked files mention the name; 50,827 already contain the prefixed form (mostly the generated `reports/`, `data/`, `threat/` corpora). Those archives are hashed and signed, and identifiers (`sentinel-apex-gateway`, `SENTINEL_APEX_KV`, `@cyberdudebivash/sentinel-apex`) are not brands. The transformer is the single choke point for the 166 tracked source pages that mention the name (801 un-prefixed occurrences), so 242 built pages are covered without editing page sources. |
| Reuse | Existing transformer, existing seller/legal/URL/script protections, existing idempotence contract. No new engine, route, workflow or API. |
| Risk | MEDIUM-LOW: presentation only, one build step, byte-preserved identifiers. |
| Backward compatibility | `canonicalPlatformName` still accepts the old un-prefixed input (deprecated) and normalises it; the exported function names are unchanged (one additive export, `CANONICAL_PRODUCT`). A doubled prefix is rejected. |
| Rollback | Revert this change and rebuild: the change is build-time only, so no data, schema, KV, D1, R2 or Worker rollback exists. |

### Behaviour (all pinned by `scripts/sentinel-branding.test.cjs`, 19 tests)

* `SENTINEL APEX`, `Sentinel Apex`, `SENTINEL APEX™`, `CyberDudeBivash® SENTINEL APEX™` and a bare legacy `CYBERDUDEBIVASH <product>` all render as `CYBERDUDEBIVASH SENTINEL APEX …`. The product mark is dropped (the parent mark lives in the attribution), which also makes the transformation idempotent.
* A re-run changes nothing (checked over every tracked page and in the unit tests); the prefix is never doubled.
* Technical identifiers are not rewritten: hyphenated/underscored names, URLs, ids, `href`/`src`/`data-*`, scripts, `<code>`/`<pre>`, `<svg>`.
* Seller and legal text (GSTIN lines, trademark disclaimers, beneficiary/UPI/payee blocks) stays byte-preserved; the only edit allowed there is adding the prefix in front of a product name that lacks it.
* Styled wordmarks split by markup (`SENTINEL <span>APEX</span>`, 4 tracked pages) are recognised and prefixed once.

### Exceptions (explicit, owner decisions)

| Surface | Why it is left | Pinned by |
| --- | --- | --- |
| `manifest.json` `short_name` (`SENTINEL APEX`) | Home-screen label, truncated by browsers at about 12 characters; the prefixed form would be cut mid-word. | `sentinel-branding.test.cjs` metadata test |
| JavaScript string literals inside `<script>` (for example the log lines of `dashboard/agents_control_panel.html`) | Scripts are never rewritten except literal display tags; changing code strings is a code change. | `documentedScriptResidue` in the coverage test |
| Generated corpora (`reports/`, `data/`, `threat/`, STIX, signed artifacts) | Content hashes and signatures; regenerate through the generators, never rewrite. | not touched |
| Identifiers, hostnames, Worker/KV/secret names | Not brands. | identifier test |

### Staged rollout (what is NOT in this change)

| Stage | Surface | Status |
| --- | --- | --- |
| 1 (this change) | Built public HTML (242 pages in the verified build), AI-search profiles, PWA `name` | done, tested |
| 2 | HTML rendered at runtime by Workers (`workers/swarm-live`, the report labels in `workers/intel-gateway/src/index.js`), Telegram/email templates | not started: production Worker code with pinned test strings; one PR per Worker, deployed through the protected release path |
| 3 | Display strings inside API payloads (for example `platform` fields) | not started: in-place changes break consumers; add a new `platform_display_name` field and deprecate the old one |
| 4 | Commercial listings (Gumroad and similar) | outside this repository: edit in the vendor dashboards |

Un-prefixed references outside the built pages, from `git grep -lP '(?<!CYBERDUDEBIVASH )(?<![\w-])SENTINEL APEX(?![\w-])'` excluding the generated corpora: `scripts` 311 files, `api` 184, `agent` 138, `platform` 63, `workers` 50, `tests` 49, `docs` 45, `.github` 41, `core` 24 and a long tail (templates, js, components, blog, ops, config, commercial, dashboard, integrations, css, patches). Many are code, identifiers or fixtures; Stage 2 and 3 start from this list.

### Local verification and manual deployment (GitHub Actions is disabled)

No check in `.github/workflows` runs for this change. Verify on the host in PowerShell, in a **disposable worktree**: a measured local run of `scripts/build_dist_artifact.py` rewrote 213 tracked files in place (`api/**/*.json`, `feed.json`, `latest.json`, `feed_manifest.json`, `data/telemetry/dist_build_summary.json`) and created `data/quality/pages_tlp_boundary_report.json`; those are build side effects, never to be committed, and they would add to the dirty paths of `C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM`.

```powershell
git -C C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM fetch origin
git -C C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM worktree add --detach C:\CDB\work\branding-verify origin/cyberdudebivash/branding-prefix-policy
Set-Location C:\CDB\work\branding-verify
node --test scripts/sentinel-branding.test.cjs                 # expect: 19 tests, 19 pass
python -m pytest tests/test_public_brand_identity.py tests/test_p0_721_public_boundary.py -q -p no:cacheprovider
python scripts\build_dist_artifact.py                          # expect DIST BUILD COMPLETE; writes dist\deployment_manifest.json (schema sentinel_apex_deployment_manifest_v1)
python scripts\dist_artifact_verifier.py
python scripts\p0_pages_report_parity_preflight.py
Select-String -Path dist\index.html -Pattern '<title>' | Select-Object -First 1   # expect CYBERDUDEBIVASH SENTINEL APEX in the title
```

Run the Python tests in that worktree as well: the test suite leaves gitignored files behind (for example `data/stix/feed_manifest.json`), and `scripts/validate_repo.py` (regression check T03) then fails its `intel_schema` check on a checkout that was otherwise healthy. Observed here: 41/41 on a fresh checkout, T03 red after the full suite had run, 41/41 again once those ignored files were removed.

Remove the worktree afterwards (`git -C <repo> worktree remove --force C:\CDB\work\branding-verify`); nothing in it is source of truth.

Deploying `dist\` is **not** done by this change. The Worker release route that exists in the repository is `docs/ops/GATEWAY_RELEASE_HANDOFF_20261210.md` (and `docs/ops/FACTORY_PUBLISHER_PARITY.md` for the portable pipeline), and it is default-deny. The command that uploads the static `dist\` is not in this repository, so none is invented here: use the existing manual publish command, only after the active release hold has been resolved through the hold-resolve procedure. This change does not lift, bypass or weaken any hold.

---

## History: owner instruction 2026-10-05 (superseded by the update above)
Owner instruction (2026-10-05, superseded): use SENTINEL APEX product names and a prominent
Powered By CYBERDUDEBIVASH footer. Official Enterprise and Connect Hub excluded.

| Proof field | Decision/evidence |
| --- | --- |
| Objective | Rebrand browser-page presentation; retain parent identity in footer. |
| Affected production files | scripts/build_dist_artifact.py; scripts/sentinel-branding.cjs; index.html; workers/swarm-live/src/index.js; workers/intel-gateway/src/index.js (HTML report labels/footer only); workers/intel-gateway/src/cyber-watchdog.js (seller literal encoding only). |
| Supporting files | scripts/sentinel-branding.test.cjs; workers/swarm-live/src/index.test.mjs (updated accessibility label expectations); this proof; .github/workflows/sentinel-branding-check.yml. |
| Existing engine reused | Existing allowlisted dist builder, Pages publish workflows, deployment manifest and SWARM HTML renderer. |
| Why a presentation helper is needed | components/footer.html is reference-only; it is not included in all served pages. The dist builder packages many independent HTML documents. Shared build-time rendering covers that publication boundary. |
| Risk level | MEDIUM: multiple browser pages, one static publication boundary, one SWARM template; no functional API change. |
| Imports/runtime | Native Node helper at build time only; no new browser dependency or Worker import. |
| Routes/APIs/schema | Hostnames, paths, response contracts, auth, subscriptions, protocols and database schemas unchanged. |
| Reports | Source archive, JSON intelligence, downloadable/signed records and report generator attribution remain unchanged. Published HTML display copy changes; deployment checksums are calculated afterward. |
| Workflows/CI | Existing release gates retained; presentation tests added separately. Node is already used by Pages render checks. |
| Regression risks | HTML tokenization, duplicate footers, legacy inline scripts or images retaining old display names; preserve scripts/URLs/code/seller fields and test idempotence. |
| Required release evidence | Full dist build, existing freshness/render/report/provenance gates, complete SWARM suite and authenticated desktop/mobile QA before merge/deploy. Partial source checkout cannot certify those gates. |
| Rollback | Revert this coherent branding commit and redeploy through existing verified publication workflows. No migration or resource rollback needed. |

Reuse conclusion: extend the existing publication engine and presentation template;
do not add a competing platform, polling loop, API, billing path or intelligence engine.

Deploy-parity identity preservation: cyber-watchdog.js encodes the existing seller
registered-mark character as a JavaScript Unicode escape. Its runtime seller value
is unchanged. The existing ASCII deploy sanitizer previously transliterated the raw
mark into `(R)`, causing the commercial identity assertion to fail after sanitization.
This source-encoding correction preserves the authoritative seller string in both
source and deployment; no prices, seller records or API fields are renamed.
