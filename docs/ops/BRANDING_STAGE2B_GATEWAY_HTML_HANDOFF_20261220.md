# CYBERDUDEBIVASH® SENTINEL APEX: Branding Stage 2b, gateway-rendered HTML (2026-12-20)

Owner policy (2026-12-20): "Prefix CYBERDUDEBIVASH before every SENTINEL APEX reference across UIs, docs, APIs, and commercial listings".
Stage 1 (static pages, build-time brander) and Stage 2 for `swarm-live` are merged. This stage covers HTML that
`workers/intel-gateway` renders at request time, which the build-time brander cannot reach.

Evidence tags: **[VERIFIED IN REPO]**, **[PATCHED IN PR]**, **[REQUIRES LOCAL/CLOUDFLARE RUNTIME]**.
Not deployed. GitHub Actions is disabled; the hold `hold-20261219T165613Z-3f6f547e` is untouched.

## 1. Proof Before Change

| Field | Entry |
|---|---|
| Objective | Every product-name reference in gateway-rendered HTML reads `CYBERDUDEBIVASH SENTINEL APEX` |
| Affected files | `src/index.js` (report-page renderers), `src/premium-reports.js` (one footer sentence), the HTML block builders in `src/p19` to `src/p32` `-handlers.js` (13 files), new `src/__tests__/brand-prefix-html.test.js`, this document |
| Existing engine reused | The existing builders are edited in place. No engine logic, score, route, auth, KV, D1 or R2 behaviour changes. |
| Evidence modification is required | Owner policy above; **[VERIFIED IN REPO]** 33 un-prefixed references in rendered HTML before this change (126 -> 93 un-prefixed non-comment lines in `src/` after it). |
| Risk | MEDIUM, because the files are production Worker code (`index.js` is the production router and the P-layer files are certified engines). The edits are 33 string literals inside HTML templates; the diff is 33 lines, +33/-33, in the 15 existing files. |
| Regression risk | Tests that pin the strings (none found: 2114/2114 gateway tests pass); the gateway release pins (section 5). |
| Rollback | Revert the commit and redeploy through `MANUAL_PRODUCTION_DEPLOY_RUNBOOK_20261220.md`. |

## 2. What changed [PATCHED IN PR]

* `index.js` `generateIntelReport` and the renderer after it: default title, narrative fallback, "RECOMMENDED ACTION" label, `<title>`,
  the STIX/TAXII sentence, the "Intelligence Generator" row, the footer span and paragraph, and the footer brand line
  (`CYBERDUDEBIVASH &middot; Sentinel APEX` became `CYBERDUDEBIVASH SENTINEL APEX`, so the prefix is directly attached like everywhere else).
* The footer badge of every P-layer block (`P23.0` to `P32.0`), the engine badge in P19, and the HTML prose in P19, P20, P21, P22, P25, P26, P27, P30.
* `premium-reports.js`: the sentence "Prepared from the Sentinel APEX feed" in the premium report HTML.
* New guard test: every exported P19 to P32 `build*Block` builder is rendered with a rich advisory (at least 40 blocks) and must contain no
  bare name; the footer badges are pinned; the two renderers in `index.js` are scanned statically.

## 3. Deliberately not changed, and why

| Item | Class | Where it goes |
|---|---|---|
| Strings the engines compute and that both the JSON endpoints and the HTML blocks use: P25 trust rationale (`computeEnterpriseTrustScore`), P27 audience summaries, P32 evidence claim/source. Some are pinned by tests (`investigation-workbench`: "SENTINEL APEX composite risk score 9.4/10"). | API payload shared with HTML | Stage 3: add a display field, deprecate the old one. The new test carries these three builders as a documented residue that may only shrink. |
| TAXII discovery and collection titles, STIX/MISP exports, P18 `report_version` and methodology, P33 to P37 `platform`, SLA certificate title, dark-web message, premium report default title and `basis` | API payload | Stage 3 |
| Suricata/Snort `msg:` and YARA header lines in `routes/exports.js` | Detection content consumed by SOC tooling | Owner decision: changing a rule message changes what downstream SIEMs match on |
| Telegram and alert templates (`alert-engine.js`), `dark-web-monitor.js` source names | Messages | Stage 2c |
| `COPILOT_SYSTEM_PROMPT`, `swarm-synthesis.js` prompt, RAG context | LLM prompts (change model behaviour) | Owner decision |
| `pricing-data.js` / `pricing-data.json` plan labels (`Sentinel APEX PRO`, `ENTERPRISE`, `MSSP`), `revenue-enforcement.js` message | Commercial catalog and billing (frozen by CLAUDE.md) | Owner decision, with Gumroad listings (Stage 4) |
| `cyber-watchdog.js`, `ai-threat-feed.js` prose | API payload and downloadable script text | Stage 3 |
| Identifiers: `sentinel-apex-gateway`, `realm="sentinel-apex"`, `SENTINEL_APEX_KV`, packages, URLs | Identifiers | Never |
| Code comments and file headers | Not rendered | Never |

## 4. Verification [VERIFIED IN REPO] (cloud lane)

| Check | Result |
|---|---|
| `node --test` in `workers/intel-gateway` | 2114 / 2114 pass (2111 on `main` plus the 3 new tests) |
| Python tests that reference the gateway sources | 956 pass; 17 fail with the change **uncommitted**. The portable tests compare the working tree with `HEAD`; with the change committed the failure set equals pristine `main`: the same 4 tests are red there. Three are the Worker-parity pins that fail by design until the protected operator advances them (`test_this_branchs_worker_sources_equal_the_r10_main_commit...`, `test_this_branch_touches_no_worker_commercial_asset...`, `test_the_gateway_worker_source_used_by_the_gate_is_the_unmodified_r10_source`); the fourth (`test_no_changed_file_defines_or_references_the_showcase_worker_rule...`) is also red on `main` and was not investigated here. Run the portable tests after committing, not before. |
| `scripts/regression_tests.py` | 41 / 41 |
| `scripts/p33_production_certification.py`, `ci_stats_extract.py p33` | `WORLDWIDE_RELEASE 0 5 21 26` |
| `encoding_validator.py`, `version_governance.py --check` | exit 0, exit 0 |
| `wrangler deploy --dry-run --env production` (stamped copy) | 1815.35 KiB / gzip 435.87 KiB (1814.86 / 435.79 on `main`: +0.49 / +0.08 KiB); no binding change |

**[REQUIRES LOCAL/CLOUDFLARE RUNTIME]**: a rendered report page on the live Worker, and the deploy itself.

## 5. Consequence for the protected gateway release

`GATEWAY_RELEASE_HANDOFF_20261210.md` section 1 pins blob ids for `src/index.js` and other gateway files, and
`ops/portable_pipeline/gateway_gate.py` treats `index.js` and the P-layer sources as evidence ("a handler change is a verdict change").
This change moves those blobs. If the gateway release has not been deployed yet, the authorization must name a release SHA that contains this change,
and the receipt records the new blob ids (`git rev-parse <sha>:workers/intel-gateway/src/index.js`). The Worker-parity tests that already
fail on `main` are unaffected by this change.

Deploy with `MANUAL_PRODUCTION_DEPLOY_RUNBOOK_20261220.md`. After the deploy, open any report page
(`https://intel.cyberdudebivash.com/reports/...`) and check that `<title>` ends with `CYBERDUDEBIVASH SENTINEL APEX Intelligence Report`.
Reports already stored in R2 or on the Pages origin come from the Python generator and are signed or hashed corpora: they are not
re-rendered by this change.

## 6. Reuse Report

| Metric | Result |
|---|---|
| Existing engines reused | 13 P-layer block builders, `generateIntelReport`, premium report renderer (edited in place) |
| New engines / duplicate engines / duplicate routes | 0 / 0 / 0 |
| Backward compatibility | PASS: no API payload, route, schema, auth or commercial tier changed |
| Certification chain | intact (P33 `WORLDWIDE_RELEASE`, 0 blockers) |
| Regression suite | 41 / 41 (the 21 in CLAUDE.md is stale) |
