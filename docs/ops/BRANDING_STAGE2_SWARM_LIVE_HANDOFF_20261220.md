# CYBERDUDEBIVASH® SENTINEL APEX — Branding Stage 2 (Worker-rendered HTML): `swarm-live`

Date: 2026-12-20 · Scope: `workers/swarm-live` only · Owner policy: "Prefix CYBERDUDEBIVASH before every
SENTINEL APEX reference across UIs, docs, APIs, and commercial listings".

Evidence tags used below: **[VERIFIED IN REPO]**, **[PATCHED IN PR]**, **[REQUIRES LOCAL/CLOUDFLARE RUNTIME]**.

Stage 1 (build-time brander for static HTML, public metadata) is a separate change
(`scripts/sentinel-branding.cjs`). This stage covers HTML that a Worker renders at request time, which the
build-time brander can never reach. `swarm-live` is the smallest and most isolated Worker, so it goes first and
proves the pattern before the gateway Worker (HIGH blast radius, production router) is touched.

## 1. Proof Before Change

| Field | Entry |
|---|---|
| Objective | The customer-facing Swarm console shows `CYBERDUDEBIVASH SENTINEL APEX` on every product-name reference. |
| Affected files | `workers/swarm-live/src/index.js` (4 display strings + 1 CSS property), `workers/swarm-live/src/index.test.mjs` (2 pinned expectations updated, 1 test added), this document. |
| Existing engine reused | The Worker's own `ui()` renderer is edited in place; no new renderer, helper, or route. |
| Evidence modification is required | Owner brand policy of 2026-12-20; a Worker-rendered page is outside the Stage 1 build-time brander. **[VERIFIED IN REPO]** the 4 strings were un-prefixed before this change. |
| Risk classification | LOW — presentation strings in one Worker; no logic, auth, KV, schema, route, or API-payload change. |
| Expected regression risk | Tests that pin the old `aria-label` (updated here); header layout (measured, see section 4). |
| Rollback plan | Revert the commit and redeploy the previous Worker version (section 6). |

## 2. What changed [PATCHED IN PR]

| Location | Before | After |
|---|---|---|
| `<title>` | `SENTINEL APEX Agent Swarms` | `CYBERDUDEBIVASH SENTINEL APEX Agent Swarms` |
| Header `.brand` | `SENTINEL APEX Agent Swarms` | `CYBERDUDEBIVASH SENTINEL APEX Agent Swarms` |
| Back link `aria-label` | `Back to SENTINEL APEX Threat Intel Platform` | `Back to CYBERDUDEBIVASH SENTINEL APEX Threat Intel Platform` |
| Footer | `SENTINEL APEX Agent Swarms` | `CYBERDUDEBIVASH SENTINEL APEX Agent Swarms` |
| `.brand` CSS | — | `text-wrap:balance` (progressive enhancement; the longer name wraps as "CYBERDUDEBIVASH SENTINEL / APEX Agent Swarms" instead of orphaning "Swarms". Browsers without support simply wrap as before.) |

A new test (`customer console shows the CYBERDUDEBIVASH prefix on every product-name reference`) renders the
console and fails on any un-prefixed `SENTINEL APEX` in the HTML, so a future string cannot regress the policy.

## 3. Deliberately NOT changed

| Item | Reason |
|---|---|
| STIX object `name` (`SENTINEL APEX SUPER AGENT SWARM: <ioc>`) and `abstract` strings | API/STIX payload strings consumed by integrations. Stage 3 adds a new display field and deprecates the old one; payloads are never rewritten in place (CLAUDE.md Principle 5). |
| `const PRODUCT = 'sentinel-apex'`, service name `sentinel-apex-swarm-live`, package names, `wrangler.toml` names, URLs | Identifiers, not display text. Renaming a Worker would orphan the deployed script, bindings, and routes. |
| Brand-mark initials `SA` | Monogram, not a product-name reference. |
| Markdown report lines and header comments | Already prefixed **[VERIFIED IN REPO]**. |
| `.github/workflows/deploy-swarm-live.yml` comments | Not customer-facing; workflow files are outside this change. |

## 4. Verification

Run in the cloud lane (Linux, Node, Chromium) — **[VERIFIED IN REPO]**:

| Check | Result |
|---|---|
| `npm run check` (`node --check` on every Worker source and script) | PASS |
| `npm test` in `workers/swarm-live` | 133 / 133 pass (baseline `index.test.mjs`: 79; now 80 with the new test) |
| `npm run deploy:dry -- --config wrangler.toml` (wrangler 4.132.0, bundle only, no network write) | PASS — Total Upload 183.90 KiB / gzip 44.53 KiB; bindings unchanged (`SWARM_MISSIONS_KV`, `CANONICAL_GATEWAY`, 3 vars) |
| Python tests that reference `swarm-live` or the public brand (`test_actions_lean_profile`, `test_ci_route_gates`, `test_clickjacking_guard`, `test_cloudflare_workload_guard`, `test_telegram_public_ops_isolation`, `test_public_brand_identity`) | 143 passed |
| Header layout, Chromium at 320 / 360 / 390 / 768 / 1024 / 1280 / 1440 px | No horizontal overflow at any width. Brand label is two lines at 320–390 px (was one at 360/390) and at 1280 px; the header height is set by the status column, so it is unchanged at 1280 (150 px before and after) and grows by one text line (322 → 339 px) at 360. |

Not performed: a real deploy, a live-URL check, or any Cloudflare call. **[REQUIRES LOCAL/CLOUDFLARE RUNTIME]**

## 5. Manual production steps (GitHub Actions is disabled — owner host, PowerShell)

These mirror the steps of `.github/workflows/deploy-swarm-live.yml` (the workflow cannot run). Use a disposable
worktree so the working repo is never polluted by test or build side effects. If the owner release hold
(`HOLD.json`) is active, **do not deploy**; this change does not lift, bypass, or edit it.

```powershell
cd C:\CDB\repos\CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM
git fetch origin
git worktree add C:\CDB\tmp\swarm-stage2 origin/main
cd C:\CDB\tmp\swarm-stage2\workers\swarm-live
git log -1 --format=%H      # record the exact commit being released

npm ci --ignore-scripts
npm run check
npm test                    # expect: fail 0
npm run deploy:dry -- --config wrangler.toml   # hard gate, bundle only
```

Only after all four pass, and only with the owner's release authority:

```powershell
# CLOUDFLARE_API_TOKEN / CLOUDFLARE_ACCOUNT_ID must already be set in this session from the
# local secret store. Never echo or log them.
npx wrangler deploy         # no --env flag: swarm-live's wrangler.toml defines no [env.*]
```

Post-deploy verification — **[REQUIRES LOCAL/CLOUDFLARE RUNTIME]**:

```powershell
(Invoke-WebRequest -UseBasicParsing https://intel.cyberdudebivash.com/api/swarm/health).StatusCode   # expect 200
(Invoke-WebRequest -UseBasicParsing https://intel.cyberdudebivash.com/swarm/).Content |
  Select-String -Pattern '<title>CYBERDUDEBIVASH SENTINEL APEX Agent Swarms</title>' -Quiet           # expect True
```

Clean up: `git worktree remove --force C:\CDB\tmp\swarm-stage2`.

Known, documented wrangler behaviour (from the workflow): if the API token lacks Zone → Workers Routes: Edit,
`wrangler deploy` can exit non-zero after the script has uploaded ("Uploaded sentinel-apex-swarm-live", code
10000 on `workers/routes`). The routes already exist; confirm with the health probe above before treating it as a
failure.

## 6. Rollback

1. `git revert <commit>` on `main` (presentation-only; no data migration exists).
2. Redeploy per section 5, or roll back in the Cloudflare dashboard (Workers → `sentinel-apex-swarm-live` →
   Deployments → previous version) if the owner prefers a no-build rollback.
3. Re-run the health probe. No KV, D1, R2, secret, or route state was touched, so nothing else needs restoring.

## 7. Blast radius

| Dimension | Assessment |
|---|---|
| Files | 2 source/test files + this document |
| Imports | None — `index.js` is the Worker entry |
| Routes | None changed; `/swarm/` HTML body text only |
| Dashboards | The Swarm console only |
| CI stages | `swarm-live-regression-gate.yml` runs `npm test` (disabled while Actions is off; run locally) |
| Certification reports | None chain through this Worker |
| APIs | No `/api/**` response shape changed |
| Data schema | None (no KV / D1 / R2 change) |
| Workflows | `deploy-swarm-live.yml` unchanged |
| Expected risk | LOW |

## 8. Reuse Report

| Metric | Result |
|---|---|
| Existing engines reused | Worker `ui()` renderer edited in place |
| Existing routes extended | 0 new; 0 duplicated |
| New engines introduced | 0 |
| Duplicate engines / routes | 0 / 0 |
| Backward compatibility | PASS — API payloads, identifiers, and route paths unchanged |

## 9. Next (not in this change)

* Stage 2b — `workers/intel-gateway` Worker-rendered report/HTML labels (HIGH blast radius: re-scope per route,
  classify each occurrence as display / API payload / identifier before editing).
* Stage 2c — `workers/revenue-engine`, Telegram and email templates.
* Stage 3 — add display-name fields to API payloads and deprecate the old strings (never in-place).
* Stage 4 — commercial listings (Gumroad, marketplace); outside this repository, owner action.
