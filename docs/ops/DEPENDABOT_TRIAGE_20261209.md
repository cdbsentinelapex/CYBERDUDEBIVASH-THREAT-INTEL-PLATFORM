# Dependabot triage — 79 alerts (8 Critical / 26 High / 37 Moderate / 8 Low)

Date: 2026-12-09 · Mandate article: CDB-SAP-P0-R11-EMERGENCY-FINAL-V3 Art. 18
Status of this document: **TRIAGE + MINIMAL CORRECTIONS, TESTED OFFLINE. Not merged, not deployed.**
Base: `origin/main` `390dc5914fa`. No GitHub Actions workflow was touched or re-enabled.

## 1. Proof Before Change

| Field | Entry |
|---|---|
| Objective | Establish, per Critical/High alert, whether the vulnerable code is reachable in anything that ships; apply the smallest reviewed correction for the ones that can be fixed in range; record why the rest are deferred. |
| Affected files | `platform/frontend/package.json`, `platform/frontend/pnpm-lock.yaml`, `web3-api/package-lock.json`, this document. |
| Existing engine reused | None involved. No P-layer, Worker, gateway source, workflow, certification script or test file is touched. |
| Evidence modification is required | Art. 18 (explicit mandate); GitHub Dependabot alert snapshot of 2026-12-09 (79 open alerts, read-only API). |
| Risk classification | LOW. Lock/manifest only; none of the three manifests is on the intelligence-restoration or commercial R11 path. |
| Expected regression risk | `platform/frontend`: Next 16.3.3 → 16.4.5 (minor). Mitigated by a clean frozen install and a full static export (112 pages, same count the repo records). `web3-api`: a dev-only transitive (`jest → execa → cross-spawn`) patch bump; no runtime import. |
| Rollback | `git revert <this commit>`; three tracked files, no data, schema, KV, D1 or R2 involvement. |

### Blast radius (CLAUDE.md nine dimensions)

| Dimension | Assessment |
|---|---|
| Files | the three manifests above + this doc |
| Imports / Routes / Dashboards / APIs | none (no source file changes; `platform/frontend` is a standalone static site, not the intelligence dashboards) |
| CI stages / Workflows | none. `platform-build-deploy.yml` is `workflow_dispatch` only and was not edited |
| Certification reports | none chain through these manifests |
| Data schema | none |
| Expected risk | LOW |

## 2. Method and limits of the evidence

* **Alert data**: read-only `GET` of the repository's Dependabot alerts (state, advisory, installed
  version = the alert's `version_requirement`, manifest, scope, relationship, patched version).
* **Reachability** is **manual**. GitHub's own reachability analysis is reported as
  `verdict: disabled` on every alert, so no alert has a tool verdict. The grep evidence used is in §4.
* **Exploitation prerequisites** are taken from the advisory text, not re-derived.
* A Dependabot alert closes only when GitHub re-scans the default branch after a merge. Section 6 says
  which alerts this change is *expected* to close; it does not claim they are closed.
* **Not established here**: whether `platform/frontend` is hosted anywhere. The live
  `intel.cyberdudebivash.com/` page contains no `/_next/` asset reference, and `next.config.js`
  records that the app "was never actually deployed anywhere"; the repo also ships a Cloudflare
  Pages `public/_headers`. This is an owner question (open item O-1).

## 3. Exposure model (what actually ships)

| Manifest | What it is | Scope of the flagged packages | What reaches production |
|---|---|---|---|
| `platform/frontend` | Next.js 16 app, `output: "export"` (static files only) | `next` direct runtime; the rest transitive | Static HTML/JS only. No Next server runtime, no API routes, no middleware, no server actions. |
| `workers/intel-gateway`, `workers/swarm-live` | Cloudflare Workers | `undici` and `sharp` are transitive of `wrangler → miniflare` (**devDependency**) | The Worker bundle is built from `src/`; neither package is imported there (a `sharp` grep hit is the English word "sharper"). Workers run on workerd, not undici. |
| `web3-api` | Isolated Express API | `cross-spawn`, `glob`, `minimatch` are transitive of `jest`/`nodemon` (**devDependency**) | No `cross-spawn` / `child_process` use in the source. |

## 4. Reachability evidence for `platform/frontend` (static export)

Greps over `platform/frontend/src`, `public/` and `next.config.js`, all **0 matches**:
`use cache`, `cacheComponents`, `next/og`, `ImageResponse`, `use server`, `next/image`,
`remotePatterns`, `dangerouslyAllowSVG`, `.svg`, `axios`, `socket.io`, `sensitiveHeaders`;
no `route.*`, `middleware.*`, `opengraph-image*` or `actions.*` file exists. `output: "export"`
produces no Node server, so the Image Optimization endpoint and request handlers do not exist at
runtime. `axios` and `socket.io-client` are declared but never imported, so `follow-redirects`
(Node-only) and `ws` (Node-only) are not in a browser bundle.

## 5. Critical and High — per advisory (19 advisories, 34 alerts)

Installed = version in the lockfile at the snapshot. "Blocking" = blocks any of the five release
decisions (security containment, commercial R11, intelligence restoration, paid-customer acceptance,
autonomous continuity).

| GHSA / CVE | Sev | Package | Installed | Rel / Scope | Alerts | Exploitation prerequisite | Reachable in this repo? | Production exposure | Fixed | Remediation | Blocking |
|---|---|---|---|---|---|---|---|---|---|---|---|
| GHSA-673q-mjm6-r5xr | Crit | next | 16.3.3 | direct / runtime | 317, 321 | App Router + Cache Components with a `use cache` function returning typed arrays | No (`use cache`/`cacheComponents` absent; static export) | None | 16.4.1 | **Applied** → 16.4.5 | No |
| GHSA-2464-fhr4-w9xw | Crit | next | 16.3.3 | direct / runtime | 315, 319 | Next Image Optimization API on glibc Linux processing SVG | No (no `next/image`, no server) | None | 16.4.1 (or sharp ≥ 0.35.5) | **Applied** → 16.4.5 (+ sharp 0.35.6) | No |
| GHSA-vcvr-r3jv-pc5j | Crit | next | 16.3.3 | direct / runtime | 288, 289 | Node `next/og` `ImageResponse` with attacker-controlled SVG content | No (`next/og` absent) | None | 16.3.6 | **Applied** → 16.4.5 | No |
| GHSA-p3m5-59mp-jv5r / CVE-2026-94482 | High | next | 16.3.3 | direct / runtime | 314, 318 | App Router with ≥ 1 Server Action | No (`use server` absent) | None | 16.4.1 | **Applied** → 16.4.5 | No |
| GHSA-cjq9-62q9-8jv4 / CVE-2026-94483 | High | next | 16.3.3 | direct / runtime | 300, 306 | `images.remotePatterns` allow-listing an attacker-influenced host | No (no `remotePatterns`, no optimizer) | None | 16.3.8 | **Applied** → 16.4.5 | No |
| GHSA-wq5f-xc86-pv6w / CVE-2026-96889 | High | sharp | 0.35.4 | transitive / runtime (frontend); dev (workers) | 297 (fe); 298, 299 (workers) | Decoding attacker-supplied SVG (librsvg) on glibc Linux, non-PIE node | Frontend: no (optional dep of Next's optimizer, unused). Workers: miniflare local Images emulation only | None | 0.35.5 | Frontend **applied** → 0.35.6. Workers **deferred** (§7, D-1) | No |
| GHSA-37g9-w4hg-h9qr / CVE-2026-140009 | High | ws | 8.21.3 | transitive / runtime | 368 | Peer floods Pings while not reading (Node `ws`) | No (`socket.io-client` never imported; Node-only) | None | 8.23.0 | **Applied** via `pnpm.overrides` (upstream `engine.io-client` pins `~8.21`, so no in-range fix exists) | No |
| GHSA-68fv-2mgg-jv7q / CVE-2026-93749 | High | source-map-js | 1.2.1 | transitive / runtime-labelled | 293 | Attacker-supplied *indexed* source map with a huge section offset | Build-time only (postcss over the repo's own CSS) | None | 1.2.2 | **Applied** → 1.3.0 (in `^1`) | No |
| GHSA-q3jh-wrc6-jgq8 / CVE-2026-111756 | High | follow-redirects | 1.16.0 | transitive / runtime | 313 | Node HTTP client sends array-form headers and follows a cross-origin redirect | No (axios unused; Node-only) | None | 1.16.1 | **Applied** → 1.16.3 | No |
| GHSA-8r9p-f939-6h3c / CVE-2026-111755 | High | follow-redirects | 1.16.0 | transitive / runtime | 312 | Caller sets `sensitiveHeaders` with `^`/`|` in a header name | No (option never used) | None | 1.16.1 | **Applied** → 1.16.3 | No |
| GHSA-mrwp-f3q8-3g9p / CVE-2026-116689 | High | follow-redirects | 1.16.0 | transitive / runtime | 347 | Cross-realm `sensitiveHeaders` array | No | None | 1.16.2 | **Applied** → 1.16.3 | No |
| GHSA-ghv9-86vm-4v8m / CVE-2026-137199 | Crit | cross-spawn | 7.0.6 | transitive / dev | 366 (fe), 369 (web3) | **Windows** + untrusted argument passed to `spawn` of a `.cmd`/`.bat` | Dev tooling only (eslint; jest→execa); no spawn in app source | None (dev hosts only) | 7.1.0 | **Applied** → 7.1.2 (both manifests) | No |
| GHSA-m6qr-m48x-3xhh / CVE-2026-137198 | High | cross-spawn | 7.0.6 | transitive / dev | 373 (fe), 376 (web3) | Windows + untrusted args with backslashes before a quote | as above | None | 7.1.0 | **Applied** → 7.1.2 | No |
| GHSA-w3gc-668g-rf8f / CVE-2026-137197 | High | cross-spawn | 7.0.6 | transitive / dev | 374 (fe), 377 (web3) | Windows + batch-file detection bypass via a non-plain command name | as above | None | 7.1.1 | **Applied** → 7.1.2 | No |
| GHSA-qrxm-fqhp-jwvm / CVE-2026-87018 | High | undici | 7.29.0 | transitive / dev (`wrangler→miniflare`) | 339 (gw), 344 (swarm) | Malicious HTTPS endpoint doing TLS 1.2 renegotiation to a client built on undici | Local dev/test tooling only | None in the Worker; operator-host tooling only | 7.30.1 | **Deferred** (§7, D-1) | No |
| GHSA-xjj6-f33q-929c / CVE-2026-109869 | High | undici | 7.29.0 | as above | 326, 329 | `fetch()` to a malicious server returning > 5 content-codings | as above | as above | 7.30.1 | **Deferred** (D-1) | No |
| GHSA-4w7w-5xrc-9h26 / CVE-2026-109829 | High | undici | 7.29.0 | as above | 341, 346 | `compose(redirect(), cache())` with a shared cache on an originless Agent | Not used by miniflare's local server | None | 7.30.1 | **Deferred** (D-1) | No |
| GHSA-2m5v-pch6-74hx / CVE-2026-109383 | High | undici | 7.29.0 | as above | 340, 345 | A function-valued `tls` option (custom `checkServerIdentity`) passed to `Agent` | No such option in our tooling | None | 7.30.1 | **Deferred** (D-1) | No |
| GHSA-w293-vg96-wgc3 / CVE-2026-84961 | High | undici | 7.29.0 | as above | 240, 249 | `BalancedPool` with a function-valued `connect`/`tls` option | No (`BalancedPool` not used) | None | 7.29.1 | **Deferred** (D-1) | No |

Totals check: 19 advisories; 8 Critical alerts + 26 High alerts = 34. No alert is dismissed.

## 6. What this change does (and is expected to close after a re-scan)

| Manifest | Package | Before → after | Mechanism |
|---|---|---|---|
| `platform/frontend/package.json` + `pnpm-lock.yaml` | next | 16.3.3 → **16.4.5** | exact pin raised in `package.json`; lock re-resolved lock-only |
| same | sharp (transitive of next) | 0.35.4 → **0.35.6** | follows next |
| same | follow-redirects | 1.16.0 → **1.16.3** | in range of axios `^1` |
| same | source-map-js | 1.2.1 → **1.3.0** | in range of postcss `^1` |
| same | cross-spawn | 7.0.6 → **7.1.2** | in range of eslint chain `^7` |
| same | ws | 8.21.3 → **8.23.0** | `pnpm.overrides` (see §5; same major, unused at runtime) |
| `web3-api/package-lock.json` | cross-spawn | 7.0.6 → **7.1.2** | `npm update cross-spawn --package-lock-only` (3-line diff) |

Resolved-package diff of the frontend lockfile, platform binaries excluded: removed `@next/env`,
`cross-spawn`, `follow-redirects`, `next`, `sharp`, `source-map-js`, `ws`; added the same seven at the
new versions plus `semver@7.8.6` (a dependency of next 16.4.5). The 34 per-platform `@next/swc-*` and
`@img/sharp-*` entries are replaced one-for-one. Nothing else moved. `eslint-config-next` stays at
16.3.3 (its pre-existing unmet-peer warning for `eslint@>=9` is unchanged and unrelated).

**Expected to close on re-scan: 46 alerts** — 8 Critical, 14 High, 22 Moderate, 2 Low (every
`platform/frontend` alert on `next`, `cross-spawn`, `follow-redirects`, `sharp`, `source-map-js`, `ws`,
plus the three `web3-api` `cross-spawn` alerts). **33 remain**: 12 High, 15 Moderate, 6 Low.

## 7. Deferred, with reason, owner and trigger

| ID | Alerts | Reason it is not changed here | Required remediation | Trigger / gate |
|---|---|---|---|---|
| D-1 | 12 High + 6 Moderate + 6 Low on `undici`/`sharp` in the two Worker lockfiles | Pinned **exactly** by `miniflare@5.20260926.0-alpha` / `5.20260915.0-alpha`. Only a `wrangler` bump moves them. `wrangler` is the deploy tool the protected authority runs; changing it mid-incident adds risk to the publication path for a dev-only finding. | Bump `wrangler` to a release whose `miniflare` pins `undici ≥ 7.30.1` and `sharp ≥ 0.35.5`. Registry metadata shows `wrangler@4.172.1 → miniflare@5.20261207.1 → undici 7.30.2, sharp 0.35.5`. The intel-gateway range `^4.142.0` already admits it; swarm-live pins `4.132.0` exactly. | After intelligence restoration is verified: protected authority runs `wrangler deploy --dry-run` for both Workers and the gateway and swarm-live suites on the bump. |
| D-2 | 2 Moderate `glob`, 4 Moderate `minimatch` (frontend, web3-api) | Fix is a **major** (`glob` 14, `minimatch` 11); dev-only (jest, eslint, nodemon); both are deprecated chains. | Retire the chains via a jest/eslint major upgrade, not an override. | Scheduled toolchain upgrade. |
| D-3 | `brace-expansion` ×2, `postcss-selector-parser` ×1 (frontend, Moderate, dev) | In-range patch bumps exist but are outside Art. 18's Critical/High scope; kept out to hold the change surface minimal. | `pnpm update brace-expansion postcss-selector-parser --lockfile-only` | Next dependency hygiene batch. |
| O-1 | — | Whether `platform/frontend` is hosted. Even if it is, it is a static export (§4). | Owner to confirm host and whether it is meant to be live. | Owner. |

Observation (not changed): the manual-only `platform-build-deploy.yml` installs with `npm install`,
which ignores `pnpm-lock.yaml`; if it is ever run, the resolved tree can differ from this lock.

## 8. Validation performed (offline)

| Check | Result |
|---|---|
| `pnpm install --lockfile-only` re-resolution | succeeds; only the diff in §6 |
| `pnpm install --frozen-lockfile --ignore-scripts` (platform/frontend) | succeeds |
| `next build` (platform/frontend), Next v16.4.5 | succeeds; **112 static pages** emitted, equal to the 112 routes the repo already records |
| `npm ci --ignore-scripts` (web3-api) | succeeds; `cross-spawn` resolves to 7.1.2 under `jest → execa` |
| `node --check web3-api/server.js` | OK |
| web3-api `jest --testPathPattern=web3-api` | "No tests found" (exit 0): there is no suite to run for this manifest |
| Worker lockfiles | **not changed**, so no Worker test is applicable |

Reproduce on any host:

```bash
cd platform/frontend && pnpm install --frozen-lockfile --ignore-scripts && pnpm exec next build
cd ../../web3-api && npm ci --ignore-scripts && npm ls cross-spawn
```

## 9. Release-blocking determination

**None of the 34 Critical/High alerts blocks any of the five release decisions.** Basis: every
package behind them is either (a) unreachable in a static export with no server surface (frontend),
or (b) a development-time tool that is not part of any deployed artifact (Workers, web3-api).
This is a determination about *this repository's* exposure, not a statement that the advisories are
unimportant: the frontend Critical RCEs would be blocking for a Next *server* deployment, and are
corrected here regardless. The determination changes if the owner reports that `platform/frontend`
or `web3-api` is deployed in a different form than the repo describes.

## 10. Rollback

`git revert <commit>` restores the three manifests. No migration, no data, no secret. After a revert
the alerts reappear on the next Dependabot scan.

## 11. Reuse Report

| Metric | Result |
|---|---|
| Existing P-layer engines reused | n/a (no engine code touched) |
| New engines / duplicate engines / duplicate routes | 0 / 0 / 0 |
| Backward compatibility | PASS (manifest/lock only; static export unchanged at 112 pages) |
| Certification chain | untouched |
| Regression suite | not applicable to these files; full run recorded separately |
