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
| GHSA-8r9p-f939-6h3c / CVE-2026-111755 | High | follow-redirects | 1.16.0 | transitive / runtime | 312 | Caller sets `sensitiveHeaders` with `^` or a vertical bar in a header name | No (option never used) | None | 1.16.1 | **Applied** → 1.16.3 | No |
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

**Bounded authorization needed to close D-1 (not performed, not assumed).** One change set, reviewed together:
`workers/intel-gateway/package.json` and `workers/swarm-live/package.json` raise the `wrangler` devDependency to a
release whose `miniflare` pins `undici >= 7.30.1` and `sharp >= 0.35.5` (registry shows `4.172.1`); both
lockfiles are re-resolved lock-only. Gate before merge: `wrangler deploy --dry-run --outdir <dir>` for each Worker
before and after, with the emitted bundles required to be **byte-identical**, plus the gateway Node suite
(1,286 tests at this candidate). A dry run does not publish, but `wrangler` is a deploy-class command and is not run
from this session; it belongs to the protected operator or the protected authority.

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

### 8.1 Static-export reconciliation (112-page baseline)

Two clean, frozen-lockfile builds were compared: `main` (Next 16.3.3) and this change (Next 16.4.5),
both `pnpm install --frozen-lockfile --ignore-scripts` then `next build`, both exit 0.

| Measure | main (Next 16.3.3) | this change (Next 16.4.5) | Result |
|---|---|---|---|
| HTML pages emitted | 112 | 112 | equal to the 112-route baseline |
| Files in `out/` | 692 | 692 | equal |
| Routes only in one build | none | none | **no missing page, no unexpected route** |
| JS/CSS chunk files | 14 | 14 | equal |
| Total bytes | 17,248,840 | 17,114,379 | -0.8 % |
| Files present in both | 669 | 669 | 2 byte-identical, 667 differ |
| Files present in one build only | 23 | 23 | the build-id directory and content-hashed chunk names |
| Pages whose visible markup differs | | 82 of 112 | **one token only** (below) |
| Pages that differ after normalising that token | | **0 of 112** | markup equivalent |

The single token: the Inter font's CSS-module class on `<body>`, `inter_5972bc34-module__OU16Qa__className`
in 16.3.3, `OU16Qa_className` in 16.4.5. The fixed build's stylesheet defines the same declaration under the new
name (`.OU16Qa_className{font-family:Inter,Inter Fallback;font-style:normal}`), so styling is expected to
be unchanged. The byte differences in the other 667 files are Next's build id and content-hashed
chunk names. "Visible markup" here is the HTML with `<script>`, `<style>`, `<link>` and comments removed
and whitespace collapsed. This is an offline equivalence check, not a browser rendering comparison.

### 8.2 Next advisory coverage and approved fixed-version range

One upgrade is not assumed to fix all five advisories; each vulnerable range was read from the alert.

| Advisory | Vulnerable range (from the alert) | First patched | 16.4.5 in range? |
|---|---|---|---|
| GHSA-vcvr-r3jv-pc5j (alerts 288, 289) | `>= 16.2.0, < 16.3.6` | 16.3.6 | No |
| GHSA-cjq9-62q9-8jv4 (300, 306) | `>= 16.0.0, < 16.3.8` | 16.3.8 | No |
| GHSA-p3m5-59mp-jv5r (314, 318) | `>= 16.0.0, <= 16.4.0` | 16.4.1 | No |
| GHSA-2464-fhr4-w9xw (315, 319) | `>= 16.0.0, <= 16.4.0` | 16.4.1 | No |
| GHSA-673q-mjm6-r5xr (317, 321) | `>= 16.0.0, <= 16.4.0` | 16.4.1 | No |

The highest first-patched version is 16.4.1, so the approved fixed range is `>= 16.4.1` on the 16.4 line.
16.4.5 is inside it, is a minor step within major 16 (16.3.3 to 16.4.5, no major jump), and is not
deprecated on the registry. 16.4.6 and 16.5.1 exist; they are not adopted because no open alert requires them
and this change is held to the minimum surface. Advisories published after the 2026-12-10 snapshot are out
of scope of this table.

### 8.3 Worker `undici` / `sharp` applicability

`workers/intel-gateway` and `workers/swarm-live` declare `wrangler` as their only devDependency and
`dependencies: []`. In both lockfiles `undici` 7.29.0 and `sharp` 0.35.4 are `dev: true` and are reached
only through `wrangler` then `miniflare`. No source file under either Worker imports `undici` or `sharp`.
The deployed artifact is the bundle built from `src/`, which contains neither. Workers execute on workerd,
not on undici. These 12 alerts therefore concern the machine that runs `wrangler` (the protected authority's
deploy host or a developer host), not the production Worker. They stay open as D-1; they are not blocking
(§9).

### 8.4 `web3-api`

`npm ci --ignore-scripts` succeeds and `npm ls cross-spawn` shows 7.1.2 under `jest > execa`;
`node --check server.js` passes; `jest` finds no tests (exit 0), so there is no suite to run. The three
`cross-spawn` alerts (369, 376, 377) are closed by the lockfile change. The Windows-only
precondition (a `.cmd`/`.bat` spawned with untrusted arguments) does not occur in `server.js`, which does
not call `spawn`.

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

## 12. Appendix A: per-alert review, all 34 Critical/High alerts

Method. Open alerts were fetched read-only from the GitHub Dependabot API (79 open: 8 Critical, 26 High,
37 Moderate, 8 Low; nothing dismissed or closed; the set is identical to the 2026-12-09 snapshot). For each of the
34 Critical/High alerts the installed version was parsed from the lockfile at the base revision
(`390dc5914fa`) and at this change (`ad08e401ea9` plus this document) and evaluated against the alert's
vulnerable range. Result: **22 alerts are no longer in range at this change; 12 still are** (all High, Worker
lockfiles, undici 7.29.0 and sharp 0.35.4, deferral D-1). The alert API reports reachability as "disabled" for
every alert, so the Reachability column is a manual determination from the greps in §4 and the exposure model in §3.
Columns follow the review fields required for the release: advisory, dependency, affected version, fixed version,
affected manifest, production deployment relevance, reachability, remediation disposition, regression evidence,
residual risk.

Codes used in the table:

| Code | Meaning |
|---|---|
| PR-A | `platform/frontend` is a static export (`output: "export"`: 0 API routes, 0 middleware, 0 server actions). `platform-build-deploy.yml` builds and tests it but is manual-only and deploys nothing; no repository workflow publishes it. External hosting is unconfirmed (O-1). Not a production surface from this repository. |
| PR-B | `web3-api` is referenced by no workflow or deploy document; the flagged package is a dev-scope transitive dependency; hosting is unconfirmed (O-1). Not a production surface from this repository. |
| PR-C | Cloudflare Worker lockfile. `wrangler` is the only devDependency (`dependencies: []`); the flagged package is `dev: true`; no source file imports it; it is not in the deployed bundle. Relevant only to the host that runs `wrangler`. |
| RG-A | `pnpm install --frozen-lockfile --ignore-scripts` OK; `next build` 16.4.5 emits 112 pages; same route set as `main`; markup equivalent after one font-class token (§8.1). |
| RG-B | `npm ci --ignore-scripts` OK; `cross-spawn` resolves 7.1.2; `node --check server.js` OK; jest finds no tests (§8.4). |
| RG-C | Lockfiles unchanged by this change; gateway Node suite 1,286 of 1,286 pass on the release candidate; no Worker bundle comparison was run (needs the gated dry run in §7). |
| R-A | None for this alert after the change; the application is not deployed from this repository, so what remains is confirming O-1. |
| R-C | Open until `wrangler` is bumped (D-1). Exposure is the operator or CI host running `wrangler` against Cloudflare; no customer-facing or production-Worker exposure. |

| Alert | Sev | Advisory | Dependency (scope) | Manifest | Affected (installed / vulnerable range) | Fixed (first patched / resolved at this change) | Deployment relevance | Reachability | Disposition | Regression evidence | Residual risk |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 240 | High 7.4 | GHSA-w293-vg96-wgc3 / CVE-2026-84961 | undici (transitive, development) | `workers/intel-gateway/package-lock.json` | 7.29.0 / `>= 7.24.1, < 7.29.1` | 7.29.1 / 7.29.0 (unchanged, still in range) | PR-C | `BalancedPool` not used | **Deferred (D-1)** | RG-C | R-C |
| 249 | High 7.4 | GHSA-w293-vg96-wgc3 / CVE-2026-84961 | undici (transitive, development) | `workers/swarm-live/package-lock.json` | 7.29.0 / `>= 7.24.1, < 7.29.1` | 7.29.1 / 7.29.0 (unchanged, still in range) | PR-C | `BalancedPool` not used | **Deferred (D-1)** | RG-C | R-C |
| 288 | Critical | GHSA-vcvr-r3jv-pc5j | next (direct, runtime) | `platform/frontend/package.json` | 16.3.3 / `>= 16.2.0, < 16.3.6` | 16.3.6 / **16.4.5** | PR-A | No. Needs Node `next/og` `ImageResponse`; `next/og` is absent | **Applied**: next 16.3.3 to 16.4.5 | RG-A | R-A |
| 289 | Critical | GHSA-vcvr-r3jv-pc5j | next (direct, runtime) | `platform/frontend/pnpm-lock.yaml` | 16.3.3 / `>= 16.2.0, < 16.3.6` | 16.3.6 / **16.4.5** | PR-A | No. Needs Node `next/og` `ImageResponse`; `next/og` is absent | **Applied**: next 16.3.3 to 16.4.5 | RG-A | R-A |
| 293 | High 7.5 | GHSA-68fv-2mgg-jv7q / CVE-2026-93749 | source-map-js (transitive, runtime) | `platform/frontend/pnpm-lock.yaml` | 1.2.1 / `>= 1.0.0, < 1.2.2` | 1.2.2 / **1.3.0** | PR-A | Build time only (postcss over this repo's own CSS); needs an attacker-supplied indexed source map | **Applied**: lock-only | RG-A | R-A |
| 297 | High | GHSA-wq5f-xc86-pv6w | sharp (transitive, runtime) | `platform/frontend/pnpm-lock.yaml` | 0.35.4 / `< 0.35.5` | 0.35.5 / **0.35.6** | PR-A | Frontend: no (optional dependency of the unused optimizer). Workers: miniflare local Images emulation only | **Applied**: lock-only | RG-A | R-A |
| 298 | High | GHSA-wq5f-xc86-pv6w | sharp (transitive, development) | `workers/intel-gateway/package-lock.json` | 0.35.4 / `< 0.35.5` | 0.35.5 / 0.35.4 (unchanged, still in range) | PR-C | Frontend: no (optional dependency of the unused optimizer). Workers: miniflare local Images emulation only | **Deferred (D-1)** | RG-C | R-C |
| 299 | High | GHSA-wq5f-xc86-pv6w | sharp (transitive, development) | `workers/swarm-live/package-lock.json` | 0.35.4 / `< 0.35.5` | 0.35.5 / 0.35.4 (unchanged, still in range) | PR-C | Frontend: no (optional dependency of the unused optimizer). Workers: miniflare local Images emulation only | **Deferred (D-1)** | RG-C | R-C |
| 300 | High 6.5 | GHSA-cjq9-62q9-8jv4 / CVE-2026-94483 | next (direct, runtime) | `platform/frontend/package.json` | 16.3.3 / `>= 16.0.0, < 16.3.8` | 16.3.8 / **16.4.5** | PR-A | No. Needs `images.remotePatterns`; none configured, no optimizer | **Applied**: next 16.3.3 to 16.4.5 | RG-A | R-A |
| 306 | High 6.5 | GHSA-cjq9-62q9-8jv4 / CVE-2026-94483 | next (direct, runtime) | `platform/frontend/pnpm-lock.yaml` | 16.3.3 / `>= 16.0.0, < 16.3.8` | 16.3.8 / **16.4.5** | PR-A | No. Needs `images.remotePatterns`; none configured, no optimizer | **Applied**: next 16.3.3 to 16.4.5 | RG-A | R-A |
| 312 | High | GHSA-8r9p-f939-6h3c / CVE-2026-111755 | follow-redirects (transitive, runtime) | `platform/frontend/pnpm-lock.yaml` | 1.16.0 / `>= 1.16.0, < 1.16.1` | 1.16.1 / **1.16.3** | PR-A | No. `sensitiveHeaders` option never used | **Applied**: lock-only | RG-A | R-A |
| 313 | High | GHSA-q3jh-wrc6-jgq8 / CVE-2026-111756 | follow-redirects (transitive, runtime) | `platform/frontend/pnpm-lock.yaml` | 1.16.0 / `>= 1.16.0, < 1.16.1` | 1.16.1 / **1.16.3** | PR-A | No. axios / follow-redirects unused by app code; Node-only client | **Applied**: lock-only | RG-A | R-A |
| 314 | High | GHSA-p3m5-59mp-jv5r / CVE-2026-94482 | next (direct, runtime) | `platform/frontend/package.json` | 16.3.3 / `>= 16.0.0, <= 16.4.0` | 16.4.1 / **16.4.5** | PR-A | No. Needs a Server Action; `use server` is absent | **Applied**: next 16.3.3 to 16.4.5 | RG-A | R-A |
| 315 | Critical | GHSA-2464-fhr4-w9xw | next (direct, runtime) | `platform/frontend/package.json` | 16.3.3 / `>= 16.0.0, <= 16.4.0` | 16.4.1 / **16.4.5** | PR-A | No. Needs the Image Optimization API on a Next server; no `next/image`, no server | **Applied**: next 16.3.3 to 16.4.5 | RG-A | R-A |
| 317 | Critical | GHSA-673q-mjm6-r5xr | next (direct, runtime) | `platform/frontend/package.json` | 16.3.3 / `>= 16.0.0, <= 16.4.0` | 16.4.1 / **16.4.5** | PR-A | No. Needs Cache Components and a `use cache` function; neither is present; static export has no server | **Applied**: next 16.3.3 to 16.4.5 | RG-A | R-A |
| 318 | High | GHSA-p3m5-59mp-jv5r / CVE-2026-94482 | next (direct, runtime) | `platform/frontend/pnpm-lock.yaml` | 16.3.3 / `>= 16.0.0, <= 16.4.0` | 16.4.1 / **16.4.5** | PR-A | No. Needs a Server Action; `use server` is absent | **Applied**: next 16.3.3 to 16.4.5 | RG-A | R-A |
| 319 | Critical | GHSA-2464-fhr4-w9xw | next (direct, runtime) | `platform/frontend/pnpm-lock.yaml` | 16.3.3 / `>= 16.0.0, <= 16.4.0` | 16.4.1 / **16.4.5** | PR-A | No. Needs the Image Optimization API on a Next server; no `next/image`, no server | **Applied**: next 16.3.3 to 16.4.5 | RG-A | R-A |
| 321 | Critical | GHSA-673q-mjm6-r5xr | next (direct, runtime) | `platform/frontend/pnpm-lock.yaml` | 16.3.3 / `>= 16.0.0, <= 16.4.0` | 16.4.1 / **16.4.5** | PR-A | No. Needs Cache Components and a `use cache` function; neither is present; static export has no server | **Applied**: next 16.3.3 to 16.4.5 | RG-A | R-A |
| 326 | High 7.5 | GHSA-xjj6-f33q-929c / CVE-2026-109869 | undici (transitive, development) | `workers/intel-gateway/package-lock.json` | 7.29.0 / `>= 7.18.0, < 7.30.1` | 7.30.1 / 7.29.0 (unchanged, still in range) | PR-C | Operator/CI tooling only (`fetch()` to a malicious server) | **Deferred (D-1)** | RG-C | R-C |
| 329 | High 7.5 | GHSA-xjj6-f33q-929c / CVE-2026-109869 | undici (transitive, development) | `workers/swarm-live/package-lock.json` | 7.29.0 / `>= 7.18.0, < 7.30.1` | 7.30.1 / 7.29.0 (unchanged, still in range) | PR-C | Operator/CI tooling only (`fetch()` to a malicious server) | **Deferred (D-1)** | RG-C | R-C |
| 339 | High 7.5 | GHSA-qrxm-fqhp-jwvm / CVE-2026-87018 | undici (transitive, development) | `workers/intel-gateway/package-lock.json` | 7.29.0 / `>= 7.0.0, < 7.30.1` | 7.30.1 / 7.29.0 (unchanged, still in range) | PR-C | Operator/CI tooling only (client built on undici talking to a malicious HTTPS endpoint) | **Deferred (D-1)** | RG-C | R-C |
| 340 | High 7.4 | GHSA-2m5v-pch6-74hx / CVE-2026-109383 | undici (transitive, development) | `workers/intel-gateway/package-lock.json` | 7.29.0 / `>= 7.0.0, < 7.30.1` | 7.30.1 / 7.29.0 (unchanged, still in range) | PR-C | No function-valued `tls` option in our tooling | **Deferred (D-1)** | RG-C | R-C |
| 341 | High 7.4 | GHSA-4w7w-5xrc-9h26 / CVE-2026-109829 | undici (transitive, development) | `workers/intel-gateway/package-lock.json` | 7.29.0 / `>= 7.0.0, < 7.30.1` | 7.30.1 / 7.29.0 (unchanged, still in range) | PR-C | Not used by miniflare's local server (needs `compose(redirect(), cache())`) | **Deferred (D-1)** | RG-C | R-C |
| 344 | High 7.5 | GHSA-qrxm-fqhp-jwvm / CVE-2026-87018 | undici (transitive, development) | `workers/swarm-live/package-lock.json` | 7.29.0 / `>= 7.0.0, < 7.30.1` | 7.30.1 / 7.29.0 (unchanged, still in range) | PR-C | Operator/CI tooling only (client built on undici talking to a malicious HTTPS endpoint) | **Deferred (D-1)** | RG-C | R-C |
| 345 | High 7.4 | GHSA-2m5v-pch6-74hx / CVE-2026-109383 | undici (transitive, development) | `workers/swarm-live/package-lock.json` | 7.29.0 / `>= 7.0.0, < 7.30.1` | 7.30.1 / 7.29.0 (unchanged, still in range) | PR-C | No function-valued `tls` option in our tooling | **Deferred (D-1)** | RG-C | R-C |
| 346 | High 7.4 | GHSA-4w7w-5xrc-9h26 / CVE-2026-109829 | undici (transitive, development) | `workers/swarm-live/package-lock.json` | 7.29.0 / `>= 7.0.0, < 7.30.1` | 7.30.1 / 7.29.0 (unchanged, still in range) | PR-C | Not used by miniflare's local server (needs `compose(redirect(), cache())`) | **Deferred (D-1)** | RG-C | R-C |
| 347 | High 5.9 | GHSA-mrwp-f3q8-3g9p / CVE-2026-116689 | follow-redirects (transitive, runtime) | `platform/frontend/pnpm-lock.yaml` | 1.16.0 / `>= 1.16.0, <= 1.16.1` | 1.16.2 / **1.16.3** | PR-A | No. Cross-realm `sensitiveHeaders` array; option never used | **Applied**: lock-only | RG-A | R-A |
| 366 | Critical | GHSA-ghv9-86vm-4v8m / CVE-2026-137199 | cross-spawn (transitive, development) | `platform/frontend/pnpm-lock.yaml` | 7.0.6 / `>= 7.0.0, < 7.1.0` | 7.1.0 / **7.1.2** | PR-A | Dev tooling only (eslint; jest to execa), Windows-only; no `spawn` in application source | **Applied**: lock-only | RG-A | R-A |
| 368 | High 7.5 | GHSA-37g9-w4hg-h9qr / CVE-2026-140009 | ws (transitive, runtime) | `platform/frontend/pnpm-lock.yaml` | 8.21.3 / `>= 8.0.0, < 8.23.0` | 8.23.0 / **8.23.0** | PR-A | No. `socket.io-client` / `ws` never imported by app code; Node-only flood | **Applied**: `pnpm.overrides` ws 8.23.0 | RG-A | R-A |
| 369 | Critical | GHSA-ghv9-86vm-4v8m / CVE-2026-137199 | cross-spawn (transitive, development) | `web3-api/package-lock.json` | 7.0.6 / `>= 7.0.0, < 7.1.0` | 7.1.0 / **7.1.2** | PR-B | Dev tooling only (eslint; jest to execa), Windows-only; no `spawn` in application source | **Applied**: lock-only | RG-B | R-A |
| 373 | High | GHSA-m6qr-m48x-3xhh / CVE-2026-137198 | cross-spawn (transitive, development) | `platform/frontend/pnpm-lock.yaml` | 7.0.6 / `>= 7.0.4, < 7.1.0` | 7.1.0 / **7.1.2** | PR-A | Dev tooling only, Windows-only; no `spawn` in application source | **Applied**: lock-only | RG-A | R-A |
| 374 | High 8.1 | GHSA-w3gc-668g-rf8f / CVE-2026-137197 | cross-spawn (transitive, development) | `platform/frontend/pnpm-lock.yaml` | 7.0.6 / `>= 7.0.0, < 7.1.1` | 7.1.1 / **7.1.2** | PR-A | Dev tooling only, Windows-only; no `spawn` in application source | **Applied**: lock-only | RG-A | R-A |
| 376 | High | GHSA-m6qr-m48x-3xhh / CVE-2026-137198 | cross-spawn (transitive, development) | `web3-api/package-lock.json` | 7.0.6 / `>= 7.0.4, < 7.1.0` | 7.1.0 / **7.1.2** | PR-B | Dev tooling only, Windows-only; no `spawn` in application source | **Applied**: lock-only | RG-B | R-A |
| 377 | High 8.1 | GHSA-w3gc-668g-rf8f / CVE-2026-137197 | cross-spawn (transitive, development) | `web3-api/package-lock.json` | 7.0.6 / `>= 7.0.0, < 7.1.1` | 7.1.1 / **7.1.2** | PR-B | Dev tooling only, Windows-only; no `spawn` in application source | **Applied**: lock-only | RG-B | R-A |
