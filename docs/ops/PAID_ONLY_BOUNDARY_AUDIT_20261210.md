# Paid-only intelligence boundary: audit outside the gateway (2026-12-10)

Status: **repository-side audit. Nothing was deployed, removed, purged or rewritten.** It extends `RESTRICTED_SURFACE_ACCESS_POLICY.md` (sections 4, 11, 18.3, 18.4), it does not replace it, and it uses its vocabulary (restricted = paid only).

Base: `main` `d19b16f2c76fff2b55cc1560da73273ceb76c5a2`. Observed 2026-12-10 (live GETs 07:23Z to 08:21Z, anonymous, read-only, no credential).

## 1. The answer

**Yes. Restricted customer intelligence is readable outside the gateway.** A 401 from the gateway gives confidentiality only for requests that reach the gateway. The repository is **public** (`visibility: public`, `has_pages: true`), so everything it tracks is readable at `github.com` and `raw.githubusercontent.com` whatever the Worker does. A Worker policy cannot close that channel. Two further, narrower channels sit on the production hostname itself (section 3, F3 and F4).

What is closed or contained: every route in policy section 4 that reaches the Worker answers 401 (re-verified this session, section 6). What stays open is a decision for the owner, not a bug the Worker can fix.

## 2. Evidence ladder and its limits

| Class | Source | Used for |
|---|---|---|
| T | the tracked tree of `main` at the SHA above | inventories, counts, labels |
| G | the `gh-pages` branch tip `ff6492cba1a499e4ace03f66c1735e41b4509e4a` (2026-12-07T17:43:01Z), read through the REST tree API, not cloned | what the Pages origin can serve |
| L | live anonymous GETs of `https://intel.cyberdudebivash.com` and HEAD of `raw.githubusercontent.com` | what is reachable now |
| S | Worker source in `workers/intel-gateway/src` | what a projection contains |

**Not verified, and why.** (1) The `github.io` Pages hostname: this session's network policy refuses the host (HTTP 403 at the proxy); it was not worked around. (2) The Pages configuration through the REST path: refused by the proxy (policy 18.4 recorded the same). (3) Anything authenticated: no paid or unpaid key exists in this session. (4) Cloudflare dashboard state (cache rules, route attachment, managed robots): operator only. Every statement below carries its class; nothing marked "unverified" is a finding of absence.

## 3. Findings

| # | Class | Finding | Evidence | Closable by the Worker? |
|---|---|---|---|---|
| F1 | restricted | **The public repository holds the report corpus.** `reports/` tracks 45,153 files on `main`: 22,433 report HTML (2026-07: 7,359; 2026-08: 15,074) and 22,719 PDF under `reports/pdf/`, plus one JSON. The same report path on the production host answers 401 (L: `/reports/2026/07/intel--000d568b30743e42.html` 401, `no-store`). | T; L; raw HEAD 200 observed for one `gh-pages` report and for `main/feed.json` (L) | **No** |
| F2 | restricted | **Content that labels itself non-public is in the public tree.** By each page's own `TLP Label` field: HTML **133 `TLP:RED`, 110 `TLP:AMBER`, 2,402 `TLP:GREEN`**, 19,734 `TLP:CLEAR`, 54 without the standard label row; 7 PDFs contain `TLP:RED`/`TLP:AMBER` text. Root `feed.json` (79 items, Aug 2026): 72 `TLP:CLEAR`, 5 `TLP:GREEN`, 2 `TLP:RED`; 73 items carry indicator values (95 values). `config/tlp_publication_policy.json` is default-deny and says only `TLP:CLEAR` is anonymously publishable, so the tracked copies pre-date or bypass that control. Whether a label is accurate is not established here. | T | **No** |
| F3 | restricted metadata | **A published sidecar enumerates the report inventory.** `/deployment_manifest.json` (106,730 B, generated 2026-12-07T02:21:43Z, served by the Pages origin, `max-age=600`) lists 115 `reports/**` paths and 320 report ids. It defeats the property in policy section 3 that a non-existent report is refused exactly like an existing one, and it restores the inventory the retired `/reports/sitemap.xml` (410) was meant to withdraw. The ids are gated; the list of ids is not. | L; G (115 report files at the tip) | Not with the current routes (`/deployment_manifest.json` is not in the Worker route set) |
| F4 | restricted | **The Pages origin carries the gated prefixes.** The tip holds 310 `api/**` files, 115 `reports/**` files and root `feed.json`/`latest.json`. On the custom domain those prefixes are Worker routes (`/api/*`, `/reports/*`, `/feed.json`, `/latest.json`, `/taxii/*`, `/auth/*`) and answer from the Worker (L). The `github.io` hostname is the open question: GitHub documents that a project site with a custom domain redirects its `github.io` address to the custom domain, but this was **not** observed here. Also `_headers` is not applied by GitHub Pages (`/_headers` is itself served, 200), so its `/reports/*` `public, max-age=3600` and `TLP-CLEAR` lines are inert. | G; L | Only through route attachment, which the protected authority must confirm |
| F5 | public marketing | **Unrouted Pages paths on the custom domain are marketing or metadata and carry no report links or indicators.** `/sitemap*.xml` (0 report URLs in `sitemap-reports.xml`, 1 pointer in `sitemap-index.xml`), `/threats.html`, `/iocs.html` (placeholders `8.8.8.8` and `CVE-2026-1234` only), `/cves.html`, `/last-verified.html`, `/intelligence-archive.html` (no `/reports/` link, no `fetch()`), `/version.json`, `/feed_manifest.json` (120 B: `tlp_boundary.withheld = true`, `LEGACY_LABEL_UNMIGRATED`), `/taxii/` (discovery document only, no data), `/apex_openapi_v3.yaml` (documented example values only: one example report id, one example indicator), `/docs/` (no report reference, no indicator). | L, bytes scanned | n/a (public by design) |
| F6 | owner classification | **Four pre-publication gates still open (OD-1..OD-4).** Today `/api/feed.json`, `/feed.json`, `/latest.json`, `/api/feed`, `/api/v1/intel/latest.json`, `/api/preview`, `/api/v1/intel/stats` answer **503 stale**; that is fail-closed freshness, **not** a confidentiality control, and it ends the moment a fresh generation is published. `/api/v1/cve/stats` (200, 185 B, `public, max-age=60`) and `/api/v1/intel/detection_rules_manifest.json` (200, 25,462 B, 4 rules, generated 2026-08-26, `public, max-age=120`) are anonymous and publicly cacheable now. What a FREE caller would get when fresh: `maskForFreeTier` keeps 5 advisories with `ioc_count: "***"`, caps `items` at 25 through `applyTierGateV2(.., "free")` (IOCs, Sigma/KQL/Suricata, actor attribution, AI analysis stripped) and empties `campaigns`/`anomalies`. **But** `servePublicIntelManifest` returns the stored R2 object unmasked for 11 allow-listed keys, so for those the confidentiality rests on what the pipeline wrote, not on read-time masking. | L; S | Yes (one-line list entries), after the owner decides |
| F7 | unverified provenance | **Tenant-shaped files are tracked.** `data/tenants/**` (16 files) carries `billing.json` (invoices, MRR), `config.json` (contact email, a 64-hex `api_key_hash`), SLA and SOC metrics for three tenants. The contact domain is `*.example.com` and no real address was found, which points to seed data, but no generator was found under `scripts/ workers/ core/ agent/ .github/`, so that is not established. Values were not read beyond shape. | T | **No** |
| F8 | cache | **Cache confidentiality is verified for refusals, not yet for entitled responses.** Anonymous refusals are `no-store`, not wildcard-CORS, with no `cf-cache-status` and no `Age` (L, 6 routes + the non-existent-page probe). Paid-response confidentiality needs a key from protected custody. `robots.txt` answers `max-age=14400` (4 h) with `cf-cache-status: MISS` while the Pages files answer `max-age=600`; a Cloudflare layer outside this repository may be the source of the 4 h lifetime seen earlier, **cause not established**. | L | n/a |

Not findings: the repository's source code and `api/*.py` files are public because the repository is public; that is a property of the visibility choice in F1, not a separate exposure.

## 4. Remediation, narrowly scoped (nothing below is executed)

Decisions are the owner's; each row names who executes it. **No history rewrite and no removal of a public resource happens without a specific authorization naming the paths.** The remote already holds `_history_purge_staging_do_not_use`, `_rewrite_staging` and `_rewrite_tmp`; they were not read or touched.

| Id | Decision / action | Executor | Notes |
|---|---|---|---|
| PB-1 | **Classify the historical report corpus** (F1): (A) make the repository private, (B) stop tracking `reports/**` and the feed baselines and stop Pages publishing them (history stays public unless separately purged), or (C) declare the `TLP:CLEAR` archive a public marketing archive and say so in the policy. | owner | Recommendation: **C for the `TLP:CLEAR` pages, with PB-2 for everything else.** A closes everything at once but private-repo Pages is a paid GitHub capability (the mandate forbids new paid services) and moves the origin of every customer page, so it needs its own plan. |
| PB-2 | **Non-`CLEAR` labelled content** (F2): 133 RED, 110 AMBER, 2,402 GREEN pages, 7 PDFs, 7 feed items. Needs (a) confirmation the labels are real, (b) a reviewed path list, (c) an explicit authorization before any tip removal and a **separate** one before any history purge (clones and forks already made cannot be recalled). | owner, then protected operator | Exact path lists are reproducible with the `git grep` patterns in section 7. |
| PB-3 | **Stop enumerating the inventory** (F3): publish `deployment_manifest.json` without the `reports/**` entries (generator: `scripts/build_dist_artifact.py`, consumers: `deployment_convergence_validator.py`, `dist_artifact_verifier.py`, `p0_pages_report_parity_preflight.py`, `report_url_canary.py`, `sentinel_observability_engine.py`), or bind the path to the Worker policy. | owner decides; change reviewed with those five consumers | Not implemented here: five gates read this file, so a schema change needs its own blast-radius review. |
| PB-4 | **Decide OD-1..OD-4 before the first fresh publication** (F6), and require the acceptance in section 5 for every route the owner leaves public. | owner | Order matters: publishing fresh content first would expose the FREE projection of OD-1/OD-2 anonymously. |
| PB-5 | **Confirm or remove the tenant files** (F7): state whether they are synthetic; keep hash-bearing fields out of a public repository regardless. | owner | A deletion is a public-resource removal and needs its own authorization. |
| PB-6 | **Operator verifications** (F4): `/reports/*` and the other five routes are attached in production (`wrangler.toml` records that attachment has failed before); the `github.io` hostname redirects or refuses; what the Pages source branch publishes. | protected operator | Read-only; results belong in the release handoff. |
| PB-7 | New code: **cross-identity cache replay and shared-cache evidence** in `scripts/restricted_surface_verify.py`, with tests. | this PR | Additive, read-only, GET only. |

## 5. Identity-aware acceptance (use after deployment; keys only from protected custody, only through the environment)

| Surface class | anonymous | registered-unpaid | paid | admin secret |
|---|---|---|---|---|
| restricted route (policy section 4) | 401, `no-store`, no wildcard CORS, not served by a shared cache | 403 `entitlement_required`, `no-store` | 200 real schema, `private`/`no-store` | **never an entitlement** (policy section 3): it must not turn a refusal into a 200 |
| a route the owner leaves public (OD-1..OD-4) | 200 FREE projection: compare its body with the paid body and require the stripped fields in section 3 F6 to be absent; for the 11 `servePublicIntelManifest` keys the stored object itself must be the FREE projection | same as anonymous | the fuller body | n/a |
| after a paid request, the same URL | still 401 (the replay check below) | still 403 | n/a | n/a |

`python3 scripts/restricted_surface_verify.py --out <receipt>` runs the anonymous column unaided; with `CDB_VERIFY_PAID_KEY` / `CDB_VERIFY_UNPAID_KEY` in the environment it runs the other columns. New in this PR: for every restricted route it requests the URL as the paid identity and then **anonymously**, and requires the anonymous answer to still be the 401 refusal, `no-store`, free of restricted keys and not served by a shared cache (no `HIT`/`STALE`/`REVALIDATED`/`UPDATING`, no positive `Age`); it also records the shared-cache state of every anonymous refusal. Without a paid key those checks are `SKIPPED`, never passed.

## 6. What was re-verified live today (before the Watchdog containment deploys)

An anonymous pass of the verifier at 2026-12-10T08:21Z: `NOT_VERIFIED`, **1 failed, 22 skipped**. The 1 failure is `/api/watchdog/brief` (503 stale, body carries an `items` key): the Watchdog containment is merged but undeployed, which is the expected pre-deployment state. The six restricted routes and the non-existent report page refused anonymously (401, `no-store`) with no shared-cache state. The 22 skips are the paid/unpaid/freshness/replay checks that need keys.

## 7. Reproducing the inventories

```bash
git ls-files reports | awk -F/ '{print $NF}' | sed 's/.*\.//' | sort | uniq -c
git grep -l -E "TLP Label</div><div class='kv-val'>TLP:(RED|AMBER|GREEN)" -- 'reports/*.html'
git grep -l -a -E "TLP:(RED|AMBER)" -- 'reports/pdf/*.pdf'
gh api "repos/<owner>/<repo>/git/trees/gh-pages?recursive=1" --jq '.tree[] | select(.type=="blob") | .path'
```

## 8. Owner decisions requested

1. PB-1: A, B or C for the historical corpus (recommended: C for `TLP:CLEAR`).
2. PB-2: authorize the label review and, separately, any tip removal or history purge (named paths only).
3. PB-3: approve the sidecar change in principle so it can be reviewed against its five consumers.
4. PB-4: classify OD-1..OD-4 (policy 18.3) **before** the first fresh publication.
5. PB-5: state whether `data/tenants/**` is synthetic.
6. PB-6: ask the protected operator for the three read-only verifications.
