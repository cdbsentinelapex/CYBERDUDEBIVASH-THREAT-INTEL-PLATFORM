# Protected gateway release handoff: restricted-surface containment (2026-12-10)

Status: **handoff for the protected authority. Nothing here was executed and nothing here authorizes anything.** Deploying the gateway is a separately authorized protected transaction. This document fixes what must be true before, during and after it, so that "deployed" is never mistaken for "verified" and a rollback can never silently re-open the paid-only surfaces.

It composes with, and does not repeat: `RESTRICTED_SURFACE_ACCESS_POLICY.md` (sections 14, 15, 18.5), `CACHE_PURGE_INVENTORY_20261210.md` (purge and post-purge verification) and `PAID_ONLY_BOUNDARY_AUDIT_20261210.md` (what the gateway cannot close).

## 1. Release identity

| Item | Value | Status |
|---|---|---|
| Worker | `sentinel-apex-gateway`, deployed with `--env production` | from `workers/intel-gateway/wrangler.toml`; **target to be confirmed by the protected authority, not assumed** |
| Entry point | `src/production-entry.js` | `wrangler.toml` line 2 |
| Source on `main` today | `d19b16f2c76fff2b55cc1560da73273ceb76c5a2` | the last commit touching `workers/` is `b8ab68c9048` (#1166, Watchdog containment, policy 1.1.0) |
| Tree `workers/intel-gateway` at that source | `a52abfb92146eb932b054e061a99e5bf7ccd6378` | `git rev-parse <sha>:workers/intel-gateway` |
| Blob ids of the files changed since the R10 deployment identity | `src/index.js` `5be86e7f9a4dcae98d6710a6e94e76ec058e5032`; `src/restricted-surface-policy.js` `b313bab1970e60b7a10056748ce1d578442d7eb0`; `src/cors-policy.js` `b9c8a20857e5db1dfc7382eeb69f4e5e29843362`; `src/first-party-plane.js` `dcd6b6caf9fb50039e082c2ae0886e25ebbb6dc3`; `src/build-info.js` `ca31fbb374d692ec691b51b616f94890ef7ffd09`; `wrangler.toml` `97e7071f2a493a1fda282050bb3a6c18fd288c6f` | checkout identity check |
| Worker source delta since the R10 identity pin `91d4c53bc5fe53196277e133c18d8be02a8c0867` | two commits: `659cd79196a` (report catalog entitlement gate, tiered health) and `b8ab68c9048` (Watchdog brief entitlement); 11 files, +1,125/-113 | `git log 91d4c53bc5f..<sha> -- workers/` |

**The release source is the full 40-hex SHA of `main` at the moment of release**, recorded by the protected authority. It must contain `b8ab68c9048`. If `main` moved after `d19b16f2c76`, `git diff --stat d19b16f2c76 <sha> -- workers/` must be empty, or the difference must be reviewed and named in the receipt. A branch name, a tag, `HEAD`, or the string `development` is not an identity.

**Main moved while this handoff was open (recorded 2026-12-10, 09:40Z to 09:50Z).** The owner merged #1173 (R11 commercial promotion, `904ae8c5a46`) and #1174 (paid-only boundary audit and the cross-identity cache-confidentiality verifier, `ba47ba33796`); `main` is now `ba47ba3379621cffc0fe32c32bf231926857f4bd`. `git diff d19b16f2c76 ba47ba33796 -- workers/` is **empty**: the `workers/intel-gateway` tree is still `a52abfb92146eb932b054e061a99e5bf7ccd6378` and every blob id in the table above is unchanged, so the Worker that would be built is byte-identical from either commit. Either full SHA is an acceptable release source, provided the authority, the verifier run and `verify-admission --expect-worker-commit` all name the **same** one, and the clone passed as `--parity-repo` actually contains it (a clone that fetched `main` before the merges lacks `ba47ba33796`). `ba47ba33796` additionally carries the verifier checks of section 5.5. Merging R11 deployed nothing: the showcase Worker still serves the R10 pages until its own protected deployment, and the Worker-parity pins in section 6 are unchanged.

**What is not known and must not be inferred.** The Worker currently live is reported by the operator to carry the first containment (reports, CVE, news, report pages, retired sitemap, tiered health), but it answers `deploy_commit_sha = development`, `deploy_run_id = local` on `/api/health/live`, so **its source commit is not established**. The operator records the live version id before changing anything (section 3, step 2). Until then no document may say which commit is live.

## 2. Build provenance and artifact integrity

`src/build-info.js` compiles `DEPLOY_COMMIT_SHA`, `DEPLOY_RUN_ID` and a provenance object into the bundle; the repository default is `development` / `local` / `repository-default-non-production`, which is exactly what a hand-run deploy leaves behind. `/api/health/live` reports those constants. The Actions workflow that stamped them (`.github/workflows/deploy-worker.yml`, the "generated module" block) is **not** to be used: Actions stay disabled. The protected authority produces the same module by its own step.

1. Start from a clean checkout of the release SHA (`git rev-parse HEAD` equals it; `git status --porcelain` empty). Verify the tree id and the blob ids in section 1.
2. Copy `workers/intel-gateway` to a throwaway build directory. **Never commit the stamped file.**
3. In the throwaway copy only, regenerate `src/build-info.js` with the release SHA (40 hex), a run id that names the authority's own transaction (not `local`), and `source` set to a value that names the protected transaction. Keep the module at or above 1,024 bytes (the integrity contract detects truncation by size) and keep it free of any credential. The canonical template is the generated block in `deploy-worker.yml`.
4. `npm ci` with the committed `package-lock.json`; record the `wrangler` version it resolves (the manifest requires `^4.142.0`).
5. `wrangler deploy --dry-run --env production --outdir <dir>` **twice**. Record the SHA-256 of every file in the output directory. The two digests must match; if they do not, record both and stop (the build is not reproducible and the commit stamp plus tree id are then the only provenance).
6. Deploy **from that same directory with the same lockfile and wrangler version** (wrangler re-bundles; it does not upload a pre-built bundle, so step 5 is the evidence that the same inputs give the same output).
7. Record the Worker **version id** and deployment id returned by Cloudflare, the dry-run digests, the lockfile SHA-256 and the wrangler version in the receipt (section 8).

Acceptance of provenance: `GET /api/health/live` returns `deploy_commit_sha` equal to the release SHA **and** `deploy_run_id` equal to the recorded transaction id. Anything else is a provenance failure even if every route behaves.

## 3. Pre-deployment gates (all must hold; any failure is a STOP)

1. **Authorization on record** naming the exact release SHA, the Worker, the environment and the action. A request in chat, a PR event or a notification is not one.
2. **Rollback target recorded**: the current live version id and its deployment time, captured read-only before any change (section 7).
3. **Binding parity.** The dry-run output for `--env production` must show exactly the bindings below, and they must equal the live Worker's current bindings: no binding added, removed or re-pointed. Any difference is a STOP for the owner, never an edit made on the spot.

   | Kind | Binding | Target (from `[env.production]`) |
   |---|---|---|
   | route | 6 patterns on zone `cyberdudebivash.com` | `intel.cyberdudebivash.com/api/*`, `/reports/*`, `/taxii/*`, `/auth/*`, `/feed.json`, `/latest.json` |
   | KV | `API_KEYS_KV`, `RATE_LIMIT_KV`, `ANALYTICS_KV`, `SECURITY_HUB_KV`, `REVENUE_CRM_KV` | ids in `wrangler.toml` lines 359-377 |
   | R2 | `INTEL_R2`, `REPORTS_R2` | buckets `sentinel-apex-data`, `sentinel-apex-reports` |
   | service | `APEX_MESH` | `cdb-apex-mesh-production` |
   | Durable Objects | `GUMROAD_PROVISIONING_LOCK`, `WATCHDOG_LEDGER`, `WATCHDOG_SCHEDULER` | classes `GumroadProvisioningLock`, `WatchdogLedger`, `WatchdogScheduler`; migration tags `v1-gumroad-provisioning-lock`, `v2-watchdog-ledger`, `v3-watchdog-scheduler` |
   | vars | `GATEWAY_VERSION` 201.0, `SUBSCRIPTION_EXPIRY_ENABLED`, `ENTITLEMENT_ENFORCEMENT_ENABLED`, `ENTITLEMENT_ENFORCEMENT_RESOURCES`, `WATCHDOG_WEBHOOK_DELIVERY_ENABLED`, `AUTH_STRONG_CONSISTENCY_ENABLED`, `RATE_STRONG_CONSISTENCY_ENABLED`, `AUTH_STRONG_CONSISTENCY_CANARY_ENABLED`, `FRESHNESS_GUARD_DISPATCH_ENABLED` ("false"), the public Razorpay key id | `[env.production.vars]` |
   | crons | `*/15 * * * *`, `0 */6 * * *` | declared at the top level of `wrangler.toml`; the dry-run must show the resolved production schedule and it must equal what is live |

   Secrets are not in the file and are **never set, rotated or deleted by this release**. A new or changed Durable Object migration that is not already applied in production is a STOP.
4. **Routes are attached.** The file records that route attachment has failed before for lack of a token permission. The authority confirms all six patterns resolve to this Worker before verification, because `/reports/*`, `/feed.json` and `/latest.json` protect nothing unless they do.
5. **Ordering interlock** (policy 18.5 and the boundary audit PB-4): deploy before the first fresh publication, before or together with R11 (the R10 homepage board calls the Watchdog brief anonymously and renders DEGRADED on a 401; the R11 homepage has no such call), and only after the owner has classified OD-1..OD-4.
6. **Tests at the release SHA**: `node --test` in `workers/intel-gateway` and the restricted-surface suites, run by the authority at that SHA (on `main` today: Worker 1286/1286).

Not permitted in this transaction: any unrestricted or guessed `wrangler` target, `secret put/delete`, a purge-everything, a Worker-parity pin edit, GitHub Actions, a change to a binding.

## 4. Cache purge

Use the targeted inventory in `CACHE_PURGE_INVENTORY_20261210.md` section 3, after the deploy and before verification; "purge everything" is not authorized. Take its section 1 and the correction in #1172 as binding: a cache-busting query string does not discriminate on static Pages paths (the key ignores the query), so verify surviving copies with the unmodified URL and with the cache-status headers, not with a random query.

## 5. Post-deployment verification (anonymous, then authenticated)

Keys come only from protected custody and only through the environment (`CDB_VERIFY_PAID_KEY`, `CDB_VERIFY_UNPAID_KEY`); never a parameter, never chat, never a ticket. An admin secret is not an identity here.

| Step | Command / observation | Required |
|---|---|---|
| 5.1 provenance | `GET /api/health/live` | `deploy_commit_sha` = release SHA, `deploy_run_id` = transaction id |
| 5.2 anonymous | `python3 scripts/restricted_surface_verify.py --out <receipt>` | the 7 restricted routes (including `/api/watchdog/brief`) and the non-existent report page refuse with 401, `no-store`, no wildcard CORS, no shared-cache state; the retired sitemap answers 410; `/api/health` is the public projection. Today the only anonymous failure is the undeployed Watchdog brief; after this release it must be 0 |
| 5.3 unpaid | with `CDB_VERIFY_UNPAID_KEY` | 403 `entitlement_required` on every restricted route |
| 5.4 paid | with `CDB_VERIFY_PAID_KEY` | 200 with the real schema, `private`/`no-store`, on every restricted route |
| 5.5 cross-identity replay | included in 5.4 (merged in `ba47ba33796`, so the verifier checkout must contain it; the verifier requests each URL as paid, then anonymously) | anonymous still 401 and not served by a shared cache |
| 5.6 freshness | paid key, `/api/health` full view | **expected to fail until a fresh generation is published**; a stale 503 is fail-closed behaviour, not a deployment defect. Do not report it as either. |
| 5.7 outside the gateway | the boundary audit section 5 matrix for any route the owner left public | per owner classification |

Verdicts, in the verifier's own words: `ANONYMOUS_BOUNDARY_VERIFIED_ONLY` means paid access was **not** exercised and must not be reported as customer verification; `BOUNDARY_AND_PAID_ACCESS_VERIFIED` with 0 failed and 0 skipped is the acceptance for the gateway. Neither establishes that the intelligence is fresh, that the repository channel is closed (audit F1-F4) or that customers are served.

## 6. Worker-parity pins

Three tests compare the repository's Worker sources to the **deployed** identity pinned in `ops/portable_pipeline/commercial_baseline.py` (`MERGED_COMMIT`, `GIT_TREE`, `WORKER_VERSION`, all still the R10 deployment): `test_this_branchs_worker_sources_equal_the_r10_main_commit_when_the_clone_holds_it`, `test_this_branch_touches_no_worker_commercial_asset_or_route_configuration`, `test_the_gateway_worker_source_used_by_the_gate_is_the_unmodified_r10_source`. They fail on `main` today for exactly this reason. **They are not changed to go green.** Only after section 5.1-5.4 pass does the protected operator supply the new reference: the deployed commit's full SHA, the `workers/intel-gateway` tree id, the Cloudflare version id, and the dry-run digests, recorded in a reviewed follow-up edit. Pins never advance on a deployment that was not verified, and never on a rollback.

## 7. Rollback criteria that never restore public access

Policy section 15 already says a Worker rollback re-exposes the restricted routes and must be the owner's explicit decision. These criteria make that operational.

| Condition | Action |
|---|---|
| 5.2 shows an anonymous 200 on any restricted route | **Incident, not a rollback trigger.** Stop, keep the evidence, fix forward or contain. Do not "undo" into a state with more exposure. |
| Paid customers get 5xx or a wrong schema on a restricted route | Fix forward first. If a rollback is unavoidable, only to a version that has **already been shown to contain the restricted-surface policy** by an anonymous verifier run with 0 failed on its routes (for example the version recorded in section 3 step 2, whose pre-release run refuses the six report/CVE/news routes). The Watchdog brief then returns to its pre-containment behaviour; say so in the incident record. |
| Provenance mismatch (5.1) | Do not accept the release. Redeploy the exact release SHA with a correct stamp; do not advance any pin. |
| Binding drift found before deploy | STOP; the owner decides. Nothing is edited on the spot. |
| A rollback target that predates `659cd79196a` is the only option | Needs the owner's explicit written decision **and** a compensating control first: anonymous requests to the restricted exact paths are blocked at the edge by a rule the authority chooses and the anonymous verifier then confirms (all 401/blocked, none 200) **before** the older code is deployed. If no such control can be confirmed, the answer is fix forward. |

After **any** rollback: run 5.2 at once. `ANONYMOUS_BOUNDARY_VERIFIED_ONLY` with 0 failed is the minimum; anything else is an incident. A rollback never touches pins, bindings, secrets or the R11 pages, and the R11 rollback (staging doc section 11.6) is independent of this one.

## 8. Receipt the protected authority returns

Release SHA; `workers/intel-gateway` tree id; the section 1 blob ids as observed; authorization reference; previous live version id and time; new version id, deployment id and time; wrangler version and `package-lock.json` SHA-256; the two dry-run digests; the binding-parity capture; `/api/health/live` output; the verifier receipts (5.2-5.4); the purge record; the deployment's own account of anything it did not do. Claude does not deploy, purge, hold secrets or advance pins; the repository side ends at this document.

## 9. Open items and owners

| Item | Owner | Exit |
|---|---|---|
| Establish the live version's source (section 1) | protected operator | the live **version id** is recorded in section 11 (read-only, 2026-12-10, between 09:10Z and 09:19Z); the source **commit** is still not established because the version carries no message or tag; operator records it |
| Confirm the six routes attach to this Worker (3.4) | protected operator | read-only confirmation is in section 11; the operator repeats it in the receipt at deploy time |
| Classify OD-1..OD-4 before any fresh publication | owner | decision recorded (policy 18.3, audit PB-4) |
| Execute the deployment | protected authority, under a named authorization | sections 5.1-5.4 pass |
| Advance the Worker-parity pins | protected operator | reviewed follow-up edit after 5.1-5.4 |
| Repository channel (audit F1-F4) | owner | decisions PB-1..PB-6 |

## 10. Live pre-release baseline (anonymous, read-only, 2026-12-10T09:01Z)

Recorded so the before-state exists in the repository before anything changes. These are observations of public responses, not provenance. Nothing was written to production.

| Probe (anonymous GET) | Observed |
|---|---|
| `/api/health/live` | 200, `deploy_commit_sha` = `development`, `deploy_run_id` = `local` (the unstamped repository default) |
| `/api/health` | 503, `reason` = `intelligence_stale`, `intelligence.generated_at` = `2026-12-07T02:19:14Z`, `age_seconds` = 283,318 (about 78.7 hours against the 21,600-second limit), `view` = `public` |
| `/feed.json`, `/latest.json` | 503 `live_intelligence_unavailable`, `items: []`, `no-store` |
| `/reports/index.json` | 401 `restricted_intelligence`, `no-store`, `WWW-Authenticate: Bearer realm="sentinel-apex"` |
| `/api/watchdog/brief` | 503 `intelligence_degraded`, `tier` = `FREE`, `last_authoritative` = `null`: the brief answers an anonymous caller with its degraded body instead of refusing it |
| `/version.json` | 200 static Pages file, `generated_at` = `2026-12-07T01:59:53Z`, `max-age=600` (unrelated to the gateway release) |

**Behavioural fingerprint (an inference, not an identity).** The 401 `restricted_intelligence` body and the tiered `/api/health` view first appear in the source at `659cd79196a`; the `watchdog_brief` restricted route first appears at `b8ab68c9048`. The live responses are consistent with a build from source at or after `659cd79196a` and before `b8ab68c9048`, which matches the operator's account. A build from a modified tree would also match, and this says nothing about the Cloudflare version id. Section 1 still governs: the live version and its source are recorded by the protected operator, read-only, before anything changes.

**What changes when this release is verified** (each is a post-deployment check, not a prediction of success):

- `/api/health/live` reports the release SHA and the transaction id instead of `development` / `local` (5.1).
- `/api/watchdog/brief` anonymous becomes 401 `restricted_intelligence` instead of 503 with a FREE-tier degraded body (5.2). It is the only anonymous verifier failure today.
- The stale state does **not** change. `/api/health`, `/feed.json`, `/latest.json` and the paid Watchdog brief stay fail-closed 503 until a fresh generation is published and verified (5.6); that is the freshness contract working, not a defect of this release.

**Read-only inspection by Claude was limited.** The read-only Cloudflare inspection credential available to the repository-side session returned HTTP 400 `Invalid format for Authorization header` (code 6111) on `user/tokens/verify`, with the proxy overwriting any client-supplied header. The credential is stored in a form Cloudflare rejects, so the version id, deployment history and bindings were **not** read from the Cloudflare API by this side. Section 3 steps 2 and 3 (live version id, binding-parity capture) remain with the protected operator.

## 11. Live Worker identity and binding parity (Cloudflare API, read-only)

Read with a read-only inspection credential (GET requests only) on 2026-12-10 between 09:10Z and 09:19Z. Account and zone identifiers and the names of secret bindings are deliberately not copied into this public repository; the protected authority holds them and captures them in its own receipt.

| Item | Observed |
|---|---|
| Worker | `sentinel-apex-gateway` exists, tagged `cf:environment=production`, handlers `fetch` and `scheduled`, compatibility date `2026-01-01` (equals `wrangler.toml`); `[env.production] name` is the same string, so the deploy target is confirmed by name, not guessed |
| **Live version (rollback anchor)** | **number 415, id `6a5917de-f5dd-44d6-bce6-1e2a2c06687e`, created 2026-12-10T05:48:23Z**, source `wrangler`, no message, no tag; 100% of traffic (deployment `7efb32b4-8519-4c05-8fe9-5d8febadd873`, 05:48:24Z) |
| Previous versions | 414 `e42574e8-fe3f-40fe-9e7b-82478942ad81` (2026-12-10T05:26:54Z, wrangler, no message); 413 `0fe2cf53-5255-4ba7-84e5-3a1ef292c144` (2026-12-05T06:22:29Z); 415 versions exist in total |
| Source commit of the live version | **not established.** Two same-day wrangler uploads without a message or tag, an unstamped build (`development` / `local`), and behaviour consistent with the first containment (section 10). The version metadata does not carry a commit. |
| Routes (zone) | all six gateway routes attach to `sentinel-apex-gateway`: `/api/*`, `/reports/*`, `/taxii/*`, `/auth/*`, `/feed.json`, `/latest.json` (section 3.4 holds). `/api/swarm/*` and `/swarm/*` go to `sentinel-apex-swarm-live`, `/api/v2/billing/*` to `sentinel-revenue-engine`, and the eight R11 commercial pages (`public`, `pricing`, `upgrade`, `get-api-key`, `contact-enterprise`, `login`, `api-key-manager`, `api-docs`) to `cdb-apex-public-showcase`, which exists (created 2026-12-07T17:57:50Z, last modified 2026-12-07T19:34:27Z) |
| Crons | `0 */6 * * *` and `*/15 * * * *`, equal to `[triggers] crons` |
| Bindings declared in `[env.production]` | **21 of 21 present with the identical target**: 5 KV namespaces (ids equal), 2 R2 buckets (`sentinel-apex-data`, `sentinel-apex-reports`), 1 service (`APEX_MESH` to `cdb-apex-mesh-production`), 3 Durable Object classes (`GumroadProvisioningLock`, `WatchdogLedger`, `WatchdogScheduler`) |
| Plain-text variables | 10 declared, 10 live, **0 value differences** (`ENTITLEMENT_ENFORCEMENT_ENABLED` = `true`, `FRESHNESS_GUARD_DISPATCH_ENABLED` = `false`) |
| Secret bindings | 14 present (names are not recorded here and no value is readable through this API). They are not declared in `wrangler.toml` by design; the authority compares them with its custody list. |

**Consequences for the release.**

- Section 3 step 2 (live version id) is satisfied for the baseline: record 415 / `6a5917de-f5dd-44d6-bce6-1e2a2c06687e` as the previous live version and the rollback anchor. Section 7 applies to it: it is the version for which the anonymous verifier run at 08:21Z passed every restricted route except the Watchdog brief, so a rollback to it never re-opens those surfaces (the Watchdog brief returns to its anonymous 503 body).
- Section 3 step 3 (binding parity) shows **no drift** between the repository and production at this moment, so the release is not blocked by a binding difference. A deploy at the release SHA changes code only: `git diff 659cd79196a d19b16f2c76 -- workers/intel-gateway/wrangler.toml` is empty, and the live bindings already equal the declaration, so no binding, route, cron or variable is added or removed. The authority re-captures this immediately before deploying, because the account can change between now and then.
- Still not established, and not inferable from the API: which commit built 415. That belongs to the operator (section 9).

## 12. Critical path from this release to restored customer intelligence

The gateway release is not independent of publication. `verify-admission` requires `--expect-worker-commit`, a full commit "taken by the caller from the production authority's own deployment record; no commit, no VALID" (`ops/portable_pipeline/admission.py`, `verify_admission`), and it proves that the Worker sources used by the gate equal that commit. The live version 415 carries no commit (`development`), so **no admission can be VALID until a stamped deployment exists** and its commit is recorded. Deploying this release with provenance is therefore on the critical path of the first fresh publication, not an optional hardening.

| # | Step | Owner | Entry | Exit evidence |
|---|---|---|---|---|
| 1 | Capture bindings and the live version immediately before deploying | protected authority | section 11 baseline | receipt rows: previous version id, binding capture with 0 drift |
| 2 | Build and deploy the release SHA with a stamped `build-info.js` (sections 2, 3) | protected authority, named authorization | 1 | new version id, deployment id, two equal dry-run digests |
| 3 | Targeted cache purge (section 4) | protected authority | 2 | purge record for each inventory entry |
| 4 | Verify 5.1 to 5.4 (provenance, anonymous, unpaid, paid) | protected authority, with `CDB_VERIFY_*_KEY` from custody | 2, 3 | `deploy_commit_sha` = release SHA; `BOUNDARY_AND_PAID_ACCESS_VERIFIED`, 0 failed, 0 skipped. The stale 503 on health, feed and the paid brief is **expected** here. |
| 5 | Operator checks out the same SHA and produces a candidate (runbook sections 3, 4) | Windows operator | native fixtures and Audit output received | `verify-surfaces`, `verify-serving --require-certification`, `reconcile-archive` all exit 0; admission evidence and reservation |
| 6 | Hand the candidate over and publish (runbook sections 5 to 7) | Windows operator, then protected authority | 4 and 5 | `verify-admission --expect-worker-commit <release SHA> --parity-repo <clone holding it>` exits 0 immediately before the first write |
| 7 | Record and verify (runbook section 8) | protected authority and operator | 6 | `admission-confirm --outcome PUBLISHED`; `verify-published` exit 0 with `--credential-env`; `gateway-probe` and `gateway-diagnose`: all five routes 200, `/api/health` `fresh` under 6 h, served `generated_at` equals the candidate's |
| 8 | Authenticated paid delivery (5.4 again on the fresh data) and owner confirmation | protected authority, owner | 7 | paid 200 with the real schema on every restricted route; the owner confirms entitled customers receive the content (the runbook's own condition for "actual customer delivery") |

**Time constraints that the authority must plan around.** Admission evidence lives 15 minutes by default (`evidence_ttl_minutes`, bounded 1 to 60, also capped by the candidate's own expiry and the Worker's 21,600-second freshness window); a slot reservation lives 30 minutes. The authority therefore has to be ready, with writer exclusion, signing custody and release authorization in place, before the candidate is handed over, and repeats `verify-admission --no-mark` before each further write batch. Step 4 must be finished before step 6; steps 1 to 4 can and should run while the operator is still producing the candidate.

**What this document cannot establish.** The authority's own readiness (writer exclusion, signing custody, resource admission, release authorization) is not visible from the repository and is not claimed. Neither is the state of the Windows host. No customer-visible state has changed as a result of anything in this document.
