# Cloudflare read-only FinOps evidence request (bounded current-generation read)

Status: **NOT OBTAINED.** The repository-side session that prepared this had no Cloudflare credential and no network route to
Cloudflare (environment `network.type = limited`, `allowed_hosts = []`, no network secrets, no environment variables), so no
live figure was read, estimated or invented. Everything below the line "What the owner must supply" is a request, not a result.
Nothing here creates, rotates, edits or deletes a token, changes billing, writes to production, or touches GitHub Actions.

## The operation being admitted

| Bound | Value |
|---|---|
| Bucket | `sentinel-apex-data` |
| Approved object keys | 8 (exact keys; wildcards, `..` and absolute paths are refused) |
| R2 object GETs | at most 16, no retries |
| Aggregate response bodies | at most 294 MiB (308,281,344 bytes) |
| Credential verification reads | 1 (must be a **Class B** operation, e.g. `HeadObject`/`HeadBucket`; a `List*` call is Class A) |
| Public endpoint GETs | 6 |
| Production writes / additional expenditure | 0 / 0 |
| Generation | `2026-12-07T02:19:14Z`, only if still current |
| Conditional maximum expiry | `2026-12-07T08:19:14Z` (generation + 6 h, the public freshness contract) |

## What the repository already knows (context, not evidence)

* One Cloudflare account serves ten platforms; the repo's gate is `STRICT_ZERO_CLOUDFLARE_OVERAGE`
  (`config/cloudflare_shared_account_zero_overage.json`, evaluated by `ops/cloudflare_shared_account_release_gate.py`): 29 metered
  products, 20 % of every allowance held in reserve, snapshot and usage telemetry no older than 360 minutes, unknown = blocked.
* This account has exceeded R2 included allowances before (`docs/P0_R2_COST_CONTAINMENT.md`: 3,004,147 Class A operations in one cycle,
  $18.00 Class A charge, $27.31 invoice). That is **historical**; it says remaining allowance cannot be assumed. Whether the
  current cycle already carries usage overage is one of the questions only the dashboard answers.
* The gateway Worker has Cloudflare-side cron triggers (`*/15 * * * *`, `0 */6 * * *`, `workers/intel-gateway/wrangler.toml`)
  and many KV/R2 bindings, so concurrent workload is not zero, and a public GET can cost more than one Cloudflare operation
  (the Worker references `RATE_LIMIT_KV` 32 times in `src/index.js`). The per-GET worst case is therefore a required plan input with
  no default.
* R2 egress is not billed, but Infrequent Access storage has no included allowance and charges retrieval, so any approved key in
  Infrequent Access makes the read billable and the evaluator refuses it. (Check the live R2 pricing page at observation time.)
* A read-only R2 object token cannot see billing or account analytics, and R2 offers no IAM-style introspection through the S3 API.
  Items 1 to 6 below therefore come from the dashboard (or from an analytics-capable token that already exists); item 7 comes from
  the token's dashboard row. A token with Account Analytics Read is "T4, optional" in `docs/ops/CLOUDFLARE_BACKUP_CREDENTIALS.md`
  and is not known to exist; this request does not ask anyone to create it.

## What the owner must supply (dashboard pages; labels drift, confirm on screen)

Record each value with the time you read it and export or screenshot the page. Never copy a token value anywhere.

| # | Evidence | Where |
|---|---|---|
| 1 | Current account plan; billing period start and end | Manage Account, Billing: Subscriptions and Billable Usage |
| 2 | Account-wide R2 Class A and Class B used this period | Billing: Billable Usage (R2) and R2 overview metrics |
| 3 | Remaining included operations: the plan's included figure for each metric and whether any overage is already billed | Billing: Billable Usage and the subscription's included amounts (do not use remembered free-tier numbers) |
| 4 | R2 storage used and storage class: bucket default storage class, and the storage class on each of the 8 approved key detail pages | R2, `sentinel-apex-data`: Settings and each object's details |
| 5 | Concurrent workload: usage so far plus the forecast for all ten platforms until reset (daily series, cron-driven Workers included) | R2 metrics, Workers & Pages analytics, KV metrics, D1/Durable Objects/Queues/Workflows/Pages usage |
| 6 | Workers requests and CPU, KV reads/writes/lists/deletes and storage, plus the remaining products in the 29-metric list | Workers & Pages overview, KV namespace metrics (sum every namespace), Billable Usage |
| 7 | The existing read-only credential, for this account and this bucket only: token name, permission names exactly as shown, bucket scope, account scope, expiry, IP filter, write capability (must be none), and a statement that it is not the publisher's or the verifier's token | R2, Manage R2 API tokens (view the row only; do not Roll, Edit or Delete) and Manage Account, Audit Log (no token created or changed since) |
| 8 | Observation time (`as_of_utc`), each metric's "data through" time (`usage_measured_through_utc`), and a SHA-256 for every exported file | the CLI computes the digests: pass each export with `--artifact` |

## How the evidence is turned into a decision (offline, no credentials)

```bash
python3 ops/portable_pipeline/launch.py finops-request --plan <plan.json> > request.json
```

`<plan.json>` starts from `config/finops/current_generation_read_plan.example.json`. The shipped example is **intentionally
invalid**: the eight approved keys and the Worker's per-GET worst case (`per_public_get_worst_case`) are not in the repository and
must be pinned by their owners. `request.json` holds the exact increment each metric must carry and an `evidence_template` whose
blanks are the dashboard numbers.

```bash
python3 ops/portable_pipeline/launch.py finops-evaluate --plan <plan.json> --evidence <filled.json> \
    --current-generation <generation the exporter would read now> --artifact <export1> --artifact <export2>
```

Exit codes: `0` conditional allow pending reviewer receipt, `4` insufficient evidence, `11` denied (HOLD), `2` invalid plan. The
decision JSON always has `admitted: false` and `requires_reviewer_receipt: true`.

The evaluator denies when: any key is Infrequent Access; any declared increment is below the operation's worst case; the account is
already in usage overage or projected to be; any of the 29 metrics would leave the 80 % envelope; the snapshot or telemetry is older
than 360 minutes; the approved generation is no longer current; the plan has expired or its expiry exceeds generation + 6 h; or the
credential block is not a dedicated, bucket-scoped, account-scoped, read-only token that outlives the receipt, or contains anything
shaped like a secret value.

## Approval mechanism (what is and is not available)

* The contract named `CURRENT_GENERATION_READ_FINOPS` is **not in this repository** (searched). It belongs to the protected
  runtime. Its owner must supply the receipt schema, the signature scheme and the authorised reviewer identity. `receipt_skeleton`
  in the decision binds the plan, evidence and decision by SHA-256 together with the generation and the effective expiry, and
  leaves `reviewer_receipt.status = NOT_ISSUED`. This repository does not and must not issue it.
* The existing repository mechanism for the same kind of act is the owner-reviewed account attestation
  (`owner_verified: true` inside the evidence record, consumed by `certify`, renewed per run, never logged).
* A conditional allow is a qualified statement about one reviewed snapshot. Cloudflare has no hard spending cap; traffic after
  the snapshot is not covered, and the receipt must not outlive `effective_expires_at_utc`.
