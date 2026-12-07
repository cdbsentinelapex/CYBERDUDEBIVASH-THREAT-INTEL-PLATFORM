# Independent CI certification (no GitHub Actions)

Owner of this document: Claude Code (repository side). Owner of key custody, branch protection and merge authority: the account owner (and, for the
host that runs it, Codex). Status labels follow `AGENTS.md`: IMPLEMENTED / TESTED / DEPLOYED / PRODUCTION VERIFIED are reported separately.

| Item | IMPLEMENTED | TESTED (cloud, offline) | TESTED on the owner host | DEPLOYED | PRODUCTION VERIFIED |
|---|---|---|---|---|---|
| `ops/independent_ci` runner, evidence and Ed25519 attestation | yes | yes (see section 9) | **no** | no | no |
| Exact-commit run of the five PR #1161 gates | yes | **partial** — see `INDEPENDENT_CI_PR1161_RECORD.md` (three gates PASSED in the combined run, a fourth PASSED when rerun alone after an OOM kill, and the fifth has no verdict because its browser download is blocked in the cloud; the aggregate is NOT_CERTIFIED and the attestation is UNTRUSTED; nothing was hidden) | **no** | no | no |
| Trusted signing key / trust-file entry | n/a | n/a | **not done — owner action** | no | no |
| Branch-protection / merge gating on the attestation | n/a | n/a | **not done — owner decision, intentionally untouched** | no | no |

Nothing here creates a GitHub status check, posts to GitHub, pushes, merges or changes branch protection. Every result JSON carries `"published": false`.

## 1. What it does

`python3 ops/independent_ci/launch.py certify --candidate <ref|sha> --base <ref|sha> --out <new dir> --signing-key <pem>` certifies one candidate commit
against one target baseline **without GitHub Actions**:

1. **Routing** comes from the BASE's `config/ci_gates.json`, evaluated by the repository's own `ops/ci/route_gates.py` (reused, not copied). If the changed
   file list is unknown the router fails open (all gates required) and the attestation carries the caveat `ROUTER_FAIL_OPEN`.
2. **Gate definitions** (`.github/workflows/<gate>.yml`) come from the CANDIDATE's git objects. A gate whose workflow file the candidate modified is run, but
   the attestation carries `GATE_DEFINITION_MODIFIED:<gate>` (a candidate must not be able to certify itself with a weakened gate; callers may
   `--forbid-caveat` it).
3. **Execution**: every `run:` block runs verbatim under `bash`, in a clean exact-commit checkout that is hard-reset between gates, with a scrubbed
   environment (allow-list + fixed values), **no secrets**, a per-job virtualenv on the declared Python minor, process-group timeouts, step-log caps and
   post-run mutation detection. `origin` in the checkout is the LOCAL source repository, so `git fetch --depth=1 origin <sha>` resolves from local objects
   and never reaches the network. Only `pip`/`npm` install steps receive the proxy/CA variables listed in the policy.
4. **Verdict** is aggregated by the repository's own `ops/ci/ci_result.py::evaluate` (the same rule as the required "CI result" check). A gate is PASSED
   only if every executed step passed; anything the runner cannot do with certainty is `NOT_VERIFIED`, never a pass.
5. **Evidence and attestation**: `evidence.json` (per gate/job/step results, log and artifact SHA-256, dependency inventory, toolchain and runner-package
   digest, environment) + `attestation.json` (Ed25519, domain-separated) + `SHA256SUMS`, bound to candidate commit and tree, baseline commit and tree,
   gate-definition hashes, the evidence digest, the timeout scale and the validity window (default 168 h).

## 2. Fail-closed rules (each one is covered by a mutation-verified test)

Skipped or failed mandatory gate · gate subset (`--gate`) · unsupported action / expression / shell / matrix / container · timeout · log overflow ·
missing declared artifact · candidate or baseline ref moving during the run (`CANDIDATE_DRIFT`) · checkout mutated outside the gate's declared outputs ·
failure-notification jobs that need secrets (reported informationally, never run) · unsigned evidence · invalid or expired signature · **empty trust store**
(every signature is `UNTRUSTED` until the owner adds a key) · gate set recomputed at verify time differing from the attested one · evidence files differing
from their recorded digests.

## 3. Commands

```bash
# 1. What would run? (offline; touches nothing)
python3 ops/independent_ci/launch.py plan --repo . --candidate origin/<pr-branch> --base origin/main

# 2. One-time, owner host: create a signing key OUTSIDE the repository (the private key never enters git, logs or evidence)
python3 ops/independent_ci/launch.py keygen --out /secure/location/cdb-ci-signing

# 3. Certify (default timeouts are the gates' own; --timeout-scale 1.0-3.0 is recorded in the attestation)
python3 ops/independent_ci/launch.py certify --repo . --candidate origin/<pr-branch> --base origin/main \
    --out /var/cdb/ci-evidence/<sha12> --signing-key /secure/location/cdb-ci-signing.pem --work-dir /var/cdb/ci-work

# 4. Verify (anyone, offline). Exit 0 only for CERTIFIED + trusted key; the exact commit/base are checked when given
python3 ops/independent_ci/launch.py verify --attestation /var/cdb/ci-evidence/<sha12>/attestation.json \
    --repo . --evidence-dir /var/cdb/ci-evidence/<sha12> --expect-commit <full sha> --expect-base <full sha> \
    --forbid-caveat GATE_DEFINITION_MODIFIED
```

`verify` trusts only keys listed in `config/independent_ci_trust.json` (ships with `"keys": []`). `--trusted-key <base64 public key>` trusts a key for one call
only (for review). Adding a key to the trust file is the owner's act and a normal reviewed commit.

## 4. Exit codes (`ops/independent_ci/exitcodes.py`)

| Code | Name | Meaning |
|---|---|---|
| 0 | OK | CERTIFIED, signature valid, key trusted |
| 1 | INTERNAL | defect in the runner itself |
| 2 | USAGE | bad arguments (e.g. no `--signing-key` and no `--no-sign`) |
| 20 | NOT_CERTIFIED | a gate failed, or the aggregate verdict is not CERTIFIED |
| 21 | NOT_VERIFIED | a gate could not be proven (unsupported construct, timeout, missing evidence, subset run) |
| 22 | CANDIDATE_DRIFT | the candidate/baseline moved, or the checkout drifted, during the run |
| 23 | ATTESTATION_INVALID | signature, digest, validity window or recomputed gate-set mismatch |
| 24 | ATTESTATION_UNTRUSTED | cryptographically valid, but the key is not in the trust store |
| 25 | UNSUPPORTED_HOST | native Windows (gates are bash scripts): run under WSL2 or Linux |

## 5. Schemas

* `cdb_independent_ci_evidence/1` — `evidence.json`: `schema, candidate_commit, target_baseline_commit, event, routing, required_gates, changed_files, gates[], aggregate, toolchain, environment, generated_at`.
  Each gate: `gate, status (PASSED|FAILED|NOT_VERIFIED|NOT_RUN), workflow_sha256, base_workflow_sha256, definition_changed, jobs[], artifacts[], problems[], mutation_count, counts`.
  Each step: `index, name, kind, status (PASSED|FAILED|TIMEOUT|UNSUPPORTED|ERROR|LOG_LIMIT|SKIPPED|SETUP_REPLACED|ARTIFACT_RECORDED), exit_code, duration_s, command_sha256, log, log_sha256, log_bytes, redactions`.
* `cdb_independent_ci_statement/1` — the signed payload (subject commit/tree/base, routing, per-gate summaries, aggregate, run limits, environment, toolchain, validity window, evidence digests).
* `cdb_independent_ci_attestation/1` — envelope: `payload`, `payload_sha256`, `signature`, `key_id`, `public_key`.

## 6. Key custody and trust (owner actions — not performed here)

* The session that built this runner used an **ephemeral key that exists only in a scratch directory and is not trusted anywhere**. It proves the machinery
  works; it certifies nothing. Do not add it to the trust file.
* To make attestations binding: the owner (or the protected runtime) generates a key on the host that runs the certifications, keeps the private key outside the
  repository, and adds the public key (`key_id`, base64 public key, optional validity window) to `config/independent_ci_trust.json` in a reviewed commit.
* Branch protection, merge queues and any status check remain the owner's decision; this tool deliberately does not post or simulate GitHub statuses.

## 7. Requirements on the host

Linux or WSL2 (bash, `git` ≥ 2.30, process groups), Python 3.11+ (3.12 for gates that declare it; the runner finds the declared minor or reports NOT_VERIFIED),
Node 22 for the gateway gates, `cryptography >= 42` for the runner itself, ~3.5 GB scratch per run, and — for gates that install dependencies or browsers —
outbound HTTPS to the package registries and the Playwright download host. A repository with **full history** (or the pinned commits the gates fetch, e.g.
`6ac0385d658035ec53b98b5476dbc7af30887426` for the Cyber Watchdog safe-rollback build) is required: a shallow clone makes those steps fail honestly.
Do not run two certifications in memory-constrained containers at the same time as other heavy jobs: a SIGKILL (exit 137) is reported as FAILED.

## 8. Known limits (all fail closed)

* No GitHub-hosted services: `actions/cache`, artifact upload to GitHub, `GITHUB_TOKEN` API calls, OIDC, reusable-workflow `uses:` between jobs, matrix/service/container jobs are `UNSUPPORTED` → NOT_VERIFIED.
* Setup actions (`checkout`, `setup-python`, `setup-node`) are replaced by the exact-commit checkout and the declared-interpreter virtualenv; `upload-artifact` steps are recorded (hashed) not uploaded.
* The expression engine is a strict subset (literals, dotted/indexed lookups, `== != && || !`, status functions); `secrets`, `vars`, `matrix`, `strategy` are refused unless a caller grants named values (used only by the portable pipeline's optional keys).

## 9. Tests

`python3 -m pytest tests/test_independent_ci_expr.py tests/test_independent_ci_runner.py tests/test_independent_ci_attest.py` — 77 tests, all offline, every
repository a throwaway local git repo: expression subset, routing, verbatim execution, scrubbed environment, secret non-exposure, timeouts and process-group
kill, log caps, drift detection, definition-modified caveat, artifact handling, origin-fetch behaviour, named secret grant + redaction, signature/tamper/expiry/
untrusted/unsigned/gate-set cases, CLI contracts.
