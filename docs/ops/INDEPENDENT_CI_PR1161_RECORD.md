# Independent CI — exact-commit record for PR #1161

Status: **NOT CERTIFIED / NOT VERIFIED.** This record reports what the independent runner actually executed in the cloud sandbox. It is evidence,
not a merge approval, and it is not a GitHub status. Nothing here was posted anywhere. Branch protection and PR #1161 were not touched.

Tooling: `ops/independent_ci` (see `INDEPENDENT_CI_CERTIFICATION.md`). Hashes only; the full evidence directories (logs, artifacts) are not committed.

## Subject

| Field | Value |
|---|---|
| Candidate (PR head) | `9444f7fd58b147a089b8c458da4187d1ff3aef77` (`p0/publisher-customer-ready-convergence-20261207`) |
| Base (`origin/main`) | `ff4eeb0ceec74a47b3eb83894d4dfb074ea7183e` |
| Changed files (5) | `.github/workflows/intel-gateway-regression-gate.yml`, `scripts/customer_ready_historical_selection.py`, `scripts/deployment_convergence_validator.py`, `tests/test_convergence_gate_rejections.py`, `tests/test_customer_ready_latest.py` |
| Gates routed (from the **base's** config) | `access_governance`, `gateway_js_sast`, `intel_gateway_regression`, `r2_finops_regression`, `report_generator_regression` |
| Gates not routed | `frontend_integrity`, `p0_eicc_premerge`, `repository_integrity`, `revenue_manual_payment_authority`, `sentinel_branding`, `swarm_live_regression` |
| Runner code under test | frozen export of commit `399ec57ac` (`runner_package.sha256` `e5c07b26ac3562d34552ff9a75f8ae0889f72c0751feda177237edecb4d05005`, 10 files) |
| Toolchain digests | `ci_result` `317a04b1…`, `route_gates` `6291c67a…`, `policy` `4f78ab7d…` |
| Host | Linux 6.18 x86_64, Python 3.13.18, Node 22.23.5, bash 5.2.21, 4 CPU / 16 GB shared (host id `5bce98f73f3ed0c8`) |
| Options | `--timeout-scale 2.0`, secrets scrubbed, no network grants |
| Signing key | **ephemeral, session-only, untrusted** — `key_id` `623208bf2ec903c8c3361bc076bdd0f1`, public key `RuiIhpH48WkryfhATt84CcNcoskQZRIbhWVnkbhpNO4=`. The private half was never written inside the repository and is not part of any bundle. |

## Run 2 — all five gates (aggregate `NOT_CERTIFIED`, exit 20)

| Gate | Result | Steps (executed / passed / failed) | Seconds | Reason |
|---|---|---|---|---|
| `access_governance` | **PASSED** | 14 / 14 / 0 | 9.8 | — |
| `gateway_js_sast` | **PASSED** | 3 / 3 / 0 | 17.2 | — |
| `r2_finops_regression` | **PASSED** | 26 / 26 / 0 | 35.3 | — |
| `intel_gateway_regression` | FAILED | 45 / 44 / 1 | 464.0 | step 21 *Cyber Watchdog safe rollback artifact builds* exited **137** (SIGKILL): the kernel killed it under memory pressure from other workloads sharing the 16 GB sandbox (gates themselves run strictly one after another) — not an assertion failure |
| `report_generator_regression` | FAILED | 5 / 4 / 1 | 18.7 | step 7 *Install browser for P0 customer freshness regressions* exited 1: the Playwright browser download host is blocked by the sandbox egress policy (HTTP 403). **Environmental; not a verdict on the code.** The preinstalled Chromium is a different build from the one the pinned Playwright requires, and the restriction was not bypassed |

| Artifact | SHA-256 |
|---|---|
| `evidence.json` | `d1eede172604d5b85d3017f250dfb48e4b50701541951ab95f8267bb00187e84` |
| `attestation.json` | `6610291d0f1c8fb94b20401a1a4e54de7b4cb06d175b1dc265a44c60447c5172` |
| `SHA256SUMS` | `1a309125f49655172a1f10acecb029650640aa3fbe0335152baa0fe9d49c3655` |

`verify` (with `--expect-commit` / `--expect-base`): signature valid, payload hash ok, **key not in the trust file → `UNTRUSTED`, exit 24**.

## Run 3 — `intel_gateway_regression` alone, nothing else running (aggregate `NOT_VERIFIED`, exit 21)

| Gate | Result | Steps (executed / passed / failed) | Seconds |
|---|---|---|---|
| `intel_gateway_regression` | **PASSED** | 46 / 46 / 0 | 366.2 |

| Artifact | SHA-256 |
|---|---|
| `evidence.json` | `623bea2025358507b49d0572795ed853a79bc80cb619c806df5f2b7579028cff` |
| `attestation.json` | `fa6985937242e7cee032a5a9de2381289bcbbe4be6db55c7f64f17df27682667` |
| `SHA256SUMS` | `db0f6bbb997c133cd8e6c1d3d0e0af938936cd48eb723a0b7107de8884cd2615` |

Same candidate, base, runner package and toolchain digests as run 2. The runner marks the other four required gates `cancelled` and `PARTIAL_RUN`, and
`verify` returns **`INVALID`, exit 23** because four required gates are absent from the attestation. That is the intended behaviour: a one-gate rerun can
corroborate a gate, but can never be presented as the certification of the change.

## Run 1 — superseded

An earlier run (evidence `71caddc284718582815f4ba0e26bfe7edc7603b3d92e67cd24d6a311fe59bc42`) used an earlier runner and failed for **runner defects, not
candidate defects**: the sandbox checkout had no `origin` remote (`gateway_js_sast` could not diff against its base) and the pinned commit referenced by
step 21 (`6ac0385d…`) was not in the shallow clone. Both are fixed (the sandbox now sets `origin` to the local repository; the pinned commit was fetched),
with regression tests. Run 1 must not be cited as evidence about PR #1161.

## What this does and does not establish

* Four of the five required gates have a PASSED result on the exact candidate commit (three in run 2, `intel_gateway_regression` in run 3). That is
  **TESTED in the cloud sandbox** — not production verified, not certified, and not trusted (no key is in `config/independent_ci_trust.json`).
* `report_generator_regression` has **no verdict** for this commit. It needs a host that can download the pinned browser. Run it on the Windows host
  (command below). Until then the change is `NOT_VERIFIED`, never "passed".
* Findings the owner should read before deciding anything about #1161:
  1. **The PR edits its own gate.** `.github/workflows/intel-gateway-regression-gate.yml` changed (base `860787d0…` → candidate `77a2c8ce…`). The runner executes the
     candidate's definition verbatim but records `GATE_DEFINITION_MODIFIED:intel_gateway_regression`; the aggregate carries it as a caveat. A reviewer should
     read that workflow diff on its own.
  2. **Gate steps rewrite tracked files.** The `intel_gateway_regression` gate left eight tracked files modified in its checkout
     (`docs/p0_721/examples/*.html` ×2, `scripts/encoding_validator.py`, `scripts/generate_intel_reports.py`, `scripts/snapshot_manager.py`, and three
     `workers/intel-gateway/src/__tests__/*.test.js`). The runner records these as mutations and resets between gates, so they cannot leak into the next
     gate or into the attestation — but a gate that rewrites source files is not hermetic and is worth a separate hygiene ticket.
  3. The 137 in run 2 shows the gateway suite is memory-hungry when the host is shared; run alone (run 3) it passed in about 6 minutes on the same 16 GB sandbox.

## Reproduce (any host with git, Python 3.11+, Node 22, bash and network)

```bash
cd <repo>
git fetch origin p0/publisher-customer-ready-convergence-20261207 main
python ops/independent_ci/launch.py keygen --out ~/.cdb-keys/ci.pem          # keep OUTSIDE the repository
python ops/independent_ci/launch.py certify --repo . \
    --candidate origin/p0/publisher-customer-ready-convergence-20261207 --base origin/main \
    --out ./ci-evidence --signing-key ~/.cdb-keys/ci.pem
python ops/independent_ci/launch.py verify --attestation ./ci-evidence/attestation.json --evidence-dir ./ci-evidence \
    --repo . --expect-commit 9444f7fd58b147a089b8c458da4187d1ff3aef77 --trusted-key <base64 public key printed by keygen>
```

A result only counts when `verify` exits 0 with the owner's own key. `--trusted-key` trusts a key for that call only; making a key permanent is the
owner's edit to `config/independent_ci_trust.json`.
