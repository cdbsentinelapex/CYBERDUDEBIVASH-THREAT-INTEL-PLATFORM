"""Customer-security and commercial non-regression for the recovery work: a traceability matrix whose every row EXECUTES the platform's own Worker tests (real Node, real Worker modules) and
a repository-level proof that this change set cannot have touched the protected R10 commercial baseline or any Worker.

What this proves and what it does not (kept explicit, because a green matrix is not a production acceptance):

* Each checklist item below is mapped to named tests in ``workers/intel-gateway/src/__tests__``. They are run here with ``node --test`` and each named test must exist AND pass; deleting, renaming or
  weakening one of them fails this file. The Worker modules and their mocks (in-memory KV/R2 stubs) are the platform's own; none of them is a production system.
* It does NOT prove behaviour of the deployed Worker, the ``cdb-apex-public-showcase`` Worker (its source is not in this repository), real browser sessions, real payments or the live homepage.
  Those remain owner acceptance gates on the Windows host. Homepage aliases, the absence of a broad rewrite and login/account route distinctness belong to that Worker and are covered here only by
  proving that nothing in this branch touched it (see ``test_this_branch_touches_no_worker_commercial_asset_or_route_configuration``).
"""
from __future__ import annotations

import re
import shutil
import subprocess
from pathlib import Path
from typing import Dict, List, Tuple

import pytest

from tests.pp_support import REPO

from portable_pipeline import commercial_baseline as CB

NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="Node.js is required to execute the real Worker tests")
GATEWAY = REPO / "workers" / "intel-gateway"
TESTS = GATEWAY / "src" / "__tests__"
R10_MAIN = CB.MERGED_COMMIT

#: checklist item -> [(Worker test file, exact test name)]
MATRIX: Dict[str, List[Tuple[str, str]]] = {
    "anonymous callers cannot read premium fields or paid surfaces": [
        ("public-latest-premium-boundary.test.js", "never exposes premium field names even when FREE masking inserts a locked AI teaser and null bundle"),
        ("public-latest-premium-boundary.test.js", "Worker FREE latest route and regional cache validator actually use the last-mile field boundary"),
        ("free-tier-ioc-entitlement.test.js", "router: no anonymous surface returns a withheld IOC value"),
        ("ai-threat-feed.test.js", "VDP TI-03: Copilot router denies anonymous, spoofed, invalid, FREE; admits synthetic PRO without LLM calls"),
        ("watchdog-e2e.test.js", "P0 TLP gate: restricted and unlabeled R2 feeds deny anonymous AND paid access"),
        ("restricted-surface-od1-od4.test.js", "every OD route refuses anonymous, unpaid, invalid, expired and admin-secret-only callers, with no content and no wildcard CORS"),
    ],
    "invalid and revoked credentials are rejected and reveal nothing": [
        ("subscription-lifecycle.test.js", "a revoked key is rejected even when the subscription record is active, past_due or legacy"),
        ("apex-mesh-boundary.test.js", "strongly revoked API key is rejected before Mesh admission"),
        ("key-redemption.test.js", "route: an expired link, a revoked or deleted key, and an unknown token reveal nothing"),
        ("last-verified-snapshot.test.js", "[e2e] the response is identical for every caller: anonymous, PRO key, and a bogus key"),
        ("canonical-entitlement-tier.test.js", "rejects invalid entitlement tier __proto__"),
        ("auth-validity-vs-freshness.test.js", "invalid tier null must never grant a gateway entitlement"),
        ("customer-cache-isolation.test.mjs", "P0 customer cache isolation: refused anonymous, then PRO, then invalid, then anonymous again (paid-only latest.json)"),
    ],
    "expired and cancelled subscriptions lose paid access": [
        ("subscription-lifecycle.test.js", "expires_at check runs before subscription_status check (expired wins as the more specific reason)"),
        ("apex-mesh-boundary.test.js", "cancelled and expired credentials are rejected before mesh admission"),
        ("watchdog-policy.test.js", "commercial states: expired, cancelled, refunded, suspended, revoked all lose paid Watchdog"),
        ("watchdog-scheduler.test.js", "an expired or FREE-downgraded subject is dropped, not evaluated"),
        ("razorpay-webhook-subscription-guard.test.js", "payment.captured for a subscription charge provisions nothing in the gateway"),
    ],
    "tenants and customers are isolated from each other": [
        ("mssp-tenants.test.js", "isolation: tenant A is invisible and unusable for customer B"),
        ("mssp-tenants.test.js", "signed generic JWT with forged MSSP tenant claims cannot bypass per-key grant enforcement"),
        ("mssp-tenants.test.js", "membership store unavailable: tenant access fails closed, nothing is created"),
        ("watchdog-e2e.test.js", "browser auth: expired, wrong audience, missing scope, revoked, CSRF, cross-customer"),
        ("customer-cache-isolation.test.mjs", "P0 customer cache isolation: refused anonymous, then PRO, then invalid, then anonymous again (paid-only latest.json)"),
    ],
    "internal diagnostics and credentials stay private": [
        ("api-extensions.paid-specialists.test.js", "R2 parser failures do not leak internal diagnostics or read anonymous source"),
        ("credential-response-cache-security.test.mjs", "P0 real router: issuance, rotation, validation and denied admin response are private"),
        ("credential-response-cache-security.test.mjs", "P0 successful authenticated latest aliases explicitly private"),
        ("operator-plane-metering.test.js", "negative controls: missing or wrong operator secret is still metered as anonymous FREE traffic"),
        ("account-usage.test.js", "the raw credential never appears anywhere in the response"),
    ],
    # OD-1..OD-4 (restricted-surface-policy 1.2.0): the keyless FREE *feed projection* is withdrawn by the owner's paid-only classification.
    # What the Community contract still guarantees is the keyless FREE tier itself, the public commercial/onboarding surface and metering of anonymous callers.
    "the Community (FREE, keyless) commercial contract is preserved; intelligence feeds are paid-only (OD-1..OD-4)": [
        ("commercial-contract-runtime.test.js", "anonymous callers still get the FREE tier without a key"),
        ("commercial-contract-runtime.test.js", "POST /api/keys/free answers 410 Gone and issues no API key"),
        ("ai-threat-feed.test.js", "router: offer stays public; live and health are paid-only (OD-1..OD-4), PRO reads the full projection"),
        ("restricted-surface-od1-od4.test.js", "commercial acquisition, onboarding and truthful status routes stay public"),
        ("operator-plane-metering.test.js", "negative control: an exhausted FREE daily quota still denies anonymous and wrong-secret calls"),
    ],
    "the gateway still fails closed on stale, restricted or unverified intelligence (no weakened freshness/TLP control)": [
        ("feed-free-tier-memo.test.js", "[behavior] a stale feed is refused (503) for the paid caller and never served from any memo; anonymous learns nothing"),
        ("feed-free-tier-memo.test.js", "[behavior] a TLP-restricted document is refused and is not memoized"),
        ("p0-r2-readonly-feed-diagnostic.test.js", "nested RED under outer CLEAR never passes"),
        ("p0-r2-readonly-feed-diagnostic.test.js", "explicit denied label cannot be certified as public: TLP:AMBER"),
        ("p0-r2-readonly-feed-diagnostic.test.js", "missing or invalid timestamp blocks even CLEAR objects"),
        ("auth-validity-vs-freshness.test.js", "valid credential + stale feed -> valid=true, /api/health 503"),
        ("health-freshness-contract.test.js", "JS contract constants equal config/public_freshness_contract.json"),
        ("health-freshness-contract.test.js", "shared vector boundary_one_second_over -> stale"),
        ("last-verified-snapshot.test.js", "a valid but expired publication is served as STALE reference data, never as live"),
    ],
}

_TAP = re.compile(r"^(not ok|ok) \d+ - (.*)$", re.M)
_RESULTS: Dict[str, Dict[str, bool]] = {}


def results_for(name: str) -> Dict[str, bool]:
    if name not in _RESULTS:
        p = subprocess.run([NODE, "--test", "--test-reporter=tap", str(TESTS / name)], cwd=str(GATEWAY), capture_output=True, text=True, timeout=240)
        _RESULTS[name] = {m.group(2).strip(): m.group(1) == "ok" for m in _TAP.finditer(p.stdout)}
    return _RESULTS[name]


def test_the_matrix_covers_every_checklist_item_with_at_least_four_mapped_tests_except_the_narrow_ones():
    assert len(MATRIX) == 7 and all(len(v) >= 4 for v in MATRIX.values())
    for rows in MATRIX.values():
        assert len({r for r in rows}) == len(rows)                                                  # no row counted twice
        assert all((TESTS / f).is_file() for f, _ in rows)


@needs_node
@pytest.mark.parametrize("item", sorted(MATRIX))
def test_every_mapped_worker_test_exists_and_passes_under_real_node(item):
    missing, failing = [], []
    for fname, name in MATRIX[item]:
        res = results_for(fname)
        if name not in res:
            missing.append((fname, name))
        elif not res[name]:
            failing.append((fname, name))
    assert not missing, f"{item}: the mapped Worker test no longer exists (renamed or removed?): {missing}"
    assert not failing, f"{item}: a mapped Worker test FAILS: {failing}"


# --------------------------------------------------------------------------------------------------------------------------- R10 and the Workers are untouched
def test_the_eight_r10_assets_are_byte_identical_to_the_owner_approved_blobs_at_head():
    rep = CB.check_commit(REPO, "HEAD", require_all=True)
    assert rep["ok"] is True and rep["violations"] == [] and rep["absent"] == [] and rep["checked"] == 8 and rep["published"] is False
    assert sorted(CB.APPROVED) == sorted(["public.html", "pricing.html", "get-api-key.html", "contact-enterprise.html", "upgrade.html", "login.html", "api-key-manager.html", "api-docs.html"])
    for rel, blob in CB.APPROVED.items():                                                         # independent of the module's own comparison: ask git for the blob id
        got = subprocess.run(["git", "rev-parse", f"HEAD:{rel}"], cwd=REPO, capture_output=True, text=True, check=True).stdout.strip()
        assert got == blob, rel


def test_this_branch_touches_no_worker_commercial_asset_or_route_configuration():
    have = subprocess.run(["git", "cat-file", "-e", f"{R10_MAIN}^{{commit}}"], cwd=REPO, capture_output=True)
    if have.returncode != 0:
        pytest.skip("the R10 main commit is not present in this clone (shallow history): the diff cannot be computed")
    anc = subprocess.run(["git", "merge-base", "--is-ancestor", R10_MAIN, "HEAD"], cwd=REPO, capture_output=True)
    assert anc.returncode == 0, "HEAD must contain R10 main (the branch is R10-integrated)"
    changed = subprocess.run(["git", "diff", "--name-only", R10_MAIN, "HEAD"], cwd=REPO, capture_output=True, text=True, check=True).stdout.split()
    assert changed, "expected the recovery work to appear in the diff"
    protected = [p for p in changed if p.startswith("workers/") or p in CB.APPROVED or re.fullmatch(r"[^/]+\.html", p) or p in ("_headers", "_redirects", "CNAME", "wrangler.toml")
                 or p.endswith("wrangler.toml") or p in ("config/pricing.json", "config/commercial-contract.json", "config/subscription_tiers.json", "config/cors_public_wildcard_allowlist.json")]
    assert protected == [], f"the recovery branch must not touch a Worker, a customer-facing page or commercial configuration: {protected}"
    allowed = ("ops/portable_pipeline/", "ops/independent_ci/", "tests/", "docs/ops/", "config/portable_pipeline", "config/workflow_execution_registry.json", "config/independent_ci_trust.json",
               "config/finops/", ".github/workflows/", ".gitignore",
               # The recovery work completes the EXISTING local factory (jobs, process containment, scheduler registration). Neither directory is a Worker,
               # a customer-facing page or commercial configuration: the `protected` assertion above still covers those and is unchanged.
               "ops/local_factory/", "config/factory/",
               # Owner-approved 2026-12-08: the capability-registry classification of two R10 pages (`public.html`, `get-api-key.html`) that the publisher's
               # STAGE 3.92c/3.92d gate rejects on main. Exactly these two data/script files; the pages themselves stay byte-identical (checked above).
               "scripts/build_capability_registry.py", "data/quality/frontend_capability_registry.json",
               # Owner-directed 2026-12-08 ("go ahead with the provenance work"; mandate P0-B: source-native provenance in primary ingestion, with a bounded
               # re-fetch for records that pre-date it). Exactly these four ingestion/evidence files - none is a Worker, a customer-facing page or commercial
               # configuration, and the `protected` assertion above is unchanged.
               "agent/p0_r39_evidence.py", "agent/p0_provenance_upgrade.py", "scripts/true_intel_ingestor.py", "scripts/bounded_rss_fetch.py",
               # Owner-directed 2026-12-09 (CDB-GPEC-001 directive P0-H: "step 181 deterministic across filesystems"). Exactly this one script, changed only in
               # its convergence-evidence lookup (`_locate_score_file`); it is not a Worker, a customer-facing page or commercial configuration, the
               # `protected` assertion above is unchanged, and the gate's hard-fail verdict on real evidence is pinned by tests/test_p0_release_governance_convergence_truth.py.
               "scripts/global_release_orchestrator.py",
               # Owner-directed 2026-12-09 (CDB-SAP-P0-R11-FINAL-EXECUTION, finding F8): the R11 commercial STAGING area and its deterministic builder. They are
               # candidates only (status STAGED_NOT_DEPLOYED, never served, not one of the eight protected root assets - checked above), so they cannot alter R10.
               # Promotion remains a separate reviewed edit of commercial_baseline.APPROVED. The `protected` assertion above is unchanged.
               "commercial/r11/", "scripts/build_r11_commercial.py")
    stray = [p for p in changed if not p.startswith(allowed)]
    assert stray == [], f"unexpected files in the recovery diff: {stray}"


def test_no_changed_file_defines_or_references_the_showcase_worker_rule_or_its_route_set_except_the_read_only_baseline_guard():
    changed = subprocess.run(["git", "diff", "--name-only", R10_MAIN, "HEAD"], cwd=REPO, capture_output=True, text=True).stdout.split()
    if not changed:
        pytest.skip("diff unavailable")
    # Files that NAME the protected Worker only to protect it (a read-only baseline guard, tests that assert it is untouched, and the prohibition lists of the operator documents). None defines its rules, routes or deployment.
    allowed_mentions = {"ops/portable_pipeline/commercial_baseline.py", "tests/test_portable_commercial_baseline.py", "tests/test_portable_commercial_security.py", "docs/ops/PORTABLE_PIPELINE_CODEX_HANDOFF.md",
                        "docs/ops/CODEX_EXECUTION_PROMPT.md", "docs/ops/GATEWAY_RECOVERY_EVIDENCE_MATRIX.md", "tests/test_portable_runbook.py"}
    for rel in changed:
        p = REPO / rel
        if not p.is_file() or rel in allowed_mentions:
            continue
        txt = p.read_text(encoding="utf-8", errors="replace")
        assert "cdb-apex-public-showcase" not in txt and "CDB-APEX-PUBLIC-HOMEPAGE" not in txt, rel


def test_the_gateway_worker_source_used_by_the_gate_is_the_unmodified_r10_source():
    """The serving gate imports the Worker's modules; the recovery work must judge the deployed code, never a modified copy."""
    for rel in ("workers/intel-gateway/src/freshness-contract.js", "workers/intel-gateway/src/stale-feed-policy.js", "workers/intel-gateway/src/index.js"):
        r = subprocess.run(["git", "diff", "--quiet", R10_MAIN, "HEAD", "--", rel], cwd=REPO)
        assert r.returncode in (0, 1)
        if subprocess.run(["git", "cat-file", "-e", f"{R10_MAIN}^{{commit}}"], cwd=REPO, capture_output=True).returncode == 0:
            assert r.returncode == 0, f"{rel} differs from R10 main"
