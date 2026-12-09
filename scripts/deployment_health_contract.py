#!/usr/bin/env python3
"""
scripts/deployment_health_contract.py
CYBERDUDEBIVASH(R) SENTINEL APEX -- deployment vs. customer-intelligence health contract.

Why this exists (P0, 2026-09-24): after PR #488, /api/health answers HTTP 503
while customer intelligence is stale (the truthful contract). The
post-deploy release gate still required /api/health == 200 as its
"availability" probe, so a healthy Worker deployment failed validation
purely because the feed was stale -- and the only way to turn it green
would have been to make /api/health lie again. That is a contract drift in
the gate, not in the Worker.

This module separates the two questions every health consumer asks:

  1. LIVENESS / DEPLOYMENT AVAILABILITY -- is the new Worker serving?
     Proven by GET /api/health/live: HTTP 200, status "alive",
     service "sentinel-apex", non-empty version. Never data-dependent.

  2. CUSTOMER INTELLIGENCE HEALTH -- is what customers receive fresh?
     Proven by GET /api/health evaluated against the Worker's structured
     contract (workers/intel-gateway/src/freshness-contract.js ->
     evaluatePublicIntelligence):
        200 + status "ok"        + intelligence fresh              -> healthy
        503 + status "degraded"  + reason intelligence_stale       -> degraded
        503 + status "unhealthy" + one machine-readable reason     -> unhealthy
     A 503 is accepted as a VALID DEGRADED STATE only when it carries a
     well-formed SENTINEL body. Anything else -- HTML/Cloudflare error page,
     empty or malformed body, uncaught-exception 5xx, gateway failure,
     wrong service identity, a status/HTTP contradiction, a body that
     disagrees with the canonical freshness classifier, or a public body
     exposing secret/config fields -- is INVALID and fails deployment.

Deployment validation passes on (1) + a structurally valid (2) in any
state. It never certifies customer health: STAGE 5.9.10
(scripts/public_feed_freshness_gate.py) remains the fail-closed release
freshness gate, and `customer_intelligence_healthy` is reported separately
so no consumer can mistake "deployed" for "fresh".

No new threshold: freshness is re-derived with scripts/public_freshness_contract.py
(config/public_freshness_contract.json), the single authority.

CLI: python3 scripts/deployment_health_contract.py [--base-url URL]
  exit 0 = deployment operational (health state printed + GITHUB_OUTPUT)
  exit 1 = deployment NOT operational (liveness failed or health invalid)
Read-only: two GETs, no R2, no KV, no writes to production.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import sys
import time
from urllib.parse import urlsplit
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import public_freshness_contract as contract  # noqa: E402

DEFAULT_BASE = "https://intel.cyberdudebivash.com"
SERVICE_ID = "sentinel-apex"
USER_AGENT = "SENTINEL-APEX-DeployHealthContract/1.0 (+https://intel.cyberdudebivash.com)"
MAX_BODY_BYTES = 256 * 1024  # health bodies are ~1 KB; anything huge is not our contract

# /api/health has THREE views since the restricted-surface policy (docs/ops/RESTRICTED_SURFACE_ACCESS_POLICY.md). HTTP status and status semantics are
# identical in all of them; only the disclosed detail differs:
#   anonymous  -> reduced projection marked `"view": "public"`        (PUBLIC_*  below; this is what an unauthenticated deploy probe receives)
#   customer   -> the envelope this endpoint returned before the policy (CUSTOMER_* below; paid credential; also what an older Worker still serves
#                 anonymously, which is why a rollback canary against a previous version must keep validating)
#   operator   -> full detail (ADMIN_SECRET only; not evaluated here)
# Mirrors CUSTOMER_* / PUBLIC_* / NEVER_PUBLIC / FORBIDDEN in
# workers/intel-gateway/src/__tests__/health-freshness-contract.test.js;
# tests/test_deployment_health_contract.py fails on drift.
ANONYMOUS_VIEW = "public"
PUBLIC_TOP_LEVEL = frozenset({
    "status", "service", "version", "reason", "platform_reachable", "intelligence_available",
    "intelligence", "checks", "view", "generated_at",
})
PUBLIC_CHECKS = frozenset({"gateway", "worker_runtime", "intelligence_available", "intelligence_freshness"})
PUBLIC_INTELLIGENCE = frozenset({"status", "generated_at", "age_seconds"})
NEVER_PUBLIC = frozenset({"advisory_count", "critical_count", "kev_confirmed", "last_sync", "feed_index",
                          "max_age_seconds", "publication_integrity"})
CUSTOMER_TOP_LEVEL = frozenset({
    "status", "service", "version", "reason", "advisory_count", "critical_count", "kev_confirmed", "last_sync",
    "feed_index", "platform_reachable", "intelligence_available", "intelligence", "checks", "generated_at",
})
CUSTOMER_CHECKS = frozenset({
    "gateway", "worker_runtime", "intelligence_available", "intelligence_freshness", "publication_integrity", "feed_index",
})
CUSTOMER_INTELLIGENCE = frozenset({"status", "generated_at", "age_seconds", "max_age_seconds", "advisory_count"})
FORBIDDEN_KEY_RE = re.compile(
    r"jwt|secret|razorpay|resend|admin|kv_|r2_|bucket|namespace|account|binding|token|security", re.I)

# Worker reasons (freshness-contract.js evaluatePublicIntelligence).
DEGRADED_REASON = "intelligence_stale"
REASON_TO_INTEL_STATUS = {
    "feed_unavailable": {"unavailable"},
    "invalid_feed_structure": {"invalid"},
    "generated_at_in_future": {contract.FUTURE},
    "generated_at_missing": {contract.MISSING},
    "generated_at_invalid": {contract.INVALID},
    # Items/count problems are evaluated independently of freshness.
    "no_intelligence_items": {contract.FRESH, contract.STALE, contract.FUTURE, contract.MISSING, contract.INVALID},
    "publication_count_mismatch": {contract.FRESH, contract.STALE, contract.FUTURE, contract.MISSING, contract.INVALID},
    "invalid_intelligence_items": {contract.FRESH, contract.STALE, contract.FUTURE, contract.MISSING, contract.INVALID},
    # Fresh feed bytes can still be unservable because the public TLP guard
    # blocks a restricted, unlabeled or malformed advisory. It is a valid
    # unhealthy deployment response, NEVER customer-release certification.
    "public_classification_unverified": {contract.FRESH},
}

HEALTHY, DEGRADED, UNHEALTHY, INVALID = "healthy", "degraded", "unhealthy", "invalid"

# The anonymous view collapses the fine-grained reasons above into three (workers/intel-gateway/src/restricted-surface-policy.js
# FINE_REASON_TO_PUBLIC; tests pin parity). Truthfulness is preserved: status, HTTP code and freshness class are unchanged.
PUBLIC_REASON_TO_FINE = {
    "intelligence_stale": ("intelligence_stale",),
    "intelligence_unavailable": ("feed_unavailable", "invalid_feed_structure", "no_intelligence_items", "generated_at_in_future",
                                 "generated_at_missing", "generated_at_invalid"),
    "intelligence_unverified": ("publication_count_mismatch", "invalid_intelligence_items", "public_classification_unverified"),
}
PUBLIC_REASON_TO_INTEL_STATUS = {
    coarse: set().union(*(REASON_TO_INTEL_STATUS.get(f, {contract.STALE}) for f in fines))
    for coarse, fines in PUBLIC_REASON_TO_FINE.items()
}


def _walk_keys(obj, prefix=""):
    if isinstance(obj, dict):
        for k, v in obj.items():
            yield f"{prefix}{k}"
            yield from _walk_keys(v, f"{prefix}{k}.")
    elif isinstance(obj, list):
        for v in obj:
            yield from _walk_keys(v, prefix)


def evaluate_liveness(status, body, err=None) -> dict:
    """GET /api/health/live -> {"alive": bool, "version": str|None, "failures": [...]}."""
    failures: list[str] = []
    if status is None:
        failures.append(f"/api/health/live unreachable ({err or 'no response'})")
    elif status != 200:
        failures.append(f"/api/health/live returned HTTP {status} (expected 200)")
    if status is not None and not isinstance(body, dict):
        failures.append(f"/api/health/live body is not a JSON object ({err or type(body).__name__})")
        body = {}
    body = body if isinstance(body, dict) else {}
    if status is not None and isinstance(body, dict) and body:
        if body.get("status") != "alive":
            failures.append(f"/api/health/live status={body.get('status')!r} (expected 'alive')")
        if body.get("service") != SERVICE_ID:
            failures.append(f"/api/health/live service={body.get('service')!r} (expected {SERVICE_ID!r})")
    version = body.get("version")
    if status is not None and not (isinstance(version, str) and version.strip()):
        failures.append("/api/health/live carries no version")
    return {"alive": not failures, "version": version if isinstance(version, str) else None, "failures": failures}


def evaluate_health(status, body, err=None, now=None, expected_version=None) -> dict:
    """GET /api/health -> {"state": healthy|degraded|unhealthy|invalid, "valid": bool,
    "customer_healthy": bool, "reason": str|None, "failures": [...]}.

    `valid` means "a well-formed SENTINEL health contract response"; only
    `customer_healthy` means the intelligence customers receive is fresh.
    """
    failures: list[str] = []
    anonymous = isinstance(body, dict) and body.get("view") == ANONYMOUS_VIEW

    def out(state):
        ok_state = state if not failures else INVALID
        return {
            "state": ok_state,
            "valid": not failures,
            "customer_healthy": ok_state == HEALTHY,
            "http_status": status,
            "view": "anonymous_projection" if anonymous else "full_envelope",
            "reason": body.get("reason") if isinstance(body, dict) else None,
            "intelligence": body.get("intelligence") if isinstance(body, dict) else None,
            "failures": failures,
        }

    if status is None:
        failures.append(f"/api/health unreachable ({err or 'no response'})")
        return out(INVALID)
    if status not in (200, 503):
        failures.append(f"/api/health returned HTTP {status}; the contract only defines 200 (ok) and 503 (degraded/unhealthy)")
        return out(INVALID)
    if not isinstance(body, dict) or not body:
        failures.append(f"/api/health HTTP {status} without a SENTINEL JSON body ({err or 'empty/non-object body'}) "
                        "-- generic/HTML/Cloudflare/exception responses are not a valid degraded state")
        return out(INVALID)

    # Identity + structure
    if body.get("service") != SERVICE_ID:
        failures.append(f"/api/health service={body.get('service')!r} (expected {SERVICE_ID!r})")
    h_status = body.get("status")
    if h_status not in ("ok", "degraded", "unhealthy"):
        failures.append(f"/api/health status={h_status!r} is not a contract state (ok|degraded|unhealthy)")
    version = body.get("version")
    if not (isinstance(version, str) and version.strip()):
        failures.append("/api/health carries no version")
    elif expected_version and version != expected_version:
        failures.append(f"/api/health served by version {version!r}, expected current Worker {expected_version!r}")
    intel = body.get("intelligence")
    checks = body.get("checks")
    if not isinstance(intel, dict):
        failures.append("/api/health missing structured `intelligence` object")
        intel = {}
    if not isinstance(checks, dict):
        failures.append("/api/health missing structured `checks` object")
        checks = {}
    elif checks.get("worker_runtime") != "ok":
        failures.append(f"/api/health checks.worker_runtime={checks.get('worker_runtime')!r} (expected 'ok')")

    # Exposure contract (allowlist + forbidden key names at any depth) for the view that was actually served.
    if "view" in body and not anonymous:
        failures.append(f"/api/health view={body.get('view')!r} is not a contract view (only {ANONYMOUS_VIEW!r} is defined)")
    top_ok, checks_ok, intel_ok = ((PUBLIC_TOP_LEVEL, PUBLIC_CHECKS, PUBLIC_INTELLIGENCE) if anonymous
                                   else (CUSTOMER_TOP_LEVEL, CUSTOMER_CHECKS, CUSTOMER_INTELLIGENCE))
    extra_top = sorted(set(body) - top_ok)
    extra_checks = sorted(set(checks) - checks_ok)
    extra_intel = sorted(set(intel) - intel_ok)
    leaked = sorted({k for k in _walk_keys(body) if FORBIDDEN_KEY_RE.search(k)})
    if anonymous:
        # An anonymous projection that still carries inventory, release-policy or diagnostic detail is a disclosure regression, not a valid view.
        leaked_inventory = sorted({k for k in _walk_keys(body) if k.rsplit(".", 1)[-1] in NEVER_PUBLIC})
        if leaked_inventory:
            failures.append(f"anonymous /api/health projection discloses restricted detail: {leaked_inventory}")
    if extra_top or extra_checks or extra_intel or leaked:
        failures.append(f"{'anonymous' if anonymous else 'customer'} /api/health exposes non-contract fields: "
                        f"top={extra_top} checks={extra_checks} intelligence={extra_intel} sensitive={leaked}")

    if failures:
        return out(INVALID)

    # Status <-> HTTP <-> body consistency
    reason = body.get("reason")
    i_status = intel.get("status")
    gen = intel.get("generated_at")
    derived = contract.classify_manifest_freshness(gen, now=now)["state"]

    if h_status == "ok":
        if status != 200:
            failures.append(f"contradiction: HTTP {status} with status 'ok'")
        if reason:
            failures.append(f"contradiction: status 'ok' with reason {reason!r}")
        if i_status != contract.FRESH or checks.get("intelligence_freshness") not in (None, contract.FRESH):
            failures.append(f"contradiction: status 'ok' but intelligence.status={i_status!r}")
        if derived != contract.FRESH:
            failures.append(f"contradiction: status 'ok' but generated_at={gen!r} classifies {derived!r} "
                            "under the canonical freshness contract")
        if anonymous:
            # The anonymous view discloses availability, never an inventory count.
            if body.get("intelligence_available") is not True or checks.get("intelligence_available") != "ok":
                failures.append("contradiction: status 'ok' but the anonymous view reports no available intelligence")
        elif not (isinstance(intel.get("advisory_count"), int) and intel["advisory_count"] > 0):
            failures.append("contradiction: status 'ok' with no intelligence items")
        return out(HEALTHY)

    if status != 503:
        failures.append(f"contradiction: HTTP {status} with status {h_status!r} (non-ok states must be 503)")
    if h_status == "degraded":
        if reason != DEGRADED_REASON:
            failures.append(f"status 'degraded' requires reason {DEGRADED_REASON!r}, got {reason!r}")
        if i_status != contract.STALE:
            failures.append(f"contradiction: status 'degraded' but intelligence.status={i_status!r}")
        if derived == contract.FRESH:
            failures.append(f"contradiction: status 'degraded' but generated_at={gen!r} is fresh under the canonical contract")
        return out(DEGRADED)

    # unhealthy
    allowed = (PUBLIC_REASON_TO_INTEL_STATUS if anonymous else REASON_TO_INTEL_STATUS).get(reason)
    if allowed is None:
        failures.append(f"status 'unhealthy' requires a machine-readable contract reason, got {reason!r}")
    elif i_status not in allowed:
        failures.append(f"contradiction: reason {reason!r} with intelligence.status={i_status!r}")
    return out(UNHEALTHY)


# ── Operator (authenticated) health read ────────────────────────────────────
# Inventory detail (advisory counts, last sync, publication integrity, max age) is no longer part of the anonymous view. First-party operational
# consumers that need it read the EXISTING authenticated interface: the operator view of /api/health, selected by the Worker's ADMIN_SECRET sent as
# X-Admin-Key (the same mechanism scripts/post_deploy_validator.py GATE E and scripts/self_healing_engine.py already use for operator-only fields).
# No credential is ever invented here: without ADMIN_SECRET the detail is UNMEASURED (None), never a fabricated 0 and never a pass.
OPERATOR_HEADER = "X-Admin-Key"


def operator_headers(environ=None):
    """Headers for the operator health view, or None when ADMIN_SECRET is not available to this process."""
    env = os.environ if environ is None else environ
    secret = str(env.get("ADMIN_SECRET", "")).strip()
    return {OPERATOR_HEADER: secret} if secret else None


def health_advisory_count(body):
    """Advisory inventory count from a customer/operator health body; None (UNMEASURED) for the anonymous projection or anything unparseable."""
    if not isinstance(body, dict) or body.get("view") == ANONYMOUS_VIEW:
        return None
    pipeline = body.get("pipeline") if isinstance(body.get("pipeline"), dict) else {}
    intel = body.get("intelligence") if isinstance(body.get("intelligence"), dict) else {}
    for candidate in (pipeline.get("advisory_count"), body.get("advisory_count"), intel.get("advisory_count")):
        if isinstance(candidate, int) and not isinstance(candidate, bool) and candidate >= 0:
            return candidate
    return None


def read_operator_health(base, timeout=15.0, environ=None):
    """GET <base>/api/health with the operator credential. Returns (status, body, err, measured) -- measured is False when no credential was available
    (nothing is requested in that case) or when the response was not the full view."""
    headers = operator_headers(environ)
    if headers is None:
        return None, None, "ADMIN_SECRET not available: operator health view not requested", False
    status, body, err = fetch_json(f"{base.rstrip('/')}/api/health", timeout, headers=headers)
    measured = isinstance(body, dict) and body.get("view") != ANONYMOUS_VIEW and status in (200, 503)
    return status, body, err, measured


def evaluate_deployment(live, health, now=None) -> dict:
    """live/health are (status, body, err) triples. Deployment is operational
    when the Worker is alive AND /api/health answers with a valid contract
    body in ANY state; customer health is reported separately."""
    lv = evaluate_liveness(*live)
    hv = evaluate_health(*health, now=now, expected_version=lv["version"] if lv["alive"] else None)
    operational = lv["alive"] and hv["valid"]
    return {
        "gate": "deployment_health_contract",
        "deployment_verdict": "PASS" if operational else "FAIL",
        "deployment_operational": operational,
        "customer_intelligence_state": hv["state"],
        "customer_intelligence_healthy": hv["customer_healthy"],
        "release_freshness_certifiable": operational and hv["customer_healthy"],
        "liveness": lv,
        "health": hv,
        "failures": lv["failures"] + hv["failures"],
    }


def fetch_json(url: str, timeout: float, headers: dict | None = None):
    """HTTPS-only probe with bounded body and no non-HTTPS URL handlers.

    Preserve valid non-200 response bodies, especially structured 503 health
    envelopes. Redirects are not followed or reissued to another origin.
    """
    try:
        parsed = urlsplit(url)
        if (parsed.scheme != "https" or not parsed.hostname or
                parsed.username is not None or parsed.password is not None or
                parsed.fragment or parsed.port not in (None, 443)):
            return None, None, "unsafe health probe URL: HTTPS port 443 without userinfo required"
    except (TypeError, ValueError):
        return None, None, "unsafe health probe URL: invalid authority"

    resource = parsed.path or "/"
    if parsed.query:
        resource += "?" + parsed.query

    # HTTPSConnection exclusively supports HTTPS/TLS, without file:/ftp:/gopher:
    # handlers or redirect-following that could escape the original origin.
    connection = http.client.HTTPSConnection(parsed.hostname, port=443, timeout=timeout)
    try:
        connection.request("GET", resource, headers={
            "User-Agent": USER_AGENT, "Cache-Control": "no-cache", **(headers or {}),
        })
        response = connection.getresponse()
        status, raw = response.status, response.read(MAX_BODY_BYTES + 1)
    except Exception as exc:  # DNS, TLS verification, reset, timeout
        return None, None, f"{type(exc).__name__}: {exc}"
    finally:
        connection.close()

    if len(raw) > MAX_BODY_BYTES:
        return status, None, "body exceeds health contract size"
    if not raw.strip():
        return status, None, "empty body"
    try:
        return status, json.loads(raw.decode("utf-8")), None
    except Exception as exc:
        return status, None, f"invalid JSON: {exc}"


def probe(base: str, timeout: float = 15.0) -> tuple:
    cb = str(int(time.time()))
    base = base.rstrip("/")
    return (fetch_json(f"{base}/api/health/live?deploy_gate={cb}", timeout),
            fetch_json(f"{base}/api/health?deploy_gate={cb}", timeout))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--base-url", default=DEFAULT_BASE)
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--operator-advisory-count", action="store_true",
                    help="print the advisory inventory count read from the operator health view (needs ADMIN_SECRET); exit 3 when unmeasured")
    args = ap.parse_args(argv)

    if args.operator_advisory_count:
        _, body, err, measured = read_operator_health(args.base_url, args.timeout)
        count = health_advisory_count(body) if measured else None
        if count is None:
            print(f"advisory count unmeasured: {err or 'operator health view carried no advisory_count'}", file=sys.stderr)
            return 3
        print(count)
        return 0

    live, health = probe(args.base_url, args.timeout)
    report = evaluate_deployment(live, health)
    print(json.dumps(report, indent=2))

    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            fh.write(f"deployment_operational={str(report['deployment_operational']).lower()}\n")
            fh.write(f"intelligence_state={report['customer_intelligence_state']}\n")
            fh.write(f"intelligence_healthy={str(report['customer_intelligence_healthy']).lower()}\n")

    if not report["deployment_operational"]:
        for f in report["failures"]:
            print(f"::error::DEPLOYMENT HEALTH CONTRACT: {f}", flush=True)
        return 1
    if not report["customer_intelligence_healthy"]:
        print(f"::warning::Worker deployment OPERATIONAL; customer intelligence {report['customer_intelligence_state'].upper()} "
              f"(reason={report['health']['reason']}). Release freshness certification remains blocked "
              "until STAGE 5.9.10 (scripts/public_feed_freshness_gate.py) passes.", flush=True)
    else:
        print("::notice::Worker deployment OPERATIONAL; customer intelligence HEALTHY (fresh).", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
