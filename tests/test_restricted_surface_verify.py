"""Restricted-surface verification tool: behaviour against a simulated gateway (policy deployed vs. pre-policy) and parity with the Worker policy."""
from __future__ import annotations

import datetime as dt
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "scripts"))
import restricted_surface_verify as rsv  # noqa: E402

PAID, UNPAID = "paid-key-0123456789", "unpaid-key-0123456789"
RESTRICTED = {p for p, _ in rsv.RESTRICTED_ROUTES} | {rsv.NONEXISTENT_REPORT_PAGE}

NOW = dt.datetime(2026, 12, 9, 1, 0, tzinfo=dt.timezone.utc)              # one hour after the fixtures' generated_at: inside the 6 h contract

DENY_HEADERS = {"cache-control": "no-store", "vary": "Authorization, X-API-Key, X-Sentinel-Key", "x-robots-tag": "noindex, noarchive"}


def _resp(status, body, headers=None):
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    return status, {"content-type": "application/json", **(headers or {})}, raw, None


DATA = {
    "/api/reports/index.json": {"reports": [{"id": "intel--a"}], "total_reports": 1},
    "/api/reports/latest.json": {"reports": [{"id": "intel--a"}]},
    "/api/reports/stats.json": {"total": 4, "critical": 1},
    "/api/v1/cve/live": {"cves": [{"id": "CVE-2026-0001"}], "stats": {}},
    "/api/v1/news/feed": {"items": [{"title": "headline"}]},
    "/api/news/feed": {"items": [{"title": "headline"}]},
    "/api/watchdog/brief": {"items": [{"id": "intel--a", "title": "headline"}], "tier": "PRO", "freshness_status": "FRESH"},
}

# Policy 1.2.0 (owner classification OD-1..OD-4): bodies shaped like the handlers' real PAID responses (captured through the Worker test harness).
_FEED = {"generated_at": "2026-12-09T00:00:00Z", "count": 1, "items": [{"id": "intel--a", "title": "headline"}]}
_STAMPED = {"generated_at": "2026-12-09T00:00:00Z", "version": "1", "level": 3, "label": "ELEVATED"}
OD_BODIES = {
    "intel_feed": _FEED, "intel_latest": _FEED,
    "intel_preview": {"status": "ok", "preview": {"items": _FEED["items"], "generated_at": "2026-12-09T00:00:00Z"}},
    "intel_stats": {"total": 118, "critical": 13, "generated_at": "2026-12-09T00:00:00Z"},
    "intel_apex": {"total_advisories": 118, "top_advisories": [{"id": "intel--a"}], "generated_at": "2026-12-09T00:00:00Z"},
    "intel_ai_summary": {"ai_engine": "x", "executive_summary": "summary", "generated_at": "2026-12-09T00:00:00Z"},
    "intel_defcon": _STAMPED, "intel_campaigns": _STAMPED, "intel_ransomware": _STAMPED, "intel_apt": _STAMPED,
    "intel_epss": _STAMPED, "intel_pulse": _STAMPED, "intel_darkweb": _STAMPED, "intel_cybermap": _STAMPED,
    "ai_feed_live": {"items": _FEED["items"], "tier": "PRO", "locked": False, "freshness_status": "FRESH"},
    "ai_feed_health": {"freshness_status": "FRESH", "product": "x"},
    "cve_stats": {"total": 5231, "critical": 40, "generated_at": "2026-12-09T00:00:00Z"},
    "detection_rules_manifest": {"rules": [{"id": "r1"}], "generated_at": "2026-12-09T00:00:00Z"},
}
DATA.update({path: OD_BODIES[surface] for path, surface in rsv.RESTRICTED_ROUTES if surface in OD_BODIES})
ANON_HEALTH = {"status": "ok", "service": "sentinel-apex", "version": "1", "platform_reachable": True, "intelligence_available": True,
               "intelligence": {"status": "fresh", "generated_at": "2026-12-09T00:00:00Z", "age_seconds": 60},
               "checks": {"gateway": "ok", "worker_runtime": "ok", "intelligence_available": "ok", "intelligence_freshness": "fresh"},
               "view": "public", "generated_at": "2026-12-09T00:00:00Z"}


FULL_HEALTH = {k: v for k, v in ANON_HEALTH.items() if k != "view"}
FULL_HEALTH.update(advisory_count=118, critical_count=13, kev_confirmed=4, max_age_seconds=21600)


def deployed_gateway(path, headers):
    """A gateway with the restricted-surface policy applied."""
    key = headers.get("X-API-Key")
    if path == "/api/health" and key == PAID:                       # the customer operational view: the full envelope, private
        return _resp(200, FULL_HEALTH, {"cache-control": "private, no-store"})
    if path in RESTRICTED:
        if key == PAID and path in DATA:
            return _resp(200, DATA[path], {"cache-control": "private, no-store"})
        if key == UNPAID:
            return _resp(403, {"error": "entitlement_required", "reason": "paid_plan_required"}, DENY_HEADERS)
        return _resp(401, {"error": "authentication_required"}, DENY_HEADERS)
    if path == rsv.RETIRED_SITEMAP:
        return 410, {"cache-control": "no-store"}, b"Gone", None
    if path == "/api/health":
        return _resp(200, ANON_HEALTH)
    if path in rsv.PUBLIC_COMMERCIAL_ROUTES:
        return _resp(200, {"offer": True})
    return _resp(404, {"error": "not_found"})


def pre_policy_gateway(path, headers):
    """The audited live behaviour before the policy: restricted routes anonymous 200, wildcard CORS, public caching."""
    if path in DATA:
        return _resp(200, DATA[path], {"cache-control": "public, max-age=300", "access-control-allow-origin": "*"})
    if path == rsv.NONEXISTENT_REPORT_PAGE:
        return _resp(404, {"error": "not_found"})
    if path == rsv.RETIRED_SITEMAP:
        return 200, {}, b"<urlset><url><loc>https://x/reports/a.html</loc></url></urlset>", None
    if path == "/api/health":
        full = dict(ANON_HEALTH, advisory_count=118, critical_count=13, kev_confirmed=4, last_sync="x", feed_index="live:118_items")
        full.pop("view")
        return _resp(200, full)
    return _resp(200, {"offer": True})


def by_name(receipt):
    return {c["check"]: c for c in receipt["checks"]}


def test_policy_deployed_anonymous_only_verifies_the_boundary_and_does_not_claim_paid_access():
    r = rsv.run(deployed_gateway)
    assert r["verdict"] == "ANONYMOUS_BOUNDARY_VERIFIED_ONLY" and r["failed"] == 0
    assert r["paid_access_verified"] is False and r["unpaid_refusal_verified"] is False and r["anonymous_boundary_verified"] is True
    assert {c["result"] for c in r["checks"] if c["check"].startswith("paid access")} == {"SKIPPED"}     # not run != passed


def test_policy_deployed_with_an_approved_paid_identity_verifies_real_schemas():
    r = rsv.run(deployed_gateway, paid_key=PAID, unpaid_key=UNPAID, now=NOW)
    assert r["verdict"] == "BOUNDARY_AND_PAID_ACCESS_VERIFIED" and r["failed"] == 0 and r["skipped"] == 0
    assert r["authenticated_freshness_verified"] is True and r["health"]["generated_at"] == "2026-12-09T00:00:00Z" and r["health"]["advisory_count"] == 118
    assert r["paid_access_verified"] is True and r["unpaid_refusal_verified"] is True


def test_the_current_audited_pre_policy_behaviour_is_NOT_verified():
    r = rsv.run(pre_policy_gateway)
    assert r["verdict"] == "NOT_VERIFIED" and r["anonymous_boundary_verified"] is False
    checks = by_name(r)
    for path in RESTRICTED - {rsv.NONEXISTENT_REPORT_PAGE}:
        assert checks[f"anonymous refused: {path}"]["result"] == "FAIL", path
    assert checks["retired sitemap: /reports/sitemap.xml"]["result"] == "FAIL"
    assert checks["anonymous health projection"]["result"] == "FAIL"                         # still discloses counts/policy fields


@pytest.mark.parametrize("mutation,expect_fail", [
    ("200_with_data", "anonymous refused"),          # anonymous 200 on a restricted route
    ("401_but_public_cache", "anonymous refused"),   # refusal that a shared cache could hold
    ("401_wildcard_cors", "anonymous refused"),      # refusal readable cross-origin by any page
    ("401_leaks_items", "anonymous refused"),        # refusal body that carries catalog data
])
def test_each_anonymous_weakness_is_caught(mutation, expect_fail):
    def weak(path, headers):
        if path == "/api/reports/index.json":
            if mutation == "200_with_data":
                return _resp(200, DATA[path], {"cache-control": "private, no-store"})
            if mutation == "401_but_public_cache":
                return _resp(401, {"error": "authentication_required"}, {"cache-control": "public, max-age=300"})
            if mutation == "401_wildcard_cors":
                return _resp(401, {"error": "authentication_required"}, {**DENY_HEADERS, "access-control-allow-origin": "*"})
            if mutation == "401_leaks_items":
                return _resp(401, {"error": "authentication_required", "items": [{"id": "x"}]}, DENY_HEADERS)
        return deployed_gateway(path, headers)
    r = rsv.run(weak)
    assert r["verdict"] == "NOT_VERIFIED" and by_name(r)["anonymous refused: /api/reports/index.json"]["result"] == "FAIL"


def test_a_nonexistent_report_page_must_be_refused_like_an_existing_one_no_existence_oracle():
    def oracle(path, headers):
        return _resp(404, {"error": "not_found"}) if path == rsv.NONEXISTENT_REPORT_PAGE else deployed_gateway(path, headers)
    assert by_name(rsv.run(oracle))[f"anonymous refused: {rsv.NONEXISTENT_REPORT_PAGE}"]["result"] == "FAIL"


def test_health_must_not_hide_an_outage_behind_200_nor_report_ok_with_503():
    degraded = dict(ANON_HEALTH, status="degraded", reason="intelligence_stale")
    lying = lambda path, h: _resp(200, degraded) if path == "/api/health" else deployed_gateway(path, h)       # noqa: E731
    honest = lambda path, h: _resp(503, degraded) if path == "/api/health" else deployed_gateway(path, h)      # noqa: E731
    assert by_name(rsv.run(lying))["anonymous health projection"]["result"] == "FAIL"
    assert by_name(rsv.run(honest))["anonymous health projection"]["result"] == "PASS"


def test_paid_access_requires_real_data_not_just_a_200():
    def empty(path, headers):
        if headers.get("X-API-Key") == PAID and path == "/api/v1/cve/live":
            return _resp(200, {"cves": []}, {"cache-control": "private, no-store"})
        return deployed_gateway(path, headers)
    r = rsv.run(empty, paid_key=PAID)
    assert r["verdict"] == "NOT_VERIFIED" and by_name(r)["paid access: /api/v1/cve/live"]["result"] == "FAIL"


OD_SURFACES = sorted({s for _, s in rsv.RESTRICTED_ROUTES if s in OD_BODIES})


@pytest.mark.parametrize("surface", OD_SURFACES)
def test_every_od_surface_rejects_a_hollow_paid_200(surface):
    """Policy 1.2.0: a 200 that is an error envelope, an empty document or a locked/stale projection is not paid acceptance, on each OD surface."""
    paths = [p for p, s in rsv.RESTRICTED_ROUTES if s == surface]
    assert paths, surface
    for hollow in ({}, {"error": "verified_intelligence_unavailable"}):
        def gateway(path, headers, hollow=hollow, paths=paths):
            if headers.get("X-API-Key") == PAID and path in paths:
                return _resp(200, hollow, {"cache-control": "private, no-store"})
            return deployed_gateway(path, headers)
        r = rsv.run(gateway, paid_key=PAID, now=NOW)
        assert r["verdict"] == "NOT_VERIFIED", (surface, hollow)
        assert by_name(r)[f"paid access: {paths[0]}"]["result"] == "FAIL", (surface, hollow)


def test_a_locked_or_stale_ai_feed_is_not_paid_acceptance():
    for body in (dict(OD_BODIES["ai_feed_live"], locked=True), dict(OD_BODIES["ai_feed_live"], freshness_status="STALE"), dict(OD_BODIES["ai_feed_live"], tier="FREE")):
        def gateway(path, headers, body=body):
            if headers.get("X-API-Key") == PAID and path == "/api/ai-feed/live":
                return _resp(200, body, {"cache-control": "private, no-store"})
            return deployed_gateway(path, headers)
        assert by_name(rsv.run(gateway, paid_key=PAID, now=NOW))["paid access: /api/ai-feed/live"]["result"] == "FAIL", body


def test_the_od_routes_are_all_in_the_verifier_table_and_nothing_else_changed():
    od = {p for p, s in rsv.RESTRICTED_ROUTES if s in OD_BODIES}
    assert len(od) == 24, sorted(od)
    assert len(rsv.RESTRICTED_ROUTES) == 31


def test_paid_responses_must_be_private():
    def shared(path, headers):
        if headers.get("X-API-Key") == PAID and path in DATA:
            return _resp(200, DATA[path], {"cache-control": "public, max-age=300"})
        return deployed_gateway(path, headers)
    assert rsv.run(shared, paid_key=PAID)["verdict"] == "NOT_VERIFIED"


def test_unpaid_identity_must_be_refused_with_entitlement_required():
    def lax(path, headers):
        if headers.get("X-API-Key") == UNPAID and path == "/api/reports/stats.json":
            return _resp(200, DATA[path], {"cache-control": "private"})
        return deployed_gateway(path, headers)
    r = rsv.run(lax, unpaid_key=UNPAID)
    assert r["verdict"] == "NOT_VERIFIED" and by_name(r)["registered-unpaid refused: /api/reports/stats.json"]["result"] == "FAIL"


def test_transport_failure_is_a_failure_never_a_pass():
    r = rsv.run(lambda p, h: (None, {}, b"", "TimeoutError"))
    assert r["verdict"] == "NOT_VERIFIED" and r["anonymous_boundary_verified"] is False


def test_credentials_are_never_echoed_into_the_receipt():
    text = json.dumps(rsv.run(deployed_gateway, paid_key=PAID, unpaid_key=UNPAID, now=NOW))
    assert PAID not in text and UNPAID not in text


def test_base_url_must_be_plain_https():
    for bad in ("http://intel.cyberdudebivash.com", "https://user:pw@intel.cyberdudebivash.com", "https://x.example:8443", "ftp://x"):
        with pytest.raises(ValueError):
            rsv._transport(bad, 5)


def test_route_list_matches_the_worker_policy_single_authority():
    src = (REPO / "workers/intel-gateway/src/restricted-surface-policy.js").read_text(encoding="utf-8")
    block = re.search(r"RESTRICTED_EXACT_SURFACES = Object\.freeze\(\{(.*?)\}\);", src, re.S).group(1)
    worker = dict(re.findall(r'"(/[^"]+)":\s*"([a-z_]+)"', block))
    assert worker == dict(rsv.RESTRICTED_ROUTES)
    assert re.search(r'RETIRED_REPORT_SITEMAP_PATH = "([^"]+)"', src).group(1) == rsv.RETIRED_SITEMAP
    pub = re.search(r"PUBLIC_COMMERCIAL_SURFACES = Object\.freeze\(\{(.*?)\}\);", src, re.S).group(1)
    assert set(rsv.PUBLIC_COMMERCIAL_ROUTES) <= set(re.findall(r'"(/[^"]+)":', pub))


def test_cli_rejects_a_non_https_base_without_any_request():
    out = subprocess.run([sys.executable, str(REPO / "scripts/restricted_surface_verify.py"), "--base-url", "http://x"],
                         capture_output=True, text=True)
    assert out.returncode == 3 and "https" in out.stderr


# ------------------------------------------------------------------------------------------------------------ authenticated freshness (v3, Article 9 J1/J2)
def with_health(status, body, headers=None):
    """The deployed policy gateway, except that the EXACT health route answers a paid identity with the given response."""
    def gw(path, hdrs):
        if path == "/api/health" and hdrs.get("X-API-Key") == PAID:
            return _resp(status, body, headers if headers is not None else {"cache-control": "private, no-store"})
        return deployed_gateway(path, hdrs)
    return gw


def freshness(r):
    return by_name(r)[f"authenticated freshness: {rsv.HEALTH_PATH}"]


def test_the_health_route_is_the_exact_route_with_no_wildcard():
    assert rsv.HEALTH_PATH == "/api/health"


def test_without_a_paid_identity_freshness_is_SKIPPED_and_never_claimed():
    r = rsv.run(deployed_gateway, now=NOW)
    assert freshness(r)["result"] == "SKIPPED" and r["authenticated_freshness_verified"] is False and r["health"] is None


def test_a_stale_503_from_the_health_route_is_a_freshness_failure_with_its_evidence_kept():
    stale = dict(FULL_HEALTH, status="unavailable", reason="intelligence_stale", intelligence={"status": "stale", "generated_at": "2026-12-08T00:00:00Z"})
    r = rsv.run(with_health(503, stale), paid_key=PAID, now=NOW)
    c = freshness(r)
    assert c["result"] == "FAIL" and "stale_or_unavailable=True" in c["detail"] and r["verdict"] == "NOT_VERIFIED"
    assert r["authenticated_freshness_verified"] is False and r["health"]["http"] == 503 and r["health"]["generated_at"] == "2026-12-08T00:00:00Z"


def test_a_rejected_credential_is_reported_as_such_on_the_health_route_and_the_paid_routes():
    def rejecting(path, headers):
        if headers.get("X-API-Key") == PAID:
            return _resp(401, {"error": "authentication_required"}, DENY_HEADERS)
        return deployed_gateway(path, headers)
    r = rsv.run(rejecting, paid_key=PAID, now=NOW)
    assert "credential_rejected=True" in freshness(r)["detail"] and freshness(r)["result"] == "FAIL" and r["authenticated_freshness_verified"] is False
    assert any("credential_rejected=True" in c["detail"] for c in r["checks"] if c["check"].startswith("paid access"))


def test_a_paid_key_that_is_served_the_public_projection_is_not_freshness_evidence():
    r = rsv.run(with_health(200, ANON_HEALTH), paid_key=PAID, now=NOW)
    assert freshness(r)["result"] == "FAIL" and "public projection" in freshness(r)["detail"] and r["authenticated_freshness_verified"] is False


@pytest.mark.parametrize("mutate,needle", [
    (lambda h: h["intelligence"].update(generated_at="2026-12-08T00:00:00Z"), "outside"),            # older than the 6 h contract
    (lambda h: h["intelligence"].update(generated_at="2026-12-09T03:00:00Z"), "outside"),            # in the future relative to the verifier clock
    (lambda h: h["intelligence"].update(generated_at="2026-12-09T00:00:00"), "timezone"),            # no timezone: an incompatible timestamp semantic is never compared
    (lambda h: h["intelligence"].update(status="stale"), "intelligence='stale'"),
    (lambda h: h.update(advisory_count=0), "advisory_count"),
    (lambda h: h.pop("advisory_count"), "advisory_count"),
])
def test_each_authenticated_freshness_defect_is_caught(mutate, needle):
    body = json.loads(json.dumps(FULL_HEALTH))
    mutate(body)
    r = rsv.run(with_health(200, body), paid_key=PAID, now=NOW)
    assert freshness(r)["result"] == "FAIL" and needle in freshness(r)["detail"], freshness(r)
    assert r["authenticated_freshness_verified"] is False


def test_a_shared_cacheable_health_response_for_a_paid_identity_is_a_failure():
    r = rsv.run(with_health(200, FULL_HEALTH, {"cache-control": "public, max-age=300"}), paid_key=PAID, now=NOW)
    assert freshness(r)["result"] == "FAIL" and "private/no-store" in freshness(r)["detail"]


def test_the_count_and_window_may_live_inside_the_intelligence_object():
    body = json.loads(json.dumps(FULL_HEALTH))
    body["intelligence"].update(advisory_count=body.pop("advisory_count"), max_age_seconds=body.pop("max_age_seconds"))
    r = rsv.run(with_health(200, body), paid_key=PAID, now=NOW)
    assert freshness(r)["result"] == "PASS" and r["health"]["advisory_count"] == 118 and r["health"]["max_age_seconds"] == 21600


def test_the_receipt_never_contains_a_credential_value():
    r = rsv.run(deployed_gateway, paid_key=PAID, unpaid_key=UNPAID, now=NOW)
    text = json.dumps(r)
    assert PAID not in text and UNPAID not in text


# ---------------------------------------------------------------------------------------------------------------- cache confidentiality (cross-identity replay)
def test_cache_confidentiality_is_skipped_without_a_paid_identity_and_never_claimed():
    r = rsv.run(deployed_gateway)
    checks = [c for c in r["checks"] if c["check"].startswith("cache confidentiality after a paid request")]
    assert len(checks) == len(rsv.RESTRICTED_ROUTES) and {c["result"] for c in checks} == {"SKIPPED"}
    assert r["verdict"] == "ANONYMOUS_BOUNDARY_VERIFIED_ONLY"


def test_a_correct_gateway_passes_the_cross_identity_replay_for_every_restricted_route():
    r = rsv.run(deployed_gateway, paid_key=PAID, now=NOW)
    checks = [c for c in r["checks"] if c["check"].startswith("cache confidentiality after a paid request")]
    assert len(checks) == len(rsv.RESTRICTED_ROUTES) and {c["result"] for c in checks} == {"PASS"}
    assert r["verdict"] == "BOUNDARY_AND_PAID_ACCESS_VERIFIED" and r["failed"] == 0


def _poisoned_gateway(path, headers):
    """A shared cache that stored the paid response and replays it to the next caller of the same URL."""
    if path in DATA and headers.get("X-API-Key") != UNPAID:
        return _resp(200, DATA[path], {"cache-control": "private, no-store"} if headers.get("X-API-Key") == PAID else {"cache-control": "private, no-store", "cf-cache-status": "HIT", "age": "12"})
    return deployed_gateway(path, headers)


def test_a_paid_response_replayed_to_an_anonymous_caller_is_a_failure():
    r = rsv.run(_poisoned_gateway, paid_key=PAID)
    failed = [c for c in r["checks"] if c["check"].startswith("cache confidentiality after a paid request") and c["result"] == "FAIL"]
    assert len(failed) == len(DATA) and r["verdict"] == "NOT_VERIFIED"


def test_a_shared_cache_hit_on_an_anonymous_refusal_is_a_failure_even_when_the_status_is_401():
    def hit(path, headers):
        status, h, raw, err = deployed_gateway(path, headers)
        if path in RESTRICTED and not headers:
            h = {**h, "cf-cache-status": "HIT"}
        return status, h, raw, err
    r = rsv.run(hit)
    c = by_name(r)["anonymous refusal not served by a shared cache: /api/reports/index.json"]
    assert c["result"] == "FAIL" and "HIT" in c["detail"] and r["verdict"] == "NOT_VERIFIED"


@pytest.mark.parametrize("hdrs, expected", [({}, True), ({"cf-cache-status": "DYNAMIC"}, True), ({"cf-cache-status": "BYPASS"}, True), ({"cf-cache-status": "MISS"}, True),
                                            ({"cf-cache-status": "hit"}, False), ({"cf-cache-status": "STALE"}, False), ({"cf-cache-status": "REVALIDATED"}, False),
                                            ({"age": "0"}, True), ({"age": "30"}, False)])
def test_shared_cache_state_classification(hdrs, expected):
    assert rsv._not_shared_cache_served(hdrs) is expected


def test_the_replay_check_never_puts_the_credential_in_the_receipt():
    text = json.dumps(rsv.run(deployed_gateway, paid_key=PAID, unpaid_key=UNPAID))
    assert PAID not in text and UNPAID not in text
