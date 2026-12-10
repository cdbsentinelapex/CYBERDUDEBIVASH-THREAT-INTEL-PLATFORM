"""
The convergence validator against the paid-only access policy.

Run 47729891725 (job 146336603859, 2026-12-07) failed STAGE 5.8.1c because every sampled current-window
report was denied by the publication gate (a genuine non-delivery). Since then the gateway also refuses
ANONYMOUS reads of /reports/** and the report catalog (HTTP 401/403, restricted-surface policy). Those
refusals are the boundary working: they are not delivery, and they are not a failed delivery either.

These tests pin the four non-delivered outcomes apart, prove that an entitled key only ever travels
through the validator's origin/path allowlist (never to the public routes, never logged), and prove that
nothing here weakens fail-closed behaviour: only a real HTTP 200 counts as delivery. No network is used.
"""
import dataclasses
import io
import logging
import sys
import urllib.error
from pathlib import Path
from unittest.mock import patch

import pytest

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
import deployment_convergence_validator as dcv  # noqa: E402

BASE = dcv.PAGES_BASE_URL
KEY = "cdb_test_key_0123456789abcdef"          # synthetic; not a real credential
REPORTS = [f"{BASE}/reports/2026/12/intel--{i:024x}.html" for i in range(1, 4)]


@pytest.fixture(autouse=True)
def _isolated(monkeypatch):
    monkeypatch.delenv(dcv.CREDENTIAL_ENV, raising=False)
    monkeypatch.setattr(dcv, "_REQUESTS_USED", 0)
    monkeypatch.setattr(dcv, "_PROTOCOL_STARTED", None)
    monkeypatch.setattr(dcv, "_SELECTION_BLOCK_REASON", None)
    dcv._GATE_VERDICTS.clear()
    dcv._GATE_DETAIL.clear()


def _http_error(url, code):
    return urllib.error.HTTPError(url, code, "x", {}, io.BytesIO(b""))


def _res(url, status, *, ok=None, gate=False, refused=False, auth=False):
    ok = (status == 200) if ok is None else ok
    return dcv.ProbeResult(url=url, status_code=status, latency_ms=1.0, success=ok, gate_rejected=gate,
                           auth_refused=refused, authenticated=auth)


# ── credential shape ────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("raw,expected", [
    (KEY, KEY), (f"  {KEY}\n", KEY), ("", None), ("short", None), ("a" * 257, None),
    ("has space in it 12345", None), ("tab\tinside_12345678", None), (KEY + "\r\nX-Evil: 1", None), ("ключ-ключ-ключ-ключ", None),
])
def test_only_a_well_formed_key_is_ever_used(monkeypatch, raw, expected):
    monkeypatch.setenv(dcv.CREDENTIAL_ENV, raw)
    assert dcv._probe_credential() == expected


def test_no_key_in_the_environment_means_anonymous(monkeypatch):
    assert dcv._probe_credential() is None


# ── the key only travels through the origin/path allowlist, only to restricted routes ───────────

class _Opener:
    def __init__(self, sink):
        self.sink = sink

    def open(self, req, timeout=None):
        self.sink.append(req)
        return object()


def _open(url, monkeypatch, with_key=True):
    if with_key:
        monkeypatch.setenv(dcv.CREDENTIAL_ENV, KEY)
    seen, handlers = [], []

    def build_opener(*h):
        handlers.extend(h)
        return _Opener(seen)

    with patch.object(dcv.urllib.request, "build_opener", side_effect=build_opener):
        dcv._platform_open(dcv.urllib.request.Request(url, method="HEAD"), timeout=5)
    return seen[0], handlers


@pytest.mark.parametrize("path,gets_key", [
    ("/api/feed.json", True), ("/api/reports/index.json", True), ("/reports/2026/12/intel--" + "a" * 24 + ".html", True),
    ("/", False), ("/api/v1/reports/intel--" + "a" * 24 + "/publication-status", False),
])
def test_the_key_goes_only_to_restricted_routes(monkeypatch, path, gets_key):
    req, handlers = _open(BASE + path, monkeypatch)
    assert (req.get_header("X-api-key") == KEY) is gets_key
    assert any(h is dcv._ConvergenceNoRedirects or isinstance(h, dcv._ConvergenceNoRedirects) for h in handlers), \
        "redirects must stay disabled so the key cannot be forwarded"
    assert dcv._ConvergenceNoRedirects().redirect_request(None, None, 302, "", {}, "https://evil.example/") is None


def test_no_key_header_is_sent_when_none_is_configured(monkeypatch):
    req, _ = _open(BASE + "/api/feed.json", monkeypatch, with_key=False)
    assert not req.has_header("X-api-key")


@pytest.mark.parametrize("url", [
    "https://evil.example/api/feed.json", "http://intel.cyberdudebivash.com/api/feed.json",
    "https://intel.cyberdudebivash.com/api/other.json", "https://intel.cyberdudebivash.com/reports/../x.html",
    "https://user:pw@intel.cyberdudebivash.com/api/feed.json", "https://intel.cyberdudebivash.com/api/feed.json?cb=1",
])
def test_an_untrusted_target_is_refused_before_any_key_is_attached(monkeypatch, url):
    monkeypatch.setenv(dcv.CREDENTIAL_ENV, KEY)
    with patch.object(dcv.urllib.request, "build_opener") as b:
        with pytest.raises(ValueError):
            dcv._platform_open(dcv.urllib.request.Request(url, method="HEAD"), timeout=5)
    b.assert_not_called()


# ── probe results carry the facts, never the key ────────────────────────────────────────────────

def test_an_anonymous_401_is_a_refusal_not_a_delivery(monkeypatch):
    url = REPORTS[0]
    with patch.object(dcv, "_platform_open", side_effect=_http_error(url, 401)):
        r = dcv._http_probe(url)
    assert (r.status_code, r.success, r.auth_refused, r.authenticated, r.gate_rejected) == (401, True, True, False, False)
    assert dcv._has_delivered_report_200([r]) is False                      # a 401 never certifies report delivery


def test_a_403_is_a_refusal_and_not_transient(monkeypatch):
    url = REPORTS[0]
    with patch.object(dcv, "_platform_open", side_effect=_http_error(url, 403)):
        r = dcv._http_probe(url)
    assert (r.status_code, r.success, r.auth_refused, r.is_transient) == (403, False, True, False)


def test_a_refusal_after_an_entitled_key_was_sent_is_marked_authenticated(monkeypatch):
    monkeypatch.setenv(dcv.CREDENTIAL_ENV, KEY)
    url = REPORTS[0]
    with patch.object(dcv, "_platform_open", side_effect=_http_error(url, 401)):
        r = dcv._http_probe(url)
    assert r.auth_refused and r.authenticated


def test_a_200_with_a_key_is_authenticated_delivery_and_a_5xx_is_not_a_refusal(monkeypatch):
    monkeypatch.setenv(dcv.CREDENTIAL_ENV, KEY)

    class Resp:
        status = 200
        headers = {"ETag": "x"}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    with patch.object(dcv, "_platform_open", return_value=Resp()):
        ok = dcv._http_probe(REPORTS[0])
    assert ok.success and ok.authenticated and not ok.auth_refused
    with patch.object(dcv, "_platform_open", side_effect=_http_error(REPORTS[0], 503)):
        down = dcv._http_probe(REPORTS[0])
    assert down.is_transient and not down.auth_refused


def test_the_key_never_appears_in_any_result_or_log(monkeypatch, caplog):
    monkeypatch.setenv(dcv.CREDENTIAL_ENV, KEY)
    caplog.set_level(logging.DEBUG)
    with patch.object(dcv, "_platform_open", side_effect=_http_error(REPORTS[0], 401)):
        r = dcv._http_probe(REPORTS[0])
    p = dcv.PhaseResult(phase=3, name="x", success=False, probes=[r], message="m")
    assert KEY not in repr(r) and KEY not in repr(dataclasses.asdict(p)) and KEY not in caplog.text


# ── the four non-delivered outcomes are told apart; only a 200 is delivery ──────────────────────

@pytest.mark.parametrize("results,expected", [
    ([_res(u, 401, ok=True, refused=True) for u in REPORTS], dcv.VERDICT_CREDENTIAL_REQUIRED),
    ([_res(u, 403, ok=False, refused=True) for u in REPORTS], dcv.VERDICT_CREDENTIAL_REQUIRED),
    ([_res(u, 401, ok=True, refused=True, auth=True) for u in REPORTS], dcv.VERDICT_CREDENTIAL_REJECTED),
    ([_res(u, 404, ok=True, gate=True) for u in REPORTS], dcv.VERDICT_GATE_DENIED),
    ([_res(u, 200, auth=True) for u in REPORTS], dcv.VERDICT_DELIVERED_AUTHENTICATED),
    ([_res(u, 200) for u in REPORTS], dcv.VERDICT_DELIVERED_ANONYMOUS),
    ([_res(u, 503, ok=False) for u in REPORTS], dcv.VERDICT_UNVERIFIED),
    ([], dcv.VERDICT_UNVERIFIED),
    # one real delivery outranks refusals and gate denials in the same sample
    ([_res(REPORTS[0], 200, auth=True), _res(REPORTS[1], 404, ok=True, gate=True), _res(REPORTS[2], 401, ok=True, refused=True)], dcv.VERDICT_DELIVERED_AUTHENTICATED),
    # a rejected entitled key outranks an anonymous-style refusal elsewhere in the sample
    ([_res(REPORTS[0], 401, ok=True, refused=True, auth=True), _res(REPORTS[1], 401, ok=True, refused=True)], dcv.VERDICT_CREDENTIAL_REJECTED),
])
def test_report_delivery_is_classified_from_the_probes_alone(results, expected):
    assert dcv.classify_report_delivery(results) == expected


def test_only_report_routes_count_toward_delivery():
    home = [_res(BASE + "/", 200), _res(BASE + "/api/feed.json", 401, ok=True, refused=True)]
    assert dcv.classify_report_delivery(home) == dcv.VERDICT_UNVERIFIED
    assert dcv._has_delivered_report_200(home) is False


# ── Phase 3 reports the right cause and never certifies without a 200 ───────────────────────────

def _phase3(results, caplog):
    caplog.set_level(logging.ERROR)
    by_url = {r.url: r for r in results}
    with patch.object(dcv, "_extract_report_urls", return_value=([r.url for r in results], [])), \
         patch.object(dcv, "_http_probe", side_effect=lambda u, *a, **k: by_url[u]), \
         patch.object(dcv, "_gate_rejected", return_value=False), \
         patch.object(dcv.time, "sleep"):
        return dcv.phase3_incremental_retry([], {})


def test_anonymous_refusal_is_reported_as_credential_required_and_fails_closed(caplog):
    p3 = _phase3([_res(u, 401, ok=True, refused=True) for u in REPORTS], caplog)
    assert p3.success is False                                                # fail closed: no delivery proven
    assert "positive_report_200=False" in p3.message and "delivery_class=RESTRICTED_CREDENTIAL_REQUIRED" in p3.message
    assert "RESTRICTED_CREDENTIAL_REQUIRED" in caplog.text and "NO_CUSTOMER_READY_REPORT_DELIVERED" not in caplog.text
    assert dcv.CREDENTIAL_ENV in caplog.text                                  # the log tells the operator what to supply


def test_a_rejected_entitled_key_is_a_delivery_failure_not_a_boundary_pass(caplog):
    p3 = _phase3([_res(u, 401, ok=True, refused=True, auth=True) for u in REPORTS], caplog)
    assert p3.success is False and "delivery_class=ENTITLED_CREDENTIAL_REJECTED" in p3.message
    assert "ENTITLED_CREDENTIAL_REJECTED" in caplog.text and "RESTRICTED_CREDENTIAL_REQUIRED" not in caplog.text


def test_publication_gate_denial_keeps_its_original_verdict(caplog):
    p3 = _phase3([_res(u, 404, ok=True, gate=True) for u in REPORTS], caplog)
    assert p3.success is False and "delivery_class=NO_CUSTOMER_READY_REPORT_DELIVERED" in p3.message
    assert "NO_CUSTOMER_READY_REPORT_DELIVERED" in caplog.text


def test_an_authenticated_200_is_delivery_to_a_paying_customer(caplog):
    p3 = _phase3([_res(u, 200, auth=True) for u in REPORTS], caplog)
    assert p3.success is True and "delivery_class=DELIVERED_AUTHENTICATED" in p3.message


def test_anonymous_200_behaviour_is_unchanged(caplog):
    p3 = _phase3([_res(u, 200) for u in REPORTS], caplog)
    assert p3.success is True and "delivery_class=DELIVERED_ANONYMOUS" in p3.message


# ── the live catalog (a paid surface) names its refusal instead of failing as a transport error ──

def test_catalog_refusal_without_a_key_is_credential_required():
    with patch.object(dcv, "_platform_open", side_effect=_http_error(BASE + "/api/reports/index.json", 401)):
        with pytest.raises(RuntimeError, match=r"^RESTRICTED_CREDENTIAL_REQUIRED: HTTP 401"):
            dcv._fetch_live_customer_ready_catalog()


def test_catalog_refusal_with_a_key_is_credential_rejected(monkeypatch):
    monkeypatch.setenv(dcv.CREDENTIAL_ENV, KEY)
    with patch.object(dcv, "_platform_open", side_effect=_http_error(BASE + "/api/reports/index.json", 403)):
        with pytest.raises(RuntimeError, match=r"^ENTITLED_CREDENTIAL_REJECTED: HTTP 403") as e:
            dcv._fetch_live_customer_ready_catalog()
    assert KEY not in str(e.value)


def test_a_catalog_server_error_is_still_a_transport_error():
    with patch.object(dcv, "_platform_open", side_effect=_http_error(BASE + "/api/reports/index.json", 500)):
        with pytest.raises(urllib.error.HTTPError):
            dcv._fetch_live_customer_ready_catalog()


def test_a_refused_catalog_blocks_selection_with_a_named_reason_and_phase3_carries_it(tmp_path, monkeypatch, caplog):
    local = tmp_path / "index.json"
    local.write_text('{"reports": []}', encoding="utf-8")
    monkeypatch.setattr(dcv, "REPORTS_CATALOG_PATH", local)
    caplog.set_level(logging.ERROR)
    with patch.object(dcv, "_platform_open", side_effect=_http_error(BASE + "/api/reports/index.json", 401)):
        latest, historical = dcv._select_customer_ready_cohorts({"files": {}})
    assert (latest, historical) == ([], [])
    assert "CURRENT_READY_SELECTION_BLOCKED: RESTRICTED_CREDENTIAL_REQUIRED" in caplog.text
    p3 = dcv.phase3_incremental_retry([], {}, [])
    assert p3.success is False
    assert "NO_CANONICAL_LATEST_REPORT_EVIDENCE" in p3.message and "selection_blocked=RESTRICTED_CREDENTIAL_REQUIRED" in p3.message


# ── nothing about the production workflow or the access policy changed ──────────────────────────

def test_the_validator_does_not_touch_the_policy_or_any_workflow():
    src = (REPO / "scripts" / "deployment_convergence_validator.py").read_text(encoding="utf-8")
    assert "ADMIN_SECRET" not in src and "Authorization" not in src       # an operator secret is never an entitlement
    assert src.count('add_header("X-API-Key"') == 1                       # one place attaches the key


# ── a gate denial now says WHY (the 2026-12-07 log could not) ───────────────────────────────────

def test_a_gate_denial_records_the_state_and_reason_codes_of_the_same_verdict():
    verdict = {"state": "REJECTED", "customer_ready": False, "reason_codes": ["P26_REJECTED", "P21_BELOW_MINIMUM"],
               "scores": {"P26_GRADE": "F"}}
    url = REPORTS[0]
    with patch.object(dcv, "query_publication_status", return_value=verdict):
        assert dcv._is_expected_publication_rejection(url) is True
    assert dcv._GATE_DETAIL[url] == {"state": "REJECTED", "reasons": ["P26_REJECTED", "P21_BELOW_MINIMUM"]}


def test_a_ready_or_unknown_verdict_records_nothing_and_keeps_its_old_answer():
    with patch.object(dcv, "query_publication_status", return_value={"state": "CUSTOMER_READY", "customer_ready": True}):
        assert dcv._is_expected_publication_rejection(REPORTS[0]) is False
    with patch.object(dcv, "query_publication_status", return_value=None):
        assert dcv._is_expected_publication_rejection(REPORTS[1]) is False      # could not be determined: fail closed, as before
    assert dcv._GATE_DETAIL == {}


def test_gate_detail_is_allowlisted_and_bounded():
    d = dcv._bounded_gate_detail({"state": "BLOCKED <script>", "reason_codes": ["OK_CODE"] + ["bad code!", "x" * 80, 7, None] + [f"R{i}" for i in range(20)]})
    assert d["state"] == "UNKNOWN" and "bad code!" not in d["reasons"] and len(d["reasons"]) <= 8
    assert all(len(r) <= 64 for r in d["reasons"]) and d["reasons"][0] == "OK_CODE"
    assert dcv._bounded_gate_detail({"reason_codes": "not-a-list"}) == {"state": "UNKNOWN", "reasons": []}


def test_gate_reason_summary_is_ranked_and_capped():
    for i in range(6):
        dcv._GATE_DETAIL[f"u{i}"] = {"state": "REJECTED", "reasons": ["P26_REJECTED"] + (["P21_BELOW_MINIMUM"] if i < 4 else []) + [f"X{i}"]}
    dcv._GATE_DETAIL["empty"] = {"state": "BLOCKED", "reasons": []}
    out = dcv.gate_reason_summary(limit=3)
    assert out.split(",")[:2] == ["P26_REJECTEDx6", "P21_BELOW_MINIMUMx4"] and len(out.split(",")) == 3
    assert "NO_REASON_REPORTED" in dcv.gate_reason_summary(limit=50)


def test_phase3_names_the_withholding_reasons_when_the_gate_denied_everything(caplog):
    for u in REPORTS:
        dcv._GATE_DETAIL[u] = {"state": "REJECTED", "reasons": ["P26_REJECTED"]}
    p3 = _phase3([_res(u, 404, ok=True, gate=True) for u in REPORTS], caplog)
    assert p3.success is False and "delivery_class=NO_CUSTOMER_READY_REPORT_DELIVERED gate_reasons=P26_REJECTEDx3" in p3.message
    assert "gate reasons: P26_REJECTEDx3" in caplog.text


def test_refusals_never_borrow_gate_reasons(caplog):
    dcv._GATE_DETAIL[REPORTS[0]] = {"state": "REJECTED", "reasons": ["P26_REJECTED"]}
    p3 = _phase3([_res(u, 401, ok=True, refused=True) for u in REPORTS], caplog)
    assert "gate_reasons" not in p3.message
