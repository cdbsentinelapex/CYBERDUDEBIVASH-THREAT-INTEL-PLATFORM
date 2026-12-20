"""
tests/test_sla_heartbeat.py

External uptime heartbeat (2026-09-26). /api/sla/* computed uptime from
POST /api/sla/ping heartbeats that nothing ever sent, so every SLA surface
reported insufficient_data. scripts/sla_heartbeat.py (run every 10 minutes
by .github/workflows/sla-heartbeat.yml) probes /api/health from outside the
Worker and replays results it could not deliver while the Worker was down.
No network: probe and POST are injected.
"""
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from scripts import sla_heartbeat as hb

REPO = Path(__file__).resolve().parent.parent
WORKFLOW = REPO / ".github" / "workflows" / "sla-heartbeat.yml"


def _seq(*results):
    it = iter(results)
    return lambda target: next(it)


def test_up_on_first_probe():
    r = hb.probe("https://t", retry_pause=0, probe_fn=_seq((True, 120, "health=ok")))
    assert r["ok"] is True and r["latency_ms"] == 120
    assert r["component"] == "intel-gateway"
    assert re.fullmatch(r"[A-Za-z0-9._:-]{1,64}", r["probe_id"])
    assert r["observed_at"].endswith("Z")


def test_one_dropped_connection_is_not_an_outage():
    r = hb.probe("https://t", retry_pause=0,
                 probe_fn=_seq((False, 15000, "TimeoutError"), (True, 90, "health=ok")))
    assert r["ok"] is True
    assert "retry" in r["note"]


def test_two_failures_are_down():
    r = hb.probe("https://t", retry_pause=0,
                 probe_fn=_seq((False, 10, "HTTP 503"), (False, 12, "HTTP 503")))
    assert r["ok"] is False
    assert "HTTP 503" in r["note"]



def test_worker_alive_does_not_mask_customer_readiness_503():
    calls = []
    def liveness(target):
        calls.append(target)
        return "worker_liveness=alive"
    result = hb.probe(
        "https://example.invalid", retry_pause=0,
        probe_fn=_seq((False, 5, "HTTP 503"), (False, 4, "HTTP 503")),
        liveness_fn=liveness,
    )
    assert result["ok"] is False, "SLA readiness incident must remain a failed heartbeat"
    assert result["component"] == "intel-gateway"
    assert "HTTP 503" in result["note"]
    assert "worker_liveness=alive" in result["note"]
    assert calls == ["https://example.invalid"]


def test_healthy_probe_never_spends_extra_worker_liveness_read():
    calls = []
    def liveness(target):
        calls.append(target)
        return "worker_liveness=alive"
    result = hb.probe(
        "https://example.invalid", retry_pause=0,
        probe_fn=_seq((True, 3, "health=ok")), liveness_fn=liveness,
    )
    assert result["ok"] is True
    assert calls == []


def test_http_200_with_degraded_status_is_not_counted_healthy(monkeypatch):
    class Response:
        status = 200
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def read(self, cap):
            return b'{"status":"degraded","reason":"intelligence_stale"}'
    monkeypatch.setattr(hb.urllib.request, "urlopen", lambda req, timeout: Response())
    up, ms, note = hb.probe_once("https://example.invalid")
    assert up is False and ms >= 0
    assert "health=degraded" in note


def test_worker_live_fallback_validates_json_and_exact_service(monkeypatch):
    class Response:
        status = 200
        def __init__(self, body):
            self.body = body
        def __enter__(self):
            return self
        def __exit__(self, *args):
            return False
        def read(self, cap):
            assert cap <= 4096
            return self.body
    bodies = (
        b'{"status":"alive","service":"sentinel-apex"}',
        b'{"status":"alive","service":"untrusted"}',
        b'{"status":"down","service":"sentinel-apex"}',
    )
    for body, expected in zip(bodies, ("worker_liveness=alive", "worker_liveness=invalid_response", "worker_liveness=invalid_response")):
        monkeypatch.setattr(hb.urllib.request, "urlopen", lambda req, timeout, body=body: Response(body))
        assert hb.probe_worker_liveness("https://example.invalid") == expected


def test_degraded_readiness_still_exits_nonzero_and_reports_precise_scope(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("WORKER_ADMIN_SECRET", "test-secret")
    monkeypatch.setenv("SLA_PENDING_FILE", str(tmp_path / "pending.json"))
    monkeypatch.setattr(hb, "probe", lambda target: {
        "ok": False, "latency_ms": 50,
        "note": "HTTP 503; retry: HTTP 503; worker_liveness=alive",
        "component": "intel-gateway", "region": "github-actions",
        "observed_at": "2026-10-09T04:20:00Z", "probe_id": "local-1",
    })
    monkeypatch.setattr(hb, "_post", lambda u, secret, payload: True)
    assert hb.main() == 1
    out = capsys.readouterr().out
    assert "INTELLIGENCE_DEGRADED" in out
    assert "Worker is alive" in out
    assert "readiness is DOWN" not in out



def test_deliver_batches_oldest_first_and_keeps_the_rest_on_failure():
    pending = [{"probe_id": f"p{i}"} for i in range(1200)]
    sent = []

    def post(url, secret, payload):
        if len(sent) == 2:
            return False
        sent.append([p["probe_id"] for p in payload["pings"]])
        return True

    remaining = hb.deliver("https://t", "s", pending, post=post)
    assert [len(b) for b in sent] == [500, 500]
    assert sent[0][0] == "p0"
    assert [p["probe_id"] for p in remaining] == [f"p{i}" for i in range(1000, 1200)]


def test_pending_buffer_is_capped(tmp_path):
    f = tmp_path / "pending.json"
    hb.save_pending(f, [{"i": i} for i in range(hb.PENDING_CAP + 50)])
    kept = hb.load_pending(f)
    assert len(kept) == hb.PENDING_CAP and kept[0] == {"i": 50}


def test_corrupt_buffer_is_ignored(tmp_path):
    f = tmp_path / "pending.json"
    f.write_text("{not json")
    assert hb.load_pending(f) == []


def _run_main(monkeypatch, tmp_path, probe_results, post):
    monkeypatch.setenv("WORKER_ADMIN_SECRET", "s")
    monkeypatch.setenv("SLA_PENDING_FILE", str(tmp_path / "pending.json"))
    monkeypatch.setattr(hb, "RETRY_PAUSE_S", 0)
    monkeypatch.setattr(hb, "probe_once", _seq(*probe_results))
    monkeypatch.setattr(hb, "_post", post)
    monkeypatch.setattr(hb.time, "sleep", lambda s: None)
    return hb.main()


def test_outage_is_buffered_then_replayed(monkeypatch, tmp_path):
    delivered = []
    # Run 1: Worker down -> probe fails, POST fails, result is buffered.
    code = _run_main(monkeypatch, tmp_path, [(False, 1, "ConnectionError"), (False, 1, "ConnectionError")],
                     lambda u, s, p: False)
    assert code == 1
    buffered = json.loads((tmp_path / "pending.json").read_text())
    assert len(buffered) == 1 and buffered[0]["ok"] is False

    # Run 2: back up -> both results delivered, the old one with its original time.
    def post(u, s, p):
        delivered.extend(p["pings"])
        return True
    code = _run_main(monkeypatch, tmp_path, [(True, 80, "health=ok")], post)
    assert code == 0
    assert [p["ok"] for p in delivered] == [False, True]
    assert delivered[0]["observed_at"] == buffered[0]["observed_at"]
    assert json.loads((tmp_path / "pending.json").read_text()) == []


def test_missing_secret_exits_2(monkeypatch):
    monkeypatch.delenv("WORKER_ADMIN_SECRET", raising=False)
    assert hb.main() == 2


def test_rejected_secret_exits_2_and_keeps_the_result(monkeypatch, tmp_path):
    def post(u, s, p):
        raise PermissionError("/api/sla/ping rejected the admin secret (403)")
    assert _run_main(monkeypatch, tmp_path, [(True, 50, "health=ok")], post) == 2
    assert len(json.loads((tmp_path / "pending.json").read_text())) == 1


# -- The workflow ---------------------------------------------------------------
@pytest.fixture(scope="module")
def wf():
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


def test_workflow_schedule_and_least_privilege(wf):
    on = wf.get("on") or wf.get(True)
    # Lean CI-only profile (2026-12-02): the 10-minute probe moved to the local factory; Actions keeps the
    # workflow manual-only. Least-privilege and concurrency below still apply when it is run by hand.
    assert "schedule" not in on
    assert "workflow_dispatch" in on
    assert "pull_request_target" not in on
    assert wf["permissions"] == {"contents": "read"}
    assert wf["concurrency"]["cancel-in-progress"] is False


def test_workflow_actions_are_sha_pinned_and_secret_is_scoped(wf):
    steps = wf["jobs"]["heartbeat"]["steps"]
    for s in steps:
        if "uses" in s:
            assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", s["uses"]), s["uses"]
    probe = next(s for s in steps if s.get("run", "").startswith("python3 scripts/sla_heartbeat.py"))
    assert probe["env"] == {"WORKER_ADMIN_SECRET": "${{ secrets.WORKER_ADMIN_SECRET }}"}
    save = next(s for s in steps if "cache/save" in s.get("uses", ""))
    assert save["if"] == "always()", "undelivered heartbeats must survive a red (DOWN) run"



def test_workflow_sparse_checkout_includes_http_helper_and_imports_offline(wf, tmp_path):
    """Exercise the actual declared file set, not the full repository import path."""
    steps = wf["jobs"]["heartbeat"]["steps"]
    checkout = next(s for s in steps if s.get("uses", "").startswith("actions/checkout@"))
    settings = checkout["with"]
    assert settings["sparse-checkout-cone-mode"] is False
    paths = set(settings["sparse-checkout"].split())
    required = {"scripts/sla_heartbeat.py", "scripts/cdb_safe_http.py"}
    assert required <= paths, "sparse checkout must include the hardened HTTP dependency"
    # This deliberately models the current literal-file checkout contract.
    # A future switch to directory patterns needs an updated packaging test.
    for relative in sorted(paths):
        source = REPO / relative
        assert source.is_file(), relative
        destination = tmp_path / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
    # Isolated interpreter: no inherited PYTHONPATH, no main(), no live probe.
    command = [
        sys.executable, "-I", "-c",
        "import runpy, sys; sys.path.insert(0, 'scripts'); "
        "runpy.run_path('scripts/sla_heartbeat.py', run_name='heartbeat_import_test')",
    ]
    result = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, timeout=15)
    assert result.returncode == 0, result.stderr

    # Negative control: reproduce the original production packaging defect.
    (tmp_path / "scripts" / "cdb_safe_http.py").unlink()
    result = subprocess.run(command, cwd=tmp_path, capture_output=True, text=True, timeout=15)
    assert result.returncode != 0, "missing helper must fail the isolated import"
    assert "ModuleNotFoundError" in result.stderr



def test_batch_size_matches_the_worker_cap():
    js = (REPO / "workers" / "intel-gateway" / "src" / "sla-monitor.js").read_text(encoding="utf-8")
    assert re.search(r"const SLA_MAX_BATCH\s*=\s*%d;" % hb.BATCH, js)


# -- Pages that render /api/sla/status ------------------------------------------
def _sla_pages():
    pages = [p for p in list(REPO.glob("*.html")) + list((REPO / "dashboard").glob("*.html"))
             if "/api/sla/status" in p.read_text(encoding="utf-8", errors="ignore")]
    assert len(pages) >= 3
    return pages


def test_no_page_defaults_missing_uptime_to_100():
    """Heartbeat data now exists, but until it does (and for unmonitored
    components) uptime is null: pages must not render that as 100%."""
    pat = re.compile(r"uptime(_pct_30d)?\s*\|\|\s*100\b")
    offenders = [p.name for p in _sla_pages() if pat.search(p.read_text(encoding="utf-8"))]
    assert offenders == []


def test_null_sla_met_is_not_rendered_as_breached():
    html = (REPO / "dashboard" / "enterprise_dashboard.html").read_text(encoding="utf-8")
    assert "d.sla_met_enterprise?'MET ✓':'BREACHED ✗'" not in html
    assert "d.sla_met_enterprise===false?'BREACHED ✗'" in html


def test_pages_render_monitoring_delayed_as_no_data_not_outage():
    """GitHub's scheduler is best-effort; a late heartbeat is reported as
    monitoring_delayed, and pages must not render that as an outage."""
    status = (REPO / "status.html").read_text(encoding="utf-8")
    assert "comp.status === 'monitoring_delayed'" in status and "'Monitoring Delayed'" in status
    assert "comp.status === 'degraded'" in status
    dash = (REPO / "dashboard" / "enterprise_dashboard.html").read_text(encoding="utf-8")
    assert "d.status==='monitoring_delayed'?'Monitoring delayed'" in dash
    js = (REPO / "workers" / "intel-gateway" / "src" / "sla-monitor.js").read_text(encoding="utf-8")
    assert '"monitoring_delayed"' in js


# -- 403 taxonomy, atomic buffer, probe identity (2026-12-20) ---------------------
# The heartbeat POST used to turn every 403 into one PermissionError with the body thrown away, so a Worker-side
# secret mismatch, a wrong header and a Cloudflare edge block all looked identical. These pin the classification
# contract against the Worker's real denial codes (sla-monitor.js) so the two cannot drift apart.
import email.message  # noqa: E402
import io  # noqa: E402
import time  # noqa: E402
import urllib.error  # noqa: E402

WORKER_SRC = REPO / "workers" / "intel-gateway" / "src" / "sla-monitor.js"


def _http_error(code, body=b"", **headers):
    msg = email.message.Message()
    for k, v in headers.items():
        msg[k.replace("_", "-")] = v
    return urllib.error.HTTPError("https://t/api/sla/ping", code, "x", msg, io.BytesIO(body))


def _worker_403(code=None, message="Admin secret required for SLA ping."):
    doc = {"error": True, "message": message, "rid": "r", "version": "201.0"}
    if code:
        doc["code"] = code
    return json.dumps(doc).encode()


def test_denial_codes_match_the_worker_source():
    src = WORKER_SRC.read_text(encoding="utf-8")
    block = re.search(r"SLA_PING_DENIAL_CODES\s*=\s*Object\.freeze\(\{(.*?)\}\)", src, re.S).group(1)
    worker_codes = set(re.findall(r'"([A-Z_]+)"', block))
    assert worker_codes == set(hb.WORKER_DENIAL_CODES)
    assert worker_codes | {hb.CODE_LEGACY_WORKER, hb.CODE_EDGE, hb.CODE_UNCLASSIFIED} <= set(hb.OPERATOR_HINTS)
    assert hb.LEGACY_DENIAL_MESSAGE in src, "the legacy body the prober recognises must still be the Worker's message"


@pytest.mark.parametrize("code", sorted(hb.WORKER_DENIAL_CODES))
def test_worker_coded_denials_are_passed_through(code):
    assert hb.classify_ping_forbidden({"X-Sentinel-Version": "201.0"}, _worker_403(code)) == code


def test_legacy_worker_denial_is_distinguished_from_an_edge_block():
    assert hb.classify_ping_forbidden({"X-Sentinel-Version": "201.0"}, _worker_403()) == hb.CODE_LEGACY_WORKER
    # Fingerprint by body alone too (a proxy may strip the header).
    assert hb.classify_ping_forbidden({}, _worker_403()) == hb.CODE_LEGACY_WORKER


@pytest.mark.parametrize("body,headers", [
    (b"<html><title>Attention Required! | Cloudflare</title></html>", {"Server": "cloudflare", "cf-mitigated": "challenge"}),
    (b"error code: 1010", {"Server": "cloudflare"}),
    (b"", {}),
    (b'{"error": "blocked"}', {"Server": "cloudflare"}),          # JSON but not the Worker's shape
    (b"\xff\xfe not utf8", {}),
])
def test_a_403_that_did_not_come_from_the_worker_is_an_edge_block(body, headers):
    assert hb.classify_ping_forbidden(headers, body) == hb.CODE_EDGE


def test_unknown_worker_403_and_unusable_headers_never_raise():
    assert hb.classify_ping_forbidden({"X-Sentinel-Version": "201.0"}, _worker_403("SOMETHING_NEW", message="m")) == hb.CODE_UNCLASSIFIED
    assert hb.classify_ping_forbidden(None, b"[]") == hb.CODE_EDGE

    class Hostile:
        def get(self, name):
            raise RuntimeError("boom")
    assert hb.classify_ping_forbidden(Hostile(), _worker_403(None)) == hb.CODE_LEGACY_WORKER


def test_post_raises_a_classified_error_only_for_403(monkeypatch):
    def opener(code, body=b"", **h):
        def _open(req, timeout=None):
            raise _http_error(code, body, **h)
        return _open
    monkeypatch.setattr(hb, "safe_urlopen", opener(403, _worker_403("ADMIN_SECRET_REJECTED"), X_Sentinel_Version="201.0"))
    with pytest.raises(hb.HeartbeatAuthError) as exc:
        hb._post("https://t/api/sla/ping", "s", {"pings": []})
    assert exc.value.code == "ADMIN_SECRET_REJECTED" and isinstance(exc.value, PermissionError)
    for status in (429, 500, 502, 503):                      # throttled or unavailable: buffer and replay, never an auth failure
        monkeypatch.setattr(hb, "safe_urlopen", opener(status))
        assert hb._post("https://t/api/sla/ping", "s", {"pings": []}) is False


def test_main_reports_the_code_exits_2_keeps_the_buffer_and_never_prints_the_secret(monkeypatch, tmp_path, capsys):
    secret = "s3cr3t-must-not-appear-0123456789"
    def post(u, s, p):
        raise hb.HeartbeatAuthError("ADMIN_SECRET_HEADER_WRONG")
    monkeypatch.setenv("WORKER_ADMIN_SECRET", secret)
    monkeypatch.setenv("SLA_PENDING_FILE", str(tmp_path / "pending.json"))
    monkeypatch.setattr(hb, "RETRY_PAUSE_S", 0)
    monkeypatch.setattr(hb, "probe_once", _seq((True, 5, "health=ok")))
    monkeypatch.setattr(hb, "_post", post)
    assert hb.main() == 2
    out = capsys.readouterr()
    text = out.out + out.err
    assert "SLA_HEARTBEAT_AUTH_DENIED code=ADMIN_SECRET_HEADER_WRONG" in text
    assert "X-Admin-Secret" in text and secret not in text
    assert len(json.loads((tmp_path / "pending.json").read_text())) == 1


def test_a_plain_permission_error_still_exits_2_with_a_generic_code(monkeypatch, tmp_path, capsys):
    def post(u, s, p):
        raise PermissionError("legacy")
    assert _run_main(monkeypatch, tmp_path, [(True, 5, "health=ok")], post) == 2
    assert "code=ADMIN_SECRET_REJECTED_UNCLASSIFIED" in capsys.readouterr().out


def test_local_probe_ids_are_unique_so_the_worker_does_not_dedupe_them_away(monkeypatch):
    monkeypatch.delenv("GITHUB_RUN_ID", raising=False)
    monkeypatch.delenv("GITHUB_RUN_ATTEMPT", raising=False)
    a = hb.probe("https://t", retry_pause=0, probe_fn=_seq((True, 1, "health=ok")))
    time.sleep(0.003)
    b = hb.probe("https://t", retry_pause=0, probe_fn=_seq((True, 1, "health=ok")))
    assert a["probe_id"] != b["probe_id"] and a["probe_id"] != "gh-local-1"
    for r in (a, b):
        assert re.fullmatch(r"[A-Za-z0-9._:-]{1,64}", r["probe_id"])


def test_actions_probe_id_format_is_unchanged(monkeypatch):
    monkeypatch.setenv("GITHUB_RUN_ID", "123456")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    assert hb.probe("https://t", retry_pause=0, probe_fn=_seq((True, 1, "health=ok")))["probe_id"] == "gh-123456-2"


def test_pending_buffer_write_is_atomic(monkeypatch, tmp_path):
    f = tmp_path / "pending.json"
    hb.save_pending(f, [{"probe_id": "old"}])
    def boom(src, dst):
        raise OSError("disk full")
    monkeypatch.setattr(hb.os, "replace", boom)
    with pytest.raises(OSError):
        hb.save_pending(f, [{"probe_id": "new"}])
    monkeypatch.undo()
    assert hb.load_pending(f) == [{"probe_id": "old"}], "a failed write must leave the previous buffer intact"
    assert sorted(p.name for p in tmp_path.iterdir()) == ["pending.json"], "no temp file may be left behind"


def test_pending_buffer_round_trip_is_idempotent(tmp_path):
    f = tmp_path / "nested" / "pending.json"
    data = [{"probe_id": f"p{i}", "ok": True} for i in range(3)]
    hb.save_pending(f, data)
    first = f.read_bytes()
    hb.save_pending(f, hb.load_pending(f))
    assert f.read_bytes() == first and hb.load_pending(f) == data


def test_foreign_buffer_entries_are_not_replayed(tmp_path):
    f = tmp_path / "pending.json"
    f.write_text(json.dumps([1, "x", None, {"probe_id": "ok"}]))
    assert hb.load_pending(f) == [{"probe_id": "ok"}]
