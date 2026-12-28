"""Owner control of the weekly brief email: right request, credential never shown, clear stops."""
import base64
import io
import json
import re
import sys
import types
import urllib.error
from pathlib import Path

import pytest

from ops.local_factory import weekly_brief as wb

ROOT = Path(__file__).resolve().parents[1]
MODULE = (ROOT / "workers/intel-gateway/src/weekly-brief-email.js").read_text(encoding="utf-8")


@pytest.fixture
def run(tmp_path, monkeypatch, capsys):
    (tmp_path / "credential.txt").write_text(base64.b64encode(b"sealed-value").decode(), encoding="ascii")
    monkeypatch.setitem(sys.modules, "uptime_check", types.SimpleNamespace(unprotect=lambda b: b"open-" + b))
    calls = []

    def go(*args, status=200, answer=None, error=None):
        def opened(self, req, timeout):
            calls.append((req.get_method(), req.full_url, json.loads(req.data) if req.data else None, req.get_header("X-admin-secret")))
            if error:
                raise error
            body = io.BytesIO(json.dumps(answer or {"enabled": False}).encode())
            if status != 200:
                raise urllib.error.HTTPError(req.full_url, status, "x", {}, body)
            body.status = 200
            return body
        monkeypatch.setattr("urllib.request.OpenerDirector.open", opened)
        code = None
        try:
            wb.main([*args, "--home", str(tmp_path)])
        except SystemExit as stop:
            code = str(stop)
        return code, capsys.readouterr().out + str(code), calls
    return go


@pytest.mark.parametrize("action, method, body", [
    ("status", "GET", None), ("test", "POST", {"action": "test", "to": "bivash@cyberdudebivash.com"}),
    ("enable", "POST", {"action": "enable"}), ("disable", "POST", {"action": "disable"})])
def test_each_action_sends_one_request_and_never_shows_the_credential(run, action, method, body):
    code, out, calls = run(action)
    assert code is None and "sealed-value" not in out
    assert calls == [(method, wb.URL, body, "open-sealed-value")]


def test_refusals_and_a_lost_connection_are_plain_stops(run):
    for kwargs, text in (({"status": 403}, "refused"), ({"status": 409, "answer": {"error": "feed_not_fresh"}}, "NOT DONE"), ({"error": OSError("x")}, "NO ANSWER")):
        code, out, _ = run("enable", **kwargs)
        assert text in out and "SWITCHED ON" not in out and "sealed-value" not in out


def test_a_missing_credential_stops_before_any_request(run, tmp_path):
    (tmp_path / "credential.txt").unlink()
    assert "not found" in run("status")[0] and run("status")[2] == []


def test_address_and_test_recipients_match_the_worker():
    assert wb.URL.endswith(re.search(r'ADMIN_PATH = "([^"]+)"', MODULE)[1])
    allowed = re.findall(r'"([^"]+@[^"]+)"', re.search(r"TEST_RECIPIENTS = Object.freeze\((.*?)\)", MODULE)[1])
    assert allowed == ["bivash@cyberdudebivash.com", "contact@cyberdudebivash.in"]
    for address in allowed:
        assert address in Path(wb.__file__).read_text(encoding="utf-8")
