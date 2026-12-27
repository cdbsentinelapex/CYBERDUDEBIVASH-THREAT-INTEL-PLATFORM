"""The replacement credential: nothing changes in a check, only one value changes in a run, and every failure goes back."""
import base64
import json
import shutil
from pathlib import Path

import pytest

from ops.local_factory import uptime_credential as cred

ROOT = Path(__file__).resolve().parents[1]
NEW = "11111111-2222-3333-4444-555555555555"


class Cloud:
    """Cloudflare and the live site in memory. `fail` names the step that goes wrong."""

    def __init__(self, fail=""):
        self.fail, self.calls, self.live, self.value, self.versions = fail, [], {cred.EXPECTED: 100}, "old", [cred.EXPECTED]

    def view(self, version):
        rows = [{"type": "secret_text", "name": cred.NAME}, {"type": "plain_text", "name": "A", "text": "changed" if version == NEW and self.fail == "content" else "1"}]
        return {"resources": {"bindings": rows, "script": {"etag": "e"}, "script_runtime": {"compatibility_date": "x"}}}

    def wrangler(self, *args, stdin=None):
        self.calls.append(args)
        assert not self.value or self.value == "old" or self.value not in " ".join(args)
        if args[:2] == ("deployments", "status"):
            return json.dumps({"versions": [{"version_id": v, "percentage": p} for v, p in self.live.items()]})
        if args[:2] == ("versions", "list"):
            return json.dumps([{"id": v, "number": n} for n, v in enumerate(self.versions)])
        if args[:2] == ("versions", "view"):
            return json.dumps(self.view(args[2]))
        if args[:3] == ("versions", "secret", "put"):
            if self.fail == "put":
                raise cred.Stop("refused")
            self.value = stdin
            self.versions.append(NEW)
            return f"Success! Created version {NEW} with secret"
        assert args[:2] == ("versions", "deploy")
        specs = dict(a.split("@") for a in args[2:] if "@" in a)
        if self.fail == "switch" and specs.get(NEW) == "100":
            raise KeyboardInterrupt
        self.live = {v: int(p) for v, p in specs.items()}
        return ""

    def request(self, path, version="", secret=""):
        served = version or max(self.live, key=self.live.get)
        if path == "/api/sla/ping":
            right = self.value if served == NEW else "old"
            bad = self.fail == "test" and version or self.fail == "live" and not version
            return (200 if secret == right and not bad else 403), {}
        return 200, {"deploy_commit_sha": "c"}


@pytest.fixture
def start(tmp_path, monkeypatch):
    for path in ("ops/local_factory/uptime_check.py", "ops/local_factory/locking.py", "scripts/sla_heartbeat.py", "scripts/cdb_safe_http.py"):
        shutil.copy(ROOT / path, tmp_path)
    monkeypatch.delitem(__import__("sys").modules, "uptime_check", raising=False)
    monkeypatch.syspath_prepend(str(tmp_path))
    import uptime_check
    monkeypatch.setattr(uptime_check, "protect", lambda b: b[::-1])
    monkeypatch.setattr(uptime_check, "unprotect", lambda b: b[::-1])
    monkeypatch.setattr(cred.time, "sleep", lambda s: None)

    def go(cloud, *args):
        monkeypatch.setattr(cred, "wrangler", cloud.wrangler)
        monkeypatch.setattr(cred, "request", cloud.request)
        return cred.main(["--home", str(tmp_path), *args])
    go.home = tmp_path
    yield go
    __import__("sys").modules.pop("uptime_check", None)


def test_check_changes_nothing(start, capsys):
    cloud = Cloud()
    start(cloud)
    assert "CHECKS PASSED. Nothing was changed." in capsys.readouterr().out
    assert not list(start.home.glob("credential*")) and all(c[:2] in {("deployments", "status"), ("versions", "list"), ("versions", "view")} for c in cloud.calls)


def test_apply_changes_one_value_and_never_shows_it(start, capsys):
    cloud = Cloud()
    start(cloud, "--apply")
    out = capsys.readouterr().out
    assert "CREDENTIAL READY." in out and cloud.live == {NEW: 100} and len(cloud.value) >= 48 and cloud.value not in out
    assert base64.b64decode((start.home / "credential.txt").read_text())[::-1].decode() == cloud.value and not (start.home / "credential.new").exists()
    deploys = [c[2:4] for c in cloud.calls if c[:2] == ("versions", "deploy")]
    assert deploys[0] == (f"{NEW}@0", f"{cred.EXPECTED}@100")      # tested before customers get it


@pytest.mark.parametrize("fail,text", [("put", "NOT CHANGED"), ("content", "NOT CHANGED"), ("test", "ROLLED BACK"), ("switch", "ROLLED BACK"), ("live", "ROLLED BACK")])
def test_every_failure_goes_back(start, fail, text):
    cloud = Cloud(fail)
    with pytest.raises(cred.Stop, match=text) as stop:
        start(cloud, "--apply")
    assert cloud.live == {cred.EXPECTED: 100} and not list(start.home.glob("credential*")) and (cloud.value == "old" or cloud.value not in str(stop.value))


@pytest.mark.parametrize("change", [lambda c: c.live.update({cred.EXPECTED: 90, NEW: 10}), lambda c: c.versions.append(NEW)])
def test_an_unexpected_gateway_stops_before_any_change(start, change):
    cloud = Cloud()
    change(cloud)
    with pytest.raises(cred.Stop, match="NOTHING CHANGED"):
        start(cloud, "--apply")
    assert not any(c[:3] == ("versions", "secret", "put") or c[:2] == ("versions", "deploy") for c in cloud.calls)


def test_wrangler_hides_the_value(monkeypatch, tmp_path):
    npx = tmp_path / "npx"
    npx.write_text("#!/bin/sh\nread v\necho \"args $*\"; echo \"got $v\"; exit ${FAIL:-0}\n")
    npx.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path), prepend=":")
    out = cred.wrangler("versions", "secret", "put", cred.NAME, stdin="hidden-value")
    assert "hidden-value" not in out and "got [hidden]" in out and f"--name {cred.WORKER}" in out
    monkeypatch.setenv("FAIL", "1")
    with pytest.raises(cred.Stop) as stop:
        cred.wrangler("versions", "secret", "put", cred.NAME, stdin="hidden-value")
    assert "hidden-value" not in str(stop.value)
