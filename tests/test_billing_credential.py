"""One billing admin credential on both Workers: a check changes nothing, and any failure takes both Workers back."""
import base64
import json
import shutil
import sys
from pathlib import Path

import pytest

from ops.local_factory import billing_credential as bc
from ops.local_factory import uptime_credential as cf

ROOT = Path(__file__).resolve().parents[1]
NEW = {bc.BILLING: "11111111-2222-3333-4444-555555555555", bc.GATEWAY: "66666666-7777-8888-9999-000000000000"}
REPORT = {"verdict": "BLOCKED", "queue": {"refunds": [1, 2], "none": []}, "checks": [
    {"id": "a", "ok": True, "blocking": True, "detail": "fine"}, {"id": "b", "ok": False, "blocking": True, "detail": "bad", "fix": "do this"},
    {"id": "c", "ok": False, "blocking": False, "detail": "later", "fix": "do that"}]}


class Cloud:
    """Both Workers in memory. `fail` is (Worker, step)."""

    def __init__(self, fail=(None, None)):
        self.fail, self.calls = fail, []
        self.live = {w: {v: 100} for w, v in bc.WORKERS.items()}
        self.versions = {w: [v] for w, v in bc.WORKERS.items()}
        self.value = {}
        self.mark = None        # Cloudflare's code mark of the new version

    def failing(self, worker, step):
        return self.fail == (worker, step)

    def wrangler(self, *args, stdin=None):
        w = cf.WORKER
        self.calls.append((w, *args))
        assert not any(v in " ".join(args) for v in self.value.values())
        if args[:2] == ("deployments", "status"):
            return json.dumps({"versions": [{"version_id": v, "percentage": p} for v, p in self.live[w].items()]})
        if args[:2] == ("versions", "list"):
            return json.dumps([{"id": v, "number": n} for n, v in enumerate(self.versions[w])])
        if args[:2] == ("versions", "view"):
            new = args[2] == NEW[w]
            rows = [{"type": "plain_text", "name": "A", "text": "2" if new and self.failing(w, "content") else "1"}]
            if new:
                rows.append({"type": "secret_text", "name": bc.NAME})
            return json.dumps({"resources": {"bindings": rows, "script": {"etag": self.mark or bc.CODE[w][-1] if new else bc.CODE[w][0]}, "script_runtime": {}}})
        if args[:3] == ("versions", "secret", "put"):
            assert args[3] == bc.NAME
            if self.failing(w, "put"):
                raise bc.Stop("refused")
            self.value[w] = stdin
            self.versions[w].append(NEW[w])
            return f"Success! Created version {NEW[w]} with secret"
        assert args[:2] == ("versions", "deploy")
        specs = {v: int(p) for v, p in (a.split("@") for a in args[2:] if "@" in a)}
        if self.failing(w, "switch") and specs.get(NEW[w]) == 100:
            raise KeyboardInterrupt
        self.live[w] = specs
        return ""

    def get(self, path, worker="", version="", secret=""):
        w = bc.GATEWAY if path.startswith("/api/health") else bc.BILLING
        served = version or max(self.live[w], key=self.live[w].get)
        if served == NEW[w] and (self.failing(w, "test") and version or self.failing(w, "live") and not version):
            return 503, {}
        if w == bc.GATEWAY:
            return 200, {}
        ok = path == bc.READINESS and secret and served == NEW[w] and secret == self.value.get(w)
        return (200, REPORT) if ok else (401, {})


@pytest.fixture
def start(tmp_path, monkeypatch):
    for path in ("ops/local_factory/uptime_check.py", "ops/local_factory/locking.py", "scripts/sla_heartbeat.py", "scripts/cdb_safe_http.py"):
        shutil.copy(ROOT / path, tmp_path)
    monkeypatch.delitem(sys.modules, "uptime_check", raising=False)
    monkeypatch.syspath_prepend(str(tmp_path))
    import uptime_check
    monkeypatch.setattr(uptime_check, "protect", lambda b: b[::-1])
    monkeypatch.setattr(uptime_check, "unprotect", lambda b: b[::-1])
    monkeypatch.setattr(bc.time, "sleep", lambda s: None)
    monkeypatch.setattr(cf, "WORKER", cf.WORKER)       # put back after each test
    monkeypatch.setattr(cf, "EXPECTED", cf.EXPECTED)

    def go(cloud, *args):
        monkeypatch.setattr(cf, "wrangler", cloud.wrangler)
        monkeypatch.setattr(bc, "get", cloud.get)
        return bc.main(["--home", str(tmp_path), *args])
    go.home = tmp_path
    yield go
    sys.modules.pop("uptime_check", None)


def test_check_changes_nothing(start, capsys):
    cloud = Cloud()
    start(cloud)
    assert "CHECKS PASSED. Nothing was changed." in capsys.readouterr().out
    assert {c[1:3] for c in cloud.calls} == {("deployments", "status"), ("versions", "list"), ("versions", "view")}
    assert not list(start.home.glob("billing_credential*"))


def test_apply_sets_one_value_on_both_and_never_shows_it(start, capsys):
    cloud = Cloud()
    start(cloud, "--apply")
    out = capsys.readouterr().out
    value = cloud.value[bc.BILLING]
    assert value == cloud.value[bc.GATEWAY] and len(value) >= 48 and value not in out
    assert cloud.live == {w: {NEW[w]: 100} for w in bc.WORKERS} and "CREDENTIAL READY." in out
    for worker, old in bc.WORKERS.items():      # tested before customers get it
        assert next(c for c in cloud.calls if c[0] == worker and c[1:3] == ("versions", "deploy"))[3:5] == (f"{NEW[worker]}@0", f"{old}@100")
    assert base64.b64decode((start.home / "billing_credential.txt").read_text())[::-1].decode() == value
    start(cloud, "--status")
    report = capsys.readouterr().out
    assert "BILLING IS BLOCKED" in report and "STOP b: bad" in report and "Fix: do this" in report and "TODO c" in report
    assert "WAITING refunds: 2" in report and "none" not in report and value not in report


@pytest.mark.parametrize("worker", list(bc.WORKERS))
@pytest.mark.parametrize("step", ["put", "content", "test", "switch", "live"])
def test_every_failure_takes_both_workers_back(start, worker, step):
    cloud = Cloud((worker, step))
    with pytest.raises(bc.Stop) as stop:
        start(cloud, "--apply")
    untouched = worker == bc.BILLING and step in ("put", "content")
    assert str(stop.value).startswith("NOT CHANGED" if untouched else "ROLLED BACK")
    assert cloud.live == {w: {v: 100} for w, v in bc.WORKERS.items()} and not list(start.home.glob("billing_credential*"))
    assert not any(v in str(stop.value) for v in cloud.value.values())


@pytest.mark.parametrize("worker", list(bc.WORKERS))
@pytest.mark.parametrize("change", [lambda c, w: c.live[w].update({bc.WORKERS[w]: 90, NEW[w]: 10}),
                                    lambda c, w: (c.versions[w].append(NEW[w]), setattr(c, "mark", "other"))])
def test_an_unexpected_version_stops_before_any_change(start, worker, change):
    cloud = Cloud()
    change(cloud, worker)
    with pytest.raises(bc.Stop, match="NOTHING CHANGED"):
        start(cloud, "--apply")
    assert not any(c[1:4] == ("versions", "secret", "put") or c[1:3] == ("versions", "deploy") for c in cloud.calls)


def test_the_unused_copy_of_a_stopped_run_does_not_block_the_next_one(start, capsys):
    """The live billing Worker is in this state: its newest version is such a copy, with the second reviewed mark."""
    cloud = Cloud()
    cloud.versions[bc.BILLING].append("c1f7afd6-0000-0000-0000-000000000000")
    view = cloud.wrangler
    cloud.wrangler = lambda *a, stdin=None: view(*(NEW[cf.WORKER] if x.startswith("c1f7afd6") else x for x in a), stdin=stdin)
    start(cloud, "--apply")
    assert "CREDENTIAL READY." in capsys.readouterr().out and cloud.live[bc.BILLING] == {NEW[bc.BILLING]: 100}


def test_a_copy_with_other_code_never_reaches_customers(start):
    cloud = Cloud()
    cloud.mark = "other"
    with pytest.raises(bc.Stop, match="differs in more than the credential"):
        start(cloud, "--apply")
    assert not any(c[1:3] == ("versions", "deploy") for c in cloud.calls)


def test_status_needs_a_stored_value_and_reports_a_refusal(start):
    with pytest.raises(bc.Stop, match="Run --apply first"):
        start(Cloud(), "--status")
    (start.home / "billing_credential.txt").write_text(base64.b64encode(b"x").decode())
    with pytest.raises(bc.Stop, match="HTTP 401"):
        start(Cloud(), "--status")


def test_the_value_does_not_follow_a_redirect():
    assert bc.NoRedirect().redirect_request(None, None, 302, "", {}, "https://elsewhere.example/") is None
