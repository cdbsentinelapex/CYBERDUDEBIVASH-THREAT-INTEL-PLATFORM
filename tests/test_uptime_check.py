"""Local uptime check: never blames the platform for a lost local connection, never loses or invents a check, never shows the credential."""
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
from pathlib import Path

import pytest

from ops.local_factory import uptime_check as uc

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "ops/local_factory/windows/Install-UptimeCheck.ps1"
PWSH = os.environ.get("CDB_PWSH") or shutil.which("pwsh")
SECRET = "test-credential-0123456789"
DOWN, UP = (False, 9, "TimeoutError"), (True, 80, "health=ok")


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(uc, "protect", lambda b: b[::-1])
    monkeypatch.setattr(uc, "unprotect", lambda b: b[::-1])
    monkeypatch.setattr(uc.hb.time, "sleep", lambda s: None)
    monkeypatch.delenv("GITHUB_RUN_ID", raising=False)
    monkeypatch.setenv("SLA_REGION", "x")
    (tmp_path / "credential.txt").write_text(base64.b64encode(SECRET.encode()[::-1]).decode())
    return tmp_path


def run(monkeypatch, home, probes, post, internet=True):
    it = iter(probes)
    monkeypatch.setattr(uc.hb, "probe_once", lambda target: next(it))
    monkeypatch.setattr(uc.hb, "_post", post)
    return uc.tick(home, "https://t.invalid", internet=lambda: internet)


def test_up_is_sent_once_with_the_local_region(monkeypatch, home):
    sent = []
    assert run(monkeypatch, home, [UP], lambda u, s, p: sent.append((s, p)) or True) == 0
    (secret, body), = sent
    assert secret == SECRET and [(p["ok"], p["region"]) for p in body["pings"]] == [(True, "local-factory")]
    assert json.loads((home / "pending.json").read_text()) == [] and SECRET not in (home / "uptime.log").read_text()


def test_a_lost_local_connection_is_not_an_outage(monkeypatch, home):
    def post(*_):
        raise AssertionError("nothing may be sent")
    assert run(monkeypatch, home, [DOWN, DOWN], post, internet=False) == 0
    assert "NOT MEASURED" in (home / "uptime.log").read_text() and not (home / "pending.json").exists()


def test_a_connection_that_just_came_back_is_up(monkeypatch, home):
    sent = []
    assert run(monkeypatch, home, [DOWN, DOWN, UP], lambda u, s, p: sent.extend(p["pings"]) or True) == 0
    assert [p["ok"] for p in sent] == [True]


def test_a_real_outage_is_kept_and_sent_later_with_its_own_time(monkeypatch, home):
    assert run(monkeypatch, home, [DOWN] * 3, lambda *a: False) == 0
    kept, = json.loads((home / "pending.json").read_text())
    sent = []
    assert run(monkeypatch, home, [UP], lambda u, s, p: sent.extend(p["pings"]) or True) == 0
    assert kept["ok"] is False and sent[0] == kept and sent[1]["ok"] is True


def test_refused_credential_fails_the_job_and_keeps_the_check(monkeypatch, home):
    def post(*_):
        raise uc.hb.HeartbeatAuthError("ADMIN_SECRET_REJECTED")
    assert run(monkeypatch, home, [UP], post) == 2
    assert len(json.loads((home / "pending.json").read_text())) == 1


def test_online_needs_one_answer_of_any_kind():
    def http_error(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 403, "no", {}, None)
    def dead(req, timeout):
        raise urllib.error.URLError("no route")
    assert uc.online(http_error) is True and uc.online(dead) is False
    assert not any("cyberdudebivash" in u or "cloudflare" in u for u in uc.CONTROLS)


def test_setup_tests_before_it_saves(monkeypatch, home):
    (home / "credential.txt").unlink()
    def refuse(*_):
        raise uc.hb.HeartbeatAuthError("ADMIN_SECRET_REJECTED")
    for post in (refuse, lambda *a: False):
        monkeypatch.setattr(uc.hb, "_post", post)
        with pytest.raises(SystemExit) as stop:
            uc.setup(home, "https://t.invalid", ask=lambda _: SECRET)
        assert SECRET not in str(stop.value) and not (home / "credential.txt").exists()
    seen = []
    monkeypatch.setattr(uc.hb, "_post", lambda u, s, p: seen.append(p) or True)
    assert uc.setup(home, "https://t.invalid", ask=lambda _: f" {SECRET}\n") == 0
    assert seen == [{"pings": []}] and SECRET not in (home / "credential.txt").read_text()


GATEWAY = """
import http from 'node:http';
import { handleSLAPing, handleSLAStatus } from '%s/workers/intel-gateway/src/sla-monitor.js';
const kv = new Map();
const env = { WORKER_ADMIN_SECRET: '%s', SECURITY_HUB_KV: { get: async (k, t) => { const v = kv.get(k); return v == null ? null : (t === 'json' || t?.type === 'json' ? JSON.parse(v) : v); }, put: async (k, v) => { kv.set(k, v); } } };
const server = http.createServer(async (req, res) => {
  let body = ''; for await (const part of req) body += part;
  const request = new Request('http://x' + req.url, { method: req.method, headers: req.headers, ...(req.method === 'POST' ? { body } : {}) });
  const out = req.url === '/api/sla/ping' ? await handleSLAPing(request, env, 'r') : req.url === '/api/sla/status' ? await handleSLAStatus(request, env, 'r')
    : new Response(JSON.stringify({ status: 'ok' }));
  res.writeHead(out.status, Object.fromEntries(out.headers)); res.end(await out.text());
}).listen(0, '127.0.0.1', () => console.log(server.address().port));
"""


@pytest.mark.skipif(not shutil.which("node"), reason="Node.js is not installed")
def test_against_the_gateway_source(monkeypatch, home, capsys):
    server = subprocess.Popen(["node", "--input-type=module", "-e", GATEWAY % (ROOT.as_uri(), SECRET)], stdout=subprocess.PIPE, text=True)
    try:
        target = f"http://127.0.0.1:{int(server.stdout.readline())}"
        with pytest.raises(SystemExit, match="ADMIN_SECRET_REJECTED"):
            uc.setup(home, target, ask=lambda _: "x" * 32)
        assert uc.setup(home, target, ask=lambda _: SECRET) == 0
        assert uc.confirm(target, tries=1, pause=0) == 1      # testing the credential recorded nothing
        assert uc.tick(home, target) == 0 and uc.tick(home, target) == 0
        assert uc.confirm(target, tries=1, pause=0) == 0 and "LIVE STATUS: operational" in capsys.readouterr().out
        with uc.hb.safe_urlopen(target + "/api/sla/status") as r:
            state = json.loads(r.read())
        assert (state["total_pings_30d"], state["successful_pings_30d"]) == (2, 2)
    finally:
        server.kill()


def test_installed_files_are_enough(tmp_path):
    """The four files alone, under `python -I` as on the computer."""
    for path in pins():
        shutil.copy(ROOT / path, tmp_path)
    out = subprocess.run([sys.executable, "-I", "-B", tmp_path / "uptime_check.py", "tick", "--home", tmp_path], capture_output=True, text=True, timeout=30)
    assert out.returncode == 3 and out.stdout.strip() == "CHECK FAILED: FileNotFoundError", out.stderr   # no credential stored


def pins():
    return dict(re.findall(r"^    '([\w/]+\.py)' = '([0-9a-f]{40})'", SCRIPT.read_text(encoding="utf-8"), re.M))


def test_pins_and_scope():
    text = SCRIPT.read_text(encoding="utf-8")
    assert len(pins()) == 4
    sha = re.search(r"\$Sha = '([0-9a-f]{40})'", text)[1]
    present = subprocess.run(["git", "cat-file", "-e", sha], cwd=ROOT, capture_output=True).returncode == 0
    for path, blob in pins().items():
        assert subprocess.check_output(["git", "hash-object", ROOT / path], text=True).strip() == blob, path
        if present:
            assert subprocess.check_output(["git", "rev-parse", f"{sha}:{path}"], cwd=ROOT, text=True).strip() == blob
    assert not re.search(r"wrangler|Set-MpPreference|ItemProperty|(?:Disable|Set|Enable)-ScheduledTask\b|p0_autopilot", text)


@pytest.mark.skipif(not PWSH, reason="PowerShell 7 is not installed")
def test_plan_apply_undo(tmp_path):
    from tests.test_factory_repair import STUBS
    state, ops = tmp_path / "state.json", tmp_path / "ops"
    state.write_text(json.dumps({"job": None, "result": 0, "calls": []}))
    text = SCRIPT.read_text(encoding="utf-8")
    for old, new in (("[Security.Principal.WindowsIdentity]::GetCurrent()", "[pscustomobject]@{Name='me';User=@{Value='S-1-5-21-1'}}"),
                     ("[Security.Principal.WindowsPrincipal]::new($Me).IsInRole('Administrators')", "$true")):
        assert text.count(old) == 1
        text = text.replace(old, new)
    (tmp_path / "install.ps1").write_text(text)
    folder, calls = ops / "uptime-check", tmp_path / "calls"
    python = tmp_path / "python"
    python.write_text(f"""#!/bin/sh
case "$*" in *" setup "*) echo setup >> '{calls}'; [ -f '{tmp_path}/refuse' ] && exit 1; echo x > '{folder}/credential.txt';; *" tick "*) echo tick >> '{calls}'; exit $(cat '{tmp_path}/tick');; *" confirm "*) echo LIVE STATUS;; *) exec '{sys.executable}' "$@";; esac""")
    python.chmod(0o755)
    (tmp_path / "tick").write_text("0")

    def ps(*args):
        (tmp_path / "run.ps1").write_text(STUBS.replace("@DIR@", str(tmp_path)) + f"& '{tmp_path}/install.ps1' -Ops '{ops}' -Python '{python}' -SourceDir '{ROOT}' {' '.join(args)}")
        out = subprocess.run([PWSH, "-NoProfile", "-File", tmp_path / "run.ps1"], capture_output=True, text=True, timeout=60)
        return out.returncode, out.stdout + out.stderr, json.loads(state.read_text())["job"]

    code, out, job = ps()
    assert code == 0 and "PLAN ONLY" in out and job is None and not ops.exists()
    (tmp_path / "refuse").touch()
    code, out, job = ps("-Apply")
    assert code != 0 and "credential was not accepted" in out and job is None
    (tmp_path / "refuse").unlink()
    (tmp_path / "tick").write_text("2")
    code, out, job = ps("-Apply")
    assert code != 0 and "first check did not work" in out and job is None
    (tmp_path / "tick").write_text("0")
    code, out, job = ps("-Apply")
    assert code == 0 and "APPLIED." in out and job.startswith("CDB-Uptime-Check-V1|") and job.endswith("S4U Limited"), out
    assert {p.name for p in folder.glob("*.py")} == {p.rsplit("/", 1)[1] for p in pins()}
    assert calls.read_text().split().count("setup") == 2       # refused, accepted; the later run reuses it
    assert ps("-Apply", "-NewCredential")[0] == 0 and calls.read_text().split().count("setup") == 3
    code, out, job = ps("-Undo")
    assert code == 0 and "UNDONE." in out and job is None and not (folder / "credential.txt").exists()
