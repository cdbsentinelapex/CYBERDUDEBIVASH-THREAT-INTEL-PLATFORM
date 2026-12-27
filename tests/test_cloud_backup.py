"""Encrypted backup: complete or an error, readable again, capped reads, no credentials in it, and nothing shown in errors."""
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

from ops.local_factory import cloud_backup as cb

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "ops/local_factory/windows/Install-CloudBackup.ps1"
PWSH = os.environ.get("CDB_PWSH") or shutil.which("pwsh")
CODE = cb.new_code()
pytestmark = pytest.mark.skipif(not shutil.which("node"), reason="Node.js is not installed")


@pytest.fixture
def site():
    """A small Cloudflare: 230 keys in one space, two databases."""
    state = {"calls": [], "fail": None, "keys": {f"key-{n}": f"value-{n}" for n in range(230)}, "binary": b"\xff\xfe\x00raw"}
    state["keys"]["bin/ary"] = state["binary"].decode("utf-8", "replace")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def answer(self, body, code=200):
            self.send_response(code)
            self.end_headers()
            self.wfile.write(body if isinstance(body, bytes) else json.dumps({"success": True, **body}).encode())

        def handle_any(self, body=None):
            path = self.path
            state["calls"].append((self.command, path, self.headers.get("Authorization")))
            if state["fail"] and state["fail"] in path:
                return self.answer(b"{}", 403)
            if path == "/accounts":
                return self.answer({"result": [{"id": "a"}]})
            if "/namespaces?" in path:
                return self.answer({"result": [{"title": n, "id": n} for n in cb.KV]})
            if "/keys?" in path:
                if "/API_KEYS_KV/" not in path:
                    return self.answer({"result": [], "result_info": {"cursor": ""}})
                rows = [{"name": k} for k in state["keys"]] + [{"name": "soon", "expiration": int(time.time()) + 60}]
                rows[0].update(expiration=int(time.time()) + 999999, metadata={"plan": "x"})
                second = "cursor=" in path
                return self.answer({"result": rows[200:] if second else rows[:200], "result_info": {"cursor": "" if second else "next"}})
            if path.endswith("/bulk/get"):
                assert len(body["keys"]) <= 100
                return self.answer({"result": {"values": {k: state["keys"].get(k) for k in body["keys"]}}})
            if "/values/bin%2Fary" in path:
                return self.answer(state["binary"])
            if "/d1/database?" in path:
                return self.answer({"result": [{"name": n, "uuid": n, "file_size": 10} for n in cb.D1]})
            if path.endswith("/export"):
                if "current_bookmark" not in body:
                    return self.answer({"result": {"status": "active", "at_bookmark": "b"}})
                return self.answer({"result": {"status": "complete", "result": {"signed_url": state["url"] + "/signed"}}})
            assert path == "/signed"
            return self.answer(b"CREATE TABLE t(a);")

        def do_GET(self):
            self.handle_any()

        def do_POST(self):
            self.handle_any(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state["url"] = f"http://127.0.0.1:{server.server_port}"
    yield state
    server.shutdown()


@pytest.fixture
def home(tmp_path, monkeypatch):
    import types
    monkeypatch.setitem(sys.modules, "uptime_check", types.SimpleNamespace(protect=lambda b: b[::-1], unprotect=lambda b: b[::-1]))
    monkeypatch.setattr(cb.time, "sleep", lambda s: None)
    ops, base, usb = tmp_path / "ops", tmp_path / "home", tmp_path / "usb"
    for name, text in {"job.ps1": "script", "lib/a.psm1": "lib", "secrets/x.txt": "no", "credential.txt": "no", "r2.dpapi": "no", ".env.local": "no", "logs/l.log": "no", "big.bin": "b" * 200}.items():
        (ops / name).parent.mkdir(parents=True, exist_ok=True)
        (ops / name).write_text(text)
    base.mkdir()
    usb.mkdir()
    cb.setup(base, usb, confirm=lambda code: None)
    return base, usb, ops


def backup(home, site):
    base, _, ops = home
    return cb.run(base, roots=[ops], cloud=cb.Cloudflare("sign-in", site["url"]), read_jobs=lambda: b"<jobs/>")


def test_a_backup_is_complete_and_can_be_restored_without_this_computer(home, site, tmp_path, monkeypatch, capsys):
    monkeypatch.setitem(cb.LIMITS, "file", 100)
    assert backup(home, site) == 0
    base, usb, _ = home
    out = capsys.readouterr().out
    assert "BACKUP OK: 231 customer data entries, 2 databases, 2 files of this computer (1 too large" in out and "SECOND COPY OK" in out
    file = cb.backups(usb)[0]
    assert b"value-1" not in file.read_bytes() and cb.verify(base) == 0
    code = cb.stored(base)[0]
    assert code not in out and all(code.encode() not in p.read_bytes() for p in [*base.rglob("*"), *usb.rglob("*")] if p.is_file())
    to = tmp_path / "new"
    # the copy of the tool next to the backups works alone
    run = subprocess.run([sys.executable, "-I", "-c", "import sys,getpass;sys.path.insert(0,sys.argv[1]);import cloud_backup as c,pathlib as p;c.restore(p.Path(sys.argv[2]),p.Path(sys.argv[3]),ask=lambda t:sys.argv[4])", usb, file, to, code], capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    rows = {r["key"]: r for r in json.loads((to / "kv/API_KEYS_KV.json").read_text())}
    assert len(rows) == 231 and rows["key-0"]["metadata"] == {"plan": "x"} and rows["key-0"]["expiration"] and "soon" not in rows
    assert base64.b64decode(rows["bin/ary"]["value"]) == site["binary"] and rows["bin/ary"]["base64"] is True
    assert (to / "d1/sentinel-crm.sql").read_bytes() == b"CREATE TABLE t(a);" and (to / "scheduled-jobs.xml").exists()
    assert sorted(p.name for p in (to / "computer").rglob("*") if p.is_file()) == ["a.psm1", "job.ps1"]


def test_only_reads_and_the_sign_in_stays_with_cloudflare(home, site):
    backup(home, site)
    assert {c[1].rsplit("/", 1)[1] for c in site["calls"] if c[0] != "GET"} == {"get", "export"}
    assert [c[2] for c in site["calls"] if c[1] == "/signed"] == [None, None]


@pytest.mark.parametrize("fail", ["/bulk/get", "/export", "/keys?"])
def test_a_missing_part_is_an_error_and_no_backup(home, site, fail, capsys):
    site["fail"] = fail
    assert backup(home, site) == 2 and not cb.backups(home[0] / "backups") and not cb.backups(home[1])
    out = capsys.readouterr().out
    assert "FAILED: Cloudflare answered 403" in out and "key-" not in out


def test_the_cost_limit_stops_the_run(home, site, monkeypatch, capsys):
    monkeypatch.setitem(cb.LIMITS, "keys", 200)
    assert backup(home, site) == 2 and "more than 200 entries" in capsys.readouterr().out
    assert not [c for c in site["calls"] if c[1].endswith("/bulk/get")]


def test_second_place_away_then_back(home, site, monkeypatch):
    base, usb, _ = home
    away = usb.rename(usb.with_name("away"))
    assert backup(home, site) == 3 and len(cb.backups(base / "backups")) == 1
    away.rename(usb)
    real = time.time()
    monkeypatch.setattr(cb.time, "time", lambda: real + 60)
    assert backup(home, site) == 0 and len(cb.backups(usb)) == 2


def test_keeps_the_newest_and_touches_nothing_else(home, site):
    _, usb, _ = home
    for n in range(14):
        (home[0] / "backups").mkdir(exist_ok=True)
        (home[0] / "backups" / f"cdb-backup-202601{n + 10}T000000Z.cdbbak").write_bytes(b"x")
    (usb / "cdb-backup-photos.cdbbak").write_text("mine")
    assert backup(home, site) == 0
    assert len(cb.backups(home[0] / "backups")) == len(cb.backups(usb)) == cb.KEEP and (usb / "cdb-backup-photos.cdbbak").exists()


def test_wrong_code_or_damage_is_noticed():
    sealed = cb.seal(CODE, b"data")
    assert cb.unseal(CODE.lower().replace("-", " "), sealed) == b"data"
    for code, data in ((cb.new_code(), sealed), (CODE, sealed[:-1] + bytes([sealed[-1] ^ 1]))):
        with pytest.raises(cb.Stop, match="cannot be opened"):
            cb.unseal(code, data)
    with pytest.raises(cb.Stop, match="not a recovery code"):
        cb.unseal("hello", sealed)


def test_the_code_must_be_confirmed(capsys):
    groups, cleared = CODE.split("-"), []
    answers = iter(["", "wrong", groups[2], groups[6]])
    cb.confirm_code(CODE, ask=lambda t: next(answers), clear=lambda: cleared.append(1))
    assert cleared
    with pytest.raises(cb.Stop, match="not confirmed"):
        cb.confirm_code(CODE, ask=lambda t: "no", clear=lambda: None)


def test_sign_in_is_not_logged(monkeypatch, tmp_path):
    npx = tmp_path / "npx"
    npx.write_text('#!/bin/sh\n[ -d "$WRANGLER_LOG_PATH" ] || exit 1\necho \'{"type":"oauth","token":"t0"}\'\n')
    npx.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path), prepend=":")
    assert cb.sign_in() == "t0"
    npx.write_text("#!/bin/sh\necho no\n")
    with pytest.raises(cb.Stop, match="sign-in is missing"):
        cb.sign_in()


def pins():
    return dict(re.findall(r"^    '([\w/]+\.py)' = '([0-9a-f]{40})'", SCRIPT.read_text(encoding="utf-8"), re.M))


def test_pins_and_scope():
    text = SCRIPT.read_text(encoding="utf-8")
    assert len(pins()) == 5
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
    state, ops, usb = tmp_path / "state.json", tmp_path / "cdb" / "ops", tmp_path / "usb"
    usb.mkdir()
    state.write_text(json.dumps({"job": None, "result": 0, "calls": []}))
    text = SCRIPT.read_text(encoding="utf-8")
    for old, new in (("[Security.Principal.WindowsIdentity]::GetCurrent()", "[pscustomobject]@{Name='me';User=@{Value='S-1-5-21-1'}}"),
                     ("[Security.Principal.WindowsPrincipal]::new($Me).IsInRole('Administrators')", "$true")):
        assert text.count(old) == 1
        text = text.replace(old, new)
    (tmp_path / "install.ps1").write_text(text)
    python = tmp_path / "python"
    python.write_text(f"""#!/bin/sh
case "$*" in *" setup "*) echo '{{"copy_to":"{usb}"}}' > '{ops}/cloud-backup/config.json';; *" run "*) exit $(cat '{tmp_path}/run');; *" verify "*) echo VERIFIED;; *) exec '{sys.executable}' "$@";; esac""")
    python.chmod(0o755)
    (tmp_path / "run").write_text("2")
    stubs = STUBS.replace("@DIR@", str(tmp_path)).replace("param([switch]$Once,", "param([switch]$Once, [switch]$Weekly, $DaysOfWeek,")

    def ps(*args):
        (tmp_path / "run.ps1").write_text(stubs + f"& '{tmp_path}/install.ps1' -Ops '{ops}' -Python '{python}' -SourceDir '{ROOT}' {' '.join(args)}")
        out = subprocess.run([PWSH, "-NoProfile", "-File", tmp_path / "run.ps1"], capture_output=True, text=True, timeout=60)
        return out.returncode, out.stdout + out.stderr, json.loads(state.read_text())["job"]

    code, out, job = ps()
    assert code == 0 and "PLAN ONLY" in out and "Places seen" in out and job is None and not ops.exists(), out
    for args, why in ((["-Apply"], "add -CopyTo"), (["-Apply", "-CopyTo", f"'{tmp_path}/none'"], "does not exist"), (["-Apply", "-CopyTo", f"'{tmp_path}/cdb'"], "outside the automation folder")):
        (tmp_path / "cdb").mkdir(exist_ok=True)
        code, out, job = ps(*args)
        assert code != 0 and why in out and job is None and not ops.exists(), out
    code, out, job = ps("-Apply", "-CopyTo", f"'{usb}'")
    assert code != 0 and "first backup did not work" in out and job is None, out
    (tmp_path / "run").write_text("0")
    code, out, job = ps("-Apply")   # the chosen place is remembered
    assert code == 0 and "APPLIED." in out and job.startswith("CDB-Cloud-Backup-V1|") and job.endswith("S4U Limited"), out
    assert {p.name for p in (ops / "cloud-backup").glob("*.py")} == {p.rsplit("/", 1)[1] for p in pins()}
    code, out, job = ps("-Undo")
    assert code == 0 and "UNDONE." in out and job is None and (ops / "cloud-backup/config.json").exists()
