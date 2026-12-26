"""The phone watcher: quiet when all is well, silent when the phone is offline, and an installer that keeps other crontab lines."""
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))
from local_factory import phone_watch as pw  # noqa: E402
from local_factory.health import Health  # noqa: E402

SCRIPT = ROOT / "ops/local_factory/termux/phone-watch.sh"
T0 = datetime(2026, 12, 26, 1, 0, tzinfo=timezone.utc)   # 06:30 IST


def test_alerts_offline_recovery_and_summary(tmp_path):
    (tmp_path / "phone.json").write_text('{"token": "phone", "chat": "phone"}')

    def tick(minutes, answer, online=True):
        sent = []
        w = pw.PhoneWatch(tmp_path, T0 + timedelta(minutes=minutes), lambda *a: sent.append(a[2]) or True, lambda *_: answer, lambda: online)
        w.tick()
        w.close()
        return [t.split("\n")[0] for t in sent]
    good, down = Health(200, 60, None, None), Health(None, None, None, None, "unreachable: URLError")
    assert tick(0, good) == []
    assert tick(15, down, online=False) == tick(30, down, online=False) == tick(45, down, online=False) == []
    assert tick(60, down) == [] and "does not answer" in tick(75, down)[0]
    assert "answers again" in tick(90, good)[0]
    assert "[WARN]" in tick(105, Health(200, 2.1 * 3600, None, None))[0] and "[CRITICAL]" in tick(120, Health(200, 4.1 * 3600, None, None))[0]
    assert "fresh again" in tick(135, good)[0]
    assert "Daily summary" in tick(180, good)[0] and tick(195, good) == []


def test_notification_falls_back_to_plain():
    calls = []

    def run(command, **_):
        calls.append(command)
        return SimpleNamespace(returncode=int("--id" in command))
    assert pw.notify("", "", "[CDB factory][CRITICAL] The live site is down\nHTTP 503", run)
    assert "--vibrate" in calls[0] and calls[1] == ["termux-notification", "-t", "CDB: The live site is down", "-c", "HTTP 503"]
    assert not pw.notify("", "", "[CDB factory][INFO] x\ny", lambda *a, **k: (_ for _ in ()).throw(OSError()))


def test_pins():
    text = SCRIPT.read_text(encoding="utf-8")
    pins = dict(re.findall(r"^(\w+\.py)=([0-9a-f]{40})$", text, re.M))
    assert len(pins) == 9
    sha = re.search(r"^SHA=([0-9a-f]{40})$", text, re.M)[1]
    known = subprocess.run(["git", "cat-file", "-e", sha], cwd=ROOT, capture_output=True).returncode == 0
    for name, blob in pins.items():
        assert subprocess.check_output(["git", "hash-object", ROOT / "ops/local_factory" / name], text=True).strip() == blob, name
        assert not known or subprocess.check_output(["git", "rev-parse", f"{sha}:ops/local_factory/{name}"], cwd=ROOT, text=True).strip() == blob


def test_installer(tmp_path):
    home, bin_ = tmp_path / "home", tmp_path / "bin"
    home.mkdir(), bin_.mkdir()
    job, cron = tmp_path / "job", tmp_path / "cron"
    mine = "# mine\n0 1 * * * backup\n5 * * * * other\n"
    cron.write_text(mine)
    stubs = {
        "termux-notification": f'echo "$@" >> {tmp_path}/notes',
        "termux-job-scheduler": f'case "$*" in *--pending*) [ -f {job} ] && cat {job}; true;; *--cancel*) rm -f {job};; *) [ -f {tmp_path}/refuse ] || echo "Pending Job 471100: $*" > {job};; esac',
        "crontab": f'if [ "$1" = -l ]; then cat {cron}; else cat > {cron}.new; mv {cron}.new {cron}; fi',
        "python": f'exec {sys.executable} "$@"',
    }
    for name, body in stubs.items():
        (bin_ / name).write_text(f"#!/bin/bash\n{body}\n")
        (bin_ / name).chmod(0o755)
    env = {**os.environ, "HOME": str(home), "PATH": f"{bin_}:/usr/bin:/bin", "CDB_SOURCE": (ROOT / "ops/local_factory").as_uri() + "/"}

    def run(*args, **extra):
        out = subprocess.run(["bash", SCRIPT, *args], env={**env, **extra}, capture_output=True, text=True, timeout=60)
        return out.returncode, out.stdout + out.stderr
    app = home / ".cdb-phone-watch"

    code, out = run()
    assert code == 0 and "PLAN ONLY. Nothing was changed." in out and "2 lines of yours" in out and not app.exists() and not job.exists()
    code, out = run("install", CDB_SOURCE=(ROOT / "tests").as_uri() + "/")
    assert code == 1 and "NOTHING CHANGED" in out and not app.exists()
    code, out = run("install")
    assert code == 0 and "INSTALLED." in out and "Android starts it" in out, out
    assert "--period-ms 900000" in job.read_text() and "--battery-not-low false" in job.read_text() and cron.read_text() == mine
    assert json.loads((app / "phone.json").read_text()) == {"token": "phone", "chat": "phone"}
    code, out = run("status")
    assert code == 0 and "Scheduled by Android" in out and "Last check" in out
    code, out = run("undo")
    assert code == 0 and "REMOVED" in out and not app.exists() and not job.exists()

    (tmp_path / "refuse").touch()   # Android refuses the job: one crontab line, once, and undo leaves the others exactly
    assert run("install")[0] == 0 and run("install")[0] == 0
    assert cron.read_text().startswith(mine) and cron.read_text().count("cdb-phone-watch") == 2 and len(cron.read_text().splitlines()) == 4
    assert run("undo")[0] == 0 and cron.read_text() == mine
