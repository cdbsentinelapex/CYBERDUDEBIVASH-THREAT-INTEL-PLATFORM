#!/usr/bin/env python3
"""Outside check of the live site from an Android phone (Termux): it still works when the automation computer is off.

  tick   --home DIR   one pass, started by the phone's scheduler every 15 minutes
  status --home DIR   when it ran and what it reported

It reads the public health address and shows Android notifications. It holds no key and publishes nothing.
Installed by termux/phone-watch.sh. The rules (two bad answers, feed age steps, repeats, recovery) are those of factory_watch.py.
"""
from __future__ import annotations

import argparse
import json
import socket
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from local_factory import health  # noqa: E402
from local_factory.factory_watch import HEALTH_URL, IST, Watch, local  # noqa: E402
from local_factory.locking import FileLock  # noqa: E402
from local_factory.redact import redact  # noqa: E402
from local_factory.store import iso, parse_iso  # noqa: E402


def notify(_token, _chat, text, run=subprocess.run):
    """One notification for the current state (a newer one replaces it) and one for the daily summary."""
    head, _, body = text.partition("\n")
    level, title = head.removeprefix("[CDB factory][").split("] ", 1)
    extra = ["--id", "cdb-summary" if title.startswith("Daily summary") else "cdb-watch"]
    if level != "INFO":
        extra += ["--priority", "high", "--sound"] + (["--vibrate", "500,300,500"] if level == "CRITICAL" else [])
    plain = ["termux-notification", "-t", f"CDB: {title}", "-c", body or title]
    for command in (plain + extra, plain):   # some Termux builds do not know every option
        try:
            if run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=20).returncode == 0:
                return True
        except (OSError, subprocess.SubprocessError):
            pass
    return False


def phone_online():
    for host in ("1.1.1.1", "8.8.8.8"):
        try:
            socket.create_connection((host, 443), timeout=8).close()
            return True
        except OSError:
            pass
    return False


class PhoneWatch(Watch):
    def __init__(self, home, now=None, sender=notify, probe=health.probe, online=phone_online):
        self.online = online
        self.offline = False
        super().__init__(home, now, sender, probe)

    def tick(self):
        answer = self.probe(HEALTH_URL, self.now)
        self.offline = answer.http_status is None and not self.online()
        if self.offline:   # a phone without internet says nothing about the site
            return self.journal("offline", {})
        self.probe = lambda *_: answer
        age = self.site()
        day = self.now - timedelta(days=1)
        passes = [p for p in self.store.kv_get("passes") or [] if parse_iso(p) > day] + [iso(self.now)]
        self.store.kv_set("passes", passes[-200:], self.now)
        today = self.now.astimezone(IST)
        if today.hour >= 9 and self.store.kv_get("summary_day") != today.date().isoformat():
            self.store.alert_clear("summary")
            text = f"Live feed: {f'{age / 60:.0f} min old' if age is not None else 'no good answer'}\nChecks in 24 h: {len(passes)} (up to 96)"
            if self.tell("summary", "info", "Daily summary: the phone watcher is running", text):
                self.store.kv_set("summary_day", today.date().isoformat(), self.now)

    def status(self):
        passes = self.store.kv_get("passes") or []
        print(f"Last check: {local(parse_iso(passes[-1])) if passes else 'none yet'}\nChecks kept from the last 24 h: {len(passes)}")
        path = self.home / "watch.log"
        for line in path.read_text(encoding="utf-8").splitlines()[-5:] if path.exists() else []:
            row = json.loads(line)
            print(f"{local(parse_iso(row['at']))}  {row.get('title', 'the phone was offline')}{'' if row.get('delivered', True) else '  (NOT SHOWN)'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("command", choices=["tick", "status"])
    parser.add_argument("--home", type=Path, required=True)
    args = parser.parse_args()
    lock = FileLock(args.home / "watch.lock")
    if not lock.try_acquire():
        return print("another pass is running")
    watch = None
    try:
        watch = PhoneWatch(args.home, datetime.now(timezone.utc))
        getattr(watch, args.command)()
        if args.command == "tick":
            print("PHONE OFFLINE, nothing checked" if watch.offline else "TICK DONE")
    except Exception as err:   # the scheduler shows nothing: leave one clear line
        sys.exit(f"FAILED: {type(err).__name__}: {redact(str(err), 300)}")
    finally:
        if watch:
            watch.close()


if __name__ == "__main__":
    main()
