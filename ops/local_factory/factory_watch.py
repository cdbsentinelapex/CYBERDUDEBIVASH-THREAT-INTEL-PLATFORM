"""Phone alerts for the local automation computer (email or Telegram). Read-only for everything that it watches.

  setup --home DIR --by mail|telegram   connect the phone once and confirm it with a code
  tick  --home DIR                      one pass, run by the scheduled task every 10 minutes

A tick looks at the public health address, the publisher log, the scheduled jobs and its own last pass. A gap in its own
passes means that the computer slept or was off. It reports a problem once and then again at intervals, says when it is
over, and sends one summary a day, so that silence is noticed too. It reuses the factory's notifier, redaction, state
database, health probe and bounded PowerShell call, and starts, stops or changes nothing.
"""
from __future__ import annotations

import argparse
import getpass
import json
import re
import secrets
import smtplib
import ssl
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path

if __package__ in (None, ""):  # run as a script under `python -I`
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    __package__ = "local_factory"

from local_factory import health, winsched  # noqa: E402
from local_factory.alerts import Notifier  # noqa: E402
from local_factory.locking import FileLock  # noqa: E402
from local_factory.redact import redact  # noqa: E402
from local_factory.store import Store, iso, parse_iso  # noqa: E402

HEALTH_URL = "https://intel.cyberdudebivash.com/api/health"
MAX_AGE = 6 * 3600                      # config/public_freshness_contract.json; tests/test_factory_watch.py compares them
EARLY = {"trigger_minutes_before_limit": 240, "warn_minutes_before_limit": 240, "critical_minutes_before_limit": 120}
GAP = timedelta(minutes=25)             # two missed passes
RUN = re.compile(r"^\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)Z\] (DONE|FATAL)\b(.*)")
OK_RESULTS = {0, 267008, 267009, 267010, 267011, 267045}   # finished, ready, running, disabled, never run, queued
IST = timezone(timedelta(hours=5, minutes=30))
JOBS = r"""
$ErrorActionPreference='Stop'
function U($d){ if($d -and $d.Year -gt 2000){ $d.ToUniversalTime().ToString('o') } else { $null } }
@(Get-ScheduledTask | Where-Object { $_.TaskName -match '^(CDB|SENTINEL)' -and $_.State -ne 'Disabled' } | ForEach-Object {
 $i=Get-ScheduledTaskInfo -TaskName $_.TaskName -TaskPath $_.TaskPath
 $e=@($_.Triggers | ForEach-Object { if($_.Repetition.Interval){ [Xml.XmlConvert]::ToTimeSpan($_.Repetition.Interval).TotalMinutes } } | Sort-Object)[0]
 [pscustomobject]@{Name=$_.TaskName;Running=($_.State -eq 'Running');LastRun=(U $i.LastRunTime);Result=[int64]$i.LastTaskResult;Every=$e}
}) | ConvertTo-Json -Compress -AsArray
"""


def list_jobs():
    return json.loads(winsched.default_ps(JOBS) or "[]")


def job_problem(job, now):
    if not job["Running"] and job["Result"] not in OK_RESULTS:
        return f"ended with code {job['Result']} (0x{job['Result'] & 0xFFFFFFFF:X})"
    last = parse_iso(job["LastRun"])
    if job["Every"] and not job["Running"] and (last is None or now - last > timedelta(minutes=2 * job["Every"] + 10)):
        return f"should run every {job['Every']:g} min, last run {local(last) if last else 'never'}"
    return ""


def send_mail(config, text, smtp=smtplib.SMTP_SSL):
    """From the owner's Gmail address with an app password. The server certificate is always checked."""
    message = EmailMessage()
    message["From"], message["To"], message["Subject"] = config["mail"], config["to"], " ".join(text.split("\n")[0].split())[:150]
    message.set_content(text)
    with smtp("smtp.gmail.com", 465, timeout=30, context=ssl.create_default_context()) as server:
        server.login(config["mail"], config["password"])
        server.send_message(message)


def mail_sender(config):
    def send(_token, _chat, text):
        try:
            send_mail(config, text)
            return True
        except (smtplib.SMTPException, OSError):
            return False
    return send


def local(when):
    return when.astimezone(IST).strftime("%d %b %H:%M") + " IST"


class Watch:
    def __init__(self, home, now=None, sender=None, probe=health.probe, jobs=list_jobs, log_path=None):
        self.home, self.now = Path(home), now or datetime.now(timezone.utc)
        self.probe, self.jobs = probe, jobs
        self.log_path = Path(log_path) if log_path else self.home.parent / "logs" / "p0_autopilot.log"
        config = json.loads((self.home / "phone.json").read_text(encoding="utf-8"))
        if "mail" in config:   # the notifier only needs to know that a channel is set
            sender, config = sender or mail_sender(config), {"token": "mail", "chat": "mail"}
        self.store = Store(self.home / "watch.sqlite3")
        self.sent = False
        self.notifier = Notifier(self.store, self.journal, repeat_warn_min=180, repeat_critical_min=60, sender=sender,
                                 env={"TELEGRAM_OPS_BOT_TOKEN": config["token"], "TELEGRAM_OPS_CHAT_ID": str(config["chat"])})

    def journal(self, event, fields):
        self.sent = bool(fields.get("delivered"))
        path = self.home / "watch.log"
        if path.exists() and path.stat().st_size > 1_000_000:
            path.replace(self.home / "watch.old.log")
        with path.open("a", encoding="utf-8") as out:
            out.write(json.dumps({"at": iso(self.now), "event": event, **fields}) + "\n")

    def tell(self, key, level, title, body=""):
        """True when the message reached the phone, or is not due again yet. An undelivered message is tried again on the next pass."""
        if not self.notifier.notify(key, level, title, body, self.now):
            return True
        if not self.sent:
            self.store.alert_clear(key)
        return self.sent

    def over(self, key, title):
        if self.store.alert_row(key) is None:
            return
        self.store.alert_clear(key + ":over")
        if self.tell(key + ":over", "info", title):
            self.store.alert_clear(key)

    def outage(self):
        last, waiting = parse_iso(self.store.kv_get("last_pass")), self.store.kv_get("outages") or []
        if last and self.now - last > GAP:
            waiting.append([iso(last), iso(self.now)])
        self.store.kv_set("outages", waiting[-10:], self.now)
        self.store.kv_set("last_pass", iso(self.now), self.now)
        left = []
        for start, end in waiting[-10:]:
            a, b = parse_iso(start), parse_iso(end)
            if not self.tell(f"outage:{start}", "warn", f"The computer slept or was off for {(b - a).total_seconds() / 3600:.1f} h",
                             f"From {local(a)} to {local(b)}. No job ran in that time. It is running again."):
                left.append([start, end])
        self.store.kv_set("outages", left, self.now)

    def site(self):
        """Returns the age of the live feed in seconds, or None."""
        h = self.probe(HEALTH_URL, self.now)
        bad = h.error or (f"the site answered {h.http_status}" if h.http_status != 200 else "" if h.age_seconds is not None else "the site gives no feed time")
        count = (self.store.kv_get("site_bad") or 0) + 1 if bad else 0
        self.store.kv_set("site_bad", count, self.now)
        if bad:
            if count > 1:
                self.tell("site", "critical", "The live site does not answer properly", bad)
            return None
        self.over("site", "The live site answers again")
        state = health.classify(h.age_seconds, MAX_AGE, EARLY)
        if state == health.FRESH:
            self.over("feed", "The live feed is fresh again")
        else:
            level = "critical" if state in (health.CRITICAL, health.EXPIRED) else "warn"
            self.tell("feed", level, f"The live feed is {h.age_seconds / 3600:.1f} h old",
                      "Paying customers are affected now." if state == health.EXPIRED else "It must stay under 6 h. Check that the publisher runs.")
        return h.age_seconds

    def publisher(self):
        """Returns the finished runs of the last 24 hours."""
        try:
            with self.log_path.open("rb") as f:
                f.seek(max(0, self.log_path.stat().st_size - 400_000))
                runs = [m for m in map(RUN.match, f.read().decode("utf-8", "replace").splitlines()) if m]
        except OSError as err:
            self.tell("log", "warn", "The publisher log cannot be read", type(err).__name__)
            return None
        self.over("log", "The publisher log can be read again")
        if len(runs) > 1 and runs[-1][2] == runs[-2][2] == "FATAL":
            self.tell("publisher", "critical", "The publisher failed twice in a row", runs[-1][3].strip()[:300])
        elif runs and runs[-1][2] == "DONE":
            self.over("publisher", "The publisher works again")
        since = self.now - timedelta(days=1)
        return sum(m[2] == "DONE" and parse_iso(m[1] + "+00:00") >= since for m in runs)

    def tasks(self):
        """Returns the open job problems. A job is reported once a day until it works again."""
        try:
            jobs = self.jobs()
        except (RuntimeError, ValueError, OSError) as err:
            self.tell("jobs", "warn", "The scheduled jobs cannot be read", str(err)[:200])
            return None
        self.over("jobs", "The scheduled jobs can be read again")
        found = {j["Name"]: p for j in jobs if (p := job_problem(j, self.now))}
        for name, text in found.items():
            self.tell("job:" + name, "info", f"Job needs attention: {name}", text)
        for job in jobs:
            if job["Name"] not in found:
                self.over("job:" + job["Name"], f"Job works again: {job['Name']}")
        return found

    def tick(self):
        self.outage()
        age, done, found = self.site(), self.publisher(), self.tasks()
        today = self.now.astimezone(IST)
        if today.hour >= 9 and self.store.kv_get("summary_day") != today.date().isoformat():
            self.store.alert_clear("summary")
            text = "\n".join([f"Live feed: {f'{age / 60:.0f} min old' if age is not None else 'not checked'}",
                              f"Finished publisher runs in 24 h: {'unknown' if done is None else done}",
                              f"Jobs that need attention: {'unknown' if found is None else ', '.join(found) or 'none'}"])
            if self.tell("summary", "info", "Daily summary: the watcher is running", text):
                self.store.kv_set("summary_day", today.date().isoformat(), self.now)

    def close(self):
        self.store.close()


def telegram(token, method, fields=None):
    request = urllib.request.Request(f"https://api.telegram.org/bot{token}/{method}", data=json.dumps(fields or {}).encode(),
                                     headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=20) as r:
            return json.loads(r.read())["result"]
    except urllib.error.HTTPError as err:
        sys.exit(f"SETUP STOPPED: Telegram answered {err.code}. Check the token")
    except (OSError, ValueError, KeyError) as err:
        sys.exit(f"SETUP STOPPED: Telegram could not be reached ({type(err).__name__})")


def setup(home, api=telegram, ask=input, ask_hidden=getpass.getpass):
    token = ask_hidden("Bot token from BotFather (it stays invisible): ").strip()
    if not re.fullmatch(r"\d{6,12}:[A-Za-z0-9_-]{30,}", token):
        sys.exit("SETUP STOPPED: this is not a bot token")
    print(f"Bot found: @{api(token, 'getMe').get('username')}")
    ask("Open this bot in Telegram on your phone, press Start or send it any message, then press Enter here: ")
    chats = [u["message"]["chat"]["id"] for u in api(token, "getUpdates") if u.get("message", {}).get("chat", {}).get("type") == "private"]
    if not chats:
        sys.exit("SETUP STOPPED: no message arrived. Send the bot a message and run this again")
    code = f"{secrets.randbelow(10 ** 6):06d}"
    api(token, "sendMessage", {"chat_id": chats[-1], "text": f"CDB factory code: {code}"})
    if ask("Type the code that arrived on your phone: ").strip() != code:
        sys.exit("SETUP STOPPED: the code is not right. Nothing was saved")
    (Path(home) / "phone.json").write_text(json.dumps({"token": token, "chat": chats[-1]}), encoding="utf-8")
    print("PHONE CONNECTED")


def setup_mail(home, send=send_mail, ask=input, ask_hidden=getpass.getpass):
    address = r"[^@\s]+@[^@\s]+\.[^@\s]+"
    mail = ask("Your Gmail address (it sends the alerts): ").strip()
    to = ask("Address that receives them (Enter = the same): ").strip() or mail
    if not re.fullmatch(address, mail) or not re.fullmatch(address, to):
        sys.exit("SETUP STOPPED: this is not an email address")
    password = re.sub(r"\s", "", ask_hidden("Google app password, 16 letters (it stays invisible): "))
    if not re.fullmatch(r"[a-z]{16}", password):
        sys.exit("SETUP STOPPED: this is not an app password. Do not use your normal Google password")
    config, code = {"mail": mail, "to": to, "password": password}, f"{secrets.randbelow(10 ** 6):06d}"
    try:
        send(config, f"CDB factory: connect your phone\n\nCode: {code}")
    except smtplib.SMTPAuthenticationError:
        sys.exit("SETUP STOPPED: Google refused the address or the app password. Nothing was saved")
    except (smtplib.SMTPException, OSError) as err:
        sys.exit(f"SETUP STOPPED: the email could not be sent ({type(err).__name__}). Nothing was saved")
    if ask("Type the code from the email (look in Spam too): ").strip() != code:
        sys.exit("SETUP STOPPED: the code is not right. Nothing was saved")
    (Path(home) / "phone.json").write_text(json.dumps(config), encoding="utf-8")
    print("PHONE CONNECTED")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["setup", "tick"])
    parser.add_argument("--home", required=True)
    parser.add_argument("--by", choices=["mail", "telegram"], default="mail")
    args = parser.parse_args()
    if args.command == "setup":
        return setup_mail(args.home) if args.by == "mail" else setup(args.home)
    lock = FileLock(Path(args.home) / "watch.lock")
    if not lock.try_acquire():
        return print("Another pass is running")
    watch = Watch(args.home)
    try:
        watch.tick()
        print("TICK DONE")
    except Exception as err:  # noqa: BLE001 - the task result must show it; the text can hold private values
        sys.exit(redact(f"TICK FAILED: {type(err).__name__}: {err}", 500))
    finally:
        watch.close()
        lock.release()


if __name__ == "__main__":
    main()
