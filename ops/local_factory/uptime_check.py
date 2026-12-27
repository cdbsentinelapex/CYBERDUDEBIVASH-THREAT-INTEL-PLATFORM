"""Uptime check of the live platform from the local automation computer. Feeds /api/sla/*.

  setup   --home DIR   ask for the platform's WORKER_ADMIN_SECRET once, test it, and keep it encrypted
  tick    --home DIR   one check, run by the scheduled task every 10 minutes
  confirm --home DIR   wait until the public status shows a current check

It uses scripts/sla_heartbeat.py for the check, the buffer and the delivery. What it adds: a failed check counts only when
this computer's own internet works, because a lost local connection is not a platform outage. In that case nothing is
recorded, so the time shows as not measured. Exit code 0 means that the check did its work, also when the site is down.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.append(str(HERE))   # `python -I` leaves the script folder out
if not (HERE / "sla_heartbeat.py").exists():
    sys.path.append(str(HERE.parents[1] / "scripts"))

import sla_heartbeat as hb  # noqa: E402
from locking import FileLock  # noqa: E402

REGION = "local-factory"
CONTROLS = ("https://www.google.com/generate_204", "https://github.com/", "https://www.microsoft.com/")   # none behind the platform's own provider
MACHINE = 0x4   # CRYPTPROTECT_LOCAL_MACHINE: a job without a stored password cannot open user-bound data; the folder rights limit who reads it


def _dpapi(name: str, data: bytes, flags: int) -> bytes:
    import ctypes
    from ctypes import wintypes

    class Blob(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("data", ctypes.POINTER(ctypes.c_char))]

    crypt = getattr(ctypes.WinDLL("crypt32", use_last_error=True), name)
    crypt.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
    crypt.restype = wintypes.BOOL
    free = ctypes.WinDLL("kernel32").LocalFree
    free.argtypes, free.restype = [ctypes.c_void_p], ctypes.c_void_p
    source = ctypes.create_string_buffer(data, len(data))
    blob, out = Blob(len(data), ctypes.cast(source, ctypes.POINTER(ctypes.c_char))), Blob()
    if not crypt(ctypes.byref(blob), None, None, None, None, flags | 0x1, ctypes.byref(out)):   # 0x1: never show a window
        raise OSError(f"Windows could not process the stored credential (error {ctypes.get_last_error()})")
    try:
        return ctypes.string_at(out.data, out.size)
    finally:
        free(out.data)


def protect(data: bytes) -> bytes:
    return _dpapi("CryptProtectData", data, MACHINE)


def unprotect(data: bytes) -> bytes:
    return _dpapi("CryptUnprotectData", data, 0)


def online(open_url=urllib.request.urlopen) -> bool:
    """True when any unrelated site answers, whatever its status."""
    for url in CONTROLS:
        try:
            open_url(urllib.request.Request(url, method="HEAD", headers={"User-Agent": hb.USER_AGENT}), timeout=10).close()
            return True
        except urllib.error.HTTPError:
            return True
        except (OSError, ValueError):
            continue
    return False


def check(target: str, internet=online):
    """The result to record, or None when this computer was offline."""
    result = hb.probe(target)
    if result["ok"]:
        return result
    if not internet():
        return None
    # The connection may only just have come back, for example after sleep: one last try decides.
    up, latency, note = hb.probe_once(target)
    if up:
        result.update(ok=True, latency_ms=latency, observed_at=hb._now_iso())
    result["note"] = f"{result['note']}; last try: {note}"[:200]
    return result


def log(home: Path, text: str) -> None:
    path = home / "uptime.log"
    if path.exists() and path.stat().st_size > 1_000_000:
        path.replace(home / "uptime.old.log")
    with path.open("a", encoding="utf-8") as out:
        out.write(f"{hb._now_iso()} {text}\n")
    print(text)


def tick(home: Path, target: str, internet=online) -> int:
    os.environ["SLA_REGION"] = REGION
    secret = unprotect(base64.b64decode((home / "credential.txt").read_text(encoding="ascii"))).decode()
    buffer = home / "pending.json"
    result, pending = check(target, internet), hb.load_pending(buffer)
    if result is None:
        log(home, "NOT MEASURED: this computer has no internet connection")
        return 0
    pending.append(result)
    hb.save_pending(buffer, pending)   # kept first, so a crash during delivery loses nothing
    try:
        left = hb.deliver(target, secret, pending)
    except hb.HeartbeatAuthError as err:
        log(home, f"CREDENTIAL REFUSED: {err.code}. {len(pending)} checks are kept")
        return 2
    hb.save_pending(buffer, left)
    log(home, f"{'UP' if result['ok'] else 'DOWN'} {result['latency_ms']} ms, sent {len(pending) - len(left)}, waiting {len(left)}{'' if result['ok'] else ': ' + result['note']}")
    return 0


def setup(home: Path, target: str, ask=getpass.getpass) -> int:
    secret = ask("WORKER_ADMIN_SECRET from your vault (it stays invisible): ").strip()
    if len(secret) < 16 or not secret.isascii() or not secret.isprintable():
        sys.exit("SETUP STOPPED: this does not look like the credential. Nothing was saved")
    try:
        if not hb._post(f"{target}/api/sla/ping", secret, {"pings": []}):   # an empty list records nothing
            sys.exit("SETUP STOPPED: the platform could not be reached. Nothing was saved")
    except hb.HeartbeatAuthError as err:
        sys.exit(f"SETUP STOPPED: the platform refused this credential ({err.code}). Nothing was saved")
    sealed = protect(secret.encode())
    if unprotect(sealed).decode() != secret:
        sys.exit("SETUP STOPPED: Windows could not encrypt the credential. Nothing was saved")
    (home / "credential.txt").write_text(base64.b64encode(sealed).decode(), encoding="ascii")
    print("CREDENTIAL ACCEPTED")
    return 0


def confirm(target: str, tries: int = 10, pause: float = 10) -> int:
    for _ in range(tries):
        try:
            with hb.safe_urlopen(urllib.request.Request(f"{target}/api/sla/status", headers={"User-Agent": hb.USER_AGENT, "Cache-Control": "no-cache"}), timeout=15) as r:
                state = json.loads(r.read(65536))
            if state.get("monitoring_current") is True:
                print(f"LIVE STATUS: {state.get('status')}, last check {state.get('last_ping_age_seconds')} s ago")
                return 0
        except (OSError, ValueError):
            pass
        time.sleep(pause)
    print("LIVE STATUS: not updated yet. Look at /api/sla/status again in a few minutes")
    return 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("command", choices=["setup", "tick", "confirm"])
    parser.add_argument("--home", required=True, type=Path)
    parser.add_argument("--target", default=hb.DEFAULT_TARGET, help=argparse.SUPPRESS)   # for the automated test
    args = parser.parse_args()
    if args.command == "setup":
        return setup(args.home, args.target)
    if args.command == "confirm":
        return confirm(args.target)
    lock = FileLock(args.home / "uptime.lock")
    if not lock.try_acquire():
        print("Another check is running")
        return 0
    try:
        return tick(args.home, args.target)
    except Exception as err:  # noqa: BLE001 - only the kind of error: the text could hold private values
        log(args.home, f"CHECK FAILED: {type(err).__name__}")
        return 3
    finally:
        lock.release()


if __name__ == "__main__":
    sys.exit(main())
