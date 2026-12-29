"""Set one billing admin credential on both Workers, and read the billing readiness report with it. Run with the factory Python.

  (no switch)  checks both live Workers, Cloudflare and Windows encryption. Changes nothing.
  --apply      makes a random value, sets it as REVENUE_ADMIN_SECRET on the billing Worker and the gateway, stores it encrypted
  --status     reads the readiness report with the stored value: what blocks payments, what waits for the owner

The value is never shown, logged or passed as an argument. The code of both Workers stays the same. Each copy is tested while
customers still get the current version. If any check fails, both Workers go back to their current version. No order is created
and no payment is made. Uses uptime_credential.py, which must be in the same folder.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import secrets
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

try:
    import uptime_credential as cf
except ImportError:
    from ops.local_factory import uptime_credential as cf

Stop = cf.Stop
NAME = "REVENUE_ADMIN_SECRET"
BILLING, GATEWAY = "sentinel-revenue-engine", "sentinel-apex-gateway"
WORKERS = {BILLING: "3644cb18-7d34-4a3b-acf3-a2909e7e5677", GATEWAY: "41a99aa7-46ba-49f9-9f7e-49232217aed3"}
# Cloudflare's marks for the reviewed code. The first copy of the billing Worker got a new mark for the same file: both files were compared
# byte by byte on 2026-12-29. Any other mark stops the tool.
CODE = {BILLING: ("3a74128d19ebe2b6357436ae2bb5e92cf2fd709233a3599c32f5f58b6c32c2a4",
                  "d3c981053473724bd579ed49490ebf0b557e6b20e536a4680ef19928f39b49bd"),
        GATEWAY: ("b466c67148cecee23ab25618661de2066ce0ecdbd5ad75b5c696f5e6b2bbe49f",)}
READINESS, ACCOUNT = "/api/v2/billing/admin/readiness", "/api/v2/billing/account"


def use(worker):
    """uptime_credential works on one Worker at a time."""
    cf.WORKER, cf.EXPECTED = worker, WORKERS[worker]


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):   # the credential must never follow a redirect to another host
        return None


def get(path, worker="", version="", secret=""):
    headers = {"User-Agent": "cdb-billing-credential/1", "Cache-Control": "no-cache"}
    if version:
        headers["Cloudflare-Workers-Version-Overrides"] = f'{worker}="{version}"'
    if secret:
        headers["X-Admin-Secret"] = secret
    try:
        with urllib.request.build_opener(NoRedirect).open(urllib.request.Request(cf.SITE + path, headers=headers), timeout=30) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as err:
        return err.code, {}
    except (OSError, ValueError):
        return 0, {}


def healthy(worker, value="", version=""):
    """The billing Worker must accept the value and refuse everybody else; the gateway must serve as before."""
    if worker == GATEWAY:
        return get("/api/health/live", worker, version)[0] == 200 and get("/api/health", worker, version)[0] == 200
    if get(ACCOUNT, worker, version)[0] != 401 or get(READINESS, worker, version)[0] != 401:
        return False
    return not value or get(READINESS, worker, version, value)[1].get("verdict") in ("READY", "BLOCKED")


def wait(worker, value, version="", tries=6, pause=10):
    for _ in range(tries):
        time.sleep(pause)
        if healthy(worker, value, version):
            return True
    return False


def same_except_value(worker, before, after):
    """The reviewed code, and the same settings apart from the credential."""
    rows = lambda content: [r for r in content[0] if json.loads(r)["name"] != NAME]
    return rows(before) == rows(after) and after[1] in CODE[worker] and before[2] == after[2]


def holds_value(content):
    return any(json.loads(r)["name"] == NAME and json.loads(r)["type"] == "secret_text" for r in content[0])


def check():
    before = {}
    for worker, expected in WORKERS.items():
        use(worker)
        if cf.live() != {expected: 100}:
            raise Stop(f"NOTHING CHANGED: another version of {worker} is live than the reviewed one")
        before[worker] = cf.content(expected)
        newest = max(cf.data("versions", "list"), key=lambda v: v["number"])["id"]   # a stopped run leaves an unused copy: that is fine
        if not same_except_value(worker, before[worker], before[worker] if newest == expected else cf.content(newest)):
            raise Stop(f"NOTHING CHANGED: the newest version of {worker} is not the reviewed one, and the copy would be made from it")
        if not any(healthy(worker) for _ in range(3)):   # one lost connection is not an outage
            raise Stop(f"NOTHING CHANGED: {worker} is not healthy right now")
    return before


def set_value(worker, value, before, touched):
    use(worker)
    found = re.search(r"Created version ([0-9a-f-]{36})", cf.wrangler("versions", "secret", "put", NAME, "--message", "billing-credential", stdin=value))
    if not found or found[1] == cf.EXPECTED:
        raise Stop("Cloudflare did not name the new version")
    version = found[1]
    after = cf.content(version)
    if not same_except_value(worker, before, after) or not holds_value(after):
        raise Stop("the new version differs in more than the credential")
    touched.append(worker)
    cf.switch((version, 0), (cf.EXPECTED, 100), message="billing-credential-test")
    if not wait(worker, value, version):
        raise Stop(f"the new version of {worker} did not pass its test")
    cf.switch((version, 100), message="billing-credential")
    if not wait(worker, value):
        raise Stop(f"the live check of {worker} did not pass")
    return version


def go_back(workers, new):
    failed = []
    for worker in reversed(workers):
        use(worker)
        try:
            cf.go_back(new)
        except Stop as err:
            failed.append(str(err))
    if failed:
        raise Stop("\n".join(failed))


def status(value):
    code, report = get(READINESS, secret=value)
    if code != 200 or "verdict" not in report:
        raise Stop(f"The readiness report could not be read (HTTP {code}). Nothing was changed.")
    print(f"BILLING IS {report['verdict']}")
    for c in report["checks"]:
        mark = "OK  " if c["ok"] else "STOP" if c["blocking"] else "TODO"
        print(f"  {mark} {c['id']}: {c['detail']}" + ("" if c["ok"] else f"\n       Fix: {c.get('fix')}"))
    for name, rows in sorted((report.get("queue") or {}).items()):
        count = len(rows) if isinstance(rows, list) else rows if isinstance(rows, int) else None
        if count:
            print(f"  WAITING {name}: {count}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--apply", action="store_true")
    mode.add_argument("--status", action="store_true")
    parser.add_argument("--home", type=Path, default=Path(r"C:\CDB\ops\uptime-check"))
    args = parser.parse_args(argv)
    if not (args.home / "uptime_check.py").exists():
        raise Stop("NOTHING CHANGED: the uptime check is not installed on this computer")
    sys.path.insert(0, str(args.home))
    import uptime_check as uc

    stored = args.home / "billing_credential.txt"
    if args.status:
        if not stored.exists():
            raise Stop("No stored credential yet. Run --apply first.")
        return status(uc.unprotect(base64.b64decode(stored.read_text(encoding="ascii"))).decode())

    print("1/3 Check Windows encryption, both live Workers and Cloudflare")
    probe = secrets.token_bytes(32)
    if uc.unprotect(uc.protect(probe)) != probe:
        raise Stop("NOTHING CHANGED: Windows encryption does not work here")
    before = check()
    if not args.apply:
        return print("CHECKS PASSED. Nothing was changed.")

    value, new, touched, versions = secrets.token_urlsafe(48), args.home / "billing_credential.new", [], {}
    new.write_text(base64.b64encode(uc.protect(value.encode())).decode(), encoding="ascii")
    try:
        for step, worker in enumerate(WORKERS, 2):
            print(f"{step}/3 Set and test it on {worker} (up to 4 minutes). Customers keep the current version until the test passes")
            versions[worker] = set_value(worker, value, before[worker], touched)
        os.replace(new, stored)
    except BaseException as err:  # also Ctrl+C: never leave the two Workers with different values
        reason = str(err) if isinstance(err, Stop) else type(err).__name__
        if touched:
            print("Going back to the current versions")
            go_back(touched, new)
            raise Stop(f"ROLLED BACK. The previous versions are live. Reason: {reason}") from None
        new.unlink(missing_ok=True)
        raise Stop(f"NOT CHANGED. Customers still get the current versions. Reason: {reason}") from None
    for worker, version in versions.items():
        print(f"{worker}: NEW={version} ROLLBACK={WORKERS[worker]}")
    print("CREDENTIAL READY.")
    status(value)


if __name__ == "__main__":
    try:
        main()
    except Stop as stop:
        sys.exit(str(stop))
