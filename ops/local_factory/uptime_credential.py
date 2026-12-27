"""Give the uptime check a new credential when the old value is lost. Run it with the factory Python, after Install-UptimeCheck.ps1.

  (no switch)  checks the live gateway, Cloudflare and Windows encryption. Changes nothing.
  --apply      makes a random value, sets it as WORKER_ADMIN_SECRET on the gateway, and stores it encrypted for the check

The value is never shown, logged or passed as an argument. Cloudflare copies the live version and changes this one value; the
code stays the same. The copy is tested while customers still get the current version, and the current version comes back by
itself if a check fails. The old value stops working. It covers the uptime record, the cache reset and the alert dispatch;
customer keys, payments and the main admin key are separate and stay as they are.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

WORKER = "sentinel-apex-gateway"
EXPECTED = "8a5c34d5-ca02-4204-ac50-4800cbfab680"
NAME = "WORKER_ADMIN_SECRET"
SITE = "https://intel.cyberdudebivash.com"
AGENT = "cdb-uptime-credential/1"


class Stop(Exception):
    pass


def wrangler(*args, stdin=None):
    """Returns the output. The new value goes in through stdin only, and the output is searched for it before use."""
    npx = shutil.which("npx.cmd") or shutil.which("npx")
    if not npx:
        raise Stop("Node.js was not found")
    with tempfile.TemporaryDirectory() as folder:   # no settings file of another project
        run = subprocess.run([npx, "--yes", "wrangler@4.177.0", *args, "--name", WORKER], input=stdin or "", capture_output=True, text=True,
                             encoding="utf-8", errors="replace", cwd=folder, timeout=240, env={**os.environ, "WRANGLER_SEND_METRICS": "false"})
    text = run.stdout + run.stderr
    if stdin:
        text = text.replace(stdin, "[hidden]")
    if run.returncode:
        raise Stop(f"Cloudflare did not accept `{' '.join(args[:3])}`. If this is a sign-in problem, run: npx.cmd --yes wrangler@4.177.0 login\n{text[-600:]}")
    return run.stdout if not stdin else text


def data(*args):
    text = wrangler(*args, "--json")
    return json.loads(text[re.search(r"[\[{]", text).start():])


def live():
    return {v["version_id"]: v["percentage"] for v in data("deployments", "status")["versions"]}


def content(version):
    """Settings and code mark of a version, without any value of a secret (Cloudflare never returns those)."""
    resources = data("versions", "view", version)["resources"]
    rows = sorted(json.dumps(b, sort_keys=True) for b in resources["bindings"])
    return rows, resources.get("script", {}).get("etag"), json.dumps(resources.get("script_runtime"), sort_keys=True)


def request(path, version="", secret=""):
    headers = {"User-Agent": AGENT, "Cache-Control": "no-cache", "Content-Type": "application/json"}
    if version:
        headers["Cloudflare-Workers-Version-Overrides"] = f'{WORKER}="{version}"'
    if secret:
        headers["X-Admin-Secret"] = secret
    body = json.dumps({"pings": []}).encode() if secret else None   # an empty list records nothing
    try:
        with urllib.request.urlopen(urllib.request.Request(f"{SITE}{path}", data=body, headers=headers), timeout=20) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as err:
        return err.code, {}
    except (OSError, ValueError):
        return 0, {}


def works(secret, commit, version="", tries=6, pause=10):
    for _ in range(tries):
        time.sleep(pause)
        status, answer = request("/api/health/live", version)
        if status == 200 and answer.get("deploy_commit_sha") == commit and request("/api/sla/ping", version, secret)[0] == 200 and request("/api/health", version)[0] == 200:
            return True
    return False


def switch(*specs, message):
    wrangler("versions", "deploy", *(f"{v}@{p}" for v, p in specs), "--message", message, "--yes")
    if live() != dict(specs):
        raise Stop("the switch was not confirmed")


def go_back(new):
    try:
        switch((EXPECTED, 100), message="uptime-credential-rollback")
    except Exception as err:  # noqa: BLE001 - the owner must get the command, whatever went wrong
        raise Stop(f"ROLLBACK NOT CONFIRMED ({type(err).__name__}). Run: npx.cmd --yes wrangler@4.177.0 versions deploy {EXPECTED}@100 --name {WORKER} --yes") from None
    new.unlink(missing_ok=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--home", type=Path, default=Path(r"C:\CDB\ops\uptime-check"))
    args = parser.parse_args(argv)
    if not (args.home / "uptime_check.py").exists():
        raise Stop("NOTHING CHANGED: run Install-UptimeCheck.ps1 -Apply first, up to its question")
    sys.path.insert(0, str(args.home))
    import uptime_check as uc

    print("1/4 Check Windows encryption, the live gateway and Cloudflare")
    probe = secrets.token_bytes(32)
    if uc.unprotect(uc.protect(probe)) != probe:
        raise Stop("NOTHING CHANGED: Windows encryption does not work here")
    status, answer = request("/api/health/live")
    commit = answer.get("deploy_commit_sha")
    if status != 200 or not commit or request("/api/health")[0] != 200:
        raise Stop("NOTHING CHANGED: the live platform is not healthy right now")
    if live() != {EXPECTED: 100}:
        raise Stop("NOTHING CHANGED: another gateway version is live than the reviewed one")
    if max(data("versions", "list"), key=lambda v: v["number"])["id"] != EXPECTED:
        raise Stop("NOTHING CHANGED: a newer gateway version was uploaded, and the copy would be made from that one")
    before = content(EXPECTED)
    if json.loads(next((r for r in before[0] if json.loads(r)["name"] == NAME), "{}")).get("type") != "secret_text":
        raise Stop(f"NOTHING CHANGED: the gateway has no {NAME}")
    if not args.apply:
        return print("CHECKS PASSED. Nothing was changed.")

    print("2/4 Make the new credential. Customers still get the current version")
    value, new = secrets.token_urlsafe(48), args.home / "credential.new"
    new.write_text(base64.b64encode(uc.protect(value.encode())).decode(), encoding="ascii")
    touched = False
    try:
        found = re.search(r"Created version ([0-9a-f-]{36})", wrangler("versions", "secret", "put", NAME, "--message", "uptime-credential", stdin=value))
        if not found or found[1] == EXPECTED:
            raise Stop("Cloudflare did not name the new version")
        version = found[1]
        if content(version) != before:
            raise Stop("the new version differs in more than the credential")
        print("3/4 Test it on the live site. Customers still get the current version (up to 2 minutes)")
        touched = True
        switch((version, 0), (EXPECTED, 100), message="uptime-credential-test")
        if not works(value, commit, version):
            raise Stop("the new version did not pass its test")
        print("4/4 Switch over and check again (up to 2 minutes)")
        switch((version, 100), message="uptime-credential")
        if not works(value, commit):
            raise Stop("the live check did not pass")
        os.replace(new, args.home / "credential.txt")
    except BaseException as err:  # also Ctrl+C: never leave a half-finished switch
        reason = str(err) if isinstance(err, Stop) else type(err).__name__
        if touched:
            print("Going back to the current version")
            go_back(new)
            raise Stop(f"ROLLED BACK. The previous version is live. Reason: {reason}") from None
        new.unlink(missing_ok=True)
        raise Stop(f"NOT CHANGED. Customers still get the current version. Reason: {reason}") from None
    print(f"CREDENTIAL READY. NEW={version} ROLLBACK={EXPECTED}\nNow run Install-UptimeCheck.ps1 -Apply again. It will not ask for the credential.")


if __name__ == "__main__":
    try:
        main()
    except Stop as stop:
        sys.exit(str(stop))
