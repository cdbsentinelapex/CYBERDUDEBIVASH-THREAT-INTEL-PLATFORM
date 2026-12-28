"""Control of the weekly brief email. Run it on the publishing computer with the factory Python, after the gateway release.

  status   shows whether it is on, and what happened in the current week. Changes nothing
  test     sends one brief from the live feed to our own address (--to). Customers get nothing
  enable   switches the weekly mail to paying customers on (Mondays from 08:00 India time)
  disable  switches it off

It uses the credential that the uptime check keeps encrypted on this computer. The value is never shown.
"""
from __future__ import annotations

import argparse
import base64
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

URL = "https://intel.cyberdudebivash.com/api/admin/weekly-brief"


def request(secret, body=None):
    req = urllib.request.Request(URL, data=json.dumps(body).encode() if body else None, method="POST" if body else "GET",
                                 headers={"X-Admin-Secret": secret, "Content-Type": "application/json", "User-Agent": "cdb-weekly-brief/1"})
    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(req, timeout=40) as r:
            return r.status, json.loads(r.read(65536))
    except urllib.error.HTTPError as err:
        try:
            return err.code, json.loads(err.read(65536))
        except ValueError:
            return err.code, {}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):   # the credential goes to our own address only
        return None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("action", choices=["status", "test", "enable", "disable"])
    parser.add_argument("--to", default="bivash@cyberdudebivash.com", choices=["bivash@cyberdudebivash.com", "contact@cyberdudebivash.in"])
    parser.add_argument("--home", type=Path, default=Path(r"C:\CDB\ops\uptime-check"))
    args = parser.parse_args(argv)
    if not (args.home / "credential.txt").exists():
        sys.exit("STOPPED: the uptime check's credential was not found on this computer")
    sys.path.insert(0, str(args.home))
    import uptime_check

    secret = uptime_check.unprotect(base64.b64decode((args.home / "credential.txt").read_text(encoding="ascii"))).decode()
    body = None if args.action == "status" else {"action": args.action, **({"to": args.to} if args.action == "test" else {})}
    try:
        status, answer = request(secret, body)
    except (OSError, ValueError) as err:
        sys.exit(f"NO ANSWER ({type(err).__name__}). Run `status` to see the current state")
    if status == 403:
        sys.exit("STOPPED: the gateway refused the request. Either the new gateway version is not live yet, or the credential changed")
    print(json.dumps(answer, indent=2))
    if status != 200:
        sys.exit(f"NOT DONE (answer {status})")
    print({"status": "STATUS READ", "test": f"TEST SENT to {args.to}. Look in the inbox and in spam",
           "enable": "SWITCHED ON. The next brief goes out on Monday from 08:00 India time", "disable": "SWITCHED OFF"}[args.action])


if __name__ == "__main__":
    main()
