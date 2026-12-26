#!/usr/bin/env python3
"""Two corrected pages plus redirects from old address variants, as their own assets-only Worker. Never deploys.

These pages are otherwise served by the static site, whose last build is from 7 December 2026. The Worker has no code, bindings, secrets or
schedule. Deleting it removes its routes, and the static site answers again.

  build   read the pages from a source folder, check them against APPROVED, write a new package folder
  verify  re-hash the package
  live    GET-only check of production: --state before | after
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from ops.malware_titan.static_release import HOST, ReleaseError, describe, fetch  # noqa: E402

APPROVED = {
    "dashboard.html": "eb6b75693c4dbf912f22dde908695918a8e4f623",
    "executive-briefing.html": "56ee667f7546f7ce001cc570f0a25713245c2793",
}
#: Text of the outdated copy: present before the release, gone after it.
OUTDATED = {"dashboard.html": b"50,000 advisories/day", "executive-briefing.html": b"25 advisories/day"}
#: The static site also answers without ".html", past the Worker routes. 302, so browsers do not keep it after a rollback.
REDIRECTS = {"/dashboard": "/dashboard.html", "/executive-briefing": "/executive-briefing.html", "/index": "/", "/pricing": "/pricing.html"}
CONFIG = {
    "name": "cdb-apex-page-corrections", "compatibility_date": "2026-12-01", "workers_dev": False, "preview_urls": False,
    "assets": {"directory": "./assets", "html_handling": "none", "not_found_handling": "none"},
    "routes": [{"pattern": HOST + p, "zone_name": "cyberdudebivash.com"} for p in [f"/{n}*" for n in sorted(APPROVED)] + sorted(REDIRECTS)],
}
EXTRA = {
    "_redirects": "".join(f"{a} {b} 302\n" for a, b in sorted(REDIRECTS.items())),
    "_headers": "/*\n  X-Content-Type-Options: nosniff\n  X-Frame-Options: SAMEORIGIN\n  Referrer-Policy: strict-origin-when-cross-origin\n",
}
NEIGHBOURS = {"/": 200, "/pricing.html": 200, "/malware-titan.html": 200, "/enterprise.html": 200, "/api/health/live": 200, "/feed.json": 401}


def blob_sha1(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def build(source: Path, out: Path) -> None:
    if out.exists():
        raise ReleaseError(f"{out} already exists; use a new folder")
    pages = {n: (source / n).read_bytes() for n in APPROVED}
    wrong = sorted(n for n, body in pages.items() if blob_sha1(body) != APPROVED[n])
    if wrong:
        raise ReleaseError("not the approved bytes: " + ", ".join(wrong))
    (out / "assets").mkdir(parents=True)
    for name, body in {**pages, **{k: v.encode() for k, v in EXTRA.items()}}.items():
        (out / "assets" / name).write_bytes(body)
    (out / "wrangler.json").write_bytes((json.dumps(CONFIG, indent=2) + "\n").encode())


def verify(out: Path) -> None:
    want = {**APPROVED, **{k: blob_sha1(v.encode()) for k, v in EXTRA.items()}}
    have = {n: blob_sha1((out / "assets" / n).read_bytes()) for n in describe(out / "assets")}
    if have != want or json.loads((out / "wrangler.json").read_text(encoding="utf-8")) != CONFIG:
        raise ReleaseError("package differs from the approved one")


def live(state: str, base: str = f"https://{HOST}") -> dict:
    failures = []
    for name, blob in APPROVED.items():
        for path in (f"/{name}", f"/{name}?check=1"):
            status, headers, body = fetch(path, base)
            good = OUTDATED[name] in body if state == "before" else (blob_sha1(body) == blob and headers.get("x-content-type-options") == "nosniff")
            if status != 200 or not good:
                failures.append(f"{path}: status {status}, not the expected {state} page")
    for path, target in REDIRECTS.items():
        status, headers, _ = fetch(path, base)
        if (status != 200) if state == "before" else (status != 302 or headers.get("location") not in (target, base + target)):
            failures.append(f"{path}: status {status}, not the expected {state} answer")
    for path, want in NEIGHBOURS.items():
        status, _, _ = fetch(path, base)
        if status != want:
            failures.append(f"{path}: expected {want}, got {status}")
    return {"state": state, "ok": not failures, "failures": failures}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=("build", "verify", "live"))
    ap.add_argument("--source", type=Path, default=Path("."))
    ap.add_argument("--package", type=Path)
    ap.add_argument("--state", choices=("before", "after"))
    a = ap.parse_args(argv)
    if (a.cmd == "live") != bool(a.state) or (a.cmd != "live") != bool(a.package):
        ap.error("build and verify need --package; live needs --state")
    try:
        if a.cmd == "live":
            report = live(a.state)
            print(json.dumps(report, indent=2))
            return 0 if report["ok"] else 1
        if a.cmd == "build":
            build(a.source, a.package)
        verify(a.package)
    except (ReleaseError, OSError, ValueError) as err:
        print(f"BLOCKED: {err}", file=sys.stderr)
        return 1
    print(f"OK {len(APPROVED)} pages, {len(REDIRECTS)} redirects")
    return 0


if __name__ == "__main__":
    sys.exit(main())
