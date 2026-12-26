#!/usr/bin/env python3
"""Build, verify and check the commercial pages package for one exact commit. Never deploys.

The public commercial Worker is assets-only and holds eight pages, so a homepage release uploads all eight: seven unchanged, one new.
The package has no routes on purpose. It is uploaded as a new *version* of the existing Worker, which leaves its routes alone.

  build   read the eight approved pages from a commit (git blobs) into a new folder
  verify  re-hash the folder; --expect also pins the approved package digest
  live    GET-only comparison with production: --state before | after
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from ops.malware_titan.static_release import HOST, ReleaseError, describe, fetch, git, package_digest, sha  # noqa: E402
from ops.portable_pipeline import commercial_baseline as CB  # noqa: E402

SCHEMA = "cdb_homepage_release/1"
HOME = "public.html"
CONFIG = {
    "name": CB.WORKER, "compatibility_date": "2026-12-01", "workers_dev": False, "preview_urls": False,
    "assets": {"directory": "./assets", "html_handling": "none", "not_found_handling": "none"},
}
HOME_PATHS = ("/", "/index.html", "/public.html", "/?cve=CVE-2021-44228")
NEIGHBOURS = {"/malware-titan.html": 200, "/swarm/": 200, "/api/health/live": 200, "/feed.json": 401}
FEEDS = ("/api/platform/stats?t=release-check", "/api/v1/intel/top10.json")


def build(repo: Path, commit: str, out: Path) -> dict:
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ReleaseError("--commit must be a full 40-character commit id")
    if out.exists():
        raise ReleaseError(f"{out} already exists; use a new folder")
    data = {rel: git(repo, "cat-file", "blob", f"{commit}:{rel}") for rel in sorted(CB.APPROVED)}
    wrong = sorted(rel for rel, body in data.items() if CB.blob_sha1(body) != CB.APPROVED[rel])
    if wrong:
        raise ReleaseError(f"not the approved bytes at {commit}: {', '.join(wrong)}")
    assets = out / "assets"
    assets.mkdir(parents=True)
    for rel, body in data.items():
        (assets / rel).write_bytes(body)
    files = describe(assets)
    manifest = {"schema": SCHEMA, "commit": commit, "package_sha256": package_digest(files), "files": files}
    (out / "wrangler.json").write_bytes((json.dumps(CONFIG, indent=2) + "\n").encode())
    (out / "release-manifest.json").write_bytes((json.dumps(manifest, indent=2) + "\n").encode())
    return manifest


def verify(out: Path, expect: str | None = None) -> dict:
    manifest = json.loads((out / "release-manifest.json").read_text(encoding="utf-8"))
    actual = describe(out / "assets")
    problems = sorted(k for k in set(CB.APPROVED) | set(actual)
                      if k not in actual or k not in CB.APPROVED or CB.blob_sha1((out / "assets" / k).read_bytes()) != CB.APPROVED[k])
    if json.loads((out / "wrangler.json").read_text(encoding="utf-8")) != CONFIG:
        problems.append("wrangler.json")
    if manifest.get("schema") != SCHEMA or manifest.get("files") != actual or manifest.get("package_sha256") != package_digest(actual):
        problems.append("release-manifest.json")
    if expect and manifest.get("package_sha256") != expect:
        problems.append("package digest is not the approved one")
    if problems:
        raise ReleaseError("package differs: " + ", ".join(problems))
    return manifest


def live(out: Path, state: str, base: str = f"https://{HOST}") -> dict:
    """before: the pages of the previous deployment are live (CB.PREVIOUS_LIVE). after: every page equals the package."""
    verify(out)
    failures = []
    want_live = {**CB.APPROVED, **(CB.PREVIOUS_LIVE if state == "before" else {})}
    home = want_live[HOME]
    for path, want in [(p, home) for p in HOME_PATHS] + [("/" + r, b) for r, b in sorted(want_live.items()) if r != HOME]:
        status, headers, body = fetch(path, base)
        if status != 200 or CB.blob_sha1(body) != want:
            failures.append(f"{path}: status {status}, " + ("content differs" if status == 200 else "expected 200"))
        elif "text/html" not in headers.get("content-type", ""):
            failures.append(f"{path}: content type {headers.get('content-type')}")
    for path, want in NEIGHBOURS.items():
        status, _, _ = fetch(path, base)
        if status != want:
            failures.append(f"{path}: expected {want}, got {status}")
    feeds = {path.split("?")[0]: fetch(path, base)[0] for path in FEEDS}
    if any(code not in (200, 503) for code in feeds.values()):       # 503 is the honest stale answer, and the page has a state for it
        failures.append(f"homepage data endpoints: {feeds}")
    return {"state": state, "ok": not failures, "failures": failures, "homepage_sha1": home, "data_endpoints": feeds}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("--repo", type=Path, required=True)
    b.add_argument("--commit", required=True)
    b.add_argument("--out", type=Path, required=True)
    v = sub.add_parser("verify")
    v.add_argument("--package", type=Path, required=True)
    v.add_argument("--expect")
    c = sub.add_parser("live")
    c.add_argument("--package", type=Path, required=True)
    c.add_argument("--state", choices=("before", "after"), required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "live":
            report = live(a.package, a.state)
            print(json.dumps(report, indent=2))
            return 0 if report["ok"] else 1
        m = build(a.repo, a.commit, a.out) if a.cmd == "build" else verify(a.package, a.expect)
    except (ReleaseError, OSError, ValueError, KeyError, subprocess.SubprocessError) as err:
        print(f"BLOCKED: {err}", file=sys.stderr)
        return 1
    print(f"OK {len(m['files'])} pages, commit {m['commit']}\npackage_sha256 {m['package_sha256']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
