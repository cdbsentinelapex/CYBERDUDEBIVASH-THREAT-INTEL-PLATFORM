#!/usr/bin/env python3
"""The corrected public pages as assets-only Workers (no code, bindings, secrets or schedule). Never deploys.

The static site was last built on 7 December 2026. Two Workers answer for the pages that changed since:
  pages        39 topic, product and policy pages with their shared style and script; a new Worker, removed again to roll back
  corrections  dashboard and executive briefing; an existing Worker (page_corrections.py), which goes back to its earlier version

  build   read the files from a source folder, check them against public_pages_pins.json, write one package folder for each Worker
  verify  re-hash the packages
  live    GET-only check of production: --state before | after
  pin     write public_pages_pins.json from the source folder (author step)
"""
from __future__ import annotations

import argparse
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from ops.commercial_release import page_corrections as PC  # noqa: E402
from ops.malware_titan.static_release import HOST, ReleaseError, describe, fetch  # noqa: E402

PINS = Path(__file__).with_name("public_pages_pins.json")
NAMES = """about advisories alternative-to-mandiant alternative-to-recorded-future compare compliance cves demo developer-portal editorial-policy
enterprise enterprise-compliance enterprise-homepage enterprise-knowledge-center enterprise-pricing enterprise-use-cases global-deployment
integration-catalog iocs kev methodology mssp observability onboarding partner platform-capabilities ransomware reference-architecture
roi-calculator security-compliance services sla soc-integrations status terms threat-actors threats trust-center vulnerabilities""".split()
SHARED = ["css/public-pages.css", "js/public-live-panels.js"]
#: The static site also answers without ".html", past the page routes. 302, so browsers do not keep it after a rollback.
REDIRECTS = {f"/{n}": f"/{n}.html" for n in NAMES}
PAGES_CONFIG = {
    **PC.CONFIG, "name": "cdb-apex-public-pages",
    "routes": [{"pattern": HOST + p, "zone_name": "cyberdudebivash.com"} for p in [f"/{f}*" for f in [f"{n}.html" for n in NAMES] + SHARED] + sorted(REDIRECTS)],
}
RELEASES = {
    "pages": {"files": [f"{n}.html" for n in NAMES] + SHARED, "config": PAGES_CONFIG,
              "extra": {"_redirects": "".join(f"{a} {b} 302\n" for a, b in sorted(REDIRECTS.items())), "_headers": PC.EXTRA["_headers"]}},
    "corrections": {"files": sorted(PC.OUTDATED), "config": PC.CONFIG, "extra": PC.EXTRA},
}
NEIGHBOURS = {**PC.NEIGHBOURS, "/api-docs.html": 200, "/css/tokens.css": 200, "/api/v1/intel/top10.json": 200}
NEIGHBOURS.pop("/enterprise.html")


def pins() -> dict:
    return json.loads(PINS.read_text(encoding="utf-8"))


def build(source: Path, out: Path) -> None:
    if out.exists():
        raise ReleaseError(f"{out} already exists; use a new folder")
    want = pins()
    data = {f: (source / f).read_bytes() for r in RELEASES.values() for f in r["files"]}
    wrong = sorted(f for f, body in data.items() if PC.blob_sha1(body) != want.get(f))
    if wrong:
        raise ReleaseError("not the approved bytes: " + ", ".join(wrong))
    for name, release in RELEASES.items():
        for rel, body in {**{f: data[f] for f in release["files"]}, **{k: v.encode() for k, v in release["extra"].items()}}.items():
            path = out / name / "assets" / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body)
        (out / name / "wrangler.json").write_bytes((json.dumps(release["config"], indent=2) + "\n").encode())


def verify(out: Path) -> None:
    approved = pins()
    for name, release in RELEASES.items():
        want = {**{f: approved[f] for f in release["files"]}, **{k: PC.blob_sha1(v.encode()) for k, v in release["extra"].items()}}
        have = {f: PC.blob_sha1((out / name / "assets" / f).read_bytes()) for f in describe(out / name / "assets")}
        if have != want or json.loads((out / name / "wrangler.json").read_text(encoding="utf-8")) != release["config"]:
            raise ReleaseError(f"package {name} differs from the approved one")


def live(state: str, base: str = f"https://{HOST}") -> dict:
    """before: no file is the approved one yet and every page answers. after: every file is the approved one."""
    approved = pins()

    def file(name: str) -> str | None:
        status, headers, body = fetch("/" + name, base)
        same = PC.blob_sha1(body) == approved[name]
        if state == "after":
            good = status == 200 and same and headers.get("x-content-type-options") == "nosniff"
        else:
            good = not same and status == (404 if name in SHARED else 200)
        return None if good else f"/{name}: status {status}, not the expected {state} file"

    def redirect(item: tuple[str, str]) -> str | None:
        status, headers, _ = fetch(item[0], base)
        good = status == 200 if state == "before" else status == 302 and headers.get("location") in (item[1], base + item[1])
        return None if good else f"{item[0]}: status {status}, not the expected {state} answer"

    def neighbour(item: tuple[str, int]) -> str | None:
        status, _, _ = fetch(item[0], base)
        return None if status == item[1] else f"{item[0]}: expected {item[1]}, got {status}"

    with ThreadPoolExecutor(8) as pool:
        jobs = [pool.submit(file, f) for f in approved] + [pool.submit(redirect, i) for i in REDIRECTS.items()] + [pool.submit(neighbour, i) for i in NEIGHBOURS.items()]
        failures = [text for text in (j.result() for j in jobs) if text]
    return {"state": state, "ok": not failures, "failures": failures}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=("build", "verify", "live", "pin"))
    ap.add_argument("--source", type=Path, default=Path("."))
    ap.add_argument("--package", type=Path)
    ap.add_argument("--state", choices=("before", "after"))
    a = ap.parse_args(argv)
    if (a.cmd == "live") != bool(a.state) or (a.cmd in ("build", "verify")) != bool(a.package):
        ap.error("build and verify need --package; live needs --state")
    try:
        if a.cmd == "pin":
            files = sorted(f for r in RELEASES.values() for f in r["files"])
            PINS.write_bytes((json.dumps({f: PC.blob_sha1((a.source / f).read_bytes()) for f in files}, indent=2) + "\n").encode())
            return 0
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
    print(f"OK {len(pins())} files, {len(REDIRECTS)} new redirects")
    return 0


if __name__ == "__main__":
    sys.exit(main())
