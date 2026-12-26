"""Corrected dashboard and executive briefing, and their release package: offline checks."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))
from ops.commercial_release import page_corrections as PC  # noqa: E402

PUBLISH = REPO / "ops" / "commercial_release" / "Publish-PageCorrections.ps1"
TIERS = json.loads((REPO / "config" / "commercial-contract.json").read_text(encoding="utf-8"))["tiers"]
PAGES = {n: (REPO / n).read_text(encoding="utf-8") for n in PC.APPROVED}


def test_pages_state_no_daily_advisory_cap_and_only_contracted_support():
    for name, html in PAGES.items():
        assert not re.search(r"advisories\s*(/|per|a)\s*day", html, re.I), name
        assert not re.search(r"8179881447|15 minutes|Unlimited", html), name                 # withheld phone, withdrawn alert timing
        assert html.count('data-sentinel-attribution="true"') == 1, name
    for text in (f"{TIERS['pro']['requests_per_day']:,} API calls/day", f"{TIERS['enterprise']['requests_per_day']:,} API calls/day"):
        assert text in PAGES["dashboard.html"]
    brief = PAGES["executive-briefing.html"]
    assert TIERS["enterprise"]["support"] in brief and f"{TIERS['free']['requests_per_day']} API requests/day" in brief


@pytest.fixture(autouse=True)
def first_release_files(tmp_path_factory, monkeypatch):
    """The release tool is checked with the bytes it was approved for; later versions of the pages are in test_public_pages.py."""
    src = tmp_path_factory.mktemp("first-release")
    for name in PC.APPROVED:
        blob = subprocess.run(["git", "-C", str(REPO), "cat-file", "blob", PC.APPROVED[name]], capture_output=True)
        if blob.returncode:
            pytest.skip("the clone does not hold the first release")
        (src / name).write_bytes(blob.stdout)
    monkeypatch.setattr(sys.modules[__name__], "SRC", src, raising=False)


@pytest.fixture()
def package(tmp_path):
    PC.build(SRC, tmp_path / "p")
    return tmp_path / "p"


def test_package_is_exact_and_detects_changes(package, tmp_path):
    PC.verify(package)
    assert sorted(p.name for p in (package / "assets").iterdir()) == ["_headers", "_redirects", *sorted(PC.APPROVED)]
    patterns = [r["pattern"] for r in PC.CONFIG["routes"]]
    assert len(patterns) == 6 and all(p.startswith(PC.HOST + "/") and p != PC.HOST + "/*" for p in patterns)
    (package / "assets" / "dashboard.html").write_bytes(b"x")
    with pytest.raises(PC.ReleaseError):
        PC.verify(package)
    (tmp_path / "src").mkdir()
    for name in PC.APPROVED:
        (tmp_path / "src" / name).write_bytes((SRC / name).read_bytes().replace(b"\n", b"\r\n"))
    with pytest.raises(PC.ReleaseError):
        PC.build(tmp_path / "src", tmp_path / "q")


def test_live_check_tells_before_from_after(monkeypatch):
    def site(state):
        def fetch(path, base):
            name = path.split("?")[0]
            if name.lstrip("/") in PC.APPROVED:
                body = PC.OUTDATED[name[1:]] if state == "before" else (SRC / name[1:]).read_bytes()
                return 200, {"x-content-type-options": "nosniff"}, body
            if name in PC.REDIRECTS:
                return (200, {}, b"") if state == "before" else (302, {"location": PC.REDIRECTS[name]}, b"")
            return PC.NEIGHBOURS[name], {}, b""
        return fetch
    for actual in ("before", "after"):
        monkeypatch.setattr(PC, "fetch", site(actual))
        for asked in ("before", "after"):
            assert PC.live(asked)["ok"] == (actual == asked)


def test_publish_script_pins_the_committed_files():
    text = PUBLISH.read_text(encoding="utf-8")
    pins = dict(re.findall(r'"([\w/.-]+)": "([0-9a-f]{40})"', text))
    assert len(pins) == 5 and set(PC.APPROVED) < set(pins)
    for rel, blob in pins.items():
        assert PC.blob_sha1(((SRC if rel in PC.APPROVED else REPO) / rel).read_bytes()) == blob, rel


PYTHON_STUB = """#!/bin/sh
case "$*" in
  *download.py*) exit ${FAIL_DOWNLOAD:-0};;
  *"build "*) for d; do :; done; mkdir -p "$d";;
  *"state before") [ ! -f "$STUB/up" ];;
  *"state after") [ -z "$FAIL_AFTER" ] && [ -f "$STUB/up" ];;
esac
"""
NPX_STUB = """#!/bin/sh
echo "$*" >> "$STUB/calls"
case "$*" in
  *"status --name cdb-apex-public-showcase"*) exit ${FAIL_AUTH:-0};;
  *"status --name cdb-apex-page-corrections"*) [ -n "$EXISTS" ];;
  *" deploy "*) touch "$STUB/up"; exit ${FAIL_DEPLOY:-0};;
  *" delete "*) [ -n "$FAIL_DELETE" ] || rm -f "$STUB/up";;
esac
"""


@pytest.mark.parametrize("env,want,writes", [
    ({}, "PUBLISHED. WORKER=", ["deploy"]),
    ({"CHECK": "1"}, "CHECKS PASSED", []),
    ({"FAIL_DOWNLOAD": "1"}, "NOT PUBLISHED: the files", []),
    ({"FAIL_AUTH": "1"}, "wrangler@4.177.0 login", []),
    ({"EXISTS": "1"}, "already exists", []),
    ({"FAIL_DEPLOY": "1"}, "ROLLED BACK", ["deploy", "delete"]),
    ({"FAIL_AFTER": "1"}, "ROLLED BACK", ["deploy", "delete"]),
    ({"FAIL_AFTER": "1", "FAIL_DELETE": "1"}, "ROLLBACK NOT CONFIRMED", ["deploy", "delete"]),
], ids=["ok", "check-only", "download", "auth", "exists", "deploy", "acceptance", "delete"])
def test_publish_script_paths(tmp_path, env, want, writes):
    pwsh = shutil.which("pwsh")
    if not pwsh or sys.platform == "win32":
        pytest.skip("needs pwsh on a POSIX host for the command stubs")
    for name, body in (("python", PYTHON_STUB), ("npx.cmd", NPX_STUB)):
        (tmp_path / name).write_text(body)
        (tmp_path / name).chmod(0o755)
    text = PUBLISH.read_text(encoding="utf-8").replace("Start-Sleep -Seconds 20", "Start-Sleep -Milliseconds 1")
    (tmp_path / "p.ps1").write_text("& {\n" + text + f"\n}} -Root '{tmp_path}'" + (" -CheckOnly" if "CHECK" in env else ""))      # as pasted
    r = subprocess.run([pwsh, "-NoProfile", "-File", str(tmp_path / "p.ps1")], capture_output=True, text=True, timeout=60,
                       env={**os.environ, **env, "STUB": str(tmp_path), "PATH": f"{tmp_path}{os.pathsep}{os.environ['PATH']}"})
    calls = (tmp_path / "calls").read_text() if (tmp_path / "calls").exists() else ""
    out = re.sub(r"\x1b\[[\d;]*m|\s*\n\s*\|?\s*", " ", r.stdout + r.stderr)
    assert want in re.sub(r"\s+", " ", out), out
    assert re.findall(r"4\.177\.0 (deploy|delete) ", calls) == writes
    assert (r.returncode == 0) == (want.startswith(("PUBLISHED", "CHECKS")))
