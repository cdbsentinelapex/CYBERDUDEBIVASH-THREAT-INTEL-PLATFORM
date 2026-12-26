"""Public pages: live panels, honest copy, phone layout rules, and their release package. Offline."""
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
from ops.commercial_release import public_pages as PP  # noqa: E402

PUBLISH = REPO / "ops" / "commercial_release" / "Publish-PublicPages.ps1"
PANELS = REPO / "js" / "public-live-panels.js"
PANEL_PAGES = ["kev", "threats", "vulnerabilities", "ransomware", "threat-actors"]
#: Answer 401 without a key, so a public page that reads them shows every visitor an error.
KEYED = r"/api/v1/intel/latest\.json|/api/v1/intel/stats|/api/v1/intel/ransomware|/api/v1/intel/apt|/api/preview\b"


def page(name: str) -> str:
    return (REPO / f"{name}.html").read_text(encoding="utf-8")


def test_public_pages_read_only_open_endpoints():
    for name in PANEL_PAGES:
        html = page(name)
        assert '<script src="/js/public-live-panels.js" defer></script>' in html, name
        assert not re.search(KEYED, html), name
        assert "data-live-status" in html and "data-live-list" in html, name
    assert set(re.findall(r"'(/api/[^'?]+)", PANELS.read_text(encoding="utf-8"))) == {"/api/v1/intel/top10.json", "/api/platform/stats"}
    assert not re.search(r"/api/preview\b", page("enterprise") + page("dashboard") + page("soc-integrations"))


def test_every_number_and_list_the_pages_ask_for_exists():
    script = PANELS.read_text(encoding="utf-8")
    for name in PANEL_PAGES:
        for key in re.findall(r'data-live(?:-list)?="([\w-]+)"', page(name)):
            assert re.search(rf"\b{key}:", script), (name, key)


def test_enterprise_promises_equal_the_agreement():
    def rows(html):
        return {c[0]: c[1:] for c in ([re.sub(r"<[^>]+>", "", x).replace("&lt; ", "&lt;").replace(" ms", "ms").strip()
                                      for x in re.findall(r"<td[^>]*>(.*?)</td>", r, re.S)]
                                     for r in re.findall(r"<tr[^>]*>(.*?)</tr>", html, re.S)) if len(c) > 1}
    sla, ours = rows(page("sla")), rows(page("enterprise"))
    pairs = {"Platform uptime": "Platform Uptime", "API response time (P95)": "API p95 Latency", "Data freshness": "Data Freshness",
             "P0 outage credit": "P0 Outage Credit", "STIX feed": "STIX Feed Guarantee"}
    for name, term in pairs.items():
        assert ours[name][0].startswith(sla[term][2].split(" on ")[0]), name
    assert ours["Incident response"][0].startswith("4 hours") and sla["Incident Response"][2].startswith("4h")
    assert "MEETING" not in page("enterprise")


def test_live_panel_logic():
    code = r"""
    const p = require(process.argv[1]), now = Date.parse('2026-12-26T12:00:00Z');
    const items = [
      {title:'<img src=x>', cve:'CVE-2026-0001', severity:'HIGH', kev:true, ransomware_use:'Known', due_date:'2026-12-25', cvss_score:9},
      {title:'b', cve_id:'javascript:alert(1)', severity:'LOW', kev:true, ransomware_use:'Unknown', kev_due:'2026-12-26'},
      {title:'c', kev:false}];
    const c = p.counts(items, {total_advisories:0, severity_distribution:{critical:3}}, now), none = p.counts(null, null, now);
    console.log(JSON.stringify({c, none, all:p.list('all', items), rw:p.list('ransomware', items), actor:p.list('actor', items),
      ago:[p.ago('2026-12-26T11:59:40Z', now), p.ago('2026-12-26T11:15:00Z', now), p.ago('2026-12-26T01:00:00Z', now), p.ago('2026-12-20T12:00:00Z', now), p.ago('x', now), p.ago('2027-01-01T00:00:00Z', now)]}));"""
    out = json.loads(subprocess.run(["node", "-e", code, str(PANELS)], capture_output=True, text=True, check=True).stdout)
    assert out["c"] == {"advisories": 0, "critical": 3, "listed": 3, "kev": 2, "ransomware": 1, "actor": 0, "overdue": 1}
    assert out["none"] == {}                                                                       # missing data is a dash, not zero
    assert "<img" not in out["all"] and "javascript:" not in out["all"] and '/?cve=CVE-2026-0001"' in out["all"]
    assert out["rw"].count("cdb-live-adv") == 1 and "We do not guess" in out["actor"]
    assert out["ago"] == ["just now", "45 min ago", "11 h ago", "6 days ago", "", ""]


def test_shared_style_is_linked_last_and_fields_have_labels():
    for name in PP.NAMES:
        html = page(name)
        links = re.findall(r'<link rel="stylesheet" href="([^"]+)"', html)
        assert links[-1] == "/css/public-pages.css", name
        assert html.count('data-sentinel-attribution="true"') == 1, name
        assert html.count('rel="canonical"') == 1 and 'name="description"' in html, name
        assert not re.search(r"--(?:text-)?muted:\s*#64748b", html), name
        labelled = set(re.findall(r'<label[^>]*\sfor="([\w-]+)"', html))
        for field in re.findall(r"<(?:input|select|textarea)\b[^>]*>", re.sub(r"<script.*?</script>", "", html, flags=re.S)):
            ident = re.search(r'\sid="([\w-]+)"', field)
            assert re.search(r'type="(?:hidden|submit)"|aria-label', field) or (ident and ident[1] in labelled), (name, field)


def test_demo_samples_use_reserved_example_values():
    html = page("demo")
    assert not re.search(r"185\.220\.101|Lazarus C2|CVE-2026-0472", html) and "192.0.2.45" in html


@pytest.fixture()
def package(tmp_path):
    PP.build(REPO, tmp_path / "p")
    return tmp_path / "p"


def test_package_is_exact_and_detects_changes(package, tmp_path):
    assert len(PP.NAMES) == 39 and set(PP.pins()) == {f for r in PP.RELEASES.values() for f in r["files"]}
    routes = [r["pattern"] for r in PP.PAGES_CONFIG["routes"]]
    assert len(routes) == len(set(routes)) == 80 and not set(routes) & {r["pattern"] for r in PC.CONFIG["routes"]}
    assert all(re.fullmatch(re.escape(PP.HOST) + r"/[\w/-]+(\.(html|css|js)\*)?", r) for r in routes)      # never a whole folder or the API
    (package / "pages" / "assets" / "kev.html").write_bytes(b"x")
    with pytest.raises(PP.ReleaseError):
        PP.verify(package)
    for rel in PP.pins():
        path = tmp_path / "src" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes((REPO / rel).read_bytes().replace(b"\n", b"\r\n"))
    with pytest.raises(PP.ReleaseError):
        PP.build(tmp_path / "src", tmp_path / "q")


def test_live_check_tells_before_from_after(monkeypatch):
    def site(state):
        def fetch(path, base):
            if path.lstrip("/") in PP.pins():
                if state == "before":
                    return (404 if path[1:] in PP.SHARED else 200), {}, b"old"
                return 200, {"x-content-type-options": "nosniff"}, (REPO / path[1:]).read_bytes()
            if path in PP.REDIRECTS:
                return (200, {}, b"") if state == "before" else (302, {"location": PP.REDIRECTS[path]}, b"")
            return PP.NEIGHBOURS[path], {}, b""
        return fetch
    for actual in ("before", "after"):
        monkeypatch.setattr(PP, "fetch", site(actual))
        for asked in ("before", "after"):
            assert PP.live(asked)["ok"] == (actual == asked)


def test_publish_script_pins_the_committed_tool():
    pins = dict(re.findall(r'"([\w/.-]+)": "([0-9a-f]{40})"', PUBLISH.read_text(encoding="utf-8")))
    assert len(pins) == 5
    for rel, blob in pins.items():
        assert PC.blob_sha1((REPO / rel).read_bytes()) == blob, rel


PYTHON_STUB = """#!/bin/sh
case "$*" in
  *download.py*) exit ${FAIL_DOWNLOAD:-0};;
  *"build "*) for d; do :; done; mkdir -p "$d/pages" "$d/corrections";;
  *"state before") [ ! -f "$STUB/up" ] && [ ! -f "$STUB/new" ];;
  *"state after") [ -z "$FAIL_AFTER" ] && [ -f "$STUB/up" ] && [ -f "$STUB/new" ];;
esac
"""
NPX_STUB = """#!/bin/sh
echo "$*" >> "$STUB/calls"
OLD=4021bbbc-8b1d-4bf6-8d38-b4f60e4913fa; NEW=11111111-2222-3333-4444-555555555555
case "$*" in
  *"status --name cdb-apex-page-corrections"*) [ -n "$FAIL_AUTH" ] && exit 1; V=${OTHER:-$OLD}; [ -f "$STUB/new" ] && V=$NEW; echo "{\\"versions\\":[{\\"version_id\\":\\"$V\\",\\"percentage\\":100}]}";;
  *"status --name cdb-apex-public-pages"*) [ -n "$EXISTS" ];;
  *"versions upload"*) [ -n "$FAIL_UPLOAD" ] && exit 1; echo "Version ID: $NEW";;
  *"versions deploy"*) touch "$STUB/new"; exit ${FAIL_VERSION:-0};;
  *rollback*) rm -f "$STUB/new";;
  *" deploy "*) touch "$STUB/up"; exit ${FAIL_DEPLOY:-0};;
  *" delete "*) [ -n "$FAIL_DELETE" ] || rm -f "$STUB/up";;
esac
"""
UNDO = ["rollback", "delete"]


@pytest.mark.parametrize("env,want,writes", [
    ({}, "PUBLISHED. WORKER=", ["deploy", "versions upload", "versions deploy"]),
    ({"CHECK": "1"}, "CHECKS PASSED", []),
    ({"FAIL_DOWNLOAD": "1"}, "NOT PUBLISHED: the files", []),
    ({"FAIL_AUTH": "1"}, "wrangler@4.177.0 login", []),
    ({"EXISTS": "1"}, "already exists", []),
    ({"OTHER": "99999999-2222-3333-4444-555555555555"}, "NOT PUBLISHED: the live version", []),
    ({"FAIL_DEPLOY": "1"}, "ROLLED BACK", ["deploy", *UNDO]),
    ({"FAIL_UPLOAD": "1"}, "ROLLED BACK", ["deploy", "versions upload", *UNDO]),
    ({"FAIL_VERSION": "1"}, "ROLLED BACK", ["deploy", "versions upload", "versions deploy", *UNDO]),
    ({"FAIL_AFTER": "1"}, "ROLLED BACK", ["deploy", "versions upload", "versions deploy", *UNDO]),
    ({"FAIL_AFTER": "1", "FAIL_DELETE": "1"}, "ROLLBACK NOT CONFIRMED", ["deploy", "versions upload", "versions deploy", *UNDO]),
], ids=["ok", "check-only", "download", "auth", "exists", "other-version", "deploy", "upload", "version", "acceptance", "delete"])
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
    out = re.sub(r"\s+", " ", re.sub(r"\x1b\[[\d;]*m|\s*\n\s*\|?\s*", " ", r.stdout + r.stderr))
    assert want in out, out
    assert re.findall(r"4\.177\.0 (versions upload|versions deploy|deploy|rollback|delete)\b ", calls) == writes
    assert (r.returncode == 0) == (want.startswith(("PUBLISHED", "CHECKS")))
