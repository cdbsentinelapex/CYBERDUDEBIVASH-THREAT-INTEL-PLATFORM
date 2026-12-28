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


def test_documentation_names_only_calls_that_exist():
    workers = REPO / "workers"
    source = "".join(p.read_text(encoding="utf-8") for w in ("intel-gateway", "revenue-engine")
                     for p in (workers / w / "src").rglob("*.js") if "__tests__" not in p.parts)
    for name in ("docs/index", "docs/quickstart", "docs/faq", "mssp", "mssp-partner-onboarding", "onboarding",
                 "api-reference-card", "demo", "enterprise-use-cases", "platform-capabilities", "reference-architecture", "soc-integrations"):
        html = page(name)
        calls = {c.split("TENANT_ID")[0].rstrip("/.") for c in re.findall(r"/api/[\w./-]+", html.replace("qradar.yourdomain.com/api/", ""))}
        assert not [c for c in calls if c not in source], name
        assert set(re.findall(r"/taxii/[\w./-]*", html)) <= {"/taxii/", "/taxii/collections/sentinel-apex-main/objects/"}, name
        assert not re.search(r"sentinel-apex-live|taxii/cdb-apex|SHA-256 hashes|7 days to allow|/api/feed\?", html), name
        for target, anchor in re.findall(r'href="/(api-docs|docs/index)\.html#([\w-]+)"', html):
            assert f'id="{anchor}"' in page(target), (name, anchor)


#: Named on public pages before, and never served by the gateway (the usage meter still knows some of them, so the source search above passes).
RETIRED = r"/api/webhooks/siem|/api/auth/token|/api/v1/(?:feed|latest|iocs|stix|bulk|tiers|onboard|mssp|ioc/feed)\b|/api/(?:alerts|version|stix)\b|/api/ai/heatmap"


def test_product_pages_name_no_retired_call_and_no_unsupported_claim():
    names = ("api-reference-card", "demo", "enterprise-use-cases", "platform-capabilities", "reference-architecture", "soc-integrations")
    for name in names:
        html = page(name)
        assert not re.search(RETIRED, html), name
        assert not re.search(r"Unlimited|sub-key|isolated API key|Gradient Boosting|auto-pushed|Plug & Play|production-deployed|IP Allowlisting|LEEF", html), name
    siem = page("soc-integrations")
    guides = re.findall(r"showGuide\('(\w+)'\)\"", siem)
    assert len(guides) == 6 and all(f'id="guide-{g}"' in siem for g in guides) and siem.count('class="guide-panel"') == 6
    demo = page("demo")
    assert "sandbox-key" not in demo and "fetch('/api/v1/intel/top10.json'" in demo and "Static text: no request was sent" in demo
    card = page("api-reference-card")
    for tab in re.findall(r"switchTab\('(\w+)',this\)", card):
        assert f'id="tab-{tab}"' in card, tab


def test_onboarding_page_works_and_partner_page_matches_the_plan():
    html = page("onboarding")
    script = re.findall(r"<script>(.*?)</script>", html, re.S)[-1]
    subprocess.run(["node", "--check", "-"], input=script, text=True, check=True)                  # a syntax error stopped the whole page before
    guides = re.findall(r'data-siem="(\w+)"', html)
    assert len(guides) == 4 and all(f'id="siem-{g}"' in html for g in guides)
    assert len(re.findall(r'class="card siem-guide"[^>]*hidden', html)) == 3 and html.count('type="checkbox"') == 8
    assert not re.search(r"5 Business Days|Authorization: Basic|user=", html)
    partner = page("mssp")
    assert "clients do not receive their own API keys" in partner and "There is no private feed per client" in partner
    assert not re.search(r"per-client API keys|separate data pipelines|Full API access per tenant|24/7|Under 24 Hours", partner, re.I)
    starter = partner.split("MSSP STARTER")[1].split("MSSP PRO")[0]
    assert '<li class="no">Client tenants</li>' in starter
    guide = page("mssp-partner-onboarding")
    pricing = (REPO / "pricing.html").read_text(encoding="utf-8")
    for text in (guide, pricing):
        assert "clients do not receive their own API keys" in text.replace("Clients do", "clients do")
        assert not re.search(r"48.hour|250|per-tenant API key|partner portal|admin panel|sub-tenant|live in 48", re.sub(r"<style.*?</style>|<script.*?</script>", "", text, flags=re.S), re.I)
    assert '"logic":"AND"' in guide and "$999 a month" in guide and "$9,990 a year" in guide


def test_privacy_page_covers_the_weekly_brief_as_the_sender_works():
    text = page("privacy")
    sender = (REPO / "workers/intel-gateway/src/weekly-brief-email.js").read_text(encoding="utf-8")
    assert "STATE_TTL_SECONDS = 35 * 86400" in sender and "35 days, then automatically deleted. If you unsubscribe" in text
    assert "payment messages, and the weekly threat brief. Resend" in text and "Every brief has an unsubscribe link" in text
    assert "under your own name" not in page("enterprise-pricing")


def test_demo_samples_use_reserved_example_values():
    html = page("demo")
    assert not re.search(r"185\.220\.101|Lazarus C2|CVE-2026-0472", html) and "192.0.2.45" in html


@pytest.fixture()
def package(tmp_path):
    PP.build(REPO, tmp_path / "p")
    return tmp_path / "p"


def test_package_is_exact_and_detects_changes(package, tmp_path):
    assert len(PP.NAMES) == 49 and set(PP.pins()) == {f for r in PP.RELEASES.values() for f in r["files"]}
    routes = [r["pattern"] for r in PP.PAGES_CONFIG["routes"]]
    assert len(routes) == len(set(routes)) == 104 and not set(routes) & {r["pattern"] for r in PC.CONFIG["routes"]}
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
    old = {}
    for rel, blob in PP.PREVIOUS.items():
        r = subprocess.run(["git", "cat-file", "blob", blob], cwd=REPO, capture_output=True)
        if r.returncode:
            pytest.skip("a previously live blob is not in this clone")
        old[rel] = r.stdout
    first = {f"{n}.html" for n in PP.FIRST}
    assert not first & set(old) and all(PP.pins()[r] != b for r, b in PP.PREVIOUS.items())

    def site(state):
        def fetch(path, base):
            rel = path.lstrip("/")
            if rel in PP.pins():
                if state == "before" and rel in first:
                    return 200, {}, b"static site"
                body = old[rel] if state == "before" and rel in old else (REPO / rel).read_bytes()
                return 200, {"x-content-type-options": "nosniff"}, body
            if path in PP.REDIRECTS:
                return (200, {}, b"") if state == "before" and (path in PP.NEW_REDIRECTS or PP.ALIASES.get(path, rel) in PP.FIRST) else (302, {"location": PP.REDIRECTS[path]}, b"")
            return PP.NEIGHBOURS[path], {}, b""
        return fetch
    for actual in ("before", "after"):
        monkeypatch.setattr(PP, "fetch", site(actual))
        for asked in ("before", "after"):
            assert PP.live(asked)["ok"] == (actual == asked)


def test_rollback_routes_are_the_routes_before_this_release():
    new, old = ({r["pattern"] for r in c["routes"]} for c in (PP.PAGES_CONFIG, PP.PREVIOUS_CONFIG))
    assert old <= new and new - old == {f"{PP.HOST}/{n}{x}" for n in PP.FIRST for x in ("", ".html*")} | {PP.HOST + a for a, n in PP.ALIASES.items() if n in PP.FIRST} | {f"{PP.HOST}{r}{'*' if r.endswith('.html') else ''}" for r in PP.NEW_REDIRECTS}


def test_retired_page_leads_to_a_page_that_exists_and_no_served_page_links_to_it():
    for old, new in PP.RETIRED.items():
        assert old not in PP.NAMES and new in PP.NAMES
        assert f"/{old}.html /{new}.html 302\n" in PP.RELEASES["pages"]["extra"]["_redirects"]
        for name in [*PP.NAMES, "404", "intelligence-archive", "public"]:
            assert old not in (REPO / f"{name}.html").read_text(encoding="utf-8"), name
        assert old not in (REPO / "sitemap-threats.xml").read_text(encoding="utf-8")


def test_publish_script_pins_the_committed_tool():
    pins = dict(re.findall(r'"([\w/.-]+)": "([0-9a-f]{40})"', PUBLISH.read_text(encoding="utf-8")))
    assert len(pins) == 5
    for rel, blob in pins.items():
        assert PC.blob_sha1((REPO / rel).read_bytes()) == blob, rel


PYTHON_STUB = """#!/bin/sh
case "$*" in
  *download.py*) exit ${FAIL_DOWNLOAD:-0};;
  *"build "*) for d; do :; done; mkdir -p "$d/pages";;
  *"state before") [ ! -f "$STUB/new" ] && [ ! -f "$STUB/routes" ];;
  *"state after") [ -z "$FAIL_AFTER" ] && [ -f "$STUB/new" ] && [ -f "$STUB/routes" ];;
esac
"""
NPX_STUB = """#!/bin/sh
echo "$*" >> "$STUB/calls"
OLD=0271d4be-8d81-478f-b9b2-fd8c6c43c7a8; NEW=11111111-2222-3333-4444-555555555555
case "$*" in
  *"status --name cdb-apex-public-pages"*) [ -n "$FAIL_AUTH" ] && exit 1; V=${OTHER:-$OLD}; [ -f "$STUB/new" ] && V=$NEW; echo "{\\"versions\\":[{\\"version_id\\":\\"$V\\",\\"percentage\\":100}]}";;
  *"versions upload"*) [ -n "$FAIL_UPLOAD" ] && exit 1; echo "Version ID: $NEW";;
  *"versions deploy"*) touch "$STUB/new"; exit ${FAIL_VERSION:-0};;
  *"triggers deploy --config wrangler.previous.json"*) rm -f "$STUB/routes";;
  *"triggers deploy --config wrangler.json"*) touch "$STUB/routes"; exit ${FAIL_ROUTES:-0};;
  *"rollback $OLD "*) [ -n "$FAIL_ROLLBACK" ] || rm -f "$STUB/new";;
esac
"""
GO = ["versions upload", "versions deploy", "triggers deploy --config wrangler.json"]
UNDO = ["triggers deploy --config wrangler.previous.json", "rollback"]


@pytest.mark.parametrize("env,want,writes", [
    ({}, "PUBLISHED. NEW=1111", GO),
    ({"CHECK": "1"}, "CHECKS PASSED", []),
    ({"FAIL_DOWNLOAD": "1"}, "NOT PUBLISHED: the files", []),
    ({"FAIL_AUTH": "1"}, "wrangler@4.177.0 login", []),
    ({"OTHER": "99999999-2222-3333-4444-555555555555"}, "NOT PUBLISHED: the live version", []),
    ({"FAIL_UPLOAD": "1"}, "NOT PUBLISHED: the upload failed", GO[:1]),
    ({"FAIL_VERSION": "1"}, "ROLLED BACK", [*GO[:2], *UNDO]),
    ({"FAIL_ROUTES": "1"}, "ROLLED BACK", [*GO, *UNDO]),
    ({"FAIL_AFTER": "1"}, "ROLLED BACK", [*GO, *UNDO]),
    ({"FAIL_AFTER": "1", "FAIL_ROLLBACK": "1"}, "ROLLBACK NOT CONFIRMED", [*GO, *UNDO]),
], ids=["ok", "check-only", "download", "auth", "other-version", "upload", "version", "routes", "acceptance", "rollback"])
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
    assert re.findall(r"4\.177\.0 (versions upload|versions deploy|triggers deploy --config [\w.]+|rollback|deploy|delete)\b", calls) == writes
    assert (r.returncode == 0) == (want.startswith(("PUBLISHED", "CHECKS")))
