"""R12 homepage (the live public dashboard) and its release package: offline checks, plus one browser run when Playwright is available."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO), str(REPO / "scripts")]
import build_r12_homepage as B  # noqa: E402
from ops.commercial_release import homepage_release as HR  # noqa: E402
from ops.portable_pipeline import commercial_baseline as CB  # noqa: E402

HOME = B.OUT.read_text(encoding="utf-8")
SCRIPT = re.findall(r"<script>(.*?)</script>", HOME, re.S)
HTML_NAMES = B.r11.PLAN_NAMES
VISIBLE = re.sub(r"<(style|script)\b.*?</\1>", " ", HOME, flags=re.S)
CONTRACT = json.loads((REPO / "config" / "commercial-contract.json").read_text(encoding="utf-8"))


def test_committed_page_is_a_fresh_build_and_the_approved_root_homepage():
    data = B.build()
    assert B.OUT.read_bytes() == data == (REPO / "public.html").read_bytes()
    assert CB.blob_sha1(data) == CB.APPROVED["public.html"] != CB.PREVIOUS_HOMEPAGE


def test_csp_allows_only_the_pinned_script_and_same_origin_reads():
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', HOME).group(1)
    digest = base64.b64encode(hashlib.sha256(SCRIPT[0].encode()).digest()).decode()
    assert len(SCRIPT) == 1 and csp == (f"default-src 'none'; script-src 'sha256-{digest}'; connect-src 'self'; style-src 'unsafe-inline'; img-src 'self'; "
                                        "base-uri 'none'; form-action 'none'; object-src 'none'")
    assert not re.search(r"\son[a-z]+\s*=", VISIBLE, re.I) and not re.search(r"<(iframe|object|embed|img|base)\b", HOME, re.I)
    assert "url(" not in re.search(r"<style>(.*?)</style>", HOME, re.S).group(1)


def test_script_writes_text_only_and_reads_only_public_endpoints():
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(|new Function|javascript:", SCRIPT[0])
    assert set(re.findall(r"'(/api/[^'?]+)", SCRIPT[0])) == {"/api/v1/intel/top10.json", "/api/platform/stats", "/api/v1/cve/detail"}
    assert "credentials: 'omit'" in SCRIPT[0] and not re.search(r"localStorage|cookie|authorization|api[-_]key", SCRIPT[0], re.I)


def test_prices_and_limits_come_from_the_contract():
    tiers = CONTRACT["tiers"]
    allowed = {0} | {t[k] for t in tiers.values() for k in ("usd_monthly", "usd_annual")}
    assert {int(p.replace(",", "")) for p in re.findall(r"\$([\d,]+)", VISIBLE)} == allowed
    table = re.search(r'<table class="matrix">.*?</table>', HOME, re.S).group(0)
    for label, key in (("API requests per day", "requests_per_day"), ("API requests per minute", "requests_per_minute"), ("Seats", "seats")):
        cells = re.search(rf">{label}</th>(.*?)</tr>", table).group(1)
        assert [int(x.replace(",", "")) for x in re.findall(r"<td>([\d,]+)</td>", cells)] == [tiers[t][key] for t in B.TIERS]


def test_no_forbidden_or_unverifiable_claim_and_no_withheld_contact():
    body = VISIBLE.lower()
    for claim in CONTRACT["_forbidden_claims"]:
        assert claim.lower() not in body
    for bad in ("trusted by", "award", "testimonial", "guarantee", "real-time", "world's", "#1", "leading", "tel:", "wa.me", "whatsapp"):
        assert bad not in body, bad
    assert body.count("unlimited") == body.count("no plan is unlimited")
    assert "8179881447" not in re.sub(r"\D", "", HOME)


def test_no_figure_from_the_feed_is_baked_into_the_page():
    for i in ("total", "n-critical", "n-high", "n-medium", "n-low", "f-sources", "f-newest", "f-level"):
        assert re.search(rf'id="{i}">&ndash;<', HOME), i
    assert not re.search(r"CVE-(?!2021-44228)\d{4}-\d+", VISIBLE)


def test_seo_basics_and_links_resolve():
    assert 70 <= len(re.search(r'name="description" content="([^"]+)"', HOME).group(1)) <= 175
    assert len(re.findall(r"<h1\b", HOME)) == 1 == len(re.findall(r"<main\b", HOME))
    graph = json.loads(re.search(r'ld\+json">(.*?)</script>', HOME, re.S).group(1))["@graph"]
    assert {"Organization", "WebSite", "FAQPage"} == {n["@type"] for n in graph}
    assert len(graph[-1]["mainEntity"]) == HOME.count("<details><summary>")
    ids = re.findall(r'\sid="([^"]+)"', HOME)
    assert len(ids) == len(set(ids)) and set(re.findall(r'href="#([^"]+)"', HOME)) <= set(ids)
    assert set(re.findall(r"\$\('([\w-]+)'\)", SCRIPT[0])) <= set(ids)
    for href in set(re.findall(r'href="(/[^"#?]*)', HOME)) - {"/", "/swarm/", "/api/v1/intel/top10.json"}:
        assert any((REPO / d / href.lstrip("/")).is_file() for d in ("", ".well-known")), href


@pytest.fixture()
def package(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    for rel in CB.APPROVED:
        shutil.copy(REPO / rel, repo / rel)
    run = lambda *a: subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", *a],  # noqa: E731
                                    cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
    run("init", "-q"); run("add", "."); run("commit", "-qm", "x")
    HR.build(repo, run("rev-parse", "HEAD"), tmp_path / "pkg")
    return repo, run, tmp_path / "pkg"


def test_package_has_eight_pages_no_routes_and_detects_changes(package, tmp_path):
    repo, run, pkg = package
    m = HR.verify(pkg)
    assert set(m["files"]) == set(CB.APPROVED) and "routes" not in json.loads((pkg / "wrangler.json").read_text())
    with pytest.raises(HR.ReleaseError):
        HR.verify(pkg, "0" * 64)
    (pkg / "assets" / "pricing.html").write_text("changed")
    with pytest.raises(HR.ReleaseError, match="pricing.html"):
        HR.verify(pkg)
    (repo / "public.html").write_text("other")
    run("commit", "-qam", "y")
    with pytest.raises(HR.ReleaseError, match="public.html"):
        HR.build(repo, run("rev-parse", "HEAD"), tmp_path / "p2")


def test_live_check_tells_before_from_after(package, monkeypatch):
    pkg = package[2]
    new = {rel: (pkg / "assets" / rel).read_bytes() for rel in CB.APPROVED}
    old = {}
    for rel, blob in CB.PREVIOUS_LIVE.items():
        r = subprocess.run(["git", "cat-file", "blob", blob], cwd=REPO, capture_output=True)
        if r.returncode:
            pytest.skip("a previously live blob is not in this clone")
        old[rel] = r.stdout
    pages = {**new, **old}

    def fake(path, base):
        p = path.split("?")[0].lstrip("/")
        p = "public.html" if p in ("", "index.html") else p
        return (200, {"content-type": "text/html"}, pages[p]) if p in pages else (HR.NEIGHBOURS.get("/" + p, 200), {}, b"")
    monkeypatch.setattr(HR, "fetch", fake)
    assert HR.live(pkg, "before")["ok"] and not HR.live(pkg, "after")["ok"]
    pages.update(new)
    assert HR.live(pkg, "after")["ok"] and not HR.live(pkg, "before")["ok"]


def test_api_reference_menu_and_mssp_support_promise():
    docs = (REPO / "api-docs.html").read_text(encoding="utf-8")
    assert not {a for a in re.findall(r'href="#([\w-]+)"', docs)} - set(re.findall(r'\bid="([\w-]+)"', docs))
    assert "7-year" not in docs
    # Calls that were documented but never existed must not come back.
    for gone in ("/api/v1/gdpr/", "/api/stix/bundle", "/api/dossier/", "/api/v1/export/csv", "/api/v1/export/misp", "/api/v1/siem/", "/api/v1/invoices", "/api/v1/whitelabel/", "sentinel-apex-live"):
        assert gone not in docs, gone
    src = "".join(p.read_text(encoding="utf-8") for w in ("intel-gateway", "revenue-engine") for p in (REPO / "workers" / w / "src").rglob("*.js") if "__tests__" not in p.parts)
    paths = {re.split(r"[?{]", u)[0].rstrip("/") for u in re.findall(r"</span><strong>(/[^<]+)</strong>", docs)} | set(re.findall(r"<td><code>(/api/[^<]+)</code>", docs))
    assert len(paths) > 15 and not [p for p in sorted(paths) if p not in src]
    assert "SLA for critical" not in (REPO / "get-api-key.html").read_text(encoding="utf-8")


def test_pricing_states_one_limit_per_plan_and_the_contracted_support():
    page = (REPO / "pricing.html").read_text(encoding="utf-8")
    assert not re.search(r"advisories\s*(per|/)\s*day|daily advisories|unlimited", page, re.I)
    row = re.search(r"<tr><td>Advisories in the current feed</td>(.*?)</tr>", page).group(1)
    assert re.findall(r"<td[^>]*>([^<]+)", row) == ["Live top ten", "All", "All"]
    for tier in ("enterprise", "mssp"):
        assert CONTRACT["tiers"][tier]["support"].rstrip(".") + "</li>" in page
    for t in ("pro", "enterprise"):
        assert f"{CONTRACT['tiers'][t]['requests_per_day']:,}/day</td>" in page
    assert not [c for c in CONTRACT["_forbidden_claims"] if c.lower() in page.lower()]


BROWSER = r"""
const {chromium}=require('playwright');const fs=require('fs');const html=fs.readFileSync(process.argv[2]);
(async()=>{const b=await chromium.launch();const out={};
const day=n=>new Date(Date.now()+n*864e5).toISOString().slice(0,10);
const evil='<img src=x onerror="window.pwned=1">';
const items=[{title:'Acme -- Acme Box Code Flaw',cve:'CVE-2026-11111',severity:'CRITICAL',kev:true,date_added:day(-1),due_date:day(0),ransomware_use:'Known',source_url:'javascript:alert(1)'},
{title:evil,cve_id:evil,severity:evil,kev:'true',published_at:'bad',source_url:'https://example.com/a',cvss_score:'x'},{title:null},{title:'=cmd()',severity:'LOW',published_at:day(-20)},{title:'Old thing',severity:'HIGH',due_date:day(-3),published_at:day(-9)}];
const stats={intel:{total_advisories:4,severity_distribution:{critical:1,high:3},publication_generated_at:new Date().toISOString(),global_threat_label:evil,global_threat_level:4,feed_count:2}};
for(const mode of ['ok','503','429','bad']){const c=await b.newContext({viewport:{width:360,height:800}});const p=await c.newPage();const errs=[];p.on('pageerror',e=>errs.push(e.message));
await p.route('**/*',r=>{const u=new URL(r.request().url());if(!u.pathname.startsWith('/api/'))return r.fulfill({contentType:'text/html',body:u.pathname==='/'?html:''});
if(mode==='bad')return r.fulfill({body:'<html>'});if(mode!=='ok')return r.fulfill({status:+mode,json:{error:'x'}});
if(u.pathname.includes('cve/detail'))return u.searchParams.get('id')==='CVE-2026-11111'?r.fulfill({json:{id:'CVE-2026-11111',severity:'CRITICAL',cvss_score:9.8,published:day(-2),description:evil}}):r.fulfill({status:404,json:{}});
r.fulfill({json:u.pathname.includes('top10')?{items}:stats})});
await p.goto('https://intel.test/?cve=2026-11111');await p.waitForTimeout(500);
const t=id=>p.locator('#'+id).innerText();const o={live:await t('live'),rows:await p.locator('#rows tr:not(.skel)').count(),err:await p.locator('#board-err').isVisible(),result:await t('result'),wide:await p.evaluate(()=>document.documentElement.scrollWidth>innerWidth),errs};
if(mode==='ok'){o.first=await p.locator('#rows tr').first().innerText();o.links=await p.locator('#rows a').evaluateAll(a=>a.map(x=>x.href));await p.click('[data-f=critical]');o.crit=await p.locator('#rows tr').count();
await p.fill('#cve','nope');await p.click('#cve-form .btn');o.bad=await t('result');await p.fill('#cve','CVE-2020-99999');await p.click('#cve-form .btn');await p.waitForTimeout(200);o.none=await t('result');
o.finding=await t('finding');o.lanes=await p.locator('#lanes li').count();await p.click('[data-f=all]');
await p.fill('#mine','acme box, zz');o.mine=await p.locator('#rows tr').count();
const dl=p.waitForEvent('download');await p.click('#csv');o.csv=fs.readFileSync(await(await dl).path(),'utf8');
await p.fill('#mine','nothing here');o.noneMine=await t('board-none');o.csvOff=await p.locator('#csv').isDisabled();
await p.fill('#mine','');await p.selectOption('#sort','sev');o.sev=await p.locator('#rows tr').first().innerText();
o.outlined=await p.locator('.plan.fits').count();o.fit0=await t('answer');await p.check('[data-need=push]');o.fit1=await t('answer');o.outlined2=await p.locator('.plan.fits').count();await p.check('[data-need=white]');o.fit2=await t('answer');await p.fill('#need-seats','99');o.fit3=await t('answer');
await p.click('[data-y="1"]');o.cards=await t('plan-cards');o.pro=await p.locator('#plan-cards .featured a').getAttribute('href');
await p.goto('about:blank');await p.goto('https://intel.test/#mine=acme%2Cold');await p.waitForTimeout(400);o.kept=[await p.inputValue('#mine'),await p.locator('#rows tr').count()];}
o.pwned=await p.evaluate(()=>!!window.pwned);out[mode]=o;await c.close()}console.log(JSON.stringify(out));await b.close()})()
"""


def test_browser_states_hostile_data_and_failures(tmp_path):
    if not shutil.which("node") or subprocess.run(["node", "-e", "require('playwright')"], capture_output=True).returncode:
        pytest.skip("Playwright is not available")
    (tmp_path / "b.cjs").write_text(BROWSER, encoding="utf-8")
    r = subprocess.run(["node", str(tmp_path / "b.cjs"), str(B.OUT)], capture_output=True, text=True, timeout=90)
    assert r.returncode == 0, r.stderr[-1500:]
    out = json.loads(r.stdout)
    ok = out["ok"]
    assert all(not o["pwned"] and not o["errs"] and not o["wide"] for o in out.values())
    assert ok["rows"] == 4 and ok["crit"] == 1 and ok["links"] == ["https://example.com/a"]
    assert "Due today" in ok["first"] and "Used in ransomware" in ok["first"] and "Exploited in the wild" in ok["result"]
    assert "not a CVE number" in ok["bad"] and "does not mean the CVE is safe" in ok["none"]
    assert ok["finding"].startswith("Next CISA fix-by date") and ok["lanes"] == 1
    assert ok["mine"] == 1 and "CVE-2026-11111" in ok["csv"] and "Old thing" not in ok["csv"] and "top ten" in ok["noneMine"] and ok["csvOff"] and "Acme" in ok["sev"]
    names = [HTML_NAMES[t] for t in B.TIERS]
    assert [names[0] in ok["fit0"], names[2] in ok["fit1"], names[3] in ok["fit2"], "more than a standard plan" in ok["fit3"]] == [True] * 4
    assert ok["outlined"] == 0 and ok["outlined2"] == 1
    assert "$490 /year" in re.sub(r"\s+", " ", ok["cards"]) and ok["pro"] == "/upgrade.html?plan=pro-annual" and ok["kept"] == ["acme,old", 2]
    assert out["503"]["live"] == "Paused" and out["429"]["live"] == out["bad"]["live"] == "Unavailable"
    assert all(out[m]["err"] and out[m]["rows"] == 0 for m in ("503", "429", "bad"))


PUBLISH = REPO / "ops" / "commercial_release" / "Publish-Homepage.ps1"


def test_publish_script_pins_the_committed_release_tool():
    text = PUBLISH.read_text(encoding="utf-8")
    pins = dict(re.findall(r'"(ops/[\w/.]+)": "([0-9a-f]{40})"', text))
    assert len(pins) == 5
    for rel, blob in pins.items():
        assert CB.blob_sha1((REPO / rel).read_bytes()) == blob, rel
    pages = {rel: {"sha256": HR.sha((REPO / rel).read_bytes()), "bytes": (REPO / rel).stat().st_size} for rel in CB.APPROVED}
    assert HR.package_digest(pages) in text
    assert not re.search(r"^\s*(&\s*)?git(\.exe)?\s", text, re.M)          # Git is not run: on-demand fetches failed on the release host


PYTHON_STUB = """#!/bin/sh
case "$*" in
  *prepare.py*) mkdir -p "$5"; exit ${FAIL_PREPARE:-0};;
  *" after") exit ${FAIL_AFTER:-0};;
esac
"""
NPX_STUB = """#!/bin/sh
echo "$*" >> "$STUB/calls"
OLD=2d30bb75-50ea-47ef-99ec-6c0af3b8943b; NEW=11111111-2222-3333-4444-555555555555
[ -f "$STUB/live" ] || echo $OLD > "$STUB/live"
case "$*" in
  *"deployments status"*) [ -z "$FAIL_AUTH" ] || { echo "not signed in" >&2; exit 1; }; echo "{\\"versions\\":[{\\"version_id\\":\\"$(cat "$STUB/live")\\",\\"percentage\\":100}]}";;
  *"versions upload"*) [ -z "$FAIL_UPLOAD" ] || exit 1; echo "Worker Version ID: $NEW";;
  *"versions deploy"*) echo $NEW > "$STUB/live"; exit ${FAIL_DEPLOY:-0};;
  *rollback*) echo $OLD > "$STUB/live";;
esac
"""


@pytest.mark.parametrize("env,want,writes", [
    ({}, "PUBLISHED. NEW=1111", ["upload", "deploy"]),
    ({"CHECK": "1"}, "CHECKS PASSED", []),
    ({"FAIL_PREPARE": "1"}, "NOT PUBLISHED: the files", []),
    ({"FAIL_AUTH": "1"}, "wrangler@4.177.0 login", []),
    ({"FAIL_UPLOAD": "1"}, "NOT PUBLISHED: the upload failed", ["upload"]),
    ({"FAIL_DEPLOY": "1"}, "ROLLED BACK", ["upload", "deploy", "rollback"]),
    ({"FAIL_AFTER": "1"}, "ROLLED BACK", ["upload", "deploy", "rollback"]),
], ids=["ok", "check-only", "prepare", "auth", "upload", "deploy", "acceptance"])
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
    assert re.findall(r"versions (upload|deploy)|(rollback) 2d30bb75-50ea-47ef-99ec-6c0af3b8943b", calls) == [(w, "") if w != "rollback" else ("", w) for w in writes]
    assert (r.returncode == 0) == (want.startswith(("PUBLISHED", "CHECKS")))


def test_a_spreadsheet_formula_in_the_feed_stays_text():
    assert r"/^[=+\-@\t\r]/" in SCRIPT[0]


def test_plan_finder_uses_the_contract():
    import html
    data = json.loads(html.unescape(re.search(r'data-tiers="([^"]+)"', HOME).group(1)))
    for row, tier in zip(data, B.TIERS):
        t = CONTRACT["tiers"][tier]
        assert (row["m"], row["y"], row["r"], row["s"], "white" in row["has"]) == (t["usd_monthly"], t["usd_annual"], t["requests_per_day"], t["seats"], bool(t["white_label"]))
