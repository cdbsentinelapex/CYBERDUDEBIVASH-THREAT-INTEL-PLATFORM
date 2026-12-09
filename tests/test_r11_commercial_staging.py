"""R11 commercial staging (workstream A) - offline verification.

R10 (the eight owner-approved root assets) is the protected commercial baseline. R11 is a STAGED candidate set under ``commercial/r11/staged``: it is derived
deterministically by ``scripts/build_r11_commercial.py`` and is never served or promoted by this repository. These tests prove, from bytes only:

* the staged set is exactly what the builder produces (drift gate) and the R10 root assets are untouched;
* the new homepage takes every price, quota and plan fact from ``config/commercial-contract.json`` and keeps the R10 no-script CSP;
* each patched R10 page differs from R10 only by layout, landmark, contrast and affordance edits - scripts, forms, link targets, ids and every visible price are
  unchanged, so no checkout, authentication or API behaviour can have moved.

Browser behaviour (overflow at twelve widths, axe-core, keyboard, screenshots) is measured by ``commercial/r11/tools/audit`` and is NOT asserted here.
"""
from __future__ import annotations

import importlib.util
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO))

from ops.portable_pipeline import commercial_baseline as CB  # noqa: E402

DIST = REPO / "commercial" / "r11" / "staged"
PATCHED = ["pricing.html", "login.html", "get-api-key.html", "contact-enterprise.html", "api-key-manager.html", "api-docs.html"]
CONTRACT = json.loads((REPO / "config" / "commercial-contract.json").read_text(encoding="utf-8"))


def _builder():
    spec = importlib.util.spec_from_file_location("build_r11_commercial", REPO / "scripts" / "build_r11_commercial.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    return mod


def _text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _r10(rel: str) -> str:
    return _builder().load_r10(rel)


# --------------------------------------------------------------------------------------------------------------------------------- integrity / drift

def test_staged_set_matches_a_fresh_build_byte_for_byte():
    b = _builder()
    files = b.build_all()
    assert set(files) == {"public.html", *PATCHED}
    for rel, data in files.items():
        assert (DIST / rel).read_bytes() == data, f"{rel}: committed staged set differs from a fresh build (run scripts/build_r11_commercial.py)"
    assert (DIST / "MANIFEST.json").read_bytes() == b.manifest(files)


def test_the_builder_check_mode_reports_no_drift():
    out = subprocess.run([sys.executable, str(REPO / "scripts" / "build_r11_commercial.py"), "--check"], cwd=REPO, capture_output=True, text=True)
    assert out.returncode == 0, out.stdout + out.stderr
    assert json.loads(out.stdout) == {"drift": []}


def test_r10_root_assets_are_still_the_approved_blobs():
    for rel, approved in CB.APPROVED.items():
        assert CB.matches((REPO / rel).read_bytes(), approved), f"{rel} no longer matches the approved R10 blob: R11 must never be written over the root assets"


def test_manifest_is_staged_not_deployed_and_binds_each_file_to_its_r10_source():
    m = json.loads((DIST / "MANIFEST.json").read_text(encoding="utf-8"))
    assert m["schema"] == "cdb_commercial_r11_staging/1"
    assert m["status"] == "STAGED_NOT_DEPLOYED"
    assert set(m["files"]) == {"public.html", *PATCHED}
    for rel, row in m["files"].items():
        assert row["r10_blob_sha1"] == CB.APPROVED[rel]
        data = (DIST / rel).read_bytes()
        assert row["bytes"] == len(data)
        assert row["git_blob_sha1"] == _builder().blob_sha1(data)


def test_staged_pages_are_not_the_approved_blobs_so_they_cannot_be_mistaken_for_r10():
    for rel in ("public.html", *PATCHED):
        assert not CB.matches((DIST / rel).read_bytes(), CB.APPROVED[rel]), f"{rel}: staged page is byte-identical to R10 (nothing was changed)"


def test_the_contract_verifier_passes_with_the_staged_pages_present():
    out = subprocess.run([sys.executable, str(REPO / "scripts" / "verify_commercial_contract.py")], cwd=REPO, capture_output=True, text=True)
    assert out.returncode == 0, (out.stdout + out.stderr)[-1500:]
    assert " 0 failed" in out.stdout


# --------------------------------------------------------------------------------------------------------------------------------- homepage

HOME = _text(DIST / "public.html")


def test_homepage_keeps_the_r10_content_security_policy_exactly():
    pat = r'<meta http-equiv="Content-Security-Policy" content="([^"]+)"'
    assert re.search(pat, HOME).group(1) == re.search(pat, _r10("public.html")).group(1)


def test_homepage_has_no_script_handler_alert_or_javascript_url():
    scripts = re.findall(r"<script\b([^>]*)>", HOME, re.I)
    assert all('type="application/ld+json"' in s for s in scripts), "the homepage runs no executable script"
    assert not re.search(r"\son[a-z]+\s*=", HOME, re.I)
    assert "alert(" not in HOME and "javascript:" not in HOME.lower() and "eval(" not in HOME
    assert not re.search(r"<(iframe|object|embed|form|input|img|base)\b", HOME, re.I)
    assert re.findall(r"<link\b[^>]*>", HOME, re.I) == ['<link rel="canonical" href="https://intel.cyberdudebivash.com/">'], "the only <link> is the canonical URL"


def test_homepage_contains_no_external_resource_loads():
    urls = re.findall(r'(?:src|href|action)="(https?://[^"]+)"', HOME)
    assert set(urls) <= {"https://intel.cyberdudebivash.com/", "https://wa.me/918179881447"}, urls
    assert "url(" not in re.search(r"<style>(.*?)</style>", HOME, re.S).group(1), "CSS must not fetch anything (default-src 'none')"


def test_homepage_prices_and_limits_come_from_the_contract():
    plans = re.search(r'id="plans".*?</section>', HOME, re.S).group(0)
    for tid, t in CONTRACT["tiers"].items():
        assert f"{t['requests_per_day']:,} API requests per day" in plans, tid
        if t["usd_monthly"]:
            assert f"${t['usd_monthly']:,}" in plans and f"${t['usd_annual']:,} billed yearly" in plans, tid
    prices = {int(p.replace(",", "")) for p in re.findall(r"\$([\d,]+)", plans)}
    allowed = {0} | {t["usd_monthly"] for t in CONTRACT["tiers"].values()} | {t["usd_annual"] for t in CONTRACT["tiers"].values()}
    assert prices <= allowed, f"price on the homepage that is not in the commercial contract: {sorted(prices - allowed)}"


def test_homepage_faq_limits_equal_the_contract():
    faq = re.search(r'id="faq".*?</section>', HOME, re.S).group(0)
    for t in CONTRACT["tiers"].values():
        assert re.search(rf"{t['requests_per_minute']:,} (?:requests )?per minute and {t['requests_per_day']:,} per day", faq), t["tier_id"]


def test_homepage_makes_no_forbidden_or_unverifiable_claims():
    body = re.sub(r"<style>.*?</style>", "", HOME, flags=re.S).lower()
    for claim in CONTRACT["_forbidden_claims"]:
        assert claim.lower() not in body, f"forbidden claim on homepage: {claim}"
    for banned in ("trusted by", "customers worldwide", "award", "testimonial", "99.9", "guarantee", "certified", "soc 2", "iso 27001", "fortune 500"):
        assert banned not in body.replace("does sentinel apex hold independent security certifications?", "").replace("do not claim third-party attestation", ""), banned
    assert body.count("unlimited") == body.count("no plan is unlimited"), "'unlimited' may appear only in the negation 'no plan is unlimited'"
    assert not re.search(r"\b\d{1,3}(,\d{3})+\+?\s+(customers|users|organizations|companies|reports|iocs)\b", body), "invented statistics"


def test_homepage_official_contact_and_structured_data():
    assert "mailto:contact@cyberdudebivash.in" in HOME
    ld = json.loads(re.search(r'<script type="application/ld\+json">(.*?)</script>', HOME, re.S).group(1))
    kinds = {n["@type"] for n in ld["@graph"]}
    assert {"Organization", "WebSite"} <= kinds
    assert all("@id" in n for n in ld["@graph"])
    flat = json.dumps(ld)
    for bad in ("aggregateRating", "review", "award", "offers", "price"):
        assert bad not in flat, f"structured data must not assert {bad} without verifiable source"


def test_homepage_document_basics_for_seo_and_accessibility():
    assert re.search(r'<html lang="en"', HOME)
    assert re.search(r'<meta name="viewport" content="width=device-width, initial-scale=1', HOME)
    title = re.search(r"<title>(.*?)</title>", HOME).group(1)
    assert 20 <= len(title) <= 70
    desc = re.search(r'<meta name="description" content="([^"]+)"', HOME).group(1)
    assert 70 <= len(desc) <= 175
    assert re.search(r'<link rel="canonical"', HOME) or 'rel="canonical"' in HOME
    assert len(re.findall(r"<h1\b", HOME)) == 1 and len(re.findall(r"<main\b", HOME)) == 1
    assert 'href="#main-content"' in HOME and 'id="main-content"' in HOME, "skip link target"
    assert re.search(r"prefers-reduced-motion", HOME) and re.search(r"forced-colors", HOME)


def test_homepage_in_page_anchors_resolve():
    ids = set(re.findall(r'\sid="([^"]+)"', HOME))
    for a in set(re.findall(r'href="#([^"]+)"', HOME)):
        assert a in ids, f"dangling in-page anchor #{a}"


def test_homepage_internal_links_resolve_to_existing_routes():
    for href in set(re.findall(r'href="(/[^"#?]*)', HOME)):
        if href == "/":
            continue
        assert (REPO / href.lstrip("/")).is_file() or (REPO / ".well-known" / href.lstrip("/")).is_file(), f"homepage links to {href}, which is not in the repository"


def test_homepage_primary_ctas_reach_working_destinations():
    for path in ("/get-api-key.html", "/pricing.html", "/contact-enterprise.html", "/login.html", "/upgrade.html"):
        assert f'href="{path}' in HOME, path
        assert (REPO / path.lstrip("/")).is_file()


# --------------------------------------------------------------------------------------------------------------------------------- patched R10 pages

def _scripts(t: str):
    return re.findall(r"<script\b[^>]*>.*?</script>", t, re.S | re.I)


def _attr_values(t: str, attr: str):
    return Counter(re.findall(rf'\s{attr}="([^"]*)"', t))


def _visible_prices(t: str):
    body = re.sub(r"<style\b.*?</style>", "", t, flags=re.S | re.I)
    body = re.sub(r"<script\b.*?</script>", lambda m: m.group(0), body, flags=re.S | re.I)
    return Counter(re.findall(r"[$₹€£]\s?\d[\d,]*(?:\.\d+)?", body))


@pytest.mark.parametrize("rel", PATCHED)
def test_patched_page_changes_no_script_form_or_link_target(rel):
    old, new = _r10(rel), _text(DIST / rel)
    assert _scripts(new) == _scripts(old), "executable code must be byte-identical (no checkout/auth/API behaviour change)"
    assert len(re.findall(r"<form\b", new, re.I)) == len(re.findall(r"<form\b", old, re.I))
    for attr in ("href", "src", "action", "onclick", "onchange", "onsubmit", "data-plan", "name", "type", "value"):
        assert _attr_values(new, attr) == _attr_values(old, attr), f"{rel}: {attr} attribute values changed"


@pytest.mark.parametrize("rel", PATCHED)
def test_patched_page_keeps_every_id_and_every_visible_price(rel):
    old, new = _r10(rel), _text(DIST / rel)
    old_ids, new_ids = Counter(re.findall(r'\sid="([^"]+)"', old)), Counter(re.findall(r'\sid="([^"]+)"', new))
    assert not (old_ids - new_ids), f"{rel}: ids removed or renamed: {sorted((old_ids - new_ids))}"
    assert _visible_prices(new) == _visible_prices(old), f"{rel}: a displayed price changed"


@pytest.mark.parametrize("rel", PATCHED)
def test_patched_page_has_one_main_landmark_and_one_scoped_override_sheet(rel):
    new = _text(DIST / rel)
    mains = len(re.findall(r"<main\b", new)) + len(re.findall(r'role="main"', new))
    assert mains == 1, f"{rel}: expected exactly one main landmark, found {mains}"
    sheets = re.findall(r'<style id="cdb-r11">(.*?)</style>', new, re.S)
    assert len(sheets) <= 1
    for css in sheets:
        assert not re.search(r"@import|url\(|expression\(|javascript:|<", css), "override sheet must be inert CSS"
    assert len(re.findall(r"<h1\b", new)) >= 1, f"{rel}: page needs an h1"


def _visible_text(t: str) -> str:
    t = re.sub(r"<(style|script)\b.*?</\1>", " ", t, flags=re.S | re.I)
    t = re.sub(r"<!--.*?-->", " ", t, flags=re.S)
    t = re.sub(r"<[^>]+>", " ", t)
    return re.sub(r"\s+", " ", t).strip()


@pytest.mark.parametrize("rel", PATCHED)
def test_patched_page_visible_copy_is_unchanged(rel):
    """No sentence, price, limit, claim or label may move: the only permitted text addition is the visually hidden h1 of the key manager."""
    old, new = _visible_text(_r10(rel)), _visible_text(_text(DIST / rel))
    if rel == "api-key-manager.html":
        assert new.count("API key manager") == old.count("API key manager") + 1
        new = new.replace("API key manager ", "", 1) if "API key manager " in new else new
        new = re.sub(r"\s+", " ", new)
    assert new == old, f"{rel}: displayed copy differs from R10"


DECLARED_COLOUR_SWAPS = {
    # page: (colours that may disappear from `color:`/custom-property values, colours that may appear)
    "pricing.html": ({"#334155", "#64748b", "#475569"}, {"#8494ab", "#8b9ab0", "#0f172a", "#052e16", "#38bdf8"}),
    "login.html": ({"#64748b"}, {"#8b9ab0", "#7cc4ff"}),
    "get-api-key.html": ({"#64748b"}, {"#8b9ab0", "#a78bfa"}),
    "contact-enterprise.html": ({"#64748b"}, {"#8b9ab0", "#a78bfa"}),
    "api-key-manager.html": ({"#5c6b80"}, {"#8392a8", "#7cc4ff"}),
    "api-docs.html": ({"#546e7a", "#37474f"}, {"#7e97a3", "#7cc4ff"}),
}


@pytest.mark.parametrize("rel", PATCHED)
def test_patched_page_colour_changes_are_limited_to_the_declared_contrast_fixes(rel):
    def colours(t: str, sheet: bool):
        t = re.sub(r'<style id="cdb-r11">.*?</style>', lambda m: m.group(0) if sheet else "", t, flags=re.S)
        if sheet:
            t = "".join(re.findall(r'<style id="cdb-r11">(.*?)</style>', t, re.S))
        return Counter(c.lower() for c in re.findall(r"#[0-9a-fA-F]{6}\b", t))
    old, new = colours(_r10(rel), False), colours(_text(DIST / rel), False)
    gone, came = set((old - new)), set((new - old))
    allowed_gone, allowed_new = DECLARED_COLOUR_SWAPS[rel]
    assert gone <= allowed_gone, f"{rel}: colours removed outside the declared set: {sorted(gone - allowed_gone)}"
    assert came <= allowed_new, f"{rel}: colours introduced outside the declared set: {sorted(came - allowed_new)}"
