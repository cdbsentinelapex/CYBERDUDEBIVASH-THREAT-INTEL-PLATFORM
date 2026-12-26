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

import html as _html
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
PATCHED = ["pricing.html", "login.html", "get-api-key.html", "contact-enterprise.html", "api-key-manager.html", "api-docs.html",
           "upgrade.html"]   # upgrade.html joined on 2026-12-10 (owner decision B): telephone/WhatsApp withholding only, nothing else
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


def test_root_assets_are_the_promoted_r11_blobs_and_the_r10_blobs_stay_recoverable():
    """R11 was promoted (owner decisions C and B): the root pages ARE the approved R11 blobs (= the staged bytes) and every superseded R10 blob remains readable from git."""
    assert CB.RELEASE == "R11" and CB.PREVIOUS_RELEASE["release"] == "R10"
    manifest = json.loads((DIST / "MANIFEST.json").read_text(encoding="utf-8"))["files"]
    for rel, approved in CB.APPROVED.items():
        assert CB.matches((REPO / rel).read_bytes(), approved), f"{rel} no longer matches the approved R11 blob"
        promoted = {"public.html": CB.PREVIOUS_HOMEPAGE, **CB.PREVIOUS_LIVE}.get(rel, approved)      # pages that moved on after R11 (tests/test_r12_homepage.py)
        assert rel in manifest and promoted == manifest[rel]["git_blob_sha1"], f"{rel}: the approved blob is not the staged R11 blob"
    for rel, want in CB.PREVIOUS_RELEASE["approved"].items():
        got = subprocess.run(["git", "-C", str(REPO), "cat-file", "blob", want], capture_output=True)
        assert got.returncode == 0 and CB.matches(got.stdout, want), f"{rel}: the superseded R10 blob {want} is not readable from git (rollback would be impossible)"


def test_manifest_is_staged_not_deployed_and_binds_each_file_to_its_r10_source():
    m = json.loads((DIST / "MANIFEST.json").read_text(encoding="utf-8"))
    assert m["schema"] == "cdb_commercial_r11_staging/1"
    assert m["status"] == "STAGED_NOT_DEPLOYED"
    assert set(m["files"]) == {"public.html", *PATCHED}
    for rel, row in m["files"].items():
        assert row["r10_blob_sha1"] == CB.PREVIOUS_RELEASE["approved"][rel]
        data = (DIST / rel).read_bytes()
        assert row["bytes"] == len(data)
        assert row["git_blob_sha1"] == _builder().blob_sha1(data)


def test_staged_pages_are_not_the_approved_blobs_so_they_cannot_be_mistaken_for_r10():
    for rel in ("public.html", *PATCHED):
        assert not CB.matches((DIST / rel).read_bytes(), CB.PREVIOUS_RELEASE["approved"][rel]), f"{rel}: staged page is byte-identical to R10 (nothing was changed)"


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
    assert set(urls) <= {"https://intel.cyberdudebivash.com/"}, urls    # no WhatsApp link: the telephone is withheld (owner decision C)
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
    title = _html.unescape(re.search(r"<title>(.*?)</title>", HOME).group(1))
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


# The ONLY executable-code differences R11 makes, as (R10 text, R11 text). Everything else in every <script> must stay byte-identical.
DECLARED_SCRIPT_EDITS = {
    # internal revision label in a developer comment (owner policy: internal revisions are private)
    "login.html": [("Production JavaScript v185.0", "Production JavaScript")],
    # F1: expose the active section to assistive technology; one attribute, set where the existing code already marks the item active
    "api-key-manager.html": [
        ("document.querySelectorAll('.sidebar-item').forEach(i => i.classList.remove('active'));",
         "document.querySelectorAll('.sidebar-item').forEach(i => { i.classList.remove('active'); i.removeAttribute('aria-current'); });"),
        ("includes(`'${id}'`))\n      i.classList.add('active');",
         "includes(`'${id}'`)) {\n      i.classList.add('active'); i.setAttribute('aria-current', 'page');\n    }"),
    ],
}
# Declared attribute-value additions: {page: {attribute: Counter of values that may appear in addition}}
DECLARED_ATTR_ADDITIONS = {"api-key-manager.html": {"type": Counter({"button": 12})}}


def _phone_withheld() -> bool:
    return CONTRACT["contact"].get("publish_phone") is not True


# Owner decision C: the key manager's inline "pending payment" message names the number inside a JavaScript template string.
PHONE_SCRIPT_EDITS = {
    "api-key-manager.html": [("Contact sales &amp; checkout support at +91 8179881447 or contact@cyberdudebivash.in.",
                              "Contact sales &amp; checkout support at contact@cyberdudebivash.in.")],
}


def _sidebar_hrefs(t: str):
    m = re.search(r'<nav class="sidebar"[^>]*>(.*?)</nav>', t, re.S)
    return Counter(re.findall(r'href="([^"]*)"', m.group(1))) if m else Counter()


@pytest.mark.parametrize("rel", PATCHED)
def test_patched_page_changes_no_script_form_or_link_target(rel):
    old, new = _r10(rel), _text(DIST / rel)
    expected_scripts = "".join(_scripts(old))
    script_edits = list(DECLARED_SCRIPT_EDITS.get(rel, [])) + (PHONE_SCRIPT_EDITS.get(rel, []) if _phone_withheld() else [])
    for a, b in script_edits:
        assert expected_scripts.count(a) == 1, f"{rel}: declared script edit anchor not found exactly once: {a[:60]!r}"
        expected_scripts = expected_scripts.replace(a, b)
    assert "".join(_scripts(new)) == expected_scripts, "executable code must equal R10 plus only the declared edits"
    assert len(re.findall(r"<form\b", new, re.I)) == len(re.findall(r"<form\b", old, re.I))
    for attr in ("href", "src", "action", "onclick", "onchange", "onsubmit", "data-plan", "name", "type", "value"):
        expected = _attr_values(old, attr) + DECLARED_ATTR_ADDITIONS.get(rel, {}).get(attr, Counter())
        if rel == "api-docs.html" and attr == "href":
            expected = expected + _sidebar_hrefs(old)          # F2: the compact table of contents repeats the sidebar's anchors
        if attr == "href" and _phone_withheld():                # owner decision C: tel: and WhatsApp links are withheld; one email CTA replaces pricing's WhatsApp button
            expected = Counter({k: v for k, v in expected.items() if not (k.startswith("tel:") or k.startswith("https://wa.me/"))})
            if rel == "pricing.html":
                expected = expected + Counter({"mailto:contact@cyberdudebivash.in?subject=SENTINEL%20APEX%20sales": 1})
            if rel == "upgrade.html":                           # owner decision B: the side-column support card becomes an email link; the other two references simply lose the phone variant
                expected = expected + Counter({"mailto:contact@cyberdudebivash.in?subject=SENTINEL%20APEX%20checkout%20support": 1})
        assert _attr_values(new, attr) == expected, f"{rel}: {attr} attribute values changed beyond the declared set"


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


# Every displayed-copy change R11 makes, in the whitespace-collapsed visible-text space (entities are not decoded), with a reason.
BRAND = "CYBERDUDEBIVASH&reg; SENTINEL APEX&trade;"
DECLARED_COPY_EDITS = {
    "pricing.html": [("CYBERDUDEBIVASH\u00ae SENTINEL APEX", "CYBERDUDEBIVASH\u00ae SENTINEL APEX&trade;")],                 # brand lockup
    "upgrade.html": [("Checkout &mdash; CYBERDUDEBIVASH SENTINEL APEX", "Checkout &mdash; CYBERDUDEBIVASH&reg; SENTINEL APEX&trade;")],   # document title lockup only
    "get-api-key.html": [("\u26a1 SENTINEL APEX", BRAND), ("&mdash; SENTINEL APEX Threat", "&mdash; " + BRAND + " Threat")],
    "contact-enterprise.html": [("\u2b21 SENTINEL APEX", BRAND),
                                ("Enterprise Contact &mdash; CYBERDUDEBIVASH&reg; SENTINEL APEX v201.0", "Enterprise Contact &mdash; " + BRAND + " v201.0")],
    "login.html": [
        ("SENTINEL APEX \u2014 Secure Access Portal | CYBERDUDEBIVASH\u00ae", "Secure Access Portal \u2014 CYBERDUDEBIVASH\u00ae SENTINEL APEX&trade;"),
        ("SENTINEL APEX CYBERDUDEBIVASH\u00ae", "CYBERDUDEBIVASH\u00ae SENTINEL APEX&trade;"),
        # unsupported counter (22,433 "published intelligence reports") replaced by a capability statement; a static "LIVE" status badge removed
        ("Join 22,433 published intelligence reports getting real-time threat intelligence powered by SENTINEL APEX AI.",
         "Real-time threat intelligence for security teams, powered by SENTINEL APEX AI."),
        ("SENTINEL APEX v201.0 \u2014 LIVE", "SENTINEL APEX&trade; v201.0"),
    ],
    "api-key-manager.html": [("\u2b21 SENTINEL APEX", BRAND), ("API Key Manager &mdash; CYBERDUDEBIVASH&reg; SENTINEL APEX", "API Key Manager &mdash; " + BRAND),
                             ("v184.0 GOD-MODE", "v201.0")],                      # inconsistent internal revision + internal "GOD-MODE" label removed
    "api-docs.html": [("CYBERDUDEBIVASH\u00ae SENTINEL APEX API Reference", "CYBERDUDEBIVASH\u00ae SENTINEL APEX&trade; API Reference"),
                      ("v201.0 \u2014 CYBERDUDEBIVASH\u00ae SENTINEL APEX |", "v201.0 \u2014 CYBERDUDEBIVASH\u00ae SENTINEL APEX&trade; |"),
                      ("74 live intel feeds", "Live intelligence feeds"), (" \u00b7 2,600+ reports", "")],    # unsupported inventory counters removed
}


# Owner decision C (2026-12-09): while contact.publish_phone is false the telephone and WhatsApp channels are withheld from every promoted asset.
# Displayed-copy deltas this causes, in the same whitespace-collapsed visible-text space. Applied only while the number is unpublished.
PHONE_COPY_EDITS = {
    "pricing.html": [("Contact us via WhatsApp , contact@cyberdudebivash.in \u00b7 +91 8179881447 for partner pricing.",
                      "Contact us at contact@cyberdudebivash.in for partner pricing."),
                     ("Talk to Sales \U0001f4ac", "Email Sales \u2709\ufe0f")],
    "login.html": [(" \u00b7 +91 8179881447", "")],
    "get-api-key.html": [("contact@cyberdudebivash.in \u00b7 +91 8179881447", "contact@cyberdudebivash.in"),
                         ("support on WhatsApp +91 8179881447 \u00b7 WhatsApp \u00b7 Email", "support: contact@cyberdudebivash.in")],
    "contact-enterprise.html": [("contact@cyberdudebivash.in \u00b7 +91 8179881447", "contact@cyberdudebivash.in"),
                                ("contact@cyberdudebivash.in +91 8179881447 \u00b7 WhatsApp", "contact@cyberdudebivash.in")],
    "api-key-manager.html": [("&#128242; Sales &amp; checkout support ", ""), (" \u00b7 +91 8179881447", "")],
    "api-docs.html": [(" \u00b7 +91 8179881447", "")],
    # owner decision B (2026-12-10): the checkout page's assisted-payment note, support line and support card keep the same email channel
    "upgrade.html": [(" or +91 8179881447", ""), ("WhatsApp +91 8179881447 &middot; ", ""),
                     ("Sales &amp; checkout support: +91 8179881447", "Sales &amp; checkout support: contact@cyberdudebivash.in")],
}


@pytest.mark.parametrize("rel", PATCHED)
def test_patched_page_visible_copy_is_unchanged(rel):
    """No sentence, price, limit or label may move except the declared brand/claims edits and the two declared additions
    (the key manager's visually hidden h1 and the API reference's compact table of contents)."""
    new_html = _text(DIST / rel)
    if rel == "api-docs.html":
        new_html = re.sub(r'<details class="r11-toc">.*?</details>', "", new_html, flags=re.S)
    old, new = _visible_text(_r10(rel)), _visible_text(new_html)
    for a, b in DECLARED_COPY_EDITS.get(rel, []):
        assert a in old, f"{rel}: declared copy edit not present in R10: {a!r}"
        old = old.replace(a, b)
    if CONTRACT["contact"].get("publish_phone") is not True:
        for a, b in PHONE_COPY_EDITS.get(rel, []):
            assert a in old, f"{rel}: declared telephone-withholding edit not present in R10: {a!r}"
            old = old.replace(a, b)
    if rel == "api-key-manager.html":
        assert new.count("API key manager") == old.count("API key manager") + 1
        new = new.replace("API key manager ", "", 1) if "API key manager " in new else new
        new = re.sub(r"\s+", " ", new)
    assert new == old, f"{rel}: displayed copy differs from R10 plus the declared edits"


DECLARED_COLOUR_SWAPS = {
    # page: (colours that may disappear from `color:`/custom-property values, colours that may appear)
    "pricing.html": ({"#334155", "#64748b", "#475569"}, {"#8494ab", "#8b9ab0", "#0f172a", "#052e16", "#38bdf8"}),
    "login.html": ({"#64748b"}, {"#8b9ab0", "#7cc4ff"}),
    "get-api-key.html": ({"#64748b"}, {"#8b9ab0", "#a78bfa"}),
    "contact-enterprise.html": ({"#64748b"}, {"#8b9ab0", "#a78bfa"}),
    "api-key-manager.html": ({"#5c6b80"}, {"#8392a8", "#7cc4ff"}),
    "upgrade.html": (set(), set()),   # no colour change at all
    "api-docs.html": ({"#546e7a", "#37474f"}, {"#7e97a3", "#7cc4ff", "#00d4aa"}),   # #00d4aa: the first sidebar link's existing inline colour, repeated in the compact TOC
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
    if rel == "api-key-manager.html" and _phone_withheld():
        allowed_gone = allowed_gone | {"#4ade80", "#128242"}   # the WhatsApp button's green and its icon entity (matched by the hex pattern) leave with the button
    assert gone <= allowed_gone, f"{rel}: colours removed outside the declared set: {sorted(gone - allowed_gone)}"
    assert came <= allowed_new, f"{rel}: colours introduced outside the declared set: {sorted(came - allowed_new)}"


# --------------------------------------------------------------------------------------------------------------------------------- R11 final: owner policy, F1, F2

STAGED_ALL = ["public.html"] + PATCHED


def _allowed_channels():
    c = CONTRACT["contact"]
    channels = {"mailto:" + c["email"]}
    if c.get("publish_phone") is True:      # owner decision C: the telephone is published only once the owner confirms it
        channels |= {c["phone_tel_uri"], c["whatsapp_url"]}
    return channels


@pytest.mark.parametrize("rel", STAGED_ALL)
def test_every_contact_link_is_a_canonical_channel_from_the_contract(rel):
    t = _text(DIST / rel)
    allowed = _allowed_channels()
    for href in re.findall(r'href="((?:mailto:|tel:|https://wa\.me/)[^"]*)"', t):
        base = href.split("?")[0]
        assert base in allowed, f"{rel}: contact link {href!r} is not a canonical channel in config/commercial-contract.json"
    assert "bivash@cyberdudebivash.com" not in t.lower(), f"{rel}: the legacy personal address must not appear"


def test_the_contract_declares_one_canonical_email_and_withholds_the_unverified_phone():
    c = CONTRACT["contact"]
    assert c["email"] == "contact@cyberdudebivash.in"
    # The stored number is kept (the owner confirms it with one edit) but it is NOT verified and NOT published.
    assert c["phone"] == "+91 8179881447" and c["phone_tel_uri"] == "tel:+918179881447" and c["whatsapp_url"] == "https://wa.me/918179881447"
    assert c["phone_status"] == "unverified_owner_confirmation_required" and c["publish_phone"] is False
    assert "bivash@cyberdudebivash.com" in c["non_authoritative_channels"]


@pytest.mark.parametrize("rel", STAGED_ALL)
def test_no_telephone_or_whatsapp_claim_is_in_a_staged_asset_while_the_phone_is_unconfirmed(rel):
    c = CONTRACT["contact"]
    t = _text(DIST / rel)
    if c.get("publish_phone") is True:
        pytest.skip("the owner confirmed the number: the withholding rules are not applied")
    digits = re.sub(r"\D", "", c["phone"])
    assert digits not in re.sub(r"\D", "", re.sub(r"<style\b.*?</style>", " ", t, flags=re.S | re.I)), f"{rel}: the unverified number is visible"
    assert not re.search(r"tel:|wa\.me|whatsapp|\"telephone\"", t, re.I), f"{rel}: a telephone or WhatsApp channel is present"
    assert "mailto:" + c["email"] in t or rel in ("api-docs.html",), f"{rel}: the email-first channel is missing"


@pytest.mark.parametrize("rel", STAGED_ALL)
def test_no_unsupported_inventory_counter_internal_label_or_stale_revision_is_visible(rel):
    t = _text(DIST / rel)
    body = re.sub(r"<style\b.*?</style>|<!--.*?-->", " ", t, flags=re.S | re.I)
    for bad in ("22,433", "74 live", "2,600", "GOD-MODE", "God-Mode"):
        assert bad not in body, f"{rel}: unsupported or internal label {bad!r} is visible"
    assert not re.findall(r"\bv18\d\.0\b", t), f"{rel}: an internal revision label (v18x.0) is still in the served source"


@pytest.mark.parametrize("rel", STAGED_ALL)
def test_the_title_carries_the_canonical_brand_lockup(rel):
    title = re.search(r"<title>(.*?)</title>", _text(DIST / rel), re.S).group(1)
    decoded = _html.unescape(title)
    assert "SENTINEL APEX\u2122" in decoded and "CYBERDUDEBIVASH\u00ae" in decoded, f"{rel}: title {decoded!r}"


@pytest.mark.parametrize("rel", ["pricing.html", "get-api-key.html", "contact-enterprise.html", "api-key-manager.html", "api-docs.html"])
def test_the_primary_brand_mark_is_the_canonical_lockup(rel):
    t = _html.unescape(_text(DIST / rel))
    assert re.search(r'class="(?:nav-brand|nav-logo|logo)">CYBERDUDEBIVASH\u00ae SENTINEL APEX\u2122', t), rel


def test_f1_key_manager_sidebar_entries_are_real_buttons_with_the_same_handlers():
    old, new = _r10("api-key-manager.html"), _text(DIST / "api-key-manager.html")
    handlers_old = re.findall(r'<div class="sidebar-item(?: active)?" onclick="(showPage\(\'[a-z]+\'\))"', old)
    buttons = re.findall(r'<button type="button" class="sidebar-item(?: active)?" onclick="(showPage\(\'[a-z]+\'\))"', new)
    assert len(handlers_old) == 12 and buttons == handlers_old, "every entry keeps its handler, in the same order"
    assert '<div class="sidebar-item' not in new, "no non-focusable sidebar entry may remain"
    assert len(re.findall(r'<span class="icon" aria-hidden="true">', new)) >= 12, "decorative icons must not become part of the button's accessible name"
    assert len(re.findall(r'aria-current="page"', new)) == 1 and 'class="sidebar-item active" onclick="showPage(\'keys\')" aria-current="page"' in new
    css = re.search(r'<style id="cdb-r11">(.*?)</style>', new, re.S).group(1)
    assert ".sidebar-item:focus-visible{outline" in css, "a visible keyboard focus indicator is required"
    assert re.search(r"@media\(max-width:768px\)\{\.sidebar\{display:flex", css), "the sections must stay reachable on a phone (R10 hid them at <=768px)"
    assert ".sidebar{display:none" not in css, "the R11 sheet must not hide the sidebar"


def test_f2_api_reference_has_a_script_free_compact_table_of_contents_for_small_screens():
    new = _text(DIST / "api-docs.html")
    toc = re.search(r'<details class="r11-toc"><summary>On this page</summary>(.*?)</details>', new, re.S)
    assert toc, "compact TOC missing"
    assert _sidebar_hrefs(new) == Counter(re.findall(r'href="([^"]*)"', toc.group(1))), "the compact TOC must carry exactly the sidebar's links"
    assert "<script" not in toc.group(0) and "onclick" not in toc.group(0)
    css = re.search(r'<style id="cdb-r11">(.*?)</style>', new, re.S).group(1)
    assert css.startswith(".r11-toc{display:none}") and re.search(r"@media\(max-width:768px\)\{\.r11-toc\{display:block", css)
    assert ".r11-toc summary:focus-visible" in css
