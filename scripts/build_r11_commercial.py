#!/usr/bin/env python3
"""Deterministic builder for the R11 commercial staging assets (workstream A).

R10 (``public.html`` and seven sibling pages at the repository root) is the owner-approved, protected commercial baseline: ``ops/portable_pipeline/commercial_baseline.py``
pins each asset's blob. This builder NEVER writes to those paths. It reads the R10 bytes (refusing to run if they are not the approved ones), and writes the staged R11
candidates to ``commercial/r11/staged/``:

* ``public.html`` is generated from ``commercial/r11/src`` and ``config/commercial-contract.json`` (the repository's single source of truth for plans, prices and limits), so
  a price or quota on the homepage cannot drift from the contract;
* the seven other pages are the R10 bytes plus exact, individually asserted text patches (layout, landmark and contrast defects only; no script, form, checkout or API change).

Promotion to the production root (and the matching reviewed edit of the approved-blob table) is an owner decision executed by the protected deployment authority; see
``docs/ops/COMMERCIAL_R11_STAGING.md``. ``--check`` rebuilds in memory and fails if the committed ``staged`` set differs (the CI-free drift gate used by the tests).
"""
from __future__ import annotations

import argparse
import re
import hashlib
import json
import sys
from pathlib import Path
from typing import Callable, Dict, List

REPO = Path(__file__).resolve().parents[1]
SRC = REPO / "commercial" / "r11" / "src"
DIST = REPO / "commercial" / "r11" / "staged"
CONTRACT = REPO / "config" / "commercial-contract.json"
sys.path.insert(0, str(REPO))

ICONS = {
    "ICON_FEED": '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M12 3l9 5-9 5-9-5 9-5z"/><path d="M3 13l9 5 9-5"/></svg>',
    "ICON_NET": '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="12" cy="5" r="2"/><circle cx="5" cy="19" r="2"/><circle cx="19" cy="19" r="2"/><path d="M12 7v5M12 12l-6 5M12 12l6 5"/></svg>',
    "ICON_CPU": '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><rect x="6" y="6" width="12" height="12" rx="2"/><path d="M9 2v3M15 2v3M9 19v3M15 19v3M2 9h3M2 15h3M19 9h3M19 15h3"/></svg>',
    "ICON_BUG": '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M9 9h6v7a3 3 0 0 1-6 0V9z"/><path d="M9 6a3 3 0 0 1 6 0M4 12h5M15 12h5M5 6l3 3M19 6l-3 3M5 19l3-3M19 19l-3-3"/></svg>',
    "ICON_EYE": '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/></svg>',
    "ICON_SHIELD": '<svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6l8-3z"/></svg>',
}

PLAN_NAMES = {"free": "Community", "pro": "Pro / SOC", "enterprise": "Enterprise SOC", "mssp": "MSSP / Sovereign"}
PLAN_CTA = {  # destinations are the ones pricing.html already uses for each plan
    "free": ("btn btn-ghost", "Explore community access", "/get-api-key.html?plan=community"),
    "pro": ("btn btn-primary", "Choose Pro / SOC", "/upgrade.html?plan=pro"),
    "enterprise": ("btn btn-ghost", "Contact sales", "/contact-enterprise.html"),
    "mssp": ("btn btn-ghost", "Explore the MSSP program", "/mssp.html"),
}


def esc(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


def n(v: int) -> str:
    return f"{int(v):,}"


def plans_html(tiers: Dict[str, dict]) -> str:
    out: List[str] = []
    for tid in ("free", "pro", "enterprise", "mssp"):
        t = tiers[tid]
        feats = [f"{n(t['requests_per_day'])} API requests per day"]
        if t["api_keys"]:
            feats.append(f"Up to {n(t['api_keys'])} API keys")
        else:
            feats.append("Keyless community access")
        feats.append(f"{n(t['seats'])} seat" + ("s" if t["seats"] != 1 else ""))
        if t["white_label"]:
            feats.append("White-label delivery for your clients")
        feats.append(t["support"].rstrip("."))
        if t["usd_monthly"]:
            price = f'<p class="price">${n(t["usd_monthly"])}<small> /month</small></p><p class="per">or ${n(t["usd_annual"])} billed yearly</p>'
        else:
            price = '<p class="price">$0</p><p class="per">No payment required</p>'
        cls, label, href = PLAN_CTA[tid]
        badge = '<span class="badge">Recommended</span>' if tid == "pro" else ""
        out.append(
            f'<article class="plan{" featured" if tid == "pro" else ""}">{badge}<h3>{esc(PLAN_NAMES[tid])}</h3>{price}'
            f'<ul>{"".join(f"<li>{esc(f)}</li>" for f in feats)}</ul><a class="{cls}" href="{href}">{esc(label)}</a></article>'
        )
    return "\n".join(out)


def faq_html(tiers: Dict[str, dict]) -> str:
    f, p, e, m = (tiers[k] for k in ("free", "pro", "enterprise", "mssp"))
    limits = (
        f"Community: {n(f['requests_per_minute'])} requests per minute and {n(f['requests_per_day'])} per day. "
        f"Pro / SOC: {n(p['requests_per_minute'])} per minute and {n(p['requests_per_day'])} per day. "
        f"Enterprise SOC: {n(e['requests_per_minute'])} per minute and {n(e['requests_per_day'])} per day. "
        f"MSSP / Sovereign: {n(m['requests_per_minute'])} per minute and {n(m['requests_per_day'])} per day."
    )
    items = [
        ("Is there a free trial?", [
            "No paid plan has a free trial. Community access is free and needs no payment, so you can evaluate the service first. "
            "For Enterprise or MSSP, talk to sales about a scoped evaluation."]),
        ("How do I get access after I subscribe?", [
            "Choose a plan, sign in or register, and complete checkout. Checkout shows the billing amount and renewal terms before you pay. "
            "Paid access is provisioned after payment is confirmed, and API keys are managed from your account once you sign in."]),
        ("Which payment methods are accepted?", [
            "Razorpay subscriptions (charged in INR) accept UPI AutoPay, cards and net banking. Gumroad (charged in USD) is offered on the checkout page when available. "
            "The checkout page shows the methods available for the plan you choose."]),
        ("What are the API limits?", [limits + " Requests beyond a limit are refused with HTTP 429; no plan is unlimited."]),
        ("Can I cancel?", [
            "Yes. You can cancel at any time and access continues to the end of the paid period. See the refund policy for refund eligibility."]),
        ("Who can see restricted intelligence?", [
            "Reports, feeds and APIs beyond the public pages require an authenticated account whose plan includes them. "
            "Access is checked on the server for every request, not by hiding links."]),
        ("Does SENTINEL APEX hold independent security certifications?", [
            "Not currently. The platform is built around open standards (STIX 2.1, TAXII 2.1, MITRE ATT&amp;CK and TLP markings) and we do not claim third-party attestation. "
            "Contact enterprise sales for procurement and security questions."]),
    ]
    blocks = []
    for q, paras in items:
        body = "".join(f"<p>{p if '&amp;' in p else esc(p)}</p>" for p in paras)
        blocks.append(f'<details><summary>{esc(q)}</summary><div class="ans">{body}</div></details>')
    return "\n".join(blocks)


def publish_phone() -> bool:
    """Owner decision C (2026-12-09): the telephone number is withheld from promoted assets unless the contract says it is published."""
    return json.loads(CONTRACT.read_text(encoding="utf-8"))["contact"].get("publish_phone") is True


def jsonld() -> str:
    org = {
        "@context": "https://schema.org",
        "@graph": [
            {"@type": "Organization", "@id": "https://intel.cyberdudebivash.com/#org", "name": "CYBERDUDEBIVASH ECOSYSTEM", "url": "https://intel.cyberdudebivash.com/",
             "email": "contact@cyberdudebivash.in", "telephone": "+91 8179881447",
             "contactPoint": {"@type": "ContactPoint", "contactType": "sales and customer support", "email": "contact@cyberdudebivash.in", "telephone": "+91 8179881447"}},
            {"@type": "WebSite", "@id": "https://intel.cyberdudebivash.com/#site", "name": "SENTINEL APEX", "url": "https://intel.cyberdudebivash.com/",
             "publisher": {"@id": "https://intel.cyberdudebivash.com/#org"}},
        ],
    }
    if not publish_phone():
        node = org["@graph"][0]
        node.pop("telephone", None)
        node["contactPoint"].pop("telephone", None)
    return json.dumps(org, separators=(",", ":"), ensure_ascii=True)


def build_homepage() -> str:
    tiers = json.loads(CONTRACT.read_text(encoding="utf-8"))["tiers"]
    t = (SRC / "public.tmpl.html").read_text(encoding="utf-8")
    css = (SRC / "public.css").read_text(encoding="utf-8").strip()
    rep = {"{{CSS}}": css, "{{PLANS}}": plans_html(tiers), "{{FAQ}}": faq_html(tiers), "{{JSONLD}}": jsonld()}
    rep.update({"{{%s}}" % k: v for k, v in ICONS.items()})
    for k, v in rep.items():
        assert k in t, f"template token {k} missing"
        t = t.replace(k, v)
    assert "{{" not in t, "unreplaced template token"
    return t


# ---------------------------------------------------------------------------------------------------------------- page patches (filled in below)
Patch = Callable[[str], str]


def sub1(old: str, new: str) -> Patch:
    """Replace exactly one occurrence; the build fails if the anchor is absent or ambiguous."""
    def apply(t: str) -> str:
        if t.count(old) != 1:
            raise SystemExit(f"patch anchor must occur exactly once (found {t.count(old)}): {old[:70]!r}")
        return t.replace(old, new)
    return apply


def subn(pattern: str, repl: str, count: int) -> Patch:
    """Regex replace with an asserted match count, so an upstream edit to the page cannot pass silently."""
    def apply(t: str) -> str:
        out, c = re.subn(pattern, repl, t, flags=re.I)
        if c != count:
            raise SystemExit(f"patch {pattern!r} expected {count} matches, found {c}")
        return out
    return apply


def recolor(src: str, dst: str, count: int) -> Patch:
    """Change a literal text colour (`color:` declarations only; background/border/outline untouched)."""
    return subn(r"(?<![\w-])(color\s*:\s*)" + re.escape(src) + r"(?![0-9a-fA-F])", lambda m: m.group(1) + dst, count)  # type: ignore[arg-type]


def add_css(css: str) -> Patch:
    return sub1("</head>", '<style id="cdb-r11">' + css + "</style>\n</head>")



def sidebar_buttons(expected: int) -> Patch:
    """F1: the key manager's sidebar entries are ``div[onclick]`` (not focusable, no role). Same handler, same label, same icon, as a ``<button>``."""
    pat = re.compile(r'<div class="sidebar-item( active)?" onclick="(showPage\(\'[a-z]+\'\))">\s*'
                     r'(<span class="icon">.*?</span><span class="label">.*?</span>)\s*</div>', re.S)

    def apply(t: str) -> str:
        out, c = pat.subn(lambda m: '<button type="button" class="sidebar-item%s" onclick="%s"%s>%s</button>'
                          % (m.group(1) or "", m.group(2), ' aria-current="page"' if m.group(1) else "",
                                       m.group(3).replace('<span class="icon">', '<span class="icon" aria-hidden="true">', 1)), t)
        if c != expected:
            raise SystemExit(f"sidebar_buttons expected {expected} items, found {c}")
        return out
    return apply


def mobile_toc(t: str) -> str:
    """F2: the API reference sidebar is ``display:none`` at <=768px, so a phone had no table of contents. A native, script-free <details> disclosure carrying the same links."""
    m = re.search(r'<nav class="sidebar" aria-label="API reference sections">(.*?)</nav>', t, re.S)
    anchor = '<div class="content" role="main" id="main-content">'
    if not m or t.count(anchor) != 1:
        raise SystemExit("mobile_toc: sidebar or content anchor not found exactly once")
    block = ('<details class="r11-toc"><summary>On this page</summary>'
             '<nav aria-label="API reference sections (compact)">' + m.group(1) + "</nav></details>")
    return t.replace(anchor, anchor + block)


MUTED = "#8b9ab0"      # replaces slate-500 muted text (>= 5:1 on every page surface)
DIM = "#8494ab"        # replaces slate-700 "not included" text (>= 4.7:1 on the lightest surface)
VIOLET = "#a78bfa"     # replaces violet text on dark violet tints
LINK = "#7cc4ff"       # replaces the UA default blue (#0000ee) on dark pages
SR_ONLY = ".r11-sr{position:absolute;width:1px;height:1px;margin:-1px;padding:0;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap;border:0}"

PATCHES: Dict[str, List[Patch]] = {
    # ---- upgrade (checkout): clean at baseline (0 axe nodes, no overflow, one <main>); the title lockup and the telephone withholding below are the only edits
    "upgrade.html": [
        # one declared edit outside the telephone withholding: the document title carries the canonical lockup like every other R11 page (owner policy article 4)
        sub1("<title>Checkout &mdash; CYBERDUDEBIVASH SENTINEL APEX</title>", "<title>Checkout &mdash; CYBERDUDEBIVASH&reg; SENTINEL APEX&trade;</title>"),
    ],
    # ---- pricing: contrast literals, landmark, in-text link affordance (no script/form/price/entitlement change)
    "pricing.html": [
        recolor("#334155", DIM, 21),
        recolor("#64748b", MUTED, 18),
        recolor("#475569", DIM, 3),
        sub1('<a href="/" class="nav-brand">CYBERDUDEBIVASH® SENTINEL APEX</a>', '<a href="/" class="nav-brand">CYBERDUDEBIVASH® SENTINEL APEX&trade;</a>'),
        sub1("<title>Pricing — CYBERDUDEBIVASH® SENTINEL APEX Threat Intelligence Platform</title>",
             "<title>Pricing — CYBERDUDEBIVASH® SENTINEL APEX&trade; Threat Intelligence Platform</title>"),
        sub1("TRUST & COMPLIANCE BADGES — T-01 v185.0", "TRUST & COMPLIANCE BADGES — T-01"),
        sub1("</nav>", '</nav>\n<main id="main-content">'),
        sub1("<footer>", "</main>\n<footer>"),
        add_css('a[href="#faq-fx"]{text-decoration:underline}'
                ".nav-links a.nav-cta{color:#0f172a}.save-badge{color:#052e16}"
                ".faq-a a{color:#38bdf8;text-decoration:underline}"
                "@media(max-width:768px){.nav{flex-wrap:wrap;gap:8px 16px;padding:12px 16px}"
                ".nav-links{display:flex;flex-wrap:wrap;gap:6px 16px;width:100%}}"),
    ],
    # ---- login: header wrap at <=640px, landmarks, contrast variable, legal-link affordance
    "login.html": [
        subn(r"(--muted\s*:\s*)#64748b", lambda m: m.group(1) + MUTED, 1),  # type: ignore[arg-type]
        sub1("<title>SENTINEL APEX — Secure Access Portal | CYBERDUDEBIVASH®</title>",
             "<title>Secure Access Portal — CYBERDUDEBIVASH® SENTINEL APEX&trade;</title>"),
        sub1('<span class="badge">SENTINEL APEX</span>\n    <span class="name">CYBERDUDEBIVASH®</span>',
             '<span class="name">CYBERDUDEBIVASH®</span>\n    <span class="badge">SENTINEL APEX&trade;</span>'),
        sub1("<p>Join 22,433 published intelligence reports getting real-time threat intelligence powered by SENTINEL APEX AI.</p>",
             "<p>Real-time threat intelligence for security teams, powered by SENTINEL APEX AI.</p>"),
        sub1("SENTINEL APEX v201.0 — LIVE</div>", "SENTINEL APEX&trade; v201.0</div>"),   # a static "LIVE" badge is an unverifiable status claim
        sub1("CYBERDUDEBIVASH® SENTINEL APEX — Auth Portal v184.0", "CYBERDUDEBIVASH® SENTINEL APEX — Auth Portal"),
        sub1("SENTINEL APEX Auth Portal — Production JavaScript v185.0", "SENTINEL APEX Auth Portal — Production JavaScript"),
        sub1('<div class="topbar">', '<div class="topbar" role="banner">'),
        sub1('<div class="main">', '<div class="main" role="main" id="main-content">'),
        sub1('<p style="text-align:center;padding:12px;overflow-wrap:anywhere">Customer support:',
             '<div role="contentinfo"><p style="text-align:center;padding:12px;overflow-wrap:anywhere">Customer support:'),
        sub1('+91 8179881447</a></p>\n</body>', '+91 8179881447</a></p></div>\n</body>'),
        add_css(".auth-footer a{text-decoration:underline}"
                "[role=contentinfo] a{color:" + LINK + ";text-decoration:underline}"
                "@media(max-width:640px){.topbar{padding:12px 16px;flex-wrap:wrap;gap:8px 16px}"
                ".topbar-links{flex-wrap:wrap;gap:6px 16px}}"),
    ],
    # ---- get-api-key: nav wrap at <=640px, landmark, contrast
    "get-api-key.html": [
        subn(r"(--muted\s*:\s*)#64748b", lambda m: m.group(1) + MUTED, 1),  # type: ignore[arg-type]
        sub1('<a href="/" class="nav-logo">⚡ SENTINEL APEX</a>', '<a href="/" class="nav-logo">CYBERDUDEBIVASH&reg; SENTINEL APEX&trade;</a>'),
        sub1("<title>Get API Key &mdash; SENTINEL APEX Threat Intelligence Platform</title>",
             "<title>Get API Key &mdash; CYBERDUDEBIVASH&reg; SENTINEL APEX&trade; Threat Intelligence Platform</title>"),
        sub1("v184.0: REVENUE ACTIVATION", "REVENUE ACTIVATION"),
        sub1("</nav>", '</nav>\n<main id="main-content">'),
        sub1("<footer>", "</main>\n<footer>"),
        sub1('<div id="cdb-upgrade-banner"', '<div id="cdb-upgrade-banner" role="complementary" aria-label="Upgrade offer"'),
        add_css(".plan-pill.enterprise-pill .pill-price{color:" + VIOLET + "}"
                "@media(max-width:640px){nav{padding:12px 16px;flex-wrap:wrap;gap:8px 16px}"
                ".nav-links{flex-wrap:wrap;gap:8px 16px}"
                "#cdb-upgrade-banner{flex-wrap:wrap!important;padding:10px 14px!important}"
                "#cdb-upgrade-banner>div:first-child{flex:1 1 100%!important}}"),
    ],
    # ---- contact-enterprise: landmark, contrast, link affordance
    "contact-enterprise.html": [
        subn(r"(--text-muted\s*:\s*)#64748b", lambda m: m.group(1) + MUTED, 1),  # type: ignore[arg-type]
        sub1('<a href="/" class="nav-brand">⬡ SENTINEL APEX</a>', '<a href="/" class="nav-brand">CYBERDUDEBIVASH&reg; SENTINEL APEX&trade;</a>'),
        sub1("<title>Enterprise Contact &mdash; CYBERDUDEBIVASH&reg; SENTINEL APEX v201.0</title>",
             "<title>Enterprise Contact &mdash; CYBERDUDEBIVASH&reg; SENTINEL APEX&trade; v201.0</title>"),
        sub1("</nav>", '</nav>\n<main id="main-content">'),
        sub1("<footer>", "</main>\n<footer>"),
        add_css(".tier-card.featured .tier-cta{color:" + VIOLET + "}"
                ".main a:not([class]){color:var(--accent)}"
                ".form-sub a,footer div:not(.footer-links)>a:not([class]){text-decoration:underline!important}"
                "@media(max-width:640px){nav{height:auto;min-height:56px;padding:10px 16px;flex-wrap:wrap;gap:8px 12px}}"),
    ],
    # ---- api-key-manager: header wrap at <=640px, landmarks, h1, live region, contrast
    "api-key-manager.html": [
        subn(r"(--text3\s*:\s*)#5c6b80", lambda m: m.group(1) + "#8392a8", 1),  # type: ignore[arg-type]
        sub1('<span class="logo">⬡ SENTINEL APEX</span>', '<span class="logo">CYBERDUDEBIVASH&reg; SENTINEL APEX&trade;</span>'),
        sub1("<title>API Key Manager &mdash; CYBERDUDEBIVASH&reg; SENTINEL APEX</title>",
             "<title>API Key Manager &mdash; CYBERDUDEBIVASH&reg; SENTINEL APEX&trade;</title>"),
        subn(r'<span class="badge">v184\.0</span>\s*<span class="badge badge-godmode">GOD-MODE</span>', '<span class="badge">v201.0</span>', 1),
        sidebar_buttons(12),
        sub1("document.querySelectorAll('.sidebar-item').forEach(i => i.classList.remove('active'));",
             "document.querySelectorAll('.sidebar-item').forEach(i => { i.classList.remove('active'); i.removeAttribute('aria-current'); });"),
        sub1("includes(`'${id}'`))\n      i.classList.add('active');",
             "includes(`'${id}'`)) {\n      i.classList.add('active'); i.setAttribute('aria-current', 'page');\n    }"),
        sub1('<div class="topbar">', '<div class="topbar" role="banner">'),
        sub1('<div class="main" id="mainContent">',
             '<div class="main" id="mainContent" role="main"><h1 class="r11-sr">API key manager</h1>'),
        sub1('<div class="sidebar">', '<div class="sidebar" role="navigation" aria-label="Key manager sections">'),
        sub1('<div class="toast" id="toast"></div>', '<div class="toast" id="toast" role="status" aria-live="polite"></div>'),
        sub1("font-size:11px;color:rgba(0,255,136,0.5);", "font-size:11px;color:rgba(0,255,136,0.7);"),
        sub1("color:rgba(0,255,136,0.3);font-size:10px;", "color:rgba(0,255,136,0.65);font-size:10px;"),
        sub1("</div>\n</footer>\n\n<p style=\"text-align:center;padding:12px;overflow-wrap:anywhere\">Customer support:",
             "</div>\n<p style=\"text-align:center;padding:12px;overflow-wrap:anywhere\">Customer support:"),
        sub1("+91 8179881447</a></p>\n</body>", "+91 8179881447</a></p>\n</footer>\n</body>"),
        add_css(SR_ONLY + "footer a[href^=tel]{color:" + LINK + "}.form-hint a{text-decoration:underline}"
                "button.sidebar-item{appearance:none;background:none;border:0;border-left:2px solid transparent;width:100%;text-align:left;font:inherit;min-height:40px}"
                ".sidebar-item:focus-visible{outline:2px solid " + LINK + ";outline-offset:-2px}"
                "@media(max-width:768px){.sidebar{display:flex;flex-wrap:wrap;gap:6px;padding:10px 12px;border-right:0;border-bottom:1px solid var(--border)}"
                ".sidebar-section{display:contents}.sidebar-label,.sidebar-divider{display:none}"
                "button.sidebar-item{width:auto;min-height:44px;border:1px solid var(--border);border-radius:8px;padding:8px 12px}"
                "button.sidebar-item.active{border-color:var(--accent)}}"
                "@media(max-width:640px){.topbar{height:auto;min-height:52px;flex-wrap:wrap;padding:8px 16px;gap:6px 16px}"
                ".topbar-right{flex-wrap:wrap;gap:6px 14px}}"),
    ],
    # ---- api-docs: grid min-content overflow, code wrapping, landmarks, contrast, link colour
    "api-docs.html": [
        recolor("#546e7a", "#7e97a3", 10),
        recolor("#37474f", "#7e97a3", 1),
        sub1("  <nav>\n    <a href=\"/\">Dashboard</a>", "  <nav aria-label=\"Site\">\n    <a href=\"/\">Dashboard</a>"),
        sub1('<nav class="sidebar">', '<nav class="sidebar" aria-label="API reference sections">'),
        sub1('<div class="content">', '<div class="content" role="main" id="main-content">'),
        mobile_toc,
        sub1('<div class="logo">CYBERDUDEBIVASH® SENTINEL APEX<span>', '<div class="logo">CYBERDUDEBIVASH® SENTINEL APEX&trade;<span>'),
        sub1("<title>API Reference v201.0 — CYBERDUDEBIVASH® SENTINEL APEX |", "<title>API Reference v201.0 — CYBERDUDEBIVASH® SENTINEL APEX&trade; |"),
        subn(r"74 live intel feeds · ", "Live intelligence feeds · ", 1),
        subn(r" · 2,600\+ reports</p>", "</p>", 1),
        sub1("<!-- R-04: QUICK START v185.0 -->", "<!-- R-04: QUICK START -->"),
        sub1('<p style="text-align:center;padding:12px;overflow-wrap:anywhere">API support:',
             '<div role="contentinfo"><p style="text-align:center;padding:12px;overflow-wrap:anywhere">API support:'),
        sub1('+91 8179881447</a></p>\n</body>', '+91 8179881447</a></p></div>\n</body>'),
        add_css(".r11-toc{display:none}.content{min-width:0}"
                "pre{white-space:pre-wrap;overflow-wrap:anywhere;overflow-x:visible}"
                ".endpoint,code{overflow-wrap:anywhere}.cta-banner{flex-wrap:wrap;gap:12px}"
                ".content table{width:100%}.content th,.content td{overflow-wrap:anywhere}"
                ".content :is(p,li,td,small) a:not([class]),[role=contentinfo] a{color:" + LINK + ";text-decoration:underline}"
                "@media(max-width:768px){.r11-toc{display:block;margin:0 0 20px;border:1px solid #1e3a5f;border-radius:8px;background:#060d18}"
                ".r11-toc summary{cursor:pointer;padding:12px 16px;min-height:44px;box-sizing:border-box;color:#fff;font-weight:700}"
                ".r11-toc summary:focus-visible,.r11-toc a:focus-visible{outline:2px solid " + LINK + ";outline-offset:2px}"
                ".r11-toc a{display:block;padding:11px 16px;min-height:44px;box-sizing:border-box;color:#90caf9;text-decoration:none;border-left:2px solid transparent}"
                ".r11-toc .sidebar-section{padding:8px 16px;margin-top:8px}}"
                "@media(max-width:640px){header{padding:14px 16px}nav a{margin-left:0;margin-right:14px}"
                ".get-key-btn{margin-left:0}.content{padding:20px 14px}.qs-panel{padding-top:38px}}"),
    ],
}


# ---------------------------------------------------------------------------------------------------------------- telephone withholding (owner decision C)
# Applied AFTER the page patches, only while the contract says publish_phone is false. Every rule asserts its match count, so an upstream
# edit cannot slip a telephone claim back in unnoticed. upgrade.html (the checkout page) joined the R11 set on 2026-12-10 (owner decision B) for this
# withholding ONLY: its three telephone/WhatsApp references become the canonical email; no script, form, price, Razorpay or Gumroad element is touched.
_TEL = r'<a href="tel:\+918179881447"[^>]*>\+91 8179881447</a>'
_WA = r'<a href="https://wa\.me/918179881447[^"]*"[^>]*>[^<]*</a>'
_EMAIL = '<a href="mailto:contact@cyberdudebivash.in">contact@cyberdudebivash.in</a>'

PHONE_WITHHOLD: Dict[str, List[Patch]] = {
    "public.html": [
        subn(r'<li>' + _TEL + r'</li><li>' + _WA.replace('"https://wa', '"https://wa') + r'</li>', "", 1),
        subn(r'<a class="btn btn-quiet" href="tel:\+918179881447">Call support</a>', "", 1),
        subn(r' &middot; ' + _TEL + r' &middot; ' + _WA, "", 1),
    ],
    "api-docs.html": [subn(r' · ' + _TEL, "", 1)],
    "login.html": [subn(r' · ' + _TEL, "", 1)],
    "api-key-manager.html": [
        subn(r'\n\s*' + _WA.replace(r'[^<]*', r'&#128242; Sales &amp; checkout support'), "", 1),
        sub1("Contact sales &amp; checkout support at +91 8179881447 or contact@cyberdudebivash.in.", "Contact sales &amp; checkout support at contact@cyberdudebivash.in."),
        subn(r' · ' + _TEL, "", 1),
    ],
    "contact-enterprise.html": [
        subn(r'<br>' + _TEL + r' · ' + _WA.replace(r'[^<]*', 'WhatsApp'), "", 1),
        subn(r' · ' + _TEL, "", 1),
    ],
    "get-api-key.html": [
        sub1('Sales &amp; checkout support on WhatsApp <a href="tel:+918179881447" style="color:var(--text);">+91 8179881447</a> · '
             '<a href="https://wa.me/918179881447">WhatsApp</a> · <a href="mailto:contact@cyberdudebivash.in">Email</a>',
             "Sales &amp; checkout support: " + _EMAIL),
        subn(r' · ' + _TEL, "", 1),
    ],
    "pricing.html": [
        sub1('Contact us via <a href="https://wa.me/918179881447">WhatsApp</a>, ' + _EMAIL + ' · <a href="tel:+918179881447">+91 8179881447</a> for partner pricing.',
             "Contact us at " + _EMAIL + " for partner pricing."),
        sub1('<a href="https://wa.me/918179881447" class="btn-lg btn-outline">Talk to Sales 💬</a>',
             '<a href="mailto:contact@cyberdudebivash.in?subject=SENTINEL%20APEX%20sales" class="btn-lg btn-outline">Email Sales ✉️</a>'),
    ],
    # checkout page (owner decision B, 2026-12-10): the assisted-payment note, the support line and the side-column support card keep the SAME email
    # channel they already carried; only the unverified telephone / WhatsApp variants are withheld. Assisted payments stay a contact note (no flow change).
    "upgrade.html": [
        subn(r' or ' + _TEL, "", 1),
        subn(_WA.replace(r'[^<]*', r'WhatsApp \+91 8179881447') + r' &middot; ', "", 1),
        sub1('<a href="https://wa.me/918179881447?text=Hi%2C%20I%20need%20help%20with%20SENTINEL%20APEX%20subscription%20checkout" target="_blank" rel="noopener" class="wa-cta">\n'
             '      <span class="wa-text">Sales &amp; checkout support: +91 8179881447</span>',
             '<a href="mailto:contact@cyberdudebivash.in?subject=SENTINEL%20APEX%20checkout%20support" class="wa-cta">\n'
             '      <span class="wa-text">Sales &amp; checkout support: contact@cyberdudebivash.in</span>'),
    ],
}


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def blob_sha1(b: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(b) + b).hexdigest()


def r10_pin(rel: str) -> str:
    """The R10 git blob id the staged page derives from: the superseded release's table once R11 is promoted (``PREVIOUS_RELEASE``), the current table before."""
    from ops.portable_pipeline import commercial_baseline as CB
    return CB.PREVIOUS_RELEASE["approved"][rel] if hasattr(CB, "PREVIOUS_RELEASE") else CB.APPROVED[rel]


def load_r10(rel: str) -> str:
    """The approved R10 bytes of ``rel``: the root file while R10 is still served from the root, otherwise the pinned R10 blob read from git (after promotion)."""
    import subprocess
    from ops.portable_pipeline import commercial_baseline as CB
    want = r10_pin(rel)
    data = (REPO / rel).read_bytes()
    if not CB.matches(data, want):
        got = subprocess.run(["git", "-C", str(REPO), "cat-file", "blob", want], capture_output=True, timeout=60)
        if got.returncode != 0 or not CB.matches(got.stdout, want):
            raise SystemExit(f"{rel} is not the approved R10 asset (blob {blob_sha1(data)}) and the pinned R10 blob {want} is not readable from git: "
                             "refusing to derive R11 from an unapproved source")
        data = got.stdout
    return data.decode("utf-8")


def withhold_phone(rel: str, text: str) -> str:
    if publish_phone():
        return text
    for p in PHONE_WITHHOLD.get(rel, []):
        text = p(text)
    if re.search(r"8179881447|tel:|wa\.me", text):
        raise SystemExit(f"{rel}: a telephone or WhatsApp reference survived the withholding rules")
    return text


def build_all() -> Dict[str, bytes]:
    out: Dict[str, bytes] = {"public.html": withhold_phone("public.html", build_homepage()).encode("utf-8")}
    for rel, patches in PATCHES.items():
        text = load_r10(rel)
        for p in patches:
            text = p(text)
        out[rel] = withhold_phone(rel, text).encode("utf-8")
    return out


def manifest(files: Dict[str, bytes]) -> bytes:
    from ops.portable_pipeline import commercial_baseline as CB
    rows = {}
    for rel in sorted(files):
        rows[rel] = {"sha256": sha(files[rel]), "git_blob_sha1": blob_sha1(files[rel]), "bytes": len(files[rel]), "r10_blob_sha1": r10_pin(rel)}
    doc = {"schema": "cdb_commercial_r11_staging/1", "status": "STAGED_NOT_DEPLOYED",
           "contract_sha256": sha(CONTRACT.read_bytes()),
           "note": "Candidates only. Promotion needs the owner's approval, a reviewed edit of ops/portable_pipeline/commercial_baseline.APPROVED and the protected deployment authority.",
           "files": rows}
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode("utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="fail when the committed staged set differs from a fresh build; writes nothing")
    args = ap.parse_args()
    files = build_all()
    files_out = dict(files)
    mani = manifest(files)
    if args.check:
        bad = [rel for rel, data in files_out.items() if not (DIST / rel).is_file() or (DIST / rel).read_bytes() != data]
        if not (DIST / "MANIFEST.json").is_file() or (DIST / "MANIFEST.json").read_bytes() != mani:
            bad.append("MANIFEST.json")
        print(json.dumps({"drift": bad}))
        return 1 if bad else 0
    DIST.mkdir(parents=True, exist_ok=True)
    for rel, data in files_out.items():
        (DIST / rel).write_bytes(data)
    (DIST / "MANIFEST.json").write_bytes(mani)
    print(json.dumps({rel: len(d) for rel, d in files_out.items()}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
