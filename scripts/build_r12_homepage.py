#!/usr/bin/env python3
"""Deterministic builder for the R12 homepage: the live public dashboard served at ``/``.

Reuses the R11 builder for icons, plan cards, FAQ, structured data and the base stylesheet, and ``config/commercial-contract.json`` for every price and quota.
Writes ``commercial/r12/staged/public.html``. The page reads three existing public endpoints; its one inline script is pinned by hash in the page's CSP.
``--check`` fails when the committed page differs from a fresh build and writes nothing.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import html
import json
import re
import sys
from pathlib import Path
from typing import Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_r11_commercial as r11  # noqa: E402

REPO = r11.REPO
SRC = REPO / "commercial" / "r12" / "src"
OUT = REPO / "commercial" / "r12" / "staged" / "public.html"
TIERS = ("free", "pro", "enterprise", "mssp")
NAV = (("#board", "Live board"), ("#tools", "Free tools"), ("#platform", "Platform"), ("#plans", "Plans"), ("#faq", "FAQ"),
       ("/contact-enterprise.html", "Enterprise"), ("/login.html", "Sign in"))
# Capabilities as published per plan on pricing.html: (label, free, pro, enterprise, mssp).
CAPABILITIES = (
    ("Live board and CVE check", 1, 1, 1, 1),
    ("Indicators: IPs, domains, hashes", 0, 1, 1, 1),
    ("Sigma and KQL detection starters", 0, 1, 1, 1),
    ("Threat actor attribution", 0, 1, 1, 1),
    ("SIEM webhook push and bulk export", 0, 0, 1, 1),
    ("White-label delivery", 0, 0, 0, 1),
)


def read(path: Path) -> str:
    return path.read_text(encoding="utf-8").replace("\r\n", "\n")


def script_hash(script: str) -> str:
    return base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii")


def matrix_html(tiers: Dict[str, dict], feed: Dict[str, dict]) -> str:
    def tr(label: str, cells: List[str]) -> str:
        return f'<tr><th scope="row">{r11.esc(label)}</th>{"".join(cells)}</tr>'

    def values(key: str) -> List[str]:
        return [f"<td>{r11.n(tiers[t][key])}</td>" if tiers[t][key] else '<td class="no">None needed</td>' for t in TIERS]
    rows = [tr("API requests per day", values("requests_per_day")), tr("API requests per minute", values("requests_per_minute")),
            tr("API keys", values("api_keys")), tr("Seats", values("seats")),
            tr("AI threat feed items", [f'<td>{r11.n(feed[t]["items"])}</td>' for t in TIERS])]
    rows += [tr(label, ["<td>Yes</td>" if v else '<td class="no">No</td>' for v in have]) for label, *have in CAPABILITIES]
    if [t for t, v in zip(TIERS, CAPABILITIES[-1][1:]) if v] != [t for t in TIERS if tiers[t]["white_label"]]:
        raise SystemExit("white-label row disagrees with the commercial contract")
    head = "".join(f'<th scope="col">{r11.esc(r11.PLAN_NAMES[t])}</th>' for t in TIERS)
    return f'<thead><tr><th scope="col"><span class="sr">Capability</span></th>{head}</tr></thead>\n<tbody>' + "\n".join(rows) + "</tbody>"


def jsonld(faq: str) -> str:
    doc = json.loads(r11.jsonld())
    if not r11.publish_phone():
        for node in doc["@graph"]:
            node.pop("telephone", None)
            node.get("contactPoint", {}).pop("telephone", None)
    qa = re.findall(r'<summary>(.*?)</summary><div class="ans">(.*?)</div>', faq)
    doc["@graph"].append({"@type": "FAQPage", "@id": "https://intel.cyberdudebivash.com/#faq", "mainEntity": [
        {"@type": "Question", "name": html.unescape(q), "acceptedAnswer": {"@type": "Answer", "text": html.unescape(re.sub(r"<[^>]+>", " ", a)).strip()}} for q, a in qa]})
    return json.dumps(doc, ensure_ascii=True, separators=(",", ":")).replace("<", "\\u003c")


def build() -> bytes:
    contract = json.loads(read(r11.CONTRACT))
    tiers = contract["tiers"]
    if any(tiers[t]["usd_annual"] != 10 * tiers[t]["usd_monthly"] for t in TIERS):
        raise SystemExit("the yearly price is no longer ten months: reword the plans heading")
    script, faq = read(SRC / "home.js"), r11.faq_html(tiers)
    if "</script" in script.lower():
        raise SystemExit("home.js must not contain a closing script tag")
    fields = {
        "SCRIPT_HASH": script_hash(script), "SCRIPT": script, "CSS": read(r11.SRC / "public.css") + read(SRC / "home.css").rstrip("\n"),
        "NAV": "".join(f'<a href="{h}">{r11.esc(t)}</a>' for h, t in NAV), "SKELETON": '<tr class="skel">' + "<td></td>" * 6 + "</tr>",
        "PRO_USD": r11.n(tiers["pro"]["usd_monthly"]), "FREE_DAY": r11.n(tiers["free"]["requests_per_day"]),
        "PLANS": r11.plans_html(tiers), "MATRIX": matrix_html(tiers, contract["features"]["ai_threat_feed"]["entitlements"]), "FAQ": faq, "JSONLD": jsonld(faq),
    }
    fields["SKELETON"] *= 10
    have = dict(zip(TIERS, zip(*(c[1:] for c in (CAPABILITIES[1], CAPABILITIES[4], CAPABILITIES[5])))))      # what the plan finder asks for
    fields["TIER_DATA"] = html.escape(json.dumps([{"n": r11.PLAN_NAMES[t], "m": tiers[t]["usd_monthly"], "y": tiers[t]["usd_annual"], "r": tiers[t]["requests_per_day"], "s": tiers[t]["seats"],
                                                   "has": [n for n, v in zip(("intel", "push", "white"), have[t]) if v]} for t in TIERS], separators=(",", ":")), quote=True)
    steps = sorted({tiers[t]["requests_per_day"] for t in TIERS})
    fields["REQ_OPTIONS"] = "".join(f'<option value="{v}">Up to {r11.n(v)}</option>' for v in steps) + f'<option value="{steps[-1] + 1}">More than {r11.n(steps[-1])}</option>'
    template = read(SRC / "home.tmpl.html")
    unknown = set(re.findall(r"\{\{(\w+)\}\}", template)) ^ set(fields)
    if unknown:
        raise SystemExit(f"template fields do not match: {sorted(unknown)}")
    return re.sub(r"\{\{(\w+)\}\}", lambda m: fields[m.group(1)], template).encode("utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="fail when the committed page differs from a fresh build; writes nothing")
    args = ap.parse_args()
    data = build()
    if args.check:
        drift = not OUT.is_file() or OUT.read_bytes() != data
        print(json.dumps({"drift": drift}))
        return int(drift)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(data)
    print(json.dumps({"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(), "git_blob_sha1": r11.blob_sha1(data)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
