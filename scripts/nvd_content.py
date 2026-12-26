#!/usr/bin/env python3
"""What the NVD record of a CVE says beyond its score: the issuer's description, weakness type, affected products and links.

  read      reduces one NVD record to the parts that are used. official_scores keeps the result next to the score.
  describe  writes it into an advisory that is about that one CVE, as ``nvd_record`` and ``affected_products``.

Nothing is written or concluded here: texts are quoted, weakness names come from MITRE's CWE list, and a link gets a kind only when NVD
tagged it or its address shows it. A link to a code change is called that, not a fix, because a CVE does not say whether it is one.
"""
from __future__ import annotations

import json
import re
import unicodedata
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

NAMES = Path(__file__).resolve().parents[1] / "data" / "cwe" / "cwe_names.json"   # delivered together with this file
NOTICE = "This product uses the NVD API but is not endorsed or certified by the NVD."
MAX_TEXT, MAX_LINKS, MAX_PRODUCTS, MAX_RANGES = 2000, 10, 8, 4
KINDS = ("patch", "vendor_advisory", "code_change", "release", "issuer_page", "other")   # the most useful first
CODE = re.compile(r"/(?:commit|commits|pull|merge_requests)/[0-9a-f]+(?:[/.?#]|$)|git\.kernel\.org/.*(?:/c/|[?&;]id=)[0-9a-f]{7,}", re.I)
RELEASE = re.compile(r"/releases/tag/[^/]", re.I)
PROJECT_ADVISORY = re.compile(r"^https?://github\.com/[^/]+/[^/]+/security/advisories/GHSA-", re.I)
EMPTY = {"", "n/a", "na", "-", "*", "unknown", "unspecified", "none"}
SHARED = {"com", "org", "net", "gov", "edu", "ac", "co", "or", "ne", "go"}                # second level names that belong to nobody, as in co.jp


def clean(value, limit: int = MAX_TEXT) -> str:
    """Readable text on one line per paragraph, without control characters. Cut at a word, and visibly."""
    text = "".join(c for c in str(value or "") if c in "\n\t" or unicodedata.category(c)[0] != "C")
    text = "\n".join(p for p in (re.sub(r"\s+", " ", p).strip() for p in re.split(r"\n+", text)) if p)
    return text if len(text) <= limit else text[:limit].rsplit(" ", 1)[0].rstrip() + " [...]"


def squash(value) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def owner(host: str) -> str:
    """The registered domain of an address: ibm.com for us.ibm.com, hitachi.co.jp for www.hitachi.co.jp."""
    parts = host.lower().rstrip(".").split(".")
    return ".".join(parts[-3 if len(parts) > 2 and parts[-2] in SHARED else -2:])


def kind_of(link: dict, vendors: set[str]) -> str:
    url, tags = link["url"], link.get("tags") or []
    site = owner(urlsplit(url).hostname or "")
    issuer = owner(str(link.get("source") or "").rpartition("@")[2]) if "@" in str(link.get("source")) else ""
    if "Patch" in tags:
        return "patch"
    if "Vendor Advisory" in tags or PROJECT_ADVISORY.match(url):
        return "vendor_advisory"
    if CODE.search(url):
        return "code_change"
    if RELEASE.search(url):
        return "release"
    if site and site == issuer:                          # the organisation that issued the CVE links to its own site
        name = squash(site.split(".")[0])
        return "vendor_advisory" if len(name) > 2 and any(name in v or v in name for v in vendors) and not re.search(r"^https?://(?:bugzilla|bugs?|issues|jira)\.", url) else "issuer_page"
    return "other"


def links(record: dict, vendors: set[str]) -> list[dict]:
    out = {}
    for link in record.get("references") or []:
        url = str(link.get("url") or "").strip()
        try:
            parts = urlsplit(url)
            usable = parts.scheme in ("http", "https") and parts.hostname and "." in parts.hostname and not parts.username
        except ValueError:
            continue
        if not usable or len(url) > 500 or re.search(r"[\s<>\"'`\\]", url) or "Broken Link" in (link.get("tags") or []) or "Exploit" in (link.get("tags") or []):
            continue
        out.setdefault(url, {"url": url, "kind": kind_of({**link, "url": url}, vendors)})
    return sorted(out.values(), key=lambda r: KINDS.index(r["kind"]))[:MAX_LINKS]


def affected_range(v: dict) -> str | None:
    """One version entry in words, or None when the record needs more than a sentence (exceptions inside a range, source code revisions)."""
    first, below, last = (clean(v.get(k), 60) for k in ("version", "lessThan", "lessThanOrEqual"))
    if v.get("status") != "affected" or v.get("versionType") == "git" or any(c.get("at") not in (below, None) for c in v.get("changes") or []):
        return None
    start = "" if first.lower() in EMPTY | {"0", "0.0", "0.0.0"} else first
    end = f"before {below}" if below and below != "*" else f"up to and including {last}" if last and last != "*" else ""
    if below == "*" or last == "*":
        return f"{start} and later" if start else "all versions"
    return f"from {start} {end}" if start and end else end or start or None


def products(record: dict) -> list[dict]:
    out: dict = {}
    for data in (d for a in record.get("affected") or [] for d in a.get("affectedData") or []):
        vendor, name = clean(data.get("vendor"), 80), clean(data.get("product") or data.get("packageName"), 120)
        if name.lower() in EMPTY:
            continue
        vendor = "" if vendor.lower() in EMPTY else vendor
        entry = out.setdefault((squash(vendor), squash(name)), {"vendor": vendor, "product": name, "versions": [], "complete": True})
        rows = [v for v in data.get("versions") or [] if v.get("status") != "unaffected"]
        for text in [affected_range(v) for v in rows]:
            if text is None:
                entry["complete"] = False
            elif text not in entry["versions"]:
                entry["versions"].append(text)
        if data.get("defaultStatus") == "affected":      # everything except the listed versions: a list of ranges would mislead
            entry["complete"] = False
    rows = []
    for e in list(out.values())[:MAX_PRODUCTS]:          # a partial list of versions could read as "mine is not affected"
        full = e.pop("complete") and 0 < len(e["versions"]) <= MAX_RANGES
        rows.append(e if full else {"vendor": e["vendor"], "product": e["product"]})
    return rows


@lru_cache(maxsize=1)
def weakness_names() -> dict:
    return json.loads(NAMES.read_text(encoding="utf-8"))["names"]


def weaknesses(record: dict) -> list[str]:
    found = [d.get("value") for w in sorted(record.get("weaknesses") or [], key=lambda w: w.get("source") != "nvd@nist.gov") for d in w.get("description") or []]
    return list(dict.fromkeys(v for v in found if re.fullmatch(r"CWE-\d{1,5}", str(v))))[:5]


def read(record: dict) -> dict:
    """The used parts of one NVD record. A rejected CVE keeps only its status."""
    if record.get("vulnStatus") == "Rejected":
        return {"status": "Rejected"}
    affected = products(record)
    vendors = {squash(v) for p in affected for v in (p["vendor"], p["product"]) if len(squash(v)) > 2}
    text = next((d.get("value") for d in record.get("descriptions") or [] if d.get("lang") == "en"), "")
    return {"status": clean(record.get("vulnStatus"), 40), "changed": clean(record.get("lastModified"), 30), "text": clean(text),
            "cwe": weaknesses(record), "products": affected, "links": links(record, vendors)}


def label(product: dict) -> str:
    vendor, name = product["vendor"], product["product"]
    same = not vendor or squash(name).startswith(squash(vendor)) or squash(name.split()[0]) == squash(vendor.split()[0])
    return name if same else f"{vendor} {name}"


def record_for(item: dict, cve: str, info: dict) -> dict:
    out = {"cve_id": cve, "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve}", "nvd_status": info["status"], "last_modified": info["changed"]}
    if info["text"] and squash(info["text"]) not in squash(item.get("description")):   # NVD's own rows already carry it
        out["description"] = info["text"]
    if info["cwe"]:
        names = weakness_names()
        out["weaknesses"] = [{"id": c, "name": names[c[4:]]} if c[4:] in names else {"id": c} for c in info["cwe"]]
    if info["products"]:
        out["affected"] = info["products"]
    if info["links"]:
        out["references"] = info["links"]
    out["notice"] = NOTICE
    return out


def describe(item: dict, book: dict) -> bool:
    """Write the remembered NVD record into one advisory, in place. True when something changed."""
    from official_scores import own_cve
    cve = own_cve(item)
    info = (book.get("cvss", {}).get(cve) or {}).get("info") if cve else None
    before = json.dumps([item.get("nvd_record"), item.get("affected_products")], sort_keys=True)
    ours = "nvd_record" in item or not item.get("affected_products")
    if not info and cve:                                 # not asked yet, or not reachable: what is there stays
        return False
    if not info or info["status"] == "Rejected":
        if "nvd_record" not in item:
            return False
        item.pop("nvd_record")
        item.pop("affected_products", None)
        return True
    item["nvd_record"] = record_for(item, cve, info)
    names = list(dict.fromkeys(label(p) for p in info["products"]))
    if ours:
        if names:
            item["affected_products"] = names
        else:
            item.pop("affected_products", None)
    return json.dumps([item.get("nvd_record"), item.get("affected_products")], sort_keys=True) != before
