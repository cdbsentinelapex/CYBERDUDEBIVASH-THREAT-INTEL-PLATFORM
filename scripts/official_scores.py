#!/usr/bin/env python3
"""Official CVSS (NVD) and EPSS (FIRST.org) scores for collected advisories, kept in one file between runs, with the rest of the NVD record.

  refresh  asks NVD and FIRST.org about CVEs that have no recent answer. Bounded by time; a failed request changes nothing.
  rate     writes the remembered answers into advisories, by the rules of severity_epss_truth (the platform's one place for them).

Nothing is estimated. A CVSS score is used only when it equals the score computed from its own v3 vector. An advisory gets a CVSS
score only when it is about one CVE. A CVE that a source has not scored yet is asked again later.
"""
from __future__ import annotations

import json
import re
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone

try:  # run as `python scripts/<name>.py`
    from cdb_safe_http import safe_urlopen
    import nvd_content
except ImportError:  # imported as `scripts.<name>`
    from scripts import nvd_content
    from scripts.cdb_safe_http import safe_urlopen

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_BATCH, NVD_PAUSE = 100, 6.5                       # NVD's limits without a key: 100 CVEs a request, 5 requests in 30 seconds
SCORED_HOURS, UNSCORED_HOURS, EPSS_HOURS, KEEP_DAYS = 72, 6, 12, 45
CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.I)


def own_cve(item: dict) -> str | None:
    """The CVE an advisory is about: its only listed one, or the one that both opens its title and is in its link."""
    from severity_epss_truth import item_cves
    listed = item_cves(item)
    if listed:
        return listed[0] if len(listed) == 1 else None
    title, link = CVE.match(str(item.get("title") or "").strip()), CVE.search(str(item.get("source_url") or ""))
    return title[0].upper() if title and link and title[0].upper() == link[0].upper() else None


def cves_of(item: dict) -> list[str]:
    from severity_epss_truth import item_cves
    return item_cves(item) or [c for c in [own_cve(item)] if c]


def official_cvss(metrics: dict) -> list | None:
    """[score, vector, source] of the best verifiable v3 rating: NVD's own first, then the CVE's issuer as listed by NVD."""
    from severity_epss_truth import verified_cvss
    found = []
    for order, key in enumerate(("cvssMetricV31", "cvssMetricV30")):
        for m in metrics.get(key) or []:
            data = m.get("cvssData") or {}
            score = verified_cvss({"cvss_score": data.get("baseScore"), "cvss_vector": data.get("vectorString")})
            if score is not None:
                nist = m.get("source") == "nvd@nist.gov"
                found.append(((not nist, m.get("type") != "Primary", order), [score, data["vectorString"], "NVD" if nist else "CVE issuer, via NVD"]))
    return min(found, key=lambda f: f[0])[1] if found else None


def content_of(record: dict) -> dict | None:           # an odd record must not cost its whole batch the scores
    try:
        return nvd_content.read(record)
    except (ValueError, KeyError, TypeError, AttributeError):
        return None


def ask_nvd(cves: list[str], timeout: int = 30) -> dict | None:
    """{cve: {"row": [score, vector, source] or None, "info": nvd_content.read}} for the CVEs NVD knows, or None when it cannot be reached."""
    req = urllib.request.Request(f"{NVD_URL}?{urllib.parse.urlencode({'cveIds': ','.join(cves)}, safe=',')}", headers={"User-Agent": "CDB-SENTINEL-APEX/official-scores"})
    try:
        with safe_urlopen(req, timeout=timeout, allowed_schemes={"https"}) as resp:
            doc = json.loads(resp.read(32 * 1024 * 1024).decode("utf-8"))
        rows = {str(v["cve"]["id"]).upper(): {"row": official_cvss(v["cve"].get("metrics") or {}), "info": content_of(v["cve"])} for v in doc["vulnerabilities"]}
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None
    return {c: rows[c] for c in cves if c in rows}


def refresh(book: dict, cves: list[str], now: datetime, budget: float = 75.0, nvd=ask_nvd, epss=None, pause: float = NVD_PAUSE) -> dict:
    """Bring ``book`` up to date for ``cves``, most important first. Returns counts for the log."""
    from severity_epss_truth import fetch_first_epss
    epss = epss or (lambda c: fetch_first_epss(c, timeout=15))
    started, stamp = time.monotonic(), now.isoformat(timespec="seconds")
    cves = list(dict.fromkeys(cves))

    def due(entry: dict | None, hours) -> bool:
        return not entry or now - datetime.fromisoformat(entry["at"]) >= timedelta(hours=hours)
    asked = {"cvss": 0, "epss": 0, "unreachable": []}
    want = [c for c in cves if due(book.setdefault("epss", {}).get(c), EPSS_HOURS)]
    if want:
        rows = epss(want)
        if rows is None:
            asked["unreachable"].append("FIRST")
        else:
            asked["epss"] = len(want)
            book["epss"].update({c: {"at": stamp, "row": rows.get(c)} for c in want})
    known = book.setdefault("cvss", {})
    want = [c for c in cves if "info" not in known.get(c, {}) or due(known[c], SCORED_HOURS if known[c].get("row") else UNSCORED_HOURS)]
    for n in range(0, len(want), NVD_BATCH):
        if n and time.monotonic() - started + pause > budget:
            break
        if n:
            time.sleep(pause)
        batch = want[n:n + NVD_BATCH]
        rows = nvd(batch)
        if rows is None:
            asked["unreachable"].append("NVD")
            break
        asked["cvss"] += len(batch)
        for c in batch:                                # what was there stays until NVD gives something else
            new, old = rows.get(c) or {}, known.get(c) or {}
            known[c] = {"at": stamp, "row": new.get("row") or old.get("row"), "info": new.get("info") or old.get("info")}
    asked["waiting"] = sum(c not in known for c in cves)
    for part in ("epss", "cvss"):
        for c in [c for c, e in book[part].items() if c not in cves and due(e, KEEP_DAYS * 24)]:
            del book[part][c]
    return asked


def rate(item: dict, book: dict) -> bool:
    """Write the official scores into one advisory, in place. True when something changed."""
    from severity_epss_truth import apply_epss, apply_severity
    before = json.dumps(item, sort_keys=True)
    cve, listed = own_cve(item), cves_of(item)
    if cve and not item.get("cve_id"):
        item.update(cve_id=cve, cve_ids=[cve])
    if item.get("cvss_source") == "keyword_estimate":  # an earlier guess from words in the text is not a CVSS score
        for k in ("cvss_score", "cvss_vector", "cvss_source"):
            item.pop(k, None)
    row = (book.get("cvss", {}).get(cve) or {}).get("row") if cve else None
    if row:
        item.update(cvss_score=row[0], cvss_vector=row[1], cvss_source=row[2])
        if item.get("nvd_status"):
            item["nvd_status"] = "CONFIRMED"
            item.pop("nvd_disclosure", None)           # it said that NVD does not have this CVE
        if item.get("source_name") == "nvd.nist.gov":
            item["risk_score"] = row[0]                # the collector's own rule for NVD rows; the evidence limit is applied afterwards
    answers = {c: book.get("epss", {}).get(c) for c in listed}
    if listed and all(answers.values()):
        apply_epss(item, {c: a["row"] for c, a in answers.items() if a["row"]})
    elif item.get("epss_score") is not None and not item.get("epss_source"):
        apply_epss(item, None)                         # unknown scale: kept only if the row itself proves it
    if row or "severity_basis" in item:
        apply_severity(item)
    if item.get("epss_score") is None and item.get("epss_pct") is None:
        item.pop("epss_pct", None)
    return json.dumps(item, sort_keys=True) != before
