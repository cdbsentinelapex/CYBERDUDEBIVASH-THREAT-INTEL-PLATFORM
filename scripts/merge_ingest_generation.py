#!/usr/bin/env python3
"""Bring newly collected advisories from the factory's ingest state into the publisher's api/feed.json.

The local publisher builds every public file from api/feed.json. Nothing wrote collected advisories into that file after the hosted
pipeline stopped on 7 December 2026, so only CISA entries were added while the feed kept being re-stamped as fresh.

This is a selection step, not a new policy. It uses the publisher checkout's own gates: provenance, TLP and rejected CVEs
(select_publishable), source age (is_stale_source), duplicates (enforce_manifest_uniqueness) and source balance (diversity).
The only value it fills is a missing trust_score, from the reviewed registry (see restore_trust); standard_names repeats the
collector's values under the public field names. true_indicators removes values that are not indicators of compromise.
The publisher applies its full boundary again afterwards.

  preview  read only: what would be added, what is held back and why, and how old the collection is
  apply    the same, then back up and atomically replace api/feed.json
  age      read only: exit 5 when the newest non-CISA advisory was collected more than --max-age-hours ago

Exit: 0 done or nothing to do, 4 refused (nothing written), 5 the advisories are too old.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import logging
import os
import re
import sys
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path

TITLE_ONLY = re.compile(r"\s*CVE-\d{4}-\d{4,}\s*")   # an identifier without a description tells a customer nothing
CRITICAL_DAYS = 7                                      # how long a critical advisory stays while newer, less severe ones arrive
CAP = 500                                              # same public cap as p0_r44_publication_boundary
CAPTURED = ("source_url", "source_name", "retrieval_timestamp", "publication_timestamp", "content_hash", "content_hash_scope", "evidence_count", "evidence_basis")
MANIFEST = "data/stix/feed_manifest.json"
DETAIL = ("report_url", "internal_report_url", "pdf_url", "iocs", "ttps", "mitre_techniques", "kill_chain_phases", "apex_ai", "stix_bundle", "stix_bundle_url", "confidence")
INDICATOR_CLAIMS = ("iocs_by_type", "ioc_types", "ioc_counts", "indicator_count", "ioc_confidence", "ioc_threat_level", "ioc_paywall", "ioc_extraction_meta", "pseudo_iocs",
                    "pseudo_ioc_count", "_ioc_hardened", "_ioc_hardened_at")
CLAIM_TEXT = re.compile(r"\s*\b\d+ indicators? detected - upgrade to Pro for full IOC access\.")
HASH = re.compile(r"(?:[0-9a-f]{32}|[0-9a-f]{40}|[0-9a-f]{64})")
DEFANGED = re.compile(r"\[\.\]|\(\.\)|\[dot\]", re.I)


class Refused(Exception):
    pass


def load_list(raw: bytes, what: str) -> list:
    doc = json.loads(raw.decode("utf-8-sig"))
    if isinstance(doc, dict):
        doc = next((doc[k] for k in ("advisories", "reports", "items") if isinstance(doc.get(k), list)), None)
    if not isinstance(doc, list) or not doc or any(not isinstance(i, dict) for i in doc):
        raise Refused(f"{what} is not a non-empty list of advisories")
    return doc


def generation(state_dir: Path) -> tuple[dict, list]:
    """The committed generation only, and only if its bytes are the ones that were committed."""
    if (state_dir / "HOLD.json").exists():
        raise Refused("the pipeline is on hold (HOLD.json)")
    ptr = json.loads((state_dir / "state" / "current.json").read_text(encoding="utf-8"))
    name, want = str(ptr.get("generation") or ""), (ptr.get("files") or {}).get(MANIFEST)
    if not name or Path(name).name != name or not want:
        raise Refused("no committed collection")
    raw = (state_dir / "state" / "generations" / name / MANIFEST).read_bytes()
    if hashlib.sha256(raw).hexdigest() != want:
        raise Refused("the collected manifest differs from the committed one")
    return {"generation": name, "committed_at": ptr.get("committed_at")}, load_list(raw, "the collected manifest")


def is_kev(item: dict) -> bool:
    return str(item.get("id") or "").startswith("kev--")


def is_detailed(item: dict) -> bool:
    """Carries analysis customers use (a report, indicators, ATT&CK mapping or a confidence score), which a newly collected row does not have."""
    return any(item.get(k) for k in DETAIL)


def when(value) -> datetime | None:
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def collected_at(items: list) -> datetime | None:
    return max((d for i in items if not is_kev(i) and (d := when(i.get("retrieval_timestamp") or i.get("processed_at") or ""))), default=None)


def published(item: dict) -> str:
    return str(item.get("published_at") or item.get("timestamp") or "")


def restore_trust(items: list, evidence_root: Path) -> int:
    """Fill a missing trust_score on rows whose source evidence was captured, exactly as the collector does it: from the reviewed registry.

    The collectors ran in a sealed export that left the registry out, so complete captures were stored without this one field. Nothing else
    is filled: a row without its own captured evidence, or from a source the registry does not list, stays held.
    """
    registry = evidence_root / "data" / "quality" / "source_trust_scores.json"
    if not registry.is_file():
        raise Refused("the reviewed trust registry is missing")
    spec = importlib.util.spec_from_file_location("cdb_evidence", evidence_root / "agent" / "p0_r39_evidence.py")
    evidence = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(evidence)
    scores, count = {}, 0
    for item in items:
        if item.get("trust_score") or not all(item.get(k) for k in CAPTURED):
            continue
        host = str(item["source_name"])
        if host not in scores:
            scores[host] = evidence._verified_trust(host, registry)
        if scores[host] is not None:
            item["trust_score"] = scores[host]
            count += 1
    return count


def standard_names(item: dict) -> dict:
    """The collector's own values under the names the public files use. Nothing is derived: a missing value stays missing."""
    names = {"source": item.get("source_name")}
    if is_api_record(item) and item.get("cves"):
        names.update(cve_ids=item["cves"], cve_id=item["cves"][0])
    return {**item, **{k: v for k, v in names.items() if v and not item.get(k)}}


def is_api_record(item: dict) -> bool:                 # one record about its own CVE, unlike an article that mentions some
    return "_api" in str(item.get("evidence_basis"))


def is_critical(item: dict) -> bool:                   # by an official CVSS rating or known exploitation, not by a collector's own estimate
    return item.get("severity") == "CRITICAL" and item.get("severity_basis") in ("cvss_v3_base", "cisa_kev")


def select(feed: list, added: list, repo: Path, now: datetime) -> list:
    """The rows to publish from the current feed plus the new ones: every CISA row, the rows with analysis, the critical rows of the last days, then the newest others up to the cap.

    A row with analysis only gives way to a newer row with analysis, never to one without. Among the rest, no source may pass the platform's own share limit. When one offers more, its most severe recent rows are kept (the collector's own
    backlog order). The result depends only on the rows, so new advisories always enter and repeating it changes nothing.
    """
    from source_publication_age import is_stale_source
    spec = importlib.util.spec_from_file_location("cdb_diversity", repo / "ops" / "portable_pipeline" / "diversity.py")
    diversity = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(diversity)
    share = diversity.load_thresholds(repo)["WARN_DOMINANCE_PCT"] / 100

    def source(item):                                  # old and new rows name the same source differently; the link does not
        return diversity.source_of({"source_url": item.get("source_url")})
    protected = [i for i in feed if is_kev(i)]
    others = [i for i in feed if not is_kev(i)] + added
    detailed = sorted((i for i in others if is_detailed(i)), key=lambda i: (published(i), str(i.get("id"))), reverse=True)
    protected += detailed[:max(CAP - len(protected), 0)]
    held = Counter(source(i) for i in detailed)
    groups: dict = {}
    for item in [i for i in others if not is_detailed(i)]:
        groups.setdefault(source(item), []).append(item)
    total, had = len(feed) + len(added), Counter(source(i) for i in feed if not is_kev(i))
    limits = {name: max(int(min(share * CAP, share / (1 - share) * (total - len(rows) - held[name]))), had[name]) - held[name] for name, rows in groups.items()}
    # Critical rows of the last days stay, the newest first. They count towards their source's share and take at most half of the room, so the feed stays current.
    room, kept, since = max(CAP - len(protected), 0), [], (now - timedelta(days=CRITICAL_DAYS)).isoformat()
    for item in sorted((i for rows in groups.values() for i in rows if is_critical(i) and published(i) >= since), key=lambda i: (published(i), str(i.get("id"))), reverse=True):
        if len(kept) < room // 2 and limits[source(item)] > 0:
            kept.append(item)
            limits[source(item)] -= 1
    room, chosen, period = room - len(kept), {id(i) for i in kept}, Counter()
    groups = {name: [i for i in rows if id(i) not in chosen] for name, rows in groups.items()}
    # Go back in time only until the feed is full, then choose the most severe rows of a large source within that period. Older severe rows would otherwise use up
    # the source's share, miss the cap by their age, and leave its newest rows out as well.
    for item in sorted((i for rows in groups.values() for i in rows), key=lambda i: (published(i), str(i.get("id"))), reverse=True):
        name = source(item)
        if sum(min(n, max(limits[k], 0)) for k, n in period.items()) >= room:
            break
        period[name] += 1
    for name, rows in groups.items():                  # a small feed never shrinks because of the limit
        rows.sort(key=lambda i: (published(i), str(i.get("id"))), reverse=True)
        rows = rows[:period[name]]
        rows.sort(key=lambda i: (is_stale_source(i, now=now), diversity._prio(i)))
        kept += rows[:max(limits[name], 0)]
    out = protected + kept
    return sorted(out, key=lambda i: (published(i), str(i.get("id"))), reverse=True)


def bring_back(feed: list, earlier: list) -> tuple[list, list]:
    """Rows with analysis that an earlier merge pushed out of the feed, and the feed without newer rows about the same thing."""
    from intel_dedup_engine import _get_cve_ids, enforce_manifest_uniqueness
    from p0_r35_feed_prewrite_guard import select_publishable
    have, lost = {str(i.get("id")) for i in feed}, {}
    for item in earlier:
        if item.get("id") and str(item["id"]) not in have and not is_kev(item) and is_detailed(item):
            lost.setdefault(str(item["id"]), item)
    back = select_publishable(list(lost.values()), limit=len(lost))[0] if lost else []
    if not back:
        return feed, []
    cves = {c for i in back for c in _get_cve_ids(i)}
    stay = [i for i in feed if not is_kev(i) and (is_detailed(i) or cves.isdisjoint(_get_cve_ids(i)))]
    unique = {id(i) for i in enforce_manifest_uniqueness(back + stay)[0]}
    return [i for i in feed if is_kev(i) or is_detailed(i) or id(i) in unique], back


def is_named(value: str, item: dict) -> bool:
    """The advisory's own text gives this value as an indicator: a file hash written out, or an address made unclickable (evil[.]com, hxxp://)."""
    value = value.strip().lower()
    text = " ".join(str(item.get(k) or "") for k in ("title", "description", "summary")).lower()
    if HASH.fullmatch(value):
        named = "sha-?1.{0,40}?" if len(value) == 40 else ""       # 40 characters is usually a source code commit, so the text must say SHA-1
        return value != str(item.get("content_hash")).lower() and bool(re.search(rf"{named}(?<![0-9a-f]){value}(?![0-9a-f])", text, re.S))
    marked = [DEFANGED.sub(".", w).replace("hxxp", "http") for w in text.split() if DEFANGED.search(w) or "hxxp" in w]
    return bool(value) and any(re.search(rf"(?<![\w.-]){re.escape(value)}(?![\w-]|\.\w)", w) for w in marked)


def true_indicators(item: dict) -> dict:
    """The row with only the indicators its source names, and without counts, scores and sentences made from any others.

    Automatic extraction can mistake a content hash, a code expression or a product name for an indicator. Such a value must not be published.
    """
    old = item.get("iocs") or []
    kept = [o for o in old if is_named(str(o.get("value") or "") if isinstance(o, dict) else str(o), item)]
    if len(kept) == len(old) and (kept or not any(item.get(k) for k in INDICATOR_CLAIMS if k[0] != "_")):
        return item
    out = {k: v for k, v in item.items() if k not in INDICATOR_CLAIMS}
    out.update(iocs=kept, ioc_count=len(kept))
    if isinstance(out.get("apex_ai_summary"), str):
        out["apex_ai_summary"] = CLAIM_TEXT.sub("", out["apex_ai_summary"]).strip()
    if isinstance(out.get("apex"), dict) and isinstance(out["apex"].get("ai_summary"), str):
        out["apex"] = {**out["apex"], "ai_summary": CLAIM_TEXT.sub("", out["apex"]["ai_summary"]).strip()}
    return replace_factors(out, ("iocs_",), [], "Recalculated without indicators that the source does not name")


def replace_factors(item: dict, kinds: tuple, new: list, why: str) -> dict:
    """The row with some of its confidence factors replaced. The score is the sum of the factors; the label follows from the platform's thresholds."""
    factors = item.get("confidence_factors") or []
    old = [f for f in factors if isinstance(f, dict) and str(f.get("factor")).startswith(kinds)]
    if old == new:
        return item
    from confidence_corroboration_engine import CONFIDENCE_THRESHOLDS
    out = {**item, "confidence_factors": [f for f in factors if f not in old] + new}
    score = out["confidence_score_v2"] = max(out.get("confidence_score_v2", 0) - sum(f["weight"] for f in old) + sum(f["weight"] for f in new), 0)
    label = next((name for name, least in sorted(CONFIDENCE_THRESHOLDS.items(), key=lambda t: -t[1]) if score >= least), "UNVERIFIED")
    if label != out.get("confidence_label"):
        out.update(confidence_label=label, confidence_rationale=why)
        out.update(deadline(out))
    return out


def deadline(item: dict) -> dict:
    """The platform's patch deadline for a row. Its two most urgent texts speak of confirmed exploitation, so they need evidence of exploitation, not only a high confidence."""
    from confidence_corroboration_engine import build_sla_recommendation
    from severity_epss_truth import kev_confirmed
    exploited = kev_confirmed(item) or any(isinstance(f, dict) and f.get("factor") in ("kev_present", "active_exploitation") for f in item.get("confidence_factors") or [])
    label = item.get("confidence_label")
    sla = build_sla_recommendation({**item, "kev_present": kev_confirmed(item)}, label if exploited or label not in ("CONFIRMED", "HIGH_CONFIDENCE") else "MEDIUM_CONFIDENCE")
    return {"sla_priority": sla["sla_priority"], "action_deadline_hours": sla["action_deadline_hours"], "recommended_sla_action": sla["recommended_action"]}


def evidence(item: dict, index: dict) -> dict:
    """What the platform's confidence engine finds in a row. The engine reads EPSS as a fraction; the feed stores a percentage."""
    from confidence_corroboration_engine import score_item_evidence
    from severity_epss_truth import epss_percent
    share = epss_percent(item)
    return score_item_evidence({**item, "epss": None, "epss_score": share and share / 100}, index)


def add_confidence(items: list) -> int:
    """Label rows that have no confidence yet, in place, with the reasons. ``confidence`` itself stays empty: it marks rows with full analysis (DETAIL)."""
    from confidence_corroboration_engine import build_corroboration_index
    rows = [i for i in items if not is_kev(i) and not i.get("confidence_label")]
    index = build_corroboration_index(items) if rows else {}
    for item in rows:
        found = evidence(item, index)
        item.update(confidence_label=found["label"], confidence_score_v2=found["score"], confidence_rationale=found["rationale"], confidence_factors=found["factors"],
                    sources_reporting=found["sources_count"], corroborating_sources=found["corroborating_sources"])
        item.update(deadline(item))
    return len(rows)


def official(items: list, book: dict) -> int:
    """Rate rows in place from the remembered official scores, then apply the publisher's own limit on risk. Returns how many changed."""
    from official_scores import rate
    from p0_r44_publication_boundary import enforce_public_risk_truth
    from severity_epss_truth import apply_severity
    changed = 0
    for item in items:
        if is_kev(item):
            continue
        before = json.dumps(item, sort_keys=True)
        if rate(item, book):
            item.update(enforce_public_risk_truth([item])[0][0])
            if "severity_basis" in item:               # a verified CVSS rating decides the severity; the limit applies to the risk score
                apply_severity(item)
            if item.get("confidence_label"):
                found = [f for f in evidence(item, {})["factors"] if f["factor"].startswith(("cvss_", "epss_"))]
                item.update(replace_factors(item, ("cvss_", "epss_"), found, "Recalculated from official CVSS and EPSS scores"))
                item.update(deadline(item))            # it also depends on the severity
        changed += json.dumps(item, sort_keys=True) != before
    return changed


def add_techniques(items: list) -> int:
    """ATT&CK techniques for the rows without full analysis, in place, where the text or the official CVSS vector supports them. Returns how many changed."""
    from attack_evidence import map_item
    return sum(map_item(i) for i in items if not is_kev(i) and not is_detailed(i))


def add_nvd_content(items: list, book: dict) -> int:
    """What the NVD record says about the one CVE a row is about: description, weakness type, affected products and links, in place. Returns how many changed."""
    from nvd_content import describe
    return sum(describe(i, book) for i in items if not is_kev(i))


REPORT_LINKS = {"patch", "vendor_advisory", "code_change", "release"}


def add_report_evidence(items: list) -> int:
    """The evidence record that the gateway's publication check reads, for collected rows with a vendor advisory, patch, code change or release link.

    It only restates what the row already holds, and the check itself decides whether a report opens. Rows that lose their link lose it again.
    Returns how many changed.
    """
    from official_scores import own_cve
    from p20_evidence_chain_enricher import build_evidence_chain
    names, changed = ("evidence_chain", "cve", "ttp_count"), 0
    for item in items:
        if is_kev(item) or is_detailed(item):
            continue
        before = json.dumps([item.get(k) for k in names], sort_keys=True)
        cve, links = own_cve(item), (item.get("nvd_record") or {}).get("references", [])
        for k in names:
            item.pop(k, None)
        if cve and any(r["kind"] in REPORT_LINKS for r in links):
            item.update(evidence_chain=build_evidence_chain(item), cve=[cve])
            if item.get("attck_techniques"):
                item["ttp_count"] = len(item["attck_techniques"])
        changed += json.dumps([item.get(k) for k in names], sort_keys=True) != before
    return changed


def merge(feed: list, collected: list, now: datetime, repo: Path, earlier: list | None = None, book: dict | None = None) -> tuple[list, dict]:
    from intel_dedup_engine import _get_cve_ids, enforce_manifest_uniqueness
    from p0_r35_feed_prewrite_guard import select_publishable
    from p0_r44_publication_boundary import enforce_public_risk_truth
    from source_publication_age import is_stale_source

    published_now = {id(i) for i in feed}
    kept, back = bring_back(feed, earlier or [])
    feed = kept + back
    scored = official(feed, book) if book else 0
    have = {str(i.get(k)) for i in feed for k in ("id", "stix_id") if i.get(k)}
    unseen = [standard_names(i) for i in collected if i.get("id") and str(i["id"]) not in have and str(i.get("stix_id")) not in have]
    recent = [i for i in unseen if not is_stale_source(i, now=now)]
    eligible, held = select_publishable(recent, limit=max(len(recent), 1)) if recent else ([], [])
    # The publisher lowers a critical claim without enough evidence. Do the same before ranking: otherwise such a row enters as critical,
    # is published as high, and makes way for the next one on every run.
    if book:                                           # official scores first: they also decide which rows rank as severe
        official(eligible, book)
    eligible, lowered = enforce_public_risk_truth(eligible)
    described = [i for i in eligible if not TITLE_ONLY.fullmatch(str(i.get("title") or ""))]
    # The row customers already have wins over a new one for the same thing: a CVE in the feed is not added again, and CISA rows all share one source link, so the
    # duplicate check compares new rows with the other rows only.
    cves, fresh = {c for i in feed for c in _get_cve_ids(i)}, []
    for item in sorted(sorted(described, key=published, reverse=True), key=lambda i: i.get("source_name") == "nvd.nist.gov"):
        if cves.isdisjoint(_get_cve_ids(item)):                 # NVD last: a vendor or GitHub advisory on the same CVE says more
            cves.update(_get_cve_ids(item))
            fresh.append(item)
    others = [i for i in feed if not is_kev(i)]
    known = {id(i) for i in others}
    added = [i for i in enforce_manifest_uniqueness(others + fresh)[0] if id(i) not in known]
    out = select(feed, added, repo, now)
    final = {id(i) for i in out}
    clean = [true_indicators(i) for i in out]
    labelled = add_confidence(clean) if book else 0
    mapped = add_techniques(clean) if book else 0      # after the scores: some techniques follow from the CVSS vector
    detailed = add_nvd_content(clean, book) if book else 0
    evidenced = add_report_evidence(clean)             # last: it restates the finished row
    return clean, {
        "report_evidence_updated": evidenced, "with_report_evidence": sum(bool(i.get("evidence_chain")) and not is_detailed(i) for i in clean), "nvd_content_updated": detailed, "with_nvd_content": sum(bool(i.get("nvd_record")) for i in clean), "scores_updated": scored, "confidence_added": labelled, "techniques_updated": mapped, "with_techniques": sum(bool(i.get("attck_technique_ids")) for i in clean), "with_cvss": sum(i.get("cvss_score") is not None for i in clean), "with_epss": sum(i.get("epss_score") is not None for i in clean),
        "indicators_corrected": sum(a is not b for a, b in zip(out, clean)),
        "feed_before": len(published_now), "collected": len(collected), "returned": sum(id(i) in final for i in back), "already_published": len(collected) - len(unseen),
        "too_old": len(unseen) - len(recent), "held": len(held),
        "held_reasons": dict(Counter(f"{h['reason_code']}: {h['reason'][:140]}" for h in held).most_common(8)),
        "risk_lowered": lowered, "title_only": len(eligible) - len(described), "duplicates": len(described) - len(added),
        "not_selected": sum(id(i) not in final for i in added), "added": sum(id(i) in final for i in added),
        "replaced": sum(i not in final for i in published_now), "feed_after": len(out),
        "added_sources": dict(Counter(str(i.get("feed_source") or i.get("source"))[:40] for i in added if id(i) in final).most_common(12)),
        "sample": [str(i.get("title"))[:100] for i in added if id(i) in final][:5],
    }


def replace(path: Path, items: list, before: str, backup_dir: Path, now: datetime) -> Path:
    backup_dir.mkdir(parents=True, exist_ok=True)
    backup = backup_dir / f"feed-{now:%Y%m%dT%H%M%SZ}-{before[:12]}.json"
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != before:
        raise Refused("api/feed.json changed while this ran; run it again")
    backup.write_bytes(raw)
    tmp = path.with_name(path.name + ".merge.tmp")
    try:
        with open(tmp, "wb") as fh:
            fh.write(json.dumps(items, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        if hashlib.sha256(path.read_bytes()).hexdigest() != before:
            raise Refused("api/feed.json changed while this ran; run it again")
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)
    return backup


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cmd", choices=("preview", "apply", "age"))
    ap.add_argument("--repo", type=Path, required=True, help="the publisher's checkout: its api/feed.json and its scripts are used")
    ap.add_argument("--state-dir", type=Path)
    ap.add_argument("--evidence-root", type=Path, help="folder with agent/p0_r39_evidence.py and the trust registry; default: --repo")
    ap.add_argument("--backup-dir", type=Path)
    ap.add_argument("--earlier", type=Path, nargs="*", default=[], help="earlier copies of the feed: their rows with analysis come back if they are gone")
    ap.add_argument("--scores", type=Path, help="remembered official CVSS and EPSS scores (official_scores.py)")
    ap.add_argument("--max-age-hours", type=float, default=24)
    a = ap.parse_args(argv)
    if a.cmd != "age" and not a.state_dir or a.cmd == "apply" and not a.backup_dir:
        ap.error("preview needs --state-dir; apply needs --state-dir and --backup-dir")
    logging.disable(logging.INFO)
    now = datetime.now(timezone.utc)
    report = {"command": a.cmd, "at": now.isoformat(timespec="seconds"), "written": False}
    code = 0
    try:
        path = a.repo / "api" / "feed.json"
        raw = path.read_bytes()
        feed = load_list(raw, "api/feed.json")
        newest = collected_at(feed)
        report["feed_newest_collected"] = newest and newest.isoformat()
        if a.cmd == "age":
            hours = (now - newest).total_seconds() / 3600 if newest else None
            report.update(age_hours=hours and round(hours, 1), max_age_hours=a.max_age_hours)
            code = 0 if hours is not None and hours <= a.max_age_hours else 5
        else:
            sys.path.insert(0, str(a.repo / "scripts"))
            info, collected = generation(a.state_dir)
            last = collected_at(collected)
            report.update(info, collection_newest=last and last.isoformat())
            report["trust_restored"] = restore_trust(collected, a.evidence_root or a.repo)
            rows, counts = merge(feed, collected, now, a.repo, [i for p in a.earlier for i in load_list(p.read_bytes(), p.name)],
                                 json.loads(a.scores.read_text(encoding="utf-8")) if a.scores and a.scores.is_file() else None)
            report.update(counts)
            if a.cmd == "apply" and (counts["added"] or counts["returned"] or counts["indicators_corrected"] or counts["scores_updated"] or counts["confidence_added"] or counts["techniques_updated"] or counts["nvd_content_updated"] or counts["report_evidence_updated"]):
                report["backup"] = str(replace(path, rows, hashlib.sha256(raw).hexdigest(), a.backup_dir, now))
                report["written"] = True
    except (Refused, OSError, ValueError, KeyError, ImportError, AttributeError) as err:
        report["refused"] = f"{type(err).__name__}: {err}"
        code = 4
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return code


if __name__ == "__main__":
    sys.exit(main())
