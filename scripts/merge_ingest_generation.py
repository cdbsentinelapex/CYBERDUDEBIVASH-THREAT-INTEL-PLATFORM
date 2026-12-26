#!/usr/bin/env python3
"""Bring newly collected advisories from the factory's ingest state into the publisher's api/feed.json.

The local publisher builds every public file from api/feed.json. Nothing wrote collected advisories into that file after the hosted
pipeline stopped on 7 December 2026, so only CISA entries were added while the feed kept being re-stamped as fresh.

This is a selection step, not a new policy. It uses the publisher checkout's own gates: provenance, TLP and rejected CVEs
(select_publishable), source age (is_stale_source) and duplicates (enforce_manifest_uniqueness). It never edits an advisory.
The publisher applies its full boundary again afterwards.

  preview  read only: what would be added, what is held back and why, and how old the collection is
  apply    the same, then back up and atomically replace api/feed.json
  age      read only: exit 5 when the newest non-CISA advisory was collected more than --max-age-hours ago

Exit: 0 done or nothing to do, 4 refused (nothing written), 5 the advisories are too old.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

TITLE_ONLY = re.compile(r"\s*CVE-\d{4}-\d{4,}\s*")   # an identifier without a description tells a customer nothing
CAP = 500                                              # same public cap as p0_r44_publication_boundary
MANIFEST = "data/stix/feed_manifest.json"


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


def merge(feed: list, collected: list, now: datetime) -> tuple[list, dict]:
    from intel_dedup_engine import _get_cve_ids, enforce_manifest_uniqueness
    from p0_r35_feed_prewrite_guard import select_publishable
    from source_publication_age import is_stale_source

    have = {str(i.get(k)) for i in feed for k in ("id", "stix_id") if i.get(k)}
    unseen = [i for i in collected if i.get("id") and str(i["id"]) not in have and str(i.get("stix_id")) not in have]
    recent = [i for i in unseen if not is_stale_source(i, now=now)]
    eligible, held = select_publishable(recent, limit=max(len(recent), 1)) if recent else ([], [])
    described = [i for i in eligible if not TITLE_ONLY.fullmatch(str(i.get("title") or ""))]
    # Rows customers already have always stay: a CVE in the feed is not added again, and CISA rows all share one source link, so the
    # duplicate check compares new rows with the other rows only.
    cves = {c for i in feed for c in _get_cve_ids(i)}
    fresh = [i for i in sorted(described, key=published, reverse=True) if not cves.intersection(_get_cve_ids(i))]
    others = [i for i in feed if not is_kev(i)]
    known = {id(i) for i in others}
    added = [i for i in enforce_manifest_uniqueness(others + fresh)[0] if id(i) not in known]
    rows = feed + added
    protected = [i for i in rows if is_kev(i)]
    others = sorted((i for i in rows if not is_kev(i)), key=published, reverse=True)[:max(CAP - len(protected), 0)]
    out = sorted(protected + others, key=lambda i: (published(i), str(i.get("id"))), reverse=True)
    final = {id(i) for i in out}
    return out, {
        "feed_before": len(feed), "collected": len(collected), "already_published": len(collected) - len(unseen),
        "too_old": len(unseen) - len(recent), "held": len(held),
        "held_reasons": dict(Counter(f"{h['reason_code']}: {h['reason'][:140]}" for h in held).most_common(8)),
        "title_only": len(eligible) - len(described), "duplicates": len(described) - len(added), "added": sum(id(i) in final for i in added),
        "dropped_over_cap": len(rows) - len(out), "feed_after": len(out),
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
    ap.add_argument("--backup-dir", type=Path)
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
            rows, counts = merge(feed, collected, now)
            report.update(counts)
            if a.cmd == "apply" and counts["added"]:
                report["backup"] = str(replace(path, rows, hashlib.sha256(raw).hexdigest(), a.backup_dir, now))
                report["written"] = True
    except (Refused, OSError, ValueError, KeyError, ImportError) as err:
        report["refused"] = f"{type(err).__name__}: {err}"
        code = 4
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return code


if __name__ == "__main__":
    sys.exit(main())
