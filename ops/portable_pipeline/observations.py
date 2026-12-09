"""P0-I: read-only snapshot of the decisive artifacts of a stage run, taken before the run workspace is discarded.

The stage workspace is deleted when ``run_stages`` returns, so until now the only record of WHY a gate decided as it did was the step's log text, and every
diagnosis needed a separate read-only block run on the host (the 20261208T2000IST run: step 160 ``CATALOG_EMPTY``, step 181 ``RELEASE_BLOCKED``). This module
records the few inputs those gates actually judged, as counts and instants only.

It defines NO policy and changes nothing:

* strict JSON and strict explicit-offset timestamps are the package's own (``util.strict_load`` / ``util.parse_iso``); a stamp without an offset is
  *unproven*, exactly as ``scripts/build_reports_index.py`` treats it (its canonical order is ``timestamp``, ``processed_at``, ``published_at``);
* the 6 h generation window and the 24 h catalogue window are only the labels the platform already declares, reported side by side and never relaxed;
* ``findings`` are descriptive codes that explain an observed state. They gate nothing, authorize nothing and never turn a failing step into a passing one;
* nothing here reads a secret, a network, a report body or a customer URL; no title, URL or free text from an artifact is copied beyond a bounded detail
  string of the release-governance report (an operator-facing diagnostic).

Every section degrades to ``ABSENT`` / ``UNREADABLE`` rather than raising: an observation failure must never fail a run.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .util import iso, parse_iso, strict_load

SCHEMA = "cdb_stage_observations/1"

FEED = "api/feed.json"
CATALOG = "api/reports/index.json"
MANIFEST = "dist/deployment_manifest.json"
GOVERNANCE = "data/telemetry/global_release_governance.json"

GENERATION_WINDOW_H = 6.0       # manifest generation freshness (declared by the platform; reported, not applied)
CATALOG_WINDOW_H = 24.0         # report catalogue hot window (scripts/build_reports_index.REPORT_WINDOW_HOURS default)
FUTURE_SKEW = timedelta(minutes=5)
TIME_FIELDS = ("timestamp", "processed_at", "published_at")     # scripts/build_reports_index._canonical_ts precedence
MAX_LIST = 20
MAX_DETAIL = 240

ABSENT, UNREADABLE, OK = "ABSENT", "UNREADABLE", "OK"


def _load(ws: Path, rel: str) -> Tuple[str, Any]:
    p = Path(ws) / rel
    try:
        if not p.is_file():
            return ABSENT, None
        return OK, strict_load(p)
    except Exception:                                   # never raise and never echo untrusted exception text
        return UNREADABLE, None


def _age_h(dt: Optional[datetime], now: datetime) -> Optional[float]:
    return None if dt is None else round((now - dt).total_seconds() / 3600.0, 2)


def _canonical(item: Dict[str, Any]) -> Tuple[Optional[datetime], bool]:
    """(instant, had_any_value): the first present field in the platform's precedence, parsed strictly. A present but unproven value is (None, True)."""
    for k in TIME_FIELDS:
        raw = item.get(k)
        if raw:
            return parse_iso(raw), True
    return None, False


def feed_section(ws: Path, now: datetime) -> Dict[str, Any]:
    status, doc = _load(ws, FEED)
    out: Dict[str, Any] = {"path": FEED, "status": status}
    if status != OK:
        return out
    if not isinstance(doc, list):
        return {**out, "status": UNREADABLE, "shape": "NOT_A_LIST"}
    items = [x for x in doc if isinstance(x, dict)]
    stamps: List[datetime] = []
    unproven = no_value = future = without_id = 0
    for it in items:
        if not (isinstance(it.get("id"), str) and it["id"].strip()):
            without_id += 1
        dt, had = _canonical(it)
        if dt is None:
            unproven += 1
            no_value += 0 if had else 1
            continue
        if dt - now > FUTURE_SKEW:
            future += 1
            continue
        stamps.append(dt)
    newest, oldest = (max(stamps), min(stamps)) if stamps else (None, None)
    return {**out, "items": len(items), "items_not_objects": len(doc) - len(items), "items_without_id": without_id,
            "items_with_provable_time": len(stamps), "items_unproven_time": unproven, "items_no_time_field": no_value, "items_future_dated": future,
            "newest": iso(newest) if newest else None, "newest_age_hours": _age_h(newest, now), "oldest": iso(oldest) if oldest else None,
            "within_6h": sum(1 for s in stamps if timedelta(0) <= now - s <= timedelta(hours=GENERATION_WINDOW_H)),
            "within_24h": sum(1 for s in stamps if timedelta(0) <= now - s <= timedelta(hours=CATALOG_WINDOW_H))}


def catalog_section(ws: Path, now: datetime) -> Dict[str, Any]:
    status, doc = _load(ws, CATALOG)
    out: Dict[str, Any] = {"path": CATALOG, "status": status}
    if status != OK:
        return out
    if not isinstance(doc, dict) or not isinstance(doc.get("reports"), list):
        return {**out, "status": UNREADABLE, "shape": "NO_REPORTS_LIST"}
    entries = [x for x in doc["reports"] if isinstance(x, dict)]
    stamps = [d for d in (parse_iso(x.get("timestamp")) for x in entries) if d is not None]
    gen = parse_iso(doc.get("generated_at"))
    msg = doc.get("empty_state_message")
    return {**out, "entries": len(entries), "total_reports": doc.get("total_reports") if isinstance(doc.get("total_reports"), int) else None,
            "generated_at": iso(gen) if gen else None, "generated_age_hours": _age_h(gen, now),
            "entries_unproven_time": len(entries) - len(stamps), "newest": iso(max(stamps)) if stamps else None,
            "newest_age_hours": _age_h(max(stamps), now) if stamps else None, "oldest": iso(min(stamps)) if stamps else None,
            "within_24h": sum(1 for s in stamps if timedelta(0) <= now - s <= timedelta(hours=CATALOG_WINDOW_H)),
            "empty_state_message": msg[:MAX_DETAIL] if isinstance(msg, str) else None}


def manifest_section(ws: Path) -> Dict[str, Any]:
    status, doc = _load(ws, MANIFEST)
    out: Dict[str, Any] = {"path": MANIFEST, "status": status}
    if status != OK:
        return out
    files = doc.get("files") if isinstance(doc, dict) else None
    if not isinstance(files, dict):
        return {**out, "status": UNREADABLE, "shape": "NO_FILES_MAP"}
    reports = {k for k in files if isinstance(k, str) and k.startswith("reports/") and k.endswith(".html")}
    res: Dict[str, Any] = {**out, "files": len(files), "report_html_entries": len(reports)}
    if reports:
        # scripts/strict_report_probe_selection: once the manifest names any report, every selected catalogue report must be named. An empty set is the
        # valid R2-first layout (the preflight then proves nothing about delivery). Counted over the whole catalogue, a superset of what the gate selects.
        cstatus, cdoc = _load(ws, CATALOG)
        if cstatus == OK and isinstance(cdoc, dict) and isinstance(cdoc.get("reports"), list):
            paths = [str(x.get("path", "")).lstrip("/") for x in cdoc["reports"] if isinstance(x, dict)]
            res["catalog_reports_missing"] = sum(1 for q in paths if q not in reports)
    return res


def governance_section(ws: Path) -> Dict[str, Any]:
    status, doc = _load(ws, GOVERNANCE)
    out: Dict[str, Any] = {"path": GOVERNANCE, "status": status}
    if status != OK:
        return out
    if not isinstance(doc, dict) or not isinstance(doc.get("results"), list):
        return {**out, "status": UNREADABLE, "shape": "NO_RESULTS_LIST"}
    results = [r for r in doc["results"] if isinstance(r, dict)]

    def ident(r: Dict[str, Any]) -> str:
        return f"{str(r.get('domain'))[:40]}/{str(r.get('check'))[:60]}"

    hard = [{"gate": ident(r), "detail": str(r.get("detail", ""))[:MAX_DETAIL]} for r in results if r.get("status") == "HARD_FAIL"]
    warn = [ident(r) for r in results if r.get("status") in ("WARN", "FAIL")]
    auth = [r.get("status") for r in results if r.get("domain") == "CONVERGENCE" and r.get("check") == "release_authorization"]
    # The convergence domain judges evidence that only a completed, probed deployment can produce (CDN, report URLs, consecutive clean passes, history).
    # PROVEN only when the gate itself passed; a missing score file (a warning) is NOT_EVALUATED, a failing one FAILED. Never inferred from anything else.
    convergence = ("PROVEN" if auth == ["PASS"] else "FAILED" if auth and auth[-1] in ("HARD_FAIL", "FAIL") else "NOT_EVALUATED")
    return {**out, "state": doc.get("governance_state") if isinstance(doc.get("governance_state"), str) else None,
            "grade": doc.get("overall_grade") if isinstance(doc.get("overall_grade"), str) else None,
            "release_blocked": doc.get("release_blocked") if isinstance(doc.get("release_blocked"), bool) else None,
            "pass_count": doc.get("pass_count") if isinstance(doc.get("pass_count"), int) else None,
            "warn_count": doc.get("warn_count") if isinstance(doc.get("warn_count"), int) else None,
            "hard_fail_count": doc.get("hard_fail_count") if isinstance(doc.get("hard_fail_count"), int) else None,
            "hard_fail": hard[:MAX_LIST], "warn": warn[:MAX_LIST], "deployment_convergence": convergence}


def findings(feed: Dict[str, Any], cat: Dict[str, Any], man: Dict[str, Any], gov: Dict[str, Any]) -> List[Dict[str, str]]:
    """Descriptive codes that explain what was observed. They gate nothing and authorize nothing."""
    out: List[Dict[str, str]] = []

    def add(code: str, detail: str) -> None:
        out.append({"code": code, "detail": detail[:MAX_DETAIL]})

    if feed["status"] != OK:
        add(f"FEED_{feed['status']}", f"{FEED} is {feed['status'].lower()}")
    else:
        if feed["items"] and feed["items_with_provable_time"] == 0:
            add("FEED_NO_PROVABLE_TIME", f"{feed['items']} item(s), none with an explicit-offset timestamp (unproven {feed['items_unproven_time']})")
        elif feed["items"] and feed["within_24h"] == 0:
            add("FEED_NOTHING_WITHIN_24H", f"newest provable item is {feed['newest_age_hours']} h old; the catalogue window is {CATALOG_WINDOW_H:g} h")
        if feed["items_unproven_time"]:
            add("FEED_ITEMS_UNPROVEN_TIME", f"{feed['items_unproven_time']} item(s) have no strict explicit-offset timestamp and can never be indexed as current")
        if feed["items_future_dated"]:
            add("FEED_ITEMS_FUTURE_DATED", f"{feed['items_future_dated']} item(s) are dated more than 5 minutes in the future")
        if feed["items"] == 0:
            add("FEED_EMPTY", "the feed holds no item")
    if cat["status"] != OK:
        add(f"CATALOG_{cat['status']}", f"{CATALOG} is {cat['status'].lower()}")
    elif cat["entries"] == 0:
        if feed["status"] == OK and feed.get("within_24h", 0) > 0:
            add("CATALOG_EMPTY_WITH_FRESH_FEED", f"{feed['within_24h']} feed item(s) are inside {CATALOG_WINDOW_H:g} h but the catalogue lists none: "
                                                 "check that a report file exists for each (id match, path month, size) before suspecting the gate")
        else:
            add("CATALOG_EMPTY_WINDOW", "the catalogue is empty because no feed item with a provable timestamp is inside the window; the gate result is correct")
    elif man["status"] == OK and man.get("report_html_entries", 0) == 0:
        add("PAGES_MANIFEST_R2_FIRST", f"the catalogue lists {cat['entries']} report(s) and the Pages manifest names no reports/*.html: the preflight accepts "
                                       "this as a precheck only and it is not delivery proof")
    elif man["status"] == OK and man.get("catalog_reports_missing"):
        add("PAGES_MANIFEST_MISSING_CATALOG_REPORTS", f"{man['catalog_reports_missing']} catalogue report(s) are absent from a manifest that names others; "
                                                      "the preflight blocks when a selected one is")
    if gov["status"] == OK:
        if gov["hard_fail"]:
            add("RELEASE_GOVERNANCE_HARD_FAIL", ", ".join(h["gate"] for h in gov["hard_fail"])[:MAX_DETAIL])
        if gov["deployment_convergence"] != "PROVEN":
            add("RELEASE_GOVERNANCE_CONVERGENCE_UNPROVEN",
                f"deployment convergence is {gov['deployment_convergence']}: that evidence exists only after a probed deployment; a governance state of "
                f"{gov['state']} is therefore not a release signal")
    return out


def observe(run_ws: Path, now: datetime) -> Dict[str, Any]:
    """Snapshot ``run_ws``. Never raises; the caller records the result verbatim."""
    try:
        feed, cat, man, gov = feed_section(run_ws, now), catalog_section(run_ws, now), manifest_section(run_ws), governance_section(run_ws)
        return {"schema": SCHEMA, "taken_at": iso(now), "read_only": True, "feed": feed, "report_catalog": cat, "pages_manifest": man,
                "release_governance": gov, "findings": findings(feed, cat, man, gov),
                "windows_hours": {"manifest_generation": GENERATION_WINDOW_H, "report_catalogue": CATALOG_WINDOW_H},
                "note": "Descriptive only: nothing here gates a step, authorizes publication or relaxes a window."}
    except Exception:                                   # an observation failure must never fail a run
        return {"schema": SCHEMA, "taken_at": iso(now), "read_only": True, "status": "OBSERVATION_FAILED", "findings": []}
