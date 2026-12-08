"""Pre-publication multi-surface integrity: do all the objects a candidate would put in front of customers describe ONE generation, consistently?

``gateway_gate`` asks the Worker whether each object is servable on its own. This module asks the questions the Worker cannot, because it only ever sees one object at a time:

* **cross-surface consistency** - the served surfaces (``latest``, ``pro``, ``apex``, ``top10``) carry exactly the canonical feed's advisories with unchanged identity and a TLP that is
  never weaker, and sit inside one generation window. This REUSES ``serving.verify_serving`` (the contract the post-publication verifier already enforces) over the candidate's own
  payload; nothing is re-implemented, and the missing-inventory blockers of a *full release certification* are deliberately not applied (a candidate may ship fewer surfaces; the
  Worker serves what R2 holds);
* **report index** (``api/reports/index.json``) - structure and counts that the Worker's catalog route trusts but never validates (it does not apply a freshness predicate to this
  route): strict ISO ``generated_at`` not in the future, ``reports_listed == len(reports)``, ``total_reports >= len(reports)``, unique ids, ``path``/``url``/``year_month`` consistent with
  the id, the stored object's classification walk (the Worker's own ``publicTlpJsonVerified`` through the adapter, run by admission), and **index-to-object consistency**: for every
  month directory the candidate itself ships, each listed report must exist there with the recorded ``file_size``. Entries for months the candidate does not ship refer to objects
  already in R2; they cannot be proven offline and are COUNTED (``external_references``), never assumed good and never dropped;
* **generation pointers** - the freshness stamp the candidate was sealed with, the canonical object's own ``generated_at`` and the report index's ``generated_at`` must point at the
  same generation (surfaces within ``surface_skew_s``, index within ``index_skew_s``), so a candidate cannot carry a fresh stamp over an old object or a catalog from another run.

Output is reason codes and counts only (no advisory ids, titles, URLs or paths). Nothing is fetched, written, or published.
"""
from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import candidate as C
from . import gateway_gate as GG
from . import reconcile as R
from . import serving as SV
from .util import parse_iso, sha256_file, strict_load
from .verify import DEFAULT_SERVING_PATHS

SCHEMA = "cdb_surface_integrity/1"
REPORT_INDEX_PATH = "api/reports/index.json"
CANONICAL_PATH = "api/feed.json"
SURFACE_SKEW_S = 900.0              # the same generation window serving.verify_serving applies
INDEX_SKEW_S = 21600.0              # the report index is built by its own step (observed ~30 min before the feed); more than the 6 h freshness window apart is another run
DEFAULT_FUTURE_SKEW_S = 3 * 3600.0  # fallback only; the Worker's own value arrives with the gate evidence (limits.max_future_skew_hours)
_ENTRY_PATH = re.compile(r"^/reports/(\d{4})/(0[1-9]|1[0-2])/([A-Za-z0-9._:-]{1,200})\.html$")
_SERVED = ("latest", "pro", "apex", "top10")
_SAFE = re.compile(r"^[A-Z0-9_]{1,64}$")


def _count(n: Any) -> bool:
    return isinstance(n, int) and not isinstance(n, bool) and n >= 0


def check_report_index(doc: Any, payload: Path, *, now: datetime, resolvable_ids: Optional[set] = None, future_skew_s: float = DEFAULT_FUTURE_SKEW_S) -> Dict[str, Any]:
    """Validate one report-index document against the candidate payload. Returns ``{"codes": {code: count}, "stats": {...}}``; empty ``codes`` means consistent."""
    codes: Dict[str, int] = {}

    def add(code: str, n: int = 1) -> None:
        codes[code] = codes.get(code, 0) + n

    stats = {"entries": 0, "shipped_month_entries": 0, "verified_in_candidate": 0, "external_references": 0, "would_be_withheld_by_worker": None}
    if not isinstance(doc, dict) or not isinstance(doc.get("reports"), list):
        add("REPORT_INDEX_STRUCTURE")
        return {"codes": codes, "stats": stats}
    gen = parse_iso(doc.get("generated_at"))
    if gen is None:
        add("REPORT_INDEX_GENERATED_AT_INVALID")
    elif (gen - now).total_seconds() > future_skew_s:
        add("REPORT_INDEX_GENERATED_AT_IN_FUTURE")
    rows = doc["reports"]
    stats["entries"] = len(rows)
    if "reports_listed" in doc and (not _count(doc["reports_listed"]) or doc["reports_listed"] != len(rows)):
        add("REPORT_INDEX_COUNT_MISMATCH")
    if "total_reports" in doc and (not _count(doc["total_reports"]) or doc["total_reports"] < len(rows)):
        add("REPORT_INDEX_TOTAL_INCONSISTENT")
    shipped_months = {p.parent.relative_to(payload / "reports").as_posix() for p in (payload / "reports").rglob("*.html")} if (payload / "reports").is_dir() else set()
    seen: set = set()
    withheld = 0
    for r in rows:
        rid = r.get("id") if isinstance(r, dict) else None
        if not isinstance(rid, str) or not rid.strip():
            add("REPORT_INDEX_ENTRY_ID_INVALID")
            continue
        if rid in seen:
            add("REPORT_INDEX_DUPLICATE_ID")
        seen.add(rid)
        if resolvable_ids is not None and rid.removesuffix(".html") not in resolvable_ids:
            withheld += 1
        path = r.get("path")
        m = _ENTRY_PATH.match(path) if isinstance(path, str) else None
        if "path" in r and (m is None or m.group(3) != rid.removesuffix(".html")):
            add("REPORT_INDEX_ENTRY_INCONSISTENT")
            continue
        if isinstance(r.get("url"), str) and isinstance(path, str) and not r["url"].endswith(path):
            add("REPORT_INDEX_ENTRY_INCONSISTENT")
        if m is not None and isinstance(r.get("year_month"), str) and r["year_month"] != f"{m.group(1)}-{m.group(2)}":
            add("REPORT_INDEX_ENTRY_INCONSISTENT")
        if m is None:
            stats["external_references"] += 1
            continue
        month = f"{m.group(1)}/{m.group(2)}"
        if month not in shipped_months:
            stats["external_references"] += 1                                 # already in R2 from an earlier generation: unprovable offline, counted, not assumed
            continue
        stats["shipped_month_entries"] += 1
        f = payload / path.lstrip("/")
        if not f.is_file():
            add("REPORT_INDEX_MISSING_REFERENCED_REPORT")
        elif "file_size" in r and (not _count(r["file_size"]) or r["file_size"] != f.stat().st_size):
            add("REPORT_INDEX_FILE_SIZE_MISMATCH")
        else:
            stats["verified_in_candidate"] += 1
    if resolvable_ids is not None:
        stats["would_be_withheld_by_worker"] = withheld               # entries whose advisory is not in any served feed: the Worker's catalog withholds them (disclosed, not hidden)
    return {"codes": codes, "stats": stats}


def candidate_surfaces(candidate_dir: Path, manifest: Dict[str, Any], now: datetime, *, gate_limits: Optional[Dict[str, Any]] = None,
                       contract: Optional[R.Contract] = None, surface_skew_s: float = SURFACE_SKEW_S, index_skew_s: float = INDEX_SKEW_S) -> Dict[str, Any]:
    """Judge the candidate's own payload (``manifest`` must already be verified against it). Never raises for bad content: every problem becomes a reason code."""
    payload = Path(candidate_dir) / C.PAYLOAD
    listing = {f["path"]: f for f in manifest.get("files", []) if isinstance(f, dict)}
    codes: Dict[str, int] = {}
    out: Dict[str, Any] = {"schema": SCHEMA, "ok": False, "reasons": [], "checks": {}, "report_index": {"present": False}, "generation": {}, "serving": {}}

    def add(code: str, n: int = 1) -> None:
        codes[code] = codes.get(code, 0) + n

    def load(rel: str) -> Any:
        f = payload / rel
        if rel not in listing or not f.is_file():
            return None
        try:
            return strict_load(f)
        except (OSError, ValueError):
            add("SURFACE_UNREADABLE")
            return None

    paths = {r: p for r, p in DEFAULT_SERVING_PATHS.items() if r in _SERVED}
    docs = {r: d for r, d in ((r, load(p)) for r, p in paths.items()) if d is not None}
    canonical = load(CANONICAL_PATH)
    if "latest" not in docs:
        add("SURFACE_CANONICAL_OBJECT_MISSING")
    if canonical is None:
        add("SURFACE_CANONICAL_FEED_MISSING")                                   # without it membership cannot be proven: absence of evidence is a denial
    serving_ok = None
    if "latest" in docs and canonical is not None:
        try:
            ct = contract or R.load_contract(GG.PACKAGE_ROOT)
            expected = {r: listing[paths[r]]["sha256"] for r in docs}
            expected["canonical"] = listing[CANONICAL_PATH]["sha256"]
            observed = {r: sha256_file(payload / paths[r]) for r in docs}
            observed["canonical"] = sha256_file(payload / CANONICAL_PATH)
            rep = SV.verify_serving(canonical, docs, contract=ct, now=now, expected_sha256=expected, observed_sha256=observed, max_skew_s=surface_skew_s)
            serving_ok = not rep["reject_codes"]
            out["serving"] = {"verdict": rep["verdict"], "reject_codes": rep["reject_codes"], "surfaces": [{"name": s["name"], "records": s["records"], "ok": s["ok"],
                                                                                                        "reason_counts": s["reason_counts"]} for s in rep["surfaces"]],
                              "generated_at_span_s": rep["generation"]["generated_at_span_s"], "canonical_records": rep["canonical_records"]}
            for c in rep["reject_codes"]:
                add("SURFACE_" + c)
        except (R.ReconcileError, OSError, ValueError, KeyError) as exc:
            add("SURFACE_UNEVALUATED")
            out["serving"] = {"error": type(exc).__name__}
    out["checks"]["cross_surface_consistency"] = "PASS" if serving_ok else ("FAIL" if serving_ok is False else "NOT_VERIFIED")

    # generation pointers: sealed stamp <-> canonical object <-> report index
    latest_gen = parse_iso((docs.get("latest") or {}).get("generated_at")) if isinstance(docs.get("latest"), dict) else None
    stamp = parse_iso((manifest.get("payload") or {}).get("generated_at"))
    gp: Dict[str, Any] = {"stamp_vs_latest_s": None, "index_vs_latest_s": None}
    if latest_gen is None or stamp is None:
        add("GENERATION_POINTER_UNBOUND")
    else:
        gp["stamp_vs_latest_s"] = abs((stamp - latest_gen).total_seconds())
        if gp["stamp_vs_latest_s"] > surface_skew_s:
            add("GENERATION_POINTER_MISMATCH")
    index_doc = load(REPORT_INDEX_PATH)
    if index_doc is not None:
        fs = float(((gate_limits or {}).get("max_future_skew_hours") or 3) * 3600)
        resolvable = set()
        for r, d in docs.items():
            for row in R.items_of(d, r) if isinstance(d, (dict, list)) else []:
                k = R.advisory_key(row)
                if k:
                    resolvable.add(k)
        res = check_report_index(index_doc, payload, now=now, resolvable_ids=resolvable, future_skew_s=fs)
        for c, n in res["codes"].items():
            add(c, n)
        out["report_index"] = {"present": True, **res["stats"], "reason_counts": dict(sorted(res["codes"].items()))}
        idx_gen = parse_iso(index_doc.get("generated_at")) if isinstance(index_doc, dict) else None
        if idx_gen is not None and latest_gen is not None:
            gp["index_vs_latest_s"] = abs((idx_gen - latest_gen).total_seconds())
            if gp["index_vs_latest_s"] > index_skew_s:
                add("GENERATION_POINTER_INDEX_MISMATCH")
        out["checks"]["report_index"] = "PASS" if not any(c.startswith(("REPORT_INDEX", "GENERATION_POINTER_INDEX")) for c in codes) else "FAIL"
    else:
        ships_reports = any(k.startswith("reports/") and k.endswith(".html") for k in listing)
        if REPORT_INDEX_PATH not in listing and ships_reports:
            add("REPORT_INDEX_MISSING")                                  # reports exist in this generation but no catalog lists them: customers could never reach them
        out["checks"]["report_index"] = "ABSENT" if REPORT_INDEX_PATH not in listing and not ships_reports else "FAIL"
    out["checks"]["generation_pointers"] = "PASS" if not any(c.startswith("GENERATION_POINTER") for c in codes) else "FAIL"
    out["generation"] = {**gp, "surface_skew_s": surface_skew_s, "index_skew_s": index_skew_s}
    out["reasons"] = [c for c in sorted(codes) if _SAFE.match(c)]
    out["reason_counts"] = dict(sorted(codes.items()))
    out["ok"] = not out["reasons"]
    return out
