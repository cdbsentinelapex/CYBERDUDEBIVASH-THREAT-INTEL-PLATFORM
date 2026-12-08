"""P0-B3: read-only publication-eligibility funnel (10 stages) with candidate-vs-archive diversity and an exact deficit.

This module defines NO policy. Every decision is delegated to the workspace's own implementations (single source of truth):

* mandatory provenance fields .... scripts/sentinel_apex_mandate_enforcer.REQUIRED_PROVENANCE_FIELDS (read by ``ast`` via agent.p0_provenance_upgrade)
* CVE lifecycle .................. scripts/p0_r35_feed_prewrite_guard._is_rejected_cve
* classification / redistribution  scripts/tlp_policy.publication_decision
* final guard (M1/M3/M4/M8-M11) .. scripts/p0_r35_feed_prewrite_guard.assert_publishable and select_publishable (reconciled below)
* diversity thresholds ........... scripts/source_diversity_enforcer (read by ``ast``, ``diversity.load_thresholds``)

Stage 3 is "mandatory provenance PRESENT and STRUCTURALLY VALID". Authenticity of a captured digest or timestamp is established at capture time
(agent.p0_r39_evidence); it cannot be re-proven from a stored record, so this stage never claims more than structure.

The funnel is cumulative: a record counts at stage N only if it passed every stage before N. ``independent`` counts show each condition on its own.
Freshness (stage 6) uses an explicit, recorded ``record_freshness_hours`` parameter - no per-record platform rule exists to read, so the window is
declared in the output rather than silently invented. Manifest generation freshness (6 h) and catalogue freshness (24 h) are reported separately
and are never relaxed here. Nothing is written except the optional report, nothing is fetched and no record is ever altered.
"""
from __future__ import annotations

import math
import re
from collections import Counter, OrderedDict
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from . import diversity
from .util import iso

SCHEMA = "cdb_publication_eligibility_funnel/1"
DEFAULT_RECORD_FRESHNESS_HOURS = 72.0          # the portable collector's deferral expiry: records older than this are not admitted as current
FUTURE_SKEW = timedelta(minutes=5)
PUBLIC_FEED_CAP = 500                          # run_pipeline / p0_r44 publish at most this many records
SAMPLE_IDS = 5

STAGES: Tuple[Tuple[int, str, str], ...] = (
    (1, "raw_acquired", "Raw records acquired (inventory held)"),
    (2, "normalized", "Successfully normalized"),
    (3, "genuine_mandatory_provenance", "Mandatory provenance present and structurally valid"),
    (4, "lifecycle", "Passing CVE lifecycle checks"),
    (5, "classification", "Passing classification / redistribution policy"),
    (6, "freshness", "Satisfying the applicable record freshness window"),
    (7, "final_publication_guard", "Passing the final publication guard"),
    (8, "included_in_current_intelligence", "Included in the current public intelligence feed"),
    (9, "referenced_by_reports", "Referenced by generated reports"),
    (10, "withheld_by_exact_reason", "Withheld, classified by exact reason"),
)

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_EXPLICIT_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)$")
_PLACEHOLDER_NAMES = {"", "unknown", "n/a", "na", "none", "null", "nil", "tbd", "todo", "test", "placeholder", "example", "-", "?"}
_MANDATES = (1, 3, 4, 8, 9, 10, 11)


def _utc(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not _EXPLICIT_UTC.match(value):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _published(value: Any) -> Optional[datetime]:
    """Original publication instant of an inventory record (a zone-less stamp was recorded as UTC by the ingestor)."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        d = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return d.replace(tzinfo=timezone.utc) if d.tzinfo is None else d.astimezone(timezone.utc)


def normalization_defects(rec: Dict[str, Any]) -> List[str]:
    """Shape every record built by the ingestor's ``_normalize_item`` has: identity, title, source link and a parseable publication time."""
    out = [f"NOT_NORMALIZED:{k}" for k in ("id", "stix_id", "title", "source_url") if not (isinstance(rec.get(k), str) and rec[k].strip())]
    if _published(rec.get("published_at")) is None:
        out.append("NOT_NORMALIZED:published_at")
    return out


def provenance_defects(rec: Dict[str, Any], required: Sequence[str]) -> List[str]:
    """``PROVENANCE_MISSING:<field>`` for every falsy mandatory field (the M3 test), ``PROVENANCE_INVALID:<field>`` for present-but-malformed values."""
    out = [f"PROVENANCE_MISSING:{f}" for f in required if not rec.get(f)]
    bad: List[str] = []
    url = rec.get("source_url")
    if url and not (isinstance(url, str) and re.match(r"^https?://[^/\s]+", url)):
        bad.append("source_url")
    name = rec.get("source_name")
    if name and (not isinstance(name, str) or name.strip().lower() in _PLACEHOLDER_NAMES):
        bad.append("source_name")
    retrieved, publication = _utc(rec.get("retrieval_timestamp")), _utc(rec.get("publication_timestamp"))
    if rec.get("retrieval_timestamp") and retrieved is None:
        bad.append("retrieval_timestamp")
    if rec.get("publication_timestamp") and publication is None:
        bad.append("publication_timestamp")
    if retrieved and publication and publication > retrieved + FUTURE_SKEW:
        bad.append("publication_timestamp")            # published after it was retrieved: impossible for a genuine capture
    digest = rec.get("content_hash")
    if digest and not (isinstance(digest, str) and _HEX64.match(digest)):
        bad.append("content_hash")
    trust = rec.get("trust_score")
    if trust and (isinstance(trust, bool) or not isinstance(trust, (int, float)) or not math.isfinite(trust) or not 0 < trust <= 10):
        bad.append("trust_score")
    count = rec.get("evidence_count")
    if count and (isinstance(count, bool) or not isinstance(count, int) or count < 1):
        bad.append("evidence_count")
    return out + [f"PROVENANCE_INVALID:{f}" for f in sorted(set(bad))]


class Engines:
    """The workspace's own decision functions, injected so tests can supply the real ones from a checkout.

    ``guard`` is the loaded ``p0_r35_feed_prewrite_guard`` module: its own namespace carries the mandate checks, the TLP policy functions and the lifecycle
    test, so exactly ONE copy of each is ever consulted. ``required`` is the mandate enforcer's REQUIRED_PROVENANCE_FIELDS."""

    def __init__(self, guard: Any, required: Sequence[str]):
        self.guard, self.required, self._policy = guard, tuple(required), None

    @classmethod
    def from_repo(cls, repo_root) -> "Engines":
        """Load the guard (and through it the enforcer and TLP policy) from the sealed workspace."""
        import importlib
        import sys
        from pathlib import Path
        from .loader import load_script
        scripts = str(Path(repo_root) / "scripts")
        if scripts not in sys.path:
            sys.path.insert(0, scripts)                      # the guard imports its siblings by bare name
        guard = load_script(Path(repo_root), "p0_r35_feed_prewrite_guard", "cdb_funnel_guard")
        enforcer = importlib.import_module("sentinel_apex_mandate_enforcer")
        return cls(guard, enforcer.REQUIRED_PROVENANCE_FIELDS)

    # -- the single-record decisions, all delegated
    def rejected_cve(self, rec) -> bool:
        return bool(self.guard._is_rejected_cve(rec))

    def classification(self, rec) -> Dict[str, Any]:
        if self._policy is None:
            self._policy = self.guard.load_policy()
        return self.guard.publication_decision(rec, self._policy)

    def failed_mandates(self, rec) -> List[str]:
        out = []
        for n in _MANDATES:
            check = getattr(self.guard, f"check_mandate_{n}", None)
            if check is not None and check([rec]):
                out.append(f"MANDATE_M{n}")
        return out

    def production_decision(self, rec) -> Tuple[bool, str, str]:
        """(eligible, reason_code, reason) exactly as ``select_publishable`` returns it for this one record."""
        eligible, held = self.guard.select_publishable([rec], limit=1)
        return (True, "OK", "") if eligible else (False, held[0]["reason_code"], held[0]["reason"])


class Verdict:
    __slots__ = ("stage", "conditions", "prod_ok", "prod_code", "prod_reason", "source", "published", "stage_pass")

    def __init__(self):
        self.stage, self.conditions, self.prod_ok, self.prod_code, self.prod_reason = 1, [], True, "OK", ""
        self.source, self.published, self.stage_pass = "unknown", None, {}


def evaluate_record(rec: Any, eng: Engines, now: datetime, fresh_hours: float) -> Verdict:
    v = Verdict()
    if not isinstance(rec, dict):
        v.conditions, v.stage_pass = ["NOT_A_RECORD"], {n: False for n in range(2, 8)}
        v.prod_ok, v.prod_code, v.prod_reason = False, "NOT_A_RECORD", "inventory entry is not an object"
        return v
    v.source = diversity.source_of(rec)
    v.published = _published(rec.get("published_at"))
    norm = normalization_defects(rec)
    prov = provenance_defects(rec, eng.required)
    life = ["CVE_LIFECYCLE_REJECTED"] if eng.rejected_cve(rec) else []
    cls = eng.classification(rec)
    clsd = [] if cls["allowed"] else [cls["reason_code"]]
    fresh: List[str] = []
    if v.published is None:
        fresh = ["FRESHNESS_UNEVALUABLE:published_at"]
    elif v.published > now + FUTURE_SKEW:
        fresh = ["FUTURE_DATED"]
    elif now - v.published > timedelta(hours=fresh_hours):
        fresh = ["STALE"]
    v.prod_ok, v.prod_code, v.prod_reason = eng.production_decision(rec)
    guard = [] if v.prod_ok else eng.failed_mandates(rec)
    v.stage_pass = {2: not norm, 3: not prov, 4: not life, 5: not clsd, 6: not fresh, 7: not guard}
    v.conditions = norm + prov + life + clsd + fresh + guard
    alive = True
    for stage, passed in v.stage_pass.items():
        alive = alive and passed
        if alive:
            v.stage = stage
    if v.stage == 7 and not v.prod_ok:                         # the guard disagrees with the per-condition view: surface it, never hide it
        v.stage_pass[7] = False
        v.stage = min(v.stage, 6)
        v.conditions.append(f"GUARD:{v.prod_code}")
    return v


def _ids(doc: Any, key: str = "id") -> Optional[set]:
    if doc is None:
        return None
    rows = doc if isinstance(doc, list) else next((doc[k] for k in ("reports", "advisories", "entries", "items", "data") if isinstance(doc, dict) and isinstance(doc.get(k), list)), None)
    if rows is None:
        return None
    return {r.get(key) for r in rows if isinstance(r, dict) and isinstance(r.get(key), str)}


def _doc_rows(doc: Any) -> Optional[List[Dict[str, Any]]]:
    if isinstance(doc, list):
        return [r for r in doc if isinstance(r, dict)]
    if isinstance(doc, dict):
        for k in ("advisories", "entries", "items", "data"):
            if isinstance(doc.get(k), list):
                return [r for r in doc[k] if isinstance(r, dict)]
    return None


def _additional_for_dominance(count_dominant: int, total_other: int, max_pct: float) -> int:
    """Records from OTHER sources needed so the dominant source's share is at most ``max_pct``."""
    need = math.ceil(count_dominant * (100.0 - max_pct) / max_pct) - total_other
    return max(0, need)


def _deficit(th: Dict[str, Any], gate: Dict[str, Any]) -> Dict[str, Any]:
    m = gate["metrics"]
    items: List[str] = []
    shortfall: Dict[str, Any] = {}
    if m["total"] == 0:
        items.append("no publication-eligible records exist (funnel stage 7 is empty)")
        shortfall["candidate_records"] = f"at least 1 genuinely eligible record from at least {int(th['MIN_SOURCES'])} distinct sources"
    else:
        if m["unique_sources"] < th["MIN_SOURCES"]:
            shortfall["additional_sources"] = int(th["MIN_SOURCES"]) - m["unique_sources"]
            items.append(f"{m['unique_sources']} distinct source(s) among eligible records; the policy minimum is {int(th['MIN_SOURCES'])}")
        if m["max_share_pct"] > th["MAX_DOMINANCE_PCT"]:
            dom = m["dominant_source"]
            d = m["by_source"][dom]
            need = _additional_for_dominance(d, m["total"] - d, th["MAX_DOMINANCE_PCT"])
            shortfall["additional_non_dominant_records"] = need
            items.append(f"{dom} holds {m['max_share_pct']}% of eligible records (maximum {th['MAX_DOMINANCE_PCT']}%): "
                         f"{need} more eligible record(s) from other sources are required (counts: dominant {d}, others {m['total'] - d})")
        if m["entropy_bits"] < th["MIN_ENTROPY"]:
            shortfall["entropy_bits_gap"] = round(th["MIN_ENTROPY"] - m["entropy_bits"], 3)
            items.append(f"source entropy {m['entropy_bits']} bits is below the {th['MIN_ENTROPY']}-bit minimum")
    return {"sufficient": not items, "items": items, "shortfall": shortfall}


def build_funnel(records: Iterable[Any], eng: Engines, *, now: datetime, thresholds: Dict[str, Any],
                 record_freshness_hours: float = DEFAULT_RECORD_FRESHNESS_HOURS, public_feed: Optional[List[Dict[str, Any]]] = None,
                 report_ids: Optional[set] = None, raw_acquired_this_run: Optional[Dict[str, int]] = None,
                 public_cap: int = PUBLIC_FEED_CAP, inputs: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Evaluate every inventory record once and assemble the machine-readable funnel. Pure with respect to ``records``."""
    recs = list(records)
    verdicts = [(r, evaluate_record(r, eng, now, record_freshness_hours)) for r in recs]
    n = len(verdicts)
    feed_ids = _ids(public_feed) if public_feed is not None else None
    cum = {s: sum(1 for _r, v in verdicts if v.stage >= s) for s in range(2, 8)}
    indep = {s: sum(1 for _r, v in verdicts if v.stage_pass.get(s)) for s in range(2, 8)}
    passing = [r for r, v in verdicts if v.stage >= 7]
    in_feed = [r for r in passing if feed_ids is not None and r.get("id") in feed_ids]
    stage8 = len(in_feed) if feed_ids is not None else None
    base9 = in_feed if feed_ids is not None else passing
    stage9 = sum(1 for r in base9 if r.get("id") in report_ids) if report_ids is not None else None
    stages = [{"stage": 1, "name": STAGES[0][1], "title": STAGES[0][2], "count": n, "dropped_here": 0}]
    prev = n
    for s in range(2, 8):
        stages.append({"stage": s, "name": STAGES[s - 1][1], "title": STAGES[s - 1][2], "count": cum[s], "independent_pass_count": indep[s],
                       "dropped_here": prev - cum[s]})
        prev = cum[s]
    stages.append({"stage": 8, "name": STAGES[7][1], "title": STAGES[7][2], "count": stage8, "dropped_here": (prev - stage8) if stage8 is not None else None,
                   "status": "EVALUATED" if stage8 is not None else "NOT_EVALUATED:no_public_feed_supplied",
                   "note": f"records passing stage 7 but absent from the supplied feed (cap {public_cap}, later quality filtering)" if stage8 is not None else ""})
    stages.append({"stage": 9, "name": STAGES[8][1], "title": STAGES[8][2], "count": stage9,
                   "status": "EVALUATED" if stage9 is not None else "NOT_EVALUATED:no_report_catalogue_supplied",
                   "basis": ("stage 8" if feed_ids is not None else "stage 7") if stage9 is not None else ""})
    withheld = [(r, v) for r, v in verdicts if v.stage < 7]
    first_failed = Counter(STAGES[v.stage][1] for _r, v in withheld)       # v.stage = last stage passed, so STAGES[v.stage] is the stage that stopped it
    prod_reason = Counter(v.prod_code for r, v in verdicts if not v.prod_ok)
    cond = Counter(c for _r, v in withheld for c in v.conditions)
    samples: Dict[str, List[str]] = {}
    for r, v in withheld:
        for c in set(v.conditions):
            bucket = samples.setdefault(c, [])
            if len(bucket) < SAMPLE_IDS and isinstance(r, dict):
                bucket.append(str(r.get("id") or "?")[:80])
    prod_eligible = [r for r, v in verdicts if v.prod_ok]
    eligible_but_not_stage7 = sum(1 for _r, v in verdicts if v.prod_ok and v.stage < 7)
    arch = diversity.evaluate([r for r in recs if isinstance(r, dict)], thresholds)
    cand = diversity.evaluate(passing, thresholds)
    feed_div = diversity.evaluate([r for r in (public_feed or []) if isinstance(r, dict)], thresholds) if public_feed is not None else None
    per_source: "OrderedDict[str, Dict[str, int]]" = OrderedDict()
    for r, v in sorted(verdicts, key=lambda rv: rv[1].source):
        row = per_source.setdefault(v.source, {"raw": 0, "normalized": 0, "provenance": 0, "lifecycle": 0, "classification": 0, "freshness": 0, "guard": 0})
        row["raw"] += 1
        for key, s in (("normalized", 2), ("provenance", 3), ("lifecycle", 4), ("classification", 5), ("freshness", 6), ("guard", 7)):
            row[key] += 1 if v.stage >= s else 0
    pubs = [v.published for _r, v in verdicts if v.published]
    elig_pubs = [v.published for r, v in verdicts if v.stage >= 7 and v.published]
    aged = Counter()
    for p in pubs:
        h = (now - p).total_seconds() / 3600
        aged["future" if h < 0 else "<=6h" if h <= 6 else "<=24h" if h <= 24 else "<=48h" if h <= 48 else "<=72h" if h <= 72 else ">72h"] += 1
    report = {
        "schema": SCHEMA, "generated_at": iso(now), "read_only": True, "inputs": inputs or {},
        "parameters": {"record_freshness_hours": record_freshness_hours, "record_freshness_origin": "declared parameter (no per-record platform rule exists to read); "
                       "generation freshness (6 h) and catalogue freshness (24 h) are separate and are not relaxed here",
                       "public_feed_cap": public_cap, "mandatory_provenance_fields": list(eng.required)},
        "stages": stages,
        "raw_acquired_this_run": raw_acquired_this_run,
        "withheld": {"total": len(withheld), "by_production_reason_code": dict(sorted(prod_reason.items())),
                     "by_first_failed_stage": dict(sorted(first_failed.items())), "by_condition": dict(sorted(cond.items())),
                     "sample_ids": {k: samples[k] for k in sorted(samples)}},
        "reconciliation": {"production_eligible": len(prod_eligible), "funnel_stage7": cum[7],
                           "production_eligible_but_not_in_stage7": eligible_but_not_stage7,
                           "explanation": "production_eligible applies the guard exactly as select_publishable does; stage 7 additionally requires structurally valid "
                                          "provenance and the declared freshness window, so it can only be smaller"},
        "diversity": {"thresholds": {k: v for k, v in thresholds.items()}, "archival_inventory": arch, "publication_candidates": cand, "current_public_feed": feed_div,
                      "note": "publication-candidate diversity is judged on stage-7 records only; archival diversity says nothing about what may be published"},
        "freshness": {"now": iso(now), "newest_published_at": iso(max(pubs)) if pubs else None,
                      "newest_eligible_published_at": iso(max(elig_pubs)) if elig_pubs else None, "age_distribution": dict(sorted(aged.items())),
                      "eligible_in_last_6h": sum(1 for p in elig_pubs if timedelta(0) <= now - p <= timedelta(hours=6)),
                      "eligible_in_last_24h": sum(1 for p in elig_pubs if timedelta(0) <= now - p <= timedelta(hours=24))},
        "by_source": {k: dict(v) for k, v in per_source.items()},
        "deficit": _deficit(thresholds, cand),
    }
    return report


def build_from_documents(manifest_doc: Any, eng: Engines, *, now: datetime, thresholds: Dict[str, Any], feed_doc: Any = None, catalog_doc: Any = None,
                         collect_doc: Any = None, **kw: Any) -> Dict[str, Any]:
    rows = _doc_rows(manifest_doc)
    if rows is None and not isinstance(manifest_doc, list):
        raise ValueError("manifest is neither a list of records nor an object carrying advisories/entries/items/data")
    inventory = manifest_doc if isinstance(manifest_doc, list) else rows
    feed_rows = _doc_rows(feed_doc) if feed_doc is not None else None
    if feed_doc is not None and feed_rows is None:
        raise ValueError("public feed is not a list of records")
    report_ids = _ids(catalog_doc) if catalog_doc is not None else None
    if catalog_doc is not None and report_ids is None:
        raise ValueError("report catalogue carries no reports array")
    raw_run = None
    if isinstance(collect_doc, dict) and isinstance(collect_doc.get("sources"), dict):
        raw_run = {k: int(v.get("items", 0) or 0) for k, v in sorted(collect_doc["sources"].items()) if isinstance(v, dict)}
    return build_funnel(inventory, eng, now=now, thresholds=thresholds, public_feed=feed_rows, report_ids=report_ids, raw_acquired_this_run=raw_run, **kw)
