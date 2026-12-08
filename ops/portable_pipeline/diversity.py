"""Source-diversity measurement, gating and backlog-admission shaping.

Thresholds are NOT redefined here: they are read (by ``ast``, without importing) from ``scripts/source_diversity_enforcer.py``,
the existing single source of truth, so a threshold change there applies here with no second edit. This module adds two
things that script does not provide: a pure evaluation usable before a candidate exists, and ``shape_backlog`` so a recovered
NVD backlog (hundreds of CVEs) cannot push one source past the dominance limit.
"""
from __future__ import annotations

import ast
import math
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Tuple

FALLBACK = {"MAX_DOMINANCE_PCT": 50.0, "WARN_DOMINANCE_PCT": 45.0, "MIN_ENTROPY": 2.0, "WARN_ENTROPY": 3.0,
            "MIN_SOURCES": 10, "WARN_SOURCES": 15, "MAX_SYNTHETIC_PCT": 10.0, "FLOOD_THRESHOLD": 100}
SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def load_thresholds(repo_root: Path) -> Dict[str, Any]:
    out: Dict[str, Any] = dict(FALLBACK)
    out["_origin"] = "fallback"
    path = Path(repo_root) / "scripts" / "source_diversity_enforcer.py"
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (OSError, SyntaxError):
        return out
    found = 0
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            name = node.targets[0].id
            if name in FALLBACK and isinstance(node.value, ast.Constant) and isinstance(node.value.value, (int, float)) \
                    and not isinstance(node.value.value, bool):
                out[name] = node.value.value
                found += 1
    if found == len(FALLBACK):
        out["_origin"] = "scripts/source_diversity_enforcer.py"
    return out


def extract_domain(url: str) -> str:
    """Mirror of ``scripts/source_diversity_enforcer.extract_domain`` (parity-tested)."""
    if not url:
        return "unknown"
    m = re.search(r"https?://([^/?\s]+)", url)
    if m:
        return re.sub(r"^www\.", "", m.group(1).lower())
    return url[:50] if url else "unknown"


def source_of(item: Dict[str, Any]) -> str:
    """Same source identity the enforcer uses: domain of source -> source_url -> link."""
    return extract_domain(item.get("source", "") or item.get("source_url", "") or item.get("link", "") or "")


def metrics(items: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    c = Counter(source_of(i) for i in items)
    total = sum(c.values())
    shares = {k: round(100.0 * v / total, 2) for k, v in c.items()} if total else {}
    entropy = -sum((v / total) * math.log2(v / total) for v in c.values()) if total else 0.0
    top = max(c, key=c.get) if c else ""
    return {"total": total, "unique_sources": len(c), "by_source": dict(sorted(c.items())), "share_pct": dict(sorted(shares.items())),
            "dominant_source": top, "max_share_pct": shares.get(top, 0.0), "entropy_bits": round(entropy, 3)}


def _violations(m: Dict[str, Any], th: Dict[str, Any]) -> Tuple[List[Tuple[str, str]], List[str]]:
    """((kind, message) violations, warnings). ``kind`` is one of no_items / dominance / entropy / sources."""
    violations: List[Tuple[str, str]] = []
    warnings: List[str] = []
    if m["total"] == 0:
        violations.append(("no_items", "no items"))
        return violations, warnings
    if m["max_share_pct"] > th["MAX_DOMINANCE_PCT"]:
        violations.append(("dominance", f"source {m['dominant_source']} holds {m['max_share_pct']}% (max {th['MAX_DOMINANCE_PCT']}%)"))
    elif m["max_share_pct"] > th["WARN_DOMINANCE_PCT"]:
        warnings.append(f"source {m['dominant_source']} holds {m['max_share_pct']}% (warn {th['WARN_DOMINANCE_PCT']}%)")
    if m["entropy_bits"] < th["MIN_ENTROPY"]:
        violations.append(("entropy", f"entropy {m['entropy_bits']} bits below {th['MIN_ENTROPY']}"))
    elif m["entropy_bits"] < th["WARN_ENTROPY"]:
        warnings.append(f"entropy {m['entropy_bits']} bits below target {th['WARN_ENTROPY']}")
    if m["unique_sources"] < th["MIN_SOURCES"]:
        violations.append(("sources", f"{m['unique_sources']} sources (min {th['MIN_SOURCES']})"))
    elif m["unique_sources"] < th["WARN_SOURCES"]:
        warnings.append(f"{m['unique_sources']} sources (target {th['WARN_SOURCES']})")
    return violations, warnings


def evaluate(items: List[Dict[str, Any]], th: Dict[str, Any]) -> Dict[str, Any]:
    m = metrics(items)
    violations, warnings = _violations(m, th)
    return {"status": "FAIL" if violations else ("WARN" if warnings else "PASS"), "violations": [msg for _k, msg in violations], "warnings": warnings,
            "metrics": m, "thresholds_origin": th.get("_origin", "")}


# "Not worse" per violation kind: dominance must not rise, entropy and the source count must not fall.
_NOT_WORSE = {"dominance": lambda b, a: a["max_share_pct"] <= b["max_share_pct"],
              "entropy": lambda b, a: a["entropy_bits"] >= b["entropy_bits"],
              "sources": lambda b, a: a["unique_sources"] >= b["unique_sources"]}


def assess(before_items: List[Dict[str, Any]], after_items: List[Dict[str, Any]], th: Dict[str, Any]) -> Dict[str, Any]:
    """Ratchet for ACCUMULATED state: a run may not make diversity worse, and a state that is already out of bounds may not be created cold.

    ``gate`` is PASS / WARN (as ``evaluate``), HEALING (every violation was already present in the prior state and this run did not worsen it:
    the state is converging, never published on this evidence alone) or BLOCK (a violation that is new, worse, or on an empty prior state).
    Blocking an inherited violation that a run is improving would freeze the state in place, because a blocked run commits nothing."""
    after = evaluate(after_items, th)
    before_m = metrics(before_items)
    kinds, _ = _violations(after["metrics"], th)
    inherited, blocking = [], []
    if before_m["total"] > 0:
        before_kinds = {k for k, _m in _violations(before_m, th)[0]}
        for kind, msg in kinds:
            ok = kind in _NOT_WORSE and kind in before_kinds and _NOT_WORSE[kind](before_m, after["metrics"])
            (inherited if ok else blocking).append(msg)
    else:
        blocking = [msg for _k, msg in kinds]
    gate = "BLOCK" if blocking else ("HEALING" if inherited else after["status"])
    out = dict(after)
    out.update(gate=gate, blocking_violations=blocking, inherited_violations=inherited, before=before_m if before_m["total"] else None)
    return out


def evaluate_manifest_file(path: Path, th: Dict[str, Any]) -> Dict[str, Any]:
    """Diversity of a manifest FILE as the enforcer reads it (``{"advisories": [...]}``; a bare list is accepted). NOT_EVALUATED if unreadable."""
    import json
    try:
        doc = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"status": "NOT_EVALUATED", "reason": "MANIFEST_MISSING_OR_UNREADABLE"}
    items = doc if isinstance(doc, list) else (doc.get("advisories") if isinstance(doc, dict) else None)
    if not isinstance(items, list):
        return {"status": "NOT_EVALUATED", "reason": "MANIFEST_SHAPE_UNRECOGNISED"}
    return evaluate([i for i in items if isinstance(i, dict)], th)


def _prio(item: Dict[str, Any]) -> Tuple[int, str, str]:
    # most severe first, then newest first (negated by inverting the string order), then id for determinism
    pub = str(item.get("published_at") or "")
    return (SEV_RANK.get(str(item.get("severity") or "").upper(), 4), "".join(chr(0x10FFFF - ord(ch)) for ch in pub), str(item.get("id") or ""))


def shape_backlog(base_items: List[Dict[str, Any]], backlog: List[Dict[str, Any]], source: str, target_pct: float,
                  per_run_cap: int) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    """Choose how many backlog items of ``source`` to admit now so its share stays at or under ``target_pct``.

    With B other items, b of ``source`` already present and A admitted: (b + A) / (B + b + A) <= t  =>  A <= (t*(B+b) - b) / (1-t).
    Returns (admit, defer, info). Deferred items stay in the segment store and are offered again next run (newest-first,
    most severe first), so recovery of the checkpoint is not slowed by publication shaping.
    """
    t = max(0.01, min(0.99, target_pct / 100.0))
    b = sum(1 for i in base_items if source_of(i) == source)
    other = len(base_items) - b
    room = max(0, int((t * (other + b) - b) / (1.0 - t))) if (other + b) else 0
    allowed = min(per_run_cap, room)
    ordered = sorted(backlog, key=_prio)
    admit, defer = ordered[:allowed], ordered[allowed:]
    return admit, defer, {"source": source, "base_items": len(base_items), "source_in_base": b, "room_by_dominance": room,
                          "per_run_cap": per_run_cap, "admitted": len(admit), "deferred": len(defer), "target_pct": target_pct}
