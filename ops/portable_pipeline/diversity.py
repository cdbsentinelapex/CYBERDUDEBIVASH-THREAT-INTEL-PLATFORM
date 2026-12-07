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


def evaluate(items: List[Dict[str, Any]], th: Dict[str, Any]) -> Dict[str, Any]:
    m = metrics(items)
    violations: List[str] = []
    warnings: List[str] = []
    if m["total"] == 0:
        violations.append("no items")
    else:
        if m["max_share_pct"] > th["MAX_DOMINANCE_PCT"]:
            violations.append(f"source {m['dominant_source']} holds {m['max_share_pct']}% (max {th['MAX_DOMINANCE_PCT']}%)")
        elif m["max_share_pct"] > th["WARN_DOMINANCE_PCT"]:
            warnings.append(f"source {m['dominant_source']} holds {m['max_share_pct']}% (warn {th['WARN_DOMINANCE_PCT']}%)")
        if m["entropy_bits"] < th["MIN_ENTROPY"]:
            violations.append(f"entropy {m['entropy_bits']} bits below {th['MIN_ENTROPY']}")
        elif m["entropy_bits"] < th["WARN_ENTROPY"]:
            warnings.append(f"entropy {m['entropy_bits']} bits below target {th['WARN_ENTROPY']}")
        if m["unique_sources"] < th["MIN_SOURCES"]:
            violations.append(f"{m['unique_sources']} sources (min {th['MIN_SOURCES']})")
        elif m["unique_sources"] < th["WARN_SOURCES"]:
            warnings.append(f"{m['unique_sources']} sources (target {th['WARN_SOURCES']})")
    return {"status": "FAIL" if violations else ("WARN" if warnings else "PASS"), "violations": violations, "warnings": warnings,
            "metrics": m, "thresholds_origin": th.get("_origin", "")}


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
