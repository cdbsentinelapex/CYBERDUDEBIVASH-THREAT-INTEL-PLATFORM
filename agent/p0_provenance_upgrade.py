"""P0-B2 - identity-bound, fill-missing-only provenance upgrade for manifest entries.

Why this exists. ``true_intel_ingestor._merge_into_manifest`` is append-only and skips an incoming item whose id / stix_id / title is already in
the manifest, so an entry that pre-dates source-native evidence capture can never gain provenance, however fresh the genuine source data is.
Such entries stay withheld by the M3 mandate until the evidence is recovered from the source itself (bounded, targeted re-fetch).

Contract (every rule fails closed; nothing is invented):

* ``observed`` is a record built from a *fresh response from the source*, carrying evidence produced by a source-native capture function
  (for NVD: ``agent.p0_r39_evidence.capture_nvd_api_evidence``). Observed items that do not carry the core evidence are ignored.
* An observed record may upgrade an existing entry only if it IS that entry: same ``feed_source``, ``source_url``, ``id``, ``stix_id``,
  ``title``, ``description``, ``cves``, and the same original publication instant (second resolution). If the source text has since changed the
  identity no longer holds and the entry is left withheld - the digest must attest the content the entry actually displays.
* Existing non-empty values are NEVER overwritten. A different non-empty existing value for any evidence field rejects the whole upgrade
  (no partial application). Only absent/empty fields are filled.
* ``published_at``, ``processed_at``, ``timestamp`` and every other existing field are untouched: historical timestamps are never rebased and
  retrieval / publication / modification / processing times stay distinct.
* Nothing is ever appended: records the manifest does not already contain are counted as ``unmatched`` and dropped.
"""
from __future__ import annotations

import ast
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

CORE_EVIDENCE = ("source_name", "retrieval_timestamp", "publication_timestamp", "content_hash", "evidence_count")
# Fields a source-native capture function may contribute. Everything else on an entry is out of scope for an upgrade.
EVIDENCE_FIELDS = ("source_name", "source_domain", "retrieval_timestamp", "publication_timestamp", "publication_timestamp_basis",
                   "source_modified_timestamp", "content_hash", "content_hash_scope", "evidence_count", "evidence_basis", "trust_score")
IDENTITY_FIELDS = ("feed_source", "source_url", "id", "stix_id", "title", "description")

_ENFORCER = Path(__file__).resolve().parents[1] / "scripts" / "sentinel_apex_mandate_enforcer.py"


def required_provenance_fields(enforcer: Optional[Path] = None) -> Tuple[str, ...]:
    """The mandate's own list, read by ``ast`` (no import, no side effects) so there is exactly one definition of "mandatory provenance"."""
    path = Path(enforcer or _ENFORCER)
    for node in ast.parse(path.read_text(encoding="utf-8")).body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "REQUIRED_PROVENANCE_FIELDS" for t in node.targets):
            value = ast.literal_eval(node.value)
            if isinstance(value, (list, tuple)) and value and all(isinstance(v, str) for v in value):
                return tuple(value)
    raise ValueError("REQUIRED_PROVENANCE_FIELDS not found in the mandate enforcer")


def lacks_mandatory_provenance(entry: Dict[str, Any], required: Optional[Sequence[str]] = None) -> List[str]:
    """Mandatory fields that are falsy on the entry - the exact test mandate M3 applies."""
    fields = tuple(required) if required is not None else required_provenance_fields()
    return [f for f in fields if not entry.get(f)]


def _instant(value: Any) -> Optional[datetime]:
    """Instant used ONLY to compare an entry's own ``published_at`` with the attested publication time (never written anywhere).

    A zone-less ``published_at`` was recorded by the ingestor as UTC; the *attested* value being compared against is what carries the proof."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        d = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    d = d.replace(tzinfo=timezone.utc) if d.tzinfo is None else d.astimezone(timezone.utc)
    return d.replace(microsecond=0)


def upgrade_entry(existing: Dict[str, Any], observed: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
    """Fill the missing evidence of ``existing`` from ``observed``. Returns ``(status, detail)``; ``existing`` changes only for ``"upgraded"``.

    Statuses: ``upgraded`` | ``already_complete`` | ``observed_incomplete`` | ``identity_mismatch`` | ``conflict``."""
    if not all(observed.get(f) for f in CORE_EVIDENCE) or not isinstance(observed.get("evidence_count"), int) or observed["evidence_count"] < 1:
        return "observed_incomplete", {"missing": [f for f in CORE_EVIDENCE if not observed.get(f)]}
    for f in IDENTITY_FIELDS:
        if not existing.get(f) or existing.get(f) != observed.get(f):
            return "identity_mismatch", {"field": f}
    if list(existing.get("cves") or []) != list(observed.get("cves") or []):
        return "identity_mismatch", {"field": "cves"}
    pub, attested = _instant(existing.get("published_at")), _instant(observed.get("publication_timestamp"))
    if pub is None or attested is None or pub != attested:
        return "identity_mismatch", {"field": "published_at"}
    fill: Dict[str, Any] = {}
    for f in EVIDENCE_FIELDS:
        new = observed.get(f)
        if new in (None, "", [], {}):
            continue
        cur = existing.get(f)
        if cur in (None, "", [], {}):
            fill[f] = new
        elif cur != new:
            return "conflict", {"field": f}           # never overwrite, never mix two captures: the whole upgrade is rejected
    if not fill:
        return "already_complete", {}
    existing.update(fill)
    return "upgraded", {"filled": sorted(fill)}


def apply_provenance_upgrades(entries: List[Dict[str, Any]], observed_items: Iterable[Dict[str, Any]],
                              required: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """Upgrade ``entries`` in place from freshly observed source records. Never appends, removes or reorders anything.

    Returns a JSON-serialisable report. ``completed`` counts entries that, after the upgrade, satisfy every mandatory provenance field."""
    fields = tuple(required) if required is not None else required_provenance_fields()
    index: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for e in entries:
        if isinstance(e, dict) and e.get("feed_source") and e.get("id"):
            index.setdefault((str(e["feed_source"]), str(e["id"])), e)
    stats: Dict[str, Any] = {"observed": 0, "matched": 0, "upgraded": 0, "completed": 0, "still_incomplete": 0, "already_complete": 0,
                             "unmatched": 0, "observed_incomplete": 0, "duplicate_observation": 0, "identity_mismatch": {}, "conflict": {},
                             "still_missing": {}}
    seen: set = set()
    for obs in observed_items:
        if not isinstance(obs, dict):
            continue
        stats["observed"] += 1
        key = (str(obs.get("feed_source") or ""), str(obs.get("id") or ""))
        if key in seen:
            stats["duplicate_observation"] += 1          # overlapping windows: the first capture is the one that counts
            continue
        seen.add(key)
        target = index.get(key)
        if target is None:
            stats["unmatched"] += 1
            continue
        stats["matched"] += 1
        status, detail = upgrade_entry(target, obs)
        if status == "upgraded":
            stats["upgraded"] += 1
            missing = lacks_mandatory_provenance(target, fields)
            if missing:
                stats["still_incomplete"] += 1
                for f in missing:
                    stats["still_missing"][f] = stats["still_missing"].get(f, 0) + 1
            else:
                stats["completed"] += 1
        elif status in ("identity_mismatch", "conflict"):
            bucket = stats[status]
            bucket[detail["field"]] = bucket.get(detail["field"], 0) + 1
        else:
            stats[status] += 1
    return stats
