"""Admission evidence: a hash-sealed statement of exactly what the gateway Worker's predicates were run over, when, and with which Worker sources.

A gateway PASS is *evidence*, never *authority*. Nothing here grants permission to publish: the protected publication authorization stays mandatory and separate
(``authorizes_publication`` is always False). What this module adds is that the evidence cannot be carried to anything it was not issued for:

* it names the candidate (``candidate_id`` + SHA-256 of the sealed manifest), the slot and fence token;
* it names the exact bytes of every served object the Worker predicates judged (SHA-256 reported by the Worker adapter from the bytes it parsed);
* it names the generation (the payload stamp, the canonical object's own ``generated_at`` and its hash) so a different generation cannot reuse it;
* it names the Worker sources the verdict was computed from (SHA-256 of every imported module, the route handlers and the adapter), so a changed predicate
  invalidates it, and the deployed-Worker parity check can be made against the same digests;
* it expires: never later than ``evaluated_at + evidence_ttl``, the candidate's own expiry, or the instant the canonical object leaves the Worker's freshness window
  (the Worker would answer HTTP 503 from then on, whatever this record says);
* it is self-hashed; the ledger holds the hash taken under the admission lock when the slot was reserved, so an edited or invented record does not match.

Verification (``admission.verify_admission``) never trusts the record: it recomputes everything from the candidate bytes and re-runs the Worker predicates at the
publication-time clock; the record only has to *agree* with that fresh result.
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple

from .util import canonical_json, iso, parse_iso, sha256_bytes

SCHEMA = "cdb_admission_evidence/1"
HASH_KEY = "evidence_sha256"
MAX_EVIDENCE_BYTES = 256 * 1024
_REQUIRED = ("schema", "candidate_id", "slot", "fence_token", "manifest_sha256", "generation", "served", "worker", "tlp", "evaluated_at", "valid_until",
             "authorizes_publication", HASH_KEY)


def seal(record: Dict[str, Any]) -> Dict[str, Any]:
    body = {k: v for k, v in record.items() if k != HASH_KEY}
    return {**body, HASH_KEY: sha256_bytes(canonical_json(body))}


def self_check(record: Any) -> Tuple[bool, str]:
    """(ok, reason). Shape and self-hash only; agreement with the candidate and the clock is checked by the caller."""
    if not isinstance(record, dict) or record.get("schema") != SCHEMA:
        return False, "EVIDENCE_SCHEMA"
    if any(k not in record for k in _REQUIRED):
        return False, "EVIDENCE_INCOMPLETE"
    if record.get("authorizes_publication") is not False:
        return False, "EVIDENCE_CLAIMS_AUTHORITY"
    body = {k: v for k, v in record.items() if k != HASH_KEY}
    try:
        digest = sha256_bytes(canonical_json(body))
    except (TypeError, ValueError):
        return False, "EVIDENCE_UNHASHABLE"
    if digest != record.get(HASH_KEY):
        return False, "EVIDENCE_HASH_MISMATCH"
    if parse_iso(record.get("evaluated_at")) is None or parse_iso(record.get("valid_until")) is None:
        return False, "EVIDENCE_TIMESTAMPS_INVALID"
    return True, "OK"


def generation_id(candidate_id: str, payload_generated_at: Any, latest_generated_at: Any, latest_sha256: Any) -> str:
    """Deterministic identity of one generation: which candidate, which payload stamp, which canonical object (stamp and bytes)."""
    return sha256_bytes(canonical_json({"candidate_id": candidate_id, "payload_generated_at": payload_generated_at, "latest_generated_at": latest_generated_at,
                                        "latest_sha256": latest_sha256}))[:32]


def latest_window_end(gate: Dict[str, Any]) -> Optional[datetime]:
    """The last instant at which the Worker still treats the canonical object as fresh (its own stamp plus the window the adapter reports)."""
    stamp = parse_iso(((gate.get("latest_health") or {}).get("generated_at")))
    hours = (gate.get("limits") or {}).get("max_manifest_age_hours")
    if stamp is None or not isinstance(hours, (int, float)) or isinstance(hours, bool) or hours <= 0:
        return None
    return stamp + timedelta(hours=hours)


def issue(manifest: Dict[str, Any], manifest_sha256: str, gate: Dict[str, Any], now: datetime, ttl_minutes: int) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """Build sealed evidence from a PASSED gate result. Returns (record, reasons); a record is never issued when any binding input is missing."""
    reasons: List[str] = []
    served = {}
    listing = {f["path"]: f for f in manifest.get("files", []) if isinstance(f, dict)}
    for role, row in sorted((gate.get("roles") or {}).items()):
        rel = row.get("path")
        entry = listing.get(rel)
        if entry is None:
            reasons.append(f"EVIDENCE_UNBOUND:{role}")
            continue
        if row.get("sha256") != entry.get("sha256"):          # the Worker judged different bytes than the candidate seals
            reasons.append(f"WORKER_JUDGED_DIFFERENT_BYTES:{role}")
            continue
        served[role] = {"path": rel, "sha256": entry["sha256"], "bytes": entry.get("bytes"), "http_status": row.get("http_status"), "gate": row.get("gate"),
                        "records": row.get("records")}
    if "latest" not in served:
        reasons.append("EVIDENCE_UNBOUND:latest")
    end = latest_window_end(gate)
    if end is None:
        reasons.append("EVIDENCE_NO_FRESHNESS_WINDOW")
    expires = parse_iso(manifest.get("expires_at"))
    if expires is None:
        reasons.append("EVIDENCE_NO_CANDIDATE_EXPIRY")
    if reasons:
        return None, reasons
    valid_until = min(now + timedelta(minutes=ttl_minutes), expires, end)
    if valid_until <= now:
        return None, ["EVIDENCE_WINDOW_ALREADY_CLOSED"]
    pay = manifest.get("payload") or {}
    latest_stamp = (gate.get("latest_health") or {}).get("generated_at")
    tlp = manifest.get("tlp") or {}
    removed, withheld = int(tlp.get("records_removed") or 0), int(tlp.get("files_withheld") or 0)
    rec = {
        "schema": SCHEMA, "candidate_id": manifest.get("candidate_id"), "slot": manifest.get("slot"), "fence_token": int(manifest.get("fence_token", 0)),
        "manifest_sha256": manifest_sha256, "candidate_generated_at": manifest.get("generated_at"), "candidate_expires_at": manifest.get("expires_at"),
        "generation": {"id": generation_id(manifest.get("candidate_id"), pay.get("generated_at"), latest_stamp, served["latest"]["sha256"]),
                       "payload_generated_at": pay.get("generated_at"), "latest_generated_at": latest_stamp},
        "served": served,
        "worker": {"sources": dict(sorted((gate.get("worker_sources") or {}).items())), "limits": gate.get("limits"), "gate_schema": gate.get("gate_schema")},
        # Coverage impact of the TLP boundary (the approved exclusion policy): recorded, never hidden. Removal is the boundary's normal job; it is not a denial.
        "tlp": {"records_removed": removed, "files_withheld": withheld, "denied_ids": int(tlp.get("denied_ids") or 0), "reduced_coverage": bool(removed or withheld)},
        "evaluated_at": iso(now), "valid_until": iso(valid_until), "authorizes_publication": False,
        "requires": ["protected_publication_authorization", "deployed_worker_parity", "publication_time_recheck"],
    }
    return seal(rec), []


def compare(record: Dict[str, Any], current: Dict[str, Any]) -> List[str]:
    """Reasons the stored record disagrees with a freshly issued one for the *same* inputs. Identity fields only: times are checked separately."""
    out: List[str] = []
    for key in ("candidate_id", "slot", "fence_token", "manifest_sha256", "candidate_expires_at"):
        if record.get(key) != current.get(key):
            out.append(f"EVIDENCE_MISMATCH:{key}")
    if (record.get("generation") or {}).get("id") != (current.get("generation") or {}).get("id"):
        out.append("EVIDENCE_MISMATCH:generation")
    rs, cs = record.get("served") or {}, current.get("served") or {}
    for role in sorted(set(rs) | set(cs)):
        a, b = rs.get(role), cs.get(role)
        if a is None or b is None:
            out.append(f"EVIDENCE_MISMATCH:served:{role}")
        elif a.get("sha256") != b.get("sha256") or a.get("path") != b.get("path"):
            out.append(f"EVIDENCE_MISMATCH:served_bytes:{role}")
    if (record.get("worker") or {}).get("sources") != (current.get("worker") or {}).get("sources"):
        out.append("EVIDENCE_MISMATCH:worker_sources")
    if record.get("tlp") != current.get("tlp"):
        out.append("EVIDENCE_MISMATCH:tlp")
    return out
