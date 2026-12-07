"""Admission checks for a publication candidate. DEFAULT DENY. This module never publishes and holds no credentials.

It is the independent verifier a protected publication authority can call (``admit``) before it writes anything customer-visible,
and the bookkeeping that makes double/partial publication impossible to miss:

* ``evaluate`` - pure checks (integrity, expiry, freshness, slot, replay, consumption, synthetic/publishable flags);
* ``reserve``  - under a file lock, re-evaluates and records a reservation for the slot, so two publishers cannot both proceed;
* ``confirm``  - the authority reports PUBLISHED | FAILED | PARTIAL for a reservation.

A reservation that is never confirmed (publisher crashed after reserving) is *unresolved* and blocks its slot until an operator
resolves it: whether anything reached customers is unknown, and guessing either way is how duplicate or missing publications happen.
"""
from __future__ import annotations

import secrets
from dataclasses import dataclass, field, fields
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

from local_factory.locking import FileLock

from . import candidate as C
from . import slots as S
from .loader import load_script
from .util import atomic_write_json, iso, parse_iso, read_json_or, utcnow

SCHEMA_LEDGER = "cdb_admission_ledger/1"
KEEP = 200
OUTCOMES = ("PUBLISHED", "FAILED", "PARTIAL")


@dataclass
class AdmissionConfig:
    reservation_ttl_minutes: int = 30

    @classmethod
    def from_dict(cls, d: Optional[Dict[str, Any]]) -> "AdmissionConfig":
        d = dict(d or {})
        extra = set(d) - {f.name for f in fields(cls)}
        if extra:
            raise ValueError(f"admission: unknown keys {sorted(extra)}")
        return cls(**d)


@dataclass
class Decision:
    allow: bool
    reasons: List[str] = field(default_factory=list)
    candidate_id: Optional[str] = None
    slot: Optional[str] = None
    fence_token: int = 0
    checks: Dict[str, str] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {"schema": "cdb_admission_decision/1", "decision": "ALLOW" if self.allow else "DENY", "reasons": self.reasons,
                "candidate_id": self.candidate_id, "slot": self.slot, "checks": self.checks, "publishes": False}


class Ledger:
    def __init__(self, state_dir: Path):
        self.path = Path(state_dir) / "admission_ledger.json"
        d = read_json_or(self.path, {})
        ok = isinstance(d, dict) and d.get("schema") == SCHEMA_LEDGER
        self.d: Dict[str, Any] = d if ok else {"schema": SCHEMA_LEDGER, "last_published_slot": "", "last_published_token": 0, "consumed": {},
                                               "reservations": {}, "blocked_slots": {}}

    def save(self) -> None:
        for key in ("consumed",):
            if len(self.d[key]) > KEEP:
                self.d[key] = dict(sorted(self.d[key].items(), key=lambda kv: kv[1].get("at", ""))[-KEEP:])
        atomic_write_json(self.path, self.d)


def evaluate(candidate_dir: Path, now: datetime, ledger: Ledger, cfg: AdmissionConfig, *, expect_slot: Optional[str] = None,
             freshness_module: Any = None) -> Decision:
    dec = Decision(False)
    v = C.verify(candidate_dir)
    if not v["ok"]:
        dec.reasons.append(f"CANDIDATE_INTEGRITY:{v['reason']}")
        dec.checks["integrity"] = "FAIL"
        return dec
    m = v["manifest"]
    dec.candidate_id, dec.slot, dec.fence_token = m.get("candidate_id"), m.get("slot"), int(m.get("fence_token", 0))
    dec.checks["integrity"] = "PASS"

    def check(name: str, ok: bool, reason: str) -> None:
        dec.checks[name] = "PASS" if ok else "FAIL"
        if not ok:
            dec.reasons.append(reason)

    check("synthetic", not m.get("synthetic"), "SYNTHETIC_CANDIDATE")
    check("publishable", bool(m.get("publishable")) and not m.get("publishable_reasons_blocked"),
          "NOT_PUBLISHABLE:" + ",".join(m.get("publishable_reasons_blocked") or ["unspecified"]))
    created, expires = parse_iso(m.get("generated_at")), parse_iso(m.get("expires_at"))
    check("timestamps", created is not None and expires is not None, "TIMESTAMPS_INVALID")
    if created and expires:
        check("expiry", now <= expires, "CANDIDATE_EXPIRED")
        check("not_future", created <= now + C.FUTURE_SKEW, "CANDIDATE_FUTURE_DATED")
    try:
        S.parse_slot_id(str(m.get("slot")))
        slot_ok = True
    except ValueError:
        slot_ok = False
    check("slot_valid", slot_ok, "SLOT_INVALID")
    if expect_slot is not None:
        check("slot_expected", m.get("slot") == expect_slot, f"SLOT_MISMATCH:{expect_slot}")
    d = ledger.d
    last = d.get("last_published_slot", "")
    if slot_ok:
        check("slot_not_replayed", not last or str(m["slot"]) >= last, f"SLOT_REPLAY:{last}")
        check("slot_not_republished", str(m["slot"]) != last, f"SLOT_ALREADY_PUBLISHED:{last}")        # one publication per slot
        check("slot_not_blocked", m["slot"] not in d["blocked_slots"], f"SLOT_BLOCKED:{d['blocked_slots'].get(m['slot'], {}).get('reason', '')}")
        res = d["reservations"].get(m["slot"])
        check("no_unresolved_reservation", res is None, "RESERVATION_UNRESOLVED")
    check("not_consumed", m.get("candidate_id") not in d["consumed"], "CANDIDATE_CONSUMED")
    check("fence_monotonic", int(m.get("fence_token", 0)) >= int(d.get("last_published_token", 0)), "FENCE_TOKEN_STALE")
    pay_generated = (m.get("payload") or {}).get("generated_at")
    if freshness_module is not None:
        verdict = freshness_module.classify_manifest_freshness(pay_generated, now, freshness_module.DEFAULT_MAX_PUBLIC_MANIFEST_AGE_HOURS)
        check("payload_fresh", verdict["state"] == "fresh", f"PAYLOAD_{str(verdict['state']).upper()}")
    else:
        dec.checks["payload_fresh"] = "NOT_VERIFIED"
        dec.reasons.append("FRESHNESS_CONTRACT_UNAVAILABLE")
    dec.allow = not dec.reasons
    return dec


def _freshness(workspace: Optional[Path]) -> Any:
    return load_script(workspace, "public_freshness_contract", "cdb_public_freshness_ref") if workspace else None


def admit(candidate_dir: Path, state_dir: Path, *, now: Optional[datetime] = None, cfg: Optional[AdmissionConfig] = None, workspace: Optional[Path] = None,
          expect_slot: Optional[str] = None, reserve: bool = False) -> Dict[str, Any]:
    cfg = cfg or AdmissionConfig()
    now = now or utcnow()
    sd = Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    fresh = _freshness(workspace)
    lock = FileLock(sd / "admission.lock")
    if reserve and not lock.try_acquire():
        return {**Decision(False, ["ADMISSION_BUSY"]).as_dict(), "reservation": None}
    try:
        ledger = Ledger(sd)
        dec = evaluate(candidate_dir, now, ledger, cfg, expect_slot=expect_slot, freshness_module=fresh)
        out = dec.as_dict()
        out["reservation"] = None
        if dec.allow and reserve:
            rid = secrets.token_hex(16)
            ledger.d["reservations"][dec.slot] = {"reservation_id": rid, "candidate_id": dec.candidate_id, "fence_token": dec.fence_token, "reserved_at": iso(now),
                                                  "expires_at": iso(now + timedelta(minutes=cfg.reservation_ttl_minutes))}
            ledger.save()
            out["reservation"] = {"reservation_id": rid, "expires_at": ledger.d["reservations"][dec.slot]["expires_at"],
                                  "note": "Confirm the outcome with `admission-confirm`; an unconfirmed reservation blocks this slot until an operator resolves it."}
        return out
    finally:
        if reserve:
            lock.release()


def confirm(state_dir: Path, reservation_id: str, outcome: str, *, now: Optional[datetime] = None, detail: str = "") -> Dict[str, Any]:
    """Record what the publication authority actually did. PUBLISHED consumes the candidate and advances the slot; FAILED (nothing reached
    customers) frees the slot; PARTIAL (some public files changed) blocks the slot for an operator."""
    if outcome not in OUTCOMES:
        raise ValueError(f"outcome must be one of {OUTCOMES}")
    now = now or utcnow()
    sd = Path(state_dir)
    lock = FileLock(sd / "admission.lock")
    if not lock.try_acquire():
        return {"ok": False, "reason": "ADMISSION_BUSY"}
    try:
        ledger = Ledger(sd)
        slot = next((s for s, r in ledger.d["reservations"].items() if r.get("reservation_id") == reservation_id), None)
        if slot is None:
            return {"ok": False, "reason": "UNKNOWN_RESERVATION"}
        res = ledger.d["reservations"].pop(slot)
        if outcome == "PUBLISHED":
            ledger.d["consumed"][res["candidate_id"]] = {"slot": slot, "at": iso(now), "reservation_id": reservation_id}
            ledger.d["last_published_slot"] = max(slot, ledger.d.get("last_published_slot", ""))
            ledger.d["last_published_token"] = max(int(ledger.d.get("last_published_token", 0)), int(res.get("fence_token", 0)))
            ledger.d.setdefault("published_history", []).append({"slot": slot, "candidate_id": res["candidate_id"], "at": iso(now),
                                                                 "fence_token": int(res.get("fence_token", 0))})
            ledger.d["published_history"] = ledger.d["published_history"][-KEEP:]
        elif outcome == "PARTIAL":
            ledger.d["blocked_slots"][slot] = {"reason": "PARTIAL_PUBLICATION", "candidate_id": res["candidate_id"], "at": iso(now), "detail": detail[:200]}
        ledger.save()
        return {"ok": True, "reason": outcome, "slot": slot, "candidate_id": res["candidate_id"]}
    finally:
        lock.release()


def resolve_slot(state_dir: Path, slot: str, *, action: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Operator action: clear a blocked slot (``action='unblock'``) or an unresolved reservation (``action='release'``)."""
    if action not in ("unblock", "release"):
        raise ValueError("action must be unblock|release")
    sd = Path(state_dir)
    lock = FileLock(sd / "admission.lock")
    if not lock.try_acquire():
        return {"ok": False, "reason": "ADMISSION_BUSY"}
    try:
        ledger = Ledger(sd)
        bucket = ledger.d["blocked_slots"] if action == "unblock" else ledger.d["reservations"]
        removed = bucket.pop(slot, None)
        ledger.d.setdefault("operator_actions", []).append({"slot": slot, "action": action, "at": iso(now or utcnow()), "had_entry": removed is not None})
        ledger.save()
        return {"ok": True, "reason": action.upper(), "slot": slot, "had_entry": removed is not None}
    finally:
        lock.release()
