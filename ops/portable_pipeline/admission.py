"""Admission checks for a publication candidate. DEFAULT DENY. This module never publishes and holds no credentials.

It is the independent verifier a protected publication authority can call (``admit``) before it writes anything customer-visible,
and the bookkeeping that makes double/partial publication impossible to miss:

* ``evaluate`` - pure checks (integrity, expiry, freshness, slot, replay, consumption, synthetic/publishable flags, and the gateway Worker's own serving
  predicates over the candidate's served objects: a candidate the Worker would answer with HTTP 503 is never admitted);
* ``reserve``  - under a file lock, re-evaluates and records a reservation for the slot, so two publishers cannot both proceed;
* ``confirm``  - the authority reports PUBLISHED | FAILED | PARTIAL for a reservation.

A reservation that is never confirmed (publisher crashed after reserving) is *unresolved* and blocks its slot until an operator
resolves it: whether anything reached customers is unknown, and guessing either way is how duplicate or missing publications happen.
"""
from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field, fields
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

from local_factory.locking import FileLock

from . import candidate as C
from . import gateway_gate as GG
from . import slots as S
from .loader import load_script
from .util import atomic_write_json, iso, parse_iso, read_json_or, utcnow
from .verify import DEFAULT_SERVING_PATHS

SCHEMA_LEDGER = "cdb_admission_ledger/1"
KEEP = 200
OUTCOMES = ("PUBLISHED", "FAILED", "PARTIAL")


@dataclass
class AdmissionConfig:
    reservation_ttl_minutes: int = 30
    node_executable: str = "node"         # runs the gateway Worker's own predicates; if it cannot run, admission DENIES (default deny)

    @classmethod
    def from_dict(cls, d: Optional[Dict[str, Any]]) -> "AdmissionConfig":
        d = dict(d or {})
        extra = set(d) - {f.name for f in fields(cls)}
        if extra:
            raise ValueError(f"admission: unknown keys {sorted(extra)}")
        cfg = cls(**d)
        if not isinstance(cfg.node_executable, str) or not cfg.node_executable.strip():
            raise ValueError("admission: node_executable must be a non-empty string")
        return cfg


@dataclass
class Decision:
    allow: bool
    reasons: List[str] = field(default_factory=list)
    candidate_id: Optional[str] = None
    slot: Optional[str] = None
    fence_token: int = 0
    checks: Dict[str, str] = field(default_factory=dict)
    worker_gate: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {"schema": "cdb_admission_decision/1", "decision": "ALLOW" if self.allow else "DENY", "reasons": self.reasons,
                "candidate_id": self.candidate_id, "slot": self.slot, "checks": self.checks, "worker_gate": self.worker_gate, "publishes": False}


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


SERVED_ROLES = ("latest", "pro", "apex", "top10")
REQUIRED_SERVED_ROLES = ("latest",)       # the Worker's ONE canonical object (R2 api/v1/intel/latest.json): health, /api/feed.json, top10 and apex all depend on it
_SAFE_REASON = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")


def _safe(reason: Any) -> str:
    return reason if isinstance(reason, str) and _SAFE_REASON.match(reason) else "unspecified"


def _worker_gate(candidate_dir: Path, now: datetime, cfg: AdmissionConfig) -> Dict[str, Any]:
    """Would the gateway Worker serve this candidate's objects at ``now``? Runs the Worker's own predicates (``gateway_gate``); read-only, offline, no credential.

    ``latest`` must be in the candidate; ``pro``/``apex``/``top10`` are evaluated when present. Anything not evaluable (no Node, missing Worker sources, an object
    the adapter could not judge) is a denial: absence of evidence is never admission. Returned ``reasons`` carry Worker reason codes only (no content, ids or paths).
    Module-level so tests can substitute a verdict; production callers cannot pass an alternative.
    """
    payload = Path(candidate_dir) / C.PAYLOAD
    present = {r: payload / DEFAULT_SERVING_PATHS[r] for r in SERVED_ROLES if (payload / DEFAULT_SERVING_PATHS[r]).is_file()}
    absent = [r for r in SERVED_ROLES if r not in present]
    out: Dict[str, Any] = {"evaluated": False, "roles": {}, "absent_roles": absent, "worker_sources": {}, "unavailable_reason": None}
    reasons: List[str] = []
    missing = [r for r in REQUIRED_SERVED_ROLES if r not in present]
    if missing:
        return {**out, "ok": False, "reasons": [f"WORKER_GATE_NOT_IN_CANDIDATE:{r}" for r in missing]}
    rep = GG.evaluate(present, now=now, node=cfg.node_executable)
    out["worker_sources"] = rep.get("worker_sources") or {}
    if rep.get("available") is not True:
        out["unavailable_reason"] = _safe(rep.get("unavailable_reason"))
        return {**out, "ok": False, "reasons": [f"WORKER_GATE_UNEVALUATED:{out['unavailable_reason']}"]}
    out["evaluated"] = True
    for r in SERVED_ROLES:
        row = rep["surfaces"].get(r)
        if r not in present:
            continue
        if not isinstance(row, dict) or row.get("http_status") is None:
            reasons.append(f"WORKER_GATE_UNEVALUATED:{r}")
            continue
        out["roles"][r] = {"http_status": row.get("http_status"), "gate": _safe(row.get("gate")), "reason": _safe(row.get("reason")) if row.get("reason") else None,
                           "records": row.get("records")}
        if not row.get("servable"):
            reasons.append(f"WORKER_WOULD_REFUSE:{r}:{_safe(row.get('reason'))}")
        elif r == "latest" and not (row.get("publication_standard") or {}).get("ok"):
            reasons.append(f"WORKER_GATE_PUBLICATION_STANDARD:{_safe((row.get('publication_standard') or {}).get('root_cause_family'))}")
    return {**out, "ok": not reasons, "reasons": reasons}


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
    if m.get("synthetic"):
        dec.checks["worker_serving_gate"] = "NOT_VERIFIED"           # offline test data is never publishable; its bytes are not intelligence, so the Worker is not asked
    else:
        gate = _worker_gate(candidate_dir, now, cfg)
        dec.worker_gate = {k: v for k, v in gate.items() if k not in ("ok", "reasons")}
        dec.checks["worker_serving_gate"] = "PASS" if gate["ok"] else ("NOT_VERIFIED" if not gate.get("evaluated") else "FAIL")
        dec.reasons.extend(gate["reasons"])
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
