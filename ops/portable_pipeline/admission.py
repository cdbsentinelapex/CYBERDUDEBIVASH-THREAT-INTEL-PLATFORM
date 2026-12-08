"""Admission checks for a publication candidate. DEFAULT DENY. This module never publishes and holds no credentials.

It is the independent verifier a protected publication authority can call (``admit``) before it writes anything customer-visible,
and the bookkeeping that makes double/partial publication impossible to miss:

* ``evaluate`` - pure checks (integrity, expiry, freshness, slot, replay, consumption, synthetic/publishable flags, and the gateway Worker's own serving
  predicates over the candidate's served objects: a candidate the Worker would answer with HTTP 503 is never admitted);
* ``reserve``  - under a file lock, re-evaluates and records a reservation for the slot, so two publishers cannot both proceed;
* ``confirm``  - the authority reports PUBLISHED | FAILED | PARTIAL for a reservation;
* ``verify_admission`` - the publication-time gate: re-runs everything at the publication clock against the reservation and its hash-sealed evidence
  (``evidence.py``) and checks parity with the deployed Worker. It authorizes nothing: a valid result means "the gateway evidence still holds", and the protected
  publication authorization remains mandatory and separate.

A reservation that is never confirmed (publisher crashed after reserving) is *unresolved* and blocks its slot until an operator
resolves it: whether anything reached customers is unknown, and guessing either way is how duplicate or missing publications happen.
"""
from __future__ import annotations

import re
import secrets
from dataclasses import dataclass, field, fields
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from local_factory.locking import FileLock

from . import candidate as C
from . import evidence as E
from . import gateway_gate as GG
from . import slots as S
from . import surfaces as SF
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
    evidence_ttl_minutes: int = 15        # upper bound on how long gateway evidence may be relied on; also capped by candidate expiry and the Worker's freshness window
    clock_skew_seconds: int = 120         # tolerated clock disagreement between this host's clock and the instants it recorded earlier
    surface_skew_seconds: int = 900       # served surfaces and the sealed stamp must point at one generation: at most this far apart
    index_skew_seconds: int = 21600       # the report index may be built by its own step; further than this from the canonical object it is another run's catalog
    required_served_roles: Tuple[str, ...] = ()   # EXTRA roles (beyond the always-required canonical `latest`) a candidate must ship, e.g. ["pro", "apex", "top10"].
                                                  # Default () keeps today's contract (premium roles are judged when present). A role pinned here that the candidate
                                                  # omits is a denial, so a premium surface can never silently stay on the previous generation.

    @classmethod
    def from_dict(cls, d: Optional[Dict[str, Any]]) -> "AdmissionConfig":
        d = dict(d or {})
        extra = set(d) - {f.name for f in fields(cls)}
        if extra:
            raise ValueError(f"admission: unknown keys {sorted(extra)}")
        if "required_served_roles" in d:
            d["required_served_roles"] = tuple(d["required_served_roles"]) if isinstance(d["required_served_roles"], (list, tuple)) else d["required_served_roles"]
        cfg = cls(**d)
        if not isinstance(cfg.required_served_roles, tuple) or not all(isinstance(r, str) and r in SERVED_ROLES for r in cfg.required_served_roles):
            raise ValueError(f"admission: required_served_roles must be a list drawn from {list(SERVED_ROLES)}")
        if not isinstance(cfg.node_executable, str) or not cfg.node_executable.strip():
            raise ValueError("admission: node_executable must be a non-empty string")
        if not isinstance(cfg.evidence_ttl_minutes, int) or isinstance(cfg.evidence_ttl_minutes, bool) or not 1 <= cfg.evidence_ttl_minutes <= 60:
            raise ValueError("admission: evidence_ttl_minutes must be an integer 1..60")
        if not isinstance(cfg.clock_skew_seconds, int) or isinstance(cfg.clock_skew_seconds, bool) or not 0 <= cfg.clock_skew_seconds <= 600:
            raise ValueError("admission: clock_skew_seconds must be an integer 0..600")
        for name, hi in (("surface_skew_seconds", 3600), ("index_skew_seconds", 86400)):
            v = getattr(cfg, name)
            if not isinstance(v, int) or isinstance(v, bool) or not 0 <= v <= hi:
                raise ValueError(f"admission: {name} must be an integer 0..{hi}")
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
    evidence: Optional[Dict[str, Any]] = None
    surfaces: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {"schema": "cdb_admission_decision/1", "decision": "ALLOW" if self.allow else "DENY", "reasons": self.reasons,
                "candidate_id": self.candidate_id, "slot": self.slot, "checks": self.checks, "worker_gate": self.worker_gate, "surfaces": self.surfaces,
                "publishes": False, "authorizes_publication": False}


class Ledger:
    def __init__(self, state_dir: Path):
        self.path = Path(state_dir) / "admission_ledger.json"
        d = read_json_or(self.path, {})
        ok = isinstance(d, dict) and d.get("schema") == SCHEMA_LEDGER
        self.d: Dict[str, Any] = d if ok else {"schema": SCHEMA_LEDGER, "last_published_slot": "", "last_published_token": 0, "consumed": {},
                                               "reservations": {}, "blocked_slots": {}}

    def clock_floor(self) -> Optional[datetime]:
        """The latest instant this host recorded in the ledger when it last wrote it (``touch`` on every reservation, confirmation, verification and operator action).
        A host clock earlier than this (beyond skew) has gone backwards: stale data would look fresh, so admission refuses to decide. Only this explicit key counts, so
        one bad stamp can be cleared with ``resolve_slot(action='reset_clock_floor')`` instead of living on in history. A ledger written before this key existed has no floor."""
        return parse_iso(self.d.get("clock_floor"))

    def touch(self, now: datetime) -> None:
        floor = parse_iso(self.d.get("clock_floor"))
        if floor is None or now > floor:
            self.d["clock_floor"] = iso(now)

    def save(self) -> None:
        for key in ("consumed",):
            if len(self.d[key]) > KEEP:
                self.d[key] = dict(sorted(self.d[key].items(), key=lambda kv: kv[1].get("at", ""))[-KEEP:])
        atomic_write_json(self.path, self.d)


SERVED_ROLES = ("latest", "pro", "apex", "top10")
OPTIONAL_SERVED_ROLES = ("reports",)      # the stored report index: the Worker's classification walk is run over it when the candidate ships one
SERVED_PATHS = {**DEFAULT_SERVING_PATHS, "reports": SF.REPORT_INDEX_PATH}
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
    present = {r: payload / SERVED_PATHS[r] for r in (*SERVED_ROLES, *OPTIONAL_SERVED_ROLES) if (payload / SERVED_PATHS[r]).is_file()}
    absent = [r for r in SERVED_ROLES if r not in present]
    out: Dict[str, Any] = {"evaluated": False, "roles": {}, "absent_roles": absent, "worker_sources": {}, "unavailable_reason": None}
    reasons: List[str] = []
    missing = [r for r in dict.fromkeys((*REQUIRED_SERVED_ROLES, *cfg.required_served_roles)) if r not in present]
    if missing:
        return {**out, "ok": False, "reasons": [f"WORKER_GATE_NOT_IN_CANDIDATE:{r}" for r in missing]}
    rep = GG.evaluate(present, now=now, node=cfg.node_executable)
    out["worker_sources"] = rep.get("worker_sources") or {}
    if rep.get("available") is not True:
        out["unavailable_reason"] = _safe(rep.get("unavailable_reason"))
        return {**out, "ok": False, "reasons": [f"WORKER_GATE_UNEVALUATED:{out['unavailable_reason']}"]}
    out["evaluated"] = True
    out["limits"] = {k: (rep.get("limits") or {}).get(k) for k in ("max_manifest_age_hours", "max_future_skew_hours", "max_public_body_bytes")}
    lh = (rep["surfaces"].get("latest") or {}).get("health") or {}
    out["latest_health"] = {k: lh.get(k) for k in ("status", "reason", "freshness", "generated_at", "age_seconds", "advisory_count")}
    out["gate_schema"] = rep.get("schema")
    for r in (*SERVED_ROLES, *OPTIONAL_SERVED_ROLES):
        row = rep["surfaces"].get(r)
        if r not in present:
            continue
        if not isinstance(row, dict) or row.get("http_status") is None:
            reasons.append(f"WORKER_GATE_UNEVALUATED:{r}")
            continue
        out["roles"][r] = {"path": SERVED_PATHS[r], "sha256": row.get("sha256"), "http_status": row.get("http_status"), "gate": _safe(row.get("gate")),
                           "reason": _safe(row.get("reason")) if row.get("reason") else None, "records": row.get("records")}
        if not row.get("servable"):
            reasons.append(f"WORKER_WOULD_REFUSE:{r}:{_safe(row.get('reason'))}")
        elif r == "latest" and not (row.get("publication_standard") or {}).get("ok"):
            reasons.append(f"WORKER_GATE_PUBLICATION_STANDARD:{_safe((row.get('publication_standard') or {}).get('root_cause_family'))}")
    return {**out, "ok": not reasons, "reasons": reasons}


def evaluate(candidate_dir: Path, now: datetime, ledger: Ledger, cfg: AdmissionConfig, *, expect_slot: Optional[str] = None,
             freshness_module: Any = None, holding_reservation: Optional[str] = None) -> Decision:
    """``holding_reservation``: the reservation id the caller already holds for this slot (publication-time recheck); any OTHER reservation still blocks."""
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
        check("no_unresolved_reservation", res is None or (holding_reservation is not None and res.get("reservation_id") == holding_reservation),
              "RESERVATION_UNRESOLVED")
    floor = ledger.clock_floor()
    check("clock_monotonic", floor is None or now >= floor - timedelta(seconds=cfg.clock_skew_seconds), "CLOCK_REGRESSION")   # a clock behind the ledger makes stale data look fresh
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
    if not m.get("synthetic"):
        sf = SF.candidate_surfaces(candidate_dir, m, now, gate_limits=gate.get("limits"), surface_skew_s=float(cfg.surface_skew_seconds),
                                   index_skew_s=float(cfg.index_skew_seconds))
        dec.surfaces = {k: sf[k] for k in ("checks", "report_index", "generation", "serving", "reason_counts")}
        dec.checks["surfaces_consistent"] = "PASS" if sf["ok"] else "FAIL"
        dec.reasons.extend(sf["reasons"])
        lg = parse_iso((gate.get("latest_health") or {}).get("generated_at"))
        last_gen = parse_iso(d.get("last_published_generation_at"))
        if lg is not None and last_gen is not None:                      # historical replay: a generation must be strictly newer than the last one customers were given
            check("generation_advances", lg > last_gen, "GENERATION_ALREADY_PUBLISHED" if lg == last_gen else "GENERATION_REGRESSION")
    if not dec.reasons and not m.get("synthetic"):
        manifest_sha = (Path(candidate_dir) / C.HASH_NAME).read_text(encoding="ascii").strip()      # C.verify has just proven it equals the SHA-256 of the manifest bytes
        dec.evidence, why = E.issue(m, manifest_sha, gate, now, cfg.evidence_ttl_minutes)
        dec.checks["evidence"] = "PASS" if dec.evidence else "FAIL"
        dec.reasons.extend(why)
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
        out["evidence"] = dec.evidence if dec.allow else None
        if dec.allow and reserve:
            rid = secrets.token_hex(16)
            ledger.d["reservations"][dec.slot] = {"reservation_id": rid, "candidate_id": dec.candidate_id, "fence_token": dec.fence_token, "reserved_at": iso(now),
                                                  "expires_at": iso(now + timedelta(minutes=cfg.reservation_ttl_minutes)),
                                                  "evidence_sha256": dec.evidence[E.HASH_KEY], "evidence_valid_until": dec.evidence["valid_until"],
                                                  "generation_id": dec.evidence["generation"]["id"], "latest_generated_at": dec.evidence["generation"]["latest_generated_at"]}
            ledger.touch(now)
            ledger.save()
            out["reservation"] = {"reservation_id": rid, "expires_at": ledger.d["reservations"][dec.slot]["expires_at"],
                                  "note": "Before the first customer-visible write run `verify-admission` (it re-checks everything at that moment); then confirm the outcome with "
                                          "`admission-confirm`. An unconfirmed reservation blocks this slot until an operator resolves it. This admission does not authorize publication."}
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
        ledger.touch(now)
        warnings: List[str] = []
        if outcome in ("PUBLISHED", "PARTIAL") and not (res.get("verified_evidence_sha256") and res.get("verified_evidence_sha256") == res.get("evidence_sha256")):
            # The outcome is recorded as it happened (hiding it would invite a duplicate publication), but a customer-visible write that was not preceded by a
            # successful `verify-admission` for THIS reservation's evidence is a control bypass: it is persisted and the CLI reports it as a HOLD.
            warnings.append("PUBLISHED_WITHOUT_PRE_PUBLICATION_VERIFICATION" if outcome == "PUBLISHED" else "PARTIAL_WITHOUT_PRE_PUBLICATION_VERIFICATION")
            ledger.d.setdefault("unverified_publications", []).append({"slot": slot, "candidate_id": res["candidate_id"], "outcome": outcome, "at": iso(now),
                                                                       "reservation_id": reservation_id})
            ledger.d["unverified_publications"] = ledger.d["unverified_publications"][-KEEP:]
        if outcome == "PUBLISHED":
            ledger.d["consumed"][res["candidate_id"]] = {"slot": slot, "at": iso(now), "reservation_id": reservation_id}
            ledger.d["last_published_slot"] = max(slot, ledger.d.get("last_published_slot", ""))
            ledger.d["last_published_token"] = max(int(ledger.d.get("last_published_token", 0)), int(res.get("fence_token", 0)))
            lg = parse_iso(res.get("latest_generated_at"))
            if lg is not None:
                prev = parse_iso(ledger.d.get("last_published_generation_at"))
                ledger.d["last_published_generation_at"] = iso(max(lg, prev) if prev else lg)
            ledger.d.setdefault("published_history", []).append({"slot": slot, "candidate_id": res["candidate_id"], "at": iso(now),
                                                                 "fence_token": int(res.get("fence_token", 0)), "generation_id": res.get("generation_id")})
            ledger.d["published_history"] = ledger.d["published_history"][-KEEP:]
        elif outcome == "PARTIAL":
            ledger.d["blocked_slots"][slot] = {"reason": "PARTIAL_PUBLICATION", "candidate_id": res["candidate_id"], "at": iso(now), "detail": detail[:200]}
        ledger.save()
        return {"ok": True, "reason": outcome, "slot": slot, "candidate_id": res["candidate_id"], "warnings": warnings}
    finally:
        lock.release()


def resolve_slot(state_dir: Path, slot: str, *, action: str, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Operator action: clear a blocked slot (``action='unblock'``) or an unresolved reservation (``action='release'``), or, after the host clock has been
    corrected, drop a clock floor that a wrong clock ratcheted forward (``action='reset_clock_floor'``; ``slot`` is ignored). Every action is recorded."""
    if action not in ("unblock", "release", "reset_clock_floor"):
        raise ValueError("action must be unblock|release|reset_clock_floor")
    sd = Path(state_dir)
    lock = FileLock(sd / "admission.lock")
    if not lock.try_acquire():
        return {"ok": False, "reason": "ADMISSION_BUSY"}
    try:
        ledger = Ledger(sd)
        if action == "reset_clock_floor":
            had = ledger.d.pop("clock_floor", None)
            ledger.d.setdefault("operator_actions", []).append({"slot": "-", "action": action, "at": iso(now or utcnow()), "had_entry": had is not None,
                                                                "previous_floor": had})
            ledger.touch(now or utcnow())
            ledger.save()
            return {"ok": True, "reason": "RESET_CLOCK_FLOOR", "slot": None, "had_entry": had is not None}
        bucket = ledger.d["blocked_slots"] if action == "unblock" else ledger.d["reservations"]
        removed = bucket.pop(slot, None)
        ledger.touch(now or utcnow())
        ledger.d.setdefault("operator_actions", []).append({"slot": slot, "action": action, "at": iso(now or utcnow()), "had_entry": removed is not None})
        ledger.save()
        return {"ok": True, "reason": action.upper(), "slot": slot, "had_entry": removed is not None}
    finally:
        lock.release()


def verify_admission(candidate_dir: Path, state_dir: Path, evidence: Any, reservation_id: str, *, expect_worker_commit: Optional[str], parity_repo: Optional[Path] = None,
                     now: Optional[datetime] = None, cfg: Optional[AdmissionConfig] = None, workspace: Optional[Path] = None, mark: bool = True) -> Dict[str, Any]:
    """The publication-time gate. Call it immediately before the first customer-visible write; a result other than ``VALID`` means do not write.

    It trusts nothing it is handed. Against the *current* clock it (1) finds the reservation in the ledger and checks it is live and that the evidence is the one
    sealed under the admission lock when the slot was reserved, (2) checks the evidence's own hash and window, (3) re-runs the full admission evaluation, including
    the gateway Worker's predicates over the candidate's served bytes, and requires the fresh result to AGREE with the evidence (same candidate, manifest, slot,
    fence token, generation, served-object hashes, Worker sources, TLP coverage), and (4) requires parity between the Worker sources the gate used and the commit
    the DEPLOYED Worker was built from (``expect_worker_commit``, taken by the caller from the production authority's own deployment record; no commit, no VALID).

    ``VALID`` means the gateway evidence holds. It never authorizes publication (``authorizes_publication`` is always False), reserves nothing and writes nothing but
    a verification mark on the reservation (``mark``), which ``confirm`` uses to report a publication that skipped this gate.
    """
    cfg = cfg or AdmissionConfig()
    now = now or utcnow()
    sd = Path(state_dir)
    reasons: List[str] = []
    checks: Dict[str, str] = {}

    def chk(name: str, ok: bool, reason: str) -> bool:
        checks[name] = "PASS" if ok else "FAIL"
        if not ok:
            reasons.append(reason)
        return ok

    ledger = Ledger(sd)
    found = next(((s_, r_) for s_, r_ in ledger.d["reservations"].items() if isinstance(r_, dict) and r_.get("reservation_id") == reservation_id), None) \
        if isinstance(reservation_id, str) and reservation_id else None
    chk("reservation_exists", found is not None, "RESERVATION_UNKNOWN")
    slot, res = found if found else (None, {})
    ev_ok, ev_why = E.self_check(evidence)
    chk("evidence_intact", ev_ok, ev_why)
    out_extra: Dict[str, Any] = {}
    dec: Optional[Decision] = None
    if found and ev_ok:
        skew = timedelta(seconds=cfg.clock_skew_seconds)
        exp = parse_iso(res.get("expires_at"))
        chk("reservation_live", exp is not None and now <= exp, "RESERVATION_EXPIRED")
        chk("evidence_anchored", bool(res.get("evidence_sha256")) and res.get("evidence_sha256") == evidence.get(E.HASH_KEY), "EVIDENCE_NOT_ANCHORED_IN_LEDGER")
        chk("evidence_matches_reservation", evidence.get("candidate_id") == res.get("candidate_id") and evidence.get("slot") == slot
            and int(evidence.get("fence_token", -1)) == int(res.get("fence_token", -2)), "EVIDENCE_NOT_FOR_THIS_RESERVATION")
        evaluated, valid_until = parse_iso(evidence.get("evaluated_at")), parse_iso(evidence.get("valid_until"))
        chk("evidence_not_from_future", evaluated is not None and evaluated <= now + skew, "EVIDENCE_FROM_FUTURE")
        chk("evidence_unexpired", valid_until is not None and now <= valid_until, "EVIDENCE_EXPIRED")
        dec = evaluate(candidate_dir, now, ledger, cfg, expect_slot=slot, freshness_module=_freshness(workspace), holding_reservation=reservation_id)
        chk("recheck_at_publication_time", dec.allow, "RECHECK_DENIED")
        if not dec.allow:
            reasons.extend(dec.reasons)
        elif dec.evidence is not None:
            mism = E.compare(evidence, dec.evidence)
            chk("evidence_agrees_with_candidate", not mism, "EVIDENCE_DISAGREES_WITH_CANDIDATE")
            reasons.extend(mism)
        out_extra["worker_gate"] = dec.worker_gate
    if not expect_worker_commit:
        checks["deployed_worker_parity"] = "NOT_VERIFIED"
        reasons.append("DEPLOYED_WORKER_PARITY_NOT_ESTABLISHED")
        par: Dict[str, Any] = {"ok": False, "commit": None}
    else:
        par = {**GG.deployed_parity(expect_worker_commit, repo=Path(parity_repo) if parity_repo else None), "commit": expect_worker_commit}
        chk("deployed_worker_parity", par["ok"], "DEPLOYED_WORKER_PARITY_MALFORMED_COMMIT" if not par.get("commit_format_ok") else
            ("DEPLOYED_WORKER_PARITY_DIFFERS" if par["differing"] else "DEPLOYED_WORKER_PARITY_UNVERIFIABLE"))
    valid = not reasons
    if valid and mark:
        lock = FileLock(sd / "admission.lock")
        if not lock.try_acquire():
            valid = False
            reasons.append("ADMISSION_BUSY")
        else:
            try:
                led = Ledger(sd)
                cur = led.d["reservations"].get(slot)
                if cur is None or cur.get("reservation_id") != reservation_id:
                    valid = False
                    reasons.append("RESERVATION_CHANGED_DURING_VERIFICATION")
                else:
                    cur["verified_at"], cur["verified_evidence_sha256"] = iso(now), evidence[E.HASH_KEY]
                    led.touch(now)
                    led.save()
            finally:
                lock.release()
    return {"schema": "cdb_admission_verification/1", "decision": "VALID" if valid else "INVALID", "reasons": reasons, "checks": checks,
            "candidate_id": evidence.get("candidate_id") if isinstance(evidence, dict) else None, "slot": slot, "reservation_id": reservation_id if found else None,
            "evidence_sha256": evidence.get(E.HASH_KEY) if isinstance(evidence, dict) else None,
            "evidence_valid_until": evidence.get("valid_until") if isinstance(evidence, dict) else None,
            "verified_at": iso(now), "deployed_worker": {k: par.get(k) for k in ("commit", "ok", "differing", "unverifiable")},
            "publishes": False, "authorizes_publication": False, "requires": ["protected_publication_authorization"], **out_extra}
