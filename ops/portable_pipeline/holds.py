"""Persistent hold classification and bounded, evidence-gated recovery (P0-H; second P0 mandate, section 19).

Why this exists
---------------
A HOLD (exit 6, 7, 11, 12) used to be a bare marker: ``<StateDir>\\HOLD.json`` with a step name and a reason. It blocked every later run until somebody moved the
file by hand, and nothing recorded WHY it was safe to move. This module turns the marker into a classified, persistent record and defines the only ways it can end.

What a hold records (``cdb_hold/2``)
------------------------------------
run identity, the exact failed stage, the root-cause class, the evidence location (path + SHA-256 of the stage result and stderr log), whether a production write was
attempted (``NO`` / ``YES`` / ``POSSIBLE`` / ``UNKNOWN``, with the basis), whether transaction reconciliation is required, whether automatic recovery is permitted, the
retry budget, the authority that must resolve it, and (once ended) the resolution evidence.

Three resolution families, by class
-----------------------------------
* ``PROTECTED_AUTHORITY`` (security-critical: artifact integrity, credential custody, release policy, release authorization, writer exclusion, transaction state, partial
  publication, and anything this module cannot classify). This tool NEVER ends such a hold on its own authority. ``resolve`` needs (a) a resolution receipt bound to this
  hold's id and SHA-256 and to the required authority, (b) the host-owned verifier command (``hold_resolution_verifier.json``) to authenticate that receipt, and (c) a
  clean transaction state. With no verifier configured the answer is ``RESOLUTION_VERIFIER_NOT_CONFIGURED``: this repository does not hold the protected authority's
  contract, so it cannot authenticate its receipts and does not pretend to.
* ``HOST_OPERATOR`` (clock, publisher-stage failure, platform prerequisite): an operator names themself, confirms the hold id and supplies an evidence file; the current
  process and transaction state must be clean. A deterministic failure that comes back unchanged (same stage, reasons AND commit) cannot be resolved a second time.
* ``AUTOMATIC_BOUNDED`` (data freshness, lock contention): bounded automatic recovery, and only when ALL of these hold: the class is eligible in code, the owner has
  approved it (``hold_recovery_approval.json``: expiring, names the approver), no production write was attempted, no writer is running, no reservation is open, the
  class predicate is satisfied now, and the retry budget (per fingerprint and per window) is not spent. A recurrence of the same fingerprint always escalates to a human.

Nothing here deletes anything unconditionally. Ending a hold ARCHIVES it (``holds/archive/<hold_id>__<stamp>.json``: the original record, its file hash and the
resolution) and appends to a SHA-256-chained, append-only journal (``holds/journal.jsonl``). Unknown or legacy (``cdb_hold/1``) holds, a hold whose file hash differs
from the one journaled when it was recorded, and unreadable files are all treated as security-critical.

Liveness is established by the OS advisory locks (``pipeline.lock``, ``admission.lock``) which the OS releases when a process dies; PIDs are never probed (on Windows
``os.kill`` with signal 0 is not a probe).

This module never publishes, never reads a credential and never grants authority (``synthesizes_authorization`` is always false).
"""
from __future__ import annotations

import json
import os
import re
import subprocess
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from local_factory.locking import FileLock
from local_factory.redact import redact

from . import slots as S
from .security import SECRET_PATTERNS
from .util import atomic_write_bytes, atomic_write_json, canonical_json, iso, parse_iso, read_json_or, sha256_bytes, sha256_file, strict_load, utcnow

SCHEMA = "cdb_hold/2"
SCHEMA_LEGACY = "cdb_hold/1"
SCHEMA_ARCHIVE = "cdb_hold_archive/1"
SCHEMA_JOURNAL = "cdb_hold_journal/1"
SCHEMA_APPROVAL = "cdb_hold_recovery_approval/1"
SCHEMA_VERIFIER = "cdb_hold_resolution_verifier/1"
SCHEMA_RECEIPT = "cdb_hold_resolution_receipt/1"
SCHEMA_REPORT = "cdb_hold_report/1"

HOLD_FILE = "HOLD.json"
HOLDS_DIR = "holds"
JOURNAL_FILE = "journal.jsonl"
ARCHIVE_DIR = "archive"
APPROVAL_FILE = "hold_recovery_approval.json"
VERIFIER_FILE = "hold_resolution_verifier.json"
MAX_HOLD_BYTES = 1 << 20
MAX_RESULT_BYTES = 4 << 20
MAX_APPROVAL = timedelta(days=30)
RECEIPT_MAX_AGE = timedelta(days=7)
SKEW = timedelta(minutes=5)
ZERO_HASH = "0" * 64

PROTECTED, HOST, AUTO = "PROTECTED_AUTHORITY", "HOST_OPERATOR", "AUTOMATIC_BOUNDED"
AUTO_BUDGET = {"max_per_fingerprint": 1, "max_per_window": 3, "window_hours": 24}
NO_BUDGET = {"max_per_fingerprint": 0, "max_per_window": 0, "window_hours": 24}


def _c(rank: int, family: str, authority: str, why: str, **extra: Any) -> Dict[str, Any]:
    return {"rank": rank, "family": family, "required_authority": authority, "why": why, "budget": AUTO_BUDGET if family == AUTO else NO_BUDGET, **extra}


# Root-cause classes. ``rank`` orders severity (the highest-ranked reason decides the class of a multi-reason denial). Security-critical == PROTECTED_AUTHORITY.
CLASSES: Dict[str, Dict[str, Any]] = {
    "UNCLASSIFIED": _c(110, PROTECTED, "OPERATOR_REVIEW", "unknown or legacy hold: fail closed until the cause is established and authenticated"),
    "CREDENTIAL_CUSTODY": _c(105, PROTECTED, "CREDENTIAL_CUSTODIAN", "a credential pattern was found where public content was expected"),
    "ARTIFACT_INTEGRITY": _c(100, PROTECTED, "INTEGRITY_REVIEW", "hash mismatch, tampering, unsafe or malformed artifact, shrinking or replayed state"),
    "PARTIAL_PUBLICATION": _c(99, PROTECTED, "PUBLICATION_AUTHORITY", "some customer-visible files changed and others did not"),
    "WRITER_EXCLUSION": _c(97, PROTECTED, "WRITER_CONTROL_AUTHORITY", "a stale or competing writer was detected"),
    "TRANSACTION_STATE": _c(95, PROTECTED, "PUBLICATION_AUTHORITY", "slot replay/republish/blocked, unresolved reservation, consumed candidate or generation regression"),
    "RELEASE_POLICY_VIOLATION": _c(90, PROTECTED, "RELEASE_POLICY_OWNER", "TLP, entitlement, provenance or quality policy was violated"),
    "RELEASE_AUTHORIZATION": _c(85, PROTECTED, "RELEASE_AUTHORITY", "the protected admission refused the candidate or a control was bypassed"),
    "CLOCK_INTEGRITY": _c(80, HOST, "HOST_OPERATOR", "the host clock is behind the ledger or the data is future-dated"),
    "PUBLISHER_STAGE_FAILURE": _c(70, HOST, "HOST_OPERATOR", "a deterministic publisher-stage failure: fix the failed predicate, then resolve", recurrence_guard=True),
    "PLATFORM_PREREQUISITE": _c(60, HOST, "HOST_OPERATOR", "an environment prerequisite of the gate is unavailable"),
    "DATA_FRESHNESS": _c(30, AUTO, "AUTOMATIC_BOUNDED", "the payload aged past the contract before admission; a newer slot produces new data", predicate="newer_slot_due"),
    "LOCK_CONTENTION": _c(20, AUTO, "AUTOMATIC_BOUNDED", "a single-writer lock was busy; retry once every writer is idle", predicate="writers_idle"),
}

# Admission / confirm / verify reason vocabulary (admission.evaluate, admission.confirm, cli). First token before ':' is the key. Unmapped => RELEASE_AUTHORIZATION.
REASON_CLASS: Dict[str, str] = {
    "CANDIDATE_INTEGRITY": "ARTIFACT_INTEGRITY", "TIMESTAMPS_INVALID": "ARTIFACT_INTEGRITY", "SLOT_INVALID": "ARTIFACT_INTEGRITY",
    "PAYLOAD_MISSING": "ARTIFACT_INTEGRITY", "PAYLOAD_INVALID": "ARTIFACT_INTEGRITY",
    "PAYLOAD_FUTURE": "CLOCK_INTEGRITY", "CANDIDATE_FUTURE_DATED": "CLOCK_INTEGRITY", "CLOCK_REGRESSION": "CLOCK_INTEGRITY",
    "PAYLOAD_STALE": "DATA_FRESHNESS", "CANDIDATE_EXPIRED": "DATA_FRESHNESS",
    "SYNTHETIC_CANDIDATE": "RELEASE_AUTHORIZATION", "NOT_PUBLISHABLE": "RELEASE_AUTHORIZATION",
    "PUBLISHED_WITHOUT_PRE_PUBLICATION_VERIFICATION": "RELEASE_AUTHORIZATION", "PARTIAL_WITHOUT_PRE_PUBLICATION_VERIFICATION": "RELEASE_AUTHORIZATION",
    "SLOT_MISMATCH": "TRANSACTION_STATE", "SLOT_REPLAY": "TRANSACTION_STATE", "SLOT_ALREADY_PUBLISHED": "TRANSACTION_STATE", "SLOT_BLOCKED": "TRANSACTION_STATE",
    "RESERVATION_UNRESOLVED": "TRANSACTION_STATE", "CANDIDATE_CONSUMED": "TRANSACTION_STATE", "UNKNOWN_RESERVATION": "TRANSACTION_STATE",
    "GENERATION_ALREADY_PUBLISHED": "TRANSACTION_STATE", "GENERATION_REGRESSION": "TRANSACTION_STATE",
    "FENCE_TOKEN_STALE": "WRITER_EXCLUSION",
    "FRESHNESS_CONTRACT_UNAVAILABLE": "PLATFORM_PREREQUISITE",
    "ADMISSION_BUSY": "LOCK_CONTENTION",
    "DEPLOYED_WORKER_PARITY_NOT_ESTABLISHED": "RELEASE_AUTHORIZATION", "WORKER_WOULD_REFUSE": "RELEASE_AUTHORIZATION", "WORKER_GATE_PUBLICATION_STANDARD": "RELEASE_AUTHORIZATION",
    "WORKER_GATE_UNEVALUATED": "PLATFORM_PREREQUISITE", "SURFACE_UNEVALUATED": "PLATFORM_PREREQUISITE",
    "RESERVATION_CHANGED_DURING_VERIFICATION": "TRANSACTION_STATE",
}
# Families of reason codes emitted by the candidate surface check (surfaces.py) and the Worker gate: an inconsistent candidate is an artifact defect; a refusing gate is an authorization one.
REASON_PREFIX_CLASS = (("REPORT_INDEX", "ARTIFACT_INTEGRITY"), ("GENERATION_POINTER", "ARTIFACT_INTEGRITY"), ("SURFACE_", "ARTIFACT_INTEGRITY"), ("WORKER_GATE", "RELEASE_AUTHORIZATION"))
INTEGRITY_PREFIXES = ("WORKSPACE_", "UNSAFE_ARCHIVE", "INGEST_EVIDENCE_", "STAGE_EVIDENCE_", "CANDIDATE_INTEGRITY", "STATE_SHRANK", "NVD_INTEGRITY", "ARTIFACT_UNSAFE")
# Steps this package owns before the protected hand-off: none of them can write to a customer-visible surface.
PRE_ADMISSION_STEPS = frozenset({"slot", "stages-plan", "stage-venv", "runtime-check", "prepare-workspace", "prepare-workspace-publisher", "ingest", "stages-run",
                                 "build-candidate", "verify-candidate"})
PUBLICATION_STEPS = frozenset({"admission-confirm", "verify-published"})

Clock = Callable[[], datetime]


class HoldError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code, self.detail = code, detail


# ------------------------------------------------------------------------------------------------------------------------------ classification
def _key(value: Any) -> str:
    return re.split(r"[:\s]", str(value).strip(), maxsplit=1)[0].upper()[:64]


def reason_class(key: str) -> Tuple[str, str]:
    """(class, how) for one admission reason key; ``how`` is ``exact``, ``prefix`` or ``default`` (the fail-closed RELEASE_AUTHORIZATION)."""
    if key in REASON_CLASS:
        return REASON_CLASS[key], "exact"
    for prefix, cls in REASON_PREFIX_CLASS:
        if key.startswith(prefix):
            return cls, "prefix"
    return "RELEASE_AUTHORIZATION", "default"


def class_table_problems() -> List[str]:
    """Static invariants of the class table (a repository test runs this): a security-critical class can never be automatic or carry a retry budget."""
    out: List[str] = []
    for name, c in CLASSES.items():
        if c["family"] not in (PROTECTED, HOST, AUTO):
            out.append(f"{name}: unknown family")
        if c["family"] == PROTECTED and c["budget"]["max_per_fingerprint"] != 0:
            out.append(f"{name}: a security-critical class may not carry a retry budget")
        if c["family"] == AUTO and not c.get("predicate"):
            out.append(f"{name}: an automatic class needs a predicate")
        if c["family"] != AUTO and c.get("predicate"):
            out.append(f"{name}: only an automatic class has a predicate")
    for reason, cls in [*REASON_CLASS.items(), *REASON_PREFIX_CLASS]:
        if cls not in CLASSES:
            out.append(f"{reason}: maps to unknown class {cls}")
    return out


def _integrity_class(step: str, reason_key: str, detail: str) -> Tuple[str, str]:
    if reason_key == "ARTIFACT_UNSAFE" and any(code in str(detail) for code in SECRET_PATTERNS):
        return "CREDENTIAL_CUSTODY", "exit7-secret-in-artifact"
    if reason_key.startswith(INTEGRITY_PREFIXES):
        return "ARTIFACT_INTEGRITY", "exit7-integrity-reason"
    if step == "stages-run":
        return "PUBLISHER_STAGE_FAILURE", "exit7-publisher-stage"
    return "ARTIFACT_INTEGRITY", "exit7-default"


def classify(exit_code: int, step: str, reason: str = "", reasons: Sequence[Any] = (), detail: str = "") -> Dict[str, Any]:
    """Root-cause class for one hold. Pure. Anything not positively recognised is UNCLASSIFIED (security-critical)."""
    rk = _key(reason) if reason else ""
    keys = [_key(r) for r in reasons if str(r).strip()]
    per: Dict[str, str] = {}
    if exit_code == 12:
        cls, rule = "PARTIAL_PUBLICATION", "exit12-partial-publication"
    elif exit_code == 11:
        items = keys or ([rk] if rk else ["ADMISSION_DENIED"])
        for k in items:
            per[k] = reason_class(k)[0]
        cls, rule = max(per.values(), key=lambda n: CLASSES[n]["rank"]), "exit11-admission-reasons"
    elif exit_code == 7:
        cls, rule = _integrity_class(step, rk, detail)
    elif exit_code == 6:
        cls, rule = "RELEASE_POLICY_VIOLATION", "exit6-policy"
    else:
        cls, rule = "UNCLASSIFIED", "no-rule"
    c = CLASSES[cls]
    all_auto = bool(per) and all(CLASSES[v]["family"] == AUTO for v in per.values()) if exit_code == 11 else c["family"] == AUTO
    return {"class": cls, "rule": rule, "security_critical": c["family"] == PROTECTED, "family": c["family"], "required_authority": c["required_authority"],
            "auto_recovery_eligible": bool(c["family"] == AUTO and all_auto), "predicate": c.get("predicate"), "retry_budget": dict(c["budget"]),
            "recurrence_guard": bool(c.get("recurrence_guard")), "reason_classes": per, "why": c["why"]}


def fingerprint(step: str, exit_code: int, cls: str, reason_keys: Sequence[str], commit: str) -> str:
    """Identity of a deterministic failure: same stage, same exit, same class, same reasons, same code revision."""
    return sha256_bytes(canonical_json({"step": step, "exit": exit_code, "class": cls, "reasons": sorted(set(reason_keys)), "commit": commit or ""}))[:32]


# ------------------------------------------------------------------------------------------------------------------------------ transaction state
def transaction_state(state_dir: Path, slot: str) -> Dict[str, Any]:
    """What the admission ledger says right now about ``slot`` and about any in-flight publication. Read-only; a missing ledger is a clean state, an unreadable one is not."""
    path = Path(state_dir) / "admission_ledger.json"
    base = {"slot": slot or "", "ledger_present": path.exists(), "available": True, "open_reservation_slots": [], "reservation_for_slot": False, "in_flight_slots": [],
            "blocked_slots": [], "blocked_for_slot": None, "unverified_publication_for_slot": False, "published_for_slot": False, "problem": ""}
    if not path.exists():
        return base
    from .admission import SCHEMA_LEDGER
    doc = read_json_or(path, None)
    if not (isinstance(doc, dict) and doc.get("schema") == SCHEMA_LEDGER and isinstance(doc.get("reservations"), dict) and isinstance(doc.get("blocked_slots"), dict)):
        return {**base, "available": False, "problem": "ADMISSION_LEDGER_UNREADABLE"}
    res, blocked = doc["reservations"], doc["blocked_slots"]
    base["open_reservation_slots"] = sorted(res)
    base["reservation_for_slot"] = bool(slot) and slot in res
    base["in_flight_slots"] = sorted(s for s, r in res.items() if isinstance(r, dict) and r.get("verified_evidence_sha256") and r.get("verified_evidence_sha256") == r.get("evidence_sha256"))
    base["blocked_slots"] = sorted(blocked)
    b = blocked.get(slot) if slot else None
    base["blocked_for_slot"] = (b.get("reason") if isinstance(b, dict) else "BLOCKED") if slot and slot in blocked else None
    base["unverified_publication_for_slot"] = bool(slot) and any(isinstance(u, dict) and u.get("slot") == slot for u in doc.get("unverified_publications", []))
    base["published_for_slot"] = bool(slot) and (doc.get("last_published_slot") == slot or any(isinstance(h, dict) and h.get("slot") == slot for h in doc.get("published_history", [])))
    return base


def production_write(exit_code: int, step: str, tx: Dict[str, Any]) -> Tuple[str, str]:
    """Was a customer-visible write attempted? ``NO`` only when it is provable (a pre-admission step, or an admission with no write evidence); never guessed."""
    if exit_code == 12:
        return "YES", "exit 12 is PARTIAL_PUBLICATION: some public files changed"
    if tx.get("blocked_for_slot") or tx.get("unverified_publication_for_slot") or tx.get("published_for_slot"):
        return "YES", "the admission ledger records a partial, unverified or completed publication for this slot"
    if step in PUBLICATION_STEPS:
        return "POSSIBLE", f"{step} runs after the protected authority's write; its outcome is not in the exit code"
    if tx.get("in_flight_slots") and (not tx.get("slot") or tx["slot"] in tx["in_flight_slots"]):
        return "POSSIBLE", "a reservation was verified for publication and never confirmed"
    if step in PRE_ADMISSION_STEPS:
        return "NO", f"{step} runs before admission; no step of this package can write to a customer-visible surface"
    if not tx.get("available"):
        return "UNKNOWN", "the admission ledger is unreadable"
    if step == "admit":
        return "NO", "admission only reads; a reservation is taken before, never after, the first write"
    return "UNKNOWN", f"step {step!r} is not one this package owns"


# ------------------------------------------------------------------------------------------------------------------------------ journal (append-only, chained)
class Journal:
    """Append-only event log. Every line carries ``digest`` (SHA-256 of its own canonical content) and ``prev`` (the previous line's digest), so editing, deleting or reordering any
    line without recomputing everything after it is detected, the LAST line included. It is tamper-EVIDENT for partial edits; a party who can rewrite the whole state directory
    consistently is outside what a file on that same directory can prove (the state directory is the host's single-writer, access-controlled store)."""

    def __init__(self, state_dir: Path):
        self.path = Path(state_dir) / HOLDS_DIR / JOURNAL_FILE

    @staticmethod
    def _digest(doc: Dict[str, Any]) -> str:
        return sha256_bytes(canonical_json({k: v for k, v in doc.items() if k != "digest"}))

    def read(self) -> Tuple[List[Dict[str, Any]], List[str]]:
        """(events, problems). A torn last line (crash mid-append) is ignored; anything else that does not verify is a problem and stops the read there."""
        if not self.path.exists():
            return [], []
        raw = self.path.read_bytes().decode("utf-8", errors="replace")
        lines = raw.split("\n")
        if lines and lines[-1] != "":
            lines = lines[:-1]
        lines = [ln for ln in lines if ln != ""]
        events: List[Dict[str, Any]] = []
        problems: List[str] = []
        prev = ZERO_HASH
        for n, text in enumerate(lines, 1):
            try:
                ev = json.loads(text)
            except ValueError:
                problems.append(f"line {n}: not JSON")
                break
            if not isinstance(ev, dict) or ev.get("schema") != SCHEMA_JOURNAL or ev.get("seq") != n or ev.get("prev") != prev:
                problems.append(f"line {n}: chain broken")
                break
            if ev.get("digest") != self._digest(ev):
                problems.append(f"line {n}: content does not match its digest")
                break
            ev["_line_sha256"] = prev = ev["digest"]
            events.append(ev)
        return events, problems

    def append(self, event: str, now: datetime, **fields: Any) -> Dict[str, Any]:
        events, problems = self.read()
        if problems:
            raise HoldError("JOURNAL_TAMPERED", "; ".join(problems))
        doc = {"schema": SCHEMA_JOURNAL, "seq": len(events) + 1, "prev": events[-1]["digest"] if events else ZERO_HASH, "at": iso(now), "event": event, **fields}
        doc["digest"] = self._digest(doc)
        text = json.dumps(doc, sort_keys=True, ensure_ascii=False, allow_nan=False)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "ab") as fh:
            fh.write((text + "\n").encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        return doc


# ------------------------------------------------------------------------------------------------------------------------------ reading holds
def hold_path(state_dir: Path) -> Path:
    return Path(state_dir) / HOLD_FILE


def load_active(state_dir: Path) -> Optional[Dict[str, Any]]:
    """The active hold as {path, sha256, doc, readable, legacy, problem}; None when there is no HOLD.json. Never raises on a bad file: a bad file is a (fail-closed) hold."""
    p = hold_path(state_dir)
    if not p.exists():
        return None
    out: Dict[str, Any] = {"path": str(p), "sha256": "", "doc": None, "readable": False, "legacy": False, "problem": ""}
    try:
        raw = p.read_bytes()
        out["sha256"] = sha256_bytes(raw)
        if len(raw) > MAX_HOLD_BYTES:
            raise ValueError("larger than the hold size limit")
        doc = json.loads(raw.decode("utf-8-sig"))
        if not isinstance(doc, dict):
            raise ValueError("not a JSON object")
    except (OSError, ValueError) as exc:
        out["problem"] = f"HOLD_UNREADABLE: {str(exc)[:200]}"
        return out
    out["doc"] = doc
    if doc.get("schema") == SCHEMA:
        out["readable"] = True
    elif doc.get("schema") == SCHEMA_LEGACY:
        out.update(readable=True, legacy=True)
    else:
        out["problem"] = "HOLD_SCHEMA_UNKNOWN"
    return out


def _unclassified() -> Dict[str, Any]:
    """A cdb_hold/1 (or unreadable) hold seen through the v2 lens: always UNCLASSIFIED, security-critical, never automatic."""
    c = CLASSES["UNCLASSIFIED"]
    return {"class": "UNCLASSIFIED", "rule": "legacy-or-unreadable", "security_critical": True, "family": c["family"], "required_authority": c["required_authority"],
            "auto_recovery_eligible": False, "predicate": None, "retry_budget": dict(c["budget"]), "recurrence_guard": False, "reason_classes": {}, "why": c["why"]}


def _evidence_ref(role: str, path: Optional[str]) -> Optional[Dict[str, Any]]:
    if not path:
        return None
    p = Path(path)
    if not p.is_file():
        return {"role": role, "path": str(p), "present": False}
    return {"role": role, "path": str(p), "present": True, "sha256": sha256_file(p), "bytes": p.stat().st_size}


def _result_fields(path: Optional[str]) -> Dict[str, Any]:
    """Bounded read of the failed command's own result document: only the reason vocabulary, never free content."""
    out: Dict[str, Any] = {"reason": "", "detail": "", "reasons": []}
    if not path or not Path(path).is_file() or Path(path).stat().st_size > MAX_RESULT_BYTES:
        return out
    try:
        doc = strict_load(Path(path), MAX_RESULT_BYTES)
    except (OSError, ValueError):
        return out
    if not isinstance(doc, dict):
        return out
    out["reason"] = str(doc.get("reason") or "")[:200]
    out["detail"] = redact(str(doc.get("detail") or ""), 400)
    summ = doc.get("summary")
    if isinstance(summ, dict) and isinstance(summ.get("reasons"), list):
        out["reasons"] = [str(x)[:200] for x in summ["reasons"][:40]]
    return out


def _approx_window(events: List[Dict[str, Any]], now: datetime, hours: int) -> int:
    floor = now - timedelta(hours=hours)
    return sum(1 for e in events if e.get("event") == "RECOVERED" and (parse_iso(e.get("at")) or now) >= floor)


def budget_used(events: List[Dict[str, Any]], fp: str, now: datetime, budget: Dict[str, Any]) -> Dict[str, Any]:
    per_fp = sum(1 for e in events if e.get("event") == "RECOVERED" and e.get("fingerprint") == fp)
    window = _approx_window(events, now, int(budget["window_hours"]))
    return {**budget, "used_for_fingerprint": per_fp, "used_in_window": window,
            "remaining": max(0, min(budget["max_per_fingerprint"] - per_fp, budget["max_per_window"] - window))}


# ------------------------------------------------------------------------------------------------------------------------------ recording
def record(state_dir: Path, *, run_id: str, step: str, exit_code: int, slot: str = "", commit: str = "", result_json: Optional[str] = None,
           stderr_log: Optional[str] = None, extra_evidence: Sequence[str] = (), reason: str = "", detail: str = "", now: Optional[datetime] = None) -> Dict[str, Any]:
    """Write the classified active hold. An existing hold is NEVER overwritten, except the adapter's own minimal ``cdb_hold/1`` marker for the same run and step."""
    now = now or utcnow()
    sd = Path(state_dir)
    sd.mkdir(parents=True, exist_ok=True)
    if not isinstance(exit_code, int) or exit_code < 1 or exit_code > 255:
        raise ValueError("exit_code must be 1..255")
    if not re.match(r"^[A-Za-z0-9_.:-]{1,64}$", run_id or "") or not re.match(r"^[A-Za-z0-9_.:-]{1,64}$", step or ""):
        raise ValueError("run_id and step must match [A-Za-z0-9_.:-]{1,64}")
    lock = FileLock(sd / HOLDS_DIR / "holds.lock")
    if not lock.try_acquire():
        raise HoldError("HOLDS_BUSY", "another hold operation is in progress")
    try:
        existing = load_active(sd)
        if existing is not None:
            d = existing["doc"] or {}
            minimal_same_run = existing["legacy"] and d.get("run_id") == run_id and d.get("step") == step
            if not minimal_same_run:
                return {"ok": False, "reason": "HOLD_ALREADY_ACTIVE", "active_hold_id": (d.get("hold_id") if isinstance(d, dict) else None), "sha256": existing["sha256"]}
        fields = _result_fields(result_json)
        reason = reason or fields["reason"]
        detail = detail or fields["detail"]
        cls = classify(exit_code, step, reason, fields["reasons"], detail)
        reason_keys = list(cls["reason_classes"]) or ([_key(reason)] if reason else [])
        fp = fingerprint(step, exit_code, cls["class"], reason_keys, commit)
        tx = transaction_state(sd, slot)
        attempted, basis = production_write(exit_code, step, tx)
        if _key(reason) in ("PUBLISHED_WITHOUT_PRE_PUBLICATION_VERIFICATION", "PARTIAL_WITHOUT_PRE_PUBLICATION_VERIFICATION"):
            attempted, basis = "YES", "admission-confirm recorded a customer-visible write that skipped the pre-publication verification"
        reconcile = attempted != "NO" or bool(tx["reservation_for_slot"]) or bool(tx["blocked_for_slot"]) or cls["class"] in ("PARTIAL_PUBLICATION", "TRANSACTION_STATE") or not tx["available"]
        journal = Journal(sd)
        events, jproblems = journal.read()
        evidence = [e for e in (_evidence_ref("stage_result", result_json), _evidence_ref("stderr_log", stderr_log), *[_evidence_ref("extra", x) for x in extra_evidence]) if e]
        hold_id = f"hold-{run_id}-{sha256_bytes(f'{step}|{exit_code}|{reason}'.encode())[:8]}"
        doc = {"schema": SCHEMA, "hold_id": hold_id, "created_at": iso(now), "run": {"run_id": run_id, "slot": slot or None, "commit": commit or None},
               "failed_stage": {"step": step, "exit_code": exit_code, "reason": reason[:200], "detail": detail[:400], "reasons": fields["reasons"]},
               "root_cause": {"class": cls["class"], "rule": cls["rule"], "security_critical": cls["security_critical"], "why": cls["why"], "reason_classes": cls["reason_classes"]},
               "evidence": evidence,
               "production_write": {"attempted": attempted, "basis": basis},
               "transaction": {"reconciliation_required": reconcile, "snapshot": tx},
               "recovery": {"automatic_recovery_permitted": cls["auto_recovery_eligible"], "predicate": cls["predicate"], "fingerprint": fp,
                            "retry_budget": budget_used(events, fp, now, cls["retry_budget"]), "requires_owner_approval": cls["auto_recovery_eligible"],
                            "recurrence_guard": cls["recurrence_guard"]},
               "required_authority": {"family": cls["family"], "authority": cls["required_authority"]},
               "resolution": None, "synthesizes_authorization": False}
        atomic_write_json(hold_path(sd), doc)                      # the hold exists first: a journal failure can never leave the pipeline un-held
        sha = sha256_file(hold_path(sd))
        out = {"ok": True, "reason": "HOLD_RECORDED", "hold_id": hold_id, "hold_sha256": sha, "class": cls["class"], "production_write": attempted,
               "reconciliation_required": reconcile, "automatic_recovery_permitted": cls["auto_recovery_eligible"], "journal": "RECORDED"}
        if jproblems:
            out["journal"] = "JOURNAL_TAMPERED: " + "; ".join(jproblems)[:200]
        else:
            try:
                journal.append("RECORDED", now, hold_id=hold_id, hold_sha256=sha, **{"class": cls["class"]}, fingerprint=fp, step=step, exit_code=exit_code)
            except (HoldError, OSError) as exc:
                out["journal"] = f"JOURNAL_WRITE_FAILED: {str(exc)[:160]}"
        return out
    finally:
        lock.release()


# ------------------------------------------------------------------------------------------------------------------------------ the view of an active hold
def view_of(active: Dict[str, Any]) -> Dict[str, Any]:
    """Normalised, FRESHLY CLASSIFIED view of the active hold. Family, authority and budget come from the class table, never from the file's own claims; a hold whose recorded
    class differs from the one the current code derives is flagged (``class_drift``) and the stricter of the two decides."""
    doc, sha = active["doc"], active["sha256"]
    if active["readable"] and not active["legacy"]:
        try:
            fs, run = doc["failed_stage"], doc["run"]
            recorded = doc["root_cause"]["class"]
            if recorded not in CLASSES:
                raise ValueError("unknown class")
            fresh = classify(int(fs["exit_code"]), str(fs["step"]), str(fs.get("reason") or ""), list(fs.get("reasons") or []), str(fs.get("detail") or ""))
            chosen = fresh if CLASSES[fresh["class"]]["rank"] >= CLASSES[recorded]["rank"] else _for_class(recorded)
            return {"kind": "V2", "hold_id": str(doc["hold_id"]), "created_at": doc.get("created_at"), "step": str(fs["step"]), "exit_code": int(fs["exit_code"]),
                    "reason": str(fs.get("reason") or ""), "slot": run.get("slot"), "commit": run.get("commit"), "run_id": run.get("run_id"),
                    "classification": chosen, "recorded_class": recorded, "class_drift": recorded != fresh["class"],
                    "fingerprint": str((doc.get("recovery") or {}).get("fingerprint") or ""),
                    "production_write": str((doc.get("production_write") or {}).get("attempted") or "UNKNOWN"),
                    "reconciliation_required": bool((doc.get("transaction") or {}).get("reconciliation_required", True)),
                    "evidence": list(doc.get("evidence") or [])}
        except (KeyError, TypeError, AttributeError, ValueError):
            pass
    d = doc if isinstance(doc, dict) else {}
    return {"kind": "LEGACY" if active["legacy"] else "UNREADABLE", "hold_id": "legacy-" + sha[:12], "created_at": d.get("at"), "step": str(d.get("step") or ""),
            "exit_code": d.get("exit_code") if isinstance(d.get("exit_code"), int) else None, "reason": str(d.get("reason") or ""), "slot": None, "commit": None,
            "run_id": d.get("run_id"), "classification": _unclassified(), "recorded_class": "UNCLASSIFIED", "class_drift": False, "fingerprint": "",
            "production_write": "UNKNOWN", "reconciliation_required": True, "evidence": []}


def _for_class(name: str) -> Dict[str, Any]:
    c = CLASSES[name]
    return {"class": name, "rule": "recorded-class-stricter", "security_critical": c["family"] == PROTECTED, "family": c["family"], "required_authority": c["required_authority"],
            "auto_recovery_eligible": False, "predicate": c.get("predicate"), "retry_budget": dict(c["budget"]), "recurrence_guard": bool(c.get("recurrence_guard")),
            "reason_classes": {}, "why": c["why"]}


# ------------------------------------------------------------------------------------------------------------------------------ owner approval
def load_approval(state_dir: Path, now: datetime) -> Dict[str, Any]:
    """The owner's explicit, expiring approval of automatic recovery for named classes. There is no writer for it in this package: a person creates the file."""
    p = Path(state_dir) / APPROVAL_FILE
    out: Dict[str, Any] = {"present": p.exists(), "valid": False, "problems": [], "approved_classes": [], "approved_by": None, "expires_at": None, "sha256": ""}
    if not p.exists():
        out["problems"].append("NOT_APPROVED: no hold_recovery_approval.json (automatic recovery is off until the owner approves named classes)")
        return out
    try:
        out["sha256"] = sha256_file(p)
        doc = strict_load(p, 64 * 1024)
    except (OSError, ValueError) as exc:
        out["problems"].append(f"APPROVAL_UNREADABLE: {str(exc)[:160]}")
        return out
    if not isinstance(doc, dict) or set(doc) != {"schema", "approved_classes", "approved_by", "approved_at", "expires_at"} or doc.get("schema") != SCHEMA_APPROVAL:
        out["problems"].append("APPROVAL_SHAPE: exactly schema, approved_classes, approved_by, approved_at, expires_at")
        return out
    classes, by = doc["approved_classes"], doc["approved_by"]
    at, exp = parse_iso(doc["approved_at"]), parse_iso(doc["expires_at"])
    if not (isinstance(classes, list) and classes and all(isinstance(c, str) and c in CLASSES and CLASSES[c]["family"] == AUTO for c in classes)):
        out["problems"].append("APPROVAL_CLASSES: a non-empty list of automatic-eligible class names")
    if not (isinstance(by, str) and 2 <= len(by.strip()) <= 120):
        out["problems"].append("APPROVAL_APPROVER: name the approver (2..120 characters)")
    if at is None or exp is None:
        out["problems"].append("APPROVAL_TIMES: approved_at and expires_at must be ISO-8601 UTC")
    else:
        if at > now + SKEW:
            out["problems"].append("APPROVAL_FUTURE: approved_at is in the future")
        if exp <= now:
            out["problems"].append("APPROVAL_EXPIRED")
        if exp - at > MAX_APPROVAL:
            out["problems"].append(f"APPROVAL_TOO_LONG: at most {MAX_APPROVAL.days} days")
    out["approved_classes"] = sorted(set(classes)) if isinstance(classes, list) and all(isinstance(c, str) for c in classes) else []
    out["approved_by"], out["expires_at"] = (by if isinstance(by, str) else None), doc["expires_at"] if isinstance(doc.get("expires_at"), str) else None
    out["valid"] = not out["problems"]
    return out


# ------------------------------------------------------------------------------------------------------------------------------ state checks
def _lock_free(path: Path) -> bool:
    """True when no process holds ``path`` (OS advisory lock; released by the OS at process death). A lock file that does not exist is free and is not created."""
    if not Path(path).exists():
        return True
    lk = FileLock(path)
    if lk.try_acquire():
        lk.release()
        return True
    return False


def _check(name: str, ok: bool, detail: str = "") -> Dict[str, Any]:
    return {"name": name, "ok": bool(ok), "detail": detail}


def _newer_slot_due(slot: Optional[str], now: datetime) -> Tuple[bool, str]:
    if not slot:
        return False, "the hold records no slot"
    try:
        held = S.parse_slot_id(slot)
    except ValueError as exc:
        return False, str(exc)
    cur = S.slot_floor(now)
    return cur.start > held.start, f"held slot {held.id}; latest started slot {cur.id}"


def writer_checks(sd: Path) -> List[Dict[str, Any]]:
    pl, al = _lock_free(sd / "pipeline.lock"), _lock_free(sd / "admission.lock")
    return [_check("writers_idle", pl and al, "pipeline.lock and admission.lock are free" if pl and al else
                   "pipeline.lock is held by a live process" if not pl else "admission.lock is held by a live process")]


def transaction_checks(sd: Path, view: Dict[str, Any], *, strict: bool) -> List[Dict[str, Any]]:
    """``strict`` (automatic recovery): no reservation open anywhere. Otherwise: nothing open or blocked for the held slot, and nothing in flight anywhere."""
    tx = transaction_state(sd, view.get("slot") or "")
    bad = []
    if not tx["available"]:
        bad.append(tx["problem"])
    if tx["reservation_for_slot"]:
        bad.append("an unconfirmed reservation is open for the held slot")
    if tx["blocked_for_slot"]:
        bad.append(f"the held slot is blocked ({tx['blocked_for_slot']})")
    if tx["unverified_publication_for_slot"]:
        bad.append("an unverified publication is recorded for the held slot")
    if tx["in_flight_slots"]:
        bad.append(f"a reservation is verified for publication and unconfirmed ({','.join(tx['in_flight_slots'])})")
    if strict and tx["open_reservation_slots"]:
        bad.append(f"a reservation is open ({','.join(tx['open_reservation_slots'])})")
    return [_check("transaction_clean", not bad, "; ".join(bad) if bad else "no open, blocked or in-flight transaction")]


def journal_checks(active: Dict[str, Any], view: Dict[str, Any], events: List[Dict[str, Any]], problems: List[str]) -> Tuple[List[Dict[str, Any]], bool]:
    """(checks, tampered). A v2 hold must have been journaled with exactly this file's hash; a different hash means the file was edited after it was recorded."""
    checks = [_check("journal_intact", not problems, "; ".join(problems) if problems else f"{len(events)} chained events")]
    tampered = bool(problems)
    if view["kind"] == "V2":
        rec = next((e for e in reversed(events) if e.get("event") == "RECORDED" and e.get("hold_id") == view["hold_id"]), None)
        if rec is None:
            checks.append(_check("hold_journaled", False, "no RECORDED journal event for this hold (hand-written or journal write failed)"))
        elif rec.get("hold_sha256") != active["sha256"]:
            checks.append(_check("hold_journaled", False, "HOLD.json differs from the file that was journaled when it was recorded"))
            tampered = True
        else:
            checks.append(_check("hold_journaled", True, "file hash equals the journaled hash"))
    return checks, tampered


def recovery_assessment(sd: Path, active: Dict[str, Any], view: Dict[str, Any], events: List[Dict[str, Any]], problems: List[str], now: datetime) -> Dict[str, Any]:
    """Every precondition of AUTOMATIC recovery, all evaluated (no short-circuit) so a report shows everything that is wrong."""
    cls = view["classification"]
    checks, tampered = journal_checks(active, view, events, problems)
    approval = load_approval(sd, now)
    checks.append(_check("class_auto_eligible", cls["auto_recovery_eligible"] and cls["family"] == AUTO and view["kind"] == "V2" and not view["class_drift"],
                         f"class {cls['class']} ({cls['family']})" + ("; recorded class differs from the class current code derives" if view["class_drift"] else "")))
    ok_appr = approval["valid"] and cls["class"] in approval["approved_classes"]
    checks.append(_check("owner_approval", ok_appr, f"approved by {approval['approved_by']} until {approval['expires_at']}" if ok_appr else
                         "; ".join(approval["problems"]) or f"class {cls['class']} is not in the approved classes"))
    checks.append(_check("no_production_write", view["production_write"] == "NO" and not view["reconciliation_required"],
                         f"production write: {view['production_write']}; reconciliation required: {view['reconciliation_required']}"))
    checks.extend(writer_checks(sd))
    checks.extend(transaction_checks(sd, view, strict=True))
    bud = budget_used(events, view["fingerprint"], now, cls["retry_budget"])
    checks.append(_check("retry_budget", bool(view["fingerprint"]) and bud["remaining"] > 0,
                         f"{bud['used_for_fingerprint']}/{bud['max_per_fingerprint']} for this fingerprint, {bud['used_in_window']}/{bud['max_per_window']} in {bud['window_hours']} h"))
    if cls["predicate"] == "newer_slot_due":
        ok, detail = _newer_slot_due(view["slot"], now)
        checks.append(_check("predicate:newer_slot_due", ok, detail))
    elif cls["predicate"] == "writers_idle":
        checks.append(_check("predicate:writers_idle", all(c["ok"] for c in checks if c["name"] == "writers_idle"), "the single-writer locks are free now"))
    else:
        checks.append(_check("predicate", False, "this class has no recovery predicate"))
    blocked = [c["name"] for c in checks if not c["ok"]]
    return {"permitted": not blocked and not tampered, "tampered": tampered, "checks": checks, "blocked_by": blocked, "approval": {k: approval[k] for k in
            ("present", "valid", "approved_classes", "approved_by", "expires_at", "sha256")}, "retry_budget": bud}


def verdict_of(view: Optional[Dict[str, Any]], assessment: Optional[Dict[str, Any]]) -> str:
    if view is None:
        return "NO_ACTIVE_HOLD"
    if assessment and assessment["tampered"]:
        return "HOLD_TAMPERED"
    cls = view["classification"]
    if cls["family"] == PROTECTED:
        return "PROTECTED_RESOLUTION_REQUIRED"
    if cls["family"] == HOST:
        return "OPERATOR_RESOLUTION_REQUIRED"
    return "AUTO_RECOVERABLE" if assessment and assessment["permitted"] else "RECOVERY_BLOCKED"


# ------------------------------------------------------------------------------------------------------------------------------ archive + clear
def _archive(sd: Path, active: Dict[str, Any], view: Dict[str, Any], resolution: Dict[str, Any], now: datetime) -> Tuple[Path, Path]:
    """Preserve the original bytes AND a resolution wrapper under a unique name. Nothing is overwritten and nothing in the archive is ever deleted."""
    adir = sd / HOLDS_DIR / ARCHIVE_DIR
    adir.mkdir(parents=True, exist_ok=True)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    base, n = f"{view['hold_id']}__{stamp}", 0
    while (adir / f"{base}.resolution.json").exists() or (adir / f"{base}.hold.json").exists():
        n += 1
        base = f"{view['hold_id']}__{stamp}-{n}"
    original, wrapper = adir / f"{base}.hold.json", adir / f"{base}.resolution.json"
    atomic_write_bytes(original, Path(active["path"]).read_bytes())
    if sha256_file(original) != active["sha256"]:
        raise HoldError("ARCHIVE_COPY_MISMATCH", "the archived copy differs from HOLD.json; nothing was cleared")
    atomic_write_json(wrapper, {"schema": SCHEMA_ARCHIVE, "hold_id": view["hold_id"], "hold_file_sha256": active["sha256"], "original_file": original.name,
                                "class": view["classification"]["class"], "fingerprint": view["fingerprint"], "resolution": resolution})
    return original, wrapper


def _clear(sd: Path, journal: Journal, event: str, now: datetime, view: Dict[str, Any], active: Dict[str, Any], wrapper: Path, **fields: Any) -> None:
    """Order matters: archive (done) -> journal -> remove HOLD.json. A crash between the last two is completed by ``_finish_interrupted``."""
    journal.append(event, now, hold_id=view["hold_id"], hold_sha256=active["sha256"], fingerprint=view["fingerprint"], archive=wrapper.name,
                   **{"class": view["classification"]["class"]}, **fields)
    hold_path(sd).unlink(missing_ok=True)


def _finish_interrupted(sd: Path, active: Dict[str, Any], view: Dict[str, Any], events: List[Dict[str, Any]]) -> bool:
    done = next((e for e in reversed(events) if e.get("event") in ("RECOVERED", "RESOLVED") and e.get("hold_id") == view["hold_id"]
                 and e.get("hold_sha256") == active["sha256"]), None)
    if done and (sd / HOLDS_DIR / ARCHIVE_DIR / str(done.get("archive"))).is_file():
        hold_path(sd).unlink(missing_ok=True)
        return True
    return False


def _public(view: Dict[str, Any], active: Dict[str, Any]) -> Dict[str, Any]:
    cls = view["classification"]
    return {"hold_id": view["hold_id"], "kind": view["kind"], "hold_sha256": active["sha256"], "class": cls["class"], "security_critical": cls["security_critical"],
            "family": cls["family"], "required_authority": cls["required_authority"], "step": view["step"], "exit_code": view["exit_code"], "reason": view["reason"],
            "slot": view["slot"], "run_id": view["run_id"], "production_write": view["production_write"], "reconciliation_required": view["reconciliation_required"],
            "automatic_recovery_permitted": cls["auto_recovery_eligible"], "fingerprint": view["fingerprint"], "class_drift": view["class_drift"],
            "evidence": view["evidence"], "problem": active.get("problem") or None}


# ------------------------------------------------------------------------------------------------------------------------------ bounded automatic recovery
def recover(state_dir: Path, *, now: Optional[datetime] = None, dry_run: bool = False) -> Dict[str, Any]:
    """Archive the active hold ONLY when every precondition of its class's bounded automatic recovery holds. Otherwise change nothing and say exactly why."""
    now = now or utcnow()
    sd = Path(state_dir)
    lock = FileLock(sd / HOLDS_DIR / "holds.lock")
    if not lock.try_acquire():
        return {"ok": False, "reason": "HOLDS_BUSY", "changed": False}
    try:
        active = load_active(sd)
        if active is None:
            return {"ok": True, "reason": "NO_ACTIVE_HOLD", "changed": False}
        view = view_of(active)
        journal = Journal(sd)
        events, jproblems = journal.read()
        if not jproblems and _finish_interrupted(sd, active, view, events):
            return {"ok": True, "reason": "RECOVERY_COMPLETED_AFTER_INTERRUPTION", "changed": True, "hold_id": view["hold_id"]}
        a = recovery_assessment(sd, active, view, events, jproblems, now)
        base = {"hold": _public(view, active), "checks": a["checks"], "blocked_by": a["blocked_by"], "retry_budget": a["retry_budget"], "approval": a["approval"]}
        if not a["permitted"]:
            if not dry_run and not jproblems:
                sig = sha256_bytes(canonical_json({"h": view["hold_id"], "s": active["sha256"], "b": a["blocked_by"]}))[:16]
                if not any(e.get("event") == "RECOVERY_REFUSED" and e.get("signature") == sig for e in events[-20:]):
                    try:
                        journal.append("RECOVERY_REFUSED", now, hold_id=view["hold_id"], hold_sha256=active["sha256"], signature=sig, blocked_by=a["blocked_by"])
                    except (HoldError, OSError):
                        pass
            return {"ok": False, "reason": "HOLD_TAMPERED" if a["tampered"] else "RECOVERY_NOT_PERMITTED", "changed": False, **base}
        if dry_run:
            return {"ok": True, "reason": "RECOVERY_PERMITTED_DRY_RUN", "changed": False, **base}
        res = {"status": "RESOLVED", "kind": AUTO, "at": iso(now), "by": "automatic bounded recovery", "checks": a["checks"], "approval": a["approval"],
               "retry_budget": a["retry_budget"], "predicate": view["classification"]["predicate"], "synthesizes_authorization": False}
        _original, wrapper = _archive(sd, active, view, res, now)
        _clear(sd, journal, "RECOVERED", now, view, active, wrapper, approval_sha256=a["approval"]["sha256"], predicate=view["classification"]["predicate"])
        return {"ok": True, "reason": "RECOVERED", "changed": True, "archive": wrapper.name, **base}
    finally:
        lock.release()


# ------------------------------------------------------------------------------------------------------------------------------ authenticated / operator resolution
OPERATOR_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 _.@\\-]{1,119}$")


def validate_receipt(doc: Any, view: Dict[str, Any], hold_sha256: str, now: datetime) -> List[str]:
    """Shape and BINDING of a resolution receipt. The issuer's identity is NOT established here: that is the verifier's job."""
    if not isinstance(doc, dict) or set(doc) != {"schema", "hold_id", "hold_sha256", "authority", "resolution", "issuer", "issued_at", "evidence_refs"}:
        return ["RECEIPT_SHAPE: exactly schema, hold_id, hold_sha256, authority, resolution, issuer, issued_at, evidence_refs"]
    out: List[str] = []
    if doc["schema"] != SCHEMA_RECEIPT:
        out.append("RECEIPT_SCHEMA")
    if doc["hold_id"] != view["hold_id"]:
        out.append("RECEIPT_HOLD_ID: not issued for this hold")
    if doc["hold_sha256"] != hold_sha256:
        out.append("RECEIPT_HOLD_HASH: not issued for these exact hold bytes")
    if doc["authority"] != view["classification"]["required_authority"]:
        out.append(f"RECEIPT_AUTHORITY: this hold needs {view['classification']['required_authority']}")
    for k in ("resolution", "issuer"):
        if not (isinstance(doc[k], str) and 2 <= len(doc[k].strip()) <= 200):
            out.append(f"RECEIPT_{k.upper()}: 2..200 characters")
    when, created = parse_iso(doc["issued_at"]), parse_iso(view.get("created_at"))
    if when is None:
        out.append("RECEIPT_ISSUED_AT: ISO-8601 UTC")
    else:
        if when > now + SKEW:
            out.append("RECEIPT_FUTURE")
        if now - when > RECEIPT_MAX_AGE:
            out.append("RECEIPT_EXPIRED")
        if created is not None and when < created - SKEW:
            out.append("RECEIPT_PREDATES_HOLD")
    refs = doc["evidence_refs"]
    if not (isinstance(refs, list) and len(refs) <= 20 and all(isinstance(x, str) and 1 <= len(x) <= 300 for x in refs)):
        out.append("RECEIPT_EVIDENCE_REFS: at most 20 strings")
    return out


def load_verifier(state_dir: Path) -> Dict[str, Any]:
    """The host-owned command that authenticates a receipt (``hold_resolution_verifier.json``). Absent => security-critical holds cannot be ended by this tool."""
    p = Path(state_dir) / VERIFIER_FILE
    if not p.exists():
        return {"configured": False, "problem": "RESOLUTION_VERIFIER_NOT_CONFIGURED"}
    try:
        doc = strict_load(p, 64 * 1024)
    except (OSError, ValueError) as exc:
        return {"configured": False, "problem": f"VERIFIER_UNREADABLE: {str(exc)[:120]}"}
    ok = (isinstance(doc, dict) and set(doc) == {"schema", "argv", "timeout_s"} and doc.get("schema") == SCHEMA_VERIFIER and isinstance(doc["argv"], list)
          and 1 <= len(doc["argv"]) <= 20 and all(isinstance(x, str) and x for x in doc["argv"]) and type(doc["timeout_s"]) is int and 1 <= doc["timeout_s"] <= 120)
    if not ok:
        return {"configured": False, "problem": "VERIFIER_SHAPE: exactly schema, argv (list of strings), timeout_s (1..120)"}
    return {"configured": True, "argv": list(doc["argv"]), "timeout_s": doc["timeout_s"], "sha256": sha256_file(p), "problem": ""}


def _scrubbed_env() -> Dict[str, str]:
    keep = ("PATH", "SystemRoot", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE", "COMSPEC", "PATHEXT")
    return {k: v for k, v in os.environ.items() if k in keep}


def run_verifier(cfg: Dict[str, Any], receipt: Path, hold_id: str, hold_sha256: str) -> Tuple[bool, str]:
    """Run the host's verifier (argv list, no shell, scrubbed environment, bounded time). Exit 0 == the receipt is authenticated; anything else is not."""
    subst = {"${RECEIPT}": str(receipt), "${HOLD_ID}": hold_id, "${HOLD_SHA256}": hold_sha256}
    argv = [subst.get(x, x) for x in cfg["argv"]]
    try:
        r = subprocess.run(argv, capture_output=True, timeout=cfg["timeout_s"], shell=False, env=_scrubbed_env(), check=False)
    except subprocess.TimeoutExpired:
        return False, f"verifier timed out after {cfg['timeout_s']}s"
    except OSError as exc:
        return False, f"verifier could not start: {str(exc)[:120]}"
    tail = redact((r.stdout + r.stderr).decode("utf-8", errors="replace")[-300:], 300)
    return r.returncode == 0, f"verifier exit {r.returncode}" + (f": {tail}" if r.returncode else "")


def resolve(state_dir: Path, *, hold_id: str, confirm_hold_id: str, operator: str, evidence_file: str, note: str = "", receipt_file: Optional[str] = None,
            now: Optional[datetime] = None, verifier: Callable[..., Tuple[bool, str]] = run_verifier) -> Dict[str, Any]:
    """End the active hold by OPERATOR (host classes) or by AUTHENTICATED receipt (security-critical classes). Always archives; never deletes; never self-authorizes."""
    now = now or utcnow()
    sd = Path(state_dir)
    if not OPERATOR_RE.match(operator or ""):
        raise ValueError("--operator: name the person resolving the hold (2..120 characters)")
    if confirm_hold_id != hold_id:
        return {"ok": False, "reason": "CONFIRMATION_MISMATCH", "changed": False, "detail": "--confirm-hold-id must repeat --hold-id exactly"}
    ev = Path(evidence_file or "")
    if not ev.is_file():
        return {"ok": False, "reason": "EVIDENCE_REQUIRED", "changed": False, "detail": "--evidence must be an existing file that shows the failed predicate was corrected"}
    lock = FileLock(sd / HOLDS_DIR / "holds.lock")
    if not lock.try_acquire():
        return {"ok": False, "reason": "HOLDS_BUSY", "changed": False}
    try:
        active = load_active(sd)
        if active is None:
            return {"ok": True, "reason": "NO_ACTIVE_HOLD", "changed": False}
        view = view_of(active)
        if view["hold_id"] != hold_id:
            return {"ok": False, "reason": "HOLD_ID_MISMATCH", "changed": False, "active_hold_id": view["hold_id"]}
        journal = Journal(sd)
        events, jproblems = journal.read()
        if not jproblems and _finish_interrupted(sd, active, view, events):
            return {"ok": True, "reason": "RESOLUTION_COMPLETED_AFTER_INTERRUPTION", "changed": True, "hold_id": hold_id}
        jchecks, tampered = journal_checks(active, view, events, jproblems)
        base: Dict[str, Any] = {"hold": _public(view, active), "changed": False}
        refuse = [c for c in jchecks if not c["ok"]]
        if refuse:
            return {"ok": False, "reason": "HOLD_TAMPERED" if tampered else "HOLD_NOT_JOURNALED", "checks": jchecks, **base}
        cls = view["classification"]
        checks = list(jchecks) + writer_checks(sd) + transaction_checks(sd, view, strict=False)
        if cls["recurrence_guard"] and view["fingerprint"] and any(e.get("event") in ("RESOLVED", "RECOVERED") and e.get("fingerprint") == view["fingerprint"] for e in events):
            checks.append(_check("deterministic_recurrence", False, "this exact failure (same stage, reasons and commit) was already resolved once: change the code or the input, then it is a new failure"))
        bad = [c["name"] for c in checks if not c["ok"]]
        if bad:
            return {"ok": False, "reason": "RESOLUTION_PRECONDITION_FAILED", "checks": checks, "blocked_by": bad, **base}
        receipt_info: Optional[Dict[str, Any]] = None
        if cls["family"] == PROTECTED:
            if not receipt_file or not Path(receipt_file).is_file():
                return {"ok": False, "reason": "AUTHENTICATED_RESOLUTION_REQUIRED", "checks": checks, **base,
                        "detail": f"{cls['required_authority']} must issue a {SCHEMA_RECEIPT} bound to {view['hold_id']} and {active['sha256']}; pass it with --receipt"}
            try:
                rdoc = strict_load(Path(receipt_file), 64 * 1024)
            except (OSError, ValueError) as exc:
                return {"ok": False, "reason": "RECEIPT_UNREADABLE", "detail": str(exc)[:160], **base}
            problems = validate_receipt(rdoc, view, active["sha256"], now)
            if problems:
                return {"ok": False, "reason": "RECEIPT_REJECTED", "problems": problems, "checks": checks, **base}
            cfg = load_verifier(sd)
            if not cfg["configured"]:
                return {"ok": False, "reason": "RESOLUTION_VERIFIER_NOT_CONFIGURED" if cfg["problem"].startswith("RESOLUTION_VERIFIER_NOT") else "VERIFIER_INVALID",
                        "detail": cfg["problem"] + ": this repository cannot authenticate the protected authority's receipts; the host must configure the verifier it owns", "checks": checks, **base}
            ok, why = verifier(cfg, Path(receipt_file), view["hold_id"], active["sha256"])
            if not ok:
                return {"ok": False, "reason": "RECEIPT_NOT_AUTHENTICATED", "detail": why, "checks": checks, **base}
            receipt_info = {"path": str(receipt_file), "sha256": sha256_file(Path(receipt_file)), "issuer": rdoc["issuer"], "issued_at": rdoc["issued_at"],
                            "authority": rdoc["authority"], "resolution": rdoc["resolution"], "verifier": {"config_sha256": cfg["sha256"], "result": why}}
        res = {"status": "RESOLVED", "kind": cls["family"], "at": iso(now), "by": operator, "note": redact(note, 500), "checks": checks, "synthesizes_authorization": False,
               "evidence": {"path": str(ev), "sha256": sha256_file(ev), "bytes": ev.stat().st_size}, "receipt": receipt_info}
        _original, wrapper = _archive(sd, active, view, res, now)
        _clear(sd, journal, "RESOLVED", now, view, active, wrapper, by=operator, kind=cls["family"], evidence_sha256=res["evidence"]["sha256"],
               receipt_sha256=(receipt_info or {}).get("sha256"))
        return {"ok": True, "reason": "RESOLVED", "changed": True, "archive": wrapper.name, "checks": checks, "hold": base["hold"]}
    finally:
        lock.release()


# ------------------------------------------------------------------------------------------------------------------------------ read-only report
NEXT_ACTION = {
    "NO_ACTIVE_HOLD": "none: no hold is active",
    "AUTO_RECOVERABLE": "run `hold-recover` (bounded, owner-approved, every precondition holds now)",
    "RECOVERY_BLOCKED": "automatic recovery is eligible but blocked: correct the named checks (or wait for the next slot), then run `hold-recover`",
    "OPERATOR_RESOLUTION_REQUIRED": "correct the failed predicate, then `hold-resolve --operator <name> --confirm-hold-id <id> --evidence <file>`",
    "PROTECTED_RESOLUTION_REQUIRED": "the named authority must reconcile the transaction and issue a hold-resolution receipt; then `hold-resolve --receipt <file>` (needs the host verifier)",
    "HOLD_TAMPERED": "do not recover: HOLD.json or the journal was changed after it was recorded; hand both to the integrity reviewer",
}


def report(state_dir: Path, *, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Everything an operator needs about the current hold. Read-only: creates no file, takes no lock, changes nothing."""
    now = now or utcnow()
    sd = Path(state_dir)
    journal = Journal(sd)
    events, jproblems = journal.read()
    active = load_active(sd)
    arch = sd / HOLDS_DIR / ARCHIVE_DIR
    out: Dict[str, Any] = {"schema": SCHEMA_REPORT, "at": iso(now), "state_dir": str(sd), "read_only": True, "synthesizes_authorization": False,
                           "journal": {"ok": not jproblems, "problems": jproblems, "events": len(events), "head_sha256": events[-1]["_line_sha256"] if events else None,
                                       "recent": [{k: e.get(k) for k in ("seq", "at", "event", "hold_id", "class")} for e in events[-8:]]},
                           "archived_holds": len(list(arch.glob("*.resolution.json"))) if arch.is_dir() else 0,
                           "verifier": {k: v for k, v in load_verifier(sd).items() if k != "argv"}, "approval": load_approval(sd, now)}
    if active is None:
        out.update(active=None, verdict="NO_ACTIVE_HOLD", next_action=NEXT_ACTION["NO_ACTIVE_HOLD"], assessment=None)
        return out
    view = view_of(active)
    a = recovery_assessment(sd, active, view, events, jproblems, now)
    v = verdict_of(view, a)
    out.update(active=_public(view, active), assessment={k: a[k] for k in ("permitted", "checks", "blocked_by", "retry_budget")}, verdict=v,
               next_action=NEXT_ACTION[v], authority_needed=(view["classification"]["required_authority"] if v != "AUTO_RECOVERABLE" else None))
    return out
