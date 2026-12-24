"""Reconciliation of a hold whose ``HOLD.json`` left the state directory WITHOUT the native ``hold-resolve`` / ``hold-recover``.

Why this exists
---------------
``holds.resolve`` ends the ACTIVE hold. When somebody moves ``HOLD.json`` away by hand the journal keeps a ``RECORDED`` event with no ``RESOLVED``/``RECOVERED`` one, native
resolution answers ``NO_ACTIVE_HOLD``, and a gate that only looks for a ``HOLD.json`` file sees nothing although no authority ever ended the hold. This module

* ``ledger``     (read-only): answers "is every journaled hold closed?" from the hash-chained journal, never from the absence of a file;
* ``assess``     (read-only): proves that a displaced file is byte-for-byte the journaled hold, classifies it with the CURRENT class table and lists what is still missing;
* ``reconcile``  (one new file): records the closure when the authority of that hold's class is established exactly as ``holds.resolve`` would require, or more strictly.

What it never does: recreate ``HOLD.json``, write to the journal, change or move the displaced file, issue a receipt, or publish. The closure is a separate, create-once record
``holds/reconciliations/<hold_id>.json`` bound to the journal line it closes. Class, authority, receipt, verifier, writer and transaction rules are all ``holds.py``'s own functions.

Stricter than native in one place: a ``PUBLISHER_STAGE_FAILURE`` is a deterministic failure, so its evidence must be the ``stages-run`` result of a LATER, COMPLETE, fresh-baseline run
whose stage evidence is still on disk with the recorded hash. The native recurrence guard (same stage, reasons AND commit resolved before) is satisfied only by its own stated remedy:
that later run must be on a different commit than the held one.

Limit (the same as the journal's): records are tamper-evident for partial edits; a party who can rewrite the whole state directory consistently is out of reach of any file in it.
"""
from __future__ import annotations

import json
import os
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from local_factory.locking import FileLock
from local_factory.redact import redact

from . import holds as H
from . import stages as ST
from .util import canonical_json, iso, parse_iso, sha256_bytes, sha256_file, strict_load, utcnow

SCHEMA_RECORD = "cdb_hold_reconciliation/1"
SCHEMA_ASSESSMENT = "cdb_hold_reconciliation_assessment/1"
SCHEMA_LEDGER = "cdb_hold_ledger/1"
RECONCILED_DIR = "reconciliations"
HOLD_ID_RE = re.compile(r"^hold-[A-Za-z0-9_.-]{1,64}-[0-9a-f]{8}$")          # also a file name: no ':' or separator
CLOSING = ("RESOLVED", "RECOVERED")
STAGE_RESULT = "stages-run.result.json"
MAX_CANDIDATES = 20


def record_path(state_dir: Path, hold_id: str) -> Path:
    if not HOLD_ID_RE.match(hold_id or ""):
        raise ValueError("--hold-id: expected hold-<run id>-<8 hex>")
    return Path(state_dir) / H.HOLDS_DIR / RECONCILED_DIR / f"{hold_id}.json"


def _digest(doc: Dict[str, Any]) -> str:
    return sha256_bytes(canonical_json({k: v for k, v in doc.items() if k != "digest"}))


def _load_displaced(path: Path) -> Dict[str, Any]:
    """The displaced file in the shape ``holds.view_of`` takes. Only a readable ``cdb_hold/2`` can be reconciled: nothing else was journaled."""
    raw = Path(path).read_bytes()
    out: Dict[str, Any] = {"path": str(path), "sha256": sha256_bytes(raw), "doc": None, "readable": False, "legacy": False, "problem": "HOLD_UNREADABLE"}
    try:
        doc = json.loads(raw.decode("utf-8-sig")) if len(raw) <= H.MAX_HOLD_BYTES else None
    except ValueError:
        return out
    if isinstance(doc, dict) and doc.get("schema") == H.SCHEMA:
        out.update(doc=doc, readable=True, problem="")
    return out


# ------------------------------------------------------------------------------------------------------------------------------ the ledger gate
def _record_problem(sd: Path, rec: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], str]:
    """(record, problem) for one RECORDED journal event. ("" problem and no record) = there is none."""
    try:
        p = record_path(sd, str(rec.get("hold_id")))
    except ValueError:
        return None, ""
    if not p.exists():
        return None, ""
    try:
        doc = strict_load(p, 256 * 1024)
    except (OSError, ValueError) as exc:
        return None, f"RECONCILIATION_UNREADABLE: {str(exc)[:120]}"
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA_RECORD:
        return None, "RECONCILIATION_SCHEMA"
    if doc.get("digest") != _digest(doc):
        return None, "RECONCILIATION_EDITED: content does not match its digest"
    if (doc.get("hold_id"), doc.get("hold_sha256"), doc.get("journal_seq"), doc.get("journal_digest")) != (rec["hold_id"], rec["hold_sha256"], rec["seq"], rec["digest"]):
        return None, "RECONCILIATION_NOT_BOUND: written for a different journal event"
    cls = H.CLASSES.get(str(rec.get("class")))
    if cls is None or H.CLASSES.get(str(doc.get("class")), {"rank": -1})["rank"] < cls["rank"]:
        return None, "RECONCILIATION_CLASS: weaker than the journaled class"
    if H.CLASSES[doc["class"]]["family"] == H.PROTECTED and not doc.get("receipt"):
        return None, "RECONCILIATION_UNAUTHENTICATED: a protected class needs an authenticated receipt"
    return doc, ""


def ledger(state_dir: Path, *, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Read-only. CLEAR only when the journal verifies, no ``HOLD.json`` is active and every RECORDED hold was closed natively or by a valid reconciliation record."""
    now = now or utcnow()
    sd = Path(state_dir)
    events, problems = H.Journal(sd).read()
    rows: List[Dict[str, Any]] = []
    for e in events:
        if e.get("event") != "RECORDED":
            continue
        row = {"seq": e["seq"], "hold_id": e.get("hold_id"), "recorded_at": e.get("at"), "class": e.get("class"), "step": e.get("step"), "exit_code": e.get("exit_code"),
               "hold_sha256": e.get("hold_sha256"), "status": "OPEN", "closed_by": None, "problem": ""}
        native = next((x for x in events if x["seq"] > e["seq"] and x.get("event") in CLOSING and (x.get("hold_id"), x.get("hold_sha256")) == (e.get("hold_id"), e.get("hold_sha256"))), None)
        if native:
            row.update(status="CLOSED_NATIVE", closed_by=f"journal seq {native['seq']} {native['event']}")
        else:
            doc, why = _record_problem(sd, e)
            row["problem"] = why
            if doc:
                row.update(status="CLOSED_RECONCILED", closed_by=f"reconciliation {doc['digest'][:16]} by {doc.get('operator')}")
        rows.append(row)
    active = H.load_active(sd)
    journal_present = H.Journal(sd).path.is_file()
    blockers = [f"JOURNAL_TAMPERED: {p}" for p in problems]
    if not journal_present:
        blockers.append("JOURNAL_ABSENT: this is not a state directory that has recorded holds; check --state-dir")
    if active is not None:
        blockers.append("HOLD_ACTIVE: HOLD.json is present; use hold-resolve")
    blockers += [f"HOLD_OPEN: {r['hold_id']} ({r['class']})" + (f" [{r['problem']}]" if r["problem"] else "") for r in rows if r["status"] == "OPEN"]
    return {"schema": SCHEMA_LEDGER, "at": iso(now), "state_dir": str(sd), "read_only": True, "ok": not blockers, "tampered": bool(problems),
            "verdict": "HOLDS_CLEAR" if not blockers else "HOLDS_NOT_CLEAR", "blockers": blockers, "holds": rows,
            "journal": {"events": len(events), "head_sha256": events[-1]["digest"] if events else None}, "synthesizes_authorization": False,
            "note": "CLEAR means no hold is open. It is one admission input; it does not authorize a release."}


# ------------------------------------------------------------------------------------------------------------------------------ corrective evidence
def _local_path(text: str) -> Path:
    """A stage run inside WSL reports ``/mnt/c/...``; Windows Python needs ``C:\\...``. Any other WSL path must be given with ``--stage-evidence`` (the hash binds it either way)."""
    m = re.match(r"^/mnt/([a-z])/(.*)$", text)
    return Path(f"{m.group(1).upper()}:/{m.group(2)}") if m and os.name == "nt" else Path(text)


def corrective_run(result_file: Path, view: Dict[str, Any], now: datetime, stage_evidence: Optional[Path] = None) -> Dict[str, Any]:
    """Does this ``stages-run`` result prove that the failed stage now passes? Reasons are listed; an empty list is acceptance."""
    out: Dict[str, Any] = {"path": str(result_file), "ok": False, "reasons": [], "commit": None, "slot": None, "finished_at": None}
    why: List[str] = out["reasons"]
    try:
        res = strict_load(Path(result_file))
        out["sha256"] = sha256_file(Path(result_file))
    except (OSError, ValueError) as exc:
        why.append(f"RESULT_UNREADABLE: {type(exc).__name__}")
        return out
    s = res.get("summary") if isinstance(res, dict) else None
    if not isinstance(s, dict) or res.get("schema") != "cdb_cli_result/1" or not s.get("evidence_path"):
        why.append("NOT_A_STAGES_RUN_RESULT")
        return out
    if res.get("exit_code") != 0 or s.get("status") != "COMPLETE":
        why.append(f"RUN_NOT_COMPLETE: {s.get('status')}")
    evp = Path(stage_evidence) if stage_evidence else _local_path(str(s["evidence_path"]))
    out["stage_evidence_path"] = str(evp)
    try:
        if sha256_file(evp) != s.get("evidence_sha256"):
            why.append("STAGE_EVIDENCE_HASH: the evidence on disk is not the one this run reported")
        ev = strict_load(evp)
        if not isinstance(ev, dict):
            raise ValueError("not an object")
    except (OSError, ValueError) as exc:
        why.append(f"STAGE_EVIDENCE_UNREADABLE: {type(exc).__name__}")
        return out
    ws = ev.get("workspace") if isinstance(ev.get("workspace"), dict) else {}
    out.update(commit=ws.get("commit"), slot=ev.get("slot"), finished_at=ev.get("finished_at"), evidence_sha256=s.get("evidence_sha256"))
    why += ST.check_evidence(evp, slot=str(ev.get("slot")), workspace_commit=str(ws.get("commit")))[1]
    if ev.get("mode") != ST.MODE_FRESH:
        why.append("STAGE_EVIDENCE_MODE: a stale-baseline observation does not prove the fresh-baseline predicate")
    if ws.get("synthetic") is not False:
        why.append("STAGE_EVIDENCE_SYNTHETIC")
    if not re.match(r"^[0-9a-f]{40}$", str(ws.get("commit") or "")):
        why.append("STAGE_EVIDENCE_COMMIT")
    created, started, finished = parse_iso(view.get("created_at")), parse_iso(ev.get("started_at")), parse_iso(ev.get("finished_at"))
    if created is None or started is None or finished is None or not (created < started <= finished <= now + H.SKEW):
        why.append("STAGE_EVIDENCE_NOT_AFTER_HOLD")
    out["ok"] = not why
    return out


def find_corrective_runs(search_dirs: Sequence[str], view: Dict[str, Any], now: datetime) -> List[Dict[str, Any]]:
    """Every ``stages-run`` result under ``search_dirs`` written after the hold, newest first, each with the reasons it does or does not qualify."""
    created = parse_iso(view.get("created_at"))
    found = []
    for p in (p for d in search_dirs for p in Path(d).rglob(STAGE_RESULT)):
        try:
            mtime = p.stat().st_mtime
        except OSError:
            continue
        if created is None or mtime > created.timestamp():
            found.append((mtime, p))
    return [corrective_run(p, view, now) for _, p in sorted(found, key=lambda t: t[0], reverse=True)[:MAX_CANDIDATES]]


def failed_predicate(view: Dict[str, Any], doc: Dict[str, Any]) -> Dict[str, Any]:
    """What actually failed, down to the step, read from the stage result the hold names (only when that file still has the recorded hash)."""
    out: Dict[str, Any] = {"step": view["step"], "exit_code": view["exit_code"], "reason": view["reason"], "detail": redact(str(doc["failed_stage"].get("detail") or ""), 400),
                           "id_suffix_matches": view["hold_id"].endswith("-" + sha256_bytes(f"{view['step']}|{view['exit_code']}|{view['reason']}".encode())[:8]),
                           "stage_result": "NOT_RECORDED", "failed_steps": [], "problems": []}
    ref = next((e for e in view["evidence"] if isinstance(e, dict) and e.get("role") == "stage_result" and e.get("path")), None)
    if ref is None or not ref.get("sha256"):
        return out
    p = Path(str(ref["path"]))
    try:
        if sha256_file(p) != ref["sha256"]:
            out["stage_result"] = "HASH_MISMATCH"
            return out
        s = strict_load(p).get("summary") or {}
        out.update(stage_result="VERIFIED", stage_result_path=str(p),
                   failed_steps=[{k: x.get(k) for k in ("index", "name", "stage", "status", "outcome_class")} for x in (s.get("failed_steps") or [])[:10]],
                   problems=[{"code": x.get("code"), "detail": redact(str(x.get("detail") or ""), 300)} for x in (s.get("problems") or [])[:10]])
    except (OSError, ValueError, AttributeError, TypeError):
        out["stage_result"] = "UNREADABLE"
    return out


# ------------------------------------------------------------------------------------------------------------------------------ assessment
def _assess(sd: Path, hold_id: str, hold_file: Path, evidence: Optional[Path], now: datetime, stage_evidence: Optional[Path] = None) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    """(public assessment, internals). Read-only."""
    pub: Dict[str, Any] = {"schema": SCHEMA_ASSESSMENT, "at": iso(now), "hold_id": hold_id, "checks": [], "blocked_by": [], "tampered": False, "synthesizes_authorization": False}
    checks: List[Dict[str, Any]] = pub["checks"]
    out = record_path(sd, hold_id)
    active = _load_displaced(hold_file)
    if not active["readable"]:
        checks.append(H._check("displaced_hold_readable", False, "not a cdb_hold/2 record"))
        pub["blocked_by"] = ["displaced_hold_readable"]
        return pub, {}
    view = H.view_of(active)
    events, problems = H.Journal(sd).read()
    if view["kind"] != "V2" or view["hold_id"] != hold_id:
        checks.append(H._check("hold_id_matches", False, f"the file records {view['hold_id']}"))
        pub["blocked_by"] = ["hold_id_matches"]
        return pub, {}
    jchecks, pub["tampered"] = H.journal_checks(active, view, events, problems)
    checks += jchecks
    rec = next((e for e in reversed(events) if e.get("event") == "RECORDED" and e.get("hold_id") == hold_id), None)
    closed = next((e for e in events if e.get("event") in CLOSING and e.get("hold_id") == hold_id and e.get("hold_sha256") == active["sha256"]), None)
    checks.append(H._check("not_closed_already", closed is None and not out.exists(),
                           f"journal seq {closed['seq']} {closed['event']}" if closed else "a reconciliation record exists" if out.exists() else "no closing event and no reconciliation record"))
    checks.append(H._check("no_active_hold", H.load_active(sd) is None, "HOLD.json is absent; it is neither needed nor recreated" if H.load_active(sd) is None else "a hold is active: end it with hold-resolve first"))
    checks += H.writer_checks(sd) + H.transaction_checks(sd, view, strict=False)
    cls = view["classification"]
    run: Optional[Dict[str, Any]] = None
    if cls["class"] == "PUBLISHER_STAGE_FAILURE":
        run = corrective_run(evidence, view, now, stage_evidence) if evidence else None
        checks.append(H._check("failed_predicate_corrected", bool(run and run["ok"]), "; ".join(run["reasons"]) or f"stages-run COMPLETE for {run['slot']} on {run['commit']}" if run else
                               f"pass --evidence <{STAGE_RESULT}> of a later COMPLETE fresh-baseline run"))
    else:
        checks.append(H._check("evidence_supplied", bool(evidence and evidence.is_file()), "pass --evidence: a file showing the failed predicate was corrected" if not evidence else str(evidence)))
    prior = [e["seq"] for e in events if cls["recurrence_guard"] and view["fingerprint"] and e.get("event") in CLOSING and e.get("fingerprint") == view["fingerprint"] and e.get("hold_id") != hold_id]
    if prior:
        moved = bool(run and run["ok"] and view["commit"] and run["commit"] != view["commit"])
        checks.append(H._check("deterministic_recurrence", moved, f"the same failure on the same commit was resolved before (journal seq {prior[0]}); " +
                               ("the corrective run is on a different commit" if moved else "the corrective run must be on a different commit")))
    pub.update(hold=H._public(view, active), failed_predicate=failed_predicate(view, active["doc"]), corrective_run=run,
               receipt_required=cls["family"] == H.PROTECTED, verifier={k: v for k, v in H.load_verifier(sd).items() if k != "argv"},
               prior_resolutions_of_same_fingerprint=prior)
    pub["blocked_by"] = [c["name"] for c in checks if not c["ok"]]
    return pub, {"active": active, "view": view, "record": rec, "out": out, "head": events[-1]["digest"] if events else None}


def assess(state_dir: Path, *, hold_id: str, hold_file: str, evidence_file: Optional[str] = None, search_dirs: Sequence[str] = (),
           stage_evidence: Optional[str] = None, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Read-only: is this file the journaled hold, what class and authority does it have, and what is still missing? Writes nothing and takes no hold lock."""
    now = now or utcnow()
    record_path(state_dir, hold_id)
    if not Path(hold_file).is_file():
        return {"ok": False, "reason": "HOLD_FILE_NOT_FOUND", "changed": False, "detail": "--hold-file must be the displaced hold record"}
    pub, internal = _assess(Path(state_dir), hold_id, Path(hold_file), Path(evidence_file) if evidence_file else None, now, Path(stage_evidence) if stage_evidence else None)
    if search_dirs and internal:
        pub["candidate_runs"] = find_corrective_runs(search_dirs, internal["view"], now)
    if pub["tampered"]:
        reason = "HOLD_TAMPERED"
    elif pub["blocked_by"]:
        reason = "RECONCILIATION_BLOCKED"
    else:
        reason = "AUTHENTICATED_RECEIPT_REQUIRED" if pub["receipt_required"] else "READY_FOR_OPERATOR_RECONCILIATION"
    return {"ok": not pub["blocked_by"], "reason": reason, "changed": False, **pub}


# ------------------------------------------------------------------------------------------------------------------------------ the one write
def reconcile(state_dir: Path, *, hold_id: str, confirm_hold_id: str, hold_file: str, operator: str, evidence_file: str, note: str = "", receipt_file: Optional[str] = None,
              stage_evidence: Optional[str] = None, now: Optional[datetime] = None, verifier: Callable[..., Tuple[bool, str]] = H.run_verifier) -> Dict[str, Any]:
    """Record the closure of a displaced hold. Creates exactly one file, once; every other byte in the state directory stays as it was (``holds.lock`` aside)."""
    now = now or utcnow()
    sd = Path(state_dir)
    if not H.OPERATOR_RE.match(operator or ""):
        raise ValueError("--operator: name the person reconciling the hold (2..120 characters)")
    record_path(sd, hold_id)
    if confirm_hold_id != hold_id:
        return {"ok": False, "reason": "CONFIRMATION_MISMATCH", "changed": False, "detail": "--confirm-hold-id must repeat --hold-id exactly"}
    if not Path(hold_file).is_file():
        return {"ok": False, "reason": "HOLD_FILE_NOT_FOUND", "changed": False}
    ev = Path(evidence_file or "")
    if not ev.is_file():
        return {"ok": False, "reason": "EVIDENCE_REQUIRED", "changed": False}
    if not H.Journal(sd).path.is_file():
        return {"ok": False, "reason": "HOLD_NOT_JOURNALED", "changed": False, "detail": "this state directory has no hold journal"}
    lock = FileLock(sd / H.HOLDS_DIR / "holds.lock")
    if not lock.try_acquire():
        return {"ok": False, "reason": "HOLDS_BUSY", "changed": False}
    try:
        pub, st = _assess(sd, hold_id, Path(hold_file), ev, now, Path(stage_evidence) if stage_evidence else None)
        base = {"changed": False, "assessment": pub}
        if pub["tampered"]:
            return {"ok": False, "reason": "HOLD_TAMPERED", **base}
        if pub["blocked_by"]:
            return {"ok": False, "reason": "RECONCILIATION_BLOCKED", "blocked_by": pub["blocked_by"], **base}
        view, cls, sha = st["view"], st["view"]["classification"], st["active"]["sha256"]
        receipt: Optional[Dict[str, Any]] = None
        if cls["family"] == H.PROTECTED:
            if not receipt_file or not Path(receipt_file).is_file():
                return {"ok": False, "reason": "AUTHENTICATED_RESOLUTION_REQUIRED", "detail": f"{cls['required_authority']} must issue a {H.SCHEMA_RECEIPT} for {sha}; pass it with --receipt", **base}
            try:
                rdoc, rsha = strict_load(Path(receipt_file), 64 * 1024), sha256_file(Path(receipt_file))
            except (OSError, ValueError) as exc:
                return {"ok": False, "reason": "RECEIPT_UNREADABLE", "detail": str(exc)[:160], **base}
            bad = H.validate_receipt(rdoc, view, sha, now)
            if bad:
                return {"ok": False, "reason": "RECEIPT_REJECTED", "problems": bad, **base}
            cfg = H.load_verifier(sd)
            if not cfg["configured"]:
                return {"ok": False, "reason": "RESOLUTION_VERIFIER_NOT_CONFIGURED" if cfg["problem"].startswith("RESOLUTION_VERIFIER_NOT") else "VERIFIER_INVALID", "detail": cfg["problem"], **base}
            ok, why = verifier(cfg, Path(receipt_file), hold_id, sha)
            if not ok or sha256_file(Path(receipt_file)) != rsha:
                return {"ok": False, "reason": "RECEIPT_NOT_AUTHENTICATED", "detail": why, **base}
            receipt = {"sha256": rsha, "document": rdoc, "verifier": {"config_sha256": cfg["sha256"], "result": why}}
        rec = st["record"]
        doc = {"schema": SCHEMA_RECORD, "hold_id": hold_id, "hold_sha256": sha, "journal_seq": rec["seq"], "journal_digest": rec["digest"], "journal_head_at_reconciliation": st["head"],
               "class": cls["class"], "family": cls["family"], "authority": cls["required_authority"], "fingerprint": view["fingerprint"], "at": iso(now), "operator": operator,
               "note": redact(note, 500), "displaced_file": str(hold_file), "failed_predicate": pub["failed_predicate"], "corrective_run": pub["corrective_run"], "checks": pub["checks"],
               "evidence": {"path": str(ev), "sha256": sha256_file(ev), "bytes": ev.stat().st_size}, "receipt": receipt,
               "why_not_native": "HOLD.json was moved out of the state directory outside hold-resolve; the hold was not recreated and the journal was not written",
               "synthesizes_authorization": False}
        doc["digest"] = _digest(doc)
        out: Path = st["out"]
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "xb") as fh:                                          # create-once: a record is never replaced
            fh.write((json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        return {"ok": True, "reason": "RECONCILED", "changed": True, "record": str(out), "record_digest": doc["digest"], "assessment": pub}
    finally:
        lock.release()
