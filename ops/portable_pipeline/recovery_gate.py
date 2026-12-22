"""Read-only decision helpers behind the v3 host recovery procedure (``windows/Invoke-CdbRecovery.ps1``).

Why this module exists
----------------------
The v3 procedure is a thin PowerShell orchestrator. Every decision that can be wrong in a way that costs a publication window or leaks restricted intelligence is made HERE, in
Python that runs under pytest, because the sandbox that builds this repository has no PowerShell to parse or execute a script. Nothing in this module publishes, writes customer-visible
state, takes a persistent lock, or reads a credential. Each function composes primitives the pipeline already owns (``Fence``, ``SlotLedger``, ``admission.Ledger``, ``holds.report``,
``candidate.verify``, ``StateStore``) instead of re-implementing their rules.

* ``writer_status``      - is any other writer, reservation, blocked slot, hold or interrupted transaction in the way? (replaces the v1 inference from anonymous HTTP outcomes)
* ``admission_status``   - the state of ONE reservation, so confirmation can be idempotent (``admission-confirm`` consumes the reservation; a repeat is an error, never a no-op)
* ``bind_handoff``       - the hand-over is bound to the slot and generation the ADAPTER executed, to the sealed manifest digest and to the real publication window
* ``git_readiness``      - tracked + untracked inspection, worktrees, effective TLS configuration (including inherited environment overrides), clone shape, and the MINIMUM object set
                           needed to export the commit (no history walk); ``materialize`` fetches only that set, in bounded batches, with verification left on
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from local_factory.locking import FileLock

from . import candidate as C
from . import evidence as E
from . import holds as H
from .admission import Ledger
from .fence import Fence, SlotLedger
from .state import StateStore
from .util import iso, parse_iso, read_json_or, strict_load, utcnow

SCHEMA_WRITER = "cdb_writer_status/1"
SCHEMA_ADMISSION_STATUS = "cdb_admission_status/1"
SCHEMA_BINDING = "cdb_handoff_binding/1"
SCHEMA_GIT = "cdb_git_readiness/1"
SCHEMA_ADAPTER = "cdb_windows_adapter_result/1"

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX40 = re.compile(r"^[0-9a-f]{40}$")

#: Minutes of the REAL publication window (the earliest of candidate expiry, reservation expiry and admission evidence validity) that must remain after the hand-over file is written.
MIN_WINDOW_MINUTES = 10
#: An authenticated production generation newer than the local publication ledger by more than this means another writer already published.
FOREIGN_GENERATION_TOLERANCE_MINUTES = 180
EXECUTION_ROOTS = ("ops/", "scripts/", "config/", "agent/", "workers/", ".github/")


# ------------------------------------------------------------------------------------------------------------------------------------- writer exclusion
def _lock_state(path: Path) -> str:
    """ABSENT | FREE | HELD. The lock is the OS-level one the pipeline itself takes, so a crashed owner has already released it. A probe never creates a lock file and holds it for
    microseconds; a concurrent writer that loses that race fails closed (exit 3 LOCKED) and retries, it never proceeds."""
    if not path.is_file():
        return "ABSENT"
    lock = FileLock(path)
    if lock.try_acquire():
        lock.release()
        return "FREE"
    return "HELD"


def writer_status(state_dir: Path, *, now: Optional[datetime] = None, production_generated_at: Optional[str] = None,
                  production_evidence: str = "NONE") -> Dict[str, Any]:
    """The atomic writer-exclusion evidence for the state directory. ``production_evidence`` records HOW ``production_generated_at`` was obtained:
    ``AUTHENTICATED`` (a paid, entitled read of the exact health route), ``ANONYMOUS_PROJECTION`` (corroboration only) or ``NONE``. It never decides the verdict on its own."""
    now = now or utcnow()
    sd = Path(state_dir)
    out: Dict[str, Any] = {"schema": SCHEMA_WRITER, "at": iso(now), "state_dir": str(sd), "read_only": True, "publishes": False, "authorizes_publication": False}
    if not sd.is_dir():
        out.update(state_dir_exists=False, verdict="CLEAR_COLD_START", clear=True, blocking_reasons=[], production={"generated_at": production_generated_at, "evidence": production_evidence,
                                                                                                                    "authenticated": production_evidence == "AUTHENTICATED"})
        return out
    locks = {name: _lock_state(sd / name) for name in ("pipeline.lock", "admission.lock")}
    fence_doc = read_json_or(sd / "fence.json", {})
    fence = {"token": Fence(sd).latest_token(), "owner": fence_doc.get("owner") if isinstance(fence_doc, dict) else None,
             "acquired_at": fence_doc.get("acquired_at") if isinstance(fence_doc, dict) else None, "pid": fence_doc.get("pid") if isinstance(fence_doc, dict) else None}
    ledger = Ledger(sd)
    reservations = []
    for slot, r in sorted(ledger.d.get("reservations", {}).items()):
        if not isinstance(r, dict):
            continue
        exp = parse_iso(r.get("expires_at"))
        reservations.append({"slot": slot, "reservation_id": r.get("reservation_id"), "candidate_id": r.get("candidate_id"), "expires_at": r.get("expires_at"),
                             "expired": bool(exp and now > exp), "fence_token": r.get("fence_token"),
                             "pre_publication_verified": bool(r.get("verified_evidence_sha256") and r.get("verified_evidence_sha256") == r.get("evidence_sha256"))})
    blocked = {s: {k: v.get(k) for k in ("reason", "candidate_id", "at")} for s, v in sorted(ledger.d.get("blocked_slots", {}).items()) if isinstance(v, dict)}
    slots = SlotLedger(sd).slots
    running = sorted(s for s, v in slots.items() if v.get("status") == "RUNNING")
    held_any = "HELD" in locks.values()
    live = running if held_any else []
    # An INTERRUPTED attempt is superseded once a LATER slot has COMMITTED: the state pointer only ever moves to a complete generation, so
    # nothing is left to reconcile. Without this, one crash blocks every catch-up forever. A RUNNING record with no lock held still blocks.
    newest_committed = max((s for s, v in slots.items() if v.get("status") == "COMMITTED"), default="")
    stopped = sorted(s for s, v in slots.items() if v.get("status") == "INTERRUPTED")
    superseded = [s for s in stopped if s < newest_committed]
    interrupted = [] if held_any else running + [s for s in stopped if s not in superseded]
    hold = H.report(sd, now=now)
    active_hold = hold.get("active") if isinstance(hold, dict) else None
    ptr = StateStore(sd / "state").pointer
    history = ledger.d.get("published_history") or []
    last = history[-1] if history and isinstance(history[-1], dict) else None
    last_gen = parse_iso(ledger.d.get("last_published_generation_at"))
    local_gen = last_gen or parse_iso(ptr.get("committed_at"))
    prod = parse_iso(production_generated_at) if production_generated_at else None
    foreign = bool(prod and local_gen and prod > local_gen + timedelta(minutes=FOREIGN_GENERATION_TOLERANCE_MINUTES))
    reasons: List[str] = []
    if held_any:
        reasons.append("NATIVE_LOCK_HELD:" + ",".join(k for k, v in locks.items() if v == "HELD"))
    if live:
        reasons.append("SLOT_RUNNING_UNDER_A_HELD_LOCK:" + ",".join(live))
    if active_hold is not None:
        reasons.append("HOLD_ACTIVE")
    if reservations:
        reasons.append("RESERVATION_OUTSTANDING:" + ",".join(r["slot"] for r in reservations))
    if blocked:
        reasons.append("SLOT_BLOCKED:" + ",".join(blocked))
    if interrupted:
        reasons.append("INTERRUPTED_TRANSACTION:" + ",".join(interrupted))
    if foreign:
        reasons.append("FOREIGN_GENERATION_PUBLISHED")
    order = ("NATIVE_LOCK_HELD", "SLOT_RUNNING", "HOLD_ACTIVE", "RESERVATION_OUTSTANDING", "SLOT_BLOCKED", "INTERRUPTED_TRANSACTION", "FOREIGN_GENERATION")
    verdict = "CLEAR"
    for token in order:
        hit = next((r for r in reasons if r.startswith(token)), None)
        if hit:
            verdict = {"NATIVE_LOCK_HELD": "WRITER_ACTIVE", "SLOT_RUNNING": "WRITER_ACTIVE", "HOLD_ACTIVE": "HOLD_ACTIVE", "RESERVATION_OUTSTANDING": "RESERVATION_OUTSTANDING",
                       "SLOT_BLOCKED": "SLOT_BLOCKED", "INTERRUPTED_TRANSACTION": "INTERRUPTED_TRANSACTION", "FOREIGN_GENERATION": "FOREIGN_GENERATION_PUBLISHED"}[token]
            break
    out.update(state_dir_exists=True, locks=locks, fence=fence, reservations=reservations, blocked_slots=blocked, running_slots=live, interrupted_slots=interrupted, superseded_interrupted_slots=superseded,
               hold={"verdict": hold.get("verdict") if isinstance(hold, dict) else None, "active": bool(active_hold)},
               serving_pointer={"state_generation": ptr.get("generation"), "state_slot": ptr.get("slot"), "state_committed_at": ptr.get("committed_at"),
                                "last_published_slot": ledger.d.get("last_published_slot") or None, "last_published_generation_at": ledger.d.get("last_published_generation_at"),
                                "last_published_candidate": last.get("candidate_id") if last else None},
               unverified_publications=len(ledger.d.get("unverified_publications") or []), clock_floor=ledger.d.get("clock_floor"),
               production={"generated_at": production_generated_at, "evidence": production_evidence, "authenticated": production_evidence == "AUTHENTICATED",
                           "newer_than_local_publication": foreign},
               verdict=verdict, clear=not reasons, blocking_reasons=reasons)
    return out


# --------------------------------------------------------------------------------------------------------------------------------- reservation status
def admission_status(state_dir: Path, reservation_id: str, *, candidate_id: Optional[str] = None, now: Optional[datetime] = None) -> Dict[str, Any]:
    """Where one reservation stands. ``admission.confirm`` POPS the reservation, so a second ``PUBLISHED`` confirmation is ``UNKNOWN_RESERVATION`` (exit 11, a HOLD code): the caller
    must read this first and only confirm an ``OUTSTANDING`` reservation. States: OUTSTANDING | CONSUMED | PARTIAL_BLOCKED | UNKNOWN."""
    now = now or utcnow()
    out: Dict[str, Any] = {"schema": SCHEMA_ADMISSION_STATUS, "at": iso(now), "read_only": True, "reservation_id": reservation_id, "state": "UNKNOWN"}
    if not isinstance(reservation_id, str) or not re.fullmatch(r"[0-9a-f]{32}", reservation_id):
        out["reason"] = "RESERVATION_ID_MALFORMED"
        return out
    sd = Path(state_dir)
    if not (sd / "admission_ledger.json").is_file():
        out["reason"] = "NO_ADMISSION_LEDGER"
        return out
    ledger = Ledger(sd)
    found = next(((s, r) for s, r in ledger.d.get("reservations", {}).items() if isinstance(r, dict) and r.get("reservation_id") == reservation_id), None)
    if found:
        slot, r = found
        exp = parse_iso(r.get("expires_at"))
        out.update(state="OUTSTANDING", reason="RESERVATION_OPEN", slot=slot, candidate_id=r.get("candidate_id"), generation_id=r.get("generation_id"),
                   latest_generated_at=r.get("latest_generated_at"), expires_at=r.get("expires_at"), expired=bool(exp and now > exp), evidence_sha256=r.get("evidence_sha256"),
                   evidence_valid_until=r.get("evidence_valid_until"), fence_token=r.get("fence_token"),
                   pre_publication_verified=bool(r.get("verified_evidence_sha256") and r.get("verified_evidence_sha256") == r.get("evidence_sha256")))
        return out
    for cid, c in ledger.d.get("consumed", {}).items():
        if isinstance(c, dict) and c.get("reservation_id") == reservation_id:
            out.update(state="CONSUMED", reason="ALREADY_CONFIRMED_PUBLISHED", slot=c.get("slot"), candidate_id=cid, consumed_at=c.get("at"))
            return out
    for slot, b in ledger.d.get("blocked_slots", {}).items():
        if isinstance(b, dict) and candidate_id and b.get("candidate_id") == candidate_id:
            out.update(state="PARTIAL_BLOCKED", reason=b.get("reason") or "SLOT_BLOCKED", slot=slot, candidate_id=candidate_id, blocked_at=b.get("at"))
            return out
    out["reason"] = "RESERVATION_NOT_IN_LEDGER"
    return out


# ------------------------------------------------------------------------------------------------------------------------------------ handoff binding
def bind_handoff(adapter: Any, *, candidate_dir: Path, status: Dict[str, Any], commit: str, preflight_slot: Optional[str] = None, now: Optional[datetime] = None,
                 min_window_minutes: int = MIN_WINDOW_MINUTES) -> Dict[str, Any]:
    """Bind the hand-over to what the adapter ACTUALLY executed. ``adapter`` is its ``cdb_windows_adapter_result/1`` document; ``status`` is ``admission_status`` for its reservation."""
    now = now or utcnow()
    reasons: List[str] = []
    out: Dict[str, Any] = {"schema": SCHEMA_BINDING, "at": iso(now), "read_only": True, "publishes": False}

    def need(ok: bool, code: str) -> None:
        if not ok:
            reasons.append(code)

    if not isinstance(adapter, dict) or adapter.get("schema") != SCHEMA_ADAPTER:
        out.update(ok=False, reasons=["ADAPTER_RESULT_INVALID"])
        return out
    cand, adm, ing, wk = (adapter.get(k) if isinstance(adapter.get(k), dict) else {} for k in ("candidate", "admission", "ingest", "workspace"))
    need(adapter.get("published") is False, "ADAPTER_DOES_NOT_SAY_UNPUBLISHED")
    need(isinstance(commit, str) and bool(_HEX40.match(commit)) and wk.get("commit") == commit, "WORKSPACE_COMMIT_NOT_THE_REQUESTED_COMMIT")
    need(cand.get("publishable") is True and cand.get("mode") == "fresh_baseline", "CANDIDATE_NOT_A_PUBLISHABLE_FRESH_BASELINE")
    need(ing.get("status") == "COMMITTED", "INGEST_NOT_A_NEW_COMMIT")                      # DUPLICATE = an already-committed historical slot reused to bypass acquisition
    need(bool(_HEX64.match(str(cand.get("manifest_sha256") or ""))), "CANDIDATE_DIGEST_MISSING")
    need(bool(_HEX64.match(str(cand.get("stage_evidence_sha256") or ""))), "STAGE_EVIDENCE_DIGEST_MISSING")
    need(bool(_HEX64.match(str(adm.get("evidence_sha256") or ""))), "ADMISSION_EVIDENCE_DIGEST_MISSING")
    executed = adapter.get("slot")
    v = C.verify(Path(candidate_dir))
    need(v["ok"], "CANDIDATE_INTEGRITY:" + str(v["reason"]))
    m = v.get("manifest") or {}
    manifest_sha = None
    try:
        manifest_sha = hashlib.sha256((Path(candidate_dir) / C.MANIFEST_NAME).read_bytes()).hexdigest()
    except OSError:
        reasons.append("MANIFEST_UNREADABLE")
    need(manifest_sha is not None and manifest_sha == cand.get("manifest_sha256"), "MANIFEST_DIGEST_DIFFERS_FROM_ADAPTER_SUMMARY")
    need(m.get("candidate_id") == cand.get("id"), "CANDIDATE_ID_DIFFERS_FROM_ADAPTER_SUMMARY")
    need(m.get("slot") == executed == cand.get("slot"), "SLOT_DISAGREEMENT_BETWEEN_ADAPTER_AND_MANIFEST")
    need(m.get("commit") == commit, "MANIFEST_COMMIT_NOT_THE_REQUESTED_COMMIT")
    need(m.get("synthetic") is False, "CANDIDATE_IS_SYNTHETIC")
    need(status.get("state") == "OUTSTANDING", "RESERVATION_NOT_OUTSTANDING:" + str(status.get("state")))
    need(status.get("reservation_id") == adm.get("reservation"), "RESERVATION_DIFFERS_FROM_ADAPTER_SUMMARY")
    need(status.get("slot") == executed, "RESERVATION_SLOT_DIFFERS_FROM_EXECUTED_SLOT")
    need(status.get("candidate_id") == m.get("candidate_id"), "RESERVATION_CANDIDATE_DIFFERS_FROM_MANIFEST")
    # Two DIFFERENT digests are in play and must never be compared with each other: the adapter's ``admission.evidence_sha256`` is the digest of the evidence FILE's bytes, while the
    # reservation anchors the digest the evidence carries inside itself (``evidence_sha256`` in the sealed document). Bind each to its own counterpart, through the file.
    ev_doc: Any = None
    ev_file_sha: Optional[str] = None
    try:
        ev_path = Path(str(adm.get("evidence_path") or ""))
        if ev_path.is_file() and ev_path.stat().st_size <= E.MAX_EVIDENCE_BYTES:
            raw_ev = ev_path.read_bytes()
            ev_file_sha = hashlib.sha256(raw_ev).hexdigest()
            ev_doc = json.loads(raw_ev.decode("utf-8"))
    except (OSError, ValueError):
        ev_doc = None
    ev_ok, ev_why = E.self_check(ev_doc) if ev_doc is not None else (False, "EVIDENCE_FILE_UNREADABLE")
    need(ev_ok, "ADMISSION_EVIDENCE_FILE_INVALID:" + ev_why)
    need(ev_file_sha is not None and ev_file_sha == adm.get("evidence_sha256"), "ADMISSION_EVIDENCE_FILE_DIGEST_DIFFERS_FROM_ADAPTER_SUMMARY")
    if ev_ok:
        need(ev_doc.get(E.HASH_KEY) == status.get("evidence_sha256"), "ADMISSION_EVIDENCE_IS_NOT_THE_RESERVATIONS")
        need(ev_doc.get("candidate_id") == m.get("candidate_id") and ev_doc.get("slot") == executed and ev_doc.get("manifest_sha256") == manifest_sha,
             "ADMISSION_EVIDENCE_NOT_BOUND_TO_THIS_CANDIDATE_AND_SLOT")
        need(ev_doc.get("valid_until") == status.get("evidence_valid_until"), "ADMISSION_EVIDENCE_VALIDITY_DIFFERS_FROM_RESERVATION")
    payload_ts = ((m.get("payload") or {}).get("generated_at") if isinstance(m.get("payload"), dict) else None)   # the freshness FILE's stamp: a different object, recorded, never compared to health
    served_ts: Optional[str] = None
    served_count: Optional[int] = None
    try:
        latest = strict_load(Path(candidate_dir) / C.PAYLOAD / "api" / "v1" / "intel" / "latest.json")        # the object the Worker's health route reads (LATEST_JSON_KEY)
        items = latest.get("items") if isinstance(latest, dict) else None
        if isinstance(items, list):
            ids = [i.get("id").strip() for i in items if isinstance(i, dict) and isinstance(i.get("id"), str) and i.get("id").strip()]
            served_count = len(ids) if ids and len(ids) == len(items) and len(set(ids)) == len(ids) else None   # the Worker's own validCount/itemsOk rule
        served_ts = latest.get("generated_at") if isinstance(latest, dict) and isinstance(latest.get("generated_at"), str) else None
    except (OSError, ValueError):
        pass
    need(served_count is not None and served_ts is not None, "SERVED_OBJECT_EMPTY_OR_UNREADABLE")
    need(served_ts is not None and status.get("latest_generated_at") == served_ts, "SERVED_GENERATION_DIFFERS_FROM_RESERVATION")
    ends = {"candidate_expires_at": parse_iso(m.get("expires_at")), "reservation_expires_at": parse_iso(status.get("expires_at")), "evidence_valid_until": parse_iso(status.get("evidence_valid_until"))}
    need(all(ends.values()), "WINDOW_TIMESTAMPS_UNREADABLE")
    window_end = min((t for t in ends.values() if t is not None), default=None)
    binding_limit = None
    if window_end is not None:
        binding_limit = next(k for k, t in ends.items() if t == window_end)
        left = round((window_end - now).total_seconds() / 60.0, 1)
        need(left > 0, "PUBLICATION_WINDOW_EXPIRED")
        need(left >= min_window_minutes or left <= 0, "PUBLICATION_WINDOW_TOO_SHORT")
    else:
        left = None
    out.update(ok=not reasons, reasons=reasons,
               bound={"executed_slot": executed, "preflight_slot": preflight_slot, "slot_rollover": bool(preflight_slot and preflight_slot != executed),
                      "state_generation": ing.get("generation"), "publication_generation_id": status.get("generation_id"), "served_generation_at": served_ts, "served_item_count": served_count, "payload_stamp_at": payload_ts,
                      "candidate_id": m.get("candidate_id"), "manifest_sha256": manifest_sha, "stage_evidence_sha256": cand.get("stage_evidence_sha256"),
                      "reservation_id": status.get("reservation_id"), "admission_evidence_sha256": adm.get("evidence_sha256"), "admission_evidence_embedded_sha256": status.get("evidence_sha256"), "run_id": adapter.get("run_id"), "commit": commit},
               window={"ends_at": iso(window_end) if window_end else None, "binding_limit": binding_limit, "minutes_left": left, "min_required_minutes": min_window_minutes,
                       **{k: (iso(t) if t else None) for k, t in ends.items()}})
    return out


# --------------------------------------------------------------------------------------------------------------------------------- deployment parity
def deployment_parity(repo: Path, expect_worker_commit: str, *, parity: Optional[Callable[..., Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Would the deployed Worker (built from ``expect_worker_commit``, taken from the production authority's own deployment record) serve the SAME gateway sources this checkout
    would publish against? Delegates to ``gateway_gate.deployed_parity`` - the function ``verify-admission`` itself uses - so there is one rule. Read-only; never a go-ahead."""
    if parity is None:
        from . import gateway_gate as GG
        parity = GG.deployed_parity
    res = parity(expect_worker_commit, repo=Path(repo))
    reasons: List[str] = []
    if not res.get("commit_format_ok", True):
        reasons.append("DEPLOYED_WORKER_COMMIT_MALFORMED")
    if res.get("differing"):
        reasons.append("DEPLOYED_WORKER_PARITY_DIFFERS:" + ",".join(res["differing"]))
    if res.get("unverifiable"):
        reasons.append("DEPLOYED_WORKER_PARITY_UNVERIFIABLE:" + ",".join(res["unverifiable"]))
    if not res.get("ok") and not reasons:
        reasons.append("DEPLOYED_WORKER_PARITY_NOT_ESTABLISHED")
    return {"schema": "cdb_deployment_parity/1", "read_only": True, "expect_worker_commit": expect_worker_commit, "ok": bool(res.get("ok")) and not reasons, "reasons": reasons,
            "differing": list(res.get("differing") or []), "unverifiable": list(res.get("unverifiable") or []), "authorizes_publication": False}


# ------------------------------------------------------------------------------------------------------------------------------------ git readiness
Runner = Callable[..., "subprocess.CompletedProcess[str]"]


#: Bound for the cheap plumbing commands (rev-parse, config, cat-file, ls-tree, rev-list).
GIT_TIMEOUT_SECONDS = 120.0
#: ``git status`` stats every tracked path. On a Windows checkout reached through WSL (``/mnt/c``, DrvFs) with tens of thousands of tracked files it legitimately takes minutes, so it has
#: its own, larger and still bounded, budget; a command that exceeds it is reported as a TIMEOUT, never as a generic failure.
STATUS_TIMEOUT_SECONDS = 600.0
MAX_TIMEOUT_SECONDS = 1800.0
#: Diagnostics are bounded so a failing command can never put pages of native output, or a secret embedded in it, into a result file.
DIAG_LINES = 3
DIAG_LINE_CHARS = 160

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_SECRETS = re.compile(r"(?i)(://)[^/@\s]+(?::[^/@\s]*)?@|\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b|(authorization:\s*)\S+(?:\s+\S+)?|(bearer\s+)\S+")
#: Ordered: the first match wins. Each class names ONE operator action; none of them is ever remediated by this module (it is read-only).
_FAILURE_CLASSES: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("DUBIOUS_OWNERSHIP", re.compile(r"dubious ownership|safe\.directory", re.I)),
    ("INDEX_LOCKED", re.compile(r"index\.lock|unable to create '.*\.lock'|another git process", re.I)),
    ("NOT_A_REPOSITORY", re.compile(r"not a git repository|must be run in a work tree|cannot (?:change|chdir) to", re.I)),
    ("INDEX_CORRUPT", re.compile(r"bad index file|index file (?:smaller|corrupt|open failed)|index uses .* extension|unknown index entry|index entry is a directory", re.I)),
    ("NO_SPACE", re.compile(r"no space left on device|disk quota", re.I)),
    ("FILESYSTEM_IO", re.compile(r"input/output error|stale file handle|too many open files|transport endpoint|no such device|i/o error|network (?:name|path)", re.I)),
    ("PERMISSION_DENIED", re.compile(r"permission denied|operation not permitted|access is denied|read-only file system", re.I)),
    ("REPOSITORY_CORRUPT", re.compile(r"corrupt|bad object|bad tree|broken (?:link|object)|unable to read|invalid object|packfile .*(?:error|not)|loose object", re.I)),
    ("UNSUPPORTED_GIT", re.compile(r"unknown option|unrecognized (?:argument|option)|usage: git|is not a git command", re.I)),
)


def _bounded(text: Any, *, lines: int = DIAG_LINES, width: int = DIAG_LINE_CHARS) -> List[str]:
    """First ``lines`` non-empty lines of native output, each cut to ``width``, control characters removed and URL credentials / token-shaped values replaced. Never raises."""
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", "replace")
    if not isinstance(text, str):
        return []
    out: List[str] = []
    for raw in text.splitlines():
        line = _SECRETS.sub(lambda m: (m.group(1) + "<redacted>@") if m.group(1) else ((m.group(2) or m.group(3) or "") + "<redacted>"), _CTRL.sub(" ", raw)).strip()
        if line:
            out.append(line[:width])
        if len(out) >= lines:
            break
    return out


def classify_git_failure(code: int, stderr: str = "", *, timed_out: bool = False, exception: Optional[BaseException] = None) -> str:
    """One stable, uppercase class for a failed native git command. ``TIMEOUT`` and ``OS_ERROR`` come from how the process ended; the rest from its stderr; anything else is ``GIT_EXIT_<code>``."""
    if timed_out:
        return "TIMEOUT"
    if exception is not None:
        return "GIT_EXECUTABLE_MISSING" if isinstance(exception, FileNotFoundError) else "OS_ERROR"
    for name, pattern in _FAILURE_CLASSES:
        if pattern.search(stderr or ""):
            return name
    return f"GIT_EXIT_{code}"


def _git_ex(repo: Path, args: Sequence[str], *, run: Runner = subprocess.run, timeout: float = GIT_TIMEOUT_SECONDS, extra: Sequence[str] = (),
            env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Run one git command. Never raises. ``failure`` is ``None`` on exit 0, else a class from ``classify_git_failure``; ``detail`` is the bounded, redacted native message."""
    e = dict(os.environ if env is None else env)
    e["GIT_TERMINAL_PROMPT"] = "0"
    timeout = max(1.0, min(float(timeout), MAX_TIMEOUT_SECONDS))
    started = time.monotonic()
    res: Dict[str, Any] = {"code": 127, "out": "", "err": "", "failure": None, "detail": [], "timeout_seconds": timeout, "elapsed_seconds": 0.0, "exception": None}
    try:
        r = run(["git", "-C", str(repo), *extra, *args], capture_output=True, text=True, timeout=timeout, env=e, check=False)
    except subprocess.TimeoutExpired as exc:
        res.update(err="TimeoutExpired", failure=classify_git_failure(127, timed_out=True), exception="TimeoutExpired", detail=_bounded(exc.stderr))
    except OSError as exc:
        res.update(err=type(exc).__name__, failure=classify_git_failure(127, exception=exc), exception=type(exc).__name__, detail=_bounded(str(exc)))
    else:
        res.update(code=r.returncode, out=r.stdout, err=r.stderr)
        if r.returncode != 0:
            res.update(failure=classify_git_failure(r.returncode, r.stderr or ""), detail=_bounded(r.stderr))
    res["elapsed_seconds"] = round(time.monotonic() - started, 2)
    return res


def _git(repo: Path, args: Sequence[str], *, run: Runner = subprocess.run, timeout: float = GIT_TIMEOUT_SECONDS, extra: Sequence[str] = (), env: Optional[Dict[str, str]] = None) -> Tuple[int, str, str]:
    """Unchanged contract: ``(exit code, stdout, stderr)``; a timeout or an OS error is ``(127, "", <exception class name>)``. Callers that need the cause use ``_git_ex``."""
    r = _git_ex(repo, args, run=run, timeout=timeout, extra=extra, env=env)
    return r["code"], r["out"], r["err"]


def _tls(repo: Path, run: Runner, env: Dict[str, str]) -> Dict[str, Any]:
    code, text, _ = _git(repo, ["config", "--show-origin", "--get-regexp", r"^http\..*(sslverify|sslbackend|sslcainfo|proxy)$"], run=run, env=env)
    findings, disabled = [], False
    for line in text.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        origin, key, value = parts[0], parts[1], parts[2].strip()
        findings.append({"origin": origin.replace("file:", "")[:120], "key": key, "value": value if "proxy" not in key and "cainfo" not in key else "<set>"})
        if key.endswith("sslverify") and value.lower() in ("false", "0", "no", "off"):
            disabled = True
    env_overrides = sorted(k for k in ("GIT_SSL_NO_VERIFY", "GIT_SSL_CAINFO", "GIT_SSL_CAPATH", "GIT_SSL_BACKEND", "GIT_SSL_VERSION", "SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE",
                                  "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "GIT_PROXY_COMMAND", "GIT_CONFIG_COUNT", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM") if env.get(k))
    if env.get("GIT_SSL_NO_VERIFY", "").strip().lower() not in ("", "0", "false", "no", "off"):
        disabled = True
    return {"config": findings, "environment_overrides_present": env_overrides, "verification_disabled": disabled}


def _norm_rel(path: str) -> str:
    p = path.strip().strip('"').replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


def git_readiness(repo: Path, commit: str, *, exclude: Sequence[str] = ("reports",), run: Runner = subprocess.run, env: Optional[Dict[str, str]] = None,
                  timeout: float = GIT_TIMEOUT_SECONDS, max_objects: int = 60000, status_timeout: Optional[float] = None) -> Dict[str, Any]:
    """Read-only. The object question is the MINIMUM one: which blobs of THIS commit's tree (minus ``exclude`` prefixes) are not in the local object store. It uses ``rev-list --no-walk
    --objects --missing=print`` (the commit's own tree, never its history, and never a lazy fetch) joined to ``ls-tree`` for names.

    Read-only is enforced, not assumed: every command runs with ``GIT_OPTIONAL_LOCKS=0``, because a plain ``git status`` otherwise refreshes and REWRITES ``.git/index`` (and takes
    ``index.lock``) when stat data is stale, which is a write to the repository and a race with any other git process on the same checkout. ``status_timeout`` (default: at least
    ``STATUS_TIMEOUT_SECONDS``) bounds ``git status`` separately from the cheap commands. A failed ``status`` is reported as ``STATUS_UNREADABLE:<CLASS>`` (``TIMEOUT``, ``DUBIOUS_OWNERSHIP``,
    ``INDEX_LOCKED``, ``INDEX_CORRUPT``, ``PERMISSION_DENIED``, ``FILESYSTEM_IO``, ``OS_ERROR``, ``GIT_EXIT_<n>`` ...) with a bounded, redacted native message under ``diagnostics``."""
    repo = Path(repo)
    e = dict(os.environ if env is None else env)
    e["GIT_OPTIONAL_LOCKS"] = "0"
    st_timeout = max(1.0, min(float(status_timeout if status_timeout is not None else max(timeout, STATUS_TIMEOUT_SECONDS)), MAX_TIMEOUT_SECONDS))
    reasons: List[str] = []
    failed: List[Dict[str, Any]] = []

    def note(name: str, res: Dict[str, Any]) -> None:
        if res["failure"] is not None:
            failed.append({"command": name, "failure": res["failure"], "exit_code": res["code"], "elapsed_seconds": res["elapsed_seconds"],
                           "timeout_seconds": res["timeout_seconds"], "exception": res["exception"], "detail": res["detail"]})

    out: Dict[str, Any] = {"schema": SCHEMA_GIT, "read_only": True, "repo": str(repo), "commit": commit, "exclude_prefixes": list(exclude),
                           "diagnostics": {"git_optional_locks": "0", "status_timeout_seconds": st_timeout, "timeout_seconds": min(float(timeout), MAX_TIMEOUT_SECONDS), "failed_commands": failed}}
    if not _HEX40.match(commit or ""):
        out.update(ok=False, reasons=["COMMIT_NOT_A_FULL_SHA"])
        return out
    r_ver = _git_ex(repo, ["--version"], run=run, env=e)
    note("--version", r_ver)
    if r_ver["code"] != 0:
        out.update(ok=False, reasons=["GIT_UNAVAILABLE"])
        return out
    out["git_version"] = r_ver["out"].strip()
    r_head = _git_ex(repo, ["rev-parse", "HEAD"], run=run, env=e)
    note("rev-parse HEAD", r_head)
    head = r_head["out"].strip()
    if r_head["failure"] is not None:
        reasons.append(f"HEAD_UNREADABLE:{r_head['failure']}")                               # was silent: an unreadable HEAD left `ok` to the other checks
        head = ""
    code_b, branch, _ = _git(repo, ["symbolic-ref", "-q", "--short", "HEAD"], run=run, env=e)
    out.update(head=head, branch=branch.strip() or None, head_is_requested_commit=head == commit, detached=code_b != 0)
    r_status = _git_ex(repo, ["status", "--porcelain=v1", "--untracked-files=all", "--ignored=no"], run=run, env=e, timeout=st_timeout)
    note("status", r_status)
    code_s, status = r_status["code"], r_status["out"]
    out["diagnostics"]["status"] = {"ok": r_status["failure"] is None, "elapsed_seconds": r_status["elapsed_seconds"], "timeout_seconds": st_timeout, "failure": r_status["failure"]}
    rows = [ln for ln in status.splitlines() if ln]
    untracked = [ln[3:] for ln in rows if ln.startswith("??")]
    tracked = [ln for ln in rows if not ln.startswith("??")]
    out["worktree"] = {"tracked_changes": len(tracked), "untracked": len(untracked), "untracked_sample": untracked[:20], "tracked_sample": [t[3:] for t in tracked[:20]]}
    if code_s != 0 or r_status["failure"] is not None:
        reasons.append(f"STATUS_UNREADABLE:{r_status['failure'] or 'UNKNOWN'}")                # fail closed, now naming WHY (the operator action differs per class)
    if tracked:
        reasons.append(f"TRACKED_CHANGES:{len(tracked)}")
    in_exec = [u for u in untracked if _norm_rel(u).startswith(EXECUTION_ROOTS)]
    out["worktree"].update(untracked_in_execution_paths=len(in_exec), untracked_in_execution_sample=in_exec[:20])
    if in_exec:
        reasons.append(f"UNTRACKED_IN_EXECUTION_PATHS:{len(in_exec)}")                   # could shadow or extend what the pipeline runs; every other untracked file is operator data: reported and preserved, never a blocker
    r_wt = _git_ex(repo, ["worktree", "list", "--porcelain"], run=run, env=e)
    note("worktree list", r_wt)
    code_w, wt = r_wt["code"], r_wt["out"]
    worktrees = [ln[9:] for ln in wt.splitlines() if ln.startswith("worktree ")]
    out["worktrees"] = {"count": len(worktrees), "paths": worktrees[:10], "locked": sum(1 for ln in wt.splitlines() if ln.startswith("locked"))}
    tls = _tls(repo, run, e)
    out["tls"] = tls
    if tls["verification_disabled"]:
        reasons.append("TLS_VERIFICATION_DISABLED")
    _, shape, _ = _git(repo, ["config", "--get-regexp", r"^(remote\..*\.(promisor|partialclonefilter)|core\.sparsecheckout|extensions\.(partialclone|worktreeconfig))$"], run=run, env=e)
    _, shallow, _ = _git(repo, ["rev-parse", "--is-shallow-repository"], run=run, env=e)
    out["clone_shape"] = {"settings": shape.strip().splitlines()[:20], "promisor_remote": "promisor" in shape, "shallow": shallow.strip() == "true"}   # never removed or rewritten here
    code_c, _, _ = _git(repo, ["cat-file", "-e", commit + "^{commit}"], run=run, env=e)
    out["commit_present"] = code_c == 0
    if code_c != 0:
        reasons.append("COMMIT_OBJECT_ABSENT")
        out.update(ok=False, reasons=reasons, objects={"checked": False})
        return out
    r_tree = _git_ex(repo, ["ls-tree", "-r", "-z", "--full-tree", commit], run=run, env=e, timeout=timeout)
    r_miss = _git_ex(repo, ["rev-list", "--no-walk", "--objects", "--missing=print", commit], run=run, env=e, timeout=timeout)
    note("ls-tree", r_tree)
    note("rev-list", r_miss)
    code_l, tree, code_m, miss = r_tree["code"], r_tree["out"], r_miss["code"], r_miss["out"]
    if code_l != 0 or code_m != 0:
        reasons.append("OBJECT_LISTING_FAILED")
        out.update(ok=False, reasons=reasons, objects={"checked": False})
        return out
    names: Dict[str, str] = {}
    for entry in tree.split("\0"):
        meta, _, path = entry.partition("\t")
        bits = meta.split()
        if len(bits) == 3 and bits[1] == "blob":
            names[bits[2]] = path
    missing = sorted({ln[1:] for ln in miss.splitlines() if ln.startswith("?")})
    prefixes = tuple(p.strip("/") + "/" for p in exclude)
    needed = [o for o in missing if o not in names or not names[o].startswith(prefixes)]
    skipped = len(missing) - len(needed)
    unnamed = [o for o in needed if o not in names]
    out["objects"] = {"checked": True, "blobs_in_tree": len(names), "missing_total": len(missing), "missing_needed": len(needed), "missing_excluded_by_prefix": skipped,
                      "missing_not_blobs_of_the_tree": len(unnamed), "needed_oids": needed[:max_objects]}
    if len(needed) > max_objects:
        reasons.append(f"OBJECT_SET_TOO_LARGE:{len(needed)}")
    if needed:
        reasons.append(f"OBJECTS_MISSING:{len(needed)}")
    out.update(ok=not reasons, reasons=reasons)
    return out


def materialize(repo: Path, oids: Iterable[str], *, remote: str = "origin", batch: int = 400, max_objects: int = 60000, run: Runner = subprocess.run,
                env: Optional[Dict[str, str]] = None, timeout: float = 600.0) -> Dict[str, Any]:
    """Fetch exactly ``oids`` (never a ref, never history), in bounded batches. Verification stays on; on a TLS-backend failure the batch is retried ONCE with the approved
    per-command ``http.sslBackend=openssl`` workaround (nothing is persisted). A batch that still fails stops the whole operation and is reported with the batch index."""
    repo = Path(repo)
    todo = [o for o in oids if _HEX40.match(o)]
    out: Dict[str, Any] = {"schema": "cdb_git_materialize/1", "requested": len(todo), "fetched": 0, "workaround_used": False, "ok": False}
    if len(todo) > max_objects:
        out["reason"] = f"OBJECT_SET_TOO_LARGE:{len(todo)}"
        return out
    e = dict(os.environ if env is None else env)
    backend: List[str] = []
    for i in range(0, len(todo), batch):
        chunk = todo[i:i + batch]
        args = ["fetch", "--no-tags", "--no-write-fetch-head", "--recurse-submodules=no", "--filter=blob:none", remote, *chunk]
        code, _, err = _git(repo, args, run=run, env=e, timeout=timeout, extra=backend)
        if code != 0 and not backend and re.search(r"ssl|tls|certificate|schannel|handshake", err, re.I):
            backend = ["-c", "http.sslBackend=openssl"]
            out["workaround_used"] = True
            code, _, err = _git(repo, args, run=run, env=e, timeout=timeout, extra=backend)
        if code != 0:
            out.update(reason="RETRIEVAL_FAILED", failed_batch=i // batch, exit_code=code, error_class=("TLS" if re.search(r"ssl|tls|certificate", err, re.I) else "OTHER"))
            return out
        out["fetched"] += len(chunk)
    out.update(ok=True, reason="OBJECTS_MATERIALIZED")
    return out
