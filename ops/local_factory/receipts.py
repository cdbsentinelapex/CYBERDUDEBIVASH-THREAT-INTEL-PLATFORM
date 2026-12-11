"""Fail-closed verification of an execution receipt written by the Windows adapter (``Invoke-CdbPipeline.ps1``).

Why this exists
---------------
The factory engine used to judge a command step by its process exit code alone. An adapter invocation that exits 0 with no result
document (a wrapper that loses the exit code, a stale or foreign copy of the script, a launcher that does not capture stdout) was
indistinguishable from a successful run for any step that accepts exit 0. A *production cycle* is only real when the adapter itself
recorded, before it exited, a machine-readable receipt that agrees with the process outcome. This module is the single verifier of
that receipt. It is stdlib-only and has no dependency on the portable pipeline package (the dependency direction stays
portable_pipeline -> local_factory).

Receipt contract (``cdb_adapter_receipt/1``), written by the adapter next to the result document it prints:

    RUNNING marker  (written first):  state=RUNNING, run_id, started_at, adapter{script,sha256,ps_version,...}, invocation{...}
    FINISHED        (written last):   state=FINISHED, exit_code, exit_name, reason, published=false, result_sha256, result_path

Rules (any violation is a failure; there is no "probably fine" branch):
    * the process exit code must be known (an int), the receipt must exist, be strict JSON and bounded in size;
    * ``state`` must be FINISHED (a RUNNING receipt means the adapter was killed or never reached its exit);
    * the receipt exit code must equal the process exit code (a wrapper that converts 10 -> 0/1 is caught here);
    * ``published`` must be false (the adapter never publishes);
    * the result document must exist and hash to ``result_sha256``; captured stdout, when supplied, must hash to the same value;
    * the receipt must be fresh (``started_at`` not before the step start) and carry the expected run id when one is expected;
    * the adapter identity (SHA-256 of the script that ran) must equal the expected digest when one is supplied;
    * exit 0 is accepted only for explicit non-production reasons (plan / stop-after-ingest / stop-after-stages); a production
      cycle needs an accepted prepared code (10) and a complete, publishable, unexpired candidate block (and, for an admitted
      candidate, a reservation and the evidence digest).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Optional, Tuple

SCHEMA = "cdb_adapter_receipt/1"
MAX_RECEIPT_BYTES = 2 * 1024 * 1024
MAX_RESULT_BYTES = 8 * 1024 * 1024
CLOCK_SKEW = timedelta(seconds=120)
PREPARED_EXIT = 10
NON_PRODUCTION_OK_REASONS = frozenset({"PLAN_ONLY", "STOPPED_AFTER_INGEST", "STOPPED_AFTER_STAGES"})
PREPARED_REASONS = frozenset({"CANDIDATE_PREPARED_NOT_PUBLISHED", "ADMITTED_NOT_PUBLISHED"})
# mirrors ops/portable_pipeline/exitcodes.py; a repository test pins the equality (kept literal so this module needs no portable import)
EXIT_NAMES = {0: "OK", 1: "INTERNAL", 2: "USAGE", 3: "LOCKED", 4: "PREFLIGHT_BLOCKED", 5: "COLLECTION_BLOCKED", 6: "POLICY_VIOLATION",
              7: "INTEGRITY_FAILURE", 8: "TIMEOUT", 9: "RETRIES_EXHAUSTED", 10: "PREPARED_NOT_PUBLISHED", 11: "ADMISSION_DENIED",
              12: "PARTIAL_PUBLICATION", 13: "VERIFICATION_FAILED"}
HEX64 = frozenset("0123456789abcdef")


@dataclass(frozen=True)
class Verdict:
    ok: bool
    code: str                       # "RECEIPT_OK" or the failure class
    detail: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {"schema": "cdb_receipt_verdict/1", "ok": self.ok, "code": self.code, "detail": self.detail, "evidence": self.evidence}


def _fail(code: str, detail: str, **evidence: Any) -> Verdict:
    return Verdict(False, code, detail, dict(evidence))


def canonical_text(text: str) -> str:
    """The form the adapter hashes: LF line endings, no trailing whitespace (stdout capture differs only in these)."""
    return text.replace("\r\n", "\n").rstrip()


def canonical_sha256(text: str) -> str:
    return hashlib.sha256(canonical_text(text).encode("utf-8")).hexdigest()


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and set(value) <= HEX64


def _no_dupes(pairs):
    out: Dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate key {k!r}")
        out[k] = v
    return out


def _forbid_constant(name: str):
    raise ValueError(f"non-finite number {name}")


def strict_json(raw: bytes) -> Any:
    text = raw.decode("utf-8-sig") if raw.startswith(b"\xef\xbb\xbf") else raw.decode("utf-8")
    return json.loads(text, object_pairs_hook=_no_dupes, parse_constant=_forbid_constant)


def _parse_utc(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        dt = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _read_bounded(path: Path, limit: int) -> Tuple[Optional[bytes], str]:
    try:
        if not path.is_file():
            return None, "missing"
        size = path.stat().st_size
        if size > limit:
            return None, f"too large ({size} bytes)"
        return path.read_bytes(), ""
    except OSError as exc:
        return None, f"unreadable ({type(exc).__name__})"


def new_receipt_path(data_dir: Path, job_id: str, step_id: str, token: str) -> Path:
    """Engine-chosen, per-attempt receipt path. The file does not exist before the step runs, so its presence afterwards is fresh by construction."""
    return Path(data_dir) / "receipts" / job_id / step_id / f"{token}.receipt.json"


def verify_adapter_receipt(receipt_path: Path, process_exit_code: Optional[int], *, stdout_text: Optional[str] = None,
                           require_stdout: bool = False, not_before: Optional[datetime] = None, expected_run_id: Optional[str] = None,
                           expected_adapter_sha256: Optional[str] = None, accepted_exit_codes: Iterable[int] = (PREPARED_EXIT,),
                           now: Optional[datetime] = None, require_candidate: bool = True) -> Verdict:
    """Return a Verdict; ``ok`` only when every rule in the module docstring holds. Never raises for bad input."""
    clock_now = now or datetime.now(timezone.utc)
    accepted = {int(c) for c in accepted_exit_codes}
    if type(process_exit_code) is not int:
        return _fail("EXIT_CODE_UNKNOWN", "the process exit code is not an integer (the launcher lost it); an unknown exit is never success")
    raw, problem = _read_bounded(Path(receipt_path), MAX_RECEIPT_BYTES)
    if raw is None:
        return _fail("RECEIPT_MISSING" if problem == "missing" else "RECEIPT_UNUSABLE",
                     f"execution receipt {problem}: exit {process_exit_code} without a receipt is not a production cycle", exit_code=process_exit_code)
    try:
        doc = strict_json(raw)
    except (ValueError, UnicodeDecodeError) as exc:
        return _fail("RECEIPT_MALFORMED", f"receipt is not strict JSON: {exc}")
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        return _fail("RECEIPT_SCHEMA", f"receipt schema must be {SCHEMA}")
    if doc.get("state") != "FINISHED":
        return _fail("RECEIPT_INCOMPLETE", f"receipt state is {doc.get('state')!r}: the adapter did not reach its exit (killed, wrapped or replaced)",
                     run_id=doc.get("run_id"), process_exit_code=process_exit_code)
    code, name, reason = doc.get("exit_code"), doc.get("exit_name"), doc.get("reason")
    if type(code) is not int or code not in EXIT_NAMES:
        return _fail("RECEIPT_EXIT_INVALID", f"receipt exit_code {code!r} is not in the pipeline exit-code contract")
    if code != process_exit_code:
        return _fail("EXIT_CODE_MISMATCH", f"process exit {process_exit_code} but the adapter recorded {code}: the launcher converted the exit code",
                     process_exit_code=process_exit_code, receipt_exit_code=code)
    if name != EXIT_NAMES[code]:
        return _fail("EXIT_NAME_MISMATCH", f"receipt exit_name {name!r} does not match exit {code} ({EXIT_NAMES[code]})")
    if doc.get("published") is not False:
        return _fail("RECEIPT_PUBLISHED_FLAG", "the adapter never publishes; published must be false")
    run_id = doc.get("run_id")
    if not isinstance(run_id, str) or not run_id:
        return _fail("RECEIPT_RUN_ID", "receipt has no run_id")
    if expected_run_id is not None and run_id != expected_run_id:
        return _fail("RUN_ID_MISMATCH", f"receipt run_id {run_id!r} is not the expected {expected_run_id!r}")
    started = _parse_utc(doc.get("started_at"))
    if started is None:
        return _fail("RECEIPT_TIME", "receipt started_at is missing or unparsable")
    if not_before is not None and started < not_before.astimezone(timezone.utc) - CLOCK_SKEW:
        return _fail("STALE_RECEIPT", f"receipt started_at {doc.get('started_at')} is before this attempt began ({not_before.isoformat()})")
    if started > clock_now + CLOCK_SKEW:
        return _fail("RECEIPT_TIME", "receipt started_at is in the future")
    adapter = doc.get("adapter")
    if not isinstance(adapter, dict) or not _is_hex64(adapter.get("sha256")):
        return _fail("ADAPTER_IDENTITY_MISSING", "receipt does not identify the adapter script by SHA-256")
    if expected_adapter_sha256 is not None and adapter["sha256"] != expected_adapter_sha256.lower():
        return _fail("ADAPTER_IDENTITY_MISMATCH", "the adapter that ran is not the certified script (digest differs)",
                     ran=adapter["sha256"], expected=expected_adapter_sha256.lower())
    if not _is_hex64(doc.get("result_sha256")):
        return _fail("RESULT_DIGEST_MISSING", "receipt has no result_sha256")
    result_path = doc.get("result_path")
    if not isinstance(result_path, str) or not result_path:
        return _fail("RESULT_MISSING", "receipt does not name the result document")
    result_raw, rproblem = _read_bounded(Path(result_path), MAX_RESULT_BYTES)
    if result_raw is None:
        return _fail("RESULT_MISSING", f"the result document the receipt names is {rproblem}")
    try:
        result_text = result_raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return _fail("RESULT_MALFORMED", "result document is not UTF-8")
    if canonical_sha256(result_text) != doc["result_sha256"]:
        return _fail("RESULT_HASH_MISMATCH", "result document does not match the digest recorded in the receipt")
    if stdout_text is not None or require_stdout:
        if not (stdout_text or "").strip():
            return _fail("STDOUT_EMPTY", f"exit {process_exit_code} with no result document on stdout is never a successful production cycle")
        if canonical_sha256(stdout_text or "") != doc["result_sha256"]:
            return _fail("STDOUT_MISMATCH", "captured stdout is not the document the adapter recorded")
    try:
        result = strict_json(result_raw)
    except (ValueError, UnicodeDecodeError) as exc:
        return _fail("RESULT_MALFORMED", f"result document is not strict JSON: {exc}")
    if not isinstance(result, dict) or result.get("schema") != "cdb_windows_adapter_result/1":
        return _fail("RESULT_SCHEMA", "result document schema must be cdb_windows_adapter_result/1")
    if result.get("exit_code") != code or result.get("published") is not False or result.get("run_id") != run_id:
        return _fail("RESULT_DISAGREES", "result document disagrees with the receipt (exit_code, published or run_id)")
    evidence = {"run_id": run_id, "exit_code": code, "exit_name": name, "reason": reason, "adapter_sha256": adapter["sha256"],
                "result_sha256": doc["result_sha256"], "started_at": doc.get("started_at"), "finished_at": doc.get("finished_at")}
    if code == 0:
        if reason in NON_PRODUCTION_OK_REASONS:
            return Verdict(True, "RECEIPT_OK_NON_PRODUCTION", f"adapter reported {reason}; this is not a production cycle", evidence)
        return _fail("EXIT_ZERO_NOT_A_CYCLE", f"exit 0 with reason {reason!r} is not an accepted outcome of a production cycle", **evidence)
    if code not in accepted:
        return _fail("EXIT_NOT_ACCEPTED", f"exit {code} ({name}) is not an accepted outcome of this step", **evidence)
    if not require_candidate:
        return Verdict(True, "RECEIPT_OK", "", evidence)
    if reason not in PREPARED_REASONS:
        return _fail("REASON_NOT_PREPARED", f"exit {code} with reason {reason!r}: a prepared candidate must say so", **evidence)
    cand = result.get("candidate")
    if not isinstance(cand, dict):
        return _fail("CANDIDATE_MISSING", "no candidate block in the result document", **evidence)
    for key in ("path", "id", "slot"):
        if not isinstance(cand.get(key), str) or not cand[key]:
            return _fail("CANDIDATE_INCOMPLETE", f"candidate.{key} is missing", **evidence)
    if not _is_hex64(cand.get("manifest_sha256")):
        return _fail("CANDIDATE_INCOMPLETE", "candidate.manifest_sha256 is not a SHA-256", **evidence)
    if cand.get("publishable") is not True or cand.get("mode") != "fresh_baseline":
        return _fail("CANDIDATE_NOT_PUBLISHABLE", "candidate is not a publishable fresh_baseline candidate", **evidence)
    expires = _parse_utc(cand.get("expires_at"))
    if expires is None:
        return _fail("CANDIDATE_INCOMPLETE", "candidate.expires_at is missing or unparsable", **evidence)
    if expires <= clock_now:
        return _fail("CANDIDATE_EXPIRED", f"candidate expired at {cand['expires_at']}", **evidence)
    evidence["candidate"] = {k: cand.get(k) for k in ("id", "slot", "manifest_sha256", "path", "expires_at")}
    pw = result.get("publisher_workspace")
    evidence["publisher_workspace"] = pw.get("path") if isinstance(pw, dict) and isinstance(pw.get("path"), str) else None
    if reason == "ADMITTED_NOT_PUBLISHED":
        adm = result.get("admission")
        res = adm.get("reservation") if isinstance(adm, dict) else None
        rid = res.get("reservation_id") if isinstance(res, dict) else res
        if not isinstance(adm, dict) or adm.get("decision") != "ALLOW" or not isinstance(rid, str) or not rid or not _is_hex64(adm.get("evidence_sha256")):
            return _fail("ADMISSION_INCOMPLETE", "ADMITTED_NOT_PUBLISHED needs decision ALLOW, a reservation id and the evidence SHA-256", **evidence)
        evidence["admission"] = {"reservation_id": rid, "evidence_sha256": adm["evidence_sha256"], "evidence_path": adm.get("evidence_path")}
    return Verdict(True, "RECEIPT_OK", "", evidence)


def adapter_blob_sha256(script_bytes: bytes) -> str:
    """SHA-256 of the adapter exactly as it is on disk (what ``Get-FileHash`` reports)."""
    return hashlib.sha256(script_bytes).hexdigest()
