"""Machine-readable candidate -> protected-publisher handoff matrix (P0-G). Read-only; publishes nothing; grants nothing.

One document, ``cdb_protected_handoff_matrix/1``, that answers for every prerequisite of a protected publication: which artifact, who actually produces it, who is
authorized to own it, the schema and path it must have, whether it is available right now, how it is bound by digest, how long it stays fresh, what it depends on and
the next executable action. It is built from two kinds of fact and never blurs them:

* ``REPO_SOURCE`` rows describe what THIS repository produces and verifies (workspace seal, ingest evidence, stage evidence, candidate, admission evidence, the ledger
  reservation). Availability is computed from the actual bytes at paths the caller names, with the existing verifiers (``workspace.verify``, ``stages.check_evidence``,
  ``candidate.verify``, ``evidence.self_check``). There is no directory scan: only the exact paths derived from the arguments are read.
* ``OWNER_OBSERVATION`` / ``UNVERIFIED`` rows describe the Codex-owned protected authority (the final-admission caller, the runtime and case roots, the preparation
  index, role receipts, release grants, authenticated admission, writer control, the publication transaction and the production read-back). Their contract is NOT in this
  repository. Cells the repository cannot establish say ``UNVERIFIED`` with the reason; nothing is inferred, invented or defaulted. The facts the owner has observed are
  recorded as observations. ``--protected-inspection`` merges the output of ``windows/Inspect-ProtectedAdmissionContract.ps1`` (one bounded, read-only read of the
  caller's own source) into those rows, which is how the authoritative producer of each missing prerequisite becomes known without another filesystem scan.

Ownership is the owner's: this pipeline owns runtime readiness, genuine ingestion, provenance, the publisher stages, candidate preparation, artifact validation and the
portable factory; the protected authority owns authenticated admission, independent role receipts, writer control, approved release grants, the production
publication transaction and the authorized production read-back. A preparation-only permission is never read as publication permission, and nothing here synthesizes
a receipt, a grant or an authorization (``synthesizes_authorization`` is always false).
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .util import canonical_json, iso, parse_iso, read_json_or, sha256_bytes, sha256_file, utcnow

SCHEMA = "cdb_protected_handoff_matrix/1"
SCHEMA_INSPECTION = "cdb_protected_contract_inspection/1"
OWNER_PORTABLE = "portable pipeline (Claude)"
OWNER_PROTECTED = "protected publication authority (Codex / existing protected operator)"
UNVERIFIED = "UNVERIFIED"
BASES = ("REPO_SOURCE", "OWNER_OBSERVATION", "UNVERIFIED")
STATUSES = ("PRESENT_VALID", "PRESENT_INVALID", "ABSENT", "NOT_CHECKED", "UNVERIFIABLE_FROM_REPOSITORY")
COLUMNS = ("required_artifact", "actual_producer", "authorized_owner", "required_schema", "required_path", "digest_requirement", "freshness_requirement",
           "dependency", "next_executable_action")
# The owner's evidence about the protected runtime (the second P0 mandate). They are observations, not contract: the caller's own source is the contract.
OBSERVED_CALLER = "Invoke-SentinelApexFinalAdmission.ps1"
OBSERVED_CALLER_PARAMETERS = ("CaseDirectory", "PythonSha256", "PrepareIndexSha256", "PrepareOnly")
OBSERVED_CALLER_SHA256 = "1A757C92F4C9236580ABDB66ABA61B551DD5131F2E2F2071A503E539246F9E0F".lower()
OBSERVED_RUNTIME_ROOT = r"C:\Users\Administrator\SENTINEL-APEX-emergency-release-v1"
OBSERVED_CASE_ROOT = r"C:\Users\Administrator\CDB-P0-RELEASE-CASE-5b21d93cc348433a9391ca2caf95e26d"
OBSERVED_RECOVERY_WORKSPACE = r"C:\CDB\P0-CODEX-RECOVERY\successor-v3"


def _row(id: str, basis: str, ref: str, required: bool, owner: str, **cols: Any) -> Dict[str, Any]:
    r = {"id": id, "basis": basis, "source_ref": ref, "required_for_protected_admission": required, "authorized_owner": owner}
    r.update(cols)
    return r


# ----------------------------------------------------------------------------------------------------------------------------- the rows
def rows() -> List[Dict[str, Any]]:
    P, A = OWNER_PORTABLE, OWNER_PROTECTED
    return [
        _row("workspace.sealed", "REPO_SOURCE", "ops/portable_pipeline/workspace.py: prepare / verify", True, P,
             required_artifact="Sealed exact-commit workspace", actual_producer="prepare-workspace", required_schema="cdb_workspace/1",
             required_path="<WorkRoot>/workspaces/ws-<sha12>-<stamp>/.cdb-workspace.json (+ .cdb-workspace.files.json)",
             digest_requirement="listing_sha256 over every exported file's SHA-256; re-hashed by verify-workspace (exit 7 on any difference)",
             freshness_requirement="must be the exact certified commit; re-verified before every stage that uses it", dependency=[],
             next_executable_action="launch.py prepare-workspace --repo <Repo> --commit <certified-sha> --root <WorkRoot>/workspaces"),
        _row("ingest.committed", "REPO_SOURCE", "ops/portable_pipeline/ingest.py (SCHEMA_INGEST); slot ledger in fence.py", True, P,
             required_artifact="Ingest evidence for the slot with a committed state generation", actual_producer="ingest (stages 1-4)", required_schema="cdb_ingest_evidence/1",
             required_path="<StateDir>/evidence/<slot>/ingest-<fence token>.json; slot ledger <StateDir>/slot_ledger.json",
             digest_requirement="sha256 of the evidence file, reported in the ingest result and re-checked by build-candidate (--ingest-evidence-sha256)",
             freshness_requirement="status COMMITTED for this slot; newest source item inside the 6 h generation window (config/public_freshness_contract.json)",
             dependency=["workspace.sealed"],
             next_executable_action="launch.py ingest --workspace <WorkRoot>/workspaces --state-dir <StateDir> --slot <slot>   (after a HEALTHY collection; never --allow-cold-start on a seeded host)"),
        _row("state.generation", "REPO_SOURCE", "ops/portable_pipeline/state.py: StateStore", True, P,
             required_artifact="Committed state generation the stages and the candidate are bound to", actual_producer="ingest (StateStore.commit)", required_schema="cdb_state_pointer/1",
             required_path="<StateDir>/state/current.json -> <StateDir>/state/generations/g<nnnnnnnn>-<slot>/", digest_requirement="generation id recorded in the stage evidence and the candidate",
             freshness_requirement="the generation named by the stage evidence must still be current when the candidate is built", dependency=["ingest.committed"],
             next_executable_action="(produced by ingest) launch.py status --state-dir <StateDir>"),
        _row("stage.evidence", "REPO_SOURCE", "ops/portable_pipeline/stages.py: run_stages / check_evidence; accounting.py", True, P,
             required_artifact="Stage 5-8 evidence: COMPLETE, accounting reconciles, no mandatory failure", actual_producer="stages-run", required_schema="cdb_stage_evidence/1",
             required_path="<StateDir>/stage-runs/<slot>-<UTC stamp>/stage-evidence.json",
             digest_requirement="evidence_sha256 reported by stages-run and re-checked by build-candidate (--stage-evidence-sha256); plan_sha256 binds the rules; listing_sha256 binds the staging tree",
             freshness_requirement="same slot, same workspace commit, same state generation as the candidate", dependency=["workspace.sealed", "state.generation"],
             next_executable_action="launch.py stages-run --workspace <ws> --state-dir <StateDir> --slot <slot> --repo <Repo> --stage-venv <venv>"),
        _row("candidate.sealed", "REPO_SOURCE", "ops/portable_pipeline/candidate.py: build / verify", True, P,
             required_artifact="Sealed publication candidate (manifest + hash + payload), publishable=true", actual_producer="build-candidate (stage 9)", required_schema="cdb_candidate/1",
             required_path="<StateDir>/candidates/<slot>-<candidate id[:12]>/{candidate-manifest.json, candidate-manifest.sha256, payload/}",
             digest_requirement="sha256 of candidate-manifest.json equals candidate-manifest.sha256; every payload file's size and SHA-256 equal the manifest listing",
             freshness_requirement="now <= expires_at (slots.candidate_max_age_minutes) and the canonical object inside the Worker's 6 h window",
             dependency=["stage.evidence", "ingest.committed"],
             next_executable_action="launch.py build-candidate --workspace <ws> --state-dir <StateDir> --staging <run>/staging --slot <slot> --ingest-evidence <file> --stage-evidence <file>"),
        _row("admission.evidence", "REPO_SOURCE", "ops/portable_pipeline/evidence.py; admission.py: admit", True, P,
             required_artifact="Gateway admission evidence for the candidate (a Worker-predicate PASS; NOT a permission)", actual_producer="admit --reserve --evidence-out (read side)",
             required_schema="cdb_admission_evidence/1", required_path="<WorkRoot>/admission/<slot>-<run id>/admission-evidence.json (outside the sealed candidate)",
             digest_requirement="evidence_sha256 self-hash, anchored in the ledger reservation under the admission lock; bound to candidate id, manifest sha256, slot, fence token and generation id",
             freshness_requirement="valid_until = earliest of evaluated_at + 15 min, candidate expiry, and the instant the canonical object leaves the Worker's 6 h window",
             dependency=["candidate.sealed"],
             next_executable_action="launch.py admit --candidate <dir> --state-dir <StateDir> --workspace <ws> --expect-slot <slot> --reserve --evidence-out <path>"),
        _row("admission.reservation", "REPO_SOURCE", "ops/portable_pipeline/admission.py: Ledger / reserve", True, P,
             required_artifact="Live ledger reservation for the slot (blocks a second publisher)", actual_producer="admit --reserve", required_schema="cdb_admission_ledger/1",
             required_path="<StateDir>/admission_ledger.json  reservations[<slot>]", digest_requirement="reservation.evidence_sha256 equals the evidence file's evidence_sha256",
             freshness_requirement="now <= reservation.expires_at (admission.reservation_ttl_minutes, default 30); an unconfirmed reservation blocks the slot until an operator resolves it",
             dependency=["admission.evidence"], next_executable_action="(created by admit --reserve) then the protected authority runs verify-admission --reservation <id>"),
        _row("deployed.worker_commit", "REPO_SOURCE", "docs/ops/PORTABLE_PIPELINE_CODEX_HANDOFF.md 17.3", True, A,
             required_artifact="Commit the deployed gateway Worker was built from (release receipt)", actual_producer="the protected authority's own deployment record",
             required_schema=UNVERIFIED, required_path=UNVERIFIED,
             digest_requirement="a full commit SHA passed as verify-admission --expect-worker-commit; the Worker sources of the gate must be byte-identical to that commit",
             freshness_requirement="the record of what is deployed at publication time", dependency=[],
             next_executable_action="the protected authority reads it from its release receipt; this machine cannot learn what is deployed and must never supply it",
             unverified_reason="the release-receipt format belongs to the protected authority and is not in this repository"),
        # ---------------------------------------------------------------- the protected authority (contract not in this repository)
        _row("protected.admission_caller", "OWNER_OBSERVATION", "owner-supplied Administrator evidence (second P0 mandate, section 11)", True, A,
             required_artifact=f"Final-admission caller {OBSERVED_CALLER}", actual_producer="the protected runtime's release engineering (Codex)",
             required_schema=f"PowerShell script; observed parameters {', '.join(OBSERVED_CALLER_PARAMETERS)}",
             required_path=f"{OBSERVED_RUNTIME_ROOT}\\... (exact location not stated in the evidence)",
             digest_requirement=f"last recorded SHA-256 {OBSERVED_CALLER_SHA256} (to be revalidated, not assumed unchanged)",
             freshness_requirement=UNVERIFIED, dependency=[],
             next_executable_action="run windows/Inspect-ProtectedAdmissionContract.ps1 (one bounded read of this script: hash, parameter block, literal path references)",
             unverified_reason="the caller's source is not in this repository"),
        _row("protected.runtime_root", "OWNER_OBSERVATION", "owner-supplied Administrator evidence: 1 of 15 expected paths present", True, A,
             required_artifact=f"Protected runtime root {OBSERVED_RUNTIME_ROOT} with its 15 expected paths", actual_producer=UNVERIFIED, required_schema=UNVERIFIED,
             required_path=OBSERVED_RUNTIME_ROOT, digest_requirement=UNVERIFIED, freshness_requirement=UNVERIFIED, dependency=["protected.admission_caller"],
             next_executable_action="the inspection enumerates the paths the caller's source names and tests each one (no directory scan)",
             unverified_reason="the 15 expected paths are named by the caller's source, which has not been read here"),
        _row("protected.case_root", "OWNER_OBSERVATION", "owner-supplied Administrator evidence: 0 of 15 expected paths present", True, A,
             required_artifact=f"Protected release case {OBSERVED_CASE_ROOT} with its 15 expected paths", actual_producer=UNVERIFIED, required_schema=UNVERIFIED,
             required_path=OBSERVED_CASE_ROOT, digest_requirement=UNVERIFIED, freshness_requirement=UNVERIFIED, dependency=["protected.admission_caller"],
             next_executable_action="the inspection enumerates the paths the caller's source names and tests each one (no directory scan)",
             unverified_reason="the 15 expected paths are named by the caller's source, which has not been read here"),
        _row("protected.prepare_index", "OWNER_OBSERVATION", "owner-supplied Administrator evidence: zero matching preparation-index candidates in 36,743 JSON files (12 scan errors)", True, A,
             required_artifact="Preparation index whose SHA-256 is passed as PrepareIndexSha256", actual_producer=UNVERIFIED, required_schema=UNVERIFIED, required_path=UNVERIFIED,
             digest_requirement="its SHA-256 is an input parameter of the caller (PrepareIndexSha256)", freshness_requirement=UNVERIFIED,
             dependency=["protected.admission_caller", "candidate.sealed"],
             next_executable_action="read the caller's source for the producer and path of the index; produce it only through the producer the caller names (the caller's PrepareOnly mode is the likely one; confirm in source)",
             unverified_reason="which program writes the index, and where, is stated only in the protected runtime"),
        _row("protected.python_identity", "OWNER_OBSERVATION", "owner-supplied Administrator evidence: the caller takes -PythonSha256", True, A,
             required_artifact="SHA-256 of the interpreter the protected admission runs under", actual_producer="the operator (Get-FileHash of the interpreter) - to be confirmed from the caller's source",
             required_schema=UNVERIFIED, required_path=UNVERIFIED, digest_requirement="SHA-256 of one specific python.exe", freshness_requirement="must equal the interpreter actually used at admission time",
             dependency=["protected.admission_caller"], next_executable_action="Get-FileHash <interpreter> -Algorithm SHA256 for the interpreter the caller will launch; do not substitute another",
             unverified_reason="which interpreter the contract pins is stated only in the caller's source"),
        _row("protected.role_receipts", "UNVERIFIED", "owner mandate: independent role receipts are the protected authority's", True, A,
             required_artifact="Independent role receipts", actual_producer=UNVERIFIED, required_schema=UNVERIFIED, required_path=UNVERIFIED, digest_requirement=UNVERIFIED,
             freshness_requirement=UNVERIFIED, dependency=["protected.prepare_index"],
             next_executable_action="obtained by the protected authority from its independent reviewers; this pipeline never creates or imitates one",
             unverified_reason="the receipt contract is not in this repository"),
        _row("protected.release_authorization", "UNVERIFIED", "owner mandate: approved release grants are the protected authority's; preparation-only is not publication permission", True, A,
             required_artifact="Approved release grant / release authorization", actual_producer=UNVERIFIED, required_schema=UNVERIFIED, required_path=UNVERIFIED, digest_requirement=UNVERIFIED,
             freshness_requirement=UNVERIFIED, dependency=["protected.role_receipts"],
             next_executable_action="if the existing grant is bound to the obsolete emergency transaction, propose a successor contract through the existing authority; never edit a pinned contract",
             unverified_reason="the grant contract and its binding to the emergency transaction are not in this repository"),
        _row("protected.authenticated_admission", "OWNER_OBSERVATION", "owner-supplied Administrator evidence: authenticated admission not verified", True, A,
             required_artifact="Authenticated protected admission result", actual_producer=f"{OBSERVED_CALLER} (without -PrepareOnly) - to be confirmed from its source", required_schema=UNVERIFIED,
             required_path=UNVERIFIED, digest_requirement=UNVERIFIED, freshness_requirement="must be re-established immediately before the first customer-visible write",
             dependency=["protected.prepare_index", "protected.role_receipts", "protected.release_authorization", "admission.reservation", "deployed.worker_commit"],
             next_executable_action="the protected authority runs verify-admission, then its own authenticated admission, then (only then) its writer",
             unverified_reason="not performed; its contract is not in this repository"),
        _row("protected.writer_control", "UNVERIFIED", "owner mandate: protected writer control is the protected authority's", True, A,
             required_artifact="Protected writer control / exclusion (one publisher at a time)", actual_producer=UNVERIFIED, required_schema=UNVERIFIED, required_path=UNVERIFIED,
             digest_requirement=UNVERIFIED, freshness_requirement=UNVERIFIED, dependency=["protected.authenticated_admission"],
             next_executable_action="held by the protected authority; the ledger reservation here is the portable side's complement, not a replacement",
             unverified_reason="not in this repository"),
        _row("protected.publication_transaction", "UNVERIFIED", "owner mandate: the production publication transaction is the protected authority's", True, A,
             required_artifact="Production publication transaction record", actual_producer=UNVERIFIED, required_schema=UNVERIFIED, required_path=UNVERIFIED,
             digest_requirement="admission-confirm --outcome PUBLISHED must follow a successful verify-admission for the same reservation", freshness_requirement=UNVERIFIED,
             dependency=["protected.writer_control", "protected.authenticated_admission"],
             next_executable_action="performed only by the protected authority; then admission-confirm and verify-published (needs network, host only)",
             unverified_reason="not in this repository"),
        _row("protected.production_readback", "UNVERIFIED", "owner mandate: authorized production read-back is the protected authority's", True, A,
             required_artifact="Authorized production read-back and customer verification", actual_producer="verify-published + verify-serving (this repository) run by the authority",
             required_schema="cdb_serving_verification/1", required_path=UNVERIFIED, digest_requirement="served bytes equal the candidate manifest's SHA-256 listing",
             freshness_requirement="immediately after publication", dependency=["protected.publication_transaction"],
             next_executable_action="launch.py verify-published --candidate <dir> then verify-serving --candidate <dir> --require-certification",
             unverified_reason="the authorization to read production is the authority's"),
    ]


def validate_rows(rs: Optional[Sequence[Dict[str, Any]]] = None) -> List[str]:
    """Structural defects of the matrix itself (empty list = well formed): unique ids, every column present, known basis, dependencies that resolve and no cycle."""
    rs = list(rs if rs is not None else rows())
    problems: List[str] = []
    ids = [r.get("id") for r in rs]
    if len(set(ids)) != len(ids):
        problems.append("DUPLICATE_ID")
    known = set(ids)
    for r in rs:
        for c in COLUMNS:
            if c not in r or r[c] in (None, ""):
                problems.append(f"{r.get('id')}:MISSING_{c}")
        if r.get("basis") not in BASES:
            problems.append(f"{r.get('id')}:BASIS")
        if r.get("authorized_owner") not in (OWNER_PORTABLE, OWNER_PROTECTED):
            problems.append(f"{r.get('id')}:OWNER")
        for d in r.get("dependency") or []:
            if d not in known:
                problems.append(f"{r.get('id')}:UNKNOWN_DEPENDENCY:{d}")
        if r.get("basis") != "REPO_SOURCE" and not r.get("unverified_reason") and any(r.get(c) == UNVERIFIED for c in COLUMNS):
            problems.append(f"{r.get('id')}:UNVERIFIED_WITHOUT_REASON")
    state: Dict[str, int] = {}
    deps = {r["id"]: list(r.get("dependency") or []) for r in rs if "id" in r}

    def visit(n: str) -> bool:
        if state.get(n) == 1:
            return False
        if state.get(n) == 2:
            return True
        state[n] = 1
        ok = all(visit(d) for d in deps.get(n, []) if d in deps)
        state[n] = 2
        return ok
    if not all(visit(n) for n in deps):
        problems.append("DEPENDENCY_CYCLE")
    return problems


# ----------------------------------------------------------------------------------------------------------------------------- probes
class Inputs:
    """The exact paths a build may read. Anything not given is NOT_CHECKED; nothing is searched for."""

    def __init__(self, *, workspace=None, state_dir=None, slot=None, ingest_evidence=None, stage_evidence=None, candidate=None, admission_evidence=None,
                 protected_inspection=None, now: Optional[datetime] = None):
        self.workspace = Path(workspace) if workspace else None
        self.state_dir = Path(state_dir) if state_dir else None
        self.slot = slot
        self.ingest_evidence = Path(ingest_evidence) if ingest_evidence else None
        self.stage_evidence = Path(stage_evidence) if stage_evidence else None
        self.candidate = Path(candidate) if candidate else None
        self.admission_evidence = Path(admission_evidence) if admission_evidence else None
        self.protected_inspection = Path(protected_inspection) if protected_inspection else None
        self.now = now or utcnow()


def _avail(status: str, detail: str, **extra: Any) -> Dict[str, Any]:
    return {"status": status, "detail": detail, **extra}


def _file_facts(p: Path) -> Dict[str, Any]:
    try:
        return {"path": str(p), "sha256": sha256_file(p), "bytes": p.stat().st_size}
    except OSError:
        return {"path": str(p)}


def _p_workspace(i: Inputs) -> Dict[str, Any]:
    if i.workspace is None:
        return _avail("NOT_CHECKED", "no --workspace given")
    from . import workspace as W
    seal = W.verify(W.resolve(i.workspace)) if i.workspace.exists() else {"ok": False, "reason": "ABSENT"}
    if seal.get("reason") == "ABSENT" or seal.get("reason") == "WORKSPACE_UNSEALED":
        return _avail("ABSENT", seal.get("reason", "ABSENT"), path=str(i.workspace))
    return _avail("PRESENT_VALID" if seal["ok"] else "PRESENT_INVALID", seal["reason"], path=str(i.workspace), commit=seal.get("commit"), listing_sha256=seal.get("listing_sha256"))


def _load(p: Path) -> Tuple[Optional[Dict[str, Any]], str]:
    try:
        d = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, "UNREADABLE"
    return (d, "OK") if isinstance(d, dict) else (None, "NOT_AN_OBJECT")


def _p_ingest(i: Inputs) -> Dict[str, Any]:
    if i.ingest_evidence is None:
        return _avail("NOT_CHECKED", "no --ingest-evidence given")
    if not i.ingest_evidence.is_file():
        return _avail("ABSENT", "file does not exist", path=str(i.ingest_evidence))
    from . import ingest as ING
    d, why = _load(i.ingest_evidence)
    facts = _file_facts(i.ingest_evidence)
    bad = [] if d is not None else [why]
    if d is not None:
        if d.get("schema") != ING.SCHEMA_INGEST:
            bad.append("SCHEMA")
        if d.get("status") != "COMMITTED":
            bad.append(f"STATUS_{d.get('status')}")
        if d.get("dry_run"):
            bad.append("DRY_RUN")
        if i.slot and d.get("slot") != i.slot:
            bad.append("SLOT")
    return _avail("PRESENT_VALID" if not bad else "PRESENT_INVALID", ",".join(bad) or "COMMITTED", **facts)


def _p_state(i: Inputs) -> Dict[str, Any]:
    if i.state_dir is None:
        return _avail("NOT_CHECKED", "no --state-dir given")
    cur = i.state_dir / "state" / "current.json"
    d = read_json_or(cur, None)
    if not isinstance(d, dict):
        return _avail("ABSENT", "state/current.json missing or unreadable", path=str(cur))
    gen = d.get("generation")
    gdir = i.state_dir / "state" / "generations" / str(gen)
    ok = isinstance(gen, str) and gdir.is_dir() and (gdir / "stix" / "feed_manifest.json").is_file()
    return _avail("PRESENT_VALID" if ok else "PRESENT_INVALID", "OK" if ok else "GENERATION_DIRECTORY_OR_MANIFEST_MISSING", **_file_facts(cur), generation=gen)


def _p_stage(i: Inputs) -> Dict[str, Any]:
    if i.stage_evidence is None:
        return _avail("NOT_CHECKED", "no --stage-evidence given")
    if not i.stage_evidence.is_file():
        return _avail("ABSENT", "file does not exist", path=str(i.stage_evidence))
    from . import stages as ST
    d, why = _load(i.stage_evidence)
    if d is None:
        return _avail("PRESENT_INVALID", why, **_file_facts(i.stage_evidence))
    commit = None
    if i.workspace is not None:
        ws = _p_workspace(i)
        commit = ws.get("commit") if ws["status"] == "PRESENT_VALID" else None
    binding = "workspace" if commit else "self_reported"
    commit = commit or (d.get("workspace") or {}).get("commit") or ""
    _ev, reasons = ST.check_evidence(i.stage_evidence, slot=i.slot or d.get("slot") or "", workspace_commit=commit)
    return _avail("PRESENT_VALID" if not reasons else "PRESENT_INVALID", ",".join(reasons) or "COMPLETE_RECONCILED", **_file_facts(i.stage_evidence),
                  evidence_status=d.get("status"), commit_binding=binding, degraded_steps=len(((d.get("accounting") or {}).get("degraded")) or []))


def _p_candidate(i: Inputs) -> Dict[str, Any]:
    if i.candidate is None:
        return _avail("NOT_CHECKED", "no --candidate given")
    if not i.candidate.is_dir():
        return _avail("ABSENT", "candidate directory does not exist", path=str(i.candidate))
    from . import candidate as C
    v = C.verify(i.candidate)
    m = v.get("manifest") or {}
    if not v["ok"]:
        return _avail("PRESENT_INVALID", v["reason"], path=str(i.candidate))
    bad = []
    if m.get("publishable") is not True:
        bad.append("NOT_PUBLISHABLE:" + "|".join(m.get("publishable_reasons_blocked") or []))
    exp = parse_iso(m.get("expires_at"))
    if exp is None or i.now > exp:
        bad.append("EXPIRED")
    if i.slot and m.get("slot") != i.slot:
        bad.append("SLOT")
    return _avail("PRESENT_VALID" if not bad else "PRESENT_INVALID", ",".join(bad) or "SEALED_PUBLISHABLE_UNEXPIRED", path=str(i.candidate), candidate_id=m.get("candidate_id"),
                  manifest_sha256=sha256_file(i.candidate / C.MANIFEST_NAME), expires_at=m.get("expires_at"))


def _p_evidence(i: Inputs) -> Dict[str, Any]:
    if i.admission_evidence is None:
        return _avail("NOT_CHECKED", "no --admission-evidence given")
    if not i.admission_evidence.is_file():
        return _avail("ABSENT", "file does not exist", path=str(i.admission_evidence))
    from . import evidence as E
    d, why = _load(i.admission_evidence)
    if d is None:
        return _avail("PRESENT_INVALID", why, **_file_facts(i.admission_evidence))
    ok, reason = E.self_check(d)
    until = parse_iso(d.get("valid_until"))
    bad = ([] if ok else [reason]) + ([] if until is not None and i.now <= until else ["EXPIRED"])
    return _avail("PRESENT_VALID" if not bad else "PRESENT_INVALID", ",".join(bad) or "INTACT_UNEXPIRED", **_file_facts(i.admission_evidence), valid_until=d.get("valid_until"),
                  evidence_sha256=d.get(E.HASH_KEY))


def _p_reservation(i: Inputs) -> Dict[str, Any]:
    if i.state_dir is None or not i.slot:
        return _avail("NOT_CHECKED", "needs --state-dir and --slot")
    from . import admission as ADM
    led = read_json_or(i.state_dir / "admission_ledger.json", None)
    if not isinstance(led, dict) or led.get("schema") != ADM.SCHEMA_LEDGER:
        return _avail("ABSENT", "no admission ledger", path=str(i.state_dir / "admission_ledger.json"))
    res = (led.get("reservations") or {}).get(i.slot)
    if not isinstance(res, dict):
        return _avail("ABSENT", "no reservation for this slot")
    exp = parse_iso(res.get("expires_at"))
    bad = [] if exp is not None and i.now <= exp else ["EXPIRED"]
    if i.admission_evidence is not None and i.admission_evidence.is_file():
        from . import evidence as E
        d, _ = _load(i.admission_evidence)
        intact = bool(d) and E.self_check(d)[0]                  # the claimed hash must also be the evidence's real hash, or an edited file would keep its old anchor
        if not intact or d.get(E.HASH_KEY) != res.get("evidence_sha256"):
            bad.append("EVIDENCE_NOT_ANCHORED")
    return _avail("PRESENT_VALID" if not bad else "PRESENT_INVALID", ",".join(bad) or "LIVE", reservation_id=res.get("reservation_id"), expires_at=res.get("expires_at"),
                  evidence_sha256=res.get("evidence_sha256"))


PROBES: Dict[str, Callable[[Inputs], Dict[str, Any]]] = {
    "workspace.sealed": _p_workspace, "ingest.committed": _p_ingest, "state.generation": _p_state, "stage.evidence": _p_stage, "candidate.sealed": _p_candidate,
    "admission.evidence": _p_evidence, "admission.reservation": _p_reservation,
}


# ----------------------------------------------------------------------------------------------------------------------------- protected inspection
def read_inspection(path: Path) -> Dict[str, Any]:
    d = read_json_or(Path(path), None)
    if not isinstance(d, dict) or d.get("schema") != SCHEMA_INSPECTION:
        raise ValueError(f"{path}: not a {SCHEMA_INSPECTION} document")
    return d


def _apply_inspection(by_id: Dict[str, Dict[str, Any]], insp: Dict[str, Any]) -> None:
    """Merge the facts of one read-only inspection into the protected rows. Only facts the inspection actually observed are recorded; the producer, owner and schema of an
    artifact are NOT inferred from a path name - they stay UNVERIFIED until a person reads the caller's source and says so."""
    caller = insp.get("caller") or {}
    row = by_id["protected.admission_caller"]
    sha = (caller.get("sha256") or "").lower()
    if not caller.get("exists"):
        row["current_availability"] = _avail("ABSENT", "the inspection did not find the caller at the path it was given", path=caller.get("path"))
    else:
        match = sha == OBSERVED_CALLER_SHA256
        row["current_availability"] = _avail("PRESENT_VALID" if match else "PRESENT_INVALID",
                                             "SHA256_MATCHES_LAST_RECORDED" if match else "SHA256_DIFFERS_FROM_LAST_RECORDED (the contract may have changed: re-read it)",
                                             path=caller.get("path"), sha256=sha)
        row["observed_parameters"] = caller.get("parameters")
        declared = {p.get("name") for p in caller.get("parameters") or []}
        row["parameters_match_observation"] = declared == set(OBSERVED_CALLER_PARAMETERS)
    refs = insp.get("referenced_paths") or []
    # A relative literal is tried under BOTH roots (the caller's source does not say which one it means), so a literal is satisfied when it exists under either;
    # counting it as "missing" under the root it was never meant for would invent a defect. Per-root counts are reported next to the union.
    groups: Dict[str, List[Dict[str, Any]]] = {}
    for r in refs:
        groups.setdefault(str(r.get("literal")), []).append(r)
    missing = sorted(lit for lit, g in groups.items() if not any(x.get("exists") for x in g))
    for rid, root_key in (("protected.runtime_root", "runtime_root"), ("protected.case_root", "case_root")):
        here = sorted(lit for lit, g in groups.items() if any(x.get("exists") and x.get("root") == root_key for x in g))
        row = by_id[rid]
        row["current_availability"] = _avail(
            "NOT_CHECKED" if not groups else ("PRESENT_VALID" if not missing else "PRESENT_INVALID"),
            f"{len(groups) - len(missing)} of {len(groups)} literal paths named by the caller's source exist under the runtime root or the case directory; {len(here)} of them under this root",
            literals_named_by_caller=len(groups), present_under_this_root=len(here), present_under_either_root=len(groups) - len(missing), missing_under_both_roots=missing[:60])
        row["expected_paths"] = [{"literal": lit, "exists_under": sorted({x.get("root") for x in g if x.get("exists")}), "kind": next((x.get("kind") for x in g if x.get("exists")), "absent"),
                                  "sha256": next((x.get("sha256") for x in g if x.get("exists") and x.get("sha256")), None)} for lit, g in sorted(groups.items())]
        row["resolution"] = insp.get("resolution")
        row["truncated"] = bool(insp.get("truncated"))


# ----------------------------------------------------------------------------------------------------------------------------- build
def build(inputs: Inputs) -> Dict[str, Any]:
    rs = rows()
    defects = validate_rows(rs)
    if defects:
        raise ValueError(f"handoff matrix is malformed: {defects}")
    by_id = {r["id"]: r for r in rs}
    for r in rs:
        if r["id"] in PROBES:
            r["current_availability"] = PROBES[r["id"]](inputs)
        elif r["id"] == "deployed.worker_commit" or r["id"].startswith("protected."):
            r["current_availability"] = _avail("UNVERIFIABLE_FROM_REPOSITORY", r.get("unverified_reason") or "outside this repository")
    if inputs.protected_inspection is not None:
        _apply_inspection(by_id, read_inspection(inputs.protected_inspection))
    for r in rs:
        r["current_availability"] = r.get("current_availability") or _avail("NOT_CHECKED", "no probe")
    ok = {r["id"] for r in rs if r["current_availability"]["status"] == "PRESENT_VALID"}
    for r in rs:
        r["blocked_by"] = [d for d in r["dependency"] if d not in ok]
    portable = [r for r in rs if r["authorized_owner"] == OWNER_PORTABLE and r["required_for_protected_admission"]]
    portable_ready = all(r["id"] in ok for r in portable)
    # executable now: not satisfied, every dependency satisfied, and not an owner-protected prerequisite the portable side cannot perform
    now_actions = [{"id": r["id"], "owner": r["authorized_owner"], "action": r["next_executable_action"]} for r in rs
                   if r["id"] not in ok and not r["blocked_by"] and r["required_for_protected_admission"]]
    doc = {
        "schema": SCHEMA, "generated_at": iso(inputs.now), "slot": inputs.slot, "columns": list(COLUMNS),
        "published": False, "publishes": False, "authorizes_publication": False, "synthesizes_authorization": False, "evidence_is_publication_authorization": False,
        "ready_for_protected_admission": portable_ready,
        "ready_for_publication": False,                                   # never decided here: it needs the protected authority's own authenticated admission
        "why_not_ready_for_publication": ["the protected authority's authenticated admission, role receipts and release authorization are not established by this repository"],
        "counts": {s: sum(1 for r in rs if r["current_availability"]["status"] == s) for s in STATUSES},
        "portable_blockers": [r["id"] for r in portable if r["id"] not in ok],
        "next_actions_now": now_actions,
        "observations": {"caller": OBSERVED_CALLER, "caller_parameters": list(OBSERVED_CALLER_PARAMETERS), "caller_sha256_recorded": OBSERVED_CALLER_SHA256,
                         "runtime_root": OBSERVED_RUNTIME_ROOT, "case_root": OBSERVED_CASE_ROOT, "recovery_workspace": OBSERVED_RECOVERY_WORKSPACE,
                         "runtime_root_paths_present": "1 of 15", "case_root_paths_present": "0 of 15", "preparation_index_candidates_found": 0, "authenticated_admission_verified": False,
                         "production_writes": 0, "source": "owner-supplied Administrator evidence, not re-observed by this build"},
        "rows": rs,
    }
    doc["matrix_sha256"] = sha256_bytes(canonical_json({k: v for k, v in doc.items() if k not in ("generated_at",)}))
    return doc
