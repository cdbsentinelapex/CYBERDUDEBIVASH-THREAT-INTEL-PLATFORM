"""Default-deny publication transaction over ONE sealed candidate: the supported bridge from "candidate prepared" to "existing writers run".

What this is (and is not)
-------------------------
Run #271 (``sentinel-apex.yml``) wrote production with a fixed set of repository scripts, in a fixed order, from a full checkout. This module
runs the SAME scripts, in the SAME order, but over a *publication root* that contains nothing except (a) the repository's own ``scripts/`` and
``config/`` and (b) the sealed candidate payload, byte-verified. The writers therefore physically cannot upload an object that is not part of the
admitted candidate, and nothing is regenerated after approval. No writer logic is re-implemented: the destination tables and plan builders are the
writers' own (``r2_upload.build_upload_plan``, ``r2_resync_manifests.RESYNC_FILES``, the report publisher's key layout), evaluated inside the root.

It is NOT the publication authority. It refuses to write unless every one of these holds, in this order, and it records each step:

    1. the candidate re-verifies (hash, id, no extra/missing file), is publishable and unexpired;
    2. the publication plan (every admitted object -> bucket/key/sha256, stage order) is computed offline and bound by ``plan_sha256``;
    3. a transaction-specific **protected publication grant** (``cdb_publication_grant/1``) read from a protected directory this identity cannot
       write, bound to candidate id + manifest sha256 + plan sha256 + reservation id + deployed Worker commit, unexpired (<= 30 min), unused;
    4. ``verify-admission`` passes immediately before the first write (and marks the reservation);
    5. the grant is consumed (append-only ledger) BEFORE the first write: a crash can never allow a replay;
    6. the writers run one at a time, each a bounded subprocess; the first failure stops the transaction. Any failure after step 5 is recorded as
       PARTIAL through the existing ``admission.confirm`` and is never retried by this code.

It never reaches PUBLISHED: ``admission-confirm --outcome PUBLISHED`` stays with the single existing reconciliation (``Invoke-Reconcile``), which
requires paid-customer fetch-back evidence. Cache purge and customer verification are protected-authority steps and are not performed here.
Credentials are read by NAME from the host environment and passed to the writers only; their values are never logged or written.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from local_factory.locking import FileLock
from local_factory.redact import redact

from . import admission as A
from . import candidate as C
from .util import atomic_write_json, canonical_json, iso, parse_iso, sha256_bytes, sha256_file, strict_load, utcnow

SCHEMA_PLAN = "cdb_publication_plan/1"
SCHEMA_GRANT = "cdb_publication_grant/1"
SCHEMA_RECEIPT = "cdb_publication_receipt/1"
MAX_GRANT_BYTES = 64 * 1024
MAX_GRANT_TTL = timedelta(minutes=30)
GRANT_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{15,63}$")
HEX40 = re.compile(r"^[0-9a-f]{40}$")
LEDGER_DIR = "publication"
CONSUMED_LEDGER = "consumed-grants.jsonl"

# Run #271 order. Each entry: (stage id, workflow stage, script, role). 'write' scripts mutate production; 'verify' scripts only read.
# Steps of run #271 that are NOT here are deliberately outside this transaction (see docs/ops/FACTORY_PUBLISHER_PARITY.md): STAGE 5 Pages deploy
# (paid-only: must not run), STAGE 4 git sync (metadata PR), telemetry, cache bust and customer fetch-back (protected authority).
WRITER_SEQUENCE: Tuple[Tuple[str, str, str, str], ...] = (
    ("upload", "3.5", "r2_upload.py", "write"),
    ("upload-verify", "3.6", "r2_upload_verifier.py", "verify"),
    ("report-publish", "3.5a", "r2_report_publisher.py", "write"),
    ("reports-integrity", "3.5.1", "r2_reports_integrity.py", "write"),
    ("final-resync", "3.93.6/4.1", "r2_resync_manifests.py", "write"),
)
# Names (never values) that may be inherited from the protected host environment. Anything else is dropped.
CREDENTIAL_ENV = ("CF_ACCOUNT_ID", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "CF_R2_REPORTS_KEY_ID", "CF_R2_REPORTS_SECRET_KEY")
BUDGET_ENV = ("PIPELINE_VERSION", "R2_REPORT_PUBLISHING_ENABLED", "R2_REPORT_STAGE_DEADLINE_SECONDS", "REPORT_WINDOW_HOURS", "MAX_R2_DATA_WRITES_PER_RUN",
              "MAX_R2_LIST_CALLS_PER_RUN", "MAX_REPORT_DELETIONS_PER_RUN", "MAX_REPORT_UPLOADS_PER_RUN", "PRE_REVENUE_COST_MODE")
OS_ENV = ("PATH", "SystemRoot", "SYSTEMROOT", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE", "LANG")
STATE_CARRY = ("data/cache/r2_report_publish_state.json",)     # writer-owned state that must survive between cycles (never uploaded)
PAID_FINAL_SYNC_ENV = "CDB_FINAL_PAID_R2_SYNC"                  # r2_resync_manifests.PAID_FINAL_SYNC_ENV; set only when the grant says paid_final_sync


class PublicationRefused(RuntimeError):
    def __init__(self, code: str, detail: str, exit_code: int):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail, self.exit_code = code, detail, exit_code


@dataclass(frozen=True)
class PublicationConfig:
    max_objects: int = 5000
    max_bytes: int = 512 * 1024 ** 2
    stage_timeout_s: Dict[str, int] = field(default_factory=lambda: {"upload": 1800, "upload-verify": 600, "report-publish": 2400, "reports-integrity": 900, "final-resync": 900})
    allow_writable_grant_dir: bool = False        # tests only: production refuses a grant directory this identity can write (it could mint its own grant)


Runner = Callable[[Sequence[str], Path, Dict[str, str], int], Tuple[int, str]]


def default_runner(argv: Sequence[str], cwd: Path, env: Dict[str, str], timeout_s: int) -> Tuple[int, str]:
    """Bounded subprocess; returns (exit code, redacted tail). A timeout is exit 124. Output is never stored in full."""
    try:
        p = subprocess.run(list(argv), cwd=str(cwd), env=env, capture_output=True, timeout=timeout_s, check=False)
    except subprocess.TimeoutExpired as exc:
        return 124, redact(((exc.stdout or b"") + (exc.stderr or b""))[-2000:].decode("utf-8", "replace"))
    except OSError as exc:
        return 127, f"cannot start: {type(exc).__name__}"
    return p.returncode, redact((p.stdout + p.stderr)[-2000:].decode("utf-8", "replace"))


# ------------------------------------------------------------------------------------------------------------------ the publication root
def _copy_tree(src: Path, dst: Path) -> None:
    shutil.copytree(src, dst, dirs_exist_ok=True, ignore=shutil.ignore_patterns("__pycache__", "*.pyc"), symlinks=False)


def materialize_root(candidate_dir: Path, repo_root: Path, out_dir: Path, manifest: Dict[str, Any]) -> Dict[str, Any]:
    """Build <out_dir>: repository ``scripts/`` + ``config/`` + the sealed payload, then prove the payload bytes are the candidate's. Idempotent (rebuilt from scratch)."""
    candidate_dir, repo_root, out_dir = Path(candidate_dir), Path(repo_root), Path(out_dir)
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    for sub in ("scripts", "config"):
        if not (repo_root / sub).is_dir():
            raise PublicationRefused("REPOSITORY_INCOMPLETE", f"{sub}/ is missing from the repository checkout", 4)
        _copy_tree(repo_root / sub, out_dir / sub)
    payload = candidate_dir / C.PAYLOAD
    for f in manifest["files"]:
        rel = f["path"]
        if rel.startswith(("scripts/", "config/")) or ".." in Path(rel).parts or Path(rel).is_absolute():
            raise PublicationRefused("PAYLOAD_PATH_REFUSED", "a candidate file would overlay repository code or escape the root", 7)
        dst = out_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(payload / rel, dst)
        if sha256_file(dst) != f["sha256"] or dst.stat().st_size != f["bytes"]:
            raise PublicationRefused("PAYLOAD_COPY_MISMATCH", "a payload file changed while the publication root was built", 7)
    return {"root": str(out_dir), "files": len(manifest["files"])}


_PLAN_SNIPPET = r"""
import json, sys
real = sys.stdout
sys.stdout = sys.stderr
sys.path.insert(0, "scripts")
import r2_upload as U
import r2_resync_manifests as S
import r2_report_publisher as P
from pathlib import Path
root = Path(".").resolve()
def rel(p):
    p = Path(p)
    return p.resolve().relative_to(root).as_posix() if p.is_absolute() else p.as_posix()
out = {"bucket_data": U.BUCKET_DATA, "bucket_reports": U.BUCKET_REPORTS,
       "upload": [[rel(s), d] for s, d in U.build_upload_plan()],
       "resync": [[s, d, c] for s, d, c in S.RESYNC_FILES],
       "pdf_dir": rel(P.PDF_DIR), "paid_key": getattr(S, "PAID_PRO_KEY", "api/v1/intel/latest_pro.json")}
real.write("\n" + json.dumps(out) + "\n")
"""


def _direct_tables(root: Path, python: str) -> Dict[str, Any]:
    """Same evaluation with full stdout (the default runner keeps only a 2 KB tail, too small for a plan)."""
    env = {k: os.environ[k] for k in OS_ENV if k in os.environ}
    env.update({"PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1"})
    p = subprocess.run([python, "-I", "-B", "-c", _PLAN_SNIPPET], cwd=str(root), env=env, capture_output=True, timeout=300, check=False)
    if p.returncode != 0:
        raise PublicationRefused("PLAN_UNAVAILABLE", f"the writers' own destination tables could not be evaluated (exit {p.returncode})", 4)
    line = next((ln for ln in reversed(p.stdout.decode("utf-8", "replace").splitlines()) if ln.startswith("{")), "")
    try:
        return json.loads(line)
    except ValueError:
        raise PublicationRefused("PLAN_UNAVAILABLE", "the destination-table evaluation returned no document", 4) from None


def build_plan(candidate_dir: Path, repo_root: Path, root_dir: Path, *, cfg: Optional[PublicationConfig] = None, now: Optional[datetime] = None,
               python: Optional[str] = None, tables: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Verify the candidate, build the publication root and compute the admitted-object plan. Read-only toward production (nothing is fetched or written
    outside ``root_dir``). ``tables`` lets tests inject the writers' tables; production always evaluates the real modules inside the root."""
    cfg, now = cfg or PublicationConfig(), now or utcnow()
    v = C.verify(Path(candidate_dir))
    if not v["ok"]:
        raise PublicationRefused("CANDIDATE_INVALID", f"{v['reason']}: {v.get('differences', [])[:3]}", 7)
    m = v["manifest"]
    if m.get("publishable") is not True or m.get("published") is not False or m.get("mode") != "fresh_baseline":
        raise PublicationRefused("CANDIDATE_NOT_PUBLISHABLE", "candidate is not a publishable fresh_baseline candidate", 11)
    exp = parse_iso(m.get("expires_at"))
    if exp is None or exp <= now:
        raise PublicationRefused("CANDIDATE_EXPIRED", f"candidate expired at {m.get('expires_at')}", 11)
    manifest_sha = sha256_file(Path(candidate_dir) / C.MANIFEST_NAME)
    materialize_root(candidate_dir, repo_root, root_dir, m)
    t = tables if tables is not None else _direct_tables(Path(root_dir), python or sys.executable)
    listing = {f["path"]: f for f in m["files"]}
    objects: List[Dict[str, Any]] = []
    seen: set = set()

    def add(stage: str, writer: str, src: str, bucket: str, key: str, extra: Optional[Dict[str, Any]] = None) -> None:
        f = listing.get(src)
        if f is None:                                                    # a writer destination whose source is not in the sealed candidate is not admitted
            return
        ident = (bucket, key)
        if ident in seen and stage != "final-resync":                    # resync intentionally re-puts the final manifests (run #271 steps 120/138)
            return
        seen.add(ident)
        objects.append({"stage": stage, "writer": writer, "src": src, "bucket": bucket, "key": key, "sha256": f["sha256"], "bytes": f["bytes"], **(extra or {})})

    for src, key in t["upload"]:
        add("upload", "r2_upload.py", src, t["bucket_data"], key)
    pdf_prefix = t["pdf_dir"].rstrip("/") + "/"
    for rel_path in sorted(listing):
        if rel_path.startswith("reports/") and rel_path.endswith(".html"):
            add("report-publish", "r2_report_publisher.py", rel_path, t["bucket_reports"], rel_path)
        elif rel_path.startswith(pdf_prefix) and rel_path.endswith(".pdf"):
            add("report-publish", "r2_report_publisher.py", rel_path, t["bucket_data"], rel_path)
    for src, key, cache in t["resync"]:
        add("final-resync", "r2_resync_manifests.py", src, t["bucket_data"], key, {"cache_control": cache, "paid_only": key == t.get("paid_key")})
    objects.sort(key=lambda o: (o["stage"], o["bucket"], o["key"]))
    if len(objects) > cfg.max_objects or sum(o["bytes"] for o in objects) > cfg.max_bytes:
        raise PublicationRefused("PLAN_OVER_BUDGET", f"{len(objects)} objects / {sum(o['bytes'] for o in objects)} bytes exceed the transaction ceiling", 4)
    if not any(o["stage"] == "upload" for o in objects):
        raise PublicationRefused("PLAN_EMPTY", "no admitted object maps to an existing writer destination", 4)
    mapped = {o["src"] for o in objects}
    stages = [s for s, *_ in WRITER_SEQUENCE]
    plan = {"schema": SCHEMA_PLAN, "candidate_id": m["candidate_id"], "slot": m["slot"], "manifest_sha256": manifest_sha, "expires_at": m["expires_at"],
            "writers": [{"stage": s, "workflow_stage": ws, "script": sc, "role": role} for s, ws, sc, role in WRITER_SEQUENCE],
            "stages": stages, "object_count": len(objects), "bytes": sum(o["bytes"] for o in objects), "paid_final_sync": any(o.get("paid_only") for o in objects),
            "objects": objects, "unmapped_files": sorted(set(listing) - mapped)[:200], "unmapped_count": len(set(listing) - mapped),
            "root": str(root_dir), "writes_production": False}
    plan["plan_sha256"] = sha256_bytes(canonical_json({"candidate_id": plan["candidate_id"], "manifest_sha256": manifest_sha, "stages": stages,
                                                       "objects": [[o["stage"], o["bucket"], o["key"], o["sha256"]] for o in objects]}))
    return plan


# ------------------------------------------------------------------------------------------------------------------ the protected grant
def _dir_writable_by_us(d: Path) -> bool:
    if os.name != "nt" and os.access(d, os.W_OK):
        return True
    probe = d / f".cdb-write-probe-{os.getpid()}"
    try:
        probe.write_bytes(b"")
    except OSError:
        return False
    try:
        probe.unlink()
    except OSError:
        pass
    return True


def verify_grant(grant_path: Path, grant_dir: Path, plan: Dict[str, Any], *, reservation_id: str, worker_commit: Optional[str], state_dir: Path,
                 now: Optional[datetime] = None, cfg: Optional[PublicationConfig] = None) -> Dict[str, Any]:
    """Raise PublicationRefused unless the grant is the protected authority's, for exactly this transaction, now, once. Returns the grant document."""
    cfg, now = cfg or PublicationConfig(), now or utcnow()
    gp, gd = Path(grant_path), Path(grant_dir)
    if not gp.is_file():
        raise PublicationRefused("GRANT_MISSING", "no protected publication grant for this transaction (default deny)", 4)
    if not gd.is_dir():
        raise PublicationRefused("GRANT_DIR_MISSING", "the protected grant directory does not exist", 4)
    try:
        gp.resolve().relative_to(gd.resolve())
    except ValueError:
        raise PublicationRefused("GRANT_OUTSIDE_PROTECTED_DIR", "the grant is not inside the protected grant directory", 11) from None
    if not cfg.allow_writable_grant_dir and _dir_writable_by_us(gd):
        raise PublicationRefused("GRANT_DIR_WRITABLE_BY_PUBLISHER", "this identity can write the grant directory, so it could mint its own grant", 11)
    if gp.stat().st_size > MAX_GRANT_BYTES:
        raise PublicationRefused("GRANT_TOO_LARGE", "grant exceeds 64 KiB", 11)
    try:
        g = strict_load(gp)
    except (OSError, ValueError):
        raise PublicationRefused("GRANT_MALFORMED", "grant is not strict JSON", 11) from None
    if not isinstance(g, dict) or g.get("schema") != SCHEMA_GRANT or g.get("single_use") is not True:
        raise PublicationRefused("GRANT_SCHEMA", f"grant schema must be {SCHEMA_GRANT} and single_use true", 11)
    gid = g.get("grant_id")
    if not isinstance(gid, str) or not GRANT_ID.match(gid):
        raise PublicationRefused("GRANT_ID_INVALID", "grant_id must be 16-64 characters of [A-Za-z0-9-]", 11)
    worker_commit = worker_commit if worker_commit is not None else g.get("worker_commit")     # explicit value wins; else the authority's own deployment record in the grant
    bind = {"candidate_id": plan["candidate_id"], "manifest_sha256": plan["manifest_sha256"], "plan_sha256": plan["plan_sha256"],
            "reservation_id": reservation_id, "worker_commit": worker_commit}
    bad = [k for k, v in bind.items() if g.get(k) != v]
    if bad:
        raise PublicationRefused("GRANT_BINDING_MISMATCH", f"grant does not bind this transaction: {bad}", 11)
    if not isinstance(worker_commit, str) or not HEX40.match(worker_commit):
        raise PublicationRefused("WORKER_COMMIT_INVALID", "worker_commit must be a 40-hex commit from the deployment record", 11)
    issued, expires = parse_iso(g.get("issued_at")), parse_iso(g.get("expires_at"))
    if issued is None or expires is None or issued > now + timedelta(minutes=2) or expires <= now:
        raise PublicationRefused("GRANT_NOT_CURRENT", "grant is not within its validity window", 11)
    if expires - issued > MAX_GRANT_TTL:
        raise PublicationRefused("GRANT_TTL_TOO_LONG", "grant validity exceeds 30 minutes", 11)
    if type(g.get("max_objects")) is not int or g["max_objects"] < plan["object_count"] or type(g.get("max_bytes")) is not int or g["max_bytes"] < plan["bytes"]:
        raise PublicationRefused("GRANT_BUDGET_TOO_SMALL", "grant ceilings are below the plan", 11)
    if not isinstance(g.get("stages"), list) or not set(plan["stages"]) <= set(g["stages"]):
        raise PublicationRefused("GRANT_STAGES", "grant does not cover every planned writer stage", 11)
    if plan["paid_final_sync"] and g.get("paid_final_sync") is not True:
        raise PublicationRefused("GRANT_PAID_SYNC", "plan includes the paid final sync object but the grant does not allow it", 11)
    if gid in consumed_ids(state_dir):
        raise PublicationRefused("GRANT_ALREADY_USED", "this grant was already consumed (never replayed)", 11)
    return g


def consumed_ids(state_dir: Path) -> set:
    p = Path(state_dir) / LEDGER_DIR / CONSUMED_LEDGER
    out: set = set()
    try:
        for line in p.read_text(encoding="utf-8").splitlines():
            try:
                out.add(json.loads(line).get("grant_id"))
            except ValueError:
                continue                                                # a torn last line must not erase earlier consumption
    except OSError:
        pass
    return out


def _consume(state_dir: Path, grant: Dict[str, Any], plan: Dict[str, Any], now: datetime) -> None:
    p = Path(state_dir) / LEDGER_DIR / CONSUMED_LEDGER
    p.parent.mkdir(parents=True, exist_ok=True)
    line = json.dumps({"grant_id": grant["grant_id"], "candidate_id": plan["candidate_id"], "plan_sha256": plan["plan_sha256"], "at": iso(now)}, sort_keys=True)
    with open(p, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")
        fh.flush()
        os.fsync(fh.fileno())


# ------------------------------------------------------------------------------------------------------------------ hand-off from the prepare step
def resolve_prepared(receipt_dir: Path, *, now: Optional[datetime] = None, limit: int = 20) -> Dict[str, Any]:
    """The newest adapter receipt in ``receipt_dir`` that passes the fail-closed receipt verifier as ADMITTED_NOT_PUBLISHED (exit 10), with its candidate still on disk
    and byte-equal to the manifest hash the adapter recorded. Returns {candidate, reservation_id, evidence_path, evidence_sha256, receipt}. Raises PublicationRefused."""
    from local_factory import receipts as RC
    now = now or utcnow()
    d = Path(receipt_dir)
    cands = sorted((p for p in d.glob("*.receipt.json") if p.is_file()), key=lambda p: p.stat().st_mtime, reverse=True)[:limit] if d.is_dir() else []
    if not cands:
        raise PublicationRefused("NO_PREPARED_CANDIDATE", "no execution receipt from a prepare step exists", 4)
    last = "none"
    for rp in cands:
        v = RC.verify_adapter_receipt(rp, RC.PREPARED_EXIT, accepted_exit_codes=(RC.PREPARED_EXIT,), require_candidate=True, now=now)
        if not v.ok:
            last = v.code
            continue
        ev = v.evidence
        if ev.get("reason") != "ADMITTED_NOT_PUBLISHED" or "admission" not in ev:
            last = "NOT_ADMITTED"
            continue
        cdir = Path(ev["candidate"]["path"])
        mf = cdir / C.MANIFEST_NAME
        if not mf.is_file() or sha256_file(mf) != ev["candidate"]["manifest_sha256"]:
            last = "CANDIDATE_MANIFEST_CHANGED"
            continue
        return {"candidate": str(cdir), "reservation_id": ev["admission"]["reservation_id"], "evidence_path": ev["admission"]["evidence_path"],
                "evidence_sha256": ev["admission"]["evidence_sha256"], "workspace": ev.get("publisher_workspace"), "receipt": str(rp)}
    raise PublicationRefused("NO_PREPARED_CANDIDATE", f"no receipt in the last {len(cands)} is a verified, admitted, unexpired candidate (last verdict: {last})", 4)


# ------------------------------------------------------------------------------------------------------------------ the transaction
def _writer_env(plan: Dict[str, Any], grant: Dict[str, Any], stage: str) -> Dict[str, str]:
    src = os.environ
    env = {k: src[k] for k in OS_ENV + CREDENTIAL_ENV + BUDGET_ENV if k in src}
    env.update({"PYTHONUTF8": "1", "PYTHONDONTWRITEBYTECODE": "1", "GITHUB_RUN_ID": f"local-{plan['candidate_id'][:12]}", "PIPELINE_VERSION": src.get("PIPELINE_VERSION", "local")})
    if stage == "final-resync" and plan["paid_final_sync"] and grant.get("paid_final_sync") is True:
        env[PAID_FINAL_SYNC_ENV] = "1"
    return env


def _save_receipt(path: Path, doc: Dict[str, Any]) -> None:
    atomic_write_json(path, doc)


def run_transaction(candidate_dir: Path, repo_root: Path, state_dir: Path, work_dir: Path, evidence: Any, *, reservation_id: str, grant_path: Optional[Path],
                    grant_dir: Path, worker_commit: Optional[str], cfg: Optional[PublicationConfig] = None, runner: Runner = default_runner,
                    now_fn: Callable[[], datetime] = utcnow, python: Optional[str] = None, tables: Optional[Dict[str, Any]] = None,
                    workspace: Optional[Path] = None, dry_run: bool = False, adm_cfg: Any = None, parity_repo: Optional[Path] = None,
                    wait_grant_s: int = 0, sleep_fn: Callable[[float], None] = time.sleep) -> Dict[str, Any]:
    """Returns a receipt document with ``exit_code`` (0 writes complete, 10 dry run only, 3 locked, 4 blocked before any write, 7/11 refused, 12 partial). Never raises for a refusal: a refusal is a recorded outcome. ``dry_run`` stops after the plan, the grant
    and a NON-marking admission check: it proves the transaction would be allowed, writes nothing and consumes nothing."""
    cfg = cfg or PublicationConfig()
    state_dir, work_dir = Path(state_dir), Path(work_dir)
    receipt: Dict[str, Any] = {"schema": SCHEMA_RECEIPT, "state": "STARTED", "started_at": iso(now_fn()), "dry_run": dry_run, "reservation_id": reservation_id,
                               "candidate_dir": str(candidate_dir), "stages": [], "published": False, "writes_started": False, "customer_verified": False,
                               "published_state_confirmed": False}
    rpath = state_dir / LEDGER_DIR / "receipts" / f"{receipt['started_at'].replace(':', '')}-{reservation_id[:12]}.json"

    def finish(code: int, reason: str, state: str, detail: str = "") -> Dict[str, Any]:
        receipt.update({"exit_code": code, "reason": reason, "state": state, "detail": detail[:500], "finished_at": iso(now_fn())})
        _save_receipt(rpath, receipt)
        receipt["receipt_path"] = str(rpath)
        return receipt

    lock = FileLock(state_dir / LEDGER_DIR / "writer.lock")
    if not lock.try_acquire():
        return finish(3, "LOCKED", "REFUSED", "another publication transaction holds the writer lock")
    try:
        try:
            plan = build_plan(candidate_dir, repo_root, work_dir / f"root-{Path(candidate_dir).name}", cfg=cfg, now=now_fn(), python=python, tables=tables)
        except PublicationRefused as exc:
            return finish(exc.exit_code, exc.code, "REFUSED", exc.detail)
        receipt.update({"candidate_id": plan["candidate_id"], "slot": plan["slot"], "plan_sha256": plan["plan_sha256"], "object_count": plan["object_count"], "bytes": plan["bytes"]})
        gpath = Path(grant_path) if grant_path else Path(grant_dir) / f"{plan['candidate_id']}.grant.json"      # one grant per candidate id, issued by the protected authority
        deadline = now_fn() + timedelta(seconds=max(0, min(int(wait_grant_s), 900)))
        while not gpath.is_file() and now_fn() < deadline:      # bounded wait for the protected issuer: the admission evidence lives only ~15 minutes
            sleep_fn(5)
        try:
            grant = verify_grant(gpath, grant_dir, plan, reservation_id=reservation_id, worker_commit=worker_commit, state_dir=state_dir, now=now_fn(), cfg=cfg)
        except PublicationRefused as exc:
            return finish(exc.exit_code, exc.code, "REFUSED", exc.detail)
        receipt["grant_id"] = grant["grant_id"]
        adm = A.verify_admission(Path(candidate_dir), state_dir, evidence, reservation_id, expect_worker_commit=grant["worker_commit"], parity_repo=parity_repo,
                                 now=now_fn(), cfg=adm_cfg, workspace=workspace, mark=not dry_run)
        receipt["admission"] = {"decision": adm.get("decision"), "reasons": adm.get("reasons", [])[:10]}
        if adm.get("decision") != "VALID":
            return finish(11, "ADMISSION_VERIFICATION_FAILED", "REFUSED", ",".join(map(str, adm.get("reasons", [])[:5])))
        if dry_run:
            return finish(10, "DRY_RUN_WOULD_PROCEED", "DRY_RUN", "nothing written, nothing consumed, reservation not marked (exit 10: valid, NOT published)")
        root = Path(plan["root"])
        for rel in STATE_CARRY:                                          # writer-owned state survives between cycles (host-owned copy; never an upload source)
            carried = state_dir / LEDGER_DIR / "carry" / rel
            if carried.is_file():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(carried, root / rel)
        _consume(state_dir, grant, plan, now_fn())                       # BEFORE the first write: a crash can never allow a replay
        receipt["state"] = "WRITING"
        receipt["writes_started"] = True
        _save_receipt(rpath, receipt)
        for stage, wf_stage, script, role in WRITER_SEQUENCE:
            if stage not in plan["stages"]:
                continue
            t0 = time.monotonic()
            code, tail = runner([python or sys.executable, "-I", "-B", f"scripts/{script}"], root, _writer_env(plan, grant, stage), cfg.stage_timeout_s[stage])
            entry = {"stage": stage, "workflow_stage": wf_stage, "script": script, "role": role, "exit_code": code, "seconds": round(time.monotonic() - t0, 1),
                     "tail": redact(tail[-600:])}
            receipt["stages"].append(entry)
            _save_receipt(rpath, receipt)
            if code != 0:
                conf = A.confirm(state_dir, reservation_id, "PARTIAL", detail=f"publication stage {stage} ({script}) exited {code}; no retry without the recovery transaction")
                receipt["reservation_confirmation"] = {"outcome": "PARTIAL", "ok": bool(conf.get("ok")), "reason": conf.get("reason")}
                return finish(12, "PARTIAL_PUBLICATION", "PARTIAL", f"stage {stage} ({script}) exited {code}; the reservation is recorded PARTIAL")
        for rel in STATE_CARRY:
            produced = root / rel
            if produced.is_file():
                dst = state_dir / LEDGER_DIR / "carry" / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(produced, dst)
        receipt["published"] = True
        return finish(0, "WRITES_COMPLETE_PENDING_CUSTOMER_VERIFICATION", "WRITES_COMPLETE_UNVERIFIED",
                      "production writes finished; cache invalidation, paid-customer fetch-back and the single PUBLISHED reconciliation (Invoke-Reconcile) still follow")
    finally:
        lock.release()
