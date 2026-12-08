"""Ingest stage orchestration: exclusive ownership -> slot -> state seed -> collection -> policy -> state commit -> evidence.

This is the repository-side half of the 4-hour cycle's data preparation. It never publishes, never talks to Cloudflare/R2 and
holds no credentials other than the optional NVD API key, which is read from an environment variable by NAME and is never
written to evidence, state or logs. Success here means "an internally consistent, healthy data generation was durably committed
for this slot" - it is NOT customer publication.
"""
from __future__ import annotations

import json
import os
import shutil
import tempfile
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import __version__
from . import exitcodes as X
from . import slots as S
from . import workspace as W
from .collect import run_collection
from .config import Config
from .fence import Fence, LockedError, SlotLedger, SupersededError
from .nvd_recovery import NvdConfig, NvdRecovery, default_transport, load_ingestor
from .state import StateStore
from .util import atomic_write_bytes, canonical_json, iso, package_digest, parse_iso, read_json_or, sha256_bytes, utcnow

SCHEMA_INGEST = "cdb_ingest_evidence/1"
SCHEMA_NVD_RECOVER = "cdb_nvd_recover_evidence/1"
NVD_INTEGRITY_REASONS = ("NVD_INVALID_METADATA", "NVD_INVALID_OR_DUPLICATE_ID", "NVD_INVALID_OR_FUTURE_TIMESTAMP", "NVD_OUT_OF_WINDOW_RECORD")
MANIFEST_CAP = 5000                                   # true_intel_ingestor.MANIFEST_MAX_ENTRIES (trimming below prior size is expected only at the cap)


@dataclass
class Result:
    exit_code: int
    reason: str
    status: str
    slot: Optional[str] = None
    phase: Optional[str] = None
    evidence_path: Optional[str] = None
    evidence_sha256: Optional[str] = None
    summary: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> Dict[str, Any]:
        return {"schema": "cdb_cli_result/1", "exit_code": self.exit_code, "exit_name": X.NAMES.get(self.exit_code, "UNKNOWN"),
                "reason": self.reason, "status": self.status, "slot": self.slot, "phase": self.phase,
                "evidence_path": self.evidence_path, "evidence_sha256": self.evidence_sha256, "summary": self.summary,
                "published": False, "note": "Preparation/ingestion only. This is never a customer publication."}


def _write_evidence(path: Optional[Path], ev: Dict[str, Any]) -> Optional[str]:
    if path is None:
        return None
    raw = json.dumps(ev, indent=2, sort_keys=True, default=str).encode("utf-8")
    atomic_write_bytes(Path(path), raw)
    return sha256_bytes(raw)


def _manifest_len(ws: Path) -> int:
    d = read_json_or(ws / "data" / "stix" / "feed_manifest.json", [])
    return len(d) if isinstance(d, list) else 0


def _validate_workspace(ws: Path, allow_git: bool, allow_synthetic: bool = False):
    """(problem, seal). A workspace must be a sealed export of one exact commit whose files still hash to the seal."""
    if not (ws / "scripts" / "true_intel_ingestor.py").is_file():
        return "WORKSPACE_INVALID: scripts/true_intel_ingestor.py not found (workspace must be an exact-commit export)", None
    if (ws / ".git").exists() and not allow_git:
        return "WORKSPACE_IS_CHECKOUT: refusing to write intelligence state into a git checkout; run prepare-workspace first", None
    seal = W.verify(ws)
    if not seal["ok"]:
        return f"{seal['reason']}: {'; '.join(seal.get('differences', [])[:3]) or 'workspace has no seal; run prepare-workspace'}", None
    if seal.get("synthetic") and not allow_synthetic:
        return "WORKSPACE_SYNTHETIC: a synthetic (test) workspace cannot produce production state", None
    return None, seal


def _pick_slot(cfg: Config, now: datetime, slot_id: Optional[str]):
    if not slot_id:
        t = S.target_slot(now, cfg.slots)
        return t.slot, t.phase, round(t.minutes_from_checkpoint, 1)
    slot = S.parse_slot_id(slot_id)
    minutes = (now - slot.start_utc).total_seconds() / 60.0
    if minutes < -cfg.slots["lead_minutes"]:
        raise ValueError(f"slot {slot.id} is in the future beyond the {cfg.slots['lead_minutes']} min lead window")
    return slot, "EXPLICIT", round(minutes, 1)


def run_ingest(workspace: Path, state_dir: Path, cfg: Config, *, clock: Callable[[], datetime] = utcnow,
               collectors=None, transport=default_transport, sleep=None, monotonic=None, api_key: Optional[str] = None,
               slot_id: Optional[str] = None, adopt_since: Optional[datetime] = None, seed_from: Optional[Path] = None,
               allow_cold_start: bool = False, dry_run: bool = False, evidence_out: Optional[Path] = None,
               allow_git_workspace: bool = False, ingestor: Any = None) -> Result:
    now = clock()
    ws, sd = Path(workspace).resolve(), Path(state_dir).resolve()
    ev: Dict[str, Any] = {"schema": SCHEMA_INGEST, "started_at": iso(now), "dry_run": dry_run, "reasons": [], "warnings": [],
                          "orchestrator": {"version": __version__, **package_digest(Path(__file__).parent)}}

    problem, wseal = _validate_workspace(ws, allow_git_workspace, cfg.ingest.allow_synthetic_workspace)
    if problem:
        code = X.INTEGRITY_FAILURE if problem.startswith("WORKSPACE_TAMPERED") else X.PREFLIGHT_BLOCKED
        return Result(code, problem.split(":")[0], "BLOCKED", summary={"detail": problem})
    ev["workspace"] = {"commit": wseal["commit"], "tree": wseal["tree"], "listing_sha256": wseal["listing_sha256"], "synthetic": bool(wseal.get("synthetic"))}
    budget = S.freshness_budget(cfg.slots)
    ev["freshness_budget"] = budget
    if not budget["ok"]:
        return Result(X.PREFLIGHT_BLOCKED, "UNSAFE_FRESHNESS_BUDGET", "BLOCKED", summary={"problems": budget["problems"]})
    if cfg.budget_problems():
        return Result(X.PREFLIGHT_BLOCKED, "UNSAFE_STAGE_BUDGET", "BLOCKED", summary={"problems": cfg.budget_problems()})
    try:
        slot, phase, minutes = _pick_slot(cfg, now, slot_id)
    except ValueError as exc:
        return Result(X.USAGE, "BAD_SLOT", "BLOCKED", summary={"detail": str(exc)})
    ev.update(slot=slot.id, phase=phase, minutes_from_checkpoint=minutes)

    sd.mkdir(parents=True, exist_ok=True)
    fence = Fence(sd)
    try:
        lease = fence.acquire(bump=not dry_run)
    except LockedError:
        return Result(X.LOCKED, "LOCKED", "BLOCKED", slot=slot.id, phase=phase, summary={"detail": "another pipeline process owns the state directory"})
    scratch: Optional[Path] = None
    ledger: Optional[SlotLedger] = None
    try:
        run_sd = sd
        if dry_run:                                  # zero side effects on real state: work on a private copy
            scratch = Path(tempfile.mkdtemp(prefix="cdb-dryrun-"))
            run_sd = scratch / "state"
            if sd.exists():
                shutil.copytree(sd, run_sd, ignore=shutil.ignore_patterns("pipeline.lock"))
            else:
                run_sd.mkdir(parents=True)
        ev["fence_token"] = lease.token
        if not dry_run:
            ledger = SlotLedger(sd)
            interrupted = ledger.recover_interrupted(lease.token)
            if interrupted:
                ev["warnings"].append(f"recovered interrupted slot attempt(s): {interrupted}")
            rec = ledger.get(slot.id)
            if rec.get("status") == "COMMITTED":
                return Result(X.LOCKED, "SLOT_ALREADY_COMMITTED", "DUPLICATE", slot=slot.id, phase=phase,
                              summary={"committed_at": rec.get("last_finished_at"), "fence_token": rec.get("token")})
            if int(rec.get("attempts", 0)) >= cfg.ingest.max_attempts_per_slot:
                return Result(X.RETRIES_EXHAUSTED, "RETRIES_EXHAUSTED", "BLOCKED", slot=slot.id, phase=phase,
                              summary={"attempts": rec.get("attempts"), "last_status": rec.get("status"), "last_reason": rec.get("reason")})

        store = StateStore(run_sd / "state")
        seed = store.seed_workspace(ws, seed_from)
        ev["state_seed"] = {"generation": seed["generation"], "cold": seed["cold"],
                            "files": {k: {"present": v["present"], "origin": v.get("origin", "")} for k, v in seed["files"].items()}}
        if seed["cold"] and cfg.ingest.require_warm_state and not allow_cold_start:
            return Result(X.PREFLIGHT_BLOCKED, "COLD_STATE", "BLOCKED", slot=slot.id, phase=phase,
                          summary={"detail": "no prior manifest in the state store: a cold run would replace the public feed with a near-empty one. "
                                             "Seed state from the authoritative source (host action) or pass --allow-cold-start for a first run."})
        prior = _manifest_len(ws)
        ev["manifest_before"] = prior
        if ledger:
            ledger.begin(slot.id, lease.token)

        key = api_key if api_key is not None else os.environ.get(cfg.ingest.nvd_api_key_env, "")
        try:
            col = run_collection(ws, run_sd, cfg.collect, collectors=collectors, transport=transport, clock=clock, sleep=sleep,
                                 monotonic=monotonic, api_key=key, adopt_since=adopt_since, ingestor=ingestor or load_ingestor(ws))
        except BaseException as exc:                 # noqa: BLE001 - record the attempt outcome, then surface
            if ledger:
                ledger.finish(slot.id, "ERROR", reason=f"{type(exc).__name__}")
            raise
        ev["collection"] = col
        after = col["manifest_total"]
        ev["manifest_after"] = after
        nvd_integrity = [f for f in (col.get("nvd") or {}).get("failures", []) if f.get("reason") in NVD_INTEGRITY_REASONS]
        if nvd_integrity:
            ev["warnings"].append(f"NVD integrity violation(s) rejected, checkpoint held: {sorted({f['reason'] for f in nvd_integrity})}")
        shrank = prior - after > cfg.ingest.shrink_tolerance_items and prior < MANIFEST_CAP
        code, reason, status = X.OK, "OK", "COMMITTED"
        if shrank:
            code, reason, status = X.INTEGRITY_FAILURE, "STATE_SHRANK", "BLOCKED"
            ev["reasons"].append(f"manifest shrank {prior} -> {after}: state was lost or replaced; refusing to commit")
        elif col["status"] != "HEALTHY":
            code, reason, status = X.COLLECTION_BLOCKED, "COLLECTION_BLOCKED", "BLOCKED"
            ev["reasons"].extend(col["reasons"])
        ev.update(status=status, reason=reason)

        if code == X.OK and not dry_run:
            try:
                lease.assert_current()
            except SupersededError as exc:
                code, reason, status = X.LOCKED, "SUPERSEDED", "BLOCKED"
                ev["reasons"].append(str(exc))
            else:
                ev["state_commit"] = store.commit(ws, lease.token, slot.id, reason="ingest")
        elif dry_run:
            ev["state_commit"] = {"skipped": "dry_run"}
        ev.update(status=status, reason=reason, exit_code=code, finished_at=iso(clock()))

        if evidence_out is None and not dry_run:
            evidence_out = sd / "evidence" / slot.id / f"ingest-{lease.token:08d}.json"
        sha = _write_evidence(evidence_out, ev)
        if ledger:
            ledger.finish(slot.id, status if code == X.OK else "BLOCKED", reason=reason, evidence_sha256=sha,
                          manifest_total=after, token=lease.token)
        return Result(code, reason, status, slot=slot.id, phase=phase, evidence_path=str(evidence_out) if evidence_out else None,
                      evidence_sha256=sha,
                      summary={"manifest_before": prior, "manifest_after": after, "manifest_added": col["manifest_added"],
                               "healthy_sources": col["healthy_sources"], "source_health": {n: r.get("health_class") for n, r in col["sources"].items()}, "diversity": col["diversity"]["status"], "diversity_gate": col["diversity"].get("gate"),
                               "nvd_state": (col.get("nvd") or {}).get("state"), "nvd_eta_runs": (col.get("nvd") or {}).get("eta_runs"),
                               "nvd_backlog_hours": round(((col.get("nvd") or {}).get("backlog_seconds_after") or 0) / 3600.0, 2),
                               "nvd_deferred": (col.get("nvd") or {}).get("deferred"), "reasons": ev["reasons"], "warnings": ev["warnings"] + col["warnings"],
                               "state_generation": (ev.get("state_commit") or {}).get("generation"), "fence_token": lease.token,
                               "newest_source_item_at": col["newest_source_item_at"]})
    finally:
        lease.release()
        if scratch is not None:
            shutil.rmtree(scratch, ignore_errors=True)


def run_nvd_recover(state_dir: Path, cfg: Config, *, workspace: Optional[Path] = None, clock: Callable[[], datetime] = utcnow,
                    transport=default_transport, sleep=None, monotonic=None, api_key: Optional[str] = None,
                    adopt_since: Optional[datetime] = None, seed_from: Optional[Path] = None, evidence_out: Optional[Path] = None,
                    ingestor: Any = None, repo_for_ingestor: Optional[Path] = None) -> Result:
    """Advance the NVD checkpoint only (bounded by the configured budgets). Touches nothing the feed publishes: recovered CVEs
    wait in the segment store and are admitted - diversity-shaped - by the next ``ingest``. Safe to run repeatedly between
    slots to catch up a backlog; every run is resumable and idempotent."""
    now = clock()
    sd = Path(state_dir).resolve()
    sd.mkdir(parents=True, exist_ok=True)
    try:
        lease = Fence(sd).acquire(owner="nvd-recover")
    except LockedError:
        return Result(X.LOCKED, "LOCKED", "BLOCKED", summary={"detail": "another pipeline process owns the state directory"})
    tmp = Path(tempfile.mkdtemp(prefix="cdb-nvd-seed-"))
    try:
        ing = ingestor
        if ing is None:
            src = Path(workspace or repo_for_ingestor or "")
            problem, _seal = _validate_workspace(src.resolve(), False, cfg.ingest.allow_synthetic_workspace)
            if problem:
                code = X.INTEGRITY_FAILURE if problem.startswith("WORKSPACE_TAMPERED") else X.PREFLIGHT_BLOCKED
                lease.release()
                return Result(code, problem.split(":")[0], "BLOCKED", summary={"detail": problem})
            ing = load_ingestor(src)
        seed = StateStore(sd / "state").seed_workspace(tmp, seed_from)
        fs = tmp / "data" / "cache" / "feed_state.json"
        key = api_key if api_key is not None else os.environ.get(cfg.ingest.nvd_api_key_env, "")
        rec = NvdRecovery(NvdConfig.from_dict(cfg.collect.nvd), sd / "nvd", ingestor=ing, transport=transport, clock=clock, sleep=sleep,
                          monotonic=monotonic, api_key=key)
        report = rec.run(adopt_since=adopt_since, adopt_feed_state=fs if fs.exists() else None).as_dict()
        integrity = [f for f in report["failures"] if f.get("reason") in NVD_INTEGRITY_REASONS]
        ev = {"schema": SCHEMA_NVD_RECOVER, "orchestrator": {"version": __version__, **package_digest(Path(__file__).parent)}, "started_at": iso(now), "finished_at": iso(clock()), "fence_token": lease.token,
              "state_seed_generation": seed["generation"], "report": report, "integrity_violations": integrity}
        if integrity:
            code, reason = X.INTEGRITY_FAILURE, "NVD_INTEGRITY_VIOLATION"
        elif report["state"] in ("CONVERGED", "CONVERGING"):
            code, reason = X.OK, report["state"]
        else:
            code, reason = X.COLLECTION_BLOCKED, report["state"] or "STALLED"
        ev.update(exit_code=code, reason=reason)
        if evidence_out is None:
            evidence_out = sd / "evidence" / "nvd-recover" / f"nvd-{lease.token:08d}.json"
        sha = _write_evidence(evidence_out, ev)
        return Result(code, reason, report["state"], evidence_path=str(evidence_out), evidence_sha256=sha,
                      summary={"checkpoint_before": report["checkpoint_before"], "checkpoint_after": report["checkpoint_after"],
                               "backlog_hours_before": round(report["backlog_seconds_before"] / 3600.0, 2),
                               "backlog_hours_after": round(report["backlog_seconds_after"] / 3600.0, 2),
                               "advanced_hours": round(report["advanced_seconds"] / 3600.0, 2), "eta_runs": report["eta_runs"],
                               "windows_ok": report["windows_ok"], "windows_failed": report["windows_failed"], "requests_used": report["requests_used"],
                               "items_persisted": report["items_persisted"], "stop_reason": report["stop_reason"], "stuck": report["stuck"],
                               "failures": report["failures"][-3:], "fence_token": lease.token})
    finally:
        lease.release()
        shutil.rmtree(tmp, ignore_errors=True)
