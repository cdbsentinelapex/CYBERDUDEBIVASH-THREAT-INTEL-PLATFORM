"""Publication candidate: an immutable, hash-sealed, expiring directory that a protected authority may (or may not) admit.

Preparing a candidate is NOT publishing it. Nothing here has write access to any customer-visible system. A candidate states, in
one machine-checkable manifest: exactly which public files exist and their SHA-256, which commit/workspace/orchestrator produced
them, from which slot and fence token, when it expires, whether it is synthetic (offline test data: never publishable), and
whether every gate (artifact safety, TLP boundary, payload freshness, healthy ingest) passed.

Layout::

    <out_root>/<slot>-<id12>/
        payload/...                      public files at their public relative paths (what would be uploaded)
        candidate-manifest.json
        candidate-manifest.sha256        hex SHA-256 of the manifest bytes (detects manifest edits)
"""
from __future__ import annotations

import json
import os
import shutil
from dataclasses import dataclass, fields
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from . import __version__
from . import slots as S
from .loader import load_script
from . import commercial_baseline as CB
from .security import scan_tree
from . import diversity as DIV
from .util import (atomic_write_bytes, canonical_json, iso, package_digest, parse_iso, read_json_or, sha256_bytes, sha256_file, strict_load,
                   utcnow)

SCHEMA = "cdb_candidate/1"
MANIFEST_NAME = "candidate-manifest.json"
HASH_NAME = "candidate-manifest.sha256"
PAYLOAD = "payload"
FRESHNESS_FILES = ("api/feed_manifest.json", "feed_manifest.json", "api/feed.json", "feed.json", "latest.json")
FUTURE_SKEW = timedelta(minutes=5)


ENRICHED_MANIFEST_REL = "data/feed_manifest.json"       # the manifest scripts/source_diversity_enforcer.py trims and reports on


class CandidateRejected(RuntimeError):
    """The candidate must not be built (hard gate failed). ``code`` is the stable reason; ``hold`` => exit 6/7 semantics."""

    def __init__(self, code: str, detail: str, hold: int):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail, self.hold = code, detail, hold


@dataclass
class CandidateConfig:
    max_files: int = 60000
    max_total_mb: int = 2048
    max_file_mb: int = 64
    require_payload_timestamp: bool = True    # the public feed must carry its own generated_at
    require_diversity: bool = False           # True: the enriched manifest the repository's enforcer governs (data/feed_manifest.json, after the stages) must not FAIL source diversity, and must be readable
    require_stage_evidence: bool = False      # True: a candidate without cdb_stage_evidence/1 (stages 5-8) is never publishable. Default keeps the pre-stages contract.

    @classmethod
    def from_dict(cls, d: Optional[Dict[str, Any]]) -> "CandidateConfig":
        d = dict(d or {})
        extra = set(d) - {f.name for f in fields(cls)}
        if extra:
            raise ValueError(f"candidate: unknown keys {sorted(extra)}")
        c = cls(**d)
        if c.max_files < 1 or c.max_total_mb < 1 or c.max_file_mb < 1:
            raise ValueError("candidate: max_files, max_total_mb and max_file_mb must be >= 1")
        return c


def _copy_payload(staging: Path, dest: Path) -> None:
    for dirpath, dirnames, filenames in os.walk(staging, followlinks=False):
        for fn in filenames:
            src = Path(dirpath) / fn
            rel = src.relative_to(staging)
            (dest / rel).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dest / rel)


def _listing(payload: Path) -> List[Dict[str, Any]]:
    out = []
    for p in sorted(x for x in payload.rglob("*") if x.is_file()):
        out.append({"path": p.relative_to(payload).as_posix(), "sha256": sha256_file(p), "bytes": p.stat().st_size})
    return out


def _payload_timestamp(payload: Path) -> Optional[Dict[str, Any]]:
    for rel in FRESHNESS_FILES:
        f = payload / rel
        if f.is_file():
            try:
                doc = strict_load(f)
            except (OSError, ValueError):
                return {"path": rel, "generated_at": None, "unreadable": True}
            if isinstance(doc, dict):
                return {"path": rel, "generated_at": doc.get("generated_at")}
    return None


def build(workspace: Path, staging: Path, out_root: Path, *, slot: str, fence_token: int, commit: str, ingest_status: str,
          ingest_evidence_sha256: str, newest_source_item_at: Optional[str], synthetic: bool, cfg: CandidateConfig, max_age_minutes: int,
          clock: Callable[[], datetime] = utcnow, mode: str = "fresh_baseline", observation_authorization: Optional[Dict[str, Any]] = None,
          stages: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Build and seal a candidate from ``staging`` (the generation stage's public output tree). Returns the manifest plus its path.
    ``max_age_minutes`` is ``slots.candidate_max_age_minutes`` (single source of truth for candidate expiry)."""
    workspace, staging, out_root = Path(workspace), Path(staging), Path(out_root)
    S.parse_slot_id(slot)
    now = clock()
    if not staging.is_dir():
        raise CandidateRejected("STAGING_MISSING", "staging directory does not exist", 4)
    safety = scan_tree(staging, max_files=cfg.max_files, max_total_bytes=cfg.max_total_mb * 1024 ** 2, max_file_bytes=cfg.max_file_mb * 1024 ** 2)
    if not safety["ok"]:
        codes = sorted({v["code"] for v in safety["violations"]})
        raise CandidateRejected("ARTIFACT_UNSAFE", f"{len(safety['violations'])} violation(s): {codes}", 7)
    if safety["files"] == 0:
        raise CandidateRejected("EMPTY_PAYLOAD", "staging holds no files", 4)

    out_root.mkdir(parents=True, exist_ok=True)
    tmp = out_root / f".candidate-{os.getpid()}.tmp"
    shutil.rmtree(tmp, ignore_errors=True)
    payload = tmp / PAYLOAD
    payload.mkdir(parents=True)
    try:
        _copy_payload(staging, payload)

        # TLP boundary: the repository's own engine, applied to the finished bytes, then re-measured read-only.
        tpb = load_script(workspace, "tlp_public_boundary", "cdb_tlp_public_boundary_ref")
        tlp_rep = tpb.sanitize_workspace(payload)
        inv = tpb.inventory_tree(payload)
        residual = [j for j in inv["json"] if j.get("status") in ("UNVERIFIABLE", "CONTAINS_DENIED")]
        if residual or inv["report_pages"]["restricted_badge"]:
            raise CandidateRejected("TLP_RESIDUAL", f"{len(residual)} json file(s) and {inv['report_pages']['restricted_badge']} page(s) still restricted/unverifiable", 6)
        if tlp_rep.get("unverifiable_json"):
            raise CandidateRejected("TLP_UNVERIFIABLE", f"{len(tlp_rep['unverifiable_json'])} public json file(s) could not be verified", 6)

        fresh = load_script(workspace, "public_freshness_contract", "cdb_public_freshness_ref")
        stamp = _payload_timestamp(payload)
        reasons: List[str] = []
        pay: Dict[str, Any] = {"timestamp_file": stamp["path"] if stamp else None, "generated_at": stamp.get("generated_at") if stamp else None}
        if stamp is None or not stamp.get("generated_at"):
            pay["freshness_state"] = "missing_timestamp"
            if cfg.require_payload_timestamp:
                reasons.append("NO_PAYLOAD_TIMESTAMP")
        else:
            # explicit limit: the contract value, never the MAX_PUBLIC_MANIFEST_AGE_HOURS environment override
            verdict = fresh.classify_manifest_freshness(stamp["generated_at"], now, fresh.DEFAULT_MAX_PUBLIC_MANIFEST_AGE_HOURS)
            pay["freshness_state"] = verdict["state"]
            pay["age_seconds_at_build"] = verdict["age_seconds"]
            if verdict["state"] != "fresh":
                reasons.append(f"PAYLOAD_{verdict['state'].upper()}")
        cb = CB.check_tree(payload)            # protected R10 commercial assets: a regressed copy must never be publishable
        if not cb["ok"]:
            reasons.append("COMMERCIAL_BASELINE_REGRESSION")
        div = DIV.evaluate_manifest_file(workspace / ENRICHED_MANIFEST_REL, DIV.load_thresholds(workspace))
        if cfg.require_diversity and div["status"] in ("FAIL", "NOT_EVALUATED"):
            reasons.append("DIVERSITY_FAIL" if div["status"] == "FAIL" else "DIVERSITY_NOT_EVALUATED")
        if synthetic:
            reasons.append("SYNTHETIC")
        if mode != "fresh_baseline":                       # an observation of a stale baseline is evidence for reviewers, never customer content
            reasons.append("STALE_BASELINE_OBSERVATION")
        if cfg.require_stage_evidence and not stages:
            reasons.append("NO_STAGE_EVIDENCE")
        if ingest_status != "COMMITTED":
            reasons.append("INGEST_NOT_COMMITTED")
        src_age = None
        newest = parse_iso(newest_source_item_at) if newest_source_item_at else None
        if newest is not None:
            src_age = round((now - newest).total_seconds() / 60.0, 1)

        files = _listing(payload)
        seal = _read_seal(workspace)
        cid = sha256_bytes(canonical_json({"slot": slot, "fence_token": fence_token, "commit": commit, "files": files}))[:32]
        manifest: Dict[str, Any] = {
            "schema": SCHEMA, "candidate_id": cid, "slot": slot, "fence_token": fence_token, "generated_at": iso(now),
            "expires_at": iso(now + timedelta(minutes=max_age_minutes)), "commit": commit,
            "workspace_listing_sha256": seal.get("listing_sha256"), "orchestrator": {"version": __version__, **package_digest(Path(__file__).parent)},
            "ingest": {"status": ingest_status, "evidence_sha256": ingest_evidence_sha256, "newest_source_item_at": newest_source_item_at,
                       "source_age_minutes": src_age},
            "mode": mode, "observation_authorization": observation_authorization, "stages": stages,
            "synthetic": bool(synthetic), "publishable": not reasons, "publishable_reasons_blocked": reasons, "payload": pay,
            "tlp": {"records_removed": tlp_rep.get("records_removed", 0), "files_withheld": tlp_rep.get("files_withheld", 0),
                    "denied_ids": len(tlp_rep.get("denied_ids", []))},
            "commercial_baseline": {"release": CB.RELEASE, "checked": cb["checked"], "regressed": cb["regressed"]},
            "diversity": {"object": ENRICHED_MANIFEST_REL, "required": bool(cfg.require_diversity), "status": div["status"], "reason": div.get("reason"),
                          "violations": div.get("violations", []), "warnings": div.get("warnings", []),
                          "metrics": {k: (div.get("metrics") or {}).get(k) for k in ("total", "unique_sources", "entropy_bits", "max_share_pct", "dominant_source")},
                          "thresholds_origin": div.get("thresholds_origin")},
            "security": {"files_scanned": safety["files"]}, "file_count": len(files), "bytes": sum(f["bytes"] for f in files), "files": files,
            "critical_paths": [r for r in FRESHNESS_FILES if (payload / r).is_file()],
            "published": False,
        }
        raw = json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False).encode("utf-8")
        atomic_write_bytes(tmp / MANIFEST_NAME, raw)
        atomic_write_bytes(tmp / HASH_NAME, (sha256_bytes(raw) + "\n").encode("ascii"))
        final = out_root / f"{slot}-{cid[:12]}"
        if final.exists():
            shutil.rmtree(final)
        os.replace(tmp, final)
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return {"manifest": manifest, "path": str(final), "manifest_sha256": sha256_bytes(raw)}


def _read_seal(workspace: Path) -> Dict[str, Any]:
    from .workspace import SEAL_NAME
    d = read_json_or(Path(workspace) / SEAL_NAME, {})
    return d if isinstance(d, dict) else {}


def verify(candidate_dir: Path) -> Dict[str, Any]:
    """Re-check a candidate on disk: manifest hash, schema, every payload file's hash/size, no extra or missing files, id recomputation."""
    d = Path(candidate_dir)
    mf, hf, payload = d / MANIFEST_NAME, d / HASH_NAME, d / PAYLOAD
    try:
        raw = mf.read_bytes()
        recorded = hf.read_text(encoding="ascii").strip()
    except OSError:
        return {"ok": False, "reason": "CANDIDATE_INCOMPLETE", "manifest": None}
    if sha256_bytes(raw) != recorded:
        return {"ok": False, "reason": "MANIFEST_HASH_MISMATCH", "manifest": None}
    try:
        m = json.loads(raw.decode("utf-8"))
    except ValueError:
        return {"ok": False, "reason": "MANIFEST_UNREADABLE", "manifest": None}
    if not isinstance(m, dict) or m.get("schema") != SCHEMA or not isinstance(m.get("files"), list):
        return {"ok": False, "reason": "SCHEMA", "manifest": m if isinstance(m, dict) else None}
    expected = {f["path"]: f for f in m["files"]}
    actual = {p.relative_to(payload).as_posix(): p for p in payload.rglob("*") if p.is_file()} if payload.is_dir() else {}
    diff = [f"missing: {k}" for k in expected if k not in actual] + [f"unexpected: {k}" for k in actual if k not in expected]
    for k, p in actual.items():
        e = expected.get(k)
        if e and (p.stat().st_size != e["bytes"] or sha256_file(p) != e["sha256"]):
            diff.append(f"modified: {k}")
    cid = sha256_bytes(canonical_json({"slot": m.get("slot"), "fence_token": m.get("fence_token"), "commit": m.get("commit"),
                                       "files": m["files"]}))[:32]
    if cid != m.get("candidate_id"):
        diff.append("candidate_id does not match its file list")
    return {"ok": not diff, "reason": "OK" if not diff else "PAYLOAD_TAMPERED", "differences": sorted(diff)[:20], "manifest": m}
