"""Cross-run intelligence state (the portable replacement for the R2 state download/upload of the Actions workflows).

``feed_state.json`` (per-source cursors), ``processed_intel.json`` (dedup fingerprints) and the manifests are gitignored and
were R2-authoritative; without them every run starts cold, which is exactly how a feed shrinks or replays. State lives in a
host directory as immutable generations with an atomically switched ``current.json`` pointer, so a bad run is rolled back by
re-pointing, never by editing files. Credentials are never involved: seeding from R2 is a host action (credential custody).
"""
from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional

from .util import atomic_write_json, iso, read_json_or, sha256_file, utcnow

SCHEMA = "cdb_state_pointer/1"
TRACKED = ("data/cache/feed_state.json", "data/processed_intel.json", "data/stix/feed_manifest.json", "data/feed_manifest.json",
           "data/cache/nvd_admitted.json")
KEEP_GENERATIONS = 4


class StateStore:
    def __init__(self, root: Path):
        self.root = Path(root)

    @property
    def pointer(self) -> Dict[str, Any]:
        d = read_json_or(self.root / "current.json", {})
        return d if isinstance(d, dict) and d.get("schema") == SCHEMA else {}

    def generation_dir(self, gen: str) -> Path:
        return self.root / "generations" / gen

    def seed_workspace(self, workspace: Path, repo: Optional[Path] = None) -> Dict[str, Any]:
        """Copy the current generation into the workspace. Falls back to the repository checkout ONLY for files the state
        store has never held, and records where each file came from."""
        ptr = self.pointer
        gen = ptr.get("generation")
        report: Dict[str, Any] = {"generation": gen, "files": {}, "cold": False}
        for rel in TRACKED:                                    # deterministic seed: leftovers of an earlier run in this workspace never leak in
            (Path(workspace) / rel).unlink(missing_ok=True)
        for rel in TRACKED:
            dst = Path(workspace) / rel
            src, origin = None, ""
            if gen and (self.generation_dir(gen) / rel).is_file():
                src, origin = self.generation_dir(gen) / rel, "state_store"
            elif repo and (Path(repo) / rel).is_file():
                src, origin = Path(repo) / rel, "repository_checkout"
            if src is None:
                report["files"][rel] = {"present": False, "origin": ""}
                continue
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            report["files"][rel] = {"present": True, "origin": origin, "sha256": sha256_file(dst), "bytes": dst.stat().st_size}
        report["cold"] = not report["files"]["data/stix/feed_manifest.json"]["present"]
        return report

    def commit(self, workspace: Path, token: int, slot: str, reason: str = "collection") -> Dict[str, Any]:
        """Persist the workspace state as a new immutable generation, then atomically switch the pointer."""
        gen = f"g{token:08d}-{slot}"
        gdir = self.generation_dir(gen)
        if gdir.exists():
            shutil.rmtree(gdir)
        files: Dict[str, str] = {}
        for rel in TRACKED:
            src = Path(workspace) / rel
            if src.is_file():
                dst = gdir / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                files[rel] = sha256_file(dst)
        prev = self.pointer.get("generation")
        atomic_write_json(self.root / "current.json", {"schema": SCHEMA, "generation": gen, "previous": prev, "slot": slot,
                                                      "fence_token": token, "committed_at": iso(utcnow()), "reason": reason, "files": files})
        self._prune()
        return {"generation": gen, "previous": prev, "files": files}

    def rollback(self) -> Optional[str]:
        """Re-point at the previous generation (explicit operator action)."""
        ptr = self.pointer
        prev = ptr.get("previous")
        if not prev or not self.generation_dir(prev).is_dir():
            return None
        files = {rel: sha256_file(self.generation_dir(prev) / rel) for rel in TRACKED if (self.generation_dir(prev) / rel).is_file()}
        atomic_write_json(self.root / "current.json", {**ptr, "generation": prev, "previous": None, "rolled_back_from": ptr.get("generation"),
                                                      "committed_at": iso(utcnow()), "reason": "rollback", "files": files})
        return prev

    def _prune(self) -> None:
        gens = sorted(p for p in (self.root / "generations").glob("g*") if p.is_dir())
        for old in gens[:-KEEP_GENERATIONS]:
            shutil.rmtree(old, ignore_errors=True)
