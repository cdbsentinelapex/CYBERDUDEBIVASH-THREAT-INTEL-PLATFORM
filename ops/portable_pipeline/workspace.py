"""Exact-commit, sparse, sealed workspaces.

Why sparse: a full ``git archive`` of this repository is ~3 GB (``reports/`` alone is ~2.7 GB); exporting that every 4 hours is
neither fast nor necessary. A workspace holds only the paths the stages need (default: scripts, agent, config, ops), exported
from a *commit object* (never from a working tree), so what runs is exactly what was certified.

Why sealed: ``seal`` records the commit, its tree and a SHA-256 for every exported file. ``verify`` re-hashes before a stage
trusts the code, so a workspace modified after preparation (or a partial extraction) is detected, not executed.

Extraction is hostile-input safe: only regular files and directories, no links/devices, no absolute or ``..`` paths, no drive
letters/backslashes/NUL, bounded file count and bytes, extracted into a sibling temp directory and renamed into place.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tarfile
import threading
from pathlib import Path, PurePosixPath
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .util import atomic_write_json, canonical_json, iso, read_json_or, sha256_bytes, sha256_file, utcnow

SCHEMA = "cdb_workspace/1"
SEAL_NAME = ".cdb-workspace.json"
FILES_NAME = ".cdb-workspace.files.json"
# The trust registry is a reviewed input of the collectors: without it every captured record lacks trust_score and is held at publication.
DEFAULT_PATHS: Tuple[str, ...] = ("scripts", "agent", "config", "ops", "data/quality/source_trust_scores.json")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SYNTHETIC_COMMIT = "0" * 40
EXCLUDE_PARTS = {"__pycache__"}


class WorkspaceError(RuntimeError):
    """Preparation failed (git unavailable/commit unknown/size limits). Nothing was left at ``dest``."""


class UnsafeArchive(WorkspaceError):
    """The archive contains an entry that must never be extracted."""


def _git(repo: Path, *args: str, timeout: float = 60) -> str:
    try:
        p = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise WorkspaceError(f"git {args[0]} failed: {type(exc).__name__}") from exc
    if p.returncode != 0:
        raise WorkspaceError(f"git {args[0]} failed: {p.stderr.strip()[:200]}")
    return p.stdout.strip()


def resolve_commit(repo: Path, rev: str) -> Tuple[str, str]:
    if not rev or rev.startswith("-"):
        raise WorkspaceError("invalid revision")
    sha = _git(repo, "rev-parse", "--verify", "--end-of-options", f"{rev}^{{commit}}")
    if not SHA_RE.match(sha):
        raise WorkspaceError(f"unexpected rev-parse output for {rev!r}")
    return sha, _git(repo, "rev-parse", f"{sha}^{{tree}}")


def _safe_name(name: str) -> str:
    if not name or "\x00" in name or "\\" in name or ":" in name or name.startswith("/"):
        raise UnsafeArchive(f"unsafe path {name!r}")
    parts = PurePosixPath(name).parts
    if any(p in ("..", "") for p in parts):
        raise UnsafeArchive(f"unsafe path {name!r}")
    return "/".join(p for p in parts if p != ".")


def safe_extract(tf: tarfile.TarFile, dest: Path, *, max_files: int, max_bytes: int) -> Tuple[int, int]:
    files = total = 0
    root = dest.resolve()
    for m in tf:
        if m.name == "pax_global_header":
            continue
        rel = _safe_name(m.name)
        if m.isdir():
            (dest / rel).mkdir(parents=True, exist_ok=True)
            continue
        if not m.isreg():                                              # symlink, hardlink, device, fifo ... never extracted
            raise UnsafeArchive(f"non-regular entry {m.name!r} (type {m.type!r})")
        files += 1
        total += m.size
        if files > max_files or total > max_bytes:
            raise WorkspaceError(f"archive exceeds limits ({files} files, {total} bytes)")
        target = (dest / rel)
        if root not in target.resolve().parents:
            raise UnsafeArchive(f"path escapes workspace: {m.name!r}")
        target.parent.mkdir(parents=True, exist_ok=True)
        src = tf.extractfile(m)
        with open(target, "wb") as out:
            shutil.copyfileobj(src, out, 1 << 20)
    return files, total


def _listing(root: Path) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDE_PARTS)
        for fn in sorted(filenames):
            p = Path(dirpath) / fn
            rel = p.relative_to(root).as_posix()
            if fn in (SEAL_NAME, FILES_NAME) or fn.endswith(".pyc"):
                continue
            out[rel] = sha256_file(p)
    return out


def _under(rel: str, roots: Sequence[str]) -> bool:
    """``rel`` lies under one of ``roots``. An empty root or ``.`` stands for the whole tree (publisher layout)."""
    return any(r in ("", ".") or rel == r or rel.startswith(r.rstrip("/") + "/") for r in roots)


def seal(dest: Path, *, commit: str, tree: str, paths: Sequence[str], synthetic: bool = False, tracked_roots: Optional[Sequence[str]] = None) -> Dict[str, Any]:
    """Hash every code/config file under the exported roots. State/data written later by stages is outside the sealed roots."""
    roots = tuple(tracked_roots if tracked_roots is not None else paths)
    listing: Dict[str, str] = {}
    for rel, digest in _listing(dest).items():
        if _under(rel, roots):
            listing[rel] = digest
    seal_doc = {"schema": SCHEMA, "commit": commit, "tree": tree, "paths": list(paths), "roots": list(roots), "synthetic": synthetic,
                "sealed_at": iso(utcnow()), "file_count": len(listing), "listing_sha256": sha256_bytes(canonical_json(listing))}
    atomic_write_json(dest / FILES_NAME, {"schema": SCHEMA + ".files", "files": listing})
    atomic_write_json(dest / SEAL_NAME, seal_doc)
    return seal_doc


def verify(dest: Path) -> Dict[str, Any]:
    """Re-hash the sealed roots. Returns the seal plus ``ok`` and the (bounded) list of differences."""
    seal_doc = read_json_or(dest / SEAL_NAME, None)
    files_doc = read_json_or(dest / FILES_NAME, None)
    if not isinstance(seal_doc, dict) or seal_doc.get("schema") != SCHEMA or not isinstance(files_doc, dict):
        return {"ok": False, "reason": "WORKSPACE_UNSEALED", "differences": []}
    recorded: Dict[str, str] = files_doc.get("files", {})
    if sha256_bytes(canonical_json(recorded)) != seal_doc.get("listing_sha256"):
        return {"ok": False, "reason": "WORKSPACE_TAMPERED", "differences": ["file listing does not match its seal"], **seal_doc}
    roots = tuple(seal_doc.get("roots", []))
    actual = {rel: d for rel, d in _listing(dest).items() if _under(rel, roots)}
    diff: List[str] = [f"modified: {k}" for k in recorded if k in actual and actual[k] != recorded[k]]
    diff += [f"missing: {k}" for k in recorded if k not in actual] + [f"unexpected: {k}" for k in actual if k not in recorded]
    return {"ok": not diff, "reason": "OK" if not diff else "WORKSPACE_TAMPERED", "differences": sorted(diff)[:20], **seal_doc}


def prepare(repo: Path, rev: str, dest: Path, *, paths: Sequence[str] = DEFAULT_PATHS, max_files: int = 60000, max_bytes: int = 512 * 1024 * 1024,
            timeout_s: float = 300.0, whole_tree: bool = False, exclude: Sequence[str] = ()) -> Dict[str, Any]:
    """Export ``paths`` of one commit (default: DEFAULT_PATHS) into a sealed ``dest``.

    ``whole_tree=True`` (the *publisher layout*) exports the commit's entire tree except the ``exclude`` prefixes, because the publisher job was written
    for a full checkout (``VERSION``, ``.github/workflows``, ``data/``, ``api/``, ``workers/``, ``tests/`` ...). ``paths`` is then ignored. ``exclude`` entries
    obey the same strict path rules as ``paths`` and are refused without ``whole_tree``. Everything exported is sealed. Defaults reproduce the previous behaviour."""
    repo, dest = Path(repo), Path(dest)
    exclude = tuple(exclude)
    if exclude and not whole_tree:
        raise WorkspaceError("exclude requires whole_tree")
    if whole_tree:
        paths = (".",)
    if dest.exists() and any(dest.iterdir()):
        raise WorkspaceError(f"destination {dest.name!r} exists and is not empty")
    for p in (*(() if whole_tree else paths), *exclude):
        if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_./-]*", p) or ".." in p.split("/"):
            raise WorkspaceError(f"invalid path {p!r}")
    sha, tree = resolve_commit(repo, rev)
    present = [p for p in paths if p == "." or _git(repo, "ls-tree", "--name-only", sha, "--", p)]
    missing = [p for p in paths if p not in present]
    if not present:
        raise WorkspaceError("none of the requested paths exist in that commit")
    tmp = dest.parent / f".{dest.name}.tmp-{os.getpid()}"
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    proc = subprocess.Popen(["git", "-C", str(repo), "archive", "--format=tar", sha, "--", *present, *(f":(exclude){e}" for e in exclude)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    killer = threading.Timer(timeout_s, proc.kill)
    killer.start()
    try:
        with tarfile.open(fileobj=proc.stdout, mode="r|") as tf:
            files, total = safe_extract(tf, tmp, max_files=max_files, max_bytes=max_bytes)
        err = proc.stderr.read().decode("utf-8", "replace")[:200]
        if proc.wait() != 0:
            raise WorkspaceError(f"git archive failed or timed out: {err}")
        subtrees = {} if whole_tree else {p: _git(repo, "rev-parse", f"{sha}:{p}") for p in present}
        doc = seal(tmp, commit=sha, tree=tree, paths=present, tracked_roots=("",) if whole_tree else None)
        doc["subtrees"] = subtrees
        if whole_tree:
            doc["whole_tree"], doc["exclude"] = True, list(exclude)
        atomic_write_json(tmp / SEAL_NAME, doc)
        if dest.exists():
            dest.rmdir()
        os.replace(tmp, dest)
    except BaseException:
        proc.kill()
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    finally:
        killer.cancel()
        try:
            proc.stdout.close()
            proc.stderr.close()
        except Exception:                                              # noqa: BLE001
            pass
    return {"commit": sha, "tree": tree, "paths": present, "missing_paths": missing, "files": files, "bytes": total, "subtrees": subtrees,
            "listing_sha256": doc["listing_sha256"]}


# --------------------------------------------------------------------------------------------- workspace roots
POINTER_SCHEMA = "cdb_workspace_pointer/1"
POINTER_NAME = "current.json"


def prepare_into_root(repo: Path, rev: str, root: Path, *, keep: int = 3, **kw: Any) -> Dict[str, Any]:
    """Prepare ``root/ws-<sha12>-<UTC stamp>`` and atomically point ``root/current.json`` at it (job argv cannot compute unique
    directory names). Older workspaces beyond ``keep`` are removed; the one just prepared and the previous one are never removed."""
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    sha, _ = resolve_commit(repo, rev)
    name = f"ws-{sha[:12]}-{utcnow().strftime('%Y%m%dT%H%M%S')}Z"
    info = prepare(repo, rev, root / name, **kw)
    prev = read_json_or(root / POINTER_NAME, {})
    atomic_write_json(root / POINTER_NAME, {"schema": POINTER_SCHEMA, "workspace": name, "commit": info["commit"], "previous": prev.get("workspace") if isinstance(prev, dict) else None,
                                            "prepared_at": iso(utcnow())})
    siblings = sorted(p.name for p in root.iterdir() if p.is_dir() and p.name.startswith("ws-"))
    protect = {name, prev.get("workspace") if isinstance(prev, dict) else None}
    for old in siblings[:-max(keep, 2)]:
        if old not in protect:
            shutil.rmtree(root / old, ignore_errors=True)
    info["workspace"] = str(root / name)
    return info


def resolve(path: Path) -> Path:
    """``path`` may be a workspace or a workspace root holding ``current.json``; the pointer must name a direct child directory."""
    path = Path(path)
    ptr = read_json_or(path / POINTER_NAME, None)
    if isinstance(ptr, dict) and ptr.get("schema") == POINTER_SCHEMA:
        name = str(ptr.get("workspace", ""))
        if not re.fullmatch(r"ws-[0-9a-f]{12}-\d{8}T\d{6}Z", name):
            raise WorkspaceError("workspace pointer names an invalid directory")
        target = path / name
        if not target.is_dir():
            raise WorkspaceError("workspace pointer target is missing")
        return target
    return path
