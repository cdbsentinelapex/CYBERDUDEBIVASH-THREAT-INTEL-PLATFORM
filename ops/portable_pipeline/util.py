"""Small, dependency-free helpers shared by the portable pipeline: UTC time, strict JSON, atomic writes, hashing."""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Optional

ISO_UTC = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$")
MAX_JSON_BYTES = 64 * 1024 * 1024


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(value: Any) -> Optional[datetime]:
    """Strict ISO-8601 with an explicit offset. Naive or malformed strings return None (never guessed)."""
    if not isinstance(value, str) or not ISO_UTC.match(value):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.astimezone(timezone.utc) if dt.tzinfo else None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _reject_constant(token: str) -> None:
    raise ValueError(f"non-standard JSON constant: {token}")


def _no_dupes(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"duplicate JSON key: {k}")
        out[k] = v
    return out


def strict_loads(raw: bytes) -> Any:
    """JSON without NaN/Infinity and without duplicate keys (both are integrity red flags in an intelligence artifact)."""
    return json.loads(raw.decode("utf-8"), parse_constant=_reject_constant, object_pairs_hook=_no_dupes)


def strict_load(path: Path, max_bytes: int = MAX_JSON_BYTES) -> Any:
    p = Path(path)
    if p.stat().st_size > max_bytes:
        raise ValueError(f"{p.name}: larger than {max_bytes} bytes")
    return strict_loads(p.read_bytes())


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write-then-rename in the same directory with fsync: a crash leaves the old file or the new one, never a torn one."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    if os.name != "nt":  # make the rename itself durable
        try:
            dfd = os.open(str(path.parent), os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass


def atomic_write_json(path: Path, obj: Any, *, pretty: bool = True) -> None:
    text = json.dumps(obj, indent=2 if pretty else None, sort_keys=True, ensure_ascii=False, allow_nan=False)
    atomic_write_bytes(path, (text + "\n").encode("utf-8"))


def read_json_or(path: Path, default: Any) -> Any:
    try:
        return strict_load(path)
    except (OSError, ValueError):
        return default


Clock = Callable[[], datetime]


def package_digest(package_dir: Path) -> dict:
    """Identity of the orchestrator code that produced an artifact: SHA-256 over the sorted (name, sha256) of its modules."""
    files = {p.name: sha256_file(p) for p in sorted(Path(package_dir).glob("*.py"))}
    return {"files": len(files), "sha256": sha256_bytes(canonical_json(files))}
