"""Single-writer fencing for the host.

* Exclusive ownership: an OS advisory lock (the Local Factory's own ``FileLock``: ``flock`` on POSIX, ``msvcrt.locking`` on
  Windows). The OS releases it when the process dies, so a crashed run can never leave a stale lock behind.
* Monotonic fence token: persisted counter incremented on every acquisition. Anything a run persists (state generations,
  candidates) carries its token; a run whose token is no longer the latest must not commit (defence in depth should the lock
  ever be bypassed, e.g. two state directories mounted by mistake).
* Slot ledger: one durable record per slot (attempts, status). It makes a re-run of a committed slot a no-op
  (``DUPLICATE``) and bounds retries (``RETRIES_EXHAUSTED``).
"""
from __future__ import annotations

import os
import socket
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional

from local_factory.locking import FileLock          # reuse: the one lock implementation of the platform

from .util import atomic_write_json, iso, read_json_or, utcnow

SCHEMA_FENCE = "cdb_fence/1"
SCHEMA_LEDGER = "cdb_slot_ledger/1"
LEDGER_KEEP = 200


class FenceError(RuntimeError):
    pass


class LockedError(FenceError):
    """Another process owns the pipeline."""


class SupersededError(FenceError):
    """A newer owner took over: this run must not commit anything."""


@dataclass
class Lease:
    token: int
    owner: str
    _fence: "Fence"

    def assert_current(self) -> None:
        cur = self._fence.latest_token()
        if cur != self.token:
            raise SupersededError(f"fence token {self.token} superseded by {cur}")

    def release(self) -> None:
        self._fence._release()


class Fence:
    def __init__(self, state_dir: Path):
        self.dir = Path(state_dir)
        self._lock = FileLock(self.dir / "pipeline.lock")

    @property
    def _file(self) -> Path:
        return self.dir / "fence.json"

    def latest_token(self) -> int:
        d = read_json_or(self._file, {})
        return int(d.get("token", 0)) if isinstance(d, dict) else 0

    def acquire(self, owner: str = "", bump: bool = True) -> Lease:
        """Take exclusive ownership. ``bump=False`` (dry runs) holds the lock but leaves the persisted token untouched."""
        if not self._lock.try_acquire():
            raise LockedError(f"pipeline lock {self._lock.path} is held by another process")
        try:
            who = owner or f"{socket.gethostname()}:{os.getpid()}"
            token = self.latest_token() + (1 if bump else 0)
            if bump:
                atomic_write_json(self._file, {"schema": SCHEMA_FENCE, "token": token, "owner": who, "acquired_at": iso(utcnow()), "pid": os.getpid()})
        except BaseException:
            self._lock.release()
            raise
        return Lease(token, who, self)

    def _release(self) -> None:
        self._lock.release()


class SlotLedger:
    """Durable per-slot record. Only mutated while holding the fence."""

    def __init__(self, state_dir: Path):
        self.path = Path(state_dir) / "slot_ledger.json"
        d = read_json_or(self.path, {})
        self.slots: Dict[str, Dict[str, Any]] = dict(d.get("slots", {})) if isinstance(d, dict) and d.get("schema") == SCHEMA_LEDGER else {}

    def get(self, slot_id: str) -> Dict[str, Any]:
        return dict(self.slots.get(slot_id, {}))

    def begin(self, slot_id: str, token: int) -> Dict[str, Any]:
        rec = self.slots.setdefault(slot_id, {"attempts": 0, "status": "NEW"})
        rec.update(attempts=int(rec.get("attempts", 0)) + 1, status="RUNNING", token=token, last_started_at=iso(utcnow()))
        self.save()
        return dict(rec)

    def finish(self, slot_id: str, status: str, **extra: Any) -> None:
        rec = self.slots.setdefault(slot_id, {"attempts": 0})
        rec.update(status=status, last_finished_at=iso(utcnow()), **extra)
        self.save()

    def save(self) -> None:
        keep = dict(sorted(self.slots.items())[-LEDGER_KEEP:])
        self.slots = keep
        atomic_write_json(self.path, {"schema": SCHEMA_LEDGER, "slots": keep})

    def recover_interrupted(self, current_token: int) -> list:
        """A RUNNING record whose token is older than ours belongs to a run that died (the OS released its lock). Mark it so the
        attempt is counted but the slot stays retryable (bounded by max attempts)."""
        fixed = []
        for sid, rec in self.slots.items():
            if rec.get("status") == "RUNNING" and int(rec.get("token", 0)) < current_token:
                rec.update(status="INTERRUPTED", last_finished_at=iso(utcnow()), note="process ended without recording an outcome")
                fixed.append(sid)
        if fixed:
            self.save()
        return fixed
