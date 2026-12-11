"""Tick lifecycle: one writer per lane and a structured receipt for every tick.

Why: the Task Scheduler's ``MultipleInstances = IgnoreNew`` is the first line of defence against overlapping ticks, but it only covers ticks the
scheduler starts. A manual ``cli.py tick``, a task re-registered with another overlap policy, or two triggers racing at boot can still start a
second tick of the same lane. Per-job and per-group locks already stop two JOBS from running concurrently; this adds a lane-level single-writer lock
so a second tick returns immediately (``TICK_LOCKED``) instead of re-evaluating the registry and queueing behind a long cycle.

``cdb_tick_receipt/1`` is written atomically BEFORE the tick does any work (state RUNNING) and again when it ends (state FINISHED). A tick that is
killed (Task Scheduler time limit, reboot, crash) therefore leaves a RUNNING receipt; the next tick -- which can only hold the lane lock because the
previous holder is gone -- reports it as ``previous_unfinished`` instead of the failure being silent.

Nothing here starts, stops or signals any process.
"""
from __future__ import annotations

import json
import os
import socket
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

from .locking import FileLock

SCHEMA = "cdb_tick_receipt/1"
LOCKED = "TICK_LOCKED"


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def receipt_path(data_dir: Path, lane: str) -> Path:
    return Path(data_dir) / "receipts" / "ticks" / f"{lane}.json"


def _write_atomic(path: Path, doc: Dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(doc, fh, sort_keys=True, indent=1)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def read_receipt(data_dir: Path, lane: str) -> Optional[Dict[str, Any]]:
    try:
        doc = json.loads(receipt_path(data_dir, lane).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) and doc.get("schema") == SCHEMA else None


class TickGuard:
    """``with TickGuard(data, lane) as g:`` -- ``g.locked`` is True when another tick of the lane is running (the body must not run)."""

    def __init__(self, data_dir: Path, lane: str, clock: Optional[Callable[[], datetime]] = None, pid: Optional[int] = None,
                 host: Optional[str] = None, strict_exit: bool = False):
        self.data, self.lane, self.strict = Path(data_dir), lane, strict_exit
        self.clock = clock or (lambda: datetime.now(timezone.utc))
        self.pid = pid if pid is not None else os.getpid()
        self.host = host or socket.gethostname()
        self.lock = FileLock(self.data / "locks" / f"tick-{lane}.lock")
        self.locked = False
        self.previous_unfinished: Optional[Dict[str, Any]] = None
        self.started_at: Optional[datetime] = None
        self._doc: Dict[str, Any] = {}

    def __enter__(self) -> "TickGuard":
        if not self.lock.try_acquire():
            self.locked = True
            return self
        prev = read_receipt(self.data, self.lane)
        if prev and prev.get("state") == "RUNNING":                  # we hold the lock, so that tick is gone: it never finished
            self.previous_unfinished = {"pid": prev.get("pid"), "started_at": prev.get("started_at"), "host": prev.get("host")}
        self.started_at = self.clock()
        self._doc = {"schema": SCHEMA, "lane": self.lane, "state": "RUNNING", "pid": self.pid, "host": self.host,
                     "started_at": _iso(self.started_at), "finished_at": None, "duration_s": None, "exit_code": None, "exit_name": None,
                     "strict_exit": self.strict, "previous_unfinished": self.previous_unfinished, "jobs": [], "error": None}
        _write_atomic(receipt_path(self.data, self.lane), self._doc)
        return self

    def finish(self, exit_code: int, exit_name: str, jobs: Optional[List[Dict[str, Any]]] = None, error: Optional[str] = None) -> None:
        if self.locked or not self._doc:
            return
        end = self.clock()
        self._doc.update({"state": "FINISHED", "finished_at": _iso(end), "duration_s": round((end - self.started_at).total_seconds(), 3),
                          "exit_code": exit_code, "exit_name": exit_name, "jobs": jobs or [], "error": (error or None) and error[:400]})
        _write_atomic(receipt_path(self.data, self.lane), self._doc)

    def __exit__(self, exc_type, exc, tb) -> None:
        try:
            if exc_type is not None and self._doc and self._doc.get("state") == "RUNNING":
                self.finish(1, "FACTORY_ERROR", error=f"{exc_type.__name__}: {exc}")
        finally:
            self.lock.release()


def summarize_jobs(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The tick report reduced to what a receipt needs: which jobs ran and how they ended."""
    out = []
    for j in report.get("jobs", []):
        res = j.get("result") or {}
        out.append({"job": j.get("job"), "due": bool(j.get("due")), "status": res.get("status"), "reason": (res.get("reason") or "")[:200]})
    return out
