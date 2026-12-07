"""Resource ceilings for a pipeline process.

POSIX: ``resource`` rlimits (address space, CPU seconds, max file size, open files). Windows has no rlimit: the host adapter
(``Invoke-CdbPipeline.ps1``) puts the process in a Job Object (memory/CPU/process-count limits) and this module still enforces the
platform-independent ceiling: a wall-clock watchdog that terminates the process. Whatever could not be applied is reported in the
evidence instead of being silently assumed.
"""
from __future__ import annotations

import os
import sys
import threading
from dataclasses import dataclass, fields
from typing import Any, Callable, Dict, Optional

try:                                    # POSIX only
    import resource as _resource
except ImportError:                     # pragma: no cover - Windows
    _resource = None


@dataclass
class Limits:
    wall_clock_s: int = 2400            # hard ceiling for the whole process (= build_deadline_minutes)
    memory_mb: int = 2048               # address-space ceiling (POSIX); Job Object on Windows
    cpu_s: int = 2400
    max_file_mb: int = 512
    open_files: int = 512

    @classmethod
    def from_dict(cls, d: Optional[Dict[str, Any]]) -> "Limits":
        d = dict(d or {})
        extra = set(d) - {f.name for f in fields(cls)}
        if extra:
            raise ValueError(f"limits: unknown keys {sorted(extra)}")
        lim = cls(**d)
        for f in fields(cls):
            if not isinstance(getattr(lim, f.name), int) or getattr(lim, f.name) <= 0:
                raise ValueError(f"limits.{f.name} must be a positive integer")
        return lim


def apply_rlimits(lim: Limits) -> Dict[str, Any]:
    applied: Dict[str, Any] = {"platform": sys.platform, "rlimit": _resource is not None, "set": [], "skipped": []}
    if _resource is None:
        applied["skipped"].append("rlimit unavailable on this platform: the host adapter must apply a Job Object")
        return applied
    for name, soft in (("RLIMIT_CPU", lim.cpu_s), ("RLIMIT_FSIZE", lim.max_file_mb * 1024 * 1024),
                       ("RLIMIT_NOFILE", lim.open_files), ("RLIMIT_AS", lim.memory_mb * 1024 * 1024)):
        const = getattr(_resource, name, None)
        if const is None:
            applied["skipped"].append(f"{name} unsupported")
            continue
        try:
            _, hard = _resource.getrlimit(const)
            target = soft if hard in (-1, _resource.RLIM_INFINITY) else min(soft, hard)
            cur, _ = _resource.getrlimit(const)
            if cur != _resource.RLIM_INFINITY and cur < target:      # never RAISE an existing lower ceiling
                target = cur
            _resource.setrlimit(const, (target, hard))
            applied["set"].append(name)
        except (ValueError, OSError) as exc:
            applied["skipped"].append(f"{name}: {exc}")
    return applied


class Watchdog:
    """Terminates the process when the wall-clock ceiling is reached. ``on_timeout`` may write the evidence; it must not block."""

    def __init__(self, seconds: float, on_timeout: Callable[[], None], exit_code: int):
        self._t = threading.Timer(seconds, self._fire)
        self._t.daemon = True
        self._on, self._code = on_timeout, exit_code

    def _fire(self) -> None:
        try:
            self._on()
        finally:
            for stream in (sys.stdout, sys.stderr):          # os._exit skips interpreter shutdown: flush what the host will parse
                try:
                    stream.flush()
                except Exception:                            # noqa: BLE001 - closed pipe must not prevent termination
                    pass
            os._exit(self._code)

    def start(self) -> "Watchdog":
        self._t.start()
        return self

    def cancel(self) -> None:
        self._t.cancel()
