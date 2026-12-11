"""Trigger and observe EXISTING Windows scheduled tasks (CDB-APEX-*) through PowerShell.

The factory reuses the certified tasks and their stored identities; it never creates, edits, deletes or
re-credentials them (and never stops them). The task name travels in an environment variable, not in the
script text, so it cannot inject PowerShell. Only CDB-APEX-* names are accepted.

Process lifecycle (every PowerShell call is a short-lived, bounded child):
  * run through ``procs.run_argv``: no shell, env allowlist, stdin = NUL, a hard timeout that kills the WHOLE process tree and, on
    Windows, a Job Object (KILL_ON_JOB_CLOSE) so nothing a call started can outlive it -- even if this process is itself terminated.
    (It used ``subprocess.run(timeout=120)``, which on a timeout kills only the direct child and, on Windows, then blocks reading the
    pipes for as long as any grandchild holds them open.)
  * the script text carries a ``cdb-factory-owned winsched`` marker, so a host inventory can attribute a process to the factory;
  * failures are structured (``PowerShellError.code``) and remain ``RuntimeError`` for existing callers;
  * waiting on a task backs the poll interval off (5 s -> 15 s -> 30 s) so a long wait is a few dozen calls, not hundreds.
"""
from __future__ import annotations

import json
import os
import re
import shutil
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, List, Optional

try:  # imported as the `local_factory` package (how the CLI and tests load it)
    from .procs import ProcResult, run_argv
except ImportError:  # pragma: no cover - defensive: flat import
    from procs import ProcResult, run_argv  # type: ignore

TASK_NAME = re.compile(r"^CDB-APEX-[A-Za-z0-9-]{1,60}$")
_INFO = r"""
$ErrorActionPreference='Stop'
$n=$env:CDB_TASK
$t=Get-ScheduledTask -TaskName $n
$i=Get-ScheduledTaskInfo -TaskName $n
function U($d){ if($d -and $d.Year -gt 2000){ $d.ToUniversalTime().ToString('o') } else { $null } }
[pscustomobject]@{Name=$n;State=[string]$t.State;Enabled=[bool]$t.Settings.Enabled;LastRun=(U $i.LastRunTime);
 LastResult=[int64]$i.LastTaskResult;NextRun=(U $i.NextRunTime);Missed=[int]$i.NumberOfMissedRuns}|ConvertTo-Json -Compress
"""
_START = "$ErrorActionPreference='Stop'; Start-ScheduledTask -TaskName $env:CDB_TASK"
_LIST = r"""
$ErrorActionPreference='Stop'
function U($d){ if($d -and $d.Year -gt 2000){ $d.ToUniversalTime().ToString('o') } else { $null } }
@(Get-ScheduledTask | Where-Object { $_.TaskName -like 'CDB-APEX-*' } | ForEach-Object {
 $i=Get-ScheduledTaskInfo -TaskName $_.TaskName
 [pscustomobject]@{Name=$_.TaskName;State=[string]$_.State;Enabled=[bool]$_.Settings.Enabled;LastRun=(U $i.LastRunTime);
  LastResult=[int64]$i.LastTaskResult;NextRun=(U $i.NextRunTime);Missed=[int]$i.NumberOfMissedRuns}
}) | ConvertTo-Json -Compress -AsArray
"""
RESULT_RUNNING, RESULT_NEVER_RUN = 267009, 267011


@dataclass
class TaskOutcome:
    ok: bool
    last_result: Optional[int] = None
    timed_out: bool = False
    error: str = ""


PS_TIMEOUT_S = 60.0                      # hard cap per PowerShell call (the whole process tree is killed at this point)
PS_TAIL_BYTES = 128 * 1024
PS_MARKER = "cdb-factory-owned winsched"
_BEGIN, _END = "@@CDB_PS_BEGIN@@", "@@CDB_PS_END@@"
_ENV_KEYS = ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "COMSPEC", "PATHEXT")
PS_FAILURE_CODES = ("NO_POWERSHELL", "START_FAILED", "TIMEOUT", "NONZERO_EXIT", "NO_RESULT")


class PowerShellError(RuntimeError):
    """A bounded PowerShell call failed. ``code`` is one of PS_FAILURE_CODES; callers that catch RuntimeError keep working."""

    def __init__(self, code: str, detail: str):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}")


def _wrap(script: str) -> str:
    """Marker comment (visible in the process command line), quiet progress, and result delimiters so host noise cannot corrupt the JSON."""
    return f"# {PS_MARKER}\n$ProgressPreference='SilentlyContinue'\nWrite-Output '{_BEGIN}'\n{script}\nWrite-Output '{_END}'\n"


def _extract(tail: str) -> Optional[str]:
    start = tail.rfind(_BEGIN)
    if start < 0:
        return None
    end = tail.find(_END, start)
    if end < 0:
        return None
    return tail[start + len(_BEGIN):end].strip()


def ps_argv(exe: str, script: str) -> List[str]:
    """No profile, never interactive (cannot wait on a prompt), no logo. The script text is the only variable part."""
    return [exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", _wrap(script)]


def default_ps(script: str, task: str = "", *, runner: Optional[Callable[..., ProcResult]] = None, exe: Optional[str] = None,
               timeout_s: float = PS_TIMEOUT_S) -> str:
    exe = exe or shutil.which("pwsh") or shutil.which("powershell")
    if not exe:
        raise PowerShellError("NO_POWERSHELL", "PowerShell not found")
    env = {k: os.environ[k] for k in _ENV_KEYS if k in os.environ}
    env["CDB_TASK"] = task
    argv = ps_argv(exe, script)
    limit = min(float(timeout_s), PS_TIMEOUT_S)
    r = (runner or run_argv)(argv, limit, env=env, tail_bytes=PS_TAIL_BYTES)
    if r.timed_out:
        raise PowerShellError("TIMEOUT", f"PowerShell exceeded {int(limit)}s; its process tree was terminated (containment: {r.containment or 'n/a'})")
    if r.exit_code is None:
        raise PowerShellError("START_FAILED", (r.error or "PowerShell did not start")[:300])
    if r.exit_code != 0:
        raise PowerShellError("NONZERO_EXIT", f"exit {r.exit_code}: {(r.tail or '').strip()[-300:]}")
    out = _extract(r.tail or "")
    if out is None:
        raise PowerShellError("NO_RESULT", "PowerShell exited 0 without the result delimiters (output lost or truncated)")
    return out


class TaskControl:
    def __init__(self, ps: Optional[Callable[[str, str], str]] = None, windows_only: bool = True):
        self._ps = ps or default_ps
        self._windows_only = windows_only and ps is None

    def available(self) -> bool:
        return os.name == "nt" or not self._windows_only

    @staticmethod
    def _norm(d: Dict[str, Any]) -> Dict[str, Any]:
        def t(s):
            return datetime.fromisoformat(s) if s else None
        return {"name": d["Name"], "state": d["State"], "enabled": bool(d["Enabled"]), "last_run": t(d.get("LastRun")),
                "last_result": int(d["LastResult"]), "next_run": t(d.get("NextRun")), "missed": int(d.get("Missed", 0))}

    def info(self, name: str) -> Dict[str, Any]:
        if not TASK_NAME.match(name):
            raise ValueError("only CDB-APEX-* tasks may be inspected")
        return self._norm(json.loads(self._ps(_INFO, name)))

    def list_tasks(self) -> List[Dict[str, Any]]:
        raw = self._ps(_LIST, "").strip()
        data = json.loads(raw) if raw else []
        return [self._norm(d) for d in (data if isinstance(data, list) else [data])]

    @staticmethod
    def poll_interval(base_s: float, elapsed_s: float) -> float:
        """Every poll is a PowerShell launch: poll quickly while the task is starting, then back off (base -> 3x after 60 s -> 6x after 300 s)."""
        return base_s if elapsed_s < 60 else (base_s * 3 if elapsed_s < 300 else base_s * 6)

    def run_and_wait(self, name: str, timeout_s: float, now: Callable[[], datetime],
                     sleep: Callable[[float], None], poll_s: float = 5.0) -> TaskOutcome:
        if not TASK_NAME.match(name):
            return TaskOutcome(False, error="only CDB-APEX-* tasks may be triggered")
        if not self.available():
            return TaskOutcome(False, error="scheduled_task steps require Windows")
        try:
            before = self.info(name)
            if not before["enabled"]:
                return TaskOutcome(False, error=f"task {name} is disabled")
            started = now()
            if before["state"] != "Running":
                self._ps(_START, name)
            deadline = started + timedelta(seconds=timeout_s)
            seen_running = before["state"] == "Running"
            while now() < deadline:
                sleep(self.poll_interval(poll_s, (now() - started).total_seconds()))
                cur = self.info(name)
                if cur["state"] == "Running":
                    seen_running = True
                    continue
                finished_after_start = cur["last_run"] is not None and cur["last_run"] >= started - timedelta(seconds=5)
                if seen_running or finished_after_start:
                    return TaskOutcome(cur["last_result"] == 0, cur["last_result"],
                                       error="" if cur["last_result"] == 0 else f"task result {cur['last_result']} (0x{cur['last_result'] & 0xFFFFFFFF:X})")
                if now() - started > timedelta(seconds=90):
                    return TaskOutcome(False, cur["last_result"], error="task did not start within 90s")
            return TaskOutcome(False, timed_out=True, error=f"task did not finish within {int(timeout_s)}s (left running)")
        except (RuntimeError, ValueError, KeyError, OSError) as exc:
            return TaskOutcome(False, error=f"task control error: {str(exc)[:300]}")


def bounded_probe() -> str:  # pragma: no cover - windows host
    """Run via `cli.py selftest` on the host: a PowerShell call that hangs while holding a child is stopped at its deadline and leaves nothing behind."""
    import subprocess
    import time
    exe = shutil.which("pwsh") or shutil.which("powershell")
    if not exe:
        raise RuntimeError("PowerShell not found")
    script = ("$c = Start-Process -FilePath (Get-Process -Id $PID).Path -ArgumentList '-NoProfile','-Command','Start-Sleep -Seconds 300' -PassThru; "
              "Write-Output ('CHILD=' + $c.Id); Start-Sleep -Seconds 300")
    started = time.monotonic()
    r = run_argv(ps_argv(exe, script), 10, tail_bytes=PS_TAIL_BYTES)
    took = time.monotonic() - started
    if not r.timed_out or took > 60:
        raise RuntimeError(f"the hung call was not stopped at its deadline (timed_out={r.timed_out}, took {took:.0f}s, containment={r.containment})")
    m = re.search(r"CHILD=(\d+)", r.tail or "")
    if not m:
        raise RuntimeError("inconclusive: the probe's child pid was not captured")
    time.sleep(1.5)
    listing = subprocess.run(["tasklist", "/FI", f"PID eq {m.group(1)}", "/NH"], capture_output=True, text=True, timeout=30).stdout
    if m.group(1) in listing:
        raise RuntimeError(f"child {m.group(1)} of the timed-out PowerShell call survived")
    return f"hung call stopped after {took:.1f}s; child {m.group(1)} gone (containment: {r.containment})"
