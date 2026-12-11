"""Run an argv safely: no shell, env allowlist, bounded output, hard timeout with process-tree kill.

On Windows the child tree is also placed in a Job Object (KILL_ON_JOB_CLOSE always; optional whole-tree memory and active-process caps), so a
finished or timed-out step cannot leave orphans behind. If a cap was REQUESTED and cannot be enforced the step is refused (fail closed); if only the
default containment is unavailable the step runs under the previous taskkill behaviour and says so in ``ProcResult.containment``.
"""
from __future__ import annotations

import ctypes
import os
import signal
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from typing import Any, Dict, Iterable, Optional, Sequence

SAFE_ENV = ("PATH", "SYSTEMROOT", "SystemRoot", "WINDIR", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE",
            "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES", "COMSPEC", "PATHEXT", "LANG", "USERNAME")
TAIL_BYTES = 16 * 1024


@dataclass
class ProcResult:
    exit_code: Optional[int]
    timed_out: bool
    tail: str
    duration_s: float
    error: str = ""
    containment: str = ""        # "job-object" | "process-group" | "unavailable (<why>)": what actually contained the process tree


@dataclass(frozen=True)
class JobLimits:
    """Whole-process-tree caps (Windows Job Object). None = no cap. Requested caps are enforced or the step is refused."""
    memory_mb: Optional[int] = None
    max_processes: Optional[int] = None

    def requested(self) -> bool:
        return bool(self.memory_mb or self.max_processes)


# ------------------------------------------------------------------------------------------------ Windows Job Object
# Layouts follow winnt.h (JOBOBJECT_BASIC_LIMIT_INFORMATION 64 B, IO_COUNTERS 48 B, JOBOBJECT_EXTENDED_LIMIT_INFORMATION 144 B on 64-bit).
class _BasicLimit(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64), ("LimitFlags", ctypes.c_uint32),
                ("MinimumWorkingSetSize", ctypes.c_size_t), ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", ctypes.c_uint32),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", ctypes.c_uint32), ("SchedulingClass", ctypes.c_uint32)]


class _IoCounters(ctypes.Structure):
    _fields_ = [(n, ctypes.c_uint64) for n in ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                                              "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class _ExtendedLimit(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", _BasicLimit), ("IoInfo", _IoCounters), ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]


JOB_OBJECT_LIMIT_ACTIVE_PROCESS = 0x00000008
JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS = 9
PROCESS_SET_QUOTA, PROCESS_TERMINATE = 0x0100, 0x0001


class _Win32Api:  # pragma: no cover - windows host
    """The only code that touches kernel32. Public APIs only (no private Popen attributes)."""
    def __init__(self):
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateJobObjectW.argtypes, k.CreateJobObjectW.restype = [ctypes.c_void_p, ctypes.c_wchar_p], ctypes.c_void_p
        k.SetInformationJobObject.argtypes, k.SetInformationJobObject.restype = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32], ctypes.c_int
        k.OpenProcess.argtypes, k.OpenProcess.restype = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32], ctypes.c_void_p
        k.AssignProcessToJobObject.argtypes, k.AssignProcessToJobObject.restype = [ctypes.c_void_p, ctypes.c_void_p], ctypes.c_int
        k.TerminateJobObject.argtypes, k.TerminateJobObject.restype = [ctypes.c_void_p, ctypes.c_uint32], ctypes.c_int
        k.CloseHandle.argtypes, k.CloseHandle.restype = [ctypes.c_void_p], ctypes.c_int
        self.k = k

    def create_job(self):
        return self.k.CreateJobObjectW(None, None) or None

    def set_extended_limits(self, job, info: "_ExtendedLimit") -> bool:
        return bool(self.k.SetInformationJobObject(job, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS, ctypes.byref(info), ctypes.sizeof(info)))

    def open_process(self, pid: int):
        return self.k.OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid) or None

    def assign(self, job, proc_handle) -> bool:
        return bool(self.k.AssignProcessToJobObject(job, proc_handle))

    def terminate(self, job) -> bool:
        return bool(self.k.TerminateJobObject(job, 1))

    def close(self, handle) -> bool:
        return bool(self.k.CloseHandle(handle))

    def last_error(self) -> int:
        return ctypes.get_last_error()


class JobObject:
    """One Job Object for one step. The API object is injectable so the call sequence is testable without Windows."""

    def __init__(self, limits: JobLimits, api: Any = None):
        self.api = api if api is not None else _Win32Api()
        self.handle = self.api.create_job()
        if not self.handle:
            raise OSError(f"CreateJobObject failed (error {self.api.last_error()})")
        info = _ExtendedLimit()
        flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if limits.memory_mb:
            flags |= JOB_OBJECT_LIMIT_JOB_MEMORY
            info.JobMemoryLimit = int(limits.memory_mb) * 1024 * 1024
        if limits.max_processes:
            flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS
            info.BasicLimitInformation.ActiveProcessLimit = int(limits.max_processes)
        info.BasicLimitInformation.LimitFlags = flags
        if not self.api.set_extended_limits(self.handle, info):
            err = self.api.last_error()
            self.close()
            raise OSError(f"SetInformationJobObject failed (error {err})")

    def attach(self, pid: int) -> None:
        """Put a just-started process (and therefore its future children) in the job. Tiny window: a child it spawns before this returns is not covered."""
        ph = self.api.open_process(pid)
        if not ph:
            raise OSError(f"OpenProcess({pid}) failed (error {self.api.last_error()})")
        try:
            if not self.api.assign(self.handle, ph):
                raise OSError(f"AssignProcessToJobObject failed (error {self.api.last_error()})")
        finally:
            self.api.close(ph)

    def terminate(self) -> None:
        if self.handle:
            self.api.terminate(self.handle)

    def close(self) -> None:
        """Closing the last handle kills every process still in the job (KILL_ON_JOB_CLOSE)."""
        if self.handle:
            self.api.close(self.handle)
            self.handle = None


def build_env(passthrough: Iterable[str] = (), base: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    """Only an allowlist of OS variables plus names a step explicitly declares. Secrets never leak by default."""
    src = os.environ if base is None else base
    env = {k: src[k] for k in SAFE_ENV if k in src}
    for k in passthrough:
        if k in src:
            env[k] = src[k]
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def _kill_tree(proc: subprocess.Popen) -> None:
    try:
        if os.name == "nt":  # pragma: no cover - windows
            subprocess.run(["taskkill", "/PID", str(proc.pid), "/T", "/F"], capture_output=True, timeout=30)
        else:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError, subprocess.SubprocessError):
        try:
            proc.kill()
        except OSError:
            pass


def run_argv(argv: Sequence[str], timeout_s: float, cwd: Optional[str] = None,
             env: Optional[Dict[str, str]] = None, limits: Optional[JobLimits] = None, job_api: Any = None,
             tail_bytes: int = TAIL_BYTES) -> ProcResult:
    if isinstance(argv, str) or not argv:
        raise ValueError("argv must be a non-empty list; shell strings are not allowed")
    started = time.monotonic()
    wants_caps = bool(limits and limits.requested())
    job: Optional[JobObject] = None
    containment = "process-group"
    if os.name == "nt" or job_api is not None:
        try:
            job = JobObject(limits or JobLimits(), api=job_api)
            containment = "job-object"
        except (OSError, AttributeError, ValueError) as exc:
            if wants_caps:                                   # a requested cap that cannot be enforced is a refusal, never a silent downgrade
                return ProcResult(None, False, "", 0.0, f"cannot enforce the requested resource limits: {exc}", "unavailable")
            containment = f"unavailable ({str(exc)[:120]}); process-tree kill only"
    elif wants_caps:
        return ProcResult(None, False, "", 0.0, "resource limits (memory_mb / max_processes) need a Windows Job Object; refusing to run unbounded", "unavailable")
    kwargs = {}
    if os.name == "nt":  # pragma: no cover - windows
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | getattr(subprocess, "CREATE_NO_WINDOW", 0)
    else:
        kwargs["start_new_session"] = True
    try:
        with tempfile.TemporaryFile() as out:
            try:
                proc = subprocess.Popen(list(argv), stdout=out, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                        cwd=cwd, env=env if env is not None else build_env(), shell=False, **kwargs)
            except (OSError, ValueError) as exc:
                return ProcResult(None, False, "", time.monotonic() - started, f"cannot start: {exc}", containment)
            if job is not None:
                try:
                    job.attach(proc.pid)
                except OSError as exc:
                    if wants_caps:
                        _kill_tree(proc)
                        proc.wait()
                        return ProcResult(None, False, "", time.monotonic() - started, f"cannot enforce the requested resource limits: {exc}", "unavailable")
                    job.close()
                    job, containment = None, f"unavailable ({str(exc)[:120]}); process-tree kill only"
            timed_out = False
            try:
                proc.wait(timeout=timeout_s)
            except subprocess.TimeoutExpired:
                timed_out = True
                if job is not None:
                    job.terminate()
                _kill_tree(proc)
                try:
                    proc.wait(timeout=30)
                except subprocess.TimeoutExpired:  # pragma: no cover
                    pass
            out.flush()
            size = out.seek(0, os.SEEK_END)
            out.seek(max(0, size - max(1, int(tail_bytes))))
            tail = out.read().decode("utf-8", errors="replace")
        return ProcResult(None if timed_out else proc.returncode, timed_out, tail, time.monotonic() - started, "", containment)
    finally:
        if job is not None:
            job.close()                                      # KILL_ON_JOB_CLOSE: nothing the step started may outlive it


def jobobject_probe(python: Optional[str] = None) -> str:  # pragma: no cover - windows host
    """Run on the Windows host (via `cli.py selftest`): proves, with real processes, that the tree is killed on timeout and a memory cap holds."""
    py = python or sys.executable
    spawn = ("import subprocess,sys,time;"
             "p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)']);print(p.pid,flush=True);time.sleep(60)")
    r = run_argv([py, "-c", spawn], 6, limits=JobLimits(memory_mb=1024))
    if not r.timed_out or r.containment != "job-object":
        raise RuntimeError(f"timeout/containment not as expected: timed_out={r.timed_out} containment={r.containment} error={r.error}")
    grandchild = int(r.tail.split()[0])
    time.sleep(1.5)
    listing = subprocess.run(["tasklist", "/FI", f"PID eq {grandchild}", "/NH"], capture_output=True, text=True, timeout=30).stdout
    if str(grandchild) in listing:
        raise RuntimeError(f"grandchild {grandchild} survived the Job Object")
    r2 = run_argv([py, "-c", "b=bytearray(700*1024*1024);print('ALLOCATED',flush=True)"], 60, limits=JobLimits(memory_mb=128))
    if "ALLOCATED" in r2.tail and r2.exit_code == 0:
        raise RuntimeError("a 700 MB allocation succeeded under a 128 MB job cap")
    return f"tree kill ok (grandchild {grandchild} gone); 128 MB cap held (exit {r2.exit_code})"
