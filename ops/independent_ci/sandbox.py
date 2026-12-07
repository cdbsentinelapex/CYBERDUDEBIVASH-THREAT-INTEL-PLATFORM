"""Exact-commit checkout, scrubbed step environment and per-job virtualenv for the independent CI runner.

Isolation model (honest limits). Steps run as the invoking user with a scrubbed environment: no inherited variables except an
allowlist, a private HOME and TMPDIR, no proxy or credential variables except for dependency-install steps, and no secrets at all.
That keeps accidents and test noise out; it is NOT a security sandbox against hostile code. Run candidates from untrusted authors
inside a disposable container or VM that holds no credentials (see the handoff document).
"""
from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
GIT_AMBIENT = ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES",
               "GIT_NAMESPACE", "GIT_COMMON_DIR", "GIT_CEILING_DIRECTORIES", "GIT_QUARANTINE_PATH")
INSTALL_RE = re.compile(r"(?m)^\s*(?:python3?\s+-m\s+)?pip3?\s+install\b|^\s*npm\s+(?:ci|install)\b|^\s*npx\s+playwright\s+install\b")


class SandboxError(RuntimeError):
    pass


def clean_git_env() -> Dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in GIT_AMBIENT}
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def git(cwd: Path, *args: str, timeout: float = 600, check: bool = True) -> str:
    r = subprocess.run(["git", "-C", str(cwd), *args], capture_output=True, timeout=timeout, check=False, env=clean_git_env())
    if check and r.returncode != 0:
        raise SandboxError(f"git {' '.join(args[:3])} failed: {r.stderr.decode('utf-8', 'replace').strip()[:240]}")
    return r.stdout.decode("utf-8", "surrogateescape")


def checkout(repo: Path, commit: str, tree: str, dest: Path) -> None:
    """Create an INDEPENDENT repository at ``dest`` containing exactly ``commit`` (depth 1), with a clean tree.

    ``git fetch`` from a local path works for shallow source repositories (``clone --shared`` does not). Nothing is written to ``repo``.
    """
    if not SHA_RE.match(commit):
        raise SandboxError("checkout requires a full 40-hex commit sha")
    dest = Path(dest)
    if dest.exists() and any(dest.iterdir()):
        raise SandboxError(f"checkout destination is not empty: {dest}")
    dest.mkdir(parents=True, exist_ok=True)
    git(dest, "init", "-q", ".")
    git(dest, "config", "core.autocrlf", "false")
    # `origin` is the LOCAL source repository, exactly where actions/checkout would point at the remote: gates that run
    # `git fetch --depth=1 origin <sha>` (a base or pinned commit) resolve from local objects and never reach the network.
    git(dest, "remote", "add", "origin", str(Path(repo).resolve()))
    git(dest, "fetch", "-q", "--depth=1", "--no-tags", "origin", commit, timeout=1800)
    git(dest, "-c", "advice.detachedHead=false", "checkout", "-q", "--detach", commit, timeout=1800)
    problems = verify_checkout(dest, commit, tree)
    if problems:
        raise SandboxError("checkout failed verification: " + "; ".join(problems))


def verify_checkout(dest: Path, commit: str, tree: str) -> List[str]:
    problems: List[str] = []
    head = git(dest, "rev-parse", "HEAD", check=False).strip()
    head_tree = git(dest, "rev-parse", "HEAD^{tree}", check=False).strip()
    if head != commit:
        problems.append(f"HEAD is {head[:12]!r}, expected {commit[:12]!r}")
    if head_tree != tree:
        problems.append(f"tree is {head_tree[:12]!r}, expected {tree[:12]!r}")
    dirty = status(dest)
    if dirty:
        problems.append(f"checkout is not clean ({len(dirty)} path(s), e.g. {dirty[0][:80]!r})")
    return problems


def status(dest: Path) -> List[str]:
    """Porcelain lines for tracked changes and untracked, non-ignored files (the gate's observable side effects)."""
    out = git(dest, "status", "--porcelain=v1", "-uall", "-z", timeout=900)
    return [e for e in out.split("\0") if e]


def reset(dest: Path, commit: str) -> None:
    """Return the checkout to the exact commit: tracked files restored, every untracked and ignored file removed."""
    git(dest, "reset", "-q", "--hard", commit, timeout=900)
    git(dest, "clean", "-ffdxq", timeout=900)


def find_python(declared: str) -> Optional[str]:
    """Interpreter whose major.minor equals ``declared`` (e.g. '3.12'); None if not installed. Empty declaration = this interpreter."""
    if not declared:
        return shutil.which("python3") or shutil.which("python")
    m = re.match(r"^(\d+)\.(\d+)(?:\.\d+)?$", declared.strip())
    if not m:
        return None
    return shutil.which(f"python{m.group(1)}.{m.group(2)}")


def interpreter_version(exe: str) -> str:
    r = subprocess.run([exe, "-c", "import sys;print('%d.%d.%d' % sys.version_info[:3])"], capture_output=True, timeout=30, check=False)
    return r.stdout.decode().strip() if r.returncode == 0 else ""


def make_venv(python_exe: str, path: Path) -> Path:
    r = subprocess.run([python_exe, "-m", "venv", str(path)], capture_output=True, timeout=300, check=False)
    if r.returncode != 0:
        raise SandboxError(f"venv creation failed: {r.stderr.decode('utf-8', 'replace').strip()[:200]}")
    py = Path(path) / "bin" / "python"
    if not py.exists():
        raise SandboxError("venv has no bin/python (POSIX layout required)")
    return py


def freeze(venv_python: Path) -> List[str]:
    """``pip freeze --all`` of the job's venv: the dependency inventory bound into the attestation."""
    r = subprocess.run([str(venv_python), "-m", "pip", "freeze", "--all", "--disable-pip-version-check"],
                       capture_output=True, timeout=120, check=False)
    return sorted(l.strip() for l in r.stdout.decode("utf-8", "replace").splitlines() if l.strip()) if r.returncode == 0 else []


def tool_version(argv: Iterable[str]) -> str:
    try:
        r = subprocess.run(list(argv), capture_output=True, timeout=30, check=False)
    except (OSError, subprocess.SubprocessError):
        return ""
    return (r.stdout or r.stderr).decode("utf-8", "replace").strip().splitlines()[0] if (r.stdout or r.stderr) else ""


def safe_path(entries: Iterable[str]) -> str:
    """Absolute, existing PATH entries only (a relative or empty entry would let the candidate shadow system tools)."""
    seen: List[str] = []
    for e in entries:
        if e and os.path.isabs(e) and e not in seen:
            seen.append(e)
    return os.pathsep.join(seen)


def step_env(*, base: Dict[str, str], allow: Iterable[str], fixed: Dict[str, str], home: Path, tmp: Path, venv: Optional[Path],
             extra_path: Iterable[str], network: Dict[str, str], layers: Iterable[Dict[str, str]]) -> Dict[str, str]:
    """Build one step's environment: allowlisted ambient variables, fixed values, private HOME/TMPDIR, then workflow/job/step layers."""
    env: Dict[str, str] = {k: base[k] for k in allow if k in base}
    env.update(fixed)
    env["HOME"], env["TMPDIR"], env["TEMP"], env["TMP"] = str(home), str(tmp), str(tmp), str(tmp)
    entries: List[str] = list(extra_path)
    if venv is not None:
        env["VIRTUAL_ENV"] = str(venv)
        entries.append(str(venv / "bin"))
    entries.extend((env.get("PATH") or "").split(os.pathsep))
    env["PATH"] = safe_path(entries)
    env.update(network)
    for layer in layers:
        env.update(layer)
    return env


def kill_group(proc: "subprocess.Popen[bytes]", grace: float = 5.0) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (ProcessLookupError, PermissionError):
        return
    try:
        proc.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def needs_network(script: str) -> bool:
    return bool(INSTALL_RE.search(script))


def redact(data: bytes, secrets: Iterable[str]) -> Tuple[bytes, int]:
    """Replace every occurrence of a granted network value (proxy URLs may embed credentials) in captured output."""
    n = 0
    for s in sorted({x for x in secrets if x and len(x) >= 6}, key=len, reverse=True):
        raw = s.encode("utf-8", "surrogateescape")
        c = data.count(raw)
        if c:
            data, n = data.replace(raw, b"***REDACTED***"), n + c
    return data, n
