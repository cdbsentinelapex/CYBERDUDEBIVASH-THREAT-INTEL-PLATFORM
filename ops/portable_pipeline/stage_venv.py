"""An isolated, pinned Python environment for stages 5-8 on the stage host (WSL), built from the repository's own ``requirements.txt`` pins.

Why: stage steps run with a private HOME and a scrubbed PATH (``sandbox.step_env``), so a package installed with ``pip install --user`` or into the
operator's shell is invisible to them, and ``--break-system-packages`` edits the distribution's Python. An isolated venv whose ``bin`` comes first on the
step PATH is the one arrangement that is deterministic, reversible (delete the directory) and needs no privilege.

What it installs: ONLY the third-party modules the RUN steps import (``runtime_deps.analyze``: required, conditional and degraded tiers), each at the
version pinned in ``requirements.txt`` -- not the 40-package platform stack (torch, fastapi, opentelemetry ... are for the API/ML services the
portable stages never start). A required/conditional module without a pin is refused (``PIN_MISSING``: no deterministic build is possible); a degraded
one without a pin is reported and skipped (the importing script has a fallback). Transitive dependencies are resolved by pip; the exact result is
recorded (``pip freeze`` + its sha256 + ``pip check``) in ``cdb-stage-venv.json`` inside the venv, which is the lock evidence for the run.

Idempotent: when the evidence matches the wanted pins and the step-environment probe still passes, nothing is touched and no network is used.
Never privileged: nothing here runs sudo or touches the distribution's Python; a missing ``python3-venv`` is reported with the command the OPERATOR may run.
Never destructive: an existing directory that this tool did not create (no evidence file) is refused, not overwritten.
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from . import runtime_deps as RD
from .util import atomic_write_json, iso, sha256_file, utcnow

SCHEMA = "cdb_stage_venv/1"
EVIDENCE_NAME = "cdb-stage-venv.json"
LOG_NAME = "cdb-stage-venv.install.log"
INSTALL_TIMEOUT_S = 1800
LOG_TAIL_BYTES = 6000
Runner = Callable[..., "subprocess.CompletedProcess[bytes]"]


class StageVenvBlocked(Exception):
    def __init__(self, reason: str, detail: str):
        super().__init__(reason)
        self.reason, self.detail = reason, detail


def wanted(root: Path, steps: Iterable[Any]) -> Dict[str, Any]:
    """The pin set derived from what the RUN steps import (evidence, not a hand-kept list)."""
    usage = RD.analyze(root, steps)
    pinned = RD.pins(root)
    lines: Dict[str, str] = {}
    unpinned_blocking: List[str] = []
    unpinned_degraded: List[str] = []
    tiers: Dict[str, str] = {}
    for mod, u in sorted(usage.items()):
        tier = "required" if u["required"] else ("conditional" if u["conditional"] else "degraded")
        tiers[mod] = tier
        req = RD.requirement_for(mod, pinned)
        if req:
            lines[RD._norm(RD.DISTRIBUTION.get(mod, mod))] = req
        elif tier == "degraded":
            unpinned_degraded.append(mod)
        else:
            unpinned_blocking.append(mod)
    return {"pins": sorted(lines.values(), key=str.lower), "unpinned_blocking": unpinned_blocking, "unpinned_degraded": unpinned_degraded, "tiers": tiers}


def fingerprint(pins: Sequence[str], python_minor: str) -> str:
    return hashlib.sha256(json.dumps({"schema": SCHEMA, "pins": sorted(pins), "python": python_minor}, sort_keys=True).encode()).hexdigest()


def _tail(data: bytes) -> str:
    return data.decode("utf-8", "replace")[-LOG_TAIL_BYTES:]


def _read_evidence(venv: Path) -> Optional[Dict[str, Any]]:
    try:
        doc = json.loads((venv / EVIDENCE_NAME).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return doc if isinstance(doc, dict) and doc.get("schema") == SCHEMA else None


def _freeze(py: Path, run: Runner) -> Optional[List[str]]:
    try:
        r = run([str(py), "-m", "pip", "freeze", "--all", "--disable-pip-version-check"], capture_output=True, timeout=120, check=False, env=_pip_env())
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    return sorted(x.strip() for x in (r.stdout or b"").decode("utf-8", "replace").splitlines() if x.strip())


def _pip_env() -> Dict[str, str]:
    keep = ("PATH", "HOME", "LANG", "LC_ALL", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy", "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE", "PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "PIP_CERT")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env.update({"PIP_REQUIRE_VIRTUALENV": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1", "PIP_NO_INPUT": "1", "PYTHONDONTWRITEBYTECODE": "1"})
    return env


def ensure(root: Path, steps: Iterable[Any], venv: Path, *, declared_python: Optional[str] = None, commit: Optional[str] = None,
           check_only: bool = False, run: Runner = subprocess.run) -> Dict[str, Any]:
    """Build, repair or verify ``venv``. Returns the result summary; raises ``StageVenvBlocked`` with a precise reason when it cannot succeed."""
    root, venv = Path(root), Path(venv)
    steps = list(steps)
    want = wanted(root, steps)
    if want["unpinned_blocking"]:
        raise StageVenvBlocked("PIN_MISSING", f"requirements.txt pins no version for: {', '.join(want['unpinned_blocking'])} (a required/conditional import: no deterministic venv can be built)")
    minor = f"{sys.version_info.major}.{sys.version_info.minor}"
    if declared_python and minor != ".".join(str(declared_python).split(".")[:2]):
        raise StageVenvBlocked("PYTHON_VERSION_MISMATCH", f"the workflow declares python {declared_python}; the interpreter running this command is {minor} ({sys.executable})")
    fp = fingerprint(want["pins"], minor)
    summary: Dict[str, Any] = {"venv": str(venv), "pins": want["pins"], "fingerprint": fp, "unpinned_degraded": want["unpinned_degraded"], "tiers": want["tiers"]}

    ev = _read_evidence(venv)
    if ev is not None and ev.get("fingerprint") == fp and ev.get("status") == "READY":
        rep = RD.check_in_step_env(root, steps, stage_venv=venv, declared_python=declared_python)
        live_freeze = _freeze(venv / "bin" / "python", run)
        drift = live_freeze is not None and hashlib.sha256("\n".join(live_freeze).encode()).hexdigest() != ev.get("freeze_sha256")
        if rep["ok"] and not drift:
            summary.update(status="UNCHANGED", evidence=str(venv / EVIDENCE_NAME), freeze_sha256=ev.get("freeze_sha256"), versions=rep.get("versions", {}))
            return summary
        summary["rebuild_reason"] = "DEPENDENCY_DRIFT" if drift else "PROBE_FAILED"           # the installed set no longer matches the recorded lock evidence
    if check_only:
        raise StageVenvBlocked("STAGE_VENV_NOT_READY", f"{venv} is absent, stale (pins changed), drifted from its recorded freeze, or failing the step-environment probe; run `stage-venv` without --check-only")

    if venv.exists() and any(venv.iterdir()) and ev is None:
        raise StageVenvBlocked("VENV_DIR_NOT_OWNED", f"{venv} exists and was not created by this tool (no {EVIDENCE_NAME}); refusing to modify it")
    venv.parent.mkdir(parents=True, exist_ok=True)
    cmd = [sys.executable, "-m", "venv"] + (["--clear"] if venv.exists() else []) + [str(venv)]
    r = run(cmd, capture_output=True, timeout=300, check=False)
    if r.returncode != 0:
        err = _tail((r.stderr or b"") + (r.stdout or b""))
        if "ensurepip" in err or "python3-venv" in err:
            raise StageVenvBlocked("VENV_MODULE_MISSING", "python3 cannot create a virtual environment (ensurepip is missing). An operator with privilege may run: sudo apt-get install -y python3-venv")
        raise StageVenvBlocked("VENV_CREATE_FAILED", err.strip()[-300:])
    atomic_write_json(venv / EVIDENCE_NAME, {"schema": SCHEMA, "status": "BUILDING", "fingerprint": fp, "created_at": iso(utcnow())})    # ownership marker: a retry may repair this directory
    py = venv / "bin" / "python"
    log = venv / LOG_NAME
    pip_out = b""
    if want["pins"]:
        r = run([str(py), "-m", "pip", "install", "--no-input", "--disable-pip-version-check", *want["pins"]], capture_output=True, timeout=INSTALL_TIMEOUT_S,
                check=False, env=_pip_env())
        pip_out = (r.stdout or b"") + (r.stderr or b"")
        log.write_bytes(pip_out[-200_000:])
        if r.returncode != 0:
            raise StageVenvBlocked("PIP_INSTALL_FAILED", _tail(pip_out).strip()[-300:])
    chk = run([str(py), "-m", "pip", "check"], capture_output=True, timeout=120, check=False, env=_pip_env())
    freeze = _freeze(py, run) or []
    freeze_sha = hashlib.sha256("\n".join(freeze).encode()).hexdigest()
    rep = RD.check_in_step_env(root, steps, stage_venv=venv, declared_python=declared_python)
    doc = {"schema": SCHEMA, "status": "READY" if rep["ok"] else "NOT_READY", "created_at": iso(utcnow()), "fingerprint": fp, "pins": want["pins"],
           "tiers": want["tiers"], "unpinned_degraded": want["unpinned_degraded"], "host_python": {"executable": sys.executable, "version": sys.version.split()[0]},
           "requirements_sha256": sha256_file(root / "requirements.txt") if (root / "requirements.txt").is_file() else None, "commit": commit,
           "freeze": freeze, "freeze_sha256": freeze_sha, "pip_check": {"ok": chk.returncode == 0, "output": _tail((chk.stdout or b"") + (chk.stderr or b"")).strip()[-600:]},
           "probe": {"ok": rep["ok"], "ready": rep["ready"], "versions": rep.get("versions", {}), "missing_required": rep["missing_required"],
                     "missing_conditional": rep["missing_conditional"], "problems": rep["problems"], "interpreter": rep.get("interpreter")},
           "never_installed": ["anything from outside requirements.txt pins", "system packages", "privileged changes"]}
    atomic_write_json(venv / EVIDENCE_NAME, doc)
    if not rep["ok"]:
        raise StageVenvBlocked("STAGE_VENV_VERIFY_FAILED", RD.failure_detail(rep)[:400] or "the rebuilt venv still fails the step-environment probe")
    summary.update(status="BUILT" if ev is None else "REPAIRED", evidence=str(venv / EVIDENCE_NAME), freeze_sha256=freeze_sha, pip_check_ok=chk.returncode == 0,
                   versions=rep.get("versions", {}), install_log=str(log) if want["pins"] else None)
    return summary
