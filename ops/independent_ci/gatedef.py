"""Gate definitions and routing, read from GIT OBJECTS (never from a working tree) so what is certified is what is committed.

* Routing comes from the TARGET BASELINE's ``config/ci_gates.json`` through the repository's existing ``ops/ci/route_gates.py`` (loaded
  from the trusted runner checkout, not from the candidate). A candidate that edits ``config/ci_gates.json`` or ``ops/ci/**`` hits
  ``always_run_paths`` under the baseline's rules and therefore runs every gate; it cannot shrink its own gate set.
* Each required gate's workflow is read from the CANDIDATE commit (what Actions would run) and hashed. Its hash is compared with the
  baseline's; a modified gate definition is surfaced as a caveat so a reviewer can see that the gate itself changed.
"""
from __future__ import annotations

import hashlib
import importlib.util
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SETUP_ACTIONS = ("actions/checkout", "actions/setup-python", "actions/setup-node", "actions/cache")
UPLOAD_ACTION = "actions/upload-artifact"
WORKFLOW_DIR = ".github/workflows"
GATES_CONFIG = "config/ci_gates.json"


class GateDefError(RuntimeError):
    """A definition could not be read or is structurally unsupported (fail closed: the gate becomes NOT_VERIFIED)."""


def _git(repo: Path, *args: str, timeout: float = 120) -> bytes:
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, timeout=timeout, check=False)
    if r.returncode != 0:
        raise GateDefError(f"git {' '.join(args[:3])} failed: {r.stderr.decode('utf-8', 'replace').strip()[:200]}")
    return r.stdout


def resolve_commit(repo: Path, rev: str) -> Tuple[str, str]:
    """(commit sha, tree sha) of ``rev``; refuses anything that is not a commit."""
    if not rev or rev.startswith("-"):
        raise GateDefError("revision must be a non-empty ref or sha that does not start with '-'")
    commit = _git(repo, "rev-parse", "--verify", "--end-of-options", rev + "^{commit}").decode().strip()
    tree = _git(repo, "rev-parse", "--verify", commit + "^{tree}").decode().strip()
    if not SHA_RE.match(commit) or not SHA_RE.match(tree):
        raise GateDefError(f"{rev!r} did not resolve to a commit")
    return commit, tree


def show(repo: Path, commit: str, path: str) -> Optional[bytes]:
    """Bytes of ``path`` at ``commit``, or None if absent."""
    r = subprocess.run(["git", "-C", str(repo), "cat-file", "blob", f"{commit}:{path}"], capture_output=True, timeout=60, check=False)
    return r.stdout if r.returncode == 0 else None


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_router(runner_repo: Path):
    """The trusted ``ops/ci/route_gates.py`` of the RUNNER checkout (never the candidate's)."""
    path = Path(runner_repo) / "ops" / "ci" / "route_gates.py"
    spec = importlib.util.spec_from_file_location("cdb_route_gates", path)
    if spec is None or spec.loader is None:
        raise GateDefError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


def load_ci_result(runner_repo: Path):
    path = Path(runner_repo) / "ops" / "ci" / "ci_result.py"
    spec = importlib.util.spec_from_file_location("cdb_ci_result", path)
    if spec is None or spec.loader is None:
        raise GateDefError(f"cannot load {path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)  # type: ignore[union-attr]
    return module


@dataclass
class StepDef:
    index: int
    name: str
    id: str = ""
    kind: str = "run"                 # run | setup | upload | unsupported
    run: str = ""
    shell: str = ""
    env: Dict[str, str] = field(default_factory=dict)
    if_expr: Any = None
    working_directory: str = ""
    timeout_minutes: Optional[float] = None
    continue_on_error: bool = False
    uses: str = ""
    with_: Dict[str, Any] = field(default_factory=dict)
    reason: str = ""                  # why unsupported


@dataclass
class JobDef:
    key: str
    name: str
    needs: List[str] = field(default_factory=list)
    if_expr: Any = None
    timeout_minutes: float = 360.0
    env: Dict[str, str] = field(default_factory=dict)
    working_directory: str = ""
    shell: str = ""
    steps: List[StepDef] = field(default_factory=list)
    declared_python: str = ""
    declared_node: str = ""
    uses_secrets: bool = False
    unsupported_reason: str = ""      # e.g. matrix, container, services, reusable job call


@dataclass
class GateDef:
    gate: str
    workflow_path: str
    workflow_sha256: str
    base_workflow_sha256: Optional[str]
    env: Dict[str, str] = field(default_factory=dict)
    inputs: Dict[str, Any] = field(default_factory=dict)
    jobs: List[JobDef] = field(default_factory=list)

    @property
    def definition_changed(self) -> bool:
        return self.base_workflow_sha256 is not None and self.base_workflow_sha256 != self.workflow_sha256


def _str_map(raw: Any) -> Dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    return {str(k): ("true" if v is True else "false" if v is False else str(v)) for k, v in raw.items()}


SECRET_RE = re.compile(r"\$\{\{[^}]*\bsecrets\b", re.I)


def _step(index: int, raw: Dict[str, Any], job_defaults: Dict[str, str]) -> StepDef:
    name = str(raw.get("name") or raw.get("id") or f"step-{index}")
    step = StepDef(index=index, name=name, id=str(raw.get("id") or ""), if_expr=raw.get("if"),
                   env=_str_map(raw.get("env")), working_directory=str(raw.get("working-directory") or job_defaults.get("wd", "")),
                   shell=str(raw.get("shell") or job_defaults.get("shell", "")),
                   continue_on_error=raw.get("continue-on-error") is True,
                   timeout_minutes=float(raw["timeout-minutes"]) if isinstance(raw.get("timeout-minutes"), (int, float)) else None)
    uses, run = raw.get("uses"), raw.get("run")
    if uses and run:
        step.kind, step.reason = "unsupported", "step has both uses and run"
    elif uses:
        step.uses = str(uses)
        step.with_ = dict(raw.get("with") or {}) if isinstance(raw.get("with"), dict) else {}
        action = step.uses.split("@", 1)[0]
        if action in SETUP_ACTIONS:
            step.kind = "setup"
        elif action == UPLOAD_ACTION:
            step.kind = "upload"
        else:
            step.kind, step.reason = "unsupported", f"action {action} has no independent equivalent"
    elif isinstance(run, str):
        step.kind, step.run = "run", run
    else:
        step.kind, step.reason = "unsupported", "step has neither run nor uses"
    return step


def _job(key: str, raw: Dict[str, Any]) -> JobDef:
    defaults = ((raw.get("defaults") or {}).get("run") or {}) if isinstance(raw.get("defaults"), dict) else {}
    job_defaults = {"wd": str(defaults.get("working-directory") or ""), "shell": str(defaults.get("shell") or "")}
    needs = raw.get("needs") or []
    job = JobDef(key=key, name=str(raw.get("name") or key), needs=[needs] if isinstance(needs, str) else [str(n) for n in needs],
                 if_expr=raw.get("if"), env=_str_map(raw.get("env")),
                 timeout_minutes=float(raw["timeout-minutes"]) if isinstance(raw.get("timeout-minutes"), (int, float)) else 360.0,
                 working_directory=job_defaults["wd"], shell=job_defaults["shell"])
    for unsupported in ("strategy", "container", "services", "uses"):
        if unsupported in raw:
            job.unsupported_reason = f"job uses `{unsupported}`, which the independent runner does not emulate"
    job.uses_secrets = bool(SECRET_RE.search(repr(raw)))
    for i, s in enumerate(raw.get("steps") or []):
        step = _step(i, s if isinstance(s, dict) else {}, job_defaults)
        job.steps.append(step)
        w = step.with_
        if step.uses.startswith("actions/setup-python") and w.get("python-version") is not None:
            job.declared_python = str(w["python-version"])
        if step.uses.startswith("actions/setup-node") and w.get("node-version") is not None:
            job.declared_node = str(w["node-version"])
    return job


def parse_workflow(gate: str, path: str, text: bytes, base_text: Optional[bytes]) -> GateDef:
    try:
        doc = yaml.safe_load(text.decode("utf-8")) or {}
    except (UnicodeError, yaml.YAMLError) as exc:
        raise GateDefError(f"{path}: not valid YAML: {str(exc)[:160]}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("jobs"), dict) or not doc["jobs"]:
        raise GateDefError(f"{path}: no jobs")
    on = doc.get(True, doc.get("on")) or {}
    inputs: Dict[str, Any] = {}
    if isinstance(on, dict) and isinstance(on.get("workflow_dispatch"), dict):
        for name, spec in ((on["workflow_dispatch"].get("inputs")) or {}).items():
            if isinstance(spec, dict) and "default" in spec:
                inputs[str(name)] = spec["default"]
    return GateDef(gate=gate, workflow_path=path, workflow_sha256=sha256(text),
                   base_workflow_sha256=sha256(base_text) if base_text is not None else None,
                   env=_str_map(doc.get("env")), inputs=inputs,
                   jobs=[_job(str(k), v if isinstance(v, dict) else {}) for k, v in doc["jobs"].items()])


@dataclass
class Plan:
    event: str
    candidate_commit: str
    candidate_tree: str
    base_commit: str
    base_tree: str
    changed_files: Optional[List[str]]
    routing: Dict[str, bool]
    router_fail_open: bool
    router_config_source: str           # "base" | "candidate-fallback"
    router_config_sha256: str
    gate_workflows: Dict[str, str]      # gate -> workflow file name
    gates: Dict[str, GateDef] = field(default_factory=dict)
    gate_errors: Dict[str, str] = field(default_factory=dict)

    @property
    def required(self) -> List[str]:
        return [g for g, run in self.routing.items() if run]

    @property
    def skipped_by_router(self) -> List[str]:
        return [g for g, run in self.routing.items() if not run]


def build_plan(repo: Path, runner_repo: Path, *, candidate: str, base: str, event: str = "pull_request") -> Plan:
    """Route the change and load every REQUIRED gate's definition from the candidate commit."""
    cand_commit, cand_tree = resolve_commit(repo, candidate)
    base_commit, base_tree = resolve_commit(repo, base)
    router = load_router(runner_repo)
    raw_cfg = show(repo, base_commit, GATES_CONFIG)
    source = "base"
    if raw_cfg is None:                  # the baseline predates routing: fall back to the candidate's list, fail open below
        raw_cfg, source = show(repo, cand_commit, GATES_CONFIG), "candidate-fallback"
    if raw_cfg is None:
        raise GateDefError(f"{GATES_CONFIG} exists at neither the baseline nor the candidate")
    import json
    cfg = json.loads(raw_cfg.decode("utf-8"))
    tmp_cfg = _validate_cfg(router, cfg)
    changed: Optional[List[str]]
    try:
        raw = _git(repo, "diff", "--name-only", "--no-renames", "-z", base_commit, cand_commit)
        changed = [p for p in raw.decode("utf-8", "surrogateescape").split("\0") if p]
    except GateDefError:
        changed = None                   # fail open exactly like route_gates.changed_files
    if source != "base":
        changed = None
    routing = router.route(tmp_cfg, event, changed)
    fail_open = changed is None or event not in ("pull_request", "push")
    plan = Plan(event=event, candidate_commit=cand_commit, candidate_tree=cand_tree, base_commit=base_commit, base_tree=base_tree,
                changed_files=changed, routing=routing, router_fail_open=fail_open, router_config_source=source,
                router_config_sha256=sha256(raw_cfg),
                gate_workflows={g: str(spec.get("workflow")) for g, spec in tmp_cfg["gates"].items()})
    for gate in plan.required:
        wf = plan.gate_workflows[gate]
        path = f"{WORKFLOW_DIR}/{wf}"
        text = show(repo, cand_commit, path)
        if text is None:
            plan.gate_errors[gate] = f"{path} does not exist at the candidate commit"
            continue
        try:
            plan.gates[gate] = parse_workflow(gate, path, text, show(repo, base_commit, path))
        except GateDefError as exc:
            plan.gate_errors[gate] = str(exc)
    return plan


def _validate_cfg(router, cfg: dict) -> dict:
    """Run the router's own schema validation on an in-memory config (it only exposes a path-based loader)."""
    import json
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        p = Path(td) / "ci_gates.json"
        p.write_text(json.dumps(cfg), encoding="utf-8")
        try:
            return router.load_config(p)
        except ValueError as exc:
            raise GateDefError(str(exc)) from exc
