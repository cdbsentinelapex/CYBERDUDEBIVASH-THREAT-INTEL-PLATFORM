"""Execute the required gates for a candidate commit and decide, fail closed, whether it is certified.

Principles: every ``run:`` block of the candidate's gate definition runs VERBATIM (bash), in a clean exact-commit checkout, with a
scrubbed environment and no secrets, in a per-job virtualenv built on the declared interpreter. A gate is PASSED only if every
executed step passed. Anything the runner cannot do with certainty (an action with no equivalent, an expression outside the supported
subset, a missing interpreter, a timeout, an over-long log, a missing declared artifact) makes the gate NOT_VERIFIED. Aggregation reuses
``ops/ci/ci_result.evaluate`` so the verdict follows the same rule as the "CI result" check that branch protection requires.
"""
from __future__ import annotations

import glob as globmod
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import exitcodes, expr, gatedef, sandbox
from .policy import Policy

PASSED, FAILED, NOT_VERIFIED, NOT_RUN = "PASSED", "FAILED", "NOT_VERIFIED", "NOT_RUN"
UNCERTAIN_STEP = {"TIMEOUT", "UNSUPPORTED", "ERROR", "LOG_LIMIT"}
SLUG = re.compile(r"[^a-z0-9]+")


def _slug(text: str, n: int = 48) -> str:
    return (SLUG.sub("-", text.lower()).strip("-") or "step")[:n]


def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _parse_kv(text: str) -> Dict[str, str]:
    """GITHUB_OUTPUT / GITHUB_ENV file format: ``name=value`` and ``name<<DELIM`` ... ``DELIM`` blocks."""
    out: Dict[str, str] = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        m = re.match(r"^([^=<\s][^=<]*)<<(.+)$", line)
        if m:
            name, delim, buf = m.group(1), m.group(2), []
            i += 1
            while i < len(lines) and lines[i] != delim:
                buf.append(lines[i])
                i += 1
            out[name] = "\n".join(buf)
        elif "=" in line and not line.startswith("="):
            k, v = line.split("=", 1)
            out[k] = v
        i += 1
    return out


@dataclass
class DriftWatch:
    """Detects the candidate or the baseline moving, or the checkout drifting, while certification runs."""
    repo: Path
    refs: Dict[str, str]                       # ref as given -> sha it resolved to at the start
    problems: List[str] = field(default_factory=list)

    def check(self, where: str) -> bool:
        ok = True
        for ref, sha in self.refs.items():
            try:
                now = gatedef.resolve_commit(self.repo, ref)[0]
            except gatedef.GateDefError as exc:
                self.problems.append(f"{where}: {ref!r} no longer resolves ({str(exc)[:80]})")
                ok = False
                continue
            if now != sha:
                self.problems.append(f"{where}: {ref!r} moved {sha[:12]} -> {now[:12]}")
                ok = False
        return ok


@dataclass
class RunContext:
    repo: Path
    plan: gatedef.Plan
    policy: Policy
    out: Path
    work: Path                       # scratch outside the checkout: venvs, home, tmp, scripts
    checkout: Path
    drift: DriftWatch
    started_mono: float
    base_env: Dict[str, str] = field(default_factory=dict)
    # Reuse hook for non-CI callers (the portable pipeline's stage executor): the host-provisioned toolchain instead of a per-job
    # virtualenv. The default keeps CI behaviour exactly as certified.
    use_venv: bool = True
    # Named values granted to every step AND redacted from its log (the portable pipeline's optional API keys). Empty for CI: CI holds no secrets.
    secret_env: Dict[str, str] = field(default_factory=dict)
    # `${{ vars.X }}` values (None: vars stay refused) and the secret NAMES expressions may read (value from secret_env, empty when unset).
    variables: Optional[Dict[str, str]] = None
    granted_secret_names: Tuple[str, ...] = ()

    def secrets_view(self) -> Optional[Dict[str, str]]:
        return {n: self.secret_env.get(n, "") for n in self.granted_secret_names} if self.granted_secret_names else None

    @property
    def deadline(self) -> float:
        return self.started_mono + self.policy.max_total_seconds


def _github_ctx(rc: RunContext) -> Dict[str, Any]:
    p = rc.plan
    run_id = str(int(p.candidate_commit[:8], 16))
    return {
        "workspace": str(rc.checkout), "sha": p.candidate_commit, "event_name": p.event, "ref": "", "run_id": run_id,
        "event": {"before": p.base_commit,
                  "pull_request": {"head": {"sha": p.candidate_commit}, "base": {"sha": p.base_commit}, "draft": False}},
    }


def _fixed_github_env(rc: RunContext) -> Dict[str, str]:
    g = _github_ctx(rc)
    return {"GITHUB_WORKSPACE": g["workspace"], "GITHUB_SHA": g["sha"], "GITHUB_EVENT_NAME": g["event_name"],
            "GITHUB_RUN_ID": g["run_id"], "RUNNER_OS": "Linux", "RUNNER_TEMP": str(rc.work / "tmp")}


def _shell_argv(shell: str, script: Path) -> Optional[List[str]]:
    s = (shell or "").strip()
    if s == "":
        return ["bash", "-e", str(script)]
    if s == "bash":
        return ["bash", "--noprofile", "--norc", "-eo", "pipefail", str(script)]
    if s == "sh":
        return ["sh", "-e", str(script)]
    if s in ("python", "python3"):
        return ["python", str(script)]
    return None


def _inside(root: Path, rel: str) -> Optional[Path]:
    if not rel:
        return root
    p = Path(rel)
    if p.is_absolute() or ".." in p.parts:
        return None
    target = (root / p).resolve()
    try:
        target.relative_to(root.resolve())
    except ValueError:
        return None
    return target


def _artifacts(rc: RunContext, gate: str, job: str, step: gatedef.StepDef, ctx: expr.Context) -> Tuple[List[Dict[str, Any]], Optional[str]]:
    raw = step.with_.get("path", "")
    patterns = [expr.substitute(str(l).strip(), ctx) for l in str(raw).splitlines() if str(l).strip()]
    files: Dict[str, Path] = {}
    excluded: List[str] = []
    for pat in patterns:
        neg = pat.startswith("!")
        pat = pat[1:] if neg else pat
        if os.path.isabs(pat) or ".." in Path(pat).parts:
            return [], f"artifact path {pat!r} escapes the workspace"
        hits = [Path(h) for h in globmod.glob(str(rc.checkout / pat), recursive=True)]
        for h in hits:
            if h.is_file() and not h.is_symlink():
                rel = h.resolve().relative_to(rc.checkout.resolve()).as_posix()
                (excluded.append(rel) if neg else files.setdefault(rel, h))
    out: List[Dict[str, Any]] = []
    cap = int(rc.policy.get("evidence", "copy_artifact_max_bytes"))
    for rel in sorted(set(files) - set(excluded)):
        data = files[rel].read_bytes()
        rec = {"path": rel, "sha256": gatedef.sha256(data), "size": len(data), "gate": gate, "job": job}
        if len(data) <= cap:
            dest = rc.out / "artifacts" / gate / job / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(data)
            rec["copied"] = True
        out.append(rec)
    missing = str(step.with_.get("if-no-files-found", "warn")).lower()
    if not out and missing == "error":
        return [], "no files matched and if-no-files-found is `error`"
    return out, None


def _exec(rc: RunContext, argv: List[str], cwd: Path, env: Dict[str, str], log: Path, timeout: float, secrets: List[str]) -> Tuple[str, Optional[int], float, str]:
    """Run one process group with a wall-clock limit and a log-size limit. Returns (status, exit code, seconds, reason)."""
    log.parent.mkdir(parents=True, exist_ok=True)
    start = time.monotonic()
    status, code, reason = "ERROR", None, ""
    with open(log, "wb") as fh:
        try:
            proc = subprocess.Popen(argv, cwd=str(cwd), env=env, stdin=subprocess.DEVNULL, stdout=fh, stderr=subprocess.STDOUT,
                                    start_new_session=True)
        except OSError as exc:
            return "ERROR", None, 0.0, f"cannot start process: {exc}"
        try:
            while True:
                try:
                    code = proc.wait(timeout=0.5)
                    break
                except subprocess.TimeoutExpired:
                    elapsed = time.monotonic() - start
                    if elapsed > timeout:
                        sandbox.kill_group(proc)
                        status, reason = "TIMEOUT", f"exceeded {timeout:.0f}s"
                        code = None
                        break
                    if log.stat().st_size > rc.policy.max_log_bytes:
                        sandbox.kill_group(proc)
                        status, reason = "LOG_LIMIT", f"output exceeded {rc.policy.max_log_bytes} bytes"
                        code = None
                        break
        finally:
            sandbox.kill_group(proc, grace=0.2)   # nothing may outlive its step
    if status == "ERROR" and log.stat().st_size > rc.policy.max_log_bytes:   # a fast step can overshoot between two polls
        status, reason = "LOG_LIMIT", f"output exceeded {rc.policy.max_log_bytes} bytes"
    if status in ("TIMEOUT", "LOG_LIMIT"):
        return status, code, time.monotonic() - start, reason
    return ("PASSED" if code == 0 else "FAILED"), code, time.monotonic() - start, (f"exit code {code}" if code else "")


def _finalise_log(log: Path, secrets: List[str]) -> Tuple[str, int, int]:
    data = log.read_bytes() if log.exists() else b""
    n = 0
    if secrets and len(data) <= 64 * 1024 * 1024:
        data, n = sandbox.redact(data, secrets)
        log.write_bytes(data)
    return gatedef.sha256(data), len(data), n


def _run_step(rc: RunContext, gd: gatedef.GateDef, job: gatedef.JobDef, step: gatedef.StepDef, ctx: expr.Context, layers: List[Dict[str, str]],
              venv: Optional[Path], state: Dict[str, Any], deadline: float) -> Dict[str, Any]:
    rec: Dict[str, Any] = {"index": step.index, "name": step.name, "id": step.id, "kind": step.kind, "status": "ERROR", "exit_code": None,
                           "duration_s": 0.0, "reason": "", "network_granted": False, "continue_on_error": step.continue_on_error}
    try:
        script = expr.substitute(step.run, ctx)
        substituted = [{k: expr.substitute(v, ctx) for k, v in layer.items()} for layer in layers]
        substituted.append({k: expr.substitute(v, ctx) for k, v in step.env.items()})
        wd_text = expr.substitute(step.working_directory, ctx)
    except expr.UnsupportedExpression as exc:
        rec.update(status="UNSUPPORTED", reason=f"unsupported expression: {exc}")
        return rec
    rec["command_sha256"] = gatedef.sha256(step.run.encode("utf-8"))
    argv_tpl = _shell_argv(step.shell, Path("SCRIPT"))
    if argv_tpl is None:
        rec.update(status="UNSUPPORTED", reason=f"shell {step.shell!r} is not supported")
        return rec
    cwd = _inside(rc.checkout, wd_text)
    if cwd is None or not cwd.is_dir():
        rec.update(status="ERROR", reason=f"working-directory {wd_text!r} is not a directory inside the checkout")
        return rec
    scripts = rc.work / "scripts"
    scripts.mkdir(parents=True, exist_ok=True)
    script_path = scripts / f"{gd.gate}-{job.key}-{step.index:02d}.sh"
    script_path.write_text(script, encoding="utf-8")
    argv = _shell_argv(step.shell, script_path) or []
    net = sandbox.needs_network(script)
    network = {k: os.environ[k] for k in rc.policy.network_names if net and k in os.environ}
    network.update(rc.secret_env)
    rec["network_granted"] = bool(network)
    gh_dir = rc.work / "gh" / f"{gd.gate}-{job.key}-{step.index:02d}"
    gh_dir.mkdir(parents=True, exist_ok=True)
    files = {n: gh_dir / n for n in ("output", "env", "path", "summary", "state")}
    for f in files.values():
        f.write_text("", encoding="utf-8")
    home, tmp = rc.work / "home", rc.work / "tmp" / f"{gd.gate}-{job.key}"
    home.mkdir(parents=True, exist_ok=True)
    tmp.mkdir(parents=True, exist_ok=True)
    env = sandbox.step_env(base=rc.base_env, allow=rc.policy.allow, fixed={**rc.policy.fixed, **_fixed_github_env(rc)}, home=home, tmp=tmp,
                           venv=venv, extra_path=state["path"], network=network, layers=[*substituted, state["env"]])
    env.update({"GITHUB_OUTPUT": str(files["output"]), "GITHUB_ENV": str(files["env"]), "GITHUB_PATH": str(files["path"]),
                "GITHUB_STEP_SUMMARY": str(files["summary"]), "GITHUB_STATE": str(files["state"])})
    timeout = min([t for t in (step.timeout_minutes * 60 * rc.policy.scale if step.timeout_minutes else None,
                               deadline - time.monotonic()) if t is not None])
    if timeout <= 0:
        rec.update(status="TIMEOUT", reason="the job's timeout-minutes was exhausted before this step could start")
        return rec
    log = rc.out / "logs" / gd.gate / f"{job.key}-{step.index:02d}-{_slug(step.name)}.log"
    status, code, secs, reason = _exec(rc, argv, cwd, env, log, timeout, list(network.values()))
    digest, size, redactions = _finalise_log(log, list(network.values()))
    rec.update(status=status, exit_code=code, duration_s=round(secs, 2), reason=reason, log=log.relative_to(rc.out).as_posix(),
               log_sha256=digest, log_bytes=size, redactions=redactions)
    out = _parse_kv(files["output"].read_text(encoding="utf-8", errors="replace"))
    state["env"].update(_parse_kv(files["env"].read_text(encoding="utf-8", errors="replace")))
    state["path"][:0] = [l.strip() for l in files["path"].read_text(encoding="utf-8", errors="replace").splitlines() if l.strip()]
    rec["output_names"] = sorted(out)
    state["outputs"] = out
    return rec


def _job_python(job: gatedef.JobDef) -> Tuple[Optional[str], List[Dict[str, str]]]:
    exe = sandbox.find_python(job.declared_python)
    problems: List[Dict[str, str]] = []
    if exe is None:
        problems.append({"code": "PYTHON_UNAVAILABLE", "detail": f"interpreter for python-version {job.declared_python or '(default)'} is not installed"})
    return exe, problems


def _job_node(job: gatedef.JobDef) -> Tuple[str, List[Dict[str, str]]]:
    actual = sandbox.tool_version(["node", "--version"])
    problems: List[Dict[str, str]] = []
    if job.declared_node:
        want = job.declared_node.split(".")[0].lstrip("v")
        have = actual.lstrip("v").split(".")[0] if actual else ""
        if want.isdigit() and have != want:
            problems.append({"code": "NODE_MISMATCH", "detail": f"declared node-version {job.declared_node}, found {actual or 'none'}"})
    return actual, problems


def run_job(rc: RunContext, gd: gatedef.GateDef, job: gatedef.JobDef, job_conclusion: Dict[str, str], gate_env: Dict[str, str],
            seed_steps: Optional[Dict[str, Dict[str, Any]]] = None) -> Dict[str, Any]:
    res: Dict[str, Any] = {"key": job.key, "name": job.name, "conclusion": "skipped", "reason": "", "steps": [], "problems": [], "artifacts": [],
                           "declared_python": job.declared_python, "declared_node": job.declared_node, "timeout_minutes": job.timeout_minutes}
    needs_ctx = {n: {"result": job_conclusion.get(n, "skipped")} for n in job.needs}
    failed_need = any(job_conclusion.get(n) == "failure" for n in job.needs)
    unmet = any(job_conclusion.get(n) != "success" for n in job.needs)
    status = "failure" if failed_need else ("skipped" if unmet else "success")
    ghc = _github_ctx(rc)
    ctx = expr.Context(github=ghc, env=gate_env, needs=needs_ctx, inputs=gd.inputs, status=status, runner={"os": "Linux", "temp": str(rc.work / "tmp")},
                       variables=rc.variables, secrets=rc.secrets_view())
    if job.unsupported_reason:
        res.update(conclusion="failure", reason=job.unsupported_reason)
        res["problems"].append({"code": "UNSUPPORTED_JOB", "detail": job.unsupported_reason})
        return res
    try:
        runs = expr.condition(job.if_expr, ctx)
    except expr.UnsupportedExpression as exc:
        res.update(conclusion="failure", reason=f"unsupported job condition: {exc}")
        res["problems"].append({"code": "UNSUPPORTED_EXPRESSION", "detail": str(exc)})
        return res
    if not runs:
        res["reason"] = "job condition is false"
        return res
    if job.uses_secrets and "failure()" in str(job.if_expr):
        res["reason"] = "failure-notification job requires secrets; the independent runner never holds or uses secrets"
        res["informational"] = "FAILURE_HANDLER_REQUIRES_SECRETS"
        return res

    exe, probs = _job_python(job)
    node_actual, nprobs = _job_node(job)
    res["problems"].extend(probs + nprobs)
    if probs or nprobs:
        res.update(conclusion="failure", reason="environment cannot satisfy the declared toolchain")
        return res
    if rc.use_venv:
        venv_py = sandbox.make_venv(exe or sys.executable, rc.work / "venv" / f"{gd.gate}-{job.key}")
    else:
        venv_py = Path(exe or sys.executable)
    res["python"] = {"declared": job.declared_python, "actual": sandbox.interpreter_version(str(venv_py))}
    res["node"] = {"declared": job.declared_node, "actual": node_actual}
    state: Dict[str, Any] = {"env": {}, "path": [], "outputs": {}}
    steps_ctx: Dict[str, Any] = {k: dict(v) for k, v in (seed_steps or {}).items()}      # steps satisfied outside this job (portable pipeline); default: none
    job_start = time.monotonic()
    deadline = min(job_start + job.timeout_minutes * 60 * rc.policy.scale, rc.deadline)
    layers = [gd.env, job.env]
    jstatus = "success"
    for step in job.steps:
        sctx = expr.Context(github=ghc, env={**gate_env, **job.env, **state["env"]}, steps=steps_ctx, needs=needs_ctx, inputs=gd.inputs,
                            status=jstatus, runner={"os": "Linux", "temp": str(rc.work / "tmp")}, job={"status": jstatus},
                            variables=rc.variables, secrets=rc.secrets_view())
        base = {"index": step.index, "name": step.name, "id": step.id, "kind": step.kind, "status": "SKIPPED", "exit_code": None, "duration_s": 0.0,
                "reason": "", "network_granted": False, "continue_on_error": step.continue_on_error}
        try:
            go = expr.condition(step.if_expr, sctx)
        except expr.UnsupportedExpression as exc:
            base.update(status="UNSUPPORTED", reason=f"unsupported step condition: {exc}")
            res["steps"].append(base)
            jstatus = "failure"
            continue
        if not go:
            base["reason"] = "step condition is false"
            res["steps"].append(base)
            continue
        if step.kind == "setup":
            base.update(status="SETUP_REPLACED", reason=f"{step.uses.split('@')[0]} is replaced by the exact-commit checkout and the per-job virtualenv")
            res["steps"].append(base)
            continue
        if step.kind == "upload":
            try:
                arts, err = _artifacts(rc, gd.gate, job.key, step, sctx)
            except expr.UnsupportedExpression as exc:
                arts, err = [], f"unsupported expression: {exc}"
            if err:
                base.update(status="UNSUPPORTED" if "expression" in err else "ERROR", reason=err)
                res["problems"].append({"code": "ARTIFACT_MISSING" if "if-no-files-found" in err else "ARTIFACT_ERROR", "detail": f"{step.name}: {err}"})
                jstatus = "failure"
            else:
                base.update(status="ARTIFACT_RECORDED", reason=f"{len(arts)} file(s) hashed")
                res["artifacts"].extend(arts)
            res["steps"].append(base)
            continue
        if step.kind == "unsupported":
            base.update(status="UNSUPPORTED", reason=step.reason)
            res["steps"].append(base)
            jstatus = "failure"
            continue
        rec = _run_step(rc, gd, job, step, sctx, layers, venv_py.parent.parent if rc.use_venv else None, state, deadline)
        res["steps"].append(rec)
        if step.id:
            steps_ctx[step.id] = {"outputs": dict(state["outputs"]), "outcome": rec["status"].lower(),
                                  "conclusion": "success" if rec["status"] == "PASSED" or step.continue_on_error else "failure"}
        state["outputs"] = {}
        if rec["status"] != "PASSED" and not step.continue_on_error:
            jstatus = "failure"
    res["dependencies"] = {"python": res["python"]["actual"], "packages": sandbox.freeze(venv_py)}
    res["dependencies"]["sha256"] = gatedef.sha256("\n".join(res["dependencies"]["packages"]).encode())
    res["duration_s"] = round(time.monotonic() - job_start, 2)
    res["conclusion"] = "failure" if jstatus == "failure" else "success"
    return res


def run_gate(rc: RunContext, gd: gatedef.GateDef) -> Dict[str, Any]:
    started, t0 = _now_iso(), time.monotonic()
    gate_env: Dict[str, str] = {}
    res: Dict[str, Any] = {"gate": gd.gate, "workflow_path": gd.workflow_path, "workflow_sha256": gd.workflow_sha256,
                           "base_workflow_sha256": gd.base_workflow_sha256, "definition_changed": gd.definition_changed,
                           "started": started, "jobs": [], "problems": [], "artifacts": [], "mutations": []}
    ctx0 = expr.Context(github=_github_ctx(rc), inputs=gd.inputs)
    try:
        gate_env = {k: expr.substitute(v, ctx0) for k, v in gd.env.items()}
    except expr.UnsupportedExpression as exc:
        res["problems"].append({"code": "UNSUPPORTED_EXPRESSION", "detail": f"workflow env: {exc}"})
    conclusions: Dict[str, str] = {}
    pending = list(gd.jobs)
    guard = 0
    while pending and guard < 1000:
        guard += 1
        job = next((j for j in pending if all(n in conclusions for n in j.needs)), None)
        if job is None:
            res["problems"].append({"code": "UNSATISFIABLE_NEEDS", "detail": "job dependency cycle or unknown job in `needs`"})
            break
        pending.remove(job)
        jr = run_job(rc, gd, job, conclusions, gate_env)
        conclusions[job.key] = jr["conclusion"]
        res["jobs"].append(jr)
        res["artifacts"].extend(jr["artifacts"])
        res["problems"].extend({**p, "job": job.key} for p in jr["problems"])
    dirty = sandbox.status(rc.checkout)
    cap = int(rc.policy.get("evidence", "max_listed_mutations"))
    res["mutation_count"], res["mutations"] = len(dirty), dirty[:cap]
    steps = [s for j in res["jobs"] for s in j["steps"]]
    executed = [s for s in steps if s["status"] in ("PASSED", "FAILED", "TIMEOUT", "LOG_LIMIT", "ERROR")]
    failed = [s for s in steps if s["status"] == "FAILED" and not s.get("continue_on_error")]
    uncertain = [s for s in steps if s["status"] in UNCERTAIN_STEP]
    if failed:
        res["status"] = FAILED
    elif uncertain or res["problems"]:
        res["status"] = NOT_VERIFIED
    elif not any(s["status"] == "PASSED" for s in steps):
        res["status"] = NOT_VERIFIED
        res["problems"].append({"code": "NO_STEPS_EXECUTED", "detail": "no step ran to a passing result: nothing was verified"})
    elif any(j["conclusion"] == "failure" for j in res["jobs"]):
        res["status"] = FAILED
    else:
        res["status"] = PASSED
    res.update(finished=_now_iso(), duration_s=round(time.monotonic() - t0, 2),
               counts={"steps": len(steps), "executed": len(executed), "passed": sum(1 for s in steps if s["status"] == "PASSED"),
                       "failed": len(failed), "uncertain": len(uncertain)})
    return res


def aggregate(plan: gatedef.Plan, results: Dict[str, Dict[str, Any]], ci_result: Any, drift: DriftWatch, *, partial: bool) -> Dict[str, Any]:
    """Verdict. Reuses ``ci_result.evaluate`` so it follows the same rule as the required "CI result" check."""
    needs: Dict[str, Dict[str, object]] = {"changes": {"result": "success"}}
    for gate, run in plan.routing.items():
        if not run:
            needs[gate] = {"result": "skipped"}
            continue
        status = results.get(gate, {}).get("status", NOT_RUN)
        needs[gate] = {"result": "success" if status == PASSED else "failure" if status == FAILED else "cancelled"}
    ok, problems = ci_result.evaluate(needs, draft=False)
    caveats: List[str] = []
    if plan.router_fail_open:
        caveats.append("ROUTER_FAIL_OPEN: changed files unknown; every gate was required")
    if plan.router_config_source != "base":
        caveats.append("ROUTER_CONFIG_FROM_CANDIDATE: the baseline has no config/ci_gates.json")
    for gate, gd in plan.gates.items():
        if gd.definition_changed:
            caveats.append(f"GATE_DEFINITION_MODIFIED:{gate}")
    extra: List[str] = [f"gate `{g}`: {e}" for g, e in plan.gate_errors.items()]
    missing = [g for g in plan.required if g not in results]
    if partial:
        extra.append("PARTIAL_RUN: a gate subset was requested; the change is not certified")
    if missing:
        extra.append("required gate(s) not run: " + ", ".join(missing))
    if drift.problems:
        verdict = "CANDIDATE_DRIFT"
    elif any(r["status"] == FAILED for r in results.values()):
        verdict = "NOT_CERTIFIED"
    elif not ok or extra or any(r["status"] != PASSED for r in results.values()):
        verdict = "NOT_VERIFIED"
    else:
        verdict = "CERTIFIED"
    code = {"CERTIFIED": exitcodes.OK, "NOT_CERTIFIED": exitcodes.NOT_CERTIFIED, "NOT_VERIFIED": exitcodes.NOT_VERIFIED,
            "CANDIDATE_DRIFT": exitcodes.CANDIDATE_DRIFT}[verdict]
    return {"verdict": verdict, "exit_code": code, "ci_result_ok": ok, "problems": problems + extra + drift.problems, "caveats": caveats,
            "needs": {k: v["result"] for k, v in needs.items()}}


def run_plan(rc: RunContext, only: Optional[List[str]] = None) -> Dict[str, Dict[str, Any]]:
    results: Dict[str, Dict[str, Any]] = {}
    for gate in rc.plan.required:
        if only is not None and gate not in only:
            continue
        gd = rc.plan.gates.get(gate)
        if gd is None:
            results[gate] = {"gate": gate, "status": NOT_VERIFIED, "jobs": [], "artifacts": [], "mutations": [],
                             "problems": [{"code": "GATE_DEFINITION_ERROR", "detail": rc.plan.gate_errors.get(gate, "definition unavailable")}]}
            continue
        if time.monotonic() >= rc.deadline:
            results[gate] = {"gate": gate, "status": NOT_RUN, "jobs": [], "artifacts": [], "mutations": [],
                             "problems": [{"code": "DEADLINE", "detail": "limits.max_total_minutes was exhausted before this gate started"}]}
            continue
        rc.drift.check(f"before gate {gate}")
        results[gate] = run_gate(rc, gd)
        sandbox.reset(rc.checkout, rc.plan.candidate_commit)       # every gate starts from the exact commit, like a fresh Actions job
        rc.drift.check(f"after gate {gate}")
    return results
