"""Orchestrate one certification: plan, exact-commit checkout, gates, drift checks, evidence, statement, optional signature."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import tempfile
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import attest, exitcodes, gatedef, runner, sandbox
from .policy import Policy

SCHEMA_EVIDENCE = "cdb_independent_ci_evidence/1"


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canon(obj: Any) -> bytes:
    return attest.canonical(obj)


def package_digest(package_dir: Path) -> Dict[str, Any]:
    files = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(Path(package_dir).glob("*.py"))}
    return {"files": len(files), "sha256": hashlib.sha256(_canon(files)).hexdigest()}


def toolchain(runner_repo: Path, policy: Policy) -> Dict[str, Any]:
    ci = Path(runner_repo) / "ops" / "ci"
    return {"runner_package": package_digest(Path(__file__).parent),
            "route_gates_sha256": hashlib.sha256((ci / "route_gates.py").read_bytes()).hexdigest(),
            "ci_result_sha256": hashlib.sha256((ci / "ci_result.py").read_bytes()).hexdigest(),
            "policy_sha256": hashlib.sha256(_canon(policy.raw)).hexdigest()}


def environment() -> Dict[str, Any]:
    return {"os": platform.system(), "os_release": platform.release(), "machine": platform.machine(),
            "host_id": hashlib.sha256(platform.node().encode()).hexdigest()[:16],
            "python": platform.python_version(), "node": sandbox.tool_version(["node", "--version"]),
            "git": sandbox.tool_version(["git", "--version"]), "bash": sandbox.tool_version(["bash", "--version"]),
            "cpu_count": os.cpu_count()}


def _steps_digest(gate: Dict[str, Any]) -> str:
    rows = [[j["key"], s["index"], s["name"], s["status"], s.get("exit_code"), s.get("log_sha256"), s.get("command_sha256")]
            for j in gate.get("jobs", []) for s in j["steps"]]
    return hashlib.sha256(_canon(rows)).hexdigest()


def gate_summary(g: Dict[str, Any]) -> Dict[str, Any]:
    jobs = [{"key": j["key"], "conclusion": j["conclusion"], "python": j.get("python"), "node": j.get("node"),
             "dependencies_sha256": (j.get("dependencies") or {}).get("sha256")} for j in g.get("jobs", [])]
    return {"name": g["gate"], "workflow_path": g.get("workflow_path"), "workflow_sha256": g.get("workflow_sha256"),
            "base_workflow_sha256": g.get("base_workflow_sha256"), "definition_changed": g.get("definition_changed", False),
            "status": g["status"], "counts": g.get("counts", {}), "jobs": jobs, "steps_sha256": _steps_digest(g),
            "artifacts": [{k: a[k] for k in ("path", "sha256", "size")} for a in g.get("artifacts", [])],
            "mutation_count": g.get("mutation_count", 0), "duration_s": g.get("duration_s", 0),
            "problems": [f"{p.get('code')}: {p.get('detail')}"[:300] for p in g.get("problems", [])]}


def build_statement(plan: gatedef.Plan, results: Dict[str, Dict[str, Any]], agg: Dict[str, Any], policy: Policy, runner_repo: Path,
                    evidence_sha: str, files_sha: str, now: datetime, candidate_ref: str, base_ref: str, scale: float) -> Dict[str, Any]:
    cl = _canon(plan.changed_files) if plan.changed_files is not None else b"null"
    return {
        "schema": attest.SCHEMA_STATEMENT, "purpose": "pre-merge-certification",
        "subject": {"candidate_commit": plan.candidate_commit, "candidate_tree": plan.candidate_tree, "candidate_ref": candidate_ref,
                    "target_baseline_commit": plan.base_commit, "target_baseline_tree": plan.base_tree, "base_ref": base_ref, "event": plan.event},
        "routing": {"config_source": plan.router_config_source, "config_sha256": plan.router_config_sha256, "fail_open": plan.router_fail_open,
                    "changed_file_count": None if plan.changed_files is None else len(plan.changed_files),
                    "changed_files_sha256": hashlib.sha256(cl).hexdigest(),
                    "required_gates": plan.required, "skipped_by_router": plan.skipped_by_router},
        "gates": [gate_summary(results[g]) for g in plan.required if g in results],
        "aggregate": {"verdict": agg["verdict"], "problems": agg["problems"], "caveats": agg["caveats"], "needs": agg["needs"]},
        "run": {"timeout_scale": scale, "limits": policy.raw["limits"]},
        "environment": environment(), "toolchain": toolchain(runner_repo, policy),
        "issued_at": _iso(now), "valid_until": _iso(now + timedelta(hours=float(policy.get("attestation", "validity_hours")))),
        "evidence": {"evidence_sha256": evidence_sha, "files_sha256": files_sha},
    }


def certify(*, repo: Path, runner_repo: Path, candidate: str, base: str, out: Path, policy: Policy, event: str = "pull_request",
            gates: Optional[List[str]] = None, signing_key: Optional[Path] = None, work_dir: Optional[Path] = None, keep_work: bool = False,
            clock=lambda: datetime.now(timezone.utc)) -> Dict[str, Any]:
    if os.name == "nt":
        return {"verdict": "UNSUPPORTED_HOST", "exit_code": exitcodes.UNSUPPORTED_HOST,
                "problems": ["gate scripts are bash: run on Linux, macOS or WSL2"]}
    out = Path(out)
    if out.exists() and any(out.iterdir()):
        raise gatedef.GateDefError(f"output directory {out} is not empty (evidence is never overwritten)")
    plan = gatedef.build_plan(repo, runner_repo, candidate=candidate, base=base, event=event)
    unknown = [g for g in (gates or []) if g not in plan.gate_workflows]
    if unknown:
        raise gatedef.GateDefError(f"unknown gate(s): {', '.join(unknown)}")
    only = [g for g in (gates or [])] or None
    partial = only is not None and set(only) != set(plan.required)
    out.mkdir(parents=True, exist_ok=True)
    work = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="cdb-ici-"))
    work.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    try:
        ws = work / "ws"
        sandbox.checkout(repo, plan.candidate_commit, plan.candidate_tree, ws)
        drift = runner.DriftWatch(Path(repo), {candidate: plan.candidate_commit, base: plan.base_commit})
        rc = runner.RunContext(repo=Path(repo), plan=plan, policy=policy, out=out, work=work, checkout=ws, drift=drift, started_mono=started,
                               base_env=dict(os.environ))
        results = runner.run_plan(rc, only=only)
        drift.check("end of run")
        tail = sandbox.verify_checkout(ws, plan.candidate_commit, plan.candidate_tree)
        if tail:
            drift.problems.extend(f"checkout after run: {p}" for p in tail)
        ci_result = gatedef.load_ci_result(runner_repo)
        agg = runner.aggregate(plan, results, ci_result, drift, partial=partial)
        now = clock()
        evidence = {"schema": SCHEMA_EVIDENCE, "candidate_commit": plan.candidate_commit, "target_baseline_commit": plan.base_commit,
                    "event": plan.event, "routing": plan.routing, "required_gates": plan.required,
                    "changed_files": (plan.changed_files or [])[:500], "changed_file_count": None if plan.changed_files is None else len(plan.changed_files),
                    "gates": [results[g] for g in plan.required if g in results], "aggregate": agg,
                    "environment": environment(), "toolchain": toolchain(runner_repo, policy), "generated_at": _iso(now),
                    "duration_s": round(time.monotonic() - started, 1)}
        ev_bytes = (json.dumps(evidence, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
        (out / "evidence.json").write_bytes(ev_bytes)
        statement = build_statement(plan, results, agg, policy, runner_repo, hashlib.sha256(ev_bytes).hexdigest(), attest.files_digest(out), now,
                                    candidate, base, policy.scale)
        signed = False
        if signing_key is not None:
            envelope = attest.sign(statement, attest.load_private(signing_key))
            signed = True
        else:
            envelope = {"schema": attest.SCHEMA_ENVELOPE, "payload": statement, "payload_sha256": hashlib.sha256(_canon(statement)).hexdigest(),
                        "signature": None}
        (out / "attestation.json").write_text(json.dumps(envelope, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
        sums = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(out).as_posix()}" for p in sorted(out.rglob("*"))
                if p.is_file() and p.name != "SHA256SUMS"]
        (out / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")
        return {"verdict": agg["verdict"], "exit_code": agg["exit_code"], "candidate_commit": plan.candidate_commit,
                "target_baseline_commit": plan.base_commit, "signed": signed, "out": str(out),
                "gates": {g: results[g]["status"] for g in plan.required if g in results},
                "caveats": agg["caveats"], "problems": agg["problems"], "published": False}
    finally:
        if not keep_work:
            shutil.rmtree(work, ignore_errors=True)
