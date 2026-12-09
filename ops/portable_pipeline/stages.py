"""Stages 5-8 of the portable pipeline: artifact generation, customer reports / dashboard feeds, TLP-entitlement-quality policy, integrity chain.

The publisher workflow (``sentinel-apex.yml``, job ``generate-and-sync``) is the single source of truth for WHAT those stages do. This module
does not re-implement a single step. It

1. reads the job from the workflow's git object (the exact commit being built),
2. classifies every step with ``config/portable_pipeline_stages.json`` (first matching rule wins; a step no rule covers fails the plan
   closed), automatically demoting any step that needs a non-optional secret or writes to R2/KV/git/Pages to ``PROTECTED_HANDOFF``,
3. executes the ``RUN`` steps VERBATIM through the independent step engine (``ops/independent_ci``: bash, scrubbed environment, no
   secrets, process-group timeouts, log caps) inside a sealed COPY of the workspace re-seeded from the committed state generation, and
4. writes ``cdb_stage_evidence/1`` and, when the run is complete, the staging tree that ``build-candidate`` seals.

Nothing here publishes. ``PROTECTED_HANDOFF`` steps are listed, never executed; ``POST_PUBLICATION`` steps are what ``verify-published`` and
the authority's customer verification do. Evidence is never a publication authorization (``evidence_is_publication_authorization`` is
always false). A run that cannot prove a step is NOT_VERIFIED, never a pass.

Modes: ``fresh_baseline`` (default; requires a warm committed state generation) and ``stale_baseline_observation`` (separately authorized
by the owner; runs over whatever baseline exists, labels every artifact as an observation, and can never produce a publishable candidate).
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from . import accounting as A
from . import exitcodes as X
from . import observations as O
from . import workspace as W
from .state import StateStore
from .util import atomic_write_json, canonical_json, iso, package_digest, sha256_bytes, sha256_file, strict_load, utcnow

SCHEMA_RULES = "cdb_portable_stage_rules/1"
SCHEMA_PLAN = "cdb_stage_plan/1"
SCHEMA_EVIDENCE = "cdb_stage_evidence/1"
MODE_FRESH = "fresh_baseline"
MODE_OBSERVATION = "stale_baseline_observation"
MODES = (MODE_FRESH, MODE_OBSERVATION)
RUN, PORTED, HOST, HANDOFF, POST = "RUN", "PORTED", "HOST_REPLACED", "PROTECTED_HANDOFF", "POST_PUBLICATION"
DISPOSITIONS = (RUN, PORTED, HOST, HANDOFF, POST)
REQUIRED_STAGES = (5, 6, 7, 8)
BRIDGE_INDEX_BASE = 10000          # step index of the first bridge: above every real step, so bridges never collide with a workflow step
STAGE_EXIT = {5: X.COLLECTION_BLOCKED, 6: X.COLLECTION_BLOCKED, 7: X.POLICY_VIOLATION, 8: X.INTEGRITY_FAILURE}
DEFAULT_RULES = Path(__file__).resolve().parents[2] / "config" / "portable_pipeline_stages.json"
SECRET_REF = re.compile(r"secrets\.([A-Za-z_][A-Za-z0-9_]*)")
SECRET_NAME = re.compile(r"[A-Z][A-Z0-9_]*")
VAR_REF = re.compile(r"vars\.([A-Za-z_][A-Za-z0-9_]*)")
STEP_REF = re.compile(r"steps(?:\.([A-Za-z0-9_-]+)|\[\s*['\"]([A-Za-z0-9_-]+)['\"]\s*\])")   # steps.<id> / steps['<id>'] in conditions, scripts, env
STAGE_BRACKETS = re.compile(r"steps\[")                      # bracket indexing is outside the engine's expression subset


class StageError(RuntimeError):
    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code, self.detail = code, detail


def _ici():
    """The independent step engine. Imported lazily: ``ops/`` is on sys.path through the launchers (and the tests)."""
    try:
        from independent_ci import expr, gatedef, policy, runner, sandbox      # noqa: WPS433
    except ImportError as exc:                                                    # pragma: no cover - launcher contract
        raise StageError("ENGINE_UNAVAILABLE", f"independent_ci is not importable ({exc}); run through ops/portable_pipeline/launch.py") from exc
    return expr, gatedef, policy, runner, sandbox


# --------------------------------------------------------------------------------------------------------------------- rules
@dataclass
class Rule:
    id: str
    rx: "re.Pattern[str]"
    stage: Optional[int]
    disposition: str
    why: str


@dataclass
class Rules:
    path: Path
    sha256: str
    workflow: str
    job: str
    reviewed_blob: Optional[str]
    optional_secrets: Tuple[str, ...]
    variables: Dict[str, str]
    budget_minutes: float
    rules: List[Rule]
    stages: Dict[str, str]
    bridges: Tuple[Dict[str, Any], ...] = ()      # orchestrator stages the stage run must execute itself (see config "bridges")
    secrets_absent: Tuple[str, ...] = ()          # secret NAMES a continue-on-error step may reference and always reads as empty (see config "secrets_absent_by_design")
    mandatory: Tuple[Dict[str, str], ...] = ()    # steps whose failure blocks whatever the workflow's continue-on-error says (see config "mandatory_despite_continue_on_error")


def load_rules(path: Optional[Path] = None) -> Rules:
    p = Path(path) if path else DEFAULT_RULES
    try:
        raw = p.read_bytes()
        doc = json.loads(raw.decode("utf-8"))
    except (OSError, ValueError) as exc:
        raise StageError("RULES_UNREADABLE", f"{p}: {exc}") from exc
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA_RULES:
        raise StageError("RULES_SCHEMA", f"{p}: schema must be {SCHEMA_RULES}")
    known = {"schema", "_comment", "workflow", "job", "reviewed_workflow_blob_sha256", "stages", "dispositions", "optional_secrets", "repository_variables",
             "budget_minutes", "rules", "bridges", "secrets_absent_by_design", "mandatory_despite_continue_on_error"}
    extra = set(doc) - known
    if extra:
        raise StageError("RULES_UNKNOWN_KEYS", f"{sorted(extra)}")
    rules, seen = [], set()
    for r in doc.get("rules") or []:
        if not isinstance(r, dict) or set(r) != {"id", "name_regex", "stage", "disposition", "why"}:
            raise StageError("RULE_SHAPE", f"rule needs exactly id, name_regex, stage, disposition, why: {r!r}")
        if r["id"] in seen:
            raise StageError("RULE_DUPLICATE", r["id"])
        seen.add(r["id"])
        if r["disposition"] not in DISPOSITIONS:
            raise StageError("RULE_DISPOSITION", f"{r['id']}: {r['disposition']!r}")
        if r["disposition"] == RUN and r["stage"] not in REQUIRED_STAGES:
            raise StageError("RULE_STAGE", f"{r['id']}: a RUN rule must carry stage 5, 6, 7 or 8")
        try:
            rx = re.compile(r["name_regex"])
        except re.error as exc:
            raise StageError("RULE_REGEX", f"{r['id']}: {exc}") from exc
        rules.append(Rule(r["id"], rx, r["stage"], r["disposition"], str(r["why"])))
    if not rules:
        raise StageError("RULES_EMPTY", "no rules")
    budget = float(doc.get("budget_minutes") or 0)
    if budget <= 0:
        raise StageError("RULES_BUDGET", "budget_minutes must be > 0")
    variables = {str(k): str(v) for k, v in (doc.get("repository_variables") or {}).items()}
    absent = doc.get("secrets_absent_by_design") or []
    if not isinstance(absent, list) or any(not isinstance(n, str) or not SECRET_NAME.fullmatch(n) for n in absent) or len(set(absent)) != len(absent):
        raise StageError("RULES_SECRETS_ABSENT", "secrets_absent_by_design must be a list of distinct secret names (A-Z, 0-9, _)")
    both = sorted(set(absent) & set(doc.get("optional_secrets") or ()))
    if both:
        raise StageError("RULES_SECRETS_ABSENT", f"{both} are both optional (value supplied) and absent by design")
    bridges = []
    for b in doc.get("bridges") or []:
        if not isinstance(b, dict) or set(b) != {"id", "after_regex", "name", "stage", "timeout_minutes", "run", "why"}:
            raise StageError("BRIDGE_SHAPE", f"bridge needs exactly id, after_regex, name, stage, timeout_minutes, run, why: {b!r}")
        if b["id"] in seen:
            raise StageError("BRIDGE_DUPLICATE", str(b["id"]))
        seen.add(b["id"])
        if b["stage"] not in REQUIRED_STAGES:
            raise StageError("BRIDGE_STAGE", f"{b['id']}: a bridge must carry stage 5, 6, 7 or 8")
        if not isinstance(b["run"], str) or not b["run"].strip() or SECRET_REF.search(b["run"]):
            raise StageError("BRIDGE_RUN", f"{b['id']}: run must be a non-empty command that references no secret")
        if not isinstance(b["timeout_minutes"], (int, float)) or not 0 < b["timeout_minutes"] <= 120:
            raise StageError("BRIDGE_TIMEOUT", f"{b['id']}: timeout_minutes must be in (0, 120]")
        try:
            re.compile(b["after_regex"])
        except re.error as exc:
            raise StageError("BRIDGE_REGEX", f"{b['id']}: {exc}") from exc
        bridges.append(dict(b))
    mandatory, mseen = [], set()
    for m in doc.get("mandatory_despite_continue_on_error") or []:
        if not isinstance(m, dict) or set(m) != {"id", "name_regex", "class", "why"}:
            raise StageError("MANDATORY_SHAPE", f"a mandatory entry needs exactly id, name_regex, class, why: {m!r}")
        if not isinstance(m["id"], str) or not m["id"] or m["id"] in mseen:
            raise StageError("MANDATORY_DUPLICATE", f"{m.get('id')!r}")
        mseen.add(m["id"])
        if m["class"] not in A.MANDATORY_CLASSES:
            raise StageError("MANDATORY_CLASS", f"{m['id']}: class must be one of {A.MANDATORY_CLASSES}")
        if not isinstance(m["why"], str) or len(m["why"].strip()) < 20:
            raise StageError("MANDATORY_WHY", f"{m['id']}: why must cite the source-level reason this failure blocks (at least 20 characters)")
        try:
            re.compile(m["name_regex"])
        except (re.error, TypeError) as exc:
            raise StageError("MANDATORY_REGEX", f"{m['id']}: {exc}") from exc
        mandatory.append({k: str(m[k]) for k in ("id", "name_regex", "class", "why")})
    return Rules(p, sha256_bytes(raw), str(doc.get("workflow") or ""), str(doc.get("job") or ""), doc.get("reviewed_workflow_blob_sha256"),
                 tuple(doc.get("optional_secrets") or ()), variables, budget, rules, {str(k): str(v) for k, v in (doc.get("stages") or {}).items()},
                 tuple(bridges), tuple(absent), tuple(mandatory))


# --------------------------------------------------------------------------------------------------------------------- plan
@dataclass
class PlannedStep:
    index: int
    name: str
    stage: Optional[int]
    disposition: str
    rule: str
    reasons: List[str] = field(default_factory=list)
    secrets: List[str] = field(default_factory=list)
    writes: List[str] = field(default_factory=list)
    command_sha256: str = ""
    continue_on_error: bool = False

    def as_dict(self) -> Dict[str, Any]:
        return {"index": self.index, "name": self.name, "stage": self.stage, "disposition": self.disposition, "rule": self.rule,
                "reasons": self.reasons, "secrets": self.secrets, "writes": self.writes, "command_sha256": self.command_sha256,
                "continue_on_error": self.continue_on_error}


@dataclass
class StagePlan:
    workflow: str
    commit: str
    workflow_sha256: str
    rules: Rules
    steps: List[PlannedStep]
    job: Any                                   # independent_ci.gatedef.JobDef: RUN steps only, secret-bearing env removed
    gate: Any                                  # independent_ci.gatedef.GateDef
    withheld_env: List[Dict[str, str]]
    errors: List[Dict[str, str]]
    warnings: List[Dict[str, str]]
    seed_steps: Dict[str, Dict[str, Any]] = field(default_factory=dict)   # step id -> context for steps the host/ported commands already satisfied
    mandatory: Dict[int, Dict[str, str]] = field(default_factory=dict)    # step index -> {rule, class, why}: RUN steps whose failure blocks despite continue-on-error

    def doc(self) -> Dict[str, Any]:
        counts: Dict[str, int] = {}
        by_stage: Dict[str, Dict[str, int]] = {}
        for s in self.steps:
            counts[s.disposition] = counts.get(s.disposition, 0) + 1
            if s.stage is not None:
                by_stage.setdefault(str(s.stage), {})
                by_stage[str(s.stage)][s.disposition] = by_stage[str(s.stage)].get(s.disposition, 0) + 1
        body = {
            "schema": SCHEMA_PLAN, "workflow": self.workflow, "workflow_commit": self.commit, "workflow_sha256": self.workflow_sha256,
            "rules_sha256": self.rules.sha256, "job": self.rules.job,
            "reviewed_workflow_blob_sha256": self.rules.reviewed_blob, "review_current": self.rules.reviewed_blob == self.workflow_sha256,
            "ok": not self.errors, "errors": self.errors, "warnings": self.warnings, "counts": counts, "stages": by_stage,
            "withheld_job_env": self.withheld_env, "steps": [s.as_dict() for s in self.steps],
            "assumed_outcomes": sorted(self.seed_steps), "secrets_absent_by_design": list(self.rules.secrets_absent),
            "mandatory_steps": [{"index": i, **m} for i, m in sorted(self.mandatory.items())],
        }
        body["plan_sha256"] = sha256_bytes(canonical_json(body))
        return body


def _secret_names(step: Any) -> List[str]:
    text = "\n".join([step.run or "", *[str(v) for v in step.env.values()], *[str(v) for v in step.with_.values()]])
    return sorted(set(SECRET_REF.findall(text)))


def build_plan(repo: Path, commit: str, rules: Rules) -> StagePlan:
    """Classify the publisher job at ``commit``. Pure: reads git objects only."""
    expr, gatedef, _policy, _runner, _sandbox = _ici()
    from .workflow_extract import detect_writes
    sha, _tree = gatedef.resolve_commit(Path(repo), commit)
    raw = gatedef.show(Path(repo), sha, rules.workflow)
    if raw is None:
        raise StageError("WORKFLOW_MISSING", f"{rules.workflow} does not exist at {sha[:12]}")
    gd = gatedef.parse_workflow("publisher", rules.workflow, raw, None)
    job = next((j for j in gd.jobs if j.key == rules.job), None)
    if job is None:
        raise StageError("JOB_MISSING", f"job {rules.job!r} not found in {rules.workflow}")
    errors: List[Dict[str, str]] = []
    warnings: List[Dict[str, str]] = []
    planned: List[PlannedStep] = []
    run_steps = []
    for st in job.steps:
        rule = next((r for r in rules.rules if r.rx.search(st.name or "")), None)
        if rule is None:
            planned.append(PlannedStep(st.index, st.name, None, "UNCLASSIFIED", "", ["no rule matches this step name"]))
            errors.append({"code": "UNCLASSIFIED_STEP", "detail": f"step {st.index} {st.name!r} matches no rule in {rules.path.name}"})
            continue
        ps = PlannedStep(st.index, st.name, rule.stage, rule.disposition, rule.id, [rule.why] if rule.disposition != RUN else [],
                         secrets=_secret_names(st), writes=detect_writes(st.run or ""), command_sha256=sha256_bytes((st.run or "").encode("utf-8")),
                         continue_on_error=bool(st.continue_on_error))
        if rule.disposition == RUN:
            # A name absent by design is satisfied with the empty string ONLY for a continue-on-error step (an enricher/collector documented to run
            # unauthenticated). A hard gate that expects a credential must never silently run without it: it stays with the protected authority.
            satisfied = set(rules.optional_secrets) | (set(rules.secrets_absent) if st.continue_on_error else set())
            need = [n for n in ps.secrets if n not in satisfied]
            absent_used = [n for n in ps.secrets if n in rules.secrets_absent and st.continue_on_error]
            if st.kind != "run":
                ps.disposition, ps.reasons = HANDOFF, [f"step kind {st.kind!r} ({st.uses or st.reason}) has no verbatim-execution equivalent"]
            elif need:
                ps.disposition, ps.reasons = HANDOFF, [f"NEEDS_SECRETS:{','.join(need)} (never held by the independent pipeline)"]
            elif ps.writes:
                ps.disposition, ps.reasons = HANDOFF, [f"WRITES_EXTERNAL:{','.join(ps.writes)}"]
            else:
                if absent_used:
                    ps.reasons = [f"SECRETS_ABSENT_BY_DESIGN:{','.join(absent_used)} (reads as empty; the step runs unauthenticated)"]
                run_steps.append(st)
        planned.append(ps)

    # Bridges: orchestrator stages that the PORTED ``ingest`` does not cover but later steps depend on (the feed sync and the report stage of
    # scripts/run_pipeline.py). Each is a real RUN step placed immediately after its anchor, so the original order of the job is preserved, and it calls the
    # orchestrator's own function (ops/portable_pipeline/orchestrator_bridge.py) - nothing is re-implemented.
    for n, b in enumerate(rules.bridges):
        rx = re.compile(b["after_regex"])
        anchor = next((st for st in job.steps if rx.search(st.name or "")), None)
        if anchor is None:
            errors.append({"code": "BRIDGE_ANCHOR_MISSING", "detail": f"bridge {b['id']}: no step matches {b['after_regex']!r}"})
            continue
        bstep = gatedef.StepDef(index=BRIDGE_INDEX_BASE + n, name=b["name"], kind="run", run=b["run"], timeout_minutes=float(b["timeout_minutes"]))
        writes = detect_writes(bstep.run)
        if writes or _secret_names(bstep):
            errors.append({"code": "BRIDGE_UNSAFE", "detail": f"bridge {b['id']} writes {writes} / needs {_secret_names(bstep)}"})
            continue
        pb = PlannedStep(bstep.index, bstep.name, b["stage"], RUN, b["id"], [f"BRIDGE after step {anchor.index}: {b['why']}"],
                         command_sha256=sha256_bytes(bstep.run.encode("utf-8")))
        planned.insert(next((i for i, x in enumerate(planned) if x.index > anchor.index and x.index < BRIDGE_INDEX_BASE), len(planned)), pb)
        run_steps.insert(next((i for i, x in enumerate(run_steps) if x.index > anchor.index and x.index < BRIDGE_INDEX_BASE), len(run_steps)), bstep)

    # A RUN step whose condition, script or env reads the outcome of a step this pipeline never executes (protected handoff / post-publication) cannot be
    # evaluated: the engine would see an unknown step and silently SKIP a gate (or fail a script that compares the empty outcome). Such a step belongs to the
    # protected phase together with the step it depends on. Steps the host or a ported command already satisfied (sealed workspace, disk budget, committed
    # ingest) are given the outcome ``success`` explicitly and recorded as ``assumed_outcomes`` in the plan and the evidence.
    by_id = {st.id: st for st in job.steps if st.id}
    pmap = {ps.index: ps for ps in planned}
    changed = True
    while changed:
        changed = False
        for st in job.steps:
            ps = pmap[st.index]
            if ps.disposition != RUN:
                continue
            text = "\n".join([str(st.if_expr or ""), st.run or "", *[str(v) for v in st.env.values()], *[str(v) for v in st.with_.values()]])
            for a, b in STEP_REF.findall(text):
                dep = by_id.get(a or b)
                if dep is None or dep.index == st.index:
                    continue
                dd = pmap[dep.index].disposition
                if dd in (HANDOFF, POST):
                    ps.disposition = HANDOFF
                    ps.reasons = [f"DEPENDS_ON_OUTCOME_OF:{dep.id} (step {dep.index}, {dd}): the independent pipeline never executes it, so this step cannot be evaluated here"]
                    changed = True
                    break
    run_steps = [st for st in run_steps if pmap[st.index].disposition == RUN]
    seed_steps = {st.id: {"outputs": {}, "outcome": "success", "conclusion": "success"} for st in job.steps if st.id and pmap[st.index].disposition in (HOST, PORTED)}

    # Job-level env: secrets and anything the engine cannot evaluate are withheld (least privilege), and recorded by NAME.
    granted = {n: "" for n in (*rules.optional_secrets, *rules.secrets_absent)}   # readable by NAME; optional ones get a value at run time, absent ones never do
    ctx0 = expr.Context(github={"workspace": "/workspace", "run_id": "0", "event": {"inputs": {}}}, variables=dict(rules.variables), secrets=granted)
    withheld: List[Dict[str, str]] = []
    env: Dict[str, str] = {}
    for k, v in job.env.items():
        if any(n not in rules.optional_secrets for n in SECRET_REF.findall(str(v))):
            withheld.append({"name": k, "reason": "secret"})
            continue
        try:
            env[k] = str(v)
            expr.substitute(str(v), ctx0)
        except expr.UnsupportedExpression as exc:
            env.pop(k, None)
            withheld.append({"name": k, "reason": f"unsupported expression: {str(exc)[:60]}"})
    # Steps whose own expressions the engine cannot evaluate would end NOT_VERIFIED at run time: say so now.
    ctx_probe = expr.Context(github=ctx0.roots["github"], env=env, variables=dict(rules.variables), steps={}, secrets=granted)
    for st in run_steps:
        try:
            expr.substitute(st.run, ctx_probe)
            for v in st.env.values():
                expr.substitute(str(v), ctx_probe)
            if st.if_expr is not None:
                expr.condition(st.if_expr, ctx_probe)
        except expr.UnsupportedExpression as exc:
            warnings.append({"code": "STEP_EXPRESSION_UNSUPPORTED", "detail": f"step {st.index} {st.name!r}: {str(exc)[:100]} (it will be NOT_VERIFIED, not passed)"})
        if STAGE_BRACKETS.search(st.run or ""):
            warnings.append({"code": "STEP_BRACKET_LOOKUP", "detail": f"step {st.index} {st.name!r} indexes steps[...]"})
    present = {p.stage for p in planned if p.disposition == RUN}
    for stage in REQUIRED_STAGES:
        if stage not in present:
            errors.append({"code": "STAGE_EMPTY", "detail": f"stage {stage} has no executable step after classification"})
    used = {p.rule for p in planned}
    for r in rules.rules:
        if r.id not in used:
            warnings.append({"code": "RULE_UNUSED", "detail": f"rule {r.id} matched no step (stale rule?)"})
    mandatory = A.mandatory_map(planned, rules.mandatory)
    for m in rules.mandatory:
        hits = [p for p in planned if re.search(m["name_regex"], p.name or "")]
        if not hits:
            warnings.append({"code": "MANDATORY_RULE_UNUSED", "detail": f"mandatory rule {m['id']} matched no step (stale rule?)"})
        for p in hits:
            if p.disposition != RUN:
                warnings.append({"code": "MANDATORY_STEP_NOT_EXECUTED",
                                 "detail": f"mandatory rule {m['id']} matches step {p.index} {p.name!r}, which is {p.disposition} here, so its failure cannot be observed by this run"})

    jobx = gatedef.JobDef(key=job.key, name=job.name, needs=[], if_expr=None, timeout_minutes=float(job.timeout_minutes), env=env,
                          working_directory=job.working_directory, shell=job.shell, steps=run_steps, declared_python=job.declared_python,
                          declared_node=job.declared_node, uses_secrets=False, unsupported_reason=job.unsupported_reason)
    return StagePlan(rules.workflow, sha, gatedef.sha256(raw), rules, planned, jobx, gd, withheld, errors, warnings, seed_steps, mandatory)


# --------------------------------------------------------------------------------------------------------------------- execution
def _copy_workspace(src: Path, dst: Path) -> None:
    if dst.exists():
        shutil.rmtree(dst)
    shutil.copytree(src, dst, symlinks=True, ignore=shutil.ignore_patterns(W.SEAL_NAME, "__pycache__", ".git"))


def staging_listing_sha256(root: Path) -> str:
    """Hash of the staged tree (relative path + file sha256, sorted): binds a candidate's payload to the stage evidence that produced it."""
    rows = [[p.relative_to(root).as_posix(), sha256_file(p)] for p in sorted(Path(root).rglob("*")) if p.is_file()]
    return sha256_bytes(canonical_json(rows))


def _exit_for(status: str, steps: List[Dict[str, Any]], mode: str) -> int:
    if status == "COMPLETE":
        return X.OK if mode == MODE_FRESH else X.PREPARED_NOT_PUBLISHED
    # a mandatory failure blocks even when the engine recorded PASSED (the workflow wrapper swallowed the exit code and only an ::error:: annotation shows it)
    failed = [s for s in steps if s.get("outcome_class") == A.MANDATORY_FAILURE or (s["status"] == "FAILED" and not s.get("continue_on_error"))]
    if failed:
        return STAGE_EXIT.get(failed[0].get("stage") or 5, X.COLLECTION_BLOCKED)
    if any(s["status"] == "TIMEOUT" for s in steps):
        return X.TIMEOUT
    return X.COLLECTION_BLOCKED


def run_stages(plan: StagePlan, workspace: Path, out: Path, *, state_dir: Optional[Path], slot: str, mode: str = MODE_FRESH,
               authorization_ref: Optional[str] = None, authorization_file: Optional[Path] = None, timeout_scale: float = 1.0,
               budget_minutes: Optional[float] = None, clock=utcnow, stage_venv: Optional[Path] = None,
               runtime: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Execute the RUN steps of ``plan`` in a sealed copy of ``workspace``. Returns the evidence document (also written to ``out``).

    ``stage_venv``: an operator-provisioned isolated environment (see ``stage_venv.py``) whose ``bin`` goes first on the steps' PATH; ``runtime``: the
    readiness report the caller obtained for the SAME environment, recorded verbatim in the evidence."""
    expr, gatedef, policy_mod, runner, sandbox = _ici()
    from . import runtime_deps as RD
    if mode not in MODES:
        raise StageError("MODE", f"mode must be one of {MODES}")
    if plan.errors:
        raise StageError("PLAN_NOT_OK", f"{len(plan.errors)} classification error(s): {[e['code'] for e in plan.errors]}")
    auth: Optional[Dict[str, Any]] = None
    if mode == MODE_OBSERVATION:
        if not authorization_ref or len(authorization_ref.strip()) < 8:
            raise StageError("OBSERVATION_UNAUTHORIZED", "stale-baseline observation needs --authorization-ref (the owner's separate authorization)")
        auth = {"ref": authorization_ref.strip(), "file_sha256": sha256_file(authorization_file) if authorization_file else None}
    elif authorization_ref:
        raise StageError("MODE", "--authorization-ref is only meaningful for stale-baseline observation")
    ws = W.resolve(Path(workspace))
    seal = W.verify(ws)
    if not seal["ok"]:
        raise StageError(seal["reason"], "workspace no longer matches its seal")
    if not seal.get("synthetic") and seal.get("commit") != plan.commit:
        raise StageError("PLAN_WORKSPACE_MISMATCH", f"the plan was built from {plan.commit[:12]} but the workspace is {str(seal.get('commit'))[:12]}")
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    work = out / "work"
    run_ws = work / "workspace"
    _copy_workspace(ws, run_ws)

    state: Dict[str, Any] = {"generation": None, "source": "workspace_export", "files": {}}
    if state_dir is not None and (Path(state_dir) / "state" / "current.json").is_file():
        seeded = StateStore(Path(state_dir) / "state").seed_workspace(run_ws, None)
        state = {"generation": seeded["generation"], "source": "state_store", "cold": seeded["cold"],
                 "files": {k: {"present": v["present"], "sha256": v.get("sha256")} for k, v in seeded["files"].items()}}
        if seeded["cold"]:
            raise StageError("COLD_STATE", "the committed state generation holds no manifest")
    elif mode == MODE_FRESH:
        raise StageError("NO_STATE_GENERATION", "fresh_baseline needs the committed state generation produced by `ingest` (--state-dir)")
    else:
        state["files"] = {rel: {"present": (run_ws / rel).is_file(), "sha256": sha256_file(run_ws / rel) if (run_ws / rel).is_file() else None}
                          for rel in ("data/stix/feed_manifest.json", "data/processed_intel.json")}

    pol = policy_mod.load(None)
    pol.raw["limits"]["timeout_scale"] = max(1.0, min(3.0, float(timeout_scale)))
    budget = float(budget_minutes if budget_minutes is not None else plan.rules.budget_minutes)
    pol.raw["limits"]["max_total_minutes"] = budget
    secret_env = {n: os.environ[n] for n in plan.rules.optional_secrets if os.environ.get(n)}
    commit, tree = seal["commit"], seal["tree"]
    gplan = gatedef.Plan(event="schedule", candidate_commit=commit, candidate_tree=tree, base_commit=commit, base_tree=tree, changed_files=None,
                         routing={}, router_fail_open=False, router_config_source="n/a", router_config_sha256="", gate_workflows={})
    rc = runner.RunContext(repo=run_ws, plan=gplan, policy=pol, out=out, work=work / "scratch", checkout=run_ws,
                           drift=runner.DriftWatch(run_ws, {}), started_mono=time.monotonic(), base_env=RD.stage_base_env(stage_venv), use_venv=False,
                           secret_env=secret_env, variables=dict(plan.rules.variables), granted_secret_names=(*plan.rules.optional_secrets, *plan.rules.secrets_absent))
    gate_env = {k: expr.substitute(v, expr.Context(github={"workspace": str(run_ws), "run_id": str(int(commit[:8], 16))}, variables=dict(plan.rules.variables)))
                for k, v in plan.gate.env.items() if not SECRET_REF.search(str(v))}
    started = iso(clock())
    t0 = time.monotonic()
    jr = runner.run_job(rc, plan.gate, plan.job, {}, gate_env, seed_steps=plan.seed_steps)
    by_index = {s["index"]: s for s in jr["steps"]}

    steps: List[Dict[str, Any]] = []
    for ps in plan.steps:
        rec = by_index.get(ps.index)
        base = {"index": ps.index, "name": ps.name, "stage": ps.stage, "disposition": ps.disposition, "rule": ps.rule,
                "continue_on_error": ps.continue_on_error}
        if ps.disposition == RUN and rec is not None:
            keep = ("status", "exit_code", "duration_s", "reason", "log", "log_sha256", "log_bytes", "redactions", "command_sha256")
            base.update({k: rec.get(k) for k in keep if k in rec})
            base["error_annotations"] = 0
            if base.get("log"):
                try:                                    # a step that printed ``::error::`` has reported a failure whatever its exit code says (P0-F)
                    base["error_annotations"] = A.count_error_annotations((out / str(base["log"])).read_bytes())
                except OSError:
                    base["error_annotations"] = 0
        elif ps.disposition == RUN:
            base.update(status="NOT_RUN", reason="the job stopped before this step")
        else:
            base.update(status="NOT_EXECUTED", reason="; ".join(ps.reasons), secrets=ps.secrets, writes=ps.writes)
        steps.append(base)
    plan_dispositions: Dict[str, int] = {}
    for ps in plan.steps:
        plan_dispositions[ps.disposition] = plan_dispositions.get(ps.disposition, 0) + 1
    acct = A.account(steps, plan.mandatory, REQUIRED_STAGES, plan_dispositions)
    for rec in steps:                                   # every step carries its outcome class; a mandatory one also says why it is mandatory
        rec["outcome_class"] = A.classify(rec, plan.mandatory.get(rec["index"]))
        if rec["index"] in plan.mandatory:
            rec["mandatory"] = dict(plan.mandatory[rec["index"]])
    ran = [s for s in steps if s["disposition"] == RUN]
    failed = [s for s in ran if s["status"] == "FAILED" and not s["continue_on_error"]]
    uncertain = [s for s in ran if s["status"] in ("TIMEOUT", "UNSUPPORTED", "ERROR", "LOG_LIMIT", "NOT_RUN")]
    problems = [dict(p) for p in jr["problems"]]
    for m in acct["mandatory_failures"]:
        problems.append({"code": "MANDATORY_STEP_FAILED", "detail": f"step {m['index']} {m['name']!r} [{m['mandatory']['class']}]: {m['mandatory']['why']}"})
    for m in acct["mandatory_unproven"]:
        problems.append({"code": "MANDATORY_STEP_NOT_PROVEN", "detail": f"step {m['index']} {m['name']!r} [{m['mandatory']['class']}] ended {m['outcome_class']} ({m['status']}), so its gate was not established"})
    if not acct["reconciles"]:
        problems.append({"code": "ACCOUNTING_DOES_NOT_RECONCILE", "detail": ", ".join(c["check"] for c in acct["reconciliation"] if not c["ok"])})
    dist = run_ws / "dist"
    if failed or acct["mandatory_failures"]:
        status = "FAILED"
    elif uncertain or problems or acct["unexecuted_stages"] or jr["conclusion"] != "success":
        status = "NOT_VERIFIED"
        for st in acct["unexecuted_stages"]:
            problems.append({"code": "STAGE_NOT_PROVEN", "detail": f"no step of stage {st} ran to a passing result"})
    elif not dist.is_dir() or not any(dist.rglob("*")):
        status = "NOT_VERIFIED"
        problems.append({"code": "DIST_MISSING", "detail": "every step passed but no dist/ artifact exists to stage"})
    else:
        status = "COMPLETE"
    staging: Optional[Path] = None
    if status == "COMPLETE" or (mode == MODE_OBSERVATION and dist.is_dir()):
        staging = out / "staging"
        if staging.exists():
            shutil.rmtree(staging)
        shutil.copytree(dist, staging, symlinks=False)
    code = _exit_for(status, steps, mode)
    obs = O.observe(run_ws, clock())                      # P0-I, additive and read-only: the inputs the gates judged, before the workspace is discarded
    ev: Dict[str, Any] = {
        "schema": SCHEMA_EVIDENCE, "mode": mode, "slot": slot, "status": status, "exit_code": code, "exit_name": X.NAMES.get(code, "UNKNOWN"),
        "started_at": started, "finished_at": iso(clock()), "duration_s": round(time.monotonic() - t0, 2), "budget_minutes": budget,
        "orchestrator": {"version": __version__, **package_digest(Path(__file__).parent)},
        "workspace": {"commit": commit, "tree": tree, "listing_sha256": seal.get("listing_sha256"), "synthetic": bool(seal.get("synthetic"))},
        "state": state, "plan": {"plan_sha256": plan.doc()["plan_sha256"], "workflow_sha256": plan.workflow_sha256, "rules_sha256": plan.rules.sha256,
                                  "workflow_commit": plan.commit},
        "observation_authorization": auth, "secrets_granted_by_name": sorted(secret_env), "job_env_withheld": plan.withheld_env,
        "assumed_outcomes": sorted(plan.seed_steps), "secrets_absent_by_design": list(plan.rules.secrets_absent),
        "toolchain": {"python": jr.get("python"), "node": jr.get("node"), "platform": sys.platform},
        "runtime": runtime,
        "dependencies": jr.get("dependencies"), "problems": problems, "warnings": plan.warnings,
        "counts": {"run": len(ran), "passed": sum(1 for s in ran if s["status"] == "PASSED"), "failed": len(failed), "uncertain": len(uncertain),
                   "handoff": sum(1 for s in steps if s["disposition"] == HANDOFF), "post_publication": sum(1 for s in steps if s["disposition"] == POST),
                   "ported": sum(1 for s in steps if s["disposition"] == PORTED), "host_replaced": sum(1 for s in steps if s["disposition"] == HOST),
                   # P0-F, additive: the keys above keep their meaning (``failed`` is still the non-continue-on-error failures); these account for the rest
                   "degraded": acct["classes"][A.OPTIONAL_DEGRADED], "approved_skip": acct["classes"][A.APPROVED_SKIP], "mandatory_failed": acct["classes"][A.MANDATORY_FAILURE],
                   "unexecuted": acct["classes"][A.UNEXECUTED], "not_verified": acct["classes"][A.NOT_VERIFIED], "counts_reconcile": acct["reconciles"]},
        "accounting": acct,
        "observations": obs,
        "steps": steps,
        "protected_handoff": [{"index": s["index"], "name": s["name"], "reason": s["reason"], "secrets": s.get("secrets", []), "writes": s.get("writes", [])}
                              for s in steps if s["disposition"] == HANDOFF],
        "post_publication": [{"index": s["index"], "name": s["name"]} for s in steps if s["disposition"] == POST],
        "staging": {"path": str(staging) if staging else None, "mode": mode, "files": sum(1 for p in staging.rglob("*") if p.is_file()) if staging else 0,
                    "listing_sha256": staging_listing_sha256(staging) if staging else None},
        "publishable_by_this_evidence": False, "evidence_is_publication_authorization": False, "published": False,
    }
    atomic_write_json(out / "stage-evidence.json", ev)
    ev["evidence_path"] = str(out / "stage-evidence.json")
    ev["evidence_sha256"] = sha256_file(out / "stage-evidence.json")
    if work.exists():
        shutil.rmtree(work, ignore_errors=True)
    return ev


# --------------------------------------------------------------------------------------------------------------------- candidate binding
def check_evidence(path: Path, *, slot: str, workspace_commit: str) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """Reasons (empty = acceptable) why ``path`` cannot back a candidate for ``slot`` built from ``workspace_commit``."""
    try:
        ev = strict_load(Path(path))
    except (OSError, ValueError) as exc:
        return None, [f"STAGE_EVIDENCE_UNREADABLE:{type(exc).__name__}"]
    why: List[str] = []
    if ev.get("schema") != SCHEMA_EVIDENCE:
        why.append("STAGE_EVIDENCE_SCHEMA")
    if ev.get("slot") != slot:
        why.append("STAGE_EVIDENCE_SLOT")
    if (ev.get("workspace") or {}).get("commit") != workspace_commit:
        why.append("STAGE_EVIDENCE_WORKSPACE_COMMIT")
    if ev.get("status") != "COMPLETE":
        why.append(f"STAGE_EVIDENCE_{ev.get('status') or 'UNKNOWN'}")
    if ev.get("mode") not in MODES:
        why.append("STAGE_EVIDENCE_MODE")
    if ev.get("published") or ev.get("evidence_is_publication_authorization"):
        why.append("STAGE_EVIDENCE_CLAIMS_PUBLICATION")
    acct = ev.get("accounting")
    if not isinstance(acct, dict) or acct.get("schema") != A.SCHEMA:
        why.append("STAGE_EVIDENCE_NO_ACCOUNTING")          # produced before failure accounting existed: it may hide failed continue-on-error steps
    else:
        if not acct.get("reconciles"):
            why.append("STAGE_EVIDENCE_COUNTS_DO_NOT_RECONCILE")
        if acct.get("mandatory_failures") or acct.get("mandatory_unproven"):
            why.append("STAGE_EVIDENCE_MANDATORY_STEP")
    return ev, why
