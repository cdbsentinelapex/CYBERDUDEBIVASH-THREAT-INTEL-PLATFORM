"""Workflow execution registry: curated decisions + facts derived from ``.github/workflows`` (the single source of truth for what ran).

``config/workflow_execution_registry.json`` stores only judgement (class, replacement, verification, rationale). Everything a workflow
file already says (triggers, secret NAMES, external-write targets, timeouts, reusable-workflow calls) is derived each time by
``workflow_extract`` so it cannot drift. ``validate`` is fail-closed: an unclassified workflow, an unknown vocabulary term, a replacement
claimed as implemented whose files do not exist, or a blocked entry that does not say what blocks it is a problem.

Nothing here runs a workflow, calls a network, or reads a secret value.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import workflow_extract as WX
from .util import canonical_json, sha256_bytes, strict_load

CURATED_SCHEMA = "cdb_workflow_execution_registry_curated/1"
BUILT_SCHEMA = "cdb_workflow_execution_registry/1"
CURATED_REL = "config/workflow_execution_registry.json"
WORKFLOWS_REL = ".github/workflows"
LEDGER_REL = "docs/ops/ACTIONS_MIGRATION_LEDGER.md"
FACTORY_JOBS_REL = "config/factory/jobs.json"
EXAMPLE_JOBS_GLOB = "ops/portable_pipeline/windows/*.json"

REQUIRED = ("class", "priority", "cadence", "confidence", "status", "runs_on", "paths", "verification", "note")
PRIORITIES = ("P0", "P1", "P2", "-")
SECRET_NAME = re.compile(r"^[A-Z][A-Z0-9_]*$")
# Statuses that claim something runs today: each needs real files (or an enabled factory job) behind it.
CLAIMS_EXECUTABLE = ("IMPLEMENTED", "PARTIAL", "EXISTING_LOCAL_JOB")
HOLDS_CUSTOMER_OUTPUT = ("customer_critical_periodic",)


def load_curated(repo_root: Path) -> Dict[str, Any]:
    doc = strict_load(Path(repo_root) / CURATED_REL)
    if not isinstance(doc, dict) or doc.get("schema") != CURATED_SCHEMA or not isinstance(doc.get("workflows"), dict):
        raise ValueError(f"{CURATED_REL}: schema must be {CURATED_SCHEMA} with a 'workflows' object")
    return doc


def extract_facts(repo_root: Path) -> Tuple[Dict[str, WX.WorkflowFacts], Dict[str, str]]:
    """Per-file facts; a workflow that does not parse is reported in the second return value instead of hiding the others."""
    facts: Dict[str, WX.WorkflowFacts] = {}
    errors: Dict[str, str] = {}
    for p in sorted((Path(repo_root) / WORKFLOWS_REL).glob("*.yml")):
        try:
            facts[p.name] = WX.extract(p)
        except Exception as exc:                            # noqa: BLE001  - recorded, never swallowed
            errors[p.name] = f"{type(exc).__name__}: {str(exc)[:200]}"
    return facts, errors


def factory_jobs(repo_root: Path) -> Dict[str, Dict[str, Any]]:
    """Every known local-factory job id -> {enabled, source}. The shipped registry and the (disabled) portable examples are both listed."""
    root = Path(repo_root)
    out: Dict[str, Dict[str, Any]] = {}
    sources = [root / FACTORY_JOBS_REL] + sorted(root.glob(EXAMPLE_JOBS_GLOB))
    for src in sources:
        if not src.is_file():
            continue
        try:
            doc = strict_load(src)
        except Exception:                                   # noqa: BLE001  - an unreadable example must not hide the live registry
            continue
        for job in (doc.get("jobs") if isinstance(doc, dict) else None) or []:
            if isinstance(job, dict) and isinstance(job.get("id"), str):
                out.setdefault(job["id"], {"enabled": job.get("enabled") is True, "source": str(src.relative_to(root)).replace("\\", "/")})
    return out


def ledger_entries(text: str) -> set:
    """Entry names from the first column of the migration ledger tables ('a, b' and '(note)' forms included)."""
    names = set()
    for line in text.splitlines():
        if not line.startswith("|"):
            continue
        cells = line.split("|")
        if len(cells) < 3:
            continue
        for part in cells[1].split(","):
            name = re.sub(r"\s*\(.*?\)", "", part).strip()
            if name:
                names.add(name)
    return names


def _safe_rel(rel: Any) -> bool:
    return isinstance(rel, str) and bool(rel) and not rel.startswith(("/", "\\")) and ".." not in Path(rel).parts and ":" not in rel


def validate(curated: Dict[str, Any], facts: Dict[str, WX.WorkflowFacts], errors: Dict[str, str], repo_root: Path) -> List[str]:
    root = Path(repo_root)
    vocab = curated.get("vocabulary") or {}
    entries = curated.get("workflows") or {}
    problems: List[str] = []
    for name, why in sorted(errors.items()):
        problems.append(f"{name}: workflow file does not parse ({why})")
    for name in sorted(set(facts) - set(entries)):
        problems.append(f"{name}: workflow has NO registry entry (unclassified)")
    for name in sorted(set(entries) - set(facts) - set(errors)):
        problems.append(f"{name}: registry entry has no workflow file")
    jobs = factory_jobs(root)
    ledger = ledger_entries((root / LEDGER_REL).read_text(encoding="utf-8")) if (root / LEDGER_REL).is_file() else set()
    for name, e in sorted(entries.items()):
        if not isinstance(e, dict):
            problems.append(f"{name}: entry must be an object")
            continue
        missing = [k for k in REQUIRED if k not in e]
        if missing:
            problems.append(f"{name}: missing field(s) {missing}")
            continue
        for field, allowed in (("class", vocab.get("class")), ("status", vocab.get("status")), ("runs_on", vocab.get("runs_on")),
                               ("confidence", vocab.get("confidence")), ("cadence", vocab.get("cadence"))):
            if not isinstance(allowed, dict) or e[field] not in allowed:
                problems.append(f"{name}: {field}={e[field]!r} is not in the vocabulary")
        if e["priority"] not in PRIORITIES:
            problems.append(f"{name}: priority must be one of {PRIORITIES}")
        for field in ("verification", "note"):
            if not isinstance(e[field], str) or not e[field].strip():
                problems.append(f"{name}: {field} must be a non-empty string")
        paths = e["paths"]
        if not isinstance(paths, list) or not all(_safe_rel(p) for p in paths):
            problems.append(f"{name}: paths must be a list of relative repository paths")
            paths = []
        for rel in paths:
            if not (root / rel).exists():
                problems.append(f"{name}: path does not exist: {rel}")
        status, klass = e["status"], e["class"]
        if status == "NOT_REQUIRED" and klass != "redundant_superseded":
            problems.append(f"{name}: NOT_REQUIRED is only valid for redundant_superseded workflows")
        if klass == "redundant_superseded" and status != "NOT_REQUIRED":
            problems.append(f"{name}: a redundant_superseded workflow must be NOT_REQUIRED")
        if klass in HOLDS_CUSTOMER_OUTPUT and status in ("DEFERRED", "NOT_REQUIRED"):
            problems.append(f"{name}: a customer-critical workflow cannot be {status}")
        if status == "BLOCKED_ON_OWNER" and not (isinstance(e.get("blocked_by"), list) and e["blocked_by"]
                                                 and all(isinstance(b, str) and b.strip() for b in e["blocked_by"])):
            problems.append(f"{name}: BLOCKED_ON_OWNER must name what blocks it in blocked_by")
        if status in CLAIMS_EXECUTABLE and not paths and not e.get("job"):
            problems.append(f"{name}: {status} claims an executable replacement but names no path or job")
        if status == "PARTIAL" and not (isinstance(e.get("gaps"), list) and e["gaps"]):
            problems.append(f"{name}: PARTIAL must list its gaps")
        if status == "IMPLEMENTED" and e.get("gaps"):
            problems.append(f"{name}: IMPLEMENTED cannot carry gaps")
        job = e.get("job")
        if job is not None:
            if job not in jobs:
                problems.append(f"{name}: job {job!r} is in neither {FACTORY_JOBS_REL} nor the portable example jobs")
            elif status == "EXISTING_LOCAL_JOB" and not (jobs[job]["enabled"] and jobs[job]["source"] == FACTORY_JOBS_REL):
                problems.append(f"{name}: EXISTING_LOCAL_JOB requires job {job!r} to be enabled in {FACTORY_JOBS_REL}")
        if e.get("runs_on") == "portable_pipeline" and status != "NOT_REQUIRED":
            st = e.get("stages")
            if not (isinstance(st, list) and st and all(isinstance(i, int) and not isinstance(i, bool) and 1 <= i <= 12 for i in st)):
                problems.append(f"{name}: portable_pipeline entries must list the pipeline stages (1-12) they cover")
        if "ledger" in e and e["ledger"] not in ledger:
            problems.append(f"{name}: ledger entry {e['ledger']!r} is not in {LEDGER_REL}")
    return problems


def _called_by(facts: Dict[str, WX.WorkflowFacts]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for name, f in facts.items():
        for used in f.calls:
            target = used.split("@", 1)[0].rsplit("/", 1)[-1]
            out.setdefault(target, []).append(name)
    return {k: sorted(v) for k, v in out.items()}


def build(repo_root: Path, curated: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Merged registry document. Deterministic: no timestamp, so the same repository state yields the same bytes."""
    root = Path(repo_root)
    curated = curated if curated is not None else load_curated(root)
    facts, errors = extract_facts(root)
    problems = validate(curated, facts, errors, root)
    callers = _called_by(facts)
    entries = curated["workflows"]
    rows: Dict[str, Any] = {}
    for name in sorted(set(facts) | set(entries)):
        f, e = facts.get(name), entries.get(name)
        row: Dict[str, Any] = {"curated": e}
        if f is not None:
            steps = WX.step_summary(f)
            row["derived"] = {
                "workflow_name": f.name, "sha256": f.sha256, "triggers": f.triggers, "automatic_triggers": f.automatic, "crons": f.crons,
                "credential_names": f.secrets, "variable_names": f.vars, "external_write_targets": f.writes,
                "total_job_timeout_minutes": f.total_timeout_minutes, "concurrency_group": f.concurrency_group,
                "calls_reusable_workflows": f.calls, "called_by": callers.get(name, []), "jobs": len(f.jobs), "step_summary": steps}
        rows[name] = row
    by_class: Dict[str, int] = {}
    by_status: Dict[str, int] = {}
    for e in entries.values():
        if isinstance(e, dict):
            by_class[str(e.get("class"))] = by_class.get(str(e.get("class")), 0) + 1
            by_status[str(e.get("status"))] = by_status.get(str(e.get("status")), 0) + 1
    customer = {n: e["status"] for n, e in sorted(entries.items()) if isinstance(e, dict) and e.get("class") in HOLDS_CUSTOMER_OUTPUT}
    still_automatic = sorted(n for n, f in facts.items() if f.automatic)
    ready = bool(customer) and all(s in ("IMPLEMENTED", "EXISTING_LOCAL_JOB") for s in customer.values())
    doc = {
        "schema": BUILT_SCHEMA,
        "workflow_files": len(facts),
        "workflow_set_sha256": sha256_bytes(canonical_json(sorted((n, f.sha256) for n, f in facts.items()))),
        "curated_sha256": sha256_bytes(canonical_json(entries)),
        "coverage": {"classified": len(set(facts) & set(entries)), "unclassified": sorted(set(facts) - set(entries)),
                     "orphan_entries": sorted(set(entries) - set(facts) - set(errors)), "unparsable": errors},
        "problems": problems,
        "summary": {"by_class": dict(sorted(by_class.items())), "by_status": dict(sorted(by_status.items()))},
        "customer_critical": {"statuses": customer, "all_replaced_and_tested": ready,
                              "meaning": "true only when every customer-critical workflow is IMPLEMENTED or EXISTING_LOCAL_JOB; PARTIAL, PLANNED and BLOCKED are not recovery"},
        "workflows_with_automatic_github_triggers_today": still_automatic,
        "workflows": rows,
    }
    return doc


def _cell(text: Any) -> str:
    return str(text if text not in (None, "") else "-").replace("|", "/").replace("\n", " ")


def render_matrix(doc: Dict[str, Any]) -> str:
    lines = ["# Workflow migration coverage matrix",
             "", "Generated by `python3 ops/portable_pipeline/launch.py registry --matrix-out <file>`; do not edit by hand. Source: "
             f"`{CURATED_REL}` (judgement) and `{WORKFLOWS_REL}/*.yml` (facts).", "",
             f"* workflow files: **{doc['workflow_files']}**, classified: **{doc['coverage']['classified']}**, "
             f"unclassified: **{len(doc['coverage']['unclassified'])}**, validation problems: **{len(doc['problems'])}**",
             f"* by status: {', '.join(f'{k} {v}' for k, v in doc['summary']['by_status'].items())}",
             f"* customer-critical workflows all replaced and tested: **{doc['customer_critical']['all_replaced_and_tested']}**",
             f"* workflows that still have an automatic GitHub trigger in the files today: {len(doc['workflows_with_automatic_github_triggers_today'])}"
             f" ({', '.join(doc['workflows_with_automatic_github_triggers_today']) or 'none'})", "",
             "| Workflow | Class | Pri | Automatic trigger today | Replacement | Runs on | Verification | Blocked by / gaps |",
             "|---|---|---|---|---|---|---|---|"]
    order = {"customer_critical_periodic": 0, "event_driven_business": 1, "continuous_monitoring": 2, "release_certification": 3,
             "scheduled_maintenance": 4, "redundant_superseded": 5}
    items = sorted(doc["workflows"].items(), key=lambda kv: (order.get((kv[1]["curated"] or {}).get("class"), 9), (kv[1]["curated"] or {}).get("priority", "-"), kv[0]))
    for name, row in items:
        c, d = row["curated"] or {}, row.get("derived") or {}
        extra = c.get("blocked_by") or c.get("gaps") or []
        auto = ", ".join(d.get("automatic_triggers", [])) or "none"
        lines.append(f"| `{name}` | {_cell(c.get('class'))} | {_cell(c.get('priority'))} | {_cell(auto)} | {_cell(c.get('status'))} | "
                     f"{_cell(c.get('runs_on'))} | {_cell(c.get('verification'))} | {_cell('; '.join(extra))} |")
    lines.append("")
    return "\n".join(lines)
