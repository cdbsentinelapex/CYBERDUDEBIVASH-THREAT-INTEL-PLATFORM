"""Derive portable facts from GitHub Actions workflow definitions (the single source of truth for what ran).

Nothing here executes a workflow. It parses ``.github/workflows/*.yml`` and answers, per workflow and per step:
what triggered it, which secret NAMES it needs, what it writes outside the repository, and whether the step is a plain
command list (portable: argv, no shell) or needs a human port (shell control flow, heredocs, GitHub context).

Secret VALUES never appear in a workflow file; only names are recorded. The parser is deliberately strict: anything it
cannot translate with certainty is reported as ``needs_port`` with a reason, never guessed.
"""
from __future__ import annotations

import hashlib
import re
import shlex
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

AUTOMATIC = ("push", "pull_request", "schedule", "workflow_run", "repository_dispatch", "release")
IGNORABLE_ACTIONS = ("actions/checkout", "actions/setup-python", "actions/setup-node", "actions/cache")
PY = ("python", "python3", "py")

SECRET_REF = re.compile(r"\$\{\{\s*secrets\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
VAR_REF = re.compile(r"\$\{\{\s*vars\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
EXPR = re.compile(r"\$\{\{.*?\}\}", re.S)
ENV_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")

# Writes outside the repository tree, detected from command text. Order is irrelevant; every match is reported.
WRITE_PATTERNS: Tuple[Tuple[str, str], ...] = (
    ("r2", r"r2_upload|r2_state_sync\.py\s+--upload|r2_resync|aws\s+s3|wrangler\s+r2|backup_r2|backup_kv_to_r2|r2_lifecycle"),
    ("kv", r"bust_kv_cache|wrangler\s+kv|kv\s+put|cache/bust"),
    ("git_push", r"git\s+push|safe_git_commit|git\s+commit"),
    ("pages_deploy", r"github-pages-deploy-action|peaceiris/actions-gh-pages"),
    ("cloudflare_deploy", r"wrangler\s+(?:deploy|publish|pages)|cloudflare/wrangler-action"),
    ("telegram", r"telegram|api\.telegram\.org"),
    ("blogger", r"blogger|BLOG_ID|REFRESH_TOKEN"),
    ("email", r"sendgrid|SENDGRID"),
    ("gumroad", r"gumroad"),
    ("http_post", r"curl[^\n]*-X\s+(?:POST|PUT|PATCH|DELETE)"),
    ("workflow_dispatch", r"gh\s+workflow\s+run|gh\s+api[^\n]*dispatches|createWorkflowDispatch"),
)


@dataclass
class Command:
    argv: List[str]
    soft: bool = False          # failure does not fail the step in the original workflow (|| true, set +e, | tail)
    soft_reason: str = ""


@dataclass
class StepFacts:
    index: int
    name: str
    kind: str                   # commands | github_action | ignored | needs_port
    reason: str = ""            # why needs_port / ignored
    uses: str = ""
    commands: List[Command] = field(default_factory=list)
    secrets: List[str] = field(default_factory=list)
    env_static: Dict[str, str] = field(default_factory=dict)
    if_expr: str = ""
    continue_on_error: bool = False
    timeout_minutes: Optional[float] = None
    writes: List[str] = field(default_factory=list)
    run_sha256: str = ""
    stage_id: str = ""          # the "STAGE x.y" token from the step name, when present
    extraction: str = ""        # strict | lenient | ""   (lenient = primary commands recovered from shell scaffolding)
    review_required: bool = False   # body holds gate logic (exit 1) or inline python that a human must confirm
    scaffold_notes: List[str] = field(default_factory=list)


@dataclass
class JobFacts:
    id: str
    name: str
    timeout_minutes: Optional[float]
    needs: List[str]
    if_expr: str
    reusable: str
    steps: List[StepFacts]
    env_static: Dict[str, str] = field(default_factory=dict)   # job + workflow level env without expressions
    secrets: List[str] = field(default_factory=list)           # secret NAMES referenced at job/workflow env level


@dataclass
class WorkflowFacts:
    file: str
    name: str
    sha256: str
    triggers: List[str]
    automatic: List[str]
    crons: List[str]
    concurrency_group: str
    permissions: Any
    secrets: List[str]
    vars: List[str]
    writes: List[str]
    jobs: List[JobFacts]
    calls: List[str]            # reusable workflows this one calls
    total_timeout_minutes: float


def _on_block(doc: Dict[str, Any]) -> Dict[str, Any]:
    on = doc.get(True, doc.get("on"))  # a bare `on:` key parses as boolean True
    if isinstance(on, str):
        return {on: None}
    if isinstance(on, list):
        return {k: None for k in on}
    return on if isinstance(on, dict) else {}


def _stage_id(name: str) -> str:
    m = re.search(r"\b(?:STAGE|Stage)\s+([0-9][0-9A-Za-z.\-]*)", name or "")
    return m.group(1).rstrip(".-") if m else ""


def detect_writes(text: str) -> List[str]:
    return sorted({tag for tag, pat in WRITE_PATTERNS if re.search(pat, text, re.I)})


def _join_continuations(run: str) -> List[str]:
    lines: List[str] = []
    buf = ""
    for raw in run.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        lines.append((buf + line).strip())
        buf = ""
    if buf.strip():
        lines.append(buf.strip())
    return lines


def parse_run(run: str) -> Tuple[List[Command], str]:
    """Return (commands, reason). ``reason`` is non-empty when the block cannot be ported mechanically."""
    text = run or ""
    if "<<" in text:
        return [], "heredoc"
    if "${{" in text:
        # only the benign, side-effect-free workspace context is translated; anything else needs a human
        stripped = EXPR.sub("", text)
        if EXPR.search(text) and any(not e.group(0).strip("${} ").startswith("github.workspace") for e in EXPR.finditer(text)):
            return [], "github-expression"
        text = text.replace("${{ github.workspace }}", "${WORKSPACE}")
        del stripped
    commands: List[Command] = []
    soft_all = False
    for line in _join_continuations(text):
        if not line or line.startswith("#"):
            continue
        if re.match(r"^set\s+[-+]", line):
            if re.match(r"^set\s+\+e", line):
                soft_all = True
            continue  # set -e / -u / -o pipefail are the default fail-fast posture of the portable runner
        if re.match(r"^(if|for|while|case|until|function|\[|\[\[|test|cd|export|source|\.)\b", line) or line in ("fi", "done", "esac", "then", "else"):
            return [], f"shell-control-flow: {line.split()[0]}"
        if "$(" in line or "`" in line or "{" in line and "}" in line and "${" not in line:
            return [], "command-substitution"
        parts = re.split(r"\s+&&\s+", line)
        for part in parts:
            soft, reason = soft_all, "set +e" if soft_all else ""
            part = part.strip()
            m = re.match(r"^(.*?)\s*\|\|\s*(true|:)\s*$", part)
            if m:
                part, soft, reason = m.group(1).strip(), True, "|| true"
            elif "||" in part:
                return [], "or-fallback"
            m = re.match(r"^(.*?)\s*\|\s*(?:tail|head)\b[^|]*$", part)
            if m:
                part, soft, reason = m.group(1).strip(), True, "exit status masked by pipe"
            elif "|" in part:
                return [], "pipeline"
            part = re.sub(r"\s+2>&1\s*$", "", part)
            if re.search(r"[<>]", part.replace("2>&1", "")):
                return [], "redirection"
            if ";" in part:
                return [], "command-list"
            try:
                argv = shlex.split(part, posix=True)
            except ValueError:
                return [], "unparseable-quoting"
            if not argv:
                continue
            while argv and ENV_ASSIGN.match(argv[0]):
                return [], "inline-env-assignment"
            head = argv[0]
            if head in ("echo", "printf", "true", ":"):
                continue
            if head in PY:
                argv[0] = "${PYTHON}"
            elif head == "node":
                argv[0] = "${NODE}"
            elif head == "pip" or head == "uv":
                return [], "package-install"
            elif head in ("mkdir", "rm", "mv", "cp", "chmod", "touch", "ls", "cat", "df", "du", "find", "date", "sleep"):
                if head in ("ls", "cat", "df", "du", "find", "date", "sleep"):
                    continue  # diagnostics only; no effect on pipeline output
                return [], f"filesystem-command: {head}"
            elif head == "git" or head == "gh" or head == "curl" or head == "aws" or head == "wrangler" or head == "npx" or head == "npm":
                return [], f"external-tool: {head}"
            commands.append(Command(argv, soft, reason))
    return commands, ""


PRIMARY = re.compile(r"(?:^|[\s(!])((?:python3?|node)\s+(?:-I\s+)?(?:scripts|agent|ops|tests|workers|core|tools)/[^\s|;&)>]+(?:\s+[^\s|;&)>]+)*)")
INLINE_PY = re.compile(r"\bpython3?\s+(?:-c\b|-\s*(?:<<|$)|-\s)")
SCAFFOLD_OK = re.compile(r"^(?:echo\b|printf\b|set\b|exit\s+0\b|fi$|else$|then$|done$|[A-Za-z_][A-Za-z0-9_]*=|read\b|export\b|"
                         r"if\s+\[|elif\s+\[|\[\s|mkdir\b|jq\b|ls\b|cat\b|df\b|du\b|date\b|true$|:$|cd\s+\.\.?$|echo$)")


def lenient(run: str) -> Tuple[List[Command], List[str], bool]:
    """Recover primary ``python3 scripts/...`` / ``node ...`` commands from a shell block.

    Returns (commands, notes, review_required). Softness: ``set +e``, ``|| ...`` fallbacks and a terminal ``exit 0`` make a command
    soft; a body that can ``exit 1`` or ``exit $...`` is gate logic and is flagged for review (never auto-accepted)."""
    text = run.replace("${{ github.workspace }}", "${WORKSPACE}")
    lines = _join_continuations(text)
    soft_all = any(re.match(r"^set\s+\+e", l) for l in lines) or any(re.match(r"^exit\s+0\s*$", l) for l in lines[-2:])
    notes: List[str] = []
    review = any(re.search(r"\bexit\s+(?:1|2|\$)", l) for l in lines)
    if review:
        notes.append("body can exit non-zero: gate logic must be confirmed")
    if INLINE_PY.search(text) or "<<" in text:
        review = True
        notes.append("inline python / heredoc glue present (not executed by the portable runner)")
    cmds: List[Command] = []
    for line in lines:
        if not line or line.startswith("#"):
            continue
        if INLINE_PY.search(line):
            continue
        for m in PRIMARY.finditer(line):
            try:
                argv = shlex.split(re.sub(r"\s+2>&1\s*$", "", m.group(1)), posix=True)
            except ValueError:
                continue
            if not argv:
                continue
            argv[0] = "${NODE}" if argv[0] == "node" else "${PYTHON}"
            fallback = re.search(r"\|\|", line) is not None
            cmds.append(Command(argv, soft_all or fallback,
                                "set +e / exit 0" if soft_all else ("|| fallback" if fallback else "")))
    if not cmds:
        notes.append("no primary command recovered")
    return cmds, notes, review


def _step(i: int, raw: Dict[str, Any]) -> StepFacts:
    name = str(raw.get("name") or raw.get("uses") or f"step-{i}")
    text = yaml.safe_dump(raw, sort_keys=True)
    uses = str(raw.get("uses") or "")
    run = raw.get("run")
    env = raw.get("env") if isinstance(raw.get("env"), dict) else {}
    secrets = sorted(set(SECRET_REF.findall(text)))
    static = {k: str(v) for k, v in env.items() if not EXPR.search(str(v))}
    f = StepFacts(i, name, "needs_port", uses=uses, secrets=secrets, env_static=static,
                  if_expr=str(raw.get("if") or ""), continue_on_error=bool(raw.get("continue-on-error")),
                  timeout_minutes=raw.get("timeout-minutes"), writes=detect_writes((run or "") + " " + uses),
                  run_sha256=hashlib.sha256((run or uses).encode("utf-8")).hexdigest(), stage_id=_stage_id(name))
    if uses:
        base = uses.split("@", 1)[0]
        if base in IGNORABLE_ACTIONS:
            f.kind, f.reason = "ignored", f"{base}: replaced by the isolated workspace and host toolchain"
        else:
            f.kind, f.reason = "github_action", f"{base}: GitHub-hosted action with no portable equivalent"
        return f
    if not isinstance(run, str):
        f.kind, f.reason = "ignored", "no run block"
        return f
    cmds, reason = parse_run(run)
    if reason:
        lc, notes, review = lenient(run)
        if lc:
            f.kind, f.extraction, f.commands, f.scaffold_notes, f.review_required = "commands", "lenient", lc, notes, review
            f.reason = reason
            if f.continue_on_error:
                for c in f.commands:
                    c.soft, c.soft_reason = True, c.soft_reason or "continue-on-error"
            return f
        f.reason = reason
        return f
    f.kind = "commands" if cmds else "ignored"
    f.extraction = "strict" if cmds else ""
    f.commands = cmds
    if not cmds:
        f.reason = "diagnostic/log-only block"
    return f


def extract(path: Path) -> WorkflowFacts:
    raw = Path(path).read_bytes()
    doc = yaml.safe_load(raw.decode("utf-8")) or {}
    on = _on_block(doc)
    jobs: List[JobFacts] = []
    total = 0.0
    calls: List[str] = []
    for jid, j in (doc.get("jobs") or {}).items():
        reusable = str(j.get("uses") or "")
        if reusable:
            calls.append(reusable)
        needs = j.get("needs") or []
        needs = [needs] if isinstance(needs, str) else list(needs)
        steps = [_step(i, s) for i, s in enumerate(j.get("steps") or []) if isinstance(s, dict)]
        tm = j.get("timeout-minutes")
        total += float(tm) if isinstance(tm, (int, float)) else 0.0
        env_blocks = {}
        for blk in (doc.get("env"), j.get("env")):
            if isinstance(blk, dict):
                env_blocks.update(blk)
        jobs.append(JobFacts(str(jid), str(j.get("name") or jid), tm if isinstance(tm, (int, float)) else None,
                             [str(n) for n in needs], str(j.get("if") or ""), reusable, steps,
                             {k: str(v) for k, v in env_blocks.items() if not EXPR.search(str(v))},
                             sorted(set(SECRET_REF.findall(yaml.safe_dump(env_blocks))))))
    text = raw.decode("utf-8")
    conc = doc.get("concurrency")
    group = conc.get("group") if isinstance(conc, dict) else (conc if isinstance(conc, str) else "")
    crons = [str(s.get("cron")) for s in (on.get("schedule") or []) if isinstance(s, dict) and s.get("cron")]
    return WorkflowFacts(
        file=Path(path).name, name=str(doc.get("name") or Path(path).stem), sha256=hashlib.sha256(raw).hexdigest(),
        triggers=sorted(on), automatic=sorted(t for t in on if t in AUTOMATIC), crons=crons,
        concurrency_group=str(group or ""), permissions=doc.get("permissions"),
        secrets=sorted(set(SECRET_REF.findall(text))), vars=sorted(set(VAR_REF.findall(text))),
        writes=detect_writes("\n".join(s.get("run", "") or s.get("uses", "") or ""
                                       for j in (doc.get("jobs") or {}).values() for s in (j.get("steps") or []) if isinstance(s, dict))),
        jobs=jobs, calls=sorted(set(calls)), total_timeout_minutes=total)


def extract_all(workflows_dir: Path) -> Dict[str, WorkflowFacts]:
    return {p.name: extract(p) for p in sorted(Path(workflows_dir).glob("*.yml"))}


def step_summary(facts: WorkflowFacts) -> Dict[str, int]:
    out: Dict[str, int] = {"commands": 0, "github_action": 0, "ignored": 0, "needs_port": 0}
    for j in facts.jobs:
        for s in j.steps:
            out[s.kind] += 1
    return out
