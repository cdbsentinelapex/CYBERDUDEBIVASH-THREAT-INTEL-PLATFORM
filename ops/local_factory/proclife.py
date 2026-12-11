"""Read-only process-lifecycle inventory: which PowerShell processes exist, who started them, and which are provably orphaned.

INVENTORY ONLY. Nothing in this module starts, stops or signals a process. It turns the raw snapshot produced by
``windows/Get-CdbProcessInventory.ps1`` (all processes + the CDB-APEX-* scheduled-task definitions) into evidence an owner can act on:

  * every PowerShell process classified (never a verdict to kill -- a *candidate* list for per-pid owner review);
  * the active generation is protected structurally: any process whose own command line, or any LIVE ancestor's, names the pipeline / factory / R14
    generation is ``PROTECTED_ACTIVE_GENERATION`` and can never be a candidate, whatever its age;
  * a process is an orphan only when its parent is provably gone (absent, or the pid was reused by a younger process) AND it is old enough;
  * start-time cadence per command-line fingerprint (a ~300 s median gap is the signature of a 5-minute scheduled task);
  * task-definition findings (overlap policy, unbounded lifetime, ``-NoExit``) that explain how processes could accumulate.

Command lines are redacted and truncated; the snapshot is data, never instructions.
"""
from __future__ import annotations

import json
import re
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

try:
    from .redact import redact
    from .winsched import PS_MARKER
except ImportError:  # pragma: no cover - flat import
    from redact import redact  # type: ignore
    from winsched import PS_MARKER  # type: ignore

SCHEMA_RAW = "cdb_process_inventory_raw/1"
SCHEMA = "cdb_process_inventory/1"
SHELLS = ("powershell.exe", "pwsh.exe")
GENERIC_EXECUTABLES = {"powershell.exe", "pwsh.exe", "python.exe", "pythonw.exe", "py.exe", "cmd.exe", "wscript.exe", "cscript.exe"}
# Anything that looks like the pipeline, the factory or an intelligence generation is protected: over-protecting is the safe direction.
PROTECTED_RE = re.compile(r"(?i)(Invoke-CdbPipeline|portable_pipeline|local_factory|launch\.py|stages-run|run-pipeline|publication-run|\bR14\b|generate[-_ ]?intel|sentinel[-_]blogger)")
SCRIPT_TOKEN_RE = re.compile(r"(?i)([A-Za-z0-9._-]+\.(?:ps1|py|cmd|bat|js))")
MIN_ORPHAN_AGE_S = 3600
OVERDUE_SLACK_S = 300
NO_RECOMMEND = ("INVENTORY ONLY. This tool did not, and will not, terminate or signal any process. A process may be considered for termination only "
                "with owner approval, one pid at a time, after confirming it is an ORPHAN_CANDIDATE, that no PROTECTED_ACTIVE_GENERATION process is "
                "among its ancestors, and that the active R14 intelligence generation is untouched.")


def parse_ts(value: Any) -> Optional[datetime]:
    if not value or not isinstance(value, str):
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def parse_duration_s(value: Any) -> Optional[float]:
    """ISO-8601 duration as the Task Scheduler stores it (PT20M, PT6H, P3D, PT0S). None when absent/unparseable."""
    if not value or not isinstance(value, str):
        return None
    m = re.fullmatch(r"P(?:(\d+)D)?(?:T(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?)?", value.strip())
    if not m or not any(m.groups()):
        return None
    d, h, mi, s = (float(x) if x else 0.0 for x in m.groups())
    return d * 86400 + h * 3600 + mi * 60 + s


def fingerprint(cmd: Optional[str]) -> str:
    """Command line with volatile parts (timestamps, guids, long numbers/hex) removed, so repeated launches of one thing group together."""
    if not cmd:
        return "(no command line)"
    t = cmd.lower()
    t = re.sub(r"\d{4}-\d{2}-\d{2}[t _]?\d{0,2}[:.\-]?\d{0,2}[:.\-]?\d{0,2}z?", "<ts>", t)
    t = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "<guid>", t)
    t = re.sub(r"\b[0-9a-f]{12,}\b", "<hex>", t)
    t = re.sub(r"\d{3,}", "#", t)
    return re.sub(r"\s+", " ", t).strip()[:160]


def _task_tokens(task: Dict[str, Any]) -> List[str]:
    toks = set()
    for a in task.get("actions") or []:
        exe = (a.get("execute") or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()
        if exe and exe not in GENERIC_EXECUTABLES:
            toks.add(exe)
        for m in SCRIPT_TOKEN_RE.findall(a.get("arguments") or ""):
            toks.add(m.lower())
    return sorted(toks)


def task_findings(tasks: Sequence[Dict[str, Any]], max_lifetime_s: float = 6 * 3600) -> List[Dict[str, str]]:
    """Why processes could accumulate: policies that allow overlap, unbounded lifetimes, or shells that never exit."""
    out: List[Dict[str, str]] = []

    def add(t, code, sev, detail):
        out.append({"task": t.get("name", "?"), "code": code, "severity": sev, "detail": detail})
    for t in tasks:
        st = t.get("settings") or {}
        policy = (st.get("multiple_instances") or "").strip()
        if policy and policy.lower() != "ignorenew":
            add(t, "OVERLAP_POLICY", "HIGH" if policy.lower() in ("parallel", "stopexisting") else "MEDIUM",
                f"MultipleInstances={policy}: a new instance can start while the previous one is still running (IgnoreNew is the safe policy for monitoring ticks)")
        limit = parse_duration_s(st.get("execution_time_limit"))
        if limit is not None and limit == 0:
            add(t, "NO_TIME_LIMIT", "HIGH", "ExecutionTimeLimit is zero (no limit): a hung run is never stopped by the scheduler")
        elif limit is not None and limit > max_lifetime_s:
            add(t, "EXCESSIVE_TIME_LIMIT", "MEDIUM", f"ExecutionTimeLimit {st.get('execution_time_limit')} exceeds {int(max_lifetime_s / 3600)} h (the scheduler default is 3 days)")
        elif limit is None and "execution_time_limit" in st:
            add(t, "TIME_LIMIT_UNREADABLE", "LOW", f"ExecutionTimeLimit {st.get('execution_time_limit')!r} could not be parsed")
        for a in t.get("actions") or []:
            exe = (a.get("execute") or "").replace("/", "\\").rsplit("\\", 1)[-1].lower()
            args = (a.get("arguments") or "").lower()
            if exe in SHELLS:
                if re.search(r"(^|\s)-noexit\b", args):
                    add(t, "SHELL_NOEXIT", "HIGH", "the action starts PowerShell with -NoExit: every run leaves a shell behind")
                if not re.search(r"(^|\s)-noninteractive\b", args):
                    add(t, "SHELL_INTERACTIVE", "LOW", "the action starts PowerShell without -NonInteractive: a prompt would block it forever")
                if not re.search(r"(^|\s)-(file|command|encodedcommand|c|f)\b", args):
                    add(t, "SHELL_NO_SCRIPT", "MEDIUM", "the action starts PowerShell without -File/-Command: it opens an interactive session and waits")
    return out


def _alive_parent(proc: Dict[str, Any], by_pid: Dict[int, Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The parent only when it exists AND is not a younger process that reused the pid."""
    parent = by_pid.get(proc.get("ppid"))
    if not parent or parent["pid"] == proc["pid"]:
        return None
    pc, cc = parse_ts(parent.get("created")), parse_ts(proc.get("created"))
    if pc is not None and cc is not None and pc > cc:
        return None
    return parent


def _ancestors(proc: Dict[str, Any], by_pid: Dict[int, Dict[str, Any]], depth: int = 12) -> List[Dict[str, Any]]:
    chain, seen, cur = [], {proc["pid"]}, proc
    while len(chain) < depth:
        parent = _alive_parent(cur, by_pid)
        if not parent or parent["pid"] in seen:
            break
        chain.append(parent)
        seen.add(parent["pid"])
        cur = parent
    return chain


def classify(raw: Dict[str, Any], now: Optional[datetime] = None, min_orphan_age_s: float = MIN_ORPHAN_AGE_S) -> Dict[str, Any]:
    now = now or datetime.now(timezone.utc)
    procs = [p for p in (raw.get("processes") or []) if isinstance(p, dict) and isinstance(p.get("pid"), int)]
    tasks = [t for t in (raw.get("tasks") or []) if isinstance(t, dict)]
    by_pid = {p["pid"]: p for p in procs}
    task_tok = {t.get("name", "?"): _task_tokens(t) for t in tasks}
    task_limit = {t.get("name", "?"): parse_duration_s((t.get("settings") or {}).get("execution_time_limit")) for t in tasks}
    shells = [p for p in procs if (p.get("name") or "").lower() in SHELLS]
    rows: List[Dict[str, Any]] = []
    for p in shells:
        created = parse_ts(p.get("created"))
        age = (now - created).total_seconds() if created else None
        chain = _ancestors(p, by_pid)
        cmd = p.get("cmd")
        protected_by = [f"{a.get('name')}#{a['pid']}" for a in ([p] + chain) if PROTECTED_RE.search(a.get("cmd") or "")]
        haystack = " ".join([(a.get("cmd") or "") for a in [p] + chain]).lower()
        owners = [f"task:{n}" for n, toks in task_tok.items() if toks and any(tk in haystack for tk in toks)]
        if PS_MARKER in (cmd or ""):
            owners.insert(0, "factory:winsched")
        parent = _alive_parent(p, by_pid)
        reasons: List[str] = []
        if cmd is None:
            reasons.append("COMMAND_LINE_UNAVAILABLE (another user's process or insufficient rights)")
        if protected_by:
            cls = "PROTECTED_ACTIVE_GENERATION"
            reasons.append("pipeline/factory/R14 generation in its own or a live ancestor's command line: never a candidate")
        elif age is None:
            cls = "UNKNOWN_AGE"
            reasons.append("creation time unavailable")
        elif age < min_orphan_age_s:
            cls = "YOUNG"
            reasons.append(f"started {int(age)} s ago (< {int(min_orphan_age_s)} s)")
        elif parent is not None:
            limits = [task_limit[o[5:]] for o in owners if o.startswith("task:") and task_limit.get(o[5:])]
            if limits and age > min(limits) + OVERDUE_SLACK_S:
                cls = "TASK_INSTANCE_PAST_LIMIT"
                reasons.append(f"alive for {int(age)} s, past its task's ExecutionTimeLimit ({int(min(limits))} s): the scheduler should have stopped it")
            else:
                cls = "LIVE_PARENT_OVERDUE"
                reasons.append(f"alive for {int(age)} s under a live parent ({parent.get('name')}#{parent['pid']}): long-running, not orphaned")
        else:
            cls = "ORPHAN_CANDIDATE" if owners else "ORPHAN_UNATTRIBUTED"
            reasons.append(f"parent pid {p.get('ppid')} is gone (absent or reused by a younger process) and the process is {int(age)} s old")
            if not owners:
                reasons.append("no known factory marker or scheduled-task script in its command line: owner must attribute it before any decision")
        rows.append({"pid": p["pid"], "ppid": p.get("ppid"), "name": p.get("name"), "started": p.get("created"),
                     "age_s": int(age) if age is not None else None, "classification": cls, "reasons": reasons, "owners": owners,
                     "protected_by": protected_by, "parent": ({"pid": parent["pid"], "name": parent.get("name")} if parent else None),
                     "ancestors": [f"{a.get('name')}#{a['pid']}" for a in chain], "fingerprint": fingerprint(cmd),
                     "cmd": redact(cmd, 200) if cmd else None})
    rows.sort(key=lambda r: (r["started"] or "", r["pid"]))
    return {"schema": SCHEMA, "inventory_only": True, "collected_at": raw.get("collected_at"), "host": raw.get("host"),
            "evaluated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"), "min_orphan_age_s": int(min_orphan_age_s),
            "totals": {"processes": len(procs), "powershell": len(shells)},
            "by_classification": dict(Counter(r["classification"] for r in rows)),
            "by_start_day_utc": dict(sorted(Counter((r["started"] or "unknown")[:10] for r in rows).items())),
            "by_parent": _top(Counter((r["parent"] or {}).get("name", "(parent gone)") for r in rows)),
            "by_owner": _top(Counter(o for r in rows for o in (r["owners"] or ["(unattributed)"]))),
            "cadence": _cadence(rows),
            "protected_pids": [r["pid"] for r in rows if r["classification"] == "PROTECTED_ACTIVE_GENERATION"],
            "orphan_candidate_pids": [r["pid"] for r in rows if r["classification"] == "ORPHAN_CANDIDATE"],
            "task_findings": task_findings(tasks), "tasks": len(tasks), "shells": rows[:500], "recommendation": NO_RECOMMEND}


def _top(counter: Counter, n: int = 12) -> Dict[str, int]:
    return dict(counter.most_common(n))


def _cadence(rows: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Per command-line fingerprint: how many, first/last start, and the median / dominant gap between starts (rounded to 60 s)."""
    groups: Dict[str, List[datetime]] = defaultdict(list)
    for r in rows:
        ts = parse_ts(r["started"])
        if ts:
            groups[r["fingerprint"]].append(ts)
    out = []
    for fp, stamps in groups.items():
        stamps.sort()
        gaps = [(b - a).total_seconds() for a, b in zip(stamps, stamps[1:])]
        item: Dict[str, Any] = {"fingerprint": fp, "count": len(stamps), "first_started": stamps[0].strftime("%Y-%m-%dT%H:%M:%SZ"),
                                "last_started": stamps[-1].strftime("%Y-%m-%dT%H:%M:%SZ")}
        if len(gaps) >= 2:
            item["median_gap_s"] = int(statistics.median(gaps))
            item["dominant_gap_s"] = Counter(int(round(g / 60.0)) * 60 for g in gaps).most_common(1)[0][0]
        out.append(item)
    out.sort(key=lambda i: -i["count"])
    return out[:12]


def parse_collector_output(text: str) -> Dict[str, Any]:
    """The collector prints one JSON object; tolerate leading noise, refuse anything that is not a raw inventory."""
    i = text.find("{")
    if i < 0:
        raise ValueError("no JSON object in the collector output")
    obj, _ = json.JSONDecoder().raw_decode(text[i:])
    if not isinstance(obj, dict) or obj.get("schema") != SCHEMA_RAW or not isinstance(obj.get("processes"), list):
        raise ValueError("not a cdb_process_inventory_raw/1 document")
    return obj
