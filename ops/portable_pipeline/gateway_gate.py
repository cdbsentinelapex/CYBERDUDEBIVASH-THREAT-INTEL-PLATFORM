"""Gateway serving gate: would the production Worker actually serve these bytes?

``serving.py`` proves the four served surfaces describe the same advisories of one generation. That is necessary, not sufficient: the gateway Worker fails
CLOSED (HTTP 503) on any surface that is stale, structurally invalid, count-inconsistent, or whose public TLP walk is not exactly ``TLP:CLEAR``
(P0 2026-10-14 precedent: a fresh, all-CLEAR 100-advisory ``latest.json`` that merely exceeded a node budget made every customer API return 503). A release
that passes membership/identity checks but is refused by the Worker is a production outage with a green certificate, so the Worker's own predicates are
evaluated here.

Nothing is mirrored. ``gateway_gate.mjs`` imports ``workers/intel-gateway/src/{freshness-contract,stale-feed-policy,intel-static-proxy}.js`` and
``scripts/p0_r2_public_feed_diagnostic.mjs`` and calls them in the route handlers' order; this module only runs it (args list, no shell, scrubbed
environment, no credential, no network, bounded time) and reduces the sanitised result to certification inputs:

* ``available`` is false when Node, the Worker modules or the adapter cannot run -> ``GATEWAY_PREDICATE_UNEVALUATED`` (a blocker, never a pass);
* a surface the Worker would refuse for classification -> ``GATEWAY_TLP_UNVERIFIED`` (policy violation);
* a surface the Worker would refuse for freshness/structure/unreadable bytes -> ``GATEWAY_NOT_SERVABLE`` (integrity failure);
* ``canonical``/``latest`` that miss the repository's own publication standard (the same bar scripts/r2_upload.py applies before any R2 PUT: <= 1 MiB,
  no unlabeled or non-CLEAR top-level record) -> ``GATEWAY_PUBLICATION_STANDARD_FAILED``.

Output carries reason codes, statuses, counts and ages only: no advisory ids, titles, URLs, IOCs, paths or parser messages.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

SCHEMA = "cdb_gateway_gate/1"
ROLES = ("canonical", "latest", "pro", "top10", "apex", "reports")
UNEVALUATED = "GATEWAY_PREDICATE_UNEVALUATED"
TLP_UNVERIFIED = "GATEWAY_TLP_UNVERIFIED"
NOT_SERVABLE = "GATEWAY_NOT_SERVABLE"
STANDARD_FAILED = "GATEWAY_PUBLICATION_STANDARD_FAILED"
STANDARD_ROLES = ("canonical", "latest")                 # the objects scripts/r2_upload.py preflights before any R2 PUT
ADAPTER = Path(__file__).resolve().with_name("gateway_gate.mjs")
PACKAGE_ROOT = Path(__file__).resolve().parents[2]       # the checkout whose Worker modules the adapter imports (relative to its own location)
WORKER_SOURCES = ("workers/intel-gateway/src/freshness-contract.js", "workers/intel-gateway/src/stale-feed-policy.js",
                  "workers/intel-gateway/src/intel-static-proxy.js", "workers/intel-gateway/src/last-verified-snapshot.js",
                  "workers/intel-gateway/src/revenue-enforcement.js", "workers/intel-gateway/src/public-latest-premium-boundary.js",
                  "workers/intel-gateway/src/index.js",                      # the route handlers whose order the adapter follows (a handler change is a verdict change)
                  "scripts/p0_r2_public_feed_diagnostic.mjs")                # every file the adapter's verdicts are computed from (transitively)
GATE_SOURCE = "ops/portable_pipeline/gateway_gate.mjs"                        # the adapter itself, recorded with the evidence
DEPLOYED_PREFIX = "workers/intel-gateway/src/"
PARITY_SOURCES = tuple(r for r in WORKER_SOURCES if r.startswith(DEPLOYED_PREFIX))   # what a deployed Worker bundle is built from (the diagnostic script and the adapter are not deployed)
_ENV_ALLOW = ("PATH", "SYSTEMROOT", "SystemRoot", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE", "LANG", "LC_ALL")


def _scrubbed_env() -> Dict[str, str]:
    env = {k: os.environ[k] for k in _ENV_ALLOW if k in os.environ}
    env["NODE_NO_WARNINGS"] = "1"
    return env


def _unavailable(reason: str, now: datetime) -> Dict[str, Any]:
    return {"schema": SCHEMA, "available": False, "unavailable_reason": reason, "evaluated_at": now.isoformat(), "surfaces": {}, "worker_sources": {},
            "reject_codes": [], "blockers": [UNEVALUATED]}


def worker_source_digests(repo: Path) -> Dict[str, Optional[str]]:
    out: Dict[str, Optional[str]] = {}
    for rel in (*WORKER_SOURCES, GATE_SOURCE):
        p = repo / rel
        out[rel] = hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else None
    return out


def worker_source_digests_at_commit(repo: Path, commit: str, rels: Optional[tuple] = None) -> Dict[str, Optional[str]]:
    """SHA-256 of the deployed-Worker sources (``PARITY_SOURCES`` unless ``rels`` is given) as they exist at ``commit`` (read-only ``git show`` through the object
    database; args list, no shell, no checkout).

    This is how the production authority proves PARITY with the deployed Worker: the release receipt of a deployment names the commit it was cut from; the digests here
    are what the Worker modules were at that commit. A source not present at the commit (or a commit this clone does not hold, e.g. a shallow checkout) is ``None``:
    unverifiable, never a match.
    """
    if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-fA-F]{7,64}", commit):
        raise ValueError("COMMIT_MALFORMED")
    out: Dict[str, Optional[str]] = {}
    for rel in (rels or PARITY_SOURCES):
        try:
            proc = subprocess.run(["git", "-C", str(repo), "show", f"{commit}:{rel}"], capture_output=True, timeout=30, check=False, env=_scrubbed_env())
        except (OSError, subprocess.TimeoutExpired):
            out[rel] = None
            continue
        out[rel] = hashlib.sha256(proc.stdout).hexdigest() if proc.returncode == 0 else None
    return out


def parity(current: Dict[str, Optional[str]], reference: Dict[str, Optional[str]]) -> Dict[str, Any]:
    """Compare two digest maps. ``ok`` only when every source is present on both sides and equal; differing or unverifiable sources are listed by name."""
    differing = sorted(k for k in current if current[k] is not None and reference.get(k) is not None and current[k] != reference[k])
    unverifiable = sorted(k for k in current if current[k] is None or reference.get(k) is None)
    return {"ok": not differing and not unverifiable and bool(current), "differing": differing, "unverifiable": unverifiable}


def deployed_parity(commit: str, *, repo: Optional[Path] = None) -> Dict[str, Any]:
    """Do the Worker sources this checkout's gate judges with equal those at ``commit`` (the commit the DEPLOYED Worker was built from)?

    ``commit`` must come from the production authority's own deployment record (release receipt); this function cannot learn what is deployed, only whether the
    gate's Worker modules are byte-identical to a named commit's. ``repo`` is the git clone that holds that commit (default: this checkout); a clone that lacks the
    commit (shallow) makes every source unverifiable and the result not ok. Never raises for git problems.
    """
    try:
        ref = worker_source_digests_at_commit(Path(repo) if repo else PACKAGE_ROOT, commit)
    except ValueError:
        return {"ok": False, "commit_format_ok": False, "differing": [], "unverifiable": list(PARITY_SOURCES)}
    cur = worker_source_digests(PACKAGE_ROOT)
    res = parity({k: cur.get(k) for k in PARITY_SOURCES}, ref)
    return {**res, "commit_format_ok": True}


def evaluate(files: Dict[str, Path], *, now: datetime, repo: Optional[Path] = None, node: str = "node", timeout: float = 90.0) -> Dict[str, Any]:
    """Run the Worker predicates over local snapshots at the instant ``now``. Never raises for environment problems: they become blockers.

    ``repo`` is DEPRECATED and ignored (kept so existing callers keep working): the verdict is defined by the Worker modules of the checkout that holds this
    package, because that is what the adapter imports, so the recorded source digests and the working directory are always those of ``PACKAGE_ROOT``.
    """
    unknown = sorted(set(files) - set(ROLES))
    if unknown or not files:
        raise ValueError("GATEWAY_GATE_UNKNOWN_OR_EMPTY_ROLES:" + ",".join(unknown))
    repo = PACKAGE_ROOT
    digests = worker_source_digests(repo)
    if any(v is None for v in digests.values()) or not ADAPTER.is_file():
        return {**_unavailable("WORKER_SOURCES_MISSING", now), "worker_sources": digests}
    argv = [node, str(ADAPTER), "--now-ms", str(int(now.timestamp() * 1000))]
    for role in ROLES:
        if role in files:
            argv += ["--surface", f"{role}={files[role]}"]
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False, cwd=str(repo), env=_scrubbed_env())
    except FileNotFoundError:
        return {**_unavailable("NODE_UNAVAILABLE", now), "worker_sources": digests}
    except (OSError, subprocess.TimeoutExpired):
        return {**_unavailable("NODE_FAILED_OR_TIMED_OUT", now), "worker_sources": digests}
    try:
        raw = json.loads(proc.stdout)
        if proc.returncode != 0 or not isinstance(raw, dict) or raw.get("schema") != "cdb_gateway_gate_raw/1" or not isinstance(raw.get("surfaces"), dict):
            raise ValueError
    except ValueError:
        return {**_unavailable("ADAPTER_OUTPUT_INVALID", now), "worker_sources": digests}
    surfaces: Dict[str, Any] = {}
    codes: set = set()
    for role in ROLES:
        s = raw["surfaces"].get(role)
        if role not in files:
            continue
        if not isinstance(s, dict):
            return {**_unavailable("ADAPTER_OUTPUT_INVALID", now), "worker_sources": digests}
        budget = s.get("repo_publication_budget") if isinstance(s.get("repo_publication_budget"), dict) else {}
        status = s.get("status")
        servable = status == 200
        if status is not None and not servable:
            codes.add(TLP_UNVERIFIED if s.get("gate") == "tlp" else NOT_SERVABLE)
        standard_ok = budget.get("root_cause_family") == "NONE"
        if role in STANDARD_ROLES and servable and not standard_ok:
            codes.add(STANDARD_FAILED)
        row = {"servable": servable, "http_status": status, "gate": s.get("gate"), "reason": s.get("reason"), "records": s.get("records"), "bytes": s.get("bytes"),
               "sha256": s.get("sha256") if isinstance(s.get("sha256"), str) and re.fullmatch(r"[0-9a-f]{64}", s.get("sha256")) else None,
               "publication_standard": {"ok": standard_ok, "root_cause_family": budget.get("root_cause_family"), "within_body_limit": budget.get("within_body_limit"),
                                        "node_budget_exceeded": budget.get("node_budget_exceeded"), "unlabeled_advisory_candidates": budget.get("unlabeled_advisory_candidates")}}
        if isinstance(s.get("health"), dict):
            row["health"] = {k: s["health"].get(k) for k in ("status", "reason", "freshness", "generated_at", "age_seconds", "advisory_count")}
        if isinstance(s.get("routes"), dict):
            row["routes"] = {r: {k: v.get(k) for k in ("status", "reason", "state")} for r, v in s["routes"].items() if isinstance(v, dict)}
        surfaces[role] = row
    return {"schema": SCHEMA, "available": True, "unavailable_reason": None, "evaluated_at": now.isoformat(), "limits": raw.get("limits"),
            "surfaces": surfaces, "worker_sources": digests, "reject_codes": sorted(codes), "blockers": []}


def required_roles_missing(gateway: Optional[Dict[str, Any]], needed: List[str]) -> List[str]:
    """Roles the caller needs a Worker verdict for but the report does not hold, or holds as NOT EVALUATED (a partial evaluation is not an evaluation)."""
    have = (gateway or {}).get("surfaces") or {}
    return [r for r in needed if r not in have or have[r].get("http_status") is None]
