"""Bounded read-only Cloudflare FinOps admission for the protected current-generation exporter.

OFFLINE. This module never calls Cloudflare, never holds or reads a credential, and never issues a reviewer receipt. It does two things:

* ``build_request``  turns an approved read plan (bucket, keys, operation caps) into the exact per-metric increments the operation can
  cause, and an evidence template whose only blanks are the numbers that exist solely in the Cloudflare dashboard / analytics.
* ``evaluate``       checks owner-supplied evidence against the plan. The account-wide arithmetic is NOT re-implemented: it is
  ``ops/cloudflare_shared_account_release_gate.certify`` (STRICT_ZERO_CLOUDFLARE_OVERAGE policy, 29 metered products, 20 % reserve,
  snapshot and telemetry no older than 360 minutes). Bounded-read checks (credential scope, storage class, generation currency,
  under-declared increments) are layered on top and are fail-closed.

A "CONDITIONAL_ALLOW" is never an admission: the decision always carries ``admitted: false`` and ``requires_reviewer_receipt: true``.
The reviewer receipt is an authenticated act by the account owner; ``receipt_skeleton`` binds its inputs by SHA-256 and leaves the
receipt ``NOT_ISSUED``.
"""
from __future__ import annotations

import importlib.util
import re
from datetime import datetime, timedelta
from decimal import ROUND_UP, Decimal
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from .util import canonical_json, iso, parse_iso, sha256_bytes, strict_load

PLAN_SCHEMA = "cdb_finops_read_plan/1"
REQUEST_SCHEMA = "cdb_finops_read_request/1"
DECISION_SCHEMA = "cdb_finops_read_decision/1"

ALLOW = "CONDITIONAL_ALLOW_PENDING_REVIEWER_RECEIPT"
DENY = "DENY"
INSUFFICIENT = "INSUFFICIENT_EVIDENCE"
INVALID_PLAN = "INVALID_PLAN"

# R2 operation classes (Cloudflare R2 pricing page: Class A = state-changing and list operations, Class B = reads). An operation that
# is in neither set is refused: an unknown operation must not be assumed free.
CLASS_A_OPS = frozenset({"ListBuckets", "ListObjects", "ListObjectsV2", "ListMultipartUploads", "ListParts"})
CLASS_B_OPS = frozenset({"GetObject", "HeadObject", "HeadBucket", "GetBucketLocation"})
STANDARD = "STANDARD"
INFREQUENT = "INFREQUENT_ACCESS"
GB = Decimal(10) ** 9

# What one public-endpoint GET can cause inside the Worker. No defaults: the real figures come from the deployed Worker's code path for
# the six approved endpoints and must be pinned by whoever owns the Worker. Missing = INVALID_PLAN, never "assume zero".
PER_GET_FIELDS = ("r2_class_a", "r2_class_b", "workers_cpu_ms", "kv_reads", "kv_writes", "kv_lists", "kv_deletes",
                  "d1_rows_read", "d1_rows_written", "durable_object_requests", "logs_events")

READ_ONLY_FORBIDDEN_WORDS = ("write", "edit", "admin", "delete", "all accounts", "global api key")
SECRETISH = re.compile(r"[A-Za-z0-9_\-]{40,}|Bearer\s+\S+|-----BEGIN")
MAX_PLAN_KEYS = 64


class FinopsError(ValueError):
    pass


def _gate(repo_root: Path):
    path = Path(repo_root) / "ops" / "cloudflare_shared_account_release_gate.py"
    spec = importlib.util.spec_from_file_location("cdb_cf_release_gate_ref", path)
    if spec is None or spec.loader is None:
        raise FinopsError(f"cannot load {path}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def load_policy(repo_root: Path):
    gate = _gate(repo_root)
    policy = gate.validate_policy(strict_load(Path(repo_root) / "config" / "cloudflare_shared_account_zero_overage.json"))
    return gate, policy


def validate_plan(plan: Any) -> List[str]:
    problems: List[str] = []
    if not isinstance(plan, dict) or plan.get("schema") != PLAN_SCHEMA:
        return [f"schema must be {PLAN_SCHEMA}"]
    bucket = plan.get("bucket")
    if not isinstance(bucket, str) or not re.fullmatch(r"[a-z0-9][a-z0-9\-]{1,61}[a-z0-9]", bucket):
        problems.append("bucket: a single DNS-style bucket name is required")
    keys = plan.get("keys")
    if not isinstance(keys, list) or not keys or len(keys) > MAX_PLAN_KEYS:
        problems.append("keys: a non-empty list of approved object keys is required")
    else:
        bad = [k for k in keys if not isinstance(k, str) or not k or k.startswith(("/", "REPLACE-")) or ".." in k.split("/") or "*" in k
               or len(k) > 512]
        if bad or len(set(keys)) != len(keys):
            problems.append("keys: must be distinct, exact (no wildcard, no '..', not absolute)")
    for name, low in (("max_r2_gets", 1), ("max_response_bytes", 1), ("credential_verification_reads", 0), ("public_gets", 0)):
        v = plan.get(name)
        if isinstance(v, bool) or not isinstance(v, int) or v < low:
            problems.append(f"{name}: integer >= {low} required")
    for name in ("retries", "production_writes"):
        if plan.get(name) != 0:
            problems.append(f"{name}: must be exactly 0")
    if str(plan.get("additional_expenditure_usd")) not in ("0", "0.0", "0.00"):
        problems.append("additional_expenditure_usd: must be 0")
    if isinstance(keys, list) and isinstance(plan.get("max_r2_gets"), int) and plan["max_r2_gets"] < len(keys):
        problems.append("max_r2_gets: smaller than the number of approved keys")
    if plan.get("credential_verification_reads", 0) and plan.get("credential_verification_op") not in CLASS_B_OPS | CLASS_A_OPS:
        problems.append("credential_verification_op: unknown R2 operation (cannot be classified, so it is refused)")
    for name in ("generation_utc", "expires_at_utc"):
        if parse_iso(str(plan.get(name) or "")) is None:
            problems.append(f"{name}: ISO-8601 UTC timestamp required")
    per = plan.get("per_public_get_worst_case")
    if plan.get("public_gets") and not isinstance(per, dict):
        problems.append("per_public_get_worst_case: required when public_gets > 0")
    elif isinstance(per, dict):
        for f in PER_GET_FIELDS:
            v = per.get(f)
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                problems.append(f"per_public_get_worst_case.{f}: integer >= 0 required (pin it from the deployed Worker; no default exists)")
    return problems


def compute_increments(plan: Dict[str, Any], key_classes: Optional[Dict[str, str]] = None) -> Dict[str, Decimal]:
    """Worst-case increment per metered metric. Storage classes unknown => the infrequent-access metrics are charged as if all keys were IA."""
    gets, ver, pub = plan["max_r2_gets"], plan["credential_verification_reads"], plan["public_gets"]
    per = plan.get("per_public_get_worst_case") or {f: 0 for f in PER_GET_FIELDS}
    op = plan.get("credential_verification_op")
    a = (ver if op in CLASS_A_OPS else 0) + pub * per["r2_class_a"]
    b = gets + (ver if op in CLASS_B_OPS else 0) + pub * per["r2_class_b"]
    nbytes = Decimal(plan["max_response_bytes"])
    classes = key_classes or {}
    ia_possible = any(classes.get(k) != STANDARD for k in plan["keys"])
    m: Dict[str, Decimal] = {
        "r2_class_a": Decimal(a), "r2_class_b": Decimal(b),
        "r2_standard_storage_gb_month": Decimal(0),            # read-only plan: nothing is stored
        "workers_requests": Decimal(pub), "workers_cpu_ms": Decimal(pub * per["workers_cpu_ms"]),
        "kv_reads": Decimal(pub * per["kv_reads"]), "kv_writes": Decimal(pub * per["kv_writes"]),
        "kv_lists": Decimal(pub * per["kv_lists"]), "kv_deletes": Decimal(pub * per["kv_deletes"]),
        "kv_storage_gb_month": Decimal(0),
        "d1_rows_read": Decimal(pub * per["d1_rows_read"]), "d1_rows_written": Decimal(pub * per["d1_rows_written"]),
        "d1_storage_gb_month": Decimal(0),
        "durable_object_requests": Decimal(pub * per["durable_object_requests"]),
        "workers_logs_events_written": Decimal(pub * per["logs_events"]),
        "r2_infrequent_storage_gb_month": Decimal(0),
        "r2_infrequent_class_a": Decimal(a) if ia_possible else Decimal(0),
        "r2_infrequent_class_b": Decimal(b) if ia_possible else Decimal(0),
        "r2_infrequent_retrieval_gb": (nbytes / GB).quantize(Decimal("0.0001"), rounding=ROUND_UP) if ia_possible else Decimal(0),
    }
    return m


def _unit(metric: str) -> str:
    return ("operations" if metric.startswith(("r2_class", "r2_infrequent_class", "kv_reads", "kv_writes", "kv_lists", "kv_deletes", "workers_requests"))
            else "per Cloudflare billing page")


def build_request(plan: Dict[str, Any], policy: Dict[str, Any]) -> Dict[str, Any]:
    problems = validate_plan(plan)
    if problems:
        raise FinopsError("; ".join(problems))
    # The template assumes every key is STANDARD (the only case that can be zero-cost). If the owner attests any key as
    # INFREQUENT_ACCESS, evaluate() refuses the whole operation, so the infrequent-access increments never need to be non-zero here.
    inc = compute_increments(plan, {k: STANDARD for k in plan["keys"]})
    if_infrequent = compute_increments(plan, {k: INFREQUENT for k in plan["keys"]})
    metrics: Dict[str, Any] = {}
    for name in policy["minimum_required_metrics"]:
        metrics[name] = {"window_start_utc": None, "window_end_utc": None, "usage_measured_through_utc": None, "included": None,
                         "used_account_wide": None, "forecast_all_platforms_until_reset": None,
                         "proposed_increment_until_reset": str(inc.get(name, Decimal(0))), "unit": None}
    return {
        "schema": REQUEST_SCHEMA,
        "plan_sha256": sha256_bytes(canonical_json(plan)),
        "evidence_template": {
            "schema_version": 1, "source": "cloudflare_account_billing_and_analytics", "as_of_utc": None,
            "owner_verified": None, "current_account_plan_verified": None, "all_billing_products_accounted_for": None,
            "all_platforms_accounted_for": None, "platform_ids": [None] * policy["platform_count"],
            "plan_change": False, "new_paid_resource": False, "new_cron_trigger": False, "unbounded_r2_sync": False, "manual_override": False,
            "usage_based_overage_usd": None, "projected_usage_overage_usd": None, "metrics": metrics,
            "bounded_read": {
                "account_plan": None, "billing_period_start_utc": None, "billing_period_end_utc": None,
                "key_storage_classes": {k: None for k in plan["keys"]},
                "credential": {"name": None, "kind": None, "permission_groups": None, "bucket_scope": None, "account_scope_only": None,
                               "write_capable": None, "expires_at_utc": None, "ip_filtered": None,
                               "shared_with_publisher_or_verifier_token": None, "observed_via": None, "observed_at_utc": None},
                "evidence_files": [],
            }},
        "worst_case_increments": {k: str(v) for k, v in inc.items()},
        "increments_if_any_key_is_infrequent_access": {k: str(v) for k, v in if_infrequent.items() if k.startswith("r2_infrequent")},
        "fill_rules": ["values come only from the Cloudflare dashboard or analytics, never estimated", "credential VALUES are never written here",
                       "bounded_read.key_storage_classes must list STANDARD or INFREQUENT_ACCESS for every approved key"],
    }


def _missing(node: Any, path: str = "") -> List[str]:
    if node is None:
        return [path]
    if isinstance(node, dict):
        out: List[str] = []
        for k, v in node.items():
            out += _missing(v, f"{path}.{k}" if path else str(k))
        return out
    if isinstance(node, list):
        out = []
        for i, v in enumerate(node):
            out += _missing(v, f"{path}[{i}]")
        return out
    return []


def _digest(obj: Any) -> str:
    return sha256_bytes(canonical_json(obj))


def _result(decision: str, reasons: List[str], plan: Any, record: Any, **extra: Any) -> Dict[str, Any]:
    core = {"schema": DECISION_SCHEMA, "decision": decision, "reasons": reasons, "admitted": False, "requires_reviewer_receipt": True,
            "incremental_expenditure_expected_usd": "0" if decision == ALLOW else "UNDETERMINED", **extra}
    doc = dict(core)
    doc["receipt_skeleton"] = {
        "contract": "CURRENT_GENERATION_READ_FINOPS (the contract text is not in this repository; its owner must confirm this field mapping)",
        "reviewer_receipt": {"status": "NOT_ISSUED", "issued_by": None, "signature": None},
        "binds": {"plan_sha256": _digest(plan) if plan is not None else None, "evidence_sha256": _digest(record) if record is not None else None,
                  "decision_sha256": _digest(core), "generation_utc": (plan or {}).get("generation_utc") if isinstance(plan, dict) else None,
                  "effective_expires_at_utc": extra.get("effective_expires_at_utc")}}
    return doc


def _credential_problems(cred: Any, plan: Dict[str, Any], now: datetime, expires: datetime) -> List[str]:
    out: List[str] = []
    if not isinstance(cred, dict):
        return ["credential evidence missing"]
    if any(isinstance(v, str) and SECRETISH.search(v) for v in _strings(cred)):
        return ["credential block contains something shaped like a secret value: evidence must hold names and scopes only"]
    groups = cred.get("permission_groups")
    if not isinstance(groups, list) or not groups or not all(isinstance(g, str) and g for g in groups):
        out.append("credential.permission_groups: the permission names shown by the dashboard are required")
    else:
        for g in groups:
            if any(w in g.lower() for w in READ_ONLY_FORBIDDEN_WORDS):
                out.append(f"credential permission '{g}' is not read-only")
    if cred.get("write_capable") is not False:
        out.append("credential.write_capable must be attested false")
    if cred.get("bucket_scope") != [plan["bucket"]]:
        out.append("credential.bucket_scope must be exactly the approved bucket")
    if cred.get("account_scope_only") is not True:
        out.append("credential must be scoped to this account only")
    if cred.get("shared_with_publisher_or_verifier_token") is not False:
        out.append("credential must be its own token, not the publisher's or the verifier's")
    exp = parse_iso(str(cred.get("expires_at_utc") or ""))
    if exp is None:
        out.append("credential.expires_at_utc: required (a token without an expiry is refused)")
    elif exp <= now or exp < expires:
        out.append("credential expires before the receipt's effective expiry")
    return out


def _strings(node: Any) -> Iterable[str]:
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for v in node.values():
            yield from _strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from _strings(v)


def evaluate(plan: Any, record: Any, *, repo_root: Path, now: datetime, current_generation_utc: Optional[str] = None,
             artifact_digests: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Fail-closed decision for one bounded read. Every branch returns a decision document; nothing raises for bad evidence."""
    try:
        gate, policy = load_policy(repo_root)
    except (OSError, ValueError, FinopsError) as exc:
        return _result(INVALID_PLAN, [f"zero-overage policy unusable: {exc}"], plan, record)
    problems = validate_plan(plan)
    if problems:
        return _result(INVALID_PLAN, problems, plan, record)
    gen = parse_iso(plan["generation_utc"])
    plan_exp = parse_iso(plan["expires_at_utc"])
    limit = timedelta(minutes=float(policy["max_attestation_age_minutes"]))
    reasons: List[str] = []
    if plan_exp <= gen:
        reasons.append("expires_at_utc is not after generation_utc")
    if plan_exp - gen > limit:
        reasons.append(f"plan expiry exceeds generation + {int(limit.total_seconds() // 60)} minutes (the public freshness contract)")
    if now >= plan_exp:
        reasons.append("the plan has expired")
    if current_generation_utc is not None and parse_iso(current_generation_utc) != gen:
        reasons.append("the approved generation is no longer current (superseded): re-plan against the current generation")
    if reasons:
        return _result(DENY, reasons, plan, record)

    if not isinstance(record, dict):
        return _result(INSUFFICIENT, ["no evidence record supplied"], plan, record)
    blanks = _missing(record)
    if blanks:
        return _result(INSUFFICIENT, ["evidence is incomplete: every blank must come from the Cloudflare dashboard or analytics"], plan, record,
                       missing_fields=blanks[:200], missing_count=len(blanks))
    br = record.get("bounded_read")
    if not isinstance(br, dict):
        return _result(INSUFFICIENT, ["bounded_read block missing"], plan, record)

    classes = br.get("key_storage_classes")
    if not isinstance(classes, dict) or set(classes) != set(plan["keys"]) or any(v not in (STANDARD, INFREQUENT) for v in classes.values()):
        return _result(INSUFFICIENT, ["bounded_read.key_storage_classes must cover exactly the approved keys with STANDARD or INFREQUENT_ACCESS"],
                       plan, record)
    if any(v == INFREQUENT for v in classes.values()):
        return _result(DENY, ["an approved key is in Infrequent Access: retrieval and operations have no included allowance and would be billed"],
                       plan, record, infrequent_keys=sorted(k for k, v in classes.items() if v == INFREQUENT))
    need = compute_increments(plan, classes)

    metrics = record.get("metrics") if isinstance(record.get("metrics"), dict) else {}
    under = []
    for name, floor in need.items():
        try:
            declared = Decimal(str((metrics.get(name) or {}).get("proposed_increment_until_reset")))
        except Exception:                                   # noqa: BLE001  - any unparsable figure is "under-declared"
            declared = Decimal(-1)
        if declared < floor:
            under.append(f"{name}: declared increment {declared} is below the operation's worst case {floor}")
    if under:
        return _result(DENY, ["the evidence under-declares what this operation can consume"] + under, plan, record)

    snapshot = parse_iso(str(record.get("as_of_utc") or ""))
    effective = min(plan_exp, gen + limit, (snapshot + limit) if snapshot else plan_exp)
    cred_problems = _credential_problems(br.get("credential"), plan, now, effective)
    if cred_problems:
        return _result(DENY, cred_problems, plan, record, effective_expires_at_utc=iso(effective))
    try:
        cert = gate.certify(policy, record, now=now)
    except (ValueError, TypeError, KeyError) as exc:
        return _result(DENY, [f"account-wide zero-overage gate refused the snapshot: {exc}"], plan, record, effective_expires_at_utc=iso(effective))
    digests = dict(artifact_digests or {})
    declared_files = {f.get("name"): f.get("sha256") for f in (br.get("evidence_files") or []) if isinstance(f, dict)}
    mismatched = sorted(n for n, d in declared_files.items() if n in digests and digests[n] != d)
    if mismatched:
        return _result(DENY, ["evidence file digest does not match the supplied file"] + mismatched, plan, record)
    unlisted = sorted(set(digests) - set(declared_files))
    return _result(ALLOW, ["every check passed on the supplied snapshot; this is NOT an admission until an authenticated reviewer receipt is issued"],
                   plan, record, effective_expires_at_utc=iso(effective), account_headroom=cert["metrics"], snapshot_as_of_utc=cert["snapshot_as_of_utc"],
                   increments_checked={k: str(v) for k, v in need.items()}, evidence_file_sha256=digests, evidence_files_not_declared=unlisted,
                   qualification=cert["qualification"])
