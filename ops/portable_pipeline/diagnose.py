"""Live HTTP 503 diagnostic receipt: what did customers get, what object produced it, and does the Worker's own code reproduce the same answer from that object?

Everything here is OFFLINE and read-only. It consumes (a) sanitised observations of the live routes (``cdb_gateway_observation/1``, produced by ``live_read.probe``),
(b) one local copy of the single R2 object the Worker reads (``api/v1/intel/latest.json``) plus its head metadata, (c) optionally the deployed Worker's commit and the
admission ledger, and returns one compact machine-readable receipt (``cdb_gateway_diagnostic_receipt/1``) of reason codes, statuses, counts, ages, timestamps and hashes. It never
contains advisory ids, titles, URLs, IOCs, record content, paths, response bodies or credentials.

The Worker's verdict is computed by ``gateway_gate`` (the Worker's own predicates through Node); nothing is mirrored here. The receipt separates:

* the **observed response** (route, status, the Worker's own reason code, the generation stamp the Worker reported),
* the **evaluated object** (present / missing / empty / unreadable; its SHA-256, size, ``generated_at``, record count),
* the **verdicts** of every modelled route at the observation instant and at the receipt instant,
* the **cause family** (stale / future / invalid stamp / structure / classification / node budget / object unavailable to the Worker / servable now),
* **parity** with the deployed Worker, the **clock** trust, and the **upstream** publication facts from the ledger (a hypothesis input, never a finding).

``root_cause.status`` is ``CONFIRMED`` only when every condition in ``root_cause.basis`` is PASS: a live 503 was observed, the object evidence is complete and was not changed after the
observation, the Worker predicates reproduce the SAME route status and reason from that object, the gate's Worker sources are byte-identical to the deployed commit, and the clock is
trusted. Anything else is ``NOT_CONFIRMED`` with the failing/unknown conditions listed. A receipt built from synthetic or repository files can never confirm a live cause.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import gateway_gate as GG
from .util import iso, parse_iso, read_json_or, sha256_file

SCHEMA = "cdb_gateway_diagnostic_receipt/1"
OBS_SCHEMA = "cdb_gateway_observation/1"
META_SCHEMA = "cdb_gateway_object_meta/1"
ROUTES = ("/api/health", "/api/v1/intel/latest.json", "/api/feed.json", "/api/platform/stats", "/api/v1/intel/last-verified.json")
# Routes the gateway answers 401/403 to an anonymous or unpaid caller since restricted-surface policy 1.2.0 (owner classification OD-1..OD-4: paid-only
# intelligence; workers/intel-gateway/src/restricted-surface-policy.js). That refusal happens BEFORE the freshness predicate runs, so it neither confirms nor
# contradicts the Worker's stale/unavailable verdict. It is classified REFUSED_BY_ACCESS_POLICY and excluded from the reproduction verdict; the public
# /api/health route stays the anonymous evidence for the freshness predicate. (Before 1.2.0 these two routes answered 503 with the predicate's own reason.)
ACCESS_POLICY_ROUTES = frozenset({"/api/v1/intel/latest.json", "/api/feed.json"})
OBJECT_STATES = ("present", "missing", "empty", "fetch_failed", "not_supplied")
CLOCK_TRUST_S = 120.0
_TOKEN = re.compile(r"^[A-Za-z0-9_.:-]{1,64}$")
_SCALARS = ("status", "reason", "error", "publication_state", "freshness_status", "freshness_reason", "state")
_NUMBERS = ("age_seconds", "max_age_seconds", "advisory_count", "count")
_NESTED = {"intelligence": ("status", "generated_at", "age_seconds", "max_age_seconds", "advisory_count"),
           "checks": ("intelligence_available", "intelligence_freshness", "publication_integrity", "r2_intel", "feed_index")}

#: Worker reason code -> cause family. Anything not listed is UNKNOWN_REASON (never guessed).
REASON_FAMILY = {
    "intelligence_stale": "OBJECT_STALE", "generated_at_in_future": "OBJECT_FUTURE_DATED", "generated_at_missing": "OBJECT_GENERATED_AT_INVALID",
    "generated_at_invalid": "OBJECT_GENERATED_AT_INVALID", "publication_count_mismatch": "OBJECT_STRUCTURE_INVALID", "invalid_intelligence_items": "OBJECT_STRUCTURE_INVALID",
    "no_intelligence_items": "OBJECT_STRUCTURE_INVALID", "invalid_feed_structure": "OBJECT_STRUCTURE_INVALID", "feed_unavailable": "OBJECT_UNAVAILABLE_TO_WORKER",
    "public_classification_unverified": "CLASSIFICATION_REJECTED", "snapshot_expired": "LAST_VERIFIED_SNAPSHOT_EXPIRED",
}
NEXT = {
    "OBJECT_STALE": "publish a fresh certified generation through the protected authority (docs/ops/FRESH_GENERATION_RUNBOOK.md); the 6 h window is not negotiable",
    "OBJECT_FUTURE_DATED": "regenerate with a correct generated_at; check the producing host clock",
    "OBJECT_GENERATED_AT_INVALID": "regenerate; the producer wrote a missing or non-ISO generated_at",
    "OBJECT_STRUCTURE_INVALID": "regenerate; fix the producer (count/items/ids), never the Worker",
    "OBJECT_UNAVAILABLE_TO_WORKER": "the Worker got null from R2: object missing, empty, unparseable, or a binding/R2 error; compare object_state and the bucket binding",
    "CLASSIFICATION_REJECTED": "regenerate through the TLP public boundary; see publication_standard for node-budget versus label problems",
    "NODE_BUDGET_EXCEEDED": "the object is over the Worker's node/depth budget: shrink the public object at the producer (2026-10-14 shape)",
    "LAST_VERIFIED_SNAPSHOT_EXPIRED": "the 720 h last-verified window elapsed: only a fresh generation recovers it",
    "OBJECT_MISSING": "publish a certified generation; the key does not exist in the bucket the Worker binds",
    "OBJECT_EMPTY": "publish a certified generation; the stored object has zero bytes",
    "OBJECT_UNPARSEABLE": "the stored bytes are not UTF-8 JSON (see encoding_assessment); fix the producer/uploader, re-publish",
    "OBJECT_SERVABLE_NOW": "the object passes the Worker's predicates now: look at the deployment (parity), the bucket binding, caches and whether the object changed after the observation",
    "UNKNOWN_REASON": "the observed reason is not in the Worker's published reason table: capture the response reason code and compare with the deployed version",
    "UNEVALUATED": "the Worker predicates could not be run (Node or Worker sources): fix the environment, then re-run",
}


def _safe_token(v: Any) -> Optional[str]:
    return v if isinstance(v, str) and _TOKEN.match(v) else None


def _num(v: Any) -> Optional[float]:
    return v if isinstance(v, (int, float)) and not isinstance(v, bool) and -1e12 < v < 1e12 else None


def sanitize_body(body: Any) -> Dict[str, Any]:
    """Whitelist of response-body fields that are safe to keep: closed-alphabet tokens, bounded numbers and strict ISO stamps. Everything else is dropped."""
    out: Dict[str, Any] = {}
    if not isinstance(body, dict):
        return out

    def scalar(src: Dict[str, Any], key: str, dst: Dict[str, Any]) -> None:
        v = src.get(key)
        if key in _NUMBERS:
            if _num(v) is not None:
                dst[key] = v
        elif key == "generated_at":
            if parse_iso(v) is not None:
                dst[key] = v
        elif key in ("live_data_available",):
            if isinstance(v, bool):
                dst[key] = v
        elif _safe_token(v):
            dst[key] = v

    for k in (*_SCALARS, *_NUMBERS, "generated_at", "live_data_available"):
        scalar(body, k, out)
    for parent, keys in _NESTED.items():
        sub = body.get(parent)
        if isinstance(sub, dict):
            d: Dict[str, Any] = {}
            for k in keys:
                scalar(sub, k, d)
            if d:
                out[parent] = d
    return out


def sanitize_observations(doc: Any) -> Dict[str, Any]:
    """Validate a ``cdb_gateway_observation/1`` document. Returns ``{"ok", "observations", "clock_skew_seconds", "problems"}``; unknown routes/fields are dropped, never trusted."""
    problems: List[str] = []
    out: List[Dict[str, Any]] = []
    skew = None
    if not isinstance(doc, dict) or doc.get("schema") != OBS_SCHEMA or not isinstance(doc.get("observations"), list):
        return {"ok": False, "observations": [], "clock_skew_seconds": None, "problems": ["OBSERVATION_SCHEMA"]}
    if _num(doc.get("clock_skew_seconds")) is not None:
        skew = float(doc["clock_skew_seconds"])
    for o in doc["observations"]:
        if not isinstance(o, dict) or o.get("route") not in ROUTES:
            problems.append("OBSERVATION_ROUTE_UNKNOWN")
            continue
        at = parse_iso(o.get("observed_at"))
        st = o.get("http_status")
        if at is None or not isinstance(st, int) or isinstance(st, bool) or not 100 <= st <= 599:
            problems.append("OBSERVATION_INVALID")
            continue
        out.append({"route": o["route"], "observed_at": iso(at), "http_status": st, "transport_error": _safe_token(o.get("transport_error")), "body": sanitize_body(o.get("body"))})
    return {"ok": bool(out) and not problems, "observations": out, "clock_skew_seconds": skew, "problems": sorted(set(problems))}


def sanitize_meta(doc: Any) -> Dict[str, Any]:
    """Head-object metadata (``cdb_gateway_object_meta/1``): size, last-modified and a boolean for the ETag's presence. The ETag value itself is not kept."""
    if not isinstance(doc, dict) or doc.get("schema") != META_SCHEMA:
        return {}
    out: Dict[str, Any] = {}
    cl = doc.get("content_length")
    if isinstance(cl, int) and not isinstance(cl, bool) and cl >= 0:
        out["content_length"] = cl
    lm = parse_iso(doc.get("last_modified"))
    if lm is not None:
        out["last_modified"] = iso(lm)
    if _safe_token(doc.get("bucket_binding")):
        out["bucket_binding"] = doc["bucket_binding"]
    if doc.get("state") in OBJECT_STATES:
        out["state"] = doc["state"]
    return out


def _ledger_summary(state_dir: Optional[Path], now: datetime) -> Dict[str, Any]:
    if state_dir is None:
        return {"supplied": False}
    d = read_json_or(Path(state_dir) / "admission_ledger.json", None)
    if not isinstance(d, dict) or d.get("schema") != "cdb_admission_ledger/1":
        return {"supplied": True, "readable": False}
    last = parse_iso(d.get("last_published_generation_at"))
    return {"supplied": True, "readable": True, "last_published_slot": d.get("last_published_slot") or None,
            "last_published_generation_at": iso(last) if last else None, "last_published_generation_age_s": int((now - last).total_seconds()) if last else None,
            "unresolved_reservations": len(d.get("reservations") or {}), "blocked_slots": len(d.get("blocked_slots") or {}),
            "unverified_publications": len(d.get("unverified_publications") or [])}


def _predicted(row: Optional[Dict[str, Any]], route: str) -> Optional[Dict[str, Any]]:
    r = ((row or {}).get("routes") or {}).get(route)
    return r if isinstance(r, dict) and r.get("status") is not None else None


def _compare(obs: Dict[str, Any], predicted: Optional[Dict[str, Any]]) -> str:
    if obs.get("transport_error"):
        return "TRANSPORT_ERROR"                                   # no HTTP response was obtained: this route says nothing either way
    if obs.get("route") in ACCESS_POLICY_ROUTES and obs.get("http_status") in (401, 403):
        return "REFUSED_BY_ACCESS_POLICY"                          # paid-only route (policy 1.2.0): refused before the freshness predicate ran
    if predicted is None:
        return "NOT_EVALUATED"
    if obs["http_status"] != predicted["status"]:
        return "STATUS_DIFFERS"
    if obs["http_status"] == 200:
        return "REPRODUCED"
    seen = (obs.get("body") or {}).get("reason") or ((obs.get("body") or {}).get("intelligence") or {}).get("reason")
    return "REPRODUCED" if seen and seen == predicted.get("reason") else "REASON_DIFFERS" if seen else "REASON_NOT_OBSERVED"


def _reproduction(comparisons: List[Dict[str, Any]], refused: List[Dict[str, Any]], unavailable_family: bool) -> str:
    """PASS only if EVERY observed route is explained by the Worker's own verdict. One route the predicates contradict is FAIL; one they cannot judge keeps it UNKNOWN."""
    if any(c["match"] in ("STATUS_DIFFERS", "REASON_DIFFERS") for c in comparisons):
        return "FAIL"
    if not refused:
        return "UNKNOWN"
    if unavailable_family:                                         # the object cannot be judged: the Worker's documented answer is feed_unavailable
        seen = {c["observed_reason"] for c in refused}
        return "PASS" if seen == {"feed_unavailable"} else ("FAIL" if seen - {None, "feed_unavailable"} else "UNKNOWN")
    judged = [c for c in comparisons if c["match"] != "REFUSED_BY_ACCESS_POLICY"]      # a policy refusal is not evidence about the predicate either way
    return "PASS" if judged and all(c["match"] == "REPRODUCED" for c in judged) else "UNKNOWN"


def diagnose(*, now: datetime, observations: Optional[Dict[str, Any]] = None, object_file: Optional[Path] = None, object_state: Optional[str] = None,
             object_meta: Optional[Dict[str, Any]] = None, deployed_commit: Optional[str] = None, parity_repo: Optional[Path] = None, state_dir: Optional[Path] = None,
             node: str = "node", synthetic_inputs: bool = False) -> Dict[str, Any]:
    """Build the receipt. ``synthetic_inputs`` marks a receipt built from repository/test files: it can never confirm a live cause."""
    obs = sanitize_observations(observations) if observations is not None else {"ok": False, "observations": [], "clock_skew_seconds": None, "problems": ["NO_OBSERVATIONS"]}
    meta = sanitize_meta(object_meta) if object_meta is not None else {}
    live = [o for o in obs["observations"] if o["http_status"] >= 500 or o["http_status"] == 200]
    obs_at = parse_iso(min((o["observed_at"] for o in obs["observations"]), default=None))
    obj: Dict[str, Any] = {"state": object_state if object_state in OBJECT_STATES else ("present" if object_file else "not_supplied"), "sha256": None, "bytes": None,
                           "generated_at": None, "records": None, "count_declared": None, "last_modified": meta.get("last_modified"), "bucket_binding": meta.get("bucket_binding")}
    gate_at_obs = gate_now = None
    verdict_obs: Dict[str, Any] = {}
    verdict_now: Dict[str, Any] = {}
    enc = "NOT_APPLICABLE"
    evaluated = False
    if object_file is not None and Path(object_file).is_file():
        f = Path(object_file)
        obj["bytes"], obj["sha256"] = f.stat().st_size, sha256_file(f)
        if obj["bytes"] == 0:
            obj["state"] = "empty"
        else:
            gate_now = GG.evaluate({"latest": f}, now=now, node=node)
            if obs_at is not None:
                gate_at_obs = GG.evaluate({"latest": f}, now=obs_at, node=node)
            evaluated = bool(gate_now.get("available"))
            row_now = (gate_now.get("surfaces") or {}).get("latest") if evaluated else None
            row_obs = (gate_at_obs.get("surfaces") or {}).get("latest") if gate_at_obs and gate_at_obs.get("available") else None
            if row_now:
                h = row_now.get("health") or {}
                obj.update({"generated_at": h.get("generated_at"), "records": row_now.get("records"), "age_seconds_now": h.get("age_seconds")})
                verdict_now = {"latest": {k: row_now.get(k) for k in ("http_status", "gate", "reason", "servable")}, "routes": row_now.get("routes") or {},
                               "publication_standard": row_now.get("publication_standard")}
                if row_now.get("reason") in ("ENCODING_UTF16_LOCAL_COPY", "NOT_JSON", "FILE_MISSING_OR_OUT_OF_BOUNDS"):
                    obj["state"] = "unparseable" if row_now.get("reason") != "FILE_MISSING_OR_OUT_OF_BOUNDS" else obj["state"]
            if row_obs:
                verdict_obs = {"latest": {k: row_obs.get(k) for k in ("http_status", "gate", "reason", "servable")}, "routes": row_obs.get("routes") or {},
                               "age_seconds_at_observation": (row_obs.get("health") or {}).get("age_seconds")}
            reason = (row_now or {}).get("reason")
            if reason == "ENCODING_UTF16_LOCAL_COPY":
                cl = meta.get("content_length")
                enc = "UNDETERMINED_NO_METADATA" if cl is None else ("STORED_OBJECT_UTF16" if cl == obj["bytes"] else "LOCAL_COPY_MANGLED_STORED_SIZE_DIFFERS")
    elif obj["state"] == "present":
        obj["state"] = "not_supplied"
    obj["encoding_assessment"] = enc

    comparisons = []
    for o in obs["observations"]:
        pred = _predicted({"routes": verdict_obs.get("routes")}, o["route"]) if verdict_obs else None
        comparisons.append({"route": o["route"], "observed_status": o["http_status"], "observed_reason": (o["body"].get("reason") or (o["body"].get("intelligence") or {}).get("reason")),
                            "worker_generated_at": o["body"].get("generated_at") or (o["body"].get("intelligence") or {}).get("generated_at"),
                            "predicted_status": pred.get("status") if pred else None, "predicted_reason": pred.get("reason") if pred else None, "match": _compare(o, pred)})

    # cause family
    latest_pred = verdict_obs.get("latest") if verdict_obs else None
    family = "UNEVALUATED"
    detail: Optional[str] = None
    st = obj["state"]
    if st in ("missing", "empty"):
        family = "OBJECT_MISSING" if st == "missing" else "OBJECT_EMPTY"
    elif st == "unparseable":
        family = "OBJECT_UNPARSEABLE"
    elif st == "fetch_failed":
        family = "UNEVALUATED"
        detail = "OBJECT_FETCH_FAILED"
    elif evaluated and (latest_pred or verdict_now.get("latest")):
        pred = latest_pred or verdict_now["latest"]
        if pred.get("servable"):
            family = "OBJECT_SERVABLE_NOW"
        else:
            fam = REASON_FAMILY.get(pred.get("reason") or "", "UNKNOWN_REASON")
            ps = (verdict_obs.get("publication_standard") or verdict_now.get("publication_standard") or {}) if fam == "CLASSIFICATION_REJECTED" else {}
            family = "NODE_BUDGET_EXCEEDED" if fam == "CLASSIFICATION_REJECTED" and ps.get("node_budget_exceeded") else fam
            detail = pred.get("reason")
    elif evaluated is False and gate_now is not None:
        detail = _safe_token(gate_now.get("unavailable_reason"))

    # parity, clock, upstream
    if deployed_commit:
        par = GG.deployed_parity(deployed_commit, repo=parity_repo)
        parity = {"status": "OK" if par["ok"] else ("DIFFERS" if par["differing"] else "UNVERIFIABLE"), "differing": par["differing"], "unverifiable": par["unverifiable"], "commit": deployed_commit if par.get("commit_format_ok") else None}
    else:
        parity = {"status": "NOT_SUPPLIED", "differing": [], "unverifiable": [], "commit": None}
    skew = obs.get("clock_skew_seconds")
    clock = {"skew_seconds": skew, "trusted": None if skew is None else abs(skew) <= CLOCK_TRUST_S}
    upstream = _ledger_summary(state_dir, now)
    hypothesis = None
    if family in ("OBJECT_STALE", "OBJECT_MISSING", "OBJECT_EMPTY") and upstream.get("readable"):
        if upstream["unresolved_reservations"] or upstream["blocked_slots"] or upstream["unverified_publications"]:
            hypothesis = "PUBLICATION_HELD_OR_INTERRUPTED"
        elif upstream.get("last_published_generation_age_s") is None or upstream["last_published_generation_age_s"] > 6 * 3600:
            hypothesis = "NO_RECENT_PUBLICATION_RECORDED"

    # root-cause confirmation: every condition must be PASS
    refused = [c for c in comparisons if c["observed_status"] >= 500 and c["match"] != "TRANSPORT_ERROR"]
    unavailable_family = family in ("OBJECT_MISSING", "OBJECT_EMPTY", "OBJECT_UNPARSEABLE")
    reproduction = _reproduction(comparisons, refused, unavailable_family)
    lm = parse_iso(meta.get("last_modified"))
    evidence_complete = bool(obj["sha256"]) or st in ("missing", "empty") or (st == "unparseable" and bool(obj["sha256"]))
    basis = {
        "live_refusal_observed": "PASS" if refused else "FAIL",
        "object_evidence_complete": "PASS" if evidence_complete and st not in ("not_supplied", "fetch_failed") else "FAIL",
        "object_unchanged_since_observation": "UNKNOWN" if lm is None or obs_at is None else ("PASS" if lm <= obs_at else "FAIL"),
        "worker_predicates_reproduce_observed_reason": reproduction,
        "deployed_worker_parity": {"OK": "PASS", "NOT_SUPPLIED": "UNKNOWN"}.get(parity["status"], "FAIL"),
        "clock_trusted": "UNKNOWN" if clock["trusted"] is None else ("PASS" if clock["trusted"] else "FAIL"),
        "inputs_are_live_not_synthetic": "FAIL" if synthetic_inputs else "PASS",
    }
    confirmed = all(v == "PASS" for v in basis.values())
    root = {"status": "CONFIRMED" if confirmed else "NOT_CONFIRMED", "family": family if confirmed else None, "candidate_family": family, "basis": basis,
            "missing_or_failed": sorted(k for k, v in basis.items() if v != "PASS")}
    return {"schema": SCHEMA, "produced_at": iso(now), "published": False, "read_only": True,
            "observed": {"problems": obs["problems"], "count": len(obs["observations"]), "first_observed_at": iso(obs_at) if obs_at else None, "routes": comparisons,
                         "live_status_counts": {str(s): sum(1 for o in obs["observations"] if o["http_status"] == s) for s in sorted({o["http_status"] for o in obs["observations"]})},
                         "transport_errors": sorted({o["transport_error"] for o in obs["observations"] if o.get("transport_error")}), "ok_responses": len(live) - len(refused) if live else 0},
            "object": obj, "verdict_at_observation": verdict_obs, "verdict_now": verdict_now, "cause": {"family": family, "reason_code": detail, "hypothesis": hypothesis,
                                                                                                          "next": NEXT.get(family)},
            "deployed_worker": parity, "clock": clock, "upstream": upstream, "root_cause": root,
            "worker_sources": GG.worker_source_digests(GG.PACKAGE_ROOT),
            "note": "A receipt describes evidence; it never recovers anything and never authorizes publication. NOT_CONFIRMED is the default."}
