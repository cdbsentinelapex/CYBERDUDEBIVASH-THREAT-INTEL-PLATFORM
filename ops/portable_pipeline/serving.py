"""Portable post-publication SERVING verification (offline snapshots; never fetches, never publishes, never needs a credential).

``verify.py`` (stage 11) proves the public origin serves the candidate's exact bytes. It cannot see the paid tiers (they need credentials the portable
pipeline must not hold) and says nothing about whether the four served surfaces describe the SAME advisories of the SAME generation. This module closes
that gap for snapshots the protected runtime hands over (public fetch results and/or authorised exports).

Full release certification (``CERTIFIED``) requires COMPLETE evidence:

* inventory - ``latest``, ``pro``, ``apex`` and ``top10`` are all supplied and non-empty;
* bytes - the canonical feed and every surface are bound to a valid 64-hex SHA-256 (normally read from ONE candidate manifest: ``verify.candidate_expected_hashes``);
* generation - every surface carries a strict ISO ``generated_at`` and they all fall inside ``max_skew_s`` (snapshots from different generations are rejected);
* membership - ``latest``/``pro``/``apex`` carry exactly the canonical feed's advisories; ``top10`` is a non-empty subset of at most N rows;
* identity - every served row has the canonical row's complete advisory identity, including its CVE set;
* TLP - the effective TLP of every served row (primary + secondary labels + evidence components + legacy-migration policy, through scripts/tlp_policy.py)
  is valid and never weaker than the canonical row's;
* servability - (``latest`` plus every supplied surface; the Worker's ONE canonical object is R2 ``latest.json``, never the repository's bare-list ``api/feed.json``) the gateway Worker's OWN predicates (``gateway_gate.py`` -> ``gateway_gate.mjs`` -> the real ``freshness-contract.js`` /
  ``stale-feed-policy.js`` / ``intel-static-proxy.js``) accept every served object at ``now``. Without that evidence a green certificate can describe bytes the
  Worker answers with HTTP 503, so its absence is the ``GATEWAY_PREDICATE_UNEVALUATED`` blocker and its refusal is a rejection.

Missing evidence is ``DIAGNOSTIC_NOT_CERTIFIED`` with ``certification_blockers``; contradicting evidence is ``REJECTED``. Entitlement shaping (FREE item cap,
per-tier field stripping) is the Worker's authority and is deliberately not re-implemented or relaxed: this proves only that no surface adds, drops,
re-identifies or de-classifies an advisory. No token is read and no record content is printed.
"""
from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from . import gateway_gate as GG
from . import reconcile as R
from .util import iso, parse_iso

SCHEMA = "cdb_serving_verification/1"
FULL_SURFACES = ("latest", "pro", "apex")
SUBSET_SURFACES = ("top10",)
ALL_SURFACES = FULL_SURFACES + SUBSET_SURFACES
MAX_SKEW_S = 900.0
POLICY_REASONS = R.POLICY_REASONS | {GG.TLP_UNVERIFIED}


def _surface(name: str, doc: Any, canon: Dict[str, Dict[str, Any]], ct: R.Contract, top_n: int) -> Dict[str, Any]:
    reasons: Dict[str, List[str]] = {}

    def add(code: str, ident: str) -> None:
        reasons.setdefault(code, []).append(ident)

    rows = R.items_of(doc, f"surface:{name}")
    if not rows:
        add("EMPTY_SURFACE", name)
    if isinstance(doc, dict) and isinstance(doc.get("count"), int) and not isinstance(doc["count"], bool) and doc["count"] != len(rows):
        add("COUNT_MISMATCH", f"declared={doc['count']} actual={len(rows)}")
    seen: Dict[str, int] = {}
    for r in rows:
        k = R.advisory_key(r)
        if k is None or R.missing_identity(r):
            add("MISSING_SOURCE_IDENTITY", k or "<no id>")
            if k is None:
                continue
        seen[k] = seen.get(k, 0) + 1
        if seen[k] == 2:
            add("DUPLICATE_ID", k)
        c = canon.get(k)
        if c is None:
            add("EXTRA_IN_SURFACE", k)
            continue
        if R.missing_identity(c):
            continue                                                # the canonical row's own incompleteness is reported once, below
        changed = R.identity_changes(r, c) if not R.missing_identity(r) else []
        if set(changed) - {"cve"}:
            add("IDENTITY_FIELDS_CHANGED", k)
        if "cve" in changed:
            add("CVE_IDENTITY_CHANGED", k)
        for code in R.tlp_vs_upstream(ct, r, [c]):
            add(code, k)
    if name in FULL_SURFACES:
        for k in sorted(set(canon) - set(seen)):
            add("MISSING_FROM_SURFACE", k)
    elif len(rows) > top_n:
        add("TOP_N_EXCEEDED", f"{len(rows)}>{top_n}")
    gen = parse_iso(doc.get("generated_at")) if isinstance(doc, dict) else None
    return {"name": name, "records": len(rows), "unique_ids": len(seen), "ok": not reasons, "generated_at": iso(gen) if gen else None,
            "reason_counts": {k: len(v) for k, v in sorted(reasons.items())}, "examples": {k: sorted(v)[:20] for k, v in sorted(reasons.items())},
            "_codes": sorted(reasons), "_gen": gen}


def verify_serving(canonical_doc: Any, surfaces: Dict[str, Any], *, contract: R.Contract, now: datetime,
                   expected_sha256: Optional[Dict[str, str]] = None, observed_sha256: Optional[Dict[str, str]] = None,
                   top_n: int = 10, max_skew_s: float = MAX_SKEW_S, binding: Optional[Dict[str, Any]] = None,
                   gateway: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    canon_rows = R.items_of(canonical_doc, "canonical")
    if not canon_rows:
        raise R.ReconcileError("EMPTY_CANONICAL")
    unknown = sorted(set(surfaces) - set(ALL_SURFACES))
    if unknown:
        raise R.ReconcileError("UNKNOWN_SURFACE:" + ",".join(unknown))
    canon: Dict[str, Dict[str, Any]] = {}
    codes: set = set()
    for r in canon_rows:
        k = R.advisory_key(r)
        if k is None or R.missing_identity(r):
            codes.add("MISSING_SOURCE_IDENTITY")
        if k is None:
            continue
        if k in canon:
            codes.add("DUPLICATE_CANONICAL_ID")
        canon.setdefault(k, r)
    results = [_surface(n, surfaces[n], canon, contract, top_n) for n in sorted(surfaces)]
    exp_names = ["canonical"] + list(ALL_SURFACES)
    evidence = R._evidence(expected_sha256, observed_sha256, exp_names)
    blockers: List[str] = []
    missing_inventory = [n for n in ALL_SURFACES if n not in surfaces]
    if missing_inventory:
        blockers.append("INVENTORY_INCOMPLETE")
    if any(e["status"] == "UNBOUND" for e in evidence):
        blockers.append("HASH_UNBOUND")
    if any(e["status"] == "MISMATCH" for e in evidence):
        codes.add("HASH_MISMATCH")
    gens = [r["_gen"] for r in results]
    span: Optional[float] = None
    if not results or any(g is None for g in gens):
        blockers.append("GENERATION_UNBOUND")
    else:
        span = (max(gens) - min(gens)).total_seconds()
        if span > max_skew_s:
            codes.add("CROSS_GENERATION_SNAPSHOTS")
        if (max(gens) - now).total_seconds() > max_skew_s:
            codes.add("GENERATION_IN_FUTURE")
    gw_rows = (gateway or {}).get("surfaces") or {}
    gw_valid = bool(gateway) and gateway.get("schema") == GG.SCHEMA and gateway.get("available") is True
    if gw_valid:
        codes |= set(gateway.get("reject_codes") or [])     # a surface the Worker refuses is a contradiction even if other roles are unevaluated
    if not gw_valid or GG.required_roles_missing(gateway, sorted(set(surfaces) | {"latest"})):
        blockers.append(GG.UNEVALUATED)                      # absence of Worker evidence is a blocker, never a pass
    for r in results:
        codes |= set(r.pop("_codes"))
        r.pop("_gen")
        if r["name"] in gw_rows:
            g = gw_rows[r["name"]]
            r["gateway"] = {k: g.get(k) for k in ("servable", "http_status", "gate", "reason")}
    verdict = R.REJECTED if codes else (R.DIAGNOSTIC if blockers else R.CERTIFIED)
    bound = not any(e["status"] != "MATCH" for e in evidence)
    return {"schema": SCHEMA, "verdict": verdict, "certified": verdict == R.CERTIFIED, "published": False, "evaluated_at": iso(now),
            "certification_blockers": [] if verdict == R.REJECTED else sorted(blockers), "missing_surfaces": missing_inventory,
            "canonical_records": len(canon_rows), "surfaces": results, "hashes": evidence, "bytes_fully_bound": bound,
            "generation": {"binding": ("CANDIDATE_MANIFEST" if binding and bound else "HASHES_AND_GENERATED_AT" if bound and span is not None else "UNBOUND"),
                           "generated_at_span_s": span, "max_skew_s": max_skew_s, **({k: binding[k] for k in ("candidate_id", "slot") if k in binding} if binding else {})},
            "gateway": {"evaluated": gw_valid, "unavailable_reason": None if gw_valid else ((gateway or {}).get("unavailable_reason") or ("NOT_SUPPLIED" if not gateway else "REPORT_INVALID")),
                        "worker_sources": (gateway or {}).get("worker_sources") or {}},
            "reject_codes": sorted(codes), "top_n": top_n,
            "exit_hint": "OK" if verdict == R.CERTIFIED else ("NOT_CERTIFIED" if verdict == R.DIAGNOSTIC else "POLICY_VIOLATION" if codes <= POLICY_REASONS else "INTEGRITY_FAILURE"),
            "note": "membership/identity/CVE/TLP/generation plus the Worker's own serving predicates; FREE/PRO/ENTERPRISE field shaping remains the Worker's authority and is not evaluated"}
