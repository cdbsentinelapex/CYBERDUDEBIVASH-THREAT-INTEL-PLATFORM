"""Archive / persistence reconciliation contract (offline, read-only, never publishes).

Why this exists
---------------
The canonical (enriched) feed is NOT required to be a subset of the raw ingestion manifest (``data/stix/feed_manifest.json``, R2 key
``intel/feed_manifest.json``). The repository itself documents the reasons (``scripts/api_dashboard_contract_validator.py``): two generators hash
the same advisory to different IDs, multi-CVE CISA-KEV bulletins are never emitted into the manifest, and the feed can be newer than the last
manifest sync. The persistence engine (``scripts/intel_persistence_engine.py``) is the authority that records every ingested advisory in its
retention registry, keyed by a deduplication fingerprint. So "is a canonical record accounted for" has three authoritative answers, in order:

1. ``RAW_BOUND`` / ``ARCHIVE_BOUND`` - a payload-bearing source (raw manifest or an archive file) holds an entry with the same advisory key AND the
   same identity fingerprint. Enrichment fields may differ (that is what enrichment is); identity fields may not.
2. ``RETENTION_BOUND`` - no payload source has it, but ONE retention-registry entry binds it: same ``intel_id``, same deduplication fingerprint
   (registry key), same content fingerprint, and a valid retention policy. This is METADATA. It proves the advisory was ingested and is retained;
   it does NOT prove the archived payload is intact, so the verdict says so (``payload_integrity: UNPROVEN``).
3. Anything else is rejected: ``MISSING`` (no binding anywhere), ``AMBIGUOUS_*`` (more than one candidate), ``IDENTITY_*`` (an entry exists but its
   fingerprints disagree: an unsafe transformation), ``TLP_WEAKENED``, ``RETENTION_*`` (policy violated).

The identity functions are not re-implemented: they are loaded from the persistence engine's own source by AST (``load_contract``), exactly like
``tests/test_manifest_advisory_identity.py`` does for the manifest dedup. Importing the engine would create ``data/intelligence_repository`` as a side
effect; loading only the function definitions does not. The engine file's SHA-256 is recorded in every report so a result is bound to the exact
implementation that produced the registry fingerprints.

Full release certification needs COMPLETE evidence: every input bound to an expected SHA-256, every record bound to a payload source, no
unexplained content modification, and an effective TLP (primary + secondary labels + evidence components, legacy-migration policy) that is valid on both
sides and never weaker than upstream. Anything less is reported as DIAGNOSTIC_NOT_CERTIFIED with the blockers named.

Nothing here writes to production, calls a network, reads a credential, or changes TLP / FREE-PRO-ENTERPRISE entitlements.
"""
from __future__ import annotations

import __future__
import ast
import hashlib
import re
import types
import typing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .util import iso, sha256_bytes

SCHEMA = "cdb_archive_reconciliation/1"
ENGINE_REL = "scripts/intel_persistence_engine.py"
TLP_REL = "scripts/tlp_policy.py"
LIST_KEYS = ("items", "advisories", "data", "intel")
CAP = 200                         # entries listed per class; the full class is still counted and hashed

# Verdict / provenance vocabulary (stable; consumed by the Windows handoff). CERTIFIED is the ONLY full-release-certification verdict;
# DIAGNOSTIC_NOT_CERTIFIED is explicitly not one (``certification_blockers`` says why); REJECTED means a record or input is unsafe.
CERTIFIED = "CERTIFIED"
DIAGNOSTIC = "DIAGNOSTIC_NOT_CERTIFIED"
REJECTED = "REJECTED"
RAW_BOUND, ARCHIVE_BOUND, RETENTION_BOUND = "RAW_BOUND", "ARCHIVE_BOUND", "RETENTION_BOUND"

# Reject reasons that are integrity/identity failures (exit 7) versus policy failures (exit 6).
POLICY_REASONS = frozenset({"TLP_WEAKENED", "TLP_LABEL_MISSING_OR_INVALID", "UPSTREAM_TLP_MISSING_OR_INVALID", "CONFLICTING_UPSTREAM_TLP",
                            "RETENTION_EXPIRED", "RETENTION_PERMANENCE_DOWNGRADE", "RETENTION_POLICY_INCONSISTENT"})
HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.IGNORECASE)
CVE_FIELDS = ("cves", "cve_ids", "cve_id")
TLP_LABEL_FIELDS = ("tlp", "tlp_label")       # label-only fields: validated by the effective-TLP comparison, never free content

# What enrichment legitimately rewrites on a canonical record (the categories observed in the production evidence). Names only; anything else
# that differs is REPORTED as ``other`` and never silently accepted as "explained".
ENRICHMENT_CATEGORIES: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("quality_score", re.compile(r"^(iq_|_?quality|_score|enrichment_score)")),
    ("apex_score", re.compile(r"^apex")),
    ("confidence", re.compile(r"^confidence")),
    ("attribution", re.compile(r"^(actor_|mitre_group)")),
    ("corroboration", re.compile(r"^corroborating")),
    ("report_url", re.compile(r"(^|_)(report|pdf)_url$")),
    ("sla", re.compile(r"(^|_)sla|^action_deadline")),
    ("enrichment_timestamp", re.compile(r"(enriched|processed|hardened|generated)_at$")),
)


class ReconcileError(ValueError):
    """Input or contract problem (fail closed). ``args[0]`` is a stable reason code."""


@dataclass(frozen=True)
class Contract:
    """The persistence engine's own identity / retention functions, loaded without executing the module."""
    content_hash: Callable[[Dict], str]
    dedupe_hash: Callable[[Dict], str]
    is_permanent: Callable[[Dict], bool]
    retention_days: Callable[[Dict], Optional[int]]
    parse_ts: Callable[[Any], Optional[datetime]]
    retention_table: Dict[str, Optional[int]]
    source_sha256: str
    tlp: Any                      # scripts/tlp_policy.py executed from source: parse_label, publication_decision, _upstream_labels, scan_tlp_tokens
    tlp_policy: Dict[str, Any]    # config/tlp_publication_policy.json through the module's own fail-closed loader (legacy migration + approved collectors)
    tlp_labels: Tuple[str, ...]
    tlp_sha256: str


def load_contract(repo: Path) -> Contract:
    eng = Path(repo) / ENGINE_REL
    try:
        raw = eng.read_bytes()
        tree = ast.parse(raw.decode("utf-8"), filename=str(eng))
    except (OSError, SyntaxError, UnicodeDecodeError) as exc:
        raise ReconcileError("CONTRACT_UNAVAILABLE") from exc
    want_fn = {"_content_hash", "_dedupe_hash", "_is_permanent", "_retention_days", "_parse_timestamp"}
    want_const = {"RETENTION_DAYS", "PERMANENT_KEYWORDS"}
    body: List[ast.stmt] = []
    seen = set()
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in want_fn:
            body.append(node); seen.add(node.name)
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            tgt = node.targets[0] if isinstance(node, ast.Assign) else node.target
            if isinstance(tgt, ast.Name) and tgt.id in want_const:
                body.append(node); seen.add(tgt.id)
    if seen != want_fn | want_const:
        raise ReconcileError("CONTRACT_UNAVAILABLE")
    ns: Dict[str, Any] = {"hashlib": hashlib, "datetime": datetime, "timezone": timezone, "timedelta": timedelta}
    ns.update({n: getattr(typing, n) for n in ("Any", "Dict", "List", "Optional", "Set", "Tuple")})
    code = compile(ast.Module(body=body, type_ignores=[]), str(eng), "exec", flags=__future__.annotations.compiler_flag)
    exec(code, ns)                                                                         # only def/assign nodes: no side effects
    tlp, tlp_sha = _load_tlp(Path(repo))
    return Contract(content_hash=ns["_content_hash"], dedupe_hash=ns["_dedupe_hash"], is_permanent=ns["_is_permanent"],
                    retention_days=ns["_retention_days"], parse_ts=ns["_parse_timestamp"], retention_table=dict(ns["RETENTION_DAYS"]),
                    source_sha256=sha256_bytes(raw), tlp=tlp,
                    tlp_policy=tlp.load_policy(Path(repo) / "config" / "tlp_publication_policy.json"), tlp_labels=tuple(tlp.LABELS_V2),
                    tlp_sha256=tlp_sha)


def _load_tlp(repo: Path):
    """The platform's own TLP label parser/ordering, executed from source (no import machinery: that would write ``__pycache__`` into the repo)."""
    path = repo / TLP_REL
    try:
        raw = path.read_bytes()
        code = compile(raw, str(path), "exec", dont_inherit=True)
    except (OSError, SyntaxError, ValueError) as exc:
        raise ReconcileError("CONTRACT_UNAVAILABLE") from exc
    mod = types.ModuleType("_cdb_tlp_policy_reconcile")
    mod.__file__ = str(path)
    exec(code, mod.__dict__)                                                               # module level only defines names (no I/O)
    if not all(hasattr(mod, n) for n in ("LABELS_V2", "parse_label", "publication_decision", "load_policy", "_upstream_labels", "scan_tlp_tokens")):
        raise ReconcileError("CONTRACT_UNAVAILABLE")
    return mod, sha256_bytes(raw)


# --------------------------------------------------------------------------------------------------------------------------- inputs
def items_of(doc: Any, label: str) -> List[Dict[str, Any]]:
    if isinstance(doc, list):
        rows = doc
    elif isinstance(doc, dict):
        rows = next((doc[k] for k in LIST_KEYS if isinstance(doc.get(k), list)), None)
        if rows is None:
            raise ReconcileError(f"INVALID_INPUT:{label}")
    else:
        raise ReconcileError(f"INVALID_INPUT:{label}")
    if any(not isinstance(r, dict) for r in rows):
        raise ReconcileError(f"INVALID_INPUT:{label}")
    return rows


def normalize_sha256(value: Any, name: str) -> str:
    """A digest is exactly 64 hex characters. Anything else (short, padded, non-hex, non-string) is an input error, never a comparison."""
    if not isinstance(value, str) or not HEX64.match(value):
        raise ReconcileError(f"MALFORMED_SHA256:{name}")
    return value.lower()


def advisory_key(rec: Dict[str, Any]) -> Optional[str]:
    """Advisory identity as the manifest dedup defines it (L1): the internal ``id``, falling back to ``stix_id`` for legacy records.
    ``stix_id`` is never used to collapse two distinct internal ids (tests/test_manifest_advisory_identity.py)."""
    for f in ("id", "stix_id"):
        v = rec.get(f)
        if isinstance(v, str) and v.strip():
            return v
    return None


def engine_intel_id(rec: Dict[str, Any]) -> Optional[str]:
    """The ``intel_id`` the persistence engine writes for this record (``build_item_metadata``: stix_id, then id)."""
    for f in ("stix_id", "id"):
        v = rec.get(f)
        if isinstance(v, str) and v.strip():
            return v
    return None


def _ids_digest(ids: Sequence[str]) -> str:
    return sha256_bytes("\n".join(sorted(ids)).encode("utf-8"))


def _utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


# ------------------------------------------------------------------------------------------------------------------ identity binding
def _text(v: Any) -> str:
    return v.strip() if isinstance(v, str) else ""


def source_ref(rec: Dict[str, Any]) -> str:
    return _text(rec.get("source_url")) or _text(rec.get("link"))


def date_of(rec: Dict[str, Any]) -> str:
    return (_text(rec.get("timestamp")) or _text(rec.get("published_at")))[:10]


def missing_identity(rec: Dict[str, Any]) -> List[str]:
    """Identity inputs the engine fingerprints (key, title, source reference, date). A record without them cannot be bound to anything."""
    out = []
    if advisory_key(rec) is None:
        out.append("id")
    if not _text(rec.get("title")):
        out.append("title")
    if not source_ref(rec):
        out.append("source_url")
    if not date_of(rec):
        out.append("timestamp")
    return out


def cve_set(rec: Dict[str, Any]) -> frozenset:
    """Every CVE the record is about, across the fields the persistence engine / publisher / feed use. CVEs are part of the engine's dedupe fingerprint."""
    vals: List[Any] = []
    for f in CVE_FIELDS:
        v = rec.get(f)
        vals += v if isinstance(v, list) else [v]
    ibt = rec.get("iocs_by_type")
    if isinstance(ibt, dict) and isinstance(ibt.get("cve"), list):
        vals += ibt["cve"]
    return frozenset(m.upper() for v in vals if isinstance(v, str) for m in CVE.findall(v))


def identity_changes(c: Dict[str, Any], u: Dict[str, Any]) -> List[str]:
    """Names of identity inputs that differ between two COMPLETE records (callers reject incomplete ones first). Enrichment is not identity.

    ``stix_id`` is a legacy alias two generators are documented to hash differently, so it is compared only when either side lacks an internal ``id``.
    """
    out = []
    if c.get("id") and u.get("id") and c["id"] != u["id"]:
        out.append("id")
    if not (c.get("id") and u.get("id")) and _text(c.get("stix_id")) != _text(u.get("stix_id")):
        out.append("stix_id")
    if _text(c.get("title"))[:200] != _text(u.get("title"))[:200]:
        out.append("title")
    if source_ref(c) != source_ref(u):
        out.append("source_url")
    if date_of(c) != date_of(u):
        out.append("timestamp")
    if cve_set(c) != cve_set(u):
        out.append("cve")
    return out


def effective_tlp(ct: Contract, rec: Dict[str, Any]) -> Dict[str, Any]:
    """Effective TLP of one record, through the platform's OWN policy module (scripts/tlp_policy.py): primary label, secondary ``tlp_label``,
    labels on evidence/merge components, free-text ``classification``, operator legacy-WHITE migration and approved first-party collectors.
    ``rank`` is 0 for the most restrictive label; ``None`` means the label cannot be trusted (missing, invalid, unmigrated v1) and is never read as permissive.
    """
    t, clear = ct.tlp, len(ct.tlp_labels) - 1
    decision = t.publication_decision(rec, ct.tlp_policy)
    ranks: List[int] = []
    problems: List[str] = []

    def take(raw: Any, primary: bool) -> None:
        p = t.parse_label(raw)
        if p["status"] == "VALID":
            ranks.append(ct.tlp_labels.index(p["label"]))
        elif p["status"] == "LEGACY_V1":
            if ct.tlp_policy.get("legacy_white_treated_as_clear"):
                ranks.append(clear)
            else:
                problems.append("LEGACY_UNMIGRATED")
        elif p["status"] == "MISSING":
            if primary:
                if decision["allowed"]:
                    ranks.append(clear)                    # operator-approved first-party-public assignment (the policy's own rule)
                else:
                    problems.append("MISSING")
        else:
            problems.append("INVALID")

    take(rec.get("tlp"), True)
    for raw in t._upstream_labels(rec):
        take(raw, False)
    for tok in t.scan_tlp_tokens(rec.get("classification")):
        take(tok, False)
    return {"rank": None if problems or not ranks else min(ranks), "problems": sorted(set(problems)),
            "publishable": bool(decision["allowed"]), "decision_code": decision["reason_code"]}


def _tlp_vs_upstream(ct: Contract, rec: Dict[str, Any], upstream: Optional[List[Dict[str, Any]]]) -> List[str]:
    reasons: List[str] = []
    cr = effective_tlp(ct, rec)
    if cr["rank"] is None:
        reasons.append("TLP_LABEL_MISSING_OR_INVALID")
    if upstream:
        ups = [effective_tlp(ct, u) for u in upstream]
        if len({u["rank"] for u in ups}) > 1:
            reasons.append("CONFLICTING_UPSTREAM_TLP")
        elif ups[0]["rank"] is None:
            reasons.append("UPSTREAM_TLP_MISSING_OR_INVALID")
        elif cr["rank"] is not None and (cr["rank"] > ups[0]["rank"] or (cr["publishable"] and not ups[0]["publishable"])):
            reasons.append("TLP_WEAKENED")
    return reasons


tlp_vs_upstream = _tlp_vs_upstream


def _semantic_equal(k: str, c: Dict[str, Any], r: Dict[str, Any]) -> bool:
    """True when two textually different values carry the same MEANING, so the difference is not a content modification.

    CVE fields compare as normalized CVE sets (case/format only); ``iocs_by_type`` compares with its ``cve`` list normalized; ``stix_id`` is the documented legacy alias
    two generators hash differently, so it only differs harmlessly when both sides carry the same internal ``id`` (otherwise ``identity_changes`` already rejects).
    """
    if k in CVE_FIELDS:
        return cve_set({k: c.get(k)}) == cve_set({k: r.get(k)})
    if k == "iocs_by_type" and isinstance(c.get(k), dict) and isinstance(r.get(k), dict):
        a, b = dict(c[k]), dict(r[k])
        a["cve"], b["cve"] = sorted(cve_set({"cves": a.get("cve")})), sorted(cve_set({"cves": b.get("cve")}))
        return a == b
    if k == "stix_id":
        return bool(c.get("id")) and c.get("id") == r.get("id")
    if k in ("source_url", "link"):                                    # documented alternate names of one field: equal when the resolved value is equal
        return source_ref(c) == source_ref(r)
    if k in ("timestamp", "published_at"):
        return (_text(c.get("timestamp")) or _text(c.get("published_at"))) == (_text(r.get("timestamp")) or _text(r.get("published_at")))
    return False


def diff_categories(c: Dict[str, Any], r: Dict[str, Any], allow: frozenset = frozenset()) -> Tuple[Dict[str, int], List[str]]:
    """Classify every field that differs between a canonical record and its upstream payload.

    Returns ``(counts_by_category, unclassified_field_names)``. Only the enrichment categories, the policy-validated ``tlp``/``tlp_label`` labels (judged by the
    effective-TLP check, which rejects weakening) and operator-allowed fields are explained; anything else is returned as unclassified and blocks certification.
    """
    counts: Dict[str, int] = {}
    other: List[str] = []
    for k in sorted(set(c) | set(r)):
        if c.get(k) == r.get(k) or _semantic_equal(k, c, r):
            continue
        if k in allow:
            counts["operator_allowed"] = counts.get("operator_allowed", 0) + 1
            continue
        if k in TLP_LABEL_FIELDS:
            counts["tlp_label"] = counts.get("tlp_label", 0) + 1       # direction is judged by _tlp_vs_upstream (weakening is a rejection)
            continue
        for name, pat in ENRICHMENT_CATEGORIES:
            if pat.search(k):
                counts[name] = counts.get(name, 0) + 1
                break
        else:
            other.append(k)
    return counts, other


def _payload_index(sources: Sequence[Tuple[str, str, List[Dict[str, Any]]]]) -> Dict[str, Dict[str, Any]]:
    idx: Dict[str, Dict[str, Any]] = {}
    for kind, _label, rows in sources:
        for r in rows:
            k = advisory_key(r)
            if k:
                idx.setdefault(k, {"kind": kind, "rows": []})["rows"].append(r)
    return idx


def validate_retention_entry(ct: Contract, entry: Dict[str, Any], rec: Dict[str, Any], now: datetime) -> List[str]:
    """Retention-policy validation of ONE registry entry against the persistence engine's own policy table. Reasons only; empty = valid."""
    need = ("intel_id", "dedupe_hash", "content_hash", "severity", "is_permanent", "retention_until", "retention_days", "created_at")
    if any(k not in entry for k in need) or not isinstance(entry.get("is_permanent"), bool) or not isinstance(entry.get("severity"), str):
        return ["RETENTION_ENTRY_MALFORMED"]
    out: List[str] = []
    if ct.is_permanent(rec) and not entry["is_permanent"]:
        out.append("RETENTION_PERMANENCE_DOWNGRADE")                  # a permanent-class advisory must never carry an expiry date
    until, days = entry["retention_until"], entry["retention_days"]
    if entry["is_permanent"]:
        if until is not None or days is not None:
            out.append("RETENTION_POLICY_INCONSISTENT")
        return sorted(set(out))
    expected = ct.retention_table.get(entry["severity"].upper(), ct.retention_table["MEDIUM"])
    created, end = _utc(ct.parse_ts(entry["created_at"])), _utc(ct.parse_ts(until))
    if not isinstance(days, int) or isinstance(days, bool) or days != expected or created is None or end is None \
            or abs((end - (created + timedelta(days=expected))).total_seconds()) > 1:
        out.append("RETENTION_POLICY_INCONSISTENT")
    elif now > end:
        out.append("RETENTION_EXPIRED")
    return sorted(set(out))


def _bind_payload(ct: Contract, rec: Dict[str, Any], rows: List[Dict[str, Any]]) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    """Resolve one canonical record against ALL payload-bearing rows that share its advisory key (never first-wins)."""
    if any(missing_identity(r) for r in rows):
        return None, ["UPSTREAM_MISSING_SOURCE_IDENTITY"]
    raw = rows[0]
    reasons: List[str] = []
    if any(identity_changes(r, raw) for r in rows[1:]):
        reasons.append("AMBIGUOUS_PAYLOAD_IDENTITY")
    reasons += _tlp_vs_upstream(ct, rec, rows)
    if reasons and "AMBIGUOUS_PAYLOAD_IDENTITY" in reasons:
        return None, sorted(set(reasons))
    changed = identity_changes(rec, raw)
    if set(changed) - {"cve"}:
        reasons.append("IDENTITY_FIELDS_CHANGED")
    if "cve" in changed:
        reasons.append("CVE_IDENTITY_CHANGED")
    return raw, sorted(set(reasons))


def _bind_retention(ct: Contract, rec: Dict[str, Any], registry: Dict[str, Dict[str, Any]], by_intel: Dict[str, List[str]], now: datetime) -> List[str]:
    iid = engine_intel_id(rec)
    fp = ct.dedupe_hash(rec)                      # always recomputed: a self-declared ``_dedupe_hash`` on a record is never trusted
    keys_for_id = by_intel.get(iid or "", [])
    at_fp = registry.get(fp)
    if len(keys_for_id) > 1:
        return ["AMBIGUOUS_RETENTION_IDENTITY"]
    if not keys_for_id and at_fp is None:
        return ["MISSING"]
    if not keys_for_id or at_fp is None or keys_for_id[0] != fp:
        return ["IDENTITY_DEDUPE_MISMATCH"]       # the id is known under another fingerprint, or the fingerprint under another id
    entry = at_fp
    reasons: List[str] = []
    if entry.get("dedupe_hash") != fp or entry.get("content_hash") != ct.content_hash(rec):
        reasons.append("IDENTITY_DEDUPE_MISMATCH")
    reasons += _tlp_vs_upstream(ct, rec, None)    # the registry holds no TLP: the effective label can only be validated, never compared
    reasons += validate_retention_entry(ct, entry, rec, now)
    return sorted(set(reasons))


# ---------------------------------------------------------------------------------------------------------------------- reconciliation
def _evidence(expected: Optional[Dict[str, str]], observed: Optional[Dict[str, str]], names: Sequence[str]) -> List[Dict[str, Any]]:
    exp = {k: normalize_sha256(v, k) for k, v in (expected or {}).items()}
    obs = {k: normalize_sha256(v, k) for k, v in (observed or {}).items()}
    rows = []
    for n in names:
        status = "UNBOUND" if n not in exp else ("MATCH" if obs.get(n) == exp[n] else "MISMATCH")
        rows.append({"name": n, "status": status, "observed_sha256": obs.get(n)})
    return rows


def reconcile(canonical_doc: Any, raw_doc: Any, retention_doc: Any, *, contract: Contract, now: datetime,
              archive_docs: Sequence[Tuple[str, Any]] = (), expected_sha256: Optional[Dict[str, str]] = None,
              observed_sha256: Optional[Dict[str, str]] = None, allow_fields: Sequence[str] = (),
              inputs: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    canon = items_of(canonical_doc, "canonical")
    if not canon:
        raise ReconcileError("EMPTY_CANONICAL")
    raw = items_of(raw_doc, "raw_manifest")
    arch = [("archive", label, items_of(d, f"archive:{label}")) for label, d in archive_docs]
    if not isinstance(retention_doc, dict) or not isinstance(retention_doc.get("registry"), dict):
        raise ReconcileError("INVALID_INPUT:retention_registry")
    registry: Dict[str, Dict[str, Any]] = retention_doc["registry"]
    if any(not isinstance(v, dict) for v in registry.values()):
        raise ReconcileError("INVALID_INPUT:retention_registry")
    evidence = _evidence(expected_sha256, observed_sha256, ["canonical", "raw-manifest", "retention-registry"] + [f"archive:{lbl}" for lbl, _ in archive_docs])
    allow = frozenset(allow_fields)
    by_intel: Dict[str, List[str]] = {}
    for k, e in registry.items():
        by_intel.setdefault(str(e.get("intel_id", "")), []).append(k)
    payload = _payload_index([(RAW_BOUND, "raw_manifest", raw)] + [(ARCHIVE_BOUND, lbl, rows) for _k, lbl, rows in arch])

    seen: Dict[str, int] = {}
    verdicts: List[Dict[str, Any]] = []
    for rec in canon:
        key = advisory_key(rec)
        if key is None:
            verdicts.append({"id": None, "provenance": None, "reasons": ["MISSING_SOURCE_IDENTITY"]})
            continue
        seen[key] = seen.get(key, 0) + 1
        if seen[key] > 1:
            verdicts.append({"id": key, "provenance": None, "reasons": ["DUPLICATE_CANONICAL_ID"]})
            continue
        if missing_identity(rec):
            verdicts.append({"id": key, "provenance": None, "reasons": ["MISSING_SOURCE_IDENTITY"]})
            continue
        hit = payload.get(key)
        if hit:
            row, reasons = _bind_payload(contract, rec, hit["rows"])
            v: Dict[str, Any] = {"id": key, "provenance": hit["kind"] if not reasons else None, "reasons": reasons}
            if row is not None and not reasons:
                v["enrichment"], v["other_differences"] = diff_categories(rec, row, allow)
            verdicts.append(v)
            continue
        reasons = _bind_retention(contract, rec, registry, by_intel, now)
        verdicts.append({"id": key, "provenance": RETENTION_BOUND if not reasons else None, "reasons": reasons,
                         **({"payload_integrity": "UNPROVEN"} if not reasons else {})})
    return _report(verdicts, canon, raw, registry, contract, now, evidence, sorted(allow), inputs or {}, len(arch))


def _report(verdicts, canon, raw, registry, ct: Contract, now: datetime, evidence: List[Dict[str, Any]], allow: List[str], inputs: Dict[str, Any],
            n_archives: int) -> Dict[str, Any]:
    by_prov: Dict[str, List[str]] = {RAW_BOUND: [], ARCHIVE_BOUND: [], RETENTION_BOUND: []}
    rejected: List[Dict[str, Any]] = []
    cats: Dict[str, int] = {}
    other: Dict[str, int] = {}
    unclassified_records = 0
    for v in verdicts:
        if v["provenance"]:
            by_prov[v["provenance"]].append(v["id"])
            for k, n in (v.get("enrichment") or {}).items():
                cats[k] = cats.get(k, 0) + n
            for k in v.get("other_differences") or []:
                other[k] = other.get(k, 0) + 1
            unclassified_records += bool(v.get("other_differences"))
        else:
            rejected.append({"id": v["id"], "reasons": v["reasons"]})
    reason_counts: Dict[str, int] = {}
    for r in rejected:
        for x in r["reasons"]:
            reason_counts[x] = reason_counts.get(x, 0) + 1
    input_rejects = sorted({"INPUT_HASH_MISMATCH"} if any(e["status"] == "MISMATCH" for e in evidence) else set())
    unproven = by_prov[RETENTION_BOUND]
    blockers: List[str] = []
    if unproven:
        blockers.append("PAYLOAD_UNPROVEN")
    if other:
        blockers.append("UNCLASSIFIED_CONTENT_MODIFICATION")
    if any(e["status"] == "UNBOUND" for e in evidence):
        blockers.append("INPUT_HASHES_UNBOUND")
    if rejected or input_rejects:
        verdict = REJECTED
    elif blockers:
        verdict = DIAGNOSTIC
    else:
        verdict = CERTIFIED
    policy_only = bool(rejected) and not input_rejects and all(set(r["reasons"]) <= POLICY_REASONS for r in rejected)
    return {
        "schema": SCHEMA, "verdict": verdict, "certified": verdict == CERTIFIED, "certification_blockers": [] if verdict == REJECTED else blockers,
        "published": False, "evaluated_at": iso(now), "payload_fully_proven": not unproven and not rejected,
        "canonical_records": len(canon), "raw_manifest_records": len(raw), "retention_registry_entries": len(registry), "archive_sources": n_archives,
        "provenance_counts": {k: len(v) for k, v in by_prov.items()}, "rejected_count": len(rejected), "reject_reason_counts": dict(sorted(reason_counts.items())),
        "input_rejects": input_rejects, "rejected": rejected[:CAP], "rejected_ids_sha256": _ids_digest([str(r["id"]) for r in rejected]),
        "retention_bound_only": {"count": len(unproven), "payload_integrity": "UNPROVEN", "ids": sorted(unproven)[:CAP], "ids_sha256": _ids_digest(unproven),
                                 "note": "retention registry entries are metadata (ids, fingerprints, policy); they are not the archived payload"},
        "enrichment_differences": dict(sorted(cats.items())), "unclassified_differences": dict(sorted(other.items())),
        "unclassified_record_count": unclassified_records, "operator_allowed_fields": allow, "input_hashes": evidence,
        "contract": {"persistence_engine_sha256": ct.source_sha256, "tlp_policy_module_sha256": ct.tlp_sha256, "engine": ENGINE_REL, "tlp": TLP_REL,
                     "legacy_white_treated_as_clear": bool(ct.tlp_policy.get("legacy_white_treated_as_clear")),
                     "identity_functions": ["_content_hash", "_dedupe_hash"]},
        "inputs": inputs,
        "exit_hint": "OK" if verdict == CERTIFIED else ("NOT_CERTIFIED" if verdict == DIAGNOSTIC else "POLICY_VIOLATION" if policy_only else "INTEGRITY_FAILURE"),
    }
