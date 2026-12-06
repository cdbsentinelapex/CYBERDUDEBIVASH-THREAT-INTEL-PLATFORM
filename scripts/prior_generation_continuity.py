"""Offline prior-generation report continuity selector.

No network, storage mutations or release authority. The caller MUST independently
admit the receipt digest from a trusted generation ledger, and validate the
current ready-only catalog against the local index and Pages manifest before
calling this helper. A returned URL is a candidate, never delivery proof.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import datetime, timedelta, timezone

BASE = 'https://intel.cyberdudebivash.com'
PATH = re.compile(r'/reports/(20\d{2})/(0[1-9]|1[0-2])/(intel--[a-f0-9]{16,64})\.html', re.ASCII)
UTC = re.compile(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)', re.ASCII)
DIGEST = re.compile(r'[0-9a-f]{64}', re.ASCII)
WINDOW = timedelta(hours=24)
MAX_BYTES = 1_048_576
MAX_ROWS = 500


class ContinuityBlocked(ValueError):
    """Insufficient or inconsistent evidence; release must remain blocked."""


def _require(condition, reason):
    if not condition:
        raise ContinuityBlocked(reason)


def _utc(value):
    _require(isinstance(value, str) and UTC.fullmatch(value), 'INVALID_UTC')
    try:
        return datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError as exc:
        raise ContinuityBlocked('INVALID_UTC') from exc


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, 'DUPLICATE_JSON_KEY')
        result[key] = value
    return result


def _rows(rows, *, generation, clock, prior):
    _require(isinstance(rows, list) and 0 < len(rows) <= MAX_ROWS, 'INVALID_ROWS')
    result = {}
    seen_ids = set()
    for row in rows:
        _require(isinstance(row, dict), 'INVALID_ROW')
        path = row.get('path')
        match = PATH.fullmatch(path) if isinstance(path, str) else None
        _require(match is not None and row.get('id') == match.group(3)
                 and row.get('url') == BASE + path, 'INVALID_REPORT_IDENTITY')
        _require(path not in result and row['id'] not in seen_ids, 'DUPLICATE_REPORT')
        seen_ids.add(row['id'])
        stamp = _utc(row.get('timestamp'))
        _require((stamp.strftime('%Y'), stamp.strftime('%m')) == match.groups()[:2]
                 and stamp <= generation, 'INVALID_REPORT_CHRONOLOGY')
        _require(row.get('tlp') == 'TLP:CLEAR', 'REPORT_NOT_PUBLIC')
        if prior:
            observed = _utc(row.get('observed_at'))
            _require(type(row.get('http_status')) is int and row['http_status'] == 200
                     and generation <= observed <= clock, 'PRIOR_DELIVERY_UNVERIFIED')
        else:
            _require(clock - WINDOW <= stamp <= clock, 'REPORT_OUTSIDE_HOT_WINDOW')
        result[path] = (row['id'], stamp)
    return result


def select_prior_generation_probes(*, receipt_bytes: bytes, admitted_sha256: str,
                                   current_catalog: dict, now: datetime,
                                   limit: int = 5) -> list[str]:
    """Select still-eligible reports actually delivered in a prior generation.

    Current catalog must already have passed the existing local provenance and
    manifest checks. The digest must be independently admitted; computing it
    from untrusted receipt bytes is NOT authentication. A new generation must
    also contain at least one report absent from the prior receipt and newer
    than that receipt's generation. This intentionally fails closed on sparse
    or unchanged generations until the product contract defines those cases.
    Caller must independently fetch every selected URL and require HTTP 200.
    """
    _require(isinstance(now, datetime) and now.utcoffset() is not None, 'INVALID_CLOCK')
    clock = now.astimezone(timezone.utc)
    _require(type(limit) is int and 1 <= limit <= 5, 'PROBE_BUDGET_EXCEEDED')
    _require(isinstance(receipt_bytes, bytes) and 0 < len(receipt_bytes) <= MAX_BYTES,
             'INVALID_RECEIPT_SIZE')
    _require(isinstance(admitted_sha256, str) and DIGEST.fullmatch(admitted_sha256)
             and hmac.compare_digest(hashlib.sha256(receipt_bytes).hexdigest(), admitted_sha256),
             'RECEIPT_DIGEST_MISMATCH')
    try:
        receipt = json.loads(receipt_bytes.decode('utf-8'), object_pairs_hook=_unique_object)
    except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
        raise ContinuityBlocked('INVALID_RECEIPT_JSON') from exc
    _require(isinstance(receipt, dict) and receipt.get('schema') == 'cdb-prior-delivery-v1',
             'INVALID_RECEIPT_SCHEMA')
    _require(isinstance(current_catalog, dict)
             and current_catalog.get('schema_version') == '2.0.0'
             and current_catalog.get('feed_type') == 'customer_ready_catalog', 'INVALID_CURRENT_SCHEMA')
    previous = _utc(receipt.get('generation_at'))
    current = _utc(current_catalog.get('generated_at'))
    validated = _utc(current_catalog.get('validated_at'))
    _require(clock - WINDOW <= previous < current <= validated <= clock,
             'GENERATION_ORDER_OR_FRESHNESS_INVALID')
    policy = current_catalog.get('policy_version')
    _require(isinstance(policy, str) and bool(policy.strip())
             and receipt.get('policy_version') == policy, 'POLICY_DRIFT')
    fields = ('total_candidates', 'customer_ready_count', 'withheld_count', 'total_reports', 'reports_listed')
    _require(all(type(current_catalog.get(k)) is int and current_catalog[k] >= 0 for k in fields),
             'INVALID_CATALOG_COUNTS')
    total, ready, withheld, total_reports, listed = (current_catalog[k] for k in fields)
    rows = current_catalog.get('reports')
    _require(isinstance(rows, list) and 0 < ready == listed == len(rows)
             and total == total_reports == ready + withheld, 'INCOMPLETE_READY_CATALOG')
    old = _rows(receipt.get('reports'), generation=previous, clock=current, prior=True)
    live = _rows(rows, generation=current, clock=clock, prior=False)
    for path in old.keys() & live.keys():
        _require(old[path] == live[path], 'REPORT_IDENTITY_DRIFT')
    _require(any(path not in old and stamp > previous for path, (_, stamp) in live.items()),
             'NO_DISTINCT_NEW_COHORT')
    survivors = sorted(old.keys() & live.keys(), key=lambda p: (live[p][1], p))
    _require(bool(survivors), 'NO_PRIOR_DELIVERY_SURVIVORS')
    if len(survivors) > limit:
        if limit == 1:
            survivors = survivors[:1]
        else:
            n, d = len(survivors) - 1, limit - 1
            survivors = [survivors[(i * n + d // 2) // d] for i in range(limit)]
    return [BASE + path for path in survivors]
