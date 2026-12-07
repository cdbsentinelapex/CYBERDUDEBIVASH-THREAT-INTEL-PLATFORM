"""Fail-closed historical probes from the canonical PUBLIC customer-ready catalog.

The local R2 build index (schema 1) contains report candidates including reports
properly withheld by the Worker publication gate. Its chronology alone can NEVER
establish public eligibility. A live schema-2 public ready-only snapshot, bounded
by validation timestamps and cross-checked against that local index, is required.

This module is pure: it performs no HTTP requests, R2 operations, or writes.
Actual successful public HEAD probes remain mandatory in deployment convergence.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

try:
    from .report_chronology_integrity import audit_catalog, _utc
    from .strict_report_probe_selection import ReportSelectionBlocked, select_report_probes
except ImportError:
    from report_chronology_integrity import audit_catalog, _utc
    from strict_report_probe_selection import ReportSelectionBlocked, select_report_probes


MAX_CATALOG_AGE = timedelta(hours=24)
FUTURE_SKEW = timedelta(minutes=5)


def _validated_ready_catalog(
    local_catalog: Any, public_catalog: Any, *, manifest_files: Any,
    latest_limit: int, historical_limit: int, now: datetime | None,
) -> tuple[dict, datetime, datetime, dict]:
    """Shared strict validation for public-ready report probe selection."""
    clock = now if now is not None else datetime.now(timezone.utc)
    if clock.tzinfo is None or clock.utcoffset() is None:
        raise ReportSelectionBlocked("Audit clock must be timezone-aware")
    if not isinstance(public_catalog, dict) or (
        public_catalog.get("schema_version") != "2.0.0"
        or public_catalog.get("feed_type") != "customer_ready_catalog"
    ):
        raise ReportSelectionBlocked("Live customer-ready catalog schema invalid")

    generated = _utc(public_catalog.get("generated_at"))
    validated = _utc(public_catalog.get("validated_at"))
    if (generated is None or validated is None
            or validated < generated or generated > clock + FUTURE_SKEW
            or validated > clock + FUTURE_SKEW
            or clock - generated > MAX_CATALOG_AGE
            or clock - validated > MAX_CATALOG_AGE):
        raise ReportSelectionBlocked("Live customer-ready catalog freshness unverified")
    if not isinstance(public_catalog.get("policy_version"), str) or not public_catalog["policy_version"].strip():
        raise ReportSelectionBlocked("Live customer-ready catalog policy missing")

    keys = ("total_candidates", "customer_ready_count", "withheld_count",
            "total_reports", "reports_listed")
    if any(type(public_catalog.get(k)) is not int or public_catalog[k] < 0 for k in keys):
        raise ReportSelectionBlocked("Live customer-ready catalog counts invalid")
    candidate_count = public_catalog["total_candidates"]
    ready_count = public_catalog["customer_ready_count"]
    withheld_count = public_catalog["withheld_count"]
    listed = public_catalog["reports_listed"]
    reports = public_catalog.get("reports")
    if (not isinstance(reports, list) or not candidate_count
            or ready_count + withheld_count != candidate_count
            or public_catalog["total_reports"] != candidate_count
            or listed != len(reports) or listed > ready_count
            or ready_count == 0 or listed == 0):
        raise ReportSelectionBlocked("Live customer-ready catalog counts inconsistent")

    # Local evidence may include legitimately withheld rows; preserve strict
    # chronology and Pages-manifest boundary for its candidate set.
    select_report_probes(
        local_catalog, manifest_files=manifest_files,
        latest_limit=latest_limit, historical_limit=historical_limit,
    )
    if not isinstance(local_catalog, dict):
        raise ReportSelectionBlocked("Local report candidate catalog invalid")
    local_by_path = {
        row["path"]: row for row in local_catalog.get("reports", [])
        if isinstance(row, dict) and isinstance(row.get("path"), str)
    }

    public_chronology = audit_catalog(
        public_catalog, latest_limit=latest_limit, history_limit=historical_limit,
        at=clock, maximum_age_hours=24, historical_strategy="spread",
    )
    if public_chronology["verdict"] != "CHRONOLOGY_PRECHECK_ONLY":
        raise ReportSelectionBlocked(
            "Live customer-ready catalog chronology invalid: "
            + "; ".join(public_chronology.get("defects", []))
        )

    for row in reports:
        # The public Worker is already the eligibility authority. For extra
        # defense in depth, verify the TLP and that every public row comes
        # from this runner's canonical R2 candidate index with the same ID
        # and UTC publication time. Never invent or widen a report URL.
        if row.get("tlp") != "TLP:CLEAR":
            raise ReportSelectionBlocked("Non-public report in public-ready catalog")
        original = local_by_path.get(row["path"])
        if (original is None or original.get("id") != row["id"]
                or _utc(original.get("timestamp")) != _utc(row["timestamp"])):
            raise ReportSelectionBlocked("Public-ready report provenance disagrees with local R2 index")

    return public_chronology, clock, generated, local_by_path


def select_authorized_latest_probes(
    local_catalog: Any, public_catalog: Any, *, manifest_files: Any,
    latest_limit: int = 15, historical_limit: int = 5,
    now: datetime | None = None,
) -> list[str]:
    """Return only the latest public-ready URLs with matching local provenance.

    This is candidate selection, not evidence of actual report delivery.
    Require exact generation parity and preserve the manifest and TLP boundaries.
    """
    chronology, _, generated, local_by_path = _validated_ready_catalog(
        local_catalog, public_catalog, manifest_files=manifest_files,
        latest_limit=latest_limit, historical_limit=historical_limit, now=now,
    )
    if _utc(local_catalog.get("generated_at")) != generated:
        raise ReportSelectionBlocked("Latest probe requires local/live generation parity")
    manifest_reports = {"/" + p for p in manifest_files
                        if isinstance(p, str) and p.startswith("reports/") and p.endswith(".html")}
    latest = chronology["latest"]
    for url in latest:
        path = url.removeprefix("https://intel.cyberdudebivash.com")
        if local_by_path[path].get("tlp") != "TLP:CLEAR":
            raise ReportSelectionBlocked("Latest report not public in local index")
        if manifest_reports and path not in manifest_reports:
            raise ReportSelectionBlocked("Latest ready report missing from Pages manifest")
    if not latest or len(latest) > latest_limit:
        raise ReportSelectionBlocked("Latest ready cohort unavailable or over budget")
    return latest


def select_authorized_historical_probes(
    local_catalog: Any, public_catalog: Any, *, manifest_files: Any,
    latest_limit: int = 15, historical_limit: int = 5,
    now: datetime | None = None,
    admitted_prior_receipt: tuple[bytes, str] | None = None,
) -> list[str]:
    """Return public ready-only historical candidates, not delivery proof.

    Fail CLOSED on invalid counts, stale/invalid generation, inconsistent local
    provenance, missing historical cohort, TLP restrictions, or path anomalies.
    The optional receipt must be authenticated by an independent protected
    generation authority. This function is not an admission authority.
    """
    public_chronology, clock, generated, local_by_path = _validated_ready_catalog(
        local_catalog, public_catalog, manifest_files=manifest_files,
        latest_limit=latest_limit, historical_limit=historical_limit, now=now,
    )
    historical = public_chronology["historical"]
    if not historical:
        if admitted_prior_receipt is None:
            raise ReportSelectionBlocked("No historical ready-only cohort distinct from latest")
        # Never substitute age or report count for earlier-generation delivery.
        # Only an independently admitted receipt may enable this evidence path.
        if _utc(local_catalog.get("generated_at")) != generated:
            raise ReportSelectionBlocked("Prior receipt path requires local/live generation parity")
        try:
            from .prior_generation_continuity import select_prior_generation_probes
        except ImportError:
            from prior_generation_continuity import select_prior_generation_probes
        if not isinstance(admitted_prior_receipt, tuple) or len(admitted_prior_receipt) != 2:
            raise ReportSelectionBlocked("Invalid admitted receipt")
        receipt_bytes, admitted_sha256 = admitted_prior_receipt
        try:
            historical = select_prior_generation_probes(
                receipt_bytes=receipt_bytes, admitted_sha256=admitted_sha256,
                current_catalog=public_catalog, now=clock, limit=historical_limit,
            )
        except ValueError as exc:
            raise ReportSelectionBlocked("Prior generation evidence rejected: " + str(exc)) from exc
        # The fallback must not broaden the existing Pages manifest boundary.
        manifest_reports = {"/" + p for p in manifest_files
                            if isinstance(p, str) and p.startswith("reports/") and p.endswith(".html")}
        for url in historical:
            path = url.removeprefix("https://intel.cyberdudebivash.com")
            if local_by_path[path].get("tlp") != "TLP:CLEAR":
                raise ReportSelectionBlocked("Prior receipt report not public in local index")
            if manifest_reports and path not in manifest_reports:
                raise ReportSelectionBlocked("Prior receipt report missing from Pages manifest")
    if len(historical) > historical_limit:
        raise ReportSelectionBlocked("Historical probe budget exceeded")
    return historical
