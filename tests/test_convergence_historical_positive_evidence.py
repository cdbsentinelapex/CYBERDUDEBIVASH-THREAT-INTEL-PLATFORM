"""Hermetic Phase 5 release-governance regression: denied-only history is not proof.

The production publisher #120 (2026-11-02) reported 0/0 historical
reports accessible and five expected publication denials, yet awarded
Phase 5 PASS and 100/100 convergence. No live requests or paid services.

Hermeticity (P0 Actions exit, track B2). Phase 5 now selects its historical cohort from a
live schema-2 ready-only catalog cross-checked against the local schema-1 R2 index
(customer_ready_historical_selection). These tests used to leave that step unstubbed, so on a
runner without network egress they failed with "HISTORICAL READY-ONLY EVIDENCE MISSING ... 403"
for a reason unrelated to what they assert. They now drive the REAL strict selector with
deterministic catalog fixtures (the same pattern as tests/test_convergence_gate_rejections.py):
a canonical local index under tmp_path, and a schema-2 ready catalog returned by a stubbed
live fetch. Any real network path (the live fetch or the platform opener) fails the test.
Every positive and negative assertion below is unchanged.
"""
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import deployment_convergence_validator as dcv  # noqa: E402

BASE = dcv.PAGES_BASE_URL
# Newer than every cohort URL used below (sorted order == chronological order in the fixture).
LATEST = [f"{BASE}/reports/2026/10/intel--{0x1000 + i:024x}.html" for i in range(dcv.MAX_REPORT_PROBES)]


@pytest.fixture(autouse=True)
def _no_live_network(monkeypatch):
    """Fail closed if any code path tries the real network or the real live catalog."""
    def _blocked(*args, **kwargs):
        pytest.fail("No live catalog or network access permitted in a hermetic Phase 5 test")
    monkeypatch.setattr(dcv, "_fetch_live_customer_ready_catalog", _blocked)
    monkeypatch.setattr(dcv, "_platform_open", _blocked)


def _install_catalogs(monkeypatch, tmp_path, cohort_urls, withheld_urls=()):
    """Canonical local R2 index + deterministic schema-2 ready catalog; no network, R2 or writes.

    The cohort (oldest) plus MAX_REPORT_PROBES newer reports are all approved, so the real
    selector yields exactly the cohort as the historical sample. `withheld_urls` are candidates
    the Worker's publication gate already withheld: present in the local index, absent from the
    ready catalog, therefore never part of the audited cohort and never probed.
    """
    urls = sorted(set(cohort_urls) | set(withheld_urls) | set(LATEST))
    records = []
    for position, url in enumerate(urls):
        path = url[len(BASE):]
        parts = path.split("/")
        records.append({
            "id": parts[-1].removesuffix(".html"), "path": path, "url": url,
            "timestamp": f"{parts[2]}-{parts[3]}-{1 + position // 24:02}T{position % 24:02}:00:00Z",
        })
    catalog = tmp_path / "api" / "reports" / "index.json"
    catalog.parent.mkdir(parents=True, exist_ok=True)
    catalog.write_text(json.dumps({"reports": records}), encoding="utf-8")
    monkeypatch.setattr(dcv, "REPORTS_CATALOG_PATH", catalog)
    stamp = datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")
    ready = [{**row, "tlp": "TLP:CLEAR"} for row in records if row["url"] not in set(withheld_urls)]
    v2 = {
        "schema_version": "2.0.0", "feed_type": "customer_ready_catalog",
        "generated_at": stamp, "validated_at": stamp, "policy_version": "1.0.0",
        "total_candidates": len(records), "customer_ready_count": len(ready),
        "withheld_count": len(records) - len(ready), "total_reports": len(records),
        "reports_listed": len(ready),
        "reports": ready,
    }
    monkeypatch.setattr(dcv, "_fetch_live_customer_ready_catalog", lambda: v2)
    manifest = {"files": {u[len(BASE) + 1:]: {} for u in urls}}
    return manifest


def _run(monkeypatch, tmp_path, probes, urls=None, withheld=()):
    urls = urls or [
        f"https://intel.cyberdudebivash.com/reports/2026/10/intel--{i:024x}.html"
        for i in range(len(probes))
    ]
    # The cohort under audit is exactly `urls`: size the historical sample to it so the real
    # selector returns all of them (a cohort larger than the probes still reports "unprobed").
    monkeypatch.setattr(dcv, "HIST_PROBE_COUNT", len(urls))
    manifest = _install_catalogs(monkeypatch, tmp_path, urls, withheld)
    monkeypatch.setattr(
        dcv, "_probe_batch",
        lambda *a: (probes, sum(p.success for p in probes),
                    sum(not p.success for p in probes)),
    )
    monkeypatch.setattr(
        dcv, "_http_probe",
        lambda *a, **kw: pytest.fail("No network probe permitted"),
    )
    return dcv.phase5_historical_report_audit([], manifest)


def _probe(i, *, delivered=False, denied=False):
    return dcv.ProbeResult(
        url=f"https://intel.cyberdudebivash.com/reports/2026/10/intel--{i:024x}.html",
        status_code=200 if delivered else 404,
        latency_ms=1.0,
        success=delivered or denied,
        gate_rejected=denied,
    )


def test_all_five_expected_denials_cannot_certify_history(monkeypatch, tmp_path):
    result = _run(monkeypatch, tmp_path, [_probe(i, denied=True) for i in range(5)])
    assert result.success is False
    assert len(result.probes) == 5
    assert "0/0 historical reports accessible (0%)" in result.message
    assert "5 excluded as expected publication-gate rejections" in result.message
    assert "HISTORICAL POSITIVE EVIDENCE MISSING" in result.message


def test_mixed_delivered_and_gate_denied_history_passes(monkeypatch, tmp_path):
    # A gate-denied history report is one the Worker already WITHHELD: it is in the local index but
    # not in the ready catalog, so it is excluded from the audited cohort and never probed. The
    # delivered report supplies the positive evidence. (A report that was approved and is then
    # denied at HEAD time is a different case: see the drift test below.)
    result = _run(
        monkeypatch, tmp_path, [_probe(1, delivered=True)],
        urls=[_probe(1).url], withheld=[_probe(2).url],
    )
    assert result.success is True
    assert "1/1 historical reports accessible (100%)" in result.message
    assert "PASS" in result.message


def test_approved_report_denied_at_head_time_is_drift_not_continuity(monkeypatch, tmp_path):
    # Same two reports, but both were approved in the ready catalog and one is denied at HEAD time.
    # That approval drift is blocking even though the other report was delivered.
    result = _run(
        monkeypatch, tmp_path, [_probe(1, delivered=True), _probe(2, denied=True)],
        urls=[_probe(1).url, _probe(2).url],  # audit exactly the probed reports: only the drift rule can fail it
    )
    assert result.success is False
    assert "1/1 historical reports accessible (100%)" in result.message
    assert "1 excluded as expected publication-gate rejections" in result.message
    assert "HISTORICAL VERIFICATION INCOMPLETE" in result.message


def test_incomplete_probe_cohort_still_fails(monkeypatch, tmp_path):
    result = _run(
        monkeypatch,
        tmp_path,
        [_probe(1, delivered=True)],
        urls=[_probe(1).url, _probe(2).url],
    )
    assert result.success is False
    assert "1 unprobed" in result.message


def test_actual_unavailable_historical_report_still_fails(monkeypatch, tmp_path):
    result = _run(monkeypatch, tmp_path, [_probe(1, delivered=True), _probe(2)])
    assert result.success is False
    assert "HISTORICAL VERIFICATION INCOMPLETE" in result.message
