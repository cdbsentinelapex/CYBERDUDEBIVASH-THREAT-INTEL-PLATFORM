"""Offline tests: bounded NVD backlog recovery, checkpoint convergence and fail-closed integrity (cloud-executable)."""
import json
import math
from datetime import timedelta
from unittest.mock import patch

import pytest

from tests.pp_support import FakeNvd, FakeTime, NOW, cve_record, hourly_cves, make_mini_repo
from portable_pipeline import nvd_recovery as nr
from portable_pipeline.util import iso, parse_iso


@pytest.fixture()
def env(tmp_path):
    repo = make_mini_repo(tmp_path / "repo")
    ing = nr.load_ingestor(repo)
    return repo, ing, tmp_path / "state"


def make(env, records, ft=None, **cfg):
    _, ing, state = env
    ft = ft or FakeTime()
    srv = FakeNvd(records)
    base = dict(window_hours=6, min_window_minutes=15, safety_lag_minutes=10, request_interval_s=0, keyed_request_interval_s=0,
                retry_backoff_base_s=0, retry_backoff_cap_s=0)
    base.update(cfg)
    rec = nr.NvdRecovery(nr.NvdConfig.from_dict(base), state / "nvd", ingestor=ing, transport=srv, clock=ft.clock,
                         sleep=ft.sleep, monotonic=ft.mono)
    return rec, srv, ft


def all_ids(rec):
    return [(i["cves"][0]) for i in rec.store.items_between(NOW - timedelta(days=30), NOW + timedelta(days=1))]


def test_26h_backlog_converges_in_bounded_runs_without_gaps_or_duplicates(env):
    start = NOW - timedelta(hours=26)
    records = hourly_cves(start, NOW - timedelta(minutes=10))
    rec, srv, _ = make(env, records, max_windows=3)
    r1 = rec.run(adopt_since=start)
    assert r1.state == nr.STATE_CONVERGING and r1.stop_reason == "max_windows" and r1.windows_ok == 3
    assert r1.advanced_seconds == 18 * 3600 and r1.eta_runs == 1          # 25h50m backlog - 18h leaves 7h50m: one more run
    r2 = rec.run()                                   # resumes from the persisted checkpoint, no operator input
    assert r2.checkpoint_before == r1.checkpoint_after and r2.checkpoint_source == "checkpoint"
    r3 = rec.run()
    assert r3.state == nr.STATE_CONVERGED and r3.stop_reason == "caught_up"
    ids = all_ids(rec)
    expected = {r["cve"]["id"] for r in records}
    assert set(ids) == expected and len(ids) == len(expected)           # every CVE exactly once
    assert parse_iso(rec.store.load_checkpoint()["checkpoint"]) == NOW - timedelta(minutes=10)


def test_failed_window_never_advances_checkpoint_or_skips_data(env):
    start = NOW - timedelta(hours=18)
    records = hourly_cves(start, NOW - timedelta(minutes=10))
    rec, srv, _ = make(env, records, retries_per_request=1)
    second_start = (start + timedelta(hours=6)).strftime("%Y-%m-%dT%H:%M:%S.000")
    srv.inject = lambda q, n: nr.Response(503, b"") if q["pubStartDate"] == second_start else None
    r = rec.run(adopt_since=start)
    assert r.windows_ok == 1 and r.windows_failed == 1 and r.stop_reason == "window_failed"
    assert r.checkpoint_after == iso(start + timedelta(hours=6))        # stopped exactly at the end of the last good window
    assert r.state == nr.STATE_CONVERGING and r.failures[0]["reason"] == "HTTP_503"
    srv.inject = None
    r2 = rec.run()
    assert r2.state == nr.STATE_CONVERGED
    assert set(all_ids(rec)) == {x["cve"]["id"] for x in records}


def test_dense_window_is_halved_deterministically_and_recovery_continues(env):
    start = NOW - timedelta(hours=6, minutes=10)
    records = hourly_cves(start, NOW - timedelta(minutes=10), per_hour=8)          # 48 CVEs in the 6 h window
    rec, srv, _ = make(env, records, page_size=10, max_pages_per_window=3, max_windows=20)   # cap 30 < 48 -> must split
    r = rec.run(adopt_since=start)
    assert r.state == nr.STATE_CONVERGED and any("halved" in n for n in r.notes)
    assert {x["cve"]["id"] for x in records} == set(all_ids(rec))


def test_request_budget_is_enforced_and_interrupted_window_is_not_a_failure(env):
    start = NOW - timedelta(hours=12, minutes=10)
    rec, srv, _ = make(env, hourly_cves(start, NOW), max_requests=1, max_windows=10)
    r = rec.run(adopt_since=start)
    assert r.requests_used == 1 and r.stop_reason == "max_requests" and r.windows_failed == 0
    r2 = rec.run()
    assert r2.requests_used == 1 and r2.checkpoint_before == r.checkpoint_after


def test_wall_clock_budget_stops_without_partial_window(env):
    start = NOW - timedelta(hours=18, minutes=10)       # three windows; the pacing pause before the third exceeds the 20 s budget
    rec, _, ft = make(env, hourly_cves(start, NOW), max_wall_seconds=20, request_interval_s=15)
    r = rec.run(adopt_since=start)
    assert r.stop_reason == "max_wall"
    assert r.windows_failed == 0 and parse_iso(r.checkpoint_after) <= NOW


def test_rate_limit_is_retried_with_retry_after_and_pacing(env):
    start = NOW - timedelta(hours=6, minutes=10)
    rec, srv, ft = make(env, hourly_cves(start, NOW), retries_per_request=2, retry_backoff_base_s=1, retry_backoff_cap_s=5,
                        request_interval_s=6.5)
    srv.inject = lambda q, n: nr.Response(429, b"", retry_after=9) if n == 1 else None
    r = rec.run(adopt_since=start)
    assert r.state == nr.STATE_CONVERGED and len(srv.calls) == 2
    assert max(ft.sleeps) >= 9                                           # honoured Retry-After
    assert srv.calls[0]["headers"] == {}                                 # no key => no apiKey header


def test_api_key_is_sent_only_as_header_and_uses_fast_pacing(env):
    _, ing, state = env
    ft, srv = FakeTime(), FakeNvd(hourly_cves(NOW - timedelta(hours=6, minutes=10), NOW))
    rec = nr.NvdRecovery(nr.NvdConfig.from_dict({"request_interval_s": 6.5, "keyed_request_interval_s": 0.7}), state / "nvd",
                         ingestor=ing, transport=srv, clock=ft.clock, sleep=ft.sleep, monotonic=ft.mono, api_key="k-123")
    rec.run(adopt_since=NOW - timedelta(hours=6, minutes=10))
    assert srv.calls[0]["headers"] == {"apiKey": "k-123"} and "k-123" not in json.dumps(
        [c["pubStartDate"] for c in srv.calls]) and rec._interval == 0.7


@pytest.mark.parametrize("mutate,reason", [
    (lambda r: r["cve"].update(published=(NOW - timedelta(days=3)).strftime("%Y-%m-%dT%H:%M:%S.000")), "NVD_OUT_OF_WINDOW_RECORD"),
    (lambda r: r["cve"].update(published=(NOW + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%S.000")), "NVD_INVALID_OR_FUTURE_TIMESTAMP"),
    (lambda r: r["cve"].update(id="not-a-cve"), "NVD_INVALID_OR_DUPLICATE_ID"),
    (lambda r: r["cve"].update(descriptions="nope"), "NVD_INVALID_METADATA"),
])
def test_integrity_violations_fail_closed_and_hold_the_checkpoint(env, mutate, reason):
    """A faulty provider (ignoring the date filter, replaying history, malformed rows) must never advance the cursor."""
    start = NOW - timedelta(hours=6, minutes=10)
    rec, srv, _ = make(env, hourly_cves(start, NOW - timedelta(minutes=10)))
    bad = cve_record(99999, NOW - timedelta(hours=1))
    mutate(bad)
    srv.always_include = [bad]
    r = rec.run(adopt_since=start)
    assert r.windows_ok == 0 and r.failures[0]["reason"] == reason
    assert r.checkpoint_after == r.checkpoint_before and rec.store.iter_segments() == []


def test_provider_replay_of_duplicate_ids_is_rejected(env):
    start = NOW - timedelta(hours=6, minutes=10)
    records = hourly_cves(start, NOW - timedelta(minutes=10))
    records.append(records[0])
    rec, _, _ = make(env, records)
    assert rec.run(adopt_since=start).failures[0]["reason"] == "NVD_INVALID_OR_DUPLICATE_ID"


def test_crash_between_segment_write_and_checkpoint_is_resumed_without_refetch(env):
    start = NOW - timedelta(hours=6, minutes=10)
    records = hourly_cves(start, NOW - timedelta(minutes=10))
    rec, srv, _ = make(env, records)
    with patch.object(nr.NvdStore, "save_checkpoint", side_effect=OSError("power loss")):
        with pytest.raises(OSError):
            rec.run(adopt_since=start)
    assert len(rec.store.iter_segments()) == 1 and rec.store.load_checkpoint() == {}
    before = len(srv.calls)
    r = rec.run(adopt_since=start)
    assert r.windows_reused == 1 and len(srv.calls) == before and r.state in (nr.STATE_CONVERGED, nr.STATE_CONVERGING)


def test_corrupt_segment_is_refetched_not_trusted(env):
    start = NOW - timedelta(hours=6, minutes=10)
    rec, srv, _ = make(env, hourly_cves(start, NOW - timedelta(minutes=10)))
    rec.run(adopt_since=start)
    seg = rec.store.iter_segments()[0][2]
    doc = json.loads(seg.read_text())
    doc["items"][0]["title"] = "tampered"
    seg.write_text(json.dumps(doc))
    assert rec.store.read_segment(*rec.store.iter_segments()[0][:2]) is None


def test_deep_backlog_needs_explicit_override(env):
    rec, srv, _ = make(env, [], max_backlog_days=7)
    r = rec.run(adopt_since=NOW - timedelta(days=30))
    assert r.stop_reason == "backlog_exceeds_policy" and srv.calls == []
    rec2, srv2, _ = make(env, [], max_backlog_days=7, allow_deep_backlog=True, max_windows=2)
    assert rec2.run(adopt_since=NOW - timedelta(days=30)).windows_ok == 2


def test_future_checkpoint_is_clamped_and_never_moves_backwards(env):
    rec, srv, _ = make(env, [])
    r = rec.run(adopt_since=NOW + timedelta(hours=5))
    assert parse_iso(r.checkpoint_after) <= NOW and any("clamped" in n for n in r.notes) and srv.calls == []


def test_persistent_failure_at_the_floor_reports_stuck_with_evidence(env):
    start = NOW - timedelta(minutes=40)
    rec, srv, _ = make(env, hourly_cves(start, NOW), window_hours=0.25, min_window_minutes=15, stuck_after_failures=2, retries_per_request=0)
    srv.inject = lambda q, n: nr.Response(500, b"")
    states = [rec.run(adopt_since=start) for _ in range(3)]
    assert states[-1].state == nr.STATE_STUCK and states[-1].stuck["reason"] == "HTTP_500"
    assert states[-1].checkpoint_after == states[0].checkpoint_before     # never skipped


def test_adopts_existing_feed_state_cursor_when_no_checkpoint(env):
    repo, ing, state = env
    fs = repo / "data" / "cache" / "feed_state.json"
    fs.write_text(json.dumps({"sources": {"nvd_cve": {"last_seen": iso(NOW - timedelta(hours=7))}}}))
    rec, srv, _ = make(env, hourly_cves(NOW - timedelta(hours=7), NOW))
    r = rec.run(adopt_feed_state=fs)
    assert r.checkpoint_source == "adopted:feed_state" and r.checkpoint_before == iso(NOW - timedelta(hours=7))


def test_item_parity_with_production_ingest_nvd_cves(env):
    """cve_to_item must stay byte-identical (minus processed_at) to what the production ingestor emits."""
    repo, ing, _ = env
    real_now = ing.datetime.now(ing.timezone.utc)
    recs = [cve_record(i, real_now - timedelta(hours=1, minutes=i), sev) for i, sev in enumerate(["CRITICAL", "LOW", "HIGH"], 1)]
    recs[1]["cve"]["metrics"] = {}                                      # no CVSS -> default severity/risk path

    class St:
        def get_last_seen(self, k): return None
        def is_new(self, k, ts): return True
        def update_last_seen(self, k, ts): pass

    fixed = real_now.strftime("%Y-%m-%dT%H:%M:%SZ")                      # the retrieval instant both paths must record identically
    with patch.object(ing, "_get_json", return_value={"totalResults": 3, "vulnerabilities": recs}), patch.object(ing.time, "sleep"), \
            patch.object(ing, "_utc_now", return_value=fixed):
        prod = ing.ingest_nvd_cves(St())
    window = (real_now - timedelta(hours=ing.NVD_LOOKBACK_HOURS), real_now + timedelta(minutes=1))
    mine = [nr.cve_to_item(r["cve"], ing, retrieved_at=fixed, window=window) for r in recs]
    strip = lambda it: {k: v for k, v in it.items() if k != "processed_at"}
    assert [strip(i) for i in prod] == [strip(i) for i in mine]
    # without a retrieval instant the item is exactly what it was before provenance capture existed: no field is ever defaulted
    plain = [nr.cve_to_item(r["cve"], ing) for r in recs]
    evidence_keys = set(prod[0]) - set(plain[0])
    assert {"source_name", "retrieval_timestamp", "publication_timestamp", "content_hash", "evidence_count"} <= evidence_keys
    assert "trust_score" not in evidence_keys, "this workspace has no reviewed trust registry: trust must stay absent, never invented"
    assert [{k: v for k, v in strip(i).items() if k not in evidence_keys} for i in prod] == [strip(i) for i in plain]


def test_config_rejects_unknown_and_out_of_range_values():
    with pytest.raises(ValueError):
        nr.NvdConfig.from_dict({"bogus": 1})
    with pytest.raises(ValueError):
        nr.NvdConfig.from_dict({"window_hours": 24 * 200})
    with pytest.raises(ValueError):
        nr.NvdConfig.from_dict({"max_requests": -1})
