"""P0-B: NVD provenance is captured from the observed API response at the fetch boundary - never inferred, defaulted or rebased afterwards.

Host evidence (generation g00000004-20261208T2000IST): 4,791 of 5,000 manifest records lacked source_name / retrieval_timestamp / publication_timestamp /
content_hash / evidence_count, so M3 withheld them although a large share were recent NVD CVEs. Only GHSA and the optional RSS collector attached evidence."""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "ops"))

from agent.p0_r39_evidence import capture_nvd_api_evidence
import true_intel_ingestor as ingestor
from p0_r35_feed_prewrite_guard import select_publishable

FIELDS = ("source_url", "source_name", "retrieval_timestamp", "publication_timestamp", "content_hash", "trust_score", "evidence_count")
NOW = datetime(2026, 12, 8, 12, 0, 0, tzinfo=timezone.utc)
RETRIEVED = "2026-12-08T12:00:00Z"
WINDOW = (NOW - timedelta(hours=6), NOW)


def cve(n=1, published="2026-12-08T10:15:07.347", modified="2026-12-08T11:00:00.100", desc="Heap overflow lets remote attackers execute code via crafted input."):
    return {"id": f"CVE-2026-{n:05d}", "published": published, "lastModified": modified,
            "descriptions": [{"lang": "en", "value": desc}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]}}


def registry(tmp_path, score=1.0, host="nvd.nist.gov"):
    p = tmp_path / "trust.json"
    p.write_text(json.dumps({"trust_scores": {host: {"trust_score": score}}}))
    return p


# ----------------------------------------------------------------------------------------------------------------------------- the builder
def test_all_seven_fields_come_from_the_observed_record_and_the_reviewed_registry(tmp_path):
    rec = cve()
    ev = capture_nvd_api_evidence(rec, RETRIEVED, WINDOW, registry(tmp_path, 0.9))
    assert all(ev.get(f) not in (None, "", 0) for f in FIELDS), ev
    assert ev["source_name"] == "nvd.nist.gov" and ev["source_url"] == "https://nvd.nist.gov/vuln/detail/CVE-2026-00001"
    assert ev["retrieval_timestamp"] == RETRIEVED
    assert ev["publication_timestamp"] == "2026-12-08T10:15:07Z", "canonical form: UTC, second precision, truncated (never rounded)"
    assert ev["trust_score"] == pytest.approx(9.0), "registry 0..1 is scaled to 0..10 exactly as the GHSA/RSS builders do"
    assert ev["evidence_count"] == 1 and ev["evidence_basis"] == ["captured_nvd_cve_api_record"]


def test_the_digest_is_documented_canonical_json_of_the_observed_record():
    rec = cve()
    expect = hashlib.sha256(json.dumps(rec, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()
    ev = capture_nvd_api_evidence(rec, RETRIEVED, WINDOW)
    assert ev["content_hash"] == expect and ev["content_hash_scope"] == "captured_nvd_cve_api_record_sha256"
    reordered = dict(reversed(list(rec.items())))
    assert capture_nvd_api_evidence(reordered, RETRIEVED, WINDOW)["content_hash"] == expect, "key order is not content"
    assert capture_nvd_api_evidence(cve(desc="changed"), RETRIEVED, WINDOW)["content_hash"] != expect, "any change to the observed record changes the digest"


def test_original_publication_modification_and_retrieval_times_stay_distinct():
    ev = capture_nvd_api_evidence(cve(published="2026-12-08T09:00:00.000", modified="2026-12-08T11:30:00.000"), RETRIEVED, WINDOW)
    assert ev["publication_timestamp"] == "2026-12-08T09:00:00Z"
    assert ev["source_modified_timestamp"] == "2026-12-08T11:30:00Z"
    assert ev["retrieval_timestamp"] == RETRIEVED
    assert len({ev["publication_timestamp"], ev["source_modified_timestamp"], ev["retrieval_timestamp"]}) == 3
    gen = {k for k in ev if "generat" in k or "validat" in k or k in ("processed_at", "timestamp")}
    assert not gen, f"platform generation/validation times are never written by the source-evidence builder: {gen}"


def test_a_zoneless_stamp_is_attested_only_against_the_utc_window_that_was_requested(tmp_path):
    inside = capture_nvd_api_evidence(cve(published="2026-12-08T07:30:00.000"), RETRIEVED, WINDOW)
    assert inside["publication_timestamp_basis"] == "nvd_zoneless_utc_verified_against_query_window"
    assert capture_nvd_api_evidence(cve(published="2026-12-08T07:30:00.000"), RETRIEVED) == {}, "no window, no evidence the zone is UTC: not assumed"
    assert capture_nvd_api_evidence(cve(published="2026-12-08T05:59:00.000"), RETRIEVED, WINDOW) == {}, "outside the requested window: the zone claim fails"
    assert capture_nvd_api_evidence(cve(published="2026-12-08T12:00:01.000"), "2026-12-08T12:30:00Z", WINDOW) != {}, "a 1 s tolerance covers sub-second truncation of the query bounds"
    assert capture_nvd_api_evidence(cve(published="2026-12-08T12:00:03.000"), "2026-12-08T12:30:00Z", WINDOW) == {}
    explicit = capture_nvd_api_evidence(cve(published="2026-12-08T13:00:00.000+01:00", modified="2026-12-08T12:30:00.000+01:00"), RETRIEVED)
    assert explicit["publication_timestamp"] == "2026-12-08T12:00:00Z" and explicit["publication_timestamp_basis"] == "source_explicit_zone"


@pytest.mark.parametrize("bad", [
    {"id": "GHSA-xxxx-yyyy-zzzz"}, {"id": ""}, {"id": "CVE-26-1"}, {"id": None},
])
def test_an_invalid_identifier_is_not_evidence(bad):
    assert capture_nvd_api_evidence({**cve(), **bad}, RETRIEVED, WINDOW) == {}


@pytest.mark.parametrize("published", ["", None, "yesterday", "2026-12-08", "2026-12-08T25:00:00.000", "1999-01-01T00:00:00.000Z", 12345])
def test_an_unparseable_or_implausible_publication_time_is_not_evidence(published):
    assert capture_nvd_api_evidence(cve(published=published), RETRIEVED, (datetime(1990, 1, 1, tzinfo=timezone.utc), NOW)) == {}


def test_a_record_published_after_it_was_retrieved_is_rejected():
    assert capture_nvd_api_evidence(cve(published="2026-12-08T13:00:00.000"), RETRIEVED, (NOW, NOW + timedelta(hours=2))) == {}
    assert capture_nvd_api_evidence(cve(published="2026-12-08T12:03:00.000"), RETRIEVED, (NOW, NOW + timedelta(hours=2))) != {}, "5 minutes of clock skew is tolerated"


@pytest.mark.parametrize("retrieved", ["", None, "2026-12-08T12:00:00", "not a time", 0])
def test_retrieval_time_must_be_an_explicit_utc_instant_supplied_at_the_fetch_boundary(retrieved):
    assert capture_nvd_api_evidence(cve(), retrieved, WINDOW) == {}


def test_unknown_trust_is_absent_never_invented(tmp_path):
    ev = capture_nvd_api_evidence(cve(), RETRIEVED, WINDOW, registry(tmp_path, 0.9, host="example.org"))
    assert "trust_score" not in ev and ev["content_hash"], "everything attestable is kept; trust is simply missing"
    assert "trust_score" not in capture_nvd_api_evidence(cve(), RETRIEVED, WINDOW, tmp_path / "absent.json")
    assert "trust_score" not in capture_nvd_api_evidence(cve(), RETRIEVED, WINDOW, registry(tmp_path, 0))
    assert "trust_score" not in capture_nvd_api_evidence(cve(), RETRIEVED, WINDOW, registry(tmp_path, 1.5))


def test_a_non_dict_record_is_not_evidence():
    assert capture_nvd_api_evidence(None, RETRIEVED, WINDOW) == {} and capture_nvd_api_evidence([], RETRIEVED, WINDOW) == {}


# ----------------------------------------------------------------------------------------------------------------------------- the ingestor
class _State:
    def get_last_seen(self, key): return None
    def is_new(self, key, ts): return True
    def update_last_seen(self, key, ts): pass


def _recent(n, hours):
    real_now = datetime.now(timezone.utc)
    pub = (real_now - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%S.000")
    return {"cve": cve(n, published=pub, modified=pub)}


def _ingest(records):
    with patch.object(ingestor, "_get_json", return_value={"totalResults": len(records), "vulnerabilities": records}), patch.object(ingestor.time, "sleep"):
        return ingestor.ingest_nvd_cves(_State())


def test_ingest_nvd_cves_attaches_evidence_and_the_real_prewrite_guard_accepts_it():
    items = _ingest([_recent(1, 1), _recent(2, 5)])
    assert len(items) == 2 and ingestor.NVD_EVIDENCE_STATS == {"records": 2, "captured": 2, "unattested": 0}
    for it in items:
        assert all(it.get(f) not in (None, "", 0) for f in FIELDS), it
        assert it["published_at"].endswith(".000") and it["processed_at"] != it["publication_timestamp"], "source time is never overwritten by pipeline time"
    eligible, held = select_publishable(items)
    assert len(eligible) == 2 and held == []


def test_the_same_records_without_evidence_are_withheld_by_m3_not_repaired():
    items = _ingest([_recent(1, 1)])
    bare = [{k: v for k, v in it.items() if k not in FIELDS[1:] and k not in ("source_domain", "content_hash_scope", "evidence_basis",
                                                                              "publication_timestamp_basis", "source_modified_timestamp")} for it in items]
    eligible, held = select_publishable(bare)
    assert eligible == [] and held[0]["reason_code"] == "PREWRITE_DENIED" and "'M3': 1" in held[0]["reason"]


def test_retrieval_time_is_the_response_time_per_page_not_the_build_time():
    base = datetime.now(timezone.utc).replace(microsecond=0)
    calls = {"n": 0}

    def clock():                       # strictly increasing: page 0 -> t+1s, page 1 -> t+2s, then one tick per item built
        calls["n"] += 1
        return (base + timedelta(seconds=calls["n"])).strftime("%Y-%m-%dT%H:%M:%SZ")

    pages = [{"totalResults": 3, "vulnerabilities": [_recent(1, 1), _recent(2, 1)]}, {"totalResults": 3, "vulnerabilities": [_recent(3, 1)]}]
    with patch.object(ingestor, "_get_json", side_effect=pages), patch.object(ingestor.time, "sleep"), patch.object(ingestor, "_utc_now", side_effect=clock):
        items = ingestor.ingest_nvd_cves(_State())
    page0 = (base + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    page1 = (base + timedelta(seconds=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert [it["retrieval_timestamp"] for it in items] == [page0, page0, page1], "each record carries the stamp of the response that delivered it"
    assert all(it["processed_at"] != it["retrieval_timestamp"] for it in items), "pipeline build time is a separate field"
    assert ingestor.NVD_EVIDENCE_STATS["captured"] == 3


def test_a_record_that_cannot_be_attested_is_ingested_without_provenance_and_counted():
    bad = _recent(7, 1)
    bad["cve"]["published"] = (datetime.now(timezone.utc) - timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%S.000")   # outside the requested window
    items = _ingest([_recent(8, 1), bad])
    by_id = {it["cves"][0]: it for it in items}
    assert ingestor.NVD_EVIDENCE_STATS["captured"] == 1 and ingestor.NVD_EVIDENCE_STATS["unattested"] == 1
    assert "content_hash" in by_id["CVE-2026-00008"] and "content_hash" not in by_id["CVE-2026-00007"]
    eligible, held = select_publishable(list(by_id.values()))
    assert [e["cves"][0] for e in eligible] == ["CVE-2026-00008"] and held[0]["reason_code"] == "PREWRITE_DENIED"


# ----------------------------------------------------------------------------------------------------------------------------- portable recovery path
def test_recovery_windows_carry_the_same_evidence_and_it_survives_the_segment_cache(tmp_path):
    from datetime import timedelta as td
    from portable_pipeline import nvd_recovery as nr
    from tests.pp_support import FakeNvd, FakeTime, NOW as PP_NOW, hourly_cves, make_mini_repo
    repo = make_mini_repo(tmp_path / "repo")
    ing = nr.load_ingestor(repo)
    ft = FakeTime()
    start = PP_NOW - td(hours=5)
    records = hourly_cves(start, PP_NOW - td(minutes=10))
    cfg = nr.NvdConfig.from_dict(dict(window_hours=6, min_window_minutes=15, safety_lag_minutes=10, request_interval_s=0, keyed_request_interval_s=0,
                                      retry_backoff_base_s=0, retry_backoff_cap_s=0))
    rec = nr.NvdRecovery(cfg, tmp_path / "state" / "nvd", ingestor=ing, transport=FakeNvd(records), clock=ft.clock, sleep=ft.sleep, monotonic=ft.mono)
    rec.run(adopt_since=start)
    items = rec.store.items_between(PP_NOW - td(days=2), PP_NOW + td(days=1))
    assert items, "the window produced items"
    for it in items:
        assert it["source_name"] == "nvd.nist.gov" and it["content_hash"] and it["evidence_count"] == 1, it
        assert it["publication_timestamp"] <= it["retrieval_timestamp"], "retrieval can never precede original publication"
        assert it["publication_timestamp"] != it["retrieval_timestamp"]
    snapshot = {it["cves"][0]: (it["content_hash"], it["retrieval_timestamp"]) for it in items}
    # a second run re-reads the stored segment; retrieval stamps keep naming the ORIGINAL response, not the replay
    rec.run()
    again = {it["cves"][0]: (it["content_hash"], it["retrieval_timestamp"]) for it in rec.store.items_between(PP_NOW - td(days=2), PP_NOW + td(days=1))}
    assert all(again[k] == v for k, v in snapshot.items())
