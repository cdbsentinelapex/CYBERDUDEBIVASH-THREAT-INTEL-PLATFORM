"""P0-B2: records that pre-date source-native evidence capture can regain provenance ONLY from a fresh response of the source itself - identity
bound, fill-missing-only, never appended, never rebased - through a bounded, targeted, state-neutral re-fetch."""
from __future__ import annotations

import copy
import json
import sys
from datetime import timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / "scripts", ROOT / "ops"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from agent import p0_provenance_upgrade as pu
from p0_r35_feed_prewrite_guard import select_publishable
from portable_pipeline import collect, nvd_recovery as nr
from portable_pipeline.util import iso
from tests.pp_support import FakeNvd, FakeTime, NOW, cve_record, make_mini_repo

MANDATORY = ("source_url", "source_name", "retrieval_timestamp", "publication_timestamp", "content_hash", "trust_score", "evidence_count")
RETRIEVED = iso(NOW)


@pytest.fixture()
def env(tmp_path):
    repo = make_mini_repo(tmp_path / "repo")
    (repo / "data" / "quality").mkdir(parents=True, exist_ok=True)
    (repo / "data" / "quality" / "source_trust_scores.json").write_text(json.dumps({"trust_scores": {"nvd.nist.gov": {"trust_score": 0.9}}}))
    return repo, nr.load_ingestor(repo), tmp_path / "state"


def pair(ing, n, hours_ago, minutes=0):
    """(record from the source, legacy manifest entry built before evidence capture existed, observed item built from a fresh response)."""
    published = NOW - timedelta(hours=hours_ago, minutes=minutes)
    rec = cve_record(n, published)
    window = (published - timedelta(hours=1), NOW)
    return rec, nr.cve_to_item(rec["cve"], ing), nr.cve_to_item(rec["cve"], ing, retrieved_at=RETRIEVED, window=window)


# ------------------------------------------------------------------------------------------------------------------------ the pure upgrade
def test_the_fixture_is_the_real_situation_a_legacy_entry_is_withheld_and_a_fresh_one_is_complete(env):
    _, legacy, observed = pair(env[1], 1, 2)
    assert set(pu.lacks_mandatory_provenance(legacy)) == set(MANDATORY) - {"source_url"}
    assert pu.lacks_mandatory_provenance(observed) == []


def test_upgrade_fills_only_missing_evidence_and_leaves_every_existing_field_and_time_untouched(env):
    _, legacy, observed = pair(env[1], 1, 2)
    before = copy.deepcopy(legacy)
    status, detail = pu.upgrade_entry(legacy, observed)
    assert status == "upgraded" and "content_hash" in detail["filled"]
    for k, v in before.items():
        assert legacy[k] == v, f"existing field {k} must be preserved verbatim"
    assert legacy["published_at"] == before["published_at"] and legacy["processed_at"] == before["processed_at"]
    assert legacy["retrieval_timestamp"] == RETRIEVED and legacy["retrieval_timestamp"] != legacy["published_at"]
    assert pu.lacks_mandatory_provenance(legacy) == []


@pytest.mark.parametrize("field,value", [
    ("description", "a different story"), ("title", "CVE-2026-00001: other"), ("source_url", "https://nvd.nist.gov/vuln/detail/CVE-2026-99999"),
    ("feed_source", "other_feed"), ("id", "intel--0000000000000000"), ("stix_id", "indicator--00000000000000000000000000000000"),
    ("cves", ["CVE-2026-99999"]),
])
def test_an_observation_that_is_not_the_same_record_never_upgrades_it(env, field, value):
    _, legacy, observed = pair(env[1], 1, 2)
    legacy[field] = value
    before = copy.deepcopy(legacy)
    status, detail = pu.upgrade_entry(legacy, observed)
    assert status == "identity_mismatch" and detail["field"] == field and legacy == before


@pytest.mark.parametrize("published_at", ["2026-12-07T03:00:00.000", "2026-12-07T05:00:01.000", "", "garbage", "2026-12-07T05:00:00.000+05:30"])
def test_a_different_original_publication_instant_is_not_the_same_record(env, published_at):
    _, legacy, observed = pair(env[1], 1, 1)                                   # published 05:00:00 UTC
    legacy["published_at"] = published_at
    assert pu.upgrade_entry(legacy, observed)[0] == "identity_mismatch"


def test_sub_second_precision_and_explicit_zone_still_identify_the_same_instant(env):
    _, legacy, observed = pair(env[1], 1, 1)
    legacy["published_at"] = "2026-12-07T10:30:00.999+05:30"                    # same instant as 05:00:00 UTC at second resolution
    assert pu.upgrade_entry(legacy, observed)[0] == "upgraded" and legacy["published_at"] == "2026-12-07T10:30:00.999+05:30"


def test_a_conflicting_existing_value_rejects_the_whole_upgrade_without_partial_writes(env):
    _, legacy, observed = pair(env[1], 1, 2)
    legacy["content_hash"] = "0" * 64                                          # some other capture already attached a different digest
    before = copy.deepcopy(legacy)
    assert pu.upgrade_entry(legacy, observed) == ("conflict", {"field": "content_hash"})
    assert legacy == before, "no source_name / retrieval_timestamp / ... may be filled around a conflicting value"


def test_existing_evidence_is_never_overwritten_and_an_equal_value_is_not_a_conflict(env):
    _, legacy, observed = pair(env[1], 1, 2)
    assert pu.upgrade_entry(legacy, observed)[0] == "upgraded"
    done = copy.deepcopy(legacy)
    assert pu.upgrade_entry(legacy, observed) == ("already_complete", {}) and legacy == done
    later = dict(observed, retrieval_timestamp="2026-12-07T09:00:00Z")          # a LATER capture never replaces the first one
    assert pu.upgrade_entry(legacy, later)[0] == "conflict" and legacy == done


def test_trust_only_gap_is_filled_from_the_reviewed_registry_value_and_nothing_else(env):
    _, legacy, observed = pair(env[1], 1, 2)
    pu.upgrade_entry(legacy, observed)
    del legacy["trust_score"]
    assert pu.upgrade_entry(legacy, observed) == ("upgraded", {"filled": ["trust_score"]}) and legacy["trust_score"] == pytest.approx(9.0)


@pytest.mark.parametrize("drop", ["content_hash", "retrieval_timestamp", "publication_timestamp", "source_name", "evidence_count"])
def test_an_observation_without_core_evidence_is_ignored(env, drop):
    _, legacy, observed = pair(env[1], 1, 2)
    observed.pop(drop)
    before = copy.deepcopy(legacy)
    assert pu.upgrade_entry(legacy, observed)[0] == "observed_incomplete" and legacy == before


def test_batch_never_appends_counts_unmatched_and_duplicate_observations(env):
    ing = env[1]
    _, l1, o1 = pair(ing, 1, 2)
    _, _, o2 = pair(ing, 2, 3)                                                   # not in the manifest at all
    entries = [l1]
    stats = pu.apply_provenance_upgrades(entries, [o1, copy.deepcopy(o1), o2])
    assert len(entries) == 1, "nothing is ever appended"
    assert (stats["observed"], stats["matched"], stats["upgraded"], stats["completed"], stats["unmatched"], stats["duplicate_observation"]) == (3, 1, 1, 1, 1, 1)


def test_without_a_trust_value_the_entry_is_upgraded_but_reported_still_incomplete_not_invented(env):
    ing = env[1]
    (env[0] / "data" / "quality" / "source_trust_scores.json").write_text(json.dumps({"trust_scores": {}}))
    _, legacy, observed = pair(ing, 1, 2)
    assert "trust_score" not in observed
    stats = pu.apply_provenance_upgrades([legacy], [observed])
    assert stats["upgraded"] == 1 and stats["completed"] == 0 and stats["still_incomplete"] == 1 and stats["still_missing"] == {"trust_score": 1}
    assert "trust_score" not in legacy


def test_the_definition_of_mandatory_provenance_is_the_enforcers_own(env):
    import sentinel_apex_mandate_enforcer as enforcer
    assert pu.required_provenance_fields() == tuple(enforcer.REQUIRED_PROVENANCE_FIELDS)


# ------------------------------------------------------------------------------------------------------------------------ the merge
def seeded(env, *pairs):
    ing = env[1]
    ing._save_manifest([p[1] for p in pairs])
    return ing, ing._IngestorDedup()


class RecordingDedup:
    """Stands in for the dedup history: records exactly what the merge asks and marks."""

    def __init__(self):
        self.asked, self.marked = [], []

    def is_duplicate(self, item):
        self.asked.append(item["id"])
        return False

    def mark_seen(self, item):
        self.marked.append(item["id"])


def test_merge_upgrades_in_place_without_counting_it_as_new_or_touching_dedup_history(env):
    _, l1, o1 = pair(env[1], 1, 2)
    ing, _ = seeded(env, (None, l1, None))
    dedup = RecordingDedup()
    fresh = ing._normalize_item(source_key="x", title="brand new", source_url="https://new.example/1", published_at="2026-12-07T05:00:00Z")
    added, skipped = ing._merge_into_manifest([fresh], dedup, provenance_upgrades=[o1])
    assert (added, skipped) == (1, 0), "upgrading old intelligence is not new intelligence"
    manifest = {e["id"]: e for e in ing._load_manifest()}
    assert len(manifest) == 2 and pu.lacks_mandatory_provenance(manifest[l1["id"]]) == []
    assert manifest[l1["id"]]["published_at"] == l1["published_at"]
    assert ing.LAST_MERGE_STATS["provenance_upgrade"]["upgraded"] == 1 and ing.LAST_MERGE_STATS["added"] == 1
    assert dedup.asked == [fresh["id"]] and dedup.marked == [fresh["id"]], "the upgraded entry never passes through (or alters) dedup history"


def test_merge_without_upgrades_behaves_exactly_as_before(env):
    _, l1, o1 = pair(env[1], 1, 2)
    ing, dedup = seeded(env, (None, l1, None))
    added, skipped = ing._merge_into_manifest([o1], dedup)                        # the old path: duplicate id -> skipped, entry NOT upgraded
    assert (added, skipped) == (0, 1)
    assert pu.lacks_mandatory_provenance(ing._load_manifest()[0]) != [] and ing.LAST_MERGE_STATS["provenance_upgrade"] == {}


def test_a_failing_upgrade_module_cannot_break_the_merge(env, monkeypatch):
    _, l1, o1 = pair(env[1], 1, 2)
    ing, dedup = seeded(env, (None, l1, None))

    def boom(*a, **k):
        raise RuntimeError("upgrade exploded")
    monkeypatch.setattr(pu, "apply_provenance_upgrades", boom)
    fresh = ing._normalize_item(source_key="x", title="brand new", source_url="https://new.example/1", published_at="2026-12-07T05:00:00Z")
    assert ing._merge_into_manifest([fresh], dedup, provenance_upgrades=[o1]) == (1, 0)
    assert "RuntimeError" in ing.LAST_MERGE_STATS["provenance_upgrade"]["error"] and len(ing._load_manifest()) == 2


def test_the_real_prewrite_guard_withholds_the_legacy_entry_and_accepts_the_upgraded_one(env):
    _, l1, o1 = pair(env[1], 1, 2)
    eligible, held = select_publishable([copy.deepcopy(l1)])
    assert eligible == [] and held[0]["reason_code"] == "PREWRITE_DENIED"
    pu.upgrade_entry(l1, o1)
    eligible, held = select_publishable([l1])
    assert len(eligible) == 1 and held == []


# ------------------------------------------------------------------------------------------------------------------------ bounded re-fetch
def recovery(env, records, ft=None, **cfg):
    _, ing, state = env
    ft = ft or FakeTime()
    srv = FakeNvd(records)
    base = dict(window_hours=6, request_interval_s=0, keyed_request_interval_s=0, retry_backoff_base_s=0, retry_backoff_cap_s=0, retries_per_request=0)
    base.update(cfg)
    return nr.NvdRecovery(nr.NvdConfig.from_dict(base), state / "nvd", ingestor=ing, transport=srv, clock=ft.clock, sleep=ft.sleep, monotonic=ft.mono), srv


def test_window_plan_is_newest_first_non_overlapping_capped_and_skips_quiet_gaps():
    h = lambda x: NOW - timedelta(hours=x)
    windows, uncovered = nr.NvdRecovery.plan_provenance_windows([h(2), h(3), h(30), h(31), h(60)], timedelta(hours=24), 10)
    assert uncovered == 0 and len(windows) == 3, "quiet gaps between clusters are not fetched"
    assert all(a[1] <= b[0] for a, b in zip(windows, windows[1:])) and all(e - s == timedelta(hours=24) for s, e in windows)
    assert windows[-1][1] == (h(2).replace(microsecond=0) + timedelta(seconds=1)), "the newest window ends one second after the newest target"
    capped, uncovered = nr.NvdRecovery.plan_provenance_windows([h(2), h(30), h(60)], timedelta(hours=24), 2)
    assert len(capped) == 2 and uncovered == 1, "the OLDEST target is the one left withheld when the cap bites"
    assert nr.NvdRecovery.plan_provenance_windows([], timedelta(hours=24), 4) == ([], 0)


def test_recovery_targets_only_recent_evidence_less_nvd_entries(env):
    ing = env[1]
    pairs = [pair(ing, 1, 2), pair(ing, 2, 30), pair(ing, 3, 100)]               # recent, recent, beyond the 72 h horizon
    rec, _ = recovery(env, [p[0] for p in pairs])
    complete = pair(ing, 4, 3)[2]                                                  # already has evidence
    other = dict(pair(ing, 5, 3)[1], feed_source="cisa_kev")                       # not an NVD entry
    targets = rec.provenance_targets([pairs[0][1], pairs[1][1], pairs[2][1], complete, other], NOW)
    assert set(targets) == {"CVE-2026-00001", "CVE-2026-00002"}


def test_recovery_returns_fresh_evidence_for_exactly_the_targets_and_is_state_neutral(env):
    ing, state = env[1], env[2]
    pairs = [pair(ing, n, h) for n, h in ((1, 2), (2, 3), (3, 30))]
    extra = [cve_record(900 + i, NOW - timedelta(hours=2, minutes=10 + i)) for i in range(5)]       # in the same window but NOT targets
    rec, srv = recovery(env, [p[0] for p in pairs] + extra)
    snapshot = lambda: sorted(str(p.relative_to(state)) for p in state.rglob("*")) if state.exists() else []
    cp_before, files_before = rec.store.load_checkpoint(), snapshot()
    observed, rep = rec.recover_provenance([p[1] for p in pairs], NOW)
    assert {o["cves"][0] for o in observed} == {"CVE-2026-00001", "CVE-2026-00002", "CVE-2026-00003"}
    assert rep["targets"] == 3 and rep["relevant"] == 3 and rep["fetched"] == 8 and rep["windows_ok"] == 2 and rep["windows_failed"] == 0
    assert all(pu.lacks_mandatory_provenance(o) == [] for o in observed)
    assert rec.store.load_checkpoint() == cp_before and snapshot() == files_before, "no checkpoint change, no segment written, nothing cached"
    entries = [p[1] for p in pairs]
    stats = pu.apply_provenance_upgrades(entries, observed)
    assert stats["completed"] == 3 and stats["identity_mismatch"] == {} and stats["conflict"] == {}


def test_recovery_has_its_own_budget_and_keeps_the_shared_request_counter(env):
    ing = env[1]
    pairs = [pair(ing, 1, 2), pair(ing, 2, 30), pair(ing, 3, 60)]
    rec, srv = recovery(env, [p[0] for p in pairs], max_requests=60, provenance_recovery_max_requests=1)
    observed, rep = rec.recover_provenance([p[1] for p in pairs], NOW)
    assert len(srv.calls) == 1 and rep["stop_reason"] == "budget:max_requests" and rep["requests_used"] == 1
    assert {o["cves"][0] for o in observed} == {"CVE-2026-00001"}, "the newest window was fetched first"
    assert rec.requests == 1 and rec.cfg.max_requests == 60, "main budgets are restored after the pass"


def test_window_cap_leaves_the_oldest_targets_withheld_and_says_so(env):
    ing = env[1]
    pairs = [pair(ing, 1, 2), pair(ing, 2, 30), pair(ing, 3, 60)]
    rec, srv = recovery(env, [p[0] for p in pairs], provenance_recovery_max_windows=2)
    observed, rep = rec.recover_provenance([p[1] for p in pairs], NOW)
    assert rep["uncovered_targets"] == 1 and rep["stop_reason"] == "window_cap" and "CVE-2026-00003" not in {o["cves"][0] for o in observed}


def test_a_failed_window_is_reported_and_skipped_while_the_others_still_recover(env):
    ing = env[1]
    pairs = [pair(ing, 1, 2), pair(ing, 2, 30)]
    rec, srv = recovery(env, [p[0] for p in pairs])
    newest_end = (NOW - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%S")
    srv.inject = lambda q, n: nr.Response(503, b"") if q["pubEndDate"].startswith(newest_end) or q["pubEndDate"].startswith(
        (NOW - timedelta(hours=2) + timedelta(seconds=1)).strftime("%Y-%m-%dT%H:%M:%S")) else None
    observed, rep = rec.recover_provenance([p[1] for p in pairs], NOW)
    assert rep["windows_failed"] == 1 and rep["failures"][0]["reason"] == "HTTP_503" and rep["windows_ok"] == 1
    assert {o["cves"][0] for o in observed} == {"CVE-2026-00002"}


def test_a_provider_that_ignores_the_window_yields_nothing(env):
    ing = env[1]
    pairs = [pair(ing, 1, 2)]
    rec, srv = recovery(env, [p[0] for p in pairs])
    srv.always_include = [cve_record(5, NOW - timedelta(days=30))]              # replayed history outside the requested window
    observed, rep = rec.recover_provenance([p[1] for p in pairs], NOW)
    assert observed == [] and rep["windows_failed"] == 1 and rep["failures"][0]["reason"] == "NVD_OUT_OF_WINDOW_RECORD"


def test_disabled_and_no_target_cases_make_no_request(env):
    ing = env[1]
    p1 = pair(ing, 1, 2)
    rec, srv = recovery(env, [p1[0]], provenance_recovery=False)
    assert rec.recover_provenance([p1[1]], NOW)[1]["stop_reason"] == "disabled" and srv.calls == []
    rec, srv = recovery(env, [p1[0]])
    assert rec.recover_provenance([p1[2]], NOW)[1]["stop_reason"] == "no_targets" and srv.calls == []


def test_config_validation_covers_the_new_bounds():
    for bad in ({"provenance_recovery_max_requests": 0}, {"provenance_recovery_hours": 0}, {"provenance_recovery": "yes"},
                {"provenance_window_hours": 24 * 31}, {"provenance_recovery_max_windows": 51}):
        with pytest.raises(ValueError):
            nr.NvdConfig.from_dict(bad)
    assert nr.NvdConfig.from_dict({}).provenance_recovery is True


# ------------------------------------------------------------------------------------------------------------------------ collector integration
def run_nvd(env, collectors, server, ft, **cfg):
    repo, ing, state = env
    c = collect.CollectConfig.from_dict(dict(nvd_enabled=True, per_source_timeout_s=5, stage_timeout_s=600, epss_enrichment=False,
                                             min_healthy_sources=3, sources=tuple(collectors), **cfg))
    return collect.run_collection(repo, state, c, collectors=collectors, transport=server, ingestor=ing, clock=ft.clock,
                                  sleep=ft.sleep, monotonic=ft.mono, adopt_since=NOW - timedelta(hours=26))


def test_collector_restores_provenance_of_recent_legacy_nvd_entries_without_replay_or_fabrication(env):
    repo, ing, state = env
    pairs = [pair(ing, 1, 2), pair(ing, 2, 3), pair(ing, 3, 100)]                  # the 100 h entry is beyond the horizon: stays withheld
    ing._save_manifest([p[1] for p in pairs])
    srv = FakeNvd([p[0] for p in pairs])
    doms = [f"site{i}.example" for i in range(12)]
    mk = lambda tag, ds: (lambda fs: [ing._normalize_item(source_key=tag, title=f"{tag} {d} {k}", source_url=f"https://{d}/{tag}/{k}",
                                                          published_at=(NOW - timedelta(hours=1, minutes=k)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                                          severity="HIGH", threat_type="Advisory") for d in ds for k in range(2)])
    collectors = {"a": mk("a", doms[0:3]), "b": mk("b", doms[3:6]), "c": mk("c", doms[6:9]), "d": mk("d", doms[9:12])}
    ev = run_nvd(env, collectors, srv, FakeTime(), nvd=dict(window_hours=6, request_interval_s=0, keyed_request_interval_s=0,
                                                           retry_backoff_base_s=0, retry_backoff_cap_s=0))
    prov = ev["nvd"]["provenance_recovery"]
    assert prov["targets"] == 2 and prov["relevant"] == 2 and prov["windows_failed"] == 0, prov
    assert prov["applied_to_manifest"]["completed"] == 2 and prov["applied_to_manifest"]["conflict"] == {}
    by_cve = {(e.get("cves") or [""])[0]: e for e in ing._load_manifest() if e.get("feed_source") == "nvd_cve"}
    for cid in ("CVE-2026-00001", "CVE-2026-00002"):
        assert pu.lacks_mandatory_provenance(by_cve[cid]) == []
    assert pu.lacks_mandatory_provenance(by_cve["CVE-2026-00003"]) != [], "older than the horizon: no replay, stays withheld"
    assert [by_cve[c]["published_at"] for c in sorted(by_cve)] == [p[1]["published_at"] for p in pairs], "historical timestamps are never rebased"
    assert ev["manifest_added"] == 24, "provenance upgrades are not counted as new intelligence"
    eligible, held = select_publishable([e for e in ing._load_manifest() if e.get("feed_source") == "nvd_cve"])
    assert {e["cves"][0] for e in eligible} == {"CVE-2026-00001", "CVE-2026-00002"} and {h["reason_code"] for h in held} == {"PREWRITE_DENIED"}


def test_collector_tolerates_a_recovery_failure_and_an_old_workspace_ingestor(env, monkeypatch):
    repo, ing, state = env
    p1 = pair(ing, 1, 2)
    ing._save_manifest([p1[1]])
    doms = [f"site{i}.example" for i in range(12)]
    mk = lambda tag, ds: (lambda fs: [ing._normalize_item(source_key=tag, title=f"{tag} {d}", source_url=f"https://{d}/{tag}", published_at="2026-12-07T05:00:00Z",
                                                          severity="HIGH", threat_type="Advisory") for d in ds])
    collectors = {"a": mk("a", doms[0:3]), "b": mk("b", doms[3:6]), "c": mk("c", doms[6:9]), "d": mk("d", doms[9:12])}
    nvd = dict(window_hours=6, request_interval_s=0, keyed_request_interval_s=0, retry_backoff_base_s=0, retry_backoff_cap_s=0)

    def boom(self, *a, **k):
        raise RuntimeError("recovery exploded")
    monkeypatch.setattr(nr.NvdRecovery, "recover_provenance", boom)
    ev = run_nvd(env, collectors, FakeNvd([p1[0]]), FakeTime(), nvd=nvd)
    assert ev["status"] == "HEALTHY" and ev["nvd"]["provenance_recovery"]["stop_reason"] == "error"
    assert any("provenance recovery failed" in w for w in ev["warnings"])
    monkeypatch.undo()
    monkeypatch.delattr(ing, "LAST_MERGE_STATS")                                   # an older workspace has neither the stats nor the new merge parameter
    monkeypatch.setattr(ing, "_merge_into_manifest", lambda new_items, dedup: (0, 0))
    ev = run_nvd(env, collectors, FakeNvd([p1[0]]), FakeTime(), nvd=nvd, allow_no_new=True)
    assert ev["nvd"]["provenance_recovery"]["stop_reason"] == "workspace_ingestor_without_provenance_upgrade"


def test_collector_evidence_counts_records_with_complete_provenance_per_source(env):
    repo, ing, state = env
    _, _, complete = pair(ing, 1, 2)

    def evidenced(fs):
        out = []
        for i in range(3):
            it = copy.deepcopy(complete)
            it.update(id=f"intel--{i:016x}", stix_id=f"indicator--{i:032x}", title=f"evidenced {i}", source_url=f"https://good{i}.example/a")
            out.append(it)
        return out

    def plain(fs):
        return [ing._normalize_item(source_key="plain", title=f"plain {i}", source_url=f"https://plain{i}.example/a",
                                    published_at="2026-12-07T05:00:00Z", severity="HIGH", threat_type="Advisory") for i in range(4)]
    collectors = {"a": evidenced, "b": plain, "c": plain, "d": evidenced}
    ft = FakeTime()
    cfg = collect.CollectConfig.from_dict(dict(nvd_enabled=False, per_source_timeout_s=5, stage_timeout_s=60, epss_enrichment=False, min_healthy_sources=3,
                                               sources=tuple(collectors), allow_no_new=True))
    ev = collect.run_collection(repo, state, cfg, collectors=collectors, ingestor=ing, clock=ft.clock, sleep=ft.sleep, monotonic=ft.mono)
    a, b = ev["sources"]["a"]["provenance"], ev["sources"]["b"]["provenance"]
    assert (a["total"], a["complete"], a["missing_by_field"]) == (3, 3, {}) and a["newest_attested_publication"] == complete["publication_timestamp"]
    assert (b["total"], b["complete"]) == (4, 0) and b["missing_by_field"]["content_hash"] == 4 and b["newest_attested_publication"] is None
    assert ev["provenance"]["total"] == 14 and ev["provenance"]["complete"] == 6, "6 complete records among 14 candidates"
    assert set(pu.required_provenance_fields()) - {"source_url"} <= set(b["missing_by_field"])
