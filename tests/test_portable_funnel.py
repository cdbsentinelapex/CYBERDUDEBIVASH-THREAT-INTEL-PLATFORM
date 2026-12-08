"""P0-B3: the publication-eligibility funnel is read-only, delegates every decision to the workspace's own guard / TLP policy / enforcer, reconciles with
``select_publishable`` and judges publication-candidate diversity apart from archival diversity."""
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

from agent.p0_r39_evidence import capture_ghsa_api_evidence, capture_nvd_api_evidence, capture_rss_evidence
from p0_r35_feed_prewrite_guard import select_publishable
from portable_pipeline import cli, diversity as DV, funnel as FU, nvd_recovery as nr
from portable_pipeline.util import iso
from tests.pp_support import NOW, cve_record, make_mini_repo

STAMP = iso(NOW)
DOMAINS = ("www.cisa.gov", "github.com", "www.bleepingcomputer.com", "thehackernews.com")


@pytest.fixture(scope="module")
def eng():
    return FU.Engines.from_repo(ROOT)


@pytest.fixture(scope="module")
def th():
    return DV.load_thresholds(ROOT)


@pytest.fixture()
def ing(tmp_path):
    repo = make_mini_repo(tmp_path / "repo")
    (repo / "data" / "quality").mkdir(parents=True, exist_ok=True)
    (repo / "data" / "quality" / "source_trust_scores.json").write_text(json.dumps({"trust_scores": {"nvd.nist.gov": {"trust_score": 0.9}}}))
    return nr.load_ingestor(repo)


def obs(ing, n, hours_ago):
    """A record exactly as the NVD ingestion path now builds it (evidence from the observed response)."""
    pub = NOW - timedelta(hours=hours_ago)
    return nr.cve_to_item(cve_record(n, pub)["cve"], ing, retrieved_at=STAMP, window=(pub - timedelta(hours=1), NOW))


def legacy(ing, n, hours_ago):
    return nr.cve_to_item(cve_record(n, NOW - timedelta(hours=hours_ago))["cve"], ing)


def on_domain(rec, domain, n):
    """The same eligible record carried by another publisher (test fixture only: unique identity, same evidence shape)."""
    out = copy.deepcopy(rec)
    out.update(source_url=f"https://{domain}/advisory/{n}", id=f"intel--{n:016x}", stix_id=f"indicator--{n:032x}", title=f"{domain} advisory {n}",
               feed_source=f"feed_{domain}", source_name=domain, source_domain=domain)
    return out


def mixed_inventory(ing):
    base = obs(ing, 1, 1)
    eligible = [on_domain(base, DOMAINS[i % 4], 100 + i) for i in range(8)]                        # 2 per domain
    inv = list(eligible)
    inv += [legacy(ing, 10 + i, 2 + i) for i in range(3)]                                           # evidence-less: PREWRITE_DENIED (M3)
    bad_hash = copy.deepcopy(on_domain(base, DOMAINS[0], 200)); bad_hash["content_hash"] = "not-a-digest"
    late_pub = copy.deepcopy(on_domain(base, DOMAINS[1], 201)); late_pub["publication_timestamp"] = iso(NOW + timedelta(hours=2))
    inv += [bad_hash, late_pub]                                                                    # present but structurally impossible
    rejected = copy.deepcopy(on_domain(base, DOMAINS[2], 202)); rejected["title"] = "CVE-2026-00099: Rejected reason: duplicate of another CVE"
    restricted = copy.deepcopy(on_domain(base, DOMAINS[3], 203)); restricted["tlp"] = "TLP:RED"
    inv += [rejected, restricted]
    stale = on_domain(obs(ing, 2, 240), DOMAINS[0], 204)                                           # valid evidence, published 10 days ago
    future = copy.deepcopy(on_domain(base, DOMAINS[1], 205)); future["published_at"] = iso(NOW + timedelta(hours=2))
    inv += [stale, future]
    no_title = copy.deepcopy(on_domain(base, DOMAINS[2], 206)); no_title["title"] = ""
    inv += [no_title, "garbage", None]
    return eligible, inv


def build(eng, th, inv, **kw):
    return FU.build_funnel(inv, eng, now=NOW, thresholds=th, **kw)


def stage(rep, n):
    return next(s for s in rep["stages"] if s["stage"] == n)


# ------------------------------------------------------------------------------------------------------------------------ cumulative counts
def test_every_condition_lands_at_its_own_stage_with_an_exact_reason(eng, th, ing):
    eligible, inv = mixed_inventory(ing)
    rep = build(eng, th, inv)
    counts = {s["stage"]: s["count"] for s in rep["stages"] if s["stage"] <= 7}
    n_total = len(inv)
    assert counts[1] == n_total == 8 + 3 + 2 + 2 + 2 + 3
    assert counts[2] == n_total - 3, "the empty-title record, a string and None are not normalized records"
    assert counts[3] == counts[2] - 3 - 2, "three evidence-less records and the two structurally impossible ones leave at stage 3"
    assert counts[4] == counts[3] - 1 and counts[5] == counts[4] - 1, "one rejected CVE leaves at lifecycle, one TLP:RED record at classification"
    assert counts[6] == counts[5] - 2, "the 10-day-old and the future-dated record fail freshness"
    assert counts[7] == counts[6] == len(eligible), "everything that survives freshness passes the guard; nothing else does"
    w = rep["withheld"]
    assert w["total"] == n_total - len(eligible)
    assert w["by_first_failed_stage"] == {"normalized": 3, "genuine_mandatory_provenance": 5, "lifecycle": 1, "classification": 1, "freshness": 2}
    assert w["by_production_reason_code"]["CVE_LIFECYCLE_REJECTED"] == 1 and w["by_production_reason_code"]["RESTRICTED_LABEL"] == 1
    assert w["by_production_reason_code"]["PREWRITE_DENIED"] >= 3
    assert w["by_condition"]["PROVENANCE_MISSING:content_hash"] == 3 and w["by_condition"]["PROVENANCE_INVALID:content_hash"] == 1
    assert w["by_condition"]["PROVENANCE_INVALID:publication_timestamp"] == 1 and w["by_condition"]["STALE"] == 1 and w["by_condition"]["FUTURE_DATED"] == 1
    assert w["by_condition"]["CVE_LIFECYCLE_REJECTED"] == 1 and w["by_condition"]["NOT_A_RECORD"] == 2
    assert all(len(v) <= FU.SAMPLE_IDS for v in w["sample_ids"].values())


def test_the_funnel_reconciles_with_the_production_selector_and_only_ever_narrows_it(eng, th, ing):
    eligible, inv = mixed_inventory(ing)
    rep = build(eng, th, inv)
    prod_eligible, prod_held = select_publishable([r for r in inv if isinstance(r, dict)], limit=len(inv))
    assert rep["reconciliation"]["production_eligible"] == len(prod_eligible), "same guard, same answer"
    assert rep["reconciliation"]["funnel_stage7"] == len(eligible) <= len(prod_eligible)
    assert rep["reconciliation"]["production_eligible_but_not_in_stage7"] == len(prod_eligible) - len(eligible) >= 2
    assert {h["reason_code"] for h in prod_held} <= set(rep["withheld"]["by_production_reason_code"])


def test_stage_counts_never_increase_and_independent_counts_show_each_condition_alone(eng, th, ing):
    _, inv = mixed_inventory(ing)
    rep = build(eng, th, inv)
    seq = [stage(rep, n)["count"] for n in range(1, 8)]
    assert seq == sorted(seq, reverse=True)
    assert stage(rep, 4)["independent_pass_count"] > stage(rep, 4)["count"], "lifecycle alone passes records that provenance already removed"


# ------------------------------------------------------------------------------------------------------------------------ stages 8 and 9
def test_stages_8_and_9_are_not_evaluated_without_the_feed_and_catalogue_and_never_guessed(eng, th, ing):
    eligible, inv = mixed_inventory(ing)
    rep = build(eng, th, inv)
    assert stage(rep, 8)["count"] is None and stage(rep, 8)["status"].startswith("NOT_EVALUATED")
    assert stage(rep, 9)["count"] is None and stage(rep, 9)["status"].startswith("NOT_EVALUATED")
    assert rep["diversity"]["current_public_feed"] is None


def test_stage_8_is_the_supplied_feed_and_stage_9_counts_reports_that_reference_those_records(eng, th, ing):
    eligible, inv = mixed_inventory(ing)
    feed = eligible[:6] + [{"id": "intel--foreign", "title": "not ours"}]
    catalog = {"reports": [{"id": eligible[0]["id"]}, {"id": eligible[1]["id"]}, {"id": eligible[7]["id"]}, {"id": "intel--unrelated"}]}
    rep = build(eng, th, inv, public_feed=feed, report_ids=FU._ids(catalog))
    assert stage(rep, 8)["count"] == 6 and stage(rep, 8)["dropped_here"] == len(eligible) - 6 and "cap" in stage(rep, 8)["note"]
    assert stage(rep, 9)["count"] == 2 and stage(rep, 9)["basis"] == "stage 8", "eligible[7] is not in the feed, so its report does not count"
    assert rep["diversity"]["current_public_feed"]["metrics"]["total"] == 7


def test_document_loader_accepts_the_real_shapes_and_rejects_garbage(eng, th, ing):
    eligible, inv = mixed_inventory(ing)
    for shape in (inv, {"advisories": inv}, {"entries": inv}):
        assert build_docs(eng, th, shape)["stages"][0]["count"] == len(inv) - (0 if isinstance(shape, list) else 2), "non-object rows are dropped by the wrapped shapes"
    with pytest.raises(ValueError):
        build_docs(eng, th, {"nothing": 1})
    with pytest.raises(ValueError):
        FU.build_from_documents(inv, eng, now=NOW, thresholds=th, catalog_doc={"reports": "no"})
    rep = FU.build_from_documents(inv, eng, now=NOW, thresholds=th, collect_doc={"sources": {"nvd_cve": {"items": 40}, "ghsa": {"items": 3}, "skipped": {}}})
    assert rep["raw_acquired_this_run"] == {"ghsa": 3, "nvd_cve": 40, "skipped": 0}


def build_docs(eng, th, doc):
    return FU.build_from_documents(doc, eng, now=NOW, thresholds=th)


# ------------------------------------------------------------------------------------------------------------------------ diversity
def test_candidate_diversity_is_judged_apart_from_archival_diversity(eng, th, ing):
    base = obs(ing, 1, 1)
    publishers = [f"publisher{i}.example.net" for i in range(int(th["MIN_SOURCES"]) + 2)]
    eligible = [on_domain(base, d, 500 + i) for i, d in enumerate(publishers)]
    archive_heavy = eligible + [legacy(ing, 300 + i, 2) for i in range(60)]                         # a large evidence-less NVD archive
    rep = build(eng, th, archive_heavy)
    arch, cand = rep["diversity"]["archival_inventory"], rep["diversity"]["publication_candidates"]
    assert arch["metrics"]["dominant_source"] == "nvd.nist.gov" and arch["status"] == "FAIL" and any("holds" in v for v in arch["violations"])
    assert cand["metrics"]["total"] == len(eligible) and cand["metrics"]["unique_sources"] == len(publishers) and cand["violations"] == [] and cand["status"] in ("PASS", "WARN"), cand
    assert rep["deficit"]["sufficient"] is True and "nvd.nist.gov" not in cand["metrics"]["by_source"]


def test_a_diverse_archive_does_not_make_a_concentrated_candidate_set_publishable(eng, th, ing):
    base = obs(ing, 1, 1)
    publishers = [f"publisher{i}.example.net" for i in range(int(th["MIN_SOURCES"]) + 2)]
    archive = [on_domain(legacy(ing, 700 + i, 2), d, 600 + i) for i, d in enumerate(publishers)]     # varied sources, but no evidence: all withheld
    candidates = [on_domain(base, "only.example.net", 800 + i) for i in range(5)]
    rep = build(eng, th, archive + candidates)
    assert rep["diversity"]["archival_inventory"]["metrics"]["unique_sources"] == len(publishers) + 1
    cand = rep["diversity"]["publication_candidates"]
    assert cand["metrics"]["unique_sources"] == 1 and cand["status"] == "FAIL" and rep["deficit"]["sufficient"] is False
    assert rep["deficit"]["shortfall"]["additional_sources"] == int(th["MIN_SOURCES"]) - 1


def test_deficit_names_the_exact_number_of_records_needed_to_meet_the_dominance_policy(eng, th, ing):
    base = obs(ing, 1, 1)
    inv = [on_domain(base, DOMAINS[0], 400 + i) for i in range(6)] + [on_domain(base, DOMAINS[1], 410), on_domain(base, DOMAINS[2], 411)]
    rep = build(eng, th, inv)
    d = rep["deficit"]
    assert d["sufficient"] is False and rep["diversity"]["publication_candidates"]["metrics"]["max_share_pct"] == 75.0
    need = d["shortfall"]["additional_non_dominant_records"]
    assert need == FU._additional_for_dominance(6, 2, th["MAX_DOMINANCE_PCT"]) == 4
    assert 6 / (6 + 2 + need) * 100 <= th["MAX_DOMINANCE_PCT"] < 6 / (6 + 2 + need - 1) * 100, "exactly minimal: one fewer would still breach the policy"
    assert any("cisa.gov" in i and "4 more" in i for i in d["items"]), d["items"]


def test_an_empty_candidate_set_reports_the_deficit_instead_of_passing(eng, th, ing):
    rep = build(eng, th, [legacy(ing, 1, 1), legacy(ing, 2, 2)])
    assert stage(rep, 7)["count"] == 0 and rep["deficit"]["sufficient"] is False and "stage 7 is empty" in rep["deficit"]["items"][0]
    assert rep["freshness"]["newest_eligible_published_at"] is None and rep["freshness"]["newest_published_at"] is not None


@pytest.mark.parametrize("count,others,pct,expected", [(6, 2, 50.0, 4), (1, 0, 50.0, 1), (5, 5, 50.0, 0), (9, 1, 45.0, 10)])
def test_dominance_deficit_arithmetic(count, others, pct, expected):
    need = FU._additional_for_dominance(count, others, pct)
    assert need == expected and count / (count + others + need) * 100 <= pct + 1e-9


# ------------------------------------------------------------------------------------------------------------------------ structure of provenance
def test_the_real_capture_functions_produce_records_the_structural_stage_accepts(tmp_path, eng):
    reg = tmp_path / "t.json"
    reg.write_text(json.dumps({"trust_scores": {"nvd.nist.gov": {"trust_score": 0.9}, "github.com": {"trust_score": 0.95}, "feeds.publisher.example": {"trust_score": 0.8}}}))
    nvd = capture_nvd_api_evidence(cve_record(1, NOW - timedelta(hours=2))["cve"], STAMP, (NOW - timedelta(hours=3), NOW), reg)
    ghsa = capture_ghsa_api_evidence({"ghsa_id": "GHSA-abcd-efgh-ijkl", "html_url": "https://github.com/advisories/GHSA-abcd-efgh-ijkl",
                                      "published_at": "2026-12-07T04:00:00Z", "summary": "x"}, STAMP, reg)
    rss = capture_rss_evidence({"title": "t", "summary": "s", "link": "https://feeds.publisher.example/a", "published": "Mon, 07 Dec 2026 04:30:00 GMT"},
                               "https://feeds.publisher.example/rss", STAMP, reg)
    for ev in (nvd, ghsa, rss):
        assert FU.provenance_defects(ev, eng.required) == [], ev


@pytest.mark.parametrize("field,value,expect", [
    ("content_hash", "ABC", "PROVENANCE_INVALID:content_hash"), ("content_hash", "g" * 64, "PROVENANCE_INVALID:content_hash"),
    ("retrieval_timestamp", "2026-12-07T06:00:00", "PROVENANCE_INVALID:retrieval_timestamp"),            # zone-less is never accepted as evidence
    ("publication_timestamp", "2026-12-07T06:00:00+05:30", "PROVENANCE_INVALID:publication_timestamp"),
    ("trust_score", 11, "PROVENANCE_INVALID:trust_score"), ("trust_score", True, "PROVENANCE_INVALID:trust_score"), ("trust_score", float("nan"), "PROVENANCE_INVALID:trust_score"),
    ("evidence_count", 0, "PROVENANCE_MISSING:evidence_count"), ("evidence_count", 1.5, "PROVENANCE_INVALID:evidence_count"),
    ("source_name", "Unknown", "PROVENANCE_INVALID:source_name"), ("source_name", "", "PROVENANCE_MISSING:source_name"),
    ("source_url", "ftp://x/y", "PROVENANCE_INVALID:source_url"),
])
def test_structural_validation_rejects_malformed_provenance(eng, ing, field, value, expect):
    rec = obs(ing, 1, 1)
    assert FU.provenance_defects(rec, eng.required) == []
    rec[field] = value
    assert expect in FU.provenance_defects(rec, eng.required)


# ------------------------------------------------------------------------------------------------------------------------ read-only and deterministic
def test_the_funnel_never_mutates_its_input_and_is_deterministic(eng, th, ing):
    _, inv = mixed_inventory(ing)
    before = copy.deepcopy(inv)
    a, b = build(eng, th, inv), build(eng, th, inv)
    assert inv == before and json.dumps(a, sort_keys=True, default=str) == json.dumps(b, sort_keys=True, default=str)
    assert a["read_only"] is True and a["schema"] == FU.SCHEMA


def test_per_source_table_follows_every_record_through_the_stages(eng, th, ing):
    eligible, inv = mixed_inventory(ing)
    rep = build(eng, th, inv)
    nvd = rep["by_source"]["nvd.nist.gov"]
    assert nvd["raw"] == 3 and nvd["provenance"] == 0 and nvd["guard"] == 0, "the three legacy NVD records never leave the provenance stage"
    assert sum(r["guard"] for r in rep["by_source"].values()) == len(eligible)


# ------------------------------------------------------------------------------------------------------------------------ CLI
def run_cli(capsys, *argv):
    code = cli.main(list(argv))
    out = capsys.readouterr().out
    return code, json.loads(out)


def test_cli_writes_a_report_and_exits_zero_even_with_a_deficit_unless_asked(tmp_path, capsys, ing):
    _, inv = mixed_inventory(ing)
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(inv))
    out = tmp_path / "funnel.json"
    code, doc = run_cli(capsys, "funnel", "--repo", str(ROOT), "--manifest", str(manifest), "--now", STAMP, "--out", str(out))
    assert code == 0 and doc["reason"] in ("FUNNEL_SUFFICIENT", "FUNNEL_DEFICIT") and doc["published"] is False
    full = json.loads(out.read_text())
    assert full["schema"] == FU.SCHEMA and [s["stage"] for s in full["stages"]] == list(range(1, 10))
    assert full["inputs"]["manifest"]["sha256"] and full["parameters"]["record_freshness_hours"] == 72.0
    assert doc["summary"]["stages"][0]["count"] == len(inv)


def test_cli_require_sufficient_blocks_on_a_deficit(tmp_path, capsys, ing):
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps([legacy(ing, 1, 1)]))
    code, doc = run_cli(capsys, "funnel", "--repo", str(ROOT), "--manifest", str(manifest), "--now", STAMP, "--require-sufficient")
    assert code == 5 and doc["reason"] == "FUNNEL_DEFICIT" and doc["status"] == "BLOCKED" and doc["summary"]["deficit"]["sufficient"] is False


@pytest.mark.parametrize("args", [["--manifest", "does-not-exist.json"], ["--now", "not-a-time"]])
def test_cli_fails_closed_on_bad_input(tmp_path, capsys, args):
    code, doc = run_cli(capsys, "funnel", "--repo", str(ROOT), *args)
    assert code == 2 and doc["status"] == "BLOCKED"
