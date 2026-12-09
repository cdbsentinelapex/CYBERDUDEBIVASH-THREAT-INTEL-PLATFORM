"""P0-I: the stage run snapshots the inputs its gates judged, and the real step-160 chain is rehearsed offline.

Covers (1) each observation section, (2) parity with the platform's own rules (``scripts/build_reports_index.py`` decides which feed items are current;
the observation must count exactly the same ones), (3) the step-160 chain on the REAL scripts: a window with no fresh evidence is ``CATALOG_EMPTY`` (the
host's observed result, correct and unrelaxed) and fresh, provable, reported evidence turns the preflight green, and (4) ``run_stages`` records the snapshot.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
for sub in ("ops", "scripts", "tests"):
    if str(ROOT / sub) not in sys.path:
        sys.path.insert(0, str(ROOT / sub))

from portable_pipeline import observations as O  # noqa: E402
import build_reports_index as bri  # noqa: E402
from p0_pages_report_parity_preflight import preflight  # noqa: E402

NOW = datetime(2026, 12, 9, 6, 0, 0, tzinfo=timezone.utc)
TITLE_MARKER = "UNTRUSTED-TITLE-MARKER-DO-NOT-COPY"


def z(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def item(i: str, age_h: float, **extra):
    return {"id": f"intel--{i:0<24}"[:31], "timestamp": z(NOW - timedelta(hours=age_h)), "title": TITLE_MARKER, "source_url": "https://example.invalid/x", **extra}


def put(ws: Path, rel: str, doc) -> Path:
    p = ws / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(doc if isinstance(doc, str) else json.dumps(doc), encoding="utf-8")
    return p


def codes(o):
    return [f["code"] for f in o["findings"]]


# ---------------------------------------------------------------- feed section
def test_a_feed_with_nothing_inside_24h_is_explained_not_failed(tmp_path):
    put(tmp_path, "api/feed.json", [item("a", 40), item("b", 70)])
    f = O.feed_section(tmp_path, NOW)
    assert (f["items"], f["items_with_provable_time"], f["within_6h"], f["within_24h"], f["newest_age_hours"]) == (2, 2, 0, 0, 40.0)
    assert "FEED_NOTHING_WITHIN_24H" in codes(O.observe(tmp_path, NOW))


def test_fresh_items_are_counted_in_both_windows(tmp_path):
    put(tmp_path, "api/feed.json", [item("a", 1), item("b", 5), item("c", 20), item("d", 30)])
    f = O.feed_section(tmp_path, NOW)
    assert (f["within_6h"], f["within_24h"], f["items_with_provable_time"]) == (2, 3, 4)


def test_a_timestamp_without_an_offset_is_unproven_exactly_as_the_report_index_treats_it(tmp_path):
    naive = {"id": "intel--" + "n" * 24, "timestamp": "2026-12-09T05:00:00"}
    dateonly = {"id": "intel--" + "d" * 24, "timestamp": "2026-12-09"}
    put(tmp_path, "api/feed.json", [naive, dateonly])
    f = O.feed_section(tmp_path, NOW)
    assert (f["items_with_provable_time"], f["items_unproven_time"], f["within_24h"]) == (0, 2, 0)
    c = codes(O.observe(tmp_path, NOW))
    assert "FEED_NO_PROVABLE_TIME" in c and "FEED_ITEMS_UNPROVEN_TIME" in c


def test_the_first_present_time_field_wins_like_the_platforms_canonical_order(tmp_path):
    # timestamp is present but unproven, published_at is fine: the platform does NOT fall through to published_at, so neither does the snapshot.
    put(tmp_path, "api/feed.json", [{"id": "intel--" + "p" * 24, "timestamp": "2026-12-09T05:00:00", "published_at": z(NOW - timedelta(hours=1))},
                                    {"id": "intel--" + "q" * 24, "processed_at": z(NOW - timedelta(hours=2)), "published_at": z(NOW - timedelta(hours=90))}])
    f = O.feed_section(tmp_path, NOW)
    assert (f["items_unproven_time"], f["items_with_provable_time"], f["within_24h"], f["newest_age_hours"]) == (1, 1, 1, 2.0)


def test_future_dated_items_are_reported_and_never_counted_as_fresh(tmp_path):
    put(tmp_path, "api/feed.json", [item("a", -3), item("b", 1)])
    f = O.feed_section(tmp_path, NOW)
    assert (f["items_future_dated"], f["within_24h"]) == (1, 1) and "FEED_ITEMS_FUTURE_DATED" in codes(O.observe(tmp_path, NOW))


def test_items_without_an_id_are_counted_because_the_index_keys_on_the_id(tmp_path):
    put(tmp_path, "api/feed.json", [{"timestamp": z(NOW - timedelta(hours=1))}, "not-an-object"])
    f = O.feed_section(tmp_path, NOW)
    assert (f["items"], f["items_not_objects"], f["items_without_id"]) == (1, 1, 1)


# ------------------------------------------------------- catalog / manifest / findings
def test_empty_catalog_with_a_stale_feed_is_the_correct_empty_window(tmp_path):
    put(tmp_path, "api/feed.json", [item("a", 40)])
    put(tmp_path, "api/reports/index.json", {"generated_at": z(NOW), "total_reports": 0, "reports": [], "empty_state_message": "no current reports"})
    o = O.observe(tmp_path, NOW)
    assert o["report_catalog"]["entries"] == 0 and o["report_catalog"]["empty_state_message"] == "no current reports"
    assert "CATALOG_EMPTY_WINDOW" in codes(o) and "CATALOG_EMPTY_WITH_FRESH_FEED" not in codes(o)


def test_empty_catalog_with_a_fresh_feed_points_at_the_reports_not_the_gate(tmp_path):
    put(tmp_path, "api/feed.json", [item("a", 1)])
    put(tmp_path, "api/reports/index.json", {"generated_at": z(NOW), "reports": []})
    assert "CATALOG_EMPTY_WITH_FRESH_FEED" in codes(O.observe(tmp_path, NOW))


def test_catalog_entries_and_pages_manifest_are_counted_and_an_r2_first_manifest_is_named_not_blamed(tmp_path):
    put(tmp_path, "api/feed.json", [item("a", 1)])
    put(tmp_path, "api/reports/index.json", {"generated_at": z(NOW), "total_reports": 2, "reports": [{"id": "x", "timestamp": z(NOW - timedelta(hours=2))},
                                                                                                    {"id": "y", "timestamp": "2026-12-09T01:00:00"}]})
    put(tmp_path, "dist/deployment_manifest.json", {"files": {"index.html": {}, "reports/2026/12/a.html": {}, "reports/2026/12/b.html": {}}})
    o = O.observe(tmp_path, NOW)
    assert (o["report_catalog"]["entries"], o["report_catalog"]["entries_unproven_time"], o["report_catalog"]["within_24h"]) == (2, 1, 1)
    assert (o["pages_manifest"]["files"], o["pages_manifest"]["report_html_entries"]) == (3, 2)
    put(tmp_path, "dist/deployment_manifest.json", {"files": {"index.html": {}}})
    assert "PAGES_MANIFEST_R2_FIRST" in codes(O.observe(tmp_path, NOW))


# --------------------------------------------------------------- governance section
def gov(results, **kw):
    hard = sum(1 for r in results if r["status"] == "HARD_FAIL")
    warn = sum(1 for r in results if r["status"] in ("WARN", "FAIL"))
    return {"governance_state": "RELEASE_BLOCKED" if hard else "RELEASE_DEGRADED" if warn > 3 else "RELEASE_CLEAN", "overall_grade": "F" if hard else "B",
            "release_blocked": bool(hard), "pass_count": 30, "warn_count": warn, "hard_fail_count": hard, "results": results, **kw}


def test_a_hard_failing_convergence_gate_is_named_and_convergence_is_failed(tmp_path):
    put(tmp_path, "data/telemetry/global_release_governance.json", gov([
        {"domain": "CONVERGENCE", "check": "release_authorization", "status": "HARD_FAIL", "detail": "classification='PENDING_FIRST_RUN'; phase_2=MISSING" + "x" * 500},
        {"domain": "SYNC", "check": "api_version_sync", "status": "WARN", "detail": "200.0 vs 201.0"}]))
    g = O.governance_section(tmp_path)
    assert g["deployment_convergence"] == "FAILED" and g["release_blocked"] is True and g["state"] == "RELEASE_BLOCKED"
    assert g["hard_fail"][0]["gate"] == "CONVERGENCE/release_authorization" and len(g["hard_fail"][0]["detail"]) == O.MAX_DETAIL
    assert g["warn"] == ["SYNC/api_version_sync"]
    c = codes(O.observe(tmp_path, NOW))
    assert "RELEASE_GOVERNANCE_HARD_FAIL" in c and "RELEASE_GOVERNANCE_CONVERGENCE_UNPROVEN" in c


def test_a_missing_score_file_is_not_evaluated_and_never_reads_as_proven_even_when_the_state_looks_clean(tmp_path):
    # The same repository yields HARD_FAIL on a case-insensitive mount (the tracked DEPLOYMENT_CONFIDENCE_SCORE.json placeholder is read) and this
    # on a case-sensitive one. The snapshot must say "no convergence evidence" in both, whatever the state says.
    put(tmp_path, "data/telemetry/global_release_governance.json", gov([
        {"domain": "CONVERGENCE", "check": "score_present", "status": "WARN", "detail": "deployment_confidence_score.json not found"}]))
    g = O.governance_section(tmp_path)
    assert g["state"] == "RELEASE_CLEAN" and g["deployment_convergence"] == "NOT_EVALUATED"
    assert "RELEASE_GOVERNANCE_CONVERGENCE_UNPROVEN" in codes(O.observe(tmp_path, NOW))


def test_only_a_passing_release_authorization_gate_reads_as_proven(tmp_path):
    put(tmp_path, "data/telemetry/global_release_governance.json", gov([
        {"domain": "CONVERGENCE", "check": "release_authorization", "status": "PASS", "detail": "ok"}]))
    assert O.governance_section(tmp_path)["deployment_convergence"] == "PROVEN"
    assert "RELEASE_GOVERNANCE_CONVERGENCE_UNPROVEN" not in codes(O.observe(tmp_path, NOW))


# ------------------------------------------------------------- safety properties
@pytest.mark.parametrize("rel,body", [
    ("api/feed.json", "{not json"), ("api/feed.json", '{"a": 1}'), ("api/feed.json", "[NaN]"), ("api/feed.json", '[{"id": "a", "id": "b"}]'),
    ("api/reports/index.json", "[]"), ("api/reports/index.json", '{"reports": "x"}'), ("dist/deployment_manifest.json", "[]"),
    ("data/telemetry/global_release_governance.json", '{"results": 3}')])
def test_a_malformed_artifact_is_unreadable_not_an_exception(tmp_path, rel, body):
    put(tmp_path, rel, body)
    o = O.observe(tmp_path, NOW)
    assert o["schema"] == O.SCHEMA and o["read_only"] is True
    assert any(o[s]["status"] == O.UNREADABLE for s in ("feed", "report_catalog", "pages_manifest", "release_governance"))


def test_a_directory_in_place_of_an_artifact_is_absent_not_an_exception(tmp_path):
    (tmp_path / "api" / "feed.json").mkdir(parents=True)
    assert O.observe(tmp_path, NOW)["feed"]["status"] == O.ABSENT


def test_an_empty_workspace_observes_four_absences_and_still_explains(tmp_path):
    o = O.observe(tmp_path, NOW)
    assert [o[s]["status"] for s in ("feed", "report_catalog", "pages_manifest", "release_governance")] == [O.ABSENT] * 4
    assert {"FEED_ABSENT", "CATALOG_ABSENT"} <= set(codes(o))


def test_nothing_untrusted_is_copied_and_the_workspace_is_not_modified(tmp_path):
    put(tmp_path, "api/feed.json", [item("a", 1), item("b", 50)])
    put(tmp_path, "api/reports/index.json", {"generated_at": z(NOW), "reports": [{"id": "a", "timestamp": z(NOW), "title": TITLE_MARKER, "url": "https://example.invalid/r"}]})
    before = {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    blob = json.dumps(O.observe(tmp_path, NOW))
    assert TITLE_MARKER not in blob and "example.invalid" not in blob
    assert before == {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()} and set(before) == set(p for p in tmp_path.rglob("*") if p.is_file())


def test_the_snapshot_authorizes_nothing_and_says_so(tmp_path):
    o = O.observe(tmp_path, NOW)
    assert "Descriptive only" in o["note"] and o["windows_hours"] == {"manifest_generation": 6.0, "report_catalogue": 24.0}


def test_an_internal_failure_is_reported_never_raised(tmp_path, monkeypatch):
    monkeypatch.setattr(O, "findings", lambda *a: (_ for _ in ()).throw(RuntimeError("boom")))
    o = O.observe(tmp_path, NOW)
    assert o["status"] == "OBSERVATION_FAILED" and o["findings"] == [] and "boom" not in json.dumps(o)


# ------------------------------- parity with the platform's own rules, and the real step-160 chain
@pytest.fixture
def index_repo(tmp_path, monkeypatch):
    """The REAL scripts/build_reports_index.py pointed at a throwaway tree."""
    monkeypatch.setattr(bri, "REPORTS_ROOT", tmp_path / "reports")
    monkeypatch.setattr(bri, "API_FEED", tmp_path / "api" / "feed.json")
    monkeypatch.setattr(bri, "API_REPORTS", tmp_path / "api" / "reports")
    monkeypatch.setattr(bri, "_published_report_paths", lambda: [])
    (tmp_path / "reports").mkdir()
    (tmp_path / "api").mkdir()
    return tmp_path


def build_index(root: Path, feed: list, with_reports: bool = True):
    put(root, "api/feed.json", feed)
    if with_reports:
        for it in feed:
            ts = datetime.strptime(it["timestamp"][:19], "%Y-%m-%dT%H:%M:%S") if isinstance(it.get("timestamp"), str) and len(it["timestamp"]) >= 19 else NOW
            d = root / "reports" / f"{ts.year}" / f"{ts.month:02d}"
            d.mkdir(parents=True, exist_ok=True)
            (d / f"{it['id']}.html").write_text("<html>" + "x" * 700 + "</html>")
    assert bri.main() == 0
    return json.loads((root / "api" / "reports" / "index.json").read_text())


def now_real(feed_ages):
    n = datetime.now(timezone.utc)
    return [{"id": f"intel--{i:0>24}", "timestamp": z(n - timedelta(hours=a))} for i, a in enumerate(feed_ages)], n


def test_the_snapshot_counts_exactly_the_feed_items_the_real_index_builder_lists(index_repo):
    feed, n = now_real([1, 3, 23, 30, 80])
    feed.append({"id": "intel--" + "n" * 24, "timestamp": (n - timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%S")})          # naive: excluded by the platform
    feed.append({"id": "intel--" + "e" * 24, "processed_at": z(n - timedelta(hours=2)), "published_at": z(n - timedelta(hours=100))})
    index = build_index(index_repo, feed)
    obs = O.observe(index_repo, n)
    assert len(index["reports"]) == obs["feed"]["within_24h"] == 4                                                           # 1h, 3h, 23h and the processed_at one
    assert obs["report_catalog"]["entries"] == len(index["reports"]) and obs["report_catalog"]["within_24h"] == 4
    assert obs["feed"]["items_unproven_time"] == 1


def test_step_160_rehearsal_stale_window_is_catalog_empty_exactly_as_observed_on_the_host(index_repo):
    feed, n = now_real([40, 60, 120])
    index = build_index(index_repo, feed)
    assert index["reports"] == []
    manifest = put(index_repo, "dist/deployment_manifest.json", {"files": {"index.html": {}}})
    result = preflight(index_repo / "api" / "reports" / "index.json", manifest)
    assert (result["verdict"], result["reason_code"]) == ("BLOCKED", "CATALOG_EMPTY")                                          # the gate is NOT relaxed
    o = O.observe(index_repo, n)
    assert "CATALOG_EMPTY_WINDOW" in codes(o) and o["feed"]["within_24h"] == 0 and o["report_catalog"]["entries"] == 0


def test_step_160_rehearsal_fresh_provable_reported_evidence_turns_the_preflight_green(index_repo):
    feed, n = now_real([1, 2, 5, 40])
    index = build_index(index_repo, feed)
    assert len(index["reports"]) == 3
    files = {e["path"].lstrip("/"): {} for e in index["reports"]}
    manifest = put(index_repo, "dist/deployment_manifest.json", {"files": {"index.html": {}, **files}})
    result = preflight(index_repo / "api" / "reports" / "index.json", manifest)
    assert (result["verdict"], result["reason_code"]) == ("PARITY_PRECHECK_ONLY", "NONE") and result["delivery_certified"] is False
    o = O.observe(index_repo, n)
    assert o["report_catalog"]["entries"] == 3 and o["pages_manifest"]["report_html_entries"] == 3 and not {"CATALOG_EMPTY_WINDOW", "PAGES_MANIFEST_R2_FIRST", "PAGES_MANIFEST_MISSING_CATALOG_REPORTS"} & set(codes(o))


def test_step_160_rehearsal_a_fresh_item_without_a_report_file_leaves_the_catalog_empty_and_is_named(index_repo):
    feed, n = now_real([1, 2])
    index = build_index(index_repo, feed, with_reports=False)
    assert index["reports"] == []
    o = O.observe(index_repo, n)
    assert "CATALOG_EMPTY_WITH_FRESH_FEED" in codes(o) and o["feed"]["within_24h"] == 2


def test_step_160_rehearsal_an_r2_first_manifest_passes_only_as_a_precheck_and_is_never_delivery_proof(index_repo):
    feed, n = now_real([1])
    build_index(index_repo, feed)
    manifest = put(index_repo, "dist/deployment_manifest.json", {"files": {"index.html": {}}})
    result = preflight(index_repo / "api" / "reports" / "index.json", manifest)
    assert (result["verdict"], result["delivery_certified"]) == ("PARITY_PRECHECK_ONLY", False)
    assert any("R2/Pages" in g for g in result["remaining_gates"])
    assert "PAGES_MANIFEST_R2_FIRST" in codes(O.observe(index_repo, n))


def test_step_160_rehearsal_a_manifest_that_names_other_reports_but_not_the_fresh_one_stays_blocked(index_repo):
    feed, n = now_real([1])
    build_index(index_repo, feed)
    manifest = put(index_repo, "dist/deployment_manifest.json", {"files": {"index.html": {}, "reports/2026/01/intel--" + "z" * 24 + ".html": {}}})
    result = preflight(index_repo / "api" / "reports" / "index.json", manifest)
    assert (result["verdict"], result["reason_code"]) == ("BLOCKED", "PAGES_MANIFEST_REPORT_MISMATCH")
    o = O.observe(index_repo, n)
    assert o["pages_manifest"]["catalog_reports_missing"] == 1 and "PAGES_MANIFEST_MISSING_CATALOG_REPORTS" in codes(o)


# --------------------------------------------------------------------- run_stages
def _writer_step(feed: list, governance: dict) -> str:
    return ("      - name: S8 write the artifacts the gates judge\n        run: |\n          mkdir -p api/reports data/telemetry\n"
            f"          printf '%s' '{json.dumps(feed)}' > api/feed.json\n"
            f"          printf '%s' '{json.dumps(governance)}' > data/telemetry/global_release_governance.json\n")


def test_run_stages_records_the_snapshot_before_the_workspace_is_discarded(tmp_path):
    from test_portable_stages import Env
    n = datetime.now(timezone.utc)
    feed = [{"id": "intel--" + "a" * 24, "timestamp": z(n - timedelta(hours=40))}]
    g = gov([{"domain": "CONVERGENCE", "check": "release_authorization", "status": "HARD_FAIL", "detail": "classification='PENDING_FIRST_RUN'"}])
    e = Env(tmp_path, extra_steps=_writer_step(feed, g))
    ev = e.run()
    obs = ev["observations"]
    assert obs["schema"] == O.SCHEMA and obs["read_only"] is True
    assert obs["feed"]["items"] == 1 and obs["feed"]["within_24h"] == 0 and obs["feed"]["newest_age_hours"] > 39
    assert obs["release_governance"]["deployment_convergence"] == "FAILED" and obs["release_governance"]["state"] == "RELEASE_BLOCKED"
    assert {"FEED_NOTHING_WITHIN_24H", "RELEASE_GOVERNANCE_CONVERGENCE_UNPROVEN", "RELEASE_GOVERNANCE_HARD_FAIL"} <= set(codes(obs))
    assert not (tmp_path / "run" / "work").exists()                                              # the workspace is still discarded: only the snapshot survives
    stored = json.loads((tmp_path / "run" / "stage-evidence.json").read_text())
    assert stored["observations"] == obs
    # additive and non-authorizing: the snapshot changes no verdict and claims nothing
    assert ev["published"] is False and ev["evidence_is_publication_authorization"] is False and ev["publishable_by_this_evidence"] is False


def test_cli_stages_run_summary_shows_the_findings_so_an_operator_needs_no_second_block(capsys, tmp_path):
    from test_portable_stages import Env, SLOT, SlotLedger, Fence, run_cli, X
    n = datetime.now(timezone.utc)
    g = gov([{"domain": "CONVERGENCE", "check": "release_authorization", "status": "HARD_FAIL", "detail": "classification='PENDING_FIRST_RUN'"}])
    e = Env(tmp_path, extra_steps=_writer_step([{"id": "intel--" + "a" * 24, "timestamp": z(n - timedelta(hours=40))}], g))
    lease = Fence(e.sd).acquire(owner="ingest")
    led = SlotLedger(e.sd)
    led.begin(SLOT, lease.token)
    led.finish(SLOT, "COMMITTED", token=lease.token)
    lease.release()
    rc, doc = run_cli(capsys, "stages-run", "--workspace", str(e.ws), "--state-dir", str(e.sd), "--slot", SLOT, "--repo", str(e.repo),
                      "--rules", str(e.tmp / "rules.json"), "--out", str(tmp_path / "cli-run"))
    obs = doc["summary"]["observations"]
    assert obs["feed_within_24h"] == 0 and obs["feed_newest_age_hours"] > 39 and obs["deployment_convergence"] == "FAILED"
    assert obs["release_governance_state"] == "RELEASE_BLOCKED"
    assert {"FEED_NOTHING_WITHIN_24H", "RELEASE_GOVERNANCE_CONVERGENCE_UNPROVEN"} <= {f["code"] for f in obs["findings"]}
    assert doc["published"] is False


# ------------------------------------ step 181: the verdict depends on filesystem case, the snapshot's statement must not
@pytest.fixture
def orchestrator(tmp_path, monkeypatch):
    import global_release_orchestrator as gro
    monkeypatch.setattr(gro, "BASE_DIR", tmp_path)
    monkeypatch.setattr(gro, "RESULTS", [])
    monkeypatch.setattr(gro, "HARD_FAIL_COUNT", 0)
    monkeypatch.setattr(gro, "WARN_COUNT", 0)
    monkeypatch.setattr(gro, "PASS_COUNT", 0)
    return gro


def convergence_results(gro):
    return {r["check"]: r["status"] for r in gro.RESULTS if r["domain"] == "CONVERGENCE"}


# The two tests below replaced characterization tests that pinned the defect itself (absent file -> WARN, placeholder resolved case-insensitively -> HARD_FAIL).
# The gate now finds its evidence by real directory entry, so a checkout yields one verdict whatever the filesystem's case rules (CDB-GPEC-001 P0-H).
PLACEHOLDER = (ROOT / "DEPLOYMENT_CONFIDENCE_SCORE.json").read_text(encoding="utf-8")


def gate(orchestrator, ws):
    """Run the real gate against ``ws`` and return (verdict map, hard-fail count, the recorded results)."""
    orchestrator.RESULTS.clear()
    orchestrator.HARD_FAIL_COUNT = 0
    orchestrator.BASE_DIR = ws
    orchestrator.check_deployment_convergence({})
    return convergence_results(orchestrator), orchestrator.HARD_FAIL_COUNT, list(orchestrator.RESULTS)


def test_the_gate_gives_one_verdict_for_an_absent_file_and_for_the_tracked_placeholder(orchestrator, tmp_path):
    absent, placeholder_only = tmp_path / "absent", tmp_path / "placeholder"
    absent.mkdir(); placeholder_only.mkdir()
    # What a stage workspace holds: the tracked upper-case baseline, exactly as `git archive` writes it, on ext4 and on NTFS alike.
    (placeholder_only / "DEPLOYMENT_CONFIDENCE_SCORE.json").write_text(PLACEHOLDER, encoding="utf-8")
    assert gate(orchestrator, absent)[:2] == ({"score_present": "WARN"}, 0)
    verdict, hard, results = gate(orchestrator, placeholder_only)
    assert (verdict, hard) == ({"score_present": "WARN"}, 0)
    assert "PENDING_FIRST_RUN" in results[0]["detail"] and "not yet run" in results[0]["detail"]


def test_a_case_insensitive_open_of_the_placeholder_is_never_taken_for_evidence(orchestrator, tmp_path, monkeypatch):
    # Emulate NTFS: opening the lower-case name resolves to the upper-case entry. The gate must not open by the lower-case name unless that exact entry is listed.
    ws = tmp_path / "ntfs"
    ws.mkdir()
    (ws / "DEPLOYMENT_CONFIDENCE_SCORE.json").write_text(PLACEHOLDER, encoding="utf-8")
    real_read = Path.read_text

    def folding_read(self, *a, **k):
        return real_read(ws / "DEPLOYMENT_CONFIDENCE_SCORE.json", *a, **k) if self.name == "deployment_confidence_score.json" else real_read(self, *a, **k)
    monkeypatch.setattr(Path, "read_text", folding_read)
    monkeypatch.setattr(Path, "exists", lambda self: self.name == "deployment_confidence_score.json" or Path.is_file(self))
    verdict, hard, _ = gate(orchestrator, ws)
    assert (verdict, hard) == ({"score_present": "WARN"}, 0)


def test_missing_or_placeholder_evidence_is_never_a_pass_and_never_proven(orchestrator, tmp_path):
    for name, body in (("absent", None), ("placeholder", PLACEHOLDER)):
        ws = tmp_path / name
        ws.mkdir()
        if body is not None:
            (ws / "DEPLOYMENT_CONFIDENCE_SCORE.json").write_text(body, encoding="utf-8")
        verdict, hard, results = gate(orchestrator, ws)
        assert {r["status"] for r in results} == {"WARN"} and orchestrator.PASS_COUNT == 0
        assert "release_authorization" not in verdict and "deployment_stable" not in verdict
        put(ws, "data/telemetry/global_release_governance.json", gov(results))
        assert O.governance_section(ws)["deployment_convergence"] == "NOT_EVALUATED"
        assert "RELEASE_GOVERNANCE_CONVERGENCE_UNPROVEN" in codes(O.observe(ws, NOW))


def test_real_evidence_is_still_judged_whatever_the_case_of_its_file_name(orchestrator, tmp_path):
    stable = json.dumps({"confidence_score": 95, "classification": "DEPLOYMENT_STABLE", "exit_code": 0, "convergence_achieved": True,
                         "generated_at": "2026-12-09T00:00:00Z", "phases": [{"phase": n, "success": True} for n in range(1, 6)]})
    failed = json.dumps({"confidence_score": 40, "classification": "DEPLOYMENT_FAILED", "exit_code": 1, "convergence_achieved": False, "phases": []})
    for name in ("deployment_confidence_score.json", "DEPLOYMENT_CONFIDENCE_SCORE.json"):   # the validator's name, and the tracked name it overwrote on NTFS
        for body, want_status, want_hard in ((stable, "PASS", 0), (failed, "HARD_FAIL", 1)):
            ws = tmp_path / f"{name}-{want_status}"
            ws.mkdir()
            (ws / name).write_text(body, encoding="utf-8")
            verdict, hard, _ = gate(orchestrator, ws)
            assert verdict["release_authorization"] == want_status and hard == want_hard, (name, want_status)


def test_the_exact_lower_case_evidence_outranks_the_tracked_upper_case_baseline(orchestrator, tmp_path):
    # Both entries exist only on a case-sensitive filesystem (what a Linux CI checkout holds after the validator ran).
    ws = tmp_path / "both"
    ws.mkdir()
    (ws / "DEPLOYMENT_CONFIDENCE_SCORE.json").write_text(PLACEHOLDER, encoding="utf-8")
    (ws / "deployment_confidence_score.json").write_text(json.dumps({"confidence_score": 10, "classification": "DEPLOYMENT_FAILED", "exit_code": 1}), encoding="utf-8")
    if len(list(ws.iterdir())) < 2:
        pytest.skip("case-insensitive filesystem: the two names cannot coexist")
    verdict, hard, _ = gate(orchestrator, ws)
    assert verdict == {"release_authorization": "HARD_FAIL"} and hard == 1
