"""Collected advisories must reach api/feed.json, and only the ones the existing publication gates allow."""
from __future__ import annotations

import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(REPO), str(REPO / "scripts")]
import merge_ingest_generation as M  # noqa: E402
from ops.portable_pipeline.state import StateStore  # noqa: E402

NOW = datetime.now(timezone.utc).replace(microsecond=0)


def stamp(hours: float) -> str:
    return (NOW - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%SZ")


def row(n: int, hours: float = 5, **extra) -> dict:
    cve = f"CVE-2026-{20000 + n}"
    return {"id": f"intel--{n:024x}", "stix_id": f"intel--{n:024x}", "title": f"Vendor {n} product {n} flaw {cve}", "description": f"Report {n} on {cve}",
            "severity": "HIGH", "risk_score": 6.0, "source": "SecurityAffairs", "feed_source": "SecurityAffairs", "source_name": "securityaffairs.com",
            "source_url": f"https://site{n}.example/report", "cve_id": cve, "cve_ids": [cve], "tlp": "TLP:CLEAR",
            "published_at": stamp(hours), "timestamp": stamp(hours), "publication_timestamp": stamp(hours), "processed_at": stamp(hours - 1),
            "retrieval_timestamp": stamp(hours - 1), "content_hash": hashlib.sha256(str(n).encode()).hexdigest(), "trust_score": 6.0,
            "evidence_count": 1, "evidence_basis": ["captured_rss_entry"], **extra}


def kev(n: int) -> dict:
    return {**row(n, 400), "id": f"kev--cve-2026-{20000 + n}", "stix_id": None, "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"}


@pytest.fixture()
def host(tmp_path):
    repo, state = tmp_path / "repo", tmp_path / "state"
    (repo / "api").mkdir(parents=True)
    for name in ("scripts", "ops", "agent", "data"):
        (repo / name).symlink_to(REPO / name)

    def setup(feed, collected):
        (repo / "api" / "feed.json").write_text(json.dumps(feed))
        ws = tmp_path / "ws" / "data" / "stix"
        ws.mkdir(parents=True, exist_ok=True)
        (ws / "feed_manifest.json").write_text(json.dumps(collected))
        StateStore(state / "state").commit(tmp_path / "ws", 7, "20261226T0800IST")
        return repo, state
    return setup


def run(capsys, *args):
    code = M.main([str(a) for a in args])
    return code, json.loads(capsys.readouterr().out)


def test_new_rows_are_added_and_nothing_is_lost(host, tmp_path, capsys):
    feed = [kev(1), kev(2), row(3, 450)]
    repo, state = host(feed, [row(3, 450), row(4), row(5, title="CVE-2026-20005"), row(6, 24 * 60), row(7, tlp="TLP:AMBER"), row(8, source_name=""),
                              row(9, cve_id="CVE-2026-20001", cve_ids=["CVE-2026-20001"])])
    path = repo / "api" / "feed.json"
    before = path.read_bytes()
    code, r = run(capsys, "preview", "--repo", repo, "--state-dir", state)
    assert (code, r["added"], r["already_published"], r["too_old"], r["held"], r["title_only"], r["duplicates"]) == (0, 1, 1, 1, 2, 1, 1)
    assert path.read_bytes() == before and not r["written"]
    code, r = run(capsys, "apply", "--repo", repo, "--state-dir", state, "--backup-dir", tmp_path / "b")
    after = json.loads(path.read_text())
    assert code == 0 and r["written"] and Path(r["backup"]).read_bytes() == before
    assert [i["id"] for i in after][0] == row(4)["id"] and {i["id"] for i in feed} < {i["id"] for i in after} and len(after) == 4
    code, r = run(capsys, "apply", "--repo", repo, "--state-dir", state, "--backup-dir", tmp_path / "b")
    assert (code, r["added"], r["written"]) == (0, 0, False)                      # repeating it changes nothing


def test_cap_keeps_every_cisa_row_and_the_newest_others(monkeypatch):
    monkeypatch.setattr(M, "CAP", 4)
    out, r = M.merge([kev(1), kev(2), row(3, 450)], [row(4, 5), row(5, 6), row(6, 7)], NOW, REPO)
    assert {i["id"] for i in out} == {kev(1)["id"], kev(2)["id"], row(4)["id"], row(5)["id"]} and (r["added"], r["replaced"]) == (2, 1)


def test_missing_trust_is_filled_only_from_the_registry_and_only_on_captured_rows():
    def bare(n, **extra):
        item = row(n, content_hash_scope="rss_entry_fields_sha256", **extra)
        del item["trust_score"]
        return item
    rows = [bare(1), bare(2, source_name="unknown.example"), bare(3, content_hash=""), row(4, trust_score=1.0)]
    assert M.restore_trust(rows, REPO) == 1
    assert rows[0]["trust_score"] == 6.04 and "trust_score" not in rows[1] and "trust_score" not in rows[2] and rows[3]["trust_score"] == 1.0
    with pytest.raises(M.Refused):
        M.restore_trust(rows, REPO / "tests")


def test_collector_names_become_public_names_and_one_cve_is_listed_once():
    def api(n, host, **extra):
        item = row(n, source_name=host, cves=["CVE-2026-29999"], title=f"Library {n} path traversal", evidence_basis=["captured_x_api"], **extra)
        return {k: v for k, v in item.items() if k not in ("source", "cve_id", "cve_ids")}
    out, r = M.merge([kev(1), kev(2), row(3)], [api(11, "nvd.nist.gov", hours=1), api(12, "github.com")], NOW, REPO)
    new = [i for i in out if i["cve_id"] == "CVE-2026-29999"]
    assert [(i["source"], i["cve_ids"]) for i in new] == [("github.com", ["CVE-2026-29999"])] and (r["added"], r["duplicates"]) == (1, 1)


def test_one_large_source_cannot_flood_the_feed():
    nvd = [row(1000 + n, source_url=f"https://nvd.nist.gov/vuln/detail/CVE-2026-{21000 + n}", source_name="nvd.nist.gov") for n in range(400)]
    out, r = M.merge([row(n, 450) for n in range(100)], nvd + [row(500 + n) for n in range(20)], NOW, REPO)
    share = sum("nvd.nist.gov" in i["source_url"] for i in out) / len(out)
    assert 0.4 < share <= 0.45 and r["not_selected"] == 400 - (r["added"] - 20) and r["replaced"] == 0


def test_new_rows_enter_a_full_feed_of_recent_rows_and_repeating_is_stable(monkeypatch):
    monkeypatch.setattr(M, "CAP", 20)
    full = [row(n, 24 + n) for n in range(20)]
    new = [row(100, 1), row(101, 2), row(102, 300)]
    out, r = M.merge(full, new, NOW, REPO)
    assert {row(100)["id"], row(101)["id"]} < {i["id"] for i in out} and row(102)["id"] not in {i["id"] for i in out}
    assert (len(out), r["added"], r["replaced"], r["not_selected"]) == (20, 2, 2, 1)
    again, r = M.merge(out, new + full, NOW, REPO)
    assert r["added"] == 0 and [i["id"] for i in again] == [i["id"] for i in out]


def test_the_sealed_collector_folder_includes_the_trust_registry(tmp_path):
    """Root cause of the empty feed: without the registry every captured record was stored without trust_score."""
    from ops.portable_pipeline import workspace
    workspace.prepare(REPO, "HEAD", tmp_path / "ws")
    assert (tmp_path / "ws" / "data" / "quality" / "source_trust_scores.json").is_file() and workspace.verify(tmp_path / "ws")["ok"]


@pytest.mark.parametrize("damage", ["hold", "changed", "empty", "raced", "no-state"])
def test_refuses_without_writing(host, tmp_path, capsys, monkeypatch, damage):
    repo, state = host([kev(1), kev(2), row(3)], [row(4)])
    path = repo / "api" / "feed.json"
    if damage == "hold":
        (state / "HOLD.json").write_text("{}")
    elif damage == "changed":
        next(state.glob("state/generations/*/data/stix/feed_manifest.json")).write_text(json.dumps([row(5)]))
    elif damage == "empty":
        path.write_text("[]")
    elif damage == "no-state":
        (state / "state" / "current.json").unlink()
    else:
        real = M.merge
        monkeypatch.setattr(M, "merge", lambda *a: (real(*a), path.write_text(json.dumps([kev(1)])))[0])
    code, r = run(capsys, "apply", "--repo", repo, "--state-dir", state, "--backup-dir", tmp_path / "b")
    assert code == 4 and r["refused"] and not r["written"] and row(4)["id"] not in path.read_text()


def test_age_ignores_cisa_rows_and_the_publish_stamp(host, capsys):
    fresh_kev = {**kev(1), "retrieval_timestamp": stamp(1)}
    repo, _ = host([fresh_kev, row(2, 450)], [row(4)])
    assert run(capsys, "age", "--repo", repo)[0] == 5
    repo, _ = host([row(2, 5)], [row(4)])
    assert run(capsys, "age", "--repo", repo)[0] == 0


def test_a_collected_article_reaches_the_public_feed(host, tmp_path, capsys, monkeypatch):
    """The real RSS collector, the real state store, this merge and the publisher's real boundary. Only the download is replaced."""
    pytest.importorskip("feedparser")
    import bounded_rss_fetch
    import true_intel_ingestor as ing
    from p0_r44_publication_boundary import finalize_public_feed
    url = "https://securityaffairs.com/feed"
    body = (f"<rss version='2.0'><channel><title>s</title><item><title>Attackers exploit flaw in Example Gateway CVE-2026-31337</title>"
            f"<link>https://securityaffairs.com/1/example.html</link><description>Example Gateway flaw CVE-2026-31337 is under attack.</description>"
            f"<pubDate>{format_datetime(NOW - timedelta(hours=3))}</pubDate></item></channel></rss>").encode()
    fetched = bounded_rss_fetch.FetchResult(**{k: v for k, v in dict(url=url, reason="OK", body=body, content=body, headers={}, status=200,
                                                                      retrieved_at=stamp(0)).items() if k in bounded_rss_fetch.FetchResult.__dataclass_fields__})
    monkeypatch.setattr(bounded_rss_fetch, "iter_fetches", lambda urls: iter([fetched]))
    monkeypatch.setitem(sys.modules, "config", type(sys)("config"))
    sys.modules["config"].RSS_FEEDS = [url]
    items = ing.ingest_rss_feeds(ing.FeedState(tmp_path / "cursor.json"))
    assert len(items) == 1
    repo, state = host([kev(1), kev(2), row(3, 450)], items)
    code, r = run(capsys, "apply", "--repo", repo, "--state-dir", state, "--backup-dir", tmp_path / "b")
    assert (code, r["added"]) == (0, 1), r
    finalize_public_feed(repo)
    assert "Example Gateway" in (repo / "api" / "feed.json").read_text()


def test_scripts_pin_the_committed_files_and_the_preview_never_applies():
    import re
    for script, count in (("Invoke-FeedMergePreview.ps1", 3), ("Install-FeedMerge.ps1", 10)):
        text = (REPO / "ops" / "local_publisher" / script).read_text(encoding="utf-8")
        pins = re.findall(r'"([a-z0-9_/-]+\.(?:py|json))": "([0-9a-f]{40})"', text)
        assert len(pins) == count
        for name, want in pins:
            body = (REPO / name).read_bytes()
            assert hashlib.sha1(b"blob %d" % len(body) + bytes(1) + body).hexdigest() == want, name
        assert "$Tool apply" not in text


@pytest.fixture()
def publisher(host, tmp_path, monkeypatch):
    sys.path.insert(0, str(REPO / "ops" / "local_publisher"))
    import feed_merge_step
    monkeypatch.setattr(feed_merge_step, "HOME", REPO)
    monkeypatch.setattr("official_scores.refresh", lambda *a, **k: {})            # no network in tests
    repo, state = host([kev(1), kev(2), row(3, 450)], [row(4)])
    ops = tmp_path / "ops"
    (ops / "state").mkdir(parents=True)

    def go(hours, green=None):
        if green is not None:
            (ops / "state" / "last_green.json").write_text(json.dumps({"uploaded_at_utc": (NOW + timedelta(hours=green)).isoformat()}))
        return feed_merge_step.step(repo, state, ops, NOW + timedelta(hours=hours)), {i["id"] for i in json.loads((repo / "api" / "feed.json").read_text())}
    return go


def test_a_published_merge_is_settled_and_repeated_runs_change_nothing(publisher):
    r, ids = publisher(0)
    assert (r["added"], r["stale"]) == (1, False) and row(4)["id"] in ids
    for hours in range(1, 6):
        r, ids = publisher(hours, green=0.5)
        assert (r["added"], "paused" in r) == (0, False) and row(4)["id"] in ids


def test_a_merge_that_never_gets_published_is_undone_then_tried_again_later(publisher):
    publisher(0, green=-1)
    for hours in (1, 2):
        assert "paused" not in publisher(hours)[0]
    r, ids = publisher(3)
    assert r["paused"] and r["stale"] and row(4)["id"] not in ids and row(3)["id"] in ids
    assert publisher(8)[0]["paused"]
    r, ids = publisher(9.5)
    assert r["added"] == 1 and row(4)["id"] in ids


def test_the_step_never_stops_the_publisher(tmp_path, capsys):
    import feed_merge_step
    (tmp_path / "state").mkdir()
    assert feed_merge_step.main(["step", "--repo", str(tmp_path), "--state-dir", str(tmp_path), "--ops", str(tmp_path)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["stale"] is True and out["refused"]


@pytest.mark.parametrize("ending", ["\n", "\r\n", "  \r\n"])
def test_the_installer_finds_its_two_places_whatever_the_line_endings(ending):
    """The live publisher mixes line endings; matching exact text blocked the first install."""
    import re
    text = (REPO / "ops" / "local_publisher" / "Install-FeedMerge.ps1").read_text(encoding="utf-8")
    first, second = (re.search(rf"(?m)^\$Anchor{n} = '(.*)'$", text)[1].replace("(?<nl>", "(?P<nl>") for n in (1, 2))
    script = "    if ($x) {\r\n        exit 0\r\n    }\r\n    # C. Generate manifests and more" + ending + "    exit 2 }\n    exit 0" + ending + "}" + ending + "catch {\n"
    assert len(re.findall(first, script)) == len(re.findall(second, script)) == 1


def test_rows_with_analysis_are_never_pushed_out_by_rows_without(host, tmp_path, capsys):
    detailed = [row(n, 450, report_url=f"https://intel.example/reports/{n}.html") for n in range(1, 21)]
    repo, state = host([kev(900)] + detailed + [row(n, 400) for n in range(21, 500)], [row(n) for n in range(1000, 1300)])
    code, r = run(capsys, "apply", "--repo", repo, "--state-dir", state, "--backup-dir", tmp_path / "b")
    ids = {i["id"] for i in json.loads((repo / "api" / "feed.json").read_text())}
    assert code == 0 and r["added"] == r["replaced"] == 300 and len(ids) == 500 and {i["id"] for i in detailed} | {kev(900)["id"]} <= ids


def test_rows_with_analysis_give_way_to_newer_ones_with_analysis():
    rows = [row(n, 10 + n, iocs=[{"value": "x"}]) for n in range(520)]
    out = M.select([kev(900)] + rows[20:], rows[:20], REPO, NOW)
    assert [i["id"] for i in out if not i["id"].startswith("kev--")] == [i["id"] for i in rows[:499]]


def test_rows_pushed_out_earlier_come_back_once_and_replace_a_newer_row_on_the_same_cve(host, tmp_path, capsys):
    gone, plain, bad = row(1, 450, iocs=[{"value": "x"}]), row(2, 450), row(3, 450, iocs=[{"value": "x"}], tlp="TLP:AMBER")
    repo, state = host([kev(900), row(50, cve_id="CVE-2026-20001", cve_ids=["CVE-2026-20001"], title="Another report CVE-2026-20001"), row(51)], [row(52)])
    saved = tmp_path / "saved.json"
    saved.write_text(json.dumps([kev(901), gone, plain, bad]))
    args = ("apply", "--repo", repo, "--state-dir", state, "--backup-dir", tmp_path / "b", "--earlier", saved, saved)
    code, r = run(capsys, *args)
    assert (code, r["returned"], r["added"], r["replaced"]) == (0, 1, 1, 1)
    assert {i["id"] for i in json.loads((repo / "api" / "feed.json").read_text())} == {kev(900)["id"], gone["id"], row(51)["id"], row(52)["id"]}
    code, r = run(capsys, *args)
    assert (code, r["returned"], r["added"], r["written"]) == (0, 0, 0, False)


def test_the_step_reads_the_feed_saved_by_the_installer(publisher, tmp_path):
    saved = tmp_path / "ops" / "backups" / "feed-merge" / "install-20261226-104310"
    saved.mkdir(parents=True)
    (saved / "feed.json").write_text(json.dumps([row(70, 450, pdf_url="/reports/pdf/x.pdf")]))
    r, ids = publisher(0)
    assert r["returned"] == 1 and row(70)["id"] in ids


def test_rows_whose_critical_claim_the_publisher_lowers_do_not_swap_places_on_every_run():
    """Live on 26 December: each run brought in 46 critical NVD rows, published them as high, and dropped them for the next ones."""
    from p0_r44_publication_boundary import enforce_public_risk_truth

    def nvd(n, hours, severity, risk):
        return row(n, hours, severity=severity, risk_score=risk, source_name="nvd.nist.gov", source_url=f"https://nvd.nist.gov/vuln/detail/CVE-2026-{20000 + n}")
    pool = [nvd(n, 100 + n / 10, "CRITICAL", 9.8) for n in range(1, 300)] + [nvd(n, 5 + n / 100, "HIGH", 8.1) for n in range(300, 500)] + [row(n, 60) for n in range(500, 900)]
    feed = [kev(990)]
    for run_no in range(3):
        out, r = M.merge(feed, json.loads(json.dumps(pool)), NOW, REPO)
        assert {nvd(n, 0, "HIGH", 0)["id"] for n in range(300, 500)} <= {i["id"] for i in out}          # the newest are in
        if run_no:
            assert (r["added"], r["replaced"]) == (0, 0)
        feed = json.loads(json.dumps(enforce_public_risk_truth(out)[0]))


@pytest.mark.parametrize("text,value,named", [
    ("the name is passed to url.Parse and ignored", "url.parse", False),                 # code
    ("Rocket.Chat through 9.0.1", "rocket.chat", False),                                 # a product
    ("no mention at all", "github.blog", False),
    ("fake update domain evil-cdn[.]com, seen today", "evil-cdn.com", True),
    ("loader from hxxps://evil.example/a.bin", "https://evil.example/a.bin", True),
    ("it calls notevil[.]com", "evil.com", False),
    ("payload SHA-256 " + "ab" * 32 + ".", "ab" * 32, True),
    ("payload SHA-256 " + "ab" * 32, "ab" * 16, False),
    ("fixed in commit " + "ab" * 20, "ab" * 20, False),                                  # source code, not malware
    ("dropper SHA-1: " + "ab" * 20, "ab" * 20, True),
])
def test_only_values_the_source_gives_as_indicators_count(text, value, named):
    assert M.is_named(value, row(1, description=text)) is named


def test_false_indicators_and_what_was_built_on_them_leave_the_feed_once(host, tmp_path, capsys):
    own = row(1, 450)["content_hash"]
    claim = "Low severity. 2 indicators detected - upgrade to Pro for full IOC access. AI confidence: LOW."
    bad = row(1, 450, iocs=[{"type": "sha256", "value": own, "confidence": "90%"}, "url.parse"], ioc_count=2, indicator_count=2, iocs_by_type={"sha256": [own]}, ioc_confidence=95.0,
              ioc_paywall={"message": "2 IOC(s) at 95.0% confidence"}, apex_ai_summary=claim, apex={"ai_summary": claim, "priority": "P4"}, confidence=0.2, confidence_score_v2=9,
              confidence_label="LOW_CONFIDENCE", confidence_rationale="old", confidence_factors=[{"factor": "iocs_2to4", "weight": 4}, {"factor": "cve_referenced", "weight": 5}])
    good = row(2, 450, description="Beacons to evil[.]com", iocs=[{"type": "domain", "value": "evil.com"}], ioc_count=1, ioc_types=["domain"])
    repo, state = host([kev(900), bad, good], [row(1)])
    args = ("apply", "--repo", repo, "--state-dir", state, "--backup-dir", tmp_path / "b")
    code, r = run(capsys, *args)
    assert (code, r["added"], r["indicators_corrected"], r["written"]) == (0, 0, 1, True)
    rows = {i["id"]: i for i in json.loads((repo / "api" / "feed.json").read_text())}
    now = rows[bad["id"]]
    assert (now["iocs"], now["ioc_count"], now["content_hash"], now["confidence"]) == ([], 0, own, 0.2) and not set(M.INDICATOR_CLAIMS) & set(now)
    assert now["apex_ai_summary"] == now["apex"]["ai_summary"] == "Low severity. AI confidence: LOW."
    assert (now["confidence_score_v2"], now["confidence_label"], len(now["confidence_factors"])) == (5, "LOW_CONFIDENCE", 1)
    assert rows[good["id"]] == good
    high = M.true_indicators({**bad, "severity": "CRITICAL", "sla_priority": "P0", "confidence_label": "HIGH_CONFIDENCE", "confidence_score_v2": 37})
    assert (high["confidence_label"], high["sla_priority"]) == ("MEDIUM_CONFIDENCE", "P1") and "confirmed" not in high["recommended_sla_action"]
    code, r = run(capsys, *args)
    assert (r["indicators_corrected"], r["written"]) == (0, False)
