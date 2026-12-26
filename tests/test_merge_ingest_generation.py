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
            "source_url": f"https://securityaffairs.com/{n}/report", "cve_id": cve, "cve_ids": [cve], "tlp": "TLP:CLEAR",
            "published_at": stamp(hours), "timestamp": stamp(hours), "publication_timestamp": stamp(hours), "processed_at": stamp(hours - 1),
            "retrieval_timestamp": stamp(hours - 1), "content_hash": hashlib.sha256(str(n).encode()).hexdigest(), "trust_score": 6.0,
            "evidence_count": 1, "evidence_basis": ["captured_rss_entry"], **extra}


def kev(n: int) -> dict:
    return {**row(n, 400), "id": f"kev--cve-2026-{20000 + n}", "stix_id": None, "source_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"}


@pytest.fixture()
def host(tmp_path):
    repo, state = tmp_path / "repo", tmp_path / "state"
    (repo / "api").mkdir(parents=True)
    (repo / "scripts").symlink_to(REPO / "scripts")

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
    out, r = M.merge([kev(1), kev(2), row(3, 300)], [row(4, 5), row(5, 6), row(6, 7)], NOW)
    assert {i["id"] for i in out} == {kev(1)["id"], kev(2)["id"], row(4)["id"], row(5)["id"]} and (r["added"], r["dropped_over_cap"]) == (2, 2)


@pytest.mark.parametrize("damage", ["hold", "changed", "empty", "raced", "no-state"])
def test_refuses_without_writing(host, tmp_path, capsys, monkeypatch, damage):
    repo, state = host([kev(1)], [row(4)])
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
        monkeypatch.setattr(M, "merge", lambda *a: (real(*a), path.write_text(json.dumps([kev(1), kev(2)])))[0])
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
    repo, state = host([row(3, 450)], items)
    code, r = run(capsys, "apply", "--repo", repo, "--state-dir", state, "--backup-dir", tmp_path / "b")
    assert (code, r["added"]) == (0, 1), r
    finalize_public_feed(repo)
    assert "Example Gateway" in (repo / "api" / "feed.json").read_text()


def test_preview_script_pins_the_committed_tool_and_only_previews():
    text = (REPO / "ops" / "local_publisher" / "Invoke-FeedMergePreview.ps1").read_text(encoding="utf-8")
    tool = (REPO / "scripts" / "merge_ingest_generation.py").read_bytes()
    assert hashlib.sha1(b"blob %d\0" % len(tool) + tool).hexdigest() in text
    assert "$Tool preview" in text and "$Tool apply" not in text
