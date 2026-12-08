"""P0-B: RSS provenance is captured in the PRIMARY ingestor from the feed body that was actually downloaded - not only by the optional supplementary
collector - using the same reviewed builder, the response time of the download and the reviewed trust registry."""
from __future__ import annotations

import hashlib
import json
import sys
import time
import types
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT, ROOT / "scripts"):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import bounded_rss_fetch as brf
import true_intel_ingestor as ing
from p0_r35_feed_prewrite_guard import select_publishable

FIELDS = ("source_url", "source_name", "retrieval_timestamp", "publication_timestamp", "content_hash", "trust_score", "evidence_count")
RETRIEVED = "2026-12-07T05:00:00Z"
FEEDS = {
    "https://krebsonsecurity.com/feed/": "krebsonsecurity.com",
    "https://www.cisa.gov/cybersecurity-advisories/all.xml": "cisa.gov",
    "https://unknown-blog.example/feed": "unknown-blog.example",
}


def entry(host, n, published="Mon, 07 Dec 2026 04:30:00 GMT", parsed=(2026, 12, 7, 4, 30, 0, 0, 341, 0), **kw):
    base = dict(title=f"Critical remote code execution flaw CVE-2026-1{n:04d} exploited in the wild",
                link=f"https://{host}/post/{n}", summary=f"<p>Attackers actively exploit a remote code execution flaw ({n}) in a widely used product.</p>",
                published=published, published_parsed=time.struct_time(parsed) if parsed else None)
    base.update(kw)
    return SimpleNamespace(**base)


@pytest.fixture()
def run_rss(monkeypatch):
    """ingest_rss_feeds over canned feed bodies: ``bodies`` maps feed url -> (entries, retrieved_at)."""
    def run(bodies, **fetch_kw):
        fake = types.ModuleType("feedparser")
        fake.parse = lambda *a, **k: None                       # never called: parse_downloaded_feed is replaced below
        monkeypatch.setitem(sys.modules, "feedparser", fake)
        monkeypatch.setitem(sys.modules, "config", SimpleNamespace(RSS_FEEDS=list(bodies)))          # the real config exits without the unrelated JWT secret
        parsed = {u: SimpleNamespace(entries=list(es), bozo=False) for u, (es, _t) in bodies.items()}
        monkeypatch.setattr(brf, "iter_fetches", lambda urls: (brf.FetchResult(u, b"<rss/>", {}, **({"retrieved_at": bodies[u][1]} | fetch_kw)) for u in urls))
        monkeypatch.setattr(brf, "parse_downloaded_feed", lambda result, parser: parsed[result.url])
        state = ing.FeedState()
        state._state = {"sources": {}}
        return ing.ingest_rss_feeds(state)
    return run


def by_link(items):
    return {i["source_url"]: i for i in items}


def test_entries_carry_complete_source_native_evidence_from_the_downloaded_body(run_rss):
    k = entry("krebsonsecurity.com", 1)
    items = run_rss({"https://krebsonsecurity.com/feed/": ([k], RETRIEVED)})
    assert len(items) == 1 and ing.RSS_EVIDENCE_STATS == {"records": 1, "captured": 1, "unattested": 0}
    it = items[0]
    assert all(it.get(f) not in (None, "", 0) for f in FIELDS), it
    assert it["source_name"] == "krebsonsecurity.com" and it["retrieval_timestamp"] == RETRIEVED and it["publication_timestamp"] == "2026-12-07T04:30:00Z"
    expect = hashlib.sha256(json.dumps({"title": k.title, "summary": k.summary, "content": "", "link": k.link}, ensure_ascii=False, sort_keys=True,
                                       separators=(",", ":")).encode()).hexdigest()
    assert it["content_hash"] == expect, "digest of the RAW observed entry fields (untruncated summary, HTML intact), not of the cleaned description"
    assert it["retrieval_timestamp"] != it["publication_timestamp"] and it["processed_at"] not in (it["retrieval_timestamp"], it["publication_timestamp"])
    assert it["published_at"].startswith("2026-12-07T04:30:00"), "the existing source-date field is untouched"


def test_the_real_prewrite_guard_accepts_an_evidenced_entry_and_withholds_the_same_entry_without_evidence(run_rss):
    items = run_rss({"https://krebsonsecurity.com/feed/": ([entry("krebsonsecurity.com", 1)], RETRIEVED)})
    eligible, held = select_publishable(items)
    assert len(eligible) == 1 and held == []
    bare = run_rss({"https://krebsonsecurity.com/feed/": ([entry("krebsonsecurity.com", 1)], "")})
    eligible, held = select_publishable(bare)
    assert eligible == [] and held[0]["reason_code"] == "PREWRITE_DENIED" and "'M3': 1" in held[0]["reason"]


def test_without_a_retrieval_instant_nothing_is_attested_and_no_time_is_borrowed(run_rss):
    items = run_rss({"https://krebsonsecurity.com/feed/": ([entry("krebsonsecurity.com", 1)], "")})
    assert ing.RSS_EVIDENCE_STATS == {"records": 1, "captured": 0, "unattested": 1}
    assert not any(k in items[0] for k in ("retrieval_timestamp", "content_hash", "evidence_count", "source_name"))


def test_unknown_feed_host_gets_everything_attestable_but_never_an_invented_trust_score(run_rss):
    items = run_rss({"https://unknown-blog.example/feed": ([entry("unknown-blog.example", 2)], RETRIEVED)})
    it = items[0]
    assert it["content_hash"] and it["retrieval_timestamp"] == RETRIEVED and "trust_score" not in it
    assert select_publishable(items)[0] == [], "stays withheld by the unchanged guard until the registry reviews that host"


@pytest.mark.parametrize("published,parsed", [("Mon, 07 Dec 2026 04:30:00", (2026, 12, 7, 4, 30, 0, 0, 341, 0)),      # zone-less: UTC would be assumed
                                              ("", None)])
def test_a_publication_time_that_cannot_be_attested_leaves_the_field_absent(run_rss, published, parsed):
    items = run_rss({"https://krebsonsecurity.com/feed/": ([entry("krebsonsecurity.com", 3, published=published, parsed=parsed)], RETRIEVED)})
    assert items and "publication_timestamp" not in items[0] and items[0]["content_hash"], "partial evidence is kept, the missing field is not guessed"
    assert select_publishable(items)[0] == []


def test_disagreeing_publication_claims_are_not_merged(run_rss):
    e = entry("krebsonsecurity.com", 4, published="Mon, 07 Dec 2026 04:30:00 GMT", parsed=(2026, 12, 7, 6, 30, 0, 0, 341, 0))   # parsed field says 06:30
    items = run_rss({"https://krebsonsecurity.com/feed/": ([e], RETRIEVED)})
    assert ing.RSS_EVIDENCE_STATS["unattested"] == 1 and "content_hash" not in items[0]


def test_each_feed_is_attested_with_its_own_retrieval_instant_and_source(run_rss):
    bodies = {u: ([entry(h, i + 1)], f"2026-12-07T05:0{i}:00Z") for i, (u, h) in enumerate(FEEDS.items())}
    items = by_link(run_rss(bodies))
    assert items["https://krebsonsecurity.com/post/1"]["retrieval_timestamp"] == "2026-12-07T05:00:00Z"
    assert items["https://cisa.gov/post/2"]["retrieval_timestamp"] == "2026-12-07T05:01:00Z" and items["https://cisa.gov/post/2"]["source_name"] == "cisa.gov"
    assert items["https://unknown-blog.example/post/3"]["retrieval_timestamp"] == "2026-12-07T05:02:00Z"
    assert ing.RSS_EVIDENCE_STATS == {"records": 3, "captured": 3, "unattested": 0}


def test_atom_content_is_part_of_the_observed_fields(run_rss):
    e = entry("krebsonsecurity.com", 5, content=[{"value": "full article body"}])
    with_content = run_rss({"https://krebsonsecurity.com/feed/": ([e], RETRIEVED)})[0]
    without = run_rss({"https://krebsonsecurity.com/feed/": ([entry("krebsonsecurity.com", 5)], RETRIEVED)})[0]
    assert with_content["content_hash"] != without["content_hash"]


# ------------------------------------------------------------------------------------------------------------------------ the fetch boundary
def test_fetch_result_defaults_keep_every_existing_caller_valid():
    r = brf.FetchResult("https://x/feed", reason="HTTP_503")
    assert r.retrieved_at == "" and r.body == b"" and r.reason == "HTTP_503"
    assert brf.FetchResult("u", b"b", {"h": "v"}).retrieved_at == ""


def test_fetch_one_stamps_the_instant_the_body_was_received(monkeypatch):
    class Resp:
        headers = {"Content-Length": "5", "Content-Type": "application/rss+xml"}

        def read(self, n): return b"<rss>"[:n]
        def geturl(self): return "https://krebsonsecurity.com/feed/"
        def __enter__(self): return self
        def __exit__(self, *a): return False
    monkeypatch.setattr(brf, "safe_urlopen", lambda req, timeout: Resp())
    before = datetime.now(timezone.utc).replace(microsecond=0)
    res = brf.fetch_one("https://krebsonsecurity.com/feed/")
    after = datetime.now(timezone.utc)
    stamp = datetime.strptime(res.retrieved_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    assert res.reason == "OK" and before <= stamp <= after
    monkeypatch.setattr(brf, "safe_urlopen", lambda req, timeout: (_ for _ in ()).throw(TimeoutError()))
    assert brf.fetch_one("https://krebsonsecurity.com/feed/").retrieved_at == "", "a failed download carries no retrieval evidence"
