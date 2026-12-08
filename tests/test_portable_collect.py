"""Offline tests: collection stage (source failure, timeout isolation, no-new / stale intelligence, NVD admission shaping + drain)."""
import json
import random
import time
from datetime import datetime, timedelta, timezone

import pytest

from tests.pp_support import FakeNvd, FakeTime, NOW, hourly_cves, make_mini_repo
from portable_pipeline import collect, diversity, nvd_recovery as nr


@pytest.fixture()
def env(tmp_path):
    repo = make_mini_repo(tmp_path / "repo")
    return repo, nr.load_ingestor(repo), tmp_path / "state"


def items(ing, tag, domains, per=2, hours_ago=1):
    """Items shaped exactly like the ingestor's own normalization, published recently from distinct domains."""
    out = []
    for d in domains:
        for k in range(per):
            out.append(ing._normalize_item(source_key=tag, title=f"{tag} {d} {k}", source_url=f"https://{d}/{tag}/{k}",
                                           published_at=(NOW - timedelta(hours=hours_ago, minutes=k)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                           severity="HIGH", threat_type="Advisory"))
    return out


def good(ing, tag, domains, **kw):
    return lambda fs: items(ing, tag, domains, **kw)


def run(env, collectors, **cfg):
    repo, ing, state = env
    ft = FakeTime()
    base = dict(nvd_enabled=False, per_source_timeout_s=5, stage_timeout_s=60, epss_enrichment=False, min_healthy_sources=3,
                sources=tuple(collectors))
    base.update(cfg)
    ev = collect.run_collection(repo, state, collect.CollectConfig.from_dict(base), collectors=collectors, ingestor=ing,
                                clock=ft.clock, sleep=ft.sleep, monotonic=ft.mono)
    return ev


def twelve(ing):
    doms = [f"site{i}.example" for i in range(12)]
    return {"a": good(ing, "a", doms[0:3]), "b": good(ing, "b", doms[3:6]), "c": good(ing, "c", doms[6:9]), "d": good(ing, "d", doms[9:12])}


def test_healthy_run_with_diverse_sources_is_not_blocked(env):
    ev = run(env, twelve(env[1]))
    assert ev["status"] == "HEALTHY" and ev["reasons"] == [] and ev["manifest_added"] == 24
    assert sorted(ev["healthy_sources"]) == ["a", "b", "c", "d"] and ev["diversity"]["status"] in ("PASS", "WARN")


def test_source_failure_is_isolated_and_its_cursor_is_not_advanced(env):
    repo, ing, _ = env
    c = twelve(ing)

    def boom(fs):
        fs.update_last_seen("boom_src", datetime(2026, 12, 7, tzinfo=timezone.utc))      # mutates its PRIVATE snapshot then raises
        raise RuntimeError("upstream exploded")
    c["e"] = boom
    ev = run(env, c)
    assert ev["sources"]["e"]["status"] == "error" and ev["sources"]["e"]["healthy"] is False
    assert ev["status"] == "HEALTHY"                                       # 4 healthy >= 3: one failure must not stop the cycle
    fs = json.loads((repo / "data/cache/feed_state.json").read_text())
    assert "boom_src" not in fs["sources"] and fs["sources"]["e"]["last_reason_code"] == "UNEXPECTED_ERROR"


def test_hung_source_times_out_and_cannot_corrupt_state_later(env):
    repo, ing, _ = env
    c = twelve(ing)

    def hang(fs):
        time.sleep(0.8)
        fs.update_last_seen("late_src", datetime(2026, 12, 7, tzinfo=timezone.utc))
        return items(ing, "hang", ["late.example"])
    c["h"] = hang
    t0 = time.monotonic()
    ev = run(env, c, per_source_timeout_s=0.2)
    assert time.monotonic() - t0 < 0.7                                      # the stage did not wait for the hung source
    assert ev["sources"]["h"]["status"] == "timeout" and ev["sources"]["h"]["reason_code"] == "TIMEOUT"
    time.sleep(1.0)                                                         # let the abandoned thread finish
    assert "late_src" not in json.loads((repo / "data/cache/feed_state.json").read_text())["sources"]
    assert all("late.example" not in (i.get("source_url") or "") for i in ing._load_manifest())


def test_all_sources_failing_blocks_with_zero_healthy_sources(env):
    ing = env[1]
    def fail(fs): raise RuntimeError("down")
    ev = run(env, {"a": fail, "b": fail, "c": fail})
    assert ev["status"] == "BLOCKED" and ev["healthy_sources"] == []
    assert any("0 healthy source" in r for r in ev["reasons"])


def test_no_new_intelligence_is_blocked_not_restamped(env):
    ing = env[1]
    c = twelve(ing)
    first = run(env, c)
    assert first["status"] == "HEALTHY"
    second = run(env, c)                                                    # identical content: dedup absorbs it all
    assert second["manifest_added"] == 0 and second["status"] == "BLOCKED"
    assert any(r.startswith("NO_NEW_INTELLIGENCE") for r in second["reasons"])
    third = run(env, c, allow_no_new=True)
    assert not any(r.startswith("NO_NEW_INTELLIGENCE") for r in third["reasons"])


def test_empty_but_healthy_sources_are_zero_output_and_still_blocked_for_staleness(env):
    ev = run(env, {"a": lambda fs: [], "b": lambda fs: [], "c": lambda fs: []})
    assert [ev["sources"][k]["reason_code"] for k in "abc"] == ["ZERO_OUTPUT"] * 3
    assert ev["status"] == "BLOCKED" and any("NO_NEW_INTELLIGENCE" in r for r in ev["reasons"])


def test_required_source_must_be_healthy(env):
    ing = env[1]
    c = twelve(ing)
    c["e"] = lambda fs: (_ for _ in ()).throw(RuntimeError("x"))
    ev = run(env, c, required_sources=("e",))
    assert ev["status"] == "BLOCKED" and any("required source e" in r for r in ev["reasons"])


def test_concentrated_feed_fails_diversity_gate(env):
    ing = env[1]
    ev = run(env, {"a": good(ing, "a", ["only.example"], per=30), "b": good(ing, "b", ["two.example"], per=1),
                   "c": good(ing, "c", ["three.example"], per=1)})
    assert ev["status"] == "BLOCKED" and any(r.startswith("source diversity") for r in ev["reasons"])


def nvd_cfg(**kw):
    base = dict(window_hours=6, request_interval_s=0, keyed_request_interval_s=0, retry_backoff_base_s=0, retry_backoff_cap_s=0)
    base.update(kw)
    return base


def run_nvd(env, collectors, server, ft, **cfg):
    repo, ing, state = env
    c = collect.CollectConfig.from_dict(dict(nvd_enabled=True, per_source_timeout_s=5, stage_timeout_s=600, epss_enrichment=False,
                                             min_healthy_sources=3, sources=tuple(collectors), **cfg))
    return collect.run_collection(repo, state, c, collectors=collectors, transport=server, ingestor=ing, clock=ft.clock,
                                  sleep=ft.sleep, monotonic=ft.mono, adopt_since=NOW - timedelta(hours=26))


def test_nvd_backlog_is_shaped_against_dominance_then_drained_without_replay(env):
    repo, ing, _ = env
    ft = FakeTime()
    srv = FakeNvd(hourly_cves(NOW - timedelta(hours=26), NOW - timedelta(minutes=10), per_hour=8))      # ~200 CVEs
    c = twelve(ing)
    ev = run_nvd(env, c, srv, ft, nvd=nvd_cfg(max_windows=10), nvd_admission_cap_per_run=500, target_dominance_pct=45.0)
    assert ev["nvd"]["state"] == "CONVERGED"                                # checkpoint converged in one run...
    nvd_in_manifest = [i for i in ing._load_manifest() if diversity.source_of(i) == "nvd.nist.gov"]
    total = len(ing._load_manifest())
    assert 0 < len(nvd_in_manifest) and 100.0 * len(nvd_in_manifest) / total <= 45.0 + 0.01     # ...while publication stayed diverse
    assert ev["nvd"]["deferred"] > 0 and ev["nvd"]["shaping"]["room_by_dominance"] >= len(nvd_in_manifest)
    first_ids = {i["cves"][0] for i in nvd_in_manifest}
    # later cycles keep the other sources fresh; deferred CVEs drain as room appears and are never offered twice
    for n in range(6):
        c2 = {k: good(ing, f"{k}{n}", [f"x{n}{k}{j}.example" for j in range(3)]) for k in "abcd"}
        run_nvd(env, c2, srv, ft, nvd=nvd_cfg(), nvd_admission_cap_per_run=500, target_dominance_pct=45.0, allow_no_new=True)
    after = [i for i in ing._load_manifest() if diversity.source_of(i) == "nvd.nist.gov"]
    ids = [i["cves"][0] for i in after]
    assert len(ids) == len(set(ids)) and first_ids <= set(ids) and len(ids) > len(first_ids)
    assert 100.0 * len(after) / len(ing._load_manifest()) <= 45.0 + 0.01


def test_nvd_outage_marks_source_unhealthy_but_other_sources_still_publish(env):
    ing = env[1]
    ft = FakeTime()
    srv = FakeNvd(hourly_cves(NOW - timedelta(hours=26), NOW))
    srv.inject = lambda q, n: nr.Response(503, b"")
    ev = run_nvd(env, twelve(ing), srv, ft, nvd=nvd_cfg(retries_per_request=0))
    assert ev["sources"]["nvd_cve"]["healthy"] is False and ev["nvd"]["state"] == "STALLED"
    assert ev["status"] == "HEALTHY" and any("NVD recovery STALLED" in w for w in ev["warnings"])


def test_nvd_backlog_beyond_publication_block_horizon_blocks(env):
    ing = env[1]
    ft = FakeTime()
    srv = FakeNvd([])
    srv.inject = lambda q, n: nr.Response(503, b"")
    ev = run_nvd(env, twelve(ing), srv, ft, nvd=nvd_cfg(retries_per_request=0), nvd_backlog_block_hours=12)
    assert ev["status"] == "BLOCKED" and any("NVD backlog" in r for r in ev["reasons"])


def test_config_rejects_unknown_keys_and_zero_min_healthy():
    with pytest.raises(ValueError):
        collect.CollectConfig.from_dict({"nope": 1})
    with pytest.raises(ValueError):
        collect.CollectConfig.from_dict({"min_healthy_sources": 0})


# --------------------------------------------------------------------------- diversity
def test_extract_domain_matches_the_enforcers_own_function(tmp_path):
    import importlib.util, sys
    spec = importlib.util.spec_from_file_location("sde_ref", make_mini_repo(tmp_path / "r") / "scripts" / "source_diversity_enforcer.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    for u in ["https://www.Example.com/x", "", "plain text", "http://nvd.nist.gov/a", "ftp://x/y", None or ""]:
        assert diversity.extract_domain(u) == mod.extract_domain(u)


def test_thresholds_come_from_the_enforcer_not_a_copy(tmp_path):
    repo = make_mini_repo(tmp_path / "r")
    assert diversity.load_thresholds(repo)["_origin"] == "scripts/source_diversity_enforcer.py"
    (repo / "scripts" / "source_diversity_enforcer.py").write_text("MAX_DOMINANCE_PCT = 33.0\n")
    th = diversity.load_thresholds(repo)
    assert th["_origin"] == "fallback" and th["MAX_DOMINANCE_PCT"] == 33.0       # partial file: flagged, never silently trusted


def test_shape_backlog_never_exceeds_target_share_property():
    rnd = random.Random(7)
    for _ in range(200):
        base = [{"source": f"https://s{rnd.randint(0, 6)}.x/p", "id": str(i)} for i in range(rnd.randint(0, 400))]
        nv = [{"source": "https://nvd.nist.gov/", "id": f"n{i}", "severity": rnd.choice(["HIGH", "LOW", "CRITICAL"]),
               "published_at": f"2026-12-0{rnd.randint(1, 7)}T00:00:00Z"} for i in range(rnd.randint(0, 600))]
        t = rnd.choice([30.0, 45.0, 50.0])
        admit, defer, info = diversity.shape_backlog(base, nv, "nvd.nist.gov", t, rnd.randint(1, 800))
        assert len(admit) + len(defer) == len(nv)
        m = diversity.metrics(base + admit)
        assert m["share_pct"].get("nvd.nist.gov", 0.0) <= t + 0.01 or not admit


def test_shape_backlog_prefers_severe_then_newest():
    base = [{"source": f"https://s{i}.x/", "id": str(i)} for i in range(60)]
    nv = [{"source": "https://nvd.nist.gov/", "id": "low-new", "severity": "LOW", "published_at": "2026-12-07T00:00:00Z"},
          {"source": "https://nvd.nist.gov/", "id": "crit-old", "severity": "CRITICAL", "published_at": "2026-12-01T00:00:00Z"},
          {"source": "https://nvd.nist.gov/", "id": "crit-new", "severity": "CRITICAL", "published_at": "2026-12-06T00:00:00Z"}]
    admit, _, _ = diversity.shape_backlog(base, nv, "nvd.nist.gov", 45.0, 2)
    assert [i["id"] for i in admit] == ["crit-new", "crit-old"]


def test_two_workspaces_in_one_process_never_share_dedup_or_manifest_state(tmp_path):
    """Regression: the ingestor's bare-name helper imports are cached per process; a second workspace must not see the first's state."""
    a, b = make_mini_repo(tmp_path / "a"), make_mini_repo(tmp_path / "b")
    ing_a = nr.load_ingestor(a)
    ev_a = run((a, ing_a, tmp_path / "sa"), twelve(ing_a))
    ing_b = nr.load_ingestor(b)
    ev_b = run((b, ing_b, tmp_path / "sb"), twelve(ing_b))
    assert ev_a["manifest_added"] == ev_b["manifest_added"] == 24
    for ws in (a, b):                                    # each workspace wrote ITS OWN state, none leaked into the other
        assert json.loads((ws / "data" / "processed_intel.json").read_text())["total_seen"] == 24
        assert len(json.loads((ws / "data" / "stix" / "feed_manifest.json").read_text())) == 24


# ------------------------------------------------------------------ RSS feed list without the signing secret
# Host observation (Windows, 2026-12-08): agent/config.py calls sys.exit(1) at import unless CDB_JWT_SECRET is set. The ingestor imports it only for
# RSS_FEEDS and catches Exception, not SystemExit, so every RSS source was lost and the diversity gate (min 10 sources) blocked the run. The
# ingestion process must not receive the token-signing secret, so the list is read as data.
import sys
import types

from tests.pp_support import REPO

_GUARDED_CONFIG = '''import os, sys, pathlib
pathlib.Path(__file__).with_name("executed.marker").write_text("ran")
if not os.environ.get("CDB_JWT_SECRET", "").strip():
    sys.exit(1)
RSS_FEEDS = [
    "https://a.example/feed.xml",
    # a comment inside the literal
    "https://b.example/rss",
    "https://a.example/feed.xml",
]
'''


def _write_config(root, text=_GUARDED_CONFIG):
    (root / "agent").mkdir(parents=True, exist_ok=True)
    (root / "agent" / "config.py").write_text(text, encoding="utf-8")


def _importing_like_the_ingestor(root):
    """The two statements ingest_rss_feeds executes (pinned against the real source by the contract test below)."""
    def fn(feed_state):
        sys.path.insert(0, str(root / "agent"))
        try:
            from config import RSS_FEEDS
        finally:
            sys.path.remove(str(root / "agent"))
        return [{"feeds": list(RSS_FEEDS)}]
    return fn


def test_rss_feed_list_is_read_as_data_and_the_guarded_config_never_executes(tmp_path, monkeypatch):
    monkeypatch.delenv("CDB_JWT_SECRET", raising=False)
    _write_config(tmp_path)
    assert collect.read_rss_feeds(tmp_path) == ["https://a.example/feed.xml", "https://b.example/rss"]      # order kept, duplicate dropped
    assert not (tmp_path / "agent" / "executed.marker").exists()


@pytest.mark.parametrize("text", [
    "OTHER = 1\n",
    "RSS_FEEDS = [u for u in range(3)]\n",
    "RSS_FEEDS = []\n",
    "RSS_FEEDS = 'https://a.example/feed'\n",
    "RSS_FEEDS = ['https://a.example/feed', 7]\n",
    "RSS_FEEDS = ['file:///etc/passwd']\n",
    "RSS_FEEDS = ['https://user:pw@a.example/feed']\n",
    "RSS_FEEDS = ['https:///nohost']\n",
    "RSS_FEEDS = [\n",
])
def test_rss_feed_list_fails_closed_on_anything_that_is_not_plain_http_urls(tmp_path, text):
    _write_config(tmp_path, text)
    with pytest.raises(ValueError):
        collect.read_rss_feeds(tmp_path)


def test_rss_feed_list_fails_closed_when_the_file_is_missing(tmp_path):
    with pytest.raises(ValueError):
        collect.read_rss_feeds(tmp_path)


def test_the_real_repository_feed_list_is_readable_without_the_secret(monkeypatch):
    monkeypatch.delenv("CDB_JWT_SECRET", raising=False)
    feeds = collect.read_rss_feeds(REPO)
    assert len(feeds) >= 10 and len(set(feeds)) == len(feeds) and all(u.startswith(("https://", "http://")) for u in feeds)


def test_the_ingestor_still_imports_the_feed_list_the_way_the_wrapper_provides_it():
    src = (REPO / "scripts" / "true_intel_ingestor.py").read_text(encoding="utf-8")
    assert "from config import RSS_FEEDS as _RSS_FEEDS" in src, "ingest_rss_feeds changed how it reads the list: revisit collect.with_rss_feed_list"


def test_the_scoped_config_module_serves_the_list_and_is_removed_afterwards(tmp_path, monkeypatch):
    monkeypatch.delenv("CDB_JWT_SECRET", raising=False)
    monkeypatch.delitem(sys.modules, "config", raising=False)
    _write_config(tmp_path)
    wrapped = collect.with_rss_feed_list(_importing_like_the_ingestor(tmp_path), ["https://x.example/f"])
    assert wrapped(None) == [{"feeds": ["https://x.example/f"]}]
    assert "config" not in sys.modules and not (tmp_path / "agent" / "executed.marker").exists()


def test_a_preexisting_config_module_is_restored_even_when_the_source_raises(tmp_path, monkeypatch):
    sentinel = types.ModuleType("config")
    monkeypatch.setitem(sys.modules, "config", sentinel)

    def boom(_fs):
        assert sys.modules["config"] is not sentinel
        raise RuntimeError("source failed")
    with pytest.raises(RuntimeError):
        collect.with_rss_feed_list(boom, ["https://x.example/f"])(None)
    assert sys.modules["config"] is sentinel


def _run_default(env, **cfg):
    repo, ing, state = env
    ft = FakeTime()
    base = dict(nvd_enabled=False, per_source_timeout_s=5, stage_timeout_s=60, epss_enrichment=False, min_healthy_sources=1, sources=("rss_feeds",))
    base.update(cfg)
    return collect.run_collection(repo, state, collect.CollectConfig.from_dict(base), ingestor=ing, clock=ft.clock, sleep=ft.sleep, monotonic=ft.mono)


def test_default_wiring_gives_the_rss_source_its_feed_list_and_records_what_it_used(env, monkeypatch):
    repo, ing, _ = env
    monkeypatch.delenv("CDB_JWT_SECRET", raising=False)
    _write_config(repo)
    seen = {}

    def fake_rss(feed_state):
        sys.path.insert(0, str(repo / "agent"))
        try:
            from config import RSS_FEEDS
        finally:
            sys.path.remove(str(repo / "agent"))
        seen["feeds"] = list(RSS_FEEDS)
        return items(ing, "rss", [u.split("/")[2] for u in RSS_FEEDS])
    monkeypatch.setattr(ing, "ingest_rss_feeds", fake_rss)
    ev = _run_default(env)
    assert seen["feeds"] == ["https://a.example/feed.xml", "https://b.example/rss"]
    assert ev["sources"]["rss_feeds"]["status"] == "ok" and ev["sources"]["rss_feeds"]["items"] == 4
    assert ev["rss_feed_list"]["origin"] == "agent/config.py" and ev["rss_feed_list"]["count"] == 2 and len(ev["rss_feed_list"]["sha256"]) == 64
    assert not (repo / "agent" / "executed.marker").exists()


def test_default_wiring_reports_the_rss_source_failed_when_the_list_is_unreadable(env, monkeypatch):
    repo, ing, _ = env
    called = []
    monkeypatch.setattr(ing, "ingest_rss_feeds", lambda fs: called.append(1) or [])
    (repo / "agent").mkdir(exist_ok=True)
    (repo / "agent" / "config.py").write_text("RSS_FEEDS = ['file:///etc/passwd']\n", encoding="utf-8")
    ev = _run_default(env)
    assert not called, "an unreadable list must not fall back to the ingestor's shorter built-in list"
    assert ev["sources"]["rss_feeds"]["status"] == "error" and "feed list unavailable" in ev["sources"]["rss_feeds"]["detail"]
    assert "error" in ev["rss_feed_list"] and not ev["sources"]["rss_feeds"]["healthy"]


# ------------------------------------------------------------------ diversity of ACCUMULATED state is a ratchet, not a snapshot
# Host observation (Windows, 2026-12-08): the seeded production state was 89.9% one source (nvd_cve). A run that improved it (78.7%) was blocked
# because the merged state was still over the limit, and a blocked run commits nothing, so the state could never converge.
def _metrics(total, dominant, sources, entropy):
    return {"total": total, "unique_sources": sources, "by_source": {}, "share_pct": {}, "dominant_source": "x",
            "max_share_pct": dominant, "entropy_bits": entropy}


def _rows(spec):
    return [{"id": f"i-{d}-{k}", "source_url": f"https://{d}/{k}"} for d, n in spec.items() for k in range(n)]


TH = dict(diversity.FALLBACK)


def test_a_violation_inherited_from_the_prior_state_and_not_worsened_is_healing_not_blocking():
    before = _rows({"nvd.nist.gov": 90, "a.example": 1, "b.example": 1})
    after = before + _rows({f"s{i}.example": 3 for i in range(12)})
    r = diversity.assess(before, after, TH)
    assert r["status"] == "FAIL" and r["gate"] == "HEALING" and not r["blocking_violations"] and r["inherited_violations"]


def test_a_violation_the_run_makes_worse_or_introduces_is_blocking():
    before = _rows({"nvd.nist.gov": 60, **{f"s{i}.example": 5 for i in range(8)}})                       # 60% (over), 9 sources (under the minimum)
    worse = before + _rows({"nvd.nist.gov": 60})
    assert diversity.assess(before, worse, TH)["gate"] == "BLOCK"
    diverse = _rows({f"s{i}.example": 5 for i in range(16)})
    concentrated = diverse + _rows({"only.example": 200})
    r = diversity.assess(diverse, concentrated, TH)
    assert r["gate"] == "BLOCK" and any("only.example" in v for v in r["blocking_violations"])


def test_a_cold_state_is_blocked_exactly_as_before():
    cold = diversity.assess([], _rows({"nvd.nist.gov": 90, "a.example": 5}), TH)
    assert cold["gate"] == "BLOCK" and cold["blocking_violations"] and not cold["inherited_violations"]
    assert diversity.assess([], [], TH)["gate"] == "BLOCK"


def test_within_bounds_states_are_pass_or_warn_and_evaluate_keeps_its_shape():
    ok = _rows({f"s{i}.example": 5 for i in range(16)})
    r = diversity.assess(ok, ok, TH)
    assert r["gate"] == r["status"] == "PASS" and r["before"]["total"] == 80
    e = diversity.evaluate(ok, TH)
    assert set(e) == {"status", "violations", "warnings", "metrics", "thresholds_origin"} and e["status"] == "PASS"


def test_improving_one_metric_cannot_hide_worsening_another():
    before = _rows({"nvd.nist.gov": 60, **{f"s{i}.example": 5 for i in range(8)}})                       # 9 sources
    after = _rows({"nvd.nist.gov": 20, **{f"s{i}.example": 5 for i in range(5)}})                        # dominance improves, sources fall to 6
    r = diversity.assess(before, after, TH)
    assert r["gate"] == "BLOCK" and any("sources (min" in v for v in r["blocking_violations"])


def _seed_state(env, spec):
    repo, ing, _ = env
    rows = []
    for d, n in spec.items():
        rows += items(ing, "seed", [d], per=n, hours_ago=30)
    path = repo / "data" / "stix" / "feed_manifest.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(rows), encoding="utf-8")


def test_collection_over_a_dominated_seed_that_it_improves_is_healthy_with_a_warning(env):
    ing = env[1]
    _seed_state(env, {"nvd.nist.gov": 90, "a.example": 1, "b.example": 1})
    doms = [f"site{i}.example" for i in range(12)]
    ev = run(env, {"a": good(ing, "a", doms[0:4], per=3), "b": good(ing, "b", doms[4:8], per=3), "c": good(ing, "c", doms[8:12], per=3)})
    assert ev["status"] == "HEALTHY" and not ev["reasons"] and ev["diversity"]["status"] == "FAIL" and ev["diversity"]["gate"] == "HEALING"
    assert any("already out of bounds in the inherited state" in w for w in ev["warnings"])


def test_collection_that_concentrates_a_seeded_state_further_is_blocked(env):
    ing = env[1]
    _seed_state(env, {"nvd.nist.gov": 60, **{f"s{i}.example": 5 for i in range(8)}})
    ev = run(env, {"a": good(ing, "a", ["nvd.nist.gov"], per=60), "b": good(ing, "b", ["x1.example"], per=1), "c": good(ing, "c", ["x2.example"], per=1)})
    assert ev["status"] == "BLOCKED" and ev["diversity"]["gate"] == "BLOCK" and any(r.startswith("source diversity") for r in ev["reasons"])


def test_manifest_file_diversity_reads_the_enforcers_shape_and_refuses_what_it_cannot_read(tmp_path):
    p = tmp_path / "m.json"
    p.write_text(json.dumps({"advisories": _rows({f"s{i}.example": 5 for i in range(16)}), "total_advisories": 80}))
    assert diversity.evaluate_manifest_file(p, TH)["status"] == "PASS"
    p.write_text(json.dumps(_rows({"only.example": 50})))
    assert diversity.evaluate_manifest_file(p, TH)["status"] == "FAIL"
    p.write_text(json.dumps({"advisories": "nope"}))
    assert diversity.evaluate_manifest_file(p, TH)["status"] == "NOT_EVALUATED"
    p.write_text("{not json")
    assert diversity.evaluate_manifest_file(p, TH)["reason"] == "MANIFEST_MISSING_OR_UNREADABLE"
    assert diversity.evaluate_manifest_file(tmp_path / "absent.json", TH)["status"] == "NOT_EVALUATED"


def test_an_inherited_violation_that_the_run_makes_worse_blocks_even_though_the_kind_is_the_same():
    before = _rows({"nvd.nist.gov": 60, **{f"s{i}.example": 2 for i in range(20)}})                    # only dominance (60%) is out of bounds
    assert [k for k, _m in diversity._violations(diversity.metrics(before), TH)[0]] == ["dominance"]
    worse = before + _rows({"nvd.nist.gov": 20})                                                       # 66.7%
    assert [k for k, _m in diversity._violations(diversity.metrics(worse), TH)[0]] == ["dominance"]
    assert diversity.assess(before, worse, TH)["gate"] == "BLOCK"
    same = diversity.assess(before, before, TH)
    assert same["gate"] == "HEALING"                                                                    # equal is not worse
    better = before + _rows({f"n{i}.example": 4 for i in range(10)})                                  # 60/140 = 42.9%: back inside the limit
    assert diversity.assess(before, better, TH)["gate"] in ("PASS", "WARN")


# ------------------------------------------------------------------ source-health taxonomy: a skipped collector is not a healthy one
@pytest.mark.parametrize("reason,items,expected", [
    ("OK", 3, "HEALTHY_WITH_NEW_RECORDS"), ("ZERO_OUTPUT", 0, "HEALTHY_ZERO_OUTPUT"),
    ("RSS_PARTIAL_FAILURE", 166, "HEALTHY_WITH_NEW_RECORDS"), ("RSS_PARTIAL_FAILURE", 0, "SOURCE_UNAVAILABLE"),
    ("AUTH_FAILURE", 0, "AUTHORIZATION_FAILED"), ("HTTP_401", 0, "AUTHORIZATION_FAILED"), ("HTTP_403", 0, "AUTHORIZATION_FAILED"),
    ("HTTP_429", 0, "RATE_LIMITED"), ("NETWORK_TIMEOUT", 0, "TIMEOUT"), ("TIMEOUT", 0, "TIMEOUT"), ("SKIPPED_STAGE_BUDGET", 0, "TIMEOUT"),
    ("NETWORK_FAILURE", 0, "NETWORK_UNAVAILABLE"), ("PARSER_FAILURE", 0, "MALFORMED_RESPONSE"),
    ("HTTP_404", 0, "SOURCE_UNAVAILABLE"), ("HTTP_500", 0, "SOURCE_UNAVAILABLE"), ("UNEXPECTED_ERROR", 0, "SOURCE_UNAVAILABLE"),
    ("NVD_STALLED", 0, "SOURCE_UNAVAILABLE"), ("NOT_CONFIGURED", 0, "DISABLED_BY_POLICY"), (None, 0, "SOURCE_UNAVAILABLE"), ("SOMETHING_NEW", 0, "SOURCE_UNAVAILABLE")])
def test_reason_codes_map_to_exactly_one_documented_health_class(reason, items, expected):
    got = collect.classify_source_health(reason, items)
    assert got == expected and got in collect.HEALTH_CLASSES


def test_missing_credential_and_policy_override_the_reason_code_and_are_never_healthy():
    assert collect.classify_source_health("ZERO_OUTPUT", 0, credential_missing=True) == "SKIPPED_MISSING_CREDENTIAL"
    assert collect.classify_source_health("ZERO_OUTPUT", 0, disabled=True) == "DISABLED_BY_POLICY"
    assert collect.classify_source_health("OK", 4, credential_missing=True) == "HEALTHY_WITH_NEW_RECORDS"      # it actually delivered records
    assert not ({"SKIPPED_MISSING_CREDENTIAL", "DISABLED_BY_POLICY", "AUTHORIZATION_FAILED", "NETWORK_UNAVAILABLE", "TIMEOUT", "MALFORMED_RESPONSE",
                 "RATE_LIMITED", "SOURCE_UNAVAILABLE"} & collect.HEALTHY_CLASSES)
    assert set(collect.HEALTH_CLASSES) == {"HEALTHY_WITH_NEW_RECORDS", "HEALTHY_ZERO_OUTPUT", "SKIPPED_MISSING_CREDENTIAL", "DISABLED_BY_POLICY",
                                           "AUTHORIZATION_FAILED", "NETWORK_UNAVAILABLE", "TIMEOUT", "MALFORMED_RESPONSE", "RATE_LIMITED", "SOURCE_UNAVAILABLE"}


def test_urlhaus_without_its_key_is_skipped_not_healthy_and_the_value_is_never_recorded(env, monkeypatch):
    repo, ing, _ = env
    monkeypatch.delenv("ABUSECH_AUTH_KEY", raising=False)
    monkeypatch.setattr(ing, "ABUSECH_AUTH_KEY", "", raising=False)
    monkeypatch.setattr(ing, "ingest_urlhaus", lambda fs: [])               # what the real collector returns when it skips itself
    ev = _run_default(env, sources=("urlhaus",), min_healthy_sources=1)
    rec = ev["sources"]["urlhaus"]
    assert rec["health_class"] == "SKIPPED_MISSING_CREDENTIAL" and rec["healthy"] is False and "ABUSECH_AUTH_KEY" in rec["detail"]
    assert "urlhaus" not in ev["healthy_sources"] and any("ABUSECH_AUTH_KEY" in w for w in ev["warnings"])
    assert ev["status"] == "BLOCKED" and any("healthy source" in r for r in ev["reasons"])


def test_urlhaus_with_its_key_present_and_nothing_new_is_healthy_zero_output_and_the_secret_is_not_in_the_evidence(env, monkeypatch):
    repo, ing, _ = env
    secret = "s3cr3t-value-that-must-never-appear"
    monkeypatch.setenv("ABUSECH_AUTH_KEY", secret)
    monkeypatch.setattr(ing, "ingest_urlhaus", lambda fs: [])
    ev = _run_default(env, sources=("urlhaus",), min_healthy_sources=1, allow_no_new=True)
    assert ev["sources"]["urlhaus"]["health_class"] == "HEALTHY_ZERO_OUTPUT" and ev["sources"]["urlhaus"]["healthy"] is True
    assert secret not in json.dumps(ev)


def test_a_blank_credential_counts_as_missing(env, monkeypatch):
    repo, ing, _ = env
    monkeypatch.setenv("ABUSECH_AUTH_KEY", "   ")
    monkeypatch.setattr(ing, "ABUSECH_AUTH_KEY", "", raising=False)
    monkeypatch.setattr(ing, "ingest_urlhaus", lambda fs: [])
    ev = _run_default(env, sources=("urlhaus",), min_healthy_sources=1)
    assert ev["sources"]["urlhaus"]["health_class"] == "SKIPPED_MISSING_CREDENTIAL"


def test_rss_with_some_failed_feeds_but_new_records_counts_as_healthy(env, monkeypatch):
    repo, ing, _ = env
    _write_config(repo)

    def partial(fs):
        ing._last_http_reason_code = "RSS_PARTIAL_FAILURE"                  # exactly what ingest_rss_feeds leaves behind when some feeds fail
        return items(ing, "rss", ["a.example", "b.example"])
    monkeypatch.setattr(ing, "ingest_rss_feeds", partial)
    ev = _run_default(env)
    rec = ev["sources"]["rss_feeds"]
    assert rec["reason_code"] == "RSS_PARTIAL_FAILURE" and rec["health_class"] == "HEALTHY_WITH_NEW_RECORDS" and rec["healthy"] is True


def test_the_source_credential_map_is_names_only_and_validated():
    assert collect.CollectConfig.from_dict({}).source_credentials == {"urlhaus": "ABUSECH_AUTH_KEY"}
    for bad in ({"urlhaus": "not an identifier"}, {"urlhaus": "abc=def"}, {"urlhaus": 5}, ["urlhaus"]):
        with pytest.raises(ValueError):
            collect.CollectConfig.from_dict({"source_credentials": bad})


def test_every_source_record_carries_a_documented_health_class(env):
    ev = run(env, twelve(env[1]))
    assert all(r["health_class"] in collect.HEALTH_CLASSES for r in ev["sources"].values())
