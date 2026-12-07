"""Offline end-to-end tests for the ingest stage and the NVD catch-up command (single-writer, slots, state generations)."""
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tests.pp_support import FakeNvd, FakeTime, NOW, REPO, hourly_cves, make_mini_repo
from portable_pipeline import exitcodes as X, ingest, nvd_recovery as nr
from portable_pipeline.config import Config
from portable_pipeline.fence import Fence, SlotLedger
from portable_pipeline.state import StateStore
from portable_pipeline.util import sha256_file

SLOT = "20261207T1200IST"


def cfg(**collect):
    base = dict(nvd_enabled=False, per_source_timeout_s=5, stage_timeout_s=60, epss_enrichment=False, min_healthy_sources=3,
                sources=("a", "b", "c", "d"), nvd=dict(window_hours=6, request_interval_s=0, keyed_request_interval_s=0,
                                                       retry_backoff_base_s=0, retry_backoff_cap_s=0))
    base.update(collect)
    return Config.build({"collect": base, "ingest": {"allow_synthetic_workspace": True}})


class Env:
    def __init__(self, tmp):
        self.ws = make_mini_repo(tmp / "ws")
        self.sd = tmp / "state"
        self.ing = nr.load_ingestor(self.ws)

    def items(self, tag, domains, per=2, hours_ago=1, now=NOW):
        return [self.ing._normalize_item(source_key=tag, title=f"{tag} {d} {k}", source_url=f"https://{d}/{tag}/{k}",
                                         published_at=(now - timedelta(hours=hours_ago, minutes=k)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                         severity="HIGH", threat_type="Advisory") for d in domains for k in range(per)]

    def collectors(self, tag="x", now=NOW):
        doms = [f"{tag}site{i}.example" for i in range(12)]
        return {s: (lambda fs, i=i, s=s: self.items(f"{tag}{s}", doms[i * 3:i * 3 + 3], now=now)) for i, s in enumerate("abcd")}

    def failing(self):
        def boom(fs):
            raise RuntimeError("down")
        return {s: boom for s in "abcd"}

    def run(self, collectors=None, *, cold=True, when=NOW, c=None, **kw):
        ft = FakeTime(when)
        self.ing = nr.load_ingestor(self.ws)           # fresh module: ledgers/paths come from the (re-seeded) workspace
        return ingest.run_ingest(self.ws, self.sd, c or cfg(), clock=ft.clock, sleep=ft.sleep, monotonic=ft.mono, ingestor=self.ing,
                                 collectors=collectors if collectors is not None else self.collectors(now=when), allow_cold_start=cold,
                                 evidence_out=kw.pop("evidence_out", None), **kw)

    @property
    def store(self):
        return StateStore(self.sd / "state")


@pytest.fixture()
def env(tmp_path):
    return Env(tmp_path)


def test_cold_state_is_a_preflight_block_and_writes_nothing(env):
    r = env.run(cold=False)
    assert (r.exit_code, r.reason) == (X.PREFLIGHT_BLOCKED, "COLD_STATE") and not env.store.pointer
    assert not (env.sd / "slot_ledger.json").exists()


def test_first_run_commits_one_generation_and_is_never_a_publication(env):
    r = env.run()
    assert r.exit_code == 0 and r.status == "COMMITTED" and r.slot == SLOT and r.phase == "EARLY_START"
    d = r.as_dict()
    assert d["published"] is False and "never a customer publication" in d["note"]
    ptr = env.store.pointer
    assert ptr["slot"] == SLOT and ptr["fence_token"] == 1 and ptr["previous"] is None
    ev = json.loads(Path(r.evidence_path).read_text())
    assert ev["status"] == "COMMITTED" and ev["collection"]["status"] == "HEALTHY" and r.evidence_sha256 == sha256_file(Path(r.evidence_path))
    assert SlotLedger(env.sd).get(SLOT)["status"] == "COMMITTED"


def test_rerunning_a_committed_slot_is_a_duplicate_and_changes_nothing(env):
    env.run()
    before = env.store.pointer
    r = env.run()
    assert (r.exit_code, r.reason, r.status) == (X.LOCKED, "SLOT_ALREADY_COMMITTED", "DUPLICATE")
    assert env.store.pointer == before and SlotLedger(env.sd).get(SLOT)["attempts"] == 1


def test_next_slot_builds_on_the_previous_generation_warm(env):
    first = env.run()
    later = NOW + timedelta(hours=4)
    r = env.run(env.collectors("y", later), cold=False, when=later)
    assert r.exit_code == 0 and r.slot == "20261207T1600IST"
    ptr = env.store.pointer
    assert ptr["previous"] == env.store.generation_dir(ptr["previous"]).name and ptr["fence_token"] == 2
    assert r.summary["manifest_after"] == 48 and r.summary["manifest_before"] == 24 and first.summary["manifest_after"] == 24


def test_blocked_collection_commits_nothing_counts_attempts_and_stops_retrying(env):
    env.run()
    later = NOW + timedelta(hours=4)
    committed = env.store.pointer
    outcomes = [env.run(env.failing(), cold=False, when=later).exit_code for _ in range(4)]
    assert outcomes == [X.COLLECTION_BLOCKED] * 3 + [X.RETRIES_EXHAUSTED]
    assert env.store.pointer == committed                                        # the last good generation is untouched
    rec = SlotLedger(env.sd).get("20261207T1600IST")
    assert rec["attempts"] == 3 and rec["status"] == "BLOCKED"


def test_dry_run_has_zero_side_effects_on_state(env):
    env.run()
    snap = {str(p.relative_to(env.sd)): sha256_file(p) for p in env.sd.rglob("*") if p.is_file() and p.name != "pipeline.lock"}
    later = NOW + timedelta(hours=4)
    r = env.run(env.collectors("z", later), cold=False, when=later, dry_run=True)
    assert r.exit_code == 0 and r.summary["state_generation"] is None
    assert {str(p.relative_to(env.sd)): sha256_file(p) for p in env.sd.rglob("*") if p.is_file() and p.name != "pipeline.lock"} == snap
    assert Fence(env.sd).latest_token() == 1                                      # no token consumed


def test_second_process_cannot_run_while_the_lock_is_held(env):
    env.run()
    later = NOW + timedelta(hours=4)
    lease = Fence(env.sd).acquire(owner="other")
    try:
        r = env.run(env.collectors("q", later), cold=False, when=later)
        assert (r.exit_code, r.reason) == (X.LOCKED, "LOCKED")
    finally:
        lease.release()
    assert env.run(env.collectors("q", later), cold=False, when=later).exit_code == 0     # released: the next run proceeds


def test_interrupted_attempt_is_recovered_counted_and_retryable(env):
    env.run()
    later = NOW + timedelta(hours=4)
    ledger = SlotLedger(env.sd)
    ledger.begin("20261207T1600IST", 1)                                           # a run that died after begin(): status stays RUNNING
    r = env.run(env.collectors("w", later), cold=False, when=later)
    assert r.exit_code == 0 and r.summary["fence_token"] == 2
    rec = SlotLedger(env.sd).get("20261207T1600IST")
    assert rec["attempts"] == 2 and rec["status"] == "COMMITTED"


def test_state_shrink_is_an_integrity_failure_and_is_not_committed(env):
    env.run()
    later = NOW + timedelta(hours=4)
    committed = env.store.pointer

    def run_with_truncating_merge():
        ft = FakeTime(later)
        ing = nr.load_ingestor(env.ws)
        orig = ing._merge_into_manifest

        def bad(items, dedup):
            res = orig(items, dedup)
            ing.MANIFEST_PATH.write_text(json.dumps(ing._load_manifest()[:5]))
            return res
        ing._merge_into_manifest = bad
        return ingest.run_ingest(env.ws, env.sd, cfg(), clock=ft.clock, sleep=ft.sleep, monotonic=ft.mono, ingestor=ing,
                                 collectors=env.collectors("v", later))
    r = run_with_truncating_merge()
    assert (r.exit_code, r.reason) == (X.INTEGRITY_FAILURE, "STATE_SHRANK") and env.store.pointer == committed
    assert r.exit_code in X.HOLD_CODES


def test_git_checkout_is_refused_as_a_workspace(env):
    (env.ws / ".git").mkdir()
    r = env.run()
    assert (r.exit_code, r.reason) == (X.PREFLIGHT_BLOCKED, "WORKSPACE_IS_CHECKOUT")


def test_unsafe_budget_blocks_before_any_work(env):
    c = Config.build({"slots": {"lead_minutes": 120}, "collect": {"nvd_enabled": False, "sources": ["a"]}, "ingest": {"allow_synthetic_workspace": True}})
    assert env.run(c=c).reason == "UNSAFE_FRESHNESS_BUDGET"


def test_explicit_slot_must_be_a_checkpoint_and_not_in_the_future(env):
    assert env.run(slot_id="20261207T1500IST").exit_code == X.USAGE
    assert env.run(slot_id="20261208T0400IST").exit_code == X.USAGE
    assert env.run(slot_id="20261207T0800IST").phase == "EXPLICIT"


def test_api_key_never_reaches_evidence_state_or_result(env, tmp_path):
    sentinel = "SECRET-NVD-KEY-0123456789"
    ft = FakeTime()
    srv = FakeNvd(hourly_cves(NOW - timedelta(hours=8), NOW - timedelta(minutes=5)))
    c = cfg(nvd_enabled=True)
    r = ingest.run_ingest(env.ws, env.sd, c, clock=ft.clock, sleep=ft.sleep, monotonic=ft.mono, ingestor=env.ing, transport=srv,
                          collectors=env.collectors(), allow_cold_start=True, api_key=sentinel, adopt_since=NOW - timedelta(hours=8))
    assert r.exit_code == 0 and any(call["headers"].get("apiKey") == sentinel for call in srv.calls)
    blob = json.dumps(r.as_dict())
    for p in list(env.sd.rglob("*")) + list(env.ws.rglob("*")):
        if p.is_file() and p.name != "pipeline.lock":
            blob += p.read_text(errors="ignore")
    assert sentinel not in blob


def test_admitted_ledger_commits_with_the_generation_so_blocked_runs_lose_no_cves(env):
    """Regression for the data-loss window: the admitted-ledger must only advance together with a committed manifest."""
    ft = FakeTime()
    srv = FakeNvd(hourly_cves(NOW - timedelta(hours=26), NOW - timedelta(minutes=10), per_hour=8))
    c = cfg(nvd_enabled=True, nvd_admission_cap_per_run=500)
    kw = dict(transport=srv, adopt_since=NOW - timedelta(hours=26))

    def go(collectors, when=NOW):
        f = FakeTime(when)
        return ingest.run_ingest(env.ws, env.sd, c, clock=f.clock, sleep=f.sleep, monotonic=f.mono, collectors=collectors,
                                 allow_cold_start=True, ingestor=nr.load_ingestor(env.ws), **kw)

    def admitted():
        ptr = env.store.pointer
        p = env.store.generation_dir(ptr["generation"]) / "data/cache/nvd_admitted.json"
        return set(json.loads(p.read_text())["ids"]) if p.exists() else set()
    assert go(env.collectors("a1")).exit_code == 0
    base = admitted()
    assert base
    later = NOW + timedelta(hours=4)
    blocked = go(env.failing(), later)
    assert blocked.exit_code == X.COLLECTION_BLOCKED and admitted() == base         # nothing recorded as admitted that was not published
    good = go(env.collectors("a2", later), later)
    assert good.exit_code == 0 and admitted() >= base
    manifest_ids = {i["cves"][0] for i in json.loads((env.store.generation_dir(env.store.pointer["generation"]) / "data/stix/feed_manifest.json").read_text()) if i.get("cves")}
    assert admitted() <= manifest_ids                                               # every admitted CVE really is in the published manifest


# ---------------------------------------------------------------------------------------- nvd-recover (catch-up)
def recover(env, srv, ft, **kw):
    return ingest.run_nvd_recover(env.sd, cfg(nvd_enabled=True), workspace=env.ws, clock=ft.clock, sleep=ft.sleep, monotonic=ft.mono,
                                  transport=srv, ingestor=env.ing, **kw)


def test_catch_up_converges_a_26h_backlog_without_touching_the_manifest_or_state_generations(env):
    ft = FakeTime()
    srv = FakeNvd(hourly_cves(NOW - timedelta(hours=26), NOW - timedelta(minutes=10)))
    r = recover(env, srv, ft, adopt_since=NOW - timedelta(hours=26))
    assert r.exit_code == 0 and r.reason == "CONVERGED" and r.summary["backlog_hours_after"] < 1
    assert not env.store.pointer and not (env.ws / "data" / "stix" / "feed_manifest.json").exists()
    assert SlotLedger(env.sd).slots == {}                                           # catch-up never consumes a production slot
    again = recover(env, srv, ft)
    assert again.exit_code == 0 and again.summary["requests_used"] <= 2             # idempotent: converged state needs no re-fetch of old windows


def test_catch_up_in_bounded_steps_reports_converging_and_eta(env):
    ft = FakeTime()
    srv = FakeNvd(hourly_cves(NOW - timedelta(hours=26), NOW - timedelta(minutes=10)))
    c = cfg(nvd_enabled=True)
    c.collect.nvd["max_windows"] = 2
    n, last = 0, None
    while True:
        n += 1
        last = ingest.run_nvd_recover(env.sd, c, workspace=env.ws, clock=ft.clock, sleep=ft.sleep, monotonic=ft.mono, transport=srv,
                                      ingestor=env.ing, adopt_since=NOW - timedelta(hours=26))
        assert last.exit_code == 0
        if last.reason == "CONVERGED" or n > 12:
            break
        assert last.summary["eta_runs"] >= 1
    assert last.reason == "CONVERGED" and 2 <= n <= 6


def test_rerunning_ingest_on_a_used_workspace_does_not_inherit_stale_state(env):
    """A dry run (or a failed run) leaves state files in the disposable workspace; the next run must start from the state store only."""
    assert env.run().exit_code == 0
    later = NOW + timedelta(hours=4)
    env.run(env.collectors("p", later), cold=False, when=later, dry_run=True)
    stale = env.ws / "data" / "cache" / "nvd_admitted.json"
    stale.parent.mkdir(parents=True, exist_ok=True)
    stale.write_text(json.dumps({"schema": "cdb_nvd_admitted/1", "ids": {"CVE-2026-99999": "2026-12-07T00:00:00Z"}}))
    r = env.run(env.collectors("p", later), cold=False, when=later)
    assert r.exit_code == 0
    committed = env.store.generation_dir(env.store.pointer["generation"]) / "data/cache/nvd_admitted.json"
    assert not committed.exists() or "CVE-2026-99999" not in committed.read_text()


def test_catch_up_outage_is_collection_blocked_and_integrity_violation_is_a_hold(env):
    ft = FakeTime()
    down = FakeNvd([])
    down.inject = lambda q, n: nr.Response(503, b"")
    c = cfg(nvd_enabled=True)
    c.collect.nvd["retries_per_request"] = 0
    r = ingest.run_nvd_recover(env.sd, c, workspace=env.ws, clock=ft.clock, sleep=ft.sleep, monotonic=ft.mono, transport=down,
                               ingestor=env.ing, adopt_since=NOW - timedelta(hours=10))
    assert r.exit_code == X.COLLECTION_BLOCKED
    bad = FakeNvd(hourly_cves(NOW - timedelta(hours=10), NOW))
    bad.always_include = [{"cve": {"id": "CVE-2020-00001", "published": "2020-01-01T00:00:00.000", "descriptions": [{"lang": "en", "value": "x"}], "metrics": {}}}]
    r2 = recover(env, bad, FakeTime(), adopt_since=NOW - timedelta(hours=10))
    assert (r2.exit_code, r2.reason) == (X.INTEGRITY_FAILURE, "NVD_INTEGRITY_VIOLATION") and r2.exit_code in X.HOLD_CODES


def test_catch_up_and_ingest_share_one_lock(env):
    lease = Fence(env.sd).acquire(owner="ingest")
    try:
        assert recover(env, FakeNvd([]), FakeTime()).exit_code == X.LOCKED
    finally:
        lease.release()


# ---------------------------------------------------------------------------------------- limits / watchdog
def test_limits_validation_rejects_unknown_and_non_positive():
    from portable_pipeline.limits import Limits
    with pytest.raises(ValueError):
        Limits.from_dict({"nope": 1})
    with pytest.raises(ValueError):
        Limits.from_dict({"wall_clock_s": 0})


def test_watchdog_terminates_a_hung_process_with_the_timeout_exit_code(tmp_path):
    code = ("import sys,time; sys.path.insert(0, %r)\n"
            "from portable_pipeline.limits import Watchdog\n"
            "Watchdog(0.3, lambda: print('timeout-evidence'), 8).start()\n"
            "time.sleep(30)\n") % str(REPO / "ops")
    p = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True, timeout=20)
    assert p.returncode == 8 and "timeout-evidence" in p.stdout
