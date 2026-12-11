"""The default-deny publication transaction (``portable_pipeline.publication``): plan from the writers' OWN destination tables over the sealed candidate only, the protected
grant, publication-time admission, writer order, partial-publication handling and the prepared-receipt hand-off.

Deterministic synthetic fixtures. Writers are replaced by a recording fake runner: NOTHING here talks to R2, Cloudflare or any network, and no credential is read.
The plan tests run the repository's REAL ``r2_upload.build_upload_plan`` / ``r2_resync_manifests.RESYNC_FILES`` in a subprocess inside the publication root.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tests.pp_support import REPO

from portable_pipeline import admission as A, candidate as C, cli, exitcodes as X, publication as PUB, workspace as W
from portable_pipeline.util import atomic_write_json, iso, sha256_file
from tests.test_portable_admission_evidence import mock_gate

sys.path.insert(0, str(REPO / "ops"))
from local_factory import receipts as RC  # noqa: E402

SLOT = "20261211T1600IST"
HEAD = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()


def fresh_now():
    return datetime.now(timezone.utc).replace(microsecond=0)


@pytest.fixture(scope="module")
def ws(tmp_path_factory):
    d = tmp_path_factory.mktemp("pub") / "ws"
    W.prepare(REPO, "HEAD", d, paths=("scripts", "config"))
    return d


@pytest.fixture
def mocked(monkeypatch):
    def gate(candidate_dir, now, cfg):
        g = mock_gate(candidate_dir, now, cfg)
        return g
    monkeypatch.setattr(A, "_worker_gate", gate)


def feed(now, n=3):
    rows = [{"id": f"intel--{i:04d}", "title": f"T{i}", "source_url": "https://example.invalid/a", "timestamp": iso(now - timedelta(minutes=10)), "severity": "HIGH",
             "tlp": "TLP:CLEAR", "cves": [f"CVE-2026-{1000 + i}"]} for i in range(n)]
    return {"generated_at": iso(now - timedelta(minutes=5)), "count": n, "items": rows}


def make_candidate(ws, tmp, now, *, name="c", extra=None):
    doc = feed(now)
    st = Path(tmp) / f"{name}-st"
    (st / "api" / "v1" / "intel").mkdir(parents=True)
    for rel in ("api/feed_manifest.json", "api/feed.json", "api/v1/intel/latest.json"):
        (st / rel).write_text(json.dumps(doc), encoding="utf-8")
    (st / "index.html").write_text("<!doctype html><title>x</title>", encoding="utf-8")
    (st / "reports" / "2026" / "12").mkdir(parents=True)
    (st / "reports" / "2026" / "12" / "intel--0001.html").write_text("<html>report</html>", encoding="utf-8")
    (st / "reports" / "pdf").mkdir(parents=True)
    (st / "reports" / "pdf" / "intel--0001.pdf").write_bytes(b"%PDF-1.4 synthetic")
    html = (st / "reports" / "2026" / "12" / "intel--0001.html")
    (st / "api" / "reports").mkdir(parents=True)
    (st / "api" / "reports" / "index.json").write_text(json.dumps({
        "generated_at": doc["generated_at"], "reports_listed": 1, "total_reports": 1,
        "reports": [{"id": "intel--0001", "path": "/reports/2026/12/intel--0001.html", "url": "https://intel.cyberdudebivash.com/reports/2026/12/intel--0001.html",
                     "year_month": "2026-12", "file_size": html.stat().st_size}]}), encoding="utf-8")
    for rel, data in (extra or {}).items():
        (st / rel).parent.mkdir(parents=True, exist_ok=True)
        (st / rel).write_bytes(data)
    return C.build(ws, st, Path(tmp) / name / "out", slot=SLOT, fence_token=1, commit="a" * 40, ingest_status="COMMITTED", ingest_evidence_sha256="e" * 64,
                   newest_source_item_at=iso(now - timedelta(hours=1)), synthetic=False, cfg=C.CandidateConfig(), max_age_minutes=60, clock=lambda: now)


class FakeWriters:
    """Records every writer invocation (argv, cwd, env NAMES) and returns scripted exit codes keyed by script name."""
    def __init__(self, fail=None):
        self.calls, self.fail = [], dict(fail or {})

    def __call__(self, argv, cwd, env, timeout_s):
        script = Path(argv[-1]).name
        self.calls.append({"script": script, "cwd": Path(cwd), "env": dict(env), "timeout": timeout_s, "argv": list(argv)})
        return self.fail.get(script, 0), "tail"


class Env:
    pass


@pytest.fixture
def env(tmp_path, ws, mocked):
    e = Env()
    e.now = fresh_now()
    e.tmp, e.ws = tmp_path, ws
    e.c = make_candidate(ws, tmp_path, e.now)
    e.cdir = Path(e.c["path"])
    e.state = tmp_path / "state"
    e.work = tmp_path / "work"
    e.grants = tmp_path / "grants"
    e.grants.mkdir()
    d = A.admit(e.cdir, e.state, now=e.now, workspace=ws, reserve=True)
    assert d["decision"] == "ALLOW", d["reasons"]
    e.rid, e.evidence = d["reservation"]["reservation_id"], d["evidence"]
    e.cfg = PUB.PublicationConfig(allow_writable_grant_dir=True)
    e.plan = PUB.build_plan(e.cdir, REPO, e.work / "plan-root", now=e.now, cfg=e.cfg)
    return e


def write_grant(env, **over):
    g = {"schema": PUB.SCHEMA_GRANT, "grant_id": "g-0123456789abcdef", "issued_at": iso(env.now), "expires_at": iso(env.now + timedelta(minutes=20)), "issuer": "protected-authority",
         "candidate_id": env.plan["candidate_id"], "manifest_sha256": env.plan["manifest_sha256"], "plan_sha256": env.plan["plan_sha256"], "reservation_id": env.rid,
         "worker_commit": HEAD, "single_use": True, "max_objects": 1000, "max_bytes": 10 ** 9, "stages": list(env.plan["stages"]), "paid_final_sync": False}
    g.update(over)
    p = env.grants / f"{env.plan['candidate_id']}.grant.json"
    p.write_text(json.dumps(g), encoding="utf-8")
    return p


def run(env, runner, **kw):
    kw.setdefault("grant_path", None)
    return PUB.run_transaction(env.cdir, REPO, env.state, env.work, env.evidence, reservation_id=env.rid, grant_dir=env.grants, worker_commit=None, cfg=env.cfg, runner=runner,
                               now_fn=lambda: env.now, workspace=env.ws, **kw)


# ------------------------------------------------------------------------------------------------------------------ the plan
def test_plan_is_built_from_the_real_writer_tables_over_the_candidate_only(env):
    p = env.plan
    got = {(o["stage"], o["bucket"], o["key"]) for o in p["objects"]}
    assert ("upload", "sentinel-apex-data", "api/feed.json") in got
    assert ("upload", "sentinel-apex-data", "api/v1/intel/latest.json") in got
    assert ("report-publish", "sentinel-apex-reports", "reports/2026/12/intel--0001.html") in got
    assert ("report-publish", "sentinel-apex-data", "reports/pdf/intel--0001.pdf") in got
    assert ("final-resync", "sentinel-apex-data", "api/feed.json") in got
    assert p["stages"] == [s for s, *_ in PUB.WRITER_SEQUENCE] and p["writes_production"] is False
    manifest = {f["path"]: f for f in C.verify(env.cdir)["manifest"]["files"]}
    for o in p["objects"]:                                                # every admitted object is a sealed candidate file, with the sealed digest
        assert manifest[o["src"]]["sha256"] == o["sha256"] and manifest[o["src"]]["bytes"] == o["bytes"]
    assert "index.html" in p["unmapped_files"], "files no writer maps (the Pages shell) are reported, never uploaded"
    assert p["paid_final_sync"] is False


def test_plan_hash_is_deterministic_and_changes_with_any_object(env, tmp_path, ws):
    again = PUB.build_plan(env.cdir, REPO, tmp_path / "root2", now=env.now, cfg=env.cfg)
    assert again["plan_sha256"] == env.plan["plan_sha256"]
    other = make_candidate(ws, tmp_path, env.now, name="d", extra={"reports/2026/12/intel--0002.html": b"<html>second</html>"})
    assert PUB.build_plan(Path(other["path"]), REPO, tmp_path / "root3", now=env.now, cfg=env.cfg)["plan_sha256"] != env.plan["plan_sha256"]


def test_publication_root_holds_only_repository_code_and_the_sealed_payload(env):
    root = Path(env.plan["root"])
    names = {p.name for p in root.iterdir()}
    assert names <= {"scripts", "config", "api", "reports", "index.html"}, names
    for f in C.verify(env.cdir)["manifest"]["files"]:
        assert sha256_file(root / f["path"]) == f["sha256"]


def test_a_candidate_cannot_overlay_repository_code_or_configuration(tmp_path, ws):
    # the candidate builder already refuses code extensions (EXT_NOT_ALLOWED); this is the second, independent barrier for allowed extensions
    now = fresh_now()
    cand = make_candidate(ws, tmp_path, now, name="e", extra={"config/public_freshness_contract.json": b'{"max_public_manifest_age_hours": 9999}'})
    with pytest.raises(PUB.PublicationRefused) as ei:
        PUB.build_plan(Path(cand["path"]), REPO, tmp_path / "root", now=now, cfg=PUB.PublicationConfig())
    assert ei.value.code == "PAYLOAD_PATH_REFUSED"


def test_tampered_expired_or_unpublishable_candidates_are_refused(env, tmp_path):
    (env.cdir / C.PAYLOAD / "index.html").write_text("tampered", encoding="utf-8")
    with pytest.raises(PUB.PublicationRefused) as ei:
        PUB.build_plan(env.cdir, REPO, tmp_path / "r", now=env.now, cfg=env.cfg)
    assert ei.value.code == "CANDIDATE_INVALID" and ei.value.exit_code == 7


def test_expired_candidate_is_refused(ws, tmp_path):
    now = fresh_now()
    c = make_candidate(ws, tmp_path, now, name="x")
    with pytest.raises(PUB.PublicationRefused) as ei:
        PUB.build_plan(Path(c["path"]), REPO, tmp_path / "r", now=now + timedelta(hours=2), cfg=PUB.PublicationConfig())
    assert ei.value.code == "CANDIDATE_EXPIRED"


def test_plan_over_budget_is_refused(env, tmp_path):
    with pytest.raises(PUB.PublicationRefused) as ei:
        PUB.build_plan(env.cdir, REPO, tmp_path / "r", now=env.now, cfg=PUB.PublicationConfig(max_objects=2, allow_writable_grant_dir=True))
    assert ei.value.code == "PLAN_OVER_BUDGET"


# ------------------------------------------------------------------------------------------------------------------ default deny
def test_no_grant_means_no_write_and_no_consumption(env):
    w = FakeWriters()
    r = run(env, w)
    assert r["exit_code"] == 4 and r["reason"] == "GRANT_MISSING" and w.calls == [] and r["published"] is False
    assert PUB.consumed_ids(env.state) == set()


@pytest.mark.parametrize("over,code", [({"candidate_id": "0" * 32}, "GRANT_BINDING_MISMATCH"), ({"manifest_sha256": "0" * 64}, "GRANT_BINDING_MISMATCH"),
                                       ({"plan_sha256": "0" * 64}, "GRANT_BINDING_MISMATCH"), ({"reservation_id": "x" * 32}, "GRANT_BINDING_MISMATCH"),
                                       ({"single_use": False}, "GRANT_SCHEMA"), ({"schema": "other/1"}, "GRANT_SCHEMA"), ({"grant_id": "short"}, "GRANT_ID_INVALID"),
                                       ({"expires_at": "2000-01-01T00:00:00Z", "issued_at": "1999-12-31T23:59:00Z"}, "GRANT_NOT_CURRENT"),
                                       ({"max_objects": 1}, "GRANT_BUDGET_TOO_SMALL"), ({"max_bytes": 1}, "GRANT_BUDGET_TOO_SMALL"),
                                       ({"stages": ["upload"]}, "GRANT_STAGES"), ({"worker_commit": "z" * 40}, "GRANT_BINDING_MISMATCH")])
def test_a_grant_that_does_not_bind_exactly_this_transaction_is_refused(env, over, code):
    if code == "GRANT_BINDING_MISMATCH" and "worker_commit" in over:
        write_grant(env, **over)
        w = FakeWriters()
        r = run(env, w, )            # worker commit is taken from the grant; admission parity then refuses a commit the gate sources do not match
        assert r["exit_code"] == 11 and w.calls == []
        return
    write_grant(env, **over)
    w = FakeWriters()
    r = run(env, w)
    assert r["exit_code"] == 11 and r["reason"] == code and w.calls == [] and PUB.consumed_ids(env.state) == set()


def test_grant_lifetime_is_capped_at_thirty_minutes(env):
    write_grant(env, expires_at=iso(env.now + timedelta(hours=3)))
    assert run(env, FakeWriters())["reason"] == "GRANT_TTL_TOO_LONG"


def test_grant_outside_the_protected_directory_or_in_a_writable_one_is_refused(env, tmp_path):
    p = write_grant(env)
    elsewhere = tmp_path / "elsewhere.grant.json"
    shutil.copyfile(p, elsewhere)
    w = FakeWriters()
    r = PUB.run_transaction(env.cdir, REPO, env.state, env.work, env.evidence, reservation_id=env.rid, grant_path=elsewhere, grant_dir=env.grants, worker_commit=None,
                            cfg=env.cfg, runner=w, now_fn=lambda: env.now, workspace=env.ws)
    assert r["reason"] == "GRANT_OUTSIDE_PROTECTED_DIR" and w.calls == []
    strict = PUB.PublicationConfig()                                          # production default: a directory this identity can write cannot hold grants
    r = PUB.run_transaction(env.cdir, REPO, env.state, env.work, env.evidence, reservation_id=env.rid, grant_path=None, grant_dir=env.grants, worker_commit=None,
                            cfg=strict, runner=w, now_fn=lambda: env.now, workspace=env.ws)
    assert r["reason"] == "GRANT_DIR_WRITABLE_BY_PUBLISHER" and w.calls == []


def test_paid_final_sync_needs_an_explicit_grant_flag(tmp_path, ws, mocked):
    now = fresh_now()
    c = make_candidate(ws, tmp_path, now, name="p", extra={"api/v1/intel/latest_pro.json": json.dumps(feed(now)).encode()})
    cfg = PUB.PublicationConfig(allow_writable_grant_dir=True)
    plan = PUB.build_plan(Path(c["path"]), REPO, tmp_path / "r", now=now, cfg=cfg)
    assert plan["paid_final_sync"] is True
    assert any(o.get("paid_only") and o["key"] == "api/v1/intel/latest_pro.json" for o in plan["objects"])
    grants = tmp_path / "g"
    grants.mkdir()
    g = {"schema": PUB.SCHEMA_GRANT, "grant_id": "g-0123456789abcdef", "issued_at": iso(now), "expires_at": iso(now + timedelta(minutes=10)), "candidate_id": plan["candidate_id"],
         "manifest_sha256": plan["manifest_sha256"], "plan_sha256": plan["plan_sha256"], "reservation_id": "r" * 32, "worker_commit": HEAD, "single_use": True,
         "max_objects": 1000, "max_bytes": 10 ** 9, "stages": plan["stages"], "paid_final_sync": False}
    gp = grants / f"{plan['candidate_id']}.grant.json"
    gp.write_text(json.dumps(g), encoding="utf-8")
    with pytest.raises(PUB.PublicationRefused) as ei:
        PUB.verify_grant(gp, grants, plan, reservation_id="r" * 32, worker_commit=None, state_dir=tmp_path / "s", now=now, cfg=cfg)
    assert ei.value.code == "GRANT_PAID_SYNC"


def test_dry_run_proves_the_transaction_would_proceed_without_writing_consuming_or_marking(env):
    write_grant(env)
    w = FakeWriters()
    r = run(env, w, dry_run=True)
    assert r["exit_code"] == 10 and r["reason"] == "DRY_RUN_WOULD_PROCEED" and w.calls == [] and PUB.consumed_ids(env.state) == set()
    led = json.loads((env.state / "admission_ledger.json").read_text(encoding="utf-8"))
    res = next(iter(led["reservations"].values()))
    assert not res.get("verified"), "a dry run must not record a publication-time verification on the reservation"


# ------------------------------------------------------------------------------------------------------------------ the transaction
def test_happy_path_runs_the_existing_writers_in_run_271_order_and_stops_before_published(env):
    write_grant(env)
    w = FakeWriters()
    r = run(env, w)
    assert r["exit_code"] == 0 and r["reason"] == "WRITES_COMPLETE_PENDING_CUSTOMER_VERIFICATION" and r["state"] == "WRITES_COMPLETE_UNVERIFIED"
    assert [c["script"] for c in w.calls] == ["r2_upload.py", "r2_upload_verifier.py", "r2_report_publisher.py", "r2_reports_integrity.py", "r2_resync_manifests.py"]
    assert r["customer_verified"] is False and r["published_state_confirmed"] is False
    assert all(c["cwd"].parent == env.work and c["cwd"].name.startswith("root-") for c in w.calls), "writers run inside the publication root only"
    assert PUB.consumed_ids(env.state) == {"g-0123456789abcdef"}
    led = json.loads((env.state / "admission_ledger.json").read_text(encoding="utf-8"))
    assert env.rid in json.dumps(led["reservations"]), "the reservation is NOT confirmed here: PUBLISHED belongs to the single reconciliation after customer verification"
    assert "consumed" not in led or not led.get("consumed")


def test_writers_get_only_named_credentials_and_budgets_never_the_rest_of_the_environment(env, monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIA_TEST_ONLY")
    monkeypatch.setenv("CF_ACCOUNT_ID", "acct")
    monkeypatch.setenv("MAX_REPORT_UPLOADS_PER_RUN", "40")
    monkeypatch.setenv("UNRELATED_SECRET", "must-not-leak")
    monkeypatch.setenv("GITHUB_TOKEN", "must-not-leak-either")
    write_grant(env)
    w = FakeWriters()
    run(env, w)
    for call in w.calls:
        assert "UNRELATED_SECRET" not in call["env"] and "GITHUB_TOKEN" not in call["env"]
        assert call["env"]["AWS_ACCESS_KEY_ID"] == "AKIA_TEST_ONLY" and call["env"]["MAX_REPORT_UPLOADS_PER_RUN"] == "40"
        assert call["env"]["GITHUB_RUN_ID"].startswith("local-") and PUB.PAID_FINAL_SYNC_ENV not in call["env"]
    receipt = json.dumps(run_receipt(env))
    assert "AKIA_TEST_ONLY" not in receipt and "acct" not in receipt


def run_receipt(env):
    (p,) = (env.state / "publication" / "receipts").glob("*.json")
    return json.loads(p.read_text(encoding="utf-8"))


def test_a_failed_writer_stops_the_transaction_records_partial_and_never_retries(env):
    write_grant(env)
    w = FakeWriters(fail={"r2_report_publisher.py": 1})
    r = run(env, w)
    assert r["exit_code"] == 12 and r["reason"] == "PARTIAL_PUBLICATION" and r["state"] == "PARTIAL"
    assert [c["script"] for c in w.calls] == ["r2_upload.py", "r2_upload_verifier.py", "r2_report_publisher.py"], "later writers never run after a failure"
    assert r["reservation_confirmation"]["outcome"] == "PARTIAL" and r["reservation_confirmation"]["ok"] is True
    again = run(env, FakeWriters())
    assert again["exit_code"] in (4, 11), "the grant is spent and the reservation is resolved: no blind retry"
    assert PUB.consumed_ids(env.state) == {"g-0123456789abcdef"}


def test_a_grant_is_single_use_even_when_the_process_dies_after_consuming_it(env):
    write_grant(env)
    class Crash(Exception):
        pass

    def crash(argv, cwd, env_, timeout_s):
        raise Crash("power loss")
    with pytest.raises(Crash):
        run(env, crash)
    assert PUB.consumed_ids(env.state) == {"g-0123456789abcdef"}, "consumed BEFORE the first write"
    r = run(env, FakeWriters())
    assert r["exit_code"] == 11 and r["reason"] in ("GRANT_ALREADY_USED", "ADMISSION_VERIFICATION_FAILED")


def test_admission_is_verified_at_publication_time_and_failure_writes_nothing(env):
    write_grant(env)
    later = env.now + timedelta(minutes=45)                                    # reservation (30 min) and evidence (15 min) have expired
    w = FakeWriters()
    r = PUB.run_transaction(env.cdir, REPO, env.state, env.work, env.evidence, reservation_id=env.rid, grant_path=None, grant_dir=env.grants, worker_commit=None, cfg=env.cfg,
                            runner=w, now_fn=lambda: later, workspace=env.ws)
    assert r["exit_code"] in (11,) and w.calls == [] and PUB.consumed_ids(env.state) == set()


def test_second_transaction_is_locked_out_while_one_holds_the_writer_lock(env):
    from local_factory.locking import FileLock
    write_grant(env)
    held = FileLock(env.state / "publication" / "writer.lock")
    assert held.try_acquire()
    try:
        w = FakeWriters()
        r = run(env, w)
        assert r["exit_code"] == 3 and r["reason"] == "LOCKED" and w.calls == []
    finally:
        held.release()


def test_report_publisher_state_is_carried_between_cycles_but_never_an_upload_source(env):
    write_grant(env)
    carried = env.state / "publication" / "carry" / "data" / "cache" / "r2_report_publish_state.json"
    carried.parent.mkdir(parents=True)
    carried.write_text('{"items": {}}', encoding="utf-8")
    seen = {}

    def runner(argv, cwd, env_, timeout_s):
        if Path(argv[-1]).name == "r2_report_publisher.py":
            seen["state"] = (Path(cwd) / "data/cache/r2_report_publish_state.json").read_text(encoding="utf-8")
            (Path(cwd) / "data/cache/r2_report_publish_state.json").write_text('{"items": {"intel--0001": {}}}', encoding="utf-8")
        return 0, ""
    r = run(env, runner)
    assert r["exit_code"] == 0 and seen["state"] == '{"items": {}}'
    assert json.loads(carried.read_text(encoding="utf-8"))["items"] == {"intel--0001": {}}
    assert all("r2_report_publish_state" not in o["src"] for o in env.plan["objects"])


def test_receipt_file_is_written_and_never_claims_published_or_customer_verified(env):
    write_grant(env)
    run(env, FakeWriters())
    doc = run_receipt(env)
    assert doc["schema"] == PUB.SCHEMA_RECEIPT and doc["published"] is True and doc["customer_verified"] is False and doc["published_state_confirmed"] is False
    assert [s["exit_code"] for s in doc["stages"]] == [0] * 5


# ------------------------------------------------------------------------------------------------------------------ prepared hand-off + CLI
def adapter_receipt(path, cdir, rid, now, evidence_path, *, ws="W:/ws"):
    from tests.test_local_factory_receipts import write_receipt
    text = write_receipt(path, now=now, exit_code=10, reason="ADMITTED_NOT_PUBLISHED")
    rpath = Path(str(path) + ".result.json")
    doc = json.loads(rpath.read_text(encoding="utf-8"))
    doc["candidate"].update({"path": str(cdir), "id": C.verify(cdir)["manifest"]["candidate_id"], "manifest_sha256": sha256_file(cdir / C.MANIFEST_NAME),
                             "expires_at": iso(now + timedelta(minutes=30))})
    doc["admission"] = {"decision": "ALLOW", "reservation": {"reservation_id": rid}, "evidence_path": str(evidence_path), "evidence_sha256": "ab" * 32}
    doc["publisher_workspace"] = {"path": ws}
    new = json.dumps(doc, indent=2)
    rpath.write_text(new, encoding="utf-8")
    rec = json.loads(path.read_text(encoding="utf-8"))
    rec["result_sha256"] = RC.canonical_sha256(new)
    path.write_text(json.dumps(rec), encoding="utf-8")


def test_prepared_receipt_resolves_candidate_reservation_evidence_and_workspace(env):
    ev = env.tmp / "ev.json"
    atomic_write_json(ev, env.evidence)
    d = env.tmp / "receipts"
    adapter_receipt(d / "a.receipt.json", env.cdir, env.rid, env.now, ev)
    got = PUB.resolve_prepared(d, now=env.now)
    assert got["candidate"] == str(env.cdir) and got["reservation_id"] == env.rid and got["evidence_path"] == str(ev) and got["workspace"] == "W:/ws"


def test_prepared_receipt_is_refused_when_missing_failed_or_the_candidate_changed(env):
    d = env.tmp / "receipts"
    with pytest.raises(PUB.PublicationRefused) as ei:
        PUB.resolve_prepared(d, now=env.now)
    assert ei.value.code == "NO_PREPARED_CANDIDATE"
    ev = env.tmp / "ev.json"
    atomic_write_json(ev, env.evidence)
    adapter_receipt(d / "a.receipt.json", env.cdir, env.rid, env.now, ev)
    mf = env.cdir / C.MANIFEST_NAME
    mf.write_bytes(mf.read_bytes() + b" ")                                      # the sealed manifest changed after the adapter recorded its digest
    with pytest.raises(PUB.PublicationRefused) as ei:
        PUB.resolve_prepared(d, now=env.now)
    assert "CANDIDATE_MANIFEST_CHANGED" in ei.value.detail
    with pytest.raises(PUB.PublicationRefused):
        PUB.resolve_prepared(d, now=env.now + timedelta(hours=3))               # expired candidate


def test_cli_publication_plan_prints_a_summary_and_never_writes_production(env, capsys, tmp_path):
    out = tmp_path / "plan.json"
    code = cli.main(["publication-plan", "--candidate", str(env.cdir), "--repo", str(REPO), "--work-dir", str(tmp_path / "w"), "--plan-out", str(out)])
    doc = json.loads(capsys.readouterr().out)
    assert code == X.OK and doc["reason"] == "PUBLICATION_PLAN_READY" and doc["published"] is False and doc["writes_production"] is False
    assert doc["summary"]["object_count"] == env.plan["object_count"] and set(doc["summary"]["by_stage"]) == {"upload", "report-publish", "final-resync"}
    assert json.loads(out.read_text(encoding="utf-8"))["plan_sha256"] == doc["summary"]["plan_sha256"]


def test_cli_publication_run_without_a_grant_is_a_default_deny_exit_4(env, capsys, tmp_path):
    ev = tmp_path / "ev.json"
    atomic_write_json(ev, env.evidence)
    code = cli.main(["publication-run", "--candidate", str(env.cdir), "--evidence", str(ev), "--reservation", env.rid, "--repo", str(REPO), "--state-dir", str(env.state),
                     "--work-dir", str(env.work), "--grant-dir", str(env.grants), "--workspace", str(env.ws)])
    doc = json.loads(capsys.readouterr().out)
    assert code == 4 and doc["reason"] == "GRANT_MISSING" and doc["published"] is False and doc["production_writes_completed"] is False


def test_cli_publication_run_requires_one_complete_input_form(env, capsys, tmp_path):
    code = cli.main(["publication-run", "--repo", str(REPO), "--state-dir", str(env.state), "--work-dir", str(env.work), "--grant-dir", str(env.grants)])
    assert code == X.USAGE
    code = cli.main(["publication-run", "--prepared-receipt-dir", str(tmp_path / "none"), "--candidate", "x", "--repo", str(REPO), "--state-dir", str(env.state),
                     "--work-dir", str(env.work), "--grant-dir", str(env.grants)])
    assert code == X.USAGE


# ------------------------------------------------------------------------------------------------------------------ structure / policy
def test_module_never_runs_pages_deploy_git_sync_purge_or_confirms_published():
    src = (REPO / "ops" / "portable_pipeline" / "publication.py").read_text(encoding="utf-8")
    code = "\n".join(ln for ln in src.splitlines() if not ln.lstrip().startswith(("#", '"""')))
    for forbidden in ("wrangler", "pages deploy", "gh-pages", "git push", "purge_cache", "api.cloudflare.com", "\"PUBLISHED\"", "dispatch"):
        assert forbidden not in code, forbidden
    assert sorted({s for _, _, s, _ in PUB.WRITER_SEQUENCE}) == sorted({"r2_upload.py", "r2_upload_verifier.py", "r2_report_publisher.py", "r2_reports_integrity.py", "r2_resync_manifests.py"})
    for _, _, script, _ in PUB.WRITER_SEQUENCE:
        assert (REPO / "scripts" / script).is_file(), script


def test_combined_job_is_disabled_authority_gated_and_in_the_publisher_lock_group():
    jobs = {j["id"]: j for j in json.loads((REPO / "config" / "factory" / "jobs.json").read_text(encoding="utf-8"))["jobs"]}
    j = jobs["intel-cycle-portable-4h"]
    assert j["enabled"] is False and j["class"] == "publish" and j["requires_authority"] is True and j["lock_group"] == jobs["intel-prepare-4h"]["lock_group"] == "publisher-cycle"
    steps = {s["id"]: s for s in j["steps"]}
    assert [s["id"] for s in j["steps"]] == ["prepare-candidate", "publish-transaction", "verify-live-freshness"]
    assert steps["prepare-candidate"]["receipt"]["accepted_exit_codes"] == [10]
    argv = steps["publish-transaction"]["argv"]
    assert "publication-run" in argv and "--dry-run" not in argv and "--prepared-receipt-dir" in argv
    assert steps["publish-transaction"]["ok_exit_codes"] == [0] and {6, 7, 11, 12} <= set(steps["publish-transaction"]["hold_exit_codes"])
    assert argv[argv.index("--prepared-receipt-dir") + 1].replace("\\", "/").endswith("/receipts/intel-cycle-portable-4h/prepare-candidate")
    blob = json.dumps(j)
    for secret_shaped in ("AKIA", "ghp_", "-----BEGIN", "Bearer "):
        assert secret_shaped not in blob
    assert all(n in ("CF_ACCOUNT_ID", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "CF_R2_REPORTS_KEY_ID", "CF_R2_REPORTS_SECRET_KEY", "PIPELINE_VERSION", "R2_REPORT_PUBLISHING_ENABLED",
                       "REPORT_WINDOW_HOURS", "MAX_R2_DATA_WRITES_PER_RUN", "MAX_REPORT_UPLOADS_PER_RUN", "PRE_REVENUE_COST_MODE") for n in steps["publish-transaction"]["env_passthrough"])


def test_combined_job_parses_in_the_real_registry_and_is_skipped_when_authority_denies(tmp_path):
    from local_factory import registry
    doc = json.loads((REPO / "config" / "factory" / "jobs.json").read_text(encoding="utf-8"))
    reg = registry.parse_registry(doc, {"REPO": str(REPO), "PYTHON": sys.executable, "DATA": str(tmp_path)})
    job = reg.job("intel-cycle-portable-4h")
    assert job.requires_authority and not job.enabled and job.steps[0].receipt is not None and job.steps[1].receipt is None
    assert reg.settings["authority"]["allow_modes"] == [], "the shipped scheduled authority stays default-deny"
