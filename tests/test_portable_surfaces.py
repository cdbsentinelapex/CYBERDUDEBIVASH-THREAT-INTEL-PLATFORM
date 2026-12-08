"""Multi-surface integrity before publication: one generation, consistent surfaces, an honest report index, no replay, safe retry.

Deterministic synthetic fixtures; no network, no credential. Tests that name ``needs_node`` execute the real Worker modules; the rest use the gate MOCK from
``test_portable_admission_evidence`` (it binds a PASS to the candidate's own sealed bytes) because they are about surface consistency and ledger bookkeeping.
"""
from __future__ import annotations

import json
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tests.pp_support import REPO
from tests.test_portable_admission_evidence import NOW, SLOT, doc, mock_gate, row

from portable_pipeline import admission as A, candidate as C, gateway_gate as GG, surfaces as SF, workspace as W
from portable_pipeline.util import iso

NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="Node.js is required to execute the real gateway Worker modules")
SLOT2 = "20261207T1600IST"


@pytest.fixture(scope="module")
def ws(tmp_path_factory):
    d = tmp_path_factory.mktemp("surf") / "ws"
    W.prepare(REPO, "HEAD", d, paths=("scripts", "config"))
    return d


@pytest.fixture
def mocked(monkeypatch):
    monkeypatch.setattr(A, "_worker_gate", mock_gate)


def entry(i, month="2026/12", size=None):
    rid = f"intel--{i:04d}"
    return {"id": rid, "url": f"https://intel.example.invalid/reports/{month}/{rid}.html", "path": f"/reports/{month}/{rid}.html", "title": f"CANARY-TITLE-{i}",
            "severity": "HIGH", "tlp": "TLP:CLEAR", "year_month": month.replace("/", "-"), "file_size": size, "timestamp": "2026-12-07T05:00:00Z"}


def index(entries, gen=None, **over):
    d = {"schema_version": "1.0", "generated_at": iso(gen or NOW - timedelta(minutes=30)), "total_reports": len(entries) + 100, "reports_listed": len(entries), "reports": entries}
    d.update(over)
    return d


def report_html(i):
    return f"<!doctype html><title>report {i}</title><p>synthetic report {i}</p>".encode()


def world(tmp, *, name="w", n=5, latest=None, feed=None, stamp=None, top10=None, apex=None, idx="default", reports=(0, 1), slot=SLOT, token=1, now=NOW):
    """Stage and seal a candidate. ``idx``: 'default' (consistent index over ``reports``), None (no index file) or an explicit document."""
    latest = latest if latest is not None else doc(n)
    st = Path(tmp) / f"{name}-stage"
    (st / "api" / "v1" / "intel").mkdir(parents=True)
    (st / "api" / "reports").mkdir(parents=True)
    s = stamp or latest
    (st / "api" / "feed_manifest.json").write_text(json.dumps(s))
    (st / "api" / "feed.json").write_text(json.dumps(feed if feed is not None else latest))
    (st / "api" / "v1" / "intel" / "latest.json").write_text(json.dumps(latest))
    if top10 is not None:
        (st / "api" / "v1" / "intel" / "top10.json").write_text(json.dumps(top10))
    if apex is not None:
        (st / "api" / "v1" / "intel" / "apex.json").write_text(json.dumps(apex))
    (st / "index.html").write_text("<!doctype html><title>x</title>")
    month = st / "reports" / "2026" / "12"
    for i in reports:
        month.parent.mkdir(parents=True, exist_ok=True)
        month.mkdir(exist_ok=True)
        (month / f"intel--{i:04d}.html").write_bytes(report_html(i))
    if idx == "default":
        idx = index([entry(i, size=len(report_html(i))) for i in reports] + [entry(900 + k, month="2026/11", size=1234) for k in range(3)])     # three older-month entries live in R2
    if idx is not None:
        (st / "api" / "reports" / "index.json").write_text(json.dumps(idx))
    return C.build(ws_for(tmp), st, Path(tmp) / name / "out", slot=slot, fence_token=token, commit="a" * 40, ingest_status="COMMITTED", ingest_evidence_sha256="e" * 64,
                   newest_source_item_at=iso(now - timedelta(hours=1)), synthetic=False, cfg=C.CandidateConfig(), max_age_minutes=60, clock=lambda: now)


_WS = {}


def ws_for(tmp):
    return _WS["ws"]


@pytest.fixture(autouse=True)
def _bind_ws(ws):
    _WS["ws"] = ws


def admit(c, sd, ws, now=NOW, **kw):
    return A.admit(Path(c["path"]), Path(sd), now=now, workspace=ws, **kw)


def codes(d):
    return set(d["reasons"])


# --------------------------------------------------------------------------------------------------------------- consistent world, report index
def test_a_consistent_generation_with_a_report_index_is_admitted_and_the_counts_are_disclosed(tmp_path, ws, mocked):
    d = admit(world(tmp_path), tmp_path / "st", ws)
    assert d["decision"] == "ALLOW" and d["checks"]["surfaces_consistent"] == "PASS"
    ri = d["surfaces"]["report_index"]
    assert ri["present"] and ri["entries"] == 5 and ri["verified_in_candidate"] == 2 and ri["external_references"] == 3 and ri["shipped_month_entries"] == 2   # older months are counted, not assumed good
    assert ri["would_be_withheld_by_worker"] == 3                          # ids 0 and 1 are served advisories; the 3 older-month entries are not: the Worker's catalog withholds them, disclosed not hidden
    assert d["surfaces"]["checks"] == {"cross_surface_consistency": "PASS", "report_index": "PASS", "generation_pointers": "PASS"}


def test_no_index_and_no_reports_is_fine_but_reports_without_an_index_are_refused(tmp_path, ws, mocked):
    none = admit(world(tmp_path, name="a", idx=None, reports=()), tmp_path / "s1", ws)
    assert none["decision"] == "ALLOW" and none["surfaces"]["checks"]["report_index"] == "ABSENT" and none["surfaces"]["report_index"] == {"present": False}
    orphan = admit(world(tmp_path, name="b", idx=None), tmp_path / "s2", ws)
    assert orphan["decision"] == "DENY" and codes(orphan) == {"REPORT_INDEX_MISSING"}


def test_an_index_entry_whose_report_is_missing_from_a_shipped_month_is_refused(tmp_path, ws, mocked):
    idx = index([entry(0, size=len(report_html(0))), entry(7, size=10)])                  # report 7 is not in the month directory the candidate ships
    d = admit(world(tmp_path, idx=idx), tmp_path / "st", ws)
    assert d["decision"] == "DENY" and codes(d) == {"REPORT_INDEX_MISSING_REFERENCED_REPORT"}


@pytest.mark.parametrize("mutate,expected", [
    (lambda i: i.update(reports_listed=9), "REPORT_INDEX_COUNT_MISMATCH"),
    (lambda i: i.update(total_reports=1), "REPORT_INDEX_TOTAL_INCONSISTENT"),
    (lambda i: i.update(total_reports="many"), "REPORT_INDEX_TOTAL_INCONSISTENT"),
    (lambda i: i.update(generated_at="yesterday"), "REPORT_INDEX_GENERATED_AT_INVALID"),
    (lambda i: i.update(generated_at=iso(NOW + timedelta(hours=4))), "REPORT_INDEX_GENERATED_AT_IN_FUTURE"),
    (lambda i: i["reports"].append(dict(i["reports"][0])) or i.update(reports_listed=3), "REPORT_INDEX_DUPLICATE_ID"),
    (lambda i: i["reports"][0].update(id=""), "REPORT_INDEX_ENTRY_ID_INVALID"),
    (lambda i: i["reports"][0].update(path="/reports/2026/12/intel--0042.html"), "REPORT_INDEX_ENTRY_INCONSISTENT"),
    (lambda i: i["reports"][0].update(year_month="2026-01"), "REPORT_INDEX_ENTRY_INCONSISTENT"),
    (lambda i: i["reports"][0].update(url="https://x.invalid/other.html"), "REPORT_INDEX_ENTRY_INCONSISTENT"),
    (lambda i: i["reports"][0].update(file_size=1), "REPORT_INDEX_FILE_SIZE_MISMATCH"),
])
def test_report_index_structure_and_entry_consistency_violations_are_refused(tmp_path, ws, mocked, mutate, expected):
    idx = index([entry(0, size=len(report_html(0))), entry(1, size=len(report_html(1)))])
    mutate(idx)
    d = admit(world(tmp_path, idx=idx), tmp_path / "st", ws)
    assert d["decision"] == "DENY" and expected in codes(d), d["reasons"]


@pytest.mark.parametrize("bad", [[], "x", {"reports": "nope"}, {"generated_at": iso(NOW)}])
def test_a_structurally_invalid_report_index_is_refused(tmp_path, ws, mocked, bad):
    d = admit(world(tmp_path, idx=bad, reports=()), tmp_path / "st", ws)
    assert d["decision"] == "DENY" and "REPORT_INDEX_STRUCTURE" in codes(d)


# --------------------------------------------------------------------------------------------------------------- generation pointers, mixed generations, consistency
def test_generation_pointers_must_agree_on_one_generation(tmp_path, ws, mocked):
    stale_stamp = doc(gen=NOW - timedelta(hours=1))                                          # a fresh enough stamp (payload fresh) over a newer canonical object
    d = admit(world(tmp_path, name="a", stamp=stale_stamp), tmp_path / "s1", ws)
    assert d["decision"] == "DENY" and codes(d) == {"GENERATION_POINTER_MISMATCH"} and d["surfaces"]["generation"]["stamp_vs_latest_s"] == pytest.approx(3300.0)
    other_run = index([entry(0, size=len(report_html(0)))], gen=NOW - timedelta(hours=7))   # a catalog built 6 h 55 min before the canonical object: another run
    d2 = admit(world(tmp_path, name="b", idx=other_run, reports=(0,)), tmp_path / "s2", ws)
    assert d2["decision"] == "DENY" and codes(d2) == {"GENERATION_POINTER_INDEX_MISMATCH"}
    near = index([entry(0, size=len(report_html(0)))], gen=NOW - timedelta(hours=5))
    assert admit(world(tmp_path, name="c", idx=near, reports=(0,)), tmp_path / "s3", ws)["decision"] == "ALLOW"          # within the allowed 6 h index window


def test_mixed_generation_surfaces_are_refused_before_publication(tmp_path, ws, mocked):
    mixed = world(tmp_path, apex=doc(gen=NOW - timedelta(minutes=45)), top10=doc(3))
    d = admit(mixed, tmp_path / "st", ws)
    assert d["decision"] == "DENY" and "SURFACE_CROSS_GENERATION_SNAPSHOTS" in codes(d) and d["surfaces"]["serving"]["generated_at_span_s"] == pytest.approx(2400.0)


def test_latest_and_the_canonical_feed_must_carry_the_same_advisories(tmp_path, ws, mocked):
    extra = doc(5)
    extra["items"].append(row(77))
    extra["count"] = 6
    d = admit(world(tmp_path, name="a", latest=extra, feed=doc(5), stamp=extra), tmp_path / "s1", ws)
    assert d["decision"] == "DENY" and "SURFACE_EXTRA_IN_SURFACE" in codes(d)
    fewer = doc(4)
    d2 = admit(world(tmp_path, name="b", latest=fewer, feed=doc(5), stamp=fewer), tmp_path / "s2", ws)
    assert d2["decision"] == "DENY" and "SURFACE_MISSING_FROM_SURFACE" in codes(d2)
    gone = world(tmp_path, name="c")
    (Path(gone["path"]) / C.PAYLOAD / "api" / "feed.json").unlink()
    assert any(r.startswith("CANDIDATE_INTEGRITY") for r in admit(gone, tmp_path / "s3", ws)["reasons"])      # removing a surface after sealing is an integrity failure first


def test_a_candidate_that_never_shipped_the_canonical_feed_is_refused_not_assumed_consistent(tmp_path, ws, mocked):
    st = Path(tmp_path) / "stage"
    (st / "api" / "v1" / "intel").mkdir(parents=True)
    (st / "api" / "feed_manifest.json").write_text(json.dumps(doc()))
    (st / "api" / "v1" / "intel" / "latest.json").write_text(json.dumps(doc()))
    (st / "index.html").write_text("<!doctype html><title>x</title>")
    c = C.build(ws, st, Path(tmp_path) / "out", slot=SLOT, fence_token=1, commit="a" * 40, ingest_status="COMMITTED", ingest_evidence_sha256="e" * 64,
                newest_source_item_at=iso(NOW - timedelta(hours=1)), synthetic=False, cfg=C.CandidateConfig(), max_age_minutes=60, clock=lambda: NOW)
    d = admit(c, tmp_path / "st", ws)
    assert d["decision"] == "DENY" and codes(d) == {"SURFACE_CANONICAL_FEED_MISSING"}


def test_the_manifest_binds_the_surfaces_so_a_swapped_object_is_an_integrity_failure(tmp_path, ws, mocked):
    c = world(tmp_path)
    (Path(c["path"]) / C.PAYLOAD / "api" / "v1" / "intel" / "latest.json").write_text(json.dumps(doc(5, gen=NOW - timedelta(minutes=1))))
    d = admit(c, tmp_path / "st", ws)
    assert d["decision"] == "DENY" and any(r.startswith("CANDIDATE_INTEGRITY:PAYLOAD_TAMPERED") for r in d["reasons"]) and d["surfaces"] == {}


# --------------------------------------------------------------------------------------------------------------- replay, interrupted publication, idempotent retry
def test_historical_replay_is_refused_a_generation_must_be_strictly_newer_than_the_last_published(tmp_path, ws, mocked):
    sd = tmp_path / "st"
    first = world(tmp_path, name="a")
    rid = admit(first, sd, ws, reserve=True)["reservation"]["reservation_id"]
    A.confirm(sd, rid, "PUBLISHED", now=NOW + timedelta(minutes=1))
    later = NOW + timedelta(hours=4)
    replay = admit(world(tmp_path, name="b", latest=doc(5, gen=NOW - timedelta(minutes=30)), slot=SLOT2, token=2, now=later), sd, ws, now=later)
    assert replay["decision"] == "DENY" and "GENERATION_REGRESSION" in codes(replay)              # older intelligence under a newer slot: historical replay
    same = admit(world(tmp_path, name="c", latest=doc(5), slot=SLOT2, token=3, now=later), sd, ws, now=later)
    assert same["decision"] == "DENY" and "GENERATION_ALREADY_PUBLISHED" in codes(same)           # the identical generation again is not new intelligence
    fresh = admit(world(tmp_path, name="d", latest=doc(5, gen=later - timedelta(minutes=5)), slot=SLOT2, token=4, now=later), sd, ws, now=later)
    assert fresh["decision"] == "ALLOW"
    assert json.loads((sd / "admission_ledger.json").read_text())["last_published_generation_at"] == iso(NOW - timedelta(minutes=5))


def test_an_interrupted_publication_blocks_the_slot_until_an_operator_decides_and_old_evidence_dies_with_it(tmp_path, ws, mocked):
    sd = tmp_path / "st"
    c = world(tmp_path)
    d1 = admit(c, sd, ws, reserve=True)
    rid1, ev1 = d1["reservation"]["reservation_id"], d1["evidence"]
    blocked = admit(c, sd, ws, now=NOW + timedelta(minutes=5), reserve=True)                       # the publisher crashed: unknown whether customers saw anything
    assert blocked["decision"] == "DENY" and "RESERVATION_UNRESOLVED" in codes(blocked)
    assert A.resolve_slot(sd, SLOT, action="release", now=NOW + timedelta(minutes=6))["ok"]
    d2 = admit(c, sd, ws, now=NOW + timedelta(minutes=7), reserve=True)
    rid2, ev2 = d2["reservation"]["reservation_id"], d2["evidence"]
    assert d2["decision"] == "ALLOW" and rid2 != rid1 and ev2["evidence_sha256"] != ev1["evidence_sha256"]
    old = A.verify_admission(Path(c["path"]), sd, ev1, rid1, expect_worker_commit=None, now=NOW + timedelta(minutes=8), workspace=ws, mark=False)
    assert old["decision"] == "INVALID" and "RESERVATION_UNKNOWN" in codes(old)                    # the abandoned reservation's evidence is dead
    cross = A.verify_admission(Path(c["path"]), sd, ev1, rid2, expect_worker_commit=None, now=NOW + timedelta(minutes=8), workspace=ws, mark=False)
    assert "EVIDENCE_NOT_ANCHORED_IN_LEDGER" in codes(cross)                                       # nor can it ride on the new reservation


def test_a_failed_publication_is_retried_idempotently_and_a_published_one_never_repeats(tmp_path, ws, mocked):
    sd = tmp_path / "st"
    c = world(tmp_path)
    rid = admit(c, sd, ws, reserve=True)["reservation"]["reservation_id"]
    assert A.confirm(sd, rid, "FAILED", now=NOW + timedelta(minutes=1))["ok"]                      # nothing reached customers
    retry = admit(c, sd, ws, now=NOW + timedelta(minutes=2), reserve=True)
    assert retry["decision"] == "ALLOW"
    assert A.confirm(sd, retry["reservation"]["reservation_id"], "PUBLISHED", now=NOW + timedelta(minutes=3))["ok"]
    again = admit(c, sd, ws, now=NOW + timedelta(minutes=4), reserve=True)
    assert again["decision"] == "DENY" and {"CANDIDATE_CONSUMED", "GENERATION_ALREADY_PUBLISHED"} <= codes(again) and again["reservation"] is None
    led = json.loads((sd / "admission_ledger.json").read_text())
    assert len(led["published_history"]) == 1 and led["reservations"] == {}                         # exactly one publication recorded; no dangling reservation


# --------------------------------------------------------------------------------------------------------------- the Worker's own predicates over the report index
@needs_node
def test_the_report_index_is_walked_by_the_workers_classification_predicate(tmp_path):
    ok = tmp_path / "ok.json"
    ok.write_text(json.dumps(index([entry(0, size=1)])))
    bad = tmp_path / "bad.json"
    amber = entry(1, size=1)
    amber["tlp"] = "TLP:AMBER"
    bad.write_text(json.dumps(index([entry(0, size=1), amber])))
    unlabeled = tmp_path / "unlabeled.json"
    e = entry(2, size=1)
    del e["tlp"]
    unlabeled.write_text(json.dumps(index([e])))
    rep = GG.evaluate({"reports": ok}, now=NOW)
    assert rep["available"] and rep["surfaces"]["reports"]["http_status"] == 200 and rep["surfaces"]["reports"]["servable"]
    for f in (bad, unlabeled):
        r = GG.evaluate({"reports": f}, now=NOW)["surfaces"]["reports"]
        assert r["http_status"] == 503 and r["reason"] == "public_classification_unverified" and r["gate"] == "tlp", f.name
    stale_ok = GG.evaluate({"reports": ok}, now=NOW + timedelta(days=30))["surfaces"]["reports"]
    assert stale_ok["http_status"] == 200                                                          # the Worker applies no freshness predicate to the catalog; pointers are surfaces.py's job


@needs_node
def test_real_worker_admission_runs_over_the_index_and_reports_its_role(tmp_path, ws):
    d = admit(world(tmp_path), tmp_path / "st", ws)
    assert d["decision"] == "ALLOW" and d["worker_gate"]["roles"]["reports"]["http_status"] == 200 and d["worker_gate"]["roles"]["latest"]["http_status"] == 200
    assert d["worker_gate"]["absent_roles"] == ["pro", "apex", "top10"]                           # `reports` is optional and never listed as absent
    assert {"latest", "reports"} <= set(d["evidence"]["served"]) and d["evidence"]["served"]["reports"]["path"] == "api/reports/index.json"


# --------------------------------------------------------------------------------------------------------------- the standalone command
def test_cli_verify_surfaces_reports_consistency_and_exit_codes(tmp_path, ws, capsys):
    from portable_pipeline import cli, exitcodes as X
    good = world(tmp_path, name="g")
    assert cli.main(["verify-surfaces", "--candidate", good["path"], "--now", iso(NOW)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["reason"] == "SURFACES_CONSISTENT" and out["summary"]["report_index"]["verified_in_candidate"] == 2 and out["published"] is False
    bad = world(tmp_path, name="b", idx=index([entry(0, size=len(report_html(0))), entry(7, size=1)]))
    assert cli.main(["verify-surfaces", "--candidate", bad["path"], "--now", iso(NOW)]) == X.INTEGRITY_FAILURE
    assert json.loads(capsys.readouterr().out)["summary"]["reasons"] == ["REPORT_INDEX_MISSING_REFERENCED_REPORT"]
    (Path(good["path"]) / C.PAYLOAD / "index.html").write_text("tampered")
    assert cli.main(["verify-surfaces", "--candidate", good["path"], "--now", iso(NOW)]) == X.INTEGRITY_FAILURE
    assert "CANDIDATE_INTEGRITY" in json.loads(capsys.readouterr().out)["reason"]
