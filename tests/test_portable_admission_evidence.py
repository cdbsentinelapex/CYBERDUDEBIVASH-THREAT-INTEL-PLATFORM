"""Admission evidence and the publication-time gate (``verify-admission``): a gateway PASS is evidence bound to exact bytes, a generation, a Worker-source version
and a clock; it is never reusable, never stale-tolerant, and never publication authority.

Deterministic synthetic fixtures; no network, no credential, no production read. Tests marked ``needs_node`` run the REAL Worker predicates (they are the only way to
prove publication-time freshness is re-judged by the Worker's own code). Tests without it use ``mock_gate``, a MOCK that binds a PASS to the candidate's own sealed bytes;
they prove the bookkeeping, not the Worker.
"""
from __future__ import annotations

import json
import shutil
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tests.pp_support import REPO

from portable_pipeline import admission as A, candidate as C, cli, evidence as E, exitcodes as X, gateway_gate as GG, workspace as W
from portable_pipeline.util import canonical_json, iso, sha256_bytes

NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="Node.js is required to execute the real gateway Worker modules")
NOW = datetime(2026, 12, 7, 6, 30, 0, tzinfo=timezone.utc)
SLOT = "20261207T1200IST"
HEAD = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture(scope="module")
def ws(tmp_path_factory):
    d = tmp_path_factory.mktemp("evid") / "ws"
    W.prepare(REPO, "HEAD", d, paths=("scripts", "config"))
    return d


def row(i):
    return {"id": f"intel--{i:04d}", "title": f"CANARY-TITLE-{i}", "source_url": f"https://example.invalid/a/{i}", "timestamp": "2026-12-07T05:00:00Z", "severity": "HIGH",
            "tlp": "TLP:CLEAR", "cves": [f"CVE-2026-{1000 + i}"]}


def doc(n=5, gen=None):
    return {"generated_at": iso(gen or NOW - timedelta(minutes=5)), "count": n, "items": [row(i) for i in range(n)]}


def mock_gate(candidate_dir, now, cfg):
    """MOCK, not the Worker: PASS for ``latest`` bound to the candidate's sealed bytes (see module docstring)."""
    d = Path(candidate_dir)
    m = json.loads((d / C.MANIFEST_NAME).read_text())
    rel = "api/v1/intel/latest.json"
    sha = {f["path"]: f["sha256"] for f in m["files"]}[rel]
    latest = json.loads((d / C.PAYLOAD / rel).read_text())
    return {"ok": True, "reasons": [], "evaluated": True, "roles": {"latest": {"path": rel, "sha256": sha, "http_status": 200, "gate": "ok", "reason": None, "records": latest["count"]}},
            "absent_roles": ["pro", "apex", "top10"], "worker_sources": GG.worker_source_digests(REPO), "unavailable_reason": None,
            "limits": {"max_manifest_age_hours": 6, "max_future_skew_hours": 3}, "latest_health": {"generated_at": latest["generated_at"], "status": "healthy"},
            "gate_schema": GG.SCHEMA}


@pytest.fixture
def mocked(monkeypatch):
    monkeypatch.setattr(A, "_worker_gate", mock_gate)


def stage(tmp, latest, name="stage", stamp=None):
    st = Path(tmp) / name
    (st / "api" / "v1" / "intel").mkdir(parents=True)
    s = stamp or doc(gen=NOW - timedelta(minutes=5))
    (st / "api" / "feed_manifest.json").write_text(json.dumps(s))
    (st / "api" / "feed.json").write_text(json.dumps(s))
    (st / "api" / "v1" / "intel" / "latest.json").write_text(json.dumps(latest))
    (st / "index.html").write_text("<!doctype html><title>x</title>")
    return st


def build(ws, tmp, latest=None, *, name="c", slot=SLOT, token=1, now=NOW, max_age=60, stamp=None):
    latest = latest if latest is not None else doc()
    return C.build(ws, stage(tmp, latest, name + "-st", stamp=stamp or latest), Path(tmp) / name / "out", slot=slot, fence_token=token, commit="a" * 40, ingest_status="COMMITTED",
                   ingest_evidence_sha256="e" * 64, newest_source_item_at=iso(now - timedelta(hours=1)), synthetic=False, cfg=C.CandidateConfig(), max_age_minutes=max_age,
                   clock=lambda: now)


def reserve(c, sd, ws, now=NOW, **kw):
    d = A.admit(Path(c["path"]), sd, now=now, workspace=ws, reserve=True, **kw)
    assert d["decision"] == "ALLOW", d["reasons"]
    return d["reservation"]["reservation_id"], d["evidence"]


def verify(c, sd, ws, rid, ev, *, now=NOW, commit=HEAD, **kw):
    return A.verify_admission(Path(c["path"]), sd, ev, rid, expect_worker_commit=commit, now=now, workspace=ws, **kw)


def reasons(rep):
    return set(rep["reasons"])


# ------------------------------------------------------------------------------------------------------------- evidence is issued, bound and non-authoritative
def test_allow_issues_sealed_evidence_bound_to_candidate_bytes_generation_and_worker_sources(ws, tmp_path, mocked):
    c = build(ws, tmp_path)
    rid, ev = reserve(c, tmp_path / "st", ws)
    assert E.self_check(ev) == (True, "OK")
    assert ev["candidate_id"] == c["manifest"]["candidate_id"] and ev["manifest_sha256"] == c["manifest_sha256"] and ev["slot"] == SLOT
    latest_sha = {f["path"]: f["sha256"] for f in c["manifest"]["files"]}["api/v1/intel/latest.json"]
    assert ev["served"]["latest"]["sha256"] == latest_sha and ev["generation"]["latest_generated_at"] == doc()["generated_at"]
    assert ev["generation"]["id"] == E.generation_id(ev["candidate_id"], c["manifest"]["payload"]["generated_at"], ev["generation"]["latest_generated_at"], latest_sha)
    assert ev["worker"]["sources"] == GG.worker_source_digests(REPO) and all(ev["worker"]["sources"].values())
    assert ev["authorizes_publication"] is False and "protected_publication_authorization" in ev["requires"]
    ledger = json.loads((tmp_path / "st" / "admission_ledger.json").read_text())
    assert ledger["reservations"][SLOT]["evidence_sha256"] == ev["evidence_sha256"]            # the anchor lives in the ledger, written under the admission lock


def test_valid_means_evidence_holds_and_never_authorizes_or_publishes(ws, tmp_path, mocked):
    c = build(ws, tmp_path)
    rid, ev = reserve(c, tmp_path / "st", ws)
    rep = verify(c, tmp_path / "st", ws, rid, ev, now=NOW + timedelta(minutes=2))
    assert rep["decision"] == "VALID" and rep["reasons"] == [] and rep["publishes"] is False and rep["authorizes_publication"] is False
    assert rep["requires"] == ["protected_publication_authorization"] and rep["deployed_worker"]["ok"] is True
    assert all(v == "PASS" for v in rep["checks"].values())


def test_evidence_lifetime_is_the_earliest_of_ttl_candidate_expiry_and_the_workers_freshness_window(ws, tmp_path, mocked):
    c = build(ws, tmp_path)                                                                           # latest is 5 min old: window closes in 5 h 55 min; candidate expires in 60 min
    _, ev = reserve(c, tmp_path / "a", ws)
    assert ev["valid_until"] == iso(NOW + timedelta(minutes=15))                                       # ttl
    near = build(ws, tmp_path, doc(gen=NOW - timedelta(hours=5, minutes=50)), name="n", max_age=600)  # window closes in 10 min < ttl
    _, ev2 = reserve(near, tmp_path / "b", ws)
    assert ev2["valid_until"] == iso(NOW + timedelta(minutes=10))
    short = build(ws, tmp_path, name="s", max_age=5)                                                   # candidate expires in 5 min < ttl
    _, ev3 = reserve(short, tmp_path / "c", ws)
    assert ev3["valid_until"] == iso(NOW + timedelta(minutes=5))


def test_tlp_coverage_impact_is_recorded_not_hidden(ws, tmp_path, mocked):
    latest = doc()
    latest["items"].append({**row(99), "tlp": "TLP:RED"})
    latest["count"] = len(latest["items"])
    c = build(ws, tmp_path, latest)                                                                    # the TLP boundary removes the RED record while building
    _, ev = reserve(c, tmp_path / "st", ws)
    assert ev["tlp"]["records_removed"] >= 1 and ev["tlp"]["reduced_coverage"] is True
    assert "intel--0099" not in (Path(c["path"]) / C.PAYLOAD / "api/v1/intel/latest.json").read_text()


# ------------------------------------------------------------------------------------------------------------- evidence cannot be forged, replayed or retargeted
def test_edited_evidence_fails_its_own_hash_and_a_resealed_forgery_fails_the_ledger_anchor(ws, tmp_path, mocked):
    c = build(ws, tmp_path)
    rid, ev = reserve(c, tmp_path / "st", ws)
    edited = {**ev, "valid_until": iso(NOW + timedelta(days=30))}
    assert "EVIDENCE_HASH_MISMATCH" in reasons(verify(c, tmp_path / "st", ws, rid, edited))
    forged = E.seal({k: v for k, v in edited.items() if k != E.HASH_KEY})                              # an attacker recomputes the self-hash
    rep = verify(c, tmp_path / "st", ws, rid, forged)
    assert rep["decision"] == "INVALID" and "EVIDENCE_NOT_ANCHORED_IN_LEDGER" in reasons(rep)


def test_evidence_that_claims_publication_authority_is_rejected(ws, tmp_path, mocked):
    c = build(ws, tmp_path)
    rid, ev = reserve(c, tmp_path / "st", ws)
    claim = E.seal({k: v for k, v in {**ev, "authorizes_publication": True}.items() if k != E.HASH_KEY})
    assert "EVIDENCE_CLAIMS_AUTHORITY" in reasons(verify(c, tmp_path / "st", ws, rid, claim))


@pytest.mark.parametrize("bad", [None, [], "x", {}, {"schema": "cdb_admission_evidence/1"}])
def test_missing_or_malformed_evidence_is_invalid(ws, tmp_path, mocked, bad):
    c = build(ws, tmp_path)
    rid, _ = reserve(c, tmp_path / "st", ws)
    rep = verify(c, tmp_path / "st", ws, rid, bad)
    assert rep["decision"] == "INVALID" and any(r.startswith("EVIDENCE_") for r in rep["reasons"])


def test_evidence_is_not_reusable_against_another_candidate_even_for_the_same_slot(ws, tmp_path, mocked):
    a = build(ws, tmp_path, name="a")
    b = build(ws, tmp_path, doc(6), name="b")                                                          # same slot, different bytes
    rid, ev = reserve(a, tmp_path / "st", ws)
    rep = verify(b, tmp_path / "st", ws, rid, ev)
    assert rep["decision"] == "INVALID" and {"EVIDENCE_MISMATCH:candidate_id", "EVIDENCE_MISMATCH:manifest_sha256", "EVIDENCE_MISMATCH:generation"} <= reasons(rep)


def test_evidence_is_not_reusable_for_another_slot_or_reservation(ws, tmp_path, mocked):
    a = build(ws, tmp_path, name="a")
    rid, ev = reserve(a, tmp_path / "st", ws)
    other = build(ws, tmp_path, doc(7), name="o", slot="20261207T1600IST", token=2, now=NOW + timedelta(hours=4))
    rid2, ev2 = reserve(other, tmp_path / "st", ws, now=NOW + timedelta(hours=4))
    swapped = verify(other, tmp_path / "st", ws, rid2, ev, now=NOW + timedelta(hours=4))
    assert swapped["decision"] == "INVALID" and "EVIDENCE_NOT_ANCHORED_IN_LEDGER" in reasons(swapped)
    assert "EVIDENCE_NOT_FOR_THIS_RESERVATION" in reasons(swapped)
    assert verify(other, tmp_path / "st", ws, "no-such-reservation", ev2, now=NOW + timedelta(hours=4))["decision"] == "INVALID"


def test_candidate_mutated_after_certification_is_refused_even_if_the_manifest_is_resealed(ws, tmp_path, mocked):
    c = build(ws, tmp_path)
    rid, ev = reserve(c, tmp_path / "st", ws)
    d = Path(c["path"])
    latest = d / C.PAYLOAD / "api/v1/intel/latest.json"
    forged = doc()
    forged["items"][0]["severity"] = "CRITICAL"                                                         # same advisories and identity: no consistency check can notice
    latest.write_text(json.dumps(forged))
    plain = verify(c, tmp_path / "st", ws, rid, ev)                                                    # bytes no longer match the sealed manifest
    assert plain["decision"] == "INVALID" and any(r.startswith("CANDIDATE_INTEGRITY") for r in plain["reasons"])
    m = json.loads((d / C.MANIFEST_NAME).read_text())                                                  # the attacker also rewrites the manifest, its id and its hash file
    for f in m["files"]:
        if f["path"] == "api/v1/intel/latest.json":
            f["sha256"], f["bytes"] = sha256_bytes(latest.read_bytes()), latest.stat().st_size
    m["candidate_id"] = sha256_bytes(canonical_json({"slot": m["slot"], "fence_token": m["fence_token"], "commit": m["commit"], "files": m["files"]}))[:32]
    raw = json.dumps(m, indent=2, sort_keys=True, ensure_ascii=False, allow_nan=False).encode()
    (d / C.MANIFEST_NAME).write_bytes(raw)
    (d / C.HASH_NAME).write_text(sha256_bytes(raw) + "\n")
    assert C.verify(d)["ok"] is True                                                                   # a fully consistent forgery: only the evidence can expose it
    rep = verify(c, tmp_path / "st", ws, rid, ev)
    assert rep["decision"] == "INVALID" and {"EVIDENCE_MISMATCH:candidate_id", "EVIDENCE_MISMATCH:manifest_sha256", "EVIDENCE_MISMATCH:served_bytes:latest"} <= reasons(rep)


def test_a_gate_that_judged_different_bytes_than_the_candidate_seals_yields_no_evidence(ws, tmp_path, monkeypatch):
    def liar(d, n, c):
        g = mock_gate(d, n, c)
        g["roles"]["latest"]["sha256"] = "f" * 64
        return g
    monkeypatch.setattr(A, "_worker_gate", liar)
    c = build(ws, tmp_path)
    d = A.admit(Path(c["path"]), tmp_path / "st", now=NOW, workspace=ws, reserve=True)
    assert d["decision"] == "DENY" and "WORKER_JUDGED_DIFFERENT_BYTES:latest" in d["reasons"] and d["reservation"] is None and d["evidence"] is None


def test_gate_output_without_a_freshness_window_or_latest_binding_yields_no_evidence(ws, tmp_path, monkeypatch):
    cases = ((lambda g: g.pop("latest_health"), "EVIDENCE_NO_FRESHNESS_WINDOW"), (lambda g: g.pop("limits"), "EVIDENCE_NO_FRESHNESS_WINDOW"),
             (lambda g: g["roles"].clear(), "EVIDENCE_UNBOUND:latest"))
    for n, (mutate, code) in enumerate(cases):
        def gate(d, n, c, mutate=mutate):
            g = mock_gate(d, n, c)
            mutate(g)
            return g
        monkeypatch.setattr(A, "_worker_gate", gate)
        d = A.admit(Path(build(ws, tmp_path, name=f"case{n}")["path"]), tmp_path / f"st{n}", now=NOW, workspace=ws)
        assert d["decision"] == "DENY" and code in d["reasons"] and d["evidence"] is None


# ------------------------------------------------------------------------------------------------------------- time: expiry, future, clock, publication-time recheck
def test_expired_evidence_and_expired_reservation_are_refused(ws, tmp_path, mocked):
    c = build(ws, tmp_path, max_age=240)
    rid, ev = reserve(c, tmp_path / "st", ws)
    late = verify(c, tmp_path / "st", ws, rid, ev, now=NOW + timedelta(minutes=16))
    assert "EVIDENCE_EXPIRED" in reasons(late) and late["decision"] == "INVALID"
    assert "RESERVATION_EXPIRED" in reasons(verify(c, tmp_path / "st", ws, rid, ev, now=NOW + timedelta(minutes=31)))
    assert verify(c, tmp_path / "st", ws, rid, ev, now=NOW + timedelta(minutes=15))["decision"] == "VALID"           # the last instant is inclusive, like the Worker's window


def test_evidence_from_the_future_and_a_clock_that_went_backwards_are_refused(ws, tmp_path, mocked):
    c = build(ws, tmp_path)
    rid, ev = reserve(c, tmp_path / "st", ws)
    back = verify(c, tmp_path / "st", ws, rid, ev, now=NOW - timedelta(minutes=10))
    assert {"EVIDENCE_FROM_FUTURE", "CLOCK_REGRESSION"} <= reasons(back) and back["decision"] == "INVALID"
    assert verify(c, tmp_path / "st", ws, rid, ev, now=NOW - timedelta(seconds=100))["decision"] == "VALID"          # within the configured skew (120 s)


def test_a_clock_behind_the_ledger_cannot_admit_and_an_operator_reset_is_recorded(ws, tmp_path, mocked):
    sd = tmp_path / "st"
    c1 = build(ws, tmp_path, name="a")
    rid, _ = reserve(c1, sd, ws)
    A.confirm(sd, rid, "FAILED", now=NOW + timedelta(hours=1))                                          # the ledger has now seen NOW + 1 h
    again = A.admit(Path(c1["path"]), sd, now=NOW, workspace=ws)
    assert again["decision"] == "DENY" and "CLOCK_REGRESSION" in again["reasons"]
    assert A.resolve_slot(sd, "-", action="reset_clock_floor", now=NOW)["ok"]
    assert A.admit(Path(c1["path"]), sd, now=NOW, workspace=ws)["decision"] == "ALLOW"
    led = json.loads((sd / "admission_ledger.json").read_text())
    assert led["operator_actions"][-1]["action"] == "reset_clock_floor" and led["operator_actions"][-1]["had_entry"] is True


@needs_node
def test_freshness_is_rejudged_by_the_real_worker_at_publication_time(ws, tmp_path):
    latest = doc(gen=NOW - timedelta(hours=5, minutes=50))
    c = build(ws, tmp_path, latest, max_age=600)
    sd = tmp_path / "st"
    rid, ev = reserve(c, sd, ws)
    assert ev["valid_until"] == iso(NOW + timedelta(minutes=10))
    ok = verify(c, sd, ws, rid, ev, now=NOW + timedelta(minutes=9))
    assert ok["decision"] == "VALID" and ok["worker_gate"]["roles"]["latest"]["http_status"] == 200
    stale = verify(c, sd, ws, rid, ev, now=NOW + timedelta(minutes=11), mark=False)                    # six hours and a minute after the canonical stamp
    assert stale["decision"] == "INVALID" and "WORKER_WOULD_REFUSE:latest:intelligence_stale" in reasons(stale) and "EVIDENCE_EXPIRED" in reasons(stale)


@needs_node
def test_exact_six_hour_boundary_is_worker_fresh_but_leaves_evidence_no_lifetime(ws, tmp_path):
    at = build(ws, tmp_path, doc(gen=NOW - timedelta(hours=6)), name="at", max_age=600)                  # the sealed stamp is the canonical stamp: 6 h exactly, inclusive
    d = A.admit(Path(at["path"]), tmp_path / "s1", now=NOW, workspace=ws, reserve=True)
    assert d["worker_gate"]["roles"]["latest"]["http_status"] == 200                                   # the Worker still serves it at this very instant...
    assert d["decision"] == "DENY" and d["reasons"] == ["EVIDENCE_WINDOW_ALREADY_CLOSED"] and d["reservation"] is None   # ...and not one second later: nothing to rely on
    early = NOW - timedelta(minutes=10)                                                                  # built while still fresh, admitted 1 s past the Worker's window
    over = build(ws, tmp_path, doc(gen=NOW - timedelta(hours=6, seconds=1)), name="over", max_age=600, now=early)
    assert over["manifest"]["publishable"] is True
    d2 = A.admit(Path(over["path"]), tmp_path / "s2", now=NOW, workspace=ws)
    assert d2["decision"] == "DENY" and "WORKER_WOULD_REFUSE:latest:intelligence_stale" in d2["reasons"] and "PAYLOAD_STALE" in d2["reasons"]
    inside = build(ws, tmp_path, doc(gen=NOW - timedelta(hours=5, minutes=59)), name="in", max_age=600)
    d3 = A.admit(Path(inside["path"]), tmp_path / "s3", now=NOW, workspace=ws)
    assert d3["decision"] == "ALLOW" and d3["evidence"]["valid_until"] == iso(NOW + timedelta(minutes=1))


# ------------------------------------------------------------------------------------------------------------- deployed-Worker parity
def clone_sources(tmp, *, alter=None, commit=True):
    """A tiny git repo holding this checkout's Worker sources (optionally one altered): stands in for the clone that holds the deployed commit."""
    repo = Path(tmp) / "deployed"
    for rel in GG.PARITY_SOURCES:
        dst = repo / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes((REPO / rel).read_bytes())
    if alter:
        (repo / alter).write_bytes((repo / alter).read_bytes() + b"\n// differs\n")
    git = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run([*git, "init", "-q"], check=True)
    subprocess.run([*git, "add", "-A"], check=True)
    subprocess.run([*git, "commit", "-q", "-m", "x"], check=True)
    return repo, subprocess.run([*git, "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()


def test_parity_with_the_deployed_commit_is_required_and_a_missing_commit_is_not_a_pass(ws, tmp_path, mocked):
    c = build(ws, tmp_path)
    rid, ev = reserve(c, tmp_path / "st", ws)
    none = verify(c, tmp_path / "st", ws, rid, ev, commit=None, mark=False)
    assert none["decision"] == "INVALID" and "DEPLOYED_WORKER_PARITY_NOT_ESTABLISHED" in reasons(none) and none["checks"]["deployed_worker_parity"] == "NOT_VERIFIED"
    for bad, code in (("not-a-commit", "DEPLOYED_WORKER_PARITY_MALFORMED_COMMIT"), ("0" * 40, "DEPLOYED_WORKER_PARITY_UNVERIFIABLE")):
        assert code in reasons(verify(c, tmp_path / "st", ws, rid, ev, commit=bad, mark=False))


def test_a_deployed_worker_whose_sources_differ_is_refused_naming_the_files(ws, tmp_path, mocked):
    c = build(ws, tmp_path)
    rid, ev = reserve(c, tmp_path / "st", ws)
    same, same_commit = clone_sources(tmp_path / "same")
    assert verify(c, tmp_path / "st", ws, rid, ev, commit=same_commit, parity_repo=same, mark=False)["decision"] == "VALID"
    drift, drift_commit = clone_sources(tmp_path / "drift", alter="workers/intel-gateway/src/freshness-contract.js")
    rep = verify(c, tmp_path / "st", ws, rid, ev, commit=drift_commit, parity_repo=drift, mark=False)
    assert rep["decision"] == "INVALID" and "DEPLOYED_WORKER_PARITY_DIFFERS" in reasons(rep)
    assert rep["deployed_worker"]["differing"] == ["workers/intel-gateway/src/freshness-contract.js"]


def test_this_branchs_worker_sources_equal_the_r10_main_commit_when_the_clone_holds_it():
    r10 = "91d4c53bc5fe53196277e133c18d8be02a8c0867"
    held = subprocess.run(["git", "-C", str(REPO), "cat-file", "-e", r10], capture_output=True).returncode == 0
    if not held:
        pytest.skip("this clone does not hold the R10 main commit (shallow); parity cannot be established here")
    par = GG.deployed_parity(r10)
    assert par["ok"] is True and par["differing"] == [] and par["unverifiable"] == []


def test_a_gate_source_change_between_admission_and_publication_invalidates_the_evidence(ws, tmp_path, monkeypatch):
    c = build(ws, tmp_path)
    monkeypatch.setattr(A, "_worker_gate", mock_gate)
    rid, ev = reserve(c, tmp_path / "st", ws)

    def drifted(d, n, cfg):
        g = mock_gate(d, n, cfg)
        g["worker_sources"] = {**g["worker_sources"], "workers/intel-gateway/src/stale-feed-policy.js": "1" * 64}
        return g
    monkeypatch.setattr(A, "_worker_gate", drifted)
    rep = verify(c, tmp_path / "st", ws, rid, ev, mark=False)
    assert rep["decision"] == "INVALID" and "EVIDENCE_MISMATCH:worker_sources" in reasons(rep)


# ------------------------------------------------------------------------------------------------------------- bypass attempts
def test_without_node_there_is_no_evidence_no_reservation_and_no_valid_verification(ws, tmp_path):
    c = build(ws, tmp_path)
    cfg = A.AdmissionConfig(node_executable="definitely-not-a-real-node-binary")
    d = A.admit(Path(c["path"]), tmp_path / "st", now=NOW, workspace=ws, cfg=cfg, reserve=True)
    assert d["decision"] == "DENY" and d["reservation"] is None and d["evidence"] is None and any(r.startswith("WORKER_GATE_UNEVALUATED") for r in d["reasons"])
    assert not (tmp_path / "st" / "admission_ledger.json").exists() or not json.loads((tmp_path / "st" / "admission_ledger.json").read_text())["reservations"]


def test_direct_library_evaluation_cannot_produce_evidence_for_a_denied_candidate(ws, tmp_path, monkeypatch):
    monkeypatch.setattr(A, "_worker_gate", lambda d, n, c: {"ok": False, "evaluated": True, "reasons": ["WORKER_WOULD_REFUSE:latest:intelligence_stale"], "roles": {}, "absent_roles": [],
                                                           "worker_sources": {}, "unavailable_reason": None})
    c = build(ws, tmp_path)
    dec = A.evaluate(Path(c["path"]), NOW, A.Ledger(tmp_path / "st"), A.AdmissionConfig(), freshness_module=A._freshness(ws))
    assert dec.allow is False and dec.evidence is None


def test_verify_admission_without_a_reservation_is_invalid_and_writes_nothing(ws, tmp_path, mocked):
    c = build(ws, tmp_path)
    _, ev = reserve(c, tmp_path / "a", ws)
    rep = verify(c, tmp_path / "b", ws, "deadbeef", ev)                                                  # a state dir that never reserved anything
    assert rep["decision"] == "INVALID" and "RESERVATION_UNKNOWN" in reasons(rep)
    assert not (tmp_path / "b" / "admission_ledger.json").exists()


def test_a_second_publisher_cannot_hold_the_slot_and_a_consumed_reservation_cannot_be_reverified(ws, tmp_path, mocked):
    sd = tmp_path / "st"
    c = build(ws, tmp_path)
    rid, ev = reserve(c, sd, ws)
    assert A.admit(Path(c["path"]), sd, now=NOW, workspace=ws, reserve=True)["decision"] == "DENY"
    assert verify(c, sd, ws, rid, ev)["decision"] == "VALID"
    A.confirm(sd, rid, "PUBLISHED", now=NOW + timedelta(minutes=1))
    replay = verify(c, sd, ws, rid, ev, now=NOW + timedelta(minutes=2))
    assert replay["decision"] == "INVALID" and "RESERVATION_UNKNOWN" in reasons(replay)


def test_publishing_without_the_publication_time_gate_is_recorded_as_a_violation(ws, tmp_path, mocked):
    sd = tmp_path / "st"
    c = build(ws, tmp_path, name="a")
    rid, _ = reserve(c, sd, ws)
    res = A.confirm(sd, rid, "PUBLISHED", now=NOW + timedelta(minutes=1))                                # the authority wrote to customers and never called verify-admission
    assert res["ok"] and res["warnings"] == ["PUBLISHED_WITHOUT_PRE_PUBLICATION_VERIFICATION"]
    led = json.loads((sd / "admission_ledger.json").read_text())
    assert led["unverified_publications"][-1]["candidate_id"] == c["manifest"]["candidate_id"] and led["last_published_slot"] == SLOT   # the truth is kept (no duplicate publication)
    c2 = build(ws, tmp_path, doc(6, gen=NOW + timedelta(hours=4, minutes=-5)), name="b", slot="20261207T1600IST", token=2, now=NOW + timedelta(hours=4))
    rid2, ev2 = reserve(c2, sd, ws, now=NOW + timedelta(hours=4))
    assert verify(c2, sd, ws, rid2, ev2, now=NOW + timedelta(hours=4, minutes=1))["decision"] == "VALID"
    assert A.confirm(sd, rid2, "PUBLISHED", now=NOW + timedelta(hours=4, minutes=2))["warnings"] == []   # the verified path is clean


def test_a_dry_run_verification_leaves_no_mark_so_a_later_publication_is_still_reported(ws, tmp_path, mocked):
    sd = tmp_path / "st"
    c = build(ws, tmp_path)
    rid, ev = reserve(c, sd, ws)
    assert verify(c, sd, ws, rid, ev, mark=False)["decision"] == "VALID"
    assert A.confirm(sd, rid, "PUBLISHED", now=NOW + timedelta(minutes=1))["warnings"] == ["PUBLISHED_WITHOUT_PRE_PUBLICATION_VERIFICATION"]


def test_the_config_rejects_unsafe_evidence_settings():
    for bad in ({"evidence_ttl_minutes": 0}, {"evidence_ttl_minutes": 61}, {"evidence_ttl_minutes": True}, {"clock_skew_seconds": -1}, {"clock_skew_seconds": 601}):
        with pytest.raises(ValueError):
            A.AdmissionConfig.from_dict(bad)
    assert A.AdmissionConfig.from_dict({"evidence_ttl_minutes": 60, "clock_skew_seconds": 0}).evidence_ttl_minutes == 60


# ------------------------------------------------------------------------------------------------------------- the CLI contract
def test_cli_admit_verify_confirm_flow_exit_codes(ws, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(A, "_worker_gate", mock_gate)
    monkeypatch.setattr(A, "utcnow", lambda: NOW)
    c = build(ws, tmp_path)
    sd, evf = tmp_path / "state", tmp_path / "evidence.json"
    base = ["--candidate", c["path"], "--state-dir", str(sd), "--workspace", str(ws)]
    assert cli.main(["admit", *base, "--reserve", "--evidence-out", str(evf)]) == 0
    out = json.loads(capsys.readouterr().out)
    rid = out["summary"]["reservation"]["reservation_id"]
    assert out["summary"]["authorizes_publication"] is False and evf.is_file() and out["summary"]["evidence"]["evidence_sha256"] == json.loads(evf.read_text())["evidence_sha256"]
    assert "intel--0000" not in json.dumps(out)                                                          # no advisory content in the CLI output
    vargs = ["verify-admission", *base, "--evidence", str(evf), "--reservation", rid]
    assert cli.main([*vargs, "--expect-worker-commit", "not-a-commit"]) == X.ADMISSION_DENIED
    bad = json.loads(capsys.readouterr().out)
    assert bad["status"] == "INVALID" and "DEPLOYED_WORKER_PARITY_MALFORMED_COMMIT" in bad["summary"]["reasons"] and bad["published"] is False
    assert cli.main([*vargs, "--expect-worker-commit", HEAD]) == 0
    good = json.loads(capsys.readouterr().out)
    assert good["status"] == "VALID" and good["summary"]["authorizes_publication"] is False and "does NOT authorize" in good["note"]
    assert cli.main(["admission-confirm", "--state-dir", str(sd), "--reservation", rid, "--outcome", "PUBLISHED"]) == 0
    assert json.loads(capsys.readouterr().out)["summary"]["warnings"] == []


def test_cli_publishing_without_verification_is_a_hold_and_missing_arguments_are_usage_errors(ws, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(A, "_worker_gate", mock_gate)
    c = build(ws, tmp_path)
    sd = tmp_path / "state"
    base = ["--candidate", c["path"], "--state-dir", str(sd), "--workspace", str(ws)]
    # the fixture clock is fixed in the past, so the real-clock CLI cannot admit it: reserve through the library at the fixture time, confirm through the CLI
    rid, ev = reserve(c, sd, ws)
    evf = tmp_path / "ev.json"
    evf.write_text(json.dumps(ev))
    capsys.readouterr()
    assert cli.main(["verify-admission", *base, "--evidence", str(evf), "--reservation", rid]) == X.USAGE         # --expect-worker-commit is mandatory
    capsys.readouterr()
    assert cli.main(["admission-confirm", "--state-dir", str(sd), "--reservation", rid, "--outcome", "PUBLISHED"]) == X.ADMISSION_DENIED
    held = json.loads(capsys.readouterr().out)
    assert held["status"] == "RECORDED_WITH_VIOLATION" and held["reason"] == "PUBLISHED_WITHOUT_PRE_PUBLICATION_VERIFICATION"
    assert cli.main(["admission-resolve", "--state-dir", str(sd), "--action", "unblock"]) == X.USAGE                 # --slot is required except for reset_clock_floor
    assert cli.main(["admission-resolve", "--state-dir", str(sd), "--action", "reset_clock_floor"]) == 0


def test_cli_unreadable_or_oversized_evidence_is_simply_not_evidence(ws, tmp_path, capsys, monkeypatch):
    monkeypatch.setattr(A, "_worker_gate", mock_gate)
    c = build(ws, tmp_path)
    sd = tmp_path / "state"
    rid, _ = reserve(c, sd, ws)
    base = ["verify-admission", "--candidate", c["path"], "--state-dir", str(sd), "--workspace", str(ws), "--reservation", rid, "--expect-worker-commit", HEAD]
    for name, content in (("missing.json", None), ("junk.json", "{not json"), ("dupe.json", '{"a":1,"a":2}'), ("big.json", "0" * (E.MAX_EVIDENCE_BYTES + 1))):
        p = tmp_path / name
        if content is not None:
            p.write_text(content)
        assert cli.main([*base, "--evidence", str(p)]) == X.ADMISSION_DENIED
        assert json.loads(capsys.readouterr().out)["status"] == "INVALID"


@needs_node
def test_cli_end_to_end_with_the_real_worker_predicates_and_the_real_clock(ws, tmp_path, capsys):
    """No mock anywhere: real Node, the real Worker modules, the host clock. admit -> sealed evidence -> verify-admission -> confirm."""
    wall = datetime.now(timezone.utc).replace(microsecond=0)
    c = build(ws, tmp_path, doc(gen=wall - timedelta(minutes=5)), now=wall)
    sd, evf = tmp_path / "state", tmp_path / "evidence.json"
    base = ["--candidate", c["path"], "--state-dir", str(sd), "--workspace", str(ws)]
    assert cli.main(["admit", *base, "--reserve", "--evidence-out", str(evf)]) == 0
    adm = json.loads(capsys.readouterr().out)["summary"]
    rid = adm["reservation"]["reservation_id"]
    assert adm["checks"]["worker_serving_gate"] == "PASS" and adm["worker_gate"]["roles"]["latest"]["http_status"] == 200
    ev = json.loads(evf.read_text())
    assert ev["served"]["latest"]["sha256"] == adm["worker_gate"]["roles"]["latest"]["sha256"] and all(ev["worker"]["sources"].values())
    vargs = ["verify-admission", *base, "--evidence", str(evf), "--reservation", rid]
    assert cli.main([*vargs, "--expect-worker-commit", "1" * 40, "--no-mark"]) == X.ADMISSION_DENIED           # a commit this clone cannot confirm is not parity
    assert "DEPLOYED_WORKER_PARITY_UNVERIFIABLE" in json.loads(capsys.readouterr().out)["summary"]["reasons"]
    assert cli.main([*vargs, "--expect-worker-commit", HEAD]) == 0
    ok = json.loads(capsys.readouterr().out)
    assert ok["status"] == "VALID" and ok["summary"]["worker_gate"]["roles"]["latest"]["http_status"] == 200 and ok["summary"]["authorizes_publication"] is False
    evf.write_text(json.dumps({**ev, "valid_until": iso(wall + timedelta(days=9))}))                         # tampering with the file on disk
    assert cli.main([*vargs, "--expect-worker-commit", HEAD]) == X.ADMISSION_DENIED
    assert "EVIDENCE_HASH_MISMATCH" in json.loads(capsys.readouterr().out)["summary"]["reasons"]
    assert cli.main(["admission-confirm", "--state-dir", str(sd), "--reservation", rid, "--outcome", "PUBLISHED"]) == 0
