"""Publication candidates, admission (default deny) and customer fetch-back verification. Offline; uses the repository's real TLP boundary and
freshness-contract engines through a sealed sparse export of this commit."""
import hashlib
import json
import os
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tests.pp_support import REPO
from portable_pipeline import admission as A, candidate as C, cli, exitcodes as X, ingest, verify as V, workspace as W
from portable_pipeline.config import Config
from portable_pipeline.nvd_recovery import load_ingestor
from portable_pipeline.util import iso, utcnow

SLOT = "20261207T1200IST"
SLOT_OLD = "20261207T0800IST"
NOW = datetime(2026, 12, 7, 6, 30, tzinfo=timezone.utc)          # 12:00 IST exactly


@pytest.fixture(scope="module")
def ws(tmp_path_factory):
    d = tmp_path_factory.mktemp("cand") / "ws"
    W.prepare(REPO, "HEAD", d, paths=("scripts", "config"))
    return d


@pytest.fixture(autouse=True)
def _worker_gate_stub(request, monkeypatch):
    """The slot/ledger/reservation tests below are about admission BOOKKEEPING; they must not depend on Node. The gateway Worker's own predicates are exercised for real in
    the tests that request ``real_gate`` here and exhaustively in tests/test_portable_gateway_gate.py. (Production callers have no way to substitute the verdict.)"""
    if "real_gate" in request.fixturenames:
        return
    monkeypatch.setattr(A, "_worker_gate", mock_worker_gate)


def mock_worker_gate(candidate_dir, now, cfg):
    """MOCK, not the Worker: reports a PASS for ``latest`` and binds it to the candidate's OWN sealed bytes and the stamp inside them, exactly the shape the real gate
    returns, so that evidence issuance and publication-time verification are exercised without Node. Real Worker predicates run in tests/test_portable_gateway_gate.py."""
    d = Path(candidate_dir)
    m = json.loads((d / C.MANIFEST_NAME).read_text())
    rel = "api/v1/intel/latest.json"
    sha = {f["path"]: f["sha256"] for f in m["files"]}[rel]
    doc = json.loads((d / C.PAYLOAD / rel).read_text())
    return {"ok": True, "reasons": [], "evaluated": True, "roles": {"latest": {"path": rel, "sha256": sha, "http_status": 200, "gate": "ok", "reason": None, "records": doc.get("count")}},
            "absent_roles": ["pro", "apex", "top10"], "worker_sources": {"mock/source.js": "0" * 64}, "unavailable_reason": None,
            "limits": {"max_manifest_age_hours": 6, "max_future_skew_hours": 3}, "latest_health": {"generated_at": doc.get("generated_at"), "status": "healthy"},
            "gate_schema": "cdb_gateway_gate/1"}


@pytest.fixture
def real_gate():
    if shutil.which("node") is None:
        pytest.skip("Node.js is required to execute the real gateway Worker modules")


def feed(generated_at, extra=()):
    ident = {"timestamp": "2026-12-07T05:00:00Z", "cves": ["CVE-2026-1000"]}                  # complete source identity: the serving contract rejects rows without it
    items = [{"id": "intel--aaaaaaaa", "title": "clear advisory", "tlp": "TLP:CLEAR", "severity": "HIGH", "source_url": "https://example.invalid/a", **ident},
             {"id": "intel--bbbbbbbb", "title": "RED advisory must never ship", "tlp": "TLP:RED", "severity": "HIGH", "source_url": "https://example.invalid/b", **ident}, *extra]
    return {"generated_at": generated_at, "count": len(items), "items": items}


def stage(tmp, generated_at=None, name="stage"):
    root = Path(tmp) / name
    (root / "api").mkdir(parents=True)
    ts = generated_at if generated_at is not None else iso(NOW - timedelta(minutes=5))
    (root / "api" / "feed_manifest.json").write_text(json.dumps(feed(ts)))
    (root / "api" / "feed.json").write_text(json.dumps(feed(ts)))
    (root / "api" / "v1" / "intel").mkdir(parents=True)                       # R2 latest.json: the Worker's one canonical object
    (root / "api" / "v1" / "intel" / "latest.json").write_text(json.dumps(feed(ts)))
    (root / "index.html").write_text("<!doctype html><title>x</title>")
    return root


def build(ws, staging, out, slot=SLOT, token=7, synthetic=False, status="COMMITTED", now=NOW, **kw):
    return C.build(ws, staging, out, slot=slot, fence_token=token, commit="a" * 40, ingest_status=status, ingest_evidence_sha256="e" * 64,
                   newest_source_item_at=iso(now - timedelta(hours=1)), synthetic=synthetic, cfg=C.CandidateConfig(), max_age_minutes=60,
                   clock=lambda: now, **kw)


def admit(cand, sd, ws, now=NOW, **kw):
    return A.admit(Path(cand["path"]), sd, now=now, workspace=ws, **kw)


# ------------------------------------------------------------------------------------------------ candidate build
def test_candidate_applies_the_real_tlp_boundary_seals_hashes_and_is_not_published(ws, tmp_path):
    c = build(ws, stage(tmp_path), tmp_path / "out")
    m = c["manifest"]
    assert m["publishable"] and m["published"] is False and m["synthetic"] is False and m["expires_at"] == iso(NOW + timedelta(minutes=60))
    assert m["tlp"]["records_removed"] >= 1
    blob = b"".join(p.read_bytes() for p in (Path(c["path"]) / "payload").rglob("*") if p.is_file())
    assert b"RED advisory must never ship" not in blob and b"clear advisory" in blob
    assert m["payload"]["freshness_state"] == "fresh" and {"api/feed_manifest.json", "api/feed.json"} <= set(m["critical_paths"])
    assert C.verify(Path(c["path"]))["ok"] and Path(c["path"]).name == f"{SLOT}-{m['candidate_id'][:12]}"


def test_candidate_id_is_deterministic_for_identical_inputs(ws, tmp_path):
    a = build(ws, stage(tmp_path, name="s1"), tmp_path / "o1")["manifest"]
    b = build(ws, stage(tmp_path, name="s2"), tmp_path / "o2")["manifest"]
    assert a["candidate_id"] == b["candidate_id"]


@pytest.mark.parametrize("generated_at,reason", [(None, "NO_PAYLOAD_TIMESTAMP"), ("2026-12-07T05:00:00", "PAYLOAD_INVALID_TIMESTAMP"),
                                                 ("2026-12-06T20:00:00Z", "PAYLOAD_STALE"), ("2026-12-08T20:00:00Z", "PAYLOAD_FUTURE_TIMESTAMP")])
def test_payload_freshness_is_judged_by_the_repositorys_contract(ws, tmp_path, generated_at, reason):
    st = stage(tmp_path)
    doc = feed(generated_at)
    if generated_at is None:
        doc.pop("generated_at")
    for f in ("api/feed_manifest.json", "api/feed.json"):
        (st / f).write_text(json.dumps(doc))
    m = build(ws, st, tmp_path / "out")["manifest"]
    assert not m["publishable"] and reason in m["publishable_reasons_blocked"]


def test_synthetic_or_uncommitted_ingest_candidates_are_never_publishable(ws, tmp_path):
    assert "SYNTHETIC" in build(ws, stage(tmp_path), tmp_path / "o1", synthetic=True)["manifest"]["publishable_reasons_blocked"]
    assert "INGEST_NOT_COMMITTED" in build(ws, stage(tmp_path, name="s2"), tmp_path / "o2", status="BLOCKED")["manifest"]["publishable_reasons_blocked"]


@pytest.mark.parametrize("name,content,code", [
    ("leak.json", '{"k": "ghp_' + "a" * 36 + '"}', "SECRET_PATTERN:github_token"),
    ("key.txt", "-----BEGIN RSA PRIVATE KEY-----\nabc", "SECRET_PATTERN:private_key"),
    ("aws.txt", "AKIA" + "A" * 16, "SECRET_PATTERN:aws_access_key"),
    (".env", "A=1", "HIDDEN_FILE"), ("run.sh", "echo", "EXT_NOT_ALLOWED"), ("dump.sqlite", "x", "EXT_NOT_ALLOWED"),
    ("bad.json", '{"a": NaN}', "INVALID_JSON"), ("dup.json", '{"a": 1, "a": 2}', "INVALID_JSON"),
])
def test_unsafe_artifacts_are_rejected_before_anything_is_written(ws, tmp_path, name, content, code):
    st = stage(tmp_path)
    (st / name).write_text(content)
    with pytest.raises(C.CandidateRejected) as e:
        build(ws, st, tmp_path / "out")
    assert e.value.code == "ARTIFACT_UNSAFE" and code in e.value.detail and e.value.hold == 7
    assert not (tmp_path / "out").exists() or not any((tmp_path / "out").iterdir())
    assert "ghp_" not in str(e.value) and "BEGIN RSA" not in str(e.value)               # findings never echo the secret


def test_symlinks_and_path_escapes_are_rejected(ws, tmp_path):
    st = stage(tmp_path)
    (tmp_path / "outside.txt").write_text("secret")
    try:
        os.symlink(tmp_path / "outside.txt", st / "link.txt")
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    with pytest.raises(C.CandidateRejected) as e:
        build(ws, st, tmp_path / "out")
    assert "SYMLINK" in e.value.detail


def test_residual_restricted_content_is_a_policy_hold_not_a_silent_pass(ws, tmp_path):
    st = stage(tmp_path)
    (st / "index.html").write_text("<!doctype html><title>x</title>")
    rep = st / "reports" / "2026" / "12"
    rep.mkdir(parents=True)
    (rep / "intel--aaaaaaaa.html").write_text("<html><head><meta name='tlp' content='TLP:RED'></head><body>TLP:RED</body></html>")
    try:
        c = build(ws, st, tmp_path / "out")
    except C.CandidateRejected as e:
        assert e.code in ("TLP_RESIDUAL", "TLP_UNVERIFIABLE") and e.hold == 6
    else:                                                    # the boundary engine removed the contradicting page: it must be gone
        assert not (Path(c["path"]) / "payload" / "reports" / "2026" / "12" / "intel--aaaaaaaa.html").exists()


# ------------------------------------------------------------------------------------------------ verify
def test_candidate_tampering_is_detected(ws, tmp_path):
    c = build(ws, stage(tmp_path), tmp_path / "out")
    p = Path(c["path"])
    (p / "payload" / "index.html").write_text("<html>evil</html>")
    v = C.verify(p)
    assert not v["ok"] and v["reason"] == "PAYLOAD_TAMPERED" and "modified: index.html" in v["differences"]
    c2 = build(ws, stage(tmp_path, name="s2"), tmp_path / "out2")
    p2 = Path(c2["path"])
    (p2 / "payload" / "extra.txt").write_text("x")
    assert any(d.startswith("unexpected") for d in C.verify(p2)["differences"])
    c3 = build(ws, stage(tmp_path, name="s3"), tmp_path / "out3")
    mf = Path(c3["path"]) / C.MANIFEST_NAME
    mf.write_text(mf.read_text().replace('"publishable": true', '"publishable": false'))
    assert C.verify(Path(c3["path"]))["reason"] == "MANIFEST_HASH_MISMATCH"


# ------------------------------------------------------------------------------------------------ admission
def test_admission_allows_a_good_candidate_and_reports_every_check(ws, tmp_path, real_gate):
    c = build(ws, stage(tmp_path), tmp_path / "out")
    d = admit(c, tmp_path / "st", ws, expect_slot=SLOT)
    assert d["decision"] == "ALLOW" and d["reasons"] == [] and d["publishes"] is False and set(d["checks"].values()) == {"PASS"}
    assert d["checks"]["worker_serving_gate"] == "PASS" and d["worker_gate"]["evaluated"] is True and d["worker_gate"]["roles"]["latest"]["http_status"] == 200


@pytest.mark.parametrize("mutate,reason", [
    (lambda c, ws, tmp: dict(now=NOW + timedelta(minutes=61)), "CANDIDATE_EXPIRED"),
    (lambda c, ws, tmp: dict(now=NOW - timedelta(minutes=20)), "CANDIDATE_FUTURE_DATED"),
    (lambda c, ws, tmp: dict(expect_slot=SLOT_OLD), "SLOT_MISMATCH"),
    (lambda c, ws, tmp: dict(workspace=None), "FRESHNESS_CONTRACT_UNAVAILABLE"),
])
def test_admission_denies_by_default_on_each_failed_check(ws, tmp_path, mutate, reason):
    c = build(ws, stage(tmp_path), tmp_path / "out")
    kw = dict(now=NOW, workspace=ws)
    kw.update(mutate(c, ws, tmp_path))
    d = A.admit(Path(c["path"]), tmp_path / "st", **kw)
    assert d["decision"] == "DENY" and any(r.startswith(reason) for r in d["reasons"])


def test_admission_denies_synthetic_unpublishable_and_stale_payload_candidates(ws, tmp_path):
    for i, (kw, reason) in enumerate([(dict(synthetic=True), "SYNTHETIC_CANDIDATE"), (dict(status="BLOCKED"), "NOT_PUBLISHABLE")]):
        c = build(ws, stage(tmp_path, name=f"s{i}"), tmp_path / f"o{i}", **kw)
        d = admit(c, tmp_path / "st", ws)
        assert d["decision"] == "DENY" and any(r.startswith(reason) for r in d["reasons"])
    stale = build(ws, stage(tmp_path, generated_at="2026-12-06T20:00:00Z", name="s9"), tmp_path / "o9")
    assert any(r.startswith("NOT_PUBLISHABLE") for r in admit(stale, tmp_path / "st", ws)["reasons"])


def test_reserve_publish_confirm_then_replay_and_double_publication_are_refused(ws, tmp_path):
    sd = tmp_path / "st"
    c = build(ws, stage(tmp_path), tmp_path / "out")
    d = admit(c, sd, ws, reserve=True)
    rid = d["reservation"]["reservation_id"]
    assert d["decision"] == "ALLOW" and rid
    again = admit(c, sd, ws, reserve=True)                                 # a second publisher must not proceed while the first holds the slot
    assert again["decision"] == "DENY" and "RESERVATION_UNRESOLVED" in again["reasons"]
    assert A.confirm(sd, rid, "PUBLISHED", now=NOW)["ok"]
    after = admit(c, sd, ws)
    assert after["decision"] == "DENY" and "CANDIDATE_CONSUMED" in after["reasons"] and any(r.startswith("SLOT_ALREADY_PUBLISHED") for r in after["reasons"])
    old = build(ws, stage(tmp_path, name="s2"), tmp_path / "out2", slot=SLOT_OLD)
    assert any(r.startswith("SLOT_REPLAY") for r in admit(old, sd, ws)["reasons"])      # an older slot can never overwrite a newer publication
    nxt = build(ws, stage(tmp_path, generated_at=iso(NOW + timedelta(hours=4, minutes=-5)), name="s3"), tmp_path / "out3", slot="20261207T1600IST", token=8, now=NOW + timedelta(hours=4))
    assert admit(nxt, sd, ws, now=NOW + timedelta(hours=4))["decision"] == "ALLOW"


def test_stale_fence_token_is_refused(ws, tmp_path):
    sd = tmp_path / "st"
    c = build(ws, stage(tmp_path), tmp_path / "out", token=9)
    rid = admit(c, sd, ws, reserve=True)["reservation"]["reservation_id"]
    A.confirm(sd, rid, "PUBLISHED", now=NOW)
    later = build(ws, stage(tmp_path, name="s2"), tmp_path / "out2", slot="20261207T1600IST", token=3, now=NOW + timedelta(hours=4))
    assert "FENCE_TOKEN_STALE" in admit(later, sd, ws, now=NOW + timedelta(hours=4))["reasons"]


def test_failed_publication_frees_the_slot_but_partial_blocks_it_until_an_operator_resolves(ws, tmp_path):
    sd = tmp_path / "st"
    c = build(ws, stage(tmp_path), tmp_path / "out")
    rid = admit(c, sd, ws, reserve=True)["reservation"]["reservation_id"]
    assert A.confirm(sd, rid, "FAILED", now=NOW)["ok"]
    rid2 = admit(c, sd, ws, reserve=True)["reservation"]["reservation_id"]            # nothing reached customers: the same candidate may retry
    assert A.confirm(sd, rid2, "PARTIAL", now=NOW, detail="3 of 5 files")["ok"]
    blocked = admit(c, sd, ws)
    assert blocked["decision"] == "DENY" and any(r.startswith("SLOT_BLOCKED") for r in blocked["reasons"])
    assert A.resolve_slot(sd, SLOT, action="unblock", now=NOW)["ok"]
    assert admit(c, sd, ws)["decision"] == "ALLOW"


def test_an_unconfirmed_reservation_blocks_its_slot_until_an_operator_releases_it(ws, tmp_path):
    sd = tmp_path / "st"
    c = build(ws, stage(tmp_path), tmp_path / "out")
    admit(c, sd, ws, reserve=True)                                                    # publisher "crashed": never confirmed
    assert "RESERVATION_UNRESOLVED" in admit(c, sd, ws, now=NOW + timedelta(minutes=5))["reasons"]
    assert A.resolve_slot(sd, SLOT, action="release", now=NOW)["ok"]
    assert admit(c, sd, ws)["decision"] == "ALLOW"


def test_confirm_rejects_unknown_reservations_and_outcomes(ws, tmp_path):
    assert A.confirm(tmp_path / "st", "nope", "PUBLISHED")["reason"] == "UNKNOWN_RESERVATION"
    with pytest.raises(ValueError):
        A.confirm(tmp_path / "st", "x", "MAYBE")


# ------------------------------------------------------------------------------------------------ fetch-back
class Site:
    """A fake public origin serving a candidate's payload (optionally partially, late, or with different bytes)."""

    def __init__(self, cand_path, serve=None, delay_calls=0):
        self.root = Path(cand_path) / "payload"
        self.serve, self.delay, self.calls = serve, delay_calls, []

    def __call__(self, url):
        self.calls.append(url)
        rel = url.split("intel.cyberdudebivash.com/", 1)[1]
        if len(self.calls) <= self.delay:
            return 503, b""
        if self.serve is not None and rel not in self.serve:
            return 404, b""
        f = self.root / rel
        return (200, f.read_bytes()) if f.is_file() else (404, b"")


def vcfg(**kw):
    return V.VerifyConfig(attempts=kw.pop("attempts", 3), wait_s=0, **kw)


def test_fetch_back_verified_only_when_public_bytes_equal_the_candidate(ws, tmp_path):
    c = build(ws, stage(tmp_path), tmp_path / "out")
    r = V.verify_published(Path(c["path"]), vcfg(), fetch=Site(c["path"]), sleep=lambda s: None)
    assert r["status"] == "VERIFIED" and r["matched"] == r["checked"] == 4 and r["published"] is False


def test_fetch_back_detects_partial_publication_and_total_failure(ws, tmp_path):
    c = build(ws, stage(tmp_path), tmp_path / "out")
    part = V.verify_published(Path(c["path"]), vcfg(), fetch=Site(c["path"], serve={"api/feed.json"}), sleep=lambda s: None)
    assert part["status"] == "PARTIAL" and part["matched"] == 1
    none = V.verify_published(Path(c["path"]), vcfg(), fetch=Site(c["path"], serve=set()), sleep=lambda s: None)
    assert none["status"] == "FAILED" and none["matched"] == 0
    old = V.verify_published(Path(c["path"]), vcfg(), fetch=lambda u: (200, b"{\"generated_at\": \"2020-01-01T00:00:00Z\"}"), sleep=lambda s: None)
    assert old["status"] == "FAILED" and {f["status"] for f in old["files"]} == {"DIFFERENT"}       # the previous generation is still being served


def test_fetch_back_tolerates_cdn_propagation_with_bounded_retries(ws, tmp_path):
    c = build(ws, stage(tmp_path), tmp_path / "out")
    site = Site(c["path"], delay_calls=3)                      # first three GETs fail (edge not yet updated)
    slept = []
    r = V.verify_published(Path(c["path"]), vcfg(attempts=4), fetch=site, sleep=slept.append)
    assert r["status"] == "VERIFIED" and len(slept) == 1 and all(f["attempts"] <= 2 for f in r["files"])
    exhausted = V.verify_published(Path(c["path"]), vcfg(attempts=2), fetch=Site(c["path"], delay_calls=99), sleep=lambda s: None)
    assert exhausted["status"] == "FAILED" and {f["status"] for f in exhausted["files"]} == {"UNREACHABLE"}


def test_fetch_back_refuses_synthetic_or_tampered_candidates_and_foreign_hosts(ws, tmp_path):
    syn = build(ws, stage(tmp_path), tmp_path / "o1", synthetic=True)
    assert V.verify_published(Path(syn["path"]), vcfg(), fetch=Site(syn["path"]))["reason"] == "SYNTHETIC_CANDIDATE_CANNOT_BE_PUBLISHED"
    c = build(ws, stage(tmp_path, name="s2"), tmp_path / "o2")
    (Path(c["path"]) / "payload" / "index.html").write_text("x")
    assert V.verify_published(Path(c["path"]), vcfg(), fetch=Site(c["path"]))["reason"].startswith("CANDIDATE_INTEGRITY")
    fetch = V.default_fetch_factory(("intel.cyberdudebivash.com",))
    for bad in ("http://intel.cyberdudebivash.com/x", "https://evil.example/x", "https://user:pw@intel.cyberdudebivash.com/x",
                "https://intel.cyberdudebivash.com:8443/x"):
        with pytest.raises(ValueError):
            fetch(bad)


def test_sample_selection_is_deterministic_and_always_includes_critical_files(ws, tmp_path):
    st = stage(tmp_path)
    for i in range(30):
        (st / "api" / f"r{i}.json").write_text(json.dumps({"n": i}))
    m = build(ws, st, tmp_path / "out")["manifest"]
    a, b = V.select_files(m, 10), V.select_files(m, 10)
    assert a == b and len(a) == 10 and {"api/feed_manifest.json", "api/feed.json"} <= {f["path"] for f in a}


# ------------------------------------------------------------------------------------------------ CLI end to end (in-process)
def test_cli_prepared_is_exit_10_never_zero_and_admission_flow_maps_to_exit_codes(ws, tmp_path, capsys, real_gate):
    now = utcnow()
    slot = ingest.S.slot_floor(now).id
    sd = tmp_path / "state"
    ing = load_ingestor(ws)

    def mk(s):
        return [ing._normalize_item(source_key="t", title=f"t {s} {d} {k}", source_url=f"https://{d}/{k}",
                                    published_at=iso(now - timedelta(hours=1, minutes=k)), severity="HIGH", threat_type="Advisory")
                for d in (f"{s}{i}.example" for i in range(3)) for k in range(2)]
    cfg = Config.build({"collect": {"nvd_enabled": False, "sources": ["a", "b", "c", "d"], "min_healthy_sources": 3, "epss_enrichment": False}})
    # the exported workspace is sealed and not synthetic; seal also covers scripts/config, so ingestion state under data/ is outside it
    r = ingest.run_ingest(ws, sd, cfg, collectors={s: (lambda fs, s=s: mk(s)) for s in "abcd"}, allow_cold_start=True, slot_id=slot, ingestor=ing)
    assert r.exit_code == 0, r.summary
    st = stage(tmp_path, generated_at=iso(now - timedelta(minutes=2)))
    capsys.readouterr()
    base = ["--workspace", str(ws), "--state-dir", str(sd)]
    rc = cli.main(["build-candidate", *base, "--staging", str(st), "--slot", slot, "--ingest-evidence", r.evidence_path,
                   "--ingest-evidence-sha256", r.evidence_sha256])
    out = json.loads(capsys.readouterr().out)
    assert rc == X.PREPARED_NOT_PUBLISHED == out["exit_code"] and out["published"] is False and out["summary"]["publishable"] is True
    cand = out["summary"]["candidate_path"]
    assert cli.main(["verify-candidate", "--candidate", cand]) == 0
    capsys.readouterr()
    assert cli.main(["admit", "--candidate", cand, "--state-dir", str(sd), "--workspace", str(ws), "--expect-slot", slot, "--reserve"]) == 0
    adm = json.loads(capsys.readouterr().out)
    rid = adm["summary"]["reservation"]["reservation_id"]
    assert cli.main(["admit", "--candidate", cand, "--state-dir", str(sd), "--workspace", str(ws)]) == X.ADMISSION_DENIED
    capsys.readouterr()
    assert cli.main(["admission-confirm", "--state-dir", str(sd), "--reservation", rid, "--outcome", "PARTIAL", "--detail", "test"]) == X.PARTIAL_PUBLICATION
    assert cli.main(["admit", "--candidate", cand, "--state-dir", str(sd), "--workspace", str(ws)]) == X.ADMISSION_DENIED
    assert cli.main(["admission-resolve", "--state-dir", str(sd), "--slot", slot, "--action", "unblock"]) == 0
    capsys.readouterr()


def test_cli_build_candidate_rejects_foreign_or_dry_run_evidence(ws, tmp_path, capsys):
    ev = tmp_path / "ev.json"
    ev.write_text(json.dumps({"schema": "cdb_ingest_evidence/1", "slot": SLOT, "status": "COMMITTED", "dry_run": True}))
    rc = cli.main(["build-candidate", "--workspace", str(ws), "--state-dir", str(tmp_path / "s"), "--staging", str(stage(tmp_path)), "--slot", SLOT,
                   "--ingest-evidence", str(ev)])
    assert rc == X.INTEGRITY_FAILURE and json.loads(capsys.readouterr().out)["reason"] == "INGEST_EVIDENCE_REJECTED"
    rc = cli.main(["build-candidate", "--workspace", str(ws), "--state-dir", str(tmp_path / "s"), "--staging", str(stage(tmp_path, name="s2")), "--slot", SLOT,
                   "--ingest-evidence", str(ev), "--ingest-evidence-sha256", "0" * 64])
    assert rc == X.INTEGRITY_FAILURE and json.loads(capsys.readouterr().out)["reason"] == "INGEST_EVIDENCE_HASH_MISMATCH"


# ------------------------------------------------------------------------------------------------ diversity of what the stages produced
# The repository's enforcer governs data/feed_manifest.json (the enriched manifest), not the raw ingestion list. The candidate judges that file.
@pytest.fixture()
def enriched(ws):
    path = ws / "data" / "feed_manifest.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    yield path
    path.unlink(missing_ok=True)
    try:
        path.parent.rmdir()
    except OSError:
        pass


def _advisories(spec):
    return [{"id": f"{d}-{k}", "source_url": f"https://{d}/{k}"} for d, n in spec.items() for k in range(n)]


def _build_with(ws, tmp_path, require):
    return C.build(ws, stage(tmp_path), tmp_path / "out", slot=SLOT, fence_token=7, commit="a" * 40, ingest_status="COMMITTED", ingest_evidence_sha256="e" * 64,
                   newest_source_item_at=iso(NOW - timedelta(hours=1)), synthetic=False, cfg=C.CandidateConfig(require_diversity=require), max_age_minutes=60,
                   clock=lambda: NOW)["manifest"]


def test_a_dominated_enriched_manifest_is_recorded_and_blocks_only_when_diversity_is_required(ws, enriched, tmp_path):
    enriched.write_text(json.dumps({"advisories": _advisories({"nvd.nist.gov": 100, **{f"s{i}.example": 2 for i in range(12)}})}))
    recorded = _build_with(ws, tmp_path / "a", require=False)
    assert recorded["publishable"] and recorded["diversity"]["status"] == "FAIL" and recorded["diversity"]["required"] is False
    assert recorded["diversity"]["object"] == "data/feed_manifest.json" and recorded["diversity"]["metrics"]["dominant_source"] == "nvd.nist.gov"
    blocked = _build_with(ws, tmp_path / "b", require=True)
    assert not blocked["publishable"] and "DIVERSITY_FAIL" in blocked["publishable_reasons_blocked"] and blocked["diversity"]["violations"]


def test_a_diverse_enriched_manifest_passes_when_required(ws, enriched, tmp_path):
    enriched.write_text(json.dumps({"advisories": _advisories({f"s{i}.example": 5 for i in range(16)}), "total_advisories": 80}))
    m = _build_with(ws, tmp_path, require=True)
    assert m["publishable"] and m["diversity"]["status"] == "PASS" and m["diversity"]["thresholds_origin"] == "scripts/source_diversity_enforcer.py"


def test_a_missing_or_unrecognised_enriched_manifest_fails_closed_when_required(ws, enriched, tmp_path):
    m = _build_with(ws, tmp_path / "a", require=True)                  # the fixture created the directory but not the file
    assert not m["publishable"] and "DIVERSITY_NOT_EVALUATED" in m["publishable_reasons_blocked"] and m["diversity"]["reason"] == "MANIFEST_MISSING_OR_UNREADABLE"
    enriched.write_text(json.dumps({"advisories": "not a list"}))
    m = _build_with(ws, tmp_path / "b", require=True)
    assert not m["publishable"] and m["diversity"]["reason"] == "MANIFEST_SHAPE_UNRECOGNISED"
    assert _build_with(ws, tmp_path / "c", require=False)["publishable"]      # opt-in: the pre-existing contract is unchanged


def test_the_production_config_requires_diversity_and_the_default_does_not():
    doc = json.loads((REPO / "config" / "portable_pipeline.json").read_text(encoding="utf-8"))
    assert C.CandidateConfig.from_dict(doc["candidate"]).require_diversity is True
    assert C.CandidateConfig().require_diversity is False
