"""Live HTTP 503 diagnostic: the receipt, the read-only live readers and the PowerShell procedure.

Deterministic synthetic fixtures; no network, no credential, no production read. The Worker modules are the oracle (tests that name ``needs_node`` execute the real modules); the live
transports are replaced by LABELLED fakes because the sandbox cannot reach production - what they prove is the classification, sanitisation and fail-closed logic, never a live finding.
Observations are written from the Worker's documented contract (docs/ops/GATEWAY_SERVING_CONTRACT.md), not read back from the code under test.
"""
from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
from contextlib import redirect_stdout
from datetime import timedelta
from pathlib import Path

import pytest

from tests.pp_support import REPO
from tests.test_portable_gateway_gate import NOW, doc, put, row

from portable_pipeline import cli, diagnose as D, exitcodes as X, gateway_gate as GG, live_read as LR
from portable_pipeline.util import iso

NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="Node.js is required to execute the real gateway Worker modules")
HEAD = subprocess.run(["git", "rev-parse", "HEAD"], cwd=REPO, capture_output=True, text=True, check=True).stdout.strip()
OBS_AT = NOW - timedelta(minutes=2)
PS1 = REPO / "ops" / "portable_pipeline" / "windows" / "Invoke-CdbGatewayDiagnostic.ps1"


def obs_row(route, status=503, reason="intelligence_stale", at=OBS_AT, **body):
    b = {"reason": reason} if reason else {}
    b.update(body)
    return {"route": route, "observed_at": iso(at), "http_status": status, "transport_error": None, "body": b}


def stale_world(at=OBS_AT, skew=0.8):
    """What the documented contract says production returns for a stale-but-structurally-valid object: four routes refuse, last-verified keeps serving its labelled snapshot."""
    rows = [obs_row(r, 503, "intelligence_stale", at) for r in D.ROUTES if r != "/api/v1/intel/last-verified.json"]
    rows.append(obs_row("/api/v1/intel/last-verified.json", 200, None, at, state="stale_last_verified"))
    return {"schema": D.OBS_SCHEMA, "clock_skew_seconds": skew, "observations": rows}


def meta_for(f, last_modified=None, **kw):
    return {"schema": D.META_SCHEMA, "state": "present", "bucket_binding": "INTEL_R2", "content_length": Path(f).stat().st_size,
            "last_modified": iso(last_modified or (OBS_AT - timedelta(hours=7))), **kw}


def diag(tmp, d, **kw):
    f = put(tmp, "latest", d) if not isinstance(d, Path) else d
    args = dict(now=NOW, observations=stale_world(), object_file=f, object_meta=meta_for(f), deployed_commit=HEAD, parity_repo=REPO)
    args.update(kw)
    return D.diagnose(**args)


STALE = lambda: doc(gen=NOW - timedelta(hours=9))        # noqa: E731


# --------------------------------------------------------------------------------------------------------------------------- classification
@needs_node
def test_a_stale_object_reproduced_by_the_workers_own_predicates_on_every_route_is_the_only_way_to_confirm(tmp_path):
    rec = diag(tmp_path, STALE())
    assert rec["schema"] == D.SCHEMA and rec["published"] is False and rec["read_only"] is True
    assert [c["match"] for c in rec["observed"]["routes"]] == ["REPRODUCED"] * 5                  # including last-verified's 200, which the contract predicts
    assert rec["cause"]["family"] == "OBJECT_STALE" and rec["cause"]["reason_code"] == "intelligence_stale"
    assert rec["object"]["state"] == "present" and rec["object"]["generated_at"] == iso(NOW - timedelta(hours=9)) and rec["object"]["records"] == 5
    rc = rec["root_cause"]
    assert rc["status"] == "CONFIRMED" and rc["family"] == "OBJECT_STALE" and rc["missing_or_failed"] == [] and set(rc["basis"].values()) == {"PASS"}
    assert rec["deployed_worker"]["status"] == "OK" and rec["clock"]["trusted"] is True


@needs_node
def test_paid_only_routes_that_refuse_an_anonymous_probe_neither_confirm_nor_contradict_the_predicate(tmp_path):
    """Restricted-surface policy 1.2.0 (OD-1..OD-4): /api/feed.json and /api/v1/intel/latest.json answer 401 to an anonymous probe BEFORE the freshness predicate runs.

    That refusal is the required answer, not a contradiction of the Worker's verdict; the public /api/health, /api/platform/stats and last-verified routes still carry the evidence.
    """
    w = stale_world()
    for o in w["observations"]:
        if o["route"] in D.ACCESS_POLICY_ROUTES:
            o.update(http_status=401, body={"error": "authentication_required"})
    rec = diag(tmp_path, STALE(), observations=w)
    by = {c["route"]: c["match"] for c in rec["observed"]["routes"]}
    assert by["/api/v1/intel/latest.json"] == by["/api/feed.json"] == "REFUSED_BY_ACCESS_POLICY"
    assert by["/api/health"] == by["/api/platform/stats"] == by["/api/v1/intel/last-verified.json"] == "REPRODUCED"
    assert rec["root_cause"]["status"] == "CONFIRMED" and rec["root_cause"]["basis"]["worker_predicates_reproduce_observed_reason"] == "PASS"
    assert D.ACCESS_POLICY_ROUTES == {"/api/v1/intel/latest.json", "/api/feed.json"}


@needs_node
def test_a_401_on_a_public_route_or_a_policy_route_answering_a_different_status_is_still_a_contradiction(tmp_path):
    w = stale_world()
    w["observations"][0] = obs_row("/api/health", 401, None)                                    # /api/health is public: a 401 there is NOT an access-policy refusal
    rec = diag(tmp_path, STALE(), observations=w)
    assert rec["observed"]["routes"][0]["match"] == "STATUS_DIFFERS"
    assert rec["root_cause"]["status"] == "NOT_CONFIRMED" and rec["root_cause"]["basis"]["worker_predicates_reproduce_observed_reason"] == "FAIL"
    w2 = stale_world()
    for o in w2["observations"]:
        if o["route"] == "/api/feed.json":
            o.update(http_status=200, body={})                                                  # a 200 where the Worker predicts a refusal still contradicts it
    rec2 = diag(tmp_path, STALE(), observations=w2)
    assert {c["route"]: c["match"] for c in rec2["observed"]["routes"]}["/api/feed.json"] == "STATUS_DIFFERS"


@needs_node
@pytest.mark.parametrize("name,d,family,reason", [
    ("future", lambda: doc(gen=NOW + timedelta(hours=3, seconds=1)), "OBJECT_FUTURE_DATED", "generated_at_in_future"),
    ("badstamp", lambda: doc(generated_at="yesterday"), "OBJECT_GENERATED_AT_INVALID", "generated_at_invalid"),
    ("nostamp", lambda: {k: v for k, v in doc().items() if k != "generated_at"}, "OBJECT_GENERATED_AT_INVALID", "generated_at_missing"),
    ("count", lambda: doc(count=99), "OBJECT_STRUCTURE_INVALID", "publication_count_mismatch"),
    ("empty_items", lambda: {"generated_at": iso(NOW - timedelta(minutes=5)), "count": 0, "items": []}, "OBJECT_STRUCTURE_INVALID", "no_intelligence_items"),
    ("amber", lambda: doc(items=[row(0), row(1, tlp="TLP:AMBER")], count=2), "CLASSIFICATION_REJECTED", "public_classification_unverified"),
])
def test_each_worker_refusal_family_is_named_from_the_workers_own_reason(tmp_path, name, d, family, reason):
    rec = diag(tmp_path, d(), observations={"schema": D.OBS_SCHEMA, "clock_skew_seconds": 1.0, "observations": [obs_row(r, 503, reason) for r in D.ROUTES if r != "/api/v1/intel/last-verified.json"]})
    assert rec["cause"]["family"] == family and rec["cause"]["reason_code"] == reason
    assert rec["cause"]["next"] and rec["root_cause"]["candidate_family"] == family


@needs_node
def test_the_2026_10_14_node_budget_shape_is_named_separately_from_a_label_problem(tmp_path):
    d = doc(60)
    for r in d["items"]:
        r["indicators"] = list(range(1800))                                                    # fresh, all CLEAR, over the Worker's node budget
    rec = diag(tmp_path, d, observations={"schema": D.OBS_SCHEMA, "clock_skew_seconds": 1.0, "observations": [obs_row(r, 503, "public_classification_unverified") for r in D.ROUTES[:4]]})
    assert rec["cause"]["family"] == "NODE_BUDGET_EXCEEDED" and "shrink" in rec["cause"]["next"]


@needs_node
def test_an_object_the_worker_would_serve_while_production_refuses_is_not_a_confirmed_cause(tmp_path):
    rec = diag(tmp_path, doc())                                                                # fresh object, but the live routes said 503 intelligence_stale
    assert rec["cause"]["family"] == "OBJECT_SERVABLE_NOW" and "deployment" in rec["cause"]["next"]
    assert {c["match"] for c in rec["observed"]["routes"] if c["observed_status"] == 503} == {"STATUS_DIFFERS"}
    assert rec["root_cause"]["status"] == "NOT_CONFIRMED" and rec["root_cause"]["basis"]["worker_predicates_reproduce_observed_reason"] == "FAIL"


@needs_node
def test_same_status_but_a_different_reason_is_not_reproduced(tmp_path):
    w = stale_world()
    for o in w["observations"]:
        if o["http_status"] == 503:
            o["body"]["reason"] = "generated_at_missing"
    rec = diag(tmp_path, STALE(), observations=w)
    assert {c["match"] for c in rec["observed"]["routes"] if c["observed_status"] == 503} == {"REASON_DIFFERS"}
    assert rec["root_cause"]["status"] == "NOT_CONFIRMED" and rec["root_cause"]["basis"]["worker_predicates_reproduce_observed_reason"] == "FAIL"


@needs_node
def test_one_contradicted_route_blocks_confirmation_even_if_the_others_reproduce(tmp_path):
    w = stale_world()
    w["observations"][-1] = obs_row("/api/v1/intel/last-verified.json", 503, "snapshot_expired")           # the contract says 200 here for a 9 h old object
    rec = diag(tmp_path, STALE(), observations=w)
    assert [c["match"] for c in rec["observed"]["routes"]].count("STATUS_DIFFERS") == 1
    assert rec["root_cause"]["status"] == "NOT_CONFIRMED" and "worker_predicates_reproduce_observed_reason" in rec["root_cause"]["missing_or_failed"]


@needs_node
def test_a_route_that_could_not_be_reached_is_unknown_not_reproduced(tmp_path):
    w = stale_world()
    w["observations"][1].update(http_status=599, transport_error="TIMEOUT", body={})
    rec = diag(tmp_path, STALE(), observations=w)
    assert rec["observed"]["routes"][1]["match"] == "TRANSPORT_ERROR" and rec["observed"]["transport_errors"] == ["TIMEOUT"]
    assert rec["root_cause"]["basis"]["worker_predicates_reproduce_observed_reason"] == "UNKNOWN" and rec["root_cause"]["status"] == "NOT_CONFIRMED"


@needs_node
def test_no_live_refusal_means_nothing_to_confirm(tmp_path):
    ok = {"schema": D.OBS_SCHEMA, "clock_skew_seconds": 0.5, "observations": [obs_row(r, 200, None) for r in D.ROUTES]}
    rec = diag(tmp_path, doc(), observations=ok)
    assert rec["cause"]["family"] == "OBJECT_SERVABLE_NOW" and rec["root_cause"]["basis"]["live_refusal_observed"] == "FAIL" and rec["root_cause"]["status"] == "NOT_CONFIRMED"


# --------------------------------------------------------------------------------------------------------------------------- never CONFIRMED without evidence
@needs_node
def test_every_unmet_condition_independently_blocks_confirmation(tmp_path):
    f = put(tmp_path, "latest", STALE())
    base = dict(now=NOW, observations=stale_world(), object_file=f, object_meta=meta_for(f), deployed_commit=HEAD, parity_repo=REPO)
    assert D.diagnose(**base)["root_cause"]["status"] == "CONFIRMED"
    cases = {
        "synthetic": ({"synthetic_inputs": True}, "inputs_are_live_not_synthetic", "FAIL"),
        "no_deployed_commit": ({"deployed_commit": None}, "deployed_worker_parity", "UNKNOWN"),
        "clock_not_measured": ({"observations": {**stale_world(), "clock_skew_seconds": None}}, "clock_trusted", "UNKNOWN"),
        "clock_skewed": ({"observations": stale_world(skew=300.0)}, "clock_trusted", "FAIL"),
        "object_changed_after": ({"object_meta": meta_for(f, last_modified=OBS_AT + timedelta(seconds=1))}, "object_unchanged_since_observation", "FAIL"),
        "no_meta": ({"object_meta": None}, "object_unchanged_since_observation", "UNKNOWN"),
        "no_object": ({"object_file": None}, "object_evidence_complete", "FAIL"),
        "no_observations": ({"observations": None}, "live_refusal_observed", "FAIL"),
    }
    for name, (over, key, want) in cases.items():
        rec = D.diagnose(**{**base, **over})
        assert rec["root_cause"]["status"] == "NOT_CONFIRMED" and rec["root_cause"]["family"] is None, name
        assert rec["root_cause"]["basis"][key] == want and key in rec["root_cause"]["missing_or_failed"], name
        assert rec["root_cause"]["candidate_family"], name                                    # the hypothesis is still reported, never as a finding


def test_a_deployed_worker_that_differs_from_the_gate_sources_is_a_parity_failure_not_a_pass(tmp_path):
    repo = tmp_path / "other"
    for rel in GG.PARITY_SOURCES:
        dst = repo / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes((REPO / rel).read_bytes())
    g = lambda *a: subprocess.run(["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *a], check=True, capture_output=True, text=True).stdout.strip()  # noqa: E731
    g("init", "-q")
    g("add", "-A")
    g("commit", "-q", "-m", "same")
    same = g("rev-parse", "HEAD")
    victim = repo / GG.PARITY_SOURCES[0]
    victim.write_bytes(victim.read_bytes() + b"\n// an older deployed build\n")
    g("commit", "-qam", "older build")
    older = g("rev-parse", "HEAD")
    assert D.diagnose(now=NOW, deployed_commit=same, parity_repo=repo)["deployed_worker"]["status"] == "OK"
    rec = D.diagnose(now=NOW, deployed_commit=older, parity_repo=repo)
    assert rec["deployed_worker"]["status"] == "DIFFERS" and rec["deployed_worker"]["differing"] == [GG.PARITY_SOURCES[0]]
    assert rec["root_cause"]["basis"]["deployed_worker_parity"] == "FAIL"
    unknown = D.diagnose(now=NOW, deployed_commit="0" * 40, parity_repo=repo)["deployed_worker"]
    assert unknown["status"] == "UNVERIFIABLE" and unknown["unverifiable"]                     # a commit the repo does not hold proves nothing


def test_with_no_inputs_the_receipt_is_not_confirmed_and_says_what_is_missing():
    rec = D.diagnose(now=NOW)
    rc = rec["root_cause"]
    assert rc["status"] == "NOT_CONFIRMED" and rec["cause"]["family"] == "UNEVALUATED" and rec["object"]["state"] == "not_supplied"
    assert {"live_refusal_observed", "object_evidence_complete", "deployed_worker_parity", "clock_trusted"} <= set(rc["missing_or_failed"])
    assert rec["observed"]["problems"] == ["NO_OBSERVATIONS"] and rec["published"] is False


# --------------------------------------------------------------------------------------------------------------------------- object states
@needs_node
def test_a_missing_empty_or_failed_read_is_named_and_a_failed_read_is_never_a_finding(tmp_path):
    w = {"schema": D.OBS_SCHEMA, "clock_skew_seconds": 1.0, "observations": [obs_row(r, 503, "feed_unavailable") for r in D.ROUTES]}
    miss = D.diagnose(now=NOW, observations=w, object_state="missing", object_meta={"schema": D.META_SCHEMA, "state": "missing"}, deployed_commit=HEAD, parity_repo=REPO)
    assert miss["cause"]["family"] == "OBJECT_MISSING" and miss["object"]["state"] == "missing"
    assert miss["root_cause"]["basis"]["worker_predicates_reproduce_observed_reason"] == "PASS" and miss["root_cause"]["status"] == "NOT_CONFIRMED"
    assert "object_unchanged_since_observation" in miss["root_cause"]["missing_or_failed"]       # nothing shows the key was absent AT the observation
    zero = tmp_path / "zero.json"
    zero.write_bytes(b"")
    assert D.diagnose(now=NOW, observations=w, object_file=zero)["cause"]["family"] == "OBJECT_EMPTY"
    failed = D.diagnose(now=NOW, observations=w, object_state="fetch_failed", object_meta={"schema": D.META_SCHEMA, "state": "fetch_failed"})
    assert failed["cause"]["family"] == "UNEVALUATED" and failed["cause"]["reason_code"] == "OBJECT_FETCH_FAILED" and failed["root_cause"]["status"] == "NOT_CONFIRMED"
    wrong = D.diagnose(now=NOW, observations={"schema": D.OBS_SCHEMA, "clock_skew_seconds": 1.0, "observations": [obs_row(r, 503, "intelligence_stale") for r in D.ROUTES]},
                       object_state="missing", object_meta={"schema": D.META_SCHEMA, "state": "missing"})
    assert wrong["root_cause"]["basis"]["worker_predicates_reproduce_observed_reason"] == "FAIL"   # a missing object does not explain a stale-reason refusal


@needs_node
def test_a_utf16_copy_is_assessed_against_the_stored_size_instead_of_blamed_on_the_producer(tmp_path):
    f = tmp_path / "u16.json"
    f.write_bytes(b"\xff\xfe" + json.dumps(doc()).encode("utf-16-le"))                          # what PowerShell `>` / Out-File produce
    local = f.stat().st_size
    def assess(**m):
        return D.diagnose(now=NOW, observations=stale_world(), object_file=f, object_meta={"schema": D.META_SCHEMA, "state": "present", **m})["object"]
    assert assess(content_length=local)["encoding_assessment"] == "STORED_OBJECT_UTF16"                  # R2 holds UTF-16: a producer defect
    assert assess(content_length=(local - 2) // 2)["encoding_assessment"] == "LOCAL_COPY_MANGLED_STORED_SIZE_DIFFERS"   # R2 holds UTF-8: the local copy was mangled
    assert assess()["encoding_assessment"] == "UNDETERMINED_NO_METADATA"
    rec = D.diagnose(now=NOW, observations=stale_world(), object_file=f, object_meta={"schema": D.META_SCHEMA, "state": "present", "content_length": (local - 2) // 2})
    assert rec["cause"]["family"] == "OBJECT_UNPARSEABLE" and rec["root_cause"]["status"] == "NOT_CONFIRMED"


@needs_node
def test_the_receipt_distinguishes_the_observation_instant_from_now(tmp_path):
    f = put(tmp_path, "latest", doc(gen=NOW - timedelta(hours=5, minutes=59)))               # fresh at the observation, stale 2 minutes later
    rec = D.diagnose(now=NOW + timedelta(hours=1), observations={"schema": D.OBS_SCHEMA, "clock_skew_seconds": 1.0, "observations": [obs_row(r, 200, None) for r in D.ROUTES]},
                     object_file=f, object_meta=meta_for(f))
    assert rec["verdict_at_observation"]["latest"]["servable"] is True and rec["verdict_now"]["latest"]["servable"] is False
    assert rec["verdict_at_observation"]["age_seconds_at_observation"] < 6 * 3600 < rec["object"]["age_seconds_now"]


# --------------------------------------------------------------------------------------------------------------------------- upstream hypothesis
@needs_node
def test_a_held_publication_is_reported_as_a_hypothesis_never_as_the_root_cause(tmp_path):
    sd = tmp_path / "state"
    sd.mkdir()
    (sd / "admission_ledger.json").write_text(json.dumps({"schema": "cdb_admission_ledger/1", "reservations": {"20261207T1000IST": {}}, "blocked_slots": {},          # hand-built minimal ledger
                                                          "last_published_generation_at": iso(NOW - timedelta(hours=9))}), encoding="utf-8")
    rec = diag(tmp_path, STALE(), state_dir=sd)
    assert rec["upstream"]["unresolved_reservations"] == 1 and rec["upstream"]["last_published_generation_age_s"] == 9 * 3600
    assert rec["cause"]["hypothesis"] == "PUBLICATION_HELD_OR_INTERRUPTED" and rec["root_cause"]["family"] == "OBJECT_STALE"
    quiet = tmp_path / "quiet"
    quiet.mkdir()
    (quiet / "admission_ledger.json").write_text(json.dumps({"schema": "cdb_admission_ledger/1", "reservations": {}, "blocked_slots": {}}), encoding="utf-8")
    assert diag(tmp_path, STALE(), state_dir=quiet)["cause"]["hypothesis"] == "NO_RECENT_PUBLICATION_RECORDED"
    assert diag(tmp_path, STALE(), state_dir=tmp_path / "nowhere")["upstream"] == {"supplied": True, "readable": False}


# --------------------------------------------------------------------------------------------------------------------------- sanitisation
CANARIES = ("CANARY-TITLE-", "intel--000", "example.invalid", "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI", "bearer ", "<script", "ops@example")


@needs_node
def test_a_receipt_never_carries_content_paths_urls_credentials_or_hostile_response_text(tmp_path):
    hostile = {"reason": "intelligence_stale", "error": "<script>alert(1)</script>", "title": "CANARY-TITLE-9", "items": [row(0)], "owner": "ops@example.invalid",
               "intelligence": {"status": "stale", "generated_at": "not-a-date", "note": "bearer AKIAIOSFODNN7EXAMPLE", "advisory_count": 5},
               "checks": {"intelligence_available": "false", "extra": "wJalrXUtnFEMI"}, "publication_state": "x" * 200}
    w = stale_world()
    w["observations"][0]["body"] = hostile
    w["observations"].append({"route": "/etc/passwd", "observed_at": iso(OBS_AT), "http_status": 200, "body": {"reason": "x"}})
    rec = diag(tmp_path, STALE(), observations=w)
    text = json.dumps(rec)
    for c in CANARIES + (str(tmp_path), str(REPO), "/etc/passwd"):
        assert c not in text, c
    assert "OBSERVATION_ROUTE_UNKNOWN" in rec["observed"]["problems"]                         # the unknown route was dropped and said so, not trusted
    first = rec["observed"]["routes"][0]
    assert first["observed_reason"] == "intelligence_stale" and first["worker_generated_at"] is None       # "not-a-date" was dropped, not carried
    assert D.sanitize_body({"reason": "a b"}) == {} and D.sanitize_body({"reason": "ok_token.1"}) == {"reason": "ok_token.1"} and D.sanitize_body(["x"]) == {}
    assert D.sanitize_body({"age_seconds": True, "advisory_count": 1e15, "count": 4}) == {"count": 4}


def test_metadata_keeps_size_and_time_but_not_the_etag_or_anything_unknown():
    m = D.sanitize_meta({"schema": D.META_SCHEMA, "state": "present", "content_length": 10, "last_modified": "2026-12-07T01:00:00Z", "bucket_binding": "INTEL_R2",
                         "etag": '"d41d8cd98f00b204e9800998ecf8427e"', "owner": "x"})
    assert m == {"state": "present", "content_length": 10, "last_modified": "2026-12-07T01:00:00Z", "bucket_binding": "INTEL_R2"}
    assert D.sanitize_meta({"schema": "other"}) == {} and D.sanitize_meta({"schema": D.META_SCHEMA, "content_length": -1, "state": "bogus"}) == {}


# --------------------------------------------------------------------------------------------------------------------------- live_read.probe (labelled fake transport)
def fake_fetch(seen, *, status=503, body=None, date="Mon, 07 Dec 2026 06:30:01 GMT", fail=None):
    def f(url, timeout):
        seen.append(url)
        if fail and fail in url:
            raise LR.TransportError("TIMEOUT")
        return status, {"date": date, "set-cookie": "must-not-be-kept"}, json.dumps(body if body is not None else {"reason": "intelligence_stale", "title": "CANARY-TITLE-1"}).encode()
    return f


def clock_at(dt):
    return lambda: dt


def test_probe_reads_exactly_the_five_routes_anonymously_and_keeps_only_sanitised_fields():
    seen = []
    p = LR.probe(fetch=fake_fetch(seen), clock=clock_at(NOW))
    assert [u.split("?")[0] for u in seen] == [f"https://intel.cyberdudebivash.com{r}" for r in D.ROUTES] and all(re.search(r"\?cdb_diag=\d+$", u) for u in seen)
    assert [o["route"] for o in p["observations"]] == list(D.ROUTES) and {o["http_status"] for o in p["observations"]} == {503}
    assert p["observations"][0]["body"] == {"reason": "intelligence_stale"}                    # the canary title never made it in
    assert p["clock_skew_seconds"] == -1.0 and p["base"] == "intel.cyberdudebivash.com" and "CANARY" not in json.dumps(p) and "cookie" not in json.dumps(p).lower()
    assert D.sanitize_observations(p)["ok"] is True                                              # what probe writes is what diagnose accepts


def test_probe_records_a_transport_failure_as_an_observation_not_an_exception():
    seen = []
    p = LR.probe(fetch=fake_fetch(seen, fail="/api/feed.json"), clock=clock_at(NOW))
    bad = [o for o in p["observations"] if o["transport_error"]]
    assert [(o["route"], o["http_status"], o["transport_error"]) for o in bad] == [("/api/feed.json", 599, "TIMEOUT")] and len(p["observations"]) == 5


def test_probe_handles_non_json_bodies_and_a_malformed_date_header():
    def f(url, timeout):
        return 502, {"date": "not a date"}, b"<html>Bad gateway CANARY-TITLE-3</html>"
    p = LR.probe(fetch=f, clock=clock_at(NOW))
    assert all(o["body"] == {} and o["http_status"] == 502 for o in p["observations"]) and p["clock_skew_seconds"] is None and "CANARY" not in json.dumps(p)


@pytest.mark.parametrize("bad", ["http://intel.cyberdudebivash.com", "https://evil.example", "https://intel.cyberdudebivash.com.evil.example", "https://user:pw@intel.cyberdudebivash.com", "https://intel.cyberdudebivash.com:8443",
                                 "https://intel.cyberdudebivash.com/path", "https://intel.cyberdudebivash.com/?x=1", "https://intel.cyberdudebivash.com#f", "ftp://intel.cyberdudebivash.com", ""])
def test_probe_refuses_any_origin_but_the_allow_listed_https_host(bad):
    with pytest.raises(ValueError):
        LR.probe(bad, fetch=fake_fetch([]), clock=clock_at(NOW))


def test_the_default_transport_sends_a_bare_get_with_no_credential_cookie_or_identity(monkeypatch):
    captured = []

    class Resp:
        status, headers = 200, {"Date": "Mon, 07 Dec 2026 06:30:00 GMT"}
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, n=-1): return b"{}"
    monkeypatch.setattr("urllib.request.urlopen", lambda req, timeout=None: captured.append((req, timeout)) or Resp())
    status, headers, body = LR._default_fetch("https://intel.cyberdudebivash.com/api/health?cdb_diag=1", 5.0)
    req, timeout = captured[0]
    assert (status, body, timeout) == (200, b"{}", 5.0) and req.get_method() == "GET" and req.data is None
    assert {k.lower() for k in req.headers} == {"user-agent", "accept", "cache-control"} and "authorization" not in {k.lower() for k in req.headers}


# --------------------------------------------------------------------------------------------------------------------------- live_read.fetch_object (labelled fake runner)
ACCT = "0123456789abcdef0123456789abcdef"
SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
CRED = {"CF_ACCOUNT_ID": ACCT, "AWS_ACCESS_KEY_ID": "AKIAIOSFODNN7EXAMPLE", "AWS_SECRET_ACCESS_KEY": SECRET}


class Proc:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


def runner_factory(calls, head=None, get=None, payload=b'{"x":1}'):
    def run(cmd, **kw):
        calls.append((cmd, kw))
        if "head-object" in cmd:
            return head if head is not None else Proc(0, json.dumps({"ContentLength": len(payload), "LastModified": "2026-12-07T01:00:00+00:00", "ETag": '"abc"'}))
        if "get-object" in cmd:
            if get is not None:
                return get
            Path(cmd[-1]).write_bytes(payload)
            return Proc(0)
        raise AssertionError(cmd)
    return run


def fetch(tmp, runner, environ=None, which=lambda n: "/usr/bin/aws"):
    return LR.fetch_object(tmp / "obj.bin", repo=REPO, runner=runner, which=which, environ=CRED if environ is None else environ)


def test_the_bucket_and_key_come_from_the_workers_own_source_not_from_this_package():
    b = LR.read_binding(REPO)
    assert b == {"binding": "INTEL_R2", "bucket": "sentinel-apex-data", "key": "api/v1/intel/latest.json", "binding_source": "env.production"}
    assert re.search(r'^const LATEST_JSON_KEY\s*=\s*"' + re.escape(b["key"]) + '";', (REPO / "workers/intel-gateway/src/index.js").read_text(encoding="utf-8"), re.M)
    assert f'bucket_name = "{b["bucket"]}"' in (REPO / "workers/intel-gateway/wrangler.toml").read_text(encoding="utf-8")


def test_disagreeing_bucket_bindings_or_a_missing_key_declaration_are_refused_not_guessed(tmp_path):
    g = tmp_path / "workers/intel-gateway"
    (g / "src").mkdir(parents=True)
    (g / "src/index.js").write_text('const LATEST_JSON_KEY = "k.json";\n', encoding="utf-8")
    toml = lambda top, prod: f'[[r2_buckets]]\nbinding = "INTEL_R2"\nbucket_name = "{top}"\n[[env.production.r2_buckets]]\nbinding = "INTEL_R2"\nbucket_name = "{prod}"\n'   # noqa: E731
    (g / "wrangler.toml").write_text(toml("a", "a"), encoding="utf-8")
    assert LR.read_binding(tmp_path)["bucket"] == "a"
    (g / "wrangler.toml").write_text(toml("a", "b"), encoding="utf-8")
    with pytest.raises(ValueError):
        LR.read_binding(tmp_path)
    (g / "wrangler.toml").write_text(toml("a", "a"), encoding="utf-8")
    (g / "src/index.js").write_text("// no key here\n", encoding="utf-8")
    with pytest.raises(ValueError):
        LR.read_binding(tmp_path)
    meta = LR.fetch_object(tmp_path / "o", repo=tmp_path, runner=lambda *a, **k: (_ for _ in ()).throw(AssertionError("no request may be made")), which=lambda n: "/x/aws", environ=CRED)
    assert meta["state"] == "fetch_failed" and meta["reason"] == "WORKER_BINDING_UNREADABLE"


def test_a_successful_read_is_head_then_get_with_names_only_in_the_command_and_no_value_in_the_result(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_CANARYSHOULDNOTLEAK")
    calls = []
    meta = fetch(tmp_path, runner_factory(calls))
    assert meta["state"] == "present" and meta["content_length"] == 7 and meta["last_modified"] == "2026-12-07T01:00:00Z" and meta["reason"] is None
    assert [c[0][2] for c in calls] == ["head-object", "get-object"] and (tmp_path / "obj.bin").read_bytes() == b'{"x":1}'
    for cmd, kw in calls:
        assert cmd[:2] == ["/usr/bin/aws", "s3api"] and "--bucket" in cmd and cmd[cmd.index("--bucket") + 1] == "sentinel-apex-data"
        assert cmd[cmd.index("--endpoint-url") + 1] == f"https://{ACCT}.r2.cloudflarestorage.com"
        assert not any(SECRET in a or "AKIA" in a for a in cmd)                                  # credentials ride in the environment, never in argv
        assert kw["env"]["AWS_SECRET_ACCESS_KEY"] == SECRET and "GITHUB_TOKEN" not in kw["env"] and kw["check"] is False and kw["timeout"] == 90.0
    assert SECRET not in json.dumps(meta) and "AKIA" not in json.dumps(meta) and "abc" not in json.dumps(meta)          # not even the ETag
    assert not any(c[0][2] in ("put-object", "delete-object", "copy-object", "put-object-acl") for c in calls)           # read-only by construction


def test_the_fetch_mutates_nothing_remote_by_construction():
    src = Path(LR.__file__).read_text(encoding="utf-8")
    verbs = set(re.findall(r'"((?:head|get|put|delete|copy|list|create|restore|abort|upload)-[a-z-]+)"', src))
    assert verbs == {"head-object", "get-object"}, verbs


@pytest.mark.parametrize("environ,reason,names", [
    ({}, "CREDENTIALS_NOT_IN_ENVIRONMENT", ["CF_ACCOUNT_ID", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"]),
    ({"CF_ACCOUNT_ID": ACCT, "AWS_ACCESS_KEY_ID": "  "}, "CREDENTIALS_NOT_IN_ENVIRONMENT", ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"]),
])
def test_absent_credential_names_are_reported_as_names_and_nothing_is_run(tmp_path, environ, reason, names):
    calls = []
    meta = fetch(tmp_path, runner_factory(calls), environ=environ)
    assert meta["state"] == "fetch_failed" and meta["reason"] == reason and meta["missing_names"] == names and calls == []
    assert SECRET not in json.dumps(meta)


def test_a_malformed_account_or_missing_cli_stops_before_any_request(tmp_path):
    calls = []
    assert fetch(tmp_path, runner_factory(calls), environ={**CRED, "CF_ACCOUNT_ID": "../../etc"})["reason"] == "ACCOUNT_ID_MALFORMED"
    assert fetch(tmp_path, runner_factory(calls), which=lambda n: None)["reason"] == "AWS_CLI_MISSING" and calls == []


@pytest.mark.parametrize("stderr,state,reason", [
    ("An error occurred (404) when calling the HeadObject operation: Not Found", "missing", None),
    ("An error occurred (NoSuchKey) when calling the HeadObject operation", "missing", None),
    ("An error occurred (403) when calling the HeadObject operation: Forbidden", "fetch_failed", "ACCESS_DENIED"),
    ("An error occurred (InvalidAccessKeyId) when calling the HeadObject operation", "fetch_failed", "CREDENTIAL_REJECTED"),
    ("Could not connect to the endpoint URL: https://CANARY.r2.cloudflarestorage.com", "fetch_failed", "NETWORK_UNREACHABLE"),
    ("something unexpected CANARY-TITLE-1", "fetch_failed", "AWS_CLI_ERROR"),
])
def test_a_failed_head_is_classified_from_a_closed_set_and_the_cli_text_is_never_kept(tmp_path, stderr, state, reason):
    meta = fetch(tmp_path, runner_factory([], head=Proc(254, "", stderr)))
    assert (meta["state"], meta["reason"]) == (state, reason) and "CANARY" not in json.dumps(meta)
    assert not (tmp_path / "obj.bin").exists()


def test_an_empty_object_is_a_finding_and_is_not_downloaded(tmp_path):
    calls = []
    meta = fetch(tmp_path, runner_factory(calls, head=Proc(0, json.dumps({"ContentLength": 0, "LastModified": "2026-12-07T01:00:00Z"}))))
    assert meta["state"] == "empty" and meta["content_length"] == 0 and [c[0][2] for c in calls] == ["head-object"] and not (tmp_path / "obj.bin").exists()


def test_a_download_that_does_not_match_the_head_size_is_a_failed_read_not_evidence(tmp_path):
    calls = []
    run = runner_factory(calls, payload=b'{"x":1}', head=Proc(0, json.dumps({"ContentLength": 99, "LastModified": "2026-12-07T01:00:00Z"})))
    meta = fetch(tmp_path, run)
    assert meta["state"] == "fetch_failed" and meta["reason"] == "SIZE_MISMATCH"
    assert fetch(tmp_path, runner_factory([], head=Proc(0, "not json")))["reason"] == "HEAD_OUTPUT_UNPARSEABLE"
    assert fetch(tmp_path, runner_factory([], get=Proc(1, "", "boom")))["state"] == "fetch_failed"


def test_a_hung_or_unrunnable_cli_is_a_failed_read(tmp_path):
    def hang(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 1)
    assert fetch(tmp_path, hang)["reason"] == "AWS_CLI_TIMEOUT_OR_UNRUNNABLE"
    def gone(cmd, **kw):
        raise FileNotFoundError()
    assert fetch(tmp_path, gone)["reason"] == "AWS_CLI_TIMEOUT_OR_UNRUNNABLE"


# --------------------------------------------------------------------------------------------------------------------------- CLI
def run_cli(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = cli.main(argv)
    return code, json.loads(buf.getvalue())


@needs_node
def test_cli_diagnose_writes_a_utf8_receipt_without_bom_and_one_json_document_on_stdout(tmp_path):
    f = put(tmp_path, "latest", STALE())
    (tmp_path / "obs.json").write_text(json.dumps(stale_world()), encoding="utf-8")
    (tmp_path / "meta.json").write_text(json.dumps(meta_for(f)), encoding="utf-8")
    out = tmp_path / "receipt.json"
    code, res = run_cli(["gateway-diagnose", "--observation", str(tmp_path / "obs.json"), "--object-file", str(f), "--object-meta", str(tmp_path / "meta.json"),
                         "--deployed-commit", HEAD, "--parity-repo", str(REPO), "--out", str(out), "--now", iso(NOW)])
    assert code == X.OK and res["published"] is False and res["reason"] == "DIAGNOSTIC_RECEIPT"
    raw = out.read_bytes()
    assert not raw.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")) and json.loads(raw.decode("utf-8")) == res["receipt"]
    assert res["summary"]["root_cause"] == "NOT_CONFIRMED" and "inputs_are_live_not_synthetic" in res["summary"]["missing_or_failed"]      # --now marks a replay


@needs_node
def test_cli_diagnose_treats_unreadable_inputs_as_missing_evidence_never_as_a_pass(tmp_path):
    (tmp_path / "obs.json").write_bytes(b"\xff\xfe{\x00")                                         # UTF-16 garbage where the observation should be
    code, res = run_cli(["gateway-diagnose", "--observation", str(tmp_path / "obs.json"), "--object-meta", str(tmp_path / "absent.json")])
    assert code == X.OK and res["summary"]["root_cause"] == "NOT_CONFIRMED" and res["receipt"]["observed"]["problems"] == ["OBSERVATION_SCHEMA"]


def test_cli_fetch_without_credentials_writes_the_failure_meta_and_exits_preflight_blocked(tmp_path, monkeypatch):
    for n in LR.CRED_NAMES:
        monkeypatch.delenv(n, raising=False)
    code, res = run_cli(["gateway-fetch-object", "--object-out", str(tmp_path / "o"), "--meta-out", str(tmp_path / "m.json")])
    meta = json.loads((tmp_path / "m.json").read_text(encoding="utf-8"))
    assert code == X.PREFLIGHT_BLOCKED and res["reason"] == "OBJECT_FETCH_FAILED" and res["summary"]["reason"] == "CREDENTIALS_NOT_IN_ENVIRONMENT"
    assert meta["state"] == "fetch_failed" and meta["missing_names"] == list(LR.CRED_NAMES) and not (tmp_path / "o").exists()


def test_cli_probe_refuses_a_foreign_origin_and_records_a_refusal_as_an_observation(tmp_path, monkeypatch):
    code, res = run_cli(["gateway-probe", "--out", str(tmp_path / "o.json"), "--base-url", "https://evil.example"])
    assert code == X.USAGE and not (tmp_path / "o.json").exists()

    class Resp:
        status, headers = 503, {"Date": "Mon, 07 Dec 2026 06:30:00 GMT"}
        def __enter__(self): return self
        def __exit__(self, *a): return False
        def read(self, n=-1): return json.dumps({"reason": "intelligence_stale", "title": "CANARY-TITLE-2"}).encode()
    monkeypatch.setattr("urllib.request.urlopen", lambda req, timeout=None: Resp())
    code, res = run_cli(["gateway-probe", "--out", str(tmp_path / "o.json")])
    saved = (tmp_path / "o.json").read_bytes()
    assert code == X.OK and res["reason"] == "GATEWAY_PROBED" and res["summary"]["status_counts"] == {"503": 5}          # a 503 is the observation, not a command failure
    assert not saved.startswith((b"\xef\xbb\xbf", b"\xff\xfe")) and b"CANARY" not in saved and D.sanitize_observations(json.loads(saved))["ok"] is True


# --------------------------------------------------------------------------------------------------------------------------- PowerShell procedure (static: no pwsh here)
PS = PS1.read_text(encoding="utf-8")
CODE = re.sub(r"(?m)\s#\s.*$", "", re.sub(r"(?m)^\s*#(?!Requires).*$", "", re.sub(r"<#.*?#>", "", PS, flags=re.S)))        # executable text only: help block and comments removed


def cli_options():
    parser = cli.build_parser()
    sub = next(a for a in parser._actions if getattr(a, "choices", None) and "ingest" in a.choices)
    return {name: {o for a in sp._actions for o in a.option_strings} for name, sp in sub.choices.items()}


def test_the_script_is_ascii_requires_powershell_7_and_passes_only_commands_and_flags_the_cli_accepts():
    assert PS.isascii() and PS.startswith("#Requires -Version 7.2") and "\r" not in PS
    opts = cli_options()
    seen = {}
    for m in re.finditer(r"@\('(gateway-[a-z-]+)'((?:[^()]|\([^()]*\))*)\)", PS):
        cmd = m.group(1)
        assert cmd in opts, cmd
        flags = set(re.findall(r"'(--[a-z][a-z-]*)'", m.group(0)))
        assert flags <= opts[cmd], (cmd, flags - opts[cmd])
        seen[cmd] = flags
    assert set(seen) == {"gateway-probe", "gateway-fetch-object", "gateway-diagnose"}
    assert {"--out"} <= seen["gateway-probe"] and {"--object-out", "--meta-out", "--repo"} <= seen["gateway-fetch-object"]
    assert {"--observation", "--out", "--parity-repo", "--node"} <= seen["gateway-diagnose"]
    assert "'--deployed-commit'" in PS and "'--state-dir'" in PS and "'--object-meta'" in PS and "'--object-file'" in PS


def test_the_script_is_read_only_and_cannot_publish_deploy_or_touch_a_credential_value():
    for banned in ("Invoke-Expression", "iex ", "Invoke-WebRequest", "Invoke-RestMethod", "curl ", "wget ", "wrangler", "aws ", "git push", "Start-Process", "Set-Content", "Add-Content", "Out-File",
                   "Export-Clixml", "Write-Host", "Get-ChildItem Env", "GetEnvironmentVariable", "$env:AWS", "$env:CF_", "$env:NVD", "Set-Item", "New-Item -ItemType File", "Register-ScheduledTask",
                   "schtasks", "sc.exe", "Stop-Service", "Set-Service", "Remove-Item -Recurse", "Get-Credential", "ConvertFrom-SecureString", "reg add", "setx"):
        assert banned not in CODE, banned
    calls = set(re.findall(r"@\('([a-z][a-z-]*)'", CODE))
    assert not calls & {"admission-confirm", "admission-resolve", "verify-published", "rollback-state", "admit", "build-candidate", "ingest", "stages-run"}
    assert "published = $false" in PS and "$Summary.published = $false" in PS and "read_only = $true" in PS
    redirect = re.search(r"(?<![0-9\-])>>?\s*[\$'\"A-Za-z.\\]", re.sub(r"2>\$\w+", "", CODE))                 # `->` inside message strings is not a redirection
    assert redirect is None, "no output redirection: Windows PowerShell redirection writes UTF-16 with a BOM"
    assert CODE.count("Remove-Item") == 1 and "-LiteralPath $ObjectCopy" in PS                    # the only deletion is the private object copy


def test_the_object_copy_is_removed_on_every_exit_path_and_credential_names_match_the_python_side():
    assert re.search(r"function Write-Result.*?Remove-ObjectCopy.*?exit \$Code", PS, re.S) and "finally {" in PS and "Remove-ObjectCopy" in PS.split("finally {", 1)[1]
    assert re.search(r"\$CredentialNames = @\(([^)]*)\)", PS).group(1).replace("'", "").replace(" ", "").split(",") == list(LR.CRED_NAMES)
    assert re.search(r"\[ValidatePattern\('\^\[0-9a-f\]\{40\}\$'\)\]\[string\]\$DeployedCommit", PS)
    assert "Test-Path -LiteralPath \"Env:$_\"" in PS                                              # presence by name; the value is never read here
    assert "PYTHONUTF8" in PS and "-OutDir must be a private directory outside the repository" in PS


def test_exit_codes_used_by_the_script_are_a_subset_of_the_python_contract():
    block = re.search(r"\$ExitCodes = \[ordered\]@\{(.*?)\}", PS, re.S).group(1)
    table = {k: int(v) for k, v in re.findall(r"([A-Z_]+) = (\d+)", block)}
    assert table and all(X.NAMES[v] == k for k, v in table.items())
