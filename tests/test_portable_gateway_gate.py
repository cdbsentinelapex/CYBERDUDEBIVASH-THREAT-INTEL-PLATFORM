"""Gateway serving gate: the portable pipeline must judge served bytes by the Worker's OWN predicates (real Node execution of the real modules).

Deterministic synthetic fixtures only; no network, no credential, no production read. The Worker modules are the oracle, so expectations here are written
from the Worker's documented contract (6 h inclusive freshness, 3 h future skew, strict ISO generated_at, count/id integrity, exact TLP:CLEAR walk, node and
body budgets) and several cases are deliberately ones a hand-written mirror would get wrong.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tests.pp_support import REPO  # noqa: F401  (puts ops/ on sys.path)

from portable_pipeline import exitcodes as X, gateway_gate as GG, reconcile as R, serving as S
from portable_pipeline.util import iso

NODE = shutil.which("node")
needs_node = pytest.mark.skipif(NODE is None, reason="Node.js is required to execute the real gateway Worker modules")
NOW = datetime(2026, 12, 7, 6, 30, 0, tzinfo=timezone.utc)
CT = R.load_contract(REPO)


def row(i, **over):
    r = {"id": f"intel--{i:04d}", "title": f"CANARY-TITLE-{i}", "source_url": f"https://example.invalid/a/{i}", "timestamp": "2026-12-07T05:00:00Z",
         "severity": "HIGH", "tlp": "TLP:CLEAR", "cves": [f"CVE-2026-{1000 + i}"]}
    r.update(over)
    return r


def doc(n=5, gen=None, **over):
    d = {"generated_at": iso(gen or NOW - timedelta(minutes=5)), "count": n, "items": [row(i) for i in range(n)]}
    d.update(over)
    return d


def put(tmp, name, d):
    p = Path(tmp) / f"{name}.json"
    p.write_text(d if isinstance(d, str) else json.dumps(d), encoding="utf-8")
    return p


def run(tmp, docs, *, now=NOW, **kw):
    return GG.evaluate({r: put(tmp, r, d) for r, d in docs.items()}, now=now, repo=REPO, **kw)


def only(rep, role="latest"):
    assert rep["available"], rep
    return rep["surfaces"][role]


# --------------------------------------------------------------------------------------------------------------------------- the Worker's verdicts
@needs_node
def test_a_fresh_all_clear_world_is_servable_on_every_route_and_on_health(tmp_path):
    world = {"canonical": doc(), "latest": doc(), "pro": doc(), "top10": doc(3), "apex": doc()}
    rep = run(tmp_path, world)
    assert rep["available"] and rep["reject_codes"] == [] and rep["blockers"] == []
    assert all(s["servable"] and s["http_status"] == 200 and s["gate"] == "ok" for s in rep["surfaces"].values())
    h = rep["surfaces"]["latest"]["health"]
    assert (h["status"], h["reason"], h["freshness"], h["age_seconds"], h["advisory_count"]) == (200, None, "fresh", 300, 5)
    assert all(v for v in rep["worker_sources"].values()) and len(rep["worker_sources"]) == 4          # which Worker source defined the verdict is bound


@needs_node
@pytest.mark.parametrize("age,ok", [(timedelta(hours=6), True), (timedelta(hours=6, seconds=1), False), (timedelta(hours=-3), True), (timedelta(hours=-3, seconds=-1), False)])
def test_freshness_boundaries_are_the_workers_inclusive_six_hours_and_three_hour_skew(tmp_path, age, ok):
    rep = run(tmp_path, {"latest": doc(gen=NOW - age)})
    s = only(rep)
    assert s["servable"] is ok
    if not ok:
        assert s["gate"] == "freshness" and s["reason"] in {"intelligence_stale", "generated_at_in_future"} and rep["reject_codes"] == [GG.NOT_SERVABLE]
        assert s["health"]["status"] == 503


@needs_node
@pytest.mark.parametrize("mutate,reason", [
    (lambda d: d.pop("generated_at"), "generated_at_missing"),
    (lambda d: d.update(generated_at="2026-12-07 06:25:00"), "generated_at_invalid"),           # no 'T', no offset: strict contract rejects what Date.parse would accept
    (lambda d: d.update(generated_at="2026-02-30T00:00:00Z"), "generated_at_invalid"),          # calendar roll-over is not a date
    (lambda d: d.update(count=4), "publication_count_mismatch"),
    (lambda d: d.update(count="5"), "publication_count_mismatch"),                              # a typed integrity assertion, not a coercible string
    (lambda d: d["items"].append(dict(d["items"][0])) or d.update(count=6), "invalid_intelligence_items"),   # repeated id
    (lambda d: d["items"][2].pop("id"), "invalid_intelligence_items"),
    (lambda d: d.update(items=[], count=0), "no_intelligence_items"),
    (lambda d: d.update(items={"a": 1}), "invalid_feed_structure"),
])
def test_structural_and_integrity_refusals_carry_the_workers_reason_code(tmp_path, mutate, reason):
    d = doc()
    mutate(d)
    rep = run(tmp_path, {"latest": d})
    s = only(rep)
    assert not s["servable"] and s["http_status"] == 503 and s["gate"] in {"freshness", "tlp"} and rep["reject_codes"] in ([GG.NOT_SERVABLE], [GG.TLP_UNVERIFIED])
    assert reason in (s["reason"], s["health"]["reason"])


@needs_node
@pytest.mark.parametrize("mutate", [
    lambda d: d["items"][1].update(tlp="TLP:GREEN"),
    lambda d: d["items"][1].update(tlp="TLP:AMBER+STRICT"),
    lambda d: d["items"][1].update(tlp=None),
    lambda d: d["items"][1].pop("tlp"),                                                          # an advisory without an explicit label is never anonymously authorised
    lambda d: d["items"][1].update(tlp_label="TLP:GREEN"),                                      # a secondary label can only be CLEAR as well
    lambda d: d["items"][1].update(classification="TLP:AMBER handling"),
    lambda d: d["items"][1].update(related_advisories=[{"id": "intel--x", "title": "child without a label"}]),     # a nested unlabeled advisory fails the whole document
    lambda d: d.update(tlp="TLP:RED"),
])
def test_any_node_that_is_not_exactly_tlp_clear_makes_the_worker_refuse_the_whole_document(tmp_path, mutate):
    d = doc()
    mutate(d)
    rep = run(tmp_path, {"latest": d, "pro": d})
    for role in ("latest", "pro"):
        s = rep["surfaces"][role]
        assert not s["servable"] and s["gate"] == "tlp" and s["reason"] == "public_classification_unverified" and s["http_status"] == 503
    assert rep["reject_codes"] == [GG.TLP_UNVERIFIED]
    assert rep["surfaces"]["latest"]["health"]["status"] in (200, 503)                         # health refuses on TLP only when the feed is otherwise healthy


@needs_node
def test_clear_is_accepted_in_the_workers_own_normal_form_not_a_stricter_one(tmp_path):
    d = doc()
    d["items"][0]["tlp"] = "  tlp:clear "
    d["items"][1]["tlp_label"] = "TLP:CLEAR"
    d["items"][2]["classification"] = "TLP:CLEAR"
    assert only(run(tmp_path, {"latest": d}))["servable"] is True


@needs_node
def test_health_names_the_tlp_denial_exactly_when_the_feed_is_otherwise_healthy(tmp_path):
    d = doc()
    d["items"][0]["tlp"] = "TLP:GREEN"
    h = only(run(tmp_path, {"latest": d}))["health"]
    assert (h["status"], h["reason"]) == (503, "public_classification_unverified")


@needs_node
def test_the_incident_2026_10_14_node_budget_is_enforced_and_reported_without_content(tmp_path):
    d = doc(60)
    for r in d["items"]:
        r["indicators"] = list(range(1800))                                                      # ~108,000 scalar visits, ~0.3 MB: fresh, all CLEAR, over the node budget
    rep = run(tmp_path, {"latest": d})
    s = only(rep)
    assert not s["servable"] and s["gate"] == "tlp" and s["publication_standard"]["node_budget_exceeded"] is True and s["bytes"] < 1024 * 1024
    assert rep["limits"]["max_public_nodes"] == 100000                                           # imported from the Worker, not mirrored here
    d["items"] = d["items"][:40]
    d["count"] = 40
    assert only(run(tmp_path, {"latest": d}))["servable"] is True                                # the same shape inside the budget is served


@needs_node
def test_body_budget_is_a_publication_standard_for_latest_not_a_worker_verdict_for_every_route(tmp_path):
    big = doc()
    big["items"][0]["narrative"] = "x" * (1024 * 1024 + 10)
    rep = run(tmp_path, {"canonical": big, "latest": big, "pro": big})
    assert all(rep["surfaces"][r]["servable"] for r in ("canonical", "latest", "pro"))           # the Worker's latest/pro handlers do not enforce a byte limit
    assert rep["surfaces"]["latest"]["publication_standard"]["within_body_limit"] is False
    assert rep["reject_codes"] == [GG.STANDARD_FAILED]                                          # r2_upload's preflight would refuse this canonical/latest before any R2 PUT
    only_pro = run(tmp_path, {"pro": big})
    assert only_pro["reject_codes"] == []


@needs_node
def test_top10_and_apex_are_gated_by_the_canonical_feed_and_their_own_freshness(tmp_path):
    fresh, stale = doc(), doc(gen=NOW - timedelta(hours=7))
    rep = run(tmp_path, {"latest": stale, "top10": doc(3), "apex": doc()})
    assert rep["surfaces"]["top10"]["gate"] == "canonical_freshness" and rep["surfaces"]["top10"]["reason"] == "intelligence_stale"      # its own timestamp is fresh
    assert rep["surfaces"]["apex"]["gate"] == "canonical_freshness" and rep["surfaces"]["apex"]["reason"] == "intelligence_stale"
    rep = run(tmp_path, {"latest": fresh, "top10": doc(3, gen=NOW - timedelta(hours=7)), "apex": stale})
    assert rep["surfaces"]["top10"]["reason"] == "intelligence_stale" and rep["surfaces"]["top10"]["gate"] == "freshness"
    assert rep["surfaces"]["apex"]["gate"] == "premium_freshness" and rep["surfaces"]["apex"]["reason"] == "premium_manifest_stale"
    assert rep["surfaces"]["latest"]["servable"] is True
    rep = run(tmp_path, {"canonical": fresh, "top10": doc(3), "apex": doc()})                    # no `latest` snapshot: the canonical file is the Worker's R2 object
    assert rep["surfaces"]["top10"]["servable"] and rep["surfaces"]["apex"]["servable"]


@needs_node
def test_unreadable_surfaces_are_refused_with_a_code_never_with_parser_text_or_a_path(tmp_path):
    rep = GG.evaluate({"latest": put(tmp_path, "latest", "{not json: SECRET-CANARY"), "pro": tmp_path / "absent-SECRET-PATH.json"}, now=NOW, repo=REPO)
    assert rep["available"] and rep["reject_codes"] == [GG.NOT_SERVABLE]
    assert rep["surfaces"]["latest"]["reason"] == "NOT_JSON" and rep["surfaces"]["pro"]["reason"] == "FILE_MISSING_OR_OUT_OF_BOUNDS"
    blob = json.dumps(rep)
    assert "SECRET" not in blob and str(tmp_path) not in blob


@needs_node
def test_report_never_contains_advisory_content_identifiers_or_paths(tmp_path):
    bad = doc()
    bad["items"][0]["tlp"] = "TLP:AMBER"
    bad["items"][0]["source_url"] = "https://secret.invalid/path"
    blob = json.dumps(run(tmp_path, {"latest": bad, "canonical": doc()}))
    for needle in ("CANARY-TITLE", "intel--0000", "secret.invalid", str(tmp_path), "CVE-2026"):
        assert needle not in blob


@needs_node
def test_verdicts_agree_with_the_repositorys_existing_publisher_preflight(tmp_path):
    """scripts/p0_r2_public_feed_diagnostic.mjs is what r2_upload/r2_resync run before any R2 PUT; the gate must never disagree with it on latest.json."""
    now = datetime.now(timezone.utc)
    cases = {"ok": doc(gen=now - timedelta(minutes=10)), "stale": doc(gen=now - timedelta(hours=8)),
             "green": doc(gen=now - timedelta(minutes=10)), "unlabeled": doc(gen=now - timedelta(minutes=10)), "count": doc(gen=now - timedelta(minutes=10), count=9)}
    cases["green"]["items"][0]["tlp"] = "TLP:GREEN"
    cases["unlabeled"]["items"][0].pop("tlp")
    for name, d in cases.items():
        p = put(tmp_path, name, d)
        legacy = json.loads(subprocess.run([NODE, str(REPO / "scripts/p0_r2_public_feed_diagnostic.mjs"), str(p)], capture_output=True, text=True, cwd=str(REPO)).stdout)
        rep = GG.evaluate({"latest": p}, now=now, repo=REPO)
        deliverable = legacy["verdict"] == "DELIVERABLE"
        gate_ok = rep["surfaces"]["latest"]["servable"] and rep["reject_codes"] == []
        assert gate_ok is deliverable, name


# ---------------------------------------------------------------------------------------------------------------------- evidence that cannot be had
def test_missing_node_is_unevaluated_evidence_not_a_pass(tmp_path):
    rep = GG.evaluate({"latest": put(tmp_path, "latest", doc())}, now=NOW, repo=REPO, node=str(tmp_path / "no-such-node"))
    assert rep["available"] is False and rep["unavailable_reason"] == "NODE_UNAVAILABLE" and rep["blockers"] == [GG.UNEVALUATED] and rep["surfaces"] == {}


def test_missing_worker_sources_are_unevaluated_evidence_not_a_pass(tmp_path):
    rep = GG.evaluate({"latest": put(tmp_path, "latest", doc())}, now=NOW, repo=tmp_path)
    assert rep["available"] is False and rep["unavailable_reason"] == "WORKER_SOURCES_MISSING" and rep["blockers"] == [GG.UNEVALUATED]


def test_unknown_or_empty_role_sets_are_usage_errors(tmp_path):
    with pytest.raises(ValueError):
        GG.evaluate({"nonsense": put(tmp_path, "x", doc())}, now=NOW, repo=REPO)
    with pytest.raises(ValueError):
        GG.evaluate({}, now=NOW, repo=REPO)


@pytest.mark.skipif(os.name == "nt", reason="uses a POSIX shell script as a stand-in executable")
def test_adapter_runs_with_a_scrubbed_environment_and_garbage_output_is_unevaluated(tmp_path, monkeypatch):
    fake = tmp_path / "fake-node"
    dump = tmp_path / "env.txt"
    fake.write_text(f"#!/bin/sh\nenv > '{dump}'\necho 'not json'\n", encoding="utf-8")
    fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
    for k in ("CLOUDFLARE_API_TOKEN", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "CDB_ADMIN_KEY"):
        monkeypatch.setenv(k, "SECRET-VALUE")
    rep = GG.evaluate({"latest": put(tmp_path, "latest", doc())}, now=NOW, repo=REPO, node=str(fake))
    assert rep["available"] is False and rep["unavailable_reason"] == "ADAPTER_OUTPUT_INVALID"
    seen = dump.read_text()
    assert "SECRET-VALUE" not in seen and "CLOUDFLARE" not in seen and "NODE_NO_WARNINGS=1" in seen and "PATH=" in seen


# ------------------------------------------------------------------------------------------------------------------ certification (serving.py)
def stub(roles, **per_role):
    rows = {r: {"servable": True, "http_status": 200, "gate": "ok", "reason": None} for r in roles}
    codes = set()
    for r, o in per_role.items():
        rows[r] = {**rows[r], **o}
        codes.add(GG.TLP_UNVERIFIED if o.get("gate") == "tlp" else GG.NOT_SERVABLE)
    return {"schema": GG.SCHEMA, "available": True, "unavailable_reason": None, "surfaces": rows, "worker_sources": {}, "reject_codes": sorted(codes), "blockers": []}


def serve(gateway, *, surfaces=("latest", "pro", "apex", "top10")):
    d = doc(12)
    docs = {n: (doc(10) if n == "top10" else d) for n in surfaces}
    obs = {"canonical": "a" * 64, **{n: "a" * 64 for n in docs}}
    return S.verify_serving(d, docs, contract=CT, now=NOW, expected_sha256=dict(obs), observed_sha256=obs, gateway=gateway)


ROLES = ["canonical", "latest", "pro", "apex", "top10"]


@pytest.mark.parametrize("gateway", [None, {}, {"schema": "other/1", "available": True, "surfaces": {r: {} for r in ROLES}, "reject_codes": []},
                                     {"schema": GG.SCHEMA, "available": False, "unavailable_reason": "NODE_UNAVAILABLE", "surfaces": {}, "reject_codes": [], "blockers": [GG.UNEVALUATED]}])
def test_certification_requires_worker_evidence(gateway):
    rep = serve(gateway)
    assert rep["verdict"] == R.DIAGNOSTIC and rep["certified"] is False and rep["certification_blockers"] == [GG.UNEVALUATED] and rep["exit_hint"] == "NOT_CERTIFIED"
    assert rep["gateway"]["evaluated"] is False


def test_a_partial_worker_evaluation_is_not_an_evaluation():
    rep = serve(stub(["canonical", "latest", "pro", "apex"]))
    assert rep["certification_blockers"] == [GG.UNEVALUATED] and rep["certified"] is False


def test_complete_worker_evidence_certifies_and_is_reported_per_surface():
    rep = serve(stub(ROLES))
    assert rep["verdict"] == R.CERTIFIED and rep["gateway"]["evaluated"] is True
    assert all(s["gateway"]["servable"] for s in rep["surfaces"])


def test_a_surface_the_worker_would_refuse_for_classification_is_a_policy_violation():
    rep = serve(stub(ROLES, pro={"servable": False, "http_status": 503, "gate": "tlp", "reason": "public_classification_unverified"}))
    assert rep["verdict"] == R.REJECTED and rep["reject_codes"] == [GG.TLP_UNVERIFIED] and rep["exit_hint"] == "POLICY_VIOLATION"
    assert next(s for s in rep["surfaces"] if s["name"] == "pro")["gateway"]["http_status"] == 503


def test_a_surface_the_worker_would_refuse_for_freshness_is_an_integrity_failure_even_when_evidence_is_otherwise_partial():
    rep = serve(stub(["canonical", "latest", "top10"], top10={"servable": False, "http_status": 503, "gate": "freshness", "reason": "intelligence_stale"}),
                surfaces=("latest", "top10"))
    assert rep["verdict"] == R.REJECTED and GG.NOT_SERVABLE in rep["reject_codes"] and rep["exit_hint"] == "INTEGRITY_FAILURE"


# --------------------------------------------------------------------------------------------------------------------------------------- the CLI
def cli(args):
    p = subprocess.run([sys.executable, str(REPO / "ops/portable_pipeline/launch.py"), *args], capture_output=True, text=True, cwd=str(REPO), timeout=180)
    return p.returncode, (json.loads(p.stdout) if p.stdout.strip() else None), p.stderr


def cli_world(tmp, mutate=None, now=NOW, extra=()):
    d = doc(12)
    docs = {"canonical": d, "latest": doc(12), "pro": doc(12), "apex": doc(12), "top10": doc(10)}
    if mutate:
        mutate(docs)
    args = ["verify-serving", "--repo", str(REPO), "--canonical", str(put(tmp, "canonical", docs["canonical"])), "--now", iso(now), *extra]
    for n in ("latest", "pro", "apex", "top10"):
        p = put(tmp, n, docs[n])
        args += ["--surface", f"{n}={p}", "--expect-sha256", f"{n}={__import__('hashlib').sha256(p.read_bytes()).hexdigest()}"]
    args += ["--expect-sha256", f"canonical={__import__('hashlib').sha256((Path(tmp) / 'canonical.json').read_bytes()).hexdigest()}"]
    return args


@needs_node
def test_cli_certifies_only_what_the_real_worker_would_serve(tmp_path):
    code, out, _ = cli(cli_world(tmp_path))
    assert code == X.OK and out["reason"] == R.CERTIFIED and out["summary"]["gateway"] == {"evaluated": True, "unavailable_reason": None}
    assert {s["name"]: s["worker_http_status"] for s in out["summary"]["surfaces"]} == {"latest": 200, "pro": 200, "apex": 200, "top10": 200}
    assert "CANARY-TITLE" not in json.dumps(out)


@needs_node
def test_cli_a_consistent_release_the_worker_would_503_is_not_certified(tmp_path):
    def non_clear(docs):
        for n in ("canonical", "latest", "pro", "apex", "top10"):
            docs[n]["items"][0]["tlp"] = "TLP:GREEN"                                              # identical everywhere: membership/identity/TLP-vs-canonical all agree
    code, out, _ = cli(cli_world(tmp_path, non_clear))
    assert code == X.POLICY_VIOLATION and out["summary"]["reject_codes"] == [GG.TLP_UNVERIFIED]
    assert {s["name"]: s["worker_http_status"] for s in out["summary"]["surfaces"]}["latest"] == 503


@needs_node
def test_cli_a_release_that_aged_past_the_window_is_refused_at_evaluation_time(tmp_path):
    code, out, _ = cli(cli_world(tmp_path, now=NOW + timedelta(hours=7)))
    assert code == X.INTEGRITY_FAILURE and GG.NOT_SERVABLE in out["summary"]["reject_codes"]


@needs_node
def test_cli_opting_out_of_the_worker_check_can_never_certify(tmp_path):
    code, out, _ = cli(cli_world(tmp_path, extra=["--no-gateway-check"]))
    assert code == X.PREPARED_NOT_PUBLISHED and out["status"] == "NOT_CERTIFIED" and out["summary"]["certification_blockers"] == [GG.UNEVALUATED]
    assert cli(cli_world(tmp_path, extra=["--no-gateway-check", "--require-certification"]))[0] == X.INTEGRITY_FAILURE


def test_cli_missing_node_is_a_blocker_not_a_pass(tmp_path):
    code, out, _ = cli(cli_world(tmp_path, extra=["--node", str(tmp_path / "no-such-node")]))
    assert code == X.PREPARED_NOT_PUBLISHED and out["summary"]["certification_blockers"] == [GG.UNEVALUATED]
    assert out["summary"]["gateway"] == {"evaluated": False, "unavailable_reason": "NODE_UNAVAILABLE"}


@needs_node
def test_cli_never_writes_into_the_repository(tmp_path):
    before = subprocess.run(["git", "status", "--porcelain", "--ignored"], capture_output=True, text=True, cwd=str(REPO)).stdout
    cli(cli_world(tmp_path))
    assert subprocess.run(["git", "status", "--porcelain", "--ignored"], capture_output=True, text=True, cwd=str(REPO)).stdout == before
