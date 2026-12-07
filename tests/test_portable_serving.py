"""Portable post-publication SERVING verification (offline snapshots, deterministic synthetic fixtures, no network, no credential).

Fixtures use rows shaped like the platform's advisories. TLP is judged through the repository's own ``scripts/tlp_policy.py`` (loaded by the reconcile
contract), and the CLI ``--candidate`` path uses a REAL sealed candidate built by ``candidate.build`` over a sparse export of this commit.
"""
from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tests.pp_support import REPO  # noqa: F401  (puts ops/ on sys.path)

from portable_pipeline import candidate as C, exitcodes as X, gateway_gate as GG, reconcile as R, serving as S, verify as V, workspace as W
from portable_pipeline.util import iso

CT = R.load_contract(REPO)
NOW = datetime(2026, 12, 7, 6, 30, 0, tzinfo=timezone.utc)
GEN = "2026-12-07T06:25:00Z"


def rec(n: int, **over):
    r = {"id": f"intel--{n:04d}", "title": f"Advisory {n}", "source_url": f"https://example.invalid/a/{n}", "timestamp": "2026-12-07T05:00:00Z",
         "severity": "HIGH", "tlp": "TLP:GREEN", "cves": [f"CVE-2026-{1000 + n}"]}
    r.update(over)
    return r


def surf(rows, gen=GEN, **kw):
    return {"generated_at": gen, "count": len(rows), "items": list(rows), **kw}


def digest(doc):
    return hashlib.sha256(json.dumps(doc, sort_keys=True).encode("utf-8")).hexdigest()


def world(n=12):
    """canonical feed + the four served surfaces, all consistent and in one generation."""
    rows = [rec(i) for i in range(n)]
    return surf(rows), {"latest": surf(rows), "pro": surf([{**r, "iq_score": 90} for r in rows]), "apex": surf(rows), "top10": surf(rows[:10])}


def gw_ok(roles, **per_role):
    """A Worker-evidence stand-in for LIBRARY tests of the membership/identity/TLP/generation logic (the real Worker predicates have their own suite in
    test_portable_gateway_gate.py and run for real in every CLI test below). ``per_role`` overrides a role's row, e.g. ``top10={"servable": False}``."""
    rows = {r: {"servable": True, "http_status": 200, "gate": "ok", "reason": None, "records": None, "bytes": None} for r in roles}
    codes = set()
    for r, o in per_role.items():
        rows[r] = {**rows[r], **o}
        if not rows[r]["servable"]:
            codes.add(GG.TLP_UNVERIFIED if rows[r].get("gate") == "tlp" else GG.NOT_SERVABLE)
    return {"schema": GG.SCHEMA, "available": True, "unavailable_reason": None, "surfaces": rows, "worker_sources": {}, "reject_codes": sorted(codes), "blockers": []}


def verify(canon, surfaces, *, bind=True, binding=None, **kw):
    obs = {"canonical": digest(canon), **{k: digest(v) for k, v in surfaces.items()}}
    gateway = kw.pop("gateway", gw_ok(["canonical", *surfaces]))
    return S.verify_serving(canon, surfaces, contract=kw.pop("ct", CT), now=kw.pop("now", NOW), expected_sha256=dict(obs) if bind else {},
                            observed_sha256=obs, binding=binding, gateway=gateway, **kw)


def codes(rep, surface=None):
    if surface:
        return next(s for s in rep["surfaces"] if s["name"] == surface)["reason_counts"]
    return rep["reject_codes"]


# ---------------------------------------------------------------------------------------------------------------- certification
def test_complete_bound_single_generation_evidence_is_certified():
    rep = verify(*world())
    assert rep["verdict"] == R.CERTIFIED and rep["certified"] and rep["certification_blockers"] == [] and rep["reject_codes"] == [] and rep["published"] is False
    assert rep["bytes_fully_bound"] and rep["generation"]["binding"] == "HASHES_AND_GENERATED_AT" and rep["generation"]["generated_at_span_s"] == 0.0
    assert [s["name"] for s in rep["surfaces"]] == ["apex", "latest", "pro", "top10"] and rep["exit_hint"] == "OK" and rep["missing_surfaces"] == []


def test_candidate_binding_is_reported_only_when_the_bytes_are_bound():
    canon, surfaces = world()
    rep = verify(canon, surfaces, binding={"candidate_id": "c" * 32, "slot": "20261207T1200IST"})
    assert rep["generation"]["binding"] == "CANDIDATE_MANIFEST" and rep["generation"]["candidate_id"] == "c" * 32
    assert verify(canon, surfaces, bind=False, binding={"candidate_id": "c" * 32})["generation"]["binding"] == "UNBOUND"


def test_report_is_deterministic_and_carries_no_record_content():
    canon, surfaces = world()
    a = json.dumps(verify(canon, surfaces), sort_keys=True)
    assert a == json.dumps(verify(copy.deepcopy(canon), copy.deepcopy(surfaces)), sort_keys=True)
    assert "Advisory" not in a and "example.invalid" not in a


def test_worker_entitlement_shaping_is_not_evaluated_or_relaxed():
    canon, surfaces = world()
    surfaces["latest"] = surf([{k: v for k, v in r.items() if k not in ("severity",)} | {"iocs_redacted": True, "ioc_count": 4} for r in canon["items"]])
    surfaces["pro"] = surf([{**r, "iocs": ["1.2.3.4"], "stix_bundle": {"x": 1}} for r in canon["items"]])
    rep = verify(canon, surfaces)
    assert rep["verdict"] == R.CERTIFIED and "shaping" in rep["note"]            # FREE/PRO/ENTERPRISE shaping stays the Worker's authority


# ---------------------------------------------------------------------------------------------- reviewer finding 6: empty inventory
def test_empty_surface_inventory_is_never_certified():
    canon, _ = world()
    rep = verify(canon, {})
    assert rep["verdict"] == R.DIAGNOSTIC and rep["certified"] is False and rep["missing_surfaces"] == ["latest", "pro", "apex", "top10"]
    assert set(rep["certification_blockers"]) == {"INVENTORY_INCOMPLETE", "HASH_UNBOUND", "GENERATION_UNBOUND"} and rep["exit_hint"] == "NOT_CERTIFIED"


@pytest.mark.parametrize("absent", ["latest", "pro", "apex", "top10"])
def test_each_surface_is_required_for_certification_and_a_missing_one_is_diagnostic_not_a_pass(absent):
    canon, surfaces = world()
    del surfaces[absent]
    rep = verify(canon, surfaces)
    assert rep["verdict"] == R.DIAGNOSTIC and rep["certified"] is False and rep["missing_surfaces"] == [absent]
    assert "INVENTORY_INCOMPLETE" in rep["certification_blockers"] and rep["exit_hint"] == "NOT_CERTIFIED"


@pytest.mark.parametrize("surface", ["latest", "pro", "apex", "top10"])
def test_a_surface_with_no_records_is_a_rejection(surface):
    canon, surfaces = world()
    surfaces[surface] = surf([])
    rep = verify(canon, surfaces)
    assert rep["verdict"] == R.REJECTED and "EMPTY_SURFACE" in codes(rep, surface) and rep["exit_hint"] == "INTEGRITY_FAILURE"


def test_unknown_surface_name_and_empty_canonical_fail_closed():
    canon, surfaces = world()
    with pytest.raises(R.ReconcileError, match="UNKNOWN_SURFACE:free"):
        verify(canon, {**surfaces, "free": surf([rec(1)])})
    with pytest.raises(R.ReconcileError, match="EMPTY_CANONICAL"):
        verify(surf([]), surfaces)


# --------------------------------------------------------------------------------------------------------- membership / identity
def test_surface_membership_must_equal_the_canonical_feed_for_full_surfaces():
    canon, surfaces = world()
    surfaces["latest"] = surf(canon["items"][:-1])
    surfaces["pro"] = surf([*canon["items"], rec(99)])
    surfaces["apex"] = surf([*canon["items"], canon["items"][0]])
    rep = verify(canon, surfaces)
    assert rep["verdict"] == R.REJECTED and rep["certified"] is False
    assert codes(rep, "latest") == {"MISSING_FROM_SURFACE": 1} and codes(rep, "pro") == {"EXTRA_IN_SURFACE": 1} and codes(rep, "apex") == {"DUPLICATE_ID": 1}


def test_top10_is_a_bounded_subset_not_a_full_surface():
    canon, surfaces = world(15)
    assert verify(canon, surfaces)["verdict"] == R.CERTIFIED                       # 10 of 15, none missing is fine for top10
    surfaces["top10"] = surf(canon["items"][:11])
    assert codes(verify(canon, surfaces), "top10") == {"TOP_N_EXCEEDED": 1}
    assert verify(canon, surfaces, top_n=11)["verdict"] == R.CERTIFIED
    surfaces["top10"] = surf([*canon["items"][:3], rec(500)])
    assert codes(verify(canon, surfaces), "top10") == {"EXTRA_IN_SURFACE": 1}


def test_declared_count_must_match_the_rows_served():
    canon, surfaces = world()
    surfaces["apex"] = {**surfaces["apex"], "count": 3}
    assert codes(verify(canon, surfaces), "apex") == {"COUNT_MISMATCH": 1}


@pytest.mark.parametrize("field,value", [("title", "A different headline"), ("source_url", "https://example.invalid/other"), ("timestamp", "2025-01-01T00:00:00Z")])
def test_served_identity_fields_must_equal_the_canonical_row(field, value):
    canon, surfaces = world()
    surfaces["pro"] = surf([{**r, field: value} if i == 0 else r for i, r in enumerate(canon["items"])])
    rep = verify(canon, surfaces)
    assert rep["verdict"] == R.REJECTED and codes(rep, "pro") == {"IDENTITY_FIELDS_CHANGED": 1} and codes(rep, "latest") == {}


@pytest.mark.parametrize("cves", [["CVE-2026-9999"], ["CVE-2026-1000", "CVE-2026-2222"], []])
def test_served_cve_identity_must_equal_the_canonical_row(cves):
    canon, surfaces = world()
    surfaces["latest"] = surf([{**r, "cves": cves} if i == 0 else r for i, r in enumerate(canon["items"])])
    rep = verify(canon, surfaces)
    assert rep["verdict"] == R.REJECTED and codes(rep, "latest") == {"CVE_IDENTITY_CHANGED": 1}


def test_cve_case_and_alternate_fields_are_not_a_false_rejection():
    canon, surfaces = world()
    surfaces["apex"] = surf([{**{k: v for k, v in r.items() if k != "cves"}, "cve_ids": [c.lower() for c in r["cves"]]} for r in canon["items"]])
    assert verify(canon, surfaces)["verdict"] == R.CERTIFIED


def test_incomplete_identity_on_either_side_is_rejected_not_skipped():
    canon, surfaces = world()
    surfaces["latest"] = surf([{k: v for k, v in r.items() if k != "title"} if i == 0 else r for i, r in enumerate(canon["items"])])
    rep = verify(canon, surfaces)
    assert rep["verdict"] == R.REJECTED and codes(rep, "latest") == {"MISSING_SOURCE_IDENTITY": 1}
    broken = copy.deepcopy(canon)
    del broken["items"][0]["source_url"]
    rep = verify(broken, world()[1])
    assert rep["verdict"] == R.REJECTED and "MISSING_SOURCE_IDENTITY" in rep["reject_codes"]
    dup = surf([*canon["items"], canon["items"][0]])
    assert "DUPLICATE_CANONICAL_ID" in verify(dup, world()[1])["reject_codes"]


# ------------------------------------------------------------------------------------------------------------------- effective TLP
def test_served_tlp_may_not_be_weaker_than_the_canonical_row_and_the_exit_is_a_policy_violation():
    canon, surfaces = world()
    canon["items"][0]["tlp"] = "TLP:AMBER"
    surfaces["pro"] = surf([{**r, "tlp": "TLP:CLEAR"} if i == 0 else r for i, r in enumerate(canon["items"])])
    rep = verify(canon, {**surfaces, "latest": surf(canon["items"]), "apex": surf(canon["items"]), "top10": surf(canon["items"][:10])})
    assert rep["verdict"] == R.REJECTED and codes(rep, "pro") == {"TLP_WEAKENED": 1} and rep["exit_hint"] == "POLICY_VIOLATION"
    tighter = surf([{**r, "tlp": "TLP:RED"} if i == 0 else r for i, r in enumerate(canon["items"])])
    assert verify(canon, {"latest": tighter, "pro": tighter, "apex": tighter, "top10": surf(tighter["items"][:10])})["verdict"] == R.CERTIFIED


@pytest.mark.parametrize("bad", [None, "", "TLP:PURPLE", 7])
def test_a_served_row_without_a_valid_tlp_label_is_a_policy_violation(bad):
    canon, surfaces = world()
    surfaces["latest"] = surf([{**r, "tlp": bad} if i == 0 else r for i, r in enumerate(canon["items"])])
    rep = verify(canon, surfaces)
    assert rep["verdict"] == R.REJECTED and codes(rep, "latest") == {"TLP_LABEL_MISSING_OR_INVALID": 1} and rep["exit_hint"] == "POLICY_VIOLATION"


def test_secondary_labels_evidence_components_and_legacy_policy_count_toward_served_tlp():
    canon, surfaces = world()
    canon["items"][0].update(tlp="TLP:CLEAR", tlp_label="TLP:AMBER")
    surfaces["latest"] = surf([{**r, "tlp_label": None} if i == 0 else r for i, r in enumerate(canon["items"])])          # secondary label dropped
    assert codes(verify(canon, surfaces), "latest") == {"TLP_WEAKENED": 1}
    canon2, surfaces2 = world()
    canon2["items"][0].update(tlp="TLP:CLEAR", evidence_chain=[{"tlp": "TLP:RED"}])
    surfaces2["apex"] = surf([{k: v for k, v in r.items() if k != "evidence_chain"} if i == 0 else r for i, r in enumerate(canon2["items"])])
    assert codes(verify(canon2, surfaces2), "apex") == {"TLP_WEAKENED": 1}
    white = copy.deepcopy(world()[0])
    white["items"][0]["tlp"] = "TLP:WHITE"
    surfaces3 = {k: surf(white["items"] if k != "top10" else white["items"][:10]) for k in S.ALL_SURFACES}
    assert "UPSTREAM_TLP_MISSING_OR_INVALID" in verify(white, surfaces3)["reject_codes"]                                # unmigrated v1 label is quarantined by default policy
    migrated = dataclasses.replace(CT, tlp_policy={**CT.tlp_policy, "legacy_white_treated_as_clear": True})
    assert verify(white, surfaces3, ct=migrated)["verdict"] == R.CERTIFIED


# ------------------------------------------------------------------------------------------------------ reviewer finding 7: digests
@pytest.mark.parametrize("bad", ["abc", "g" * 64, "a" * 63, "a" * 65, "", None, 12])
def test_malformed_sha256_values_are_input_errors_never_comparisons(bad):
    canon, surfaces = world()
    with pytest.raises(R.ReconcileError, match="MALFORMED_SHA256"):
        S.verify_serving(canon, surfaces, contract=CT, now=NOW, expected_sha256={"canonical": bad}, observed_sha256={"canonical": "a" * 64})
    with pytest.raises(R.ReconcileError, match="MALFORMED_SHA256"):
        S.verify_serving(canon, surfaces, contract=CT, now=NOW, expected_sha256={"canonical": "a" * 64}, observed_sha256={"canonical": bad})


def test_unbound_bytes_are_diagnostic_and_changed_bytes_are_an_integrity_rejection():
    canon, surfaces = world()
    unbound = verify(canon, surfaces, bind=False)
    assert unbound["verdict"] == R.DIAGNOSTIC and unbound["certification_blockers"] == ["HASH_UNBOUND"] and unbound["bytes_fully_bound"] is False
    assert unbound["generation"]["binding"] == "UNBOUND" and unbound["exit_hint"] == "NOT_CERTIFIED"
    obs = {"canonical": digest(canon), **{k: digest(v) for k, v in surfaces.items()}}
    rep = S.verify_serving(canon, surfaces, contract=CT, now=NOW, expected_sha256={**obs, "pro": "0" * 64}, observed_sha256=obs, gateway=gw_ok(["canonical", *surfaces]))
    assert rep["verdict"] == R.REJECTED and rep["reject_codes"] == ["HASH_MISMATCH"] and rep["exit_hint"] == "INTEGRITY_FAILURE"
    assert next(h for h in rep["hashes"] if h["name"] == "pro")["status"] == "MISMATCH"
    partial = {k: v for k, v in obs.items() if k != "top10"}                                       # one surface left unbound is still not certifiable
    assert S.verify_serving(canon, surfaces, contract=CT, now=NOW, expected_sha256=partial, observed_sha256=obs, gateway=gw_ok(["canonical", *surfaces]))["certification_blockers"] == ["HASH_UNBOUND"]


# --------------------------------------------------------------------------------------------- reviewer finding 8: generation binding
def test_snapshots_from_different_generations_are_rejected():
    canon, surfaces = world()
    surfaces["pro"] = surf(surfaces["pro"]["items"], gen=iso(NOW - timedelta(hours=4)))
    rep = verify(canon, surfaces)
    assert rep["verdict"] == R.REJECTED and rep["certified"] is False and rep["reject_codes"] == ["CROSS_GENERATION_SNAPSHOTS"] and rep["exit_hint"] == "INTEGRITY_FAILURE"
    assert rep["generation"]["generated_at_span_s"] == pytest.approx(4 * 3600 - 300)


def test_skew_within_the_bound_is_one_generation_and_the_bound_is_configurable():
    canon, surfaces = world()
    surfaces["pro"] = surf(surfaces["pro"]["items"], gen=iso(NOW - timedelta(minutes=5, seconds=-300)))        # 300 s before the others
    assert verify(canon, surfaces)["verdict"] == R.CERTIFIED
    surfaces["pro"] = surf(surfaces["pro"]["items"], gen=iso(NOW - timedelta(minutes=25)))                         # 20 minutes before the others
    assert verify(canon, surfaces)["reject_codes"] == ["CROSS_GENERATION_SNAPSHOTS"]
    assert verify(canon, surfaces, max_skew_s=1800.0)["verdict"] == R.CERTIFIED


@pytest.mark.parametrize("bad", [None, "", "yesterday", "2026-13-45T00:00:00Z", 12])
def test_a_surface_without_a_valid_generation_cannot_be_certified(bad):
    canon, surfaces = world()
    surfaces["apex"] = {**surfaces["apex"], "generated_at": bad}
    rep = verify(canon, surfaces)
    assert rep["verdict"] == R.DIAGNOSTIC and rep["certification_blockers"] == ["GENERATION_UNBOUND"] and rep["generation"]["binding"] == "UNBOUND"
    assert rep["generation"]["generated_at_span_s"] is None and rep["exit_hint"] == "NOT_CERTIFIED"


def test_a_bare_list_surface_has_no_generation_and_is_not_certifiable():
    canon, surfaces = world()
    surfaces["latest"] = list(canon["items"])
    rep = verify(canon, surfaces)
    assert rep["verdict"] == R.DIAGNOSTIC and rep["certification_blockers"] == ["GENERATION_UNBOUND"]


def test_a_generation_in_the_future_is_rejected():
    canon, surfaces = world()
    future = iso(NOW + timedelta(hours=3))
    surfaces = {k: surf(v["items"], gen=future) for k, v in surfaces.items()}
    rep = verify(canon, surfaces)
    assert rep["verdict"] == R.REJECTED and rep["reject_codes"] == ["GENERATION_IN_FUTURE"]


def test_contradicting_evidence_outranks_missing_evidence():
    canon, surfaces = world()
    del surfaces["top10"]
    surfaces["latest"] = surf(canon["items"][:-1])
    rep = verify(canon, surfaces, bind=False)
    assert rep["verdict"] == R.REJECTED and rep["certification_blockers"] == []              # blockers are only meaningful for a non-rejected report


# ------------------------------------------------------------------------------------------------------------------- the candidate
@pytest.fixture(scope="module")
def ws(tmp_path_factory):
    d = tmp_path_factory.mktemp("serving") / "ws"
    W.prepare(REPO, "HEAD", d, paths=("scripts", "config"))
    return d


PATHS = {"canonical": "api/feed.json", "latest": "api/v1/intel/latest.json", "pro": "api/v1/intel/latest_pro.json", "apex": "api/v1/intel/apex.json",
         "top10": "api/v1/intel/top10.json"}


def build_candidate(ws, tmp, *, skip=(), gens=None, mutate=None):
    canon, surfaces = world()
    docs = json.loads(json.dumps({"canonical": canon, **surfaces}).replace("TLP:GREEN", "TLP:CLEAR"))     # the public TLP boundary keeps only CLEAR records
    for n, g in (gens or {}).items():
        docs[n] = {**docs[n], "generated_at": g}
    if mutate:
        mutate(docs)
    stage = Path(tmp) / "stage"
    for n, rel in PATHS.items():
        if n in skip:
            continue
        p = stage / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(docs[n]), encoding="utf-8")
    (stage / "api" / "feed_manifest.json").write_text(json.dumps(docs["canonical"]), encoding="utf-8")
    out = C.build(ws, stage, Path(tmp) / "out", slot="20261207T1200IST", fence_token=3, commit="b" * 40, ingest_status="COMMITTED", ingest_evidence_sha256="e" * 64,
                  newest_source_item_at=iso(NOW - timedelta(hours=1)), synthetic=False, cfg=C.CandidateConfig(), max_age_minutes=60, clock=lambda: NOW)
    return Path(out["path"]), out["manifest"]


def test_candidate_expected_hashes_come_from_one_verified_manifest(ws, tmp_path):
    path, m = build_candidate(ws, tmp_path)
    r = V.candidate_expected_hashes(path)
    by_path = {f["path"]: f["sha256"] for f in m["files"]}
    assert r["ok"] and r["candidate_id"] == m["candidate_id"] and r["slot"] == m["slot"] and r["hashes"] == {n: by_path[p] for n, p in PATHS.items()}
    assert V.candidate_expected_hashes(path, {"pro": "api/elsewhere.json"})["reason"] == "PATH_NOT_IN_CANDIDATE:pro"


def test_candidate_missing_a_served_object_cannot_bind_it(ws, tmp_path):
    path, _ = build_candidate(ws, tmp_path, skip=("pro",))
    r = V.candidate_expected_hashes(path)
    assert r["ok"] is False and r["reason"] == "PATH_NOT_IN_CANDIDATE:pro" and "pro" not in r["hashes"]


def test_tampered_or_synthetic_candidates_never_bind_anything(ws, tmp_path):
    path, _ = build_candidate(ws, tmp_path)
    (path / "payload" / "api" / "feed.json").write_text("{}", encoding="utf-8")
    r = V.candidate_expected_hashes(path)
    assert r["ok"] is False and r["reason"].startswith("CANDIDATE_INTEGRITY:") and r["hashes"] == {}
    sub = tmp_path / "syn"
    sub.mkdir()
    spath, _ = build_candidate(ws, sub)
    manifest = json.loads((spath / C.MANIFEST_NAME).read_text())
    assert manifest["synthetic"] is False                                                         # the fixture itself is a genuine (non-synthetic) candidate
    orig = V.C.verify
    try:
        V.C.verify = lambda d: {**orig(d), "manifest": {**orig(d)["manifest"], "synthetic": True}}
        assert V.candidate_expected_hashes(spath)["reason"] == "SYNTHETIC_CANDIDATE_CANNOT_BIND_SERVING"
    finally:
        V.C.verify = orig


# ------------------------------------------------------------------------------------------------------------------------------- CLI
def cli(args):
    p = subprocess.run([sys.executable, str(REPO / "ops/portable_pipeline/launch.py"), *args], capture_output=True, text=True, cwd=str(REPO), timeout=120)
    return p.returncode, (json.loads(p.stdout) if p.stdout.strip() else None), p.stderr


def write_world(tmp, canon, surfaces):
    tmp = Path(tmp)
    clear = lambda doc: json.dumps(doc).replace("TLP:GREEN", "TLP:CLEAR")      # the Worker serves only TLP:CLEAR; CLI fixtures are judged by the real Worker predicates
    cp = tmp / "canonical.json"
    cp.write_text(clear(canon), encoding="utf-8")
    files = {}
    for n, d in surfaces.items():
        files[n] = tmp / f"{n}.json"
        files[n].write_text(clear(d), encoding="utf-8")
    return cp, files


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def cli_args(tmp, canon, surfaces, *, bound=True, extra=()):
    cp, files = write_world(tmp, canon, surfaces)
    a = ["verify-serving", "--repo", str(REPO), "--canonical", str(cp), "--now", iso(NOW), *extra]
    for n, f in files.items():
        a += ["--surface", f"{n}={f}"]
    if bound:
        a += ["--expect-sha256", f"canonical={sha(cp)}"] + [x for n, f in files.items() for x in ("--expect-sha256", f"{n}={sha(f)}")]
    return a


def test_cli_certifies_complete_bound_snapshots_and_never_publishes(tmp_path):
    code, out, _ = cli(cli_args(tmp_path, *world()))
    assert code == X.OK and out["reason"] == R.CERTIFIED and out["status"] == "OK" and out["published"] is False
    assert out["summary"]["bytes_fully_bound"] and out["summary"]["generation"]["binding"] == "HASHES_AND_GENERATED_AT"
    assert "Advisory" not in json.dumps(out)


def test_cli_incomplete_evidence_is_not_a_pass(tmp_path):
    canon, surfaces = world()
    code, out, _ = cli(cli_args(tmp_path, canon, surfaces, bound=False))
    assert code == X.PREPARED_NOT_PUBLISHED and out["status"] == "NOT_CERTIFIED" and out["summary"]["certification_blockers"] == ["HASH_UNBOUND"]
    assert cli(cli_args(tmp_path, canon, surfaces, bound=False, extra=["--require-certification"]))[0] == X.INTEGRITY_FAILURE
    del surfaces["pro"]
    code, out, _ = cli(cli_args(tmp_path, canon, surfaces))
    assert code == X.PREPARED_NOT_PUBLISHED and out["summary"]["missing_surfaces"] == ["pro"]
    code, out, _ = cli(["verify-serving", "--repo", str(REPO), "--canonical", str(write_world(tmp_path, canon, {})[0]), "--now", iso(NOW)])
    assert code == X.PREPARED_NOT_PUBLISHED and out["summary"]["certified"] is False and len(out["summary"]["missing_surfaces"]) == 4


def test_cli_exit_codes_for_rejections_and_bad_input(tmp_path):
    canon, surfaces = world()
    surfaces["pro"] = surf(surfaces["pro"]["items"], gen=iso(NOW - timedelta(hours=4)))
    code, out, _ = cli(cli_args(tmp_path, canon, surfaces))
    assert code == X.INTEGRITY_FAILURE and out["summary"]["reject_codes"] == ["CROSS_GENERATION_SNAPSHOTS"]
    weak_c, weak_s = world()
    weak_c["items"][0]["tlp"] = "TLP:AMBER"
    weak = {"latest": surf(weak_c["items"]), "pro": surf(weak_c["items"]), "apex": surf(weak_c["items"]), "top10": surf(weak_c["items"][:10])}
    weak["pro"] = surf([{**r, "tlp": "TLP:CLEAR"} if i == 0 else r for i, r in enumerate(weak_c["items"])])
    assert cli(cli_args(tmp_path, weak_c, weak))[0] == X.POLICY_VIOLATION
    a = cli_args(tmp_path, *world())
    code, out, _ = cli(cli_args(tmp_path, *world(), bound=False) + ["--expect-sha256", "pro=not-a-digest"])
    assert code == X.USAGE and "MALFORMED_SHA256" in out["detail"]
    bad = [x if not x.startswith("canonical=") else "canonical=" + "0" * 64 for x in a]
    code, out, _ = cli(bad)
    assert code == X.INTEGRITY_FAILURE and out["summary"]["reject_codes"] == ["HASH_MISMATCH"]
    code, out, _ = cli(["verify-serving", "--repo", str(REPO), "--canonical", str(tmp_path / "nope.json")])
    assert code == X.USAGE and out["reason"] == "SERVING_INPUT_INVALID"
    out_file = tmp_path / "rep.json"
    assert cli(a + ["--out", str(out_file)])[0] == X.OK and json.loads(out_file.read_text())["schema"] == S.SCHEMA


def test_cli_candidate_binds_every_served_object_to_one_manifest(ws, tmp_path):
    cand, m = build_candidate(ws, tmp_path / "c")
    payload = cand / "payload"
    args = ["verify-serving", "--repo", str(REPO), "--canonical", str(payload / PATHS["canonical"]), "--candidate", str(cand), "--now", iso(NOW)]
    for n in S.ALL_SURFACES:
        args += ["--surface", f"{n}={payload / PATHS[n]}"]
    code, out, _ = cli(args)
    assert code == X.OK and out["reason"] == R.CERTIFIED
    assert out["summary"]["generation"]["binding"] == "CANDIDATE_MANIFEST" and out["summary"]["generation"]["candidate_id"] == m["candidate_id"]
    assert cli(args + ["--expect-sha256", "pro=" + "0" * 64])[1]["reason"] == "EXPECTATION_CONFLICT"
    swapped = tmp_path / "swapped.json"                                                       # a snapshot that is NOT the candidate's bytes is an integrity failure
    swapped.write_text((payload / PATHS["pro"]).read_text().replace("Advisory 1", "Advisory X", 1), encoding="utf-8")
    other = [a if not a.endswith(PATHS["pro"].split("/")[-1]) or not a.startswith("pro=") else f"pro={swapped}" for a in args]
    code, out, _ = cli(other)
    assert code == X.INTEGRITY_FAILURE and "HASH_MISMATCH" in out["summary"]["reject_codes"]


def test_cli_candidate_that_does_not_hold_a_served_object_is_an_integrity_failure(ws, tmp_path):
    cand, _ = build_candidate(ws, tmp_path / "c", skip=("pro",))
    payload = cand / "payload"
    code, out, _ = cli(["verify-serving", "--repo", str(REPO), "--canonical", str(payload / PATHS["canonical"]), "--candidate", str(cand), "--now", iso(NOW)])
    assert code == X.INTEGRITY_FAILURE and out["reason"] == "PATH_NOT_IN_CANDIDATE:pro"


def test_cli_candidate_cross_generation_snapshots_are_rejected(ws, tmp_path):
    cand, _ = build_candidate(ws, tmp_path / "c", gens={"pro": iso(NOW - timedelta(hours=5))})
    payload = cand / "payload"
    args = ["verify-serving", "--repo", str(REPO), "--canonical", str(payload / PATHS["canonical"]), "--candidate", str(cand), "--now", iso(NOW)]
    for n in S.ALL_SURFACES:
        args += ["--surface", f"{n}={payload / PATHS[n]}"]
    code, out, _ = cli(args)
    assert code == X.INTEGRITY_FAILURE and out["summary"]["reject_codes"] == ["CROSS_GENERATION_SNAPSHOTS"]


def test_cli_never_writes_into_the_repository(tmp_path):
    before = subprocess.run(["git", "status", "--porcelain", "--ignored"], capture_output=True, text=True, cwd=str(REPO)).stdout
    cli(cli_args(tmp_path, *world()))
    assert subprocess.run(["git", "status", "--porcelain", "--ignored"], capture_output=True, text=True, cwd=str(REPO)).stdout == before
