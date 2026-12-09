"""P0-G: the machine-readable candidate -> protected-publisher handoff matrix and the read-only protected-contract inspector.
Offline. Nothing is published, nothing is granted, nothing outside the named paths is read."""
import json
import os
import re
import shutil
import subprocess
from datetime import timedelta
from pathlib import Path

import pytest

from tests.pp_support import REPO
from tests.test_portable_stages import SLOT, feed_tree, good_stage_evidence, run_cli
from portable_pipeline import candidate as C, evidence as E, exitcodes as X, handoff as HM, workspace as W
from portable_pipeline.fence import Fence, SlotLedger
from portable_pipeline.util import iso, utcnow

INSPECTOR = REPO / "ops" / "portable_pipeline" / "windows" / "Inspect-ProtectedAdmissionContract.ps1"
PWSH = shutil.which("pwsh") or os.environ.get("PWSH")


def by_id(doc):
    return {r["id"]: r for r in doc["rows"]}


# --------------------------------------------------------------------------------------------------------------------- the matrix itself
def test_the_matrix_is_well_formed_and_every_owner_column_is_present():
    rs = HM.rows()
    assert HM.validate_rows(rs) == []
    assert len({r["id"] for r in rs}) == len(rs) >= 19
    for r in rs:
        for c in HM.COLUMNS:
            assert r[c] not in (None, ""), (r["id"], c)
        assert r["basis"] in HM.BASES and r["authorized_owner"] in (HM.OWNER_PORTABLE, HM.OWNER_PROTECTED)


def test_ownership_follows_the_owner_split_and_nothing_protected_is_claimed_by_the_portable_side():
    rs = {r["id"]: r for r in HM.rows()}
    for rid in ("workspace.sealed", "ingest.committed", "state.generation", "stage.evidence", "candidate.sealed", "admission.evidence", "admission.reservation"):
        assert rs[rid]["authorized_owner"] == HM.OWNER_PORTABLE and rs[rid]["basis"] == "REPO_SOURCE", rid
    protected = [r for r in rs.values() if r["id"].startswith("protected.")] + [rs["deployed.worker_commit"]]
    assert len(protected) == 12 and all(r["authorized_owner"] == HM.OWNER_PROTECTED for r in protected)
    for rid in ("protected.role_receipts", "protected.release_authorization", "protected.authenticated_admission", "protected.writer_control", "protected.publication_transaction"):
        assert rs[rid]["authorized_owner"] == HM.OWNER_PROTECTED


def test_nothing_the_repository_cannot_know_is_filled_in():
    """The protected contract is not in this repository: every such cell says UNVERIFIED and carries the reason; nothing is inferred from a path name."""
    for r in HM.rows():
        if r["basis"] != "REPO_SOURCE":
            unverified = [c for c in HM.COLUMNS if r[c] == HM.UNVERIFIED]
            assert not unverified or r.get("unverified_reason"), r["id"]
    rs = {r["id"]: r for r in HM.rows()}
    for rid in ("protected.prepare_index", "protected.role_receipts", "protected.release_authorization", "protected.writer_control", "protected.publication_transaction"):
        assert rs[rid]["actual_producer"] == HM.UNVERIFIED and rs[rid]["required_schema"] == HM.UNVERIFIED and rs[rid]["required_path"] == HM.UNVERIFIED, rid


def test_the_owner_observations_are_recorded_verbatim():
    doc = HM.build(HM.Inputs())
    o = doc["observations"]
    assert o["caller"] == "Invoke-SentinelApexFinalAdmission.ps1" and o["caller_parameters"] == ["CaseDirectory", "PythonSha256", "PrepareIndexSha256", "PrepareOnly"]
    assert o["caller_sha256_recorded"] == "1A757C92F4C9236580ABDB66ABA61B551DD5131F2E2F2071A503E539246F9E0F".lower()
    assert o["runtime_root"].endswith("SENTINEL-APEX-emergency-release-v1") and o["case_root"].endswith("CDB-P0-RELEASE-CASE-5b21d93cc348433a9391ca2caf95e26d")
    assert o["runtime_root_paths_present"] == "1 of 15" and o["case_root_paths_present"] == "0 of 15"
    assert o["authenticated_admission_verified"] is False and o["production_writes"] == 0 and "not re-observed" in o["source"]


def test_validation_detects_every_kind_of_malformed_matrix():
    def mutate(f):
        rs = HM.rows()
        f(rs)
        return HM.validate_rows(rs)
    assert "DUPLICATE_ID" in mutate(lambda rs: rs.append(dict(rs[0])))
    assert any(p.endswith("MISSING_next_executable_action") for p in mutate(lambda rs: rs[0].pop("next_executable_action")))
    assert any("UNKNOWN_DEPENDENCY:nope" in p for p in mutate(lambda rs: rs[1]["dependency"].append("nope")))
    assert "DEPENDENCY_CYCLE" in mutate(lambda rs: rs[0]["dependency"].append(rs[-1]["id"]))
    assert any(p.endswith(":BASIS") for p in mutate(lambda rs: rs[0].update(basis="GUESS")))
    assert any(p.endswith(":OWNER") for p in mutate(lambda rs: rs[0].update(authorized_owner="whoever")))
    assert any(p.endswith(":UNVERIFIED_WITHOUT_REASON") for p in mutate(lambda rs: rs[-1].pop("unverified_reason")))


def test_with_no_inputs_nothing_is_ready_and_nothing_is_authorized():
    doc = HM.build(HM.Inputs(now=utcnow()))
    assert doc["schema"] == HM.SCHEMA and doc["ready_for_protected_admission"] is False and doc["ready_for_publication"] is False
    for flag in ("published", "publishes", "authorizes_publication", "synthesizes_authorization", "evidence_is_publication_authorization"):
        assert doc[flag] is False
    st = {r["id"]: r["current_availability"]["status"] for r in doc["rows"]}
    assert all(st[r] == "NOT_CHECKED" for r in ("workspace.sealed", "ingest.committed", "state.generation", "stage.evidence", "candidate.sealed", "admission.evidence", "admission.reservation"))
    assert all(v == "UNVERIFIABLE_FROM_REPOSITORY" for k, v in st.items() if k.startswith("protected.") or k == "deployed.worker_commit")
    assert sum(doc["counts"].values()) == len(doc["rows"])
    assert doc["why_not_ready_for_publication"] and doc["portable_blockers"][0] == "workspace.sealed"
    assert [a["id"] for a in doc["next_actions_now"]][0] == "workspace.sealed"           # the first executable step is the one with no unmet dependency
    r = by_id(doc)
    assert r["ingest.committed"]["blocked_by"] == ["workspace.sealed"] and r["protected.writer_control"]["blocked_by"] == ["protected.authenticated_admission"]


def test_the_matrix_hash_is_deterministic_for_the_same_inputs():
    now = utcnow()
    a, b = HM.build(HM.Inputs(now=now)), HM.build(HM.Inputs(now=now + timedelta(seconds=30)))
    assert a["matrix_sha256"] == b["matrix_sha256"] and a["generated_at"] != b["generated_at"]


# --------------------------------------------------------------------------------------------------------------------- probes over real bytes
@pytest.fixture(scope="module")
def real_ws(tmp_path_factory):
    d = tmp_path_factory.mktemp("handoff-ws") / "ws"
    W.prepare(REPO, "HEAD", d, paths=("scripts", "config"))
    return d


def test_the_workspace_probe_uses_the_seal_verifier(real_ws, tmp_path):
    ok = HM.build(HM.Inputs(workspace=real_ws))
    row = by_id(ok)["workspace.sealed"]["current_availability"]
    assert row["status"] == "PRESENT_VALID" and len(row["commit"]) == 40
    absent = by_id(HM.build(HM.Inputs(workspace=tmp_path / "missing")))["workspace.sealed"]["current_availability"]
    assert absent["status"] == "ABSENT"
    broken = tmp_path / "ws"
    shutil.copytree(real_ws, broken)
    victim = next(p for p in sorted((broken / "scripts").glob("*.py")))
    victim.write_text(victim.read_text() + "\n# tampered\n")
    bad = by_id(HM.build(HM.Inputs(workspace=broken)))["workspace.sealed"]["current_availability"]
    assert bad["status"] == "PRESENT_INVALID" and bad["detail"] == "WORKSPACE_TAMPERED"


def test_the_stage_evidence_probe_applies_the_candidate_binding_rules(real_ws, tmp_path):
    staging = feed_tree(tmp_path / "st", iso(utcnow()))
    p = tmp_path / "stage-evidence.json"
    p.write_text(json.dumps(good_stage_evidence(real_ws, staging)))
    ok = by_id(HM.build(HM.Inputs(workspace=real_ws, stage_evidence=p, slot=SLOT)))["stage.evidence"]["current_availability"]
    assert ok["status"] == "PRESENT_VALID" and ok["commit_binding"] == "workspace" and len(ok["sha256"]) == 64
    for over, why in (({"status": "FAILED"}, "STAGE_EVIDENCE_FAILED"), ({"accounting": None}, "STAGE_EVIDENCE_NO_ACCOUNTING")):
        p.write_text(json.dumps(good_stage_evidence(real_ws, staging, **over)))
        bad = by_id(HM.build(HM.Inputs(workspace=real_ws, stage_evidence=p, slot=SLOT)))["stage.evidence"]["current_availability"]
        assert bad["status"] == "PRESENT_INVALID" and why in bad["detail"], over
    assert by_id(HM.build(HM.Inputs(stage_evidence=tmp_path / "nope.json")))["stage.evidence"]["current_availability"]["status"] == "ABSENT"


def make_candidate(capsys, real_ws, tmp_path):
    sd = tmp_path / "state"
    sd.mkdir()
    lease = Fence(sd).acquire(owner="ingest")
    led = SlotLedger(sd)
    led.begin(SLOT, lease.token)
    led.finish(SLOT, "COMMITTED", token=lease.token)
    lease.release()
    staging = feed_tree(tmp_path / "st", iso(utcnow()))
    commit = W.verify(real_ws)["commit"]
    ingest = tmp_path / "ingest.json"
    ingest.write_text(json.dumps({"schema": "cdb_ingest_evidence/1", "slot": SLOT, "status": "COMMITTED", "dry_run": False, "workspace": {"commit": commit},
                                  "state_commit": {"generation": "g00000001-" + SLOT}, "collection": {"newest_source_item_at": iso(utcnow())}}))
    sev = tmp_path / "stage-evidence.json"
    sev.write_text(json.dumps(good_stage_evidence(real_ws, staging)))
    rc, doc = run_cli(capsys, "build-candidate", "--workspace", str(real_ws), "--state-dir", str(sd), "--staging", str(staging), "--slot", SLOT, "--ingest-evidence", str(ingest),
                      "--stage-evidence", str(sev), "--out-root", str(tmp_path / "cands"))
    assert rc == X.PREPARED_NOT_PUBLISHED, doc
    return sd, ingest, next((tmp_path / "cands").iterdir())


def test_ingest_and_candidate_probes_verify_the_real_artifacts(capsys, real_ws, tmp_path):
    sd, ingest, cand = make_candidate(capsys, real_ws, tmp_path)
    doc = by_id(HM.build(HM.Inputs(workspace=real_ws, state_dir=sd, slot=SLOT, ingest_evidence=ingest, candidate=cand)))
    assert doc["ingest.committed"]["current_availability"]["status"] == "PRESENT_VALID"
    c = doc["candidate.sealed"]["current_availability"]
    assert c["status"] == "PRESENT_VALID" and len(c["manifest_sha256"]) == 64 and c["detail"] == "SEALED_PUBLISHABLE_UNEXPIRED"
    assert c["manifest_sha256"] == (cand / C.HASH_NAME).read_text().strip()
    late = by_id(HM.build(HM.Inputs(candidate=cand, now=utcnow() + timedelta(days=2))))["candidate.sealed"]["current_availability"]
    assert late["status"] == "PRESENT_INVALID" and "EXPIRED" in late["detail"]                  # freshness is judged at the clock given, not when it was built
    wrong = by_id(HM.build(HM.Inputs(candidate=cand, slot="20990101T0000IST")))["candidate.sealed"]["current_availability"]
    assert wrong["status"] == "PRESENT_INVALID" and "SLOT" in wrong["detail"]
    victim = next((cand / "payload").rglob("*.json"))
    victim.write_text(victim.read_text() + " ")
    broken = by_id(HM.build(HM.Inputs(candidate=cand)))["candidate.sealed"]["current_availability"]
    assert broken["status"] == "PRESENT_INVALID"                                               # one byte differs from the sealed manifest
    bad_ingest = tmp_path / "ingest-dry.json"
    bad_ingest.write_text(json.dumps({"schema": "cdb_ingest_evidence/1", "slot": SLOT, "status": "COMMITTED", "dry_run": True}))
    d = by_id(HM.build(HM.Inputs(ingest_evidence=bad_ingest, slot=SLOT)))["ingest.committed"]["current_availability"]
    assert d["status"] == "PRESENT_INVALID" and "DRY_RUN" in d["detail"]


def sealed_evidence(**over):
    now = utcnow()
    rec = {"schema": E.SCHEMA, "candidate_id": "c" * 32, "slot": SLOT, "fence_token": 3, "manifest_sha256": "d" * 64, "generation": {"id": "g"}, "served": {}, "worker": {}, "tlp": {},
           "evaluated_at": iso(now), "valid_until": iso(now + timedelta(minutes=10)), "authorizes_publication": False}
    rec.update(over)
    return E.seal(rec)


def test_evidence_and_reservation_probes_check_intactness_expiry_and_the_ledger_anchor(tmp_path):
    from portable_pipeline.admission import SCHEMA_LEDGER
    ev = sealed_evidence()
    p = tmp_path / "admission-evidence.json"
    p.write_text(json.dumps(ev))
    sd = tmp_path / "state"
    sd.mkdir()
    (sd / "admission_ledger.json").write_text(json.dumps({"schema": SCHEMA_LEDGER, "reservations": {SLOT: {"reservation_id": "r1", "evidence_sha256": ev[E.HASH_KEY],
                                                                                                           "expires_at": iso(utcnow() + timedelta(minutes=20))}}}))
    doc = by_id(HM.build(HM.Inputs(state_dir=sd, slot=SLOT, admission_evidence=p)))
    assert doc["admission.evidence"]["current_availability"]["status"] == "PRESENT_VALID"
    assert doc["admission.reservation"]["current_availability"]["status"] == "PRESENT_VALID" and doc["admission.reservation"]["current_availability"]["reservation_id"] == "r1"
    tampered = dict(ev, slot="other")
    p.write_text(json.dumps(tampered))
    t = by_id(HM.build(HM.Inputs(state_dir=sd, slot=SLOT, admission_evidence=p)))
    assert t["admission.evidence"]["current_availability"]["status"] == "PRESENT_INVALID" and "EVIDENCE_HASH_MISMATCH" in t["admission.evidence"]["current_availability"]["detail"]
    assert "EVIDENCE_NOT_ANCHORED" in t["admission.reservation"]["current_availability"]["detail"]
    later = HM.Inputs(state_dir=sd, slot=SLOT, admission_evidence=None, now=utcnow() + timedelta(hours=1))
    assert by_id(HM.build(later))["admission.reservation"]["current_availability"]["status"] == "PRESENT_INVALID"            # reservation expired at the clock given
    claims = tmp_path / "claims.json"
    claims.write_text(json.dumps(sealed_evidence(authorizes_publication=True)))
    assert "EVIDENCE_CLAIMS_AUTHORITY" in by_id(HM.build(HM.Inputs(admission_evidence=claims)))["admission.evidence"]["current_availability"]["detail"]
    assert by_id(HM.build(HM.Inputs(state_dir=tmp_path / "empty", slot=SLOT)))["admission.reservation"]["current_availability"]["status"] == "ABSENT"


def test_a_fully_satisfied_portable_side_is_ready_for_protected_admission_but_never_for_publication(real_ws, capsys, tmp_path, monkeypatch):
    sd, ingest, cand = make_candidate(capsys, real_ws, tmp_path)
    sev = tmp_path / "stage-evidence.json"
    ev = sealed_evidence()
    evp = tmp_path / "admission-evidence.json"
    evp.write_text(json.dumps(ev))
    from portable_pipeline.admission import SCHEMA_LEDGER
    (sd / "admission_ledger.json").write_text(json.dumps({"schema": SCHEMA_LEDGER, "reservations": {SLOT: {"reservation_id": "r1", "evidence_sha256": ev[E.HASH_KEY],
                                                                                                           "expires_at": iso(utcnow() + timedelta(minutes=20))}}}))
    gen = sd / "state" / "generations" / "g00000001-x" / "stix"
    gen.mkdir(parents=True)
    (gen / "feed_manifest.json").write_text("{}")
    (sd / "state" / "current.json").write_text(json.dumps({"schema": "cdb_state_pointer/1", "generation": "g00000001-x"}))
    doc = HM.build(HM.Inputs(workspace=real_ws, state_dir=sd, slot=SLOT, ingest_evidence=ingest, stage_evidence=sev, candidate=cand, admission_evidence=evp))
    st = {r["id"]: r["current_availability"]["status"] for r in doc["rows"]}
    assert all(st[r] == "PRESENT_VALID" for r in ("workspace.sealed", "ingest.committed", "state.generation", "stage.evidence", "candidate.sealed", "admission.evidence", "admission.reservation")), st
    assert doc["ready_for_protected_admission"] is True and doc["portable_blockers"] == []
    assert doc["ready_for_publication"] is False and doc["authorizes_publication"] is False          # ready for the authority to START, never a permission
    assert all(v == "UNVERIFIABLE_FROM_REPOSITORY" for k, v in st.items() if k.startswith("protected."))
    assert [a["id"] for a in doc["next_actions_now"]] == ["deployed.worker_commit", "protected.admission_caller"]        # what remains executable is the authority's own


# --------------------------------------------------------------------------------------------------------------------- the protected inspection
def inspection(caller_sha=HM.OBSERVED_CALLER_SHA256, refs=None, params=HM.OBSERVED_CALLER_PARAMETERS, exists=True):
    return {"schema": HM.SCHEMA_INSPECTION, "caller": {"path": "x.ps1", "exists": exists, "sha256": caller_sha, "parameters": [{"name": n} for n in params]},
            "resolution": "static: string literals only", "truncated": False, "referenced_paths": refs or []}


def write(tmp_path, doc, name="insp.json"):
    p = tmp_path / name
    p.write_text(json.dumps(doc))
    return p


def test_the_inspection_revalidates_the_caller_instead_of_assuming_it_unchanged(tmp_path):
    same = by_id(HM.build(HM.Inputs(protected_inspection=write(tmp_path, inspection()))))["protected.admission_caller"]
    assert same["current_availability"]["status"] == "PRESENT_VALID" and same["parameters_match_observation"] is True
    changed = by_id(HM.build(HM.Inputs(protected_inspection=write(tmp_path, inspection(caller_sha="0" * 64), "b.json"))))["protected.admission_caller"]
    assert changed["current_availability"]["status"] == "PRESENT_INVALID" and "DIFFERS" in changed["current_availability"]["detail"]
    drift = by_id(HM.build(HM.Inputs(protected_inspection=write(tmp_path, inspection(params=("CaseDirectory", "Extra")), "c.json"))))["protected.admission_caller"]
    assert drift["parameters_match_observation"] is False
    gone = by_id(HM.build(HM.Inputs(protected_inspection=write(tmp_path, inspection(exists=False), "d.json"))))["protected.admission_caller"]
    assert gone["current_availability"]["status"] == "ABSENT"


def test_a_relative_literal_is_satisfied_by_either_root_and_a_literal_missing_from_both_is_named(tmp_path):
    refs = [{"literal": "a.json", "root": "runtime_root", "exists": True, "kind": "file", "sha256": "1" * 64},
            {"literal": "a.json", "root": "case_root", "exists": False, "kind": "absent"},
            {"literal": "b.json", "root": "runtime_root", "exists": False, "kind": "absent"},
            {"literal": "b.json", "root": "case_root", "exists": True, "kind": "file", "sha256": "2" * 64},
            {"literal": "c.json", "root": "runtime_root", "exists": False, "kind": "absent"},
            {"literal": "c.json", "root": "case_root", "exists": False, "kind": "absent"}]
    raw = HM.build(HM.Inputs(protected_inspection=write(tmp_path, inspection(refs=refs))))
    doc = by_id(raw)
    rt, case = doc["protected.runtime_root"], doc["protected.case_root"]
    for row in (rt, case):
        a = row["current_availability"]
        assert a["status"] == "PRESENT_INVALID" and a["literals_named_by_caller"] == 3 and a["present_under_either_root"] == 2 and a["missing_under_both_roots"] == ["c.json"]
    assert rt["current_availability"]["present_under_this_root"] == 1 and case["current_availability"]["present_under_this_root"] == 1
    assert {e["literal"]: e["exists_under"] for e in rt["expected_paths"]} == {"a.json": ["runtime_root"], "b.json": ["case_root"], "c.json": []}
    # facts are recorded; the producer, owner and schema of those paths are NOT inferred from their names
    assert rt["actual_producer"] == HM.UNVERIFIED and rt["required_schema"] == HM.UNVERIFIED
    ok = by_id(HM.build(HM.Inputs(protected_inspection=write(tmp_path, inspection(refs=refs[:4]), "ok.json"))))["protected.case_root"]["current_availability"]
    assert ok["status"] == "PRESENT_VALID"
    assert raw["ready_for_publication"] is False and doc["protected.authenticated_admission"]["current_availability"]["status"] == "UNVERIFIABLE_FROM_REPOSITORY"


def test_an_inspection_of_the_wrong_schema_is_refused(tmp_path):
    with pytest.raises(ValueError):
        HM.build(HM.Inputs(protected_inspection=write(tmp_path, {"schema": "something/1"})))
    with pytest.raises(ValueError):
        HM.build(HM.Inputs(protected_inspection=tmp_path / "missing.json"))


# --------------------------------------------------------------------------------------------------------------------- the inspector script
def _script():
    return INSPECTOR.read_text(encoding="utf-8")


def _code():
    return "\n".join(re.sub(r"#.*$", "", ln) for ln in _script().splitlines())      # comments and the help block are prose, not behaviour


def test_the_inspector_is_read_only_and_cannot_execute_anything():
    code = _code()
    assert _script().startswith("#Requires -Version 7.2")
    for banned in (r"Invoke-Expression", r"\biex\b", r"Start-Process", r"Invoke-Command", r"Get-ChildItem", r"\bgci\b", r"\bdir\b", r"\bls\b", r"-Recurse",
                   r"Set-Content", r"Add-Content", r"Out-File", r"Remove-Item", r"New-Item", r"Copy-Item", r"Move-Item", r"Rename-Item", r"Set-ItemProperty",
                   r"Invoke-WebRequest", r"Invoke-RestMethod", r"\bcurl\b", r"\bwget\b", r"\$env:", r"Env:", r"GetEnvironmentVariable", r"Get-Content", r"ReadAllText",
                   r"Import-Module", r"\. \$", r"&\s*\$"):
        assert not re.search(banned, code, re.I), banned
    assert code.count("WriteAllText") == 1 and "if ($OutFile)" in code                  # the only write, and only when asked
    assert "ParseFile" in code and "Get-FileHash" in code and "-LiteralPath" in code
    assert "Test-Path -LiteralPath" in code and "Test-Path " not in code.replace("Test-Path -LiteralPath", "")   # never a wildcard path


def test_the_inspector_states_what_it_cannot_resolve_and_never_claims_admission():
    s = _script()
    assert "NOT evaluated" in s and "verifies_admission = $false" in s and "executes = 'nothing'" in s
    assert "never searches for it" in s or "this script never searches" in s


@pytest.mark.skipif(PWSH is None, reason="PowerShell 7 not available (set PWSH to run the inspector)")
def test_the_inspector_runs_under_powershell_and_feeds_the_matrix(tmp_path):
    rt, case = tmp_path / "rt", tmp_path / "case"
    (rt / "lib").mkdir(parents=True)
    (case / "receipts").mkdir(parents=True)
    (case / "prepare-index.json").write_text('{"k":1}')
    (case / "receipts" / "role-receipt-1.json").write_text('{"r":1}')
    (rt / "lib" / "helper.ps1").write_text("x")
    caller = tmp_path / "caller.ps1"
    caller.write_text("param([Parameter(Mandatory)][string]$CaseDirectory,[string]$PythonSha256,[Parameter(Mandatory=$true)][string]$PrepareIndexSha256,[switch]$PrepareOnly)\n"
                      "$x = Join-Path $CaseDirectory 'prepare-index.json'\n$y = 'receipts\\role-receipt-1.json'\n$z = 'lib/helper.ps1'\n$missing = 'never\\exists.json'\n"
                      "$secret = 'token=abcdef.json'\n$url = 'https://example.com/x.json'\n")
    import hashlib
    sha = hashlib.sha256(caller.read_bytes()).hexdigest()
    out = tmp_path / "inspection.json"
    r = subprocess.run([PWSH, "-NoProfile", "-File", str(INSPECTOR), "-CallerPath", str(caller), "-RuntimeRoot", str(rt), "-CaseDirectory", str(case), "-RecordedSha256", sha,
                        "-OutFile", str(out)], capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, r.stderr
    d = json.loads(r.stdout)
    assert d == json.loads(out.read_text()) and d["schema"] == HM.SCHEMA_INSPECTION and d["verifies_admission"] is False
    assert d["caller"]["sha256"] == sha and d["caller"]["matches_recorded"] is True and d["caller"]["parse_error_count"] == 0
    assert [(p["name"], p["mandatory"]) for p in d["caller"]["parameters"]] == [("CaseDirectory", True), ("PythonSha256", False), ("PrepareIndexSha256", True), ("PrepareOnly", False)]
    literals = {x["literal"] for x in d["referenced_paths"]}
    assert literals == {"prepare-index.json", "receipts\\role-receipt-1.json", "lib/helper.ps1", "never\\exists.json"}      # the token-like literal and the URL are dropped
    assert not [x for x in d["referenced_paths"] if x["kind"] == "directory" and x["sha256"]]
    doc = by_id(HM.build(HM.Inputs(protected_inspection=out)))
    a = doc["protected.runtime_root"]["current_availability"]
    assert a["literals_named_by_caller"] == 4 and a["present_under_either_root"] == 3 and a["missing_under_both_roots"] == ["never\\exists.json"]
    r2 = subprocess.run([PWSH, "-NoProfile", "-File", str(INSPECTOR), "-CallerPath", str(tmp_path / "absent.ps1")], capture_output=True, text=True, timeout=120)
    assert r2.returncode == 2 and json.loads(r2.stdout)["error"] == "CALLER_NOT_FOUND"


# --------------------------------------------------------------------------------------------------------------------- the CLI
def test_the_cli_reports_the_matrix_and_never_publishes(capsys, tmp_path):
    out = tmp_path / "matrix.json"
    rc, doc = run_cli(capsys, "handoff-matrix", "--out", str(out), "--now", "2026-12-09T10:00:00Z")
    assert rc == X.OK and doc["reason"] == "HANDOFF_INCOMPLETE" and doc["published"] is False
    s = doc["summary"]
    assert s["ready_for_protected_admission"] is False and s["ready_for_publication"] is False and len(s["rows"]) == len(HM.rows())
    full = json.loads(out.read_text())
    assert full["matrix_sha256"] == s["matrix_sha256"] and full["generated_at"] == "2026-12-09T10:00:00Z"
    rc2, doc2 = run_cli(capsys, "handoff-matrix", "--now", "2026-12-09T10:05:00Z")
    assert doc2["summary"]["matrix_sha256"] == s["matrix_sha256"]                      # the hash does not depend on the clock when the inputs are the same


def test_the_cli_require_ready_and_bad_input_exit_codes(capsys, tmp_path):
    rc, doc = run_cli(capsys, "handoff-matrix", "--require-ready")
    assert rc == X.PREFLIGHT_BLOCKED and doc["status"] == "BLOCKED"
    rc, doc = run_cli(capsys, "handoff-matrix", "--protected-inspection", str(tmp_path / "nope.json"))
    assert rc == X.USAGE and doc["reason"] == "HANDOFF_INPUT_INVALID"
