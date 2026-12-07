"""Attestation: signing custody, verification (tamper, trust, expiry, subject, gate-set recompute) and routing that a candidate cannot weaken."""
import copy
import json
import os
import stat
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tests.ici_support import REPO, commit_change, git, make_repo, step, workflow

sys.path.insert(0, str(REPO / "ops"))
from independent_ci import attest, certify as certify_mod, cli, exitcodes, gatedef, policy  # noqa: E402

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX host required")
NOW = datetime.now(timezone.utc)
LAUNCH = [sys.executable, str(REPO / "ops" / "independent_ci" / "launch.py")]


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("ici")
    info = make_repo(tmp, {"alpha": workflow("Alpha", [step("a", "echo a")]), "beta": workflow("Beta", [step("b", "echo b")])})
    pub = attest.generate_key(tmp / "keys" / "ci.pem")
    out = tmp / "out"
    res = certify_mod.certify(repo=Path(info["repo"]), runner_repo=REPO, candidate=info["cand"], base=info["base"], out=out,
                              policy=policy.load(None), signing_key=tmp / "keys" / "ci.pem", work_dir=tmp / "work")
    assert res["verdict"] == "CERTIFIED", res
    return {"info": info, "out": out, "pem": tmp / "keys" / "ci.pem", "pub": pub, "tmp": tmp,
            "env": json.loads((out / "attestation.json").read_text())}


def trusted(pub):
    return attest.TrustStore({pub["key_id"]: {"key_id": pub["key_id"], "public_key": pub["public_key"], "revoked": False}})


def verify(env, pub=None, **kw):
    args = dict(trust=trusted(pub) if pub else attest.TrustStore(), extra_trusted_public_keys=[], now=NOW, expect={}, forbid_caveats=[])
    args.update(kw)
    return attest.verify(env, **args)


def resign(built, mutate):
    payload = copy.deepcopy(built["env"]["payload"])
    mutate(payload)
    return attest.sign(payload, attest.load_private(built["pem"]))


def test_valid_trusted_when_key_is_in_the_trust_store(built):
    v = verify(built["env"], built["pub"], expect={"commit": built["info"]["cand"], "base": built["info"]["base"]}, evidence_dir=built["out"])
    assert v.status == "VALID_TRUSTED" and v.exit_code == 0 and v.signature_valid and v.key_trusted, v.problems


def test_empty_trust_store_means_untrusted_not_valid(built):
    v = verify(built["env"])
    assert v.status == "UNTRUSTED" and v.exit_code == exitcodes.ATTESTATION_UNTRUSTED and v.signature_valid and not v.key_trusted


def test_the_shipped_trust_file_is_empty_and_valid():
    store = attest.TrustStore.load(REPO / "config" / "independent_ci_trust.json")
    assert store.keys == {}, "no key may be trusted until a reviewed change adds one"


@pytest.mark.parametrize("field,mutate", [
    ("verdict flipped", lambda p: p["aggregate"].__setitem__("verdict", "NOT_CERTIFIED")),
    ("commit swapped", lambda p: p["subject"].__setitem__("candidate_commit", "f" * 40)),
    ("gate dropped", lambda p: p["gates"].pop()),
])
def test_tampering_with_the_payload_is_invalid(built, field, mutate):
    env = copy.deepcopy(built["env"])
    mutate(env["payload"])
    v = verify(env, built["pub"])
    assert v.status == "INVALID" and v.exit_code == exitcodes.ATTESTATION_INVALID and not v.signature_valid, field


def test_a_rehashed_payload_with_the_old_signature_is_invalid(built):
    env = copy.deepcopy(built["env"])
    env["payload"]["aggregate"]["verdict"] = "CERTIFIED"
    env["payload"]["subject"]["candidate_commit"] = "e" * 40
    env["payload_sha256"] = attest.sha256_hex(attest.canonical(env["payload"]))
    v = verify(env, built["pub"])
    assert v.status == "INVALID" and "signature does not verify" in v.problems


def test_signature_by_another_key_is_untrusted_even_if_perfectly_valid(built, tmp_path):
    other = attest.generate_key(tmp_path / "other.pem")
    env = attest.sign(built["env"]["payload"], attest.load_private(tmp_path / "other.pem"))
    v = verify(env, built["pub"])
    assert v.status == "UNTRUSTED" and v.signature_valid and not v.key_trusted
    assert verify(env, built["pub"], extra_trusted_public_keys=[other["public_key"]]).status == "VALID_TRUSTED"


def test_swapping_the_public_key_inside_the_envelope_is_invalid(built, tmp_path):
    attacker = attest.generate_key(tmp_path / "atk.pem")
    env = copy.deepcopy(built["env"])
    env["signature"]["public_key"], env["signature"]["key_id"] = attacker["public_key"], attacker["key_id"]
    assert verify(env, built["pub"]).status == "INVALID"


def test_revoked_and_out_of_window_keys_are_not_trusted(built):
    pub = built["pub"]
    base = {"key_id": pub["key_id"], "public_key": pub["public_key"]}
    for entry in ({**base, "revoked": True}, {**base, "not_after": "2000-01-01T00:00:00Z"},
                  {**base, "not_before": (NOW + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")}):
        v = verify(built["env"], trust=attest.TrustStore({pub["key_id"]: entry}))
        assert v.status == "UNTRUSTED", entry


def test_expired_future_and_wrong_subject_are_invalid(built):
    assert verify(built["env"], built["pub"], now=NOW + timedelta(days=30)).status == "INVALID"
    assert verify(built["env"], built["pub"], now=NOW - timedelta(days=2)).status == "INVALID"
    v = verify(built["env"], built["pub"], expect={"commit": "0" * 40})
    assert v.status == "INVALID" and any("candidate_commit" in p for p in v.problems)
    assert verify(built["env"], built["pub"], expect={"base": "0" * 40}).status == "INVALID"


def test_non_certified_verdicts_never_verify_as_ok(built):
    for verdict, code in (("NOT_CERTIFIED", exitcodes.NOT_CERTIFIED), ("NOT_VERIFIED", exitcodes.NOT_VERIFIED), ("CANDIDATE_DRIFT", exitcodes.CANDIDATE_DRIFT)):
        env = resign(built, lambda p, v=verdict: p["aggregate"].__setitem__("verdict", v))
        r = verify(env, built["pub"])
        assert r.status == verdict and r.exit_code == code != 0
    assert verify(resign(built, lambda p: p["aggregate"].__setitem__("verdict", "MAYBE")), built["pub"]).status == "INVALID"


def test_evidence_directory_is_bound_to_the_attestation(built, tmp_path):
    import shutil
    copy_dir = tmp_path / "evidence"
    shutil.copytree(built["out"], copy_dir)
    assert verify(built["env"], built["pub"], evidence_dir=copy_dir).status == "VALID_TRUSTED"
    log = next((copy_dir / "logs").rglob("*.log"))
    log.write_text(log.read_text() + "forged\n")
    v = verify(built["env"], built["pub"], evidence_dir=copy_dir)
    assert v.status == "INVALID" and any("files_sha256" in p for p in v.problems)
    log.unlink()
    assert verify(built["env"], built["pub"], evidence_dir=copy_dir).status == "INVALID"
    (copy_dir / "evidence.json").write_text("{}")
    assert any("evidence_sha256" in p for p in verify(built["env"], built["pub"], evidence_dir=copy_dir).problems)


def test_signing_key_custody(tmp_path):
    pem = tmp_path / "k" / "ci.pem"
    info = attest.generate_key(pem)
    assert stat.S_IMODE(pem.stat().st_mode) == 0o600 and len(info["key_id"]) == 32
    with pytest.raises(attest.AttestError, match="already exists"):
        attest.generate_key(pem)
    with pytest.raises(attest.AttestError, match="inside a git work tree"):
        attest.generate_key(REPO / "tmp_signing_key_must_not_exist.pem")
    assert not (REPO / "tmp_signing_key_must_not_exist.pem").exists()
    with pytest.raises(attest.AttestError, match="inside a git work tree"):
        attest.generate_key(REPO / "no_such_dir_ici" / "deeper" / "k.pem")
    assert not (REPO / "no_such_dir_ici").exists(), "a refused key path must not create directories in the repository"
    pem.chmod(0o640)
    with pytest.raises(attest.AttestError, match="accessible by group/other"):
        attest.load_private(pem)
    pem.chmod(0o600)
    (tmp_path / "junk.pem").write_text("nope")
    (tmp_path / "junk.pem").chmod(0o600)
    with pytest.raises(attest.AttestError):
        attest.load_private(tmp_path / "junk.pem")


# ---- CLI verify: gate-set recompute against the repository ------------------------------------------------------------------

def cli_verify(tmp_path, env, built, *extra):
    f = tmp_path / "att.json"
    f.write_text(json.dumps(env))
    r = subprocess.run([*LAUNCH, "verify", "--attestation", str(f), "--trusted-key", built["pub"]["public_key"], *extra],
                       capture_output=True, text=True, cwd=REPO)
    return r.returncode, json.loads(r.stdout)


def test_cli_verify_accepts_the_genuine_attestation_with_repo_recompute(built, tmp_path):
    code, doc = cli_verify(tmp_path, built["env"], built, "--repo", built["info"]["repo"], "--expect-commit", built["info"]["cand"],
                           "--evidence-dir", str(built["out"]))
    assert code == 0 and doc["status"] == "VALID_TRUSTED" and doc["published"] is False, doc


def test_cli_verify_detects_a_forged_smaller_gate_set(built, tmp_path):
    def shrink(p):
        p["routing"]["required_gates"] = ["alpha"]
        p["gates"] = [g for g in p["gates"] if g["name"] == "alpha"]
    code, doc = cli_verify(tmp_path, resign(built, shrink), built, "--repo", built["info"]["repo"])
    assert code == exitcodes.ATTESTATION_INVALID and any("required gate set differs" in p for p in doc["problems"]), doc


def test_cli_verify_detects_a_wrong_workflow_hash_and_a_lying_verdict(built, tmp_path):
    code, doc = cli_verify(tmp_path, resign(built, lambda p: p["gates"][0].__setitem__("workflow_sha256", "0" * 64)), built, "--repo", built["info"]["repo"])
    assert code == exitcodes.ATTESTATION_INVALID and any("workflow hash differs" in p for p in doc["problems"])
    code, doc = cli_verify(tmp_path, resign(built, lambda p: p["gates"][0].__setitem__("status", "FAILED")), built, "--repo", built["info"]["repo"])
    assert code == exitcodes.ATTESTATION_INVALID and any("CERTIFIED" in p for p in doc["problems"])


def test_cli_verify_rejects_unsigned_unreadable_and_untrusted(built, tmp_path):
    unsigned = {**built["env"], "signature": None}
    f = tmp_path / "u.json"
    f.write_text(json.dumps(unsigned))
    r = subprocess.run([*LAUNCH, "verify", "--attestation", str(f)], capture_output=True, text=True, cwd=REPO)
    assert r.returncode == exitcodes.ATTESTATION_INVALID and "UNSIGNED" in r.stdout
    r = subprocess.run([*LAUNCH, "verify", "--attestation", str(tmp_path / "missing.json")], capture_output=True, text=True, cwd=REPO)
    assert r.returncode == exitcodes.ATTESTATION_INVALID
    f.write_text(json.dumps(built["env"]))
    r = subprocess.run([*LAUNCH, "verify", "--attestation", str(f)], capture_output=True, text=True, cwd=REPO)   # repo trust file is empty
    assert r.returncode == exitcodes.ATTESTATION_UNTRUSTED and json.loads(r.stdout)["status"] == "UNTRUSTED"


# ---- routing: a candidate cannot shrink its own gate set -----------------------------------------------------------------------

def routed_repo(tmp_path):
    gates = {"g_src": workflow("Src", [step("s", "true")]), "g_docs": workflow("Docs", [step("d", "true")])}
    return make_repo(tmp_path, gates, paths={"g_src": ["src/**"], "g_docs": ["docs/**"]})


def plan(info, candidate=None):
    return gatedef.build_plan(Path(info["repo"]), REPO, candidate=candidate or info["cand"], base=info["base"])


def test_routing_uses_the_baseline_and_path_filters(tmp_path):
    info = routed_repo(tmp_path)
    repo = Path(info["repo"])
    c = commit_change(repo, "src/a.py", "x = 1\n")
    p = plan(info, c)
    assert p.required == ["g_src"] and p.skipped_by_router == ["g_docs"] and not p.router_fail_open and p.router_config_source == "base"


def test_a_candidate_that_deletes_a_gate_from_the_config_still_runs_every_gate(tmp_path):
    info = routed_repo(tmp_path)
    repo = Path(info["repo"])
    cfg = json.loads((repo / "config" / "ci_gates.json").read_text())
    del cfg["gates"]["g_docs"]
    cfg["always_run_paths"] = []
    c = commit_change(repo, "config/ci_gates.json", json.dumps(cfg))
    p = plan(info, c)
    assert sorted(p.required) == ["g_docs", "g_src"], "the BASELINE's always_run_paths governs, so editing the config runs every gate"


def test_unresolvable_baseline_is_refused_and_unknown_file_lists_fail_open(tmp_path):
    info = routed_repo(tmp_path)
    with pytest.raises(gatedef.GateDefError):
        gatedef.build_plan(Path(info["repo"]), REPO, candidate=info["cand"], base="0" * 40)    # never guess a baseline
    router = gatedef.load_router(REPO)                                                        # the existing router fails open on unknown files
    assert all(router.route(router.load_config(REPO / "config" / "ci_gates.json"), "pull_request", None).values())


def test_a_modified_gate_definition_is_a_caveat_and_can_be_forbidden(tmp_path):
    info = make_repo(tmp_path, {"alpha": workflow("Alpha", [step("a", "echo a")])})
    repo = Path(info["repo"])
    c = commit_change(repo, ".github/workflows/alpha.yml", workflow("Alpha", [step("a", "echo a"), step("weakened", "true")]))
    pem = tmp_path / "k.pem"
    pub = attest.generate_key(pem)
    out = tmp_path / "out"
    res = certify_mod.certify(repo=repo, runner_repo=REPO, candidate=c, base=info["base"], out=out, policy=policy.load(None), signing_key=pem,
                              work_dir=tmp_path / "w")
    assert res["verdict"] == "CERTIFIED" and res["caveats"] == ["GATE_DEFINITION_MODIFIED:alpha"]
    env = json.loads((out / "attestation.json").read_text())
    ok = verify(env, pub)
    assert ok.status == "VALID_TRUSTED"
    strict = verify(env, pub, forbid_caveats=["GATE_DEFINITION_MODIFIED"])
    assert strict.status == "INVALID" and any("forbidden caveat" in p for p in strict.problems)


# ---- CLI contract ---------------------------------------------------------------------------------------------------------------

def test_cli_certify_requires_a_key_or_an_explicit_no_sign(tmp_path):
    info = make_repo(tmp_path, {"gate_one": workflow("Gate One", [step("ok", "true")])})
    r = subprocess.run([*LAUNCH, "certify", "--repo", info["repo"], "--candidate", info["cand"], "--base", info["base"], "--out", str(tmp_path / "o")],
                       capture_output=True, text=True, cwd=REPO, env={**os.environ, "CDB_CI_SIGNING_KEY_FILE": ""})
    assert r.returncode == exitcodes.USAGE and not (tmp_path / "o").exists()


def test_cli_certify_no_sign_produces_unsigned_evidence_that_verify_rejects(tmp_path):
    info = make_repo(tmp_path, {"gate_one": workflow("Gate One", [step("ok", "true")])})
    out = tmp_path / "o"
    r = subprocess.run([*LAUNCH, "certify", "--repo", info["repo"], "--candidate", info["cand"], "--base", info["base"], "--out", str(out), "--no-sign",
                        "--work-dir", str(tmp_path / "w")], capture_output=True, text=True, cwd=REPO)
    doc = json.loads(r.stdout)
    assert r.returncode == 0 and doc["verdict"] == "CERTIFIED" and doc["signed"] is False and doc["published"] is False
    assert subprocess.run([*LAUNCH, "verify", "--attestation", str(out / "attestation.json")], capture_output=True, cwd=REPO).returncode == exitcodes.ATTESTATION_INVALID


def test_cli_plan_note_exit_codes_and_keygen(tmp_path, built):
    r = subprocess.run([*LAUNCH, "plan", "--repo", built["info"]["repo"], "--candidate", built["info"]["cand"], "--base", built["info"]["base"]],
                       capture_output=True, text=True, cwd=REPO)
    doc = json.loads(r.stdout)
    assert r.returncode == 0 and doc["required_gates"] == ["alpha", "beta"] and doc["published"] is False
    r = subprocess.run([*LAUNCH, "note", "--attestation", str(built["out"] / "attestation.json")], capture_output=True, text=True, cwd=REPO)
    note = json.loads(r.stdout)["note_markdown"]
    assert "NOT a GitHub status check" in note and built["info"]["cand"] in note
    codes = json.loads(subprocess.run([*LAUNCH, "exit-codes"], capture_output=True, text=True, cwd=REPO).stdout)["exit_codes"]
    assert codes["OK"] == 0 and codes["ATTESTATION_UNTRUSTED"] == 24 and len(set(codes.values())) == len(codes)
    k = subprocess.run([*LAUNCH, "keygen", "--out", str(tmp_path / "kg.pem")], capture_output=True, text=True, cwd=REPO)
    assert k.returncode == 0 and json.loads(k.stdout)["trust_entry"]["revoked"] is False and "BEGIN" not in k.stdout
    bad = subprocess.run([*LAUNCH, "keygen", "--out", str(REPO / "must_not_exist.pem")], capture_output=True, text=True, cwd=REPO)
    assert bad.returncode == exitcodes.USAGE and not (REPO / "must_not_exist.pem").exists()
