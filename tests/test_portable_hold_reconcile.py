"""Reconciliation of a hold whose HOLD.json was moved away by hand, the journal-based admission gate and the reference receipt verifier.

Offline, on synthetic state directories. No real hold, key or receipt is used: keys are generated in tmp and thrown away."""
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import timedelta
from pathlib import Path

import pytest

from tests.pp_support import REPO
from tests.test_portable_holds import COMMIT, HELD_AT, HELD_SLOT, LATER, ledger as admission_ledger, mk_hold
from tests.test_portable_stages import SCRIPTS, SLOT, Env, run_cli
from local_factory.locking import FileLock
from portable_pipeline import accounting as ACC, exitcodes as X, hold_reconcile as R, holds as H, stages as ST, workspace as W
from portable_pipeline.fence import Fence, SlotLedger
from portable_pipeline.util import iso, sha256_file

NOW = LATER + timedelta(hours=4)
OTHER = "b" * 40
KEYGEN = shutil.which("ssh-keygen")
VERIFIER = REPO / "ops" / "portable_pipeline" / "resolution_verifier.py"


def displaced(tmp_path, **kw):
    """A natively recorded hold whose file was then moved away by hand (what happened on the host)."""
    kw = {"code": 7, "step": "stages-run", "reason": "FAILED", "reasons": (), **kw}
    sd, out = mk_hold(tmp_path, **kw)
    dst = tmp_path / f"HOLD_{out['hold_id']}.json"
    shutil.move(str(sd / H.HOLD_FILE), str(dst))
    return sd, out["hold_id"], dst


def stage_run(tmp_path, name="run", *, commit=OTHER, started=None, result=None, **over):
    d = tmp_path / name
    d.mkdir()
    started = started or LATER
    ev = {"schema": ST.SCHEMA_EVIDENCE, "mode": ST.MODE_FRESH, "slot": "20261208T2000IST", "status": "COMPLETE", "started_at": iso(started), "finished_at": iso(started + timedelta(hours=1)),
          "workspace": {"commit": commit, "synthetic": False}, "published": False, "evidence_is_publication_authorization": False,
          "accounting": {"schema": ACC.SCHEMA, "reconciles": True, "mandatory_failures": [], "mandatory_unproven": []}, **over}
    (d / "stage-evidence.json").write_text(json.dumps(ev), encoding="utf-8")
    res = {"schema": "cdb_cli_result/1", "exit_code": 0, "reason": "COMPLETE", "status": "OK",
           "summary": {"status": ev["status"], "evidence_path": str(d / "stage-evidence.json"), "evidence_sha256": sha256_file(d / "stage-evidence.json")}, **(result or {})}
    p = d / R.STAGE_RESULT
    p.write_text(json.dumps(res), encoding="utf-8")
    return p


def apply(sd, hid, f, ev, **kw):
    return R.reconcile(sd, **{"hold_id": hid, "confirm_hold_id": hid, "hold_file": str(f), "operator": "Pat Operator", "evidence_file": str(ev), "now": NOW, **kw})


def tree(sd):
    return {str(p.relative_to(sd)): p.read_bytes() for p in Path(sd).rglob("*") if p.is_file() and p.name != "holds.lock"}


def test_the_incident_shape_is_a_host_operator_hold_that_needs_no_protected_receipt(tmp_path):
    """`stages-run | 7 | FAILED` gives the id suffix 3f6f547e, so the class of any hold with that suffix follows from the code."""
    sd, hid, f = displaced(tmp_path, run_id="20261219T165613Z")
    assert hid == "hold-20261219T165613Z-3f6f547e"
    c = H.classify(7, "stages-run", "FAILED")
    assert (c["class"], c["family"], c["required_authority"], c["security_critical"]) == ("PUBLISHER_STAGE_FAILURE", H.HOST, "HOST_OPERATOR", False)
    res = H.resolve(sd, hold_id=hid, confirm_hold_id=hid, operator="Pat Operator", evidence_file=str(f), now=NOW)
    assert res["reason"] == "NO_ACTIVE_HOLD" and res["changed"] is False                                      # the defect: "ok", yet nothing was ever resolved
    a = R.assess(sd, hold_id=hid, hold_file=str(f), now=NOW)
    assert a["blocked_by"] == ["failed_predicate_corrected"] and a["receipt_required"] is False and a["failed_predicate"]["id_suffix_matches"] is True


def test_the_ledger_gate_sees_an_open_hold_that_a_file_search_misses(tmp_path):
    sd, hid, _ = displaced(tmp_path)
    assert not list(sd.rglob("HOLD.json"))
    g = R.ledger(sd, now=NOW)
    assert g["ok"] is False and g["holds"][0]["status"] == "OPEN" and hid in g["blockers"][0]
    empty = R.ledger(tmp_path / "nowhere", now=NOW)
    assert empty["ok"] is False and "JOURNAL_ABSENT" in empty["blockers"][0] and not (tmp_path / "nowhere").exists()   # a mistyped path is never "clear"


def test_assessment_writes_nothing_and_reconciliation_adds_exactly_one_file(tmp_path):
    sd, hid, f = displaced(tmp_path)
    ev = stage_run(tmp_path)
    before, fb = tree(sd), f.read_bytes()
    a = R.assess(sd, hold_id=hid, hold_file=str(f), evidence_file=str(ev), now=NOW)
    assert a["ok"] and a["reason"] == "READY_FOR_OPERATOR_RECONCILIATION" and tree(sd) == before
    res = apply(sd, hid, f, ev)
    assert res["ok"] and res["reason"] == "RECONCILED"
    after = tree(sd)
    new = set(after) - set(before)
    assert len(new) == 1 and new.pop().endswith(f"{hid}.json") and all(after[k] == v for k, v in before.items())       # the journal included
    assert f.read_bytes() == fb and not (sd / H.HOLD_FILE).exists() and H.Journal(sd).read()[1] == []
    g = R.ledger(sd, now=NOW)
    assert g["ok"] and g["verdict"] == "HOLDS_CLEAR" and g["holds"][0]["status"] == "CLOSED_RECONCILED"
    again = apply(sd, hid, f, ev)
    assert again["ok"] is False and "not_closed_already" in again["blocked_by"] and tree(sd) == after


@pytest.mark.parametrize("over,why", [
    ({"status": "FAILED"}, "RUN_NOT_COMPLETE"), ({"mode": ST.MODE_OBSERVATION}, "stale-baseline"), ({"started": HELD_AT - timedelta(hours=1)}, "NOT_AFTER_HOLD"),
    ({"started": NOW + timedelta(days=1)}, "NOT_AFTER_HOLD"), ({"workspace": {"commit": OTHER, "synthetic": True}}, "SYNTHETIC"), ({"published": True}, "CLAIMS_PUBLICATION"),
    ({"accounting": {"schema": ACC.SCHEMA, "reconciles": True, "mandatory_failures": [{}], "mandatory_unproven": []}}, "MANDATORY_STEP"),
    ({"result": {"exit_code": 7}}, "RUN_NOT_COMPLETE"), ({"result": {"summary": {}}}, "NOT_A_STAGES_RUN_RESULT")])
def test_only_a_later_complete_fresh_run_proves_the_stage_was_corrected(tmp_path, over, why):
    sd, hid, f = displaced(tmp_path)
    res = apply(sd, hid, f, stage_run(tmp_path, **over))
    assert res["ok"] is False and res["blocked_by"] == ["failed_predicate_corrected"] and any(why in r for r in res["assessment"]["corrective_run"]["reasons"])
    assert not (sd / H.HOLDS_DIR / R.RECONCILED_DIR).exists()


def test_a_note_or_an_edited_stage_evidence_is_not_evidence(tmp_path):
    sd, hid, f = displaced(tmp_path)
    memo = tmp_path / "memo.txt"
    memo.write_text("fixed it", encoding="utf-8")
    assert apply(sd, hid, f, memo)["blocked_by"] == ["failed_predicate_corrected"]
    ev = stage_run(tmp_path)
    se = ev.parent / "stage-evidence.json"
    moved = tmp_path / "moved.json"
    shutil.copy(se, moved)
    se.write_text(se.read_text(encoding="utf-8") + " ", encoding="utf-8")
    assert any("STAGE_EVIDENCE_HASH" in r for r in apply(sd, hid, f, ev)["assessment"]["corrective_run"]["reasons"])
    assert R.assess(sd, hold_id=hid, hold_file=str(f), evidence_file=str(ev), stage_evidence=str(moved), now=NOW)["ok"]        # relocated is fine, altered is not


def test_an_altered_hold_or_journal_is_tampering_and_an_unjournaled_hold_is_refused(tmp_path):
    sd, hid, f = displaced(tmp_path)
    ev = stage_run(tmp_path)
    good = f.read_bytes()
    f.write_bytes(good + b" ")
    assert apply(sd, hid, f, ev)["reason"] == "HOLD_TAMPERED"
    f.write_bytes(good)
    j = H.Journal(sd).path
    keep = j.read_bytes()
    j.write_bytes(keep.replace(b"stages-run", b"stages-xxx"))
    assert apply(sd, hid, f, ev)["reason"] == "HOLD_TAMPERED" and R.ledger(sd, now=NOW)["tampered"] is True
    j.unlink()
    assert apply(sd, hid, f, ev)["reason"] == "HOLD_NOT_JOURNALED"


def test_live_writer_open_transaction_or_active_hold_blocks(tmp_path):
    sd, hid, f = displaced(tmp_path)
    ev = stage_run(tmp_path)
    lk = FileLock(sd / "pipeline.lock")
    assert lk.try_acquire()
    try:
        assert apply(sd, hid, f, ev)["blocked_by"] == ["writers_idle"]
    finally:
        lk.release()
    admission_ledger(sd, reservations={HELD_SLOT: {"candidate_id": "c"}})
    assert apply(sd, hid, f, ev)["blocked_by"] == ["transaction_clean"]
    admission_ledger(sd)
    assert H.record(sd, run_id="NEXT", step="admit", exit_code=11, reason="PAYLOAD_STALE", now=LATER)["ok"]
    assert apply(sd, hid, f, ev)["blocked_by"] == ["no_active_hold"]
    assert "HOLD_ACTIVE" in " ".join(R.ledger(sd, now=NOW)["blockers"])


def test_a_recurrence_needs_the_corrective_run_on_a_different_commit(tmp_path):
    sd, out = mk_hold(tmp_path, code=7, step="stages-run", reason="FAILED", reasons=(), run_id="FIRST", now=HELD_AT - timedelta(days=1))
    memo = tmp_path / "memo.txt"
    memo.write_text("x", encoding="utf-8")
    assert H.resolve(sd, hold_id=out["hold_id"], confirm_hold_id=out["hold_id"], operator="Pat Operator", evidence_file=str(memo), now=HELD_AT - timedelta(hours=20))["ok"]
    second = H.record(sd, run_id="SECOND", step="stages-run", exit_code=7, reason="FAILED", slot=HELD_SLOT, commit=COMMIT, now=HELD_AT)
    f = tmp_path / "moved-hold.json"
    shutil.move(str(sd / H.HOLD_FILE), str(f))
    hid = second["hold_id"]
    res = apply(sd, hid, f, stage_run(tmp_path, "same", commit=COMMIT))
    assert res["blocked_by"] == ["deterministic_recurrence"]
    assert apply(sd, hid, f, stage_run(tmp_path, "changed", commit=OTHER))["ok"]
    assert [r["status"] for r in R.ledger(sd, now=NOW)["holds"]] == ["CLOSED_NATIVE", "CLOSED_RECONCILED"]


def test_confirmation_operator_and_id_are_checked_before_anything_is_written(tmp_path):
    sd, hid, f = displaced(tmp_path)
    ev = stage_run(tmp_path)
    assert apply(sd, hid, f, ev, confirm_hold_id="x")["reason"] == "CONFIRMATION_MISMATCH"
    for bad in ({"operator": ""}, {"hold_id": "../../x", "confirm_hold_id": "../../x"}):
        with pytest.raises(ValueError):
            apply(sd, hid, f, ev, **bad)
    other = "hold-OTHER-00000000"
    assert apply(sd, other, f, ev)["blocked_by"] == ["hold_id_matches"]
    assert not (sd / H.HOLDS_DIR / R.RECONCILED_DIR).exists()


def test_a_forged_edited_or_foreign_record_does_not_open_the_gate(tmp_path):
    sd, hid, f = displaced(tmp_path)
    p = R.record_path(sd, hid)
    assert apply(sd, hid, f, stage_run(tmp_path))["ok"]
    good = json.loads(p.read_text(encoding="utf-8"))
    for change, why in (({"operator": "Someone Else"}, "EDITED"), ({"journal_digest": "0" * 64}, "NOT_BOUND"), ({"class": "DATA_FRESHNESS"}, "CLASS"),
                        ({"class": "ARTIFACT_INTEGRITY"}, "UNAUTHENTICATED"), ({"schema": "x"}, "SCHEMA")):
        d = {**good, **change}
        if why != "EDITED":
            d["digest"] = R._digest(d)
        p.write_text(json.dumps(d), encoding="utf-8")
        g = R.ledger(sd, now=NOW)
        assert g["ok"] is False and why in g["holds"][0]["problem"], why


def test_search_lists_candidates_and_the_failed_step_is_read_only_from_hash_verified_evidence(tmp_path):
    sd, hid, f = displaced(tmp_path)
    ref = json.loads(f.read_text(encoding="utf-8"))["evidence"][0]
    bad, good = stage_run(tmp_path, "bad", status="FAILED"), stage_run(tmp_path, "good")
    os.utime(bad, (NOW.timestamp() + 1, NOW.timestamp() + 1))
    os.utime(good, (NOW.timestamp(), NOW.timestamp()))
    a = R.assess(sd, hold_id=hid, hold_file=str(f), search_dirs=[str(tmp_path / "bad"), str(tmp_path / "good")], now=NOW)
    assert [c["ok"] for c in a["candidate_runs"]] == [False, True] and a["failed_predicate"]["stage_result"] == "VERIFIED"
    Path(ref["path"]).write_text("{}", encoding="utf-8")
    assert R.assess(sd, hold_id=hid, hold_file=str(f), now=NOW)["failed_predicate"]["stage_result"] == "HASH_MISMATCH"


def test_cli_contract_and_no_scheduled_job_can_reconcile(capsys, tmp_path):
    sd, hid, f = displaced(tmp_path)
    ev = stage_run(tmp_path)
    at = ("--now", iso(NOW))
    base = ("hold-reconcile", "--state-dir", str(sd), "--hold-id", hid, "--hold-file", str(f), "--evidence", str(ev), *at)
    assert run_cli(capsys, "hold-ledger", "--state-dir", str(sd), *at)[0] == X.PREFLIGHT_BLOCKED
    rc, doc = run_cli(capsys, *base)
    assert rc == X.OK and doc["reason"] == "READY_FOR_OPERATOR_RECONCILIATION" and doc["published"] is False
    assert run_cli(capsys, *base, "--apply", "--operator", "Pat Operator")[0] == X.USAGE                      # no typed confirmation
    rc, doc = run_cli(capsys, *base, "--apply", "--operator", "Pat Operator", "--confirm-hold-id", hid)
    assert rc == X.OK and doc["reason"] == "RECONCILED"
    rc, doc = run_cli(capsys, "hold-ledger", "--state-dir", str(sd), *at)
    assert rc == X.OK and doc["reason"] == "HOLDS_CLEAR"
    assert "hold-reconcile" not in (REPO / "config" / "factory" / "jobs.json").read_text(encoding="utf-8")


# --------------------------------------------------------------------------------------------------------------------- protected classes and the reference verifier
def mk_receipt(tmp_path, hid, f, **over):
    p = tmp_path / "receipt.json"
    p.write_text(json.dumps({"schema": H.SCHEMA_RECEIPT, "hold_id": hid, "hold_sha256": sha256_file(f), "authority": "INTEGRITY_REVIEW", "resolution": "state verified",
                             "issuer": "test double", "issued_at": iso(NOW - timedelta(hours=1)), "evidence_refs": [], **over}), encoding="utf-8")
    return p


def test_a_protected_displaced_hold_fails_closed_without_a_receipt_or_a_verifier(tmp_path):
    sd, hid, f = displaced(tmp_path, step="ingest", reason="STATE_SHRANK")
    memo = tmp_path / "memo.txt"
    memo.write_text("x", encoding="utf-8")
    assert R.assess(sd, hold_id=hid, hold_file=str(f), evidence_file=str(memo), now=NOW)["reason"] == "AUTHENTICATED_RECEIPT_REQUIRED"
    assert apply(sd, hid, f, memo)["reason"] == "AUTHENTICATED_RESOLUTION_REQUIRED"
    rp = mk_receipt(tmp_path, hid, f)
    assert apply(sd, hid, f, memo, receipt_file=str(rp))["reason"] == "RESOLUTION_VERIFIER_NOT_CONFIGURED"
    assert apply(sd, hid, f, memo, receipt_file=str(mk_receipt(tmp_path, hid, f, authority="HOST_OPERATOR")))["reason"] == "RECEIPT_REJECTED"
    assert R.ledger(sd, now=NOW)["ok"] is False


@pytest.mark.skipif(KEYGEN is None, reason="ssh-keygen not available")
def test_the_reference_verifier_authenticates_only_the_enrolled_key_for_the_right_authority(tmp_path):
    sd, hid, f = displaced(tmp_path, step="ingest", reason="STATE_SHRANK")
    memo = tmp_path / "memo.txt"
    memo.write_text("x", encoding="utf-8")
    keys = {}
    for n in ("owner", "stranger"):
        subprocess.run([KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", str(tmp_path / n)], check=True)
        keys[n] = (tmp_path / f"{n}.pub").read_text(encoding="utf-8").strip()
    signers = tmp_path / "allowed_signers"

    def enrol(line):
        signers.write_text(line + "\n", encoding="utf-8")
        (sd / H.VERIFIER_FILE).write_text(json.dumps({"schema": H.SCHEMA_VERIFIER, "timeout_s": 30, "argv": [
            sys.executable, "-I", "-B", str(VERIFIER), "--receipt", "${RECEIPT}", "--hold-id", "${HOLD_ID}", "--hold-sha256", "${HOLD_SHA256}",
            "--allowed-signers", str(signers), "--allowed-signers-sha256", sha256_file(signers), "--ssh-keygen", KEYGEN]}), encoding="utf-8")

    def sign(key, ns="cdb-hold-resolution"):
        Path(str(rp) + ".sig").unlink(missing_ok=True)
        subprocess.run([KEYGEN, "-q", "-Y", "sign", "-f", str(tmp_path / key), "-n", ns, str(rp)], check=True, capture_output=True)

    rp = mk_receipt(tmp_path, hid, f)
    enrol(f"INTEGRITY_REVIEW {keys['owner']}")

    def denied(text):
        r = apply(sd, hid, f, memo, receipt_file=str(rp))
        assert r["reason"] == "RECEIPT_NOT_AUTHENTICATED" and text in r["detail"], r
    denied("no detached signature")
    sign("stranger")
    denied("does not verify")
    sign("owner", ns="file")
    denied("does not verify")
    sign("owner")
    enrol(f"RELEASE_AUTHORITY {keys['owner']}")
    denied("does not verify")
    enrol(f"* {keys['owner']}")
    denied("wildcard")
    enrol(f"INTEGRITY_REVIEW {keys['owner']}")
    signers.write_text(f"INTEGRITY_REVIEW {keys['stranger']}\n", encoding="utf-8")
    denied("not the pinned file")
    enrol(f"INTEGRITY_REVIEW {keys['owner']}")
    signed = rp.read_bytes()
    rp.write_bytes(signed.replace(b"state verified", b"state Verified"))
    denied("does not verify")
    rp.write_bytes(signed)
    res = apply(sd, hid, f, memo, receipt_file=str(rp))
    assert res["ok"] and res["reason"] == "RECONCILED" and R.ledger(sd, now=NOW)["ok"]


# --------------------------------------------------------------------------------------------------------------------- end to end, no hand-written evidence
def test_end_to_end_with_the_real_stage_runner(capsys, tmp_path):
    """A real integrity gate fails, the real CLI records the hold, the file is moved away, the gate is fixed on a new commit and a real run closes it."""
    env = Env(tmp_path, integrity_fails=True)
    led, lease = SlotLedger(env.sd), Fence(env.sd).acquire(owner="ingest")
    led.begin(SLOT, lease.token)
    led.finish(SLOT, "COMMITTED", token=lease.token)
    lease.release()

    def stages(ws, name):
        rc, doc = run_cli(capsys, "stages-run", "--workspace", str(ws), "--state-dir", str(env.sd), "--slot", SLOT, "--repo", str(env.repo), "--rules", str(tmp_path / "rules.json"),
                          "--out", str(tmp_path / name))
        p = tmp_path / name / R.STAGE_RESULT
        p.write_text(json.dumps(doc), encoding="utf-8")
        return rc, p, doc["summary"]
    rc, failed, summary = stages(env.ws, "failed")
    assert rc == X.INTEGRITY_FAILURE and summary["status"] == "FAILED"
    old = env.plan.commit
    rc, doc = run_cli(capsys, "hold-record", "--state-dir", str(env.sd), "--run-id", "20261219T165613Z", "--step", "stages-run", "--exit-code", "7", "--slot", SLOT, "--commit", old,
                      "--result-json", str(failed))
    hid = doc["summary"]["hold_id"]
    assert hid == "hold-20261219T165613Z-3f6f547e" and doc["summary"]["class"] == "PUBLISHER_STAGE_FAILURE"
    f = tmp_path / "moved.json"
    shutil.move(str(env.sd / H.HOLD_FILE), str(f))
    time.sleep(1.1)                                                                                          # timestamps have one-second resolution
    base = ("hold-reconcile", "--state-dir", str(env.sd), "--hold-id", hid, "--hold-file", str(f))
    rc, doc = run_cli(capsys, *base, "--evidence", str(failed))
    assert rc == X.PREFLIGHT_BLOCKED and doc["summary"]["blocked_by"] == ["failed_predicate_corrected"]
    assert [s["name"] for s in doc["summary"]["failed_predicate"]["failed_steps"]] == ["S8 integrity"]          # the exact failed step, from the hold's own evidence
    (env.repo / "scripts" / "verify_dist.py").write_text(SCRIPTS["verify_dist.py"], encoding="utf-8")
    subprocess.run(["git", "-C", str(env.repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-qam", "fix the gate"], check=True)
    ws2 = tmp_path / "ws2"
    W.prepare(env.repo, "HEAD", ws2, paths=("scripts", "data"))
    rc, fixed, _ = stages(ws2, "fixed")
    assert rc == X.OK
    rc, doc = run_cli(capsys, *base, "--evidence", str(fixed), "--apply", "--operator", "Pat Operator", "--confirm-hold-id", hid)
    assert rc == X.OK and doc["reason"] == "RECONCILED", doc
    rc, doc = run_cli(capsys, "hold-ledger", "--state-dir", str(env.sd))
    assert rc == X.OK and doc["reason"] == "HOLDS_CLEAR"
