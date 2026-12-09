"""P0-H: persistent hold classification, bounded recovery and authenticated resolution (second P0 mandate, section 19).

Offline. Destructive scenarios (tampering, open reservations, crashes between archive and clear) run only on isolated tmp state directories.
Nothing is published, no credential is read, and no test grants authority: a receipt here is a synthetic file and the verifier is injected or a throwaway script."""
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tests.pp_support import REPO
from tests.test_portable_stages import run_cli
from local_factory.locking import FileLock
from portable_pipeline import admission as A, exitcodes as X, holds as H, slots as S
from portable_pipeline.util import iso, sha256_bytes, sha256_file

UTC = timezone.utc
HELD_AT = datetime(2026, 12, 8, 12, 0, tzinfo=UTC)          # inside slot 20261208T1600IST (10:30Z .. 14:30Z)
LATER = datetime(2026, 12, 8, 15, 0, tzinfo=UTC)            # 20:30 IST: slot 20261208T2000IST has started
HELD_SLOT = "20261208T1600IST"
COMMIT = "a" * 40
RUN = "20261208T120000Z"
PWSH = shutil.which("pwsh") or os.environ.get("PWSH")
ADAPTER = REPO / "ops" / "portable_pipeline" / "windows" / "Invoke-CdbPipeline.ps1"


def result_doc(tmp_path, reasons=("PAYLOAD_STALE",), reason="ADMISSION_DENIED", name="admit.result.json"):
    p = tmp_path / name
    p.write_text(json.dumps({"schema": "cdb_cli_result/1", "exit_code": 11, "reason": reason, "status": "BLOCKED", "detail": "",
                             "summary": {"decision": "DENY", "reasons": list(reasons)}}), encoding="utf-8")
    return p


def mk_hold(tmp_path, *, code=11, step="admit", reason="ADMISSION_DENIED", reasons=("PAYLOAD_STALE",), slot=HELD_SLOT, commit=COMMIT, run_id=RUN, now=HELD_AT, sub="state"):
    sd = tmp_path / sub
    res = result_doc(tmp_path, reasons, reason, name=f"{sub}-{step}.result.json")
    out = H.record(sd, run_id=run_id, step=step, exit_code=code, slot=slot, commit=commit, result_json=str(res), now=now)
    assert out["ok"], out
    return sd, out


def approve(sd, classes=("DATA_FRESHNESS", "LOCK_CONTENTION"), by="Owner Name", at=HELD_AT, days=7):
    (sd / H.APPROVAL_FILE).write_text(json.dumps({"schema": H.SCHEMA_APPROVAL, "approved_classes": list(classes), "approved_by": by, "approved_at": iso(at),
                                                  "expires_at": iso(at + timedelta(days=days))}), encoding="utf-8")


def ledger(sd, **kw):
    d = {"schema": A.SCHEMA_LEDGER, "last_published_slot": "", "last_published_token": 0, "consumed": {}, "reservations": {}, "blocked_slots": {}}
    d.update(kw)
    (sd / "admission_ledger.json").write_text(json.dumps(d), encoding="utf-8")


def load(sd):
    return json.loads((sd / H.HOLD_FILE).read_text(encoding="utf-8"))


def events(sd):
    return H.Journal(sd).read()[0]


# --------------------------------------------------------------------------------------------------------------------- the class table
def test_class_table_invariants_hold_and_security_critical_classes_can_never_be_automatic():
    assert H.class_table_problems() == []
    for name, c in H.CLASSES.items():
        if c["family"] == H.PROTECTED:
            assert c["budget"]["max_per_fingerprint"] == 0 and not c.get("predicate"), name
    assert {n for n, c in H.CLASSES.items() if c["family"] == H.AUTO} == {"DATA_FRESHNESS", "LOCK_CONTENTION"}
    for must in ("ARTIFACT_INTEGRITY", "CREDENTIAL_CUSTODY", "RELEASE_AUTHORIZATION", "RELEASE_POLICY_VIOLATION", "WRITER_EXCLUSION", "TRANSACTION_STATE", "PARTIAL_PUBLICATION", "UNCLASSIFIED"):
        assert H.CLASSES[must]["family"] == H.PROTECTED, must


def test_every_reason_the_admission_gate_and_surface_check_can_emit_has_an_explicit_class_decision():
    """A new reason must be classified on purpose; the default (RELEASE_AUTHORIZATION) is a safety net, not a plan."""
    adm = Path(A.__file__).read_text(encoding="utf-8")
    emitted = set(re.findall(r'(?:check\([^\n]*?,\s*|reasons\.(?:append|extend)\(\[?\s*)f?"([A-Z][A-Z_]{3,})', adm))
    emitted |= {"CANDIDATE_INTEGRITY", "ADMISSION_BUSY", "UNKNOWN_RESERVATION"}
    emitted.discard("ADMISSION_DENIED")
    emitted = {k for k in emitted if not k.endswith("_")}                                          # f"PAYLOAD_{state}" is covered state by state below
    sf = Path(A.SF.__file__).read_text(encoding="utf-8")
    emitted |= {k for k in re.findall(r'"([A-Z][A-Z_]{6,})"', sf) if k.startswith(("REPORT_INDEX_", "GENERATION_POINTER_", "SURFACE_"))}
    defaulted = sorted(k for k in emitted if H.reason_class(k)[1] == "default")
    assert defaulted == [], f"classify these reasons explicitly: {defaulted}"
    for state in ("MISSING", "INVALID", "FUTURE", "STALE"):                                      # the freshness contract's non-fresh states (freshness-contract.js STATES)
        assert H.reason_class(f"PAYLOAD_{state}")[1] == "exact"


@pytest.mark.parametrize("code,step,reason,reasons,detail,expect", [
    (12, "verify-published", "PARTIAL", (), "", "PARTIAL_PUBLICATION"),
    (7, "ingest", "STATE_SHRANK", (), "", "ARTIFACT_INTEGRITY"),
    (7, "prepare-workspace", "UNSAFE_ARCHIVE", (), "", "ARTIFACT_INTEGRITY"),
    (7, "build-candidate", "CANDIDATE_INTEGRITY:HASH", (), "", "ARTIFACT_INTEGRITY"),
    (7, "build-candidate", "ARTIFACT_UNSAFE", (), "2 violation(s): private_key, secret_in_json", "CREDENTIAL_CUSTODY"),
    (7, "build-candidate", "ARTIFACT_UNSAFE", (), "1 violation(s): symlink", "ARTIFACT_INTEGRITY"),
    (7, "stages-run", "WORKSPACE_TAMPERED", (), "", "ARTIFACT_INTEGRITY"),
    (7, "stages-run", "INTEGRITY_FAILURE", (), "", "PUBLISHER_STAGE_FAILURE"),
    (7, "prepare-workspace-publisher", "WORKSPACE_COMMIT_MISMATCH", (), "", "ARTIFACT_INTEGRITY"),
    (6, "build-candidate", "TLP_RESIDUAL", (), "", "RELEASE_POLICY_VIOLATION"),
    (6, "stages-run", "POLICY_VIOLATION", (), "", "RELEASE_POLICY_VIOLATION"),
    (11, "admit", "ADMISSION_DENIED", ("PAYLOAD_STALE",), "", "DATA_FRESHNESS"),
    (11, "admit", "ADMISSION_DENIED", ("CANDIDATE_EXPIRED", "PAYLOAD_STALE"), "", "DATA_FRESHNESS"),
    (11, "admit", "ADMISSION_BUSY", (), "", "LOCK_CONTENTION"),
    (11, "admit", "ADMISSION_DENIED", ("SLOT_BLOCKED:PARTIAL_PUBLICATION",), "", "TRANSACTION_STATE"),
    (11, "admit", "ADMISSION_DENIED", ("FENCE_TOKEN_STALE",), "", "WRITER_EXCLUSION"),
    (11, "admit", "ADMISSION_DENIED", ("CLOCK_REGRESSION",), "", "CLOCK_INTEGRITY"),
    (11, "admit", "ADMISSION_DENIED", ("FRESHNESS_CONTRACT_UNAVAILABLE",), "", "PLATFORM_PREREQUISITE"),
    (11, "admit", "ADMISSION_DENIED", ("SYNTHETIC_CANDIDATE",), "", "RELEASE_AUTHORIZATION"),
    (11, "admit", "ADMISSION_DENIED", ("some_worker_gate_reason_nobody_classified",), "", "RELEASE_AUTHORIZATION"),
    (11, "admit", "ADMISSION_DENIED", (), "", "RELEASE_AUTHORIZATION"),
    (11, "admission-confirm", "PUBLISHED_WITHOUT_PRE_PUBLICATION_VERIFICATION", (), "", "RELEASE_AUTHORIZATION"),
    (99, "x", "", (), "", "UNCLASSIFIED"),
])
def test_classification_by_exit_code_step_and_reason(code, step, reason, reasons, detail, expect):
    c = H.classify(code, step, reason, reasons, detail)
    assert c["class"] == expect
    assert c["security_critical"] == (H.CLASSES[expect]["family"] == H.PROTECTED)
    assert c["auto_recovery_eligible"] == (H.CLASSES[expect]["family"] == H.AUTO)


def test_a_mixed_denial_takes_the_most_severe_class_and_is_never_automatic_unless_every_reason_is():
    c = H.classify(11, "admit", "ADMISSION_DENIED", ["PAYLOAD_STALE", "NOT_PUBLISHABLE:no_provenance"])
    assert c["class"] == "RELEASE_AUTHORIZATION" and not c["auto_recovery_eligible"] and c["security_critical"]
    c = H.classify(11, "admit", "ADMISSION_DENIED", ["PAYLOAD_STALE", "ADMISSION_BUSY"])
    assert c["class"] == "DATA_FRESHNESS" and c["auto_recovery_eligible"]                      # both automatic: the more severe of the two names the class
    c = H.classify(11, "admit", "ADMISSION_DENIED", ["PAYLOAD_STALE", "FRESHNESS_CONTRACT_UNAVAILABLE"])
    assert c["class"] == "PLATFORM_PREREQUISITE" and not c["auto_recovery_eligible"]


# --------------------------------------------------------------------------------------------------------------------- the persistent record
def test_a_recorded_hold_carries_all_ten_required_facts(tmp_path):
    sd, out = mk_hold(tmp_path)
    d = load(sd)
    assert d["schema"] == H.SCHEMA and d["hold_id"] == out["hold_id"] and d["synthesizes_authorization"] is False
    assert d["run"] == {"run_id": RUN, "slot": HELD_SLOT, "commit": COMMIT}                                                   # 1 run identity
    assert d["failed_stage"]["step"] == "admit" and d["failed_stage"]["exit_code"] == 11 and d["failed_stage"]["reasons"] == ["PAYLOAD_STALE"]   # 2 exact failed stage
    assert d["root_cause"]["class"] == "DATA_FRESHNESS" and d["root_cause"]["security_critical"] is False                      # 3 root-cause class
    assert d["evidence"][0]["role"] == "stage_result" and len(d["evidence"][0]["sha256"]) == 64                                # 4 evidence location
    assert d["production_write"]["attempted"] == "NO" and d["production_write"]["basis"]                                       # 5 production write
    assert d["transaction"]["reconciliation_required"] is False                                                                # 6 reconciliation
    assert d["recovery"]["automatic_recovery_permitted"] is True and d["recovery"]["requires_owner_approval"] is True          # 7 automatic recovery
    assert d["recovery"]["retry_budget"]["max_per_fingerprint"] == 1 and d["recovery"]["retry_budget"]["remaining"] == 1       # 8 retry budget
    assert d["required_authority"] == {"family": H.AUTO, "authority": "AUTOMATIC_BOUNDED"}                                     # 9 required authority
    assert d["resolution"] is None                                                                                             # 10 resolution evidence (filled when it ends)


def test_evidence_is_hashed_from_the_bytes_and_a_missing_file_is_recorded_as_missing(tmp_path):
    res = result_doc(tmp_path)
    log = tmp_path / "admit.stderr.log"
    log.write_text("boom", encoding="utf-8")
    sd = tmp_path / "state"
    H.record(sd, run_id=RUN, step="admit", exit_code=11, slot=HELD_SLOT, result_json=str(res), stderr_log=str(log), extra_evidence=[str(tmp_path / "gone.json")], now=HELD_AT)
    ev = {e["role"]: e for e in load(sd)["evidence"]}
    assert ev["stage_result"]["sha256"] == sha256_file(res) and ev["stderr_log"]["sha256"] == sha256_file(log) and ev["stderr_log"]["bytes"] == 4
    assert ev["extra"] == {"role": "extra", "path": str(tmp_path / "gone.json"), "present": False}


def test_record_reads_only_the_reason_vocabulary_of_the_result_and_redacts_the_detail(tmp_path):
    p = tmp_path / "r.json"
    p.write_text(json.dumps({"reason": "ARTIFACT_UNSAFE", "detail": "1 violation(s): github_token Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789",
                             "summary": {"reasons": [], "secret_field": "ghp_" + "A" * 36}}), encoding="utf-8")
    sd = tmp_path / "s"
    H.record(sd, run_id=RUN, step="build-candidate", exit_code=7, result_json=str(p), now=HELD_AT)
    raw = (sd / H.HOLD_FILE).read_text(encoding="utf-8")
    assert load(sd)["root_cause"]["class"] == "CREDENTIAL_CUSTODY" and "abcdefghijklmnopqrstuvwxyz0123456789" not in raw and "ghp_" not in raw


def test_a_hold_is_never_overwritten_except_the_adapters_own_minimal_marker(tmp_path):
    sd, first = mk_hold(tmp_path)
    again = H.record(sd, run_id="20261208T130000Z", step="admit", exit_code=11, now=HELD_AT)
    assert again["ok"] is False and again["reason"] == "HOLD_ALREADY_ACTIVE" and load(sd)["hold_id"] == first["hold_id"]
    sd2 = tmp_path / "s2"
    sd2.mkdir()
    (sd2 / H.HOLD_FILE).write_text(json.dumps({"schema": H.SCHEMA_LEGACY, "run_id": RUN, "step": "admit", "exit_code": 11, "reason": "ADMISSION_DENIED"}), encoding="utf-8")
    up = H.record(sd2, run_id=RUN, step="admit", exit_code=11, slot=HELD_SLOT, now=HELD_AT)
    assert up["ok"] and load(sd2)["schema"] == H.SCHEMA                                      # the minimal marker of the SAME run and step is upgraded in place
    sd3 = tmp_path / "s3"
    sd3.mkdir()
    (sd3 / H.HOLD_FILE).write_text(json.dumps({"schema": H.SCHEMA_LEGACY, "run_id": "OTHER", "step": "admit", "exit_code": 11}), encoding="utf-8")
    assert H.record(sd3, run_id=RUN, step="admit", exit_code=11, now=HELD_AT)["reason"] == "HOLD_ALREADY_ACTIVE"      # another run's marker is not ours to replace


def test_record_validates_its_inputs(tmp_path):
    for bad in (dict(run_id="a b", step="admit", exit_code=11), dict(run_id=RUN, step="../x", exit_code=11), dict(run_id=RUN, step="admit", exit_code=0),
                dict(run_id=RUN, step="admit", exit_code=999)):
        with pytest.raises(ValueError):
            H.record(tmp_path / "s", **bad)
    assert not (tmp_path / "s" / H.HOLD_FILE).exists()


# --------------------------------------------------------------------------------------------------------------------- production-write and transaction state
@pytest.mark.parametrize("step", sorted(H.PRE_ADMISSION_STEPS))
def test_no_pre_admission_step_can_have_written_to_production(step):
    tx = H.transaction_state(Path("/nonexistent-cdb-state"), "")
    assert H.production_write(7, step, tx)[0] == "NO"


def test_production_write_states_are_derived_from_the_ledger_and_never_guessed(tmp_path):
    sd = tmp_path / "s"
    sd.mkdir()
    assert H.production_write(12, "verify-published", H.transaction_state(sd, HELD_SLOT))[0] == "YES"
    assert H.production_write(11, "admit", H.transaction_state(sd, HELD_SLOT))[0] == "NO"                          # no ledger at all: a clean state
    assert H.production_write(11, "admission-confirm", H.transaction_state(sd, HELD_SLOT))[0] == "POSSIBLE"
    assert H.production_write(11, "somewhere-else", H.transaction_state(sd, HELD_SLOT))[0] == "UNKNOWN"
    ledger(sd, blocked_slots={HELD_SLOT: {"reason": "PARTIAL_PUBLICATION"}})
    assert H.production_write(11, "admit", H.transaction_state(sd, HELD_SLOT))[0] == "YES"
    ledger(sd, unverified_publications=[{"slot": HELD_SLOT, "outcome": "PUBLISHED"}])
    assert H.production_write(11, "admit", H.transaction_state(sd, HELD_SLOT))[0] == "YES"
    ledger(sd, last_published_slot=HELD_SLOT)
    assert H.production_write(11, "admit", H.transaction_state(sd, HELD_SLOT))[0] == "YES"
    ledger(sd, reservations={HELD_SLOT: {"reservation_id": "r", "evidence_sha256": "e" * 64, "verified_evidence_sha256": "e" * 64}})
    assert H.production_write(11, "admit", H.transaction_state(sd, HELD_SLOT))[0] == "POSSIBLE"
    ledger(sd, reservations={HELD_SLOT: {"reservation_id": "r", "evidence_sha256": "e" * 64}})                    # reserved, never verified: no write could have started
    tx = H.transaction_state(sd, HELD_SLOT)
    assert tx["reservation_for_slot"] and H.production_write(11, "admit", tx)[0] == "NO"
    (sd / "admission_ledger.json").write_text("{not json", encoding="utf-8")
    tx = H.transaction_state(sd, HELD_SLOT)
    assert tx["available"] is False and H.production_write(11, "admit", tx)[0] == "UNKNOWN"
    assert H.production_write(7, "ingest", tx)[0] == "NO"                                                           # a pre-admission step is provable even with a broken ledger


def test_reconciliation_is_required_whenever_a_write_is_possible_or_a_transaction_is_open(tmp_path):
    sd, _ = mk_hold(tmp_path)
    assert load(sd)["transaction"]["reconciliation_required"] is False
    sd2 = tmp_path / "x"
    sd2.mkdir()
    ledger(sd2, reservations={HELD_SLOT: {"reservation_id": "r", "evidence_sha256": "e" * 64}})
    assert H.record(sd2, run_id=RUN, step="admit", exit_code=11, slot=HELD_SLOT, reason="ADMIT_ALLOW_WITHOUT_EVIDENCE_FILE", now=HELD_AT)["reconciliation_required"] is True
    sd3 = tmp_path / "y"
    assert H.record(sd3, run_id=RUN, step="verify-published", exit_code=12, slot=HELD_SLOT, now=HELD_AT)["reconciliation_required"] is True
    sd4 = tmp_path / "z"
    out = H.record(sd4, run_id=RUN, step="admission-confirm", exit_code=11, slot=HELD_SLOT, reason="PUBLISHED_WITHOUT_PRE_PUBLICATION_VERIFICATION", now=HELD_AT)
    assert out["production_write"] == "YES" and out["class"] == "RELEASE_AUTHORIZATION"


# --------------------------------------------------------------------------------------------------------------------- the journal
def test_the_journal_is_chained_and_detects_edits_deletions_and_reordering(tmp_path):
    sd, _ = mk_hold(tmp_path)
    j = H.Journal(sd)
    for i in range(3):
        j.append("NOTE", HELD_AT + timedelta(minutes=i), n=i)
    evs, problems = j.read()
    assert problems == [] and [e["seq"] for e in evs] == [1, 2, 3, 4] and evs[1]["prev"] == evs[0]["_line_sha256"]
    lines = j.path.read_text(encoding="utf-8").splitlines()
    for mutated in ([lines[0].replace("DATA_FRESHNESS", "LOCK_CONTENTION")] + lines[1:], lines[:1] + lines[2:], [lines[1], lines[0]] + lines[2:]):
        j.path.write_text("\n".join(mutated) + "\n", encoding="utf-8")
        assert H.Journal(sd).read()[1], mutated
    j.path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert H.Journal(sd).read()[1] == []
    with open(j.path, "ab") as fh:
        fh.write(b'{"schema": "torn')                                                                       # a crash mid-append: the torn tail is not part of the chain
    assert H.Journal(sd).read()[1] == [] and len(H.Journal(sd).read()[0]) == 4


def test_editing_the_last_journal_line_in_place_is_detected(tmp_path):
    """A bare hash chain cannot see a change to its own head; the per-line digest does."""
    sd, out = mk_hold(tmp_path)
    j = H.Journal(sd)
    doc = json.loads(j.path.read_text(encoding="utf-8").strip())
    doc["hold_sha256"] = "f" * 64                                                                    # try to make the journal agree with a hand-edited HOLD.json
    j.path.write_text(json.dumps(doc, sort_keys=True) + "\n", encoding="utf-8")
    problems = H.Journal(sd).read()[1]
    assert problems and "digest" in problems[0]


def test_a_tampered_journal_refuses_new_events_and_never_removes_the_hold(tmp_path):
    sd, _ = mk_hold(tmp_path)
    j = H.Journal(sd)
    j.path.write_text(j.path.read_text(encoding="utf-8").replace("RECORDED", "recorded"), encoding="utf-8")
    with pytest.raises(H.HoldError) as ei:
        j.append("NOTE", HELD_AT)
    assert ei.value.code == "JOURNAL_TAMPERED"
    sd2 = tmp_path / "s2"
    (sd2 / H.HOLDS_DIR).mkdir(parents=True)
    (sd2 / H.HOLDS_DIR / H.JOURNAL_FILE).write_text("garbage\n", encoding="utf-8")
    out = H.record(sd2, run_id=RUN, step="admit", exit_code=11, now=HELD_AT)
    assert out["ok"] and out["journal"].startswith("JOURNAL_TAMPERED") and (sd2 / H.HOLD_FILE).exists()     # the hold exists first: it is never lost to a journal failure


# --------------------------------------------------------------------------------------------------------------------- reading holds fail closed
def test_legacy_unreadable_and_unknown_schema_holds_are_unclassified_and_security_critical(tmp_path):
    for body in (json.dumps({"schema": H.SCHEMA_LEGACY, "run_id": RUN, "step": "admit", "exit_code": 11, "reason": "ADMISSION_DENIED"}), "{not json", json.dumps({"schema": "other/9"}),
                 json.dumps([1, 2])):
        sd = tmp_path / sha256_bytes(body.encode())[:8]
        sd.mkdir()
        (sd / H.HOLD_FILE).write_text(body, encoding="utf-8")
        rep = H.report(sd, now=LATER)
        assert rep["active"]["class"] == "UNCLASSIFIED" and rep["active"]["security_critical"] is True and rep["verdict"] == "PROTECTED_RESOLUTION_REQUIRED"
        assert rep["active"]["hold_id"].startswith("legacy-") and rep["active"]["automatic_recovery_permitted"] is False
        assert H.recover(sd, now=LATER)["ok"] is False and (sd / H.HOLD_FILE).exists()


def test_the_file_cannot_promote_itself_family_and_authority_come_from_the_class_table(tmp_path):
    sd, _ = mk_hold(tmp_path, reasons=("NOT_PUBLISHABLE:x",))
    d = load(sd)
    d["required_authority"] = {"family": H.AUTO, "authority": "AUTOMATIC_BOUNDED"}
    d["recovery"]["automatic_recovery_permitted"] = True
    d["root_cause"]["class"] = "DATA_FRESHNESS"                                              # claims the lenient class
    (sd / H.HOLD_FILE).write_text(json.dumps(d), encoding="utf-8")
    view = H.view_of(H.load_active(sd))
    assert view["classification"]["class"] == "RELEASE_AUTHORIZATION" and view["class_drift"] is True and view["classification"]["family"] == H.PROTECTED


def test_a_recorded_class_that_is_stricter_than_the_current_derivation_wins(tmp_path):
    sd, _ = mk_hold(tmp_path)                                                                   # code derives DATA_FRESHNESS
    d = load(sd)
    d["root_cause"]["class"] = "ARTIFACT_INTEGRITY"
    (sd / H.HOLD_FILE).write_text(json.dumps(d), encoding="utf-8")
    view = H.view_of(H.load_active(sd))
    assert view["classification"]["class"] == "ARTIFACT_INTEGRITY" and view["class_drift"] and not view["classification"]["auto_recovery_eligible"]


# --------------------------------------------------------------------------------------------------------------------- owner approval
def test_automatic_recovery_is_off_until_the_owner_approves_named_classes(tmp_path):
    sd = tmp_path / "s"
    sd.mkdir()
    a = H.load_approval(sd, LATER)
    assert a["present"] is False and a["valid"] is False and a["problems"][0].startswith("NOT_APPROVED")
    approve(sd, at=HELD_AT)
    a = H.load_approval(sd, LATER)
    assert a["valid"] and a["approved_classes"] == ["DATA_FRESHNESS", "LOCK_CONTENTION"] and a["approved_by"] == "Owner Name"


@pytest.mark.parametrize("mutate,problem", [
    (lambda d: d.update(approved_classes=["ARTIFACT_INTEGRITY"]), "APPROVAL_CLASSES"),                       # a security-critical class can never be approved for automation
    (lambda d: d.update(approved_classes=[]), "APPROVAL_CLASSES"),
    (lambda d: d.update(approved_classes=["NOT_A_CLASS"]), "APPROVAL_CLASSES"),
    (lambda d: d.update(approved_by=" "), "APPROVAL_APPROVER"),
    (lambda d: d.update(expires_at=iso(HELD_AT + timedelta(days=31))), "APPROVAL_TOO_LONG"),
    (lambda d: d.update(expires_at=iso(HELD_AT - timedelta(days=1))), "APPROVAL_EXPIRED"),
    (lambda d: d.update(approved_at=iso(LATER + timedelta(days=2)), expires_at=iso(LATER + timedelta(days=5))), "APPROVAL_FUTURE"),
    (lambda d: d.update(approved_at="yesterday"), "APPROVAL_TIMES"),
    (lambda d: d.update(extra="x"), "APPROVAL_SHAPE"),
    (lambda d: d.update(schema="other/1"), "APPROVAL_SHAPE"),
])
def test_an_invalid_approval_never_enables_recovery(tmp_path, mutate, problem):
    sd = tmp_path / "s"
    sd.mkdir()
    approve(sd)
    d = json.loads((sd / H.APPROVAL_FILE).read_text(encoding="utf-8"))
    mutate(d)
    (sd / H.APPROVAL_FILE).write_text(json.dumps(d), encoding="utf-8")
    a = H.load_approval(sd, LATER)
    assert a["valid"] is False and any(p.startswith(problem) for p in a["problems"]), a


# --------------------------------------------------------------------------------------------------------------------- bounded automatic recovery
def test_an_approved_data_freshness_hold_is_archived_not_deleted_after_every_precondition_holds(tmp_path):
    sd, out = mk_hold(tmp_path)
    approve(sd)
    before = (sd / H.HOLD_FILE).read_bytes()
    res = H.recover(sd, now=LATER)
    assert res["ok"] and res["reason"] == "RECOVERED" and res["changed"] and not (sd / H.HOLD_FILE).exists()
    adir = sd / H.HOLDS_DIR / H.ARCHIVE_DIR
    orig, wrapper = sorted(adir.glob("*.hold.json")), sorted(adir.glob("*.resolution.json"))
    assert len(orig) == len(wrapper) == 1 and orig[0].read_bytes() == before                                       # the original bytes are preserved exactly
    w = json.loads(wrapper[0].read_text(encoding="utf-8"))
    assert w["hold_file_sha256"] == sha256_bytes(before) and w["resolution"]["kind"] == H.AUTO and w["resolution"]["status"] == "RESOLVED"
    assert all(c["ok"] for c in w["resolution"]["checks"]) and {c["name"] for c in w["resolution"]["checks"]} >= {"writers_idle", "transaction_clean", "retry_budget", "owner_approval",
                                                                                                                   "predicate:newer_slot_due"}
    evs = events(sd)
    assert [e["event"] for e in evs] == ["RECORDED", "RECOVERED"] and evs[1]["hold_id"] == out["hold_id"] and evs[1]["archive"] == wrapper[0].name
    assert H.Journal(sd).read()[1] == [] and H.recover(sd, now=LATER)["reason"] == "NO_ACTIVE_HOLD"


def test_dry_run_changes_nothing_and_reports_every_check(tmp_path):
    sd, _ = mk_hold(tmp_path)
    approve(sd)
    snapshot = {p: p.read_bytes() for p in sd.rglob("*") if p.is_file()}
    res = H.recover(sd, now=LATER, dry_run=True)
    assert res["ok"] and res["reason"] == "RECOVERY_PERMITTED_DRY_RUN" and res["changed"] is False
    assert {p: p.read_bytes() for p in sd.rglob("*") if p.is_file()} == snapshot


def test_without_owner_approval_nothing_is_recovered_and_the_refusal_is_journaled_once(tmp_path):
    sd, _ = mk_hold(tmp_path)
    for _ in range(3):
        res = H.recover(sd, now=LATER)
        assert res["ok"] is False and res["reason"] == "RECOVERY_NOT_PERMITTED" and "owner_approval" in res["blocked_by"] and (sd / H.HOLD_FILE).exists()
    assert [e["event"] for e in events(sd)].count("RECOVERY_REFUSED") == 1                                      # a periodic caller cannot flood the journal


def _blocked(sd, now=LATER):
    res = H.recover(sd, now=now)
    assert res["ok"] is False and (sd / H.HOLD_FILE).exists(), res
    return res


def test_a_live_writer_blocks_recovery_until_it_exits(tmp_path):
    for lock_name in ("pipeline.lock", "admission.lock"):
        sd, _ = mk_hold(tmp_path, sub=f"s-{lock_name}")
        approve(sd)
        lk = FileLock(sd / lock_name)
        assert lk.try_acquire()
        try:
            assert "writers_idle" in _blocked(sd)["blocked_by"]
        finally:
            lk.release()
        assert H.recover(sd, now=LATER)["reason"] == "RECOVERED"


@pytest.mark.parametrize("name,ledger_kw,blocker", [
    ("reservation-held-slot", dict(reservations={HELD_SLOT: {"reservation_id": "r", "evidence_sha256": "e" * 64}}), "transaction_clean"),
    ("reservation-other-slot", dict(reservations={"20261208T0800IST": {"reservation_id": "r", "evidence_sha256": "e" * 64}}), "transaction_clean"),
    ("in-flight", dict(reservations={"20261208T0800IST": {"reservation_id": "r", "evidence_sha256": "e" * 64, "verified_evidence_sha256": "e" * 64}}), "transaction_clean"),
    ("blocked-slot", dict(blocked_slots={HELD_SLOT: {"reason": "PARTIAL_PUBLICATION"}}), "transaction_clean"),
    ("unverified-publication", dict(unverified_publications=[{"slot": HELD_SLOT}]), "transaction_clean"),
])
def test_an_open_blocked_or_in_flight_transaction_blocks_automatic_recovery(tmp_path, name, ledger_kw, blocker):
    sd, _ = mk_hold(tmp_path)
    approve(sd)
    ledger(sd, **ledger_kw)
    assert blocker in _blocked(sd)["blocked_by"]


def test_an_unreadable_ledger_blocks_recovery(tmp_path):
    sd, _ = mk_hold(tmp_path)
    approve(sd)
    (sd / "admission_ledger.json").write_text("{", encoding="utf-8")
    assert "transaction_clean" in _blocked(sd)["blocked_by"]


def test_the_freshness_predicate_requires_a_newer_slot_than_the_held_one(tmp_path):
    sd, _ = mk_hold(tmp_path)
    approve(sd)
    assert "predicate:newer_slot_due" in _blocked(sd, now=HELD_AT + timedelta(minutes=30))["blocked_by"]           # still inside the held slot: the same data would be judged again
    sd2, _ = mk_hold(tmp_path, slot="", sub="noslot")
    approve(sd2)
    assert "predicate:newer_slot_due" in _blocked(sd2)["blocked_by"]                                              # no slot recorded: the predicate cannot be shown


def test_a_hold_with_a_possible_production_write_or_a_reconciliation_flag_is_never_automatic(tmp_path):
    # admission-confirm runs after the protected authority's write, so even a freshness-class reason there cannot be retried automatically.
    sd, out = mk_hold(tmp_path, step="admission-confirm", sub="a")
    assert out["class"] == "DATA_FRESHNESS" and out["production_write"] == "POSSIBLE" and out["reconciliation_required"] is True
    approve(sd)
    assert "no_production_write" in _blocked(sd)["blocked_by"]
    # An admission that held a reservation when it failed carries the reconciliation flag for good, even after the reservation was released.
    sd2 = tmp_path / "b"
    sd2.mkdir()
    ledger(sd2, reservations={HELD_SLOT: {"reservation_id": "r", "evidence_sha256": "e" * 64}})
    H.record(sd2, run_id=RUN, step="admit", exit_code=11, slot=HELD_SLOT, reason="ADMISSION_DENIED", result_json=str(result_doc(tmp_path, ("PAYLOAD_STALE",))), now=HELD_AT)
    assert load(sd2)["transaction"]["reconciliation_required"] is True
    approve(sd2)
    ledger(sd2)
    res = _blocked(sd2)
    assert "no_production_write" in res["blocked_by"] and "transaction_clean" not in res["blocked_by"]


def test_an_edited_hold_is_tampering_and_is_never_recovered(tmp_path):
    sd, _ = mk_hold(tmp_path)
    approve(sd)
    d = load(sd)
    d["failed_stage"]["detail"] = "edited by hand"
    (sd / H.HOLD_FILE).write_text(json.dumps(d, indent=2), encoding="utf-8")
    res = H.recover(sd, now=LATER)
    assert res["ok"] is False and res["reason"] == "HOLD_TAMPERED" and (sd / H.HOLD_FILE).exists()
    assert H.report(sd, now=LATER)["verdict"] == "HOLD_TAMPERED"


def test_a_v2_hold_that_was_never_journaled_is_not_recovered(tmp_path):
    sd, _ = mk_hold(tmp_path)
    approve(sd)
    shutil.rmtree(sd / H.HOLDS_DIR)
    res = H.recover(sd, now=LATER)
    assert res["ok"] is False and "hold_journaled" in res["blocked_by"] and (sd / H.HOLD_FILE).exists()


def test_a_tampered_journal_blocks_recovery(tmp_path):
    sd, _ = mk_hold(tmp_path)
    approve(sd)
    j = H.Journal(sd)
    j.path.write_text(j.path.read_text(encoding="utf-8").replace("DATA_FRESHNESS", "LOCK_CONTENTION"), encoding="utf-8")
    res = H.recover(sd, now=LATER)
    assert res["ok"] is False and res["reason"] == "HOLD_TAMPERED" and "journal_intact" in res["blocked_by"]


def test_the_same_deterministic_failure_is_recovered_at_most_once_then_a_human_is_required(tmp_path):
    sd, first = mk_hold(tmp_path)
    approve(sd, days=29)
    assert H.recover(sd, now=LATER)["reason"] == "RECOVERED"
    # The next slot fails identically (same stage, reasons, class AND commit): the identical fingerprint.
    second = H.record(sd, run_id="20261208T160000Z", step="admit", exit_code=11, slot="20261208T2000IST", commit=COMMIT,
                      result_json=str(result_doc(tmp_path, ("PAYLOAD_STALE",))), now=LATER)
    assert second["ok"] and load(sd)["recovery"]["retry_budget"]["remaining"] == 0
    res = H.recover(sd, now=LATER + timedelta(hours=5))
    assert res["ok"] is False and "retry_budget" in res["blocked_by"] and res["retry_budget"]["used_for_fingerprint"] == 1
    # A different commit is a different failure: the guard is about repeating the SAME deterministic workflow.
    sd2 = tmp_path / "other"
    sd2.mkdir()
    shutil.copytree(sd / H.HOLDS_DIR, sd2 / H.HOLDS_DIR)
    (sd2 / H.APPROVAL_FILE).write_bytes((sd / H.APPROVAL_FILE).read_bytes())
    third = H.record(sd2, run_id="20261208T170000Z", step="admit", exit_code=11, slot="20261208T2000IST", commit="b" * 40,
                     result_json=str(result_doc(tmp_path, ("PAYLOAD_STALE",))), now=LATER)
    assert third["ok"] and H.recover(sd2, now=LATER + timedelta(hours=5))["reason"] == "RECOVERED"


def test_the_window_budget_caps_recoveries_across_different_fingerprints(tmp_path):
    sd = tmp_path / "s"
    approve_once = True
    for i in range(4):
        out = H.record(sd, run_id=f"2026120{i}T120000Z", step="admit", exit_code=11, slot=HELD_SLOT, commit=f"{i}" * 40,
                       result_json=str(result_doc(tmp_path, ("PAYLOAD_STALE",))), now=HELD_AT)
        assert out["ok"], out
        if approve_once:
            approve(sd, days=29)
            approve_once = False
        res = H.recover(sd, now=LATER + timedelta(minutes=i))
        if i < 3:
            assert res["reason"] == "RECOVERED", (i, res)
        else:
            assert res["ok"] is False and "retry_budget" in res["blocked_by"] and res["retry_budget"]["used_in_window"] == 3


def test_lock_contention_recovers_only_once_every_writer_is_idle(tmp_path):
    sd, _ = mk_hold(tmp_path, reason="ADMISSION_BUSY", reasons=())
    assert load(sd)["root_cause"]["class"] == "LOCK_CONTENTION"
    approve(sd)
    lk = FileLock(sd / "pipeline.lock")
    assert lk.try_acquire()
    try:
        assert {"writers_idle", "predicate:writers_idle"} <= set(_blocked(sd, now=HELD_AT)["blocked_by"])
    finally:
        lk.release()
    assert H.recover(sd, now=HELD_AT)["reason"] == "RECOVERED"                                                      # no newer slot is needed for a lock that is simply free again


@pytest.mark.parametrize("code,step,reason,reasons", [
    (7, "ingest", "STATE_SHRANK", ()), (7, "build-candidate", "ARTIFACT_UNSAFE", ()), (6, "build-candidate", "TLP_RESIDUAL", ()), (12, "verify-published", "PARTIAL", ()),
    (11, "admit", "ADMISSION_DENIED", ("NOT_PUBLISHABLE:x",)), (11, "admit", "ADMISSION_DENIED", ("FENCE_TOKEN_STALE",)), (11, "admit", "ADMISSION_DENIED", ("SLOT_BLOCKED:x",)),
    (11, "admit", "ADMISSION_DENIED", ("CANDIDATE_INTEGRITY:HASH",)), (11, "admit", "ADMISSION_DENIED", ("SYNTHETIC_CANDIDATE",)), (99, "x", "", ()),
])
def test_security_critical_holds_are_never_recovered_automatically_even_with_every_approval_in_place(tmp_path, code, step, reason, reasons):
    sd, _ = mk_hold(tmp_path, code=code, step=step, reason=reason, reasons=reasons)
    approve(sd, classes=("DATA_FRESHNESS", "LOCK_CONTENTION"))
    res = H.recover(sd, now=LATER + timedelta(days=1))
    assert res["ok"] is False and "class_auto_eligible" in res["blocked_by"] and (sd / H.HOLD_FILE).exists()
    assert H.report(sd, now=LATER)["verdict"] in ("PROTECTED_RESOLUTION_REQUIRED", "OPERATOR_RESOLUTION_REQUIRED")


def test_a_crash_between_archive_and_clear_is_completed_without_a_second_archive(tmp_path):
    sd, _ = mk_hold(tmp_path)
    approve(sd)
    saved = (sd / H.HOLD_FILE).read_bytes()
    assert H.recover(sd, now=LATER)["reason"] == "RECOVERED"
    (sd / H.HOLD_FILE).write_bytes(saved)                                                                           # simulate: the process died before HOLD.json was removed
    res = H.recover(sd, now=LATER)
    assert res["reason"] == "RECOVERY_COMPLETED_AFTER_INTERRUPTION" and not (sd / H.HOLD_FILE).exists()
    assert len(list((sd / H.HOLDS_DIR / H.ARCHIVE_DIR).glob("*.resolution.json"))) == 1 and [e["event"] for e in events(sd)].count("RECOVERED") == 1


def test_archive_names_are_unique_and_history_is_never_overwritten(tmp_path):
    sd, out = mk_hold(tmp_path)
    approve(sd)
    view = H.view_of(H.load_active(sd))
    active = H.load_active(sd)
    a1 = H._archive(sd, active, view, {"status": "RESOLVED"}, LATER)
    a2 = H._archive(sd, active, view, {"status": "RESOLVED"}, LATER)
    assert a1[1] != a2[1] and a1[1].exists() and a2[1].exists() and a1[0].read_bytes() == a2[0].read_bytes()


# --------------------------------------------------------------------------------------------------------------------- authenticated / operator resolution
def evidence_file(tmp_path, text="the failed predicate was corrected"):
    p = tmp_path / "fix-evidence.txt"
    p.write_text(text, encoding="utf-8")
    return str(p)


def receipt(tmp_path, sd, now=LATER, **over):
    active = H.load_active(sd)
    view = H.view_of(active)
    d = {"schema": H.SCHEMA_RECEIPT, "hold_id": view["hold_id"], "hold_sha256": active["sha256"], "authority": view["classification"]["required_authority"],
         "resolution": "transaction reconciled; customer surfaces verified", "issuer": "protected-authority-test-double", "issued_at": iso(now - timedelta(minutes=5)),
         "evidence_refs": ["case/receipt-001"]}
    d.update(over)
    p = tmp_path / "receipt.json"
    p.write_text(json.dumps(d), encoding="utf-8")
    return str(p)


def resolve(sd, tmp_path, *, hold_id=None, confirm=None, operator="Pat Operator", evidence=None, receipt_file=None, verifier=None, now=LATER):
    hid = hold_id or H.view_of(H.load_active(sd))["hold_id"]
    kw = {} if verifier is None else {"verifier": verifier}
    return H.resolve(sd, hold_id=hid, confirm_hold_id=confirm or hid, operator=operator, evidence_file=evidence or evidence_file(tmp_path), receipt_file=receipt_file, now=now, **kw)


def test_resolution_needs_the_exact_hold_id_a_named_operator_and_an_evidence_file(tmp_path):
    sd, out = mk_hold(tmp_path, code=7, step="stages-run", reason="INTEGRITY_FAILURE", reasons=())
    assert load(sd)["root_cause"]["class"] == "PUBLISHER_STAGE_FAILURE"
    assert resolve(sd, tmp_path, confirm="hold-other")["reason"] == "CONFIRMATION_MISMATCH"
    assert resolve(sd, tmp_path, evidence=str(tmp_path / "nope.txt"))["reason"] == "EVIDENCE_REQUIRED"
    assert resolve(sd, tmp_path, hold_id="hold-other", confirm="hold-other")["reason"] == "HOLD_ID_MISMATCH"
    with pytest.raises(ValueError):
        resolve(sd, tmp_path, operator="x")
    assert (sd / H.HOLD_FILE).exists() and [e["event"] for e in events(sd)] == ["RECORDED"]


def test_a_host_class_hold_is_resolved_by_a_named_operator_with_evidence_and_is_archived(tmp_path):
    sd, out = mk_hold(tmp_path, code=7, step="stages-run", reason="INTEGRITY_FAILURE", reasons=())
    res = resolve(sd, tmp_path, evidence=evidence_file(tmp_path, "fixed step 160 in commit abc"))
    assert res["ok"] and res["reason"] == "RESOLVED" and not (sd / H.HOLD_FILE).exists()
    w = json.loads(next((sd / H.HOLDS_DIR / H.ARCHIVE_DIR).glob("*.resolution.json")).read_text(encoding="utf-8"))
    assert w["resolution"]["by"] == "Pat Operator" and w["resolution"]["kind"] == H.HOST and w["resolution"]["synthesizes_authorization"] is False
    assert w["resolution"]["evidence"]["sha256"] == sha256_bytes(b"fixed step 160 in commit abc")
    ev = events(sd)[-1]
    assert ev["event"] == "RESOLVED" and ev["by"] == "Pat Operator" and ev["evidence_sha256"] == w["resolution"]["evidence"]["sha256"]


def test_the_same_deterministic_publisher_failure_cannot_be_resolved_twice_without_a_change(tmp_path):
    sd, _ = mk_hold(tmp_path, code=7, step="stages-run", reason="INTEGRITY_FAILURE", reasons=())
    assert resolve(sd, tmp_path)["ok"]
    again = H.record(sd, run_id="20261208T130000Z", step="stages-run", exit_code=7, slot=HELD_SLOT, commit=COMMIT, reason="INTEGRITY_FAILURE", now=LATER)
    assert again["ok"]
    res = resolve(sd, tmp_path)
    assert res["ok"] is False and res["reason"] == "RESOLUTION_PRECONDITION_FAILED" and "deterministic_recurrence" in res["blocked_by"] and (sd / H.HOLD_FILE).exists()
    sd2 = tmp_path / "x"
    shutil.copytree(sd / H.HOLDS_DIR, sd2 / H.HOLDS_DIR)
    changed = H.record(sd2, run_id="20261208T140000Z", step="stages-run", exit_code=7, slot=HELD_SLOT, commit="c" * 40, reason="INTEGRITY_FAILURE", now=LATER)   # the code changed
    assert changed["ok"] and resolve(sd2, tmp_path)["ok"]


def test_a_security_critical_hold_cannot_be_ended_without_a_bound_receipt(tmp_path):
    sd, _ = mk_hold(tmp_path, code=7, step="ingest", reason="STATE_SHRANK", reasons=())
    res = resolve(sd, tmp_path)
    assert res["ok"] is False and res["reason"] == "AUTHENTICATED_RESOLUTION_REQUIRED" and "INTEGRITY_REVIEW" in res["detail"] and (sd / H.HOLD_FILE).exists()


@pytest.mark.parametrize("over,problem", [
    (dict(hold_id="hold-someone-else"), "RECEIPT_HOLD_ID"), (dict(hold_sha256="0" * 64), "RECEIPT_HOLD_HASH"), (dict(authority="HOST_OPERATOR"), "RECEIPT_AUTHORITY"),
    (dict(issued_at=iso(LATER + timedelta(hours=1))), "RECEIPT_FUTURE"), (dict(issued_at=iso(LATER - timedelta(days=8))), "RECEIPT_EXPIRED"),
    (dict(issued_at=iso(HELD_AT - timedelta(hours=2))), "RECEIPT_PREDATES_HOLD"), (dict(issuer=" "), "RECEIPT_ISSUER"), (dict(evidence_refs="x"), "RECEIPT_EVIDENCE_REFS"),
    (dict(schema="other/1"), "RECEIPT_SCHEMA"), (dict(extra=1), "RECEIPT_SHAPE"),
])
def test_a_receipt_that_is_not_bound_to_this_hold_and_authority_is_rejected_before_the_verifier_runs(tmp_path, over, problem):
    sd, _ = mk_hold(tmp_path, code=7, step="ingest", reason="STATE_SHRANK", reasons=())
    called = []
    res = resolve(sd, tmp_path, receipt_file=receipt(tmp_path, sd, **over), verifier=lambda *a: (called.append(a), (True, "ok"))[1])
    assert res["ok"] is False and res["reason"] == "RECEIPT_REJECTED" and any(p.startswith(problem) for p in res["problems"]), res
    assert called == [] and (sd / H.HOLD_FILE).exists()


def test_without_a_host_verifier_this_repository_does_not_pretend_to_authenticate_a_receipt(tmp_path):
    sd, _ = mk_hold(tmp_path, code=7, step="ingest", reason="STATE_SHRANK", reasons=())
    res = resolve(sd, tmp_path, receipt_file=receipt(tmp_path, sd))
    assert res["ok"] is False and res["reason"] == "RESOLUTION_VERIFIER_NOT_CONFIGURED" and (sd / H.HOLD_FILE).exists()
    (sd / H.VERIFIER_FILE).write_text(json.dumps({"schema": H.SCHEMA_VERIFIER, "argv": [], "timeout_s": 5}), encoding="utf-8")
    assert resolve(sd, tmp_path, receipt_file=receipt(tmp_path, sd))["reason"] == "VERIFIER_INVALID"


def test_the_verifier_decides_and_an_authenticated_receipt_ends_the_hold_with_full_resolution_evidence(tmp_path):
    sd, _ = mk_hold(tmp_path, code=7, step="ingest", reason="STATE_SHRANK", reasons=())
    (sd / H.VERIFIER_FILE).write_text(json.dumps({"schema": H.SCHEMA_VERIFIER, "argv": ["verifier", "${RECEIPT}"], "timeout_s": 5}), encoding="utf-8")
    seen = []

    def deny(cfg, path, hid, sha):
        seen.append((hid, sha))
        return False, "signature does not verify"
    rp = receipt(tmp_path, sd)
    res = resolve(sd, tmp_path, receipt_file=rp, verifier=deny)
    assert res["ok"] is False and res["reason"] == "RECEIPT_NOT_AUTHENTICATED" and "signature" in res["detail"] and (sd / H.HOLD_FILE).exists()
    res = resolve(sd, tmp_path, receipt_file=rp, verifier=lambda cfg, path, hid, sha: (True, "verifier exit 0"))
    assert res["ok"] and res["reason"] == "RESOLVED" and not (sd / H.HOLD_FILE).exists()
    w = json.loads(next((sd / H.HOLDS_DIR / H.ARCHIVE_DIR).glob("*.resolution.json")).read_text(encoding="utf-8"))
    r = w["resolution"]
    assert r["kind"] == H.PROTECTED and r["receipt"]["sha256"] == sha256_file(Path(rp)) and r["receipt"]["authority"] == "INTEGRITY_REVIEW"
    assert r["receipt"]["issuer"] == "protected-authority-test-double" and r["receipt"]["verifier"]["result"] == "verifier exit 0" and r["synthesizes_authorization"] is False
    assert seen and seen[0][0] == w["hold_id"]


def test_partial_publication_needs_the_transaction_reconciled_before_any_receipt_counts(tmp_path):
    sd, _ = mk_hold(tmp_path, code=12, step="verify-published", reason="PARTIAL", reasons=())
    ledger(sd, blocked_slots={HELD_SLOT: {"reason": "PARTIAL_PUBLICATION", "candidate_id": "c", "at": iso(HELD_AT)}})
    (sd / H.VERIFIER_FILE).write_text(json.dumps({"schema": H.SCHEMA_VERIFIER, "argv": ["v"], "timeout_s": 5}), encoding="utf-8")
    ok = lambda *a: (True, "ok")
    res = resolve(sd, tmp_path, receipt_file=receipt(tmp_path, sd), verifier=ok)
    assert res["ok"] is False and res["reason"] == "RESOLUTION_PRECONDITION_FAILED" and "transaction_clean" in res["blocked_by"]
    assert A.resolve_slot(sd, HELD_SLOT, action="unblock")["ok"]                                                    # the owner's existing, recorded operator action
    res = resolve(sd, tmp_path, receipt_file=receipt(tmp_path, sd), verifier=ok)
    assert res["ok"] and res["reason"] == "RESOLVED"


def test_resolution_is_refused_while_a_writer_is_live_or_after_tampering(tmp_path):
    sd, _ = mk_hold(tmp_path, code=7, step="stages-run", reason="INTEGRITY_FAILURE", reasons=())
    lk = FileLock(sd / "pipeline.lock")
    assert lk.try_acquire()
    try:
        res = resolve(sd, tmp_path)
        assert res["ok"] is False and "writers_idle" in res["blocked_by"]
    finally:
        lk.release()
    d = load(sd)
    d["failed_stage"]["detail"] = "edited"
    (sd / H.HOLD_FILE).write_text(json.dumps(d), encoding="utf-8")
    hid = d["hold_id"]
    res = H.resolve(sd, hold_id=hid, confirm_hold_id=hid, operator="Pat Operator", evidence_file=evidence_file(tmp_path), now=LATER)
    assert res["ok"] is False and res["reason"] == "HOLD_TAMPERED" and (sd / H.HOLD_FILE).exists()


def test_a_legacy_hold_is_resolved_only_through_its_derived_id_and_an_authenticated_receipt(tmp_path):
    sd = tmp_path / "s"
    sd.mkdir()
    (sd / H.HOLD_FILE).write_text(json.dumps({"schema": H.SCHEMA_LEGACY, "at": iso(HELD_AT), "run_id": RUN, "step": "admit", "exit_code": 11, "reason": "ADMISSION_DENIED"}), encoding="utf-8")
    hid = H.view_of(H.load_active(sd))["hold_id"]
    res = H.resolve(sd, hold_id=hid, confirm_hold_id=hid, operator="Pat Operator", evidence_file=evidence_file(tmp_path), now=LATER)
    assert res["ok"] is False and res["reason"] == "AUTHENTICATED_RESOLUTION_REQUIRED"
    (sd / H.VERIFIER_FILE).write_text(json.dumps({"schema": H.SCHEMA_VERIFIER, "argv": ["v"], "timeout_s": 5}), encoding="utf-8")
    res = H.resolve(sd, hold_id=hid, confirm_hold_id=hid, operator="Pat Operator", evidence_file=evidence_file(tmp_path), receipt_file=receipt(tmp_path, sd),
                    verifier=lambda *a: (True, "ok"), now=LATER)
    assert res["ok"] and not (sd / H.HOLD_FILE).exists() and len(list((sd / H.HOLDS_DIR / H.ARCHIVE_DIR).glob("*.hold.json"))) == 1


# --------------------------------------------------------------------------------------------------------------------- the real verifier runner
def verifier_cfg(code, timeout=10):
    return {"argv": [sys.executable, "-c", code, "${RECEIPT}", "${HOLD_ID}", "${HOLD_SHA256}"], "timeout_s": timeout}


def test_run_verifier_uses_exit_status_substitutes_placeholders_and_scrubs_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "must-not-reach-the-verifier")
    monkeypatch.setenv("GITHUB_TOKEN", "must-not-reach-the-verifier")
    rp = tmp_path / "r.json"
    rp.write_text("{}", encoding="utf-8")
    probe = ("import os,sys; assert sys.argv[1].endswith('r.json') and sys.argv[2]=='hold-x' and sys.argv[3]=='abc'; "
             "assert 'NVD_API_KEY' not in os.environ and 'GITHUB_TOKEN' not in os.environ; sys.exit(0)")
    assert H.run_verifier(verifier_cfg(probe), rp, "hold-x", "abc") == (True, "verifier exit 0")
    ok, why = H.run_verifier(verifier_cfg("import sys; print('Authorization: Bearer abcdefghijklmnopqrstuvwxyz0123456789'); sys.exit(3)"), rp, "h", "s")
    assert ok is False and "exit 3" in why and "abcdefghijklmnopqrstuvwxyz0123456789" not in why
    ok, why = H.run_verifier(verifier_cfg("import time; time.sleep(30)", timeout=1), rp, "h", "s")
    assert ok is False and "timed out" in why
    ok, why = H.run_verifier({"argv": [str(tmp_path / "no-such-binary")], "timeout_s": 5}, rp, "h", "s")
    assert ok is False and "could not start" in why


def test_verifier_config_shape_is_strict(tmp_path):
    sd = tmp_path / "s"
    sd.mkdir()
    assert H.load_verifier(sd) == {"configured": False, "problem": "RESOLUTION_VERIFIER_NOT_CONFIGURED"}
    for bad in ({"schema": H.SCHEMA_VERIFIER, "argv": "string", "timeout_s": 5}, {"schema": H.SCHEMA_VERIFIER, "argv": ["x"], "timeout_s": 0}, {"schema": H.SCHEMA_VERIFIER, "argv": ["x"], "timeout_s": 999},
                {"schema": H.SCHEMA_VERIFIER, "argv": ["x"], "timeout_s": 5, "shell": True}, {"schema": "other", "argv": ["x"], "timeout_s": 5}):
        (sd / H.VERIFIER_FILE).write_text(json.dumps(bad), encoding="utf-8")
        assert H.load_verifier(sd)["configured"] is False
    (sd / H.VERIFIER_FILE).write_text(json.dumps({"schema": H.SCHEMA_VERIFIER, "argv": ["x", "${RECEIPT}"], "timeout_s": 5}), encoding="utf-8")
    assert H.load_verifier(sd)["configured"] is True


# --------------------------------------------------------------------------------------------------------------------- the read-only report
def test_the_report_is_read_only_and_names_the_next_action_for_every_verdict(tmp_path):
    empty = tmp_path / "empty"
    r = H.report(empty, now=LATER)
    assert r["verdict"] == "NO_ACTIVE_HOLD" and r["read_only"] is True and not empty.exists()                      # not even the directory is created
    sd, _ = mk_hold(tmp_path)
    snapshot = {p: p.read_bytes() for p in sd.rglob("*") if p.is_file()}
    r = H.report(sd, now=LATER)
    assert r["verdict"] == "RECOVERY_BLOCKED" and "owner_approval" in r["assessment"]["blocked_by"] and r["active"]["hold_id"] and r["next_action"]
    approve(sd)
    snapshot[sd / H.APPROVAL_FILE] = (sd / H.APPROVAL_FILE).read_bytes()
    r = H.report(sd, now=LATER)
    assert r["verdict"] == "AUTO_RECOVERABLE" and r["authority_needed"] is None and r["approval"]["valid"]
    assert {p: p.read_bytes() for p in sd.rglob("*") if p.is_file()} == snapshot
    sd2, _ = mk_hold(tmp_path, code=7, step="stages-run", reason="INTEGRITY_FAILURE", reasons=(), sub="host")
    assert H.report(sd2, now=LATER)["verdict"] == "OPERATOR_RESOLUTION_REQUIRED"
    sd3, _ = mk_hold(tmp_path, code=7, step="ingest", reason="STATE_SHRANK", reasons=(), sub="prot")
    r3 = H.report(sd3, now=LATER)
    assert r3["verdict"] == "PROTECTED_RESOLUTION_REQUIRED" and r3["authority_needed"] == "INTEGRITY_REVIEW" and r3["verifier"]["configured"] is False


# --------------------------------------------------------------------------------------------------------------------- CLI
def test_cli_hold_commands_map_outcomes_to_the_exit_contract(capsys, tmp_path):
    sd = tmp_path / "state"
    res = result_doc(tmp_path)
    rc, doc = run_cli(capsys, "hold-record", "--state-dir", str(sd), "--run-id", RUN, "--step", "admit", "--exit-code", "11", "--slot", HELD_SLOT, "--commit", COMMIT, "--result-json", str(res))
    assert rc == X.OK and doc["reason"] == "HOLD_RECORDED" and doc["summary"]["class"] == "DATA_FRESHNESS" and doc["published"] is False
    rc, doc = run_cli(capsys, "hold-record", "--state-dir", str(sd), "--run-id", "OTHER", "--step", "admit", "--exit-code", "11")
    assert rc == X.LOCKED and doc["reason"] == "HOLD_ALREADY_ACTIVE"
    rc, doc = run_cli(capsys, "hold-status", "--state-dir", str(sd), "--now", iso(LATER))
    assert rc == X.OK and doc["reason"] == "RECOVERY_BLOCKED" and doc["summary"]["active"]["class"] == "DATA_FRESHNESS"
    rc, doc = run_cli(capsys, "hold-recover", "--state-dir", str(sd), "--now", iso(LATER))
    assert rc == X.PREFLIGHT_BLOCKED and doc["reason"] == "RECOVERY_NOT_PERMITTED" and (sd / H.HOLD_FILE).exists()
    approve(sd)
    rc, doc = run_cli(capsys, "hold-recover", "--state-dir", str(sd), "--now", iso(LATER), "--dry-run")
    assert rc == X.OK and doc["reason"] == "RECOVERY_PERMITTED_DRY_RUN" and (sd / H.HOLD_FILE).exists()
    hid = load(sd)["hold_id"]
    ev = evidence_file(tmp_path)
    rc, doc = run_cli(capsys, "hold-resolve", "--state-dir", str(sd), "--hold-id", hid, "--confirm-hold-id", "wrong", "--operator", "Pat Operator", "--evidence", ev)
    assert rc == X.USAGE and doc["reason"] == "CONFIRMATION_MISMATCH"
    rc, doc = run_cli(capsys, "hold-resolve", "--state-dir", str(sd), "--hold-id", hid, "--confirm-hold-id", hid, "--operator", "x", "--evidence", ev)
    assert rc == X.USAGE
    rc, doc = run_cli(capsys, "hold-recover", "--state-dir", str(sd), "--now", iso(LATER))
    assert rc == X.OK and doc["reason"] == "RECOVERED" and not (sd / H.HOLD_FILE).exists()
    rc, doc = run_cli(capsys, "hold-recover", "--state-dir", str(sd), "--now", iso(LATER))
    assert rc == X.OK and doc["reason"] == "NO_ACTIVE_HOLD"


def test_cli_reports_tampering_as_an_integrity_failure(capsys, tmp_path):
    sd, _ = mk_hold(tmp_path)
    approve(sd)
    d = load(sd)
    d["failed_stage"]["detail"] = "edited"
    (sd / H.HOLD_FILE).write_text(json.dumps(d), encoding="utf-8")
    rc, doc = run_cli(capsys, "hold-recover", "--state-dir", str(sd), "--now", iso(LATER))
    assert rc == X.INTEGRITY_FAILURE and doc["reason"] == "HOLD_TAMPERED"


def test_the_factory_never_schedules_a_resolution_and_the_adapter_only_recovers_when_asked():
    jobs = (REPO / "config" / "factory" / "jobs.json").read_text(encoding="utf-8")
    assert "hold-resolve" not in jobs and "hold-recover" not in jobs and "AutoRecoverHold" not in jobs, "resolution is a typed human act; recovery is opt-in per job"
    text = ADAPTER.read_text(encoding="utf-8")
    assert "hold-resolve" not in text and "admission-resolve" not in text
    assert "[switch]$AutoRecoverHold" in text and ".PARAMETER AutoRecoverHold" in text
    idx = text.index("'hold-recover'")
    assert text.rfind("if ($AutoRecoverHold)", 0, idx) > text.rfind("HOLD.json')) {", 0, idx) - 1
    assert text.count("Invoke-Cdb 'hold-recover'") == 1 and "Invoke-Cdb 'hold-record'" in text


def test_the_adapter_parks_every_hold_exit_through_stop_on_hold():
    text = ADAPTER.read_text(encoding="utf-8")
    for code in ("INTEGRITY_FAILURE", "ADMISSION_DENIED"):                                      # the two documented-HOLD exits that used to bypass the marker
        for m in re.finditer(r"Write-Result \$ExitCodes\.%s " % code, text):
            if text[m.end():m.end() + 14] == '"HOLD_TAMPERED':                                   # a hold already exists: Stop-OnHold would overwrite its classified record
                continue
            window = text[max(0, m.start() - 420):m.start()]
            assert "Stop-OnHold" in window, (code, text[m.start():m.start() + 90])


@pytest.mark.skipif(PWSH is None, reason="PowerShell 7 not available (set PWSH to run the native adapter test)")
def test_native_stop_on_hold_writes_the_marker_then_the_classified_hold_through_the_real_cli(tmp_path):
    """Runs the adapter's own Stop-OnHold under PowerShell 7 (strict mode) with Invoke-Cdb bound to the REAL python launcher."""
    text = ADAPTER.read_text(encoding="utf-8")
    start = text.index("function Get-Prop")
    func = text[start:text.index("function Resolve-Python")]
    launcher = REPO / "ops" / "portable_pipeline" / "launch.py"
    sd, logdir = tmp_path / "state", tmp_path / "logs"
    logdir.mkdir()
    (logdir / "admit.result.json").write_text(json.dumps({"reason": "ADMISSION_DENIED", "summary": {"reasons": ["PAYLOAD_STALE"]}}), encoding="utf-8")
    (logdir / "admit.stderr.log").write_text("x", encoding="utf-8")
    script = tmp_path / "harness.ps1"
    script.write_text("\n".join([
        "Set-StrictMode -Version Latest; $ErrorActionPreference = 'Stop'",
        "$HoldCodes = @(6, 7, 11, 12)", f"$StateDir = '{sd}'", f"$LogDir = '{logdir}'", f"$RunId = '{RUN}'",
        f"$Summary = [ordered]@{{ slot = '{HELD_SLOT}'; workspace = [ordered]@{{ path = 'w'; commit = '{COMMIT}' }}; steps = @() }}",
        func,
        "function Invoke-Cdb { param([string]$Step, [string[]]$CliArgs)",
        f"    $out = & '{sys.executable}' -B '{launcher}' @CliArgs; $global:HoldRecordExit = $LASTEXITCODE; $global:HoldRecordOut = ($out -join \"`n\"); return @{{ Code = $LASTEXITCODE; Doc = $null }} }}",
        "Stop-OnHold 11 'admit' ([pscustomobject]@{ reason = 'ADMISSION_DENIED'; detail = 'd' })",
        "Write-Output \"EXIT=$global:HoldRecordExit\"",
    ]), encoding="utf-8")
    env = {**os.environ, "PYTHONPATH": str(REPO / "ops")}
    r = subprocess.run([PWSH, "-NoProfile", "-File", str(script)], capture_output=True, text=True, timeout=180, env=env)
    assert r.returncode == 0 and "EXIT=0" in r.stdout, (r.stdout, r.stderr)
    d = json.loads((sd / H.HOLD_FILE).read_text(encoding="utf-8"))
    assert d["schema"] == H.SCHEMA and d["run"] == {"run_id": RUN, "slot": HELD_SLOT, "commit": COMMIT} and d["root_cause"]["class"] == "DATA_FRESHNESS"
    assert {e["role"] for e in d["evidence"]} == {"stage_result", "stderr_log"} and H.Journal(sd).read()[1] == []
    # A hold exit that is not a HOLD code writes nothing.
    sd2 = tmp_path / "state2"
    script.write_text(script.read_text(encoding="utf-8").replace(str(sd), str(sd2)).replace("Stop-OnHold 11", "Stop-OnHold 4"), encoding="utf-8")
    r2 = subprocess.run([PWSH, "-NoProfile", "-File", str(script)], capture_output=True, text=True, timeout=180, env=env)
    assert not (sd2 / H.HOLD_FILE).exists(), r2.stderr
