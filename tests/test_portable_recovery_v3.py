"""v3 recovery procedure: the decisions behind ``windows/Invoke-CdbRecovery.ps1`` (``portable_pipeline.recovery_gate``) and the new read-only CLI subcommands.

Offline and deterministic. No network, no credential, no production read, nothing is published. The sandbox that builds this repository has no PowerShell, so every decision the
script makes is made in Python and proven here; the script itself is covered structurally by ``test_portable_recovery_v3_script.py`` (and is NOT claimed to be natively parsed).
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from datetime import timedelta
from pathlib import Path

import pytest

from tests.pp_support import REPO
from tests.test_portable_admission_evidence import NOW, SLOT, build, doc, mocked, reserve, ws  # noqa: F401  (fixtures)

from local_factory.locking import FileLock
from portable_pipeline import admission as A, candidate as C, exitcodes as X, recovery_gate as RG
from portable_pipeline.fence import SlotLedger
from portable_pipeline.util import atomic_write_json, iso, parse_iso

OPS = REPO / "ops"
COMMIT = "a" * 40            # the commit tests.test_portable_admission_evidence.build() seals into every candidate


def cli(*args, cwd=OPS):
    env = {k: v for k, v in os.environ.items() if k not in ("NVD_API_KEY", "CDB_VERIFY_PAID_KEY", "CDB_VERIFY_UNPAID_KEY")}
    p = subprocess.run([sys.executable, "-m", "portable_pipeline", *args], capture_output=True, text=True, cwd=str(cwd), env=env, timeout=120)
    return p.returncode, json.loads(p.stdout), p.stderr


# --------------------------------------------------------------------------------------------------------------------- a genuine reserved candidate
def reserved(ws, tmp_path, *, latest=None, stamp=None, name="c", slot=SLOT, max_age=60):
    c = build(ws, tmp_path, latest, name=name, slot=slot, stamp=stamp, max_age=max_age)
    sd = tmp_path / "state"
    rid, ev = reserve(c, sd, ws)
    path = tmp_path / f"admission-evidence-{name}.json"
    atomic_write_json(path, ev)                                   # exactly what `admit --evidence-out` writes
    c["evidence_path"] = str(path)
    return c, sd, rid, ev


def adapter_doc(c, sd, rid, *, status="COMMITTED", commit=COMMIT, slot=SLOT, **over):
    """The ``cdb_windows_adapter_result/1`` the adapter prints after a cycle that stopped at PREPARED_NOT_PUBLISHED. ``admission.evidence_sha256`` is the digest of the evidence FILE
    (Get-FileHash), which is NOT the digest embedded in the sealed evidence document that the reservation anchors."""
    m = c["manifest"]
    file_sha = hashlib.sha256(Path(c["evidence_path"]).read_bytes()).hexdigest()
    res = A.Ledger(sd).d["reservations"][slot]
    assert file_sha != res["evidence_sha256"], "the two digests are different quantities; a fixture that makes them equal hides the real binding"
    d = {"schema": "cdb_windows_adapter_result/1", "published": False, "slot": slot, "run_id": "run-1",
         "candidate": {"path": c["path"], "id": m["candidate_id"], "manifest_sha256": c["manifest_sha256"], "slot": slot, "expires_at": m["expires_at"], "publishable": True,
                       "mode": "fresh_baseline", "stage_evidence_sha256": "b" * 64},
         "admission": {"decision": "ALLOW", "reservation": rid, "evidence_path": c["evidence_path"], "evidence_sha256": file_sha, "evidence_valid_until": res["evidence_valid_until"]},
         "ingest": {"status": status, "generation": 7}, "workspace": {"commit": commit}}
    for k, v in over.items():
        d[k] = v
    return d


def bind(c, sd, rid, adapter=None, *, now=NOW, **kw):
    st = RG.admission_status(sd, rid, candidate_id=c["manifest"]["candidate_id"], now=now)
    return RG.bind_handoff(adapter if adapter is not None else adapter_doc(c, sd, rid), candidate_dir=Path(c["path"]), status=st, commit=kw.pop("commit", COMMIT), now=now, **kw)


# ====================================================================================================================== bind_handoff
def test_a_genuine_prepared_candidate_binds_to_what_the_adapter_executed(ws, tmp_path, mocked):
    c, sd, rid, _ = reserved(ws, tmp_path)
    out = bind(c, sd, rid, preflight_slot=SLOT)
    assert out["ok"], out["reasons"]
    b = out["bound"]
    assert b["executed_slot"] == SLOT and b["slot_rollover"] is False and b["reservation_id"] == rid
    assert b["candidate_id"] == c["manifest"]["candidate_id"] and b["manifest_sha256"] == c["manifest_sha256"] and b["commit"] == COMMIT
    assert out["read_only"] is True and out["publishes"] is False
    assert out["window"]["binding_limit"] in ("candidate_expires_at", "reservation_expires_at", "evidence_valid_until") and out["window"]["minutes_left"] >= RG.MIN_WINDOW_MINUTES


def test_the_served_generation_is_the_object_the_health_route_reads_not_the_freshness_files_stamp(ws, tmp_path, mocked):
    served = doc(gen=NOW - timedelta(minutes=5))
    stamp = doc(gen=NOW - timedelta(minutes=12))                   # api/feed_manifest.json says something else (admission tolerates 15 min between the two): a different object
    c, sd, rid, _ = reserved(ws, tmp_path, latest=served, stamp=stamp)
    out = bind(c, sd, rid)
    assert out["ok"], out["reasons"]
    b = out["bound"]
    assert b["served_generation_at"] == served["generated_at"] and b["served_item_count"] == 5
    assert b["payload_stamp_at"] == stamp["generated_at"] and b["payload_stamp_at"] != b["served_generation_at"]


def test_a_reservation_whose_generation_is_not_the_served_object_is_refused(ws, tmp_path, mocked):
    c, sd, rid, _ = reserved(ws, tmp_path)
    led = A.Ledger(sd)
    led.d["reservations"][SLOT]["latest_generated_at"] = iso(NOW - timedelta(hours=3))
    led.save()
    assert "SERVED_GENERATION_DIFFERS_FROM_RESERVATION" in bind(c, sd, rid)["reasons"]


def test_slot_rollover_binds_the_EXECUTED_slot_never_the_preflight_slot(ws, tmp_path, mocked):
    c, sd, rid, _ = reserved(ws, tmp_path)
    out = bind(c, sd, rid, preflight_slot="20261207T0800IST")      # the host resolved an earlier slot, then time moved on and the adapter acquired the next
    assert out["ok"], out["reasons"]
    assert out["bound"]["executed_slot"] == SLOT and out["bound"]["preflight_slot"] == "20261207T0800IST" and out["bound"]["slot_rollover"] is True


def test_an_adapter_that_names_another_slot_than_the_sealed_manifest_is_refused(ws, tmp_path, mocked):
    c, sd, rid, _ = reserved(ws, tmp_path)
    bad = adapter_doc(c, sd, rid)
    bad["slot"] = "20261207T1600IST"
    assert "SLOT_DISAGREEMENT_BETWEEN_ADAPTER_AND_MANIFEST" in bind(c, sd, rid, bad)["reasons"]


@pytest.mark.parametrize("path,reason", [(("candidate", "manifest_sha256"), "CANDIDATE_DIGEST_MISSING"), (("candidate", "stage_evidence_sha256"), "STAGE_EVIDENCE_DIGEST_MISSING"),
                                         (("admission", "evidence_sha256"), "ADMISSION_EVIDENCE_DIGEST_MISSING")])
def test_a_missing_digest_is_refused(ws, tmp_path, mocked, path, reason):
    c, sd, rid, _ = reserved(ws, tmp_path)
    d = adapter_doc(c, sd, rid)
    d[path[0]].pop(path[1])
    assert reason in bind(c, sd, rid, d)["reasons"]


def test_a_digest_that_is_not_the_sealed_manifests_is_refused(ws, tmp_path, mocked):
    c, sd, rid, _ = reserved(ws, tmp_path)
    d = adapter_doc(c, sd, rid)
    d["candidate"]["manifest_sha256"] = "0" * 64
    assert "MANIFEST_DIGEST_DIFFERS_FROM_ADAPTER_SUMMARY" in bind(c, sd, rid, d)["reasons"]


def test_the_admission_evidence_file_is_bound_by_its_own_digest_and_by_the_digest_the_reservation_anchors(ws, tmp_path, mocked):
    c, sd, rid, _ = reserved(ws, tmp_path)
    genuine = adapter_doc(c, sd, rid)
    Path(c["evidence_path"]).write_bytes(Path(c["evidence_path"]).read_bytes() + b"\n")          # trailing byte: same content, different FILE digest
    assert "ADMISSION_EVIDENCE_FILE_DIGEST_DIFFERS_FROM_ADAPTER_SUMMARY" in bind(c, sd, rid, genuine)["reasons"]


def test_a_tampered_or_foreign_or_missing_evidence_document_is_refused(ws, tmp_path, mocked):
    c, sd, rid, ev = reserved(ws, tmp_path)
    genuine = adapter_doc(c, sd, rid)
    led = A.Ledger(sd)
    led.d["reservations"][SLOT]["evidence_sha256"] = "0" * 64                                    # the reservation anchors some OTHER evidence
    led.save()
    assert "ADMISSION_EVIDENCE_IS_NOT_THE_RESERVATIONS" in bind(c, sd, rid, genuine)["reasons"]
    forged = dict(ev, candidate_id="f" * 32)                                                      # content edited, self-hash left alone
    atomic_write_json(Path(c["evidence_path"]), forged)
    assert any(r.startswith("ADMISSION_EVIDENCE_FILE_INVALID:") for r in bind(c, sd, rid, genuine)["reasons"])
    Path(c["evidence_path"]).unlink()
    assert "ADMISSION_EVIDENCE_FILE_INVALID:EVIDENCE_FILE_UNREADABLE" in bind(c, sd, rid, genuine)["reasons"]


def test_a_candidate_edited_after_sealing_is_refused(ws, tmp_path, mocked):
    c, sd, rid, _ = reserved(ws, tmp_path)
    (Path(c["path"]) / C.PAYLOAD / "index.html").write_text("<!doctype html><title>tampered</title>")
    assert any(r.startswith("CANDIDATE_INTEGRITY:") for r in bind(c, sd, rid)["reasons"])


def test_a_window_that_has_ended_is_refused_and_one_about_to_end_is_too_short(ws, tmp_path, mocked):
    c, sd, rid, _ = reserved(ws, tmp_path)
    end = parse_iso(bind(c, sd, rid)["window"]["ends_at"])
    assert "PUBLICATION_WINDOW_EXPIRED" in bind(c, sd, rid, now=end + timedelta(minutes=1))["reasons"]
    short = bind(c, sd, rid, now=end - timedelta(minutes=3))
    assert "PUBLICATION_WINDOW_TOO_SHORT" in short["reasons"] and short["window"]["minutes_left"] < RG.MIN_WINDOW_MINUTES


def test_an_expired_candidate_is_refused_even_when_the_reservation_itself_is_still_open(ws, tmp_path, mocked):
    c, sd, rid, _ = reserved(ws, tmp_path, name="short", max_age=5)          # candidate lifetime 5 minutes: it, not the reservation, is the binding limit
    now_ok = bind(c, sd, rid)
    assert now_ok["window"]["binding_limit"] == "candidate_expires_at" and "PUBLICATION_WINDOW_TOO_SHORT" in now_ok["reasons"]
    late = bind(c, sd, rid, now=NOW + timedelta(minutes=6))
    assert "PUBLICATION_WINDOW_EXPIRED" in late["reasons"] and late["ok"] is False


def test_the_window_is_the_earliest_of_candidate_reservation_and_evidence(ws, tmp_path, mocked):
    c, sd, rid, _ = reserved(ws, tmp_path)
    led = A.Ledger(sd)
    led.d["reservations"][SLOT]["evidence_valid_until"] = iso(NOW + timedelta(minutes=4))
    led.save()
    out = bind(c, sd, rid)
    assert out["window"]["binding_limit"] == "evidence_valid_until" and "PUBLICATION_WINDOW_TOO_SHORT" in out["reasons"]


def test_a_duplicate_ingest_a_reused_historical_slot_is_never_bound(ws, tmp_path, mocked):
    c, sd, rid, _ = reserved(ws, tmp_path)
    assert "INGEST_NOT_A_NEW_COMMIT" in bind(c, sd, rid, adapter_doc(c, sd, rid, status="DUPLICATE"))["reasons"]


def test_wrong_commit_synthetic_or_unpublished_claims_are_refused(ws, tmp_path, mocked):
    c, sd, rid, _ = reserved(ws, tmp_path)
    assert "WORKSPACE_COMMIT_NOT_THE_REQUESTED_COMMIT" in bind(c, sd, rid, commit="b" * 40)["reasons"]
    d = adapter_doc(c, sd, rid)
    d["published"] = True
    assert "ADAPTER_DOES_NOT_SAY_UNPUBLISHED" in bind(c, sd, rid, d)["reasons"]
    d = adapter_doc(c, sd, rid)
    d["candidate"]["publishable"] = False
    assert "CANDIDATE_NOT_A_PUBLISHABLE_FRESH_BASELINE" in bind(c, sd, rid, d)["reasons"]
    assert bind(c, sd, rid, {"schema": "something-else"})["reasons"] == ["ADAPTER_RESULT_INVALID"]


def test_a_consumed_or_foreign_reservation_is_never_bound(ws, tmp_path, mocked):
    c, sd, rid, _ = reserved(ws, tmp_path)
    d = adapter_doc(c, sd, rid)
    d["admission"]["reservation"] = "f" * 32
    assert "RESERVATION_DIFFERS_FROM_ADAPTER_SUMMARY" in bind(c, sd, rid, d)["reasons"]
    genuine = adapter_doc(c, sd, rid)
    A.confirm(sd, rid, "PUBLISHED", now=NOW)
    assert any(r.startswith("RESERVATION_NOT_OUTSTANDING:CONSUMED") for r in bind(c, sd, rid, genuine)["reasons"])


# ====================================================================================================================== admission_status / idempotent confirmation
def test_a_reservation_is_outstanding_then_consumed_and_a_repeat_confirmation_is_a_hold_not_a_noop(ws, tmp_path, mocked):
    c, sd, rid, _ = reserved(ws, tmp_path)
    st = RG.admission_status(sd, rid, now=NOW)
    assert st["state"] == "OUTSTANDING" and st["slot"] == SLOT and st["pre_publication_verified"] is False
    first = A.confirm(sd, rid, "PUBLISHED", now=NOW)
    assert RG.admission_status(sd, rid, now=NOW)["state"] == "CONSUMED"
    second = A.confirm(sd, rid, "PUBLISHED", now=NOW)
    # the raw command is NOT idempotent: this is exactly why the procedure reads admission-status first and only the status decides whether to confirm
    assert first.get("reason") != "UNKNOWN_RESERVATION" and second["reason"] == "UNKNOWN_RESERVATION"


def test_unknown_malformed_and_absent_ledger_states(ws, tmp_path, mocked):
    c, sd, rid, _ = reserved(ws, tmp_path)
    assert RG.admission_status(sd, "f" * 32, now=NOW)["reason"] == "RESERVATION_NOT_IN_LEDGER"
    assert RG.admission_status(sd, "short", now=NOW)["reason"] == "RESERVATION_ID_MALFORMED"
    assert RG.admission_status(tmp_path / "nowhere", rid, now=NOW)["reason"] == "NO_ADMISSION_LEDGER"
    assert RG.admission_status(sd, rid, now=NOW)["state"] == "OUTSTANDING"


def test_a_partial_publication_reads_as_blocked_and_is_not_confirmable_as_published(ws, tmp_path, mocked):
    c, sd, rid, _ = reserved(ws, tmp_path)
    A.confirm(sd, rid, "PARTIAL", now=NOW)
    st = RG.admission_status(sd, rid, candidate_id=c["manifest"]["candidate_id"], now=NOW)
    assert st["state"] == "PARTIAL_BLOCKED" and st["slot"] == SLOT


# ====================================================================================================================== writer exclusion
def test_cold_start_and_a_quiet_state_directory_are_clear(tmp_path):
    cold = RG.writer_status(tmp_path / "none", now=NOW)
    assert cold["verdict"] == "CLEAR_COLD_START" and cold["clear"] and cold["authorizes_publication"] is False
    (tmp_path / "quiet").mkdir()
    assert RG.writer_status(tmp_path / "quiet", now=NOW)["verdict"] == "CLEAR"


def test_a_native_lock_held_by_another_writer_blocks_and_the_probe_never_creates_a_lock(tmp_path):
    sd = tmp_path / "st"
    sd.mkdir()
    assert RG.writer_status(sd, now=NOW)["locks"] == {"pipeline.lock": "ABSENT", "admission.lock": "ABSENT"} and not (sd / "pipeline.lock").exists()
    (sd / "pipeline.lock").write_text("")
    holder = FileLock(sd / "pipeline.lock")
    assert holder.try_acquire()
    try:
        out = RG.writer_status(sd, now=NOW)
        assert out["verdict"] == "WRITER_ACTIVE" and not out["clear"] and out["blocking_reasons"][0].startswith("NATIVE_LOCK_HELD:pipeline.lock")
    finally:
        holder.release()
    assert RG.writer_status(sd, now=NOW)["locks"]["pipeline.lock"] == "FREE"


def test_an_outstanding_reservation_blocks_a_second_writer(ws, tmp_path, mocked):
    c, sd, rid, _ = reserved(ws, tmp_path)
    out = RG.writer_status(sd, now=NOW)
    assert out["verdict"] == "RESERVATION_OUTSTANDING" and out["reservations"][0]["reservation_id"] == rid and not out["clear"]
    A.confirm(sd, rid, "PUBLISHED", now=NOW)
    assert RG.writer_status(sd, now=NOW)["verdict"] in ("CLEAR", "SLOT_BLOCKED", "INTERRUPTED_TRANSACTION")


def test_an_interrupted_transaction_is_found_in_the_ledger_not_by_looking_at_processes(tmp_path):
    sd = tmp_path / "st"
    sd.mkdir()
    SlotLedger(sd).begin(SLOT, 3)                                     # a run recorded RUNNING and died: its OS lock is already released
    out = RG.writer_status(sd, now=NOW)
    assert out["verdict"] == "INTERRUPTED_TRANSACTION" and out["interrupted_slots"] == [SLOT] and out["running_slots"] == []
    assert not out["clear"] and out["blocking_reasons"] == ["INTERRUPTED_TRANSACTION:" + SLOT]


def test_an_interrupted_attempt_is_superseded_only_by_a_later_committed_slot(tmp_path):
    sd = tmp_path / "st"
    sd.mkdir()
    old, later = "20261222T0000IST", "20261222T1600IST"
    led = SlotLedger(sd)
    led.begin(old, 75)
    assert led.recover_interrupted(76) == [old]
    assert RG.writer_status(sd, now=NOW)["verdict"] == "INTERRUPTED_TRANSACTION"     # recovered, but nothing newer has committed yet
    led.begin(later, 76)
    led.finish(later, "BLOCKED")
    assert RG.writer_status(sd, now=NOW)["verdict"] == "INTERRUPTED_TRANSACTION"     # a later slot that did not commit supersedes nothing
    led.begin(later, 77)
    led.finish(later, "COMMITTED")
    out = RG.writer_status(sd, now=NOW)
    assert out["verdict"] == "CLEAR" and out["interrupted_slots"] == [] and out["superseded_interrupted_slots"] == [old]


def test_a_commit_in_an_earlier_slot_never_supersedes_a_newer_interruption(tmp_path):
    sd = tmp_path / "st"
    sd.mkdir()
    led = SlotLedger(sd)
    led.begin("20261221T2000IST", 65)
    led.finish("20261221T2000IST", "COMMITTED")
    led.begin("20261222T0000IST", 75)
    out = RG.writer_status(sd, now=NOW)
    assert out["verdict"] == "INTERRUPTED_TRANSACTION" and out["superseded_interrupted_slots"] == []


def test_a_running_slot_under_a_held_native_lock_is_a_live_writer_not_an_interrupted_one(tmp_path):
    sd = tmp_path / "st"
    sd.mkdir()
    SlotLedger(sd).begin(SLOT, 3)
    (sd / "pipeline.lock").write_text("")
    holder = FileLock(sd / "pipeline.lock")
    assert holder.try_acquire()
    try:
        out = RG.writer_status(sd, now=NOW)
    finally:
        holder.release()
    assert out["verdict"] == "WRITER_ACTIVE" and out["running_slots"] == [SLOT] and out["interrupted_slots"] == []


def test_an_active_hold_and_a_blocked_slot_are_reported_from_the_ledgers(ws, tmp_path, mocked):
    c, sd, rid, _ = reserved(ws, tmp_path)
    A.confirm(sd, rid, "PARTIAL", now=NOW)                           # a partial publication blocks the slot until an operator resolves it
    out = RG.writer_status(sd, now=NOW)
    assert out["verdict"] == "SLOT_BLOCKED" and SLOT in out["blocked_slots"] and not out["clear"]


def test_an_authenticated_generation_newer_than_the_local_publication_means_another_writer_published(tmp_path):
    sd = tmp_path / "st"
    sd.mkdir()
    led = A.Ledger(sd)
    led.d["last_published_generation_at"] = iso(NOW - timedelta(hours=9))
    led.save()
    newer = RG.writer_status(sd, now=NOW, production_generated_at=iso(NOW - timedelta(minutes=30)), production_evidence="AUTHENTICATED")
    assert newer["verdict"] == "FOREIGN_GENERATION_PUBLISHED" and newer["production"]["authenticated"] is True
    same = RG.writer_status(sd, now=NOW, production_generated_at=iso(NOW - timedelta(hours=9)), production_evidence="AUTHENTICATED")
    assert same["verdict"] == "CLEAR"
    anon = RG.writer_status(sd, now=NOW, production_generated_at=iso(NOW - timedelta(minutes=30)), production_evidence="ANONYMOUS_PROJECTION")
    assert anon["production"]["authenticated"] is False                 # recorded as corroboration; the PROCEDURE refuses it as Phase A evidence in Prepare mode


# ====================================================================================================================== deployed revision
def test_deployed_revision_parity_delegates_to_the_one_rule_and_reports_each_failure():
    ok = RG.deployment_parity(REPO, COMMIT, parity=lambda c, repo=None: {"ok": True, "commit_format_ok": True, "differing": [], "unverifiable": []})
    assert ok["ok"] and ok["reasons"] == [] and ok["authorizes_publication"] is False
    diff = RG.deployment_parity(REPO, COMMIT, parity=lambda c, repo=None: {"ok": False, "commit_format_ok": True, "differing": ["index.js"], "unverifiable": []})
    assert not diff["ok"] and diff["reasons"] == ["DEPLOYED_WORKER_PARITY_DIFFERS:index.js"]
    unk = RG.deployment_parity(REPO, COMMIT, parity=lambda c, repo=None: {"ok": False, "commit_format_ok": True, "differing": [], "unverifiable": ["index.js"]})
    assert unk["reasons"] == ["DEPLOYED_WORKER_PARITY_UNVERIFIABLE:index.js"]
    bad = RG.deployment_parity(REPO, "nothex", parity=lambda c, repo=None: {"ok": False, "commit_format_ok": False, "differing": [], "unverifiable": []})
    assert not bad["ok"] and bad["reasons"] == ["DEPLOYED_WORKER_COMMIT_MALFORMED"]


def test_an_incorrect_deployed_revision_is_judged_by_the_real_parity_rule():
    head = subprocess.run(["git", "-C", str(REPO), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    here = RG.deployment_parity(REPO, head)
    assert here["ok"] is True, here["reasons"]                         # this checkout's own gateway sources equal themselves
    assert RG.deployment_parity(REPO, "0" * 40)["ok"] is False         # a commit that does not exist can never be a pass


# ====================================================================================================================== git readiness
def git(repo, *args, env=None):
    e = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")}, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
         "GIT_COMMITTER_EMAIL": "t@example.invalid", **(env or {})}
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True, env=e).stdout.strip()


def make_origin(root: Path) -> tuple[Path, str]:
    o = root / "origin"
    o.mkdir()
    git(o, "init", "-q", "-b", "main")
    for rel, text in {"ops/a.py": "print(1)\n", "scripts/b.py": "print(2)\n", "reports/r1.html": "<p>1</p>\n", "reports/r2.html": "<p>2</p>\n", "README.md": "x\n"}.items():
        (o / rel).parent.mkdir(parents=True, exist_ok=True)
        (o / rel).write_text(text)
    git(o, "add", "-A")
    git(o, "commit", "-q", "-m", "c1")
    git(o, "config", "uploadpack.allowFilter", "true")
    git(o, "config", "uploadpack.allowAnySHA1InWant", "true")
    return o, git(o, "rev-parse", "HEAD")


def partial_clone(root: Path, origin: Path) -> Path:
    cl = root / "clone"
    subprocess.run(["git", "clone", "-q", "--no-checkout", "--filter=blob:none", f"file://{origin}", str(cl)], check=True, capture_output=True)
    return cl


def test_git_readiness_rejects_anything_but_a_full_commit_sha(tmp_path):
    assert RG.git_readiness(tmp_path, "HEAD")["reasons"] == ["COMMIT_NOT_A_FULL_SHA"]


def test_a_clean_full_checkout_is_ready_and_nothing_is_modified(tmp_path):
    o, sha = make_origin(tmp_path)
    before = git(o, "status", "--porcelain=v1", "--untracked-files=all")
    out = RG.git_readiness(o, sha, env=dict(os.environ))
    assert out["ok"] and out["head_is_requested_commit"] and out["objects"]["missing_needed"] == 0 and out["worktree"]["tracked_changes"] == 0
    assert git(o, "status", "--porcelain=v1", "--untracked-files=all") == before


def test_tracked_changes_block_but_unrelated_untracked_operator_data_is_reported_and_preserved(tmp_path):
    o, sha = make_origin(tmp_path)
    (o / "operator-notes.txt").write_text("keep me\n")
    (o / "data").mkdir()
    (o / "data" / "local.json").write_text("{}")
    out = RG.git_readiness(o, sha, env=dict(os.environ))
    assert out["ok"], out["reasons"]
    assert out["worktree"]["untracked"] == 2 and out["worktree"]["untracked_in_execution_paths"] == 0
    assert (o / "operator-notes.txt").read_text() == "keep me\n"
    (o / "README.md").write_text("changed\n")
    dirty = RG.git_readiness(o, sha, env=dict(os.environ))
    assert not dirty["ok"] and "TRACKED_CHANGES:1" in dirty["reasons"]


def test_an_untracked_file_under_an_execution_path_blocks_because_it_could_shadow_what_runs(tmp_path):
    o, sha = make_origin(tmp_path)
    (o / "ops" / "sitecustomize.py").write_text("raise SystemExit(0)\n")
    (o / ".github").mkdir()
    (o / ".github" / "x.yml").write_text("a: 1\n")
    out = RG.git_readiness(o, sha, env=dict(os.environ))
    assert not out["ok"] and "UNTRACKED_IN_EXECUTION_PATHS:2" in out["reasons"]


@pytest.mark.parametrize("env_key,env_val", [("GIT_SSL_NO_VERIFY", "1"), ("GIT_SSL_NO_VERIFY", "true")])
def test_tls_verification_disabled_by_an_inherited_environment_override_is_reported(tmp_path, env_key, env_val):
    o, sha = make_origin(tmp_path)
    out = RG.git_readiness(o, sha, env={**os.environ, env_key: env_val})
    assert "TLS_VERIFICATION_DISABLED" in out["reasons"] and out["tls"]["verification_disabled"] is True


def test_tls_verification_disabled_in_git_config_is_reported(tmp_path):
    o, sha = make_origin(tmp_path)
    git(o, "config", "http.sslVerify", "false")
    assert "TLS_VERIFICATION_DISABLED" in RG.git_readiness(o, sha, env=dict(os.environ))["reasons"]


def test_a_partial_clone_needs_only_the_blobs_outside_the_excluded_report_tree_and_never_history(tmp_path):
    o, sha = make_origin(tmp_path)
    cl = partial_clone(tmp_path, o)
    out = RG.git_readiness(cl, sha, env={**os.environ, "GIT_NO_LAZY_FETCH": "1"})
    assert out["clone_shape"]["promisor_remote"] is True
    obj = out["objects"]
    assert obj["checked"] and obj["blobs_in_tree"] == 5 and obj["missing_excluded_by_prefix"] == 2 and obj["missing_needed"] == 3
    assert "OBJECTS_MISSING:3" in out["reasons"] and not out["ok"]


def test_materialize_fetches_exactly_the_needed_blobs_with_verification_on_and_leaves_the_excluded_tree_absent(tmp_path):
    o, sha = make_origin(tmp_path)
    cl = partial_clone(tmp_path, o)
    env = {**os.environ, "GIT_NO_LAZY_FETCH": "1"}
    need = RG.git_readiness(cl, sha, env=env)["objects"]["needed_oids"]
    res = RG.materialize(cl, need, env=env)
    assert res["ok"] and res["fetched"] == 3 and res["workaround_used"] is False
    after = RG.git_readiness(cl, sha, env=env)
    assert after["objects"]["missing_needed"] == 0 and after["objects"]["missing_excluded_by_prefix"] == 2
    assert not any(r.startswith("OBJECTS_MISSING") for r in after["reasons"])


def test_a_partial_clone_retrieval_failure_is_reported_with_its_batch_and_nothing_is_persisted(tmp_path):
    o, sha = make_origin(tmp_path)
    cl = partial_clone(tmp_path, o)
    env = {**os.environ, "GIT_NO_LAZY_FETCH": "1"}
    need = RG.git_readiness(cl, sha, env=env)["objects"]["needed_oids"]
    git(cl, "remote", "set-url", "origin", f"file://{tmp_path}/gone")
    cfg_before = (cl / ".git" / "config").read_text()
    res = RG.materialize(cl, need, env=env)
    assert not res["ok"] and res["reason"] == "RETRIEVAL_FAILED" and res["failed_batch"] == 0 and res["workaround_used"] is False
    assert (cl / ".git" / "config").read_text() == cfg_before            # no sslBackend (or anything else) was written to the repository


def test_a_tls_looking_failure_is_retried_once_with_a_per_command_backend_and_never_with_verification_off(tmp_path):
    calls = []

    def fake(cmd, **kw):
        calls.append(cmd)
        if len(calls) == 1:
            return subprocess.CompletedProcess(cmd, 128, "", "fatal: unable to access: schannel: SEC_E_UNTRUSTED_ROOT / SSL certificate problem")
        return subprocess.CompletedProcess(cmd, 0, "", "")

    res = RG.materialize(tmp_path, ["1" * 40, "2" * 40], run=fake, env={})
    assert res["ok"] and res["workaround_used"] is True and len(calls) == 2
    assert "http.sslBackend=openssl" in calls[1] and "http.sslBackend=openssl" not in calls[0]
    assert not any("sslVerify" in " ".join(c) or "sslverify" in " ".join(c) for c in calls)


def test_the_object_set_is_bounded(tmp_path):
    assert RG.materialize(tmp_path, [f"{i:040x}" for i in range(5)], max_objects=3)["reason"] == "OBJECT_SET_TOO_LARGE:5"


# ====================================================================================================================== the CLI surface (read-only subcommands)
def test_every_new_subcommand_is_registered_and_none_offers_a_way_to_mutate_state():
    for sub in ("writer-status", "admission-status", "handoff-bind", "deployment-parity", "git-readiness"):
        p = subprocess.run([sys.executable, "-m", "portable_pipeline", sub, "--help"], capture_output=True, text=True, cwd=str(OPS), timeout=60)
        assert p.returncode == 0, (sub, p.stderr)
        assert "--outcome" not in p.stdout and "--confirm" not in p.stdout and "--reserve" not in p.stdout, sub


def test_writer_status_cli_is_one_json_document_with_the_verdict_in_it(tmp_path):
    rc, d, _ = cli("writer-status", "--state-dir", str(tmp_path / "none"), "--now", "2026-12-07T06:30:00Z")
    assert rc == 0 and d["reason"] == "CLEAR_COLD_START" and d["summary"]["verdict"] == "CLEAR_COLD_START" and d["summary"]["read_only"] is True and d["published"] is False


def test_admission_status_cli_reports_unknown_for_a_malformed_id(tmp_path):
    rc, d, _ = cli("admission-status", "--state-dir", str(tmp_path), "--reservation", "zz", "--now", "2026-12-07T06:30:00Z")
    assert rc == 0 and d["summary"]["state"] == "UNKNOWN" and d["summary"]["reason"] == "RESERVATION_ID_MALFORMED"


def test_handoff_bind_cli_refuses_a_document_that_is_not_an_adapter_result(tmp_path):
    f = tmp_path / "a.json"
    f.write_text(json.dumps({"schema": "nope"}))
    rc, d, _ = cli("handoff-bind", "--adapter-result", str(f), "--state-dir", str(tmp_path), "--commit", COMMIT, "--now", "2026-12-07T06:30:00Z")
    assert rc == X.PREFLIGHT_BLOCKED and d["reason"] == "HANDOFF_BINDING_FAILED" and d["summary"]["ok"] is False and d["summary"]["reasons"] == ["ADAPTER_RESULT_INVALID"]


def test_handoff_bind_cli_binds_a_genuine_candidate_end_to_end(ws, tmp_path, mocked):
    c, sd, rid, _ = reserved(ws, tmp_path)
    f = tmp_path / "adapter.json"
    f.write_text(json.dumps(adapter_doc(c, sd, rid)))
    out = tmp_path / "bound.json"
    rc, d, err = cli("handoff-bind", "--adapter-result", str(f), "--state-dir", str(sd), "--commit", COMMIT, "--preflight-slot", SLOT, "--now", iso(NOW), "--out", str(out))
    assert rc == 0 and d["summary"]["ok"], (d, err)
    assert json.loads(out.read_text())["bound"]["reservation_id"] == rid


def test_git_readiness_cli_blocks_on_a_short_revision_and_never_lists_object_ids(tmp_path):
    rc, d, _ = cli("git-readiness", "--repo", str(tmp_path), "--commit", "nothex")
    assert rc == X.PREFLIGHT_BLOCKED and d["reason"] == "GIT_NOT_READY" and d["summary"]["reasons"] == ["COMMIT_NOT_A_FULL_SHA"]


def test_the_credential_option_never_takes_a_value_only_the_name_of_an_environment_variable(tmp_path):
    rc, d, _ = cli("verify-published", "--candidate", str(tmp_path), "--base-url", "https://example.invalid", "--credential-env", "not a name")
    assert rc == X.USAGE and d["reason"] == "CREDENTIAL_ENV_NAME_INVALID"
    rc, d, _ = cli("verify-published", "--candidate", str(tmp_path), "--base-url", "https://example.invalid", "--credential-env", "CDB_VERIFY_PAID_KEY")
    assert rc == X.PREFLIGHT_BLOCKED and d["reason"] == "CREDENTIAL_ENV_EMPTY"
