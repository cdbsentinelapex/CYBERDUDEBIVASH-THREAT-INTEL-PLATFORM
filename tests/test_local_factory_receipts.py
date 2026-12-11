"""Fail-closed execution receipts: the adapter's receipt, the verifier (``local_factory.receipts``), the engine hook (``Step.receipt``) and the opt-in strict tick exit.

The defect class: an adapter invocation that exits 0 (or any accepted code) with no result document must never count as a production cycle. These tests drive the
real verifier, the real engine and (when PowerShell 7 is installed) the real adapter script; nothing here touches the network, a credential or production.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))
from local_factory import cli, receipts as RC, registry  # noqa: E402
from local_factory.procs import ProcResult  # noqa: E402
from tests.test_local_factory_engine import Runner, build, cmd, mkjob, ok, fail  # noqa: E402

ADAPTER = ROOT / "ops" / "portable_pipeline" / "windows" / "Invoke-CdbPipeline.ps1"
PWSH = os.environ.get("CDB_TEST_PWSH") or shutil.which("pwsh")
needs_pwsh = pytest.mark.skipif(not PWSH, reason="PowerShell 7 (pwsh) is required to execute the real adapter")
NOW = datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)
SHA = "ab" * 32


def z(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def write_receipt(path: Path, *, now=NOW, exit_code=10, reason="ADMITTED_NOT_PUBLISHED", state="FINISHED", run_id="20261211T100000Z", published=False,
                  candidate="ok", admission="ok", adapter_sha=SHA, started=None, result_published=False, tamper_result=False, exit_name=None):
    """A coherent receipt + result pair, with named defects."""
    path.parent.mkdir(parents=True, exist_ok=True)
    result = {"schema": "cdb_windows_adapter_result/1", "run_id": run_id, "mode": "Fresh", "published": result_published, "steps": [], "exit_code": exit_code,
              "exit_name": RC.EXIT_NAMES[exit_code], "reason": reason, "candidate": None}
    if candidate == "ok":
        result["candidate"] = {"path": str(path.parent / "cand"), "id": "c" * 32, "manifest_sha256": SHA, "slot": "20261211T1600IST", "expires_at": z(now + timedelta(minutes=30)),
                               "publishable": True, "mode": "fresh_baseline", "stage_evidence_sha256": SHA}
    elif candidate == "expired":
        result["candidate"] = {"path": "x", "id": "c" * 32, "manifest_sha256": SHA, "slot": "s", "expires_at": z(now - timedelta(minutes=1)), "publishable": True, "mode": "fresh_baseline"}
    elif candidate == "unpublishable":
        result["candidate"] = {"path": "x", "id": "c" * 32, "manifest_sha256": SHA, "slot": "s", "expires_at": z(now + timedelta(minutes=5)), "publishable": False, "mode": "fresh_baseline"}
    elif candidate == "badsha":
        result["candidate"] = {"path": "x", "id": "c" * 32, "manifest_sha256": "nothex", "slot": "s", "expires_at": z(now + timedelta(minutes=5)), "publishable": True, "mode": "fresh_baseline"}
    if admission == "ok":
        result["admission"] = {"decision": "ALLOW", "reservation": {"reservation_id": "r" * 32}, "evidence_path": "e.json", "evidence_sha256": SHA}
    elif admission == "nores":
        result["admission"] = {"decision": "ALLOW", "reservation": None, "evidence_path": "e.json", "evidence_sha256": SHA}
    text = json.dumps(result, indent=2)
    rpath = Path(str(path) + ".result.json")
    rpath.write_text(text + "\r\n", encoding="utf-8")
    rec = {"schema": RC.SCHEMA, "state": state, "run_id": run_id, "started_at": z(started or now), "published": published, "result_path": str(rpath),
           "adapter": {"script": "x.ps1", "sha256": adapter_sha, "ps_version": "7.4.6"}}
    if state == "FINISHED":
        rec.update({"finished_at": z(now), "exit_code": exit_code, "exit_name": exit_name or RC.EXIT_NAMES[exit_code], "reason": reason,
                    "result_sha256": hashlib.sha256((text + "x" if tamper_result else text).encode()).hexdigest()})
    path.write_text(json.dumps(rec), encoding="utf-8")
    return text


def verify(path, code=10, **kw):
    kw.setdefault("now", NOW)
    return RC.verify_adapter_receipt(path, code, **kw)


# ------------------------------------------------------------------------------------------------------------------ the verifier
def test_a_complete_admitted_receipt_verifies_and_exposes_the_hand_off_facts(tmp_path):
    text = write_receipt(tmp_path / "r.json")
    v = verify(tmp_path / "r.json", stdout_text=text)
    assert v.ok and v.code == "RECEIPT_OK"
    assert v.evidence["candidate"]["id"] == "c" * 32 and v.evidence["admission"]["reservation_id"] == "r" * 32


def test_exit_zero_is_only_ever_a_non_production_outcome(tmp_path):
    write_receipt(tmp_path / "plan.json", exit_code=0, reason="PLAN_ONLY", candidate=None, admission=None)
    v = verify(tmp_path / "plan.json", 0)
    assert v.ok and v.code == "RECEIPT_OK_NON_PRODUCTION"
    write_receipt(tmp_path / "odd.json", exit_code=0, reason="SOMETHING_ELSE", candidate=None, admission=None)
    assert verify(tmp_path / "odd.json", 0).code == "EXIT_ZERO_NOT_A_CYCLE"


def test_silent_exit_zero_without_a_receipt_or_a_document_is_never_a_cycle(tmp_path):
    assert verify(tmp_path / "absent.json", 0).code == "RECEIPT_MISSING"
    assert verify(tmp_path / "absent.json", None).code == "EXIT_CODE_UNKNOWN"
    assert verify(tmp_path / "absent.json", True).code == "EXIT_CODE_UNKNOWN"          # bool is not an exit code
    write_receipt(tmp_path / "r.json", exit_code=0, reason="PLAN_ONLY", candidate=None, admission=None)
    assert verify(tmp_path / "r.json", 0, stdout_text="").code == "STDOUT_EMPTY"
    assert verify(tmp_path / "r.json", 0, stdout_text="   \r\n").code == "STDOUT_EMPTY"
    assert verify(tmp_path / "r.json", 0, require_stdout=True).code == "STDOUT_EMPTY"


@pytest.mark.parametrize("body,code", [("not json", "RECEIPT_MALFORMED"), ('{"schema": "cdb_adapter_receipt/1", "state": "FINISHED", "state": "RUNNING"}', "RECEIPT_MALFORMED"),
                                       ('{"schema": "cdb_adapter_receipt/1", "exit_code": NaN}', "RECEIPT_MALFORMED"), ('{"schema": "other/1"}', "RECEIPT_SCHEMA"),
                                       ("[]", "RECEIPT_SCHEMA")])
def test_malformed_or_foreign_receipts_fail_closed(tmp_path, body, code):
    p = tmp_path / "r.json"
    p.write_text(body, encoding="utf-8")
    assert verify(p).code == code


def test_oversized_receipt_is_refused(tmp_path):
    p = tmp_path / "r.json"
    p.write_bytes(b" " * (RC.MAX_RECEIPT_BYTES + 1))
    assert verify(p).code == "RECEIPT_UNUSABLE"


def test_a_running_marker_means_the_adapter_never_reached_its_exit(tmp_path):
    write_receipt(tmp_path / "r.json", state="RUNNING")
    assert verify(tmp_path / "r.json", 0).code == "RECEIPT_INCOMPLETE"
    assert verify(tmp_path / "r.json", 10).code == "RECEIPT_INCOMPLETE"


def test_a_launcher_that_converts_the_exit_code_is_caught(tmp_path):
    text = write_receipt(tmp_path / "r.json")                       # the adapter recorded 10
    assert verify(tmp_path / "r.json", 0, stdout_text=text).code == "EXIT_CODE_MISMATCH"       # `pwsh -Command` style conversion / lost $LASTEXITCODE
    assert verify(tmp_path / "r.json", 1, stdout_text=text).code == "EXIT_CODE_MISMATCH"


def test_name_and_published_flag_must_agree(tmp_path):
    write_receipt(tmp_path / "a.json", exit_name="OK")
    assert verify(tmp_path / "a.json").code == "EXIT_NAME_MISMATCH"
    write_receipt(tmp_path / "b.json", published=True)
    assert verify(tmp_path / "b.json").code == "RECEIPT_PUBLISHED_FLAG"
    write_receipt(tmp_path / "c.json", result_published=True)
    assert verify(tmp_path / "c.json").code == "RESULT_DISAGREES"


def test_result_document_must_hash_to_the_receipt_and_to_captured_stdout(tmp_path):
    text = write_receipt(tmp_path / "r.json")
    assert verify(tmp_path / "r.json", stdout_text=text + "\r\n").ok               # line endings / trailing whitespace are not content
    assert verify(tmp_path / "r.json", stdout_text=text.replace("ALLOW", "DENY")).code == "STDOUT_MISMATCH"
    write_receipt(tmp_path / "t.json", tamper_result=True)
    assert verify(tmp_path / "t.json").code == "RESULT_HASH_MISMATCH"
    write_receipt(tmp_path / "m.json")
    Path(str(tmp_path / "m.json") + ".result.json").unlink()
    assert verify(tmp_path / "m.json").code == "RESULT_MISSING"


def test_stale_foreign_and_unpinned_adapters_are_refused(tmp_path):
    write_receipt(tmp_path / "r.json", started=NOW - timedelta(hours=1))
    assert verify(tmp_path / "r.json", not_before=NOW - timedelta(minutes=5)).code == "STALE_RECEIPT"
    assert verify(tmp_path / "r.json", not_before=NOW - timedelta(hours=2)).ok
    write_receipt(tmp_path / "f.json", started=NOW + timedelta(hours=1))
    assert verify(tmp_path / "f.json").code == "RECEIPT_TIME"
    write_receipt(tmp_path / "i.json")
    assert verify(tmp_path / "i.json", expected_run_id="other").code == "RUN_ID_MISMATCH"
    assert verify(tmp_path / "i.json", expected_adapter_sha256="cd" * 32).code == "ADAPTER_IDENTITY_MISMATCH"
    assert verify(tmp_path / "i.json", expected_adapter_sha256=SHA.upper()).ok


@pytest.mark.parametrize("kw,code", [({"candidate": None}, "CANDIDATE_MISSING"), ({"candidate": "expired"}, "CANDIDATE_EXPIRED"),
                                     ({"candidate": "unpublishable"}, "CANDIDATE_NOT_PUBLISHABLE"), ({"candidate": "badsha"}, "CANDIDATE_INCOMPLETE"),
                                     ({"admission": None}, "ADMISSION_INCOMPLETE"), ({"admission": "nores"}, "ADMISSION_INCOMPLETE"),
                                     ({"reason": "OBSERVATION_RECORDED_NOT_PUBLISHABLE"}, "REASON_NOT_PREPARED")])
def test_a_prepared_candidate_must_be_complete_publishable_unexpired_and_admitted(tmp_path, kw, code):
    write_receipt(tmp_path / "r.json", **kw)
    assert verify(tmp_path / "r.json").code == code


def test_hold_and_failure_exits_are_never_accepted_as_a_prepared_cycle(tmp_path):
    for code in (1, 3, 4, 5, 6, 7, 11, 12, 13):
        write_receipt(tmp_path / f"{code}.json", exit_code=code, reason="X", candidate=None, admission=None)
        assert verify(tmp_path / f"{code}.json", code).code == "EXIT_NOT_ACCEPTED"


def test_the_verifier_exit_names_equal_the_pipeline_contract():
    from portable_pipeline import exitcodes as X
    assert RC.EXIT_NAMES == dict(X.NAMES)


# ------------------------------------------------------------------------------------------------------------------ the engine hook
def receipt_step(**kw):
    return cmd("prepare", ok_exit_codes=[10], hold_exit_codes=[6, 7, 11, 12], receipt={"kind": "adapter/1", "accepted_exit_codes": [10]}, **kw)


def receipt_runner(clock, *, exit_code=10, write=True, tail="{...}", **rk):
    """A fake adapter: writes the receipt where the engine says (CDB_RECEIPT_PATH), prints a tail, exits."""
    seen = []

    def run(argv, timeout_s, cwd=None, env=None, **_):
        seen.append(env)
        if write and env and env.get("CDB_RECEIPT_PATH"):
            write_receipt(Path(env["CDB_RECEIPT_PATH"]), now=clock(), exit_code=exit_code, **rk)
        return ProcResult(exit_code, False, tail, 0.1)
    run.seen = seen
    return run


def one_step_job(**kw):
    return [mkjob("prep", steps=[receipt_step(**kw)])]


def test_engine_accepts_exit_10_only_with_a_verified_receipt(tmp_path):
    e = build(tmp_path, jobs=one_step_job())
    e.svc.run = receipt_runner(e.clock)
    res = e.run_job("prep")
    assert res.status == "SUCCESS" and "receipt RECEIPT_OK" in res.steps[0]["detail"]
    assert Path(e.svc.run.seen[0]["CDB_RECEIPT_PATH"]).is_file()
    assert "CDB_RECEIPT_PATH" in e.svc.run.seen[0] and str(e.data) in e.svc.run.seen[0]["CDB_RECEIPT_PATH"]


def test_engine_receipt_path_is_unique_per_attempt(tmp_path):
    e = build(tmp_path, jobs=one_step_job())
    e.svc.run = receipt_runner(e.clock)
    e.run_job("prep")
    e.clock.advance(hours=5)
    e.run_job("prep")
    paths = [s["CDB_RECEIPT_PATH"] for s in e.svc.run.seen]
    assert len(set(paths)) == 2


@pytest.mark.parametrize("kw,fragment", [({"write": False}, "RECEIPT_MISSING"), ({"tail": ""}, "STDOUT_EMPTY"), ({"state": "RUNNING"}, "RECEIPT_INCOMPLETE"),
                                         ({"candidate": "expired"}, "CANDIDATE_EXPIRED"), ({"tamper_result": True}, "RESULT_HASH_MISMATCH"),
                                         ({"published": True}, "RECEIPT_PUBLISHED_FLAG")])
def test_engine_holds_instead_of_succeeding_when_the_receipt_fails_closed(tmp_path, kw, fragment):
    e = build(tmp_path, jobs=one_step_job())
    e.svc.run = receipt_runner(e.clock, **kw)
    res = e.run_job("prep")
    assert res.status == "HOLD" and fragment in res.reason and "failed closed" in res.reason
    assert e.store.state("prep").parked, "a failed-closed receipt parks the job: no automatic retry of a possibly half-run cycle"
    assert e.store.state("prep").last_success_at is None


def test_engine_silent_exit_zero_is_a_failure_when_exit_zero_is_not_an_ok_code(tmp_path):
    e = build(tmp_path, jobs=one_step_job())
    e.svc.run = receipt_runner(e.clock, exit_code=0, write=False, tail="")
    res = e.run_job("prep")
    assert res.status == "FAILED" and "exit 0" in res.reason


def test_engine_a_hold_exit_code_is_still_a_hold_without_any_receipt(tmp_path):
    e = build(tmp_path, jobs=one_step_job())
    e.svc.run = receipt_runner(e.clock, exit_code=11, write=False)
    assert e.run_job("prep").status == "HOLD"


def test_steps_without_a_receipt_spec_are_unchanged(tmp_path):
    runner = Runner()
    e = build(tmp_path, run=runner)
    assert e.run_job("demo-job").status == "SUCCESS"
    assert "CDB_RECEIPT_PATH" not in runner.calls[0]["env"]


# ------------------------------------------------------------------------------------------------------------------ registry
def parse(step):
    job = mkjob("job-one", steps=[step])
    doc = {"schema": registry.SCHEMA, "jobs": [job], "settings": {"health_url": "https://example.test/h"}}
    return registry.parse_registry(doc, {"REPO": "r", "PYTHON": "p", "DATA": "d"})


def test_registry_receipt_spec_validation():
    spec = parse(receipt_step()).jobs[0].steps[0].receipt
    assert spec.accepted_exit_codes == (10,) and spec.require_candidate is True and spec.adapter_sha256 == ""
    bad = [{"kind": "other/1"}, {"kind": "adapter/1", "accepted_exit_codes": [0]}, {"kind": "adapter/1", "accepted_exit_codes": [11]},
           {"kind": "adapter/1", "accepted_exit_codes": []}, {"kind": "adapter/1", "adapter_sha256": "XYZ"}, {"kind": "adapter/1", "extra": 1},
           {"kind": "adapter/1", "require_candidate": "yes"}]
    for r in bad:
        with pytest.raises(registry.RegistryError):
            parse(cmd("prepare", ok_exit_codes=[10], receipt=r))
    with pytest.raises(registry.RegistryError):                                   # receipts belong to command steps
        parse({"id": "t", "kind": "scheduled_task", "task_name": "CDB-APEX-X-V1", "receipt": {"kind": "adapter/1"}})


def test_shipped_prepare_job_requires_the_receipt():
    jobs = {j["id"]: j for j in json.loads((ROOT / "config" / "factory" / "jobs.json").read_text(encoding="utf-8"))["jobs"]}
    step = jobs["intel-prepare-4h"]["steps"][0]
    assert step["receipt"] == {"kind": "adapter/1", "accepted_exit_codes": [10]} and step["ok_exit_codes"] == [10]
    assert not set(step["hold_exit_codes"]) & set(step["ok_exit_codes"])


# ------------------------------------------------------------------------------------------------------------------ tick exit propagation
def write_registry(tmp_path, code):
    doc = {"schema": registry.SCHEMA, "settings": {"health_url": "https://example.test/h"},
           "jobs": [mkjob("j1", steps=[{"id": "step-one", "kind": "command", "argv": ["${PYTHON}", "-c", f"raise SystemExit({code})"], "hold_exit_codes": [21], "retries": 0}])]}
    p = tmp_path / f"reg{code}.json"
    p.write_text(json.dumps(doc), encoding="utf-8")
    return p


def tick(tmp_path, code, strict):
    (tmp_path / "repo").mkdir(exist_ok=True)
    argv = ["--repo", str(tmp_path / "repo"), "--data", str(tmp_path / f"data{code}{strict}"), "--registry", str(write_registry(tmp_path, code)), "--python", sys.executable,
            "tick", "--lane", "cycle"] + (["--strict-exit"] if strict else [])
    return cli.main(argv)


def test_tick_exit_stays_zero_by_default_and_reports_failure_and_hold_only_when_strict(tmp_path):
    assert tick(tmp_path, 0, True) == 0
    assert tick(tmp_path, 3, False) == 0 and tick(tmp_path, 21, False) == 0         # default behaviour unchanged
    assert tick(tmp_path, 3, True) == cli.STRICT_FAILED == 20
    assert tick(tmp_path, 21, True) == cli.STRICT_HOLD == 21


# ------------------------------------------------------------------------------------------------------------------ the real adapter
def run_adapter(tmp_path, *extra, adapter=ADAPTER, repo=ROOT, work="work"):
    env = {**os.environ, "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1", "POWERSHELL_TELEMETRY_OPTOUT": "1"}
    env.pop("CDB_RECEIPT_PATH", None)
    return subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-File", str(adapter), "-Repo", str(repo), "-StateDir", str(tmp_path / "state"), "-WorkRoot",
                           str(tmp_path / work), "-PythonExe", sys.executable, *extra], capture_output=True, text=True, timeout=180, env=env)


def receipts_in(d):
    return sorted(Path(d).rglob("adapter-receipt.json"))


def test_adapter_source_writes_the_receipt_before_it_prints_and_traps_unhandled_errors():
    t = ADAPTER.read_text(encoding="utf-8")
    assert "cdb_adapter_receipt/1" in t and "[string]$ReceiptPath" in t and "CDB_RECEIPT_PATH" in t and "RECEIPT_WRITE_FAILED" in t
    assert t.index("Write-AtomicText $ReceiptPath ($Receipt | ConvertTo-Json -Depth 6)\n    } catch { Write-FallbackAndExit \"RECEIPT_WRITE_FAILED: $($_.Exception.Message)\" }\n    $json\n    exit $Code") > 0
    assert "\ntrap {" in t and "UNHANDLED_EXCEPTION" in t
    assert "Receipt.published" not in t and "published = $false" in t                  # the adapter can only ever record published=false


@needs_pwsh
def test_real_adapter_plan_only_leaves_a_receipt_that_verifies_against_captured_stdout(tmp_path):
    p = run_adapter(tmp_path, "-StagesHost", "Native", "-PlanOnly")
    assert p.returncode == 0 and p.stdout.strip().startswith("{")
    (rp,) = receipts_in(tmp_path / "work")
    v = RC.verify_adapter_receipt(rp, p.returncode, stdout_text=p.stdout, expected_adapter_sha256=hashlib.sha256(ADAPTER.read_bytes()).hexdigest())
    assert v.ok and v.code == "RECEIPT_OK_NON_PRODUCTION", v.as_dict()
    assert RC.verify_adapter_receipt(rp, p.returncode, stdout_text="").code == "STDOUT_EMPTY"
    assert RC.verify_adapter_receipt(rp, 10, stdout_text=p.stdout).code == "EXIT_CODE_MISMATCH"
    assert json.loads(rp.read_text(encoding="utf-8"))["invocation"]["plan_only"] is True


@needs_pwsh
def test_real_adapter_honours_the_engine_chosen_receipt_path(tmp_path, monkeypatch):
    target = tmp_path / "engine" / "r.receipt.json"
    monkeypatch.setenv("CDB_RECEIPT_PATH", str(target))
    env = {**os.environ, "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1", "POWERSHELL_TELEMETRY_OPTOUT": "1"}
    p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-File", str(ADAPTER), "-Repo", str(ROOT), "-StateDir", str(tmp_path / "s"), "-WorkRoot", str(tmp_path / "w"),
                        "-PythonExe", sys.executable, "-StagesHost", "Native", "-PlanOnly"], capture_output=True, text=True, timeout=180, env=env)
    assert p.returncode == 0 and target.is_file()
    assert RC.verify_adapter_receipt(target, 0, stdout_text=p.stdout).ok


@needs_pwsh
def test_real_adapter_records_usage_failures_with_a_finished_receipt(tmp_path):
    empty = tmp_path / "emptyrepo"
    empty.mkdir()
    p = run_adapter(tmp_path, repo=empty)
    assert p.returncode == 2
    (rp,) = receipts_in(tmp_path / "work")
    doc = json.loads(rp.read_text(encoding="utf-8"))
    assert doc["state"] == "FINISHED" and doc["exit_code"] == 2 and doc["exit_name"] == "USAGE"
    assert RC.verify_adapter_receipt(rp, 2, stdout_text=p.stdout).code == "EXIT_NOT_ACCEPTED"          # a failure is recorded, and is not a prepared cycle


@needs_pwsh
def test_real_adapter_refuses_to_run_without_a_writable_receipt_location(tmp_path):
    blocker = tmp_path / "afile"
    blocker.write_text("x", encoding="utf-8")
    p = run_adapter(tmp_path, "-PlanOnly", work="afile")
    assert p.returncode == 1
    doc = json.loads(p.stdout)
    assert doc["exit_code"] == 1 and doc["reason"].startswith("RECEIPT_WRITE_FAILED") and doc["published"] is False
    assert receipts_in(tmp_path) == []


@needs_pwsh
def test_real_adapter_turns_an_unhandled_exception_into_a_recorded_exit_1(tmp_path):
    text = ADAPTER.read_text(encoding="utf-8")
    marker = "if ($PlanOnly) { Write-Result $ExitCodes.OK 'PLAN_ONLY' }"
    assert marker in text
    boom = tmp_path / "boom"
    boom.mkdir()
    script = boom / "Invoke-CdbPipeline.ps1"
    script.write_text(text.replace(marker, "throw 'injected failure'", 1), encoding="utf-8")
    p = run_adapter(tmp_path, "-PlanOnly", adapter=script)
    assert p.returncode == 1, p.stderr
    (rp,) = receipts_in(tmp_path / "work")
    doc = json.loads(rp.read_text(encoding="utf-8"))
    assert doc["state"] == "FINISHED" and doc["exit_code"] == 1 and doc["reason"].startswith("UNHANDLED_EXCEPTION")
    assert RC.verify_adapter_receipt(rp, 1, stdout_text=p.stdout).code == "EXIT_NOT_ACCEPTED"


# ------------------------------------------------------------------------------------------------------------------ portable CLI wrapper (for scripts that call the adapter)
def test_cli_verify_receipt_is_the_fail_closed_gate_for_callers_of_the_adapter(tmp_path, capsys):
    from portable_pipeline import cli as pcli
    text = write_receipt(tmp_path / "r.json", now=datetime.now(timezone.utc))
    out = tmp_path / "stdout.txt"
    out.write_text(text, encoding="utf-8")
    assert pcli.main(["verify-receipt", "--receipt", str(tmp_path / "r.json"), "--exit-code", "10", "--stdout-file", str(out)]) == 0
    assert json.loads(capsys.readouterr().out)["reason"] == "RECEIPT_OK"
    out.write_text("", encoding="utf-8")                                                    # exit with no document
    assert pcli.main(["verify-receipt", "--receipt", str(tmp_path / "r.json"), "--exit-code", "10", "--stdout-file", str(out)]) == 7
    assert json.loads(capsys.readouterr().out)["reason"] == "STDOUT_EMPTY"
    assert pcli.main(["verify-receipt", "--receipt", str(tmp_path / "r.json"), "--exit-code", "0"]) == 7             # converted exit code
    assert json.loads(capsys.readouterr().out)["reason"] == "EXIT_CODE_MISMATCH"
    assert pcli.main(["verify-receipt", "--receipt", str(tmp_path / "missing.json"), "--exit-code", "0"]) == 7
    assert json.loads(capsys.readouterr().out)["reason"] == "RECEIPT_MISSING"
