"""Process lifecycle of the local factory: bounded PowerShell calls, one writer per tick lane, tick receipts, and the read-only process inventory.

Defect class (P0 additional defect): ~95 PowerShell processes accumulated on the host at ~5-minute starts. These tests pin the repository-side controls
(a hung PowerShell call is stopped at its deadline together with its children; a second tick of a lane cannot run; every tick leaves a structured
receipt, including the ones that never finish) and the inventory that attributes processes WITHOUT terminating any. Nothing here touches the network,
a credential, production, or any process the test did not start.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import stat
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "ops"))
from local_factory import cli, lifecycle, proclife, winsched  # noqa: E402
from local_factory.procs import ProcResult, run_argv  # noqa: E402
from local_factory.winsched import PowerShellError, TaskControl  # noqa: E402
from tests.test_local_factory_engine import Clock, FakeTasks, Runner, build, mkjob, ok  # noqa: E402

PWSH = os.environ.get("CDB_TEST_PWSH") or shutil.which("pwsh")
needs_pwsh = pytest.mark.skipif(not PWSH, reason="PowerShell 7 (pwsh) is required")
posix_only = pytest.mark.skipif(os.name == "nt", reason="uses a POSIX shebang shim as the fake PowerShell")
NOW = datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)
COLLECTOR = ROOT / "ops" / "local_factory" / "windows" / "Get-CdbProcessInventory.ps1"


# ---------------------------------------------------------------------------------- bounded PowerShell calls
class RecordingRunner:
    def __init__(self, result):
        self.result, self.calls = result, []

    def __call__(self, argv, timeout_s, cwd=None, env=None, tail_bytes=None, **kw):
        self.calls.append({"argv": list(argv), "timeout_s": timeout_s, "env": env, "tail_bytes": tail_bytes})
        return self.result


def _wrapped(body: str) -> str:
    return f"junk before\n{winsched._BEGIN}\n{body}\n{winsched._END}\nnoise after"


def test_a_powershell_call_is_bounded_never_interactive_and_carries_the_task_name_in_the_environment_only():
    runner = RecordingRunner(ProcResult(0, False, _wrapped('{"ok":1}'), 0.1, "", "job-object"))
    out = winsched.default_ps("Get-Date", "CDB-APEX-GUARDIAN-V1", runner=runner, exe="pwsh", timeout_s=900)
    call = runner.calls[0]
    assert out == '{"ok":1}'
    assert call["timeout_s"] == winsched.PS_TIMEOUT_S == 60.0                    # a caller can ask for less, never more than the cap
    argv = call["argv"]
    assert argv[0] == "pwsh" and {"-NoLogo", "-NoProfile", "-NonInteractive"} <= set(argv) and argv[-2] == "-Command"
    assert "-NoExit" not in argv and "CDB-APEX-GUARDIAN-V1" not in " ".join(argv)    # the name cannot inject script text
    assert call["env"]["CDB_TASK"] == "CDB-APEX-GUARDIAN-V1" and "GH_TOKEN" not in call["env"]
    assert call["tail_bytes"] == winsched.PS_TAIL_BYTES
    assert winsched.PS_MARKER in argv[-1] and argv[-1].index(winsched.PS_MARKER) < argv[-1].index("Get-Date")   # attributable in a host inventory


def test_a_lower_timeout_is_honoured():
    runner = RecordingRunner(ProcResult(0, False, _wrapped(""), 0.1))
    winsched.default_ps("x", "", runner=runner, exe="pwsh", timeout_s=7)
    assert runner.calls[0]["timeout_s"] == 7


@pytest.mark.parametrize("result,code", [
    (ProcResult(None, True, "partial", 60.0, "", "job-object"), "TIMEOUT"),
    (ProcResult(None, False, "", 0.0, "cannot start: no such file"), "START_FAILED"),
    (ProcResult(1, False, "Get-ScheduledTask : Access is denied", 0.2), "NONZERO_EXIT"),
    (ProcResult(0, False, "Write-Output ate everything", 0.2), "NO_RESULT"),
    (ProcResult(0, False, f"{winsched._BEGIN}\n{{", 0.2), "NO_RESULT"),            # truncated before the end marker
])
def test_every_failure_is_structured_and_still_a_runtime_error(result, code):
    with pytest.raises(PowerShellError) as ei:
        winsched.default_ps("x", "", runner=RecordingRunner(result), exe="pwsh")
    assert ei.value.code == code and code in winsched.PS_FAILURE_CODES and isinstance(ei.value, RuntimeError) and str(ei.value).startswith(code)


def test_a_missing_powershell_is_a_structured_failure(monkeypatch):
    monkeypatch.setattr(winsched.shutil, "which", lambda name: None)
    with pytest.raises(PowerShellError) as ei:
        winsched.default_ps("x", "")
    assert ei.value.code == "NO_POWERSHELL"


def test_host_noise_around_the_result_cannot_corrupt_it():
    noisy = "WARNING: module autoload\n" + _wrapped('[{"Name":"CDB-APEX-X"}]') + "\nVERBOSE: done"
    out = winsched.default_ps("x", "", runner=RecordingRunner(ProcResult(0, False, noisy, 0.1)), exe="pwsh")
    assert json.loads(out) == [{"Name": "CDB-APEX-X"}]


def test_a_task_control_failure_is_reported_not_raised_and_names_the_code():
    def ps(script, task):
        raise PowerShellError("TIMEOUT", "PowerShell exceeded 60s")
    out = TaskControl(ps=ps).run_and_wait("CDB-APEX-NVD-INGEST-V1", 600, Clock(), lambda s: None)
    assert not out.ok and "TIMEOUT" in out.error and out.timed_out is False


def _fake_powershell(tmp_path: Path, body: str) -> str:
    shim = tmp_path / "fake-pwsh"
    shim.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    shim.chmod(shim.stat().st_mode | stat.S_IXUSR)
    return str(shim)


@posix_only
def test_a_hung_call_is_stopped_at_its_deadline_together_with_the_child_it_started(tmp_path):
    pidfile = tmp_path / "grandchild.pid"
    exe = _fake_powershell(tmp_path, (
        "import subprocess, sys, time\n"
        f"c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(120)'])\n"
        f"open({str(pidfile)!r}, 'w').write(str(c.pid))\n"
        "time.sleep(120)\n"))
    started = time.monotonic()
    with pytest.raises(PowerShellError) as ei:
        winsched.default_ps("x", "", exe=exe, timeout_s=2)
    assert ei.value.code == "TIMEOUT" and time.monotonic() - started < 30
    pid = int(pidfile.read_text())
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.2)
    else:
        os.kill(pid, 9)                                                         # clean up our own sleeper before failing
        pytest.fail("the child of a timed-out PowerShell call outlived the call")


@posix_only
def test_a_normal_call_through_the_real_runner_returns_the_delimited_result(tmp_path):
    exe = _fake_powershell(tmp_path, f"print('boot noise')\nprint({winsched._BEGIN!r})\nprint('{{\"State\":\"Ready\"}}')\nprint({winsched._END!r})\n")
    assert json.loads(winsched.default_ps("x", "CDB-APEX-X", exe=exe, timeout_s=20)) == {"State": "Ready"}


@needs_pwsh
def test_the_wrapped_script_runs_under_real_powershell_and_a_hung_script_is_killed(tmp_path):
    pwsh = PWSH
    env_ok = {"DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1", "POWERSHELL_TELEMETRY_OPTOUT": "1"}
    for k, v in env_ok.items():
        os.environ.setdefault(k, v)
    assert json.loads(winsched.default_ps("[pscustomobject]@{Name=$env:CDB_TASK} | ConvertTo-Json -Compress", "CDB-APEX-Z", exe=pwsh, timeout_s=50)) == {"Name": "CDB-APEX-Z"}
    started = time.monotonic()
    with pytest.raises(PowerShellError) as ei:
        winsched.default_ps("Start-Sleep -Seconds 120", "", exe=pwsh, timeout_s=4)
    assert ei.value.code == "TIMEOUT" and time.monotonic() - started < 40
    with pytest.raises(PowerShellError) as ei2:                                  # a terminating error inside the script is a non-zero exit, never a result
        winsched.default_ps("$ErrorActionPreference='Stop'; throw 'boom'", "", exe=pwsh, timeout_s=50)
    assert ei2.value.code == "NONZERO_EXIT"


def test_task_polling_backs_off_so_a_long_wait_is_a_few_dozen_launches_not_hundreds():
    assert [TaskControl.poll_interval(5, e) for e in (0, 59, 60, 299, 300, 900)] == [5, 5, 15, 15, 30, 30]
    clock, calls = Clock(), {"info": 0}

    def ps(script, task):
        if "Start-ScheduledTask" in script:
            return ""
        calls["info"] += 1
        return json.dumps({"Name": task, "State": "Running", "Enabled": True, "LastRun": None, "LastResult": 267009, "NextRun": None, "Missed": 0})
    out = TaskControl(ps=ps).run_and_wait("CDB-APEX-NVD-INGEST-V1", 900, clock, clock.sleep)
    assert out.timed_out and calls["info"] <= 12 + 16 + 21 + 2                   # 5 s x12, 15 s x16, 30 s x ~21 (was 180 launches at a fixed 5 s)


def test_the_internal_scripts_keep_failing_closed_and_never_start_stop_or_edit_a_task_other_than_the_one_named():
    assert winsched._INFO.count("$ErrorActionPreference='Stop'") == 1 and "$ErrorActionPreference='Stop'" in winsched._START
    for banned in ("Stop-ScheduledTask", "Disable-ScheduledTask", "Unregister-ScheduledTask", "Set-ScheduledTask", "Register-ScheduledTask", "Stop-Process", "taskkill"):
        assert banned not in winsched._INFO + winsched._START + winsched._LIST, banned


@needs_pwsh
def test_every_internal_script_parses_under_real_powershell():
    for name in ("_INFO", "_START", "_LIST"):
        script = winsched._wrap(getattr(winsched, name))
        p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command",
                            "$e=$null;$t=$null;[void][System.Management.Automation.Language.Parser]::ParseInput($env:SCRIPT_UNDER_TEST,[ref]$t,[ref]$e);$e.Count"],
                           env={**os.environ, "SCRIPT_UNDER_TEST": script, "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1"}, capture_output=True, text=True, timeout=120)
        assert p.returncode == 0 and p.stdout.strip() == "0", (name, p.stdout, p.stderr)


# ---------------------------------------------------------------------------------- tick lane: one writer + structured receipt
def _tick_report(*statuses):
    return {"lane": "fast", "jobs": [{"job": f"j{i}", "due": True, "why": "x", "result": {"status": s, "reason": "r"}} for i, s in enumerate(statuses)]}


class FakeEngine:
    def __init__(self, report=None, boom=None, on_tick=None):
        self.report, self.boom, self.on_tick, self.journal_lines, self.ticks = report or _tick_report("SUCCESS"), boom, on_tick, [], 0

    def tick(self, lane):
        self.ticks += 1
        if self.on_tick:
            self.on_tick()
        if self.boom:
            raise self.boom
        return self.report

    def journal(self, event, fields):
        self.journal_lines.append((event, fields))


def test_a_second_tick_of_the_same_lane_returns_immediately_and_runs_nothing(tmp_path, capsys):
    with lifecycle.TickGuard(tmp_path, "fast") as first:
        assert not first.locked
        eng = FakeEngine()
        assert cli.run_tick(eng, tmp_path, "fast", False, False) == 0
        assert eng.ticks == 0 and eng.journal_lines == [("tick_overlap_skipped", {"lane": "fast"})]
        assert json.loads(capsys.readouterr().out) == {"lane": "fast", "skipped": "TICK_LOCKED", "reason": "another tick of this lane is running", "jobs": []}
        other = FakeEngine()                                                    # the OTHER lane is independent: a long cycle never starves the watchdog
        assert cli.run_tick(other, tmp_path, "cycle", False, False) == 0 and other.ticks == 1
    again = FakeEngine()
    assert cli.run_tick(again, tmp_path, "fast", False, False) == 0 and again.ticks == 1       # the lock is released at the end


def test_a_receipt_exists_while_the_tick_runs_and_is_finished_with_the_job_outcomes(tmp_path):
    seen = {}

    def during():
        seen["receipt"] = lifecycle.read_receipt(tmp_path, "cycle")
    eng = FakeEngine(report=_tick_report("SUCCESS", "FAILED"), on_tick=during)
    assert cli.run_tick(eng, tmp_path, "cycle", False, False) == 0
    assert seen["receipt"]["state"] == "RUNNING" and seen["receipt"]["pid"] == os.getpid() and seen["receipt"]["finished_at"] is None
    done = lifecycle.read_receipt(tmp_path, "cycle")
    assert done["schema"] == "cdb_tick_receipt/1" and done["state"] == "FINISHED" and done["exit_code"] == 0 and done["exit_name"] == "OK"
    assert [j["status"] for j in done["jobs"]] == ["SUCCESS", "FAILED"] and done["duration_s"] >= 0 and done["previous_unfinished"] is None


def test_a_tick_that_never_finished_is_reported_by_the_next_tick(tmp_path):
    path = lifecycle.receipt_path(tmp_path, "fast")
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps({"schema": "cdb_tick_receipt/1", "lane": "fast", "state": "RUNNING", "pid": 424242, "host": "h", "started_at": "2026-12-11T08:00:00Z"}))
    eng = FakeEngine()
    assert cli.run_tick(eng, tmp_path, "fast", False, False) == 0
    assert eng.journal_lines == [("tick_previous_unfinished", {"lane": "fast", "pid": 424242, "started_at": "2026-12-11T08:00:00Z", "host": "h"})]
    assert lifecycle.read_receipt(tmp_path, "fast")["previous_unfinished"]["pid"] == 424242
    assert lifecycle.read_receipt(tmp_path, "fast")["state"] == "FINISHED"      # healed: the next tick starts clean


def test_a_crashing_tick_leaves_a_finished_failure_receipt_releases_the_lane_and_still_raises(tmp_path):
    with pytest.raises(RuntimeError, match="registry exploded"):
        cli.run_tick(FakeEngine(boom=RuntimeError("registry exploded")), tmp_path, "fast", False, False)
    r = lifecycle.read_receipt(tmp_path, "fast")
    assert r["state"] == "FINISHED" and r["exit_code"] == 1 and r["exit_name"] == "FACTORY_ERROR" and "registry exploded" in r["error"]
    with lifecycle.TickGuard(tmp_path, "fast") as g:
        assert not g.locked


def test_strict_exit_codes_and_names_are_recorded_in_the_receipt(tmp_path):
    assert cli.run_tick(FakeEngine(report=_tick_report("SUCCESS", "HOLD", "FAILED")), tmp_path, "fast", False, True) == cli.STRICT_HOLD == 21
    assert lifecycle.read_receipt(tmp_path, "fast")["exit_name"] == "STRICT_HOLD"
    assert cli.run_tick(FakeEngine(report=_tick_report("TIMEOUT")), tmp_path, "fast", False, True) == cli.STRICT_FAILED == 20
    assert cli.run_tick(FakeEngine(report=_tick_report("FAILED")), tmp_path, "fast", False, False) == 0     # default: a failing job is state, not a tick failure


def test_a_dry_run_executes_nothing_and_leaves_no_lock_or_receipt(tmp_path):
    eng = FakeEngine()
    assert cli.run_tick(eng, tmp_path, "fast", True, False) == 0 and eng.ticks == 1
    assert not lifecycle.receipt_path(tmp_path, "fast").exists()


def test_a_real_engine_tick_through_the_cli_wrapper_is_unchanged_and_receipted(tmp_path, capsys):
    e = build(tmp_path, jobs=[mkjob(lane="fast", steps=[{"id": "s1", "kind": "command", "argv": ["${PYTHON}", "work.py"]}])], run=Runner(ok()))
    assert cli.run_tick(e, e.data, "fast", False, False) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["jobs"][0]["result"]["status"] == "SUCCESS" and "skipped" not in out
    assert lifecycle.read_receipt(e.data, "fast")["jobs"][0] == {"job": "demo-job", "due": True, "status": "SUCCESS", "reason": ""}


def test_status_exposes_both_lanes_receipts(tmp_path):
    lifecycle._write_atomic(lifecycle.receipt_path(tmp_path, "fast"), {"schema": "cdb_tick_receipt/1", "lane": "fast", "state": "FINISHED"})
    assert lifecycle.read_receipt(tmp_path, "fast")["state"] == "FINISHED" and lifecycle.read_receipt(tmp_path, "cycle") is None
    (lifecycle.receipt_path(tmp_path, "cycle")).parent.mkdir(parents=True, exist_ok=True)
    lifecycle.receipt_path(tmp_path, "cycle").write_text("{not json")
    assert lifecycle.read_receipt(tmp_path, "cycle") is None                      # unreadable = no receipt, never a crash


def test_the_shipped_task_registration_keeps_single_instance_and_bounded_lifetimes():
    ps = (ROOT / "ops" / "local_factory" / "windows" / "Register-CdbFactoryTasks.ps1").read_text(encoding="utf-8")
    assert "-MultipleInstances IgnoreNew" in ps and "-ExecutionTimeLimit (New-TimeSpan -Minutes $l.LimitMin)" in ps
    for lane, limit in (("fast", 20), ("cycle", 360)):
        assert re.search(rf"Lane = '{lane}';.*LimitMin = {limit} ", ps), lane
    assert "-NoExit" not in ps and "Parallel" not in ps and "-Execute $PythonExe" in ps         # python runs directly: the tick itself spawns no PowerShell
    jobs = json.loads((ROOT / "config" / "factory" / "jobs.json").read_text(encoding="utf-8"))["jobs"]
    cycle_s = max(j["timeout_s"] for j in jobs if j["lane"] == "cycle") if jobs else 0
    assert cycle_s <= 360 * 60                                                   # no cycle job can outlive its task's ExecutionTimeLimit
    assert sum(j["timeout_s"] for j in jobs if j["lane"] == "fast" and j["enabled"]) <= 20 * 60


# ---------------------------------------------------------------------------------- read-only inventory
def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _proc(pid, ppid, name, started, cmd):
    return {"pid": pid, "ppid": ppid, "name": name, "created": _iso(started) if started else None, "cmd": cmd}


GUARD_TASK = {"name": "CDB-APEX-GUARDIAN-V1", "state": "Ready", "enabled": True,
              "settings": {"multiple_instances": "IgnoreNew", "execution_time_limit": "PT20M", "restart_count": 3},
              "actions": [{"execute": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
                           "arguments": "-NoProfile -NonInteractive -File C:\\CDB\\ops\\Invoke-GuardianCheck.ps1"}]}


def _snapshot():
    procs = [
        _proc(4, 0, "System", NOW - timedelta(days=3), None),
        _proc(700, 4, "svchost.exe", NOW - timedelta(days=3), "svchost.exe -k netsvcs -s Schedule"),
        _proc(100, 700, "python.exe", NOW - timedelta(hours=1), "python.exe -I -B C:\\repo\\ops\\local_factory\\cli.py tick --lane cycle"),
        _proc(101, 100, "pwsh.exe", NOW - timedelta(hours=1), "pwsh -NoProfile -Command # cdb-factory-owned winsched\nGet-ScheduledTask"),
        _proc(200, 700, "pwsh.exe", NOW - timedelta(hours=3), "pwsh -File C:\\CDB\\Invoke-CdbPipeline.ps1 -StopAfter Candidate"),
        _proc(201, 200, "pwsh.exe", NOW - timedelta(hours=2), "pwsh -NoProfile -Command Get-Date"),                    # child of the generation
        _proc(210, 9999, "pwsh.exe", NOW - timedelta(hours=40), "pwsh -File C:\\CDB\\Invoke-CdbPipeline.ps1 -Resume"),    # old, parent gone, STILL protected
        _proc(300, 400, "powershell.exe", NOW - timedelta(hours=30), "powershell -NoProfile -File C:\\CDB\\ops\\Invoke-GuardianCheck.ps1 -Run 1"),  # pid 400 reused later
        _proc(400, 700, "notepad.exe", NOW - timedelta(hours=5), "notepad.exe"),
        _proc(500, 700, "powershell.exe", NOW - timedelta(hours=3), "powershell -NoProfile -File C:\\CDB\\ops\\Invoke-GuardianCheck.ps1 -Run live"),      # live parent, past limit
        _proc(600, 8888, "powershell.exe", NOW - timedelta(minutes=10), "powershell -File C:\\CDB\\ops\\Invoke-GuardianCheck.ps1 -Run young"),
        _proc(610, 8888, "pwsh.exe", NOW - timedelta(hours=8), "pwsh -Command whatever-nobody-recognises"),
        _proc(620, 8888, "pwsh.exe", NOW - timedelta(hours=9), None),
    ]
    for i in range(50):                                                          # 50 orphans at 5-minute starts, as on the host
        procs.append(_proc(1000 + i, 7777, "powershell.exe", NOW - timedelta(hours=20) + timedelta(minutes=5 * i),
                           f"powershell -NoProfile -File C:\\CDB\\ops\\Invoke-GuardianCheck.ps1 -Stamp 2026-12-10T{i % 24:02d}:00:{i % 60:02d}Z"))
    return {"schema": proclife.SCHEMA_RAW, "collected_at": _iso(NOW), "host": "h", "processes": procs, "tasks": [GUARD_TASK]}


def _by_pid(doc):
    return {r["pid"]: r for r in doc["shells"]}


def test_classification_protects_the_active_generation_and_proves_orphans_from_the_parent_chain():
    doc = proclife.classify(_snapshot(), NOW)
    rows = _by_pid(doc)
    assert doc["inventory_only"] is True and doc["totals"]["powershell"] == len(doc["shells"])
    assert rows[101]["classification"] == "PROTECTED_ACTIVE_GENERATION" and "factory:winsched" in rows[101]["owners"]
    for pid in (200, 201, 210):                                                  # the generation, its child, and an old orphaned generation process
        assert rows[pid]["classification"] == "PROTECTED_ACTIVE_GENERATION", pid
    assert rows[300]["classification"] == "ORPHAN_CANDIDATE" and rows[300]["parent"] is None            # pid 400 is a younger process: pid reuse is not a live parent
    assert rows[500]["classification"] == "TASK_INSTANCE_PAST_LIMIT" and rows[500]["parent"]["name"] == "svchost.exe"
    assert rows[600]["classification"] == "YOUNG"
    assert rows[610]["classification"] == "ORPHAN_UNATTRIBUTED" and rows[620]["classification"] == "ORPHAN_UNATTRIBUTED"
    assert any("COMMAND_LINE_UNAVAILABLE" in x for x in rows[620]["reasons"])
    assert all(rows[1000 + i]["classification"] == "ORPHAN_CANDIDATE" and "task:CDB-APEX-GUARDIAN-V1" in rows[1000 + i]["owners"] for i in range(50))


def test_a_protected_process_can_never_be_an_orphan_candidate():
    doc = proclife.classify(_snapshot(), NOW)
    assert set(doc["protected_pids"]) >= {101, 200, 201, 210}
    assert not set(doc["protected_pids"]) & set(doc["orphan_candidate_pids"])
    assert 210 not in doc["orphan_candidate_pids"] and 200 not in doc["orphan_candidate_pids"]
    far = proclife.classify(_snapshot(), NOW + timedelta(days=30))              # age cannot demote protection
    assert {101, 200, 201, 210} <= set(far["protected_pids"])


def test_start_cadence_is_recovered_per_command_line_fingerprint():
    doc = proclife.classify(_snapshot(), NOW)
    top = doc["cadence"][0]
    assert top["count"] >= 50 and top["dominant_gap_s"] == 300 and top["median_gap_s"] == 300
    assert doc["by_start_day_utc"] and sum(doc["by_start_day_utc"].values()) == len(doc["shells"])
    assert doc["by_owner"]["task:CDB-APEX-GUARDIAN-V1"] >= 50


def test_the_report_carries_the_recommendation_and_never_a_kill_instruction():
    doc = proclife.classify(_snapshot(), NOW)
    assert doc["recommendation"].startswith("INVENTORY ONLY") and "owner approval" in doc["recommendation"] and "R14" in doc["recommendation"]
    text = json.dumps(doc)
    assert "taskkill" not in text.lower() and "stop-process" not in text.lower()


def test_secrets_in_command_lines_are_redacted_in_the_report():
    snap = _snapshot()
    snap["processes"].append(_proc(777, 8888, "pwsh.exe", NOW - timedelta(hours=5), "pwsh -Command Invoke-X -Token ghp_" + "a" * 30 + " password=hunter2hunter2"))
    row = _by_pid(proclife.classify(snap, NOW))[777]
    assert "hunter2" not in row["cmd"] and "ghp_" not in row["cmd"]


def test_task_policy_findings_explain_how_processes_accumulate():
    def task(**kw):
        base = {"name": "CDB-APEX-T", "settings": {"multiple_instances": "IgnoreNew", "execution_time_limit": "PT20M"},
                "actions": [{"execute": "powershell.exe", "arguments": "-NoProfile -NonInteractive -File x.ps1"}]}
        base["settings"] = {**base["settings"], **kw.pop("settings", {})}
        base.update(kw)
        return base
    codes = lambda t: {f["code"] for f in proclife.task_findings([t])}           # noqa: E731
    assert codes(task()) == set()
    assert "OVERLAP_POLICY" in codes(task(settings={"multiple_instances": "Parallel"}))
    assert {f["severity"] for f in proclife.task_findings([task(settings={"multiple_instances": "Parallel"})])} == {"HIGH"}
    assert "NO_TIME_LIMIT" in codes(task(settings={"execution_time_limit": "PT0S"}))
    assert "EXCESSIVE_TIME_LIMIT" in codes(task(settings={"execution_time_limit": "P3D"}))
    assert "SHELL_NOEXIT" in codes(task(actions=[{"execute": "pwsh.exe", "arguments": "-NoExit -File x.ps1"}]))
    assert "SHELL_NO_SCRIPT" in codes(task(actions=[{"execute": "pwsh.exe", "arguments": "-NoProfile"}]))
    assert codes(task(actions=[{"execute": "C:\\Python\\python.exe", "arguments": "-I -B cli.py tick --lane fast"}])) == set()   # how the factory tasks are registered


def test_iso_durations_and_fingerprints():
    assert [proclife.parse_duration_s(x) for x in ("PT20M", "PT6H", "P3D", "PT0S", "PT1H30M", "", None, "junk")] == [1200, 21600, 259200, 0, 5400, None, None, None]
    a = proclife.fingerprint("pwsh -File x.ps1 -Stamp 2026-12-10T05:00:00Z -Id 123456 guid 3f2b8c1e-aaaa-bbbb-cccc-0123456789ab")
    b = proclife.fingerprint("pwsh -File x.ps1 -Stamp 2026-12-11T09:30:12Z -Id 987654 guid 11111111-2222-3333-4444-555555555555")
    assert a == b and proclife.fingerprint(None) == "(no command line)"


def test_collector_output_is_validated_before_use():
    raw = json.dumps(_snapshot())
    assert proclife.parse_collector_output("banner\n" + raw)["host"] == "h"
    for bad in ("", "no json here", json.dumps({"schema": "other/1", "processes": []}), json.dumps({"schema": proclife.SCHEMA_RAW, "processes": "x"})):
        with pytest.raises(ValueError):
            proclife.parse_collector_output(bad)


def test_proc_inventory_command_reads_a_snapshot_and_exits_zero(tmp_path, capsys):
    snap = tmp_path / "raw.json"
    snap.write_text(json.dumps(_snapshot()), encoding="utf-8")
    out = tmp_path / "classified.json"
    assert cli.main(["proc-inventory", "--input", str(snap), "--out", str(out), "--min-orphan-age-minutes", "60"]) == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["schema"] == proclife.SCHEMA and json.loads(out.read_text()) == printed
    assert cli.main(["proc-inventory", "--input", str(tmp_path / "missing.json")]) == 2
    capsys.readouterr()
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    assert cli.main(["proc-inventory", "--input", str(bad)]) == 2


def test_the_inventory_code_and_collector_cannot_terminate_or_change_anything():
    ps = COLLECTOR.read_text(encoding="utf-8")
    for banned in ("Stop-Process", "taskkill", "Kill(", ".Kill", "Remove-", "Unregister-", "Disable-", "Enable-", "Stop-ScheduledTask", "Start-ScheduledTask", "Register-ScheduledTask",
                   "Set-ScheduledTask", "Start-Process", "Invoke-Expression", "iex ", "Invoke-WebRequest", "Invoke-RestMethod", "GetEnvironmentVariable", "Get-ChildItem Env", "$env:"):
        assert banned not in ps, banned
    py = (ROOT / "ops" / "local_factory" / "proclife.py").read_text(encoding="utf-8")
    code = re.sub(r'"""[\s\S]*?"""', "", py)                                      # the docstring may say what it does NOT do
    for banned in ("os.kill", "import signal", "import subprocess", "from subprocess", ".terminate(", ".kill(", "psutil", "taskkill", "Stop-Process", "ctypes"):
        assert banned not in code, banned


@needs_pwsh
def test_the_collector_script_parses_under_real_powershell():
    p = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command",
                        "$e=$null;$t=$null;[void][System.Management.Automation.Language.Parser]::ParseFile($env:SCRIPT_UNDER_TEST,[ref]$t,[ref]$e);$e.Count"],
                       env={**os.environ, "SCRIPT_UNDER_TEST": str(COLLECTOR), "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1"}, capture_output=True, text=True, timeout=120)
    assert p.returncode == 0 and p.stdout.strip() == "0", (p.stdout, p.stderr)


def test_the_collector_runs_through_the_bounded_runner_with_no_shell_and_fails_closed(monkeypatch):
    seen = {}

    def fake_run(argv, timeout_s, cwd=None, env=None, limits=None, job_api=None, tail_bytes=0):
        seen.update(argv=list(argv), timeout=timeout_s, tail=tail_bytes)
        return ProcResult(0, False, "noise\n" + json.dumps(_snapshot()), 0.1)
    monkeypatch.setattr("local_factory.procs.run_argv", fake_run)
    monkeypatch.setattr(shutil, "which", lambda n: "/usr/bin/pwsh" if n == "pwsh" else None)
    raw = cli.collect_raw_inventory()
    assert raw["schema"] == proclife.SCHEMA_RAW and seen["argv"][-2] == "-File" and seen["argv"][-1].endswith("Get-CdbProcessInventory.ps1") and seen["timeout"] <= 90
    monkeypatch.setattr("local_factory.procs.run_argv", lambda *a, **k: ProcResult(None, True, "", 90.0))
    with pytest.raises(RuntimeError, match="process tree was terminated"):
        cli.collect_raw_inventory()
    monkeypatch.setattr("local_factory.procs.run_argv", lambda *a, **k: ProcResult(1, False, "Access denied", 1.0))
    with pytest.raises(RuntimeError, match="exited 1"):
        cli.collect_raw_inventory()
