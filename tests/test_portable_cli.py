"""CLI contract tests: one JSON document on stdout, logs on stderr, stable exit codes, no network, no publication."""
import json
import os
import subprocess
import sys

import pytest

from tests.pp_support import REPO, make_mini_repo
from portable_pipeline import exitcodes as X

OPS = REPO / "ops"


def cli(*args, check_json=True, cwd=OPS):
    env = {k: v for k, v in os.environ.items() if k not in ("NVD_API_KEY",)}
    p = subprocess.run([sys.executable, "-m", "portable_pipeline", *args], capture_output=True, text=True, cwd=str(cwd), env=env, timeout=120)
    doc = json.loads(p.stdout) if check_json else None          # stdout must be EXACTLY one JSON document
    return p.returncode, doc, p.stderr


def test_exit_code_contract_is_published_and_hold_codes_match_the_factory_job():
    rc, doc, _ = cli("exit-codes")
    assert rc == 0 and doc["codes"]["3"] == "LOCKED" and doc["codes"]["10"] == "PREPARED_NOT_PUBLISHED"
    assert sorted(doc["hold_codes"]) == [6, 7, 11, 12]


def test_slot_command_reports_grid_phase_and_budget():
    rc, doc, _ = cli("slot", "--now", "2026-12-07T06:00:00Z")
    assert rc == 0 and doc["slot"] == "20261207T1200IST" and doc["phase"] == "EARLY_START" and doc["next_slot"] == "20261207T1600IST"
    assert doc["freshness_budget"]["ok"] and doc["freshness_budget"]["worst_case_age_minutes"] < 360


def test_bad_arguments_and_config_are_usage_errors_with_json_and_no_side_effects(tmp_path):
    rc, doc, _ = cli("slot", "--now", "not-a-date")
    assert rc == X.USAGE and doc["reason"] == "USAGE"
    bad = tmp_path / "c.json"
    bad.write_text('{"collect": {"nope": 1}}')
    rc, doc, _ = cli("slot", "--config", str(bad))
    assert rc == X.USAGE and "unknown keys" in doc["detail"]
    dup = tmp_path / "d.json"
    dup.write_text('{"limits": {"wall_clock_s": 1, "wall_clock_s": 2}}')                # duplicate keys are rejected, not last-wins
    assert cli("slot", "--config", str(dup))[0] == X.USAGE
    p = subprocess.run([sys.executable, "-m", "portable_pipeline", "ingest"], capture_output=True, text=True, cwd=str(OPS))
    assert p.returncode == X.USAGE and p.stdout == ""                                    # argparse usage error: stderr only


def test_ingest_on_cold_state_is_a_preflight_block_with_zero_network_and_no_state(tmp_path):
    ws = make_mini_repo(tmp_path / "ws")
    conf = tmp_path / "c.json"
    conf.write_text('{"ingest": {"allow_synthetic_workspace": true}}')
    rc, doc, _ = cli("ingest", "--workspace", str(ws), "--state-dir", str(tmp_path / "s"), "--config", str(conf))
    assert rc == X.PREFLIGHT_BLOCKED and doc["reason"] == "COLD_STATE" and doc["published"] is False and doc["exit_name"] == "PREFLIGHT_BLOCKED"
    assert not (tmp_path / "s" / "current.json").exists()


def test_ingest_rejects_a_workspace_that_is_not_an_export(tmp_path):
    rc, doc, _ = cli("ingest", "--workspace", str(tmp_path), "--state-dir", str(tmp_path / "s"))
    assert rc == X.PREFLIGHT_BLOCKED and doc["reason"] == "WORKSPACE_INVALID"
    rc, doc, _ = cli("ingest", "--workspace", str(REPO), "--state-dir", str(tmp_path / "s2"))      # a git checkout is refused
    assert rc == X.PREFLIGHT_BLOCKED and doc["reason"] == "WORKSPACE_IS_CHECKOUT"


def test_status_on_an_empty_state_directory_is_safe_and_read_only(tmp_path):
    rc, doc, _ = cli("status", "--state-dir", str(tmp_path / "nothing"))
    assert rc == 0 and doc["current_generation"] is None and doc["fence_token"] == 0 and not (tmp_path / "nothing").exists()


def test_rollback_without_history_is_refused(tmp_path):
    rc, doc, _ = cli("rollback-state", "--state-dir", str(tmp_path / "s"))
    assert rc == X.PREFLIGHT_BLOCKED and doc["reason"] == "NO_PREVIOUS_GENERATION"


def test_selftest_passes_offline_and_marks_itself_synthetic():
    rc, doc, err = cli("selftest")
    assert rc == 0, [c for c in doc["checks"] if not c["ok"]]
    assert doc["ok"] and doc["synthetic"] and doc["publishable"] is False and len(doc["checks"]) >= 7


def test_prepare_and_verify_workspace_round_trip_through_the_cli(tmp_path):
    rc, doc, _ = cli("prepare-workspace", "--repo", str(REPO), "--commit", "HEAD", "--dest", str(tmp_path / "ws"), "--path", "config")
    assert rc == 0 and doc["summary"]["paths"] == ["config"] and len(doc["summary"]["commit"]) == 40
    rc, doc, _ = cli("verify-workspace", "--workspace", str(tmp_path / "ws"))
    assert rc == 0 and doc["reason"] == "OK"
    victim = next((tmp_path / "ws" / "config").glob("*.json"))
    victim.write_text("{}")
    rc, doc, _ = cli("verify-workspace", "--workspace", str(tmp_path / "ws"))
    assert rc == X.INTEGRITY_FAILURE and doc["reason"] == "WORKSPACE_TAMPERED"
    rc, doc, _ = cli("prepare-workspace", "--repo", str(REPO), "--commit", "no-such-rev", "--dest", str(tmp_path / "w2"))
    assert rc == X.PREFLIGHT_BLOCKED and not (tmp_path / "w2").exists()


def test_idempotent_ok_maps_only_the_duplicate_slot_to_success():
    from types import SimpleNamespace
    from portable_pipeline import cli
    from portable_pipeline.ingest import Result
    dup = Result(X.LOCKED, "SLOT_ALREADY_COMMITTED", "DUPLICATE")
    assert cli._idempotent(SimpleNamespace(idempotent_ok=True), dup).exit_code == 0
    assert cli._idempotent(SimpleNamespace(idempotent_ok=False), Result(X.LOCKED, "SLOT_ALREADY_COMMITTED", "DUPLICATE")).exit_code == X.LOCKED
    assert cli._idempotent(SimpleNamespace(idempotent_ok=True), Result(X.LOCKED, "LOCKED", "BLOCKED")).exit_code == X.LOCKED     # a held lock is never success
    assert cli._idempotent(SimpleNamespace(idempotent_ok=True), Result(X.COLLECTION_BLOCKED, "COLLECTION_BLOCKED", "BLOCKED")).exit_code == X.COLLECTION_BLOCKED


def test_launcher_script_works_from_the_repo_root_with_a_factory_style_environment(tmp_path):
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "SYSTEMROOT", "TEMP", "TMP", "HOME")}      # no PYTHONPATH, like procs.build_env
    p = subprocess.run([sys.executable, "ops/portable_pipeline/launch.py", "exit-codes"], capture_output=True, text=True, cwd=str(REPO), env=env, timeout=60)
    assert p.returncode == 0 and json.loads(p.stdout)["codes"]["0"] == "OK"
    inj = tmp_path / "shadow"
    inj.mkdir()
    (inj / "config.py").write_text("raise SystemExit(99)\n")                                             # must not shadow the package modules
    p = subprocess.run([sys.executable, str(REPO / "ops/portable_pipeline/launch.py"), "slot", "--now", "2026-12-07T06:00:00Z"], capture_output=True, text=True,
                       cwd=str(inj), env=env, timeout=60)
    assert p.returncode == 0 and json.loads(p.stdout)["slot"] == "20261207T1200IST"
