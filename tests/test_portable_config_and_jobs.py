"""The shipped config and the example Local Factory jobs must stay valid against the code that consumes them."""
import dataclasses
import json
import subprocess
import sys

import pytest

from tests.pp_support import REPO
from local_factory.registry import RegistryError, parse_registry
from portable_pipeline import cli, workspace as W
from portable_pipeline.collect import CollectConfig
from portable_pipeline.config import Config, load
from portable_pipeline.nvd_recovery import NvdConfig

CTX = {"REPO": "/repo", "PYTHON": "python", "DATA": "/data"}


def test_shipped_config_loads_strictly_equals_code_defaults_and_fits_its_budgets():
    cfg = load(REPO / "config" / "portable_pipeline.json")
    default = Config.build({})
    a, b = dataclasses.asdict(cfg.collect), dataclasses.asdict(default.collect)
    assert NvdConfig.from_dict(a.pop("nvd")) == NvdConfig.from_dict(b.pop("nvd"))        # file spells defaults out; code leaves {}
    assert a == b and cfg.limits == default.limits
    assert cfg.slots == default.slots and cfg.ingest == default.ingest and cfg.budget_problems() == []
    assert NvdConfig.from_dict(cfg.collect.nvd) == NvdConfig()


def test_unsafe_stage_budgets_are_detected():
    bad = Config.build({"collect": {"stage_timeout_s": 3000}})
    assert any("exceeds limits.wall_clock_s" in p for p in bad.budget_problems())
    bad2 = Config.build({"limits": {"wall_clock_s": 4000}})
    assert any("build_deadline" in p for p in bad2.budget_problems())


def _jobs_doc(enabled_override=None):
    base = json.loads((REPO / "config" / "factory" / "jobs.json").read_text())
    extra = json.loads((REPO / "ops/portable_pipeline/windows/factory-jobs.portable-ingest.example.json").read_text())["jobs"]
    for j in extra:
        if enabled_override is not None:
            j["enabled"] = enabled_override
    base["jobs"] = base["jobs"] + extra
    return base


def test_example_jobs_validate_against_the_real_factory_registry_both_disabled_and_enabled():
    for state in (None, True):
        reg = parse_registry(_jobs_doc(state), CTX)
        ids = {j.id for j in reg.jobs}
        assert {"intel-ingest-4h", "nvd-catchup", "intel-cycle-4h"} <= ids
    job = parse_registry(_jobs_doc(True), CTX).job("intel-ingest-4h")
    assert job.klass == "generate" and not job.requires_authority and job.lock_group == "publisher-cycle"
    assert [s.id for s in job.steps] == ["prepare-workspace", "ingest"] and job.steps[1].hold_exit_codes == (6, 7)
    assert "--idempotent-ok" in job.steps[1].argv and "NVD_API_KEY" in job.steps[1].env_passthrough


def test_example_jobs_never_carry_secrets_or_publish_authority():
    blob = (REPO / "ops/portable_pipeline/windows/factory-jobs.portable-ingest.example.json").read_text()
    assert "publish" not in json.loads(blob)["jobs"][0]["class"] and "requires_authority" not in blob
    assert "token" not in blob.lower().replace("github_token", "").replace("abusech_auth_key", "")


def test_example_job_commands_parse_with_the_real_cli_parser():
    parser = cli.build_parser()
    for job in json.loads((REPO / "ops/portable_pipeline/windows/factory-jobs.portable-ingest.example.json").read_text())["jobs"]:
        for step in job["steps"]:
            argv = [a.replace("${REPO}", "/r").replace("${DATA}", "/d") for a in step["argv"][2:]]
            ns = parser.parse_args(argv)
            assert ns.command in ("prepare-workspace", "ingest", "nvd-recover")


def test_workspace_root_pointer_prunes_and_never_deletes_current_or_previous(tmp_path):
    root = tmp_path / "root"
    infos = []
    import time
    for i in range(5):
        infos.append(W.prepare_into_root(REPO, "HEAD", root, keep=2, paths=("config",)))
        time.sleep(1.05)                                    # workspace names carry a one-second UTC stamp
    names = sorted(p.name for p in root.iterdir() if p.is_dir())
    assert len(names) == 2 and W.resolve(root).name == names[-1]
    ptr = json.loads((root / "current.json").read_text())
    assert ptr["previous"] == names[0] and (root / ptr["previous"]).is_dir()


def test_pointer_cannot_escape_the_root(tmp_path):
    (tmp_path / "current.json").write_text(json.dumps({"schema": "cdb_workspace_pointer/1", "workspace": "../../etc"}))
    with pytest.raises(W.WorkspaceError):
        W.resolve(tmp_path)
