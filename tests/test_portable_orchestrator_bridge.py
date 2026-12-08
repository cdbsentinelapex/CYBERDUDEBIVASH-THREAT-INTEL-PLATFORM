"""The orchestrator bridge: a caller of named run_pipeline.py stage functions, default-deny, fail-closed. Offline; nothing is published."""
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from tests.pp_support import REPO
from portable_pipeline import orchestrator_bridge as OB

BRIDGE = REPO / "ops" / "portable_pipeline" / "orchestrator_bridge.py"
# Mirrors the real agent/config.py: it refuses to import without the token-signing secret and defines the constant as a literal.
AGENT_CONFIG = """
    import os, sys, pathlib
    pathlib.Path(__file__).with_name("executed.marker").write_text("ran")
    if not os.environ.get("CDB_JWT_SECRET", "").strip():
        sys.exit(1)
    MANIFEST_MAX_ENTRIES = 1234  # a trailing comment
"""
ORCHESTRATOR = """
    import os, sys
    from pathlib import Path
    def _mark(name, text=None): Path("marks").mkdir(exist_ok=True); Path("marks", name).write_text(text or os.getcwd())
    def stage_sync_root_feed_json():
        try:
            from agent.config import MANIFEST_MAX_ENTRIES as cap
        except Exception:
            cap = 5000                  # the real stage's own fallback
        _mark("sync", str(cap))
    def stage_html_reports(): _mark("reports"); sys.exit(1)
    def stage_quiet_exit(): sys.exit(0)
    def stage_crash(): raise RuntimeError("boom")
    def main(): _mark("main")
    def evil(): _mark("evil")
    not_callable = 3
"""


def fake_repo(tmp: Path, body: str = ORCHESTRATOR, config: str = AGENT_CONFIG) -> Path:
    (tmp / "scripts").mkdir()
    (tmp / "scripts" / "run_pipeline.py").write_text(textwrap.dedent(body).lstrip("\n"))
    if config is not None:
        (tmp / "agent").mkdir()
        (tmp / "agent" / "__init__.py").write_text("")
        (tmp / "agent" / "config.py").write_text(textwrap.dedent(config).lstrip("\n"))
    return tmp


def call(cwd: Path, *args: str):
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "SYSTEMROOT")}
    env["PYTHONPATH"] = str(cwd)                        # the publisher job sets PYTHONPATH to the workspace
    return subprocess.run([sys.executable, str(BRIDGE), *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=60)


def test_an_allowed_stage_is_called_in_the_workspace_root(tmp_path):
    r = call(fake_repo(tmp_path), "stage_sync_root_feed_json")
    assert r.returncode == 0, r.stderr
    assert (tmp_path / "marks" / "sync").read_text() == "1234"              # the stage saw the workspace's own constant ...
    assert "finished" in r.stdout


def test_the_signing_secret_is_never_needed_and_the_real_config_module_is_never_executed(tmp_path):
    fake_repo(tmp_path)
    r = call(tmp_path, "stage_sync_root_feed_json")
    assert r.returncode == 0, r.stderr
    assert not (tmp_path / "agent" / "executed.marker").exists()            # ... without agent/config.py ever running (it would have exited 1)
    # the stage's cwd and the unmodified real module are unaffected outside the bridge: importing it directly still refuses without the secret
    direct = subprocess.run([sys.executable, "-c", "import agent.config"], cwd=tmp_path, env={"PATH": os.environ["PATH"], "PYTHONPATH": str(tmp_path)},
                            capture_output=True, text=True)
    assert direct.returncode == 1 and (tmp_path / "agent" / "executed.marker").exists()


@pytest.mark.parametrize("config", [
    "MANIFEST_MAX_ENTRIES = int(__import__('os').environ.get('X', '5000'))",     # not a literal
    "MANIFEST_MAX_ENTRIES = 'many'", "MANIFEST_MAX_ENTRIES = 0", "MANIFEST_MAX_ENTRIES = True", "OTHER = 5000", "def (",
    None,                                                                       # no agent/config.py at all
])
def test_a_config_that_is_not_a_plain_positive_integer_literal_is_unavailable_and_the_stage_never_runs(tmp_path, config):
    fake_repo(tmp_path, config=config)
    r = call(tmp_path, "stage_sync_root_feed_json")
    assert r.returncode == OB.EXIT_UNAVAILABLE and "cannot serve agent.config as data" in r.stderr
    assert not (tmp_path / "marks").exists()


def test_a_stage_that_raises_its_own_value_error_is_a_stage_failure_not_a_config_problem(tmp_path):
    fake_repo(tmp_path, "def stage_sync_root_feed_json():\n    raise ValueError('P0_FEED_PREWRITE_BLOCKED: empty or invalid feed')\n")
    r = call(tmp_path, "stage_sync_root_feed_json")
    assert r.returncode == OB.EXIT_STAGE_ERROR and "P0_FEED_PREWRITE_BLOCKED" in r.stderr


def test_the_real_agent_config_serves_the_constant_the_feed_sync_reads_as_data():
    lit = OB.read_config_literals(REPO)
    assert lit == {"MANIFEST_MAX_ENTRIES": lit["MANIFEST_MAX_ENTRIES"]} and lit["MANIFEST_MAX_ENTRIES"] >= 1000


def test_a_stage_that_exits_nonzero_fails_the_bridge_with_that_code(tmp_path):
    r = call(fake_repo(tmp_path), "stage_html_reports")
    assert r.returncode == 1 and "exited 1" in r.stderr
    assert (tmp_path / "marks" / "reports").exists()


@pytest.mark.parametrize("name", ["main", "evil", "stage_quiet_exit", "stage_crash", "not_callable", "", "STAGE_SYNC_ROOT_FEED_JSON", "stage_sync_root_feed_json ", "../x"])
def test_anything_not_on_the_allowlist_is_refused_before_the_orchestrator_is_even_loaded(tmp_path, name):
    r = call(fake_repo(tmp_path, "raise SystemExit('the orchestrator must not be imported')"), name)
    assert r.returncode == 2 and "not an allowed stage" in r.stderr
    assert not (tmp_path / "marks").exists()


def test_a_crashing_stage_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setattr(OB, "ALLOWED", OB.ALLOWED + ("stage_crash",))
    monkeypatch.chdir(tmp_path)
    fake_repo(tmp_path)
    assert OB.run("stage_crash", tmp_path) == OB.EXIT_STAGE_ERROR
    assert OB.run("stage_quiet_exit", tmp_path) == OB.EXIT_USAGE          # still not allowed
    monkeypatch.setattr(OB, "ALLOWED", OB.ALLOWED + ("stage_quiet_exit",))
    assert OB.run("stage_quiet_exit", tmp_path) == 0                       # SystemExit(0) is success


def test_a_missing_or_broken_orchestrator_is_unavailable_not_success(tmp_path):
    assert call(tmp_path, "stage_sync_root_feed_json").returncode == OB.EXIT_UNAVAILABLE
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "run_pipeline.py").write_text("def other(): pass\n")
    r = call(tmp_path, "stage_sync_root_feed_json")
    assert r.returncode == OB.EXIT_UNAVAILABLE and "no callable" in r.stderr
    (tmp_path / "scripts" / "run_pipeline.py").write_text("import not_a_module_xyz\n")
    assert call(tmp_path, "stage_html_reports").returncode == OB.EXIT_UNAVAILABLE


@pytest.mark.parametrize("args", [(), ("stage_sync_root_feed_json", "stage_html_reports")])
def test_usage_errors_exit_2(tmp_path, args):
    assert call(fake_repo(tmp_path), *args).returncode == OB.EXIT_USAGE


def test_the_allowlist_names_functions_that_exist_in_the_real_orchestrator():
    """A rename in run_pipeline.py would otherwise surface only on the host, mid-run."""
    code = (
        "import sys; sys.path.insert(0, %r)\n"
        "from pathlib import Path\n"
        "import orchestrator_bridge as OB\n"
        "m = OB.load_orchestrator(Path(%r))\n"
        "missing = [n for n in OB.ALLOWED if not callable(getattr(m, n, None))]\n"
        "print('MISSING', missing)\n"
        "sys.exit(1 if missing else 0)\n" % (str(BRIDGE.parent), str(REPO))
    )
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "SYSTEMROOT")}
    r = subprocess.run([sys.executable, "-c", code], cwd=REPO, env=env, capture_output=True, text=True, timeout=120)
    assert r.returncode == 0, (r.stdout[-400:], r.stderr[-400:])
