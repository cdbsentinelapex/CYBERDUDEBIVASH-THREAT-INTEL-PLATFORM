"""Runtime readiness for stages 5-8: an unguarded third-party import that the interpreter cannot satisfy is an environment deficiency that must
block BEFORE the long run, even inside a continue-on-error step (host evidence: step 46 / defusedxml). Static, read-only, offline."""
import json
import os
import textwrap
from pathlib import Path
from types import SimpleNamespace as NS

import pytest

from tests.pp_support import REPO
from tests.test_portable_stages import SLOT, make_publisher, rules_file
from portable_pipeline import cli, exitcodes as X, runtime_deps as RD, stages as ST, workspace as W

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX host required: workflow steps are bash")


def step(index, run, *, coe=False, name=None):
    return NS(index=index, name=name or f"step {index}", continue_on_error=coe, run=run)


def write(root: Path, rel: str, body: str) -> None:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(textwrap.dedent(body).lstrip("\n"))


# ----------------------------------------------------------------------------------------------------------------- static analysis
def test_unguarded_and_guarded_third_party_imports_are_told_apart(tmp_path):
    write(tmp_path, "scripts/a.py", """
        import json, os                       # stdlib: never reported
        import hardmod                        # unguarded -> required
        try:
            import softmod                    # guarded by ImportError -> degraded
        except ImportError:
            softmod = None
        try:
            import sloppymod                  # a bare except is a guard too
        except:
            sloppymod = None
        try:
            import notguarded                 # the handler does not catch ImportError -> still required
        except KeyError:
            pass
    """)
    use = RD.analyze(tmp_path, [step(1, "python3 scripts/a.py")])
    assert set(use) == {"hardmod", "softmod", "sloppymod", "notguarded"}
    assert use["hardmod"]["required"] and use["notguarded"]["required"]
    assert not use["softmod"]["required"] and use["softmod"]["degraded"]
    assert not use["sloppymod"]["required"] and use["sloppymod"]["degraded"]


def test_an_import_is_required_if_any_reachable_use_is_unguarded(tmp_path):
    write(tmp_path, "scripts/a.py", "import helper\ntry:\n    import both\nexcept ImportError:\n    both = None\n")
    write(tmp_path, "scripts/helper.py", "import both\n")                       # the unguarded use sits in a repo-local module, one hop away
    use = RD.analyze(tmp_path, [step(7, "python3 scripts/a.py")])
    assert use["both"]["required"] and not use["both"]["degraded"]
    assert "helper" not in use                                                   # repo-local modules are followed, never reported


def test_local_packages_and_stdlib_are_not_third_party(tmp_path):
    write(tmp_path, "agent/__init__.py", "")
    write(tmp_path, "agent/core.py", "import json\nfrom agent import more\n")
    write(tmp_path, "agent/more.py", "import collections\n")
    write(tmp_path, "scripts/a.py", "from agent.core import x\nimport agent.more\nfrom __future__ import annotations\n")
    assert RD.analyze(tmp_path, [step(1, "python3 scripts/a.py")]) == {}


def test_every_way_a_step_invokes_python_is_followed(tmp_path):
    write(tmp_path, "scripts/a.py", "import m_a\n")
    write(tmp_path, "scripts/b.py", "import m_b\n")
    write(tmp_path, "agent/tool.py", "import m_c\n")
    run = "set -e\npython3 -u scripts/a.py --flag\ncd x && python scripts/b.py\npython3 -m agent.tool\necho python3 scripts/missing.py\n"
    use = RD.analyze(tmp_path, [step(2, run)])
    assert set(use) == {"m_a", "m_b", "m_c"}                                     # a script that does not exist is simply not scanned


def test_unparseable_scripts_and_bounded_walks_do_not_crash(tmp_path, monkeypatch):
    write(tmp_path, "scripts/bad.py", "def (:\n")
    assert RD.analyze(tmp_path, [step(1, "python3 scripts/bad.py")]) == {}
    write(tmp_path, "scripts/a.py", "import helper\nimport zzmod\n")
    write(tmp_path, "scripts/helper.py", "import yymod\n")
    monkeypatch.setattr(RD, "MAX_FILES", 1)                                      # a tiny budget scans the entry file only, and still answers
    assert set(RD.analyze(tmp_path, [step(1, "python3 scripts/a.py")])) == {"zzmod"}


# ----------------------------------------------------------------------------------------------------------------- readiness decision
def test_missing_required_module_blocks_even_in_a_continue_on_error_step_and_names_the_pin(tmp_path):
    write(tmp_path, "scripts/collector.py", "import defusedxml\n")
    write(tmp_path, "requirements.txt", "feedparser==6.0.10\ndefusedxml==0.7.1   # hardened XML\nPyYAML==6.0.1\n")
    steps = [step(46, "python3 scripts/collector.py", coe=True, name="STAGE 3.1.13 - Multi-Source Intelligence Collector")]
    rep = RD.check(tmp_path, steps, find_spec=lambda m: None)
    assert rep["ok"] is False and rep["modules_examined"] == 1
    (e,) = rep["missing_required"]
    assert (e["module"], e["distribution"], e["requirement"]) == ("defusedxml", "defusedxml", "defusedxml==0.7.1")
    assert e["steps"][0]["index"] == 46 and e["steps"][0]["continue_on_error"] is True
    assert RD.install_hint(rep).endswith("-m pip install --user defusedxml==0.7.1")
    ok = RD.check(tmp_path, steps, find_spec=lambda m: object())
    assert ok["ok"] is True and ok["ready"] == ["defusedxml"] and ok["missing_required"] == [] and RD.install_hint(ok) == ""


def test_missing_guarded_module_is_a_warning_not_a_block(tmp_path):
    write(tmp_path, "scripts/a.py", "try:\n    import ftfy\nexcept ImportError:\n    ftfy = None\n")
    rep = RD.check(tmp_path, [step(1, "python3 scripts/a.py")], find_spec=lambda m: None)
    assert rep["ok"] is True and [d["module"] for d in rep["missing_degraded"]] == ["ftfy"] and rep["missing_required"] == []


def test_distribution_names_differ_from_import_names(tmp_path):
    write(tmp_path, "scripts/a.py", "import yaml\n")
    write(tmp_path, "requirements.txt", "PyYAML==6.0.1\n")
    (e,) = RD.check(tmp_path, [step(1, "python3 scripts/a.py")], find_spec=lambda m: None)["missing_required"]
    assert (e["distribution"], e["requirement"]) == ("PyYAML", "PyYAML==6.0.1")


def test_a_broken_parent_package_counts_as_absent_not_as_a_crash(tmp_path):
    write(tmp_path, "scripts/a.py", "import brokenpkg\n")

    def raising(_):
        raise ImportError("parent is not a package")

    assert RD.check(tmp_path, [step(1, "python3 scripts/a.py")], find_spec=raising)["ok"] is False


def test_no_requirements_file_means_no_pin_but_still_a_precise_distribution(tmp_path):
    write(tmp_path, "scripts/a.py", "import nopin\n")
    (e,) = RD.check(tmp_path, [step(1, "python3 scripts/a.py")], find_spec=lambda m: None)["missing_required"]
    assert e["requirement"] is None and e["distribution"] == "nopin"


# ----------------------------------------------------------------------------------------------------------------- the real publisher job
@pytest.fixture(scope="module")
def real_plan():
    return ST.build_plan(REPO, "HEAD", ST.load_rules())


def test_the_real_job_needs_defusedxml_for_the_collector_and_it_is_pinned(real_plan):
    steps = cli._run_steps(real_plan)
    assert steps and all(s.index in {p.index for p in real_plan.steps if p.disposition == "RUN"} for s in steps)
    rep = RD.check(REPO, steps, find_spec=lambda m: None if m == "defusedxml" else object())
    mods = {e["module"]: e for e in rep["missing_required"]}
    assert "defusedxml" in mods, "the provenance-bearing collector must be covered by the readiness check"
    assert mods["defusedxml"]["requirement"] and mods["defusedxml"]["requirement"].startswith("defusedxml==")
    assert any(s["continue_on_error"] and "Multi-Source Intelligence Collector" in s["name"] for s in mods["defusedxml"]["steps"])
    assert RD.check(REPO, steps, find_spec=lambda m: object())["ok"] is True


# ----------------------------------------------------------------------------------------------------------------- CLI
def run_cli(capsys, *argv):
    rc = cli.main(list(argv))
    return rc, json.loads(capsys.readouterr().out)                              # stdout must be exactly one JSON document


def test_cli_runtime_check_reports_in_the_interpreter_that_runs_it(capsys):
    rc, doc = run_cli(capsys, "runtime-check", "--repo", str(REPO))
    assert doc["published"] is False and doc["summary"]["interpreter"] and doc["summary"]["modules_examined"] >= 1
    assert (rc, doc["reason"]) in {(X.OK, "RUNTIME_READY"), (X.PREFLIGHT_BLOCKED, "RUNTIME_DEPENDENCY_MISSING")}
    assert (rc == X.OK) == (doc["summary"]["missing_required"] == [])


def test_stages_run_blocks_before_the_long_run_when_a_required_module_is_absent(capsys, tmp_path):
    repo = make_publisher(tmp_path, scripts={"enrich.py": "import definitely_absent_pkg_for_cdb_tests\n"})
    ws = tmp_path / "ws"
    W.prepare(repo, "HEAD", ws, paths=("scripts", "data"))
    sd = tmp_path / "state"
    base = ["stages-run", "--workspace", str(ws), "--state-dir", str(sd), "--slot", SLOT, "--repo", str(repo), "--rules", str(rules_file(tmp_path))]
    rc, doc = run_cli(capsys, *base)
    assert rc == X.PREFLIGHT_BLOCKED and doc["reason"] == "RUNTIME_DEPENDENCY_MISSING" and doc["published"] is False
    assert "definitely_absent_pkg_for_cdb_tests" in doc["detail"] and "step" in doc["detail"]
    assert not sd.exists(), "nothing may be created (no fence, no ledger, no run directory) when the runtime is not ready"


def test_stages_run_proceeds_past_the_preflight_when_the_import_is_guarded(capsys, tmp_path):
    guarded = "try:\n    import definitely_absent_pkg_for_cdb_tests\nexcept ImportError:\n    pass\n"
    repo = make_publisher(tmp_path, scripts={"enrich.py": guarded})
    ws = tmp_path / "ws"
    W.prepare(repo, "HEAD", ws, paths=("scripts", "data"))
    base = ["stages-run", "--workspace", str(ws), "--state-dir", str(tmp_path / "state"), "--slot", SLOT, "--repo", str(repo), "--rules", str(rules_file(tmp_path))]
    rc, doc = run_cli(capsys, *base)
    assert rc == X.PREFLIGHT_BLOCKED and doc["reason"] == "SLOT_NOT_COMMITTED"      # the next gate in line: the preflight did not stop it
