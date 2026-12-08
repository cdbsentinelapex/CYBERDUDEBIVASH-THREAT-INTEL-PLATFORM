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
    hint = RD.install_hint(rep)
    assert "stage-venv" in hint and "defusedxml==0.7.1" in hint and "--user" not in hint, "a --user install is invisible to the step sandbox (private HOME)"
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


def test_cli_runtime_check_reports_in_the_step_environment(capsys):
    rc, doc = run_cli(capsys, "runtime-check", "--repo", str(REPO))
    s = doc["summary"]
    assert doc["published"] is False and s["interpreter"] and s["modules_examined"] >= 1
    assert (rc, doc["reason"]) in {(X.OK, "RUNTIME_READY"), (X.PREFLIGHT_BLOCKED, "RUNTIME_DEPENDENCY_MISSING"), (X.PREFLIGHT_BLOCKED, "RUNTIME_ENVIRONMENT_INVALID")}
    assert (rc == X.OK) == (s["missing_required"] == [] and s["missing_conditional"] == [] and s["problems"] == [])
    assert s["identity"]["step_env"]["home"] != s["identity"]["cli"]["home"], "the probe must run with the step sandbox's private HOME, not the operator's"
    assert (rc == X.OK) or doc["detail"], "a blocked result must say what blocked it (the adapter summary used to drop this)"
    assert s["policy"] == {"blocks_on": ["required", "conditional"], "warns_on": ["degraded"]}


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


# ----------------------------------------------------------------------------------------------------------------- tiers: module-level / function-level / guarded
def test_function_level_imports_are_conditional_and_still_block(tmp_path):
    write(tmp_path, "scripts/a.py", """
        import json
        from typing import TYPE_CHECKING
        if TYPE_CHECKING:
            import typingonly                 # never executes at runtime: ignored
        import atstart                        # module level -> required

        def later():
            import insidefn                   # function level, unguarded -> conditional
            try:
                import insideguard             # function level but guarded -> degraded
            except ImportError:
                insideguard = None
    """)
    use = RD.analyze(tmp_path, [step(3, "python3 scripts/a.py")])
    assert set(use) == {"atstart", "insidefn", "insideguard"}, "TYPE_CHECKING-only imports must not appear"
    assert use["atstart"]["required"] and not use["atstart"]["conditional"]
    assert use["insidefn"]["conditional"] and not use["insidefn"]["required"]
    assert use["insideguard"]["degraded"] and not use["insideguard"]["required"] and not use["insideguard"]["conditional"]
    rep = RD.check(tmp_path, [step(3, "python3 scripts/a.py")], find_spec=lambda m: None)
    assert [e["module"] for e in rep["missing_required"]] == ["atstart"]
    assert [(e["module"], e["tier"]) for e in rep["missing_conditional"]] == [("insidefn", "conditional")]
    assert [e["module"] for e in rep["missing_degraded"]] == ["insideguard"]
    assert rep["ok"] is False, "a conditional import is not downgraded to optional: a continue-on-error step would hide its failure"
    only_cond = RD.check(tmp_path, [step(3, "python3 scripts/a.py")], find_spec=lambda m: object() if m == "atstart" else None)
    assert only_cond["ok"] is False and only_cond["missing_required"] == []


def test_a_local_module_imported_from_a_function_weakens_what_it_imports(tmp_path):
    write(tmp_path, "scripts/a.py", "def go():\n    import helper\n")
    write(tmp_path, "scripts/helper.py", "import deepmod\n")                        # module level in helper, but helper only loads when go() runs
    assert RD.analyze(tmp_path, [step(1, "python3 scripts/a.py")])["deepmod"]["conditional"]
    write(tmp_path, "scripts/b.py", "def go():\n    import helper\nimport helper\n")   # ... unless the entry also imports it at start
    assert RD.analyze(tmp_path, [step(1, "python3 scripts/b.py")])["deepmod"]["required"]


# ----------------------------------------------------------------------------------------------------------------- what a step really runs
def test_inline_python_bodies_and_cd_relative_scripts_are_scanned(tmp_path):
    write(tmp_path, "scripts/tool.py", "import fromtool\n")
    run = ("cd scripts && python3 tool.py || true\n"
           "python3 -c \"\nimport frominline\nprint(1)\n\"\n"
           "python3 - <<'PY'\nimport fromheredoc\nPY\n"
           "python3 -c \"def (:\"\n")
    use = RD.analyze(tmp_path, [step(63, run)])
    assert {"fromtool", "frominline", "fromheredoc"} <= set(use) and all(use[m]["required"] for m in ("fromtool", "frominline", "fromheredoc"))
    cov = RD.coverage(tmp_path, [step(63, run)])
    assert cov["inline_bodies_unparsed"] == 1 and cov["unresolved_python_steps"] == []


def test_a_python_step_that_cannot_be_resolved_is_counted_not_ignored(tmp_path):
    cov = RD.coverage(tmp_path, [step(9, "python3 scripts/not_here.py"), step(10, "echo no interpreter here")])
    assert cov["python_steps"] == 1 and cov["resolved_steps"] == 0 and cov["unresolved_python_steps"] == [9] and cov["steps"] == 2


def test_the_bridge_loads_the_orchestrator_by_path_and_its_imports_are_followed():
    for entry, targets in RD.DYNAMIC_TARGETS.items():
        assert (REPO / entry).is_file()
        src = (REPO / entry).read_text(encoding="utf-8")
        for tgt in targets:
            assert (REPO / tgt).is_file() and Path(tgt).name in src, f"{entry} no longer loads {tgt}: update DYNAMIC_TARGETS"
    bridge = step(10000, "python3 ops/portable_pipeline/orchestrator_bridge.py stage_sync_root_feed_json")
    assert any(p.name == "run_pipeline.py" for p in RD._entrypoints(REPO, bridge.run)), "the bridge's loaded script must be an entry of the scan"


def test_the_real_job_is_fully_resolved_and_every_blocking_module_is_pinned(real_plan):
    steps = cli._run_steps(real_plan)
    use = RD.analyze(REPO, steps)
    cov = RD.coverage(REPO, steps)
    assert cov["unresolved_python_steps"] == [] and cov["budget_exhausted"] is False
    pinned = RD.pins(REPO)
    blocking = sorted(m for m, u in use.items() if u["required"] or u["conditional"])
    assert "defusedxml" in blocking
    assert [m for m in blocking if RD.requirement_for(m, pinned) is None] == [], "a blocking import without a requirements.txt pin cannot be installed deterministically"


# ----------------------------------------------------------------------------------------------------------------- the step environment (real subprocesses, offline)
@pytest.fixture(scope="module")
def sys_site_venv(tmp_path_factory):
    """A real venv that keeps the system site (so the user-site rules apply to it) -- created offline from the stdlib."""
    import subprocess
    import sys as _sys
    d = tmp_path_factory.mktemp("venv") / "v"
    r = subprocess.run([_sys.executable, "-m", "venv", "--system-site-packages", str(d)], capture_output=True, timeout=240, check=False)
    if r.returncode != 0:
        pytest.skip("venv creation is unavailable on this host")
    return d


def _repo_importing(tmp_path, *modules):
    write(tmp_path, "scripts/a.py", "".join(f"import {m}\n" for m in modules))
    return [step(1, "python3 scripts/a.py", coe=True)]


def test_a_module_in_the_stage_venv_is_visible_to_the_steps_and_a_missing_one_is_named(tmp_path, sys_site_venv):
    import sys as _sys
    sp = sys_site_venv / "lib" / f"python{_sys.version_info.major}.{_sys.version_info.minor}" / "site-packages"
    (sp / "cdbvenvpkg").mkdir(parents=True)
    (sp / "cdbvenvpkg" / "__init__.py").write_text("VALUE = 1\n")
    steps = _repo_importing(tmp_path, "cdbvenvpkg", "cdbabsentpkg")
    rep = RD.check_in_step_env(tmp_path, steps, stage_venv=sys_site_venv)
    assert rep["ok"] is False and rep["ready"] == ["cdbvenvpkg"]
    (miss,) = rep["missing_required"]
    assert (miss["module"], miss["cause"], miss["visible_with_operator_home"]) == ("cdbabsentpkg", "NOT_INSTALLED", False)
    ident = rep["identity"]["step_env"]
    assert ident["in_venv"] is True and ident["prefix"] == str(sys_site_venv) and ident["executable"].startswith(str(sys_site_venv))
    assert rep["stage_env"]["path"][0] == str(sys_site_venv / "bin"), "the venv must come first on the step PATH"
    without = RD.check_in_step_env(tmp_path, _repo_importing(tmp_path, "cdbvenvpkg"), stage_venv=None)
    assert without["ok"] is False or without["interpreter"] != ident["executable"], "without the venv the module is not on the host python's path"


def test_a_user_site_install_is_invisible_to_the_steps_and_reported_as_the_cause(tmp_path, sys_site_venv):
    """The host mistake: `pip install --user` puts the package under the operator's HOME; the step sandbox uses a private HOME."""
    import sys as _sys
    fake_home = tmp_path / "home"
    us = fake_home / ".local" / "lib" / f"python{_sys.version_info.major}.{_sys.version_info.minor}" / "site-packages"
    (us / "cdbusersitepkg").mkdir(parents=True)
    (us / "cdbusersitepkg" / "__init__.py").write_text("VALUE = 1\n")
    steps = _repo_importing(tmp_path, "cdbusersitepkg")
    env = {"PATH": os.environ["PATH"], "HOME": str(fake_home)}
    rep = RD.check_in_step_env(tmp_path, steps, stage_venv=sys_site_venv, environ=env)
    assert rep["ok"] is False
    (miss,) = rep["missing_required"]
    assert miss["cause"] == "INSTALLED_IN_OPERATOR_USER_SITE_ONLY" and miss["visible_with_operator_home"] is True
    assert str(us) in miss["operator_origin"]
    assert rep["identity"]["cli"]["home"] != rep["identity"]["step_env"]["home"]
    detail = RD.failure_detail(rep)
    assert "cdbusersitepkg" in detail and "INSTALLED_IN_OPERATOR_USER_SITE_ONLY" in detail and "--user" not in RD.install_hint(rep)


def test_an_unusable_stage_venv_or_missing_python_or_wrong_minor_is_an_environment_error(tmp_path):
    steps = _repo_importing(tmp_path, "json")
    bad = RD.check_in_step_env(tmp_path, steps, stage_venv=tmp_path / "no-such-venv")
    assert bad["ok"] is False and bad["problems"][0]["code"] == "STAGE_VENV_INVALID" and RD.failure_reason(bad) == "RUNTIME_ENVIRONMENT_INVALID"
    nopy = RD.check_in_step_env(tmp_path, steps, environ={"PATH": str(tmp_path / "empty-bin"), "HOME": str(tmp_path)})
    assert nopy["ok"] is False and nopy["problems"][0]["code"] == "STEP_PYTHON_NOT_FOUND"
    wrong = RD.check_in_step_env(tmp_path, steps, declared_python="2.7")
    assert wrong["ok"] is False and wrong["problems"][0]["code"] == "PYTHON_VERSION_MISMATCH" and "2.7" in RD.failure_detail(wrong)


def test_stage_base_env_puts_the_venv_first_and_is_shared_with_the_probe(tmp_path):
    assert RD.stage_base_env(Path("/v"), {"PATH": "/usr/bin"})["PATH"] == "/v/bin:/usr/bin"
    assert RD.stage_base_env(None, {"PATH": "/usr/bin"})["PATH"] == "/usr/bin"
    assert RD.expand_venv("~/x") == Path(os.path.expanduser("~/x")) and RD.expand_venv(None) is None
    assert RD.expand_venv("rel/venv").is_absolute(), "a relative venv path would be silently dropped from the step PATH (safe_path keeps absolute entries only)"


def test_a_venv_that_is_not_first_on_the_step_path_is_an_error_not_a_silent_fallback(tmp_path, sys_site_venv, monkeypatch):
    monkeypatch.chdir(tmp_path)
    rel = Path(os.path.relpath(sys_site_venv, tmp_path))
    steps = _repo_importing(tmp_path, "json")
    rep = RD.check_in_step_env(tmp_path, steps, stage_venv=rel)                    # relative: filtered out of PATH by the step policy
    assert rep["ok"] is False and rep["problems"][0]["code"] == "STAGE_VENV_NOT_ON_PATH"
    assert RD.check_in_step_env(tmp_path, steps, stage_venv=RD.expand_venv(str(rel)))["problems"] == []


# ----------------------------------------------------------------------------------------------------------------- stage-venv bootstrap (offline: pip install is stubbed)
class Runner:
    """Delegates everything to the real subprocess except `pip install`, which is recorded and succeeds (no network in tests)."""

    def __init__(self):
        self.calls = []

    def __call__(self, cmd, **kw):
        import subprocess
        self.calls.append(list(cmd))
        if "install" in cmd and "pip" in cmd:
            return subprocess.CompletedProcess(cmd, 0, b"stub install\n", b"")
        return subprocess.run(cmd, **kw)


def _pip_repo(tmp_path, pin_version):
    write(tmp_path, "scripts/a.py", "import pip\n")                                 # `pip` is the one third-party module every fresh venv holds
    write(tmp_path, "requirements.txt", f"pip=={pin_version}\n")
    return [step(1, "python3 scripts/a.py")]


def test_stage_venv_builds_is_idempotent_repairs_and_refuses_foreign_directories(tmp_path):
    import subprocess
    import sys as _sys
    from portable_pipeline import stage_venv as SV
    probe = subprocess.run([_sys.executable, "-m", "pip", "--version"], capture_output=True, check=False)
    if probe.returncode != 0:
        pytest.skip("pip is not available")
    pip_version = probe.stdout.decode().split()[1]
    steps = _pip_repo(tmp_path, pip_version)
    venv = tmp_path / "stage-venv"
    run = Runner()
    try:
        built = SV.ensure(tmp_path, steps, venv, run=run)
    except SV.StageVenvBlocked as exc:
        if exc.reason in {"VENV_MODULE_MISSING", "VENV_CREATE_FAILED"}:
            pytest.skip(f"venv creation is unavailable: {exc.reason}")
        raise
    assert built["status"] == "BUILT" and built["pins"] == [f"pip=={pip_version}"] and built["pip_check_ok"] is True
    ev = json.loads((venv / SV.EVIDENCE_NAME).read_text())
    assert ev["schema"] == SV.SCHEMA and ev["status"] == "READY" and ev["freeze_sha256"] == built["freeze_sha256"] and ev["probe"]["ok"] is True
    assert any(line.startswith("pip==") for line in ev["freeze"]) and ev["requirements_sha256"]
    installs = [c for c in run.calls if "install" in c and "pip" in c]
    assert len(installs) == 1 and f"pip=={pip_version}" in installs[0] and "--user" not in installs[0] and "sudo" not in installs[0]

    again = Runner()
    same = SV.ensure(tmp_path, steps, venv, run=again)
    assert same["status"] == "UNCHANGED"
    assert all("freeze" in c for c in again.calls) and again.calls, "an unchanged contract only READS the venv (freeze): no venv creation, no install, no network"

    (tmp_path / "requirements.txt").write_text(f"pip=={pip_version}\n# the pin set is unchanged: only a comment moved\n")
    assert SV.ensure(tmp_path, steps, venv, run=Runner())["status"] == "UNCHANGED"

    # a venv that no longer matches its recorded freeze (something installed into it) is rebuilt, not trusted
    evp = venv / SV.EVIDENCE_NAME
    doc = json.loads(evp.read_text())
    doc["freeze_sha256"] = "0" * 64
    evp.write_text(json.dumps(doc))
    with pytest.raises(SV.StageVenvBlocked) as drift:
        SV.ensure(tmp_path, steps, venv, check_only=True, run=Runner())
    assert drift.value.reason == "STAGE_VENV_NOT_READY"
    healed = SV.ensure(tmp_path, steps, venv, run=Runner())
    assert healed["status"] == "REPAIRED" and healed["rebuild_reason"] == "DEPENDENCY_DRIFT"

    # a changed pin set changes the fingerprint -> the venv is rebuilt in place (--clear) and verified again
    (tmp_path / "requirements.txt").write_text("pip>=1\n")
    rebuilt = Runner()
    fixed = SV.ensure(tmp_path, steps, venv, run=rebuilt)
    assert fixed["status"] == "REPAIRED" and fixed["pins"] == ["pip>=1"]
    assert any("--clear" in c for c in rebuilt.calls if "venv" in c), "an owned venv is repaired in place, not layered over"

    # a rebuilt venv that still cannot import what the steps import is reported as a failure, never as success (the stubbed install adds nothing)
    write(tmp_path, "scripts/a.py", "import pip\nimport cdb_absent_dep\n")
    (tmp_path / "requirements.txt").write_text("pip>=1\ncdb_absent_dep==1.0\n")
    with pytest.raises(SV.StageVenvBlocked) as e:
        SV.ensure(tmp_path, steps, venv, run=Runner())
    assert e.value.reason == "STAGE_VENV_VERIFY_FAILED" and "cdb_absent_dep" in e.value.detail
    assert json.loads((venv / SV.EVIDENCE_NAME).read_text())["status"] == "NOT_READY"
    with pytest.raises(SV.StageVenvBlocked) as again2:                          # and it is not mistaken for a good venv on the next call
        SV.ensure(tmp_path, steps, venv, check_only=True)
    assert again2.value.reason == "STAGE_VENV_NOT_READY"


def test_stage_venv_blocks_precisely(tmp_path):
    from portable_pipeline import stage_venv as SV
    a, b, c = tmp_path / "a", tmp_path / "b", tmp_path / "c"
    for d in (a, b, c):
        d.mkdir()
    steps = _pip_repo(a, "1.0")
    with pytest.raises(SV.StageVenvBlocked) as e:
        SV.ensure(a, steps, tmp_path / "absent", check_only=True)
    assert e.value.reason == "STAGE_VENV_NOT_READY" and not (tmp_path / "absent").exists()
    write(b, "scripts/a.py", "import unpinned_cdb_pkg\n")
    with pytest.raises(SV.StageVenvBlocked) as e:
        SV.ensure(b, [step(1, "python3 scripts/a.py")], tmp_path / "v")
    assert e.value.reason == "PIN_MISSING" and "unpinned_cdb_pkg" in e.value.detail
    with pytest.raises(SV.StageVenvBlocked) as e:
        SV.ensure(a, steps, tmp_path / "v", declared_python="2.7")
    assert e.value.reason == "PYTHON_VERSION_MISMATCH" and not (tmp_path / "v").exists()
    foreign = tmp_path / "foreign"
    foreign.mkdir()
    (foreign / "precious.txt").write_text("keep")
    with pytest.raises(SV.StageVenvBlocked) as e:
        SV.ensure(a, steps, foreign)
    assert e.value.reason == "VENV_DIR_NOT_OWNED" and (foreign / "precious.txt").read_text() == "keep"
    write(c, "scripts/a.py", "import yamlish_unpinned_degraded_cdb\ntry:\n    import soft_unpinned_cdb\nexcept ImportError:\n    pass\n")
    wanted = SV.wanted(c, [step(1, "python3 scripts/a.py")])
    assert wanted["unpinned_blocking"] == ["yamlish_unpinned_degraded_cdb"] and wanted["unpinned_degraded"] == ["soft_unpinned_cdb"] and wanted["pins"] == []


def test_stage_venv_reports_a_missing_venv_module_as_an_operator_action_never_runs_privileged(tmp_path):
    import subprocess
    from portable_pipeline import stage_venv as SV
    steps = _pip_repo(tmp_path, "1.0")

    def no_venv(cmd, **kw):
        assert "sudo" not in cmd
        return subprocess.CompletedProcess(cmd, 1, b"", b"The virtual environment was not created successfully because ensurepip is not available. apt install python3-venv")

    with pytest.raises(SV.StageVenvBlocked) as e:
        SV.ensure(tmp_path, steps, tmp_path / "v", run=no_venv)
    assert e.value.reason == "VENV_MODULE_MISSING" and "sudo apt-get install -y python3-venv" in e.value.detail and not (tmp_path / "v").exists()


def test_cli_stage_venv_and_runtime_check_with_a_bad_venv(capsys, tmp_path):
    rc, doc = run_cli(capsys, "runtime-check", "--repo", str(REPO), "--stage-venv", str(tmp_path / "nope"))
    assert rc == X.PREFLIGHT_BLOCKED and doc["reason"] == "RUNTIME_ENVIRONMENT_INVALID" and "STAGE_VENV_INVALID" in doc["detail"]
    rc, doc = run_cli(capsys, "stage-venv", "--repo", str(REPO), "--venv", str(tmp_path / "nope"), "--check-only")
    assert rc == X.PREFLIGHT_BLOCKED and doc["reason"] in {"STAGE_VENV_NOT_READY", "PYTHON_VERSION_MISMATCH"} and doc["published"] is False


# ----------------------------------------------------------------------------------------------------------------- the steps really run under the venv
def test_stages_run_executes_every_step_under_the_stage_venv_and_records_the_runtime(tmp_path, sys_site_venv):
    from tests.test_portable_stages import Env
    probe = """
        import json, pathlib, sys
        p = pathlib.Path("data/stix/feed_manifest.json"); d = json.loads(p.read_text())
        for it in d["items"]: it["enriched"] = True
        p.write_text(json.dumps(d))
        out = pathlib.Path("dist"); out.mkdir(exist_ok=True)
        (out / "prefix.txt").write_text(sys.prefix)
    """
    env = Env(tmp_path, scripts={"enrich.py": probe})
    summary = {"schema": "cdb_runtime_evidence/1", "ok": True, "stage_venv": str(sys_site_venv)}
    ev = env.run("venv-run", stage_venv=sys_site_venv, runtime=summary)
    assert ev["status"] == "COMPLETE", ev["problems"]
    assert (Path(ev["staging"]["path"]) / "prefix.txt").read_text() == str(sys_site_venv), "the step's python3 must be the stage venv's"
    assert ev["runtime"] == summary
    plain = env.run("host-run")
    assert plain["runtime"] is None and plain["status"] == "COMPLETE"
    assert (Path(plain["staging"]["path"]) / "prefix.txt").read_text() != str(sys_site_venv)


# ----------------------------------------------------------------------------------------------------------------- a sparse working tree is not the subject of analysis
# Host evidence (Block 1, 2026-12-08): ``core.sparseCheckout=true`` and no ``agent/`` or ``core/`` on disk, so the scanner reported the repository's OWN
# packages as missing third-party distributions ("agent": 9 steps required, "core": 6 steps degraded) and runtime-check blocked every run - and
# ``stage-venv`` would have been told to pip-install PyPI packages called ``agent`` and ``core``.
def _git(repo: Path, *args: str) -> str:
    import subprocess
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
           "PATH": os.environ["PATH"], "HOME": str(repo.parent)}
    return subprocess.run(["git", "-C", str(repo), *args], check=True, env=env, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def sparse_repo(tmp_path):
    """A committed publisher whose step imports two repository-local packages, checked out SPARSE so those packages are not on disk."""
    repo = make_publisher(tmp_path, scripts={"enrich.py": "import agent.engine\nfrom core import util\nimport json\n"})
    write(repo, "agent/__init__.py", "")
    write(repo, "agent/engine.py", "from core import util\n")
    write(repo, "core/__init__.py", "")
    write(repo, "core/util.py", "VALUE = 1\n")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "add repo-local packages")
    _git(repo, "sparse-checkout", "set", "--no-cone", "/scripts/", "/data/", "/.github/")
    assert not (repo / "agent").exists() and not (repo / "core").exists(), "fixture must reproduce the host's sparse working tree"
    assert _git(repo, "config", "--get", "core.sparseCheckout") == "true"
    return repo


def test_a_sparse_working_tree_makes_repo_packages_look_third_party_which_is_why_it_is_never_analysed(sparse_repo):
    plan = ST.build_plan(sparse_repo, "HEAD", ST.load_rules(rules_file(sparse_repo.parent)))
    steps = cli._run_steps(plan)
    assert {"agent", "core"} <= set(RD.analyze(sparse_repo, steps)), "the defect the host showed: a scan of the sparse directory misclassifies local packages"
    with cli._commit_tree(sparse_repo, plan.commit) as (tree, info):
        assert (tree / "agent" / "engine.py").is_file() and (tree / "core" / "util.py").is_file()
        assert set(RD.analyze(tree, steps)) == set(), "analysing the commit sees the local packages and finds no third-party import"
        assert info["source"] == "commit_export" and info["commit"] == plan.commit and info["files"] >= 5 and info["whole_tree"] is True
    assert not tree.exists(), "the analysis export is removed when the check is done"


def test_runtime_check_on_a_sparse_checkout_does_not_demand_the_repos_own_packages(capsys, sparse_repo):
    rc, doc = run_cli(capsys, "runtime-check", "--repo", str(sparse_repo), "--commit", "HEAD", "--rules", str(rules_file(sparse_repo.parent)))
    s = doc["summary"]
    names = {e["module"] for e in (*s["missing_required"], *s["missing_conditional"], *s["missing_degraded"])}
    assert not names & {"agent", "core"}, names
    assert "agent" not in " ".join([doc.get("detail", ""), s["install_hint"]]), "the operator must never be told to install a package called agent"
    assert s["analysis_tree"]["source"] == "commit_export" and s["analysis_tree"]["commit"] == _git(sparse_repo, "rev-parse", "HEAD")
    assert doc["published"] is False


def test_the_analysed_tree_is_the_commit_not_uncommitted_working_tree_edits(capsys, sparse_repo):
    """What runs is what was certified: an uncommitted edit on the host never changes the verdict, nor the pin set the venv is built from."""
    (sparse_repo / "scripts" / "enrich.py").write_text("import agent.engine\nimport uncommitted_only_module_for_cdb_tests\n")
    rc, doc = run_cli(capsys, "runtime-check", "--repo", str(sparse_repo), "--commit", "HEAD", "--rules", str(rules_file(sparse_repo.parent)))
    assert "uncommitted_only_module_for_cdb_tests" not in json.dumps(doc)


def test_stage_venv_pins_are_derived_from_the_commit_so_repo_packages_are_never_installed_from_an_index(sparse_repo):
    from portable_pipeline import stage_venv as SV
    plan = ST.build_plan(sparse_repo, "HEAD", ST.load_rules(rules_file(sparse_repo.parent)))
    steps = cli._run_steps(plan)
    assert {"agent", "core"} <= set(SV.wanted(sparse_repo, steps)["unpinned_blocking"]), "documented hazard of the working-tree scan"
    with cli._commit_tree(sparse_repo, plan.commit) as (tree, _):
        w = SV.wanted(tree, steps)
    assert w["pins"] == [] and w["unpinned_blocking"] == [] and w["unpinned_degraded"] == []


def test_a_failed_export_blocks_cleanly_and_leaves_nothing_behind(capsys, sparse_repo, monkeypatch, tmp_path):
    import tempfile
    scratch = tmp_path / "tmp"
    scratch.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(scratch))
    monkeypatch.setattr(W, "prepare", lambda *a, **k: (_ for _ in ()).throw(W.WorkspaceError("simulated export failure")))
    rc, doc = run_cli(capsys, "runtime-check", "--repo", str(sparse_repo), "--commit", "HEAD", "--rules", str(rules_file(sparse_repo.parent)))
    assert rc == X.PREFLIGHT_BLOCKED and doc["reason"] == "WORKSPACE_PREPARE_FAILED" and doc["published"] is False
    rc, doc = run_cli(capsys, "stage-venv", "--repo", str(sparse_repo), "--commit", "HEAD", "--rules", str(rules_file(sparse_repo.parent)),
                      "--venv", str(tmp_path / "v"), "--check-only")
    assert rc == X.PREFLIGHT_BLOCKED and doc["reason"] == "WORKSPACE_PREPARE_FAILED"
    assert list(scratch.iterdir()) == [], "the analysis directory is removed on failure too"


def test_the_analysis_layout_is_the_layout_the_adapter_gives_the_publisher_workspace():
    text = (REPO / "ops" / "portable_pipeline" / "windows" / "Invoke-CdbPipeline.ps1").read_text(encoding="utf-8")
    line = next(ln for ln in text.splitlines() if "'prepare-workspace-publisher'" in ln)
    expect = "'--whole-tree', " + ", ".join(f"'--exclude', '{e}'" for e in cli.PUBLISHER_EXCLUDE) + f", '--max-mb', '{cli.PUBLISHER_MAX_MB}'"
    assert expect in line, "runtime-check/stage-venv must analyse exactly what the publisher workspace contains"
