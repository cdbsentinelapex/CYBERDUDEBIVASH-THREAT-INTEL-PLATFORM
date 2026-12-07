"""Independent CI runner: verdicts, fail-closed rules, isolation. All offline; every repository is a throwaway local git repo."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.ici_support import REPO, commit_change, git, make_repo, step, workflow

sys.path.insert(0, str(REPO / "ops"))
from independent_ci import attest, certify as certify_mod, cli, exitcodes, gatedef, policy, runner, sandbox  # noqa: E402

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX host required: gate scripts are bash")


def run_certify(info, tmp_path, *, key=None, gates=None, pol=None, candidate=None, name="out"):
    out = tmp_path / name
    return certify_mod.certify(repo=Path(info["repo"]), runner_repo=REPO, candidate=candidate or info["cand"], base=info["base"], out=out,
                               policy=pol or policy.load(None), gates=gates, signing_key=key, work_dir=tmp_path / (name + "-work")), out


@pytest.fixture
def key(tmp_path):
    kd = tmp_path / "keys"
    info = attest.generate_key(kd / "ci.pem")
    return kd / "ci.pem", info


HAPPY = workflow("Happy Gate", [
    "uses: actions/checkout@v4",
    step("Write output", 'echo "mode=full" >> "$GITHUB_OUTPUT"', id="scope"),
    step("Only when full", 'echo "full ran at $GITHUB_SHA"', **{"if": "steps.scope.outputs.mode == 'full'"}),
    step("Never", "exit 9", **{"if": "steps.scope.outputs.mode == 'none'"}),
    step("Python in the venv", 'python -c "import sys; print(sys.prefix)"'),
])


def test_happy_path_certifies_and_binds_the_exact_commit(tmp_path, key):
    info = make_repo(tmp_path, {"happy": HAPPY})
    pem, pub = key
    res, out = run_certify(info, tmp_path, key=pem)
    assert res["verdict"] == "CERTIFIED" and res["exit_code"] == 0 and res["signed"] is True and res["published"] is False
    ev = json.loads((out / "evidence.json").read_text())
    steps = {s["name"]: s for s in ev["gates"][0]["jobs"][0]["steps"]}
    assert steps["Only when full"]["status"] == "PASSED" and steps["Never"]["status"] == "SKIPPED"
    assert steps["Never"]["reason"] == "step condition is false"
    assert (out / steps["Only when full"]["log"]).read_text().strip() == f"full ran at {info['cand']}"
    assert steps["Python in the venv"]["log_sha256"]
    env = json.loads((out / "attestation.json").read_text())
    s = env["payload"]["subject"]
    assert s["candidate_commit"] == info["cand"] and s["target_baseline_commit"] == info["base"]
    assert env["payload"]["routing"]["required_gates"] == ["happy"]
    v = attest.verify(env, trust=attest.TrustStore(), extra_trusted_public_keys=[pub["public_key"]], now=attest_now(), expect={"commit": info["cand"]},
                      forbid_caveats=[], evidence_dir=out)
    assert v.status == "VALID_TRUSTED", v.problems


def attest_now():
    from datetime import datetime, timezone
    return datetime.now(timezone.utc)


def test_a_failing_step_is_not_certified_and_always_steps_still_run(tmp_path):
    wf = workflow("Fail Gate", [step("Fails", "exit 3"), step("After", "echo not-run"), step("Cleanup", "echo cleaned", **{"if": "always()"})])
    info = make_repo(tmp_path, {"failing": wf})
    res, out = run_certify(info, tmp_path)
    assert res["verdict"] == "NOT_CERTIFIED" and res["exit_code"] == exitcodes.NOT_CERTIFIED and res["gates"] == {"failing": "FAILED"}
    st = {s["name"]: s["status"] for s in json.loads((out / "evidence.json").read_text())["gates"][0]["jobs"][0]["steps"]}
    assert st == {"Fails": "FAILED", "After": "SKIPPED", "Cleanup": "PASSED"}


def test_unsupported_action_expression_and_secret_make_the_gate_not_verified(tmp_path):
    for i, bad in enumerate([
        "uses: some/marketplace-action@v1",
        step("Secret", 'echo "$T"', env="\n  T: ${{ secrets.TOKEN }}"),
        step("Matrix", "echo x", **{"if": "matrix.os == 'a'"}),
        step("Shell", "echo x", shell="pwsh"),
    ]):
        info = make_repo(tmp_path / f"r{i}", {"bad": workflow("Bad", [step("ok", "echo ok"), bad])})
        res, _ = run_certify(info, tmp_path / f"r{i}")
        assert res["verdict"] == "NOT_VERIFIED" and res["exit_code"] == exitcodes.NOT_VERIFIED, (bad, res)


def test_timeout_kills_the_process_group_and_is_not_verified(tmp_path):
    marker = tmp_path / "leaked"
    wf = workflow("Slow", [step("Hang", f"(sleep 6; touch {marker}) &\nsleep 60", **{"timeout-minutes": "0.03"})])
    info = make_repo(tmp_path, {"slow": wf})
    res, out = run_certify(info, tmp_path)
    assert res["verdict"] == "NOT_VERIFIED"
    s = json.loads((out / "evidence.json").read_text())["gates"][0]["jobs"][0]["steps"][0]
    assert s["status"] == "TIMEOUT" and s["duration_s"] < 10
    import time
    time.sleep(7)
    assert not marker.exists(), "a background child survived the step and wrote after the timeout"


def test_log_limit_is_not_verified(tmp_path):
    pol = policy.load(None)
    pol.raw["limits"]["max_step_log_bytes"] = 20000
    info = make_repo(tmp_path, {"loud": workflow("Loud", [step("Flood", "yes aaaaaaaaaaaaaaaaaaaa | head -c 50000000")])})
    res, out = run_certify(info, tmp_path, pol=pol)
    assert res["verdict"] == "NOT_VERIFIED"
    assert json.loads((out / "evidence.json").read_text())["gates"][0]["jobs"][0]["steps"][0]["status"] == "LOG_LIMIT"


def test_gate_subset_can_never_certify(tmp_path):
    info = make_repo(tmp_path, {"one": workflow("One", [step("a", "true")]), "two": workflow("Two", [step("b", "true")])})
    res, _ = run_certify(info, tmp_path, gates=["one"])
    assert res["verdict"] == "NOT_VERIFIED" and res["gates"] == {"one": "PASSED"}
    assert any("PARTIAL_RUN" in p or "not run" in p for p in res["problems"])


def test_candidate_drift_during_the_run_is_detected(tmp_path):
    info = make_repo(tmp_path, {"drift": workflow("Drift", [step("ok", "true")])})
    repo = Path(info["repo"])
    git(repo, "checkout", "-q", "-b", "other", "main")
    other = commit_change(repo, "other.txt", "x\n", "a different commit")
    git(repo, "checkout", "-q", "cand")
    # the gate itself moves the candidate ref in the SOURCE repository while certification is running
    wf = workflow("Drift", [step("Move the branch", f"git -C {repo} update-ref refs/heads/cand {other}")])
    tip = commit_change(repo, ".github/workflows/drift.yml", wf, "gate that moves the ref")
    res, out = run_certify(info, tmp_path, candidate="cand")
    assert git(repo, "rev-parse", "cand") == other, "the gate did move the ref"
    assert res["verdict"] == "CANDIDATE_DRIFT" and res["exit_code"] == exitcodes.CANDIDATE_DRIFT, res
    assert res["candidate_commit"] == tip and any("moved" in p for p in res["problems"])


def test_environment_is_scrubbed_and_secrets_never_reach_steps(tmp_path, monkeypatch):
    monkeypatch.setenv("CDB_TEST_SECRET", "s3cret-value-xyz")
    monkeypatch.setenv("HTTPS_PROXY", "http://user:PROXYTOKEN123@proxy.invalid:3128")
    wf = workflow("Env", [
        step("Dump", 'env | sort; echo "home=$HOME"'),
        step("Install-like", 'pip install --help >/dev/null\necho "proxy=$HTTPS_PROXY"'),
    ])
    info = make_repo(tmp_path, {"envgate": wf})
    res, out = run_certify(info, tmp_path)
    assert res["verdict"] == "CERTIFIED", res
    ev = json.loads((out / "evidence.json").read_text())["gates"][0]["jobs"][0]["steps"]
    dump = (out / ev[0]["log"]).read_text()
    assert "s3cret-value-xyz" not in dump and "CDB_TEST_SECRET" not in dump
    assert "HTTPS_PROXY" not in dump, "test steps must not receive proxy variables"
    assert f"GITHUB_SHA={info['cand']}" in dump and "CDB_INDEPENDENT_CI=1" in dump and "GITHUB_ACTIONS" not in dump
    assert os.path.expanduser("~") not in dump.split("home=")[1].splitlines()[0]
    inst = ev[1]
    assert inst["network_granted"] is True and inst["redactions"] >= 1
    log = (out / inst["log"]).read_text()
    assert "PROXYTOKEN123" not in log and "***REDACTED***" in log


def test_each_gate_starts_from_a_clean_exact_commit_and_mutations_are_recorded(tmp_path):
    a = workflow("A", [step("Dirty the tree", "echo junk > leaked.txt; echo v9 > app.txt")])
    b = workflow("B", [step("Must be clean", 'test ! -e leaked.txt && test "$(cat app.txt)" = v2')])
    info = make_repo(tmp_path, {"a_first": a, "b_second": b})
    res, out = run_certify(info, tmp_path)
    assert res["verdict"] == "CERTIFIED", res
    g = {x["gate"]: x for x in json.loads((out / "evidence.json").read_text())["gates"]}
    assert g["a_first"]["mutation_count"] == 2 and any("leaked.txt" in m for m in g["a_first"]["mutations"])
    assert g["b_second"]["mutation_count"] == 0


def test_failure_handler_job_with_secrets_is_never_run(tmp_path):
    extra = ("  notify:\n    needs: gate\n    if: failure()\n    runs-on: ubuntu-latest\n    steps:\n"
             "      - name: alert\n        env:\n          TOKEN: ${{ secrets.TELEGRAM_OPS_BOT_TOKEN }}\n        run: echo should-never-run\n")
    # the gate FAILS, so the handler's `if: failure()` is true: only the secrets rule keeps it from running
    info = make_repo(tmp_path, {"hand": workflow("Handler", [step("breaks", "exit 1")], extra_jobs=extra)})
    res, out = run_certify(info, tmp_path)
    assert res["verdict"] == "NOT_CERTIFIED"
    jobs = {j["key"]: j for j in json.loads((out / "evidence.json").read_text())["gates"][0]["jobs"]}
    assert jobs["notify"]["conclusion"] == "skipped" and jobs["notify"]["steps"] == []
    assert jobs["notify"]["informational"] == "FAILURE_HANDLER_REQUIRES_SECRETS"
    assert not any("should-never-run" in p.read_text(errors="replace") for p in (out / "logs").rglob("*.log"))


def test_failure_handler_is_inert_when_the_gate_passes(tmp_path):
    extra = ("  notify:\n    needs: gate\n    if: failure()\n    runs-on: ubuntu-latest\n    steps:\n"
             "      - name: alert\n        env:\n          TOKEN: ${{ secrets.TELEGRAM_OPS_BOT_TOKEN }}\n        run: echo should-never-run\n")
    info = make_repo(tmp_path, {"hand": workflow("Handler", [step("ok", "true")], extra_jobs=extra)})
    res, _ = run_certify(info, tmp_path)
    assert res["verdict"] == "CERTIFIED"


def test_declared_toolchain_that_is_missing_is_not_verified(tmp_path):
    wf = workflow("Py", ["uses: actions/setup-python@v5\nwith:\n  python-version: '2.7'", step("x", "true")])
    info = make_repo(tmp_path, {"py": wf})
    res, out = run_certify(info, tmp_path)
    assert res["verdict"] == "NOT_VERIFIED"
    assert any(p["code"] == "PYTHON_UNAVAILABLE" for p in json.loads((out / "evidence.json").read_text())["gates"][0]["problems"])


def test_a_gate_whose_definition_is_missing_or_invalid_is_not_verified(tmp_path):
    info = make_repo(tmp_path, {"broken": "name: x\non: push\n"})        # no jobs
    res, _ = run_certify(info, tmp_path)
    assert res["verdict"] == "NOT_VERIFIED" and any("no jobs" in p for p in res["problems"])


def test_checkout_failure_modes_are_refused(tmp_path):
    info = make_repo(tmp_path, {"gate_one": workflow("Gate One", [step("ok", "true")])})
    (tmp_path / "dest").mkdir()
    (tmp_path / "dest" / "x").write_text("x")
    with pytest.raises(sandbox.SandboxError):
        sandbox.checkout(Path(info["repo"]), info["cand"], git(Path(info["repo"]), "rev-parse", info["cand"] + "^{tree}"), tmp_path / "dest")
    with pytest.raises(sandbox.SandboxError):
        sandbox.checkout(Path(info["repo"]), "main", "0" * 40, tmp_path / "d2")


def test_checkout_origin_is_the_local_source_so_gates_can_fetch_the_base_without_network(tmp_path):
    """Gates such as the Gateway SAST scope step run `git fetch --depth=1 origin <base>`; origin must resolve from local objects only."""
    info = make_repo(tmp_path, {"gate_one": workflow("Gate One", [step("ok", "true")])})
    repo = Path(info["repo"])
    dest = tmp_path / "dest"
    sandbox.checkout(repo, info["cand"], git(repo, "rev-parse", info["cand"] + "^{tree}"), dest)
    assert git(dest, "remote", "get-url", "origin") == str(repo.resolve())
    git(dest, "fetch", "-q", "--no-tags", "--depth=1", "origin", info["base"])         # the base is not in the depth-1 checkout until fetched
    assert git(dest, "cat-file", "-t", info["base"]) == "commit"
    assert git(dest, "status", "--porcelain") == ""


def test_a_gate_step_can_fetch_the_base_commit_from_origin(tmp_path):
    info = make_repo(tmp_path, {"gate_one": workflow("Gate One", [step("fetch base", f"git fetch -q --no-tags --depth=1 origin {'${{ github.event.pull_request.base.sha }}'}\n"
                                                                    "git cat-file -e \"${{ github.event.pull_request.base.sha }}^{commit}\"")])})
    res, _ = run_certify(info, tmp_path)
    assert res["gates"]["gate_one"] == "PASSED", res


def test_output_directory_is_never_overwritten(tmp_path):
    info = make_repo(tmp_path, {"gate_one": workflow("Gate One", [step("ok", "true")])})
    out = tmp_path / "out"
    out.mkdir()
    (out / "keep").write_text("evidence")
    with pytest.raises(gatedef.GateDefError):
        run_certify(info, tmp_path)


def test_parse_kv_handles_plain_and_multiline_outputs():
    assert runner._parse_kv("a=1\nb=two=2\nmulti<<EOF\nx\ny\nEOF\nc=3\n") == {"a": "1", "b": "two=2", "multi": "x\ny", "c": "3"}


def test_policy_is_strict(tmp_path):
    p = tmp_path / "p.json"
    for bad in ({"schema_version": 1, "limits": {"nope": 1}}, {"schema_version": 1, "limits": {"timeout_scale": 0.5}},
                {"schema_version": 1, "limits": {"timeout_scale": 9}}, {"schema_version": 2}, {"schema_version": 1, "typo": {}}):
        p.write_text(json.dumps(bad))
        with pytest.raises(policy.PolicyError):
            policy.load(p)
    p.write_text(json.dumps({"schema_version": 1, "limits": {"timeout_scale": 2.0}}))
    assert policy.load(p).scale == 2.0


def test_named_secret_grant_reaches_the_step_and_is_redacted_from_its_log(tmp_path):
    """The portable pipeline's optional API keys: granted by NAME to every step, redacted from every log, never in evidence."""
    info = make_repo(tmp_path, {"gate_one": workflow("Gate One", [step("use key", 'echo "key=$OPTIONAL_KEY"\ntest "$OPTIONAL_KEY" = s3cr3t-value-9876')])})
    repo, runner_repo = Path(info["repo"]), REPO
    plan = gatedef.build_plan(repo, runner_repo, candidate=info["cand"], base=info["base"])
    out, work = tmp_path / "o", tmp_path / "w"
    checkout = work / "ws"
    sandbox.checkout(repo, plan.candidate_commit, plan.candidate_tree, checkout)
    rc = runner.RunContext(repo=repo, plan=plan, policy=policy.load(None), out=out, work=work, checkout=checkout,
                           drift=runner.DriftWatch(repo, {}), started_mono=__import__("time").monotonic(), base_env=dict(os.environ),
                           secret_env={"OPTIONAL_KEY": "s3cr3t-value-9876"})
    res = runner.run_gate(rc, plan.gates["gate_one"])
    assert res["status"] == "PASSED", res
    log = next((out / "logs").rglob("*.log")).read_text()
    assert "s3cr3t-value-9876" not in log and "key=" in log
    assert "s3cr3t-value-9876" not in json.dumps(res)
