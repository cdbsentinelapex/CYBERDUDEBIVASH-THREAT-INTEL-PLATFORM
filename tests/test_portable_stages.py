"""Stages 5-8 of the portable pipeline: classification of the real publisher job (static invariants), the step executor over a synthetic
publisher in a throwaway git repository, fail-closed behaviour, observation mode, and generation-bound candidate manifests. Offline;
no network, no GitHub, no secrets, nothing published."""
import json
import os
import subprocess
import textwrap
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from tests.pp_support import REPO
from portable_pipeline import accounting as ACC, candidate as C, cli, exitcodes as X, stages as ST, workspace as W
from portable_pipeline.config import load as load_config
from portable_pipeline.fence import Fence, SlotLedger
from portable_pipeline.state import StateStore
from portable_pipeline.util import iso, utcnow

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX host required: workflow steps are bash")
SLOT = "20261207T1200IST"
WF = ".github/workflows/sentinel-apex.yml"


# ----------------------------------------------------------------------------------------------------------------- real workflow
@pytest.fixture(scope="module")
def real_plan():
    return ST.build_plan(REPO, "HEAD", ST.load_rules())


def test_every_step_of_the_real_publisher_job_is_classified(real_plan):
    doc = real_plan.doc()
    assert doc["ok"], doc["errors"]
    assert not [s for s in doc["steps"] if s["disposition"] == "UNCLASSIFIED"]
    assert doc["warnings"] == [], doc["warnings"]                     # no rule is stale and no executable step is unevaluable
    assert set(ST.REQUIRED_STAGES) <= {int(k) for k in doc["stages"]}
    assert all(doc["stages"][str(n)].get("RUN", 0) > 0 for n in ST.REQUIRED_STAGES)
    assert sum(doc["counts"].values()) == len(doc["steps"])


def test_nothing_that_writes_or_needs_credentials_is_ever_executed(real_plan):
    """The central safety invariant, checked over every step: RUN steps have no required secret and no external write target."""
    rules = ST.load_rules()
    for s in real_plan.doc()["steps"]:
        if s["disposition"] == "RUN":
            assert not s["writes"], s
            # a RUN step may read only an optional key (value supplied by name) or a name absent by design (always empty) - the latter ONLY when the
            # step is continue-on-error (an unauthenticated enricher/collector), never a hard gate
            assert not [n for n in s["secrets"] if n not in rules.optional_secrets and not (n in rules.secrets_absent and s["continue_on_error"])], s
    names = {s["name"] for s in real_plan.doc()["steps"] if s["disposition"] == "PROTECTED_HANDOFF"}
    for must in ("STAGE 3.5 - Upload Intel to Cloudflare R2 (MANDATORY)", "STAGE 5 - Deploy to GitHub Pages", "STAGE 4 - Git Sync (persist metadata review PR)",
                 "STAGE 3.7 - Bust Worker KV Cache"):
        assert must in names, must
    post = [s["name"] for s in real_plan.doc()["steps"] if s["disposition"] == "POST_PUBLICATION"]
    assert "P0 - Customer-ready report fetch-back (HARD FAIL)" in post and all(s["stage"] == 11 for s in real_plan.doc()["steps"] if s["disposition"] == "POST_PUBLICATION")


def test_job_secrets_are_withheld_and_only_the_optional_key_is_readable(real_plan):
    withheld = {w["name"] for w in real_plan.withheld_env}
    assert {"CDB_SOVEREIGN_KEY", "AWS_SECRET_ACCESS_KEY", "GH_TOKEN", "WORKER_ADMIN_SECRET"} <= withheld
    assert "NVD_API_KEY" not in withheld and "NVD_API_KEY" in real_plan.job.env          # optional: readable by name, value supplied at run time
    assert not any("secrets." in v for v in real_plan.job.env.values() if "NVD_API_KEY" not in v)


def test_the_rules_file_is_strict(tmp_path):
    good = json.loads((REPO / "config" / "portable_pipeline_stages.json").read_text())

    def load(mutate):
        d = json.loads(json.dumps(good))
        mutate(d)
        p = tmp_path / "r.json"
        p.write_text(json.dumps(d))
        return ST.load_rules(p)
    ST.load_rules()
    for mutate, code in ((lambda d: d.update(typo=1), "RULES_UNKNOWN_KEYS"), (lambda d: d["rules"][0].update(disposition="MAYBE"), "RULE_DISPOSITION"),
                         (lambda d: d["rules"].append(dict(d["rules"][0])), "RULE_DUPLICATE"),
                         (lambda d: d["rules"][-1].update(stage=3), "RULE_STAGE"), (lambda d: d["rules"][0].update(name_regex="("), "RULE_REGEX"),
                         (lambda d: d.update(budget_minutes=0), "RULES_BUDGET"), (lambda d: d.update(schema="x"), "RULES_SCHEMA"),
                         (lambda d: d["rules"][0].pop("why"), "RULE_SHAPE")):
        with pytest.raises(ST.StageError) as ei:
            load(mutate)
        assert ei.value.code == code


# ----------------------------------------------------------------------------------------------------------------- synthetic publisher
RULES = {
    "schema": "cdb_portable_stage_rules/1", "workflow": WF, "job": "generate-and-sync", "reviewed_workflow_blob_sha256": None,
    "optional_secrets": ["OPTIONAL_KEY"], "budget_minutes": 5, "stages": {},
    "rules": [
        {"id": "host", "name_regex": "^Checkout", "stage": None, "disposition": "HOST_REPLACED", "why": "sealed workspace"},
        {"id": "handoff", "name_regex": "^UPLOAD", "stage": None, "disposition": "PROTECTED_HANDOFF", "why": "publication authority"},
        {"id": "post", "name_regex": "^PROBE", "stage": 11, "disposition": "POST_PUBLICATION", "why": "verify-published"},
        {"id": "s5", "name_regex": "^S5", "stage": 5, "disposition": "RUN", "why": "g"}, {"id": "s6", "name_regex": "^S6", "stage": 6, "disposition": "RUN", "why": "g"},
        {"id": "s7", "name_regex": "^S7", "stage": 7, "disposition": "RUN", "why": "g"}, {"id": "s8", "name_regex": "^S8", "stage": 8, "disposition": "RUN", "why": "g"},
    ],
}

SCRIPTS = {
    "enrich.py": """
        import json, os, pathlib
        p = pathlib.Path("data/stix/feed_manifest.json"); d = json.loads(p.read_text())
        for it in d["items"]: it["enriched"] = True
        p.write_text(json.dumps(d))
        pathlib.Path("data/env_probe.json").write_text(json.dumps({"secret_one": os.environ.get("SECRET_ONE"), "plain": os.environ.get("PLAIN"),
            "optional": os.environ.get("OPTIONAL_KEY"), "workspace": os.environ.get("GITHUB_WORKSPACE")}))
        print("optional key seen by the step:", os.environ.get("OPTIONAL_KEY"))
    """,
    "build_dist.py": """
        import json, pathlib, datetime
        d = json.loads(pathlib.Path("data/stix/feed_manifest.json").read_text())
        out = pathlib.Path("dist/api"); out.mkdir(parents=True, exist_ok=True)
        now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        (out / "feed_manifest.json").write_text(json.dumps({"generated_at": now, "items": d["items"]}))
        pathlib.Path("dist/index.html").write_text("<html>ok</html>")
    """,
    "policy_gate.py": """
        import json, pathlib, sys
        d = json.loads(pathlib.Path("dist/api/feed_manifest.json").read_text())
        sys.exit(0 if all(i.get("enriched") for i in d["items"]) else 1)
    """,
    "verify_dist.py": "import pathlib, sys; sys.exit(0 if pathlib.Path('dist/index.html').is_file() else 1)",
    "r2_upload.py": "import pathlib; pathlib.Path('data/HANDOFF_RAN').write_text('x')",
}


def make_publisher(tmp: Path, *, policy_fails: bool = False, integrity_fails: bool = False, extra_steps: str = "", scripts=None) -> Path:
    repo = tmp / "pub"
    for name, body in {**SCRIPTS, **(scripts or {})}.items():
        p = repo / "scripts" / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(body).lstrip("\n"))
    if policy_fails:
        (repo / "scripts" / "policy_gate.py").write_text("import sys; sys.exit(1)")
    if integrity_fails:
        (repo / "scripts" / "verify_dist.py").write_text("import sys; sys.exit(1)")
    feed = repo / "data" / "stix" / "feed_manifest.json"
    feed.parent.mkdir(parents=True)
    feed.write_text(json.dumps({"items": [{"id": "intel--aaaa", "title": "a"}, {"id": "intel--bbbb", "title": "b"}]}))
    wf = repo / WF
    wf.parent.mkdir(parents=True)
    wf.write_text(textwrap.dedent("""\
        name: publisher
        on: {workflow_dispatch: {}}
        jobs:
          generate-and-sync:
            runs-on: ubuntu-latest
            env:
              SECRET_ONE: ${{ secrets.SECRET_ONE }}
              OPTIONAL_KEY: ${{ secrets.OPTIONAL_KEY }}
              PLAIN: hello
            steps:
              - name: Checkout repository
                uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
              - name: S5 enrich
                run: python3 scripts/enrich.py
              - name: S6 reports
                run: python3 scripts/build_dist.py
              - name: S7 policy
                run: python3 scripts/policy_gate.py
              - name: S8 integrity
                run: python3 scripts/verify_dist.py
              - name: UPLOAD to r2
                run: python3 scripts/r2_upload.py
              - name: S5 enrichment that needs a credential
                env:
                  TOKEN: ${{ secrets.SECRET_ONE }}
                run: touch data/NEEDS_SECRET_RAN
              - name: S6 mirror that writes to r2
                run: aws s3 cp dist s3://bucket && touch data/WRITES_RAN
              - name: PROBE production
                run: touch data/POST_RAN
        """) + extra_steps)
    env = {"GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
           "PATH": os.environ["PATH"], "HOME": str(tmp)}
    for args in (("init", "-q", "-b", "main"), ("add", "-A"), ("commit", "-q", "-m", "publisher")):
        subprocess.run(["git", "-C", str(repo), *args], check=True, env=env, capture_output=True)
    return repo


def rules_file(tmp: Path, **override) -> Path:
    d = {**RULES, **override}
    p = tmp / "rules.json"
    p.write_text(json.dumps(d))
    return p


class Env:
    """A synthetic publisher repo, its sealed workspace, and a state directory holding one committed generation."""

    def __init__(self, tmp: Path, **kw):
        self.tmp = tmp
        self.repo = make_publisher(tmp, **kw)
        self.rules = ST.load_rules(rules_file(tmp))
        self.ws = tmp / "ws"
        W.prepare(self.repo, "HEAD", self.ws, paths=("scripts", "data"))
        self.sd = tmp / "state"
        self.sd.mkdir()
        self.lease = Fence(self.sd).acquire(owner="t")
        StateStore(self.sd / "state").commit(self.ws, self.lease.token, SLOT, reason="ingest")
        self.lease.release()
        self.plan = ST.build_plan(self.repo, "HEAD", self.rules)

    def run(self, name="run", **kw):
        return ST.run_stages(self.plan, self.ws, self.tmp / name, state_dir=self.sd, slot=SLOT, **kw)


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)


def by_name(ev, name):
    return next(s for s in ev["steps"] if s["name"].startswith(name))


def test_classification_demotes_steps_that_need_credentials_or_write(env):
    d = {s["name"]: s for s in env.plan.doc()["steps"]}
    assert d["S5 enrichment that needs a credential"]["disposition"] == "PROTECTED_HANDOFF" and "NEEDS_SECRETS:SECRET_ONE" in d["S5 enrichment that needs a credential"]["reasons"][0]
    assert d["S6 mirror that writes to r2"]["disposition"] == "PROTECTED_HANDOFF" and "WRITES_EXTERNAL" in d["S6 mirror that writes to r2"]["reasons"][0]
    assert d["UPLOAD to r2"]["disposition"] == "PROTECTED_HANDOFF" and d["PROBE production"]["disposition"] == "POST_PUBLICATION"
    assert d["Checkout repository"]["disposition"] == "HOST_REPLACED"


DEPENDENT_STEPS = (
    "      - name: UPLOAD second\n        id: up2\n        run: touch data/UP2_RAN\n"
    "      - name: S7 reads the outcome of the upload\n        id: dep1\n        if: steps.up2.outcome == 'success'\n        run: touch data/DEP1_RAN\n"
    "      - name: S7 reads the outcome of the dependent\n        if: steps['dep1'].conclusion == 'success'\n        run: touch data/DEP2_RAN\n"
    "      - name: Checkout second\n        id: co2\n        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n"
    "      - name: S6 reads a host-satisfied step\n        if: steps.co2.outcome == 'success'\n        run: touch data/HOSTDEP_RAN\n"
    "      - name: S6 reads an unknown step id\n        if: steps.no_such_step.outcome == 'success'\n        run: touch data/UNKNOWN_RAN\n"
)


def test_a_run_step_that_reads_the_outcome_of_a_step_this_pipeline_never_executes_is_not_evaluated_here(tmp_path):
    repo = make_publisher(tmp_path, extra_steps=DEPENDENT_STEPS)
    plan = ST.build_plan(repo, "HEAD", ST.load_rules(rules_file(tmp_path)))
    d = {s["name"]: s for s in plan.doc()["steps"]}
    first, second = d["S7 reads the outcome of the upload"], d["S7 reads the outcome of the dependent"]
    assert first["disposition"] == "PROTECTED_HANDOFF" and first["reasons"][0].startswith("DEPENDS_ON_OUTCOME_OF:up2 ")
    assert second["disposition"] == "PROTECTED_HANDOFF" and second["reasons"][0].startswith("DEPENDS_ON_OUTCOME_OF:dep1 ")   # transitive, bracket form
    assert d["S6 reads a host-satisfied step"]["disposition"] == "RUN"                                                     # host steps are assumed to have succeeded
    assert d["S6 reads an unknown step id"]["disposition"] == "RUN"                                                        # not a step of this job: unchanged behaviour
    assert plan.doc()["assumed_outcomes"] == ["co2"] and plan.seed_steps["co2"]["outcome"] == "success"


def test_demoted_dependents_never_run_and_host_satisfied_conditions_are_evaluated_not_silently_skipped(tmp_path):
    e = Env(tmp_path, extra_steps=DEPENDENT_STEPS)
    ev = e.run()
    assert ev["assumed_outcomes"] == ["co2"]
    ran = {s["name"]: s["status"] for s in ev["steps"]}
    assert ran["S6 reads a host-satisfied step"] == "PASSED"                       # evaluated true against the assumed host outcome, and executed
    assert by_name(ev, "S7 reads the outcome of the upload")["disposition"] == "PROTECTED_HANDOFF"
    assert not (e.ws / "data" / "DEP1_RAN").exists() and not (e.ws / "data" / "DEP2_RAN").exists() and not (e.ws / "data" / "UP2_RAN").exists()
    handoff = {s["name"] for s in ev["steps"] if s["disposition"] == "PROTECTED_HANDOFF"}
    assert {"UPLOAD second", "S7 reads the outcome of the upload", "S7 reads the outcome of the dependent"} <= handoff


def test_a_step_no_rule_covers_fails_the_plan_closed(tmp_path):
    repo = make_publisher(tmp_path, extra_steps="      - name: Brand new unreviewed step\n        run: echo hi\n")
    plan = ST.build_plan(repo, "HEAD", ST.load_rules(rules_file(tmp_path)))
    assert [e["code"] for e in plan.errors] == ["UNCLASSIFIED_STEP"]
    with pytest.raises(ST.StageError) as ei:
        ST.run_stages(plan, tmp_path / "nope", tmp_path / "o", state_dir=None, slot=SLOT)
    assert ei.value.code == "PLAN_NOT_OK"


def test_complete_run_executes_only_run_steps_and_stages_the_dist(env):
    ev = env.run()
    assert ev["status"] == "COMPLETE" and ev["exit_code"] == X.OK and ev["mode"] == "fresh_baseline", ev["problems"]
    assert [s["status"] for s in ev["steps"] if s["disposition"] == "RUN"] == ["PASSED"] * 4
    for marker in ("HANDOFF_RAN", "NEEDS_SECRET_RAN", "WRITES_RAN", "POST_RAN"):                    # handoff / demoted / post steps never executed
        assert not (env.tmp / "run" / "staging" / marker).exists()
    assert (env.tmp / "run" / "staging" / "api" / "feed_manifest.json").is_file()
    assert ev["staging"]["files"] == 2 and ev["staging"]["listing_sha256"] == ST.staging_listing_sha256(env.tmp / "run" / "staging")
    assert ev["counts"]["handoff"] == 3
    assert ev["published"] is False and ev["publishable_by_this_evidence"] is False and ev["evidence_is_publication_authorization"] is False
    assert {h["name"] for h in ev["protected_handoff"]} == {"UPLOAD to r2", "S5 enrichment that needs a credential", "S6 mirror that writes to r2"}
    assert [p["name"] for p in ev["post_publication"]] == ["PROBE production"]
    assert not (env.ws / "dist").exists() and not (env.ws / "data" / "env_probe.json").exists()        # the sealed workspace itself is never mutated
    assert W.verify(env.ws)["ok"]


def test_run_is_bound_to_the_committed_state_generation_and_the_exact_commit(env):
    ev = env.run()
    ptr = StateStore(env.sd / "state").pointer
    assert ev["state"]["generation"] == ptr["generation"] and ev["state"]["source"] == "state_store"
    assert ev["workspace"]["commit"] == W.verify(env.ws)["commit"] == env.plan.commit
    assert ev["plan"]["plan_sha256"] == env.plan.doc()["plan_sha256"] and ev["plan"]["rules_sha256"] == env.rules.sha256
    # a plan from a different commit cannot run on this workspace. The other repository must differ in CONTENT: two identical mini repositories committed within the same
    # second get the same commit id (author/committer time has one-second resolution), which made this test pass or fail with machine speed.
    other = make_publisher(env.tmp / "other", scripts={"distinct_marker.py": "MARKER = 'a different publisher commit'\n"})
    plan2 = ST.build_plan(other, "HEAD", env.rules)
    with pytest.raises(ST.StageError) as ei:
        ST.run_stages(plan2, env.ws, env.tmp / "r2", state_dir=env.sd, slot=SLOT)
    assert ei.value.code == "PLAN_WORKSPACE_MISMATCH"


def test_secrets_never_reach_steps_but_a_named_optional_key_does_and_is_redacted(env, monkeypatch):
    monkeypatch.setenv("SECRET_ONE", "super-secret-1111")
    monkeypatch.setenv("OPTIONAL_KEY", "optional-key-2222")
    ev = env.run()
    assert ev["status"] == "COMPLETE" and ev["secrets_granted_by_name"] == ["OPTIONAL_KEY"]
    probe = json.loads((env.tmp / "run" / "staging" / ".." / "staging" / "api" / "feed_manifest.json").read_text())
    assert probe["items"]                                                                                  # sanity: the dist was produced from the enriched feed
    log = (env.tmp / "run" / by_name(ev, "S5 enrich")["log"]).read_text()
    assert "optional-key-2222" not in log and "super-secret-1111" not in log
    assert "super-secret-1111" not in json.dumps(ev) and "optional-key-2222" not in json.dumps(ev)
    assert ev["job_env_withheld"] == [{"name": "SECRET_ONE", "reason": "secret"}]


def test_the_optional_key_is_absent_when_the_host_does_not_provide_it(env, monkeypatch):
    monkeypatch.delenv("OPTIONAL_KEY", raising=False)
    monkeypatch.delenv("SECRET_ONE", raising=False)
    assert env.run()["secrets_granted_by_name"] == []


@pytest.mark.parametrize("kw,stage,code", [({"policy_fails": True}, 7, X.POLICY_VIOLATION), ({"integrity_fails": True}, 8, X.INTEGRITY_FAILURE)])
def test_a_failed_policy_or_integrity_gate_blocks_with_the_hold_exit_code_and_no_staging(tmp_path, kw, stage, code):
    e = Env(tmp_path, **kw)
    ev = e.run()
    assert ev["status"] == "FAILED" and ev["exit_code"] == code and ev["exit_code"] in X.HOLD_CODES
    assert [s["stage"] for s in ev["steps"] if s["status"] == "FAILED"] == [stage]
    assert ev["staging"]["path"] is None and not (tmp_path / "run" / "staging").exists()
    assert ev["published"] is False


def test_unproven_stages_are_not_verified_never_a_pass(tmp_path):
    rules = dict(RULES)
    rules["rules"] = [r for r in RULES["rules"] if r["id"] != "s8"] + [{"id": "s8", "name_regex": "^S8", "stage": 8, "disposition": "HOST_REPLACED", "why": "x"}]
    e = Env(tmp_path)
    plan = ST.build_plan(e.repo, "HEAD", ST.load_rules(rules_file(tmp_path, rules=rules["rules"])))
    assert [x["code"] for x in plan.errors] == ["STAGE_EMPTY"]                                            # a plan with no integrity stage cannot even start


def test_a_missing_dist_is_not_verified(tmp_path):
    e = Env(tmp_path, scripts={"build_dist.py": "print('built nothing')", "policy_gate.py": "pass", "verify_dist.py": "pass"})
    ev = e.run()
    assert ev["status"] == "NOT_VERIFIED" and any(p["code"] == "DIST_MISSING" for p in ev["problems"]) and ev["exit_code"] == X.COLLECTION_BLOCKED
    assert ev["staging"]["path"] is None


def test_fresh_baseline_requires_a_committed_state_generation_and_a_slot(env, tmp_path):
    with pytest.raises(ST.StageError) as ei:
        ST.run_stages(env.plan, env.ws, tmp_path / "x", state_dir=tmp_path / "no-state", slot=SLOT)
    assert ei.value.code == "NO_STATE_GENERATION"
    with pytest.raises(ST.StageError) as ei:
        env.run(mode="bogus")
    assert ei.value.code == "MODE"


def test_stale_baseline_observation_needs_separate_authorization_and_is_never_publishable(env):
    with pytest.raises(ST.StageError) as ei:
        env.run(mode=ST.MODE_OBSERVATION)
    assert ei.value.code == "OBSERVATION_UNAUTHORIZED"
    with pytest.raises(ST.StageError):
        env.run(authorization_ref="owner-approval-2026-12-07")                                             # an authorization makes no sense for a fresh run
    auth = env.tmp / "auth.txt"
    auth.write_text("owner approves a stale-baseline observation")
    ev = env.run(mode=ST.MODE_OBSERVATION, authorization_ref="owner-approval-2026-12-07", authorization_file=auth)
    assert ev["status"] == "COMPLETE" and ev["mode"] == "stale_baseline_observation" and ev["exit_code"] == X.PREPARED_NOT_PUBLISHED
    assert ev["observation_authorization"]["ref"] == "owner-approval-2026-12-07" and len(ev["observation_authorization"]["file_sha256"]) == 64
    assert ev["publishable_by_this_evidence"] is False


# ----------------------------------------------------------------------------------------------------------------- CLI
def run_cli(capsys, *argv):
    rc = cli.main(list(argv))
    out = capsys.readouterr().out
    return rc, json.loads(out)                                                                              # stdout must be exactly one JSON document


def test_cli_stages_plan_is_offline_and_fail_closed(capsys, tmp_path):
    rc, doc = run_cli(capsys, "stages-plan", "--repo", str(REPO), "--commit", "HEAD", "--steps")
    assert rc == X.OK and doc["reason"] == "PLAN_OK" and doc["published"] is False and len(doc["summary"]["steps"]) == sum(doc["summary"]["counts"].values())
    repo = make_publisher(tmp_path, extra_steps="      - name: Unreviewed\n        run: echo\n")
    rc, doc = run_cli(capsys, "stages-plan", "--repo", str(repo), "--rules", str(rules_file(tmp_path)))
    assert rc == X.PREFLIGHT_BLOCKED and doc["reason"] == "PLAN_BLOCKED" and doc["summary"]["errors"][0]["code"] == "UNCLASSIFIED_STEP"
    rc, doc = run_cli(capsys, "stages-plan", "--repo", str(REPO), "--rules", str(tmp_path / "missing.json"))
    assert rc == X.PREFLIGHT_BLOCKED and doc["reason"] == "RULES_UNREADABLE"


def test_cli_stages_run_requires_a_committed_slot_and_holds_the_fence(capsys, env):
    base = ["stages-run", "--workspace", str(env.ws), "--state-dir", str(env.sd), "--slot", SLOT, "--repo", str(env.repo), "--rules", str(env.tmp / "rules.json")]
    rc, doc = run_cli(capsys, *base)
    assert rc == X.PREFLIGHT_BLOCKED and doc["reason"] == "SLOT_NOT_COMMITTED"
    led = SlotLedger(env.sd)
    lease = Fence(env.sd).acquire(owner="ingest")
    led.begin(SLOT, lease.token)
    led.finish(SLOT, "COMMITTED", token=lease.token)
    rc, doc = run_cli(capsys, *base)                                                                          # fence still held by "ingest"
    assert rc == X.LOCKED and doc["reason"] == "LOCKED"
    lease.release()
    rc, doc = run_cli(capsys, *base, "--out", str(env.tmp / "cli-run"))
    assert rc == X.OK and doc["status"] == "OK" and doc["summary"]["status"] == "COMPLETE" and doc["published"] is False
    assert doc["summary"]["staging_files"] == 2 and Path(doc["summary"]["evidence_path"]).is_file()
    rc, doc = run_cli(capsys, *base, "--mode", "stale_baseline_observation", "--out", str(env.tmp / "cli-obs"))
    assert rc == X.POLICY_VIOLATION and doc["reason"] == "OBSERVATION_UNAUTHORIZED"


# ----------------------------------------------------------------------------------------------------------------- candidate binding
@pytest.fixture(scope="module")
def real_ws(tmp_path_factory):
    d = tmp_path_factory.mktemp("stage-cand") / "ws"
    W.prepare(REPO, "HEAD", d, paths=("scripts", "config"))
    return d


def feed_tree(root: Path, generated_at: str) -> Path:
    (root / "api").mkdir(parents=True)
    doc = {"generated_at": generated_at, "count": 1, "items": [{"id": "intel--aaaaaaaa", "title": "clear advisory", "tlp": "TLP:CLEAR", "severity": "HIGH"}]}
    (root / "api" / "feed_manifest.json").write_text(json.dumps(doc))
    (root / "api" / "feed.json").write_text(json.dumps(doc))
    return root


def build(real_ws, tmp_path, staging, **kw):
    return C.build(real_ws, staging, tmp_path / "cands", slot=SLOT, fence_token=7, commit=W.verify(real_ws)["commit"], ingest_status="COMMITTED",
                   ingest_evidence_sha256="a" * 64, newest_source_item_at=None, synthetic=False, cfg=kw.pop("cfg", None) or load_config(None).candidate,
                   max_age_minutes=60, **kw)


def test_candidate_manifest_records_mode_and_stage_binding_additively(real_ws, tmp_path):
    staging = feed_tree(tmp_path / "st", iso(utcnow()))
    plain = build(real_ws, tmp_path, staging)["manifest"]
    assert plain["mode"] == "fresh_baseline" and plain["stages"] is None and plain["publishable"] is True              # pre-stages contract unchanged
    blk = {"evidence_sha256": "b" * 64, "status": "COMPLETE", "mode": "fresh_baseline"}
    bound = build(real_ws, tmp_path, staging, stages=blk)["manifest"]
    assert bound["stages"] == blk and bound["publishable"] is True and bound["candidate_id"] == plain["candidate_id"]  # id depends on slot/fence/commit/files only


def test_observation_candidates_can_never_be_publishable(real_ws, tmp_path):
    staging = feed_tree(tmp_path / "st", iso(utcnow()))
    m = build(real_ws, tmp_path, staging, mode="stale_baseline_observation", observation_authorization={"ref": "owner-approval-2026-12-07"},
              stages={"evidence_sha256": "b" * 64, "status": "COMPLETE", "mode": "stale_baseline_observation"})["manifest"]
    assert m["publishable"] is False and "STALE_BASELINE_OBSERVATION" in m["publishable_reasons_blocked"] and m["mode"] == "stale_baseline_observation"


def test_requiring_stage_evidence_blocks_a_candidate_that_has_none(real_ws, tmp_path):
    staging = feed_tree(tmp_path / "st", iso(utcnow()))
    cfg = C.CandidateConfig.from_dict({"require_stage_evidence": True})
    assert "NO_STAGE_EVIDENCE" in build(real_ws, tmp_path, staging, cfg=cfg)["manifest"]["publishable_reasons_blocked"]
    assert build(real_ws, tmp_path, staging, cfg=cfg, stages={"evidence_sha256": "b" * 64})["manifest"]["publishable"] is True


def good_stage_evidence(real_ws, stage_dir, **over):
    ev = {"schema": ST.SCHEMA_EVIDENCE, "mode": "fresh_baseline", "slot": SLOT, "status": "COMPLETE", "published": False, "evidence_is_publication_authorization": False,
          "workspace": {"commit": W.verify(real_ws)["commit"]}, "state": {"generation": "g00000001-" + SLOT}, "plan": {"plan_sha256": "c" * 64},
          "staging": {"listing_sha256": ST.staging_listing_sha256(stage_dir)}, "observation_authorization": None,
          "accounting": ACC.account([], {}, ())}
    ev.update(over)
    return ev


def test_check_evidence_rejects_every_binding_mismatch(real_ws, tmp_path):
    staging = feed_tree(tmp_path / "st", iso(utcnow()))
    p = tmp_path / "ev.json"
    commit = W.verify(real_ws)["commit"]
    p.write_text(json.dumps(good_stage_evidence(real_ws, staging)))
    assert ST.check_evidence(p, slot=SLOT, workspace_commit=commit)[1] == []
    for over, why in (({"slot": "20261207T0800IST"}, "STAGE_EVIDENCE_SLOT"), ({"workspace": {"commit": "d" * 40}}, "STAGE_EVIDENCE_WORKSPACE_COMMIT"),
                      ({"status": "FAILED"}, "STAGE_EVIDENCE_FAILED"), ({"schema": "x"}, "STAGE_EVIDENCE_SCHEMA"), ({"mode": "other"}, "STAGE_EVIDENCE_MODE"),
                      ({"published": True}, "STAGE_EVIDENCE_CLAIMS_PUBLICATION"), ({"evidence_is_publication_authorization": True}, "STAGE_EVIDENCE_CLAIMS_PUBLICATION"),
                      # P0-F: evidence that predates failure accounting, whose counts do not reconcile, or that records a mandatory failure cannot back a candidate
                      ({"accounting": None}, "STAGE_EVIDENCE_NO_ACCOUNTING"),
                      ({"accounting": {**ACC.account([], {}, ()), "reconciles": False}}, "STAGE_EVIDENCE_COUNTS_DO_NOT_RECONCILE"),
                      ({"accounting": {**ACC.account([], {}, ()), "mandatory_failures": [{"index": 1}]}}, "STAGE_EVIDENCE_MANDATORY_STEP")):
        p.write_text(json.dumps(good_stage_evidence(real_ws, staging, **over)))
        assert why in ST.check_evidence(p, slot=SLOT, workspace_commit=commit)[1], over
    p.write_text("{not json")
    assert ST.check_evidence(p, slot=SLOT, workspace_commit=commit)[1][0].startswith("STAGE_EVIDENCE_UNREADABLE")


def test_cli_build_candidate_binds_payload_state_generation_and_mode(capsys, real_ws, tmp_path):
    sd = tmp_path / "state"
    sd.mkdir()
    lease = Fence(sd).acquire(owner="ingest")
    led = SlotLedger(sd)
    led.begin(SLOT, lease.token)
    led.finish(SLOT, "COMMITTED", token=lease.token)
    lease.release()
    staging = feed_tree(tmp_path / "st", iso(utcnow()))
    commit = W.verify(real_ws)["commit"]
    ingest = tmp_path / "ingest.json"
    ingest.write_text(json.dumps({"schema": "cdb_ingest_evidence/1", "slot": SLOT, "status": "COMMITTED", "dry_run": False, "workspace": {"commit": commit},
                                  "state_commit": {"generation": "g00000001-" + SLOT}, "collection": {"newest_source_item_at": iso(utcnow())}}))
    sev = tmp_path / "stage-evidence.json"
    base = ["build-candidate", "--workspace", str(real_ws), "--state-dir", str(sd), "--staging", str(staging), "--slot", SLOT, "--ingest-evidence", str(ingest),
            "--stage-evidence", str(sev)]
    sev.write_text(json.dumps(good_stage_evidence(real_ws, staging)))
    rc, doc = run_cli(capsys, *base, "--out-root", str(tmp_path / "c1"))
    assert rc == X.PREPARED_NOT_PUBLISHED and doc["summary"]["mode"] == "fresh_baseline" and doc["summary"]["publishable"] is True, doc
    assert len(doc["summary"]["stage_evidence_sha256"]) == 64
    for over, reason_part in (({"state": {"generation": "g99999999-x"}}, "STAGE_EVIDENCE_STATE_GENERATION"),
                              ({"staging": {"listing_sha256": "e" * 64}}, "STAGING_DIFFERS_FROM_STAGE_EVIDENCE"), ({"status": "FAILED"}, "STAGE_EVIDENCE_FAILED")):
        sev.write_text(json.dumps(good_stage_evidence(real_ws, staging, **over)))
        rc, doc = run_cli(capsys, *base, "--out-root", str(tmp_path / "c2"))
        assert rc == X.INTEGRITY_FAILURE and doc["reason"] == "STAGE_EVIDENCE_REJECTED" and reason_part in doc["detail"], (over, doc)
    sev.write_text(json.dumps(good_stage_evidence(real_ws, staging)))
    rc, doc = run_cli(capsys, *base, "--stage-evidence-sha256", "0" * 64, "--out-root", str(tmp_path / "c3"))
    assert rc == X.INTEGRITY_FAILURE and doc["reason"] == "STAGE_EVIDENCE_HASH_MISMATCH"
    sev.write_text(json.dumps(good_stage_evidence(real_ws, staging, mode="stale_baseline_observation", state={"generation": None},
                                                  observation_authorization={"ref": "owner-approval-2026-12-07", "file_sha256": None})))
    rc, doc = run_cli(capsys, *base, "--out-root", str(tmp_path / "c4"))
    assert rc == X.COLLECTION_BLOCKED and doc["reason"] == "CANDIDATE_NOT_PUBLISHABLE" and doc["summary"]["mode"] == "stale_baseline_observation"
    assert "STALE_BASELINE_OBSERVATION" in doc["summary"]["blocked_reasons"]


# ----------------------------------------------------------------------------------------------------------------- bridges
# A bridge is a RUN step the rules file adds after an anchor step: it runs an orchestrator stage that the PORTED ingest does not cover.
BRIDGE = {"id": "b.probe", "after_regex": "^S5 enrich$", "name": "BRIDGE probe", "stage": 5, "timeout_minutes": 2,
          "run": "python3 scripts/bridge_probe.py", "why": "a post-collection orchestrator stage the ingest does not port"}
BRIDGE_PROBE = """
    import json, pathlib, sys
    p = pathlib.Path("data/stix/feed_manifest.json"); d = json.loads(p.read_text())
    if not all(i.get("enriched") for i in d["items"]):      # the anchor step has not run before the bridge: order is wrong
        sys.exit(7)
    for it in d["items"]: it["bridged"] = True
    p.write_text(json.dumps(d))
"""


def with_bridges(e: Env, *bridges) -> Env:
    e.rules = ST.load_rules(rules_file(e.tmp, bridges=list(bridges)))
    e.plan = ST.build_plan(e.repo, "HEAD", e.rules)
    return e


def test_the_bridge_rules_are_strict(tmp_path):
    good = json.loads((REPO / "config" / "portable_pipeline_stages.json").read_text())

    def load(mutate):
        d = json.loads(json.dumps(good))
        mutate(d)
        p = tmp_path / "r.json"
        p.write_text(json.dumps(d))
        return ST.load_rules(p)
    for mutate, code in ((lambda d: d["bridges"][0].update(typo=1), "BRIDGE_SHAPE"), (lambda d: d["bridges"][0].pop("why"), "BRIDGE_SHAPE"),
                         (lambda d: d["bridges"][1].update(id=d["bridges"][0]["id"]), "BRIDGE_DUPLICATE"),
                         (lambda d: d["bridges"][0].update(id=d["rules"][0]["id"]), "BRIDGE_DUPLICATE"),
                         (lambda d: d["bridges"][0].update(stage=3), "BRIDGE_STAGE"), (lambda d: d["bridges"][0].update(stage=11), "BRIDGE_STAGE"),
                         (lambda d: d["bridges"][0].update(run="  "), "BRIDGE_RUN"),
                         (lambda d: d["bridges"][0].update(run="echo ${{ secrets.GH_TOKEN }}"), "BRIDGE_RUN"),
                         (lambda d: d["bridges"][0].update(timeout_minutes=0), "BRIDGE_TIMEOUT"), (lambda d: d["bridges"][0].update(timeout_minutes=121), "BRIDGE_TIMEOUT"),
                         (lambda d: d["bridges"][0].update(after_regex="("), "BRIDGE_REGEX")):
        with pytest.raises(ST.StageError) as ei:
            load(mutate)
        assert ei.value.code == code, (code, ei.value.code)
    assert load(lambda d: d.pop("bridges")).bridges == ()                                   # a rules file without bridges keeps its previous meaning


def test_the_real_plan_runs_the_orchestrator_feed_and_report_stages_in_the_orchestrators_own_order(real_plan):
    from portable_pipeline import orchestrator_bridge as OB
    steps = real_plan.steps
    bridged = [s for s in steps if s.index >= ST.BRIDGE_INDEX_BASE]
    assert [s.rule for s in bridged] == ["orchestrator.feed_sync", "orchestrator.html_reports", "orchestrator.feed_sync_final"]
    assert all(s.disposition == "RUN" and s.stage in (5, 6) and s.reasons[0].startswith("BRIDGE after step ") for s in bridged)
    pos = {s.index: n for n, s in enumerate(steps)}
    anchor = next(s for s in steps if s.name.startswith("STAGE 1-3 - Master Pipeline Orchestrator"))
    assert anchor.disposition == "PORTED"
    first = pos[bridged[0].index]
    assert pos[anchor.index] + 1 == first and [pos[s.index] for s in bridged] == [first, first + 1, first + 2]    # directly after the step they complete
    assert steps[first + 3].index > anchor.index and steps[first + 3].index < ST.BRIDGE_INDEX_BASE                  # the rest of the job follows unchanged
    # every bridged command names exactly one allowlisted orchestrator stage; the sync runs before and after the report stage, as run_pipeline.py main() does
    called = [s.name.split("Stage ")[1].split(" ")[0] for s in bridged]
    assert called == ["3.9", "3.6", "3.9"]
    cmds = [b["run"] for b in real_plan.rules.bridges]
    assert cmds == ["python3 ops/portable_pipeline/orchestrator_bridge.py " + n for n in ("stage_sync_root_feed_json", "stage_html_reports", "stage_sync_root_feed_json")]
    assert {c.rsplit(" ", 1)[1] for c in cmds} <= set(OB.ALLOWED)
    assert [x.index for x in real_plan.job.steps if x.index >= ST.BRIDGE_INDEX_BASE] == [s.index for s in bridged]    # the executor receives them
    assert real_plan.errors == []


def test_a_bridge_runs_after_its_anchor_and_before_the_rest_and_its_output_reaches_later_steps(tmp_path):
    e = with_bridges(Env(tmp_path, scripts={"bridge_probe.py": BRIDGE_PROBE}), BRIDGE)
    names = [s.name for s in e.plan.steps]
    assert names[names.index("S5 enrich") + 1] == "BRIDGE probe" and names[names.index("S5 enrich") + 2] == "S6 reports"
    ev = e.run()
    assert ev["status"] == "COMPLETE" and ev["exit_code"] == X.OK, ev["problems"]
    ran = [s["name"] for s in ev["steps"] if s["disposition"] == "RUN"]
    assert ran == ["S5 enrich", "BRIDGE probe", "S6 reports", "S7 policy", "S8 integrity"]
    assert by_name(ev, "BRIDGE probe")["status"] == "PASSED" and by_name(ev, "BRIDGE probe")["stage"] == 5
    staged = json.loads((tmp_path / "run" / "staging" / "api" / "feed_manifest.json").read_text())
    assert all(i.get("bridged") and i.get("enriched") for i in staged["items"])
    assert not (e.ws / "data" / "stix" / "feed_manifest.json").read_text().count("bridged")          # the sealed workspace itself is never mutated
    assert W.verify(e.ws)["ok"]


def test_a_failing_bridge_fails_the_stage_closed_and_stages_nothing(tmp_path):
    e = with_bridges(Env(tmp_path, scripts={"bridge_probe.py": "import sys; sys.exit(3)"}), BRIDGE)
    ev = e.run()
    assert ev["status"] == "FAILED" and ev["exit_code"] == X.COLLECTION_BLOCKED      # a stage 5/6 failure is the same class as a failed collection step
    assert [s["name"] for s in ev["steps"] if s["status"] == "FAILED"] == ["BRIDGE probe"]
    assert ev["staging"]["path"] is None and not (tmp_path / "run" / "staging").exists() and ev["published"] is False


def test_a_bridge_cannot_smuggle_a_write_or_a_credential_and_must_anchor_on_a_real_step(tmp_path):
    e = Env(tmp_path)
    for bridge, code in (({**BRIDGE, "run": "aws s3 cp dist s3://bucket"}, "BRIDGE_UNSAFE"),
                         ({**BRIDGE, "after_regex": "^no such step$"}, "BRIDGE_ANCHOR_MISSING")):
        plan = with_bridges(e, bridge).plan
        assert [x["code"] for x in plan.errors] == [code]
        with pytest.raises(ST.StageError) as ei:
            e.run()
        assert ei.value.code == "PLAN_NOT_OK"
        assert not any(s.index >= ST.BRIDGE_INDEX_BASE for s in plan.steps)                         # nothing from the rejected bridge is planned


# ----------------------------------------------------------------------------------------------------------------- secrets absent by design
# The production collectors/enrichers that capture provenance (STAGE 3.1.13/14/15) reference GH_TOKEN / OTX_API_KEY only as OPTIONAL rate-limit or
# opt-in keys, yet any secret reference demoted them to the protected phase, so the portable flow never ran the evidence-capturing collector. A name listed
# under ``secrets_absent_by_design`` reads as the empty string for a continue-on-error step; its value is never supplied from the host, and a hard gate that
# references it stays with the protected authority.
ABSENT_PROBE = """
    import json, os, pathlib
    pathlib.Path("dist/api").mkdir(parents=True, exist_ok=True)
    pathlib.Path("dist/api/absent_probe.json").write_text(json.dumps({"TOKEN": os.environ.get("TOKEN"), "ABSENT_ONE": os.environ.get("ABSENT_ONE")}))
"""
ABSENT_STEPS = (
    "      - name: S5 unauthenticated collector\n        continue-on-error: true\n        env:\n          TOKEN: ${{ secrets.ABSENT_ONE }}\n        run: python3 scripts/absent_probe.py\n"
    "      - name: S5 hard gate that expects the credential\n        env:\n          TOKEN: ${{ secrets.ABSENT_ONE }}\n        run: touch data/HARD_GATE_RAN\n"
)


def with_absent(e: Env, *names) -> Env:
    e.rules = ST.load_rules(rules_file(e.tmp, secrets_absent_by_design=list(names)))
    e.plan = ST.build_plan(e.repo, "HEAD", e.rules)
    return e


def test_the_absent_secret_rules_are_strict(tmp_path):
    good = json.loads((REPO / "config" / "portable_pipeline_stages.json").read_text())

    def load(mutate):
        d = json.loads(json.dumps(good))
        mutate(d)
        p = tmp_path / "r.json"
        p.write_text(json.dumps(d))
        return ST.load_rules(p)
    for mutate in (lambda d: d.update(secrets_absent_by_design="GH_TOKEN"), lambda d: d.update(secrets_absent_by_design=["gh_token"]),
                   lambda d: d.update(secrets_absent_by_design=["GH_TOKEN", "GH_TOKEN"]), lambda d: d.update(secrets_absent_by_design=[1]),
                   lambda d: d.update(secrets_absent_by_design=["NVD_API_KEY"]),                                    # optional (value supplied) AND absent: contradictory
                   lambda d: d.update(secrets_absent_by_design=["BAD NAME"])):
        with pytest.raises(ST.StageError) as ei:
            load(mutate)
        assert ei.value.code == "RULES_SECRETS_ABSENT"
    assert load(lambda d: d.pop("secrets_absent_by_design")).secrets_absent == ()                                    # a rules file without the key keeps its meaning


def test_the_real_plan_runs_the_unauthenticated_collectors_and_keeps_every_hard_gate_protected(real_plan):
    steps = {s.index: s for s in real_plan.steps}
    for idx in (46, 47, 48):                                                                                         # multi-source collector, OSV fallback, exploit maturity
        s = steps[idx]
        assert s.disposition == "RUN" and s.stage == 5 and s.continue_on_error and s.reasons[0].startswith("SECRETS_ABSENT_BY_DESIGN:GH_TOKEN"), (idx, s.reasons)
    assert "OTX_API_KEY" in steps[46].reasons[0]
    assert steps[41].disposition == "PROTECTED_HANDOFF" and "NEEDS_SECRETS" in steps[41].reasons[0]                  # not continue-on-error: never runs without its keys
    absent = set(real_plan.rules.secrets_absent)
    assert absent == {"GH_TOKEN", "OTX_API_KEY", "THREATFOX_API_KEY"}
    # the only RUN steps that may read an absent name are enrichers/collectors whose failure the job tolerates
    for s in real_plan.steps:
        if s.disposition == "RUN" and absent & set(s.secrets):
            assert s.continue_on_error, s.name
    assert real_plan.doc()["secrets_absent_by_design"] == list(real_plan.rules.secrets_absent)
    assert real_plan.errors == []


def test_an_absent_secret_reads_as_empty_even_when_the_host_has_it_and_a_hard_gate_stays_protected(tmp_path, monkeypatch):
    monkeypatch.setenv("ABSENT_ONE", "host-value-that-must-never-reach-a-step")
    monkeypatch.setenv("TOKEN", "host-token-that-must-never-reach-a-step")
    e = with_absent(Env(tmp_path, extra_steps=ABSENT_STEPS, scripts={"absent_probe.py": ABSENT_PROBE}), "ABSENT_ONE")
    d = {s["name"]: s for s in e.plan.doc()["steps"]}
    assert d["S5 unauthenticated collector"]["disposition"] == "RUN" and d["S5 unauthenticated collector"]["reasons"][0].startswith("SECRETS_ABSENT_BY_DESIGN:ABSENT_ONE")
    assert d["S5 hard gate that expects the credential"]["disposition"] == "PROTECTED_HANDOFF"
    assert d["S5 hard gate that expects the credential"]["reasons"][0].startswith("NEEDS_SECRETS:ABSENT_ONE")
    ev = e.run()
    assert ev["status"] == "COMPLETE", ev["problems"]
    seen = json.loads((tmp_path / "run" / "staging" / "api" / "absent_probe.json").read_text())
    assert seen == {"TOKEN": "", "ABSENT_ONE": None}                                                                 # the expression is empty; the host variable never reaches the step
    assert "ABSENT_ONE" not in ev["secrets_granted_by_name"] and ev["secrets_absent_by_design"] == ["ABSENT_ONE"]
    assert not (e.ws / "data" / "HARD_GATE_RAN").exists() and "host-value-that-must-never-reach-a-step" not in json.dumps(ev)


def test_without_the_rules_key_the_same_steps_are_protected(tmp_path):
    e = Env(tmp_path, extra_steps=ABSENT_STEPS, scripts={"absent_probe.py": ABSENT_PROBE})
    d = {s["name"]: s for s in e.plan.doc()["steps"]}
    assert d["S5 unauthenticated collector"]["disposition"] == "PROTECTED_HANDOFF" and "NEEDS_SECRETS:ABSENT_ONE" in d["S5 unauthenticated collector"]["reasons"][0]
