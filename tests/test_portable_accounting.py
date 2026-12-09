"""P0-F: failure accounting of the stage run. Every step lands in exactly one outcome class; a continue-on-error step that failed is visible and is never a
pass; a step the rules declare mandatory keeps its blocking effect whatever the workflow's continue-on-error says; the totals reconcile with the step list.
Offline: pure unit tests plus the synthetic publisher of ``test_portable_stages``. Nothing is published."""
import json
import os
from pathlib import Path

import pytest

from tests.pp_support import REPO
from tests.test_portable_stages import Env, SLOT, by_name, rules_file, run_cli
from portable_pipeline import accounting as ACC, exitcodes as X, stages as ST

pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX host required: workflow steps are bash")


# --------------------------------------------------------------------------------------------------------------------- pure classification
def rec(i, status, *, disposition="RUN", stage=5, coe=False, ann=0, name=None):
    return {"index": i, "name": name or f"step {i}", "stage": stage, "disposition": disposition, "status": status, "continue_on_error": coe,
            "error_annotations": ann, "exit_code": 0 if status == "PASSED" else 1, "reason": "", "log": f"logs/{i}.log"}


MANDATORY = {"rule": "r", "class": "security", "why": "documented as a hard gate"}


@pytest.mark.parametrize("record, mandatory, expected", [
    (rec(1, "PASSED"), None, ACC.PASS),
    (rec(1, "FAILED"), None, ACC.FAIL),
    (rec(1, "FAILED", coe=True), None, ACC.OPTIONAL_DEGRADED),                       # the original defect: a failed continue-on-error step was in no count at all
    (rec(1, "PASSED", coe=True, ann=2), None, ACC.OPTIONAL_DEGRADED),                # exit 0 but it printed ::error:: - a masked failure is not a pass
    (rec(1, "PASSED", ann=1), None, ACC.OPTIONAL_DEGRADED),
    (rec(1, "SKIPPED"), None, ACC.APPROVED_SKIP),
    (rec(1, "NOT_RUN"), None, ACC.UNEXECUTED),                                       # the job stopped before this step
    (rec(1, "TIMEOUT"), None, ACC.NOT_VERIFIED),
    (rec(1, "TIMEOUT", coe=True), None, ACC.NOT_VERIFIED),                           # a timeout is never optional: no result was established
    (rec(1, "UNSUPPORTED"), None, ACC.NOT_VERIFIED),
    (rec(1, "ERROR"), None, ACC.NOT_VERIFIED),
    (rec(1, "LOG_LIMIT"), None, ACC.NOT_VERIFIED),
    (rec(1, "SOMETHING_NEW"), None, ACC.NOT_VERIFIED),                               # a status this module does not know is never counted as a pass
    (rec(1, "NOT_EXECUTED", disposition="PROTECTED_HANDOFF"), None, ACC.PROTECTED_HANDOFF),
    (rec(1, "NOT_EXECUTED", disposition="POST_PUBLICATION"), None, ACC.POST_PUBLICATION),
    (rec(1, "NOT_EXECUTED", disposition="HOST_REPLACED"), None, ACC.HOST_REPLACED),
    (rec(1, "NOT_EXECUTED", disposition="PORTED"), None, ACC.PORTED),
    (rec(1, "FAILED", coe=True), MANDATORY, ACC.MANDATORY_FAILURE),                  # continue-on-error does not weaken a mandatory step
    (rec(1, "FAILED"), MANDATORY, ACC.MANDATORY_FAILURE),
    (rec(1, "PASSED", coe=True, ann=1), MANDATORY, ACC.MANDATORY_FAILURE),           # the workflow wrapper swallowed the exit code; the annotation reveals it
    (rec(1, "PASSED", coe=True), MANDATORY, ACC.PASS),
    (rec(1, "SKIPPED"), MANDATORY, ACC.UNEXECUTED),                                  # a gate that did not run is not a pass
    (rec(1, "TIMEOUT", coe=True), MANDATORY, ACC.NOT_VERIFIED),
])
def test_every_step_state_maps_to_exactly_one_class(record, mandatory, expected):
    assert ACC.classify(record, mandatory) == expected


def test_there_are_eleven_distinct_classes_and_the_owner_list_is_covered():
    assert len(set(ACC.CLASSES)) == len(ACC.CLASSES) == 11
    for needed in ("PASS", "FAIL", "OPTIONAL_DEGRADED", "APPROVED_SKIP", "PROTECTED_HANDOFF", "POST_PUBLICATION", "HOST_REPLACED", "PORTED", "UNEXECUTED", "MANDATORY_FAILURE"):
        assert needed in ACC.CLASSES


def test_error_annotations_are_counted_only_as_workflow_commands():
    log = (b"::error::drift detected\n"
           b"::error file=a.py,line=3::bad\n"
           b"  ::error::indented is not a command\n"
           b"echo ::error::mid-line is not a command\n"
           b"::warning::just a warning\n"
           b"::errors::not the command\n"
           b"plain text\n")
    assert ACC.count_error_annotations(log) == 2
    assert ACC.count_error_annotations(b"") == 0 and ACC.count_error_annotations(None) == 0


def test_the_summary_that_read_141_passed_and_one_failure_now_shows_every_failure():
    """The reported defect: 141 passes and one counted failure while the step list held more failed steps."""
    steps = [rec(i, "PASSED") for i in range(1, 142)]
    steps.append(rec(142, "FAILED"))                                                  # the one counted failure (not continue-on-error)
    steps += [rec(143 + n, "FAILED", coe=True, stage=6) for n in range(4)]            # failures the old counts never showed
    steps += [rec(150, "NOT_EXECUTED", disposition="PROTECTED_HANDOFF", stage=None), rec(151, "NOT_EXECUTED", disposition="POST_PUBLICATION", stage=11)]
    a = ACC.account(steps, {}, ())
    assert a["classes"][ACC.PASS] == 141 and a["classes"][ACC.FAIL] == 1 and a["classes"][ACC.OPTIONAL_DEGRADED] == 4
    assert a["engine_failed_steps"] == 5 == a["classes"][ACC.FAIL] + a["classes"][ACC.OPTIONAL_DEGRADED]
    assert len(a["degraded"]) == 4 and {d["index"] for d in a["degraded"]} == {143, 144, 145, 146}
    assert a["total_steps"] == len(steps) == sum(a["classes"].values()) and a["reconciles"], a["reconciliation"]
    assert a["blocking"] and "STEP_FAILED" in a["blocking_reasons"]


def test_account_covers_every_class_and_reconciles():
    steps = [rec(1, "PASSED", stage=5), rec(2, "FAILED", stage=6), rec(3, "FAILED", coe=True, stage=6), rec(4, "SKIPPED", stage=7), rec(5, "NOT_RUN", stage=7),
             rec(6, "TIMEOUT", stage=8), rec(7, "NOT_EXECUTED", disposition="PROTECTED_HANDOFF", stage=None), rec(8, "NOT_EXECUTED", disposition="POST_PUBLICATION", stage=11),
             rec(9, "NOT_EXECUTED", disposition="HOST_REPLACED", stage=None), rec(10, "NOT_EXECUTED", disposition="PORTED", stage=None),
             rec(11, "FAILED", coe=True, stage=7, name="gate")]
    a = ACC.account(steps, {11: MANDATORY}, (5, 6, 7, 8), {"RUN": 7, "PROTECTED_HANDOFF": 1, "POST_PUBLICATION": 1, "HOST_REPLACED": 1, "PORTED": 1})
    assert {k: v for k, v in a["classes"].items() if v} == {ACC.PASS: 1, ACC.FAIL: 1, ACC.OPTIONAL_DEGRADED: 1, ACC.APPROVED_SKIP: 1, ACC.UNEXECUTED: 1, ACC.NOT_VERIFIED: 1,
                                                           ACC.PROTECTED_HANDOFF: 1, ACC.POST_PUBLICATION: 1, ACC.HOST_REPLACED: 1, ACC.PORTED: 1, ACC.MANDATORY_FAILURE: 1}
    assert a["reconciles"], [c for c in a["reconciliation"] if not c["ok"]]
    assert a["unexecuted_stages"] == [6, 7, 8]                                         # only stage 5 has a clean pass: 6 has a failure and a degraded step, 7 a skip and a mandatory failure, 8 a timeout
    assert [m["index"] for m in a["mandatory_failures"]] == [11] and a["mandatory_failures"][0]["mandatory"]["class"] == "security"
    assert a["by_stage"]["6"][ACC.FAIL] == 1 and a["by_stage"]["6"][ACC.OPTIONAL_DEGRADED] == 1


def test_reconciliation_detects_counts_that_do_not_match_the_plan():
    steps = [rec(1, "PASSED"), rec(2, "NOT_EXECUTED", disposition="PROTECTED_HANDOFF", stage=None)]
    assert ACC.account(steps, {}, (), {"RUN": 1, "PROTECTED_HANDOFF": 1})["reconciles"]
    bad = ACC.account(steps, {}, (), {"RUN": 1, "PROTECTED_HANDOFF": 2})              # the plan says two handoffs, the records hold one
    assert not bad["reconciles"] and [c["check"] for c in bad["reconciliation"] if not c["ok"]] == ["protected_handoff_equals_plan_count"]
    short = ACC.account(steps, {}, (), {"RUN": 3, "PROTECTED_HANDOFF": 1})            # a RUN step the records do not contain
    assert not short["reconciles"] and "run_steps_equal_plan_count" in [c["check"] for c in short["reconciliation"] if not c["ok"]]


def test_a_mandatory_step_that_did_not_prove_its_gate_is_reported_and_blocks():
    steps = [rec(1, "PASSED", stage=5), rec(2, "SKIPPED", stage=7), rec(3, "TIMEOUT", coe=True, stage=8)]
    a = ACC.account(steps, {2: MANDATORY, 3: MANDATORY}, ())
    assert [m["index"] for m in a["mandatory_unproven"]] == [2, 3] and not a["mandatory_failures"]
    assert a["blocking"] and "MANDATORY_STEP_NOT_PROVEN" in a["blocking_reasons"]


def test_optional_degradation_alone_does_not_block():
    a = ACC.account([rec(1, "PASSED", stage=5), rec(2, "FAILED", coe=True, stage=5), rec(3, "PASSED", stage=6), rec(4, "PASSED", stage=7), rec(5, "PASSED", stage=8)], {}, (5, 6, 7, 8))
    assert a["classes"][ACC.OPTIONAL_DEGRADED] == 1 and not a["blocking"] and a["blocking_reasons"] == [] and a["reconciles"]


def test_mandatory_map_only_marks_executable_steps():
    class P:
        def __init__(self, index, name, disposition):
            self.index, self.name, self.disposition = index, name, disposition
    rules = [{"id": "g", "name_regex": "^GATE", "class": "release_policy", "why": "w" * 30}]
    m = ACC.mandatory_map([P(1, "GATE one", "RUN"), P(2, "GATE two", "PROTECTED_HANDOFF"), P(3, "other", "RUN")], rules)
    assert list(m) == [1] and m[1]["rule"] == "g" and m[1]["class"] == "release_policy"


# --------------------------------------------------------------------------------------------------------------------- the rules file
GOOD = {"id": "gate", "name_regex": "^S7 mandatory", "class": "security", "why": "the script documents that its failure blocks release"}


def _rules_with(tmp_path, entries):
    return ST.load_rules(rules_file(tmp_path, mandatory_despite_continue_on_error=entries))


def test_the_mandatory_rules_are_strict(tmp_path):
    assert _rules_with(tmp_path, [GOOD]).mandatory[0]["id"] == "gate"
    for entry, code in (({**GOOD, "extra": 1}, "MANDATORY_SHAPE"), ({k: v for k, v in GOOD.items() if k != "why"}, "MANDATORY_SHAPE"),
                        ({**GOOD, "class": "convenience"}, "MANDATORY_CLASS"), ({**GOOD, "why": "short"}, "MANDATORY_WHY"),
                        ({**GOOD, "name_regex": "("}, "MANDATORY_REGEX")):
        with pytest.raises(ST.StageError) as ei:
            _rules_with(tmp_path, [entry])
        assert ei.value.code == code, entry
    with pytest.raises(ST.StageError) as ei:
        _rules_with(tmp_path, [GOOD, dict(GOOD)])
    assert ei.value.code == "MANDATORY_DUPLICATE"


def test_a_stale_or_unobservable_mandatory_rule_is_a_plan_warning(tmp_path):
    e = Env(tmp_path, extra_steps="      - name: S7 mandatory gate\n        run: echo ok\n")
    rules = _rules_with(tmp_path, [GOOD, {**GOOD, "id": "stale", "name_regex": "^NO SUCH STEP"}, {**GOOD, "id": "handoff", "name_regex": "^UPLOAD to r2"}])
    plan = ST.build_plan(e.repo, "HEAD", rules)
    codes = {w["code"]: w["detail"] for w in plan.warnings}
    assert "mandatory rule stale matched no step" in codes["MANDATORY_RULE_UNUSED"]
    assert "UPLOAD to r2" in codes["MANDATORY_STEP_NOT_EXECUTED"] and "PROTECTED_HANDOFF" in codes["MANDATORY_STEP_NOT_EXECUTED"]
    assert [m["rule"] for m in plan.doc()["mandatory_steps"]] == ["gate"]


def test_the_real_rules_mark_the_two_source_documented_gates_that_the_workflow_makes_optional():
    rules = ST.load_rules()
    plan = ST.build_plan(REPO, "HEAD", rules)
    doc = plan.doc()
    assert doc["ok"] and doc["warnings"] == []
    marked = {m["rule"]: m for m in doc["mandatory_steps"]}
    assert set(marked) == {"release.predeploy_gate", "security.entitlement_drift_gate"}
    by_index = {s["index"]: s for s in doc["steps"]}
    for m in marked.values():
        s = by_index[m["index"]]
        assert s["disposition"] == "RUN" and s["continue_on_error"], s                  # exactly the case the mechanism exists for
    assert marked["release.predeploy_gate"]["class"] == "release_policy" and marked["security.entitlement_drift_gate"]["class"] == "security"
    assert all(len(m["why"]) > 60 for m in marked.values())


def test_the_mandatory_set_is_bound_into_the_plan_hash(tmp_path):
    e = Env(tmp_path, extra_steps="      - name: S7 mandatory gate\n        run: echo ok\n")
    a = ST.build_plan(e.repo, "HEAD", e.rules).doc()["plan_sha256"]
    b = ST.build_plan(e.repo, "HEAD", _rules_with(tmp_path, [GOOD])).doc()["plan_sha256"]
    assert a != b


# --------------------------------------------------------------------------------------------------------------------- the stage run
BOOM = "import sys; sys.exit(3)\n"
NOISY = "print('::error::entitlement drift detected')\n"
OPTIONAL_FAIL = "      - name: S5 optional enricher that fails\n        continue-on-error: true\n        run: python3 scripts/boom.py\n"
MANDATORY_FAIL = "      - name: S7 mandatory gate that fails\n        continue-on-error: true\n        run: python3 scripts/boom.py\n"
MANDATORY_MASKED = "      - name: S7 mandatory gate that is masked\n        continue-on-error: true\n        run: python3 scripts/noisy.py\n"
OPTIONAL_MASKED = "      - name: S5 noisy optional step\n        continue-on-error: true\n        run: python3 scripts/noisy.py\n"
MANDATORY_CLEAN = "      - name: S7 mandatory gate that passes\n        continue-on-error: true\n        run: python3 scripts/clean.py\n"
MANDATORY_SKIPPED = "      - name: S7 mandatory gate that is skipped\n        if: ${{ env.PLAIN == 'nope' }}\n        run: python3 scripts/clean.py\n"
SCRIPTS = {"boom.py": BOOM, "noisy.py": NOISY, "clean.py": "print('ok')\n"}
MANDATORY_RULES = [{"id": "gate", "name_regex": "^S7 mandatory gate", "class": "security", "why": "the script documents that its failure blocks release"}]


def staged(tmp_path, steps, *, mandatory=True):
    from tests.test_portable_stages import make_publisher
    e = Env.__new__(Env)
    e.tmp = tmp_path
    e.repo = make_publisher(tmp_path, extra_steps=steps, scripts=SCRIPTS)
    e.rules = ST.load_rules(rules_file(tmp_path, **({"mandatory_despite_continue_on_error": MANDATORY_RULES} if mandatory else {})))
    from portable_pipeline import workspace as W
    from portable_pipeline.fence import Fence
    from portable_pipeline.state import StateStore
    e.ws = tmp_path / "ws"
    W.prepare(e.repo, "HEAD", e.ws, paths=("scripts", "data"))
    e.sd = tmp_path / "state"
    e.sd.mkdir()
    e.lease = Fence(e.sd).acquire(owner="t")
    StateStore(e.sd / "state").commit(e.ws, e.lease.token, SLOT, reason="ingest")
    e.lease.release()
    e.plan = ST.build_plan(e.repo, "HEAD", e.rules)
    return e


@pytest.fixture
def env(tmp_path):
    return Env(tmp_path)


def test_the_baseline_run_reconciles_and_every_step_has_a_class(env):
    ev = env.run()
    acct = ev["accounting"]
    assert ev["status"] == "COMPLETE" and acct["reconciles"] and not acct["blocking"], acct["reconciliation"]
    assert acct["classes"][ACC.PASS] == 4 and acct["classes"][ACC.PROTECTED_HANDOFF] == 3 and acct["classes"][ACC.POST_PUBLICATION] == 1 and acct["classes"][ACC.HOST_REPLACED] == 1
    assert sum(acct["classes"].values()) == len(ev["steps"]) == acct["total_steps"]
    assert all(s["outcome_class"] in ACC.CLASSES for s in ev["steps"])
    c = ev["counts"]                                                                   # the legacy keys keep their meaning, the new ones account for the rest
    assert (c["run"], c["passed"], c["failed"], c["uncertain"]) == (4, 4, 0, 0) and c["degraded"] == c["mandatory_failed"] == c["not_verified"] == c["unexecuted"] == 0
    assert c["counts_reconcile"] is True


def test_an_optional_step_that_fails_stays_visibly_degraded_and_does_not_block(tmp_path):
    ev = staged(tmp_path, OPTIONAL_FAIL).run()
    step = by_name(ev, "S5 optional enricher that fails")
    assert step["status"] == "FAILED" and step["continue_on_error"] and step["outcome_class"] == ACC.OPTIONAL_DEGRADED
    assert ev["status"] == "COMPLETE" and ev["exit_code"] == X.OK                      # a legitimately optional operation is preserved as optional ...
    c = ev["counts"]
    assert c["degraded"] == 1 and c["failed"] == 0 and c["passed"] == 4 and c["run"] == 5      # ... but it is in no pass count, and the run total now adds up
    assert c["run"] == c["passed"] + c["failed"] + c["degraded"] + c["uncertain"] + c["approved_skip"]
    assert [d["name"] for d in ev["accounting"]["degraded"]] == ["S5 optional enricher that fails"] and ev["accounting"]["reconciles"]
    assert ev["problems"] == [] and not ev["accounting"]["blocking"]


def test_an_optional_step_that_prints_an_error_annotation_and_exits_zero_is_not_an_actual_pass(tmp_path):
    ev = staged(tmp_path, OPTIONAL_MASKED).run()
    step = by_name(ev, "S5 noisy optional step")
    assert step["status"] == "PASSED" and step["error_annotations"] == 1 and step["outcome_class"] == ACC.OPTIONAL_DEGRADED
    assert ev["counts"]["passed"] == 5 and ev["accounting"]["classes"][ACC.PASS] == 4          # the engine's PASSED is reported, but the clean-pass count excludes it
    assert ev["status"] == "COMPLETE" and ev["accounting"]["reconciles"]


def test_a_mandatory_failure_keeps_its_blocking_effect_despite_continue_on_error(tmp_path):
    ev = staged(tmp_path, MANDATORY_FAIL).run()
    step = by_name(ev, "S7 mandatory gate that fails")
    assert step["continue_on_error"] and step["status"] == "FAILED" and step["outcome_class"] == ACC.MANDATORY_FAILURE and step["mandatory"]["class"] == "security"
    assert ev["status"] == "FAILED" and ev["exit_code"] == ST.STAGE_EXIT[7] == X.POLICY_VIOLATION
    assert [p["code"] for p in ev["problems"]] == ["MANDATORY_STEP_FAILED"] and "[security]" in ev["problems"][0]["detail"]
    assert ev["counts"]["mandatory_failed"] == 1 and ev["counts"]["failed"] == 0                # the legacy `failed` still excludes continue-on-error steps
    assert ev["staging"]["path"] is None and ev["accounting"]["blocking_reasons"] == ["MANDATORY_STEP_FAILED"]
    assert ev["accounting"]["reconciles"] and ev["publishable_by_this_evidence"] is False


def test_a_mandatory_gate_whose_wrapper_swallowed_the_exit_code_is_still_a_failure(tmp_path):
    ev = staged(tmp_path, MANDATORY_MASKED).run()
    step = by_name(ev, "S7 mandatory gate that is masked")
    assert step["status"] == "PASSED" and step["exit_code"] == 0 and step["error_annotations"] == 1
    assert step["outcome_class"] == ACC.MANDATORY_FAILURE and ev["status"] == "FAILED" and ev["exit_code"] == X.POLICY_VIOLATION


def test_a_mandatory_gate_that_passes_cleanly_does_not_change_the_outcome(tmp_path):
    ev = staged(tmp_path, MANDATORY_CLEAN).run()
    assert by_name(ev, "S7 mandatory gate that passes")["outcome_class"] == ACC.PASS and ev["status"] == "COMPLETE"
    assert ev["accounting"]["mandatory_steps"] and ev["accounting"]["mandatory_failures"] == []


def test_a_mandatory_gate_that_was_skipped_is_not_proven(tmp_path):
    ev = staged(tmp_path, MANDATORY_SKIPPED).run()
    step = by_name(ev, "S7 mandatory gate that is skipped")
    assert step["outcome_class"] in (ACC.UNEXECUTED, ACC.NOT_VERIFIED) and ev["status"] == "NOT_VERIFIED"
    assert "MANDATORY_STEP_NOT_PROVEN" in [p["code"] for p in ev["problems"]] and ev["accounting"]["mandatory_unproven"]


def test_the_same_failing_step_is_only_optional_when_the_rules_do_not_name_it(tmp_path):
    ev = staged(tmp_path, MANDATORY_FAIL, mandatory=False).run()
    assert by_name(ev, "S7 mandatory gate that fails")["outcome_class"] == ACC.OPTIONAL_DEGRADED and ev["status"] == "COMPLETE"


def test_non_continue_on_error_failure_is_still_a_blocking_fail_with_its_own_class(tmp_path):
    ev = staged(tmp_path, "      - name: S6 hard step that fails\n        run: python3 scripts/boom.py\n", mandatory=False).run()
    step = by_name(ev, "S6 hard step that fails")
    assert step["outcome_class"] == ACC.FAIL and ev["status"] == "FAILED" and ev["counts"]["failed"] == 1 and ev["accounting"]["reconciles"]


# --------------------------------------------------------------------------------------------------------------------- the candidate and the CLI
def test_evidence_with_a_mandatory_failure_cannot_back_a_candidate(tmp_path):
    e = staged(tmp_path, MANDATORY_FAIL)
    ev = e.run()
    _, why = ST.check_evidence(Path(ev["evidence_path"]), slot=SLOT, workspace_commit=ev["workspace"]["commit"])
    assert "STAGE_EVIDENCE_FAILED" in why and "STAGE_EVIDENCE_MANDATORY_STEP" in why


def test_the_stage_run_summary_names_degraded_steps_and_the_accounting(capsys, tmp_path):
    from portable_pipeline.fence import Fence, SlotLedger
    e = staged(tmp_path, OPTIONAL_FAIL)
    lease = Fence(e.sd).acquire(owner="ingest")
    led = SlotLedger(e.sd)
    led.begin(SLOT, lease.token)
    led.finish(SLOT, "COMMITTED", token=lease.token)
    lease.release()
    rc, doc = run_cli(capsys, "stages-run", "--workspace", str(e.ws), "--state-dir", str(e.sd), "--slot", SLOT, "--repo", str(e.repo), "--rules", str(e.tmp / "rules.json"))
    assert rc == X.OK, doc
    s = doc["summary"]
    assert s["accounting"]["reconciles"] is True and s["accounting"]["classes"][ACC.OPTIONAL_DEGRADED] == 1
    assert [d["name"] for d in s["accounting"]["degraded_steps"]] == ["S5 optional enricher that fails"]
    assert [f["outcome_class"] for f in s["failed_steps"]] == [ACC.OPTIONAL_DEGRADED]
    assert json.dumps(doc)                                                              # one JSON document, nothing else on stdout
