"""Failure accounting for the stage run (P0-F): every step of the publisher job lands in exactly one outcome class, and the totals reconcile.

Why this exists. The stage evidence used to carry ``counts`` computed as ``passed`` / ``failed`` / ``uncertain`` over the executed steps, where ``failed`` excluded
every continue-on-error step. A continue-on-error step that FAILED was therefore in none of the three numbers: the summary read "N passed, 1 failed" while the
step list held more failures. Nothing reconciled the counts against the steps, and a gate whose workflow wrapper swallowed its own exit code (``|| true``,
``exit 0`` after printing ``::error::``) was recorded as an actual pass.

The classes (the owner's list, plus ``NOT_VERIFIED`` for the steps whose result the engine could not establish):

========================  =====================================================================================================================
PASS                      the step ran and exited 0 and printed no error annotation
FAIL                      the step ran, exited non-zero, is not continue-on-error and is not mandatory
OPTIONAL_DEGRADED         a continue-on-error step failed, or a step exited 0 while printing ``::error::`` (a masked failure). Visible, never a pass
APPROVED_SKIP             the step's own ``if:`` condition evaluated false
PROTECTED_HANDOFF         never executed here: needs a secret or writes outside the workspace; the protected authority owns it
POST_PUBLICATION          never executed here: verified after publication
HOST_REPLACED             never executed here: the host (sealed workspace, disk budget, ...) satisfied it
PORTED                    never executed here as such: a ported command (``ingest``) covers it
UNEXECUTED                a RUN step that did not run (job stopped first), or a mandatory step that was skipped
MANDATORY_FAILURE         a step the rules declare mandatory (security / provenance / release policy) failed. Blocking whatever the workflow says
NOT_VERIFIED              timeout, unsupported expression, engine error, log limit: no result was established
========================  =====================================================================================================================

A mandatory step is one the rules file lists under ``mandatory_despite_continue_on_error``: the workflow marks the step continue-on-error (or wraps it so the
exit code is lost) but the script's own contract says its failure blocks release. Its failure keeps its blocking effect here. Everything else that is
continue-on-error stays optional: its failure is reported, not hidden, and does not block.

Pure functions only: no I/O, no clock, nothing imported from the rest of the package except the exit-class names.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

SCHEMA = "cdb_stage_accounting/1"

PASS = "PASS"
FAIL = "FAIL"
OPTIONAL_DEGRADED = "OPTIONAL_DEGRADED"
APPROVED_SKIP = "APPROVED_SKIP"
PROTECTED_HANDOFF = "PROTECTED_HANDOFF"
POST_PUBLICATION = "POST_PUBLICATION"
HOST_REPLACED = "HOST_REPLACED"
PORTED = "PORTED"
UNEXECUTED = "UNEXECUTED"
MANDATORY_FAILURE = "MANDATORY_FAILURE"
NOT_VERIFIED = "NOT_VERIFIED"
CLASSES = (PASS, FAIL, OPTIONAL_DEGRADED, APPROVED_SKIP, PROTECTED_HANDOFF, POST_PUBLICATION, HOST_REPLACED, PORTED, UNEXECUTED, MANDATORY_FAILURE, NOT_VERIFIED)
MANDATORY_CLASSES = ("security", "provenance", "release_policy")

DISPOSITION_CLASS = {"PROTECTED_HANDOFF": PROTECTED_HANDOFF, "POST_PUBLICATION": POST_PUBLICATION, "HOST_REPLACED": HOST_REPLACED, "PORTED": PORTED}
UNCERTAIN_STATUS = ("TIMEOUT", "UNSUPPORTED", "ERROR", "LOG_LIMIT")
ERROR_ANNOTATION = re.compile(rb"^::error(?:\s[^:\r\n]*)?::", re.MULTILINE)   # GitHub workflow command: ``::error::msg`` / ``::error file=x,line=1::msg``


def count_error_annotations(raw: bytes) -> int:
    """Number of ``::error`` workflow commands in a step log. A step that printed one has reported a failure whatever its exit code says."""
    return len(ERROR_ANNOTATION.findall(raw or b""))


def mandatory_map(plan_steps: Iterable[Any], mandatory_rules: Sequence[Mapping[str, Any]]) -> Dict[int, Dict[str, str]]:
    """``{step index: {rule, class, why}}`` for every RUN step whose name a mandatory rule matches (first rule wins). Only RUN steps can be mandatory here:
    a handoff or post-publication step is never executed by this pipeline, so there is nothing for its failure to block."""
    out: Dict[int, Dict[str, str]] = {}
    compiled = [(r, re.compile(r["name_regex"])) for r in mandatory_rules]
    for ps in plan_steps:
        if getattr(ps, "disposition", None) != "RUN":
            continue
        for rule, rx in compiled:
            if rx.search(ps.name or ""):
                out[ps.index] = {"rule": rule["id"], "class": rule["class"], "why": rule["why"]}
                break
    return out


def classify(rec: Mapping[str, Any], mandatory: Optional[Mapping[str, str]] = None) -> str:
    """The outcome class of one step record of ``cdb_stage_evidence/1``."""
    disposition = rec.get("disposition")
    if disposition != "RUN":
        return DISPOSITION_CLASS.get(str(disposition), NOT_VERIFIED)
    status = rec.get("status")
    coe = bool(rec.get("continue_on_error"))
    masked = int(rec.get("error_annotations") or 0) > 0
    if status == "PASSED":
        if not masked:
            return PASS
        return MANDATORY_FAILURE if mandatory else OPTIONAL_DEGRADED
    if status == "FAILED":
        if mandatory:
            return MANDATORY_FAILURE
        return OPTIONAL_DEGRADED if coe else FAIL
    if status == "SKIPPED":
        return UNEXECUTED if mandatory else APPROVED_SKIP
    if status == "NOT_RUN":
        return UNEXECUTED
    if status in UNCERTAIN_STATUS:
        return NOT_VERIFIED
    return NOT_VERIFIED                                     # a status this module does not know is never counted as a pass


def _brief(rec: Mapping[str, Any], mandatory: Optional[Mapping[str, str]], cls: str) -> Dict[str, Any]:
    row = {"index": rec.get("index"), "name": rec.get("name"), "stage": rec.get("stage"), "status": rec.get("status"), "exit_code": rec.get("exit_code"),
           "continue_on_error": bool(rec.get("continue_on_error")), "outcome_class": cls, "reason": rec.get("reason"), "log": rec.get("log"),
           "error_annotations": int(rec.get("error_annotations") or 0)}
    if mandatory:
        row["mandatory"] = dict(mandatory)
    return row


def account(steps: Sequence[Mapping[str, Any]], mandatory: Optional[Mapping[int, Mapping[str, str]]] = None, required_stages: Sequence[int] = (5, 6, 7, 8),
            plan_dispositions: Optional[Mapping[str, int]] = None) -> Dict[str, Any]:
    """Classify every step and check that the numbers reconcile. ``steps`` are the step records of the evidence, in order.

    ``plan_dispositions``: the plan's own count per disposition (an independent source); when given, the never-executed classes must equal it."""
    mandatory = mandatory or {}
    classes = {c: 0 for c in CLASSES}
    by_stage: Dict[str, Dict[str, int]] = {}
    engine: Dict[str, int] = {}
    degraded: List[Dict[str, Any]] = []
    mandatory_failures: List[Dict[str, Any]] = []
    mandatory_unproven: List[Dict[str, Any]] = []
    run_total = engine_failed_accounted = engine_passed_clean = 0
    passed_stages = set()
    for rec in steps:
        meta = mandatory.get(rec.get("index"))
        cls = classify(rec, meta)
        classes[cls] += 1
        if rec.get("stage") is not None:
            slot = by_stage.setdefault(str(rec["stage"]), {})
            slot[cls] = slot.get(cls, 0) + 1
        if rec.get("disposition") == "RUN":
            run_total += 1
            engine[str(rec.get("status"))] = engine.get(str(rec.get("status")), 0) + 1
            if rec.get("status") == "FAILED" and cls in (FAIL, OPTIONAL_DEGRADED, MANDATORY_FAILURE):
                engine_failed_accounted += 1
            if rec.get("status") == "PASSED" and cls == PASS:
                engine_passed_clean += 1
            if cls == PASS:
                passed_stages.add(rec.get("stage"))
        if cls == OPTIONAL_DEGRADED:
            degraded.append(_brief(rec, meta, cls))
        elif cls == MANDATORY_FAILURE:
            mandatory_failures.append(_brief(rec, meta, cls))
        elif meta and cls in (UNEXECUTED, NOT_VERIFIED):
            mandatory_unproven.append(_brief(rec, meta, cls))
    masked_passes = sum(1 for r in steps if r.get("disposition") == "RUN" and r.get("status") == "PASSED" and int(r.get("error_annotations") or 0) > 0)
    run_classes = (PASS, FAIL, OPTIONAL_DEGRADED, APPROVED_SKIP, UNEXECUTED, MANDATORY_FAILURE, NOT_VERIFIED)
    checks = [
        {"check": "every_step_in_exactly_one_class", "expected": len(steps), "actual": sum(classes.values())},
        {"check": "run_steps_in_run_classes", "expected": run_total, "actual": sum(classes[c] for c in run_classes)},
        {"check": "every_engine_failure_is_FAIL_or_degraded_or_mandatory", "expected": engine.get("FAILED", 0), "actual": engine_failed_accounted},
        {"check": "every_PASS_is_a_clean_engine_pass", "expected": engine.get("PASSED", 0) - masked_passes, "actual": classes[PASS]},
    ]
    if plan_dispositions is not None:
        for disposition, cls in DISPOSITION_CLASS.items():
            checks.append({"check": f"{cls.lower()}_equals_plan_count", "expected": int(plan_dispositions.get(disposition, 0)), "actual": classes[cls]})
        checks.append({"check": "run_steps_equal_plan_count", "expected": int(plan_dispositions.get("RUN", 0)), "actual": run_total})
    for c in checks:
        c["ok"] = c["expected"] == c["actual"]
    unexecuted_stages = [s for s in required_stages if s not in passed_stages]
    plain_unproven = classes[NOT_VERIFIED] + classes[UNEXECUTED] - len(mandatory_unproven)
    reasons = [code for code, hit in (("STEP_FAILED", classes[FAIL]), ("MANDATORY_STEP_FAILED", mandatory_failures), ("MANDATORY_STEP_NOT_PROVEN", mandatory_unproven),
                                      ("STEP_NOT_VERIFIED", plain_unproven > 0), ("STAGE_NOT_PROVEN", unexecuted_stages)) if hit]
    return {"schema": SCHEMA, "total_steps": len(steps), "classes": classes, "by_stage": by_stage, "engine_status": engine, "engine_failed_steps": engine.get("FAILED", 0),
            "degraded": degraded, "mandatory_failures": mandatory_failures, "mandatory_unproven": mandatory_unproven,
            "mandatory_steps": [{"index": i, **dict(m)} for i, m in sorted(mandatory.items())], "unexecuted_stages": unexecuted_stages,
            "blocking": bool(reasons), "blocking_reasons": reasons, "reconciles": all(c["ok"] for c in checks), "reconciliation": checks}
