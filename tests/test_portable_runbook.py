"""The fresh-generation runbook is executable documentation: every command in it must parse against the real CLI / PowerShell parameter blocks, and every repository fact and every number in its
recurrence analysis is recomputed from the repository, so the document cannot drift from the code. Offline; nothing is executed against production.
"""
from __future__ import annotations

import contextlib
import glob
import io
import json
import re
from pathlib import Path

import pytest
import yaml

from tests.pp_support import REPO

from portable_pipeline import cli, slots as S

RUNBOOK = REPO / "docs" / "ops" / "FRESH_GENERATION_RUNBOOK.md"
HANDOFF = REPO / "docs" / "ops" / "PORTABLE_PIPELINE_CODEX_HANDOFF.md"
TEXT = RUNBOOK.read_text(encoding="utf-8")
FENCE = re.compile(r"```powershell\n(.*?)```", re.S)


def blocks(text):
    return FENCE.findall(text)


def logical_lines(block):
    out, cur = [], ""
    for raw in block.splitlines():
        line = raw.rstrip()
        if line.endswith("`"):
            cur += line[:-1] + " "
            continue
        out.append(cur + line)
        cur = ""
    return out


def tokens(argline):
    argline = re.sub(r"\s#\s.*$", "", argline)
    argline = re.split(r"\s\|\s|\s2>\$", argline)[0]
    return [t.strip("'\"") for t in __import__("shlex").split(argline, posix=False)]


def launch_invocations(text):
    found = []
    for b in blocks(text):
        for line in logical_lines(b):
            m = re.search(r'launch\.py"?\s+(.*)$', line)
            if m:
                found.append((line, tokens(m.group(1))))
    return found


def parse(argv):
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        try:
            return cli.build_parser().parse_args(argv)
        except SystemExit as e:
            raise AssertionError(f"{argv[0]}: the real parser rejects this command line ({err.getvalue().strip().splitlines()[-1:]})") from e


# --------------------------------------------------------------------------------------------------------------------------- commands
def test_every_launch_command_in_the_runbook_and_the_diagnostic_section_parses_against_the_real_cli():
    section19 = HANDOFF.read_text(encoding="utf-8").split("## 19. Live HTTP 503 diagnostic", 1)[1]
    inv = launch_invocations(TEXT) + launch_invocations(section19)
    assert len(inv) >= 20
    seen = set()
    for line, argv in inv:
        ns = parse(argv)
        seen.add(ns.command)
    assert {"selftest", "status", "slot", "prepare-workspace", "ingest", "stages-run", "build-candidate", "verify-candidate", "admit", "verify-surfaces", "verify-serving", "reconcile-archive",
            "verify-admission", "admission-confirm", "verify-published", "commercial-baseline", "gateway-probe", "gateway-diagnose", "rollback-state", "admission-resolve"} <= seen


def test_the_publication_side_commands_appear_only_after_the_gate_and_in_the_documented_order():
    order = [m.group(1) for m in re.finditer(r'launch\.py"?\s+([a-z][a-z-]*)', TEXT)]
    first = {c: order.index(c) for c in set(order)}
    assert first["admit"] < first["verify-admission"] < first["admission-confirm"] < first["verify-published"]
    assert first["verify-candidate"] < first["admit"] and first["build-candidate"] < first["verify-candidate"]
    assert "--outcome PUBLISHED" in TEXT and "--outcome FAILED" in TEXT and "--outcome PARTIAL" in TEXT
    assert TEXT.index("## 6.") < TEXT.index("## 7.") < TEXT.index("## 8.")                      # verify-admission before the publication step before confirmation


def test_powershell_invocations_use_only_parameters_the_scripts_declare():
    def declared(ps1):
        head = ps1.read_text(encoding="utf-8").split("param(", 1)[1].split("\n)", 1)[0]
        return set(re.findall(r"\$([A-Za-z]+)(?:\s*=|,|\s*$)", head, re.M))
    pipeline = declared(REPO / "ops/portable_pipeline/windows/Invoke-CdbPipeline.ps1")
    diagnostic = declared(REPO / "ops/portable_pipeline/windows/Invoke-CdbGatewayDiagnostic.ps1")
    checked = 0
    for b in blocks(TEXT):
        for line in logical_lines(b):
            for script, params in (("Invoke-CdbPipeline.ps1", pipeline), ("Invoke-CdbGatewayDiagnostic.ps1", diagnostic)):
                if script in line:
                    used = set(re.findall(r"\s-([A-Za-z]+)\b", line.split(script, 1)[1]))
                    assert used and used <= params, (script, used - params)
                    checked += 1
    assert checked == 3 and {"Repo", "StateDir", "WorkRoot", "PlanOnly", "StagesHost", "WslDistro"} <= pipeline and {"Repo", "DeployedCommit"} <= diagnostic


def test_scripts_the_runbook_names_exist_and_it_never_calls_publication_or_deployment_tooling():
    for name in set(re.findall(r"scripts\\([A-Za-z0-9_]+\.py)", TEXT)):
        assert (REPO / "scripts" / name).is_file(), name
    code = "\n".join("\n".join(logical_lines(b)) for b in blocks(TEXT))
    for banned in ("gh workflow", "gh run", "wrangler", "aws s3", "Invoke-WebRequest", "Invoke-RestMethod", "curl ", "git push", "Register-ScheduledTask", "Set-ScheduledTask", "Enable-ScheduledTask",
                   "Unregister", "setx", "r2_upload", "r2_resync"):
        assert banned not in code, banned
    assert "Get-ScheduledTask" in code and "Set-" not in re.sub(r"Set-StrictMode", "", code)       # the host audit is read-only


# --------------------------------------------------------------------------------------------------------------------------- recurrence numbers
def test_the_cadence_table_is_recomputed_from_the_slot_budget_not_typed():
    rows = re.findall(r"^\| (\d+) min[^|]*\| (-?\d+) \| (-?\d+) \| (yes|\*\*no\*\*) \| (yes|\*\*no\*\*) \((\d+)\) \| (\d+) / (\d+) \|$", TEXT, re.M)
    assert [int(r[0]) for r in rows] == [60, 120, 180, 240, 360, 720]
    d = S.DEFAULTS
    for interval, worst, margin, inside, one_ok, one_age, typ_stale, worst_stale in rows:
        interval = int(interval)
        b = S.freshness_budget(None, interval)
        assert int(worst) == b["worst_case_age_minutes"] == interval + d["publish_deadline_minutes"] + d["lead_minutes"]
        assert int(margin) == b["margin_minutes"] and (inside == "yes") == b["ok"]
        missed = 2 * interval + d["publish_deadline_minutes"] + d["lead_minutes"]
        assert int(one_age) == missed and (one_ok == "yes") == (missed + d["min_budget_margin_minutes"] <= d["contract_hard_limit_minutes"])
        assert int(typ_stale) == max(0, b["typical_age_minutes"] - d["contract_hard_limit_minutes"]) and int(worst_stale) == max(0, b["worst_case_age_minutes"] - d["contract_hard_limit_minutes"])
    by = {int(r[0]): r for r in rows}
    assert by[240][3] == "yes" and by[360][3] == "**no**" and by[720][3] == "**no**"              # "6 h / 12 h satisfies a 6 h contract" is false
    assert int(by[720][6]) > 720 / 2                                                              # at 12 h the object is certainly stale for more than half of every cycle


def test_the_retry_and_missed_slot_arithmetic_in_the_prose_matches_the_constants():
    d = S.DEFAULTS
    jobs = {j["id"]: j for j in json.loads((REPO / "config/factory/jobs.json").read_text(encoding="utf-8"))["jobs"]}
    backoff = jobs["intel-cycle-4h"]["backoff_minutes"][0]
    shift = backoff + d["build_deadline_minutes"]
    b = S.freshness_budget(None, 240)
    assert (backoff, shift) == (15, 55) and b["typical_age_minutes"] + shift == 315 and b["worst_case_age_minutes"] + shift == 370 and b["worst_case_age_minutes"] + shift > d["contract_hard_limit_minutes"]
    for needle in ("15 + 40 = 55", "260 + 55 = 315", "315 + 55 = 370", "2 x 240 + 75 = 555", "at most 127 min", "at most 85 min"):
        assert needle in TEXT, needle
    assert 2 * 127 + 75 + 30 <= 360 < 2 * 128 + 75 + 30 and 3 * 85 + 75 + 30 <= 360 < 3 * 86 + 75 + 30      # the two interval bounds are the largest integers that satisfy the inequality
    assert b["typical_age_minutes"] == 260 and b["worst_case_age_minutes"] == 315 and b["margin_minutes"] == 45
    assert "CHECKPOINT_HOURS_IST" in TEXT and S.CHECKPOINT_HOURS_IST == (0, 4, 8, 12, 16, 20)


# --------------------------------------------------------------------------------------------------------------------------- repository facts the audit states
def test_the_actions_audit_matches_the_workflow_files():
    files = sorted(glob.glob(str(REPO / ".github/workflows/*.y*ml")))
    assert len(files) == 76
    cron_files, writers = [], {}
    for f in files:
        t = Path(f).read_text(encoding="utf-8", errors="replace")
        if re.search(r"^\s*-\s*cron:\s*['\"]", t, re.M):
            cron_files.append(Path(f).name)
        if re.search(r"r2_upload\.py|r2_resync_manifests\.py", t):
            on = (yaml.safe_load(t) or {})
            on = on.get(True, on.get("on"))
            writers[Path(f).name] = sorted(on) if isinstance(on, dict) else on
    assert cron_files == ["repository-integrity-check.yml", "sast-security-scan.yml", "sbom-generation.yml"]
    for name in cron_files:
        assert not re.search(r"r2_upload|r2_resync|api/v1/intel/latest\.json|wrangler r2|put-object", (REPO / ".github/workflows" / name).read_text(encoding="utf-8", errors="replace"))
    assert sorted(writers) == sorted(n + ".yml" for n in ("generate-and-sync", "sentinel-apex", "sovereign-platform", "automated-backup", "weekly-threat-brief", "r2-finops-regression-gate", "p0-r2-stix-manifest-diagnostic"))
    assert all(set(v) <= {"workflow_dispatch", "workflow_call"} for v in writers.values()), writers     # no automatic trigger: only a human or a caller can start a writer
    assert "3 active `schedule:` cron lines" in TEXT and "76 workflow files" in TEXT


def test_the_windows_scheduling_audit_matches_the_factory_registry_and_the_example_jobs():
    jobs = {j["id"]: j for j in json.loads((REPO / "config/factory/jobs.json").read_text(encoding="utf-8"))["jobs"]}
    assert jobs["freshness-watchdog"]["enabled"] is True and jobs["freshness-watchdog"]["class"] == "read_only" and jobs["freshness-watchdog"]["interval_minutes"] == 10
    pub = jobs["intel-cycle-4h"]
    assert pub["enabled"] is False and pub["class"] == "publish" and pub["requires_authority"] is True and "@@" in json.dumps(pub["steps"]) and pub["lock_group"] == "publisher-cycle"
    ex = json.loads((REPO / "ops/portable_pipeline/windows/factory-jobs.portable-ingest.example.json").read_text(encoding="utf-8"))["jobs"]
    assert {j["id"] for j in ex} == {"intel-ingest-4h", "nvd-catchup"} and all(j["enabled"] is False and j["lock_group"] == "publisher-cycle" and j["class"] == "generate" for j in ex)
    assert not {"intel-ingest-4h", "nvd-catchup"} & set(jobs)                                     # the example jobs were not merged into the live registry
    reg = (REPO / "ops/local_factory/windows/Register-CdbFactoryTasks.ps1").read_text(encoding="utf-8")
    assert "CDB-APEX-FACTORY-FAST-V1" in reg and "CDB-APEX-FACTORY-CYCLE-V1" in reg and "PLAN-ONLY unless -Apply" in reg


def test_the_runbook_makes_no_claim_that_the_tests_cannot_support():
    for needle in ("Nothing in this file has been executed against production", "NOT VERIFIED", "NOT EXECUTED", "no recurring continuity is claimed", "no production duration has been measured",
                   "Admission evidence and a gateway PASS are **not** publication permission", "Never re-stamp `generated_at`", "never extend a candidate's or evidence's expiry"):
        assert needle in TEXT, needle
    assert not re.search(r"(?i)\b(recovered|restored)\b[^.\n]*\b(production|customers)\b[^.\n]*\b(is|are|was|were)\b", TEXT)
