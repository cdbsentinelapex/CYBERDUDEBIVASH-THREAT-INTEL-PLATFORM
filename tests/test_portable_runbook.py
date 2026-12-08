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


# --------------------------------------------------------------------------------------------------------------------------- standalone Codex execution prompt
PROMPT = REPO / "docs" / "ops" / "CODEX_EXECUTION_PROMPT.md"
PROMPT_TEXT = PROMPT.read_text(encoding="utf-8")
WINDOWS_DOC = (REPO / "docs" / "ops" / "PORTABLE_PIPELINE_WINDOWS_VERIFICATION.md").read_text(encoding="utf-8")
ALLOWED_STATUS = ("IMPLEMENTED", "TESTED OFFLINE", "NATIVE VERIFIED", "DEPLOYED", "LIVE VERIFIED", "BLOCKED", "NOT EXECUTED")
MATRIX_ROWS = ["Canonical feed role corrected", "Gateway serving predicate parity", "Default-deny admission", "Candidate identity binding", "Multi-surface verification", "Report index verification",
               "Last-verified handling", "Native-compatible regression suite", "R10 commercial baseline", "Consolidated bundle verification", "Codex executable handoff", "Live HTTP 503 root cause",
               "Fresh production generation", "Protected publication", "Actual customer delivery", "Recurring generation continuity"]


def test_every_launch_command_in_the_codex_prompt_parses_against_the_real_cli_in_the_documented_order():
    inv = launch_invocations(PROMPT_TEXT)
    commands = [parse(argv).command for _, argv in inv]
    assert len(commands) >= 16 and {"selftest", "exit-codes", "stages-plan", "commercial-baseline", "status", "slot", "verify-surfaces", "verify-serving", "reconcile-archive", "verify-admission",
                                    "admission-confirm", "verify-published", "gateway-probe", "gateway-diagnose", "rollback-state", "admission-resolve"} <= set(commands)
    first = {c: commands.index(c) for c in set(commands)}
    assert first["verify-surfaces"] < first["verify-admission"] < first["admission-confirm"] < first["verify-published"] < first["gateway-probe"] < first["gateway-diagnose"]
    assert first["selftest"] < first["status"] and first["commercial-baseline"] < first["selftest"]
    phases = [PROMPT_TEXT.index(f"## Phase {n}") for n in range(8)]
    assert phases == sorted(phases)
    assert PROMPT_TEXT.index("## Phase 2") < PROMPT_TEXT.index("## Phase 3") < PROMPT_TEXT.index("## Phase 5") < PROMPT_TEXT.index("## Phase 6")      # the receipt of the outage precedes any change


def test_the_codex_prompt_uses_only_declared_powershell_parameters_and_never_publishes_or_mutates_credentials():
    def declared(ps1):
        head = ps1.read_text(encoding="utf-8").split("param(", 1)[1].split("\n)", 1)[0]
        return set(re.findall(r"\$([A-Za-z]+)(?:\s*=|,|\s*$)", head, re.M))
    params = {"Invoke-CdbPipeline.ps1": declared(REPO / "ops/portable_pipeline/windows/Invoke-CdbPipeline.ps1"),
              "Invoke-CdbGatewayDiagnostic.ps1": declared(REPO / "ops/portable_pipeline/windows/Invoke-CdbGatewayDiagnostic.ps1")}
    checked = 0
    for b in blocks(PROMPT_TEXT):
        for line in logical_lines(b):
            for script, declared_params in params.items():
                if script in line:
                    used = set(re.findall(r"\s-([A-Za-z]+)\b", line.split(script, 1)[1]))
                    assert used and used <= declared_params, (script, used - declared_params)
                    checked += 1
    assert checked == 3
    code = "\n".join("\n".join(logical_lines(b)) for b in blocks(PROMPT_TEXT))
    for banned in ("gh workflow", "gh run", "wrangler", "aws s3", "Invoke-WebRequest", "Invoke-RestMethod", "curl ", "git push", "git reset", "git clean", "--force", "Register-ScheduledTask",
                   "Set-ScheduledTask", "Enable-ScheduledTask", "Unregister", "setx", "r2_upload", "r2_resync", "Out-File", "Set-Content", "gateway-fetch-object"):
        assert banned not in code, banned
    for name in set(re.findall(r"scripts\\([A-Za-z0-9_]+\.py)", PROMPT_TEXT)):
        assert (REPO / "scripts" / name).is_file(), name


def test_the_codex_prompt_carries_the_standing_prohibitions_and_the_exact_identities():
    for needle in ("Never push", "dispatch/re-run/enable a GitHub Actions workflow", "Do not merge PR #1161", "no `git reset --hard`", "Create, rotate, delete or modify NO credential",
                   "0f4a7765-0d92-4bd2-b999-1cba26658039", "91d4c53bc5fe53196277e133c18d8be02a8c0867", "8eb7f2c9f6300a7b0393245ce48a1e6f548e8223", "cdb-apex-public-showcase",
                   "is NOT publication permission", "no `generated_at` rewrite", "Do not retry prohibited network access", "NOT EXECUTED", "all five routes return 200", "under 6 h"):
        assert needle in PROMPT_TEXT, needle
    assert "cdb-claude-p0-gateway-recovery.bundle" in PROMPT_TEXT and "cdb-claude-p0-gateway-recovery.bundle" in WINDOWS_DOC
    for sha in ("8eb7f2c9f6300a7b0393245ce48a1e6f548e8223", "91d4c53bc5fe53196277e133c18d8be02a8c0867"):
        assert sha in WINDOWS_DOC and re.fullmatch(r"[0-9a-f]{40}", sha)                                 # the same prerequisites are documented where the bundle is applied
        # The previous branch tip exists only in checkouts that carried the earlier delivery; a clean clone of main does not have it. When the object IS present it must be a commit.
        assert git_object_type(sha) in ("commit", "")


def git_object_type(sha):
    import subprocess
    return subprocess.run(["git", "cat-file", "-t", sha], cwd=REPO, capture_output=True, text=True).stdout.strip()


def test_the_prompts_evidence_matrix_has_the_sixteen_required_rows_and_only_repository_evidenced_statuses():
    rows = re.findall(r"^\| ([^|]+?) \| ([^|]*?) \|([^|]*)\|$", PROMPT_TEXT.split("## Report back", 1)[1], re.M)
    rows = [r for r in rows if r[0] not in ("Row", "---") and not r[0].startswith("---")]
    assert [r[0] for r in rows] == MATRIX_ROWS
    for name, side, result in rows:
        assert result.strip() == "", name                                                                 # the host fills this; nothing is pre-filled for it
        first = re.split(r"[;(]", side)[0].strip()
        assert first in ALLOWED_STATUS, (name, side)
        assert first not in ("NATIVE VERIFIED", "DEPLOYED", "LIVE VERIFIED"), name                      # the repository side cannot claim host or production verification
    by = {r[0]: r[1] for r in rows}
    for live in MATRIX_ROWS[11:]:
        assert by[live] == "NOT EXECUTED", live
    assert "NOT EXECUTED" in by["Native-compatible regression suite"]                                    # Windows execution is the host's, said in the same cell


def test_the_windows_verification_doc_documents_the_bounded_bundle_recovery_and_native_commands():
    for needle in ("must print \"... is okay\"", "Fetch into a NEW ref", "Bounded recovery", "Never `git reset --hard`", "--is-shallow-repository", "UTF-8 without a BOM", "isolated virtual environment",
                   "node --test --test-reporter=tap", "Push-Location (Join-Path $Repo 'workers\\intel-gateway')", "--strict-markers", "scripts\\regression_tests.py", "CODEX_EXECUTION_PROMPT.md"):
        assert needle in WINDOWS_DOC, needle


def test_the_delivered_evidence_matrix_has_the_sixteen_rows_with_only_permitted_statuses_and_no_production_claim():
    matrix = (REPO / "docs" / "ops" / "GATEWAY_RECOVERY_EVIDENCE_MATRIX.md").read_text(encoding="utf-8")
    rows = re.findall(r"^\| (\d+) \| ([^|]+?) \| ([^|]+?) \| ", matrix, re.M)
    assert [r[1] for r in rows] == MATRIX_ROWS and [int(r[0]) for r in rows] == list(range(1, 17))
    status = {r[1]: r[2] for r in rows}
    assert set(status.values()) <= set(ALLOWED_STATUS)
    assert not {v for v in status.values()} & {"NATIVE VERIFIED", "DEPLOYED", "LIVE VERIFIED"}          # nothing here ran on Windows or in production
    assert status["Live HTTP 503 root cause"] == "BLOCKED"                                              # probed read-only on the host; the stored-object read needs credentials the host shell does not hold
    for live in MATRIX_ROWS[12:]:
        assert status[live] == "NOT EXECUTED", live
    assert status["Codex executable handoff"] == "IMPLEMENTED"
    assert "UNCONFIRMED" in matrix and "is a repository check, not an actual worldwide release" in matrix and "no recovery is claimed" in matrix
    # the numbers it quotes are the ones this suite and the handoff can be held to
    assert "689 passed" in matrix and "1253 tests, 1252 pass" in matrix and "41/41" in matrix and "1267 pass, 4 fail, 1 error" in matrix


# --------------------------------------------------------------------------------------------------------------------------- failure-injection coverage matrix
def test_the_failure_injection_matrix_cites_only_tests_that_exist_and_its_totals_add_up():
    doc = (REPO / "docs" / "ops" / "FAILURE_INJECTION_MATRIX.md").read_text(encoding="utf-8")
    rows = [ln for ln in doc.splitlines() if re.match(r"^\| \d+ \|", ln)]
    assert [int(re.match(r"^\| (\d+) \|", ln).group(1)) for ln in rows] == list(range(1, 39))
    counts = {"TESTED OFFLINE": 0, "PARTIAL": 0, "NOT COVERED": 0}
    for ln in rows:
        cells = [c.strip() for c in ln.strip().strip("|").split(" | ")]
        status, evidence = cells[2], cells[3]
        assert status in counts, ln
        counts[status] += 1
        refs = re.findall(r"`([^`]+)`", evidence)
        assert refs or status == "NOT COVERED", f"row {cells[0]}: a covered scenario must cite its evidence"
        for ref in refs:
            path, _, name = ref.partition("::")
            assert (REPO / path).is_file(), ref
            if name:
                assert re.search(rf"^\s*(async )?def {re.escape(name)}\(", (REPO / path).read_text(encoding="utf-8"), re.M), f"{ref} does not exist"
    assert "Totals (38 scenarios): " + ", ".join(f"{counts[k]} {k}" for k in ("TESTED OFFLINE", "PARTIAL", "NOT COVERED")) in doc
