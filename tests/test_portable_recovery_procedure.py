"""The consolidated P0 recovery procedure (docs/ops/P0_RECOVERY_EXECUTION_PROCEDURE.md) is executable documentation. No PowerShell is available where this runs, so what is checked is what can be:
structure (balanced, ASCII, no semicolon chaining), every ``Invoke-Cli`` call against the REAL argument parser, every adapter parameter against the adapter's declared parameter block, the
host constants against the factory registry, the phase order, the commands each mode may call, and a list of constructs that must never appear. It proves nothing about PowerShell semantics:
the first host run does. Offline; nothing is executed."""
from __future__ import annotations

import contextlib
import io
import json
import re
import subprocess

import pytest

from tests.pp_support import REPO

from portable_pipeline import cli

DOC = REPO / "docs" / "ops" / "P0_RECOVERY_EXECUTION_PROCEDURE.md"
TEXT = DOC.read_text(encoding="utf-8")
BLOCKS = re.findall(r"```powershell\n(.*?)```", TEXT, re.S)
SCRIPT = next(b for b in BLOCKS if b.startswith("# ==== CDB-GPEC-001 P0 recovery procedure"))
ADAPTER = REPO / "ops" / "portable_pipeline" / "windows" / "Invoke-CdbPipeline.ps1"


def scrub(code: str) -> str:
    """Replace every string by ``S`` and drop comments, keeping line structure (a tiny PowerShell lexer: '...' with '' escape, "..." with backtick escape)."""
    out, i, n = [], 0, len(code)
    while i < n:
        c = code[i]
        if c == "#":
            while i < n and code[i] != "\n":
                i += 1
            continue
        if c == "'":
            i += 1
            while i < n:
                if code[i] == "'":
                    if i + 1 < n and code[i + 1] == "'":
                        i += 2
                        continue
                    break
                i += 1
            assert i < n, "unterminated single-quoted string"
            i += 1
            out.append("S")
            continue
        if c == '"':
            i += 1
            while i < n:
                if code[i] == "`":
                    i += 2
                    continue
                if code[i] == '"':
                    break
                i += 1
            assert i < n, "unterminated double-quoted string"
            i += 1
            out.append("S")
            continue
        out.append(c)
        i += 1
    return "".join(out)


CODE = scrub(SCRIPT)


def top_level_split(text: str):
    parts, depth, cur, quote = [], 0, "", None
    for ch in text:
        if quote:
            cur += ch
            if ch == quote:
                quote = None
            continue
        if ch in "'\"":
            quote = ch
            cur += ch
        elif ch in "([{":
            depth += 1
            cur += ch
        elif ch in ")]}":
            depth -= 1
            cur += ch
        elif ch == "," and depth == 0:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur.strip())
    return parts


def array_after(line: str, marker: str):
    start = line.index(marker) + len(marker)
    assert line[start - 2:start] == "@(", line
    depth, i, quote = 1, start, None
    while depth:
        ch = line[i]
        if quote:
            quote = None if ch == quote else quote
        elif ch in "'\"":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        i += 1
    return top_level_split(line[start:i - 1])


def literal(token: str) -> str:
    m = re.fullmatch(r"'((?:[^']|'')*)'", token)
    return m.group(1).replace("''", "'") if m else "X"          # a variable or expression: any value does for argument-shape checking


def cli_calls():
    calls = []
    for line in SCRIPT.splitlines():
        if "Invoke-Cli -Step" in line and "-CliArgs @(" in line and not line.lstrip().startswith("#"):
            step = re.search(r"-Step '([^']+)'", line).group(1)
            calls.append((step, [literal(t) for t in array_after(line, "-CliArgs @(")]))
    return calls


def parse(argv):
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        try:
            return cli.build_parser().parse_args(argv)
        except SystemExit as e:
            raise AssertionError(f"the real parser rejects {argv[0]}: {err.getvalue().strip().splitlines()[-1:]}") from e


# ----------------------------------------------------------------------------------------------------------------------------------------- structure
def test_the_script_is_ascii_balanced_and_chains_nothing_with_semicolons():
    assert SCRIPT.isascii() and "\t" not in SCRIPT
    assert ";" not in CODE, "no semicolon outside strings and comments: every statement on its own line, so a failing native call can never be followed on the same line"
    for open_, close in ("()", "{}", "[]"):
        assert CODE.count(open_) == CODE.count(close), (open_, close)
    depth = 0
    for ch in CODE:
        depth += (ch == "{") - (ch == "}")
        assert depth >= 0
    assert depth == 0
    assert "@'" not in SCRIPT and '@"' not in SCRIPT, "no here-string: pasted indentation breaks its terminator"


def test_every_native_call_reads_its_exit_code_on_the_next_line():
    lines = SCRIPT.splitlines()
    natives = [i for i, line in enumerate(lines) if re.search(r"=\s*@?\(?&\s*\$", line) and not line.lstrip().startswith("#")]
    assert len(natives) >= 5
    for i in natives:
        assert "$LASTEXITCODE" in lines[i + 1], f"line {i + 1}: {lines[i].strip()} is not followed by its exit-code capture"
    assert not re.search(r"^\s*&\s*\$", SCRIPT, re.M), "a bare native call would discard its exit code"


def test_phases_a_to_k_are_present_once_and_in_order_inside_the_right_mode():
    marks = re.findall(r"^# ---- ([0A-K])\. ", SCRIPT, re.M)
    assert marks == list("0ABCDEFGHIJK")
    prepare, verify = SCRIPT.index("if ($Mode -eq 'Prepare') {"), SCRIPT.index("if ($Mode -eq 'Verify') {")
    for letter in "ABCDEFGHI":
        assert prepare < SCRIPT.index(f"# ---- {letter}. ") < verify
    for letter in "JK":
        assert SCRIPT.index(f"# ---- {letter}. ") > verify


# ----------------------------------------------------------------------------------------------------------------------------------------- commands
PREPARE_COMMANDS = {"gateway-probe", "hold-status", "status", "stage-venv", "runtime-check", "slot", "selftest", "commercial-baseline", "verify-candidate", "verify-surfaces", "verify-serving", "handoff-matrix"}
VERIFY_COMMANDS = {"gateway-probe", "verify-published", "admission-confirm", "commercial-baseline"}


def test_every_cli_call_parses_against_the_real_parser_and_each_mode_calls_only_its_own_commands():
    calls = cli_calls()
    assert len(calls) >= 17
    verify_at = SCRIPT.index("if ($Mode -eq 'Verify') {")
    seen_prepare, seen_verify = set(), set()
    for step, argv in calls:
        ns = parse(argv)
        assert ns.command == argv[0]
        (seen_verify if SCRIPT.index(f"-Step '{step}'") > verify_at else seen_prepare).add(argv[0])
    assert seen_prepare == PREPARE_COMMANDS and seen_verify == VERIFY_COMMANDS


def test_the_publication_side_is_confined_to_verify_mode_and_ordered_proof_before_record():
    for banned in ("verify-admission", "admission-resolve", "hold-recover", "hold-resolve", "rollback-state", "ingest", "build-candidate", "admit", "prepare-workspace"):
        assert not any(argv[0] == banned for _, argv in cli_calls()), banned
    steps = [s for s, _ in cli_calls()]
    assert steps.index("J-gateway-probe") < steps.index("J-verify-published") < steps.index("J-admission-confirm")      # byte proof first: never record PUBLISHED on a hope
    confirm = next(argv for s, argv in cli_calls() if s == "J-admission-confirm")
    assert confirm[confirm.index("--outcome") + 1] == "PUBLISHED"


def test_the_cycle_is_the_real_adapter_with_only_declared_parameters_and_none_of_the_forbidden_ones():
    head = ADAPTER.read_text(encoding="utf-8").split("param(", 1)[1].split("\n)", 1)[0]
    declared = set(re.findall(r"\$([A-Za-z]+)(?:\s*=|,|\s*$)", head, re.M))
    line = next(l for l in SCRIPT.splitlines() if l.startswith("$AdapterArgs = @("))
    tokens = [literal(t) for t in array_after(line, "$AdapterArgs = @(")]
    params = {t[1:] for t in tokens if t.startswith("-") and t not in ("-NoProfile", "-NonInteractive", "-File")}
    assert params <= declared, params - declared
    assert {"Repo", "Commit", "StateDir", "WorkRoot", "PythonExe", "StagesHost", "WslDistro", "StageVenv", "BootstrapStageVenv", "ConfigFile"} == params
    assert tokens[tokens.index("-StagesHost") + 1] == "Wsl"
    for forbidden in ("StageRoot", "PlanOnly", "StopAfter", "AutoRecoverHold", "AllowColdStart", "Mode", "AuthorizationRef"):
        assert forbidden not in params, forbidden


# ----------------------------------------------------------------------------------------------------------------------------------------- safety
def test_no_forbidden_construct_appears_in_the_script():
    allowed_force = "New-Item -ItemType Directory -Force -Path $Evidence"
    assert SCRIPT.count(allowed_force) == 1, "the only -Force creates the evidence directory"
    low = SCRIPT.replace(allowed_force, "").lower()
    for banned in ("http.sslverify=false", "sslverify=0", "sslverify false", "safe.directory", "-force", "reset --hard", "git push", "git gc", "git clean", "worktree remove", "worktree prune",
                   "remove-item", "wrangler", "aws s3", "r2_upload", "r2_resync", "register-scheduledtask", "set-scheduledtask", "enable-scheduledtask", "unregister", "disable-scheduledtask",
                   "invoke-webrequest", "invoke-restmethod", "curl", "setx", "config --global", "config --system", "--unset", "extensions.worktreeconfig=", "sparse-checkout", "pip install",
                   "--user", "break-system-packages", "stop-process", "taskkill", "set-date", "set-timezone", "w32tm", "hwclock", "password", "apikey", "api_key", "authorization:", "bearer"):
        assert banned not in low, banned
    for word in (r"\bgh\s", r"\bkill\b", r"\bsecret\b"):
        assert not re.search(word, low), word
    assert not re.search(r"<[A-Za-z][^>\n]*>", SCRIPT), "no placeholder in angle brackets"
    assert "@@" not in SCRIPT


def test_tls_stays_verified_and_the_only_git_override_is_a_per_command_openssl_backend():
    overrides = re.findall(r"'-c', '([^']+)'", SCRIPT)
    assert overrides == ["http.sslBackend=openssl"]
    assert "ls-remote" in SCRIPT and "--filter=blob:none" in SCRIPT and "--detach" in SCRIPT and "--is-ancestor" in SCRIPT and "--missing=print" in SCRIPT
    assert "--stdin" not in SCRIPT, "object ids go as arguments in bounded batches (a piped list would carry CRLF from PowerShell)"
    assert "[Math]::Min($From + $BatchSize" in SCRIPT and "$BatchSize = 400" in SCRIPT
    for other in re.findall(r"^(?:git|`git)[^\n]*", TEXT, re.M):
        assert "sslVerify" not in other and "safe.directory '*'" not in other
    persisted = re.findall(r"config --local[^\n]*", TEXT)
    assert persisted and all("http.sslBackend" in p for p in persisted)


def test_no_code_block_in_the_document_advises_an_unsafe_git_or_secret_handling_form():
    # Prose may name what is forbidden ("no safe.directory=*"); a code block that a person pastes may not contain it.
    fenced = "\n".join(re.findall(r"```[a-z]*\n(.*?)```", TEXT, re.S))
    for banned in ("safe.directory '*'", "safe.directory=*", "safe.directory *", "sslVerify=false", "sslVerify false", "reset --hard", "--force", "push --force", "--global --unset"):
        assert banned not in fenced, banned
    assert "$AuthorityReady = $true" in TEXT and "never prompts" in TEXT


def test_the_stop_conditions_the_directive_requires_are_implemented_before_any_state_change():
    for needle in ("production already answers 200 on every probed route", "HOLD.json exists in", "another writer published", "another pipeline or factory process", "a pipeline process is running inside WSL",
                   "http.sslVerify is false", "tracked modifications", "is not an ancestor of", "still missing", "WSL git reads HEAD", "Python 3.11 or newer", "Node 22", "RUNTIME_READY",
                   "never changes a clock", "is already COMMITTED", "has not confirmed readiness", "published=false", "the cycle built"):
        assert needle in SCRIPT, needle
    assert SCRIPT.index("# ---- G.") < SCRIPT.index("$AdapterArgs = @(") and SCRIPT.index("has not confirmed readiness") < SCRIPT.index("$AdapterArgs = @(")
    assert SCRIPT.index("# ---- C.") < SCRIPT.index("# ---- D.") < SCRIPT.index("# ---- E.") < SCRIPT.index("# ---- F.")
    assert SCRIPT.index("C-materialize") < SCRIPT.index("C-switch-detach")                     # objects first, then the working tree moves


# ----------------------------------------------------------------------------------------------------------------------------------------- facts
def test_host_constants_match_the_factory_registry_and_the_runbook():
    prepare = next(j for j in json.loads((REPO / "config/factory/jobs.json").read_text(encoding="utf-8"))["jobs"] if j["id"] == "intel-prepare-4h")
    argv = prepare["steps"][0]["argv"]
    for name, value in (("$Pwsh", argv[0]), ("$Py", argv[argv.index("-PythonExe") + 1]), ("$Distro", argv[argv.index("-WslDistro") + 1])):
        assert f"{name} = '{value}'" in SCRIPT, name
    assert "$Data = 'C:\\CDB\\factory-live\\portable'" in SCRIPT and "$Data = 'C:\\CDB\\factory-live\\portable'" in (REPO / "docs/ops/FRESH_GENERATION_RUNBOOK.md").read_text(encoding="utf-8")
    assert "${DATA}\\portable\\state" in "\n".join(argv)
    assert "$State = Join-Path $Data 'state'" in SCRIPT and "$Work = Join-Path $Data 'work'" in SCRIPT


BASE_COMMIT = "8c8b6e6b092ed6d34807acc78a8ea1801df6ced2"        # the last commit whose seven pinned Worker sources equal the deployed R10 build
PINNED_COMMIT = "d7993d876f1ecc9f082547c2e4bb895748abb7cd"      # the recovery line's tip when this variant was written (pushed as cdb-recovery-pre-task36)


def _git(*args):
    return subprocess.run(["git", *args], cwd=REPO, capture_output=True, text=True)


def test_the_pinned_commit_is_a_full_sha_that_is_an_ancestor_of_this_checkout_when_the_history_is_present():
    commit = re.search(r"^\$Commit = '([0-9a-f]{40})'", SCRIPT, re.M).group(1)
    assert commit == PINNED_COMMIT and commit in TEXT
    if _git("cat-file", "-e", f"{commit}^{{commit}}").returncode != 0:
        pytest.skip("the pinned commit is not in this clone (shallow history)")
    assert _git("merge-base", "--is-ancestor", commit, "HEAD").returncode == 0, "HEAD must descend from the pinned commit"
    if _git("cat-file", "-e", f"{BASE_COMMIT}^{{commit}}").returncode == 0:
        assert _git("merge-base", "--is-ancestor", BASE_COMMIT, commit).returncode == 0, "the pinned commit must descend from the worker-parity base"


def test_the_pinned_commit_keeps_worker_parity_and_runs_the_same_pipeline_code_as_this_checkout():
    commit = PINNED_COMMIT
    if _git("cat-file", "-e", f"{commit}^{{commit}}").returncode != 0 or _git("cat-file", "-e", f"{BASE_COMMIT}^{{commit}}").returncode != 0:
        pytest.skip("history is not present in this clone")
    # Worker parity with the deployed R10 build: nothing under workers/ differs from the parity base.
    assert _git("diff", "--quiet", BASE_COMMIT, commit, "--", "workers").returncode == 0, "the pinned commit changes a Worker source: admission would refuse it"
    # What the host runs is the pinned commit. Anything this checkout adds on top must be documents or this test, so the procedure never describes code it does not run.
    changed = [p for p in _git("diff", "--name-only", commit, "HEAD").stdout.split() if p]
    stray = [p for p in changed if not (p.startswith("docs/") or p == "tests/test_portable_recovery_procedure.py")]
    assert stray == [], f"files differ between the pinned commit and HEAD that the host would not run: {stray}"


def test_the_checkout_is_a_detached_switch_that_never_moves_a_branch_and_fetches_only_the_recovery_branch():
    assert re.search(r"^\$RecoveryBranch = 'cdb-recovery-pre-task36'", SCRIPT, re.M)
    assert "'fetch', '--no-tags', 'origin', $RecoveryBranch" in SCRIPT
    assert "'origin', 'main'" not in SCRIPT, "the pinned commit is not on main"
    assert "'switch', '--detach', $Commit" in SCRIPT
    # no command that moves, creates, resets or deletes a branch or discards work
    for verb in ("'merge'", "'reset'", "'checkout'", "'branch'", "'stash'", "'clean'", "'restore'", "'rebase'", "'pull'", "'worktree', 'remove'", "'update-ref'"):
        assert verb not in SCRIPT, verb
    # a detached start that is not an ancestor of the commit would be orphaned by the switch: that guard comes first
    assert SCRIPT.index("if ($Branch -eq '')") < SCRIPT.index("C-switch-detach")
    assert SCRIPT.index("is detached and is not an ancestor of") < SCRIPT.index("C-switch-detach")
    assert SCRIPT.index("C-materialize") < SCRIPT.index("C-switch-detach")


def test_the_prose_states_its_own_limits_and_the_operator_only_actions():
    for needle in ("NOT RUN ON THE HOST", "no `pwsh`", "Operator-only actions", "protected publication authority", "Never `*`", "AUTONOMOUSLY CERTIFIED", "cross-runtime locking",
                   "Task 36 deployment", "cdb-recovery-pre-task36", "Nothing in this procedure publishes"):
        assert needle in TEXT, needle


def test_the_factory_job_binds_the_stage_venv_per_identity_and_stays_disabled_without_the_optional_layout():
    # P0-L: the unattended job must run the same isolated stage venv the procedure builds. `~` is resolved by the stage host (WSL) for the identity that runs the task: a Windows user's distro
    # registration, and therefore HOME, is per user, so the factory account gets its own venv instead of the operator's absolute path.
    job = next(j for j in json.loads((REPO / "config/factory/jobs.json").read_text(encoding="utf-8"))["jobs"] if j["id"] == "intel-prepare-4h")
    argv = job["steps"][0]["argv"]
    assert argv[argv.index("-StageVenv") + 1] == "~/.cdb/stage-venv" and "-BootstrapStageVenv" in argv
    assert job["enabled"] is False and "-StageRoot" not in argv and "-AutoRecoverHold" not in argv and "-PlanOnly" not in argv
    head = ADAPTER.read_text(encoding="utf-8").split("param(", 1)[1].split("\n)", 1)[0]
    declared = set(re.findall(r"\$([A-Za-z]+)(?:\s*=|,|\s*$)", head, re.M))
    used = {a[1:] for a in argv if re.fullmatch(r"-[A-Za-z]+", a) and a not in ("-NoProfile", "-NonInteractive", "-File")}
    assert used <= declared, used - declared
