"""Static contract tests for the PowerShell 7 adapter (there is no pwsh in the cloud environment: execution on Windows is a separate,
documented qualification step). These tests pin everything that CAN be checked offline: the exit-code table, that every command and flag
the script passes exists in the Python CLI, that the script cannot publish, and that it never handles credentials."""
import re
from pathlib import Path

import pytest

from tests.pp_support import REPO
from portable_pipeline import cli, exitcodes as X

PS1 = REPO / "ops" / "portable_pipeline" / "windows" / "Invoke-CdbPipeline.ps1"
TEXT = PS1.read_text(encoding="utf-8")


def parser_options():
    parser = cli.build_parser()
    sub = next(a for a in parser._actions if getattr(a, "choices", None) and "ingest" in a.choices)
    return {name: {o for a in sp._actions for o in a.option_strings} for name, sp in sub.choices.items()}


def array_literals(text):
    """Every `@('command', ...)` literal whose first element is a quoted word, with balanced parentheses."""
    out = []
    for m in re.finditer(r"@\('([a-z][a-z-]*)'", text):
        depth, i = 0, m.start() + 1
        while i < len(text):
            depth += (text[i] == "(") - (text[i] == ")")
            i += 1
            if depth == 0:
                break
        out.append((m.group(1), text[m.start():i]))
    return out


def test_exit_code_table_matches_the_python_contract():
    block = re.search(r"\$ExitCodes = \[ordered\]@\{(.*?)\n\}", TEXT, re.S).group(1)
    table = {k: int(v) for k, v in re.findall(r"([A-Z_]+) = (\d+)", block)}
    assert table == {name: code for code, name in X.NAMES.items()}
    holds = [int(x) for x in re.search(r"\$HoldCodes = @\(([\d, ]+)\)", TEXT).group(1).split(",")]
    assert sorted(holds) == sorted(X.HOLD_CODES)


def test_every_command_and_flag_the_script_passes_exists_in_the_python_cli():
    options = parser_options()
    seen = set()
    for cmd, literal in array_literals(TEXT):
        if cmd not in options:
            continue
        seen.add(cmd)
        for flag in re.findall(r"'(--[a-z][a-z-]*)'", literal):
            assert flag in options[cmd], f"{cmd}: {flag} is not accepted by the CLI"
    assert {"slot", "stages-plan", "prepare-workspace", "ingest", "stages-run", "build-candidate", "verify-candidate", "admit"} <= seen
    union = set().union(*options.values())
    assert all(flag in union for flag in re.findall(r"'(--[a-z][a-z-]*)'", TEXT))


def test_the_adapter_never_publishes_and_never_touches_credentials():
    calls = {cmd for cmd, _ in array_literals(TEXT)}
    assert not calls & {"admission-confirm", "admission-resolve", "verify-published", "rollback-state"}, "publication-side commands belong to the protected authority"
    assert "published = $false" in TEXT and "$Summary.published = $false" in TEXT
    for banned in ("Invoke-Expression", "iex ", "Invoke-WebRequest", "Invoke-RestMethod", "curl ", "wrangler", "aws ", "git push", "Set-Content -Path"):
        assert banned not in TEXT, banned
    assert not re.search(r"(?i)(token|secret|password|api[_-]?key)\s*=", TEXT.replace("NVD_API_KEY", ""))
    assert "#Requires -Version 7" in TEXT and "Set-StrictMode -Version Latest" in TEXT and "$ErrorActionPreference = 'Stop'" in TEXT


def test_hold_codes_are_parked_not_retried_and_observation_cannot_reach_admission():
    assert "HOLD.json" in TEXT and "$HoldCodes -contains $Code" in TEXT
    obs = TEXT[TEXT.index("if ($Mode -eq 'StaleBaselineObservation') {\n    # An observation"):]
    assert obs.index("OBSERVATION_RECORDED_NOT_PUBLISHABLE") < obs.index("build-candidate")
    assert "OBSERVATION_UNAUTHORIZED" in TEXT


def test_script_is_ascii_and_the_documented_stage_order_is_the_executed_order():
    TEXT.encode("ascii")
    order = [TEXT.index(f"Invoke-Cdb '{n}'") for n in ("slot", "stages-plan", "prepare-workspace", "ingest", "stages-run", "build-candidate", "verify-candidate", "admit")]
    assert order == sorted(order)


def test_runtime_readiness_is_checked_in_the_stage_host_interpreter_before_any_workspace_work():
    """A module missing in WSL made step 46 die inside a continue-on-error step after a ~25 min run; the check is seconds, read-only, and blocks first (exit 4)."""
    order = [TEXT.index(f"Invoke-Cdb '{n}'") for n in ("stages-plan", "runtime-check", "prepare-workspace", "ingest", "stages-run")]
    assert order == sorted(order)
    line = next(ln for ln in TEXT.splitlines() if "Invoke-Cdb 'runtime-check'" in ln)
    assert "'runtime-check', '--repo', (ConvertTo-HostPath $Repo), '--commit', $Commit" in line and "-ViaWsl:($StagesHost -eq 'Wsl')" in line
    assert "Assert-Ok $r 'runtime-check'" in TEXT
    assert TEXT.index("PLAN_ONLY") < TEXT.index("Invoke-Cdb 'runtime-check'"), "-PlanOnly stays offline and never touches the stage host"
    lines = TEXT.splitlines()
    guard_at = next(i for i, ln in enumerate(lines) if ln.strip() == "if ($StopAfter -notin @('Ingest') -and $Mode -eq 'Fresh') {")
    assert guard_at < next(i for i, ln in enumerate(lines) if "Invoke-Cdb 'runtime-check'" in ln), "ingest-only and observation runs execute no stage steps, so they need no stage-host check"
    assert "$VenvArgs" in line, "the probe must use the same stage venv that stages-run will use"


def test_stage_venv_is_bootstrapped_only_on_request_and_passed_to_both_stage_commands():
    """No scheduled run installs anything unasked: -BootstrapStageVenv is explicit; -StageVenv alone only VERIFIES (runtime-check) and then runs the steps in it."""
    assert "[switch]$BootstrapStageVenv" in TEXT and "[string]$StageVenv" in TEXT
    assert "'--stage-venv', $StageVenv" in TEXT and "$stageArgs += $VenvArgs" in TEXT
    boot = TEXT.split("if ($BootstrapStageVenv) {", 1)[1].split("}", 1)[0]
    assert "Invoke-Cdb 'stage-venv'" in boot and "'--venv', $StageVenv" in boot and "-ViaWsl:($StagesHost -eq 'Wsl')" in boot
    assert "-BootstrapStageVenv needs -StageVenv" in TEXT
    code = "\n".join(ln for ln in TEXT.splitlines() if not ln.lstrip().startswith("#"))             # comments may NAME the forbidden forms
    assert "sudo" not in code and "--user" not in code and "break-system-packages" not in code and "pip install" not in code


def test_every_step_result_document_is_persisted_and_its_detail_is_in_the_summary():
    """Run 20261208T173156Z failed in runtime-check but only the reason survived: the adapter kept stderr and dropped the stdout JSON that names the module."""
    assert '"$Step.result.json"' in TEXT and "WriteAllText($resultFile, $text, (New-Object System.Text.UTF8Encoding($false)))" in TEXT
    assert "detail = (Get-Prop $doc 'detail')" in TEXT and "result_json = $resultFile" in TEXT


def test_the_adapter_hands_the_authority_admission_evidence_written_outside_the_sealed_candidate():
    """Without `--evidence-out` the authority would have to re-run `admit --reserve` for the same slot to obtain evidence; `verify-admission` needs the file from THIS reservation."""
    admit = next(lit for cmd, lit in array_literals(TEXT) if cmd == "admit")
    assert "'--reserve'" in admit and "'--evidence-out', $EvidenceOut" in admit
    assert "Join-Path $WorkRoot \"admission/$Slot-$RunId\"" in TEXT and "$Cand.candidate_path" not in TEXT.split("$EvidenceOut = ", 1)[1].split("\n", 1)[0]
    assert "evidence_sha256 = (Get-FileHash -LiteralPath $EvidenceOut" in TEXT and "verify-admission" in TEXT and "is not publication authority" in TEXT


def test_package_sources_have_no_windows_hazards():
    """Static native-Windows audit of every module the pipeline runs under CPython: text I/O must name its encoding (the Windows default code page is not UTF-8, so
    an implicit encoding silently corrupts or rejects evidence), nothing may go through a shell, and POSIX-only modules may only be imported behind `except ImportError`.
    This does not replace running the suites on Windows; it pins the hazards that can be found without it."""
    import ast
    posix_only = {"fcntl", "resource", "pwd", "grp", "termios"}
    problems = []
    for path in sorted((REPO / "ops" / "portable_pipeline").glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        guarded = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Try) and any(
                    h.type is not None and "ImportError" in ast.dump(h.type) for h in node.handlers):
                guarded.update(id(n) for b in node.body for n in ast.walk(b))
        for node in ast.walk(tree):
            where = f"{path.name}:{getattr(node, 'lineno', 0)}"
            if isinstance(node, (ast.Import, ast.ImportFrom)) and id(node) not in guarded:
                names = [a.name for a in node.names] if isinstance(node, ast.Import) else [node.module or ""]
                if {n.split(".")[0] for n in names} & posix_only:
                    problems.append(f"{where} unguarded POSIX-only import {names}")
            if not isinstance(node, ast.Call):
                continue
            fn = node.func
            name = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
            keywords = {k.arg: k.value for k in node.keywords}
            if name in ("read_text", "write_text") and "encoding" not in keywords:
                problems.append(f"{where} {name}() without encoding")
            if name == "open" and isinstance(fn, ast.Name):
                mode = node.args[1].value if len(node.args) > 1 and isinstance(node.args[1], ast.Constant) else (
                    keywords["mode"].value if isinstance(keywords.get("mode"), ast.Constant) else "r")
                if "b" not in str(mode) and "encoding" not in keywords:
                    problems.append(f"{where} text-mode open() without encoding")
            if name in ("run", "Popen", "check_output", "check_call", "call") and isinstance(keywords.get("shell"), ast.Constant) and keywords["shell"].value:
                problems.append(f"{where} shell=True")
            if isinstance(fn, ast.Attribute) and name in ("system", "popen") and getattr(fn.value, "id", "") == "os":
                problems.append(f"{where} os.{name}")
    assert not problems, problems


# ---------------------------------------------------------------------------------------------------------------------------- PowerShell lexical hazards
# There is no PowerShell in the cloud environment, so the real parser cannot run here: the first parse of Invoke-CdbPipeline.ps1 happened on the Windows host and found
# `"... in $StateDir: an operator ..."` (a variable followed by a colon is read as a drive-qualified variable, a parse error). This is a deliberately small lexer that pins
# that whole class of mistake and basic well-formedness. It does NOT replace the host parse check (PORTABLE_PIPELINE_WINDOWS_VERIFICATION.md section 3a).
_VARIABLE_COLON = re.compile(r"\$[A-Za-z_][A-Za-z0-9_]*:(?![A-Za-z0-9_${(\\])")


def ps_lex(text):
    """Return (segments, problems). Segments are (kind, text) with kind in code | sq | dq | comment; `$( ... )` inside a double-quoted string is lexed as code."""
    segments, problems = [], []

    def scan_string(i, quote):
        """text[i] is just after the opening quote; returns the index after the closing quote."""
        buf = []
        while i < len(text):
            c = text[i]
            if quote == '"' and c == "`":
                buf.append(text[i:i + 2]); i += 2; continue
            if c == quote:
                if i + 1 < len(text) and text[i + 1] == quote:             # doubled quote is a literal quote
                    buf.append(quote * 2); i += 2; continue
                segments.append(("sq" if quote == "'" else "dq", "".join(buf)))
                return i + 1
            if quote == '"' and c == "$" and text[i + 1:i + 2] == "(":
                segments.append(("dq", "".join(buf))); buf = []
                depth, j = 1, i + 2
                start = j
                while j < len(text) and depth:
                    if text[j] in "\"'":
                        j = scan_string(j + 1, text[j]); continue
                    depth += (text[j] == "(") - (text[j] == ")")
                    j += 1
                segments.append(("code", text[start:j - 1]))
                i = j; continue
            buf.append(c); i += 1
        problems.append(f"unterminated {quote} string")
        segments.append(("sq" if quote == "'" else "dq", "".join(buf)))
        return i

    i, code = 0, []

    def flush():
        if code:
            segments.append(("code", "".join(code))); code.clear()
    while i < len(text):
        c, two = text[i], text[i:i + 2]
        if two == "<#":
            flush(); end = text.find("#>", i + 2)
            if end < 0:
                problems.append("unterminated block comment"); break
            segments.append(("comment", text[i:end + 2])); i = end + 2; continue
        if c == "#" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] in "$_")):
            flush(); end = text.find("\n", i); end = len(text) if end < 0 else end
            segments.append(("comment", text[i:end])); i = end; continue
        if c in "\"'":
            flush(); i = scan_string(i + 1, c); continue
        if c == "`":
            code.append(text[i:i + 2]); i += 2; continue
        code.append(c); i += 1
    flush()
    return segments, problems


@pytest.mark.parametrize("name", ["Invoke-CdbPipeline.ps1", "Invoke-CdbGatewayDiagnostic.ps1"])
def test_powershell_scripts_have_no_lexical_parse_hazards(name):
    segments, problems = ps_lex((PS1.parent / name).read_text(encoding="utf-8"))
    assert not problems, problems
    hazards = [m.group(0) + " ..." for kind, seg in segments if kind in ("dq", "code") for m in _VARIABLE_COLON.finditer(seg)]
    assert not hazards, f"{name}: a variable followed by ':' is a drive-qualified variable (parse error); write ${{Name}}: or $($Name): -> {hazards}"
    code = "".join(seg for kind, seg in segments if kind == "code")
    for open_, close in ("{}", "()", "[]"):
        assert code.count(open_) == code.count(close), f"{name}: unbalanced {open_}{close} outside strings and comments"
    depth = 0
    for ch in code:
        depth += (ch == "{") - (ch == "}")
        assert depth >= 0, f"{name}: '}}' before its '{{'"


def test_the_lexical_check_catches_the_defect_that_the_host_parser_found():
    bad = 'Write-Result $ExitCodes.LOCKED "HOLD.json exists in $StateDir: an operator must resolve it"'
    good = 'Write-Result $ExitCodes.LOCKED "HOLD.json exists in ${StateDir}: an operator must resolve it"'
    for text, expect in ((bad, True), (good, False), ('"drive $env:TEMP and $($a.b): x" + \'$notvar: kept\'', False)):
        segments, problems = ps_lex(text)
        assert not problems
        found = any(_VARIABLE_COLON.search(seg) for kind, seg in segments if kind in ("dq", "code"))
        assert found is expect, text
    assert ps_lex('"never closed')[1] and ps_lex("<# never closed")[1]


# Host-observed defect (Windows, PowerShell 7.6): `Invoke-CdbPipeline.ps1 -PlanOnly` without -PythonExe failed with
# "The term 'py -3' is not recognized". `return , @('py', '-3')` wraps the argv in a one-element array, so
# `@(Resolve-Python)` is [[py, -3]] and `& $argv[0]` receives the nested array, which PowerShell stringifies to 'py -3'.
# (With -PythonExe the nested array holds one string, which stringifies to the path, so the bug hid behind that flag.)
_NESTED_RETURN = re.compile(r"\breturn\s*,\s*@?\(")


def _resolve_python_body(text):
    start = text.index("function Resolve-Python")
    depth, i = 0, text.index("{", start)
    begin = i
    while i < len(text):
        depth += (text[i] == "{") - (text[i] == "}")
        i += 1
        if depth == 0:
            return text[begin:i]
    raise AssertionError("unterminated Resolve-Python")


@pytest.mark.parametrize("name", ["Invoke-CdbPipeline.ps1", "Invoke-CdbGatewayDiagnostic.ps1"])
def test_python_launcher_resolution_returns_a_flat_argv(name):
    text = (PS1.parent / name).read_text(encoding="utf-8")
    body = _resolve_python_body(text)
    assert not _NESTED_RETURN.search(body), f"{name}: Resolve-Python must return a flat argv (no unary-comma wrapper)"
    assert "return @('py', '-3')" in body and "return @($PythonExe)" in body and "return @('python')" in body
    assert "$argv = @(Resolve-Python)" in text           # the consumer collects the flat items into argv[0], argv[1], ...


def test_the_nested_return_check_catches_the_defect_that_the_host_found():
    old = "function Resolve-Python {\n    if (Get-Command py) { return , @('py', '-3') }\n}\n"
    new = "function Resolve-Python {\n    if (Get-Command py) { return @('py', '-3') }\n}\n"
    assert _NESTED_RETURN.search(_resolve_python_body(old))
    assert not _NESTED_RETURN.search(_resolve_python_body(new))


# ----------------------------------------------------------------------------------------------------------------- task 32: opt-in WSL ext4 stage placement
def stage_root_checks():
    """The -StageRoot validation expressions, taken from the script text so a change to them is exercised here (the patterns are .NET and Python compatible)."""
    shape = re.search(r"\$StageRoot -notmatch '([^']+)' -or \$StageRoot -match '([^']+)'", TEXT)
    mnt = re.search(r"if \(\$StageRoot -match '(\^/mnt[^']*)'\)", TEXT)
    assert shape and mnt, "the -StageRoot validation expressions moved: update this test with them"
    return shape.group(1), shape.group(2), mnt.group(1)


@pytest.mark.parametrize("value,ok", [
    ("/home/user/cdb-stage", True), ("/home/user/cdb-stage/", True), ("/var/lib/cdb_stage.1", True), ("/mntx/cdb", True),
    ("~/cdb-stage", False), ("cdb-stage", False), ("./cdb-stage", False), ("/", False), ("//", False), ("/home/user/../etc", False), ("/..", False),
    ("/home/user/my stage", False), ("/home/user/a;b", False), ("/home/user/$HOME", False), ("/home/user/a'b", False), ("C:/cdb", False), ("\\\\wsl.localhost\\x\\y", False),
    ("/mnt/c/cdb-stage", False), ("/mnt", False), ("/mnt/", False), ("", False),
])
def test_stage_root_must_be_a_wsl_native_absolute_path_of_safe_characters(value, ok):
    shape, dotdot, mnt = stage_root_checks()
    rejected = (not re.search(shape, value)) or bool(re.search(dotdot, value)) or bool(re.search(mnt, value)) or not value.rstrip("/")
    assert (not rejected) is ok, value


def test_stage_root_is_opt_in_validated_before_any_process_starts_and_leaves_the_default_flow_as_it_was():
    assert "[string]$StageRoot" in TEXT and "$StageRoot = $StageRoot.TrimEnd('/')" in TEXT
    first_process = TEXT.index("Invoke-Cdb 'slot'")
    for needle in ("-StageRoot needs -StagesHost Wsl", "-StageRoot must be an absolute POSIX path", "-StageRoot is on a Windows drive mount", "-StageRoot must not be the filesystem root"):
        at = TEXT.index(needle)
        assert at < first_process, needle
        assert re.search(r"Write-Result \$ExitCodes\.USAGE", TEXT[max(0, at - 220):at]), needle              # a usage error (2), never a hold
    # every placement decision falls back to exactly the previous expression when -StageRoot is absent
    assert "else { Join-Path $WsRoot 'publisher' }" in TEXT and "else { $Repo }" in TEXT and "else { $PubWorkspaceHost }" in TEXT
    assert 'else { ConvertTo-HostPath (Join-Path $WorkRoot "stage-runs/$Slot-$RunId") }' in TEXT and "else { ConvertTo-HostPath $PubWorkspace }" in TEXT
    assert "-ViaWsl:([bool]$StageRoot)" in TEXT


def test_only_the_workspace_and_stage_run_move_to_ext4_and_everything_the_authority_consumes_stays_windows_side():
    """build-candidate, verify-candidate and admit keep running under Windows Python against the host-owned -StateDir: the Fence, the sealed candidate, the slot ledger and the
    reservation are written by the same executable as before. They only READ the ext4 workspace and stage evidence, through the UNC path wslpath -w returns."""
    code = "\n".join(ln for ln in TEXT.splitlines() if not ln.lstrip().startswith("#"))
    for step in ("build-candidate", "verify-candidate", "admit", "ingest", "prepare-workspace'", "slot", "stages-plan", "hold-record"):
        for ln in (ln for ln in code.splitlines() if f"Invoke-Cdb '{step}" in ln):
            assert "-ViaWsl" not in ln or step == "prepare-workspace'", ln
    build = next(lit for cmd, lit in array_literals(TEXT) if cmd == "build-candidate")
    assert "'--state-dir', $StateDir" in build and "$PubWorkspace" in build and "$StageRoot" not in build and "$StageOutHost" not in build
    admit = next(lit for cmd, lit in array_literals(TEXT) if cmd == "admit")
    assert "'--state-dir', $StateDir" in admit and "'--workspace', $PubWorkspace" in admit and "$StageRoot" not in admit
    ingest = next(lit for cmd, lit in array_literals(TEXT) if cmd == "ingest")
    assert "$StageRoot" not in ingest and "$StageRoot" not in TEXT.split("# --- stage 9", 1)[1], "ingest and everything from stage 9 on never see the ext4 layout"
    # stage-host paths are mapped back for the Windows readers; `path` keeps meaning "openable by this Windows process"
    assert "$PubWorkspace = if ($StageRoot) { ConvertFrom-HostPath $PubWorkspaceHost }" in TEXT
    assert "$StageEvidence = ConvertFrom-HostPath $r.Doc.summary.evidence_path" in TEXT and "$Staging = ConvertFrom-HostPath $r.Doc.summary.staging_path" in TEXT
    assert "state-dir', (ConvertTo-HostPath $StateDir)" in TEXT                                          # the state directory is never relocated
    assert "$StageRoot" not in TEXT.split("# --- slot + offline plan", 1)[1].split("# --- stage-host runtime readiness", 1)[0]


def test_the_summary_is_additive_and_every_step_records_its_wall_time():
    assert "$Summary.stage_root = if ($StageRoot) { $StageRoot } else { $null }" in TEXT
    assert "location = $(if ($StageRoot) { 'wsl_ext4' } else { 'windows_drive' }); stage_host_path = $PubWorkspaceHost" in TEXT
    assert "publisher_workspace = [ordered]@{ path = $PubWorkspace; commit = $r.Doc.summary.commit; tree = $r.Doc.summary.tree; files = $r.Doc.summary.files" in TEXT      # keys kept
    assert "[System.Diagnostics.Stopwatch]::StartNew()" in TEXT and "seconds = [Math]::Round($sw.Elapsed.TotalSeconds, 1)" in TEXT
    assert "schema = 'cdb_windows_adapter_result/1'" in TEXT                                              # additive keys only: the schema id is unchanged
    assert "observations = (Get-Prop $ss 'observations')" in TEXT, "the step-181 / catalogue findings must be visible in the adapter summary of either layout"
