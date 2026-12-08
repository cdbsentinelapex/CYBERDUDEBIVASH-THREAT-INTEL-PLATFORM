"""Static contract tests for the PowerShell 7 adapter (there is no pwsh in the cloud environment: execution on Windows is a separate,
documented qualification step). These tests pin everything that CAN be checked offline: the exit-code table, that every command and flag
the script passes exists in the Python CLI, that the script cannot publish, and that it never handles credentials."""
import re
from pathlib import Path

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
