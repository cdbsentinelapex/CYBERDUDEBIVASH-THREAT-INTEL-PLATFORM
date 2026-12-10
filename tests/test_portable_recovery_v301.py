"""Regression tests for the v3.0.1 native-host hotfix of ``windows/Invoke-CdbRecovery.ps1``.

The defect (observed on the first real Windows PowerShell 7.6.11 Audit of v3.0.0): ``Invoke-Native`` merged stderr into stdout (``2>&1``), so WSL configuration warnings
contaminated the machine-readable clock samples; ``Test-Clocks`` then recorded ``CLOCK_UNREADABLE`` but, because Audit's ``Block-Run`` returns, fell through into
``$_.UtcTicks`` on a null instant ("The property 'UtcTicks' cannot be found on this object") and the run ended with exit 1 and no ``audit.json``.

HONEST SCOPE. The build environment has no PowerShell. These tests therefore (1) prove from the script text, with the same lexer the v3.0.0 structural tests use, that each corrected
behaviour is present and ordered correctly, and (2) execute a *contract model* of the sample-selection rule in Python against fixtures, taking the regular expression and the
format string from the script itself so the model cannot drift from it. The behaviour of the real functions under PowerShell is proven by
``ops/portable_pipeline/windows/Test-CdbRecoveryNative.ps1`` (real native child processes, canned clock results, the Prepare hard stops, Audit completion). That fixture script is run
by the last test below when ``pwsh`` is available and is skipped, visibly, when it is not. It must be run on the host before the hotfix is called verified.
"""
from __future__ import annotations

import datetime as dt
import os
import re
import shutil
import subprocess

import pytest

from tests.test_portable_recovery_v3_script import CODE, FUNCS, MASKED, STRS, TEXT, WIN, unmask

NATIVE_FIXTURES = WIN / "Test-CdbRecoveryNative.ps1"
PWSH = shutil.which("pwsh") or os.environ.get("PWSH")


def body(name: str) -> str:
    """Function body with string literals restored (so ordering assertions can read the messages and reason codes)."""
    return re.sub(r"\x00(\d+)\x00", lambda m: "'" + STRS[int(m.group(1))] + "'", FUNCS[name])


# ------------------------------------------------------------------------------------------------------------------------------------ stdout and stderr are never merged
def test_no_native_call_in_the_script_merges_stderr_into_stdout():
    assert "2>&1" not in MASKED and "*>&1" not in MASKED and "2>>&1" not in MASKED
    assert not re.search(r"\|\s*Out-String", MASKED), "a pipeline into Out-String would re-merge streams"
    launches = re.findall(r"=\s*(?:@\()?&\s*\$Exe[^\n]*", MASKED)
    assert sorted(launches) == sorted(["= @(& $Exe @Arguments 2>$err)", "= & $Exe @Arguments 2>$err"]), "both launch sites send stderr to its own evidence file"


def test_invoke_native_returns_stdout_as_the_value_and_keeps_stderr_as_scanned_evidence():
    fn = body("Invoke-Native")
    assert "2>$err" in fn and ".stderr.log" in fn and "Read-StderrEvidence" in fn
    assert "StdErr = $errText" in fn and "Text = $text" in fn and "Lines = $lines" in fn and "Code = $code" in fn and "Ok = ($OkCodes -contains $code)" in fn
    # the stdout file never receives stderr text; both streams reach the failure detail separately
    assert re.search(r"Save-Text \(\$Label \+ '\.txt'\) \$text", fn)
    assert "stdout [" in fn and "stderr [" in fn
    assert "[switch]$Soft" in fn, "callers that handle a failing code themselves (clock samples) must not abort the run"
    assert "catch" in fn and "launch failed" in fn, "a failed launch is reported, not an unhandled error"
    assert "Convert-ChildCode $code" in fn, "native exit codes are still passed through the pipeline contract table"


def test_stderr_is_scanned_for_secret_values_raw_and_nul_stripped_and_the_tainted_file_is_removed():
    fn = body("Read-StderrEvidence")
    assert fn.count("Assert-NoSecret") == 2 and "ConvertTo-CleanText" in fn and "Remove-Item -LiteralPath $err -Force" in fn and "throw" in fn
    # one reader serves both helpers: the v3.0.0 inline copy in Invoke-Capture is gone
    assert "Read-StderrEvidence" in body("Invoke-Capture") and "Remove-Item" not in body("Invoke-Capture")
    assert re.findall(r"\bRemove-Item\b", MASKED).__len__() == 1


def test_nul_and_cr_are_not_data():
    fn = body("ConvertTo-CleanText")
    assert '"`0"' not in fn  # the lexer replaced the double-quoted literals; check the raw text instead
    raw = TEXT[TEXT.index("function ConvertTo-CleanText"):]
    raw = raw[:raw.index("\n}\n")]
    assert '-replace "`0", \'\'' in raw and '-replace "`r", \'\'' in raw


# ------------------------------------------------------------------------------------------------------------------------------------ every machine-readable consumer
def test_no_invoke_native_consumer_trims_a_merged_text_blob_any_more():
    assert not re.search(r"Invoke-Native[^\n]*\)\.Text\b", MASKED), "every consumer reads the validated single stdout line"
    assert not re.search(r"\.Text\.Trim\(\)", MASKED)
    consumers = {n for n, b in FUNCS.items() if "Invoke-Native" in b} - {"Invoke-Native"}
    assert consumers == {"ConvertTo-HostPath", "ConvertFrom-HostPath", "Initialize-Run", "Test-Clocks", "Test-Runtime", "Test-WriterExclusion"}, consumers


@pytest.mark.parametrize("fn,label", [("ConvertTo-HostPath", "wslpath-a"), ("ConvertFrom-HostPath", "wslpath-w")])
def test_wslpath_consumers_accept_exactly_one_validated_path_line(fn, label):
    b = body(fn)
    assert "Get-SingleLine $r.Lines" in b and "WSLPATH_UNREADABLE" in b and label in b and "Stop-Run 4" in b
    assert ".Text.Trim()" not in b


def test_runtime_values_are_single_validated_lines_and_an_unreadable_value_ends_the_phase_before_it_is_used():
    b = body("Test-Runtime")
    for label in ("C-wsl-user", "C-wsl-home", "C-wsl-python", "C-wsl-node"):
        assert re.search(r"Get-SingleLine \(Invoke-Native '" + label + "'", b), label
    for reason in ("WSL_USER_UNREADABLE", "WSL_HOME_UNEXPECTED", "WSL_PYTHON_UNREADABLE", "WSL_NODE_UNREADABLE", "NODE_MAJOR_UNSUPPORTED"):
        assert reason in b, reason
    first_use = b.index("$script:StageVenv = $wslHome")
    assert "Close-BlockedPhase 'C' $before) { return }" in b[:first_use], "nothing is built on an unreadable HOME"


def test_windows_python_version_is_validated_before_it_becomes_a_fact():
    b = body("Initialize-Run")
    assert "Get-SingleLine $pyRun.Lines" in b and "WINDOWS_PYTHON_VERSION_UNREADABLE" in b
    assert b.index("WINDOWS_PYTHON_VERSION_UNREADABLE") < b.index("$script:Facts['windows_python'] = $PyVersion")


def test_a_missing_git_executable_is_a_classified_prerequisite_not_an_unhandled_exception():
    b = body("Initialize-Run")
    assert "Get-Command git -ErrorAction SilentlyContinue" in b and "MISSING_ON_HOST" in b and "-ErrorAction Stop" not in b.split("Get-Command git")[1].split("\n")[0]


# ------------------------------------------------------------------------------------------------------------------------------------ clocks
def test_test_clocks_validates_all_four_samples_before_reading_any_property_of_any_sample():
    b = body("Test-Clocks")
    assert "ConvertTo-Instant" not in b.replace("ConvertTo-ClockInstant", ""), "the lenient parser must not read a clock"
    assert b.count("Get-ClockSample") == 1 and "-Soft" in b
    # the only property access on an instant (.UtcTicks) comes after BOTH unreadable and skew blocks have been handled
    ticks_at = b.index(".UtcTicks")
    assert b.index("CLOCK_UNREADABLE") < ticks_at
    assert b.index("Close-BlockedPhase 'A' $before) { return }") < ticks_at, "Audit returns from the phase on an invalid sample instead of falling through to the null"
    assert b.index("$problems.Count -gt 0") < ticks_at


def test_an_unreadable_or_skewed_clock_never_reaches_the_ok_phase_and_prepare_keeps_the_hard_stop():
    b = body("Test-Clocks")
    assert b.count("Close-BlockedPhase 'A' $before") == 2, "one return after CLOCK_UNREADABLE and one after CLOCK_SKEW"
    assert b.rindex("Add-Phase 'A' 'OK'") > b.rindex("Close-BlockedPhase 'A' $before")
    assert "Block-Run 4 'CLOCK_UNREADABLE'" in b and "Block-Run 4 'CLOCK_SKEW'" in b
    block = body("Block-Run")
    assert "$Mode -eq 'Audit'" in block and "Stop-Run $Code $Reason $Detail" in block, "Prepare, Verify and Reconcile stop at the first gate"
    assert "$ClockToleranceSeconds" in b and "ValidateRange(1, 600)][int]$ClockToleranceSeconds = 120" in TEXT, "tolerance unchanged: clock integrity is not weakened"


def test_clock_facts_are_structured_and_say_what_each_sample_was():
    b = body("Test-Clocks")
    for key in ("clock_check", "status = 'CLOCK_UNREADABLE'", "samples = $shown", "problems = @($problems)", "tolerance_seconds", "skew_seconds"):
        assert key in b, key
    for name in ("windows", "wsl", "windows_python", "wsl_python"):
        assert name in b, name


CLOCK_REGEX = re.search(r"-notmatch '(\^\[0-9\]\{4\}-[^']*Z\$)'", body("ConvertTo-ClockInstant")).group(1)
CLOCK_FORMAT = re.search(r'TryParseExact\(\$t, "([^"]+)"', TEXT).group(1)


def exact_instant(text):
    """Python model of ConvertTo-ClockInstant, built from the script's own regex and format string."""
    if text is None:
        return None
    t = str(text).strip()
    if not re.search(CLOCK_REGEX, t):
        return None
    assert CLOCK_FORMAT == "yyyy-MM-dd'T'HH:mm:ss'Z'"
    try:
        return dt.datetime.strptime(t, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def clock_sample(code, stdout_lines):
    """Python model of Get-ClockSample: stdout only; exactly ONE line that is an exact instant, else no sample."""
    if code != 0:
        return None, "exit code"
    non_empty = [x.strip() for x in stdout_lines if x.strip()]
    exact = [x for x in non_empty if exact_instant(x) is not None]
    if len(exact) != 1:
        return None, f"{len(exact)} exact lines"
    return exact_instant(exact[0]), ""


NOW = "2026-12-10T06:00:00Z"


@pytest.mark.parametrize(
    "case,code,stdout,expect_ok",
    [
        ("valid", 0, [NOW], True),
        ("valid, trailing blank line and CR-free", 0, [NOW, ""], True),
        ("WSL warning line on stdout next to a valid sample", 0, ["wsl: configuration warning", NOW], True),
        ("only stderr text (stdout empty)", 0, [], False),
        ("only a warning on stdout", 0, ["wsl: configuration warning"], False),
        ("missing Z", 0, ["2026-12-10T06:00:00"], False),
        ("space separator", 0, ["2026-12-10 06:00:00"], False),
        ("numeric offset", 0, ["2026-12-10T06:00:00+05:30"], False),
        ("impossible calendar value", 0, ["2026-13-45T25:61:61Z"], False),
        ("fractional seconds", 0, ["2026-12-10T06:00:00.123Z"], False),
        ("two timestamps (ambiguous)", 0, [NOW, NOW], False),
        ("failed native command with a plausible stdout", 1, [NOW], False),
        ("NUL-padded UTF-16 text, if it ever reached stdout", 0, ["2\x000\x002\x006\x00"], False),
    ],
)
def test_clock_sample_selection_contract(case, code, stdout, expect_ok):
    instant, why = clock_sample(code, stdout)
    assert (instant is not None) is expect_ok, (case, why)


def test_the_merged_stream_shape_that_broke_v300_is_not_a_sample_but_the_separated_stream_is():
    stderr = "wsl: Failed to translate 'C:\\Users\\x\\.wslconfig'\nwsl: Unknown key 'wsl2.nestedVirtualization'"
    merged_v300 = ("\n".join([stderr, NOW])).strip()            # what .Text.Trim() of the 2>&1 stream looked like
    assert exact_instant(merged_v300) is None                    # one multi-line blob: not a clock reading (v3.0.0 reported CLOCK_UNREADABLE and then crashed)
    assert clock_sample(0, [NOW])[0] == dt.datetime(2026, 12, 10, 6, 0, tzinfo=dt.timezone.utc)   # v3.0.1: stdout alone is the value


def test_skew_arithmetic_model_matches_the_scripts_threshold_and_a_one_second_difference_is_not_skew():
    base = exact_instant(NOW)
    samples = [base, base + dt.timedelta(seconds=1), base + dt.timedelta(seconds=1), base]
    assert (max(samples) - min(samples)).total_seconds() <= 120
    far = samples + [base + dt.timedelta(seconds=600)]
    assert (max(far) - min(far)).total_seconds() > 120


# ------------------------------------------------------------------------------------------------------------------------------------ no failed prerequisite becomes a successful phase
PHASES = [("Test-Clocks", "A"), ("Test-Git", "B"), ("Test-Runtime", "C"), ("Resolve-PreflightSlot", "D"), ("Test-WriterExclusion", "F"), ("Test-HostCoordination", "H")]


@pytest.mark.parametrize("fn,phase", PHASES)
def test_every_phase_that_can_block_closes_itself_before_it_reports_ok(fn, phase):
    b = body(fn)
    assert "$before = $script:Blockers.Count" in b
    ok_at = b.rindex("Add-Phase '" + phase + "' 'OK'")
    close = b.rfind("if (Close-BlockedPhase '" + phase + "' $before) { return }", 0, ok_at)
    assert close != -1, f"{fn}: the OK status is reachable with a recorded blocker"
    assert not b[close:ok_at].count("Block-Run"), "no blocker can be added between the check and the OK status"


def test_authority_readiness_is_never_reported_as_a_plain_ok_and_never_claims_admission():
    b = body("Test-AuthorityReadiness")
    assert "Add-Phase 'G' 'OK'" not in b
    for status in ("NOT_INSPECTED", "PARTIALLY_INSPECTED_ADMISSION_NOT_VERIFIED", "INSPECTED_ADMISSION_NOT_VERIFIED"):
        assert status in b, status
    for flag in ("production_admission_verified = $false", "authority_receipts_verified = $false", "release_grant_verified = $false", "publication_authorized = $false"):
        assert flag in b, flag
    assert "acknowledged_not_verified" in b and "operator_acknowledged" in b, "the v3.0.0 hand-over keys are preserved"
    assert "if (Close-BlockedPhase 'G' $before) { return }" in b
    prepare = body("Invoke-Prepare")
    assert "authority_readiness = $script:Facts['authority_readiness']" in prepare


# ------------------------------------------------------------------------------------------------------------------------------------ Audit completion
def test_audit_always_ends_with_a_structured_audit_json_and_never_turns_an_abort_into_a_pass():
    g = body("Invoke-GuardedPhase")
    assert g.index("if ($Mode -ne 'Audit')") < g.index("try {"), "Prepare, Verify and Reconcile never reach the catch"
    assert "SECRET_IN_EVIDENCE" in g and "throw" in g.split("SECRET_IN_EVIDENCE")[1].split("\n")[0], "a secret leak is never absorbed"
    assert "$script:Blockers.Add($reason)" in g and "'ABORTED'" in g and "UNEXPECTED_ERROR_IN_PHASE_" in g and "$script:StopMessages.Contains($message)" in g
    assert "if (-not $controlled) { $script:ScriptFault = $true }" in g
    a = body("Invoke-Audit")
    assert a.index("Invoke-GuardedPhase '0'") < a.index("Invoke-Preflight") < a.index("Write-Json 'audit.json'")
    assert "SKIPPED" in a, "after an aborted initialization no later phase is trusted to run"
    assert "$script:ExitCode = $(if ($ready) { 0 } elseif ($script:ScriptFault) { 1 } else { 4 })" in a
    assert "-eq 'Audit'" not in a and "Remediate" not in a
    assert "$script:StopMessages.Add($message)" in body("Stop-Run")


def test_audit_runs_phase_zero_inside_its_own_guard_and_the_main_block_does_not_run_it_twice():
    main = TEXT[TEXT.index("\ntry {\n    New-Item"):]
    assert "if ($Mode -ne 'Audit') { Initialize-Run }" in main and "if ($Mode -eq 'Audit') { Invoke-Audit }" in main
    assert main.count("Initialize-Run") == 1


def test_preflight_runs_every_phase_through_the_guard_in_the_unchanged_order_and_remediation_stays_prepare_only():
    pre = body("Invoke-Preflight")
    assert "@('A', 'B', 'C', 'D', 'E', 'F', 'G', 'H')" in pre
    bodies = body("Invoke-PhaseBody")
    order = [bodies.index(f"'{p}' {{") for p in "0ABCDEFGH"]
    assert order == sorted(order)
    for call in ("Test-Clocks", "Test-Git -Remediate:$Remediate", "Test-Runtime -Remediate:$Remediate", "Resolve-PreflightSlot", "$null = Observe-Production", "Test-WriterExclusion", "Test-AuthorityReadiness", "Test-HostCoordination"):
        assert call in bodies, call
    assert [n for n, b in FUNCS.items() if "Invoke-Preflight -Remediate" in b] == ["Invoke-Prepare"]


# ------------------------------------------------------------------------------------------------------------------------------------ audit readiness semantics
def test_audit_readiness_states_host_prerequisites_only_and_lists_the_outstanding_prepare_inputs():
    a = body("Invoke-Audit")
    for needle in ("scope = 'HOST_PREREQUISITES_ONLY'", "host_prerequisites_met = $ready", "prepare_inputs_outstanding = $outstanding", "production_admission_verified = $false", "authority_receipts_verified = $false",
                   "release_grant_verified = $false", "publication_authorized = $false", "HOST_PREREQUISITES_MET_AUTHORITY_INPUTS_OUTSTANDING", "HOST_READY_FOR_PREPARE", "NOT_READY"):
        assert needle in a, needle
    for param in ("AuthorityCallerPath", "ExpectWorkerCommit", "OperatorAcknowledgesAuthorityReady"):
        assert f"'{param}'" in a, param
    assert "ready_for_prepare = $ready" in a, "the v3.0.0 audit.json key is preserved"
    assert "read_only = $true" in a


# ------------------------------------------------------------------------------------------------------------------------------------ the hotfix preserves the security posture
def test_the_hotfix_adds_no_secret_value_access_no_http_no_process_control_and_no_new_native_launch_site():
    assert len(re.findall(r"GetEnvironmentVariable", MASKED)) == 3
    assert re.findall(r"=\s*(?:@\()?&\s*\$Exe", MASKED).__len__() == 2
    assert not re.search(r"Invoke-WebRequest|Invoke-RestMethod|Stop-Process|taskkill|Set-Date|w32tm|--force|-SkipCertificateCheck", MASKED, re.I)
    # The v3.0.1 changelog entry stays in the header. The exact current version is pinned by tests/test_portable_recovery_v302.py, so a later hotfix does not have to edit this assertion.
    assert re.search(r"\$ScriptVersion = '3\.0\.[1-9]\d*'", TEXT) and "v3.0.1 (native-host hotfix of v3.0.0)" in TEXT.split("#>")[0]
    TEXT.encode("ascii")


def test_every_contract_exit_code_path_is_unchanged():
    assert re.search(r"\$ContractCodes = @\(2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13\)", TEXT)
    assert "$script:ExitCode = 10" in body("Invoke-Prepare") and "exit $script:ExitCode" in TEXT


# ------------------------------------------------------------------------------------------------------------------------------------ native fixtures
def test_the_native_fixture_script_exists_parses_structurally_and_covers_every_hotfix_behaviour():
    src = NATIVE_FIXTURES.read_text(encoding="ascii")
    for o, c in ("()", "[]", "{}"):
        assert src.count(o) == src.count(c), (o, c)
    assert "\t" not in src
    for needle in ("Parser]::ParseFile", "FunctionDefinitionAst", "Invoke-Native 'N1-split'", "-Soft", "SECRET_IN_EVIDENCE", "CLOCK_UNREADABLE", "CLOCK_SKEW", "audit.json", "HOST_PREREQUISITES_ONLY",
                   "WSLPATH_UNREADABLE", "UNEXPECTED_ERROR_IN_PHASE_B", "ExitCode -eq 4", "Prepare"):
        assert needle in src, needle
    wanted = re.search(r"\$script:Wanted = @\((.*?)\)\n", src, re.S).group(1)
    names = re.findall(r"'([A-Za-z-]+)'", wanted)
    for n in names:
        assert n in FUNCS, f"the fixture loads a function that no longer exists: {n}"
    for must in ("Invoke-Native", "Test-Clocks", "Get-ClockSample", "Close-BlockedPhase", "Invoke-GuardedPhase", "Invoke-Audit", "Read-StderrEvidence", "Get-SingleLine"):
        assert must in names, must


@pytest.mark.skipif(PWSH is None, reason="PowerShell 7 not available here: run ops/portable_pipeline/windows/Test-CdbRecoveryNative.ps1 on the Windows host (or set PWSH)")
def test_native_behavioural_fixtures_pass_under_powershell():
    r = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-File", str(NATIVE_FIXTURES)], capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stdout[-6000:] + r.stderr[-2000:]
    assert "FAILED: 0" in r.stdout
