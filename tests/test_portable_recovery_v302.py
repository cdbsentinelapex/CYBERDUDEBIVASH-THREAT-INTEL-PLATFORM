"""Regression tests for the v3.0.2 hotfix of ``windows/Invoke-CdbRecovery.ps1`` and ``windows/Test-CdbRecoveryNative.ps1``.

The defect (observed on the Windows host, PowerShell 7.6.11, v3.0.1 at ``4d950e360ec``): the native fixture reported
``FAIL Invoke-Audit: audit.json is written when initialization aborts`` and then crashed reading the missing file. Reproduced on PowerShell 7.6.11 (Linux) and the captured exception
was exposed: ``Cannot bind argument to parameter 'LiteralPath' because it is an empty string.``

Root cause. ``$PSCommandPath`` is EMPTY inside a function that was not created from the script file. The native fixture loads the real function definitions through the PowerShell
parser and ``[scriptblock]::Create``; its ``Initialize-Run`` override aborts (the only place that set ``script_sha256``), so ``Invoke-Audit`` reached its fallback
``Get-FileHash -LiteralPath $PSCommandPath`` with an empty path, threw before ``Write-Json 'audit.json'`` and Audit delivered no evidence.

The correction: the script reads ``$PSCommandPath`` ONCE, at script scope (``$ScriptFile``); ``Get-ScriptSha256`` validates that path (non-empty, an existing file) and is the only place
the script is hashed; an identity that cannot be established is the controlled stop ``SCRIPT_IDENTITY_UNREADABLE`` (exit 4) in every mode; Audit's fallback is guarded so it still writes
``audit.json`` (blocker, ``UNAVAILABLE``, never a placeholder digest and never another file's hash). The fixture binds ``$ScriptFile`` to its ``-ScriptPath`` argument and refuses the
harness's own hash. No gate, exit code, mode or evidence schema changed; Prepare, Verify and Reconcile keep every hard stop.

The structural tests below always run. The native tests run when ``pwsh`` is available (they are skipped, visibly, when it is not) and include SELF-PROOFS: the same fixture must FAIL,
with the original exception, against copies of the script in which the correction is reverted.
"""
from __future__ import annotations

import re
import subprocess

import pytest

from tests.test_portable_recovery_v3_script import FUNCS, MASKED, TEXT
from tests.test_portable_recovery_v301 import NATIVE_FIXTURES, PWSH, body

FIXTURE = NATIVE_FIXTURES.read_text(encoding="ascii")
HEAD = TEXT.split("#>")[0]
SKIP_NO_PWSH = pytest.mark.skipif(PWSH is None, reason="PowerShell 7 not available here: run ops/portable_pipeline/windows/Test-CdbRecoveryNative.ps1 on the Windows host (or set PWSH)")


# ------------------------------------------------------------------------------------------------------------------------------------ the correction
def test_the_script_is_version_3_0_2_and_the_header_records_the_defect_and_keeps_earlier_entries():
    assert "$ScriptVersion = '3.0.2'" in TEXT
    assert "CDB host recovery procedure v3.0.2" in HEAD
    assert "v3.0.2 (native fixture hotfix of v3.0.1)" in HEAD
    assert "$PSCommandPath" in HEAD and "SCRIPT_IDENTITY_UNREADABLE" in HEAD and "Get-ScriptSha256" in HEAD
    assert "v3.0.1 (native-host hotfix of v3.0.0)" in HEAD, "earlier changelog entries are preserved"
    TEXT.encode("ascii")


def test_pscommandpath_is_read_exactly_once_at_script_scope_before_any_function_and_no_function_reads_it():
    assert MASKED.count("$PSCommandPath") == 1
    assert re.search(r"^\$ScriptFile = \$PSCommandPath$", MASKED, re.M), "captured at script scope"
    assert MASKED.index("$ScriptFile = $PSCommandPath") < MASKED.index("function "), "captured before the first function is defined"
    assert [name for name, fn in FUNCS.items() if "$PSCommandPath" in fn] == []


def test_the_script_is_hashed_in_exactly_one_validated_place_and_the_fixture_loads_that_real_function():
    assert MASKED.count("Get-FileHash -LiteralPath $ScriptFile") == 1
    fn = body("Get-ScriptSha256")
    assert "Get-FileHash -LiteralPath $ScriptFile -Algorithm SHA256" in fn
    assert "[string]::IsNullOrWhiteSpace($ScriptFile)" in fn and "Test-Path -LiteralPath $ScriptFile -PathType Leaf" in fn
    assert fn.count("Stop-Run 4 'SCRIPT_IDENTITY_UNREADABLE'") == 2, "an empty path and a path that is not a file are both controlled stops"
    assert fn.index("Stop-Run") < fn.index("Get-FileHash"), "validation precedes hashing"
    assert fn.rstrip().endswith(".Hash.ToLowerInvariant()\n}") and "UNAVAILABLE" not in fn, "no placeholder digest"
    assert "'Get-ScriptSha256'" in FIXTURE.split("$script:Wanted = @(")[1].split(")")[0], "the fixture exercises the real function, not a copy"


def test_initialization_uses_the_validated_helper_unguarded_so_prepare_verify_and_reconcile_stop():
    fn = body("Initialize-Run")
    assert fn.count("script_sha256") == 1 and "$script:Facts['script_sha256'] = Get-ScriptSha256" in fn
    assert "try" not in fn and "catch" not in fn
    assert "if ($Mode -ne 'Audit') { Initialize-Run }" in TEXT, "outside Audit the unguarded initialization runs first"
    assert "Invoke-GuardedPhase '0'" in body("Invoke-Audit"), "inside Audit the same initialization runs through the guard"


def test_audit_fallback_identity_read_is_guarded_never_placeholder_and_precedes_the_audit_document():
    fn = body("Invoke-Audit")
    start = fn.index("if (-not $script:Facts.Contains('script_sha256'))")
    seg = fn[start:fn.index("$script:Facts['phase_aborts']")]
    for needle in ("try {", "$script:Facts['script_sha256'] = Get-ScriptSha256", "catch {", "if ($message -like 'SECRET_IN_EVIDENCE*') { throw }", "$script:Facts['script_sha256'] = 'UNAVAILABLE'",
                   "$script:Blockers.Add('SCRIPT_IDENTITY_UNREADABLE')", "if (-not $script:StopMessages.Contains($message)) { $script:ScriptFault = $true }", "Add-Phase 'BLOCKED' 'SCRIPT_IDENTITY_UNREADABLE'"):
        assert needle in seg, needle
    assert seg.index("Get-ScriptSha256") < seg.index("catch {") < seg.index("'UNAVAILABLE'")
    assert fn.index("SCRIPT_IDENTITY_UNREADABLE") < fn.index("Write-Json 'audit.json'")
    assert "Get-FileHash" not in fn.split("Write-Json 'audit.json'")[0], "Audit never hashes anything itself before writing its document"


def test_audit_exit_codes_readiness_and_the_prepare_hard_stops_are_unchanged():
    fn = body("Invoke-Audit")
    assert "$script:ExitCode = $(if ($ready) { 0 } elseif ($script:ScriptFault) { 1 } else { 4 })" in fn
    for needle in ("scope = 'HOST_PREREQUISITES_ONLY'", "production_admission_verified = $false", "authority_receipts_verified = $false", "release_grant_verified = $false",
                   "publication_authorized = $false", "ready_for_prepare = $ready", "read_only = $true"):
        assert needle in fn, needle
    block = body("Block-Run")
    assert "if ($Mode -eq 'Audit')" in block and block.rstrip().endswith("Stop-Run $Code $Reason $Detail\n}"), "outside Audit a blocker still stops the run"
    assert re.search(r"\$ContractCodes = @\(2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13\)", TEXT)
    assert "if ($Mode -eq 'Audit') { Invoke-Audit }" in TEXT


def test_the_hotfix_adds_no_secret_value_access_http_process_control_or_native_launch_site():
    assert len(re.findall(r"GetEnvironmentVariable", MASKED)) == 3
    assert len(re.findall(r"=\s*(?:@\()?&\s*\$Exe", MASKED)) == 2
    assert not re.search(r"Invoke-WebRequest|Invoke-RestMethod|Stop-Process|taskkill|Set-Date|w32tm|--force|-SkipCertificateCheck", MASKED, re.I)


# ------------------------------------------------------------------------------------------------------------------------------------ the fixture
def test_the_fixture_binds_the_identity_to_scriptpath_exposes_the_exception_and_never_reads_a_missing_audit_json():
    assert "$ScriptFile = $ScriptPath" in FIXTURE, "the extracted functions see the same variable the script defines, bound to the script under test"
    assert FIXTURE.index("$ScriptVersion = '3.0.2-fixture'") < FIXTURE.index("$ScriptFile = $ScriptPath")
    assert "[string]$Detail = ''" in FIXTURE and "detail: " in FIXTURE, "a failed assertion prints its reason"
    assert "function Read-Audit" in FIXTURE and FIXTURE.count("ConvertFrom-Json") == 1, "audit.json is parsed in exactly one guarded place"
    assert "'exception=[' + $m + ']" in FIXTURE, "the captured exception is shown, not discarded"
    assert not re.search(r"Get-Content -Raw -LiteralPath \$auditFile", FIXTURE), "the unconditional read that crashed the v3.0.1 harness is gone"
    assert "-cne $harnessSha" in FIXTURE and "Get-FileHash -LiteralPath $PSCommandPath" in FIXTURE, "the harness's own hash is computed only to be refused"
    assert "\t" not in FIXTURE
    FIXTURE.encode("ascii")


def test_the_fixture_covers_every_acceptance_case():
    for needle in ("audit.json is written when initialization aborts", "not ready, blocker named, exit code 4", "an unexpected initialization error is structured blocked evidence and exit 1",
                   "no blocker is exit 0", "never claims protected admission, receipts, a release grant or publication authorization", "an ordinary blocker yields a structured audit.json and exit 4",
                   "a missing recovery source is the blocker SCRIPT_IDENTITY_UNREADABLE with exit 4", "a missing recovery source records UNAVAILABLE, never a digest and never the harness hash",
                   "secret-tainted evidence is refused, never absorbed and never written", "the recorded script identity is the SHA-256 of the real script file",
                   "Get-ScriptSha256: returns the SHA-256 of the real recovery script, never of the harness", "an unestablished script identity is a hard stop, not a collected blocker",
                   "binds $ScriptFile to its -ScriptPath argument"):
        assert needle in FIXTURE, needle
    for needle in ("UNEXPECTED_ERROR_IN_PHASE_0", "SCRIPT_IDENTITY_UNREADABLE", "SECRET_IN_EVIDENCE", "ExitCode -eq 1", "ExitCode -eq 4", "ExitCode -eq 0", "Reset-Run 'Prepare'"):
        assert needle in FIXTURE, needle
    for kind in ("empty", "whitespace", "missing file", "a directory"):
        assert f"@('{kind}'," in FIXTURE, kind


# ------------------------------------------------------------------------------------------------------------------------------------ native behaviour (pwsh)
def run_fixture(*extra: str, timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-File", str(NATIVE_FIXTURES), *extra], capture_output=True, text=True, timeout=timeout)


HELPER_V301 = "function Get-ScriptSha256 {\n    return (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()\n}\n"
FALLBACK_V301 = "    if (-not $script:Facts.Contains('script_sha256')) { $script:Facts['script_sha256'] = Get-ScriptSha256 }\n"


def reverted_copy(tmp_path, *, guard: bool):
    """The v3.0.1 behaviour: the helper reads $PSCommandPath without validation (empty inside an extracted function); with ``guard`` False Audit's fallback is also unguarded."""
    text, n = re.subn(r"function Get-ScriptSha256 \{\n.*?\n\}\n", lambda _m: HELPER_V301, TEXT, count=1, flags=re.S)
    assert n == 1 and "$PSCommandPath -Algorithm SHA256" in text
    if not guard:
        text, n = re.subn(r"    if \(-not \$script:Facts\.Contains\('script_sha256'\)\) \{\n        try \{.*?\n    \}\n(?=    \$script:Facts\['phase_aborts'\])", lambda _m: FALLBACK_V301, text, count=1, flags=re.S)
        assert n == 1 and FALLBACK_V301 in text
    path = tmp_path / ("reverted-guarded.ps1" if guard else "reverted-v301.ps1")
    path.write_text(text, encoding="ascii", newline="\n")
    return path


@SKIP_NO_PWSH
def test_native_fixtures_all_pass_including_every_identity_and_audit_case():
    r = run_fixture()
    assert r.returncode == 0, r.stdout[-6000:] + r.stderr[-2000:]
    assert "FAILED: 0" in r.stdout and "FAIL  " not in r.stdout
    assert len(re.findall(r"^PASS  Invoke-Audit", r.stdout, re.M)) >= 17
    assert len(re.findall(r"^PASS  Get-ScriptSha256", r.stdout, re.M)) >= 6
    assert "PASS  Invoke-Audit: audit.json is written when initialization aborts" in r.stdout


@SKIP_NO_PWSH
def test_native_fixture_reproduces_the_host_failure_when_the_whole_correction_is_reverted(tmp_path):
    """Self-proof: a fixture that cannot fail proves nothing. With the v3.0.1 behaviour restored the fixture must fail the way the host did, SHOW the exception, and finish."""
    r = run_fixture("-ScriptPath", str(reverted_copy(tmp_path, guard=False)))
    out = r.stdout
    assert r.returncode == 1, out[-4000:]
    assert "FAIL  Invoke-Audit: audit.json is written when initialization aborts" in out
    assert "Cannot bind argument to parameter 'LiteralPath' because it is an empty string." in out, "the captured exception is displayed"
    assert "audit.json present=False" in out
    assert "Cannot find path" not in out + r.stderr, "the harness no longer crashes reading the missing file"
    assert re.search(r"FIXTURES: passed \d+, FAILED: [1-9]", out), "the fixture still runs to completion and reports its totals"


@SKIP_NO_PWSH
def test_native_fixture_still_fails_when_only_the_helper_is_reverted_but_audit_keeps_its_evidence(tmp_path):
    """With the guard kept, a script identity that cannot be read is structured blocked evidence (audit.json exists, script fault) and the fixture still refuses to accept it as a pass."""
    r = run_fixture("-ScriptPath", str(reverted_copy(tmp_path, guard=True)))
    out = r.stdout
    assert r.returncode == 1, out[-4000:]
    assert "[BLOCKED] SCRIPT_IDENTITY_UNREADABLE" in out
    assert "PASS  Invoke-Audit: audit.json is written when initialization aborts" in out, "the guard keeps the evidence document"
    assert "FAIL  Invoke-Audit: the recorded script identity is the SHA-256 of the real script file, not of the fixture" in out
    assert "FAIL  Get-ScriptSha256: returns the SHA-256 of the real recovery script, never of the harness" in out


@SKIP_NO_PWSH
def test_native_fixture_refuses_a_script_that_has_no_validated_identity_helper(tmp_path):
    """The harness fails closed (exit 2) when a function it must test is missing; it never silently tests less."""
    text, n = re.subn(r"function Get-ScriptSha256 \{\n.*?\n\}\n", "", TEXT, count=1, flags=re.S)
    assert n == 1
    path = tmp_path / "no-helper.ps1"
    path.write_text(text, encoding="ascii", newline="\n")
    r = run_fixture("-ScriptPath", str(path))
    assert r.returncode == 2 and "found 23 of 24 functions to test" in r.stdout
