"""Structural and contract tests for ``windows/Invoke-CdbRecovery.ps1`` (v3.0.1; the v3.0.0 contract assertions are unchanged).

IMPORTANT - what this is and is not. The environment that builds this repository has no PowerShell: the script has NOT been parsed or executed natively here. These tests lex it
with a small PowerShell-aware scanner (single/double quoted strings, ``#`` and ``<# #>`` comments) and prove, from the text alone:

* the conventions that make native exit codes trustworthy (ASCII, no ``;`` chaining, no here-strings, ``$LASTEXITCODE`` read on the very next statement of every native call);
* the mode boundaries (only Reconcile can record PUBLISHED; Audit and Verify cannot reach a mutating flag; Prepare never builds, admits or publishes itself);
* the credential rules (no value on a command line, no secret-bearing header, no value in evidence);
* the CONTRACT with the Python launcher: every sub-command and flag the script passes exists in the real argument parser and every required option is supplied;
* the CONTRACT with the adapter and the inspector (declared parameters), and with the hand-over file (every key Verify/Reconcile read is written by Prepare).

The decisions themselves are proven in ``test_portable_recovery_v3.py`` (Python, executed). A native parse on the host remains an open item and is reported as such.
"""
from __future__ import annotations

import argparse
import re
from pathlib import Path

import pytest

from tests.pp_support import REPO
from portable_pipeline import cli, exitcodes as X

WIN = REPO / "ops" / "portable_pipeline" / "windows"
SCRIPT = WIN / "Invoke-CdbRecovery.ps1"
ADAPTER = WIN / "Invoke-CdbPipeline.ps1"
INSPECTOR = WIN / "Inspect-ProtectedAdmissionContract.ps1"
TEXT = SCRIPT.read_text(encoding="utf-8")


# ---------------------------------------------------------------------------------------------------------------------------------------- a tiny PowerShell lexer
def lex(src: str):
    """-> (code, strings). ``code`` has comments removed and every string literal replaced by ``\\x00<index>\\x00``; ``strings`` holds the literal values."""
    out, strs, i, n = [], [], 0, len(src)
    while i < n:
        c = src[i]
        if src.startswith("<#", i):
            j = src.index("#>", i + 2)
            i = j + 2
            out.append(" ")
        elif c == "#":
            j = src.find("\n", i)
            i = n if j < 0 else j
        elif c == "'":
            j = i + 1
            while True:
                k = src.index("'", j)
                if k + 1 < n and src[k + 1] == "'":
                    j = k + 2
                    continue
                break
            strs.append(src[i + 1:k].replace("''", "'"))
            out.append(f"\x00{len(strs) - 1}\x00")
            i = k + 1
        elif c == '"':
            j = i + 1
            while src[j] != '"':
                j += 2 if src[j] == "`" else 1
            strs.append(src[i + 1:j])
            out.append(f"\x00{len(strs) - 1}\x00")
            i = j + 1
        else:
            out.append(c)
            i += 1
    return "".join(out), strs


CODE, STRS = lex(TEXT)
MASKED = re.sub(r"\x00\d+\x00", "''", CODE)


def unmask(segment: str):
    return [STRS[int(m)] for m in re.findall(r"\x00(\d+)\x00", segment)]


def without_hashtables(code: str) -> str:
    """Hashtable literals legitimately separate entries with ';' on one line; blank them so the remaining text is statements only."""
    out, i = [], 0
    for m in re.finditer(r"@\{", code):
        if m.start() < i:
            continue
        out.append(code[i:m.start()] + "@{}")
        i = match_close(code, m.end() - 1, "{", "}") + 1
    out.append(code[i:])
    return "".join(out)


def match_close(code: str, open_at: int, open_ch="(", close_ch=")"):
    depth = 0
    for k in range(open_at, len(code)):
        if code[k] == open_ch:
            depth += 1
        elif code[k] == close_ch:
            depth -= 1
            if depth == 0:
                return k
    raise AssertionError("unbalanced " + open_ch)


def functions():
    """name -> body (code with string placeholders) for every top-level ``function``."""
    found = {}
    for m in re.finditer(r"^function\s+([A-Za-z][\w-]*)", CODE, re.M):
        brace = CODE.index("{", m.end())
        found[m.group(1)] = CODE[brace:match_close(CODE, brace, "{", "}") + 1]
    return found


FUNCS = functions()
SUBPARSERS = next(a for a in cli.build_parser()._actions if isinstance(a, argparse._SubParsersAction)).choices


def cli_invocations():
    """(function, subcommand, [flags]) for every launcher call: inline ``-CliArgs @(...)`` and arrays built in variables that are later passed as ``-CliArgs $var``."""
    rows = []
    for fname, body in FUNCS.items():
        arrays = {}
        for m in re.finditer(r"\$(\w+)\s*(\+?=)\s*@\(", body):
            end = match_close(body, m.end() - 1)
            lits = unmask(body[m.end() - 1:end + 1])
            arrays.setdefault(m.group(1), []).append((m.group(2), lits))
        for m in re.finditer(r"-CliArgs\s+@\(", body):
            end = match_close(body, m.end() - 1)
            lits = unmask(body[m.end() - 1:end + 1])
            rows.append((fname, lits[0], [x for x in lits if x.startswith("--")]))
        for m in re.finditer(r"-CliArgs\s+\$(\w+)", body):
            parts = arrays.get(m.group(1))
            if not parts:
                continue
            sub = next(lits[0] for op, lits in parts if op == "=")
            flags = [x for _, lits in parts for x in lits if x.startswith("--")]
            rows.append((fname, sub, flags))
    return rows


INVOCATIONS = cli_invocations()


# ---------------------------------------------------------------------------------------------------------------------------------------- conventions
def test_the_script_is_ascii_versioned_and_requires_a_current_powershell():
    TEXT.encode("ascii")
    assert TEXT.startswith("#Requires -Version 7.2")
    assert re.search(r"\$ScriptVersion = '3\.0\.\d+'", TEXT) and "[CmdletBinding()]" in TEXT and "Set-StrictMode -Version Latest" in TEXT and "$ErrorActionPreference = 'Stop'" in TEXT


def test_brackets_balance_and_no_statement_is_chained_with_a_semicolon_or_hidden_in_a_here_string():
    for o, c in ("()", "[]", "{}"):
        assert MASKED.count(o) == MASKED.count(c), (o, c)
    assert ";" not in without_hashtables(MASKED), "chained statements hide a native call's exit code from the next-line check"
    assert "@'" not in TEXT and '@"' not in TEXT, "no here-strings"
    assert "\t" not in TEXT


def test_every_native_call_reads_LASTEXITCODE_on_the_very_next_statement():
    natives = re.findall(r"^\s*\$\w+\s*=\s*(?:@\()?&\s*\$\w+[^\n]*\n\s*(\$\w+\s*=\s*\$LASTEXITCODE)?", MASKED, re.M)
    assert natives, "the call-operator form must exist (Invoke-Capture and Invoke-Native)"
    assert all(n for n in natives), "a native call whose next statement is not '$x = $LASTEXITCODE'"
    lines = [ln for ln in MASKED.splitlines() if ln.strip()]
    for k, ln in enumerate(lines):
        if re.search(r"=\s*(?:@\()?&\s*\$Exe\b", ln):
            assert lines[k + 1].strip() == "$code = $LASTEXITCODE", ln
    assert not re.search(r"^\s*&\s*\$", MASKED, re.M), "a bare call-operator statement discards the exit code"


def test_native_executables_are_only_started_through_the_two_checked_helpers():
    assert re.findall(r"=\s*(?:@\()?&\s*\$Exe", MASKED).__len__() == 2
    for helper in ("Invoke-Capture", "Invoke-Native"):
        assert "$LASTEXITCODE" in FUNCS[helper]
    stray = re.findall(r"^\s*(?:\$\w+\s*=\s*)?(?:git|wsl\.exe|python3?(?:\.exe)?|pwsh(?:\.exe)?|node)\b", MASKED, re.M | re.I)
    assert stray == [], stray
    assert re.findall(r"\bgit\b", MASKED) == ["git"], "the only git reference outside strings is Get-Command git: every other git operation is the launcher's, run by its own sub-command"


def test_exit_code_tables_match_the_pipeline_contract():
    codes = [int(x) for x in re.search(r"\$ContractCodes = @\(([^)]*)\)", MASKED).group(1).split(",")]
    hold = [int(x) for x in re.search(r"\$HoldCodes = @\(([^)]*)\)", MASKED).group(1).split(",")]
    assert codes == [2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13] and all(c in X.NAMES for c in codes)
    assert hold == sorted(X.HOLD_CODES) if hasattr(X, "HOLD_CODES") else hold == [6, 7, 11, 12]
    assert X.NAMES[10] == "PREPARED_NOT_PUBLISHED" and X.NAMES[13] == "VERIFICATION_FAILED" and X.NAMES[3] == "LOCKED"


# ---------------------------------------------------------------------------------------------------------------------------------------- credentials
def test_no_credential_value_is_ever_a_parameter_an_argument_a_header_or_a_literal():
    param_block = TEXT[TEXT.index("param("):TEXT.index("Set-StrictMode")]
    assert not re.search(r"(?i)key|token|secret|password|credential", param_block.replace("CDB_VERIFY", "")), "the param block must not accept any secret"
    assert "X-API-Key" not in TEXT and "Authorization" not in TEXT and "Bearer" not in TEXT
    assert "--credential-env" in TEXT and "'--credential'" not in TEXT
    assert "$env:CDB_VERIFY" not in TEXT, "values are only ever read through GetEnvironmentVariable for presence and the exact-value scan"
    uses = [m.start() for m in re.finditer(r"GetEnvironmentVariable", MASKED)]
    assert len(uses) == 3 and all(FUNCS and True for _ in uses)
    for sub, flag in (("verify-published", "--credential-env"),):
        assert any(s == sub and flag in f for _, s, f in INVOCATIONS)
    assert "Assert-NoSecret" in FUNCS["Save-Text"] and "Assert-NoSecret" in FUNCS["Add-Phase"]
    assert "Assert-NoSecret" in TEXT[TEXT.index("} finally {"):], "the final phase ledger is scanned too"


def test_nothing_weakens_tls_changes_a_clock_or_terminates_a_process_or_discards_operator_data():
    forbidden = [r"-SkipCertificateCheck", r"Invoke-Expression", r"\biex\b", r"Invoke-WebRequest", r"Invoke-RestMethod", r"sslVerify", r"GIT_SSL_NO_VERIFY", r"Set-ExecutionPolicy", r"Stop-Process",
                 r"\bkill\b", r"taskkill", r"Stop-Service", r"Stop-ScheduledTask", r"Unregister-", r"Disable-ScheduledTask", r"Set-Date", r"w32tm", r"\bClear-", r"Rename-Item", r"\bMove-Item",
                 r"\bCopy-Item", r"\bgit\s+(reset|clean|stash|checkout|switch|push|rm|gc|prune)", r"--force", r"wsl\s+--shutdown", r"Set-Content", r"Out-File", r"Add-Content"]
    hits = [p for p in forbidden if re.search(p, MASKED, re.I)]
    assert hits == [], hits
    # '-Force' is allowed in exactly two places: creating the script's own evidence directory and removing its own secret-tainted stderr file
    assert [ln.strip() for ln in re.findall(r"[^\n]*\bRemove-Item\b[^\n]*", MASKED)] == ["Remove-Item -LiteralPath $err -Force"], "the only deletion is the script's own secret-tainted stderr evidence file"
    forced = re.findall(r"[^\n]*-Force[^\n]*", MASKED)
    assert len(forced) == 2 and any("New-Item" in f and "$Evidence" in f for f in forced) and any("Remove-Item" in f and "$err" in f for f in forced), forced
    for literal in STRS:
        assert not re.search(r"(?i)\bgit\s+(reset|clean|stash|push|rm|gc|prune)\b|--force|sslverify|no.verify", literal), literal


# ---------------------------------------------------------------------------------------------------------------------------------------- mode boundaries
READ_ONLY_SUBS = {"git-readiness", "stage-venv", "runtime-check", "slot", "status", "writer-status", "admission-status", "deployment-parity", "handoff-bind", "verify-candidate", "verify-surfaces",
                  "verify-serving", "verify-admission", "handoff-matrix", "commercial-baseline", "verify-published", "hold-status", "selftest"}
NEVER_FROM_THIS_SCRIPT = {"admit", "build-candidate", "ingest", "nvd-recover", "stages-run", "prepare-workspace", "admission-resolve", "hold-recover", "hold-resolve", "hold-record", "rollback-state",
                          "reconcile-archive", "gateway-fetch-object", "finops-evaluate"}


def subs_in(fn):
    return {s for f, s, _ in INVOCATIONS if f == fn}


def test_only_reconcile_can_record_published_and_it_is_the_only_function_that_names_the_mutating_command():
    assert [f for f, s, _ in INVOCATIONS if s == "admission-confirm"] == ["Invoke-Reconcile"]
    assert TEXT.count("admission-confirm") == len(re.findall(r"admission-confirm", TEXT)) and [n for n, b in FUNCS.items() if "admission-confirm" in "".join(unmask(b))] == ["Invoke-Reconcile"]
    assert [n for n, b in FUNCS.items() if "'PUBLISHED'" in "".join("'" + x + "'" for x in unmask(b))] == ["Invoke-Reconcile"]
    assert subs_in("Invoke-Reconcile") == {"admission-status", "admission-confirm"}
    assert subs_in("Invoke-Verify") <= {"verify-candidate", "verify-published", "commercial-baseline", "admission-status"}


def test_nothing_in_this_script_ever_reaches_a_publisher_ingest_admission_or_state_rewrite_command():
    used = {s for _, s, _ in INVOCATIONS} - {"admission-confirm"}
    assert used <= READ_ONLY_SUBS | {"hold-status"}, used - READ_ONLY_SUBS
    assert not (used & NEVER_FROM_THIS_SCRIPT)
    assert "publish" not in {s for _, s, _ in INVOCATIONS}


def test_audit_and_verify_cannot_reach_a_mutating_flag_and_remediation_exists_only_under_prepare():
    assert [n for n, b in FUNCS.items() if "Invoke-Preflight -Remediate" in b] == ["Invoke-Prepare"]
    assert "Remediate" not in FUNCS["Invoke-Audit"] and "Remediate" not in FUNCS["Invoke-Verify"] and "Remediate" not in FUNCS["Invoke-Reconcile"]
    mat = [(f, fl) for f, s, fl in INVOCATIONS if "--materialize" in fl]
    assert [f for f, _ in mat] == ["Test-Git"]
    body = FUNCS["Test-Git"]
    at = body.index("--materialize") if "--materialize" in body else body.index(next(m for m in re.finditer(r"\x00(\d+)\x00", body) if STRS[int(m.group(1))] == "--materialize").group(0))
    depth, k = 0, at
    while k > 0:                                                              # the header of the block that encloses the --materialize literal
        k -= 1
        if body[k] == "}":
            depth += 1
        elif body[k] == "{":
            if depth == 0:
                break
            depth -= 1
    header = body[max(0, body.rfind("\n", 0, k)):k]
    assert "$Remediate" in header, header
    wsl = [m for m in re.finditer(r"Invoke-CliWsl\s+-Step\s+\x00(\d+)\x00\s+-CliArgs\s+@\(", CODE)]
    steps = {STRS[int(m.group(1))]: unmask(CODE[m.end() - 1:match_close(CODE, m.end() - 1) + 1]) for m in wsl}
    assert "--check-only" in steps["C-stage-venv-check"] and "--check-only" not in steps["C-stage-venv-build"]
    build_at = CODE.index(next(m for m in re.finditer(r"\x00(\d+)\x00", CODE) if STRS[int(m.group(1))] == "C-stage-venv-build").group(0))
    assert "$Remediate" in CODE[CODE.rfind("if ($v.Code -ne 0)", 0, build_at):build_at]


def test_audit_mode_is_read_only_by_construction_it_writes_only_its_own_evidence():
    assert "read_only = $true" in MASKED.replace("'", "")
    assert [m for m in re.findall(r"\bNew-Item\b[^\n]*", MASKED)] == ["New-Item -ItemType Directory -Force -Path $Evidence | Out-Null"]
    writers = re.findall(r"\b(?:WriteAllText|Add-Content|Set-Content|Out-File|New-Item|Copy-Item|Move-Item|Remove-Item)\b", MASKED)   # \b: 'Remove-Item' is not 'Move-Item'
    assert sorted(set(writers)) == ["New-Item", "Remove-Item", "WriteAllText"]


def test_prepare_never_builds_admits_or_publishes_itself_and_exits_10():
    prep = FUNCS["Invoke-Prepare"]
    assert subs_in("Invoke-Prepare") == {"selftest", "commercial-baseline", "hold-status", "handoff-bind", "verify-candidate", "verify-surfaces", "verify-serving", "verify-admission", "handoff-matrix"}
    assert "'--no-mark'" in "".join("'" + x + "'" for x in unmask(prep)) and "$script:ExitCode = 10" in prep and "published = $false" in prep
    assert "-OkCodes @(10)" in prep and "CYCLE_DID_NOT_REACH_PREPARED" in "".join(unmask(prep))


def test_reconcile_is_gated_idempotent_and_orders_status_before_the_mutation():
    rec = FUNCS["Invoke-Reconcile"]
    text = "\n".join(re.sub(r"\x00(\d+)\x00", lambda m: "'" + STRS[int(m.group(1))] + "'", rec).splitlines())
    order = ["RESERVATION_CONFIRMATION_MISMATCH", "VERIFY_EVIDENCE_REQUIRED", "VERIFY_EVIDENCE_NOT_BOUND_TO_THIS_HANDOFF", "VERIFY_EVIDENCE_CANDIDATE_MISMATCH", "PUBLICATION_NOT_VERIFIED_LIVE",
             "VERIFY_EVIDENCE_STALE", "PUBLICATION_RECEIPT_REQUIRED", "PUBLICATION_RECEIPT_NOT_BOUND", "R1-admission-status-before", "ALREADY_RECONCILED", "RESERVATION_NOT_RECONCILABLE", "R2-admission-confirm",
             "R3-admission-status-after"]
    at = [text.index(o) for o in order]
    assert at == sorted(at), dict(zip(order, at))
    assert "LIVE_VERIFIED_PAID" in text and "PUBLISHED_WITHOUT_PRE_PUBLICATION_VERIFICATION" in text and "CONCURRENT_RECONCILIATION" in text and "UNKNOWN_RESERVATION" in text
    assert text.count("--outcome") == 1 and "'--outcome', 'PUBLISHED'" in text
    already = text[text.index("ALREADY_RECONCILED"):text.index("RESERVATION_NOT_RECONCILABLE")]
    assert "admission-confirm" not in already and "return" in already, "an already-consumed reservation is reported and left alone"


def test_verify_separates_security_from_availability_and_binds_freshness_to_the_candidates_own_served_object():
    ver = re.sub(r"\x00(\d+)\x00", lambda m: "'" + STRS[int(m.group(1))] + "'", FUNCS["Invoke-Verify"])
    assert "SECURITY_FAIL" in ver and "$script:ExitCode = 6" in ver and "LIVE_PUBLIC_ONLY_IDENTITY_PENDING" in ver and "LIVE_VERIFIED_PAID" in ver
    assert "served_generation_at" in ver and "served_item_count" in ver and "authenticated_freshness_verified" in ver
    assert "administrative_access = 'NOT_RUN" in ver and "CUSTOMER ACCEPTED" in ver and "AUTONOMOUSLY CERTIFIED" in ver
    assert "admission-confirm" not in ver
    assert "restricted_exposed" in ver and "$pubDetail = [string](Get-Prop $pub.Summary 'reason')" in ver, "the detailed reason is in the summary; the envelope reason repeats the status"


def test_production_observation_uses_the_exact_identity_aware_verifier_not_a_wildcard_or_a_universal_200():
    probe = re.sub(r"\x00(\d+)\x00", lambda m: "'" + STRS[int(m.group(1))] + "'", FUNCS["Invoke-IdentityProbe"])
    assert "restricted_surface_verify" in TEXT and "$Verifier" in probe and "-OkCodes @(0, 2)" in probe
    assert not re.search(r"-(Uri|Url)\b", MASKED), "the script makes no HTTP request of its own"
    assert not [s for s in STRS if re.match(r"(?i)\s*https?://", s)], "no URL literal: the base URL lives in the verifier"
    for needle in ("CONTAINMENT_NOT_VERIFIED", "PAID_CREDENTIAL_REJECTED", "AUTHENTICATED_GENERATION_EVIDENCE_REQUIRED"):
        assert needle in STRS or any(needle in s for s in STRS), needle


# ---------------------------------------------------------------------------------------------------------------------------------------- contract with the Python launcher
def test_the_script_calls_the_launcher_at_least_this_many_times_so_the_extraction_cannot_silently_go_blind():
    assert len(INVOCATIONS) >= 26, [(f, s) for f, s, _ in INVOCATIONS]


@pytest.mark.parametrize("function,sub,flags", INVOCATIONS, ids=[f"{f}:{s}" for f, s, _ in INVOCATIONS])
def test_every_launcher_call_uses_a_real_subcommand_with_real_flags_and_all_required_options(function, sub, flags):
    assert sub in SUBPARSERS, f"{function} calls a launcher sub-command that does not exist: {sub}"
    sp = SUBPARSERS[sub]
    known = set(sp._option_string_actions)
    unknown = [f for f in flags if f not in known]
    assert not unknown, f"{function} passes {unknown} to '{sub}', which accepts {sorted(known)}"
    required = {act.option_strings[0] for act in sp._actions if act.required and act.option_strings}
    missing = required - set(flags)
    assert not missing, f"{function} omits the required option(s) {sorted(missing)} of '{sub}'"
    mutually = [g for g in sp._mutually_exclusive_groups if g.required]
    for g in mutually:
        assert any(o in flags for act in g._group_actions for o in act.option_strings), f"{function}: '{sub}' needs one of {[a.option_strings for a in g._group_actions]}"


def test_the_preflight_tooling_probe_names_only_real_subcommands():
    probe = re.search(r"foreach \(\$sub in @\(([^)]*)\)\)", CODE)
    names = unmask(probe.group(1))
    assert len(names) == 6 and all(n in SUBPARSERS for n in names), names
    assert {"writer-status", "admission-status", "handoff-bind", "git-readiness", "deployment-parity", "verify-published"} == set(names)


def test_the_commands_the_script_relies_on_are_wired_into_the_dispatch_table():
    for sub in {s for _, s, _ in INVOCATIONS}:
        assert sub in cli.COMMANDS, sub


# ---------------------------------------------------------------------------------------------------------------------------------------- contract with the adapter, inspector and hand-over
def declared_params(path: Path):
    text = path.read_text(encoding="utf-8")
    block = text[text.index("param("):]
    block = block[:match_close(block, block.index("("))]
    return set(re.findall(r"\$([A-Za-z]\w*)\b", re.sub(r"\[[^\]]*\]", "", block)))


def test_every_parameter_passed_to_the_adapter_and_the_inspector_is_declared_by_them():
    arr = re.search(r"\$adapterArgs\s*=\s*@\(", CODE)
    lits = unmask(CODE[arr.end() - 1:match_close(CODE, arr.end() - 1) + 1])
    passed = [x[1:] for x in lits if x.startswith("-") and x not in ("-NoProfile", "-NonInteractive", "-File")]
    assert set(passed) <= declared_params(ADAPTER), set(passed) - declared_params(ADAPTER)
    ins = re.search(r"-Exe \$PwshExe -Arguments @\(", CODE)
    lits = unmask(CODE[ins.end() - 1:match_close(CODE, ins.end() - 1) + 1])
    passed = [x[1:] for x in lits if x.startswith("-") and x not in ("-NoProfile", "-NonInteractive", "-File")]
    assert set(passed) <= declared_params(INSPECTOR), (passed, declared_params(INSPECTOR))


def test_the_adapter_never_publishes_and_stops_at_exit_10_with_the_fields_the_script_reads():
    text = ADAPTER.read_text(encoding="utf-8")
    for needle in ("PREPARED_NOT_PUBLISHED = 10", "$Summary.published = $false", "cdb_windows_adapter_result/1", "failed_step", "exit_name", "publisher_workspace", "stage_evidence_sha256", "evidence_valid_until"):
        assert needle in text, needle
    read = set(re.findall(r"\(Get-Prop \$adapterDoc '(\w+)'\)", TEXT)) | set(re.findall(r"Get-Prop \$adapterDoc '(\w+)'", TEXT))
    assert read <= {"run_id", "candidate", "admission", "publisher_workspace", "stages", "ingest", "exit_name", "reason", "failed_step"}, read
    for key in read:
        assert key in text or key in ("stages", "ingest"), key


def test_every_handoff_key_that_verify_and_reconcile_read_is_written_by_prepare():
    prep = re.sub(r"\x00(\d+)\x00", lambda m: "'" + STRS[int(m.group(1))] + "'", FUNCS["Invoke-Prepare"])
    block = prep[prep.index("$handoff = [ordered]@{"):]
    written = set(re.findall(r"^\s+(\w+)\s*=", block[:block.index("\n    }\n")], re.M))
    reads = set()
    for fn in ("Invoke-Verify", "Invoke-Reconcile"):
        body = re.sub(r"\x00(\d+)\x00", lambda m: "'" + STRS[int(m.group(1))] + "'", FUNCS[fn])
        reads |= set(re.findall(r"Get-Prop \$h '(\w+)'", body))
    assert reads and reads <= written, reads - written
    assert {"executed_slot", "preflight_slot", "slot_rollover", "served_generation_at", "served_item_count", "manifest_sha256", "reservation", "candidate_id", "window_ends_at"} <= written
    assert "$HandoffSchema = 'cdb_recovery_handoff/2'" in TEXT and "HANDOFF_SCHEMA_UNSUPPORTED" in "".join(STRS)


def test_every_field_the_script_reads_from_a_launcher_document_exists_in_the_real_output(tmp_path, capsys):
    """Offline for the commands that need no host: the keys the script reads from slot / status / writer-status / admission-status / hold-status are the real ones."""
    import json
    from tests.pp_support import REPO as R

    def run(*argv):
        rc = cli.main(list(argv))
        return rc, json.loads(capsys.readouterr().out)

    rc, slot = run("slot", "--config", str(R / "config" / "portable_pipeline.json"), "--now", "2026-12-09T06:00:00Z")
    assert rc == 0 and {"slot", "phase", "next_slot_start_utc"} <= set(slot)
    rc, status = run("status", "--state-dir", str(tmp_path / "st"))
    assert rc == 0 and {"recent_slots", "current_generation"} <= set(status)
    rc, w = run("writer-status", "--state-dir", str(tmp_path / "st"), "--production-evidence", "NONE")
    assert {"verdict", "blocking_reasons"} <= set(w["summary"]) and w["reason"] == w["summary"]["verdict"]
    rc, a = run("admission-status", "--state-dir", str(tmp_path / "st"), "--reservation", "0" * 32)
    assert {"state", "reason"} <= set(a["summary"])
    rc, h = run("hold-status", "--state-dir", str(tmp_path / "st"))
    assert rc == 0 and "reason" in h
    for key in ("recent_slots", "current_generation", "next_slot_start_utc", "phase", "verdict", "blocking_reasons", "locks", "fence", "state", "consumed_at"):
        assert any(key in s for s in STRS) or key in TEXT, key
