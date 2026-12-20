"""CYBERDUDEBIVASH(R) SENTINEL APEX -- contract tests for the local autopilot controller.

ops/local_factory/windows/Invoke-CdbAutopilotController.ps1 is a read-only, fail-closed observer that runs as SYSTEM every
15 minutes on the owner's Windows host. It used to live only on that host (assembled by pasted here-strings and regex
patches), so none of its guarantees were reviewable or testable. The static tests below run everywhere and pin the
guarantees that matter most: it never touches HOLD.json, never writes dist/deployment_manifest.json (that name belongs
to scripts/build_dist_artifact.py), treats a failing git as an alert, and keeps one registry of stable alert codes.

The execution tests need PowerShell 7 (``pwsh``) and git; they are SKIPPED where either is absent. They were written
without a PowerShell available to the author, so their first real run is the host's own: see the handoff document.
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "ops" / "local_factory" / "windows" / "Invoke-CdbAutopilotController.ps1"
HANDOFF = REPO / "docs" / "ops" / "AUTOPILOT_CONTROLLER_AND_SLA_403_HANDOFF.md"
PWSH = shutil.which("pwsh")
GIT = shutil.which("git")

sys.path.insert(0, str(REPO / "scripts"))


@pytest.fixture(scope="module")
def src() -> str:
    return SCRIPT.read_text(encoding="utf-8")


# -- a PowerShell-aware scan: strings and comments are opaque, delimiters must balance ------------------------------------
def _code_only(text: str) -> str:
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("<#", i):
            j = text.index("#>", i + 2)
            i = j + 2
            continue
        if c == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "'":
            i += 1
            while i < n:
                if text[i] == "'" and text[i + 1: i + 2] == "'":
                    i += 2
                    continue
                if text[i] == "'":
                    break
                i += 1
            i += 1
            out.append("''")
            continue
        if c == '"':
            i += 1
            while i < n and text[i] != '"':
                i += 2 if text[i] == "`" else 1
            i += 1
            out.append('""')
            continue
        out.append(c)
        i += 1
    return "".join(out)


def test_script_is_ascii_without_bom_and_has_no_here_strings(src):
    raw = SCRIPT.read_bytes()
    assert not raw.startswith(b"\xef\xbb\xbf")
    assert all(b < 128 for b in raw), "ASCII only: the script must behave the same under any host code page"
    assert "@'" not in src and '@"' not in src, "here-strings were how the live controller got corrupted by paste; keep none"


def test_delimiters_balance_outside_strings_and_comments(src):
    code = _code_only(src)
    for open_, close in ("()", "{}", "[]"):
        assert code.count(open_) == code.count(close), f"unbalanced {open_}{close}"
    depth = 0
    for ch in code:
        depth += (ch == "{") - (ch == "}")
        assert depth >= 0, "closing brace before its opener"


def test_param_block_is_first_statement(src):
    body = re.sub(r"^\s*<#.*?#>", "", src, count=1, flags=re.S).lstrip()
    assert body.startswith("[CmdletBinding()]\nparam(")


# -- alert registry: one source of truth, every emitted code registered, every registered code emitted -------------------
REGISTRY_RE = re.compile(r"^\s*'([A-Z0-9_]+)'\s*=\s*@\('(\w+)',\s*'(critical|warn)',\s*'(\w+)'\)", re.M)
CLASSES = {"CONTROLLER", "TASK", "STALE_DATA", "SLA", "AUTH", "HOLD", "PARITY", "REPO"}


def _registry(src):
    return {m[0]: m[1:] for m in REGISTRY_RE.findall(src)}


def _emitted(src):
    literal = set(re.findall(r"Add-Alert\s+-Code\s+'([A-Z0-9_]+)'", src))
    dynamic = set()
    for prefix in re.findall(r"Prefix\s*=\s*'([A-Z_]+)'", src):
        dynamic |= {f"{prefix}_EXIT_NONZERO", f"{prefix}_STALE"}
    assert len(re.findall(r'Add-Alert\s+-Code\s+"\$\{prefix\}_(?:EXIT_NONZERO|STALE)"', src)) == 2
    return literal | dynamic


def test_registry_is_well_formed_and_matches_emitted_codes(src):
    registry = _registry(src)
    assert registry, "alert registry not found"
    assert {cls for cls, _, _ in registry.values()} <= CLASSES
    emitted = _emitted(src)
    assert emitted - set(registry) == set(), "emitted but unregistered (Add-Alert would throw at runtime)"
    assert set(registry) - emitted == set(), "registered but never emitted: dead taxonomy entry"


def test_taxonomy_separates_auth_hold_stale_data_and_parity(src):
    r = _registry(src)
    assert r["SLA_HEARTBEAT_AUTH_403"][0] == "AUTH"
    assert {c for c, v in r.items() if v[0] == "HOLD"} >= {"HOLD_FILE_ABSENT", "HOLD_ID_MISMATCH", "HOLD_PULSE_STALE"}
    assert {c for c, v in r.items() if v[0] == "STALE_DATA"} == {
        "NVD_INGEST_EXIT_NONZERO", "NVD_INGEST_STALE", "KEV_DELTA_EXIT_NONZERO", "KEV_DELTA_STALE"}
    assert r["FOREIGN_DIST_MANIFEST"][0] == "PARITY" and r["PARITY_SKEW"][0] == "PARITY"
    assert r["REPO_GIT_FAILED"][0] == "REPO"


def test_v1_status_contract_is_preserved(src):
    for key in ("hold_id", "dirty_count", "alert_count", "status", "checked_at_utc", "alerts"):
        assert re.search(rf"\b{key}\s*=", src), f"controller_status.json lost v1 key {key}"
    assert "'AUTOPILOT_GREEN'" in src and "'AUTOPILOT_ALERT'" in src
    # v1 alert fields Kind/Target/Detail are kept (Kind via the registry's third column).
    assert re.search(r"Kind\s*=\s*\$reg\[2\]", src) and "Target = $Target" in src and "Detail = $Detail" in src


# -- fail-closed guarantees ------------------------------------------------------------------------------------------------
WRITE_VERBS = re.compile(r"Remove-Item|Set-Content|Out-File|Move-Item|Rename-Item|Clear-Content|Add-Content|Copy-Item|New-Item|"
                         r"WriteAll|\.Delete\(|File\]::Move|Write-CdbJsonAtomic|Tee-Object|Export-")


def _code_lines(src):
    return [line for line in src.splitlines() if not line.lstrip().startswith("#")]


def test_hold_file_is_only_ever_read(src):
    uses = [ln for ln in _code_lines(src) if "$HoldFile" in ln]
    assert uses, "the direct HOLD.json check is part of the contract"
    for ln in uses:
        assert not WRITE_VERBS.search(ln), f"HOLD.json must be read-only: {ln.strip()}"
    reads = " ".join(uses)
    assert "Test-Path -LiteralPath $HoldFile" in reads and "Get-Content -LiteralPath $HoldFile" in reads
    # No mutating cmdlet may mention a hold anywhere, whichever variable carries the path.
    for ln in _code_lines(src):
        if re.search(r"(?i)\bhold", ln):
            assert not re.search(r"Remove-Item|Move-Item|Rename-Item|Set-Content|Out-File|Clear-Content|File\]::Move|\.Delete\(", ln), ln.strip()


def test_never_writes_the_build_artifact_manifest(src):
    code = "\n".join(_code_lines(src))
    assert "hold_artifact_digest.json" in code and "cdb_hold_artifact_digest/1" in code
    for ln in _code_lines(src):
        if "deployment_manifest.json" in ln:
            assert not WRITE_VERBS.search(ln), f"dist/deployment_manifest.json must never be a write target: {ln.strip()}"
    assert "function Test-DistManifestOwnership" in code
    # detection must not delete: no Remove-Item inside that function
    fn = re.search(r"function Test-DistManifestOwnership \{(.*?)\n\}", src, re.S).group(1)
    assert "Remove-Item" not in fn and "Move-Item" not in fn


def test_git_is_read_only_and_a_failure_is_an_alert(src):
    calls = re.findall(r"&\s+git\b[^\n]*", src)
    assert calls, "git is expected to be called"
    for call in calls:
        assert " status " in call, call
        assert not re.search(r"\b(add|commit|push|checkout|reset|clean|rebase|stash|fetch|pull|merge|restore|rm)\b", call), call
    assert "$LASTEXITCODE -ne 0" in src and "'REPO_GIT_FAILED'" in src
    assert "dubious ownership" in src


def test_no_secrets_no_network_no_credential_reads(src):
    code = "\n".join(_code_lines(src))
    env_reads = set(re.findall(r"\$env:(\w+)", code))
    assert env_reads <= {"COMPUTERNAME"}, env_reads
    assert not re.search(r"Invoke-WebRequest|Invoke-RestMethod|Net\.WebClient|Start-BitsTransfer|\bcurl\b|\bwget\b|Get-Credential|ConvertTo-SecureString", code)
    assert not re.search(r"(?i)(admin_secret|worker_admin_secret|gumroad_webhook_secret|api[_-]?key|password|token)\s*=\s*['\"][^'\"\s]{6,}", code)


def test_atomic_writes_exclusive_lock_and_own_lock_release(src):
    assert "[System.IO.FileMode]::CreateNew" in src, "the lock must be created exclusively, not check-then-write"
    assert "Flush($true)" in src and "[System.IO.File]::Move($tmp, $TargetPath, $true)" in src
    assert "if ([int]$meta.pid -eq $PID)" in src, "a controller must never remove a lock another process owns"
    assert "[ordered]" in src, "deterministic key order for status/digest/index files"
    assert "-InputObject $Payload" in src, "ConvertTo-Json must not unroll an empty alert list through the pipeline"


def test_snapshots_are_content_fingerprinted_and_never_deleted(src):
    assert "dirty_snapshot_index.json" in src and "Get-EntryFingerprint" in src
    assert re.search(r"if \(\$index -and \$index\.fingerprint -eq \$fingerprint\)", src)
    snap = re.search(r"function Save-DirtySnapshot \{(.*?)\n\}", src, re.S).group(1)
    assert "Remove-Item" not in snap, "snapshots are backups: this controller never deletes one"


def test_controller_failure_is_loud_not_a_stale_green(src):
    assert "'AUTOPILOT_CONTROLLER_ERROR'" in src and "$exitCode = 1" in src and "exit $exitCode" in src
    assert "CONTROLLER_LOCK_BUSY" in src


def test_stale_pulse_and_stale_ingest_are_checked(src):
    assert "$PulseMaxAgeSeconds" in src and "'HOLD_PULSE_STALE'" in src
    assert "config\\factory\\jobs.json" in src and "ok_results" in src and "max_age_minutes" in src
    jobs = json.loads((REPO / "config" / "factory" / "jobs.json").read_text(encoding="utf-8"))
    watched = {w["name"] for w in jobs["settings"]["watched_tasks"]}
    assert {"CDB-APEX-NVD-INGEST-V1", "CDB-APEX-KEV-DELTA-V1"} <= watched, "the SSOT the controller reads must still list the ingest tasks"


# -- handoff document stays in step with the registry ------------------------------------------------------------------------
def test_handoff_documents_every_alert_code_and_the_rollback(src):
    assert HANDOFF.is_file()
    doc = HANDOFF.read_text(encoding="utf-8")
    for code in _registry(src):
        assert f"`{code}`" in doc, f"{code} is not documented in {HANDOFF.name}"
    assert "Rollback" in doc and "C:\\CDB\\ops\\cdb_autopilot_controller.ps1" in doc


# -- execution (needs pwsh + git; skipped otherwise) --------------------------------------------------------------------------
needs_pwsh = pytest.mark.skipif(not (PWSH and GIT), reason="PowerShell 7 and git are required to execute the controller")


def _git(repo: Path, *args: str) -> None:
    subprocess.run([GIT, "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
                   check=True, capture_output=True)


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture
def host(tmp_path):
    repo, ops = tmp_path / "repo", tmp_path / "ops"
    (repo / "api" / "v1" / "intel").mkdir(parents=True)
    (repo / "api" / "feed.json").write_text("[]", encoding="utf-8")
    (repo / "feed.json").write_text("[]", encoding="utf-8")
    _git(repo.parent, "init", "-q", str(repo))
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", "base")
    (repo / "feed.json").write_text('[{"id": "dirty"}]', encoding="utf-8")        # one dirty path
    state = ops / "state"
    state.mkdir(parents=True)
    now = "2026-12-20T03:00:00Z"
    hold = "hold-20261219T165613Z-3f6f547e"
    (state / "HOLD.json").write_text(json.dumps({"schema": "cdb_hold/2", "hold_id": hold}), encoding="utf-8")
    from datetime import UTC, datetime
    stamp = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    (state / "factory_pulse.json").write_text(json.dumps({"hold_active": True, "hold_id": hold, "writer_verdict": "HOLD_ACTIVE",
                                                           "git_head_pinned": True, "at_utc": stamp, "git_dirty_count": 1}), encoding="utf-8")
    (state / "catalog_parity_telemetry.json").write_text(json.dumps({"checked_at_utc": stamp}), encoding="utf-8")
    (state / "sla_status.json").write_text(json.dumps({"ok": True, "errors": [], "age_s": 5}), encoding="utf-8")
    return {"repo": repo, "ops": ops, "state": state, "hold": hold, "now": now}


def _run(host, *extra):
    argv = [PWSH, "-NoProfile", "-NonInteractive", "-File", str(SCRIPT), "-Repo", str(host["repo"]), "-OpsRoot", str(host["ops"]),
            "-HoldFile", str(host["state"] / "HOLD.json"), "-SkipScheduledTasks", *extra]
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=120)
    status = host["state"] / "controller_status.json"
    return proc, (json.loads(status.read_text(encoding="utf-8")) if status.exists() else None)


@needs_pwsh
def test_exec_parses_with_the_powershell_parser():
    quoted = str(SCRIPT).replace("'", "''")
    probe = (f"$t=$null;$e=$null;[System.Management.Automation.Language.Parser]::ParseFile('{quoted}',[ref]$t,[ref]$e)|Out-Null;"
             "if($e.Count -ne 0){$e|ForEach-Object{$_.Message};exit 1}")
    proc = subprocess.run([PWSH, "-NoProfile", "-NonInteractive", "-Command", probe], capture_output=True, text=True, timeout=60)
    assert proc.returncode == 0, proc.stdout + proc.stderr


@needs_pwsh
def test_exec_green_run_is_read_only_deterministic_and_idempotent(host):
    hold_before = _sha(host["state"] / "HOLD.json")
    proc, status = _run(host)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert status["status"] == "AUTOPILOT_GREEN" and status["alert_count"] == 0 and status["dirty_count"] == 1
    assert status["hold_id"] == host["hold"] and status["checks_skipped"] == ["scheduled_tasks"]
    assert _sha(host["state"] / "HOLD.json") == hold_before, "HOLD.json must be untouched"
    digest = json.loads((host["state"] / "hold_artifact_digest.json").read_text(encoding="utf-8"))
    assert digest["schema"] == "cdb_hold_artifact_digest/1" and digest["artifact_count"] == 2
    assert not (host["repo"] / "dist" / "deployment_manifest.json").exists(), "the controller must not create the build manifest"
    snaps = sorted(p.name for p in (host["ops"] / "backups" / "controller_snapshots").iterdir())
    assert len(snaps) == 1 and snaps[0].startswith("dirty_")
    proc, again = _run(host)                               # unchanged tree: no second snapshot
    assert proc.returncode == 0 and again["status"] == "AUTOPILOT_GREEN"
    assert sorted(p.name for p in (host["ops"] / "backups" / "controller_snapshots").iterdir()) == snaps
    assert not list(host["state"].glob("*.tmp*")) and not (host["ops"] / "locks" / "cdb_controller.lock").exists()


@needs_pwsh
def test_exec_foreign_dist_manifest_is_detected_and_left_in_place(host):
    foreign = host["repo"] / "dist" / "deployment_manifest.json"
    foreign.parent.mkdir(parents=True)
    foreign.write_text(json.dumps({"hold_id": host["hold"], "artifact_count": 1, "artifacts": [{"path": "feed.json"}]}), encoding="utf-8")
    before = _sha(foreign)
    proc, status = _run(host)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert status["status"] == "AUTOPILOT_ALERT"
    assert [a["Code"] for a in status["alerts"]] == ["FOREIGN_DIST_MANIFEST"] and status["alerts"][0]["Class"] == "PARITY"
    assert _sha(foreign) == before


@needs_pwsh
def test_exec_hold_states_are_distinct_alerts_and_never_repaired(host):
    hold_path = host["state"] / "HOLD.json"
    hold_path.write_text(json.dumps({"hold_id": "hold-someone-else"}), encoding="utf-8")
    before = _sha(hold_path)
    _, status = _run(host)
    assert [a["Code"] for a in status["alerts"]] == ["HOLD_ID_MISMATCH"]
    assert _sha(hold_path) == before
    hold_path.unlink()
    _, status = _run(host)
    assert [a["Code"] for a in status["alerts"]] == ["HOLD_FILE_ABSENT"] and not hold_path.exists(), "an absent hold is reported, never recreated"
    hold_path.write_text("{not json", encoding="utf-8")
    _, status = _run(host)
    assert [a["Code"] for a in status["alerts"]] == ["HOLD_FILE_UNREADABLE"]


@needs_pwsh
def test_exec_stale_pulse_and_auth_403_are_classified(host):
    pulse_path = host["state"] / "factory_pulse.json"
    pulse = json.loads(pulse_path.read_text(encoding="utf-8"))
    pulse["at_utc"] = "2020-01-01T00:00:00Z"
    pulse_path.write_text(json.dumps(pulse), encoding="utf-8")
    (host["state"] / "catalog_parity_telemetry.json").write_text(json.dumps({"checked_at_utc": "2020-01-01T00:00:00Z"}), encoding="utf-8")
    (host["state"] / "sla_status.json").write_text(json.dumps({"ok": False, "age_s": 5, "errors": ["POST /api/sla/ping HTTP 403 ADMIN_SECRET_HEADER_WRONG"]}), encoding="utf-8")
    _, status = _run(host)
    codes = {a["Code"]: a for a in status["alerts"]}
    assert set(codes) == {"HOLD_PULSE_STALE", "SLA_HEARTBEAT_AUTH_403"}
    assert codes["SLA_HEARTBEAT_AUTH_403"]["Class"] == "AUTH" and "ADMIN_SECRET_HEADER_WRONG" in codes["SLA_HEARTBEAT_AUTH_403"]["Detail"]


@needs_pwsh
def test_exec_git_failure_is_an_alert_not_a_clean_tree(host, tmp_path):
    not_a_repo = tmp_path / "plain-dir"
    not_a_repo.mkdir()
    host["repo"] = not_a_repo
    proc, status = _run(host)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "REPO_GIT_FAILED" in [a["Code"] for a in status["alerts"]]
    assert "DIRTY_DRIFT" not in [a["Code"] for a in status["alerts"]], "no drift verdict from a tree that could not be read"


@needs_pwsh
def test_exec_lock_busy_exits_zero_without_touching_status(host):
    lock = host["ops"] / "locks" / "cdb_controller.lock"
    lock.parent.mkdir(parents=True)
    import os
    lock.write_text(json.dumps({"pid": os.getpid(), "started_utc": "2999-01-01T00:00:00Z", "machine": "x"}), encoding="utf-8")
    proc, status = _run(host)
    assert proc.returncode == 0 and status is None
    assert "CONTROLLER_LOCK_BUSY" in (host["ops"] / "logs" / "autopilot_controller.log").read_text(encoding="utf-8")
    assert lock.exists(), "a live owner's lock must not be removed"
