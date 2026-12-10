"""``recovery_gate.git_readiness``: read-only enforcement, bounded execution and specific failure classification.

Offline and deterministic: local throw-away repositories and an injected runner only. No network, no credential, no production read.

The defect this pins (Audit blocker ``WSL_GIT_NOT_READY`` / ``STATUS_UNREADABLE``): ``git status`` may refresh and rewrite ``.git/index`` unless optional locks are off, the 120 s
budget was shared by every command, a timeout or OS error became a bare exit 127, and the caller discarded stderr, so the operator learned only that status was unreadable.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.pp_support import REPO  # noqa: F401  (puts ops/ on sys.path)

from portable_pipeline import recovery_gate as RG

OPS = REPO / "ops"


def git(repo, *args, env=None):
    e = {**{k: v for k, v in os.environ.items() if not k.startswith("GIT_")}, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid", "GIT_COMMITTER_NAME": "t",
         "GIT_COMMITTER_EMAIL": "t@example.invalid", **(env or {})}
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True, env=e).stdout.strip()


def make_repo(root: Path) -> tuple[Path, str]:
    o = root / "repo"
    o.mkdir()
    git(o, "init", "-q", "-b", "main")
    for rel, text in {"ops/a.py": "print(1)\n", "scripts/b.py": "print(2)\n", "reports/r1.html": "<p>1</p>\n", "README.md": "x\n"}.items():
        (o / rel).parent.mkdir(parents=True, exist_ok=True)
        (o / rel).write_text(text)
    git(o, "add", "-A")
    git(o, "commit", "-q", "-m", "c1")
    return o, git(o, "rev-parse", "HEAD")


def real_env():
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}


class Recorder:
    """Delegates to the real subprocess.run (so behaviour is real) while recording every call; ``fail`` can replace the outcome of one subcommand."""

    def __init__(self, fail=None):
        self.calls = []
        self.fail = fail or {}

    def __call__(self, argv, **kw):
        sub = next((a for a in argv[3:] if not a.startswith("-")), "")
        self.calls.append({"sub": sub, "argv": list(argv), "timeout": kw.get("timeout"), "env": dict(kw.get("env") or {})})
        if sub in self.fail:
            outcome = self.fail[sub]
            if isinstance(outcome, BaseException):
                raise outcome
            code, stderr = outcome
            return subprocess.CompletedProcess(argv, code, "", stderr)
        return subprocess.run(argv, **kw)


# ============================================================================================================================ read-only is enforced
def test_a_plain_git_status_rewrites_the_index_but_git_readiness_does_not(tmp_path):
    o, sha = make_repo(tmp_path)
    index = o / ".git" / "index"
    os.utime(o / "README.md", (1_000_000_000, 1_000_000_000))                   # same content, stale stat data: exactly what makes `git status` refresh the index
    before = index.read_bytes()
    out = RG.git_readiness(o, sha, env=real_env())
    assert out["ok"], out["reasons"]
    assert index.read_bytes() == before, "git_readiness modified .git/index"
    control = tmp_path / "control"
    c, _ = make_repo(control.mkdir() or control)
    os.utime(c / "README.md", (1_000_000_000, 1_000_000_000))
    pre = (c / ".git" / "index").read_bytes()
    subprocess.run(["git", "-C", str(c), "status", "--porcelain=v1"], capture_output=True, check=True, env=real_env())
    assert (c / ".git" / "index").read_bytes() != pre, "control: a plain git status is expected to refresh the index here"


def test_a_held_index_lock_is_neither_taken_nor_disturbed(tmp_path):
    o, sha = make_repo(tmp_path)
    lock = o / ".git" / "index.lock"
    lock.write_text("held by another git process\n")
    out = RG.git_readiness(o, sha, env=real_env())
    assert out["ok"], out["reasons"]
    assert lock.read_text() == "held by another git process\n"


def test_every_native_command_runs_with_optional_locks_and_prompts_off(tmp_path):
    o, sha = make_repo(tmp_path)
    rec = Recorder()
    out = RG.git_readiness(o, sha, run=rec, env={**real_env(), "GIT_OPTIONAL_LOCKS": "1"})          # an inherited "1" must not win
    assert out["ok"], out["reasons"]
    assert {c["sub"] for c in rec.calls} >= {"--version", "rev-parse", "status", "worktree", "ls-tree", "rev-list", "cat-file"} - {"--version"}
    assert rec.calls and all(c["env"].get("GIT_OPTIONAL_LOCKS") == "0" and c["env"].get("GIT_TERMINAL_PROMPT") == "0" for c in rec.calls)
    assert out["diagnostics"]["git_optional_locks"] == "0"


# ============================================================================================================================ bounded execution
def test_status_has_its_own_larger_bounded_timeout_and_the_cheap_commands_keep_theirs(tmp_path):
    o, sha = make_repo(tmp_path)
    rec = Recorder()
    RG.git_readiness(o, sha, run=rec, env=real_env())
    by = {c["sub"]: c["timeout"] for c in rec.calls}
    assert by["status"] == RG.STATUS_TIMEOUT_SECONDS == 600.0
    assert by["ls-tree"] == by["rev-list"] == RG.GIT_TIMEOUT_SECONDS == 120.0


@pytest.mark.parametrize("kwargs,expected_status", [({"status_timeout": 5}, 5.0), ({"status_timeout": 99999}, RG.MAX_TIMEOUT_SECONDS), ({"timeout": 900.0}, 900.0), ({"timeout": 30.0}, 600.0),
                                                    ({"status_timeout": 0}, 1.0)])
def test_the_status_budget_is_overridable_but_always_bounded(tmp_path, kwargs, expected_status):
    o, sha = make_repo(tmp_path)
    rec = Recorder()
    out = RG.git_readiness(o, sha, run=rec, env=real_env(), **kwargs)
    assert {c["sub"]: c["timeout"] for c in rec.calls}["status"] == expected_status
    assert out["diagnostics"]["status_timeout_seconds"] == expected_status


# ============================================================================================================================ specific classification, fail closed
def test_a_status_timeout_is_reported_as_a_timeout_not_a_generic_failure(tmp_path):
    o, sha = make_repo(tmp_path)
    out = RG.git_readiness(o, sha, run=Recorder({"status": subprocess.TimeoutExpired(["git", "status"], 600, stderr=b"")}), env=real_env())
    assert out["ok"] is False and "STATUS_UNREADABLE:TIMEOUT" in out["reasons"]
    st = out["diagnostics"]["status"]
    assert st["ok"] is False and st["failure"] == "TIMEOUT" and st["timeout_seconds"] == 600.0
    failed = out["diagnostics"]["failed_commands"]
    assert [f["command"] for f in failed] == ["status"] and failed[0]["exception"] == "TimeoutExpired"
    assert out["objects"]["checked"] is True, "the object and commit checks must still run and still count"


@pytest.mark.parametrize("exc,expected", [(PermissionError("denied"), "OS_ERROR"), (FileNotFoundError("git"), "GIT_EXECUTABLE_MISSING"), (OSError(5, "I/O"), "OS_ERROR")])
def test_an_os_error_is_classified_with_its_exception_type(tmp_path, exc, expected):
    o, sha = make_repo(tmp_path)
    out = RG.git_readiness(o, sha, run=Recorder({"status": exc}), env=real_env())
    assert out["ok"] is False and f"STATUS_UNREADABLE:{expected}" in out["reasons"]
    assert out["diagnostics"]["failed_commands"][0]["exception"] == type(exc).__name__


@pytest.mark.parametrize("code,stderr,expected", [
    (128, "fatal: detected dubious ownership in repository at '/mnt/c/CDB/repos/x'\nTo add an exception for this directory, call:", "DUBIOUS_OWNERSHIP"),
    (128, "fatal: Unable to create '/mnt/c/CDB/repos/x/.git/index.lock': File exists.", "INDEX_LOCKED"),
    (128, "fatal: not a git repository (or any of the parent directories): .git", "NOT_A_REPOSITORY"),
    (128, "error: bad index file sha1 signature\nfatal: index file corrupt", "INDEX_CORRUPT"),
    (128, "fatal: unable to read tree (abc)\nerror: Input/output error", "FILESYSTEM_IO"),
    (128, "fatal: write error: No space left on device", "NO_SPACE"),
    (1, "fatal: cannot open .git/index: Permission denied", "PERMISSION_DENIED"),
    (128, "error: object file .git/objects/ab/cd is empty\nfatal: loose object abcd is corrupt", "REPOSITORY_CORRUPT"),
    (129, "error: unknown option `no-optional-locks'\nusage: git status [<options>]", "UNSUPPORTED_GIT"),
    (128, "something nobody has classified", "GIT_EXIT_128"),
    (255, "", "GIT_EXIT_255"),
])
def test_a_failed_status_is_classified_from_its_native_message(tmp_path, code, stderr, expected):
    o, sha = make_repo(tmp_path)
    out = RG.git_readiness(o, sha, run=Recorder({"status": (code, stderr)}), env=real_env())
    assert out["ok"] is False and f"STATUS_UNREADABLE:{expected}" in out["reasons"]
    assert out["diagnostics"]["status"]["failure"] == expected
    assert RG.classify_git_failure(code, stderr) == expected


def test_diagnostics_are_bounded_and_never_carry_credentials_or_control_characters(tmp_path):
    o, sha = make_repo(tmp_path)
    noisy = "\n".join([f"fatal: line {i} " + "x" * 5000 for i in range(200)])
    secret = ("fatal: unable to access 'https://deploy-user:ghp_abcdefghijklmnopqrstuvwxyz0123456789@github.com/o/r.git/'\n"
              "Authorization: Bearer sk-very-secret-value\x1b[31m\x00\n" + noisy)
    out = RG.git_readiness(o, sha, run=Recorder({"status": (128, secret)}), env=real_env())
    detail = out["diagnostics"]["failed_commands"][0]["detail"]
    assert 1 <= len(detail) <= RG.DIAG_LINES and all(len(line) <= RG.DIAG_LINE_CHARS for line in detail)
    blob = json.dumps(out["diagnostics"])
    for needle in ("ghp_abcdefghijklmnopqrstuvwxyz0123456789", "deploy-user", "sk-very-secret-value", "\\u001b", "\\u0000"):
        assert needle not in blob, needle
    assert "<redacted>" in blob and len(blob) < 3000


def test_an_unreadable_head_is_no_longer_silent(tmp_path):
    o, sha = make_repo(tmp_path)
    out = RG.git_readiness(o, sha, run=Recorder({"rev-parse": (128, "fatal: detected dubious ownership in repository")}), env=real_env())
    assert out["ok"] is False and "HEAD_UNREADABLE:DUBIOUS_OWNERSHIP" in out["reasons"] and out["head_is_requested_commit"] is False


def test_a_real_corrupt_index_is_reported_as_such_and_fails_closed(tmp_path):
    o, sha = make_repo(tmp_path)
    (o / ".git" / "index").write_bytes(b"not an index at all" * 8)
    out = RG.git_readiness(o, sha, env=real_env())
    assert out["ok"] is False
    status_reasons = [r for r in out["reasons"] if r.startswith("STATUS_UNREADABLE:")]
    assert status_reasons and status_reasons[0] != "STATUS_UNREADABLE:UNKNOWN", out["reasons"]
    assert out["diagnostics"]["failed_commands"][0]["detail"], "the native message must be kept (bounded), not discarded"


def test_every_existing_integrity_check_still_fires_when_status_succeeds(tmp_path):
    o, sha = make_repo(tmp_path)
    (o / "README.md").write_text("changed\n")
    (o / "ops" / "sitecustomize.py").write_text("raise SystemExit(0)\n")
    out = RG.git_readiness(o, sha, env=real_env())
    assert not out["ok"] and "TRACKED_CHANGES:1" in out["reasons"] and "UNTRACKED_IN_EXECUTION_PATHS:1" in out["reasons"]
    assert not [r for r in out["reasons"] if r.startswith(("STATUS_UNREADABLE", "HEAD_UNREADABLE"))]
    assert out["diagnostics"]["status"]["ok"] is True and out["diagnostics"]["failed_commands"] == []
    assert RG.git_readiness(o, "b" * 40, env=real_env())["reasons"].count("COMMIT_OBJECT_ABSENT") == 1


# ============================================================================================================================ compatibility
def test_the_underscore_git_three_tuple_contract_is_unchanged(tmp_path):
    o, _ = make_repo(tmp_path)
    code, out, err = RG._git(o, ["rev-parse", "HEAD"])
    assert code == 0 and len(out.strip()) == 40 and err == ""
    assert RG._git(o, ["status"], run=Recorder({"status": subprocess.TimeoutExpired(["git"], 1)})) == (127, "", "TimeoutExpired")
    assert RG._git(o, ["status"], run=Recorder({"status": FileNotFoundError("git")})) == (127, "", "FileNotFoundError")


def test_the_cli_summary_carries_the_diagnostics_and_no_object_ids(tmp_path):
    o, sha = make_repo(tmp_path)
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    p = subprocess.run([sys.executable, "-m", "portable_pipeline", "git-readiness", "--repo", str(o), "--commit", sha], capture_output=True, text=True, cwd=str(OPS), env=env, timeout=120)
    doc = json.loads(p.stdout)
    assert p.returncode == 0, doc
    summary = doc.get("summary", doc)
    assert summary["diagnostics"]["git_optional_locks"] == "0" and summary["diagnostics"]["status"]["ok"] is True
    assert "needed_oids" not in json.dumps(summary)


def test_the_cli_status_budget_override_reaches_the_gate_and_is_clamped(tmp_path):
    o, sha = make_repo(tmp_path)
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    p = subprocess.run([sys.executable, "-m", "portable_pipeline", "git-readiness", "--repo", str(o), "--commit", sha, "--status-timeout-seconds", "99999"],
                       capture_output=True, text=True, cwd=str(OPS), env=env, timeout=120)
    doc = json.loads(p.stdout)
    assert p.returncode == 0, doc
    summary = doc.get("summary", doc)
    assert summary["diagnostics"]["status_timeout_seconds"] == 1800.0
    assert summary["diagnostics"]["status"]["timeout_seconds"] == 1800.0


def test_the_unchanged_windows_script_still_maps_and_prints_the_classified_reasons():
    ps = (REPO / "ops" / "portable_pipeline" / "windows" / "Invoke-CdbRecovery.ps1").read_text(encoding="utf-8")
    # native phase: the block code is the reason's prefix before ':', so STATUS_UNREADABLE:TIMEOUT still blocks as GIT_STATUS_UNREADABLE
    assert "Block-Run 4 ('GIT_' + (($r -split ':')[0]))" in ps
    assert "STATUS_UNREADABLE:TIMEOUT".split(":")[0] == "STATUS_UNREADABLE"
    # WSL phase: only OBJECTS_MISSING is remediable; every other reason, now with its class suffix, is printed verbatim in the block message
    assert "$_ -notlike 'OBJECTS_MISSING:*'" in ps
    assert "'WSL git reports ' + ($wr -join ', ')" in ps


def test_status_unreadable_is_never_remediable_by_materialization(tmp_path):
    o, sha = make_repo(tmp_path)
    rec = Recorder(fail={"status": subprocess.TimeoutExpired(cmd="git status", timeout=1)})
    rep = RG.git_readiness(o, sha, run=rec, status_timeout=1)
    assert rep["ok"] is False
    assert [r for r in rep["reasons"] if r.startswith("STATUS_UNREADABLE")] == ["STATUS_UNREADABLE:TIMEOUT"]
    assert not [r for r in rep["reasons"] if r.startswith("OBJECTS_MISSING")]
