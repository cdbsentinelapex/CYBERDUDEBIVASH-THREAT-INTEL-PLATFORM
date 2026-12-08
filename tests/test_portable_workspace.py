"""Sealed sparse exact-commit workspaces: identity, tamper detection and hostile-archive handling."""
import io
import json
import subprocess
import tarfile
from pathlib import Path

import pytest

from tests.pp_support import REPO, make_mini_repo
from portable_pipeline import exitcodes as X, ingest, workspace as W
from portable_pipeline.config import Config
from portable_pipeline.util import sha256_bytes


def git(repo, *a):
    return subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True, check=True).stdout.strip()


@pytest.fixture()
def tiny(tmp_path):
    r = tmp_path / "repo"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    git(r, "config", "user.email", "t@example.invalid")
    git(r, "config", "user.name", "t")
    (r / "scripts").mkdir()
    (r / "scripts" / "a.py").write_text("print('committed')\n")
    (r / "config").mkdir()
    (r / "config" / "c.json").write_text('{"k": 1}\n')
    (r / "reports").mkdir()
    (r / "reports" / "huge.txt").write_text("x" * 1000)
    git(r, "add", "-A")
    git(r, "commit", "-q", "-m", "init")
    return r


def test_workspace_is_exported_from_the_commit_not_the_working_tree_and_is_sparse(tiny, tmp_path):
    (tiny / "scripts" / "a.py").write_text("print('DIRTY working tree')\n")
    info = W.prepare(tiny, "HEAD", tmp_path / "ws", paths=("scripts", "config", "nonexistent"))
    assert info["commit"] == git(tiny, "rev-parse", "HEAD") and info["tree"] == git(tiny, "rev-parse", "HEAD^{tree}")
    assert (tmp_path / "ws" / "scripts" / "a.py").read_text() == "print('committed')\n"
    assert not (tmp_path / "ws" / "reports").exists() and info["missing_paths"] == ["nonexistent"]
    assert info["subtrees"]["scripts"] == git(tiny, "rev-parse", "HEAD:scripts")
    assert W.verify(tmp_path / "ws")["ok"]


def test_real_repository_export_is_small_and_matches_git_bytes(tmp_path):
    info = W.prepare(REPO, "HEAD", tmp_path / "ws", paths=("scripts", "config"))
    assert info["bytes"] < 100 * 1024 * 1024 and info["files"] > 100
    blob = subprocess.run(["git", "-C", str(REPO), "show", "HEAD:scripts/true_intel_ingestor.py"], capture_output=True, check=True).stdout
    assert sha256_bytes((tmp_path / "ws" / "scripts" / "true_intel_ingestor.py").read_bytes()) == sha256_bytes(blob)


@pytest.mark.parametrize("rev", ["--output=/tmp/x", "no-such-rev", ""])
def test_bad_revisions_are_refused_without_creating_the_destination(tiny, tmp_path, rev):
    with pytest.raises(W.WorkspaceError):
        W.prepare(tiny, rev, tmp_path / "ws")
    assert not (tmp_path / "ws").exists() and not list(tmp_path.glob(".ws.tmp-*"))


@pytest.mark.parametrize("bad", ["../etc", "/abs", "a/../../b", "a b", "-flag", "scripts;rm"])
def test_bad_paths_are_refused(tiny, tmp_path, bad):
    with pytest.raises(W.WorkspaceError):
        W.prepare(tiny, "HEAD", tmp_path / "ws", paths=(bad,))


def test_non_empty_destination_is_refused(tiny, tmp_path):
    (tmp_path / "ws").mkdir()
    (tmp_path / "ws" / "keep").write_text("x")
    with pytest.raises(W.WorkspaceError):
        W.prepare(tiny, "HEAD", tmp_path / "ws", paths=("scripts",))
    assert (tmp_path / "ws" / "keep").read_text() == "x"


def test_tampering_is_detected_in_all_three_forms(tiny, tmp_path):
    W.prepare(tiny, "HEAD", tmp_path / "ws", paths=("scripts", "config"))
    ws = tmp_path / "ws"
    (ws / "scripts" / "a.py").write_text("print('evil')\n")
    (ws / "config" / "extra.json").write_text("{}")
    (ws / "config" / "c.json").unlink()
    res = W.verify(ws)
    assert not res["ok"] and res["reason"] == "WORKSPACE_TAMPERED"
    assert {"modified: scripts/a.py", "unexpected: config/extra.json", "missing: config/c.json"} <= set(res["differences"])


def test_a_forged_file_list_does_not_match_its_seal(tiny, tmp_path):
    W.prepare(tiny, "HEAD", tmp_path / "ws", paths=("scripts",))
    ws = tmp_path / "ws"
    files = json.loads((ws / W.FILES_NAME).read_text())
    files["files"]["scripts/a.py"] = sha256_bytes(b"print('evil')\n")
    (ws / "scripts" / "a.py").write_text("print('evil')\n")
    (ws / W.FILES_NAME).write_text(json.dumps(files))
    assert W.verify(ws)["reason"] == "WORKSPACE_TAMPERED"


def test_runtime_artifacts_outside_sealed_roots_do_not_break_the_seal(tiny, tmp_path):
    W.prepare(tiny, "HEAD", tmp_path / "ws", paths=("scripts",))
    ws = tmp_path / "ws"
    (ws / "data").mkdir()
    (ws / "data" / "state.json").write_text("{}")
    (ws / "scripts" / "__pycache__").mkdir()
    (ws / "scripts" / "__pycache__" / "a.cpython-313.pyc").write_bytes(b"x")
    assert W.verify(ws)["ok"]


def _tar(entries):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, kind, data in entries:
            ti = tarfile.TarInfo(name)
            ti.type = kind
            ti.size = len(data) if kind == tarfile.REGTYPE else 0
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                ti.linkname = "/etc/passwd"
            tf.addfile(ti, io.BytesIO(data) if kind == tarfile.REGTYPE else None)
    buf.seek(0)
    return tarfile.open(fileobj=buf, mode="r|")


@pytest.mark.parametrize("name,kind", [("../evil", tarfile.REGTYPE), ("/abs/evil", tarfile.REGTYPE), ("a\\..\\evil", tarfile.REGTYPE),
                                       ("C:evil", tarfile.REGTYPE), ("ok/link", tarfile.SYMTYPE), ("ok/hard", tarfile.LNKTYPE),
                                       ("ok/dev", tarfile.CHRTYPE), ("ok/fifo", tarfile.FIFOTYPE)])
def test_hostile_archive_entries_are_rejected_and_nothing_escapes(tmp_path, name, kind):
    dest = tmp_path / "d"
    dest.mkdir()
    with pytest.raises(W.UnsafeArchive):
        W.safe_extract(_tar([("ok/file", tarfile.REGTYPE, b"fine"), (name, kind, b"evil")]), dest, max_files=10, max_bytes=1 << 20)
    assert not (tmp_path / "evil").exists() and not Path("/abs/evil").exists()


def test_archive_size_and_count_limits(tmp_path):
    with pytest.raises(W.WorkspaceError):
        W.safe_extract(_tar([("a", tarfile.REGTYPE, b"x" * 100)]), tmp_path, max_files=10, max_bytes=50)
    with pytest.raises(W.WorkspaceError):
        W.safe_extract(_tar([(f"f{i}", tarfile.REGTYPE, b"x") for i in range(5)]), tmp_path, max_files=3, max_bytes=1 << 20)


# ---------------------------------------------------------------------------- ingest preflight uses the seal
def cfg(synthetic=True):
    return Config.build({"ingest": {"allow_synthetic_workspace": synthetic}, "collect": {"nvd_enabled": False, "sources": ["a"], "min_healthy_sources": 1}})


def test_ingest_refuses_tampered_unsealed_and_synthetic_workspaces(tmp_path):
    ws = make_mini_repo(tmp_path / "ws")
    (ws / "scripts" / "dedup_state.py").write_text("# tampered\n")
    r = ingest.run_ingest(ws, tmp_path / "s", cfg(), allow_cold_start=True)
    assert (r.exit_code, r.reason) == (X.INTEGRITY_FAILURE, "WORKSPACE_TAMPERED") and r.exit_code in X.HOLD_CODES
    ws2 = make_mini_repo(tmp_path / "ws2")
    (ws2 / W.SEAL_NAME).unlink()
    assert ingest.run_ingest(ws2, tmp_path / "s2", cfg(), allow_cold_start=True).reason == "WORKSPACE_UNSEALED"
    ws3 = make_mini_repo(tmp_path / "ws3")
    r3 = ingest.run_ingest(ws3, tmp_path / "s3", cfg(synthetic=False), allow_cold_start=True)
    assert (r3.exit_code, r3.reason) == (X.PREFLIGHT_BLOCKED, "WORKSPACE_SYNTHETIC")
    assert not (tmp_path / "s3" / "current.json").exists()


def test_nvd_recover_also_requires_a_valid_workspace(tmp_path):
    ws = make_mini_repo(tmp_path / "ws")
    (ws / "scripts" / "dedup_state.py").write_text("# tampered\n")
    r = ingest.run_nvd_recover(tmp_path / "s", cfg(), workspace=ws)
    assert r.reason == "WORKSPACE_TAMPERED"
    from portable_pipeline.fence import Fence
    lease = Fence(tmp_path / "s").acquire()          # the lock must have been released on the early return
    lease.release()


# --- whole-tree (publisher full-checkout layout) ----------------------------------------------------------------------------------------


def test_whole_tree_export_has_the_full_checkout_layout_and_seals_every_file(tiny, tmp_path):
    (tiny / "VERSION").write_text("v1\n")
    git(tiny, "add", "-A")
    git(tiny, "commit", "-q", "-m", "version")
    info = W.prepare(tiny, "HEAD", tmp_path / "ws", whole_tree=True)
    ws = tmp_path / "ws"
    assert (ws / "VERSION").read_text() == "v1\n" and (ws / "reports" / "huge.txt").exists() and (ws / "scripts" / "a.py").exists()
    assert info["commit"] == git(tiny, "rev-parse", "HEAD") and info["subtrees"] == {} and info["paths"] == ["."]
    assert W.verify(ws)["ok"]
    seal = json.loads((ws / W.SEAL_NAME).read_text())
    assert seal["whole_tree"] is True and seal["exclude"] == []


def test_whole_tree_exclude_leaves_the_path_out_of_both_the_export_and_the_seal(tiny, tmp_path):
    W.prepare(tiny, "HEAD", tmp_path / "ws", whole_tree=True, exclude=("reports",))
    ws = tmp_path / "ws"
    assert (ws / "scripts" / "a.py").exists() and not (ws / "reports").exists()
    assert W.verify(ws)["ok"]
    assert json.loads((ws / W.SEAL_NAME).read_text())["exclude"] == ["reports"]


def test_whole_tree_seal_detects_tampering_anywhere_including_new_top_level_files(tiny, tmp_path):
    W.prepare(tiny, "HEAD", tmp_path / "ws", whole_tree=True, exclude=("reports",))
    ws = tmp_path / "ws"
    (ws / "scripts" / "a.py").write_text("print('evil')\n")
    (ws / "VERSION").write_text("injected\n")
    (ws / "data").mkdir()
    (ws / "data" / "state.json").write_text("{}")
    res = W.verify(ws)
    assert res["reason"] == "WORKSPACE_TAMPERED"
    assert {"modified: scripts/a.py", "unexpected: VERSION", "unexpected: data/state.json"} <= set(res["differences"])


def test_exclude_requires_whole_tree_and_bad_excludes_are_refused(tiny, tmp_path):
    with pytest.raises(W.WorkspaceError):
        W.prepare(tiny, "HEAD", tmp_path / "ws1", paths=("scripts",), exclude=("reports",))
    for bad in ("../etc", "/abs", "a b", "-flag", "scripts;rm"):
        with pytest.raises(W.WorkspaceError):
            W.prepare(tiny, "HEAD", tmp_path / "ws2", whole_tree=True, exclude=(bad,))
    assert not (tmp_path / "ws1").exists() and not (tmp_path / "ws2").exists()


def test_cli_whole_tree_flags_and_their_conflicts(tiny, tmp_path, capsys):
    from portable_pipeline import cli
    base = ["prepare-workspace", "--repo", str(tiny), "--commit", "HEAD"]
    assert cli.main(base + ["--dest", str(tmp_path / "a"), "--whole-tree", "--exclude", "reports"]) == X.OK
    assert W.verify(tmp_path / "a")["ok"] and not (tmp_path / "a" / "reports").exists()
    assert cli.main(base + ["--dest", str(tmp_path / "b"), "--whole-tree", "--path", "scripts"]) == X.USAGE
    assert cli.main(base + ["--dest", str(tmp_path / "c"), "--exclude", "reports"]) == X.USAGE
    assert not (tmp_path / "b").exists() and not (tmp_path / "c").exists()
