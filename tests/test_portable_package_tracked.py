"""Guard: no source file of the portable pipeline / independent CI packages (or their tests) may be swallowed by a broad .gitignore rule.

The first portable-pipeline commit shipped without ``verify.py``, ``__init__.py`` and ``__main__.py`` because ``verify*.py`` and ``_*.py`` match them, while the
committed ``cli.py`` imports ``verify``: a clean checkout could not run ``verify-published``. Ignore rules do not affect already-tracked files, so this checks the
rules themselves (``--no-index``) and that every module the CLI imports relatively exists.
"""
from __future__ import annotations

import re
import shutil
import subprocess

import pytest

from tests.pp_support import REPO

PACKAGES = ("ops/portable_pipeline", "ops/independent_ci")


def sources():
    out = []
    for d in PACKAGES:
        out += sorted(p for p in (REPO / d).rglob("*.py") if "__pycache__" not in p.parts)
    out += sorted((REPO / "tests").glob("test_portable_*.py")) + [REPO / "tests" / "pp_support.py"]
    return [p.relative_to(REPO).as_posix() for p in out if p.is_file()]


@pytest.mark.skipif(shutil.which("git") is None or not (REPO / ".git").exists(), reason="needs a git work tree")
def test_no_package_or_test_source_is_matched_by_an_ignore_rule():
    files = sources()
    assert {"ops/portable_pipeline/verify.py", "ops/portable_pipeline/__init__.py", "ops/portable_pipeline/__main__.py", "ops/independent_ci/__init__.py"} <= set(files)
    p = subprocess.run(["git", "check-ignore", "--no-index", "--stdin"], input="\n".join(files), capture_output=True, text=True, cwd=str(REPO))
    assert p.returncode == 1 and p.stdout.strip() == "", f"ignored sources would be dropped from a commit: {p.stdout.split()}"


def test_every_relative_import_of_the_package_resolves_to_a_source_file():
    pkg = REPO / "ops" / "portable_pipeline"
    missing = []
    for f in sorted(pkg.glob("*.py")):
        for m in re.finditer(r"^\s*from \. import ([A-Za-z_][A-Za-z0-9_, ]*(?: as [A-Za-z_][A-Za-z0-9_]*)?(?:, *[A-Za-z_][A-Za-z0-9_]*(?: as [A-Za-z_][A-Za-z0-9_]*)?)*)|^\s*from \.([A-Za-z_][A-Za-z0-9_]*) import", f.read_text(encoding="utf-8"), re.M):
            names = [n.strip().split(" as ")[0].strip() for n in (m.group(1) or "").split(",") if n.strip()] or [m.group(2)]
            missing += [f"{f.name} -> {n}" for n in names if not n.startswith("__")                      # dunder names are attributes of __init__ (e.g. __version__)
                        and not (pkg / f"{n}.py").is_file() and not (pkg / n / "__init__.py").is_file()]
    assert missing == []
