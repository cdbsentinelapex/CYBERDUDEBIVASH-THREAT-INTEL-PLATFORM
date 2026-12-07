"""Load repository scripts from a sealed workspace without letting another checkout's helpers leak in.

Several scripts import their siblings by bare name (``dedup_state``, ``tlp_policy``, ``canonical_timestamp`` ...), some lazily at call
time, and every one of them derives its data/config paths from its own ``__file__``. A helper module cached in ``sys.modules`` from a
different checkout would silently read and write THAT checkout's files. ``evict_foreign_helpers`` drops any cached sibling that did
not come from this workspace's ``scripts/`` directory.

Contract: one active workspace per process (the pipeline runs each workspace in its own process).
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType


def evict_foreign_helpers(scripts_dir: Path) -> None:
    root = Path(scripts_dir).resolve()
    for stem in {p.stem for p in root.glob("*.py")}:
        mod = sys.modules.get(stem)
        origin = getattr(mod, "__file__", None)
        if mod is not None and origin and Path(origin).resolve().parent != root:
            del sys.modules[stem]


def load_script(repo_root: Path, stem: str, alias: str) -> ModuleType:
    """Import ``<repo_root>/scripts/<stem>.py`` under the private module name ``alias``."""
    path = Path(repo_root) / "scripts" / f"{stem}.py"
    spec = importlib.util.spec_from_file_location(alias, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {path}")
    evict_foreign_helpers(path.parent)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
