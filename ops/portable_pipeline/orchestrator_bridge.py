#!/usr/bin/env python3
"""Run one named post-collection stage of the production orchestrator, unchanged.

WHY THIS EXISTS
    `portable_pipeline ingest` covers orchestrator stages 1-4 (collect, normalize,
    dedup, enrich).  `scripts/run_pipeline.py` has further stages that turn the
    fresh manifest into the customer-visible artifacts the later workflow steps
    read: root `feed.json` / `api/feed.json` (Stage 3.9) and the HTML reports
    (Stage 3.6).  The stage plan marks the orchestrator step PORTED, so without
    this bridge those stages never run and every step that reads their output
    fails (or, worse, reads stale committed files).

    This module is a *caller*, not a re-implementation: it imports the
    orchestrator file from the sealed workspace and invokes the stage function by
    name.  Whatever the orchestrator does -- including its own fail-closed
    `sys.exit(1)` -- is what the portable flow does.

SAFETY
    * Only functions on ALLOWED may be invoked (default deny).  Adding a stage
      is a reviewed code change, not a configuration toggle.
    * The token-signing secret is never handed to the stage.  `agent/config.py`
      calls sys.exit(1) at import unless CDB_JWT_SECRET is set, and the feed
      sync imports it only to read MANIFEST_MAX_ENTRIES (inside `except
      Exception`, which does not catch SystemExit).  The bridge therefore
      serves `agent.config` from a stub that carries only the literal constants
      read as DATA from the workspace's own file (same approach as
      collect.read_rss_feeds), and fails closed if one is not a plain literal.
    * It never imports from outside the current workspace root and never
      executes `main()`.
    * It performs no network, credential or publication action itself.  The
      stages it calls write only inside the workspace copy; publication stays
      with the protected authority.
    * Any failure (unknown name, missing file, exception) exits non-zero.

USAGE (the stage engine runs it from the workspace root)
    python3 ops/portable_pipeline/orchestrator_bridge.py stage_sync_root_feed_json
"""
from __future__ import annotations

import ast
import contextlib
import importlib.util
import os
import sys
import traceback
import types
from pathlib import Path
from typing import Dict, Iterator, Sequence

# Orchestrator stage functions the bridge may call, in the order main() runs them.
ALLOWED = (
    "stage_sync_root_feed_json",  # Stage 3.9 -- feed.json / api/feed.json from the manifest
    "stage_html_reports",         # Stage 3.6 -- customer HTML reports
)

# Constants the stages read from `agent.config`, served as data (see SAFETY above).
AGENT_CONFIG_REL = "agent/config.py"
CONFIG_LITERALS = ("MANIFEST_MAX_ENTRIES",)

EXIT_USAGE = 2
EXIT_UNAVAILABLE = 3
EXIT_STAGE_ERROR = 1


def read_config_literals(root: Path, names: Sequence[str] = CONFIG_LITERALS) -> Dict[str, int]:
    """Positive integer literals ``names`` from ``<root>/agent/config.py``, read WITHOUT executing it. Raises ValueError otherwise."""
    path = Path(root) / AGENT_CONFIG_REL
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError, UnicodeDecodeError) as exc:
        raise ValueError(f"{AGENT_CONFIG_REL} unreadable: {type(exc).__name__}") from None
    found: Dict[str, int] = {}
    for node in tree.body:
        if not isinstance(node, ast.Assign):
            continue
        for target in node.targets:
            if isinstance(target, ast.Name) and target.id in names:
                try:
                    value = ast.literal_eval(node.value)
                except (ValueError, SyntaxError):
                    raise ValueError(f"{target.id} is not a literal") from None
                if isinstance(value, bool) or not isinstance(value, int) or value < 1:
                    raise ValueError(f"{target.id} must be a positive integer literal")
                found[target.id] = value
    missing = [n for n in names if n not in found]
    if missing:
        raise ValueError(f"{AGENT_CONFIG_REL} does not define {', '.join(missing)}")
    return found


@contextlib.contextmanager
def agent_config_stub(literals: Dict[str, int]) -> Iterator[None]:
    """For the duration of the stage, ``import agent.config`` resolves to a module that carries only the data literals."""
    stub = types.ModuleType("agent.config")
    for name, value in literals.items():
        setattr(stub, name, value)
    prior = sys.modules.get("agent.config")
    sys.modules["agent.config"] = stub
    try:
        yield
    finally:
        if sys.modules.get("agent.config") is stub:
            if prior is None:
                del sys.modules["agent.config"]
            else:
                sys.modules["agent.config"] = prior


def load_orchestrator(root: Path):
    """Import `<root>/scripts/run_pipeline.py` as module `run_pipeline`."""
    script = root / "scripts" / "run_pipeline.py"
    if not script.is_file():
        raise FileNotFoundError(f"orchestrator not found: {script}")
    scripts_dir = str(script.parent)
    if scripts_dir not in sys.path:
        sys.path.insert(0, scripts_dir)
    spec = importlib.util.spec_from_file_location("run_pipeline", script)
    if spec is None or spec.loader is None:
        raise ImportError(f"cannot load {script}")
    module = importlib.util.module_from_spec(spec)
    sys.modules["run_pipeline"] = module
    spec.loader.exec_module(module)
    return module


def run(name: str, root: Path) -> int:
    if name not in ALLOWED:
        sys.stderr.write(f"[bridge] refused: {name!r} is not an allowed stage (allowed: {', '.join(ALLOWED)})\n")
        return EXIT_USAGE
    root = root.resolve()
    os.chdir(root)  # the orchestrator's relative paths assume the repo root
    try:
        module = load_orchestrator(root)
    except Exception as exc:  # noqa: BLE001 - report and fail closed
        sys.stderr.write(f"[bridge] cannot load orchestrator: {exc}\n")
        return EXIT_UNAVAILABLE
    fn = getattr(module, name, None)
    if not callable(fn):
        sys.stderr.write(f"[bridge] orchestrator has no callable {name}\n")
        return EXIT_UNAVAILABLE
    try:
        literals = read_config_literals(root)           # before the stage runs, so a stage's own ValueError is never mistaken for this
    except ValueError as exc:
        sys.stderr.write(f"[bridge] cannot serve agent.config as data: {exc}\n")
        return EXIT_UNAVAILABLE
    sys.stdout.write(f"[bridge] running orchestrator {name} in {root}\n")
    sys.stdout.flush()
    try:
        with agent_config_stub(literals):
            fn()
    except SystemExit as exc:
        code = exc.code
        if code in (None, 0):
            sys.stdout.write(f"[bridge] {name} finished\n")
            return 0
        sys.stderr.write(f"[bridge] {name} exited {code!r}\n")
        return code if isinstance(code, int) and code != 0 else EXIT_STAGE_ERROR
    except Exception:  # noqa: BLE001 - a stage crash must fail the step
        traceback.print_exc()
        sys.stderr.write(f"[bridge] {name} raised\n")
        return EXIT_STAGE_ERROR
    sys.stdout.write(f"[bridge] {name} finished\n")
    return 0


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        sys.stderr.write("usage: orchestrator_bridge.py <stage_function>\n")
        return EXIT_USAGE
    return run(argv[1], Path.cwd())


if __name__ == "__main__":
    sys.exit(main(sys.argv))
