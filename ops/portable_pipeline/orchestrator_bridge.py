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

import importlib.util
import os
import sys
import traceback
from pathlib import Path

# Orchestrator stage functions the bridge may call, in the order main() runs them.
ALLOWED = (
    "stage_sync_root_feed_json",  # Stage 3.9 -- feed.json / api/feed.json from the manifest
    "stage_html_reports",         # Stage 3.6 -- customer HTML reports
)

EXIT_USAGE = 2
EXIT_UNAVAILABLE = 3
EXIT_STAGE_ERROR = 1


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
    sys.stdout.write(f"[bridge] running orchestrator {name} in {root}\n")
    sys.stdout.flush()
    try:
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
