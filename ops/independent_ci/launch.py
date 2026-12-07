#!/usr/bin/env python3
"""Launcher: ``python3 ops/independent_ci/launch.py <command> ...`` (no PYTHONPATH needed; see ops/portable_pipeline/launch.py)."""
import pathlib
import sys

sys.path[0] = str(pathlib.Path(__file__).resolve().parent.parent)

from independent_ci.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
