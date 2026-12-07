#!/usr/bin/env python3
"""Launcher for hosts that run a script path (Local Factory command steps, Task Scheduler, PowerShell) rather than ``-m``.

The factory runs argv with ``cwd=<repo>`` and an environment allowlist that drops ``PYTHONPATH``; ``python -m portable_pipeline``
would therefore not resolve. ``python ops/portable_pipeline/launch.py <command> ...`` does, and replaces ``sys.path[0]`` (this
directory, whose module names ``config``/``state``/``util``... could shadow third-party packages) with ``ops/``.
"""
import pathlib
import sys

sys.path[0] = str(pathlib.Path(__file__).resolve().parent.parent)

from portable_pipeline.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
