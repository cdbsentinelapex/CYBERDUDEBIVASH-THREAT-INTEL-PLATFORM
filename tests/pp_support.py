"""Shared offline fixtures for the portable pipeline tests (implementation lives in ``portable_pipeline.fixtures``)."""
from __future__ import annotations

import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
if str(REPO / "ops") not in sys.path:
    sys.path.insert(0, str(REPO / "ops"))

from portable_pipeline import fixtures as _fx  # noqa: E402
from portable_pipeline.fixtures import FakeNvd, FakeTime, NOW, cve_record, hourly_cves  # noqa: E402,F401
from portable_pipeline.nvd_recovery import Response, TransportError  # noqa: E402,F401


def make_mini_repo(root: Path) -> Path:
    return _fx.make_mini_repo(root, REPO)
