"""Deterministic offline fixtures shared by the test-suite AND ``selftest`` (so the self-test a host runs on Windows exercises
exactly the code the repository tests exercise): a minimal workspace, a fake NVD API v2 server and a controllable clock."""
from __future__ import annotations

import json
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Dict, List, Optional
from urllib.parse import parse_qs, urlparse

from .nvd_recovery import Response

NOW = datetime(2026, 12, 7, 6, 0, 0, tzinfo=timezone.utc)   # 11:30 IST: inside the 12:00 IST lead window
MINI_FILES = ("true_intel_ingestor", "canonical_timestamp", "normalize_text", "cdb_safe_http", "dedup_state", "source_diversity_enforcer")


def make_mini_repo(root: Path, source_repo: Path) -> Path:
    """A minimal workspace holding only the ingestion scripts copied from ``source_repo`` (never from a stub)."""
    (root / "scripts").mkdir(parents=True, exist_ok=True)
    for name in MINI_FILES:
        shutil.copy2(Path(source_repo) / "scripts" / f"{name}.py", root / "scripts" / f"{name}.py")
    (root / "data" / "cache").mkdir(parents=True, exist_ok=True)
    (root / "data" / "stix").mkdir(parents=True, exist_ok=True)
    from . import workspace
    workspace.seal(root, commit=workspace.SYNTHETIC_COMMIT, tree=workspace.SYNTHETIC_COMMIT, paths=("scripts",), synthetic=True)
    return root


class FakeTime:
    """Deterministic clock: sleeping advances both wall time and the monotonic counter, never really waits."""

    def __init__(self, now: datetime = NOW):
        self.now, self.t, self.sleeps = now, 0.0, []

    def clock(self) -> datetime:
        return self.now

    def mono(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.sleeps.append(s)
        self.t += s
        self.now += timedelta(seconds=s)


def cve_record(n: int, published: datetime, severity: str = "HIGH") -> Dict:
    return {"cve": {"id": f"CVE-2026-{n:05d}", "published": published.strftime("%Y-%m-%dT%H:%M:%S.000"),
                    "descriptions": [{"lang": "en", "value": f"fixture vulnerability {n}"}],
                    "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": severity}}]}}}


def hourly_cves(start: datetime, end: datetime, per_hour: int = 3, first_id: int = 1000) -> List[Dict]:
    out, n, t = [], first_id, start
    while t < end:
        for k in range(per_hour):
            out.append(cve_record(n, t + timedelta(minutes=k * 7 + 1)))
            n += 1
        t += timedelta(hours=1)
    return out


class FakeNvd:
    """Serves ``records`` honouring pubStartDate/pubEndDate/resultsPerPage/startIndex like NVD API v2."""

    def __init__(self, records: List[Dict]):
        self.records = records
        self.calls: List[Dict] = []
        self.inject: Optional[Callable[[Dict, int], Optional[Response]]] = None   # may return a Response or raise TransportError
        self.always_include: List[Dict] = []     # records returned for EVERY window: models a provider that ignores the date filter

    def __call__(self, url: str, headers: Dict[str, str], timeout: float) -> Response:
        q = {k: v[0] for k, v in parse_qs(urlparse(url).query).items()}
        self.calls.append({**q, "headers": dict(headers)})
        if self.inject:
            r = self.inject(q, len(self.calls))
            if r is not None:
                return r
        fmt = "%Y-%m-%dT%H:%M:%S.%f"
        lo, hi = (datetime.strptime(q[k], fmt).replace(tzinfo=timezone.utc) for k in ("pubStartDate", "pubEndDate"))
        inwin = [r for r in self.records
                 if lo <= datetime.strptime(r["cve"]["published"], fmt).replace(tzinfo=timezone.utc) <= hi]
        inwin = inwin + self.always_include
        size, off = int(q["resultsPerPage"]), int(q["startIndex"])
        return Response(200, json.dumps({"totalResults": len(inwin), "vulnerabilities": inwin[off:off + size]}).encode())

    def windows_requested(self):
        return sorted({(c["pubStartDate"], c["pubEndDate"]) for c in self.calls})
