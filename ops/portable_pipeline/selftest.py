"""Offline self-test a host runs before trusting the pipeline (``python -m portable_pipeline selftest``).

Runs the real ingest/NVD code on deterministic, clearly synthetic fixtures inside a private temp directory: it never reads or
writes the host's state directory, never touches the network and never produces anything publishable.
"""
from __future__ import annotations

import json
import shutil
import tempfile
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable, Dict, List

from . import exitcodes as X
from . import fixtures as F
from . import ingest
from .config import Config
from .fence import Fence
from .nvd_recovery import load_ingestor
from .state import StateStore
from .util import sha256_file


def run(source_repo: Path) -> Dict[str, Any]:
    checks: List[Dict[str, Any]] = []

    def check(name: str, fn: Callable[[], Any]) -> None:
        try:
            ok, detail = fn()
        except Exception as exc:  # noqa: BLE001 - a failing self-test must report, not crash
            ok, detail = False, f"{type(exc).__name__}: {exc}"
        checks.append({"check": name, "ok": bool(ok), "detail": detail})

    tmp = Path(tempfile.mkdtemp(prefix="cdb-selftest-"))
    try:
        ws = F.make_mini_repo(tmp / "ws", source_repo)
        sd = tmp / "state"
        cfg = Config.build({"ingest": {"allow_synthetic_workspace": True}, "collect": {"nvd_enabled": True, "sources": ["a", "b", "c", "d"], "min_healthy_sources": 3, "epss_enrichment": False,
                                        "per_source_timeout_s": 10, "nvd": {"window_hours": 6, "request_interval_s": 0, "keyed_request_interval_s": 0,
                                                                         "retry_backoff_base_s": 0, "retry_backoff_cap_s": 0}}})
        ft = F.FakeTime()
        ing = load_ingestor(ws)
        srv = F.FakeNvd(F.hourly_cves(F.NOW - timedelta(hours=26), F.NOW - timedelta(minutes=10), per_hour=4))

        def collectors(tag: str):
            doms = [f"{tag}-site{i}.example" for i in range(12)]
            return {s: (lambda fs, i=i, s=s: [ing._normalize_item(source_key=f"{tag}{s}", title=f"{tag}{s} {d} {k}", source_url=f"https://{d}/{k}",
                                                                   published_at=(F.NOW - timedelta(hours=1, minutes=k)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                                                                   severity="HIGH", threat_type="Advisory")
                                              for d in doms[i * 3:i * 3 + 3] for k in range(2)]) for i, s in enumerate("abcd")}

        def call(**kw):
            return ingest.run_ingest(ws, sd, cfg, clock=ft.clock, sleep=ft.sleep, monotonic=ft.mono, ingestor=load_ingestor(ws), transport=srv,
                                     collectors=collectors("s1"), allow_cold_start=True, adopt_since=F.NOW - timedelta(hours=26), **kw)
        first = {}

        def c1():
            first["r"] = call()
            r = first["r"]
            return r.exit_code == X.OK and r.status == "COMMITTED", f"exit={r.exit_code} reason={r.reason}"
        check("cold ingest commits one state generation (26 h NVD backlog converges, diversity-shaped)", c1)
        check("evidence hash matches the file", lambda: (sha256_file(Path(first["r"].evidence_path)) == first["r"].evidence_sha256, first["r"].evidence_path and "ok"))
        check("result states published=false", lambda: (first["r"].as_dict()["published"] is False, "published=false"))
        check("same slot again is refused as a duplicate", lambda: ((lambda r: (r.exit_code == X.LOCKED and r.reason == "SLOT_ALREADY_COMMITTED", r.reason))(call())))
        check("lock held elsewhere is reported as LOCKED", lambda: (lambda lease: (lambda r: (lease.release() or True) and (r.exit_code == X.LOCKED, r.reason))(call()))(Fence(sd).acquire(owner="selftest")))
        check("state generation pointer is intact", lambda: (bool(StateStore(sd / "state").pointer.get("generation")), StateStore(sd / "state").pointer.get("generation")))
        check("nvd catch-up on converged state is idempotent", lambda: (lambda r: (r.exit_code == X.OK and r.reason == "CONVERGED", r.reason))(
            ingest.run_nvd_recover(sd, cfg, workspace=ws, clock=ft.clock, sleep=ft.sleep, monotonic=ft.mono, transport=srv, ingestor=ing)))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    ok = all(c["ok"] for c in checks)
    return {"schema": "cdb_selftest/1", "ok": ok, "synthetic": True, "publishable": False, "checks": checks}
