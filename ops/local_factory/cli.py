"""CDB local factory CLI.

  tick --lane fast|cycle [--dry-run]   one scheduling pass (what the Windows tasks run)
  run JOB                              run one job now (respects STOP, locks, authority)
  status                               JSON overview (what is due, parked, blocked, last health)
  reset JOB                            clear a parked/failed job (explicit operator action)
  validate                             check the registry only
  selftest [--network]                 environment checks; no side effects on production
  proc-inventory [--input RAW.json]    READ-ONLY PowerShell process + CDB-APEX task inventory (orphan evidence, cadence, overlap findings); kills nothing

Exit codes: 0 ok, 1 internal error, 2 invalid registry/arguments, 3 selftest failed. A JOB failing is state,
never a tick failure (the Task Scheduler result reflects the scheduler's own health) -- unless the opt-in
`tick --strict-exit` is given: then 20 = a job this tick ran FAILED/TIMED OUT, 21 = a job this tick ran is in HOLD
(21 wins), so the Task Scheduler's "Last Run Result" no longer hides a failed or held production cycle.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from pathlib import Path

if __package__ in (None, ""):  # run as a script under `python -I`: add the package parent explicitly (trusted code)
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    __package__ = "local_factory"

from local_factory.version import VERSION  # noqa: E402
from local_factory.engine import Engine, Services  # noqa: E402
from local_factory.lifecycle import LOCKED, TickGuard, read_receipt, summarize_jobs  # noqa: E402
from local_factory.locking import FileLock  # noqa: E402
from local_factory.registry import RegistryError, load_registry  # noqa: E402
from local_factory.store import Store  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
STRICT_FAILED, STRICT_HOLD = 20, 21   # `tick --strict-exit` (opt-in); the default tick exit stays 0


def default_data_dir() -> Path:
    env = os.environ.get("CDB_FACTORY_DATA")
    if env:
        return Path(env)
    if os.name == "nt":
        return Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) / "CDB-FACTORY"
    return Path.home() / ".cdb-factory"


def build(args):
    repo = Path(args.repo).resolve()
    data = Path(args.data) if args.data else default_data_dir()
    ctx = {"REPO": str(repo), "PYTHON": args.python or sys.executable, "DATA": str(data)}
    registry = load_registry(Path(args.registry) if args.registry else repo / "config" / "factory" / "jobs.json", ctx)
    return repo, data, registry


def selftest(args) -> int:
    checks = []

    def check(name, fn):
        try:
            detail = fn()
            checks.append((name, True, detail or ""))
        except Exception as exc:  # noqa: BLE001 - selftest reports every failure
            checks.append((name, False, f"{type(exc).__name__}: {exc}"))

    repo = Path(args.repo).resolve()
    data = Path(args.data) if args.data else default_data_dir()
    check("python >= 3.10", lambda: (sys.version_info >= (3, 10)) or (_ for _ in ()).throw(RuntimeError(sys.version)))
    check("data dir writable", lambda: (data.mkdir(parents=True, exist_ok=True), tempfile.NamedTemporaryFile(dir=data).close(), str(data))[2])

    def reg():
        _, _, r = build(args)
        return f"{len(r.jobs)} jobs, {sum(1 for j in r.jobs if j.enabled)} enabled"
    check("registry valid", reg)

    def db():
        s = Store(data / "state.sqlite3")
        res = s.integrity_check()
        s.close()
        if res != "ok":
            raise RuntimeError(res)
        return "integrity ok"
    check("state database", db)

    def lock():
        a, b = FileLock(data / "locks" / "selftest.lock"), FileLock(data / "locks" / "selftest.lock")
        assert a.try_acquire() and not b.try_acquire(), "file locking does not exclude"
        a.release()
        return "exclusive locking ok"
    check("file locking", lock)
    check("freshness contract readable", lambda: str(json.loads((repo / "config" / "public_freshness_contract.json").read_text(encoding="utf-8"))["max_public_manifest_age_hours"]) + " h")
    if os.name == "nt":
        import shutil
        check("PowerShell available", lambda: shutil.which("pwsh") or shutil.which("powershell") or (_ for _ in ()).throw(RuntimeError("not found")))
        from local_factory import procs
        check("Job Object containment (real processes)", procs.jobobject_probe)
        from local_factory import winsched
        check("PowerShell calls are bounded (hung call and its child are killed)", winsched.bounded_probe)
    if args.network:
        from local_factory import health
        from datetime import datetime, timezone
        _, _, r = build(args)
        check("production health reachable", lambda: str(health.probe(r.settings["health_url"], datetime.now(timezone.utc)).__dict__))
    ok = all(c[1] for c in checks)
    for name, passed, detail in checks:
        print(f"{'PASS' if passed else 'FAIL'}  {name}  {detail}")
    print("SELFTEST_PASS" if ok else "SELFTEST_FAIL")
    return 0 if ok else 3


def collect_raw_inventory(timeout_s: float = 90.0) -> dict:
    """Run the read-only collector under the bounded runner (no shell, tree-kill on timeout, Job Object on Windows)."""
    import shutil
    from local_factory import procs, proclife
    exe = shutil.which("pwsh") or shutil.which("powershell")
    if not exe:
        raise RuntimeError("PowerShell not found; collect on the Windows host and pass --input")
    script = Path(__file__).resolve().parent / "windows" / "Get-CdbProcessInventory.ps1"
    r = procs.run_argv([exe, "-NoLogo", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)], timeout_s,
                       tail_bytes=32 * 1024 * 1024)
    if r.timed_out:
        raise RuntimeError(f"the collector exceeded {int(timeout_s)}s and its process tree was terminated")
    if r.exit_code != 0:
        raise RuntimeError(f"the collector exited {r.exit_code}: {(r.tail or '').strip()[-300:]}")
    return proclife.parse_collector_output(r.tail)


def proc_inventory(args) -> int:
    """Exit 0 = inventory produced (a verdict is for the owner), 2 = no usable snapshot. Never signals a process."""
    from local_factory import proclife
    try:
        if args.input:
            raw = proclife.parse_collector_output(Path(args.input).read_text(encoding="utf-8-sig"))
        else:
            raw = collect_raw_inventory()
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"INVENTORY_UNAVAILABLE: {exc}", file=sys.stderr)
        return 2
    doc = proclife.classify(raw, min_orphan_age_s=max(1, args.min_orphan_age_minutes) * 60)
    text = json.dumps(doc, indent=1, sort_keys=True)
    if args.out:
        Path(args.out).write_text(text + "\n", encoding="utf-8", newline="\n")
    print(text)
    return 0


def strict_exit_for(report, strict: bool):
    """(exit code, name) for a finished tick. Default ticks always exit 0: a failing JOB is state, not a tick failure."""
    if strict:
        statuses = {(j.get("result") or {}).get("status") for j in report.get("jobs", [])}
        if "HOLD" in statuses:
            return STRICT_HOLD, "STRICT_HOLD"
        if statuses & {"FAILED", "TIMEOUT"}:
            return STRICT_FAILED, "STRICT_FAILED"
    return 0, "OK"


def run_tick(engine, data: Path, lane: str, dry_run: bool, strict: bool) -> int:
    """One scheduling pass under a lane-level single-writer lock, with a structured RUNNING -> FINISHED receipt (see lifecycle.py)."""
    if dry_run:                                       # executes nothing: no lock, no receipt
        print(json.dumps(engine.tick(lane), default=str))
        return 0
    with TickGuard(data, lane, strict_exit=strict) as guard:
        if guard.locked:
            engine.journal("tick_overlap_skipped", {"lane": lane})
            print(json.dumps({"lane": lane, "skipped": LOCKED, "reason": "another tick of this lane is running", "jobs": []}))
            return 0
        if guard.previous_unfinished:
            engine.journal("tick_previous_unfinished", {"lane": lane, **guard.previous_unfinished})
        report = engine.tick(lane)
        code, name = strict_exit_for(report, strict)
        guard.finish(code, name, summarize_jobs(report))          # the receipt is on disk before the report is printed
        print(json.dumps(report, default=str))
        return code


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="local_factory", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--repo", default=str(REPO_ROOT))
    p.add_argument("--data", default="")
    p.add_argument("--registry", default="")
    p.add_argument("--python", default="")
    p.add_argument("--version", action="version", version=VERSION)
    sub = p.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("tick")
    t.add_argument("--lane", choices=("fast", "cycle"), required=True)
    t.add_argument("--dry-run", action="store_true")
    t.add_argument("--strict-exit", action="store_true",
                   help="exit 20 when a job run by this tick failed/timed out, 21 when one is in HOLD (default: always 0)")
    r = sub.add_parser("run")
    r.add_argument("job")
    sub.add_parser("status")
    z = sub.add_parser("reset")
    z.add_argument("job")
    sub.add_parser("validate")
    s = sub.add_parser("selftest")
    s.add_argument("--network", action="store_true")
    pi = sub.add_parser("proc-inventory", help="read-only: classify PowerShell processes and CDB-APEX task policies; never terminates anything")
    pi.add_argument("--input", default="", help="a raw snapshot from windows/Get-CdbProcessInventory.ps1 (default: collect it now; Windows only)")
    pi.add_argument("--out", default="", help="also write the classified JSON here")
    pi.add_argument("--min-orphan-age-minutes", type=int, default=60)
    args = p.parse_args(argv)
    if args.cmd == "selftest":
        return selftest(args)
    if args.cmd == "proc-inventory":
        return proc_inventory(args)
    try:
        repo, data, registry = build(args)
    except RegistryError as exc:
        print(f"REGISTRY_INVALID: {exc}", file=sys.stderr)
        return 2
    if args.cmd == "validate":
        print(json.dumps({"ok": True, "jobs": [j.id for j in registry.jobs], "enabled": [j.id for j in registry.jobs if j.enabled]}))
        return 0
    store = Store(data / "state.sqlite3")
    try:
        engine = Engine(registry, store, data, repo, Services(), dry_run=getattr(args, "dry_run", False))
        if args.cmd == "tick":
            return run_tick(engine, data, args.lane, args.dry_run, args.strict_exit)
        elif args.cmd == "run":
            try:
                res = engine.run_job(args.job, "manual")
            except RegistryError as exc:
                print(f"UNKNOWN_JOB: {exc}", file=sys.stderr)
                return 2
            print(json.dumps({"job": res.job_id, "status": res.status, "reason": res.reason,
                              "steps": [{"id": x["id"], "outcome": x["outcome"], "detail": x["detail"]} for x in res.steps]}))
        elif args.cmd == "status":
            doc = engine.status()
            doc["tick_receipts"] = {lane: read_receipt(data, lane) for lane in ("fast", "cycle")}
            print(json.dumps(doc, default=str, indent=2))
        elif args.cmd == "reset":
            try:
                engine.reset(args.job)
            except RegistryError as exc:
                print(f"UNKNOWN_JOB: {exc}", file=sys.stderr)
                return 2
            print(json.dumps({"reset": args.job}))
        return 0
    except Exception as exc:  # noqa: BLE001 - the tick must report, not crash silently
        print(f"FACTORY_ERROR: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()


if __name__ == "__main__":
    raise SystemExit(main())
