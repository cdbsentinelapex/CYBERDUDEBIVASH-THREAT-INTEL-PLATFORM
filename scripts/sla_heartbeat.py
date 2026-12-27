#!/usr/bin/env python3
"""
scripts/sla_heartbeat.py
CYBERDUDEBIVASH(R) SENTINEL APEX -- external uptime heartbeat for /api/sla/*
=========================================================================
/api/sla/status, /api/sla/report and /api/sla/certificate compute uptime from
heartbeats sent to POST /api/sla/ping. Until 2026-09-26 nothing sent any, so
every one of them reported insufficient_data.

This prober runs outside the Worker (.github/workflows/sla-heartbeat.yml,
every 10 minutes), so it can observe the Worker being down:

  1. GET <target>/api/health. Up = HTTP 200 with a JSON body. One retry after
     a short pause, so a single dropped connection on the runner is not
     recorded as an outage.
  2. Append the result (observed_at, probe_id, latency) to a pending buffer.
  3. POST every pending result to /api/sla/ping in batches. Results that
     could not be delivered (typically: the Worker was the thing that was
     down) stay in the buffer and are replayed on the next run with their
     original observed_at; probe_id makes a replay idempotent.

Exit codes: 0 up, 1 down (the workflow run goes red, which notifies the
owner), 2 misconfigured (WORKER_ADMIN_SECRET missing or rejected).

A 403 from POST /api/sla/ping is classified instead of reported as one lump
(see classify_ping_forbidden): the Worker's own denial carries a stable `code`
(ADMIN_SECRET_HEADER_MISSING / _HEADER_WRONG / _REJECTED), an older Worker's
bare denial is ADMIN_SECRET_REJECTED_LEGACY_WORKER, and a 403 that did not come
from the Worker at all (Cloudflare WAF / Bot Fight / Access) is
EDGE_FORBIDDEN_NOT_WORKER. Still exit 2. The secret is never printed.

Env:
  WORKER_ADMIN_SECRET   required; sent as X-Admin-Secret (same secret the
                        Worker's other admin routes use)
  SLA_TARGET            default https://intel.cyberdudebivash.com
  SLA_PENDING_FILE      default .sla-heartbeat/pending.json
  SLA_REGION            where the prober runs, default github-actions
  GITHUB_RUN_ID         used in probe_id when present

(c) 2026 CyberDudeBivash Pvt. Ltd. All Rights Reserved.
"""
from __future__ import annotations

import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
try:  # run as `python scripts/<name>.py`
    from cdb_safe_http import safe_urlopen
except ImportError:  # imported as `scripts.<name>`
    from scripts.cdb_safe_http import safe_urlopen

DEFAULT_TARGET = "https://intel.cyberdudebivash.com"
DEFAULT_PENDING = ".sla-heartbeat/pending.json"
PROBE_TIMEOUT_S = 15
RETRY_PAUSE_S = 10
BATCH = 500             # the Worker's per-request cap (SLA_MAX_BATCH)
PENDING_CAP = 5000      # ~35 days at one probe per 10 minutes
USER_AGENT = "cdb-sla-heartbeat/1.0 (+https://intel.cyberdudebivash.com/status.html)"

# Worker-side denial codes (workers/intel-gateway/src/sla-monitor.js SLA_PING_DENIAL_CODES).
WORKER_DENIAL_CODES = frozenset({"ADMIN_SECRET_HEADER_MISSING", "ADMIN_SECRET_HEADER_WRONG", "ADMIN_SECRET_REJECTED"})
LEGACY_DENIAL_MESSAGE = "Admin secret required for SLA ping."   # the Worker's pre-2026-12-20 bare 403 body
CODE_LEGACY_WORKER = "ADMIN_SECRET_REJECTED_LEGACY_WORKER"
CODE_EDGE = "EDGE_FORBIDDEN_NOT_WORKER"
CODE_UNCLASSIFIED = "FORBIDDEN_UNCLASSIFIED_WORKER_RESPONSE"
# Fixed operator guidance per code. Never echo response text into the log: a ::error:: line is a workflow command.
OPERATOR_HINTS = {
    "ADMIN_SECRET_HEADER_MISSING": "the request carried no X-Admin-Secret header",
    "ADMIN_SECRET_HEADER_WRONG": "X-Admin-Key was sent; /api/sla/ping authenticates X-Admin-Secret (WORKER_ADMIN_SECRET), not ADMIN_SECRET",
    "ADMIN_SECRET_REJECTED": "the Worker refused the X-Admin-Secret value: the caller's secret differs from the Worker's WORKER_ADMIN_SECRET, or the Worker has none",
    CODE_LEGACY_WORKER: "the Worker refused the admin secret but predates the coded denial; deploy the current Worker, then re-run to learn the exact cause",
    CODE_EDGE: "the 403 did not come from the Worker: inspect Cloudflare Security Events (WAF custom rules, Bot Fight Mode, Access) for /api/sla/ping",
    CODE_UNCLASSIFIED: "the Worker answered 403 with an unrecognised body",
}


class HeartbeatAuthError(PermissionError):
    """POST /api/sla/ping was refused with 403. `code` is a stable taxonomy value; no response text is carried."""

    def __init__(self, code: str):
        super().__init__(f"/api/sla/ping refused the heartbeat (403) code={code}")
        self.code = code
        self.hint = OPERATOR_HINTS.get(code, "")


def classify_ping_forbidden(headers, body: bytes) -> str:
    """Taxonomy code for a 403 from POST /api/sla/ping. Pure: reads only a bounded body and two header names."""
    def header(name: str) -> str:
        try:
            return str(headers.get(name) or "") if headers is not None else ""
        except Exception:
            return ""
    try:
        doc = json.loads(body[:4096]) if body else None
    except (ValueError, UnicodeDecodeError):
        doc = None
    from_worker = bool(header("X-Sentinel-Version")) or (isinstance(doc, dict) and doc.get("error") is True)
    if isinstance(doc, dict) and from_worker:
        code = doc.get("code")
        if isinstance(code, str) and code in WORKER_DENIAL_CODES:
            return code
        if doc.get("message") == LEGACY_DENIAL_MESSAGE:
            return CODE_LEGACY_WORKER
        return CODE_UNCLASSIFIED
    return CODE_EDGE


def _now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def probe_once(target: str, timeout: float = PROBE_TIMEOUT_S) -> tuple[bool, int, str]:
    """Returns (up, latency_ms, note)."""
    req = urllib.request.Request(f"{target}/api/health", headers={"User-Agent": USER_AGENT,
                                                                   "Accept": "application/json",
                                                                   "Cache-Control": "no-cache"})
    t0 = time.monotonic()
    try:
        with safe_urlopen(req, timeout=timeout) as r:
            body = r.read(65536)
            ms = int((time.monotonic() - t0) * 1000)
            if r.status != 200:
                return False, ms, f"HTTP {r.status}"
            try:
                data = json.loads(body)
            except ValueError:
                return False, ms, "HTTP 200, body is not JSON"
            if not isinstance(data, dict) or data.get("status") != "ok":
                state = data.get("status", "invalid") if isinstance(data, dict) else "not_object"
                return False, ms, f"HTTP 200 but health={state}"
            return True, ms, "health=ok"
    except urllib.error.HTTPError as e:
        return False, int((time.monotonic() - t0) * 1000), f"HTTP {e.code}"
    except Exception as e:  # timeout, DNS, TLS, connection reset
        return False, int((time.monotonic() - t0) * 1000), f"{type(e).__name__}: {str(e)[:120]}"



def probe_worker_liveness(target: str, timeout: float = PROBE_TIMEOUT_S) -> str:
    """Diagnostics only: never override the SLA readiness failure.

    Called once only when /api/health fails with HTTP 503 twice. The worker
    can be alive while customer intelligence is stale. This GET does not
    change the recorded availability result or incur any R2/KV operation.
    """
    req = urllib.request.Request(
        f"{target}/api/health/live",
        headers={"User-Agent": USER_AGENT, "Accept": "application/json", "Cache-Control": "no-cache"},
    )
    try:
        with safe_urlopen(req, timeout=timeout) as res:
            if res.status != 200:
                return f"worker_liveness=HTTP_{res.status}"
            body = json.loads(res.read(4096))
            if isinstance(body, dict) and body.get("status") == "alive" and body.get("service") == "sentinel-apex":
                return "worker_liveness=alive"
            return "worker_liveness=invalid_response"
    except urllib.error.HTTPError as exc:
        return f"worker_liveness=HTTP_{exc.code}"
    except Exception as exc:
        return f"worker_liveness={type(exc).__name__}"



def probe(target: str, retry_pause: float | None = None, probe_fn=None, liveness_fn=None) -> dict:
    injected_probe = probe_fn is not None
    probe_fn = probe_fn or probe_once
    retry_pause = RETRY_PAUSE_S if retry_pause is None else retry_pause
    observed_at = _now_iso()
    up, ms, note = probe_fn(target)
    if not up:
        time.sleep(retry_pause)
        up, ms, retry_note = probe_fn(target)
        note = f"{note}; retry: {retry_note}"
        # Diagnose, but DO NOT recategorize HTTP 503 as a successful SLA
        # sample: customer intelligence readiness is unavailable. Avoid
        # extra requests when readiness is healthy or a test injects a probe.
        if "HTTP 503" in note:
            diagnostic = liveness_fn if liveness_fn is not None else (
                None if injected_probe else probe_worker_liveness
            )
            if diagnostic is not None:
                note = f"{note}; {diagnostic(target)}"
    run = os.environ.get("GITHUB_RUN_ID")
    if run:
        probe_id = f"gh-{run}-{os.environ.get('GITHUB_RUN_ATTEMPT', '1')}"
    else:
        # Outside Actions there is no run id. A constant id ("gh-local-1") made the Worker's probe_id
        # de-duplication drop every heartbeat after the first, so derive a per-probe id from the instant.
        probe_id = f"local-{observed_at.replace('-', '').replace(':', '').replace('.', '')}-{os.getpid()}"
    return {
        "ok": up,
        "latency_ms": ms,
        "component": "intel-gateway",
        "region": os.environ.get("SLA_REGION", "github-actions"),
        "note": note[:200],
        "observed_at": observed_at,
        "probe_id": probe_id[:64],
    }


def load_pending(path: Path) -> list:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        # A valid-JSON but foreign buffer (e.g. [1, "x"]) must not be POSTed as pings.
        return [p for p in data if isinstance(p, dict)] if isinstance(data, list) else []
    except (OSError, ValueError):
        return []


def save_pending(path: Path, pending: list) -> None:
    """Atomic: a crash mid-write used to leave a truncated buffer that load_pending read as empty, silently losing undelivered heartbeats."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(pending[-PENDING_CAP:]))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def deliver(target: str, secret: str, pending: list, post=None) -> list:
    """POSTs pending results oldest-first; returns the ones not delivered."""
    post = post or _post
    remaining = list(pending)
    while remaining:
        chunk = remaining[:BATCH]
        if not post(f"{target}/api/sla/ping", secret, {"pings": chunk}):
            break
        remaining = remaining[BATCH:]
    return remaining


def _post(url: str, secret: str, payload: dict) -> bool:
    req = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), method="POST",
                                 headers={"Content-Type": "application/json", "X-Admin-Secret": secret,
                                          "User-Agent": USER_AGENT})
    try:
        with safe_urlopen(req, timeout=PROBE_TIMEOUT_S) as r:
            return r.status == 200
    except urllib.error.HTTPError as e:
        if e.code == 403:
            try:
                body = e.read(4096)
            except Exception:
                body = b""
            raise HeartbeatAuthError(classify_ping_forbidden(getattr(e, "headers", None), body)) from e
        return False
    except Exception:
        return False


def main() -> int:
    secret = os.environ.get("WORKER_ADMIN_SECRET", "")
    if not secret:
        print("::error::WORKER_ADMIN_SECRET is not set; cannot record heartbeats")
        return 2
    target = os.environ.get("SLA_TARGET", DEFAULT_TARGET).rstrip("/")
    pending_path = Path(os.environ.get("SLA_PENDING_FILE", DEFAULT_PENDING))

    result = probe(target)
    pending = load_pending(pending_path) + [result]
    try:
        remaining = deliver(target, secret, pending)
    except PermissionError as e:
        save_pending(pending_path, pending)
        code = getattr(e, "code", "ADMIN_SECRET_REJECTED_UNCLASSIFIED")
        hint = getattr(e, "hint", "") or "check the WORKER_ADMIN_SECRET repository secret"
        print(f"::error::SLA_HEARTBEAT_AUTH_DENIED code={code} -- {hint}")
        return 2
    save_pending(pending_path, remaining)

    worker_alive_but_unready = not result["ok"] and "worker_liveness=alive" in result["note"]
    state = "UP" if result["ok"] else ("INTELLIGENCE_DEGRADED" if worker_alive_but_unready else "DOWN")
    print(f"{target}/api/health: {state} in {result['latency_ms']}ms ({result['note']}); "
          f"delivered {len(pending) - len(remaining)}/{len(pending)}, {len(remaining)} buffered for replay")
    if not result["ok"]:
        reason = "intelligence readiness is degraded (Worker is alive)" if worker_alive_but_unready else "readiness is DOWN"
        print(f"::error::{target} {reason}: {result['note']}")
        return 1
    if remaining:
        print(f"::warning::{len(remaining)} heartbeat(s) not delivered; will replay next run")
    return 0


if __name__ == "__main__":
    sys.exit(main())
