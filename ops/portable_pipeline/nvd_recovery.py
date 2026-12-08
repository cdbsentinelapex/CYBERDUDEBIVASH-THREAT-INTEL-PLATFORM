"""Bounded, resumable NVD backlog recovery with a convergent checkpoint.

Why this exists (evidence): ``scripts/true_intel_ingestor.ingest_nvd_cves`` fetches ``[last_seen, now]`` as ONE window,
caps it at 10 pages and, on any failure, leaves the cursor unchanged and returns nothing; a window over 120 days is refused
with ``NVD_RECONCILIATION_REQUIRED`` and the comment "needs an explicit, segmented reconciliation job". So a backlog is
all-or-nothing: if it does not fit in one successful run it never shrinks. This module is that segmented job.

Guarantees
* Contiguous windows of ``window_hours`` (hard cap 120 days per NVD). The checkpoint moves to a window's END only after
  every page of that window validated and its segment file was durably written. A failed window is never skipped.
* Budgets per run (windows, requests, items, wall clock) so a 26 h or 26 day backlog cannot starve the 4 h cycle; each run
  advances as far as its budget allows and reports how many runs remain (convergence).
* A window that keeps failing is halved down to ``min_window_minutes``; at that floor the run reports STUCK with evidence
  rather than skipping data.
* Crash safe and idempotent: a valid segment already on disk is reused without a request; overlapping boundaries are
  de-duplicated by CVE id; the checkpoint never moves backwards and never past ``now - safety_lag``.
* Fail closed on the same integrity rules as the production ingestor (consistent totals, unique CVE ids, sane metadata, no
  future-dated or out-of-window records, which would indicate provider-side replay).

No credentials are stored: the optional NVD API key is passed in memory and sent only as the ``apiKey`` header.
"""
from __future__ import annotations

import importlib.util
import sys
import json
import math
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field, fields, replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from .util import (atomic_write_json, canonical_json, iso, parse_iso, read_json_or, sha256_bytes, strict_loads, utcnow)

SCHEMA_CHECKPOINT = "cdb_nvd_checkpoint/1"
SCHEMA_SEGMENT = "cdb_nvd_segment/1"
SCHEMA_REPORT = "cdb_nvd_recovery_report/1"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_HOST = "services.nvd.nist.gov"
MAX_NVD_RANGE = timedelta(days=120)
MAX_BODY_BYTES = 64 * 1024 * 1024
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
RETRYABLE_STATUS = {403, 429, 500, 502, 503, 504}   # NVD answers 403 when the rate limit is exceeded
SOURCE_KEY = "nvd_cve"                              # same source key as true_intel_ingestor (feed_state compatibility)

STATE_CONVERGED, STATE_CONVERGING, STATE_STALLED, STATE_STUCK = "CONVERGED", "CONVERGING", "STALLED", "STUCK"


class TransportError(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass
class Response:
    status: int
    body: bytes
    retry_after: Optional[float] = None


Transport = Callable[[str, Dict[str, str], float], Response]


def default_transport(url: str, headers: Dict[str, str], timeout: float) -> Response:
    """HTTPS-only, host-pinned, redirect-refusing GET with a response size cap."""
    if not url.startswith(f"https://{NVD_HOST}/"):
        raise TransportError("URL_NOT_ALLOWED")

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    req = urllib.request.Request(url, headers={"User-Agent": "cdb-portable-pipeline/1.0", "Accept": "application/json", **headers})
    try:
        with urllib.request.build_opener(_NoRedirect()).open(req, timeout=timeout) as resp:
            body = resp.read(MAX_BODY_BYTES + 1)
            if len(body) > MAX_BODY_BYTES:
                raise TransportError("RESPONSE_TOO_LARGE")
            return Response(resp.status, body)
    except urllib.error.HTTPError as exc:
        ra = exc.headers.get("Retry-After") if exc.headers else None
        try:
            retry_after = float(ra) if ra else None
        except ValueError:
            retry_after = None
        return Response(exc.code, b"", retry_after)
    except TimeoutError:
        raise TransportError("NETWORK_TIMEOUT")
    except (urllib.error.URLError, OSError) as exc:
        reason = "NETWORK_TIMEOUT" if "timed out" in str(exc).lower() else "NETWORK_FAILURE"
        raise TransportError(reason) from exc


@dataclass
class NvdConfig:
    window_hours: float = 6.0
    min_window_minutes: int = 15
    safety_lag_minutes: int = 10          # never query right up to "now": NVD publication lags its own timestamps
    initial_lookback_hours: int = 48      # seed when there is no checkpoint (same default as the production ingestor)
    max_backlog_days: int = 7             # refuse to start a deeper recovery without an explicit operator override
    max_windows: int = 12
    max_requests: int = 60
    max_items: int = 5000
    max_wall_seconds: int = 900
    page_size: int = 2000                 # NVD v2 documented maximum
    max_pages_per_window: int = 5
    request_interval_s: float = 6.5       # 5 req / 30 s anonymous; lowered automatically when an API key is supplied
    keyed_request_interval_s: float = 0.7  # 50 req / 30 s with a key
    request_timeout_s: float = 30.0
    retries_per_request: int = 2
    retry_backoff_base_s: float = 2.0
    retry_backoff_cap_s: float = 30.0
    retry_after_cap_s: float = 60.0
    stuck_after_failures: int = 3         # failures of one exact window before it is halved (or declared STUCK at the floor)
    convergence_lag_minutes: int = 30     # backlog at or below this is "converged"
    allow_deep_backlog: bool = False
    # Bounded, targeted provenance recovery (state-neutral): re-fetch ONLY the publication spans of recent manifest entries that lack
    # source-native evidence, within their own request/wall budget. Never a replay: oldest targets beyond the window cap stay withheld.
    provenance_recovery: bool = True
    provenance_recovery_hours: float = 72.0        # same horizon as the collector's deferral expiry: older records are not publication candidates
    provenance_window_hours: float = 24.0
    provenance_recovery_max_windows: int = 4
    provenance_recovery_max_requests: int = 12
    provenance_recovery_max_wall_seconds: int = 240

    @classmethod
    def from_dict(cls, d: Optional[Dict[str, Any]]) -> "NvdConfig":
        d = dict(d or {})
        known = {f.name for f in fields(cls)}
        extra = set(d) - known
        if extra:
            raise ValueError(f"nvd config: unknown keys {sorted(extra)}")
        cfg = cls(**d)
        cfg.validate()
        return cfg

    def validate(self) -> None:
        def num(name, lo, hi):
            v = getattr(self, name)
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not lo <= v <= hi:
                raise ValueError(f"nvd config: {name} must be a number in [{lo}, {hi}]")
        num("window_hours", 0.25, 24 * 30)
        num("min_window_minutes", 1, 24 * 60)
        num("safety_lag_minutes", 0, 24 * 60)
        num("initial_lookback_hours", 1, 24 * 120)
        num("max_backlog_days", 1, 120)
        num("max_windows", 1, 500)
        num("max_requests", 1, 5000)
        num("max_items", 1, 200000)
        num("max_wall_seconds", 5, 6 * 3600)
        num("page_size", 1, 2000)
        num("max_pages_per_window", 1, 50)
        num("request_interval_s", 0, 120)
        num("keyed_request_interval_s", 0, 120)
        num("request_timeout_s", 1, 300)
        num("retries_per_request", 0, 6)
        num("retry_backoff_base_s", 0, 60)
        num("retry_backoff_cap_s", 0, 600)
        num("retry_after_cap_s", 0, 600)
        num("stuck_after_failures", 1, 20)
        num("convergence_lag_minutes", 1, 24 * 60)
        num("provenance_recovery_hours", 1, 24 * 30)
        num("provenance_window_hours", 0.25, 24 * 30)
        num("provenance_recovery_max_windows", 1, 50)
        num("provenance_recovery_max_requests", 1, 200)
        num("provenance_recovery_max_wall_seconds", 5, 3600)
        if not isinstance(self.provenance_recovery, bool):
            raise ValueError("nvd config: provenance_recovery must be a boolean")
        if self.min_window_minutes > self.window_hours * 60:
            raise ValueError("nvd config: min_window_minutes exceeds window_hours")
        if timedelta(hours=self.window_hours) > MAX_NVD_RANGE:
            raise ValueError("nvd config: window exceeds the NVD 120-day range limit")


class BudgetExhausted(Exception):
    def __init__(self, which: str):
        super().__init__(which)
        self.which = which


def load_ingestor(repo_root: Path):
    """Import ``scripts/true_intel_ingestor.py`` from ``repo_root`` (the isolated workspace) so item shape and
    normalization stay single-sourced. The module is loaded under a private name; nothing is executed beyond its imports."""
    from .loader import load_script        # shared with the candidate stage: one implementation of "import from THIS workspace"
    return load_script(repo_root, "true_intel_ingestor", "cdb_true_intel_ingestor_ref")


def cve_to_item(cve: Dict[str, Any], ingestor: Any, *, retrieved_at: Optional[str] = None,
                window: Optional[Tuple[datetime, datetime]] = None, trust_registry: Optional[Path] = None) -> Dict[str, Any]:
    """Same field extraction as ``ingest_nvd_cves`` (parity-tested), built through the ingestor's own ``_normalize_item``.

    With ``retrieved_at`` (the instant the carrying API response was received) and ``window`` (the UTC interval the request asked for) the item
    also carries source-native provenance from ``agent.p0_r39_evidence.capture_nvd_api_evidence`` - the same builder ``ingest_nvd_cves`` calls.
    Without them the item is exactly what it always was (no provenance is ever defaulted)."""
    cve_id = cve.get("id", "")
    published = cve.get("published", "")
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    metrics = cve.get("metrics", {})
    cvss_score, severity = None, "MEDIUM"
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        ms = metrics.get(key, [])
        if ms:
            data = ms[0].get("cvssData", {})
            cvss_score = data.get("baseScore")
            sev = str(data.get("baseSeverity", "")).upper()
            if sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                severity = sev
            break
    try:
        numeric = float(cvss_score) if cvss_score is not None else 5.0
        risk = min(max(numeric, 0.0), 10.0) if math.isfinite(numeric) else 5.0
    except (TypeError, ValueError, OverflowError):
        risk = 5.0
    item = ingestor._normalize_item(
        source_key=SOURCE_KEY, title=f"{cve_id}: {desc[:120]}" if desc else cve_id,
        source_url=f"https://nvd.nist.gov/vuln/detail/{cve_id}", published_at=published, description=desc,
        tags=["nvd", "cve", severity.lower()], severity=severity, threat_type="CVE", cves=[cve_id], risk_score=risk)
    if retrieved_at is not None:
        item.update(nvd_evidence(cve, ingestor, retrieved_at, window, trust_registry))
    return item


def nvd_evidence(cve: Dict[str, Any], ingestor: Any, retrieved_at: str, window: Optional[Tuple[datetime, datetime]],
                 trust_registry: Optional[Path] = None) -> Dict[str, Any]:
    """Provenance for one fetched record, from the workspace's own evidence module (``{}`` when it cannot be attested)."""
    repo = Path(getattr(ingestor, "_REPO", "."))
    try:
        from agent.p0_r39_evidence import capture_nvd_api_evidence       # the ingestor put its workspace root first on sys.path
    except ImportError:
        return {}
    return capture_nvd_api_evidence(cve, retrieved_at, window, trust_registry or repo / "data" / "quality" / "source_trust_scores.json")


def _fmt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000")


def _compact(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


class NvdStore:
    """On-disk checkpoint + immutable per-window segments. All writes are atomic."""

    def __init__(self, root: Path):
        self.root = Path(root)
        self.seg_dir = self.root / "segments"
        self.cp_path = self.root / "checkpoint.json"

    def load_checkpoint(self) -> Dict[str, Any]:
        doc = read_json_or(self.cp_path, None)
        if not isinstance(doc, dict) or doc.get("schema") != SCHEMA_CHECKPOINT:
            return {}
        return doc

    def save_checkpoint(self, doc: Dict[str, Any]) -> None:
        doc["schema"] = SCHEMA_CHECKPOINT
        atomic_write_json(self.cp_path, doc)

    def seg_path(self, s: datetime, e: datetime) -> Path:
        return self.seg_dir / f"{_compact(s)}__{_compact(e)}.json"

    def read_segment(self, s: datetime, e: datetime) -> Optional[Dict[str, Any]]:
        doc = read_json_or(self.seg_path(s, e), None)
        if not isinstance(doc, dict) or doc.get("schema") != SCHEMA_SEGMENT:
            return None
        items = doc.get("items")
        if (parse_iso(doc.get("start")) != s or parse_iso(doc.get("end")) != e or not isinstance(items, list)
                or doc.get("count") != len(items) or doc.get("items_sha256") != sha256_bytes(canonical_json(items))):
            return None
        return doc

    def write_segment(self, s: datetime, e: datetime, items: List[Dict[str, Any]], total: int, fetched_at: datetime) -> None:
        atomic_write_json(self.seg_path(s, e), {
            "schema": SCHEMA_SEGMENT, "start": iso(s), "end": iso(e), "fetched_at": iso(fetched_at), "total_results": total,
            "count": len(items), "items_sha256": sha256_bytes(canonical_json(items)), "items": items}, pretty=False)

    def iter_segments(self) -> List[Tuple[datetime, datetime, Path]]:
        out = []
        if self.seg_dir.is_dir():
            for p in sorted(self.seg_dir.glob("*__*.json")):
                try:
                    a, b = p.stem.split("__")
                    out.append((datetime.strptime(a, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc),
                                datetime.strptime(b, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc), p))
                except ValueError:
                    continue
        return out

    def items_between(self, start: datetime, end: datetime) -> List[Dict[str, Any]]:
        """De-duplicated (by CVE id) items from valid segments overlapping [start, end], oldest segment first."""
        seen, out = set(), []
        for s, e, _ in self.iter_segments():
            if e < start or s > end:
                continue
            seg = self.read_segment(s, e)
            if seg is None:
                continue
            for it in seg["items"]:
                cid = (it.get("cves") or [""])[0]
                if cid and cid not in seen:
                    seen.add(cid)
                    out.append(it)
        return out


@dataclass
class Report:
    started_at: str = ""
    finished_at: str = ""
    checkpoint_before: str = ""
    checkpoint_after: str = ""
    checkpoint_source: str = ""
    target_end: str = ""
    backlog_seconds_before: float = 0.0
    backlog_seconds_after: float = 0.0
    advanced_seconds: float = 0.0
    windows_attempted: int = 0
    windows_ok: int = 0
    windows_reused: int = 0
    windows_failed: int = 0
    requests_used: int = 0
    items_persisted: int = 0
    stop_reason: str = ""
    state: str = ""
    eta_runs: Optional[int] = None
    failures: List[Dict[str, Any]] = field(default_factory=list)
    stuck: Optional[Dict[str, Any]] = None
    notes: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        d = dict(self.__dict__)
        d["schema"] = SCHEMA_REPORT
        return d


class NvdRecovery:
    def __init__(self, cfg: NvdConfig, state_root: Path, *, ingestor: Any, transport: Transport = default_transport,
                 clock: Callable[[], datetime] = utcnow, sleep: Callable[[float], None] = None,
                 monotonic: Callable[[], float] = None, api_key: str = ""):
        import time
        self.cfg, self.store = cfg, NvdStore(state_root)
        self.ingestor, self.transport, self.clock = ingestor, transport, clock
        self.sleep = sleep or time.sleep
        self.mono = monotonic or time.monotonic
        self._key = api_key or ""
        self._interval = cfg.keyed_request_interval_s if self._key else cfg.request_interval_s
        self._t0 = 0.0
        self._last_req = -1e9
        self.requests = 0

    # ------------------------------------------------------------------ budgets / pacing
    def _check_budget(self) -> None:
        if self.requests >= self.cfg.max_requests:
            raise BudgetExhausted("max_requests")
        if self.mono() - self._t0 >= self.cfg.max_wall_seconds:
            raise BudgetExhausted("max_wall")

    def _pause(self, seconds: float) -> None:
        remaining = self.cfg.max_wall_seconds - (self.mono() - self._t0)
        if seconds >= remaining:
            raise BudgetExhausted("max_wall")
        if seconds > 0:
            self.sleep(seconds)

    def _request(self, url: str) -> Tuple[Optional[Dict[str, Any]], str]:
        """One logical page fetch with bounded retries. Returns (json | None, reason)."""
        reason = "UNKNOWN"
        for attempt in range(self.cfg.retries_per_request + 1):
            self._check_budget()
            gap = self._interval - (self.mono() - self._last_req)
            if gap > 0:
                self._pause(gap)
            self._last_req = self.mono()
            self.requests += 1
            retry_after = None
            try:
                resp = self.transport(url, {"apiKey": self._key} if self._key else {}, self.cfg.request_timeout_s)
            except TransportError as exc:
                reason = exc.reason
            else:
                if resp.status == 200:
                    try:
                        doc = strict_loads(resp.body)
                    except (ValueError, UnicodeDecodeError):
                        return None, "PARSER_FAILURE"
                    return (doc, "OK") if isinstance(doc, dict) else (None, "PARSER_FAILURE")
                reason = f"HTTP_{resp.status}"
                retry_after = resp.retry_after
                if resp.status not in RETRYABLE_STATUS:
                    return None, reason
            if attempt < self.cfg.retries_per_request:
                wait = min(self.cfg.retry_backoff_cap_s, self.cfg.retry_backoff_base_s * (2 ** attempt))
                if retry_after:
                    wait = max(wait, min(retry_after, self.cfg.retry_after_cap_s))
                self._pause(wait)
        return None, reason

    # ------------------------------------------------------------------ one window
    def _validate_records(self, vulns: List[Any], s: datetime, e: datetime, now: datetime) -> str:
        ids = [v.get("cve", {}).get("id") if isinstance(v, dict) and isinstance(v.get("cve"), dict) else None for v in vulns]
        if any(not isinstance(i, str) or not CVE_ID.match(i) for i in ids) or len(set(ids)) != len(ids):
            return "NVD_INVALID_OR_DUPLICATE_ID"
        tol = timedelta(seconds=1)
        for v in vulns:
            cve = v["cve"]
            descs, metrics = cve.get("descriptions", []), cve.get("metrics", {})
            if (not isinstance(descs, list) or any(not isinstance(d, dict) or not isinstance(d.get("lang"), str)
                                                   or not isinstance(d.get("value"), str) for d in descs)
                    or not isinstance(metrics, dict)
                    or any(not isinstance(entries, list) or any(not isinstance(x, dict) or not isinstance(x.get("cvssData"), dict)
                                                                for x in entries)
                           for k, entries in metrics.items() if k.startswith("cvssMetric"))):
                return "NVD_INVALID_METADATA"
            ts = self.ingestor._parse_ts(cve.get("published", ""))
            if ts is None or ts > now + timedelta(minutes=5):
                return "NVD_INVALID_OR_FUTURE_TIMESTAMP"
            if ts < s - tol or ts > e + tol:
                return "NVD_OUT_OF_WINDOW_RECORD"     # provider ignored the window: this would be historical replay
        return ""

    def fetch_window(self, s: datetime, e: datetime) -> Tuple[Optional[List[Dict[str, Any]]], int, str]:
        """All pages of one window, or (None, 0, reason). Never returns a partial window."""
        vulns: List[Any] = []
        retrieved: List[str] = []       # parallel to vulns: when the response that carried each record was received
        offset, expected = 0, None
        for _ in range(self.cfg.max_pages_per_window):
            url = (f"{NVD_URL}?pubStartDate={_fmt(s)}&pubEndDate={_fmt(e)}"
                   f"&resultsPerPage={self.cfg.page_size}&startIndex={offset}")
            data, reason = self._request(url)
            if data is None:
                return None, 0, reason
            got_at = iso(self.clock())
            total, batch = data.get("totalResults"), data.get("vulnerabilities")
            if (type(total) is not int or total < 0 or not isinstance(batch, list) or len(batch) > self.cfg.page_size
                    or (expected is not None and total != expected) or offset + len(batch) > total or (total > offset and not batch)):
                return None, 0, "NVD_INCOMPLETE_WINDOW"
            expected = total if expected is None else expected
            vulns.extend(batch)
            retrieved.extend([got_at] * len(batch))
            offset += len(batch)
            if offset == expected:
                break
        else:
            return None, 0, "NVD_PAGE_CAP_EXCEEDED"      # window too dense for the page cap: caller halves it
        bad = self._validate_records(vulns, s, e, self.clock())
        if bad:
            return None, 0, bad
        return [cve_to_item(v["cve"], self.ingestor, retrieved_at=got, window=(s, e)) for v, got in zip(vulns, retrieved)], expected or 0, "OK"

    # ------------------------------------------------------------------ targeted provenance recovery
    def provenance_targets(self, entries: List[Dict[str, Any]], now: datetime) -> Dict[str, datetime]:
        """CVE id -> original publication instant, for recent NVD entries that lack mandatory provenance (the exact M3 test)."""
        try:
            from agent.p0_provenance_upgrade import lacks_mandatory_provenance, required_provenance_fields
            required = required_provenance_fields()
        except (ImportError, OSError, ValueError, SyntaxError):
            return {}
        horizon, out = now - timedelta(hours=self.cfg.provenance_recovery_hours), {}
        for e in entries:
            if not isinstance(e, dict) or e.get("feed_source") != SOURCE_KEY or not lacks_mandatory_provenance(e, required):
                continue
            cid = (e.get("cves") or [""])[0]
            ts = self.ingestor._parse_ts(e.get("published_at", ""))
            if isinstance(cid, str) and CVE_ID.match(cid) and ts is not None and horizon <= ts <= now:
                out[cid] = ts
        return out

    @staticmethod
    def plan_provenance_windows(instants: List[datetime], span: timedelta, max_windows: int) -> Tuple[List[Tuple[datetime, datetime]], int]:
        """Newest-first greedy cover of the target instants by non-overlapping windows of at most ``span``; at most ``max_windows``.

        Windows start at actual targets, so quiet gaps between clusters are never fetched. Returns (windows oldest-first, uncovered target count)."""
        one = timedelta(seconds=1)
        remaining, windows = sorted(instants, reverse=True), []
        while remaining and len(windows) < max_windows:
            end = remaining[0].replace(microsecond=0) + one         # NVD stamps carry milliseconds: round the end UP to the next whole second
            start = end - span
            windows.append((start, end))
            remaining = [t for t in remaining if t < start]
        return sorted(windows), len(remaining)

    def recover_provenance(self, entries: List[Dict[str, Any]], now: Optional[datetime] = None) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """Re-fetch, from NVD itself, the windows that contain recent entries lacking source-native evidence.

        Returns ``(observed_items, report)``. ``observed_items`` are fresh, evidence-carrying items for exactly the targeted CVE ids; the caller
        hands them to the manifest merge, which applies them identity-bound and fill-missing-only. This method is STATE-NEUTRAL: it never reads
        the segment cache, never writes a segment, never moves the checkpoint and never changes the inventory. It runs inside its own request and
        wall-clock budget (the shared pacing clock is kept, so the anonymous NVD rate limit is still respected) and a window that fails is
        reported and skipped - its targets simply stay withheld."""
        cfg, now = self.cfg, now or self.clock()
        rep: Dict[str, Any] = {"enabled": cfg.provenance_recovery, "horizon_hours": cfg.provenance_recovery_hours, "targets": 0,
                               "windows_planned": 0, "windows_ok": 0, "windows_failed": 0, "requests_used": 0, "fetched": 0, "relevant": 0,
                               "uncovered_targets": 0, "stop_reason": "", "failures": [], "windows": []}
        if not cfg.provenance_recovery:
            rep["stop_reason"] = "disabled"
            return [], rep
        targets = self.provenance_targets(entries, now)
        rep["targets"] = len(targets)
        if not targets:
            rep["stop_reason"] = "no_targets"
            return [], rep
        windows, uncovered = self.plan_provenance_windows(list(targets.values()), timedelta(hours=cfg.provenance_window_hours),
                                                          cfg.provenance_recovery_max_windows)
        rep.update(windows_planned=len(windows), uncovered_targets=uncovered)
        main_cfg, main_t0, main_requests = self.cfg, self._t0, self.requests
        self.cfg = replace(cfg, max_requests=cfg.provenance_recovery_max_requests, max_wall_seconds=cfg.provenance_recovery_max_wall_seconds)
        self._t0, self.requests = self.mono(), 0
        observed: List[Dict[str, Any]] = []
        try:
            for s, e in reversed(windows):                          # newest first: the freshest records matter most to current eligibility
                try:
                    items, total, reason = self.fetch_window(s, e)
                except BudgetExhausted as exc:
                    rep["stop_reason"] = f"budget:{exc.which}"
                    break
                win = {"start": iso(s), "end": iso(e)}
                if items is None:
                    rep["windows_failed"] += 1
                    rep["failures"].append({**win, "reason": reason})
                    continue
                rep["windows_ok"] += 1
                rep["fetched"] += len(items)
                hit = [i for i in items if (i.get("cves") or [""])[0] in targets]
                rep["windows"].append({**win, "total_results": total, "targets_returned": len(hit)})
                observed.extend(hit)
            rep["requests_used"] = self.requests
        finally:
            self.cfg, self._t0, self.requests = main_cfg, main_t0, main_requests + self.requests
        rep["relevant"] = len(observed)
        rep["stop_reason"] = rep["stop_reason"] or ("windows_exhausted" if not uncovered else "window_cap")
        observed.sort(key=lambda i: (i.get("published_at", ""), (i.get("cves") or [""])[0]))
        return observed, rep

    # ------------------------------------------------------------------ run
    def resolve_start(self, now: datetime, target_end: datetime, adopt_since: Optional[datetime],
                      adopt_feed_state: Optional[Path]) -> Tuple[datetime, str, List[str]]:
        notes: List[str] = []
        cp = parse_iso(self.store.load_checkpoint().get("checkpoint"))
        if cp:
            return cp, "checkpoint", notes
        if adopt_since:
            return adopt_since, "adopted:operator", notes
        if adopt_feed_state:
            fs = read_json_or(adopt_feed_state, {})
            ls = parse_iso(((fs.get("sources") or {}).get(SOURCE_KEY) or {}).get("last_seen")) if isinstance(fs, dict) else None
            if ls is None:
                raw = ((fs.get("sources") or {}).get(SOURCE_KEY) or {}).get("last_seen") if isinstance(fs, dict) else None
                ls = self.ingestor._parse_ts(raw) if raw else None
            if ls:
                return ls, "adopted:feed_state", notes
            notes.append("feed_state.json has no usable nvd_cve.last_seen; seeding from the initial lookback")
        return now - timedelta(hours=self.cfg.initial_lookback_hours), "seed:initial_lookback", notes

    def run(self, *, adopt_since: Optional[datetime] = None, adopt_feed_state: Optional[Path] = None) -> Report:
        cfg, store = self.cfg, self.store
        now = self.clock()
        rep = Report(started_at=iso(now))
        self._t0, self.requests = self.mono(), 0
        target_end = now - timedelta(minutes=cfg.safety_lag_minutes)
        rep.target_end = iso(target_end)
        cursor, rep.checkpoint_source, rep.notes = self.resolve_start(now, target_end, adopt_since, adopt_feed_state)
        if cursor > target_end:
            rep.notes.append("checkpoint is ahead of the safe target (clock skew or future adoption); clamped, never advanced")
            cursor = target_end
        rep.checkpoint_before = iso(cursor)
        rep.backlog_seconds_before = max(0.0, (target_end - cursor).total_seconds())
        if rep.backlog_seconds_before > cfg.max_backlog_days * 86400 and not cfg.allow_deep_backlog:
            rep.stop_reason, rep.state = "backlog_exceeds_policy", STATE_STALLED
            rep.notes.append(f"backlog {rep.backlog_seconds_before / 86400:.1f} d exceeds max_backlog_days={cfg.max_backlog_days}; "
                             "re-run with allow_deep_backlog after the owner approves the request volume")
            rep.checkpoint_after, rep.backlog_seconds_after = rep.checkpoint_before, rep.backlog_seconds_before
            return self._finish(rep, cursor, target_end, persist=False)
        doc = store.load_checkpoint()
        failures: Dict[str, Dict[str, Any]] = dict(doc.get("failures") or {})
        forced: Dict[str, float] = {k: float(v) for k, v in (doc.get("forced_window_seconds") or {}).items()}
        stuck: Optional[Dict[str, Any]] = None
        stop = "caught_up"
        window_default = timedelta(hours=cfg.window_hours)
        floor = timedelta(minutes=cfg.min_window_minutes)
        while cursor < target_end:
            if rep.windows_attempted >= cfg.max_windows:
                stop = "max_windows"
                break
            if rep.items_persisted >= cfg.max_items:
                stop = "max_items"
                break
            size = timedelta(seconds=forced.get(iso(cursor), window_default.total_seconds()))
            end = min(cursor + size, target_end)
            key = f"{iso(cursor)}|{iso(end)}"
            rep.windows_attempted += 1
            seg = store.read_segment(cursor, end)
            if seg is not None:
                rep.windows_reused += 1
                items_n = seg["count"]
            else:
                try:
                    items, total, reason = self.fetch_window(cursor, end)
                except BudgetExhausted as exc:
                    stop = exc.which
                    rep.windows_attempted -= 1      # an interrupted window is neither a success nor a failure
                    break
                if items is None:
                    rep.windows_failed += 1
                    f = failures.setdefault(key, {"count": 0, "first_at": iso(self.clock())})
                    f["count"] += 1
                    f["last_reason"], f["last_at"] = reason, iso(self.clock())
                    rep.failures.append({"window": key, "reason": reason, "count": f["count"]})
                    stop = "window_failed"
                    page_cap = reason == "NVD_PAGE_CAP_EXCEEDED"      # deterministic: a smaller window fixes it at once
                    if page_cap or f["count"] >= cfg.stuck_after_failures:
                        if size > floor and (page_cap or size > floor * 2):
                            forced[iso(cursor)] = max(floor.total_seconds(), size.total_seconds() / 2)
                            rep.notes.append(f"window {key} halved to {int(forced[iso(cursor)] / 60)} min after {reason}")
                            failures.pop(key, None)
                            if page_cap:
                                continue
                        elif f["count"] >= cfg.stuck_after_failures:
                            stuck = {"window": key, "reason": reason, "failures": f["count"], "since": f["first_at"]}
                            stop = "stuck"
                    break
                store.write_segment(cursor, end, items, total, self.clock())
                items_n = len(items)
                rep.windows_ok += 1
            failures.pop(key, None)
            forced.pop(iso(cursor), None)
            rep.items_persisted += items_n
            cursor = end                                    # advance ONLY after the segment is durable
            doc.update({"checkpoint": iso(cursor), "updated_at": iso(self.clock()), "source": rep.checkpoint_source,
                        "failures": failures, "forced_window_seconds": forced})
            store.save_checkpoint(doc)
        else:
            stop = "caught_up"
        rep.stop_reason, rep.stuck = stop, stuck
        rep.requests_used = self.requests
        rep.checkpoint_after = iso(cursor)
        rep.backlog_seconds_after = max(0.0, (target_end - cursor).total_seconds())
        doc.update({"checkpoint": iso(cursor), "updated_at": iso(self.clock()), "source": rep.checkpoint_source,
                    "failures": failures, "forced_window_seconds": forced, "stuck": stuck})
        store.save_checkpoint(doc)
        return self._finish(rep, cursor, target_end, persist=True)

    def _finish(self, rep: Report, cursor: datetime, target_end: datetime, persist: bool) -> Report:
        cfg = self.cfg
        before, after = parse_iso(rep.checkpoint_before), parse_iso(rep.checkpoint_after) or cursor
        if before is None or after < before:
            raise RuntimeError("invariant violated: NVD checkpoint moved backwards")
        if after > target_end + timedelta(seconds=1):
            raise RuntimeError("invariant violated: NVD checkpoint beyond the safe target")
        rep.advanced_seconds = (after - before).total_seconds()
        rep.requests_used = self.requests
        rep.checkpoint_after = iso(after)
        rep.backlog_seconds_after = max(0.0, (target_end - after).total_seconds())
        if rep.stuck:
            rep.state = STATE_STUCK
        elif rep.backlog_seconds_after <= cfg.convergence_lag_minutes * 60:
            rep.state = STATE_CONVERGED
        elif rep.advanced_seconds > 0:
            rep.state = STATE_CONVERGING
        else:
            rep.state = STATE_STALLED
        if rep.state == STATE_CONVERGING and rep.advanced_seconds > 0:
            rep.eta_runs = math.ceil((rep.backlog_seconds_after - cfg.convergence_lag_minutes * 60) / rep.advanced_seconds)
        rep.finished_at = iso(self.clock())
        return rep
