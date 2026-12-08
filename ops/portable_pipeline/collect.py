"""Collection stage: genuine current intelligence with bounded cost, isolated failures and honest health accounting.

Composition, not re-implementation: every source is the existing ``scripts/true_intel_ingestor.py`` function (same fetch,
same normalization, same manifest merge, same dedup). What this stage adds around them:

* per-source wall-clock timeouts and a stage budget (a hung source cannot hold the 4 h cycle);
* a private ``FeedState`` snapshot per source, merged back only on success, so a timed-out source's late thread can never
  advance a cursor for items that were not merged (that would be silent data loss);
* NVD handled by ``nvd_recovery`` (segmented, checkpointed, budgeted) instead of the single all-or-nothing window;
* source-diversity shaping of the recovered NVD backlog and an honest outcome (HEALTHY / BLOCKED + reasons);
* "no new intelligence" is a BLOCK, never a re-stamped feed: freshness is not fabricated.
"""
from __future__ import annotations

import ast
import contextlib
import copy
import hashlib
import os
import sys
import threading
import types
from dataclasses import dataclass, field, fields
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Tuple
from urllib.parse import urlsplit

from . import diversity
from .nvd_recovery import (NvdConfig, NvdRecovery, NvdStore, SOURCE_KEY as NVD_KEY, STATE_CONVERGED, STATE_CONVERGING,
                           default_transport, load_ingestor)
from .util import atomic_write_json, iso, parse_iso, read_json_or, utcnow

SCHEMA = "cdb_collection_evidence/1"
DEFAULT_SOURCES: Tuple[Tuple[str, str], ...] = (
    ("cisa_kev", "ingest_cisa_kev"), ("github_advisory", "ingest_github_advisories"), ("ransomware_live", "ingest_ransomware_live"),
    ("urlhaus", "ingest_urlhaus"), ("rss_feeds", "ingest_rss_feeds"), ("openphish", "ingest_openphish"))
HEALTHY_REASONS = {"OK", "ZERO_OUTPUT"}      # the ingestor's own reason codes that mean "answered"; kept for compatibility

# Source-health taxonomy. A collector is healthy only if it delivered a trustworthy answer: one that was skipped, refused, throttled or
# unreachable is NOT healthy merely because it returned an empty list (URLhaus without ABUSECH_AUTH_KEY used to count as healthy).
HEALTH_CLASSES = ("HEALTHY_WITH_NEW_RECORDS", "HEALTHY_ZERO_OUTPUT", "SKIPPED_MISSING_CREDENTIAL", "DISABLED_BY_POLICY", "AUTHORIZATION_FAILED",
                  "NETWORK_UNAVAILABLE", "TIMEOUT", "MALFORMED_RESPONSE", "RATE_LIMITED", "SOURCE_UNAVAILABLE")
HEALTHY_CLASSES = frozenset({"HEALTHY_WITH_NEW_RECORDS", "HEALTHY_ZERO_OUTPUT"})
DEFAULT_SOURCE_CREDENTIALS = {"urlhaus": "ABUSECH_AUTH_KEY"}      # source -> environment variable NAME its collector needs (never a value)


def classify_source_health(reason_code: Optional[str], items: int = 0, *, credential_missing: bool = False, disabled: bool = False) -> str:
    """Map the ingestor's reason code (plus what the collector returned) to one HEALTH_CLASSES value. Pure; never sees a credential value."""
    if disabled:
        return "DISABLED_BY_POLICY"
    if credential_missing and not items:
        return "SKIPPED_MISSING_CREDENTIAL"
    rc = (reason_code or "").upper()
    if rc == "OK":
        return "HEALTHY_WITH_NEW_RECORDS" if items else "HEALTHY_ZERO_OUTPUT"
    if rc == "ZERO_OUTPUT":
        return "HEALTHY_ZERO_OUTPUT" if not items else "HEALTHY_WITH_NEW_RECORDS"
    if rc == "RSS_PARTIAL_FAILURE":                    # an aggregate of many feeds: some failed; healthy only if the rest delivered records
        return "HEALTHY_WITH_NEW_RECORDS" if items else "SOURCE_UNAVAILABLE"
    if rc == "NOT_CONFIGURED":
        return "DISABLED_BY_POLICY"
    if rc in ("AUTH_FAILURE", "HTTP_401", "HTTP_403"):
        return "AUTHORIZATION_FAILED"
    if rc == "HTTP_429" or "RATE" in rc:
        return "RATE_LIMITED"
    if "TIMEOUT" in rc or rc == "SKIPPED_STAGE_BUDGET":
        return "TIMEOUT"
    if rc in ("NETWORK_FAILURE", "DNS_FAILURE") or "DNS" in rc:
        return "NETWORK_UNAVAILABLE"
    if rc in ("PARSER_FAILURE", "MALFORMED_RESPONSE") or "MALFORMED" in rc or "SCHEMA" in rc:
        return "MALFORMED_RESPONSE"
    return "SOURCE_UNAVAILABLE"                        # HTTP 404/5xx, UNEXPECTED_ERROR, NVD_* stalls, anything unrecognised: not healthy


def _credential_present(env_name: str, ingestor: Any) -> bool:
    """True if the variable is set (non-blank) in the process or, since the ingestor reads it at import, on its module. Value never returned."""
    return bool(str(os.environ.get(env_name, "") or getattr(ingestor, env_name, "") or "").strip())
RSS_CONFIG_REL = "agent/config.py"


def read_rss_feeds(repo_root: Path) -> List[str]:
    """The RSS feed list, read from the workspace's own ``agent/config.py`` WITHOUT executing it.

    ``agent/config.py`` refuses to import unless ``CDB_JWT_SECRET`` is set (``sys.exit(1)`` at import time). The ingestor imports it only to
    read ``RSS_FEEDS``, and ``SystemExit`` is not an ``Exception``, so on a host without that secret every RSS source was lost. Ingestion
    never issues or validates a token, so the signing secret must not be handed to this process; the list is a literal and is read as data.
    Fails closed: anything that is not a non-empty list of http(s) URL strings raises (no silent fallback to a shorter list)."""
    path = Path(repo_root) / RSS_CONFIG_REL
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    except (OSError, SyntaxError, UnicodeDecodeError) as exc:
        raise ValueError(f"{RSS_CONFIG_REL} unreadable: {type(exc).__name__}") from None
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(x, ast.Name) and x.id == "RSS_FEEDS" for x in node.targets):
            try:
                value = ast.literal_eval(node.value)
            except (ValueError, SyntaxError):
                raise ValueError("RSS_FEEDS is not a literal") from None
            break
    else:
        raise ValueError("RSS_FEEDS is not defined")
    if not isinstance(value, list) or not value:
        raise ValueError("RSS_FEEDS must be a non-empty list")
    feeds: List[str] = []
    for url in value:
        parts = urlsplit(url) if isinstance(url, str) else None
        if parts is None or parts.scheme not in ("http", "https") or not parts.netloc or parts.username or parts.password:
            raise ValueError("RSS_FEEDS holds an entry that is not a plain http(s) URL")
        if url not in feeds:
            feeds.append(url)
    return feeds


@contextlib.contextmanager
def _config_module_with(feeds: List[str]) -> Iterator[None]:
    """For the duration of one call, ``import config`` resolves to a module that carries only ``RSS_FEEDS``."""
    prior = sys.modules.get("config")
    stub = types.ModuleType("config")
    stub.RSS_FEEDS = list(feeds)
    sys.modules["config"] = stub
    try:
        yield
    finally:
        if sys.modules.get("config") is stub:
            if prior is None:
                del sys.modules["config"]
            else:
                sys.modules["config"] = prior


def with_rss_feed_list(fn: Callable[[Any], List[Dict]], feeds: List[str]) -> Callable[[Any], List[Dict]]:
    def call(feed_state: Any) -> List[Dict]:
        with _config_module_with(feeds):
            return fn(feed_state)
    call.__wrapped__ = fn   # type: ignore[attr-defined]
    return call
ADMITTED_REL = "data/cache/nvd_admitted.json"


def provenance_summary(items: List[Dict[str, Any]]) -> Dict[str, Any]:
    """How many of ``items`` carry every mandatory provenance field (the exact M3 test, with the mandate enforcer's own field list), which fields are
    missing from the rest, and the newest ATTESTED publication instant among the complete ones. Observation only: nothing is changed or defaulted."""
    try:
        from agent.p0_provenance_upgrade import lacks_mandatory_provenance, required_provenance_fields     # the workspace's own modules
        required = required_provenance_fields()
    except (ImportError, OSError, ValueError, SyntaxError):
        return {"evaluated": False}
    missing: Dict[str, int] = {}
    complete, newest = 0, ""
    for it in items:
        lacking = lacks_mandatory_provenance(it, required) if isinstance(it, dict) else list(required)
        for f in lacking:
            missing[f] = missing.get(f, 0) + 1
        if not lacking:
            complete += 1
            newest = max(newest, str(it.get("publication_timestamp") or ""))
    return {"evaluated": True, "total": len(items), "complete": complete, "missing_by_field": dict(sorted(missing.items())),
            "newest_attested_publication": newest or None}


@dataclass
class CollectConfig:
    sources: Tuple[str, ...] = tuple(n for n, _ in DEFAULT_SOURCES)
    per_source_timeout_s: float = 120.0
    stage_timeout_s: float = 900.0
    enrichment_timeout_s: float = 120.0
    epss_enrichment: bool = True
    min_healthy_sources: int = 3
    required_sources: Tuple[str, ...] = ()
    nvd_enabled: bool = True
    nvd: Dict[str, Any] = field(default_factory=dict)
    nvd_backlog_block_hours: float = 72.0
    target_dominance_pct: float = 45.0
    nvd_admission_cap_per_run: int = 500
    deferral_expiry_hours: float = 72.0
    allow_no_new: bool = False
    source_credentials: Dict[str, str] = field(default_factory=lambda: dict(DEFAULT_SOURCE_CREDENTIALS))   # source -> env var NAME it needs

    @classmethod
    def from_dict(cls, d: Optional[Dict[str, Any]]) -> "CollectConfig":
        d = dict(d or {})
        extra = set(d) - {f.name for f in fields(cls)}
        if extra:
            raise ValueError(f"collect config: unknown keys {sorted(extra)}")
        for k in ("sources", "required_sources"):
            if k in d:
                d[k] = tuple(d[k])
        cfg = cls(**d)
        if not isinstance(cfg.source_credentials, dict) or any(not isinstance(k, str) or not isinstance(v, str) or not v.isidentifier()
                                                              for k, v in cfg.source_credentials.items()):
            raise ValueError("collect config: source_credentials must map a source name to an environment variable NAME (never a value)")
        NvdConfig.from_dict(cfg.nvd)
        if cfg.min_healthy_sources < 1:
            raise ValueError("collect config: min_healthy_sources must be >= 1 (a feed with no healthy source is not intelligence)")
        return cfg


def _bounded(fn: Callable[[], Any], timeout_s: float) -> Tuple[str, Any]:
    """Run ``fn`` in a daemon thread. ('ok', value) | ('error', message) | ('timeout', None). A timed-out call is abandoned."""
    box: Dict[str, Any] = {}

    def target() -> None:
        try:
            box["value"] = fn()
        except BaseException as exc:  # noqa: BLE001 - a source may raise anything; it must not take the stage down
            box["error"] = f"{type(exc).__name__}: {str(exc)[:200]}"

    t = threading.Thread(target=target, daemon=True)
    t.start()
    t.join(timeout_s)
    if t.is_alive():
        return "timeout", None
    return ("error", box["error"]) if "error" in box else ("ok", box.get("value"))


class Admitted:
    """Ledger of NVD CVEs already admitted to the manifest (so deferral drains and nothing is offered twice)."""

    def __init__(self, path: Path):
        self.path = Path(path)
        d = read_json_or(self.path, {})
        self.ids: Dict[str, str] = dict(d.get("ids", {})) if isinstance(d, dict) else {}

    def add(self, ids: List[str], when: datetime) -> None:
        for i in ids:
            self.ids[i] = iso(when)

    def save(self, keep_days: int = 45, now: Optional[datetime] = None) -> None:
        now = now or utcnow()
        cut = now - timedelta(days=keep_days)
        self.ids = {k: v for k, v in self.ids.items() if (parse_iso(v) or now) >= cut}
        atomic_write_json(self.path, {"schema": "cdb_nvd_admitted/1", "ids": self.ids})


def run_collection(repo_root: Path, state_dir: Path, cfg: CollectConfig, *, collectors: Optional[Dict[str, Callable[[Any], List[Dict]]]] = None,
                   transport=default_transport, clock: Callable[[], datetime] = utcnow, sleep=None, monotonic=None,
                   api_key: str = "", adopt_since: Optional[datetime] = None, ingestor: Any = None) -> Dict[str, Any]:
    import time
    mono = monotonic or time.monotonic
    t0 = mono()
    now = clock()
    ing = ingestor or load_ingestor(repo_root)
    feed_state, dedup, stats = ing.FeedState().load(), ing._IngestorDedup().load(), ing.SourceStats()
    before_manifest = list(ing._load_manifest())      # the state this run inherited: diversity is judged against it (a ratchet), not in isolation
    ev: Dict[str, Any] = {"schema": SCHEMA, "started_at": iso(now), "sources": {}, "reasons": [], "warnings": []}
    new_items: List[Dict[str, Any]] = []

    table = dict(DEFAULT_SOURCES)
    resolved = collectors if collectors is not None else {n: getattr(ing, table[n]) for n in cfg.sources if n in table}
    if collectors is None and "rss_feeds" in resolved:
        try:
            feeds = read_rss_feeds(repo_root)
        except ValueError as exc:                                     # fail closed: the source is reported failed, never silently shortened
            ev["rss_feed_list"] = {"origin": RSS_CONFIG_REL, "error": str(exc)}
            def failed(_fs: Any, _why: str = str(exc)) -> List[Dict]:
                raise RuntimeError(f"RSS feed list unavailable: {_why}")
            resolved["rss_feeds"] = failed
        else:
            ev["rss_feed_list"] = {"origin": RSS_CONFIG_REL, "count": len(feeds), "sha256": hashlib.sha256("\n".join(feeds).encode("utf-8")).hexdigest()}
            resolved["rss_feeds"] = with_rss_feed_list(resolved["rss_feeds"], feeds)
    for name in cfg.sources:
        fn = resolved.get(name)
        rec: Dict[str, Any] = {"status": "skipped", "reason_code": "NOT_CONFIGURED", "items": 0, "seconds": 0.0, "healthy": False,
                               "health_class": classify_source_health("NOT_CONFIGURED")}
        ev["sources"][name] = rec
        if fn is None:
            continue
        if mono() - t0 >= cfg.stage_timeout_s:
            rec.update(status="skipped", reason_code="SKIPPED_STAGE_BUDGET", health_class=classify_source_health("SKIPPED_STAGE_BUDGET"))
            continue
        snap = ing.FeedState()
        snap._path, snap._state = feed_state._path, copy.deepcopy(feed_state._state)
        s0 = mono()
        outcome, value = _bounded(lambda f=fn, st=snap: f(st), min(cfg.per_source_timeout_s, max(1.0, cfg.stage_timeout_s - (mono() - t0))))
        rec["seconds"] = round(mono() - s0, 2)
        if outcome == "ok" and isinstance(value, list):
            for key, entry in (snap._state.get("sources") or {}).items():       # adopt this source's cursors only on success
                feed_state._state.setdefault("sources", {})[key] = entry
            ing._record_source_outcome(stats, feed_state, name, value)
            reason = stats.sources[name]["reason_code"]
            cred_env = cfg.source_credentials.get(name)
            # only for the real collectors: injected test collectors carry no credential contract
            cred_missing = bool(cred_env) and collectors is None and not value and not _credential_present(cred_env, ing)
            hc = classify_source_health(reason, len(value), credential_missing=cred_missing)
            rec.update(status="ok", reason_code=reason, items=len(value), health_class=hc, healthy=hc in HEALTHY_CLASSES,
                       provenance=provenance_summary(value))
            if cred_missing:
                rec["detail"] = f"{cred_env} is not set: the collector was skipped, so this source contributed nothing (value never logged)"
                ev["warnings"].append(f"source {name} skipped: credential {cred_env} is not set (it is not counted as healthy)")
            new_items.extend(value)
        elif outcome == "timeout":
            stats.record(name, 0, 0, 0, error=True, reason_code="TIMEOUT")
            feed_state.set_reason_code(name, "TIMEOUT")
            rec.update(status="timeout", reason_code="TIMEOUT", health_class=classify_source_health("TIMEOUT"))
        else:
            stats.record(name, 0, 0, 0, error=True, reason_code="UNEXPECTED_ERROR")
            feed_state.set_reason_code(name, "UNEXPECTED_ERROR")
            rec.update(status="error", reason_code="UNEXPECTED_ERROR", health_class=classify_source_health("UNEXPECTED_ERROR"),
                       detail=str(value)[:200] if value else "bad return type")

    # ---------------------------------------------------------------- NVD (segmented recovery)
    nvd_ev: Dict[str, Any] = {"enabled": cfg.nvd_enabled}
    if cfg.nvd_enabled:
        nvd_root = Path(state_dir) / "nvd"
        rec_obj = NvdRecovery(NvdConfig.from_dict(cfg.nvd), nvd_root, ingestor=ing, transport=transport, clock=clock, sleep=sleep,
                              monotonic=monotonic, api_key=api_key)
        report = rec_obj.run(adopt_since=adopt_since, adopt_feed_state=feed_state._path if feed_state._path.exists() else None)
        nvd_ev.update(report.as_dict())
        # The admitted-ledger travels WITH the manifest (same state generation): if the generation is discarded the ledger is
        # discarded too, so a recovered CVE can never be recorded as admitted while missing from the published manifest.
        store, ledger = NvdStore(nvd_root), Admitted(Path(repo_root) / ADMITTED_REL)
        horizon = now - timedelta(hours=cfg.deferral_expiry_hours)
        eligible = [i for i in store.items_between(horizon, now) if (i.get("cves") or [""])[0] not in ledger.ids
                    and (ing._parse_ts(i.get("published_at", "")) or now) >= horizon]
        expired = [i for i in store.items_between(now - timedelta(days=30), horizon) if (i.get("cves") or [""])[0] not in ledger.ids]
        base = list(ing._load_manifest()) + [i for i in new_items]
        admit, defer, shape = diversity.shape_backlog(base, eligible, diversity.extract_domain("https://nvd.nist.gov/"),
                                                      cfg.target_dominance_pct, cfg.nvd_admission_cap_per_run)
        nvd_ev.update(shaping=shape, expired_unadmitted=len(expired), deferred=len(defer))
        new_items.extend(admit)
        healthy = report.state in (STATE_CONVERGED, STATE_CONVERGING)
        reason = ("OK" if admit or healthy else (report.failures[-1]["reason"] if report.failures else "NVD_STALLED"))
        if report.state == "STUCK":
            reason = "NVD_STUCK"
        stats.record(NVD_KEY, len(admit), len(admit), len(defer), error=not healthy, reason_code=reason)
        feed_state.set_reason_code(NVD_KEY, reason)
        newest = max((ing._parse_ts(i.get("published_at", "")) for i in admit if ing._parse_ts(i.get("published_at", ""))), default=None)
        if newest:
            feed_state.update_last_seen(NVD_KEY, newest)
        ev["sources"][NVD_KEY] = {"status": "ok" if healthy else "degraded", "reason_code": reason, "items": len(admit),
                                  "seconds": 0.0, "healthy": healthy, "provenance": provenance_summary(admit),
                                  "health_class": (("HEALTHY_WITH_NEW_RECORDS" if admit else "HEALTHY_ZERO_OUTPUT") if healthy
                                                   else classify_source_health(reason, len(admit)))}
        nvd_admitted_ids = [(i.get("cves") or [""])[0] for i in admit]
    else:
        nvd_admitted_ids, ledger = [], None
    ev["nvd"] = nvd_ev

    # ---------------------------------------------------------------- bounded, targeted provenance recovery (state-neutral)
    # Recent NVD entries (already in the manifest, or admitted this run from segments cached before evidence capture existed) that lack
    # source-native evidence are re-fetched from NVD itself, in their own budget. The result can only FILL missing evidence of an entry that is
    # provably the same record; it never adds, overwrites, rebases a timestamp or counts as new intelligence.
    upgrades: List[Dict[str, Any]] = []
    prov_ev: Dict[str, Any] = {"enabled": False, "stop_reason": "nvd_disabled"}
    if cfg.nvd_enabled:
        if not hasattr(ing, "LAST_MERGE_STATS"):
            prov_ev = {"enabled": True, "stop_reason": "workspace_ingestor_without_provenance_upgrade"}
            ev["warnings"].append("workspace ingestor predates provenance upgrades; recent evidence-less NVD records stay withheld")
        else:
            try:
                upgrades, prov_ev = rec_obj.recover_provenance(list(ing._load_manifest()) + new_items, now)
                if upgrades:
                    from agent.p0_provenance_upgrade import apply_provenance_upgrades        # the workspace's module (ing put its root on sys.path)
                    prov_ev["applied_to_new_items"] = apply_provenance_upgrades(new_items, upgrades)
            except Exception as exc:                                    # soft: the cycle continues, the records simply stay withheld
                upgrades, prov_ev = [], {"enabled": True, "stop_reason": "error", "error": f"{type(exc).__name__}: {exc}"}
                ev["warnings"].append(f"provenance recovery failed ({prov_ev['error']}); recent evidence-less NVD records stay withheld")
    nvd_ev["provenance_recovery"] = prov_ev

    # ---------------------------------------------------------------- enrichment (soft) + merge
    if cfg.epss_enrichment and new_items and hasattr(ing, "enrich_with_epss"):
        outcome, value = _bounded(lambda: ing.enrich_with_epss(new_items), cfg.enrichment_timeout_s)
        ev["epss"] = {"outcome": outcome, "enriched": value if outcome == "ok" else 0}
        if outcome != "ok":
            ev["warnings"].append(f"EPSS enrichment {outcome}; continuing without it")
    added, skipped = (ing._merge_into_manifest(new_items, dedup, provenance_upgrades=upgrades) if upgrades
                      else ing._merge_into_manifest(new_items, dedup))
    if upgrades:
        prov_ev["applied_to_manifest"] = (getattr(ing, "LAST_MERGE_STATS", {}) or {}).get("provenance_upgrade", {})
    if ledger is not None:
        ledger.add(nvd_admitted_ids, now)          # only after the manifest write; a crash in between is re-deduped next run
        ledger.save(now=now)
    feed_state.save()
    dedup.save()

    # ---------------------------------------------------------------- verdict
    manifest = ing._load_manifest()
    th = diversity.load_thresholds(repo_root)
    div = diversity.assess(before_manifest, manifest, th)
    healthy_names = sorted(n for n, r in ev["sources"].items() if r["healthy"])
    ev.update(items_candidate=len(new_items), manifest_added=added, manifest_dedup_skipped=skipped, manifest_total=len(manifest),
              healthy_sources=healthy_names, diversity=div, provenance=provenance_summary(new_items))
    pubs = [ing._parse_ts(i.get("published_at", "")) for i in manifest]
    pubs = [p for p in pubs if p]
    ev["newest_source_item_at"] = iso(max(pubs)) if pubs else None
    if len(healthy_names) < cfg.min_healthy_sources:
        ev["reasons"].append(f"only {len(healthy_names)} healthy source(s); minimum {cfg.min_healthy_sources}")
    for req in cfg.required_sources:
        if req not in healthy_names:
            ev["reasons"].append(f"required source {req} is not healthy")
    if cfg.nvd_enabled and nvd_ev.get("backlog_seconds_after", 0) > cfg.nvd_backlog_block_hours * 3600:
        ev["reasons"].append(f"NVD backlog {nvd_ev['backlog_seconds_after'] / 3600:.1f} h exceeds the {cfg.nvd_backlog_block_hours} h publication block")
    if added == 0 and not cfg.allow_no_new:
        ev["reasons"].append("NO_NEW_INTELLIGENCE: nothing new was added; the feed would only be re-stamped (freshness is never fabricated)")
    if div["gate"] == "BLOCK":
        ev["reasons"].append("source diversity: " + "; ".join(div["blocking_violations"]))
    elif div["gate"] == "HEALING":
        ev["warnings"].append("source diversity was already out of bounds in the inherited state and this run did not worsen it (converging; "
                              "the candidate is still judged on its own outputs): " + "; ".join(div["inherited_violations"]))
    ev["warnings"].extend(div["warnings"])
    if cfg.nvd_enabled and nvd_ev.get("state") in ("STALLED", "STUCK"):
        ev["warnings"].append(f"NVD recovery {nvd_ev['state']}: {nvd_ev.get('stop_reason')}")
    ev["status"] = "BLOCKED" if ev["reasons"] else "HEALTHY"
    ev["finished_at"] = iso(clock())
    ev["stage_seconds"] = round(mono() - t0, 2)
    return ev
