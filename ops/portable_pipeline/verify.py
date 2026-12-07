"""Customer-facing fetch-back verification: after a publication, fetch the candidate's files from the PUBLIC origin exactly as a
customer would and compare bytes (SHA-256) with the sealed candidate manifest.

Outcomes (exit codes in ``exitcodes.py``):

* VERIFIED  - every checked file is served with the expected bytes                      -> 0
* PARTIAL   - some files match the new candidate and others do not (mixed state)        -> 12 PARTIAL_PUBLICATION (HOLD)
* FAILED    - nothing matches (nothing was published, wrong content, or unreachable)     -> 13 VERIFICATION_FAILED

Never a success without a matching public fetch. No credentials: public GETs only, HTTPS only, allowlisted host, redirects refused,
bounded size/time. The caller supplies ``fetch`` in tests; the default uses urllib. CDN propagation is handled with bounded retries
of only the files that did not match yet - the cache is never busted, because the point is to see what customers see.
"""
from __future__ import annotations

import hashlib
import random
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import candidate as C
from .util import iso, utcnow

Fetch = Callable[[str], Tuple[int, bytes]]
DEFAULT_HOSTS = ("intel.cyberdudebivash.com",)
USER_AGENT = "cdb-portable-pipeline-verify/1"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):          # a redirect could move the check to a host the customer never sees
        return None


def default_fetch_factory(allowed_hosts: Sequence[str], timeout_s: float = 20.0, max_bytes: int = 16 * 1024 * 1024) -> Fetch:
    opener = urllib.request.build_opener(_NoRedirect)

    def fetch(url: str) -> Tuple[int, bytes]:
        u = urllib.parse.urlsplit(url)
        if u.scheme != "https" or u.hostname not in allowed_hosts or u.username or u.password or u.port not in (None, 443):
            raise ValueError("refusing to fetch a URL outside the HTTPS allowlist")
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*"})
        try:
            with opener.open(req, timeout=timeout_s) as r:
                return r.status, r.read(max_bytes + 1)[:max_bytes + 1]
        except urllib.error.HTTPError as e:
            return e.code, b""
        except (urllib.error.URLError, TimeoutError, OSError):
            return 0, b""
    return fetch


@dataclass
class VerifyConfig:
    base_url: str = "https://intel.cyberdudebivash.com"
    allowed_hosts: Tuple[str, ...] = DEFAULT_HOSTS
    max_files: int = 200                 # mandatory (critical) files + a deterministic sample of the rest
    attempts: int = 6                    # propagation retries for files that have not matched yet
    wait_s: float = 60.0
    max_bytes: int = 16 * 1024 * 1024


def _url(base: str, rel: str) -> str:
    return base.rstrip("/") + "/" + urllib.parse.quote(rel, safe="/._-~")


def select_files(manifest: Dict[str, Any], max_files: int) -> List[Dict[str, Any]]:
    """Critical files always; the rest as a deterministic sample keyed on the candidate id (reproducible across retries)."""
    files = manifest["files"]
    crit = set(manifest.get("critical_paths") or [])
    must = [f for f in files if f["path"] in crit]
    rest = [f for f in files if f["path"] not in crit]
    rnd = random.Random(manifest["candidate_id"])
    rnd.shuffle(rest)
    return must + sorted(rest[:max(0, max_files - len(must))], key=lambda f: f["path"])


def verify_published(candidate_dir: Path, cfg: VerifyConfig, *, fetch: Optional[Fetch] = None, sleep: Callable[[float], None] = time.sleep,
                     clock: Callable[[], datetime] = utcnow) -> Dict[str, Any]:
    v = C.verify(candidate_dir)
    if not v["ok"]:
        return {"schema": "cdb_fetchback/1", "status": "FAILED", "reason": f"CANDIDATE_INTEGRITY:{v['reason']}", "files": [], "published": False}
    m = v["manifest"]
    if m.get("synthetic"):
        return {"schema": "cdb_fetchback/1", "status": "FAILED", "reason": "SYNTHETIC_CANDIDATE_CANNOT_BE_PUBLISHED", "files": [], "published": False}
    fetch = fetch or default_fetch_factory(cfg.allowed_hosts, max_bytes=cfg.max_bytes)
    chosen = select_files(m, cfg.max_files)
    state: Dict[str, Dict[str, Any]] = {f["path"]: {"path": f["path"], "expected_sha256": f["sha256"], "status": "PENDING", "http": None, "attempts": 0}
                                       for f in chosen}
    started = clock()
    for attempt in range(1, cfg.attempts + 1):
        pending = [p for p, s in state.items() if s["status"] != "MATCH"]
        if not pending:
            break
        for p in pending:
            s = state[p]
            s["attempts"] = attempt
            code, body = fetch(_url(cfg.base_url, p))
            s["http"] = code
            if code == 200 and len(body) <= cfg.max_bytes:
                digest = hashlib.sha256(body).hexdigest()
                s["status"] = "MATCH" if digest == s["expected_sha256"] else "DIFFERENT"
                s["observed_sha256"] = digest
            else:
                s["status"] = "UNREACHABLE" if code in (0, 429) or code >= 500 else "MISSING_OR_BLOCKED"
        if all(s["status"] == "MATCH" for s in state.values()):
            break
        if attempt < cfg.attempts:
            sleep(cfg.wait_s)
    rows = sorted(state.values(), key=lambda r: r["path"])
    matched = sum(1 for r in rows if r["status"] == "MATCH")
    if matched == len(rows):
        status, reason = "VERIFIED", "ALL_CHECKED_FILES_MATCH"
    elif matched:
        status, reason = "PARTIAL", f"{matched}/{len(rows)} files match the candidate; the rest differ or are unreachable"
    else:
        status, reason = "FAILED", "NO_CHECKED_FILE_MATCHES_THE_CANDIDATE"
    return {"schema": "cdb_fetchback/1", "status": status, "reason": reason, "candidate_id": m["candidate_id"], "slot": m["slot"],
            "checked": len(rows), "total_files": len(m["files"]), "matched": matched, "started_at": iso(started), "finished_at": iso(clock()),
            "base_host": urllib.parse.urlsplit(cfg.base_url).hostname, "files": rows, "published": False,
            "note": "VERIFIED means the sampled/critical public files serve the candidate's exact bytes. It says nothing about files outside the sample."}


# Where each served object lives in a candidate (public path == manifest path). Overridable; an unlisted path is an error, never a guess.
DEFAULT_SERVING_PATHS = {"canonical": "api/feed.json", "latest": "api/v1/intel/latest.json", "pro": "api/v1/intel/latest_pro.json",
                         "apex": "api/v1/intel/apex.json", "top10": "api/v1/intel/top10.json"}


def candidate_expected_hashes(candidate_dir: Path, paths: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Expected SHA-256 of served objects, read from ONE verified candidate manifest (so every object is bound to the same generation).

    Used by ``serving.verify_serving`` through ``verify-serving --candidate``. Never fetches; refuses a tampered, unreadable or synthetic candidate.
    """
    v = C.verify(candidate_dir)
    if not v["ok"]:
        return {"ok": False, "reason": f"CANDIDATE_INTEGRITY:{v['reason']}", "hashes": {}}
    m = v["manifest"]
    if m.get("synthetic"):
        return {"ok": False, "reason": "SYNTHETIC_CANDIDATE_CANNOT_BIND_SERVING", "hashes": {}}
    by_path = {f["path"]: f["sha256"] for f in m["files"]}
    want = dict(DEFAULT_SERVING_PATHS)
    want.update(paths or {})
    hashes = {n: by_path[rel] for n, rel in want.items() if rel in by_path}
    missing = sorted(n for n, rel in want.items() if rel not in by_path)
    return {"ok": not missing, "reason": "OK" if not missing else "PATH_NOT_IN_CANDIDATE:" + ",".join(missing), "candidate_id": m["candidate_id"],
            "slot": m["slot"], "hashes": hashes}
