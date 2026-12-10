"""Customer-facing fetch-back verification: after a publication, fetch the candidate's files from the PUBLIC origin exactly as a
customer would and compare bytes (SHA-256) with the sealed candidate manifest.

Outcomes (exit codes in ``exitcodes.py``):

* VERIFIED  - every checked file is served with the expected bytes                      -> 0
* PARTIAL   - some files match the new candidate and others do not (mixed state)        -> 12 PARTIAL_PUBLICATION (HOLD)
* FAILED    - nothing matches (nothing was published, wrong content, or unreachable)     -> 13 VERIFICATION_FAILED

Never a success without a matching public fetch. HTTPS only, allowlisted host, redirects refused, bounded size/time. The caller supplies ``fetch`` in tests; the default uses
urllib. CDN propagation is handled with bounded retries of only the files that did not match yet - the cache is never busted, because the point is to see what customers see.

Restricted paths (v3, restricted-surface policy 1.x). A candidate path the gateway governs as paid-only intelligence (``is_restricted_path``: the three report catalog files and every
``reports/`` page except the retired sitemap) is NEVER fetched anonymously for its bytes, and an anonymous 200 on it is a SECURITY FAILURE (``PROTECTED_EXPOSED``), not a match.
Anonymous reads of such a path must be refused (401/403: recorded, expected). Byte-for-byte read-back of it uses ``VerifyConfig.credential`` - an approved PAID key the caller took from
protected custody (the CLI reads it from an environment variable BY NAME; the value is never an argument, never logged, never written to the result, and is sent only to the
allowlisted HTTPS host). Without a credential those files are reported ``IDENTITY_PENDING`` and the verdict is ``IDENTITY_REQUIRED`` (exit 13): the public files verified, the restricted
ones were not read back. The retired report sitemap must answer 410 (``RETIRED_GONE``). Default behaviour for every other path is unchanged.
"""
from __future__ import annotations

import hashlib
import random
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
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


def default_fetch_factory(allowed_hosts: Sequence[str], timeout_s: float = 20.0, max_bytes: int = 16 * 1024 * 1024, headers: Optional[Dict[str, str]] = None) -> Fetch:
    opener = urllib.request.build_opener(_NoRedirect)
    extra = dict(headers or {})

    def fetch(url: str) -> Tuple[int, bytes]:
        u = urllib.parse.urlsplit(url)
        if u.scheme != "https" or u.hostname not in allowed_hosts or u.username or u.password or u.port not in (None, 443):
            raise ValueError("refusing to fetch a URL outside the HTTPS allowlist")
        req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "*/*", **extra})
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
    credential: Optional[str] = field(default=None, repr=False)   # an approved PAID key from protected custody; never serialised, never logged


RESTRICTED_EXACT_FILES = ("api/reports/index.json", "api/reports/latest.json", "api/reports/stats.json")   # mirrors RESTRICTED_EXACT_SURFACES' file-backed members (a test pins parity)
# Paid-only intelligence feeds the owner classified in restricted-surface policy 1.2.0 (OD-1..OD-4): the ``.json`` members of RESTRICTED_EXACT_SURFACES that are also candidate file paths
# (a test pins exact parity). Unlike RESTRICTED_EXACT_FILES an anonymous 200 is NOT a failure here (a gateway older than 1.2.0, or a fixture, still serves them): it is compared
# byte-for-byte as before. What changes is only the answer the policy REQUIRES, an anonymous 401/403: that is "identity needed for read-back", never "missing or blocked".
PAID_FEED_FILES = ("api/feed.json", "feed.json", "latest.json", "api/v1/intel/latest.json", "api/v1/intel/apex.json", "api/v1/intel/ai_summary.json",
                   "api/v1/intel/detection_rules_manifest.json")
REPORT_PREFIX = "reports/"
RETIRED_REPORT_SITEMAP = "reports/sitemap.xml"


def is_restricted_path(rel: str) -> bool:
    """Would the gateway refuse an anonymous read of this candidate path? Mirrors ``restricted-surface-policy.js`` (``classifySurface``); ``/reports/pdf/`` is paid by its own handler."""
    if rel in RESTRICTED_EXACT_FILES:
        return True
    return rel.startswith(REPORT_PREFIX) and rel != RETIRED_REPORT_SITEMAP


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


FINAL_STATUSES = frozenset({"MATCH", "PROTECTED_MATCH", "RETIRED_GONE", "PROTECTED_EXPOSED", "IDENTITY_PENDING", "CREDENTIAL_REJECTED"})
OK_STATUSES = frozenset({"MATCH", "PROTECTED_MATCH", "RETIRED_GONE"})


def verify_published(candidate_dir: Path, cfg: VerifyConfig, *, fetch: Optional[Fetch] = None, sleep: Callable[[float], None] = time.sleep,
                     clock: Callable[[], datetime] = utcnow, fetch_auth: Optional[Fetch] = None) -> Dict[str, Any]:
    v = C.verify(candidate_dir)
    if not v["ok"]:
        return {"schema": "cdb_fetchback/1", "status": "FAILED", "reason": f"CANDIDATE_INTEGRITY:{v['reason']}", "files": [], "published": False}
    m = v["manifest"]
    if m.get("synthetic"):
        return {"schema": "cdb_fetchback/1", "status": "FAILED", "reason": "SYNTHETIC_CANDIDATE_CANNOT_BE_PUBLISHED", "files": [], "published": False}
    fetch = fetch or default_fetch_factory(cfg.allowed_hosts, max_bytes=cfg.max_bytes)
    if fetch_auth is None and cfg.credential:
        fetch_auth = default_fetch_factory(cfg.allowed_hosts, max_bytes=cfg.max_bytes, headers={"X-API-Key": cfg.credential})
    chosen = select_files(m, cfg.max_files)
    state: Dict[str, Dict[str, Any]] = {}
    for f in chosen:
        row: Dict[str, Any] = {"path": f["path"], "expected_sha256": f["sha256"], "status": "PENDING", "http": None, "attempts": 0}
        if f["path"] == RETIRED_REPORT_SITEMAP:
            row["access"] = "retired"
        elif is_restricted_path(f["path"]):
            row["access"] = "restricted"
        else:
            row["access"] = "public"
            if f["path"] in PAID_FEED_FILES:
                row["paid_feed"] = True        # public until the gateway answers 401/403, then restricted (resolved per attempt)
        state[f["path"]] = row
    started = clock()
    for attempt in range(1, cfg.attempts + 1):
        pending = [p for p, s in state.items() if s["status"] not in FINAL_STATUSES]
        if not pending:
            break
        for p in pending:
            s = state[p]
            s["attempts"] = attempt
            code, body = fetch(_url(cfg.base_url, p))
            s["http"] = code
            if s.get("paid_feed"):
                s["access"] = "restricted" if code in (401, 403) else "public"
            if s["access"] == "retired":
                s["status"] = "RETIRED_GONE" if code == 410 else ("UNREACHABLE" if code in (0, 429) or code >= 500 else "RETIRED_STILL_SERVED")
            elif s["access"] == "restricted":
                # An anonymous 200 on a paid-only path is a confidentiality failure; its body is never compared or kept. A 401/403 is the REQUIRED answer.
                if code == 200:
                    s["status"] = "PROTECTED_EXPOSED"
                elif code in (401, 403):
                    s["anonymous_http"] = code
                    if fetch_auth is None:
                        s["status"] = "IDENTITY_PENDING"
                    else:
                        acode, abody = fetch_auth(_url(cfg.base_url, p))
                        s["authenticated_http"] = acode
                        if acode == 200 and len(abody) <= cfg.max_bytes:
                            digest = hashlib.sha256(abody).hexdigest()
                            s["status"] = "PROTECTED_MATCH" if digest == s["expected_sha256"] else "DIFFERENT"
                            s["observed_sha256"] = digest
                        elif acode in (401, 403):
                            s["status"] = "CREDENTIAL_REJECTED"                         # the supplied identity is not an entitlement: say so, never "missing"
                        else:
                            s["status"] = "UNREACHABLE" if acode in (0, 429) or acode >= 500 else "MISSING_OR_BLOCKED"
                else:
                    s["status"] = "UNREACHABLE" if code in (0, 429) or code >= 500 else "MISSING_OR_BLOCKED"
            elif code == 200 and len(body) <= cfg.max_bytes:
                digest = hashlib.sha256(body).hexdigest()
                s["status"] = "MATCH" if digest == s["expected_sha256"] else "DIFFERENT"
                s["observed_sha256"] = digest
            else:
                s["status"] = "UNREACHABLE" if code in (0, 429) or code >= 500 else "MISSING_OR_BLOCKED"
        if all(s["status"] in FINAL_STATUSES for s in state.values()):
            break
        if attempt < cfg.attempts:
            sleep(cfg.wait_s)
    rows = sorted(state.values(), key=lambda r: r["path"])
    good = sum(1 for r in rows if r["status"] in OK_STATUSES)
    exposed = [r["path"] for r in rows if r["status"] == "PROTECTED_EXPOSED"]
    pending_identity = sum(1 for r in rows if r["status"] == "IDENTITY_PENDING")
    rejected = sum(1 for r in rows if r["status"] == "CREDENTIAL_REJECTED")
    if exposed:
        status, reason = "FAILED", "RESTRICTED_PATH_ANONYMOUSLY_READABLE"
    elif good == len(rows):
        status, reason = "VERIFIED", "ALL_CHECKED_FILES_MATCH"
    elif rejected and good + rejected == len(rows):
        status, reason = "FAILED", "CREDENTIAL_REJECTED_BY_THE_GATEWAY"
    elif pending_identity and good + pending_identity == len(rows):
        status, reason = "IDENTITY_REQUIRED", f"{good}/{len(rows)} files verified; {pending_identity} restricted file(s) were refused anonymously (required) and need an approved paid identity for read-back"
    elif good:
        status, reason = "PARTIAL", f"{good}/{len(rows)} files match the candidate; the rest differ or are unreachable"
    else:
        status, reason = "FAILED", "NO_CHECKED_FILE_MATCHES_THE_CANDIDATE"
    return {"schema": "cdb_fetchback/1", "status": status, "reason": reason, "candidate_id": m["candidate_id"], "slot": m["slot"],
            "checked": len(rows), "total_files": len(m["files"]), "matched": good, "started_at": iso(started), "finished_at": iso(clock()),
            "base_host": urllib.parse.urlsplit(cfg.base_url).hostname, "files": rows, "published": False,
            "identity": {"credential_supplied": bool(cfg.credential or fetch_auth), "restricted_checked": sum(1 for r in rows if r["access"] == "restricted"),
                         "restricted_exposed": exposed[:20], "identity_pending": pending_identity},
            "note": "VERIFIED means the sampled/critical files serve the candidate's exact bytes (restricted files only to an approved paid identity). It says nothing about files outside the sample."}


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
