"""Read-only live reads for the AUTHORIZED host: probe the public routes, fetch the one R2 object the Worker reads. Both feed ``diagnose.py``; neither writes anything remote.

* ``probe`` performs anonymous ``GET`` requests to the five canonical-dependent public routes of the production origin (no credential, no cookie, no customer identity), keeps only
  whitelisted, validated response fields (``diagnose.sanitize_body``) and the time of each response, and derives the host clock's offset from the origin's ``Date`` header. The
  response body is never stored.
* ``fetch_object`` reads ONE object with the AWS CLI the repository's own R2 helpers already use (``scripts/r2_reports_verifier.py::_get_object_bytes`` pattern:
  ``aws s3api get-object --endpoint-url https://<account>.r2.cloudflarestorage.com``), with the credential model they already use: ``CF_ACCOUNT_ID``, ``AWS_ACCESS_KEY_ID`` and
  ``AWS_SECRET_ACCESS_KEY`` inherited BY NAME from the process environment. Presence is checked, values are never read into output, logged or written. The bucket and key are derived from
  the Worker's own source (``wrangler.toml`` binding ``INTEL_R2`` and ``LATEST_JSON_KEY`` in ``index.js``), not typed in. A failed read is classified from a closed set; the CLI's
  stderr text is never kept.

Neither function is exercised against production by the repository's tests (the sandbox cannot reach it and holds no credential); they are tested with injected transports.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import diagnose as D
from .util import iso, parse_iso, utcnow

ALLOWED_HOSTS = ("intel.cyberdudebivash.com",)
DEFAULT_BASE_URL = "https://intel.cyberdudebivash.com"
MAX_BODY = 2 * 1024 * 1024
USER_AGENT = "cdb-gateway-diagnostic/1"
CRED_NAMES = ("CF_ACCOUNT_ID", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY")
_ACCOUNT_RE = re.compile(r"^[0-9a-f]{32}$")
_ENV_ALLOW = ("PATH", "SYSTEMROOT", "SystemRoot", "WINDIR", "COMSPEC", "TEMP", "TMP", "TMPDIR", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "LANG", "LC_ALL")

Fetch = Callable[[str, float], Tuple[int, Dict[str, str], bytes]]


class TransportError(RuntimeError):
    def __init__(self, token: str):
        super().__init__(token)
        self.token = token


def _default_fetch(url: str, timeout: float) -> Tuple[int, Dict[str, str], bytes]:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json", "Cache-Control": "no-cache"}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:                       # noqa: S310 (https and an allow-listed host are enforced by the caller)
            return r.status, {k.lower(): v for k, v in r.headers.items()}, r.read(MAX_BODY + 1)[:MAX_BODY]
    except urllib.error.HTTPError as e:                                               # a 4xx/5xx IS the observation
        return e.code, {k.lower(): v for k, v in e.headers.items()}, e.read(MAX_BODY + 1)[:MAX_BODY]
    except TimeoutError:
        raise TransportError("TIMEOUT") from None
    except (urllib.error.URLError, OSError) as e:
        reason = str(getattr(e, "reason", e)).lower()
        raise TransportError("TLS_ERROR" if "ssl" in reason or "certificate" in reason else "UNREACHABLE") from None


def _validate_base(base_url: str) -> str:
    u = urllib.parse.urlsplit(base_url)
    if u.scheme != "https" or u.hostname not in ALLOWED_HOSTS or u.port is not None or u.username or u.password or u.query or u.fragment or u.path not in ("", "/"):
        raise ValueError("base URL must be https://<allow-listed production host> with no credentials, port, path or query")
    return f"https://{u.hostname}"


def probe(base_url: str = DEFAULT_BASE_URL, *, fetch: Fetch = _default_fetch, clock: Callable[[], datetime] = utcnow, timeout: float = 20.0) -> Dict[str, Any]:
    """Anonymous read-only GET of every canonical-dependent route. Returns a ``cdb_gateway_observation/1`` document (sanitised)."""
    base = _validate_base(base_url)
    obs: List[Dict[str, Any]] = []
    skews: List[float] = []
    for route in D.ROUTES:
        url = f"{base}{route}?cdb_diag={int(clock().timestamp() * 1000)}"               # the repository's existing cache-bust convention (public_feed_freshness_gate.py)
        entry: Dict[str, Any] = {"route": route, "observed_at": iso(clock()), "http_status": 0, "transport_error": None, "body": {}}
        try:
            status, headers, body = fetch(url, timeout)
        except TransportError as e:
            entry["transport_error"] = e.token
            entry["http_status"] = 599
            obs.append(entry)
            continue
        entry["observed_at"] = iso(clock())
        entry["http_status"] = int(status)
        date = headers.get("date")
        if date:
            try:
                skews.append((clock() - parsedate_to_datetime(date).astimezone(timezone.utc)).total_seconds())
            except (TypeError, ValueError):
                pass
        try:
            entry["body"] = D.sanitize_body(json.loads(body.decode("utf-8")))
        except (ValueError, UnicodeDecodeError):
            entry["body"] = {}
        obs.append(entry)
    skew = sorted(skews)[len(skews) // 2] if skews else None
    return {"schema": D.OBS_SCHEMA, "base": urllib.parse.urlsplit(base).hostname, "clock_skew_seconds": round(skew, 3) if skew is not None else None, "observations": obs}


def read_binding(repo: Path) -> Dict[str, str]:
    """The bucket and key the PRODUCTION Worker reads, taken from its own source. The top-level and ``[env.production]`` bindings must agree; if they do not, nothing is guessed."""
    wr = tomllib.loads((Path(repo) / "workers/intel-gateway/wrangler.toml").read_text(encoding="utf-8"))

    def bucket(rows: Any) -> Optional[str]:
        return next((b.get("bucket_name") for b in (rows or []) if isinstance(b, dict) and b.get("binding") == "INTEL_R2"), None)
    top, prod = bucket(wr.get("r2_buckets")), bucket(((wr.get("env") or {}).get("production") or {}).get("r2_buckets"))
    if top and prod and top != prod:
        raise ValueError("the top-level and production INTEL_R2 bindings differ")
    b = prod or top
    m = re.search(r'^const\s+LATEST_JSON_KEY\s*=\s*"([^"]+)"', (Path(repo) / "workers/intel-gateway/src/index.js").read_text(encoding="utf-8"), re.M)
    if not b or not m:
        raise ValueError("cannot derive the Worker's R2 bucket/key from its source")
    return {"binding": "INTEL_R2", "bucket": b, "key": m.group(1), "binding_source": "env.production" if prod else "top-level"}


def _env(cred: Dict[str, str]) -> Dict[str, str]:
    env = {k: os.environ[k] for k in _ENV_ALLOW if k in os.environ}
    env.update(cred)
    env.update({"AWS_DEFAULT_REGION": "auto", "AWS_PAGER": "", "AWS_EC2_METADATA_DISABLED": "true", "AWS_RETRY_MODE": "standard", "AWS_MAX_ATTEMPTS": "2"})
    return env


def _classify(stderr: str) -> str:
    s = (stderr or "").lower()
    if re.search(r"\b404\b|nosuchkey|not found", s):
        return "MISSING"
    if re.search(r"invalidaccesskeyid|signaturedoesnotmatch|unauthorized|\b401\b", s):
        return "CREDENTIAL_REJECTED"
    if re.search(r"accessdenied|access denied|forbidden|\b403\b", s):
        return "ACCESS_DENIED"
    if re.search(r"could not connect|connect timeout|timed out|name or service not known|getaddrinfo|connection reset|ssl", s):
        return "NETWORK_UNREACHABLE"
    return "AWS_CLI_ERROR"


def fetch_object(out_path: Path, *, repo: Path, runner: Callable[..., Any] = subprocess.run, which: Callable[[str], Optional[str]] = shutil.which,
                 environ: Optional[Dict[str, str]] = None, timeout: float = 90.0) -> Dict[str, Any]:
    """Read-only head-object then get-object of the Worker's canonical object into ``out_path``. Returns ``cdb_gateway_object_meta/1`` plus a closed-set ``reason`` on failure."""
    environ = os.environ if environ is None else environ
    out: Dict[str, Any] = {"schema": D.META_SCHEMA, "state": "fetch_failed", "bucket_binding": "INTEL_R2", "reason": None}
    try:
        b = read_binding(repo)
    except (OSError, ValueError, tomllib.TOMLDecodeError):
        return {**out, "reason": "WORKER_BINDING_UNREADABLE"}
    missing = [n for n in CRED_NAMES if not (environ.get(n) or "").strip()]
    if missing:
        return {**out, "reason": "CREDENTIALS_NOT_IN_ENVIRONMENT", "missing_names": missing}               # names only; values are never read into output
    acct = environ["CF_ACCOUNT_ID"].strip()
    if not _ACCOUNT_RE.match(acct):
        return {**out, "reason": "ACCOUNT_ID_MALFORMED"}
    aws = which("aws")
    if not aws:
        return {**out, "reason": "AWS_CLI_MISSING"}
    cred = {n: environ[n].strip() for n in CRED_NAMES}
    endpoint = f"https://{acct}.r2.cloudflarestorage.com"
    base = [aws, "s3api"]
    tail = ["--bucket", b["bucket"], "--key", b["key"], "--endpoint-url", endpoint]

    def run(cmd: List[str]) -> Any:
        try:
            return runner(cmd, capture_output=True, text=True, timeout=timeout, check=False, env=_env(cred))
        except subprocess.TimeoutExpired:
            return None
        except OSError:
            return None

    head = run([*base, "head-object", *tail, "--output", "json"])
    if head is None:
        return {**out, "reason": "AWS_CLI_TIMEOUT_OR_UNRUNNABLE"}
    if head.returncode != 0:
        kind = _classify(head.stderr)
        return {**out, "state": "missing", "reason": None} if kind == "MISSING" else {**out, "reason": kind}
    try:
        h = json.loads(head.stdout or "{}")
        length = int(h["ContentLength"])
        lm = h.get("LastModified")
        lm_iso = iso(parse_iso(lm) or datetime.fromisoformat(str(lm).replace("Z", "+00:00"))) if lm else None
    except (ValueError, KeyError, TypeError):
        return {**out, "reason": "HEAD_OUTPUT_UNPARSEABLE"}
    meta = {**out, "state": "empty" if length == 0 else "present", "content_length": length, "last_modified": lm_iso, "reason": None}
    if length == 0:
        return meta
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    get = run([*base, "get-object", *tail, str(out_path)])
    if get is None or get.returncode != 0 or not Path(out_path).is_file():
        return {**meta, "state": "fetch_failed", "reason": _classify(get.stderr) if get is not None else "AWS_CLI_TIMEOUT_OR_UNRUNNABLE"}
    if Path(out_path).stat().st_size != length:
        return {**meta, "state": "fetch_failed", "reason": "SIZE_MISMATCH"}
    if os.name != "nt":
        os.chmod(out_path, 0o600)
    return meta

