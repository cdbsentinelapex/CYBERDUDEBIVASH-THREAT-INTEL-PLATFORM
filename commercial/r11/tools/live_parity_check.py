#!/usr/bin/env python3
"""Read-only parity check: do the LIVE commercial pages equal the approved R11 bytes?

Single source of truth: ``commercial/r11/staged/MANIFEST.json`` (git blob id, SHA-256 and byte count of the eight R11
pages, plus the R10 blob each replaces). Nothing is copied into this file, so it cannot drift from the manifest.

What it does
    * anonymous ``GET`` only, one request per URL, no redirects followed, no cookies, no credentials, no payment, no
      form submission, no write of any kind;
    * only ``https://`` targets, or ``http://`` on a loopback address (used by the tests);
    * computes the git blob id of the served bytes exactly as received (no normalisation) and classifies each URL as
      ``R11`` (equals the approved blob), ``R10`` (equals the superseded blob: not yet deployed, or rolled back),
      ``OTHER`` (neither: an edge-injected snippet, a third build, an error page), ``REDIRECT`` or ``ERROR``;
    * counts the withheld contact strings (``8179881447``, ``wa.me``, ``tel:``) in each body, because the R11 pages
      carry none of them;
    * counts ``data-cfemail=`` markers (Cloudflare Email Address Obfuscation rewrites addresses with a per-request
      cipher, so a page that carries them can never be byte-pinned and shows the address only after Cloudflare script);
    * records ``cache-control``, ``cf-cache-status`` and ``age`` so a stale edge copy is visible;
    * makes TWO requests per URL. The parity pass sends ``Accept: */*`` and compares the bytes the deployment ships.
      The browser pass sends ``Accept: text/html`` and is informational: the Cloudflare edge was observed on
      2026-12-10 to add one 367-byte Web Analytics ``<script ... static.cloudflareinsights.com/beacon.min.js ...>``
      element to HTML answers for browser-style requests only (finding F3). The tool reports that delta and whether
      it is exactly that one element, so byte parity is never claimed on a normalised copy and the browser view is
      never mistaken for the shipped bytes.

Rows
    ``asset``  the nine URLs the protected deployment must change: ``/`` and the eight ``/<page>.html`` files.
    ``alias``  informational variants (``/index.html`` and the extensionless ``/<page>`` routes). They are reported,
               and gate the exit status only with ``--require-aliases``, because they may be served by a different origin
               than the ``.html`` assets (see ``docs/ops/R11_COMMERCIAL_DEPLOYMENT_HANDOFF_20261210.md``).

Exit status: 0 every asset row is ``R11``; 1 at least one asset row is not; 2 usage or manifest error.

    python commercial/r11/tools/live_parity_check.py https://intel.cyberdudebivash.com --aliases --out parity.json

A match proves byte parity of what was served to this request at this time. It does not prove the checkout, the
onboarding flow, the payment provider configuration or customer acceptance.
"""
from __future__ import annotations

import argparse
import hashlib
import http.client
import ipaddress
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple

SCHEMA = "cdb_r11_live_parity/1"
MANIFEST = Path(__file__).resolve().parents[1] / "staged" / "MANIFEST.json"
WITHHELD = ("8179881447", "wa.me", "tel:")
ROOT_PAGE = "public.html"          # "/" and "/index.html" are served from the homepage asset
TIMEOUT_SECONDS = 25
MAX_BYTES = 8 * 1024 * 1024
USER_AGENT = "cdb-r11-live-parity/1"
ACCEPT_IDENTITY = "*/*"
ACCEPT_BROWSER = "text/html"
# The one element the Cloudflare edge was observed to add; matching it exactly (and removing exactly one) is how the
# browser-view delta is attributed. Anything else in the delta is reported as unexplained.
CF_BEACON = re.compile(rb'<script[^>]*static\.cloudflareinsights\.com/beacon\.min\.js[^>]*></script>\n?')


def blob_sha1(data: bytes) -> str:
    """Git blob id of ``data`` (what ``git hash-object --stdin`` prints)."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def _loopback(host: str) -> bool:
    if host in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def validate_base(base: str) -> str:
    parts = urllib.parse.urlsplit(base)
    if parts.scheme not in ("https", "http") or not parts.hostname:
        raise ValueError("base URL must be https://host or http://loopback")
    if parts.scheme == "http" and not _loopback(parts.hostname):
        raise ValueError("plain http is allowed only for a loopback address")
    if parts.path not in ("", "/") or parts.query or parts.fragment or parts.username or parts.password:
        raise ValueError("base URL must be a bare origin (no path, query, fragment or credentials)")
    return f"{parts.scheme}://{parts.netloc}"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401 - urllib hook
        return None


def fetch(url: str, accept: str = ACCEPT_IDENTITY) -> Tuple[Optional[int], Mapping[str, str], bytes, Optional[str]]:
    """One anonymous GET. Returns (status, headers, body, error)."""
    opener = urllib.request.build_opener(_NoRedirect)
    request = urllib.request.Request(url, method="GET", headers={"User-Agent": USER_AGENT, "Accept": accept})
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            body = response.read(MAX_BYTES + 1)
            return response.status, {k.lower(): v for k, v in response.headers.items()}, body[:MAX_BYTES], None
    except urllib.error.HTTPError as exc:  # 3xx (no redirect handler), 4xx, 5xx still carry a body and headers
        try:
            body = exc.read(MAX_BYTES + 1)
        except Exception:  # pragma: no cover - defensive
            body = b""
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, body[:MAX_BYTES], None
    except (urllib.error.URLError, http.client.HTTPException, OSError, TimeoutError) as exc:
        return None, {}, b"", f"{type(exc).__name__}: {exc}"


def load_manifest(path: Path) -> Dict[str, Dict[str, Any]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    files = data.get("files")
    if not isinstance(files, dict) or not files:
        raise ValueError("manifest has no 'files' table")
    for name, entry in files.items():
        for key in ("git_blob_sha1", "r10_blob_sha1", "sha256", "bytes"):
            if key not in entry:
                raise ValueError(f"manifest entry {name!r} lacks {key!r}")
    if ROOT_PAGE not in files:
        raise ValueError(f"manifest lacks the homepage asset {ROOT_PAGE!r}")
    return files


def plan(files: Mapping[str, Mapping[str, Any]], include_aliases: bool) -> List[Dict[str, str]]:
    rows = [{"kind": "asset", "path": "/", "page": ROOT_PAGE}]
    rows += [{"kind": "asset", "path": f"/{name}", "page": name} for name in sorted(files)]
    if include_aliases:
        rows.append({"kind": "alias", "path": "/index.html", "page": ROOT_PAGE})
        rows += [{"kind": "alias", "path": f"/{name[:-5]}", "page": name} for name in sorted(files) if name != ROOT_PAGE]
    return rows


def classify(row: Mapping[str, str], status: Optional[int], body: bytes, error: Optional[str],
             files: Mapping[str, Mapping[str, Any]]) -> Tuple[str, str]:
    served = blob_sha1(body) if status is not None else ""
    if error is not None:
        return "ERROR", served
    if status is not None and 300 <= status < 400:
        return "REDIRECT", served
    if status != 200:
        return "OTHER", served
    entry = files[row["page"]]
    if served == entry["git_blob_sha1"]:
        return "R11", served
    if served == entry["r10_blob_sha1"]:
        return "R10", served
    return "OTHER", served


def browser_view(plain: bytes, browser: bytes) -> Dict[str, Any]:
    """Describe how the browser-style answer differs from the identity answer."""
    delta = len(browser) - len(plain)
    if browser == plain:
        return {"differs": False, "delta_bytes": 0, "cloudflare_beacon_only": False}
    stripped, count = CF_BEACON.subn(b"", browser, count=1)
    return {"differs": True, "delta_bytes": delta, "cloudflare_beacon_only": bool(count) and stripped == plain,
            "browser_blob_sha1": blob_sha1(browser)}


def run(base: str, manifest: Path, include_aliases: bool, require_aliases: bool) -> Dict[str, Any]:
    base = validate_base(base)
    files = load_manifest(manifest)
    results: List[Dict[str, Any]] = []
    for row in plan(files, include_aliases):
        status, headers, body, error = fetch(base + row["path"], ACCEPT_IDENTITY)
        verdict, served = classify(row, status, body, error, files)
        b_status, _b_headers, b_body, b_error = fetch(base + row["path"], ACCEPT_BROWSER)
        browser = ({"status": b_status, "error": b_error} if b_error or b_status != status
                   else browser_view(body, b_body))
        text = body.decode("utf-8", "replace")
        results.append({
            "kind": row["kind"], "path": row["path"], "expected_page": row["page"], "status": status,
            "verdict": verdict, "served_blob_sha1": served, "served_bytes": len(body),
            "expected_blob_sha1": files[row["page"]]["git_blob_sha1"],
            "superseded_r10_blob_sha1": files[row["page"]]["r10_blob_sha1"],
            "withheld_contact_strings": {needle: text.count(needle) for needle in WITHHELD},
            "cf_email_obfuscation_markers": body.count(b"data-cfemail="),
            "cache_control": headers.get("cache-control"), "cf_cache_status": headers.get("cf-cache-status"),
            "age": headers.get("age"), "location": headers.get("location"), "error": error,
            "browser_view": browser,
        })
    gating = [r for r in results if r["kind"] == "asset" or require_aliases]
    ok = bool(gating) and all(r["verdict"] == "R11" for r in gating)
    return {
        "schema": SCHEMA, "base": base, "manifest": str(manifest), "aliases_included": include_aliases,
        "aliases_gate": require_aliases, "ok": ok,
        "counts": {v: sum(1 for r in results if r["verdict"] == v) for v in ("R11", "R10", "OTHER", "REDIRECT", "ERROR")},
        "results": results,
        "browser_view_note": "informational: Accept: text/html answers may carry edge-injected elements; parity is judged on Accept: */*",
        "not_established": "customer checkout, onboarding, payment-provider configuration and acceptance",
    }


def _browser_label(view: Mapping[str, Any]) -> str:
    if "error" in view:
        return "unavailable"
    if not view["differs"]:
        return "same"
    return f"+{view['delta_bytes']}B " + ("cf-beacon-only" if view["cloudflare_beacon_only"] else "UNEXPLAINED")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("base", help="origin to check, e.g. https://intel.cyberdudebivash.com")
    parser.add_argument("--manifest", type=Path, default=MANIFEST, help="staging manifest (default: the repository's)")
    parser.add_argument("--aliases", action="store_true", help="also report /index.html and the extensionless routes")
    parser.add_argument("--require-aliases", action="store_true", help="alias rows also gate the exit status (implies --aliases)")
    parser.add_argument("--out", type=Path, help="write the JSON receipt here as well")
    args = parser.parse_args(argv)
    try:
        report = run(args.base, args.manifest, args.aliases or args.require_aliases, args.require_aliases)
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"live_parity_check: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(report, indent=2, sort_keys=True)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    for r in report["results"]:
        print(f"{r['kind']:5s} {r['path']:26s} {str(r['status']):>4s} {r['verdict']:8s} blob {r['served_blob_sha1'][:12] or '-':12s} "
              f"cache={r['cf_cache_status'] or '-'} cc={r['cache_control'] or '-'} withheld={sum(r['withheld_contact_strings'].values())} "
              f"browser={_browser_label(r['browser_view'])}")
    print(f"ok={report['ok']} counts={report['counts']}")
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
