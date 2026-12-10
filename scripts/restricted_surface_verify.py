#!/usr/bin/env python3
"""
scripts/restricted_surface_verify.py
CYBERDUDEBIVASH(R) SENTINEL APEX -- read-only verification of the restricted-surface access policy against a live origin.

Policy: docs/ops/RESTRICTED_SURFACE_ACCESS_POLICY.md (owner commercial access policy, mandate sections 12-14).
Gateway: workers/intel-gateway/src/restricted-surface-policy.js (the single classification authority; this probe mirrors it and a test pins parity).

What it proves, bounded to GETs of fixed paths on one HTTPS origin (no redirects followed, no writes, no discovery crawl):

  ANONYMOUS (always run, no credential)
    * every restricted route is refused with 401 (never 200, never a body that carries catalog/feed data),
    * the refusal is private (Cache-Control no-store) and not wildcard-CORS, so a shared cache cannot hold or replay it,
    * a report page that does not exist is refused exactly like one that does (no existence oracle),
    * no restricted refusal was served by a shared cache (no HIT-like cf-cache-status, no positive Age),
    * the retired report sitemap answers 410 and lists no URL,
    * /api/health answers the anonymous projection (view "public") with no inventory/policy fields, and its HTTP status agrees with its status
      (200 <=> ok; 503 otherwise): an outage is never hidden behind a 200,
    * the approved commercial acquisition routes remain public.

  ENTITLED / UNENTITLED (only when a credential is supplied in the environment -- never on the command line, never echoed)
    * CDB_VERIFY_PAID_KEY   : an independently approved PAID customer key. Every restricted route must answer 200 with the real schema
                              (non-trivial data, not just a status code) and a private response (Cache-Control private/no-store).
                              Cache confidentiality (cross-identity replay): after each paid request the SAME URL is requested anonymously and must still be the 401
                              refusal, `no-store`, free of restricted keys and not served by a shared cache.
    * CDB_VERIFY_UNPAID_KEY : a registered-but-unpaid key. Every restricted route must answer 403 entitlement_required.
    * authenticated freshness (v3): with the paid key, the EXACT route /api/health (never a pattern) must answer HTTP 200 with the FULL customer view (not the public projection),
                              status "ok", intelligence "fresh", a parseable generated_at inside the Worker's own max_age_seconds (default 21600) and a positive advisory_count. A stale feed
                              (HTTP 503) or a rejected credential (HTTP 401) is a FAIL with its own detail. The receipt carries the observed generation in `health` so a caller can bind it
                              to the candidate it published. Without the paid key the check is SKIPPED: public liveness is never promoted to freshness evidence.
    An admin secret is NOT a substitute for either identity and is never read here.

A check that could not be run is reported SKIPPED -- never PASS. The overall verdict only claims what was actually exercised:
  NOT_VERIFIED                          any executed check failed
  ANONYMOUS_BOUNDARY_VERIFIED_ONLY      anonymous checks passed; paid access NOT verified (no approved paid identity supplied)
  BOUNDARY_AND_PAID_ACCESS_VERIFIED     anonymous + paid checks all passed

Exit codes: 0 verified (either positive verdict), 2 not verified, 3 usage/transport misuse.
"""
from __future__ import annotations

import argparse
import datetime as dt
import http.client
import json
import os
import sys
from typing import Callable
from urllib.parse import urlsplit

DEFAULT_BASE = "https://intel.cyberdudebivash.com"
USER_AGENT = "SENTINEL-APEX-RestrictedSurfaceVerify/1.0"
MAX_BODY_BYTES = 1024 * 1024

# Mirrors workers/intel-gateway/src/restricted-surface-policy.js (tests/test_restricted_surface_verify.py pins parity).
RESTRICTED_ROUTES = (
    ("/api/reports/index.json", "report_catalog"),
    ("/api/reports/latest.json", "report_catalog"),
    ("/api/reports/stats.json", "report_statistics"),
    ("/api/v1/cve/live", "cve_live_feed"),
    ("/api/v1/news/feed", "news_feed"),
    ("/api/news/feed", "news_feed"),
    ("/api/watchdog/brief", "watchdog_brief"),
    # Policy 1.2.0 (owner classification OD-1..OD-4). Same order and ids as the gateway.
    ("/api/feed.json", "intel_feed"),
    ("/api/feed", "intel_feed"),
    ("/feed.json", "intel_feed"),
    ("/latest.json", "intel_latest"),
    ("/api/v1/intel/latest.json", "intel_latest"),
    ("/api/preview", "intel_preview"),
    ("/api/preview/", "intel_preview"),
    ("/api/v1/intel/stats", "intel_stats"),
    ("/api/v1/stats", "intel_stats"),
    ("/api/v1/intel/apex.json", "intel_apex"),
    ("/api/v1/intel/ai_summary.json", "intel_ai_summary"),
    ("/api/v1/intel/defcon", "intel_defcon"),
    ("/api/v1/intel/campaigns", "intel_campaigns"),
    ("/api/v1/intel/ransomware", "intel_ransomware"),
    ("/api/v1/intel/apt", "intel_apt"),
    ("/api/v1/intel/epss", "intel_epss"),
    ("/api/v1/intel/pulse", "intel_pulse"),
    ("/api/v1/intel/darkweb", "intel_darkweb"),
    ("/api/v1/intel/cybermap", "intel_cybermap"),
    ("/api/v1/geo/cybermap", "intel_cybermap"),
    ("/api/ai-feed/live", "ai_feed_live"),
    ("/api/ai-feed/health", "ai_feed_health"),
    ("/api/v1/cve/stats", "cve_stats"),
    ("/api/v1/intel/detection_rules_manifest.json", "detection_rules_manifest"),
)
# A syntactically valid report path that cannot exist: the gate must refuse it exactly as it refuses a real one.
NONEXISTENT_REPORT_PAGE = "/reports/2000/01/intel--00000000000000000000000000000000.html"
RETIRED_SITEMAP = "/reports/sitemap.xml"
PUBLIC_COMMERCIAL_ROUTES = ("/api/pricing", "/api/watchdog/offer")
NEVER_PUBLIC_HEALTH = frozenset({"advisory_count", "critical_count", "kev_confirmed", "last_sync", "feed_index",
                                 "max_age_seconds", "publication_integrity"})
# Keys whose presence in an anonymous refusal body would mean restricted data leaked.
LEAK_KEYS = ("reports", "items", "cves", "advisories", "entries")

Fetch = Callable[[str, dict], "tuple[int | None, dict, bytes, str | None]"]


def _transport(base: str, timeout: float) -> Fetch:
    parsed = urlsplit(base)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.port not in (None, 443):
        raise ValueError("base URL must be https://host (port 443, no userinfo)")

    def fetch(path: str, headers: dict):
        conn = http.client.HTTPSConnection(parsed.hostname, port=443, timeout=timeout)
        try:
            conn.request("GET", path, headers={"User-Agent": USER_AGENT, "Accept": "*/*", "Cache-Control": "no-cache", **headers})
            resp = conn.getresponse()
            raw = resp.read(MAX_BODY_BYTES + 1)
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, raw[:MAX_BODY_BYTES], None
        except Exception as exc:  # DNS / TLS / reset / timeout: reported, never swallowed into a pass
            return None, {}, b"", f"{type(exc).__name__}"
        finally:
            conn.close()

    return fetch


def _json(raw: bytes):
    try:
        value = json.loads(raw.decode("utf-8"))
        return value if isinstance(value, (dict, list)) else None
    except Exception:
        return None


def _check(results: list, name: str, ok: bool | None, detail: str = "") -> None:
    results.append({"check": name, "result": "SKIPPED" if ok is None else ("PASS" if ok else "FAIL"), "detail": detail})


def _no_store(headers: dict) -> bool:
    cc = headers.get("cache-control", "").lower()
    return "no-store" in cc and "public" not in cc and "s-maxage" not in cc


def _not_wildcard_cors(headers: dict) -> bool:
    return headers.get("access-control-allow-origin", "") != "*"


# Cloudflare cache states in which a shared cache answered the request. A restricted response must never be one of them.
SHARED_CACHE_SERVED = frozenset({"HIT", "STALE", "REVALIDATED", "UPDATING"})


def _not_shared_cache_served(headers: dict) -> bool:
    """True when no shared cache served the response: no HIT-like cf-cache-status and no positive Age."""
    if headers.get("cf-cache-status", "").strip().upper() in SHARED_CACHE_SERVED:
        return False
    age = headers.get("age", "").strip()
    return not (age.isdigit() and int(age) > 0)


def verify_anonymous(fetch: Fetch, results: list) -> dict:
    """Run the anonymous checks. Returns the observed anonymous /api/health evidence (public projection: status/generation only), for callers that need a corroborating hint."""
    anon_health: dict = {}
    for path, surface in RESTRICTED_ROUTES + ((NONEXISTENT_REPORT_PAGE, "report_page"),):
        status, headers, raw, err = fetch(path, {})
        if status is None:
            _check(results, f"anonymous refused: {path}", False, f"transport error {err}")
            continue
        body = _json(raw)
        leaked = [k for k in LEAK_KEYS if isinstance(body, dict) and k in body]
        ok = (status == 401 and not leaked and _no_store(headers) and _not_wildcard_cors(headers))
        _check(results, f"anonymous refused: {path}", ok,
               f"surface={surface} http={status} no_store={_no_store(headers)} wildcard_cors={not _not_wildcard_cors(headers)} leaked_keys={leaked}")
        _check(results, f"anonymous refusal not served by a shared cache: {path}", _not_shared_cache_served(headers),
               f"http={status} cf_cache_status={headers.get('cf-cache-status', '') or 'absent'!r} age={headers.get('age', '') or 'absent'!r}")

    status, headers, raw, err = fetch(RETIRED_SITEMAP, {})
    _check(results, f"retired sitemap: {RETIRED_SITEMAP}", status == 410 and b"<loc>" not in raw and _no_store(headers),
           f"http={status}" if err is None else f"transport error {err}")

    status, headers, raw, err = fetch("/api/health", {})
    body = _json(raw)
    if isinstance(body, dict):
        intel_ = body.get("intelligence") if isinstance(body.get("intelligence"), dict) else {}
        anon_health = {"http": status, "view": body.get("view"), "status": body.get("status"), "intelligence_status": intel_.get("status"), "generated_at": intel_.get("generated_at")}
    if status is None or not isinstance(body, dict):
        _check(results, "anonymous health projection", False, f"http={status} err={err}")
    else:
        leaked = sorted(k for k in NEVER_PUBLIC_HEALTH if k in json.dumps(body))
        truthful = (status == 200) == (body.get("status") == "ok") and status in (200, 503)
        _check(results, "anonymous health projection", body.get("view") == "public" and not leaked and truthful,
               f"http={status} status={body.get('status')!r} view={body.get('view')!r} leaked_fields={leaked}")

    for path in PUBLIC_COMMERCIAL_ROUTES:
        status, _, raw, err = fetch(path, {})
        _check(results, f"commercial route stays public: {path}", status == 200 and _json(raw) is not None, f"http={status}")
    return anon_health


def _schema_ok(surface: str, body) -> tuple[bool, str]:
    """Real-data checks: a 200 with an empty or wrong-shaped document is not an acceptance."""
    if not isinstance(body, dict):
        return False, "not a JSON object"
    if surface == "report_catalog":
        reports = body.get("reports")
        return (isinstance(reports, list) and len(reports) > 0 and all(isinstance(r, dict) and r.get("id") for r in reports)), \
            f"reports={len(reports) if isinstance(reports, list) else 'missing'}"
    if surface == "report_statistics":
        numeric = [k for k, v in body.items() if isinstance(v, (int, float)) and not isinstance(v, bool)]
        return bool(numeric), f"numeric_fields={len(numeric)}"
    if surface == "cve_live_feed":
        cves = body.get("cves")
        return (isinstance(cves, list) and len(cves) > 0 and all(isinstance(c, dict) and c.get("id") for c in cves)), \
            f"cves={len(cves) if isinstance(cves, list) else 'missing'}"
    if surface == "news_feed":
        items = body.get("items")
        return (isinstance(items, list) and len(items) > 0 and all(isinstance(i, dict) and i.get("title") for i in items)), \
            f"items={len(items) if isinstance(items, list) else 'missing'}"
    if surface == "watchdog_brief":
        # Real-data acceptance: a FRESH brief with entitled rows. A 200 that says STALE/DEGRADED, or an empty
        # items list, is not paid-customer acceptance (the Worker answers 503 intelligence_degraded then).
        items = body.get("items")
        fresh = body.get("freshness_status") == "FRESH"
        tier = body.get("tier")
        return (fresh and tier in ("PRO", "ENTERPRISE", "MSSP") and isinstance(items, list) and len(items) > 0
                and all(isinstance(i, dict) and i.get("id") and i.get("title") for i in items)), \
            f"freshness={body.get('freshness_status')!r} tier={tier!r} items={len(items) if isinstance(items, list) else 'missing'}"
    return _schema_ok_od(surface, body)


def _nonempty_items(body, key: str = "items", need=("id", "title")) -> tuple[bool, str]:
    items = body.get(key)
    ok = isinstance(items, list) and len(items) > 0 and all(isinstance(i, dict) and all(i.get(k) for k in need) for i in items)
    return ok, f"{key}={len(items) if isinstance(items, list) else 'missing'}"


def _schema_ok_od(surface: str, body: dict) -> tuple[bool, str]:
    """Real-data acceptance for the policy 1.2.0 surfaces (OD-1..OD-4). Shapes are taken from the handlers' own responses (tests pin them); an error envelope,
    an empty document or a stale/locked projection is never acceptance."""
    if "error" in body:
        return False, f"error envelope: {str(body.get('error'))[:60]!r}"
    if surface in ("intel_feed", "intel_latest"):
        ok, d = _nonempty_items(body)
        return ok and isinstance(body.get("generated_at"), str), d
    if surface == "intel_preview":
        preview = body.get("preview")
        if not isinstance(preview, dict):
            return False, "preview missing"
        ok, d = _nonempty_items(preview)
        return ok, "preview." + d
    if surface == "intel_stats":
        total = body.get("total")
        return isinstance(total, int) and not isinstance(total, bool) and total >= 1, f"total={total!r}"
    if surface == "intel_apex":
        total = body.get("total_advisories")
        adv = body.get("top_advisories")
        return (isinstance(total, int) and not isinstance(total, bool) and total >= 1 and isinstance(adv, list) and len(adv) > 0), \
            f"total_advisories={total!r} top_advisories={len(adv) if isinstance(adv, list) else 'missing'}"
    if surface == "intel_ai_summary":
        return bool(body.get("executive_summary")) and bool(body.get("ai_engine")), f"executive_summary={'present' if body.get('executive_summary') else 'missing'}"
    if surface in ("intel_defcon", "intel_campaigns", "intel_ransomware", "intel_apt", "intel_epss", "intel_pulse", "intel_darkweb", "intel_cybermap"):
        # Derived products: require a non-trivial document with its own generation stamp. Field-level content differs per product and is not guessed here.
        stamped = isinstance(body.get("generated_at"), str) and _instant(body.get("generated_at")) is not None
        return stamped and len(body) >= 3, f"fields={len(body)} generated_at={'ok' if stamped else 'missing'}"
    if surface == "ai_feed_live":
        ok, d = _nonempty_items(body)
        fresh = body.get("freshness_status") == "FRESH"
        return ok and fresh and body.get("tier") in ("PRO", "ENTERPRISE", "MSSP") and body.get("locked") is not True, \
            f"freshness={body.get('freshness_status')!r} tier={body.get('tier')!r} locked={body.get('locked')!r} {d}"
    if surface == "ai_feed_health":
        return body.get("freshness_status") == "FRESH", f"freshness={body.get('freshness_status')!r}"
    if surface == "cve_stats":
        total = body.get("total")
        return isinstance(total, int) and not isinstance(total, bool) and total >= 1, f"total={total!r}"
    if surface == "detection_rules_manifest":
        rules = body.get("rules")
        return isinstance(rules, list) and len(rules) > 0, f"rules={len(rules) if isinstance(rules, list) else 'missing'}"
    return False, "unknown surface"


def verify_paid(fetch: Fetch, key: str | None, results: list) -> None:
    if not key:
        for path, _ in RESTRICTED_ROUTES:
            _check(results, f"paid access: {path}", None, "no approved paid identity supplied (CDB_VERIFY_PAID_KEY)")
        return
    for path, surface in RESTRICTED_ROUTES:
        status, headers, raw, err = fetch(path, {"X-API-Key": key})
        if status is None:
            _check(results, f"paid access: {path}", False, f"transport error {err}")
            continue
        schema_ok, schema_detail = _schema_ok(surface, _json(raw))
        cc = headers.get("cache-control", "").lower()
        private = ("private" in cc or "no-store" in cc) and "public" not in cc and "s-maxage" not in cc
        _check(results, f"paid access: {path}", status == 200 and schema_ok and private,
               f"http={status} {schema_detail} private_response={private}" + (" credential_rejected=True (the gateway did not accept CDB_VERIFY_PAID_KEY; not an entitlement problem)" if status == 401 else ""))


def verify_unpaid(fetch: Fetch, key: str | None, results: list) -> None:
    if not key:
        for path, _ in RESTRICTED_ROUTES:
            _check(results, f"registered-unpaid refused: {path}", None, "no unpaid identity supplied (CDB_VERIFY_UNPAID_KEY)")
        return
    for path, _ in RESTRICTED_ROUTES:
        status, headers, raw, err = fetch(path, {"X-API-Key": key})
        body = _json(raw)
        ok = (status == 403 and isinstance(body, dict) and body.get("error") == "entitlement_required"
              and not any(k in body for k in LEAK_KEYS) and _no_store(headers))
        _check(results, f"registered-unpaid refused: {path}", ok, f"http={status}" if err is None else f"transport error {err}")


def verify_cache_confidentiality(fetch: Fetch, key: str | None, results: list) -> None:
    """Cross-identity replay. For each restricted route: request it as the paid identity (priming any shared cache that would hold the response), then
    request the same URL anonymously. The anonymous answer must still be the 401 refusal, carry no restricted keys, be `no-store`, and not have been served
    by a shared cache. A paid response that leaked into a shared cache would show up here and nowhere in the per-identity checks."""
    for path, _ in RESTRICTED_ROUTES:
        name = f"cache confidentiality after a paid request: {path}"
        if not key:
            _check(results, name, None, "no approved paid identity supplied (CDB_VERIFY_PAID_KEY)")
            continue
        primed, _, _, perr = fetch(path, {"X-API-Key": key})
        if primed is None:
            _check(results, name, False, f"transport error on the priming request {perr}")
            continue
        status, headers, raw, err = fetch(path, {})
        if status is None:
            _check(results, name, False, f"transport error {err}")
            continue
        body = _json(raw)
        leaked = [k for k in LEAK_KEYS if isinstance(body, dict) and k in body]
        ok = status == 401 and not leaked and _no_store(headers) and _not_shared_cache_served(headers)
        _check(results, name, ok, f"anonymous_http={status} no_store={_no_store(headers)} shared_cache_served={not _not_shared_cache_served(headers)} leaked_keys={leaked}")


HEALTH_PATH = "/api/health"
DEFAULT_MAX_AGE_SECONDS = 21600


def _instant(value) -> "dt.datetime | None":
    if not isinstance(value, str):
        return None
    try:
        t = dt.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return t.astimezone(dt.timezone.utc) if t.tzinfo else None


def verify_authenticated_freshness(fetch: Fetch, key: str | None, results: list, now: "dt.datetime | None" = None) -> dict | None:
    """Authenticated freshness of the intelligence feed, from the EXACT health route with a paid identity. Returns the observed health evidence (or None when not run)."""
    name = f"authenticated freshness: {HEALTH_PATH}"
    if not key:
        _check(results, name, None, "no approved paid identity supplied (CDB_VERIFY_PAID_KEY): public liveness is not freshness evidence")
        return None
    now = now or dt.datetime.now(dt.timezone.utc)
    status, headers, raw, err = fetch(HEALTH_PATH, {"X-API-Key": key})
    if status is None:
        _check(results, name, False, f"transport error {err}")
        return None
    body = _json(raw)
    evidence = {"http": status, "view": body.get("view") if isinstance(body, dict) else None, "status": body.get("status") if isinstance(body, dict) else None}
    if status == 401:
        _check(results, name, False, "credential_rejected=True: HTTP 401 on the exact health route")
        return evidence
    if not isinstance(body, dict):
        _check(results, name, False, f"http={status} not a JSON object")
        return evidence
    intel = body.get("intelligence") if isinstance(body.get("intelligence"), dict) else {}
    generated = _instant(intel.get("generated_at"))
    declared = intel.get("max_age_seconds", body.get("max_age_seconds"))
    max_age = declared if isinstance(declared, int) and not isinstance(declared, bool) and declared > 0 else DEFAULT_MAX_AGE_SECONDS
    age = (now - generated).total_seconds() if generated else None
    count = body.get("advisory_count", intel.get("advisory_count"))
    cc = headers.get("cache-control", "").lower()
    private = ("private" in cc or "no-store" in cc) and "public" not in cc and "s-maxage" not in cc
    evidence.update(intelligence_status=intel.get("status"), generated_at=intel.get("generated_at"), max_age_seconds=max_age, age_seconds=int(age) if age is not None else None,
                    advisory_count=count if isinstance(count, int) and not isinstance(count, bool) else None)
    if status == 503:
        _check(results, name, False, f"stale_or_unavailable=True http=503 status={body.get('status')!r} intelligence={intel.get('status')!r} reason={body.get('reason')!r}")
        return evidence
    problems = []
    if status != 200:
        problems.append(f"http={status}")
    if body.get("view") == "public":
        problems.append("public projection returned: the credential was not treated as a paid entitlement")
    if body.get("status") != "ok":
        problems.append(f"status={body.get('status')!r}")
    if intel.get("status") != "fresh":
        problems.append(f"intelligence={intel.get('status')!r}")
    if generated is None:
        problems.append("generated_at missing or without a timezone")
    elif not 0 <= age <= max_age:
        problems.append(f"age {int(age)}s outside 0..{max_age}s")
    if evidence["advisory_count"] is None or evidence["advisory_count"] < 1:
        problems.append("advisory_count missing or zero")
    if not private:
        problems.append("response is not private/no-store")
    _check(results, name, not problems, "; ".join(problems) if problems else f"fresh: generated_at={intel.get('generated_at')} age={int(age)}s advisories={count}")
    return evidence


def run(fetch: Fetch, paid_key: str | None = None, unpaid_key: str | None = None, now: "dt.datetime | None" = None) -> dict:
    results: list = []
    anon_health = verify_anonymous(fetch, results)
    anonymous_results = len(results)
    verify_paid(fetch, paid_key, results)
    verify_cache_confidentiality(fetch, paid_key, results)
    health = verify_authenticated_freshness(fetch, paid_key, results, now)
    verify_unpaid(fetch, unpaid_key, results)
    executed = [r for r in results if r["result"] != "SKIPPED"]
    failed = [r for r in executed if r["result"] == "FAIL"]
    anonymous_ok = not any(r["result"] == "FAIL" for r in results[:anonymous_results])
    paid_ran = bool(paid_key)
    if failed:
        verdict = "NOT_VERIFIED"
    elif paid_ran:
        verdict = "BOUNDARY_AND_PAID_ACCESS_VERIFIED"
    else:
        verdict = "ANONYMOUS_BOUNDARY_VERIFIED_ONLY"
    return {
        "schema": "restricted-surface-verification.v1",
        "verdict": verdict,
        "paid_access_verified": paid_ran and not failed,
        "authenticated_freshness_verified": bool(health) and any(r["check"].startswith("authenticated freshness") and r["result"] == "PASS" for r in results),
        "health": health,
        "anonymous_health": anon_health,
        "unpaid_refusal_verified": bool(unpaid_key) and not failed,
        "anonymous_boundary_verified": anonymous_ok,
        "failed": len(failed),
        "skipped": sum(1 for r in results if r["result"] == "SKIPPED"),
        "checks": results,
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base-url", default=DEFAULT_BASE)
    ap.add_argument("--timeout", type=float, default=15.0)
    ap.add_argument("--out", help="write the JSON receipt to this file as well")
    args = ap.parse_args(argv)
    try:
        fetch = _transport(args.base_url, args.timeout)
    except ValueError as exc:
        print(f"usage error: {exc}", file=sys.stderr)
        return 3
    receipt = run(fetch, os.environ.get("CDB_VERIFY_PAID_KEY", "").strip() or None, os.environ.get("CDB_VERIFY_UNPAID_KEY", "").strip() or None)
    text = json.dumps(receipt, indent=2)
    print(text)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    return 0 if receipt["verdict"] != "NOT_VERIFIED" else 2


if __name__ == "__main__":
    sys.exit(main())
