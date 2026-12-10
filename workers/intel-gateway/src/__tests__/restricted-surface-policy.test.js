// Restricted surface access policy (owner commercial access policy, CDB-GPEC-001
// s12-14). Pure decision tests + route tests through the REAL gateway router
// (index.js default export) with real resolveAuth() key records -- no auth stubs.
//
// Audiences exercised on every restricted surface:
//   anonymous | registered-but-unpaid (FREE key) | invalid credential |
//   expired subscription | PRO | ENTERPRISE | MSSP | administrator secret only
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  APPROVED_PUBLIC_SAMPLES,
  PAID_TIERS,
  PUBLIC_COMMERCIAL_SURFACES,
  PUBLIC_HEALTH_TOP_LEVEL,
  RESTRICTED_EXACT_SURFACES,
  SURFACE_CLASS,
  classifySurface,
  coarsePublicReason,
  evaluateRestrictedAccess,
  isPaidEntitled,
  isRestrictedSurface,
  publicHealthProjection,
  restrictedSurfaceObservability,
} from "../restricted-surface-policy.js";
import { FIRST_PARTY_READ_PATHS, isFirstPartyRead } from "../first-party-plane.js";
import { evaluatePublicationGate } from "../publication-gate.js";
import { harness, PRO_KEY, ENT_KEY, MSSP_KEY, EXPIRED_KEY } from "./watchdog-harness.js";

const ID = "intel--aabbccddeeff001122334455";
const FREE_KEY = "cdb_free_registered_0123456789abcdef0123456789";
const BAD_KEY = "cdb_not_a_real_key_0123456789abcdef0123456789";

// Every restricted route, one representative per shape.
const RESTRICTED_ROUTES = [
  "/api/reports/index.json",
  "/api/reports/latest.json",
  "/api/reports/stats.json",
  "/api/v1/cve/live",
  "/api/v1/cve/live?limit=5&severity=CRITICAL",
  "/api/v1/news/feed",
  "/api/news/feed",
  "/api/watchdog/brief",
  "/api/watchdog/brief?limit=5&lens=cybersecurity",
  `/reports/2026/11/${ID}.html`,
  `/reports/${ID}.html`,
  `/reports/${ID}/`,
  "/reports/2026/11/anything-else.html",
];

// Fields that must never reach an anonymous or unpaid caller from these routes.
const NEVER_TO_UNPAID = [
  "total_candidates", "withheld_count", "customer_ready_count", "policy_version",
  "reports_listed", "total_reports", "critical_threats", "kev_reports",
  "cves", "items", "reports", "stats",
];

function readyItem(id = ID) {
  return {
    id, stix_id: id, tlp: "TLP:CLEAR",
    title: "CVE-2026-99999: Critical RCE in Example Product",
    severity: "CRITICAL", description: "A".repeat(200),
    cvss_score: 9.8, risk_score: 9.8, kev_present: true, epss_score: 0.85,
    evidence_chain: { reliability_code: "A", source_reliability: "HIGH", source_name: "Vendor Advisory" },
    iocs: [{ value: "192.0.2.1", type: "ip", response_guidance: "Block at firewall" }],
    ioc_count: 1, ttps: ["T1190"], mitre_techniques: ["T1190"],
    detection_bundle: [{ type: "sigma", rule: "title: Example Detection" }],
    executive_summary: "Critical vulnerability requiring immediate patching.",
    exec_summary: "Critical vulnerability requiring immediate patching.",
    source_url: "https://vendor.example.com/advisory/2026-99999",
    confidence: 0.9, apex: { ai_summary: "AI narrative.", kev_listed: true },
  };
}

function world() {
  const item = readyItem();
  assert.equal(evaluatePublicationGate(item).customer_ready, true, "fixture must pass the real quality engines");
  const feed = { generated_at: new Date().toISOString(), count: 1, items: [item] };
  const hx = harness({ feed });
  // Registered-but-unpaid key, expired credential come from the same KV the router reads.
  hx.env.API_KEYS_KV.map.set(FREE_KEY, JSON.stringify({ tier: "FREE", customer_id: "cust_free_1", status: "active" }));
  const reportReads = [];
  hx.env.REPORTS_R2 = {
    get: async (key) => {
      reportReads.push(key);
      return key.endsWith(`${ID}.html`) ? { body: "<html>REPORT_BODY_CANARY</html>", httpEtag: '"etag"' } : null;
    },
  };
  return { hx, reportReads };
}

const CALLERS = {
  anonymous: {},
  free_registered: { key: FREE_KEY },
  invalid_key: { key: BAD_KEY },
  expired_subscription: { key: EXPIRED_KEY },
  admin_secret_only: { admin: "admin-test-secret" },
};
const PAID = { PRO: PRO_KEY, ENTERPRISE: ENT_KEY, MSSP: MSSP_KEY };

// ── pure policy ───────────────────────────────────────────────────────────────

test("classification: exact restricted routes, report pages, and explicit exclusions", () => {
  for (const p of Object.keys(RESTRICTED_EXACT_SURFACES)) {
    assert.deepEqual(classifySurface(p), { id: RESTRICTED_EXACT_SURFACES[p], class: SURFACE_CLASS.RESTRICTED_INTELLIGENCE }, p);
    assert.equal(isRestrictedSurface(p), true, p);
  }
  assert.equal(classifySurface(`/reports/2026/11/${ID}.html`).id, "report_page");
  assert.equal(classifySurface(`/reports/${ID}/`).id, "report_page");
  // Owned by another handler: neither an advertisement nor a paid PDF is a "report page" here.
  assert.equal(classifySurface("/reports/sitemap.xml"), null);
  assert.equal(classifySurface("/reports/pdf/anything"), null);
});

test("classification is exact: neighbours and prefixes of restricted routes are NOT silently enrolled", () => {
  for (const p of ["/api/reports/index.json/", "/api/reports/index.jsonx", "/api/reports/list", "/api/reports/premium",
    "/api/v1/cve/live/", "/api/v1/cve/livex", "/api/v1/cve/detail", "/api/v1/news/feedx",
    "/report", "/reports", "/api/health", "/api/health/live", "", "/",
    // 1.2.0: neighbours of the OD-1..OD-4 entries. Exact match only.
    "/api/feed.jsonx", "/api/feed/", "/api/v1/intel/latest.jsonx", "/api/v1/intel/stats/", "/api/v1/cve/statsx",
    "/api/ai-feed/livex", "/api/ai-feed/offer", "/api/ai-feed/item/x", "/API/FEED.JSON",
    // 1.2.0: siblings the owner did NOT classify stay exactly as they were (residual list in
    // docs/ops/RESTRICTED_SURFACE_ACCESS_POLICY.md 18.3). Enrolling one is an owner decision.
    "/api/v1/intel/top10.json", "/api/v1/intel/last-verified.json", "/api/v1/intel/weekly_brief.json",
    "/api/v1/intel/ai_index.json", "/api/v1/intel/nexus_output.json", "/api/v1/intel/genesis_output.json",
    "/api/v1/intel/cortex_output.json", "/api/v1/intel/quantum_output.json", "/api/v1/intel/sovereign_output.json",
    "/api/platform/stats", "/api/metrics", "/api/ai/tracker.json", "/api/pricing", "/api/capabilities"]) {
    assert.equal(isRestrictedSurface(p), false, `${JSON.stringify(p)} must not be classified restricted`);
  }
  assert.equal(classifySurface(undefined), null);
  assert.equal(classifySurface(null), null);
  assert.equal(classifySurface({}), null);
});

test("commercial acquisition content is classified explicitly and is not restricted", () => {
  for (const [p, id] of Object.entries(PUBLIC_COMMERCIAL_SURFACES)) {
    const c = classifySurface(p);
    assert.equal(c.class, SURFACE_CLASS.PUBLIC_COMMERCIAL, p);
    assert.equal(c.id, id);
    assert.equal(isRestrictedSurface(p), false);
    assert.equal(evaluateRestrictedAccess({ path: p, method: "GET", auth: { tier: "FREE", key: null } }).allowed, true, p);
  }
  assert.ok("/api/watchdog/offer" in PUBLIC_COMMERCIAL_SURFACES, "the pricing/offer acquisition route must stay public");
});

test("marketing samples need explicit owner approval: the approved set is empty and frozen", () => {
  assert.deepEqual(APPROVED_PUBLIC_SAMPLES, []);
  assert.ok(Object.isFrozen(APPROVED_PUBLIC_SAMPLES));
  assert.ok(Object.isFrozen(RESTRICTED_EXACT_SURFACES));
  assert.ok(Object.isFrozen(PUBLIC_COMMERCIAL_SURFACES));
});

test("isPaidEntitled: only a resolved credential on a paid tier is an entitlement", () => {
  assert.deepEqual([...PAID_TIERS], ["PRO", "ENTERPRISE", "MSSP"]);
  for (const tier of PAID_TIERS) assert.equal(isPaidEntitled({ tier, key: "k".repeat(20), sub: "c" }), true, tier);
  assert.equal(isPaidEntitled({ tier: "FREE", key: "k".repeat(20) }), false, "registered but unpaid");
  assert.equal(isPaidEntitled({ tier: "FREE", key: null }), false, "anonymous");
  assert.equal(isPaidEntitled({ tier: "PRO", key: null }), false, "a tier without a credential is nothing");
  assert.equal(isPaidEntitled({ tier: "PRO", key: "" }), false);
  assert.equal(isPaidEntitled({ tier: "PRO", key: "k".repeat(20), error: "subscription_expired" }), false, "rejected credential");
  assert.equal(isPaidEntitled({ tier: "pro", key: "k".repeat(20) }), false, "tier names are exact");
  assert.equal(isPaidEntitled({ tier: "ADMIN", key: "k".repeat(20), is_admin: true }), false, "admin is not a customer entitlement");
  assert.equal(isPaidEntitled(null), false);
  assert.equal(isPaidEntitled(undefined), false);
  assert.equal(isPaidEntitled("PRO"), false);
});

test("evaluateRestrictedAccess: status mapping and no information in the refusal body", () => {
  const anon = evaluateRestrictedAccess({ path: "/api/reports/index.json", method: "GET", auth: { tier: "FREE", key: null, sub: null } });
  assert.equal(anon.allowed, false);
  assert.equal(anon.status, 401);
  assert.equal(anon.body.error, "authentication_required");
  assert.equal(anon.credentialed, false);
  assert.match(anon.headers["WWW-Authenticate"], /^Bearer realm=/);

  const unpaid = evaluateRestrictedAccess({ path: "/api/v1/cve/live", method: "GET", auth: { tier: "FREE", key: "k".repeat(20) } });
  assert.equal(unpaid.status, 403);
  assert.equal(unpaid.body.error, "entitlement_required");
  assert.equal(unpaid.credentialed, true);

  const bad = evaluateRestrictedAccess({ path: `/reports/2026/11/${ID}.html`, method: "GET", auth: { tier: "FREE", key: null, error: "invalid_key" } });
  assert.equal(bad.status, 401);
  assert.equal(bad.body.reason, "invalid_key");

  assert.equal(evaluateRestrictedAccess({ path: "/api/reports/stats.json", method: "GET", auth: { tier: "FREE", key: null, error: "rate_limited" } }).status, 429);
  const outage = evaluateRestrictedAccess({ path: "/api/reports/stats.json", method: "GET", auth: { tier: "FREE", key: null, error: "auth_service_unavailable" } });
  assert.equal(outage.status, 503);
  assert.equal(outage.headers["Retry-After"], "10");

  for (const r of [anon, unpaid, bad]) {
    assert.equal(r.headers["Cache-Control"], "no-store");
    assert.match(r.headers["Vary"], /Authorization/);
    const text = JSON.stringify(r.body);
    for (const k of NEVER_TO_UNPAID) assert.ok(!text.includes(`"${k}"`), `refusal leaked ${k}`);
  }
});

test("evaluateRestrictedAccess: paid callers pass; OPTIONS preflight returns no content; unclassified paths pass", () => {
  for (const tier of PAID_TIERS) {
    assert.equal(evaluateRestrictedAccess({ path: "/api/reports/index.json", method: "GET", auth: { tier, key: "k".repeat(20) } }).allowed, true);
  }
  assert.equal(evaluateRestrictedAccess({ path: "/api/reports/index.json", method: "OPTIONS", auth: { tier: "FREE", key: null } }).allowed, true);
  assert.equal(evaluateRestrictedAccess({ path: "/api/pricing", method: "GET", auth: { tier: "FREE", key: null } }).allowed, true);
  // Every method is refused for an anonymous caller, not just GET.
  for (const method of ["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH"]) {
    assert.equal(evaluateRestrictedAccess({ path: `/reports/2026/11/${ID}.html`, method, auth: { tier: "FREE", key: null } }).allowed, false, method);
  }
});

test("restricted surfaces are not anonymous web reads and the observability payload matches the code", () => {
  for (const p of Object.keys(RESTRICTED_EXACT_SURFACES)) {
    assert.equal(FIRST_PARTY_READ_PATHS.has(p), false, `${p} must not be in the anonymous web plane`);
  }
  assert.equal(isFirstPartyRead({ path: `/reports/2026/11/${ID}.html`, method: "GET", hasCredential: false }), false);
  const o = restrictedSurfaceObservability();
  assert.deepEqual(o.restricted_exact, RESTRICTED_EXACT_SURFACES);
  assert.equal(o.admin_is_not_entitlement, true);
  assert.deepEqual(o.approved_public_samples, []);
});

test("publicHealthProjection: coarse vocabulary, no inventory/policy/diagnostics, key allowlist", () => {
  assert.equal(coarsePublicReason("intelligence_stale"), "intelligence_stale");
  assert.equal(coarsePublicReason("public_classification_unverified"), "intelligence_unverified");
  assert.equal(coarsePublicReason("publication_count_mismatch"), "intelligence_unverified");
  assert.equal(coarsePublicReason("no_intelligence_items"), "intelligence_unavailable");
  assert.equal(coarsePublicReason("something_new_and_unknown"), "intelligence_unavailable", "unknown reasons never fail open");
  assert.equal(coarsePublicReason(undefined), "intelligence_unavailable");
  const full = {
    status: "unhealthy", service: "sentinel-apex", version: "x", reason: "publication_count_mismatch",
    advisory_count: 7, critical_count: 3, kev_confirmed: 2, last_sync: "t", feed_index: "live:7_items",
    platform_reachable: true, intelligence_available: false,
    intelligence: { status: "fresh", generated_at: "2026-01-01T00:00:00Z", age_seconds: 5, max_age_seconds: 21600, advisory_count: 7 },
    checks: { gateway: "ok", worker_runtime: "ok", intelligence_available: "empty", intelligence_freshness: "fresh", publication_integrity: "count_mismatch", feed_index: "live:7_items" },
    generated_at: "2026-01-01T00:00:05Z",
  };
  const p = publicHealthProjection(full);
  for (const k of Object.keys(p)) assert.ok(PUBLIC_HEALTH_TOP_LEVEL.includes(k), k);
  const text = JSON.stringify(p);
  for (const k of ["advisory_count", "critical_count", "kev_confirmed", "last_sync", "feed_index", "max_age_seconds", "publication_integrity", "count_mismatch", "21600"]) {
    assert.ok(!text.includes(k), `projection leaked ${k}`);
  }
  assert.equal(p.status, "unhealthy", "status semantics are preserved verbatim");
  assert.equal(p.reason, "intelligence_unverified");
  assert.equal(p.view, "public");
  assert.equal(publicHealthProjection({ status: "ok", service: "s" }).reason, undefined, "no reason when ok");
  assert.doesNotThrow(() => publicHealthProjection(null));
});

// ── routes through the real gateway ───────────────────────────────────────────

test("every restricted route refuses anonymous, unpaid, invalid, expired and admin-secret-only callers", async () => {
  const { hx, reportReads } = world();
  for (const route of RESTRICTED_ROUTES) {
    for (const [name, opts] of Object.entries(CALLERS)) {
      const res = await hx.call("GET", route, opts);
      assert.ok([401, 403].includes(res.status), `${name} ${route} -> ${res.status} (must be 401/403)`);
      assert.match(res.headers.get("cache-control") || "", /no-store/, `${name} ${route}`);
      assert.notEqual(res.headers.get("access-control-allow-origin"), "*", `${name} ${route} must not be wildcard-CORS readable`);
      for (const k of NEVER_TO_UNPAID) assert.ok(!res.text.includes(`"${k}"`), `${name} ${route} leaked ${k}`);
      assert.ok(!res.text.includes("REPORT_BODY_CANARY"), `${name} ${route} leaked a report body`);
    }
  }
  assert.equal(reportReads.length, 0, "a refused request must not read the reports bucket");
});

test("status codes distinguish anonymous (401), unpaid (403), invalid/expired credentials (401)", async () => {
  const { hx } = world();
  const route = "/api/reports/index.json";
  assert.equal((await hx.call("GET", route)).status, 401);
  assert.equal((await hx.call("GET", route, { key: FREE_KEY })).status, 403);
  assert.equal((await hx.call("GET", route, { key: BAD_KEY })).status, 401);
  assert.equal((await hx.call("GET", route, { key: EXPIRED_KEY })).status, 401);
  assert.equal((await hx.call("GET", `/reports/2026/11/${ID}.html`, { key: BAD_KEY })).status, 401,
    "non-/api report pages answer a rejected credential the same way /api/* does");
});

test("paid customers (PRO, ENTERPRISE, MSSP) keep access to every restricted API surface", async () => {
  const { hx } = world();
  for (const [tier, key] of Object.entries(PAID)) {
    for (const route of ["/api/reports/index.json", "/api/reports/latest.json", "/api/reports/stats.json", "/api/v1/cve/live"]) {
      const res = await hx.call("GET", route, { key });
      assert.equal(res.status, 200, `${tier} ${route} -> ${res.status}`);
      assert.ok(res.body && typeof res.body === "object", `${tier} ${route} must return a real JSON body`);
      assert.match(res.headers.get("cache-control") || "", /private/, `${tier} ${route}: customer-specific, never shared-cacheable`);
    }
  }
});

test("paid customer receives the report page; the response is private and never stored in the shared cache", async () => {
  const { hx, reportReads } = world();
  const url = `https://intel.cyberdudebivash.com/reports/2026/11/${ID}.html`;
  const res = await hx.call("GET", `/reports/2026/11/${ID}.html`, { key: PRO_KEY });
  assert.equal(res.status, 200);
  assert.ok(res.text.includes("REPORT_BODY_CANARY"));
  const cc = res.headers.get("cache-control") || "";
  assert.match(cc, /private/);
  assert.match(cc, /no-store/);
  assert.ok(!/public|s-maxage|max-age=\d{2,}/.test(cc.replace(/no-store/, "")), `report page must not be shared-cacheable: ${cc}`);
  assert.ok(reportReads.length > 0);
  assert.equal(await globalThis.caches.default.match(new Request(url)), undefined, "a customer response must never enter the edge cache");
  // The same URL, anonymous, afterwards: refused, not served from anything the paid call left behind.
  const anon = await hx.call("GET", `/reports/2026/11/${ID}.html`);
  assert.equal(anon.status, 401);
  assert.ok(!anon.text.includes("REPORT_BODY_CANARY"));
});

test("an entry stored in the shared edge cache BEFORE the policy cannot be served to anonymous callers", async () => {
  const { hx } = world();
  for (const route of ["/api/reports/index.json", "/api/v1/cve/live", "/api/v1/news/feed", `/reports/2026/11/${ID}.html`]) {
    const url = "https://intel.cyberdudebivash.com" + route;
    await globalThis.caches.default.put(new Request(url), new Response('{"STALE_PRE_POLICY_COPY":true}', {
      status: 200, headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=300" },
    }));
    const res = await hx.call("GET", route);
    assert.equal(res.status, 401, `${route} must not answer from a pre-policy cache entry`);
    assert.ok(!res.text.includes("STALE_PRE_POLICY_COPY"), route);
  }
});

test("denied anonymous requests consume no web-plane budget, no commercial quota and write no audit record", async () => {
  const { hx } = world();
  const kv = hx.env.RATE_LIMIT_KV.map;
  const before = kv.size;
  const auditBefore = hx.env.SECURITY_HUB_KV.map.size;
  for (let i = 0; i < 12; i += 1) {
    for (const route of ["/api/reports/index.json", "/api/v1/cve/live", "/api/v1/news/feed"]) {
      assert.equal((await hx.call("GET", route)).status, 401);
    }
  }
  assert.equal(kv.size, before, "no rate-limit / quota counters written for refused anonymous requests");
  assert.equal(hx.env.SECURITY_HUB_KV.map.size, auditBefore, "refused anonymous requests are not audited per request");
});

test("a credentialed refusal is audited once with the surface id and no credential material", async () => {
  const { hx } = world();
  const before = hx.env.SECURITY_HUB_KV.map.size;
  await hx.call("GET", "/api/reports/index.json", { key: FREE_KEY });
  const records = [...hx.env.SECURITY_HUB_KV.map.entries()].filter(([k]) => k.startsWith("audit:")).map(([, v]) => v);
  const denied = records.filter((v) => v.includes("restricted_surface_denied"));
  assert.equal(denied.length, 1);
  assert.ok(denied[0].includes("report_catalog"));
  assert.ok(!denied[0].includes(FREE_KEY), "the credential must never be written to the audit log");
  assert.ok(hx.env.SECURITY_HUB_KV.map.size > before);
});

test("the retired report sitemap does not advertise restricted intelligence to anyone", async () => {
  const { hx } = world();
  for (const opts of [{}, { key: FREE_KEY }, { key: PRO_KEY }]) {
    const res = await hx.call("GET", "/reports/sitemap.xml", opts);
    assert.equal(res.status, 410);
    assert.ok(!/intel--|<url>|<loc>/.test(res.text));
  }
});

test("commercial acquisition and truthful status routes stay publicly reachable", async () => {
  const { hx } = world();
  assert.equal((await hx.call("GET", "/api/watchdog/offer")).status, 200);
  assert.equal((await hx.call("GET", "/api/pricing")).status, 200);
  assert.equal((await hx.call("GET", "/api/health/live")).status, 200);
  const health = await hx.call("GET", "/api/health");
  assert.ok([200, 503].includes(health.status), `health must keep truthful 200/503 semantics, got ${health.status}`);
  assert.equal(health.body.view, "public");
});

test("already-gated paid report routes remain gated for anonymous callers (unchanged behavior)", async () => {
  const { hx } = world();
  for (const route of ["/api/reports/list", "/api/reports/rpt_0123456789abcdef"]) {
    const res = await hx.call("GET", route);
    assert.ok([401, 403].includes(res.status), `${route} -> ${res.status}`);
  }
});

test("restricted routes ignore a spoofed first-party marker: no header or query makes a caller entitled", async () => {
  const { hx } = world();
  const spoof = { headers: { Origin: "https://intel.cyberdudebivash.com", Referer: "https://intel.cyberdudebivash.com/", "X-Forwarded-For": "127.0.0.1", "X-Sentinel-Plane": "first_party_web_read", "X-Internal": "1" } };
  for (const route of ["/api/reports/index.json", "/api/v1/cve/live", `/reports/2026/11/${ID}.html`]) {
    assert.equal((await hx.call("GET", route, spoof)).status, 401, route);
    assert.equal((await hx.call("GET", route + (route.includes("?") ? "&" : "?") + "tier=ENTERPRISE&is_admin=1&plan=PRO", {})).status, 401, route);
  }
});

// ── Cyber Watchdog brief (policy 1.1.0, owner decision D) ──────────────────────

test("watchdog brief: anonymous 401, registered-unpaid 403, invalid/expired 401, admin secret alone is not an entitlement", async () => {
  const { hx } = world();
  const route = "/api/watchdog/brief";
  assert.equal((await hx.call("GET", route)).status, 401);
  assert.equal((await hx.call("GET", route, { key: FREE_KEY })).status, 403);
  assert.equal((await hx.call("GET", route, { key: BAD_KEY })).status, 401);
  assert.equal((await hx.call("GET", route, { key: EXPIRED_KEY })).status, 401);
  assert.equal((await hx.call("GET", route, { admin: "admin-test-secret" })).status, 401);
  assert.equal((await hx.call("HEAD", route)).status, 401, "HEAD is refused exactly like GET");
  const anon = await hx.call("GET", route);
  assert.ok(!anon.text.includes("CVE-2026-99999"), "a refusal never carries feed content");
  assert.ok(!anon.text.includes('"freshness_status"') && !anon.text.includes('"feed_item_count"'),
    "a refusal never carries feed inventory or freshness: that is /api/watchdog/health's public job");
});

test("watchdog brief: a refused request reads no feed object and writes no ledger, scheduler or quota state", async () => {
  const { hx } = world();
  const kv = hx.env.RATE_LIMIT_KV.map;
  const before = kv.size;
  // An INVALID key is deliberately excluded: resolveAuth() records a brute-force
  // failure for it (pre-existing behavior, unchanged by this policy).
  for (const opts of [{}, { key: FREE_KEY }]) {
    await hx.call("GET", "/api/watchdog/brief", opts);
  }
  assert.equal(hx.env.WATCHDOG_SCHEDULER.requests, 0);
  assert.equal(hx.env.WATCHDOG_LEDGER.requests, 0);
  assert.equal(kv.size, before);
});

test("watchdog brief: PRO, ENTERPRISE and MSSP keep real, tier-shaped, private delivery", async () => {
  const { hx } = world();
  for (const [tier, key] of Object.entries(PAID)) {
    const res = await hx.call("GET", "/api/watchdog/brief?limit=5", { key });
    assert.equal(res.status, 200, `${tier} -> ${res.status} ${res.text.slice(0, 160)}`);
    assert.equal(res.body.tier, tier);
    assert.equal(res.body.freshness_status, "FRESH");
    assert.ok(Array.isArray(res.body.items) && res.body.items.length >= 1, `${tier} must receive real items`);
    assert.ok(res.body.items.some((i) => Array.isArray(i.cve_ids) && i.cve_ids.includes("CVE-2026-99999")), `${tier} receives entitled CVE ids`);
    assert.match(res.headers.get("cache-control") || "", /no-store/, `${tier}: Watchdog responses are never shared-cacheable`);
  }
});

test("watchdog brief: a paid Cyber Watchdog session token (audience-bound) is accepted on the brief and nowhere else", async () => {
  const { hx } = world();
  const t = await hx.call("POST", "/api/watchdog/session", { key: PRO_KEY });
  assert.equal(t.status, 200, t.text);
  const ok = await hx.call("GET", "/api/watchdog/brief", { bearer: t.body.token });
  assert.equal(ok.status, 200);
  assert.ok(ok.body.items.length >= 1);
  // The audience restriction is unchanged: the same token is refused on a restricted non-Watchdog route.
  const other = await hx.call("GET", "/api/reports/index.json", { bearer: t.body.token });
  assert.equal(other.status, 401);
});

test("watchdog: the public commercial offer and the freshness status stay public; the brief is not on the anonymous web plane", async () => {
  const { hx } = world();
  assert.equal((await hx.call("GET", "/api/watchdog/offer")).status, 200);
  const health = await hx.call("GET", "/api/watchdog/health");
  assert.ok([200, 503].includes(health.status), "freshness status keeps truthful 200/503 semantics");
  assert.ok(health.body && health.body.freshness_status, "freshness status remains readable anonymously");
  assert.equal(FIRST_PARTY_READ_PATHS.has("/api/watchdog/brief"), false);
  assert.equal(FIRST_PARTY_READ_PATHS.has("/api/watchdog/offer"), true);
  assert.equal(FIRST_PARTY_READ_PATHS.has("/api/watchdog/health"), true);
  assert.deepEqual(classifySurface("/api/watchdog/brief"), { id: "watchdog_brief", class: SURFACE_CLASS.RESTRICTED_INTELLIGENCE });
  assert.equal(classifySurface("/api/watchdog/offer").class, SURFACE_CLASS.PUBLIC_COMMERCIAL);
  assert.equal(classifySurface("/api/watchdog/briefs"), null, "exact match only: neighbours are not silently enrolled");
});
