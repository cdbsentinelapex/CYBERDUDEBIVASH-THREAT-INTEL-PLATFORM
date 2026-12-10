// Restricted surface policy 1.2.0 -- owner classification OD-1..OD-4 (paid-only intelligence feeds).
// docs/ops/RESTRICTED_SURFACE_ACCESS_POLICY.md 18.3 and docs/ops/OD1_OD4_PAID_ONLY_PATCH_20261210.md.
//
// Every assertion runs through the REAL gateway router (index.js default export) with real
// resolveAuth() key records: no auth stubs, no mocked policy. Audiences, on every route:
//   anonymous | registered-but-unpaid (FREE key) | invalid credential | expired subscription |
//   administrator secret only | PRO | ENTERPRISE | MSSP
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  RESTRICTED_EXACT_SURFACES,
  RESTRICTED_SURFACE_POLICY_VERSION,
  SURFACE_CLASS,
  classifySurface,
  restrictedSurfaceObservability,
} from "../restricted-surface-policy.js";
import { FIRST_PARTY_READ_PATHS } from "../first-party-plane.js";
import { harness, PRO_KEY, ENT_KEY, MSSP_KEY, EXPIRED_KEY } from "./watchdog-harness.js";

const FREE_KEY = "cdb_free_registered_0123456789abcdef0123456789";
const BAD_KEY = "cdb_not_a_real_key_0123456789abcdef0123456789";
const PAID = { PRO: PRO_KEY, ENTERPRISE: ENT_KEY, MSSP: MSSP_KEY };

// The owner's list, verbatim (policy 18.3), plus every alias the router resolves to the SAME object.
const OD = Object.freeze({
  "OD-1": [
    "/api/feed.json", "/feed.json", "/api/feed", "/latest.json", "/api/v1/intel/latest.json",
    "/api/preview", "/api/preview/",
    "/api/v1/intel/stats", "/api/v1/intel/apex.json", "/api/v1/intel/ai_summary.json",
    "/api/v1/intel/defcon", "/api/v1/intel/campaigns", "/api/v1/intel/ransomware", "/api/v1/intel/apt",
    "/api/v1/intel/epss", "/api/v1/intel/pulse", "/api/v1/intel/darkweb", "/api/v1/intel/cybermap",
  ],
  "OD-2": ["/api/ai-feed/live", "/api/ai-feed/health"],
  "OD-3": ["/api/v1/cve/stats"],
  "OD-4": ["/api/v1/intel/detection_rules_manifest.json"],
});
// Router aliases of OD routes. /api/v1/intel/{apex,ai_summary} are canonicalised to the .json
// names by READ_ROUTE_ALIASES BEFORE the policy runs; /api/v1/stats and /api/v1/geo/cybermap are
// served by the same handler as /api/v1/intel/stats and /api/v1/intel/cybermap.
const ROUTER_ALIASES = ["/api/v1/stats", "/api/v1/geo/cybermap", "/api/v1/intel/apex", "/api/v1/intel/ai_summary"];
const OD_PATHS = Object.values(OD).flat();
const ALL_GATED = [...OD_PATHS, ...ROUTER_ALIASES];

const CALLERS = {
  anonymous: {},
  free_registered: { key: FREE_KEY },
  invalid_key: { key: BAD_KEY },
  expired_subscription: { key: EXPIRED_KEY },
  admin_secret_only: { admin: "admin-test-secret" },
};

// Strings that exist only inside the feed fixture; a refusal must never carry them.
const CANARIES = ["CVE-2026-1000", "Azure Kubernetes", "Sigma detection for suspicious PowerShell", "intel--kev-1"];

function world() {
  const hx = harness();
  hx.env.API_KEYS_KV.map.set(FREE_KEY, JSON.stringify({ tier: "FREE", customer_id: "cust_free_1", status: "active" }));
  return hx;
}

function leaks(text) {
  return CANARIES.filter((c) => text.includes(c));
}

// ── classification ────────────────────────────────────────────────────────────

test("policy 1.2.0 classifies the owner's OD-1..OD-4 inventory and its router aliases as restricted intelligence", () => {
  assert.equal(RESTRICTED_SURFACE_POLICY_VERSION, "1.2.0");
  for (const p of OD_PATHS) {
    const c = classifySurface(p);
    assert.ok(c, `${p} must be classified`);
    assert.equal(c.class, SURFACE_CLASS.RESTRICTED_INTELLIGENCE, p);
  }
  // Aliases that the router resolves to the same object are gated by name, or by canonicalisation upstream.
  for (const p of ["/api/v1/stats", "/api/v1/geo/cybermap"]) {
    assert.equal(classifySurface(p)?.class, SURFACE_CLASS.RESTRICTED_INTELLIGENCE, p);
  }
  // Same object, same surface id: an alias can never be classified differently from its target.
  assert.equal(classifySurface("/api/v1/stats").id, classifySurface("/api/v1/intel/stats").id);
  assert.equal(classifySurface("/api/v1/geo/cybermap").id, classifySurface("/api/v1/intel/cybermap").id);
  assert.equal(classifySurface("/latest.json").id, classifySurface("/api/v1/intel/latest.json").id);
  assert.equal(classifySurface("/api/preview").id, classifySurface("/api/preview/").id);
  const o = restrictedSurfaceObservability();
  assert.equal(o.version, "1.2.0");
  for (const p of OD_PATHS) assert.ok(p in o.restricted_exact, `${p} must be in the observability payload`);
});

test("the pre-1.2.0 restricted surfaces and the public commercial surfaces are unchanged", () => {
  for (const p of ["/api/reports/index.json", "/api/reports/latest.json", "/api/reports/stats.json", "/api/v1/cve/live",
    "/api/v1/news/feed", "/api/news/feed", "/api/watchdog/brief"]) {
    assert.equal(classifySurface(p)?.class, SURFACE_CLASS.RESTRICTED_INTELLIGENCE, p);
  }
  for (const p of ["/api/watchdog/offer", "/api/ai-feed/offer", "/api/pricing"]) {
    assert.equal(classifySurface(p)?.class, SURFACE_CLASS.PUBLIC_COMMERCIAL, p);
  }
  assert.equal(Object.keys(RESTRICTED_EXACT_SURFACES).length, 31, "7 pre-existing + 24 OD entries: a silent addition or removal fails here");
});

test("no gated path is on the anonymous first-party web plane", () => {
  for (const p of ALL_GATED) assert.equal(FIRST_PARTY_READ_PATHS.has(p), false, `${p} must not be an anonymous web read`);
});

// ── every audience, every route, through the real router ───────────────────────

test("every OD route refuses anonymous, unpaid, invalid, expired and admin-secret-only callers, with no content and no wildcard CORS", async () => {
  const hx = world();
  const r2Before = (hx.state.r2Keys || []).length;
  for (const route of ALL_GATED) {
    for (const [name, opts] of Object.entries(CALLERS)) {
      const res = await hx.call("GET", route, opts);
      assert.ok([401, 403].includes(res.status), `${name} ${route} -> ${res.status} (must be 401/403): ${res.text.slice(0, 120)}`);
      assert.match(res.headers.get("cache-control") || "", /no-store/, `${name} ${route}`);
      assert.notEqual(res.headers.get("access-control-allow-origin"), "*", `${name} ${route} must not be wildcard-CORS readable`);
      assert.deepEqual(leaks(res.text), [], `${name} ${route} leaked feed content`);
      assert.ok(!/"items"|"advisor|"ioc|"campaign/.test(res.text), `${name} ${route} refusal must carry no intelligence keys`);
    }
  }
  assert.equal((hx.state.r2Keys || []).length, r2Before, "a refused request must not read R2 at all");
});

test("status codes: anonymous 401, registered-unpaid 403, invalid/expired 401 -- on every OD route", async () => {
  const hx = world();
  for (const route of ALL_GATED) {
    assert.equal((await hx.call("GET", route)).status, 401, `anonymous ${route}`);
    assert.equal((await hx.call("GET", route, { key: FREE_KEY })).status, 403, `unpaid ${route}`);
    assert.equal((await hx.call("GET", route, { key: BAD_KEY })).status, 401, `invalid ${route}`);
    assert.equal((await hx.call("GET", route, { key: EXPIRED_KEY })).status, 401, `expired ${route}`);
    assert.equal((await hx.call("HEAD", route)).status, 401, `HEAD is refused exactly like GET: ${route}`);
  }
});

test("the unpaid refusal names the upgrade path and nothing else", async () => {
  const hx = world();
  const res = await hx.call("GET", "/api/v1/cve/stats", { key: FREE_KEY });
  assert.equal(res.status, 403);
  assert.equal(res.body.error, "entitlement_required");
  assert.equal(res.body.upgrade_url, "/upgrade.html");
  const anon = await hx.call("GET", "/api/feed.json");
  assert.equal(anon.body.error, "authentication_required");
  assert.equal(anon.body.upgrade_url, "/upgrade.html");
  assert.match(anon.headers.get("www-authenticate") || "", /^Bearer realm=/);
});

test("PRO, ENTERPRISE and MSSP customers are never refused by the policy on any OD route, and their responses are never shared-cacheable", async () => {
  const hx = world();
  for (const [tier, key] of Object.entries(PAID)) {
    for (const route of ALL_GATED) {
      const res = await hx.call("GET", route, { key });
      assert.ok(![401, 403].includes(res.status), `${tier} ${route} was refused (${res.status}): ${res.text.slice(0, 120)}`);
      assert.ok(!/authentication_required|entitlement_required/.test(res.text), `${tier} ${route}`);
      const cc = res.headers.get("cache-control") || "";
      assert.ok(!/(^|,\s*)(public|s-maxage)/i.test(cc), `${tier} ${route}: a customer response must never be shared-cacheable (${cc})`);
      assert.ok(!res.headers.get("cdn-cache-control") && !res.headers.get("surrogate-control"), `${tier} ${route}: no CDN cache directive`);
    }
  }
});

test("paid customers receive real feed bodies on the primary feed routes", async () => {
  const hx = world();
  for (const [tier, key] of Object.entries(PAID)) {
    for (const route of ["/api/feed.json", "/feed.json", "/api/feed", "/api/v1/intel/latest.json", "/latest.json"]) {
      const res = await hx.call("GET", route, { key });
      assert.equal(res.status, 200, `${tier} ${route} -> ${res.status} ${res.text.slice(0, 160)}`);
      assert.ok(res.body && typeof res.body === "object", `${tier} ${route} must return JSON`);
      assert.ok(leaks(res.text).length > 0, `${tier} ${route} must carry the real feed content`);
    }
  }
});

test("a paid Cyber Watchdog session token still reads /api/ai-feed/live and nowhere else in the OD set", async () => {
  const hx = world();
  const t = await hx.call("POST", "/api/watchdog/session", { key: PRO_KEY });
  assert.equal(t.status, 200, t.text);
  const live = await hx.call("GET", "/api/ai-feed/live", { bearer: t.body.token });
  assert.ok(![401, 403].includes(live.status), `session token on /api/ai-feed/live -> ${live.status}: ${live.text.slice(0, 160)}`);
  // The audience restriction is unchanged: the same token is not a general API bearer.
  for (const route of ["/api/feed.json", "/api/v1/intel/latest.json", "/api/v1/cve/stats", "/api/ai-feed/health"]) {
    assert.equal((await hx.call("GET", route, { bearer: t.body.token })).status, 401, route);
  }
});

// ── cache replay ──────────────────────────────────────────────────────────────

test("an entry stored in the shared edge cache before the policy cannot be served to anonymous callers on any OD route", async () => {
  const hx = world();
  for (const route of ALL_GATED) {
    const url = "https://intel.cyberdudebivash.com" + route;
    await globalThis.caches.default.put(new Request(url), new Response('{"STALE_PRE_POLICY_COPY":true}', {
      status: 200, headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=300" },
    }));
    const res = await hx.call("GET", route);
    assert.equal(res.status, 401, `${route} must not answer from a pre-policy cache entry`);
    assert.ok(!res.text.includes("STALE_PRE_POLICY_COPY"), route);
  }
});

test("a paid response is not stored for replay: the same URL is refused to an anonymous caller afterwards, and nothing entered the edge cache", async () => {
  const hx = world();
  for (const route of ["/api/feed.json", "/api/v1/intel/latest.json", "/api/preview", "/api/v1/cve/stats", "/api/ai-feed/live"]) {
    const url = "https://intel.cyberdudebivash.com" + route;
    const paid = await hx.call("GET", route, { key: PRO_KEY });
    assert.ok(![401, 403].includes(paid.status), `${route} paid -> ${paid.status}`);
    assert.equal(await globalThis.caches.default.match(new Request(url)), undefined, `${route}: a customer response must never enter the edge cache`);
    const anon = await hx.call("GET", route);
    assert.equal(anon.status, 401, `${route} anonymous after a paid request`);
    assert.deepEqual(leaks(anon.text), [], route);
    const unpaid = await hx.call("GET", route, { key: FREE_KEY });
    assert.equal(unpaid.status, 403, `${route} unpaid after a paid request`);
  }
});

test("denied anonymous requests consume no web-plane budget, no commercial quota and write no audit record", async () => {
  const hx = world();
  const kv = hx.env.RATE_LIMIT_KV.map;
  const before = kv.size;
  const auditBefore = hx.env.SECURITY_HUB_KV.map.size;
  for (let i = 0; i < 6; i += 1) {
    for (const route of ["/api/feed.json", "/api/v1/intel/stats", "/api/preview", "/api/v1/cve/stats", "/api/ai-feed/live"]) {
      assert.equal((await hx.call("GET", route)).status, 401);
    }
  }
  assert.equal(kv.size, before, "no rate-limit / quota counters written for refused anonymous requests");
  assert.equal(hx.env.SECURITY_HUB_KV.map.size, auditBefore, "refused anonymous requests are not audited per request");
});

test("a credentialed refusal on an OD route is audited once with the surface id and no credential material", async () => {
  const hx = world();
  await hx.call("GET", "/api/v1/cve/stats", { key: FREE_KEY });
  const records = [...hx.env.SECURITY_HUB_KV.map.entries()].filter(([k]) => k.startsWith("audit:")).map(([, v]) => v);
  const denied = records.filter((v) => v.includes("restricted_surface_denied"));
  assert.equal(denied.length, 1);
  assert.ok(denied[0].includes("cve_stats"));
  assert.ok(!denied[0].includes(FREE_KEY), "the credential must never be written to the audit log");
});

// ── variants: the exact-match design must not leave a served alias open ────────

test("no spelling variant of an OD route returns intelligence to an anonymous caller", async () => {
  const hx = world();
  const variants = (p) => [
    p + "/", p.toUpperCase(), "/" + p, p.replace("/api/", "//api/"), p + "?x=1", p + "?format=json&callback=cb",
    p.replace(/^\/api\//, "/api/./"), p.replace(/^\/api\//, "/%61pi/"), p.replace(/^(\/[^/]*)/, "$1/.."),
    p + ";.json", p + "%00", p + "%2e", p.replace(/\.json$/, "%2Ejson"),
  ];
  for (const base of ALL_GATED) {
    for (const v of variants(base)) {
      const res = await hx.call("GET", v);
      assert.deepEqual(leaks(res.text), [], `${v} (variant of ${base}) leaked feed content to an anonymous caller (status ${res.status})`);
      assert.ok(res.status !== 200 || !/"items"\s*:/.test(res.text), `${v} (variant of ${base}) returned 200 with items to an anonymous caller`);
    }
  }
});

// ── what did NOT change ────────────────────────────────────────────────────────

test("commercial acquisition, onboarding and truthful status routes stay public", async () => {
  const hx = world();
  for (const route of ["/api/pricing", "/api/watchdog/offer", "/api/ai-feed/offer", "/api/watchdog/health", "/api/health/live"]) {
    const res = await hx.call("GET", route);
    assert.equal(res.status, 200, `${route} -> ${res.status}`);
  }
  const health = await hx.call("GET", "/api/health");
  assert.ok([200, 503].includes(health.status), `health keeps truthful 200/503 semantics, got ${health.status}`);
  assert.equal(health.body.view, "public");
});

test("surfaces the owner did not classify keep their existing behaviour: the policy does not refuse them", async () => {
  const hx = world();
  for (const route of ["/api/v1/intel/top10.json", "/api/v1/intel/last-verified.json", "/api/platform/stats", "/api/metrics"]) {
    const res = await hx.call("GET", route);
    assert.ok(!/authentication_required/.test(res.text), `${route} must not be refused by this change (status ${res.status})`);
  }
});

test("a preflight to an OD route returns no content and grants no wildcard", async () => {
  const hx = world();
  for (const route of ["/api/feed.json", "/api/v1/cve/stats"]) {
    const res = await hx.call("OPTIONS", route, { headers: { Origin: "https://evil.example", "Access-Control-Request-Method": "GET" } });
    assert.notEqual(res.headers.get("access-control-allow-origin"), "*", route);
    assert.equal(res.text, "", `${route} preflight carries no body`);
  }
});
