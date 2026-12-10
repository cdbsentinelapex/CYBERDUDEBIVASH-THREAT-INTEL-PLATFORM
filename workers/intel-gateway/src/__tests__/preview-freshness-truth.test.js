/**
 * P0 R16 — /api/preview must not re-stamp old R2 intelligence as fresh.
 * Exercised through the real Worker route with stubbed R2 and no secrets,
 * production network or writes.
 *
 * OD-1..OD-4 (restricted-surface-policy 1.2.0): /api/preview is paid-only.
 * The freshness / identifier / report-link / masking handler contract is
 * tier-agnostic (a paid caller still receives the FREE-masked teaser page), so
 * it is exercised as a registered PRO caller against synthetic key material.
 * Credentialed responses are never shared-cacheable, so the Cache-Control
 * assertions now pin "private, no-store" instead of a public max-age; the
 * anonymous refusal is pinned in preview-pagination.test.js and
 * restricted-surface-od1-od4.test.js.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import worker from "../index.js";

const PRO_KEY = "cdb_pro_test_previewtruth0123456789abcdef";
function fakeKV(initial = {}) {
  const m = new Map(Object.entries(initial));
  return {
    get: async (k, o) => { const v = m.get(k); if (v === undefined) return null; return o === "json" || (o && o.type === "json") ? JSON.parse(v) : v; },
    put: async (k, v) => { m.set(k, v); },
    delete: async (k) => { m.delete(k); },
    list: async () => ({ keys: [], list_complete: true }),
  };
}
const fmt = (ms) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");
async function preview(feedDate, itemOverrides = {}) {
  globalThis.caches = { default: { match: async () => undefined, put: async () => {} } };
  const feed = {
    generated_at: feedDate,
    count: 1,
    items: [{
      id: "intel--evidence-1", title: "Verified source advisory",
      tlp: "TLP:CLEAR", severity: "HIGH", risk_score: 7.5,
      description: "Evidence is source-backed", iocs: ["198.51.100.5"],
      ...itemOverrides,
    }],
  };
  const env = {
    INTEL_R2: { get: async (key) => key === "api/v1/intel/latest.json"
      ? { text: async () => JSON.stringify(feed) } : null },
    RATE_LIMIT_KV: fakeKV(),
    API_KEYS_KV: fakeKV({ [PRO_KEY]: JSON.stringify({ tier: "PRO", customer_id: "cust_preview_truth", status: "active" }) }),
    SECURITY_HUB_KV: fakeKV(), ANALYTICS_KV: fakeKV(), REVENUE_CRM_KV: fakeKV(),
    CDB_JWT_SECRET: "not-production-jwt", ADMIN_SECRET: "not-production-admin",
  };
  const res = await worker.fetch(
    new Request("https://intel.cyberdudebivash.com/api/preview?limit=1", { headers: { "X-API-Key": PRO_KEY } }),
    env, { waitUntil() {} },
  );
  return { status: res.status, headers: res.headers, body: await res.json() };
}

test("fresh feed keeps canonical source timestamp and a separately named response timestamp", async () => {
  const sourceTime = fmt(Date.now() - 60_000);
  const { status, body, headers } = await preview(sourceTime);
  assert.equal(status, 200);
  assert.equal(body.status, "ok");
  assert.equal(body.preview.generated_at, sourceTime);
  assert.match(body.preview.response_generated_at, /^\d{4}-\d\d-\d\dT/);
  assert.equal(body.preview.freshness_status, "FRESH");
  assert.equal(body.preview.publication_state, "fresh");
  assert.equal(headers.get("X-Sentinel-Freshness"), "FRESH");
  assert.match(headers.get("Cache-Control"), /no-store/, "credentialed responses are never shared-cacheable");
  assert.doesNotMatch(headers.get("Cache-Control"), /public/);
  assert.equal(body.preview.items.length, 1);
  assert.deepEqual(body.preview.items[0].iocs, []);
});

test("stale feed is withheld from live preview; historical archive remains separate", async () => {
  const published = fmt(Date.now() - 7 * 3600_000);
  const { status, body, headers } = await preview(published);
  assert.equal(status, 503, "expired live previews must fail closed");
  assert.equal(body.error, "live_intelligence_unavailable");
  assert.equal(body.generated_at, published);
  assert.equal(body.publication_state, "stale");
  assert.equal(body.freshness_status, "STALE");
  assert.equal(body.freshness_reason, "intelligence_stale");
  assert.deepEqual(body.items, [], "stale item payload withheld");
  assert.equal(body.live_data_available, false);
  assert.ok(body.age_seconds > 6 * 3600);
  assert.equal(body.max_age_seconds, 6 * 3600);
  assert.equal(headers.get("X-Sentinel-Freshness"), "STALE");
  assert.match(headers.get("Cache-Control"), /no-store/);
});

test("invalid source timestamp blocks live preview without minting freshness", async () => {
  const { status, body, headers } = await preview("not-a-timestamp");
  assert.equal(status, 503);
  assert.equal(body.generated_at, "not-a-timestamp");
  assert.equal(body.freshness_status, "INVALID");
  assert.equal(body.freshness_reason, "generated_at_invalid");
  assert.deepEqual(body.items, []);
  assert.match(headers.get("Cache-Control"), /no-store/);
});

test("healthy edge cache TTL cannot outlive approaching six-hour feed expiry", async () => {
  const published = fmt(Date.now() - (6 * 3600_000 - 90_000));
  const { body, headers } = await preview(published);
  assert.equal(body.preview.freshness_status, "FRESH");
  // Paid-only: a credentialed preview is never stored or replayed by a shared cache, so it
  // cannot outlive the freshness boundary. If a max-age were ever emitted it must stay bounded.
  const cc = headers.get("Cache-Control") || "";
  assert.match(cc, /no-store/);
  assert.doesNotMatch(cc, /public/);
  const match = /max-age=(\d+)/.exec(cc);
  if (match) assert.ok(Number(match[1]) <= 90);
});

test("legacy internal ID is preserved for links but never asserted as a STIX 2.1 ID", async () => {
  const { status, body } = await preview(fmt(Date.now() - 60_000), {
    id: "intel--d2a1d301aea000a0a26860d8",
    stix_id: "intel--d2a1d301aea000a0a26860d8",
  });
  assert.equal(status, 200);
  const item = body.preview.items[0];
  assert.equal(item.id, "intel--d2a1d301aea000a0a26860d8");
  assert.equal(item.stix_id, item.id, "legacy alias preserved for report links");
  assert.equal(item.internal_advisory_id, item.id);
  assert.equal(item.stix_object_id, null);
  assert.equal(item.stix_id_kind, "LEGACY_INTERNAL_IDENTIFIER");
  assert.equal(item.stix_object_id_validation, "UNAVAILABLE");
});

test("a syntactically valid STIX ID is labelled format-only, never certified", async () => {
  const id = "indicator--123e4567-e89b-42d3-a456-426614174000";
  const { body } = await preview(fmt(Date.now() - 60_000), {
    stix_id: id,
    id: "intel--legacy-article",
  });
  const item = body.preview.items[0];
  assert.equal(item.stix_object_id, id);
  assert.equal(item.internal_advisory_id, "intel--legacy-article");
  assert.equal(item.stix_id_kind, "STIX_2_1_SYNTAX_ONLY");
  assert.equal(item.stix_object_id_validation, "SYNTAX_ONLY");
});

test("FREE preview never exposes a gated STIX object ID from a separate premium field", async () => {
  const privateId = "malware--123e4567-e89b-42d3-a456-426614174000";
  const { body } = await preview(fmt(Date.now() - 60_000), {
    id: "intel--public-id",
    stix_id: "intel--public-id",
    stix_object_id: privateId,
  });
  const item = body.preview.items[0];
  assert.equal(item.stix_object_id, null);
  assert.equal(item.internal_advisory_id, "intel--public-id");
  assert.equal(item.stix_id_kind, "LEGACY_INTERNAL_IDENTIFIER");
  assert.equal(item.stix_object_id_validation, "UNAVAILABLE");
});

test("blocked report links are not advertised when the authoritative report route would refuse", async () => {
  const internalLink = "https://intel.cyberdudebivash.com/reports/intel--blocked-article/";
  const { status, body } = await preview(fmt(Date.now() - 60_000), {
    id: "intel--blocked-article", stix_id: "intel--blocked-article",
    blog_url: internalLink,
    report_url: "/reports/2026/10/intel--blocked-article.html",
    P25_TRUST_SCORE: 0, P23_OPERATIONAL_READINESS_PCT: 0,
  });
  assert.equal(status, 200);
  const item = body.preview.items[0];
  assert.equal(item.report_customer_ready, false);
  assert.equal(item.report_publication_state, "BLOCKED");
  assert.equal(item.blog_url, null);
  assert.equal(item.report_url, null);
  assert.equal(item.id, "intel--blocked-article", "teaser data stays visible");
});

test("blocked internal report URLs are hidden without removing external source citations", async () => {
  const sourceLink = "https://www.example.org/security-advisory";
  const { body } = await preview(fmt(Date.now() - 60_000), {
    id: "intel--evidence-1",
    blog_url: sourceLink,
    report_url: "/reports/2026/10/intel--blocked-article.html",
  });
  const item = body.preview.items[0];
  assert.equal(item.report_publication_state, "BLOCKED");
  assert.equal(item.blog_url, sourceLink);
  assert.equal(item.report_url, null);
});

test("genuinely customer-ready reports retain their canonical link in the preview", async () => {
  const publicUrl = "https://intel.cyberdudebivash.com/reports/intel--goodreport/";
  const { status, body } = await preview(fmt(Date.now() - 60_000), {
    id: "intel--goodreport",
    title: "CVE-2026-99999: Critical RCE in Example Product",
    description: "A".repeat(200), severity: "CRITICAL",
    cvss_score: 9.8, risk_score: 9.8, kev_present: true, epss_score: 0.85,
    evidence_chain: { reliability_code: "A", source_reliability: "HIGH", source_name: "Vendor Advisory" },
    iocs: [
      { value: "192.0.2.1", type: "ip", response_guidance: "Block at firewall" },
      { value: "evil.example.com", type: "domain", response_guidance: "Add to DNS sinkhole" },
    ],
    ioc_count: 2, ttps: ["T1190", "T1059"],
    mitre_techniques: ["T1190", "T1059"],
    detection_bundle: [{ type: "sigma", rule: "title: Example Detection" }],
    executive_summary: "This is a critical vulnerability requiring immediate patching.",
    exec_summary: "This is a critical vulnerability requiring immediate patching.",
    source_url: "https://vendor.example.com/advisory/2026-99999",
    confidence: 0.9,
    apex: { ai_summary: "Example source narrative", kev_listed: true },
    blog_url: publicUrl,
  });
  assert.equal(status, 200);
  const item = body.preview.items[0];
  assert.equal(item.report_customer_ready, true);
  assert.equal(item.report_publication_state, "CUSTOMER_READY");
  assert.equal(item.blog_url, publicUrl);
  assert.deepEqual(item.iocs, [], "FREE entitlements must remain enforced");
});

test("OD-1..OD-4: an anonymous caller is refused before stale/invalid freshness is disclosed", async () => {
  globalThis.caches = { default: { match: async () => undefined, put: async () => {} } };
  for (const generated_at of [fmt(Date.now() - 60_000), fmt(Date.now() - 7 * 3600_000), "not-a-timestamp"]) {
    const feed = { generated_at, count: 1, items: [{ id: "intel--x", title: "Withheld title", tlp: "TLP:CLEAR", severity: "HIGH" }] };
    const env = {
      INTEL_R2: { get: async (key) => (key === "api/v1/intel/latest.json" ? { text: async () => JSON.stringify(feed) } : null) },
      RATE_LIMIT_KV: fakeKV(), API_KEYS_KV: fakeKV(), SECURITY_HUB_KV: fakeKV(), ANALYTICS_KV: fakeKV(), REVENUE_CRM_KV: fakeKV(),
      CDB_JWT_SECRET: "not-production-jwt", ADMIN_SECRET: "not-production-admin",
    };
    const res = await worker.fetch(new Request("https://intel.cyberdudebivash.com/api/preview?limit=1"), env, { waitUntil() {} });
    const text = await res.text();
    assert.equal(res.status, 401, generated_at);
    assert.equal(res.headers.get("Cache-Control"), "no-store");
    assert.ok(!text.includes("Withheld title") && !text.includes("freshness_status"), "feed state must not be observable anonymously");
  }
});
