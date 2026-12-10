import assert from "node:assert/strict";
import { test } from "node:test";
import { harness, PRO_KEY, FEED_ITEMS, feedObject } from "./watchdog-harness.js";

// Real Worker and auth/tier routing; only cloud bindings and network are fake.
test("P0 customer cache isolation: refused anonymous, then PRO, then invalid, then anonymous again (paid-only latest.json)", async () => {
  const originalCaches = globalThis.caches;
  const originalFetch = globalThis.fetch;
  try {
    const report = "https://example.invalid/reports/synthetic";
    const publicFeed = feedObject(FEED_ITEMS);
    const proFeed = { ...publicFeed, items: publicFeed.items.map(item => ({ ...item, report_url: report })) };
    const hx = harness({ feed: publicFeed });
    let proReads = 0;
    const read = hx.env.INTEL_R2.get;
    hx.env.INTEL_R2.get = async key => {
      if (key !== "api/v1/intel/latest_pro.json") return read(key);
      proReads++;
      const text = JSON.stringify(proFeed);
      return { text: async () => text, json: async () => JSON.parse(text) };
    };
    const cache = new Map();
    const matches = [], puts = [];
    globalThis.caches = { default: {
      match: async req => { matches.push(req.url); return cache.get(req.url)?.clone(); },
      put: async (req, res) => { puts.push(req.url); cache.set(req.url, res.clone()); },
    }};
    const canonical = "/api/v1/intel/latest.json";
    const alias = "/latest.json";
    for (const path of [canonical, alias]) {
      const url = "https://intel.cyberdudebivash.com" + path;
      // OD-1..OD-4 (restricted-surface-policy 1.2.0): latest.json is paid-only. A FREE/anonymous
      // body is no longer produced, so it can no longer be warmed into the shared edge cache.
      const warm = await hx.call("GET", path);
      assert.equal(warm.status, 401);
      const again = await hx.call("GET", path);
      assert.equal(again.status, 401);
      assert.ok(!cache.has(url), "an anonymous refusal must never populate the shared cache");
      // A pre-policy entry still sitting in the edge cache (deployed before this release) must
      // not be served to an anonymous caller: the cache read is skipped on restricted surfaces.
      cache.set(url, new Response(JSON.stringify(publicFeed), { status: 200, headers: { "Content-Type": "application/json", "Cache-Control": "public, max-age=300" } }));
      const stale = await hx.call("GET", path);
      assert.equal(stale.status, 401, "a pre-policy shared-cache entry must not be replayed anonymously");
      assert.equal("items" in stale.body, false);
      cache.delete(url);
      const m = matches.filter(x => x === url).length;
      const p = puts.filter(x => x === url).length;
      const r = proReads;
      const paid = await hx.call("GET", path, { key: PRO_KEY });
      assert.equal(paid.status, 200);
      assert.equal(paid.body.items[0].report_url, report, "PRO reads the paid source");
      assert.ok(proReads > r, "PRO source was read");
      assert.match(paid.headers.get("cache-control") || "", /(?:^|,)\s*no-store\s*(?:,|$)/i);
      assert.equal(matches.filter(x => x === url).length, m, "credential-bearing cache lookup");
      assert.equal(puts.filter(x => x === url).length, p, "credential-bearing cache write");
      assert.ok(!cache.has(url), "a paid response must never be stored in the shared cache");
      // Both latest aliases must reject a presented invalid key.
      {
        const denied = await hx.call("GET", path, { key: "cdb_pro_synthetic_invalid" });
        assert.equal(denied.status, 401, "invalid key must not hit any cache");
        assert.match(denied.headers.get("cache-control") || "", /(?:^|,)\s*no-store\s*(?:,|$)/i);
        assert.equal(matches.filter(x => x === url).length, m);
        assert.equal(puts.filter(x => x === url).length, p);
      }
      const after = await hx.call("GET", path);
      assert.equal(after.status, 401);
      assert.equal(proReads, r + 1, "anonymous read must not access paid source");
    }
    assert.equal(hx.net.posts.length, 0, "unexpected external network use");
  } finally {
    globalThis.caches = originalCaches;
    globalThis.fetch = originalFetch;
  }
});
