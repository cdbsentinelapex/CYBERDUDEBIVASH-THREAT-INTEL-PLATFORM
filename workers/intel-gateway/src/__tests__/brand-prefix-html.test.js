/**
 * Branding Stage 2b guard (owner policy 2026-12-20): every product-name
 * reference in HTML that this Worker renders carries the CYBERDUDEBIVASH
 * prefix ("CYBERDUDEBIVASH SENTINEL APEX").
 *
 * Scope is deliberately limited to rendered HTML. API/STIX payload strings,
 * identifiers, plan labels and LLM prompts are NOT covered here: changing a
 * payload string is an API change and belongs to a later stage (add a display
 * field, deprecate the old one, never rewrite in place).
 *
 * Two checks, because index.js is one large request handler with no clean
 * import seam (same reasoning as reports-canonical-write-guard.test.js):
 *   1. behavioural: every exported P19-P32 `build*Block` HTML builder is
 *      called with a rich advisory and its output must hold no bare name;
 *   2. static: the two report-page renderers in index.js
 *      (generateIntelReport and the renderer that follows it) hold none.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));

// A bare product name: not already preceded by the house brand (plain, "(R)" or
// "&reg;" form), not part of an identifier (sentinel-apex, @scope/sentinel-apex).
const BARE = /(?<![\w@./-])(?<!CYBERDUDEBIVASH )(?<!CYBERDUDEBIVASH\(R\) )(?<!CYBERDUDEBIVASH&reg; )sentinel apex(?![\w-])/gi;

const ADVISORY = {
  id: "cdb-test-0001",
  stix_id: "indicator--00000000-0000-4000-8000-000000000001",
  title: "Example Corp Gateway remote code execution (CVE-2026-0001)",
  description: "A remote code execution flaw in Example Gateway allows unauthenticated attackers to run commands.",
  severity: "CRITICAL",
  risk_score: 9.4,
  cvss_score: 9.8,
  epss_score: 0.62,
  kev: true,
  kev_confirmed: true,
  cve_id: "CVE-2026-0001",
  cve_ids: ["CVE-2026-0001"],
  source: "CISA KEV",
  source_quality: "HIGH",
  source_url: "https://example.invalid/advisory",
  published: "2026-12-01T00:00:00Z",
  timestamp: "2026-12-01T00:00:00Z",
  processed_at: "2026-12-01T01:00:00Z",
  affected_products: ["Example Gateway 1.x"],
  tags: ["rce", "kev"],
  attack_vector: "NETWORK",
  ttp_count: 2,
  mitre_tactics: ["initial-access"],
  mitre_techniques: ["T1190"],
  iocs: [{ type: "ipv4", value: "203.0.113.7", confidence: 0.9 }],
  ioc_counts: { ipv4: 1 },
  apex: { ai_summary: "Analyst summary text.", recommended_action: "Patch immediately." },
};

const MODULES = [
  "p19-handlers.js", "p20-handlers.js", "p21-handlers.js", "p22-handlers.js", "p23-handlers.js",
  "p25-handlers.js", "p26-handlers.js", "p27-handlers.js", "p28-handlers.js", "p29-handlers.js",
  "p30-handlers.js", "p31-handlers.js", "p32-handlers.js",
];

test("P19-P32 HTML block builders never render a bare product name", async () => {
  let rendered = 0;
  const offenders = [];
  for (const file of MODULES) {
    const mod = await import(join(HERE, "..", file));
    for (const [name, fn] of Object.entries(mod)) {
      if (typeof fn !== "function" || !/^build.*Block$/.test(name)) continue;
      let html;
      try { html = fn(structuredClone(ADVISORY), [structuredClone(ADVISORY)]); } catch { continue; }
      if (typeof html !== "string" || html.length === 0) continue;
      rendered += 1;
      const hits = html.match(BARE) || [];
      if (hits.length) offenders.push(`${file}:${name} -> ${hits.length}`);
    }
  }
  // Documented residue (Stage 3): these builders render strings that come from the
  // engines' API payloads (trust rationale, audience summaries, evidence claims),
  // some of them pinned by tests such as investigation-workbench. Prefixing them
  // is an API change (add a display field, deprecate the old one), not a template
  // change. The list may only shrink: an entry that no longer renders a bare name
  // must be removed, so a fix cannot hide behind a stale allowance.
  const residue = new Set([
    "p25-handlers.js:buildTrustScoreBlock",
    "p27-handlers.js:buildP27MultiAudienceBlock",
    "p32-handlers.js:buildP32EvidenceTransparencyBlock",
  ]);
  const unexpected = offenders.filter(o => !residue.has(o.split(" -> ")[0]));
  assert.deepEqual(unexpected, [], "un-prefixed product name in rendered HTML");
  const stale = [...residue].filter(r => !offenders.some(o => o.startsWith(`${r} ->`)));
  assert.deepEqual(stale, [], "residue allowance no longer needed: remove it");
  // Not vacuous: the builders must actually have produced output.
  assert.ok(rendered >= 40, `only ${rendered} HTML blocks rendered; the sample advisory no longer exercises the builders`);
});

test("the footer badge of every P-layer block carries the prefix", async () => {
  const expected = [
    ["p27-handlers.js", "buildP27IntelBenchmarkBlock", "P27.0 ? CYBERDUDEBIVASH SENTINEL APEX"],
    ["p28-handlers.js", "buildP28EnvironmentRiskBlock", "P28.0 CYBERDUDEBIVASH SENTINEL APEX"],
    ["p29-handlers.js", "buildP29EINBlock", "P29.0 CYBERDUDEBIVASH SENTINEL APEX EIN"],
    ["p30-handlers.js", "buildP30SLABlock", "P30.0 CYBERDUDEBIVASH SENTINEL APEX CVP"],
    ["p31-handlers.js", "buildP31KnowledgeGraphBlock", "P31.0 CYBERDUDEBIVASH SENTINEL APEX KG"],
    ["p32-handlers.js", "buildP32DecisionBlock", "P32.0 CYBERDUDEBIVASH SENTINEL APEX OPS"],
  ];
  for (const [file, name, badge] of expected) {
    const mod = await import(join(HERE, "..", file));
    assert.equal(typeof mod[name], "function", `${file} no longer exports ${name}`);
    const html = mod[name](structuredClone(ADVISORY), [structuredClone(ADVISORY)]);
    assert.ok(html.includes(badge), `${file}:${name} footer badge "${badge}" missing`);
  }
});

test("index.js report-page renderers hold no bare product name", () => {
  const source = readFileSync(join(HERE, "..", "index.js"), "utf8");
  const start = source.indexOf("function generateIntelReport(");
  const end = source.indexOf("function computeStats(");
  assert.ok(start > 0 && end > start, "renderer boundaries not found");
  const slice = source.slice(start, end);
  const hits = slice.match(BARE) || [];
  assert.deepEqual(hits, [], "un-prefixed product name in the report-page renderers");
  assert.ok(slice.includes("<title>${title}  -  CYBERDUDEBIVASH SENTINEL APEX Intelligence Report</title>"));
});
