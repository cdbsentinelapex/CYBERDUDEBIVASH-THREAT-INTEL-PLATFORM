// Reports show NVD's versions, weakness and links, inferred techniques stay marked as inferred, and report links are given exactly where the report opens.
import test from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, appendFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { reportItem, buildNvdRecordBlock, buildTechniqueBlock, withReportLinks, addFeedReports } from "../report-content.js";
import { buildEvidenceAttribution, computeTransparentConfidence, validateReportQuality } from "../p18-handlers.js";
import { computeCertificationLevel } from "../p19-handlers.js";
import { isCustomerReady } from "../publication-gate.js";

const src = join(dirname(fileURLToPath(import.meta.url)), "..");
const dir = mkdtempSync(join(tmpdir(), "report-content-"));
cpSync(src, join(dir, "src"), { recursive: true });
writeFileSync(join(dir, "package.json"), '{"type":"module"}');
appendFileSync(join(dir, "src/index.js"), "\nexport { generateIntelReport as __report };\n");   // a copy: the Worker itself exports nothing extra
const { __report } = await import(pathToFileURL(join(dir, "src/index.js")).href);
test.after(() => rmSync(dir, { recursive: true, force: true }));

const LONG = "Example Tool before 1.2 allows OS command injection. ".repeat(12).trim();
const FIX = "https://github.com/example/tool/commit/0a1b2c3d";
const row = {
  id: "intel--0123456789abcdef", title: "CVE-2026-11111: Example Tool command injection", description: LONG, severity: "CRITICAL", severity_basis: "cvss_v3_base",
  cvss_score: 9.8, cvss_vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", risk_score: 8.5, epss_score: 3.056, tlp: "TLP:CLEAR", threat_type: "CVE",
  source: "nvd.nist.gov", source_name: "nvd_cve", source_url: "https://nvd.nist.gov/vuln/detail/CVE-2026-11111", published_at: "2026-12-25T00:00:00Z",
  timestamp: "2026-12-25T00:00:00Z", processed_at: "2026-12-25T02:00:00Z", cve_id: "CVE-2026-11111", cve: ["CVE-2026-11111"], ttp_count: 1,
  attck_techniques: [{ id: "T1059", name: "Command and Scripting Interpreter", behavior_status: "HYPOTHESIS_NOT_OBSERVED", justification: "An attacker could run commands." }],
  nvd_record: { cve_id: "CVE-2026-11111", nvd_status: "Received", notice: "Not endorsed by the NVD.", affected: [{ vendor: "Example", product: "Tool", versions: ["before 1.2"] }],
    weaknesses: [{ id: "CWE-78", name: "OS Command Injection" }], references: [{ kind: "code_change", url: FIX }] },
  evidence_chain: { evidence_id: "EVD-1", source_url: "https://nvd.nist.gov/vuln/detail/CVE-2026-11111", source_name: "nvd_cve", source_reliability: "A", reliability_code: "A",
    chain_of_custody: ["Advisory published by nvd_cve", "Source URL: https://nvd.nist.gov/vuln/detail/CVE-2026-11111"], known_limitations: ["Threat actor attribution unresolved"] },
};
const closed = { ...row, id: "intel--fedcba9876543210", evidence_chain: undefined, cve: undefined, ttp_count: undefined };
const html = item => __report(item, "/reports/2026/12/x.html", [item]);
const words = page => page.replace(/<(script|style)\b[\s\S]*?<\/\1>/g, " ").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");

test("the examples: one report opens, the other does not", () => {
  assert.equal(isCustomerReady(row), true);
  assert.equal(isCustomerReady(closed), false);
});

test("a report shows versions, weakness, links and the full public text", () => {
  const page = html(reportItem({ ...row, description: LONG.slice(0, 280) + "... [Full analysis available on Pro]" }, row)), text = words(page);
  for (const part of ["Example Tool: before 1.2", "CWE-78", "Code change:", "Not endorsed by the NVD.", "None of these was observed in an attack.", "An attacker could run commands.", LONG]) assert.ok(text.includes(part), part);
  assert.ok(page.includes(`href="${FIX}"`));
  assert.ok(!text.includes("available on Pro"));
});

test("text that is not public NVD content stays masked", () => {
  const masked = { description: "short... [Full analysis available on Pro]" };
  assert.equal(reportItem(masked, { description: "the paid analysis" }).description, masked.description);
  assert.equal(reportItem(masked, { description: "RSS text", nvd_record: { description: "NVD text" } }).description, "NVD text");
});

test("an inferred technique lifts no certification and joins no campaign", () => {
  const without = { ...row, attck_techniques: undefined };
  const level = item => {
    const v = validateReportQuality(item, buildEvidenceAttribution(item), computeTransparentConfidence(item));
    return computeCertificationLevel(v.quality_score, v).certification_id;
  };
  assert.ok(level(row));
  assert.equal(level(row), level(without));
  assert.ok(words(__report(row, "/x", [row, { ...row, id: "intel--1111111111111111" }])).includes("No correlated advisories"));
});

test("every report says that no analyst reviewed it and shows no certificate or release-gate wording", () => {
  const cited = { ...row, title: "P20.1 firmware: Example Tool", source_url: FIX, ttps: ["T1059"], confidence_score: 95 };   // scores high in the release checks
  for (const page of [html(row), html(closed), html(cited)]) {
    const text = words(page);
    assert.ok(text.includes("AUTOMATED REPORT -- NOT REVIEWED BY AN ANALYST"));
    assert.equal(text.match(/INTERNAL DRAFT|Internal Draft|Customer deliverable|(?:Production|Commercial|Enterprise|Premium) (?:Certified|Ready)|ENTERPRISE (?:READY|CERTIFIED|THRESHOLD)|CERTIFICATION LEVEL|NOT CLEARED|gates passed|ANALYST VALIDATED|Publication S(?:tage|tatus)/)?.[0], undefined);
    assert.equal(/>\s*(?:\?+ )?P[23]\d\.\d{1,2} /.exec(page.slice(page.indexOf('class="appendix"')).replace(/P20\.1 firmware/g, ""))?.[0], undefined);
    for (const kept of ["SUMMARY &amp; LIMITATIONS", "KNOWN LIMITATIONS", "EVIDENCE AND FRESHNESS", "Enterprise Trust Score", "Recommended Actions"]) assert.ok(page.includes(kept), kept);
  }
  assert.ok(html(cited).split('class="appendix"')[0].includes("P20.1 firmware"));
});

test("no page prints an object or NaN where a value belongs", () => {
  for (const extra of [{}, { mitre_tactics: [{ id: "T1190", name: "Exploit Public-Facing Application", tactic: "Initial Access" }] }, { mitre_tactics: ["T1190"], ttps: ["T1190"] }])
    assert.equal(html({ ...row, ...extra }).replace(/<script\b[\s\S]*?<\/script>/g, "").match(/.{60}(?:\[object Object\]|\bNaN\b)/)?.[0], undefined);
});

test("hostile record values stay text and unsafe links are dropped", () => {
  const bad = '"><img src=x onerror=alert(1)>';
  const item = { attck_techniques: [{ id: "T1059", name: bad, justification: bad, behavior_status: "HYPOTHESIS_NOT_OBSERVED" }, { id: bad, behavior_status: "HYPOTHESIS_NOT_OBSERVED" }],
    nvd_record: { cve_id: bad, nvd_status: bad, notice: bad, affected: [{ vendor: bad, product: bad, versions: [bad] }], weaknesses: [{ id: bad }, { id: "CWE-1", name: bad }],
      references: [{ kind: bad, url: "javascript:alert(1)" }, { kind: "patch", url: "https://a.example/" + bad }, { kind: bad, url: "https://a.example/ok?a=1&b=2" }] } };
  const page = buildNvdRecordBlock(item, "Title") + buildTechniqueBlock(item, "Title");
  assert.ok(!page.includes("<img") && !page.includes("javascript:"));
  assert.equal(page.match(/<a /g).length, 3);                                             // the weakness, the one safe link, the technique
  assert.ok(page.includes("https://a.example/ok?a=1&amp;b=2") && page.includes("Other reference"));
});

test("records without this evidence add nothing", () => {
  for (const item of [{}, { nvd_record: {} }, { nvd_record: { affected: [], references: [] } }, { attck_techniques: [{ id: "T1059", behavior_status: "OBSERVED" }] }])
    assert.equal(buildNvdRecordBlock(item, "x") + buildTechniqueBlock(item, "x"), "");
});

test("the paid feed links a report exactly where it opens", () => {
  const own = "https://intel.cyberdudebivash.com/reports/2026/12/x.html", input = [row, { ...closed, report_url: own, internal_report_url: own, pdf_url: "/reports/pdf/x.pdf" }, { ...row, report_url: own, pdf_url: "/reports/pdf/x.pdf" }, { ...closed, report_url: "https://vendor.example/report" }];
  const before = JSON.stringify(input), out = withReportLinks(input);
  assert.equal(out[0].report_url, "https://intel.cyberdudebivash.com/reports/2026/12/intel--0123456789abcdef.html");
  assert.deepEqual([out[1].report_url, out[1].internal_report_url, out[1].pdf_url], [null, null, null]);
  assert.deepEqual([out[2].report_url, out[2].pdf_url], [own, null]);                      // PDF delivery is off
  assert.equal(withReportLinks(input, true)[2].pdf_url, "/reports/pdf/x.pdf");
  assert.equal(out[3].report_url, "https://vendor.example/report");
  assert.equal(JSON.stringify(input), before);                                             // the shared copy of the feed is not changed
});

test("the report list gains only public reports that open and are not listed yet", () => {
  const feed = new Map([[row.id, row], [closed.id, closed], ["not-a-report-id", row]]);
  assert.deepEqual(addFeedReports(feed, new Set(), () => true).map(r => [r.id, r.path, r.cve]), [[row.id, `/reports/2026/12/${row.id}.html`, ["CVE-2026-11111"]]]);
  assert.equal(addFeedReports(feed, new Set([row.id]), () => true).length + addFeedReports(feed, new Set(), () => false).length, 0);
});
