// The report page says only what the record supports, reads EPSS as a percentage and survives techniques stored as objects.
import test from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, appendFileSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const src = join(dirname(fileURLToPath(import.meta.url)), "..");
const dir = mkdtempSync(join(tmpdir(), "report-text-"));
cpSync(src, join(dir, "src"), { recursive: true });
writeFileSync(join(dir, "package.json"), '{"type":"module"}');
appendFileSync(join(dir, "src/index.js"), "\nexport { generateIntelReport as __report };\n");   // a copy: the Worker itself exports nothing extra
const { __report } = await import(pathToFileURL(join(dir, "src/index.js")).href);
test.after(() => rmSync(dir, { recursive: true, force: true }));

const row = {
  id: "intel--0123456789abcdef", title: "CVE-2026-11111: Example Tool command injection", description: "Example Tool allows OS command injection.",
  severity: "CRITICAL", cvss_score: 9.8, risk_score: 9, epss_score: 3.056, ttps: ["T1190"], source: "nvd.nist.gov",
  source_url: "https://nvd.nist.gov/vuln/detail/CVE-2026-11111", cve: ["CVE-2026-11111"], tlp: "TLP:CLEAR", timestamp: "2026-12-26T00:00:00Z",
};
const page = (item) => __report(item, "/reports/2026/12/intel--0123456789abcdef.html", [item]).replace(/<(script|style)\b[\s\S]*?<\/\1>/g, " ").replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");

const UNSUPPORTED = /trivial and widespread|active in the wild|breach until proven|breach cost|\$4|within 24-72h|breach-level|Microsoft MSRC|DBIR|INDUSTRY AVG|URL verified|major incidents requiring|widely deployed infrastructure|network-exploitable|actively exploited/i;

test("no severity brings unsupported claims", () => {
  for (const [severity, cvss_score] of [["CRITICAL", 9.8], ["HIGH", 8.1], ["MEDIUM", 5.4], ["LOW", 3.1]]) {
    const text = page({ ...row, severity, cvss_score, evidence_chain: { chain_of_custody: ["Source URL verified: https://example.com/a"] } });
    assert.equal(text.match(UNSUPPORTED)?.[0], undefined, severity);
  }
  assert.match(page({ ...row, description: "", source_url: "", cve: [], ttps: [] }), /No analyst has reviewed it/);
});

test("EPSS is shown as the percentage it is stored as", () => {
  const text = page(row);
  assert.match(text, /3\.1%/);
  assert.doesNotMatch(text, /305\.6|\b[1-9]\d{2,}(?:\.\d+)?% (?:probability|elevated)/);
  assert.doesNotMatch(text, /EPSS 3\.1%\s+-\s+elevated/);
  assert.match(page({ ...row, epss_score: 45 }), /EPSS 45\.0%\s+-\s+elevated/);
});

test("techniques stored as objects do not break the page", () => {
  const text = page({ ...row, ttps: [{ id: "T1566.001", name: "Spearphishing Attachment" }, { technique_id: "T1003" }, null] });
  assert.match(text, /T1566\.001/);
});
