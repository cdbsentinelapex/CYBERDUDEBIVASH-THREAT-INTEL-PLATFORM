import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { handleMISPExport } from "../enterprise-endpoints.js";

const UUID5 = /^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const items = [
  { id: "intel--1", title: "First", severity: "CRITICAL", published_at: "2026-12-01T00:00:00Z", cve_ids: ["CVE-2099-0001"], tags: ["T1190", "T1059.001", "Security News"],
    iocs: ["192.0.2.1", "192.0.2.1", "CVE-2099-0001", "cve-2099-0002", { type: "domain", value: "bad.example" }, null, { value: "" }] },
  { id: "intel--2", title: "Second", severity: "HIGH", published_at: "2026-12-02T00:00:00Z", iocs: [{ type: "ipv4", value: "192.0.2.1" }] },
  { title: "No id", severity: "LOW" },
];
const events = async (list, query = "") => {
  const res = await handleMISPExport(new Request(`https://intel.cyberdudebivash.com/api/misp/export${query}`), {}, {}, "enterprise", list, "r");
  assert.equal(res.status, 200);
  return (await res.json()).response.map((r) => r.Event);
};
const ids = (list) => list.flatMap((e) => [e.uuid, ...e.Attribute.map((a) => a.uuid)]);

test("every id is a valid UUID and stands for one thing only", async () => {
  const out = await events(items);
  const all = ids(out);
  for (const id of [...all, out[0].Org.uuid, out[0].Orgc.uuid]) assert.match(id, UUID5);
  assert.equal(new Set(all).size, all.length);      // the same address in two advisories has two ids
});

test("ids stay the same in the next export, in another order and with a filter", async () => {
  const [first] = await events(items);
  const later = (await events([...items].reverse())).find((e) => e.info === "First");
  assert.deepEqual(ids([later]), ids([first]));
  assert.deepEqual(ids(await events(items, "?severity=critical&limit=1")), ids([first]));
});

test("the id follows RFC 9562, version 5", async () => {
  const [first] = await events(items);
  const ns = Buffer.from("6ba7b8119dad11d180b400c04fd430c8", "hex");
  const h = createHash("sha1").update(ns).update("https://intel.cyberdudebivash.com/misp/event/intel--1").digest().subarray(0, 16);
  h[6] = (h[6] & 0x0f) | 0x50; h[8] = (h[8] & 0x3f) | 0x80;
  assert.equal(first.uuid.replaceAll("-", ""), h.toString("hex"));
});

test("each value stands once, and a CVE is a vulnerability, not an indicator to detect", async () => {
  const [first] = await events(items);
  assert.deepEqual(first.Attribute.map((a) => [a.type, a.value, a.to_ids]), [
    ["ip-dst", "192.0.2.1", true], ["domain", "bad.example", true], ["vulnerability", "CVE-2099-0001", false], ["vulnerability", "CVE-2099-0002", false],
  ]);
});

test("only ATT&CK techniques carry the ATT&CK label, and our own id stays readable", async () => {
  const [first] = await events(items);
  assert.deepEqual(first.Tag.slice(2).map((t) => t.name), ["mitre-attack:T1190", "mitre-attack:T1059.001", 'sentinel-apex:tag="Security News"']);
  assert.equal(first._apex_meta.id, "intel--1");
});
