/**
 * Weekly brief by email, through the REAL Worker (cron and routes) with an
 * in-memory store and a fake mail provider. No real address, no network.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import worker from "../index.js";
import { CONFIG_KEY, CUSTOMERS_PER_RUN, MAILS_PER_WEEK, OPTOUT_PREFIX, SENT_PREFIX, composeBrief, customerId, dueWeek, renderBrief, runWeeklyBrief, unsubscribeUrl } from "../weekly-brief-email.js";
import { fakeKV } from "./watchdog-harness.js";

const MONDAY = Date.parse("2027-01-04T02:30:00Z");
const ADMIN = "worker-admin-test-secret";
const item = (n, over = {}) => ({
  id: `intel--${n}`, title: `Flaw ${n} in Product`, severity: "HIGH", cve_id: `CVE-2027-100${n}`, cvss_score: 8.1, tlp: "TLP:CLEAR",
  source: "Vendor", kev_present: false, published_at: "2027-01-02T00:00:00Z", ...over,
});
const feedOf = (items, at = MONDAY - 3600000) => ({ generated_at: new Date(at).toISOString(), count: items.length, items });
const sub = (email, over = {}) => ({ email, tier: "PRO", status: "active", current_period_end: "2027-03-01T00:00:00Z", ...over });

function setup({ subs = [sub("a@example.com")], feed = feedOf([item(1), item(2)]), enabled = true, reply = () => 200 } = {}) {
  const kv = fakeKV({ "subscriptions:index": JSON.stringify(subs.map((s) => ({ email: s.email, tier: s.tier, status: "active" }))) });
  for (const s of subs) kv.map.set(`sub:email:${s.email.toLowerCase()}`, JSON.stringify(s));
  if (enabled) kv.map.set(CONFIG_KEY, JSON.stringify({ enabled: true }));
  const env = { REVENUE_CRM_KV: kv, API_KEYS_KV: fakeKV(), RATE_LIMIT_KV: fakeKV(), SECURITY_HUB_KV: fakeKV(), ANALYTICS_KV: fakeKV(),
    INTEL_R2: { get: async () => ({ text: async () => JSON.stringify(env.feed) }) },
    RESEND_API_KEY: "re_TEST_ONLY", CDB_JWT_SECRET: "jwt-test", ADMIN_SECRET: "admin", WORKER_ADMIN_SECRET: ADMIN };
  env.feed = feed;
  const mails = [];
  const fetchImpl = async (url, init) => {
    if (!String(url).includes("api.resend.com")) return new Response("{}", { status: 200 });
    const status = reply(mails.length);
    if (status instanceof Error) throw status;
    mails.push({ ...JSON.parse(init.body), key: init.headers["Idempotency-Key"], status });
    return new Response("{}", { status });
  };
  const run = (at = MONDAY) => runWeeklyBrief(env, at, async () => env.feed, fetchImpl);
  const call = async (method, path, { headers = {}, body } = {}) => {
    const real = globalThis.fetch, waits = [];
    globalThis.fetch = fetchImpl;
    globalThis.caches = { default: { match: async () => undefined, put: async () => {} } };
    try {
      const res = await worker.fetch(new Request(`https://intel.cyberdudebivash.com${path}`, { method, headers: { "cf-connecting-ip": "203.0.113.9", ...headers }, body: body && JSON.stringify(body) }), env, { waitUntil: (p) => waits.push(p) });
      await Promise.allSettled(waits);
      return { status: res.status, headers: res.headers, text: await res.text() };
    } finally { globalThis.fetch = real; }
  };
  return { env, kv, mails, run, call };
}
const state = (kv) => JSON.parse(kv.map.get(SENT_PREFIX + "2027-01-04"));

test("due only for 24 hours from Monday 02:30 UTC", () => {
  assert.equal(dueWeek(MONDAY), "2027-01-04");
  assert.equal(dueWeek(MONDAY - 1), null);
  assert.equal(dueWeek(MONDAY + 86400000 - 1), "2027-01-04");
  assert.equal(dueWeek(MONDAY + 86400000), null);
});

test("off by default: nothing is read from the feed, sent or stored", async () => {
  const s = setup({ enabled: false });
  const before = s.kv.map.size;
  assert.deepEqual(await s.run(), { status: "disabled" });
  assert.equal(s.mails.length, 0);
  assert.equal(s.kv.map.size, before);
  const live = setup({ enabled: true });
  assert.equal((await live.run(MONDAY - 86400000)).status, "not_due");
  delete live.env.RESEND_API_KEY;
  assert.equal((await live.run()).status, "not_configured");
});

test("the real cron stays silent while off, and sends when on", async () => {
  for (const enabled of [false, true]) {
    const s = setup({ enabled });
    const real = globalThis.fetch, waits = [], bodies = [];
    globalThis.fetch = async (u, i) => { if (String(u).includes("api.resend.com")) bodies.push(JSON.parse(i.body)); return new Response("{}", { status: 200 }); };
    try {
      await worker.scheduled({ cron: "15min", scheduledTime: MONDAY }, s.env, { waitUntil: (p) => waits.push(p) });
      await Promise.allSettled(waits);
    } finally { globalThis.fetch = real; }
    assert.equal(bodies.length, enabled ? 1 : 0);
  }
});

test("only active paying customers get it, once", async () => {
  const s = setup({ subs: [
    sub("Paid@Example.com"), sub("paid@example.com"), sub("ent@example.com", { tier: "ENTERPRISE", current_period_end: null }), sub("mssp@example.com", { tier: "MSSP" }),
    sub("free@example.com", { tier: "FREE" }), sub("gone@example.com", { status: "cancelled" }), sub("late@example.com", { current_period_end: "2027-01-01T00:00:00Z" }),
    sub("client@example.com", { mssp_parent_id: "m1" }), sub("bad address@example.com"), sub("optout@example.com"),
  ] });
  s.kv.map.set(OPTOUT_PREFIX + await customerId("optout@example.com"), "{}");
  const first = await s.run();
  assert.deepEqual([first.status, first.sent, first.finished], ["ok", 3, true]);
  assert.deepEqual(s.mails.map((m) => m.to.join()).sort(), ["ent@example.com", "mssp@example.com", "paid@example.com"]);
  assert.equal(new Set(s.mails.map((m) => m.key)).size, 3);
  assert.equal((await s.run(MONDAY + 900000)).status, "finished");
  assert.equal(s.mails.length, 3);
  assert.doesNotMatch(JSON.stringify(state(s.kv)) + JSON.stringify(first), /@/, "no address in the record or the log line");
});

test("many customers: a few per run, and never over the weekly limit", async () => {
  const s = setup({ subs: Array.from({ length: MAILS_PER_WEEK + 5 }, (_, i) => sub(`c${i}@example.com`)) });
  assert.equal((await s.run()).sent, CUSTOMERS_PER_RUN);
  let last;
  for (let i = 1; i < 12; i += 1) last = await s.run(MONDAY + i * 900000);
  assert.equal(s.mails.length, MAILS_PER_WEEK);
  assert.equal(new Set(s.mails.map((m) => m.to[0])).size, MAILS_PER_WEEK);
  assert.deepEqual([last.status, last.finished], ["weekly_limit", false]);
});

test("a provider stop is retried with the same key and the same content", async () => {
  for (const problem of [429, 401, 503, new Error("cut off")]) {
    let bad = true;
    const s = setup({ reply: () => (bad ? problem : 200) });
    assert.deepEqual([(await s.run()).status, state(s.kv).finished], ["provider_unavailable", false]);
    bad = false;
    s.env.feed = feedOf([item(9)]);
    assert.equal((await s.run(MONDAY + 900000)).sent, 1);
    if (!(problem instanceof Error)) {
      const [a, b] = s.mails;
      assert.deepEqual({ ...a, status: 0 }, { ...b, status: 0 });
    }
  }
});

test("a refused address is given up after three tries and does not stop the others", async () => {
  const s = setup({ subs: [sub("bad@example.com"), sub("good@example.com")], reply: (n) => (n === 0 || n >= 2 ? 422 : 200) });
  for (let i = 0; i < 4; i += 1) await s.run(MONDAY + i * 900000);
  assert.equal(s.mails.filter((m) => m.to[0] === "bad@example.com").length, 3);
  assert.equal(s.mails.filter((m) => m.to[0] === "good@example.com").length, 1);
  assert.equal(state(s.kv).finished, true);
});

test("a repeated key counts as delivered", async () => {
  const s = setup({ reply: () => 409 });
  assert.equal((await s.run()).finished, true);
});

test("a stale, damaged or empty feed sends nothing; a later run sends", async () => {
  const s = setup({ feed: feedOf([item(1)], MONDAY - 9 * 3600000) });
  assert.equal((await s.run()).status, "feed_not_fresh");
  s.env.feed = { ...feedOf([item(1)]), count: 7 };
  assert.equal((await s.run()).status, "feed_not_fresh");
  s.env.feed = feedOf([item(1, { published_at: "2026-12-01T00:00:00Z" })]);
  assert.equal((await s.run()).status, "no_recent_advisories");
  assert.equal(s.mails.length, 0);
  s.env.feed = feedOf([item(1)]);
  assert.equal((await s.run(MONDAY + 900000)).sent, 1);
});

test("restricted, undated and old advisories stay out; facts come from the feed only", () => {
  const c = composeBrief(feedOf([
    item(1, { kev_present: true, kev_due: "2027-01-20" }), item(2, { cvss_score: null, cve_id: undefined, cve: "CVE-2027-1002" }), item(3, { cve_id: null, severity: "LOW" }),
    item(4, { tlp: "TLP:AMBER" }), item(5, { tlp: undefined }), item(6, { published_at: "2026-12-20T00:00:00Z" }), item(7, { published_at: null }), item(8, { published_at: "2027-02-01T00:00:00Z" }),
  ]), MONDAY);
  assert.equal(c.advisories, 3);
  assert.deepEqual(c.items.map((i) => i.title).sort(), ["Flaw 1 in Product", "Flaw 2 in Product", "Flaw 3 in Product"]);
  const by = Object.fromEntries(c.items.map((i) => [i.title[5], i]));
  assert.deepEqual([c.items[0].title, by[1].kev, by[1].kev_due, by[1].cvss], ["Flaw 1 in Product", true, "2027-01-20", "8.1"]);
  assert.deepEqual([by[2].cvss, by[2].kev, by[3].link], [null, false, null]);
  assert.deepEqual([by[1].link, by[2].link], ["https://nvd.nist.gov/vuln/detail/CVE-2027-1001", "https://nvd.nist.gov/vuln/detail/CVE-2027-1002"]);
});

test("entries of the KEV catalog stay separate stories, with their own facts", () => {
  const kev = (n, over) => item(n, { id: `kev--${n}`, cve_id: undefined, cve: `CVE-2027-200${n}`, kev_present: undefined, kev: true, source: "CISA-KEV", due_date: "2027-01-10", title: `Acme Box -- Acme Box ${n} Injection Vulnerability`, source_url: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog", ...over });
  const c = composeBrief(feedOf([kev(1, { ransomware_use: "Known" }), kev(2), kev(3)]), MONDAY);
  assert.deepEqual(c.items.map((i) => [i.title, i.kev, i.kev_due, i.ransomware]).sort(), [1, 2, 3].map((n) => [`Acme Box ${n} Injection Vulnerability`, true, "2027-01-10", n === 1]));
});

test("feed text cannot become markup in the mail", () => {
  const c = composeBrief(feedOf([item(1, { title: `<img src=x onerror="a">"'& x`, source: `"><script>` })]), MONDAY);
  const mail = renderBrief(c, "2027-01-04", "https://x/?c=1&t=2");
  assert.doesNotMatch(mail.html, /<img|<script|onerror="/);
  assert.match(mail.html, /No analyst has reviewed it/);
  assert.match(mail.text, /Unsubscribe: https:\/\/x\/\?c=1&t=2/);
  assert.match(mail.subject, /^Weekly threat brief, 4 January 2027: 1 urgent story$/);
});

test("unsubscribe: opening the link changes nothing, POST does, and no more mail follows", async () => {
  const s = setup();
  const url = new URL(await unsubscribeUrl(s.env, "A@example.com"));
  assert.doesNotMatch(url.href, /example/);
  const path = url.pathname + url.search, optout = OPTOUT_PREFIX + await customerId("a@example.com");
  const opened = await s.call("GET", path);
  assert.equal(opened.status, 200);
  assert.match(opened.headers.get("content-type"), /text\/html/);
  assert.match(opened.headers.get("cache-control"), /no-store/);
  assert.match(opened.text, /<form method="post"/);
  assert.equal((await s.call("HEAD", path)).text, "");
  assert.equal(s.kv.map.has(optout), false);
  assert.equal((await s.call("POST", path)).status, 200);
  assert.equal(s.kv.map.has(optout), true);
  assert.equal((await s.run()).sent, 0);
  assert.equal(s.mails.length, 0);
});

test("a changed or missing unsubscribe token is refused and stores nothing", async () => {
  const s = setup();
  const good = new URL(await unsubscribeUrl(s.env, "a@example.com"));
  const other = await customerId("b@example.com");
  const before = s.kv.map.size;
  for (const q of ["", `?c=${other}&t=${good.searchParams.get("t")}`, `?c=${good.searchParams.get("c")}&t=${"0".repeat(64)}`, `?c=<script>&t=x`]) {
    const r = await s.call("POST", good.pathname + q);
    assert.equal(r.status, 400);
    assert.doesNotMatch(r.text, /<script>/);
  }
  assert.equal(s.kv.map.size, before);
  assert.equal((await s.call("DELETE", good.pathname)).status, 405);
});

test("operator control: credential required, tests go to our own addresses only, on and off", async () => {
  const s = setup({ enabled: false });
  s.env.feed = feedOf([item(1, { published_at: new Date(Date.now() - 86400000).toISOString() })], Date.now() - 60000);
  const path = "/api/admin/weekly-brief", headers = { "X-Admin-Secret": ADMIN };
  for (const h of [{}, { "X-Admin-Secret": "wrong" }, { "X-Admin-Key": "admin" }]) assert.equal((await s.call("POST", path, { headers: h, body: { action: "enable" } })).status, 403);
  assert.equal(s.kv.map.has(CONFIG_KEY), false);
  const now = JSON.parse((await s.call("GET", path, { headers })).text);
  assert.deepEqual([now.enabled, now.paid_subscriptions_in_index, now.content_now], [false, 1, "1 stories from 1 advisories"]);
  assert.equal((await s.call("POST", path, { headers, body: { action: "test", to: "a@example.com" } })).status, 400);
  assert.equal(s.mails.length, 0);
  assert.equal((await s.call("POST", path, { headers, body: { action: "test", to: "bivash@cyberdudebivash.com" } })).status, 200);
  assert.deepEqual(s.mails.map((m) => m.to), [["bivash@cyberdudebivash.com"]]);
  assert.match(s.mails[0].headers["List-Unsubscribe"], /^<https:\/\/intel\.cyberdudebivash\.com\/api\/email\/unsubscribe\?c=/);
  for (const action of ["enable", "disable"]) {
    assert.equal(JSON.parse((await s.call("POST", path, { headers, body: { action } })).text).enabled, action === "enable");
    assert.equal(JSON.parse(s.kv.map.get(CONFIG_KEY)).enabled, action === "enable");
  }
  assert.equal((await s.call("POST", path, { headers })).status, 400);
  assert.doesNotMatch(JSON.stringify([...s.env.SECURITY_HUB_KV.map.values()]), /example\.com/);
});
