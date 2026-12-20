import assert from "node:assert/strict";
import { test } from "node:test";
import { handleSLAPing, slaPingDenial, SLA_PING_DENIAL_CODES } from "../sla-monitor.js";

// ---------------------------------------------------------------------------
// CYBERDUDEBIVASH(R) SENTINEL APEX -- POST /api/sla/ping denial contract.
//
// The route returned one identical 403 for four causes (header absent, the
// wrong header, a wrong value, an unset WORKER_ADMIN_SECRET binding), so the
// heartbeat's HTTP 403 could not be root-caused from the outside. The status,
// message and existing fields are frozen; `code` / `hint` are additive and the
// external reason stays coarse so an unauthenticated caller cannot learn whether
// the secret is configured. sla-monitor.js has no imports: plain `node --test`.
// ---------------------------------------------------------------------------

const SECRET = "contract-test-worker-admin-secret";
const kv = () => { const m = new Map(); return { m, get: async (k) => (m.has(k) ? m.get(k) : null), put: async (k, v) => { m.set(k, v); } }; };

function ping(headers, body = { ok: true }) {
  return new Request("https://x/api/sla/ping", {
    method: "POST",
    headers: { "Content-Type": "application/json", ...headers },
    body: JSON.stringify(body),
  });
}

// Captures the structured denial log the Worker writes for `wrangler tail`.
async function denied(request, env) {
  const lines = [];
  const original = console.log;
  console.log = (...a) => { lines.push(a.join(" ")); };
  try {
    const res = await handleSLAPing(request, env, "rid-1");
    return { res, body: await res.json(), lines };
  } finally {
    console.log = original;
  }
}

test("frozen contract: denial is still 403 with the pre-existing message and fields", async () => {
  const env = { WORKER_ADMIN_SECRET: SECRET, SECURITY_HUB_KV: kv() };
  const { res, body } = await denied(ping({ "X-Admin-Secret": "wrong" }), env);
  assert.equal(res.status, 403);
  assert.equal(res.headers.get("X-Sentinel-Version"), "201.0");
  assert.equal(body.error, true);
  assert.equal(body.message, "Admin secret required for SLA ping.");
  assert.equal(body.rid, "rid-1");
  assert.equal(body.version, "201.0");
  assert.equal(env.SECURITY_HUB_KV.m.size, 0, "a denied ping must never write");
});

test("no X-Admin-Secret header => ADMIN_SECRET_HEADER_MISSING", async () => {
  const env = { WORKER_ADMIN_SECRET: SECRET, SECURITY_HUB_KV: kv() };
  const { res, body } = await denied(ping({}), env);
  assert.equal(res.status, 403);
  assert.equal(body.code, SLA_PING_DENIAL_CODES.HEADER_MISSING);
  assert.equal(body.code, "ADMIN_SECRET_HEADER_MISSING");
});

test("X-Admin-Key sent instead of X-Admin-Secret => ADMIN_SECRET_HEADER_WRONG, even with the right value", async () => {
  // The header contract: /api/admin/* -> X-Admin-Key (ADMIN_SECRET);
  // /api/sla/ping -> X-Admin-Secret (WORKER_ADMIN_SECRET). Sending the right
  // secret in the wrong header must still be refused, and must say why.
  const env = { WORKER_ADMIN_SECRET: SECRET, ADMIN_SECRET: "other", SECURITY_HUB_KV: kv() };
  const { res, body } = await denied(ping({ "X-Admin-Key": SECRET }), env);
  assert.equal(res.status, 403);
  assert.equal(body.code, "ADMIN_SECRET_HEADER_WRONG");
  assert.match(body.hint, /X-Admin-Secret/);
  assert.match(body.hint, /WORKER_ADMIN_SECRET/);
  assert.equal(env.SECURITY_HUB_KV.m.size, 0);
});

test("wrong value and unset binding are indistinguishable to the caller (no configuration oracle)", async () => {
  const mismatch = await denied(ping({ "X-Admin-Secret": "wrong" }), { WORKER_ADMIN_SECRET: SECRET, SECURITY_HUB_KV: kv() });
  const unset = await denied(ping({ "X-Admin-Secret": "anything" }), { SECURITY_HUB_KV: kv() });
  assert.equal(mismatch.res.status, 403);
  assert.equal(unset.res.status, 403);
  assert.equal(mismatch.body.code, "ADMIN_SECRET_REJECTED");
  assert.equal(unset.body.code, "ADMIN_SECRET_REJECTED");
  assert.deepEqual(
    { ...mismatch.body, rid: undefined },
    { ...unset.body, rid: undefined },
    "response bodies must be byte-equivalent so the binding state cannot be probed",
  );
});

test("an unset binding never authenticates, including an empty header", async () => {
  for (const headers of [{}, { "X-Admin-Secret": "" }, { "X-Admin-Secret": "undefined" }]) {
    const { res } = await denied(ping(headers), { SECURITY_HUB_KV: kv() });
    assert.equal(res.status, 403);
  }
});

test("the precise reason is Worker-log only, and no secret value or length is ever logged or returned", async () => {
  const sent = "sent-secret-value-0123456789";
  const cases = [
    [{}, { WORKER_ADMIN_SECRET: SECRET }, "header_missing"],
    [{ "X-Admin-Key": sent }, { WORKER_ADMIN_SECRET: SECRET }, "wrong_header_x_admin_key"],
    [{ "X-Admin-Secret": sent }, { WORKER_ADMIN_SECRET: SECRET }, "value_mismatch"],
    [{ "X-Admin-Secret": sent }, {}, "binding_unset"],
  ];
  for (const [headers, envBase, reason] of cases) {
    const { body, lines } = await denied(ping(headers), { ...envBase, SECURITY_HUB_KV: kv() });
    assert.equal(lines.length, 1);
    const entry = JSON.parse(lines[0]);
    assert.equal(entry.event, "sla_ping_auth_denied");
    assert.equal(entry.reason, reason);
    assert.equal(entry.code, body.code);
    assert.equal("reason" in body, false, "the precise reason must not reach the caller");
    for (const text of [lines[0], JSON.stringify(body)]) {
      assert.equal(text.includes(sent), false);
      assert.equal(text.includes(SECRET), false);
      assert.equal(/\blength\b|\blen\b/i.test(text), false);
    }
  }
});

test("a correct secret still records and returns the unchanged success shape", async () => {
  const env = { WORKER_ADMIN_SECRET: SECRET, SECURITY_HUB_KV: kv() };
  const res = await handleSLAPing(ping({ "X-Admin-Secret": SECRET }, { ok: true, probe_id: "contract-1" }), env, "rid-2");
  assert.equal(res.status, 200);
  const body = await res.json();
  assert.equal(body.recorded, true);
  assert.equal(body.recorded_count, 1);
  assert.equal(body.duplicates_skipped, 0);
  assert.equal("code" in body, false);
});

test("slaPingDenial is a pure classifier and the code set is frozen", () => {
  assert.deepEqual(Object.values(SLA_PING_DENIAL_CODES).sort(),
    ["ADMIN_SECRET_HEADER_MISSING", "ADMIN_SECRET_HEADER_WRONG", "ADMIN_SECRET_REJECTED"]);
  assert.equal(Object.isFrozen(SLA_PING_DENIAL_CODES), true);
  assert.equal(slaPingDenial(new Headers({ "X-Admin-Secret": "x" }), true).reason, "value_mismatch");
  assert.equal(slaPingDenial(new Headers({ "X-Admin-Secret": "x" }), false).reason, "binding_unset");
});
