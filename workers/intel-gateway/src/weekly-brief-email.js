/**
 * Weekly threat brief by email, for paying customers. DORMANT.
 *
 * Nothing goes to customers until the operator switches it on (KV record
 * weekly_brief:config, set through POST /api/admin/weekly-brief). A new
 * recurring workload needs founder approval first: see
 * config/cloudflare_pre_revenue_guard.json.
 *
 * It runs on the existing 15-minute trigger, from Monday 08:00 India time
 * (02:30 UTC) for 24 hours, a few customers per run:
 *   - content comes from the live feed through the same ranking as the Cyber
 *     Watchdog brief (buildWatchdogBrief). A stale or damaged feed sends
 *     nothing; the next run tries again. Only TLP:CLEAR advisories dated in
 *     the last 7 days are used, and one week has one stored content.
 *   - a recipient needs an active paid subscription record at that moment
 *     and must not have unsubscribed. Clients of an MSSP are left out.
 *   - nobody gets a week twice: handled customers are recorded, and the mail
 *     provider refuses a repeated Idempotency-Key.
 *
 * Addresses are never logged, returned, or put in a link: customers are known
 * here by the SHA-256 of their address. Never throws into the trigger.
 */
import { buildWatchdogBrief } from './cyber-watchdog.js';
import { publicTlpJsonVerified } from './intel-static-proxy.js';
import { kevListed } from './watchdog-priority.js';

export const CONFIG_KEY = "weekly_brief:config";
export const CONTENT_PREFIX = "weekly_brief:content:";
export const SENT_PREFIX = "weekly_brief:sent:";
export const OPTOUT_PREFIX = "weekly_brief:optout:";
export const UNSUBSCRIBE_PATH = "/api/email/unsubscribe";
export const ADMIN_PATH = "/api/admin/weekly-brief";
export const TEST_RECIPIENTS = Object.freeze(["bivash@cyberdudebivash.com", "contact@cyberdudebivash.in"]);
export const CUSTOMERS_PER_RUN = 10;
// The provider's free plan allows 100 mails a day for the whole platform;
// the rest stays free for activation and payment mails.
export const MAILS_PER_WEEK = 80;
export const MAX_ATTEMPTS = 3;

const SITE = "https://intel.cyberdudebivash.com";
const DAY_MS = 86400000;
const START_MS = 2.5 * 3600000;              // 02:30 UTC
const STATE_TTL_SECONDS = 35 * 86400;
const PAID_TIERS = new Set(["PRO", "ENTERPRISE", "MSSP"]);
const LIVE_STATUSES = new Set(["active", "expiring", "renewed"]);

/** The Monday (YYYY-MM-DD) whose brief is due now, or null outside its 24 hours. */
export function dueWeek(nowMs) {
  const start = new Date(nowMs - START_MS);
  return start.getUTCDay() === 1 ? start.toISOString().slice(0, 10) : null;
}

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const normal = (email) => String(email || "").trim().toLowerCase();
export const customerId = async (email) => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(normal(email))));

async function hmacKey(env) {
  return crypto.subtle.importKey("raw", new TextEncoder().encode(env.CDB_JWT_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign", "verify"]);
}
const signedText = (id) => new TextEncoder().encode("weekly-brief-unsubscribe:" + id);

export async function unsubscribeUrl(env, email) {
  const id = await customerId(email);
  return `${SITE}${UNSUBSCRIBE_PATH}?c=${id}&t=${hex(await crypto.subtle.sign("HMAC", await hmacKey(env), signedText(id)))}`;
}

async function validUnsubscribe(env, id, token) {
  if (!env.CDB_JWT_SECRET || !/^[0-9a-f]{64}$/.test(id) || !/^[0-9a-f]{64}$/.test(token)) return false;
  return crypto.subtle.verify("HMAC", await hmacKey(env), Uint8Array.from(token.match(/../g), (x) => parseInt(x, 16)), signedText(id));
}

/** The brief's content from the live feed, or { reason } when there is none to send. */
export function composeBrief(feed, nowMs) {
  // The whole publication must be fresh and intact before a part of it is used.
  if (buildWatchdogBrief(feed, { tier: "PRO", limit: 1, nowMs }).status !== 200) return { reason: "feed_not_fresh" };
  const recent = feed.items.filter((item) => {
    const at = Date.parse(item.published_at || item.timestamp || "");
    return at > nowMs - 7 * DAY_MS && at <= nowMs + 3600000 && publicTlpJsonVerified(item);
  });
  if (!recent.length) return { reason: "no_recent_advisories" };
  const brief = buildWatchdogBrief({ ...feed, items: recent, count: recent.length }, { tier: "PRO", limit: 10, nowMs });
  if (brief.status !== 200 || !brief.body.items.length) return { reason: "no_recent_advisories" };
  const byId = new Map(recent.map((item) => [item.id, item]));
  return {
    generated_at: feed.generated_at,
    advisories: recent.length,
    items: brief.body.items.map((row) => {
      const item = byId.get(row.id) || {};
      // The feed's sources name the CVE field differently.
      const cves = [...new Set([item.cve_id, item.cve, ...row.cve_ids].map((c) => String(c || "").toUpperCase()).filter((c) => /^CVE-\d{4}-\d{4,}$/.test(c)))];
      const cvss = Number(item.cvss_score);
      return {
        title: row.title.replace(/^(?:(\S+) (?=\1 ))?(.{3,}?) -- (?=\2 )/, ""),   // KEV entries repeat the product name
        severity: row.severity || "Not rated",
        kev: kevListed(item) === true,
        kev_due: [item.kev_due, item.due_date].find((d) => /^\d{4}-\d{2}-\d{2}$/.test(d || "")) || null,
        ransomware: item.ransomware_use === "Known",
        cvss: item.cvss_score != null && cvss > 0 && cvss <= 10 ? cvss.toFixed(1) : null,
        cves: cves.slice(0, 4),
        source: row.source,
        link: cves.length ? `https://nvd.nist.gov/vuln/detail/${cves[0]}` : null,
      };
    }),
  };
}

const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const dayText = (iso) => new Date(iso).toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });

/** Subject, HTML and plain text for one customer. */
export function renderBrief(content, week, unsubscribe) {
  const kev = content.items.filter((i) => i.kev).length;
  const facts = (i) => [
    i.severity, i.cvss && `CVSS ${i.cvss}`,
    i.kev && `Known exploited (CISA)${i.kev_due ? `, US agency deadline ${i.kev_due}` : ""}`,
    i.ransomware && "Used in ransomware attacks (CISA)",
    i.cves.join(", "), i.source && `Source: ${i.source}`,
  ].filter(Boolean);
  const intro = `The live feed holds ${content.advisories} ${content.advisories === 1 ? "advisory" : "advisories"} from the last 7 days. `
    + (content.items.length === content.advisories ? "The most urgent comes first." : `Below: the ${content.items.length} most urgent, with reports of the same story joined.`)
    + (kev ? ` ${kev} ${kev === 1 ? "is" : "are"} known to be exploited.` : "");
  const note = `Compiled automatically from the live feed (${content.generated_at}). No analyst has reviewed it. Check the vendor's advisory before you act.`;
  const why = "You get this mail because the weekly threat brief is part of your SENTINEL APEX plan. Unsubscribing does not change your plan.";
  const rows = content.items.map((i, n) => `<tr><td style="padding:14px 0;border-top:1px solid #d9e0ea;">
<div style="font-size:16px;font-weight:bold;color:#0f1b2d;">${n + 1}. ${i.link ? `<a href="${esc(i.link)}" style="color:#0b57a4;">${esc(i.title)}</a>` : esc(i.title)}</div>
<div style="font-size:14px;color:#44546a;margin-top:4px;">${facts(i).map(esc).join(" &middot; ")}</div></td></tr>`).join("\n");
  const html = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Weekly threat brief</title></head>
<body style="margin:0;background:#eef2f7;font-family:Arial,Helvetica,sans-serif;"><table role="presentation" width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:20px 10px;">
<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:620px;background:#ffffff;border-radius:8px;"><tr><td style="padding:24px;">
<div style="font-size:13px;color:#44546a;">CYBERDUDEBIVASH&reg; SENTINEL APEX</div>
<h1 style="font-size:22px;color:#0f1b2d;margin:6px 0 10px;">Weekly threat brief, ${esc(dayText(week))}</h1>
<p style="font-size:15px;line-height:1.5;color:#26364b;margin:0 0 16px;">${esc(intro)}</p>
<table role="presentation" width="100%" cellpadding="0" cellspacing="0">
${rows}
</table>
<p style="margin:18px 0;"><a href="${SITE}/" style="display:inline-block;background:#0b57a4;color:#ffffff;padding:12px 20px;border-radius:6px;text-decoration:none;font-size:15px;">Open the dashboard</a></p>
<p style="font-size:13px;line-height:1.5;color:#44546a;">${esc(note)}</p>
<p style="font-size:13px;line-height:1.5;color:#44546a;">${esc(why)} <a href="${esc(unsubscribe)}" style="color:#0b57a4;">Unsubscribe from the weekly brief</a>. Questions: <a href="mailto:bivash@cyberdudebivash.com" style="color:#0b57a4;">bivash@cyberdudebivash.com</a></p>
</td></tr></table></td></tr></table></body></html>`;
  const text = [`CYBERDUDEBIVASH(R) SENTINEL APEX`, `Weekly threat brief, ${dayText(week)}`, "", intro, "",
    ...content.items.flatMap((i, n) => [`${n + 1}. ${i.title}`, `   ${facts(i).join(" | ")}`, ...(i.link ? [`   ${i.link}`] : []), ""]),
    `Dashboard: ${SITE}/`, "", note, "", why, `Unsubscribe: ${unsubscribe}`, "Questions: bivash@cyberdudebivash.com"].join("\n");
  return { subject: `Weekly threat brief, ${dayText(week)}: ${content.items.length} urgent ${content.items.length === 1 ? "story" : "stories"}`, html, text };
}

/** One mail. Returns "sent", "limit" (stop for now) or "failed". */
async function sendBrief(env, email, content, week, key, fetchImpl) {
  const unsubscribe = await unsubscribeUrl(env, email);
  try {
    const res = await fetchImpl("https://api.resend.com/emails", {
      method: "POST",
      headers: { Authorization: `Bearer ${env.RESEND_API_KEY}`, "Content-Type": "application/json", "Idempotency-Key": key },
      body: JSON.stringify({
        from: "CYBERDUDEBIVASH(R) Sentinel APEX <noreply@cyberdudebivash.com>",
        reply_to: "bivash@cyberdudebivash.com",
        to: [email],
        ...renderBrief(content, week, unsubscribe),
        headers: { "List-Unsubscribe": `<${unsubscribe}>`, "List-Unsubscribe-Post": "List-Unsubscribe=One-Click" },
      }),
      signal: AbortSignal.timeout(10000),
    });
    await res.body?.cancel();
    if (res.ok || res.status === 409) return "sent";   // 409: this key was used, so this customer has this week's mail
    // A quota or a refused credential concerns every mail, not this customer.
    return [401, 403, 429].includes(res.status) || res.status >= 500 ? "limit" : "failed";
  } catch (_) {
    return "limit";   // the outcome is unknown: the same key is tried again in the next run
  }
}

async function recipientAllowed(env, email, id, nowMs) {
  const sub = await env.REVENUE_CRM_KV.get(`sub:email:${email}`, "json");
  if (!sub || !PAID_TIERS.has(String(sub.tier).toUpperCase()) || !LIVE_STATUSES.has(sub.status) || sub.mssp_parent_id) return false;
  if (sub.current_period_end && !(Date.parse(sub.current_period_end) > nowMs)) return false;
  return (await env.REVENUE_CRM_KV.get(OPTOUT_PREFIX + id)) === null;
}

/** Unique addresses of the paid subscriptions in the index. sub:email decides later. */
async function candidates(env) {
  const index = (await env.REVENUE_CRM_KV.get("subscriptions:index", "json")) || [];
  return [...new Set(index.filter((s) => PAID_TIERS.has(String(s?.tier).toUpperCase())).map((s) => normal(s.email)).filter((e) => /^[^\s@<>,]+@[^\s@<>,]+$/.test(e)))];
}

const configured = (env) => !!(env.REVENUE_CRM_KV && env.RESEND_API_KEY && env.CDB_JWT_SECRET);

/** One run of the trigger. */
export async function runWeeklyBrief(env, nowMs, loadFeed, fetchImpl = fetch) {
  const week = dueWeek(nowMs);
  if (!week) return { status: "not_due" };
  try {
    if (!configured(env)) return { status: "not_configured" };
    const kv = env.REVENUE_CRM_KV;
    if ((await kv.get(CONFIG_KEY, "json"))?.enabled !== true) return { status: "disabled" };
    const state = (await kv.get(SENT_PREFIX + week, "json")) || { done: {}, attempts: {}, sent: 0 };
    if (state.finished) return { status: "finished" };
    const put = (key, value) => kv.put(key, JSON.stringify(value), { expirationTtl: STATE_TTL_SECONDS });
    let content = await kv.get(CONTENT_PREFIX + week, "json");
    if (!content) {
      content = composeBrief(await loadFeed(), nowMs);
      if (content.reason) return { status: content.reason };
      await put(CONTENT_PREFIX + week, content);   // first, so a retry sends the same mail
    }
    let sent = 0, failed = 0, seen = 0, stopped = null, open = false;
    for (const email of await candidates(env)) {
      const id = await customerId(email);
      if (state.done[id]) continue;
      if (stopped || seen >= CUSTOMERS_PER_RUN || state.sent >= MAILS_PER_WEEK) { open = true; break; }
      seen += 1;
      if (!(await recipientAllowed(env, email, id, nowMs))) { state.done[id] = "skipped"; continue; }
      const result = await sendBrief(env, email, content, week, `weekly-brief-${week}-${id}`, fetchImpl);
      if (result === "sent") { state.done[id] = "sent"; state.sent += 1; sent += 1; }
      else if (result === "limit") { stopped = "provider_unavailable"; open = true; }
      else {
        failed += 1;
        state.attempts[id] = (state.attempts[id] || 0) + 1;
        if (state.attempts[id] >= MAX_ATTEMPTS) state.done[id] = "failed"; else open = true;
      }
    }
    if (open && state.sent >= MAILS_PER_WEEK) stopped = "weekly_limit";
    state.finished = !open;
    state.stopped = stopped;
    if (seen || !open) await put(SENT_PREFIX + week, state);
    return { status: stopped || "ok", week, sent, failed, total_sent: state.sent, finished: state.finished };
  } catch (err) {
    return { status: "error", error: err?.name || "Error" };   // the kind only: a message could hold an address
  }
}

/** Operator control (the caller has checked the credential): GET = state, POST { action } = test, enable, disable. */
export async function handleWeeklyBriefAdmin(request, env, loadFeed, { nowMs = Date.now(), fetchImpl = fetch } = {}) {
  if (!configured(env)) return { status: 503, body: { error: "not_configured" } };
  const kv = env.REVENUE_CRM_KV;
  if (request.method === "GET") {
    const start = new Date(nowMs - START_MS);
    const week = new Date(start.getTime() - ((start.getUTCDay() + 6) % 7) * DAY_MS).toISOString().slice(0, 10);
    const [config, state, people] = await Promise.all([kv.get(CONFIG_KEY, "json"), kv.get(SENT_PREFIX + week, "json"), candidates(env)]);
    const done = Object.values(state?.done || {});
    const content = composeBrief(await loadFeed(), nowMs);
    return { status: 200, body: {
      enabled: config?.enabled === true, changed_at: config?.changed_at || null, week,
      paid_subscriptions_in_index: people.length, mails_per_week_limit: MAILS_PER_WEEK,
      sent: done.filter((d) => d === "sent").length, skipped: done.filter((d) => d === "skipped").length, failed: done.filter((d) => d === "failed").length,
      finished: state?.finished === true, stopped: state?.stopped || null,
      content_now: content.reason || `${content.items.length} stories from ${content.advisories} advisories`,
    } };
  }
  if (request.method !== "POST") return { status: 405, body: { error: "Method not allowed", allowed: ["GET", "POST"] } };
  const body = await request.json().catch(() => null);
  const action = body?.action;
  if (action === "enable" || action === "disable") {
    await kv.put(CONFIG_KEY, JSON.stringify({ enabled: action === "enable", changed_at: new Date(nowMs).toISOString() }));
    return { status: 200, body: { enabled: action === "enable" } };
  }
  if (action === "test") {
    const to = normal(body.to);
    if (!TEST_RECIPIENTS.includes(to)) return { status: 400, body: { error: "a test goes only to one of our own addresses", allowed: TEST_RECIPIENTS } };
    const content = composeBrief(await loadFeed(), nowMs);
    if (content.reason) return { status: 409, body: { error: content.reason } };
    const result = await sendBrief(env, to, content, new Date(nowMs).toISOString().slice(0, 10), `weekly-brief-test-${crypto.randomUUID()}`, fetchImpl);
    return result === "sent" ? { status: 200, body: { test: "accepted by the mail provider", to } } : { status: 502, body: { error: "the mail provider did not accept the test" } };
  }
  return { status: 400, body: { error: "unknown action", allowed: ["test", "enable", "disable"] } };
}

/**
 * The link in the mail. GET shows a button and changes nothing, because mail
 * scanners open links; POST (the button, or a mail program's one-click
 * unsubscribe) stores the opt-out.
 */
export async function handleUnsubscribe(request, env, method) {
  const query = new URL(request.url).searchParams;
  const id = query.get("c") || "", token = query.get("t") || "";
  const page = (status, title, text) => new Response(method === "HEAD" ? null : `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${title}</title></head>
<body style="margin:0;background:#0b1220;color:#e6edf7;font:17px/1.6 Arial,Helvetica,sans-serif;"><main style="max-width:560px;margin:12vh auto;padding:0 20px;"><p style="color:#9fb0c8;">CYBERDUDEBIVASH&reg; SENTINEL APEX</p><h1 style="font-size:26px;">${title}</h1>${text}</main></body></html>`, {
    status,
    headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'" },
  });
  const contact = `<p>Questions: <a style="color:#7cc4ff;" href="mailto:bivash@cyberdudebivash.com">bivash@cyberdudebivash.com</a></p>`;
  if (!["GET", "HEAD", "POST"].includes(method)) return page(405, "This address does not work that way", contact);
  if (!env.REVENUE_CRM_KV || !(await validUnsubscribe(env, id, token))) {
    return page(400, "This link does not work", `<p>It may be incomplete. Write to us from your address and we take you off the list.</p>${contact}`);
  }
  if (method !== "POST") {
    return page(200, "Stop the weekly threat brief?", `<p>Your plan and all other messages stay as they are.</p><form method="post" action="${UNSUBSCRIBE_PATH}?c=${id}&amp;t=${token}"><button style="font:inherit;padding:12px 22px;border:0;border-radius:6px;background:#7cc4ff;color:#0b1220;cursor:pointer;">Unsubscribe</button></form>${contact}`);
  }
  await env.REVENUE_CRM_KV.put(OPTOUT_PREFIX + id, JSON.stringify({ at: new Date().toISOString() }));
  return page(200, "You are unsubscribed", `<p>You will not get the weekly threat brief any more. Your plan does not change. To get it again, write to us.</p>${contact}`);
}
