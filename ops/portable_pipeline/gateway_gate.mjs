#!/usr/bin/env node
/**
 * Portable-pipeline adapter over the REAL gateway Worker predicates (read-only, offline).
 *
 * It re-implements nothing. Every verdict below is produced by calling the Worker's own exported functions in the same order as the route handlers in
 * workers/intel-gateway/src/index.js, so a surface this adapter reports as servable (HTTP 200) is one the Worker would serve for the same bytes at the same
 * instant, and a surface it reports as 503 is one the Worker would refuse:
 *
 *   canonical / latest / pro   publicTlpJsonVerified(doc)      then denyNonFreshLiveFeed(doc)              (index.js /api/v1/intel/latest.json)
 *   health (canonical)         evaluatePublicIntelligence(doc) AND publicTlpJsonVerified(doc)              (index.js /api/health)
 *   top10                      denyNonFreshLiveFeed(canonical) then publicTlpJsonVerified(top10) then denyNonFreshLiveFeed(top10)
 *   apex                       publicTlpJsonVerified(apex)     then denyNonFreshPremiumManifest(canonical, apex)
 *
 * The aggregate per-document audit is delegated to scripts/p0_r2_public_feed_diagnostic.mjs (auditPublicFeedDocument), the repository's existing SSOT.
 *
 * The Worker reads ONE canonical object (R2 api/v1/intel/latest.json) for /api/health, /api/v1/intel/latest.json, /api/feed.json (+ /feed.json, /latest.json),
 * /api/platform/stats and /api/v1/intel/last-verified.json. For the `latest`/`canonical` role this adapter therefore also reports `routes`: the verdict of EACH of those
 * routes for the same bytes (real functions, real order: note /api/platform/stats checks freshness BEFORE classification, every other route the reverse). The repository's
 * bare-list api/feed.json is a different artifact and is never judged as that object. See docs/ops/GATEWAY_SERVING_CONTRACT.md.
 *
 * A verdict with status null means "not evaluated" (top10/apex without the canonical object); consumers must treat it as missing evidence.
 *
 * Output is a sanitised JSON document: reason codes, HTTP statuses, counts, ages and booleans. It never prints advisory ids, titles, URLs, IOCs, record
 * content, file paths or parser messages. It performs no network access and writes nothing. Exit 0 = evaluated (read the verdicts), 2 = usage/unreadable.
 *
 * Usage: node gateway_gate.mjs --now-ms <epoch-ms> --surface <role>=<local-json-path> [--surface ...]
 * Roles: canonical, latest, pro, top10, apex, reports (stored report index: classification walk only)
 */
import { createHash } from "node:crypto";
import { readFileSync, realpathSync, statSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { publicTlpJsonVerified, MAX_PUBLIC_BODY_BYTES, MAX_PUBLIC_NODES, MAX_PUBLIC_DEPTH } from "../../workers/intel-gateway/src/intel-static-proxy.js";
import { evaluatePublicIntelligence, MAX_PUBLIC_MANIFEST_AGE_HOURS, MAX_FUTURE_SKEW_HOURS } from "../../workers/intel-gateway/src/freshness-contract.js";
import { denyNonFreshLiveFeed, denyNonFreshPremiumManifest } from "../../workers/intel-gateway/src/stale-feed-policy.js";
import { buildLastVerifiedSnapshot } from "../../workers/intel-gateway/src/last-verified-snapshot.js";
import { auditPublicFeedDocument } from "../../scripts/p0_r2_public_feed_diagnostic.mjs";

export const SCHEMA = "cdb_gateway_gate_raw/1";
export const ROLES = Object.freeze(["canonical", "latest", "pro", "top10", "apex", "reports"]);
const MAX_FILE_BYTES = 8 * 1024 * 1024;

/** Worker-order verdict for a document served from the canonical-shaped live routes. */
function liveVerdict(doc, nowMs) {
  if (!publicTlpJsonVerified(doc)) return { status: 503, gate: "tlp", reason: "public_classification_unverified" };
  const denied = denyNonFreshLiveFeed(doc, nowMs);
  if (denied) return { status: denied.status, gate: "freshness", reason: denied.body.reason };
  return { status: 200, gate: "ok", reason: null };
}

function canonicalDenial(canonicalDoc, nowMs) {
  const denied = denyNonFreshLiveFeed(canonicalDoc, nowMs);
  return denied ? { status: denied.status, gate: "canonical_freshness", reason: denied.body.reason } : null;
}

// top10 and apex are judged against the Worker's ONE canonical object (R2 api/v1/intel/latest.json). Without it there is no verdict to give:
// status null = NOT EVALUATED (never a pass, and not a refusal either).
const NO_CANONICAL = Object.freeze({ status: null, gate: "canonical_not_supplied", reason: "CANONICAL_NOT_SUPPLIED" });

function verdictFor(role, doc, canonicalDoc, haveCanonical, nowMs) {
  if (role === "reports") {
    // R2 api/reports/index.json is NOT served as stored: buildCertifiedReportsFeed (index.js) re-derives the catalog and withholds uncertified entries, and no freshness
    // predicate applies to that route. The public static-artifact standard still applies to the stored object, so only the Worker's own classification walk is run.
    return publicTlpJsonVerified(doc) ? { status: 200, gate: "ok", reason: null } : { status: 503, gate: "tlp", reason: "public_classification_unverified" };
  }
  if (role === "top10") {
    if (!haveCanonical) return NO_CANONICAL;
    return canonicalDenial(canonicalDoc, nowMs) || liveVerdict(doc, nowMs);
  }
  if (role === "apex") {
    if (!haveCanonical) return NO_CANONICAL;
    if (!publicTlpJsonVerified(doc)) return { status: 503, gate: "tlp", reason: "public_classification_unverified" };
    const denied = denyNonFreshPremiumManifest(canonicalDoc, doc, nowMs);
    // denyNonFreshPremiumManifest checks the canonical feed first; its own reasons are prefixed premium_manifest_. Say which object is at fault.
    if (!denied) return { status: 200, gate: "ok", reason: null };
    return { status: denied.status, gate: String(denied.body.reason).startsWith("premium_manifest_") ? "premium_freshness" : "canonical_freshness", reason: denied.body.reason };
  }
  return liveVerdict(doc, nowMs);
}

function healthVerdict(doc, nowMs) {
  const evaluation = evaluatePublicIntelligence(doc, nowMs);
  const classified = evaluation.healthy && publicTlpJsonVerified(doc);
  const denied = evaluation.healthy && !classified;
  return {
    status: denied ? 503 : evaluation.http_status,
    reason: denied ? "public_classification_unverified" : evaluation.reason,
    freshness: evaluation.intelligence.status,
    generated_at: evaluation.intelligence.generated_at,
    age_seconds: evaluation.intelligence.age_seconds,
    advisory_count: evaluation.intelligence.advisory_count,
  };
}

/** Verdict of every route that reads the Worker's canonical object, for the same bytes at the same instant (real functions, each route's own order). */
function routeVerdicts(doc, nowMs) {
  const live = liveVerdict(doc, nowMs);                 // latest.json and feed.json: classification first, then freshness
  const health = healthVerdict(doc, nowMs);
  const tlpOk = publicTlpJsonVerified(doc);
  const fresh = denyNonFreshLiveFeed(doc, nowMs);       // /api/platform/stats: freshness first, then classification
  const stats = fresh ? { status: fresh.status, reason: fresh.body.reason } : tlpOk ? { status: 200, reason: null } : { status: 503, reason: "public_classification_unverified" };
  const lv = buildLastVerifiedSnapshot(doc, { nowMs, tlpVerified: tlpOk });
  return {
    "/api/health": { status: health.status, reason: health.reason },
    "/api/v1/intel/latest.json": { status: live.status, reason: live.reason },
    "/api/feed.json": { status: live.status, reason: live.reason },
    "/api/platform/stats": stats,
    "/api/v1/intel/last-verified.json": { status: lv.status, reason: lv.body.reason ?? null, state: lv.body.snapshot_state ?? null },
  };
}

function readSurface(path) {
  const stat = statSync(path);
  if (!stat.isFile() || stat.size < 2 || stat.size > MAX_FILE_BYTES) return { error: "FILE_MISSING_OR_OUT_OF_BOUNDS" };
  const bytes = readFileSync(path);
  const sha256 = createHash("sha256").update(bytes).digest("hex");   // of the exact bytes judged below: admission binds its evidence to this, not to a later re-read
  // A Windows PowerShell `>`/Out-File copy is UTF-16 with a BOM: the Worker (UTF-8 text()) would never see those bytes, so a diagnosis of such a copy is meaningless.
  if (bytes.length >= 2 && ((bytes[0] === 0xff && bytes[1] === 0xfe) || (bytes[0] === 0xfe && bytes[1] === 0xff))) return { error: "ENCODING_UTF16_LOCAL_COPY", bytes: stat.size, sha256 };
  let doc;
  try { doc = JSON.parse(new TextDecoder("utf-8").decode(bytes)); } catch { return { error: "NOT_JSON", bytes: stat.size, sha256 }; }
  return { doc, bytes: stat.size, sha256 };
}

export function evaluate(files, nowMs) {
  const loaded = {};
  for (const role of ROLES) if (role in files) {
    try { loaded[role] = readSurface(files[role]); } catch { loaded[role] = { error: "FILE_MISSING_OR_OUT_OF_BOUNDS" }; }
  }
  // The Worker reads ONE canonical object (R2 latest.json) for health, top10 and apex; prefer the served `latest` snapshot, else the canonical file.
  // The `canonical` role is an operator convenience for "treat this local file as the Worker's R2 latest object"; the repository's bare-list api/feed.json is NOT
  // that object (the Worker's /api/feed.json route reads R2 api/v1/intel/latest.json), so the pipeline never supplies it here.
  const canonSource = loaded.latest && loaded.latest.doc !== undefined ? loaded.latest : loaded.canonical;
  const haveCanonical = Boolean(canonSource && canonSource.doc !== undefined);
  const canonicalDoc = haveCanonical ? canonSource.doc : null;
  const surfaces = {};
  for (const role of ROLES) {
    if (!(role in loaded)) continue;
    const s = loaded[role];
    if (s.doc === undefined) { surfaces[role] = { readable: false, error: s.error, status: 503, gate: "unreadable", reason: s.error, sha256: s.sha256 ?? null }; continue; }
    const records = Array.isArray(s.doc?.items) ? s.doc.items.length : null;
    const audit = auditPublicFeedDocument(s.doc, nowMs, s.bytes);
    const out = {
      readable: true,
      bytes: s.bytes,
      sha256: s.sha256,
      records,
      ...verdictFor(role, s.doc, canonicalDoc, haveCanonical, nowMs),
      // Aggregate repository standard (stricter than the Worker for byte size, which only the static proxy enforces): reported separately, never as the Worker verdict.
      repo_publication_budget: { within_body_limit: !audit.worker_body_budget_exceeded, body_bytes: audit.public_body_bytes, root_cause_family: audit.root_cause_family,
        node_budget_exceeded: audit.worker_node_budget_exceeded, unlabeled_advisory_candidates: audit.unlabeled_advisory_candidates, top_level_label_counts: audit.top_level_label_counts },
    };
    if (role === "canonical" || role === "latest") { out.health = healthVerdict(s.doc, nowMs); out.routes = routeVerdicts(s.doc, nowMs); }
    surfaces[role] = out;
  }
  return {
    schema: SCHEMA,
    now_ms: nowMs,
    limits: { max_public_body_bytes: MAX_PUBLIC_BODY_BYTES, max_public_nodes: MAX_PUBLIC_NODES, max_public_depth: MAX_PUBLIC_DEPTH,
      max_manifest_age_hours: MAX_PUBLIC_MANIFEST_AGE_HOURS, max_future_skew_hours: MAX_FUTURE_SKEW_HOURS },
    surfaces,
  };
}

function parseArgs(argv) {
  let nowMs = null;
  const files = {};
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--now-ms" && i + 1 < argv.length) { nowMs = Number(argv[++i]); continue; }
    if (argv[i] === "--surface" && i + 1 < argv.length) {
      const spec = argv[++i];
      const at = spec.indexOf("=");
      const role = at > 0 ? spec.slice(0, at) : "";
      const path = at > 0 ? spec.slice(at + 1) : "";
      if (!ROLES.includes(role) || !path || role in files) return null;
      files[role] = path;
      continue;
    }
    return null;
  }
  if (!Number.isSafeInteger(nowMs) || nowMs <= 0 || Object.keys(files).length === 0) return null;
  return { nowMs, files };
}

function isEntrypoint() {
  try {
    if (!process.argv[1]) return false;
    const a = realpathSync(fileURLToPath(import.meta.url));
    const b = realpathSync(process.argv[1]);
    return process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b;
  } catch { return false; }
}

if (isEntrypoint()) {
  const parsed = parseArgs(process.argv.slice(2));
  if (!parsed) {
    console.error("Usage: node gateway_gate.mjs --now-ms <epoch-ms> --surface <canonical|latest|pro|top10|apex>=<local-json> [--surface ...]");
    process.exitCode = 2;
  } else {
    try {
      console.log(JSON.stringify(evaluate(parsed.files, parsed.nowMs)));
    } catch {
      console.error("CDB_GATEWAY_GATE: EVALUATION_FAILED");   // never print paths, content or parser messages
      process.exitCode = 2;
    }
  }
}
