// =============================================================================
// CYBERDUDEBIVASH SENTINEL APEX -- Restricted Surface Access Policy
//
// Small, dependency-free module (same reason first-party-plane.js and
// subscription-lifecycle.js are ones: index.js's import chain is not loadable
// by every runner, so pure decision logic lives here and is unit-tested with
// `node --test`). It has ZERO imports: no KV, no network, no Worker module.
//
// -----------------------------------------------------------------------------
// WHY THIS EXISTS
// -----------------------------------------------------------------------------
// Owner commercial access policy (CDB-GPEC-001 section 12, RESOLVED):
//
//   "The public homepage is a commercial acquisition dashboard. The full
//    threat intelligence dashboard, restricted reports, intelligence feeds,
//    private intelligence products and premium services are accessible only
//    to authenticated customers with applicable paid entitlements."
//   "TLP:CLEAR establishes redistribution classification. It does not
//    automatically grant anonymous access under our commercial entitlement
//    model."
//
// Before this module the gateway granted anonymous read access to the report
// catalog, report statistics, every direct report page, the report sitemap,
// the live CVE feed and the news feed, on the strength of two things that the
// owner policy overrules: (1) TLP:CLEAR classification, and (2) the exact-path
// first-party web read plane (first-party-plane.js), which only ever chose a
// rate-limit budget but was documented and used as "public by design".
//
// This module is the SINGLE place that says which surfaces are restricted
// intelligence delivery and who may read them. It does not add a new
// authentication mechanism: the caller passes the `auth` object that the
// existing first-party authorization plane (resolveAuth() in index.js) already
// produced. Authority for "who is a paid customer" stays in resolveAuth():
// subscription state, expiry, revocation, strong-consistency denial and the
// canonical tier all resolve THERE. This file only maps (surface, auth) to
// allow / deny.
//
// -----------------------------------------------------------------------------
// WHAT IS DELIBERATELY NOT RESTRICTED HERE
// -----------------------------------------------------------------------------
//   * Commercial acquisition content (pricing, plan descriptions, product
//     offers). PUBLIC_COMMERCIAL below records the ones this change had to
//     decide on, so that "approved commercial content" is an explicit,
//     reviewable list and not an accident of routing.
//   * /api/health (status) and /api/health/live (liveness). They stay public
//     with truthful HTTP semantics; only their disclosure is reduced (see
//     publicHealthProjection()).
//   * Surfaces the owner did not list. Their behavior is unchanged by this
//     module. (1.2.0: the FREE-tier projection of /api/feed.json,
//     /api/v1/intel/latest.json and the other OD-1..OD-4 surfaces was
//     classified by the owner as restricted intelligence delivery; see the
//     1.2.0 block in RESTRICTED_EXACT_SURFACES.)
// =============================================================================

export const RESTRICTED_SURFACE_POLICY_VERSION = "1.2.0";

/** Tiers that a paid commercial subscription resolves to (resolveAuth's TIERS). */
export const PAID_TIERS = Object.freeze(["PRO", "ENTERPRISE", "MSSP"]);
const PAID_TIER_SET = new Set(PAID_TIERS);

export const SURFACE_CLASS = Object.freeze({
  RESTRICTED_INTELLIGENCE: "restricted_intelligence",
  PUBLIC_COMMERCIAL: "public_commercial",
  PUBLIC_STATUS: "public_status",
});

/**
 * Exact-path restricted surfaces. Value = stable surface id used in audit
 * records and tests. Exact match only: a prefix would silently enrol future
 * routes, which is the entitlement-drift failure mode first-party-plane.js
 * already documents. Anything not listed keeps its existing behavior.
 */
export const RESTRICTED_EXACT_SURFACES = Object.freeze({
  "/api/reports/index.json": "report_catalog",
  "/api/reports/latest.json": "report_catalog",
  "/api/reports/stats.json": "report_statistics",
  "/api/v1/cve/live": "cve_live_feed",
  "/api/v1/news/feed": "news_feed",
  "/api/news/feed": "news_feed",
  // 1.1.0 (owner decision D, 9 Dec 2026): the Cyber Watchdog brief is a ranked,
  // story-grouped intelligence feed (titles, severity, source, priority band and
  // score; paid tiers add CVE ids, summaries and evidence). Its FREE projection
  // was served to anonymous callers ("public read, tier-redacted"). The offer
  // (/api/watchdog/offer) stays public below; the brief does not.
  "/api/watchdog/brief": "watchdog_brief",

  // 1.2.0 (owner classification OD-1..OD-4, docs/ops/RESTRICTED_SURFACE_ACCESS_POLICY.md
  // 18.3): the intelligence feed family and its derived products were served
  // anonymously as a FREE/masked projection. They are restricted intelligence
  // delivery. Every ROUTE that the router resolves to the same object is listed
  // (the .json/suffixless/legacy aliases) because a gate on one name and not
  // its alias is no gate. Exact match only, as above. A caller on a paid plan
  // is unaffected; the handlers behind these paths are not modified.
  //
  // OD-1 -- primary feed and derived feed products
  "/api/feed.json": "intel_feed",
  "/api/feed": "intel_feed",
  "/feed.json": "intel_feed",
  "/latest.json": "intel_latest",
  "/api/v1/intel/latest.json": "intel_latest",
  "/api/preview": "intel_preview",
  "/api/preview/": "intel_preview",
  "/api/v1/intel/stats": "intel_stats",
  "/api/v1/stats": "intel_stats",
  "/api/v1/intel/apex.json": "intel_apex",
  "/api/v1/intel/ai_summary.json": "intel_ai_summary",
  "/api/v1/intel/defcon": "intel_defcon",
  "/api/v1/intel/campaigns": "intel_campaigns",
  "/api/v1/intel/ransomware": "intel_ransomware",
  "/api/v1/intel/apt": "intel_apt",
  "/api/v1/intel/epss": "intel_epss",
  "/api/v1/intel/pulse": "intel_pulse",
  "/api/v1/intel/darkweb": "intel_darkweb",
  "/api/v1/intel/cybermap": "intel_cybermap",
  "/api/v1/geo/cybermap": "intel_cybermap",
  // OD-2 -- AI Threat Feed (same class as the Watchdog brief)
  "/api/ai-feed/live": "ai_feed_live",
  "/api/ai-feed/health": "ai_feed_health",
  // OD-3 -- aggregate CVE statistics (sibling of the two restricted CVE/news feeds)
  "/api/v1/cve/stats": "cve_stats",
  // OD-4 -- detection content
  "/api/v1/intel/detection_rules_manifest.json": "detection_rules_manifest",
});

/** Direct report pages are served under this prefix (index.js `/reports/**`). */
export const REPORT_PAGE_PREFIX = "/reports/";

/**
 * Sub-paths of the report prefix that are NOT classified as report pages by
 * this module because another handler owns their access decision:
 *   /reports/sitemap.xml -- retired as an advertisement (see
 *                           RETIRED_REPORT_SITEMAP_PATH); it never serves a
 *                           report.
 *   /reports/pdf/        -- routeAdvisoryPdf() already enforces a paid
 *                           entitlement and a disabled-until-certified gate.
 */
export const RETIRED_REPORT_SITEMAP_PATH = "/reports/sitemap.xml";
export const PAID_PDF_PREFIX = "/reports/pdf/";

/**
 * Public commercial information. These are classified explicitly so the
 * "approved commercial content" set is reviewable. Membership here is a
 * statement of classification, not an enforcement mechanism: nothing is
 * denied by being absent, and nothing is granted by being present.
 *
 * /api/watchdog/offer is the one surface in the owner's section-12 list that
 * is kept public on purpose: its body (watchdogOffer() in cyber-watchdog.js)
 * is identical for every caller and contains only plan prices, plan quotas,
 * seller identity and a scope description. It carries no feed items, no
 * counts and no intelligence, and it is the commercial acquisition route the
 * owner policy says to preserve. Flagged for explicit owner approval in
 * docs/ops/RESTRICTED_SURFACE_ACCESS_POLICY.md.
 */
export const PUBLIC_COMMERCIAL_SURFACES = Object.freeze({
  "/api/watchdog/offer": "watchdog_offer",
  "/api/ai-feed/offer": "ai_feed_offer",
  "/api/pricing": "pricing",
});

/**
 * Genuinely public marketing SAMPLES of restricted intelligence. Empty by
 * design: the owner policy says such samples must be explicitly classified
 * and separately approved. Adding an entry here is the approval record; it
 * has no effect until a handler consults it, so this list is a registry for
 * the approval decision, never an implicit allowlist.
 */
export const APPROVED_PUBLIC_SAMPLES = Object.freeze([]);

/**
 * Classify a request path. Returns null for any path this policy does not
 * govern (existing behavior applies, unchanged).
 *
 * @param {string} path URL pathname
 * @returns {{id: string, class: string} | null}
 */
export function classifySurface(path) {
  if (typeof path !== "string" || path === "") return null;
  if (Object.prototype.hasOwnProperty.call(RESTRICTED_EXACT_SURFACES, path)) {
    return { id: RESTRICTED_EXACT_SURFACES[path], class: SURFACE_CLASS.RESTRICTED_INTELLIGENCE };
  }
  if (path.startsWith(REPORT_PAGE_PREFIX)
      && path !== RETIRED_REPORT_SITEMAP_PATH
      && !path.startsWith(PAID_PDF_PREFIX)) {
    return { id: "report_page", class: SURFACE_CLASS.RESTRICTED_INTELLIGENCE };
  }
  if (Object.prototype.hasOwnProperty.call(PUBLIC_COMMERCIAL_SURFACES, path)) {
    return { id: PUBLIC_COMMERCIAL_SURFACES[path], class: SURFACE_CLASS.PUBLIC_COMMERCIAL };
  }
  return null;
}

/** True when the path is restricted intelligence delivery (cache + CORS guards use this). */
export function isRestrictedSurface(path) {
  const s = classifySurface(path);
  return !!s && s.class === SURFACE_CLASS.RESTRICTED_INTELLIGENCE;
}

/**
 * Is this caller a paid customer, according to the authorization plane?
 *
 * `auth` is the object resolveAuth() returns. A credential that resolveAuth()
 * rejected (expired, revoked, cancelled, refunded, suspended, strong-state
 * denial, KV outage) comes back as {tier: "FREE", key: null, error}, so it can
 * never satisfy this predicate. A registered-but-unpaid key is
 * {tier: "FREE", key: <raw>} and does not satisfy it either: the tier, not the
 * mere existence of a credential, is the entitlement.
 *
 * Administrator access is deliberately NOT an input: an operator secret is not
 * a customer entitlement and must not stand in for one.
 */
export function isPaidEntitled(auth) {
  if (!auth || typeof auth !== "object") return false;
  if (auth.error) return false;
  if (typeof auth.key !== "string" || auth.key === "") return false;
  return PAID_TIER_SET.has(auth.tier);
}

const NO_STORE_HEADERS = Object.freeze({
  "Cache-Control": "no-store",
  // Authorization decides the body; any cache that ignored the credential
  // would serve one caller's decision to another.
  "Vary": "Authorization, X-API-Key, X-Sentinel-Key",
  // Additive hint only. Authorization is the control; this is never relied on.
  "X-Robots-Tag": "noindex, noarchive",
});

const UPGRADE_URL = "/upgrade.html";

/**
 * Decide access to a governed surface.
 *
 * @param {{path: string, method?: string, auth: object}} req
 * @returns {{allowed: true, surface: object|null}
 *          | {allowed: false, surface: object, status: number, body: object, headers: object, credentialed: boolean}}
 */
export function evaluateRestrictedAccess(req) {
  const path = req && req.path;
  const method = String((req && req.method) || "GET").toUpperCase();
  const surface = classifySurface(path);
  if (!surface || surface.class !== SURFACE_CLASS.RESTRICTED_INTELLIGENCE) {
    return { allowed: true, surface };
  }
  // CORS preflight carries no credential by design and returns no content.
  if (method === "OPTIONS") return { allowed: true, surface };

  const auth = (req && req.auth) || {};
  if (isPaidEntitled(auth)) return { allowed: true, surface };

  // A credential WAS presented but the authorization plane rejected it. Same
  // status mapping index.js already applies to /api/* before routing, applied
  // here so the non-/api report pages behave identically.
  if (auth.error) {
    if (auth.error === "rate_limited") {
      return deny(surface, 429, { error: "Too many failed attempts", retry_after: 60 }, { "Retry-After": "60" }, true);
    }
    if (auth.error === "auth_service_unavailable") {
      return deny(surface, 503, {
        error: "Service Unavailable",
        reason: "auth_service_unavailable",
        hint: "Auth backend is temporarily unavailable -- your credential was not rejected, retry shortly.",
      }, { "Retry-After": "10" }, true);
    }
    return deny(surface, 401, {
      error: "Unauthorized",
      reason: String(auth.error),
      hint: "Provide a valid X-API-Key header or Authorization: Bearer <token>.",
    }, { "WWW-Authenticate": 'Bearer realm="sentinel-apex"' }, true);
  }

  // Registered (a key resolved) but not on a paid plan.
  if (typeof auth.key === "string" && auth.key !== "") {
    return deny(surface, 403, {
      error: "entitlement_required",
      reason: "paid_plan_required",
      message: "This intelligence surface is available to customers on a paid plan.",
      upgrade_url: UPGRADE_URL,
    }, {}, true);
  }

  // Anonymous.
  return deny(surface, 401, {
    error: "authentication_required",
    reason: "restricted_intelligence",
    message: "Sign in with a paid plan to access this intelligence surface.",
    upgrade_url: UPGRADE_URL,
  }, { "WWW-Authenticate": 'Bearer realm="sentinel-apex"' }, false);
}

function deny(surface, status, body, extraHeaders, credentialed) {
  return {
    allowed: false,
    surface,
    status,
    body,
    headers: { ...NO_STORE_HEADERS, ...extraHeaders },
    credentialed,
  };
}

// -----------------------------------------------------------------------------
// /api/health disclosure
//
// The detailed health envelope has three audiences:
//   operator (admin secret)      -> full body, unchanged (index.js)
//   customer (paid credential)   -> the envelope the public endpoint returned
//                                   before this policy, unchanged
//   anonymous                    -> publicHealthProjection() below
//
// The projection is derived from the SAME evaluation the other two views use,
// so the HTTP status and the status/reason semantics cannot diverge: a stale or
// unavailable feed is still HTTP 503, an outage is never reported as 200.
// What it removes is disclosure only:
//   * intelligence inventory: advisory/critical/KEV counts, last_sync, feed_index
//   * release policy: max_age_seconds
//   * source/publication diagnostics: publication_integrity and the fine-grained
//     reason (collapsed to the three-value PUBLIC_HEALTH_REASONS vocabulary)
// -----------------------------------------------------------------------------

export const PUBLIC_HEALTH_REASONS = Object.freeze({
  STALE: "intelligence_stale",
  UNAVAILABLE: "intelligence_unavailable",
  UNVERIFIED: "intelligence_unverified",
});

const FINE_REASON_TO_PUBLIC = Object.freeze({
  intelligence_stale: PUBLIC_HEALTH_REASONS.STALE,
  feed_unavailable: PUBLIC_HEALTH_REASONS.UNAVAILABLE,
  invalid_feed_structure: PUBLIC_HEALTH_REASONS.UNAVAILABLE,
  no_intelligence_items: PUBLIC_HEALTH_REASONS.UNAVAILABLE,
  generated_at_in_future: PUBLIC_HEALTH_REASONS.UNAVAILABLE,
  generated_at_missing: PUBLIC_HEALTH_REASONS.UNAVAILABLE,
  generated_at_invalid: PUBLIC_HEALTH_REASONS.UNAVAILABLE,
  publication_count_mismatch: PUBLIC_HEALTH_REASONS.UNVERIFIED,
  invalid_intelligence_items: PUBLIC_HEALTH_REASONS.UNVERIFIED,
  public_classification_unverified: PUBLIC_HEALTH_REASONS.UNVERIFIED,
});

/** Map any internal reason to the public vocabulary. Unknown reasons fail to "unavailable", never to a pass. */
export function coarsePublicReason(reason) {
  if (typeof reason !== "string" || reason === "") return PUBLIC_HEALTH_REASONS.UNAVAILABLE;
  return Object.prototype.hasOwnProperty.call(FINE_REASON_TO_PUBLIC, reason)
    ? FINE_REASON_TO_PUBLIC[reason]
    : PUBLIC_HEALTH_REASONS.UNAVAILABLE;
}

/** Marker so a consumer can tell which view it received without guessing from missing fields. */
export const PUBLIC_HEALTH_VIEW = "public";

/**
 * @param {object} full the envelope the handler built for the customer view
 * @returns {object} the anonymous projection (never carries counts, policy or diagnostics)
 */
export function publicHealthProjection(full) {
  const body = full && typeof full === "object" ? full : {};
  const intel = body.intelligence && typeof body.intelligence === "object" ? body.intelligence : {};
  const checks = body.checks && typeof body.checks === "object" ? body.checks : {};
  const ok = body.status === "ok";
  const out = {
    status: body.status,
    service: body.service,
    version: body.version,
  };
  if (!ok) out.reason = coarsePublicReason(body.reason);
  out.platform_reachable = body.platform_reachable === true;
  out.intelligence_available = body.intelligence_available === true;
  out.intelligence = {
    status: intel.status,
    generated_at: typeof intel.generated_at === "string" ? intel.generated_at : null,
    age_seconds: Number.isFinite(intel.age_seconds) ? intel.age_seconds : null,
  };
  out.checks = {
    gateway: checks.gateway === "ok" ? "ok" : "unavailable",
    worker_runtime: checks.worker_runtime === "ok" ? "ok" : "unavailable",
    intelligence_available: checks.intelligence_available === "ok" ? "ok" : "unavailable",
    intelligence_freshness: typeof checks.intelligence_freshness === "string" ? checks.intelligence_freshness : "unknown",
  };
  out.view = PUBLIC_HEALTH_VIEW;
  out.generated_at = body.generated_at;
  return out;
}

/** Top-level keys the anonymous projection may contain; the deploy-gate contract and tests pin this. */
export const PUBLIC_HEALTH_TOP_LEVEL = Object.freeze([
  "status", "service", "version", "reason", "platform_reachable", "intelligence_available",
  "intelligence", "checks", "view", "generated_at",
]);

/**
 * Observability payload: the live classification, for tests, docs and the
 * evidence matrix. Never exposed on a public route (it names every restricted
 * surface, which is policy detail anonymous callers do not need).
 */
export function restrictedSurfaceObservability() {
  return {
    policy: "restricted_surface_access",
    version: RESTRICTED_SURFACE_POLICY_VERSION,
    paid_tiers: [...PAID_TIERS],
    restricted_exact: { ...RESTRICTED_EXACT_SURFACES },
    restricted_prefix: { prefix: REPORT_PAGE_PREFIX, excluding: [RETIRED_REPORT_SITEMAP_PATH, PAID_PDF_PREFIX] },
    public_commercial: { ...PUBLIC_COMMERCIAL_SURFACES },
    approved_public_samples: [...APPROVED_PUBLIC_SAMPLES],
    admin_is_not_entitlement: true,
  };
}
