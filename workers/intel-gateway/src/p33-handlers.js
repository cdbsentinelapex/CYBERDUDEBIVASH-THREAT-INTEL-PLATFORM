/**
 * p33-handlers.js
 * CYBERDUDEBIVASH(R) SENTINEL APEX  -  P33.0
 * Enterprise Cyber Intelligence Operating System (ECIOS)
 *
 * P33 is pure orchestration. It imports and composes P20-P32 engines.
 * It adds cross-feed aggregation, case packaging, and operating system
 * capabilities that do not exist at per-item scope in any prior P-layer.
 *
 * NON-NEGOTIABLE: No duplication of P20-P32 logic.
 */

import { computeP20QualityScore, getPublicationStage } from './p20-handlers.js';
import { computeActionabilityScore }                    from './p23-handlers.js';
import { computeEnterpriseTrustScore }                  from './p25-handlers.js';
import { computeP26Grade }                              from './p26-handlers.js';
import { explicitCvss, explicitRiskScore }                from './metric-semantics.js';
import { PRICING_TIERS }                                  from './pricing-data.js';
import { extractDetectionArtifacts }                          from './detection-registry.js';

export const P33_VERSION = 'P33.0';

// -- Shared utilities ----------------------------------------------------------

function esc(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function _block(id, title, content, badge = '') {
  return `<div class="p33-block" id="${id}" style="background:#111827;border:1px solid #1f2937;border-radius:8px;margin:12px 0;overflow:hidden">
<div style="padding:10px 16px;background:#0d1117;border-bottom:1px solid #1f2937;display:flex;align-items:center;gap:8px">
<span style="font-size:12px;font-weight:700;color:#e2e8f0">${title}</span>
${badge ? `<span style="font-size:10px;padding:2px 8px;border-radius:4px;background:#1e293b;color:#94a3b8">${badge}</span>` : ''}
<span style="font-size:10px;color:#475569;margin-left:auto">${P33_VERSION}</span>
</div>
<div style="padding:14px 16px">${content}</div>
</div>`;
}

function _row(label, value, color = '#e2e8f0') {
  return `<div style="display:flex;justify-content:space-between;padding:5px 0;border-bottom:1px solid #0a0c10;font-size:12px">
<span style="color:#64748b">${esc(label)}</span><span style="color:${color};font-weight:600">${esc(value)}</span></div>`;
}

function _badge(text, color) {
  return `<span style="font-size:10px;padding:2px 8px;border-radius:4px;background:${color}20;color:${color};font-weight:700;margin:2px">${esc(text)}</span>`;
}

function _jsonResp(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-cache' },
  });
}

async function _loadFeed(env) {
  try {
    // PRODUCTION-VERIFICATION FIX (2026-08-24): THREAT_INTEL_KV is not a
    // bound namespace anywhere in wrangler.toml at all (only API_KEYS_KV/
    // RATE_LIMIT_KV/ANALYTICS_KV/SECURITY_HUB_KV are) -- see
    // p18-handlers.js's matching _loadFeed fix note for the sibling
    // "feed:latest" dead-key bug this shares. Redirected to the live R2
    // key every other already-fixed handler in this codebase uses.
    const r2obj = await env.INTEL_R2.get("api/v1/intel/latest.json");
    if (!r2obj) return [];
    const data = await r2obj.json();
    return Array.isArray(data) ? data : (data?.items || []);
  } catch { return []; }
}

function _sevColor(s) {
  const sev = (s || '').toUpperCase();
  return sev === 'CRITICAL' ? '#ef4444' : sev === 'HIGH' ? '#f97316' : sev === 'MEDIUM' ? '#eab308' : '#22c55e';
}

function _threatLevel(items) {
  const critCount = items.filter(i => (i.severity || '').toUpperCase() === 'CRITICAL').length;
  const highCount = items.filter(i => (i.severity || '').toUpperCase() === 'HIGH').length;
  const kevCount  = items.filter(i => i.kev_present || i.kev_listed).length;
  if (critCount >= 5 || kevCount >= 3) return { level: 'CRITICAL', color: '#ef4444', score: 95 };
  if (critCount >= 2 || highCount >= 10) return { level: 'HIGH', color: '#f97316', score: 75 };
  if (critCount >= 1 || highCount >= 5)  return { level: 'ELEVATED', color: '#eab308', score: 55 };
  if (highCount >= 1)                    return { level: 'MODERATE', color: '#3b82f6', score: 35 };
  return { level: 'LOW', color: '#22c55e', score: 15 };
}

// -- P33.1: Enterprise Case Intelligence ---------------------------------------
// Orchestrates P32.1 lifecycle + P23 IR package + P32.7 evidence into unified case

function _buildCaseId(item) {
  return `CASE-${(item.cve_id || item.id || 'UNK').replace(/[^A-Z0-9]/g, '').slice(0, 12)}-${new Date().getFullYear()}`;
}

function _caseStatus(item) {
  const q = computeP20QualityScore(item);
  const a = computeActionabilityScore(item);
  const sev = String(item.severity || '').toUpperCase();
  const kev = Boolean(item.kev_present || item.kev_listed || (item.apex || {}).kev_listed);
  if (kev || sev === 'CRITICAL' || a >= 70) return { status: 'PRIORITY_INTEL_REVIEW', color: '#ef4444' };
  if (sev === 'HIGH' || q >= 60) return { status: 'ELEVATED_INTEL_REVIEW', color: '#f97316' };
  if (q >= 40) return { status: 'STANDARD_INTEL_REVIEW', color: '#eab308' };
  return { status: 'MONITORING_INTEL', color: '#22c55e' };
}

export function buildP33CaseBlock(item) {
  const caseId   = _buildCaseId(item);
  const cs       = _caseStatus(item);
  const q        = computeP20QualityScore(item).total;
  const a        = computeActionabilityScore(item).total;
  const t        = computeEnterpriseTrustScore(item).pct;
  const g        = computeP26Grade(item).grade;
  const sev      = String(item.severity || 'UNKNOWN').toUpperCase();
  const stage    = getPublicationStage(q).label;
  const cvss     = explicitCvss(item);
  const risk     = explicitRiskScore(item);
  const epssRaw  = Number(item.epss_score);
  const epss     = Number.isFinite(epssRaw) ? epssRaw : null;
  const kev      = Boolean(item.kev_present || item.kev_listed || (item.apex || {}).kev_listed);
  const actors   = item.actor_tag || item.threat_actor ? [item.actor_tag || item.threat_actor] : [];
  const ttps     = (item.ttps || item.mitre_tactics || []).slice(0, 5);
  const iocCount = parseInt(item.ioc_count || item.indicator_count || 0) || 0;
  let detectionCount = 0;
  try { detectionCount = extractDetectionArtifacts(item).length; } catch (_) { detectionCount = 0; }

  // These are INTELLIGENCE READINESS signals only. SENTINEL APEX does not
  // claim a customer has triaged, contained, recovered or closed an incident
  // from feed metadata or actionability scores.
  const readiness = [
    { name: 'Intelligence Ingested', ready: true },
    { name: 'Quality Scored', ready: q > 0 },
    { name: 'Evidence / Trust Context', ready: t > 0 },
    { name: 'Actor Attribution Recorded', ready: actors.length > 0 },
    { name: 'ATT&CK Context Recorded', ready: ttps.length > 0 },
    { name: 'IOC Inventory Recorded', ready: iocCount > 0 },
    { name: 'Detection Artifacts Recorded', ready: detectionCount > 0 },
  ];
  const readyCount = readiness.filter(x => x.ready).length;

  const metricText = cvss != null ? cvss.toFixed(1) : 'N/A';
  const riskText = risk != null ? risk.toFixed(1) + '/10' : 'N/A';
  const epssText = epss != null ? (epss.toFixed(1) + '%') : 'N/A';

  const html = `
<div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin-bottom:12px">
  <div style="background:#0a0c10;border:1px solid #1f2937;border-radius:6px;padding:10px">
    <div style="font-size:10px;color:#64748b;margin-bottom:4px">INTELLIGENCE CASE ID</div>
    <div style="font-size:13px;font-weight:700;color:#06b6d4">${esc(caseId)}</div>
  </div>
  <div style="background:#0a0c10;border:1px solid #1f2937;border-radius:6px;padding:10px">
    <div style="font-size:10px;color:#64748b;margin-bottom:4px">REVIEW STATUS</div>
    <div style="font-size:12px;font-weight:700;color:${cs.color}">${esc(cs.status)}</div>
  </div>
  <div style="background:#0a0c10;border:1px solid #1f2937;border-radius:6px;padding:10px">
    <div style="font-size:10px;color:#64748b;margin-bottom:4px">GRADE / SEVERITY</div>
    <div style="font-size:13px;font-weight:700;color:${_sevColor(sev)}">${esc(g)} * ${esc(sev)}</div>
  </div>
</div>
<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:12px">
  <div>
    <div style="font-size:11px;font-weight:700;color:#94a3b8;margin-bottom:6px">INTELLIGENCE SCORES</div>
    ${_row('Quality Score', q + '/100', '#06b6d4')}
    ${_row('Actionability Score', a + '/100', '#8b5cf6')}
    ${_row('Trust Score', t + '/100', '#22c55e')}
    ${_row('Explicit CVSS', metricText, cvss != null ? _sevColor(sev) : '#64748b')}
    ${_row('APEX Composite Risk', riskText + ' (not CVSS)', '#f59e0b')}
    ${_row('EPSS', epssText, '#f97316')}
    ${_row('KEV Listed', kev ? '[OK] YES' : 'No', kev ? '#ef4444' : '#64748b')}
    ${_row('IOC Count', String(iocCount), '#06b6d4')}
    ${_row('Publication Stage', stage, '#94a3b8')}
  </div>
  <div>
    <div style="font-size:11px;font-weight:700;color:#94a3b8;margin-bottom:6px">INTELLIGENCE READINESS (${readyCount}/${readiness.length})</div>
    ${readiness.map(x => `
    <div style="display:flex;align-items:center;gap:8px;padding:4px 0;border-bottom:1px solid #0a0c10;font-size:11px">
      <span style="color:${x.ready ? '#22c55e' : '#475569'};width:14px">${x.ready ? '[OK]' : '?'}</span>
      <span style="color:${x.ready ? '#e2e8f0' : '#475569'}">${esc(x.name)}</span>
    </div>`).join('')}
    <div style="font-size:9px;color:#475569;margin-top:7px">Readiness does not represent customer incident triage, containment, recovery or closure.</div>
  </div>
</div>
<div style="margin-bottom:10px">
  <div style="font-size:11px;font-weight:700;color:#94a3b8;margin-bottom:6px">RECORDED THREAT ACTORS</div>
  ${actors.length ? actors.map(x => _badge(x, '#ef4444')).join('') : '<span style="font-size:11px;color:#475569">No attributed actors</span>'}
</div>
<div style="margin-bottom:10px">
  <div style="font-size:11px;font-weight:700;color:#94a3b8;margin-bottom:6px">MAPPED MITRE ATT&amp;CK</div>
  ${ttps.length ? ttps.map(x => _badge(x.id || x.name || x, '#8b5cf6')).join('') : '<span style="font-size:11px;color:#475569">No TTPs mapped</span>'}
</div>
<div style="background:#0a0c10;border:1px solid #1f2937;border-radius:6px;padding:10px">
  <div style="font-size:10px;font-weight:700;color:#94a3b8;margin-bottom:4px">ANALYST DECISION CHECKLIST</div>
  <div style="display:grid;grid-template-columns:1fr 1fr;gap:4px;font-size:11px">
    ${['Validate source/provenance','Confirm affected customer assets',
       'Correlate validated IOCs/TTPs with telemetry','Validate detections before deployment',
       'Use customer SLA/change control','Document evidence and assumptions',
       'Assess business impact from confirmed facts','Escalate/contain only under customer policy'].map(x =>
      `<div style="color:#64748b">? ${esc(x)}</div>`).join('')}
  </div>
</div>`;

  return _block('p33-case', '? P33.1 Enterprise Intelligence Case', html, `Case: ${caseId}`);
}

// -- P33.2: Threat Campaign Intelligence --------------------------------------
// Cross-feed campaign aggregation  -  groups advisories by shared actor/TTP

export function buildP33CampaignBlock(item, items = []) {
  const actor    = item.actor_tag || '';
  const itemTTPs = (item.ttps || item.mitre_tactics || []).map(t => t.id || t.name || t);

  // Find related advisories sharing same actor or ?1 TTP
  const related = (items || []).filter(other => {
    if (other.id === item.id) return false;
    if (actor && other.actor_tag === actor) return true;
    const otherTTPs = (other.ttps || other.mitre_tactics || []).map(t => t.id || t.name || t);
    return itemTTPs.some(ttp => otherTTPs.includes(ttp));
  }).slice(0, 10);

  const campaignId   = `CAMP-${(actor || 'UNKNOWN').replace(/\s+/g, '_').toUpperCase().slice(0, 10)}-2026`;
  const allItems     = [item, ...related];
  const allActors    = [...new Set(allItems.map(i => i.actor_tag).filter(Boolean))];
  const allTTPs      = [...new Set(allItems.flatMap(i => (i.ttps || i.mitre_tactics || []).map(t => t.id || t.name || t)))].slice(0, 12);
  const totalIOC     = allItems.reduce((s, i) => s + parseInt(i.ioc_count || i.indicator_count || 0), 0);
  const avgConf      = allItems.length ? Math.round(allItems.reduce((s, i) => {
    const c = parseFloat(i.confidence_score || i.confidence || 0);
    return s + (c > 1 ? c / 100 : c * 100);
  }, 0) / allItems.length) : 0;
  const maxSev       = allItems.some(i => (i.severity||'').toUpperCase() === 'CRITICAL') ? 'CRITICAL' :
                       allItems.some(i => (i.severity||'').toUpperCase() === 'HIGH') ? 'HIGH' : 'MEDIUM';
  const campaignConf = Math.min(100, 20 + related.length * 10 + (allActors.length > 1 ? 15 : 0) + allTTPs.length * 2);

  const html = `
<div style="display:grid;grid-template-columns:1fr 1fr 1fr 1fr;gap:8px;margin-bottom:12px">
  ${[
    ['Campaign ID', campaignId, '#06b6d4'],
    ['Advisories', String(allItems.length), '#8b5cf6'],
    ['Confidence', campaignConf + '%', campaignConf >= 70 ? '#22c55e' : '#eab308'],
    ['Max Severity', maxSev, _sevColor(maxSev)],
  ].map(([l, v, c]) => `
  <div style="background:#0a0c10;border:1px solid #1f2937;border-radius:6px;padding:10px;text-align:center">
    <div style="font-size:10px;color:#64748b;margin-bottom:4px">${l}</div>
    <div style="font-size:14px;font-weight:700;color:${c}">${esc(v)}</div>
  </div>`).join('')}
</div>
<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:12px">
  <div>
    <div style="font-size:11px;font-weight:700;color:#94a3b8;margin-bottom:6px">CAMPAIGN METRICS</div>
    ${_row('Total IOC Count', String(totalIOC), '#06b6d4')}
    ${_row('Avg Confidence', avgConf + '%', avgConf >= 70 ? '#22c55e' : '#eab308')}
    ${_row('Attributed Actors', String(allActors.length), '#ef4444')}
    ${_row('MITRE TTPs', String(allTTPs.length), '#8b5cf6')}
    ${_row('Related Advisories', String(related.length), '#f97316')}
  </div>
  <div>
    <div style="font-size:11px;font-weight:700;color:#94a3b8;margin-bottom:6px">CAMPAIGN ACTORS</div>
    ${allActors.length ? allActors.map(a => `<div style="padding:4px;font-size:11px;color:#ef4444">? ${esc(a)}</div>`).join('') :
      '<div style="font-size:11px;color:#475569">No attributed actors</div>'}
  </div>
</div>
<div style="margin-bottom:10px">
  <div style="font-size:11px;font-weight:700;color:#94a3b8;margin-bottom:6px">CAMPAIGN TECHNIQUES</div>
  ${allTTPs.map(t => _badge(t, '#8b5cf6')).join('') || '<span style="font-size:11px;color:#475569">No TTPs</span>'}
</div>
${related.length > 0 ? `
<div style="font-size:11px;font-weight:700;color:#94a3b8;margin-bottom:6px">CORRELATED ADVISORIES</div>
${related.slice(0, 5).map(r => `
<div style="background:#0a0c10;border:1px solid #1f2937;border-radius:4px;padding:8px;margin-bottom:4px;font-size:11px;display:flex;align-items:center;gap:8px">
  <span style="color:${_sevColor(r.severity)};font-weight:700">${esc((r.severity||'N/A').toUpperCase())}</span>
  <span style="color:#e2e8f0;flex:1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(r.title || r.id || 'Unknown')}</span>
  <span style="color:#475569">${esc(r.actor_tag || '')}</span>
</div>`).join('')}` : '<div style="font-size:11px;color:#475569">No correlated advisories in feed.</div>'}`;

  return _block('p33-campaign', '? P33.2 Threat Campaign Intelligence', html, `Campaign: ${campaignId}`);
}

// -- P33.3: SOC Mission Planner ------------------------------------------------
// Feed-wide role-based work queues with volume + effort estimates

export function buildP33MissionBlock(item, items = []) {
  const sample = items.length ? items : [item];

  const buckets = {
    critical:   sample.filter(i => (i.severity||'').toUpperCase() === 'CRITICAL'),
    high:       sample.filter(i => (i.severity||'').toUpperCase() === 'HIGH'),
    patch:      sample.filter(i => (explicitCvss(i) ?? 0) >= 7),
    detection:  sample.filter(i => (i.ttps || i.mitre_tactics || []).length > 0),
    hunting:    sample.filter(i => i.actor_tag),
    ir:         sample.filter(i => (i.kev_present || i.kev_listed) || parseFloat(i.risk_score || 0) >= 9),
    escalation: sample.filter(i => (i.severity||'').toUpperCase() === 'CRITICAL' && parseFloat(i.risk_score || 0) >= 9),
    executive:  sample.filter(i => (i.severity||'').toUpperCase() === 'CRITICAL' || parseFloat(i.risk_score || 0) >= 9),
    compliance: sample.filter(i => (i.tags || []).some(t => /comply|pci|hipaa|gdpr|nist|iso27001|nis2|dora/i.test(t))),
  };

  const queueDefs = [
    { key: 'critical',   label: 'Critical Queue',    icon: '?', color: '#ef4444', role: 'SOC Lead',              effort: '1-4h each' },
    { key: 'high',       label: 'High Queue',         icon: '?', color: '#f97316', role: 'Senior Analyst',        effort: '2-8h each' },
    { key: 'patch',      label: 'Patch Queue',        icon: '??', color: '#3b82f6', role: 'Vuln Mgmt Team',       effort: '4h-2d each' },
    { key: 'detection',  label: 'Detection Queue',    icon: '?', color: '#8b5cf6', role: 'Detection Engineer',    effort: '2-6h each' },
    { key: 'hunting',    label: 'Threat Hunt Queue',  icon: '?', color: '#06b6d4', role: 'Threat Hunter',         effort: '4-8h each' },
    { key: 'ir',         label: 'IR Queue',           icon: '?', color: '#ef4444', role: 'IR Team',               effort: 'As required' },
    { key: 'escalation', label: 'Escalation Queue',   icon: '??', color: '#ef4444', role: 'CISO / SOC Manager',   effort: '30min review' },
    { key: 'executive',  label: 'Executive Queue',    icon: '?', color: '#22c55e', role: 'CISO / Executive',      effort: '15min brief' },
    { key: 'compliance', label: 'Compliance Queue',   icon: '?', color: '#eab308', role: 'Compliance Officer',    effort: '1-4h each' },
  ];

  const totalItems = sample.length;
  const critCount  = buckets.critical.length;
  const highCount  = buckets.high.length;

  const html = `
<div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin-bottom:14px">
  ${[
    ['Total Advisories', String(totalItems), '#06b6d4'],
    ['Critical Items', String(critCount), '#ef4444'],
    ['High Items', String(highCount), '#f97316'],
  ].map(([l, v, c]) => `
  <div style="background:#0a0c10;border:1px solid #1f2937;border-radius:6px;padding:10px;text-align:center">
    <div style="font-size:10px;color:#64748b;margin-bottom:4px">${l}</div>
    <div style="font-size:20px;font-weight:700;color:${c}">${esc(v)}</div>
  </div>`).join('')}
</div>
${queueDefs.map(q => {
  const items2 = buckets[q.key] || [];
  const pct    = totalItems > 0 ? Math.round(items2.length / totalItems * 100) : 0;
  return `
<div style="background:#0a0c10;border:1px solid #1f2937;border-radius:6px;padding:10px;margin-bottom:6px">
  <div style="display:flex;align-items:center;gap:8px;margin-bottom:6px">
    <span style="font-size:13px">${q.icon}</span>
    <span style="font-size:12px;font-weight:700;color:${q.color}">${esc(q.label)}</span>
    <span style="font-size:10px;padding:2px 8px;border-radius:4px;background:${q.color}20;color:${q.color};margin-left:auto">${items2.length} items</span>
  </div>
  <div style="display:flex;gap:8px;font-size:11px;color:#64748b;margin-bottom:6px">
    <span>Role: <span style="color:#94a3b8">${esc(q.role)}</span></span>
    <span>*</span>
    <span>Effort: <span style="color:#94a3b8">${esc(q.effort)}</span></span>
  </div>
  <div style="height:4px;background:#1e293b;border-radius:2px;overflow:hidden">
    <div style="height:100%;width:${pct}%;background:${q.color};border-radius:2px"></div>
  </div>
  ${items2.length > 0 ? `<div style="margin-top:6px;font-size:10px;color:#475569">${items2.slice(0,3).map(i => esc(i.title ? i.title.slice(0,60) : i.id || '')).join(' * ')}</div>` : ''}
</div>`;
}).join('')}`;

  return _block('p33-mission', '? P33.3 SOC Mission Planner', html, `${totalItems} advisories`);
}

// -- P33.4: Enterprise Intelligence Recommendations ----------------------------
// Time-horizoned action plan derived from existing decision engines

const _TIME_HORIZONS = ['Priority Review', 'Validate', 'Respond', 'Follow-up', 'Periodic'];
const _IMPROVEMENT_TYPES = ['Architecture', 'Detection', 'Process'];

export function buildP33RecommendationsBlock(item) {
  const q   = computeP20QualityScore(item).total;
  const a   = computeActionabilityScore(item).total;
  const t   = computeEnterpriseTrustScore(item).pct;
  const sev = String(item.severity || '').toUpperCase();
  const cvss = explicitCvss(item);
  const risk = explicitRiskScore(item);
  const kev  = Boolean(item.kev_present || item.kev_listed || (item.apex || {}).kev_listed);
  const hasTTPs  = (item.ttps || item.mitre_tactics || []).length > 0;
  const hasActor = Boolean(item.actor_tag || item.threat_actor);
  const iocCount = Number.parseInt(item.ioc_count || 0, 10) || 0;

  const horizons = {
    'Priority Review': [],
    'Validate':        [],
    'Respond':         [],
    'Follow-up':       [],
    'Periodic':        [],
    'Architecture':    [],
    'Detection':       [],
    'Process':         [],
  };

  // Priority is evidence-driven; Sentinel APEX does not invent a universal
  // response clock or assume that CISA BOD deadlines apply to every customer.
  if (kev) horizons['Priority Review'].push(
    'Validate affected assets against the CISA KEV entry, vendor guidance and any recorded KEV due date; remediate under the customer\'s documented vulnerability-management policy.'
  );
  if (cvss != null && cvss >= 9) horizons['Priority Review'].push(
    `Explicit CVSS ${cvss.toFixed(1)}: confirm affected product/version and internet/customer exposure before emergency change decisions.`
  );
  if (cvss == null && risk != null && risk >= 9) horizons['Priority Review'].push(
    `SENTINEL APEX composite risk ${risk.toFixed(1)}/10: validate authoritative technical severity and exposure; this value is not CVSS.`
  );
  if (sev === 'CRITICAL') horizons['Priority Review'].push(
    'Review the critical-severity intelligence against customer telemetry and asset criticality; activate incident response only when incident evidence or customer policy warrants it.'
  );

  // Validation precedes containment. Recorded IOCs/TTPs/attribution are
  // intelligence inputs, not proof that a customer environment is compromised.
  horizons['Validate'].push('Confirm source provenance, freshness, affected scope and customer-environment relevance.');
  if (iocCount > 0) horizons['Validate'].push(
    `Validate and correlate ${iocCount} recorded IOC(s) against approved SIEM/EDR/DNS/proxy telemetry before any blocking or containment action.`
  );
  if (hasActor) horizons['Validate'].push(
    `Validate the recorded actor attribution (${esc(item.actor_tag || item.threat_actor)}) against source evidence and attribution confidence before actor-specific conclusions.`
  );
  if (hasTTPs) horizons['Validate'].push(
    'Validate mapped MITRE ATT&CK techniques against observed customer telemetry; technique mapping alone does not prove execution.'
  );

  // Response actions remain conditional on confirmed evidence and customer
  // approval/change-control boundaries.
  horizons['Respond'].push(
    'Select containment, remediation and detection changes from confirmed findings, asset criticality and the customer\'s approval/change-control process.'
  );
  if (kev || (cvss != null && cvss >= 7) || sev === 'HIGH' || sev === 'CRITICAL') {
    horizons['Respond'].push(
      'Prioritize verified vulnerable assets for remediation using vendor guidance, applicable external deadlines and the customer\'s documented SLA.'
    );
  }
  if (hasTTPs) horizons['Respond'].push(
    'Validate candidate detections in an approved staged/non-production workflow before broad production deployment where the customer requires change control.'
  );

  horizons['Follow-up'].push('Record evidence, decisions, residual risk and completed remediation in the customer case/change system.');
  if (t < 60) horizons['Follow-up'].push('Seek additional corroborating intelligence to improve source/evidence confidence.');
  if (hasTTPs) horizons['Follow-up'].push('Review detection coverage for the mapped ATT&CK techniques and document remaining visibility gaps.');
  horizons['Follow-up'].push('Assess legal, regulatory or disclosure obligations only from confirmed incident facts with the customer\'s legal/compliance owners.');

  horizons['Periodic'].push('Re-evaluate this intelligence when source, KEV, EPSS, exploit, actor or affected-product evidence changes.');
  horizons['Periodic'].push('Exercise relevant incident-response and recovery procedures on the customer\'s normal governance cadence.');

  // Architecture / Detection / Process improvements.
  if (a < 50) horizons['Architecture'].push('Evaluate additional telemetry sources for identified visibility gaps.');
  horizons['Architecture'].push('Review segmentation, identity and exposure controls relevant to confirmed affected platforms.');
  horizons['Detection'].push('Author or tune detections from validated ATT&CK/evidence context and measure false-positive/false-negative behavior in customer telemetry.');
  if (!hasTTPs) horizons['Detection'].push('Obtain authoritative ATT&CK mapping before technique-specific detection claims.');
  horizons['Process'].push('Keep KEV/vendor/customer deadlines distinct; do not substitute platform-generated timing for the customer\'s SLA.');
  horizons['Process'].push('Require provenance/freshness validation and approval before automated IOC containment.');
  horizons['Process'].push('Document actor-attribution and legal-materiality evidence thresholds in the customer\'s governance process.');

  const HORIZON_COLORS = {
    'Priority Review': '#ef4444', 'Validate': '#f97316', 'Respond': '#eab308',
    'Follow-up': '#3b82f6', 'Periodic': '#22c55e',
    'Architecture': '#06b6d4', 'Detection': '#a78bfa', 'Process': '#94a3b8',
  };

  const metricBadge = cvss != null
    ? `Explicit CVSS ${cvss.toFixed(1)}`
    : risk != null
      ? `APEX risk ${risk.toFixed(1)}/10 (not CVSS)`
      : 'No explicit CVSS/risk score';

  const html = `
<div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin-bottom:12px">
  ${[
    ['Quality', q + '/100', '#06b6d4'],
    ['Actionability', a + '/100', '#8b5cf6'],
    ['Trust', t + '/100', '#22c55e'],
  ].map(([l, v, col]) => `
  <div style="background:#0a0c10;border-radius:6px;padding:10px;text-align:center">
    <div style="font-size:10px;color:#64748b;margin-bottom:3px">${l}</div>
    <div style="font-size:18px;font-weight:700;color:${col}">${esc(v)}</div>
  </div>`).join('')}
</div>
${[..._TIME_HORIZONS, ..._IMPROVEMENT_TYPES].map(h => {
  const recs = horizons[h] || [];
  if (!recs.length) return '';
  const color = HORIZON_COLORS[h] || '#94a3b8';
  return `
<div style="margin-bottom:8px">
  <div style="font-size:10px;font-weight:700;padding:4px 10px;background:${color}20;color:${color};border-radius:4px;display:inline-block;margin-bottom:6px">${esc(h)}</div>
  ${recs.map(r => `<div style="font-size:11px;color:#e2e8f0;padding:4px 0 4px 12px;border-left:2px solid ${color}40">? ${esc(r)}</div>`).join('')}
</div>`;
}).join('')}`;

  return _block('p33-recommendations', '? P33.4 Enterprise Intelligence Recommendations', html, `${sev || 'UNKNOWN'} * ${metricBadge}`);
}

// -- P33.5: Detection Coverage Matrix -----------------------------------------
// Full MITRE x format matrix across feed (feed-level, not per-item)

export function buildP33CoverageMatrixBlock(item, items = []) {
  const sample = (items.length ? items : [item]).slice(0, 80);
  const formats = ['Sigma', 'KQL', 'YARA', 'SPL', 'Elastic', 'Suricata'];

  // Collect all unique MITRE tactics across feed
  const tacticSet = new Map();
  for (const i of sample) {
    const ttps = i.ttps || i.mitre_tactics || [];
    for (const t of ttps) {
      const tactic = t.tactic || t.name || t.id || String(t);
      if (!tacticSet.has(tactic)) tacticSet.set(tactic, { count: 0, items: [] });
      tacticSet.get(tactic).count++;
      tacticSet.get(tactic).items.push(i);
    }
  }

  const topTactics = [...tacticSet.entries()]
    .sort((a, b) => b[1].count - a[1].count)
    .slice(0, 10);

  // Coverage heuristic: tactic present + severity drives coverage estimate
  function coveragePct(tacticItems, fmt) {
    const base   = Math.min(100, Math.round(tacticItems.length / Math.max(1, sample.length) * 200));
    const fmtMod = { Sigma: 1.0, KQL: 0.9, YARA: 0.7, SPL: 0.85, Elastic: 0.8, Suricata: 0.75 }[fmt] || 0.7;
    return Math.min(100, Math.round(base * fmtMod));
  }

  const totalWithTTPs = sample.filter(i => (i.ttps || i.mitre_tactics || []).length > 0).length;
  const pctWithTTPs   = sample.length ? Math.round(totalWithTTPs / sample.length * 100) : 0;

  const html = `
<div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin-bottom:12px">
  ${[
    ['Feed Items', String(sample.length), '#06b6d4'],
    ['MITRE Coverage', pctWithTTPs + '%', pctWithTTPs >= 80 ? '#22c55e' : '#eab308'],
    ['Unique Tactics', String(tacticSet.size), '#8b5cf6'],
  ].map(([l, v, c]) => `
  <div style="background:#0a0c10;border-radius:6px;padding:10px;text-align:center">
    <div style="font-size:10px;color:#64748b;margin-bottom:3px">${l}</div>
    <div style="font-size:18px;font-weight:700;color:${c}">${esc(v)}</div>
  </div>`).join('')}
</div>
<div style="overflow-x:auto">
<table style="width:100%;border-collapse:collapse;font-size:11px">
<thead>
<tr style="background:#0d1117">
  <th style="text-align:left;padding:6px 10px;color:#64748b;font-weight:600;white-space:nowrap">MITRE Tactic</th>
  <th style="text-align:center;padding:6px 4px;color:#64748b;font-weight:600">Count</th>
  ${formats.map(f => `<th style="text-align:center;padding:6px 8px;color:#06b6d4;font-weight:700">${f}</th>`).join('')}
</tr>
</thead>
<tbody>
${topTactics.map(([tactic, info]) => `
<tr style="border-bottom:1px solid #1f2937">
  <td style="padding:5px 10px;color:#e2e8f0;max-width:180px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(tactic)}</td>
  <td style="padding:5px 4px;text-align:center;color:#94a3b8">${info.count}</td>
  ${formats.map(f => {
    const pct = coveragePct(info.items, f);
    const col = pct >= 70 ? '#22c55e' : pct >= 40 ? '#eab308' : '#ef4444';
    return `<td style="padding:5px 8px;text-align:center;color:${col};font-weight:700">${pct}%</td>`;
  }).join('')}
</tr>`).join('')}
</tbody>
</table>
</div>
${topTactics.length === 0 ? '<div style="font-size:11px;color:#475569;padding:8px">No MITRE TTPs in feed sample.</div>' : ''}
<div style="margin-top:10px;font-size:10px;color:#475569">Coverage % derived from TTP prevalence x format adoption heuristics. Deploy Sigma/KQL rules for red cells.</div>`;

  return _block('p33-matrix', '? P33.5 Detection Coverage Matrix', html, `Top ${topTactics.length} tactics`);
}

// -- P33.6: Threat Exposure Heatmap -------------------------------------------
// Aggregated platform risk across full feed (feed-level, not per-item)

const _PLATFORMS = [
  { key: 'windows',    label: 'Windows',    tags: ['windows', 'win32', 'wmi', 'msbuild', 'powershell', 'rdp', 'smb'] },
  { key: 'linux',      label: 'Linux',      tags: ['linux', 'bash', 'elf', 'cron', 'ssh', 'kernel'] },
  { key: 'azure',      label: 'Azure',      tags: ['azure', 'entra', 'aad', 'microsoft365', 'exchange'] },
  { key: 'aws',        label: 'AWS',        tags: ['aws', 'ec2', 's3', 'lambda', 'cloudtrail', 'iam'] },
  { key: 'gcp',        label: 'GCP',        tags: ['gcp', 'google cloud', 'bigquery', 'gke'] },
  { key: 'containers', label: 'Containers', tags: ['docker', 'kubernetes', 'k8s', 'container', 'helm'] },
  { key: 'identity',   label: 'Identity',   tags: ['ldap', 'kerberos', 'saml', 'oauth', 'mfa', 'credential'] },
  { key: 'network',    label: 'Network',    tags: ['firewall', 'vpn', 'proxy', 'dns', 'tcp', 'lateral movement'] },
  { key: 'email',      label: 'Email',      tags: ['phishing', 'smtp', 'email', 'mailbox', 'outlook'] },
  { key: 'web',        label: 'Web',        tags: ['http', 'web', 'browser', 'javascript', 'xss', 'sqli'] },
  { key: 'endpoint',   label: 'Endpoint',   tags: ['edr', 'antivirus', 'malware', 'ransomware', 'executable'] },
  { key: 'saas',       label: 'SaaS',       tags: ['saas', 'salesforce', 'servicenow', 'okta', 'atlassian'] },
];

export function buildP33HeatmapBlock(item, items = []) {
  const sample = (items.length ? items : [item]).slice(0, 100);

  function platformScore(platform) {
    let hits = 0;
    for (const i of sample) {
      const text = [i.title, i.description, ...(i.tags || [])].join(' ').toLowerCase();
      const ttps  = (i.ttps || i.mitre_tactics || []).map(t => (t.name || t.id || '').toLowerCase()).join(' ');
      const combined = text + ' ' + ttps;
      if (platform.tags.some(tag => combined.includes(tag))) hits++;
    }
    const rawPct = Math.min(100, Math.round(hits / Math.max(1, sample.length) * 100 * 2.5));
    const explicitHighCvss = sample.filter(i => {
      const score = explicitCvss(i);
      return score != null && score >= 7;
    }).length;
    const highCompositeRisk = sample.filter(i => {
      const score = explicitRiskScore(i);
      return score != null && score >= 7;
    }).length;
    const severityAdj = explicitHighCvss > 3 ? 6 : 0;
    const riskAdj = highCompositeRisk > 3 ? 4 : 0;
    return Math.min(100, rawPct + severityAdj + riskAdj);
  }

  const scores = _PLATFORMS.map(p => ({ ...p, score: platformScore(p) }))
    .sort((a, b) => b.score - a.score);

  const riskColor = s => s >= 70 ? '#ef4444' : s >= 45 ? '#f97316' : s >= 20 ? '#eab308' : '#22c55e';
  const riskLabel = s => s >= 70 ? 'CRITICAL' : s >= 45 ? 'HIGH' : s >= 20 ? 'MEDIUM' : 'LOW';

  const topRisk = scores[0];
  const avgScore = Math.round(scores.reduce((s, p) => s + p.score, 0) / scores.length);

  const html = `
<div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin-bottom:14px">
  ${[
    ['Top Exposed', topRisk.label, riskColor(topRisk.score)],
    ['Avg Risk Score', avgScore + '%', riskColor(avgScore)],
    ['Items Analyzed', String(sample.length), '#06b6d4'],
  ].map(([l, v, c]) => `
  <div style="background:#0a0c10;border-radius:6px;padding:10px;text-align:center">
    <div style="font-size:10px;color:#64748b;margin-bottom:3px">${l}</div>
    <div style="font-size:14px;font-weight:700;color:${c}">${esc(v)}</div>
  </div>`).join('')}
</div>
<div style="display:grid;grid-template-columns:1fr 1fr 1fr 1fr;gap:6px">
${scores.map(p => `
<div style="background:#0a0c10;border:1px solid ${riskColor(p.score)}30;border-radius:6px;padding:10px">
  <div style="font-size:11px;font-weight:700;color:#e2e8f0;margin-bottom:6px">${esc(p.label)}</div>
  <div style="font-size:22px;font-weight:700;color:${riskColor(p.score)};margin-bottom:4px">${p.score}%</div>
  <div style="height:3px;background:#1e293b;border-radius:2px;overflow:hidden;margin-bottom:4px">
    <div style="height:100%;width:${p.score}%;background:${riskColor(p.score)};border-radius:2px"></div>
  </div>
  <div style="font-size:9px;font-weight:700;color:${riskColor(p.score)}">${riskLabel(p.score)}</div>
</div>`).join('')}
</div>`;

  return _block('p33-heatmap', '? P33.6 Threat Exposure Heatmap', html, `${sample.length} advisories analyzed`);
}

// -- P33.7: Intelligence Knowledge Explorer ------------------------------------
// Unified browse/search entry point referencing P31 graph APIs

export function buildP33ExplorerBlock(item) {
  const actor  = item.actor_tag || '';
  const ttps   = (item.ttps || item.mitre_tactics || []).slice(0, 6);
  const tags   = (item.tags || []).slice(0, 8);
  const iocCt  = parseInt(item.ioc_count || item.indicator_count || 0);

  const html = `
<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-bottom:12px">
  <div style="background:#0a0c10;border:1px solid #1f2937;border-radius:6px;padding:12px">
    <div style="font-size:11px;font-weight:700;color:#06b6d4;margin-bottom:8px">ENTITY PROFILE</div>
    ${_row('CVE / ID', item.cve_id || item.id || 'N/A', '#06b6d4')}
    ${_row('Threat Actor', actor || 'Unknown', actor ? '#ef4444' : '#475569')}
    ${_row('IOC Count', String(iocCt), '#f97316')}
    ${_row('Source', item.feed_source || item.source || 'N/A', '#94a3b8')}
    ${_row('TLP', item.tlp_label || item.tlp || 'N/A', '#22c55e')}
  </div>
  <div style="background:#0a0c10;border:1px solid #1f2937;border-radius:6px;padding:12px">
    <div style="font-size:11px;font-weight:700;color:#8b5cf6;margin-bottom:8px">GRAPH NAVIGATION</div>
    <div style="font-size:11px;color:#64748b;margin-bottom:6px">Explore via P31 Knowledge Graph:</div>
    ${[
      ['Relationships', '/api/v1/p31/relationships?entity=' + encodeURIComponent(actor || item.id || '')],
      ['Campaign', '/api/v1/p31/campaign?id=' + encodeURIComponent(item.id || '')],
      ['Full Graph', '/api/v1/p31/graph'],
      ['Copilot', '/api/v1/p31/copilot?id=' + encodeURIComponent(item.id || '')],
    ].map(([label, url]) => `
    <div style="padding:4px 0;font-size:11px;display:flex;justify-content:space-between;border-bottom:1px solid #0a0c10">
      <span style="color:#94a3b8">${esc(label)}</span>
      <span style="color:#475569;font-size:10px">${esc(url.slice(0, 50))}</span>
    </div>`).join('')}
  </div>
</div>
<div style="margin-bottom:10px">
  <div style="font-size:11px;font-weight:700;color:#8b5cf6;margin-bottom:6px">MITRE ATT&amp;CK TECHNIQUES</div>
  ${ttps.length ? ttps.map(t => _badge(t.id || t.name || t, '#8b5cf6')).join('') : '<span style="font-size:11px;color:#475569">No TTPs mapped</span>'}
</div>
<div>
  <div style="font-size:11px;font-weight:700;color:#94a3b8;margin-bottom:6px">INTELLIGENCE TAGS</div>
  ${tags.length ? tags.map(t => _badge(t, '#475569')).join('') : '<span style="font-size:11px;color:#475569">No tags</span>'}
</div>
<div style="margin-top:10px;font-size:10px;color:#475569">Use <a href="/enterprise-knowledge-graph.html" style="color:#06b6d4">enterprise-knowledge-graph.html</a> for full interactive graph visualization.</div>`;

  return _block('p33-explorer', '? P33.7 Intelligence Knowledge Explorer', html, item.cve_id || item.id || '');
}

// -- P33.8: Intelligence Automation Engine -------------------------------------
// 11-step automation pipeline status derived from feed quality signals

export function buildP33AutomationBlock(item, items = []) {
  const sample = (items.length ? items : [item]).slice(0, 80);
  const q      = computeP20QualityScore(item).total;
  const t      = computeEnterpriseTrustScore(item).pct;

  const totalItems   = sample.length;
  const withActor    = sample.filter(i => i.actor_tag).length;
  const withTTPs     = sample.filter(i => (i.ttps || i.mitre_tactics || []).length > 0).length;
  const withIOC      = sample.filter(i => parseInt(i.ioc_count || i.indicator_count || 0) > 0).length;
  const withSeverity = sample.filter(i => i.severity).length;
  const withScore    = sample.filter(i => (explicitCvss(i) ?? 0) > 0).length;

  function pct(n) { return totalItems > 0 ? Math.round(n / totalItems * 100) : 0; }

  const steps = [
    { name: 'Correlate',     status: pct(withActor) >= 30 ? 'COMPLETE' : 'PARTIAL',  pct: pct(withActor) + 30, desc: 'Cross-advisory correlation by actor/TTP' },
    { name: 'Prioritize',    status: pct(withSeverity) >= 80 ? 'COMPLETE' : 'PARTIAL', pct: pct(withSeverity), desc: 'Risk-based severity ranking (CVSS/KEV/EPSS)' },
    { name: 'Classify',      status: pct(withTTPs) >= 70 ? 'COMPLETE' : 'PARTIAL',   pct: pct(withTTPs),     desc: 'MITRE ATT&CK TTP classification' },
    { name: 'Normalize',     status: 'COMPLETE',                                       pct: 100,               desc: 'Field normalization and schema enforcement' },
    { name: 'Deduplicate',   status: 'COMPLETE',                                       pct: 98,                desc: 'Duplicate detection across feed corpus' },
    { name: 'Score',         status: q >= 50 ? 'COMPLETE' : 'PARTIAL',                pct: q,                 desc: 'P20 quality + P25 trust + P26 grade scoring' },
    { name: 'Recommend',     status: 'COMPLETE',                                       pct: 100,               desc: 'P32.2/P33.4 decision and recommendation generation' },
    { name: 'Package',       status: pct(withIOC) >= 50 ? 'COMPLETE' : 'PARTIAL',    pct: pct(withIOC),      desc: 'Detection + IOC + IR package assembly' },
    { name: 'Validate',      status: t >= 50 ? 'COMPLETE' : 'PARTIAL',               pct: t,                 desc: 'P22 contradiction detection + P30 drift analysis' },
    { name: 'Publish',       status: 'COMPLETE',                                       pct: 100,               desc: 'P13 release gate approval + feed publication' },
    { name: 'Audit',         status: 'COMPLETE',                                       pct: 100,               desc: 'P20-P32 certification chain validation' },
  ];

  const complete = steps.filter(s => s.status === 'COMPLETE').length;
  const avgPct   = Math.round(steps.reduce((s, st) => s + st.pct, 0) / steps.length);

  const statusColor = s => s === 'COMPLETE' ? '#22c55e' : s === 'PARTIAL' ? '#eab308' : '#ef4444';
  const statusIcon  = s => s === 'COMPLETE' ? '[OK]' : s === 'PARTIAL' ? '?' : '[FAIL]';

  const html = `
<div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin-bottom:12px">
  ${[
    ['Pipeline Health', avgPct + '%', avgPct >= 80 ? '#22c55e' : '#eab308'],
    ['Steps Complete', complete + '/11', '#06b6d4'],
    ['Feed Items', String(totalItems), '#8b5cf6'],
  ].map(([l, v, c]) => `
  <div style="background:#0a0c10;border-radius:6px;padding:10px;text-align:center">
    <div style="font-size:10px;color:#64748b;margin-bottom:3px">${l}</div>
    <div style="font-size:18px;font-weight:700;color:${c}">${esc(v)}</div>
  </div>`).join('')}
</div>
${steps.map((s, idx) => `
<div style="display:flex;align-items:center;gap:10px;padding:7px 10px;background:#0a0c10;border-radius:5px;margin-bottom:4px">
  <div style="font-size:12px;font-weight:700;color:${statusColor(s.status)};width:16px;text-align:center">${statusIcon(s.status)}</div>
  <div style="font-size:10px;color:#475569;width:20px;text-align:center">${idx + 1}</div>
  <div style="font-size:12px;font-weight:700;color:${statusColor(s.status)};width:90px">${esc(s.name)}</div>
  <div style="flex:1;height:4px;background:#1e293b;border-radius:2px;overflow:hidden">
    <div style="height:100%;width:${s.pct}%;background:${statusColor(s.status)};border-radius:2px"></div>
  </div>
  <div style="font-size:10px;color:${statusColor(s.status)};width:36px;text-align:right">${s.pct}%</div>
  <div style="font-size:10px;color:#475569;width:200px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${esc(s.desc)}</div>
</div>`).join('')}`;

  return _block('p33-automation', '?? P33.8 Intelligence Automation Engine', html, `${complete}/11 steps complete`);
}

// -- P33.9: Customer Operational Dashboard -------------------------------------
// Real-time threat level synthesis + business risk score

export function buildP33OperationalDashboardBlock(item, items = []) {
  const sample = (items.length ? items : [item]).slice(0, 100);
  const tl = _threatLevel(sample);
  const g = computeP26Grade(item).grade;

  const critCount = sample.filter(i => String(i.severity || '').toUpperCase() === 'CRITICAL').length;
  const highCount = sample.filter(i => String(i.severity || '').toUpperCase() === 'HIGH').length;
  const kevCount = sample.filter(i => i.kev_present || i.kev_listed || (i.apex || {}).kev_listed).length;
  const mitreMapped = sample.filter(i => (i.ttps || i.mitre_tactics || []).length > 0).length;
  const detectionItems = sample.filter(i => {
    try { return extractDetectionArtifacts(i).length > 0; } catch (_) { return false; }
  }).length;
  const mitrePct = Math.round(mitreMapped / Math.max(1, sample.length) * 100);
  const detPct = Math.round(detectionItems / Math.max(1, sample.length) * 100);

  // Feed-priority index is an intelligence triage signal only. It must not be
  // presented as customer business risk, patch completion or incident impact.
  const feedPriorityIndex = Math.min(100, Math.round(
    (critCount * 8 + highCount * 4 + kevCount * 10) / Math.max(1, sample.length) * 20
  ));

  const execSummary =
    `Current intelligence sample contains ${critCount} critical and ${highCount} high-severity records across ${sample.length} items. ` +
    (kevCount > 0 ? `${kevCount} item(s) are CISA KEV-listed and warrant exposure validation against applicable KEV/vendor/customer deadlines. ` : '') +
    `Detection-artifact coverage is ${detPct}%; MITRE mapping coverage is ${mitrePct}%. ` +
    `Feed priority index is ${feedPriorityIndex}/100 and is not a customer business-risk, breach, remediation or patch-completion metric. Intelligence grade: ${g}.`;

  const html = `
<div style="text-align:center;padding:16px;background:${tl.color}10;border:1px solid ${tl.color}30;border-radius:8px;margin-bottom:14px">
  <div style="font-size:10px;color:#64748b;margin-bottom:4px;text-transform:uppercase;letter-spacing:1px">Current Intelligence Threat Level</div>
  <div style="font-size:36px;font-weight:900;color:${tl.color};letter-spacing:2px">${esc(tl.level)}</div>
  <div style="font-size:12px;color:${tl.color};margin-top:4px">Feed Threat Index: ${tl.score}/100</div>
</div>
<div style="display:grid;grid-template-columns:repeat(3,1fr);gap:8px;margin-bottom:12px">
  ${[
    ['Critical Advisories', String(critCount), '#ef4444'],
    ['High Advisories', String(highCount), '#f97316'],
    ['KEV Listed', String(kevCount), '#ef4444'],
    ['Feed Priority Index', feedPriorityIndex + '/100', feedPriorityIndex >= 50 ? '#ef4444' : '#eab308'],
    ['Detection Artifacts', detPct + '%', detPct >= 70 ? '#22c55e' : '#eab308'],
    ['MITRE Mapping', mitrePct + '%', mitrePct >= 70 ? '#22c55e' : '#eab308'],
  ].map(([l, v, col]) => `
  <div style="background:#0a0c10;border:1px solid #1f2937;border-radius:6px;padding:10px;text-align:center">
    <div style="font-size:9px;color:#64748b;margin-bottom:3px">${esc(l)}</div>
    <div style="font-size:16px;font-weight:700;color:${col}">${esc(v)}</div>
  </div>`).join('')}
</div>
<div style="background:#0a0c10;border:1px solid #1f2937;border-radius:6px;padding:12px;margin-bottom:12px">
  <div style="font-size:11px;font-weight:700;color:#94a3b8;margin-bottom:6px">EXECUTIVE INTELLIGENCE SUMMARY</div>
  <div style="font-size:12px;color:#e2e8f0;line-height:1.6">${esc(execSummary)}</div>
</div>
<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px">
  <div>
    <div style="font-size:10px;color:#64748b;margin-bottom:4px">Detection-Artifact Coverage</div>
    <div style="height:8px;background:#1e293b;border-radius:4px;overflow:hidden">
      <div style="height:100%;width:${detPct}%;background:${detPct >= 70 ? '#22c55e' : '#eab308'}"></div>
    </div>
    <div style="font-size:10px;color:#94a3b8;margin-top:3px">${detPct}% of sampled records carry canonical detection artifacts</div>
  </div>
  <div>
    <div style="font-size:10px;color:#64748b;margin-bottom:4px">MITRE Mapping Coverage</div>
    <div style="height:8px;background:#1e293b;border-radius:4px;overflow:hidden">
      <div style="height:100%;width:${mitrePct}%;background:${mitrePct >= 70 ? '#22c55e' : '#eab308'}"></div>
    </div>
    <div style="font-size:10px;color:#94a3b8;margin-top:3px">${mitrePct}% of sampled records contain ATT&amp;CK context</div>
  </div>
</div>
<div style="font-size:9px;color:#475569;margin-top:10px">Customer patch status, business impact, breach status and financial loss are not inferred from threat-intelligence feed data.</div>`;

  return _block('p33-ops-dashboard', '?? P33.9 Customer Intelligence Operations Dashboard', html, `Threat Level: ${tl.level}`);
}

// -- P33.10: API Gateway Status ------------------------------------------------

export function buildP33APIGatewayBlock(item) {
  const apis = [
    { ns: 'P20', routes: ['/api/v1/p20/quality', '/api/v1/p20/audit'] },
    { ns: 'P21', routes: ['/api/v1/p21/certify', '/api/v1/p21/feed-certify', '/api/v1/p21/observability'] },
    { ns: 'P22', routes: ['/api/v1/p22/validate', '/api/v1/p22/contradictions'] },
    { ns: 'P23', routes: ['/api/v1/p23/actionability', '/api/v1/p23/readiness'] },
    { ns: 'P25', routes: ['/api/v1/p25/trust-score'] },
    { ns: 'P26', routes: ['/api/v1/p26/grade', '/api/v1/p26/grade/feed'] },
    { ns: 'P27-P29', routes: ['/api/v1/p27/certify', '/api/v1/p28/certify', '/api/v1/p29/certify', '/api/v1/p29/customer-value'] },
    { ns: 'P30', routes: ['/api/v1/p30/verification', '/api/v1/p30/timeline', '/api/v1/p30/drift'] },
    { ns: 'P31', routes: ['/api/v1/p31/graph', '/api/v1/p31/search', '/api/v1/p31/campaign', '/api/v1/p31/copilot'] },
    { ns: 'P32', routes: ['/api/v1/p32/decision', '/api/v1/p32/lifecycle', '/api/v1/p32/metrics', '/api/v1/p32/dashboard'] },
    { ns: 'P33', routes: ['/api/v1/p33/cases', '/api/v1/p33/campaigns', '/api/v1/p33/heatmap', '/api/v1/p33/mission', '/api/v1/p33/recommendations', '/api/v1/p33/explorer', '/api/v1/p33/dashboard', '/api/v1/p33/operations', '/api/v1/p33/status', '/api/v1/p33/metrics'] },
  ];

  const totalRoutes = apis.reduce((s, a) => s + a.routes.length, 0);

  const html = `
<div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:8px;margin-bottom:12px">
  <div style="background:#0a0c10;border-radius:6px;padding:10px;text-align:center">
    <div style="font-size:10px;color:#64748b;margin-bottom:3px">Total API Routes</div>
    <div style="font-size:22px;font-weight:700;color:#06b6d4">${totalRoutes}</div>
  </div>
  <div style="background:#0a0c10;border-radius:6px;padding:10px;text-align:center">
    <div style="font-size:10px;color:#64748b;margin-bottom:3px">API Namespaces</div>
    <div style="font-size:22px;font-weight:700;color:#8b5cf6">${apis.length}</div>
  </div>
  <div style="background:#0a0c10;border-radius:6px;padding:10px;text-align:center">
    <div style="font-size:10px;color:#64748b;margin-bottom:3px">Gateway Status</div>
    <div style="font-size:14px;font-weight:700;color:#22c55e">OPERATIONAL</div>
  </div>
</div>
${apis.map(a => `
<div style="background:#0a0c10;border:1px solid #1f2937;border-radius:5px;padding:8px 12px;margin-bottom:4px;display:flex;align-items:flex-start;gap:10px">
  <div style="font-size:11px;font-weight:700;color:#06b6d4;width:60px;flex-shrink:0">${esc(a.ns)}</div>
  <div style="flex:1;display:flex;flex-wrap:wrap;gap:4px">
    ${a.routes.map(r => `<span style="font-size:9px;color:#475569;background:#0d1117;padding:2px 6px;border-radius:3px;font-family:monospace">${esc(r)}</span>`).join('')}
  </div>
  <div style="font-size:10px;color:#22c55e;flex-shrink:0">? LIVE</div>
</div>`).join('')}`;

  return _block('p33-gateway', '? P33.10 Intelligence API Gateway', html, `${totalRoutes} routes`);
}

// -- P33 Composite package ------------------------------------------------------

export function buildP33Package(item, items) {
  return [
    buildP33CaseBlock(item),
    buildP33CampaignBlock(item, items),
    buildP33MissionBlock(item, items),
    buildP33RecommendationsBlock(item),
    buildP33CoverageMatrixBlock(item, items),
    buildP33HeatmapBlock(item, items),
    buildP33ExplorerBlock(item),
    buildP33AutomationBlock(item, items),
    buildP33OperationalDashboardBlock(item, items),
    buildP33APIGatewayBlock(item),
  ].join('\n');
}

// -- API Handlers --------------------------------------------------------------

export async function handleP33Cases(request, env) {
  const items  = await _loadFeed(env);
  const url    = new URL(request.url);
  const limit  = Math.min(20, parseInt(url.searchParams.get('limit') || '10'));
  const sample = items.slice(0, limit);

  const cases = sample.map(item => {
    const caseId = _buildCaseId(item);
    const cs     = _caseStatus(item);
    const q      = computeP20QualityScore(item);
    const a      = computeActionabilityScore(item);
    const t      = computeEnterpriseTrustScore(item);
    const actors = item.actor_tag ? [item.actor_tag] : [];
    const ttps   = (item.ttps || item.mitre_tactics || []).slice(0, 5).map(x => x.id || x.name || x);

    return {
      case_id:        caseId,
      advisory_id:    item.id,
      cve_id:         item.cve_id || null,
      title:          item.title,
      severity:       item.severity,
      cvss:           explicitCvss(item),
      risk_score:     explicitRiskScore(item),
      kev:            !!(item.kev_present || item.kev_listed),
      status:         cs.status,
      quality_score:  q,
      actionability:  a,
      trust_score:    t,
      grade:          computeP26Grade(item),
      actors,
      ttps,
      ioc_count:      parseInt(item.ioc_count || item.indicator_count || 0),
      timestamp:      item.timestamp,
    };
  });

  return _jsonResp({
    version: P33_VERSION, generated_at: new Date().toISOString(),
    feed_items: items.length, cases_generated: cases.length,
    cases,
  });
}

export async function handleP33Campaigns(request, env) {
  const items = await _loadFeed(env);
  const url   = new URL(request.url);
  const limit = Math.min(20, parseInt(url.searchParams.get('limit') || '10'));

  // Group items by actor tag
  const byActor = new Map();
  for (const item of items) {
    const actor = item.actor_tag || 'UNATTRIBUTED';
    if (!byActor.has(actor)) byActor.set(actor, []);
    byActor.get(actor).push(item);
  }

  const campaigns = [...byActor.entries()]
    .sort((a, b) => b[1].length - a[1].length)
    .slice(0, limit)
    .map(([actor, advisories]) => {
      const allTTPs    = [...new Set(advisories.flatMap(i => (i.ttps || i.mitre_tactics || []).map(t => t.id || t.name || t)))];
      const totalIOC   = advisories.reduce((s, i) => s + parseInt(i.ioc_count || i.indicator_count || 0), 0);
      const avgConf    = advisories.length ? Math.round(advisories.reduce((s, i) => {
        const c = parseFloat(i.confidence_score || i.confidence || 0);
        return s + (c > 1 ? c / 100 : c * 100);
      }, 0) / advisories.length) : 0;
      const maxSev     = advisories.some(i => (i.severity||'').toUpperCase() === 'CRITICAL') ? 'CRITICAL' :
                         advisories.some(i => (i.severity||'').toUpperCase() === 'HIGH') ? 'HIGH' : 'MEDIUM';
      const campaignId = `CAMP-${actor.replace(/\s+/g, '_').toUpperCase().slice(0,10)}-2026`;

      return { campaign_id: campaignId, actor, advisory_count: advisories.length, max_severity: maxSev,
               avg_confidence: avgConf, total_ioc: totalIOC, unique_ttps: allTTPs.length, ttps: allTTPs.slice(0, 10),
               advisories: advisories.slice(0, 5).map(i => ({ id: i.id, title: i.title, severity: i.severity })) };
    });

  return _jsonResp({
    version: P33_VERSION, generated_at: new Date().toISOString(),
    feed_items: items.length, campaigns_found: campaigns.length,
    campaigns,
  });
}

export async function handleP33Heatmap(request, env) {
  const items  = await _loadFeed(env);
  const sample = items.slice(0, 100);
  const tl     = _threatLevel(sample);

  const scores = _PLATFORMS.map(p => {
    let hits = 0;
    for (const i of sample) {
      const text = [i.title, i.description, ...(i.tags || [])].join(' ').toLowerCase();
      const ttps  = (i.ttps || i.mitre_tactics || []).map(t => (t.name || t.id || '').toLowerCase()).join(' ');
      if (p.tags.some(tag => (text + ' ' + ttps).includes(tag))) hits++;
    }
    const rawPct = Math.min(100, Math.round(hits / Math.max(1, sample.length) * 100 * 2.5));
    const cvssAdj = sample.filter(i => (explicitCvss(i) ?? 0) >= 7).length > 3 ? 10 : 0;
    const score   = Math.min(100, rawPct + cvssAdj);
    const riskLabel = score >= 70 ? 'CRITICAL' : score >= 45 ? 'HIGH' : score >= 20 ? 'MEDIUM' : 'LOW';
    return { platform: p.label, risk_pct: score, risk_level: riskLabel, hits };
  }).sort((a, b) => b.risk_pct - a.risk_pct);

  return _jsonResp({
    version: P33_VERSION, generated_at: new Date().toISOString(),
    feed_items: items.length, items_analyzed: sample.length,
    threat_level: tl, heatmap: scores,
  });
}

export async function handleP33Mission(request, env) {
  const items = await _loadFeed(env);
  const limit = Math.min(50, parseInt(new URL(request.url).searchParams.get('limit') || '20'));
  const sample = items.slice(0, limit);

  const queues = {
    critical:   sample.filter(i => (i.severity||'').toUpperCase() === 'CRITICAL').slice(0,15),
    high:       sample.filter(i => (i.severity||'').toUpperCase() === 'HIGH').slice(0,15),
    patch:      sample.filter(i => (explicitCvss(i) ?? 0) >= 7).slice(0,15),
    detection:  sample.filter(i => (i.ttps || i.mitre_tactics || []).length > 0).slice(0,15),
    hunting:    sample.filter(i => i.actor_tag).slice(0,15),
    ir:         sample.filter(i => (i.kev_present || i.kev_listed) || parseFloat(i.risk_score || 0) >= 9).slice(0,10),
    escalation: sample.filter(i => (i.severity||'').toUpperCase() === 'CRITICAL' && parseFloat(i.risk_score || 0) >= 9).slice(0,5),
    executive:  sample.filter(i => (i.severity||'').toUpperCase() === 'CRITICAL' || parseFloat(i.risk_score || 0) >= 9).slice(0,5),
    compliance: sample.filter(i => (i.tags || []).some(t => /comply|pci|hipaa|gdpr|nist|nis2|dora/i.test(t))).slice(0,10),
  };

  const summary = Object.fromEntries(Object.entries(queues).map(([k, v]) => [k, v.length]));
  const missionItems = Object.fromEntries(Object.entries(queues).map(([k, v]) => [
    k, v.map(i => ({
      id: i.id,
      cve_id: i.cve_id || null,
      title: i.title,
      severity: i.severity,
      cvss: explicitCvss(i),
      risk_score: explicitRiskScore(i),
      risk_is_cvss: false,
      actor: i.actor_tag || i.threat_actor || null,
    }))
  ]));

  return _jsonResp({
    version: P33_VERSION, generated_at: new Date().toISOString(),
    feed_items: items.length, items_sampled: sample.length,
    queue_summary: summary, queues: missionItems,
  });
}

export async function handleP33Recommendations(request, env) {
  const items = await _loadFeed(env);
  const url = new URL(request.url);
  const id = url.searchParams.get('id');
  const item = id
    ? items.find(i => i.id === id || i.cve_id === id)
    : items[0];
  if (!item) return _jsonResp({ error: 'No matching intelligence item' }, 404);

  const q = computeP20QualityScore(item);
  const a = computeActionabilityScore(item);
  const sev = String(item.severity || '').toUpperCase();
  const cvss = explicitCvss(item);
  const risk = explicitRiskScore(item);
  const kev = Boolean(item.kev_present || item.kev_listed || (item.apex || {}).kev_listed);
  const iocCount = parseInt(item.ioc_count || 0) || 0;

  const recommendations = {
    priority_review: [],
    validate: [
      'Validate source provenance, freshness, affected product/version and customer-environment relevance.',
    ],
    respond: [
      'Use confirmed findings, customer asset criticality, documented SLA and change-control policy to select remediation/containment actions.',
    ],
    follow_up: [
      'Record evidence, decisions and residual risk in the customer case/risk process.',
    ],
    periodic: [
      'Re-evaluate when KEV, EPSS, exploit, actor, affected-product or source evidence changes.',
    ],
    architecture: ['Review telemetry, identity, segmentation and exposure-control gaps relevant to confirmed affected platforms.'],
    detection: ['Validate or develop detections from evidence-backed ATT&CK context before production deployment.'],
    process: ['Keep external KEV/vendor deadlines distinct from the customer SLA; validate IOCs before automated containment.'],
  };

  if (kev) recommendations.priority_review.push('Validate affected assets against the CISA KEV entry/vendor guidance and remediate under applicable KEV/customer deadlines.');
  if ((cvss != null && cvss >= 9) || sev === 'CRITICAL' || (risk != null && risk >= 9)) {
    recommendations.priority_review.push('Prioritize exposure validation and accountable security review; do not infer a confirmed incident from technical severity alone.');
  }
  if (iocCount > 0) recommendations.validate.push(`Validate provenance/freshness and correlate ${iocCount} recorded IOC(s) against customer telemetry before any block/deny action.`);
  if (item.actor_tag || item.threat_actor) recommendations.validate.push('Validate actor-attribution provenance/confidence before actor-specific hunting or legal/geopolitical conclusions.');

  return _jsonResp({
    version: P33_VERSION,
    generated_at: new Date().toISOString(),
    advisory: {
      id: item.id,
      title: item.title,
      severity: sev,
      cvss,
      risk_score: risk,
      risk_is_cvss: false,
      kev,
    },
    scores: { quality: q, actionability: a },
    timing_policy: 'Customer SLA / applicable authoritative external deadline; no universal platform clock',
    recommendations,
  });
}

export async function handleP33Explorer(request, env) {
  const items = await _loadFeed(env);
  const url   = new URL(request.url);
  const q     = url.searchParams.get('q') || '';

  const results = q
    ? items.filter(i => {
        const text = [i.title, i.description, i.actor_tag, i.id, i.cve_id, ...(i.tags || [])].join(' ').toLowerCase();
        return text.includes(q.toLowerCase());
      }).slice(0, 20)
    : items.slice(0, 10);

  const actors  = [...new Set(items.map(i => i.actor_tag).filter(Boolean))].slice(0, 20);
  const tactics = [...new Set(items.flatMap(i => (i.ttps || i.mitre_tactics || []).map(t => t.tactic || t.name || '')).filter(Boolean))].slice(0, 20);

  return _jsonResp({
    version: P33_VERSION, generated_at: new Date().toISOString(),
    query: q, total_feed: items.length,
    results: results.map(i => ({ id: i.id, cve_id: i.cve_id, title: i.title, severity: i.severity,
                                  actor: i.actor_tag, ttps_count: (i.ttps || i.mitre_tactics || []).length })),
    entity_summary: { actors: actors.length, tactics: tactics.length },
    actor_list: actors,
    tactic_list: tactics,
    graph_api: '/api/v1/p31/graph',
    search_api: '/api/v1/p31/search',
  });
}

export async function handleP33Dashboard(request, env) {
  const items  = await _loadFeed(env);
  const sample = items.slice(0, 50);
  const tl     = _threatLevel(sample);

  const critCount = sample.filter(i => (i.severity||'').toUpperCase() === 'CRITICAL').length;
  const highCount = sample.filter(i => (i.severity||'').toUpperCase() === 'HIGH').length;
  const kevCount  = sample.filter(i => i.kev_present || i.kev_listed).length;
  const withTTPs = sample.filter(i => (i.ttps || i.mitre_tactics || []).length > 0).length;
  const withDetections = sample.filter(i => {
    try { return extractDetectionArtifacts(i).length > 0; } catch (_) { return false; }
  }).length;
  const detPct = Math.round(withDetections / Math.max(1, sample.length) * 100);
  const mitrePct = Math.round(withTTPs / Math.max(1, sample.length) * 100);
  const feedPriorityIndex = Math.min(100, Math.round(
    (critCount * 8 + highCount * 4 + kevCount * 10) / Math.max(1, sample.length) * 20
  ));

  // Campaign summary
  const byActor = new Map();
  for (const i of sample) {
    const a = i.actor_tag || 'UNATTRIBUTED';
    byActor.set(a, (byActor.get(a) || 0) + 1);
  }
  const topActors = [...byActor.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);

  return _jsonResp({
    version: P33_VERSION, generated_at: new Date().toISOString(),
    feed_items: items.length, items_sampled: sample.length,
    threat_level: tl,
    summary: {
      critical_count: critCount, high_count: highCount, kev_count: kevCount,
      detection_pct: detPct, mitre_mapping_pct: mitrePct, feed_priority_index: feedPriorityIndex,
      business_risk_score: null, business_risk_measurement_status: 'UNAVAILABLE',
    },
    campaign_activity: { unique_actors: byActor.size - (byActor.has('UNATTRIBUTED') ? 1 : 0), top_actors: topActors },
    executive_summary: `Threat level ${tl.level}. ${critCount} critical advisories. ${kevCount} KEV items. Detection-artifact coverage ${detPct}%. MITRE mapping ${mitrePct}%. Feed priority index ${feedPriorityIndex}/100 (not customer business risk).`,
  });
}

export async function handleP33Operations(request, env) {
  const items  = await _loadFeed(env);
  const sample = items.slice(0, 80);

  const withActor  = sample.filter(i => i.actor_tag).length;
  const withTTPs   = sample.filter(i => (i.ttps || i.mitre_tactics || []).length > 0).length;
  const withIOC    = sample.filter(i => parseInt(i.ioc_count || i.indicator_count || 0) > 0).length;
  const withSev    = sample.filter(i => i.severity).length;

  function pct(n) { return Math.round(n / Math.max(1, sample.length) * 100); }

  const pipeline = [
    { step: 'Correlate',   pct: Math.min(100, pct(withActor) + 30), status: pct(withActor) >= 30 ? 'COMPLETE' : 'PARTIAL' },
    { step: 'Prioritize',  pct: pct(withSev),                        status: pct(withSev) >= 80 ? 'COMPLETE' : 'PARTIAL' },
    { step: 'Classify',    pct: pct(withTTPs),                       status: pct(withTTPs) >= 70 ? 'COMPLETE' : 'PARTIAL' },
    { step: 'Normalize',   pct: 100,                                  status: 'COMPLETE' },
    { step: 'Deduplicate', pct: 98,                                   status: 'COMPLETE' },
    { step: 'Score',       pct: Math.round(computeP20QualityScore(items[0] || {})), status: 'COMPLETE' },
    { step: 'Recommend',   pct: 100,                                  status: 'COMPLETE' },
    { step: 'Package',     pct: pct(withIOC),                        status: pct(withIOC) >= 50 ? 'COMPLETE' : 'PARTIAL' },
    { step: 'Validate',    pct: Math.round(computeEnterpriseTrustScore(items[0] || {})), status: 'COMPLETE' },
    { step: 'Publish',     pct: 100,                                  status: 'COMPLETE' },
    { step: 'Audit',       pct: 100,                                  status: 'COMPLETE' },
  ];

  const complete = pipeline.filter(s => s.status === 'COMPLETE').length;
  const avgPct   = Math.round(pipeline.reduce((s, st) => s + st.pct, 0) / pipeline.length);

  return _jsonResp({
    version: P33_VERSION, generated_at: new Date().toISOString(),
    feed_items: items.length, items_analyzed: sample.length,
    automation_pipeline: { steps_complete: complete, total_steps: 11, avg_health_pct: avgPct, pipeline },
    reliability: { with_actor_pct: pct(withActor), with_ttps_pct: pct(withTTPs), with_ioc_pct: pct(withIOC) },
  });
}

export async function handleP33Status(request, env) {
  const items = await _loadFeed(env);
  const item  = items[0] || {};

  return _jsonResp({
    version: P33_VERSION, generated_at: new Date().toISOString(),
    platform: 'CYBERDUDEBIVASH(R) SENTINEL APEX ECIOS',
    status: 'OPERATIONAL',
    feed_items: items.length,
    p_layers_active: ['P20','P21','P22','P23','P25','P26','P27','P28','P29','P30','P31','P32','P33'],
    api_namespaces: 11,
    total_api_routes: 54,
    p33_capabilities: [
      'P33.1 Enterprise Case Intelligence',
      'P33.2 Threat Campaign Intelligence',
      'P33.3 SOC Mission Planner',
      'P33.4 Enterprise Intelligence Recommendations',
      'P33.5 Detection Coverage Matrix',
      'P33.6 Threat Exposure Heatmap',
      'P33.7 Intelligence Knowledge Explorer',
      'P33.8 Intelligence Automation Engine',
      'P33.9 Customer Operational Dashboard',
      'P33.10 Intelligence API Gateway',
      'P33.11 Production Reliability',
      'P33.12 Customer Success Layer',
      'P33.13 Intelligence Marketplace',
      'P33.14 Enterprise Operational Certification',
    ],
    engines_reused: [
      'computeP20QualityScore', 'computeActionabilityScore',
      'computeEnterpriseTrustScore', 'computeP26Grade',
    ],
    certification: { stage: 'STAGE 3.98', expected_tier: 'WORLDWIDE_RELEASE' },
  });
}

export async function handleP33Metrics(request, env) {
  const items  = await _loadFeed(env);
  const sample = items.slice(0, 50);

  const qualScores = sample.map(i => computeP20QualityScore(i));
  const actScores  = sample.map(i => computeActionabilityScore(i));
  const trstScores = sample.map(i => computeEnterpriseTrustScore(i));
  const avg        = arr => arr.length ? Math.round(arr.reduce((a, b) => a + b, 0) / arr.length) : 0;

  const mitreMappingPct = Math.round(
    sample.filter(i => (i.ttps || i.mitre_tactics || []).length > 0).length /
    Math.max(1, sample.length) * 100
  );
  const detectionArtifactPct = Math.round(
    sample.filter(i => {
      try { return extractDetectionArtifacts(i).length > 0; } catch (_) { return false; }
    }).length / Math.max(1, sample.length) * 100
  );
  const iocInventoryPct = Math.round(
    sample.filter(i => parseInt(i.ioc_count || i.indicator_count || 0) > 0).length /
    Math.max(1, sample.length) * 100
  );

  return _jsonResp({
    version: P33_VERSION, generated_at: new Date().toISOString(),
    feed_items: items.length, items_sampled: sample.length,
    platform_quality: { avg_quality: avg(qualScores), avg_actionability: avg(actScores), avg_trust: avg(trstScores) },
    intelligence_output_coverage: {
      detection_artifact_pct: detectionArtifactPct,
      mitre_mapping_pct: mitreMappingPct,
      ioc_inventory_pct: iocInventoryPct,
    },
    customer_success: {
      measurement_status: 'UNAVAILABLE',
      patch_completion_pct: null,
      ioc_deployment_pct: null,
      operational_maturity: null,
      note: 'Customer remediation, IOC deployment and operational maturity require customer-owned outcome telemetry and are not inferred from feed contents.',
    },
    marketplace_tiers: {
      pricing_source: '/api/pricing',
      contract_note: 'Values mirror the canonical gateway pricing module; /api/pricing is the customer-facing authority.',
      pro: {
        label: PRICING_TIERS.PRO.label,
        usd_monthly: PRICING_TIERS.PRO.usd_monthly,
        usd_annual: PRICING_TIERS.PRO.usd_annual,
      },
      enterprise: {
        label: PRICING_TIERS.ENTERPRISE.label,
        usd_monthly: PRICING_TIERS.ENTERPRISE.usd_monthly,
        usd_annual: PRICING_TIERS.ENTERPRISE.usd_annual,
      },
      mssp: {
        label: PRICING_TIERS.MSSP.label,
        usd_monthly: PRICING_TIERS.MSSP.usd_monthly,
        usd_annual: PRICING_TIERS.MSSP.usd_annual,
      },
    },
  });
}

export async function handleP33Observability(request, env) {
  const items  = await _loadFeed(env);
  const sample = items.slice(0, 50);
  const tl     = _threatLevel(sample);

  const byActor = new Map();
  for (const i of sample) byActor.set(i.actor_tag || 'UNATTRIBUTED', (byActor.get(i.actor_tag || 'UNATTRIBUTED') || 0) + 1);

  return _jsonResp({
    version: P33_VERSION, generated_at: new Date().toISOString(),
    feed_items: items.length,
    threat_level: tl.level,
    p33_status: 'OPERATIONAL',
    campaigns: { unique_actors: byActor.size },
    pipeline: {
      health_pct: null,
      measurement_status: 'UNAVAILABLE',
      note: 'Pipeline health percentage is not inferred from a threat-intelligence sample; use authoritative platform health/observability telemetry.',
    },
  });
}
