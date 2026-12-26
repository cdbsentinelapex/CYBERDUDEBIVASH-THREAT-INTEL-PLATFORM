/**
 * What a report shows and links to, from evidence that is already on the advisory record. No scoring and no verdicts here:
 * evaluatePublicationGate() alone decides whether a report opens, and these helpers only follow it.
 *
 *   reportItem            the record as a report shows it: public NVD text in full
 *   buildNvdRecordBlock   affected versions, weakness type and links from the NVD record
 *   buildTechniqueBlock   techniques inferred from the advisory, with the reason for each
 *   withReportLinks       paid feed rows: a report link exactly where the report opens
 *   addFeedReports        report list entries for feed advisories whose report opens
 */
import { isCustomerReady } from './publication-gate.js';

const SITE = 'https://intel.cyberdudebivash.com';
const OWN_REPORT = /^(?:https?:\/\/intel\.cyberdudebivash\.com)?\/reports\//i;
const REPORT_ID = /^intel--[a-f0-9]+$/i;
const LINK_KINDS = {
  patch: 'Patch',
  vendor_advisory: 'Vendor advisory',
  code_change: 'Code change',
  release: 'Release',
  issuer_page: 'CVE issuer',
  other: 'Other reference',
};
const esc = s => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
const list = v => (Array.isArray(v) ? v.filter(Boolean) : []);
const inferred = item => list(item?.attck_techniques).filter(t => typeof t === 'object' && t.behavior_status === 'HYPOTHESIS_NOT_OBSERVED' && /^T\d{4}(?:\.\d{3})?$/.test(t.id));

/** `masked` is the record after tier masking, `item` the original. Only text that NVD publishes itself is put back in full. */
export function reportItem(masked, item) {
  const out = { ...masked };
  const nvd = item?.nvd_record;
  if (nvd && typeof nvd === 'object') {
    out.nvd_record = nvd;
    // Without a description of its own, the record repeats the advisory's text.
    if (typeof nvd.description === 'string' && nvd.description) out.description = nvd.description;
    else if (typeof item.description === 'string') out.description = item.description;
  }
  return out;
}

export function buildNvdRecordBlock(item, title) {
  const nvd = item?.nvd_record;
  if (!nvd || typeof nvd !== 'object') return '';
  const cell = (label, html) => `<div class="meta-row"><span class="meta-key">${label}</span><span class="meta-val">${html}</span></div>`;
  const products = list(nvd.affected).map(p => {
    const name = [p.vendor, p.product].filter(Boolean).join(' ');
    const versions = list(p.versions);
    return `<div>${esc(name)}: ${versions.length ? esc(versions.join('; ')) : 'see the links below for the affected versions'}</div>`;
  }).join('');
  const weaknesses = list(nvd.weaknesses).filter(w => /^CWE-\d+$/.test(w.id)).map(w =>
    `<div><a href="https://cwe.mitre.org/data/definitions/${w.id.slice(4)}.html" target="_blank" rel="noopener">${w.id}</a>${w.name ? ` ${esc(w.name)}` : ''}</div>`).join('');
  const links = list(nvd.references).filter(r => /^https?:\/\/[^\s"'<>]+$/i.test(r.url)).map(r =>
    `<div><strong>${LINK_KINDS[r.kind] || LINK_KINDS.other}:</strong> <a href="${esc(r.url)}" target="_blank" rel="noopener noreferrer nofollow">${esc(r.url)}</a></div>`).join('');
  if (!products && !weaknesses && !links) return '';
  const cve = /^CVE-\d{4}-\d{4,}$/.test(nvd.cve_id) ? nvd.cve_id : '';
  return `
  <!-- Affected versions, weakness type and links from the NVD record -->
  <div class="sec">
    <div class="sec-title">${title}</div>
    <div class="meta-table">
      ${products ? cell('Affected', products) : ''}
      ${weaknesses ? cell('Weakness type', weaknesses) : ''}
      ${links ? cell('Links', links) : ''}
      ${cve ? cell('NVD record', `<a href="https://nvd.nist.gov/vuln/detail/${cve}" target="_blank" rel="noopener">${cve}</a>${nvd.nvd_status ? `, status: ${esc(nvd.nvd_status)}` : ''}`) : ''}
    </div>
    <p style="font-size:13px;color:#57534e;margin-top:12px;">A code change or release is linked as the CVE record lists it. Check with the vendor that it fixes your version. ${esc(nvd.notice)}</p>
  </div>`;
}

/**
 * The only place for inferred techniques. They are not copied to `ttps`: from there they would raise the certification shown on the page and
 * link advisories that merely share a common technique to one "campaign".
 */
export function buildTechniqueBlock(item, title) {
  const found = inferred(item);
  if (!found.length) return '';
  return `
  <!-- ATT&CK techniques inferred from the advisory -->
  <div class="sec">
    <div class="sec-title">${title}</div>
    <p style="font-size:14px;color:#57534e;margin-bottom:8px;">Inferred from the advisory. None of these was observed in an attack.</p>
    <div class="meta-table">
      ${found.map(t => `<div class="meta-row"><span class="meta-key"><a href="https://attack.mitre.org/techniques/${t.id.replace('.', '/')}/" target="_blank" rel="noopener">${t.id}</a> ${esc(t.name)}</span><span class="meta-val">${esc(t.justification)}</span></div>`).join('')}
    </div>
  </div>`;
}

const reportId = item => [item?.stix_id, item?.id].find(v => typeof v === 'string' && REPORT_ID.test(v)) || null;

function reportPath(item) {
  const month = /^(\d{4})-(\d{2})/.exec(String(item.published_at || item.published || item.timestamp || ''));
  return month ? `/reports/${month[1]}/${month[2]}/${reportId(item)}.html` : `/reports/${reportId(item)}`;
}

/** `pdfOpen`: PDF delivery is switched on. While it is off every PDF link would fail, so none is given. */
export function withReportLinks(items, pdfOpen = false) {
  return list(items).map(row => {
    const item = !pdfOpen && typeof row.pdf_url === 'string' && OWN_REPORT.test(row.pdf_url) ? { ...row, pdf_url: null } : row;
    const own = ['report_url', 'internal_report_url', 'pdf_url'].filter(k => typeof item[k] === 'string' && OWN_REPORT.test(item[k]));
    if (isCustomerReady(item)) return own.includes('report_url') || !reportId(item) ? item : { ...item, report_url: SITE + reportPath(item) };
    return own.length ? { ...item, ...Object.fromEntries(own.map(k => [k, null])) } : item;
  });
}

/** `listed`: ids the stored report list already holds. `isPublic`: the route's own source and TLP check. */
export function addFeedReports(byId, listed, isPublic) {
  const out = [];
  for (const [id, item] of byId) {
    if (listed.has(id) || !REPORT_ID.test(id) || !isPublic(item) || !isCustomerReady(item)) continue;
    const path = reportPath(item);
    out.push({
      id, url: SITE + path, path, title: item.title, severity: item.severity, severity_basis: item.severity_basis || 'none', risk_score: item.risk_score,
      cve: list(item.cve_ids).length ? item.cve_ids : [item.cve_id].filter(Boolean),
      timestamp: item.published_at || item.published || item.timestamp, threat_type: item.threat_type,
    });
  }
  return out;
}
