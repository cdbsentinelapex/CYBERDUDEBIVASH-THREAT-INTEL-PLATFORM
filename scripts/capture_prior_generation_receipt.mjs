#!/usr/bin/env node
/** Bounded, read-only prior delivery capture. Never certifies a release. */
import { createHash } from 'node:crypto';
import { appendFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  ORIGIN, CATALOG_PATH, approvedReportPath, evaluatePublicReportCatalog,
  fetchPublic, reportEpssMatchesCatalog, reportSeverityMatchesCatalog,
  reportActorMatchesCatalog,
} from './customer_report_fetchback_probe.mjs';

const MAX_ROWS = 500;
const MAX_AGE = 24 * 60 * 60 * 1000;
const UTC = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/;
function requireEvidence(ok) { if (!ok) throw new Error('PRIOR_PUBLIC_EVIDENCE_UNAVAILABLE'); }
function time(value) {
  requireEvidence(typeof value === 'string' && UTC.test(value));
  const n = Date.parse(value);
  requireEvidence(Number.isFinite(n) && new Date(n).toISOString().slice(0,19) === value.slice(0,19));
  return n;
}
function snapshot(catalog, now) {
  const pre = evaluatePublicReportCatalog(catalog, {nowMs:now});
  requireEvidence(pre.exit_code === 0 && catalog.total_reports === catalog.total_candidates &&
    catalog.customer_ready_count === catalog.reports_listed &&
    catalog.reports.length <= MAX_ROWS && typeof catalog.policy_version === 'string' &&
    catalog.policy_version.trim().length > 0);
  const generation = time(catalog.generated_at);
  const validated = time(catalog.validated_at);
  requireEvidence(now - MAX_AGE <= generation && generation <= validated && validated <= now);
  const seen = new Set();
  const rows = catalog.reports.map(row => {
    const path = approvedReportPath(row);
    requireEvidence(path && row.path === path && row.url === ORIGIN + path &&
      /^intel--[a-f0-9]{16,64}$/.test(row.id) && !seen.has(path) && row.tlp === 'TLP:CLEAR');
    seen.add(path);
    const stamp = time(row.timestamp);
    requireEvidence(now - MAX_AGE <= stamp && stamp <= generation &&
      path.slice(9,16).replace('/', '-') === row.timestamp.slice(0,7));
    requireEvidence(Object.hasOwn(row, 'epss_score') &&
      (row.epss_score === null || (Number.isFinite(row.epss_score) && row.epss_score >= 0 && row.epss_score <= 100)) &&
      ['CRITICAL','HIGH','MEDIUM','LOW','UNRATED','UNKNOWN'].includes(row.severity) &&
      typeof row.actor_tag === 'string' && row.actor_tag.trim() && row.actor_tag.length <= 160 &&
      !/[\x00-\x1f]/.test(row.actor_tag));
    return {id:row.id,path,url:row.url,timestamp:row.timestamp,tlp:row.tlp,
      epss_score:row.epss_score,severity:row.severity,actor_tag:row.actor_tag};
  }).sort((a,b)=>time(b.timestamp)-time(a.timestamp)||(a.path<b.path?-1:a.path>b.path?1:0));
  return {generation:catalog.generated_at,policy:catalog.policy_version,rows,
    candidates:catalog.total_candidates,withheld:catalog.withheld_count};
}

export async function capturePriorReceipt({fetchFn=globalThis.fetch, now=()=>Date.now(), binding}={}) {
  // At most five public GETs: catalog, three HTML bodies, and catalog recheck.
  const before = snapshot(JSON.parse(await fetchPublic(CATALOG_PATH,fetchFn)),now());
  const reports = [];
  for (const row of before.rows.slice(0,3)) {
    const html = await fetchPublic(row.path,fetchFn);
    requireEvidence(/<html(?:\s|>)/i.test(html) && html.includes(row.id) &&
      reportEpssMatchesCatalog(html,row.epss_score) &&
      reportSeverityMatchesCatalog(html,row.severity) &&
      reportActorMatchesCatalog(html,row.actor_tag));
    const observed = now();
    requireEvidence(observed >= time(before.generation));
    const {id,path,url,timestamp,tlp} = row;
    reports.push({id,path,url,timestamp,tlp,http_status:200,observed_at:new Date(observed).toISOString()});
  }
  const after = snapshot(JSON.parse(await fetchPublic(CATALOG_PATH,fetchFn)),now());
  requireEvidence(JSON.stringify(before) === JSON.stringify(after) && reports.length > 0);
  return {schema:'cdb-prior-delivery-v1',generation_at:before.generation,
    policy_version:before.policy,binding,reports};
}
function workflowBinding(env) {
  requireEvidence(env.GITHUB_ACTIONS === 'true' && env.GITHUB_REF === 'refs/heads/main' &&
    env.GITHUB_REF_PROTECTED === 'true' && env.GITHUB_JOB === 'capture-prior-receipt' &&
    ['schedule','workflow_dispatch'].includes(env.GITHUB_EVENT_NAME) &&
    env.GITHUB_REPOSITORY?.toLowerCase() === 'cdbsentinelapex/cyberdudebivash-threat-intel-platform' &&
    /^[0-9a-f]{40}$/.test(env.GITHUB_SHA || '') &&
    /^[1-9][0-9]*$/.test(env.GITHUB_RUN_ID || '') && /^[1-9][0-9]*$/.test(env.GITHUB_RUN_ATTEMPT || '') &&
    env.GITHUB_OUTPUT);
  return {repository:env.GITHUB_REPOSITORY,commit:env.GITHUB_SHA,run_id:env.GITHUB_RUN_ID,
    run_attempt:env.GITHUB_RUN_ATTEMPT,producer_job:env.GITHUB_JOB};
}
async function main() {
  const binding = workflowBinding(process.env);
  let receipt;
  try { receipt = await capturePriorReceipt({binding}); }
  catch {
    // No fabricated history. Existing rank-based release gate remains mandatory.
    console.log('PRIOR_PUBLIC_EVIDENCE_UNAVAILABLE: no receipt issued');
    return;
  }
  const bytes = Buffer.from(JSON.stringify(receipt),'utf8');
  requireEvidence(bytes.length <= 49152);
  appendFileSync(process.env.GITHUB_OUTPUT,'receipt_b64='+bytes.toString('base64')+'\n'+
    'receipt_sha256='+createHash('sha256').update(bytes).digest('hex')+'\n',{encoding:'utf8'});
  console.log('PRIOR_PUBLIC_SAMPLE_CAPTURED: delivery sample only, not release approval');
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main().catch(()=>{console.error('PRIOR_RECEIPT_CAPTURE_AUTHORITY_OR_OUTPUT_FAILURE');process.exitCode=1;});
}
