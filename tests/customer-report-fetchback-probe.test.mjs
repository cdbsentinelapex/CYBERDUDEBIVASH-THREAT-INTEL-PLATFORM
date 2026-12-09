import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import {
  ORIGIN, CATALOG_PATH, approvedReportPath, evaluatePublicReportCatalog,
  fetchPublic, runPublicReportFetchback, reportEpssMatchesCatalog, reportSeverityMatchesCatalog,
  reportActorMatchesCatalog, usableCredential
} from '../scripts/customer_report_fetchback_probe.mjs';

const id1='intel--'+'a'.repeat(24), id2='intel--'+'b'.repeat(24);
const one={id:id1,severity:'UNRATED',actor_tag:'UNATTRIBUTED',epss_score:null,path:'/reports/2026/10/'+id1+'.html',
  url:ORIGIN+'/reports/2026/10/'+id1+'.html'};
const two={id:id2,severity:'UNRATED',actor_tag:'UNATTRIBUTED',epss_score:null,path:'/reports/2026/10/'+id2+'.html'};
const catalog=()=>({
  schema_version:'2.0.0',feed_type:'customer_ready_catalog',
  generated_at:new Date(Date.now()-60_000).toISOString(), validated_at:new Date().toISOString(),
  policy_version:'1.0.0',total_candidates:3,customer_ready_count:2,
  withheld_count:1,total_reports:3,reports_listed:2,reports:[one,two],
});
const html=(path, display='N/A', severity='UNRATED', actor='UNATTRIBUTED')=>`<html><body>${path}<div class='section' id='s1'><div class='kv-key'>Severity</div><div class='kv-val'><span class='sev-chip sev-${['CRITICAL','HIGH','MEDIUM','LOW'].includes(severity)?severity:'INFO'}'>${severity}</span></div><div class='kv-key'>Actor Cluster</div><div class='kv-val'>${actor}</div></div><div class='section' id='s2'></div><div class='section' id='s8'><div class='kv-key'>EPSS Score</div><div class='kv-val'><strong>${display}</strong></div></div><div class='section' id='s9'></div></body></html>`;
const response=(body,status=200,mime='application/json')=>
  new Response(body,{status,headers:{'content-type':mime}});
const fake=(cat, overrides={})=>async (url, opts)=>{
  assert.equal(opts.method,'GET');
  assert.equal(opts.redirect,'error');
  assert.ok(url.startsWith(ORIGIN+'/'));
  const path=new URL(url).pathname;
  if (path===CATALOG_PATH) return response(JSON.stringify(cat));
  if (overrides[path]) return overrides[path];
  return response(html(decodeURIComponent(path)),200,'text/html');
};
test('current live-like 0/52 is BLOCKED, regardless of advisory health',()=>{
 const c=catalog();c.total_candidates=52;c.total_reports=52;c.customer_ready_count=0;c.withheld_count=52;
 c.reports_listed=0;c.reports=[];
 const r=evaluatePublicReportCatalog(c);
 assert.equal(r.verdict,'BLOCKED');
 assert.ok(r.issues.includes('ZERO_CUSTOMER_READY_REPORTS'));
 assert.equal(r.customer_release_certified,false);
});
test('no candidates is never treated as commercial success',()=>{
 const c=catalog();c.total_candidates=0;c.total_reports=0;c.customer_ready_count=0;
 c.withheld_count=0;c.reports_listed=0;c.reports=[];
 assert.ok(evaluatePublicReportCatalog(c).issues.includes('NO_REPORT_CANDIDATES'));
});
test('valid structured ready catalog requires actual URL verification',()=>{
 const r=evaluatePublicReportCatalog(catalog());
 assert.equal(r.verdict,'PUBLIC_REPORT_FETCHBACK_REQUIRED');
 assert.equal(r.exit_code,0);
 assert.equal(r.candidate_paths.length,2);
 assert.equal(r.all_reports_delivered_certified,false);
});
test('counts must be integer, non-negative, and internally reconciled',()=>{
 const c=catalog();c.total_candidates=2.3;c.withheld_count=-1;c.reports_listed=1;
 const r=evaluatePublicReportCatalog(c);
 assert.equal(r.exit_code,2);
 assert.ok(r.issues.some(i=>i.includes('INVALID_CATALOG_COUNT')));
 assert.ok(r.issues.includes('CATALOG_LISTED_COUNT_MISMATCH'));
});
test('ready reports cannot exceed listed evidence',()=>{
 const c=catalog();c.reports_listed=0;c.reports=[];
 const r=evaluatePublicReportCatalog(c);
 assert.ok(r.issues.includes('READY_REPORTS_NOT_LISTED'));
});
test('malformed or cross-domain report URL is never fetched',()=>{
 assert.equal(approvedReportPath({...one,url:'https://evil.example/reports/2026/10/'+id1+'.html'}),null);
 assert.equal(approvedReportPath({...one,path:'/reports/2026/10/'+id1+'.html?x=1'}),null);
 assert.equal(approvedReportPath({...one,id:id2}),null);
 assert.equal(approvedReportPath({...one,path:'/reports/2026/10/../'+id1+'.html'}),null);
 assert.equal(approvedReportPath({...one,path:'/reports/2026/10/%2e%2e.html'}),null);
});
test('duplicates and untrusted entries invalidate entire release probe',()=>{
 const c=catalog();c.reports=[one,one];c.reports_listed=2;
 assert.ok(evaluatePublicReportCatalog(c).issues.includes('INVALID_OR_DUPLICATE_REPORT_LOCATOR'));
});
test('sample budget cannot trigger bulk catalogue crawling',()=>{
 assert.throws(()=>evaluatePublicReportCatalog(catalog(),{sampleSize:4}),RangeError);
 assert.throws(()=>evaluatePublicReportCatalog(catalog(),{sampleSize:0}),RangeError);
});
test('malformed JSON and wrong catalog MIME block without fetching reports',async()=>{
 let count=0;
 const fetchFn=async()=>{count++;return response('{bad');};
 const r=await runPublicReportFetchback({fetchFn});
 assert.equal(count,1);assert.equal(r.exit_code,2);
 assert.equal(r.verdict,'INCONCLUSIVE_CATALOG_UNAVAILABLE');
});
test('a valid report sample demonstrates public fetch-back, NOT customer release',async()=>{
 let count=0;const base=fake(catalog());
 const r=await runPublicReportFetchback({fetchFn:async(...args)=>{count++;return base(...args)}});
 assert.equal(count,3);assert.equal(r.exit_code,0);
 assert.equal(r.verdict,'PUBLIC_REPORT_SAMPLE_PASS_NOT_CUSTOMER_RELEASE');
 assert.equal(r.public_report_sample_certified,true);
 assert.equal(r.customer_release_certified,false);
 assert.equal(r.paid_entitlement_certified,false);
});
test('404 on a customer-ready report fails closed even when health elsewhere is OK',async()=>{
 const r=await runPublicReportFetchback({fetchFn:fake(catalog(),{
  [one.path]:response('not found',404,'text/plain')
 })});
 assert.equal(r.exit_code,2);assert.equal(r.verdict,'BLOCKED_REPORT_FETCHBACK');
 assert.equal(r.probes[0].status,'FAIL');
});
test('200 with false-generic HTML missing canonical report ID does not certify',async()=>{
 const r=await runPublicReportFetchback({fetchFn:fake(catalog(),{
  [one.path]:response('<html>temporary landing page</html>',200,'text/html')
 })});
 assert.equal(r.exit_code,2);assert.equal(r.probes[0].status,'FAIL');
});
test('200 JSON at report URL is not accepted as delivered report HTML',async()=>{
 const r=await runPublicReportFetchback({fetchFn:fake(catalog(),{
  [one.path]:response(JSON.stringify({id:id1}),200,'application/json')
 })});
 assert.equal(r.exit_code,2);assert.equal(r.probes[0].status,'FAIL');
});
test('neither paid endpoints nor arbitrary origins may be probed',async()=>{
 await assert.rejects(fetchPublic('/api/health',fake(catalog())),/UNAPPROVED_PATH/);
 await assert.rejects(fetchPublic('https://evil.example/',fake(catalog())),/UNAPPROVED_PATH/);
});
test('actual empty ready catalog makes only ONE GET and returns BLOCKED',async()=>{
 const c=catalog();c.total_candidates=52;c.total_reports=52;
 c.customer_ready_count=0;c.withheld_count=52;c.reports=[];c.reports_listed=0;
 let calls=0;
 const r=await runPublicReportFetchback({fetchFn:async(...args)=>{calls++;return fake(c)(...args)}});
 assert.equal(calls,1);
 assert.equal(r.verdict,'BLOCKED');
 assert.ok(r.issues.includes('ZERO_CUSTOMER_READY_REPORTS'));
 assert.equal(r.public_report_sample_certified,false);
});

test('stale generated catalog cannot authorize even a reachable report',async()=>{
  const c=catalog(); c.generated_at=new Date(Date.now()-48*3600_000).toISOString();
  const r=evaluatePublicReportCatalog(c);
  assert.equal(r.verdict,'BLOCKED');
  assert.ok(r.issues.includes('CATALOG_GENERATED_STALE'));
  let calls=0;
  const result=await runPublicReportFetchback({fetchFn:async (...args)=>{
    calls++; return fake(c)(...args);
  }});
  assert.equal(calls,1);
  assert.equal(result.public_report_sample_certified,false);
});
test('stale validated timestamp fails closed independently',()=>{
  const c=catalog(); c.validated_at=new Date(Date.now()-48*3600_000).toISOString();
  const r=evaluatePublicReportCatalog(c);
  assert.equal(r.exit_code,2);
  assert.ok(r.issues.includes('CATALOG_VALIDATED_STALE'));
});
test('validation cannot precede catalog generation',()=>{
  const c=catalog();
  const now=Date.now();
  c.generated_at=new Date(now-3600_000).toISOString();
  c.validated_at=new Date(now-2*3600_000).toISOString();
  assert.ok(evaluatePublicReportCatalog(c).issues.includes('CATALOG_VALIDATION_PRECEDES_GENERATION'));
});
test('ambiguous, malformed and future-dated catalog timestamps fail closed',()=>{
  const c=catalog(); c.generated_at='2026-10-19T10:19:08';
  assert.ok(evaluatePublicReportCatalog(c).issues.includes('INVALID_CATALOG_GENERATED_AT'));
  const f=catalog(); f.validated_at=new Date(Date.now()+10*60_000).toISOString();
  assert.ok(evaluatePublicReportCatalog(f).issues.includes('CATALOG_VALIDATED_IN_FUTURE'));
  const x=catalog(); x.generated_at='not-a-timestamp';
  assert.equal(evaluatePublicReportCatalog(x).verdict,'BLOCKED');
});
test('canonical fresh v2 catalog remains a bounded fetch-back candidate',()=>{
  const c=catalog();
  const result=evaluatePublicReportCatalog(c);
  assert.equal(result.verdict,'PUBLIC_REPORT_FETCHBACK_REQUIRED');
  assert.equal(result.customer_release_certified,false);
});

test('impossible UTC calendar dates cannot be normalized into valid approval evidence',()=>{
  const c=catalog();
  c.generated_at='2026-02-30T12:00:00Z';
  const r=evaluatePublicReportCatalog(c);
  assert.equal(r.verdict,'BLOCKED');
  assert.ok(r.issues.includes('INVALID_CATALOG_GENERATED_AT'));
});

test('publisher invokes read-only customer report fetch-back as a mandatory post-convergence release gate',()=>{
  const workflow=readFileSync(new URL('../.github/workflows/sentinel-apex.yml',import.meta.url),'utf8');
  const marker='      - name: "P0 - Customer-ready report fetch-back (HARD FAIL)"';
  const index=workflow.indexOf(marker);
  assert.ok(index>0,'mandatory fetch-back step must exist');
  assert.equal(workflow.indexOf(marker,index+1),-1,'only one fetch-back step');
  const convergence=workflow.indexOf('      - name: "STAGE 5.8.1c - Deployment Convergence Engine');
  const governance=workflow.indexOf('      - name: "STAGE 5.8.2 - Enterprise Governance Engine');
  assert.ok(convergence>=0&&index>convergence&&governance>index,
    'probe must execute AFTER convergence and before later governance');
  const next=workflow.indexOf('      # -----------------------------------------------------------------------',index);
  const step=workflow.slice(index,next===-1?undefined:next);
  assert.match(step,/\n        timeout-minutes: 2\n/);
  assert.match(step,/\n        run: node scripts\/customer_report_fetchback_probe\.mjs\n/);
  assert.doesNotMatch(step,/continue-on-error|\|\| true|if:\s*always\(\)/);
});

test('catalog EPSS and human dossier S8 must agree in percent units',()=>{
 const value=html(one.path,'0.184%');
 assert.equal(reportEpssMatchesCatalog(value,0.184),true);
 assert.equal(reportEpssMatchesCatalog(value,0.18),true,'rounding tolerance <=0.01 percentage points');
 assert.equal(reportEpssMatchesCatalog(value,0.5),false);
 assert.equal(reportEpssMatchesCatalog(value,null),false);
 assert.equal(reportEpssMatchesCatalog(html(one.path),null),true);
 assert.equal(reportEpssMatchesCatalog(html(one.path),0.184),false);
 assert.equal(reportEpssMatchesCatalog(html(one.path,'18.4%'),0.184),false);
 assert.equal(reportEpssMatchesCatalog(html(one.path,'0.184'),0.184),false);
 assert.equal(reportEpssMatchesCatalog(html(one.path,'100.1%'),100.1),false);
 assert.equal(reportEpssMatchesCatalog('<html>'+one.path+'</html>',null),false);
});
test('catalog schema rejects untrusted or absent EPSS sample field',()=>{
 const c=catalog(); c.reports=[{...one,epss_score:'0.184'},two];
 assert.ok(evaluatePublicReportCatalog(c).issues.includes('INVALID_REPORT_EPSS_METADATA'));
 c.reports=[{...one,epss_score:NaN},two];
 assert.ok(evaluatePublicReportCatalog(c).issues.includes('INVALID_REPORT_EPSS_METADATA'));
 c.reports=[{id:one.id,path:one.path},two];
 assert.ok(evaluatePublicReportCatalog(c).issues.includes('INVALID_REPORT_EPSS_METADATA'));
});
test('real P0 sample: catalog 0.184% but dossier EPSS N/A fails closed',async()=>{
 const c=catalog(); c.reports=[{...one,epss_score:0.184},two];
 const r=await runPublicReportFetchback({fetchFn:fake(c)});
 assert.equal(r.exit_code,2);
 assert.equal(r.verdict,'BLOCKED_REPORT_FETCHBACK');
 assert.equal(r.probes[0].status,'FAIL');
 assert.equal(r.public_report_sample_certified,false);
 assert.equal(r.customer_release_certified,false);
});
test('matching positive EPSS sample succeeds as public-only fetchback',async()=>{
 const c=catalog(); c.reports=[{...one,epss_score:0.184},two];
 const r=await runPublicReportFetchback({fetchFn:fake(c,{
   [one.path]:response(html(one.path,'0.184%'),200,'text/html')
 })});
 assert.equal(r.exit_code,0);
 assert.equal(r.public_report_sample_certified,true);
 assert.equal(r.customer_release_certified,false);
});


test('catalog severity must equal dossier S1 classification, never a heuristic-only CRITICAL claim',()=>{
  const doc=html(one.path,'N/A','UNRATED');
  assert.equal(reportSeverityMatchesCatalog(doc,'UNRATED'),true);
  assert.equal(reportSeverityMatchesCatalog(doc,'CRITICAL'),false);
  assert.equal(reportSeverityMatchesCatalog(doc,'HIGH'),false);
  assert.equal(reportSeverityMatchesCatalog(html(one.path,'N/A','HIGH'),'HIGH'),true);
  assert.equal(reportSeverityMatchesCatalog('<html>'+one.path+'</html>','HIGH'),false);
  assert.equal(reportSeverityMatchesCatalog(doc,'NOT_A_SEVERITY'),false);
});
test('P0 observed case: CRITICAL catalog versus UNRATED dossier must BLOCK',async()=>{
  const c=catalog();
  c.reports=[{...one,severity:'CRITICAL'},two];
  const result=await runPublicReportFetchback({fetchFn:fake(c)});
  assert.equal(result.exit_code,2);
  assert.equal(result.verdict,'BLOCKED_REPORT_FETCHBACK');
  assert.equal(result.probes[0].status,'FAIL');
  assert.equal(result.customer_release_certified,false);
});
test('UNRATED catalog aligned with unrated dossier is a bounded public-only PASS',async()=>{
  const c=catalog();
  c.reports=[{...one,severity:'UNRATED'},two];
  const result=await runPublicReportFetchback({fetchFn:fake(c)});
  assert.equal(result.exit_code,0);
  assert.equal(result.public_report_sample_certified,true);
  assert.equal(result.customer_release_certified,false);
});
test('missing or unrecognized catalog severity cannot be fetchback certified',()=>{
  const c=catalog();c.reports=[{...one,severity:'EXTREME'},two];
  assert.ok(evaluatePublicReportCatalog(c).issues.includes('INVALID_REPORT_SEVERITY_METADATA'));
  c.reports=[{id:one.id,path:one.path,epss_score:null},two];
  assert.ok(evaluatePublicReportCatalog(c).issues.includes('INVALID_REPORT_SEVERITY_METADATA'));
});


test('P0 live contradictory actor label: generic cluster catalog versus UNATTRIBUTED dossier fails closed',async()=>{
  const c=catalog(); c.reports=[{...one,actor_tag:'Vulnerability Exploitation Cluster'},two];
  let calls=0;const base=fake(c);
  const r=await runPublicReportFetchback({fetchFn:async(...args)=>{calls++;return base(...args)}});
  assert.equal(calls,3, 'one catalog plus two approved report reads, no extra requests');
  assert.equal(r.verdict,'BLOCKED_REPORT_FETCHBACK');
  assert.equal(r.exit_code,2);
  assert.equal(r.probes[0].status,'FAIL');
  assert.equal(r.customer_release_certified,false);
});

test('actor classification comparison uses S1 display, not hidden input metadata',()=>{
  const doc=html(one.path,'N/A','UNRATED','UNATTRIBUTED');
  assert.equal(reportActorMatchesCatalog(doc,'UNATTRIBUTED'),true);
  assert.equal(reportActorMatchesCatalog(doc,'Vulnerability Exploitation Cluster'),false);
  assert.equal(reportActorMatchesCatalog(doc,''),false);
  assert.equal(reportActorMatchesCatalog(doc,'APT99'),false);
  assert.equal(reportActorMatchesCatalog('<html>'+one.path+'</html>','UNATTRIBUTED'),false);
  assert.equal(reportActorMatchesCatalog(html(one.path,'N/A','UNRATED','ATTRIBUTED — ENTERPRISE ACCESS REQUIRED'),'APT99'),false);
  assert.equal(reportActorMatchesCatalog(html(one.path,'N/A','UNRATED','ATTRIBUTED — ENTERPRISE ACCESS REQUIRED'),'ATTRIBUTED — ENTERPRISE ACCESS REQUIRED'),true);
});

test('missing or invalid public actor metadata cannot certify customer report',()=>{
  const c=catalog();c.reports=[{...one,actor_tag:''},two];
  assert.ok(evaluatePublicReportCatalog(c).issues.includes('INVALID_PUBLIC_REPORT_ACTOR_METADATA'));
  c.reports=[{...one,actor_tag:undefined},two];
  assert.ok(evaluatePublicReportCatalog(c).issues.includes('INVALID_PUBLIC_REPORT_ACTOR_METADATA'));
  c.reports=[{...one,actor_tag:'a'.repeat(161)},two];
  assert.ok(evaluatePublicReportCatalog(c).issues.includes('INVALID_PUBLIC_REPORT_ACTOR_METADATA'));
});

// P0 2026-11-18: failure classification must be actionable and non-leaking;
// no relaxation of the admission gate, no extra R2/HTTP requests.
test('failed customer report fetch-back identifies HTTP denial without clearing the release block',async()=>{
  const r=await runPublicReportFetchback({fetchFn:fake(catalog(),{
    [one.path]:response('not found',404,'text/plain')
  })});
  assert.equal(r.verdict,'BLOCKED_REPORT_FETCHBACK');
  assert.equal(r.customer_release_certified,false);
  assert.deepEqual(r.probes[0],{path:one.path,status:'FAIL',reason:'HTTP_404'});
});
test('report metadata divergence remains a hard failure with a bounded reason code',async()=>{
  const c=catalog();c.reports=[{...one,severity:'CRITICAL'},two];
  const r=await runPublicReportFetchback({fetchFn:fake(c)});
  assert.equal(r.exit_code,2);
  assert.equal(r.probes[0].reason,'REPORT_SEVERITY_METADATA_DIVERGENCE');
});
test('untrusted fetch exception details never enter public probe output',async()=>{
  const original=fake(catalog());
  const r=await runPublicReportFetchback({fetchFn:async (url,options)=>{
    if (url===ORIGIN+CATALOG_PATH) return original(url,options);
    throw new Error('secret-token-never-print');
  }});
  assert.equal(r.verdict,'BLOCKED_REPORT_FETCHBACK');
  assert.equal(r.probes[0].reason,'UNCLASSIFIED_FETCH_FAILURE');
  assert.ok(!JSON.stringify(r).includes('secret-token-never-print'));
});


// Same-run receipt producer uses existing exact public body parity verification.
test('prior-generation receipt capture is bounded and rejects catalog drift', async()=>{
  const {capturePriorReceipt}=await import('../scripts/capture_prior_generation_receipt.mjs');
  const clock=Date.parse('2026-10-15T12:00:00Z');
  const c=catalog();
  c.generated_at='2026-10-15T11:55:00Z';c.validated_at='2026-10-15T11:56:00Z';
  c.reports=[{...one,tlp:'TLP:CLEAR',timestamp:'2026-10-15T11:50:00Z'},
    {...two,url:ORIGIN+two.path,tlp:'TLP:CLEAR',timestamp:'2026-10-15T11:45:00Z'}];
  let count=0;
  const transport=fake(c);
  const result=await capturePriorReceipt({now:()=>clock,binding:{run_id:'123'},
    fetchFn:async(...args)=>{count++;return transport(...args)}});
  assert.equal(count,4);
  assert.equal(result.reports.length,2);
  assert.ok(result.reports.every(r=>r.http_status===200 && r.tlp==='TLP:CLEAR'));
  let calls=0;
  await assert.rejects(capturePriorReceipt({now:()=>clock,binding:{},fetchFn:async(url,opts)=>{
    calls++;
    if(calls===4) return response(JSON.stringify({...c,policy_version:'changed'}));
    return transport(url,opts);
  }}),/PRIOR_PUBLIC_EVIDENCE_UNAVAILABLE/);
  assert.equal(calls,4);
});

// ── Restricted-surface policy: the catalog and report pages need an entitled credential ───────────────────────────────────────────────────
const refusing=(status)=>async()=>response(JSON.stringify({error:'authentication_required'}),status);
const KEY='cdb_test_entitled_key_0123456789';

test('anonymous catalog refusal (401/403) is reported as the access control working, and still fails closed',async()=>{
  for (const status of [401,403]) {
    const r=await runPublicReportFetchback({fetchFn:refusing(status)});
    assert.equal(r.verdict,'RESTRICTED_CATALOG_ENTITLED_CREDENTIAL_REQUIRED');
    assert.equal(r.exit_code,2);
    assert.equal(r.access_control_confirmed,true);
    assert.deepEqual(r.issues,['ANONYMOUS_CATALOG_REFUSED_AS_DESIGNED','ENTITLED_PROBE_CREDENTIAL_NOT_CONFIGURED']);
    assert.equal(r.customer_release_certified,false);
    assert.equal(r.public_report_sample_certified,false);
  }
});
test('a rejected entitled credential is distinguished from the anonymous refusal and never certifies',async()=>{
  const r=await runPublicReportFetchback({fetchFn:refusing(401),credential:KEY});
  assert.equal(r.verdict,'ENTITLED_CREDENTIAL_REJECTED');
  assert.equal(r.exit_code,2);
  assert.equal(r.access_control_confirmed,false);
  assert.ok(!JSON.stringify(r).includes(KEY),'credential must never be reflected into output');
});
test('with an entitled credential the same bounded read-back runs as a customer and certifies only an ENTITLED sample',async()=>{
  const seen=[];
  const base=fake(catalog());
  const r=await runPublicReportFetchback({credential:KEY,fetchFn:async(url,opts)=>{seen.push([new URL(url).pathname,opts.headers['X-API-Key']]);return base(url,opts)}});
  assert.equal(r.verdict,'ENTITLED_REPORT_SAMPLE_PASS_NOT_CUSTOMER_RELEASE');
  assert.equal(r.exit_code,0);
  assert.equal(r.read_as,'entitled_customer');
  assert.equal(r.entitled_report_sample_certified,true);
  assert.equal(r.public_report_sample_certified,false);
  assert.equal(r.paid_entitlement_certified,false);
  assert.ok(seen.length>=2&&seen.every(([,k])=>k===KEY),'credential accompanies the catalog and every approved report read');
  assert.ok(seen.every(([p])=>p===CATALOG_PATH||/^\/reports\/20\d{2}\/\d{2}\/intel--[a-f0-9]+\.html$/.test(p)),'only approved paths receive it');
  assert.ok(!JSON.stringify(r).includes(KEY));
});
test('anonymous behaviour is unchanged when no credential is supplied (policy rollback stays compatible)',async()=>{
  const headersSeen=[];
  const base=fake(catalog());
  const r=await runPublicReportFetchback({fetchFn:async(url,opts)=>{headersSeen.push(opts.headers);return base(url,opts)}});
  assert.equal(r.verdict,'PUBLIC_REPORT_SAMPLE_PASS_NOT_CUSTOMER_RELEASE');
  assert.equal(r.read_as,'anonymous');
  assert.ok(headersSeen.every(h=>!('X-API-Key' in h)));
});
test('credential hygiene: malformed values are never sent, and redirects stay disabled so a key cannot be forwarded',async()=>{
  assert.equal(usableCredential(' '+KEY+' '),KEY);
  for (const bad of [null,undefined,'',' ','short','has space inside 12345678','x'.repeat(257),'new\nline12345678',123]) assert.equal(usableCredential(bad),null);
  let opts;
  await fetchPublic(CATALOG_PATH,async(url,o)=>{opts=o;return response(JSON.stringify(catalog()))},'bad key!');
  assert.ok(!('X-API-Key' in opts.headers));
  assert.equal(opts.redirect,'error');
});
test('publisher workflow supplies the entitled credential from a secret, never ADMIN_SECRET',()=>{
  const workflow=readFileSync(new URL('../.github/workflows/sentinel-apex.yml',import.meta.url),'utf8');
  const marker='      - name: "P0 - Customer-ready report fetch-back (HARD FAIL)"';
  const index=workflow.indexOf(marker);
  const next=workflow.indexOf('      # -----------------------------------------------------------------------',index);
  const step=workflow.slice(index,next===-1?undefined:next);
  assert.match(step,/CDB_REPORT_PROBE_API_KEY: \$\{\{ secrets\.CDB_REPORT_PROBE_API_KEY \}\}/);
  assert.doesNotMatch(step,/secrets\.ADMIN_SECRET|ADMIN_SECRET:|X-Admin-Key/);
});
