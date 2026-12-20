'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { brandHtml, displayName, canonicalPlatformName } = require('./sentinel-branding.cjs');

// Owner policy 2026-12-20: every display reference to the product carries the CYBERDUDEBIVASH house prefix.
const NAME = "CYBERDUDEBIVASH SENTINEL APEX Threat Intel Platform";
const LEGACY_UNPREFIXED_NAME = "SENTINEL APEX Threat Intel Platform";
const LEGACY_NAME = "CYBERDUDEBIVASH Threat Intel Platform";

test('display branding handles marks, case and technical identifiers without duplication', () => {
  assert.equal(displayName('CyberDudeBivash® SENTINEL APEX™ Tools'), 'CYBERDUDEBIVASH SENTINEL APEX Tools');
  assert.equal(displayName('CYBERDUDEBIVASH&reg; AI Security Hub'), 'CYBERDUDEBIVASH SENTINEL APEX AI Security Hub');
  assert.equal(
    displayName('contact@cyberdudebivash.in intel.cyberdudebivash.com CYBERDUDEBIVASH-SENTINEL-APEX'),
    'contact@cyberdudebivash.in intel.cyberdudebivash.com CYBERDUDEBIVASH-SENTINEL-APEX',
  );
});

test('every product reference gains the CYBERDUDEBIVASH prefix exactly once, and the result is stable', () => {
  const P = 'CYBERDUDEBIVASH SENTINEL APEX';
  const cases = {
    'SENTINEL APEX': P,
    'the SENTINEL APEX platform': 'the ' + P + ' platform',
    'Sentinel Apex Threat Intel': P + ' Threat Intel',
    'SENTINEL APEX™ API': P + ' API',
    'SENTINEL APEX&trade; API': P + ' API',
    [P]: P,
    ['CYBERDUDEBIVASH® SENTINEL APEX™']: P,
    ['CYBERDUDEBIVASH SENTINEL APEX™ and SENTINEL APEX']: P + ' and ' + P,
    'CYBERDUDEBIVASH Threat Intel Platform': NAME,
  };
  for (const [input, expected] of Object.entries(cases)) {
    assert.equal(displayName(input), expected, input);
    assert.equal(displayName(expected), expected, 'not stable: ' + expected);
    assert.ok(!/CYBERDUDEBIVASH\s+CYBERDUDEBIVASH/i.test(displayName(input)), 'doubled prefix: ' + input);
  }
});

test('technical identifiers that contain the product name are never rewritten', () => {
  for (const id of ['sentinel-apex-gateway', 'SENTINEL-APEX', 'CYBERDUDEBIVASH-SENTINEL-APEX', 'SENTINEL_APEX_KV', 'sentinel_apex', '@cyberdudebivash/sentinel-apex', 'SentinelApex', 'https://intel.cyberdudebivash.com/SENTINEL-APEX']) {
    assert.equal(displayName(id), id);
  }
});


test('canonical parent ecosystem identity survives presentation branding', () => {
  for (const canonical of [
    'CYBERDUDEBIVASH ECOSYSTEM®',
    'CYBERDUDEBIVASH ECOSYSTEM&reg;',
    'CYBERDUDEBIVASH ECOSYSTEM&#174;',
    'CYBERDUDEBIVASH ECOSYSTEM(R)',
  ]) {
    assert.equal(displayName(canonical), canonical);
    const html = '<html><head></head><body><p>'+canonical+'</p><footer>'+canonical+'</footer></body></html>';
    const out = brandHtml(html, NAME);
    assert.ok(out.includes('<p>'+canonical+'</p>'));
    assert.ok(out.includes('<footer>'+canonical));
    assert.ok(!out.includes('SENTINEL APEX ECOSYSTEM'));
    assert.equal(brandHtml(out, NAME), out);
  }
});

test('production homepage artifact preserves parent brand and rejects retired variants', () => {
  const root = path.resolve(__dirname, '..');
  const source = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
  const out = brandHtml(source, NAME);
  assert.ok(out.includes('CYBERDUDEBIVASH ECOSYSTEM&reg;'));
  assert.ok(!/SENTINEL APEX ECOSYSTEM(?:®|&reg;|&#174;|\(R\))?/i.test(out));
  assert.ok(!/BIVASHA KUMAR NAYAK|BIVASH KUMAR NAYAK|trading as CYBERDUDEBIVASH/i.test(out));
  assert.ok(out.includes('Powered By CYBERDUDEBIVASH ECOSYSTEM&reg;'));
});

test('platform name input is canonicalized and rejects markup/control-character injection', () => {
  assert.equal(canonicalPlatformName('  '+NAME+'  '), NAME);
  // DEPRECATED un-prefixed input (callers written before 2026-12-20) is accepted and normalised, never passed through un-prefixed.
  assert.equal(canonicalPlatformName(LEGACY_UNPREFIXED_NAME), NAME);
  for (const invalid of [
    'CYBERDUDEBIVASH '+NAME,
    'CYBERDUDEBIVASH Threat Intel Platform',
    'Threat Intel Platform',
    'SENTINEL APEX"><script>alert(1)</script>',
    'SENTINEL APEX\nInjected',
    'SENTINEL APEX\u0000Injected',
  ]) {
    assert.throws(() => canonicalPlatformName(invalid));
  }
});

test('human-readable surfaces change while technical and seller identity remain intact', () => {
  const script = '<script>const id="CYBERDUDEBIVASH"; const payee="CYBERDUDEBIVASH";</script>';
  const html = '<html><head><title>'+LEGACY_NAME+'</title><meta content="'+LEGACY_NAME+'" property="og:site_name"></head><body><header><a href="https://cyberdudebivash.in/" id="CYBERDUDEBIVASH">'+LEGACY_NAME+'</a></header><p>Seller of record: CYBERDUDEBIVASH — GSTIN 21ARKPN8270G1ZP</p><pre>CYBERDUDEBIVASH</pre>'+script+'<footer>Support</footer></body></html>';
  const out = brandHtml(html, NAME);
  assert.ok(out.includes('<title>'+NAME+'</title>'));
  assert.ok(out.includes('content="'+NAME+'" property="og:site_name"'));
  assert.ok(out.includes('href="https://cyberdudebivash.in/" id="CYBERDUDEBIVASH"'));
  assert.ok(out.includes(script));
  assert.ok(out.includes('<pre>CYBERDUDEBIVASH</pre>'));
  assert.ok(out.includes('Seller of record: CYBERDUDEBIVASH — GSTIN 21ARKPN8270G1ZP'));
  assert.ok(out.includes('Powered By CYBERDUDEBIVASH ECOSYSTEM&reg;'));
  assert.ok(out.includes('href="https://www.cyberdudebivash.com/"'));
  assert.equal(brandHtml(out, NAME), out);
});

test('pages without a footer gain exactly one attribution; fragments and raw code stay fragments', () => {
  const page = brandHtml('<html><head></head><body>CYBERDUDEBIVASH</body></html>', NAME);
  assert.ok(page.includes('<footer aria-label="Platform attribution">'));
  assert.equal((page.match(/data-sentinel-attribution=/g)||[]).length, 1);
  assert.equal((page.match(/Powered By CYBERDUDEBIVASH ECOSYSTEM&reg;/g)||[]).length, 1);
  assert.equal(brandHtml('<code>CYBERDUDEBIVASH</code>', NAME), '<code>CYBERDUDEBIVASH</code>');
});

test('nested seller and beneficiary markup retains its exact identity', () => {
  const block = '<div class="m-wire-row"><span>Beneficiary</span><span><strong>CYBERDUDEBIVASH</strong> PVT LTD</span></div>';
  const html = '<html><head></head><body>'+block+'<p>'+LEGACY_NAME+'</p></body></html>';
  const out = brandHtml(html, NAME);
  assert.ok(out.includes(block));
  assert.ok(out.includes('<p>'+NAME+'</p>'));
  assert.equal(brandHtml(out, NAME), out);
});

test('website schema is branded without rewriting organization and legalName', () => {
  const graph = { '@graph': [{ '@type': 'WebSite', name: LEGACY_NAME }, { '@type': 'Organization', name: 'CYBERDUDEBIVASH', legalName: 'Verified seller identity' }] };
  const out = brandHtml('<script type="application/ld+json">'+JSON.stringify(graph)+'</script>', NAME);
  const parsed = JSON.parse(out.replace(/<[^>]+>/g, ''));
  assert.equal(parsed['@graph'][0].name, NAME);
  assert.equal(parsed['@graph'][1].name, 'CYBERDUDEBIVASH');
  assert.equal(parsed['@graph'][1].legalName, 'Verified seller identity');
});

test('literal dynamic display tags change; operational/payment scripts remain byte-identical', () => {
  const ui = '<script>const template=\`<span>'+LEGACY_NAME+'</span>\`;</script>';
  assert.ok(brandHtml(ui, NAME).includes('<span>'+NAME+'</span>'));
  const payment = '<script>const payment={name:"CYBERDUDEBIVASH"};const template=\`<span>'+LEGACY_NAME+'</span>\`;</script>';
  assert.equal(brandHtml(payment, NAME), payment);
});

test('production dist builder brands before manifest and checksum provenance generation', () => {
  const builder = fs.readFileSync(path.join(__dirname, 'build_dist_artifact.py'), 'utf8');
  const brandCall = builder.indexOf('"sentinel-branding.cjs"');
  const canonicalName = builder.indexOf('"CYBERDUDEBIVASH SENTINEL APEX Threat Intel Platform"', brandCall);
  const manifestCall = builder.indexOf('manifest = build_manifest(', canonicalName);

  assert.ok(brandCall >= 0, 'dist builder must invoke the SENTINEL APEX branding transformer');
  assert.ok(canonicalName > brandCall, 'dist builder must pass the canonical Threat Intel platform name');
  assert.ok(
    manifestCall > canonicalName,
    'branding must complete before deployment manifest/checksum provenance is generated',
  );
});

test('public non-HTML metadata uses the canonical CYBERDUDEBIVASH SENTINEL APEX Threat Intel identity', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const root = path.resolve(__dirname, '..');
  const llms = fs.readFileSync(path.join(root, 'llms.txt'), 'utf8');
  const llmsFull = fs.readFileSync(path.join(root, 'llms-full.txt'), 'utf8');
  const manifest = JSON.parse(fs.readFileSync(path.join(root, 'manifest.json'), 'utf8'));

  assert.ok(llms.startsWith('# ' + NAME + ' — AI Search Profile'));
  assert.ok(llms.includes('Powered By CYBERDUDEBIVASH ECOSYSTEM®.'));
  assert.ok(!llms.includes('# CYBERDUDEBIVASH® SENTINEL APEX'));
  assert.ok(llmsFull.startsWith('# ' + NAME + ' — Full AI Search & LLM Profile'));
  assert.ok(llmsFull.includes('Primary Platform: ' + NAME));
  assert.ok(llmsFull.includes('Parent Attribution: Powered By CYBERDUDEBIVASH ECOSYSTEM®'));
  assert.ok(!llmsFull.includes('Primary Platform: CYBERDUDEBIVASH® SENTINEL APEX'));
  assert.equal(manifest.name, NAME);
  // DOCUMENTED EXCEPTION: short_name is the home-screen label that browsers truncate at about 12 characters; the prefixed form would be cut
  // mid-word. It is pinned deliberately: changing it is an owner decision (docs/SENTINEL_APEX_BRANDING_PROOF.md, "Exceptions").
  assert.equal(manifest.short_name, 'SENTINEL APEX');
  for (const [name, text] of [['llms.txt', llms], ['llms-full.txt', llmsFull]]) {
    const bare = text.match(/(?<![\w@./-])(?<!CYBERDUDEBIVASH )(?<!CYBERDUDEBIVASH® )SENTINEL APEX(?!\w)/g) || [];
    assert.deepEqual(bare, [], name + ' contains an un-prefixed SENTINEL APEX reference');
  }
});

test('public AI-search profiles stay aligned with the canonical commercial contract', () => {
  const root = path.resolve(__dirname, '..');
  const llms = fs.readFileSync(path.join(root, 'llms.txt'), 'utf8');
  const llmsFull = fs.readFileSync(path.join(root, 'llms-full.txt'), 'utf8');
  const contract = JSON.parse(fs.readFileSync(path.join(root, 'config/commercial-contract.json'), 'utf8'));
  const free = contract.tiers.free;
  const pro = contract.tiers.pro;
  const enterprise = contract.tiers.enterprise;
  const mssp = contract.tiers.mssp;

  const expectedRateLine =
    `Rate Limits: Free (${free.requests_per_minute} req/min, ${free.requests_per_day}/day), ` +
    `Pro (${pro.requests_per_minute} req/min, ${pro.requests_per_day.toLocaleString('en-US')}/day), ` +
    `Enterprise (${enterprise.requests_per_minute} req/min, ${enterprise.requests_per_day.toLocaleString('en-US')}/day), ` +
    `MSSP (${mssp.requests_per_minute.toLocaleString('en-US')} req/min, ${mssp.requests_per_day.toLocaleString('en-US')}/day). No tier is unlimited.`;

  assert.ok(llmsFull.includes(expectedRateLine));
  assert.ok(llmsFull.includes(`Pro ${pro.uptime_commitment}`));
  assert.ok(llmsFull.includes(`Enterprise ${enterprise.uptime_commitment}`));
  assert.ok(llmsFull.includes(`MSSP ${mssp.uptime_commitment}`));
  assert.ok(!/SOC 2 Type II ready/i.test(llmsFull));
  assert.ok(!/Followers:\s*\d/i.test(llmsFull));
  assert.ok(!/god-mode/i.test(llmsFull));
  assert.ok(!/Enterprise \(unlimited\)/i.test(llmsFull));
  assert.ok(!/74\+ live/i.test(llms + '\n' + llmsFull));
  assert.ok(!/<100ms P95/i.test(llmsFull));
  assert.ok(!/≤15 minute lag|updated every 6 hours/i.test(llmsFull));
});


test('retired or unverified X identities are stripped from customer-facing artifacts', () => {
  const html = '<html><head><meta name="twitter:site" content="@CDBSENTINELAPEX"><meta name="twitter:card" content="summary_large_image"><script type="application/ld+json">'+JSON.stringify({ '@type':'Organization', sameAs:['https://x.com/CDBSENTINELAPEX','https://www.linkedin.com/company/cyberdudebivash/'] })+'</script></head><body><footer><a href="https://twitter.com/cyberbivash">X/Twitter</a><a href="https://twitter.com/">X</a><a href="https://www.linkedin.com/company/cyberdudebivash/">LinkedIn</a></footer></body></html>';
  const out = brandHtml(html, NAME);
  assert.ok(!/CDBSENTINELAPEX|twitter\.com\/cyberbivash|href="https:\/\/twitter\.com\/"/i.test(out));
  assert.ok(out.includes('name="twitter:card"'));
  assert.ok(out.includes('https://www.linkedin.com/company/cyberdudebivash/'));
});

test('governed public identity sources do not publish retired X or Tumblr identities', () => {
  const root = path.resolve(__dirname, '..');
  const llms = fs.readFileSync(path.join(root, 'llms.txt'), 'utf8');
  const layout = fs.readFileSync(path.join(root, 'platform/frontend/src/app/layout.tsx'), 'utf8');
  for (const source of [llms, layout]) {
    // Owner directive 2026-11-20: no first-party link to X/Twitter, Tumblr, Instagram, Facebook, ORCID or the GitHub profile.
    assert.ok(!/x\.com\/(?:CDBSENTINELAPEX|cyberbivash|Iambivash007)|twitter\.com\/(?:CDBSENTINELAPEX|cyberbivash|Iambivash007)|tumblr\.com|instagram\.com\/|facebook\.com\/|orcid\.org|github\.com\/cyberdudebivash\/?(?=["'\s)<,]|$)/i.test(source));
  }
  assert.ok(llms.includes('https://www.linkedin.com/company/cyberdudebivash/'));
});

// ---- policy coverage over the real pages --------------------------------------------------------------------------------------------
// Runs the transformer over every tracked HTML page that the dist builder can package (reports/data/threat archives are generated
// corpora and are never rewritten). Asserts (1) the result is stable when re-applied and (2) no human-readable text node or
// title/alt/aria-label attribute still carries an un-prefixed product name. Script/style/code/pre/svg/textarea content is out of
// scope by design (see the proof document, "Exceptions").
test('every tracked public page is stable under re-application and fully prefixed in human-readable text', () => {
  const { execFileSync } = require('node:child_process');
  const root = path.resolve(__dirname, '..');
  const listing = execFileSync('git', ['ls-files', '-z', '--', '*.html', ':!reports', ':!data', ':!threat', ':!render-test', ':!stix'],
    { cwd: root, encoding: 'utf8', maxBuffer: 1 << 26 }).split('\0').filter(Boolean);
  assert.ok(listing.length > 50, 'expected the tracked HTML page set, got ' + listing.length);
  const bare = /(?<![\w@./-])(?<!CYBERDUDEBIVASH )(?<!CYBERDUDEBIVASH® )(?<!CYBERDUDEBIVASH&reg; )SENTINEL APEX(?!\w)/g;
  // Known, documented residue: a JavaScript string literal inside a script block (never rewritten by design).
  const documentedScriptResidue = new Set(['dashboard/agents_control_panel.html']);
  const unstable = [], unprefixed = [];
  for (const rel of listing) {
    const out = brandHtml(fs.readFileSync(path.join(root, rel), 'utf8'), NAME);
    if (brandHtml(out, NAME) !== out) unstable.push(rel);
    if (documentedScriptResidue.has(rel)) continue;
    const visible = out.replace(/<(script|style|code|pre|svg|textarea)\b[\s\S]*?<\/\1\s*>/gi, ' ').replace(/<!--[\s\S]*?-->/g, ' ');
    const attrs = [...visible.matchAll(/\s(?:title|alt|aria-label)\s*=\s*(["'])([\s\S]*?)\1/gi)].map((m) => m[2]).join('\n');
    if (bare.test(visible.replace(/<[^>]*>/g, ' ') + '\n' + attrs)) unprefixed.push(rel);
    bare.lastIndex = 0;
  }
  assert.deepEqual(unstable, [], 'not stable when applied twice');
  assert.deepEqual(unprefixed, [], 'un-prefixed SENTINEL APEX in human-readable text');
});

test('markup-split wordmarks gain the prefix once and only outside raw and protected regions', () => {
  const wrap = (body) => '<html><head></head><body>' + body + '</body></html>';
  const body = (html) => brandHtml(wrap(html), NAME).match(/<body>([\s\S]*?)<footer/)[1].replace(/\n$/, '');
  assert.equal(body('<div class="logo">SENTINEL <span>APEX</span> // ADMIN</div>'),
    '<div class="logo">CYBERDUDEBIVASH SENTINEL <span>APEX</span> // ADMIN</div>');
  assert.equal(body('<div class="nav-brand">SENTINEL<span>APEX</span> API</div>'),
    '<div class="nav-brand">CYBERDUDEBIVASH SENTINEL<span>APEX</span> API</div>');
  assert.equal(body('<p>SENTINEL <span>OTHER</span></p>'), '<p>SENTINEL <span>OTHER</span></p>');
  assert.equal(body('<script>const a="SENTINEL <span>APEX</span>"</script>'), '<script>const a="SENTINEL <span>APEX</span>"</script>');
  const once = brandHtml(wrap('<div>SENTINEL <b>APEX</b></div>'), NAME);
  assert.equal(brandHtml(once, NAME), once);
  assert.ok(once.includes('<div>CYBERDUDEBIVASH SENTINEL <b>APEX</b></div>'));
});

test('seller and legal text is only ever extended with the prefix, never edited', () => {
  const html = '<html><head></head><body><p>GSTIN 21ARKPN8270G1ZP · SENTINEL APEX</p><p>SENTINEL APEX is not affiliated with Google. Trademarks belong to their owners.</p>'
    + '<p>Seller of record: CYBERDUDEBIVASH — GSTIN 21ARKPN8270G1ZP</p></body></html>';
  const out = brandHtml(html, NAME);
  assert.ok(out.includes('GSTIN 21ARKPN8270G1ZP · CYBERDUDEBIVASH SENTINEL APEX</p>'));
  assert.ok(out.includes('CYBERDUDEBIVASH SENTINEL APEX is not affiliated with Google. Trademarks belong to their owners.'));
  assert.ok(out.includes('Seller of record: CYBERDUDEBIVASH — GSTIN 21ARKPN8270G1ZP'));
  assert.equal(brandHtml(out, NAME), out);
});
