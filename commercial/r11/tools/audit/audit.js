// Read-only audit of the commercial pages (anonymous GET navigations only).
// usage: node audit.js <baseURL> <outDir> <label> [pages comma list]
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const fs = require('fs'), path = require('path');
const axeSrc = fs.readFileSync(process.env.AXE_CORE || path.join(__dirname, 'node_modules/axe-core/axe.min.js'), 'utf8');
const [base, out, label, pagesArg] = process.argv.slice(2);
const pages = (pagesArg || 'public,pricing,login,get-api-key,contact-enterprise,upgrade,api-key-manager,api-docs').split(',');
const WIDTHS = [320, 360, 375, 390, 412, 430, 768, 820, 1024, 1280, 1440, 1920];
const SHOT = { 390: 844, 820: 1180, 1440: 900 };
(async () => {
  fs.mkdirSync(out, { recursive: true });
  const browser = await chromium.launch();
  const report = { label, base, chromium: browser.version(), at: new Date().toISOString(), pages: {} };
  for (const p of pages) {
    const url = base.replace(/\/$/, '') + '/' + p + '.html';
    const row = { url, overflow: {}, console: [], failed: [], requests: 0, bytes: 0, axe: null, perf: null, links: [], buttons: {} };
    // 1. overflow across all widths (fresh context per width so layout is not carried over)
    for (const w of WIDTHS) {
      const ctx = await browser.newContext({ viewport: { width: w, height: 900 }, deviceScaleFactor: 1 });
      const pg = await ctx.newPage();
      if (w === 390) {
        pg.on('console', m => { if (['error', 'warning'].includes(m.type())) row.console.push(m.type() + ': ' + m.text().slice(0, 200)); });
        pg.on('pageerror', e => row.console.push('pageerror: ' + String(e).slice(0, 200)));
        pg.on('requestfailed', r => row.failed.push(r.url().slice(0, 120) + ' ' + (r.failure() || {}).errorText));
        pg.on('response', async r => { row.requests++; try { const b = await r.body(); row.bytes += b.length; } catch (e) {} });
      }
      try {
        await pg.goto(url, { waitUntil: 'networkidle', timeout: 45000 });
        const m = await pg.evaluate(() => {
          const de = document.documentElement; const over = [];
          for (const el of document.querySelectorAll('body *')) { const r = el.getBoundingClientRect(); if (r.width > 0 && (r.right > de.clientWidth + 1 || r.left < -1)) { over.push((el.tagName + '.' + (el.className && el.className.baseVal === undefined ? el.className : '')).slice(0, 60)); if (over.length > 4) break; } }
          return { scrollW: de.scrollWidth, clientW: de.clientWidth, hscroll: de.scrollWidth > de.clientWidth + 1, offenders: over };
        });
        row.overflow[w] = m;
        if (SHOT[w]) await pg.screenshot({ path: path.join(out, `${p}-${w}.png`), fullPage: true });
      } catch (e) { row.overflow[w] = { error: String(e).slice(0, 160) }; }
      await ctx.close();
    }
    // 2. axe + semantic metrics at 1280 (CSP bypass only so the axe source can execute; the page itself is unchanged)
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, bypassCSP: true });
    const pg = await ctx.newPage();
    try {
      await pg.goto(url, { waitUntil: 'networkidle', timeout: 45000 });
      await pg.evaluate(axeSrc);
      const res = await pg.evaluate(async () => { const r = await axe.run(document, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'] } }); return r.violations.map(v => ({ id: v.id, impact: v.impact, nodes: v.nodes.length, help: v.help })); });
      row.axe = res;
      row.perf = await pg.evaluate(() => { const n = performance.getEntriesByType('navigation')[0]; const lcp = new Promise(r => { let v = 0; new PerformanceObserver(l => { for (const e of l.getEntries()) v = e.startTime; }).observe({ type: 'largest-contentful-paint', buffered: true }); setTimeout(() => r(v), 300); }); return lcp.then(v => ({ ttfb: Math.round(n.responseStart), dcl: Math.round(n.domContentLoadedEventEnd), load: Math.round(n.loadEventEnd), lcp: Math.round(v) })); });
      row.meta = await pg.evaluate(() => ({ title: document.title, desc: (document.querySelector('meta[name=description]') || {}).content || null, canonical: (document.querySelector('link[rel=canonical]') || {}).href || null, og: !!document.querySelector('meta[property="og:title"]'), jsonld: document.querySelectorAll('script[type="application/ld+json"]').length, h1: document.querySelectorAll('h1').length, robots: (document.querySelector('meta[name=robots]') || {}).content || null, lang: document.documentElement.lang, viewport: (document.querySelector('meta[name=viewport]') || {}).content || null, imgsNoAlt: [...document.images].filter(i => !i.hasAttribute('alt')).length, landmarks: ['header', 'nav', 'main', 'footer'].map(t => document.querySelectorAll(t).length) }));
      row.links = await pg.evaluate(() => [...document.querySelectorAll('a[href]')].map(a => a.getAttribute('href')));
      row.buttons = await pg.evaluate(() => ({ buttons: document.querySelectorAll('button').length, emptyHref: [...document.querySelectorAll('a')].filter(a => ['', '#', 'javascript:void(0)'].includes((a.getAttribute('href') || '').trim())).length }));
    } catch (e) { row.axeError = String(e).slice(0, 200); }
    await ctx.close();
    // 3. axe again at a phone width with the mobile menu OPEN (a closed <details> hides its links from the engine)
    const mctx = await browser.newContext({ viewport: { width: 390, height: 844 }, bypassCSP: true });
    const mpg = await mctx.newPage();
    try {
      await mpg.goto(url, { waitUntil: 'networkidle', timeout: 45000 });
      const opened = await mpg.evaluate(() => { const d = document.querySelector('details.menu'); if (!d || d.offsetParent === null) return false; d.open = true; return true; });
      await mpg.evaluate(axeSrc);
      row.axeMenuOpen = opened ? await mpg.evaluate(async () => { const r = await axe.run(document, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa', 'best-practice'] } }); return r.violations.map(v => ({ id: v.id, impact: v.impact, nodes: v.nodes.length })); }) : 'no mobile menu';
    } catch (e) { row.axeMenuOpen = 'error ' + String(e).slice(0, 100); }
    await mctx.close();
    report.pages[p] = row;
  }
  await browser.close();
  fs.writeFileSync(path.join(out, `audit-${label}.json`), JSON.stringify(report, null, 1));
  for (const [p, r] of Object.entries(report.pages)) {
    const hs = Object.entries(r.overflow).filter(([w, m]) => m.hscroll).map(([w]) => w);
    console.log(`${p.padEnd(20)} req=${r.requests} KB=${(r.bytes / 1024).toFixed(0)} hscroll@[${hs}] console=${r.console.length} failed=${r.failed.length} axe=${r.axe ? r.axe.length + ' rules/' + r.axe.reduce((a, v) => a + v.nodes, 0) + ' nodes' : 'n/a'} menuOpenAxe=${JSON.stringify(r.axeMenuOpen)} lcp=${r.perf && r.perf.lcp} ttfb=${r.perf && r.perf.ttfb}`);
  }
})();
