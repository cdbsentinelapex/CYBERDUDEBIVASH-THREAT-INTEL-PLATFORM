const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const fs = require('fs'), path = require('path');
const axeSrc = fs.readFileSync(process.env.AXE_CORE || path.join(__dirname, 'node_modules/axe-core/axe.min.js'), 'utf8');
const [base, pagesArg] = process.argv.slice(2);
(async () => {
  const browser = await chromium.launch();
  for (const p of pagesArg.split(',')) {
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, bypassCSP: true });
    const pg = await ctx.newPage();
    await pg.goto(base.replace(/\/$/, '') + '/' + p + '.html', { waitUntil: 'networkidle' });
    await pg.evaluate(axeSrc);
    const r = await pg.evaluate(async () => { const x = await axe.run(document, { runOnly: ['color-contrast'] }); const pairs = {}; for (const v of x.violations) for (const n of v.nodes) { const d = n.any[0] && n.any[0].data || {}; const k = `${d.fgColor}|${d.bgColor}|${d.contrastRatio}|${d.fontSize}`; pairs[k] = pairs[k] || { n: 0, sel: n.target.join(' ').slice(0, 70) }; pairs[k].n++; } return pairs; });
    console.log('==', p); Object.entries(r).sort((a, b) => b[1].n - a[1].n).slice(0, 8).forEach(([k, v]) => console.log(' ', v.n, k, v.sel));
    await ctx.close();
  }
  await browser.close();
})();
