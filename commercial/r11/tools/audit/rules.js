const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const fs = require('fs'), path = require('path');
const axeSrc = fs.readFileSync(process.env.AXE_CORE || path.join(__dirname, 'node_modules/axe-core/axe.min.js'), 'utf8');
const [base, pagesArg, rulesArg] = process.argv.slice(2);
(async () => {
  const browser = await chromium.launch();
  for (const p of pagesArg.split(',')) {
    const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, bypassCSP: true });
    const pg = await ctx.newPage();
    await pg.goto(base.replace(/\/$/, '') + '/' + p + '.html', { waitUntil: 'networkidle' });
    await pg.evaluate(axeSrc);
    const r = await pg.evaluate(async (rules) => { const x = await axe.run(document, { runOnly: rules }); return x.violations.map(v => ({ id: v.id, nodes: v.nodes.slice(0, 4).map(n => (n.html || '').slice(0, 160) + ' => ' + n.target.join(' ').slice(0, 80)) })); }, rulesArg.split(','));
    console.log('==', p); r.forEach(v => { console.log(' ', v.id); v.nodes.forEach(n => console.log('    ', n)); });
    await ctx.close();
  }
  await browser.close();
})();
