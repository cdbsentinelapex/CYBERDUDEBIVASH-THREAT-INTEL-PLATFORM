const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const [url, out, tag] = process.argv.slice(2);
(async () => {
  const b = await chromium.launch();
  for (const [w, h, name, act] of [[390, 844, 'top', null], [390, 844, 'menu', 'menu'], [320, 700, 'top', null], [820, 1100, 'top', null], [390, 844, 'plans', '#plans'], [390, 844, 'faq', '#faq']]) {
    const c = await b.newContext({ viewport: { width: w, height: h }, deviceScaleFactor: 2 }); const p = await c.newPage();
    await p.goto(url, { waitUntil: 'networkidle' });
    if (act === 'menu') { await p.click('summary'); await p.waitForTimeout(100); }
    else if (act) { await p.evaluate(s => document.querySelector(s).scrollIntoView(), act); if (act === '#faq') await p.click('#faq summary'); await p.waitForTimeout(100); }
    await p.screenshot({ path: `${out}/${tag}-${name}-${w}.png` }); await c.close();
  }
  await b.close();
})();
