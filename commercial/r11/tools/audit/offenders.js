const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const [base, spec] = process.argv.slice(2);   // spec: page:width,page:width
(async () => {
  const browser = await chromium.launch();
  for (const s of spec.split(',')) {
    const [p, w] = s.split(':');
    const ctx = await browser.newContext({ viewport: { width: +w, height: 900 } });
    const pg = await ctx.newPage();
    await pg.goto(base.replace(/\/$/, '') + '/' + p + '.html', { waitUntil: 'networkidle' });
    const r = await pg.evaluate(() => { const de = document.documentElement; const out = []; for (const el of document.querySelectorAll('body *')) { const r = el.getBoundingClientRect(); if (r.width > 0 && r.right > de.clientWidth + 1) { const cs = getComputedStyle(el); out.push(`${el.tagName.toLowerCase()}${el.id ? '#' + el.id : ''}${typeof el.className === 'string' && el.className ? '.' + el.className.trim().split(/\s+/).join('.') : ''} right=${Math.round(r.right)} w=${Math.round(r.width)} disp=${cs.display} pos=${cs.position} ws=${cs.whiteSpace} ovx=${cs.overflowX}`); } } return { scrollW: de.scrollWidth, clientW: de.clientWidth, n: out.length, first: out.slice(0, 7) }; });
    console.log(`== ${p}@${w}`, JSON.stringify({ scrollW: r.scrollW, clientW: r.clientW, n: r.n })); r.first.forEach(l => console.log('  ', l));
    await ctx.close();
  }
  await browser.close();
})();
