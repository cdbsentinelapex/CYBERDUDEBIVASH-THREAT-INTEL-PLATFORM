(() => {
'use strict';
const $ = (id) => document.getElementById(id);
const el = (tag, props, ...kids) => { const n = Object.assign(document.createElement(tag), props || {}); n.append(...kids.filter((k) => k !== null && k !== undefined)); return n; };
const CVE = /^CVE-\d{4}-\d{4,}$/;
const DAY = 86400000;
const LEVELS = ['critical', 'high', 'medium', 'low'];
const state = { items: [], filter: 'all', all: false, sort: 'new', terms: [], made: null, loaded: 0, yearly: false };

/* Everything from the API is written as text, never as markup. */
const text = (v, max) => { const s = typeof v === 'string' ? v.replace(/\s+/g, ' ').trim() : ''; return s.length > max ? s.slice(0, max - 1).trimEnd() + '\u2026' : s; };
const num = (v) => (v === null || v === undefined || v === '' || !Number.isFinite(Number(v)) ? null : Number(v));
const httpsUrl = (v) => { try { const u = new URL(v); return u.protocol === 'https:' ? u.href : null; } catch (e) { return null; } };
const day = (v) => { const t = Date.parse(v || ''); return Number.isNaN(t) ? null : new Date(t); };
const showDay = (d) => d.toLocaleDateString('en-GB', { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' });
const plural = (n, w) => n + ' ' + w + (n === 1 ? '' : 's');
const ago = (d) => { const m = Math.max(0, Math.round((Date.now() - d) / 60000)); return m < 1 ? 'just now' : m < 60 ? m + ' min ago' : m < 1440 ? plural(Math.round(m / 60), 'hour') + ' ago' : plural(Math.round(m / 1440), 'day') + ' ago'; };

async function getJson(path) {
  const ctl = new AbortController();
  const timer = setTimeout(() => ctl.abort(), 12000);
  try {
    const res = await fetch(path, { signal: ctl.signal, credentials: 'omit', headers: { Accept: 'application/json' } });
    let body = null;
    try { body = await res.json(); } catch (e) { /* not JSON */ }
    return { status: res.status, body };
  } catch (e) { return { status: 0, body: null }; } finally { clearTimeout(timer); }
}

/* Keep one tab from spending the visitor's community quota on reloads. */
async function cached(path, ttl) {
  const key = 'apex12:' + path;
  try { const c = JSON.parse(sessionStorage.getItem(key)); if (c && c.at <= Date.now() && Date.now() - c.at < ttl) return { status: 200, body: c.body }; } catch (e) { /* no storage */ }
  const r = await getJson(path);
  if (r.status === 200 && r.body) { try { sessionStorage.setItem(key, JSON.stringify({ at: Date.now(), body: r.body })); } catch (e) { /* no storage */ } }
  return r;
}

const why = (status) => status === 429 ? 'Your network has reached the community request limit. Try again in a minute.'
  : status === 503 ? 'The latest set is outside the freshness window, so it is withheld instead of being shown as current.'
  : 'The live feed did not answer. Check your connection and try again.';

/* status panel */
function setLive(on, label) { $('live').dataset.state = on ? 'on' : 'off'; $('live').textContent = label; }
function renderStats(r) {
  const s = r.body && r.body.intel;
  const dist = s && s.severity_distribution;
  const total = s ? num(s.total_advisories) : null;
  if (r.status !== 200 || !dist || total === null) { setLive(false, r.status === 503 ? 'Paused' : 'Unavailable'); $('status-note').textContent = why(r.status); $('status-note').hidden = false; return; }
  $('total').textContent = total.toLocaleString('en-US');
  const counts = LEVELS.map((k) => num(dist[k]) || 0);
  const sum = counts.reduce((a, b) => a + b, 0);
  $('sevbar').replaceChildren(...LEVELS.map((k, i) => { const b = el('i', { className: k, title: counts[i] + ' ' + k }); b.style.flex = String(sum ? counts[i] : 1); b.hidden = sum > 0 && counts[i] === 0; return b; }));
  $('sevbar').setAttribute('aria-label', 'Advisories by severity: ' + LEVELS.map((k, i) => counts[i] + ' ' + k).join(', '));
  LEVELS.forEach((k, i) => { $('n-' + k).textContent = counts[i].toLocaleString('en-US'); });
  const made = day(s.publication_generated_at);
  state.made = made;
  setLive(true, made ? 'Updated ' + ago(made) : 'Live');
  if (num(s.feed_count) !== null) $('f-sources').textContent = String(num(s.feed_count));
  const newest = day(s.last_sync);
  if (newest) $('f-newest').textContent = showDay(newest);
  const label = text(s.global_threat_label, 20).toLowerCase();
  if (label && num(s.global_threat_level) !== null) $('f-level').textContent = label[0].toUpperCase() + label.slice(1) + ', ' + num(s.global_threat_level) + '/10';
  $('more-count').textContent = 'The current set holds ' + total.toLocaleString('en-US') + ' advisories; this board shows ' + state.items.length + '.';
}

/* board */
function normalise(x) {
  const raw = text(x.title, 220);
  const cut = raw.indexOf(' -- ');
  let name = cut > 0 ? raw.slice(0, cut) : raw;
  let what = cut > 0 ? raw.slice(cut + 4) : text(x.kev_product, 90).replace(/^(\S+) \1 /, '$1 ');
  const cve = text(x.cve || x.cve_id, 24).toUpperCase();
  const half = name.length / 2;                                  /* "ServiceNow ServiceNow AI Platform" */
  const first = name.split(' ')[0];
  if (cut > 0 && name.startsWith(first + ' ' + first + ' ') && half > first.length) name = name.slice(first.length + 1);
  if (cut > 0 && what.startsWith(name + ' ')) what = what.slice(name.length + 1);
  const sev = text(x.severity, 12).toLowerCase();
  return { name, what, product: text(x.kev_product, 90), cve: CVE.test(cve) ? cve : '', sev: LEVELS.includes(sev) ? sev : '', cvss: num(x.cvss_score), epss: num(x.epss_pct), kev: x.kev === true,
    ransom: text(x.ransomware_use, 12).toLowerCase() === 'known', added: day(x.date_added || x.published_at), listed: Boolean(x.date_added), due: day(x.due_date), url: httpsUrl(x.source_url), about: text(x.summary || String(x.description || '').replace(/\s*\[Full analysis[^\]]*\]\s*$/, ''), 420), todo: text(x.required_action, 700), cwes: (Array.isArray(x.cwes) ? x.cwes : []).map((c) => text(c, 12)).filter((c) => /^CWE-\d+$/.test(c)).slice(0, 4), source: text(x.source_name || x.source, 40) };
}
const daysTo = (d) => { const n = new Date(); return Math.round((d - Date.UTC(n.getUTCFullYear(), n.getUTCMonth(), n.getUTCDate())) / DAY); };
const RANK = (i) => (i.sev ? LEVELS.indexOf(i.sev) : 9);
const SORTS = { new: (a, b) => (b.added || 0) - (a.added || 0), due: (a, b) => (a.due || Infinity) - (b.due || Infinity), sev: (a, b) => RANK(a) - RANK(b) || (b.added || 0) - (a.added || 0) };
const mine = (i) => !state.terms.length || state.terms.some((t) => (i.name + ' ' + i.what + ' ' + i.cve + ' ' + i.product).toLowerCase().includes(t));
const visible = () => state.items.filter((i) => FILTERS[state.filter](i) && mine(i)).sort(SORTS[state.sort]);
const FILTERS = { all: () => true, critical: (i) => i.sev === 'critical', due: (i) => i.due !== null && daysTo(i.due) <= 7 };

function dueCell(i) {
  const box = el('div');
  if (!i.due) { box.append('Not given'); return box; }
  const n = daysTo(i.due);
  box.append(showDay(i.due), el('small', { className: n < 0 ? 'past' : n <= 3 ? 'soon' : '', textContent: n < 0 ? plural(-n, 'day') + ' overdue' : n === 0 ? 'Due today' : 'In ' + plural(n, 'day') }));
  return box;
}
function row(i) {
  const td = (label, cls, ...kids) => { const c = el('td', { className: cls || '' }, ...kids); if (label) c.dataset.l = label; return c; };
  const head = el('td', {}, el('strong', { textContent: i.name }), i.what ? el('span', { className: 'what', textContent: i.what }) : null, i.cve ? el('span', { className: 'cve', textContent: i.cve }) : null);
  if (i.about || i.todo) {
    head.append(el('details', { className: 'info' }, el('summary', { textContent: 'What it is and what to do' }), i.about ? el('p', { textContent: i.about }) : null,
      i.todo ? el('p', {}, el('b', { textContent: 'CISA\u2019s action: ' }), i.todo) : null, i.cwes.length ? el('p', { textContent: 'Weakness: ' + i.cwes.join(', ') }) : null));
  }
  const sig = el('ul', { className: 'sig' });
  const add = (t, hot) => sig.append(el('li', { className: hot ? 'hot' : '', textContent: t }));
  if (i.ransom) add('Used in ransomware', true);
  if (i.kev) add('CISA KEV');
  if (i.cvss !== null) add('CVSS ' + i.cvss.toFixed(1));
  if (i.epss !== null) add('EPSS ' + i.epss.toFixed(1) + '%');
  const act = el('div', { className: 'act' });
  if (i.cve) { const b = el('button', { type: 'button', className: 'linkbtn', textContent: 'Check CVE' }); b.setAttribute('aria-label', 'Check ' + i.cve); b.addEventListener('click', () => { $('cve').value = i.cve; lookup(i.cve, true); }); act.append(b); }
  if (i.url) { const a = el('a', { href: i.url, target: '_blank', rel: 'noopener noreferrer nofollow', textContent: 'Source' }); a.setAttribute('aria-label', 'Source: ' + (i.source || 'original') + ', opens in a new tab'); act.append(a); }
  const added = el('div', {}, i.added ? showDay(i.added) : 'Unknown', el('small', { textContent: i.listed ? 'Added to KEV' : 'Reported' }));
  return el('tr', { id: 'row-' + (i.cve || 'x' + state.items.indexOf(i)) }, head, td('Severity', '', i.sev ? el('span', { className: 'sev ' + i.sev, textContent: i.sev[0].toUpperCase() + i.sev.slice(1) }) : 'Not rated'), td('Date', 'when', added), td('CISA fix by', 'when', dueCell(i)), td('', '', sig), td('', '', act));
}
function draw() {
  const shown = visible();
  for (const b of $('seg').children) b.querySelector('span').textContent = ' ' + state.items.filter((i) => FILTERS[b.dataset.f](i) && mine(i)).length;
  $('rows').replaceChildren(...shown.map(row));
  $('board-count').textContent = plural(shown.length, 'vulnerability').replace('vulnerabilitys', 'vulnerabilities') + ' in this view';
  $('board-none').hidden = shown.length > 0;
  $('board-none').textContent = state.terms.length ? 'None of the products you listed is on the board now. The board holds only the top ten, so this does not mean they have no exploited vulnerabilities.' : 'Nothing on the board matches this filter.';
  $('csv').disabled = shown.length === 0;
  $('rows').classList.toggle('short', !state.all);
  $('all').hidden = state.all || shown.length <= 5;
  $('all').textContent = 'Show all ' + shown.length;
}
function renderBoard(r) {
  const list = r.body && Array.isArray(r.body.items) ? r.body.items : null;
  if (r.status !== 200 || !list || !list.length) { $('board-wrap').hidden = true; $('bar').hidden = true; $('seg').hidden = true; lanes([], why(r.status === 200 ? 503 : r.status)); $('board-err').hidden = false; $('board-why').textContent = why(r.status === 200 ? 503 : r.status); return; }
  state.items = list.slice(0, 25).map(normalise).filter((i) => i.name).sort(SORTS.new);
  $('board-err').hidden = true; $('board-wrap').hidden = false; $('bar').hidden = false; $('seg').hidden = false;
  draw(); lanes(state.items); sample(state.items[0]);
}
$('all').addEventListener('click', () => { state.all = true; draw(); const f = $('rows').querySelector('tr:nth-child(6) button, tr:nth-child(6) a'); if (f) f.focus(); });
$('seg').addEventListener('click', (e) => { const b = e.target.closest('button'); if (!b) return; state.filter = b.dataset.f; for (const o of $('seg').children) o.setAttribute('aria-pressed', String(o === b)); draw(); });

$('mine').addEventListener('input', () => { state.terms = $('mine').value.toLowerCase().split(',').map((t) => t.trim()).filter((t) => t.length > 1).slice(0, 20); draw(); });
$('sort').addEventListener('change', () => { state.sort = $('sort').value; draw(); });
async function copyText(button, value) {
  const label = button.dataset.label || (button.dataset.label = button.textContent);
  let ok = false;
  try { await navigator.clipboard.writeText(value); ok = true; } catch (e) { /* blocked */ }
  button.textContent = ok ? 'Copied' : 'Copy blocked';
  setTimeout(() => { button.textContent = label; }, 2000);
}
/* The list travels behind the # sign, which browsers do not send to the server. */
$('link').addEventListener('click', () => copyText($('link'), location.origin + '/' + (state.terms.length ? '#mine=' + encodeURIComponent(state.terms.join(',')) : '#board')));
$('csv').addEventListener('click', () => {
  const cell = (v) => { const s = String(v === null || v === undefined ? '' : v); return '"' + (/^[=+\-@\t\r]/.test(s) ? "'" + s : s).replace(/"/g, '""') + '"'; };
  const iso = (d) => (d ? d.toISOString().slice(0, 10) : '');
  const lines = [['CVE', 'Name', 'Details', 'Severity', 'CVSS', 'EPSS %', 'In CISA KEV', 'Used in ransomware', 'Date', 'CISA fix by', 'Source'],
    ...visible().map((i) => [i.cve, i.name, i.what, i.sev, i.cvss, i.epss, i.kev ? 'yes' : 'no', i.ransom ? 'yes' : 'not known', iso(i.added), iso(i.due), i.url])];
  const url = URL.createObjectURL(new Blob(['\ufeff' + lines.map((l) => l.map(cell).join(',')).join('\r\n')], { type: 'text/csv' }));
  const a = el('a', { href: url, download: 'sentinel-apex-board-' + iso(new Date()) + '.csv' });
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

/* fix-by lanes: one bar from the KEV date to the CISA date, and on to today when that date has passed */
function lanes(items, problem) {
  const dated = items.filter((i) => i.due && i.listed && i.added && i.due >= i.added).sort((a, b) => a.due - b.due);
  const over = dated.filter((i) => daysTo(i.due) < 0).length;
  const none = dated.length === 0;
  for (const id of ['lanes', 'axis', 'lane-key']) $(id).hidden = none;
  if (none) { $('finding').textContent = problem || 'No entry on the board has a CISA date right now.'; return; }
  const first = dated.find((i) => daysTo(i.due) >= 0);
  $('finding').textContent = over ? over + ' of ' + items.length + ' on the board ' + (over === 1 ? 'is' : 'are') + ' past CISA\u2019s fix-by date' : 'Next CISA fix-by date: ' + showDay(first.due);
  const today = Date.now() - (Date.now() % DAY);
  const show = dated.slice(0, 7);
  const from = Math.max(Math.min(...show.map((i) => +i.added)), today - 30 * DAY);
  const to = Math.max(today, ...show.map((i) => +i.due));
  const at = (t) => Math.min(100, Math.max(0, (t - from) / Math.max(DAY, to - from) * 100));
  const now = at(today);
  $('lanes').style.setProperty('--now', now + '%');
  $('lanes').replaceChildren(...show.map((i) => {
    const n = daysTo(i.due), a = at(+i.added), d = at(+i.due);
    const win = el('i', { className: 'win' }), late = el('i', { className: 'late' });
    win.style.left = a + '%'; win.style.width = Math.max(1.5, d - a) + '%';
    late.style.left = d + '%'; late.style.width = Math.max(0, now - d) + '%'; late.hidden = n >= 0;
    const go = el('a', { href: '#row-' + i.cve, textContent: i.name });
    go.addEventListener('click', () => { state.all = true; state.filter = 'all'; state.terms = []; $('mine').value = ''; for (const o of $('seg').children) o.setAttribute('aria-pressed', String(o.dataset.f === 'all')); draw(); });
    return el('li', {}, el('span', { className: 'who' }, i.cve ? go : i.name, i.cve ? el('small', { textContent: i.cve }) : null),
      el('span', { className: 'track', ariaHidden: 'true' }, win, late),
      el('span', { className: n < 0 ? 'left past' : n <= 3 ? 'left soon' : 'left', textContent: n < 0 ? plural(-n, 'day') + ' over' : n === 0 ? 'Today' : plural(n, 'day') + ' left' }));
  }));
  $('axis-from').textContent = showDay(new Date(from));
  $('axis-now').textContent = to > today ? showDay(new Date(to)) : 'Today';
}
function sample(i) {
  const line = (k, v) => el('div', {}, el('dt', { textContent: k }), el('dd', { textContent: v }));
  $('sample').replaceChildren(line('Entry', i.name), ...(i.what ? [line('Problem', i.what)] : []), ...(i.sev ? [line('Severity', i.sev[0].toUpperCase() + i.sev.slice(1))] : []),
    line('Fix by', i.due ? showDay(i.due) : 'Not given'), line('Source', i.source || 'Linked on the board'));
}

/* CVE check */
let ticket = 0;
function say(title, ...body) { $('result').replaceChildren(el('h2', { textContent: title }), ...body); $('result').hidden = false; }
async function lookup(raw, scroll) {
  const id = String(raw || '').trim().toUpperCase().replace(/^CVE[\s_]*(?=\d)/, 'CVE-').replace(/^(?=\d{4}-\d{4,}$)/, 'CVE-');
  const mine = ++ticket;
  if (scroll) $('check').scrollIntoView({ block: 'center' });
  if (!CVE.test(id)) { say('That is not a CVE number', el('p', { textContent: 'Use the form CVE-2021-44228.' })); return; }
  $('cve').value = id;
  say('Checking ' + id, el('p', { textContent: 'Asking the vulnerability database.' }));
  const r = await getJson('/api/v1/cve/detail?id=' + encodeURIComponent(id));
  if (mine !== ticket) return;
  const nvd = el('a', { href: 'https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(id), target: '_blank', rel: 'noopener noreferrer', textContent: 'Open the NVD record' });
  const d = r.body;
  if (r.status !== 200 || !d || d.id !== id) {
    say(r.status === 404 ? 'No record returned for ' + id : 'The check did not complete',
      el('p', { textContent: r.status === 404 ? 'It may be reserved or very new, or the database may be busy. This does not mean the CVE is safe.' : r.status === 429 ? why(429) : 'The service did not answer. Try again shortly.' }), el('p', { className: 'links' }, nvd));
    return;
  }
  const hit = state.items.find((i) => i.cve === id);
  const sev = text(d.severity, 12).toLowerCase();
  const score = num(d.cvss_score);
  const pub = day(d.published);
  const line = el('p', {}, LEVELS.includes(sev) ? el('span', { className: 'sev ' + sev, textContent: sev[0].toUpperCase() + sev.slice(1) }) : 'Severity not rated', (score ? ', CVSS ' + score.toFixed(1) : '') + (pub ? ', published ' + showDay(pub) : ''));
  say(id, line, el('p', { textContent: text(d.description, 220) }),
    hit && hit.kev ? el('p', {}, el('strong', { textContent: 'Exploited in the wild. ' }), 'It is in CISA\u2019s catalogue' + (hit.due ? ' with a fix-by date of ' + showDay(hit.due) + '.' : '.')) : el('p', { textContent: 'It is not among the vulnerabilities on the board below. That alone does not rule out exploitation.' }),
    el('p', { className: 'links' }, nvd, el('a', { href: '/upgrade.html?plan=pro', textContent: 'Get full analysis with Pro' })));
}
$('cve-form').addEventListener('submit', (e) => { e.preventDefault(); lookup($('cve').value); });
$('example').addEventListener('click', () => lookup('CVE-2021-44228'));

/* copy */
$('langs').addEventListener('click', (e) => { const b = e.target.closest('button'); if (!b) return; for (const o of $('langs').children) { o.setAttribute('aria-pressed', String(o === b)); $(o.dataset.c).hidden = o !== b; } });
$('copy').addEventListener('click', () => copyText($('copy'), $($('langs').querySelector('[aria-pressed=true]').dataset.c).textContent));

/* plans */
const TIERS = JSON.parse($('finder').dataset.tiers);
const cards = [...$('plan-cards').children];
const money = (n) => '$' + n.toLocaleString('en-US');
function price() {
  cards.forEach((c, k) => {
    const t = TIERS[k];
    if (!t.m) return;
    c.querySelector('.price').replaceChildren(money(state.yearly ? t.y : t.m), el('small', { textContent: state.yearly ? ' /year' : ' /month' }));
    c.querySelector('.per').textContent = state.yearly ? 'instead of ' + money(12 * t.m) + ' billed monthly' : 'or ' + money(t.y) + ' billed yearly';
  });
  cards[1].querySelector('a').href = '/upgrade.html?plan=pro' + (state.yearly ? '-annual' : '');
  fit();
}
function fit() {
  const req = Number($('need-req').value), seats = Math.max(1, Number($('need-seats').value) || 1);
  const need = [...$('finder').querySelectorAll('[data-need]')].filter((c) => c.checked).map((c) => c.dataset.need);
  const k = TIERS.findIndex((t) => t.r >= req && t.s >= seats && need.every((x) => t.has.includes(x)));
  const go = $('answer-go'), t = TIERS[k];
  cards.forEach((c, n) => c.classList.toggle('fits', Boolean(state.asked) && n === k));
  if (!t) { $('answer').textContent = 'This is more than a standard plan holds. Tell us what you need.'; go.href = '/contact-enterprise.html'; go.textContent = 'Contact sales'; return; }
  const link = cards[k].querySelector('a');
  $('answer').replaceChildren(el('strong', { textContent: t.n }), t.m ? ' at ' + money(state.yearly ? t.y : t.m) + (state.yearly ? ' a year' : ' a month') : ' is enough, and it is free', ': ' + t.r.toLocaleString('en-US') + ' requests a day, ' + plural(t.s, 'seat') + '.');
  go.href = link.href; go.textContent = link.textContent;
}
$('cycle').addEventListener('click', (e) => { const b = e.target.closest('button'); if (!b) return; state.yearly = b.dataset.y === '1'; for (const o of $('cycle').children) o.setAttribute('aria-pressed', String(o === b)); price(); });
$('finder').addEventListener('input', () => { state.asked = true; fit(); });
$('finder').addEventListener('submit', (e) => e.preventDefault());
$('cycle').hidden = $('finder').hidden = false;
price();

/* where the reader is */
if ('IntersectionObserver' in window) {
  const links = [...document.querySelectorAll('.nav-desktop a[href^="#"]')];
  const spy = new IntersectionObserver((es) => { for (const e of es) { const a = links.find((l) => l.hash === '#' + e.target.id); if (a) { if (e.isIntersecting) a.setAttribute('aria-current', 'true'); else a.removeAttribute('aria-current'); } } }, { rootMargin: '-45% 0px -50% 0px' });
  for (const l of links) { const s = document.querySelector(l.hash); if (s) spy.observe(s); }
  const seen = new Set();
  const dock = new IntersectionObserver((es) => { for (const e of es) seen[e.isIntersecting ? 'add' : 'delete'](e.target); $('dock').hidden = seen.size > 0; });
  for (const s of document.querySelectorAll('.hero,#plans,.site-footer')) dock.observe(s);
}
document.addEventListener('keydown', (e) => { if (e.key === '/' && !e.ctrlKey && !e.metaKey && !e.altKey && !e.target.closest('input,select,textarea')) { e.preventDefault(); $('cve').focus(); } });
for (const a of document.querySelectorAll('.menu-panel a')) a.addEventListener('click', () => { a.closest('details').open = false; });

/* The time bucket stops a browser or edge copy up to four hours old from being shown as current. */
async function load() {
  const bucket = Math.floor(Date.now() / 300000);
  const [board, stats] = await Promise.all([cached('/api/v1/intel/top10.json', 300000), cached('/api/platform/stats?t=' + bucket, 300000)]);
  state.loaded = Date.now();
  renderBoard(board); renderStats(stats);
}
/* No polling: it would use up the visitor's daily requests. A tab that was away for half an hour reads again. */
document.addEventListener('visibilitychange', () => { if (!document.hidden && Date.now() - state.loaded > 1800000) load(); });
setInterval(() => { if (state.made && $('live').dataset.state === 'on') $('live').textContent = 'Updated ' + ago(state.made); }, 60000);
$('retry').addEventListener('click', load);
$('cve-form').hidden = false;
const kept = /^#mine=(.+)$/.exec(location.hash);
if (kept) { try { $('mine').value = decodeURIComponent(kept[1]).slice(0, 200); $('mine').dispatchEvent(new Event('input')); } catch (e) { /* damaged link */ } }
load().then(() => { const q = new URLSearchParams(location.search).get('cve'); if (q) lookup(q); if (kept) $('board').scrollIntoView(); });
})();
