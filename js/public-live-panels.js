/* Live panels on the public topic pages (kev, threats, vulnerabilities, ransomware, threat-actors, cves).
 * They read only the two endpoints that are open to everyone: the public top ten and the platform counts.
 * The full feeds need a paid key, so a public page must not call them.
 *
 *   [data-live="name"]        text of one number, see counts()
 *   [data-live-list="name"]   rows of the public top ten, see LISTS
 *   [data-live-status]        when the data was published, or why there is none
 */
(function (root) {
  'use strict';
  var REFRESH_MS = 300000;
  var LISTS = {
    all: function () { return true; },
    kev: function (i) { return i.kev === true; },
    ransomware: function (i) { return i.ransomware_use === 'Known'; },
    actor: function (i) { return !!i.actor_display_name; }
  };
  var EMPTY = {
    all: 'The public list is empty right now.',
    kev: 'No entry of the public list is in the CISA KEV catalog right now.',
    ransomware: 'CISA reports no known ransomware use for the current public list.',
    actor: 'No source of the current public list names a threat actor. We do not guess one.'
  };

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; });
  }
  function cve(i) {
    var id = String(i.cve || i.cve_id || (i.cve_ids || [])[0] || '').toUpperCase();
    return /^CVE-\d{4}-\d{4,}$/.test(id) ? id : '';
  }
  function day(v) { return /^\d{4}-\d\d-\d\d/.test(v || '') ? String(v).slice(0, 10) : ''; }
  function due(i) { return day(i.due_date || i.kev_due); }
  function ago(iso, now) {
    var min = Math.floor((now - Date.parse(iso)) / 60000);
    if (!isFinite(min) || min < 0) return '';
    return min < 1 ? 'just now' : min < 60 ? min + ' min ago' : min < 2880 ? Math.floor(min / 60) + ' h ago' : Math.floor(min / 1440) + ' days ago';
  }

  /* A number that the data does not hold stays undefined and is shown as a dash, never as 0. */
  function counts(items, intel, now) {
    var today = new Date(now).toISOString().slice(0, 10), sev = (intel && intel.severity_distribution) || {};
    var n = function (test) { return items ? items.filter(test).length : undefined; };
    return {
      advisories: intel ? intel.total_advisories : undefined, critical: sev.critical, high: sev.high, medium: sev.medium,
      sources: intel ? intel.active_feeds : undefined, listed: items ? items.length : undefined,
      kev: n(LISTS.kev), ransomware: n(LISTS.ransomware), actor: n(LISTS.actor),
      overdue: n(function (i) { return due(i) && due(i) < today; })
    };
  }
  function row(i) {
    var id = cve(i), cvss = typeof i.cvss_score === 'number' ? 'CVSS ' + i.cvss_score.toFixed(1) : '';
    var meta = [i.severity, cvss, day(i.date_added || i.kev_date) && 'added to KEV ' + day(i.date_added || i.kev_date), due(i) && 'CISA fix by ' + due(i), i.source_name || i.source];
    return '<div class="cdb-live-adv"><div class="t">' + esc(i.title || id || 'Advisory') + '</div><div class="m">' +
      (id ? '<a href="/?cve=' + id + '">' + id + '</a> &middot; ' : '') + meta.filter(Boolean).map(esc).join(' &middot; ') + '</div></div>';
  }
  function list(name, items) {
    var rows = items.filter(LISTS[name]);
    return rows.length ? rows.map(row).join('') : '<div class="cdb-live-empty">' + EMPTY[name] + '</div>';
  }

  if (typeof module === 'object' && module.exports) { module.exports = { counts: counts, list: list, ago: ago }; return; }

  var doc = root.document, last = null;
  function each(sel, fn) { Array.prototype.forEach.call(doc.querySelectorAll(sel), fn); }
  function get(path) {
    var ctl = new AbortController(), timer = setTimeout(function () { ctl.abort(); }, 12000);
    return fetch(path, { signal: ctl.signal, credentials: 'omit', headers: { Accept: 'application/json' } })
      .then(function (r) { if (!r.ok) throw new Error(String(r.status)); return r.json(); })
      .then(function (d) { clearTimeout(timer); return d; }, function () { clearTimeout(timer); return null; });
  }
  function load() {
    var bucket = Math.floor(Date.now() / REFRESH_MS);  // stops an old edge copy from being shown as current
    return Promise.all([get('/api/v1/intel/top10.json'), get('/api/platform/stats?t=' + bucket)]).then(function (r) {
      var items = r[0] && Array.isArray(r[0].items) ? r[0].items : null, intel = r[1] && r[1].intel, now = Date.now();
      if (!items && last) return;  // keep what the visitor already sees
      var values = counts(items, intel, now), at = items && ago(r[0].generated_at, now);
      if (items) last = now;
      each('[data-live]', function (el) { var v = values[el.getAttribute('data-live')]; el.textContent = typeof v === 'number' ? v.toLocaleString('en-US') : '\u2013'; });
      each('[data-live-list]', function (el) {
        el.innerHTML = items ? list(el.getAttribute('data-live-list'), items)
          : '<div class="cdb-live-empty">The list did not load. <button type="button" data-live-retry>Try again</button></div>';
      });
      each('[data-live-status]', function (el) { el.textContent = items ? (at ? 'Published ' + at : 'Current public list') : 'Not loaded'; });
      each('[data-live-retry]', function (el) { el.onclick = load; });
    });
  }
  load();
  setInterval(function () { if (!doc.hidden) load(); }, REFRESH_MS);
})(this);
