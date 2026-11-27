// Bounty Radar admin console. Vanilla ES2020 module, no build step, no external JS.
//
// SECURITY: every string coming from the API (hostnames, program names, scope rules,
// webhook errors, ...) is untrusted. The DOM is built exclusively with createElement /
// createElementNS + textContent (helpers h() and s() below). innerHTML, outerHTML and
// insertAdjacentHTML are never used. href values go through safeHref() (http/https or
// our own "#/" and "/api/v1/" paths only).

const API = '/api/v1/admin';
const PUBLIC_API = '/api/v1';
const TOKEN_KEY = 'br_admin_token';
const LIVE_CAP = 300;
const HIT_CACHE_CAP = 2000;
const STALE_MS = 15000;
const PLATFORMS = ['hackerone', 'bugcrowd', 'intigriti', 'yeswehack'];
const PLATFORM_LABEL = { hackerone: 'HackerOne', bugcrowd: 'Bugcrowd', intigriti: 'Intigriti', yeswehack: 'YesWeHack' };
const HEALTH_LABEL = { kafka: 'Kafka', redis: 'Redis', mongo: 'MongoDB', certstream: 'certstream' };
const LAG_GROUPS = [['matcher', 'ct.certs'], ['verify', 'hits.candidates'], ['store', 'hits'], ['notify', 'hits'], ['live', 'hits']];

const rootStyle = getComputedStyle(document.documentElement);
const cssVar = (name, fallback) => (rootStyle.getPropertyValue(name) || '').trim() || fallback;
// Categorical slots (dataviz reference palette, dark steps; validated against #1B2336, also pass on the #111111 card surface).
const COLOR = {
  s1: cssVar('--series-1', '#3987e5'),
  s2: cssVar('--series-2', '#d95926'),
  s3: cssVar('--series-3', '#199e70'),
  s4: cssVar('--series-4', '#c98500'),
  other: cssVar('--series-other', '#64748B'),
  deemph: cssVar('--chart-deemph', '#64748B'),
  accent: cssVar('--color-accent', '#22C55E'),
  surface: cssVar('--chart-surface', '#111111'),
};
const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)');
const PLATFORM_COLOR = { hackerone: COLOR.s1, bugcrowd: COLOR.s2, intigriti: COLOR.s3, yeswehack: COLOR.s4, other: COLOR.other };

// ---------------------------------------------------------------- DOM helpers

const $ = (sel, root = document) => root.querySelector(sel);
const SVGNS = 'http://www.w3.org/2000/svg';
let uidCounter = 0;
const uid = (p = 'id') => `${p}-${++uidCounter}`;

function appendKids(el, kids) {
  for (const c of kids.flat(Infinity)) {
    if (c === null || c === undefined || c === false || c === '') continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

function safeHref(v) {
  if (typeof v !== 'string') return null;
  if (v.startsWith('#/') || v.startsWith(PUBLIC_API + '/')) return v;
  try {
    const u = new URL(v);
    return (u.protocol === 'http:' || u.protocol === 'https:') ? u.href : null;
  } catch { return null; }
}

/** h('tag', {class, text, style:{...}, dataset:{...}, onclick: fn, href, ...attrs}, ...children) */
function h(tag, attrs, ...kids) {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = String(v);
      else if (k === 'style') Object.assign(el.style, v);
      else if (k === 'dataset') Object.assign(el.dataset, v);
      else if (k.startsWith('on')) { if (typeof v === 'function') el.addEventListener(k.slice(2), v); }
      else if (k === 'href') { const u = safeHref(v); if (u) el.setAttribute('href', u); }
      else if (k === 'value' && (tag === 'input' || tag === 'select' || tag === 'textarea')) el.value = String(v);
      else if (v === true) el.setAttribute(k, '');
      else el.setAttribute(k, String(v));
    }
  }
  return appendKids(el, kids);
}

function s(tag, attrs, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === 'text') el.textContent = String(v);
      else if (k.startsWith('on')) { if (typeof v === 'function') el.addEventListener(k.slice(2), v); }
      else el.setAttribute(k, String(v));
    }
  }
  return appendKids(el, kids);
}

function icon(name, cls = 'icon') {
  const svg = s('svg', { class: cls, 'aria-hidden': 'true', focusable: 'false' });
  svg.append(s('use', { href: `#i-${name}` }));
  return svg;
}

function extLink(url, label, cls = '') {
  const u = safeHref(url);
  if (!u || !/^https?:/i.test(u)) return h('span', { class: cls }, label || url || '');
  return h('a', { href: u, target: '_blank', rel: 'noopener noreferrer', class: cls }, label || u, ' ', icon('external', 'icon'));
}

function debounce(fn, ms) {
  let t = null;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

// ---------------------------------------------------------------- formatting

const nf = new Intl.NumberFormat('en-US');
const nf1 = new Intl.NumberFormat('en-US', { maximumFractionDigits: 1 });
const nfCompact = new Intl.NumberFormat('en-US', { notation: 'compact', maximumFractionDigits: 1 });
const isNum = (v) => v !== null && v !== undefined && v !== '' && !Number.isNaN(Number(v));
const fmt = (v) => (isNum(v) ? nf.format(Number(v)) : '—');
const fmtC = (v) => (isNum(v) ? (Math.abs(Number(v)) >= 10000 ? nfCompact.format(Number(v)) : nf.format(Number(v))) : '—');
const fmtMs = (v) => (isNum(v) ? `${nf.format(Math.round(Number(v)))} ms` : '—');
const fmtTick = (v) => (Math.abs(v) >= 10000 ? nfCompact.format(v) : nf1.format(v));

function fmtBytes(b) {
  if (!isNum(b)) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let n = Number(b); let i = 0;
  while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  return `${i === 0 ? n.toFixed(0) : n.toFixed(n < 10 ? 2 : 1)} ${units[i]}`;
}

function fmtDuration(ms) {
  if (!isNum(ms)) return '—';
  ms = Number(ms);
  if (ms < 0) return 'infinite';
  const sec = ms / 1000;
  if (sec < 60) return `${nf1.format(sec)} s`;
  const min = sec / 60;
  if (min < 60) return `${nf1.format(min)} min`;
  const hr = min / 60;
  if (hr < 48) return `${nf1.format(hr)} h`;
  return `${nf1.format(hr / 24)} d`;
}

function parseTs(v) {
  if (v === null || v === undefined || v === '') return null;
  if (v instanceof Date) return Number.isNaN(v.getTime()) ? null : v;
  if (typeof v === 'number') return new Date(v < 1e12 ? v * 1000 : v);
  if (typeof v === 'string') {
    let str = v.trim();
    if (/^\d+(\.\d+)?$/.test(str)) return parseTs(Number(str));
    str = str.replace(' ', 'T').replace(/(\.\d{3})\d+/, '$1');
    if (/T/.test(str) && !/(Z|[+-]\d\d:?\d\d)$/i.test(str)) str += 'Z';
    const d = new Date(str);
    return Number.isNaN(d.getTime()) ? null : d;
  }
  return null;
}

const fmtAbs = (d) => d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' });

function relTime(d, now = Date.now()) {
  const diff = Math.round((now - d.getTime()) / 1000);
  const a = Math.abs(diff);
  const suffix = diff >= 0 ? ' ago' : ' from now';
  if (a < 5) return 'just now';
  if (a < 60) return `${a}s${suffix}`;
  if (a < 3600) return `${Math.floor(a / 60)}m${suffix}`;
  if (a < 86400) return `${Math.floor(a / 3600)}h${suffix}`;
  return `${Math.floor(a / 86400)}d${suffix}`;
}

function timeEl(v) {
  const d = parseTs(v);
  if (!d) return h('span', { class: 'muted' }, '—');
  return h('time', { datetime: d.toISOString(), title: fmtAbs(d), dataset: { rel: String(d.getTime()) }, class: 'nowrap' }, relTime(d));
}

function updateRelTimes() {
  const now = Date.now();
  for (const el of document.querySelectorAll('time[data-rel]')) {
    el.textContent = relTime(new Date(Number(el.dataset.rel)), now);
  }
}

const minuteLabel = (d) => d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hour12: false });
const pad2 = (n) => String(n).padStart(2, '0');
const utcMinuteKey = (d) => `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())}T${pad2(d.getUTCHours())}:${pad2(d.getUTCMinutes())}Z`;
const utcDayKey = (d) => `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())}`;

function niceMax(v) {
  if (!(v > 0)) return 2;
  const exp = Math.pow(10, Math.floor(Math.log10(v)));
  const f = v / exp;
  const steps = [1, 2, 4, 5, 6, 8, 10];
  return steps.find((x) => f <= x) * exp;
}

const platformLabel = (p) => PLATFORM_LABEL[p] || (p ? String(p) : '—');
const enc = encodeURIComponent;

// ---------------------------------------------------------------- small components

function scoreBadge(score) {
  const n = Number(score);
  if (!isNum(score)) return h('span', { class: 'muted' }, '—');
  const cls = n >= 70 ? 'hi' : n >= 40 ? 'mid' : 'lo';
  const word = n >= 70 ? 'high' : n >= 40 ? 'medium' : 'low';
  return h('span', { class: `score score--${cls}`, title: `Interest score ${n} (${word})`, 'aria-label': `score ${n}, ${word}` }, String(n));
}

function noveltyBadge(n) {
  if (n === 'new') return badge('new', 'good', 'check', 'No earlier certificate in CT: a brand-new hostname');
  if (n === 'unverified') return badge('unverified', 'warn', 'alert', 'History sources were unavailable; delivered without the novelty check');
  return badge('unchecked', '', null, 'Stored before the novelty check existed (most of these are renewals)');
}

function platformTag(p) {
  return h('span', { class: 'plat' }, h('span', { class: 'plat-swatch', dataset: { p: PLATFORMS.includes(p) ? p : 'other' } }), platformLabel(p));
}

function badge(text, kind = '', ic = null, title = null) {
  return h('span', { class: `badge${kind ? ' badge--' + kind : ''}`, title }, ic && icon(ic), text);
}

function kindBadge(kind) {
  const k = ['exact', 'suffix', 'glob'].includes(kind) ? kind : '';
  return h('span', { class: `badge badge--mono${k ? ' badge--kind-' + k : ''}` }, kind || 'rule');
}

function ruleView(rule) {
  if (rule === null || rule === undefined) return h('span', { class: 'muted' }, '—');
  if (typeof rule !== 'object') return h('span', { class: 'rule-raw' }, String(rule));
  const raw = rule.raw || rule.pattern || '';
  return h('span', { class: 'plat' }, rule.kind && kindBadge(rule.kind), h('span', { class: 'rule-raw' }, String(raw)),
    rule.exclude ? badge('out of scope', 'bad') : null);
}

function statusCodeBadge(code) {
  if (!isNum(code)) return badge('no response', 'bad', 'x-circle');
  const c = Number(code);
  if (c >= 200 && c < 300) return badge(String(c), 'good', 'check');
  if (c >= 400 && c < 500 && c !== 429) return badge(String(c), 'warn', 'alert');
  return badge(String(c), 'bad', 'x-circle');
}

function changeTag(change) {
  if (change === 'added') return h('span', { class: 'change change--added' }, icon('plus'), 'Added');
  if (change === 'removed') return h('span', { class: 'change change--removed' }, icon('minus'), 'Removed');
  return h('span', { class: 'change' }, String(change || '—'));
}

const errMsg = (e) => {
  if (!e) return 'Unknown error';
  if (e.status) return `${e.message} (HTTP ${e.status}${e.code ? ', ' + e.code : ''})`;
  return e.message || String(e);
};

function errorState(err, retry) {
  return h('div', { class: 'state state--error', role: 'alert' },
    icon('x-circle'),
    h('div', { class: 'state-title' }, 'Could not load data'),
    h('div', { class: 'state-msg' }, errMsg(err)),
    retry && h('button', { type: 'button', class: 'btn btn-secondary btn-sm', onclick: retry }, icon('refresh'), 'Retry'));
}

function emptyState(title, hint) {
  return h('div', { class: 'state' }, icon('inbox'), h('div', { class: 'state-title' }, title), hint && h('div', null, hint));
}

function skeletonLines(n = 5) {
  const wrap = h('div', { 'aria-hidden': 'true' });
  for (let i = 0; i < n; i++) wrap.append(h('div', { class: 'skel skel-line', style: { width: `${60 + ((i * 37) % 40)}%` } }));
  return wrap;
}

function skeletonBlock(height) {
  return h('div', { class: 'skel skel-block', style: { minHeight: `${height}px` }, 'aria-hidden': 'true' });
}

function loading(el, node) {
  el.setAttribute('aria-busy', 'true');
  el.replaceChildren(node);
}

function card({ title, ic, sub, actions, cls = '', minHeight }) {
  const body = h('div', { class: 'card-body', style: minHeight ? { minHeight: `${minHeight}px` } : null });
  const subEl = h('span', { class: 'card-sub' }, sub || '');
  const head = h('div', { class: 'card-head' },
    h('h2', { class: 'card-title' }, ic && icon(ic), title), subEl,
    actions && h('div', { class: 'card-actions' }, actions));
  const el = h('section', { class: `card glass ${cls}` }, head, body);
  return { el, body, head, subEl };
}

function kv(pairs) {
  const dl = h('dl', { class: 'kv' });
  for (const [k, v] of pairs) {
    if (v === undefined) continue;
    dl.append(h('dt', null, k), h('dd', null, v === null ? h('span', { class: 'muted' }, '—') : v));
  }
  return dl;
}

function stat(label, value, title) {
  return h('div', { class: 'stat', title }, h('span', { class: 'stat-label' }, label), h('span', { class: 'stat-value' }, value));
}

/** cols: [{label, num, cls, cell(row) -> Node|string, header?: Node}] */
function table(cols, rows, { rowClick, caption, compact, rowClass } = {}) {
  const thead = h('thead', null, h('tr', null, cols.map((c) => h('th', { scope: 'col', class: c.num ? 'num' : (c.thCls || null) }, c.header || c.label))));
  const tbody = h('tbody');
  for (const r of rows) tbody.append(tableRow(cols, r, { rowClick, rowClass }));
  return h('div', { class: 'table-wrap' },
    h('table', { class: `table${compact ? ' table--compact' : ''}` }, caption && h('caption', { class: 'visually-hidden' }, caption), thead, tbody));
}

function tableRow(cols, r, { rowClick, rowClass } = {}) {
  const tr = h('tr', { class: [rowClick ? 'clickable' : '', rowClass ? rowClass(r) : ''].join(' ').trim() || null });
  for (const c of cols) tr.append(h('td', { class: [c.num ? 'num' : '', c.cls || ''].join(' ').trim() || null }, c.cell(r)));
  if (rowClick) {
    tr.addEventListener('click', (ev) => {
      if (ev.target.closest('a,button,input,select,label,summary')) return;
      if (window.getSelection && String(window.getSelection()).length) return;
      rowClick(r, ev);
    });
  }
  return tr;
}

// ---------------------------------------------------------------- filter controls

function fieldWrap(label, control, id) {
  return h('div', { class: 'field' }, h('label', { class: 'field-label', for: id }, label), control);
}

function fSearch(label, value, onChange, placeholder = 'Search…') {
  const id = uid('f');
  const input = h('input', { id, class: 'input', type: 'search', value, placeholder, autocomplete: 'off', spellcheck: 'false' });
  input.addEventListener('input', debounce(() => onChange(input.value.trim()), 350));
  return h('div', { class: 'field' }, h('label', { class: 'field-label', for: id }, label), h('div', { class: 'search-wrap' }, icon('search'), input));
}

function fText(label, value, onChange, placeholder = '') {
  const id = uid('f');
  const input = h('input', { id, class: 'input', type: 'text', value, placeholder, autocomplete: 'off', spellcheck: 'false' });
  input.addEventListener('input', debounce(() => onChange(input.value.trim()), 400));
  return fieldWrap(label, input, id);
}

function fNumber(label, value, onChange, { min = 0, max = 100, step = 1, placeholder = '' } = {}) {
  const id = uid('f');
  const input = h('input', { id, class: 'input', type: 'number', inputmode: 'numeric', value, min, max, step, placeholder });
  input.addEventListener('input', debounce(() => {
    const v = input.value.trim();
    if (v !== '' && Number.isNaN(Number(v))) return;
    onChange(v === '' ? '' : String(Math.max(min, Math.min(max, Number(v)))));
  }, 400));
  return fieldWrap(label, input, id);
}

function fSelect(label, value, options, onChange) {
  const id = uid('f');
  const sel = h('select', { id, class: 'select' }, options.map(([v, t]) => h('option', { value: v }, t)));
  sel.value = value || '';
  sel.addEventListener('change', () => onChange(sel.value));
  return fieldWrap(label, sel, id);
}

const PLATFORM_OPTIONS = [['', 'All platforms'], ...PLATFORMS.map((p) => [p, PLATFORM_LABEL[p]])];
const BOOL_OPTIONS = (yes, no) => [['', 'Any'], ['true', yes], ['false', no]];

// ---------------------------------------------------------------- toasts & dialogs

function toast(msg, kind = 'info', detail = null) {
  const ic = kind === 'ok' ? 'check-circle' : kind === 'error' ? 'x-circle' : kind === 'warn' ? 'alert' : 'info';
  const close = h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Dismiss notification' }, icon('x'));
  const el = h('div', { class: `toast toast--${kind}` }, icon(ic),
    h('div', { class: 'toast-text' }, h('div', null, msg), detail && h('div', { class: 'toast-detail' }, detail)), close);
  const remove = () => el.remove();
  close.addEventListener('click', remove);
  const box = $('#toasts');
  box.append(el);
  while (box.children.length > 4) box.firstElementChild.remove();
  setTimeout(remove, kind === 'error' || kind === 'warn' ? 9000 : 5000);
}

function confirmDialog({ title, body, okLabel = 'Delete' }) {
  const dlg = $('#confirm');
  $('#confirm-title').textContent = title;
  $('#confirm-body').replaceChildren(...[].concat(body).map((x) => (typeof x === 'string' ? h('p', null, x) : x)));
  $('#confirm-ok').textContent = okLabel;
  if (typeof dlg.showModal !== 'function') {
    return Promise.resolve(window.confirm(`${title}\n\n${[].concat(body).filter((x) => typeof x === 'string').join('\n')}`));
  }
  return new Promise((resolve) => {
    const onClose = () => { dlg.removeEventListener('close', onClose); resolve(dlg.returnValue === 'ok'); };
    dlg.returnValue = '';
    dlg.addEventListener('close', onClose);
    dlg.showModal();
    $('#confirm-cancel').focus();
  });
}

// ---------------------------------------------------------------- chart tooltip

const tipEl = () => $('#chart-tip');

function showTip(clientX, clientY, title, rows) {
  const el = tipEl();
  el.replaceChildren(h('div', { class: 'tip-title' }, title),
    ...rows.map((r) => h('div', { class: 'tip-row' },
      r.color ? h('span', { class: 'tip-key', style: { background: r.color } }) : null,
      h('span', { class: 'tip-val' }, r.value), h('span', { class: 'tip-name' }, r.name))));
  el.hidden = false;
  const pad = 14;
  const bw = el.offsetWidth; const bh = el.offsetHeight;
  let left = clientX + pad;
  if (left + bw > window.innerWidth - 8) left = clientX - pad - bw;
  left = Math.max(8, left);
  let top = clientY - bh - pad;
  if (top < 8) top = clientY + pad;
  el.style.left = `${left}px`;
  el.style.top = `${top}px`;
}

function hideTip() { const el = tipEl(); if (el) el.hidden = true; }

function tableView(caption, cols, rows) {
  const t = h('table', { class: 'table table--compact' }, h('caption', { class: 'visually-hidden' }, caption),
    h('thead', null, h('tr', null, cols.map((c, i) => h('th', { scope: 'col', class: i ? 'num' : null }, c)))),
    h('tbody', null, rows.map((r) => h('tr', null, r.map((v, i) => h('td', { class: i ? 'num' : null }, v))))));
  return h('details', { class: 'table-view' }, h('summary', null, icon('table'), 'View as table'), h('div', { class: 'table-wrap' }, t));
}

// ---------------------------------------------------------------- charts (hand-written SVG)

function roundTopRect(x, y, w, hgt, r) {
  r = Math.max(0, Math.min(r, w / 2, hgt));
  return `M${x},${y + hgt}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + hgt}Z`;
}
const rectPath = (x, y, w, hgt) => `M${x},${y}H${x + w}V${y + hgt}H${x}Z`;

function observeWidth(el, cb) {
  let last = 0;
  const ro = new ResizeObserver(() => {
    const w = Math.round(el.clientWidth);
    if (w && Math.abs(w - last) > 2) { last = w; cb(); }
  });
  ro.observe(el);
  return () => ro.disconnect();
}

/** Two small-multiple area charts (certs/min, hits/min) sharing one time axis: never a dual axis. */
function makeThroughputChart(host) {
  const wrap = h('div', { class: 'chart' });
  const tableHost = h('div');
  host.append(wrap, tableHost);
  const panels = [
    { key: 'certs', label: 'Certificates / min', color: COLOR.s1 },
    { key: 'hits', label: 'Hits / min', color: COLOR.s2 },
  ];
  const TOP = 20; const PH = 92; const GAP = 34; const XAX = 22; const L = 46; const R = 58;
  const H = TOP + PH * 2 + GAP + XAX;
  let series = [];
  let hoverIdx = null;
  let geom = null;
  let svg = null; let hoverG = null;

  function x(i, n, pw) { return L + (n <= 1 ? pw : (i * pw) / (n - 1)); }

  function render() {
    const w = Math.max(280, wrap.clientWidth || 640);
    const pw = w - L - R;
    const n = series.length;
    svg = s('svg', { width: w, height: H, viewBox: `0 0 ${w} ${H}`, role: 'img',
      'aria-label': n ? `Throughput over the last ${n} minutes. Latest: ${fmt(series[n - 1].certs)} certificates and ${fmt(series[n - 1].hits)} hits in the current minute.` : 'Throughput: no data' });
    geom = { w, pw, n, panels: [] };
    panels.forEach((p, pi) => {
      const top = TOP + pi * (PH + GAP);
      const bottom = top + PH;
      const vals = series.map((d) => Number(d[p.key]) || 0);
      const max = niceMax(Math.max(2, ...vals));
      const y = (v) => bottom - (v / max) * PH;
      geom.panels.push({ y, vals, color: p.color, label: p.label });
      for (const t of [0, max / 2, max]) {
        const yy = Math.round(y(t)) + 0.5;
        svg.append(s('line', { class: t === 0 ? 'chart-axis' : 'chart-grid', x1: L, x2: L + pw, y1: yy, y2: yy }));
        svg.append(s('text', { class: 'chart-text', x: L - 6, y: yy + 3.5, 'text-anchor': 'end', text: fmtTick(t) }));
      }
      svg.append(s('text', { class: 'chart-text chart-text--label', x: L, y: top - 8, text: p.label }));
      if (n) {
        const pts = vals.map((v, i) => `${x(i, n, pw).toFixed(1)},${y(v).toFixed(1)}`);
        svg.append(s('path', { d: `M${x(0, n, pw).toFixed(1)},${bottom} L${pts.join(' L')} L${x(n - 1, n, pw).toFixed(1)},${bottom} Z`, fill: p.color, 'fill-opacity': '0.1', stroke: 'none' }));
        svg.append(s('path', { d: `M${pts.join(' L')}`, fill: 'none', stroke: p.color, 'stroke-width': 2, 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }));
        const lx = x(n - 1, n, pw); const ly = y(vals[n - 1]);
        svg.append(s('circle', { cx: lx, cy: ly, r: 4, fill: p.color, stroke: COLOR.surface, 'stroke-width': 2 }));
        svg.append(s('text', { class: 'chart-text chart-text--strong', x: lx + 9, y: ly + 4, text: fmtC(vals[n - 1]) }));
      }
    });
    // shared x axis: a tick every 15 minutes
    const axisY = TOP + PH * 2 + GAP;
    series.forEach((d, i) => {
      const t = parseTs(d.minute);
      if (!t || t.getMinutes() % 15 !== 0) return;
      const xx = x(i, n, pw);
      svg.append(s('text', { class: 'chart-text', x: xx, y: axisY + 16, 'text-anchor': 'middle', text: minuteLabel(t) }));
    });
    hoverG = s('g', { 'pointer-events': 'none' });
    svg.append(hoverG);
    const hit = s('rect', { class: 'chart-hit', x: L, y: TOP - 4, width: Math.max(1, pw), height: PH * 2 + GAP + 8, tabindex: 0,
      'aria-label': 'Throughput chart. Use the left and right arrow keys to read each minute.' });
    hit.addEventListener('pointermove', (ev) => {
      const rect = svg.getBoundingClientRect();
      const px = ev.clientX - rect.left;
      const idx = n <= 1 ? 0 : Math.round(((px - L) / pw) * (n - 1));
      setHover(Math.max(0, Math.min(n - 1, idx)), ev.clientX, ev.clientY);
    });
    hit.addEventListener('pointerleave', () => setHover(null));
    hit.addEventListener('focus', () => setHover(n - 1));
    hit.addEventListener('blur', () => setHover(null));
    hit.addEventListener('keydown', (ev) => {
      if (!n) return;
      if (ev.key === 'ArrowLeft' || ev.key === 'ArrowRight') {
        ev.preventDefault();
        const cur = hoverIdx === null ? n - 1 : hoverIdx;
        setHover(Math.max(0, Math.min(n - 1, cur + (ev.key === 'ArrowLeft' ? -1 : 1))));
      } else if (ev.key === 'Escape') { setHover(null); }
    });
    svg.append(hit);
    wrap.replaceChildren(svg);
    if (hoverIdx !== null && hoverIdx < n) setHover(hoverIdx);
  }

  function setHover(idx, clientX, clientY) {
    hoverIdx = idx;
    if (!hoverG) return;
    hoverG.replaceChildren();
    if (idx === null || !geom || !geom.n) { hideTip(); return; }
    const { pw, n } = geom;
    const xx = x(idx, n, pw);
    hoverG.append(s('line', { class: 'chart-cross', x1: xx, x2: xx, y1: TOP - 4, y2: TOP + PH * 2 + GAP }));
    for (const p of geom.panels) {
      hoverG.append(s('circle', { cx: xx, cy: p.y(p.vals[idx]), r: 4, fill: p.color, stroke: COLOR.surface, 'stroke-width': 2 }));
    }
    const d = series[idx];
    const t = parseTs(d.minute);
    const rect = svg.getBoundingClientRect();
    const cx = clientX !== undefined ? clientX : rect.left + xx;
    const cy = clientY !== undefined ? clientY : rect.top + TOP + PH / 2;
    showTip(cx, cy, `${t ? minuteLabel(t) : d.minute}${idx === n - 1 ? ' (current minute)' : ''}`,
      geom.panels.map((p) => ({ color: p.color, value: fmt(p.vals[idx]), name: p.label })));
  }

  const stop = observeWidth(wrap, render);
  return {
    update(newSeries) {
      series = Array.isArray(newSeries) ? newSeries.map((d) => ({ ...d })) : [];
      render();
      const open = tableHost.querySelector('details[open]') !== null;
      const tv = tableView('Throughput per minute, newest first', ['Minute', 'Certificates', 'Hits'],
        series.slice().reverse().map((d, i) => {
          const t = parseTs(d.minute);
          return [`${t ? minuteLabel(t) : d.minute}${i === 0 ? ' (current)' : ''}`, fmt(Number(d.certs) || 0), fmt(Number(d.hits) || 0)];
        }));
      if (open) tv.open = true;
      tableHost.replaceChildren(tv);
    },
    get series() { return series; },
    destroy() { stop(); hideTip(); },
  };
}

/** Column chart, optionally stacked. cats: [{label, title, values:{key:n}}], series: [{key,name,color}] */
function makeColumnChart(host, { height = 200, labels = 'max', caption = 'Chart', legend = false } = {}) {
  const legendEl = legend ? h('div', { class: 'legend', 'aria-hidden': 'true' }) : null;
  const wrap = h('div', { class: 'chart' });
  const tableHost = h('div');
  appendKids(host, [legendEl, wrap, tableHost]);
  let model = null;

  function render() {
    if (!model) return;
    const { cats, series } = model;
    const w = Math.max(240, wrap.clientWidth || 480);
    const T = 20; const B = 24; const L = 40; const R = 8;
    const ph = height - T - B; const pw = w - L - R;
    const totals = cats.map((c) => series.reduce((a, sr) => a + (Number(c.values[sr.key]) || 0), 0));
    const max = niceMax(Math.max(2, ...totals));
    const y = (v) => T + ph - (v / max) * ph;
    const svg = s('svg', { width: w, height, viewBox: `0 0 ${w} ${height}`, role: 'img', 'aria-label': caption });
    for (const t of [0, max / 2, max]) {
      const yy = Math.round(y(t)) + 0.5;
      svg.append(s('line', { class: t === 0 ? 'chart-axis' : 'chart-grid', x1: L, x2: L + pw, y1: yy, y2: yy }));
      svg.append(s('text', { class: 'chart-text', x: L - 6, y: yy + 3.5, 'text-anchor': 'end', text: fmtTick(t) }));
    }
    const band = pw / Math.max(1, cats.length);
    const bw = Math.max(4, Math.min(24, band * 0.62));
    const every = band < 34 ? 2 : 1;
    let maxIdx = -1;
    totals.forEach((t, i) => { if (t > 0 && (maxIdx < 0 || t > totals[maxIdx])) maxIdx = i; });
    cats.forEach((c, i) => {
      const cx = L + band * i + band / 2;
      const segs = series.filter((sr) => (Number(c.values[sr.key]) || 0) > 0);
      let acc = 0;
      segs.forEach((sr, si) => {
        const v = Number(c.values[sr.key]);
        const yTop = y(acc + v);
        let yBottom = y(acc);
        acc += v;
        if (si > 0) yBottom -= 2; // 2px surface gap between stacked segments
        const hh = yBottom - yTop;
        if (hh < 0.5) return;
        const isTop = si === segs.length - 1;
        svg.append(s('path', { d: isTop ? roundTopRect(cx - bw / 2, yTop, bw, hh, 4) : rectPath(cx - bw / 2, yTop, bw, hh), fill: sr.color }));
      });
      if (totals[i] > 0 && (labels === 'all' || (labels === 'max' && i === maxIdx))) {
        svg.append(s('text', { class: 'chart-text chart-text--strong', x: cx, y: y(totals[i]) - 6, 'text-anchor': 'middle', text: fmtC(totals[i]) }));
      }
      if (i % every === 0) {
        svg.append(s('text', { class: 'chart-text', x: cx, y: height - 6, 'text-anchor': 'middle', text: c.label }));
      }
      const rows = series.map((sr) => ({ color: sr.color, value: fmt(c.values[sr.key] || 0), name: sr.name }));
      if (series.length > 1) rows.push({ color: null, value: fmt(totals[i]), name: 'Total' });
      const aria = `${c.title || c.label}: ${series.map((sr) => `${sr.name} ${fmt(c.values[sr.key] || 0)}`).join(', ')}`;
      const bandRect = s('rect', { class: 'chart-band', x: L + band * i, y: T, width: Math.max(1, band), height: ph, tabindex: 0, 'aria-label': aria });
      bandRect.addEventListener('pointermove', (ev) => showTip(ev.clientX, ev.clientY, c.title || c.label, rows));
      bandRect.addEventListener('pointerleave', hideTip);
      bandRect.addEventListener('focus', () => { const r = bandRect.getBoundingClientRect(); showTip(r.left + r.width / 2, r.top + 20, c.title || c.label, rows); });
      bandRect.addEventListener('blur', hideTip);
      svg.append(bandRect);
    });
    wrap.replaceChildren(svg);
  }

  const stop = observeWidth(wrap, render);
  return {
    update(cats, series) {
      model = { cats, series };
      if (legendEl) {
        legendEl.replaceChildren(...series.map((sr) => h('span', { class: 'legend-item' },
          h('span', { class: 'legend-swatch', style: { background: sr.color } }), sr.name)));
      }
      render();
      const open = tableHost.querySelector('details[open]') !== null;
      const tv = tableView(caption, ['', ...series.map((sr) => sr.name), ...(series.length > 1 ? ['Total'] : [])],
        cats.map((c) => {
          const vals = series.map((sr) => Number(c.values[sr.key]) || 0);
          return [c.title || c.label, ...vals.map(fmt), ...(series.length > 1 ? [fmt(vals.reduce((a, b) => a + b, 0))] : [])];
        }));
      if (open) tv.open = true;
      tableHost.replaceChildren(tv);
    },
    destroy() { stop(); hideTip(); },
  };
}

/** Sparkline: de-emphasis hue, current period (last segment) in the accent. Decorative (value shown in tile). */
function sparkline(values) {
  const vals = values.map((v) => Number(v) || 0);
  const svg = s('svg', { class: 'tile-spark', viewBox: '0 0 100 26', preserveAspectRatio: 'none', 'aria-hidden': 'true', focusable: 'false' });
  if (vals.length < 2) return svg;
  const min = Math.min(...vals); const max = Math.max(...vals);
  const span = max - min || 1;
  const pts = vals.map((v, i) => [(i / (vals.length - 1)) * 100, max === min ? 13 : 23 - ((v - min) / span) * 20]);
  const toStr = (arr) => arr.map(([a, b]) => `${a.toFixed(2)},${b.toFixed(2)}`).join(' ');
  svg.append(s('polyline', { points: toStr(pts.slice(0, -1)), fill: 'none', stroke: COLOR.deemph, 'stroke-width': 1.5, 'vector-effect': 'non-scaling-stroke', 'stroke-linejoin': 'round', 'stroke-linecap': 'round' }));
  svg.append(s('polyline', { points: toStr(pts.slice(-2)), fill: 'none', stroke: COLOR.accent, 'stroke-width': 2, 'vector-effect': 'non-scaling-stroke', 'stroke-linecap': 'round' }));
  return svg;
}

function hbars(items, { name, value, href, color, valueFmt = fmt, prefix } = {}) {
  const max = Math.max(1, ...items.map((it) => Number(value(it)) || 0));
  return h('div', { class: 'hbars' }, items.map((it, i) => {
    const v = Number(value(it)) || 0;
    const label = name(it);
    const link = href ? href(it) : null;
    return h('div', { class: 'hbar-row' },
      h('div', { class: 'hbar-name' }, prefix ? prefix(it, i) : null, link ? h('a', { href: link, title: typeof label === 'string' ? label : null }, label) : h('span', { title: typeof label === 'string' ? label : null }, label)),
      h('div', { class: 'hbar-val' }, valueFmt(v)),
      h('div', { class: 'hbar-track', 'aria-hidden': 'true' }, h('div', { class: 'hbar-fill', style: { width: `${Math.max(0.5, (v / max) * 100)}%`, background: color ? color(it) : null } })));
  }));
}

// ---------------------------------------------------------------- API client

class ApiErr extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.status = status; this.code = code; this.details = details;
  }
}

const state = {
  token: null,
  version: null,
  updatedAt: null,
  live: [],
  arrivals: [],
  hitCache: new Map(),
  lastStats: null,
  sse: { es: null, status: 'idle', retry: 0, timer: null, nextAt: 0 },
};
const bus = new EventTarget();

async function api(path, { method = 'GET', params, body, signal, token, noAuthRedirect = false } = {}) {
  let url = API + path;
  if (params) {
    const q = new URLSearchParams();
    for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== '') q.set(k, String(v));
    const qs = q.toString();
    if (qs) url += `?${qs}`;
  }
  const headers = { Accept: 'application/json' };
  const tok = token || state.token;
  if (tok) headers['X-Admin-Token'] = tok;
  const init = { method, headers, signal, cache: 'no-store', credentials: 'same-origin', referrerPolicy: 'no-referrer' };
  if (body !== undefined) { headers['Content-Type'] = 'application/json'; init.body = JSON.stringify(body); }
  let res;
  try {
    res = await fetch(url, init);
  } catch (e) {
    if (e && e.name === 'AbortError') throw e;
    throw new ApiErr(0, 'network', 'Network error: the API is unreachable');
  }
  if (res.status === 204) return null;
  let data = null;
  if ((res.headers.get('content-type') || '').includes('json')) {
    try { data = await res.json(); } catch { data = null; }
  }
  if (!res.ok) {
    const er = (data && data.error) || {};
    const e = new ApiErr(res.status, er.code || `http_${res.status}`, er.message || res.statusText || 'Request failed', er.details);
    if (!noAuthRedirect && state.token && (res.status === 401 || (res.status === 503 && er.code === 'admin_disabled'))) {
      logout(res.status === 401 ? 'The admin token was rejected or has changed. Sign in again.' : 'The admin API is disabled on the server (ADMIN_TOKEN is empty).');
    }
    throw e;
  }
  return data;
}

const isAbort = (e) => e && e.name === 'AbortError';

// ---------------------------------------------------------------- SSE (live stream)

function sseLabel() {
  const st = state.sse;
  switch (st.status) {
    case 'connected': return 'Live';
    case 'connecting': return 'Connecting…';
    case 'reconnecting': {
      const secs = Math.max(0, Math.ceil((st.nextAt - Date.now()) / 1000));
      return secs > 0 ? `Reconnecting in ${secs}s` : 'Reconnecting…';
    }
    case 'offline': {
      const secs = Math.max(0, Math.ceil((st.nextAt - Date.now()) / 1000));
      return secs > 0 ? `Offline, retry in ${secs}s` : 'Offline, retrying…';
    }
    default: return 'Stream idle';
  }
}

/** Short state word without countdown: the only text that goes into the live region / phone-width label. */
function sseStateWord() {
  return { connected: 'Live', connecting: 'Connecting', reconnecting: 'Reconnecting', offline: 'Offline' }[state.sse.status] || 'Idle';
}

function renderConn() {
  const label = sseLabel();
  const word = sseStateWord();
  for (const el of document.querySelectorAll('.conn')) {
    el.dataset.state = state.sse.status;
    const l = el.querySelector('.conn-label');
    if (l.textContent !== label) l.textContent = label;
    const sh = el.querySelector('.conn-short');
    if (sh && sh.textContent !== word) sh.textContent = word;
    // live region: updated only when the state itself changes, never per countdown second
    const live = el.querySelector('.conn-live');
    const spoken = `Event stream: ${word.toLowerCase()}`;
    if (live && live.textContent !== spoken) live.textContent = spoken;
    el.title = state.sse.status === 'connected' ? 'Live event stream connected' : label;
  }
  const nd = $('#nav-live-dot');
  if (nd) nd.dataset.state = state.sse.status;
}

function setSse(status) { state.sse.status = status; renderConn(); }

function sseClose() {
  const st = state.sse;
  clearTimeout(st.timer); st.timer = null;
  if (st.es) { st.es.close(); st.es = null; }
}

function sseConnect() {
  sseClose();
  if (!state.token) return;
  setSse(state.sse.retry ? 'reconnecting' : 'connecting');
  const es = new EventSource(`${API}/stream?token=${enc(state.token)}`);
  state.sse.es = es;
  const markUp = () => { if (state.sse.es === es) { state.sse.retry = 0; setSse('connected'); } };
  es.addEventListener('open', markUp);
  es.addEventListener('ready', markUp);
  es.addEventListener('hit', (ev) => {
    let hit;
    try { hit = JSON.parse(ev.data); } catch { return; }
    if (!hit || typeof hit !== 'object' || Array.isArray(hit)) return;
    onLiveHit(hit);
  });
  es.addEventListener('stats', (ev) => {
    let data;
    try { data = JSON.parse(ev.data); } catch { return; }
    if (!data || typeof data !== 'object') return;
    state.lastStats = { ...data, at: Date.now() };
    bus.dispatchEvent(new CustomEvent('stats', { detail: state.lastStats }));
  });
  es.onerror = () => {
    if (state.sse.es !== es) return;
    es.close();
    state.sse.es = null;
    scheduleReconnect();
  };
}

function scheduleReconnect() {
  const st = state.sse;
  if (!state.token) return;
  const n = st.retry++;
  const delay = Math.min(30000, 1000 * 2 ** n) * (0.8 + Math.random() * 0.4);
  st.nextAt = Date.now() + delay;
  setSse(n >= 5 ? 'offline' : 'reconnecting');
  clearTimeout(st.timer);
  st.timer = setTimeout(async () => {
    if (!state.token) return;
    try { await api('/session'); } catch (e) { if (e.status === 401 || !state.token) return; }
    sseConnect();
  }, delay);
}

function hitId(hit) { return String(hit.id || hit._id || hit.dedupe_key || ''); }

function cacheHit(hit) {
  const id = hitId(hit);
  if (!id) return;
  state.hitCache.delete(id);
  state.hitCache.set(id, hit);
  while (state.hitCache.size > HIT_CACHE_CAP) state.hitCache.delete(state.hitCache.keys().next().value);
}

function onLiveHit(hit) {
  if (!hit.id) hit.id = hitId(hit) || uid('hit');
  state.live.unshift(hit);
  if (state.live.length > LIVE_CAP) state.live.length = LIVE_CAP;
  const now = Date.now();
  state.arrivals.push(now);
  while (state.arrivals.length && now - state.arrivals[0] > 60000) state.arrivals.shift();
  cacheHit(hit);
  bus.dispatchEvent(new CustomEvent('hit', { detail: hit }));
}

// ---------------------------------------------------------------- router

const NAV = [
  ['overview', 'Overview', 'dashboard'],
  ['live', 'Live', 'activity'],
  ['hits', 'Hits', 'crosshair'],
  ['programs', 'Programs', 'shield'],
  ['hunters', 'Hunters', 'users'],
  ['watchlists', 'Watchlists', 'bell'],
  ['deliveries', 'Deliveries', 'send'],
  ['scope-changes', 'Scope changes', 'diff'],
  ['infra', 'Infrastructure', 'server'],
];

const VIEWS = {
  overview: { title: 'Overview', refreshMs: 5000, mount: (r, c) => OverviewView(r, c) },
  live: { title: 'Live firehose', refreshMs: 0, detail: 'hit', mount: (r, c) => LiveView(r, c) },
  hits: { title: 'Hits', refreshMs: 30000, detail: 'hit', mount: (r, c) => HitsView(r, c) },
  programs: { title: 'Programs', refreshMs: 30000, detail: 'program', mount: (r, c) => ProgramsView(r, c) },
  hunters: { title: 'Hunters', refreshMs: 30000, mount: (r, c) => HuntersView(r, c) },
  watchlists: { title: 'Watchlists', refreshMs: 30000, mount: (r, c) => WatchlistsView(r, c) },
  deliveries: { title: 'Deliveries', refreshMs: 30000, mount: (r, c) => DeliveriesView(r, c) },
  'scope-changes': { title: 'Scope changes', refreshMs: 30000, mount: (r, c) => ScopeChangesView(r, c) },
  infra: { title: 'Infrastructure', refreshMs: 30000, mount: (r, c) => InfraView(r, c) },
};

let cur = { name: null, qs: null, id: null, ctl: null, ac: null, lastRefresh: 0, refreshing: false };
let routedOnce = false;

function safeDecode(v) { try { return decodeURIComponent(v); } catch { return v; } }

function parseHash() {
  let raw = location.hash.replace(/^#\/?/, '');
  let qs = '';
  const qi = raw.indexOf('?');
  if (qi >= 0) { qs = raw.slice(qi + 1); raw = raw.slice(0, qi); }
  const parts = raw.split('/');
  const name = Object.prototype.hasOwnProperty.call(VIEWS, parts[0]) ? parts[0] : 'overview';
  const id = parts.length > 1 && parts.slice(1).join('/') ? safeDecode(parts.slice(1).join('/')) : null;
  return { name, id, qs, query: new URLSearchParams(qs) };
}

function hashFor(name, id, qs) {
  let out = `#/${name}`;
  if (id) out += `/${enc(id)}`;
  if (qs) out += `?${qs}`;
  return out;
}

function detailHref(view, id) {
  return hashFor(view, id, cur.name === view ? cur.qs : '');
}

function onRoute() {
  if (!state.token) return;
  const r = parseHash();
  const sameList = cur.name === r.name && cur.qs === r.qs;
  if (!sameList) mountView(r);
  else if (routedOnce && !cur.id && r.id) drawer.pushed = true;
  routedOnce = true;
  syncDrawer(r);
  closeNav();
}

function mountView(r) {
  if (cur.ctl && cur.ctl.unmount) { try { cur.ctl.unmount(); } catch (e) { console.error(e); } }
  if (cur.ac) cur.ac.abort();
  hideTip();
  const def = VIEWS[r.name];
  const ac = new AbortController();
  cur = { name: r.name, qs: r.qs, id: null, ctl: null, ac, lastRefresh: Date.now(), refreshing: false };
  // a cross-view navigation (e.g. a program link inside a hit drawer) is not a same-list push:
  // closing the drawer must then close it, not history.back() into the previous view
  drawer.pushed = false;
  document.title = `${def.title} · Bounty Radar Admin`;
  $('#page-title').textContent = def.title;
  for (const a of document.querySelectorAll('.nav-link')) {
    if (a.dataset.view === r.name) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  }
  const root = $('#view');
  root.replaceChildren();
  root.scrollTop = 0;
  window.scrollTo(0, 0);
  state.updatedAt = null;
  renderUpdated();
  const mine = cur;
  const ctx = {
    query: r.query,
    signal: ac.signal,
    setQuery(obj) {
      if (cur !== mine) return;
      const p = new URLSearchParams();
      for (const [k, v] of Object.entries(obj)) if (v !== undefined && v !== null && v !== '' && v !== false) p.set(k, String(v));
      cur.qs = p.toString();
      history.replaceState(null, '', hashFor(cur.name, cur.id, cur.qs));
    },
    updated() { if (cur === mine) markUpdated(); },
  };
  cur.ctl = def.mount(root, ctx) || {};
  runRefresh(false);
}

async function runRefresh(silent) {
  const mine = cur;
  if (!mine.ctl || !mine.ctl.refresh || mine.refreshing) return;
  mine.refreshing = true;
  try {
    const ok = await mine.ctl.refresh({ silent });
    if (ok && cur === mine) markUpdated();
  } catch (e) {
    if (!isAbort(e)) console.error(e);
  } finally {
    mine.refreshing = false;
    mine.lastRefresh = Date.now();
  }
}

function markUpdated() { state.updatedAt = Date.now(); renderUpdated(); }

function renderUpdated() {
  const el = $('#last-updated');
  if (!el) return;
  if (!state.updatedAt) { el.textContent = ''; el.removeAttribute('title'); return; }
  el.textContent = `Updated ${relTime(new Date(state.updatedAt))}`;
  el.title = fmtAbs(new Date(state.updatedAt));
}

// ---------------------------------------------------------------- drawer

const drawer = { open: false, kind: null, id: null, pushed: false, returnFocus: null, ac: null };

function syncDrawer(r) {
  const def = VIEWS[r.name];
  cur.id = r.id;
  if (r.id && def.detail) {
    if (!drawer.open || drawer.id !== r.id || drawer.kind !== def.detail) openDrawerDom(def.detail, r.id);
  } else if (drawer.open) {
    closeDrawerDom();
  }
}

function openDrawerDom(kind, id) {
  if (!drawer.open) drawer.returnFocus = document.activeElement;
  if (drawer.ac) drawer.ac.abort();
  drawer.ac = new AbortController();
  Object.assign(drawer, { open: true, kind, id });
  const el = $('#drawer');
  $('#drawer-title').textContent = kind === 'hit' ? 'Hit' : 'Program';
  const body = $('#drawer-body');
  body.replaceChildren(skeletonLines(8));
  body.scrollTop = 0;
  $('#drawer-scrim').hidden = false;
  el.hidden = false;
  $('#drawer-close').focus();
  if (kind === 'hit') renderHitDrawer(id, body, drawer.ac.signal);
  else renderProgramDrawer(id, body, drawer.ac.signal);
}

function closeDrawerDom() {
  if (drawer.ac) drawer.ac.abort();
  drawer.ac = null;
  drawer.open = false; drawer.id = null; drawer.kind = null; drawer.pushed = false;
  $('#drawer').hidden = true;
  $('#drawer-scrim').hidden = true;
  hideTip();
  const rf = drawer.returnFocus;
  drawer.returnFocus = null;
  if (rf && rf !== document.body && document.contains(rf) && typeof rf.focus === 'function') rf.focus();
  else if (!$('#app').hidden) $('#view').focus({ preventScroll: true });
}

function requestCloseDrawer() {
  if (!drawer.open) return;
  if (drawer.pushed) {
    drawer.pushed = false;
    history.back();
  } else {
    cur.id = null;
    history.replaceState(null, '', hashFor(cur.name, null, cur.qs));
    closeDrawerDom();
  }
}

function dsec(title, ...kids) {
  return h('section', { class: 'dsec' }, h('h3', { class: 'dsec-title' }, title), ...kids);
}

async function renderHitDrawer(id, body, signal) {
  const cached = state.hitCache.get(id);
  const fill = (hit, program, note) => {
    if (signal.aborted) return;
    $('#drawer-title').textContent = 'Hit';
    const prog = program || { id: hit.program_id, name: hit.program_name, url: hit.program_url, platform: hit.platform };
    const cert = hit.cert || {};
    const domains = Array.isArray(hit.cert_domains) ? hit.cert_domains : [];
    const reasons = Array.isArray(hit.score_reasons) ? hit.score_reasons : [];
    const host = String(hit.host || '');
    const nb = parseTs(cert.not_before); const na = parseTs(cert.not_after);
    body.replaceChildren();
    appendKids(body, [
      h('div', { class: 'dhero' },
        h('div', { class: 'dhero-host' }, host || '—'),
        h('div', { class: 'dhero-meta' }, scoreBadge(hit.score), noveltyBadge(hit.novelty), badge(hit.type === 'wildcard_namespace' ? 'wildcard namespace' : (hit.type || 'host'), 'info'), platformTag(hit.platform), timeEl(hit.detected_at)),
        h('div', { class: 'link-row' },
          host ? extLink(`https://crt.sh/?q=${enc(host)}`, 'crt.sh', 'btn btn-ghost btn-xs') : null,
          prog.url ? extLink(prog.url, 'Program page', 'btn btn-ghost btn-xs') : null)),
      note ? h('p', { class: 'muted small' }, note) : null,
      dsec('Program', kv([
        ['Name', prog.id ? h('a', { href: hashFor('programs', prog.id, '') }, prog.name || prog.id) : (prog.name || null)],
        ['ID', prog.id ? h('span', { class: 'mono' }, prog.id) : null],
        ['Platform', platformTag(prog.platform || hit.platform)],
      ])),
      dsec('Matched rule', kv([
        ['Rule', ruleView(hit.matched_rule)],
        ['Pattern', hit.matched_rule && hit.matched_rule.pattern ? h('span', { class: 'mono break' }, hit.matched_rule.pattern) : null],
        ['Rule ID', hit.matched_rule && hit.matched_rule.rule_id ? h('span', { class: 'mono' }, hit.matched_rule.rule_id) : null],
      ])),
      dsec('Certificate history', hit.history ? kv([
        ['Verdict', noveltyBadge(hit.novelty)],
        ['Detail', hit.history.detail ? String(hit.history.detail) : null],
        ['Source', hit.history.source ? String(hit.history.source) : null],
        ['Earlier certificates', isNum(hit.history.earlier_certs) ? fmt(hit.history.earlier_certs) : null],
        ['Checked', hit.history.checked_at ? timeWithAbs(hit.history.checked_at) : null],
      ]) : h('p', { class: 'muted' }, 'Not checked: this hit was stored before the novelty check existed.')),
      dsec(`Score reasons (${reasons.length})`, reasons.length
        ? h('ul', { class: 'list-plain' }, reasons.map((r) => h('li', null, icon('check'), String(r))))
        : h('p', { class: 'muted' }, 'No reasons recorded.')),
      dsec('Timing', kv([
        ['Seen in CT', timeWithAbs(hit.seen_at)],
        ['Detected', timeWithAbs(hit.detected_at)],
        ['Latency', isNum(hit.latency_ms) ? fmtMs(hit.latency_ms) : null],
      ])),
      dsec('Certificate', kv([
        ['Issuer', cert.issuer ? String(cert.issuer) : null],
        ['Valid from', nb ? fmtAbs(nb) : null],
        ['Valid until', na ? fmtAbs(na) : null],
        ['Fingerprint', cert.fingerprint ? h('span', { class: 'mono break' }, String(cert.fingerprint)) : null],
        ['CT log', cert.log ? String(cert.log) : null],
        ['Log index', isNum(cert.cert_index) ? fmt(cert.cert_index) : null],
        ['Entry type', cert.entry_type ? String(cert.entry_type) : null],
      ])),
      dsec(`Certificate domains (${domains.length})`, domains.length
        ? h('ul', { class: 'list-plain domain-list' }, domains.map((d) => h('li', null, String(d))))
        : h('p', { class: 'muted' }, 'None recorded.')),
      dsec('Identifiers', kv([['Hit ID', h('span', { class: 'mono break' }, hitId(hit) || id)]])),
    ]);
  };
  if (cached) fill(cached, null, 'Streamed copy; loading the stored document…');
  try {
    const doc = await api(`/hits/${enc(id)}`, { signal });
    if (signal.aborted || !doc) return;
    cacheHit(doc);
    fill(doc, doc.program && typeof doc.program === 'object' ? doc.program : null, null);
  } catch (e) {
    if (isAbort(e) || signal.aborted) return;
    if (cached) fill(cached, null, e.status === 404 ? 'Not stored in MongoDB yet; showing the copy received from the live stream.' : `Could not load the stored document: ${errMsg(e)}`);
    else body.replaceChildren(e.status === 404 ? emptyState('Hit not found', 'It may have expired (30-day TTL) or never been stored.') : errorState(e, () => openDrawerDom('hit', id)));
  }
}

function timeWithAbs(v) {
  const d = parseTs(v);
  if (!d) return null;
  return h('span', null, fmtAbs(d), ' ', h('span', { class: 'muted' }, '(', timeEl(v), ')'));
}

async function renderProgramDrawer(id, body, signal) {
  let data;
  try {
    data = await api(`/programs/${enc(id)}`, { signal });
  } catch (e) {
    if (isAbort(e) || signal.aborted) return;
    body.replaceChildren(e.status === 404 ? emptyState('Program not found', String(id)) : errorState(e, () => openDrawerDom('program', id)));
    return;
  }
  if (signal.aborted || !data) return;
  const p = data.program || {};
  const st = p.stats || {};
  const rulesIn = Array.isArray(p.rules_in) ? p.rules_in : [];
  const rulesOut = Array.isArray(p.rules_out) ? p.rules_out : [];
  const recent = Array.isArray(data.recent_hits) ? data.recent_hits : [];
  const changes = Array.isArray(data.scope_changes) ? data.scope_changes : [];
  recent.forEach(cacheHit);
  $('#drawer-title').textContent = p.name ? String(p.name) : 'Program';
  const pid = p.id || id;

  const panels = {
    in: () => ruleList(rulesIn, true),
    out: () => ruleList(rulesOut, false),
    hits: () => (recent.length ? table([
      { label: 'Detected', cell: (r) => timeEl(r.detected_at) },
      { label: 'Score', cell: (r) => scoreBadge(r.score) },
      { label: 'Host', cls: 'host', cell: (r) => h('a', { href: hashFor('hits', hitId(r), '') }, r.host || '—') },
    ], recent, { compact: true, caption: 'Recent hits' }) : emptyState('No hits yet')),
    changes: () => (changes.length ? table([
      { label: 'When', cell: (r) => timeEl(r.at) },
      { label: 'Change', cell: (r) => changeTag(r.change) },
      { label: 'Rule', cell: (r) => ruleView(r.rule) },
    ], changes, { compact: true, caption: 'Scope changes' }) : emptyState('No scope changes recorded')),
  };
  const tabDefs = [['in', `In scope (${fmt(p.rules_in_count ?? rulesIn.length)})`], ['out', `Out of scope (${fmt(p.rules_out_count ?? rulesOut.length)})`],
    ['hits', `Recent hits (${recent.length})`], ['changes', `Scope changes (${changes.length})`]];
  const panel = h('div', { role: 'tabpanel', id: uid('tp') });
  const tabs = h('div', { class: 'tabs', role: 'tablist', 'aria-label': 'Program details' });
  const select = (key, focus) => {
    for (const b of tabs.children) {
      const on = b.dataset.key === key;
      b.setAttribute('aria-selected', String(on));
      b.tabIndex = on ? 0 : -1;
      if (on) { panel.setAttribute('aria-labelledby', b.id); if (focus) b.focus(); }
    }
    panel.replaceChildren(panels[key]());
  };
  tabDefs.forEach(([key, label]) => {
    const b = h('button', { type: 'button', class: 'tab', role: 'tab', id: uid('tab'), 'aria-controls': panel.id, dataset: { key } }, label);
    b.addEventListener('click', () => select(key, false));
    b.addEventListener('keydown', (ev) => {
      if (ev.key !== 'ArrowRight' && ev.key !== 'ArrowLeft') return;
      ev.preventDefault();
      const keys = tabDefs.map((t) => t[0]);
      const i = keys.indexOf(key);
      select(keys[(i + (ev.key === 'ArrowRight' ? 1 : keys.length - 1)) % keys.length], true);
    });
    tabs.append(b);
  });

  body.replaceChildren(
    h('div', { class: 'dhero' },
      h('div', { class: 'dhero-host' }, p.name ? String(p.name) : pid),
      h('div', { class: 'dhero-meta' }, platformTag(p.platform),
        p.offers_bounty ? badge(isNum(p.max_bounty) ? `Bounty up to $${fmt(p.max_bounty)}` : 'Bounty', 'good') : badge('No bounty (VDP)'),
        p.active === false ? badge('Inactive', 'bad') : badge('Active', 'good', 'check'),
        h('span', { class: 'mono muted small' }, pid)),
      h('div', { class: 'link-row' },
        p.url ? extLink(p.url, 'Program page', 'btn btn-ghost btn-xs') : null,
        h('a', { class: 'btn btn-ghost btn-xs', href: `${PUBLIC_API}/feeds/programs/${enc(pid)}.atom`, target: '_blank', rel: 'noopener noreferrer' }, icon('rss'), 'Atom feed'),
        h('a', { class: 'btn btn-ghost btn-xs', href: hashFor('hits', null, `program_id=${enc(pid)}`) }, icon('crosshair'), 'All hits'),
        h('a', { class: 'btn btn-ghost btn-xs', href: hashFor('scope-changes', null, `program_id=${enc(pid)}`) }, icon('diff'), 'Scope history'))),
    h('div', { class: 'stat-row' },
      stat('Hits total', fmt(st.hits_total ?? p.hits_total)),
      stat('Last hit', timeEl(st.last_hit_at ?? p.last_hit_at)),
      stat('In-scope rules', fmt(p.rules_in_count ?? rulesIn.length)),
      stat('Out-of-scope', fmt(p.rules_out_count ?? rulesOut.length)),
      stat('Synced', timeEl(p.synced_at))),
    tabs, panel);
  select('in', false);
}

function ruleList(rules, inScope) {
  if (!rules.length) return emptyState(inScope ? 'No in-scope rules' : 'No out-of-scope rules');
  const counts = {};
  for (const r of rules) { const k = (r && r.kind) || 'other'; counts[k] = (counts[k] || 0) + 1; }
  const list = h('ul', { class: 'list-plain rule-list' });
  let shown = 0; let filtered = rules;
  const PAGE = 200;
  const more = h('button', { type: 'button', class: 'btn btn-ghost btn-sm' });
  const draw = (reset) => {
    if (reset) { list.replaceChildren(); shown = 0; }
    const slice = filtered.slice(shown, shown + PAGE);
    for (const r of slice) {
      list.append(h('li', null, r && typeof r === 'object' ? [kindBadge(r.kind), h('span', { class: 'rule-raw' }, String(r.raw || r.pattern || '')),
        inScope && r.bounty_eligible ? badge('bounty', 'good') : null] : h('span', { class: 'rule-raw' }, String(r))));
    }
    shown += slice.length;
    more.hidden = shown >= filtered.length;
    more.textContent = `Show ${fmt(Math.min(PAGE, filtered.length - shown))} more (${fmt(filtered.length - shown)} left)`;
    if (!filtered.length) list.append(h('li', { class: 'muted' }, 'No rule matches the filter.'));
  };
  more.addEventListener('click', () => draw(false));
  const filterInput = h('input', { class: 'input', type: 'search', placeholder: 'Filter rules…', 'aria-label': 'Filter rules', autocomplete: 'off' });
  filterInput.addEventListener('input', debounce(() => {
    const q = filterInput.value.trim().toLowerCase();
    filtered = q ? rules.filter((r) => String((r && (r.raw || r.pattern)) || r).toLowerCase().includes(q)) : rules;
    draw(true);
  }, 200));
  draw(true);
  return h('div', { class: 'stack' },
    h('div', { class: 'filters', style: { marginBottom: '0' } },
      h('div', { class: 'chips' }, Object.entries(counts).map(([k, n]) => h('span', { class: 'plat' }, kindBadge(k), fmt(n)))),
      h('div', { class: 'spacer' }), filterInput),
    list, more);
}

// ---------------------------------------------------------------- views

/* ---------- 1. Overview ---------- */
function OverviewView(root, ctx) {
  const st = { data: null, paused: false, chartAt: 0, hist: {}, syncBusy: false, failed: false };

  const health = h('div', { class: 'health', role: 'list', 'aria-label': 'Dependency health' },
    ['kafka', 'redis', 'mongo', 'certstream'].map((k) => h('div', { class: 'pill pill--unknown', role: 'listitem' }, icon('clock'), h('strong', null, HEALTH_LABEL[k]), h('span', { class: 'muted' }, 'checking…'))));
  const generated = h('span', { class: 'muted small' });
  const errBox = h('div');

  const TILES = [
    { k: 'cpm', label: 'Certs / min', ic: 'zap', v: (d) => d.throughput && d.throughput.certs_per_minute, sub: () => 'last full minute', spark: (d) => seriesTail(d, 'certs') },
    { k: 'hpm', label: 'Hits / min', ic: 'crosshair', v: (d) => d.throughput && d.throughput.hits_per_minute, sub: () => 'last full minute', spark: (d) => seriesTail(d, 'hits') },
    { k: 'certs_total', label: 'Certificates ingested', ic: 'layers', v: (d) => d.throughput && d.throughput.certs_total, sub: () => 'since first start' },
    { k: 'hits_24h', label: 'Hits (24 h)', ic: 'activity', v: (d) => d.totals && d.totals.hits_24h, sub: (d) => `${fmtC(d.totals && d.totals.hits)} stored in total` },
    { k: 'programs_active', label: 'Programs active', ic: 'shield', v: (d) => d.totals && d.totals.programs_active, sub: (d) => `of ${fmt(d.totals && d.totals.programs)} synced` },
    { k: 'rules_in', label: 'Scope rules', ic: 'diff', v: (d) => d.totals && d.totals.rules_in, sub: (d) => `in scope · ${fmt(d.totals && d.totals.rules_out)} out` },
    { k: 'hunters', label: 'Hunters', ic: 'users', v: (d) => d.totals && d.totals.hunters, sub: () => 'registered accounts' },
    { k: 'watchlists_active', label: 'Watchlists active', ic: 'bell', v: (d) => d.totals && d.totals.watchlists_active, sub: (d) => `of ${fmt(d.totals && d.totals.watchlists)}` },
    { k: 'deliv_failed', label: 'Failed deliveries (24 h)', ic: 'send', v: (d) => d.totals && d.totals.deliveries_failed_24h, sub: (d) => `of ${fmt(d.totals && d.totals.deliveries_24h)} attempts`,
      status: (d) => (d.totals && d.totals.deliveries_failed_24h > 0 ? 'warn' : null) },
  ];
  const tileEls = {};
  const tiles = h('div', { class: 'tiles' }, TILES.map((t) => {
    const value = h('div', { class: 'tile-value' }, h('span', { class: 'skel', style: { display: 'inline-block', width: '70px', height: '22px' } }));
    const sub = h('div', { class: 'tile-sub' });
    const spark = h('div', { class: 'tile-spark' });
    const el = h('div', { class: 'tile glass' }, h('div', { class: 'tile-label' }, icon(t.ic), t.label), value, sub, spark);
    tileEls[t.k] = { el, value, sub, spark };
    return el;
  }));

  // throughput
  const pauseBtn = h('button', { type: 'button', class: 'btn btn-ghost btn-xs', 'aria-pressed': 'false' }, icon('pause'), 'Pause');
  const chartStatus = h('span', { class: 'chart-status' });
  const chartLive = h('span', { class: 'visually-hidden', role: 'status' });
  let chartState = null;
  const thr = card({ title: 'Throughput, last 60 minutes', ic: 'activity', actions: [chartStatus, chartLive, pauseBtn], cls: 'c-8', minHeight: 262 });
  loading(thr.body, skeletonBlock(250));
  let chart = null;
  pauseBtn.addEventListener('click', () => {
    st.paused = !st.paused;
    pauseBtn.setAttribute('aria-pressed', String(st.paused));
    pauseBtn.replaceChildren(icon(st.paused ? 'play' : 'pause'), st.paused ? 'Resume' : 'Pause');
    if (!st.paused && st.data) { applySeries(st.data.throughput && st.data.throughput.series); }
    tick();
  });

  const lag = card({ title: 'Consumer lag', ic: 'layers', cls: 'c-4', minHeight: 262 });
  loading(lag.body, skeletonLines(8));
  const plat = card({ title: 'Hits by platform, last 7 days', ic: 'shield', cls: 'c-6', minHeight: 250 });
  loading(plat.body, skeletonBlock(230));
  const hist = card({ title: 'Score distribution, last 7 days', ic: 'crosshair', cls: 'c-6', minHeight: 250 });
  loading(hist.body, skeletonBlock(230));
  const top = card({ title: 'Top programs today', ic: 'zap', sub: 'new hosts', cls: 'c-5', minHeight: 230 });
  loading(top.body, skeletonLines(8));
  const ver = card({ title: 'Novelty check, last 60 minutes', ic: 'crosshair', sub: 'candidates vs certificate history', cls: 'c-12', minHeight: 120 });
  loading(ver.body, skeletonLines(3));
  const lat = card({ title: 'Detection latency', ic: 'clock', sub: 'latest 500 hits', cls: 'c-3', minHeight: 230 });
  loading(lat.body, skeletonLines(5));
  const syncBtn = h('button', { type: 'button', class: 'btn btn-primary btn-sm' }, icon('refresh'), 'Run scope sync now');
  const sync = card({ title: 'Last scope sync', ic: 'diff', cls: 'c-4', minHeight: 230, actions: [syncBtn] });
  loading(sync.body, skeletonLines(6));
  let platChart = null; let histChart = null;

  syncBtn.addEventListener('click', async () => {
    if (st.syncBusy) return;
    st.syncBusy = true; syncBtn.disabled = true;
    try {
      const res = await api('/scope-sync', { method: 'POST' });
      const at = parseTs(res && res.requested_at);
      if (res && res.listeners === 0) {
        toast('No scope_sync worker is listening', 'warn',
          'The request was published but nothing received it. Restart the scope_sync worker, or run `python -m bounty_radar.pipeline.scope_sync --once`.');
      } else {
        toast('Scope sync requested', 'ok', `${at ? 'Requested at ' + fmtAbs(at) + '. ' : ''}The summary updates when the sync finishes.`);
      }
    } catch (e) {
      if (!isAbort(e)) toast('Could not request a scope sync', 'error', errMsg(e));
    } finally {
      setTimeout(() => { st.syncBusy = false; syncBtn.disabled = false; }, 5000);
    }
  });

  root.append(h('div', { class: 'stack' },
    h('div', { class: 'overview-top' }, health, generated),
    errBox,
    tiles,
    h('div', { class: 'grid' }, thr.el, lag.el, ver.el, plat.el, hist.el, top.el, lat.el, sync.el)));

  function seriesTail(d, key) {
    const ser = (d.throughput && d.throughput.series) || [];
    return ser.slice(-13).map((x) => x[key]);
  }

  function applySeries(series) {
    if (!Array.isArray(series)) return;
    if (!chart) { thr.body.removeAttribute('aria-busy'); thr.body.replaceChildren(); chart = makeThroughputChart(thr.body); }
    chart.update(series);
    st.chartAt = Date.now();
    tick();
  }

  function onStats(ev) {
    const sd = ev.detail;
    if (st.paused || !chart || !chart.series.length) return;
    const series = chart.series.map((d) => ({ ...d }));
    const nowKey = utcMinuteKey(new Date());
    let last = series[series.length - 1];
    const lastT = parseTs(last.minute);
    if (last.minute !== nowKey && lastT && parseTs(nowKey) > lastT) {
      series.push({ minute: nowKey, certs: 0, hits: 0 });
      while (series.length > 61) series.shift();
      last = series[series.length - 1];
    }
    if (isNum(sd.certs_current_minute)) last.certs = Number(sd.certs_current_minute);
    if (isNum(sd.hits_current_minute)) last.hits = Number(sd.hits_current_minute);
    chart.update(series);
    st.chartAt = Date.now();
    if (isNum(sd.certs_per_minute)) setTileValue('cpm', sd.certs_per_minute);
    if (isNum(sd.hits_per_minute)) setTileValue('hpm', sd.hits_per_minute);
    tick();
  }
  bus.addEventListener('stats', onStats);

  function setTileValue(k, v) {
    const t = tileEls[k];
    t.value.textContent = fmtC(v);
    t.value.title = isNum(v) ? fmt(v) : '';
  }

  function tick() {
    let node;
    if (st.paused) node = [icon('pause'), 'Paused'];
    else if (!st.chartAt) node = ['Waiting for data…'];
    else {
      const age = Date.now() - st.chartAt;
      const d = new Date(st.chartAt);
      if (age > STALE_MS) node = [h('span', { class: 'badge badge--warn' }, icon('alert'), 'Stale'), ` updated ${relTime(d)}`];
      else node = [h('span', { class: 'dot', style: { background: COLOR.accent } }), `Updated ${relTime(d)}`];
    }
    chartStatus.replaceChildren(...node);
    // announce only real state changes (never the ticking "Updated Xs ago" text)
    const state = st.paused ? 'Paused' : !st.chartAt ? null : (Date.now() - st.chartAt > STALE_MS ? 'Stale' : 'Live');
    if (state !== chartState) {
      const prev = chartState;
      chartState = state;
      if (state && !(state === 'Live' && prev === null)) chartLive.textContent = `Throughput chart: ${state.toLowerCase()}`;
    }
  }

  function renderHealth(hd) {
    health.replaceChildren(...['kafka', 'redis', 'mongo', 'certstream'].map((k) => {
      const x = (hd && hd[k]) || {};
      const ok = x.status === 'ok';
      const known = x.status === 'ok' || x.status === 'down';
      return h('div', { class: `pill ${known ? (ok ? 'pill--ok' : 'pill--down') : 'pill--unknown'}`, role: 'listitem', title: x.detail ? String(x.detail) : null },
        icon(ok ? 'check-circle' : 'x-circle'), h('strong', null, HEALTH_LABEL[k]),
        h('span', null, ok ? 'OK' : known ? 'Down' : 'Unknown'),
        isNum(x.latency_ms) ? h('span', { class: 'lat' }, fmtMs(x.latency_ms)) : null);
    }));
  }

  function renderTiles(d) {
    for (const t of TILES) {
      const el = tileEls[t.k];
      const v = t.v(d);
      setTileValue(t.k, v);
      el.sub.textContent = t.sub(d);
      const status = t.status ? t.status(d) : null;
      el.el.classList.toggle('tile--warn', status === 'warn');
      let values;
      if (t.spark) values = t.spark(d);
      else {
        const hst = (st.hist[t.k] = st.hist[t.k] || []);
        if (isNum(v)) { hst.push(Number(v)); if (hst.length > 40) hst.shift(); }
        values = hst;
      }
      const fresh = sparkline(values || []);
      el.spark.replaceWith(fresh);
      el.spark = fresh;
    }
  }

  function lagStatus(total) {
    if (!isNum(total)) return { cls: 'bad', text: 'Unknown', ic: 'x-circle', meter: 'meter--bad' };
    const n = Number(total);
    if (n === 0) return { cls: 'good', text: 'Caught up', ic: 'check-circle', meter: '' };
    if (n <= 1000) return { cls: 'good', text: 'Near real time', ic: 'check', meter: '' };
    if (n <= 20000) return { cls: 'warn', text: 'Behind', ic: 'alert', meter: 'meter--warn' };
    return { cls: 'bad', text: 'Lagging', ic: 'x-circle', meter: 'meter--bad' };
  }

  function renderLag(cl) {
    lag.body.removeAttribute('aria-busy');
    if (!cl) { lag.body.replaceChildren(emptyState('No consumer lag data')); return; }
    if (cl.error) { lag.body.replaceChildren(h('div', { class: 'inline-error', role: 'alert' }, icon('x-circle'), `Kafka: ${cl.error}`)); return; }
    const names = [...LAG_GROUPS.map((g) => g[0]).filter((g) => cl[g]), ...Object.keys(cl).filter((g) => !LAG_GROUPS.some((x) => x[0] === g))];
    lag.body.replaceChildren(h('div', { class: 'lag-groups' }, names.map((g) => {
      const info = cl[g] || {};
      const topic = (LAG_GROUPS.find((x) => x[0] === g) || [])[1] || info.topic || '';
      const parts = Array.isArray(info.partitions) ? info.partitions : [];
      const total = isNum(info.total) ? info.total : parts.reduce((a, p) => a + (Number(p.lag) || 0), 0);
      const sts = lagStatus(total);
      const maxLag = Math.max(1, ...parts.map((p) => Number(p.lag) || 0));
      return h('div', { class: 'lag-group' },
        h('div', { class: 'lag-head' }, h('span', { class: 'lag-name' }, g), h('span', { class: 'muted small mono' }, topic),
          badge(sts.text, sts.cls, sts.ic), h('span', { class: 'lag-total', title: 'messages behind' }, fmt(total))),
        h('div', { class: 'lag-parts' }, parts.map((p) => h('div', { class: 'lag-part', title: `partition ${p.partition}: committed ${fmt(p.committed)}, end ${fmt(p.end)}, lag ${fmt(p.lag)}` },
          h('span', null, `P${p.partition}`),
          h('div', { class: `meter ${lagStatus(p.lag).meter}`, role: 'meter', 'aria-valuemin': '0', 'aria-valuemax': String(maxLag), 'aria-valuenow': String(Number(p.lag) || 0), 'aria-label': `${g} partition ${p.partition} lag` },
            h('div', { class: 'meter-fill', style: { width: `${((Number(p.lag) || 0) / maxLag) * 100}%` } })),
          h('span', { class: 'num' }, fmt(p.lag))))));
    })));
  }

  function renderPlatforms(rows) {
    if (!platChart) { plat.body.removeAttribute('aria-busy'); plat.body.replaceChildren(); platChart = makeColumnChart(plat.body, { height: 210, labels: 'all', caption: 'Hits by platform per day, last 7 days', legend: true }); }
    const byDay = {};
    const seen = new Set();
    for (const r of rows || []) {
      const p = PLATFORMS.includes(r.platform) ? r.platform : 'other';
      seen.add(p);
      const day = String(r.day);
      byDay[day] = byDay[day] || {};
      byDay[day][p] = (byDay[day][p] || 0) + (Number(r.hits) || 0);
    }
    const days = [];
    const now = new Date();
    for (let i = 6; i >= 0; i--) days.push(utcDayKey(new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate() - i))));
    const cats = days.map((d) => {
      const dt = new Date(`${d}T00:00:00Z`);
      return { label: dt.toLocaleDateString(undefined, { weekday: 'short', day: 'numeric', timeZone: 'UTC' }), title: dt.toLocaleDateString(undefined, { dateStyle: 'medium', timeZone: 'UTC' }), values: byDay[d] || {} };
    });
    const series = PLATFORMS.map((p) => ({ key: p, name: PLATFORM_LABEL[p], color: PLATFORM_COLOR[p] }));
    if (seen.has('other')) series.push({ key: 'other', name: 'Other', color: PLATFORM_COLOR.other });
    platChart.update(cats, series);
  }

  function renderHistogram(rows) {
    if (!histChart) { hist.body.removeAttribute('aria-busy'); hist.body.replaceChildren(); histChart = makeColumnChart(hist.body, { height: 210, labels: 'max', caption: 'Hits per interest-score bucket, last 7 days' }); }
    const cats = (rows || []).map((r) => ({ label: String(r.bucket), title: `Score ${r.bucket}`, values: { count: Number(r.count) || 0 } }));
    histChart.update(cats, [{ key: 'count', name: 'Hits', color: COLOR.s1 }]);
  }

  function renderTop(rows) {
    top.body.removeAttribute('aria-busy');
    if (!rows || !rows.length) { top.body.replaceChildren(emptyState('No new hosts today yet', 'The leaderboard fills as hits arrive.')); return; }
    top.body.replaceChildren(hbars(rows, {
      name: (r) => r.name || r.program_id,
      value: (r) => r.new_hosts,
      href: (r) => hashFor('programs', r.program_id, ''),
      prefix: (r, i) => [h('span', { class: 'hbar-rank' }, String(i + 1)), platformTag(r.platform)],
    }));
  }

  function renderVerification(v) {
    ver.body.removeAttribute('aria-busy');
    if (!v || v.error) { ver.body.replaceChildren(emptyState('No verification data', v && v.error ? String(v.error) : 'Start the verifier worker.')); return; }
    const l = v.last_60_min || {};
    const ratio = isNum(l.renewal_ratio) ? `${Math.round(l.renewal_ratio * 100)}% renewals` : 'no decisions yet';
    const paused = Array.isArray(v.paused_sources) ? v.paused_sources : [];
    const nov = v.hits_by_novelty_24h || {};
    ver.body.replaceChildren(h('div', { class: 'stack' },
      h('div', { class: 'stat-row' },
        stat('Candidates', fmt(l.candidates)), stat('New hostnames', fmt(l.new_hits)), stat('Renewals filtered', fmt(l.renewals)),
        stat('Waiting for retry', fmt(v.retry_queue))),
      h('p', { class: 'muted small' },
        `First sightings are checked against CT history (${String(v.sources || '')}). A certificate for the same name older than ${fmt(v.novelty_window_hours)} h makes it a renewal, not a hit: ${ratio}. Hits in the last 24 h: ${fmt(nov.new || 0)} new, ${fmt(nov.unverified || 0)} unverified, ${fmt(nov.unchecked || 0)} unchecked (from before the check existed).`),
      paused.length ? h('div', { class: 'chips' }, paused.map((x) => {
        const until = parseTs(x.until);
        return badge(`${x.source} paused${until ? ' until ' + fmtAbs(until) : ''}`, 'warn', 'alert', 'Rate limited or unavailable: candidates wait in the retry queue');
      })) : null));
  }

  function renderLatency(l) {
    lat.body.removeAttribute('aria-busy');
    if (!l || !isNum(l.sample) || Number(l.sample) === 0) { lat.body.replaceChildren(emptyState('No latency samples')); return; }
    lat.body.replaceChildren(h('div', { class: 'stack' },
      h('div', { class: 'stat-row' }, stat('p50', fmtMs(l.p50_ms)), stat('p95', fmtMs(l.p95_ms)), stat('max', fmtMs(l.max_ms))),
      h('p', { class: 'muted small' }, `Time from the CT log timestamp to detection, over ${fmt(l.sample)} hits.`)));
  }

  function renderSync(sy, totals) {
    sync.body.removeAttribute('aria-busy');
    if (!sy) { sync.body.replaceChildren(emptyState('No scope sync recorded yet', 'Run one now with the button above.')); return; }
    const http = sy.http && typeof sy.http === 'object' ? Object.entries(sy.http) : [];
    const skipped = sy.skipped && typeof sy.skipped === 'object' ? Object.values(sy.skipped).reduce((a, b) => a + (Number(b) || 0), 0) : null;
    sync.body.replaceChildren(h('div', { class: 'stack' },
      kv([
        ['Finished', timeEl(sy.at)],
        ['Index version', isNum(sy.version) ? `v${sy.version}` : null],
        ['Programs', isNum(sy.programs) ? `${fmt(sy.programs)}${isNum(sy.inactive) ? ` (${fmt(sy.inactive)} inactive)` : ''}` : null],
        ['Rules', isNum(sy.rules_in) ? `${fmt(sy.rules_in)} in · ${fmt(sy.rules_out)} out` : null],
        ['Indexed', isNum(sy.indexed_rules) ? fmt(sy.indexed_rules) : null],
        ['Changes', isNum(sy.changes) ? `${fmt(sy.changes)} this run · ${fmt(totals && totals.scope_changes_7d)} in 7 days` : null],
        ['Skipped assets', skipped !== null ? fmt(skipped) : null],
        ['Duration', isNum(sy.seconds) ? `${nf1.format(sy.seconds)} s` : null],
      ]),
      http.length ? h('div', { class: 'chips' }, http.map(([p, code]) => {
        const c = Number(code);
        return badge(`${platformLabel(p)} ${code}`, c === 200 || c === 304 ? 'good' : 'bad', c === 200 || c === 304 ? 'check' : 'x-circle', c === 304 ? 'Not modified since the previous sync' : null);
      })) : null));
  }

  async function refresh({ silent } = {}) {
    if (!silent && st.data) root.querySelector('.grid').classList.add('is-refreshing');
    try {
      const d = await api('/overview', { signal: ctx.signal });
      if (!d) return false;
      st.data = d;
      errBox.replaceChildren();
      const g = parseTs(d.generated_at);
      generated.replaceChildren(g ? h('span', null, 'Server snapshot ', timeEl(d.generated_at)) : '');
      renderHealth(d.health);
      renderTiles(d);
      if (!st.paused) applySeries(d.throughput && d.throughput.series);
      renderLag(d.consumer_lag);
      renderPlatforms(d.hits_by_platform_7d);
      renderHistogram(d.score_histogram);
      renderTop(d.top_programs_today);
      renderLatency(d.latency);
      renderVerification(d.verification);
      renderSync(d.last_scope_sync, d.totals);
      return true;
    } catch (e) {
      if (isAbort(e)) return false;
      errBox.replaceChildren(h('div', { class: 'inline-error', role: 'alert' }, icon('x-circle'),
        h('span', null, `Overview refresh failed: ${errMsg(e)}${st.data ? '. Showing the last good snapshot.' : ''}`),
        h('button', { type: 'button', class: 'btn btn-secondary btn-xs', style: { marginLeft: 'auto' }, onclick: () => runRefresh(false) }, 'Retry')));
      if (!st.data) {
        for (const c of [lag, plat, hist, top, lat, sync]) { c.body.removeAttribute('aria-busy'); c.body.replaceChildren(emptyState('No data')); }
        thr.body.replaceChildren(errorState(e, () => runRefresh(false)));
      }
      return false;
    } finally {
      const grid = root.querySelector('.grid');
      if (grid) grid.classList.remove('is-refreshing');
    }
  }

  return {
    refresh,
    tick,
    unmount() {
      bus.removeEventListener('stats', onStats);
      if (chart) chart.destroy();
      if (platChart) platChart.destroy();
      if (histChart) histChart.destroy();
    },
  };
}

/* ---------- 2. Live ---------- */
function LiveView(root, ctx) {
  const f = { min_score: ctx.query.get('min_score') || '', platform: ctx.query.get('platform') || '', q: ctx.query.get('q') || '' };
  let paused = false;
  let pending = 0;

  const pauseBtn = h('button', { type: 'button', class: 'btn btn-ghost btn-sm', 'aria-pressed': 'false' }, icon('pause'), 'Pause');
  const summary = h('span', { class: 'summary', role: 'status', 'aria-live': 'off' });
  const setF = (k) => (v) => { f[k] = v; ctx.setQuery(f); renderAll(); };
  const filters = h('div', { class: 'filters' },
    fNumber('Min score', f.min_score, setF('min_score'), { placeholder: '0' }),
    fSelect('Platform', f.platform, PLATFORM_OPTIONS, setF('platform')),
    fSearch('Host or program', f.q, setF('q'), 'e.g. staging, netflix'),
    h('div', { class: 'spacer' }), summary, pauseBtn);

  const tbody = h('tbody');
  const cols = [
    { label: 'Detected', cell: (r) => timeEl(r.detected_at) },
    { label: 'Score', cell: (r) => scoreBadge(r.score) },
    { label: 'Novelty', cell: (r) => noveltyBadge(r.novelty) },
    { label: 'Host', cls: 'host', cell: (r) => h('a', { href: detailHref('live', hitId(r)) }, r.host || '—') },
    { label: 'Program', cls: 'col-wide', cell: (r) => (r.program_id ? h('a', { href: hashFor('programs', r.program_id, '') }, r.program_name || r.program_id) : '—') },
    { label: 'Platform', cell: (r) => platformTag(r.platform) },
    { label: 'Type', cell: (r) => (r.type === 'wildcard_namespace' ? badge('wildcard', 'info') : badge(r.type || 'host')) },
    { label: 'Rule', cell: (r) => ruleView(r.matched_rule) },
    { label: 'Latency', num: true, cell: (r) => fmtMs(r.latency_ms) },
  ];
  const tableEl = h('div', { class: 'table-wrap' }, h('table', { class: 'table' },
    h('caption', { class: 'visually-hidden' }, 'Live hits, newest first'),
    h('thead', null, h('tr', null, cols.map((c) => h('th', { scope: 'col', class: c.num ? 'num' : null }, c.label)))), tbody));
  const emptyRow = () => h('tr', { class: 'empty-row' }, h('td', { colspan: cols.length },
    state.live.length ? emptyState('No live hit matches the filters', `${fmt(state.live.length)} hits are buffered.`) : emptyState('Waiting for hits…', 'New in-scope hosts appear here the moment they are detected.')));

  pauseBtn.addEventListener('click', () => {
    paused = !paused;
    pauseBtn.setAttribute('aria-pressed', String(paused));
    pauseBtn.replaceChildren(icon(paused ? 'play' : 'pause'), paused ? 'Resume' : 'Pause');
    if (!paused) { pending = 0; renderAll(); } else updateSummary();
  });

  root.append(h('section', { class: 'card glass' },
    h('div', { class: 'card-head' }, h('h2', { class: 'card-title' }, icon('activity'), 'Live firehose'),
      h('span', { class: 'card-sub' }, `Newest first, capped at ${LIVE_CAP} rows. Streamed from hits.live over SSE.`)),
    filters, tableEl));

  const rowClick = (r) => { location.hash = detailHref('live', hitId(r)); };
  const matches = (hit) => {
    if (f.min_score !== '' && (Number(hit.score) || 0) < Number(f.min_score)) return false;
    if (f.platform && hit.platform !== f.platform) return false;
    if (f.q) {
      const q = f.q.toLowerCase();
      if (!`${hit.host || ''} ${hit.program_name || ''} ${hit.program_id || ''}`.toLowerCase().includes(q)) return false;
    }
    return true;
  };

  function updateSummary() {
    const now = Date.now();
    const lastMin = state.arrivals.filter((t) => now - t < 60000).length;
    const shown = tbody.querySelectorAll('tr:not(.empty-row)').length;
    summary.textContent = `${fmt(shown)} shown · ${fmt(lastMin)} in the last minute${paused ? ` · paused, ${fmt(pending)} new` : ''}`;
  }

  function renderAll() {
    const rows = state.live.filter(matches);
    tbody.replaceChildren(...(rows.length ? rows.map((r) => tableRow(cols, r, { rowClick })) : [emptyRow()]));
    updateSummary();
  }

  const onHit = (ev) => {
    if (paused) { pending++; updateSummary(); return; }
    const hit = ev.detail;
    if (matches(hit)) {
      const empty = tbody.querySelector('.empty-row');
      if (empty) empty.remove();
      tbody.prepend(tableRow(cols, hit, { rowClick, rowClass: () => (reduceMotion.matches ? '' : 'row-new') }));
      while (tbody.rows.length > LIVE_CAP) tbody.lastElementChild.remove();
    }
    updateSummary();
  };
  bus.addEventListener('hit', onHit);
  const t = setInterval(updateSummary, 5000);

  return {
    async refresh() { if (!paused) renderAll(); return true; },
    unmount() { bus.removeEventListener('hit', onHit); clearInterval(t); },
  };
}

/* ---------- 3. Hits ---------- */
function HitsView(root, ctx) {
  const q = ctx.query;
  const f = { q: q.get('q') || '', platform: q.get('platform') || '', program_id: q.get('program_id') || '', min_score: q.get('min_score') || '', type: q.get('type') || '', novelty: q.get('novelty') || '' };
  let items = []; let next = null; let seq = 0;
  const setF = (k) => (v) => { f[k] = v; ctx.setQuery(f); load(true, false); };
  const summary = h('span', { class: 'summary', role: 'status' });
  root.append(h('div', { class: 'filters' },
    fSearch('Host contains', f.q, setF('q'), 'e.g. staging'),
    fSelect('Platform', f.platform, PLATFORM_OPTIONS, setF('platform')),
    fText('Program ID', f.program_id, setF('program_id'), 'hackerone:…'),
    fNumber('Min score', f.min_score, setF('min_score'), { placeholder: '0' }),
    fSelect('Type', f.type, [['', 'Any type'], ['host', 'Host'], ['wildcard_namespace', 'Wildcard namespace']], setF('type')),
    fSelect('Novelty', f.novelty, [['', 'Any'], ['new', 'New (verified)'], ['unverified', 'Unverified'], ['unchecked', 'Unchecked (old)']], setF('novelty')),
    h('div', { class: 'spacer' }), summary));
  const body = h('div', { class: 'card-body' });
  const foot = h('div', { class: 'table-foot' });
  root.append(h('section', { class: 'card glass' }, body, foot));
  loading(body, skeletonLines(10));

  const cols = [
    { label: 'Detected', cell: (r) => timeEl(r.detected_at) },
    { label: 'Score', cell: (r) => scoreBadge(r.score) },
    { label: 'Novelty', cell: (r) => noveltyBadge(r.novelty) },
    { label: 'Host', cls: 'host', cell: (r) => h('a', { href: detailHref('hits', hitId(r)) }, r.host || '—') },
    { label: 'Type', cell: (r) => (r.type === 'wildcard_namespace' ? badge('wildcard', 'info') : badge(r.type || 'host')) },
    { label: 'Program', cls: 'col-wide', cell: (r) => (r.program_id ? h('a', { href: hashFor('programs', r.program_id, '') }, r.program_name || r.program_id) : '—') },
    { label: 'Platform', cell: (r) => platformTag(r.platform) },
    { label: 'Rule', cell: (r) => ruleView(r.matched_rule) },
    { label: 'Latency', num: true, cell: (r) => fmtMs(r.latency_ms) },
  ];
  const rowClick = (r) => { location.hash = detailHref('hits', hitId(r)); };

  function render() {
    body.removeAttribute('aria-busy');
    if (!items.length) {
      body.replaceChildren(emptyState('No hits match these filters', Object.values(f).some(Boolean) ? 'Try removing a filter.' : 'Hits appear as soon as the matcher finds in-scope hosts.'));
    } else body.replaceChildren(table(cols, items, { rowClick, caption: 'Hits, newest first' }));
    summary.textContent = `${fmt(items.length)} loaded${next ? ', more available' : ''}`;
    foot.replaceChildren(next ? h('button', { type: 'button', class: 'btn btn-secondary btn-sm', onclick: (ev) => loadMore(ev.currentTarget) }, 'Load more') : h('span', { class: 'muted small' }, items.length ? 'End of results' : ''));
  }

  async function load(reset, silent) {
    const my = ++seq;
    if (!silent && items.length) body.classList.add('is-refreshing');
    try {
      const res = await api('/hits', { params: { ...f, limit: 50 }, signal: ctx.signal });
      if (my !== seq) return false;
      items = (res && Array.isArray(res.items)) ? res.items : [];
      next = (res && res.next_cursor) || null;
      items.forEach(cacheHit);
      render();
      return true;
    } catch (e) {
      if (isAbort(e) || my !== seq) return false;
      body.removeAttribute('aria-busy');
      if (silent && items.length) { toast('Hits refresh failed', 'error', errMsg(e)); return false; }
      body.replaceChildren(errorState(e, () => load(true, false)));
      foot.replaceChildren();
      return false;
    } finally { if (my === seq) body.classList.remove('is-refreshing'); }
  }

  async function loadMore(btn) {
    if (!next) return;
    const my = ++seq;
    btn.disabled = true;
    btn.replaceChildren(icon('refresh', 'icon spin'), 'Loading…');
    try {
      const res = await api('/hits', { params: { ...f, limit: 50, cursor: next }, signal: ctx.signal });
      if (my !== seq) return;
      const more = (res && Array.isArray(res.items)) ? res.items : [];
      more.forEach(cacheHit);
      items = items.concat(more);
      next = (res && res.next_cursor) || null;
      render();
    } catch (e) {
      if (isAbort(e)) return;
      toast('Could not load more hits', 'error', errMsg(e));
      btn.disabled = false; btn.replaceChildren('Load more');
    }
  }

  return {
    // auto-refresh only while the first page is shown, so "Load more" results are not thrown away
    refresh: ({ silent } = {}) => ((silent && items.length > 50) ? Promise.resolve(false) : load(true, silent)),
  };
}

/* ---------- 4. Programs ---------- */
function ProgramsView(root, ctx) {
  const q = ctx.query;
  const f = { q: q.get('q') || '', platform: q.get('platform') || '', active: q.get('active') || '', bounty: q.get('bounty') || '', sort: q.get('sort') || 'hits', page: Math.max(1, Number(q.get('page')) || 1) };
  const SIZE = 25;
  let data = null; let seq = 0;
  const setF = (k) => (v) => { f[k] = v; if (k !== 'page') f.page = 1; ctx.setQuery(f); load(false); };
  const sortSel = fSelect('Sort by', f.sort, [['hits', 'Most hits'], ['last_hit', 'Latest hit'], ['synced', 'Recently synced'], ['name', 'Name']], setF('sort'));
  const summary = h('span', { class: 'summary', role: 'status' });
  root.append(h('div', { class: 'filters' },
    fSearch('Name', f.q, setF('q'), 'Program name'),
    fSelect('Platform', f.platform, PLATFORM_OPTIONS, setF('platform')),
    fSelect('Status', f.active, BOOL_OPTIONS('Active', 'Inactive'), setF('active')),
    fSelect('Bounty', f.bounty, BOOL_OPTIONS('Pays bounties', 'No bounty (VDP)'), setF('bounty')),
    sortSel, h('div', { class: 'spacer' }), summary));
  const body = h('div', { class: 'card-body' });
  const foot = h('div', { class: 'table-foot' });
  root.append(h('section', { class: 'card glass' }, body, foot));
  loading(body, skeletonLines(12));

  const sortHeader = (label, key) => h('button', { type: 'button', class: 'th-sort', 'aria-pressed': String(f.sort === key), title: `Sort by ${label.toLowerCase()}`,
    onclick: () => { f.sort = key; f.page = 1; sortSel.querySelector('select').value = key; ctx.setQuery(f); load(false); } }, label, icon('sort'));

  function render() {
    body.removeAttribute('aria-busy');
    const items = (data && Array.isArray(data.items)) ? data.items : [];
    const total = Number(data && data.total) || 0;
    const pages = Math.max(1, Math.ceil(total / SIZE));
    summary.textContent = `${fmt(total)} programs`;
    if (!items.length) body.replaceChildren(emptyState('No programs match these filters'));
    else {
      body.replaceChildren(table([
        { header: sortHeader('Name', 'name'), cls: 'col-wide', cell: (r) => h('a', { href: detailHref('programs', r.id) }, r.name || r.id) },
        { label: 'Platform', cell: (r) => platformTag(r.platform) },
        { label: 'Bounty', cell: (r) => (r.offers_bounty ? badge(isNum(r.max_bounty) ? `up to $${fmtC(r.max_bounty)}` : 'Bounty', 'good') : badge('VDP')) },
        { label: 'Status', cell: (r) => (r.active === false ? badge('Inactive', 'bad') : badge('Active', 'good')) },
        { label: 'In', num: true, cell: (r) => fmt(r.rules_in_count) },
        { label: 'Out', num: true, cell: (r) => fmt(r.rules_out_count) },
        { header: sortHeader('Hits', 'hits'), num: true, cell: (r) => fmt(r.hits_total) },
        { header: sortHeader('Last hit', 'last_hit'), cell: (r) => timeEl(r.last_hit_at) },
        { header: sortHeader('Synced', 'synced'), cell: (r) => timeEl(r.synced_at) },
      ], items, { rowClick: (r) => { location.hash = detailHref('programs', r.id); }, caption: 'Programs' }));
    }
    const prev = h('button', { type: 'button', class: 'btn btn-ghost btn-sm', disabled: f.page <= 1, 'aria-label': 'Previous page', onclick: () => setF('page')(f.page - 1) }, icon('chevron-left'), 'Prev');
    const nextB = h('button', { type: 'button', class: 'btn btn-ghost btn-sm', disabled: f.page >= pages, 'aria-label': 'Next page', onclick: () => setF('page')(f.page + 1) }, 'Next', icon('chevron-right'));
    foot.replaceChildren(h('span', { class: 'muted small' }, `Page ${fmt(f.page)} of ${fmt(pages)}`), h('div', { class: 'pager' }, prev, nextB));
  }

  async function load(silent) {
    const my = ++seq;
    if (!silent && data) body.classList.add('is-refreshing');
    try {
      const res = await api('/programs', { params: { ...f, size: SIZE }, signal: ctx.signal });
      if (my !== seq) return false;
      data = res || { items: [], total: 0 };
      render();
      return true;
    } catch (e) {
      if (isAbort(e) || my !== seq) return false;
      body.removeAttribute('aria-busy');
      if (silent && data) { toast('Programs refresh failed', 'error', errMsg(e)); return false; }
      body.replaceChildren(errorState(e, () => load(false)));
      return false;
    } finally { if (my === seq) body.classList.remove('is-refreshing'); }
  }
  return { refresh: ({ silent } = {}) => load(silent) };
}

/* ---------- 5. Hunters ---------- */
function HuntersView(root, ctx) {
  const q = ctx.query;
  const f = { q: q.get('q') || '', page: Math.max(1, Number(q.get('page')) || 1) };
  const SIZE = 25;
  let data = null; let seq = 0;
  const setF = (k) => (v) => { f[k] = v; if (k !== 'page') f.page = 1; ctx.setQuery(f); load(false); };
  const summary = h('span', { class: 'summary', role: 'status' });
  root.append(h('div', { class: 'filters' }, fSearch('Handle or email', f.q, setF('q'), 'Search hunters'), h('div', { class: 'spacer' }), summary));
  const body = h('div', { class: 'card-body' });
  const foot = h('div', { class: 'table-foot' });
  root.append(h('section', { class: 'card glass' }, body, foot));
  loading(body, skeletonLines(8));

  async function del(r, btn) {
    const n = Number(r.watchlists_count) || 0;
    const handle = String(r.handle || r.id);
    const ok = await confirmDialog({
      title: `Delete hunter "${handle}"?`,
      body: [
        `This permanently deletes the account "${handle}" and invalidates its API key.`,
        n ? `It also deletes the ${fmt(n)} watchlist${n === 1 ? '' : 's'} owned by this hunter, so their webhook alerts and feeds stop immediately.` : 'This hunter owns no watchlists.',
        'This cannot be undone.',
      ],
      okLabel: 'Delete hunter',
    });
    if (!ok) return;
    btn.disabled = true;
    try {
      await api(`/hunters/${enc(r.id)}`, { method: 'DELETE' });
      toast(`Hunter "${handle}" deleted`, 'ok', n ? `${fmt(n)} watchlist${n === 1 ? '' : 's'} removed with it.` : null);
      load(false);
    } catch (e) {
      if (!isAbort(e)) toast(`Could not delete "${handle}"`, 'error', errMsg(e));
      btn.disabled = false;
    }
  }

  function render() {
    body.removeAttribute('aria-busy');
    const items = (data && Array.isArray(data.items)) ? data.items : [];
    const total = Number(data && data.total) || 0;
    const pages = Math.max(1, Math.ceil(total / SIZE));
    summary.textContent = `${fmt(total)} hunters`;
    if (!items.length) body.replaceChildren(emptyState(f.q ? 'No hunter matches the search' : 'No hunters registered yet'));
    else {
      body.replaceChildren(table([
        { label: 'Handle', cell: (r) => h('strong', null, r.handle || '—') },
        { label: 'Email', cell: (r) => (r.email ? h('span', { class: 'break' }, r.email) : h('span', { class: 'muted' }, '—')) },
        { label: 'Key prefix', cell: (r) => (r.api_key_prefix ? h('span', { class: 'mono' }, r.api_key_prefix) : '—') },
        { label: 'Watchlists', num: true, cell: (r) => (Number(r.watchlists_count) ? h('a', { href: hashFor('watchlists', null, `owner_id=${enc(r.id)}`) }, fmt(r.watchlists_count)) : '0') },
        { label: 'Created', cell: (r) => timeEl(r.created_at) },
        { label: 'Updated', cell: (r) => timeEl(r.updated_at) },
        { label: '', cell: (r) => h('div', { class: 'row-actions' }, h('button', { type: 'button', class: 'btn btn-danger-ghost btn-xs', 'aria-label': `Delete hunter ${r.handle || r.id}`, onclick: (ev) => del(r, ev.currentTarget) }, icon('trash'), 'Delete')) },
      ], items, { caption: 'Hunters' }));
    }
    foot.replaceChildren(h('span', { class: 'muted small' }, `Page ${fmt(f.page)} of ${fmt(pages)}`), h('div', { class: 'pager' },
      h('button', { type: 'button', class: 'btn btn-ghost btn-sm', disabled: f.page <= 1, onclick: () => setF('page')(f.page - 1) }, icon('chevron-left'), 'Prev'),
      h('button', { type: 'button', class: 'btn btn-ghost btn-sm', disabled: f.page >= pages, onclick: () => setF('page')(f.page + 1) }, 'Next', icon('chevron-right'))));
  }

  async function load(silent) {
    const my = ++seq;
    if (!silent && data) body.classList.add('is-refreshing');
    try {
      const res = await api('/hunters', { params: { ...f, size: SIZE }, signal: ctx.signal });
      if (my !== seq) return false;
      data = res || { items: [], total: 0 };
      render();
      return true;
    } catch (e) {
      if (isAbort(e) || my !== seq) return false;
      body.removeAttribute('aria-busy');
      if (silent && data) { toast('Hunters refresh failed', 'error', errMsg(e)); return false; }
      body.replaceChildren(errorState(e, () => load(false)));
      return false;
    } finally { if (my === seq) body.classList.remove('is-refreshing'); }
  }
  return { refresh: ({ silent } = {}) => load(silent) };
}

/* ---------- 6. Watchlists ---------- */
function WatchlistsView(root, ctx) {
  const q = ctx.query;
  const f = { owner_id: q.get('owner_id') || '', active: q.get('active') || '', q: q.get('q') || '' };
  let items = null; let seq = 0;
  const setServer = (k) => (v) => { f[k] = v; ctx.setQuery(f); load(false); };
  const setLocal = (v) => { f.q = v; ctx.setQuery(f); render(); };
  const summary = h('span', { class: 'summary', role: 'status' });
  root.append(h('div', { class: 'filters' },
    fSearch('Name or owner', f.q, setLocal, 'Filter loaded watchlists'),
    fText('Owner ID', f.owner_id, setServer('owner_id'), 'hunter id'),
    fSelect('Status', f.active, BOOL_OPTIONS('Active', 'Paused'), setServer('active')),
    h('div', { class: 'spacer' }), summary));
  const body = h('div', { class: 'card-body' });
  root.append(h('section', { class: 'card glass' }, body));
  loading(body, skeletonLines(8));

  function filtersSummary(w) {
    const chips = [];
    const pids = Array.isArray(w.program_ids) ? w.program_ids : [];
    const plats = Array.isArray(w.platforms) ? w.platforms : [];
    const kws = Array.isArray(w.keywords) ? w.keywords : [];
    chips.push(badge(pids.length ? `${fmt(pids.length)} program${pids.length === 1 ? '' : 's'}` : 'all programs', '', null, pids.length ? pids.slice(0, 20).join(', ') : null));
    if (plats.length) chips.push(badge(plats.map(platformLabel).join(', ')));
    if (kws.length) chips.push(badge(`keywords: ${kws.slice(0, 3).join(', ')}${kws.length > 3 ? ` +${kws.length - 3}` : ''}`, '', null, kws.join(', ')));
    if (isNum(w.min_score) && Number(w.min_score) > 0) chips.push(badge(`score ≥ ${w.min_score}`));
    if (w.include_scope_changes) chips.push(badge('scope changes', 'info'));
    return h('div', { class: 'chips' }, chips);
  }

  async function toggle(w, sw) {
    const nextVal = sw.getAttribute('aria-checked') !== 'true';
    sw.disabled = true;
    try {
      const upd = await api(`/watchlists/${enc(w.id)}`, { method: 'PATCH', body: { active: nextVal } });
      if (upd && typeof upd === 'object') Object.assign(w, upd); else w.active = nextVal;
      sw.setAttribute('aria-checked', String(!!w.active));
      toast(`Watchlist "${w.name}" ${w.active ? 'activated' : 'paused'}`, 'ok');
    } catch (e) {
      if (!isAbort(e)) toast(`Could not update "${w.name}"`, 'error', errMsg(e));
      sw.setAttribute('aria-checked', String(!!w.active));
    } finally { sw.disabled = false; }
  }

  async function sendTest(w, btn) {
    btn.disabled = true;
    btn.replaceChildren(icon('refresh', 'icon spin'), 'Sending…');
    try {
      const res = await api(`/watchlists/${enc(w.id)}/test`, { method: 'POST' });
      const d = (res && res.delivery) || res || {};
      const code = d.status_code;
      const ok = isNum(code) && code >= 200 && code < 300;
      const detail = [`HTTP ${isNum(code) ? code : 'no response'}`, d.error ? String(d.error).slice(0, 160) : null, isNum(d.attempt) ? `attempt ${d.attempt}` : null].filter(Boolean).join(' · ');
      toast(ok ? `Test delivered to "${w.name}"` : `Test delivery to "${w.name}" failed`, ok ? 'ok' : 'error', detail);
    } catch (e) {
      if (!isAbort(e)) toast(`Could not send a test to "${w.name}"`, 'error', errMsg(e));
    } finally {
      btn.disabled = !w.webhook;
      btn.replaceChildren(icon('send'), 'Send test');
    }
  }

  function render() {
    if (items === null) return;
    body.removeAttribute('aria-busy');
    const needle = f.q.toLowerCase();
    const rows = needle ? items.filter((w) => `${w.name || ''} ${w.owner_handle || ''} ${w.owner_id || ''}`.toLowerCase().includes(needle)) : items;
    summary.textContent = `${fmt(rows.length)} of ${fmt(items.length)} watchlists`;
    if (!rows.length) { body.replaceChildren(emptyState(items.length ? 'No watchlist matches the filter' : 'No watchlists yet')); return; }
    body.replaceChildren(table([
      { label: 'Name', cell: (w) => h('div', null, h('strong', null, w.name || '—'), h('div', { class: 'mono muted small' }, w.id)) },
      { label: 'Owner', cls: 'nowrap', cell: (w) => (w.owner_handle ? h('a', { href: hashFor('hunters', null, `q=${enc(w.owner_handle)}`) }, w.owner_handle) : h('span', { class: 'mono muted' }, w.owner_id || '—')) },
      { label: 'Filters', cell: filtersSummary },
      { label: 'Webhook', cls: 'nowrap', cell: (w) => (w.webhook ? h('div', null, badge(w.webhook.format || 'generic', 'info'), ' ', h('span', { class: 'mono small' }, w.webhook.url_masked || '')) : h('span', { class: 'muted' }, 'none')) },
      { label: 'Active', cell: (w) => {
        const sw = h('button', { type: 'button', class: 'switch', role: 'switch', 'aria-checked': String(!!w.active), 'aria-label': `Active: ${w.name}` });
        sw.addEventListener('click', () => toggle(w, sw));
        return sw;
      } },
      { label: 'Deliv. 24h', num: true, cell: (w) => fmt(w.deliveries_24h) },
      { label: 'Failed 24h', num: true, cell: (w) => (Number(w.failures_24h) > 0 ? badge(fmt(w.failures_24h), 'bad', 'alert') : fmt(w.failures_24h)) },
      { label: 'Last delivery', cell: (w) => timeEl(w.last_delivery_at) },
      { label: '', cell: (w) => h('div', { class: 'row-actions' },
        h('button', { type: 'button', class: 'btn btn-ghost btn-xs', disabled: !w.webhook, title: w.webhook ? 'Send a fake hit to the webhook' : 'No webhook configured', onclick: (ev) => sendTest(w, ev.currentTarget) }, icon('send'), 'Send test'),
        h('a', { class: 'btn btn-ghost btn-xs', href: hashFor('deliveries', null, `watchlist_id=${enc(w.id)}`) }, 'Log')) },
    ], rows, { caption: 'Watchlists' }));
  }

  async function load(silent) {
    const my = ++seq;
    if (!silent && items) body.classList.add('is-refreshing');
    try {
      const res = await api('/watchlists', { params: { owner_id: f.owner_id, active: f.active }, signal: ctx.signal });
      if (my !== seq) return false;
      items = (res && Array.isArray(res.items)) ? res.items : [];
      render();
      return true;
    } catch (e) {
      if (isAbort(e) || my !== seq) return false;
      body.removeAttribute('aria-busy');
      if (silent && items) { toast('Watchlists refresh failed', 'error', errMsg(e)); return false; }
      body.replaceChildren(errorState(e, () => load(false)));
      return false;
    } finally { if (my === seq) body.classList.remove('is-refreshing'); }
  }
  return {
    refresh: ({ silent } = {}) => {
      // do not re-render under the pointer while a toggle/test request is in flight
      if (silent && body.querySelector('button:disabled.switch, .btn .spin')) return Promise.resolve(false);
      return load(silent);
    },
  };
}

/* ---------- 7. Deliveries ---------- */
function DeliveriesView(root, ctx) {
  const q = ctx.query;
  const f = { watchlist_id: q.get('watchlist_id') || '', status: q.get('status') || '', limit: q.get('limit') || '100' };
  let data = null; let seq = 0;
  const setF = (k) => (v) => { f[k] = v; ctx.setQuery(f); load(false); };
  const tiles = h('div', { class: 'tiles' });
  const codes = card({ title: 'By status code, last 24 h', ic: 'layers', minHeight: 60 });
  const summary = h('span', { class: 'summary', role: 'status' });
  const body = h('div', { class: 'card-body' });
  root.append(h('div', { class: 'stack' }, tiles, codes.el,
    h('div', null,
      h('div', { class: 'filters' },
        fSelect('Status', f.status, [['', 'All'], ['ok', 'OK (2xx)'], ['failed', 'Failed']], setF('status')),
        fText('Watchlist ID', f.watchlist_id, setF('watchlist_id'), 'any'),
        fSelect('Rows', f.limit, [['50', '50'], ['100', '100'], ['250', '250'], ['500', '500']], setF('limit')),
        h('div', { class: 'spacer' }), summary),
      h('section', { class: 'card glass' }, body))));
  loading(body, skeletonLines(10));
  tiles.append(...[0, 1, 2, 3].map(() => h('div', { class: 'tile glass' }, skeletonLines(2))));
  loading(codes.body, skeletonLines(2));

  function render() {
    body.removeAttribute('aria-busy');
    codes.body.removeAttribute('aria-busy');
    const sm = (data && data.summary) || {};
    const total = Number(sm.total_24h) || 0;
    const okN = Number(sm.ok_24h) || 0;
    const failN = Number(sm.failed_24h) || 0;
    const tile = (label, ic, value, sub, cls) => h('div', { class: `tile glass${cls ? ' ' + cls : ''}` }, h('div', { class: 'tile-label' }, icon(ic), label), h('div', { class: 'tile-value', title: fmt(value) }, typeof value === 'string' ? value : fmtC(value)), h('div', { class: 'tile-sub' }, sub));
    tiles.replaceChildren(
      tile('Attempts (24 h)', 'send', total, 'webhook POSTs incl. retries'),
      tile('Delivered (24 h)', 'check-circle', okN, '2xx responses'),
      tile('Failed (24 h)', 'x-circle', failN, 'non-2xx, network or blocked', failN > 0 ? 'tile--bad' : ''),
      tile('Success rate', 'activity', total ? `${nf1.format((okN / total) * 100)}%` : '—', 'last 24 h'));
    const by = Array.isArray(sm.by_status) ? sm.by_status : [];
    codes.body.replaceChildren(by.length ? h('div', { class: 'chips' }, by.map((b) => h('span', { class: 'plat' }, statusCodeBadge(b.status_code), h('span', { class: 'num' }, fmt(b.count))))) : h('p', { class: 'muted' }, 'No deliveries in the last 24 hours.'));
    const items = (data && Array.isArray(data.items)) ? data.items : [];
    summary.textContent = `${fmt(items.length)} rows`;
    if (!items.length) { body.replaceChildren(emptyState('No deliveries match these filters')); return; }
    body.replaceChildren(table([
      { label: 'When', cell: (r) => timeEl(r.at) },
      { label: 'Watchlist', cell: (r) => h('a', { href: hashFor('deliveries', null, `watchlist_id=${enc(r.watchlist_id || '')}`), title: r.watchlist_id || '' }, r.watchlist_name || r.watchlist_id || '—') },
      { label: 'Hit', cell: (r) => (r.hit_id ? h('a', { class: 'mono small', href: hashFor('hits', String(r.hit_id), '') }, String(r.hit_id).slice(0, 12)) : '—') },
      { label: 'Attempt', num: true, cell: (r) => fmt(r.attempt) },
      { label: 'Status', cell: (r) => statusCodeBadge(r.status_code) },
      { label: 'Error', cls: 'truncate', cell: (r) => (r.error ? h('span', { title: String(r.error) }, String(r.error)) : h('span', { class: 'muted' }, '—')) },
    ], items, { caption: 'Webhook deliveries, newest first' }));
  }

  async function load(silent) {
    const my = ++seq;
    if (!silent && data) body.classList.add('is-refreshing');
    try {
      const res = await api('/deliveries', { params: f, signal: ctx.signal });
      if (my !== seq) return false;
      data = res || {};
      render();
      return true;
    } catch (e) {
      if (isAbort(e) || my !== seq) return false;
      body.removeAttribute('aria-busy');
      if (silent && data) { toast('Deliveries refresh failed', 'error', errMsg(e)); return false; }
      body.replaceChildren(errorState(e, () => load(false)));
      return false;
    } finally { if (my === seq) body.classList.remove('is-refreshing'); }
  }
  return { refresh: ({ silent } = {}) => load(silent) };
}

/* ---------- 8. Scope changes ---------- */
function ScopeChangesView(root, ctx) {
  const q = ctx.query;
  const f = { platform: q.get('platform') || '', change: q.get('change') || '', program_id: q.get('program_id') || '', limit: q.get('limit') || '100' };
  let data = null; let seq = 0;
  const setF = (k) => (v) => { f[k] = v; ctx.setQuery(f); load(false); };
  const summary = h('span', { class: 'summary', role: 'status' });
  root.append(h('div', { class: 'filters' },
    fSelect('Platform', f.platform, PLATFORM_OPTIONS, setF('platform')),
    fSelect('Change', f.change, [['', 'Added and removed'], ['added', 'Added'], ['removed', 'Removed']], setF('change')),
    fText('Program ID', f.program_id, setF('program_id'), 'hackerone:…'),
    fSelect('Rows', f.limit, [['100', '100'], ['250', '250'], ['500', '500']], setF('limit')),
    h('div', { class: 'spacer' }), summary));
  const body = h('div', { class: 'card-body' });
  root.append(h('section', { class: 'card glass' }, body));
  loading(body, skeletonLines(10));

  function render() {
    body.removeAttribute('aria-busy');
    const items = (data && Array.isArray(data.items)) ? data.items : [];
    const added = items.filter((r) => r.change === 'added').length;
    summary.textContent = `${fmt(items.length)} changes · ${fmt(added)} added · ${fmt(items.length - added)} removed`;
    if (!items.length) { body.replaceChildren(emptyState('No scope changes recorded', 'Changes appear after a scope sync finds added or removed rules.')); return; }
    body.replaceChildren(table([
      { label: 'When', cell: (r) => timeEl(r.at) },
      { label: 'Change', cell: (r) => changeTag(r.change) },
      { label: 'Program', cls: 'col-wide', cell: (r) => (r.program_id ? h('a', { href: hashFor('programs', r.program_id, '') }, r.program_name || r.program_id) : '—') },
      { label: 'Platform', cell: (r) => platformTag(r.platform) },
      { label: 'Rule', cell: (r) => ruleView(r.rule) },
    ], items, { caption: 'Scope changes, newest first' }));
  }

  async function load(silent) {
    const my = ++seq;
    if (!silent && data) body.classList.add('is-refreshing');
    try {
      const res = await api('/scope-changes', { params: f, signal: ctx.signal });
      if (my !== seq) return false;
      data = res || {};
      render();
      return true;
    } catch (e) {
      if (isAbort(e) || my !== seq) return false;
      body.removeAttribute('aria-busy');
      if (silent && data) { toast('Scope changes refresh failed', 'error', errMsg(e)); return false; }
      body.replaceChildren(errorState(e, () => load(false)));
      return false;
    } finally { if (my === seq) body.classList.remove('is-refreshing'); }
  }
  return { refresh: ({ silent } = {}) => load(silent) };
}

/* ---------- 9. Infrastructure ---------- */
function InfraView(root, ctx) {
  const kafka = card({ title: 'Kafka', ic: 'layers', cls: 'c-12', minHeight: 160 });
  const redis = card({ title: 'Redis', ic: 'zap', cls: 'c-5', minHeight: 260 });
  const mongo = card({ title: 'MongoDB', ic: 'database', cls: 'c-7', minHeight: 260 });
  for (const c of [kafka, redis, mongo]) loading(c.body, skeletonLines(6));
  root.append(h('div', { class: 'grid' }, kafka.el, redis.el, mongo.el));
  let data = null;

  const indexKeys = (keys) => {
    let pairs = [];
    if (Array.isArray(keys)) pairs = keys.map((k) => (Array.isArray(k) ? k : [k, '']));
    else if (keys && typeof keys === 'object') pairs = Object.entries(keys);
    else if (keys) pairs = [[String(keys), '']];
    return pairs.map(([k, v]) => `${k}${v === 1 ? ' ↑' : v === -1 ? ' ↓' : v ? ` (${v})` : ''}`).join(', ');
  };

  function renderKafka(k) {
    kafka.body.removeAttribute('aria-busy');
    if (!k) { kafka.body.replaceChildren(emptyState('No Kafka data')); return; }
    if (k.error) { kafka.body.replaceChildren(h('div', { class: 'inline-error', role: 'alert' }, icon('x-circle'), `Kafka: ${k.error}`)); return; }
    const topics = Array.isArray(k.topics) ? k.topics : [];
    const groups = Array.isArray(k.groups) ? k.groups : [];
    kafka.body.replaceChildren(h('div', { class: 'grid' },
      h('div', { class: 'c-7 stack' }, h('h3', { class: 'dsec-title' }, 'Topics'), topics.length ? table([
        { label: 'Topic', cell: (t) => h('span', { class: 'mono' }, t.name) },
        { label: 'Partitions', num: true, cell: (t) => fmt((t.partitions || []).length) },
        { label: 'End offsets', cell: (t) => h('span', { class: 'small' }, (t.partitions || []).map((p) => `P${p.partition} ${fmtC(p.end_offset)}`).join(' · ')) },
        { label: 'Total', num: true, cell: (t) => fmtC((t.partitions || []).reduce((a, p) => a + (Number(p.end_offset) || 0), 0)) },
        { label: 'Retention', num: true, cell: (t) => fmtDuration(t.retention_ms) },
      ], topics, { compact: true, caption: 'Kafka topics' }) : emptyState('No topics')),
      h('div', { class: 'c-5 stack' }, h('h3', { class: 'dsec-title' }, 'Consumer groups'), groups.length ? table([
        { label: 'Group', cell: (g) => h('span', { class: 'mono' }, g.group) },
        { label: 'Topic', cell: (g) => h('span', { class: 'mono muted' }, g.topic) },
        { label: 'Lag', num: true, cell: (g) => (isNum(g.lag_total) ? (Number(g.lag_total) === 0 ? badge('0 · caught up', 'good', 'check') : (Number(g.lag_total) > 20000 ? badge(fmt(g.lag_total), 'bad', 'alert') : fmt(g.lag_total))) : '—') },
      ], groups, { compact: true, caption: 'Kafka consumer groups' }) : emptyState('No groups'))));
  }

  function renderRedis(r) {
    redis.body.removeAttribute('aria-busy');
    if (!r) { redis.body.replaceChildren(emptyState('No Redis data')); return; }
    if (r.error) { redis.body.replaceChildren(h('div', { class: 'inline-error', role: 'alert' }, icon('x-circle'), `Redis: ${r.error}`)); return; }
    const ks = r.keyspace_by_prefix && typeof r.keyspace_by_prefix === 'object' ? r.keyspace_by_prefix : {};
    const order = ['seen', 'scope', 'stats', 'ratelimit', 'throttle', 'other'];
    const entries = [...order.filter((k) => k in ks), ...Object.keys(ks).filter((k) => !order.includes(k))].map((k) => ({ k, v: Number(ks[k]) || 0 }));
    const maxmem = r.maxmemory_human && !/^0(\.0+)?B?$/i.test(String(r.maxmemory_human)) ? String(r.maxmemory_human) : 'no limit';
    redis.body.replaceChildren(h('div', { class: 'stack' },
      h('div', { class: 'stat-row' },
        stat('Version', r.version ? String(r.version) : '—'),
        stat('Memory', r.used_memory_human ? String(r.used_memory_human) : '—', `peak ${r.used_memory_peak_human || '—'}`),
        stat('Max memory', maxmem),
        stat('Clients', fmt(r.connected_clients)),
        stat('Keys', fmtC(r.keys_total), fmt(r.keys_total)),
        stat('Scope index', isNum(r.scope_version) ? `v${r.scope_version}` : (r.scope_version ? String(r.scope_version) : '—'))),
      h('h3', { class: 'dsec-title' }, 'Keyspace by prefix', r.sampled ? badge('sampled', 'warn', 'info', 'Only the first 200,000 keys were scanned') : null),
      entries.length ? hbars(entries, { name: (e) => h('span', { class: 'mono' }, `${e.k}${e.k === 'other' ? '' : ':*'}`), value: (e) => e.v }) : h('p', { class: 'muted' }, 'No keys.'),
      entries.length ? tableView('Redis keys by prefix', ['Prefix', 'Keys'], entries.map((e) => [e.k, fmt(e.v)])) : null));
  }

  function renderMongo(m) {
    mongo.body.removeAttribute('aria-busy');
    if (!m) { mongo.body.replaceChildren(emptyState('No MongoDB data')); return; }
    if (m.error) { mongo.body.replaceChildren(h('div', { class: 'inline-error', role: 'alert' }, icon('x-circle'), `MongoDB: ${m.error}`)); return; }
    const cols = Array.isArray(m.collections) ? m.collections : [];
    mongo.subEl.textContent = m.version ? `version ${m.version}` : '';
    mongo.body.replaceChildren(cols.length ? table([
      { label: 'Collection', cell: (c) => h('span', { class: 'mono' }, c.name) },
      { label: 'Documents', num: true, cell: (c) => fmt(c.count) },
      { label: 'Size', num: true, cell: (c) => fmtBytes(c.size_bytes) },
      { label: 'Storage', num: true, cell: (c) => fmtBytes(c.storage_bytes) },
      { label: 'Indexes', cell: (c) => h('ul', { class: 'list-plain' }, (Array.isArray(c.indexes) ? c.indexes : []).map((ix) => h('li', null,
        h('span', { class: 'mono small', title: indexKeys(ix.keys) }, ix.name || indexKeys(ix.keys)),
        ix.unique ? badge('unique', 'info') : null,
        isNum(ix.ttl_seconds) ? badge(`TTL ${fmtDuration(Number(ix.ttl_seconds) * 1000)}`, 'warn', 'clock') : null))) },
    ], cols, { compact: true, caption: 'MongoDB collections' }) : emptyState('No collections'));
  }

  async function refresh({ silent } = {}) {
    if (!silent && data) root.querySelector('.grid').classList.add('is-refreshing');
    try {
      const d = await api('/infra', { signal: ctx.signal });
      data = d || {};
      renderKafka(data.kafka); renderRedis(data.redis); renderMongo(data.mongo);
      return true;
    } catch (e) {
      if (isAbort(e)) return false;
      if (silent && data) { toast('Infrastructure refresh failed', 'error', errMsg(e)); return false; }
      for (const c of [kafka, redis, mongo]) { c.body.removeAttribute('aria-busy'); c.body.replaceChildren(errorState(e, () => runRefresh(false))); }
      return false;
    } finally { const g = root.querySelector('.grid'); if (g) g.classList.remove('is-refreshing'); }
  }
  return { refresh };
}

// ---------------------------------------------------------------- shell: nav, login, boot

function buildNav() {
  const list = $('#nav-list');
  if (list.children.length) return;
  for (const [key, label, ic] of NAV) {
    list.append(h('li', null, h('a', { class: 'nav-link', href: `#/${key}`, dataset: { view: key } }, icon(ic, 'icon icon--lg'), h('span', null, label),
      key === 'live' ? h('span', { class: 'nav-dot', id: 'nav-live-dot', dataset: { state: state.sse.status }, title: 'Live stream status' }) : null)));
  }
}

function openNav() {
  document.body.classList.add('nav-open');
  $('#nav-scrim').hidden = false;
  $('#nav-open').setAttribute('aria-expanded', 'true');
  const main = document.querySelector('.main-col');
  if (main) main.inert = true; // keep Tab inside the off-canvas menu while it is open
  const first = $('#sidebar .nav-link[aria-current="page"]') || $('#sidebar .nav-link');
  if (first) first.focus();
}

/** restoreFocus: true when the user dismissed the menu (Esc, scrim, close button), false when a nav link was followed. */
function closeNav(restoreFocus = false) {
  if (!document.body.classList.contains('nav-open')) return;
  document.body.classList.remove('nav-open');
  $('#nav-scrim').hidden = true;
  $('#nav-open').setAttribute('aria-expanded', 'false');
  const main = document.querySelector('.main-col');
  if (main) main.inert = false;
  if (restoreFocus) $('#nav-open').focus();
}

function loadToken() { try { return sessionStorage.getItem(TOKEN_KEY); } catch { return null; } }
function saveToken(t) { try { sessionStorage.setItem(TOKEN_KEY, t); } catch { /* storage unavailable: keep in memory only */ } }
function clearToken() { try { sessionStorage.removeItem(TOKEN_KEY); } catch { /* ignore */ } }

function showLogin(message) {
  $('#app').hidden = true;
  $('#login').hidden = false;
  document.title = 'Sign in · Bounty Radar Admin';
  $('#login-error').textContent = message || '';
  const input = $('#token-input');
  input.value = '';
  input.focus();
}

function logout(message) {
  sseClose();
  setSse('idle');
  if (cur.ctl && cur.ctl.unmount) { try { cur.ctl.unmount(); } catch { /* ignore */ } }
  if (cur.ac) cur.ac.abort();
  cur = { name: null, qs: null, id: null, ctl: null, ac: null, lastRefresh: 0, refreshing: false };
  if (drawer.open) closeDrawerDom();
  closeNav();
  hideTip();
  state.token = null;
  state.live = [];
  state.arrivals = [];
  state.hitCache.clear();
  state.sse.retry = 0;
  clearToken();
  $('#view').replaceChildren();
  showLogin(message);
}

let shellReady = false;
function startApp() {
  $('#login').hidden = true;
  $('#app').hidden = false;
  buildNav();
  $('#server-version').textContent = state.version ? `API v${state.version}` : '';
  routedOnce = false;
  if (!location.hash || location.hash === '#' || location.hash === '#/') history.replaceState(null, '', '#/overview');
  sseConnect();
  onRoute();
  if (!shellReady) initShell();
}

function initShell() {
  shellReady = true;
  window.addEventListener('hashchange', onRoute);
  $('#refresh-btn').addEventListener('click', () => runRefresh(false));
  $('#logout-btn').addEventListener('click', () => logout('Signed out.'));
  $('#nav-open').addEventListener('click', openNav);
  $('#nav-close').addEventListener('click', () => closeNav(true));
  $('#nav-scrim').addEventListener('click', () => closeNav(true));
  const wide = window.matchMedia('(min-width: 861px)');
  const onWide = () => { if (wide.matches) closeNav(false); };
  if (wide.addEventListener) wide.addEventListener('change', onWide); else if (wide.addListener) wide.addListener(onWide);
  $('#drawer-close').addEventListener('click', requestCloseDrawer);
  $('#drawer-scrim').addEventListener('click', requestCloseDrawer);
  document.addEventListener('keydown', (ev) => {
    if ($('#confirm').open) return;
    if (ev.key === 'Escape') {
      if (drawer.open) { ev.preventDefault(); requestCloseDrawer(); } else closeNav(true);
      return;
    }
    if (ev.key === 'Tab' && drawer.open) {
      const nodes = [...$('#drawer').querySelectorAll('a[href], button:not([disabled]), input, select, [tabindex]:not([tabindex="-1"])')].filter((n) => n.offsetParent !== null);
      if (!nodes.length) return;
      const first = nodes[0]; const last = nodes[nodes.length - 1];
      if (!$('#drawer').contains(document.activeElement)) { ev.preventDefault(); first.focus(); }
      else if (ev.shiftKey && document.activeElement === first) { ev.preventDefault(); last.focus(); }
      else if (!ev.shiftKey && document.activeElement === last) { ev.preventDefault(); first.focus(); }
    }
  });
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible' && state.token) {
      const def = VIEWS[cur.name];
      if (def && def.refreshMs && Date.now() - cur.lastRefresh >= def.refreshMs) runRefresh(true);
    }
  });
  window.addEventListener('scroll', hideTip, { passive: true });
  setInterval(() => {
    if (!state.token) return;
    if (state.sse.status === 'reconnecting' || state.sse.status === 'offline') renderConn();
    renderUpdated();
    const def = VIEWS[cur.name];
    if (def && def.refreshMs && document.visibilityState === 'visible' && !cur.refreshing && Date.now() - cur.lastRefresh >= def.refreshMs) runRefresh(true);
    if (cur.ctl && cur.ctl.tick) cur.ctl.tick();
  }, 1000);
  setInterval(updateRelTimes, 5000);
}

function initLogin() {
  const form = $('#login-form');
  const input = $('#token-input');
  const toggle = $('#token-toggle');
  const btn = $('#login-submit');
  const err = $('#login-error');
  toggle.addEventListener('click', () => {
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    toggle.setAttribute('aria-pressed', String(show));
    toggle.setAttribute('aria-label', show ? 'Hide token' : 'Show token');
    toggle.querySelector('use').setAttribute('href', show ? '#i-eye-off' : '#i-eye');
    input.focus();
  });
  form.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const t = input.value.trim();
    if (!t) { err.textContent = 'Enter the admin token.'; input.focus(); return; }
    btn.disabled = true;
    err.textContent = '';
    btn.querySelector('span').textContent = 'Checking…';
    try {
      const sess = await api('/session', { token: t, noAuthRedirect: true });
      state.token = t;
      state.version = sess && sess.version ? String(sess.version) : null;
      saveToken(t);
      input.value = '';
      input.type = 'password';
      toggle.setAttribute('aria-pressed', 'false');
      toggle.setAttribute('aria-label', 'Show token');
      toggle.querySelector('use').setAttribute('href', '#i-eye');
      startApp();
    } catch (e) {
      if (e.status === 401) err.textContent = 'That token was rejected.';
      else if (e.status === 503 && e.code === 'admin_disabled') err.textContent = 'The admin API is disabled: ADMIN_TOKEN is not set on the server.';
      else if (e.status === 429) err.textContent = 'Too many attempts. Wait a moment and try again.';
      else err.textContent = `Could not reach the server: ${errMsg(e)}`;
      input.focus();
      input.select();
    } finally {
      btn.disabled = false;
      btn.querySelector('span').textContent = 'Sign in';
    }
  });
}

async function boot() {
  initLogin();
  const saved = loadToken();
  if (!saved) { showLogin(''); return; }
  try {
    const sess = await api('/session', { token: saved, noAuthRedirect: true });
    state.token = saved;
    state.version = sess && sess.version ? String(sess.version) : null;
    startApp();
  } catch (e) {
    if (e.status === 401 || (e.status === 503 && e.code === 'admin_disabled')) {
      clearToken();
      showLogin(e.status === 401 ? 'Your saved token is no longer valid. Sign in again.' : 'The admin API is disabled on the server.');
    } else {
      // server temporarily unreachable: keep the token, views show error states with retry
      state.token = saved;
      startApp();
    }
  }
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot);
else boot();
