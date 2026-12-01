/* Pfadi-Mat – Materialverwaltung
 * Daten liegen als data.json im Branch "daten" des Repos levitgh/pfadimat.
 * Lesen: öffentlich. Schreiben: mit Passwort -> entschlüsselt den GitHub-Token aus config.json.
 */
'use strict';
const CFG = { owner: 'levitgh', repo: 'pfadimat', branch: 'daten', dataPath: 'data.json', cfgPath: 'config.json' };
const API = `https://api.github.com/repos/${CFG.owner}/${CFG.repo}/contents/`;
const STATUS = ['heil', 'kaputt', '??'];
const ALL_ST = ['heil', 'kaputt', 'in Reparatur', 'ausgeliehen', 'Lager', '??'];
const ZSTATUS = ['da', 'fehlt', '??'];
const TYPEN = ['Kohte', 'Jurte', 'Sonderbahnen', 'Werkzeug', 'Gestrichen'];
const PLURAL = { Kohte: 'Kohten', Jurte: 'Jurten', Sonderbahnen: 'Sonderbahnen', Werkzeug: 'Werkzeug', Gestrichen: 'Gestrichen / aussortiert' };
const AUFB = ['', 'Holz', 'Zarges', 'Metall', 'Sonstiges'];
const counted = (e) => e.typ !== 'Werkzeug' && e.typ !== 'Gestrichen';
const bahnWort = (e) => (e.typ === 'Kohte' ? 'Planen' : e.typ === 'Werkzeug' ? 'Werkzeug' : 'Bahnen');
const SCANS = [
  { src: 'scans/seite-1.jpg', titel: 'Seite 1', inhalt: 'MJ1 (durchgestrichen), Jurte 1 (alt) a–p' },
  { src: 'scans/seite-2.jpg', titel: 'Seite 2', inhalt: 'J1 q–s, Jurte 2, J2 TE, Jurte 3 b–h' },
  { src: 'scans/seite-3.jpg', titel: 'Seite 3', inhalt: 'Jurte 3 i–s, Jurte 4, Jurte 5, Jurte 6 a–f' },
  { src: 'scans/seite-4.jpg', titel: 'Seite 4', inhalt: 'J6 g–j, S1, Kohte 1–5' },
  { src: 'scans/seite-5.jpg', titel: 'Seite 5', inhalt: 'Kohte 5 d – Kohte 10' },
];
const SCAN_OF = { MJ1: [1], 'J1 (alt)': [1, 2], J2: [2], 'J2 TE': [2], J3: [2, 3], J4: [3], J5: [3], J6: [3, 4], S1: [4],
  'K1 (alt)': [4], K2: [4], K3: [4], K4: [4], K5: [4, 5], K6: [5], K7: [5], K8: [5], K9: [5], K10: [5] };

const S = {
  data: null, sha: null, token: null, readOnlySource: false,
  pending: [], saving: false, timer: null, lastSync: null,
  filter: localStorage.getItem('pm_filter') || 'Alle', q: '', open: {},
};

/* ---------- Helfer ---------- */
const $ = (s, el = document) => el.querySelector(s);
const esc = (t) => String(t ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const cls = (st) => (st === 'kaputt' ? 'kaputt' : st === '??' || !st ? 'unk' : 'heil');
const today = () => new Date().toLocaleDateString('sv-SE');
const fmtDate = (d) => (/^\d{4}-\d\d-\d\d$/.test(d || '') ? d.slice(8, 10) + '.' + d.slice(5, 7) + '.' + d.slice(2, 4) : d || '');
const offen = (p) => !!(S.data?.pruefrunde && p.status && p.status !== '??' && (!p.geprueft || p.geprueft < S.data.pruefrunde));
const amp = (p) => (p.status === 'kaputt' && !offen(p) ? 'kaputt' : cls(p.status) === 'unk' || offen(p) ? 'unk' : 'heil');
const uid = (p) => p + Math.random().toString(36).slice(2, 8);
const now = () => new Date().toISOString().slice(0, 19);
const fmtTime = (iso) => { try { return new Date(iso).toLocaleString('de-DE', { dateStyle: 'short', timeStyle: 'short' }); } catch { return iso; } };
const b64dec = (b) => new TextDecoder().decode(Uint8Array.from(atob(b.replace(/\s/g, '')), (c) => c.charCodeAt(0)));
const b64enc = (str) => { const by = new TextEncoder().encode(str); let s = ''; for (let i = 0; i < by.length; i += 0x8000) s += String.fromCharCode(...by.subarray(i, i + 0x8000)); return btoa(s); };
const bufB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
const b64Buf = (b) => Uint8Array.from(atob(b), (c) => c.charCodeAt(0));
function toast(msg, ms = 2600) { const t = $('#toast'); t.textContent = msg; t.hidden = false; clearTimeout(t._h); t._h = setTimeout(() => (t.hidden = true), ms); }
function setSync(text, kind = '') { const s = $('#sync'); s.textContent = text; s.className = 'sync ' + kind; }
const editing = () => !!S.token;
const findEl = (d, id) => d.elemente.find((e) => e.id === id);

/* ---------- Krypto (Token mit Passwort verschlüsselt) ---------- */
async function deriveKey(pw, salt) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 200000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function encryptToken(token, pw) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await deriveKey(pw, salt), new TextEncoder().encode(token));
  return { v: 1, salt: bufB64(salt), iv: bufB64(iv), ct: bufB64(ct) };
}
async function decryptToken(cfg, pw) {
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64Buf(cfg.iv) }, await deriveKey(pw, b64Buf(cfg.salt)), b64Buf(cfg.ct));
  return new TextDecoder().decode(pt);
}

/* ---------- GitHub-API ---------- */
async function gh(path, opts = {}, token = S.token) {
  const headers = { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28' };
  if (token) headers.Authorization = 'Bearer ' + token;
  if (opts.body) headers['Content-Type'] = 'application/json';
  const r = await fetch(API + path, { cache: 'no-store', ...opts, headers });
  return r;
}
async function getFile(path, token = S.token) {
  const r = await gh(`${path}?ref=${CFG.branch}&t=${Date.now()}`, {}, token);
  if (r.status === 404) return null;
  if (!r.ok) throw new Error('GitHub ' + r.status);
  const j = await r.json();
  return { sha: j.sha, text: b64dec(j.content) };
}
async function putFile(path, text, sha, message, token = S.token) {
  return gh(path, { method: 'PUT', body: JSON.stringify({ message, content: b64enc(text), sha: sha || undefined, branch: CFG.branch }) }, token);
}

async function load(silent) {
  try {
    const f = await getFile(CFG.dataPath);
    if (!f) throw new Error('data.json fehlt');
    S.data = JSON.parse(f.text); S.sha = f.sha; S.readOnlySource = false;
    S.lastSync = new Date();
    if (!S.pending.length) setSync(editing() ? 'Aktuell' : '', 'ok');
  } catch (e) {
    if (silent) return;
    // Fallback: mitgelieferte Kopie (nur lesen, evtl. nicht aktuell)
    const r = await fetch('data.json?' + Date.now(), { cache: 'no-store' });
    S.data = await r.json(); S.sha = null; S.readOnlySource = true;
    setSync('Offline-Kopie', 'err');
  }
  render();
}

/* ---------- Änderungen (Operationen) ---------- */
function applyOp(d, op) {
  const el = op.el ? findEl(d, op.el) : null;
  switch (op.k) {
    case 'root': d[op.f] = op.v; break;
    case 'el': if (el) el[op.f] = op.v; break;
    case 'item': { const it = el?.planen.find((p) => p.id === op.id); if (it) it[op.f] = op.v; break; }
    case 'zub': { const z = el?.zubehoer.find((p) => p.id === op.id); if (z) z[op.f] = op.v; break; }
    case 'addItem': if (el && !el.planen.some((p) => p.id === op.v.id)) el.planen.push(structuredClone(op.v)); break;
    case 'delItem': if (el) el.planen = el.planen.filter((p) => p.id !== op.id); break;
    case 'addZub': if (el && !el.zubehoer.some((p) => p.id === op.v.id)) el.zubehoer.push(structuredClone(op.v)); break;
    case 'delZub': if (el) el.zubehoer = el.zubehoer.filter((p) => p.id !== op.id); break;
    case 'addEl': if (!findEl(d, op.v.id)) d.elemente.push(structuredClone(op.v)); break;
    case 'delEl': d.elemente = d.elemente.filter((e) => e.id !== op.el); break;
  }
}
function change(op, logText) {
  op.log = logText;
  applyOp(S.data, op);
  S.pending.push(op);
  setSync('Ungespeichert…');
  clearTimeout(S.timer);
  S.timer = setTimeout(flush, 1800);
}
async function flush() {
  if (S.saving || !S.pending.length || !S.token) return;
  S.saving = true; setSync('Speichert…');
  const ops = S.pending.slice();
  const wer = localStorage.getItem('pm_name') || 'jemand';
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      const f = await getFile(CFG.dataPath);
      const d = JSON.parse(f.text);
      ops.forEach((op) => applyOp(d, op));
      d.protokoll = d.protokoll || [];
      ops.forEach((op) => op.log && d.protokoll.push({ t: now(), wer, text: op.log }));
      d.protokoll = d.protokoll.slice(-400);
      d.stand = now();
      const logs = ops.filter((o) => o.log);
      const msg = logs.length === 1 ? logs[0].log : `${logs.length || ops.length} Änderungen (${wer})`;
      const r = await putFile(CFG.dataPath, JSON.stringify(d, null, 1), f.sha, msg.slice(0, 120));
      if (r.status === 409 || r.status === 422) continue; // jemand anderes hat gleichzeitig gespeichert -> neu versuchen
      if (r.status === 401 || r.status === 403) throw new Error('Kein Schreibrecht (Token abgelaufen?)');
      if (!r.ok) throw new Error('GitHub ' + r.status);
      const j = await r.json();
      S.sha = j.content.sha;
      S.pending = S.pending.slice(ops.length);
      S.pending.forEach((op) => applyOp(d, op));
      S.data = d; S.saving = false; S.lastSync = new Date();
      setSync(S.pending.length ? 'Ungespeichert…' : 'Gespeichert ✓', 'ok');
      if (S.pending.length) flush(); else rerenderSoft();
      return;
    } catch (e) {
      S.saving = false; setSync('Nicht gespeichert!', 'err'); toast('Speichern fehlgeschlagen: ' + e.message, 5000);
      clearTimeout(S.timer); S.timer = setTimeout(flush, 8000);
      return;
    }
  }
  S.saving = false; setSync('Nicht gespeichert!', 'err'); clearTimeout(S.timer); S.timer = setTimeout(flush, 5000);
}
window.addEventListener('beforeunload', (e) => { if (S.pending.length) { e.preventDefault(); e.returnValue = ''; } });

/* ---------- Statistik ---------- */
function counts(el) {
  const c = { heil: 0, kaputt: 0, unk: 0, n: 0 };
  el.planen.forEach((p) => { if (!p.status && el.typ === 'Werkzeug') return; c.n++; c[amp(p)]++; if (!offen(p) && p.status !== '??') c.gepr = (c.gepr || 0) + 1; });
  c.zFehlt = el.zubehoer.filter((z) => z.status === 'fehlt').length;
  return c;
}
const elState = (c) => (c.kaputt ? 'kaputt' : c.unk ? 'unk' : 'heil');

/* ---------- Ansichten ---------- */
function rerenderSoft() { const a = document.activeElement; if (a && /INPUT|TEXTAREA|SELECT/.test(a.tagName)) return; render(); }
function render() {
  document.body.classList.toggle('editing', editing());
  $('#lockBtn').textContent = editing() ? '🔓 Bearbeiten an' : '🔒 Bearbeiten';
  $('#lockBtn').classList.toggle('primary', editing());
  if (!S.data) return;
  const h = location.hash.replace(/^#\/?/, '');
  const [view, arg] = h.split('/');
  document.querySelectorAll('#tabs a').forEach((a) => a.classList.toggle('on', a.dataset.tab === ({ kaputt: 'kaputt', scans: 'scans', verlauf: 'verlauf' }[view] || 'uebersicht')));
  const app = $('#app');
  if (view === 'el') app.innerHTML = viewElement(decodeURIComponent(arg || ''));
  else if (view === 'kaputt') app.innerHTML = viewKaputt();
  else if (view === 'scans') app.innerHTML = viewScans();
  else if (view === 'verlauf') app.innerHTML = viewVerlauf();
  else app.innerHTML = viewHome();
  if (S.readOnlySource) app.insertAdjacentHTML('afterbegin', '<div class="banner">GitHub ist gerade nicht erreichbar – du siehst eine ältere Kopie. Bearbeiten ist erst wieder möglich, wenn die Verbindung klappt.</div>');
}

function viewHome() {
  const d = S.data;
  const typen = ['Alle', ...TYPEN.filter((t) => d.elemente.some((e) => e.typ === t)), ...[...new Set(d.elemente.map((e) => e.typ))].filter((t) => !TYPEN.includes(t))];
  const q = S.q.trim().toLowerCase();
  let tot = { heil: 0, kaputt: 0, unk: 0 };
  let gepr = 0, alle = 0;
  d.elemente.filter(counted).forEach((e) => { const c = counts(e); tot.heil += c.heil; tot.kaputt += c.kaputt; tot.unk += c.unk; gepr += c.gepr || 0; alle += c.n; });
  const els = d.elemente.filter((e) => (S.filter === 'Alle' || e.typ === S.filter) &&
    (!q || [e.code, e.name, e.notiz, ...e.planen.flatMap((p) => [p.label, p.makel, p.bemerkung, p.typ])].join(' ').toLowerCase().includes(q)));
  const groups = {};
  [...TYPEN, ...new Set(els.map((e) => e.typ))].forEach((t) => { const l = els.filter((e) => e.typ === t); if (l.length && !groups[t]) groups[t] = l; });
  return `
  <div class="summary">
    <a class="stat ok" href="#/"><b>${tot.heil}</b><span>heil</span></a>
    <a class="stat bad" href="#/kaputt"><b>${tot.kaputt}</b><span>kaputt</span></a>
    <a class="stat unk" href="#/kaputt"><b>${tot.unk}</b><span>offen / unbekannt</span></a>
  </div>
  ${d.pruefrunde ? `<div class="round"><div><b>Prüfrunde seit ${esc(fmtDate(d.pruefrunde))}</b> · ${gepr} von ${alle} geprüft</div><div class="bar"><i style="width:${alle ? Math.round((gepr / alle) * 100) : 0}%"></i></div></div>` : ''}
  <div class="row edit-only" style="margin-bottom:10px"><button class="btn small" data-act="newRound">↻ Neue Prüfrunde starten (alles auf gelb)</button></div>
  <div class="row">
    <input class="search" id="q" type="search" placeholder="Suchen: K3, Schimmel, Öse …" value="${esc(S.q)}">
    <button class="btn edit-only" data-act="newEl">+ Element</button>
  </div>
  <div class="chips">${typen.map((t) => `<button class="chip ${S.filter === t ? 'on' : ''}" data-filter="${esc(t)}">${esc(t)}</button>`).join('')}</div>
  ${Object.keys(groups).length ? '' : '<p class="muted center pad">Nichts gefunden.</p>'}
  ${Object.entries(groups).map(([t, list]) => `
    <h2>${esc(PLURAL[t] || t)} <span class="muted">· ${list.length}</span></h2>
    <div class="grid">${list.map(card).join('')}</div>`).join('')}
  <p class="muted center" style="margin-top:30px;font-size:13px">Stand: ${esc(fmtTime(d.stand))}${editing() ? '' : ' · Zum Ändern oben auf „Bearbeiten“ tippen'}</p>`;
}
function card(e) {
  const c = counts(e), st = elState(c);
  const flag = !counted(e) ? '' : `<span class="flag ${st}">${st === 'kaputt' ? c.kaputt + ' kaputt' : st === 'unk' ? c.unk + ' offen' : 'ok'}</span>`;
  const dots = e.typ === 'Werkzeug' ? '' : `<div class="dots">${e.planen.map((p) => `<i class="dot ${amp(p)}" title="${esc(p.label)}: ${esc(p.status)}"></i>`).join('')}</div>`;
  const sub = e.typ === 'Werkzeug' ? `${e.planen.length} Positionen` : `${c.n} ${bahnWort(e)}${e.aufbewahrung ? ' · ' + esc(e.aufbewahrung) : ''}${c.zFehlt ? ` · ${c.zFehlt} Zubehör fehlt` : ''}`;
  return `<a class="card" href="#/el/${encodeURIComponent(e.id)}">${flag}<div class="code">${esc(e.code)}</div><div class="name">${esc(e.name)}</div>${dots}<div class="counts">${sub}</div></a>`;
}

function seg(name, value, opts, data) {
  return `<span class="seg">${opts.map((o) => `<button type="button" class="${value === o ? 'on ' + cls(o) : ''}" data-act="${name}" ${data} data-v="${esc(o)}">${esc(o)}</button>`).join('')}</span>`;
}
function fld(label, value, data, opts = {}) {
  const tag = opts.area ? `<textarea ${data} rows="2">${esc(value)}</textarea>` : `<input ${data} value="${esc(value)}" ${opts.ph ? `placeholder="${esc(opts.ph)}"` : ''}>`;
  return `<label class="field ${opts.wide ? 'wide' : ''}">${esc(label)}${tag}</label>`;
}

function viewElement(id) {
  const e = findEl(S.data, id);
  if (!e) return '<a class="back" href="#/">← Übersicht</a><p class="muted">Element nicht gefunden.</p>';
  const c = counts(e), ed = editing(), werk = e.typ === 'Werkzeug';
  const scans = (SCAN_OF[e.code] || []).map((n) => `<a href="${SCANS[n - 1].src}" target="_blank" rel="noopener">Scan S. ${n}</a>`).join(' · ');
  const elD = `data-el="${esc(e.id)}"`;
  const items = e.planen.map((p) => {
    const d = `${elD} data-id="${esc(p.id)}"`;
    const open = S.open[e.id + p.id];
    const title = werk ? `${p.menge ? esc(p.menge) + '× ' : ''}${esc(p.label)}` : esc(p.typ || 'Plane');
    const sub = [p.info, p.ort ? 'Ort: ' + p.ort : '', p.geprueft ? 'geprüft ' + fmtDate(p.geprueft) : '', p.datum ? 'festgestellt ' + fmtDate(p.datum) : ''].filter(Boolean).map(esc).join(' · ');
    return `<div class="item">
      <div class="item-head">
        ${werk ? '' : `<span class="lbl">${esc(p.label || '–')}</span>`}
        <div class="item-title">${title}${sub ? `<small>${sub}</small>` : ''}</div>
        ${ed && !STATUS.includes(p.status) && p.status ? `<span class="pill ${cls(p.status)}">${esc(p.status)}</span>` : ''}
        ${!werk && offen(p) ? '<span class="pill unk" title="In dieser Prüfrunde noch nicht geprüft">offen</span>' : ''}
        ${ed ? seg('itemStatus', p.status, STATUS, d) : (p.status ? `<span class="pill ${cls(p.status)}">${esc(p.status)}</span>` : '')}
        <button class="mini edit-only" data-act="toggle" ${d} title="Details">${open ? '▲' : '▼'}</button>
      </div>
      <div class="view-only">${p.makel ? `<div class="makel">⚠ ${esc(p.makel)}</div>` : ''}${p.bemerkung ? `<div class="note">${esc(p.bemerkung)}</div>` : ''}</div>
      ${ed ? `<div class="fields">
        ${fld(werk ? 'Kommentar / Mangel' : 'Was ist kaputt? (Makel)', p.makel, `data-f="makel" data-k="item" ${d}`, { wide: !open, ph: 'z. B. Loch, Öse fehlt …' })}
        ${open ? `
          ${fld(werk ? 'Werkzeug' : 'Bahn / Buchstabe', p.label, `data-f="label" data-k="item" ${d}`)}
          ${werk ? fld('Menge', p.menge, `data-f="menge" data-k="item" ${d}`) : fld('Bahnentyp', p.typ, `data-f="typ" data-k="item" ${d}`)}
          ${fld(werk ? 'Ausführung' : 'Eigenschaft', p.info, `data-f="info" data-k="item" ${d}`)}
          ${werk ? '' : `<label class="field">Zustand (alle)<select data-f="status" data-k="item" ${d}>${ALL_ST.map((o) => `<option ${o === p.status ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select></label>
          <label class="field">Geprüft am<input type="date" data-f="geprueft" data-k="item" ${d} value="${esc(p.geprueft || '')}"></label>`}
          ${fld('Festgestellt', p.datum, `data-f="datum" data-k="item" ${d}`)}
          ${fld('Aufenthaltsort', p.ort, `data-f="ort" data-k="item" ${d}`)}
          ${fld('Bemerkung', p.bemerkung, `data-f="bemerkung" data-k="item" ${d}`, { area: true, wide: true })}
          <div class="row"><button class="btn small danger" data-act="delItem" ${d}>Position löschen</button></div>` : (p.bemerkung ? `<div class="note field wide">${esc(p.bemerkung)}</div>` : '')}
      </div>` : ''}
    </div>`;
  }).join('');
  const zub = e.zubehoer.map((z) => {
    const d = `${elD} data-id="${esc(z.id)}"`;
    return `<div class="item"><div class="item-head">
      <div class="item-title">${esc(z.name)}${z.soll ? ` <span class="muted">(Soll ${esc(z.soll)})</span>` : ''}${!ed && z.notiz ? `<small>${esc(z.notiz)}</small>` : ''}</div>
      ${ed ? seg('zubStatus', z.status, ZSTATUS, d) : `<span class="pill ${cls(z.status)}">${esc(z.status)}</span>`}
      <button class="mini edit-only" data-act="toggle" ${d} title="Details">${S.open[e.id + z.id] ? '▲' : '▼'}</button>
      </div>
      ${ed && S.open[e.id + z.id] ? `<div class="fields">${fld('Notiz', z.notiz, `data-f="notiz" data-k="zub" ${d}`)}${fld('Soll', z.soll, `data-f="soll" data-k="zub" ${d}`)}<div class="row"><button class="btn small danger" data-act="delZub" ${d}>Entfernen</button></div></div>` : (ed && z.notiz ? `<div class="note">${esc(z.notiz)}</div>` : '')}
    </div>`;
  }).join('');
  return `
  <a class="back" href="#/">← Übersicht</a>
  <div class="row"><div><h1>${esc(e.code)} · ${esc(e.name)}</h1>
    <div class="muted">${esc(e.typ)}${werk ? '' : ` · ${c.n} ${bahnWort(e)}: <span class="pill heil">${c.heil} heil</span> <span class="pill kaputt">${c.kaputt} kaputt</span>${c.unk ? ` <span class="pill unk">${c.unk} offen</span>` : ''}`}</div></div></div>
  <div class="meta">
    ${ed ? `<div class="fields">
        ${fld('Kürzel', e.code, `data-f="code" data-k="el" ${elD}`)}
        ${fld('Name', e.name, `data-f="name" data-k="el" ${elD}`)}
        <label class="field">Art<select data-f="typ" data-k="el" ${elD}>${[...new Set([...TYPEN, e.typ])].map((t) => `<option ${t === e.typ ? 'selected' : ''}>${esc(t)}</option>`).join('')}</select></label>
        ${werk ? '' : fld('Dach', e.dach, `data-f="dach" data-k="el" ${elD}`)}
        ${e.typ === 'Kohte' ? `<label class="field">Aufbewahrung<select data-f="aufbewahrung" data-k="el" ${elD}>${[...new Set([...AUFB, e.aufbewahrung || ''])].map((t) => `<option value="${esc(t)}" ${t === (e.aufbewahrung || '') ? 'selected' : ''}>${esc(t || '–')}</option>`).join('')}</select></label>` : ''}
        ${fld('Notiz zum ganzen Element', e.notiz, `data-f="notiz" data-k="el" ${elD}`, { area: true, wide: true })}
      </div>` : `
      ${e.aufbewahrung ? `<div class="kv"><b>Aufbewahrung</b>${esc(e.aufbewahrung)}</div>` : ''}
      ${e.dach ? `<div class="kv"><b>Dach</b>${esc(e.dach)}</div>` : ''}
      ${e.notiz ? `<div class="kv"><b>Notiz</b>${esc(e.notiz)}</div>` : ''}`}
    ${scans ? `<div class="muted" style="font-size:14px">📄 Handschriftliche Prüfliste: ${scans}</div>` : ''}
  </div>
  <h2>${bahnWort(e)}</h2>
  <div class="panel">${items || '<div class="item muted">Noch keine Positionen.</div>'}</div>
  <div class="row edit-only" style="margin-top:10px"><button class="btn" data-act="addItem" ${elD}>+ ${werk ? 'Werkzeug' : e.typ === 'Kohte' ? 'Plane' : 'Bahn'} hinzufügen</button></div>
  ${zub || ed ? `<h2>Zubehör</h2><div class="panel">${zub || '<div class="item muted">Kein Zubehör eingetragen.</div>'}</div>
  <div class="row edit-only" style="margin-top:10px"><button class="btn" data-act="addZub" ${elD}>+ Zubehör hinzufügen</button></div>` : ''}
  <div class="row edit-only" style="margin-top:40px"><span class="spacer"></span><button class="btn small danger" data-act="delEl" ${elD}>Ganzes Element löschen</button></div>`;
}

function viewKaputt() {
  const bad = [], unk = [], zub = [], weg = [];
  S.data.elemente.filter(counted).forEach((e) => {
    const k = e.planen.filter((p) => p.status === 'kaputt'), u = e.planen.filter((p) => cls(p.status) === 'unk' || offen(p)), z = e.zubehoer.filter((x) => x.status === 'fehlt');
    const w = e.planen.filter((p) => ['in Reparatur', 'ausgeliehen', 'Lager'].includes(p.status));
    if (k.length) bad.push([e, k]); if (u.length) unk.push([e, u]); if (z.length) zub.push([e, z]); if (w.length) weg.push([e, w]);
  });
  const block = (list, fn) => list.map(([e, its]) => `<div class="list-el"><h3><a href="#/el/${encodeURIComponent(e.id)}">${esc(e.code)} · ${esc(e.name)}</a></h3>
    <div class="panel" style="margin-top:6px">${its.map(fn).join('')}</div></div>`).join('') || '<p class="muted">Nichts 🎉</p>';
  const it = (p) => `<div class="item"><div class="item-head"><span class="lbl">${esc(p.label || '–')}</span><div class="item-title">${esc(p.makel || (p.status === 'kaputt' ? '(kein Kommentar)' : p.status === '??' ? 'Zustand unbekannt' : offen(p) ? 'noch nicht geprüft' : p.status))}<small>${esc([p.typ, p.ort, p.bemerkung].filter(Boolean).join(' · '))}</small></div></div></div>`;
  const n = bad.reduce((a, [, x]) => a + x.length, 0);
  return `<h1>Kaputt-Liste</h1><p class="muted">${n} kaputte Planen – praktisch zum Flicken und Nachbestellen.</p>
    <div class="row"><button class="btn small" data-act="csv">⬇︎ Alles als CSV (Excel)</button><button class="btn small" onclick="print()">Drucken</button></div>
    <h2>Kaputt</h2>${block(bad, it)}<h2>Offen: unbekannt oder noch nicht geprüft</h2>${block(unk, it)}
    <h2>In Reparatur / ausgeliehen / Lager</h2>${block(weg, (p) => it({ ...p, makel: p.status + (p.makel ? ': ' + p.makel : '') }))}
    <h2>Fehlendes Zubehör</h2>${block(zub, (z) => `<div class="item"><div class="item-title">${esc(z.name)}${z.soll ? ` (Soll ${esc(z.soll)})` : ''}<small>${esc(z.notiz)}</small></div></div>`)}`;
}
function viewScans() {
  return `<h1>Gescannte Prüflisten</h1><p class="muted">Ausgedruckte Liste mit handschriftlichen Notizen (Prüfung November 2026). Die Notizen sind bereits in die Daten eingearbeitet. Antippen zum Vergrößern.</p>
  <div class="scans">${SCANS.map((s) => `<a class="scan" href="${s.src}" target="_blank" rel="noopener"><img src="${s.src}" loading="lazy" alt="${esc(s.titel)}"><div><b>${esc(s.titel)}</b><br><span class="muted">${esc(s.inhalt)}</span></div></a>`).join('')}</div>`;
}
function viewVerlauf() {
  const log = (S.data.protokoll || []).slice().reverse();
  return `<h1>Verlauf</h1><p class="muted">Wer hat was geändert. Jede Änderung ist außerdem als Commit im GitHub-Repo gespeichert und kann dort zurückgeholt werden.</p>
  <div class="row"><button class="btn small" data-act="csv">⬇︎ Alles als CSV (Excel)</button>${editing() ? '<button class="btn small" data-act="setup">Einrichtung / Token</button>' : ''}</div>
  <div class="log panel" style="margin-top:12px;padding:0 14px"><ul>${log.map((l) => `<li><time>${esc(fmtTime(l.t))} · ${esc(l.wer)}</time>${esc(l.text)}</li>`).join('') || '<li class="muted">Noch keine Einträge.</li>'}</ul></div>`;
}

/* ---------- Dialoge ---------- */
function dialog(html, onSubmit) {
  const dlg = $('#dlg'), form = $('#dlgForm');
  form.innerHTML = html;
  form.onsubmit = async (ev) => {
    const btn = ev.submitter;
    if (btn && btn.value === 'cancel') return;
    ev.preventDefault();
    const err = form.querySelector('.err-text');
    try { if (err) err.textContent = ''; btn && (btn.disabled = true); const close = await onSubmit(new FormData(form)); if (close !== false) dlg.close(); }
    catch (e) { if (err) err.textContent = e.message; }
    finally { btn && (btn.disabled = false); }
  };
  dlg.showModal();
  setTimeout(() => form.querySelector('input,select')?.focus(), 50);
}
async function unlockWith(pw) {
  const r = await fetch(API + CFG.cfgPath + `?ref=${CFG.branch}&t=${Date.now()}`, { cache: 'no-store', headers: { Accept: 'application/vnd.github+json' } });
  if (r.status === 404) throw new Error('Bearbeiten ist noch nicht eingerichtet (config.json fehlt). Siehe Anleitung im README.');
  if (!r.ok) throw new Error('GitHub nicht erreichbar (' + r.status + ')');
  const cfg = JSON.parse(b64dec((await r.json()).content));
  let tok;
  try { tok = await decryptToken(cfg, pw); } catch { throw new Error('Falsches Passwort.'); }
  S.token = tok;
  localStorage.setItem('pm_pw', pw);
}
function askUnlock() {
  dialog(`<h3>Bearbeiten freischalten</h3>
    <p>Mit dem Passwort kann jede*r mit dem Link das Material bearbeiten.</p>
    <label class="field">Passwort<input name="pw" type="password" autocomplete="current-password" required></label>
    <label class="field">Dein Name (für den Verlauf, optional)<input name="name" value="${esc(localStorage.getItem('pm_name') || '')}" placeholder="z. B. Levi"></label>
    <div class="err-text"></div>
    <div class="actions"><button class="btn ghost" value="cancel" formnovalidate>Abbrechen</button><button class="btn primary" value="ok">Freischalten</button></div>`,
  async (fd) => {
    await unlockWith(fd.get('pw'));
    if (fd.get('name')) localStorage.setItem('pm_name', fd.get('name').trim());
    toast('Bearbeiten ist an ✓'); await load(true); render();
  });
}
function askSetup() {
  dialog(`<h3>Einrichtung: Speichern erlauben</h3>
    <p>Einmalig nötig (macht der Repo-Besitzer). Füge einen GitHub-Token ein, der nur für <b>${CFG.owner}/${CFG.repo}</b> „Contents: Read and write“ darf. Er wird mit dem Passwort verschlüsselt im Repo abgelegt.</p>
    <label class="field">GitHub-Token<input name="tok" type="password" autocomplete="off" required placeholder="github_pat_…"></label>
    <label class="field">Passwort zum Bearbeiten<input name="pw" value="pfadi" required></label>
    <div class="err-text"></div>
    <div class="actions"><button class="btn ghost" value="cancel" formnovalidate>Abbrechen</button><button class="btn primary" value="ok">Speichern</button></div>`,
  async (fd) => {
    const tok = fd.get('tok').trim(), pw = fd.get('pw');
    const probe = await fetch(`https://api.github.com/repos/${CFG.owner}/${CFG.repo}`, { headers: { Authorization: 'Bearer ' + tok } });
    if (!probe.ok) throw new Error('Token funktioniert nicht für dieses Repo (' + probe.status + ').');
    const old = await getFile(CFG.cfgPath, tok);
    const cfg = await encryptToken(tok, pw);
    const r = await putFile(CFG.cfgPath, JSON.stringify(cfg, null, 1), old?.sha, 'Einrichtung: verschlüsselter Token', tok);
    if (!r.ok) throw new Error('Konnte config.json nicht speichern (' + r.status + '). Hat der Token „Contents: Read and write“?');
    S.token = tok; localStorage.setItem('pm_pw', pw);
    toast('Eingerichtet ✓ – Bearbeiten ist an'); render();
  });
}
function askNewEl() {
  dialog(`<h3>Neues Element</h3>
    <label class="field">Art<select name="typ">${TYPEN.map((t) => `<option>${t}</option>`).join('')}</select></label>
    <label class="field">Kürzel<input name="code" required placeholder="z. B. K11, J7"></label>
    <label class="field">Name<input name="name" placeholder="z. B. Kohte 11"></label>
    <label class="field">Planen/Bahnen anlegen (Buchstaben, mit Komma)<input name="planen" value="a, b, c, d, e"></label>
    <div class="err-text"></div>
    <div class="actions"><button class="btn ghost" value="cancel" formnovalidate>Abbrechen</button><button class="btn primary" value="ok">Anlegen</button></div>`,
  (fd) => {
    const code = fd.get('code').trim();
    if (S.data.elemente.some((e) => e.code.toLowerCase() === code.toLowerCase())) throw new Error('Das Kürzel gibt es schon.');
    const typ = fd.get('typ');
    const el = { id: code.toLowerCase().replace(/[^a-z0-9]+/g, '-') + '-' + uid(''), code, name: fd.get('name').trim() || code, typ, notiz: '', dach: '', aufbewahrung: '', planen: [], zubehoer: [] };
    fd.get('planen').split(',').map((s) => s.trim()).filter(Boolean).forEach((l) => el.planen.push(newItem(l, typ)));
    if (typ === 'Kohte') ['Kästchen', 'Drache passt', 'T-Eisen', 'Tampen', 'Flöcke', 'Seil'].forEach((n, i) => el.zubehoer.push({ id: uid('z'), name: n, soll: ['', '', '8', '8', '8', '1'][i], status: '??', notiz: '' }));
    change({ k: 'addEl', v: el }, `${code} neu angelegt`);
    location.hash = '#/el/' + encodeURIComponent(el.id);
  });
}
const newItem = (label, typ) => ({ id: uid('p'), label, typ: typ === 'Kohte' ? (label === 'e' ? 'Drache' : 'Plane') : '', info: '', status: typ === 'Werkzeug' ? '' : '??', geprueft: '', makel: '', datum: '', ort: '', bemerkung: '', menge: '' });

/* ---------- CSV ---------- */
function csv() {
  const rows = [['Element', 'Name', 'Art', 'Aufbewahrung', 'Bahn', 'Bahnentyp', 'Eigenschaft', 'Menge', 'Zustand', 'Geprüft am', 'Makel', 'Festgestellt', 'Aufenthaltsort', 'Bemerkung']];
  S.data.elemente.forEach((e) => e.planen.forEach((p) => rows.push([e.code, e.name, e.typ, e.aufbewahrung, p.label, p.typ, p.info, p.menge, p.status, fmtDate(p.geprueft), p.makel, p.datum, p.ort, p.bemerkung])));
  const text = '﻿' + rows.map((r) => r.map((v) => `"${String(v ?? '').replace(/"/g, '""')}"`).join(';')).join('\r\n');
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type: 'text/csv;charset=utf-8' }));
  a.download = `pfadimat-${new Date().toISOString().slice(0, 10)}.csv`; a.click();
}

/* ---------- Events ---------- */
document.addEventListener('click', (ev) => {
  const b = ev.target.closest('[data-act],[data-filter]');
  if (!b) return;
  if (b.dataset.filter) { S.filter = b.dataset.filter; localStorage.setItem('pm_filter', S.filter); return render(); }
  const { act, el, id, v } = b.dataset;
  const E = el && findEl(S.data, el);
  const lbl = (x) => `${E?.code} ${x?.label ?? x?.name ?? ''}`.trim();
  switch (act) {
    case 'itemStatus': { const p = E.planen.find((x) => x.id === id); const nv = p.status === v && E.typ === 'Werkzeug' ? '' : v;
      if (p.status !== nv) change({ k: 'item', el, id, f: 'status', v: nv }, `${lbl(p)}: Zustand → ${nv || '–'}`);
      if (E.typ !== 'Werkzeug' && nv !== '??' && p.geprueft !== today()) change({ k: 'item', el, id, f: 'geprueft', v: today() }, p.status === nv ? `${lbl(p)}: geprüft (${nv})` : '');
      render(); break; }
    case 'newRound': if (confirm('Neue Prüfrunde ab heute starten? Dann sind alle Teile gelb (offen), bis sie neu geprüft sind. Der letzte Zustand bleibt erhalten.')) { change({ k: 'root', f: 'pruefrunde', v: today() }, `Neue Prüfrunde gestartet (${fmtDate(today())})`); render(); } break;
    case 'zubStatus': { const z = E.zubehoer.find((x) => x.id === id); if (z.status !== v) change({ k: 'zub', el, id, f: 'status', v }, `${lbl(z)}: ${v}`); render(); break; }
    case 'toggle': S.open[el + id] = !S.open[el + id]; render(); break;
    case 'addItem': { const used = E.planen.map((p) => p.label); const next = E.typ === 'Werkzeug' ? 'Neues Werkzeug' : ('abcdefghijklmnopqrstuvwxyz'.split('').find((c) => !used.includes(c)) || '?'); const it = newItem(next, E.typ); change({ k: 'addItem', el, v: it }, `${E.code}: ${next} hinzugefügt`); S.open[el + it.id] = true; render(); break; }
    case 'delItem': { const p = E.planen.find((x) => x.id === id); if (confirm(`„${lbl(p)}“ wirklich löschen?`)) { change({ k: 'delItem', el, id }, `${lbl(p)} gelöscht`); render(); } break; }
    case 'addZub': { const n = prompt('Welches Zubehör? (z. B. Heringe, Stangen)'); if (n) { change({ k: 'addZub', el, v: { id: uid('z'), name: n.trim(), soll: '', status: '??', notiz: '' } }, `${E.code}: Zubehör ${n} hinzugefügt`); render(); } break; }
    case 'delZub': { const z = E.zubehoer.find((x) => x.id === id); if (confirm(`Zubehör „${z.name}“ entfernen?`)) { change({ k: 'delZub', el, id }, `${lbl(z)} entfernt`); render(); } break; }
    case 'delEl': if (confirm(`${E.code} (${E.name}) mit allen Planen löschen? Das lässt sich nur über GitHub wiederherstellen.`)) { change({ k: 'delEl', el }, `${E.code} gelöscht`); location.hash = '#/'; } break;
    case 'newEl': askNewEl(); break;
    case 'csv': csv(); break;
    case 'setup': askSetup(); break;
  }
});
document.addEventListener('change', (ev) => {
  const t = ev.target; const { k, el, id, f } = t.dataset;
  if (!k) return;
  const E = findEl(S.data, el); if (!E) return;
  const obj = k === 'el' ? E : k === 'item' ? E.planen.find((p) => p.id === id) : E.zubehoer.find((z) => z.id === id);
  const v = t.value.trim();
  if (!obj || (obj[f] ?? '') === v) return;
  if (f === 'status' && v !== '??' && E.typ !== 'Werkzeug') change({ k, el, id, f: 'geprueft', v: today() }, '');
  const names = { status: 'Zustand', geprueft: 'Geprüft am', aufbewahrung: 'Aufbewahrung', makel: 'Makel', label: 'Bahn', typ: 'Typ', info: 'Eigenschaft', datum: 'Festgestellt', ort: 'Ort', bemerkung: 'Bemerkung', menge: 'Menge', notiz: 'Notiz', name: 'Name', code: 'Kürzel', dach: 'Dach', soll: 'Soll' };
  const who = k === 'el' ? E.code : `${E.code} ${obj.label ?? obj.name}`;
  change({ k, el, id, f, v }, `${who}: ${names[f] || f} → „${v.slice(0, 60)}“`);
  if (['typ', 'code', 'label', 'status', 'geprueft', 'aufbewahrung'].includes(f)) render();
});
document.addEventListener('input', (ev) => { if (ev.target.id === 'q') { S.q = ev.target.value; const pos = ev.target.selectionStart; render(); const q = $('#q'); q.focus(); q.setSelectionRange(pos, pos); } });
$('#lockBtn').addEventListener('click', () => {
  if (editing()) { if (S.pending.length) return toast('Moment – wird noch gespeichert …'); S.token = null; localStorage.removeItem('pm_pw'); toast('Bearbeiten aus'); render(); }
  else askUnlock();
});
window.addEventListener('hashchange', () => { render(); scrollTo(0, 0); });
document.addEventListener('visibilitychange', () => { if (!document.hidden && !S.pending.length && !S.saving) load(true); });
setInterval(() => { if (!document.hidden && !S.pending.length && !S.saving) load(true); }, 90000);
// Einrichtung über #/setup erreichbar
window.addEventListener('hashchange', () => { if (location.hash === '#/setup') { askSetup(); history.replaceState(null, '', '#/verlauf'); } });

(async function init() {
  const pw = localStorage.getItem('pm_pw');
  if (pw) { try { await unlockWith(pw); } catch { localStorage.removeItem('pm_pw'); } }
  await load();
  if (location.hash === '#/setup') askSetup();
})();
