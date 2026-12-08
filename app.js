'use strict';
{
const $ = s => document.querySelector(s);
const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const pad = n => String(n).padStart(2, '0');
const ymd = d => d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate());
const today = () => ymd(new Date());
const addDays = (s, n) => { const [y, m, d] = s.split('-').map(Number); return ymd(new Date(y, m - 1, d + n)); };
const pdate = s => { const [y, m, d] = String(s).split('-').map(Number); return new Date(y, (m || 1) - 1, d || 1); };
const fmt = (s, o = {day:'numeric', month:'short'}) => s ? pdate(s).toLocaleDateString('en-AU', o) : '';
const uid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
const STAT = ['On track', 'At risk', 'Off track', 'On hold', 'Complete'];
const SCLS = {'On track':'on', 'At risk':'risk', 'Off track':'off', 'On hold':'hold', 'Complete':'done'};
const GSTAT = ['At risk', 'On track', 'Not started', 'Achieved'];
const GCLS = {'Not started':'hold', 'On track':'on', 'At risk':'risk', 'Achieved':'done'};
const gpill = s => `<span class="pill p-${GCLS[s] || 'hold'}">${esc(s || 'Not started')}</span>`;
const pill = s => `<span class="pill p-${SCLS[s] || 'hold'}">${esc(s || 'No status')}</span>`;
const safeUrl = u => /^https:\/\//i.test(u || '') ? u : (/^\/_blob\//.test(u || '') ? u : '');

let db = null, assets = null, items = new Map(), loadT = null;
const S = { view: 'overview', q: '', tf: 'open', draft: null };
const all = k => [...items.values()].filter(i => i.kind === k);
const byId = id => items.get(id);
const match = i => !S.q || [i.title, i.notes, i.desc, i.attendees, i.owner, i.text, i.from, i.impact, i.measure, i.category, i.highlights, i.facultyNames].join(' ').toLowerCase().includes(S.q);
const status = t => { $('#status').textContent = t; };

/* ---------- storage ---------- */
const chain = {};
const fileUrls = new Map();
function persist(it) { writeLocal(); }
function save(it) {
  if (!it.id) { it.id = uid(); it.createdAt = Date.now(); }
  it.updatedAt = Date.now();
  items.set(it.id, it); persist(it); render();
}
function remove(it) {
  items.delete(it.id); render();
  writeLocal();
  toast(`Deleted “${it.title || 'item'}”`, 'Undo', () => { items.set(it.id, it); persist(it); render(); });
}
/* Standalone storage, encrypted with your passcode (AES-GCM, key from PBKDF2).
   Items live in localStorage, uploaded files in IndexedDB, both on this browser only. */
const LS_KEY = 'chantelle-workspace-v1';          // older unencrypted data, migrated on first lock-in
const VAULT = 'chantelle-workspace-vault';
const AUTO_LOCK_MIN = 30;
const te = new TextEncoder(), td = new TextDecoder();
const toB64 = u8 => { let s = ''; for (let i = 0; i < u8.length; i += 0x8000) s += String.fromCharCode.apply(null, u8.subarray(i, i + 0x8000)); return btoa(s); };
const fromB64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
let KEY = null, SALT = null;
async function deriveKey(pass, salt) {
  const base = await crypto.subtle.importKey('raw', te.encode(pass), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 310000, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function seal(bytes) { const iv = crypto.getRandomValues(new Uint8Array(12)); const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, KEY, bytes)); return { iv, ct }; }
async function open_(iv, ct, key = KEY) { return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct)); }

let writeChain = Promise.resolve();
function writeLocal() {
  if (!KEY) return;
  const snapshot = JSON.stringify([...items.values()]), key = KEY, salt = SALT;
  writeChain = writeChain.then(async () => {
    if (KEY !== key) return;
    const { iv, ct } = await seal(te.encode(snapshot));
    localStorage.setItem(VAULT, JSON.stringify({ v: 1, salt: toB64(salt), iv: toB64(iv), ct: toB64(ct) }));
  }).catch(() => toast('Browser storage is full. Use Back up data, then remove old items.'));
}
const idb = (() => {
  let p = null;
  const open = () => p || (p = new Promise((res, rej) => { const r = indexedDB.open('chantelle-workspace-files', 1); r.onupgradeneeded = () => r.result.createObjectStore('files'); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }));
  const tx = (mode, fn) => open().then(d => new Promise((res, rej) => { const t = d.transaction('files', mode); const q = fn(t.objectStore('files')); t.oncomplete = () => res(q && q.result); t.onerror = () => rej(t.error); }));
  return {
    put: async (id, file) => { const { iv, ct } = await seal(new Uint8Array(await file.arrayBuffer())); return tx('readwrite', s => s.put({ iv, ct, type: file.type }, id)); },
    get: async id => { const r = await tx('readonly', s => s.get(id)); if (!r) return null; if (r instanceof Blob) return r; return new Blob([await open_(r.iv, r.ct)], { type: r.type || 'application/octet-stream' }); }
  };
})();

/* ---------- lock screen ---------- */
function showLock(mode, msg = '') {
  document.body.classList.add('locked');
  const L = $('#lock'); L.hidden = false; L.dataset.mode = mode;
  $('#lockTitle').textContent = mode === 'create' ? 'Set your passcode' : 'Welcome back';
  $('#lockSub').textContent = mode === 'create' ? 'Your passcode encrypts everything this workspace saves on this device. There’s no reset: if you forget it, the data can’t be recovered, so keep a backup.' : 'Enter your passcode to unlock your workspace.';
  $('#pass2Wrap').hidden = mode !== 'create';
  $('#lockGo').textContent = mode === 'create' ? 'Create passcode' : 'Unlock';
  $('#lockMsg').textContent = msg; $('#pass').value = $('#pass2').value = '';
  setTimeout(() => $('#pass').focus(), 30);
}
async function unlock(pass) {
  const v = JSON.parse(localStorage.getItem(VAULT));
  const salt = fromB64(v.salt), key = await deriveKey(pass, salt);
  let list;
  try { list = JSON.parse(td.decode(await open_(fromB64(v.iv), fromB64(v.ct), key))); } catch { return false; }
  KEY = key; SALT = salt; items = new Map(list.map(i => [i.id, i])); return true;
}
async function create(pass) {
  SALT = crypto.getRandomValues(new Uint8Array(16)); KEY = await deriveKey(pass, SALT);
  try { const raw = localStorage.getItem(LS_KEY); if (raw) items = new Map(JSON.parse(raw).map(i => [i.id, i])); } catch {}
  writeLocal(); await writeChain; localStorage.removeItem(LS_KEY);
}
function lockNow() {
  KEY = null; items = new Map(); for (const u of fileUrls.values()) if (u) URL.revokeObjectURL(u); fileUrls.clear();
  closeModal(); render(); showLock('unlock');
}
document.addEventListener('submit', async e => {
  if (e.target.id !== 'lockForm') return;
  e.preventDefault(); e.stopImmediatePropagation();
  const mode = $('#lock').dataset.mode, p = $('#pass').value;
  if (mode === 'create') {
    if (p.length < 6) { $('#lockMsg').textContent = 'Use at least 6 characters.'; return; }
    if (p !== $('#pass2').value) { $('#lockMsg').textContent = 'Those passcodes don’t match.'; return; }
  }
  $('#lockGo').disabled = true; $('#lockMsg').textContent = mode === 'create' ? 'Setting up…' : 'Unlocking…';
  const ok = mode === 'create' ? (await create(p), true) : await unlock(p);
  $('#lockGo').disabled = false;
  if (!ok) { $('#lockMsg').textContent = 'That passcode isn’t right.'; $('#pass').select(); return; }
  $('#lock').hidden = true; document.body.classList.remove('locked'); lastAct = Date.now(); render();
  if (mode === 'create') toast('Passcode set. Your workspace is now encrypted on this device.');
}, true);
let lastAct = Date.now();
['pointerdown', 'keydown', 'scroll'].forEach(ev => addEventListener(ev, () => { lastAct = Date.now(); }, { passive: true }));
setInterval(() => { if (KEY && Date.now() - lastAct > AUTO_LOCK_MIN * 60000) lockNow(); }, 30000);

async function connect() {
  if (!(window.crypto && crypto.subtle && window.indexedDB)) {
    showLock('unlock'); ['#pass', '#lockGo'].forEach(q => { const n = $(q); (n.closest('label') || n).hidden = true; });
    $('#lockSub').textContent = 'This page needs a secure (https) address and a browser that allows storage. Open it from its https link.'; return;
  }
  assets = { upload: async f => { const id = 'f' + uid(); await idb.put(id, f); return { id, contentType: f.type }; } };
  db = { local: true };
  showLock(localStorage.getItem(VAULT) ? 'unlock' : 'create');
}

/* ---------- toast ---------- */
let toastT, toastFn;
function toast(msg, btn = '', fn = null) {
  $('#toastMsg').textContent = msg; $('#toastBtn').textContent = btn; toastFn = fn;
  $('#toast').classList.add('on'); clearTimeout(toastT); toastT = setTimeout(() => $('#toast').classList.remove('on'), 6000);
}
$('#toastBtn').onclick = () => { if (toastFn) toastFn(); $('#toast').classList.remove('on'); };

/* ---------- shared bits ---------- */
const projName = id => byId(id)?.title || '';
const attHtml = (list, editable) => (list || []).length ? `<div class="att">${list.map((a, i) => {
  if (a.t === 'file') return `<a class="file" href="#" data-file="${esc(a.id)}">${esc(a.label || 'File')}</a>${editable ? `<button type="button" data-rmatt="${i}" aria-label="Remove">×</button>` : ''}`;
  const href = safeUrl(a.url);
  const inner = esc(a.label || a.url || 'Attachment');
  const x = editable ? `<button type="button" data-rmatt="${i}" aria-label="Remove ${inner}">×</button>` : '';
  return href ? `<a class="${a.t === 'file' ? 'file' : ''}" href="${esc(href)}" target="_blank" rel="noopener">${inner}</a>${x}` : `<span>${inner}</span>${x}`;
}).join('')}</div>` : '';
const isOver = t => !t.done && t.due && t.due < today();
function todoRow(t) {
  const due = t.due ? `<span class="${isOver(t) ? 'over' : ''}">${isOver(t) ? 'Overdue · ' : 'Due '}${fmt(t.due)}</span>` : '';
  const p = t.projectId && byId(t.projectId) ? `<span class="tag">${esc(projName(t.projectId))}</span>` : '';
  const m = t.meetingId && byId(t.meetingId) ? `<span>From: ${esc(byId(t.meetingId).title)}</span>` : '';
  const a = (t.att || []).length ? `<span>${t.att.length} attachment${t.att.length > 1 ? 's' : ''}</span>` : '';
  return `<div class="row ${t.done ? 'done' : ''}"><input type="checkbox" class="chk" data-done="${esc(t.id)}" ${t.done ? 'checked' : ''} aria-label="Mark ${esc(t.title)} done">
    <div class="rbody"><button class="rt" data-edit="${esc(t.id)}">${esc(t.title)}</button>
    <div class="meta"><span class="prio ${esc(t.priority || 'Medium')}" title="${esc(t.priority || 'Medium')} priority"></span>${due}${p}${m}${a}</div></div></div>`;
}
const sortTodos = l => l.sort((a, b) => (a.done - b.done) || ((a.due || '9999') < (b.due || '9999') ? -1 : (a.due || '9999') > (b.due || '9999') ? 1 : 0) || ({High:0, Medium:1, Low:2}[a.priority] ?? 1) - ({High:0, Medium:1, Low:2}[b.priority] ?? 1));
function weekRange() { const d = new Date(); const dow = (d.getDay() + 6) % 7; const s = addDays(today(), -dow); return [s, addDays(s, 6)]; }
const updatesFor = pid => all('update').filter(u => u.projectId === pid).sort((a, b) => (b.date || '').localeCompare(a.date || '') || b.createdAt - a.createdAt);
function metricInfo(m) {
  const pts = (m.points || []).slice().sort((a, b) => a.d.localeCompare(b.d));
  const last = pts[pts.length - 1], prev = pts[pts.length - 2];
  const lower = m.dir === 'Lower';
  const t = Number(m.target);
  let pct = null;
  if (last && t) pct = Math.max(0, Math.min(100, lower ? (last.v <= t ? 100 : t / last.v * 100) : last.v / t * 100));
  const delta = last && prev ? last.v - prev.v : null;
  const good = delta == null ? null : (lower ? delta < 0 : delta > 0);
  return { pts, last, prev, pct, delta, good };
}
const unitFmt = (v, u) => v == null || v === '' ? '–' : (u === '%' ? `${+v}%` : u === '$' ? `$${(+v).toLocaleString('en-AU')}` : `${(+v).toLocaleString('en-AU')}${u === 'days' ? ' days' : ''}`);

/* ---------- hero ---------- */
function renderHero() {
  const h = new Date().getHours();
  const hi = h < 12 ? 'Good morning' : h < 17 ? 'Good afternoon' : 'Good evening';
  const todos = all('todo'), open = todos.filter(t => !t.done), over = open.filter(isOver);
  const [ws, we] = weekRange();
  const wk = all('meeting').filter(m => m.date >= ws && m.date <= we);
  const act = all('project').filter(p => p.status !== 'Complete');
  $('#hero').innerHTML = `<div class="wrap"><img class="runner" src="runner.png" alt=""><h1>${hi}, Chantelle</h1>
    <p>${new Date().toLocaleDateString('en-AU', {weekday:'long', day:'numeric', month:'long', year:'numeric'})}</p>
    <div class="stats">
      <button class="stat" data-go="todos" data-tf="open"><strong>${open.length}</strong><span>Open to-dos</span></button>
      <button class="stat warn" data-go="todos" data-tf="over"><strong>${over.length}</strong><span>Overdue</span></button>
      <button class="stat pur" data-go="meetings"><strong>${wk.length}</strong><span>Meetings this week</span></button>
      <button class="stat" data-go="projects"><strong>${act.length}</strong><span>Active projects</span></button>
    </div></div>`;
}

/* ---------- views ---------- */
function vOverview() {
  const soon = sortTodos(all('todo').filter(t => !t.done && match(t))).slice(0, 7);
  const projs = all('project').filter(match).sort((a, b) => STAT.indexOf(a.status) - STAT.indexOf(b.status));
  const mtgs = all('meeting').filter(match).sort((a, b) => (b.date || '').localeCompare(a.date || '')).slice(0, 4);
  const mets = all('metric').filter(match).slice(0, 4);
  const goals = all('goal').filter(match).sort((a, b) => GSTAT.indexOf(a.status) - GSTAT.indexOf(b.status)).slice(0, 5);
  return `${S.q ? `<p class="note">Showing matches for “${esc(S.q)}”</p>` : ''}
  <div class="grid2"><div>
    <div class="panel"><div class="ph"><h2>Up next</h2><div class="pa"><button class="link" data-go="todos">All to-dos</button><button class="plus" data-new="todo" aria-label="Add to-do" title="Add to-do">+</button></div></div>
      ${soon.length ? soon.map(todoRow).join('') : '<p class="empty">Nothing open. Add a to-do with + New.</p>'}</div>
    <div class="panel"><div class="ph"><h2>Recent meeting notes</h2><div class="pa"><button class="link" data-go="meetings">All meetings</button><button class="plus" data-new="meeting" aria-label="Add meeting notes" title="Add meeting notes">+</button></div></div>
      ${mtgs.length ? mtgs.map(mtgRow).join('') : '<p class="empty">No meeting notes yet.</p>'}</div>
  </div><div>
    <div class="panel"><div class="ph"><h2>Project health</h2><div class="pa"><button class="link" data-go="projects">All projects</button><button class="plus" data-new="project" aria-label="Add project" title="Add project">+</button></div></div>
      ${projs.length ? projs.map(p => `<div class="hl" data-proj="${esc(p.id)}"><strong>${esc(p.title)}</strong>${pill(p.status)}<div class="prog"><i style="width:${Math.max(0, Math.min(100, +p.progress || 0))}%"></i></div></div>`).join('') : '<p class="empty">No projects yet.</p>'}</div>
    <div class="panel"><div class="ph"><h2>Tracking</h2><div class="pa"><button class="link" data-go="tracking">Reporting</button><button class="plus" data-new="metric" aria-label="Add measure" title="Add measure">+</button></div></div>
      ${mets.length ? mets.map(m => { const x = metricInfo(m); return `<div class="hl" data-go="tracking"><strong>${esc(m.title)}</strong><span>${unitFmt(x.last?.v, m.unit)} <small style="color:var(--mute)">/ ${unitFmt(m.target, m.unit)}</small></span><div class="prog"><i style="width:${x.pct ?? 0}%;background:${x.pct >= 100 ? 'var(--green)' : 'var(--gold)'}"></i></div></div>`; }).join('') : '<p class="empty">No measures yet.</p>'}</div>
    <div class="panel"><div class="ph"><h2>Review goals</h2><div class="pa"><button class="link" data-go="review">Performance review</button><button class="plus" data-new="goal" aria-label="Add review goal" title="Add review goal">+</button></div></div>
      ${goals.length ? goals.map(goalLine).join('') : '<p class="empty">No review goals yet.</p>'}</div>
  </div></div>`;
}
function mtgRow(m) {
  const d = m.date ? pdate(m.date) : null;
  return `<div class="mtg" data-edit="${esc(m.id)}" tabindex="0" role="button"><div class="day"><b>${d ? d.getDate() : '–'}</b><span>${d ? d.toLocaleDateString('en-AU', {month:'short'}) : ''}</span></div>
  <div><h3>${esc(m.title)}</h3><div class="meta">${m.attendees ? `<span>${esc(m.attendees)}</span>` : ''}${m.projectId && byId(m.projectId) ? `<span class="tag">${esc(projName(m.projectId))}</span>` : ''}${(m.att || []).length ? `<span>${m.att.length} attachment${m.att.length > 1 ? 's' : ''}</span>` : ''}</div>
  ${m.notes ? `<p class="snip">${esc(m.notes)}</p>` : ''}</div></div>`;
}
function vMeetings() {
  const l = all('meeting').filter(match).sort((a, b) => (b.date || '').localeCompare(a.date || ''));
  let cur = '', out = '';
  for (const m of l) { const mo = m.date ? fmt(m.date, {month:'long', year:'numeric'}) : 'No date'; if (mo !== cur) { out += `<p class="month">${esc(mo)}</p>`; cur = mo; } out += mtgRow(m); }
  return `<div class="panel"><div class="ph"><h2>Meeting notes</h2><button class="plus" data-new="meeting" aria-label="Add meeting notes" title="Add meeting notes">+</button></div>
    ${out || '<p class="empty">No meeting notes yet. Capture your first one with + Meeting notes.</p>'}</div>`;
}
function vTodos() {
  const t0 = today(), wk = addDays(t0, 7);
  const F = { open: ['Open', t => !t.done], today: ['Today', t => !t.done && t.due === t0], over: ['Overdue', isOver], week: ['Next 7 days', t => !t.done && t.due && t.due >= t0 && t.due <= wk], nodate: ['No date', t => !t.done && !t.due], done: ['Done', t => t.done] };
  const l = sortTodos(all('todo').filter(F[S.tf][1]).filter(match));
  if (S.tf === 'done') l.sort((a, b) => (b.doneAt || 0) - (a.doneAt || 0));
  const projOpts = all('project').map(p => `<option value="${esc(p.id)}">${esc(p.title)}</option>`).join('');
  return `<div class="panel"><div class="ph"><h2>To-dos</h2><button class="plus" data-new="todo" aria-label="Add to-do" title="Add to-do">+</button></div>
    <form class="quick" id="quickTodo"><input type="text" name="title" placeholder="Add a to-do and press Enter" aria-label="New to-do" required>
      <input type="date" name="due" aria-label="Due date"><select name="priority" aria-label="Priority"><option>Medium</option><option>High</option><option>Low</option></select>
      <select name="projectId" aria-label="Project"><option value="">No project</option>${projOpts}</select><button class="btn">Add</button></form>
    <div class="chips">${Object.entries(F).map(([k, [n, f]]) => `<button class="chip ${S.tf === k ? 'on' : ''}" data-tf="${k}">${n} <span style="opacity:.7">${all('todo').filter(f).length}</span></button>`).join('')}</div>
    ${l.length ? l.map(todoRow).join('') : '<p class="empty">Nothing here.</p>'}</div>`;
}
function vProjects() {
  const l = all('project').filter(match).sort((a, b) => STAT.indexOf(a.status) - STAT.indexOf(b.status) || (a.due || '9').localeCompare(b.due || '9'));
  return `<div class="ph"><h2 style="font-size:24px">Projects</h2><button class="plus" data-new="project" aria-label="Add project" title="Add project">+</button></div>
  ${l.length ? `<div class="pgrid">${l.map(p => {
    const u = updatesFor(p.id)[0]; const open = all('todo').filter(t => t.projectId === p.id && !t.done).length;
    return `<button class="pcard s-${SCLS[p.status] || 'on'}" data-proj="${esc(p.id)}"><div class="meta">${pill(p.status)}${p.due ? `<span>Due ${fmt(p.due)}</span>` : ''}</div>
      <h3>${esc(p.title)}</h3><div class="prog" aria-label="${+p.progress || 0}% complete"><i style="width:${Math.max(0, Math.min(100, +p.progress || 0))}%"></i></div>
      <div class="meta"><span>${+p.progress || 0}% complete</span><span>${open} open to-do${open === 1 ? '' : 's'}</span>${p.owner ? `<span>${esc(p.owner)}</span>` : ''}</div>
      ${u ? `<div class="last"><strong>${fmt(u.date)}:</strong> ${esc(u.text)}</div>` : '<div class="last">No updates yet</div>'}</button>`;
  }).join('')}</div>` : '<div class="panel"><p class="empty">No projects yet. Start one with + Project.</p></div>'}`;
}
function vTracking() {
  const mets = all('metric').filter(match);
  const todos = all('todo'), t0 = today(), d7 = addDays(t0, -7), d30 = addDays(t0, -30);
  const doneDay = t => t.doneAt ? ymd(new Date(t.doneAt)) : '';
  const done7 = todos.filter(t => t.done && doneDay(t) >= d7).length, done30 = todos.filter(t => t.done && doneDay(t) >= d30).length;
  const projs = all('project'); const cnt = STAT.map(s => projs.filter(p => (p.status || 'On track') === s).length);
  const col = ['var(--green)', '#e0a100', 'var(--red)', 'var(--grey)', 'var(--purple)'];
  const mo = t0.slice(0, 7);
  return `<div class="panel"><div class="ph"><h2>This month at a glance</h2></div>
    <div class="kv"><div><strong>${done7}</strong><span>To-dos done, last 7 days</span></div><div><strong>${done30}</strong><span>To-dos done, last 30 days</span></div>
    <div><strong>${todos.filter(isOver).length}</strong><span>Overdue now</span></div><div><strong>${all('meeting').filter(m => (m.date || '').startsWith(mo)).length}</strong><span>Meetings this month</span></div></div>
    ${projs.length ? `<p style="margin:16px 0 0;font-weight:600">Project status</p><div class="sbar">${cnt.map((c, i) => c ? `<i style="width:${c / projs.length * 100}%;background:${col[i]}" title="${STAT[i]}: ${c}"></i>` : '').join('')}</div>
    <div class="legend">${cnt.map((c, i) => c ? `<span><b style="background:${col[i]}"></b>${STAT[i]} ${c}</span>` : '').join('')}</div>` : ''}</div>
  <div class="ph"><h2 style="font-size:24px">Tracking</h2><button class="plus" data-new="metric" aria-label="Add measure" title="Add measure">+</button></div>
  ${mets.length ? `<div class="mgrid">${mets.map(metricCard).join('')}</div>` : '<div class="panel"><p class="empty">Add a measure, such as TKA adoption or NPS, and log values over time.</p></div>'}
  <div class="panel" style="margin-top:20px"><div class="ph"><h2>Weekly report</h2><button class="btn sm" id="copyReport">Copy report</button></div>
    <pre class="report" id="reportText">${esc(weeklyReport())}</pre></div>`;
}
function goalLine(g) {
  const ev = all('win').filter(w => w.goalId === g.id).length;
  return `<div class="hl" data-edit="${esc(g.id)}"><strong>${esc(g.title)}</strong>${gpill(g.status)}<div class="prog"><i style="width:${Math.max(0, Math.min(100, +g.progress || 0))}%;background:${g.status === 'Achieved' ? 'var(--purple)' : 'var(--gold)'}"></i></div><span class="meta" style="grid-column:1/-1">${esc(g.category || '')}${ev ? ` · ${ev} piece${ev > 1 ? 's' : ''} of evidence` : ''}</span></div>`;
}
function vReview() {
  const goals = all('goal').filter(match).sort((a, b) => GSTAT.indexOf(a.status) - GSTAT.indexOf(b.status) || (a.due || '9').localeCompare(b.due || '9'));
  const wins = all('win').filter(match).sort((a, b) => (b.date || '').localeCompare(a.date || ''));
  const fb = all('feedback').filter(match).sort((a, b) => (b.date || '').localeCompare(a.date || ''));
  const allG = all('goal'), avg = allG.length ? Math.round(allG.reduce((s, g) => s + (+g.progress || 0), 0) / allG.length) : 0;
  return `<div class="panel"><div class="ph"><h2>Review at a glance</h2><button class="btn sm" id="copyReview">Copy self-review</button></div>
    <div class="kv"><div><strong>${allG.filter(g => g.status === 'Achieved').length}/${allG.length}</strong><span>Goals achieved</span></div><div><strong>${avg}%</strong><span>Average goal progress</span></div>
    <div><strong>${all('win').length}</strong><span>Achievements logged</span></div><div><strong>${all('feedback').length}</strong><span>Feedback received</span></div></div></div>
  <div class="ph"><h2 style="font-size:24px">Goals</h2>${'<button class="plus" data-new="goal" aria-label="Add review goal" title="Add review goal">+</button>'}</div>
  ${goals.length ? `<div class="pgrid">${goals.map(g => { const ev = all('win').filter(w => w.goalId === g.id);
    return `<button class="pcard s-${GCLS[g.status] === 'done' ? 'done' : GCLS[g.status] || 'hold'}" data-edit="${esc(g.id)}"><div class="meta">${gpill(g.status)}${g.category ? `<span class="tag">${esc(g.category)}</span>` : ''}${g.due ? `<span>By ${fmt(g.due)}</span>` : ''}</div>
      <h3>${esc(g.title)}</h3><div class="prog"><i style="width:${Math.max(0, Math.min(100, +g.progress || 0))}%"></i></div>
      <div class="meta"><span>${+g.progress || 0}% complete</span><span>${ev.length} piece${ev.length === 1 ? '' : 's'} of evidence</span></div>
      ${g.measure ? `<div class="last"><strong>Measure:</strong> ${esc(g.measure)}</div>` : ''}</button>`; }).join('')}</div>` : '<div class="panel"><p class="empty">Add the goals you’ll be reviewed on, then log evidence against them through the year.</p></div>'}
  <div class="grid2" style="margin-top:20px"><div class="panel"><div class="ph"><h2>Achievements and evidence</h2><button class="plus" data-new="win" aria-label="Add achievement" title="Add achievement">+</button></div>
    ${wins.length ? wins.map(w => `<div class="upd" data-edit="${esc(w.id)}" style="cursor:pointer"><div class="meta"><strong style="color:var(--ink)">${fmt(w.date, {day:'numeric', month:'short', year:'numeric'})}</strong>${w.goalId && byId(w.goalId) ? `<span class="tag">${esc(byId(w.goalId).title)}</span>` : ''}</div><p style="font-weight:600">${esc(w.title)}</p>${w.impact ? `<p class="snip">${esc(w.impact)}</p>` : ''}${attHtml(w.att)}</div>`).join('') : '<p class="empty">Log wins as they happen, with links or files as evidence.</p>'}</div>
  <div class="panel"><div class="ph"><h2>Feedback</h2><button class="plus" data-new="feedback" aria-label="Add feedback" title="Add feedback">+</button></div>
    ${fb.length ? fb.map(f => `<div class="upd" data-edit="${esc(f.id)}" style="cursor:pointer;border-left-color:var(--purple)"><div class="meta"><strong style="color:var(--ink)">${esc(f.from || 'Feedback')}</strong><span>${fmt(f.date, {day:'numeric', month:'short', year:'numeric'})}</span></div><p style="font-weight:600">${esc(f.title)}</p>${f.notes ? `<p class="snip">${esc(f.notes)}</p>` : ''}</div>`).join('') : '<p class="empty">Keep kind words and constructive notes here.</p>'}</div></div>`;
}
function reviewText() {
  const L = [`Self-review – ${fmt(today(), {day:'numeric', month:'long', year:'numeric'})}`, ''];
  for (const g of all('goal').sort((a, b) => GSTAT.indexOf(a.status) - GSTAT.indexOf(b.status))) {
    L.push(`${g.title} – ${g.status || 'Not started'}, ${+g.progress || 0}%`);
    if (g.measure) L.push(`  Measure: ${g.measure}`);
    if (g.notes) L.push(`  ${g.notes.split('\n').join('\n  ')}`);
    const ev = all('win').filter(w => w.goalId === g.id).sort((a, b) => (a.date || '').localeCompare(b.date || ''));
    ev.forEach(w => L.push(`  • ${fmt(w.date)}: ${w.title}${w.impact ? ' – ' + w.impact.split('\n')[0] : ''}`));
    L.push('');
  }
  const loose = all('win').filter(w => !w.goalId || !byId(w.goalId));
  if (loose.length) { L.push('Other achievements'); loose.forEach(w => L.push(`  • ${fmt(w.date)}: ${w.title}`)); L.push(''); }
  const fb = all('feedback'); if (fb.length) { L.push('Feedback received'); fb.forEach(f => L.push(`  • ${f.from ? f.from + ': ' : ''}${f.title}`)); }
  return L.join('\n').trim();
}
function metricCard(m) {
  const x = metricInfo(m);
  const d = x.delta == null ? '' : `<span class="delta ${x.good ? 'good' : 'bad'}">${x.delta > 0 ? '+' : ''}${+x.delta.toFixed(2)}${m.unit === '%' ? ' pts' : ''} since ${fmt(x.prev.d)}</span>`;
  return `<div class="metric"><div class="ph" style="margin:0"><h3>${esc(m.title)}</h3><button class="link" data-edit="${esc(m.id)}">Edit</button></div>
    <div class="big">${unitFmt(x.last?.v, m.unit)} <small>target ${m.dir === 'Lower' ? '≤' : '≥'} ${unitFmt(m.target, m.unit)}</small></div>${d}
    <div class="spark" data-spark="${esc(m.id)}"></div>
    <div class="meta"><span>${x.pts.length} reading${x.pts.length === 1 ? '' : 's'}</span>${x.last ? `<span>Latest ${fmt(x.last.d, {day:'numeric', month:'short', year:'numeric'})}</span>` : ''}${x.pct != null ? `<span>${Math.round(x.pct)}% of target</span>` : ''}</div>
    <form class="logrow" data-log="${esc(m.id)}"><input type="date" name="d" value="${today()}" aria-label="Date"><input type="number" step="any" name="v" placeholder="New value" aria-label="Value" required><button class="btn sm">Log</button></form></div>`;
}
function drawSparks() {
  document.querySelectorAll('[data-spark]').forEach(el => {
    const m = byId(el.dataset.spark); if (!m) return;
    const pts = metricInfo(m).pts, t = Number(m.target);
    if (!pts.length) { el.innerHTML = '<p class="empty">Log a value to start the chart.</p>'; return; }
    const vals = pts.map(p => p.v).concat(t ? [t] : []);
    let lo = Math.min(...vals), hi = Math.max(...vals); if (lo === hi) { lo -= 1; hi += 1; } const padv = (hi - lo) * .15; lo -= padv; hi += padv;
    const W = 300, H = 100, X = i => pts.length === 1 ? W / 2 : 6 + i * (W - 12) / (pts.length - 1), Y = v => H - (v - lo) / (hi - lo) * H;
    const line = pts.map((p, i) => `${X(i).toFixed(1)},${Y(p.v).toFixed(1)}`).join(' ');
    el.innerHTML = `<svg viewBox="0 0 ${W} ${H}" preserveAspectRatio="none" aria-label="${esc(m.title)} trend">
      ${t ? `<line x1="0" x2="${W}" y1="${Y(t)}" y2="${Y(t)}" stroke="var(--purple)" stroke-width="2" stroke-dasharray="6 5" vector-effect="non-scaling-stroke"/>` : ''}
      <polyline points="0,${H} ${line} ${W},${H}" fill="var(--gold)" opacity=".14" stroke="none"/>
      <polyline points="${line}" fill="none" stroke="var(--gold)" stroke-width="3.5" stroke-linejoin="round" stroke-linecap="round" vector-effect="non-scaling-stroke"/></svg>`;
  });
}
function weeklyReport() {
  const t0 = today(), d7 = addDays(t0, -7), n7 = addDays(t0, 7), todos = all('todo');
  const doneDay = t => t.doneAt ? ymd(new Date(t.doneAt)) : '';
  const L = [`Weekly report – ${fmt(t0, {day:'numeric', month:'long', year:'numeric'})}`, ''];
  const sec = (h, arr) => { L.push(h); L.push(...(arr.length ? arr : ['  – none'])); L.push(''); };
  sec('Completed this week', todos.filter(t => t.done && doneDay(t) >= d7).map(t => `  • ${t.title}`));
  sec('Due in the next 7 days', sortTodos(todos.filter(t => !t.done && t.due && t.due >= t0 && t.due <= n7)).map(t => `  • ${t.title} (${fmt(t.due)})`));
  sec('Overdue', todos.filter(isOver).map(t => `  • ${t.title} (was due ${fmt(t.due)})`));
  sec('Projects', all('project').filter(p => p.status !== 'Complete').map(p => { const u = updatesFor(p.id)[0]; return `  • ${p.title}: ${p.status || 'On track'}, ${+p.progress || 0}%${u ? ` – ${fmt(u.date)}: ${u.text.split('\n')[0]}` : ''}`; }));
  sec('Tracking', all('metric').map(m => { const x = metricInfo(m); return `  • ${m.title}: ${unitFmt(x.last?.v, m.unit)} (target ${unitFmt(m.target, m.unit)})`; }));
  sec('Meetings this week', all('meeting').filter(m => m.date >= d7 && m.date <= t0).sort((a, b) => a.date.localeCompare(b.date)).map(m => `  • ${fmt(m.date)} – ${m.title}`));
  return L.join('\n').trim();
}

/* ---------- editors ---------- */
const FIELDS = {
  todo: [['title', 'To-do', 'text', 'full'], ['due', 'Due date', 'date'], ['priority', 'Priority', ['High', 'Medium', 'Low']], ['projectId', 'Project', 'proj'], ['meetingId', 'From meeting', 'mtg'], ['notes', 'Notes', 'area', 'full']],
  meeting: [['title', 'Meeting', 'text', 'full'], ['date', 'Date', 'date'], ['projectId', 'Project', 'proj'], ['attendees', 'Attendees', 'text', 'full'], ['notes', 'Notes', 'area big', 'full']],
  project: [['title', 'Project name', 'text', 'full'], ['status', 'Status', STAT], ['progress', 'Progress %', 'num'], ['owner', 'Owner', 'text'], ['due', 'Target date', 'date'], ['desc', 'Summary', 'area', 'full']],
  goal: [['title', 'Goal', 'text', 'full'], ['category', 'Area', ['Business impact', 'Surgeon education', 'Stakeholders', 'Leadership', 'Personal development']], ['status', 'Status', ['Not started', 'On track', 'At risk', 'Achieved']], ['progress', 'Progress %', 'num'], ['due', 'Due by', 'date'], ['measure', 'How it’s measured', 'text', 'full'], ['notes', 'Notes and reflections', 'area', 'full']],
  win: [['title', 'Achievement', 'text', 'full'], ['date', 'Date', 'date'], ['goalId', 'Supports goal', 'goal'], ['impact', 'Impact', 'area', 'full']],
  feedback: [['title', 'Summary', 'text', 'full'], ['from', 'From', 'text'], ['date', 'Date', 'date'], ['notes', 'Feedback in full', 'area', 'full']],
  metric: [['title', 'Measure', 'text', 'full'], ['unit', 'Unit', ['%', '#', 'days', '$']], ['dir', 'Better when', ['Higher', 'Lower']], ['target', 'Target', 'num'], ['notes', 'Source or notes', 'area', 'full']],
};
const NAMES = { todo: 'to-do', meeting: 'meeting notes', project: 'project', metric: 'measure', goal: 'review goal', win: 'achievement', feedback: 'feedback' };
function field([k, label, type, cls], it) {
  const v = it[k] ?? '';
  let inp;
  if (Array.isArray(type)) inp = `<select name="${k}">${type.map(o => `<option ${o === v ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select>`;
  else if (type === 'proj' || type === 'mtg' || type === 'goal') inp = `<select name="${k}"><option value="">None</option>${all({proj:'project', mtg:'meeting', goal:'goal'}[type]).map(p => `<option value="${esc(p.id)}" ${p.id === v ? 'selected' : ''}>${esc(p.title)}${p.date ? ' – ' + fmt(p.date) : ''}</option>`).join('')}</select>`;
  else if (type.startsWith('area')) inp = `<textarea name="${k}" class="${type.includes('big') ? 'big' : ''}">${esc(v)}</textarea>`;
  else inp = `<input name="${k}" type="${type === 'num' ? 'number' : type}" ${type === 'num' ? 'step="any"' : ''} value="${esc(v)}" ${k === 'title' ? 'required' : ''}>`;
  return `<label class="${cls || ''}">${label}${inp}</label>`;
}
function attEditor() {
  return `<div class="full sub" style="margin-top:4px;padding-top:12px"><h3>Attachments and links</h3><div id="attList">${attHtml(S.draft.att, true) || '<p class="empty" style="padding:0">None yet.</p>'}</div>
    <div class="addlink"><input id="lnLabel" placeholder="Label (optional)" aria-label="Link label"><input id="lnUrl" placeholder="https://…" aria-label="Link address" inputmode="url"><button type="button" class="btn sm ghost" id="addLink">Add link</button>
    ${assets ? `<label class="btn sm dark" style="display:inline-flex;align-items:center;cursor:pointer">Upload file<input type="file" id="upFile" multiple hidden></label>` : ''}</div>
    ${assets ? '<p class="note" style="margin:6px 0 0">Files are kept in this browser on this device.</p>' : '<p class="note" style="margin:6px 0 0">This browser doesn’t allow file storage, so add links instead.</p>'}</div>`;
}
function openModal(html) { $('#modal').innerHTML = html; $('#scrim').classList.add('on'); document.body.style.overflow = 'hidden'; setTimeout(() => $('#modal').querySelector('input,textarea,button')?.focus(), 30); }
function closeModal() { $('#scrim').classList.remove('on'); document.body.style.overflow = ''; S.draft = null; }
function openEditor(kind, it = null, preset = {}) {
  if (kind === 'month') return openMonthEditor(it);
  S.draft = it ? JSON.parse(JSON.stringify(it)) : { kind, att: [], priority: 'Medium', status: kind === 'goal' ? 'Not started' : 'On track', unit: '%', dir: 'Higher', date: ['meeting', 'win', 'feedback'].includes(kind) ? today() : '', progress: 0, ...preset };
  S.draft.att = S.draft.att || [];
  const d = S.draft;
  let extra = '';
  if (kind === 'meeting' && it) {
    const acts = sortTodos(all('todo').filter(t => t.meetingId === it.id));
    extra = `<div class="sub"><h3>Action items</h3>${acts.map(todoRow).join('') || '<p class="empty" style="padding:0 0 6px">None yet.</p>'}
      <div class="addlink"><input id="actTitle" placeholder="New action item" aria-label="New action item"><input id="actDue" type="date" aria-label="Due"><button type="button" class="btn sm ghost" id="addAct">Add action</button></div></div>`;
  }
  openModal(`<h2>${it ? 'Edit' : 'New'} ${NAMES[kind]}</h2>
    <form class="form" id="edForm">${FIELDS[kind].map(f => field(f, d)).join('')}${kind !== 'metric' ? attEditor() : ''}</form>${extra}
    <div class="mfoot">${it ? '<button class="del" id="delBtn">Delete</button>' : ''}${kind === 'meeting' && it ? '<button class="btn sm ghost" id="copyNotes">Copy notes</button>' : ''}
      <button class="btn ghost" id="cancelBtn">Cancel</button><button class="btn" id="saveBtn">Save</button></div>`);
}
function readForm() {
  const f = $('#edForm'); if (!f) return null;
  for (const el of f.elements) if (el.name) S.draft[el.name] = el.type === 'number' ? (el.value === '' ? '' : +el.value) : el.value.trim();
  return S.draft;
}
function commitEditor() {
  const d = readForm(); if (!d) return;
  if (!d.title) { $('#edForm [name=title]').focus(); return; }
  if (d.kind === 'project' || d.kind === 'goal') d.progress = Math.max(0, Math.min(100, +d.progress || 0));
  const wasProj = d.kind === 'project'; save(d); closeModal();
  toast('Saved'); if (wasProj) openProject(d.id);
}
function openProject(id) {
  const p = byId(id); if (!p) return;
  const ups = updatesFor(id), tds = sortTodos(all('todo').filter(t => t.projectId === id)), ms = all('meeting').filter(m => m.projectId === id).sort((a, b) => (b.date || '').localeCompare(a.date || ''));
  S.draft = { kind: 'update', projectId: id, att: [], date: today(), status: p.status };
  openModal(`<div class="meta" style="margin-bottom:6px">${pill(p.status)}${p.due ? `<span>Target ${fmt(p.due, {day:'numeric', month:'short', year:'numeric'})}</span>` : ''}${p.owner ? `<span>${esc(p.owner)}</span>` : ''}</div>
    <h2>${esc(p.title)}</h2><div class="prog"><i style="width:${+p.progress || 0}%"></i></div><p class="meta" style="margin:6px 0 0">${+p.progress || 0}% complete</p>
    ${p.desc ? `<p style="white-space:pre-line">${esc(p.desc)}</p>` : ''}${attHtml(p.att)}
    <div class="sub"><h3>Post an update</h3><form class="form" id="edForm">
      <label class="full">Update<textarea name="text" placeholder="What moved, what’s next, any blockers"></textarea></label>
      <label>Date<input type="date" name="date" value="${today()}"></label><label>Status<select name="status">${STAT.map(s => `<option ${s === p.status ? 'selected' : ''}>${s}</option>`).join('')}</select></label>
      ${attEditor()}</form><div class="mfoot" style="margin-top:10px"><button class="btn" id="postUpd">Post update</button></div></div>
    <div class="sub"><h3>Updates</h3>${ups.map(u => `<div class="upd"><div class="meta"><strong style="color:var(--ink)">${fmt(u.date, {day:'numeric', month:'short', year:'numeric'})}</strong>${u.status ? pill(u.status) : ''}<button class="link" data-delupd="${esc(u.id)}" style="color:var(--mute);font-weight:500">Delete</button></div><p>${esc(u.text)}</p>${attHtml(u.att)}</div>`).join('') || '<p class="empty">No updates yet.</p>'}</div>
    <div class="sub"><h3>To-dos</h3>${tds.map(todoRow).join('') || '<p class="empty">None linked.</p>'}
      <div class="addlink"><input id="actTitle" placeholder="New to-do for this project" aria-label="New to-do"><input id="actDue" type="date" aria-label="Due"><button type="button" class="btn sm ghost" id="addProjTodo">Add</button></div></div>
    <div class="sub"><h3>Meetings</h3>${ms.map(mtgRow).join('') || '<p class="empty">None linked.</p>'}</div>
    <div class="mfoot"><button class="btn ghost" id="cancelBtn">Close</button><button class="btn dark" data-editproj="${esc(id)}">Edit project</button></div>`);
}


/* ---------- monthly reports ---------- */
const REGIONS = ['NSW/ACT', 'VIC/TAS/SA', 'QLD', 'WA', 'AUS', 'NZ', 'SSP'];
const TOTALS = ['AUS', 'NZ', 'SSP'];
const PROCS = ['TKA', 'THA'];
const TARGET = { TKA: 50, THA: 25 };
const MEASURES = { adoption: 'Adoption', trained: 'Surgeons trained', nps: 'Lab NPS', faculty: 'Faculty engaged' };
const PCOL = { TKA: '#FFB500', THA: '#85458A' };
const monthName = m => m ? pdate(m + '-01').toLocaleDateString('en-AU', { month: 'long', year: 'numeric' }) : '';
const monthShort = m => pdate(m + '-01').toLocaleDateString('en-AU', { month: 'short' }) + ' ' + m.slice(2, 4);
const nextMonth = m => { const [y, mo] = m.split('-').map(Number); return ymd(new Date(y, mo, 1)).slice(0, 7); };
const months = () => all('month').filter(m => /^\d{4}-\d{2}$/.test(m.month || '')).sort((a, b) => a.month.localeCompare(b.month));
const num = v => v === '' || v == null || isNaN(+v) ? null : +v;
const adopt = (m, r, p) => num(m?.adoption?.[r]?.[p]);
const prevMonth = m => { const l = months(); const i = l.findIndex(x => x.id === m.id); return i > 0 ? l[i - 1] : null; };
const pct = v => v == null ? '–' : `${+v}%`;
const nfmt = v => v == null ? '–' : (+v).toLocaleString('en-AU');
function missingFields(m) { const o = []; REGIONS.forEach(r => PROCS.forEach(p => { if (adopt(m, r, p) == null) o.push(`${r} ${p}`); })); ['trained', 'nps', 'faculty'].forEach(k => { if (num(m[k]) == null) o.push(MEASURES[k]); }); return o; }
S.rep = { region: 'SSP', proc: 'Both', measure: 'adoption' }; S.month = null;
function deltaHtml(v, pv, unit) { if (v == null || pv == null) return ''; const d = +(v - pv).toFixed(1); if (!d) return '<span class="dl">no change</span>'; return `<span class="dl ${d > 0 ? 'up' : 'down'}">${d > 0 ? '▲' : '▼'} ${Math.abs(d)}${unit}</span>`; }
function series(measure, region, proc, upto) {
  const l = months().filter(m => !upto || m.month <= upto);
  if (measure !== 'adoption') return { xs: l.map(m => m.month), lines: [{ name: MEASURES[measure], color: '#FFB500', pts: l.map(m => num(m[measure])) }] };
  const ps = proc === 'Both' ? PROCS : [proc];
  return { xs: l.map(m => m.month), lines: ps.map(p => ({ name: `${region} ${p}`, color: PCOL[p], target: TARGET[p], pts: l.map(m => adopt(m, region, p)) })) };
}
const chartRO = new ResizeObserver(es => es.forEach(e => drawChart(e.target)));
function drawChart(el) {
  const d = el.dataset, sr = series(d.measure, d.region, d.proc, d.upto || '');
  const W = el.clientWidth, H = el.clientHeight; if (!W || !H) return;
  const vals = sr.lines.flatMap(l => l.pts).filter(v => v != null);
  if (!vals.length) { el.innerHTML = '<p class="empty" style="position:absolute;inset:0;display:grid;place-items:center">No figures yet for this selection.</p>'; return; }
  const isPct = d.measure === 'adoption';
  let hi = Math.max(...vals, ...(isPct ? sr.lines.map(l => l.target) : [])); hi = isPct ? Math.min(100, Math.ceil(hi * 1.2 / 10) * 10) || 10 : Math.ceil(hi * 1.2) || 1;
  const L = W < 520 ? 34 : 44, R = 18, T = 18, B = 30, n = sr.xs.length;
  const X = i => n === 1 ? L + (W - L - R) / 2 : L + i * (W - L - R) / (n - 1), Y = v => T + (H - T - B) * (1 - v / hi);
  let g = '';
  for (let k = 0; k <= 4; k++) { const v = hi * k / 4, y = Y(v); g += `<line x1="${L}" x2="${W - R}" y1="${y}" y2="${y}" stroke="var(--line)"/><text x="${L - 8}" y="${y + 4}" text-anchor="end" font-size="12" fill="var(--mute)">${Math.round(v)}${isPct ? '%' : ''}</text>`; }
  const step = Math.ceil(n / Math.max(1, Math.floor((W - L - R) / 64)));
  sr.xs.forEach((x, i) => { if (i % step === 0 || i === n - 1) g += `<text x="${X(i)}" y="${H - 8}" text-anchor="${n > 1 && i === n - 1 ? 'end' : n > 1 && i === 0 ? 'start' : 'middle'}" font-size="12" fill="var(--mute)">${esc(monthShort(x))}</text>`; });
  for (const l of sr.lines) if (l.target) g += `<line x1="${L}" x2="${W - R}" y1="${Y(l.target)}" y2="${Y(l.target)}" stroke="${l.color}" stroke-width="1.5" stroke-dasharray="6 5" opacity=".7"/><text x="${L + 6}" y="${Y(l.target) - 6}" text-anchor="start" font-size="11.5" font-weight="600" fill="${l.color}">${esc(l.name.split(' ').pop())} target ${l.target}%</text>`;
  for (const l of sr.lines) {
    const segs = []; let cur = [];
    l.pts.forEach((v, i) => { if (v == null) { if (cur.length) segs.push(cur); cur = []; } else cur.push(`${X(i).toFixed(1)},${Y(v).toFixed(1)}`); }); if (cur.length) segs.push(cur);
    segs.forEach(s => { g += `<polyline points="${s.join(' ')}" fill="none" stroke="${l.color}" stroke-width="3.5" stroke-linejoin="round" stroke-linecap="round"/>`; });
    l.pts.forEach((v, i) => { if (v == null) return; g += `<circle cx="${X(i)}" cy="${Y(v)}" r="5" fill="${l.color}" stroke="var(--bg)" stroke-width="2"/>`; if (n <= 12 && (n <= 6 || i === n - 1)) g += `<text x="${X(i)}" y="${Y(v) - 11}" text-anchor="middle" font-size="12.5" font-weight="700" fill="var(--ink)">${+v}${isPct ? '%' : ''}</text>`; });
  }
  el.innerHTML = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(sr.lines.map(l => l.name).join(' and '))} by month" font-family="Poppins, sans-serif">${g}</svg>`;
}
function chartBlock(measure, region, proc, upto) {
  const sr = series(measure, region, proc, upto);
  return `<div class="fig" data-chart data-measure="${measure}" data-region="${esc(region)}" data-proc="${proc}" data-upto="${esc(upto || '')}"></div>
    <div class="legend2">${sr.lines.map(l => `<span><b style="background:${l.color}"></b>${esc(l.name)}${l.target ? ` (target ${l.target}%)` : ''}</span>`).join('')}</div>`;
}
function ctrlChips(key, opts, cur, extra = '') { return opts.map(o => `<button class="chip ${o[0] === cur ? 'on' : ''}" data-rk="${key}" data-rv="${esc(o[0])}" ${extra}>${esc(o[1])}</button>`).join(''); }
const regionOpts = REGIONS.map(r => [r, r]);
function vMonthly() {
  if (S.month && byId(S.month)) return vMonth(byId(S.month));
  const l = months().slice().reverse().filter(match), r = S.rep;
  return `<div class="panel"><div class="ph"><h2>Adoption trends</h2></div>
    <div class="ctrl"><span class="lbl">Show</span>${ctrlChips('measure', Object.entries(MEASURES), r.measure)}</div>
    ${r.measure === 'adoption' ? `<div class="ctrl"><span class="lbl">Region</span>${ctrlChips('region', regionOpts, r.region)}</div>
    <div class="ctrl"><span class="lbl">Procedure</span>${ctrlChips('proc', [['TKA', 'TKA'], ['THA', 'THA'], ['Both', 'Both']], r.proc)}</div>` : ''}
    ${chartBlock(r.measure, r.region, r.proc, '')}</div>
  <div class="ph"><h2 style="font-size:24px">Monthly folders</h2><button class="plus" data-new="month" aria-label="Add a month" title="Add a month">+</button></div>
  ${l.length ? `<div class="fgrid">${l.map(m => { const miss = missingFields(m).length; return `<button class="folder" data-month="${esc(m.id)}" data-tab="${esc(monthShort(m.month))}">
      <strong style="font-size:18px">${esc(monthName(m.month))}</strong>
      <div class="fv"><div><strong>${pct(adopt(m, 'SSP', 'TKA'))}</strong><span>SSP TKA</span></div><div><strong>${pct(adopt(m, 'SSP', 'THA'))}</strong><span>SSP THA</span></div>
      <div><strong>${nfmt(num(m.trained))}</strong><span>Surgeons trained</span></div><div><strong>${nfmt(num(m.nps))}</strong><span>Lab NPS</span></div></div>
      <span class="${miss ? 'todo' : 'ready'}">${miss ? `${miss} field${miss > 1 ? 's' : ''} to fill` : 'Report ready'}</span><span class="meta">Lab checklist ${labDone(m)}/${LAB_KEYS.length}${(m.lab?.specimens || []).length ? ` · ${m.lab.specimens.length} specimens` : ''}</span></button>`; }).join('')}</div>`
    : '<div class="panel"><p class="empty">Add your first month with the + button. Each month gets its own folder and report.</p></div>'}`;
}
function movers(m, pm, p) {
  const regs = ['NSW/ACT', 'VIC/TAS/SA', 'QLD', 'WA', 'NZ'];
  if (pm) { let best = null; for (const r of regs) { const a = adopt(m, r, p), b = adopt(pm, r, p); if (a != null && b != null && (best == null || a - b > best.d)) best = { r, d: +(a - b).toFixed(1), v: a }; } if (best && best.d > 0) return { label: `Biggest ${p} mover`, main: `${best.r} +${best.d} pts`, sub: `now ${best.v}%` }; }
  let top = null; for (const r of regs) { const a = adopt(m, r, p); if (a != null && (top == null || a > top.v)) top = { r, v: a }; }
  return top ? { label: `Highest ${p} adoption`, main: `${top.r} ${top.v}%`, sub: `target ${TARGET[p]}%` } : null;
}
function reportArticle(m) {
  const pm = prevMonth(m), ch = { region: 'SSP', proc: 'Both', ...(m.chart || {}) };
  const logo = document.querySelector('.brand img')?.getAttribute('src') || '';
  const tiles = [['SSP TKA adoption', adopt(m, 'SSP', 'TKA'), adopt(pm, 'SSP', 'TKA'), true], ['SSP THA adoption', adopt(m, 'SSP', 'THA'), adopt(pm, 'SSP', 'THA'), true], ['Surgeons trained', num(m.trained), num(pm?.trained), false], ['Lab NPS', num(m.nps), num(pm?.nps), false], ['Faculty engaged', num(m.faculty), num(pm?.faculty), false]];
  const mv = PROCS.map(p => movers(m, pm, p)).filter(Boolean);
  const cell = (r, p) => { const v = adopt(m, r, p); return `<td><div class="cb"><div class="cbar"><i style="width:${v == null ? 0 : Math.min(100, v)}%;background:${PCOL[p]}"></i></div><span>${pct(v)}</span></div></td><td class="hide-s">${deltaHtml(v, adopt(pm, r, p), ' pts')}</td>`; };
  return `<article class="rpt" id="rptArticle">
    <header class="rpt-hero">${logo ? `<img class="lg" src="${esc(logo)}" alt="Stryker">` : ''}<img class="run" src="runner.png" alt="">
      <p class="k">SSP Mako Surgeon Education</p><h2>${esc(monthName(m.month))}</h2>
      <p class="s">Monthly adoption report: new Mako users within 12 months of training${pm ? `, compared with ${esc(monthName(pm.month))}` : ''}.</p></header>
    <div class="rpt-tiles">${tiles.map(([l, v, pv, isP]) => `<div class="rpt-tile"><strong>${isP ? pct(v) : nfmt(v)}</strong><span class="l">${l}</span>${deltaHtml(v, pv, isP ? ' pts' : '')}</div>`).join('')}</div>
    ${mv.length ? `<section class="rpt-sec"><div class="calls">${mv.map((c, i) => `<div class="call ${i ? 'p' : ''}"><small>${esc(c.label)}</small><strong>${esc(c.main)}</strong><span class="meta">${esc(c.sub)}</span></div>`).join('')}
      ${num(m.faculty) != null ? `<div class="call"><small>Faculty engaged</small><strong>${nfmt(num(m.faculty))}</strong><span class="meta">${esc(m.facultyNames || 'thank you for your time')}</span></div>` : ''}</div></section>` : ''}
    <section class="rpt-sec"><h3>${ch.proc === 'Both' ? 'TKA and THA' : esc(ch.proc)} adoption trend · ${esc(ch.region)}</h3>
      <div class="noexp"><div class="ctrl"><span class="lbl">Region</span>${ctrlChips('region', regionOpts, ch.region, `data-rm="${esc(m.id)}"`)}</div>
      <div class="ctrl"><span class="lbl">Procedure</span>${ctrlChips('proc', [['TKA', 'TKA'], ['THA', 'THA'], ['Both', 'Both']], ch.proc, `data-rm="${esc(m.id)}"`)}</div></div>
      ${chartBlock('adoption', ch.region, ch.proc, m.month)}</section>
    <section class="rpt-sec"><h3>Adoption by region</h3><table class="rt"><thead><tr><th>Region</th><th>TKA</th><th class="hide-s">vs last month</th><th>THA</th><th class="hide-s">vs last month</th></tr></thead>
      <tbody>${REGIONS.map(r => `<tr class="${TOTALS.includes(r) ? 'tot' : ''}"><td>${esc(r)}</td>${cell(r, 'TKA')}${cell(r, 'THA')}</tr>`).join('')}</tbody></table></section>
    ${m.highlights ? `<section class="rpt-sec"><h3>Highlights</h3><p class="rpt-notes">${esc(m.highlights)}</p></section>` : ''}
    ${(m.att || []).length ? `<section class="rpt-sec noexp"><h3>Attachments</h3>${attHtml(m.att)}</section>` : ''}
    <footer class="rpt-foot">Targets: TKA ${TARGET.TKA}% and THA ${TARGET.THA}% of trained surgeons becoming new users within 12 months. Source: SSP monthly report.</footer></article>`;
}
const LAB = [
  ['Planning', ['Confirm new agenda and save it in the Teams folder', 'Prompt MedEd to create the registration page', 'Test the registration page and ensure all sections work', 'Prompt the venue for the scans, and ask them to upload to Life Image', 'Book cadaveric equipment on SF with Demo', 'Set staff up with a group text chain', 'Confirm date and specimens with the facility']],
  ['Preparation', ['Complete plans and save on USB', 'Email faculty and confirm their presentations', 'Email faculty the slide decks for review in PowerPoint via WeTransfer', 'Send email with final details', 'Create and email faculty the surgeon bios', 'Upload certification spreadsheet to the online system', 'Email attendees the full slide decks in PDF', 'Print itinerary, transfers, CAD numbers and feedback form']],
  ['On the day', ['Have attendees sign certification forms on iPad', 'Survey at end of lab', 'Exhibit A']],
  ['After the lab', ['Save certificates in the Mako shared folder', 'Change certificate dates to AUS format and save in the Teams folder', 'Upload certificates to surgeon profile on SF', 'Send certificates to attendees', "Update each attendee's status in campaigns to 'attended'", 'Mako adoption email']]
];
const LAB_KEYS = LAB.flatMap(([, l], si) => l.map((_, ii) => `${si}-${ii}`));
const labDone = m => LAB_KEYS.filter(k => m?.lab?.checks?.[k]?.done).length;
const JOINTS = ['Knee', 'Hip', 'Shoulder', 'Other'], SIDES = ['L', 'R'];
function updLab(fn, rerender = false) {
  const m = byId(S.month); if (!m) return;
  const n = JSON.parse(JSON.stringify(m)); n.lab = n.lab || {}; n.lab.checks = n.lab.checks || {}; n.lab.specimens = n.lab.specimens || [];
  fn(n.lab); save(n);
}
function vLab(m) {
  const lab = m.lab || {}, ch = lab.checks || {}, sp = lab.specimens || [], done = labDone(m), tot = LAB_KEYS.length;
  return `<div class="panel lab"><div class="ph"><h2>Certification lab checklist</h2><span class="meta"><strong style="color:var(--ink)">${done} of ${tot}</strong> done</span></div>
    <div class="labprog"><div class="prog"><i style="width:${done / tot * 100}%;background:${done === tot ? 'var(--green)' : 'var(--gold)'}"></i></div></div>
    <div class="labf"><label>Lab<input data-lab="name" value="${esc(lab.name || '')}" placeholder="e.g. Mako TKA Bioskills"></label><label>Lab date<input type="date" data-lab="date" value="${esc(lab.date || '')}"></label><label>Facility<input data-lab="facility" value="${esc(lab.facility || '')}"></label></div>
    ${LAB.map(([sec, list], si) => `<h3>${esc(sec)}</h3>${list.map((t, ii) => { const k = `${si}-${ii}`, c = ch[k] || {};
      return `<div class="lrow ${c.done ? 'done' : ''}"><input type="checkbox" class="chk" data-lc="${k}" ${c.done ? 'checked' : ''} aria-label="${esc(t)}"><span class="lt">${esc(t)}</span><input class="lnote" data-ln="${k}" value="${esc(c.note || '')}" placeholder="Notes" aria-label="Notes for ${esc(t)}"></div>`; }).join('')}`).join('')}
  </div>
  <div class="panel lab"><div class="ph"><h2>Specimens</h2><button class="plus" id="addSpec" aria-label="Add specimen" title="Add specimen">+</button></div>
    ${sp.length ? `<table class="sp"><thead><tr><th>Specimen ID</th><th>Joint</th><th>Side</th><th>Sizing</th><th>Notes</th><th></th></tr></thead><tbody>${sp.map((r, i) => `<tr>
      <td><input data-sp="${i}" data-sf="id" value="${esc(r.id || '')}" placeholder="ID" aria-label="Specimen ID"></td>
      <td><select data-sp="${i}" data-sf="joint" aria-label="Joint">${JOINTS.map(j => `<option ${j === r.joint ? 'selected' : ''}>${j}</option>`).join('')}</select></td>
      <td><select data-sp="${i}" data-sf="side" aria-label="Side">${SIDES.map(j => `<option ${j === r.side ? 'selected' : ''}>${j}</option>`).join('')}</select></td>
      <td><input data-sp="${i}" data-sf="size" value="${esc(r.size || '')}" placeholder="e.g. Femur 5 / Tibia 4" aria-label="Sizing"></td>
      <td class="w"><input data-sp="${i}" data-sf="notes" value="${esc(r.notes || '')}" placeholder="Notes" aria-label="Specimen notes"></td>
      <td><button class="x" data-rmsp="${i}" aria-label="Remove specimen">×</button></td></tr>`).join('')}</tbody></table>
      <p class="meta" style="margin:4px 0 0">${sp.length} specimen${sp.length > 1 ? 's' : ''}${JOINTS.map(j => { const c = sp.filter(r => r.joint === j).length; return c ? ` · ${c} ${j.toLowerCase()}${c > 1 ? 's' : ''}` : ''; }).join('')}</p>`
    : '<p class="empty">No specimens yet. Add one with + for each specimen ID and its sizing.</p>'}</div>`;
}
function vMonth(m) {
  const miss = missingFields(m);
  const tab = S.mtab || 'report';
  const head = `<button class="back" data-back>← All months</button><h2 style="font-size:28px;margin:4px 0 8px">${esc(monthName(m.month))}</h2>
    <div class="mtabs"><button class="chip ${tab === 'report' ? 'on' : ''}" data-mtab="report">Report</button><button class="chip ${tab === 'lab' ? 'on' : ''}" data-mtab="lab">Lab checklist <span style="opacity:.7">${labDone(m)}/${LAB_KEYS.length}</span></button></div>`;
  if (tab === 'lab') return head + vLab(m);
  return `${head}
    ${miss.length ? `<div class="gaps"><span><strong>${miss.length} field${miss.length > 1 ? 's' : ''} to go</strong> before this report is complete: ${esc(miss.slice(0, 4).join(', '))}${miss.length > 4 ? '…' : ''}</span><button class="btn sm" data-edit="${esc(m.id)}">Fill in figures</button></div>` : ''}
    <div class="rbtns"><button class="btn sm dark" data-edit="${esc(m.id)}">Edit figures</button><button class="btn sm ghost" id="copyMonth">Copy summary</button><button class="btn sm" id="dlMonth">Download report</button></div>
    ${reportArticle(m)}`;
}
function monthText(m) {
  const pm = prevMonth(m), dd = (v, pv) => v != null && pv != null && v !== pv ? ` (${v > pv ? '+' : ''}${+(v - pv).toFixed(1)} pts)` : '';
  const L = [`SSP Mako adoption report – ${monthName(m.month)}`, ''];
  for (const p of PROCS) L.push(`${p} adoption: SSP ${pct(adopt(m, 'SSP', p))}${dd(adopt(m, 'SSP', p), adopt(pm, 'SSP', p))} · AUS ${pct(adopt(m, 'AUS', p))} · NZ ${pct(adopt(m, 'NZ', p))} (target ${TARGET[p]}%)`);
  L.push('', 'By state:'); ['NSW/ACT', 'VIC/TAS/SA', 'QLD', 'WA'].forEach(r => L.push(`  • ${r}: TKA ${pct(adopt(m, r, 'TKA'))}, THA ${pct(adopt(m, r, 'THA'))}`));
  L.push('', `Surgeons trained: ${nfmt(num(m.trained))} · Lab NPS: ${nfmt(num(m.nps))} · Faculty engaged: ${nfmt(num(m.faculty))}${m.facultyNames ? ` (${m.facultyNames})` : ''}`);
  PROCS.map(p => movers(m, pm, p)).filter(Boolean).forEach(c => L.push(`${c.label}: ${c.main}`));
  if (m.highlights) L.push('', 'Highlights:', m.highlights);
  return L.join('\n');
}
function openMonthEditor(it = null) {
  const last = months().at(-1);
  S.draft = it ? JSON.parse(JSON.stringify(it)) : { kind: 'month', month: last ? nextMonth(last.month) : today().slice(0, 7), adoption: {}, att: [], chart: { region: 'SSP', proc: 'Both' } };
  const d = S.draft; d.att = d.att || []; d.adoption = d.adoption || {};
  const cell = (r, p) => `<input type="number" step="any" min="0" max="100" inputmode="decimal" data-r="${esc(r)}" data-p="${p}" value="${esc(d.adoption?.[r]?.[p] ?? '')}" aria-label="${esc(r)} ${p} percent">`;
  const nf = (k, l) => `<label>${l}<input type="number" step="any" min="0" inputmode="decimal" name="${k}" value="${esc(d[k] ?? '')}"></label>`;
  openModal(`<h2>${it ? 'Edit' : 'New'} monthly report</h2><form class="form" id="edForm">
    <label>Month<input type="month" name="month" value="${esc(d.month)}" placeholder="YYYY-MM" required></label><span></span>
    <div class="full"><p class="fl">Adoption within 12 months of training (%)</p><div class="atable"><span></span><b>TKA</b><b>THA</b>${REGIONS.map(r => `<span>${esc(r)}</span>${cell(r, 'TKA')}${cell(r, 'THA')}`).join('')}</div></div>
    ${nf('trained', 'Surgeons trained this month')}${nf('nps', 'Lab NPS')}${nf('faculty', 'Faculty engaged')}
    <label>Faculty names (optional)<input name="facultyNames" value="${esc(d.facultyNames || '')}"></label>
    <label class="full">Highlights and notes<textarea name="highlights">${esc(d.highlights || '')}</textarea></label>
    ${attEditor()}</form>
    <div class="mfoot">${it ? '<button class="del" id="delBtn">Delete</button>' : ''}<button class="btn ghost" id="cancelBtn">Cancel</button><button class="btn" id="saveMonth">Save</button></div>`);
}
function commitMonth() {
  const d = readForm(); if (!d) return;
  if (!/^\d{4}-\d{2}$/.test(d.month || '')) { toast('Pick a month, for example 2026-10'); $('#edForm [name=month]').focus(); return; }
  const dup = all('month').find(x => x.month === d.month && x.id !== d.id);
  if (dup) { toast(`${monthName(d.month)} already has a folder`); return; }
  d.adoption = {}; document.querySelectorAll('#edForm [data-r]').forEach(i => { (d.adoption[i.dataset.r] ||= {})[i.dataset.p] = i.value === '' ? '' : +i.value; });
  d.title = `${monthName(d.month)} adoption report`; d.chart = d.chart || { region: 'SSP', proc: 'Both' };
  save(d); closeModal(); S.month = d.id;
  const miss = missingFields(d).length; toast(miss ? `Saved. ${miss} field${miss > 1 ? 's' : ''} to go.` : 'Report ready');
  if (S.view !== 'monthly') go('monthly'); else render();
}
const toDataURL = src => new Promise(res => { const im = new Image(); im.onload = () => { try { const c = document.createElement('canvas'); c.width = im.naturalWidth; c.height = im.naturalHeight; c.getContext('2d').drawImage(im, 0, 0); res(c.toDataURL('image/png')); } catch { res(''); } }; im.onerror = () => res(''); im.src = src; });
async function saveFile(name, data) {
  let dl = null; try { dl = window.claude && claude.use ? await claude.use('downloads') : null; } catch { dl = null; }
  if (dl) { try { await dl.save({ filename: name, data }); toast('Report saved'); } catch (e) { if (e && e.code !== 'declined') toast('Couldn’t save the report here. Try Copy summary instead.'); } return; }
  if (window.claude) { toast('Downloads aren’t available here. Use Copy summary instead.'); return; }
  const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([data], { type: 'text/html' })); a.download = name; document.body.appendChild(a); a.click(); a.remove(); toast('Report downloaded');
}
async function exportMonth(m) {
  const art = $('#rptArticle').cloneNode(true); art.querySelectorAll('.noexp').forEach(n => n.remove());
  for (const img of art.querySelectorAll('img')) { const u = await toDataURL(img.src); if (u) img.src = u; else img.remove(); }
  const html = `<!DOCTYPE html><html lang="en-AU"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(m.title || 'Adoption report')}</title>
<link href="https://fonts.googleapis.com/css2?family=Poppins:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>:root{--gold:#FFB500;--purple:#85458A;--grey:#545857;--bg:#fff;--panel:#f4f4f5;--line:#e2e2e4;--ink:#111;--mute:#5c5f5e;--green:#2e7d32;--red:#c62828}*{box-sizing:border-box}body{margin:0;background:#e9e9eb;color:var(--ink);font:16px/1.55 Poppins,system-ui,sans-serif;padding:24px}.rpt{max-width:1000px;margin:0 auto}h2,h3{margin:0}.meta{font-size:13.5px;color:var(--mute)}.fig{position:relative;height:300px}.fig>svg{position:absolute;inset:0;width:100%;height:100%}.legend2{display:flex;gap:6px 16px;flex-wrap:wrap;font-size:14px;color:var(--mute);margin-top:6px}.legend2 b{display:inline-block;width:14px;height:4px;border-radius:2px;margin-right:6px;vertical-align:middle}
.rpt{background:var(--bg);border-radius:24px;overflow:hidden;border:1px solid var(--line)}
.rpt-hero{background:radial-gradient(ellipse 600px 420px at 88% 30%,#ffb5002e,transparent 70%),#0a0a0a;color:#fff;padding:26px 28px 22px;position:relative;overflow:hidden;isolation:isolate}
.rpt-hero .lg{height:20px;width:auto;filter:invert(1);display:block;margin-bottom:18px}
.rpt-hero .run{position:absolute;right:16px;top:8px;height:200px;width:auto;z-index:-1;filter:drop-shadow(0 0 24px #ffb50055)}
.rpt-hero .k{color:#FFB500;font-weight:600;font-size:15px;margin:0}
.rpt-hero h2{font-size:clamp(32px,5vw,50px);font-weight:700;line-height:1.05;margin:4px 0 6px}
.rpt-hero p.s{margin:0;color:#c9c9c9;font-size:15px;max-width:520px}
.rpt-tiles{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:10px;padding:0 28px 24px;background:#0a0a0a}
.rpt-tile{background:#1c1c1e;border-radius:16px;padding:14px;border-top:4px solid #FFB500;color:#fff}
.rpt-tile:nth-child(2){border-top-color:#85458A}
.rpt-tile strong{display:block;font-size:clamp(24px,3.4vw,34px);line-height:1.1;font-weight:700}
.rpt-tile span.l{display:block;font-size:13px;color:#cfcfcf;margin-top:2px}
.dl{display:inline-block;font-size:12.5px;font-weight:600;margin-top:4px;color:#9a9a9a}
.dl.up{color:#6fd27a}.dl.down{color:#ff8a8a}
.rpt-sec{padding:22px 28px;border-top:1px solid var(--line)}
.rpt-sec h3{font-size:19px;font-weight:600;margin:0 0 12px}
.rt{width:100%;border-collapse:collapse;font-size:15px}
.rt th{font-size:13px;color:var(--mute);text-align:left;font-weight:600;padding:6px 8px;border-bottom:1px solid var(--line)}
.rt td{padding:8px;border-bottom:1px solid var(--line);vertical-align:middle}
.rt tr.tot td{font-weight:700;background:var(--panel)}
.cb{display:flex;align-items:center;gap:8px}
.cb .cbar{flex:1;height:10px;border-radius:99px;background:var(--line);overflow:hidden;min-width:40px}
.cb .cbar i{display:block;height:100%;border-radius:99px}
.cb span{min-width:44px;text-align:right;font-weight:600;font-variant-numeric:tabular-nums}
.rt .dl{color:var(--mute);margin:0}.rt .dl.up{color:var(--green)}.rt .dl.down{color:var(--red)}
.calls{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,220px),1fr));gap:12px}
.call{background:var(--panel);border-radius:16px;padding:14px 16px;border-left:4px solid #FFB500}
.call.p{border-left-color:#85458A}
.call small{display:block;font-size:12.5px;font-weight:600;color:var(--mute);text-transform:none}
.call strong{display:block;font-size:22px;line-height:1.2;margin-top:2px}
.rpt-notes{white-space:pre-line;margin:0}
.rpt-foot{padding:14px 28px;font-size:12.5px;color:var(--mute);border-top:1px solid var(--line)}
@media(max-width:760px){.rpt-tiles{grid-template-columns:repeat(2,minmax(0,1fr))}.rpt-hero .run{height:140px;opacity:.5;right:-20px}.rpt-sec,.rpt-hero{padding-inline:18px}.rpt-tiles{padding-inline:18px}}
@media(max-width:520px){.rt{font-size:13.5px}.rt .hide-s{display:none}}

@media print{body{background:#fff;padding:0}.rpt{border:0;border-radius:0}*{-webkit-print-color-adjust:exact;print-color-adjust:exact}}</style></head><body>${art.outerHTML}</body></html>`;
  await saveFile(`SSP adoption report - ${monthName(m.month)}.html`, html);
}

/* ---------- render ---------- */
const focusKey = el => { if (!el || !el.dataset) return null; const d = el.dataset;
  return d.ln ? `[data-ln="${d.ln}"]` : d.lab ? `[data-lab="${d.lab}"]` : d.sf ? `[data-sp="${d.sp}"][data-sf="${d.sf}"]` : null; };
function render() {
  const v = S.view;
  const fa = document.activeElement, fkey = focusKey(fa), fval = fa && 'value' in fa ? fa.value : null; let fsel = null; try { fsel = fa && fa.selectionStart != null ? [fa.selectionStart, fa.selectionEnd] : null; } catch {}
  document.querySelectorAll('#tabs a').forEach(a => a.classList.toggle('on', a.getAttribute('href') === '#' + v));
  renderHero();
  $('#main').innerHTML = ({ overview: vOverview, meetings: vMeetings, todos: vTodos, projects: vProjects, tracking: vTracking, review: vReview, monthly: vMonthly }[v] || vOverview)();
  drawSparks();
  document.querySelectorAll('[data-chart]').forEach(el => { chartRO.observe(el); drawChart(el); });
  if (fkey) { const n = document.querySelector('#main ' + fkey); if (n && n !== fa) { if (fval != null && n.value !== fval) n.value = fval; n.focus(); try { if (fsel) n.setSelectionRange(fsel[0], fsel[1]); } catch {} } }
  // keep an open project panel fresh
  const open = $('#scrim.on #postUpd');
  if (open && S.draft?.kind === 'update') { const txt = $('#edForm [name=text]')?.value || ''; if (!txt && !S.draft.att.length) openProject(S.draft.projectId); }
}
function route() { if (location.hash.slice(1) !== 'monthly') { S.month = null; S.mtab = 'report'; } const h = location.hash.slice(1); S.view = ['overview', 'meetings', 'todos', 'projects', 'tracking', 'monthly', 'review'].includes(h) ? h : 'overview'; render(); }
addEventListener('hashchange', route);

/* ---------- events ---------- */
const go = v => { if (location.hash === '#' + v) route(); else location.hash = v; window.scrollTo(0, 0); };
document.addEventListener('click', async e => {
  const el = e.target.closest('button,[data-edit],[data-proj],[data-go],a,input'); if (!el) { $('#newMenu').classList.remove('on'); return; }
  const ds = el.dataset;
  if (ds.file && !fileUrls.get(ds.file)) { e.preventDefault(); toast('That file isn’t stored in this browser. Files stay on the device they were uploaded from.'); return; }
  if (ds.file) return;
  if (el.id !== 'newBtn' && !el.closest('#newMenu')) $('#newMenu').classList.remove('on');
  if (el.id === 'restoreFile') return;
  if (el.id === 'newBtn') { $('#newMenu').classList.toggle('on'); return; }
  if (ds.new) { $('#newMenu').classList.remove('on'); openEditor(ds.new); return; }
  if (ds.done !== undefined) return;
  if (ds.tf && !ds.go) { S.tf = ds.tf; render(); return; }
  if (ds.go) { if (ds.tf) S.tf = ds.tf; closeModal(); go(ds.go); return; }
  if (ds.mtab) { S.mtab = ds.mtab; render(); return; }
  if (ds.rmsp !== undefined) { const i = +ds.rmsp; updLab(l => { const gone = l.specimens.splice(i, 1)[0]; if (gone) toast(`Removed specimen ${gone.id || ''}`.trim()); }); return; }
  if (ds.lc) return;
  if (ds.month) { S.month = ds.month; S.mtab = 'report'; render(); window.scrollTo(0, 0); return; }
  if (ds.back !== undefined) { S.month = null; render(); return; }
  if (ds.rk) { if (ds.rm) { const m = byId(ds.rm); if (m) save({ ...m, chart: { region: 'SSP', proc: 'Both', ...(m.chart || {}), [ds.rk]: ds.rv } }); } else { S.rep[ds.rk] = ds.rv; render(); } return; }
  if (ds.proj) { openProject(ds.proj); return; }
  if (ds.editproj) { openEditor('project', byId(ds.editproj)); return; }
  if (ds.edit) { const it = byId(ds.edit); if (it) openEditor(it.kind, it); return; }
  if (ds.rmatt !== undefined) { readForm(); S.draft.att.splice(+ds.rmatt, 1); $('#attList').innerHTML = attHtml(S.draft.att, true) || '<p class="empty" style="padding:0">None yet.</p>'; return; }
  if (ds.delupd) { const u = byId(ds.delupd); if (u) { const pid = u.projectId; remove(u); openProject(pid); } return; }
  switch (el.id) {
    case 'lockBtn': lockNow(); break;
    case 'backupBtn': {
      const blob = new Blob([JSON.stringify({ app: 'chantelle-workspace', version: 1, exported: new Date().toISOString(), items: [...items.values()] }, null, 2)], { type: 'application/json' });
      const a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = `workspace-backup-${today()}.json`; document.body.appendChild(a); a.click(); a.remove();
      $('#newMenu').classList.remove('on'); toast('Backup downloaded. It isn’t passcode-protected, so keep it somewhere safe.'); break;
    }
    case 'cancelBtn': closeModal(); render(); break;
    case 'saveBtn': commitEditor(); break;
    case 'saveMonth': commitMonth(); break;
    case 'addSpec': updLab(l => l.specimens.push({ id: '', joint: 'Knee', side: 'L', size: '', notes: '' })); setTimeout(() => { const ins = document.querySelectorAll('[data-sf=id]'); ins[ins.length - 1]?.focus(); }, 60); break;
    case 'copyMonth': { const m = byId(S.month); if (!m) break; try { await navigator.clipboard.writeText(monthText(m)); toast('Summary copied'); } catch { openModal(`<h2>Summary</h2><pre class="report" id="rvText">${esc(monthText(m))}</pre><div class="mfoot"><button class="btn" id="cancelBtn">Close</button></div>`); const r = document.createRange(); r.selectNodeContents($('#rvText')); getSelection().removeAllRanges(); getSelection().addRange(r); toast('Copy was blocked. The text is selected: press Ctrl+C.'); } break; }
    case 'dlMonth': { const m = byId(S.month); if (m) await exportMonth(m); break; }
    case 'delBtn': { const it = byId(S.draft.id); closeModal(); if (it) remove(it); break; }
    case 'addLink': {
      let url = $('#lnUrl').value.trim(); if (!url) { $('#lnUrl').focus(); break; }
      if (!/^https?:\/\//i.test(url)) url = 'https://' + url; url = url.replace(/^http:\/\//i, 'https://');
      readForm(); S.draft.att.push({ t: 'link', url, label: $('#lnLabel').value.trim() || url.replace(/^https:\/\//, '').slice(0, 60) });
      $('#lnUrl').value = $('#lnLabel').value = ''; $('#attList').innerHTML = attHtml(S.draft.att, true); break;
    }
    case 'addAct': case 'addProjTodo': {
      const title = $('#actTitle').value.trim(); if (!title) { $('#actTitle').focus(); break; }
      const isM = el.id === 'addAct'; const pid = isM ? (readForm(), S.draft.projectId) : S.draft.projectId;
      save({ kind: 'todo', title, due: $('#actDue').value, priority: 'Medium', projectId: pid || '', meetingId: isM ? S.draft.id : '', att: [] });
      if (isM) openEditor('meeting', S.draft); else openProject(pid);
      break;
    }
    case 'copyNotes': {
      const d = readForm(); const acts = all('todo').filter(t => t.meetingId === d.id);
      const txt = [d.title, [fmt(d.date, {day:'numeric', month:'long', year:'numeric'}), d.attendees].filter(Boolean).join(' · '), '', d.notes, acts.length ? '\nActions:\n' + acts.map(t => `• ${t.title}${t.due ? ' (' + fmt(t.due) + ')' : ''}`).join('\n') : '', ...(d.att || []).map(a => `${a.label}: ${a.t === 'link' ? a.url : 'attached file'}`)].join('\n');
      try { await navigator.clipboard.writeText(txt.trim()); toast('Notes copied'); } catch { toast('Copy was blocked. Select the notes and copy them instead.'); }
      break;
    }
    case 'copyReview': try { await navigator.clipboard.writeText(reviewText()); toast('Self-review copied'); } catch { openModal(`<h2>Self-review</h2><pre class="report" id="rvText">${esc(reviewText())}</pre><div class="mfoot"><button class="btn" id="cancelBtn">Close</button></div>`); const r = document.createRange(); r.selectNodeContents($('#rvText')); getSelection().removeAllRanges(); getSelection().addRange(r); toast('Copy was blocked. The text is selected: press Ctrl+C.'); } break;
    case 'copyReport': try { await navigator.clipboard.writeText(weeklyReport()); toast('Report copied'); } catch { const r = document.createRange(); r.selectNodeContents($('#reportText')); getSelection().removeAllRanges(); getSelection().addRange(r); toast('Copy was blocked. The report is selected: press Ctrl+C.'); } break;
    case 'postUpd': {
      const d = readForm(); if (!d.text) { $('#edForm [name=text]').focus(); break; }
      const p = byId(d.projectId); save({ kind: 'update', projectId: d.projectId, text: d.text, date: d.date || today(), status: d.status, att: d.att, title: 'Update: ' + (p?.title || '') });
      if (p && d.status && d.status !== p.status) save({ ...p, status: d.status });
      toast('Update posted'); openProject(d.projectId); break;
    }
  }
});
document.addEventListener('change', async e => {
  const el = e.target;
  if (el.dataset.lc) { const k = el.dataset.lc, v = el.checked; updLab(l => { l.checks[k] = { ...(l.checks[k] || {}), done: v }; }); return; }
  if (el.dataset.ln) { const k = el.dataset.ln, v = el.value; updLab(l => { l.checks[k] = { ...(l.checks[k] || {}), note: v }; }); return; }
  if (el.dataset.lab) { const k = el.dataset.lab, v = el.value; updLab(l => { l[k] = v; }); return; }
  if (el.dataset.sp !== undefined && el.dataset.sf) { const i = +el.dataset.sp, f = el.dataset.sf, v = el.value; updLab(l => { if (l.specimens[i]) l.specimens[i][f] = v; }); return; }
  if (el.dataset.done) { const t = byId(el.dataset.done); if (!t) return; const n = { ...t, done: el.checked, doneAt: el.checked ? Date.now() : null }; save(n); if (el.checked) toast(`Done: ${t.title}`, 'Undo', () => save({ ...n, done: false, doneAt: null }));
    if ($('#scrim.on')) { if (S.draft?.kind === 'update') openProject(S.draft.projectId); else if (S.draft?.kind === 'meeting') { readForm(); openEditor('meeting', S.draft); } } return; }
  if (el.id === 'restoreFile' && el.files[0]) {
    try { const data = JSON.parse(await el.files[0].text()); const list = Array.isArray(data) ? data : data.items; if (!Array.isArray(list)) throw 0;
      const before = new Map(items); let n = 0; for (const it of list) if (it && it.id && it.kind) { items.set(it.id, it); n++; }
      writeLocal(); render(); $('#newMenu').classList.remove('on'); toast(`Restored ${n} items`, 'Undo', () => { items = before; writeLocal(); render(); }); }
    catch { toast('That file isn’t a workspace backup.'); }
    el.value = ''; return;
  }
  if (el.id === 'upFile' && assets) {
    readForm(); const files = [...el.files]; el.value = '';
    for (const f of files) {
      toast(`Uploading ${f.name}…`);
      try { const r = await assets.upload(f); S.draft.att.push({ t: 'file', id: r.id, label: f.name, ct: r.contentType }); $('#attList').innerHTML = attHtml(S.draft.att, true); toast(`Attached ${f.name}`); }
      catch (err) { toast(`Couldn’t upload ${f.name}. Files up to 32 MB: images, PDFs, video, text.`); }
    }
  }
});
document.addEventListener('submit', e => {
  e.preventDefault(); const f = e.target;
  if (f.id === 'quickTodo') { const v = Object.fromEntries(new FormData(f)); if (!v.title.trim()) return; save({ kind: 'todo', title: v.title.trim(), due: v.due, priority: v.priority, projectId: v.projectId, att: [] }); toast('To-do added'); setTimeout(() => $('#quickTodo [name=title]')?.focus(), 0); }
  else if (f.dataset.log) { const m = byId(f.dataset.log); const v = Object.fromEntries(new FormData(f)); if (!m || v.v === '') return; const pts = (m.points || []).filter(p => p.d !== v.d).concat([{ d: v.d || today(), v: +v.v }]); save({ ...m, points: pts }); toast('Value logged'); }
  else if (f.id === 'edForm') { if ($('#postUpd')) $('#postUpd').click(); else if (S.draft?.kind === 'month') commitMonth(); else commitEditor(); }
});
document.addEventListener('keydown', e => {
  if (e.key === 'Escape' && $('#scrim.on')) { closeModal(); render(); }
  if (e.key === 'Enter' && e.target.matches('.mtg')) e.target.click();
});
$('#scrim').addEventListener('mousedown', e => { if (e.target.id === 'scrim') { closeModal(); render(); } });
let qT; $('#q').addEventListener('input', e => { clearTimeout(qT); qT = setTimeout(() => { S.q = e.target.value.trim().toLowerCase(); render(); }, 150); });

async function hydrateFile(el) {
  const id = el.dataset.file; el.dataset.h = '1';
  if (!fileUrls.has(id)) { try { const b = await idb.get(id); fileUrls.set(id, b ? URL.createObjectURL(b) : ''); } catch { fileUrls.set(id, ''); } }
  const u = fileUrls.get(id); if (u) { el.href = u; el.target = '_blank'; el.rel = 'noopener'; }
}
new MutationObserver(() => document.querySelectorAll('a[data-file]:not([data-h])').forEach(hydrateFile)).observe(document.body, { childList: true, subtree: true });
route();
connect();
}
