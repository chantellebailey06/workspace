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
const match = i => !S.q || [i.title, i.notes, i.desc, i.attendees, i.owner, i.text, i.from, i.impact, i.measure, i.category].join(' ').toLowerCase().includes(S.q);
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

/* ---------- render ---------- */
function render() {
  const v = S.view;
  document.querySelectorAll('#tabs a').forEach(a => a.classList.toggle('on', a.getAttribute('href') === '#' + v));
  renderHero();
  $('#main').innerHTML = ({ overview: vOverview, meetings: vMeetings, todos: vTodos, projects: vProjects, tracking: vTracking, review: vReview }[v] || vOverview)();
  drawSparks();
  // keep an open project panel fresh
  const open = $('#scrim.on #postUpd');
  if (open && S.draft?.kind === 'update') { const txt = $('#edForm [name=text]')?.value || ''; if (!txt && !S.draft.att.length) openProject(S.draft.projectId); }
}
function route() { const h = location.hash.slice(1); S.view = ['overview', 'meetings', 'todos', 'projects', 'tracking', 'review'].includes(h) ? h : 'overview'; render(); }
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
  else if (f.id === 'edForm') { if ($('#postUpd')) $('#postUpd').click(); else commitEditor(); }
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
