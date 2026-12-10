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
const match = i => !S.q || [i.title, i.notes, i.desc, i.attendees, i.owner, i.text, i.from, i.impact, i.measure, i.category, i.highlights, i.facultyNames, i.venue, i.type, (i.apps || []).join(' ')].join(' ').toLowerCase().includes(S.q);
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
  $('#lock').hidden = true; document.body.classList.remove('locked'); lastAct = Date.now(); seedLabs(); render();
  if (mode === 'create') toast('Passcode set. Your workspace is now encrypted on this device.');
}, true);
let lastAct = Date.now();
['pointerdown', 'keydown', 'scroll'].forEach(ev => addEventListener(ev, () => { lastAct = Date.now(); }, { passive: true }));
setInterval(() => { if (KEY && Date.now() - lastAct > AUTO_LOCK_MIN * 60000) lockNow(); }, 30000);


/* First unlock after this update: add the 2027 lab calendar once (never re-adds labs you delete). */
const SEED_LABS = [{"id": "lab-2027-02-05", "kind": "lab", "start": "2027-02-05", "end": "2027-02-06", "apps": ["TKA", "PKA", "THA"], "venue": "Mac Uni", "type": "", "owner": "", "involve": "", "notes": "", "att": [], "title": "TKA/PKA/THA – Mac Uni (Fri 5 – Sat 6 Feb 2027)", "createdAt": 1796721700000, "updatedAt": 1796721700000}, {"id": "lab-2027-03-20", "kind": "lab", "start": "2027-03-20", "end": "", "apps": ["TKA", "THA"], "venue": "MERF", "type": "", "owner": "", "involve": "", "notes": "", "att": [], "title": "TKA/THA – MERF (Sat 20 Mar 2027)", "createdAt": 1796721700001, "updatedAt": 1796721700001}, {"id": "lab-2027-05-07", "kind": "lab", "start": "2027-05-07", "end": "2027-05-08", "apps": ["TKA", "PKA", "THA"], "venue": "Melb Uni", "type": "", "owner": "", "involve": "", "notes": "", "att": [], "title": "TKA/PKA/THA – Melb Uni (Fri 7 – Sat 8 May 2027)", "createdAt": 1796721700002, "updatedAt": 1796721700002}, {"id": "lab-2027-06-25", "kind": "lab", "start": "2027-06-25", "end": "", "apps": ["TKA", "THA"], "venue": "MERF", "type": "", "owner": "", "involve": "", "notes": "", "att": [], "title": "TKA/THA – MERF (Fri 25 Jun 2027)", "createdAt": 1796721700003, "updatedAt": 1796721700003}, {"id": "lab-2027-08-14", "kind": "lab", "start": "2027-08-14", "end": "", "apps": ["TKA", "THA"], "venue": "Mac Uni", "type": "", "owner": "", "involve": "", "notes": "", "att": [], "title": "TKA/THA – Mac Uni (Sat 14 Aug 2027)", "createdAt": 1796721700004, "updatedAt": 1796721700004}, {"id": "lab-2027-10-16", "kind": "lab", "start": "2027-10-16", "end": "", "apps": ["TKA", "THA"], "venue": "Mac Uni", "type": "", "owner": "", "involve": "", "notes": "", "att": [], "title": "TKA/THA – Mac Uni (Sat 16 Oct 2027)", "createdAt": 1796721700005, "updatedAt": 1796721700005}, {"id": "lab-2027-11-19", "kind": "lab", "start": "2027-11-19", "end": "2027-11-20", "apps": ["TKA", "PKA", "THA"], "venue": "Melb Uni", "type": "", "owner": "", "involve": "", "notes": "", "att": [], "title": "TKA/PKA/THA – Melb Uni (Fri 19 – Sat 20 Nov 2027)", "createdAt": 1796721700006, "updatedAt": 1796721700006}];
function seedLabs() {
  try { if (localStorage.getItem('chantelle-workspace-labs-2027')) return; } catch { return; }
  let n = 0; for (const l of SEED_LABS) if (!items.has(l.id)) { items.set(l.id, { ...l }); n++; }
  if (n) { writeLocal(); toast(`Added ${n} labs for 2027 to your lab calendar`); }
  try { localStorage.setItem('chantelle-workspace-labs-2027', '1'); } catch {}
}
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
    ${x.pct != null ? `<div class="prog" style="height:12px;margin-top:10px" title="${Math.round(x.pct)}% of target"><i style="width:${x.pct}%;background:${x.pct >= 100 ? 'var(--green)' : 'var(--gold)'}"></i></div>` : ''}
    <div class="spark" data-spark="${esc(m.id)}"></div>
    <div class="meta"><span>${x.pts.length} reading${x.pts.length === 1 ? '' : 's'}</span>${x.last ? `<span>Latest ${fmt(x.last.d, {day:'numeric', month:'short', year:'numeric'})}</span>` : ''}${x.pct != null ? `<span>${Math.round(x.pct)}% of target</span>` : ''}</div>
    <form class="logrow" data-log="${esc(m.id)}"><input type="date" name="d" value="${today()}" aria-label="Date"><input type="number" step="any" name="v" placeholder="New value" aria-label="Value" required><button class="btn sm">Log</button></form></div>`;
}
function drawSparks() {
  document.querySelectorAll('[data-spark]').forEach(el => {
    const m = byId(el.dataset.spark); if (!m) return;
    const pts = metricInfo(m).pts, t = Number(m.target);
    if (pts.length < 2) { el.innerHTML = `<p class="empty">${pts.length ? 'The trend line appears once you log a second value.' : 'Log a value to start the chart.'}</p>`; return; }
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
  if (kind === 'lab') return openLabEditor(it);
  S.draft = it ? JSON.parse(JSON.stringify(it)) : { kind, att: [], priority: 'Medium', status: kind === 'goal' ? 'Not started' : 'On track', unit: '%', dir: 'Higher', date: ['meeting', 'win', 'feedback', 'note'].includes(kind) ? today() : '', ...(kind === 'note' ? { pinned: 'No', category: S.nc === 'All' ? 'Key fact' : S.nc } : {}), progress: 0, ...preset };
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
  if (d.kind === 'event' && !d.date) { $('#edForm [name=date]').focus(); toast('Add the event date so it shows on the graph'); return; }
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
const MEASURES = { adoption: 'Adoption', nps: 'Lab NPS', rating: 'Average lab rating', conf: 'Confidence', trained: 'Surgeons trained', faculty: 'Faculty engaged' };
const MTARGET = { nps: 85, rating: 9.5 };
const PCOL = { TKA: '#FFB500', THA: '#85458A' };
const RCOL = { 'NSW/ACT': '#1C5687', 'VIC/TAS/SA': '#4C7D7A', QLD: '#AF6D04', WA: '#85458A', AUS: '#545857', NZ: '#B2B4AE', SSP: '#FFB500' };
const regList = r => String(r || 'SSP').split(',').filter(x => REGIONS.includes(x));
const regLabel = r => r === 'All' ? 'all regions' : regList(r).join(', ');
const monthName = m => m ? pdate(m + '-01').toLocaleDateString('en-AU', { month: 'long', year: 'numeric' }) : '';
const monthShort = m => pdate(m + '-01').toLocaleDateString('en-AU', { month: 'short' }) + ' ' + m.slice(2, 4);
const nextMonth = m => { const [y, mo] = m.split('-').map(Number); return ymd(new Date(y, mo, 1)).slice(0, 7); };
const months = () => all('month').filter(m => /^\d{4}-\d{2}$/.test(m.month || '')).sort((a, b) => a.month.localeCompare(b.month));
const num = v => v === '' || v == null || isNaN(+v) ? null : +v;
const adopt = (m, r, p) => num(m?.adoption?.[r]?.[p]);
const prevMonth = m => { const l = months(); const i = l.findIndex(x => x.id === m.id); return i > 0 ? l[i - 1] : null; };
const pct = v => v == null ? '–' : `${+v}%`;
const nfmt = v => v == null ? '–' : (+v).toLocaleString('en-AU');
function missingFields(m) { const o = []; REGIONS.forEach(r => PROCS.forEach(p => { if (adopt(m, r, p) == null) o.push(`${r} ${p}`); })); ['trained', 'nps', 'rating', 'faculty'].forEach(k => { if (num(m[k]) == null) o.push(MEASURES[k]); }); return o; }
S.rep = { region: 'SSP', proc: 'Both', measure: 'adoption' }; S.month = null;
function deltaHtml(v, pv, unit) { if (v == null || pv == null) return ''; const d = +(v - pv).toFixed(1); if (!d) return '<span class="dl">no change</span>'; return `<span class="dl ${d > 0 ? 'up' : 'down'}">${d > 0 ? '▲' : '▼'} ${Math.abs(d)}${unit}</span>`; }
function series(measure, region, proc, upto, from = '') {
  const l = months().filter(m => (!upto || m.month <= upto) && (!from || m.month >= from));
  if (measure === 'conf') {
    const val = (m, f) => { const v = confRows(m).filter(c => region === 'avg' || confKey(c.q) === region).map(c => num(c[f])).filter(x => x != null); return v.length ? +(v.reduce((a, b) => a + b, 0) / v.length).toFixed(2) : null; };
    return { xs: l.map(m => m.month), scale: Math.max(5, ...l.map(m => num(m.confScale) || 5)), lines: [{ name: 'Pre-course', color: '#9a9a9a', pts: l.map(m => val(m, 'pre')) }, { name: 'Post-course', color: '#FFB500', pts: l.map(m => val(m, 'post')) }] };
  }
  if (measure !== 'adoption') return { xs: l.map(m => m.month), lines: [{ name: MEASURES[measure], color: measure === 'rating' ? '#85458A' : '#FFB500', target: MTARGET[measure], pts: l.map(m => num(m[measure])) }] };
  const ps = proc === 'Both' ? PROCS : [proc], regs = regList(region);
  if (regs.length > 1) return { xs: l.map(m => m.month), lines: ps.flatMap(p => regs.map(r => ({ name: `${r} ${p}`, region: r, proc: p, color: RCOL[r], target: TARGET[p], pts: l.map(m => adopt(m, r, p)) }))) };
  return { xs: l.map(m => m.month), lines: ps.map(p => ({ name: `${regs[0]} ${p}`, region: regs[0], proc: p, color: PCOL[p], target: TARGET[p], pts: l.map(m => adopt(m, regs[0], p)) })) };
}
const chartRO = new ResizeObserver(es => es.forEach(e => drawChart(e.target)));
function drawChart(el) { const W = el.clientWidth, H = el.clientHeight; if (!W || !H) return; el.innerHTML = (el.dataset.ev !== undefined ? evChartSVG(W, H) : chartSVG(el.dataset, W, H)) || '<p class="empty" style="position:absolute;inset:0;display:grid;place-items:center;text-align:center">No figures yet.</p>'; }
/* P = print palette for the branded download (no tints of gold, grey target bars, Cambria labels) */
function chartSVG(d, W, H, P = null) {
  const sr = series(d.measure, d.region, d.proc, d.upto || '', d.from || '');
  const vals = sr.lines.flatMap(l => l.pts).filter(v => v != null);
  if (!vals.length) return '';
  const C = P || { grid: 'var(--line)', mute: 'var(--mute)', ink: 'var(--ink)', font: 'Poppins, sans-serif' };
  const col = l => P && l.color === '#9a9a9a' ? '#B2B4AE' : l.color;
  const isPct = d.measure === 'adoption', unit = isPct ? '%' : '', tg = sr.lines.map(l => l.target).filter(v => v != null);
  const small = W < 360 || H < 220;
  let lo = Math.min(0, ...vals), hi = Math.max(...vals, ...tg);
  if (isPct) hi = Math.min(100, Math.ceil(hi * 1.15 / 20) * 20) || 20;
  else if (d.measure === 'rating') hi = 10;
  else if (d.measure === 'conf') hi = sr.scale || 5;
  else if (d.measure === 'nps') hi = Math.min(100, Math.ceil(hi * 1.1 / 10) * 10) || 10;
  else hi = Math.ceil(hi * 1.2) || 1;
  if (lo < 0) lo = Math.floor(lo * 1.1 / 10) * 10;
  const L = small ? 30 : 44, R = 10, T = small ? 16 : 22, B = 26, n = sr.xs.length, k = sr.lines.length;
  const Y = v => T + (H - T - B) * (1 - (v - lo) / (hi - lo)), gw = (W - L - R) / n;
  const bw = Math.max(6, Math.min(small ? 34 : 54, gw * .72 / k)), gap = k > 1 ? Math.min(6, bw * .15) : 0;
  const rx = P ? 0 : null;
  let g = '';
  for (let i = 0; i <= 4; i++) { const v = lo + (hi - lo) * i / 4, y = Y(v); g += `<line x1="${L}" x2="${W - R}" y1="${y}" y2="${y}" stroke="${C.grid}"/><text x="${L - 6}" y="${y + 4}" text-anchor="end" font-size="${small ? 10.5 : 12}" fill="${C.mute}">${+v.toFixed(d.measure === 'rating' || d.measure === 'conf' ? 1 : 0)}${unit}</text>`; }
  const step = Math.ceil(n / Math.max(1, Math.floor((W - L - R) / (small ? 44 : 60))));
  sr.xs.forEach((x, i) => { if (i % step === 0 || i === n - 1) g += `<text x="${L + gw * i + gw / 2}" y="${H - 8}" text-anchor="middle" font-size="${small ? 10.5 : 12}" fill="${C.mute}">${esc(monthShort(x))}</text>`; });
  const y0 = Y(Math.max(lo, 0));
  sr.lines.forEach((l, j) => {
    l.pts.forEach((v, i) => {
      const x = L + gw * i + gw / 2 - (k * bw + (k - 1) * gap) / 2 + j * (bw + gap), r = rx ?? Math.min(6, bw / 3);
      if (l.target != null) { const yt = Y(l.target); g += P ? `<rect x="${x}" y="${yt}" width="${bw}" height="${Math.max(0, y0 - yt)}" fill="${P.track}"/>` : `<rect x="${x}" y="${yt}" width="${bw}" height="${Math.max(0, y0 - yt)}" rx="${r}" fill="${l.color}" opacity=".16"/>`; }
      if (v == null) return;
      const yv = Y(v), top = Math.min(yv, y0), h = Math.abs(y0 - yv);
      g += `<rect x="${x}" y="${top}" width="${bw}" height="${Math.max(h, 1.5)}" rx="${r}" fill="${col(l)}"/>`;
      if (bw >= 16 || i === n - 1) g += `<text x="${x + bw / 2}" y="${top - 6}" text-anchor="middle" font-size="${small ? 11 : 12.5}" font-weight="700" fill="${C.ink}">${+(+v).toFixed(2)}${unit}</text>`;
    });
  });
  const seen = new Set(), multi = new Set(sr.lines.map(l => l.region)).size > 1;
  sr.lines.forEach(l => {
    if (l.target == null || seen.has(l.target)) return; seen.add(l.target);
    const yt = Y(l.target), lc = multi ? (P ? P.target : 'var(--ink)') : (l.proc ? PCOL[l.proc] : (P ? P.target : l.color));
    const lab = `${l.proc ? l.proc + ' target' : 'Target'} ${l.target}${unit}`;
    g += `<line x1="${L}" x2="${W - R}" y1="${yt}" y2="${yt}" stroke="${lc}" stroke-width="2.2" stroke-dasharray="1 5" stroke-linecap="round"/>`;
    g += `<text x="${L + 6}" y="${yt - 6}" font-size="${small ? 10.5 : 11.5}" font-weight="700" fill="${P ? P.mute : lc}" paint-order="stroke" stroke="${P ? '#fff' : 'var(--panel)'}" stroke-width="3">${esc(lab)}</text>`;
  });
  return `<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="${esc(sr.lines.map(l => l.name).join(' and '))} by month" font-family="${C.font}">${g}</svg>`;
}
function chartBlock(measure, region, proc, upto) {
  if (measure === 'adoption' && region === 'All') {
    const sr = series(measure, 'SSP', proc, upto);
    return `<div class="minis">${REGIONS.map(r => `<div class="mini"><h4>${esc(r)}</h4><div class="fig" data-chart data-measure="adoption" data-region="${esc(r)}" data-proc="${proc}" data-upto="${esc(upto || '')}"></div></div>`).join('')}</div>
      <div class="legend2">${sr.lines.map(l => `<span><b style="background:${l.color}"></b>${esc(l.name.split(' ').pop())} (target ${l.target}%)</span>`).join('')}<span>Faint bar = target</span></div>`;
  }
  const regs = regList(region);
  if (measure === 'adoption' && regs.length > 1) {
    const ps = proc === 'Both' ? PROCS : [proc];
    return `${ps.map(p => `${ps.length > 1 ? `<h4 style="margin:6px 0 0;font-size:15px">${p}</h4>` : ''}<div class="fig" data-chart data-measure="adoption" data-region="${esc(regs.join(','))}" data-proc="${p}" data-upto="${esc(upto || '')}"></div>`).join('')}
      <div class="legend2">${regs.map(r => `<span><b style="background:${RCOL[r]};height:10px;width:10px"></b>${esc(r)}</span>`).join('')}<span>Dotted line = target (${ps.map(p => `${p} ${TARGET[p]}%`).join(', ')})</span></div>`;
  }
  const sr = series(measure, region, proc, upto);
  return `<div class="fig" data-chart data-measure="${measure}" data-region="${esc(region)}" data-proc="${proc}" data-upto="${esc(upto || '')}"></div>
    <div class="legend2">${sr.lines.map(l => `<span><b style="background:${l.color}"></b>${esc(l.name)}${l.target != null ? ` (target ${l.target}${measure === 'adoption' ? '%' : ''})` : ''}</span>`).join('')}${sr.lines.some(l => l.target != null) ? '<span>Dotted line and faint bar = target</span>' : ''}</div>`;
}
function ctrlChips(key, opts, cur, extra = '') { const sel = key === 'region' && cur !== 'All' ? regList(cur) : [cur]; return opts.map(o => `<button class="chip ${sel.includes(o[0]) ? 'on' : ''}" data-rk="${key}" data-rv="${esc(o[0])}" ${extra}>${esc(o[1])}</button>`).join(''); }
const compareChip = () => `<button class="chip ${S.compare ? 'on' : ''}" data-compare title="Turn on to pick several regions (or Ctrl-click / Cmd-click)" style="border-style:dashed">${S.compare ? '✓ Comparing' : 'Compare'}</button><span class="meta" style="margin-left:4px">or Ctrl-click to compare</span>`;
const regionOpts = [['All', 'All regions'], ...REGIONS.map(r => [r, r])];
function vMonthly() {
  if (S.labView && byId(S.labView)) return vLabPage(byId(S.labView));
  if (S.month && byId(S.month)) return vMonth(byId(S.month));
  const l = months().slice().reverse().filter(match), r = S.rep;
  return `${vLabs()}<div class="panel"><div class="ph"><h2>Month by month</h2><span style="display:flex;gap:8px;flex-wrap:wrap">${yearsOfMonths().map(y => `<button class="btn sm" data-dlyear="${esc(y)}">Download ${esc(y)} full-year report</button>`).join('')}</span></div>
    <div class="ctrl"><span class="lbl">Show</span>${ctrlChips('measure', Object.entries(MEASURES), r.measure)}</div>
    ${r.measure === 'conf' ? `<div class="ctrl"><span class="lbl">Question</span>${ctrlChips('cq', [['avg', 'Overall (all 3)'], ...confKeys().map(k => [k, k])], confKeys().includes(r.cq) ? r.cq : 'avg')}</div>` : ''}
    ${r.measure === 'adoption' ? `<div class="ctrl"><span class="lbl">Region</span>${ctrlChips('region', regionOpts, r.region)}${compareChip()}</div>
    <div class="ctrl"><span class="lbl">Procedure</span>${ctrlChips('proc', [['TKA', 'TKA'], ['THA', 'THA'], ['Both', 'Both']], r.proc)}</div>` : ''}
    ${chartBlock(r.measure, r.measure === 'conf' ? (confKeys().includes(r.cq) ? r.cq : 'avg') : r.region, r.proc, '')}</div>
  <div class="ph"><h2 style="font-size:24px">Monthly folders</h2><button class="plus" data-new="month" aria-label="Add a month" title="Add a month">+</button></div>
  ${l.length ? `<div class="fgrid">${l.map(m => { const miss = missingFields(m).length; return `<button class="folder" data-month="${esc(m.id)}" data-tab="${esc(monthShort(m.month))}">
      <strong style="font-size:18px">${esc(monthName(m.month))}</strong>
      <div class="fv"><div><strong>${pct(adopt(m, 'SSP', 'TKA'))}</strong><span>SSP TKA</span></div><div><strong>${pct(adopt(m, 'SSP', 'THA'))}</strong><span>SSP THA</span></div>
      <div><strong>${nfmt(num(m.nps))}</strong><span>Lab NPS</span></div><div><strong>${num(m.rating) == null ? '–' : num(m.rating)}</strong><span>Avg rating /10</span></div>
      <div><strong>${nfmt(num(m.trained))}</strong><span>Surgeons trained</span></div><div><strong>${nfmt(num(m.faculty))}</strong><span>Faculty</span></div></div>
      <span class="${miss ? 'todo' : 'ready'}">${miss ? `${miss} field${miss > 1 ? 's' : ''} to fill` : 'Report ready'}</span><span class="meta">${(() => { const ml = labs().filter(l => labMonthOf(l) === m.month); return ml.length ? `${ml.length} lab${ml.length > 1 ? 's' : ''} · checklist ${ml.map(l => labChecks(l) + '/' + LAB_KEYS.length).join(', ')}` : 'No labs this month'; })()}</span></button>`; }).join('')}</div>`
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
  const tiles = [['SSP TKA adoption', adopt(m, 'SSP', 'TKA'), adopt(pm, 'SSP', 'TKA'), true, TARGET.TKA, '#FFB500'], ['SSP THA adoption', adopt(m, 'SSP', 'THA'), adopt(pm, 'SSP', 'THA'), true, TARGET.THA, '#85458A'], ['Lab NPS', num(m.nps), num(pm?.nps), false, MTARGET.nps, '#FFB500'], ['Average lab rating', num(m.rating), num(pm?.rating), false, MTARGET.rating, '#85458A'], ['Surgeons trained', num(m.trained), num(pm?.trained), false], ['Faculty engaged', num(m.faculty), num(pm?.faculty), false]];
  const mv = PROCS.map(p => movers(m, pm, p)).filter(Boolean);
  const cell = (r, p) => { const v = adopt(m, r, p); return `<td><div class="cb"><div class="cbar"><i style="width:${v == null ? 0 : Math.min(100, v)}%;background:${PCOL[p]}"></i><b class="tgt" style="left:${TARGET[p]}%" title="${p} target ${TARGET[p]}%"></b></div><span>${pct(v)}</span></div></td><td class="hide-s">${deltaHtml(v, adopt(pm, r, p), ' pts')}</td>`; };
  return `<article class="rpt" id="rptArticle">
    <header class="rpt-hero">${logo ? `<img class="lg" src="${esc(logo)}" alt="Stryker">` : ''}<img class="run" src="runner.png" alt="">
      <p class="k">SSP Mako Surgeon Education</p><h2>${esc(monthName(m.month))}</h2>
      <p class="s">Monthly adoption report: new Mako users within 12 months of training${pm ? `, compared with ${esc(monthName(pm.month))}` : ''}.</p></header>
    <div class="rpt-tiles">${tiles.map(([l, v, pv, isP, t, c]) => `<div class="rpt-tile"><strong>${isP ? pct(v) : nfmt(v)}</strong><span class="l">${l}${t != null ? ` · target ${t}${isP ? '%' : ''}` : ''}</span>${deltaHtml(v, pv, isP ? ' pts' : '')}${t != null && v != null ? `<div class="tb"><i style="width:${Math.max(0, Math.min(100, v / t * 100))}%;background:${c}"></i></div>` : ''}</div>`).join('')}</div>
    <section class="rpt-sec"><h3>1. Adoption by region</h3><table class="rt"><thead><tr><th>Region</th><th>TKA · target ${TARGET.TKA}%</th><th class="hide-s">vs last month</th><th>THA · target ${TARGET.THA}%</th><th class="hide-s">vs last month</th></tr></thead>
      <tbody>${REGIONS.map(r => `<tr class="${TOTALS.includes(r) ? 'tot' : ''}"><td>${esc(r)}</td>${cell(r, 'TKA')}${cell(r, 'THA')}</tr>`).join('')}</tbody></table>
    ${mv.length ? `<div class="calls" style="margin-top:16px">${mv.map((c, i) => `<div class="call ${i ? 'p' : ''}"><small>${esc(c.label)}</small><strong>${esc(c.main)}</strong><span class="meta">${esc(c.sub)}</span></div>`).join('')}
      ${num(m.faculty) != null ? `<div class="call"><small>Faculty engaged</small><strong>${nfmt(num(m.faculty))}</strong><span class="meta">${esc(m.facultyNames || 'thank you for your time')}</span></div>` : ''}</div>` : ''}
    </section>
    ${explorer(m, ch)}
    ${m.highlights ? `<section class="rpt-sec"><h3>Highlights</h3><p class="rpt-notes">${esc(m.highlights)}</p></section>` : ''}
    ${(m.att || []).length ? `<section class="rpt-sec noexp"><h3>Attachments</h3>${attHtml(m.att)}</section>` : ''}
    <footer class="rpt-foot">Targets: TKA ${TARGET.TKA}% and THA ${TARGET.THA}% of trained surgeons becoming new users within 12 months. Source: SSP monthly report.</footer></article>`;
}
const APPS = ['TKA', 'PKA', 'THA'];
const INVOLVE = ['In person', 'Logistical support'];
const DEF_LABTYPES = ['Bespoke', 'Bioskills certification (JR)', 'Bioskills certification (UE)', 'DART'];
const labTypes = () => [...new Set([...DEF_LABTYPES, ...((byId('settings') || {}).labTypes || [])])];
const labs = () => all('lab').filter(l => /^\d{4}-\d{2}-\d{2}$/.test(l.start || '')).sort((a, b) => a.start.localeCompare(b.start));
function labWhen(l) {
  const a = pdate(l.start), b = l.end && l.end !== l.start ? pdate(l.end) : null, wd = x => x.toLocaleDateString('en-AU', { weekday: 'short' });
  if (!b) return `${wd(a)} ${a.getDate()} ${a.toLocaleDateString('en-AU', { month: 'short', year: 'numeric' })}`;
  return `${wd(a)} ${a.getDate()} – ${wd(b)} ${b.getDate()} ${b.toLocaleDateString('en-AU', { month: 'short', year: 'numeric' })}`;
}
function labCard(l, next) {
  const a = pdate(l.start), b = l.end && l.end !== l.start ? pdate(l.end) : null, past = (l.end || l.start) < today();
  return `<button class="labc ${past ? 'past' : ''} ${next ? 'next' : ''}" data-labid="${esc(l.id)}"><div class="ld"><b>${a.getDate()}${b && b.getMonth() === a.getMonth() ? '–' + b.getDate() : ''}</b><span>${a.toLocaleDateString('en-AU', { month: 'short' })} ${String(a.getFullYear()).slice(2)}</span></div>
    <div><strong>${esc(l.venue || 'Venue to confirm')}</strong><div class="apps">${(l.apps || []).map(x => `<span class="app ${esc(x)}">${esc(x)}</span>`).join('')}</div>
    <div class="meta">${l.type ? `<span>${esc(l.type)}</span>` : '<span>Type not set</span>'}${l.owner ? `<span>Owner: ${esc(l.owner)}</span>` : ''}${l.involve ? `<span class="inv ${l.involve === 'In person' ? 'ip' : 'ls'}">${esc(l.involve)}</span>` : ''}</div></div></button>`;
}
const labMonthOf = l => (l.start || '').slice(0, 7);
const labChecks = l => LAB_KEYS.filter(k => l?.lab?.checks?.[k]?.done).length;
function labRow(l, next) {
  const a = pdate(l.start), b = l.end && l.end !== l.start ? pdate(l.end) : null, past = (l.end || l.start) < today();
  const done = labChecks(l), tot = LAB_KEYS.length, mo = months().find(x => x.month === labMonthOf(l)), sp = (l.lab?.specimens || []).length;
  return `<div class="lrow2 ${past ? 'past' : ''} ${next ? 'next' : ''}">
    <div class="ld"><b>${a.getDate()}${b && b.getMonth() === a.getMonth() ? '–' + b.getDate() : ''}</b><span>${a.toLocaleDateString('en-AU', { month: 'short' })} ${String(a.getFullYear()).slice(2)}</span></div>
    <div class="lmain"><strong>${esc(l.venue || 'Venue to confirm')}</strong><div class="ln2"><span>${esc(labWhen(l))}</span><span class="apps">${(l.apps || []).map(x => `<span class="app ${esc(x)}">${esc(x)}</span>`).join('')}</span></div></div>
    <div class="lmeta"><span>${esc(l.type || 'Type not set')}</span><span>Owner: ${l.owner ? esc(l.owner) : '<i>not set</i>'}</span>${l.involve ? `<span class="inv ${l.involve === 'In person' ? 'ip' : 'ls'}">${esc(l.involve)}</span>` : '<span>Involvement not set</span>'}</div>
    <div class="lprog">Checklist ${done}/${tot}${sp ? ` · ${sp} specimen${sp > 1 ? 's' : ''}` : ''}<div class="prog"><i style="width:${done / tot * 100}%;background:${done === tot ? 'var(--green)' : 'var(--gold)'}"></i></div></div>
    <div class="lacts"><button class="btn sm dark" data-labcheck="${esc(l.id)}">Checklist</button><button class="btn sm" data-labreport="${esc(l.id)}" title="${mo ? 'Open the ' + esc(monthName(mo.month)) + ' report' : 'Start the ' + esc(monthName(labMonthOf(l))) + ' report'}">${mo ? 'Report' : '+ Report'}</button><button class="ledit" data-labid="${esc(l.id)}">Edit</button></div></div>`;
}
function vLabs() {
  const l = labs().filter(x => match(x) || !S.q), t = today(), next = l.find(x => (x.end || x.start) >= t);
  const days = next ? Math.round((pdate(next.start) - pdate(t)) / 864e5) : null;
  return `<div class="panel"><div class="ph"><h2>Lab calendar</h2><div class="pa"><span class="meta">${l.filter(x => (x.end || x.start) >= t).length} upcoming</span><button class="plus" data-newlab aria-label="Add a lab" title="Add a lab">+</button></div></div>
    ${next ? `<div class="nextlab"><span>Next lab</span><b>${esc(labWhen(next))}</b><span>${esc((next.apps || []).join('/'))} · ${esc(next.venue || '')}</span><span>${days <= 0 ? 'on now' : `in ${days} day${days === 1 ? '' : 's'}`}</span></div>` : ''}
    ${l.length ? `<div class="lablist">${l.map(x => labRow(x, x === next)).join('')}</div>` : '<p class="empty">No labs yet. Add your lab dates with +.</p>'}</div>`;
}
function openLabEditor(it = null) {
  S.draft = it ? JSON.parse(JSON.stringify(it)) : { kind: 'lab', apps: ['TKA', 'THA'], att: [] };
  const d = S.draft; d.att = d.att || []; d.apps = d.apps || [];
  const venues = [...new Set(all('lab').map(x => x.venue).filter(Boolean))];
  openModal(`<h2>${it ? 'Edit' : 'New'} lab</h2><form class="form" id="edForm">
    <label>Start date<input type="date" name="start" value="${esc(d.start || '')}" required></label>
    <label>End date (if 2 days)<input type="date" name="end" value="${esc(d.end || '')}"></label>
    <div class="full"><p class="fl">Applications</p><div class="checks">${APPS.map(x => `<label><input type="checkbox" data-app="${x}" ${d.apps.includes(x) ? 'checked' : ''}>${x}</label>`).join('')}</div></div>
    <label>Venue<input name="venue" list="venueList" value="${esc(d.venue || '')}"><datalist id="venueList">${venues.map(v => `<option value="${esc(v)}">`).join('')}</datalist></label>
    <label>Lab type<select name="type" id="labType"><option value="">Not set</option>${labTypes().map(x => `<option ${x === d.type ? 'selected' : ''}>${esc(x)}</option>`).join('')}<option value="__new">+ Add a lab type…</option></select></label>
    <label class="full" id="newTypeWrap" hidden>New lab type<input id="newType" placeholder="e.g. Upgrade training"></label>
    <label>Owner<input name="owner" value="${esc(d.owner || '')}"></label>
    <label>My involvement<select name="involve"><option value="">Not set</option>${INVOLVE.map(x => `<option ${x === d.involve ? 'selected' : ''}>${x}</option>`).join('')}</select></label>
    <label class="full">Notes<textarea name="notes">${esc(d.notes || '')}</textarea></label>
    ${attEditor()}</form>
    <div class="mfoot">${it ? '<button class="del" id="delBtn">Delete</button>' : ''}<button class="btn ghost" id="cancelBtn">Cancel</button><button class="btn" id="saveLab">Save</button></div>`);
}
function commitLab() {
  const d = readForm(); if (!d) return;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(d.start || '')) { $('#edForm [name=start]').focus(); return; }
  if (d.end && d.end < d.start) { toast('The end date is before the start date'); return; }
  d.apps = [...document.querySelectorAll('#edForm [data-app]')].filter(i => i.checked).map(i => i.dataset.app);
  if (d.type === '__new') {
    const nt = ($('#newType')?.value || '').trim(); if (!nt) { $('#newType').focus(); return; }
    d.type = nt; const st = byId('settings') || { id: 'settings', kind: 'settings', title: 'Settings', labTypes: [] };
    if (!labTypes().includes(nt)) save({ ...st, labTypes: [...(st.labTypes || []), nt] });
  }
  d.title = `${d.apps.join('/') || 'Lab'} – ${d.venue || 'venue TBC'} (${labWhen(d)})`;
  save(d); closeModal(); toast('Lab saved'); render();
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
  const m = byId(S.labView) || byId(S.month); if (!m) return;
  const n = JSON.parse(JSON.stringify(m)); n.lab = n.lab || {}; n.lab.checks = n.lab.checks || {}; n.lab.specimens = n.lab.specimens || [];
  fn(n.lab); save(n);
}
function labPanels(m, showFields) {
  const lab = m.lab || {}, ch = lab.checks || {}, sp = lab.specimens || [], done = LAB_KEYS.filter(k => ch[k]?.done).length, tot = LAB_KEYS.length;
  return `<div class="panel lab"><div class="ph"><h2>Certification lab checklist</h2><span class="meta"><strong style="color:var(--ink)">${done} of ${tot}</strong> done</span></div>
    <div class="labprog"><div class="prog"><i style="width:${done / tot * 100}%;background:${done === tot ? 'var(--green)' : 'var(--gold)'}"></i></div></div>
    ${showFields ? `<div class="labf"><label>Lab<input data-lab="name" value="${esc(lab.name || '')}" placeholder="e.g. Mako TKA Bioskills"></label><label>Lab date<input type="date" data-lab="date" value="${esc(lab.date || '')}"></label><label>Facility<input data-lab="facility" value="${esc(lab.facility || '')}"></label></div>` : ''}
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
function vLab(m) {
  const ml = labs().filter(l => labMonthOf(l) === m.month || (l.end || '').slice(0, 7) === m.month);
  const legacy = m.lab && (Object.keys(m.lab.checks || {}).length || (m.lab.specimens || []).length || m.lab.name);
  return `<div class="panel"><div class="ph"><h2>Labs this month</h2><button class="plus" data-newlab aria-label="Add a lab" title="Add a lab">+</button></div>
    ${ml.length ? `<div class="lablist">${ml.map(l => labRow(l, false)).join('')}</div>` : '<p class="empty">No labs in the calendar for this month. Add one with +, and its checklist will appear here.</p>'}</div>
    ${legacy ? `<p class="note" style="margin:0 0 10px">Checklist saved on this month before labs had their own checklists:</p>${labPanels(m, true)}` : ''}`;
}
function vLabPage(l) {
  const a = pdate(l.start), b = l.end && l.end !== l.start ? pdate(l.end) : null, mo = months().find(x => x.month === labMonthOf(l));
  return `<button class="back" data-back>← Monthly reports</button>
    <div class="panel"><div class="labhead"><div class="ld"><b>${a.getDate()}${b && b.getMonth() === a.getMonth() ? '–' + b.getDate() : ''}</b><span>${a.toLocaleDateString('en-AU', { month: 'short' })} ${String(a.getFullYear()).slice(2)}</span></div>
      <div><h2>${esc(l.venue || 'Lab')}</h2><div class="meta"><span>${esc(labWhen(l))}</span>${(l.apps || []).map(x => `<span class="app ${esc(x)}">${esc(x)}</span>`).join('')}<span>${esc(l.type || 'Type not set')}</span>${l.owner ? `<span>Owner: ${esc(l.owner)}</span>` : ''}${l.involve ? `<span class="inv ${l.involve === 'In person' ? 'ip' : 'ls'}">${esc(l.involve)}</span>` : ''}</div></div></div>
      <div class="rbtns" style="margin:14px 0 0"><button class="btn sm" data-labreport="${esc(l.id)}">${mo ? `${esc(monthName(mo.month))} report` : `Start ${esc(monthName(labMonthOf(l)))} report`}</button><button class="btn sm ghost" data-labid="${esc(l.id)}">Edit lab details</button></div>
      ${l.notes ? `<p style="white-space:pre-line;margin:12px 0 0">${esc(l.notes)}</p>` : ''}${attHtml(l.att)}</div>
    ${labPanels(l, false)}`;
}
const DEF_CONF = ['CT planning: How confident are you in demonstrating and explaining the Mako CT preoperative planning for the Mako procedure(s) you are attending at this course?', 'Intraoperative workflow: How confident are you in demonstrating and explaining the intraoperative workflow for the Mako procedure(s) you are attending at this course?', 'Surgical technique: How confident are you in understanding and describing the surgical technique for implants used in the Mako procedure(s) you will be training in?'];
const confRows = m => (m.confidence || []).filter(c => c.q && (num(c.pre) != null || num(c.post) != null));
const confKey = q => String(q || '').split(':')[0].trim();

const CONF_FULL = {
  'CT planning': 'How confident are you in demonstrating and explaining the Mako CT preoperative planning for the Mako procedure(s) you are attending at this course?',
  'Intraoperative workflow': 'How confident are you in demonstrating and explaining the intraoperative workflow for the Mako procedure(s) you are attending at this course?',
  'Surgical technique': 'How confident are you in understanding and describing the surgical technique for implants used in the Mako procedure(s) you will be training in?' };
const confFull = q => CONF_FULL[confKey(q)] || String(q || '').split(':').slice(1).join(':').trim();
const confLabel = q => `<span class="ql"><b>${esc(confKey(q))}</b>${confFull(q) ? `<small>${esc(confFull(q))}</small>` : ''}</span>`;
const meanOf = v => { v = v.filter(x => x != null); return v.length ? +(v.reduce((a, b) => a + b, 0) / v.length).toFixed(2) : null; };
function confOverall(rows) { return { pre: meanOf(rows.map(c => num(c.pre))), post: meanOf(rows.map(c => num(c.post))) }; }
const confKeys = () => [...new Set(months().flatMap(m => confRows(m).map(c => confKey(c.q))))];
function confThisMonth(m) {
  const rows = confRows(m); if (!rows.length) return '<p class="empty">No confidence scores for this month yet. Add them with Edit figures.</p>';
  const sc = num(m.confScale) || 5, f = v => v == null ? 0 : Math.max(0, Math.min(100, v / sc * 100));
  const ups = rows.map(c => [num(c.pre), num(c.post)]).filter(([a, b]) => a != null && b != null);
  const avg = ups.length ? +(ups.reduce((s, [a, b]) => s + b - a, 0) / ups.length).toFixed(1) : null;
  return `<div class="conf-key"><span><b style="background:#9a9a9a"></b>Pre-course</span><span><b style="background:#FFB500"></b>Post-course</span><span>${esc(monthName(m.month))} · out of ${sc}${avg != null ? ` · average change ${avg >= 0 ? '+' : ''}${avg}` : ''}</span></div>
    ${rows.map(c => { const a = num(c.pre), b = num(c.post), dd = a != null && b != null ? +(b - a).toFixed(1) : null;
      return `<div class="conf">${confLabel(c.q)}<div class="pp"><div><i style="width:${f(a)}%;background:#9a9a9a"></i></div><div><i style="width:${f(b)}%;background:#FFB500"></i></div></div>
        <span class="v">${a ?? '–'} → ${b ?? '–'}${dd != null ? ` <span class="${dd >= 0 ? 'up' : 'down'}">(${dd >= 0 ? '+' : ''}${dd})</span>` : ''}</span></div>`; }).join('')}
    ${(() => { const o = confOverall(rows), od = o.pre != null && o.post != null ? +(o.post - o.pre).toFixed(1) : null;
      return `<div class="conf tot"><span class="ql"><b>Overall (all ${rows.length} questions)</b></span><div class="pp"><div><i style="width:${f(o.pre)}%;background:#9a9a9a"></i></div><div><i style="width:${f(o.post)}%;background:#FFB500"></i></div></div>
        <span class="v">${o.pre == null ? '–' : +o.pre.toFixed(1)} → ${o.post == null ? '–' : +o.post.toFixed(1)}${od != null ? ` <span class="${od >= 0 ? 'up' : 'down'}">(${od >= 0 ? '+' : ''}${od})</span>` : ''}</span></div>`; })()}<div style="height:14px"></div>`;
}
/* One filterable month-by-month panel under the scorecard; choices are saved with the month */
function explorer(m, ch) {
  const mm = MEASURES[ch.measure] ? ch.measure : 'adoption', rm = `data-rm="${esc(m.id)}"`, keys = confKeys(), cq = keys.includes(ch.cq) ? ch.cq : 'avg';
  const title = mm === 'adoption' ? `Adoption · ${regLabel(ch.region)}${ch.proc === 'Both' ? '' : ' ' + ch.proc}` : mm === 'conf' ? `Confidence before and after the lab · ${cq === 'avg' ? 'overall, all 3 questions' : cq}` : MEASURES[mm];
  return `<section class="rpt-sec"><h3>2. Month by month · ${esc(title)}</h3>
    <div class="noexp"><div class="ctrl"><span class="lbl">Show</span>${ctrlChips('measure', Object.entries(MEASURES), mm, rm)}</div>
    ${mm === 'adoption' ? `<div class="ctrl"><span class="lbl">Region</span>${ctrlChips('region', regionOpts, ch.region, rm)}${compareChip()}</div>
    <div class="ctrl"><span class="lbl">Procedure</span>${ctrlChips('proc', [['TKA', 'TKA'], ['THA', 'THA'], ['Both', 'Both']], ch.proc, rm)}</div>` : ''}
    ${mm === 'conf' ? `<div class="ctrl"><span class="lbl">Question</span>${ctrlChips('cq', [['avg', 'Overall (all 3)'], ...keys.map(k => [k, k])], cq, rm)}</div>` : ''}</div>
    ${mm === 'conf' ? confThisMonth(m) : ''}
    ${chartBlock(mm, mm === 'conf' ? cq : ch.region, ch.proc, m.month)}</section>`;
}
function vMonth(m) {
  const miss = missingFields(m);
  const tab = S.mtab || 'report';
  const head = `<button class="back" data-back>← All months</button><h2 style="font-size:28px;margin:4px 0 8px">${esc(monthName(m.month))}</h2>
    <div class="mtabs"><button class="chip ${tab === 'report' ? 'on' : ''}" data-mtab="report">Report</button><button class="chip ${tab === 'lab' ? 'on' : ''}" data-mtab="lab">Labs and checklists <span style="opacity:.7">${labs().filter(l => labMonthOf(l) === m.month).length}</span></button></div>`;
  if (tab === 'lab') return head + vLab(m);
  return `${head}
    ${miss.length ? `<div class="gaps"><span><strong>${miss.length} field${miss.length > 1 ? 's' : ''} to go</strong> before this report is complete: ${esc(miss.slice(0, 4).join(', '))}${miss.length > 4 ? '…' : ''}</span><button class="btn sm" data-edit="${esc(m.id)}">Fill in figures</button></div>` : ''}
    <div class="rbtns"><button class="btn sm dark" data-edit="${esc(m.id)}">Edit figures</button><button class="btn sm ghost" id="copyMonth">Copy summary</button><button class="btn sm" id="dlMonth">Download branded report</button></div>
    ${reportArticle(m)}`;
}
function monthText(m) {
  const pm = prevMonth(m), dd = (v, pv) => v != null && pv != null && v !== pv ? ` (${v > pv ? '+' : ''}${+(v - pv).toFixed(1)} pts)` : '';
  const L = [`SSP Mako adoption report – ${monthName(m.month)}`, ''];
  for (const p of PROCS) L.push(`${p} adoption: SSP ${pct(adopt(m, 'SSP', p))}${dd(adopt(m, 'SSP', p), adopt(pm, 'SSP', p))} · AUS ${pct(adopt(m, 'AUS', p))} · NZ ${pct(adopt(m, 'NZ', p))} (target ${TARGET[p]}%)`);
  L.push('', 'By state:'); ['NSW/ACT', 'VIC/TAS/SA', 'QLD', 'WA'].forEach(r => L.push(`  • ${r}: TKA ${pct(adopt(m, r, 'TKA'))}, THA ${pct(adopt(m, r, 'THA'))}`));
  L.push('', `Lab NPS: ${nfmt(num(m.nps))} (target ${MTARGET.nps}) · Average lab rating: ${num(m.rating) ?? '–'}/10 (target ${MTARGET.rating})`, `Surgeons trained: ${nfmt(num(m.trained))} · Faculty engaged: ${nfmt(num(m.faculty))}${m.facultyNames ? ` (${m.facultyNames})` : ''}`);
  const cr = confRows(m); if (cr.length) { L.push('', `Confidence before → after (out of ${num(m.confScale) || 5}):`); cr.forEach(c => L.push(`  • ${confKey(c.q)}: ${c.pre ?? '–'} → ${c.post ?? '–'}`)); const o = confOverall(cr); L.push(`  • Overall (all ${cr.length} questions): ${o.pre == null ? '–' : +o.pre.toFixed(1)} → ${o.post == null ? '–' : +o.post.toFixed(1)}`); }
  PROCS.map(p => movers(m, pm, p)).filter(Boolean).forEach(c => L.push(`${c.label}: ${c.main}`));
  if (m.highlights) L.push('', 'Highlights:', m.highlights);
  return L.join('\n');
}
function openMonthEditor(it = null, keep = false) {
  const last = months().at(-1);
  S.draft = keep ? it : it ? JSON.parse(JSON.stringify(it)) : { kind: 'month', month: last ? nextMonth(last.month) : today().slice(0, 7), adoption: {}, att: [], chart: { region: 'SSP', proc: 'Both' }, confidence: [], confScale: 5 };
  const d = S.draft; d.att = d.att || []; d.adoption = d.adoption || {}; d.confidence = d.confidence || [];
  if (!d.confidence.length) d.confidence = DEF_CONF.map(q => ({ q, pre: '', post: '' }));
  const cell = (r, p) => `<input type="number" step="any" min="0" max="100" inputmode="decimal" data-r="${esc(r)}" data-p="${p}" value="${esc(d.adoption?.[r]?.[p] ?? '')}" aria-label="${esc(r)} ${p} percent">`;
  const nf = (k, l) => `<label>${l}<input type="number" step="any" min="0" inputmode="decimal" name="${k}" value="${esc(d[k] ?? '')}"></label>`;
  openModal(`<h2>${d.id ? 'Edit' : 'New'} monthly report</h2><form class="form" id="edForm">
    <label>Month<input type="month" name="month" value="${esc(d.month)}" placeholder="YYYY-MM" required></label><span></span>
    <div class="full"><p class="fl">Adoption within 12 months of training (%)</p><div class="atable"><span></span><b>TKA</b><b>THA</b>${REGIONS.map(r => `<span>${esc(r)}</span>${cell(r, 'TKA')}${cell(r, 'THA')}`).join('')}</div></div>
    ${nf('trained', 'Surgeons trained this month')}${nf('faculty', 'Faculty engaged')}${nf('nps', 'Lab NPS (target 85)')}${nf('rating', 'Average lab rating /10 (target 9.5)')}
    <label>Faculty names (optional)<input name="facultyNames" value="${esc(d.facultyNames || '')}"></label>
    <div class="full sub" style="margin-top:4px;padding-top:12px"><h3>Confidence before and after the lab</h3>
      <label style="max-width:220px">Rating scale (out of)<input type="number" min="1" step="1" name="confScale" value="${esc(d.confScale ?? 5)}"></label>
      <div class="cq cqh" style="margin-top:10px"><span>Question</span><span>Pre</span><span>Post</span><span></span></div>
      ${d.confidence.map((c, i) => `<div class="cq"><input data-cq="${i}" data-cf="q" value="${esc(c.q || '')}" placeholder="e.g. Confidence setting up a Mako TKA case" aria-label="Question"><input type="number" step="any" data-cq="${i}" data-cf="pre" value="${esc(c.pre ?? '')}" aria-label="Pre"><input type="number" step="any" data-cq="${i}" data-cf="post" value="${esc(c.post ?? '')}" aria-label="Post"><button type="button" class="x" data-rmcq="${i}" aria-label="Remove question">×</button></div>`).join('') || '<p class="empty" style="padding:0 0 6px">No questions yet.</p>'}
      <p class="meta" style="margin:0 0 8px">Enter the average pre-course and post-course scores for each question.</p><button type="button" class="btn sm ghost" id="addCq">+ Add question</button>${months().filter(x => x.id !== d.id && confRows(x).length).length ? ' <button type="button" class="btn sm ghost" id="copyCq">Use last month’s questions</button>' : ''}</div>
    <label class="full">Highlights and notes<textarea name="highlights">${esc(d.highlights || '')}</textarea></label>
    ${attEditor()}</form>
    <div class="mfoot">${d.id ? '<button class="del" id="delBtn">Delete</button>' : ''}<button class="btn ghost" id="cancelBtn">Cancel</button><button class="btn" id="saveMonth">Save</button></div>`);
}
function collectMonth() {
  const d = readForm(); if (!d) return null;
  d.adoption = {}; document.querySelectorAll('#edForm [data-r]').forEach(i => { (d.adoption[i.dataset.r] ||= {})[i.dataset.p] = i.value === '' ? '' : +i.value; });
  const conf = []; document.querySelectorAll('#edForm [data-cq]').forEach(i => { const c = (conf[+i.dataset.cq] ||= { q: '', pre: '', post: '' }); c[i.dataset.cf] = i.dataset.cf === 'q' ? i.value.trim() : (i.value === '' ? '' : +i.value); });
  d.confidence = conf.filter(Boolean); return d;
}
function commitMonth() {
  const d = collectMonth(); if (!d) return;
  if (!/^\d{4}-\d{2}$/.test(d.month || '')) { toast('Pick a month, for example 2026-10'); $('#edForm [name=month]').focus(); return; }
  const dup = all('month').find(x => x.month === d.month && x.id !== d.id);
  if (dup) { toast(`${monthName(d.month)} already has a folder`); return; }
  d.confidence = d.confidence.filter(c => c.q || c.pre !== '' || c.post !== '');
  d.title = `${monthName(d.month)} adoption report`; d.chart = d.chart || { region: 'SSP', proc: 'Both' };
  save(d); closeModal(); S.labView = null; S.month = d.id; S.mtab = 'report';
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
/* Branded download, following Stryker brand guidelines (Aug 2026):
   mostly white; black logo top left on white, once; linear gold gradient field (80/20) under a third of the page;
   no black fields or callouts; gold callouts or gold outlines; no tints of gold; performance colours only in shapes;
   general-use fonts (Rockwell / Arial Black headings, Cambria body); sentence case. */
const BRAND = { gold: '#FFB500', goldDark: '#AF6D04', gray: '#B2B4AE', black: '#000000', purple: '#85458A', dgray: '#545857', tint: '#DDDEDD', green: '#3A913F', red: '#B83C27' };
const PRINT_PAL = { grid: '#DDDEDD', mute: '#545857', ink: '#000000', track: '#DDDEDD', target: '#545857', font: "Cambria, Caladea, Georgia, serif" };
function brandDelta(v, pv, unit) {
  if (v == null || pv == null) return '<span class="bd">No previous month</span>';
  const d = +(v - pv).toFixed(1);
  if (!d) return '<span class="bd"><i class="sq"></i>No change</span>';
  return `<span class="bd"><svg width="10" height="9" viewBox="0 0 10 9" aria-hidden="true"><path d="${d > 0 ? 'M5 0L10 9H0Z' : 'M0 0H10L5 9Z'}" fill="${d > 0 ? BRAND.green : BRAND.red}"/></svg>${d > 0 ? 'Up' : 'Down'} ${Math.abs(d)}${unit} on last month</span>`;
}
function brandReportHTML(m, logo, runner, fontCSS = '') {
  const pm = prevMonth(m), ch = { region: 'SSP', proc: 'Both', ...(m.chart || {}) };
  const kpis = [['SSP TKA adoption', adopt(m, 'SSP', 'TKA'), adopt(pm, 'SSP', 'TKA'), '%', TARGET.TKA], ['SSP THA adoption', adopt(m, 'SSP', 'THA'), adopt(pm, 'SSP', 'THA'), '%', TARGET.THA], ['Lab NPS', num(m.nps), num(pm?.nps), '', MTARGET.nps], ['Average lab rating', num(m.rating), num(pm?.rating), '', MTARGET.rating], ['Surgeons trained', num(m.trained), num(pm?.trained), ''], ['Faculty engaged', num(m.faculty), num(pm?.faculty), '']];
  const kpi = ([l, v, pv, u, t]) => { const met = t != null && v != null && v >= t, p = t != null && v != null ? Math.max(0, Math.min(100, v / t * 100)) : null;
    return `<div class="kpi"><div class="kv">${v == null ? '–' : (+v).toLocaleString('en-AU') + u}</div><div class="kl">${esc(l)}</div>
      ${t != null ? `<div class="kt">Target ${t}${u}${v != null ? (met ? ' · target met' : ` · ${Math.round(p)}% of target`) : ''}</div><div class="track"><i style="width:${p ?? 0}%;background:${met ? BRAND.green : BRAND.gold}"></i></div>` : ''}
      ${brandDelta(v, pv, u ? ' pts' : '')}</div>`; };
  const cell = (r, p) => { const v = adopt(m, r, p), pv = adopt(pm, r, p), d = v != null && pv != null ? +(v - pv).toFixed(1) : null;
    return `<td><div class="tb"><div class="tt"><i style="width:${v == null ? 0 : Math.min(100, v)}%;background:${PCOL[p]}"></i><span class="tg" style="left:${TARGET[p]}%"></span></div><b>${pct(v)}</b></div></td><td class="ch">${d == null ? '' : d === 0 ? 'No change' : `<svg width="9" height="8" viewBox="0 0 10 9" aria-hidden="true"><path d="${d > 0 ? 'M5 0L10 9H0Z' : 'M0 0H10L5 9Z'}" fill="${d > 0 ? BRAND.green : BRAND.red}"/></svg> ${d > 0 ? '+' : '−'}${Math.abs(d)} pts`}</td>`; };
  const mv = PROCS.map(p => movers(m, pm, p)).filter(Boolean);
  const chart = (measure, region, proc, h = 260) => chartSVG({ measure, region, proc, upto: m.month }, 860, h, PRINT_PAL) || '<p class="none">No figures yet.</p>';
  const legend = items => `<div class="lg">${items.map(([c, t]) => c === 'dot' ? `<span><b class="dot"></b>${esc(t)}</span>` : `<span><i style="background:${c}"></i>${esc(t)}</span>`).join('')}</div>`;
  const regs = regList(ch.region), multiReg = ch.region !== 'All' && regs.length > 1;
  const adoptChart = multiReg
    ? (ch.proc === 'Both' ? PROCS : [ch.proc]).map(p => `<div class="cw"><h4 style="margin-top:8px">${p}</h4>${chartSVG({ measure: 'adoption', region: regs.join(','), proc: p, upto: m.month }, 860, 230, PRINT_PAL) || '<p class="none">No figures yet.</p>'}</div>`).join('')
    : ch.region === 'All'
    ? `<div class="minis">${REGIONS.map(r => `<div><h4>${esc(r)}</h4>${chartSVG({ measure: 'adoption', region: r, proc: ch.proc, upto: m.month }, 280, 170, PRINT_PAL) || '<p class="none">No figures yet.</p>'}</div>`).join('')}</div>`
    : chart('adoption', ch.region, ch.proc);
  const procs = ch.proc === 'Both' ? PROCS : [ch.proc];
  const nm = ch.nm === 'rating' ? 'rating' : 'nps';
  const rows = confRows(m), sc = num(m.confScale) || 5, keys = confKeys(), cq = keys.includes(ch.cq) ? ch.cq : 'avg';
  const confBars = rows.map(c => { const a = num(c.pre), b = num(c.post), w = v => v == null ? 0 : Math.max(0, Math.min(100, v / sc * 100));
    return `<div class="cf"><div class="cq"><b>${esc(confKey(c.q))}</b>${confFull(c.q) ? `<br><small>${esc(confFull(c.q))}</small>` : ''}</div><div class="cb"><div class="tt"><i style="width:${w(a)}%;background:${BRAND.gray}"></i></div><div class="tt"><i style="width:${w(b)}%;background:${BRAND.gold}"></i></div></div><div class="cv">${a ?? '–'} → ${b ?? '–'}</div></div>`; }).join('') + (rows.length ? (() => { const o = confOverall(rows), w = v => v == null ? 0 : Math.max(0, Math.min(100, v / sc * 100));
    return `<div class="cf" style="border-top:2px solid #000;border-bottom:0"><div class="cq"><b>Overall (all ${rows.length} questions)</b></div><div class="cb"><div class="tt"><i style="width:${w(o.pre)}%;background:${BRAND.gray}"></i></div><div class="tt"><i style="width:${w(o.post)}%;background:${BRAND.gold}"></i></div></div><div class="cv"><b>${o.pre == null ? '–' : +o.pre.toFixed(1)} → ${o.post == null ? '–' : +o.post.toFixed(1)}</b></div></div>`; })() : '');
  return `<!DOCTYPE html><html lang="en-AU"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SSP adoption report – ${esc(monthName(m.month))}</title>
<style>
${fontCSS}
@page{size:A4;margin:14mm}
*{box-sizing:border-box}
body{margin:0;background:#fff;color:#000;font:15px/1.5 ${FF.body};-webkit-print-color-adjust:exact;print-color-adjust:exact}
.page{max-width:920px;margin:0 auto;padding:28px 30px 24px}
.hd{font-family:${FF.light};font-weight:400}
.em{font-family:${FF.head};font-weight:400}
svg text{font-family:${FF.body}}
.bar{background:#f2f2f2;color:#000;padding:10px 16px;font:14px Arial,sans-serif;display:flex;gap:12px;align-items:center;justify-content:center;flex-wrap:wrap}
.bar button{font:inherit;border:0;background:#FFB500;color:#000;padding:8px 16px;cursor:pointer}
.logo{display:block;height:30px;width:auto;margin:6px 0 45px}
.top{position:relative}
.field{background:linear-gradient(90deg,#FFB500,80%,#AF6D04);padding:26px 30px 24px;margin:0 -30px;position:relative;min-height:150px}
.field h1{margin:0;font-size:38px;line-height:1.15;color:#000;max-width:calc(100% - 230px)}
.field p{margin:8px 0 0;font-size:16px;color:#000;max-width:calc(100% - 230px)}
.run{position:absolute;right:10px;bottom:-12px;height:205px;width:auto}
.lede{color:#545857;margin:16px 0 0;font-size:15px}
h2{font-family:${FF.head};font-weight:400;font-size:23px;margin:0 0 4px;color:#000}
h3{font-family:${FF.light};font-weight:400;font-size:17px;margin:18px 0 8px;color:#545857}
h4{font-family:${FF.light};font-weight:400;font-size:14px;margin:0 0 2px}
section{padding:22px 0 6px;border-top:1px solid #B2B4AE;margin-top:22px}
section h2{break-after:avoid;page-break-after:avoid}
@media print{section.pb{break-before:page;page-break-before:always;border-top:0;margin-top:0;padding-top:0}}.sub{break-after:avoid;page-break-after:avoid}
svg,table,.calls,.cf,.kpi,.minis>div,.lg,.cw{break-inside:avoid;page-break-inside:avoid}
.sub{color:#545857;margin:0 0 12px}
.kpis{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin-top:22px}
.kpi{border:2px solid #FFB500;padding:12px 14px}
.kv{font-family:${FF.head};font-size:32px;line-height:1.1}
.kl{font-weight:700}
.kt{color:#545857;font-size:13px;margin-top:4px}
.track,.tt{height:8px;background:#DDDEDD;margin-top:6px;overflow:hidden}
.track i,.tt i{display:block;height:100%}
.bd{display:flex;align-items:center;gap:6px;color:#545857;font-size:13px;margin-top:8px}
.bd .sq{width:9px;height:9px;background:#B2B4AE;display:inline-block}
table{width:100%;border-collapse:collapse;font-size:14.5px}
th{text-align:left;font-weight:700;color:#545857;font-size:13px;padding:6px 8px;border-bottom:2px solid #000}
td{padding:7px 8px;border-bottom:1px solid #DDDEDD;vertical-align:middle}
tr.tot td{font-weight:700;border-bottom:1px solid #B2B4AE}
.tb{display:flex;align-items:center;gap:8px}.tb .tt{flex:1;margin:0;min-width:60px;position:relative;overflow:visible}.tb b{min-width:42px;text-align:right}
.tg{position:absolute;top:-5px;bottom:-5px;width:0;border-left:2px dotted #000}
.dot{display:inline-block;width:22px;height:0;border-top:2.5px dotted #545857;margin-right:6px;vertical-align:3px}
.ch{color:#545857;font-size:13px;white-space:nowrap}
.calls{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin-top:16px}
.call{background:#FFB500;color:#000;padding:12px 14px}
.call small{display:block;font-size:13px}
.call strong{display:block;font-family:${FF.head};font-weight:400;font-size:19px;line-height:1.25}
.lg{display:flex;gap:6px 18px;flex-wrap:wrap;font-size:13px;color:#545857;margin-top:4px}
.lg i{display:inline-block;width:12px;height:12px;margin-right:6px;vertical-align:-1px}
.minis{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px 16px}
.cf{display:grid;grid-template-columns:minmax(0,1.3fr) minmax(0,1fr) 90px;gap:12px;align-items:center;padding:8px 0;border-bottom:1px solid #DDDEDD}
.cb .tt{margin:3px 0}
.cv{text-align:right;font-weight:700;white-space:nowrap}
.none{color:#545857}
.notes{white-space:pre-line;margin:0}
footer{margin-top:16px;padding-top:10px;border-top:1px solid #B2B4AE;font-size:11.5px;color:#545857;break-inside:avoid;page-break-inside:avoid}
footer p{margin:4px 0}
@media print{.bar{display:none}.page{padding:0;max-width:none}.field{margin:0;padding:22px 24px}}
@media screen and (max-width:700px){.kpis{grid-template-columns:repeat(2,minmax(0,1fr))}.minis{grid-template-columns:minmax(0,1fr)}.run{display:none}.field h1,.field p{max-width:none}.field h1{font-size:30px}}
</style></head><body>
<div class="bar"><span>To save as a PDF, print this page and choose “Save as PDF”.</span><button onclick="window.print()">Print or save as PDF</button></div>
<div class="page">
${logo ? `<img class="logo" src="${logo}" alt="Stryker">` : ''}
<div class="top"><div class="field"><h1><span class="em">SSP adoption report</span><br><span class="hd">${esc(monthName(m.month))}</span></h1>
<p>Mako Surgeon Education: new users within 12 months of training</p></div>${runner ? `<img class="run" src="${runner}" alt="">` : ''}</div>
<p class="lede">${pm ? `Compared with ${esc(monthName(pm.month))}.` : 'First month on record.'} Targets: TKA ${TARGET.TKA}%, THA ${TARGET.THA}%, lab NPS ${MTARGET.nps} and average lab rating ${MTARGET.rating} out of 10.</p>
<div class="kpis">${kpis.map(kpi).join('')}</div>
${m.highlights || num(m.faculty) != null ? `<section class="hl"><h2>Highlights</h2>${m.highlights ? `<p class="notes">${esc(m.highlights)}</p>` : ''}${num(m.faculty) != null ? `<p>Thank you to the ${num(m.faculty)} faculty members who supported our labs this month${m.facultyNames ? `: ${esc(m.facultyNames)}` : ''}.</p>` : ''}</section>` : ''}

<section class="pb"><h2>Adoption by region</h2><p class="sub">Percentage of trained surgeons who became new users within 12 months. The dotted mark on each bar is the target.</p>
<table><thead><tr><th>Region</th><th>TKA · target ${TARGET.TKA}%</th><th>vs last month</th><th>THA · target ${TARGET.THA}%</th><th>vs last month</th></tr></thead><tbody>
${REGIONS.map(r => `<tr class="${TOTALS.includes(r) ? 'tot' : ''}"><td>${esc(r)}</td>${cell(r, 'TKA')}${cell(r, 'THA')}</tr>`).join('')}</tbody></table>
${mv.length ? `<div class="calls">${mv.map(c => `<div class="call"><small>${esc(c.label)}</small><strong>${esc(c.main)}</strong><span>${esc(c.sub)}</span></div>`).join('')}</div>` : ''}</section>

<section><h2>Adoption month by month</h2><p class="sub">${ch.region === 'All' ? 'All regions' : esc(regs.join(', '))}, ${ch.proc === 'Both' ? 'TKA and THA' : esc(ch.proc)}. Dotted lines mark the target for each application.</p>
${adoptChart}${legend([...(multiReg ? regs.map(r => [RCOL[r], r]) : procs.map(p => [PCOL[p], `${p} adoption`])), ['dot', `Target: ${procs.map(p => `${p} ${TARGET[p]}%`).join(', ')}`], [BRAND.tint, 'Grey bar: level needed to reach target']])}</section>

<section><h2>${nm === 'rating' ? 'Average lab rating' : 'Lab NPS'} month by month</h2><p class="sub">Target ${MTARGET[nm]}${nm === 'rating' ? ' out of 10' : ''}. The dotted line marks the target.</p>
${chart(nm, 'SSP', 'Both', 230)}${legend([[nm === 'rating' ? BRAND.purple : BRAND.gold, nm === 'rating' ? 'Average lab rating' : 'Lab NPS'], ['dot', `Target ${MTARGET[nm]}`], [BRAND.tint, 'Grey bar: level needed to reach target']])}</section>

<section><h2>Confidence before and after the lab</h2><p class="sub">Average scores out of ${sc}, ${esc(monthName(m.month))}.</p>
${rows.length ? `${legend([[BRAND.gray, 'Pre-course'], [BRAND.gold, 'Post-course']])}${confBars}` : '<p class="none">No confidence scores for this month.</p>'}
${keys.length ? `<div class="cw"><h3>Month by month: ${cq === 'avg' ? 'overall, all 3 questions' : esc(cq)}</h3>${chart('conf', cq, 'Both', 220)}${legend([[BRAND.gray, 'Pre-course'], [BRAND.gold, 'Post-course']])}</div>` : ''}</section>


<footer><p>Source: SSP monthly adoption report, Mako Surgeon Education. Stryker’s confidential information – for internal use only.</p>
<p>Stryker Corporation or its divisions or other corporate affiliated entities own, use or have applied for the following trademarks or service marks: Mako, Stryker. All other trademarks are trademarks of their respective owners or holders.</p></footer>
</div></body></html>`;
}
async function exportMonth(m) {
  const logoSrc = document.querySelector('.brand img')?.getAttribute('src') || '';
  const logo = logoSrc ? await toDataURL(logoSrc) : '', runner = await toDataURL('runner.png');
  await saveFile(`SSP adoption report - ${monthName(m.month)}.html`, brandReportHTML(m, logo, runner, await brandFontCSS()));
}


/* ---------- 2026 events ---------- */

/* ---------- Stryker fonts for downloads (embedded so the file looks right anywhere) ---------- */
const FONT_FILES = [['Futura for Stryker', 'fonts/futura-for-stryker-bold.otf', 'opentype'], ['Egyptienne for Stryker', 'fonts/egyptienne-for-stryker-light.otf', 'opentype'], ['Humanist 712 for Stryker', 'fonts/humanist-712-for-stryker.ttf', 'truetype']];
let _fontCSS = null;
async function brandFontCSS() {
  if (_fontCSS != null) return _fontCSS;
  const out = [];
  for (const [fam, url, fmt] of FONT_FILES) {
    try { const r = await fetch(url); if (!r.ok) continue; const b = new Uint8Array(await r.arrayBuffer()); let s = '';
      for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode.apply(null, b.subarray(i, i + 0x8000));
      out.push(`@font-face{font-family:"${fam}";src:url(data:font/${fmt === 'truetype' ? 'ttf' : 'otf'};base64,${btoa(s)}) format("${fmt}");font-weight:100 900;font-style:normal}`); } catch {}
  }
  return (_fontCSS = out.join('\n'));
}
/* Proprietary fonts first; the guidelines' general-use fonts (Arial Black, Rockwell, Cambria) as fallback */
const FF = { head: '"Futura for Stryker","Arial Black","Archivo Black",Arial,sans-serif', light: '"Egyptienne for Stryker",Rockwell,"Rockwell Nova",Arvo,Georgia,serif', body: '"Humanist 712 for Stryker",Cambria,Caladea,Georgia,serif' };

/* shared look for the year reports (same rules as the monthly report) */
function brandCSS(fontCSS) {
  return `${fontCSS}
@page{size:A4;margin:14mm}
*{box-sizing:border-box}
:root{--line:#DDDEDD;--ink:#000;--mute:#545857;--panel:#fff}
body{margin:0;background:#fff;color:#000;font:15px/1.5 ${FF.body};-webkit-print-color-adjust:exact;print-color-adjust:exact}
svg text{font-family:${FF.body}}
.page{max-width:920px;margin:0 auto;padding:28px 30px 24px}
.hd{font-family:${FF.light};font-weight:400}.em{font-family:${FF.head};font-weight:400}
.bar{background:#f2f2f2;color:#000;padding:10px 16px;font:14px Arial,sans-serif;display:flex;gap:12px;align-items:center;justify-content:center;flex-wrap:wrap}
.bar button{font:inherit;border:0;background:#FFB500;color:#000;padding:8px 16px;cursor:pointer}
.logo{display:block;height:30px;width:auto;margin:6px 0 45px}
.top{position:relative}
.field{background:linear-gradient(90deg,#FFB500,80%,#AF6D04);padding:26px 30px 24px;margin:0 -30px;position:relative;min-height:150px}
.field h1{margin:0;font-size:38px;line-height:1.15;color:#000;max-width:calc(100% - 230px);font-weight:400}
.field p{margin:8px 0 0;font-size:16px;color:#000;max-width:calc(100% - 230px)}
.run{position:absolute;right:10px;bottom:-12px;height:205px;width:auto}
.lede{color:#545857;margin:16px 0 0;font-size:15px}
h2{font-family:${FF.head};font-weight:400;font-size:22px;margin:0 0 4px;color:#000}
h3{font-family:${FF.light};font-weight:400;font-size:18px;margin:18px 0 8px;color:#000}
h4{font-family:${FF.light};font-weight:400;font-size:15px;margin:0 0 2px}
section{padding:22px 0 6px;border-top:1px solid #B2B4AE;margin-top:22px}
section h2,.sub{break-after:avoid;page-break-after:avoid}
@media print{section.pb{break-before:page;page-break-before:always;border-top:0;margin-top:0;padding-top:0}}
svg,table tr,.cf,.kpi,.minis>div,.lg,.cw{break-inside:avoid;page-break-inside:avoid}
.sub{color:#545857;margin:0 0 12px}
.kpis{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px;margin-top:22px}
.kpi{border:2px solid #FFB500;padding:12px 14px}
.kv{font-family:${FF.head};font-size:30px;line-height:1.1}
.kl{font-weight:700}
.kt{color:#545857;font-size:13px;margin-top:4px}
.track,.tt{height:8px;background:#DDDEDD;margin-top:6px;overflow:hidden}
.track i,.tt i{display:block;height:100%}
table{width:100%;border-collapse:collapse;font-size:14px}
th{text-align:left;font-weight:700;color:#545857;font-size:12.5px;padding:6px 7px;border-bottom:2px solid #000}
td{padding:7px;border-bottom:1px solid #DDDEDD;vertical-align:middle}
td.n,th.n{text-align:right;white-space:nowrap}
tr.tot td{font-weight:700;border-bottom:1px solid #B2B4AE}
td small{display:block;color:#545857;font-size:12px}
.tb{display:flex;align-items:center;gap:8px}.tb .tt{flex:1;margin:0;min-width:60px;position:relative;overflow:visible}.tb b{min-width:42px;text-align:right}
.tg{position:absolute;top:-5px;bottom:-5px;width:0;border-left:2px dotted #000}
.ok{color:#3A913F;font-weight:700}.lo{color:#545857}
.lg{display:flex;gap:6px 18px;flex-wrap:wrap;font-size:13px;color:#545857;margin-top:4px}
.lg i{display:inline-block;width:12px;height:12px;margin-right:6px;vertical-align:-1px}
.dot{display:inline-block;width:22px;height:0;border-top:2.5px dotted #545857;margin-right:6px;vertical-align:3px}
.minis{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px 16px}
.cf{display:grid;grid-template-columns:minmax(0,1.3fr) minmax(0,1fr) 110px;gap:12px;align-items:center;padding:8px 0;border-bottom:1px solid #DDDEDD}
.cf small{display:block;color:#545857;font-size:12px;line-height:1.35}
.cb .tt{margin:3px 0}.cv{text-align:right;font-weight:700;white-space:nowrap}
.none{color:#545857}
.hlm{margin:0 0 10px}.hlm b{font-family:${FF.head};font-weight:400}.notes{white-space:pre-line;margin:2px 0 0}
footer{margin-top:16px;padding-top:10px;border-top:1px solid #B2B4AE;font-size:11.5px;color:#545857;break-inside:avoid;page-break-inside:avoid}
footer p{margin:4px 0}
@media print{.bar{display:none}.page{padding:0;max-width:none}.field{margin:0;padding:22px 24px}}
@media screen and (max-width:700px){.kpis{grid-template-columns:repeat(2,minmax(0,1fr))}.minis{grid-template-columns:minmax(0,1fr)}.run{display:none}.field h1,.field p{max-width:none}.field h1{font-size:30px}table{font-size:12.5px}}`;
}
function brandDoc({ title, h1a, h1b, sub, lede, body, logo, runner, fontCSS, source }) {
  return `<!DOCTYPE html><html lang="en-AU"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${esc(title)}</title><style>${brandCSS(fontCSS)}</style></head><body>
<div class="bar"><span>To save as a PDF, print this page and choose “Save as PDF”.</span><button onclick="window.print()">Print or save as PDF</button></div>
<div class="page">${logo ? `<img class="logo" src="${logo}" alt="Stryker">` : ''}
<div class="top"><div class="field"><h1><span class="em">${esc(h1a)}</span><br><span class="hd">${esc(h1b)}</span></h1><p>${esc(sub)}</p></div>${runner ? `<img class="run" src="${runner}" alt="">` : ''}</div>
<p class="lede">${lede}</p>
${body}
<footer><p>Source: ${esc(source)}. Stryker’s confidential information – for internal use only.</p>
<p>Stryker Corporation or its divisions or other corporate affiliated entities own, use or have applied for the following trademarks or service marks: Mako, Stryker. All other trademarks are trademarks of their respective owners or holders.</p></footer>
</div></body></html>`;
}
const bKpi = (label, v, unit = '', target = null, note = '') => { const met = target != null && v != null && v >= target, p = target != null && v != null ? Math.max(0, Math.min(100, v / target * 100)) : null;
  return `<div class="kpi"><div class="kv">${v == null ? '–' : (typeof v === 'string' ? esc(v) : (+v).toLocaleString('en-AU') + unit)}</div><div class="kl">${esc(label)}</div>
    ${target != null ? `<div class="kt">Target ${target}${unit}${v != null ? (met ? ' · target met' : ` · ${Math.round(p)}% of target`) : ''}</div><div class="track"><i style="width:${p ?? 0}%;background:${met ? BRAND.green : BRAND.gold}"></i></div>` : ''}
    ${note ? `<div class="kt">${esc(note)}</div>` : ''}</div>`; };
const bLegend = items => `<div class="lg">${items.map(([c, t]) => c === 'dot' ? `<span><b class="dot"></b>${esc(t)}</span>` : `<span><i style="background:${c}"></i>${esc(t)}</span>`).join('')}</div>`;
const r1 = v => v == null ? '–' : +(+v).toFixed(1);
const bTarget = (v, t, unit = '') => v == null ? '<td class="n">–</td>' : `<td class="n ${t == null ? '' : v >= t ? 'ok' : 'lo'}">${r1(v)}${unit}</td>`;
function bConfRow(label, small, pre, post, sc) {
  const w = v => v == null ? 0 : Math.max(0, Math.min(100, v / sc * 100)), d = pre != null && post != null ? +(post - pre).toFixed(1) : null;
  return `<div class="cf"><div class="cq"><b>${esc(label)}</b>${small ? `<small>${esc(small)}</small>` : ''}</div><div class="cb"><div class="tt"><i style="width:${w(pre)}%;background:${BRAND.gray}"></i></div><div class="tt"><i style="width:${w(post)}%;background:${BRAND.gold}"></i></div></div><div class="cv">${r1(pre)} → ${r1(post)}${d != null ? ` (${d >= 0 ? '+' : ''}${d})` : ''}</div></div>`;
}

/* ---------- 2026 events: branded report ---------- */
function brandEventsHTML(logo, runner, fontCSS) {
  const f = S.ev, l = evList(), a = fld => evAgg(l, fld), keep = { ...S.ev };
  const filt = [f.q !== 'all' ? f.q : '', f.reg.join(', '), f.type.join(', '), f.app.join(', ')].filter(Boolean);
  const by = l.length > 16 ? 'month' : 'event';
  const chart = (m, h = 250) => { S.ev = { ...keep, m, by, cq: 'all' }; const s = evChartSVG(860, h); S.ev = keep; return s || '<p class="none">No figures yet.</p>'; };
  const cqRows = EV_CQ.map(([k, n]) => ({ n, pre: evAgg(l, k + 'Pre'), post: evAgg(l, k + 'Post') }));
  const cAll = { pre: a('confPre'), post: a('confPost') }, cSc = Math.max(5, Math.ceil(Math.max(0, ...[...cqRows.flatMap(r => [r.pre, r.post]), cAll.pre, cAll.post].filter(x => x != null))));
  const grp = key => { const m = new Map(); l.forEach(e => { const k = e[key] || 'Not set'; if (!m.has(k)) m.set(k, []); m.get(k).push(e); }); return [...m.entries()]; };
  const grpTable = (key, title, order) => { const g = grp(key).sort((x, y) => (order.indexOf(x[0]) + 1 || 99) - (order.indexOf(y[0]) + 1 || 99));
    return `<h3>${title}</h3><table><thead><tr><th>${key === 'region' ? 'Region' : 'Type'}</th><th class="n">Events</th><th class="n">Trained</th><th class="n">NPS</th><th class="n">Rating</th><th class="n">Confidence</th><th class="n">TKA</th><th class="n">THA</th></tr></thead><tbody>
    ${g.map(([k, es]) => { const g1 = fld => evAgg(es, fld); return `<tr><td>${esc(k)}</td><td class="n">${es.length}</td><td class="n">${g1('trained') ?? '–'}</td>${bTarget(g1('nps'), 85)}${bTarget(g1('rating'), 9.5)}<td class="n">${r1(g1('confPre'))} → ${r1(g1('confPost'))}</td>${bTarget(g1('tka'), 50, '%')}${bTarget(g1('tha'), 25, '%')}</tr>`; }).join('')}
    <tr class="tot"><td>All events</td><td class="n">${l.length}</td><td class="n">${a('trained') ?? '–'}</td>${bTarget(a('nps'), 85)}${bTarget(a('rating'), 9.5)}<td class="n">${r1(cAll.pre)} → ${r1(cAll.post)}</td>${bTarget(a('tka'), 50, '%')}${bTarget(a('tha'), 25, '%')}</tr></tbody></table>`; };
  const list = `<table><thead><tr><th>Date</th><th>Event</th><th class="n">Trained</th><th class="n">NPS</th><th class="n">Rating</th><th class="n">Confidence</th><th class="n">TKA</th><th class="n">THA</th></tr></thead><tbody>
    ${l.map(e => `<tr><td style="white-space:nowrap">${esc(fmt(e.date))}</td><td>${esc(e.title)}<small>${esc([e.type, e.region, e.app, e.venue].filter(Boolean).join(' · '))}</small></td><td class="n">${num(e.trained) ?? '–'}</td>${bTarget(num(e.nps), 85)}${bTarget(num(e.rating), 9.5)}<td class="n">${r1(evConf(e, 'Pre'))} → ${r1(evConf(e, 'Post'))}</td>${bTarget(num(e.tka), 50, '%')}${bTarget(num(e.tha), 25, '%')}</tr>`).join('')}</tbody></table>`;
  const per = by === 'event' ? 'each event' : 'each month';
  const body = `<div class="kpis">${bKpi('Events', l.length)}${bKpi('Surgeons trained', a('trained'))}${bKpi('Average lab NPS', a('nps') == null ? null : +a('nps').toFixed(0), '', 85)}
    ${bKpi('Average lab rating', a('rating') == null ? null : +a('rating').toFixed(1), '', 9.5)}${bKpi('Average TKA adoption', a('tka') == null ? null : +a('tka').toFixed(0), '%', 50)}${bKpi('Average THA adoption', a('tha') == null ? null : +a('tha').toFixed(0), '%', 25)}</div>
  <section><h2>Confidence before and after</h2><p class="sub">Average scores across ${l.length} event${l.length === 1 ? '' : 's'}. The overall score is the average of all 3 questions.</p>
    ${bLegend([[BRAND.gray, 'Before'], [BRAND.gold, 'After']])}
    <div class="cw">${cqRows.map(r => bConfRow(r.n, CONF_FULL[r.n], r.pre, r.post, cSc)).join('')}
    <div style="border-top:2px solid #000">${bConfRow('Overall (all 3 questions)', '', cAll.pre, cAll.post, cSc)}</div></div>
    <div class="cw"><h3>Overall confidence for ${per}</h3>${chart('conf', 230)}${bLegend([[BRAND.gray, 'Before'], [BRAND.gold, 'After']])}</div></section>
  <section><h2>Lab experience</h2><p class="sub">Lab NPS (target 85) and average lab rating (target 9.5 out of 10) for ${per}. The dotted line is the target; the dashed line is the average.</p>
    <div class="cw"><h3>Lab NPS</h3>${chart('nps')}</div><div class="cw"><h3>Average lab rating</h3>${chart('rating')}</div>
    ${bLegend([[BRAND.gold, 'Lab NPS'], [BRAND.purple, 'Average lab rating'], ['dot', 'Target']])}</section>
  <section><h2>Adoption after training</h2><p class="sub">New Mako users within 12 months of training, for ${per}. Targets: TKA 50%, THA 25%.</p>
    <div class="cw"><h3>TKA adoption</h3>${chart('tka')}</div><div class="cw"><h3>THA adoption</h3>${chart('tha')}</div>
    <div class="cw"><h3>Surgeons trained</h3>${chart('trained', 220)}</div></section>
  <section><h2>Results by region and type</h2><p class="sub">Green figures meet the target.</p>${grpTable('region', 'By region', EV_REG)}${grpTable('type', 'By type', EV_TYPES)}</section>
  <section><h2>All events</h2><p class="sub">${l.length} event${l.length === 1 ? '' : 's'}, in date order.</p>${list}</section>`;
  return brandDoc({ title: `SSP events report – ${f.yr}`, h1a: `${f.yr} events overview`, h1b: 'Year in review', sub: 'Mako Surgeon Education: labs, training and adoption',
    lede: `${l.length} event${l.length === 1 ? '' : 's'} in ${esc(f.yr)}${filt.length ? `, filtered to ${esc(filt.join('; '))}` : ''}. Targets: lab NPS 85, average lab rating 9.5 out of 10, TKA adoption 50% and THA adoption 25%.`,
    body, logo, runner, fontCSS, source: `${f.yr} events overview, Mako Surgeon Education` });
}
async function exportEvents() {
  if (!evList().length) { toast('No events to report on yet'); return; }
  const logoSrc = document.querySelector('.brand img')?.getAttribute('src') || '';
  const logo = logoSrc ? await toDataURL(logoSrc) : '', runner = await toDataURL('runner.png');
  await saveFile(`SSP events report - ${S.ev.yr}.html`, brandEventsHTML(logo, runner, await brandFontCSS()));
}

/* ---------- full-year report from the monthly reports ---------- */
const yearsOfMonths = () => [...new Set(months().map(m => m.month.slice(0, 4)))].sort();
function brandYearHTML(yr, logo, runner, fontCSS) {
  const ms = months().filter(m => m.month.startsWith(yr)), last = ms[ms.length - 1], first = ms[0];
  const avgM = f => meanOf(ms.map(m => num(m[f]))), sumM = f => { const v = ms.map(m => num(m[f])).filter(x => x != null); return v.length ? v.reduce((x, y) => x + y, 0) : null; };
  const monthConf = (m, side) => meanOf(confRows(m).map(c => num(c[side])));
  const cPre = meanOf(ms.map(m => monthConf(m, 'pre'))), cPost = meanOf(ms.map(m => monthConf(m, 'post')));
  const sc = Math.max(5, ...ms.map(m => num(m.confScale) || 5));
  const keys = [...new Set(ms.flatMap(m => confRows(m).map(c => confKey(c.q))))];
  const qAvg = (k, side) => meanOf(ms.map(m => meanOf(confRows(m).filter(c => confKey(c.q) === k).map(c => num(c[side])))));
  const C = (measure, region, proc, h = 250, w = 860) => chartSVG({ measure, region, proc, upto: last.month, from: first.month }, w, h, PRINT_PAL) || '<p class="none">No figures yet.</p>';
  const cell = (r, p) => { const v = adopt(last, r, p), v0 = adopt(first, r, p), d = v != null && v0 != null && first !== last ? +(v - v0).toFixed(1) : null;
    return `<td><div class="tb"><div class="tt"><i style="width:${v == null ? 0 : Math.min(100, v)}%;background:${PCOL[p]}"></i><span class="tg" style="left:${TARGET[p]}%"></span></div><b>${pct(v)}</b></div></td><td class="n" style="color:#545857;font-size:13px">${d == null ? '' : d === 0 ? 'No change' : `${d > 0 ? '+' : '−'}${Math.abs(d)} pts`}</td>`; };
  const hl = ms.filter(m => m.highlights);
  const range = first === last ? monthName(first.month) : `${monthName(first.month)} to ${monthName(last.month)}`;
  const body = `<div class="kpis">${bKpi('SSP TKA adoption', adopt(last, 'SSP', 'TKA'), '%', TARGET.TKA, `As at ${monthName(last.month)}`)}${bKpi('SSP THA adoption', adopt(last, 'SSP', 'THA'), '%', TARGET.THA, `As at ${monthName(last.month)}`)}
    ${bKpi('Surgeons trained', sumM('trained'), '', null, 'Total for the year')}${bKpi('Average lab NPS', avgM('nps') == null ? null : +avgM('nps').toFixed(0), '', MTARGET.nps)}
    ${bKpi('Average lab rating', avgM('rating') == null ? null : +avgM('rating').toFixed(1), '', MTARGET.rating)}${bKpi('Confidence before → after', cPre == null && cPost == null ? null : `${r1(cPre)} → ${r1(cPost)}`, '', null, `All 3 questions, out of ${sc}`)}</div>
  <section><h2>Adoption by region</h2><p class="sub">As at ${esc(monthName(last.month))}: trained surgeons who became new users within 12 months.${first !== last ? ` Change shown since ${esc(monthName(first.month))}.` : ''} The dotted mark on each bar is the target.</p>
    <table><thead><tr><th>Region</th><th>TKA · target ${TARGET.TKA}%</th><th class="n">Change</th><th>THA · target ${TARGET.THA}%</th><th class="n">Change</th></tr></thead><tbody>
    ${REGIONS.map(r => `<tr class="${TOTALS.includes(r) ? 'tot' : ''}"><td>${esc(r)}</td>${cell(r, 'TKA')}${cell(r, 'THA')}</tr>`).join('')}</tbody></table></section>
  <section><h2>Adoption month by month</h2><p class="sub">SSP, TKA and THA. Dotted lines mark the targets.</p>${C('adoption', 'SSP', 'Both')}
    ${bLegend([[PCOL.TKA, 'TKA adoption'], [PCOL.THA, 'THA adoption'], ['dot', `Target: TKA ${TARGET.TKA}%, THA ${TARGET.THA}%`], [BRAND.tint, 'Grey bar: level needed to reach target']])}
    <h3>By region</h3><div class="minis">${REGIONS.map(r => `<div><h4>${esc(r)}</h4>${C('adoption', r, 'Both', 170, 280)}</div>`).join('')}</div></section>
  <section><h2>Lab experience</h2><p class="sub">Lab NPS (target ${MTARGET.nps}) and average lab rating (target ${MTARGET.rating} out of 10), month by month.</p>
    <div class="cw"><h3>Lab NPS</h3>${C('nps', 'SSP', 'Both', 230)}</div><div class="cw"><h3>Average lab rating</h3>${C('rating', 'SSP', 'Both', 230)}</div>
    ${bLegend([[BRAND.gold, 'Lab NPS'], [BRAND.purple, 'Average lab rating'], ['dot', 'Target']])}</section>
  <section><h2>Confidence before and after the lab</h2><p class="sub">Yearly average scores out of ${sc}. The overall score is the average of all 3 questions.</p>
    ${keys.length ? `${bLegend([[BRAND.gray, 'Pre-course'], [BRAND.gold, 'Post-course']])}<div class="cw">${keys.map(k => bConfRow(k, CONF_FULL[k] || '', qAvg(k, 'pre'), qAvg(k, 'post'), sc)).join('')}
    <div style="border-top:2px solid #000">${bConfRow(`Overall (all ${keys.length} questions)`, '', cPre, cPost, sc)}</div></div>
    <div class="cw"><h3>Overall confidence month by month</h3>${C('conf', 'avg', 'Both', 220)}</div>` : '<p class="none">No confidence scores this year.</p>'}</section>
  <section><h2>Training activity</h2><p class="sub">${sumM('trained') ?? 0} surgeons trained and ${sumM('faculty') ?? 0} faculty engagements across the year.</p>
    <div class="cw"><h3>Surgeons trained</h3>${C('trained', 'SSP', 'Both', 210)}</div><div class="cw"><h3>Faculty engaged</h3>${C('faculty', 'SSP', 'Both', 210)}</div></section>
  <section><h2>Month by month summary</h2><p class="sub">Green figures meet the target.</p>
    <table><thead><tr><th>Month</th><th class="n">SSP TKA</th><th class="n">SSP THA</th><th class="n">NPS</th><th class="n">Rating</th><th class="n">Trained</th><th class="n">Faculty</th><th class="n">Confidence</th></tr></thead><tbody>
    ${ms.map(m => `<tr><td>${esc(monthName(m.month))}</td>${bTarget(adopt(m, 'SSP', 'TKA'), TARGET.TKA, '%')}${bTarget(adopt(m, 'SSP', 'THA'), TARGET.THA, '%')}${bTarget(num(m.nps), MTARGET.nps)}${bTarget(num(m.rating), MTARGET.rating)}<td class="n">${num(m.trained) ?? '–'}</td><td class="n">${num(m.faculty) ?? '–'}</td><td class="n">${r1(monthConf(m, 'pre'))} → ${r1(monthConf(m, 'post'))}</td></tr>`).join('')}
    <tr class="tot"><td>${esc(yr)}</td>${bTarget(adopt(last, 'SSP', 'TKA'), TARGET.TKA, '%')}${bTarget(adopt(last, 'SSP', 'THA'), TARGET.THA, '%')}${bTarget(avgM('nps'), MTARGET.nps)}${bTarget(avgM('rating'), MTARGET.rating)}<td class="n">${sumM('trained') ?? '–'}</td><td class="n">${sumM('faculty') ?? '–'}</td><td class="n">${r1(cPre)} → ${r1(cPost)}</td></tr></tbody></table>
    <p class="sub" style="margin-top:8px">Year row: adoption as at ${esc(monthName(last.month))}; NPS, rating and confidence are yearly averages; trained and faculty are totals.</p></section>
  ${hl.length ? `<section><h2>Highlights through the year</h2>${hl.map(m => `<div class="hlm"><b>${esc(monthName(m.month))}</b><p class="notes">${esc(m.highlights)}</p></div>`).join('')}</section>` : ''}`;
  return brandDoc({ title: `SSP adoption report – ${yr} full year`, h1a: 'SSP adoption report', h1b: `${yr} full year`, sub: 'Mako Surgeon Education: new users within 12 months of training',
    lede: `${ms.length} monthly report${ms.length === 1 ? '' : 's'}, ${esc(range)}. Targets: TKA ${TARGET.TKA}%, THA ${TARGET.THA}%, lab NPS ${MTARGET.nps} and average lab rating ${MTARGET.rating} out of 10.`,
    body, logo, runner, fontCSS, source: `SSP monthly adoption reports, ${yr}, Mako Surgeon Education` });
}
async function exportYear(yr) {
  if (!months().some(m => m.month.startsWith(yr))) { toast('No monthly reports for ' + yr + ' yet'); return; }
  const logoSrc = document.querySelector('.brand img')?.getAttribute('src') || '';
  const logo = logoSrc ? await toDataURL(logoSrc) : '', runner = await toDataURL('runner.png');
  await saveFile(`SSP adoption report - ${yr} full year.html`, brandYearHTML(yr, logo, runner, await brandFontCSS()));
}

const EV_TYPES = ['Bioskills lab', 'Fellowship', 'Registrar training', 'THA 5.0 upgrade', 'Alt. PKA', 'Webinar or meeting', 'Other'];
const EV_REG = ['NSW/ACT', 'VIC/TAS/SA', 'QLD', 'WA', 'NZ', 'National'];
const EV_APPS = ['TKA', 'THA', 'PKA', 'TKA + THA', 'TKA + PKA + THA', 'Other'];
const NOTE_CATS = ['Key fact', 'Data point', 'Process change', 'People and contacts', 'Win', 'Reminder', 'Other'];
FIELDS.event = [['title', 'Event name', 'text', 'full'], ['date', 'Date', 'date'], ['venue', 'Venue', 'text'], ['type', 'Type', EV_TYPES], ['region', 'Region', EV_REG], ['app', 'Application', EV_APPS],
  ['trained', 'Surgeons trained', 'num'], ['nps', 'NPS', 'num'], ['rating', 'Average rating (out of 10)', 'num'], ['c1Pre', 'Q1 CT planning: before', 'num'], ['c1Post', 'Q1 CT planning: after', 'num'], ['c2Pre', 'Q2 Intraoperative workflow: before', 'num'], ['c2Post', 'Q2 Intraoperative workflow: after', 'num'],
  ['c3Pre', 'Q3 Surgical technique: before', 'num'], ['c3Post', 'Q3 Surgical technique: after', 'num'],
  ['tka', 'TKA adoption %', 'num'], ['tha', 'THA adoption %', 'num'], ['notes', 'Notes', 'area', 'full']];
FIELDS.note = [['title', 'What to remember', 'text', 'full'], ['date', 'Date', 'date'], ['category', 'Category', NOTE_CATS], ['pinned', 'Pin to the top', ['No', 'Yes']], ['notes', 'Details', 'area big', 'full']];
NAMES.event = 'event'; NAMES.note = 'thing to remember';
const EV_M = { nps: ['NPS', '', 85, '#FFB500'], rating: ['Average rating', '/10', 9.5, '#85458A'], conf: ['Confidence', '', null], tka: ['TKA adoption', '%', 50, '#FFB500'], tha: ['THA adoption', '%', 25, '#85458A'], trained: ['Surgeons trained', '', null, '#AF6D04'] };
const EV_BY = { event: 'Each event', month: 'Month', quarter: 'Quarter', region: 'Region', type: 'Type' };
S.ev = { m: 'nps', by: 'event', reg: [], type: [], app: [], q: 'all', yr: '2026', cq: 'all' };
const EV_CQ = [['c1', 'CT planning'], ['c2', 'Intraoperative workflow'], ['c3', 'Surgical technique']];
const evConf = (e, side) => { const v = EV_CQ.map(([k]) => num(e[k + side])).filter(x => x != null); return v.length ? +(v.reduce((a, b) => a + b, 0) / v.length).toFixed(2) : num(e['conf' + side]); };
const evNum = (e, f) => f === 'confPre' ? evConf(e, 'Pre') : f === 'confPost' ? evConf(e, 'Post') : num(e[f]);
S.nc = 'All';
const evQ = e => Math.floor((+(e.date || '').slice(5, 7) - 1) / 3) + 1;
const evYears = () => [...new Set(all('event').map(e => (e.date || '').slice(0, 4)).filter(Boolean).concat('2026'))].sort();
function evList() {
  const f = S.ev;
  return all('event').filter(e => (e.date || '').startsWith(f.yr) && (f.q === 'all' || 'Q' + evQ(e) === f.q)
    && (!f.reg.length || f.reg.includes(e.region)) && (!f.type.length || f.type.includes(e.type)) && (!f.app.length || f.app.includes(e.app)) && match(e))
    .sort((a, b) => (a.date || '').localeCompare(b.date || '') || (a.title || '').localeCompare(b.title || ''));
}
const evAgg = (es, f) => { const v = es.map(e => evNum(e, f)).filter(x => x != null); if (!v.length) return null; const s = v.reduce((a, b) => a + b, 0); return f === 'trained' ? s : +(s / v.length).toFixed(2); };
function evGroups(l) {
  const by = S.ev.by, m = new Map();
  const key = e => by === 'event' ? e.id : by === 'month' ? e.date.slice(0, 7) : by === 'quarter' ? 'Q' + evQ(e) : by === 'region' ? (e.region || 'No region') : (e.type || 'No type');
  l.forEach(e => { const k = key(e); if (!m.has(k)) m.set(k, []); m.get(k).push(e); });
  const gs = [...m.entries()].map(([k, es]) => ({ k, es, label: by === 'event' ? fmt(es[0].date) : by === 'month' ? monthShort(k) : k, sub: by === 'event' ? es[0].title : `${es.length} event${es.length > 1 ? 's' : ''}` }));
  const ord = by === 'region' ? EV_REG : by === 'type' ? EV_TYPES : null;
  if (ord) gs.sort((a, b) => (ord.indexOf(a.k) + 1 || 99) - (ord.indexOf(b.k) + 1 || 99)); else if (by !== 'event') gs.sort((a, b) => a.k.localeCompare(b.k));
  return gs;
}
const evSeries = m => m === 'conf' ? (S.ev.cq === 'all' ? [['Before', 'confPre', '#B2B4AE'], ['After', 'confPost', '#FFB500']] : [['Before', S.ev.cq + 'Pre', '#B2B4AE'], ['After', S.ev.cq + 'Post', '#FFB500']]) : [[EV_M[m][0], m, EV_M[m][3]]];
function evChartSVG(W, H) {
  const m = S.ev.m, gs = evGroups(evList()), ser = evSeries(m);
  const data = ser.map(([n, f, c]) => ({ n, c, v: gs.map(g => evAgg(g.es, f)) }));
  const vals = data.flatMap(d => d.v).filter(v => v != null);
  if (!vals.length) return '';
  const [, unit, target] = EV_M[m], pc = unit === '%' ? '%' : '';
  let lo = Math.min(0, ...vals), hi = Math.max(...vals, target ?? 0);
  if (m === 'tka' || m === 'tha') hi = Math.min(100, Math.ceil(hi * 1.15 / 20) * 20) || 20;
  else if (m === 'rating') hi = 10;
  else if (m === 'nps') hi = Math.min(100, Math.ceil(hi * 1.1 / 10) * 10) || 10;
  else if (m === 'conf') hi = Math.max(5, Math.ceil(hi));
  else hi = Math.ceil(hi * 1.2) || 1;
  if (lo < 0) lo = Math.floor(lo * 1.1 / 10) * 10;
  const lines = m !== 'conf' && m !== 'trained' && vals.length > 1, small = W < 420, L = small ? 32 : 44, R = target != null || lines ? 76 : 10, T = 26, B = 46, n = gs.length, k = data.length;
  const Y = v => T + (H - T - B) * (1 - (v - lo) / (hi - lo)), gw = (W - L - R) / n;
  const bw = Math.max(8, Math.min(56, gw * .7 / k)), gap = k > 1 ? 4 : 0, dp = m === 'rating' || m === 'conf' ? 1 : 0;
  let g = '';
  const nT = m === 'conf' && hi - lo <= 10 ? hi - lo : 4;
  for (let i = 0; i <= nT; i++) { const v = lo + (hi - lo) * i / nT, y = Y(v); g += `<line x1="${L}" x2="${W - R}" y1="${y}" y2="${y}" stroke="var(--line)"/><text x="${L - 6}" y="${y + 4}" text-anchor="end" font-size="11.5" fill="var(--mute)">${+v.toFixed(dp)}${pc}</text>`; }
  const y0 = Y(Math.max(lo, 0)), maxCh = Math.max(4, Math.floor(gw / 7));
  gs.forEach((gr, i) => {
    const cx = L + gw * i + gw / 2;
    g += `<text x="${cx}" y="${H - 26}" text-anchor="middle" font-size="12" font-weight="600" fill="var(--ink)">${esc(gr.label)}</text>`;
    const s = gr.sub.length > maxCh ? gr.sub.slice(0, maxCh - 1) + '…' : gr.sub;
    g += `<text x="${cx}" y="${H - 10}" text-anchor="middle" font-size="11" fill="var(--mute)">${esc(s)}</text>`;
    data.forEach((d, j) => {
      const v = d.v[i]; if (v == null) return;
      const x = cx - (k * bw + (k - 1) * gap) / 2 + j * (bw + gap), yv = Y(v), top = Math.min(yv, y0);
      g += `<rect x="${x}" y="${top}" width="${bw}" height="${Math.max(Math.abs(y0 - yv), 1.5)}" rx="${Math.min(6, bw / 3)}" fill="${d.c}"><title>${esc(gr.sub)}: ${d.n} ${v}${pc}</title></rect>`;
      g += `<text x="${x + bw / 2}" y="${top - 6}" text-anchor="middle" font-size="${bw < 22 ? 10.5 : 12.5}" font-weight="700" fill="var(--ink)">${+v.toFixed(dp)}${pc}</text>`;
    });
  });
  const yt = target != null ? Y(target) : null;
  if (yt != null) g += `<line x1="${L}" x2="${W - R + 4}" y1="${yt}" y2="${yt}" stroke="var(--ink)" stroke-width="2.2" stroke-dasharray="1 5" stroke-linecap="round"/><text x="${W - R + 8}" y="${yt + 4}" font-size="11.5" font-weight="700" fill="var(--ink)">Target ${target}${pc}</text>`;
  if (lines) { const av = vals.reduce((a, b) => a + b, 0) / vals.length, ya = Y(av); let yl = ya + 4; if (yt != null && Math.abs(yl - (yt + 4)) < 14) yl = ya > yt ? yt + 18 : yt - 10;
    g += `<line x1="${L}" x2="${W - R + 4}" y1="${ya}" y2="${ya}" stroke="${EV_M[m][3]}" stroke-width="1.6" stroke-dasharray="7 5"/><text x="${W - R + 8}" y="${yl}" font-size="11.5" font-weight="700" fill="var(--mute)">Avg ${+av.toFixed(dp)}${pc}</text>`; }
  return `<svg viewBox="0 0 ${W} ${H}" width="100%" role="img" aria-label="${esc(EV_M[m][0])} by ${esc(EV_BY[S.ev.by].toLowerCase())}" font-family="Poppins, sans-serif">${g}</svg>`;
}
const evChip = (k, v, label, on) => `<button class="chip ${on ? 'on' : ''}" data-ek="${k}" data-evv="${esc(v)}">${esc(label)}</button>`;
const evMulti = (k, opts) => evChip(k, 'All', 'All', !S.ev[k].length) + opts.map(o => evChip(k, o, o, S.ev[k].includes(o))).join('');
function evCell(v, f) {
  const x = num(v); if (x == null) return '<span class="n">–</span>';
  const t = EV_M[f]?.[2], u = f === 'tka' || f === 'tha' ? '%' : '';
  return `<span class="n ${t == null ? '' : x >= t ? 'ok' : 'lo'}">${x}${u}</span>`;
}
function vEvents() {
  const any = all('event').some(e => (e.date || '').startsWith(S.ev.yr));
  const l = evList(), f = S.ev, gs = evGroups(l), yrs = evYears();
  const used = k => [...new Set(all('event').filter(e => (e.date || '').startsWith(f.yr)).map(e => e[k]).filter(Boolean))];
  const typesUsed = EV_TYPES.filter(t => used('type').includes(t)), appsUsed = EV_APPS.filter(a => used('app').includes(a)), regsUsed = EV_REG.filter(r => used('region').includes(r));
  const a = fld => evAgg(l, fld), cp = a('confPre'), cq = a('confPost');
  const kv = `<div class="evkv"><div><strong>${l.length}</strong><span>Events</span></div><div><strong>${a('trained') ?? '–'}</strong><span>Surgeons trained</span></div>
    <div><strong>${a('nps') == null ? '–' : +a('nps').toFixed(0)}</strong><span>Avg NPS · target 85</span></div><div><strong>${a('rating') == null ? '–' : +a('rating').toFixed(1)}</strong><span>Avg rating /10 · target 9.5</span></div>
    <div><strong>${cp == null && cq == null ? '–' : `${cp == null ? '–' : +cp.toFixed(1)} → ${cq == null ? '–' : +cq.toFixed(1)}`}</strong><span>Confidence before → after · all 3 questions</span></div>
    <div><strong>${a('tka') == null ? '–' : +a('tka').toFixed(0) + '%'}</strong><span>Avg TKA adoption · target 50%</span></div><div><strong>${a('tha') == null ? '–' : +a('tha').toFixed(0) + '%'}</strong><span>Avg THA adoption · target 25%</span></div></div>`;
  const cqRows = EV_CQ.map(([k, n]) => ({ n, pre: evAgg(l, k + 'Pre'), post: evAgg(l, k + 'Post') })).filter(r => r.pre != null || r.post != null);
  const cAll = { pre: a('confPre'), post: a('confPost') }, cSc = Math.max(5, Math.ceil(Math.max(0, ...[...cqRows.flatMap(r => [r.pre, r.post]), cAll.pre, cAll.post].filter(x => x != null))));
  const cw = v => v == null ? 0 : Math.max(0, Math.min(100, v / cSc * 100)), cd = r => r.pre != null && r.post != null ? +(r.post - r.pre).toFixed(1) : null;
  const cRow = (lab, r, cls = '') => `<div class="conf ${cls}">${lab}<div class="pp"><div><i style="width:${cw(r.pre)}%;background:#9a9a9a"></i></div><div><i style="width:${cw(r.post)}%;background:#FFB500"></i></div></div>
    <span class="v">${r.pre == null ? '–' : +r.pre.toFixed(1)} → ${r.post == null ? '–' : +r.post.toFixed(1)}${cd(r) != null ? ` <span class="${cd(r) >= 0 ? 'up' : 'down'}">(${cd(r) >= 0 ? '+' : ''}${cd(r)})</span>` : ''}</span></div>`;
  const confPanel = cqRows.length || cAll.pre != null || cAll.post != null ? `<div class="evconf"><h3>Confidence before and after · average across ${l.length} event${l.length === 1 ? '' : 's'}</h3>
    <div class="conf-key"><span><b style="background:#9a9a9a"></b>Before</span><span><b style="background:#FFB500"></b>After</span></div>
    ${cqRows.map(r => cRow(`<span class="ql"><b>${esc(r.n)}</b><small>${esc(CONF_FULL[r.n])}</small></span>`, r)).join('')}
    ${cRow('<span class="ql"><b>Overall (all 3 questions)</b></span>', cAll, 'tot')}</div>` : '';
  const filters = `<div class="ctrl"><span class="lbl">Show</span>${Object.entries(EV_M).map(([k, v]) => evChip('m', k, v[0], f.m === k)).join('')}</div>
    ${f.m === 'conf' ? `<div class="ctrl"><span class="lbl">Question</span>${evChip('cq', 'all', 'Overall (all 3)', f.cq === 'all')}${EV_CQ.map(([k, n]) => evChip('cq', k, n, f.cq === k)).join('')}</div>` : ''}
    <div class="ctrl"><span class="lbl">Group by</span>${Object.entries(EV_BY).map(([k, v]) => evChip('by', k, v, f.by === k)).join('')}</div>
    <div class="ctrl"><span class="lbl">Period</span>${yrs.length > 1 ? yrs.map(y => evChip('yr', y, y, f.yr === y)).join('') + '<span style="width:10px"></span>' : ''}${[['all', 'Full year'], ['Q1', 'Q1'], ['Q2', 'Q2'], ['Q3', 'Q3'], ['Q4', 'Q4']].map(([k, v]) => evChip('q', k, v, f.q === k)).join('')}</div>
    ${regsUsed.length ? `<div class="ctrl"><span class="lbl">Region</span>${evMulti('reg', regsUsed)}</div>` : ''}
    ${typesUsed.length > 1 ? `<div class="ctrl"><span class="lbl">Type</span>${evMulti('type', typesUsed)}</div>` : ''}
    ${appsUsed.length > 1 ? `<div class="ctrl"><span class="lbl">Application</span>${evMulti('app', appsUsed)}</div>` : ''}`;
  const ser = evSeries(f.m), tg = EV_M[f.m][2];
  const chart = gs.length ? `<div class="evscroll"><div class="fig" data-chart data-ev style="min-width:${gs.length * (f.m === 'conf' ? 84 : 66)}px"></div></div>
    <div class="legend2">${ser.map(([n, , c]) => `<span><b style="background:${c}"></b>${esc(n)}</span>`).join('')}${tg != null ? `<span>Dotted line = target ${tg}${f.m === 'tka' || f.m === 'tha' ? '%' : ''}</span>` : ''}${f.m !== 'conf' && f.m !== 'trained' ? '<span>Dashed line = average</span>' : ''}${f.by !== 'event' ? `<span>${f.m === 'trained' ? 'Totals' : 'Averages'} per ${esc(EV_BY[f.by].toLowerCase())}</span>` : ''}</div>
    ${f.m === 'conf' ? `<ol class="cqtext">${EV_CQ.filter(([k]) => f.cq === 'all' || f.cq === k).map(([k, n], i) => `<li><b>${esc(n)}:</b> ${esc(CONF_FULL[n])}</li>`).join('')}</ol>` : ''}`
    : '<p class="empty">No events match these filters.</p>';
  const table = l.length ? `<div class="evtable"><div class="evr h"><span>Date</span><span>Event</span><span class="n">Trained</span><span class="n">NPS</span><span class="n">Rating</span><span class="n">Confidence</span><span class="n">TKA</span><span class="n">THA</span></div>
    ${l.map(e => `<button class="evr" data-edit="${esc(e.id)}"><span>${esc(fmt(e.date))}</span><span><strong>${esc(e.title)}</strong><small>${esc([e.type, e.region, e.app].filter(Boolean).join(' · '))}</small></span>
      ${evCell(e.trained, 'trained')}${evCell(e.nps, 'nps')}${evCell(e.rating, 'rating')}<span class="n">${evConf(e, 'Pre') == null && evConf(e, 'Post') == null ? '–' : `${evConf(e, 'Pre') == null ? '–' : +evConf(e, 'Pre').toFixed(1)} → ${evConf(e, 'Post') == null ? '–' : +evConf(e, 'Post').toFixed(1)}`}</span>${evCell(e.tka, 'tka')}${evCell(e.tha, 'tha')}</button>`).join('')}</div>
    <p class="meta" style="margin:10px 0 0">Green = at or above target, amber = below. Click an event to edit it.</p>` : '';
  if (!any) return `<div class="panel"><div class="ph"><h2>${esc(f.yr)} events overview</h2><button class="plus" data-new="event" aria-label="Add event" title="Add event">+</button></div>
    <p class="empty">Add each ${esc(f.yr)} event with the + button: the date, type, region, and its NPS, average rating, confidence before and after, and adoption rates. They all appear here in one graph you can filter.</p></div>`;
  return `<div class="panel"><div class="ph"><h2>${esc(f.yr)} events overview</h2><span style="display:flex;gap:8px;align-items:center"><button class="btn sm" id="dlEvents">Download branded report</button><button class="plus" data-new="event" aria-label="Add event" title="Add event">+</button></span></div>${kv}${confPanel}${filters}${chart}</div>
    <div class="panel"><div class="ph"><h2>Events${l.length !== all('event').filter(e => (e.date || '').startsWith(f.yr)).length ? ' (filtered)' : ''}</h2><span class="meta">${l.length} shown</span></div>${table || '<p class="empty">No events match these filters.</p>'}</div>`;
}

/* ---------- to remember ---------- */
function noteCard(n) {
  const pin = n.pinned === 'Yes';
  return `<div class="note ${pin ? 'pin' : ''}"><div class="nh"><span class="meta">${n.date ? esc(fmt(n.date, { day: 'numeric', month: 'short', year: 'numeric' })) : ''}${n.category ? ` <span class="ncat">${esc(n.category)}</span>` : ''}</span>
    <button class="pinb" data-pin="${esc(n.id)}" aria-pressed="${pin}">${pin ? 'Pinned' : 'Pin'}</button></div>
    <button class="nt" data-edit="${esc(n.id)}">${esc(n.title)}</button>${n.notes ? `<p>${esc(n.notes)}</p>` : ''}${attHtml(n.att)}</div>`;
}
function vNotes() {
  const allN = all('note'), l = allN.filter(n => (S.nc === 'All' || n.category === S.nc) && match(n)).sort((a, b) => (b.date || '').localeCompare(a.date || '') || (b.createdAt || 0) - (a.createdAt || 0));
  const pins = l.filter(n => n.pinned === 'Yes'), rest = l.filter(n => n.pinned !== 'Yes');
  const byM = new Map(); rest.forEach(n => { const k = (n.date || '').slice(0, 7) || 'No date'; if (!byM.has(k)) byM.set(k, []); byM.get(k).push(n); });
  return `<div class="panel"><div class="ph"><h2>Updates to remember</h2><button class="plus" data-new="note" aria-label="Add with details" title="Add with details and attachments">+</button></div>
    <p class="meta" style="margin:-4px 0 12px">Jot down important facts and information as the year goes. Use + for longer notes, links and files.</p>
    <div class="qn"><input class="evinp" id="qnText" placeholder="e.g. Fellowship intake for 2027 confirmed at 12 places" aria-label="What to remember">
    <select class="evinp" id="qnCat" aria-label="Category">${NOTE_CATS.map(c => `<option ${c === (S.nc === 'All' ? 'Key fact' : S.nc) ? 'selected' : ''}>${esc(c)}</option>`).join('')}</select>
    <label class="meta" style="display:flex;gap:6px;align-items:center;font-weight:600"><input type="checkbox" id="qnPin"> Pin</label><button class="btn" id="qnAdd">Add</button></div></div>
    <div class="chips" style="margin-bottom:6px">${['All', ...NOTE_CATS].map(c => `<button class="chip ${S.nc === c ? 'on' : ''}" data-nc="${esc(c)}">${esc(c)} <span style="opacity:.7">${c === 'All' ? allN.length : allN.filter(n => n.category === c).length}</span></button>`).join('')}</div>
    ${!l.length ? `<div class="panel"><p class="empty">${allN.length ? 'Nothing matches.' : 'Nothing saved yet. Type your first fact above and press Add.'}</p></div>` : ''}
    ${pins.length ? `<div class="mhead">Pinned</div><div class="notes">${pins.map(noteCard).join('')}</div>` : ''}
    ${[...byM.entries()].map(([k, ns]) => `<div class="mhead">${k === 'No date' ? k : esc(monthName(k))}</div><div class="notes">${ns.map(noteCard).join('')}</div>`).join('')}`;
}

/* ---------- render ---------- */
const focusKey = el => { if (!el || !el.dataset) return null; const d = el.dataset;
  return d.ln ? `[data-ln="${d.ln}"]` : d.lab ? `[data-lab="${d.lab}"]` : d.sf ? `[data-sp="${d.sp}"][data-sf="${d.sf}"]` : null; };
function render() {
  const v = S.view;
  const fa = document.activeElement, fkey = focusKey(fa), fval = fa && 'value' in fa ? fa.value : null; let fsel = null; try { fsel = fa && fa.selectionStart != null ? [fa.selectionStart, fa.selectionEnd] : null; } catch {}
  document.querySelectorAll('#tabs a').forEach(a => a.classList.toggle('on', a.getAttribute('href') === '#' + v));
  renderHero();
  $('#main').innerHTML = ({ overview: vOverview, meetings: vMeetings, todos: vTodos, projects: vProjects, tracking: vTracking, review: vReview, monthly: vMonthly, events: vEvents, notes: vNotes }[v] || vOverview)();
  drawSparks();
  document.querySelectorAll('[data-chart]').forEach(el => { chartRO.observe(el); drawChart(el); });
  if (fkey) { const n = document.querySelector('#main ' + fkey); if (n && n !== fa) { if (fval != null && n.value !== fval) n.value = fval; n.focus(); try { if (fsel) n.setSelectionRange(fsel[0], fsel[1]); } catch {} } }
  // keep an open project panel fresh
  const open = $('#scrim.on #postUpd');
  if (open && S.draft?.kind === 'update') { const txt = $('#edForm [name=text]')?.value || ''; if (!txt && !S.draft.att.length) openProject(S.draft.projectId); }
}
function route() { if (location.hash.slice(1) !== 'monthly') { S.month = null; S.labView = null; S.mtab = 'report'; } const h = location.hash.slice(1); S.view = ['overview', 'meetings', 'todos', 'projects', 'notes', 'tracking', 'monthly', 'events', 'review'].includes(h) ? h : 'overview'; render(); }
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
  if (ds.ek) { const k = ds.ek, v = ds.evv; if (['reg', 'type', 'app'].includes(k)) { if (v === 'All') S.ev[k] = []; else { const c = S.ev[k]; S.ev[k] = c.includes(v) ? c.filter(x => x !== v) : [...c, v]; } } else S.ev[k] = v; render(); return; }
  if (ds.nc) { S.nc = ds.nc; render(); return; }
  if (ds.dlyear) { exportYear(ds.dlyear); return; }
  if (ds.pin) { const n = byId(ds.pin); if (n) { save({ ...n, pinned: n.pinned === 'Yes' ? 'No' : 'Yes' }); } return; }
  if (ds.newlab !== undefined) { openLabEditor(); return; }
  if (ds.labcheck) { closeModal(); S.labView = ds.labcheck; S.month = null; if (S.view !== 'monthly') go('monthly'); else render(); window.scrollTo(0, 0); return; }
  if (ds.labreport) { const l = byId(ds.labreport); if (!l) return; const mo = months().find(x => x.month === labMonthOf(l));
    if (mo) { S.labView = null; S.month = mo.id; S.mtab = 'report'; if (S.view !== 'monthly') go('monthly'); else render(); window.scrollTo(0, 0); }
    else openMonthEditor({ kind: 'month', month: labMonthOf(l), adoption: {}, att: [], chart: { region: 'SSP', proc: 'Both' }, confidence: [], confScale: 5 }, true);
    return; }
  if (ds.labid) { const l = byId(ds.labid); if (l) openLabEditor(l); return; }
  if (ds.rmcq !== undefined) { const d = collectMonth(); d.confidence.splice(+ds.rmcq, 1); openMonthEditor(d, true); return; }
  if (ds.rmsp !== undefined) { const i = +ds.rmsp; updLab(l => { const gone = l.specimens.splice(i, 1)[0]; if (gone) toast(`Removed specimen ${gone.id || ''}`.trim()); }); return; }
  if (ds.lc) return;
  if (ds.month) { S.labView = null; S.month = ds.month; S.mtab = 'report'; render(); window.scrollTo(0, 0); return; }
  if (ds.back !== undefined) { S.month = null; S.labView = null; render(); return; }
  if (ds.compare !== undefined) { S.compare = !S.compare; render(); return; }
  if (ds.rk) { let v = ds.rv;
    if (ds.rk === 'region' && v !== 'All' && (e.ctrlKey || e.metaKey || e.shiftKey || S.compare)) {
      const cur = ds.rm ? byId(ds.rm)?.chart?.region : S.rep.region; let set = cur === 'All' ? [] : regList(cur);
      set = set.includes(v) ? set.filter(x => x !== v) : [...set, v]; if (!set.length) set = [v];
      v = REGIONS.filter(r => set.includes(r)).join(','); }
    if (ds.rm) { const m = byId(ds.rm); if (m) save({ ...m, chart: { region: 'SSP', proc: 'Both', ...(m.chart || {}), [ds.rk]: v } }); } else { S.rep[ds.rk] = v; render(); } return; }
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
    case 'qnAdd': { const t = $('#qnText').value.trim(); if (!t) { $('#qnText').focus(); break; }
      save({ kind: 'note', title: t, category: $('#qnCat').value, date: today(), pinned: $('#qnPin').checked ? 'Yes' : 'No', notes: '', att: [] }); toast('Saved'); setTimeout(() => $('#qnText')?.focus(), 30); break; }
    case 'saveLab': commitLab(); break;
    case 'addCq': { const d = collectMonth(); d.confidence.push({ q: '', pre: '', post: '' }); openMonthEditor(d, true); setTimeout(() => { const q = document.querySelectorAll('#edForm [data-cf=q]'); q[q.length - 1]?.focus(); }, 40); break; }
    case 'copyCq': { const d = collectMonth(); const src = months().filter(x => x.id !== d.id && confRows(x).length && (!d.month || x.month < d.month)).at(-1) || months().filter(x => x.id !== d.id && confRows(x).length).at(-1);
      if (src) { const have = new Set(d.confidence.map(c => c.q)); confRows(src).forEach(c => { if (!have.has(c.q)) d.confidence.push({ q: c.q, pre: '', post: '' }); }); openMonthEditor(d, true); } break; }
    case 'addSpec': updLab(l => l.specimens.push({ id: '', joint: 'Knee', side: 'L', size: '', notes: '' })); setTimeout(() => { const ins = document.querySelectorAll('[data-sf=id]'); ins[ins.length - 1]?.focus(); }, 60); break;
    case 'copyMonth': { const m = byId(S.month); if (!m) break; try { await navigator.clipboard.writeText(monthText(m)); toast('Summary copied'); } catch { openModal(`<h2>Summary</h2><pre class="report" id="rvText">${esc(monthText(m))}</pre><div class="mfoot"><button class="btn" id="cancelBtn">Close</button></div>`); const r = document.createRange(); r.selectNodeContents($('#rvText')); getSelection().removeAllRanges(); getSelection().addRange(r); toast('Copy was blocked. The text is selected: press Ctrl+C.'); } break; }
    case 'dlMonth': { const m = byId(S.month); if (m) await exportMonth(m); break; }
    case 'dlEvents': await exportEvents(); break;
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
  if (el.id === 'labType') { const w = $('#newTypeWrap'); if (w) { w.hidden = el.value !== '__new'; if (!w.hidden) $('#newType').focus(); } return; }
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
  else if (f.id === 'edForm') { if ($('#postUpd')) $('#postUpd').click(); else if (S.draft?.kind === 'month') commitMonth(); else if (S.draft?.kind === 'lab') commitLab(); else commitEditor(); }
});
document.addEventListener('keydown', e => {
  if (e.key === 'Enter' && e.target.id === 'qnText') { e.preventDefault(); $('#qnAdd').click(); return; }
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
