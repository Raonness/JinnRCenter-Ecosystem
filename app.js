'use strict';
// ใส่ Client ID จาก Google Cloud Console (ไม่ต้องใช้ Client Secret)
const CLIENT_ID = '55990827222-i4jo79ln17uc5ge34fkcg7882i7gdm5l.apps.googleusercontent.com';
const ITER = 600000, LS = 'vault.enc', IDLE_MS = 180000, HIDDEN_MS = 60000;
const $ = s => document.querySelector(s);
const enc = new TextEncoder(), dec = new TextDecoder();
const b64 = u => { let s = ''; new Uint8Array(u).forEach(c => s += String.fromCharCode(c)); return btoa(s); };
const ub = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const rnd = n => crypto.getRandomValues(new Uint8Array(n));
const h = (t, p, ...k) => {
  if (p == null || typeof p !== 'object' || p instanceof Node) { k.unshift(p); p = {}; }
  const e = document.createElement(t);
  for (const [a, v] of Object.entries(p)) a.startsWith('on') ? e.addEventListener(a.slice(2), v) : a === 'class' ? e.className = v : a.startsWith('aria-') || a.startsWith('data-') ? e.setAttribute(a, v) : e[a] = v;
  e.append(...k.flat().filter(x => x != null)); return e;
};
let S = null, T = 'accounts', Q = '', tok = null, fileId = localStorage.getItem('fid'), idleT, clipT;

/* ---------- Crypto: DEK สุ่ม 1 ตัว ห่อด้วย Master และ Recovery Key ---------- */
async function kek(pw, salt) {
  const m = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' }, m, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function seal(key, bytes) { const iv = rnd(12); return { iv: b64(iv), ct: b64(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes)) }; }
const open = async (key, o) => new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: ub(o.iv) }, key, ub(o.ct)));
async function wrap(pw, raw) { const salt = rnd(16); return { salt: b64(salt), ...await seal(await kek(pw, salt), raw) }; }
async function unwrap(pw, w) { return open(await kek(pw, ub(w.salt)), w); }
const impDek = raw => crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
const AL = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const genRK = () => Array.from(rnd(24), b => AL[b & 31]).join('').match(/.{4}/g).join('-');
const norm = s => s.replace(/[\s-]/g, '').toUpperCase();
function genPw(n = 20) {
  const c = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!@#$%^&*-_=+';
  return Array.from(crypto.getRandomValues(new Uint32Array(n)), x => c[x % c.length]).join('');
}

/* ---------- Vault lifecycle ---------- */
async function create(pw) {
  const raw = rnd(32), rk = genRK();
  S = { raw, dek: await impDek(raw), blob: { v: 1, rev: 0, wm: await wrap(pw, raw), wr: await wrap(norm(rk), raw) }, data: { contacts: [], accounts: [], links: [] } };
  await save();
  alert('บันทึก Recovery Key นี้ไว้ที่ปลอดภัย (แสดงครั้งเดียว):\n\n' + rk);
  render();
}
async function unlock(pw) {
  const b = JSON.parse(localStorage.getItem(LS)); let raw;
  try { raw = await unwrap(pw, b.wm); } catch { try { raw = await unwrap(norm(pw), b.wr); } catch { throw Error('รหัสไม่ถูกต้อง'); } }
  const dek = await impDek(raw);
  S = { raw, dek, blob: b, data: JSON.parse(dec.decode(await open(dek, b.data))) };
  render();
}
async function save() {
  const b = S.blob; b.rev++;
  b.data = await seal(S.dek, enc.encode(JSON.stringify(S.data)));
  localStorage.setItem(LS, JSON.stringify(b));
  if (tok) push().catch(e => toast('ซิงค์ไม่สำเร็จ: ' + e.message));
}
function lock() { S = null; tok = null; clearTimeout(idleT); lockScreen(); }

/* ---------- Google Drive (drive.file) ---------- */
function auth() {
  return new Promise((res, rej) => {
    if (!window.google) return rej(Error('โหลด Google ไม่ได้'));
    google.accounts.oauth2.initTokenClient({
      client_id: CLIENT_ID, scope: 'https://www.googleapis.com/auth/drive.file',
      callback: r => r.access_token ? (tok = r.access_token, res()) : rej(Error(r.error || 'auth')),
    }).requestAccessToken({ prompt: '' });
  });
}
async function dr(u, o = {}) {
  const f = () => fetch(u, { ...o, headers: { ...o.headers, Authorization: 'Bearer ' + tok } });
  let r = await f(); if (r.status === 401) { await auth(); r = await f(); } return r;
}
async function find() {
  if (fileId) return fileId;
  const r = await dr('https://www.googleapis.com/drive/v3/files?fields=files(id)&q=' + encodeURIComponent("name='vault.enc' and trashed=false"));
  fileId = (await r.json()).files?.[0]?.id || null;
  if (fileId) localStorage.setItem('fid', fileId); return fileId;
}
async function pull() {
  const id = await find(); if (!id) return null;
  const r = await dr(`https://www.googleapis.com/drive/v3/files/${id}?alt=media`);
  if (!r.ok) { fileId = null; localStorage.removeItem('fid'); throw Error('อ่าน Drive ไม่ได้ ' + r.status); }
  return r.json();
}
async function push() {
  const id = await find();
  if (id) { const rb = await pull(); if (rb && rb.rev >= S.blob.rev) throw Error('เวอร์ชันชนกัน กดซิงค์'); }
  const body = JSON.stringify(S.blob); let r;
  if (id) r = await dr(`https://www.googleapis.com/upload/drive/v3/files/${id}?uploadType=media`, { method: 'PATCH', headers: { 'Content-Type': 'application/json' }, body });
  else {
    const bd = 'b' + b64(rnd(9)).replace(/\W/g, '');
    r = await dr('https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=id', { method: 'POST', headers: { 'Content-Type': 'multipart/related; boundary=' + bd },
      body: `--${bd}\r\nContent-Type: application/json\r\n\r\n{"name":"vault.enc"}\r\n--${bd}\r\nContent-Type: application/json\r\n\r\n${body}\r\n--${bd}--` });
    if (r.ok) { fileId = (await r.json()).id; localStorage.setItem('fid', fileId); }
  }
  if (!r.ok) throw Error('อัปโหลดไม่สำเร็จ ' + r.status);
}
async function sync() {
  try {
    if (!tok) await auth();
    const rb = await pull();
    if (rb && rb.rev > S.blob.rev) {
      if (!confirm(`บน Drive ใหม่กว่า (rev ${rb.rev}) ใช้ฉบับ Drive แทนเครื่องนี้?`)) return;
      S.data = JSON.parse(dec.decode(await open(S.dek, rb.data))); S.blob = rb;
      localStorage.setItem(LS, JSON.stringify(rb)); render(); toast('ดึงจาก Drive แล้ว');
    } else if (rb && rb.rev === S.blob.rev) toast('ตรงกับ Drive แล้ว');
    else { await push(); toast('อัปโหลดแล้ว'); }
  } catch (e) { toast(e.message); }
}

/* ---------- UI ---------- */
function toast(m) { $('#toast')?.remove(); const t = h('div', { id: 'toast', role: 'status', 'aria-live': 'polite', 'aria-atomic': 'true' }, m); document.body.append(t); setTimeout(() => t.remove(), 3000); }
function lockScreen() {
  const has = !!localStorage.getItem(LS), root = $('#root'); root.replaceChildren();
  const pw = h('input', { type: 'password', autocomplete: 'off', 'aria-label': has ? 'Master Password หรือ Recovery Key' : 'ตั้ง Master Password', placeholder: has ? 'Master Password หรือ Recovery Key' : 'ตั้ง Master Password (12 ตัวขึ้นไป)' });
  const pw2 = h('input', { type: 'password', autocomplete: 'off', 'aria-label': 'ยืนยัน Master Password', placeholder: 'ยืนยัน Master Password' });
  const msg = h('p', { class: 'msg' });
  const run = async () => {
    msg.textContent = 'กำลังประมวลผล…';
    try {
      if (has) await unlock(pw.value);
      else { if (pw.value.length < 12 || pw.value !== pw2.value) throw Error('สั้นกว่า 12 ตัว หรือไม่ตรงกัน'); await create(pw.value); }
      armIdle();
    } catch (e) { msg.textContent = e.message; }
  };
  pw.addEventListener('keydown', e => e.key === 'Enter' && has && run());
  const card = h('div', { class: 'card' }, h('h1', '🔐 Vault'), pw, has ? null : pw2, h('button', { class: 'go', onclick: run }, has ? 'ปลดล็อก' : 'สร้าง Vault'));
  if (!has) card.append(h('button', { onclick: async () => {
    try { await auth(); const rb = await pull(); if (!rb) throw Error('ไม่พบ vault.enc บน Drive'); localStorage.setItem(LS, JSON.stringify(rb)); lockScreen(); }
    catch (e) { msg.textContent = e.message; } } }, 'มี Vault บน Drive แล้ว? ดึงมา'));
  card.append(msg); root.append(card);
}
const label = id => { for (const k of ['accounts', 'contacts']) { const x = S.data[k].find(i => i.id === id); if (x) return (k === 'accounts' ? '🔑 ' : '👤 ') + x.name; } return '(ถูกลบ)'; };
const TYPES = {
  accounts: { t: 'บัญชี', f: [['name', 'แพลตฟอร์ม'], ['user', 'Username'], ['pass', 'Password', 'password'], ['cat', 'หมวดหมู่'], ['url', 'URL']] },
  contacts: { t: 'ผู้ติดต่อ', f: [['name', 'ชื่อ'], ['phone', 'เบอร์โทร'], ['email', 'อีเมล'], ['note', 'หมายเหตุ']] },
};
function edit(kind, item) {
  const isL = kind === 'links', v = item || {}, ins = {};
  const opts = [...S.data.accounts, ...S.data.contacts].map(i => h('option', { value: i.id }, label(i.id)));
  if (isL && opts.length < 2) return toast('ต้องมีบัญชี/ผู้ติดต่ออย่างน้อย 2 รายการ');
  const fs = isL ? [['from', 'จาก', 'sel'], ['to', 'ไปยัง', 'sel'], ['relation', 'ความสัมพันธ์ (เช่น เบอร์กู้คืนรหัสผ่าน)']] : TYPES[kind].f;
  const rows = fs.map(([k, l, t]) => {
    const el = t === 'sel' ? h('select', {}, opts.map(o => o.cloneNode(true))) : h('input', { type: t || 'text', autocomplete: 'off' });
    el.value = v[k] || ''; if (t === 'sel' && !v[k]) el.selectedIndex = 0; ins[k] = el; return h('label', l, el);
  });
  const d = h('dialog');
  const gen = kind === 'accounts' ? h('button', { type: 'button', onclick: () => { ins.pass.value = genPw(); ins.pass.type = 'text'; } }, '🎲 สุ่มรหัสผ่าน') : null;
  d.append(h('div', h('h2', (item ? 'แก้ไข ' : 'เพิ่ม ') + (isL ? 'ความเชื่อมโยง' : TYPES[kind].t)), ...rows, gen,
    h('div', { class: 'row' }, h('button', { onclick: () => d.close() }, 'ยกเลิก'),
      h('button', { class: 'go', onclick: async () => {
        const o = item || { id: crypto.randomUUID() };
        for (const k in ins) o[k] = ins[k].value;
        if (isL && o.from === o.to) return toast('เลือกคนละรายการ');
        if (!item) S.data[kind].push(o); d.close(); await save(); render();
      } }, 'บันทึก'))));
  document.body.append(d); d.addEventListener('close', () => d.remove()); d.showModal(); d.querySelector('input, select, button')?.focus();
}
async function del(kind, it) {
  let m = 'ลบรายการนี้?';
  if (kind !== 'links') {
    const dep = S.data.links.filter(l => l.from === it.id || l.to === it.id);
    if (dep.length) m = '⚠️ รายการนี้ยังถูกเชื่อมอยู่กับ:\n' + dep.map(l => `• ${label(l.from)} → ${label(l.to)} (${l.relation})`).join('\n') + '\n\nลบต่อ? (ความเชื่อมโยงจะถูกลบด้วย)';
  }
  if (!confirm(m)) return;
  S.data[kind] = S.data[kind].filter(i => i !== it);
  if (kind !== 'links') S.data.links = S.data.links.filter(l => l.from !== it.id && l.to !== it.id);
  await save(); render();
}
function graph() {
  const ns = [...S.data.accounts.map(a => ({ id: a.id, n: a.name, c: '#4f8cff' })), ...S.data.contacts.map(a => ({ id: a.id, n: a.name, c: '#34c38f' }))];
  const W = 360, pos = {}, NS = 'http://www.w3.org/2000/svg';
  ns.forEach((n, i) => { const a = 2 * Math.PI * i / ns.length; pos[n.id] = [W / 2 + 135 * Math.cos(a), W / 2 + 135 * Math.sin(a)]; });
  const s = (t, a, txt) => { const e = document.createElementNS(NS, t); for (const k in a) e.setAttribute(k, a[k]); if (txt) e.textContent = txt; return e; };
  const svg = s('svg', { viewBox: `0 0 ${W} ${W}`, width: '100%' });
  S.data.links.forEach(l => {
    const p = pos[l.from], q = pos[l.to]; if (!p || !q) return;
    svg.append(s('line', { x1: p[0], y1: p[1], x2: q[0], y2: q[1], stroke: '#999' }),
      s('text', { x: (p[0] + q[0]) / 2, y: (p[1] + q[1]) / 2, 'font-size': 8, fill: 'currentColor', 'text-anchor': 'middle' }, l.relation));
  });
  ns.forEach(n => { const [x, y] = pos[n.id]; svg.append(s('circle', { cx: x, cy: y, r: 7, fill: n.c }), s('text', { x, y: y - 11, 'font-size': 10, fill: 'currentColor', 'text-anchor': 'middle' }, n.n)); });
  return ns.length ? svg : h('p', 'ยังไม่มีข้อมูล');
}
function render() {
  const root = $('#root'); root.replaceChildren();
  root.append(h('div', { class: 'bar' }, [['accounts', '🔑 บัญชี'], ['contacts', '👤 รายชื่อ'], ['links', '🔗 เชื่อม'], ['graph', '🕸 ผัง']]
    .map(([k, l]) => h('button', { class: k === T ? 'on' : '', onclick: () => { T = k; render(); } }, l))));
  if (T === 'graph') root.append(graph());
  else {
    root.append(h('input', { placeholder: 'ค้นหา…', value: Q, oninput: e => { Q = e.target.value; render(); $('#root input').focus(); } }));
    const q = Q.toLowerCase();
    S.data[T].filter(i => Object.entries(i).filter(([k]) => k !== 'pass').join(' ').toLowerCase().includes(q)).forEach(i => {
      const isL = T === 'links';
      root.append(h('div', { class: 'item' },
        h('div', isL ? `${label(i.from)} → ${label(i.to)}` : i.name, h('small', isL ? i.relation : (i.user || i.phone || i.email || ''))),
        T === 'accounts' ? h('button', { onclick: async () => {
          await navigator.clipboard.writeText(i.pass); clearTimeout(clipT);
          clipT = setTimeout(() => navigator.clipboard.writeText('').catch(() => {}), 30000); toast('คัดลอกแล้ว ล้างใน 30 วินาที');
        } }, '📋') : null,
        h('button', { onclick: () => edit(T, i) }, '✏️'), h('button', { onclick: () => del(T, i) }, '🗑')));
    });
    root.append(h('button', { class: 'go', onclick: () => edit(T) }, '+ เพิ่ม'));
  }
  const fi = h('input', { type: 'file', style: 'display:none', onchange: async e => {
    try { const j = JSON.parse(await e.target.files[0].text()); if (!j.wm || !j.wr || !j.data) throw 0;
      if (!confirm('แทนที่ Vault ในเครื่องด้วยไฟล์นี้? ต้องปลดล็อกใหม่')) return;
      localStorage.setItem(LS, JSON.stringify(j)); lock(); } catch { toast('ไฟล์ไม่ถูกต้อง'); } } });
  root.append(h('div', { class: 'foot' },
    h('button', { onclick: sync }, '☁️ ซิงค์ Drive'),
    h('button', { onclick: () => { const a = h('a', { href: URL.createObjectURL(new Blob([JSON.stringify(S.blob)])), download: 'vault.enc' }); a.click(); } }, '⬇️ Export'),
    h('button', { onclick: () => fi.click() }, '⬆️ Import'), fi,
    h('button', { onclick: async () => { const p = prompt('Master Password ใหม่ (12+ ตัว)'); if (!p || p.length < 12) return; S.blob.wm = await wrap(p, S.raw); await save(); toast('เปลี่ยนแล้ว'); } }, '🔑 เปลี่ยนรหัส'),
    h('button', { onclick: async () => { if (!confirm('สร้าง Recovery Key ใหม่ (ของเก่าใช้ไม่ได้)?')) return; const rk = genRK(); S.blob.wr = await wrap(norm(rk), S.raw); await save(); alert('Recovery Key ใหม่:\n\n' + rk); } }, '🛟 Recovery ใหม่'),
    h('button', { onclick: lock }, '🔒 ล็อก')));
}

/* ---------- Auto-lock ---------- */
function armIdle(ms = IDLE_MS) { clearTimeout(idleT); if (S) idleT = setTimeout(lock, ms); }
['click', 'keydown', 'touchstart'].forEach(e => addEventListener(e, () => armIdle(), { passive: true }));
document.addEventListener('visibilitychange', () => document.hidden ? armIdle(HIDDEN_MS) : armIdle());
lockScreen();
