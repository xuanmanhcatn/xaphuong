'use strict';
(function () {
/* ===== Tiện ích ===== */
const $ = s => document.querySelector(s);
const esc = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const ico = (n, c) => `<svg class="i ${c || ''}" aria-hidden="true"><use href="#${n}"/></svg>`;
const fold = s => String(s || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/đ/g, 'd').replace(/Đ/g, 'D').toLowerCase();
const list = s => String(s || '').trim() ? String(s).split(',').map(x => x.trim()) : [];
const tel = p => String(p || '').replace(/[^\d+]/g, '');
const nf = n => Number(n).toLocaleString('vi-VN');
const fmtTel = p => { const d = tel(p); return /^0\d{9}$/.test(d) ? d.slice(0, 4) + ' ' + d.slice(4, 7) + ' ' + d.slice(7) : p; };
const standalone = navigator.standalone === true || matchMedia('(display-mode: standalone)').matches;
const isIOS = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
const inApp = /Zalo|FBAN|FBAV|Instagram|Line\//i.test(navigator.userAgent);

function fmtPop(s) { const d = String(s || '').replace(/\D/g, ''); return d ? nf(d) : ''; }
function fmtArea(s) {
  const m = String(s || '').match(/[\d.,]+/); if (!m) return s || '';
  let t = m[0]; t = t.includes(',') ? t.replace(/\./g, '').replace(',', '.') : t;
  const n = Number(t); return isFinite(n) ? n.toLocaleString('vi-VN', { maximumFractionDigits: 2 }) + ' km²' : s;
}

/* ===== Lưu trữ trong máy (IndexedDB) ===== */
let dbp;
const db = () => dbp || (dbp = new Promise((ok, no) => {
  const r = indexedDB.open('danhba', 1);
  r.onupgradeneeded = () => r.result.createObjectStore('kv');
  r.onsuccess = () => ok(r.result); r.onerror = () => no(r.error);
}));
const kv = (mode, fn) => db().then(d => new Promise((ok, no) => {
  const t = d.transaction('kv', mode), q = fn(t.objectStore('kv'));
  t.oncomplete = () => ok(q && q.result); t.onerror = t.onabort = () => no(t.error);
}));
const get = k => kv('readonly', s => s.get(k));
const put = o => kv('readwrite', s => { Object.keys(o).forEach(k => s.put(o[k], k)); });

/* ===== File dữ liệu =====
   Danh bạ khoá bằng AES-256-GCM. Chìa mở được khoá riêng cho từng tài khoản (PBKDF2-SHA256).
   Máy lưu nguyên file đã mã hoá; đăng xuất là bỏ chìa, dữ liệu khoá lại. */
const b64d = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const aes = (key, o) => crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64d(o.iv) }, key, b64d(o.ct)).then(b => JSON.parse(new TextDecoder().decode(b)));
const validPack = p => !!p && p.app === 'danh-ba-cqcx' && p.v === 2 && Array.isArray(p.users) && p.iv && p.ct && p.iter > 0 && p.iter <= 5e6;
const account = (pk, u) => pk.users.find(x => x.u === u);
async function deriveKek(a, pw, iter) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pw.trim().normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: b64d(a.salt), iterations: iter }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
}
async function openWith(pk, a, kek) {
  const info = await aes(kek, a); // sai mật khẩu thì dừng ở đây
  const dk = await crypto.subtle.importKey('raw', b64d(info.k), 'AES-GCM', false, ['decrypt']);
  return { dk, data: checkData(await aes(dk, pk)), user: { u: a.u, name: info.name || a.u, kek, salt: a.salt, iter: pk.iter } };
}
function checkData(d) { if (!d || !Array.isArray(d.localities) || !d.localities.length) throw new Error('data'); return d; }
async function login(pk, u, pw) {
  const a = account(pk, u.trim()); if (!a) throw new Error('auth');
  const kek = await deriveKek(a, pw, pk.iter);
  try { return await openWith(pk, a, kek); } catch (e) { throw new Error(e.message === 'data' ? 'data' : 'auth'); }
}

/* ===== Mô hình dữ liệu ===== */
const S = { recs: [], people: [], pack: null, user: null, rev: '', block: '', fs: 0, def: null, defOpen: true };
const BLOCKS = [
  { id: 'congan', name: 'Công an', short: 'Công an', icon: 'shield-star', p1: 'police-car', head: ['truong_cong_an', 'Trưởng Công an'], dep: ['pho_cong_an', 'Phó Trưởng Công an'] },
  { id: 'dang', name: 'Đảng uỷ', short: 'Đảng uỷ', icon: 'flag-banner', head: ['bi_thu', 'Bí thư Đảng uỷ'], dep: ['pho_bi_thu', 'Phó Bí thư Đảng uỷ'] },
  { id: 'hdnd', name: 'Hội đồng nhân dân', short: 'HĐND', icon: 'gavel', head: ['chu_tich_hdnd', 'Chủ tịch HĐND'], dep: ['pho_chu_tich_hdnd', 'Phó Chủ tịch HĐND'] },
  { id: 'ubnd', name: 'Uỷ ban nhân dân', short: 'UBND', icon: 'bank', head: ['chu_tich', 'Chủ tịch UBND'], dep: ['pho_chu_tich', 'Phó Chủ tịch UBND'] },
  // head2: người đứng đầu thứ hai; more: các danh sách chức vụ tiếp theo
  { id: 'quandoi', name: 'Quân đội', short: 'Quân đội', icon: 'medal-military', head: ['chi_huy_truong', 'Chỉ huy trưởng'], head2: ['chinh_tri_vien', 'Chính trị viên'], dep: ['pho_chi_huy_truong', 'Phó Chỉ huy trưởng'], more: [['chinh_tri_vien_pho', 'Chính trị viên phó'], ['tro_ly_quan_su', 'Trợ lý, nhân viên']] }
];
const AV = { congan: 'shield-check', dang: 'user-circle-check', hdnd: 'user-sound', ubnd: 'user-gear', quandoi: 'shield-chevron' };
const RANK = /^((?:Thiếu|Trung|Thượng|Đại)\s+(?:tá|uý|úy|tướng))\s+(.+)$/i;
const title = r => /^(xã|phường|thị trấn)\s/i.test(r.name) ? r.name : (r.type || 'Xã') + ' ' + r.name;
const unitIcon = r => r.type === 'Phường' ? 'buildings' : 'house-line';

function pairs(r, f, g) { const a = list(r[f]), b = list(r[g]); return a.map((n, i) => ({ name: n, v: b[i] || '' })).filter(x => x.name); }
function person(raw, phone, role, block, r) {
  const m = raw.match(RANK);
  return { name: m ? m[2] : raw, rank: m ? m[1] : '', phone, role, block, uid: r.id, unit: title(r) };
}
function members(r, b) {
  const one = h => { const n = String(r[h[0]] || '').trim(); return n ? [person(n, String(r['sdt_' + h[0]] || '').trim(), h[1], b.id, r)] : []; };
  const many = d => pairs(r, d[0], 'sdt_' + d[0]).map(x => person(x.name, x.v, d[1], b.id, r));
  return { chiefs: [b.head].concat(b.head2 ? [b.head2] : []).flatMap(one), deps: [b.dep].concat(b.more || []).flatMap(many) };
}
const hamlets = r => { const t = list(r.so_ho_thuong_tru), m = list(r.so_ho_tam_tru), n = list(r.so_ho_dan); return list(r.khu_pho_ap).map((name, i) => ({ name, tt: t[i] || '', tam: m[i] || '', nk: n[i] || '' })).filter(x => x.name); };

function index() {
  const vi = (a, b) => a.localeCompare(b, 'vi');
  S.recs.sort((a, b) => vi(a.name, b.name));
  S.people = [];
  // Một người giữ nhiều chức vụ trong cùng đơn vị thì gộp thành một dòng.
  S.recs.forEach(r => {
    const seen = {};
    BLOCKS.forEach(b => {
      const m = members(r, b);
      m.chiefs.concat(m.deps).forEach(p => {
        const k = fold(p.name.replace(/^(Ông|Bà)\s+/i, '')) + '|' + tel(p.phone);
        if (seen[k]) { seen[k].roles.push(p.role); seen[k].blocks.push(b.id); if (!seen[k].rank) seen[k].rank = p.rank; }
        else { p.roles = [p.role]; p.blocks = [b.id]; seen[k] = p; S.people.push(p); }
      });
    });
  });
  S.people.forEach((p, i) => { p.i = i; p.key = fold([p.rank, p.name, p.roles.join(' ')].join(' ')); p.num = tel(p.phone); });
}
// Đơn vị mặc định luôn đứng đầu danh sách
const defRec = () => S.def == null ? null : rec(S.def);
const ordered = () => { const d = defRec(); return d ? [d].concat(S.recs.filter(r => r !== d)) : S.recs; };
const rec = id => S.recs.find(r => String(r.id) === String(id));

/* ===== Thành phần giao diện ===== */
function hl(text, q) {
  if (!q) return esc(text);
  const src = String(text).normalize('NFC'), f = Array.from(src, c => fold(c) || c).join('');
  const i = f.length === src.length ? f.indexOf(q) : -1;
  return i < 0 ? esc(src) : esc(src.slice(0, i)) + '<mark>' + esc(src.slice(i, i + q.length)) + '</mark>' + esc(src.slice(i + q.length));
}
function personRow(p, o) {
  o = o || {};
  const roles = (o.roles || p.roles || [p.role]).join(', ') + (p.rank ? ' (' + p.rank + ')' : '');
  const block = o.block || (p.blocks ? (p.blocks.includes(S.block) ? S.block : p.blocks[0]) : p.block);
  const ref = `data-n="${esc(p.name)}" data-p="${esc(p.phone)}" data-r="${esc(roles)}" data-u="${esc(p.uid)}"`;
  return `<div class="row person c-${block} ${o.chief ? 'chief' : ''}">
    <button class="open" data-act="person" ${ref}><span class="tile av">${ico(AV[block])}</span>
    <span class="bd"><b>${hl(p.name, o.q)}</b><span class="s">${esc(roles)}${o.unit ? '<br>' + esc(p.unit) : ''}</span>
    ${tel(p.phone) ? `<span class="num">${esc(fmtTel(p.phone))}</span>` : '<span class="num no">Chưa có số điện thoại</span>'}</span></button>
    ${tel(p.phone) ? `<a class="call" href="tel:${esc(tel(p.phone))}" aria-label="Gọi ${esc(p.name)}">${ico('phone-call')}</a>` : ''}</div>`;
}
function unitRow(r, q) {
  const n = hamlets(r).length;
  return `<a class="row unit" href="#/don-vi/${encodeURIComponent(r.id)}"><span class="tile">${ico(unitIcon(r))}</span>
    <span class="bd"><b>${hl(title(r), q)}</b>${r.address ? `<span class="s">${esc(r.address)}</span>` : ''}
    <span class="facts">${r.population ? `<span>${ico('users-four')}${esc(fmtPop(r.population) || r.population)}</span>` : ''}${r.area ? `<span>${ico('ruler')}${esc(fmtArea(r.area))}</span>` : ''}${n ? `<span>${ico('house-simple')}${n} ấp/KP</span>` : ''}</span></span>
    ${ico('caret-right', 'car')}</a>`;
}
const empty = (i, t, d) => `<div class="empty">${ico(i)}<b>${t}</b>${d}</div>`;

/* ===== Màn hình: Đơn vị + tìm kiếm ===== */
function renderUnits() {
  const raw = $('#q').value.trim(), q = fold(raw), el = $('#units-body');
  $('[data-act=clear-q]').hidden = !raw;
  if (!q) {
    const nx = S.recs.filter(r => r.type !== 'Phường').length, np = S.recs.length - nx;
    const d = defRec(), rest = ordered().slice(d ? 1 : 0);
    el.innerHTML = (d ? `<div class="gh"><span>Đơn vị mặc định</span></div><div class="group first">${unitRow(d)}</div>` : '') +
      (rest.length ? `<div class="gh"><span>${d ? 'Đơn vị khác' : S.recs.length + ' đơn vị'}</span><small>${nx} xã, ${np} phường</small></div><div class="group">${rest.map(r => unitRow(r)).join('')}</div>` : d ? ''
      : empty('buildings', 'Chưa có đơn vị nào', '')) + `<p class="note mid">Dữ liệu xuất lúc ${esc(when(S.rev))}</p>`;
    return;
  }
  const d = q.replace(/[\s.]/g, ''), isNum = /^\+?\d{3,}$/.test(d);
  const us = S.recs.filter(r => fold(title(r) + ' ' + r.address).includes(q));
  const ps = S.people.filter(p => isNum ? p.num.includes(d) : p.key.includes(q));
  const hs = [], ts = [];
  S.recs.forEach(r => {
    hamlets(r).forEach(h => { if (fold(h.name).includes(q)) hs.push([h, r]); });
    pairs(r, 'to_cong_an', 'quan_so_to_cong_an').forEach(t => { if (fold(t.name).includes(q)) ts.push([t, r]); });
  });
  const small = (arr, icon, c, f) => arr.map(x => `<a class="row c-${c}" href="#/don-vi/${encodeURIComponent(x[1].id)}/${c}"><span class="tile">${ico(icon)}</span><span class="bd"><b>${hl(x[0].name, q)}</b><span class="s">${esc(title(x[1]))}${f(x[0])}</span></span>${ico('caret-right', 'car')}</a>`).join('');
  const sec = (t, n, h) => n ? `<div class="gh"><span>${t}</span><small>${n} kết quả</small></div><div class="group">${h}</div>` : '';
  el.innerHTML = sec('Cán bộ', ps.length, ps.map(p => personRow(p, { unit: 1, q: isNum ? '' : q })).join('')) +
    sec('Đơn vị', us.length, us.map(r => unitRow(r, q)).join('')) +
    sec('Khu phố, ấp', hs.length, small(hs, 'house-simple', 'ap', h => h.nk ? ', ' + nf(h.nk) + ' nhân khẩu' : '')) +
    sec('Tổ công tác', ts.length, small(ts, 'users-four', 'congan', t => t.v ? ', ' + esc(t.v) + ' đồng chí' : '')) ||
    empty('binoculars', 'Không tìm thấy “' + esc(raw) + '”', 'Thử gõ ít chữ hơn. Không cần gõ dấu.');
  el.scrollTop = 0;
}

/* ===== Màn hình: Cán bộ ===== */
function renderPeople() {
  $('#people-chips').innerHTML = [{ id: '', short: 'Tất cả', icon: 'users-three' }].concat(BLOCKS).map(b =>
    `<button class="chip ${S.block === b.id ? 'on' : ''}" data-act="block" data-b="${b.id}" aria-pressed="${S.block === b.id}">${ico(b.icon)}${b.short}</button>`).join('');
  $('#people-body').innerHTML = ordered().map(r => {
    const ps = S.people.filter(p => p.uid === r.id && (!S.block || p.blocks.includes(S.block)));
    return ps.length ? `<div class="gh"><span>${esc(title(r))}</span><small>${ps.length} người</small></div><div class="group">${ps.map(p => personRow(p)).join('')}</div>` : '';
  }).join('') || empty('users-three', 'Chưa có cán bộ nào', '');
}

/* ===== Màn hình: Chi tiết đơn vị ===== */
let curId = null;
function renderDetail(r) {
  const hs = hamlets(r), sum = k => hs.reduce((a, h) => a + (Number(h[k]) || 0), 0), cell = v => v === '' ? '–' : esc(isFinite(v) ? nf(v) : v);
  const teams = pairs(r, 'to_cong_an', 'quan_so_to_cong_an'), url = mapUrl(r);
  const blocks = BLOCKS.map(b => {
    const m = members(r, b);
    const body = m.chiefs.map(p => personRow(p, { chief: 1, block: b.id })).join('') + m.deps.map(p => personRow(p, { block: b.id })).join('');
    return `<section class="sec c-${b.id}" id="s-${b.id}"><div class="sh">${ico(b.icon)}<h2>${b.name}</h2></div>
      <div class="group">${body || '<p class="none">Đang cập nhật</p>'}</div>
      ${b.id === 'congan' && teams.length ? `<h3 class="sub">Tổ công tác</h3><div class="group">${teams.map(t => `<div class="row team"><span class="tile">${ico('users-four')}</span><span class="bd"><b>${esc(t.name)}</b></span><em><b>${esc(t.v || '0')}</b> đồng chí</em></div>`).join('')}</div>` : ''}</section>`;
  }).join('');
  const jumps = BLOCKS.map(b => [b.id, b.icon, b.short]).concat([['ap', 'house-simple', 'Ấp, KP'], ['map', 'map-trifold', 'Bản đồ']]);
  $('#v-detail').innerHTML = `<header class="top"><div class="top-in">
      <div class="bar"><button class="ib" data-act="back">${ico('caret-left')}Quay lại</button>
      <button class="ib pin ${String(S.def) === String(r.id) ? 'on' : ''}" data-act="pin" data-id="${esc(r.id)}" aria-pressed="${String(S.def) === String(r.id)}">${ico('push-pin')}<span>${String(S.def) === String(r.id) ? 'Mặc định' : 'Đặt mặc định'}</span></button></div>
      <h1>${esc(title(r))}</h1>${r.address ? `<p class="addr">${ico('map-pin')}<span>${esc(r.address)}</span></p>` : ''}</div></header>
    <nav class="jump" aria-label="Các mục">${jumps.map(j => `<button class="c-${j[0]}" data-act="jump" data-s="${j[0]}">${ico(j[1])}${j[2]}</button>`).join('')}</nav>
    <div class="scroll" id="detail-body">
      <div class="stats"><div>${ico('ruler')}<b>${esc(fmtArea(r.area) || '–')}</b><span>Diện tích</span></div>
      <div>${ico('users-four')}<b>${esc(fmtPop(r.population) || r.population || '–')}</b><span>Dân số (người)</span></div>
      <div>${ico('house-simple')}<b>${hs.length || '–'}</b><span>Khu phố, ấp</span></div></div>
      ${blocks}
      <section class="sec c-ap" id="s-ap"><div class="sh">${ico('house-simple')}<h2>Khu phố, ấp</h2><small>${hs.length ? hs.length + ' địa bàn' : ''}</small></div>
      <div class="group">${hs.length ? `<table><thead><tr><th>Tên</th><th>Thường trú</th><th>Tạm trú</th><th>Tổng NK</th></tr></thead>
        <tbody>${hs.map(h => `<tr><td>${esc(h.name)}</td><td class="t1">${cell(h.tt)}</td><td class="t2">${cell(h.tam)}</td><td class="t3">${cell(h.nk)}</td></tr>`).join('')}</tbody>
        <tfoot><tr><td>Cộng</td><td>${nf(sum('tt'))}</td><td>${nf(sum('tam'))}</td><td>${nf(sum('nk'))}</td></tr></tfoot></table>` : '<p class="none">Đang cập nhật</p>'}</div></section>
      <section class="sec c-map" id="s-map"><div class="sh">${ico('map-trifold')}<h2>Bản đồ địa giới hành chính</h2></div>
      ${url ? `<button class="map" id="map" data-act="map" data-url="${esc(url)}" aria-label="Phóng to bản đồ"><img src="img/ban-do-mac-dinh.svg" alt=""><img class="real" alt="Bản đồ ${esc(title(r))}"></button><div class="cap" id="cap"></div>`
        : '<div class="group"><p class="none">Đơn vị này chưa có ảnh bản đồ</p></div>'}</section>
    </div>`;
  curId = r.id;
  if (url) loadMap();
  const body = $('#detail-body'); body.addEventListener('scroll', spy, { passive: true }); spy();
}
function spy() {
  const b = $('#detail-body'); if (!b) return;
  const secs = Array.from(b.querySelectorAll('.sec')); let on = secs[0];
  secs.forEach(s => { if (s.offsetTop - 60 <= b.scrollTop) on = s; });
  if (b.scrollTop > 40 && b.scrollTop + b.clientHeight >= b.scrollHeight - 4) on = secs[secs.length - 1];
  document.querySelectorAll('.jump button').forEach(x => {
    const is = 's-' + x.dataset.s === on.id;
    if (is && !x.classList.contains('on')) { const j = x.parentNode; j.scrollLeft = x.offsetLeft - (j.clientWidth - x.clientWidth) / 2; }
    x.classList.toggle('on', is);
  });
}
function jump(id, smooth) {
  const b = $('#detail-body'), s = $('#s-' + id); if (!s) return;
  b.scrollTo({ top: Math.max(0, s.offsetTop - 2), behavior: smooth && !matchMedia('(prefers-reduced-motion:reduce)').matches ? 'smooth' : 'auto' });
}

/* Bản đồ: có mạng thì tải ảnh theo URL, không có mạng thì giữ ảnh mặc định. */
function mapUrl(r) { const u = String(r.map_image || '').trim(); return /^https:\/\//i.test(u) ? u : ''; }
let mapSeq = 0;
function loadMap() {
  const box = $('#map'), cap = $('#cap'); if (!box || box.classList.contains('ok')) return;
  const seq = ++mapSeq, img = box.querySelector('.real');
  const off = msg => { if (seq !== mapSeq) return; mapSeq++; img.onload = img.onerror = null; img.removeAttribute('src'); cap.innerHTML = `${ico('wifi-slash')}<span>${msg}</span><button data-act="retry-map">Thử lại</button>`; };
  if (!navigator.onLine) return off('Chưa có mạng, đang hiện ảnh mặc định.');
  cap.innerHTML = `${ico('circle-notch', 'spin')}<span>Đang tải bản đồ…</span>`;
  const t = setTimeout(() => off('Tải bản đồ quá lâu, đang hiện ảnh mặc định.'), 45000);
  img.onload = () => { clearTimeout(t); if (seq !== mapSeq) return; box.classList.add('ok'); cap.innerHTML = `${ico('magnifying-glass-plus')}<span>Chạm vào ảnh để phóng to.</span>`; };
  img.onerror = () => { clearTimeout(t); off(navigator.onLine ? 'Không tải được bản đồ, đang hiện ảnh mặc định.' : 'Chưa có mạng, đang hiện ảnh mặc định.'); };
  img.referrerPolicy = 'no-referrer'; img.decoding = 'async'; img.src = box.dataset.url;
}

/* Trình xem ảnh: chụm hai ngón, kéo, chạm đúp */
function openViewer(src, alt) {
  const v = $('#viewer');
  v.innerHTML = `<button class="x" data-act="close-viewer" aria-label="Đóng">${ico('x')}</button><img alt="${esc(alt)}" draggable="false"><p>Chụm hai ngón để phóng to, chạm đúp để đặt lại</p>`;
  const img = v.querySelector('img'), pts = new Map(); img.src = src; v.hidden = false;
  let k = 1, x = 0, y = 0, last = 0, moved = 0, base = null;
  const draw = () => {
    const w = v.clientWidth, h = v.clientHeight;
    x = Math.min(0, Math.max(w - w * k, x)); y = Math.min(0, Math.max(h - h * k, y));
    img.style.transform = `translate(${x}px,${y}px) scale(${k})`;
  };
  const zoom = (cx, cy, nk) => { nk = Math.min(8, Math.max(1, nk)); x = cx - (cx - x) * nk / k; y = cy - (cy - y) * nk / k; k = nk; draw(); };
  const mid = () => { const p = Array.from(pts.values()); return { x: (p[0].x + p[1].x) / 2, y: (p[0].y + p[1].y) / 2, d: Math.hypot(p[0].x - p[1].x, p[0].y - p[1].y) || 1 }; };
  v.onpointerdown = e => { if (e.target.closest('.x')) return; pts.set(e.pointerId, { x: e.clientX, y: e.clientY }); if (pts.size === 1) moved = 0; if (pts.size === 2) { base = mid(); moved = 99; } };
  v.onpointermove = e => {
    const p = pts.get(e.pointerId); if (!p) return;
    const dx = e.clientX - p.x, dy = e.clientY - p.y; p.x = e.clientX; p.y = e.clientY; moved += Math.abs(dx) + Math.abs(dy);
    if (pts.size === 1) { x += dx; y += dy; draw(); }
    else if (pts.size === 2) { const m = mid(); x += m.x - base.x; y += m.y - base.y; zoom(m.x, m.y, k * m.d / base.d); base = m; }
  };
  v.onpointerup = v.onpointercancel = e => {
    if (!pts.delete(e.pointerId)) return;
    if (pts.size === 2) base = mid();
    if (e.type === 'pointerup' && !pts.size && moved < 10) { const n = Date.now(); if (n - last < 320) { zoom(e.clientX, e.clientY, k > 1.05 ? 1 : 3); last = 0; } else last = n; }
  };
  v.onwheel = e => { e.preventDefault(); zoom(e.clientX, e.clientY, k * (e.deltaY < 0 ? 1.2 : 1 / 1.2)); };
}

/* ===== Bảng thao tác, hỏi xác nhận, thông báo ===== */
function sheet(html) { const w = $('#sheet'); w.innerHTML = `<div class="sheet" role="dialog" aria-modal="true">${html}</div>`; w.hidden = false; }
let onClose = null;
function closeSheet(v) { $('#sheet').hidden = true; const f = onClose; onClose = null; if (f) f(v === true); }
function ask(title, text, yes, danger) {
  return new Promise(ok => {
    if (onClose) closeSheet();
    sheet(`<h2>${esc(title)}</h2><p>${esc(text)}</p><button class="btn ${danger ? 'del' : 'pri'}" data-act="yes">${esc(yes)}</button><button class="btn" data-act="close-sheet">Huỷ</button>`);
    onClose = ok;
  });
}
function personSheet(d) {
  const p = tel(d.p), r = rec(d.u), here = !$('#v-detail').hidden;
  sheet(`<h2>${esc(d.n)}</h2><p>${esc(d.r)}</p><p>${r ? esc(title(r)) : ''}</p>
    ${p ? `<p class="big">${esc(fmtTel(d.p))}</p><div class="acts"><a class="go" href="tel:${esc(p)}" data-act="close-sheet">${ico('phone-call')}Gọi</a><a href="sms:${esc(p)}" data-act="close-sheet">${ico('chat-circle-text')}Nhắn tin</a><button data-act="copy" data-t="${esc(p)}">${ico('copy')}Sao chép số</button></div>` : '<p>Chưa có số điện thoại</p>'}
    ${here || !r ? '' : `<a class="btn" href="#/don-vi/${encodeURIComponent(r.id)}" data-act="close-sheet">${ico(unitIcon(r))}Xem ${esc(title(r))}</a>`}
    <button class="btn" data-act="close-sheet">Đóng</button>`);
}
let tt;
function toast(m, ms) { const t = $('#toast'); t.textContent = m; t.classList.add('on'); clearTimeout(tt); tt = setTimeout(() => t.classList.remove('on'), ms || 2800); }
async function copy(t) {
  try { await navigator.clipboard.writeText(t); }
  catch (e) { const a = document.createElement('textarea'); a.value = t; a.style.cssText = 'position:fixed;top:0;opacity:0'; document.body.appendChild(a); a.select(); document.execCommand('copy'); a.remove(); }
  toast('Đã sao chép');
}

/* ===== Cài đặt ===== */
let offReady = false;
function when(v) { const d = new Date(v); return isNaN(d) ? String(v) : d.toLocaleString('vi-VN', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' }); }
function renderSettings() {
  const row = (act, icon, c, t, s) => `<button class="row c-${c}" data-act="${act}"><span class="tile">${ico(icon)}</span><span class="bd"><b>${t}</b><span class="s">${s}</span></span>${ico('caret-right', 'car')}</button>`;
  const d = defRec();
  $('#settings-body').innerHTML = `
    <div class="group"><div class="row c-congan"><span class="tile av">${ico('user-circle-check')}</span><span class="bd"><b>${esc(S.user.name)}</b><span class="s">Tài khoản ${esc(S.user.u)}</span></span></div>
      ${row('logout', 'sign-out', 'dang', 'Đăng xuất', 'Khoá danh bạ, đăng nhập lại mới xem được')}</div>
    <div class="gh"><span>Dữ liệu</span></div><div class="group">
      ${row('import', 'file-arrow-down', 'hdnd', 'Nhập file dữ liệu mới', 'Thay thế toàn bộ dữ liệu trong máy')}
      <div class="row c-ap"><span class="tile">${ico('database')}</span><span class="bd"><b>${S.recs.length} đơn vị, ${S.people.length} cán bộ</b><span class="s">Xuất lúc ${esc(when(S.rev))}</span></span></div>
      <div class="row c-ubnd"><span class="tile">${ico(offReady ? 'check-circle' : 'cloud-arrow-down')}</span><span class="bd"><b>${offReady ? 'Sẵn sàng dùng không cần mạng' : 'Chưa lưu xong ứng dụng'}</b><span class="s">${offReady ? 'Chỉ ảnh bản đồ cần có mạng' : 'Giữ ứng dụng mở khi có mạng thêm một lát'}</span></span></div></div>
    <p class="note">Dữ liệu chỉ nằm trong máy này, không có trên internet. Quản trị viên gửi file du-lieu-cqcx.json mỗi khi danh bạ thay đổi.</p>
    <div class="gh"><span>Khi mở ứng dụng</span></div><div class="group">
      ${row('pick', 'push-pin', 'dang', 'Đơn vị mặc định', d ? esc(title(d)) : 'Chưa chọn')}
      ${d ? `<button class="row c-map" role="switch" aria-checked="${S.defOpen}" data-act="def-open"><span class="tile">${ico('app-window')}</span><span class="bd"><b>Mở thẳng trang đơn vị này</b><span class="s">Tắt thì mở danh sách, đơn vị này đứng đầu</span></span><span class="sw"></span></button>` : ''}</div>
    <div class="gh"><span>Cỡ chữ</span></div><div class="group" style="padding-top:14px"><div class="seg">${['Vừa', 'Lớn', 'Rất lớn'].map((t, i) => `<button class="${S.fs === i ? 'on' : ''}" data-act="fs" data-i="${i}" aria-pressed="${S.fs === i}">${t}</button>`).join('')}</div></div>
    <div class="gh"><span>Khác</span></div><div class="group">
      ${standalone ? '' : row('install', 'device-mobile', 'congan', 'Cài lên Màn hình chính', 'Hướng dẫn từng bước')}
      ${row('wipe', 'trash', 'dang', 'Xoá dữ liệu khỏi máy', 'Dùng khi đổi máy hoặc bàn giao máy')}</div>`;
}
function applyFs() { document.documentElement.dataset.fs = S.fs; }
function refresh() { renderUnits(); renderPeople(); renderSettings(); }

function pickSheet() {
  const opt = (id, icon, t) => { const on = String(S.def == null ? '' : S.def) === String(id); return `<button class="row" role="radio" aria-checked="${on}" data-act="set-def" data-id="${esc(id)}"><span class="tile">${ico(icon)}</span><span class="bd"><b>${esc(t)}</b></span>${on ? ico('check-circle', 'tick') : ''}</button>`; };
  sheet(`<h2>Chọn đơn vị mặc định</h2><p>Hiển thị đầu tiên khi mở ứng dụng.</p><div class="pick" role="radiogroup">${opt('', 'list-bullets', 'Không chọn, mở danh sách')}${S.recs.map(r => opt(r.id, unitIcon(r), title(r))).join('')}</div><button class="btn" data-act="close-sheet">Đóng</button>`);
  const c = $('#sheet [aria-checked=true]'), p = $('#sheet .pick'); if (c) p.scrollTop = c.offsetTop - p.clientHeight / 2;
}
function setDef(id) {
  const r = id === '' || id == null ? null : rec(id); S.def = r ? r.id : null;
  put({ def: S.def }); refresh();
  if (!$('#v-detail').hidden) toast(r ? 'Đã đặt làm đơn vị mặc định' : 'Đã bỏ đơn vị mặc định');
}

/* ===== Nhập file: file mới thay thế toàn bộ dữ liệu cũ ===== */
let pending = null, cred = null; // file đang chờ đăng nhập; tài khoản đang chờ file
async function adopt(pk, o) {
  const fresh = !S.user; // vừa đăng nhập, không phải đang thay file
  await put({ pack: pk, user: o.user, dk: o.dk, last: o.user.u });
  S.pack = pk; S.user = o.user; S.recs = o.data.localities; S.rev = o.data.rev; index();
  pending = cred = null; $('#gate').hidden = true; $('#gate').innerHTML = '';
  $('#q').value = ''; start(fresh);
}
async function replaceWith(pk, o) {
  const older = S.rev && new Date(o.data.rev) < new Date(S.rev);
  if (!await ask(older ? 'File này cũ hơn dữ liệu đang có' : 'Thay thế toàn bộ dữ liệu?',
    `File xuất lúc ${when(o.data.rev)}, có ${o.data.localities.length} đơn vị. Dữ liệu đang có trong máy (${when(S.rev)}) sẽ bị thay hết.`, 'Thay thế')) return false;
  await adopt(pk, o); toast(`Đã thay dữ liệu mới: ${S.recs.length} đơn vị`); return true;
}
async function readFile(f) {
  let pk = null; try { if (f.size < 3e7) pk = JSON.parse((await f.text()).replace(/^\uFEFF/, '')); } catch (e) { /* không phải JSON */ }
  return validPack(pk) ? pk : null;
}
$('#file').addEventListener('change', async e => {
  const f = e.target.files[0]; e.target.value = ''; if (!f) return;
  const pk = await readFile(f);
  if (!pk) return toast('Đây không phải file dữ liệu danh bạ. Chọn đúng file du-lieu-cqcx.json.', 4500);
  if (S.user) { // đang dùng: mật khẩu chưa đổi thì mở thẳng, không hỏi lại
    const a = account(pk, S.user.u);
    if (!a) return toast('Tài khoản ' + S.user.u + ' không có trong file này. Hỏi quản trị viên.', 4500);
    let o = null; if (a.salt === S.user.salt && pk.iter === S.user.iter) { try { o = await openWith(pk, a, S.user.kek); } catch (x) { /* mật khẩu đã đổi */ } }
    if (o) { await replaceWith(pk, o); return; }
    pending = pk; return gateLogin('Mật khẩu của bạn trong file mới đã đổi. Nhập mật khẩu mới để mở file.', S.user.u, true);
  }
  pending = pk;
  if (!cred) return gateLogin('Đã nhận file dữ liệu. Đăng nhập để mở file.', '');
  const c = cred; busyGate(true);
  try { await adopt(pk, await login(pk, c.u, c.p)); toast(`Đã nhập ${S.recs.length} đơn vị`); }
  catch (x) { cred = null; gateLogin('Đăng nhập lại để mở file vừa chọn.', c.u); $('#code-err').textContent = loginErr(x); }
  finally { busyGate(false); }
});
const busyGate = on => { const b = $('#gate [data-act=import]'); if (b) { b.disabled = on; b.lastChild.textContent = on ? 'Đang mở file…' : 'Chọn file dữ liệu'; } };
const loginErr = x => x.message === 'auth' ? 'Tên đăng nhập hoặc mật khẩu không đúng.' : x.message === 'data' ? 'File dữ liệu bị hỏng. Xin quản trị viên gửi lại.' : 'Không lưu được vào máy. Kiểm tra dung lượng trống.';

/* ===== Đăng nhập, chọn file, hướng dẫn cài ===== */
const brand = t => `<img class="logo" src="icons/icon-192.png" alt=""><h1>Danh bạ cơ cấu tổ chức cấp xã</h1><p class="lead">${t}</p>`;
function gateLogin(text, user, cancel) {
  $('#gate').innerHTML = `<div class="gate-in">${brand(esc(text))}<form class="box" id="code-form">
    <label for="us">Tên đăng nhập</label><input class="inp" id="us" value="${esc(user || '')}" autocomplete="username" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="next">
    <label for="code" class="l2">Mật khẩu</label>
    <div class="pw"><input class="inp" id="code" type="password" autocomplete="current-password" autocapitalize="off" autocorrect="off" spellcheck="false" enterkeyhint="go"><button type="button" data-act="eye" aria-label="Hiện hoặc ẩn mật khẩu">${ico('eye')}</button></div>
    <p class="err" id="code-err" role="alert"></p><button class="btn pri" id="code-go">${ico('sign-in')}Đăng nhập</button></form>
    ${cancel ? '<button class="plain" data-act="gate-cancel">Để sau</button>' : S.pack && !pending ? '<button class="plain" data-act="import">Tôi có file dữ liệu mới</button>' : ''}</div>`;
  $('#gate').hidden = false; $('#gate').scrollTop = 0;
}
function gateFile() {
  $('#gate').innerHTML = `<div class="gate-in">${brand('Bước tiếp theo: nhập file dữ liệu do quản trị viên gửi.')}<div class="box">
    <ol class="steps"><li><span class="tile">${ico('download-simple')}</span><div><b>Lưu file vào iPhone</b><span>Mở file du-lieu-cqcx.json trong tin nhắn, chọn Chia sẻ rồi Lưu vào Tệp.</span></div></li>
    <li><span class="tile">${ico('file-arrow-down')}</span><div><b>Chọn file vừa lưu</b><span>Tài khoản ${esc(cred.u)} được kiểm tra khi mở file.</span></div></li></ol>
    <button class="btn pri" data-act="import">${ico('folder-open')}<span>Chọn file dữ liệu</span></button></div>
    <button class="plain" data-act="gate-cancel">Đổi tài khoản</button></div>`;
  $('#gate').hidden = false; $('#gate').scrollTop = 0;
}
$('#gate').addEventListener('submit', async e => {
  e.preventDefault(); const go = $('#code-go'), err = $('#code-err'), u = $('#us').value.trim(), p = $('#code').value;
  if (!u || !p.trim()) { err.textContent = 'Nhập đủ tên đăng nhập và mật khẩu.'; return; }
  document.activeElement && document.activeElement.blur();
  const pk = pending || S.pack;
  if (!pk) { cred = { u, p }; return gateFile(); }
  go.disabled = true; err.textContent = '';
  try {
    const o = await login(pk, u, p), isNew = pk === pending;
    if (S.user) { if (!await replaceWith(pk, o)) { pending = null; $('#gate').hidden = true; } }
    else { await adopt(pk, o); if (isNew) toast(`Đã nhập ${S.recs.length} đơn vị`); }
  } catch (x) { err.textContent = loginErr(x); }
  finally { go.disabled = false; }
});
function gateInstall(back) {
  const st = (i, b, s) => `<li><span class="tile">${ico(i)}</span><div><b>${b}</b><span>${s}</span></div></li>`;
  $('#gate').innerHTML = `<div class="gate-in">${brand(inApp ? 'Mở liên kết này bằng Safari để cài ứng dụng.' : 'Cài lên Màn hình chính để dùng khi không có mạng.')}
    <div class="box"><ol class="steps">${inApp ? st('copy', 'Sao chép liên kết', 'Dùng nút bên dưới.') + st('compass', 'Mở Safari', 'Dán liên kết vào thanh địa chỉ.')
      : st('export', 'Chạm nút Chia sẻ', 'iOS 26 trở lên: chạm nút ba chấm trước, rồi chọn Chia sẻ.') + st('plus-square', 'Chọn Thêm vào MH chính', 'Cuộn danh sách xuống nếu chưa thấy.') + st('check-circle', 'Bật “Mở dưới dạng ứng dụng web”, chạm Thêm', 'Máy đời cũ không có mục này, chỉ cần chạm Thêm.') + st('wifi-high', 'Mở ứng dụng lần đầu khi có mạng', 'Đăng nhập rồi nhập file dữ liệu. Từ đó về sau không cần mạng.')}</ol>
    ${inApp ? `<button class="btn pri" data-act="copy" data-t="${esc(location.href.split('#')[0])}">${ico('copy')}Sao chép liên kết</button>` : ''}</div>
    <button class="plain" data-act="${back ? 'gate-hide' : 'gate-skip'}">${back ? 'Đóng' : 'Dùng tạm trên trình duyệt'}</button></div>`;
  $('#gate').hidden = false;
}
let lastUser = '';
function firstRun() {
  if (!(window.crypto && crypto.subtle)) { $('#gate').innerHTML = `<div class="gate-in">${brand('Ứng dụng phải được mở bằng địa chỉ https:// để chạy ngoại tuyến.')}</div>`; $('#gate').hidden = false; return; }
  gateLogin(S.pack ? 'Đăng nhập để mở danh bạ đã lưu trong máy.' : 'Đăng nhập bằng tài khoản quản trị viên đã cấp.', lastUser);
}

/* ===== Điều hướng ===== */
let fwd = false;
function route() {
  const p = location.hash.replace(/^#\/?/, '').split('/').map(x => { try { return decodeURIComponent(x); } catch (e) { return ''; } });
  const r = p[0] === 'don-vi' && p[1] ? rec(p[1]) : null, det = $('#v-detail');
  const tab = p[0] === 'can-bo' ? 'people' : p[0] === 'cai-dat' ? 'settings' : 'units';
  if (r) { const was = !det.hidden && curId === r.id; det.hidden = false; renderDetail(r); if (p[2]) jump(p[2]); det.classList.remove('in'); if (fwd && !was) { void det.offsetWidth; det.classList.add('in'); } }
  else { det.hidden = true; det.innerHTML = ''; curId = null; mapSeq++; ['units', 'people', 'settings'].forEach(t => { $('#v-' + t).hidden = t !== tab; }); }
  document.querySelectorAll('.tabs a').forEach(a => { const on = a.dataset.tab === tab; a.classList.toggle('on', on); on ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current'); });
  fwd = false; $('#viewer').hidden = true;
}
window.addEventListener('hashchange', () => {
  if (fwd) history.replaceState({ in: 1 }, ''); if (!$('#app').hidden) route(); });

const ACT = {
  'clear-q'() { $('#q').value = ''; renderUnits(); $('#q').focus(); },
  person(b) { personSheet(b.dataset); }, 'close-sheet'() { closeSheet(); }, yes() { closeSheet(true); },
  copy(b) { copy(b.dataset.t); if (!$('#sheet').hidden) closeSheet(); },
  block(b) { S.block = b.dataset.b; const x = $('#people-chips').scrollLeft; renderPeople(); $('#people-chips').scrollLeft = x; $('#people-body').scrollTop = 0; },
  back() { if (history.state && history.state.in) history.back(); else { history.replaceState(null, '', '#/don-vi'); route(); } },
  jump(b) { jump(b.dataset.s, true); },
  map(b) { const ok = b.classList.contains('ok'); if (!ok) return loadMap(); openViewer(b.dataset.url, 'Bản đồ'); },
  'retry-map'() { loadMap(); }, 'close-viewer'() { $('#viewer').hidden = true; $('#viewer').innerHTML = ''; },
  import() { $('#file').click(); }, pick() { pickSheet(); },
  'set-def'(b) { closeSheet(); setDef(b.dataset.id); },
  'def-open'() { S.defOpen = !S.defOpen; put({ defOpen: S.defOpen }); renderSettings(); },
  pin(b) {
    const on = String(S.def) === b.dataset.id; setDef(on ? '' : b.dataset.id);
    b.classList.toggle('on', !on); b.setAttribute('aria-pressed', !on); b.lastElementChild.textContent = on ? 'Đặt mặc định' : 'Mặc định';
  },
  async logout() {
    if (!await ask('Đăng xuất?', 'Danh bạ vẫn lưu trong máy nhưng bị khoá. Đăng nhập lại để xem, không cần mạng.', 'Đăng xuất', true)) return;
    await kv('readwrite', s => { s.delete('user'); s.delete('dk'); }); history.replaceState(null, '', '#/don-vi'); location.reload();
  },
  fs(b) { S.fs = Number(b.dataset.i); applyFs(); put({ fs: S.fs }); renderSettings(); },
  install() { gateInstall(true); }, 'gate-hide'() { $('#gate').hidden = true; }, 'gate-skip'() { firstRun(); }, 'gate-cancel'() { pending = cred = null; if (S.user) $('#gate').hidden = true; else firstRun(); },
  eye() { const i = $('#code'); i.type = i.type === 'password' ? 'text' : 'password'; },
  async wipe() {
    if (!await ask('Xoá dữ liệu khỏi máy?', 'Muốn dùng lại phải đăng nhập và nhập lại file dữ liệu.', 'Xoá dữ liệu', true)) return;
    await kv('readwrite', s => { s.clear(); }); location.hash = ''; location.reload();
  }
};
document.addEventListener('click', e => {
  if (e.target.id === 'sheet') return closeSheet();
  const b = e.target.closest('[data-act]'); if (b && ACT[b.dataset.act]) ACT[b.dataset.act](b, e);
  const a = e.target.closest('a[href^="#/"]'); if (a) {
    fwd = true;
    if (a.dataset.tab) { // Chuyển tab: thay thế lịch sử; chạm lại tab đang mở thì về đầu trang
      e.preventDefault();
      if (a.classList.contains('on') && $('#v-detail').hidden) { const s = $(`#v-${a.dataset.tab} .scroll`); s.scrollTo({ top: 0, behavior: 'smooth' }); }
      else { history.replaceState(null, '', a.getAttribute('href')); route(); }
    }
  }
});
let qt; $('#q').addEventListener('input', () => { clearTimeout(qt); qt = setTimeout(renderUnits, 90); });
$('#q').addEventListener('keydown', e => { if (e.key === 'Enter') { renderUnits(); e.target.blur(); } });
document.addEventListener('keydown', e => { if (e.key === 'Escape') { if (!$('#sheet').hidden) closeSheet(); else if (!$('#viewer').hidden) ACT['close-viewer'](); } });
window.addEventListener('online', loadMap);
document.addEventListener('visibilitychange', () => { if (!document.hidden) loadMap(); });

/* Bàn phím iOS: chừa chỗ để ô nhập không bị che, trả trang về chỗ cũ khi đóng bàn phím */
if (window.visualViewport) visualViewport.addEventListener('resize', () => {
  const k = visualViewport.scale > 1.05 ? 0 : Math.max(0, window.innerHeight - visualViewport.height);
  document.documentElement.style.setProperty('--kb', (k > 120 ? k : 0) + 'px');
});
document.addEventListener('focusout', () => setTimeout(() => { if (!/INPUT|TEXTAREA/.test((document.activeElement || {}).tagName)) window.scrollTo(0, 0); }, 60));

/* ===== Khởi động ===== */
function start(launch) {
  $('#app').hidden = false; refresh();
  // Mở thẳng đơn vị mặc định; nút Quay lại vẫn về danh sách
  if (launch && S.defOpen && defRec() && /^(#\/?(don-vi\/?)?)?$/.test(location.hash)) {
    history.replaceState(null, '', '#/don-vi'); history.pushState({ in: 1 }, '', '#/don-vi/' + encodeURIComponent(S.def));
  }
  route();
  if (navigator.storage && navigator.storage.persist) navigator.storage.persist().catch(() => {});
}
async function boot() {
  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register('sw.js').catch(() => {});
    navigator.serviceWorker.ready.then(() => { offReady = true; if (S.user) renderSettings(); });
  }
  let v = []; try { v = await Promise.all(['pack', 'user', 'dk', 'last', 'fs', 'def', 'defOpen'].map(get)); } catch (e) { /* lần đầu */ }
  // Dọn dữ liệu của bản cũ (bản lấy dữ liệu từ mạng)
  kv('readwrite', s => { ['recs', 'meta', 'key', 'edit'].forEach(k => s.delete(k)); }).catch(() => {});
  S.pack = validPack(v[0]) ? v[0] : null; lastUser = v[3] || ''; S.fs = v[4] || 0; S.def = v[5] == null ? null : v[5]; S.defOpen = v[6] !== false; applyFs();
  if (S.pack && v[1] && v[2]) {
    try { const d = checkData(await aes(v[2], S.pack)); S.user = v[1]; S.recs = d.localities; S.rev = d.rev; index(); return start(true); } catch (e) { S.user = null; }
  }
  if (S.pack) firstRun();
  else if (isIOS && !standalone) gateInstall(false);
  else firstRun();
}
boot();
})();
