import * as C from './crypto.js';
const $ = id => document.getElementById(id);
let last;
const file = (id, label) => { const f = $(id).files[0]; if (!f) throw new Error('Pilih ' + label + ' terlebih dahulu.'); return f; };
const json = async f => JSON.parse(await f.text());
const save = (name, obj) => { const a = document.createElement('a'); a.href = URL.createObjectURL(new Blob([JSON.stringify(obj, null, 2)], { type: 'application/json' })); a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 1000); };
const log = o => $('log').textContent = Object.entries(o).map(([k, v]) => `${k}:\n  ${v}`).join('\n');
const status = (text, ok) => { $('status').textContent = text; $('status').className = ok ? 'ok' : 'bad'; };
const on = (id, fn) => $(id).onclick = async () => {
  if (id === 'verify') { status(''); log({ Status: 'Memeriksa' }); }
  try { await fn(); } catch (e) { if (id === 'verify') status('Gagal memeriksa: ' + e.message); else alert(e.message); } };
const Q = k => `x=${k.x}\n  y=${k.y}`;
const LS = 'ttd-keys';
const local = () => { try { return JSON.parse(localStorage.getItem(LS)) || []; } catch { return []; } };
async function shared() {
  for (const u of ['api/keys', 'keys.json']) {
    try { const r = await fetch(u); if (r.ok) { const l = await r.json(); if (Array.isArray(l)) return l; } } catch {}
  }
  return [];
}
async function merged() {
  const s = await shared(), seen = new Set(s.map(e => e.name.toLowerCase()));
  return [...s, ...local().filter(e => !seen.has(e.name.toLowerCase()))];
}
async function loadDir() {
  const list = await merged();
  const opts = await Promise.all(list.map(async e => new Option(`${e.name} (${(await C.fingerprint(e.publicKey)).slice(0, 16)})`, JSON.stringify(e.publicKey))));
  $('dir').replaceChildren(new Option('Pilih kunci publik', ''), ...opts);
}
on('gen', async () => {
  const name = $('name').value.trim(); if (!name) throw new Error('Isi nama pemilik.');
  const k = await C.generateKeys(); last = { name, publicKey: k.publicKey };
  save(`${name}-PRIVATE.jwk`, k.privateKey); save(`${name}-public.jwk`, k.publicKey); $('pub').disabled = false;
  log({ 'Kunci publik Q (Base64url)': Q(k.publicKey), 'Sidik jari Q (SHA-256)': await C.fingerprint(k.publicKey) });
});
on('pub', async () => {
  let r, srv = false; // server hanya ada saat lokal; di hosting statis balasannya bukan JSON
  try { r = await fetch('api/keys', { method: 'POST', body: JSON.stringify(last) }); srv = (r.headers.get('content-type') || '').includes('application/json'); } catch {}
  if (srv) {
    if (!r.ok) throw new Error((await r.json()).error);
    await loadDir(); alert('Kunci publik dipublikasikan.'); return;
  }
  const l = local(); // mode statis (GitHub Pages): tidak ada server
  if ((await merged()).some(e => e.name.toLowerCase() === last.name.toLowerCase())) throw new Error('Nama sudah dipakai.');
  l.push({ name: last.name, publicKey: last.publicKey, createdAt: new Date().toISOString() });
  localStorage.setItem(LS, JSON.stringify(l));
  save('keys.json', await merged()); await loadDir();
  alert('Kunci publik tersimpan di peramban ini. Berkas keys.json terunduh: timpa public/keys.json lalu git push agar terlihat oleh semua orang.');
});
on('sign', async () => {
  const doc = file('sdoc', 'dokumen'), signer = $('signer').value.trim(); if (!signer) throw new Error('Isi nama penandatangan.');
  const s = await C.signDocument(await doc.arrayBuffer(), await json(file('priv', 'kunci privat')), signer);
  save(doc.name + '.sig', s);
  log({ 'Message digest e (SHA-256, hex)': s.documentHash, r: s.r, s: s.s, 'Tanda tangan r||s (Base64)': s.signature, 'Kunci publik Q': Q(s.publicKey), Waktu: s.timestamp });
});
on('verify', async () => {
  const doc = file('vdoc', 'dokumen'), sig = await json(file('sig', 'berkas tanda tangan')), up = $('pubfile').files[0];
  if (!up && !$('dir').value) throw new Error('Pilih atau unggah kunci publik pengirim.');
  const q = up ? await json(up) : JSON.parse($('dir').value);
  const v = await C.verifyDocument(await doc.arrayBuffer(), sig, q);
  status(v.valid ? 'VALID: Dokumen Asli & Utuh' : 'TIDAK VALID: Dokumen Telah Dimodifikasi / Tanda Tangan Palsu', v.valid);
  log({ "Hash dihitung ulang e' (SHA-256)": v.hash, 'Hash tercatat saat ditandatangani': v.signedHash, 'Hash sama': v.hash === v.signedHash ? 'ya' : 'TIDAK', r: v.r, s: v.s, 'Kunci publik Q yang dipakai': Q(q),
    'ECDSA Verify dokumen (v = r diperiksa di dalam pustaka)': v.documentOk ? 'lolos' : 'gagal', 'Tanda tangan metadata (nama, waktu)': v.metadataOk ? 'lolos' : 'gagal',
    ...(v.valid ? { Penandatangan: sig.signer, 'Waktu (klaim penandatangan)': sig.timestamp } : {}) });
});
loadDir().catch(() => status('Direktori kunci tidak dapat dimuat.'));

// Latar animasi: hujan heksadesimal dan jaringan simpul (hanya hiasan)
{
  const cv = $('bg'), g = cv.getContext('2d'), still = matchMedia('(prefers-reduced-motion: reduce)').matches;
  let w, h, nodes, drops;
  const resize = () => {
    w = cv.width = innerWidth; h = cv.height = innerHeight;
    nodes = Array.from({ length: Math.min(80, w / 16 | 0) }, () => ({ x: Math.random() * w, y: Math.random() * h, dx: Math.random() - .5, dy: Math.random() - .5 }));
    drops = Array.from({ length: w / 28 | 0 }, (_, i) => ({ x: i * 28 + 8, y: Math.random() * h, v: 1 + Math.random() * 2 }));
  };
  const draw = () => {
    g.clearRect(0, 0, w, h);
    g.font = '14px monospace';
    for (const d of drops) {
      for (let i = 0; i < 8; i++) {
        g.fillStyle = `rgba(52,211,153,${.55 - i * .065})`;
        g.fillText('0123456789abcdef'[(d.x + i * 7 + (d.y / 16 | 0)) % 16 | 0], d.x, d.y - i * 16);
      }
      d.y = d.y > h + 130 ? 0 : d.y + d.v;
    }
    nodes.forEach((a, i) => {
      a.x += a.dx; a.y += a.dy;
      if (a.x < 0 || a.x > w) a.dx *= -1;
      if (a.y < 0 || a.y > h) a.dy *= -1;
      g.fillStyle = '#22d3ee'; g.beginPath(); g.arc(a.x, a.y, 2.5, 0, 7); g.fill();
      for (const b of nodes.slice(i + 1)) {
        const jarak = Math.hypot(a.x - b.x, a.y - b.y);
        if (jarak < 130) { g.strokeStyle = `rgba(168,85,247,${1 - jarak / 130})`; g.beginPath(); g.moveTo(a.x, a.y); g.lineTo(b.x, b.y); g.stroke(); }
      }
    });
    if (!still) requestAnimationFrame(draw);
  };
  addEventListener('resize', () => { resize(); if (still) draw(); });
  resize(); draw();
}
