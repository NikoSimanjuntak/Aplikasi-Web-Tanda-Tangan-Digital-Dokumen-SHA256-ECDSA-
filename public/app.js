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
async function loadDir() {
  const list = await (await fetch('/api/keys')).json();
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
  const r = await fetch('/api/keys', { method: 'POST', body: JSON.stringify(last) });
  if (!r.ok) throw new Error((await r.json()).error);
  await loadDir(); alert('Kunci publik dipublikasikan.');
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
