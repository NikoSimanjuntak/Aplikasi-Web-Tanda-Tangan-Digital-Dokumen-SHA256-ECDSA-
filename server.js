import http from 'node:http';
import { readFile, writeFile, mkdir } from 'node:fs/promises';
import { webcrypto } from 'node:crypto';

const FILE = new URL('./data/keys.json', import.meta.url);
const STATIC = { '/': ['index.html', 'text/html'], '/app.js': ['app.js', 'text/javascript'], '/crypto.js': ['crypto.js', 'text/javascript'] };
await mkdir(new URL('./data/', import.meta.url), { recursive: true });
let keys = [];
try { keys = JSON.parse(await readFile(FILE, 'utf8')); } catch (e) { if (e.code !== 'ENOENT') throw e; }

const send = (res, code, body, type = 'application/json') => {
  res.writeHead(code, { 'Content-Type': type + '; charset=utf-8', 'X-Content-Type-Options': 'nosniff',
    'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'" });
  res.end(type === 'application/json' ? JSON.stringify(body) : body);
};

http.createServer(async (req, res) => {
  try {
    const path = req.url.split('?')[0];
    if (path === '/api/keys' && req.method === 'GET') return send(res, 200, keys);
    if (path === '/api/keys' && req.method === 'POST') {
      let raw = '';
      for await (const c of req) { raw += c; if (raw.length > 4000) return send(res, 413, { error: 'Data terlalu besar.' }); }
      const { name, publicKey: k } = JSON.parse(raw);
      const n = String(name ?? '').trim();
      if (!n || n.length > 60) return send(res, 400, { error: 'Nama wajib 1-60 karakter.' });
      if (!k || 'd' in k) return send(res, 400, { error: 'Hanya kunci publik yang boleh dikirim.' });
      const pub = { kty: 'EC', crv: 'P-256', x: k.x, y: k.y };
      await webcrypto.subtle.importKey('jwk', pub, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
      if (keys.some(e => e.name.toLowerCase() === n.toLowerCase())) return send(res, 409, { error: 'Nama sudah dipakai.' });
      if (keys.length >= 500) return send(res, 429, { error: 'Direktori penuh.' });
      keys.push({ name: n, publicKey: pub, createdAt: new Date().toISOString() });
      await writeFile(FILE, JSON.stringify(keys, null, 2));
      return send(res, 201, { ok: true });
    }
    const f = req.method === 'GET' && Object.hasOwn(STATIC, path) && STATIC[path];
    if (!f) return send(res, 404, { error: 'Tidak ditemukan.' });
    send(res, 200, await readFile(new URL('./public/' + f[0], import.meta.url)), f[1]);
  } catch { send(res, 400, { error: 'Permintaan tidak valid.' }); }
}).listen(process.env.PORT || 3000, () => console.log('http://localhost:' + (process.env.PORT || 3000)));
