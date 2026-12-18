const S = globalThis.crypto.subtle;
const EC = { name: 'ECDSA', namedCurve: 'P-256' }, SIG = { name: 'ECDSA', hash: 'SHA-256' };
export const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
const b64 = b => btoa(String.fromCharCode(...new Uint8Array(b)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
export const sha256 = async d => hex(await S.digest('SHA-256', d));
export const publicOnly = k => ({ kty: k.kty, crv: k.crv, x: k.x, y: k.y });
export const fingerprint = k => sha256(new TextEncoder().encode(`${k.crv}.${k.x}.${k.y}`));
const imp = (jwk, use) => S.importKey('jwk', jwk, EC, false, [use]);
const meta = s => new TextEncoder().encode(JSON.stringify([s.algorithm, s.documentHash, s.signer, s.timestamp, s.publicKey.x, s.publicKey.y]));
export async function generateKeys() {
  const p = await S.generateKey(EC, true, ['sign', 'verify']);
  return { privateKey: await S.exportKey('jwk', p.privateKey), publicKey: publicOnly(await S.exportKey('jwk', p.publicKey)) };
}
export async function signDocument(bytes, priv, signer) {
  if (!priv?.d || priv.crv !== 'P-256') throw new Error('Berkas ini bukan kunci privat P-256.');
  const key = await imp(priv, 'sign');
  const out = { algorithm: 'ECDSA-P256-SHA256', signer, timestamp: new Date().toISOString(), documentHash: await sha256(bytes), publicKey: publicOnly(priv) };
  const raw = new Uint8Array(await S.sign(SIG, key, bytes)); // nonce k dibuat oleh Web Crypto
  Object.assign(out, { r: hex(raw.slice(0, 32)), s: hex(raw.slice(32)), signature: b64(raw) });
  out.metadataSignature = b64(await S.sign(SIG, key, meta(out)));
  return out;
}
export async function verifyDocument(bytes, sig, pub) {
  if (sig?.algorithm !== 'ECDSA-P256-SHA256' || !sig.signature || !sig.metadataSignature || !sig.publicKey) throw new Error('Format berkas tanda tangan tidak dikenali.');
  const key = await imp(publicOnly(pub), 'verify'); // Q pilihan penerima, bukan dari berkas
  const hash = await sha256(bytes), raw = unb64(sig.signature);
  const documentOk = await S.verify(SIG, key, raw, bytes);
  const metadataOk = await S.verify(SIG, key, unb64(sig.metadataSignature), meta(sig));
  return { valid: documentOk && metadataOk && hash === sig.documentHash, documentOk, metadataOk, hash, signedHash: sig.documentHash, r: hex(raw.slice(0, 32)), s: hex(raw.slice(32)) };
}
