import test from 'node:test';
import assert from 'node:assert';
import * as C from '../public/crypto.js';
const t = s => new TextEncoder().encode(s);
test('tiga skenario wajib + metadata', async () => {
  const a = await C.generateKeys(), eve = await C.generateKeys(), doc = t('Transfer Rp100');
  const sig = await C.signDocument(doc, a.privateKey, 'Alice');
  const ubah = await C.verifyDocument(t('Transfer Rp900'), sig, a.publicKey);
  assert.equal((await C.verifyDocument(doc, sig, a.publicKey)).valid, true);
  assert.equal(ubah.valid, false);
  assert.equal((await C.verifyDocument(doc, sig, eve.publicKey)).valid, false);
  const lain = await C.signDocument(t('dokumen lain'), a.privateKey, 'Alice');
  assert.equal((await C.verifyDocument(doc, lain, a.publicKey)).valid, false);
  assert.equal((await C.verifyDocument(doc, { ...sig, signer: 'Eve' }, a.publicKey)).valid, false);
  console.log('asli', sig.documentHash, '\nubah', ubah.hash);
});
