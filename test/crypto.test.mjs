import { test } from 'node:test';
import assert from 'node:assert/strict';
import * as C from '../src/crypto.mjs';
import { canonical, hashOf } from '../src/canon.mjs';
const h = (x) => Buffer.from(x, 'hex');

test('HPKE matches RFC 9180 A.1.1 (X25519, HKDF-SHA256, AES-128-GCM)', () => {
  const ctx = C.hpkeSetupS(h('3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d'), h('4f6465206f6e2061204772656369616e2055726e'),
    { aeadId: 1, skE: h('52c4a758a802cd8b936eceea314432798d5baf2d7e9235dc084ab1b9cfa2f736') });
  assert.equal(ctx.enc.toString('hex'), '37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431');
  assert.equal(ctx.shared.toString('hex'), 'fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc');
  assert.equal(ctx.key.toString('hex'), '4531685d41d65f03dc48f6b8302c05b0');
  assert.equal(ctx.baseNonce.toString('hex'), '56d890e5accaaf011cff4b7d');
  const pt = h('4265617574792069732074727574682c20747275746820626561757479');
  assert.equal(C.hpkeCtxSeal(ctx, 0, h('436f756e742d30'), pt).toString('hex'), 'f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a');
  assert.equal(C.hpkeCtxSeal(ctx, 256, h('436f756e742d323536'), pt).toString('hex'), '957f9800542b0b8891badb026d79cc54597cb2d225b54c00c5238c25d05c30e3fbeda97d2e0e1aba483a2df9f2');
  const rctx = C.hpkeSetupR(ctx.enc, h('4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8'), h('4f6465206f6e2061204772656369616e2055726e'), { aeadId: 1 });
  assert.deepEqual(C.hpkeCtxOpen(rctx, 0, h('436f756e742d30'), C.hpkeCtxSeal(ctx, 0, h('436f756e742d30'), pt)), pt);
});

test('signatures bind purpose and content', () => {
  const id = C.newIdentity();
  const sig = C.signObject(id, 'revision', { a: 1 });
  assert.ok(C.verifyObject(id.did, 'revision', { a: 1 }, sig));
  assert.ok(!C.verifyObject(id.did, 'grant', { a: 1 }, sig), 'domain separation');
  assert.ok(!C.verifyObject(id.did, 'revision', { a: 2 }, sig));
  assert.ok(!C.verifyObject(C.newIdentity().did, 'revision', { a: 1 }, sig));
});

test('did:key round-trips and has the Ed25519 multicodec prefix', () => {
  const id = C.newIdentity();
  assert.match(id.did, /^did:key:z6Mk/);
  assert.deepEqual(C.ed25519FromDid(id.did), id.signPub);
});

test('sealed envelopes: only recipients open, tampering is detected', () => {
  const a = C.newIdentity(), b = C.newIdentity(), eve = C.newIdentity();
  const env = C.sealFor([C.publicIdentity(a), C.publicIdentity(b)], Buffer.from('secret'), 'ctx');
  assert.equal(C.openSealed(env, a).toString(), 'secret');
  assert.equal(C.openSealed(env, b).toString(), 'secret');
  assert.throws(() => C.openSealed(env, eve), /not a recipient/);
  const forged = { ...env, recipients: env.recipients.map(r => ({ ...r, to: eve.did })) };
  assert.throws(() => C.openSealed(forged, eve));
  const flipped = { ...env, ct: Buffer.from(Buffer.from(env.ct, 'base64url').map((x, i) => i === 0 ? x ^ 1 : x)).toString('base64url') };
  assert.throws(() => C.openSealed(flipped, a));
  assert.throws(() => C.openSealed({ ...env, aad: 'other' }, a));
});

test('keystore: right passphrase opens, wrong one fails', () => {
  const id = C.newIdentity(), ks = C.lockSeed(id.seed, 'long passphrase', id.did);
  assert.deepEqual(C.unlockSeed(ks, 'long passphrase'), id.seed);
  assert.throws(() => C.unlockSeed(ks, 'wrong passphrase'), /wrong passphrase/);
});

test('property: Shamir k-of-n reconstructs from any k shares, k-1 shares do not', () => {
  for (let trial = 0; trial < 20; trial++) {
    const id = C.newIdentity(), n = 2 + (trial % 5), k = 1 + (trial % n);
    const shares = C.shamirSplit(id.seed, n, k).map(s => C.encodeShare(id.did, k, s));
    const pick = [...shares].sort(() => Math.random() - 0.5).slice(0, k);
    assert.deepEqual(C.recoverSeed(pick), id.seed);
    if (k > 1) assert.throws(() => C.recoverSeed(pick.slice(0, k - 1)), /need/);
  }
});

test('property: canonical JSON is key-order independent and rejects floats', () => {
  for (let i = 0; i < 200; i++) {
    const keys = Array.from({ length: 6 }, (_, j) => String.fromCharCode(97 + ((i * 7 + j * 13) % 26)) + j);
    const a = {}, b = {}; keys.forEach((k, j) => { a[k] = j; }); [...keys].reverse().forEach((k) => { b[k] = a[k]; });
    assert.equal(canonical(a), canonical(b)); assert.equal(hashOf(a), hashOf(b));
  }
  assert.throws(() => canonical({ x: 1.5 }));
  assert.equal(canonical({ b: [1, 'é', null], a: true }), '{"a":true,"b":[1,"é",null]}');
});
