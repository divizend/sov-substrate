// Cryptography. Everything here composes primitives from Node's OpenSSL binding;
// nothing in this file invents a primitive.
//   Signatures:   Ed25519 (RFC 8032)          identities as did:key (W3C CCG did:key method)
//   Encryption:   HPKE base mode (RFC 9180): DHKEM(X25519, HKDF-SHA256), HKDF-SHA256,
//                 AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305
//   Passphrases:  scrypt (RFC 7914) + AES-256-GCM
//   Recovery:     Shamir secret sharing over GF(2^8)
import crypto from 'node:crypto';
import { b64u, unb64u, canonicalBytes } from './canon.mjs';

const ED_PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');
const X_PKCS8 = Buffer.from('302e020100300506032b656e04220420', 'hex');
const ED_SPKI = Buffer.from('302a300506032b6570032100', 'hex');
const X_SPKI = Buffer.from('302a300506032b656e032100', 'hex');

export const randomBytes = (n) => crypto.randomBytes(n);
export const hkdf = (ikm, salt, info, len) => Buffer.from(crypto.hkdfSync('sha256', ikm, salt, info, len));

const edPriv = (seed) => crypto.createPrivateKey({ key: Buffer.concat([ED_PKCS8, seed]), format: 'der', type: 'pkcs8' });
const xPriv = (sk) => crypto.createPrivateKey({ key: Buffer.concat([X_PKCS8, sk]), format: 'der', type: 'pkcs8' });
const rawPub = (keyObj) => keyObj.export({ format: 'der', type: 'spki' }).subarray(-32);
const edPub = (raw) => crypto.createPublicKey({ key: Buffer.concat([ED_SPKI, raw]), format: 'der', type: 'spki' });
const xPub = (raw) => crypto.createPublicKey({ key: Buffer.concat([X_SPKI, raw]), format: 'der', type: 'spki' });

// ---- base58btc + did:key ------------------------------------------------------------
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
export function base58(buf) {
  let n = BigInt('0x' + (Buffer.from(buf).toString('hex') || '0')), s = '';
  while (n > 0n) { s = B58[Number(n % 58n)] + s; n /= 58n; }
  for (const b of buf) { if (b === 0) s = '1' + s; else break; }
  return s;
}
export function unbase58(s) {
  let n = 0n;
  for (const c of s) { const i = B58.indexOf(c); if (i < 0) throw new Error('bad base58'); n = n * 58n + BigInt(i); }
  let hex = n === 0n ? '' : n.toString(16); if (hex.length % 2) hex = '0' + hex;
  const lead = s.match(/^1*/)[0].length;
  return Buffer.concat([Buffer.alloc(lead), Buffer.from(hex, 'hex')]);
}
export const didFromEd25519 = (pub) => 'did:key:z' + base58(Buffer.concat([Buffer.from([0xed, 0x01]), pub]));
export function ed25519FromDid(did) {
  const m = /^did:key:z([1-9A-HJ-NP-Za-km-z]+)$/.exec(did);
  if (!m) throw new Error(`not a did:key: ${did}`);
  const raw = unbase58(m[1]);
  if (raw.length !== 34 || raw[0] !== 0xed || raw[1] !== 0x01) throw new Error('did:key is not an Ed25519 key');
  return raw.subarray(2);
}

// ---- identities -----------------------------------------------------------------------
// One 32-byte root seed derives both the signing key and the encryption key, so a single
// secret (or its Shamir shares) is the complete recovery material for an identity.
export function identityFromSeed(seed) {
  if (seed.length !== 32) throw new Error('seed must be 32 bytes');
  const sSeed = hkdf(seed, Buffer.alloc(0), Buffer.from('sov identity ed25519'), 32);
  const xSeed = hkdf(seed, Buffer.alloc(0), Buffer.from('sov identity x25519'), 32);
  const signKey = edPriv(sSeed);
  const signPub = rawPub(crypto.createPublicKey(signKey));
  const encPub = rawPub(crypto.createPublicKey(xPriv(xSeed)));
  return { did: didFromEd25519(signPub), signPub, encPub, signKey, encSk: xSeed, seed };
}
export const newIdentity = () => identityFromSeed(randomBytes(32));

export const signBytes = (id, bytes) => crypto.sign(null, bytes, id.signKey);
export function verifyBytes(did, bytes, sig) {
  try { return crypto.verify(null, bytes, edPub(ed25519FromDid(did)), sig); } catch { return false; }
}
// Detached signature over the canonical bytes of an object, with a domain separation tag.
const tagged = (purpose, obj) => Buffer.concat([Buffer.from(`sov-sig-v1:${purpose}\n`), canonicalBytes(obj)]);
export const signObject = (id, purpose, obj) => b64u(signBytes(id, tagged(purpose, obj)));
export const verifyObject = (did, purpose, obj, sig) => verifyBytes(did, tagged(purpose, obj), unb64u(sig));

// ---- AEAD ---------------------------------------------------------------------------
const AEADS = { 1: ['aes-128-gcm', 16], 2: ['aes-256-gcm', 32], 3: ['chacha20-poly1305', 32] };
export function aeadSeal(alg, key, nonce, aad, pt) {
  const c = crypto.createCipheriv(alg, key, nonce, { authTagLength: 16 });
  c.setAAD(aad, { plaintextLength: pt.length });
  return Buffer.concat([c.update(pt), c.final(), c.getAuthTag()]);
}
export function aeadOpen(alg, key, nonce, aad, ct) {
  if (ct.length < 16) throw new Error('ciphertext too short');
  const d = crypto.createDecipheriv(alg, key, nonce, { authTagLength: 16 });
  d.setAAD(aad, { plaintextLength: ct.length - 16 });
  d.setAuthTag(ct.subarray(ct.length - 16));
  return Buffer.concat([d.update(ct.subarray(0, ct.length - 16)), d.final()]);
}

// ---- HPKE (RFC 9180), base mode, single-shot -------------------------------------------
const i2osp = (n, w) => { const b = Buffer.alloc(w); for (let i = w - 1; i >= 0; i--) { b[i] = n & 0xff; n = Math.floor(n / 256); } return b; };
const hmac = (key, data) => crypto.createHmac('sha256', key).update(data).digest();
const HPKE_V1 = Buffer.from('HPKE-v1');
const labeledExtract = (suite, salt, label, ikm) => hmac(salt, Buffer.concat([HPKE_V1, suite, Buffer.from(label), ikm]));
function expand(prk, info, len) {
  let t = Buffer.alloc(0), out = Buffer.alloc(0);
  for (let i = 1; out.length < len; i++) { t = hmac(prk, Buffer.concat([t, info, Buffer.from([i])])); out = Buffer.concat([out, t]); }
  return out.subarray(0, len);
}
const labeledExpand = (suite, prk, label, info, len) => expand(prk, Buffer.concat([i2osp(len, 2), HPKE_V1, suite, Buffer.from(label), info]), len);
const x25519 = (sk, pkRaw) => crypto.diffieHellman({ privateKey: xPriv(sk), publicKey: xPub(pkRaw) });
export const x25519Public = (sk) => rawPub(crypto.createPublicKey(xPriv(sk)));

function keySchedule(sharedSecret, info, aeadId) {
  const suite = Buffer.concat([Buffer.from('HPKE'), i2osp(0x20, 2), i2osp(1, 2), i2osp(aeadId, 2)]);
  const [alg, nk] = AEADS[aeadId];
  const pskIdHash = labeledExtract(suite, Buffer.alloc(0), 'psk_id_hash', Buffer.alloc(0));
  const infoHash = labeledExtract(suite, Buffer.alloc(0), 'info_hash', info);
  const ctx = Buffer.concat([Buffer.from([0]), pskIdHash, infoHash]);
  const secret = labeledExtract(suite, sharedSecret, 'secret', Buffer.alloc(0));
  return { alg, key: labeledExpand(suite, secret, 'key', ctx, nk), baseNonce: labeledExpand(suite, secret, 'base_nonce', ctx, 12) };
}
function kemShared(dh, enc, pkR) {
  const suite = Buffer.concat([Buffer.from('KEM'), i2osp(0x20, 2)]);
  const prk = labeledExtract(suite, Buffer.alloc(0), 'eae_prk', dh);
  return labeledExpand(suite, prk, 'shared_secret', Buffer.concat([enc, pkR]), 32);
}
const nonceFor = (base, seq) => { const n = Buffer.from(base); const s = i2osp(seq, 12); for (let i = 0; i < 12; i++) n[i] ^= s[i]; return n; };

export function hpkeSetupS(pkR, info, { aeadId = 3, skE = randomBytes(32) } = {}) {
  const enc = x25519Public(skE);
  const shared = kemShared(x25519(skE, pkR), enc, pkR);
  return { enc, shared, ...keySchedule(shared, info, aeadId) };
}
export function hpkeSetupR(enc, skR, info, { aeadId = 3 } = {}) {
  const shared = kemShared(x25519(skR, enc), enc, x25519Public(skR));
  return { shared, ...keySchedule(shared, info, aeadId) };
}
export const hpkeCtxSeal = (ctx, seq, aad, pt) => aeadSeal(ctx.alg, ctx.key, nonceFor(ctx.baseNonce, seq), aad, pt);
export const hpkeCtxOpen = (ctx, seq, aad, ct) => aeadOpen(ctx.alg, ctx.key, nonceFor(ctx.baseNonce, seq), aad, ct);
export function hpkeSeal(pkR, info, aad, pt, opts) { const c = hpkeSetupS(pkR, info, opts); return { enc: c.enc, ct: hpkeCtxSeal(c, 0, aad, pt) }; }
export function hpkeOpen(enc, skR, info, aad, ct, opts) { return hpkeCtxOpen(hpkeSetupR(enc, skR, info, opts), 0, aad, ct); }

// ---- multi-recipient envelope: random data key, wrapped per recipient with HPKE -------------
const ENV_INFO = Buffer.from('sov sealed envelope v1');
export function sealFor(recipients /* [{did, encPub}] */, plaintext, aadStr = '') {
  const dataKey = randomBytes(32), nonce = randomBytes(12), aad = Buffer.from(aadStr);
  const ct = aeadSeal('aes-256-gcm', dataKey, nonce, aad, plaintext);
  const wraps = recipients.map(r => {
    const { enc, ct: wk } = hpkeSeal(Buffer.from(r.encPub, 'base64url'), ENV_INFO, aad, dataKey);
    return { to: r.did, enc: b64u(enc), key: b64u(wk) };
  });
  return { alg: 'HPKE-X25519-SHA256-ChaCha20Poly1305+A256GCM', aad: aadStr, nonce: b64u(nonce), ct: b64u(ct), recipients: wraps };
}
export function openSealed(env, id) {
  const aad = Buffer.from(env.aad || '');
  const w = env.recipients.find(r => r.to === id.did);
  if (!w) throw new Error(`not a recipient: ${id.did}`);
  const dataKey = hpkeOpen(unb64u(w.enc), id.encSk, ENV_INFO, aad, unb64u(w.key));
  return aeadOpen('aes-256-gcm', dataKey, unb64u(env.nonce), aad, unb64u(env.ct));
}

// ---- passphrase-protected keystore ---------------------------------------------------
const SCRYPT = { N: 1 << 15, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
export function lockSeed(seed, passphrase, did) {
  const salt = randomBytes(16), nonce = randomBytes(12);
  const key = crypto.scryptSync(passphrase.normalize('NFC'), salt, 32, SCRYPT);
  return { v: 1, did, kdf: { alg: 'scrypt', N: SCRYPT.N, r: SCRYPT.r, p: SCRYPT.p, salt: b64u(salt) }, nonce: b64u(nonce),
    ct: b64u(aeadSeal('aes-256-gcm', key, nonce, Buffer.from(did), seed)) };
}
export function unlockSeed(ks, passphrase) {
  const key = crypto.scryptSync(passphrase.normalize('NFC'), unb64u(ks.kdf.salt), 32, { N: ks.kdf.N, r: ks.kdf.r, p: ks.kdf.p, maxmem: SCRYPT.maxmem });
  try { return aeadOpen('aes-256-gcm', key, unb64u(ks.nonce), Buffer.from(ks.did), unb64u(ks.ct)); }
  catch { throw new Error('wrong passphrase or corrupted keystore'); }
}

// ---- Shamir secret sharing over GF(256) (AES polynomial 0x11b) --------------------------
const EXP = new Uint8Array(512), LOG = new Uint8Array(256);
for (let i = 0, x = 1; i < 255; i++) { EXP[i] = x; LOG[x] = i; x ^= (x << 1) ^ ((x & 0x80) ? 0x11b : 0); x &= 0xff; }
for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];
const gmul = (a, b) => (a && b) ? EXP[LOG[a] + LOG[b]] : 0;
const gdiv = (a, b) => { if (!b) throw new Error('div by 0'); return a ? EXP[LOG[a] + 255 - LOG[b]] : 0; };
export function shamirSplit(secret, n, k) {
  if (!(k >= 1 && k <= n && n <= 255)) throw new Error('need 1 <= k <= n <= 255');
  const shares = Array.from({ length: n }, (_, i) => ({ x: i + 1, y: Buffer.alloc(secret.length) }));
  for (let j = 0; j < secret.length; j++) {
    const coef = [secret[j], ...randomBytes(k - 1)];
    for (const s of shares) { let y = 0; for (let d = k - 1; d >= 0; d--) y = gmul(y, s.x) ^ coef[d]; s.y[j] = y; }
  }
  return shares;
}
export function shamirCombine(shares) {
  const xs = shares.map(s => s.x);
  if (new Set(xs).size !== xs.length) throw new Error('duplicate shares');
  const out = Buffer.alloc(shares[0].y.length);
  for (let j = 0; j < out.length; j++) {
    let acc = 0;
    for (let i = 0; i < shares.length; i++) {
      let num = 1, den = 1;
      for (let m = 0; m < shares.length; m++) if (m !== i) { num = gmul(num, xs[m]); den = gmul(den, xs[m] ^ xs[i]); }
      acc ^= gmul(shares[i].y[j], gdiv(num, den));
    }
    out[j] = acc;
  }
  return out;
}
// Share text format: sov-share:<did>:<k>:<x>:<hex>
export const encodeShare = (did, k, s) => `sov-share:${did}:${k}:${s.x}:${s.y.toString('hex')}`;
export function decodeShare(str) {
  const m = /^sov-share:(did:key:z[1-9A-HJ-NP-Za-km-z]+):(\d+):(\d+):([0-9a-f]+)$/.exec(str.trim());
  if (!m) throw new Error('malformed share');
  return { did: m[1], k: +m[2], x: +m[3], y: Buffer.from(m[4], 'hex') };
}
export function recoverSeed(shareStrs) {
  const shares = shareStrs.map(decodeShare);
  const did = shares[0].did, k = shares[0].k;
  if (shares.some(s => s.did !== did || s.k !== k)) throw new Error('shares belong to different identities');
  if (shares.length < k) throw new Error(`need ${k} shares, got ${shares.length}`);
  const seed = shamirCombine(shares.slice(0, k));
  if (identityFromSeed(seed).did !== did) throw new Error('shares do not reconstruct the identity (corrupted share?)');
  return seed;
}
export const publicIdentity = (id) => ({ did: id.did, encPub: b64u(id.encPub) });
export { b64u, unb64u } from './canon.mjs';
