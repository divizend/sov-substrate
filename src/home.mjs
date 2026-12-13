// A sov home: one directory holding the object store, the signed revision chain,
// the passphrase-locked identity, trust policy and reconciliation state.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { Store, writeAtomic } from './store.mjs';
import { hashOf, isHash, canonical } from './canon.mjs';
import * as C from './crypto.mjs';
import { covers, coveredBy, capabilityOk } from './caps.mjs';

export class Home {
  constructor(dir) {
    this.dir = path.resolve(dir);
    this.store = new Store(this.dir);
    this._id = null;
  }
  exists() { return fs.existsSync(path.join(this.dir, 'config.json')); }
  json(name, dflt) { try { return JSON.parse(fs.readFileSync(path.join(this.dir, name), 'utf8')); } catch { return dflt; } }
  saveJson(name, v, mode = 0o600) { writeAtomic(path.join(this.dir, name), JSON.stringify(v, null, 1) + '\n', mode); }
  config() { const c = this.json('config.json'); if (!c) throw new Error(`no sov home at ${this.dir} (run: sov init)`); return c; }
  get root() { const r = this.config().root || 'world'; return path.resolve(this.dir, r); }

  static init(dir, passphrase, { shares = 0, threshold = 0, seed } = {}) {
    const h = new Home(dir);
    if (h.exists()) throw new Error(`${h.dir} is already a sov home`);
    if (!passphrase || passphrase.length < 8) throw new Error('a passphrase of at least 8 characters is required (SOV_PASSPHRASE)');
    fs.mkdirSync(h.dir, { recursive: true, mode: 0o700 });
    const id = seed ? C.identityFromSeed(seed) : C.newIdentity();
    h.saveJson('keys/identity.json', C.lockSeed(id.seed, passphrase, id.did));
    h.saveJson('config.json', { version: 1, did: id.did, encPub: C.b64u(id.encPub), root: 'world', backupRecipients: [] });
    h.saveJson('trust.json', { publishers: { [id.did]: { name: 'me', allow: ['**'] } }, requireTests: true });
    h._id = id;
    const out = shares ? C.shamirSplit(id.seed, shares, threshold).map(s => C.encodeShare(id.did, threshold, s)) : [];
    return { home: h, identity: id, shares: out };
  }
  // A host home: unattended key (0600 file, like an SSH host key), owner pinned at enrolment,
  // host mode on, so the reconciler installs packages and manages services.
  static hostInit(dir, owner, { root = '/' } = {}) {
    const h = new Home(dir);
    if (h.exists()) throw new Error(`${h.dir} is already a sov home`);
    C.ed25519FromDid(owner);
    fs.mkdirSync(h.dir, { recursive: true, mode: 0o700 });
    const id = C.newIdentity();
    writeAtomic(path.join(h.dir, 'keys/host.key'), id.seed.toString('hex') + '\n', 0o600);
    h.saveJson('config.json', { version: 1, role: 'host', did: id.did, encPub: C.b64u(id.encPub), owner, root, hostMode: true, backupRecipients: [] });
    h.saveJson('trust.json', { publishers: {}, requireTests: true });
    h._id = id;
    return { home: h, identity: id };
  }
  unlock(passphrase) {
    if (this._id) return this._id;
    const hk = path.join(this.dir, 'keys/host.key');
    if (fs.existsSync(hk)) { this._id = C.identityFromSeed(Buffer.from(fs.readFileSync(hk, 'utf8').trim(), 'hex')); return this._id; }
    if (!passphrase) throw new Error('this operation needs the identity: set SOV_PASSPHRASE');
    const ks = this.json('keys/identity.json');
    this._id = C.identityFromSeed(C.unlockSeed(ks, passphrase));
    if (this._id.did !== ks.did) throw new Error('keystore does not match its identity');
    return this._id;
  }
  publicId() { const c = this.config(); return { did: c.did, encPub: c.encPub }; }

  // ---------------------------------------------------------------- signatures
  sign(id, purpose, hash) {
    return this.store.put({ type: 'sov/signed', purpose, payload: hash, by: id.did, sig: C.signObject(id, purpose, { payload: hash }) });
  }
  signaturesOf(hash) {
    if (!this._sigIndex) {
      this._sigIndex = new Map();
      for (const [h, o] of this.store.objects('sov/signed')) { const l = this._sigIndex.get(o.payload) || []; l.push([h, o]); this._sigIndex.set(o.payload, l); }
    }
    return (this._sigIndex.get(hash) || []).filter(([, o]) => C.verifyObject(o.by, o.purpose, { payload: o.payload }, o.sig)).map(([h, o]) => ({ hash: h, by: o.by, purpose: o.purpose }));
  }
  invalidate() { this._sigIndex = null; }

  // ---------------------------------------------------------------- delegation (attenuated, revocable grants)
  grant(id, audience, caps, { parent = null, expires = null } = {}) {
    for (const c of caps) if (!capabilityOk(c)) throw new Error(`bad capability ${c}`);
    const g = { type: 'sov/grant', issuer: id.did, audience, caps: [...caps].sort(), parent, expires };
    const h = this.store.put(g); this.sign(id, 'grant', h); this.invalidate(); return h;
  }
  revoke(id, grantHash) { const h = this.store.put({ type: 'sov/revocation', target: grantHash, by: id.did }); this.sign(id, 'revocation', h); this.invalidate(); return h; }
  revoked(grantHash, issuer) {
    for (const [h, o] of this.store.objects('sov/revocation'))
      if (o.target === grantHash && o.by === issuer && this.signaturesOf(h).some(s => s.by === issuer)) return true;
    return false;
  }
  // Effective capabilities of a grant chain rooted at `root`, or throws why not.
  verifyGrant(grantHash, root, now = new Date()) {
    const g = this.store.get(grantHash);
    if (g.type !== 'sov/grant') throw new Error('not a grant');
    if (!this.signaturesOf(grantHash).some(s => s.by === g.issuer && s.purpose === 'grant')) throw new Error('grant is not signed by its issuer');
    if (g.expires && new Date(g.expires) < now) throw new Error('grant expired');
    if (this.revoked(grantHash, g.issuer)) throw new Error('grant revoked');
    if (!g.parent) { if (g.issuer !== root) throw new Error('grant chain does not start at the owner'); return g.caps; }
    const p = this.store.get(g.parent);
    if (p.audience !== g.issuer) throw new Error('grant chain is broken (issuer was not the audience of its parent)');
    const parentCaps = this.verifyGrant(g.parent, root, now);
    for (const c of g.caps) if (!coveredBy(parentCaps, c)) throw new Error(`grant widens authority: ${c}`);
    return g.caps;
  }

  // ---------------------------------------------------------------- revisions
  head() { return this.store.getRef('HEAD'); }
  commit(id, system, message, { owner, secrets, grant } = {}) {
    const head = this.head(), parent = head ? this.store.get(head.revision) : null;
    const rev = {
      type: 'sov/revision', name: system.name, system: this.store.put(system), parent: head?.revision || null,
      seq: parent ? parent.seq + 1 : 1, owner: owner || parent?.owner || id.did, author: id.did,
      time: new Date().toISOString(), message: message || '',
      secrets: secrets !== undefined ? secrets : (parent?.secrets || null), grant: grant || null,
    };
    if (parent && rev.owner !== parent.owner && id.did !== parent.owner) throw new Error('only the current owner can transfer ownership');
    const rh = this.store.put(rev), sh = this.sign(id, 'revision', rh);
    this.invalidate();
    this.verifyChain(rh);
    this.store.setRef('HEAD', { revision: rh, signature: sh });
    this.saveJson('state/seen.json', { [rev.name]: rev.seq });
    return { hash: rh, revision: rev };
  }
  // Walks the chain back to genesis and checks every link. Returns revisions newest first.
  verifyChain(revHash) {
    const out = [];
    for (let h = revHash; h;) {
      const r = this.store.get(h);
      if (r.type !== 'sov/revision') throw new Error(`${h} is not a revision`);
      if (!this.signaturesOf(h).some(s => s.by === r.author && s.purpose === 'revision')) throw new Error(`revision ${r.seq} (${h.slice(0, 15)}) has no valid signature by its author`);
      const parent = r.parent ? this.store.get(r.parent) : null;
      const authority = parent ? parent.owner : r.owner;
      if (parent && r.seq !== parent.seq + 1) throw new Error(`revision ${r.seq} does not follow ${parent.seq}`);
      if (r.author !== authority) {
        if (!r.grant) throw new Error(`revision ${r.seq} is signed by ${r.author}, who is not the owner`);
        const g = this.store.get(r.grant);
        if (g.audience !== r.author) throw new Error(`revision ${r.seq}: grant is for someone else`);
        const caps = this.verifyGrant(r.grant, authority, new Date(r.time));
        if (!caps.some(c => covers(c, `sov.revise:${r.name}`))) throw new Error(`revision ${r.seq}: grant does not allow sov.revise:${r.name}`);
        if (r.owner !== authority) throw new Error(`revision ${r.seq}: a delegate cannot change the owner`);
      }
      out.push({ hash: h, ...r });
      h = r.parent;
    }
    return out;
  }
  // Rollback protection: refuse a HEAD whose sequence number is below what we have seen.
  checkFreshness(rev) {
    const seen = this.json('state/seen.json', {});
    if (seen[rev.name] && rev.seq < seen[rev.name]) throw new Error(`rollback attempt: revision ${rev.seq} is older than already-seen ${seen[rev.name]}`);
  }
  current() {
    const head = this.head(); if (!head) return null;
    const rev = this.store.get(head.revision);
    this.checkFreshness(rev);
    return { hash: head.revision, revision: rev, system: this.store.get(rev.system) };
  }

  // ---------------------------------------------------------------- encrypted subgraph (secrets)
  recipients() { const c = this.config(); return [{ did: c.did, encPub: c.encPub }, ...(c.backupRecipients || []), ...Object.values(c.hosts || {}).map(h => ({ did: h.did, encPub: h.encPub }))]; }
  sealSecrets(secrets) {
    return this.store.put({ type: 'sov/sealed', content: 'secrets', env: C.sealFor(this.recipients(), Buffer.from(canonical(secrets)), 'sov secrets v1') });
  }
  openSecrets(id, sealedHash) {
    if (!sealedHash) return {};
    return JSON.parse(C.openSealed(this.store.get(sealedHash).env, id).toString('utf8'));
  }

  // ---------------------------------------------------------------- encrypted backup / restore
  backup(outFile) {
    const objects = {};
    for (const h of this.store.hashes()) objects[h] = this.store.get(h);
    const refsDir = path.join(this.dir, 'refs'), refs = {};
    for (const f of fs.existsSync(refsDir) ? fs.readdirSync(refsDir) : []) refs[f.replace(/\.json$/, '')] = this.store.getRef(f.replace(/\.json$/, ''));
    const payload = { config: this.config(), trust: this.json('trust.json'), refs, objects, managed: this.json('state/managed.json', {}), seen: this.json('state/seen.json', {}) };
    const env = C.sealFor(this.recipients(), zlib.gzipSync(Buffer.from(canonical(payload))), 'sov backup v1');
    const file = { format: 'sov-backup-1', did: this.config().did, created: new Date().toISOString(), head: this.head()?.revision || null, env };
    writeAtomic(outFile, JSON.stringify(file) + '\n', 0o600);
    return { objects: Object.keys(objects).length, bytes: fs.statSync(outFile).size, head: file.head };
  }
  static restore(backupFile, dir, identity, passphrase) {
    const file = JSON.parse(fs.readFileSync(backupFile, 'utf8'));
    if (file.format !== 'sov-backup-1') throw new Error('not a sov backup');
    const payload = JSON.parse(zlib.gunzipSync(C.openSealed(file.env, identity)).toString('utf8'));
    const h = new Home(dir);
    if (h.exists()) throw new Error(`${h.dir} already exists`);
    fs.mkdirSync(h.dir, { recursive: true, mode: 0o700 });
    for (const [hash, obj] of Object.entries(payload.objects)) { if (hashOf(obj) !== hash) throw new Error(`backup corrupted at ${hash}`); h.store.put(obj); }
    for (const [name, v] of Object.entries(payload.refs)) h.store.setRef(name, v);
    h.saveJson('config.json', payload.config); h.saveJson('trust.json', payload.trust); h.saveJson('state/seen.json', payload.seen);
    h.saveJson('keys/identity.json', C.lockSeed(identity.seed, passphrase, identity.did));
    h._id = identity;
    if (payload.config.did !== identity.did && !payload.config.backupRecipients?.some(r => r.did === identity.did)) throw new Error('identity is not a recipient of this backup');
    const head = h.head(); if (head) h.verifyChain(head.revision);
    return { home: h, objects: Object.keys(payload.objects).length, head: head?.revision || null };
  }
}
export { isHash };
