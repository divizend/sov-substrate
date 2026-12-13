// Content-addressed object store. Every object is canonical JSON named by its SHA-256.
// Reads re-verify the hash, so a tampered file is detected, never trusted.
import fs from 'node:fs';
import path from 'node:path';
import { canonical, hashOf, isHash } from './canon.mjs';

export function writeAtomic(file, data, mode = 0o644) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = `${file}.${process.pid}.${Date.now()}.tmp`;
  const fd = fs.openSync(tmp, 'w', mode);
  try { fs.writeSync(fd, data); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  // Windows: a virus scanner or indexer can hold the target open for a moment.
  for (let i = 0; ; i++) {
    try { fs.renameSync(tmp, file); break; }
    catch (e) { if (process.platform !== 'win32' || !['EPERM', 'EACCES', 'EBUSY'].includes(e.code) || i >= 20) { fs.rmSync(tmp, { force: true }); throw e; } Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 25 * (i + 1)); }
  }
  try { const d = fs.openSync(path.dirname(file), 'r'); fs.fsyncSync(d); fs.closeSync(d); } catch { /* directory fsync is best effort */ }
}

export class Store {
  constructor(home) { this.home = path.resolve(home); this.dir = path.join(this.home, 'objects'); this.memo = new Map(); }
  file(hash) { const h = hash.slice(7); return path.join(this.dir, h.slice(0, 2), h.slice(2) + '.json'); }
  put(obj) {
    const text = canonical(obj), hash = hashOf(obj), f = this.file(hash);
    if (!fs.existsSync(f)) writeAtomic(f, text);
    return hash;
  }
  has(hash) { return isHash(hash) && fs.existsSync(this.file(hash)); }
  get(hash) {
    if (this.memo.has(hash)) return this.memo.get(hash);
    if (!isHash(hash)) throw new Error(`not an object id: ${hash}`);
    let text; try { text = fs.readFileSync(this.file(hash), 'utf8'); } catch { throw new Error(`object not found: ${hash}`); }
    const obj = JSON.parse(text);
    if (hashOf(obj) !== hash) throw new Error(`integrity failure: ${hash} does not match its content`);
    this.memo.set(hash, obj);
    return obj;
  }
  *hashes() {
    if (!fs.existsSync(this.dir)) return;
    for (const a of fs.readdirSync(this.dir).sort()) for (const b of fs.readdirSync(path.join(this.dir, a)).sort())
      if (b.endsWith('.json')) yield `sha256:${a}${b.slice(0, -5)}`;
  }
  *objects(type) { for (const h of this.hashes()) { const o = this.get(h); if (!type || o.type === type) yield [h, o]; } }
  refPath(name) { if (!/^[A-Za-z0-9][A-Za-z0-9._/-]*$/.test(name) || name.includes('..')) throw new Error(`bad ref name ${name}`); return path.join(this.home, 'refs', name + '.json'); }
  getRef(name, dflt = null) { try { return JSON.parse(fs.readFileSync(this.refPath(name), 'utf8')); } catch { return dflt; } }
  setRef(name, value) { writeAtomic(this.refPath(name), JSON.stringify(value, null, 1) + '\n'); }
  // Transitive closure of objects reachable through hash references.
  closure(roots) {
    const seen = new Set(), stack = [...roots];
    while (stack.length) {
      const h = stack.pop(); if (seen.has(h)) continue; seen.add(h);
      for (const r of hashRefs(this.get(h))) if (!seen.has(r)) stack.push(r);
    }
    return [...seen];
  }
}
export function hashRefs(obj, out = new Set()) {
  if (typeof obj === 'string') { if (isHash(obj)) out.add(obj); }
  else if (Array.isArray(obj)) obj.forEach(x => hashRefs(x, out));
  else if (obj && typeof obj === 'object') for (const k of Object.keys(obj)) hashRefs(obj[k], out);
  return out;
}
