// Reconciler: compares desired resources (from evaluating the signed system graph)
// with observed state, shows a plan, and applies it through small drivers.
// Every apply is journaled first, so an interrupted apply is detected and re-run.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { sha256hex, canonical } from './canon.mjs';
import { writeAtomic } from './store.mjs';
import { safeRelPath } from './caps.mjs';

// Resolve a relative path inside root, refusing escapes and symlinked components.
export function inside(root, rel) {
  if (!safeRelPath(rel)) throw new Error(`unsafe path ${JSON.stringify(rel)}`);
  const abs = path.join(root, rel);
  if (!abs.startsWith(root + path.sep)) throw new Error(`path escapes root: ${rel}`);
  let cur = root;
  for (const seg of rel.split('/')) {
    cur = path.join(cur, seg);
    try { if (fs.lstatSync(cur).isSymbolicLink()) throw new Error(`refusing to follow symlink ${path.relative(root, cur)}`); }
    catch (e) { if (e.code === 'ENOENT') break; throw e; }
  }
  return abs;
}
const fileDigest = (abs) => { try { return sha256hex(fs.readFileSync(abs)); } catch { return null; } };

const DRIVERS = {
  file: {
    digest: (r) => sha256hex(Buffer.from(r.content)),
    observe: (root, r) => fileDigest(inside(root, r.path)),
    apply: (root, r) => writeAtomic(inside(root, r.path), r.content, 0o644),
    remove: (root, m) => fs.rmSync(inside(root, m.path), { force: true }),
  },
  'secret-file': {
    digest: (r, secrets) => secrets && r.secret in secrets ? sha256hex(Buffer.from(secrets[r.secret])) : 'sealed',
    observe: (root, r) => fileDigest(inside(root, r.path)),
    apply: (root, r, secrets) => { if (!secrets || !(r.secret in secrets)) throw new Error(`secret ${r.secret} unavailable`); writeAtomic(inside(root, r.path), secrets[r.secret], 0o600); },
    remove: (root, m) => fs.rmSync(inside(root, m.path), { force: true }),
  },
  dir: {
    digest: () => 'dir',
    observe: (root, r) => { try { return fs.statSync(inside(root, r.path)).isDirectory() ? 'dir' : null; } catch { return null; } },
    apply: (root, r) => fs.mkdirSync(inside(root, r.path), { recursive: true }),
    remove: (root, m) => { try { fs.rmdirSync(inside(root, m.path)); } catch { /* not empty: leave it */ } },
  },
  'git-repo': {
    digest: (r) => sha256hex(Buffer.from(r.description)),
    observe: (root, r) => { const d = inside(root, `git/${r.name}.git`); return fs.existsSync(path.join(d, 'HEAD')) ? fileDigest(path.join(d, 'description')) : null; },
    apply: (root, r) => {
      const d = inside(root, `git/${r.name}.git`);
      if (!fs.existsSync(path.join(d, 'HEAD'))) execFileSync('git', ['init', '--bare', '-q', '-b', 'main', d], { timeout: 15000, stdio: 'pipe', env: { PATH: process.env.PATH, HOME: root } });
      writeAtomic(path.join(d, 'description'), r.description);
    },
    remove: () => { throw new Error('refusing to delete a git repository automatically; remove it by hand'); },
  },
};
// Logical resources live only in sov's own state (served or checked by sov itself).
const logical = { digest: (r) => sha256hex(canonical(r)), observe: (_root, _r, managed) => managed?.digest ?? null, apply: () => {}, remove: () => {} };
for (const k of ['route', 'handler', 'probe']) DRIVERS[k] = logical;

const specOf = (r) => { const { content, fn, ...rest } = r; return rest; };

export function plan(home, resources, secrets) {
  const root = home.root, managed = home.json('state/managed.json', {}), actions = [];
  const desired = new Map(resources.map(r => [r.key, r]));
  for (const r of resources) {
    const d = DRIVERS[r.json.resource], digest = d.digest(r.json, secrets), m = managed[r.key];
    let observed; try { observed = d.observe(root, r.json, m); } catch (e) { actions.push({ op: 'error', key: r.key, note: e.message }); continue; }
    const base = { key: r.key, kind: r.json.resource, instance: r.instance, piece: r.pieceName, caps: r.caps, digest };
    if (digest === 'sealed') actions.push({ ...base, op: 'unknown', note: 'secret not available: set it with sov secret-set, or unlock' });
    else if (observed === null) actions.push({ ...base, op: 'create' });
    else if (observed !== digest) actions.push({ ...base, op: 'update', note: m && observed !== m.digest ? 'changed outside sov (drift); will be overwritten' : undefined });
    else actions.push({ ...base, op: 'noop' });
  }
  for (const [key, m] of Object.entries(managed)) if (!desired.has(key)) {
    let observed = null; try { observed = DRIVERS[m.kind].observe(root, m, m); } catch { /* treat as gone */ }
    if (observed !== null && observed !== m.digest && m.kind !== 'dir') actions.push({ op: 'keep', key, kind: m.kind, note: 'no longer declared, but changed outside sov: left in place' });
    else actions.push({ op: 'delete', key, kind: m.kind, risk: m.kind === 'git-repo' ? 'destructive: needs manual removal' : 'removes data' });
  }
  const count = (op) => actions.filter(a => a.op === op).length;
  return { actions, summary: { create: count('create'), update: count('update'), delete: count('delete'), noop: count('noop'), errors: count('error') } };
}

export function apply(home, resources, revisionHash, secrets) {
  const root = home.root; fs.mkdirSync(root, { recursive: true });
  const p = plan(home, resources, secrets);
  if (p.summary.errors) throw new Error('plan has errors: ' + p.actions.filter(a => a.op === 'error').map(a => `${a.key}: ${a.note}`).join('; '));
  home.saveJson('state/journal.json', { revision: revisionHash, started: new Date().toISOString(), actions: p.actions.filter(a => a.op !== 'noop').map(a => `${a.op} ${a.key}`) });
  const managed = home.json('state/managed.json', {}), byKey = new Map(resources.map(r => [r.key, r])), done = [];
  for (const a of p.actions) {
    if (a.op === 'create' || a.op === 'update' || (a.op === 'noop' && !managed[a.key])) {
      const r = byKey.get(a.key);
      DRIVERS[r.json.resource].apply(root, r.json, secrets);
      managed[a.key] = { kind: r.json.resource, digest: DRIVERS[r.json.resource].digest(r.json, secrets), revision: revisionHash, ...specOf(r.json) };
      if (a.op !== 'noop') done.push(a);
    } else if (a.op === 'delete') {
      DRIVERS[managed[a.key].kind].remove(root, managed[a.key]);
      delete managed[a.key]; done.push(a);
    } else if (a.op === 'keep') { delete managed[a.key]; }
    home.saveJson('state/managed.json', managed);
  }
  home.saveJson('state/applied.json', { revision: revisionHash, time: new Date().toISOString() });
  fs.rmSync(path.join(home.dir, 'state/journal.json'), { force: true });
  return { ...p, done };
}
export const interrupted = (home) => home.json('state/journal.json', null);
