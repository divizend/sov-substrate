// Reconciler: compares desired resources (from evaluating the signed system graph)
// with observed state, shows a plan, and applies it through small drivers.
// Every apply is journaled first, so an interrupted apply is detected and re-run.
// In host mode (a home created by `sov host-init`) packages are installed, files with a
// known validator are validated by the real tool before replacing the live file, and
// services are enabled and reloaded. Elsewhere those resources are recorded only.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { sha256hex, canonical } from './canon.mjs';
import { writeAtomic } from './store.mjs';
import { safeRelPath } from './caps.mjs';
import { hostOps } from './hostexec.mjs';

// Resolve a relative path inside root, refusing escapes and symlinked components.
export function inside(root, rel) {
  if (!safeRelPath(rel)) throw new Error(`unsafe path ${JSON.stringify(rel)}`);
  const abs = path.join(root, rel);
  if (!abs.startsWith(root.endsWith(path.sep) ? root : root + path.sep)) throw new Error(`path escapes root: ${rel}`);
  let cur = root;
  for (const seg of rel.split('/')) {
    cur = path.join(cur, seg);
    try { if (fs.lstatSync(cur).isSymbolicLink()) throw new Error(`refusing to follow symlink ${path.relative(root, cur)}`); }
    catch (e) { if (e.code === 'ENOENT') break; throw e; }
  }
  return abs;
}
const fileDigest = (abs) => { try { return sha256hex(fs.readFileSync(abs)); } catch { return null; } };

// Write a file; on hosts, validate a staged copy with the owning tool first.
function installFile(x, rel, content, mode) {
  const abs = inside(x.root, rel);
  const validate = x.host?.validatorFor(rel);
  if (!validate) return writeAtomic(abs, content, mode);
  const stage = path.join(path.dirname(abs), '.sov-staging'), staged = path.join(stage, path.basename(abs));
  fs.mkdirSync(stage, { recursive: true, mode: 0o700 });
  try {
    writeAtomic(staged, content, mode);
    validate(staged);
    fs.renameSync(staged, abs);
  } finally { fs.rmSync(stage, { recursive: true, force: true }); }
}

const DRIVERS = {
  file: {
    digest: (r) => sha256hex(Buffer.from(r.content)),
    observe: (x, r) => fileDigest(inside(x.root, r.path)),
    apply: (x, r) => installFile(x, r.path, r.content, 0o644),
    remove: (x, m) => fs.rmSync(inside(x.root, m.path), { force: true }),
  },
  'secret-file': {
    digest: (r, x) => x.secrets && r.secret in x.secrets ? sha256hex(Buffer.from(x.secrets[r.secret])) : 'sealed',
    observe: (x, r) => fileDigest(inside(x.root, r.path)),
    apply: (x, r) => { if (!x.secrets || !(r.secret in x.secrets)) throw new Error(`secret ${r.secret} unavailable`); installFile(x, r.path, x.secrets[r.secret], 0o600); },
    remove: (x, m) => fs.rmSync(inside(x.root, m.path), { force: true }),
  },
  dir: {
    digest: () => 'dir',
    observe: (x, r) => { try { return fs.statSync(inside(x.root, r.path)).isDirectory() ? 'dir' : null; } catch { return null; } },
    apply: (x, r) => fs.mkdirSync(inside(x.root, r.path), { recursive: true }),
    remove: (x, m) => { try { fs.rmdirSync(inside(x.root, m.path)); } catch { /* not empty: leave it */ } },
  },
  'git-repo': {
    digest: (r) => sha256hex(Buffer.from(r.description)),
    observe: (x, r) => { const d = inside(x.root, `git/${r.name}.git`); return fs.existsSync(path.join(d, 'HEAD')) ? fileDigest(path.join(d, 'description')) : null; },
    apply: (x, r) => {
      const d = inside(x.root, `git/${r.name}.git`);
      if (!fs.existsSync(path.join(d, 'HEAD'))) execFileSync('git', ['init', '--bare', '-q', '-b', 'main', d], { timeout: 15000, stdio: 'pipe', env: { PATH: process.env.PATH, HOME: x.root } });
      writeAtomic(path.join(d, 'description'), r.description);
    },
    remove: () => { throw new Error('refusing to delete a git repository automatically; remove it by hand'); },
  },
  package: {
    digest: () => 'installed',
    observe: (x, r, m) => x.host ? (x.host.packageInstalled(r.name) ? 'installed' : null) : m?.digest ?? null,
    apply: (x, r) => { if (x.host) x.host.installPackage(r.name); },
    remove: () => { /* packages are never removed automatically */ },
  },
  service: {
    // A service's digest covers its unit name and the content of the files it reads,
    // so a changed configuration file causes a reload.
    digest: (r, x) => sha256hex(r.unit + '\n' + r.files.map(f => x.fileDigests.get(f) ?? fileDigest(path.join(x.root, f)) ?? 'missing').join('\n')),
    observe: (x, r, m) => (x.host && !x.host.serviceActive(r.unit)) ? null : m?.digest ?? null,
    apply: (x, r) => { if (x.host) x.host.activateService(r.unit, r.files.some(f => f.startsWith('etc/systemd/')) || /\.(timer|service|socket|path)$/.test(r.unit)); },
    remove: (x, m) => { if (x.host) x.host.stopService(m.unit); },
  },
};
// Logical resources live only in sov's own state (served or checked by sov itself).
const logical = { digest: (r) => sha256hex(canonical(r)), observe: (_x, _r, m) => m?.digest ?? null, apply: () => {}, remove: () => {} };
for (const k of ['route', 'handler', 'probe']) DRIVERS[k] = logical;
const RANK = { package: 0, dir: 1, file: 2, 'secret-file': 2, 'git-repo': 3, service: 4, route: 5, handler: 5, probe: 5 };

const specOf = (r) => { const { content, fn, ...rest } = r; return rest; };
function context(home, resources, secrets, opts = {}) {
  const cfg = home.config();
  const fileDigests = new Map();
  for (const r of resources) {
    if (r.json.resource === 'file') fileDigests.set(r.json.path, sha256hex(Buffer.from(r.json.content)));
    if (r.json.resource === 'secret-file' && secrets && r.json.secret in secrets) fileDigests.set(r.json.path, sha256hex(Buffer.from(secrets[r.json.secret])));
  }
  return { root: home.root, secrets, fileDigests, host: cfg.hostMode ? (opts.host || hostOps()) : null };
}

export function plan(home, resources, secrets, opts) {
  const x = context(home, resources, secrets, opts), managed = home.json('state/managed.json', {}), actions = [];
  const desired = new Map(resources.map(r => [r.key, r]));
  for (const r of resources) {
    const d = DRIVERS[r.json.resource], digest = d.digest(r.json, x), m = managed[r.key];
    let observed; try { observed = d.observe(x, r.json, m); } catch (e) { actions.push({ op: 'error', key: r.key, note: e.message }); continue; }
    const base = { key: r.key, kind: r.json.resource, instance: r.instance, piece: r.pieceName, caps: r.caps, digest };
    const hostOnly = !x.host && (r.json.resource === 'service' || r.json.resource === 'package') ? 'recorded here; realised on hosts' : undefined;
    if (digest === 'sealed') actions.push({ ...base, op: 'unknown', note: 'secret not available: set it with sov secret-set, or unlock' });
    else if (observed === null) actions.push({ ...base, op: 'create', note: hostOnly });
    else if (observed !== digest) actions.push({ ...base, op: 'update', note: m && observed !== m.digest && RANK[r.json.resource] < 4 ? 'changed outside sov (drift); will be overwritten' : hostOnly });
    else actions.push({ ...base, op: 'noop' });
  }
  for (const [key, m] of Object.entries(managed)) if (!desired.has(key)) {
    let observed = null; try { observed = DRIVERS[m.kind].observe(x, m, m); } catch { /* treat as gone */ }
    if (observed !== null && observed !== m.digest && (m.kind === 'file' || m.kind === 'secret-file')) actions.push({ op: 'keep', key, kind: m.kind, note: 'no longer declared, but changed outside sov: left in place' });
    else actions.push({ op: 'delete', key, kind: m.kind, risk: m.kind === 'git-repo' ? 'destructive: needs manual removal' : m.kind === 'service' ? 'stops the service' : m.kind === 'package' ? undefined : 'removes data', note: m.kind === 'package' ? 'packages are left installed' : undefined });
  }
  actions.sort((a, b) => (a.op === 'delete') - (b.op === 'delete') || (RANK[a.kind] ?? 9) - (RANK[b.kind] ?? 9));
  const count = (op) => actions.filter(a => a.op === op).length;
  return { actions, hostMode: !!x.host, summary: { create: count('create'), update: count('update'), delete: count('delete'), noop: count('noop'), errors: count('error') } };
}

export function apply(home, resources, revisionHash, secrets, opts) {
  const x = context(home, resources, secrets, opts);
  fs.mkdirSync(x.root, { recursive: true });
  const p = plan(home, resources, secrets, opts);
  if (p.summary.errors) throw new Error('plan has errors: ' + p.actions.filter(a => a.op === 'error').map(a => `${a.key}: ${a.note}`).join('; '));
  home.saveJson('state/journal.json', { revision: revisionHash, started: new Date().toISOString(), actions: p.actions.filter(a => a.op !== 'noop').map(a => `${a.op} ${a.key}`) });
  const managed = home.json('state/managed.json', {}), byKey = new Map(resources.map(r => [r.key, r])), done = [];
  for (const a of p.actions) {
    if (a.op === 'create' || a.op === 'update' || (a.op === 'noop' && !managed[a.key])) {
      const r = byKey.get(a.key), d = DRIVERS[r.json.resource];
      try { d.apply(x, r.json); }
      catch (e) { const err = new Error(`${a.key}: ${e.message}`); err.partial = done; throw err; }
      managed[a.key] = { kind: r.json.resource, digest: d.digest(r.json, x), revision: revisionHash, ...specOf(r.json) };
      if (a.op !== 'noop') done.push(a);
    } else if (a.op === 'delete') {
      DRIVERS[managed[a.key].kind].remove(x, managed[a.key]);
      delete managed[a.key]; done.push(a);
    } else if (a.op === 'keep') { delete managed[a.key]; }
    home.saveJson('state/managed.json', managed);
  }
  home.saveJson('state/applied.json', { revision: revisionHash, time: new Date().toISOString() });
  fs.rmSync(path.join(home.dir, 'state/journal.json'), { force: true });
  return { ...p, done };
}
export const interrupted = (home) => home.json('state/journal.json', null);
