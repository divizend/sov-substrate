// Self-update. An installed sov lives in <app>/versions/<commit>/ with <app>/current naming the
// active commit; the `sov` command reads that pointer. Updates come from the main branch of the
// GitHub repo and are only accepted when
//   1. the new commit is a descendant of the installed one (no downgrades, no rewritten history),
//   2. every file in the downloaded archive matches the git blob hash in that commit's tree, and
//      the file set is exactly the tree (content is pinned by the commit id),
//   3. the new version passes a smoke test (it runs, and fetches and verifies its Hydra kernel).
// Only then is <app>/current switched (atomic rename). The previous version is kept for rollback.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { writeAtomic } from './store.mjs';

export const REPO_SLUG = process.env.SOV_UPDATE_REPO || 'divizend/sov-substrate';
const API = process.env.SOV_UPDATE_API || 'https://api.github.com';
const CODELOAD = process.env.SOV_UPDATE_CODELOAD || 'https://codeload.github.com';
const DAY = 24 * 3600 * 1000;
const HERE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// Where this sov is installed, or null for a development checkout.
export function installation(codeDir = HERE) {
  const versions = path.dirname(codeDir);
  if (path.basename(versions) !== 'versions') return null;
  const app = path.dirname(versions);
  let current = null; try { current = fs.readFileSync(path.join(app, 'current'), 'utf8').trim(); } catch { return null; }
  return { app, version: path.basename(codeDir), current, state: path.join(app, 'update.json') };
}
const readState = (inst) => { try { return JSON.parse(fs.readFileSync(inst.state, 'utf8')); } catch { return {}; } };
const writeState = (inst, s) => writeAtomic(inst.state, JSON.stringify(s, null, 1) + '\n');

async function getJson(url) {
  const r = await fetch(url, { headers: { 'user-agent': 'sov-update', accept: 'application/vnd.github+json' }, signal: AbortSignal.timeout(30000) });
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return r.json();
}

// Unpack a codeload tar.gz in memory: path -> { data, mode } (top folder stripped).
export function readArchive(tgz) {
  const tar = zlib.gunzipSync(tgz), files = new Map();
  const str = (b) => b.toString('utf8').replace(/\0.*$/s, '');
  let off = 0, pax = null;
  while (off + 512 <= tar.length) {
    const h = tar.subarray(off, off + 512); if (h.every(b => b === 0)) break;
    const size = parseInt(str(h.subarray(124, 136)).trim() || '0', 8), type = String.fromCharCode(h[156] || 48);
    let name = str(h.subarray(0, 100)); const pre = str(h.subarray(345, 500)); if (pre) name = `${pre}/${name}`;
    const body = tar.subarray(off + 512, off + 512 + size); off += 512 + Math.ceil(size / 512) * 512;
    if (type === 'x') { const m = /\d+ path=([^\n]*)\n/.exec(body.toString('utf8')); pax = m ? m[1] : null; continue; }
    if (type === 'g') continue;
    if (pax) { name = pax; pax = null; }
    const rel = name.split('/').slice(1).join('/');
    if (type === '0' || type === '\0') files.set(rel, { data: Buffer.from(body), mode: parseInt(str(h.subarray(100, 108)) || '644', 8) });
    else if (type === '2' || type === '1') throw new Error(`refusing links in an update archive (${rel})`);
  }
  return files;
}
export const blobSha = (data) => crypto.createHash('sha1').update(`blob ${data.length}\0`).update(data).digest('hex');

// tree: [{ path, sha, mode }] from the GitHub git/trees API (blobs only)
export function verifyArchive(files, tree) {
  const want = new Map(tree.map(e => [e.path, e]));
  for (const [p, e] of want) {
    if (p.split('/').includes('..') || path.isAbsolute(p)) throw new Error(`unsafe path in tree: ${p}`);
    const f = files.get(p);
    if (!f) throw new Error(`update archive is missing ${p}`);
    if (blobSha(f.data) !== e.sha) throw new Error(`update archive does not match the commit at ${p}`);
  }
  for (const p of files.keys()) if (!want.has(p)) throw new Error(`update archive has an extra file ${p}`);
}

function install(files, tree, dir) {
  const tmp = `${dir}.tmp-${process.pid}`;
  fs.rmSync(tmp, { recursive: true, force: true });
  const exec = new Set(tree.filter(e => e.mode === '100755').map(e => e.path));
  for (const [p, f] of files) {
    const target = path.join(tmp, ...p.split('/'));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.writeFileSync(target, f.data, { mode: exec.has(p) ? 0o755 : 0o644 });
  }
  return tmp;
}

// Install or update into `app`. Returns { status, from, to, message }.
export async function update({ app, current = null, log = () => {}, force = false } = {}) {
  const head = await getJson(`${API}/repos/${REPO_SLUG}/commits/main`);
  const to = head.sha;
  if (current === to && !force) return { status: 'up-to-date', from: current, to };
  if (current && current !== to) {
    const cmp = await getJson(`${API}/repos/${REPO_SLUG}/compare/${current}...${to}`);
    if (cmp.status !== 'ahead') return { status: 'refused', from: current, to, message: `main is "${cmp.status}" relative to the installed version, not ahead of it; sov only moves forward` };
  }
  log(`downloading sov ${to.slice(0, 7)}…`);
  const treeResp = await getJson(`${API}/repos/${REPO_SLUG}/git/trees/${head.commit.tree.sha}?recursive=1`);
  if (treeResp.truncated) throw new Error('the repository tree is too large to verify');
  const tree = treeResp.tree.filter(e => e.type === 'blob');
  const r = await fetch(`${CODELOAD}/${REPO_SLUG}/tar.gz/${to}`, { headers: { 'user-agent': 'sov-update' }, signal: AbortSignal.timeout(120000) });
  if (!r.ok) throw new Error(`download failed: HTTP ${r.status}`);
  const files = readArchive(Buffer.from(await r.arrayBuffer()));
  verifyArchive(files, tree);
  log(`verified ${files.size} files against commit ${to.slice(0, 7)}`);
  const versions = path.join(app, 'versions'), dir = path.join(versions, to);
  fs.mkdirSync(versions, { recursive: true });
  if (!fs.existsSync(dir)) {
    const tmp = install(files, tree, dir);
    const smoke = spawnSync(process.execPath, [path.join(tmp, 'bin', 'sov'), 'kernel'], { encoding: 'utf8', timeout: 180000, env: { ...process.env, SOV_NO_AUTO_UPDATE: '1' } });
    if (smoke.status !== 0) { fs.rmSync(tmp, { recursive: true, force: true }); throw new Error(`the new version failed its smoke test: ${(smoke.stderr || smoke.stdout || '').trim().slice(0, 300)}`); }
    fs.renameSync(tmp, dir);
  }
  writeAtomic(path.join(app, 'current'), to + '\n');
  // keep the active and the previous version, remove older ones
  const keep = new Set([to, current].filter(Boolean));
  for (const v of fs.readdirSync(versions)) if (!keep.has(v) && /^[0-9a-f]{40}$/.test(v)) fs.rmSync(path.join(versions, v), { recursive: true, force: true });
  return { status: current ? 'updated' : 'installed', from: current, to };
}

export async function updateInstalled({ log, force, manual = false } = {}) {
  const inst = installation();
  if (!inst) return { status: 'dev', message: 'this is a development checkout; update it with git pull' };
  const s = readState(inst);
  try {
    const r = await update({ app: inst.app, current: inst.current, log, force });
    writeState(inst, { ...s, lastCheck: Date.now(), last: r, previous: r.status === 'updated' ? r.from : s.previous, notified: manual || r.status !== 'updated', pinned: manual ? false : s.pinned });
    return r;
  } catch (e) { writeState(inst, { ...s, lastCheck: Date.now(), last: { status: 'error', message: e.message } }); throw e; }
}

export function rollback() {
  const inst = installation(); if (!inst) throw new Error('not an installed sov');
  const s = readState(inst);
  if (!s.previous || !fs.existsSync(path.join(inst.app, 'versions', s.previous))) throw new Error('no previous version to go back to');
  writeAtomic(path.join(inst.app, 'current'), s.previous + '\n');
  writeState(inst, { ...s, previous: inst.current, pinned: true, notified: true });
  return { from: inst.current, to: s.previous };
}

// Called on every command: at most once a day, update in a detached background process,
// and tell the user once when a new version has been installed.
export function backgroundUpdate(notify = (m) => process.stderr.write(m + '\n')) {
  const inst = installation();
  if (!inst || process.env.SOV_NO_AUTO_UPDATE) return;
  const s = readState(inst);
  if (s.last?.status === 'updated' && !s.notified) {
    notify(`sov updated itself to ${s.last.to.slice(0, 7)} (changes: https://github.com/${REPO_SLUG}/compare/${s.last.from.slice(0, 7)}...${s.last.to.slice(0, 7)})`);
    writeState(inst, { ...s, notified: true });
  }
  if (s.pinned || (s.lastCheck && Date.now() - s.lastCheck < DAY)) return;
  writeState(inst, { ...readState(inst), lastCheck: Date.now() });
  try {
    const child = spawn(process.execPath, [path.join(HERE, 'bin', 'sov'), 'update', '--background'], { detached: true, stdio: 'ignore', env: { ...process.env, SOV_NO_AUTO_UPDATE: '1' }, windowsHide: true });
    child.on('error', () => {}); child.unref();
  } catch { /* never let an update check break a command */ }
}
