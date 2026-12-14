// Self-update against a local stand-in for GitHub: real git commits, real `git archive`
// output (what codeload serves) and real tree hashes from `git ls-tree`.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import http from 'node:http';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'sov-upd-'));
const git = (cwd, ...a) => execFileSync('git', a, { cwd, encoding: 'utf8', env: { ...process.env, GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@t', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@t' } }).trim();
const hasGit = spawnSync('git', ['--version']).status === 0;

// A git repo holding this checkout's runtime, with a fake "GitHub" in front of it.
async function fakeGitHub() {
  const dir = tmp();
  git(dir, 'init', '-q', '-b', 'main');
  for (const e of ['bin', 'src', 'ui', 'pieces', 'website', 'package.json', 'LICENSE', '.gitattributes']) fs.cpSync(path.join(REPO, e), path.join(dir, e), { recursive: true });
  git(dir, 'add', '-A'); git(dir, 'commit', '-qm', 'one');
  const state = { tamper: false, compare: null };
  const server = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://x'), json = (v) => { res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(v)); };
    let m;
    if (u.pathname === '/repos/o/r/commits/main') { const sha = git(dir, 'rev-parse', 'main'); return json({ sha, commit: { tree: { sha: git(dir, 'rev-parse', 'main^{tree}') } } }); }
    if ((m = /^\/repos\/o\/r\/compare\/([0-9a-f]+)\.\.\.([0-9a-f]+)$/.exec(u.pathname))) {
      if (state.compare) return json({ status: state.compare });
      const ahead = spawnSync('git', ['merge-base', '--is-ancestor', m[1], m[2]], { cwd: dir }).status === 0;
      return json({ status: m[1] === m[2] ? 'identical' : ahead ? 'ahead' : 'diverged' });
    }
    if ((m = /^\/repos\/o\/r\/git\/trees\/([0-9a-f]+)$/.exec(u.pathname))) {
      const tree = git(dir, 'ls-tree', '-r', m[1]).split('\n').map(l => { const [meta, p] = l.split('\t'); const [mode, type, sha] = meta.split(' '); return { path: p, mode, type, sha }; });
      return json({ tree, truncated: false });
    }
    if ((m = /^\/o\/r\/tar\.gz\/([0-9a-f]+)$/.exec(u.pathname))) {
      let tgz = execFileSync('git', ['archive', '--format=tar.gz', `--prefix=r-${m[1]}/`, m[1]], { cwd: dir });
      if (state.tamper) { const zlib = require_zlib(); const t = zlib.gunzipSync(tgz); const i = t.indexOf(Buffer.from('sovereign')); t[i] ^= 1; tgz = zlib.gzipSync(t); }
      res.writeHead(200); return res.end(tgz);
    }
    res.writeHead(404); res.end();
  });
  await new Promise(r => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  return { dir, state, server, env: { SOV_UPDATE_REPO: 'o/r', SOV_UPDATE_API: base, SOV_UPDATE_CODELOAD: base } };
}
import zlibMod from 'node:zlib';
const require_zlib = () => zlibMod;
const run = (env, bin, ...a) => new Promise((resolve) => {
  const p = (async () => { const { spawn } = await import('node:child_process'); const c = spawn(process.execPath, [bin, ...a], { env: { ...process.env, ...env } }); let out = '', err = ''; c.stdout.on('data', d => out += d); c.stderr.on('data', d => err += d); c.on('close', (status) => resolve({ status, out, err })); })();
});

test('install, stay current, update forward only, refuse tampering, roll back', { skip: !hasGit && 'needs git' }, async () => {
  const gh = await fakeGitHub(), app = path.join(tmp(), 'app');
  try {
    const env = { ...gh.env, SOV_CACHE: process.env.SOV_CACHE || path.join(os.homedir(), '.cache', 'sov') };
    // fresh, verified install (what the installers run)
    let r = await run(env, path.join(REPO, 'bin', 'sov'), 'update', '--install', app);
    assert.equal(r.status, 0, r.err);
    const v1 = fs.readFileSync(path.join(app, 'current'), 'utf8').trim();
    assert.equal(v1, git(gh.dir, 'rev-parse', 'main'));
    const bin = (v) => path.join(app, 'versions', v, 'bin', 'sov');
    r = await run({ ...env, SOV_NO_AUTO_UPDATE: '1' }, bin(v1), 'version'); assert.match(r.out, new RegExp(`sov ${v1.slice(0, 7)} in `));
    r = await run(env, bin(v1), 'update'); assert.match(r.out, /up to date/);
    // a new commit on main is picked up
    fs.writeFileSync(path.join(gh.dir, 'README.md'), 'v2\n'); git(gh.dir, 'add', '-A'); git(gh.dir, 'commit', '-qm', 'two');
    const v2 = git(gh.dir, 'rev-parse', 'main');
    gh.state.tamper = true;
    r = await run(env, bin(v1), 'update'); assert.equal(r.status, 1); assert.match(r.out, /does not match the commit/);
    assert.equal(fs.readFileSync(path.join(app, 'current'), 'utf8').trim(), v1, 'tampered update leaves the installed version active');
    gh.state.tamper = false; gh.state.compare = 'diverged';
    r = await run(env, bin(v1), 'update'); assert.equal(r.status, 1); assert.match(r.out, /only moves forward/);
    gh.state.compare = null;
    r = await run(env, bin(v1), 'update'); assert.equal(r.status, 0, r.err); assert.match(r.out, new RegExp(`updated from ${v1.slice(0, 7)} to ${v2.slice(0, 7)}`));
    assert.equal(fs.readFileSync(path.join(app, 'current'), 'utf8').trim(), v2);
    r = await run(env, bin(v2), 'update', '--rollback'); assert.equal(r.status, 0, r.err);
    assert.equal(fs.readFileSync(path.join(app, 'current'), 'utf8').trim(), v1);
    // background check: runs at most daily and reports once
    const state = JSON.parse(fs.readFileSync(path.join(app, 'update.json'), 'utf8'));
    assert.equal(state.pinned, true, 'after a rollback, automatic updates pause');
  } finally { gh.server.close(); }
});
