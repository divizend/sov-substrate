import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import http from 'node:http';
const get = (port, p, host) => new Promise((res, rej) => http.get({ host: '127.0.0.1', port, path: p, headers: { host } }, (r) => { let b = ''; r.on('data', d => b += d).on('end', () => res({ status: r.statusCode, body: b })); }).on('error', rej));
import { Store } from '../src/store.mjs';
import { compileHydra } from '../src/hydra.mjs';
import { runTests } from '../src/piece.mjs';
import { evaluate, makeCtx } from '../src/lang.mjs';
import { resolver } from '../src/piece.mjs';
import { start } from '../src/start.mjs';
import { Home } from '../src/home.mjs';

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'sov-hy-'));
const call = (s, h, args) => evaluate({ app: { ref: h }, args: args.map(lit => ({ lit })) }, {}, makeCtx({ resolve: resolver(s) }));

test('Hydra syntax as used by nalenz.org/sov: λ, let, lists, qualified references, library primitives', () => {
  const s = new Store(tmp());
  const out = compileHydra(`## demo
module demo.greet
import hydra.core.lib.strings as strings
import hydra.core.lib.lists as lists
import hydra.core.lib.logic as logic
import hydra.core.lib.equality as equality
term sep : string = ", "
term greet : string → list<string> → string = λhello.λnames.
  let shown := lists.map (λn. strings.concat2 hello n) names in
  logic.ifElse (lists.null names) "nobody" (strings.intercalate demo.greet.sep shown)
term count : list<string> → int32 = λxs. lists.foldl (λacc.λx. logic.ifElse (equality.equal x "") acc (acc)) (lists.length xs) xs`, s);
  const greet = out.find(o => o.name === 'demo.greet.greet').hash;
  assert.equal(call(s, greet, ['Hi ', ['Ada', 'Bob']]), 'Hi Ada, Hi Bob');
  assert.equal(call(s, greet, ['Hi ', []]), 'nobody');
});

test('Hydra errors are explained: wrong declared type, unsupported primitive, unknown name', () => {
  assert.throws(() => compileHydra('module m\nimport hydra.core.lib.strings as strings\nterm x : int32 = "a"', new Store(tmp())), /declared int but the definition has type string/);
  assert.throws(() => compileHydra('module m\nimport hydra.core.lib.lists as lists\nterm x : list<string> → string = λl. lists.head l', new Store(tmp())), /lists.head is not supported/);
  assert.throws(() => compileHydra('module m\nterm x : string = y', new Store(tmp())), /unknown name y/);
});

test('the website is a Hydra piece whose own tests pass', () => {
  const s = new Store(tmp());
  const out = compileHydra(fs.readFileSync(new URL('../website/site.hydra', import.meta.url), 'utf8'), s);
  const piece = s.get(out.find(o => o.kind === 'sov/piece').hash);
  assert.equal(piece.name, 'site/sov-website'); assert.deepEqual(Object.keys(piece.inputs), ['host']);
  const r = runTests(piece, s); assert.equal(r.length, 3); assert.ok(r.every(t => t.ok), JSON.stringify(r));
});

test('sov start (non-interactive) creates a home, a recovery sheet with 3 working codes, and a starter site', async () => {
  const dir = tmp(); process.env.SOV_NAME = 'Ada'; process.env.SOV_PASSPHRASE = 'a long secret sentence';
  try { await start({ home: path.join(dir, '.sov'), sheetDir: dir, noServe: true }); } finally { delete process.env.SOV_NAME; delete process.env.SOV_PASSPHRASE; }
  const sheet = fs.readFileSync(path.join(dir, 'sov-recovery-sheet.html'), 'utf8');
  const codes = [...sheet.matchAll(/sov-share:[^<\s]+/g)].map(m => m[0]);
  assert.equal(codes.length, 3);
  if (process.platform !== 'win32') assert.equal(fs.statSync(path.join(dir, 'sov-recovery-sheet.html')).mode & 0o777, 0o600);
  assert.match(fs.readFileSync(path.join(dir, '.sov/world/var/www/localhost/index.html'), 'utf8'), /Ada&#39;s place/);
  const { recoverSeed, identityFromSeed } = await import('../src/crypto.mjs');
  assert.equal(identityFromSeed(recoverSeed([codes[2], codes[0]])).did, new Home(path.join(dir, '.sov')).config().did);
});

test('sov site serves the website and a health check', async () => {
  const port = 18000 + Math.floor(Math.random() * 1000);
  const p = spawn(process.execPath, [new URL('../bin/sov', import.meta.url).pathname, 'site', '--host', 'sov.example', '--port', String(port), '--home', path.join(tmp(), 'h')], { env: { ...process.env, SOV_PASSPHRASE: 'website passphrase' } });
  try {
    for (let i = 0; i < 50; i++) { try { await fetch(`http://127.0.0.1:${port}/.sov/health`); break; } catch { await new Promise(r => setTimeout(r, 100)); } }
    assert.match((await get(port, '/', 'sov.example')).body, /Your own corner of the internet/);
    assert.equal((await get(port, '/start', 'sov.example')).status, 200);
    assert.equal((await get(port, '/', 'other.example')).status, 404);
    assert.equal((await (await fetch(`http://127.0.0.1:${port}/.sov/health`)).json()).ok, true);
  } finally { p.kill(); }
});

test('the same source gives the same object ids with Windows (CRLF) and Unix (LF) line endings', async () => {
  const { compileSource } = await import('../src/piece.mjs');
  const src = fs.readFileSync(new URL('../pieces/web.sov', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  const a = compileSource(src, new Store(tmp())).map(o => o.hash), b = compileSource(src.replace(/\n/g, '\r\n'), new Store(tmp())).map(o => o.hash);
  assert.deepEqual(a, b);
  const h = fs.readFileSync(new URL('../website/site.hydra', import.meta.url), 'utf8').replace(/\r\n/g, '\n');
  assert.deepEqual(compileHydra(h, new Store(tmp())).map(o => o.hash), compileHydra(h.replace(/\n/g, '\r\n'), new Store(tmp())).map(o => o.hash));
});

test('the runtime archive for hosts is built in Node and unpacks with a standard tar', { skip: process.platform === 'win32' && 'uses the system tar to check the archive' }, async () => {
  const { runtimeTarball } = await import('../src/host.mjs');
  const { spawnSync } = await import('node:child_process');
  const dir = tmp(); fs.writeFileSync(path.join(dir, 'rt.tgz'), runtimeTarball());
  assert.equal(spawnSync('tar', ['-xzf', 'rt.tgz'], { cwd: dir }).status, 0);
  assert.ok(fs.existsSync(path.join(dir, 'website/site.hydra')) && fs.existsSync(path.join(dir, 'src/cli.mjs')));
  assert.equal(fs.statSync(path.join(dir, 'bin/sov')).mode & 0o111, 0o111);
});
