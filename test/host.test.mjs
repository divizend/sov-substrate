// Host convergence with the real code paths and stub system tools (nft, caddy, knotc,
// systemd-analyze, systemctl, apt-get, dpkg-query) that log calls and can reject input.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { Home } from '../src/home.mjs';
import { compileSource, names, resolver } from '../src/piece.mjs';
import { addStandardPieces, standardPieceFiles } from '../src/stdlib.mjs';
import { compileSystem } from '../src/system.mjs';
import { parseExpr, evaluate, makeCtx, toJson } from '../src/lang.mjs';
import { pushBundle, receive, BOOTSTRAP, runtimeTarball, parseTarget, remoteShell } from '../src/host.mjs';
import { hostOps } from '../src/hostexec.mjs';
import * as C from '../src/crypto.mjs';

const POSIX = process.platform === 'win32' ? 'hosts are Linux machines; these tests use POSIX shell stubs' : false;
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'sov-host-'));
const sysOf = (home, src) => compileSystem(src, home.store, (x) => toJson(evaluate(parseExpr(x, names(home.store)), {}, makeCtx({ resolve: resolver(home.store) }))));
const SYSTEM = (email) => `(system box
  (use pages content/pages (set siteTitle "Box") (set notes (list (record (title "Hi") (text "there")))))
  (use site web/static-site (set host "box.example"))
  (use fw net/firewall (set allow (list (record (port 443) (proto "tcp") (comment "https")))))
  (use edge edge/caddy (set acmeEmail ${JSON.stringify(email)}) (set sites (list "box.example")))
  (use backup ops/backup-timer (set backupDir "/srv/backup"))
  (use notify ops/notify (set secretName "ntfy"))
  (wire pages.pages site.pages)
  (grant site "fs.write:var/www/box.example/**" "http.serve:box.example")
  (grant fw "fs.write:etc/nftables.conf" "pkg.install:nftables" "service.manage:nftables")
  (grant edge "fs.write:etc/caddy/Caddyfile" "pkg.install:caddy" "service.manage:caddy")
  (grant backup "fs.write:etc/systemd/system/**" "service.manage:sov-backup.timer")
  (grant notify "fs.write:etc/sov/notify-url" "secret.read:ntfy"))`;

function stubs() {
  const dir = tmp(), bin = path.join(dir, 'bin'), log = path.join(dir, 'calls.log'), pk = path.join(dir, 'pkgs'), act = path.join(dir, 'active');
  fs.mkdirSync(bin); fs.writeFileSync(pk, ''); fs.writeFileSync(act, '');
  const S = (name, body) => fs.writeFileSync(path.join(bin, name), `#!/bin/sh\necho "${name} $*" >> ${log}\n${body}\n`, { mode: 0o755 });
  S('nft', 'grep -q "policy drop" "$3"');
  S('caddy', 'if grep -q INVALID "$3"; then echo "Error: invalid email" >&2; exit 1; fi');
  S('systemd-analyze', 'exit 0');
  S('dpkg-query', `grep -qx "$3" ${pk} && echo "install ok installed" || exit 1`);
  S('apt-get', `[ "$1" = install ] && echo "$4" >> ${pk}; exit 0`);
  S('systemctl', `case "$1" in is-active) grep -qx "$3" ${act};; reload-or-restart) echo "$2" >> ${act};; *) exit 0;; esac`);
  return { env: { PATH: `${bin}:${process.env.PATH}` }, log, calls: () => fs.existsSync(log) ? fs.readFileSync(log, 'utf8').trim().split('\n') : [], reset: () => fs.rmSync(log, { force: true }) };
}

async function setup() {
  const { home: owner, identity: id } = Home.init(path.join(tmp(), 'owner'), 'owner passphrase');
  await addStandardPieces(owner.store);
  const root = tmp();
  const { home: host, identity: hid } = Home.hostInit(path.join(tmp(), 'host'), id.did, { root });
  owner.saveJson('config.json', { ...owner.config(), hosts: { box: { target: 'local:' + host.dir, did: hid.did, encPub: C.b64u(hid.encPub) } } });
  return { owner, id, host, root };
}

test('a host verifies the pushed graph, installs packages, validates configs before installing them, and starts services', { skip: POSIX }, async () => {
  const { owner, id, host, root } = await setup(), st = stubs(), opts = { hostOpts: { host: hostOps(st.env) } };
  owner.commit(id, sysOf(owner, SYSTEM('ops@box.example')), 'genesis', { secrets: owner.sealSecrets({ ntfy: 'https://ntfy.example/t' }) });
  const r = receive(host, pushBundle(owner), opts);
  assert.equal(r.revision, 1);
  const calls = st.calls();
  assert.ok(calls.includes('apt-get install -y -qq nftables') && calls.includes('apt-get install -y -qq caddy'));
  assert.ok(calls.some(c => /^nft -c -f .*\.sov-staging\/nftables.conf$/.test(c)), 'nftables validated on a staged copy');
  assert.ok(calls.some(c => /^caddy validate --config .*\.sov-staging\/Caddyfile/.test(c)));
  assert.ok(calls.indexOf('apt-get install -y -qq caddy') < calls.findIndex(c => c.startsWith('caddy validate')), 'package before validation');
  for (const u of ['nftables', 'caddy', 'sov-backup.timer']) assert.ok(calls.includes(`systemctl reload-or-restart ${u}`), u);
  assert.ok(calls.includes('systemctl daemon-reload'));
  assert.equal(fs.readFileSync(path.join(root, 'etc/sov/notify-url'), 'utf8'), 'https://ntfy.example/t');
  assert.equal(fs.statSync(path.join(root, 'etc/sov/notify-url')).mode & 0o777, 0o600);
  assert.match(fs.readFileSync(path.join(root, 'var/www/box.example/index.html'), 'utf8'), /<h1>Box<\/h1>/);
  st.reset();
  const again = receive(host, pushBundle(owner), opts);
  assert.deepEqual(again.done, []); assert.ok(!st.calls().some(c => c.includes('reload-or-restart')), 'unchanged: nothing reloaded');
});

test('an invalid configuration is rejected by the real validator and the live file stays', { skip: POSIX }, async () => {
  const { owner, id, host, root } = await setup(), st = stubs(), opts = { hostOpts: { host: hostOps(st.env) } };
  owner.commit(id, sysOf(owner, SYSTEM('ops@box.example')), 'genesis', { secrets: owner.sealSecrets({ ntfy: 'x' }) });
  receive(host, pushBundle(owner), opts);
  const live = fs.readFileSync(path.join(root, 'etc/caddy/Caddyfile'), 'utf8');
  owner.commit(id, sysOf(owner, SYSTEM('INVALID')), 'broken edit');
  st.reset();
  assert.throws(() => receive(host, pushBundle(owner), opts), /caddy validate .* failed: Error: invalid email/);
  assert.equal(fs.readFileSync(path.join(root, 'etc/caddy/Caddyfile'), 'utf8'), live);
  assert.ok(!st.calls().includes('systemctl reload-or-restart caddy'));
  assert.ok(fs.existsSync(path.join(host.dir, 'state/journal.json')), 'interrupted apply is visible');
  assert.ok(!fs.existsSync(path.join(root, 'etc/caddy/.sov-staging')), 'staging cleaned up');
});

test('hosts refuse foreign owners, replays and tampered bundles', { skip: POSIX }, async () => {
  const { owner, id, host } = await setup(), st = stubs(), opts = { hostOpts: { host: hostOps(st.env) } };
  owner.commit(id, sysOf(owner, SYSTEM('a@b.example')), 'one', { secrets: owner.sealSecrets({ ntfy: 'x' }) });
  const old = pushBundle(owner);
  owner.commit(id, sysOf(owner, SYSTEM('c@d.example')), 'two');
  receive(host, pushBundle(owner), opts);
  assert.throws(() => receive(host, old, opts), /rollback attempt/);
  const t = pushBundle(owner); const [h] = Object.keys(t.objects).filter(k => t.objects[k].type === 'sov/system'); t.objects[h].name = 'evil';
  assert.throws(() => receive(host, t, opts), /does not match its hash/);
  const { home: stranger, identity: sid } = Home.init(path.join(tmp(), 's'), 'stranger passphrase');
  await addStandardPieces(stranger.store);
  stranger.commit(sid, sysOf(stranger, SYSTEM('e@f.example')), 'takeover');
  assert.throws(() => receive(host, pushBundle(stranger), opts), /belongs to/);
});

test('CLI over the local transport: enrol, push, converge (no system tools needed)', async () => {
  const dir = tmp(), env = { ...process.env, SOV_PASSPHRASE: 'owner passphrase' }, sov = (...a) => spawnSync(process.execPath, [new URL('../bin/sov', import.meta.url).pathname, ...a], { env, encoding: 'utf8' });
  assert.equal(sov('--home', `${dir}/o`, 'init').status, 0);
  const did = sov('--home', `${dir}/o`, 'whoami').stdout.trim();
  fs.writeFileSync(`${dir}/s.sov`, `(system tiny (use pages content/pages (set siteTitle "T") (set notes (list-of (record (title string) (text string))))) (use site web/static-site (set host "t.example")) (wire pages.pages site.pages) (grant site "fs.write:var/www/t.example/**" "http.serve:t.example"))`);
  const added = sov('--home', `${dir}/o`, 'add', ...standardPieceFiles()); assert.equal(added.status, 0, added.stderr);
  assert.equal(sov('--home', `${dir}/o`, 'apply', `${dir}/s.sov`).status, 0);
  assert.equal(sov('--home', `${dir}/h`, 'host-init', '--owner', did, '--root', `${dir}/hostroot`).status, 0);
  const add = sov('--home', `${dir}/o`, 'host', 'add', 'box', `local:${dir}/h`); assert.equal(add.status, 0, add.stderr);
  const push = sov('--home', `${dir}/o`, 'push', 'box'); assert.equal(push.status, 0, push.stderr);
  assert.match(push.stdout, /verified and applied revision 1/);
  assert.match(fs.readFileSync(`${dir}/hostroot/var/www/t.example/index.html`, 'utf8'), /<h1>T<\/h1>/);
});

test('bootstrap script: installs the runtime when Node >= 22 is present (download path not exercised here)', { skip: POSIX }, async () => {
  const prefix = tmp();
  const out = remoteShell(parseTarget('local:' + prefix), BOOTSTRAP, runtimeTarball(), { PREFIX: path.join(prefix, 'opt'), BIN: path.join(prefix, 'bin'), SOV_VERSION: 'v1' });
  assert.match(out, /sov v1 installed/);
  assert.equal(fs.readFileSync(path.join(prefix, 'opt', 'current'), 'utf8'), 'v1');
  // a later push replaces the server's runtime with the owner's version, keeping the previous one
  const { UPGRADE } = await import('../src/host.mjs');
  const up = spawnSync('sh', ['-c', UPGRADE.replace('/usr/local/bin/sov', path.join(prefix, 'bin', 'sov2'))], { input: runtimeTarball(), env: { ...process.env, PREFIX: path.join(prefix, 'opt'), SOV_VERSION: 'v2' }, encoding: 'utf8' });
  assert.equal(up.status, 0, up.stderr); assert.match(up.stdout, /sov v2 active on this server \(previous: v1\)/);
  assert.deepEqual(fs.readdirSync(path.join(prefix, 'opt', 'versions')).sort(), ['v1', 'v2']);
  const r = spawnSync(path.join(prefix, 'bin/sov'), ['help'], { encoding: 'utf8' });
  assert.match(r.stdout, /sovereign computational substrate/);
});
