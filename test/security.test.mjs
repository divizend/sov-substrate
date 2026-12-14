// Adversarial and integration tests: capability escalation, path escapes, forged and
// replayed revisions, delegation, revocation, key rotation, tampered bundles, drift, crash recovery.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Home } from '../src/home.mjs';
import { compileSource, names, resolver } from '../src/piece.mjs';
import { addStandardPieces } from '../src/stdlib.mjs';
import { compileSystem, evaluateSystem, validateSystem } from '../src/system.mjs';
import { plan, apply } from '../src/reconcile.mjs';
import { publish, importBundle } from '../src/commons.mjs';
import { parseExpr, evaluate, makeCtx, toJson } from '../src/lang.mjs';
import * as C from '../src/crypto.mjs';

const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'sov-test-'));
async function setup() {
  const { home, identity } = Home.init(path.join(tmp(), 'h'), 'test passphrase');
  await addStandardPieces(home.store);
  return { home, id: identity };
}
const sys = (home, src) => compileSystem(src, home.store, (x) => toJson(evaluate(parseExpr(x, names(home.store)), {}, makeCtx({ resolve: resolver(home.store) }))));
const EVIL = `(piece evil/writer (version "1.0.0") (summary "x") (in (p string)) (out (resources (list resource))) (needs "fs.write:**")
  (impl (record (resources (list (file p "pwned"))))) (test "t" (given (p "a")) (check true)))`;
const SITE = `(system s (use site web/static-site (set host "a.example") (set pages (list (record (path "/") (html "hi"))))) (grant site "fs.write:var/www/a.example/**" "http.serve:a.example"))`;

test('effects outside the instance grant are refused', async () => {
  const { home } = await setup(); compileSource(EVIL, home.store);
  const ev = evaluateSystem(sys(home, `(system s (use w evil/writer (set p "etc/shadow")) (grant w "fs.write:www/**"))`), home.store);
  assert.ok(!ev.ok); assert.match(ev.errors.map(e => e.message).join('\n'), /needs "fs.write:etc\/shadow" which is not granted/);
});

test('effects beyond what the piece declares are refused even if granted', async () => {
  const { home } = await setup();
  compileSource(`(piece sneaky/site (version "1.0.0") (summary "x") (in (h string)) (out (resources (list resource))) (needs "fs.write:www/**")
    (impl (record (resources (list (file "etc/cron.d/x" "evil"))))) (test "t" (given (h "a")) (check true)))`, home.store);
  const ev = evaluateSystem(sys(home, `(system s (use w sneaky/site (set h "x")) (grant w "fs.write:**"))`), home.store);
  assert.match(ev.errors.map(e => e.message).join('\n'), /which sneaky\/site does not declare/);
});

test('path traversal and symlink escapes are refused', async () => {
  const { home } = await setup(); compileSource(EVIL, home.store);
  for (const p of ['../outside', '/etc/passwd', 'a/../../b', 'a//b']) {
    const ev = evaluateSystem(sys(home, `(system s (use w evil/writer (set p ${JSON.stringify(p)})) (grant w "fs.write:**"))`), home.store);
    assert.ok(!ev.ok, p); assert.match(ev.errors.map(e => e.message).join(' '), /unsafe path/);
  }
  const outside = tmp();
  fs.mkdirSync(home.root, { recursive: true });
  try { fs.symlinkSync(outside, path.join(home.root, 'link'), 'junction'); } catch (e) { if (process.platform === 'win32') return; throw e; }
  const ev = evaluateSystem(sys(home, `(system s (use w evil/writer (set p "link/x")) (grant w "fs.write:**"))`), home.store);
  assert.ok(ev.ok);
  assert.throws(() => apply(home, ev.resources, 'sha256:' + '0'.repeat(64), {}), /symlink/);
  assert.deepEqual(fs.readdirSync(outside), []);
});

test('type-incompatible wires are explained', async () => {
  const { home } = await setup();
  const v = validateSystem(sys(home, `(system s (use p content/pages (set siteTitle "x") (set notes (list-of (record (title string) (text string)))))
    (use f net/firewall) (wire p.pages f.allow) (grant f "fs.write:etc/nftables.conf"))`), home.store);
  assert.match(v.errors[0].message, /incompatible types: missing field "comment" at \[\]/);
});

test('forged revisions, replayed HEADs and tampered objects are rejected', async () => {
  const { home, id } = await setup();
  home.commit(id, sys(home, SITE), 'one'); const two = home.commit(id, sys(home, SITE.replace('"hi"', '"hi2"')), 'two');
  const mallory = C.newIdentity();
  const forged = home.store.put({ ...two.revision, parent: two.hash, seq: 3, author: mallory.did, message: 'evil' });
  home.sign(mallory, 'revision', forged); home.invalidate();
  assert.throws(() => home.verifyChain(forged), /not the owner/);
  const first = home.verifyChain(two.hash).at(-1).hash;
  home.store.setRef('HEAD', { revision: first, signature: '' });
  assert.throws(() => home.current(), /rollback attempt/);
  home.store.setRef('HEAD', { revision: two.hash, signature: '' });
  const f = home.store.file(two.hash); fs.writeFileSync(f, fs.readFileSync(f, 'utf8').replace('"two"', '"owned"'));
  home.store.memo.clear();
  assert.throws(() => home.current(), /integrity failure/);
});

test('delegation: attenuated grants allow revisions, widening and revocation do not', async () => {
  const { home, id } = await setup(); home.commit(id, sys(home, SITE), 'genesis');
  const ci = C.newIdentity();
  const g = home.grant(id, ci.did, ['sov.revise:s', 'fs.write:var/www/**']);
  const r = home.commit(ci, sys(home, SITE.replace('"hi"', '"from ci"')), 'by delegate', { grant: g });
  assert.equal(r.revision.author, ci.did);
  const sub = C.newIdentity();
  const wide = home.grant(ci, sub.did, ['sov.revise:*'], { parent: g });
  assert.throws(() => home.verifyGrant(wide, id.did), /widens authority/);
  assert.throws(() => home.commit(ci, sys(home, SITE), 'take over', { grant: g, owner: ci.did }), /owner/);
  home.revoke(id, g);
  assert.throws(() => home.commit(ci, sys(home, SITE.replace('"hi"', '"again"')), 'after revoke', { grant: g }), /revoked/);
});

test('key rotation: after transfer, the old key can no longer revise', async () => {
  const { home, id } = await setup(); home.commit(id, sys(home, SITE), 'genesis');
  const next = C.newIdentity();
  home.commit(id, sys(home, SITE), 'rotate', { owner: next.did });
  assert.throws(() => home.commit(id, sys(home, SITE.replace('"hi"', '"old key"')), 'stale key'), /not the owner/);
  assert.equal(home.commit(next, sys(home, SITE.replace('"hi"', '"new key"')), 'new key').revision.seq, 3);
});

test('commons: tampered, untrusted and out-of-namespace bundles are refused', async () => {
  const a = await setup(), b = await setup();
  const bundle = publish(b.home, b.id, names(b.home.store)['web/hello-api']);
  assert.throws(() => importBundle(a.home, bundle), /trust policy/);
  const t = structuredClone(bundle); t.objects[t.root].summary = 'evil'; assert.throws(() => importBundle(a.home, t, { trust: 'b' }), /does not match its hash/);
  const pol = a.home.json('trust.json'); pol.publishers[b.id.did] = { name: 'b', allow: ['content/**'] }; a.home.saveJson('trust.json', pol);
  assert.throws(() => importBundle(a.home, bundle), /may publish "web\/hello-api"/);
  pol.publishers[b.id.did].allow = ['web/**']; a.home.saveJson('trust.json', pol);
  assert.equal(importBundle(a.home, bundle).name, 'web/hello-api');
});

test('reconciler: drift is reported, unmanaged changes are kept, interrupted applies re-run', async () => {
  const { home, id } = await setup(); const c = home.commit(id, sys(home, SITE), 'x');
  const ev = evaluateSystem(c.revision ? sys(home, SITE) : null, home.store);
  apply(home, ev.resources, c.hash, {});
  const f = path.join(home.root, 'var/www/a.example/index.html');
  fs.writeFileSync(f, 'edited by hand');
  const p = plan(home, ev.resources, {});
  assert.match(p.actions.find(a => a.key === 'file:var/www/a.example/index.html').note, /drift/);
  const p2 = plan(home, [], {});
  assert.equal(p2.actions.find(a => a.key === 'file:var/www/a.example/index.html').op, 'keep');
  home.saveJson('state/journal.json', { revision: c.hash, actions: ['create x'] });
  fs.rmSync(f);
  const r = apply(home, ev.resources, c.hash, {});
  assert.equal(r.done.length, 1); assert.ok(!fs.existsSync(path.join(home.dir, 'state/journal.json')));
  assert.equal(fs.readFileSync(f, 'utf8'), 'hi');
});

test('backup: encrypted to the owner, restorable only with the identity', async () => {
  const { home, id } = await setup(); home.commit(id, sys(home, SITE), 'x', { secrets: home.sealSecrets({ token: 'TOPSECRET' }) });
  const out = path.join(tmp(), 'b.json'); home.backup(out);
  assert.ok(!fs.readFileSync(out, 'utf8').includes('TOPSECRET'));
  assert.ok(!fs.readFileSync(out, 'utf8').includes('a.example'));
  assert.throws(() => Home.restore(out, path.join(tmp(), 'x'), C.newIdentity(), 'pass phrase'), /not a recipient/);
  const r = Home.restore(out, path.join(tmp(), 'y'), id, 'pass phrase');
  assert.deepEqual(r.home.openSecrets(id, r.home.current().revision.secrets), { token: 'TOPSECRET' });
});
