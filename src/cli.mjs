// sov command line. Every command works offline; none needs an AI or a central service.
import fs from 'node:fs';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { Home } from './home.mjs';
import { compileSource, runTests, describePiece, names, resolver } from './piece.mjs';
import { compileSystem, validateSystem, evaluateSystem, inspectSystem } from './system.mjs';
import { plan, apply, interrupted } from './reconcile.mjs';
import { publish, importBundle, search, equivalents } from './commons.mjs';
import { triples, toNTriples, datalog } from './rdf.mjs';
import { createServer } from './serve.mjs';
import { read, parseExpr, evaluate, makeCtx, toJson } from './lang.mjs';
import { compileHydra } from './hydra.mjs';
import { compileHydraFiles } from './stdlib.mjs';
import { kernel, KERNEL } from './kernel.mjs';
import { installation, update, updateInstalled, rollback, backgroundUpdate, REPO_SLUG } from './update.mjs';
import { start } from './start.mjs';
import { parseTarget, remoteSov, remoteShell, pushBundle, receive, BOOTSTRAP, runtimeTarball, runtimeVersion, syncRuntime } from './host.mjs';
import * as C from './crypto.mjs';
import { canonical } from './canon.mjs';

function parseArgs(argv) {
  const pos = [], opt = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) { const [k, v] = a.slice(2).split(/=(.*)/s); if (v !== undefined) opt[k] = v; else if (argv[i + 1] && !argv[i + 1].startsWith('--')) opt[k] = argv[++i]; else opt[k] = true; }
    else if (a === '-m') opt.m = argv[++i]; else pos.push(a);
  }
  return { pos, opt };
}
const pass = () => process.env.SOV_PASSPHRASE;
const out = (v, opt) => console.log(opt.json ? JSON.stringify(v, null, 1) : typeof v === 'string' ? v : JSON.stringify(v, null, 1));
const valueEvaluator = (store) => (x) => toJson(evaluate(parseExpr(x, names(store)), {}, makeCtx({ resolve: resolver(store) })));
const loadSystem = (home, file) => compileSystem(fs.readFileSync(file, 'utf8'), home.store, valueEvaluator(home.store));
const pieceRef = (home, ref) => { const h = ref.startsWith('sha256:') ? ref : names(home.store)[ref]; if (!h) throw new Error(`no piece or function named ${ref}`); return h; };
const fmtErrs = (errs) => errs.map(e => `  ✗ ${e.where}: ${e.message}`).join('\n');
const secretsFor = (home, rev, need) => { if (!rev?.secrets) return {}; if (!pass()) { if (need) throw new Error('system has sealed secrets: set SOV_PASSPHRASE to unlock'); return null; } return home.openSecrets(home.unlock(pass()), rev.secrets); };
function fmtPlan(p) {
  const sym = { create: '+', update: '~', delete: '-', noop: '=', keep: '!', unknown: '?', error: 'E' };
  return p.actions.filter(a => a.op !== 'noop').map(a => `  ${sym[a.op]} ${a.op.padEnd(6)} ${a.key}${a.instance ? `  [${a.instance} via ${a.piece}; needs ${a.caps.join(', ')}]` : ''}${a.note ? `  (${a.note})` : ''}${a.risk ? `  RISK: ${a.risk}` : ''}`).join('\n')
    + `\n  ${p.summary.create} to create, ${p.summary.update} to update, ${p.summary.delete} to delete, ${p.summary.noop} unchanged`;
}

const HELP = `sov — sovereign computational substrate

  New here? Type:  sov start      (sets everything up and opens your control panel)

  init [--shares N --threshold K]     create a home: identity (passphrase from SOV_PASSPHRASE) + store
  whoami                              print this home's identity (did:key)
  add FILE.hydra|FOLDER...            compile Hydra modules (official kernel) into pieces, type-check, run tests
  kernel                              fetch and verify the pinned Hydra kernel now (otherwise on first use)
  update [--rollback]                 update now (sov also updates itself daily in the background); or go back one version
  version                             installed version and where updates come from
  search WORDS [in:TYPE] [out:TYPE]   discover pieces and functions (text and type directed)
  show NAME|HASH                      a piece's interface, contracts, dependencies, source
  test NAME                           run a piece's tests
  equiv NAME [--samples N]            find duplicates: structural identity or sampled agreement
  validate SYSTEM.sov                 type/wire/capability check with explanations, no side effects
  propose SYSTEM.sov                  what would change: effects, permissions, plan (no signing)
  apply [SYSTEM.sov] [-m MSG]         sign a new revision (if a file is given) and reconcile the world
  plan                                show what apply would do for the current revision
  status                              current revision, chain verification, drift, interrupted applies
  inspect                             instances, dependencies and permissions of the current system
  log                                 the verified revision history
  rollback SEQ [-m MSG]               new signed revision whose system equals revision SEQ
  secret-set NAME                     store a secret (value from SOV_SECRET_VALUE) in the encrypted subgraph
  publish NAME --out FILE             sign an attestation and write a self-verifying bundle
  import FILE|URL [--trust NAME]      verify signature, trust policy, types and tests, then store
  grant DID CAP... [--expires ISO]    delegate attenuated authority (e.g. sov.revise:NAME)
  revoke GRANT-HASH                   revoke a delegation
  rotate                              move ownership to a fresh identity (new keystore + shares)
  backup --out FILE                   encrypted backup of the whole home to its recipients
  restore FILE --home DIR (--shares FILE | --keystore FILE)
  shares --shares N --threshold K     new Shamir recovery shares for this identity
  check                               run monitoring probes, write notifications to the outbox
  host bootstrap ssh://user@ip        install Node.js (checksum-pinned) and sov on any Linux host, create its identity
  host add NAME ssh://user@ip         enrol a host (pinned to you); secrets are re-sealed to it
  push NAME [--dry-run]               send the signed graph; the host verifies it and converges itself
  host-init --owner DID [--root /]    (on a host) create a host identity pinned to its owner
  rdf [--out FILE]                    export the store as RDF N-Triples
  query 'ATOM' [--rules FILE]         Datalog query, e.g. 'depends(?p, ?d)'
  serve [--port 8080]                 serve declared apps, the commons and the local UI (/.sov/)
  site [--host H,H2] [--port 8080]    serve the sov website (website/site.hydra) as a signed one-piece system

  --home DIR (or SOV_HOME) selects the home, default ./.sov ; --json for machine-readable output`;

export async function main(argv) {
  const { pos, opt } = parseArgs(argv);
  const cmd = pos.shift();
  const home = new Home(opt.home || process.env.SOV_HOME || '.sov');
  if (!['update', 'version', undefined, 'help', '--help', 'receive'].includes(cmd)) backgroundUpdate();
  switch (cmd) {
    case undefined: case 'help': case '--help': return out(HELP, {});
    case 'init': {
      const r = Home.init(home.dir, pass(), { shares: +opt.shares || 0, threshold: +opt.threshold || 0 });
      out({ home: home.dir, did: r.identity.did, recoveryShares: r.shares, note: r.shares.length ? `store each share separately; any ${opt.threshold} rebuild the identity` : 'no recovery shares requested' }, opt);
      return;
    }
    case 'whoami': { const c = home.config(); return opt.json ? out({ did: c.did, encPub: c.encPub, role: c.role || 'owner', owner: c.owner || c.did }, opt) : out(c.did, opt); }
    case 'host-init': {
      if (!opt.owner) throw new Error('host-init needs --owner DID (the identity allowed to change this host)');
      const r = Home.hostInit(home.dir, opt.owner, { root: opt.root || '/' });
      return out({ home: home.dir, did: r.identity.did, owner: opt.owner, root: opt.root || '/' }, opt);
    }
    case 'receive': {
      let input = ''; for await (const c of process.stdin) input += c;
      return out(receive(home, JSON.parse(input), { dryRun: !!opt['dry-run'] }), { json: true });
    }
    case 'push': {
      const h = (home.config().hosts || {})[pos[0]]; if (!h) throw new Error(`unknown host ${pos[0]} (sov host add NAME TARGET)`);
      const synced = syncRuntime(parseTarget(h.target), (m) => console.log(m)); if (synced) console.log(synced);
      const r = JSON.parse(remoteSov(parseTarget(h.target), ['receive', ...(opt['dry-run'] ? ['--dry-run'] : [])], JSON.stringify(pushBundle(home))));
      if (opt.json) return out(r, opt);
      if (r.dryRun) return console.log(`${pos[0]} would converge to revision ${r.revision}:\n${fmtPlan(r.plan)}`);
      return console.log(`${pos[0]} verified and applied revision ${r.revision}: ${r.summary.create} created, ${r.summary.update} updated, ${r.summary.delete} deleted, ${r.summary.noop} unchanged${r.done.length ? '\n  ' + r.done.join('\n  ') : ''}`);
    }
    case 'host': {
      const sub = pos.shift(), cfg = home.config();
      if (sub === 'list') return out(cfg.hosts || {}, { json: true });
      if (sub === 'bootstrap') {
        const t = parseTarget(pos[0]);
        console.log(remoteShell(t, BOOTSTRAP, runtimeTarball(), { SOV_VERSION: runtimeVersion(), ...(opt.prefix ? { PREFIX: opt.prefix, BIN: opt.bin || path.join(opt.prefix, 'bin-link') } : {}) }).trim());
        const args = ['host-init', '--owner', cfg.did, '--root', opt.root || '/', '--json'];
        const r = t.kind === 'ssh' ? JSON.parse(remoteSov(t, args)) : JSON.parse(remoteSov(t, args));
        console.log(`host identity ${r.did} created on ${t.text}, owned by you; next: sov host add NAME ${t.text}`);
        return;
      }
      if (sub === 'add') {
        const [name, target] = pos, t = parseTarget(target);
        const info = opt.did ? { did: opt.did, encPub: opt['enc-pub'], role: 'host', owner: cfg.did } : JSON.parse(remoteSov(t, ['whoami', '--json']));
        if (info.role !== 'host') throw new Error(`${target} is not a sov host`);
        if (info.owner !== cfg.did) throw new Error(`${target} is pinned to owner ${info.owner}, not to you`);
        home.saveJson('config.json', { ...cfg, hosts: { ...(cfg.hosts || {}), [name]: { target, did: info.did, encPub: info.encPub } } });
        const cur = home.current();
        if (cur?.revision.secrets) {
          const id = home.unlock(pass());
          home.commit(id, cur.system, `re-seal secrets for host ${name}`, { secrets: home.sealSecrets(home.openSecrets(id, cur.revision.secrets)) });
        }
        return console.log(`added host ${name} (${info.did.slice(0, 28)}…) at ${target}${cur?.revision.secrets ? '; secrets re-sealed so it can read them' : ''}`);
      }
      throw new Error('sov host add NAME TARGET | host list | host bootstrap TARGET');
    }
    case 'add': {
      const res = [];
      // folders stand for the .hydra files in them (Windows shells do not expand wildcards)
      const files = pos.flatMap(f => fs.statSync(f).isDirectory() ? fs.readdirSync(f).filter(x => x.endsWith('.hydra')).sort().map(x => path.join(f, x)) : [f]);
      const hydraFiles = files.filter(f => f.endsWith('.hydra')), compiled = await compileHydraFiles(hydraFiles, home.store, { log: (m) => console.error(m) });
      for (const f of files.filter(f => !f.endsWith('.hydra'))) compiled.push(...compileSource(fs.readFileSync(f, 'utf8'), home.store));
      for (const o of compiled) {
        const tests = o.kind === 'sov/piece' ? runTests(home.store.get(o.hash), home.store) : [];
        res.push({ ...o, tests: tests.length ? `${tests.filter(t => t.ok).length}/${tests.length} passed` : undefined, failures: tests.filter(t => !t.ok) });
      }
      if (opt.json) return out(res, opt);
      for (const r of res) console.log(`${r.kind === 'sov/piece' ? 'piece' : 'fn   '} ${r.name.padEnd(24)} ${r.hash.slice(0, 19)}…${r.tests ? '  tests ' + r.tests : ''}${r.failures.map(f => `\n      ✗ ${f.name}: ${f.message}`).join('')}`);
      if (res.some(r => r.failures.length)) process.exitCode = 1;
      return;
    }
    case 'search': {
      const r = search(home.store, pos.join(' '));
      if (opt.json) return out(r, opt);
      if (!r.length) return console.log('nothing found');
      for (const x of r) console.log(`${x.kind.padEnd(5)} ${x.name.padEnd(22)} ${(x.version || '').padEnd(6)} ${x.summary}\n      ${x.signature}   ${x.hash.slice(0, 19)}…`);
      return;
    }
    case 'show': { const h = pieceRef(home, pos[0]), o = home.store.get(h); return out(o.type === 'sov/piece' ? { hash: h, ...describePiece(o, home.store) } : { hash: h, ...o }, opt); }
    case 'test': { const r = runTests(home.store.get(pieceRef(home, pos[0])), home.store); out(r, opt); if (r.some(t => !t.ok)) process.exitCode = 1; return; }
    case 'equiv': return out(equivalents(home.store, pieceRef(home, pos[0]), { samples: +opt.samples || 64 }), opt);
    case 'validate': case 'propose': {
      const sys = loadSystem(home, pos[0]);
      const cur = home.current();
      const ev = evaluateSystem(sys, home.store, { secrets: secretsFor(home, cur?.revision, false) });
      const evErrors = ev.errors.filter(e => !/is sealed/.test(e.message));
      if (cmd === 'validate') {
        if (opt.json) return out({ ok: evErrors.length === 0, errors: evErrors, warnings: ev.warnings, order: ev.order }, opt);
        console.log(evErrors.length ? `✗ ${sys.name}: ${evErrors.length} problem(s)\n${fmtErrs(evErrors)}` : `✓ ${sys.name}: ${Object.keys(sys.instances).length} instances, ${sys.wires.length} wires, types and capabilities check; evaluation order ${ev.order.join(' → ')}`);
        for (const w of ev.warnings) console.log(`  ! ${w.where}: ${w.message}`);
        if (evErrors.length) process.exitCode = 1;
        return;
      }
      const before = cur ? evaluateSystem(cur.system, home.store, { secrets: secretsFor(home, cur.revision, false) }) : { resources: [] };
      const capsB = new Set(cur ? Object.values(cur.system.grants).flat() : []), capsA = new Set(Object.values(sys.grants).flat());
      const changed = Object.keys({ ...sys.instances, ...(cur?.system.instances || {}) }).filter(id => canonical(sys.instances[id] ?? null) !== canonical(cur?.system.instances[id] ?? null) || canonical(sys.grants[id] ?? null) !== canonical(cur?.system.grants[id] ?? null));
      const p = evErrors.length ? null : plan(home, ev.resources, secretsFor(home, cur?.revision, false));
      const r = { ok: evErrors.length === 0, errors: evErrors, warnings: ev.warnings, changedInstances: changed, unchangedInstances: Object.keys(sys.instances).filter(i => !changed.includes(i)),
        permissions: { added: [...capsA].filter(c => !capsB.has(c)), removed: [...capsB].filter(c => !capsA.has(c)) },
        effects: { before: before.resources?.length || 0, after: ev.resources?.length || 0 }, plan: p };
      if (opt.json) return out(r, opt);
      console.log(`proposal for ${sys.name}: ${r.ok ? 'valid' : 'INVALID'}\n${fmtErrs(evErrors)}`);
      console.log(`  changed instances: ${changed.join(', ') || 'none'}; untouched: ${r.unchangedInstances.join(', ') || 'none'}`);
      console.log(`  permissions added: ${r.permissions.added.join(', ') || 'none'}; removed: ${r.permissions.removed.join(', ') || 'none'}`);
      if (p) console.log(fmtPlan(p));
      if (!r.ok) process.exitCode = 1;
      return;
    }
    case 'apply': {
      const id = home.unlock(pass());
      let cur = home.current();
      if (pos[0]) {
        const sys = loadSystem(home, pos[0]);
        const ev = evaluateSystem(sys, home.store, { secrets: home.openSecrets(id, cur?.revision.secrets) });
        if (!ev.ok) { console.error(`✗ refusing to commit an invalid system:\n${fmtErrs(ev.errors)}`); process.exitCode = 1; return; }
        const prevSys = cur?.revision.system;
        if (home.store.put(sys) !== prevSys) { const c = home.commit(id, sys, opt.m || `apply ${path.basename(pos[0])}`); console.log(`signed revision ${c.revision.seq} ${c.hash.slice(0, 19)}… by ${id.did.slice(0, 24)}…`); }
        cur = home.current();
      }
      if (!cur) throw new Error('nothing to apply: give a system file');
      const j = interrupted(home); if (j) console.log(`recovering interrupted apply of ${j.revision.slice(0, 19)}… (${j.actions.length} actions); re-running idempotently`);
      const secrets = home.openSecrets(id, cur.revision.secrets);
      const ev = evaluateSystem(cur.system, home.store, { secrets });
      if (!ev.ok) { console.error(`✗ current revision does not evaluate:\n${fmtErrs(ev.errors)}`); process.exitCode = 1; return; }
      const r = apply(home, ev.resources, cur.hash, secrets);
      if (opt.json) return out(r, opt);
      console.log(fmtPlan(r)); console.log(`applied revision ${cur.revision.seq} to ${home.root}`);
      return;
    }
    case 'plan': {
      const cur = home.current(); if (!cur) return console.log('no revision yet');
      const secrets = secretsFor(home, cur.revision, false);
      const ev = evaluateSystem(cur.system, home.store, { secrets });
      const p = plan(home, ev.resources || [], secrets);
      return opt.json ? out(p, opt) : console.log(fmtPlan(p));
    }
    case 'status': {
      const cur = home.current(); if (!cur) return out({ revision: null }, opt);
      const chain = home.verifyChain(cur.hash);
      const ev = evaluateSystem(cur.system, home.store, { secrets: secretsFor(home, cur.revision, false) });
      const p = plan(home, ev.resources || [], null);
      const applied = home.json('state/applied.json', null);
      return out({ system: cur.revision.name, revision: cur.revision.seq, hash: cur.hash, owner: cur.revision.owner, chain: `${chain.length} revision(s), all signatures valid`,
        applied: applied?.revision === cur.hash ? 'yes' : applied ? `older revision ${applied.revision.slice(0, 19)}…` : 'never', interruptedApply: interrupted(home) ? 'yes: run sov apply' : 'no',
        drift: p.actions.filter(a => a.op === 'update' || a.op === 'create').map(a => `${a.op} ${a.key}`), resources: ev.resources?.length || 0 }, opt);
    }
    case 'inspect': {
      const cur = home.current(); if (!cur) return console.log('no revision yet');
      const r = inspectSystem(cur.system, home.store);
      if (opt.json) return out(r, opt);
      console.log(`system ${r.name} (revision ${cur.revision.seq}, owner ${cur.revision.owner.slice(0, 24)}…)`);
      for (const i of r.instances) {
        console.log(`  ${i.id}: ${i.piece}@${i.version}  ${i.hash.slice(0, 19)}…`);
        if (i.dependsOn.length) console.log(`      depends on   ${i.dependsOn.join(', ')}`);
        if (i.uses.length) console.log(`      code uses    ${i.uses.map(u => u.name).join(', ')}`);
        console.log(`      needs        ${i.needs.join(', ') || '(no effects)'}`);
        console.log(`      granted      ${i.granted.join(', ') || '(nothing)'}`);
        if (i.secrets.length) console.log(`      secrets      ${i.secrets.join(', ')}`);
      }
      console.log(`  wires:\n${r.wires.map(w => `    ${w.from} → ${w.to}`).join('\n')}`);
      return;
    }
    case 'log': {
      const head = home.head(); if (!head) return console.log('no revisions');
      const chain = home.verifyChain(head.revision);
      if (opt.json) return out(chain, opt);
      for (const r of chain) console.log(`#${r.seq} ${r.hash.slice(0, 19)}… ${r.time} ${r.author.slice(0, 24)}… ${r.message}`);
      console.log(`(${chain.length} revisions, every signature verified back to genesis)`);
      return;
    }
    case 'rollback': {
      const id = home.unlock(pass()), cur = home.current();
      const target = home.verifyChain(cur.hash).find(r => r.seq === +pos[0]); if (!target) throw new Error(`no revision #${pos[0]}`);
      const c = home.commit(id, home.store.get(target.system), opt.m || `rollback to #${target.seq}`, { secrets: target.secrets });
      return console.log(`signed revision ${c.revision.seq} restoring the system of #${target.seq}; run sov apply`);
    }
    case 'secret-set': {
      const id = home.unlock(pass()), cur = home.current();
      const v = process.env.SOV_SECRET_VALUE; if (v === undefined) throw new Error('set SOV_SECRET_VALUE');
      const s = home.openSecrets(id, cur?.revision.secrets); s[pos[0]] = v;
      if (!cur) throw new Error('apply a system first');
      const c = home.commit(id, cur.system, `set secret ${pos[0]}`, { secrets: home.sealSecrets(s) });
      return console.log(`secret ${pos[0]} sealed into revision ${c.revision.seq} (ciphertext only; recipients: ${home.recipients().length})`);
    }
    case 'publish': {
      const b = publish(home, home.unlock(pass()), pieceRef(home, pos[0]));
      fs.writeFileSync(opt.out || `${pos[0].replace(/\//g, '_')}.sovpkg.json`, JSON.stringify(b) + '\n');
      return console.log(`published ${pos[0]} ${b.root.slice(0, 19)}… (${Object.keys(b.objects).length} objects) to ${opt.out}`);
    }
    case 'import': {
      const src = pos[0];
      const b = /^https?:/.test(src) ? await (await fetch(src)).json() : JSON.parse(fs.readFileSync(src, 'utf8'));
      try {
        const r = importBundle(home, b, { trust: opt.trust || false, source: src });
        if (opt.json) return out(r, opt);
        console.log(r.report.map(l => '  ' + l).join('\n')); console.log(`imported ${r.name} ${r.piece.slice(0, 19)}…`);
      } catch (e) { console.error((e.report || []).map(l => '  ' + l).join('\n') + `\nimport refused: ${e.message}`); process.exitCode = 1; }
      return;
    }
    case 'grant': {
      const id = home.unlock(pass()), [aud, ...caps] = pos;
      return console.log(home.grant(id, aud, caps, { expires: opt.expires || null, parent: opt.parent || null }));
    }
    case 'revoke': return console.log(home.revoke(home.unlock(pass()), pos[0]));
    case 'rotate': {
      const id = home.unlock(pass()), cur = home.current();
      const next = C.newIdentity();
      const cfg = home.config();
      if (cur) { home.commit(id, cur.system, `rotate owner key to ${next.did}`, { owner: next.did, secrets: cur.revision.secrets }); }
      // re-seal secrets to the new key in a revision signed by the new owner
      home.saveJson('config.json', { ...cfg, did: next.did, encPub: C.b64u(next.encPub) });
      home.saveJson('keys/identity.json', C.lockSeed(next.seed, process.env.SOV_NEW_PASSPHRASE || pass(), next.did));
      const pol = home.json('trust.json'); pol.publishers[next.did] = { name: 'me', allow: ['**'] }; home.saveJson('trust.json', pol);
      home._id = next;
      if (cur?.revision.secrets) { const s = home.openSecrets(id, cur.revision.secrets); home.commit(next, home.current().system, 'reseal secrets to rotated key', { secrets: home.sealSecrets(s) }); }
      const sh = C.shamirSplit(next.seed, +opt.shares || 3, +opt.threshold || 2).map(s => C.encodeShare(next.did, +opt.threshold || 2, s));
      return out({ previous: id.did, current: next.did, recoveryShares: sh }, opt);
    }
    case 'backup': {
      const r = home.backup(opt.out || 'sov-backup.json');
      return console.log(`encrypted backup: ${r.objects} objects, ${r.bytes} bytes, head ${r.head?.slice(0, 19)}… → ${opt.out}`);
    }
    case 'restore': {
      let identity;
      if (opt.shares) identity = C.identityFromSeed(C.recoverSeed(fs.readFileSync(opt.shares, 'utf8').split('\n').filter(Boolean)));
      else if (opt.keystore) identity = C.identityFromSeed(C.unlockSeed(JSON.parse(fs.readFileSync(opt.keystore, 'utf8')), process.env.SOV_OLD_PASSPHRASE || pass()));
      else throw new Error('restore needs --shares FILE or --keystore FILE');
      const r = Home.restore(pos[0], opt.home || process.env.SOV_HOME, identity, pass());
      return console.log(`restored ${r.objects} objects into ${r.home.dir}; head ${r.head?.slice(0, 19)}… verified; run sov apply to rebuild the world`);
    }
    case 'shares': {
      const id = home.unlock(pass());
      return out(C.shamirSplit(id.seed, +opt.shares || 3, +opt.threshold || 2).map(s => C.encodeShare(id.did, +opt.threshold || 2, s)), opt);
    }
    case 'check': {
      const cur = home.current(); if (!cur) return;
      const ev = evaluateSystem(cur.system, home.store, { secrets: secretsFor(home, cur.revision, false) });
      const results = [];
      for (const r of ev.resources.filter(r => r.json.resource === 'probe')) {
        let ok = false, detail;
        try { const res = await fetch(r.json.url, { signal: AbortSignal.timeout(5000) }); const body = await res.text(); ok = res.ok && body.includes(r.json.expect); detail = `HTTP ${res.status}${ok ? '' : ' (expected text not found)'}`; }
        catch (e) { detail = e.cause?.code || e.message; }
        results.push({ probe: r.json.name, url: r.json.url, ok, detail });
      }
      const failed = results.filter(r => !r.ok);
      if (failed.length) {
        fs.mkdirSync(path.join(home.dir, 'outbox'), { recursive: true });
        fs.appendFileSync(path.join(home.dir, 'outbox', 'notifications.log'), failed.map(f => `${new Date().toISOString()} DOWN ${f.probe} ${f.url} ${f.detail}`).join('\n') + '\n');
        process.exitCode = 2;
      }
      return out(results, opt);
    }
    case 'rdf': { const nt = toNTriples(triples(home.store)); if (opt.out) { fs.writeFileSync(opt.out, nt); return console.log(`${nt.split('\n').length - 1} triples → ${opt.out}`); } return process.stdout.write(nt); }
    case 'query': return out(datalog(triples(home.store), opt.rules ? fs.readFileSync(opt.rules, 'utf8') : '', pos[0]), { json: true });
    case 'version': {
      const inst = installation();
      const v = { version: inst ? inst.version : 'development checkout', installedIn: inst?.app || null, autoUpdate: inst ? !process.env.SOV_NO_AUTO_UPDATE : false, hydraKernel: KERNEL.version };
      return out(opt.json ? v : `sov ${inst ? inst.version.slice(0, 7) : '(development checkout)'}${inst ? ` in ${inst.app}, updates itself daily from https://github.com/${REPO_SLUG}` : ''}; Hydra kernel ${KERNEL.version}`, opt);
    }
    case 'update': {
      if (opt.install) { const r = await update({ app: path.resolve(String(opt.install)), log: (m) => console.error(m) }); return out(opt.json ? r : `sov ${r.to.slice(0, 7)} installed in ${opt.install}`, opt); }
      if (opt.rollback) { const r = rollback(); return out(`went back from ${r.from.slice(0, 7)} to ${r.to.slice(0, 7)}; automatic updates are paused until you run sov update`, opt); }
      const quiet = !!opt.background;
      const r = await updateInstalled({ log: quiet ? () => {} : (m) => console.error(m), force: !!opt.force, manual: !quiet }).catch(e => ({ status: 'error', message: e.message }));
      if (quiet) return;
      const msg = { 'up-to-date': `sov is up to date (${r.to?.slice(0, 7)})`, updated: `sov updated from ${r.from?.slice(0, 7)} to ${r.to?.slice(0, 7)} (changes: https://github.com/${REPO_SLUG}/compare/${r.from?.slice(0, 7)}...${r.to?.slice(0, 7)})`, refused: `update refused: ${r.message}`, dev: r.message, error: `update failed, nothing changed: ${r.message}` }[r.status];
      if (r.status === 'refused' || r.status === 'error') process.exitCode = 1;
      return out(opt.json ? r : msg, opt);
    }
    case 'kernel': {
      const K = await kernel({ log: (m) => console.error(m) });
      return out(opt.json ? { version: K.version, dir: K.dir, integrity: KERNEL.integrity, primitives: K.primitives.size } : `Hydra kernel ${K.version} (official hydra-kernel, ${KERNEL.integrity.slice(0, 22)}…) ready in ${K.dir}`, opt);
    }
    case 'start': return start({ home: opt.home, port: opt.port, noBrowser: !!opt['no-browser'] });
    case 'site': {
      // The sov website: website/site.hydra composed into a one-piece system, signed, applied and served.
      const hosts = String(opt.host || process.env.SOV_SITE_HOSTS || 'localhost').split(',').map(x => x.trim()).filter(Boolean);
      const dir = opt.home || process.env.SOV_HOME || fs.mkdtempSync(path.join(os.tmpdir(), 'sov-site-'));
      const h = new Home(dir);
      const id = h.exists() ? h.unlock(pass()) : Home.init(dir, pass() || C.b64u(C.randomBytes(24))).identity;
      const siteSrc = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'website', 'site.hydra'), 'utf8');
      await compileHydra(siteSrc, h.store, { log: (m) => console.error(m) });
      const src = `(system sov-website ${hosts.map((x, i) => `(use site-${i} site/sov-website (set host ${JSON.stringify(x)}))`).join(' ')} ${hosts.map((x, i) => `(grant site-${i} ${JSON.stringify('http.serve:' + x)})`).join(' ')})`;
      const sys = compileSystem(src, h.store, valueEvaluator(h.store));
      const ev = evaluateSystem(sys, h.store); if (!ev.ok) throw new Error('website does not evaluate: ' + ev.errors.map(e => e.message).join('; '));
      if (h.store.put(sys) !== h.current()?.revision.system) h.commit(id, sys, 'website from website/site.hydra');
      const cur = h.current(); apply(h, ev.resources, cur.hash, {});
      const port = +opt.port || 8080, bind = opt.bind || '127.0.0.1', server = createServer(h, {});
      await new Promise(r => server.listen(port, bind, r));
      console.log(`sov website (revision ${cur.revision.seq}, ${cur.hash.slice(0, 19)}…) on http://${bind}:${port} for ${hosts.join(', ')}`);
      return new Promise(() => {});
    }
    case 'serve': {
      const cur = home.current();
      const secrets = cur?.revision.secrets && pass() ? home.openSecrets(home.unlock(pass()), cur.revision.secrets) : null;
      const port = +opt.port || 8080, server = createServer(home, { secrets });
      await new Promise(r => server.listen(port, opt.bind || '127.0.0.1', r));
      console.log(`sov serving ${home.dir} on http://${opt.bind || '127.0.0.1'}:${port}  (UI: /.sov/ui, commons: /.sov/commons/index)`);
      return new Promise(() => {});
    }
    default: throw new Error(`unknown command ${cmd} (see: sov help)`);
  }
}
