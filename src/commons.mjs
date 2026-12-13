// The component commons: discovery, signed publication, verified import, deduplication.
// There is no central registry: a bundle is a self-verifying file that can travel over
// any channel (HTTP from another participant's `sov serve`, git, mail, USB).
import { hashOf } from './canon.mjs';
import { verifyObject } from './crypto.mjs';
import { matches } from './caps.mjs';
import { validatePiece, runTests, runPiece, resolver, bindName, names } from './piece.mjs';
import { structuralHash, typeStr, typeEq, genJson, rng, fromJson, valueEq, toJson } from './lang.mjs';

export function publish(home, id, pieceHash) {
  const store = home.store, p = store.get(pieceHash);
  if (p.type !== 'sov/piece') throw new Error('only pieces can be published');
  const errs = validatePiece(p, store); if (errs.length) throw new Error('piece is invalid: ' + errs.join('; '));
  const tests = runTests(p, store); const failed = tests.filter(t => !t.ok);
  if (failed.length) throw new Error('refusing to publish, tests fail: ' + failed.map(t => `${t.name}: ${t.message}`).join('; '));
  const att = { type: 'sov/attestation', subject: pieceHash, claim: 'published', name: p.name, version: p.version, by: id.did, tests: `${tests.length}/${tests.length} passed`, time: new Date().toISOString() };
  const ah = store.put(att), sh = home.sign(id, 'attestation', ah);
  const published = store.getRef('published', {}); published[p.name] = { piece: pieceHash, attestation: ah }; store.setRef('published', published);
  return bundle(store, pieceHash, [ah, sh]);
}
export function bundle(store, root, extra = []) {
  const objects = {};
  for (const h of [...store.closure([root]), ...extra]) objects[h] = store.get(h);
  return { format: 'sov-bundle-1', root, objects };
}

// Import with explicit verification steps. Nothing is stored unless every step passes.
export function importBundle(home, b, { trust = false, source = 'file' } = {}) {
  const store = home.store, report = [];
  const step = (ok, msg) => { report.push((ok ? 'ok   ' : 'FAIL ') + msg); if (!ok) { const e = new Error(msg); e.report = report; throw e; } };
  step(b.format === 'sov-bundle-1', 'bundle format');
  for (const [h, o] of Object.entries(b.objects)) if (hashOf(o) !== h) step(false, `object ${h} does not match its hash`);
  step(true, `${Object.keys(b.objects).length} objects match their content hashes`);
  const piece = b.objects[b.root]; step(piece?.type === 'sov/piece', `root is a piece (${piece?.name}@${piece?.version})`);
  const atts = Object.entries(b.objects).filter(([, o]) => o.type === 'sov/attestation' && o.subject === b.root);
  const sigs = Object.values(b.objects).filter(o => o.type === 'sov/signed');
  const signed = atts.filter(([h, a]) => sigs.some(s => s.payload === h && s.by === a.by && verifyObject(s.by, s.purpose, { payload: h }, s.sig)));
  step(signed.length > 0, `publisher signature verifies (${signed.map(([, a]) => a.by.slice(0, 24) + '…').join(', ') || 'none'})`);
  const publisher = signed[0][1].by;
  const policy = home.json('trust.json', { publishers: {} });
  let entry = policy.publishers[publisher];
  if (!entry && trust) { entry = policy.publishers[publisher] = { name: trust === true ? 'trusted-on-import' : String(trust), allow: ['**'] }; home.saveJson('trust.json', policy); report.push(`note added ${publisher.slice(0, 24)}… to trust policy (explicit --trust)`); }
  step(!!entry, `publisher is in the trust policy${entry ? ` as "${entry.name}"` : ' (re-run with --trust <name> to trust it)'}`);
  step(entry.allow.some(pat => matches(pat, piece.name)), `publisher may publish "${piece.name}" (allowed: ${entry.allow.join(', ')})`);
  // Validate against a staging view: the bundle's objects over the local store.
  const staged = { get: (h) => b.objects[h] || store.get(h), has: (h) => !!b.objects[h] || store.has(h), getRef: () => ({}) };
  for (const u of piece.uses) step(staged.has(u), `dependency ${staged.get(u)?.name || u} present`);
  const errs = validatePiece(piece, staged); step(errs.length === 0, `types and contracts check${errs.length ? ': ' + errs.join('; ') : ''}`);
  if (policy.requireTests !== false) { const t = runTests(piece, staged); const bad = t.filter(x => !x.ok); step(bad.length === 0, `tests pass locally (${t.length - bad.length}/${t.length})${bad.length ? ': ' + bad.map(x => x.message).join('; ') : ''}`); }
  for (const [h, o] of Object.entries(b.objects)) store.put(o);
  const local = names(store);
  if (!local[piece.name] || local[piece.name] === b.root) bindName(store, piece.name, b.root);
  else report.push(`note a different "${piece.name}" already exists locally; imported one is ${b.root}`);
  for (const h of piece.uses) { const o = b.objects[h]; if (o && !local[o.name]) bindName(store, o.name, h); }
  const prov = store.put({ type: 'sov/import', subject: b.root, publisher, source, time: new Date().toISOString(), checks: report });
  home.invalidate();
  return { piece: b.root, name: piece.name, publisher, provenance: prov, report };
}

// Discovery: free-text and type-directed search over pieces and functions.
export function search(store, q) {
  const words = q.toLowerCase().split(/\s+/).filter(w => w && !w.includes(':'));
  const want = Object.fromEntries(q.split(/\s+/).filter(w => /^(in|out):/.test(w)).map(w => w.split(/:(.*)/s).slice(0, 2)));
  const results = [];
  const named = names(store);
  for (const [h, o] of store.objects()) {
    if (o.type !== 'sov/piece' && o.type !== 'sov/fn') continue;
    const text = `${o.name} ${o.summary || ''} ${o.description || ''}`.toLowerCase();
    let score = words.reduce((s, w) => s + (o.name.includes(w) ? 3 : 0) + (text.includes(w) ? 1 : 0), 0);
    if (want.in) { const ok = o.type === 'sov/piece' && Object.values(o.inputs).some(t => typeStr(t).includes(want.in)); if (!ok) continue; score += 2; }
    if (want.out) { const ok = o.type === 'sov/piece' ? Object.values(o.outputs).some(t => typeStr(t).includes(want.out)) : typeStr(o.sig).includes(want.out); if (!ok) continue; score += 2; }
    if (words.length && score === 0) continue;
    results.push({ score, hash: h, kind: o.type === 'sov/piece' ? 'piece' : 'fn', name: o.name, version: o.version, summary: o.summary, current: named[o.name] === h,
      signature: o.type === 'sov/piece' ? `${Object.entries(o.inputs).map(([k, t]) => `${k}:${typeStr(t)}`).join(' ')} -> ${Object.entries(o.outputs).map(([k, t]) => `${k}:${typeStr(t)}`).join(' ')}` : typeStr(o.sig) });
  }
  return results.sort((a, b) => b.score - a.score || a.name.localeCompare(b.name));
}

// Deduplication. Structural: equal normal forms (sound). Sampled: agreement on N random
// inputs (evidence only, never a proof — program equivalence is undecidable in general).
export function equivalents(store, hash, { samples = 64, seed = 1 } = {}) {
  const p = store.get(hash), resolve = resolver(store), sh = structuralHash(p.impl, resolve), out = [];
  for (const [h, o] of store.objects('sov/piece')) {
    if (h === hash) continue;
    if (structuralHash(o.impl, resolve) === sh) { out.push({ hash: h, name: o.name, verdict: 'structurally identical (same normal form)' }); continue; }
    const sameShape = Object.keys(p.inputs).length === Object.keys(o.inputs).length && Object.keys(p.outputs).length === Object.keys(o.outputs).length
      && Object.entries(p.inputs).every(([k, t]) => o.inputs[k] && typeEq(t, o.inputs[k])) && Object.entries(p.outputs).every(([k, t]) => o.outputs[k] && typeEq(t, o.outputs[k]));
    if (!sameShape) continue;
    const r = rng(seed); let agree = 0, counter = null;
    for (let i = 0; i < samples && !counter; i++) {
      const given = Object.fromEntries(Object.entries(p.inputs).map(([k, t]) => [k, genJson(t, r)]));
      const run = (x) => { try { return runPiece(x, Object.fromEntries(Object.entries(x.inputs).map(([k, t]) => [k, fromJson(t, given[k])])), store, { fuel: 100000 }).outputs; } catch (e) { return { error: e.message }; } };
      const a = run(p), b2 = run(o);
      if (Object.keys(p.outputs).every(k => valueEq(a[k], b2[k]))) agree++; else counter = { given, [p.name]: toJson(a), [o.name]: toJson(b2) };
    }
    out.push({ hash: h, name: o.name, verdict: counter ? 'different (counterexample found)' : `agrees on ${agree} random inputs (not a proof)`, counterexample: counter || undefined });
  }
  return { structuralHash: sh, matches: out };
}
