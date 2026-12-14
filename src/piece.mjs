// Pieces: typed, content-addressed components with contracts and executable tests.
import { read, parseType, parseExpr, typeOf, typeStr, mismatch, evaluate, makeCtx, checkJson, fromJson, toJson, valueEq, refsOf, structuralHash, print, Rec, TypeErr, EvalErr } from './lang.mjs';
import { capabilityOk } from './caps.mjs';
import { hydraExpr } from './hydra.mjs';

const NAME_RE = /^[a-z][a-z0-9-]*(\/[a-z][a-z0-9-]*)*$/;

// Resolver over the store, with type caching. Library functions are `sov/fn` objects.
export function resolver(store) {
  const cache = new Map();
  const resolve = (h) => {
    if (cache.has(h)) return cache.get(h);
    const o = store.get(h);
    if (o.type !== 'sov/fn') throw new TypeErr(`${h} is not a function definition`);
    // Hydra terms are stored as the kernel's JSON; sov's executable form is derived from it.
    const sigOf = (x) => { try { return store.get(x).sig; } catch { return null; } };
    const r = { expr: o.hydra ? hydraExpr(o, sigOf) : o.expr, type: o.sig, name: o.name };
    cache.set(h, r); return r;
  };
  return resolve;
}
export const names = (store) => store.getRef('names', {});
export function bindName(store, name, hash) { const n = names(store); n[name] = hash; store.setRef('names', n); }

const clause = (items, key) => items.filter(c => c.t === 'list' && c.items[0]?.t === 'sym' && c.items[0].v === key);
const strArgs = (c) => c.items.slice(1).map(x => { if (x.t !== 'str') throw new SyntaxError(`line ${c.line}: expected string`); return x.v; });

// Compile a .sov source file into objects and store them. Returns [{kind, name, hash}].
export function compileSource(src, store) {
  const nm = { ...names(store) }, out = [];
  for (const form of read(src)) {
    if (form.t !== 'list' || form.items[0]?.t !== 'sym') throw new SyntaxError(`line ${form.line}: expected (define ...) or (piece ...)`);
    const kw = form.items[0].v, name = form.items[1]?.v;
    if (!NAME_RE.test(name || '')) throw new SyntaxError(`line ${form.line}: bad name ${name}`);
    let obj;
    if (kw === 'define') {
      const [, , sum, body] = form.items;
      if (sum?.t !== 'str' || !body) throw new SyntaxError(`line ${form.line}: (define name "summary" expr)`);
      const expr = parseExpr(body, nm);
      const sig = typeOf(expr, {}, resolver(store));
      obj = { type: 'sov/fn', name, summary: sum.v, sig, expr, uses: [...refsOf(expr)].sort() };
    } else if (kw === 'piece') {
      obj = compilePiece(name, form.items.slice(2), nm, store);
    } else throw new SyntaxError(`line ${form.line}: unknown form ${kw}`);
    const hash = store.put(obj);
    nm[name] = hash; bindName(store, name, hash);
    out.push({ kind: obj.type, name, hash });
  }
  return out;
}

function compilePiece(name, items, nm, store) {
  const one = (k, d) => { const c = clause(items, k); if (!c.length) return d; return strArgs(c[0])[0]; };
  const ports = (k) => { const o = {}; for (const c of clause(items, k)) for (const p of c.items.slice(1)) { if (p.t !== 'list' || p.items.length !== 2 || p.items[0].t !== 'sym') throw new SyntaxError(`line ${c.line}: port must be (name type)`); o[p.items[0].v] = parseType(p.items[1]); } return o; };
  const valueOf = (x) => toJson(evaluate(parseExpr(x, nm), {}, makeCtx({ resolve: resolver(store) })));
  const impl = clause(items, 'impl')[0];
  if (!impl || impl.items.length !== 2) throw new SyntaxError(`piece ${name}: needs exactly one (impl expr)`);
  const piece = {
    type: 'sov/piece', name, version: one('version', '0.1.0'), summary: one('summary', ''), license: one('license', 'MIT'),
    inputs: ports('in'), outputs: ports('out'), needs: clause(items, 'needs').flatMap(strArgs).sort(),
    impl: parseExpr(impl.items[1], nm),
    invariants: clause(items, 'invariant').map(c => ({ name: c.items[1].v, expr: parseExpr(c.items[2], nm) })),
    tests: clause(items, 'test').map(c => {
      const t = { name: c.items[1]?.v };
      for (const part of c.items.slice(2)) {
        const k = part.items[0].v;
        if (k === 'given' || k === 'expect') { t[k] = {}; for (const kv of part.items.slice(1)) t[k][kv.items[0].v] = valueOf(kv.items[1]); }
        else if (k === 'check') t.check = parseExpr(part.items[1], nm);
        else throw new SyntaxError(`line ${part.line}: test parts are (given ...), (expect ...), (check expr)`);
      }
      return t;
    }),
  };
  const desc = clause(items, 'description'); if (desc.length) piece.description = strArgs(desc[0]).join('\n');
  piece.uses = [...refsOf([piece.impl, piece.invariants, piece.tests])].sort();
  const errs = validatePiece(piece, store);
  if (errs.length) throw new TypeErr(`piece ${name}:\n  ` + errs.join('\n  '));
  return piece;
}

// Static validation: schema, types of impl/invariants/tests, capability syntax.
export function validatePiece(p, store) {
  const errs = [], resolve = resolver(store);
  if (p.type !== 'sov/piece') return ['not a piece'];
  if (!NAME_RE.test(p.name)) errs.push(`bad name ${p.name}`);
  for (const n of p.needs) if (!capabilityOk(n)) errs.push(`bad capability "${n}"`);
  const outT = { record: p.outputs };
  try {
    const t = typeOf(p.impl, p.inputs, resolve);
    const m = mismatch(outT, t); if (m) errs.push(`impl must produce the output record: ${m}`);
  } catch (e) { errs.push(`impl: ${e.message}`); }
  const both = { ...p.inputs, ...p.outputs };
  for (const inv of p.invariants) {
    try { const t = typeOf(inv.expr, both, resolve); if (t !== 'bool') errs.push(`invariant "${inv.name}" must be bool, got ${typeStr(t)}`); }
    catch (e) { errs.push(`invariant "${inv.name}": ${e.message}`); }
  }
  for (const t of p.tests) {
    if (t.closed) { try { if (typeOf(t.check, {}, resolve) !== 'bool') errs.push(`test "${t.name}": must be bool`); } catch (e) { errs.push(`test "${t.name}": ${e.message}`); } continue; }
    for (const [k, v] of Object.entries(t.given || {})) { if (!p.inputs[k]) errs.push(`test "${t.name}": unknown input ${k}`); else { const m = checkJson(p.inputs[k], v, k); if (m) errs.push(`test "${t.name}": ${m}`); } }
    for (const k of Object.keys(p.inputs)) if (!(k in (t.given || {}))) errs.push(`test "${t.name}": missing input ${k}`);
    if (t.check) { try { if (typeOf(t.check, both, resolve) !== 'bool') errs.push(`test "${t.name}": check must be bool`); } catch (e) { errs.push(`test "${t.name}": ${e.message}`); } }
  }
  if (!p.tests.length) errs.push('a piece needs at least one test');
  for (const u of p.uses) if (!store.has(u)) errs.push(`missing dependency ${u}`);
  return errs;
}

// Run a piece on JSON inputs (already type-checked or checked here). Returns runtime output record.
export function runPiece(p, inputs, store, opts = {}) {
  for (const [k, t] of Object.entries(p.inputs)) {
    if (!(k in inputs)) throw new EvalErr(`missing input ${k}`);
    const v = inputs[k]; if (!(v instanceof Rec) && !Array.isArray(v) && typeof v === 'object') { const m = checkJson(t, v, k); if (m) throw new EvalErr(m); }
  }
  const env = {}; for (const [k, t] of Object.entries(p.inputs)) env[k] = isRuntime(inputs[k]) ? inputs[k] : fromJson(t, inputs[k]);
  const ctx = makeCtx({ fuel: opts.fuel, resolve: resolver(store) });
  const out = evaluate(p.impl, env, ctx);
  const all = { ...env, ...out.f };
  for (const inv of p.invariants) if (evaluate(inv.expr, all, ctx) !== true) throw new EvalErr(`contract violated: ${p.name}: "${inv.name}"`);
  return { outputs: out.f, fuelUsed: (opts.fuel ?? 1_000_000) - ctx.fuel };
}
const isRuntime = (v) => v instanceof Rec || (Array.isArray(v) && Object.isFrozen(v)) || typeof v !== 'object' || v === null;

export function runTests(p, store) {
  return p.tests.map(t => {
    try {
      if (t.closed) return evaluate(t.check, {}, makeCtx({ resolve: resolver(store) })) === true ? { name: t.name, ok: true } : { name: t.name, ok: false, message: 'check failed' };
      const given = {}; for (const [k, ty] of Object.entries(p.inputs)) given[k] = fromJson(ty, t.given[k]);
      const { outputs } = runPiece(p, given, store);
      if (t.expect) for (const [k, v] of Object.entries(t.expect)) {
        if (!valueEq(outputs[k], fromJson(p.outputs[k], v))) return { name: t.name, ok: false, message: `output ${k}: expected ${JSON.stringify(v).slice(0, 200)} got ${JSON.stringify(toJson(outputs[k])).slice(0, 200)}` };
      }
      if (t.check && evaluate(t.check, { ...given, ...outputs }, makeCtx({ resolve: resolver(store) })) !== true) return { name: t.name, ok: false, message: 'check failed' };
      return { name: t.name, ok: true };
    } catch (e) { return { name: t.name, ok: false, message: e.message }; }
  });
}

export function describePiece(p, store) {
  const resolve = resolver(store);
  return {
    name: p.name, version: p.version, summary: p.summary, license: p.license,
    inputs: Object.fromEntries(Object.entries(p.inputs).map(([k, t]) => [k, typeStr(t)])),
    outputs: Object.fromEntries(Object.entries(p.outputs).map(([k, t]) => [k, typeStr(t)])),
    needs: p.needs, uses: p.uses.map(h => ({ hash: h, name: store.get(h).name })),
    invariants: p.invariants.map(i => i.name), tests: p.tests.map(t => t.name),
    structuralHash: structuralHash(p.impl, resolve), source: print(p.impl),
  };
}
