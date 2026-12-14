// Hydra pieces. Modules are parsed by the official Hydra kernel (src/kernel.mjs). What sov
// stores for each term is the kernel's official JSON encoding of that term definition, plus
// the hashes of the terms it uses and the record types it needs: the Hydra graph is the
// source of truth. sov derives its executable form from that JSON (hydraExpr) whenever it
// checks or runs a term, so there is nothing else to trust or keep in sync.
//
// sov's own layer on top of Hydra:
// - totality: no recursive definitions (terms and lets must form a DAG), fuel when running
// - effects as data: impure kernel primitives (files.*, system.*, effects.*) are refused;
//   resources come from sov.effects.* (route, file, secretFile, gitRepo, probe, service, package)
// - pieces: a module with `pieceId` and `main` becomes a piece (inputs = main's parameters)
import { typeOf, typeStr, refsOf, TypeErr } from './lang.mjs';
import { resolver, bindName, names, validatePiece } from './piece.mjs';
import { kernel } from './kernel.mjs';

const P = (prim, n) => ({ n, f: (...a) => ({ prim, args: a }) });
const L = 'hydra.core.lib.';
// Official hydra-kernel 0.18.1 primitives that sov implements (arity, translation).
const OFFICIAL = {
  [L + 'strings.concat']: { n: 1, f: (xs) => ({ prim: 'join', args: [{ lit: '' }, xs] }) },
  [L + 'strings.concat2']: P('concat', 2), [L + 'strings.length']: P('str-len', 1), [L + 'strings.join']: P('join', 2),
  [L + 'strings.splitOn']: { n: 2, f: (sep, s) => ({ prim: 'split', args: [s, sep] }) },
  [L + 'strings.toLower']: P('lower', 1), [L + 'strings.toUpper']: P('upper', 1),
  [L + 'strings.isEmpty']: { n: 1, f: (s) => ({ prim: '=', args: [s, { lit: '' }] }) },
  [L + 'lists.map']: P('map', 2), [L + 'lists.filter']: P('filter', 2), [L + 'lists.foldl']: P('fold', 3), [L + 'lists.length']: P('len', 1),
  [L + 'lists.concat']: P('flatten', 1), [L + 'lists.concat2']: P('append', 2),
  [L + 'lists.isEmpty']: { n: 1, f: (xs) => ({ prim: '=', args: [{ prim: 'len', args: [xs] }, { lit: 0 }] }) },
  [L + 'logic.ifElse']: { n: 3, f: (c, a, b) => ({ if: [c, a, b] }) }, [L + 'logic.and']: P('and', 2), [L + 'logic.or']: P('or', 2), [L + 'logic.not']: P('not', 1),
  [L + 'equality.equal']: P('=', 2), [L + 'equality.notEqual']: { n: 2, f: (a, b) => ({ prim: 'not', args: [{ prim: '=', args: [a, b] }] }) },
  [L + 'ordering.lt']: P('<', 2), [L + 'ordering.gt']: P('>', 2), [L + 'ordering.lte']: P('<=', 2), [L + 'ordering.gte']: P('>=', 2),
  [L + 'math.add']: P('+', 2), [L + 'math.sub']: P('-', 2), [L + 'math.mul']: P('*', 2), [L + 'math.div']: P('/', 2), [L + 'math.mod']: P('mod', 2),
  [L + 'math.negate']: { n: 1, f: (x) => ({ prim: '-', args: [{ lit: 0 }, x] }) },
  [L + 'literals.printInt32']: P('int->str', 1),
  [L + 'strings.toList']: P('codepoints', 1), [L + 'strings.fromList']: P('from-codepoints', 1),
  [L + 'chars.isAlphaNum']: P('char-alnum', 1), [L + 'chars.isAlpha']: P('char-alpha', 1), [L + 'chars.isDigit']: P('char-digit', 1),
  [L + 'chars.isSpace']: P('char-space', 1), [L + 'chars.isUpper']: P('char-upper', 1), [L + 'chars.isLower']: P('char-lower', 1),
  [L + 'chars.toLower']: P('char-to-lower', 1), [L + 'chars.toUpper']: P('char-to-upper', 1),
};
// Names used by nalenz.org/sov's own runtime that are not official 0.18.1 primitives.
const COMPAT = {
  [L + 'strings.cat']: OFFICIAL[L + 'strings.concat'], [L + 'strings.cat2']: OFFICIAL[L + 'strings.concat2'], [L + 'strings.intercalate']: OFFICIAL[L + 'strings.join'],
  [L + 'strings.unlines']: { n: 1, f: (l) => ({ prim: 'concat', args: [{ prim: 'join', args: [{ lit: '\n' }, l] }, { lit: '\n' }] }) },
  [L + 'strings.startsWith']: { n: 2, f: (pre, s) => ({ prim: 'starts-with', args: [s, pre] }) }, [L + 'strings.endsWith']: { n: 2, f: (suf, s) => ({ prim: 'ends-with', args: [s, suf] }) },
  [L + 'strings.null']: OFFICIAL[L + 'strings.isEmpty'], [L + 'lists.null']: OFFICIAL[L + 'lists.isEmpty'], [L + 'literals.showInt32']: OFFICIAL[L + 'literals.printInt32'],
  [L + 'equality.lt']: OFFICIAL[L + 'ordering.lt'], [L + 'equality.gt']: OFFICIAL[L + 'ordering.gt'], [L + 'equality.lte']: OFFICIAL[L + 'ordering.lte'], [L + 'equality.gte']: OFFICIAL[L + 'ordering.gte'],
};
const E = 'sov.effects.';
const EFFECTS = {
  [E + 'file']: P('file', 2), [E + 'route']: P('route', 4), [E + 'secretFile']: P('secret-file', 2), [E + 'gitRepo']: P('git-repo', 2),
  [E + 'probe']: P('probe', 3), [E + 'service']: P('service', 2), [E + 'package']: P('package', 1), [E + 'handler']: P('handler', 3), [E + 'htmlEscape']: P('html-escape', 1),
};
const primFor = (name) => OFFICIAL[name] || COMPAT[name] || EFFECTS[name] || null;

// ---------------------------------------------------------------- types
function sovType(t, types, where) {
  if (t?.literal === 'string') return 'string';
  if (t?.literal === 'boolean') return 'bool';
  if (t?.literal?.integer) return 'int';
  if (t?.list) return { list: sovType(t.list, types, where) };
  if (t?.record) return { record: Object.fromEntries(t.record.map(f => [f.name, sovType(f.type, types, where)])) };
  if (t?.function) return { fn: { params: [sovType(t.function.domain, types, where)], ret: sovType(t.function.codomain, types, where) } };
  if (typeof t?.variable === 'string') {
    if (t.variable === 'resource' || t.variable === 'sov.effects.Resource') return 'resource';
    const short = t.variable.split('.').pop();
    if (types[t.variable] || types[short]) return types[t.variable] || types[short];
  }
  throw new TypeErr(`${where}: the Hydra type ${JSON.stringify(t).slice(0, 80)} is not supported by sov yet (supported: string, boolean, integers, list<…>, record types, functions, resource)`);
}
const sigType = (sig, types, where) => {
  if (!sig) return null;
  const params = sig.parameters.map(p => sovType(p.type, types, where)), ret = sovType(sig.result.type, types, where);
  return params.length ? { fn: { params, ret } } : ret;
};

// ---------------------------------------------------------------- terms -> sov core
// o: { hydra: term definition JSON, sig, links: {name: hash}, types: {Name: sovType} }
export function hydraExpr(o, sigOf = () => null) {
  const def = o.hydra, where = def.name;
  const fail = (m) => { throw new TypeErr(`${where}: ${m}`); };
  const etaPrim = (p, args) => {
    if (args.length > p.n) fail('a primitive is applied to too many arguments');
    const extra = Array.from({ length: p.n - args.length }, (_, i) => `_eta${i}`);
    const body = p.f(...args, ...extra.map(v => ({ var: v })));
    return extra.length ? { fn: extra.map(v => [v, null]), body } : body;
  };
  let ids = 0;
  const bind = (scope, ...ns) => { const m = new Map(scope); for (const n of ns) m.set(n, ++ids); return m; };
  const inl = new Map();   // let-bound λ without types: inlined at each use, so the checker can type it in context
  const tr = (t, scope) => {
    if (t.annotated) return tr(t.annotated.body, scope);
    if (t.literal) {
      const l = t.literal;
      if ('string' in l) return { lit: l.string };
      if ('boolean' in l) return { lit: l.boolean };
      const n = l.decimal ?? (l.integer && Object.values(l.integer)[0]);
      if (n !== undefined) { const v = Number(n); if (!Number.isSafeInteger(v)) fail(`only integers are supported (got ${n})`); return { lit: v }; }
      fail(`unsupported literal ${JSON.stringify(l)}`);
    }
    if ('variable' in t) {
      const n = t.variable;
      if (inl.has(n) && scope.get(n) === inl.get(n).id) {
        const d = inl.get(n);
        for (const [v, id] of d.captured) if (scope.get(v) !== id) fail(`cannot inline ${n}: ${v} is rebound where ${n} is used; rename one of them`);
        return tr(d.term, d.scope);
      }
      if (scope.has(n)) return { var: n };
      if (o.links[n]) return { ref: o.links[n] };
      const p = primFor(n); if (p) return etaPrim(p, []);
      fail(`unknown name ${n}`);
    }
    if (t.lambda) { const sc = bind(scope, t.lambda.parameter); return { fn: [[t.lambda.parameter, t.lambda.domain ? sovType(t.lambda.domain, o.types, where) : null]], body: tr(t.lambda.body, sc) }; }
    if (t.list) return { list: t.list.map(x => tr(x, scope)) };
    if (t.record) return { record: t.record.fields.map(f => [f.name, tr(f.term, scope)]) };
    if (t.project) return { fn: [['_r', null]], body: { get: [{ var: '_r' }, t.project.fieldName] } };
    if (t.let) {
      const bound = t.let.bindings.map(b => b.name); let sc = scope; const out = [];
      t.let.bindings.forEach((b, i) => {
        const later = new Set(bound.slice(i));
        if (mentions(b.term, later)) fail(`let binding ${b.name} refers to itself or a later binding; sov pieces must not be recursive`);
        let v = b.term; while (v.annotated) v = v.annotated.body;
        if (v.lambda && !v.lambda.domain) {
          sc = bind(sc, b.name);
          const captured = [...freeNames(v)].filter(x => sc.has(x)).map(x => [x, sc.get(x)]);
          inl.set(b.name, { id: sc.get(b.name), term: v, scope: sc, captured });
          return;
        }
        out.push([b.name, tr(b.term, sc)]); sc = bind(sc, b.name);
      });
      const body = tr(t.let.body, sc);
      return out.length ? { let: out, body } : body;
    }
    if (t.application) {
      const args = []; let h = t;
      while (h.application) { args.unshift(h.application.argument); h = h.application.function; }
      while (h.annotated) h = h.annotated.body;
      const targs = args.map(a => tr(a, scope));
      if ('variable' in h && !scope.has(h.variable) && !o.links[h.variable]) {
        const p = primFor(h.variable); if (!p) fail(`unknown name ${h.variable}`);
        return etaPrim(p, targs);
      }
      if (h.project) { if (targs.length !== 1) fail('a projection takes one argument'); return { get: [targs[0], h.project.fieldName] }; }
      const head = tr(h, scope), sig = head.ref ? sigOf(head.ref) : null;
      if (sig?.fn && targs.length < sig.fn.params.length) {
        const extra = sig.fn.params.slice(targs.length).map((ty, i) => [`_eta${i}`, ty]);
        return { fn: extra, body: { app: head, args: [...targs, ...extra.map(([v]) => ({ var: v }))] } };
      }
      return { app: head, args: targs };
    }
    fail(`the Hydra term form ${Object.keys(t)[0]} is not supported by sov yet`);
  };
  // Top-level λs take their parameter types from the signature (curried λs become one function).
  let body = def.body; const params = [];
  const want = o.sig?.fn ? o.sig.fn.params.length : 0;
  while (params.length < want) { while (body.annotated) body = body.annotated.body; if (!body.lambda) break; params.push(body.lambda.parameter); body = body.lambda.body; }
  if (want && params.length !== want) {
    // eta-expand point-free definitions, e.g. `term f : string → string = strings.toLower`
    const extra = o.sig.fn.params.slice(params.length).map((_, i) => `_p${i}`);
    const inner = tr(body, bind(new Map(), ...params));
    return { fn: o.sig.fn.params.map((ty, i) => [i < params.length ? params[i] : extra[i - params.length], ty]), body: { app: inner, args: extra.map(v => ({ var: v })) } };
  }
  const core = tr(body, bind(new Map(), ...params));
  if (want) return { fn: params.map((p, i) => [p, o.sig.fn.params[i]]), body: core };
  if (core.list && o.sig?.list) core.of = o.sig.list;
  return core;
}
function mentions(t, names) {
  let found = false;
  const walk = (x) => { if (found || !x || typeof x !== 'object') return; if (typeof x.variable === 'string' && names.has(x.variable)) { found = true; return; } for (const v of Object.values(x)) walk(v); };
  walk(t); return found;
}
const freeNames = (t, out = new Set()) => { if (t && typeof t === 'object') { if (typeof t.variable === 'string') out.add(t.variable); for (const v of Object.values(t)) freeNames(v, out); } return out; };

// ---------------------------------------------------------------- modules -> objects
const META = new Set(['pieceId', 'title', 'summary', 'version', 'license', 'needs', 'output']);
const describe = (d) => { const m = d.metadata; const s = typeof m === 'string' ? m : m?.description ?? m?.comments?.join?.(' '); return typeof s === 'string' ? s : null; };

export async function compileHydra(src, store, opts = {}) {
  const K = await kernel(opts);
  // Line endings carry no meaning in Hydra source; normalise them so Windows and Unix
  // checkouts produce the same graph (doc comments would otherwise keep a \r).
  const mod = K.parseModule(src.replace(/\r\n?/g, '\n'));
  const modName = mod.name;
  const nm = { ...names(store) }, out = [], types = {};
  // record types of this module (structural in sov)
  for (const d of mod.definitions.filter(d => d.type)) {
    const short = d.type.name.split('.').pop(), body = d.type.body.body;
    if (!body.record) throw new TypeErr(`${d.type.name}: only record types are supported by sov yet`);
    types[short] = types[d.type.name] = sovType(body, types, d.type.name);
  }
  const terms = mod.definitions.filter(d => d.term).map(d => d.term);
  const byName = new Map(terms.map(t => [t.name, t]));
  // order terms by their dependencies inside the module; cycles are recursion, which sov refuses
  const order = [], state = new Map();
  const visit = (t, stack) => {
    if (state.get(t.name) === 2) return;
    if (state.get(t.name) === 1) throw new TypeErr(`recursive definitions are not allowed in sov pieces: ${[...stack, t.name].map(n => n.split('.').pop()).join(' → ')}`);
    state.set(t.name, 1);
    for (const n of freeNames(t.body)) if (byName.has(n) && n !== undefined) visit(byName.get(n), [...stack, t.name]);
    state.set(t.name, 2); order.push(t);
  };
  for (const t of terms) visit(t, []);
  const local = {}, meta = {}, resolve = resolver(store);
  const sigOf = (h) => { try { return store.get(h).sig; } catch { return null; } };
  for (const t of order) {
    const short = t.name.split('.').pop();
    if (META.has(short)) {
      const b = t.body;
      meta[short] = b.literal?.string ?? (b.list ? b.list.map(x => x.literal?.string) : undefined);
      continue;
    }
    for (const n of freeNames(t.body)) {
      if (!n.includes('.') || byName.has(n) || primFor(n)) continue;
      const prim = K.primitives.get(n);
      if (prim && !prim.pure) throw new TypeErr(`${t.name}: ${n} is an impure Hydra primitive; sov pieces describe effects as data (use sov.effects.*)`);
      if (prim) throw new TypeErr(`${t.name}: the Hydra primitive ${n} is not supported by sov yet`);
    }
    const links = {};
    for (const n of freeNames(t.body)) { if (local[n]) links[n] = local[n]; else if (!byName.has(n) && nm[n] && !primFor(n)) links[n] = nm[n]; }
    const sig = t.signature?.length ? sigType(t.signature[0], types, t.name) : null;
    const obj = { type: 'sov/fn', name: t.name, summary: describe(t) || `Hydra term ${t.name}`, kernel: `hydra-kernel ${K.version}`,
      hydra: t, sig, links, types, uses: [...new Set(Object.values(links))].sort() };
    let actual;
    try { actual = typeOf(hydraExpr(obj, sigOf), {}, resolve); }
    catch (e) { throw new TypeErr(e.message.startsWith(t.name) ? e.message : `${t.name}: ${e.message}`); }
    if (!sig) obj.sig = actual;
    else if (JSON.stringify(actual) !== JSON.stringify(sig)) throw new TypeErr(`${t.name}: declared ${typeStr(sig)} but the definition has type ${typeStr(actual)}`);
    const h = store.put(obj); local[t.name] = h; nm[t.name] = h; bindName(store, t.name, h);
    out.push({ kind: 'sov/fn', name: t.name, hash: h });
  }
  const mainName = `${modName}.main`;
  if (meta.pieceId && local[mainName]) {
    const main = store.get(local[mainName]);
    if (!main.sig.fn) throw new TypeErr(`${mainName} must be a function`);
    let b = byName.get(mainName).body; const params = [];
    while (b.lambda && params.length < main.sig.fn.params.length) { params.push(b.lambda.parameter); b = b.lambda.body; }
    if (params.length !== main.sig.fn.params.length) throw new TypeErr(`${mainName} must be written as λ… with named parameters (they become the piece's inputs)`);
    const inputs = Object.fromEntries(params.map((n, i) => [n, main.sig.fn.params[i]]));
    const port = meta.output || (JSON.stringify(main.sig.fn.ret) === '{"list":"resource"}' ? 'resources' : 'out');
    const tests = Object.entries(local).filter(([n]) => /^test[A-Z0-9]/.test(n.split('.').pop()))
      .map(([n, h]) => ({ name: n.split('.').pop().slice(4).replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase(), closed: true, check: { ref: h } }));
    // Contracts: terms named invariant* take main's parameters and its result, and return boolean.
    const invariants = Object.entries(local).filter(([n]) => /^invariant[A-Z0-9]/.test(n.split('.').pop())).map(([n, h]) => {
      const sig = store.get(h).sig, want = { fn: { params: [...main.sig.fn.params, main.sig.fn.ret], ret: 'bool' } };
      if (JSON.stringify(sig) !== JSON.stringify(want)) throw new TypeErr(`${n} must have type ${typeStr(want)} (main's parameters, then its result)`);
      return { name: n.split('.').pop().slice(9).replace(/([a-z0-9])([A-Z])/g, '$1 $2').toLowerCase(), expr: { app: { ref: h }, args: [...params.map(p => ({ var: p })), { var: port }] } };
    });
    if (params.includes(port)) throw new TypeErr(`${mainName}: a parameter may not be named like the output port "${port}"`);
    const piece = { type: 'sov/piece', name: meta.pieceId, version: meta.version || '0.1.0', summary: meta.summary || meta.title || '', license: meta.license || 'MIT',
      inputs, outputs: { [port]: main.sig.fn.ret }, needs: [...(meta.needs || [])].sort(),
      impl: { record: [[port, { app: { ref: local[mainName] }, args: params.map(n => ({ var: n })) }]] }, invariants, tests, source: 'hydra', module: modName };
    piece.uses = [...refsOf([piece.impl, piece.invariants, piece.tests])].sort();
    const errs = validatePiece(piece, store); if (errs.length) throw new TypeErr(`${meta.pieceId}:\n  ${errs.join('\n  ')}`);
    const h = store.put(piece); bindName(store, piece.name, h);
    out.push({ kind: 'sov/piece', name: piece.name, hash: h });
  }
  return out;
}
