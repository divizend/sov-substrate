// Hydra front end: compiles the textual Hydra module syntax used by nalenz.org/sov
// (module / import / term, λ-abstractions, let, lists, hydra.core.lib primitives) into
// sov objects. Each term becomes a typed `sov/fn`; a module that defines `main` and
// `pieceId` also becomes a `sov/piece` whose inputs are main's parameters.
// Supported: the subset listed in PRIMS below. Anything else is a clear error.
import { typeOf, typeStr, refsOf, TypeErr } from './lang.mjs';
import { resolver, bindName, names, validatePiece } from './piece.mjs';

// ---------------------------------------------------------------- lexer
function lex(src) {
  const toks = []; let i = 0, line = 1;
  const push = (t, v) => toks.push({ t, v, line });
  while (i < src.length) {
    const c = src[i];
    if (c === '\n') { line++; i++; continue; }
    if (/\s/.test(c)) { i++; continue; }
    if (src.startsWith('##', i) || src.startsWith('--', i)) { while (i < src.length && src[i] !== '\n') i++; continue; }
    if (c === '"') {
      let j = i + 1; while (j < src.length && src[j] !== '"') { if (src[j] === '\\') j++; j++; }
      push('str', JSON.parse(src.slice(i, j + 1))); i = j + 1; continue;
    }
    if (src.startsWith(':=', i)) { push(':='); i += 2; continue; }
    if (src.startsWith('->', i)) { push('→'); i += 2; continue; }
    if ('λ\\'.includes(c)) { push('λ'); i++; continue; }
    if (c === '→') { push('→'); i++; continue; }
    if ('()[],.:=<>'.includes(c)) { push(c); i++; continue; }
    let m = /^-?\d+/.exec(src.slice(i));
    if (m) { push('int', Number(m[0])); i += m[0].length; if (/^:(int32|int64|bigint)/.test(src.slice(i))) i += src.slice(i).match(/^:\w+/)[0].length; continue; }
    m = /^[A-Za-z_][A-Za-z0-9_]*/.exec(src.slice(i));
    if (m) { push('id', m[0]); i += m[0].length; continue; }
    throw new SyntaxError(`hydra line ${line}: unexpected character ${JSON.stringify(c)}`);
  }
  return toks;
}

// ---------------------------------------------------------------- parser
function parse(src) {
  const t = lex(src); let p = 0;
  const peek = (k = 0) => t[p + k], at = (ty, v) => peek() && peek().t === ty && (v === undefined || peek().v === v);
  const eat = (ty, v) => { if (!at(ty, v)) throw new SyntaxError(`hydra line ${peek()?.line ?? 'EOF'}: expected ${v ?? ty}, got ${peek() ? (peek().v ?? peek().t) : 'end of file'}`); return t[p++]; };
  const qname = () => { const parts = [eat('id').v]; while (at('.') && peek(1)?.t === 'id') { p++; parts.push(eat('id').v); } return parts.join('.'); };
  const type = () => {
    let a;
    if (at('(')) { eat('('); a = type(); eat(')'); }
    else {
      const n = eat('id').v;
      if (n === 'list') { eat('<'); a = { list: type() }; eat('>'); }
      else a = { string: 'string', int32: 'int', int64: 'int', boolean: 'bool', resource: 'resource' }[n] || (() => { throw new SyntaxError(`hydra: unsupported type ${n}`); })();
    }
    if (at('→')) { eat('→'); const r = type(); return r.fn ? { fn: { params: [a, ...r.fn.params], ret: r.fn.ret } } : { fn: { params: [a], ret: r } }; }
    return a;
  };
  const expr = () => {
    if (at('λ')) { const ps = []; while (at('λ')) { eat('λ'); ps.push(eat('id').v); eat('.'); } return { lam: ps, body: expr() }; }
    if (at('id', 'let')) { eat('id'); const bs = []; do { const n = eat('id').v; eat(':='); bs.push([n, expr()]); } while (!at('id', 'in') && at('id') && peek(1)?.t === ':='); eat('id', 'in'); return { let: bs, body: expr() }; }
    const head = atom(); const args = [];
    while (peek() && (at('str') || at('int') || at('(') || at('[') || (at('id') && !['in', 'term', 'let'].includes(peek().v)))) args.push(atom());
    return args.length ? { call: head, args } : head;
  };
  const atom = () => {
    if (at('str')) return { lit: eat('str').v };
    if (at('int')) return { lit: eat('int').v };
    if (at('(')) { eat('('); const e = expr(); eat(')'); return e; }
    if (at('[')) { eat('['); const xs = []; if (!at(']')) { xs.push(expr()); while (at(',')) { eat(','); xs.push(expr()); } } eat(']'); return { list: xs }; }
    if (at('id', 'true')) { p++; return { lit: true }; }
    if (at('id', 'false')) { p++; return { lit: false }; }
    return { name: qname() };
  };
  eat('id', 'module'); const mod = qname(); const imports = {}, terms = [];
  while (at('id', 'import')) { eat('id'); const q = qname(); eat('id', 'as'); imports[eat('id').v] = q; }
  while (p < t.length) { eat('id', 'term'); const n = eat('id').v; eat(':'); const ty = type(); eat('='); terms.push({ name: n, type: ty, expr: expr() }); }
  return { mod, imports, terms };
}

// ---------------------------------------------------------------- hydra.core.lib -> sov primitives
const P = (prim) => (...a) => ({ prim, args: a });
const PRIMS = {
  'strings.concat': (l) => ({ prim: 'join', args: [{ lit: '' }, l] }), 'strings.cat': (l) => ({ prim: 'join', args: [{ lit: '' }, l] }),
  'strings.concat2': P('concat'), 'strings.cat2': P('concat'), 'strings.length': P('str-len'),
  'strings.intercalate': P('join'), 'strings.unlines': (l) => ({ prim: 'concat', args: [{ prim: 'join', args: [{ lit: '\n' }, l] }, { lit: '\n' }] }),
  'strings.startsWith': (pre, s) => ({ prim: 'starts-with', args: [s, pre] }), 'strings.endsWith': (suf, s) => ({ prim: 'ends-with', args: [s, suf] }),
  'strings.null': (s) => ({ prim: '=', args: [s, { lit: '' }] }), 'strings.splitOn': (sep, s) => ({ prim: 'split', args: [s, sep] }), 'strings.toLower': P('lower'), 'strings.toUpper': P('upper'),
  'lists.map': P('map'), 'lists.filter': P('filter'), 'lists.foldl': P('fold'), 'lists.length': P('len'),
  'lists.concat': P('flatten'), 'lists.concat2': P('append'), 'lists.null': (l) => ({ prim: '=', args: [{ prim: 'len', args: [l] }, { lit: 0 }] }),
  'logic.ifElse': (c, a, b) => ({ if: [c, a, b] }), 'logic.and': P('and'), 'logic.or': P('or'), 'logic.not': P('not'),
  'equality.equal': P('='), 'equality.lt': P('<'), 'equality.gt': P('>'), 'equality.lte': P('<='), 'equality.gte': P('>='),
  'ordering.lt': P('<'), 'ordering.gt': P('>'), 'literals.showInt32': P('int->str'),
  'math.add': P('+'), 'math.sub': P('-'), 'math.mul': P('*'), 'math.div': P('/'), 'math.mod': P('mod'),
  // sov extension: effects as data
  'effects.file': P('file'), 'effects.route': P('route'), 'effects.secretFile': P('secret-file'), 'effects.gitRepo': P('git-repo'),
  'effects.probe': P('probe'), 'effects.service': P('service'), 'effects.package': P('package'), 'effects.htmlEscape': P('html-escape'),
};
const LIB = { 'hydra.core.lib.strings': 'strings', 'hydra.core.lib.lists': 'lists', 'hydra.core.lib.logic': 'logic', 'hydra.core.lib.equality': 'equality',
  'hydra.core.lib.ordering': 'ordering', 'hydra.core.lib.literals': 'literals', 'hydra.core.lib.math': 'math', 'sov.effects': 'effects' };

// ---------------------------------------------------------------- translation
export function compileHydra(src, store) {
  const { mod, imports, terms } = parse(src);
  const nm = { ...names(store) }, local = {}, out = [];
  const resolveName = (n, scope) => {
    if (scope.has(n)) return { var: n };
    const short = n.startsWith(mod + '.') ? n.slice(mod.length + 1) : n;
    if (local[short]) return { ref: local[short] };
    const dot = n.indexOf('.');
    if (dot > 0) {
      const alias = n.slice(0, dot), rest = n.slice(dot + 1), target = imports[alias];
      if (target && LIB[target]) { const k = `${LIB[target]}.${rest}`; if (!PRIMS[k]) throw new TypeErr(`${mod}: Hydra primitive ${target}.${rest} is not supported yet`); return { prim: k }; }
      const full = target ? `${target}.${rest}` : n;
      if (nm[full]) return { ref: nm[full] };
    }
    throw new TypeErr(`${mod}: unknown name ${n} (terms must be defined before use; modules imported and added first)`);
  };
  const tr = (e, scope) => {
    if ('lit' in e) return { lit: e.lit };
    if ('list' in e) return { list: e.list.map(x => tr(x, scope)) };
    if ('name' in e) { const r = resolveName(e.name, scope); if (r.prim) throw new TypeErr(`${mod}: primitive ${e.name} must be applied to its arguments`); return r; }
    if ('lam' in e) { const sc = new Set([...scope, ...e.lam]); return { fn: e.lam.map(x => [x, null]), body: tr(e.body, sc) }; }
    if ('let' in e) { let sc = new Set(scope); const bs = e.let.map(([n, x]) => { const v = tr(x, sc); sc = new Set([...sc, n]); return [n, v]; }); return { let: bs, body: tr(e.body, sc) }; }
    if ('call' in e) {
      const args = e.args.map(x => tr(x, scope));
      if ('name' in e.call) { const r = resolveName(e.call.name, scope); if (r.prim) return PRIMS[r.prim](...args); return { app: r, args }; }
      return { app: tr(e.call, scope), args };
    }
    throw new TypeErr(`${mod}: unsupported expression`);
  };
  const meta = {};
  for (const term of terms) {
    let expr = tr(term.expr, new Set());
    // λ-terms take their parameter types from the declared signature
    if (expr.fn && term.type.fn) {
      if (expr.fn.length !== term.type.fn.params.length) throw new TypeErr(`${mod}.${term.name}: ${expr.fn.length} parameter(s) but the type ${typeStr(term.type)} has ${term.type.fn.params.length}`);
      expr.fn.forEach((p, i) => { p[1] = term.type.fn.params[i]; });
    }
    if (expr.list && term.type.list) expr.of = term.type.list;
    let sig; try { sig = typeOf(expr, {}, resolver(store)); } catch (e) { throw new TypeErr(`${mod}.${term.name}: ${e.message}`); }
    const want = term.type; const ok = JSON.stringify(sig) === JSON.stringify(want) || (want.fn && sig.fn && JSON.stringify(sig.fn.params) === JSON.stringify(want.fn.params) && JSON.stringify(sig.fn.ret) === JSON.stringify(want.fn.ret));
    if (!ok) throw new TypeErr(`${mod}.${term.name}: declared ${typeStr(want)} but the definition has type ${typeStr(sig)}`);
    if (['pieceId', 'title', 'summary', 'version', 'license', 'needs', 'output'].includes(term.name)) { meta[term.name] = 'lit' in expr ? expr.lit : expr.list?.map(x => x.lit); continue; }
    const obj = { type: 'sov/fn', name: `${mod}.${term.name}`, summary: `Hydra term ${mod}.${term.name}`, sig, expr, uses: [...refsOf(expr)].sort(), source: 'hydra' };
    const h = store.put(obj); local[term.name] = h; nm[obj.name] = h; bindName(store, obj.name, h);
    out.push({ kind: 'sov/fn', name: obj.name, hash: h });
  }
  if (meta.pieceId && local.main) {
    const main = store.get(local.main);
    if (!main.sig.fn) throw new TypeErr(`${mod}.main must be a function`);
    const params = terms.find(x => x.name === 'main').expr.lam || [];
    const inputs = Object.fromEntries(params.map((n, i) => [n, main.sig.fn.params[i]]));
    const port = meta.output || (JSON.stringify(main.sig.fn.ret) === '{"list":"resource"}' ? 'resources' : 'out');
    const tests = Object.keys(local).filter(n => n.startsWith('test_')).map(n => ({ name: n.slice(5).replace(/_/g, ' '), closed: true, check: { ref: local[n] } }));
    const piece = { type: 'sov/piece', name: meta.pieceId, version: meta.version || '0.1.0', summary: meta.summary || meta.title || '', license: meta.license || 'MIT',
      inputs, outputs: { [port]: main.sig.fn.ret }, needs: [...(meta.needs || [])].sort(),
      impl: { record: [[port, { app: { ref: local.main }, args: params.map(n => ({ var: n })) }]] }, invariants: [], tests, source: 'hydra', module: mod };
    piece.uses = [...refsOf([piece.impl, piece.tests])].sort();
    const errs = validatePiece(piece, store); if (errs.length) throw new TypeErr(`${meta.pieceId}:\n  ${errs.join('\n  ')}`);
    const h = store.put(piece); bindName(store, piece.name, h);
    out.push({ kind: 'sov/piece', name: piece.name, hash: h });
  }
  return out;
}
