// The sov core language: a total, simply typed lambda calculus with records, lists,
// a fixed set of primitives, and resource constructors (effects as data).
// No general recursion, so every well-typed expression terminates; fuel bounds its cost.
import { hashOf } from './canon.mjs';

// ---------------------------------------------------------------- reader (s-expressions)
export function read(src) {
  const out = []; let i = 0, line = 1;
  const stack = [out];
  while (i < src.length) {
    const c = src[i];
    if (c === '\n') { line++; i++; continue; }
    if (/\s/.test(c)) { i++; continue; }
    if (c === ';') { while (i < src.length && src[i] !== '\n') i++; continue; }
    if (c === '(' || c === '[') { const l = { t: 'list', items: [], line }; stack.at(-1).push(l); stack.push(l.items); i++; continue; }
    if (c === ')' || c === ']') { if (stack.length === 1) throw new SyntaxError(`line ${line}: unexpected )`); stack.pop(); i++; continue; }
    if (c === '"') {
      let j = i + 1;
      while (j < src.length && src[j] !== '"') { if (src[j] === '\\') j++; if (src[j] === '\n') line++; j++; }
      if (j >= src.length) throw new SyntaxError(`line ${line}: unterminated string`);
      let v; try { v = JSON.parse(src.slice(i, j + 1).replace(/\n/g, '\\n')); } catch { throw new SyntaxError(`line ${line}: bad string literal`); }
      stack.at(-1).push({ t: 'str', v, line }); i = j + 1; continue;
    }
    let j = i; while (j < src.length && !/[\s()[\];"]/.test(src[j])) j++;
    const tok = src.slice(i, j);
    if (/^-?\d+$/.test(tok)) {
      const v = Number(tok); if (!Number.isSafeInteger(v)) throw new SyntaxError(`line ${line}: integer out of range`);
      stack.at(-1).push({ t: 'int', v, line });
    } else stack.at(-1).push({ t: 'sym', v: tok, line });
    i = j;
  }
  if (stack.length !== 1) throw new SyntaxError('unbalanced parentheses');
  return out;
}

// ---------------------------------------------------------------- types
export const BASE = new Set(['int', 'bool', 'string', 'resource']);
export function parseType(s) {
  if (s.t === 'sym' && BASE.has(s.v)) return s.v;
  if (s.t === 'list' && s.items[0]?.t === 'sym') {
    const [h, ...rest] = s.items;
    if (h.v === 'list' && rest.length === 1) return { list: parseType(rest[0]) };
    if (h.v === 'record') {
      const fields = {};
      for (const f of rest) {
        if (f.t !== 'list' || f.items.length !== 2 || f.items[0].t !== 'sym') throw new SyntaxError(`line ${f.line}: record field must be (name type)`);
        fields[f.items[0].v] = parseType(f.items[1]);
      }
      return { record: fields };
    }
    if (h.v === '->' && rest.length >= 1) return { fn: { params: rest.slice(0, -1).map(parseType), ret: parseType(rest.at(-1)) } };
  }
  throw new SyntaxError(`line ${s.line}: not a type: ${show(s)}`);
}
export function typeStr(t) {
  if (typeof t === 'string') return t;
  if (t.list) return `(list ${typeStr(t.list)})`;
  if (t.record) return `(record${Object.keys(t.record).sort().map(k => ` (${k} ${typeStr(t.record[k])})`).join('')})`;
  if (t.fn) return `(-> ${[...t.fn.params, t.fn.ret].map(typeStr).join(' ')})`;
  return '?';
}
// Returns null when `actual` fits `expected`, else a human-readable explanation.
export function mismatch(expected, actual, where = '') {
  const at = where ? ` at ${where}` : '';
  if (typeof expected === 'string' || typeof actual === 'string') return expected === actual ? null : `expected ${typeStr(expected)} but got ${typeStr(actual)}${at}`;
  if (expected.list && actual.list) return mismatch(expected.list, actual.list, `${where}[]`);
  if (expected.record && actual.record) {
    for (const k of Object.keys(expected.record)) {
      if (!(k in actual.record)) return `missing field "${k}"${at} (expected ${typeStr(expected.record[k])})`;
      const m = mismatch(expected.record[k], actual.record[k], `${where}.${k}`); if (m) return m;
    }
    for (const k of Object.keys(actual.record)) if (!(k in expected.record)) return `unexpected field "${k}"${at}`;
    return null;
  }
  if (expected.fn && actual.fn) {
    if (expected.fn.params.length !== actual.fn.params.length) return `expected a function of ${expected.fn.params.length} argument(s) but got ${actual.fn.params.length}${at}`;
    for (let i = 0; i < expected.fn.params.length; i++) { const m = mismatch(expected.fn.params[i], actual.fn.params[i], `${where}(arg ${i + 1})`); if (m) return m; }
    return mismatch(expected.fn.ret, actual.fn.ret, `${where}(result)`);
  }
  return `expected ${typeStr(expected)} but got ${typeStr(actual)}${at}`;
}
export const typeEq = (a, b) => mismatch(a, b) === null;

// ---------------------------------------------------------------- primitives
const I = 'int', B = 'bool', S = 'string', R = 'resource';
const fnT = (params, ret) => ({ fn: { params, ret } });
const MONO = {
  '+': [[I, I], I], '-': [[I, I], I], '*': [[I, I], I], '/': [[I, I], I], 'mod': [[I, I], I],
  '<': [[I, I], B], '<=': [[I, I], B], '>': [[I, I], B], '>=': [[I, I], B],
  'and': [[B, B], B], 'or': [[B, B], B], 'not': [[B], B],
  'str-len': [[S], I], 'join': [[S, { list: S }], S], 'split': [[S, S], { list: S }], 'int->str': [[I], S],
  'starts-with': [[S, S], B], 'ends-with': [[S, S], B], 'contains': [[S, S], B], 'replace': [[S, S, S], S],
  'lower': [[S], S], 'upper': [[S], S], 'trim': [[S], S], 'html-escape': [[S], S], 'range': [[I, I], { list: I }],
  'file': [[S, S], R], 'dir': [[S], R], 'route': [[S, S, S, S], R], 'handler': [[S, S, fnT([S], S)], R],
  'git-repo': [[S, S], R], 'probe': [[S, S, S], R], 'secret-file': [[S, S], R],
  'res-kind': [[R], S], 'res-path': [[R], S], 'res-content': [[R], S],
  'service': [[S, { list: S }], R], 'package': [[S], R],
  'codepoints': [[S], { list: I }], 'from-codepoints': [[{ list: I }], S],
  'char-alnum': [[I], B], 'char-alpha': [[I], B], 'char-digit': [[I], B], 'char-space': [[I], B], 'char-upper': [[I], B], 'char-lower': [[I], B],
  'char-to-lower': [[I], I], 'char-to-upper': [[I], I],
};
const GENERIC = new Set(['map', 'filter', 'fold', 'len', 'append', 'flatten', 'nth-or', '=', 'concat', 'sort']);
export const PRIMS = new Set([...Object.keys(MONO), ...GENERIC]);

// ---------------------------------------------------------------- expression syntax -> AST
const KEYWORDS = new Set(['fn', 'let', 'if', 'record', 'get', 'list', 'list-of', 'true', 'false']);
export function parseExpr(s, names = {}) {
  switch (s.t) {
    case 'int': return { lit: s.v };
    case 'str': return { lit: s.v };
    case 'sym':
      if (s.v === 'true') return { lit: true };
      if (s.v === 'false') return { lit: false };
      if (names[s.v]) return { ref: names[s.v] };
      return { var: s.v };
    case 'list': {
      const [h, ...a] = s.items;
      if (!h) throw new SyntaxError(`line ${s.line}: empty application`);
      const P = (x) => parseExpr(x, names);
      if (h.t === 'sym') switch (h.v) {
        case 'fn': {
          if (a.length !== 2 || a[0].t !== 'list') throw new SyntaxError(`line ${s.line}: (fn ((x type) ...) body)`);
          const params = a[0].items.map(p => { if (p.t !== 'list' || p.items.length !== 2 || p.items[0].t !== 'sym') throw new SyntaxError(`line ${s.line}: fn parameter must be (name type)`); return [p.items[0].v, parseType(p.items[1])]; });
          return { fn: params, body: P(a[1]) };
        }
        case 'let': {
          if (a.length !== 2 || a[0].t !== 'list') throw new SyntaxError(`line ${s.line}: (let ((x e) ...) body)`);
          return { let: a[0].items.map(b => { if (b.t !== 'list' || b.items.length !== 2 || b.items[0].t !== 'sym') throw new SyntaxError(`line ${s.line}: let binding must be (name expr)`); return [b.items[0].v, P(b.items[1])]; }), body: P(a[1]) };
        }
        case 'if': if (a.length !== 3) throw new SyntaxError(`line ${s.line}: (if c a b)`); return { if: a.map(P) };
        case 'record': return { record: a.map(f => { if (f.t !== 'list' || f.items.length !== 2 || f.items[0].t !== 'sym') throw new SyntaxError(`line ${s.line}: record field must be (name expr)`); return [f.items[0].v, P(f.items[1])]; }) };
        case 'get': if (a.length !== 2 || a[1].t !== 'sym') throw new SyntaxError(`line ${s.line}: (get expr field)`); return { get: [P(a[0]), a[1].v] };
        case 'list': return { list: a.map(P) };
        case 'list-of': if (!a.length) throw new SyntaxError(`line ${s.line}: (list-of type e...)`); return { list: a.slice(1).map(P), of: parseType(a[0]) };
        default:
          if (PRIMS.has(h.v) && !names[h.v]) return { prim: h.v, args: a.map(P) };
      }
      return { app: parseExpr(h, names), args: a.map(P) };
    }
  }
  throw new SyntaxError('bad expression');
}

// AST -> source text (used to show the definition behind any graph node)
export function print(e) {
  if ('lit' in e) return typeof e.lit === 'string' ? JSON.stringify(e.lit) : String(e.lit);
  if ('var' in e) return e.var;
  if ('ref' in e) return e.name || e.ref;
  if ('db' in e) return `#${e.db}`;
  if ('fn' in e) return `(fn (${e.fn.map(([n, t]) => `(${n} ${typeStr(t)})`).join(' ')}) ${print(e.body)})`;
  if ('let' in e) return `(let (${e.let.map(([n, x]) => `(${n} ${print(x)})`).join(' ')}) ${print(e.body)})`;
  if ('if' in e) return `(if ${e.if.map(print).join(' ')})`;
  if ('record' in e) return `(record ${e.record.map(([n, x]) => `(${n} ${print(x)})`).join(' ')})`;
  if ('get' in e) return `(get ${print(e.get[0])} ${e.get[1]})`;
  if ('list' in e) return e.of ? `(list-of ${typeStr(e.of)}${e.list.map(x => ' ' + print(x)).join('')})` : `(list${e.list.map(x => ' ' + print(x)).join('')})`;
  if ('prim' in e) return `(${e.prim}${e.args.map(x => ' ' + print(x)).join('')})`;
  if ('app' in e) return `(${print(e.app)}${e.args.map(x => ' ' + print(x)).join('')})`;
  return '?';
}
const show = (s) => s.t === 'list' ? `(${s.items.map(show).join(' ')})` : s.t === 'str' ? JSON.stringify(s.v) : String(s.v);

// ---------------------------------------------------------------- type checker
export class TypeErr extends Error {}
const fail = (msg) => { throw new TypeErr(msg); };

// resolve(hash) -> { expr, type } for referenced library functions
export function typeOf(e, env = {}, resolve = () => fail('no references allowed here')) {
  const T = (x, en = env) => typeOf(x, en, resolve);
  if ('lit' in e) return typeof e.lit === 'number' ? I : typeof e.lit === 'boolean' ? B : S;
  if ('var' in e) { if (!(e.var in env)) fail(`unbound name "${e.var}"`); return env[e.var]; }
  if ('ref' in e) return resolve(e.ref).type;
  if ('fn' in e) {
    const untyped = e.fn.find(p => p[1] == null); if (untyped) fail(`cannot infer the type of parameter ${untyped[0]}; give it a type`);
    const en = { ...env }; for (const [n, t] of e.fn) en[n] = t; return fnT(e.fn.map(p => p[1]), T(e.body, en));
  }
  if ('let' in e) { const en = { ...env }; for (const [n, x] of e.let) en[n] = T(x, en); return T(e.body, en); }
  if ('if' in e) {
    const c = T(e.if[0]); if (c !== B) fail(`if condition: expected bool but got ${typeStr(c)}`);
    const a = T(e.if[1]), b = T(e.if[2]); const m = mismatch(a, b); if (m) fail(`if branches differ: ${m}`); return a;
  }
  if ('record' in e) { const f = {}; for (const [n, x] of e.record) { if (n in f) fail(`duplicate field ${n}`); f[n] = T(x); } return { record: f }; }
  if ('get' in e) {
    const r = T(e.get[0]); if (!r.record) fail(`get ${e.get[1]}: expected a record but got ${typeStr(r)}`);
    if (!(e.get[1] in r.record)) fail(`get: record ${typeStr(r)} has no field "${e.get[1]}"`); return r.record[e.get[1]];
  }
  if ('list' in e) {
    const ts = e.list.map(x => T(x)); const el = e.of || ts[0];
    if (!el) fail('empty list needs an element type: (list-of type)');
    ts.forEach((t, i) => { const m = mismatch(el, t); if (m) fail(`list element ${i + 1}: ${m}`); });
    return { list: el };
  }
  if ('app' in e) {
    const f = T(e.app); if (!f.fn) fail(`cannot call a value of type ${typeStr(f)}`);
    f.fn.params.forEach((pt, i) => { const a = e.args[i]; if (pt.fn && a?.fn && a.fn.length === pt.fn.params.length) a.fn.forEach((q, j) => { if (q[1] == null) q[1] = pt.fn.params[j]; }); });
    if (f.fn.params.length !== e.args.length) fail(`function expects ${f.fn.params.length} argument(s), got ${e.args.length}`);
    e.args.forEach((x, i) => { const m = mismatch(f.fn.params[i], T(x)); if (m) fail(`argument ${i + 1}: ${m}`); });
    return f.fn.ret;
  }
  if ('prim' in e) {
    // Untyped λ arguments of list primitives (from Hydra) get their types from the list.
    const lam = e.args[0]?.fn && e.args[0].fn.some(q => q[1] == null) ? e.args[0] : null;
    if (lam && ['map', 'filter', 'sort'].includes(e.prim) && e.args.length === 2) { const lt = T(e.args[1]); if (lt.list && lam.fn.length === 1) lam.fn[0][1] = lt.list; }
    if (lam && e.prim === 'fold' && e.args.length === 3) { const z = T(e.args[1]), lt = T(e.args[2]); if (lt.list && lam.fn.length === 2) { lam.fn[0][1] = z; lam.fn[1][1] = lt.list; } }
    if (MONO[e.prim]) MONO[e.prim][0].forEach((pt, i) => { const a = e.args[i]; if (pt.fn && a?.fn && a.fn.length === pt.fn.params.length) a.fn.forEach((q, j) => { if (q[1] == null) q[1] = pt.fn.params[j]; }); });
    const p = e.prim, ts = e.args.map(x => T(x));
    const need = (n) => { if (ts.length !== n) fail(`${p} expects ${n} argument(s), got ${ts.length}`); };
    const listArg = (i) => { if (!ts[i].list) fail(`${p} argument ${i + 1}: expected a list but got ${typeStr(ts[i])}`); return ts[i].list; };
    const fnArg = (i, n) => { if (!ts[i].fn || ts[i].fn.params.length !== n) fail(`${p} argument ${i + 1}: expected a function of ${n} argument(s) but got ${typeStr(ts[i])}`); return ts[i].fn; };
    if (MONO[p]) {
      const [ps, ret] = MONO[p]; need(ps.length);
      ps.forEach((pt, i) => { const m = mismatch(pt, ts[i]); if (m) fail(`${p} argument ${i + 1}: ${m}`); });
      return ret;
    }
    switch (p) {
      case 'map': { need(2); const f = fnArg(0, 1), a = listArg(1); const m = mismatch(f.params[0], a); if (m) fail(`map: ${m}`); return { list: f.ret }; }
      case 'filter': { need(2); const f = fnArg(0, 1), a = listArg(1); const m = mismatch(f.params[0], a) || mismatch(B, f.ret); if (m) fail(`filter: ${m}`); return { list: a }; }
      case 'sort': { need(2); const f = fnArg(0, 1), a = listArg(1); const m = mismatch(f.params[0], a); if (m) fail(`sort: ${m}`); if (f.ret !== S && f.ret !== I) fail('sort: key must be int or string'); return { list: a }; }
      case 'fold': { need(3); const f = fnArg(0, 2), a = listArg(2); const m = mismatch(f.params[0], ts[1]) || mismatch(f.params[1], a) || mismatch(ts[1], f.ret); if (m) fail(`fold: ${m}`); return ts[1]; }
      case 'len': need(1); listArg(0); return I;
      case 'append': { need(2); const a = listArg(0); const m = mismatch(ts[0], ts[1]); if (m) fail(`append: ${m}`); return ts[0]; }
      case 'flatten': { need(1); const a = listArg(0); if (!a.list) fail('flatten: expected a list of lists'); return a; }
      case 'nth-or': { need(3); const a = listArg(0); const m = mismatch(I, ts[1]) || mismatch(a, ts[2]); if (m) fail(`nth-or: ${m}`); return a; }
      case '=': { need(2); const m = mismatch(ts[0], ts[1]); if (m) fail(`=: ${m}`); if (JSON.stringify(ts[0]).includes('"fn"')) fail('=: functions cannot be compared'); return B; }
      case 'concat': ts.forEach((t, i) => { if (t !== S) fail(`concat argument ${i + 1}: expected string but got ${typeStr(t)}`); }); return S;
    }
  }
  fail('unknown expression form');
}

// ---------------------------------------------------------------- runtime values
export class Rec { constructor(fields) { this.f = fields; Object.freeze(this); } }
export class Closure { constructor(params, body, env) { this.params = params; this.body = body; this.env = env; } }
export class Res { constructor(kind, fields) { this.kind = kind; this.fields = fields; Object.freeze(this); } }
export class EvalErr extends Error {}

export const LIMITS = { fuel: 1_000_000, maxString: 8 * 1024 * 1024, maxList: 1_000_000 };
const RESOURCE_FIELDS = {
  file: ['path', 'content'], dir: ['path'], route: ['host', 'path', 'contentType', 'body'], handler: ['host', 'prefix', 'fn'],
  'git-repo': ['name', 'description'], probe: ['name', 'url', 'expect'], 'secret-file': ['path', 'secret'],
  service: ['unit', 'files'], package: ['name'],
};
const chkInt = (n) => { if (!Number.isSafeInteger(n)) throw new EvalErr('integer overflow'); return n; };
const htmlEscape = (s) => s.replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

export function makeCtx(opts = {}) { return { fuel: opts.fuel ?? LIMITS.fuel, resolve: opts.resolve || (() => { throw new EvalErr('no references'); }), cache: new Map() }; }

export function evaluate(e, env, ctx) {
  if (--ctx.fuel < 0) throw new EvalErr('out of fuel (resource limit reached)');
  if ('lit' in e) return e.lit;
  if ('var' in e) return env[e.var];
  if ('ref' in e) {
    if (!ctx.cache.has(e.ref)) ctx.cache.set(e.ref, evaluate(ctx.resolve(e.ref).expr, {}, ctx));
    return ctx.cache.get(e.ref);
  }
  if ('fn' in e) return new Closure(e.fn.map(p => p[0]), e.body, env);
  if ('let' in e) { let en = env; for (const [n, x] of e.let) en = { ...en, [n]: evaluate(x, en, ctx) }; return evaluate(e.body, en, ctx); }
  if ('if' in e) return evaluate(e.if[0], env, ctx) ? evaluate(e.if[1], env, ctx) : evaluate(e.if[2], env, ctx);
  if ('record' in e) { const f = {}; for (const [n, x] of e.record) f[n] = evaluate(x, env, ctx); return new Rec(f); }
  if ('get' in e) return evaluate(e.get[0], env, ctx).f[e.get[1]];
  if ('list' in e) return Object.freeze(e.list.map(x => evaluate(x, env, ctx)));
  if ('app' in e) return apply(evaluate(e.app, env, ctx), e.args.map(x => evaluate(x, env, ctx)), ctx);
  if ('prim' in e) return prim(e.prim, e.args.map(x => evaluate(x, env, ctx)), ctx);
  throw new EvalErr('unknown expression form');
}
export function apply(f, args, ctx) {
  if (!(f instanceof Closure)) throw new EvalErr('not a function');
  const en = { ...f.env }; f.params.forEach((p, i) => { en[p] = args[i]; });
  return evaluate(f.body, en, ctx);
}
function bound(v) {
  if (typeof v === 'string' && v.length > LIMITS.maxString) throw new EvalErr('string too large (resource limit reached)');
  if (Array.isArray(v) && v.length > LIMITS.maxList) throw new EvalErr('list too large (resource limit reached)');
  return v;
}
export function valueEq(a, b) {
  if (a instanceof Rec && b instanceof Rec) return Object.keys(a.f).every(k => valueEq(a.f[k], b.f[k]));
  if (a instanceof Res && b instanceof Res) return a.kind === b.kind && RESOURCE_FIELDS[a.kind].every(k => valueEq(a.fields[k], b.fields[k]));
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => valueEq(x, b[i]));
  return a === b;
}
function prim(p, a, ctx) {
  ctx.fuel -= 1;
  switch (p) {
    case '+': return chkInt(a[0] + a[1]); case '-': return chkInt(a[0] - a[1]); case '*': return chkInt(a[0] * a[1]);
    case '/': if (a[1] === 0) throw new EvalErr('division by zero'); return Math.trunc(a[0] / a[1]);
    case 'mod': if (a[1] === 0) throw new EvalErr('division by zero'); return a[0] % a[1];
    case '<': return a[0] < a[1]; case '<=': return a[0] <= a[1]; case '>': return a[0] > a[1]; case '>=': return a[0] >= a[1];
    case 'and': return a[0] && a[1]; case 'or': return a[0] || a[1]; case 'not': return !a[0];
    case '=': return valueEq(a[0], a[1]);
    case 'str-len': return [...a[0]].length;
    case 'concat': return bound(a.join(''));
    case 'join': ctx.fuel -= a[1].length; return bound(a[1].join(a[0]));
    case 'split': ctx.fuel -= a[0].length; return Object.freeze(a[1] === '' ? [...a[0]] : a[0].split(a[1]));
    case 'int->str': return String(a[0]);
    case 'starts-with': return a[0].startsWith(a[1]); case 'ends-with': return a[0].endsWith(a[1]);
    case 'contains': return a[0].includes(a[1]);
    case 'replace': ctx.fuel -= a[0].length; return a[1] === '' ? a[0] : bound(a[0].split(a[1]).join(a[2]));
    case 'lower': return a[0].toLowerCase(); case 'upper': return a[0].toUpperCase(); case 'trim': return a[0].trim();
    case 'html-escape': return htmlEscape(a[0]);
    case 'range': { const n = Math.max(0, a[1] - a[0]); if (n > LIMITS.maxList) throw new EvalErr('list too large (resource limit reached)'); ctx.fuel -= n; if (ctx.fuel < 0) throw new EvalErr('out of fuel (resource limit reached)'); return Object.freeze(Array.from({ length: n }, (_, i) => a[0] + i)); }
    case 'map': return Object.freeze(a[1].map(x => apply(a[0], [x], ctx)));
    case 'filter': return Object.freeze(a[1].filter(x => apply(a[0], [x], ctx)));
    case 'sort': { const keyed = a[1].map(x => [apply(a[0], [x], ctx), x]); keyed.sort((p, q) => p[0] < q[0] ? -1 : p[0] > q[0] ? 1 : 0); return Object.freeze(keyed.map(k => k[1])); }
    case 'fold': { let acc = a[1]; for (const x of a[2]) acc = apply(a[0], [acc, x], ctx); return acc; }
    case 'len': return a[0].length;
    case 'append': return bound(Object.freeze([...a[0], ...a[1]]));
    case 'flatten': return bound(Object.freeze(a[0].flat()));
    case 'nth-or': return a[1] >= 0 && a[1] < a[0].length ? a[0][a[1]] : a[2];
    case 'codepoints': ctx.fuel -= a[0].length; return Object.freeze([...a[0]].map(c => c.codePointAt(0)));
    case 'from-codepoints': ctx.fuel -= a[0].length; try { return bound(String.fromCodePoint(...a[0])); } catch { throw new EvalErr('invalid code point'); }
    case 'char-alnum': return /[\p{L}\p{N}]/u.test(String.fromCodePoint(a[0]));
    case 'char-alpha': return /\p{L}/u.test(String.fromCodePoint(a[0]));
    case 'char-digit': return a[0] >= 48 && a[0] <= 57;
    case 'char-space': return /\s/u.test(String.fromCodePoint(a[0]));
    case 'char-upper': return /\p{Lu}/u.test(String.fromCodePoint(a[0]));
    case 'char-lower': return /\p{Ll}/u.test(String.fromCodePoint(a[0]));
    case 'char-to-lower': return String.fromCodePoint(a[0]).toLowerCase().codePointAt(0);
    case 'char-to-upper': return String.fromCodePoint(a[0]).toUpperCase().codePointAt(0);
    case 'res-kind': return a[0].kind;
    case 'res-path': { const f = a[0].fields; return f.path ?? (f.host !== undefined ? f.host + (f.path ?? f.prefix) : f.name ?? ''); }
    case 'res-content': { const f = a[0].fields; return typeof f.content === 'string' ? f.content : typeof f.body === 'string' ? f.body : typeof f.description === 'string' ? f.description : ''; }
  }
  if (RESOURCE_FIELDS[p]) {
    const names = RESOURCE_FIELDS[p], f = {}; names.forEach((n, i) => { f[n] = a[i]; });
    return new Res(p, f);
  }
  throw new EvalErr(`unknown primitive ${p}`);
}

// ---------------------------------------------------------------- JSON <-> runtime values
export function checkJson(t, v, where = 'value') {
  if (t === I) return Number.isSafeInteger(v) ? null : `${where}: expected int but got ${JSON.stringify(v)}`;
  if (t === B) return typeof v === 'boolean' ? null : `${where}: expected bool but got ${JSON.stringify(v)}`;
  if (t === S) return typeof v === 'string' ? null : `${where}: expected string but got ${JSON.stringify(v)}`;
  if (t === R) return v && typeof v === 'object' && RESOURCE_FIELDS[v.resource] ? null : `${where}: expected resource`;
  if (t.list) { if (!Array.isArray(v)) return `${where}: expected a list but got ${JSON.stringify(v)?.slice(0, 40)}`; for (let i = 0; i < v.length; i++) { const m = checkJson(t.list, v[i], `${where}[${i}]`); if (m) return m; } return null; }
  if (t.record) {
    if (!v || typeof v !== 'object' || Array.isArray(v)) return `${where}: expected a record`;
    for (const k of Object.keys(t.record)) { if (!(k in v)) return `${where}: missing field "${k}"`; const m = checkJson(t.record[k], v[k], `${where}.${k}`); if (m) return m; }
    for (const k of Object.keys(v)) if (!(k in t.record)) return `${where}: unexpected field "${k}"`;
    return null;
  }
  return `${where}: functions cannot be given as data`;
}
export function fromJson(t, v) {
  if (t.list) return Object.freeze(v.map(x => fromJson(t.list, x)));
  if (t.record) { const f = {}; for (const k of Object.keys(t.record)) f[k] = fromJson(t.record[k], v[k]); return new Rec(f); }
  if (t === R) { const { resource, ...f } = v; return new Res(resource, f); }
  return v;
}
export function toJson(v) {
  if (v instanceof Rec) { const o = {}; for (const k of Object.keys(v.f)) o[k] = toJson(v.f[k]); return o; }
  if (v instanceof Res) { const o = { resource: v.kind }; for (const k of Object.keys(v.fields)) o[k] = v.fields[k] instanceof Closure ? { function: '(-> string string)' } : toJson(v.fields[k]); return o; }
  if (v instanceof Closure) return { function: true };
  if (Array.isArray(v)) return v.map(toJson);
  return v;
}

// ---------------------------------------------------------------- structural identity
// Alpha-normalisation to de Bruijn indices with references inlined (bounded depth).
// Equal structural hashes imply equivalent behaviour; different hashes imply nothing.
export function normalize(e, resolve, scope = [], depth = 0) {
  const N = (x, sc = scope) => normalize(x, resolve, sc, depth);
  if ('lit' in e) return { lit: e.lit };
  if ('var' in e) { const i = scope.lastIndexOf(e.var); return i < 0 ? { free: e.var } : { db: scope.length - 1 - i }; }
  if ('ref' in e) return depth < 16 && resolve ? normalize(resolve(e.ref).expr, resolve, [], depth + 1) : { ref: e.ref };
  if ('fn' in e) return { fn: e.fn.map(p => p[1]), body: N(e.body, [...scope, ...e.fn.map(p => p[0])]) };
  if ('let' in e) { let sc = scope; const bs = []; for (const [n, x] of e.let) { bs.push(N(x, sc)); sc = [...sc, n]; } return { let: bs, body: N(e.body, sc) }; }
  if ('if' in e) return { if: e.if.map(x => N(x)) };
  if ('record' in e) return { record: [...e.record].sort((a, b) => a[0] < b[0] ? -1 : 1).map(([n, x]) => [n, N(x)]) };
  if ('get' in e) return { get: [N(e.get[0]), e.get[1]] };
  if ('list' in e) return { list: e.list.map(x => N(x)) };
  if ('app' in e) return { app: N(e.app), args: e.args.map(x => N(x)) };
  if ('prim' in e) return { prim: e.prim, args: e.args.map(x => N(x)) };
  return e;
}
export const structuralHash = (e, resolve) => hashOf(normalize(e, resolve));

// References used by an expression (its explicit dependencies)
export function refsOf(e, out = new Set()) {
  if (!e || typeof e !== 'object') return out;
  if (Array.isArray(e)) { e.forEach(x => refsOf(x, out)); return out; }
  if (typeof e.ref === 'string') out.add(e.ref);
  for (const k of Object.keys(e)) if (k !== 'ref') refsOf(e[k], out);
  return out;
}

// ---------------------------------------------------------------- random values (property tests)
export function rng(seed) { let s = seed >>> 0 || 1; return () => { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s / 4294967296; }; }
const ALPHA = 'abcxyz019 -_/<>&"\'é';
export function genJson(t, r, size = 4) {
  if (t === I) return Math.floor(r() * 2001) - 1000;
  if (t === B) return r() < 0.5;
  if (t === S) return Array.from({ length: Math.floor(r() * (size + 3)) }, () => ALPHA[Math.floor(r() * ALPHA.length)]).join('');
  if (t.list) return Array.from({ length: Math.floor(r() * (size + 1)) }, () => genJson(t.list, r, Math.max(0, size - 1)));
  if (t.record) { const o = {}; for (const k of Object.keys(t.record)) o[k] = genJson(t.record[k], r, size); return o; }
  if (t === R) return { resource: 'file', path: 'x', content: genJson(S, r) };
  throw new Error(`cannot generate values of ${typeStr(t)}`);
}
