// Linked Data view of the store (RDF 1.1 N-Triples) and a small Datalog engine over it.
// Objects get content-addressed IRIs (urn:sha256:...), identities are did:key IRIs.
import { typeStr } from './lang.mjs';

const SOV = 'urn:sov:ns#', DCT = 'http://purl.org/dc/terms/', PROV = 'http://www.w3.org/ns/prov#', RDF = 'http://www.w3.org/1999/02/22-rdf-syntax-ns#';
export const PREFIXES = { sov: SOV, dct: DCT, prov: PROV, rdf: RDF };
const iri = (h) => h.startsWith('sha256:') ? `urn:sha256:${h.slice(7)}` : h;

export function triples(store) {
  const out = [], T = (s, p, o) => out.push([s, p, o]);
  for (const [h, o] of store.objects()) {
    const s = iri(h), cls = { 'sov/piece': 'Piece', 'sov/fn': 'Function', 'sov/system': 'System', 'sov/revision': 'Revision', 'sov/attestation': 'Attestation', 'sov/grant': 'Grant', 'sov/signed': 'Signature', 'sov/sealed': 'EncryptedSubgraph', 'sov/import': 'Import', 'sov/revocation': 'Revocation' }[o.type];
    if (!cls) continue;
    T(s, RDF + 'type', { iri: SOV + cls });
    if (o.name) T(s, DCT + 'title', o.name);
    if (o.summary) T(s, DCT + 'description', o.summary);
    if (o.version) T(s, SOV + 'version', o.version);
    if (o.license) T(s, DCT + 'license', o.license);
    for (const u of o.uses || []) T(s, SOV + 'uses', { iri: iri(u) });
    for (const n of o.needs || []) T(s, SOV + 'needs', n);
    if (o.type === 'sov/piece') {
      for (const [k, t] of Object.entries(o.inputs)) T(s, SOV + 'input', `${k} : ${typeStr(t)}`);
      for (const [k, t] of Object.entries(o.outputs)) T(s, SOV + 'output', `${k} : ${typeStr(t)}`);
    }
    if (o.type === 'sov/fn') T(s, SOV + 'signature', typeStr(o.sig));
    if (o.type === 'sov/system') {
      for (const [id, inst] of Object.entries(o.instances)) {
        const n = `${s}#${id}`;
        T(s, SOV + 'instance', { iri: n }); T(n, SOV + 'instanceOf', { iri: iri(inst.piece) });
        for (const g of o.grants[id] || []) T(n, SOV + 'granted', g);
      }
      for (const w of o.wires) T(`${s}#${w.from.split('.')[0]}`, SOV + 'wiredTo', { iri: `${s}#${w.to.split('.')[0]}` });
    }
    if (o.type === 'sov/revision') { T(s, SOV + 'system', { iri: iri(o.system) }); if (o.parent) T(s, PROV + 'wasRevisionOf', { iri: iri(o.parent) }); T(s, PROV + 'wasAttributedTo', { iri: o.author }); T(s, SOV + 'owner', { iri: o.owner }); }
    if (o.type === 'sov/attestation' || o.type === 'sov/import') { T(s, SOV + 'subject', { iri: iri(o.subject) }); T(s, PROV + 'wasAttributedTo', { iri: o.by || o.publisher }); }
    if (o.type === 'sov/signed') { T(s, SOV + 'signs', { iri: iri(o.payload) }); T(s, PROV + 'wasAttributedTo', { iri: o.by }); }
    if (o.type === 'sov/grant') { T(s, SOV + 'issuer', { iri: o.issuer }); T(s, SOV + 'audience', { iri: o.audience }); for (const c of o.caps) T(s, SOV + 'allows', c); }
  }
  return out;
}
const lit = (v) => '"' + String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n').replace(/\r/g, '\\r') + '"';
export const toNTriples = (ts) => ts.map(([s, p, o]) => `<${s}> <${p}> ${typeof o === 'object' ? `<${o.iri}>` : lit(o)} .`).join('\n') + '\n';

// ---- Datalog: facts t(S,P,O) from the triples; rules `head(X,Y) :- body1(..), body2(..).`
// Terms: ?Var, "literal", prefix:name (expanded), <iri>. Naive bottom-up evaluation to fixpoint.
export const STD_RULES = `
uses(X, Y) :- t(X, sov:uses, Y).
depends(X, Y) :- uses(X, Y).
depends(X, Z) :- uses(X, Y), depends(Y, Z).
instance(S, I, P) :- t(S, sov:instance, I), t(I, sov:instanceOf, P).
needs(P, C) :- t(P, sov:needs, C).
granted(I, C) :- t(I, sov:granted, C).
published(P, Who) :- t(A, sov:subject, P), t(A, rdf:type, sov:Attestation), t(A, prov:wasAttributedTo, Who).
`;
function term(s) {
  s = s.trim();
  if (s.startsWith('?')) return { v: s.slice(1) };
  if (s.startsWith('"')) return { c: JSON.parse(s) };
  if (s.startsWith('<')) return { c: s.slice(1, -1), iri: true };
  const m = /^([a-z]+):(.*)$/.exec(s); if (m && PREFIXES[m[1]]) return { c: PREFIXES[m[1]] + m[2], iri: true };
  if (/^[A-Z]/.test(s)) return { v: s };
  return { c: s };
}
function atom(s) {
  const m = /^\s*([a-z][a-z0-9_-]*)\s*\((.*)\)\s*$/s.exec(s); if (!m) throw new SyntaxError(`bad atom: ${s}`);
  const args = []; let depth = 0, cur = '', q = false;
  for (const ch of m[2]) { if (ch === '"') q = !q; if (!q && ch === '<') depth++; if (!q && ch === '>') depth--; if (ch === ',' && !q && !depth) { args.push(cur); cur = ''; } else cur += ch; }
  if (cur.trim()) args.push(cur);
  return { pred: m[1], args: args.map(term) };
}
const splitTop = (s) => s.split(/\),\s*/).map((x, i, a) => i < a.length - 1 ? x + ')' : x);
export function parseRules(src) {
  return src.split(/\.\s*(?:\n|$)/).map(r => r.trim()).filter(Boolean).map(r => {
    const [h, b] = r.split(':-'); return { head: atom(h), body: b ? splitTop(b.trim()).map(atom) : [] };
  });
}
const key = (t) => typeof t === 'object' ? t.iri : t;
export function datalog(ts, rulesSrc, querySrc) {
  const facts = new Map(); const add = (p, tuple) => { if (!facts.has(p)) facts.set(p, new Map()); const k = JSON.stringify(tuple); if (facts.get(p).has(k)) return false; facts.get(p).set(k, tuple); return true; };
  for (const [s, p, o] of ts) add('t', [s, p, key(o)]);
  const rules = parseRules(STD_RULES + '\n' + (rulesSrc || ''));
  const unify = (args, tuple, env) => { const e = { ...env }; for (let i = 0; i < args.length; i++) { const a = args[i]; if (a.v !== undefined) { if (a.v === '_') continue; if (a.v in e) { if (e[a.v] !== tuple[i]) return null; } else e[a.v] = tuple[i]; } else if (a.c !== tuple[i]) return null; } return e; };
  const solve = (body, env = {}) => { if (!body.length) return [env]; const [first, ...rest] = body; const out = []; for (const tuple of (facts.get(first.pred)?.values() || [])) { const e = unify(first.args, tuple, env); if (e) out.push(...solve(rest, e)); } return out; };
  for (let changed = true, rounds = 0; changed && rounds < 1000; rounds++) {
    changed = false;
    for (const r of rules) for (const env of solve(r.body)) { const tuple = r.head.args.map(a => a.v !== undefined ? env[a.v] : a.c); if (tuple.every(x => x !== undefined) && add(r.head.pred, tuple)) changed = true; }
  }
  const q = atom(querySrc.replace(/\.\s*$/, '').replace(/^\?-\s*/, ''));
  return solve([q]).map(env => Object.fromEntries(q.args.filter(a => a.v && a.v !== '_').map(a => [a.v, env[a.v]])));
}
