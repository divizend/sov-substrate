// Systems: compositions of piece instances connected by typed wires, with explicit
// capability grants. A system object is the authoritative desired state.
import { read, parseType, typeStr, mismatch, checkJson, fromJson, toJson, Res, Rec, Closure } from './lang.mjs';
import { validatePiece, runPiece, names } from './piece.mjs';
import { capabilityOk, covers, coveredBy, resourceInfo } from './caps.mjs';

const ID_RE = /^[a-z][a-z0-9-]*$/;
const port = (s) => { const i = s.indexOf('.'); return i < 0 ? null : [s.slice(0, i), s.slice(i + 1)]; };

// (system NAME (use ID PIECE-NAME (set PORT VALUE-EXPR)... (secret PORT NAME)...) (wire A.out B.in) (grant ID "cap"...))
export function compileSystem(src, store, evalValue) {
  const forms = read(src).filter(f => f.t === 'list' && f.items[0]?.v === 'system');
  if (forms.length !== 1) throw new SyntaxError('expected exactly one (system ...) form');
  const [, nameTok, ...items] = forms[0].items, nm = names(store);
  const sys = { type: 'sov/system', name: nameTok.v, instances: {}, wires: [], grants: {} };
  for (const c of items) {
    const kw = c.items[0].v;
    if (kw === 'use') {
      const id = c.items[1].v, ref = c.items[2].v;
      const piece = ref.startsWith('sha256:') ? ref : nm[ref];
      if (!piece) throw new SyntaxError(`line ${c.line}: no piece named ${ref} (try: sov search ${ref.split('/').pop()})`);
      const inst = { piece, config: {}, secrets: {} };
      for (const s of c.items.slice(3)) {
        if (s.items[0].v === 'set') inst.config[s.items[1].v] = evalValue(s.items[2]);
        else if (s.items[0].v === 'secret') inst.secrets[s.items[1].v] = s.items[2].v;
        else throw new SyntaxError(`line ${s.line}: expected (set port value) or (secret port name)`);
      }
      if (!Object.keys(inst.secrets).length) delete inst.secrets;
      sys.instances[id] = inst;
    } else if (kw === 'wire') sys.wires.push({ from: c.items[1].v, to: c.items[2].v });
    else if (kw === 'grant') sys.grants[c.items[1].v] = c.items.slice(2).map(x => x.v).sort();
    else throw new SyntaxError(`line ${c.line}: unknown system clause ${kw}`);
  }
  sys.wires.sort((a, b) => (a.to < b.to ? -1 : 1));
  return sys;
}

export function validateSystem(sys, store) {
  const errors = [], warnings = [], E = (where, message) => errors.push({ where, message });
  const pieces = {};
  if (sys.type !== 'sov/system') return { errors: [{ where: 'system', message: 'not a system' }], warnings, order: [] };
  for (const [id, inst] of Object.entries(sys.instances)) {
    if (!ID_RE.test(id)) E(id, 'bad instance id');
    let p; try { p = store.get(inst.piece); } catch (e) { E(id, e.message); continue; }
    if (p.type !== 'sov/piece') { E(id, `${inst.piece} is not a piece`); continue; }
    const pe = validatePiece(p, store); if (pe.length) { pe.forEach(m => E(id, `piece ${p.name}: ${m}`)); continue; }
    pieces[id] = p;
  }
  const source = {};
  for (const w of sys.wires) {
    const f = port(w.from), t = port(w.to);
    if (!f || !t) { E(`${w.from} -> ${w.to}`, 'wires connect instance.port to instance.port'); continue; }
    const fp = pieces[f[0]], tp = pieces[t[0]];
    if (!fp) { E(`${w.from} -> ${w.to}`, `unknown instance ${f[0]}`); continue; }
    if (!tp) { E(`${w.from} -> ${w.to}`, `unknown instance ${t[0]}`); continue; }
    const ft = fp.outputs[f[1]], tt = tp.inputs[t[1]];
    if (!ft) { E(`${w.from} -> ${w.to}`, `${fp.name} has no output "${f[1]}" (outputs: ${Object.keys(fp.outputs).join(', ') || 'none'})`); continue; }
    if (!tt) { E(`${w.from} -> ${w.to}`, `${tp.name} has no input "${t[1]}" (inputs: ${Object.keys(tp.inputs).join(', ') || 'none'})`); continue; }
    const m = mismatch(tt, ft); if (m) E(`${w.from} -> ${w.to}`, `incompatible types: ${m}. ${w.from} produces ${typeStr(ft)}, ${w.to} accepts ${typeStr(tt)}`);
    if (source[w.to]) E(w.to, `input is wired twice (${source[w.to]} and ${w.from})`);
    source[w.to] = w.from;
  }
  for (const [id, p] of Object.entries(pieces)) {
    const inst = sys.instances[id];
    for (const [k, t] of Object.entries(p.inputs)) {
      const n = [source[`${id}.${k}`], k in inst.config, inst.secrets && k in inst.secrets].filter(Boolean).length;
      if (n === 0) E(`${id}.${k}`, `input ${k} : ${typeStr(t)} is not connected (wire it or set it)`);
      if (n > 1) E(`${id}.${k}`, 'input has more than one source');
      if (k in inst.config) { const m = checkJson(t, inst.config[k], `${id}.${k}`); if (m) E(`${id}.${k}`, m); }
      if (inst.secrets && k in inst.secrets && t !== 'string') E(`${id}.${k}`, 'secrets can only feed string inputs');
    }
    for (const k of Object.keys(inst.config)) if (!(k in p.inputs)) E(`${id}.${k}`, `${p.name} has no input "${k}"`);
    const grants = sys.grants[id] || [];
    for (const g of grants) if (!capabilityOk(g)) E(id, `bad capability "${g}"`);
    // Needs are the piece's upper bound, grants the system's decision; effective authority is
    // their intersection, enforced per effect during evaluation.
    for (const n of p.needs) if (!grants.some(g => g.split(':')[0] === n.split(':')[0])) warnings.push({ where: id, message: `${p.name} may need "${n}" but ${id} has no ${n.split(':')[0]} grant; its effects will be refused` });
    for (const g of grants) if (!g.startsWith('secret.read:') && !p.needs.some(n => covers(n, g))) warnings.push({ where: id, message: `grant "${g}" exceeds what ${p.name} declares (least privilege: narrow or remove it)` });
    for (const s of Object.values(inst.secrets || {})) if (!grants.some(g => covers(g, `secret.read:${s}`))) E(id, `reads secret "${s}" without a secret.read:${s} grant`);
  }
  for (const id of Object.keys(sys.grants)) if (!sys.instances[id]) E(id, 'grant for unknown instance');
  // dependency order (Kahn); anything left over is a cycle
  const deps = {}; for (const id of Object.keys(pieces)) deps[id] = new Set();
  for (const w of sys.wires) { const f = port(w.from), t = port(w.to); if (f && t && deps[t[0]] && pieces[f[0]]) deps[t[0]].add(f[0]); }
  const order = [], done = new Set();
  while (order.length < Object.keys(deps).length) {
    const ready = Object.keys(deps).filter(id => !done.has(id) && [...deps[id]].every(d => done.has(d))).sort();
    if (!ready.length) { E('wires', `cycle between ${Object.keys(deps).filter(id => !done.has(id)).join(', ')}`); break; }
    for (const id of ready) { order.push(id); done.add(id); }
  }
  return { errors, warnings, order, pieces, deps: Object.fromEntries(Object.entries(deps).map(([k, v]) => [k, [...v]])) };
}

function collectResources(v, out) {
  if (v instanceof Res) out.push(v);
  else if (Array.isArray(v)) v.forEach(x => collectResources(x, out));
  else if (v instanceof Rec) Object.values(v.f).forEach(x => collectResources(x, out));
  return out;
}

// Evaluate all instances in dependency order. Effects are the resources on open
// (unwired) output ports; each must be authorised by the emitting instance's grants.
export function evaluateSystem(sys, store, { secrets = null, fuel } = {}) {
  const v = validateSystem(sys, store);
  if (v.errors.length) return { ...v, ok: false };
  const values = {}, wiredFrom = new Set(sys.wires.map(w => w.from)), resources = [], errors = [];
  for (const id of v.order) {
    const inst = sys.instances[id], p = v.pieces[id], inputs = {};
    for (const [k, t] of Object.entries(p.inputs)) {
      const w = sys.wires.find(w => w.to === `${id}.${k}`);
      if (w) { const [fi, fpn] = port(w.from); inputs[k] = values[fi][fpn]; }
      else if (k in inst.config) inputs[k] = fromJson(t, inst.config[k]);
      else {
        const s = inst.secrets[k];
        if (!secrets) { errors.push({ where: `${id}.${k}`, message: `secret "${s}" is sealed (unlock the identity to evaluate)` }); inputs[k] = ''; }
        else if (!(s in secrets)) { errors.push({ where: `${id}.${k}`, message: `secret "${s}" is not set` }); inputs[k] = ''; }
        else inputs[k] = secrets[s];
      }
    }
    try { values[id] = runPiece(p, inputs, store, { fuel }).outputs; }
    catch (e) { errors.push({ where: id, message: e.message }); values[id] = {}; continue; }
    for (const [k, val] of Object.entries(values[id])) {
      if (wiredFrom.has(`${id}.${k}`)) continue;
      for (const r of collectResources(val, [])) {
        const json = toJson(r), info = resourceInfo(json), grants = sys.grants[id] || [];
        info.errs.forEach(m => errors.push({ where: `${id}.${k}`, message: m }));
        for (const c of info.caps) {
          if (!coveredBy(grants, c)) errors.push({ where: id, message: `effect ${info.key} needs "${c}" which is not granted to ${id}` });
          if (!coveredBy(p.needs, c)) errors.push({ where: id, message: `effect ${info.key} needs "${c}" which ${p.name} does not declare` });
        }
        resources.push({ key: info.key, instance: id, piece: inst.piece, pieceName: p.name, caps: info.caps, json, fn: r.fields.fn instanceof Closure ? r.fields.fn : undefined });
      }
    }
  }
  const byKey = new Map();
  for (const r of resources) {
    const prev = byKey.get(r.key);
    if (prev && JSON.stringify(prev.json) !== JSON.stringify(r.json)) errors.push({ where: r.instance, message: `conflict: ${r.key} is also declared differently by ${prev.instance}` });
    byKey.set(r.key, r);
  }
  return { ...v, ok: errors.length === 0, errors: [...v.errors, ...errors], values, resources: [...byKey.values()] };
}

// Human/machine-readable structure: instances, pieces, dependencies, permissions.
export function inspectSystem(sys, store) {
  const v = validateSystem(sys, store);
  return {
    name: sys.name,
    instances: Object.entries(sys.instances).map(([id, inst]) => {
      const p = v.pieces[id];
      return { id, piece: p?.name, version: p?.version, hash: inst.piece, needs: p?.needs || [], granted: sys.grants[id] || [],
        uses: (p?.uses || []).map(h => ({ hash: h, name: store.get(h).name })), dependsOn: v.deps?.[id] || [],
        config: Object.keys(inst.config), secrets: Object.entries(inst.secrets || {}).map(([k, s]) => `${k} <- secret:${s}`) };
    }),
    wires: sys.wires, order: v.order, errors: v.errors, warnings: v.warnings,
  };
}
