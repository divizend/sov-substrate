// One HTTP server: the applications declared in the graph (virtual hosts by Host header),
// the read-only component commons (published pieces only), and the local admin UI/API
// (loopback only). Handlers are pure functions evaluated with fuel per request.
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { evaluateSystem, inspectSystem, compileSystem } from './system.mjs';
import { apply as applyFn, makeCtx, EvalErr, read, parseExpr, evaluate, toJson } from './lang.mjs';
import { plan } from './reconcile.mjs';
import { search, bundle, equivalents } from './commons.mjs';
import { canonical } from './canon.mjs';
import { describePiece, runTests, resolver, names } from './piece.mjs';

const UI = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'ui', 'index.html');
const loopback = (req) => ['127.0.0.1', '::1', '::ffff:127.0.0.1'].includes(req.socket.remoteAddress);

export function evalCurrent(home, secrets) {
  const cur = home.current(); if (!cur) return null;
  const ev = evaluateSystem(cur.system, home.store, { secrets: secrets || null });
  return { cur, ev };
}

export function createServer(home, { secrets = null } = {}) {
  let cache = { rev: null };
  const routes = () => {
    const head = home.head()?.revision || null;
    if (cache.rev !== head) {
      const r = evalCurrent(home, secrets);
      const statics = new Map(), handlers = [];
      for (const res of r?.ev.resources || []) {
        if (res.json.resource === 'route') statics.set(`${res.json.host}${res.json.path}`, res.json);
        if (res.json.resource === 'handler') handlers.push({ host: res.json.host, prefix: res.json.prefix, fn: res.fn });
      }
      cache = { rev: head, statics, handlers, r };
    }
    return cache;
  };
  const send = (res, code, type, body, extra = {}) => { res.writeHead(code, { 'content-type': type, 'x-content-type-options': 'nosniff', ...extra }); res.end(body); };
  const json = (res, v, code = 200) => send(res, code, 'application/json', JSON.stringify(v, null, 1));

  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://x'), host = (req.headers.host || '').replace(/:\d+$/, '').toLowerCase();
      const p = url.pathname;
      if (p === '/.sov/health') return json(res, { ok: true, revision: home.head()?.revision || null });
      if (p.startsWith('/.sov/commons/')) {
        const pub = home.store.getRef('published', {});
        if (p === '/.sov/commons/index') return json(res, Object.entries(pub).map(([name, v]) => ({ name, ...v })));
        const name = decodeURIComponent(p.slice('/.sov/commons/bundle/'.length));
        if (p.startsWith('/.sov/commons/bundle/') && pub[name]) return json(res, bundle(home.store, pub[name].piece, [pub[name].attestation, ...home.signaturesOf(pub[name].attestation).map(s => s.hash)]));
        return json(res, { error: 'not published' }, 404);
      }
      if (p.startsWith('/.sov/')) {
        if (!loopback(req)) return json(res, { error: 'admin interface is local only' }, 403);
        if (p === '/.sov/' || p === '/.sov/ui') return send(res, 200, 'text/html; charset=utf-8', fs.readFileSync(UI));
        if (p === '/.sov/api/state') {
          const { r } = routes(); if (!r) return json(res, { empty: true });
          const pl = plan(home, r.ev.resources || [], secrets);
          return json(res, { revision: { hash: r.cur.hash, ...r.cur.revision }, system: r.cur.system, inspect: inspectSystem(r.cur.system, home.store),
            resources: (r.ev.resources || []).map(x => ({ key: x.key, instance: x.instance, caps: x.caps })), plan: pl, errors: r.ev.errors });
        }
        if (p === '/.sov/api/log') return json(res, home.head() ? home.verifyChain(home.head().revision).map(r => ({ hash: r.hash, seq: r.seq, author: r.author, time: r.time, message: r.message, system: r.system })) : []);
        if (p === '/.sov/api/search') return json(res, search(home.store, url.searchParams.get('q') || ''));
        if (p.startsWith('/.sov/api/piece/')) {
          const h = decodeURIComponent(p.slice(16)), hash = h.startsWith('sha256:') ? h : names(home.store)[h];
          const o = home.store.get(hash);
          return json(res, { hash, ...describePiece(o, home.store), tests: runTests(o, home.store), equivalents: equivalents(home.store, hash, { samples: 16 }).matches });
        }
        if (p === '/.sov/api/propose' && req.method === 'POST') {
          let body = ''; for await (const c of req) { body += c; if (body.length > 1e6) throw new Error('too large'); }
          const proposal = JSON.parse(body), cur = home.current();
          const sys = proposal.source ? compileSystem(proposal.source, home.store, (x) => toJson(evaluate(parseExpr(x, names(home.store)), {}, makeCtx({ resolve: resolver(home.store) })))) : proposal.system;
          const ev = evaluateSystem(sys, home.store, { secrets });
          const before = new Map((cur ? evaluateSystem(cur.system, home.store, { secrets }).resources || [] : []).map(r => [r.key, r]));
          const after = new Map((ev.resources || []).map(r => [r.key, r]));
          const capsBefore = new Set(cur ? Object.values(cur.system.grants).flat() : []), capsAfter = new Set(Object.values(sys.grants).flat());
          return json(res, { ok: ev.ok, errors: ev.errors, warnings: ev.warnings,
            effects: { added: [...after.keys()].filter(k => !before.has(k)), removed: [...before.keys()].filter(k => !after.has(k)), changed: [...after.keys()].filter(k => before.has(k) && JSON.stringify(before.get(k).json) !== JSON.stringify(after.get(k).json)) },
            permissions: { added: [...capsAfter].filter(c => !capsBefore.has(c)), removed: [...capsBefore].filter(c => !capsAfter.has(c)) },
            affectedInstances: Object.keys(sys.instances).filter(id => canonical(sys.instances[id] ?? null) !== canonical(cur?.system.instances[id] ?? null) || canonical(sys.grants[id] ?? null) !== canonical(cur?.system.grants[id] ?? null)) });
        }
        return json(res, { error: 'not found' }, 404);
      }
      const { statics, handlers } = routes();
      const st = statics.get(`${host}${p}`) || (p.endsWith('/') ? null : statics.get(`${host}${p}/`));
      if (st) return send(res, 200, st.contentType, st.body);
      const h = handlers.filter(x => x.host === host && p.startsWith(x.prefix)).sort((a, b) => b.prefix.length - a.prefix.length)[0];
      if (h) {
        try { return send(res, 200, 'application/json', applyFn(h.fn, [decodeURIComponent(p.slice(h.prefix.length))], makeCtx({ fuel: 200000, resolve: resolver(home.store) }))); }
        catch (e) { return json(res, { error: e instanceof EvalErr ? e.message : 'handler failed' }, 500); }
      }
      return send(res, 404, 'text/plain', `no route for ${host}${p}\n`);
    } catch (e) { return json(res, { error: e.message }, 500); }
  });
}
