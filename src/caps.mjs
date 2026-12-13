// Capabilities: "<action>:<pattern>". Patterns are '/'-separated; '*' matches one segment
// (or part of one), '**' matches any rest. Authority only ever narrows (attenuation).
export const ACTIONS = new Set(['fs.write', 'http.serve', 'git.repo', 'net.probe', 'secret.read', 'sov.revise', 'service.manage', 'pkg.install']);
export function capabilityOk(c) {
  const m = /^([a-z.]+):([A-Za-z0-9._\-/*@:]+)$/.exec(c);
  return !!m && ACTIONS.has(m[1]) && !m[2].split('/').includes('..');
}
const split = (c) => { const i = c.indexOf(':'); return [c.slice(0, i), c.slice(i + 1)]; };
const globRe = (p) => new RegExp('^' + p.split('**').map(s => s.split('*').map(x => x.replace(/[.+?^${}()|[\]\\]/g, '\\$&')).join('[^/]*')).join('.*') + '$');
export function matches(pattern, value) { return globRe(pattern).test(value); }
// Does `granted` authorise everything `needed` authorises? Sound, not complete.
export function covers(granted, needed) {
  const [ga, gp] = split(granted), [na, np] = split(needed);
  if (ga !== na) return false;
  if (gp === np) return true;
  if (!/\*/.test(np)) return matches(gp, np);
  if (gp.endsWith('**')) { const pre = gp.slice(0, -2); return np.startsWith(pre) && !np.slice(0, pre.length).includes('*'); }
  return false;
}
export const coveredBy = (set, needed) => set.some(g => covers(g, needed));

export function safeRelPath(p) {
  return typeof p === 'string' && p.length > 0 && p.length < 1024 && !p.startsWith('/') && !p.includes('\\') && !p.includes('\0')
    && p.split('/').every(s => s !== '..' && s !== '.' && s !== '');
}
const HOST_RE = /^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:\d{1,5})?$/;
const NAME_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;

// Identity key, required capabilities, and validation errors for a resource (JSON form).
export function resourceInfo(r) {
  const errs = [];
  switch (r.resource) {
    case 'file': if (!safeRelPath(r.path)) errs.push(`unsafe path ${JSON.stringify(r.path)}`); return { key: `file:${r.path}`, caps: [`fs.write:${r.path}`], errs };
    case 'secret-file': if (!safeRelPath(r.path)) errs.push(`unsafe path ${JSON.stringify(r.path)}`); return { key: `file:${r.path}`, caps: [`fs.write:${r.path}`, `secret.read:${r.secret}`], errs };
    case 'dir': if (!safeRelPath(r.path)) errs.push(`unsafe path ${JSON.stringify(r.path)}`); return { key: `dir:${r.path}`, caps: [`fs.write:${r.path}`], errs };
    case 'route': case 'handler': {
      const p = r.resource === 'route' ? r.path : r.prefix;
      if (!HOST_RE.test(r.host)) errs.push(`bad host ${JSON.stringify(r.host)}`);
      if (typeof p !== 'string' || !p.startsWith('/')) errs.push(`route path must start with / (got ${JSON.stringify(p)})`);
      return { key: `${r.resource}:${r.host}${p}`, caps: [`http.serve:${r.host}`], errs };
    }
    case 'git-repo': if (!NAME_RE.test(r.name)) errs.push(`bad repository name ${JSON.stringify(r.name)}`); return { key: `git:${r.name}`, caps: [`git.repo:${r.name}`], errs };
    case 'probe': {
      let host = '?'; try { const u = new URL(r.url); if (!/^https?:$/.test(u.protocol)) errs.push('probe URL must be http(s)'); host = u.host; } catch { errs.push(`bad probe URL ${JSON.stringify(r.url)}`); }
      return { key: `probe:${r.name}`, caps: [`net.probe:${host}`], errs };
    }
    case 'service': {
      if (!/^[A-Za-z0-9@._-]{1,128}$/.test(r.unit || '') || !/\.(service|timer|socket|path)$|^[A-Za-z0-9@_-]+$/.test(r.unit)) errs.push(`bad unit name ${JSON.stringify(r.unit)}`);
      for (const f of r.files || []) if (!safeRelPath(f)) errs.push(`unsafe path ${JSON.stringify(f)}`);
      return { key: `service:${r.unit}`, caps: [`service.manage:${r.unit}`], errs };
    }
    case 'package': if (!/^[a-z0-9][a-z0-9.+-]{0,63}$/.test(r.name || '')) errs.push(`bad package name ${JSON.stringify(r.name)}`); return { key: `package:${r.name}`, caps: [`pkg.install:${r.name}`], errs };
  }
  return { key: `unknown:${r.resource}`, caps: [], errs: [`unknown resource kind ${r.resource}`] };
}
