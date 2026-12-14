// The official Hydra kernel (CategoricalData/hydra, npm package hydra-kernel), pinned to the
// same version and integrity as nalenz.org/sov. Fetched once from the npm registry, verified
// against the pinned SHA-512, unpacked in Node (no npm, no tar needed) into a cache folder.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { pathToFileURL, fileURLToPath } from 'node:url';

export const KERNEL = {
  version: '0.18.1',
  url: 'https://registry.npmjs.org/hydra-kernel/-/hydra-kernel-0.18.1.tgz',
  integrity: 'sha512-T8PQYehpJN7VQNND+4FOZ2g7kkkUZ9OmixNrAbzEJOkwMJfhONv8VhraCGGnrwWA6IxP1IpiFzpmJi6nsZQ6eg==',
};
const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function writable(dir) { try { fs.mkdirSync(dir, { recursive: true }); fs.accessSync(dir, fs.constants.W_OK); return true; } catch { return false; } }
export function cacheRoot() {
  if (process.env.SOV_CACHE) return process.env.SOV_CACHE;
  const home = process.platform === 'win32' ? (process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local')) : path.join(os.homedir(), '.cache');
  const preferred = path.join(home, 'sov');
  return writable(preferred) ? preferred : path.join(os.tmpdir(), 'sov-cache');
}
const present = (dir) => { try { return JSON.parse(fs.readFileSync(path.join(dir, 'package.json'), 'utf8')).version === KERNEL.version && fs.existsSync(path.join(dir, 'dist/hydra/core/parse/packaging.js')); } catch { return false; } };

// Minimal ustar/pax reader: regular files and directories, `prefix` field and pax `path` records.
function untar(buf, dest, keep) {
  let off = 0, paxPath = null;
  const str = (b) => b.toString('utf8').replace(/\0.*$/s, '');
  while (off + 512 <= buf.length) {
    const h = buf.subarray(off, off + 512);
    if (h.every(b => b === 0)) break;
    const size = parseInt(str(h.subarray(124, 136)).trim() || '0', 8), type = String.fromCharCode(h[156] || 48);
    let name = str(h.subarray(0, 100)); const prefix = str(h.subarray(345, 500)); if (prefix) name = `${prefix}/${name}`;
    const body = buf.subarray(off + 512, off + 512 + size);
    off += 512 + Math.ceil(size / 512) * 512;
    if (type === 'x') { const m = /\d+ path=([^\n]*)\n/.exec(body.toString('utf8')); paxPath = m ? m[1] : null; continue; }
    if (type === 'g') continue;
    if (paxPath) { name = paxPath; paxPath = null; }
    const rel = name.split('/').slice(1).join('/');                       // strip "package/"
    if (!rel || rel.split('/').includes('..') || path.isAbsolute(rel) || !keep(rel)) continue;
    const target = path.join(dest, ...rel.split('/'));
    if (type === '5') fs.mkdirSync(target, { recursive: true });
    else if (type === '0' || type === '\0' || type === '7') { fs.mkdirSync(path.dirname(target), { recursive: true }); fs.writeFileSync(target, body); }
  }
}

// Directory of a verified kernel; downloads it on first use (needs network once).
export async function kernelDir({ log = () => {} } = {}) {
  for (const d of [process.env.SOV_HYDRA_KERNEL, path.join(REPO, 'node_modules', 'hydra-kernel')]) if (d && present(d)) return d;
  const dir = path.join(cacheRoot(), `hydra-kernel-${KERNEL.version}`);
  if (present(dir)) return dir;
  log(`fetching the Hydra kernel ${KERNEL.version} (2.7 MB, once)…`);
  const res = await fetch(KERNEL.url);
  if (!res.ok) throw new Error(`could not download the Hydra kernel: HTTP ${res.status}`);
  const tgz = Buffer.from(await res.arrayBuffer());
  const got = 'sha512-' + crypto.createHash('sha512').update(tgz).digest('base64');
  if (got !== KERNEL.integrity) throw new Error('the Hydra kernel download does not match its pinned checksum; nothing was installed');
  const tmp = `${dir}.tmp-${process.pid}`;
  fs.rmSync(tmp, { recursive: true, force: true });
  untar(zlib.gunzipSync(tgz), tmp, (rel) => rel === 'package.json' || rel === 'LICENSE' || rel === 'NOTICE' || rel.startsWith('dist/'));
  fs.rmSync(dir, { recursive: true, force: true });
  fs.renameSync(tmp, dir);
  return dir;
}

let loaded = null;
export async function kernel(opts) {
  if (loaded) return loaded;
  const dir = await kernelDir(opts);
  const core = (f) => import(pathToFileURL(path.join(dir, 'dist', 'hydra', 'core', f)).href);
  const [pp, ep, je, jw, bs, scoping, strip] = await Promise.all(['parse/packaging.js', 'encode/packaging.js', 'json/encode.js', 'json/writer.js', 'bootstrap.js', 'scoping.js', 'strip.js'].map(core));
  const typeMap = new Map();
  for (const [k, v] of bs.typesByName) typeMap.set(k, scoping.fTypeToTypeScheme(strip.deannotateTypeRecursive(v)));
  // Official primitive definitions: name -> { params, pure, total }
  const primitives = new Map();
  for (const m of fs.readdirSync(path.join(dir, 'dist', 'hydra', 'core', 'lib')).filter(f => f.endsWith('.js'))) {
    const mod = await core(`lib/${m}`);
    for (const p of Object.values(mod)) if (p?.name?.value && p.signature) primitives.set(p.name.value, { params: p.signature.parameters.map(x => x.name.value), pure: p.isPure, total: p.isTotal });
  }
  // Parse a module and return its official JSON encoding (the form stored in the sov graph).
  const parseModule = (src) => {
    const r = pp.parseModule(src);
    if (r.tag !== 'right') throw new SyntaxError(`Hydra: ${typeof r.value === 'string' ? r.value : JSON.stringify(r.value)}`);
    const j = je.toJson(typeMap, false, 'hydra.core.packaging.Module', { tag: 'variable', value: 'hydra.core.packaging.Module' }, ep.module_(r.value));
    if (j.tag !== 'right') throw new Error(`Hydra JSON encoding failed: ${JSON.stringify(j.value).slice(0, 300)}`);
    return JSON.parse(jw.printJson(j.value));
  };
  loaded = { dir, version: KERNEL.version, parseModule, primitives };
  return loaded;
}
