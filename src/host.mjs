// Hosts: any Linux machine reachable over SSH, from any provider (or bare metal).
// The owner's machine pushes the signed graph; the host verifies it against its pinned
// owner, refuses replays, decrypts its secrets with its own key and converges itself.
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { hashOf } from './canon.mjs';
import { evaluateSystem } from './system.mjs';
import { plan, apply } from './reconcile.mjs';
import { installation } from './update.mjs';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const q = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

// ssh://user@host[:port][/home/path]  or  local:/path/to/home (same machine, used by tests)
export function parseTarget(t) {
  let m = /^ssh:\/\/([a-z_][a-z0-9_.-]*)@([A-Za-z0-9.:[\]-]+?)(?::(\d{1,5}))?(\/[^\s]*)?$/.exec(t);
  if (m) return { kind: 'ssh', user: m[1], host: m[2].replace(/^\[|\]$/g, ''), port: m[3] || '22', home: m[4] || '/var/lib/sov', text: t };
  m = /^local:(.+)$/.exec(t);
  if (m && (path.isAbsolute(m[1]) || path.win32.isAbsolute(m[1]))) return { kind: 'local', home: m[1], text: t };
  throw new Error(`target must be ssh://user@host[:port][/home] or local:/path (got ${t})`);
}
const sshArgs = (t) => ['-o', 'BatchMode=yes', '-o', 'ConnectTimeout=15', '-p', t.port, `${t.user}@${t.host}`, '--'];

// Run a sov command on the target; returns stdout, throws with stderr on failure.
export function remoteSov(t, args, input, env = {}) {
  const r = t.kind === 'ssh'
    ? spawnSync('ssh', [...sshArgs(t), ['sov', ...args, '--home', t.home].map(q).join(' ')], { input, maxBuffer: 256 << 20, timeout: 900000 })
    : spawnSync(process.execPath, [path.join(REPO, 'bin/sov'), ...args, '--home', t.home], { input, maxBuffer: 256 << 20, timeout: 900000, env: { ...process.env, SOV_PASSPHRASE: '', ...env } });
  if (r.error) throw new Error(`${t.text}: ${r.error.message}`);
  if (r.status !== 0) throw new Error(`${t.text}: sov ${args[0]} failed: ${(r.stderr || '').toString().trim().slice(0, 2000)}`);
  return r.stdout.toString();
}
// Run a shell script on the target (bootstrap only).
export function remoteShell(t, script, input, env = {}) {
  const envs = Object.entries(env).map(([k, v]) => `${k}=${q(v)}`).join(' ');
  const r = t.kind === 'ssh'
    ? spawnSync('ssh', [...sshArgs(t), `${envs} sh -c ${q(script)}`], { input, maxBuffer: 64 << 20, timeout: 900000 })
    : spawnSync('sh', ['-c', script], { input, maxBuffer: 64 << 20, timeout: 900000, env: { ...process.env, ...env } });
  if (r.error) throw new Error(`${t.text}: ${r.error.message}`);
  if (r.status !== 0) throw new Error(`${t.text}: ${(r.stderr || '').toString().trim().slice(0, 2000)}`);
  return r.stdout.toString();
}

// Everything a host needs to verify and converge HEAD: the revision chain, systems,
// pieces, sealed secrets, grants, revocations and all their signatures.
export function pushBundle(home) {
  const head = home.head(); if (!head) throw new Error('nothing to push: no revision yet');
  const roots = [head.revision, ...[...home.store.objects('sov/revocation')].map(([h]) => h)];
  const hashes = new Set(home.store.closure(roots));
  for (const h of [...hashes]) for (const s of home.signaturesOf(h)) hashes.add(s.hash);
  const objects = {}; for (const h of hashes) objects[h] = home.store.get(h);
  return { format: 'sov-push-1', head, objects };
}

export function receive(home, bundle, { dryRun = false, hostOpts } = {}) {
  const cfg = home.config();
  if (cfg.role !== 'host') throw new Error('this home is not a host (create it with sov host-init)');
  if (bundle.format !== 'sov-push-1') throw new Error('not a sov push bundle');
  for (const [h, o] of Object.entries(bundle.objects)) if (hashOf(o) !== h) throw new Error(`object ${h} does not match its hash`);
  for (const o of Object.values(bundle.objects)) home.store.put(o);
  home.invalidate();
  const chain = home.verifyChain(bundle.head.revision);
  const genesis = chain.at(-1), rev = chain[0];
  if (genesis.owner !== cfg.owner) throw new Error(`refused: the history is rooted at ${genesis.owner}, but this host belongs to ${cfg.owner}`);
  if (cfg.system && cfg.system !== rev.name) throw new Error(`refused: this host runs system "${cfg.system}", not "${rev.name}"`);
  const seen = home.json('state/seen.json', {});
  if (seen[rev.name] && rev.seq < seen[rev.name]) throw new Error(`refused: revision ${rev.seq} is older than already-applied ${seen[rev.name]} (rollback attempt)`);
  const id = home.unlock();
  const secrets = rev.secrets ? home.openSecrets(id, rev.secrets) : {};
  const ev = evaluateSystem(home.store.get(rev.system), home.store, { secrets });
  if (!ev.ok) throw new Error('refused: system does not evaluate: ' + ev.errors.map(e => `${e.where}: ${e.message}`).join('; '));
  if (dryRun) return { dryRun: true, revision: rev.seq, plan: plan(home, ev.resources, secrets, hostOpts) };
  if (!cfg.system) home.saveJson('config.json', { ...cfg, system: rev.name });
  home.store.setRef('HEAD', bundle.head);
  home.saveJson('state/seen.json', { ...seen, [rev.name]: rev.seq });
  const r = apply(home, ev.resources, rev.hash, secrets, hostOpts);
  return { revision: rev.seq, hash: rev.hash, summary: r.summary, done: r.done.map(a => `${a.op} ${a.key}`) };
}

// Provider-independent bootstrap: needs only SSH and a POSIX shell on Linux.
// Installs Node.js from nodejs.org when missing or older than 22 (checksums pinned
// from the official SHASUMS256.txt), git via the distribution's package manager,
// then unpacks the sov runtime streamed from the owner's machine.
export const NODE = { version: 'v22.24.0', sha256: {
  x64: '041b90ba23e6cdf953295aa9eb437e4eba1e161eb492d52b63c1860ae428a463',
  arm64: 'c43161714546e5d65752727747aa2cec49248b03429bc26d406a8c1b097cee85' } };
export const BOOTSTRAP = `set -eu
exec 3<&0 0</dev/null   # keep the runtime tarball on fd 3; nothing else may read it
PREFIX="\${PREFIX:-/opt/sov}"; BIN="\${BIN:-/usr/local/bin}"
need_node=1
if command -v node >/dev/null 2>&1; then major=$(node -p 'process.versions.node.split(".")[0]'); [ "$major" -ge 22 ] && need_node=0; fi
if [ "$need_node" = 1 ]; then
  case "$(uname -m)" in x86_64) arch=x64; sum=${NODE.sha256.x64};; aarch64|arm64) arch=arm64; sum=${NODE.sha256.arm64};; *) echo "unsupported CPU $(uname -m)" >&2; exit 1;; esac
  f="node-${NODE.version}-linux-$arch.tar.gz"; tmp=$(mktemp -d)
  if command -v curl >/dev/null 2>&1; then curl -fsSL "https://nodejs.org/dist/${NODE.version}/$f" -o "$tmp/$f"; else wget -qO "$tmp/$f" "https://nodejs.org/dist/${NODE.version}/$f"; fi
  echo "$sum  $tmp/$f" | sha256sum -c - >/dev/null || { echo "Node.js checksum mismatch" >&2; exit 1; }
  mkdir -p /opt/node && tar -xzf "$tmp/$f" -C /opt/node --strip-components=1 && ln -sf /opt/node/bin/node "$BIN/node"; rm -rf "$tmp"
fi
if ! command -v git >/dev/null 2>&1; then
  if command -v apt-get >/dev/null; then apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq git
  elif command -v dnf >/dev/null; then dnf install -y -q git
  elif command -v zypper >/dev/null; then zypper -n install git
  elif command -v apk >/dev/null; then apk add -q git
  elif command -v pacman >/dev/null; then pacman -S --noconfirm --needed git
  else echo "no supported package manager" >&2; exit 1; fi
fi
VERSION="\${SOV_VERSION:?}"
mkdir -p "$PREFIX/versions/$VERSION.tmp" "$PREFIX/bin" "$BIN" && tar -xzf - -C "$PREFIX/versions/$VERSION.tmp" <&3
rm -rf "$PREFIX/versions/$VERSION" && mv "$PREFIX/versions/$VERSION.tmp" "$PREFIX/versions/$VERSION"
printf '%s' "$VERSION" > "$PREFIX/current.tmp" && mv "$PREFIX/current.tmp" "$PREFIX/current"
printf '#!/bin/sh\nexec node "%s/versions/$(cat "%s/current")/bin/sov" "$@"\n' "$PREFIX" "$PREFIX" > "$PREFIX/bin/sov" && chmod +x "$PREFIX/bin/sov"
ln -sf "$PREFIX/bin/sov" "$BIN/sov"
echo "sov $VERSION installed in $PREFIX, node $(node --version)"
`;
// The runtime as a gzipped ustar archive, written in Node so it works the same from
// Windows, macOS and Linux (no tar binary needed on the owner's machine).
// Servers follow their owner's version: on push, a different version on the server is replaced
// by the owner's runtime (which the owner's machine verified when it updated itself).
export const UPGRADE = `set -eu
PREFIX="\${PREFIX:-/opt/sov}"; VERSION="\${SOV_VERSION:?}"
mkdir -p "$PREFIX/versions/$VERSION.tmp" "$PREFIX/bin" && tar -xzf - -C "$PREFIX/versions/$VERSION.tmp"
rm -rf "$PREFIX/versions/$VERSION" && mv "$PREFIX/versions/$VERSION.tmp" "$PREFIX/versions/$VERSION"
prev="$(cat "$PREFIX/current" 2>/dev/null || true)"
printf '%s' "$VERSION" > "$PREFIX/current.tmp" && mv "$PREFIX/current.tmp" "$PREFIX/current"
printf '#!/bin/sh\\nexec node "%s/versions/$(cat "%s/current")/bin/sov" "$@"\\n' "$PREFIX" "$PREFIX" > "$PREFIX/bin/sov" && chmod +x "$PREFIX/bin/sov"
ln -sf "$PREFIX/bin/sov" /usr/local/bin/sov 2>/dev/null || true
for v in "$PREFIX"/versions/*; do n="$(basename "$v")"; [ "$n" = "$VERSION" ] || [ "$n" = "$prev" ] || rm -rf "$v"; done
echo "sov $VERSION active on this server (previous: \${prev:-none})"
`;
export function runtimeVersion() {
  const inst = installation();
  if (inst) return inst.version;
  return 'dev-' + crypto.createHash('sha256').update(runtimeTarball()).digest('hex').slice(0, 12);
}
export function syncRuntime(t, log = () => {}) {
  if (t.kind !== 'ssh') return null;               // local targets run this very runtime
  let remote = null;
  try { remote = JSON.parse(remoteSov(t, ['version', '--json'])).version; } catch { /* very old or broken: replace */ }
  const mine = runtimeVersion();
  if (remote === mine) return null;
  log(`updating sov on ${t.host} from ${remote || 'unknown'} to ${mine}…`);
  return remoteShell(t, UPGRADE, runtimeTarball(), { PREFIX: '/opt/sov', SOV_VERSION: mine }).trim();
}

export function runtimeTarball(root = REPO, entries = ['bin', 'src', 'ui', 'pieces', 'website', 'package.json', 'LICENSE', 'README.md']) {
  const blocks = [];
  const header = (name, size, mode, type) => {
    const h = Buffer.alloc(512);
    if (Buffer.byteLength(name) > 100) throw new Error(`path too long for the archive: ${name}`);
    h.write(name, 0); h.write(mode.toString(8).padStart(7, '0') + '\0', 100); h.write('0000000\0', 108); h.write('0000000\0', 116);
    h.write(size.toString(8).padStart(11, '0') + '\0', 124); h.write('00000000000\0', 136); h.write('        ', 148); h.write(type, 156);
    h.write('ustar\0', 257); h.write('00', 263);
    let sum = 0; for (const b of h) sum += b; h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148);
    return h;
  };
  const add = (rel) => {
    const abs = path.join(root, ...rel.split('/')), st = fs.statSync(abs);
    if (st.isDirectory()) { blocks.push(header(rel + '/', 0, 0o755, '5')); for (const f of fs.readdirSync(abs).sort()) add(`${rel}/${f}`); return; }
    const data = fs.readFileSync(abs), mode = rel.startsWith('bin/') ? 0o755 : 0o644;
    blocks.push(header(rel, data.length, mode, '0'), data, Buffer.alloc((512 - data.length % 512) % 512));
  };
  for (const e of entries) if (fs.existsSync(path.join(root, e))) add(e);
  blocks.push(Buffer.alloc(1024));
  return zlib.gzipSync(Buffer.concat(blocks));
}
