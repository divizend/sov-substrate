// Host actuation: the only place sov runs external programs. Distribution- and
// provider-independent: it needs a Linux host with systemd and one of the common
// package managers. Every configuration file that has a validator is validated
// with the real tool *before* it replaces the running one.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const TIMEOUT = 300000;
export function hostOps(env = process.env) {
  const which = (bin) => (env.PATH || '').split(':').map(d => path.join(d, bin)).find(p => { try { fs.accessSync(p, fs.constants.X_OK); return true; } catch { return false; } }) || null;
  const exec = (bin, args, opts = {}) => {
    const exe = which(bin);
    if (!exe) throw new Error(`${bin} is not installed on this host`);
    try { return execFileSync(exe, args, { timeout: TIMEOUT, stdio: ['ignore', 'pipe', 'pipe'], env: { PATH: env.PATH, LANG: 'C', DEBIAN_FRONTEND: 'noninteractive' }, ...opts }).toString(); }
    catch (e) { throw new Error(`${bin} ${args.join(' ')} failed: ${(e.stderr || e.stdout || e.message).toString().trim().slice(0, 600)}`); }
  };
  const ok = (bin, args) => { try { exec(bin, args); return true; } catch { return false; } };

  // Validators keyed by the file's path relative to the host root.
  const validatorFor = (rel) => {
    if (rel === 'etc/nftables.conf') return (f) => exec('nft', ['-c', '-f', f]);
    if (rel === 'etc/caddy/Caddyfile') return (f) => exec('caddy', ['validate', '--config', f, '--adapter', 'caddyfile']);
    if (rel === 'etc/knot/knot.conf') return (f) => exec('knotc', ['-c', f, 'conf-check']);
    const z = /^etc\/knot\/zones\/([a-z0-9.-]+)\.zone$/.exec(rel); if (z) return (f) => exec('kzonecheck', ['-o', z[1], f]);
    if (/^etc\/systemd\/system\/[^/]+\.(service|timer|socket|path)$/.test(rel)) return (f) => exec('systemd-analyze', ['verify', f]);
    if (rel === 'etc/ssh/sshd_config') return (f) => exec('sshd', ['-t', '-f', f]);
    return null;
  };
  const MANAGERS = [
    ['apt-get', (n) => ok('dpkg-query', ['-W', '-f=${Status}', n]) && exec('dpkg-query', ['-W', '-f=${Status}', n]).includes('install ok installed'), (n) => { exec('apt-get', ['update', '-qq']); exec('apt-get', ['install', '-y', '-qq', n]); }],
    ['dnf', (n) => ok('rpm', ['-q', n]), (n) => exec('dnf', ['install', '-y', '-q', n])],
    ['zypper', (n) => ok('rpm', ['-q', n]), (n) => exec('zypper', ['-n', 'install', n])],
    ['apk', (n) => ok('apk', ['info', '-e', n]), (n) => exec('apk', ['add', '-q', n])],
    ['pacman', (n) => ok('pacman', ['-Q', n]), (n) => exec('pacman', ['-S', '--noconfirm', '--needed', n])],
  ];
  const manager = () => { const m = MANAGERS.find(([bin]) => which(bin)); if (!m) throw new Error('no supported package manager (apt-get, dnf, zypper, apk, pacman)'); return m; };
  return {
    which, exec, validatorFor,
    packageInstalled: (n) => manager()[1](n),
    installPackage: (n) => manager()[2](n),
    serviceActive: (u) => ok('systemctl', ['is-active', '--quiet', u]),
    activateService: (u, unitFilesChanged) => {
      if (unitFilesChanged) exec('systemctl', ['daemon-reload']);
      exec('systemctl', ['enable', u]);
      exec('systemctl', ['reload-or-restart', u]);
    },
    stopService: (u) => exec('systemctl', ['disable', '--now', u]),
  };
}
