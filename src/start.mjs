// `sov start`: the guided way in, for people who have never used a terminal before.
// First time: asks a name and a secret sentence, creates everything, saves a printable
// recovery sheet, builds a starter website. Every time: serves it and opens the browser.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { Home } from './home.mjs';
import { compileSource, names, resolver } from './piece.mjs';
import { compileSystem, evaluateSystem } from './system.mjs';
import { apply } from './reconcile.mjs';
import { createServer } from './serve.mjs';
import { parseExpr, evaluate, makeCtx, toJson } from './lang.mjs';

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const say = (s = '') => process.stdout.write(s + '\n');
const esc = (s) => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

function ask(question, { hidden = false } = {}) {
  if (!process.stdin.isTTY) throw new Error('sov start asks questions; run it in a Terminal (or set SOV_NAME and SOV_PASSPHRASE)');
  return new Promise((resolve) => {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: true });
    if (hidden) rl._writeToOutput = (s) => { if (s.includes(question)) process.stdout.write(s); };
    rl.question(question, (a) => { rl.close(); if (hidden) process.stdout.write('\n'); resolve(a.trim()); });
  });
}

export function recoverySheet(name, did, shares) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>sov recovery sheet</title>
<style>body{font:16px/1.5 system-ui;max-width:40rem;margin:2rem auto;padding:0 1rem}.code{border:2px dashed #888;padding:1rem;margin:1.2rem 0;word-break:break-all;font:13px ui-monospace,monospace}h1{margin-bottom:.2rem}</style></head><body>
<h1>Recovery sheet for ${esc(name)}</h1><p>Created ${new Date().toISOString().slice(0, 10)}.</p>
<p><b>What this is:</b> three recovery codes. <b>Any two of them</b> rebuild your key, so you can get everything back on a new computer if this one is lost or broken. One code alone is useless to a thief.</p>
<p><b>What to do:</b> print this page, cut along the dashed lines, and keep the three pieces in three different places (for example: at home, at work, with someone you trust). Then delete this file.</p>
${shares.map((s, i) => `<div class="code"><b>Recovery code ${i + 1} of 3</b><br>${esc(s)}</div>`).join('\n')}
<p style="color:#666;font-size:13px">To recover: install sov, then run <code>sov restore BACKUP-FILE --home ~/.sov --shares FILE-WITH-TWO-CODES</code>. Identity: ${esc(did)}</p>
</body></html>\n`;
}

const starter = (name) => `(system my-space
  (use notes content/pages (set site-title ${JSON.stringify(`${name}'s place`)})
    (set notes (list (record (title "Welcome") (text ${JSON.stringify(`Hello! This is ${name}'s own website, made with sov. Edit it from the control panel.`)}))
                     (record (title "About me") (text "Write something about yourself here.")))))
  (use website web/static-site (set host "localhost"))
  (wire notes.pages website.pages)
  (grant website "fs.write:var/www/localhost/**" "http.serve:localhost"))`;

function openBrowser(url) {
  const cmd = process.platform === 'darwin' ? 'open' : process.platform === 'win32' ? 'cmd' : 'xdg-open';
  const args = process.platform === 'win32' ? ['/c', 'start', '', url] : [url];
  try { spawn(cmd, args, { stdio: 'ignore', detached: true }).on('error', () => {}).unref(); } catch { /* the address is printed anyway */ }
}

export async function start(opt = {}) {
  const dir = opt.home || process.env.SOV_HOME || path.join(os.homedir(), '.sov');
  const home = new Home(dir);
  if (!home.exists()) {
    say('\nWelcome to sov. Two quick questions, then your own space is ready.\n');
    const name = process.env.SOV_NAME || await ask('What should we call you? ');
    let pass = process.env.SOV_PASSPHRASE;
    while (!pass) {
      say('\nNow choose a secret sentence. It protects your key, and only you will know it.');
      say('Pick something long you can remember, like a line from a song. (Nothing appears while you type.)');
      const a = await ask('Secret sentence: ', { hidden: true });
      if (a.length < 8) { say('Please use at least 8 characters.'); continue; }
      const b = await ask('Type it again: ', { hidden: true });
      if (a !== b) { say("Those didn't match. Let's try again."); continue; }
      pass = a;
    }
    const { identity, shares } = Home.init(dir, pass, { shares: 3, threshold: 2 });
    const sheet = path.join(opt.sheetDir || os.homedir(), 'sov-recovery-sheet.html');
    fs.writeFileSync(sheet, recoverySheet(name, identity.did, shares), { mode: 0o600 });
    for (const f of ['web.sov', 'infra.sov']) compileSource(fs.readFileSync(path.join(REPO, 'pieces', f), 'utf8'), home.store);
    const sys = compileSystem(starter(name), home.store, (x) => toJson(evaluate(parseExpr(x, names(home.store)), {}, makeCtx({ resolve: resolver(home.store) }))));
    const ev = evaluateSystem(sys, home.store);
    const c = home.commit(identity, sys, 'my first setup');
    apply(home, ev.resources, c.hash, {});
    say(`\nDone. Your space is set up.\n\nIMPORTANT: your recovery sheet is saved at\n  ${sheet}\nOpen it, print it, and keep the three codes in different places.`);
  }
  if (opt.noServe) return { home };
  // Use 8080, or the next free port if another program already has it.
  let port = +opt.port || 8080, server;
  for (let tries = 0; ; tries++, port++) {
    server = createServer(home, {});
    try { await new Promise((resolve, reject) => { server.once('error', reject); server.listen(port, '127.0.0.1', resolve); }); break; }
    catch (e) { if (e.code !== 'EADDRINUSE' || opt.port || tries >= 20) throw new Error(e.code === 'EADDRINUSE' ? `port ${port} is in use by another program` : e.message); }
  }
  const site = `http://localhost:${port}/`, panel = `http://localhost:${port}/.sov/ui`;
  const stopKeys = process.platform === 'win32' ? 'Ctrl+C (or close the window)' : 'Ctrl+C';
  say(`\nsov is running.\n  Your website:       ${site}\n  Your control panel: ${panel}\n\nKeep this window open while you use it. To stop, press ${stopKeys}. To start again later, type: sov start\n`);
  if (!opt.noBrowser) openBrowser(panel);
  return new Promise(() => {});
}
