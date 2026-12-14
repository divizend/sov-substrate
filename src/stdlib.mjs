// Compile .hydra modules that may depend on each other, in whatever order they are given:
// modules whose imports are not compiled yet are retried until no further progress.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { compileHydra } from './hydra.mjs';

export const PIECES_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'pieces');
export const standardPieceFiles = () => fs.readdirSync(PIECES_DIR).filter(f => f.endsWith('.hydra')).sort().map(f => path.join(PIECES_DIR, f));

export async function compileHydraFiles(files, store, opts = {}) {
  let left = [...files]; const results = [], errors = new Map();
  while (left.length) {
    const next = [];
    for (const f of left) {
      try { results.push(...(await compileHydra(fs.readFileSync(f, 'utf8'), store, opts)).map(o => ({ ...o, file: f }))); }
      catch (e) { if (/unknown name/.test(e.message)) { next.push(f); errors.set(f, e); } else { e.message = `${path.basename(f)}: ${e.message}`; throw e; } }
    }
    if (next.length === left.length) { const e = errors.get(next[0]); e.message = `${path.basename(next[0])}: ${e.message}`; throw e; }
    left = next;
  }
  return results;
}
export const addStandardPieces = (store, opts) => compileHydraFiles(standardPieceFiles(), store, opts);
