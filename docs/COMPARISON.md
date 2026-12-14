# Measured comparison with the reference sov

Measured on 2026-12-12 against nalenz.org/sov commit `1b533a7` (2026-12-11). "Here" is this repository at the commit containing this file. Counts are `wc -l` and lockfile entries; nothing is estimated unless marked.

| Dimension | Reference sov | sov-substrate | Notes |
|---|---|---|---|
| Kernel / runtime source | 5,111 lines Rust | 2,715 lines JS in `src/` (≈2,000 trusted: without CLI, RDF and the start wizard) | |
| Third-party packages | 14 direct, 172 in `Cargo.lock`, plus `hydra-kernel` | 1: the official `hydra-kernel` 0.18.1 (Apache-2.0, no dependencies, 2.7 MB download, same pinned SHA-512 as the reference) | fetched and verified by sov itself, no npm |
| Toolchain to build | Nix flake, pinned `hydra-compile`, `rete`, Rust | none (Node ≥ 22) | no build step; the kernel download happens at install |
| Runtime size | ~2.5 MB static binary (README) | Node.js runtime (~100 MB) + 0.1 MB source | the reference wins here; Node + OpenSSL are a much larger, if widely audited, TCB |
| Domain pieces | 51 Hydra files, 2,083 lines | 11 pieces + a text library, 331 lines of official Hydra 0.18.1 | not feature-equivalent: the reference runs a real server |
| Hydra compatibility | native (own primitive runtime) | parsed by the official kernel: 51 of 51 parse, 13 compile into sov terms (ADR-10) | the rest use optional/either-returning primitives as plain values, impure calls, or recursion |
| Port typing | strings (`"ssh:HostKey"`) | structural types, checked on every wire, with explanations | `test/security.test.mjs` |
| Effect authority | ambient (any piece may call `files.*`, `system.*`) | per instance: grants ∩ declared needs, per effect | tests: escalation, undeclared effect |
| Signatures / identities | none | Ed25519 `did:key`, signed revisions, attestations, delegation, revocation, rotation | |
| Rollback protection | none (`previousRoot` links only) | monotonic `seq`, replay refused | demo step 11 |
| Secrets | one AES-256-GCM key | HPKE multi-recipient envelopes, scrypt keystore, Shamir recovery | RFC 9180 vectors pass |
| Termination of pieces | not guaranteed (general recursion) | guaranteed (total language) + fuel | |
| Automated tests | 1 Rust file, 1 Node file | 36 tests (unit, property, fuzz, adversarial, host convergence with stub tools, Hydra, start, website) + 12-step acceptance demo | `npm test`, `npm run demo` |
| Reproducibility | Nix-pinned toolchain | object ids are platform-independent; restored world is byte-identical (demo step 10) | |
| Portability | Linux, Windows binaries | anywhere Node ≥ 22 runs; tested on Linux only | |
| Real deployment | live on a VPS (nalenz.org), Nix-based | any Linux host over SSH (bootstrap, verified push, validated configs, systemd); tested with stub tools only so far | see LIMITATIONS |

## How to reproduce
```
git clone <this repo> && cd sov-substrate
wc -l src/*.mjs; cat package.json
node --test test/*.test.mjs
bash demo/acceptance.sh
```
For the reference: `git clone https://tangled.org/nalenz.org/sov && cat crates/sov/src/*.rs crates/sov/src/*/*.rs | wc -l && grep -c '^\[\[package\]\]' crates/sov/Cargo.lock`.

## Reading the numbers
Fewer lines and zero packages make the system easier to audit, but this is a vertical slice, not a replacement: the reference operates a real server today, and this implementation has not yet converged a real host. Composability, security and reproducibility improvements are demonstrated by the tests and the demo; usability and operational reliability are not yet measured beyond that.
