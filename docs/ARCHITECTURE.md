# Architecture

## 1. Study of the reference (nalenz.org/sov, commit 1b533a7, 2026-12-11)

Read before any design decision: the README, ADRs 0001–0004, the authoring rules, `docs/plan_dag.md`, the Rust kernel (`crates/sov`, 5,111 lines, 14 direct and 172 locked crates: axum, tokio, rusqlite with bundled SQLite, wasmi, rete-graph …) and the 51 Hydra pieces (2,083 lines).

**Ideas kept**
- The graph *is* the system: one authoritative, publishable artefact from which a fresh machine converges with one command.
- Pieces with typed ports connected by explicit wires (Vivarium process bigraphs, ADR 0003), never ambient discovery.
- A frozen, small kernel with domain logic outside it (ADR 0002).
- Secrets as an encrypted subgraph inside the graph, so the whole graph can be published (ADR 0004).
- Effect stratification (Axiom 2) and acyclic module graphs (Axiom 3).
- Ensure-or-converge semantics; zero imperative drift on the host.

**Limitations found**
1. *Ports are strings, not types.* `requires`/`provides` are `list<string>` such as `"ssh:HostKey"`; wiring cannot be type-checked or explained.
2. *Ambient effects.* A piece that calls `files.writeBytes` or `system.*` can touch anything the process can. Effect stratification is a structural rule, not an authority bound; there is no per-piece capability.
3. *Stringly-typed errors.* Effect results are checked by prefix (`strings.startsWith "OK"`), and JSON is built by concatenation.
4. *No signatures or publisher identity.* Content hashes and one AES key; nothing says who authored a revision or a piece, no delegation, rotation or revocation, no rollback protection.
5. *One symmetric key for everything*, kept "in a password manager"; no multi-recipient encryption, no recovery scheme.
6. *Re-implemented mature mechanisms.* HTTP/1.1 is assembled by string concatenation in Hydra; a SQLite engine, an HTTP server and a WebAssembly VM live in the kernel.
7. *Heavy toolchain.* Building needs Nix, a pinned `hydra-compile` and `rete`; host paths are hard-coded Nix store paths inside pieces.
8. *Little automated verification.* One Rust test file and one Node test of the axioms.

## 2. Design

```
         author (human or AI)                         other participants
                │ .sov source                              │ signed bundles
                ▼                                          ▼
   ┌───────────────────────── object store (content-addressed, canonical JSON) ─────────────────────────┐
   │  sov/fn   sov/piece   sov/system   sov/revision + sov/signed   sov/grant   sov/sealed   sov/import │
   └──────────────┬──────────────────────────┬───────────────────────────────┬──────────────────────────┘
                  │ type check, tests         │ verifyChain, freshness        │ HPKE open (in memory)
                  ▼                           ▼                               ▼
            lang (total STLC, fuel)  ◄── system: wires, grants, evaluate ──► resources (effects as data)
                                                                              │ capability check
                                                                              ▼
                                                     reconcile: plan → journal → drivers → managed state
                                                                              │
                                                     world/ (files for nftables, Knot, Caddy, systemd, git)
                                                     serve: apps by Host header, commons, local UI
```

Modules (all in `src/`, no third-party packages): `canon` (JCS, hashing), `crypto` (Ed25519, did:key, HPKE, scrypt, Shamir), `store`, `lang`, `piece`, `system`, `caps`, `home` (identity, revisions, delegation, secrets, backup), `reconcile`, `commons`, `rdf`, `serve`, `cli`; `ui/index.html` is a single dependency-free page.

## 3. Architectural decisions

### ADR-01 Smallest coherent model: total typed λ-calculus + effects as data + capabilities (amended by ADR-10: Hydra is now the language; this calculus is sov's internal executable form)
*Considered:* Hydra (as the reference), dependent types, category-theoretic composition, full algebraic effect handlers, RDF as the execution format, Datalog as the language, WebAssembly as the only execution format.
*Decision:* a simply typed, total λ-calculus with records and lists for computation; resources as the single effect, interpreted only by the reconciler; capability strings for authority; process-bigraph wiring for composition. Datalog is used for *queries* over the graph, RDF for *interchange*, not for execution.
*Why:* every requirement in the brief maps to one of these four, and each is small enough to specify on one page (`SPEC.md`). Dependent types and a Hydra runtime would add the most complexity for the least demonstrated benefit in a first vertical slice; totality gives termination for free; effects-as-data makes "consequences before applying" a by-product of evaluation.

### ADR-02 Canonical JSON (RFC 8785 subset) as the storage format, RDF as a view
*Rejected:* `.rete` or another bespoke binary format; N-Quads as storage.
*Why:* canonical JSON is trivially reproducible in any language, which keeps identities portable; RDF export with content-addressed IRIs gives Linked Data interoperability without making every runtime parse RDF.

### ADR-03 Node.js standard library only (amended by ADR-10: one dependency, the official Hydra kernel)
*Rejected:* Rust (reference), Python (no Ed25519/X25519 in the stdlib), adding npm packages.
*Why:* Node ships Ed25519, X25519, AES-GCM, ChaCha20-Poly1305, HKDF, scrypt, an HTTP server and a test runner, so the project has zero third-party dependencies and no build step. The cost is a large runtime (see `COMPARISON.md`).

### ADR-04 Signed revision chain; ownership transfer as a revision
*Rejected:* signing the system file directly; a separate key-rotation log.
*Why:* one chain gives history, authorship, rollback protection (monotonic `seq`) and rotation with a single verification function.

### ADR-05 Authority = grants ∩ declared needs, enforced per effect
*Rejected:* requiring grants ⊇ needs statically (forces over-granting); trusting piece declarations alone.
*Why:* pieces declare an upper bound (reviewable by anyone importing them), systems decide what they allow, and each concrete effect is checked against both at evaluation time.

### ADR-06 Use mature tools for infrastructure, render their configuration
*Rejected:* implementing HTTP, DNS or firewall protocols inside the graph language.
*Why:* nftables, Knot DNS, Caddy (automatic TLS), OpenSSH/git-shell and systemd are mature. Pieces render their configuration as pure functions; sov only writes files, creates git repositories and serves its own declared HTTP routes.

### ADR-07 Bundles instead of a registry
*Rejected:* a central or federated registry service.
*Why:* a bundle is self-verifying, so it can travel over any channel; `sov serve` exposes published bundles read-only, which makes every participant a registry for their own pieces.

### ADR-08 AI as an author, never an authority
AI agents use the same CLI with `--json` (`search`, `show`, `equiv`, `validate`, `propose`). Proposals are unsigned system files; only a key holder's signed revision changes desired state. No component calls an LLM.

### ADR-09 Any provider: a host is a Linux machine reachable over SSH
*Context:* Julian asked (2026-12-12) that going live must not depend on one provider.
*Decision:* the only contract with a provider is "a Linux machine with systemd that I can reach over SSH", which every VPS, cloud and bare-metal offer meets. `sov host bootstrap ssh://user@ip` installs Node.js from nodejs.org (version and SHA-256 pinned from the official `SHASUMS256.txt`) if needed, installs git with whatever package manager the distribution has, and streams the sov runtime from the owner's machine, so the host needs no access to any code forge. `sov host-init` creates the host's own identity (an unattended key file, like an SSH host key) pinned to the owner's `did:key`. `sov host add` enrols the host and re-seals secrets to it; `sov push` sends the signed graph, and the host verifies chain, owner and freshness itself before converging.
*Rejected:* provider API adapters in the core (Hetzner, OVH, AWS …): each needs credentials and drifts with the provider's API, and none is needed to run on a machine. They can be added later as pieces that create machines and then hand over to the same SSH path. Also rejected: pulling from a central server (the host would need an always-on dependency), and shipping a provider-specific image.
*Consequence:* moving providers is `host bootstrap` + `host add` + `push` on the new machine, then `push` to nothing on the old one; recovery on a fresh machine is the same three steps after `restore`.

### ADR-10 Hydra is the authoring language and the stored graph (supersedes the first ADR-10)
*Context:* the first version had its own core language and its own parser for part of Hydra's text syntax, so sov pieces were not Hydra graphs and only 13 of nalenz.org/sov's 51 files compiled. Julian decided on 2026-12-14 to switch to the official Hydra kernel.
*Decision:*
- `.hydra` modules are parsed by the official `hydra-kernel` (CategoricalData/hydra), pinned to 0.18.1 with the same SHA-512 as nalenz.org/sov. `src/kernel.mjs` fetches it once from the npm registry, verifies the checksum and unpacks only its runtime (`dist/`, 13 MB) in Node, so no npm or tar is needed. `sov kernel` and the installers do this at install time.
- What sov stores for each term is the kernel's official JSON encoding of that term definition, plus the hashes of the terms it uses and the record types it needs. sov's executable form is derived from that JSON whenever a term is checked or run (`hydraExpr`); nothing else is stored, so there is one source of truth.
- sov keeps only its own layer: totality (no recursive terms or lets; fuel), effects as data (`sov.effects.*`; the kernel's impure primitives `files.*`, `system.*`, `effects.*`, flagged `isPure: false`, are refused), permissions, signatures and reconciliation.
- Every standard piece, the website and the demo's second participant are written in official Hydra 0.18.1 syntax with official primitives. Pieces follow a convention: `pieceId`, `summary`, `version`, `needs`, `output`, a `main` whose λ-parameters become the input ports, `invariant*` terms as contracts (main's parameters and result → boolean) and `test*` terms as tests.
- sov's s-expression syntax remains only for composing systems (`(system …)` files) and as the notation of sov's internal test pieces.
*Measured:* all 51 Hydra files of nalenz.org/sov (commit 1b533a7) parse with the official kernel; 13 compile into sov terms. The rest use `lists.at`, `lists.head` (officially total, returning an optional, which those files use as a plain value), `eithers.either` for error handling around impure calls, one recursive definition, or depend on such modules.
*Not yet:* Hydra's own type inference. Types come from Hydra's declared signatures and record type definitions and are checked by sov's checker on the derived form; unannotated λ-parameters are inferred from context (list primitives, function signatures; let-bound λs are inlined). Optional, either, union, map and set types are not supported yet.

### ADR-11 sov updates itself; servers follow their owner
*Context:* Julian asked (2026-12-14) that users never have to think about updating sov.
*Decision:* installed sov lives in `<app>/versions/<commit>` with `<app>/current` naming the active one; the `sov` command reads that pointer. Once a day a detached background process checks `main` on GitHub. It installs a new version only if (1) the GitHub compare API says main is ahead of the installed commit, so nothing ever moves backwards, (2) every file of the downloaded archive matches the git blob hash in that commit's tree and the file set is exactly the tree, so content is pinned by the commit id, and (3) the new version passes a smoke test (it runs and fetches and verifies its Hydra kernel). Then `current` is switched by an atomic rename; the previous version stays for `sov update --rollback`. The installers use the same verified path. Servers do not talk to GitHub: `sov push` compares the server's version with the owner's and streams the owner's runtime first when they differ, keeping the previous one on the server.
*Trust:* updates are authenticated by GitHub (TLS and the repository's commit history), as the first install is. A release signing key, so that GitHub could not ship an update on its own, is the next step; it needs a key held by a maintainer and a CI secret, which are not set up.
*Rejected:* package managers (npm, Homebrew, winget: a different channel per platform), and updating in place (no rollback, half-written states).
