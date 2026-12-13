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

### ADR-01 Smallest coherent model: total typed λ-calculus + effects as data + capabilities
*Considered:* Hydra (as the reference), dependent types, category-theoretic composition, full algebraic effect handlers, RDF as the execution format, Datalog as the language, WebAssembly as the only execution format.
*Decision:* a simply typed, total λ-calculus with records and lists for computation; resources as the single effect, interpreted only by the reconciler; capability strings for authority; process-bigraph wiring for composition. Datalog is used for *queries* over the graph, RDF for *interchange*, not for execution.
*Why:* every requirement in the brief maps to one of these four, and each is small enough to specify on one page (`SPEC.md`). Dependent types and a Hydra runtime would add the most complexity for the least demonstrated benefit in a first vertical slice; totality gives termination for free; effects-as-data makes "consequences before applying" a by-product of evaluation.

### ADR-02 Canonical JSON (RFC 8785 subset) as the storage format, RDF as a view
*Rejected:* `.rete` or another bespoke binary format; N-Quads as storage.
*Why:* canonical JSON is trivially reproducible in any language, which keeps identities portable; RDF export with content-addressed IRIs gives Linked Data interoperability without making every runtime parse RDF.

### ADR-03 Node.js standard library only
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

### ADR-10 Hydra as a front end, not as the runtime
*Context:* Julian asked (2026-12-13) for the project website to be defined in Hydra, as part of sov itself.
*Decision:* `src/hydra.mjs` compiles the textual Hydra module syntax used by nalenz.org/sov (`module`, `import … as`, `term name : type = expr`, `λx.`, `let … :=  … in`, lists, `hydra.core.lib` strings/lists/logic/equality/literals/math) into the same typed objects as the s-expression syntax. Every term becomes a `sov/fn`; a module with `pieceId` and `main` becomes a piece whose inputs are `main`'s parameters, whose `needs` come from a `needs` term, and whose tests are its `test_*` boolean terms. Effects come from a `sov.effects` module (`effects.route`, `effects.file`, …), so Hydra pieces get the same capability checks.
*Measured:* of the 51 Hydra files in nalenz.org/sov (commit 1b533a7), 13 compile unchanged in dependency order, `http/health.hydra` among them. The rest use partial list primitives (`lists.at`, `lists.head`: 11 files), ambient effect primitives (`system.*`, `files.*`, `net.*`, `rete.*`, `crypto.*`: 10 files) that sov deliberately replaces with effects as data, other primitives not mapped yet (5), or depend on one of those (12).
*Rejected:* running the Hydra kernel itself (adds the toolchain the reference needs and keeps ambient effects); claiming translation between languages (not demonstrated).
