# sov-substrate: minimal executable specification

This is the formal model the implementation follows. Section numbers are referenced from the code and the tests.

## 1. Objects and identity

An **object** is a JSON value restricted to null, booleans, safe integers, strings, arrays and objects. Its canonical form `⟦o⟧` is RFC 8785 (JCS) serialisation, which for this subset is: keys sorted by UTF-16 code units, no insignificant whitespace, integers in decimal. Its identity is

    id(o) = "sha256:" ‖ hex(SHA-256(⟦o⟧))

Objects are immutable. Every reference between objects is an id, so the object graph is a Merkle DAG and a reference fixes the referenced content exactly (`src/canon.mjs`, `src/store.mjs`). Reading an object re-hashes it; a mismatch is an integrity failure, never a value.

Object kinds (`type` field): `sov/fn` (library function), `sov/piece`, `sov/system`, `sov/revision`, `sov/signed`, `sov/grant`, `sov/revocation`, `sov/attestation`, `sov/import`, `sov/sealed`.

## 2. The core language (`src/lang.mjs`)

Pieces are authored in Hydra (§2a); this section defines sov's internal executable form, which every Hydra term is translated into before it is checked or run.

Types

    τ ::= int | bool | string | resource | (list τ) | (record (f τ)…) | (-> τ… τ)

Expressions

    e ::= n | "s" | true | false | x | (fn ((x τ)…) e) | (e e…) | (let ((x e)…) e) | (if e e e)
        | (record (f e)…) | (get e f) | (list e…) | (list-of τ e…) | (p e…) | ref(h)

where `p` ranges over a fixed set of primitives and `ref(h)` is a reference to a `sov/fn` object by id.

**Typing** is the simply typed λ-calculus with records and lists, plus typing rules per primitive. The generic primitives (`map`, `filter`, `fold`, `sort`, `len`, `append`, `flatten`, `nth-or`, `=`) have the usual rank-1 schemes instantiated at each use, for example `map : (-> A B) (list A) → (list B)`. A `ref(h)` has the type recorded in the referenced `sov/fn` (its `sig`), which was checked when that object was created. Record types are compared structurally and exactly (no width subtyping), so every mismatch has a precise explanation (`mismatch`), for example ``missing field "comment" at []``.

**Evaluation** is call-by-value, big-step, deterministic: `eval(e, ρ, φ) ⇓ v` with an environment ρ and fuel φ. Every evaluation step and every primitive consumes fuel; primitives that do work proportional to their input (`range`, `join`, `split`, `replace`) consume proportionally. Exhausting fuel, exceeding the size limits (strings 8 MiB, lists 10⁶ elements), integer overflow beyond 2⁵³−1 and division by zero are errors, never undefined behaviour.

**Totality.** The language has no general recursion (no fixpoint, no recursive references: an object cannot reference its own hash). Iteration is only `map`/`filter`/`fold`/`sort` over finite lists. Hence every well-typed closed expression terminates (strong normalisation of the simply typed λ-calculus extended with structural list iteration); fuel bounds cost, not termination.

**Effects are data.** Resource constructors (`file`, `dir`, `route`, `handler`, `git-repo`, `probe`, `secret-file`) are pure: they build values of type `resource`. Evaluation never performs an effect. This is the free-monad / algebraic-effects reading restricted to one operation: a program *describes* desired effects, and the reconciler is the only handler (§6).

**Structural identity.** `normalize(e)` replaces bound names by de Bruijn indices, sorts record fields and inlines references (bounded depth 16). `structuralHash(e) = id(normalize(e))`. Theorem (soundness): equal structural hashes imply equal behaviour, since normalisation preserves semantics. The converse does not hold and no decision procedure for it is claimed; `sov equiv` reports sampled agreement on generated inputs as evidence only.

## 2a. Hydra terms (`src/kernel.mjs`, `src/hydra.mjs`)

A Hydra module is parsed by the official kernel (hydra-kernel 0.18.1) and encoded with the kernel's own JSON encoder. For each term definition `t` sov stores

    F = ⟨name, hydra: J(t), sig, links: name → id, types: Name → τ⟩

where `J(t)` is the kernel's JSON of `t`, `sig` the sov type of its declared signature, `links` the ids of the terms it references and `types` the record types it uses. `id(F)` therefore pins the exact Hydra term and every dependency. The executable form `⟦F⟧ = hydraExpr(F)` is a total function of `F` alone: variables bound in scope stay variables, linked names become `ref(id)`, official primitives (and the `sov.effects` constructors) become primitive applications, records and projections become records and field access, curried λs at the top level become one function typed by `sig`. Well-formedness: the terms of a module and every `let` form a DAG (no recursion); every primitive used is pure according to the kernel; `⊢ ⟦F⟧ : sig`.

## 3. Pieces (`src/piece.mjs`)

A piece is an object

    P = ⟨name, version, summary, license, In: port→τ, Out: port→τ, needs: cap*, impl: e, invariants: (name, e)*, tests: t*, uses: h*⟩

Well-formedness, checked when a piece is created and again whenever it is imported:

1. `Γ_In ⊢ impl : (record Out)`, where `Γ_In` binds every input port to its type.
2. `Γ_In ∪ Γ_Out ⊢ inv : bool` for every invariant.
3. Every test gives a value of the right type for every input; `check` expressions are `bool`.
4. `uses = refs(impl, invariants, tests)` and all of them exist. These are the piece's explicit code dependencies.
5. `needs` are syntactically valid capabilities (§5).
6. At least one test, and all tests pass.

Running a piece: `run(P, v_In) = v_Out` iff `eval(impl, v_In) ⇓ record(v_Out)` and every invariant evaluates to `true` on `v_In ∪ v_Out`; otherwise a contract violation names the invariant.

## 4. Systems (`src/system.mjs`)

A system is a composition in the style of process bigraphs: instances of pieces whose ports are connected by wires.

    S = ⟨name, instances: id → ⟨piece: h, config: port→json, secrets: port→name⟩, wires: (i.o → j.p)*, grants: id → cap*⟩

`validate(S)` holds iff:

1. every instance refers to a well-formed piece;
2. every wire connects an existing output `i.o : τ₁` to an existing input `j.p : τ₂` with `τ₁ = τ₂` (else the mismatch explanation);
3. every input has exactly one source: a wire, a config value (type-checked against the port), or a secret (only for `string` ports, and only with a `secret.read:<name>` grant);
4. the instance dependency graph induced by wires is acyclic (Kahn order; a cycle is reported with its members).

`evaluate(S)` runs instances in that order. The **effects** of a system are the resources found in output ports that are *not* wired: an open port is the composite's interface to the world, a wired one feeds another piece. Each effect `r` with required capabilities `caps(r)` is admitted only if

    ∀c ∈ caps(r):  c ≤ grants(i)  ∧  c ≤ needs(piece(i))

that is, the effective authority of an instance is the intersection of what the system grants it and what its piece declares. Two effects with the same identity key and different content are a conflict.

## 5. Capabilities (`src/caps.mjs`)

A capability is `action:pattern` with actions `fs.write`, `http.serve`, `git.repo`, `net.probe`, `secret.read`, `sov.revise`, and `/`-separated glob patterns (`*` within a segment, `**` across segments, `..` forbidden). `a ≤ b` ("b covers a") is decided soundly but incompletely: equal strings; or `a` literal and matched by `b`; or `b = prefix/**` and `a` starts with that literal prefix. Resources map to capabilities: `file p ↦ fs.write:p`, `route h … ↦ http.serve:h`, `git-repo n ↦ git.repo:n`, `probe u ↦ net.probe:host(u)`, `secret-file p s ↦ {fs.write:p, secret.read:s}`. File paths must be relative, without `.`/`..`/empty segments; the driver additionally refuses symlinked components.

## 6. State: definitions, desired, observed, history

| Layer | Representation | Mutability |
|---|---|---|
| Definitions | `sov/fn`, `sov/piece` objects | immutable, content-addressed |
| Desired state | `sov/system` referenced by the current revision | immutable objects; the HEAD pointer moves |
| Observed state | the world under the root (files, repositories), read by drivers | external |
| Managed state | `state/managed.json`: what sov last applied, with digests | local cache, rebuildable |
| History | chain of signed `sov/revision` objects | append-only |

A **revision** is `⟨name, system: h, parent: h?, seq, owner: did, author: did, time, message, secrets: h?, grant: h?⟩`, accompanied by a `sov/signed` object (Ed25519 over a domain-separated canonical encoding). `verifyChain(r)` holds iff for every revision on the path to genesis: the author's signature verifies; `seq = parent.seq + 1`; and the author is the parent's owner (genesis: its own owner), or holds a valid grant chain rooted at that owner allowing `sov.revise:<name>` and leaves the owner unchanged. Ownership transfer (key rotation) is a revision with a new `owner`, signed by the old one.

**Freshness.** A home records the highest `seq` it has seen per system and refuses any HEAD below it (rollback protection). A rollback *operation* is a new revision (`seq+1`) whose `system` equals an older one.

**Reconciliation** (`src/reconcile.mjs`): `plan(desired, observed, managed)` yields per resource `create | update | noop` (with *drift* when the observed digest differs from what sov applied) and per previously-managed resource `delete`, or `keep` when it was changed outside sov (never destroy a human's edit). `apply` writes a journal first, applies actions through drivers (files via write-temp, fsync, rename), updates managed state after each action, and removes the journal at the end. Every driver action is idempotent, so a crash at any point is recovered by running `apply` again; `status` reports an interrupted apply. Atomicity is per resource, not across resources.

## 7. Secrets: encrypted subgraph

Secrets are a JSON object sealed as a `sov/sealed` object: AES-256-GCM under a random data key, the data key wrapped per recipient with HPKE base mode (RFC 9180, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305). The revision references the sealed object, so secrets are versioned and signed with the rest of the graph while the store and backups contain only ciphertext. Secrets reach the world in two ways: `(secret port name)` passes a value into a piece's pure evaluation (when unlocked), and `secret-file` lets the driver write a value it alone resolves, so the value never enters evaluation or the plan.

## 8. Commons

A **bundle** is `⟨root: h, objects: h → o⟩` containing a piece's closure, an attestation `⟨subject, claim: published, by, tests, time⟩` and its signature. **Import** succeeds iff, in order: every object matches its id; the root is a piece; an attestation for the root carries a valid signature; the publisher is in the local trust policy and the policy allows that name (`allow` patterns); all dependencies are present; the piece is well-formed (§3) against a staging view; and its tests pass locally. Only then are objects stored and a signed-off `sov/import` provenance object recorded.

## 9. Linked Data

`sov rdf` exports N-Triples with content-addressed IRIs (`urn:sha256:…`), `did:key` IRIs for identities, Dublin Core terms (`title`, `description`, `license`) and PROV (`wasAttributedTo`, `wasRevisionOf`). `sov query` evaluates Datalog (naive bottom-up to fixpoint) over `t(S,P,O)` with built-in rules `uses`, `depends` (transitive), `instance`, `needs`, `granted`, `published`.
