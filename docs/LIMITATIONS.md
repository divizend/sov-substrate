# Remaining limitations

Honest list, most important first.

1. **Not yet live on a real host.** Everything is realised under a world root (`<home>/world`). Infrastructure pieces render configuration for nftables, Knot DNS, Caddy and systemd, but nothing yet points the root at `/`, loads that configuration or restarts services, and no TLS certificate has been obtained. Next step: a `host` driver set that validates each file with its tool (`nft -c`, `knotc conf-check`, `caddy validate`, `systemd-analyze verify`) and reloads the service, behind explicit `service.reload:<unit>` capabilities, tested in a VM.
2. **Language is deliberately small.** No sum types, no option type, no polymorphic user functions (generic primitives only), no bytes type. Enough for configuration and small apps; real applications will need sum types and parametric polymorphism.
3. **No WebAssembly or foreign-language pieces yet.** Existing software participates only through rendered configuration. A pure WASM piece kind (no imports, fuel by instruction count) is the planned adapter; it is not implemented.
4. **Equivalence is approximate by design.** Structural hashing finds alpha-equivalent code; `sov equiv` otherwise only samples. No semantic-preserving cross-language translation is claimed.
5. **Capability patterns are checked conservatively.** `covers` is sound but incomplete for overlapping wildcards; some legitimate grants are reported as not covering.
6. **Atomicity is per resource.** An apply is journaled and idempotent, so crashes are recovered by re-running, but there is no cross-resource transaction.
7. **Key compromise.** If the owner key is stolen, whoever rotates first wins. A quorum/recovery-key rule for ownership transfer (k-of-n co-signers) is not implemented.
8. **Trust policy is per publisher and name pattern only.** No web of trust, reviews by third parties are not yet a separate claim type, licence compatibility is recorded but not checked.
9. **The UI is read/preview only.** Graph view, inspection, search, plan, history and proposal preview work; editing wires by drag-and-drop and applying from the UI are not implemented (applying stays a signed CLI step on purpose).
10. **Natural-language interaction** is keyword and type search only; there is no LLM integration (by design the runtime does not need one; an agent uses the `--json` CLI).
11. **Single-host reconciliation.** No multi-host scheduling or distributed consensus; replication is by exchanging bundles and backups.
12. **Performance** is not optimised: the store scans files to find signatures; fine for thousands of objects, not millions.
13. **Tested on Linux with Node 24 only.**
