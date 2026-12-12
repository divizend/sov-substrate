# Threat model

## Assets
The owner's root seed (identity), secrets in the encrypted subgraph, the integrity of the desired state (which system a host converges to), the host's files and services, and the owner's reputation as a publisher.

## Trust boundaries
- **Trusted computing base:** Node.js (V8, libuv, OpenSSL) and the runtime modules `canon`, `crypto`, `store`, `lang`, `piece`, `system`, `caps`, `home`, `reconcile`, `commons`, `serve`, `host`, `hostexec` (about 1,740 lines). The CLI, RDF export and UI are conveniences over these and enforce nothing themselves.
- **Untrusted:** every piece and function (own, imported, or AI-generated), every bundle, every object read from disk, every HTTP request, every proposal.

## Threats and mitigations

| Threat | Mitigation | Test |
|---|---|---|
| Compromised or malicious component tries to write outside its area | Effects are data; each effect must be covered by the instance's grants and the piece's declared needs; paths are relative, `..` and symlinks refused | `security.test.mjs`: escalation, undeclared effect, traversal, symlink |
| Component exhausts CPU/memory | Fuel per evaluation and per request, size limits on strings and lists, total language (no recursion) | `lang.test.mjs`: fuel, huge range, overflow |
| Component exfiltrates data over the network | The language has no network or I/O primitive; `probe` only fetches the URL declared in the graph, at `sov check` time, under a `net.probe:<host>` grant | by construction |
| Malicious graph publisher | Signature on an attestation, explicit trust policy with name patterns, full type/contract check and local test run before storing | `security.test.mjs`: commons |
| Supply-chain substitution | Every reference is a content hash, so a dependency cannot change under a piece; the runtime has zero third-party packages | `crypto.test.mjs`, store integrity |
| Tampered objects on disk or in transit | Every read re-hashes; bundle import re-hashes every object | demo step 11, tests |
| Unauthorised effects via forged desired state | HEAD must be a chain of Ed25519-signed revisions back to genesis, authored by the owner or a delegate with `sov.revise:<name>` | `security.test.mjs`: forgery, delegation |
| Rollback / replay of an old signed HEAD | Highest seen `seq` per system; lower HEADs are refused; rollback is a new revision | demo step 11, tests |
| Stolen delegate key | Grants are attenuated, can expire and are revocable; delegates cannot change the owner | tests: widening, revocation |
| Stolen owner key | Rotation transfers ownership in a signed revision; afterwards the old key cannot revise. A thief who rotates first wins: see limitations | tests: rotation |
| Secret leakage via store, backups, plans or logs | Secrets only as HPKE/AES-GCM ciphertext in objects and backups; plans and managed state hold digests; `secret-file` values never enter evaluation; secret files are written 0600 | demo step 7 and 10, backup test |
| Lost device | Encrypted backup to the owner's key (and optional extra recipients) plus Shamir k-of-n shares of the seed held separately; restore verified in the demo | demo step 10 |
| Weak passphrase | scrypt (N=2¹⁵, r=8, p=1) keystore; recovery shares do not depend on the passphrase | — |
| Compromised host | Out of scope for prevention: a root attacker on the host reads the unlocked identity and secrets in memory. sov limits blast radius only by keeping secrets sealed at rest and by signed history making tampering visible elsewhere | — |
| Host receives a graph from someone else | The host pins its owner's `did:key` at `host-init`; it refuses histories rooted elsewhere, replays below the applied `seq`, a different system name, and any object not matching its hash | `host.test.mjs` |
| Broken configuration takes a host offline | Files with a validator (nftables, Caddy, Knot, systemd units, sshd) are validated with the real tool on a staged copy; on failure the live file stays and the service is not reloaded | `host.test.mjs` |
| Enrolment talks to the wrong machine | Enrolment relies on SSH host-key verification (`BatchMode=yes`, the operator's `known_hosts`); a host is only accepted if it reports the operator as its owner | — |
| Host key theft | A host key only decrypts secrets sealed to that host and cannot sign revisions; remove the host with a new revision and re-seal | — |
| Admin API abuse | `/.sov/api` answers only loopback; it cannot sign or apply; the public part is read-only and lists only explicitly published pieces | — |
| AI-generated changes | Same path as human ones: a proposal is a system file; it must validate and is only applied when a key holder signs a revision | demo step 9 |

## What signatures do and do not mean
A valid signature means *this identity said this*. It does not mean the piece is correct (that is what types, contracts and tests give, within their coverage), nor safe (that is what capabilities bound), nor trustworthy (that is the local trust policy's decision). The import report keeps these checks separate on purpose.
