# sov-substrate

**New here and not technical?** Read [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md): one line to paste, two questions, and your own website is running.

Windows (PowerShell):
```powershell
irm https://raw.githubusercontent.com/divizend/sov-substrate/main/install.ps1 | iex
```
Mac or Linux:
```sh
curl -fsSL https://raw.githubusercontent.com/divizend/sov-substrate/main/install.sh | sh
```

A sovereign computational substrate: one typed, content-addressed, signed graph that defines components ("pieces"), their composition into systems, their permissions, their secrets and the infrastructure they produce, plus a small runtime that validates that graph and reconciles the world with it. It builds on the ideas of [nalenz.org/sov](https://tangled.org/nalenz.org/sov) and addresses the limitations listed in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

- **Pieces** are pure functions in a small total language with typed input and output ports, declared capabilities, contracts and tests. Identity is the SHA-256 of their canonical form.
- **Systems** wire piece instances together (process-bigraph style). Wires are type-checked with explanations; effects (files, HTTP routes, git repositories, probes) are data, and each one must be allowed by the instance's grants and the piece's declared needs.
- **Revisions** form an Ed25519-signed chain (`did:key` identities) with delegation, revocation, key rotation and rollback protection. Secrets live in the graph as HPKE-encrypted subgraphs.
- **The commons** has no centre: signed, self-verifying bundles are imported only after signature, trust-policy, type, contract and test checks.
- **Recovery**: encrypted backups plus Shamir k-of-n shares of the identity; the demo restores a byte-identical world on a fresh home.

One dependency (the official Hydra kernel, fetched and checksum-verified by sov itself), no build step, no AI needed. Node.js ≥ 22 on Windows, macOS or Linux; servers are any Linux machine.

## Quick start
```sh
export SOV_PASSPHRASE='a long passphrase'
bin/sov init --shares 3 --threshold 2          # identity + recovery shares (store them separately)
bin/sov add pieces/*.hydra                     # Hydra pieces: parsed by the official kernel, type-checked, tested
bin/sov search out:resource                    # discover
bin/sov validate demo/personal.sov             # explain problems before anything runs
bin/sov apply demo/personal.sov -m "first"     # sign revision 1, reconcile ./.sov/world
bin/sov serve --port 8080                      # apps by Host header; UI at http://127.0.0.1:8080/.sov/ui
bin/sov inspect                                # dependency and permission structure
```
## Updates
An installed sov updates itself: once a day, in the background, it checks the main branch of this repository. A new version is installed side by side and switched to only if it is a descendant of the installed one (never a downgrade), every file matches the commit's git tree, and it passes a smoke test. You see one line when it happened. `sov update` updates now, `sov update --rollback` goes back one version (and pauses automatic updates until the next `sov update`), `SOV_NO_AUTO_UPDATE=1` turns it off. Servers follow their owner: `sov push` brings a server to the owner's version first. See ADR-11.

## Going live on any provider
Any Linux machine with systemd that you can reach over SSH works (any VPS, cloud or bare metal):
```sh
bin/sov host bootstrap ssh://root@203.0.113.10     # installs Node.js (checksum-pinned) + sov, creates the host identity
bin/sov host add box ssh://root@203.0.113.10       # enrol it; secrets are re-sealed so it can read them
bin/sov push box --dry-run                         # what the host would change
bin/sov push box                                   # the host verifies the signed graph and converges itself
```
On the host, packages are installed with its own package manager, configuration files are validated with the real tools (nft, caddy, knotc, systemd-analyze) before they replace the live ones, and services are enabled and reloaded.

Full walkthrough of all ten acceptance criteria: `bash demo/acceptance.sh`. Tests: `node --test test/*.test.mjs`.

## Hydra
Pieces are written in [Hydra](https://github.com/CategoricalData/hydra) and parsed by the official Hydra kernel (`hydra-kernel` 0.18.1, the same version and checksum as [nalenz.org/sov](https://tangled.org/nalenz.org/sov)); what sov stores is the kernel's JSON encoding of each term. All standard pieces are in [pieces/](pieces), the project's website is one too ([website/site.hydra](website/site.hydra)), and `sov site --host example.org` serves it. See ADR-10 for the conventions and what is supported.

## Documentation
- [docs/GETTING_STARTED.md](docs/GETTING_STARTED.md): plain-language start
- [docs/SPEC.md](docs/SPEC.md): formal model (objects, language, typing, evaluation, composition, capabilities, state layers, revisions, reconciliation, secrets, commons)
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): study of the reference, design, decisions and rejected alternatives
- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- [docs/COMPARISON.md](docs/COMPARISON.md): measured against the reference
- [docs/LIMITATIONS.md](docs/LIMITATIONS.md)

## Layout
`src/` runtime (≈2,450 lines), `website/` the project website as a Hydra piece, `pieces/` standard pieces, `demo/` acceptance demo, `test/` tests, `ui/` local interface, `bin/sov` CLI.

## Licence
MIT
