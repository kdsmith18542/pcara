# ADR-0012 — Cargo packages in the snapshot (schema 0.2.0)

**Status:** Accepted — 2026-12-22 (owner acceptance; proposed 2026-12-12)  
**Related:** [ADR-0006](ADR-0006-output-schemas.md) (schema change rules); [ADR-0011](ADR-0011-cryptosec-language-order.md) (Rust adapter, CryptoSec scope)

## Context

ADR-0011 added a syntax-only Rust adapter and left Cargo workspaces unresolved. CryptoSec rules need to know which crate a file belongs to and what each crate depends on: a rule about consensus code, a cryptography inventory or a dependency audit is scoped per crate, not per file. Rust repositories that CryptoSec targets (nodes, bridges, wallets) are nearly always Cargo workspaces.

## Decision

1. **Packages become snapshot facts.** `snapshot.packages` lists every Cargo package found in the repository: name, version, manifest path and file, root directory, owning workspace manifest, and declared dependencies with their scope (`normal`, `dev`, `build`), version requirement, path and rename.
2. **Manifests are read, never run.** `Cargo.toml` is parsed as TOML with the `toml` crate. No `cargo` command, build script, lockfile, registry or network is used. `{ workspace = true }` inheritance for `version` and dependencies is applied from the workspace root's tables.
3. **Resolution stays conservative.** A path dependency is `resolved` when its directory holds a package in the same repository. Registry and git dependencies are `unresolved`. Workspace membership follows the nearest `[workspace]` whose `members` patterns list the package and whose `exclude` does not. Features and `cfg(...)` target tables are recorded but not evaluated.
4. **Graph projection.** Packages are `package` nodes. A package `contains` each file under its root (the deepest package root wins). Each dependency is a `depends_on` edge to the internal package (high confidence) or to an external package node (low confidence, unresolved).
5. **Schema 0.2.0.** The additions are optional for readers (`packages` defaults to empty), as ADR-0006 allows for a minor version. `schema_version` and the schema `$id` move to `0.2.0`; because the snapshot ID hashes the schema version, every snapshot ID changes once.
6. An unreadable manifest is a `manifest.invalid` warning diagnostic, not a scan failure.

## Consequences

- CryptoSec can scope findings by crate and list third-party crates (for example `k256`, `ed25519-dalek`, `rsa`) per package for the post-quantum cryptography inventory.
- All golden files are regenerated once for the new schema version.
- npm, Foundry and Python packaging are not covered yet; they can reuse `ecosystem` without another schema change to the package shape.

## Alternatives considered

- **Run `cargo metadata`.** Rejected: it executes build tooling, may touch the network and needs a Rust toolchain on the scanning machine.
- **Read `Cargo.lock` for resolved versions.** Deferred: useful for advisories, but it is a separate fact (what was resolved) from what the manifest declares.
