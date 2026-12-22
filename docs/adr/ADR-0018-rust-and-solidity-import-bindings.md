# ADR-0018 — Import bindings and cross-file references for Rust and Solidity

**Status:** Accepted — 2026-12-22 (owner acceptance; proposed 2026-12-17)  
**Related:** [ADR-0006](ADR-0006-output-schemas.md) (schema change rules); [ADR-0011](ADR-0011-cryptosec-language-order.md) (CryptoSec scope); [ADR-0012](ADR-0012-cargo-packages-in-snapshot.md) (Cargo packages); backlog item P1-02 in [`REMAINING-WORK-AUDIT.md`](../REMAINING-WORK-AUDIT.md)

This ADR replaces the approach of the unmerged PR #4, which proposed a second, incompatible binding shape and a bump to schema `0.3.0`. The engine already records import bindings for Python and TypeScript (P1-02) on schema `0.2.0`. This change extends that same model to the two languages it did not cover.

## Context

Python and TypeScript imports already carry bindings that resolve to the file and symbol a name stands for, so a reference in one file can point at a declaration in another. Rust and Solidity imports recorded only the target path. A reference to `Vault` in a Rust crate or an inherited `Ownable` in a Solidity contract stopped at the file boundary, and those are the two languages the CryptoSec rules care about most.

## Decision

1. **Same model, no schema change.** Rust and Solidity imports use the existing `bindings` field (`imported`, `local`, `kind`, `target_file_id`, `target_symbol_id`). Schema `0.2.0`, the published contracts and every other fixture's output are unchanged.
2. **What the parsers record.**
   - Rust: each `use` leaf is a `named` binding, with its `as` alias as the local name. `use a::{self}` binds the module's own name. `::*` is a `wildcard`. `as _` binds nothing. `extern crate x [as y]` is a `module` binding. `mod x;` is a module declaration, not a binding.
   - Solidity: `import {A, B as C} from "f"` gives `named` bindings; `import "f" as N` and `import * as N from "f"` give a `namespace` binding; a plain `import "f"` is a `wildcard`.
3. **Resolution is name-based and explicit about it.**
   - Solidity reuses the generic pass: the import path already resolves to a file, and a named binding resolves to the unique top-level item of that name in it.
   - Rust needs its own pass (`pcara-core::rust_paths`), because a path such as `crate::ledger::Account` is relative to the module tree. It walks `crate`, `self`, `super`, inline `mod x { }` blocks, `mod x;` files and, for a crate name, the package's own library or its path dependencies from the Cargo packages (ADR-0012). Packages are therefore discovered before references are resolved.
   - `pub use` re-exports are followed when a name is not an item of the target file but that file imports it, in passes of at most four. Visibility (`pub`) is not checked.
4. **References use bindings; unresolved ones stay visible.** A name a file imports but does not declare is emitted by the parser as an unresolved reference, and resolved through the file's bindings after the scan. A reference that cannot be followed (`std::collections::BTreeMap`, an OpenZeppelin import) stays in the snapshot as `unresolved`, as it already does for Python and TypeScript, so what could not be resolved remains countable.
5. **Globs are recorded, not guessed through.** A glob or wildcard import records the module it opens, but names it might bring in are not turned into references, since any undeclared identifier could come from it. This is the same policy as Python `from m import *`.
6. **The import edge follows.** When a binding resolves, the import's `target_file_id` is set, so the graph gets an `imports` edge to the real file instead of an external placeholder module node.

## Consequences

- Graph `references` edges for Rust and Solidity can cross files. They keep the confidence of other name-based references: a matching name is evidence, not proof.
- On `rust-basic`, 13 bindings are recorded and 8 resolve to symbols, with 5 cross-file references; on `solidity-basic`, 4 are recorded, 3 resolve and 3 references cross files. Goldens for those two fixtures change; all others are unchanged.
- Third-party imports (`std::fmt`, `@openzeppelin/...`) stay unresolved, which keeps them countable for the dependency and post-quantum cryptography inventory.
- Not done: type-directed resolution (method calls, trait methods), macro-generated items and `macro_rules!` exports, Rust `#[path]` attributes, Solidity remappings (so `@openzeppelin/...` and other non-relative imports stay unresolved), glob-attributed names, and visibility checks.

## Alternatives considered

- **PR #4 as written (schema `0.3.0`, a second binding shape, unresolved references dropped).** Rejected: the engine had since shipped its own bindings for Python and TypeScript on `0.2.0`, with published contracts, goldens and CryptoSec built on them. A second shape would have broken that contract for languages that already work.
- **One resolver for all four languages.** Rejected for now: it would change Python and TypeScript output that is already covered by goldens, for no gain in the new languages.
- **Run language servers or compilers.** Rejected: it executes project tooling and needs each toolchain on the scanning machine.
