# ADR-0011 — CryptoSec scope and the next languages: Rust, then Solidity

**Status:** Accepted — 2026-12-22 (owner acceptance; proposed 2026-12-12)  
**Related:** [ADR-0003](ADR-0003-tree-sitter-strategy.md) (amends its deferral list); [ADR-0010](ADR-0010-business-model.md) (open question 3)

## Context

ADR-0003 limited Phase 1 to Python and TypeScript and deferred Rust, Go, C, C++, Solidity and Vyper "until measured demand and adapter readiness". The demand now exists: CryptoSec, an automated crypto-code auditor sold under the polyglot.guru brand, is to be built as an add-on on the PCARA engine. It has to cover smart contracts (Solidity, Rust, Move) and the code around them (node, consensus and wallet code), most of which is Rust.

Tree-sitter grammars are available on crates.io for Rust (`tree-sitter-rust` 0.24) and Solidity (`tree-sitter-solidity` 1.2). Move has no grammar on crates.io.

## Decision

1. **Rust is the third language.** It is added now as a Tree-sitter adapter with the same capability tiers as Python and TypeScript (syntax, declaration-level symbols, `use`/`extern crate`/`mod` dependencies, heuristic same-file references). Rust covers both on-chain programs (Solana, Substrate/ink!, CosmWasm, Move VM tooling) and node, consensus and wallet code, so it gives CryptoSec the widest reach per adapter.
2. **Solidity is the fourth language**, added next on the same pattern. Vyper, Move and Cairo follow only when a grammar can be pinned and fixtures exist.
3. **Adapters stay syntax-only.** Macros are not expanded, `cfg` attributes are not evaluated, and Cargo workspaces are not resolved in this step. Every fact keeps its Tree-sitter evidence, as ADR-0003 requires. No adapter builds or runs repository code.
4. **CryptoSec is a separate component** that reads PCARA's exported snapshot and graph. Audit rules, findings and reports live outside the engine crates, so the engine stays free and general-purpose (ADR-0010).
5. **Answer proposed for ADR-0010 open question 3:** both. CryptoSec is offered as a self-serve product subscription and as reviewed audit engagements, priced below manual audits. This stays open until the owner ratifies it.

## Consequences

- `pcara languages` lists Rust; `pcara scan` extracts Rust symbols and imports; schemas are unchanged because the existing symbol and dependency kinds cover Rust.
- A `fixtures/rust-basic` fixture and golden snapshot/graph files guard the adapter in CI.
- ADR-0003's deferral list now reads: C#, Java, Go, C, C++ and Vyper remain deferred; Solidity is next.
- CryptoSec rule work can start once Rust and Solidity both export, without changes to the engine's public contract.

## Alternatives considered

- **Solidity first.** Rejected for the first step: most CryptoSec value beyond EVM contracts (bridges, validators, wallets) is Rust, and the Rust grammar is the more mature crate.
- **Build CryptoSec inside the engine crates.** Rejected: it mixes a paid audit product into the free engine and couples rule changes to engine releases.
