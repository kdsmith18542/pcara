# ADR-0026 — One CryptoSec audit for projects that mix Solidity and Rust

**Status:** Accepted — 2026-12-22 (owner acceptance)  
**Amends:** [ADR-0025](ADR-0025-cryptosec-rust-project-audits.md) (a repository with both languages was audited for its Solidity part only)  
**Related:** [ADR-0013](ADR-0013-cryptosec-module.md) (module boundary), [ADR-0019](ADR-0019-findings-and-first-rules.md) (`pcara check`)

## Context

Many crypto projects keep contracts and the Rust code that talks to them in
one repository: a bridge and its relayer, a zk verifier and its prover, a
rollup's contracts and its node. Under ADR-0025 such a repository was audited
as EVM only. Findings that `pcara check` raised on its Rust files still came
through the SARIF import, but the manifest's scope, coverage, configuration
and report described only the Solidity files: the Rust files, Cargo packages
and toolchain were missing, and a Rust file that failed to parse did not mark
the audit partial.

## Decision

1. **Both languages in one audit.** A repository with Solidity sources is
   still `ecosystem: evm`. When it also holds Rust sources, the audit adds the
   Rust part exactly as a Rust audit records it: `.rs` source and test files
   in `scope`, `Cargo.toml`, `Cargo.lock` and `rust-toolchain(.toml)` in the
   configuration files, `cargo` in `frameworks`, the toolchain and Cargo
   packages in `project.rust`, and Rust parse counts in `coverage.rust_files`.
   Solidity counts stay in the existing `solidity_*` fields.
2. **Schema `1.2.0`.** `cryptosec-audit.schema.json` gains `1.2.0`, still
   accepting `1.0.0` and `1.1.0`. An `evm` audit that declares `1.2.0` must
   carry every Rust field, at least one Solidity file and at least one Rust
   file; an `evm` audit on `1.0.0` or `1.1.0` still carries none. Rust-only
   audits stay on `1.1.0` and Solidity-only audits on `1.0.0`, so their output
   is byte-for-byte unchanged.
3. **Status counts both.** A partial or failed parse in either language marks
   the audit `static-analysis-partial`.
4. **Reports show both.** The title reads "EVM and Rust", the report has both
   the compiler and the toolchain sections, and coverage has one parse row per
   language. Limitations and unknowns cover both, without asking for a Foundry
   or Hardhat setup when one exists, or for a Cargo manifest when one exists.
5. **Still static.** Nothing is built or run, in either language.

## Consequences

- A bridge, prover or rollup repository gets one audit, one report and one
  signed bundle for both halves.
- A large Rust repository with a few Solidity test fixtures is now audited as
  `evm` with its Rust part, rather than as Solidity only; its compiler
  settings may read unknown, which the audit says.
- Consumers that understand `1.1.0` need the `1.2.0` schema to read mixed
  audits; nothing changes for them on Solidity-only or Rust-only audits.
- Python, Go and TypeScript are still not audited.

## Verification

- CLI `cryptosec_audits_a_project_mixing_solidity_and_rust` runs `pcara check`
  and `cryptosec audit --sarif` on `fixtures/cryptosec-mixed-basic` (a Foundry
  contract and its Rust relayer) and checks the schema, version, frameworks,
  both configurations, the scope split, both parse counts, findings from both
  languages, report wording and determinism.
- `pcara-export` validates `fixtures/contracts-v1/cryptosec-audit-mixed.valid.json`
  and rejects a mixed audit declaring `1.1.0`, one without Rust coverage and
  one without Solidity files.
- Every existing EVM and Rust golden is unchanged, and the owner's
  Resurgence-Protocol (Solidity), CanvasContracts, BaaLS and chrononode (Rust)
  produce identical `audit.json` and `report.md` before and after.
- Four public mixed repositories, pinned in `docs/CRYPTOSEC-BENCHMARK.md`, are
  audited with their Rust part.
