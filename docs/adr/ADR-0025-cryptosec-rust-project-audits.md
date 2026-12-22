# ADR-0025 — CryptoSec audits Rust node and wallet projects

**Status:** Accepted — 2026-12-22 (owner acceptance)  
**Amends:** [ADR-0013](ADR-0013-cryptosec-module.md) (first slice scoped to EVM projects)  
**Related:** [ADR-0019](ADR-0019-findings-and-first-rules.md) (`pcara check` and the open rules), [ADR-0024](ADR-0024-crate-data-flow-for-rules.md) (crate data flow), [ADR-0023](ADR-0023-cryptosec-hybrid-post-quantum-signing.md) (hybrid signed bundles)

## Context

ADR-0013 shipped CryptoSec as an EVM static-audit module: `pcara cryptosec
audit` classifies a Foundry or Hardhat project, records Solidity pragmas and
compiler settings, and imports recorded analyzer output. A repository without
Solidity sources is rejected.

CryptoSec's goal covers node, consensus and wallet code as well as contracts,
and the open rules in `pcara-rules` already find issues in Rust (the
post-quantum inventory, `RUST-UNBOUNDED-001`, `RUST-UNVERIFIED-001` and the
first six Rust rules). `pcara check` writes those findings as SARIF, and the
SARIF hand-off into `cryptosec audit` now keeps impact, remediation, rule facts
and labels. The only step missing was an audit that accepts a Rust project, so
those findings can be triaged, reported, gated, compared and shipped in a
signed bundle like contract findings.

The owner asked for this ("Merge all and open it up", 2026-12-22), knowing it
widens ADR-0013's EVM scope.

## Decision

1. **Same module, second project kind.** `pcara cryptosec audit` classifies a
   repository as EVM when it has Solidity sources, exactly as before. Only when
   it has none does it look for Rust sources; a repository with neither is
   still rejected ("no Solidity or Rust source files found"). A repository with
   both is audited as EVM, so existing contract audits are unchanged. No
   engine crate gains audit logic; the boundary in ADR-0013 stands.
2. **Static inspection only.** A Rust audit reads `Cargo.toml`, `Cargo.lock`
   and `rust-toolchain(.toml)` as configuration and records the packages PCARA's
   snapshot already reads from Cargo manifests and the pinned toolchain channel
   when one is declared. It never runs `cargo`, build scripts, procedural
   macros, tests or repository code, and does not resolve features or
   dependency sources; the manifest's limitations say so.
3. **Findings come from imported analyzer output.** The intended path is
   `pcara check` then `cryptosec audit --sarif findings.sarif`; any SARIF 2.1.0
   producer works. With nothing imported the status is
   `static-analysis-not-run`, never a clean result.
4. **Additive schema minor version.** `cryptosec-audit.schema.json` moves to
   `1.1.0` and keeps accepting `1.0.0`. New optional fields: `project.rust`
   (toolchain and packages), `scope.rust_file_count` and
   `coverage.rust_files` (total, parsed, partial, failed), and the
   `ecosystem` value `rust`. The schema ties them together: a `rust` audit
   declares `1.1.0`, carries all three fields and has no Solidity files; an
   `evm` audit carries none of them. EVM audits keep writing `1.0.0`, so their
   output is byte-for-byte unchanged.
5. **Everything after the audit is shared.** Triage, reports, the review
   server, the policy gate, retest compare, decisions export and signed
   bundles read the manifest and findings and work unchanged on Rust audits.
   Reports label the audit and its scope by language ("Rust static audit",
   "Toolchain and packages (static inspection)").

## Consequences

- Rust node and wallet findings can now go through the whole CryptoSec flow,
  including hybrid post-quantum signed bundles.
- Consumers of `cryptosec-audit` that pinned `1.0.0` keep working on EVM
  output; to read Rust audits they need the `1.1.0` schema.
- A mixed repository (Solidity plus Rust) is audited only for its Solidity
  part. Auditing both in one manifest would need another ADR.
- Other languages (Python consensus specs, Go, TypeScript) are still rejected.
- Rust-specific depth (Cargo features, `cargo audit` advisories, build-script
  review) is follow-up work and would come in as imported sidecars or SARIF,
  not as repository execution.

## Verification

- CLI `cryptosec_audits_a_rust_project_from_pcara_check_sarif` runs
  `pcara check` and `cryptosec audit --sarif` on `fixtures/cryptosec-rust-basic`
  and checks schema validity, version, packages, toolchain, scope, status,
  that every check finding arrives, report wording, determinism and a bundle
  that verifies.
- `pcara-export` validates `fixtures/contracts-v1/cryptosec-audit-rust.valid.json`
  and rejects a Rust audit declaring `1.0.0`, one without Rust coverage and
  an EVM audit carrying a Rust block.
- Every existing EVM golden is unchanged.
- On the benchmark's pinned Zebra, Lighthouse and BDK checkouts the audit runs
  and imports every `pcara check` finding (see `docs/CRYPTOSEC-BENCHMARK.md`).
