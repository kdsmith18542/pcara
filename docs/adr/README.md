# Architecture decision records (implementation)

These ADRs record Phase 0 implementation decisions for the PCARA repository. They complement, and do not replace, the product-level decisions in the specification pack at `../../../docs/` (notably ADR-001…ADR-010 in `../../../docs/01-MASTER-SPECIFICATION.md`).

| ADR | Title | Status |
|---|---|---|
| [ADR-0001](ADR-0001-workspace-layout.md) | Workspace layout and non-destructive migration | Accepted — G0 |
| [ADR-0002](ADR-0002-cli-contract.md) | CLI contract | Accepted — G0 |
| [ADR-0003](ADR-0003-tree-sitter-strategy.md) | Tree-sitter strategy and capability tiers | Accepted — G0 |
| [ADR-0004](ADR-0004-v1-api-retention.md) | v1 API and frontend retention | Accepted — G0 |
| [ADR-0005](ADR-0005-local-storage.md) | Local workspace storage (ratifies pack ADR-009 for Phase 2) | Accepted — G0 |
| [ADR-0006](ADR-0006-output-schemas.md) | Output schemas and versioning | Accepted — G0 |
| [ADR-0007](ADR-0007-bridge-identity.md) | Bridge identity, evidence and state model | Accepted — G2 passed 2026-12-15 |
| [ADR-0010](ADR-0010-business-model.md) | Business model decision memo | Accepted as direction — Phase 9 open |
| [ADR-0011](ADR-0011-cryptosec-language-order.md) | CryptoSec scope and next languages: Rust, then Solidity | Accepted — 2026-12-22 |
| [ADR-0012](ADR-0012-cargo-packages-in-snapshot.md) | Cargo packages in the snapshot (schema 0.2.0) | Accepted — 2026-12-22 |
| [ADR-0013](ADR-0013-cryptosec-module.md) | Modular CryptoSec EVM static-audit module boundary | Accepted for first slice — 2026-12-15 |
| [ADR-0014](ADR-0014-cryptosec-signed-bundles.md) | Deterministic signed CryptoSec report bundles | Accepted — 2026-12-15 |
| [ADR-0015](ADR-0015-cryptosec-local-review-server.md) | Loopback-only local CryptoSec review server | Accepted — 2026-12-15 |
| [ADR-0016](ADR-0016-cryptosec-key-management.md) | CryptoSec key identifiers and trusted-key sets | Accepted — 2026-12-15 |
| [ADR-0017](ADR-0017-cryptosec-gate-and-retest.md) | CryptoSec policy gate and conservative retest comparison | Accepted — 2026-12-16 |
| [ADR-0018](ADR-0018-rust-and-solidity-import-bindings.md) | Import bindings and cross-file references for Rust and Solidity | Accepted — 2026-12-22 |
| [ADR-0019](ADR-0019-findings-and-first-rules.md) | First open rules, `pcara check` and a post-quantum inventory | Accepted — 2026-12-22 |
| [ADR-0020](ADR-0020-cryptosec-audit-sidecars.md) | CryptoSec audit sidecars for dependency metadata and recorded test results | Accepted — 2026-12-18 |
| [ADR-0021](ADR-0021-cryptosec-key-revocation.md) | Offline CryptoSec signer key revocation lists | Accepted — 2026-12-18 |
| [ADR-0022](ADR-0022-cryptosec-tier-c-worker-gate.md) | Tier-C isolated worker execution remains gated | Accepted — 2026-12-22 (execution stays gated) |
| [ADR-0023](ADR-0023-cryptosec-hybrid-post-quantum-signing.md) | Hybrid Ed25519 + ML-DSA-65 signatures for CryptoSec report bundles | Accepted — 2026-12-22 |
| [ADR-0024](ADR-0024-crate-data-flow-for-rules.md) | Data flow within one Rust crate for rules | Accepted — 2026-12-22 |
| [ADR-0025](ADR-0025-cryptosec-rust-project-audits.md) | CryptoSec audits Rust node and wallet projects (amends ADR-0013) | Accepted — 2026-12-22 |
| [ADR-0026](ADR-0026-cryptosec-mixed-solidity-rust-audits.md) | One CryptoSec audit for projects that mix Solidity and Rust (amends ADR-0025) | Accepted — 2026-12-22 |
| [ADR-0027](ADR-0027-cryptosec-sandboxed-worker-policy.md) | Sandbox and host-execution policy for the CryptoSec worker (gVisor; satisfies ADR-0022's gate) | Accepted — 2026-12-22 |
| [ADR-0028](ADR-0028-cryptosec-ai-review-layer.md) | CryptoSec AI review layer: opt-in, line-cited, evidence-checked and refuted | Accepted — 2026-12-24 |
| [ADR-0029](ADR-0029-post-quantum-exposure-and-cbom.md) | Ranking quantum-vulnerable cryptography by exposure, and a CycloneDX 1.7 CBOM | Accepted — 2026-12-24 |
| [ADR-0030](ADR-0030-post-quantum-release-signing.md) | Post-quantum signatures for PCARA's own release files | Accepted — 2026-12-24 |
| [ADR-0031](ADR-0031-cryptosec-laboratory-sandbox-policy.md) | CryptoSec Phase 6 laboratory policy and gVisor sandbox decisions, approved corpus and budget | Accepted — 2026-12-24 |

Status vocabulary: **Proposed** (under review), **Accepted** (binding for implementation), **Superseded** (replaced by a later ADR), **Rejected**.

> **Implementation note (2026-12-05):** G0 ratified ADR-0001…ADR-0006 and
> accepted ADR-0010 as a direction. Phase 1 was built under provisional adoption
> and now conforms. ADR-0005's SQLite workspace is scoped to Phase 2; Phase 1
> remains stateless. Evidence is in [`../PHASE-1-STATUS.md`](../PHASE-1-STATUS.md)
> and [`../G0-G1-REVIEW.md`](../G0-G1-REVIEW.md).

Implementation ADRs are accepted only for the scope they state. A decision that changes a product boundary or a specification-pack ADR requires an update to the pack as well.
