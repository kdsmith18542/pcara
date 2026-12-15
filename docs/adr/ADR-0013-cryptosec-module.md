# ADR-0013 — Modular CryptoSec EVM static-audit module boundary

**Status:** Accepted for first vertical slice (owner direction, 2026-12-15)  
**Related:** [ADR-0011](ADR-0011-cryptosec-language-order.md) (CryptoSec scope/languages), [ADR-0004](ADR-0004-v1-api-retention.md), [ADR-0010](ADR-0010-business-model.md); specification pack `../../docs/05-POLYFORGE-INTEGRATION.md`, `../../docs/07-IMPLEMENTATION-ROADMAP.md` Phase 5

## Context

ADR-0011 scoped CryptoSec as a separate component that reads PCARA's exported
snapshot and graph, keeps audit rules/findings/reports outside engine crates,
and preserves the free general-purpose engine. The owner uses the project on
their own EVM repositories, needs CryptoSec as a modular feature/plugin of
Polyglot.Guru, prefers a modular core-plus-modules design, and intends to
monetize Polyglot.Guru eventually.

We need to start delivering CryptoSec value now without violating PCARA's
product boundary or making future separation/monetization hard.

## Decision

1. **Core stays generic.** No EVM, Solidity-detector, Slither or audit-report
   logic is added to PCARA core crates. Core crates must not depend on
   CryptoSec.
2. **CryptoSec is a first-party optional module crate** (`pcara-cryptosec`) in
   the workspace for now. It depends on published PCARA semantic/export
   contracts and `pcara-analyzers` finding/SARIF support. The `pcara` CLI
   exposes it as `pcara cryptosec audit ...`. It can later be split into a
   separate binary/package/repository without changing PCARA contracts.
3. **Reuse contracts, add only audit-manifest contract.** Findings use
   `finding.schema.json` `1.0.0`; audit scope/project/tool/status metadata uses
   published `cryptosec-audit.schema.json` `1.0.0` (added to the schema registry
   and package mirrors). EVM-specific audit fields stay in the module's schema
   or namespaced finding `extensions.cryptosec`, not in the general finding
   envelope.
4. **Import recorded analyzer data first; do not execute repository code.**
   The first slice imports SARIF 2.1.0 or Slither JSON output. It statically
   parses Foundry/Hardhat configuration and Solidity pragmas, never executes
   config/build/test scripts or repository code, never bundles analyzer code
   (Slither is AGPL-3.0; only its recorded output data is read), and records
   tool version provenance explicitly.
5. **Honest static-only states.** Findings remain candidates unless the source
   supplied a valid status; no auto-promotion. Absence of findings is never
   reported as a clean audit. The manifest status distinguishes
   `static-analysis-not-run`, `static-analysis-imported` and
   `static-analysis-partial`, and threat-model fields are not fabricated.
6. **Future modules** should follow the same direction: generic contracts in
   core/standard crates, optional feature logic in separate module crates, and
   explicit plugin/module registration rather than core coupling. Dynamic
   external-module loading is out of scope for this slice and would need its
   own ADR.

## Consequences

- `pcara-core` and other core crates remain free of blockchain-specific logic
  and keep their existing dependency graph.
- Polyglot.Guru can ship/bundle the module or offer it as an add-on later while
  core scans stay local, deterministic and account-free.
- CryptoSec changes can move faster without destabilizing PCARA engine
  contracts; schema additions are versioned and drift-checked.
- Deeper audit capabilities (sandboxed tool/build/test execution, human triage
  UI, signed reports, Foundry/fuzz/symbolic labs) must be added as module
  features behind explicit profiles, not in core.

## Alternatives considered

- **Put EVM rules/detectors inside `pcara-core` or `pcara-analyzers`.** Rejected:
  mixes paid/domain-specific audit logic into the free general engine and
  violates ADR-0011/product boundary.
- **Create a separate repository/product immediately.** Deferred: adds
  release/versioning overhead before the first slice is useful on the owner's
  own EVM projects; the crate boundary preserves the option to split later.
- **Run Slither/build tools directly in the scan path.** Rejected for this
  slice: requires explicit sandbox/host-execution policy and would violate the
  passive scan boundary. Importing recorded outputs delivers value safely now;
  sandboxed execution can be designed later.
