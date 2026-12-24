# Phase 4 PolyForge and CryptoSec Phases 6–8 — design and scope notes

**Date:** 2026-12-24  
**Status:** Historical scope notes (2026-12-24); their "gated" status is
superseded by the owner-delegated decisions and first deliverables in
[`PHASE-4-AND-6-8-DECISIONS.md`](PHASE-4-AND-6-8-DECISIONS.md). The owner
approved the choices on 2026-12-24; Phase 6 sandbox/lab policy is accepted in
[ADR-0031](adr/ADR-0031-cryptosec-laboratory-sandbox-policy.md), Phase 7
rules/schema/sidecar are implemented, Phase 8's Solana/Anchor classification
increment is implemented, and Phase 4 waits only on a current PolyForge
schema/sample. Nothing below authorizes execution outside ADR-0027.

**Authorization:** The owner authorized actionable design and scope work for
Phase 4 PolyForge and CryptoSec Phases 6–8 on 2026-12-24.

## Ground rules for all four phases

- PCARA core stays generic; domain-specific work stays in optional module
  crates or external adapters (ADR-0013). Core crates must not depend on
  CryptoSec or PolyForge.
- Prefer passive analysis of snapshot/graph data and recorded tool output.
  Repository code runs only through the explicit opt-in Linux gVisor worker
  (ADR-0027); `scan`, `check`, `audit` and passive commands stay offline.
- Published schema changes are additive and optional, and are mirrored between
  `schemas/` and `crates/pcara-export/schemas/`.
- Evidence is recorded with provenance; findings stay candidates unless a
  human marks them validated. AI or laboratory output is never presented as
  proof of exploitability or as a completed audit.
- Hosted multi-user review, external PKI/key distribution and
  monetization/licensing packaging are **not** part of Phase 4 or Phases 6–8
  and remain gated.

## Phase 4 — PolyForge integration

**Status:** Decision approved (recorded-file design); implementation waits only for a current PolyForge schema/sample. See [`PHASE-4-AND-6-8-DECISIONS.md`](PHASE-4-AND-6-8-DECISIONS.md) and [`POLYFORGE-TECHNICAL-SPEC.md`](POLYFORGE-TECHNICAL-SPEC.md).  
**Goal:** Let PolyForge consume PCARA's published contracts and contribute
recorded analysis results without shared internals or code execution.

**In scope for a later authorized design:**

- A contract mapping from PCARA outputs (`snapshot.json`, `graph.json`,
  `findings.json`, `findings.sarif`, `check.json`, CryptoSec audit artifacts)
  to PolyForge inputs and back from recorded PolyForge results.
- A thin adapter or extension manifest using the published extension protocol
  (`pcara-extension`) or recorded-output sidecars, with explicit tool/version
  provenance.
- Fixtures for one representative polyglot repository and round-trip
  acceptance tests that use only published schemas.

**Out of scope:** importing PolyForge code into core; running PolyForge or
repository code inside `scan`, `check` or `audit`; hosted orchestration or UI;
incompatible schema changes; pricing/licensing work.

**Entry criteria / owner decisions:** PolyForge's concrete output format and
repository/API boundary; recorded-file versus process-adapter transport;
licence review; target fixture repository. **First deliverable:** a one-page
interface mapping and fixture plan, not production code.

## Phase 6 — CryptoSec laboratory depth (fuzzing, symbolic execution, fork/exploit evidence)

**Status:** Policy accepted in [ADR-0031](adr/ADR-0031-cryptosec-laboratory-sandbox-policy.md) (gVisor-only sandbox, corpus/budget approved; new profiles need SBOM/license review and conformance).  
**Goal:** Decide whether fuzzing, symbolic execution, private-chain/fork
simulation or exploit reproduction should become opt-in laboratory evidence.

**In scope for a later authorized design:**

- Threat model and sandbox requirements for any dynamic step; reuse the
  ADR-0027 gVisor worker boundary, pinned image digests, resource limits and
  no-network rule rather than adding a second execution path.
- An evidence model that records hypotheses and reproduction artifacts without
  auto-promoting findings.
- Reproducibility (pinned toolchain, inputs and corpus) and licence review of
  any laboratory tool.

**Out of scope:** running dynamic tools from `scan`, `check`, `audit` or
`ai-review`; executing untrusted code outside the worker; fork RPC or hosted
services in CI; claiming exploitability or validated status from tool output.

**Entry criteria / owner decisions:** an accepted lab-policy ADR, extended
escape/limit conformance tests, pinned toolchain/SBOM, an owner-approved test
corpus and cost budget. **First deliverable:** design note and conformance
plan, not implementation.

## Phase 7 — CryptoSec economic and value-flow analysis

**Status:** Implemented (rules, fixture, `cryptosec-economic-inputs` 1.0.0 schema, optional audit/report/bundle sidecar).  
**Goal:** Explore deterministic analysis of value flows, fee/governance
parameters and economic risk patterns with explicit assumptions.

**In scope for a later authorized design:**

- Rule catalog over snapshot/graph plus declared parameters, with assumptions
  and limitations printed in reports.
- A recorded-input sidecar schema (additive/optional) and a labeled benchmark
  corpus for false-positive measurement.
- Fixtures and deterministic tests; no network or market-data dependency.

**Out of scope:** live market/oracle data, MEV or arbitrage simulation,
financial advice, running chain nodes, and auto-validated economic findings.

**Entry criteria / owner decisions:** owner-defined threat questions and
inputs; rule catalog; schema proposal and benchmark labels. **First
deliverable:** rule/input inventory and schema sketch.

## Phase 8 — CryptoSec ecosystem and additional-chain coverage

**Status:** First increment implemented (Solana/Anchor Rust passive classification and fixture); further ecosystems need later fixture/ADR work.  
**Goal:** Explore extending the optional CryptoSec module beyond EVM and Rust
without enlarging core or destabilizing existing contracts.

**In scope for a later authorized design:**

- A capability matrix per candidate ecosystem and the module/plugin boundary
  that keeps it out of PCARA core.
- Static project classification, recorded analyzer import and additive schema
  fields where an ecosystem needs them.
- Fixtures and parity/acceptance criteria for one chosen ecosystem.

**Out of scope:** adding chains by speculation without an owner priority;
executing chain toolchains outside the worker; incompatible changes to
EVM/Rust audit contracts; hosted product work.

**Entry criteria / owner decisions:** the owner selects the ecosystem(s), a
sample repository/corpus, licence review and an ADR. **First deliverable:**
capability matrix and one fixture plan.

## Excluded from these notes

Phase 9 hosted multi-user review, external key distribution/PKI and
monetization/licensing packaging remain gated product decisions (ADR-0010,
ADR-0015) and are intentionally not designed here.
