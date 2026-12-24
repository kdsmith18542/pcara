# Phase 4 and CryptoSec Phases 6–8 — decisions and first deliverables

**Date:** 2026-12-24  
**Decision owner:** engineering agent, delegated by the product owner on
2026-12-24 ("make all the choices for me that optimal for this project").  
**Status:** Choices made; first design deliverables written. Phase 7 is
implemented and verified (2026-12-24): three Solidity economic/value-flow
rules, synthetic fixture and `cryptosec-economic-inputs` 1.0.0 schema, plus
optional attachment of the sidecar to CryptoSec audits/reports, bundles and
verification. Phase 4, Phase 6 and Phase 8 remain gated on the prerequisites
below. Nothing here authorizes running repository or chain code outside the
ADR-0027 worker.

## Decision summary

| Phase | Choice | Status | Next prerequisite before code |
|---|---|---|---|
| 4 — PolyForge integration | Recorded-file contract using published PCARA schemas; no code import and no process adapter. Target fixture: `fixtures/polyglot-basic`. The owner supplied the original PolyForge Technical Specification v0.2 (may be stale): CLI `polyforge`, config `Forge.toml`, Rust/Node/Python/Go adapters, stable JSON (`polyforge.graph.v1`, `polyforge.context.v1`) and diagnostics, but no PCARA import/export contract yet. Owner correction: the live domain is `polyglot.guru` (already up), not the spec's `polyrepo.solutions`. | Deferred: no PolyForge source, current output sample or pinned schema exists in this repository or in the owner's GitHub repositories, and no local checkout was found in the user directories searched. | A current PolyForge schema/sample (`polyforge graph --json`, `polyforge diagnostics --json` or `Forge.toml` boundary) and confirmation that the stale-risk v0.2 spec is still authoritative. |
| 6 — CryptoSec laboratory depth | Conservative: no symbolic execution, fork RPC or exploit reproduction. Any future dynamic work reuses the ADR-0027 gVisor worker only. Existing Foundry/Cargo test evidence stays the supported path. | Deferred; design note and conformance plan below. | Accepted lab-policy ADR, extended escape/limit conformance tests, pinned toolchain/SBOM, approved corpus and cost budget. |
| 7 — Economic and value-flow analysis | **Priority phase.** Deterministic Solidity rules over the existing snapshot/source path, additive `cryptosec-economic-inputs` 1.0.0 recorded sidecar schema, synthetic labeled fixture. | **Implemented (2026-12-24):** `SOL-ECON-001`, `SOL-ECON-002`, `SOL-ECON-003`, `fixtures/cryptosec-economic-basic/` with labels, published schema 1.0.0, unit/integration tests, and optional `cryptosec audit --economic-inputs` attachment with report rendering, bundle inclusion and verification. | Next increments only if requested: more economic rules or sidecar tooling; no hosted/network dependency. |
| 8 — Ecosystem and additional-chain coverage | **Solana/Anchor (Rust) is the first candidate** if the phase is authorized, because it reuses the existing Rust parser/audit path with no new grammar. EVM L2s need no separate ecosystem. Move/Sui/Aptos, Vyper and Cairo are deferred (new parser/tooling). | Deferred; capability matrix and fixture plan below. | Owner scheduling plus ADR for additive Solana/Anchor classification and fixture. |

### Why Phase 7 is first

- It is local, deterministic, offline and needs no new execution boundary or
  third-party toolchain.
- It uses the existing `pcara-rules` Solidity Tree-sitter path, findings
  contract, SARIF export, audit import and reports.
- It does not depend on a missing external artifact (unlike PolyForge) and does
  not expand the execution risk or parser surface (unlike Phases 6 and 8).
- Its results are immediately useful to CryptoSec reports and can be measured
  with a small false-positive benchmark.

## Phase 4 — PolyForge interface mapping and fixture plan

**Boundary:** PolyForge and PCARA stay separate repositories. PolyForge owns
the build/package/task graph, task orchestration, caching, affected builds/tests
and CI acceleration; PCARA owns source analysis, bridge graphs, blast-radius
impact and CryptoSec findings/audits. PCARA never imports PolyForge code, never
runs PolyForge inside `scan`/`check`/`audit`, and never executes repository
code for the integration. No shared internals.

### What the supplied PolyForge v0.2 specification implies

The owner supplied the original PolyForge Technical Specification (v0.2,
"Updated Gap-Checked Specification") and noted it may be stale. It describes
`polyforge` (Rust CLI), `Forge.toml`/`PolyForge.toml`, workspace detection for
Rust/Node/Python/Go, `polyforge graph --json` (`schema_version:
"polyforge.graph.v1"`), `polyforge context --json`, diagnostics with
`code`/`severity`/`message`/`primary`/`related`/`suggestions`, and
`polyforge explain ... --json`. It does not define a PCARA import/export
contract, package-versioned schemas beyond v1 examples, or a recorded analysis
results file. Until a current PolyForge repository/schema is available, these
details are design input only and must not be hard-coded as a dependency.
The owner also confirmed on 2026-12-24 that the live domain is
`polyglot.guru` (already up), so the v0.2 spec's `polyrepo.solutions` domain
(and its PolyRepo Solutions branding) is stale; keep brand/domain details out
of any adapter contract until updated by PolyForge.

### PCARA outputs consumed read-only by PolyForge

- `snapshot.json` (`project-snapshot` 0.2.0) and `graph.json` (`graph`), useful
  for cross-language impact and bridge context that PolyForge's package graph
  does not carry;
- `findings.json` and `findings.sarif`, useful for CI/policy reporting;
- `check.json` (`check-report` 1.0.0);
- CryptoSec audit artifacts (`audit.json`, `findings.json`, `findings.sarif`,
  optional sidecars and `cbom.json`) where present.

PolyForge inputs PCARA can consume in the other direction are recorded
workspace/package/task graph output (`polyforge graph --json` with
`polyforge.graph.v1`) and recorded diagnostics/affected results; `Forge.toml`
`[workspace]` members/excludes and manual dependencies could later align
PCARA scan scopes. Schemas and versions are the public contract; neither side
may rely on the other's internal Rust types or unversioned paths.

### Proposed recorded-file return path (not yet implemented)

Recorded transport is preferred over a process adapter because it keeps both
projects passive, reproducible and license-separated. The proposed PolyForge
result sidecar/profile reuses PolyForge's diagnostic shape where possible:

```json
{
  "schema_version": "1.0.0",
  "producer": { "name": "polyforge", "version": "<tool version>" },
  "snapshot_id": "<PCARA snapshot id>",
  "diagnostics": [
    {
      "code": "PF-GRAPH-001",
      "severity": "error",
      "message": "cycle detected in task graph",
      "primary": { "package": "//api", "task": "build" },
      "related": [],
      "suggestions": []
    }
  ],
  "affected": [
    { "package_id": "//api", "paths": ["services/api/src/lib.rs"] }
  ],
  "limitations": []
}
```

Rules: results are recorded evidence or candidates, never auto-validated
findings; missing/unknown fields are rejected or preserved as declared; no
timestamps or machine paths in the canonical payload; the file is not fetched
over the network. Exact field names must be rechecked against the current
PolyForge schema before publishing a PCARA sidecar schema.

### Fixture plan

- Use `fixtures/polyglot-basic` (Python + TypeScript + shared JSON config) as
  the representative repository exported through `pcara check`.
- Once a current PolyForge schema/sample is available, add one synthetic
  `polyforge.graph.v1` sample for a subset of that fixture and one
  `polyforge-diagnostics.json` return sample (no third-party code), then add a
  round-trip acceptance test validating each side against its own published
  schemas only.
- License review is required only if PolyForge code or fixtures are ever
  imported; the recorded-file design intentionally avoids that.

## Phase 6 — laboratory depth design note and conformance plan

**Choice:** keep Phase 6 deferred and conservative. No symbolic execution, no
fork/RPC simulation, no exploit reproduction, and no second execution path.
The existing ADR-0027 gVisor worker remains the only place any repository or
toolchain code can run; its current allow-listed test evidence path is enough
for now.

If a future owner decision authorizes fuzz/property testing, the candidate order
is:

1. pinned Foundry/Forge or `cargo test` test evidence through the existing
   worker boundary (lowest new surface);
2. a pinned fuzzing image only after an accepted lab-policy ADR;
3. symbolic execution and fork/exploit reproduction are rejected for now on
   cost, reproducibility and CI-network risk.

**Design requirements:** no network or DNS; read-only repository/images; tmpfs
scratch; cgroup CPU/memory/PID limits; wall-clock kill; output caps; rootless
cgroup v2 path; reproducible canonical image digest; anything not enforced makes
the run fail closed.

**Conformance plan before any lab implementation:** extend escape/limit tests
for symlinks, `..` output paths, host file reads, fork/memory bombs, timeout and
scratch limits; prove network/DNS denial; verify image digest reproducibility
and SBOM/license review; require an immutable corpus and cost budget; record
hypotheses and reproduction artifacts without promoting findings.

## Phase 7 — rule/input inventory and sidecar schema sketch

### Threat questions and inputs

- **T1:** Can an externally callable function set a numeric economic parameter
  (fee, rate, ratio, bps, percent, threshold, quorum) without any bound check?
- **T2:** Does fee/reward/share arithmetic divide before multiplying, so
  truncation can zero out or underpay an amount?
- **T3:** Is `msg.value` used inside a loop, so per-iteration value accounting
  can credit or forward the same value more than once?

Inputs are Solidity source files listed by the existing snapshot
(`FileRecord`s), parsed with the existing Tree-sitter Solidity grammar. Tests,
mocks and scripts are skipped through the existing `is_test_path` convention.
No market, oracle, RPC or chain data is read.

### Rule inventory (implemented in `pcara-rules` on 2026-12-24)

| Rule | Pattern | Default severity / confidence | Known limits |
|---|---|---|---|
| `SOL-ECON-001` | Public/external function assigns a numeric state variable matching fee/rate/ratio/bps/percent/threshold/quorum with no comparison or `require`/`if ... revert` bound in the function body. | Medium / candidate | Syntax-local; modifiers are inspected only syntactically; callers and governance timelocks are out of sight; state-variable declarations are matched by name. |
| `SOL-ECON-002` | Fee/reward/share/amount expression multiplies a division expression (`a / b * c` shape) where names indicate value arithmetic. | Low / candidate | Syntax-local; cross-function aliases and safe fixed-point helpers are not tracked; rounding reference may be intended. |
| `SOL-ECON-003` | `msg.value` referenced inside a loop body in a function that also transfers or credits value. | Medium / candidate | Syntax-local; benign aggregate checks are possible; no call-graph or storage accounting. |

Reports must print the rule assumptions and limitations; every finding stays a
candidate, never a validated economic conclusion or financial advice.

### Sidecar schema — `cryptosec-economic-inputs` 1.0.0 (published)

```json
{
  "schema_version": "1.0.0",
  "snapshot_id": "<optional; when present must match the audit>",
  "assumptions": [
    {
      "id": "fee-bound",
      "scope": {
        "path": "contracts/Vault.sol",
        "contract": "Vault",
        "function": "setFee"
      },
      "parameter": "feeBps",
      "unit": "bps",
      "bounds": { "min": 0, "max": 1000 },
      "source": "declared|assumed|default",
      "note": "Treasury fee must stay at or below 10%."
    }
  ],
  "limitations": ["Assumptions are supplied by the operator and are not verified against deployment state."]
}
```

The schema is additive/optional, mirrored in `schemas/` and
`crates/pcara-export/schemas/`, registered in `registry.json`, and has a
compatibility fixture (`fixtures/contracts-v1/cryptosec-economic-inputs.valid.json`).
`pcara cryptosec audit --economic-inputs FILE` attaches a validated sidecar as
`economic-inputs.json`; reports render assumptions and limitations, and bundles
include/verify it. No source or chain data is fetched by the schema.

### Labeled benchmark and fixture

- `fixtures/cryptosec-economic-basic/` contains one positive case per rule in
  `contracts/Treasury.sol` and near misses in `contracts/SafeTreasury.sol`;
  `test/Treasury.t.sol` repeats positive patterns on a skipped test path.
- `labels.json` records expected rule, path, line and snippet;
  `crates/pcara-rules/tests/check.rs` asserts the normalized findings match
  those labels exactly, existing fixtures gain no unexpected findings (only the
  rust-crypto check golden changed for the new rule inventory and not-checked
  text), and findings/check-report validate against their schemas.
- Unit tests live in `crates/pcara-rules/src/solidity.rs`; fixture and schema
  tests are in `crates/pcara-rules/tests/check.rs` and `pcara-export`.

### Implementation status

1. Done: rules, unit tests, registration in `pcara-rules` and deterministic
   output.
2. Done: synthetic fixture, labels and check integration test.
3. Done: published `cryptosec-economic-inputs` 1.0.0 schema, mirrored copies,
   registry entry, compatibility fixture and negative-shape schema test.
4. Done: attach the sidecar via `cryptosec audit --economic-inputs`, render
   assumptions/limitations in Markdown/HTML reports, copy on triage, include in
   bundles and verify on load/bundle verification; no hosted/network dependency.
5. Verified: `cargo fmt`, clippy, workspace tests, fuzz check and coverage
   gates.

## Phase 8 — capability matrix and fixture plan

| Candidate ecosystem | Existing parser / reuse | New dependency or schema cost | Choice |
|---|---|---|---|
| EVM L2s | Already `ecosystem: evm` / Solidity | None | Covered already |
| Solana / Anchor (Rust) | Existing Rust adapter; add static framework/classification and Anchor-aware fixtures | Additive framework labels; no new grammar | **First candidate if authorized** |
| CosmWasm / Substrate ink! (Rust) | Existing Rust adapter; framework detection | Additive framework labels | Second candidate |
| Move / Sui / Aptos | None pinned (ADR-0011 notes no crates.io grammar) | New parser, capability tiers, audit schema fields | Deferred |
| Vyper / Cairo | None pinned | New parser/toolchain | Deferred |

**Fixture plan (if Solana/Anchor is scheduled):** add a synthetic
`fixtures/cryptosec-solana-basic/` repository with a Cargo manifest and an
Anchor-style Rust program (no third-party code), a static classification test
that keeps `ecosystem: rust` and records an additive `anchor`/`solana`
framework label, audit/check/report round trip and no repository execution.
Changing EVM/Rust audit contracts incompatibly is out of scope.

## Deferred decisions

- Phase 4 adapter code waits for a PolyForge output sample/format.
- Phase 6 waits for a lab-policy ADR and approved corpus/budget; fork RPC and
  exploit reproduction remain rejected for now.
- Phase 8 implementation waits for scheduling of the Solana/Anchor fixture and
  its ADR; no speculative chain work.
- Hosted multi-user review, external PKI/key distribution and
  monetization/licensing packaging remain excluded and gated.
