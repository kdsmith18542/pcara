# Phase 4 and CryptoSec Phases 6–8 — decisions and first deliverables

**Date:** 2026-12-24  
**Decision owner:** engineering agent, delegated by the product owner on
2026-12-24 ("make all the choices for me that optimal for this project").  
**Status:** Choices made; first design deliverables written. Implementation
remains gated on each phase's design acceptance, schema review and (where
applicable) an owner-approved corpus and budget. Nothing here authorizes running
repository or chain code outside the ADR-0027 worker.

## Decision summary

| Phase | Choice | Status | Next prerequisite before code |
|---|---|---|---|
| 4 — PolyForge integration | Recorded-file contract using published PCARA schemas; no code import and no process adapter. Target fixture: `fixtures/polyglot-basic`. | Deferred: no PolyForge source, output sample or format file exists in this repository or in the owner's GitHub repositories, and no local checkout was found in the user directories searched. | A concrete PolyForge output sample or interface mapping from the PolyForge side. |
| 6 — CryptoSec laboratory depth | Conservative: no symbolic execution, fork RPC or exploit reproduction. Any future dynamic work reuses the ADR-0027 gVisor worker only. Existing Foundry/Cargo test evidence stays the supported path. | Deferred; design note and conformance plan below. | Accepted lab-policy ADR, extended escape/limit conformance tests, pinned toolchain/SBOM, approved corpus and cost budget. |
| 7 — Economic and value-flow analysis | **Priority phase.** Deterministic Solidity rules over the existing snapshot/source path, optional additive `cryptosec-economic-inputs` recorded sidecar, synthetic labeled fixture. | First deliverable done below; ready for implementation once the rule catalog/schema sketch is accepted. | Accept the three-rule inventory and draft sidecar fields; then implement rules, fixture, tests and schema. |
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

**Boundary:** PolyForge and PCARA stay separate repositories. PCARA never
imports PolyForge code, never runs PolyForge inside `scan`/`check`/`audit`, and
never executes repository code for the integration. No shared internals.

### PCARA outputs consumed read-only by PolyForge

- `snapshot.json` (`project-snapshot` 0.2.0) and `graph.json` (`graph`);
- `findings.json` and `findings.sarif`;
- `check.json` (`check-report` 1.0.0);
- CryptoSec audit artifacts (`audit.json`, `findings.json`, `findings.sarif`,
  optional sidecars and `cbom.json`) where present.

Schemas and versions are the public contract; PolyForge must not rely on
internal Rust types or unversioned paths.

### Proposed recorded-file return path (not yet implemented)

Recorded transport is preferred over a process adapter because it keeps both
projects passive, reproducible and license-separated. A PolyForge result file
would be validated as an additive optional sidecar (or extension-protocol
record) with:

```json
{
  "schema_version": "1.0.0",
  "producer": { "name": "polyforge", "version": "<tool version>" },
  "snapshot_id": "<PCARA snapshot id>",
  "results": [
    {
      "id": "<record id>",
      "kind": "<analysis kind>",
      "path": "relative/path",
      "range": { "start_line": 1, "start_col": 0, "end_line": 1, "end_col": 1 },
      "symbol_id": "<optional PCARA symbol id>",
      "severity": "info|low|medium|high|critical",
      "confidence": "candidate|likely|confirmed",
      "message": "<text>",
      "evidence": [],
      "properties": {}
    }
  ]
}
```

Rules: results are recorded evidence or candidates, never auto-validated
findings; missing/unknown fields are rejected or preserved as declared; no
timestamps or machine paths in the canonical payload; the file is not fetched
over the network.

### Fixture plan

- Use `fixtures/polyglot-basic` (Python + TypeScript + shared JSON config) as
  the representative repository exported through `pcara check`.
- Add one example `polyforge-results.json` derived from that snapshot (no
  third-party code) and a round-trip acceptance test that validates both sides
  against published schemas only.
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

### Rule inventory (candidate rules; not yet implemented)

| Rule | Pattern | Default severity / confidence | Known limits |
|---|---|---|---|
| `SOL-ECON-001` | Public/external function assigns a numeric state variable matching fee/rate/ratio/bps/percent/threshold/quorum with no comparison or `require`/`if ... revert` bound in the function body. | Medium / candidate | Syntax-local; modifiers are inspected only syntactically; callers and governance timelocks are out of sight; state-variable declarations are matched by name. |
| `SOL-ECON-002` | Fee/reward/share/amount expression multiplies a division expression (`a / b * c` shape) where names indicate value arithmetic. | Low / candidate | Syntax-local; cross-function aliases and safe fixed-point helpers are not tracked; rounding reference may be intended. |
| `SOL-ECON-003` | `msg.value` referenced inside a loop body in a function that also transfers or credits value. | Medium / candidate | Syntax-local; benign aggregate checks are possible; no call-graph or storage accounting. |

Reports must print the rule assumptions and limitations; every finding stays a
candidate, never a validated economic conclusion or financial advice.

### Sidecar schema sketch — `cryptosec-economic-inputs` 1.0.0 (draft only)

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

The eventual schema must be additive/optional, canonicalized, mirrored in
`schemas/` and `crates/pcara-export/schemas/`, and list operator-supplied
assumptions in reports. No source or chain data is fetched by the schema.

### Labeled benchmark and fixture plan

- Add synthetic `fixtures/cryptosec-economic-basic/` with one positive and one
  near-miss case per rule, plus test/mock/script files that must stay silent.
- Include expected labels (rule, path, range, snippet) and measure false
  positives against `fixtures/solidity-basic` and existing EVM fixtures; keep
  new hits explainable and update goldens only for intentional additions.
- Unit tests live in `crates/pcara-rules/src/solidity.rs`; end-to-end check
  coverage in `crates/pcara-rules/tests/check.rs` and CLI goldens as needed.

### Implementation sequence after acceptance

1. Add the rules and unit/near-miss tests in `pcara-rules`, register
   `RuleInfo`, and keep deterministic output.
2. Add the synthetic fixture and benchmark labels; verify existing fixtures
   for unexpected hits.
3. Publish the additive `cryptosec-economic-inputs` 1.0.0 schema if declared
   inputs are approved, mirror it in both schema locations, and add a
   compatibility fixture/registry entry.
4. Optionally attach the sidecar to CryptoSec audits and reports with
   assumptions/limitations; no hosted/network dependency.
5. Verify `cargo fmt`, clippy, workspace tests, fuzz check and coverage gates.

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
