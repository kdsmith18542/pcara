# Phase 4 and CryptoSec Phases 6–8 — decisions and first deliverables

**Date:** 2026-12-24  
**Decision owner:** engineering agent, delegated by the product owner on
2026-12-24 ("make all the choices for me that optimal for this project";
reaffirmed for sandbox: "approve the decisions for me in a way that's best for
the project including sandbox").  
**Status:** Decisions approved by delegated owner authority. Phase 7 is
implemented and verified (2026-12-24): three Solidity economic/value-flow
rules, synthetic fixture and `cryptosec-economic-inputs` 1.0.0 schema, plus
optional attachment of the sidecar to CryptoSec audits/reports, bundles and
verification. Phase 6 laboratory policy and sandbox rules are accepted in
[ADR-0031](adr/ADR-0031-cryptosec-laboratory-sandbox-policy.md). No owner
decision remains open for Phase 4/6/7/8; Phase 4 only waits for a current
PolyForge schema/sample as an external artifact, and Phase 8 implementation
is a scheduled increment. Nothing here authorizes running repository or chain
code outside the ADR-0027 worker.

## Decision summary

| Phase | Choice | Status | Next prerequisite before code |
|---|---|---|---|
| 4 — PolyForge integration | **Implemented PCARA-side module (2026-12-24):** optional `pcara-polyforge` crate / `pcara polyforge` provides passive workspace detection, package/task graph, planning, affected analysis, context/explain, `Forge.lock`, CI helper and deterministic cache keys, plus `worker-profile` generation and opt-in `run` task execution through the existing ADR-0027/ADR-0031 gVisor worker (no host fallback). External recorded-file contract still uses published PCARA schemas; no code import and no process adapter. The owner supplied the original PolyForge Technical Specification v0.2 (may be stale; saved at `docs/POLYFORGE-TECHNICAL-SPEC.md`): CLI `polyforge`, config `Forge.toml`, Rust/Node/Python/Go adapters, stable JSON (`polyforge.graph.v1`, `polyforge.context.v1`) and diagnostics, but no PCARA import/export contract yet. Owner correction: the live domain is `polyglot.guru` (already up), not the spec's `polyrepo.solutions`. | PCARA PolyForge module implemented (`docs/POLYFORGE.md`, fixtures, tests); task execution is worker-only and fail-closed; local cache populate/restore/explain/stats/clean, opt-in bearer-token HTTP remote cache prototype with S3-compatible client backend, built-in analyzer presets/normalization, license reports, CycloneDX 1.7 SBOM, policy checks, diagnostics/summary and manifest-only plugins are implemented; external PolyForge interoperability waits for a current PolyForge schema/sample (none exists in this repository or in the owner's GitHub repositories, and no local checkout was found). WASM/dynamic plugin execution, hosted cache services and hosted SaaS features remain future increments. | Current PolyForge schema/sample for external interop; no owner approval pending. |
| 6 — CryptoSec laboratory depth | **Approved (2026-12-24, ADR-0031 Accepted):** gVisor-only sandbox, pinned images with SBOM/license review, approved corpus and resource budget; allow-listed test and pinned fuzzing profiles are approved; symbolic execution is not added initially; fork RPC and exploit reproduction are rejected for the local sandbox. | Policy accepted; existing ADR-0027 worker implements the sandbox. A specific new fuzzing profile still needs its pinned image digest, SBOM, license review and conformance run. | No owner approval pending; technical prerequisites per profile only. |
| 7 — Economic and value-flow analysis | **Priority phase.** Deterministic Solidity rules over the existing snapshot/source path, additive `cryptosec-economic-inputs` 1.0.0 recorded sidecar schema, synthetic labeled fixture. | **Implemented (2026-12-24):** `SOL-ECON-001`, `SOL-ECON-002`, `SOL-ECON-003`, `fixtures/cryptosec-economic-basic/` with labels, published schema 1.0.0, unit/integration tests, and optional `cryptosec audit --economic-inputs` attachment with report rendering, bundle inclusion and verification. | Next increments only if requested: more economic rules or sidecar tooling; no hosted/network dependency. |
| 8 — Ecosystem and additional-chain coverage | **Approved (2026-12-24): Solana/Anchor (Rust) is the first ecosystem increment** because it reuses the existing Rust parser/audit path with no new grammar. EVM L2s need no separate ecosystem. Move/Sui/Aptos, Vyper and Cairo are deferred (new parser/tooling). | **Implemented first increment (2026-12-24):** passive Rust framework detection adds `anchor` and `solana` labels for `Anchor.toml` / Anchor or Solana dependencies; synthetic `fixtures/cryptosec-solana-basic/` and classification test added; Rust audit schema remains `1.1.0`. | Further ecosystems need a new ADR/fixture when scheduled; no owner approval pending for this increment. |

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
"Updated Gap-Checked Specification") and noted it may be stale; it is saved in
this repository at [`POLYFORGE-TECHNICAL-SPEC.md`](POLYFORGE-TECHNICAL-SPEC.md)
with the known identity corrections below and a revision note. It describes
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
(and its PolyRepo Solutions branding) is stale; the saved copy updates those
identity fields to Polyglot.Guru / `polyglot.guru` and flags the technical
content as unverified against current PolyForge. Keep brand/domain details out
of any adapter contract until verified by PolyForge.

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

## Phase 6 — laboratory depth design note and sandbox policy

**Approved:** Phase 6 laboratory policy is accepted in
[ADR-0031](adr/ADR-0031-cryptosec-laboratory-sandbox-policy.md) (2026-12-24,
delegated owner approval). The existing ADR-0027 gVisor worker is the only
sandbox execution path; there is no host, Docker or second-backend fallback.

- **Approved scope:** existing pinned Forge/Cargo test evidence; opt-in pinned
  fuzzing/invariant profiles after image digest, SBOM, license review and
  conformance; passive import of recorded external lab output. Symbolic
  execution is not added to initial profiles; fork/RPC simulation and exploit
  reproduction are rejected for the local sandbox. CI has no fork RPC or
  network dependency and continues to use only the `worker-sandbox` job.
- **Approved corpus:** repository fixtures plus the already-pinned ADR-0027
  benchmark projects when present locally at their pinned revisions; new
  fuzzing corpora need checksums and license review; no network fetch in a
  worker run.
- **Approved budget ceiling per profile:** 4 CPUs, 4,096 MB memory, 512 PIDs,
  4,096 MB scratch, 4 MiB stdout/stderr each, 900 seconds wall-clock per
  command; 60-second default fuzzing smoke run; no new hosted/paid spend.
- **Sandbox controls:** no network/DNS; read-only rootfs/repository/deps;
  bounded tmpfs scratch; uid/gid 65534, no capabilities and
  `no_new_privileges`; cgroup CPU/memory/PID limits; hard wall-clock kill;
  bounded output and symlink/`..`-safe collection; cleanup on every exit;
  rootless only with cgroup v2 delegation; fail closed when any control is
  unavailable. Evidence is `worker-result.json` only and never promotes a
  finding.
- **Profile acceptance:** each new fuzzing profile/image must pass the existing
  ADR-0027 negative escape/limit conformance suite plus digest
  reproducibility and SBOM/license checks.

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
| Solana / Anchor (Rust) | Existing Rust adapter; passive `Anchor.toml` / `anchor-*` / `solana-*` detection and fixture | Additive framework labels; no new grammar | **Chosen and implemented first increment** |
| CosmWasm / Substrate ink! (Rust) | Existing Rust adapter; framework detection | Additive framework labels | **Implemented second increment** |
| Move / Sui / Aptos | None pinned (ADR-0011 notes no crates.io grammar) | New parser, capability tiers, audit schema fields | Deferred |
| Vyper / Cairo | None pinned | New parser/toolchain | Deferred |

**Implemented Solana/Anchor increment (2026-12-24):** `crates/pcara-cryptosec/src/project.rs`
now detects `Anchor.toml` and `anchor-*`/`solana-*` dependencies passively and
records additive `anchor` and/or `solana` framework labels while keeping
`ecosystem: rust`, schema `1.1.0`, and no execution. `fixtures/cryptosec-solana-basic/`
contains the synthetic Anchor-style program and
`crates/pcara-cryptosec/tests/phase8_solana.rs` asserts classification, schema
validity, report rendering and no findings.

**Implemented CosmWasm / ink! increment (2026-12-24):** the same Rust
classifier now adds `cosmwasm` when `cosmwasm-std`/`cosmwasm-*`/`cw-*`/`cw_*`/`cw2`
dependencies are present and `ink` when `ink`/`ink-*`/`ink_*` dependencies are
present, keeping `ecosystem: rust`, schema `1.1.0`, `cargo` framework and no
execution. `fixtures/cryptosec-cosmwasm-basic/` and `fixtures/cryptosec-ink-basic/`
are synthetic workspaces; `crates/pcara-cryptosec/tests/phase8_cosmwasm_ink.rs`
asserts classification, schema validity, `StaticAnalysisNotRun` status,
configuration files and report rendering. Changing EVM/Rust audit contracts
incompatibly remains out of scope; no new parser/toolchain, chain RPC or
repository execution is added. Move/Sui/Aptos and Vyper/Cairo remain deferred
because they require a new parser/schema.

## Decision status and remaining prerequisites

- **No owner decision remains open** for Phase 4, Phase 6, Phase 7 or Phase 8.
  The choices above are approved under the owner's delegation, including the
  Phase 6 sandbox/lab policy in
  [ADR-0031](adr/ADR-0031-cryptosec-laboratory-sandbox-policy.md).
- Phase 4's PCARA-side PolyForge module (`crates/pcara-polyforge`,
  `pcara polyforge`) is implemented through passive analysis, cache keys,
  local cache populate/restore/explain/stats/clean, an opt-in bearer-token HTTP
  remote cache prototype (`[cache.remote]` + `cache-server` + S3-compatible
  SigV4 client backend), built-in analyzer task presets and recorded-output
  normalization, license reports, CycloneDX 1.7 SBOM, policy checks, versioned
  diagnostics/summary, manifest-only plugins, worker-profile generation and
  worker-backed task execution; external PolyForge record-file interoperability,
  WASM/dynamic plugin execution, hosted cache services and hosted SaaS features
  remain later increments.
- Phase 6 is policy-approved and implemented by the existing ADR-0027 gVisor
  worker; a specific new fuzzing profile requires its pinned image digest,
  SBOM, license review and gVisor conformance run before use. Fork/RPC
  simulation and exploit reproduction remain rejected for the local sandbox.
- Phase 8's Rust increments are implemented: Solana/Anchor, CosmWasm and ink!
  detection and fixtures keep `ecosystem: rust` with additive framework labels;
  Move/Sui/Aptos and Vyper/Cairo remain deferred because they need a new
  parser/schema, and no speculative chain work is added.
- Hosted multi-user review (Phase 9), external PKI/key distribution,
  monetization/licensing packaging, AI-review pricing and the release key
  remain product/owner-excluded from this delegation.
