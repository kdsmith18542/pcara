# CryptoSec EVM static-audit module (first vertical slice)

**Date:** 2026-12-15  
**Status:** First vertical slice implemented and verified; optional first-party module around PCARA core  
**Crate:** `crates/pcara-cryptosec`  
**CLI:** `pcara cryptosec audit <path> [--sarif FILE] [--slither-json FILE] [--slither-version VERSION] [--output DIR] [--force] [--allow-partial] [--json]`  
**Contracts:** reuses `finding.schema.json` `1.0.0`; adds published `cryptosec-audit.schema.json` `1.0.0`  
**Fixture:** `fixtures/cryptosec-evm-basic/`

## 1. Modular boundary

CryptoSec is an optional module around the free local PCARA core, not a fork of it:

- No core crate (`pcara-core`, `pcara-semantic`, `pcara-project`, `pcara-parser-ts`,
  `pcara-export`, `pcara-graph`, `pcara-bridges`, `pcara-analyzers`,
  `pcara-extension`, `pcara-ai`, `pcara-store`) depends on `pcara-cryptosec`.
- `pcara-cryptosec` consumes PCARA snapshot/semantic types, `pcara-analyzers`
  SARIF/finding support, and published schemas. It can later be split into a
  separate binary/package or repository without changing PCARA contracts.
- The CLI exposes the optional module as `pcara cryptosec audit ...`; no EVM,
  Solidity-detector, Slither, or audit-report logic was added to the engine
  crates.
- See [ADR-0013](adr/ADR-0013-cryptosec-module.md).

## 2. What the module does

`build_audit(root, snapshot, snapshot_partial, inputs)`:

1. **Classifies an EVM project statically** from the PCARA snapshot and
   repository-relative files:
   - Detects Foundry (`foundry.toml`, `foundry.lock`, `remappings.txt`) and
     Hardhat (`hardhat.config.{js,ts,cjs,mjs}`) configuration files.
   - Extracts `foundry.toml` `profile.default.solc_version`/`solc` and
     `evm_version` with the `toml` parser.
   - Extracts Hardhat compiler/EVM versions with a static text scan of the
     config; it **does not execute** `hardhat.config.*` or any JavaScript.
   - Extracts Solidity `pragma solidity ...;` versions from repository source
     and test files.
   - Records source files (`.sol`) and test files (`.t.sol` or under `test/` /
     `tests/`) with content SHA-256 and PCARA parse status.
   - Records repository identity from the PCARA snapshot (VCS, redacted origin,
     commit/tree hashes, dirty state) when available.
2. **Imports recorded static-analyzer output**:
   - SARIF 2.1.0 through the existing `pcara-analyzers` importer, preserving
     tool, version, rule, severity/confidence and valid source status.
   - Slither `--json` detector output. Paths are mapped to safe
     repository-relative POSIX paths; absolute paths outside the repository
     and path traversal are rejected/skipped with diagnostics. Slither JSON
     does not carry its version, so use `--slither-version` (or a top-level
     `version` field) to record the pinned tool version; otherwise `unknown` is
     recorded and listed in `unknowns`.
3. **Normalizes findings** to `finding.schema.json` `1.0.0`:
   - Producer is `cryptosec@0.1.0` with PCARA engine version and
     `extensions.cryptosec` containing module/audit/input provenance.
   - Source tool status is preserved; Slither findings start as `candidate`
     and are never auto-promoted.
   - Locations are linked to PCARA graph nodes: file node IDs and the smallest
     containing Solidity symbol ID are added to `graph_entities`, `symbol_id`
     and `graph_node_id` where available.
   - Findings are sorted deterministically and validated against the published
     schema.
4. **Builds a versioned audit manifest** validated against
   `cryptosec-audit.schema.json` `1.0.0`: project, scope, threat-model
   placeholder, tool/parser provenance, coverage counters, status, findings
   summary, artifact digests, limitations, unknowns and diagnostics.
5. **Writes deterministic artifacts**:
   - `audit.json` — validated audit manifest;
   - `findings.json` — normalized finding array;
   - `findings.sarif` — SARIF 2.1.0 export from the normalized findings;
   - `report.md` — human-readable Markdown report with explicit static-only
     warnings, scope/coverage, tools, findings, limitations, diagnostics and
     artifact checksums.

The CLI computes a PCARA snapshot with the output directory excluded from
discovery, refuses `--output` equal to the scan root, and supports `--force`.
A partial PCARA snapshot still writes honest partial artifacts and exits `4`
unless `--allow-partial` is supplied.

## 3. Usage

The module imports analyzer results; it does not run Slither itself. Run your
pinned analyzer externally, then import its output:

```sh
slither . --json slither.json
cargo run --locked -p pcara-cli -- cryptosec audit . \
  --slither-json slither.json --slither-version 0.11.5 \
  --output cryptosec-out --force
```

SARIF alternative:

```sh
slither . --sarif slither.sarif
cargo run --locked -p pcara-cli -- cryptosec audit . \
  --sarif slither.sarif --output cryptosec-out --force
```

Classification/scope only (no analyzer results) is explicit and is **not** a
static audit:

```sh
cargo run --locked -p pcara-cli -- cryptosec audit . --output cryptosec-out --force --json
```

## 4. Honest status and non-claims

`audit.json.status` is one of:

| Status | Meaning |
|---|---|
| `static-analysis-not-run` | No analyzer results were supplied. Scope/project classification only; the report says so explicitly. |
| `static-analysis-imported` | Analyzer results were imported, normalized and validated; findings remain candidates/triaged per source status. |
| `static-analysis-partial` | Results were imported, but the snapshot, Solidity parse status, or import reported partial/error conditions (listed in diagnostics). |

The manifest always includes the limitation that this is **not a completed
professional audit or proof of absence of vulnerabilities**. A zero-finding
run is explicitly described as not establishing safety. The threat model is
marked `not-collected` until a project-specific threat model is supplied; no
assets/actors/boundaries are fabricated.

This slice does **not**:

- execute repository build scripts, Foundry tests, Hardhat configs, tests,
  fuzzing, symbolic execution, fork/private-chain simulation or exploit
  reproduction;
- measure real test or line coverage (coverage fields describe PCARA
  snapshot/Solidity parse coverage only);
- auto-promote a finding to `validated` or claim exploitability;
- bundle or link Slither (AGPL-3.0) or any other static analyzer; it only reads
  recorded SARIF/Slither JSON data;
- replace the planned human triage UI/report review workflow.

## 5. Fixture and verification

`fixtures/cryptosec-evm-basic/` contains a synthetic Foundry-style Solidity
fixture plus recorded-format `slither.json` and `slither.sarif` inputs.

- `crates/pcara-cryptosec/tests/audit.rs` (7 tests): Slither JSON manifest,
  findings and report/artifacts; SARIF import with status preservation and
  PCARA symbol linking; explicit not-run state; unknown version and skipped
  out-of-repo location diagnostics; absolute/outside path mapping; malformed,
  failed and non-EVM rejection; static Hardhat config parsing with a marker
  proving config JavaScript is not executed.
- `crates/pcara-cli/tests/golden.rs`: end-to-end `cryptosec audit` test checks
  schema validity of `audit.json` and findings, deterministic artifacts across
  two runs, artifact digests, report warnings, no-analyzer honesty, and
  non-EVM usage failure.
- `crates/pcara-export` compatibility fixture
  `fixtures/contracts-v1/cryptosec-audit.valid.json` validates the published
  audit schema and mutation rejection.
- Workspace verification after adding the module: `cargo fmt --all -- --check`,
  `cargo clippy --workspace --all-targets --locked -- -D warnings`,
  `cargo test --workspace --locked` (162 passed, 0 failed), coverage gate
  (`cargo llvm-cov` thresholds pass), `cargo audit` (214 dependencies clean),
  `cargo deny check` (advisories/bans/licenses/sources ok), fuzz check locked,
  and `cargo package --workspace --allow-dirty` (all 14 crates verify).
- Local real-repository smoke test: a local Foundry/Hardhat EVM repository was
  scanned with PCARA and its externally produced Slither `0.11.5` JSON
  (469 results, 58 Solidity files: 45 source/13 test) was imported. The module
  detected both frameworks and `foundry_solc=0.8.24` /
  `hardhat_solc_versions=[0.8.24, 0.8.27]`, linked locations to PCARA graph
  entities where present, and correctly marked the audit
  `static-analysis-partial` because the snapshot had an unrelated TypeScript
  parse diagnostic. The tool output fixture is not committed.

## 6. Follow-up work

This is the first vertical slice of the CryptoSec module. Remaining product
work includes project-supplied threat models, triage/human-review metadata and
UI, Foundry/test metadata collection in an explicit isolated worker profile,
optional sandboxed analyzer execution, signed/exportable reports and
monetization packaging. PolyForge integration (Phase 4), broader CryptoSec
laboratory/economic/ecosystem work (Phases 6–8) and hosted product hardening
(Phase 9) remain gated or exploratory.
