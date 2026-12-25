# Polyglot.Guru — PCARA engine

PCARA (Polyglot Codebase Analyzer & Refactor Assistant) is the local analysis
engine behind Polyglot.Guru. The product/UI migration to the Polyglot.Guru name
is Phase 3 work; the engine and repository retain the PCARA name.

> **Status (2026-12-24): G0, G1 and G2 passed; Phase 1 hardening, Phase 2
> (P2-01…P2-13) and Phase 3 (P3-01…P3-06) are complete; release/legacy
> hardening is complete.** Phase 2 includes evidence-backed HTTP/OpenAPI
> (JSON + YAML), Protobuf/gRPC with non-Python servers, C-ABI FFI with real
> `ctypesgen` calibration, message-queue, shared-config and generated-code
> bridge extractors; G2 real-corpus results are precision/recall 1.000 across
> `fastapi-template`, `otel-demo` and `ctypesgen-demo` (see
> [`docs/G2-CORPUS.md`](docs/G2-CORPUS.md) and
> [`docs/PHASE-2-COMPLETION.md`](docs/PHASE-2-COMPLETION.md)). Phase 3 includes
> versioned contracts and compatibility fixtures, the bounded external process
> adapter, the ported v1 Python analyzer with live parity evidence, the SARIF
> 2.1.0 importer/exporter, the optional offline-by-default AI provider/egress
> layer, and the React UI contract migration with a signed FastAPI parity matrix
> (delegated sign-off; see
> [`docs/P3-UI-PARITY-MATRIX.md`](docs/P3-UI-PARITY-MATRIX.md)). Release/ops
> follow-ups (cross-platform release binaries, digest-pinned container images,
> coverage gate) are complete. The optional first-party CryptoSec EVM
> static-audit module (`crates/pcara-cryptosec`, `pcara cryptosec`) is
> implemented around the core with schema-validated audit manifests, SARIF/Slither
> JSON import, Rust-only and mixed Rust/Solidity audits, offline HTML/Markdown
> reports, a loopback-only local review server, deterministic optionally signed
> report bundles (hybrid Ed25519 + ML-DSA-65 by default, Ed25519-only optional,
> with key IDs, trusted-key sets and offline revocation), a CycloneDX 1.7 CBOM
> and post-quantum exposure ranking, an opt-in portable AI review layer (default
> provider `opencodego` with default model `deepseek-v4.1-flash`, other
> providers selectable with `--model`; hosted egress only with explicit opt-in
> and a budget), and an opt-in Linux-only gVisor worker for bounded toolchain runs
> with honest static-candidate reporting; see
> [`docs/CRYPTOSEC-EVM.md`](docs/CRYPTOSEC-EVM.md). `pcara release sign` and
> `pcara release verify` provide offline hybrid signing of release checksums;
> no release key exists yet, so releases carry checksums only (see
> [`docs/RELEASE-SIGNING.md`](docs/RELEASE-SIGNING.md)). A local stdio MCP
> server (`pcara mcp`) exposes the engine and CryptoSec tools to AI coding
> harnesses, and a loopback-only browser dashboard (`pcara ui`) serves exports
> and audits with local API key settings (see
> [`docs/MCP.md`](docs/MCP.md) and [`docs/UI.md`](docs/UI.md)). Delegated
> decisions for Phase 4 and CryptoSec Phases 6–8 are approved in
> [`docs/PHASE-4-AND-6-8-DECISIONS.md`](docs/PHASE-4-AND-6-8-DECISIONS.md):
> Phase 6's gVisor-only laboratory/sandbox policy is accepted in
> [ADR-0031](docs/adr/ADR-0031-cryptosec-laboratory-sandbox-policy.md), Phase 7
> economic/value-flow rules, schema and audit sidecar are implemented, and
> Phase 8's Solana/Anchor, CosmWasm and ink! Rust classification and fixtures are implemented.
> An optional PolyForge module (`pcara polyforge`, crate `pcara-polyforge`)
> provides workspace detection, package/task graphs, task planning, affected
> analysis, context/explain, `Forge.lock`, a CI workflow helper, built-in
> analyzer task presets and recorded-output normalization, license reports,
> CycloneDX 1.7 SBOM, policy checks, versioned diagnostics/summary,
> manifest-only plugins, local cache keys/populate/restore/explain/stats/clean,
> an opt-in HTTP remote cache prototype with an S3-compatible client backend,
> `build`/`test`/`run` task ids and strict reproducibility preflight, and opt-in
> task execution only through the ADR-0027/ADR-0031 gVisor worker (no host
> fallback); see [`docs/POLYFORGE.md`](docs/POLYFORGE.md). External
> recorded-file PolyForge
> integration (Phase 4) waits for a current PolyForge schema/sample; Phase 9
> hosted/PKI/monetization work, AI-review pricing, the live benchmark and the
> release key remain owner-gated or deferred. See
> [`docs/PHASE-4-AND-6-8-SCOPE.md`](docs/PHASE-4-AND-6-8-SCOPE.md) and
> [`docs/REMAINING-WORK-AUDIT.md`](docs/REMAINING-WORK-AUDIT.md).
>
> The repository contains the v1 Python/Docker application **and** the Rust
> workspace (`crates/`, schema `0.2.0`). The Phase 0 audit is in
> [`CURRENT_STATE.md`](CURRENT_STATE.md); gates are recorded in
> [`docs/G0-G1-REVIEW.md`](docs/G0-G1-REVIEW.md); G2 corpus evidence is in
> [`docs/G2-CORPUS.md`](docs/G2-CORPUS.md); Phase 3 contracts/protocol evidence
> is in [`docs/CONTRACTS-V1.md`](docs/CONTRACTS-V1.md); execution evidence is in
> [`docs/P1-P2-EXECUTION-STATUS.md`](docs/P1-P2-EXECUTION-STATUS.md); quality
> gates are in [`docs/BENCHMARK.md`](docs/BENCHMARK.md); remaining work is in
> [`docs/REMAINING-WORK-AUDIT.md`](docs/REMAINING-WORK-AUDIT.md).
> Schema migration notes are in
> [`docs/SNAPSHOT-0.2-MIGRATION.md`](docs/SNAPSHOT-0.2-MIGRATION.md).
> The v1 stack is legacy migration material behind the `legacy` Compose profile.
> Go and Java analyzer directories exist but are **not** started by Compose.
A comprehensive platform for analyzing and understanding complex, multi-language codebases with AI-powered insights and refactoring guidance.

## PCARA Rust engine (Phases 1–2 slice)

The local engine analyses Python, TypeScript/TSX, Rust and Solidity with
Tree-sitter (Rust and Solidity were added after Phase 1; see
[ADR-0011](docs/adr/ADR-0011-cryptosec-language-order.md)), resolves import
bindings across files, and extracts evidence-backed HTTP/OpenAPI, Protobuf/gRPC
and C-ABI FFI bridges. It also reads `Cargo.toml` manifests to record crates,
workspace membership and declared dependencies
([ADR-0012](docs/adr/ADR-0012-cargo-packages-in-snapshot.md)). It supports
read-only graph queries and reverse impact traversal, plus an optional
incremental parse cache. It needs no database server, queue, vector store,
Docker, network or AI, and its analysis commands never execute repository code
(only the explicit opt-in Linux-only CryptoSec worker runs a project toolchain,
inside gVisor; ADR-0027). An optional local
SQLite workspace stores immutable exports and content-addressed artifacts.

```sh
# Check local readiness and grammar linkage
cargo run -p pcara-cli -- doctor

# Report detected languages and achieved capability tiers
cargo run -p pcara-cli -- languages fixtures/python-basic

# Write an immutable snapshot plus graph (defaults to ./pcara-out)
cargo run --locked -p pcara-cli -- scan fixtures/python-basic --allow-partial

# Scan, then run the open rule checks; writes findings.json, findings.sarif and check.json
cargo run --locked -p pcara-cli -- check fixtures/rust-crypto --allow-partial

# Validate an export against the published schema
cargo run -p pcara-cli -- validate /tmp/pcara-out/snapshot.json
cargo run -p pcara-cli -- validate /tmp/pcara-out/graph.json

# Validate a snapshot+graph pair (or an export directory)
cargo run -p pcara-cli -- validate /tmp/pcara-out

# Export graph formats, snapshot JSONL, or a Markdown report
cargo run -p pcara-cli -- graph /tmp/pcara-out --format dot
cargo run -p pcara-cli -- export /tmp/pcara-out --format markdown

# Compare two snapshots (file + symbol identity diff)
cargo run -p pcara-cli -- compare /tmp/old/snapshot.json /tmp/pcara-out/snapshot.json

# Read-only graph queries and reverse impact traversal
cargo run -p pcara-cli -- query /tmp/pcara-out --expression "nodes kind=route" --json
cargo run -p pcara-cli -- impact /tmp/pcara-out --changed backend/app.py --depth 2 --json

# Publish embedded schemas + registry for consumers/releases
cargo run -p pcara-cli -- schemas --output /tmp/pcara-schemas

# Validate an external extension manifest or run it over protocol v1
cargo run -p pcara-cli -- extension validate fixtures/contracts-v1/extension-manifest.valid.json
cargo run -p pcara-cli -- extension run --manifest <manifest.json> --request <request.json> --json

# Optional CryptoSec static-audit module: import recorded Slither JSON or SARIF
cargo run --locked -p pcara-cli -- cryptosec audit fixtures/cryptosec-evm-basic \
  --slither-json fixtures/cryptosec-evm-basic/slither.json --slither-version 0.11.5 \
  --output /tmp/cryptosec-out --force

# CryptoSec also audits Rust node and wallet projects (ADR-0025): run the open
# rules with `pcara check`, then import their SARIF into the audit
cargo run --locked -p pcara-cli -- check fixtures/cryptosec-rust-basic --output /tmp/rust-check
cargo run --locked -p pcara-cli -- cryptosec audit fixtures/cryptosec-rust-basic \
  --sarif /tmp/rust-check/findings.sarif --output /tmp/cryptosec-rust-out --force

# Export an offline triage report and a signed, offline-verifiable report bundle
# (keygen writes a hybrid Ed25519 + ML-DSA-65 post-quantum key by default)
cargo run --locked -p pcara-cli -- cryptosec report /tmp/cryptosec-out \
  --format html --output /tmp/cryptosec-report.html
cargo run --locked -p pcara-cli -- cryptosec keygen \
  --private-key /tmp/cryptosec-signing.key --public-key /tmp/cryptosec-signing.pub
cargo run --locked -p pcara-cli -- cryptosec bundle /tmp/cryptosec-out \
  --signing-key /tmp/cryptosec-signing.key --output /tmp/cryptosec-report.tar.gz
cargo run --locked -p pcara-cli -- cryptosec verify-bundle /tmp/cryptosec-report.tar.gz \
  --public-key /tmp/cryptosec-signing.pub --require-post-quantum --json

# Start the loopback-only local review UI (Ctrl-C to stop)
cargo run --locked -p pcara-cli -- cryptosec review /tmp/cryptosec-out \
  --bind 127.0.0.1 --port 8765

# Run the ported v1 Python analyzer with normalized, provenance-preserving findings
cargo run --locked -p pcara-cli -- analyze-v1 fixtures/v1-python-parity --json

# Import SARIF 2.1.0 or export normalized findings back to SARIF
cargo run --locked -p pcara-cli -- sarif import fixtures/sarif-v2.1/import.valid.sarif.json \
  --snapshot-id pcara:sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --json
cargo run --locked -p pcara-cli -- sarif export fixtures/sarif-v2.1/roundtrip.findings.json

# Optional AI layer is offline by default; check configuration without network calls
cargo run --locked -p pcara-cli -- ai status --json

# Optional local SQLite workspace (no services): store, verify, backup, export
cargo run -p pcara-cli -- scan fixtures/http-openapi --output /tmp/pcara-out \
  --workspace . --force
cargo run -p pcara-cli -- workspace verify .
cargo run -p pcara-cli -- workspace inspect . --json
# Incremental parses reuse cached facts; --no-cache forces a full reparse

# Run all unit, golden and determinism tests
cargo test --workspace --locked
```

Outputs:

- `snapshot.json` — schema `0.2.0` file inventory, symbols, imports with
  bindings, resolved/unresolved references, evidence-backed bridges,
  scan-derived per-language capability tiers, completeness, artifacts,
  diagnostics and exclusions.
- `graph.json` — deterministic typed graph (`contains`, `imports`,
  `references`, `defines_route`, `calls_route`, `bridges_to`) with evidence and
  explicit resolution state.
- `findings.json` (from `pcara check`) — a JSON array of normalized `finding`
  `1.0.0` documents from the open rules, tied to the snapshot by `snapshot_id`
  ([ADR-0019](docs/adr/ADR-0019-findings-and-first-rules.md)). The first rules
  cover Rust node, consensus and wallet code (`unsafe`, secret types deriving
  `Debug`, unchecked amount arithmetic, panics on untrusted input,
  non-determinism in consensus code) and a post-quantum cryptography inventory
  across Cargo manifests and Rust, Python, TypeScript and Solidity imports.
  Every finding is a candidate for human review, not a confirmed defect.
- `findings.sarif` (from `pcara check`) — the same findings as SARIF 2.1.0, as
  `pcara sarif export` produces them.
- `check.json` (from `pcara check`) — `check-report` `1.0.0`: the rules that
  ran, files checked per language, files skipped and why, and what the rules do
  not check. A report with no findings is not a statement that the code is
  secure; read its coverage.

Scans exit `0` on success, `4` when a file was only partially analysed, `2` for
invalid arguments/output state and `1` for execution errors. `--allow-partial`
overrides exit `4`. `pcara check --fail-on <severity>` exits `3` when a finding
is at or above that severity. Paths in exports are repository-relative POSIX paths. An
output directory inside the repository is excluded from its own input;
`--output` equal to the scan root is refused. `--output` defaults to
`./pcara-out`.

Scope and limitations are deliberate: declaration-level symbols,
import/dependency edges, heuristic same-file references plus binding-based
cross-file resolution, and evidence-backed Phase 2 bridge extractors for
HTTP/OpenAPI (JSON and YAML), Protobuf/gRPC (Python/Go/C#/JS servers and
TS/JS clients), C-ABI FFI (C headers, Python ctypes/CFFI/ctypesgen wrappers,
Rust `extern "C"`), message queues (Kafka/RabbitMQ/Redis/NATS/SQS patterns),
shared configuration keys and generated-code provenance. FastAPI router
prefixes/includes and generated `@hey-api/openapi-ts` SDK clients are resolved;
gRPC bridges use package+service+method identity including generated package
imports. There is no call graph, data flow or type inference, and unsupported
frameworks/dynamic patterns are not guessed. G2 is passed on a three-repository
corpus including real FFI calibration; corpus limits and known misses are listed
in [`docs/G2-CORPUS.md`](docs/G2-CORPUS.md) and
[`docs/PHASE-2-COMPLETION.md`](docs/PHASE-2-COMPLETION.md). See
[`docs/PHASE-1-STATUS.md`](docs/PHASE-1-STATUS.md) and
[`docs/P1-P2-EXECUTION-STATUS.md`](docs/P1-P2-EXECUTION-STATUS.md).

## Use from AI coding harnesses (MCP)

`pcara mcp` starts a local stdio [Model Context Protocol](https://modelcontextprotocol.io/)
server for OpenCode, Claude Code, Codex and other MCP clients. It supports both
MCP `2026-07-28` (`server/discover`) and the legacy `initialize` handshake, and
exposes deterministic PCARA tools (`pcara_scan`, `pcara_check`, `pcara_query`,
`pcara_impact`, `pcara_cryptosec_audit`, `pcara_cryptosec_gate`, and more) as a
thin wrapper over the CLI. The default tool set involves no network, AI
provider, shell, worker or repository code execution; the opt-in
`pcara_cryptosec_ai_review` tool appears only with `--allow-ai-review` and still
requires explicit source-egress and budget arguments.

```jsonc
// opencode.jsonc (OpenCode V2)
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "pcara": { "type": "local", "command": ["pcara", "mcp"], "cwd": "." }
    }
  }
}
```

Claude Code: `claude mcp add --transport stdio pcara -- pcara mcp`. Codex:
`[mcp_servers.pcara]` with `command = "pcara"`, `args = ["mcp"]`. See
[`docs/MCP.md`](docs/MCP.md) for client setup, the tool list and safety limits.

## Local browser dashboard

`pcara ui` serves a read-only local dashboard for existing PCARA exports and
CryptoSec audits, with no desktop runtime, external assets or network calls:

```sh
pcara check . --allow-partial --output pcara-out
pcara cryptosec audit . --output cryptosec-out --force
pcara ui . --export pcara-out --audit cryptosec-out
```

It prints a loopback URL with a random per-session token. Pages cover
Overview, Findings, CryptoSec (including the CBOM), AI status and Settings.
Settings can save or clear provider API keys locally (never displayed back;
environment variables take precedence). See [`docs/UI.md`](docs/UI.md).

## Features

> The list below describes the retained v1 application. The Phase 1 Rust engine
> currently supports Python, TypeScript/TSX, Rust and Solidity and reports its achieved
> capability tiers per language.

### Core Analysis Capabilities (v1 scope; see caveat above)
- **Language coverage**: Python, JavaScript/TypeScript and C# workers exist in v1; Go and Java analyzers are present in the tree but are not started by Compose and are not supported.
- **Polyglot Cross-Language Dependencies**: v1 regex heuristics only; not evidence-backed bridge extraction.
- **Architectural Analysis**: v1 heuristics; not part of the Rust engine yet.
- **Complexity Analysis**: v1 heuristics.
- **Security Analysis**: v1 regex/name blocklists, not a security audit.
- **Syntax Analysis**: v1 syntax checks; the Rust engine reports parse status and diagnostics.

### Polyglot Intelligence (target, not current)
- **Cross-Language API Detection**: evidence-backed HTTP/OpenAPI (JSON/YAML), Protobuf/gRPC, C-ABI FFI, message-queue, shared-config and generated-code bridges implemented in the Rust engine.
- **Shared Resource Analysis**: planned; not implemented.
- **Architectural Insight Generation**: planned; not implemented.
- **Hotspot Identification**: planned; not implemented.
- **Migration Recommendations**: planned; not implemented.

### AI-Powered Features (v1 only; not on the supported path)
- **RAG System**: disabled in the legacy v1 stack (endpoint returns 503); no request-path model load or source egress. Phase 3 adds the provider/egress layer.
- **Code Interpreter**: not implemented.
- **Automated Recommendations**: not implemented.

### Optional CryptoSec EVM module (first vertical slice)
- Classifies Foundry/Hardhat EVM repositories (and Rust-only or mixed Rust/Solidity projects) statically, imports recorded SARIF 2.1.0 or Slither JSON, links normalized findings to PCARA graph entities, and writes a schema-validated `audit.json`, `findings.json`, `findings.sarif`, `report.md` and CycloneDX 1.7 `cbom.json` with post-quantum exposure ranking.
- Supports project-specific threat model files (`--threat-model`), repeatable `--sarif`/`--slither-json` imports, human triage (`pcara cryptosec triage --decisions`) with manual-review evidence, a loopback-only local interactive review server (`pcara cryptosec review`), self-contained offline HTML/Markdown reporting (`pcara cryptosec report`), deterministic optionally signed report bundles (`pcara cryptosec keygen|inspect-key|bundle|verify-bundle`), hybrid Ed25519 + ML-DSA-65 post-quantum by default with Ed25519-only still available, derived key IDs, trusted-key sets, offline revocation lists, `--require-signed`, offline signature/integrity verification and Unix private-key permission checks, a CI policy gate (`pcara cryptosec gate`), manual-review decision export (`pcara cryptosec decisions`), conservative retest diffs (`pcara cryptosec compare`) with JSON/Markdown output, static Foundry/Hardhat dependency metadata collection (`pcara cryptosec dependencies`), recorded `forge test --json` / `cargo test` normalization (`pcara cryptosec test-results`), an opt-in AI review layer over the `pcara-ai` gateway (`pcara cryptosec ai-review`, default provider `opencodego` with default model `deepseek-v4.1-flash`; other providers selectable with `--model`; hosted egress only with explicit opt-in and a budget), and an opt-in Linux-only gVisor worker for allow-listed toolchain commands (`pcara cryptosec worker`).
- See [docs/CRYPTOSEC-EVM-WORKFLOW.md](docs/CRYPTOSEC-EVM-WORKFLOW.md) for the end-to-end local workflow.
- Static candidates only; never claims a completed professional audit, never auto-promotes findings, and executes no repository config/build/test scripts except through the explicit opt-in Linux-only gVisor worker (ADR-0027). `pcara release sign|verify` (ADR-0030) supports offline hybrid signing of PCARA release checksums; no release key exists yet, so releases carry checksums only ([docs/RELEASE-SIGNING.md](docs/RELEASE-SIGNING.md)). See [docs/CRYPTOSEC-EVM.md](docs/CRYPTOSEC-EVM.md).

## Quick Start

### Rust engine (recommended)

Prerequisites: Rust 1.90 or newer (`rustup` recommended) and Git. No database,
queue, Docker, network or AI provider is required.

Install from a checkout with `cargo install --path crates/pcara-cli --locked`
(or use `cargo run --locked -p pcara-cli -- ...`). Tagged releases (`v*`) are
built by `.github/workflows/release.yml` for `x86_64-unknown-linux-gnu`,
`aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin`
and `x86_64-pc-windows-msvc`. Each archive (`.tar.gz`, or `.zip` on Windows)
contains the `pcara` binary, all published schemas and registry, `LICENSE`,
`NOTICE`, `THIRD_PARTY.md`, `sbom.cdx.json`, `CHANGELOG.md` and `README.md`;
per-archive `.sha256` files and a combined `SHA256SUMS` are attached. Verify
the checksum (`sha256sum -c` or `shasum -a 256 -c`) before installing and run
`pcara doctor` after installation. Once a release key is published in
[`release-keys/trusted.txt`](release-keys/trusted.txt), releases also carry a
hybrid Ed25519 + ML-DSA-65 signature over `SHA256SUMS`; check it with
`pcara release verify` as described in
[docs/RELEASE-SIGNING.md](docs/RELEASE-SIGNING.md).

```sh
git clone https://github.com/kdsmith18542/pcara.git
cd pcara

cargo run --locked -p pcara-cli -- doctor
cargo run --locked -p pcara-cli -- scan fixtures/python-basic --allow-partial
cargo run --locked -p pcara-cli -- validate pcara-out/snapshot.json
cargo run --locked -p pcara-cli -- validate pcara-out/graph.json
```

### Legacy v1 stack (opt-in)

The v1 Python/Docker application is retained as migration material only. It is
**not** the v2 analysis path and is gated behind the `legacy` Compose profile.
It refuses to start without a strong `JWT_SECRET`, runs non-root with read-only
source mounts and resource limits, authenticates Redis, uses per-language job
queues with aggregation/retry/DLQ, hardens clones, and owns its schema through
Alembic migrations.

```sh
cp .env.example .env
# Set JWT_SECRET in .env, for example: openssl rand -hex 32
docker compose -f docker-compose.dev.yml --profile legacy up --build
```

Access: frontend http://localhost:3001, API http://localhost:8081, ChromaDB
http://localhost:8001. Legacy RAG is disabled; v1 dependencies are locked with
hashes, audited with `pip-audit` in CI, and recorded in
[`services/v1-sbom.cdx.json`](services/v1-sbom.cdx.json). The v1 build-tool
execution paths (`npx tsc`, `dotnet build`, `go build/vet`, Maven/Gradle) were
removed so no analyzer executes cloned repository code. See
[`CURRENT_STATE.md`](CURRENT_STATE.md), [`docs/P1-P2-EXECUTION-STATUS.md`](docs/P1-P2-EXECUTION-STATUS.md)
and `docs/REMAINING-WORK-AUDIT.md`.

### Services (legacy v1 only)

- **Frontend**: React application
- **API Gateway**: FastAPI authentication and orchestration
- **Python / C# / JavaScript analyzers**: v1 Docker workers
- **Polyglot Analyzer**: v1 regex cross-language heuristics
- **PostgreSQL / Redis / ChromaDB**: v1 persistence, queue and vector store

## Architecture

The supported engine is a local Rust workspace: Tree-sitter parsing, normalized
snapshot and graph exports, and a CLI whose analysis commands execute no
repository code (the opt-in Linux-only CryptoSec worker is the sole sandboxed
exception, ADR-0027). The
retained v1 stack is a Docker microservice application (PostgreSQL, Redis,
ChromaDB retained but unused, RAG disabled) kept for migration evidence and
UI/auth reuse. Do not deploy the legacy stack as the supported product.

## Development Workflow

1. **Add Repository**: Register a Git repository for analysis
2. **Start Analysis**: Choose languages and analysis types
3. **Monitor Progress**: Track analysis progress in real-time
4. **View Results**: Explore detailed analysis results and visualizations
5. **RAG Queries**: disabled in legacy v1 (returns 503); see Phase 3 AI provider/egress work

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## Project and release documents

- [CHANGELOG.md](CHANGELOG.md) — notable changes and schema versions
- [SECURITY.md](SECURITY.md) — reporting and security boundaries
- [CONTRIBUTING.md](CONTRIBUTING.md) — build/test/contract workflow
- [NOTICE](NOTICE) and [THIRD_PARTY.md](THIRD_PARTY.md) — license and dependency inventory
- [sbom.cdx.json](sbom.cdx.json) — CycloneDX SBOM generated from Cargo metadata
- [services/v1-sbom.cdx.json](services/v1-sbom.cdx.json) — CycloneDX SBOM for legacy v1 lockfiles
- [docs/G2-CORPUS.md](docs/G2-CORPUS.md) — real-repository G2 corpus, metrics and known misses
- [docs/PHASE-2-COMPLETION.md](docs/PHASE-2-COMPLETION.md) — remaining Phase 2 bridge families, YAML OpenAPI, non-Python gRPC servers and FFI calibration
- [docs/CONTRACTS-V1.md](docs/CONTRACTS-V1.md) — Phase 3 versioned schemas, compatibility fixtures and external process adapter
- [docs/P3-ANALYZER-PARITY.md](docs/P3-ANALYZER-PARITY.md) — ported v1 Python analyzer, parity fixtures and provenance
- [docs/P3-SARIF.md](docs/P3-SARIF.md) — SARIF 2.1.0 importer/exporter and round-trip fixtures
- [docs/P3-AI.md](docs/P3-AI.md) — optional AI provider/egress layer, request records, budgets and structured output
- [docs/MCP.md](docs/MCP.md) — local stdio MCP server (`pcara mcp`) and client setup for OpenCode, Claude Code and Codex
- [docs/UI.md](docs/UI.md) — local browser dashboard (`pcara ui`), pages, API key settings and security limits
- [docs/P3-UI-PARITY-MATRIX.md](docs/P3-UI-PARITY-MATRIX.md) — signed FastAPI parity matrix and React UI normalized-contract migration
- [docs/CRYPTOSEC-EVM.md](docs/CRYPTOSEC-EVM.md) — optional modular CryptoSec EVM static-audit slice, schema, CLI, fixtures and non-claims
- [docs/CRYPTOSEC-EVM-WORKFLOW.md](docs/CRYPTOSEC-EVM-WORKFLOW.md) — end-to-end audit, review, gate, signed-bundle and retest-comparison workflow
- [docs/BENCHMARK.md](docs/BENCHMARK.md) — small/medium/large benchmarks, coverage, audit/deny, fuzzing
- [docs/P1-P2-EXECUTION-STATUS.md](docs/P1-P2-EXECUTION-STATUS.md) — execution evidence and remaining work
- [docs/POLYFORGE.md](docs/POLYFORGE.md) - optional `pcara polyforge` module: workspace/graph/plan/affected/lockfile/cache/analyzer commands, worker-only execution, formats, fixture and non-claims
- [docs/PHASE-4-AND-6-8-SCOPE.md](docs/PHASE-4-AND-6-8-SCOPE.md) — Phase 4 PolyForge and CryptoSec Phases 6–8 scope notes (superseded in status by the approved decisions below)
- [docs/PHASE-4-AND-6-8-DECISIONS.md](docs/PHASE-4-AND-6-8-DECISIONS.md) — approved delegated choices and first deliverables for Phases 4 and 6–8
- [docs/POLYFORGE-TECHNICAL-SPEC.md](docs/POLYFORGE-TECHNICAL-SPEC.md) — saved original PolyForge Technical Specification v0.2 with updated Polyglot.Guru identity (technical content may be stale)
- [docs/adr/ADR-0031-cryptosec-laboratory-sandbox-policy.md](docs/adr/ADR-0031-cryptosec-laboratory-sandbox-policy.md) — accepted Phase 6 laboratory policy, gVisor sandbox controls, corpus and budget

## License

This project is licensed under the Apache License 2.0 - see the [LICENSE](LICENSE) file for details.
