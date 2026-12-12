# Polyglot.Guru — PCARA engine

PCARA (Polyglot Codebase Analyzer & Refactor Assistant) is the local analysis
engine behind Polyglot.Guru. The product/UI migration to the Polyglot.Guru name
is Phase 3 work; the engine and repository retain the PCARA name.

> **Status (2026-12-05): G0 and G1 passed; CI green; Phase 2 not started.**
> The repository contains the v1 Python/Docker application **and** the Phase 1
> Rust workspace (`crates/`). The Phase 0 audit is in
> [`CURRENT_STATE.md`](CURRENT_STATE.md); gates are recorded in
> [`docs/G0-G1-REVIEW.md`](docs/G0-G1-REVIEW.md); remaining work is in
> [`docs/REMAINING-WORK-AUDIT.md`](docs/REMAINING-WORK-AUDIT.md).
> The v1 stack is legacy migration material behind the `legacy` Compose profile.
> Go and Java analyzer directories exist but are **not** started by Compose.

A comprehensive platform for analyzing and understanding complex, multi-language codebases with AI-powered insights and refactoring guidance.

## Phase 1 Rust engine (implemented)

The local engine analyses Python, TypeScript/TSX, Rust and Solidity with
Tree-sitter (Rust and Solidity were added after Phase 1; see
[ADR-0011](docs/adr/ADR-0011-cryptosec-language-order.md)). It also reads
`Cargo.toml` manifests to record crates, workspace membership and declared
dependencies ([ADR-0012](docs/adr/ADR-0012-cargo-packages-in-snapshot.md)). It needs
no database, queue, vector store, Docker, network or AI, and it never executes
repository code.

```sh
# Check local readiness and grammar linkage
cargo run -p pcara-cli -- doctor

# Report detected languages and achieved capability tiers
cargo run -p pcara-cli -- languages fixtures/python-basic

# Write an immutable snapshot plus graph (defaults to ./pcara-out)
cargo run --locked -p pcara-cli -- scan fixtures/python-basic --allow-partial

# Validate an export against the published schema
cargo run -p pcara-cli -- validate /tmp/pcara-out/snapshot.json
cargo run -p pcara-cli -- validate /tmp/pcara-out/graph.json

# Run all unit, golden and determinism tests
cargo test --workspace
```

Outputs:

- `snapshot.json` — versioned file inventory, symbols, imports, references,
  per-language capability tiers, diagnostics and exclusions.
- `graph.json` — deterministic typed graph (`contains`, `imports`,
  `references`) with evidence and explicit resolution state.

Scans exit `0` on success, `4` when a file was only partially analysed, `2` for
invalid arguments/output state and `1` for execution errors. `--allow-partial`
overrides exit `4`. Paths in exports are repository-relative POSIX paths. An
output directory inside the repository is excluded from its own input;
`--output` equal to the scan root is refused. `--output` defaults to
`./pcara-out`.

Phase 1 scope and limitations are deliberate: declaration-level symbols,
import/dependency edges and name-based same-file references; no cross-file
reference resolution, call graph, data flow, type inference or cross-language
bridge claims. See [`docs/PHASE-1-STATUS.md`](docs/PHASE-1-STATUS.md).

## Features

> The list below describes the retained v1 application. The Phase 1 Rust engine
> currently supports Python, TypeScript/TSX, Rust and Solidity only and reports its achieved
> capability tiers per language.

### Core Analysis Capabilities (v1 scope; see caveat above)
- **Language coverage**: Python, JavaScript/TypeScript and C# workers exist in v1; Go and Java analyzers are present in the tree but are not started by Compose and are not supported.
- **Polyglot Cross-Language Dependencies**: v1 regex heuristics only; not evidence-backed bridge extraction.
- **Architectural Analysis**: v1 heuristics; not part of the Rust engine yet.
- **Complexity Analysis**: v1 heuristics.
- **Security Analysis**: v1 regex/name blocklists, not a security audit.
- **Syntax Analysis**: v1 syntax checks; the Rust engine reports parse status and diagnostics.

### Polyglot Intelligence (target, not current)
- **Cross-Language API Detection**: planned for Phase 2; not implemented.
- **Shared Resource Analysis**: planned for Phase 2; not implemented.
- **Architectural Insight Generation**: planned; not implemented.
- **Hotspot Identification**: planned; not implemented.
- **Migration Recommendations**: planned; not implemented.

### AI-Powered Features (v1 only; not on the supported path)
- **RAG System**: v1 code exists but is not functional in the supported stack and is not enabled by default.
- **Code Interpreter**: not implemented.
- **Automated Recommendations**: not implemented.

## Quick Start

### Rust engine (recommended)

Prerequisites: Rust 1.90 or newer (`rustup` recommended) and Git. No database,
queue, Docker, network or AI provider is required.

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
It now refuses to start without a strong `JWT_SECRET`.

```sh
cp .env.example .env
# Set JWT_SECRET in .env, for example: openssl rand -hex 32
docker compose -f docker-compose.dev.yml --profile legacy up --build
```

Access: frontend http://localhost:3001, API http://localhost:8081, ChromaDB
http://localhost:8001. The v1 analysis fan-out has known defects; see
[`CURRENT_STATE.md`](CURRENT_STATE.md).

### Services (legacy v1 only)

- **Frontend**: React application
- **API Gateway**: FastAPI authentication and orchestration
- **Python / C# / JavaScript analyzers**: v1 Docker workers
- **Polyglot Analyzer**: v1 regex cross-language heuristics
- **PostgreSQL / Redis / ChromaDB**: v1 persistence, queue and vector store

## Architecture

The supported engine is a local Rust workspace: Tree-sitter parsing, normalized
snapshot and graph exports, and a CLI that never executes repository code. The
retained v1 stack is a Docker microservice application (PostgreSQL, Redis,
ChromaDB, Gemini RAG) kept for migration evidence and UI/auth reuse. Do not
deploy the legacy stack as the supported product.

## Development Workflow

1. **Add Repository**: Register a Git repository for analysis
2. **Start Analysis**: Choose languages and analysis types
3. **Monitor Progress**: Track analysis progress in real-time
4. **View Results**: Explore detailed analysis results and visualizations
5. **RAG Queries**: Ask questions about your codebase using natural language

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests if applicable
5. Submit a pull request

## License

This project is licensed under the Apache License 2.0 - see the [LICENSE](LICENSE) file for details.