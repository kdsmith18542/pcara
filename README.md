# PCARA - Polyglot Codebase Analyzer & Refactor Assistant

> **Status (2026-12-04): Phase 1 Rust engine implemented.** The repository now
> contains the v1 Python/Docker application **and** the new Rust workspace
> (`crates/`). The Phase 0 audit is in [`CURRENT_STATE.md`](CURRENT_STATE.md);
> Phase 1 evidence is in [`docs/PHASE-1-STATUS.md`](docs/PHASE-1-STATUS.md).
> The v1 stack remains migration material and is not on the v2 analysis path.
> Go and Java analyzer directories exist but are **not** started by
> `docker-compose.dev.yml`.

A comprehensive platform for analyzing and understanding complex, multi-language codebases with AI-powered insights and refactoring guidance.

## Phase 1 Rust engine (implemented)

The local engine analyses Python and TypeScript/TSX with Tree-sitter. It needs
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
> currently supports Python and TypeScript/TSX only and reports its achieved
> capability tiers per language.

### Core Analysis Capabilities
- **Multi-language Code Analysis**: Support for Python, JavaScript/TypeScript, C#, Java, Go, and more
- **Polyglot Cross-Language Dependencies**: Unique analysis of dependencies and communication patterns across different programming languages
- **Architectural Analysis**: Identify architectural debt, patterns, and hotspots
- **Complexity Analysis**: Identify high-complexity functions and areas for improvement
- **Security Analysis**: Basic security vulnerability detection
- **Syntax Analysis**: Comprehensive syntax validation and statistics

### Polyglot Intelligence (PCARA's Unique Value)
- **Cross-Language API Detection**: Identify HTTP APIs, message queues, and communication patterns between language components
- **Shared Resource Analysis**: Find configuration files, databases, and resources used across multiple languages
- **Architectural Insight Generation**: Assess coupling levels, communication complexity, and maintainability scores
- **Hotspot Identification**: Detect architectural bottlenecks and highly connected components
- **Migration Recommendations**: Get actionable advice for improving polyglot architecture

### AI-Powered Features
- **RAG System**: Get intelligent answers about your codebase using natural language
- **Code Interpreter**: Premium feature for deep codebase understanding
- **Automated Recommendations**: AI-generated suggestions for refactoring and improvements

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