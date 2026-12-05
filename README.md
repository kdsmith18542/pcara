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

# Write an immutable snapshot plus graph
cargo run -p pcara-cli -- scan fixtures/python-basic \
  --output /tmp/pcara-out --allow-partial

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
`--output` equal to the scan root is refused.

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

### Prerequisites
- Docker and Docker Compose
- Git

### Development Setup

1. Clone the repository:
```bash
git clone <repository-url>
cd pcara
```

2. Copy environment variables:
```bash
cp .env.example .env
```

3. Edit `.env` file and add your Google Gemini API key:
```bash
GEMINI_API_KEY=your_api_key_here
```

4. Start the development environment:
```bash
docker-compose -f docker-compose.dev.yml up --build
```

5. Access the application:
- Frontend: http://localhost:3001
- API Gateway: http://localhost:8081
- ChromaDB: http://localhost:8001

### Services

The application consists of several containerized services:

- **Frontend**: React.js application with Material-UI for user interface
- **API Gateway**: FastAPI backend handling authentication and orchestration
- **Language Analyzers**: 
  - Python Analyzer: Advanced Python code analysis
  - C# Analyzer: .NET and C# codebase analysis  
  - JavaScript Analyzer: JavaScript/TypeScript analysis with framework detection
- **Polyglot Analyzer**: Cross-language dependency and architectural analysis (PCARA's unique feature)
- **PostgreSQL**: Primary database for application data
- **Redis**: Job queue and caching for distributed analysis
- **ChromaDB**: Vector database for RAG and semantic search functionality

## Architecture

PCARA follows a microservices architecture with:
- Docker containerization for all services
- Redis-based job queue for asynchronous processing
- PostgreSQL for structured data storage
- ChromaDB for vector embeddings and semantic search
- Google Gemini API for AI-powered responses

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