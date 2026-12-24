# PolyForge Technical Specification

**Project:** PolyForge  
**Platform / Brand:** Polyglot.Guru (original v0.2 text said PolyRepo Solutions; updated 2026-12-24)  
**Suggested Domain:** `polyglot.guru` (already live; original v0.2 text said `polyrepo.solutions`)  
**Former Working Name:** CargoForge  
**Document Version:** v0.2 — Updated Gap-Checked Specification (saved in PCARA docs 2026-12-24)  
**Status:** Architecture + MVP Build Plan (technical content unverified against current PolyForge code; may be stale)  
**Primary Language:** Rust  
**Primary Audience:** Developers, solo builders, small teams, CI-heavy projects, AI-assisted coding workflows, and maintainers of polyglot repositories.

> **PCARA save/revision note (2026-12-24):** This is the original PolyForge
> Technical Specification v0.2 supplied by the owner, saved here for reference.
> Known stale identity details were updated on the owner's instruction: the live
> domain is `polyglot.guru` (not `polyrepo.solutions`) and brand references were
> updated from PolyRepo Solutions to Polyglot.Guru. The technical contents
> below have not been checked against a current PolyForge repository (none was
> present in this workspace or the owner's GitHub repositories on 2026-12-24).
> There is no PCARA import/export contract in this spec; PCARA's Phase 4
> recorded-file mapping and integration decisions are in
> [`PHASE-4-AND-6-8-DECISIONS.md`](PHASE-4-AND-6-8-DECISIONS.md). Treat brand,
> schema examples and commands as potentially stale until verified against the
> current PolyForge project.

---

## 1. Executive Summary

PolyForge is a Rust-native build, dependency, task, cache, and repository intelligence tool for modern polyglot codebases.

The original idea was “CargoForge”: a Cargo-inspired orchestrator for multi-language projects. The new public direction should avoid the word “Cargo” to prevent confusion with Rust’s official Cargo package manager. The recommended public identity is:

> **PolyForge by Polyglot.Guru — one graph for every language in your repo.**

PolyForge should help developers answer:

```text
What projects exist in this repo?
What depends on what?
What needs to build first?
What tests are affected by this change?
What can be cached?
Why did this task run?
Why did this cache miss?
What should a coding agent understand before editing this repo?
```

The first version should not attempt to replace Cargo, npm, pnpm, uv, Go modules, Bazel, Nix, Turborepo, Nx, or CI platforms. Instead, PolyForge should wrap and coordinate existing tools through a clean graph, task, cache, and explanation layer.

The MVP should prove this loop:

```text
detect workspace → build graph → plan tasks → execute locally → cache outputs → explain decisions → export JSON for agents/CI
```

---

## 2. Product Positioning

### 2.1 Brand Hierarchy

Recommended structure:

```text
Company / platform:
  Polyglot.Guru

Main product:
  PolyForge

CLI:
  polyforge

Website:
  polyglot.guru
```

Optional future product family:

```text
PolyForge Core       CLI and local build graph engine
PolyForge Cloud      remote cache, team dashboards, CI reports
PolyForge Studio     visual repo graph and build inspector
PolyForge Agent API  repo context and task planning for coding agents
```

### 2.2 Primary Pitch

> **PolyForge is a Rust-native build graph, cache, and task orchestrator for polyglot repositories.**

### 2.3 Short Taglines

```text
One graph. Every language.
Cargo-like clarity for polyglot repos.
Build, test, cache, and explain your whole workspace.
Make polyglot repos understandable.
The repo graph your CI and coding agents can trust.
```

### 2.4 What PolyForge Is

PolyForge is:

- A workspace detector.
- A polyglot package graph builder.
- A task planner.
- A local task runner.
- A cache key generator.
- A local build cache.
- An affected-package analyzer.
- A lockfile/reproducibility metadata generator.
- A CI helper.
- A JSON-first repo intelligence API.
- A foundation for future remote cache and SaaS dashboards.

### 2.5 What PolyForge Is Not Initially

PolyForge v0.1 should not be:

- A full Bazel replacement.
- A Nix replacement.
- A package manager.
- A package registry.
- A compiler.
- A cloud CI platform.
- A Kubernetes deployment tool.
- A custom dependency resolver for all languages.
- A remote execution platform.
- A plugin marketplace.

---

## 3. Problem Statement

Modern repositories are increasingly polyglot:

```text
Rust backend
Node frontend
Python scripts
Go services
Docker images
CI pipelines
generated code
shared schemas
local tools
```

This creates several recurring problems:

1. No single graph of the repo.
2. CI runs too much work.
3. Developers do not know which tests matter.
4. Build caches are language-specific and fragmented.
5. Repo onboarding is slow.
6. Coding agents lack stable project context.
7. Cross-language dependency impact is hard to understand.
8. Toolchain drift breaks reproducibility.
9. Security/license reporting is scattered.
10. Monorepo tools are often too heavy for small teams.

PolyForge should solve the middle ground:

> More organized than shell scripts and ad-hoc CI, but easier to adopt than Bazel/Nix.

---

## 4. Core Value Proposition

PolyForge should provide value in three stages.

### 4.1 Immediate Value

```text
polyforge detect
polyforge graph
polyforge build
polyforge test
polyforge affected --since main
```

Developers quickly see what is in their repo and what needs to run.

### 4.2 Repeat-Use Value

```text
polyforge cache stats
polyforge explain cache //api:build
polyforge explain affected //web --since main
```

Developers save time through caching and explanation.

### 4.3 Advanced Value

```text
polyforge graph --json
polyforge plan build --json
polyforge diagnostics --json
polyforge sbom
polyforge policy check
```

CI systems and coding agents use PolyForge as the source of truth for repo structure.

---

## 5. Target Users

| User | Pain | PolyForge Value |
|---|---|---|
| Solo dev with many projects | Hard to remember repo structure | Detect, graph, explain |
| Small teams | CI runs too much | Affected builds/tests |
| Rust + web developers | Rust backend + Node frontend friction | Unified graph/tasks |
| AI-assisted developers | Agents break imports/builds | Stable JSON repo context |
| Open-source maintainers | Contributor onboarding is slow | Graph/docs/task explanation |
| DevOps-light teams | Need CI speed without Bazel complexity | Local cache + CI generator |

Secondary users:

```text
monorepo teams
template maintainers
framework authors
consultants
course creators
internal tools teams
developer productivity engineers
```

---

## 6. Competitive Landscape

| Tool | Strength | Gap PolyForge Can Target |
|---|---|---|
| Bazel | Hermetic builds, scale | Heavy setup, steep learning curve |
| Nix | Reproducible environments | Hard for average teams |
| Turborepo | JS monorepo speed | JS-first |
| Nx | Rich monorepo tooling | JS/enterprise-heavy |
| Pants | Polyglot builds | More complex adoption |
| Earthly | Containerized builds | Different workflow |
| Make | Universal | Weak graph/caching/intelligence |
| Cargo | Excellent Rust UX | Rust-only |
| GitHub Actions | CI platform | Not local graph intelligence |

PolyForge should not compete by claiming to be more powerful than Bazel. It should compete by being:

```text
simpler
local-first
polyglot
Rust-fast
CI-friendly
agent-friendly
easy to adopt incrementally
```

The wedge:

> **A build graph and cache tool small teams can actually adopt.**

---

## 7. MVP Scope

### 7.1 MVP Required Features

PolyForge v0.1 should support:

```text
workspace discovery
package/project detection
package dependency graph
task graph
manual task definitions
local task execution
parallel scheduling
local file-based cache
affected-project calculation
stable JSON graph export
explain command
basic lockfile/reproducibility metadata
GitHub Actions helper
```

### 7.2 First Supported Ecosystems

| Priority | Ecosystem | Detection |
|---:|---|---|
| 1 | Rust | `Cargo.toml`, `Cargo.lock` |
| 2 | Node | `package.json`, `pnpm-lock.yaml`, `package-lock.json`, `yarn.lock` |
| 3 | Python | `pyproject.toml`, `uv.lock`, `requirements.txt` |
| 4 | Go | `go.mod`, `go.work` |
| 5 | Generic | `Forge.toml` explicit tasks |

### 7.3 Explicit MVP Non-Goals

Do not include in v0.1:

```text
remote execution
distributed runners
cloud dashboard
remote cache
plugin marketplace
WASM plugin ABI
full sandboxing
custom package registry
deep C/C++ support
full language dependency resolver replacement
```

---

## 8. Recommended Repository Layout

```text
polyforge/
├── Cargo.toml
├── README.md
├── LICENSE
├── Forge.toml.example
├── crates/
│   ├── polyforge-cli/
│   ├── polyforge-core/
│   ├── polyforge-config/
│   ├── polyforge-detect/
│   ├── polyforge-exec/
│   ├── polyforge-cache/
│   ├── polyforge-lock/
│   ├── polyforge-policy/
│   ├── polyforge-json/
│   └── polyforge-testkit/
├── examples/
│   ├── rust-only/
│   ├── rust-node/
│   ├── rust-python-go/
│   └── generic-tasks/
├── tests/
│   ├── detection.rs
│   ├── graph.rs
│   ├── execution.rs
│   ├── cache.rs
│   └── affected.rs
└── docs/
    ├── architecture.md
    ├── config-schema.md
    ├── caching.md
    ├── lockfile.md
    ├── ci.md
    ├── agent-api.md
    ├── security.md
    └── roadmap.md
```

---

## 9. Configuration Design

### 9.1 Config File

Use:

```text
Forge.toml
```

Reason: short, memorable, not Rust-Cargo-specific.

Optional compatibility alias:

```text
PolyForge.toml
```

Avoid `CargoForge.toml` for public branding.

### 9.2 Root Config Example

```toml
[workspace]
name = "example-polyrepo"
members = ["apps/*", "crates/*", "packages/*", "services/*"]
exclude = ["target", "node_modules", ".venv", "dist"]

[tools]
rust = "stable"
node = "22"
python = "3.12"
go = "1.23"

[cache]
enabled = true
path = ".polyforge/cache"
mode = "local"

[policy]
require_lockfiles = true
license_policy = "warn"
security_policy = "warn"

[tasks.build]
description = "Build all packages"
depends_on = ["^build"]
cache = true

[tasks.test]
description = "Run all tests"
depends_on = ["build"]
cache = true
```

### 9.3 Package-Level Override

```toml
[package]
name = "api"
kind = "rust"

[tasks.build]
cmd = "cargo build -p api"
inputs = ["src/**", "Cargo.toml"]
outputs = ["target/debug/api"]

[tasks.test]
cmd = "cargo test -p api"
inputs = ["src/**", "tests/**", "Cargo.toml"]
outputs = []
```

### 9.4 Auto-Detection Without Config

PolyForge should work even without `Forge.toml`.

Detection rules:

```text
Cargo.toml             → Rust package
package.json           → Node package
pyproject.toml         → Python package
go.mod                 → Go module
Makefile               → generic task source
Dockerfile             → artifact metadata only
```

---

## 10. Internal Data Model

### 10.1 Workspace

```rust
pub struct Workspace {
    pub root: PathBuf,
    pub config: ForgeConfig,
    pub packages: Vec<Package>,
    pub graph: WorkspaceGraph,
}
```

### 10.2 Package

```rust
pub struct Package {
    pub id: PackageId,
    pub name: String,
    pub root: PathBuf,
    pub manifest_path: PathBuf,
    pub language: LanguageKind,
    pub dependencies: Vec<DependencyEdge>,
    pub tasks: Vec<Task>,
}
```

### 10.3 Task

```rust
pub struct Task {
    pub id: TaskId,
    pub package_id: PackageId,
    pub name: String,
    pub command: CommandSpec,
    pub inputs: Vec<InputPattern>,
    pub outputs: Vec<OutputPattern>,
    pub env: BTreeMap<String, String>,
    pub cache_policy: CachePolicy,
}
```

### 10.4 Dependency Edge

```rust
pub struct DependencyEdge {
    pub from: PackageId,
    pub to: PackageId,
    pub kind: DependencyKind,
}

pub enum DependencyKind {
    Build,
    Runtime,
    Dev,
    Test,
    Tool,
    Generated,
    Unknown,
}
```

---

## 11. Graph System

PolyForge’s central product is the graph.

Graph types:

```text
PackageGraph
TaskGraph
AffectedGraph
ToolchainGraph
CacheGraph
PolicyGraph
```

Required exports:

```bash
polyforge graph --json
polyforge graph --format dot
polyforge graph --format mermaid
```

JSON should be stable and versioned.

Example:

```json
{
  "schema_version": "polyforge.graph.v1",
  "workspace": "example",
  "packages": [],
  "edges": [],
  "tasks": []
}
```

### Gap Check

Potential gap:

> Polyglot dependencies are not always explicit.

Examples:

```text
Rust backend imports generated TS schemas.
Node frontend depends on OpenAPI output.
Python script generates Rust code.
Docker image depends on multiple packages.
```

Mitigation:

Support manual dependency declarations.

```toml
[package.dependencies]
generated_api = "../generated/openapi.json"

[tasks.codegen]
cmd = "just codegen"
outputs = ["generated/openapi.json"]
```

---

## 12. Task Planning and Execution

### 12.1 Task Dependency Syntax

```text
build         current package build task
^build        build task of dependency packages
//api:build   specific package task
*:test        all test tasks
```

### 12.2 Scheduler

v0.1 scheduler:

```text
topological sort
parallel ready queue
--jobs N
fail-fast by default
--keep-going option
stable log ordering when possible
```

### 12.3 Logs

Output should be readable:

```text
[//crates/core:build] Compiling...
[//apps/web:test] PASS
[//services/api:test] FAIL
```

### 12.4 Execution Gap Check

Potential gap:

> Some commands are non-deterministic or have side effects.

Mitigation:

Each task should support:

```toml
cache = true
sandbox = false
network = "allowed"
env_passthrough = ["RUST_LOG"]
```

In v0.1, PolyForge should warn when a cacheable task has no inputs/outputs declared.

---

## 13. Caching Model

### 13.1 Philosophy

Cache correctness is more important than cache speed.

Start conservative.

Hash:

```text
task command
task environment
input file contents
toolchain versions
language lockfiles
Forge.toml
PolyForge version
workspace graph hash
```

### 13.2 Cache Key Format

```text
polyforge-cache-v1:
  package_id
  task_name
  command_hash
  env_hash
  toolchain_hash
  input_hash
  lockfile_hash
  config_hash
```

### 13.3 Local Cache Layout

```text
.polyforge/cache/
├── blobs/
├── tasks/
├── metadata/
└── logs/
```

### 13.4 Cache Explain

Required command:

```bash
polyforge explain cache //api:build
```

Example output:

```text
Cache miss for //api:build

Changed:
  crates/api/src/routes.rs

Unchanged:
  command
  toolchain
  lockfile
  env
```

### 13.5 Cache Gap Check

Potential gap:

> Output restoration can corrupt working directories if outputs are too broad.

Mitigation:

- Require explicit outputs for cache restore.
- Do not cache tasks with unknown outputs unless user opts in.
- Warn on outputs outside package root.
- Use atomic restore into temporary dir, then rename.

---

## 14. Lockfile and Reproducibility

### 14.1 `Forge.lock`

PolyForge should not replace ecosystem lockfiles. It should record and verify them.

Record:

```text
PolyForge version
workspace graph hash
package manifest hashes
language lockfile hashes
toolchain versions
task definition hashes
policy hash
```

Example:

```toml
version = 1
polyforge_version = "0.1.0"

[[packages]]
id = "crates/api"
name = "api"
language = "rust"
manifest_hash = "sha256:..."
lockfile_hash = "sha256:..."

[[tools]]
name = "rust"
version = "1.88.0"
source = "rustup"

[[tasks]]
id = "//crates/api:build"
definition_hash = "sha256:..."
```

### 14.2 Reproducibility Modes

```text
default   warn when lock/toolchain info is missing
strict    fail when lock/toolchain info is missing
future    hermetic/sandboxed mode
```

### 14.3 Gap Check

Potential gap:

> “Reproducible” can be overclaimed.

Mitigation:

Use explicit statuses:

```text
reproducibility: unknown
reproducibility: best-effort
reproducibility: strict
reproducibility: hermetic-future
```

Do not claim hermetic builds in v0.1.

---

## 15. Language Adapters

### 15.1 Adapter Trait

```rust
pub trait LanguageAdapter {
    fn name(&self) -> &'static str;
    fn detect(&self, root: &Path) -> Result<Vec<PackageCandidate>>;
    fn load_package(&self, manifest: &Path) -> Result<Package>;
    fn default_tasks(&self, package: &Package) -> Vec<Task>;
    fn dependency_edges(&self, package: &Package) -> Vec<DependencyEdge>;
}
```

### 15.2 Rust Adapter

Detect:

```text
Cargo.toml
Cargo.lock
workspace members
```

Default tasks:

```text
build → cargo build -p <pkg>
test  → cargo test -p <pkg>
lint  → cargo clippy -p <pkg>
fmt   → cargo fmt --check
```

### 15.3 Node Adapter

Detect:

```text
package.json
pnpm-workspace.yaml
package-lock.json
pnpm-lock.yaml
yarn.lock
```

Default tasks:

```text
build → package script build
test  → package script test
lint  → package script lint
```

### 15.4 Python Adapter

Detect:

```text
pyproject.toml
uv.lock
requirements.txt
poetry.lock
```

Default tasks:

```text
test → uv run pytest
lint → uv run ruff check
fmt  → uv run ruff format --check
```

### 15.5 Go Adapter

Detect:

```text
go.mod
go.work
```

Default tasks:

```text
build → go build ./...
test  → go test ./...
lint  → golangci-lint run, if installed
```

### 15.6 Adapter Gap Check

Potential gap:

> Some package managers have complex workspace behavior.

Mitigation:

Start by detecting packages and tasks. Do not attempt full dependency solving in v0.1. Use ecosystem tools as truth.

---

## 16. Agent-Friendly Design

PolyForge should be designed for coding agents from day one.

### 16.1 JSON Commands

Every core command should support `--json`:

```bash
polyforge graph --json
polyforge plan build --json
polyforge affected --json
polyforge explain //api:test --json
polyforge diagnostics --json
```

### 16.2 Diagnostic Format

```json
{
  "code": "PF-GRAPH-001",
  "severity": "error",
  "message": "cycle detected in task graph",
  "primary": {
    "package": "api",
    "task": "build"
  },
  "related": [],
  "suggestions": []
}
```

### 16.3 Agent Context Command

Add:

```bash
polyforge context --json
```

Output:

```text
workspace summary
package graph
task graph
important files
known commands
toolchain info
recent diagnostics
```

### 16.4 Gap Check

Potential gap:

> Agent APIs become unstable if JSON schemas are not versioned.

Mitigation:

All machine-readable output must include:

```json
{
  "schema_version": "polyforge.context.v1"
}
```

---

## 17. Security and Supply Chain

### 17.1 Security Commands

```bash
polyforge audit
polyforge licenses
polyforge sbom
polyforge policy check
```

### 17.2 Integrations

Rust:

```text
cargo audit
cargo deny
```

Node:

```text
npm audit
pnpm audit
```

Python:

```text
pip-audit
uv integration when available
```

Go:

```text
govulncheck
```

### 17.3 SBOM

Target:

```text
CycloneDX JSON first
SPDX later
```

### 17.4 Policy Config

```toml
[policy.licenses]
allow = ["MIT", "Apache-2.0", "BSD-3-Clause"]
deny = ["GPL-3.0"]

[policy.vulnerabilities]
fail_on = "critical"
warn_on = "medium"

[policy.scripts]
allow_postinstall = false
```

### 17.5 Gap Check

Potential gap:

> Security wrappers produce inconsistent severity formats.

Mitigation:

Normalize all tool output into PolyForge diagnostics.

---

## 18. CI Integration

### 18.1 GitHub Actions Generator

Command:

```bash
polyforge ci github --write
```

Generated workflow:

```yaml
name: PolyForge CI

on:
  pull_request:
  push:
    branches: [main]

jobs:
  polyforge:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - name: Install PolyForge
        run: cargo install polyforge
      - name: Detect
        run: polyforge detect
      - name: Build affected
        run: polyforge affected --base origin/main --run build
      - name: Test affected
        run: polyforge affected --base origin/main --run test
```

### 18.2 CI Outputs

```text
JSON summary
Markdown summary
task timings
cache hits/misses
affected package list
diagnostics
```

### 18.3 Gap Check

Potential gap:

> GitHub Actions checkout depth may be too shallow for affected analysis.

Mitigation:

Generated workflow should include `fetch-depth: 0`.

---

## 19. Plugin System

Do not build the full plugin system first.

### 19.1 v0.1

```text
built-in adapters only
generic shell tasks
```

### 19.2 v0.2

Manifest-only plugins:

```toml
[plugin]
name = "cmake"
version = "0.1.0"

[detect]
files = ["CMakeLists.txt"]

[tasks.build]
cmd = "cmake --build build"
```

### 19.3 v0.3+

WASM plugins using WASI/component model.

### 19.4 Gap Check

Potential gap:

> Plugins can become a security risk.

Mitigation:

- No arbitrary code execution during detection by default.
- Plugin permissions.
- Signed plugin manifests later.
- WASM over dynamic libraries.

---

## 20. Web UI and SaaS Strategy

### 20.1 Do Not Build SaaS First

The open-source CLI must be useful before SaaS exists.

### 20.2 Future SaaS Product

Polyglot.Guru could offer:

```text
remote cache
team dashboard
dependency/security reports
CI optimization analytics
build timeline visualization
policy enforcement
repo intelligence API
agent context hosting
```

### 20.3 SaaS Architecture Later

```text
polyforge CLI
  → uploads graph/task/cache metadata
  → Polyglot.Guru API
  → dashboard, reports, remote cache
```

### 20.4 Gap Check

Potential gap:

> SaaS requires trust and privacy.

Mitigation:

- Local-only by default.
- Opt-in upload.
- Redaction rules.
- Self-hosted option later.
- Never upload source code unless explicitly enabled.

---

## 21. Monetization Strategy

### 21.1 Low-Startup Monetization

Start with:

```text
open-source CLI
paid Pro desktop/hosted dashboard later
paid remote cache later
paid team reports later
sponsorships/support later
```

### 21.2 Suggested Tiers

```text
Free:
  CLI
  local graph
  local cache
  affected builds
  JSON outputs

Pro:
  visual graph
  repo health reports
  AI-agent context packs
  local desktop dashboard

Team:
  remote cache
  CI analytics
  policy reports
  build trend reports
  shared dashboards

Enterprise:
  self-hosted
  SSO
  custom policy packs
  support
```

### 21.3 No-Cold-Selling Growth

```text
GitHub
Hacker News
Reddit dev communities
YouTube demos
blog posts
polyglot repo examples
CI speed comparison posts
agent workflow demos
```

---

## 22. Rust Stack

Recommended initial dependencies:

```toml
[dependencies]
anyhow = "1"
thiserror = "1"
clap = { version = "4", features = ["derive"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
toml = "0.8"
tokio = { version = "1", features = ["full"] }
petgraph = "0.6"
walkdir = "2"
globset = "0.4"
ignore = "0.4"
sha2 = "0.10"
hex = "0.4"
tracing = "0.1"
tracing-subscriber = "0.3"
camino = "1"
```

Optional later:

```toml
sqlx = { version = "0.8", features = ["sqlite", "runtime-tokio"] }
tonic = "0.12"
wasmtime = "latest-compatible"
```

---

## 23. Development Roadmap

### Phase 0 — Brand and Repo Bootstrap

Duration: 2–3 days

Deliver:

```text
PolyForge name finalized
polyglot.guru landing page (already live)
README
LICENSE
Rust workspace
CLI skeleton
CI
Forge.toml schema draft
```

Acceptance:

```text
cargo build --workspace passes
cargo test --workspace passes
polyforge --help works
```

### Phase 1 — Detection and Graph

Duration: 1–2 weeks

Deliver:

```text
workspace discovery
Rust adapter
Node adapter
Python adapter
Go adapter
generic adapter
package graph
JSON/DOT/Mermaid export
```

Commands:

```bash
polyforge detect
polyforge graph
polyforge graph --json
polyforge graph --format mermaid
polyforge explain package //api
```

Acceptance:

```text
PolyForge can scan a mixed Rust/Node/Python/Go repo and emit a stable package graph.
```

### Phase 2 — Task Planning and Execution

Duration: 1–2 weeks

Deliver:

```text
task model
default tasks
task graph
parallel scheduler
log prefixing
fail-fast / keep-going
```

Commands:

```bash
polyforge build
polyforge test
polyforge run //api:build
polyforge plan build --json
```

Acceptance:

```text
PolyForge runs tasks in dependency order across a polyglot repo.
```

### Phase 3 — Local Cache

Duration: 1–2 weeks

Deliver:

```text
input hashing
toolchain hashing
task definition hashing
output restore
cache stats
cache explain
```

Commands:

```bash
polyforge cache stats
polyforge explain cache //api:build
polyforge clean
```

Acceptance:

```text
Repeated builds skip unchanged tasks and explain cache hits/misses.
```

### Phase 4 — Affected Projects

Duration: 1 week

Deliver:

```text
Git diff integration
affected package detection
dependent propagation
affected task planning
```

Commands:

```bash
polyforge affected --since main
polyforge affected --since main --run test
```

Acceptance:

```text
Only changed and impacted packages run.
```

### Phase 5 — Lockfile and Reproducibility

Duration: 1–2 weeks

Deliver:

```text
Forge.lock
toolchain records
manifest hash records
language lockfile hash records
strict mode
```

Commands:

```bash
polyforge lock
polyforge verify-lock
polyforge build --strict
```

Acceptance:

```text
PolyForge detects drift between workspace state and Forge.lock.
```

### Phase 6 — Security/SBOM MVP

Duration: 1–2 weeks

Deliver:

```text
audit wrappers
license report
CycloneDX SBOM
policy check
```

Commands:

```bash
polyforge audit
polyforge licenses
polyforge sbom --format cyclonedx
polyforge policy check
```

Acceptance:

```text
PolyForge generates useful security/dependency reports.
```

### Phase 7 — Agent and CI Polish

Duration: 1–2 weeks

Deliver:

```text
stable JSON diagnostics
GitHub Actions generator
Markdown summary
machine-readable task plans
agent context command
```

Commands:

```bash
polyforge diagnostics --json
polyforge context --json
polyforge ci github --write
polyforge summary --format markdown
```

Acceptance:

```text
CI and coding agents can use PolyForge without scraping terminal output.
```

### Phase 8 — Remote Cache Prototype

Duration: later

Deliver:

```text
S3-compatible cache
HTTP cache server
auth
push/pull policies
cache eviction
```

Do not start until local cache is trusted.

---

## 24. MVP Demo

Create:

```text
examples/polyglot-demo/
├── crates/core/Cargo.toml
├── apps/web/package.json
├── services/api/pyproject.toml
├── tools/worker/go.mod
└── Forge.toml
```

Demo script:

```bash
polyforge detect
polyforge graph --format mermaid
polyforge build
polyforge test
polyforge cache stats
touch crates/core/src/lib.rs
polyforge affected --since HEAD~1
polyforge affected --since HEAD~1 --run test
polyforge explain cache //crates/core:build
polyforge graph --json
```

This demo should be the main launch proof.

---

## 25. Gap-Checked Risk Register

| Risk | Severity | Mitigation |
|---|---:|---|
| Name confused with Cargo | High | Public name PolyForge, not CargoForge |
| Trying to replace Bazel too early | High | Wrap tools first; local graph/cache MVP |
| Cache incorrectness | High | Conservative hashing, explicit outputs, cache explain |
| Overly broad language support | Medium | Start Rust/Node/Python/Go only |
| Plugin security | Medium | Built-in adapters first, WASM plugins later |
| JSON instability | Medium | Version all schemas |
| Reproducibility overclaiming | Medium | Default/strict/hermetic-future modes |
| SaaS privacy concerns | Medium | Local-first, opt-in metadata upload |
| CI affected analysis fails with shallow clone | Low | Generate checkout with fetch-depth 0 |
| Too much config | Medium | Auto-detect first, config overrides later |

---

## 26. Definition of Done for v0.1

PolyForge v0.1 is complete when:

```text
fresh clone builds
CLI help works
mixed Rust/Node/Python/Go repo is detected
package graph is emitted as text and JSON
task graph is built
build/test tasks run in dependency order
local cache works
cache hits/misses are explainable
affected packages are calculated from Git diffs
Forge.lock records reproducibility metadata
GitHub Actions example exists
polyglot demo repo exists
docs explain config, caching, graph, and adapters
```

---

## 27. Recommended First GitHub Issues

### P0

1. Initialize Rust workspace.
2. Create `polyforge-cli`.
3. Add `Forge.toml` parser.
4. Add workspace discovery.
5. Add Rust adapter.
6. Add Node adapter.
7. Add Python adapter.
8. Add Go adapter.
9. Add package graph model.
10. Add `polyforge graph --json`.

### P1

1. Add task model.
2. Add task scheduler.
3. Add `build` command.
4. Add `test` command.
5. Add local cache.
6. Add cache explain.
7. Add affected calculation.
8. Add `Forge.lock`.

### P2

1. Add audit wrappers.
2. Add license report.
3. Add SBOM output.
4. Add GitHub Actions generator.
5. Add agent context command.
6. Add graph viewer later.

---

## 28. Final Recommendation

PolyForge should be built as a practical, local-first developer tool before it becomes a SaaS platform.

The strongest v0.1 promise is:

> **Detect a messy polyglot repo, build a graph, run tasks in order, cache safely, explain everything, and export stable JSON for CI and coding agents.**

If PolyForge does that well, `polyglot.guru` can become a credible platform around repo intelligence, CI acceleration, remote cache, and agent-ready project automation.

The brand should avoid Cargo confusion:

```text
Public name: PolyForge
Platform: Polyglot.Guru
Domain: polyglot.guru
CLI: polyforge
Config: Forge.toml
```
