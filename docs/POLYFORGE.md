# PolyForge module (`pcara polyforge`)

`pcara-polyforge` is an optional first-party module around PCARA core, alongside
`pcara-cryptosec`. It implements the first **passive** vertical slice of the
PolyForge workspace/build-graph idea for polyglot repositories: workspace and
package detection, a workspace package graph, a task graph and task planner,
affected-package analysis, agent/CI context, explanations, lockfile generation
and verification, and a GitHub Actions workflow generator.

Nothing in this slice executes repository code, task commands, package
managers, compilers, tests or analyzers. Task execution, output cache/restore
and remote cache remain future increments and must route through the opt-in
Linux gVisor worker policy (ADR-0027 / ADR-0031). The module has no dependency
on PCARA core internals and does not change `scan`, `check`, `audit` or other
existing commands.

## Commands

```sh
# Detect workspace packages as text or JSON
pcara polyforge detect [PATH] [--json]

# Emit the graph as text (default), JSON, DOT or Mermaid
pcara polyforge graph [PATH] [--format text|json|dot|mermaid] [--json]

# Plan a task in dependency order (never executes it)
pcara polyforge plan <TASK> [PATH] [--package ID_OR_NAME] [--json]

# Find affected packages from recorded changed paths or a git diff base
pcara polyforge affected [PATH] --changed FILE... [--base REF] [--task TASK] [--json]

# Stable machine-readable context for agents/CI
pcara polyforge context [PATH] [--json]

# Explain a package or task and its graph relations
pcara polyforge explain <PACKAGE_OR_TASK> [PATH] [--json]

# Write or print Forge.lock reproducibility metadata
pcara polyforge lock [PATH] [--output FILE]

# Verify Forge.lock (exit 0 match, exit 3 drift)
pcara polyforge verify-lock [PATH] [--lock FILE] [--json]

# Print or write .github/workflows/polyforge.yml (only provider: github)
pcara polyforge ci github [PATH] [--write] [--force] [--json]
```

Example against the synthetic fixture:

```sh
pcara polyforge detect fixtures/polyforge-polyglot --json
pcara polyforge graph fixtures/polyforge-polyglot --format mermaid
pcara polyforge plan build fixtures/polyforge-polyglot --json
pcara polyforge affected fixtures/polyforge-polyglot \
  --changed crates/core/src/lib.rs --task build --json
pcara polyforge lock fixtures/polyforge-polyglot --output Forge.lock
pcara polyforge verify-lock fixtures/polyforge-polyglot --lock Forge.lock
```

## `Forge.toml` (or `PolyForge.toml`)

The root config is optional. Supported sections:

```toml
[workspace]
name = "example-polyrepo"
members = ["crates/*", "apps/*"]   # relative paths / simple * and ** globs
exclude = ["target", "node_modules"]

[tools]
rust = "stable"
node = "22"

[tasks.build]
description = "Build all packages"
depends_on = ["^build"]
cmd = "optional command override"
cache = true
inputs = ["src/**"]
outputs = []
sandbox = false
network = "allowed"
env_passthrough = []

[dependencies]
"services/worker" = ["crates/core"]   # manual workspace-local dependency edge
```

`[tasks.<name>]` entries override built-in tasks of the same name and add new
manual tasks for every detected package; a task without a command and without a
built-in default is skipped with a warning diagnostic. `[package]` (`name`,
`kind`) can declare a generic package for task-only workspaces. Unknown config
fields are ignored for forward compatibility.

## Detection and graph model

- **Rust** (`Cargo.toml`): package name/version and dependencies from
  `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]` and
  `[target.*.dependencies]`; local `path` dependencies and matching workspace
  package names form edges. Default tasks: `build`, `test`, `lint`, `fmt`.
- **Node** (`package.json`): name/version, dependency groups and scripts;
  default tasks exist for the `build`, `test` and `lint` scripts when present.
- **Python** (`pyproject.toml` `[project]` or `[tool.poetry]`, otherwise
  `requirements.txt` when no other package manifest is in that directory):
  dependency names are matched against workspace package names; default tasks:
  `test`, `lint`, `fmt`.
- **Go** (`go.mod`): module path/name, `require` entries; local module matches
  form edges; default tasks: `build`, `test`, `lint`.
- **Generic** (`[package]` / task-only workspace): tasks come from `Forge.toml`.

Default directories such as `target`, `node_modules`, `.venv`, `dist`, `.git`,
`.polyforge` and `vendor`, plus configured excludes, are skipped. File walks are
bounded (50,000 candidate files) and manifest reads are capped at 2 MiB.
External/system dependencies are not listed; only workspace-local edges are
emitted.

Task dependency syntax in `depends_on`:

- `build` — the same package's `build` task;
- `^build` — the `build` task of each direct workspace dependency package;
- `//crates/api:build` — a specific package task;
- `*:test` — all packages' `test` tasks.

Cycle detection emits `PF-GRAPH-001` diagnostics; missing dependencies emit
`polyforge.task.dependency_missing` warnings. Plans still render in a
deterministic order with the diagnostics attached.

## Output contracts

JSON documents carry explicit schema-version strings:

| Command / file | `schema_version` / version |
|---|---|
| `detect --json` | `polyforge.detect.v1` |
| `graph --json` | `polyforge.graph.v1` |
| `plan --json` | `polyforge.plan.v1` |
| `affected --json` | `polyforge.affected.v1` |
| `context --json` | `polyforge.context.v1` |
| `explain --json` | `polyforge.explain.v1` |
| `Forge.lock` | `version = 1` with graph/config/package/task/tool/lockfile hashes |

`Forge.lock` records the workspace graph hash, optional `Forge.toml` hash,
package manifest hashes, task definition hashes, declared/static tools and
ecosystem lockfile hashes. `verify-lock` reports deterministic drift differences
and exits `3` on drift (`2` for usage/invalid input). The passive GitHub Actions
workflow generator checks out full history (`fetch-depth: 0`) and runs
`detect` plus a passive affected-test plan; it does not execute tasks.

## Safety and non-claims

- Passive analysis only: no task command, package manager, compiler, test,
  installer, network request or repository code is executed.
- Task execution, output cache/restore, remote cache, plugin loading and
  security analyzer wrappers (for example executing `cargo audit` or
  `npm audit`) are not enabled in this slice; future execution must use the
  ADR-0027/ADR-0031 gVisor worker policy and explicit opt-in.
- Zeros in plans are not build results; `Forge.lock` records metadata hashes,
  not a hermetic build proof. Cargo features, build scripts, procedural macros,
  package-manager resolution and dynamic dependencies are not evaluated.
- Repository code is parsed as configuration data only; no shell is invoked.
  `affected --base` invokes read-only `git diff --name-only` (no shell), or
  callers can pass recorded `--changed` paths to avoid any subprocess.
- Toolchain versions reflect `Forge.toml` and static `rust-toolchain(.toml)`
  files, not an installed toolchain probe.

## Fixture and tests

- `fixtures/polyforge-polyglot/` is a synthetic Rust + Node + Python + Go
  workspace with `Forge.toml`, path/name/manual edges and configured tasks.
- `crates/pcara-polyforge/tests/polyforge.rs` covers detection, graph formats,
  planning, cycle/missing-dependency diagnostics, affected propagation,
  lockfile round-trip/drift, workspace filters, malformed manifests and error
  paths.
- `crates/pcara-cli/tests/polyforge.rs` exercises all CLI commands, exit codes
  (including drift `3`) and workflow writing.
- `docs/POLYFORGE-TECHNICAL-SPEC.md` is the saved original PolyForge v0.2
  specification with updated Polyglot.Guru identity; external PolyForge
  product interoperability remains a separate recorded-file integration (see
  `docs/PHASE-4-AND-6-8-DECISIONS.md`).
