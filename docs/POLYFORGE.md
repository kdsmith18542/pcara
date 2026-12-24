# PolyForge module (`pcara polyforge`)

`pcara-polyforge` is an optional first-party module around PCARA core, alongside
`pcara-cryptosec`. It implements the workspace/build-graph vertical slice of
PolyForge for polyglot repositories: workspace and package detection, a
workspace package graph, a task graph and task planner, affected-package
analysis, agent/CI context, explanations, lockfile generation and verification,
a GitHub Actions workflow generator, worker-profile generation, opt-in
worker-backed task execution, deterministic cache keys, a local output cache
with hit/miss explanation, and built-in security analyzer task presets.

Discovery, planning, affected analysis, context, explain, lock, cache keys,
cache lookup/restore, cache stats/clean and analyzer presets execute no
repository code. Task execution is available only through the existing opt-in
Linux gVisor worker (ADR-0027/ADR-0031) using a validated worker profile; there
is no host or shell fallback. The local cache can skip matching tasks and
restore declared worker scratch outputs after verification. Remote cache,
plugin loading, SBOM/license/policy commands and normalized analyzer-result
import remain future increments. The module has no dependency on PCARA core
internals and does not change `scan`, `check`, `audit` or other existing
commands.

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

# Explain local cache hit/miss (optional --profile adds the worker profile digest)
pcara polyforge explain cache <TASK_ID_OR_NAME> [PATH] [--package ID_OR_NAME] \
  [--profile FILE] [--json]

# List built-in analyzer task presets (no tool runs)
pcara polyforge analyzers [--json]

# Write or print Forge.lock reproducibility metadata
pcara polyforge lock [PATH] [--output FILE]

# Verify Forge.lock (exit 0 match, exit 3 drift)
pcara polyforge verify-lock [PATH] [--lock FILE] [--json]

# Print or write .github/workflows/polyforge.yml (only provider: github)
pcara polyforge ci github [PATH] [--write] [--force] [--json]

# Generate a cryptosec-worker-profile JSON for tasks in a task plan (no execution)
pcara polyforge worker-profile <TASK> [PATH] [--package ID_OR_NAME] \
  --rootfs-sha256 HEX --sbom-sha256 HEX --archive-format tar|tar.gz \
  --reviewer NAME --review-date YYYY-MM-DD --runtime-version VERSION \
  [--runtime-sha256 HEX] [--name NAME] [--env KEY=VALUE]... \
  --output FILE [--force]

# Execute a task plan in order through the existing opt-in gVisor worker (Linux only; fail closed).
# Matching local cache entries skip execution and restore verified outputs; --no-cache bypasses the cache.
pcara polyforge run <TASK> [PATH] [--package ID_OR_NAME] \
  --profile FILE --image FILE [--output DIR] [--runsc FILE] \
  [--dependency NAME=FILE]... [--no-cache] [--json]

# Compute deterministic cache-key components for a plan (no execution)
pcara polyforge cache <TASK> [PATH] [--package ID_OR_NAME] [--profile FILE] [--json]

# Show local cache metadata/size (also spelled `cache stats`)
pcara polyforge cache stats [PATH] [--json]
pcara polyforge cache-stats [PATH] [--json]

# Remove the local cache directory only
pcara polyforge clean [PATH] [--json]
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

[cache]
enabled = true              # default true
path = ".polyforge/cache"   # relative, workspace-confined; default shown
mode = "local"              # only local is supported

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
built-in default is skipped with a warning diagnostic. `argv` is the explicit
argument vector used by worker profile generation/execution; a configured
`cmd` without `argv` does not inherit a built-in `argv` (shell commands are
refused by worker execution). `outputs` are explicit worker-scratch relative
paths (plain `A-Za-z0-9._-/` segments) used for caching. `[package]` (`name`,
`kind`) can declare a generic package for task-only workspaces. Unknown config
fields are ignored for forward compatibility.

Built-in `audit` tasks are added for Rust (`cargo audit`), Node
(`npm audit --json`), Python (`pip-audit`) and Go (`govulncheck ./...`). They
are explicit-argv tasks with `cache = false`, `sandbox = true` and
`network = "none"`, and can be listed with `pcara polyforge analyzers`. They
run only through the worker route (like any task); because worker network is
`none`, the analyzer and its vulnerability database must be present in the
pinned toolchain image or supplied as a verified dependency archive.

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
| `explain cache --json` | `polyforge.cache-explain.v1` |
| `cache --json` | `polyforge.cache.v1` |
| `cache stats --json` / `cache-stats --json` | `polyforge.cache-stats.v1` |
| `clean --json` | `polyforge.cache-clean.v1` |
| `analyzers --json` | `polyforge.analyzers.v1` |
| `run --json` / `polyforge-out/run.json` | `polyforge.run.v1` |
| `Forge.lock` | `version = 1` with graph/config/package/task/tool/lockfile hashes |

`Forge.lock` records the workspace graph hash, optional `Forge.toml` hash,
package manifest hashes, task definition hashes, declared/static tools and
ecosystem lockfile hashes. `verify-lock` reports deterministic drift differences
and exits `3` on drift (`2` for usage/invalid input). The passive GitHub Actions
workflow generator checks out full history (`fetch-depth: 0`) and runs
`detect` plus a passive affected-test plan; it does not execute tasks.

## Task execution, cache keys and analyzer routes

- **Task execution** is available only through the existing ADR-0027/ADR-0031
  gVisor worker path: `polyforge run` loads a validated
  `cryptosec-worker-profile`, runs planned tasks in order by matching each
  task id to `worker_command_id(task_id)` (`pf-<16 hex>`), and fails closed
  when the profile command is absent, the platform is not Linux x86_64, gVisor
  or required privileges/cgroup controls are unavailable, or any task ends
  failed/killed/timed-out. There is no host or shell fallback.
- **Profile generation** (`polyforge worker-profile`) creates a profile
  allow-listing only the planned tasks' explicit `argv` (tasks with only a
  shell-style `cmd` and no `argv` are refused). It requires operator-supplied
  pinned image/SBOM hashes, reviewer/date, runtime version and env; limits are
  within ADR-0031 ceilings (4 CPUs, 4096 MB memory, 512 PIDs, 3072 MB scratch,
  4 MiB stdout/stderr, 900s wall). The operator must still provide the pinned
  image archive and run on a Linux/gVisor host.
- **Analyzer wrappers** are built-in explicit-argv `audit` tasks for Rust,
  Node, Python and Go (`pcara polyforge analyzers` lists them), plus custom
  explicit-`argv` analyzer tasks in `Forge.toml`. They are planned, profiled
  and run through the same worker route; normalizing their JSON into PolyForge
  diagnostics and SBOM/license/policy commands are future increments.
- **Cache keys** (`polyforge cache`) are deterministic metadata hashes of the
  task definition, input-file contents matched by task `inputs`, config hash,
  static tool versions, ecosystem lockfile hashes, workspace graph hash and
  (for `run` and `cache --profile`) the validated worker profile digest.
- **Local cache** (`.polyforge/cache/tasks/<sha256>/entry.json` plus
  `outputs/...`) is enabled only when cache is globally enabled, `task.cache =
  true` and the task declares explicit `outputs`. After a successful worker
  run, declared outputs are copied into the cache only if the worker collected
  every declared output; entries are stored atomically. On a hit, all blobs
  are re-verified by size and SHA-256, restored into the task's
  `polyforge-out/<command-id>/outputs/` via a temporary sibling swap, and the
  task is skipped (no worker start); `cache-hit.json` marks the restored hit.
  Corrupt entries are treated as misses and repaired on the next successful
  run. `explain cache` reports the key, changed key components and changed
  input files relative to the most recent entry; `cache stats`/`cache-stats`
  reports entry metadata/size; `clean` removes only the validated local cache
  directory. `--no-cache` bypasses cache lookup/population. Cache entries are
  local; remote cache is not enabled yet.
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
  lockfile round-trip/drift, workspace filters, malformed manifests, error
  paths, analyzer presets, worker-profile generation, deterministic cache keys,
  local cache store/restore/corruption/repair, cache explain/stats/clean and
  invalid cache configuration.
- `crates/pcara-cli/tests/polyforge.rs` exercises all CLI commands, exit codes
  (including drift `3`), workflow writing, worker-profile validation, cache
  key/profile commands, analyzer listing, cache stats/explain/clean, a cache-hit
  `run` that restores outputs without a worker, and fail-closed run guardrails.
- `docs/POLYFORGE-TECHNICAL-SPEC.md` is the saved original PolyForge v0.2
  specification with updated Polyglot.Guru identity; external PolyForge
  product interoperability remains a separate recorded-file integration (see
  `docs/PHASE-4-AND-6-8-DECISIONS.md`).
