# PolyForge module (`pcara polyforge`)

`pcara-polyforge` is an optional first-party module around PCARA core, alongside
`pcara-cryptosec`. It implements the workspace/build-graph vertical slice of
PolyForge for polyglot repositories: workspace and package detection, a
workspace package graph, a task graph and task planner, affected-package
analysis, agent/CI context, explanations, lockfile generation and verification,
a GitHub Actions workflow generator, worker-profile generation, opt-in
worker-backed task execution, deterministic cache keys, a local output cache
with hit/miss explanation, an opt-in HTTP remote cache prototype with a
bearer-token server plus an S3-compatible client backend, built-in security
analyzer task presets, normalized
analyzer output, license reports, a CycloneDX 1.7 SBOM, policy checks,
versioned diagnostics/summary commands and manifest-only plugins.

Discovery, planning, affected analysis, context, explain, diagnostics, summary,
lock, cache keys, cache lookup/restore, cache stats/clean, analyzer presets and
normalization, license/SBOM/policy reporting, manifest-only plugin loading and
audit planning execute no repository code. Task execution is available only
through the existing opt-in Linux gVisor worker (ADR-0027/ADR-0031) using a
validated worker profile; there is no host or shell fallback. The local cache
can skip matching tasks and restore declared worker scratch outputs after
verification. The optional remote cache is a local/shared HTTP(S) prototype
(`cache-server` plus `[cache.remote]`) that requires an explicit bearer token
from an environment variable and re-verifies every remote blob before storing it
locally (`backend = "http"`) or signs path-style S3-compatible requests with
AWS Signature Version 4 (`backend = "s3"`); `run` records remote errors without
bypassing worker-only execution. WASM/dynamic plugin execution, hosted cache
services and other future product integrations remain unimplemented. The module
has no dependency on
PCARA core internals and does not change `scan`, `check`, `audit` or other
existing commands.

## Commands

```sh
# Detect workspace packages as text or JSON
pcara polyforge detect [PATH] [--json]

# Emit the graph as text (default), JSON, DOT or Mermaid
pcara polyforge graph [PATH] [--format text|json|dot|mermaid] [--json]

# Plan a task in dependency order (never executes it); TASK may be a name or //pkg:task id
pcara polyforge plan <TASK> [PATH] [--package ID_OR_NAME] [--json]

# Find affected packages from recorded changed paths or a git diff base (aliases: --since, --run)
pcara polyforge affected [PATH] --changed FILE... [--base|--since REF] [--task|--run TASK] [--json]

# Stable machine-readable context for agents/CI
pcara polyforge context [PATH] [--json]

# Explain a package or task and its graph relations
pcara polyforge explain <PACKAGE_OR_TASK> [PATH] [--json]
pcara polyforge explain package <PACKAGE> [PATH] [--json]
pcara polyforge explain task <TASK> [PATH] [--json]
pcara polyforge explain affected <PACKAGE> [PATH] --since REF [--run TASK] [--json]

# Explain local cache hit/miss (optional --profile adds the worker profile digest)
pcara polyforge explain cache <TASK_ID_OR_NAME> [PATH] [--package ID_OR_NAME] \
  [--profile FILE] [--json]

# List built-in analyzer task presets (no tool runs)
pcara polyforge analyzers [--json]

# Normalize recorded analyzer JSON (never runs the analyzer) or plan audit tasks
pcara polyforge audit normalize --tool cargo-audit|npm-audit|pip-audit|govulncheck \
  --input FILE [--output FILE]
pcara polyforge audit plan [PATH] [--package ID_OR_NAME] [--json]

# License report from static manifests plus optional recorded dependency metadata
pcara polyforge licenses [PATH] [--recorded FILE] [--json]

# CycloneDX 1.7 SBOM from static manifests/edges plus optional recorded metadata
pcara polyforge sbom [PATH] [--format cyclonedx] [--recorded FILE] [--output FILE]

# Evaluate license/vulnerability/lockfile/script policy (exit 3 on error diagnostics)
pcara polyforge policy check [PATH] [--recorded FILE] [--audit FILE]... [--json]

# Versioned diagnostics and CI/agent summary
pcara polyforge diagnostics [PATH] [--json]
pcara polyforge summary [PATH] [--format markdown|json] [--json]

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
# TASK may be a name or //pkg:task id; matching cache entries skip execution and restore verified outputs.
pcara polyforge run <TASK> [PATH] [--package ID_OR_NAME] \
  --profile FILE --image FILE [--output DIR] [--runsc FILE] \
  [--dependency NAME=FILE]... [--no-cache] [--strict] [--json]

# Spec aliases for built-in build/test tasks (same worker/cache options; --strict adds reproducibility preflight)
pcara polyforge build [PATH] --profile FILE --image FILE [--strict] [...]
pcara polyforge test [PATH] --profile FILE --image FILE [--strict] [...]

# Compute deterministic cache-key components for a plan (no execution)
pcara polyforge cache <TASK> [PATH] [--package ID_OR_NAME] [--profile FILE] [--json]

# Show local cache metadata/size (also spelled `cache stats`)
pcara polyforge cache stats [PATH] [--json]
pcara polyforge cache-stats [PATH] [--json]

# Remove the local cache directory only
pcara polyforge clean [PATH] [--json]

# Serve the bearer-token-protected HTTP remote cache prototype (blocks; token from env)
pcara polyforge cache-server --dir DIR \
  [--listen 127.0.0.1:8787] [--token-env POLYFORGE_CACHE_TOKEN] \
  [--max-entries 256] [--max-total-bytes 536870912] [--max-output-bytes 67108864]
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
plugin_files = ["plugins/cmake.toml"]  # optional manifest-only plugins (relative)

[policy]
require_lockfiles = true        # error when an ecosystem package has no lockfile
license_policy = "warn"         # off | warn | error
security_policy = "warn"        # off | warn | error

[policy.licenses]
allow = ["MIT", "Apache-2.0", "BSD-3-Clause"]
deny = ["GPL-3.0"]

[policy.vulnerabilities]
fail_on = "critical"            # unknown | info | low | medium | high | critical
warn_on = "medium"

[policy.scripts]
allow_postinstall = false       # flags npm preinstall/install/postinstall/prepare

[tools]
rust = "stable"
node = "22"

[cache]
enabled = true              # default true
path = ".polyforge/cache"   # relative, workspace-confined; default shown
mode = "local"              # local cache is always used

# Optional remote cache. Never put tokens or secret keys in config.
[cache.remote]
backend = "http"            # http (default, PolyForge cache-server) or s3
url = "http://127.0.0.1:8787"   # http:// or https:// base, no credentials/query
token_env = "POLYFORGE_CACHE_TOKEN"  # HTTP bearer token env var
pull = true                 # pull on local miss (default true)
push = false                # push newly stored/local-hit entries (default false)
timeout_seconds = 15        # 1..=300

# S3-compatible alternative (path-style addressing, SigV4, env-only credentials):
# [cache.remote]
# backend = "s3"
# url = "https://s3.example.com"   # endpoint base URL; no path/query credentials
# bucket = "polyforge-cache"
# region = "us-east-1"
# prefix = "team/cache"            # optional relative object key prefix
# path_style = true                # only path-style is supported
# access_key_env = "AWS_ACCESS_KEY_ID"
# secret_key_env = "AWS_SECRET_ACCESS_KEY"
# session_token_env = "AWS_SESSION_TOKEN"  # optional
# pull = true
# push = true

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
fields are ignored for forward compatibility. `[cache]` is validated at
workspace load: `path` must be a relative `/`-separated subdirectory inside the
workspace with no symlinked component, `mode` may only be `local`, and
`[cache.remote]` requires a plain HTTP(S) URL, a valid `token_env` name and a
timeout between 1 and 300 seconds.

Built-in `audit` tasks are added for Rust (`cargo audit`), Node
(`npm audit --json`), Python (`pip-audit`) and Go (`govulncheck ./...`). They
are explicit-argv tasks with `cache = false`, `sandbox = true` and
`network = "none"`, and can be listed with `pcara polyforge analyzers`. They
run only through the worker route (like any task); because worker network is
`none`, the analyzer and its vulnerability database must be present in the
pinned toolchain image or supplied as a verified dependency archive.

## Manifest-only plugins

`[workspace] plugin_files = [...]` loads TOML plugin manifests (up to 64 files,
2 MiB each, plain relative paths, no code/WASM/dynamic libraries). Example
`plugins/cmake.toml`:

```toml
[plugin]
name = "cmake"
version = "0.1.0"

[detect]
files = ["CMakeLists.txt"]   # basename anywhere, or a workspace-relative glob if it contains '/'

[tasks.configure]
argv = ["cmake", "-S", ".", "-B", "build"]
inputs = ["CMakeLists.txt"]
cache = true

[tasks.build]
depends_on = ["configure"]
argv = ["cmake", "--build", "build"]
```

Detection matches workspace files (excluding ignored directories) and either
attaches the plugin's tasks to an existing package at that directory or creates
a generic package with kind `plugin:<name>` and the detection file as its
manifest. Plugin tasks use the same `argv`/`cmd`/dependencies/cache/outputs
fields as `Forge.toml` tasks; global `[tasks.*]` entries override plugin task
fields of the same name. Two plugins defining the same task at the same package
emit a `polyforge.plugin.task_conflict` warning and keep the later definition.
No plugin code runs during detection, planning, caching or profile generation.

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
| `explain affected --json` | `polyforge.explain-affected.v1` |
| `explain cache --json` | `polyforge.cache-explain.v1` |
| `cache --json` | `polyforge.cache.v1` |
| `cache stats --json` / `cache-stats --json` | `polyforge.cache-stats.v1` |
| `clean --json` | `polyforge.cache-clean.v1` |
| `cache-hit.json` (local/remote hit evidence) | `polyforge.cache-hit.v1` |
| `analyzers --json` | `polyforge.analyzers.v1` |
| `audit normalize` | `polyforge.audit.v1` |
| `licenses --json` | `polyforge.licenses.v1` |
| `sbom` | CycloneDX JSON `bomFormat: CycloneDX`, `specVersion: 1.7` |
| `policy check --json` | `polyforge.policy.v1` (exit 3 when `passed` is false) |
| `diagnostics --json` | `polyforge.diagnostics.v1` |
| `summary --format json` | `polyforge.summary.v1` |
| `--recorded FILE` input | `polyforge.recorded.v1` |
| `run --json` / `polyforge-out/run.json` | `polyforge.run.v1` |
| HTTP remote cache routes | `/v1/cache/tasks/<sha256>/entry.json` and `/outputs/<path>` |
| `Forge.lock` | `version = 1` with graph/config/package/task/tool/lockfile hashes |

`Forge.lock` records the workspace graph hash, optional `Forge.toml` hash,
package manifest hashes, task definition hashes, declared/static tools and
ecosystem lockfile hashes. `verify-lock` reports deterministic drift differences
and exits `3` on drift (`2` for usage/invalid input). The passive GitHub Actions
workflow generator checks out full history (`fetch-depth: 0`) and runs
`detect` plus a passive affected-test plan; it does not execute tasks.

## Supply chain, SBOM, policy, diagnostics and summary

- **Recorded input** (`--recorded FILE`, schema `polyforge.recorded.v1`) is
  operator-supplied JSON with optional `dependencies` (`ecosystem`, `name`,
  `version`, `license`, `scope`, `source`) and `vulnerabilities` (`id`,
  `package`, `version`, `severity`, `title`, `source_tool`, `aliases`,
  `fixed_versions`). It is bounded to 16 MiB and validated; nothing is fetched.
  Recorded dependency metadata enriches manifests with resolved versions/license
  values and can add transitive dependencies.
- **Analyzer normalization** (`audit normalize`) parses recorded JSON from
  cargo-audit, npm audit, pip-audit or govulncheck into `polyforge.audit.v1`
  (`vulnerabilities`, severity counts, `PF-VULN-001` diagnostics, fixed-version
  suggestions, input SHA-256). Unknown severities map to `unknown`; malformed or
  unsupported input fails with exit 2. `audit plan` shows the built-in `audit`
  task plan without executing it. Normalized files can be passed to `policy
  check --audit FILE` (repeatable); duplicate id/package/version entries are
  merged.
- **License report** (`licenses`) reads static manifest license fields and
  direct dependencies from Cargo.toml, package.json, pyproject.toml/requirements
  and go.mod, overlays recorded dependency metadata, and reports component
  counts, unknown-license counts and license counts (`polyforge.licenses.v1`).
  Manifest dependency versions remain declarations unless recorded metadata
  supplies a resolved version; transitive licenses stay unknown unless supplied.
- **CycloneDX SBOM** (`sbom --format cyclonedx`) emits deterministic CycloneDX
  1.7 JSON with `pcara-polyforge` tool metadata, components for first-party
  packages and known direct/recorded dependencies, manifest SHA-256 hashes for
  first-party components, license names when known, workspace/direct dependency
  graph entries, and `polyforge:*` properties. It is not a resolved dependency
  graph or a hermetic build proof. The deterministic `serialNumber` derives from
  workspace/config hashes, so repeated identical scans produce identical SBOMs.
- **Policy check** (`policy check`) evaluates `[policy]` and exits `3` when any
  diagnostic has severity `error` (`0` otherwise; warnings do not fail). Rules:
  `PF-LICENSE-001` denied license token on any component with a known license;
  `PF-LICENSE-002` missing license on a non-first-party dependency when an allow
  list is configured; `PF-LICENSE-003` non-first-party license with no allowed
  token; `PF-LOCK-001` ecosystem package without a recognized lockfile when
  `require_lockfiles = true`; `PF-VULN-001` vulnerabilities at/above `fail_on`
  (severity from `security_policy`) or `warn_on` (or unknown severity -> warning);
  `PF-SCRIPT-001` npm `preinstall`/`install`/`postinstall`/`prepare` scripts when
  `allow_postinstall = false`. `license_policy`/`security_policy` accept
  `off`, `warn` (default) or `error`; `fail_on`/`warn_on` accept `unknown`,
  `info`, `low`, `medium`, `high`, `critical`. License allow/deny matching is
  token-based, not a full SPDX expression solver (OR/AND semantics are
  approximated), and policy results are only as current as static manifests and
  recorded inputs.
- **Diagnostics/summary**: `diagnostics` aggregates workspace discovery
  diagnostics with plan diagnostics for every task name (`polyforge.diagnostics.v1`);
  `summary --format markdown|json` emits a deterministic package/tool/graph/
  policy-hash/diagnostic summary (`polyforge.summary.v1` in JSON) for CI or
  coding agents. `Forge.lock` also records `policy_hash`, so policy changes are
  reported as drift by `verify-lock`.

## Task execution, cache keys and analyzer routes

- **Task execution** is available only through the existing ADR-0027/ADR-0031
  gVisor worker path: `polyforge run` loads a validated
  `cryptosec-worker-profile`, runs planned tasks in order by matching each
  task id to `worker_command_id(task_id)` (`pf-<16 hex>`), and fails closed
  when the profile command is absent, the platform is not Linux x86_64, gVisor
  or required privileges/cgroup controls are unavailable, or any task ends
  failed/killed/timed-out. There is no host or shell fallback. `plan`,
  `worker-profile`, `cache`, `run`, `build` and `test` accept full task ids
  (`//crates/api:build`) as well as task names; a task id and `--package` must
  agree. `build`/`test` are aliases for `run build`/`run test` with the same
  worker/cache flags. `--strict` runs a reproducibility preflight before any
  worker start: `Forge.lock` must exist and verify without drift, every package
  ecosystem with a known lockfile type must have its lockfile present, and at
  least one static toolchain version must be recorded; failures exit `3`
  without falling back to host execution.
- **Profile generation** (`polyforge worker-profile`) creates a profile
  allow-listing only the planned tasks' explicit `argv` (tasks with only a
  shell-style `cmd` and no `argv` are refused). It requires operator-supplied
  pinned image/SBOM hashes, reviewer/date, runtime version and env; limits are
  within ADR-0031 ceilings (4 CPUs, 4096 MB memory, 512 PIDs, 3072 MB scratch,
  4 MiB stdout/stderr, 900s wall). The operator must still provide the pinned
  image archive and run on a Linux/gVisor host.
- **Analyzer wrappers** are built-in explicit-argv `audit` tasks for Rust,
  Node, Python and Go (`pcara polyforge analyzers` lists them), plus custom
  explicit-`argv` analyzer tasks in `Forge.toml`. They are planned (`audit plan`
  or `plan audit`), profiled and run through the same worker route; recorded
  JSON output from cargo-audit, npm audit, pip-audit and govulncheck can then be
  normalized with `audit normalize` and evaluated with `policy check --audit`.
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
  directory. `--no-cache` bypasses cache lookup/population and remote
  pull/push.
- **Remote cache prototype** (`[cache.remote]` + `pcara polyforge
  cache-server`) is an opt-in HTTP(S) content-addressed store with bearer
  authentication. The token is read only from the configured environment
  variable (default `POLYFORGE_CACHE_TOKEN`) and is never stored in config,
  printed or placed on argv. Client behavior: on an eligible local miss (or
  corrupt local entry) with `pull = true` (default), `run` fetches
  `entry.json`, requires matching task id/cache key/profile digest and
  declared output set, downloads each blob with a size cap, verifies size and
  SHA-256, then stores it through the local verified path; a remote miss or
  error is recorded in `cache.remote` and falls through to the worker route
  (fail-open for availability, never fail-open to host execution). On a newly
  stored entry (or local cache hit) with `push = true` (default false), the
  client uploads outputs first and `entry.json` last. Server behavior:
  `cache-server` binds the requested address (default loopback), requires the
  bearer token on every route, accepts only
  `/v1/cache/tasks/<64-hex-key>/entry.json` and
  `/v1/cache/tasks/<64-hex-key>/outputs/<plain-relative-path>`, validates
  entry schema/paths/digests/byte caps, requires all referenced output blobs to
  already exist and verify before accepting `entry.json`, writes atomically,
  and evicts oldest entries after a new manifest to stay within
  `--max-entries`/`--max-total-bytes` (defaults 256 entries and 512 MiB;
  per-output cap 64 MiB). Redirects are disabled on the client. Request headers
  are capped at 16 KiB, bodies at the configured output cap (or 1 MiB for
  manifests), and connections have 10 second socket timeouts. `cache-server`
  has no TLS termination of its own, so use an HTTPS reverse proxy or a trusted
  network for anything beyond loopback.
- **S3-compatible remote backend** (`backend = "s3"`) uses path-style URLs
  `{url}/{bucket}/{prefix}/v1/cache/tasks/<64-hex-key>/{entry.json,outputs/...}`
  and signs every GET/PUT with AWS Signature Version 4 (`s3` service, configured
  `region`, host, `x-amz-content-sha256`, `x-amz-date`, optional
  `x-amz-security-token`). Access key, secret key and optional session token are
  read only from the configured environment variables (defaults
  `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, optional
  `AWS_SESSION_TOKEN`); they are never written to config, logs or summaries.
  The same client-side entry/identity/size/SHA-256 verification and
  outputs-first upload order apply. This backend does not implement multipart
  upload, virtual-hosted-style URLs (`path_style = false` is rejected), bucket
  creation or server-side lifecycle/eviction—use the object store's own
  retention policy and HTTPS endpoint. It is a client for S3-compatible stores
  such as AWS S3 or MinIO, not a hosted service.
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
- `fixtures/polyforge-supply-basic/` is a synthetic license/SBOM/policy fixture
  with recorded dependency metadata and recorded analyzer JSON for cargo-audit,
  npm audit, pip-audit and govulncheck.
- `fixtures/polyforge-plugin/` is a synthetic manifest-only CMake plugin
  workspace with root and nested detection.
- `crates/pcara-polyforge/tests/polyforge.rs` (12 tests) plus 2 crypto unit
  tests covers detection, graph formats, planning, cycle/missing-dependency
  diagnostics, affected propagation, lockfile round-trip/drift (including
  policy hash), workspace filters, malformed manifests, error paths, analyzer
  presets, worker-profile generation, deterministic cache keys, local cache
  store/restore/corruption/repair, cache explain/stats/clean, invalid cache
  configuration, the HTTP remote cache round trip, bearer auth rejection,
  tamper rejection and server eviction, the S3-compatible backend round trip
  with SigV4 header validation/missing-secret rejection/config validation,
  license/SBOM/policy/analyzer normalization, manifest-only plugins,
  diagnostics and summary, and strict reproducibility preflight checks.
- `crates/pcara-cli/tests/polyforge.rs` (8 tests) exercises all CLI commands,
  exit codes (including drift `3` and policy failure `3`), CycloneDX 1.7 schema
  validation, workflow writing, worker-profile validation, cache key/profile
  commands, analyzer listing/normalization/planning, cache stats/explain/clean,
  a cache-hit `run` that restores outputs without a worker, local-hit remote
  push and remote-hit pull/push evidence, cache-server token guardrails,
  plugin/diagnostics/summary commands, task-id planning/cache/run targets,
  `build`/`test` strict reproducibility failures, `explain package|task|affected`
  forms, `affected --since/--run` aliases, and fail-closed run guardrails.
- `docs/POLYFORGE-TECHNICAL-SPEC.md` is the saved original PolyForge v0.2
  specification with updated Polyglot.Guru identity; external PolyForge
  product interoperability remains a separate recorded-file integration (see
  `docs/PHASE-4-AND-6-8-DECISIONS.md`).
