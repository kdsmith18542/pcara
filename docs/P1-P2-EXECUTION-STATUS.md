# Phase 1 hardening + Phase 2 bridge graph status

**Date:** 2026-12-15  
**Baseline:** `main` at `4b67b99` (`docs: record gate status in README`) plus the execution changes described here  
**Scope:** Phase 1 hardening (P1-02…P1-10), Phase 2 (P2-01…P2-13), remaining release/engineering items (R-01, R-04, R-05), release/ops follow-ups (cross-platform release binaries, digest-pinned images, coverage gate), and legacy v1 backlog (V1-02, V1-03, V1-05, V1-07, V1-08)
**Gate status:** G0, G1 and **G2 are passed** (2026-12-15). Phase 3 P3-01…P3-06
are implemented: versioned contracts + external process adapter
([`CONTRACTS-V1.md`](CONTRACTS-V1.md)), v1 analyzer port
([`P3-ANALYZER-PARITY.md`](P3-ANALYZER-PARITY.md)), SARIF import/export
([`P3-SARIF.md`](P3-SARIF.md)), optional AI provider/egress layer
([`P3-AI.md`](P3-AI.md)), and React UI contract migration with the delegated
signed FastAPI parity matrix
([`P3-UI-PARITY-MATRIX.md`](P3-UI-PARITY-MATRIX.md)). An optional first-party
CryptoSec EVM static-audit module slice is implemented around the core
([`CRYPTOSEC-EVM.md`](CRYPTOSEC-EVM.md)); Phase 4 and the remaining CryptoSec
laboratory/hosted phases (6–9) remain gated/exploratory.
G2 evidence, corpus limits and known misses are in
[`G2-CORPUS.md`](G2-CORPUS.md). Phase 2 completion (P2-08…P2-13: YAML OpenAPI,
message queue, shared config, generated code, non-Python gRPC servers, real FFI
calibration) is recorded in
[`PHASE-2-COMPLETION.md`](PHASE-2-COMPLETION.md).

## 1. Completed tasks — first batch (10)

| Task | Deliverable | Evidence |
|---|---|---|
| **P1-02** | Import bindings for Python (`import x as y`, `from .models import User as U`, wildcards, packages) and TypeScript (named/default/namespace/require). Cross-file resolver links bindings to top-level target symbols and resolves cross-file references with `resolution: resolved`; unresolved references remain visible. | `pcara-parser-ts`, `pcara-core` resolver + tests listed in `TEST-MATRIX.md`; golden fixtures now include bindings/targets |
| **P1-03** | Scan-derived capability tiers: partial/failed files downgrade syntax/symbols/imports/references on that language; `pcara languages` shows imports and bridges columns and matches snapshot truth. | `capability_tiers_reflect_partial_and_failed_parses`, `languages_reports_capability_tiers`, `golden_malformed` |
| **P1-04** | Validator hardening: RFC 3339 dates, 1-based ranges, byte bounds against file size, evidence, policy exclusion hash, file manifest hash, completeness, analysis metadata, resolved dependency/reference targets, bridge endpoint/evidence checks, and cross-artifact validation (snapshot id, producer, canonical graph digest, file/symbol node coverage). `pcara validate` accepts a directory or snapshot+graph pair. | export validator suite (13 tests), CLI `validate_directory_pair_and_detect_cross_artifact_mismatch` |
| **P1-06** | Character (not byte) columns for Unicode source; full-file NUL rejection; CRLF/Unicode/BOM/NUL scan coverage; enclosing Git discovery for subdirectory scans with credential-redacted `origin`, `commit_sha`, and loose-object `tree_hash`. | parser range tests, project Git identity tests, CLI `unicode_crlf_bom_nul_and_raw_byte_determinism` |
| **P1-07** | Schema `0.2.0`: repository `origin`/`commit_sha`/`tree_hash`, `inventory.completeness`, `artifacts` digests, `analysis.parser_versions`, import bindings, bridge records, optional evidence location/facts, expanded graph kinds. `snapshot_id` now covers policy and parser/grammar versions. Canonical JSON sorts keys. Migration note published. | `docs/SNAPSHOT-0.2-MIGRATION.md`, semantic ID tests, schema validation, regenerated goldens |
| **P1-08** | Snapshot/Graph JSONL exports, DOT and GraphML graph exports, Markdown human report, and file+symbol `pcara compare`. CLI commands `pcara graph`, `pcara export`, `pcara compare` added and documented. | export tests + CLI `graph_and_export_formats_work_from_export_directory`, `compare_snapshots_reports_modified_file_and_symbol_changes` |
| **P1-09** | New `pcara-store` crate implementing ADR-0005: SQLite workspace (`<workspace>/.pcara/workspace.db`) with explicit schema migrations, WAL/foreign keys/busy timeout, immutable snapshot rows, content-addressed artifact files (`artifacts/sha256/xx/<digest>`), verify, backup, and export. `pcara scan --workspace` + `pcara workspace inspect|verify|backup|export`. No server/queue/network required. | store tests (3), CLI workspace lifecycle test, CI workspace verify step |
| **P1-10** | Test hardening + CI: raw-byte determinism (excluding volatile `created_at`), Unicode/CRLF/BOM/NUL and deep nesting, import bindings, validator negatives, five fixture scans/validations, workspace lifecycle. Coverage matrix maps fixes to tests. | `docs/TEST-MATRIX.md`; 93 workspace tests pass locally; CI fixture loop updated for `http-openapi` and workspace verification |
| **P2-01** | ADR-0007 bridge identity/evidence/state model + schema 0.2.0 Bridge records, endpoint model, four evidence-backed states, `route` graph nodes and `defines_route`/`calls_route`/`bridges_to` edges. Confirmed bridges require at least two independent evidence records. | `docs/adr/ADR-0007-bridge-identity.md`, schemas, validator checks, golden `http-openapi` |
| **P2-02** | New `pcara-bridges` crate with HTTP/OpenAPI extractor: Python route decorators (`@app.get`, `@router.route` methods), OpenAPI JSON operations, TypeScript/JavaScript client calls (`fetch`, axios/api/client/http/request). Normalizes path params/URLs, confirms method+path matches, flags path-only/method-mismatch as candidates, ignores unrelated paths, and drops bridges when an endpoint disappears. | `pcara-bridges` tests, core mutation test, `fixtures/http-openapi` + golden snapshot/graph |

## 2. Verification commands and observed results

Run from `pcara/` (Cargo commands under the shared compile lock):

```sh
flock -w 7200 /tmp/opencode/compile.lock cargo fmt --all -- --check
flock -w 7200 /tmp/opencode/compile.lock cargo clippy --workspace --all-targets --locked -- -D warnings
flock -w 7200 /tmp/opencode/compile.lock cargo test --workspace --locked
flock -w 7200 /tmp/opencode/compile.lock cargo build --release --locked -p pcara-cli
cargo run --quiet --locked -p pcara-cli -- doctor
```

Observed on 2026-12-14:

- `cargo test --workspace --locked`: **93 passed, 0 failed** across 10 crates
  (after both batches).
- Fixture scans/validations pass for `python-basic`, `typescript-basic`,
  `polyglot-basic`, `malformed`, `http-openapi`, `grpc-basic` and
  `ffi-c-basic` (pair validation included).
- `fixtures/http-openapi` yields **8 bridges** (6 confirmed, 2 candidates);
  `grpc-basic` yields **4 confirmed gRPC bridges** across versioned package
  `shop.v1`; `ffi-c-basic` yields **2 confirmed C-ABI bridges** (header ↔
  Python ctypes and header ↔ Rust extern), with unmatched symbols excluded.
- `pcara workspace` lifecycle: scan with `--workspace`, verify (2 artifacts, 1
  snapshot), warm-cache rescan (`--no-cache` path), inspect, backup, export,
  validate restored pair — all pass.
- `schemas` command output diffs clean against `schemas/`; query/impact
  deterministic tests pass; legacy RAG/UI policy Python checks pass.
- No repository code is executed by the engine; the store and bridge extractor
  are passive and local-only.

## 2a. Completed tasks — second batch (10)

| Task | Deliverable | Evidence |
|---|---|---|
| **P2-03** | Protobuf/gRPC extractor correlating `.proto` package/service/method with Python servicer methods and TypeScript generated client calls; package mismatch is rejected, package unknown is candidate. | `pcara-bridges` gRPC unit test, `fixtures/grpc-basic` + golden snapshot/graph |
| **P2-04** | C-ABI FFI extractor correlating C/C++ header declarations with Python ctypes/CFFI consumers and Rust `extern "C"` consumers/exporters. | `pcara-bridges` FFI unit test, `fixtures/ffi-c-basic` + golden snapshot/graph |
| **P2-05** | Deterministic graph query/impact library and CLI: `pcara query` (`nodes`, `edges`, `path`, `components`, `cycles`) and `pcara impact --changed --depth`. | graph query unit tests, CLI `query_and_impact_commands_are_deterministic_and_read_only` |
| **P2-06** | Incremental parse cache keyed by path/content hash/language/parser version/engine version stored in SQLite workspace; `scan --workspace` reuses hits, `--no-cache` bypasses, `workspace inspect` shows cache entries; mutation/delete equivalence tested. | core `incremental_parse_cache_matches_full_scan_and_invalidates`, CLI workspace warm/no-cache test |
| **R-02** | `pcara schemas --output <dir>` writes embedded schemas; meta-validation/drift tests; CI diff against `schemas/`; `.github/workflows/release.yml` packages binary with schemas and SHA-256 checksums. | export `schemas_meta_validate_and_match_crate_version`, CLI `schemas_command_writes_published_schema_files`, CI + release workflow |
| **R-03** | `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`, `NOTICE`, `THIRD_PARTY.md` inventory and `sbom.cdx.json` generated from Cargo metadata; linked from README. | files present; documented/license inventory + SBOM |
| **V1-01** | Removed frontend mock data/fake completed results, restricted selectable languages to python/javascript/csharp, surfaced API errors and empty/unknown states. | `frontend/src/pages/{Repositories,Analysis,Dashboard}.js`, `services/api-gateway/test_v1_ui_policy.py` |
| **V1-04** | Legacy RAG endpoint disabled (returns 503), no model load/import on request path, heavy Gemini/ChromaDB/sentence-transformers deps removed from gateway requirements, stale claims/docs corrected. | `services/api-gateway/rag.py`, `main.py`, `test_rag_disabled.py`, CI step |
| **V1-06** | `test-setup.py` polls `/analysis/{id}` until completion/failure and fails when a job stays pending. | `test_analysis_completion` in `test-setup.py`, `test_v1_ui_policy.py` |
| **V1-09** | Frontend API default aligned to `http://localhost:8081`, stale RAG/Gemini feature claims removed from README/docs/env. | `frontend/src/services/api.js`, `test_v1_ui_policy.py`, `.env.example`, README |

Release workflow also covers most R-05 distribution requirements (documented
`cargo install`, tagged release artifacts with checksums); cross-platform
release binaries were completed in §2f (2026-12-15).

## 2b. Completed tasks — third batch (9 + corpus fixes)

| Task | Deliverable | Evidence |
|---|---|---|
| **P2-07 / G2** | Real-repository corpus on pinned `fastapi-template` `a79cf1c` (210 files) and `otel-demo` `59dae12` (563 files); HTTP 23/23 confirmed, gRPC 10/10 confirmed, precision/recall 1.000, 22 path-only candidates audited, known misses recorded. Calibration fixed FastAPI router-prefix/include composition, multi-line decorators, generated `@hey-api/openapi-ts` SDK calls, compact `rpc Name(Request)` syntax and generated TS `protobufPackage` imports. G2 passed. | `docs/G2-CORPUS.md`, `scripts/g2_corpus.py`, unit tests `resolves_fastapi_router_prefixes_and_generated_sdk_clients`, `resolves_compact_rpc_syntax_and_generated_typescript_package_imports`; scan outputs validate |
| **R-01** | Crate metadata (descriptions, keywords, categories), versioned workspace path dependencies, package-local schema copies for `pcara-export`; `cargo package --workspace --allow-dirty` builds and verifies all 10 crates. Serde updated 1.0.229→1.0.230 (yanked warning removed). | `cargo package` log; CI schema drift check for `crates/pcara-export/schemas/` |
| **R-04** | `cargo audit` clean (0 vulnerabilities), `deny.toml` and `cargo deny check` passing; `serde_json` 1.0.157 and `rusqlite` 0.44/`libsqlite3-sys` 0.41 security upgrades; coverage measured 84.52% lines / 82.40% regions; 4 fuzz targets in `fuzz/` (compile-checked in CI); deterministic small/medium/large benchmark with wall/RSS thresholds. | `docs/BENCHMARK.md`, `deny.toml`, `fuzz/`, `scripts/benchmark.py`, CI jobs `supply-chain`, `coverage`, `fuzz-check` |
| **R-05** | Install/distribution verified: `cargo install --path crates/pcara-cli --locked --root <tmp>` builds and `pcara doctor --json` passes; CI install-smoke step added; release workflow packages binary, schemas, notices, SBOM and SHA-256 checksums for `v*` tags; cross-platform targets added in §2f. | install command/evidence in §2c; README install section; `.github/workflows/release.yml` |
| **V1-02** | Per-language Redis queues (`analysis_queue:<lang>`), fan-out dispatch with expected-component registry, fan-in aggregation, idempotent/monotonic terminal-safe DB updates, partial progress, retry with attempts, DLQ on exhaustion, processing-list recovery, Redis-unavailable DB rollback → HTTP 503. Shared `services/common/{job_coordination,worker_runtime,db_status}.py`; workers no longer drop jobs for other languages. | `services/api-gateway/test_v1_job_lifecycle.py` (10 tests), worker rewrites, `analysis.py`/`main.py` |
| **V1-03** | Safe HTTPS clone helper: explicit host allow-list (github/gitlab/bitbucket or env override), no credentials/query/port/IP/localhost, depth 1/single-branch/no-tags, redirect/protocol restrictions, per-job unique work directory, timeout with process-group kill, size/file-count/symlink limits, credential redaction in errors/logs/queue, strict cleanup. Repository creation validates/normalizes URLs. | `services/common/repo_clone.py`, `services/api-gateway/test_v1_clone.py` (7 tests) |
| **V1-05** | v1 direct dependencies upgraded (FastAPI 0.168.1, SQLAlchemy 2.1.10, Alembic 1.20.1, redis 8.2.1, PyJWT 2.15.1, bcrypt 5.1.0, python-multipart 0.0.34, python-dotenv 1.2.4); removed GPL/plotting/unused packages (pylint/astroid, matplotlib, plotly, pandas, lxml, GitPython, networkx from non-polyglot workers, celery, httpx, passlib, python-jose); hash-pinned `requirements.lock` per service, `pip-audit` clean on all lockfiles, removed unused JS package manifest; published `services/v1-sbom.cdx.json` (42 components after image-digest properties; 40 initially). | lockfiles, `scripts/generate_v1_sbom.py`, CI `pip-audit` step, `test_v1_hardening.py` |
| **V1-07** | Alembic baseline migration `0001_baseline` creates all six tables and eight indexes; removed import-time `init_database()`/`create_all`; API container runs `alembic upgrade head` before uvicorn; `init_db.py` only waits + migrates; worker/API DB clients share monotonic status helper. Verified upgrade on fresh SQLite DB and `main` import with locked dependencies. | `services/api-gateway/alembic.ini`, `migrations/`, models indexes, `test_v1_hardening.py`; migration command evidence in §2c |
| **V1-08** | Compose hardening: Redis password auth/healthcheck, password in all service URLs, loopback-only ports, non-root users in all images, read-only root filesystems + `/tmp` tmpfs, read-only source bind mounts, `repo_clones` volume for clones, `no-new-privileges`, CPU/memory limits on all 9 services, exact image tags, legacy profile intact (0 default / 9 legacy services). | `docker-compose.dev.yml`, `test_v1_hardening.py`, `docker compose config` evidence |
| **Security hardening** | Removed all build-tool execution from legacy analyzer workers (`npx tsc`, `dotnet build`, `go build/vet`, Maven/Gradle); JavaScript worker image no longer ships Node/npm installs. Legacy analyzers are now passive regex/AST inventory. | `test_v1_hardening.py::test_legacy_analyzers_are_passive_no_build_tool_execution` |

## 2c. Verification summary (2026-12-15)

- Rust: `cargo fmt --all -- --check` clean; `cargo clippy --workspace --all-targets --locked -- -D warnings` clean; `cargo test --workspace --locked` **95 passed, 0 failed**; `cargo build --release --locked -p pcara-cli`; `cargo package --workspace --allow-dirty` verified all 10 crates; `cargo audit` 0 vulnerabilities; `cargo deny check` all four checks ok.
- G2 corpus: `python3 scripts/g2_corpus.py --pcara target/release/pcara --corpus-dir /tmp/opencode/g2 --output-dir /tmp/opencode/g2-script-out --json` → fastapi-template 23 confirmed (P=1.0, R=1.0), otel-demo 10 confirmed (P=1.0, R=1.0), both validate.
- Benchmark: small 0.044 s / 13.98 MiB, medium 0.116 s / 29.60 MiB, large 0.489 s / 100.58 MiB — all budgets PASS. Coverage 84.52% lines / 82.40% regions. Fuzz targets compile (`cargo check --manifest-path fuzz/Cargo.toml --locked`).
- Legacy v1: `test_auth_secret.py`, `test_rag_disabled.py`, `test_v1_ui_policy.py`, `test_v1_clone.py` (7), `test_v1_job_lifecycle.py` (10), `test_v1_hardening.py` all pass. `docker compose config --services` = 0 default, 9 legacy. Alembic `upgrade head` on fresh SQLite creates 6 tables + 8 `ix_*` indexes; `main` imports successfully with locked dependencies. `pip-audit` on API/polyglot/worker lockfiles: no known vulnerabilities.

## 2d. P3-06 verification summary (2026-12-15)

- `node --test frontend/tests/contracts.test.cjs`: **7 passed, 0 failed** — schema 1.0.0 fixture and SARIF round-trip findings, legacy single-language and aggregated multi-language/polyglot results, absent/empty/deduplicated findings, invalid finding reporting, unknown fields and `legacy_output` normalization.
- Production frontend build: `CI=true npm run build` compiled successfully in an isolated temporary install (no `node_modules` committed); ESLint warnings are treated as errors.
- `python3 services/api-gateway/test_v1_ui_policy.py`: passed, including P3-06 checks that every `main.py` route appears in the signed parity matrix (with delegated sign-off/date), the UI uses the contract adapter and normalized fields, dashboard metrics are not fabricated, repository details and auth catch-all are wired, and legacy opt-in is documented.
- Remaining legacy policy suites (`test_auth_secret.py`, `test_rag_disabled.py`, `test_v1_clone.py`, `test_v1_hardening.py`, `test_v1_job_lifecycle.py`) pass.
- FastAPI endpoints were not added or changed; fresh workspace verification after merging upstream Rust/Solidity parser/Cargo-package work: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked` (**140 passed, 0 failed**), `cargo check --manifest-path fuzz/Cargo.toml --locked`, `cargo audit` (210 deps, clean) and `cargo deny check` all pass.

## 2e. Phase 2 completion verification (2026-12-15)

- `pcara-bridges` unit tests: **19 passed, 0 failed** covering JSON/YAML OpenAPI, HTTP correlation, versioned gRPC packages, Go/C#/JS non-Python gRPC servers, C-ABI FFI + ctypesgen wrapper, message-queue confirm/candidate/mismatch, shared-config formats/lookups/dashboard-negative and generated-code path/package/ambiguity.
- Workspace verification: `cargo fmt --all -- --check` clean; `cargo clippy --workspace --all-targets --locked -- -D warnings` clean; `cargo test --workspace --locked` **154 passed, 0 failed** (36 CLI/golden tests including `golden_phase2_extended`); release build succeeds; `cargo audit` clean (213 dependencies); `cargo deny check` advisory/ban/license/source ok; `cargo package --workspace --allow-dirty` verifies all 13 crates; fuzz check locked passes.
- `fixtures/phase2-extended`: 15 files, **20 confirmed bridges** across `http`, `grpc`, `ffi`, `message`, `shared_config` and `generated`; snapshot/graph validate and golden snapshots match.
- G2 extended corpus (`scripts/g2_corpus.py` exit 0): `fastapi-template` 23/23 confirmed (22 candidates, P=R=1.000); `otel-demo` 24 confirmed bridge records / 12 unique RPC identities (0 candidates, P=R=1.000; 6 generated-code bridges observed); `ctypesgen-demo` 1/1 confirmed (0 candidates, P=R=1.000). Snapshot IDs: fastapi `455132b2…`, otel-demo `7a756ae7…`, ctypesgen `8f07960f…`.
- Legacy v1 test suites remain green.

## 2f. Release/ops follow-ups verification (2026-12-15)

- **Cross-platform release binaries:** `.github/workflows/release.yml` builds
  `x86_64-unknown-linux-gnu` (ubuntu-latest), `aarch64-unknown-linux-gnu`
  (ubuntu-24.04-arm), `x86_64-apple-darwin` (macos-15-intel),
  `aarch64-apple-darwin` (macos-15) and `x86_64-pc-windows-msvc`
  (windows-latest) after the workspace tests pass. `scripts/package_release.py`
  creates deterministic `.tar.gz` (or `.zip` on Windows) archives containing the
  binary, all published schemas/registry, `LICENSE`, `NOTICE`, `THIRD_PARTY.md`,
  `sbom.cdx.json`, `CHANGELOG.md` and `README.md`, plus per-archive `.sha256`
  files; the release job publishes archives and a combined `SHA256SUMS`.
  Local verification: packaged `target/release/pcara` for
  `x86_64-unknown-linux-gnu`, `sha256sum -c` passed, extracted archive ran
  `pcara doctor --json` with `ok: true`; simulated Windows zip layout and
  invalid-input rejection tested. The macOS/Windows/arm64 binaries are built by
  the tag workflow on native hosted runners rather than locally.
- **Digest-pinned container images:** `docker-compose.dev.yml` pins
  `postgres:15.8-alpine`, `redis:7.4-alpine` and `chromadb/chroma:0.5.23` with
  `@sha256:` manifest digests; all eight Dockerfiles pin base images by digest
  (`python:3.11.9-slim`, `node:18.20-alpine`,
  `mcr.microsoft.com/dotnet/sdk:8.0.401`, `golang:1.21-alpine`, and
  `eclipse-temurin:17-jdk-jammy` replacing the unavailable `openjdk:17-slim`
  tag). `services/v1-sbom.cdx.json` regenerated with 42 components including
  image digest properties. `test_v1_hardening.py` and
  `scripts/test_release_ops.py` enforce tag+digest pinning.
- **Coverage gate:** CI `coverage` job now enforces functions ≥ 80%, lines ≥ 80%
  and regions ≥ 75% via `COVERAGE_MIN_FUNCTIONS`, `COVERAGE_MIN_LINES` and
  `COVERAGE_MIN_REGIONS` with `cargo llvm-cov --fail-under-*`, and still
  uploads `lcov.info`. Local run exit 0 with regions 18,208 total / 15,379
  covered (84.46%), functions 1,749 / 1,479 (84.56%), lines 17,927 / 15,380
  (85.79%).
- **Policy tests:** `python3 scripts/test_release_ops.py` passes (compose/
  Dockerfile/SBOM digest pins, workflow target matrix/checksum publishing,
  coverage thresholds, release archive layout for tar.gz/zip, invalid input
  rejection); `python3 services/api-gateway/test_v1_hardening.py` passes.

## 3. Remaining work

- **Phase 3:** complete — P3-01/P3-02 ([`CONTRACTS-V1.md`](CONTRACTS-V1.md)), P3-03 ([`P3-ANALYZER-PARITY.md`](P3-ANALYZER-PARITY.md)), P3-04 ([`P3-SARIF.md`](P3-SARIF.md)), P3-05 ([`P3-AI.md`](P3-AI.md)) and P3-06 ([`P3-UI-PARITY-MATRIX.md`](P3-UI-PARITY-MATRIX.md), delegated sign-off).
- **Phase 2:** complete — P2-01…P2-13 done; see [`PHASE-2-COMPLETION.md`](PHASE-2-COMPLETION.md), [`G2-CORPUS.md`](G2-CORPUS.md) and [`TEST-MATRIX.md`](TEST-MATRIX.md).
- **Release/ops follow-ups:** complete — cross-platform release binaries, digest-pinned container images and coverage gate verified in §2f.
- **CryptoSec optional module:** first EVM static-audit vertical slice complete (see [`CRYPTOSEC-EVM.md`](CRYPTOSEC-EVM.md)); remaining triage/lab/hosted depth open.
- **Phase 4 PolyForge and Phases 6-9:** Phase 4/6–8 decisions approved 2026-12-24 (`docs/PHASE-4-AND-6-8-DECISIONS.md`); Phase 6 sandbox/lab policy accepted in ADR-0031, Phase 7 economic rules/schema/sidecar implemented, Phase 8 Solana/Anchor classification implemented; Phase 4 waits only for a current PolyForge schema/sample, further Phase 8/Phase 6 profile work is deferred, and Phase 9 hosted/PKI/monetization work remains gated.
- **Non-claims:** schema stays `0.2.0`; no call graph/data flow/type inference; G2 corpus is three pinned repositories and does not claim general accuracy; bridge adapters remain pattern-based and leave uncertainty as candidates/omissions.
