# PCARA remaining-work audit and execution plan

**Date:** 2026-12-05  
**Baseline:** `main` at `5b41d2b` plus an uncommitted working tree  
**Specification:** Polyglot.Guru / PCARA pack 1.1 (`../../docs/`)  
**Status:** Audit complete; P0/P1, Phase 2 P2-01…P2-13 (G2 **passed** 2026-12-15;
completion documented in [`PHASE-2-COMPLETION.md`](PHASE-2-COMPLETION.md)),
R-01/R-02/R-03/R-04/R-05, v1 backlog V1-01…V1-09, Phase 3 P3-01…P3-06, and
the release/ops follow-ups (cross-platform release binaries, digest-pinned
container images, coverage gate) executed. The first optional CryptoSec EVM
static-audit module slice is also implemented around the core (owner-directed
modular add-on; see §0g and [`CRYPTOSEC-EVM.md`](CRYPTOSEC-EVM.md)), including
validated dependency-metadata/recorded-test-result sidecar integration into
audit manifests, reports and bundles (ADR-0020) and offline signer revocation
lists (ADR-0021), hybrid Ed25519 + ML-DSA-65 bundle signatures (ADR-0023),
Rust and mixed Rust/Solidity audits (ADR-0025/ADR-0026), Tier-C sandboxed
worker execution under the owner-approved gVisor policy (ADR-0027, as root or
without root on cgroup v2), the opt-in AI review layer (ADR-0028, Accepted
2026-12-24; OpenCode Go is the starting provider with default model
`deepseek-v4.1-flash`, and five more hosted provider adapters were added
2026-12-24), post-quantum
exposure ranking and CycloneDX 1.7 CBOM (ADR-0029), and
`pcara release sign|verify` offline release-signing tooling (ADR-0030, accepted;
no release key is published yet). Phase 4/6–8 delegated decisions are
approved: Phase 6 laboratory/sandbox policy is accepted in ADR-0031, Phase 7
economic rules/schema and audit sidecar attachment are implemented, Phase 4
recorded-file integration waits only for a current PolyForge sample, and
Phase 8's first chosen ecosystem is Solana/Anchor (Rust). Hosted product work
(Phase 9) and the remaining CryptoSec laboratory/hosted scope notes remain
excluded or exploratory; pricing is deferred until longer testing, the
measured live AI benchmark remains an owner decision, as does creating the
release key. No locally actionable backlog item remains. See §0d–§0o.
**Method:** source inspection plus local verification, not status-document review.
Four independent audits covered the Rust engine, spec/ADR conformance, the v1
stack, and CI/release hygiene. All Cargo commands ran under
`flock -w 7200 /tmp/opencode/compile.lock`.

## 0. Progress update — 2026-12-05

P0 execution started after the audit. Current status:

| Item | Status | Evidence |
|---|---|---|
| P0-01 v1 baseline committed | Done | commit `08076bd` |
| P0-02 Phase 1 committed | Done | commit `e3aaded` |
| P0-03 CI committed | Done | hosted run 47562189644 green (Rust, MSRV, v1 config/auth) |
| P0-04 build contract | Done | toolchain pinned to 1.100.1; MSRV 1.90 job; `--locked` |
| P0-05 CLI contract | Done | `scan <fixture>` defaults to `./pcara-out`; ADR-0002 reserves exit 3 |
| P0-06 output canonicalization | Done | `..`/symlink/root tests pass |
| P0-07 stack safety | Done | deep-nesting scan is partial, not a crash |
| P0-08 pre-write validation | Done | invalid profile/date/range/target/evidence rejected |
| P0-09 unresolved references | Done — contract amended | Phase 1 defers unresolved emission to Phase 2 and declares it in snapshot limitations (2026-12-05) |
| P0-10 v1 profile gate | Done | `docker compose config --services` is empty by default |
| P0-11 socket + JWT | Done | socket removed; JWT fail-closed with runtime test; ports bound to localhost |
| P0-12 docs truth | Done | README, status, ADRs, Makefile, env example, branding updated |
| P0-13 gate review | Done | G0 passed; G1 passed 2026-12-05; see `docs/G0-G1-REVIEW.md` |
| P1-01 stable semantic IDs | Done | IDs use path/kind/qualified-name/ordinal; line-shift regression test added |
| P1-04 validator hardening | Done (2026-12-14) | schema/internal/pair validation, policy and manifest hashes, cross-artifact digest; see §0a |
| P1-05 generated detection | Done | repository-relative path test added |
| P1-06 edge semantics | Done (2026-12-14) | character columns, full-file NUL, uppercase module names, subdir VCS/tree/origin; see §0a |

Local verification after the fixes: 51 tests pass, fmt/clippy clean, all four
fixtures scan and validate, and `doctor` passes. Hosted CI run
[47562189644](https://github.com/kdsmith18542/pcara/actions/runs/47562189644)
is green; G1 is recorded as passed in `docs/G0-G1-REVIEW.md`.

## 0a. Progress update — 2026-12-14

Ten execution tasks completed with tests and docs; details and commands are in
[`P1-P2-EXECUTION-STATUS.md`](P1-P2-EXECUTION-STATUS.md) and
[`TEST-MATRIX.md`](TEST-MATRIX.md). Summary:

| Item | Status | Evidence |
|---|---|---|
| P1-02 import bindings + cross-file resolver | Done | bindings on Python/TS dependencies; resolved aliases/namespaces; unresolved refs visible; parser + core tests; Rust `use` and Solidity `import` bindings added (ADR-0018) |
| P1-03 truthful capability tiers | Done | scan-derived tiers; `pcara languages` includes imports/bridges; partial/failed tests |
| P1-04 validator hardening | Done | schema/internal/pair validation, policy/manifest hashes, cross-artifact digest; `validate <dir>` pair mode; 13 export tests + CLI test |
| P1-06 edge semantics | Done | Unicode character columns, CRLF/BOM/NUL tests, subdirectory Git identity with redacted origin + commit/tree hash; project/parser/CLI tests |
| P1-07 snapshot contract 0.2 | Done | schema 0.2.0 with origin/commit/tree_hash, completeness, artifacts, analysis metadata; snapshot_id includes policy + parser versions; migration note |
| P1-08 exports + compare | Done | JSONL snapshot/graph, DOT, GraphML, Markdown report, `pcara compare`; export + CLI tests |
| P1-09 SQLite/content-addressed store | Done | `pcara-store` crate (migrations, immutable snapshots, artifacts, verify/backup/export) + `pcara workspace` CLI; tests + CI step |
| P1-10 test hardening + CI | Done | `TEST-MATRIX.md`; 93 workspace tests; CI scans/validates all fixtures and verifies workspace |
| P2-01 bridge identity/schema | Done | ADR-0007; Bridge records/states/evidence; graph route nodes and bridge edges; validator checks |
| P2-02 HTTP/OpenAPI extractor | Done | `pcara-bridges` Python decorators + OpenAPI JSON + TS clients; confirmed/candidate; negative/mutation tests; `fixtures/http-openapi` golden |

Still open after this first batch (see §0b for the second batch): P2-03/P2-04
extractors, P2-05 graph queries, P2-06 incremental cache — all completed in
§0b; remaining are P2-07 real-repository G2 corpus (G2 is **not** passed),
Phase 3 items, and the remaining v1 legacy backlog.

## 0b. Progress update — 2026-12-14 (second batch)

Second batch completed 10 further audit tasks (plus release-workflow support):

| Item | Status | Evidence |
|---|---|---|
| P2-03 Protobuf/gRPC extractor | Done | `pcara-bridges/src/grpc.rs`, package-version tests, `fixtures/grpc-basic` golden (4 confirmed bridges) |
| P2-04 C-ABI FFI extractor | Done | `pcara-bridges/src/ffi.rs`, `fixtures/ffi-c-basic` golden (2 confirmed bridges) |
| P2-05 graph queries/impact | Done | graph query/path/components/cycles/impact library tests; CLI `query`/`impact` deterministic test |
| P2-06 incremental cache | Done | SQLite parse cache schema v2, core cache tests, workspace warm/`--no-cache` CLI test |
| R-02 schema publishing/drift | Done | `pcara schemas`, drift/meta tests, CI diff, release workflow with schemas/checksums |
| R-03 release docs/SBOM | Done | `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`, `NOTICE`, `THIRD_PARTY.md`, `sbom.cdx.json` |
| V1-01 UI mocks/fake languages | Done | frontend mock fallbacks removed; languages limited; error states surfaced; policy test |
| V1-04 legacy RAG disabled | Done | endpoint 503, no request-path model load/import, heavy deps removed; `test_rag_disabled.py` |
| V1-06 smoke test polls completion | Done | `test-setup.py` polls job status and fails pending/failed jobs |
| V1-09 port/config/docs defaults | Done | API default 8081 matches Compose; stale RAG claims/env removed; policy test |

Still open after this second batch (completed in §0c): P2-07 real-repository
G2 corpus, message queue/shared-config/generated-code adapters, R-01/R-04/R-05,
Phase 3 items, and V1-02/V1-03/V1-05/V1-07/V1-08.

## 0c. Progress update — 2026-12-15 (third batch)

| Item | Status | Evidence |
|---|---|---|
| P2-07 real-repository G2 corpus | Done — G2 passed | `docs/G2-CORPUS.md`, `scripts/g2_corpus.py`; HTTP 23/23, gRPC 10/10, P=R=1.000, 22 candidates audited; extractor fixes covered by unit tests |
| R-01 crate metadata/packageability | Done | all 10 crates package and verify; `crates/pcara-export/schemas/` local schema copies; Serde 1.0.230 |
| R-04 audit/deny/coverage/fuzz/bench | Done | 0 audit vulns; `deny.toml` passes; 84.52% line coverage; 4 fuzz targets; small/medium/large benchmark budgets; `docs/BENCHMARK.md`; CI jobs |
| R-05 install/distribution | Done (Linux artifact) | `cargo install` verified + doctor; release workflow packages binary/schemas/SBOM/SHA-256; CI install smoke |
| V1-02 job lifecycle | Done | per-language fan-out + aggregation, idempotent/terminal-safe updates, retry/DLQ/recovery, Redis rollback/503; 10 unit tests |
| V1-03 clone hardening | Done | HTTPS host allow-list, bounded git flags, timeout/size/file/symlink limits, unique workdir, credential redaction; 7 unit tests |
| V1-05 dependency hygiene | Done | upgraded direct deps, hash-pinned lockfiles, `pip-audit` clean, removed GPL/plotting/unused/npm packages, `services/v1-sbom.cdx.json` |
| V1-07 migrations/indexes | Done | Alembic baseline creates 6 tables + 8 indexes, no import/startup `create_all`, API runs `alembic upgrade head`, fresh SQLite upgrade verified |
| V1-08 dev hardening | Done | Redis auth, loopback ports, non-root/read-only/limits/no-new-privileges, read-only source mounts, pinned tags, passive analyzer workers |
| Security follow-up | Done | removed v1 `npx tsc`/`dotnet build`/`go build`/Maven/Gradle execution of cloned code |

All tests/evidence are recorded in
[`P1-P2-EXECUTION-STATUS.md`](P1-P2-EXECUTION-STATUS.md) §2b–§2c. Remaining
work is Phase 3 (P3-03…P3-06 after P3-01/P3-02 below), additional Phase 2
bridge families, and optional release ops (cross-platform binaries, container
digest pinning, coverage gate).

## 0d. Progress update — 2026-12-15 (Phase 3 start)

| Item | Status | Evidence |
|---|---|---|
| P3-01 versioned schemas + compatibility fixtures | Done | `schemas/{finding,extension-manifest,artifact,event,extension-protocol}.schema.json`, `schemas/registry.json`; all published by `pcara schemas`; fixtures in `fixtures/contracts-v1/`; registry/drift tests; `docs/CONTRACTS-V1.md` |
| P3-02 external process adapter + conformance suite | Done | new `pcara-extension` crate implementing manifest policy validation, wire schema/version/finding checks and bounded process runner (timeout, cancellation, output limits, cleared env, malformed/invalid output rejection, failure propagation); 8 recorded-fixture conformance tests; CLI `pcara extension validate/run`; `docs/CONTRACTS-V1.md` |

| P3-03 v1 Python analyzer port | Done | new `pcara-analyzers` crate ports all five legacy analysis types onto Tree-sitter with findings/diagnostics/edges + tool/version provenance; `fixtures/v1-python-parity` compares live legacy vs Rust output; CLI `pcara analyze-v1`; `docs/P3-ANALYZER-PARITY.md` |

| P3-04 SARIF 2.1.0 importer/exporter | Done | `pcara-analyzers/src/sarif.rs`: SARIF 2.1.0 import to schema-valid normalized findings with status/severity/confidence/provenance preservation, safe path/range/version validation, logical-location graph entities, skipped-no-location diagnostics, deterministic IDs, export round-trip; CLI `pcara sarif import/export`; fixtures `fixtures/sarif-v2.1/`; `docs/P3-SARIF.md` |

| P3-05 AI provider/egress layer | Done | new `pcara-ai` crate: `ModelProvider`/`EmbeddingProvider`, OpenRouter/Gemini/local OpenAI adapters, restrictive default egress policy with data-class auth, secret redaction, per-call request records (denied/failed included), run token/cost budget caps, JSON-schema structured-output validation, 429/5xx retries; 8 recorded-fixture conformance tests via loopback mock server; offline `pcara ai status`; `docs/P3-AI.md` |
| P3-06 React UI parity matrix + contract migration | Done | `docs/P3-UI-PARITY-MATRIX.md` covers every FastAPI route with delegated sign-off; `frontend/src/services/contracts.js` normalizes legacy single/multi-language output and schema 1.0.0 findings; Analysis/Dashboard/Repositories/App pages migrated with honest unknown/unavailable states, repository details endpoint and auth catch-all; 7 Node tests + extended legacy UI policy test |

Phase 3 is complete (P3-01…P3-06). See
[`CONTRACTS-V1.md`](CONTRACTS-V1.md),
[`P3-ANALYZER-PARITY.md`](P3-ANALYZER-PARITY.md),
[`P3-SARIF.md`](P3-SARIF.md), [`P3-AI.md`](P3-AI.md) and
[`P3-UI-PARITY-MATRIX.md`](P3-UI-PARITY-MATRIX.md).
The formerly optional Phase 2 bridge families were completed in §0e and the
release/ops follow-ups in §0f.

## 0e. Progress update — 2026-12-15 (Phase 2 completion)

| Item | Status | Evidence |
|---|---|---|
| P2-08 YAML OpenAPI + bridge-input retention | Done | `pcara-bridges` reads `.json/.yaml/.yml` OpenAPI/Swagger; `pcara-project::is_bridge_input` retains non-language bridge inputs; unit tests + YAML fixture channel + restored goldens (`http-openapi` 8, `grpc-basic` 4, `ffi-c-basic` 2) |
| P2-09 Message-queue adapter | Done | `pcara-bridges/src/message.rs`: Kafka/RabbitMQ/Redis/NATS/SQS producer/consumer patterns across Python/TS/JS/Rust/Go/C#; broker+topic confirmed, unknown broker candidate, mismatch rejected; 3 unit tests + `phase2-extended` bridge |
| P2-10 Shared-config adapter | Done | `pcara-bridges/src/shared_config.rs`: JSON/YAML/TOML/INI/properties/env key flattening + explicit lookup correlation; config filename/dir guard excludes dashboards/manifests; 4 unit tests incl. negative regression + 4 `phase2-extended` bridges |
| P2-11 Generated-code adapter | Done | `pcara-bridges/src/generated.rs`: generated marker + explicit schema path or unique proto package; generator provenance; ambiguity/unknown rejected; 3 unit tests + 6 `otel-demo` bridges + 2 `phase2-extended` bridges |
| P2-12 Non-Python gRPC servers | Done | `pcara-bridges/src/grpc.rs`: Go embedding/registration with `go_package`, C# `ServiceBase` with namespace/package resolution, JS/TS `addService` handlers; `otel-demo` confirms 24 records / 12 unique RPC identities, P=R=1.000 |
| P2-13 Real FFI calibration + integration fixture | Done | `scripts/g2_corpus.py` third corpus `ctypesgen-demo` pinned `a90952dd` (1/1, P=R=1.000); ctypesgen `.has/.get` wrapper extraction; `fixtures/phase2-extended` 20 confirmed bridges across all six kinds; workspace tests 154 passed; `docs/PHASE-2-COMPLETION.md` |

Phase 2 is complete (P2-01…P2-13). See
[`G2-CORPUS.md`](G2-CORPUS.md) and
[`PHASE-2-COMPLETION.md`](PHASE-2-COMPLETION.md).

## 0f. Progress update — 2026-12-15 (release/ops follow-ups)

| Item | Status | Evidence |
|---|---|---|
| Cross-platform release binaries | Done | `.github/workflows/release.yml` builds `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin` and `x86_64-pc-windows-msvc` on native hosted runners; `scripts/package_release.py` packages the binary with all published schemas, license/notices, SBOM and changelog as `.tar.gz`/`.zip` plus `.sha256`; release job publishes archives and combined `SHA256SUMS`; packaging and workflow policy covered by `scripts/test_release_ops.py`; local verification packaged the Linux release binary (`sha256sum -c` and `pcara doctor --json` passed) and simulated the Windows zip layout |
| Digest-pinned container images | Done | `docker-compose.dev.yml` pins `postgres:15.8-alpine`, `redis:7.4-alpine` and `chromadb/chroma:0.5.23` by manifest digest; every Dockerfile pins its base image by digest (`python:3.11.9-slim`, `node:18.20-alpine`, `mcr.microsoft.com/dotnet/sdk:8.0.401`, `golang:1.21-alpine`, and `eclipse-temurin:17-jdk-jammy` replacing the removed `openjdk:17-slim` tag); `test_v1_hardening.py` and `test_release_ops.py` enforce digest pins; `services/v1-sbom.cdx.json` records the digests |
| Coverage gate | Done | CI `coverage` job enforces `--fail-under-functions 80`, `--fail-under-lines 80`, `--fail-under-regions 75` (`COVERAGE_MIN_*` env), still uploads `lcov.info`; local `cargo llvm-cov --workspace --locked --summary-only --fail-under-functions 80 --fail-under-lines 80 --fail-under-regions 75` exit 0: regions 84.46%, functions 84.56%, lines 85.79% |

## 0g. Progress update — 2026-12-15 (modular CryptoSec EVM slice)

Owner direction: keep PCARA core generic and build CryptoSec as a modular
feature/plugin for the owner's EVM projects and eventual Polyglot.Guru
monetization. Recorded in [ADR-0013](adr/ADR-0013-cryptosec-module.md).

| Item | Status | Evidence |
|---|---|---|
| Modular CryptoSec boundary | Done | New optional crate `pcara-cryptosec`; core crates have no dependency on it; CLI subcommand `pcara cryptosec audit`; no EVM/detector logic in core; ADR-0013 |
| Published audit/bundle/metadata contracts | Done | `schemas/cryptosec-audit.schema.json`, `cryptosec-bundle.schema.json`, `cryptosec-dependencies.schema.json` and `cryptosec-test-results.schema.json` `1.0.0` added to schema registry, `pcara-export` mirrors/embedding and compatibility fixtures (`cryptosec-*.valid.json`); `pcara schemas` now publishes twelve files |
| EVM project classification/scope | Done | Static Foundry/Hardhat detection, `foundry.toml` TOML `solc_version`/`evm_version`, static Hardhat config version scan (never executed), Solidity pragma extraction, source/test/config scope with PCARA hashes/parse status and repository revision metadata |
| Analyzer output import + graph links | Done | SARIF 2.1.0 through `pcara-analyzers` importer and Slither JSON adapter; normalized findings schema `1.0.0` with producer `cryptosec@0.1.0`, preserved source status/candidates-only, PCARA file/symbol IDs in locations and `graph_entities`, safe path mapping, skipped-location diagnostics, explicit tool version overrides/unknowns |
| Honest artifacts/report | Done | deterministic `audit.json`, `findings.json`, `findings.sarif` and `report.md`; statuses `static-analysis-not-run`/`imported`/`partial`; explicit not-a-professional-audit warning; no-findings-not-clean statement; threat model `not-collected` until supplied; artifact SHA-256 digests |
| Threat model + human triage workflow | Done | `--threat-model FILE` validates assets/actors/trust_boundaries/assumptions (strict fields, non-empty entries) and populates `threat_model.status=provided`; `pcara cryptosec triage <audit-dir> --decisions FILE [--output DIR]` applies human status decisions with manual-review evidence (reviewer/rationale/timestamp/evidence refs), preserves prior review history, is idempotent, rejects unknown/duplicate/invalid decisions, preserves static `audit_id`, and rebuilds deterministic artifacts/report |
| Offline report export / triage report UI | Done | `pcara cryptosec report <audit-dir> [--format html|markdown] [--output FILE]`: re-renders Markdown or produces a self-contained offline HTML triage report (CSP, no external assets/network, status/severity filters/search, threat-model/coverage/tools/manual-review context, HTML escaping of untrusted text); report self-digest is in `audit.json`, avoiding self-hash placeholder |
| Signed/exportable report bundles | Done | ADR-0014 and `cryptosec-bundle.schema.json` `1.0.0`; `pcara cryptosec keygen --private-key FILE --public-key FILE [--force]` (Ed25519 hex, private mode 0600 on Unix, secret never logged); `pcara cryptosec bundle <audit-dir> --output FILE.tar.gz [--signing-key FILE] [--force]` deterministic bounded `.tar.gz` (`audit.json`, `findings.json`, `findings.sarif`, `report.html`, `report.md`, `bundle.json`) with `bundle_id` over audit identity/artifact digests/sizes and optional Ed25519 signature over domain-separated `bundle_id`; `pcara cryptosec verify-bundle <bundle> [--public-key FILE] [--json]` verifies archive bounds/safety, schema, digests, `bundle_id`, audit consistency and optional/expected-key signature semantics |
| Local interactive review server | Done | ADR-0015; `pcara cryptosec review <audit-dir> [--bind 127.0.0.1] [--port 8765] [--json]`: loopback-only binding, random 256-bit token URL + `X-CryptoSec-Token` mutation header, Host/Origin validation, bounded headers/body/timeouts, no external assets/network/code execution, CSP self-contained escaped review UI with filters/evidence/history, `api/state`, `api/decisions` reusing strict triage parser/`apply_triage`/deterministic artifact rebuild, and report download; single-writer local workflow, not hosted multi-user auth |
| Key identifiers + trusted-key sets | Done | ADR-0016; derived `key:sha256:...` key IDs in `keygen --json`, `inspect-key`, `verify-bundle --json` (`signer_key_id`); `verify-bundle --trusted-keys FILE` (64 KiB bounded UTF-8, `#` comments, multiple unique 64-hex keys, combines with `--public-key`, rejects unsigned/unknown signer); Unix signing-key files with group/other bits rejected as insecure |
| Post-quantum report signing | Done (ADR-0023 Accepted) | Hybrid Ed25519 + ML-DSA-65 (FIPS 204, `fips204` 0.5) bundle signatures, both halves required; `keygen` hybrid by default with `--algorithm ed25519`; hybrid keys in `--public-key`/`--trusted-keys`/`--revoked-keys`; per-algorithm trust; `verify-bundle --require-post-quantum`; `cryptosec-bundle.schema.json` `1.1.0` with `1.0.0` bundles still verifying (`fixtures/cryptosec-bundle-legacy/`); `crates/pcara-cryptosec/tests/hybrid_signing.rs` (8 tests) and CLI `cryptosec_hybrid_post_quantum_signing_round_trip`. Release checksum signing tooling is recorded below (`pcara release sign|verify`, ADR-0030); no release key exists yet and `fips204` has not had a third-party audit. |
| Gate / retest / decision export / repeatable inputs | Done | ADR-0017; `pcara cryptosec gate` (severity/status/require-reviewed criteria, JSON/text, exit 3 policy failure); `pcara cryptosec compare` (conservative new/resolved/persisting/status-changed JSON and Markdown); `pcara cryptosec decisions` (strict triage JSON export, idempotent round-trip); repeated `--sarif`/`--slither-json` inputs; `verify-bundle --require-signed`; report/review-page review-progress counts; `verify_bundle` fuzz target; workflow guide |
| Static dependency metadata + recorded test results (Phase 5) | Done | `pcara cryptosec dependencies <path> [--output FILE]` statically parses recognized Foundry/Hardhat files with SHA-256 file provenance, frameworks, declared dependencies/remappings, warnings/limitations (no package manager/build/test execution); `pcara cryptosec test-results <forge-test-json> [--forge-version VERSION] [--output FILE]` normalizes externally recorded `forge test --json` (16 MiB bound, suites/tests/statuses/kinds/reasons, counts, input digest/tool version, warnings/limitations, malformed/unknown-status rejection); published `cryptosec-dependencies`/`cryptosec-test-results` `1.0.0` schemas, fixtures, `parse_forge_test_results` fuzz target and CI smoke |
| Tests + fixture | Done | `fixtures/cryptosec-evm-basic` incl. `threat-model.json` and `fixtures/cryptosec-evm-metadata`; `crates/pcara-cryptosec/tests/audit.rs` (14 tests) incl. Hardhat-config non-execution marker, outside-path rejection, SARIF status preservation, no-analyzer not-run, threat-model validation and triage idempotency/history, HTML escaping/CSP/determinism, deterministic signed/unsigned bundles, tamper/wrong-key/unsafe archive rejection, keygen permissions/formats, key IDs/trusted-key sets and insecure-key refusal; `crates/pcara-cryptosec/tests/review.rs` (1 test) for loopback/token/CSP/escaping/request validation/decision persistence/reviewer history; `crates/pcara-cryptosec/tests/workflow.rs` (3 tests) for gates, comparisons, decision export and review progress; `crates/pcara-cryptosec/tests/evidence.rs` (2 tests) for dependency metadata and recorded test-result normalization/degraded inputs; 8 CLI golden tests for audit, triage/threat-model, report export, keygen/bundle/verify-bundle, key management, review server, gate/compare/decisions/repeated inputs and metadata/test-results; local real EVM repo smoke test with Slither 0.11.5 JSON (58 Solidity files, 469 candidates, partial honestly reported due unrelated TS parse diagnostic) |
| Audit sidecar integration (ADR-0020) | Done | `cryptosec audit --dependencies FILE --test-results FILE` validates/canonicalizes sidecars and writes `dependencies.json`/`test-results.json`; additive optional `sidecars` manifest summaries + `dependencies-json`/`test-results-json` artifact entries with semantic consistency checks; sidecars remain recorded context (unchanged `audit_id`/status/findings) with explicit limitations/unknowns; fail-closed audit-directory loading; in-place triage/review preserve sidecars and triage `--output` copies verified files; `bundle` includes sidecars in canonical order (`bundle_id`/signature coverage) and `verify-bundle` checks exact entry set, digests, schemas and declaration consistency; Markdown/HTML sidecar sections; tests `crates/pcara-cryptosec/tests/sidecars.rs` (4) and CLI `cryptosec_audit_sidecar_bundle_and_triage_commands_work_end_to_end`; CI smoke; `docs/adr/ADR-0020-cryptosec-audit-sidecars.md` |
| Offline key revocation (ADR-0021) | Done | `cryptosec verify-bundle --revoked-keys FILE` accepts 64-hex public keys or `key:sha256:...` key IDs (64 KiB bounded UTF-8, comments/blank lines, normalized key IDs, duplicate/empty/malformed/oversized rejection); revocation wins over `--public-key`/`--trusted-keys` for signed bundles and enables offline rotation overlap (retired key revoked, replacement signer accepted); unsigned bundles keep existing behavior; library `parse_revoked_keys_bytes`/`load_revoked_keys_file`/`verify_bundle_bytes_with_revocations`/`verify_bundle_file_with_revocations`; tests `crates/pcara-cryptosec/tests/revocation.rs` (2) and CLI `cryptosec_verify_bundle_enforces_revoked_keys_and_supports_rotation`; CI smoke rejects revoked signer; `docs/adr/ADR-0021-cryptosec-key-revocation.md` |
| Tier-C worker execution (Foundry/build/test/fuzz tools, optional sandboxed analyzers) | Done (2026-12-23) | Built under ADR-0027 (accepted 2026-12-22): gVisor `runsc`, network none, read-only repository, limits, hard kill, executed-worker evidence, Linux only. `pcara cryptosec worker validate/plan/run/prepare-image`, the `cryptosec-worker-profile` and `cryptosec-worker-result` schemas, worker results attached to audits (`audit --worker-result`), test results from worker runs, reproducible image digests, and runs without root on cgroup v2 with delegation. The `worker-sandbox` CI job runs 14 escape and limit conformance tests as root and without root. The text below describes the earlier gate and is kept for history. `CONTRIBUTING.md`/ADR-0013 forbid executing repository code in analysis paths; `pcara-extension::ProcessAdapter` is Tier-B process hygiene only (cleared env/tmp/timeouts/output caps) and explicitly not an OS filesystem/network/privilege sandbox (`CONTRACTS-V1.md` §3). No sandbox runtime/toolchain is specified or available, and ADR-0022 records the minimum profile contract, isolation conformance tests, pinned toolchain/SBOM and explicit opt-in separation required before implementation. Supported path today: run tools externally in an operator-controlled environment, then import recorded `forge test --json`, SARIF/Slither JSON or static dependency metadata. |
| CryptoSec AI review layer | Done (2026-12-24; ADR-0028 Accepted) | Opt-in `pcara cryptosec ai-review` over the `pcara-ai` gateway: graph slices per risky area (audit findings, state-changing Solidity entry points, and Rust functions in RPC, peer, consensus or key-handling code plus two-call callees via `pcara_rules::risky_rust_area`), line-cited hypotheses, evidence check, refute pass, confirmed/likely/candidate states, `ai-review.json` audit sidecar and bundle coverage; default provider `opencodego` with default model `deepseek-v4.1-flash` (other providers need `--model`, see §0i); hosted egress only with explicit `--allow-source-egress` and a token/cost cap. Tests: `crates/pcara-cryptosec/tests/ai_review.rs` (8), `crates/pcara-rules/src/risk.rs` (2). Pricing (ADR-0010) is deferred until longer testing; the measured live AI-review benchmark (ADR-0028 §7) remains an owner decision. |
| Post-quantum exposure ranking and crypto inventory (CBOM) | Done (2026-12-24, ADR-0029 Accepted) | Exposure tiers on every `PQC-INV-001` finding (heuristic, from functions, callers, paths and packages); `cbom.json` CycloneDX 1.7 crypto inventory in every audit, covered by manifest digests, bundles and signatures; "Quantum readiness" report section. |
| Post-quantum release signing tooling (ADR-0030) | Done (2026-12-24, ADR-0030 Accepted; no release key yet) | `pcara release sign SHA256SUMS --tag TAG --signing-key FILE --output FILE` and `pcara release verify SHA256SUMS --signature FILE (--public-key FILE \| --trusted-keys FILE) [--revoked-keys FILE] [--tag TAG] [--archive FILE ...]`: hybrid Ed25519 + ML-DSA-65 signature (both halves required, Ed25519-only keys refused) over the tag, file name, digest and public keys under the `pcara-release-v1-hybrid` domain, with trusted-key and revocation enforcement and archive hash checks; published `pcara-release-signature` schema `1.0.0` + fixture; `release-keys/trusted.txt` and `revoked.txt` hold comments only. `docs/RELEASE-SIGNING.md` gives the owner's offline runbook. Releases carry checksums only and the release workflow does not verify or check signatures. Tests: `crates/pcara-cryptosec/src/release.rs` (5 unit), CLI `release_sign_and_verify_bind_the_tag_trusted_keys_and_archives` and `release_keys_files_hold_only_hybrid_keys_and_valid_revocations` in `crates/pcara-cli/tests/golden.rs`. |
| Hosted multi-user review, external PKI/key-distribution service, monetization/licensing packaging | Blocked — gated/product decision | Phase 9 work is not authorized by ADR-0010 and the local review server is loopback-only by design (ADR-0015); hosted distribution/certificates/revocation-date policy require external infrastructure; licensing/pricing is an open business decision in ADR-0010. Completed local alternatives: loopback review server, offline reports/bundles, trusted-key sets (ADR-0016), offline revocation lists (ADR-0021), audit sidecars (ADR-0020). |
| Phase 4 PolyForge and Phases 6–9 | Gated/exploratory by design | Scope/design notes for Phase 4 and Phases 6–8 added 2026-12-24 in `docs/PHASE-4-AND-6-8-SCOPE.md`; no PolyForge execution, exploit lab, economic analysis, additional-chain or hosted implementation started; owner decision required before implementation. Phase 9 hosted/PKI/monetization work remains excluded and gated. |

## 0h. Progress update — 2026-12-24 (CryptoSec worker, AI review, CBOM, release signing)

| Item | Status | Evidence |
|---|---|---|
| Opt-in gVisor worker (ADR-0027) | Done | Linux-only `pcara cryptosec worker validate-profile/plan/run/prepare-image`; gVisor `runsc`, network none, read-only repository, resource limits, hard kill, reproducible image digest, executed-worker evidence and test results; rootless run on cgroup v2 with delegation; `worker-sandbox` CI job runs escape/limit conformance tests as root and without root. Details in §0g. |
| CryptoSec AI review (ADR-0028) | Done (ADR-0028 Accepted 2026-12-24) | `pcara cryptosec ai-review` over `pcara-ai`: risky areas (findings, Solidity entry points, Rust RPC/peer/consensus/key-handling functions plus two-call callees via `pcara_rules::risky_rust_area`), cited-line evidence check, refute pass, confirmed/likely/candidate states, `ai-review.json` sidecar and bundle coverage; hosted egress requires explicit opt-in and a budget; default provider/model later set to `opencodego`/`deepseek-v4.1-flash` (§0j). Tests: `tests/ai_review.rs` (8), `pcara-rules/src/risk.rs` (2). |
| CBOM and exposure ranking (ADR-0029) | Done | `cbom.json` CycloneDX 1.7 inventory from `PQC-INV-001`, heuristic exposure tiers on those findings, "Quantum readiness" report section, CBOM covered by manifest digests and bundles. |
| Release signing tooling (ADR-0030) | Done (no release key yet) | `pcara release sign|verify` hybrid Ed25519 + ML-DSA-65 signature over `SHA256SUMS`, `pcara-release-signature` schema `1.0.0`, trusted/revoked key enforcement, archive checks; `release-keys/` comments only; offline owner runbook in `docs/RELEASE-SIGNING.md`. Releases stay checksums-only until a key is published; the release workflow does not verify signatures. |
| Verification (2026-12-24, Windows) | Pass | `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked --no-fail-fast` (297 passed, 0 failed, 0 ignored), `cargo check --manifest-path fuzz/Cargo.toml --locked` pass. The fuzz lockfile was synced with the new `pcara-rules` dependency after hosted CI's fuzz job caught it stale. |

## 0i. Progress update — 2026-12-24 (AI review providers, OpenCode Go default, Phase 4 / 6–8 scope notes)

| Item | Status | Evidence |
|---|---|---|
| AI review provider adapters and OpenCode Go default | Done (ADR-0028 accepted 2026-12-24) | New `pcara-ai` adapters `OpenCodeGoProvider` (`opencodego`, `OPENCODE_API_KEY`), `OpenAiProvider` (`OPENAI_API_KEY`), `AnthropicProvider` (`ANTHROPIC_API_KEY`), `MuseProvider` (`MODEL_API_KEY`) and `MiMoProvider` (`MIMO_API_KEY`), exported for CLI use, with OpenCode Go `User-Agent`/stable `x-opencode-session` and `usage.opencode` billing metadata, OpenAI/Meta `max_completion_tokens`, OpenAI reasoning-family temperature omission, Anthropic Messages mapping and unsupported-tool refusal, MiMo JSON-object mode + gateway validation, and `oc_sk_*` redaction. `pcara cryptosec ai-review` defaults to `--provider opencodego` and `--model deepseek-v4.1-flash` for that provider only; other providers need `--model`; hosted egress still needs `--allow-source-egress <provider>` and a cap. `pcara ai status --json` reports the new flags and defaults offline. Only OpenRouter has per-request retention routing; other hosted providers require an operator-chosen zero-retention model/account. Tests: `crates/pcara-ai/tests/conformance.rs` (13), `crates/pcara-ai/src/providers.rs` (1 unit), CLI golden `ai_status_is_offline_by_default_and_makes_no_provider_call` and `cryptosec_ai_review_is_opt_in_and_attaches_to_audits_and_bundles`; docs `docs/P3-AI.md`, ADR-0028, `CRYPTOSEC-EVM.md`, `CRYPTOSEC-EVM-WORKFLOW.md`, README, `TEST-MATRIX.md`, `CHANGELOG.md`. |
| Phase 4 PolyForge and Phases 6–8 scope notes | Done (scope/design only; implementation gated) | `docs/PHASE-4-AND-6-8-SCOPE.md`: shared guardrails plus goal, scope, out-of-scope and entry criteria for Phase 4 PolyForge integration, Phase 6 laboratory depth, Phase 7 economic/value-flow analysis and Phase 8 ecosystem/additional-chain coverage. Phase 9 hosted/PKI/monetization excluded and gated. |
| Verification (2026-12-24, Windows, Python 3.12.10 on PATH) | Pass | `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked --no-fail-fast` (303 passed, 0 failed, 0 ignored), `cargo check --manifest-path fuzz/Cargo.toml --locked`; Python release-ops, benchmark, auth, RAG-disabled and v1 policy/clone/hardening/job-lifecycle scripts exit 0; `scripts/cryptosec_benchmark.py --offline` exit 0; `node --test frontend/tests/contracts.test.cjs` 7 passed. |

## 0j. Progress update — 2026-12-24 (ADR-0028 accepted, DeepSeek V4.1 Flash default, pricing deferred)

| Item | Status | Evidence |
|---|---|---|
| ADR-0028 accepted for CryptoSec | Done | Owner approval on 2026-12-24: "0028 is approved for cryptosec". `docs/adr/ADR-0028-cryptosec-ai-review-layer.md` is Accepted; `docs/adr/README.md` updated. The ADR records the DeepSeek ZDR caveat: 0-day retention on OpenCode Go is under DeepSeek's ZDR agreement, renewed monthly and valid through 2026-12-31 at the time of writing. |
| OpenCode Go default model | Done | `pcara cryptosec ai-review` now defaults to `deepseek-v4.1-flash` (DeepSeek V4.1 Flash 1214) for the default `opencodego` provider; other providers still need `--model`, and hosted egress still needs `--allow-source-egress <provider>` plus a cap. Updated CLI constant/help, `pcara ai status --json`, conformance fixture/test, golden test, and docs. |
| Pricing deferred until longer testing | Decision recorded | Owner direction 2026-12-24: longer testing before pricing. Pricing (ADR-0010) remains gated/deferred; no pricing work started. The measured live AI-review benchmark (ADR-0028 §7) is still to run. |
| Verification (2026-12-24, Windows) | Pass | `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked --no-fail-fast` (303 passed, 0 failed, 0 ignored), `cargo check --manifest-path fuzz/Cargo.toml --locked` pass. |

## 0k. Progress update — 2026-12-24 (MCP stdio server for AI coding harnesses)

| Item | Status | Evidence |
|---|---|---|
| Local MCP server (`pcara mcp`) | Done | New `crates/pcara-cli/src/mcp.rs` and `pcara mcp` subcommand. Newline-delimited JSON-RPC 2.0 over stdio; supports modern MCP `2026-07-28` (`server/discover`, per-request `_meta`, `resultType`, `ttlMs`/`cacheScope`, server info metadata) and legacy `initialize` (`2025-11-25`, `2025-06-18`, `2025-03-26`, `2024-11-05`); stdout carries only protocol messages and stdin EOF exits cleanly. Eleven default tools wrap fixed `pcara` CLI argument vectors with no shell: `pcara_doctor`, `pcara_ai_status` (offline provider/default status), `pcara_languages`, `pcara_scan`, `pcara_check`, `pcara_validate`, `pcara_query`, `pcara_impact`, `pcara_cryptosec_audit`, `pcara_cryptosec_gate`, `pcara_cryptosec_compare`. `pcara_cryptosec_ai_review` is listed and callable only with `pcara mcp --allow-ai-review`, and still requires explicit `allow_source_egress` plus `max_tokens`/`max_cost`; it goes through the `pcara-ai` gateway (default `opencodego`/`deepseek-v4.1-flash`). Dynamic server instructions steer the harness: AI review is not exposed by default; with the flag it is only for explicit user-requested reviews. No gVisor worker, extension, key or signing tool is exposed; default tools make no network calls and no repository code executes. 256 KiB output cap; JSON objects mirrored as `structuredContent`; tool errors `isError: true`; protocol errors for malformed metadata/unknown tools/versions. Client configs for OpenCode, Claude Code and Codex in `docs/MCP.md`; README links it. Local setup: installed `pcara` to `~/.cargo/bin`, registered `pcara mcp --allow-ai-review` globally in OpenCode and added global steering (see chat/setup, 2026-12-24). Tests: `crates/pcara-cli/tests/mcp.rs` (5). |
| Verification (2026-12-24, Windows) | Pass | `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked --no-fail-fast` (308 passed, 0 failed, 0 ignored), `cargo check --manifest-path fuzz/Cargo.toml --locked` pass; `cargo test -p pcara-cli --test mcp --locked` 5 passed. |

## 0l. Progress update — 2026-12-24 (local browser dashboard and API key settings)

| Item | Status | Evidence |
|---|---|---|
| Local browser dashboard (`pcara ui`) | Done | New `crates/pcara-cli/src/ui.rs`, `Ui(UiArgs)` subcommand, and `config.rs` local credential loader. Loopback-only HTTP server on `127.0.0.1` with random per-session URL token, strict CSP/security headers, self-contained HTML/CSS, no external assets/scripts/network/AI calls and no repository code execution. Pages: Overview, Findings (coverage), CryptoSec (audit findings, limitations/unknowns, sidecars, CBOM, generated `report.html`), AI status, Settings. Read-only analysis pages; API key settings write only the local credentials file. Request head/body caps 16 KiB, JSON reads 64 MiB, HTML escaping everywhere, render caps. `--json` prints the bound URL; default discovery of `pcara-out` and `cryptosec-out`. |
| API key settings | Done | Settings page can save/clear `OPENCODE_API_KEY`, `OPENROUTER_API_KEY`, `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `MODEL_API_KEY`, `MIMO_API_KEY`, `GEMINI_API_KEY` in `%APPDATA%\pcara\credentials.json` / `~/.config/pcara/credentials.json` (`PCARA_CONFIG_DIR` override), mode 0600 on Unix. Environment variables take precedence; keys are never echoed and only configured/source state is shown. Tokenized same-origin form POST with Origin check, known key names, 16 KiB body cap; no read-back endpoint. `pcara` loads saved keys at startup so new CLI/MCP-spawned AI review calls use them. Tests: `crates/pcara-cli/tests/ui.rs` (3), in-process `ui.rs`/`config.rs` unit tests (16; keeps server and credential coverage measured under `cargo llvm-cov` even though integration tests spawn the binary as a subprocess), isolation via `PCARA_CONFIG_DIR` in CLI/MCP test helpers. Docs: `docs/UI.md`, README, `P3-AI.md`. |
| Verification (2026-12-24, Windows + hosted CI) | Pass | `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked --no-fail-fast` (327 passed, 0 failed, 0 ignored), `cargo check --manifest-path fuzz/Cargo.toml --locked` pass; `cargo test -p pcara-cli --test ui --locked` 3 passed. Hosted CI run [`51672232164`](https://github.com/kdsmith18542/pcara/actions/runs/51672232164) green (8/8 jobs); coverage artifact reports 85.79% lines and 81.22% functions (thresholds 80% / 80% / 75% regions). |

## 0m. Progress update — 2026-12-24 (Phase 4/6–8 choices and first deliverables)

| Item | Status | Evidence |
|---|---|---|
| Phase 4/6–8 owner decisions | Done (delegated) | Owner delegated the choices on 2026-12-24. `docs/PHASE-4-AND-6-8-DECISIONS.md` records the choice to prioritize Phase 7 (deterministic economic/value-flow analysis), defer Phase 4 recorded-file PolyForge integration until a PolyForge output sample/format exists, defer Phase 6 laboratory depth to a future lab-policy ADR (conservative, reuse ADR-0027 worker only), and name Solana/Anchor (Rust) as the first Phase 8 candidate if authorized (reuses the existing Rust parser). |
| Phase 4 first deliverable | Done (design only) | One-page interface mapping and fixture plan in `docs/PHASE-4-AND-6-8-DECISIONS.md`: PCARA outputs read-only, proposed recorded `polyforge-results.json` sidecar/extension record with provenance, `fixtures/polyglot-basic`, no code import or process adapter. No PolyForge source or current output sample exists in this repository or in the owner's GitHub repositories, and no local checkout was found in the user directories searched. The owner supplied the original PolyForge Technical Specification v0.2 (may be stale) and corrected its domain: `polyglot.guru` is live, not `polyrepo.solutions`; spec details: CLI `polyforge`, `Forge.toml`, Rust/Node/Python/Go adapters, `polyforge.graph.v1`/`polyforge.context.v1` and diagnostic JSON, but no PCARA import/export contract; implementation waits for a current PolyForge schema/sample and confirmation the spec is current. |
| Phase 6 first deliverable | Done (design only) | Design note and conformance plan: no symbolic execution/fork RPC/exploit reproduction; any future dynamic step stays behind the ADR-0027 gVisor worker with pinned image/SBOM, corpus and budget; conformance checklist recorded. |
| Phase 7 first deliverable | Done (design only; priority phase) | Rule/input inventory (T1–T3, candidate rules `SOL-ECON-001` unbounded economic setter, `SOL-ECON-002` divide-before-multiply, `SOL-ECON-003` `msg.value` in loop), draft `cryptosec-economic-inputs` 1.0.0 sidecar sketch, fixture/benchmark plan and implementation sequence in `docs/PHASE-4-AND-6-8-DECISIONS.md`. |
| Phase 8 first deliverable | Done (design only; deferred) | Capability matrix and fixture plan selecting Solana/Anchor (Rust) as the first candidate if authorized, using the existing Rust parser and additive framework labels; EVM L2s already covered; Move/Sui/Aptos, Vyper and Cairo deferred. No implementation started. |
| Verification (2026-12-24) | Pass | Docs-only change; hosted CI on the docs commit remains green (8/8 jobs). |

## 0n. Progress update — 2026-12-24 (Phase 7 economic rules and schema)

| Item | Status | Evidence |
|---|---|---|
| Phase 7 economic/value-flow rules | Done | `SOL-ECON-001` (unbounded numeric fee/rate/ratio/bps/percent/threshold/quorum setter), `SOL-ECON-002` (divide-before-multiply value arithmetic) and `SOL-ECON-003` (`msg.value` in a loop in a function that also transfers or credits value) implemented in `crates/pcara-rules/src/solidity.rs`, registered in `RuleInfo`, with syntax-local limitations documented in `not_checked`. Unit tests in `solidity.rs` (8 tests) and fixture integration test in `crates/pcara-rules/tests/check.rs` (4 tests). |
| Phase 7 fixture and labels | Done | New synthetic `fixtures/cryptosec-economic-basic/`: `contracts/Treasury.sol` positive cases, `contracts/SafeTreasury.sol` near misses, `test/Treasury.t.sol` skipped test path, and `labels.json` with expected rule/path/line/snippet. The integration test asserts exact normalized findings and schema validity; rust-crypto check golden updated only for the new rule inventory and not-checked text (findings unchanged). |
| `cryptosec-economic-inputs` 1.0.0 schema | Done | Additive/optional schema published in `schemas/` and `crates/pcara-export/schemas/`, registered in `registry.json`, embedded via `PublishedSchema`, with compatibility fixture `fixtures/contracts-v1/cryptosec-economic-inputs.valid.json` and negative shape tests (path traversal, unknown source, empty/invalid bounds, unknown field, malformed snapshot ID). |
| Economic-inputs audit sidecar | Done | `pcara cryptosec audit --economic-inputs FILE` validates a `cryptosec-economic-inputs` 1.0.0 document (16 MiB cap, optional snapshot_id must match), writes `economic-inputs.json`, records `sidecars.economic_inputs` (canonical file, SHA-256, counts, normalized assumptions and limitations) and an `economic-inputs-json` artifact. Markdown/HTML reports render assumptions/limitations with non-advice wording; load/triage copy/bundle/verify include the file in canonical order after `dependencies.json`; tampered or mismatched sidecars are rejected. Tests: `crates/pcara-cryptosec/tests/economic_sidecar.rs` (2), `crates/pcara-cli/tests/economic.rs` (1), fixture example `fixtures/cryptosec-economic-basic/economic-inputs.json`; schema `cryptosec-audit.schema.json` extended additively without a version change. |
| Verification (2026-12-24, Windows) | Pass | `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings` pass; `cargo test --workspace --locked --no-fail-fast` pass after the implementation and sidecar attachment changes (hosted CI verified separately). |

## 0o. Progress update — 2026-12-24 (Phase 6 sandbox/lab policy approved)

| Item | Status | Evidence |
|---|---|---|
| Phase 6 laboratory/sandbox policy | Accepted (delegated owner approval) | [ADR-0031](adr/ADR-0031-cryptosec-laboratory-sandbox-policy.md) accepted 2026-12-24 on the owner's delegated direction ("approve the decisions for me in a way that's best for the project including sandbox"). It fixes gVisor `runsc` as the only execution backend (ADR-0027 controls: no network, read-only inputs, pinned image/SBOM/license review, uid 65534/no caps, cgroup limits, hard wall-clock kill, bounded output, symlink-safe collection, cleanup, rootless only with cgroup v2, fail closed), approves existing test evidence plus pinned fuzzing/invariant profiles after conformance, rejects fork RPC/exploit reproduction in the local sandbox, approves the corpus and resource/cost ceilings (4 CPUs, 4,096 MB memory, 512 PIDs, 4,096 MB scratch, 4 MiB stdout/stderr, 900 s wall-clock, 60 s default fuzz smoke, no new hosted spend). No sandbox code change needed: the existing worker and `worker-sandbox` CI job implement these controls. |
| Other Phase 4/6–8 approvals | Approved/recorded | `docs/PHASE-4-AND-6-8-DECISIONS.md` updated: no owner decision remains open for Phase 4/6/7/8; Phase 4 recorded-file design approved and waits only on a current PolyForge schema/sample; Phase 7 implemented (rules, schema, sidecar, reports/bundles/tests); Phase 8 Solana/Anchor chosen as the first ecosystem increment, not yet started. Hosted Phase 9, pricing, release key and fips204 audit remain outside this delegation. The supplied PolyForge v0.2 spec is saved at `docs/POLYFORGE-TECHNICAL-SPEC.md` with the `polyglot.guru` domain/branding correction and a stale-content revision note. |
| Verification (2026-12-24) | Pass | Policy/decision docs and ADR-0031 only; existing gVisor conformance implementation and CI job unchanged. Hosted CI verified separately on the docs commit. |

## 0p. Progress update — 2026-12-24 (Phase 8 Solana/Anchor classification)

| Item | Status | Evidence |
|---|---|---|
| Solana/Anchor static classification | Done | `crates/pcara-cryptosec/src/project.rs` passively detects `Anchor.toml` and `anchor-*`/`solana-*` Cargo dependencies and adds additive `anchor`/`solana` labels to `project.frameworks` while keeping `ecosystem: rust`, schema `1.1.0` and the unchanged `cargo` label. No code is executed and no new parser is added. |
| Fixture and test | Done | New synthetic `fixtures/cryptosec-solana-basic/` (Anchor.toml, Cargo.toml with `anchor-lang`, toolchain pin, Anchor-style program, README) and `crates/pcara-cryptosec/tests/phase8_solana.rs` asserting classification (`anchor`, `cargo`, `solana`), schema validity, `StaticAnalysisNotRun` status, configuration files and report rendering. |
| Verification (2026-12-24) | Pass | `cargo fmt --all -- --check`, workspace clippy with `-D warnings`, fuzz check and full workspace tests pass; hosted CI verified separately on the implementation commit. |

## 0q. Progress update - 2026-12-24 (optional PolyForge module)

| Item | Status | Evidence |
|---|---|---|
| `pcara-polyforge` crate and CLI | Done (module, worker execution, local/remote cache, analyzers, supply chain, policy, plugins, diagnostics/summary) | New optional first-party crate `crates/pcara-polyforge` and `pcara polyforge` subcommand (`crates/pcara-cli/src/polyforge.rs`). Commands: `detect`, `graph` (text/JSON/DOT/Mermaid), `plan`, `affected` (`--changed` recorded paths or read-only `git diff --base`), `context`, `explain`, `explain cache`, `analyzers`, `audit normalize`, `audit plan`, `licenses`, `sbom`, `policy check`, `diagnostics`, `summary`, `lock`, `verify-lock` (exit 3 on drift), `ci github` (`--write`/`--force`), `worker-profile`, `run`, `build`, `test`, `cache` (`cache stats` alias), `cache-stats`, `clean`, `cache-server`. Workspace detection for Rust/Node/Python/Go and generic `Forge.toml`; workspace-local manifest/path/name/module/manual edges; default + configured tasks with explicit `argv` and declared scratch outputs; built-in `audit` analyzer presets for Rust/Node/Python/Go (explicit argv, non-cached, network none) and `audit normalize` for recorded cargo-audit/npm-audit/pip-audit/govulncheck JSON (`polyforge.audit.v1`); manifest-only `plugin_files` TOML plugins (detect/create packages or attach explicit-argv tasks, task conflict warnings, bounded/no code execution); license reports (`polyforge.licenses.v1`), deterministic CycloneDX 1.7 SBOM (official schema validated), policy checks (`polyforge.policy.v1`, license/lockfile/vulnerability/script rules, exit 3), versioned diagnostics (`polyforge.diagnostics.v1`) and Markdown/JSON summary (`polyforge.summary.v1`), policy hash in `Forge.lock`; `^task`/`//pkg:task`/`*:task` planning with cycle (`PF-GRAPH-001`) and missing-dependency diagnostics; stable `polyforge.*.v1` JSON and `Forge.lock` version 1 hashes; deterministic `polyforge.cache.v1` cache keys (optional validated profile digest); local cache `.polyforge/cache/tasks/<sha256>/entry.json` + output blobs with store/restore, size/SHA-256 verification, atomic temp swaps, output-path confinement, corruption detection/repair, `cache-hit.json`, `explain cache` changed components/inputs, cache stats and cache-only clean; opt-in HTTP(S) remote cache prototype (`[cache.remote]` + `cache-server`, bearer token env, client pull/push with remote identity/size/SHA-256 verification, server route/auth/path validation and oldest-entry eviction) plus S3-compatible client backend (path-style URLs, AWS SigV4 signing, env-only access/secret/optional session credentials, bucket/region/prefix validation); task-id targets (`//pkg:task`) for plan/worker-profile/cache/run/build/test, `build`/`test` task aliases, `explain package|task|affected` forms, `affected --since/--run` aliases and strict reproducibility preflight (`--strict`: Forge.lock verification, per-ecosystem lockfiles and toolchain records, exit 3 without fallback); validated worker-profile generation applying ADR-0031 limits; `run` skips matching local cache entries and otherwise executes plan tasks only through the existing opt-in ADR-0027/ADR-0031 gVisor worker (fail closed, no host/shell fallback, stops on first failure, writes per-task worker results and `polyforge.run.v1`). |
| Fixtures, tests and docs | Done | Synthetic `fixtures/polyforge-polyglot/` (Rust + Node + Python + Go + Forge.toml), `fixtures/polyforge-supply-basic/` (recorded dependencies/vulnerabilities + analyzer fixtures) and `fixtures/polyforge-plugin/` (manifest-only CMake plugin); `crates/pcara-polyforge/tests/polyforge.rs` (12 tests + 2 crypto unit tests) and `crates/pcara-cli/tests/polyforge.rs` (8 tests); `docs/POLYFORGE.md`; README/CHANGELOG/decisions/TEST-MATRIX updated. WASM/dynamic plugins, hosted cache services, external PolyForge interop and hosted SaaS features remain later increments. |
| Verification (2026-12-24) | Pass | `cargo fmt --all -- --check`, workspace clippy with `-D warnings`, `cargo check --manifest-path fuzz/Cargo.toml --locked` and full workspace tests pass; hosted CI verified on the implementation commit. |

## 0r. Progress update - 2026-12-24 (Phase 8 CosmWasm/ink! classification)

| Item | Status | Evidence |
|---|---|---|
| CosmWasm/ink! static classification | Done | `crates/pcara-cryptosec/src/project.rs` detects CosmWasm (`cosmwasm-std`, `cosmwasm-*`, `cw-*`, `cw_*`, `cw2`) and ink! (`ink`, `ink-*`, `ink_*`) Cargo dependencies passively, adding `cosmwasm`/`ink` labels to `project.frameworks` while keeping `ecosystem: rust`, `cargo` and schema `1.1.0`; no execution, RPC or new parser. |
| Fixtures and test | Done | Synthetic `fixtures/cryptosec-cosmwasm-basic/` and `fixtures/cryptosec-ink-basic/` with `crates/pcara-cryptosec/tests/phase8_cosmwasm_ink.rs` asserting classification, schema validity, `StaticAnalysisNotRun` status, configuration files and report rendering. |
| Verification (2026-12-24) | Pass | `cargo fmt --all -- --check`, workspace clippy with `-D warnings`, fuzz check and full workspace tests pass; hosted CI verified on the implementation commit. |
## 1. Verdict
| Area | State |
|---|---|
| Phase 0/1 gates | G0 and G1 passed (2026-12-05); evidence in `docs/G0-G1-REVIEW.md` |
| Phase 1 hardening + Phase 2 bridge graph | P1-02…P1-10 and P2-01…P2-13 done; G2 passed (2026-12-15) with HTTP/gRPC/FFI real corpora |
| Phase 3 contracts/extensions/AI/UI | P3-01…P3-06 done; signed UI parity matrix in `docs/P3-UI-PARITY-MATRIX.md`; additional read-only local browser dashboard (`pcara ui`) with API key settings in `docs/UI.md` |
| v1 Python stack | Legacy opt-in behind the `legacy` Compose profile; V1-01…V1-09 done; FastAPI remains a compatibility layer |
| CryptoSec EVM module | Optional modular add-on (`pcara-cryptosec`; schemas `cryptosec-audit` 1.0.0/1.1.0/1.2.0, `cryptosec-bundle` 1.1.0 with `1.0.0` still verifying, `cryptosec-dependencies` 1.0.0, `cryptosec-test-results` 1.0.0/1.1.0, `cryptosec-worker-profile` 1.0.0, `cryptosec-worker-result` 1.0.0, `cryptosec-ai-review` 1.0.0; SARIF/Slither import, graph-linked candidates, Rust-only and mixed Rust/Solidity audits, threat model input, human triage manual-review workflow, loopback-only local interactive review server, offline HTML/Markdown report export, signed/unsigned report bundles with Ed25519 or hybrid Ed25519 + ML-DSA-65 signatures, derived key IDs, trusted-key sets, offline revocation lists and offline verification, gate/compare/decisions, audit sidecars, static dependency metadata, recorded Forge/cargo test-result normalization, opt-in Linux-only gVisor worker with executed-worker evidence, opt-in AI review with `ai-review.json` sidecar (ADR-0028 accepted 2026-12-24; default provider `opencodego`, default model `deepseek-v4.1-flash`; other hosted providers selectable), post-quantum exposure ranking and CycloneDX 1.7 CBOM, honest reports); hosted/remote auth and lab depth open, the measured live AI-review benchmark remains to be run, and pricing is deferred until longer testing |
| Release signing (ADR-0030) | `pcara release sign` and `pcara release verify` with the `pcara-release-signature` `1.0.0` schema implemented; offline hybrid signing by the owner; no release key exists yet, so releases carry checksums only and the release workflow does not verify signatures |
| Phase 4 / Phases 6-9 | Phase 4/6-8 decisions approved by owner delegation (`docs/PHASE-4-AND-6-8-SCOPE.md`, `docs/PHASE-4-AND-6-8-DECISIONS.md`). Phase 7 is implemented (rules, fixture/labels, `cryptosec-economic-inputs` 1.0.0 schema, audit/report/bundle sidecar attachment). Phase 6 laboratory/sandbox policy is accepted in ADR-0031 (gVisor-only sandbox, approved corpus/budget; no fork RPC/exploit; existing ADR-0027 worker implements controls). Phase 4 PCARA-side PolyForge module is implemented (`pcara polyforge`: detect/graph/plan/affected/context/explain/explain cache/analyzers/audit/licenses/sbom/policy/diagnostics/summary/lock/verify-lock/ci github/worker-profile/run/build/test/cache/cache-stats/clean/cache-server, `docs/POLYFORGE.md`), including worker-profile generation, opt-in gVisor worker task execution, deterministic cache keys, local cache populate/restore/explain/stats/clean, opt-in bearer-token HTTP remote cache prototype with S3-compatible client backend, analyzer presets/normalization, license/SBOM/policy commands, diagnostics/summary and manifest-only plugins; external PolyForge recorded-file interop waits for a current PolyForge format sample, and WASM/dynamic plugins/hosted cache services/hosted SaaS remain future increments; Phase 8 Rust ecosystem increments are implemented (Solana/Anchor, CosmWasm and ink! passive framework labels with fixtures `cryptosec-solana-basic`, `cryptosec-cosmwasm-basic`, `cryptosec-ink-basic`, schema unchanged at `1.1.0`); Phase 9 hosted/PKI/monetization remains excluded |
| Remaining backlog | Gated/blocked only: pricing of AI review (ADR-0010), deferred until longer testing, the measured live AI-review benchmark (ADR-0028 section 7), creating/publishing the PCARA release key and signing releases offline (ADR-0030), authenticated remote/hosted multi-user review (Phase 9), external key distribution/PKI service, monetization/licensing packaging (ADR-0010 business decisions), external PolyForge recorded-file interoperability (waiting for a current PolyForge sample), PolyForge WASM/dynamic plugin execution, hosted cache services and hosted SaaS features, further Phase 8 ecosystems beyond the implemented Solana/Anchor and CosmWasm/ink! Rust classification (Move/Sui/Aptos and Vyper/Cairo need a new parser/schema fixture/ADR), Phase 6 profile-specific fuzzing images needing SBOM/license review and gVisor conformance (policy accepted in ADR-0031), and a third-party audit of `fips204`. The PCARA-side PolyForge module (including local cache, HTTP/S3 remote cache, analyzer presets/normalization, license/SBOM/policy, diagnostics/summary and manifest-only plugins), Phase 6 sandbox/lab policy, Phase 7 economic rules/schema/sidecar attachment and Phase 8 Solana/Anchor plus CosmWasm/ink! classification are implemented/covered; all other locally actionable items are complete. |

Earlier sections below preserve the original audit baseline for history; the
current execution status is recorded in §0a–§0q.

## 2. Verified current state

- Rust workspace: 8 crates, ~5.3k lines, Python + TypeScript/TSX Tree-sitter
  parsing, snapshot/graph JSON, schema 0.1.0, CLI `scan` / `languages` /
  `validate` / `doctor`.
- `cargo fmt --check`: clean. `cargo clippy --workspace --all-targets -- -D
  warnings`: clean. `cargo test --workspace`: **37 passed, 0 failed** (13
  golden CLI + 24 unit). `doctor`: pass. Four fixture scans validate.
- Self-scan reproduces the status-doc counts: 133 files discovered, 46
  analysed, 486 symbols, 181 imports, 236 references; release smoke 0.05 s,
  ~10.8 MiB.
- Determinism holds for ordinary paths; output-path edge cases and invalid
  inputs break it (§4).
- **Everything above is untracked.** `git ls-files` returns nothing for
  `Cargo.toml`, `Cargo.lock`, `crates/`, `schemas/`, `fixtures/`, `.github/`,
  `docs/adr/`, or `docs/PHASE-1-*`. A fresh clone is v1 only.
- v1 Compose has 9 services and no profiles, so `docker compose up` still
  starts it by default. The 16 v1 baseline fixes are uncommitted and
  load-bearing.

## 3. P0 — gate blockers (execute in order)

| ID | Task | Owner | Depends on | Acceptance | Est. |
|---|---|---|---|---|---|
| P0-01 | Commit the v1 baseline fixes as their own commit(s), before any Phase 1 content. | Platform | — | `git diff` contains no v2 files; v1 still starts as before; commit message records the 16 fixes. | S |
| P0-02 | Commit the Phase 1 workspace in logical commits (crates, schemas, fixtures, docs, CI, ADRs). | Rust engineer | P0-01 | `git archive HEAD` contains `Cargo.toml`, `Cargo.lock`, `crates/`, `schemas/`, `fixtures/`, CI. | M |
| P0-03 | Make CI real: run the committed workflow on push/PR, require fmt, clippy, tests, doctor, all four fixture scans, validation, determinism. Add `--locked`, `permissions`, timeouts. | Platform | P0-02 | CI run is green on the branch and linked from the G1 report; a fresh clone reproduces it locally. | S |
| P0-04 | Fix the build contract: pin an exact toolchain, commit `Cargo.lock`, raise or fix MSRV (tree-sitter 0.27 requires Rust 1.90, not 1.85), add `--locked`. | Rust engineer | P0-02 | `cargo build --locked` on a clean checkout with the pinned toolchain; documented MSRV matches `Cargo.toml` and CI. | S/M |
| P0-05 | Align the CLI contract: make `pcara scan <fixture>` work without `--output` or amend ADR-0002/G1 acceptance; define exit 3 (or remove it from the contract). | Rust engineer + product owner | P0-02 | Acceptance command in the roadmap runs verbatim; exit-code tests cover 0/1/2/4 (and 3 if retained). | S |
| P0-06 | Canonicalize `--output` and exclusion paths against the scan root (resolve `..` and symlinks). | Rust engineer | — | Tests: `--output repo/sub/..`, symlinked output, and `--output` equal to root are all refused; rescan cannot ingest its own export. | S |
| P0-07 | Make AST traversal stack-safe and add deep-nesting/fuzz regression tests. | Rust engineer | — | A 40 KB file with 20k nested parentheses produces a diagnostic/partial result, never exit 134 or a crash. | M |
| P0-08 | Validate before writing: reject empty profile, empty import targets, invalid dates, reversed ranges, missing edge evidence, policy/profile mismatch. | Rust engineer | — | `scan` never exits 0 with artifacts that `pcara validate` rejects; invariant tests run on every fixture. | S/M |
| P0-09 | Resolve the unresolved-reference contract: emit `unresolved` edges as specified, or formally amend the plan and schema. Add regression coverage. | Rust engineer + product owner | — | Tests assert the chosen behavior; schema/docs/code agree. | S/M |
| P0-10 | Gate v1 behind a `legacy` Compose profile and explicit `make v1-*` targets; rewrite the default quick start around the Rust CLI. | Platform | P0-01 | `docker compose up` starts no v1 services by default; documented v1 commands are explicit; README points to Rust first. | M |
| P0-11 | Remove the Docker socket mount and make v1 auth fail closed. | Platform | P0-10 | Compose has no `/var/run/docker.sock`; API refuses to start when `JWT_SECRET` is unset or the placeholder; Compose passes the secret. | S |
| P0-12 | Correct status/README claims: fresh checkout, CI, scan command, capability tiers, unresolved references, ADR-0005 status, repo URL. | Docs/release | P0-01…P0-09 | No doc claims behavior that a fresh clone + CI cannot demonstrate; ADR-0005 has one status. | S |
| P0-13 | Prepare and hold the G0/G1 review package. | Product owner | P0-01…P0-12 | ADRs ratified/rejected, actual-vs-estimate recorded, blockers closed or explicitly waived, gate decision written. | S |

**P0 exit criteria**

- A fresh clone builds with the pinned toolchain and passes CI.
- `pcara scan <fixture>` works as the roadmap states, for all four fixtures,
  and every successful scan validates.
- No P0 path can crash, write into its own input, or emit invalid artifacts.
- v1 is opt-in, has no Docker socket, and cannot start with a default JWT
  secret.
- Documentation describes only behavior demonstrated by the committed tree.
- G0/G1 decisions are recorded, not implied.

## 4. Phase 1 hardening backlog (P1)

| ID | Work | Owner | Acceptance | Est. |
|---|---|---|---|---|
| P1-01 | Stable semantic IDs: stop deriving symbol/edge IDs from `start_byte`; add file- and symbol-level diff matching tests. | Rust | Inserting a line does not change identity for unchanged declarations; diff distinguishes modified from add/remove. | L |
| P1-02 | Preserve import bindings (imported names, aliases, `from . import models`); add cross-file resolver with evidence. | Rust | Binding fixtures cover Python relative/absolute and TS named/default/namespace imports; unresolved stays visible. | L |
| P1-03 | Truthful capability tiers: report achieved tiers from scan results, not static constants; include imports and bridge-extraction in CLI output. | Rust | Malformed fixture does not claim syntax “supported” for failed files; CLI matches snapshot. | S |
| P1-04 | Harden `validate`: dates, ranges, evidence, profiles, policy and cross-artifact consistency. | Rust | Negative tests for each invariant fail validation with actionable messages. | M |
| P1-05 | Fix discovery: generated/vendored detection must use repo-relative paths and parse-relevant rules. | Rust | Repo under a `/generated/` parent is not blanket-marked; vendored fixture behaves as documented. | S |
| P1-06 | Fix edge semantics: uppercase extensions, byte vs character columns, NUL beyond 8 KB, `vcs` for subdirectory scans, read-error wording. | Rust | Targeted tests for each case; diagnostics name the actual failure. | S/M |
| P1-07 | Extend the snapshot contract toward docs/06 §5: origin/commit/tree hash, completeness, artifacts, analysis metadata; include policy + parser/grammar versions in `snapshot_id`. | Rust + architecture | Schema 0.2 proposal and migration note; determinism tests updated. | M |
| P1-08 | Add JSONL export, DOT/GraphML, human report, and `compare` (at least file-level). | Rust | Golden tests for each format; compare exits predictably. | M |
| P1-09 | Decide and, if in scope, implement SQLite/content-addressed local store (ADR-0005). | Architecture + Rust | Decision recorded; if implemented, backup/export and no-service startup tests pass. | L |
| P1-10 | Strengthen tests: raw-byte determinism, `..`/symlink outputs, depth/fuzz, successful-scan-validates, dates/ranges/evidence, Unicode/CRLF/BOM/NUL, import bindings; run all fixtures in CI. | Rust | CI coverage report maps every P0/P1 fix to a test. | M |

## 5. Phase 2 — bridge graph (P2-01…P2-13 done; G2 passed 2026-12-15)

| ID | Work | Owner | Acceptance | Est. |
|---|---|---|---|---|
| P2-01 | Bridge/identity ADR and schema 0.2: Bridge record, evidence with file/range/extractor/version/facts, `confirmed`/`candidate`/`inferred`/`unresolved`, expanded node/edge kinds. | Architecture + Rust | ADR ratified; schema and types merged before extractors. | L |
| P2-02 | HTTP/OpenAPI extractor: routes, decorators, URL templates, methods, OpenAPI operations, generated clients. | Rust | Positive and negative fixtures; confirmed vs candidate distinguished; removing either endpoint updates/removes the bridge. | L |
| P2-03 | Protobuf/gRPC extractor. | Rust | Service/method/package correlation fixtures; versioned package IDs tested. | L |
| P2-04 | C-ABI FFI extractor. | Rust | Header/export/consumer fixtures for C/Rust/Python (`ctypes`/CFFI). | L |
| P2-05 | Graph queries: path traversal, connected components, cycles, impact/blast radius. | Rust | CLI `graph`, `query`, `impact`; deterministic golden outputs. | M/L |
| P2-06 | Snapshot diff + incremental invalidation with SQLite/content-addressed cache; `--no-cache` and cache inspection. | Rust | Incremental result equals full scan on mutation corpus; deleted/renamed endpoints leave no stale edges. | L |
| P2-07 | Real-repository G2 corpus (at least two OSS polyglot repos) and evidence report. | Product + Rust | Reproducible commands, pinned commits, measured precision/recall and known misses. | L |
| P2-08 | YAML OpenAPI parser and bridge-input content retention. | Rust | YAML OpenAPI fixtures correlate with server/client; non-language bridge inputs retain bytes. | M |
| P2-09 | Message-queue adapter (producer/consumer patterns). | Rust | Broker+topic confirmed, unknown-broker candidate, mismatches rejected; unit + fixture evidence. | M/L |
| P2-10 | Shared-config adapter (config keys ↔ explicit lookups). | Rust | JSON/YAML/TOML/INI/properties/env keys; dashboards/manifests excluded; unit + fixture evidence. | M |
| P2-11 | Generated-code provenance adapter. | Rust | Explicit marker + schema path/unique proto package; ambiguity rejected; unit + corpus evidence. | M |
| P2-12 | Non-Python gRPC server extraction. | Rust | Go/C#/JS/TS server patterns with package resolution; otel-demo P=R=1.000. | M |
| P2-13 | Real-repository FFI calibration + Phase 2 integration fixture. | Rust + QA | Pinned ctypesgen corpus P=R=1.000; `fixtures/phase2-extended` covers all six kinds. | M |

Docs estimate Phase 2 at 40–65 engineer-days. Completed P2-01…P2-13 are recorded
in §0a–§0e and `PHASE-2-COMPLETION.md`.

## 6. Phase 3 — integration, extension protocol, AI, UI parity (P3-01…P3-06 done)

| ID | Work | Owner | Acceptance | Est. |
|---|---|---|---|---|
| P3-01 | Publish versioned snapshot, graph, finding, extension-manifest, artifact and event schemas. | Architecture | Schema registry/package; compatibility fixtures; no drift between code and schema. | M/L |
| P3-02 | External process adapter + conformance suite (timeout, cancellation, malformed output, version rejection, failure propagation, output limits). | Rust | Conformance tests against a recorded-fixture mock; CI holds no live key. | L |
| P3-03 | Wrap or port one v1 analyzer behind the protocol, preserving behavior and provenance. | Rust + v1 | Parity fixtures; findings/edges preserve source and tool version. | L |
| P3-04 | SARIF importer and normalized finding mapping. | Rust | Round-trip/import fixtures; candidate/validated states preserved. | M |
| P3-05 | AI provider layer: `ModelProvider`/`EmbeddingProvider`, OpenCode Go/OpenRouter/OpenAI/Anthropic/Meta Muse/Xiaomi MiMo/Gemini/local adapters, egress policy, request records, budget cap, structured-output validation. | AI/platform | No provider enabled by default; denial path recorded; model/usage/cost per call; scan works offline. | L |
| P3-06 | React UI migration and FastAPI parity matrix; do not expand FastAPI into the long-lived backend. | Frontend + platform | Done: signed matrix + contract adapter/tests; mocks/zero metrics removed; API port/config fixed; legacy opt-in documented. | L |

Docs estimate Phase 3 at 45–75 engineer-days.

## 7. v1 legacy backlog (V1-01…V1-09 completed; see §0b–§0c for evidence)

| ID | Work | Owner | Acceptance | Est. |
|---|---|---|---|---|
| V1-01 | Remove frontend mocks and fake language choices (Java/Go/Rust); surface errors and unknown states. | Frontend | No fake “completed” results; only implemented languages selectable. | S |
| V1-02 | Fix job lifecycle: per-language fan-out + aggregator (or reject multi-language), idempotent completion, retry/DLQ, Redis-failure rollback/reconciliation. | Platform | No job lost to wrong worker; multi-language completion is accurate; Redis outage leaves a recoverable state. | L |
| V1-03 | Harden clone: HTTPS allow-list, depth/time/size limits, per-job workdir, redact credentials in logs/DB/queue. | Platform | SSRF/oversize/timeout tests; tokens never appear in logs or rows. | M |
| V1-04 | Disable RAG by default or add the egress/provider layer; remove stale Gemini/model claims until then. | Platform | No request-path model load; no source egress without policy; endpoint documented as disabled. | M |
| V1-05 | Lock and audit dependencies; remove unused/GPL/plotting packages; pin images/digests; add SBOM. | Platform | Lockfiles committed, `pip-audit`/`npm audit` clean or triaged, SBOM published. | M |
| V1-06 | Add v1 CI or explicitly document “not built/tested”; make smoke test poll completion. | Platform | CI job or an enforced exclusion; smoke test fails when a job stays pending. | M |
| V1-07 | Migrations and indexes: Alembic baseline; stop `create_all` at import; restore indexes via migration. | Platform | Fresh DB migrates; no startup DDL; index DDL tested. | M |
| V1-08 | Dev hardening: bind DB/Redis/Chroma to localhost, Redis auth, resource limits, non-root, read-only mounts. | Platform | Ports not LAN-exposed; compose config audit passes. | M |
| V1-09 | Fix API port/config defaults and docs; mark v1 legacy everywhere. | Frontend + docs | Local `npm start` reaches API; no stale feature claims. | S |

Freeze prerequisites: V1-01, V1-02 (or explicit unsupported-language restriction),
V1-03, V1-04, V1-05, P0-10, P0-11. Do not archive v1 until Phase 3 parity
(ADR-0004).

## 8. Release and engineering hygiene (R-01…R-05 completed; see §0b–§0c)

| ID | Work | Owner | Acceptance | Est. |
|---|---|---|---|---|
| R-01 | Fix crate metadata (description, versions, repository URL) and make crates packageable. | Release | `cargo package` succeeds for publishable crates; metadata matches the real remote. | M |
| R-02 | Publish schemas with the binary/release; add meta-validation and drift tests. | Release | Release artifact includes schemas; CI fails if embedded schema differs from `schemas/`. | M |
| R-03 | Add CHANGELOG, SECURITY, CONTRIBUTING, NOTICE/third-party inventory, SBOM. | Release | Files exist and are linked from README; licence inventory reviewed. | S/M |
| R-04 | Add `cargo audit`/`cargo deny`, coverage, fuzz targets, and a benchmark corpus with thresholds. | Release | CI runs scanners; benchmark records small/medium/large results. | M/L |
| R-05 | Define install/distribution path (`cargo install`, release binaries) and a release workflow. | Release | Documented install on a clean machine; tagged release produces binaries + checksums. | M |

Release/ops follow-ups — cross-platform binaries, digest-pinned container
images and the coverage gate — are complete; see §0f.

## 9. Decisions register

| ID | Decision | Owner | Needed by |
|---|---|---|---|
| D-01 | Ratify/reject ADR-0001…0006; correct ADR-0005 status. | Product owner | G0 |
| D-02 | Ratify/reject ADR-0010 business model. | Product owner | G0/Phase 9 |
| D-03 | SQLite local store: Phase 1, Phase 2, or deferred? | Architecture | P1-09 |
| D-04 | `--output` optional? Exit 3 semantics? | Product owner + Rust | P0-05 |
| D-05 | Unresolved references: emit edges or amend contract? | Architecture | Resolved 2026-12-05: defer to Phase 2; Phase 1 limitation is explicit |
| D-06 | Schema 1.0 timing; one contract package or separate finding/extension packages? | Architecture | P2/P3 |
| D-07 | Branding/domain: Polyglot.Guru vs PCARA; canonical repo URL; schema `$id` domain. | Product owner | P0-12 |
| D-08 | Hosted control plane: FastAPI vs .NET; REST vs gRPC; event broker; artifact store. | Architecture | Phase 3/9 |
| D-09 | G2 real-repository corpus. | Product owner | P2-07 |
| D-10 | Five OpenRouter verification items; default provider/model allowlists; third-party licence review. | Product owner + AI | P3-05; provider part resolved 2026-12-24: starting AI reviewer `opencodego` with default model `deepseek-v4.1-flash`; `openrouter`, `openai`, `anthropic`, `muse`, `mimo`, `gemini`, `local`, `replay:FILE` selectable (non-default providers need `--model`); ADR-0028 accepted 2026-12-24 for CryptoSec; pricing deferred until longer testing; live benchmark remains open |

## 10. Claim vs. verified reality

| Claim | Reality |
|---|---|
| Fresh checkout runs the Rust engine | False; no Rust artifact is tracked. |
| CI runs the checks | False as delivered; workflow is untracked and never ran. |
| `pcara scan <fixture>` | Fails; `--output` is required. |
| Parse errors do not panic | False; deep nesting aborts with stack overflow (exit 134). |
| Output equal to root/self-ingestion is prevented | Bypassed by `..` and symlink aliases. |
| Unresolved references are never dropped | Superseded 2026-12-05: Phase 1 contract now defers unresolved references to Phase 2 and declares the limitation in the snapshot. |
| Capability tiers are achieved | Static, not scan-derived; failed files can still report syntax support. |
| ADR-0005 ratified | Contradictory text; no SQLite implementation. |
| v1 is not on the v2 path | True by intent, false in default operation: Compose still starts it first. |

## 11. Audit evidence

Environment: all commands from `pcara/`; Cargo work serialized under
`flock -w 7200 /tmp/opencode/compile.lock`.

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | clean |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean |
| `cargo test --workspace` | 37 passed, 0 failed |
| `cargo run -q -p pcara-cli -- doctor` | pass |
| Fixture scans | python-basic 5/4/16/3/2 exit 4; typescript-basic 6/4/16/2/4 exit 4; polyglot-basic 6/4/9/2/0 exit 0; malformed 5/4/3 exit 4 |
| Double-scan determinism | graphs byte-identical; snapshots equal after normalizing `created_at` |
| Self-scan | 133 discovered / 46 analysed / 486 symbols / 181 imports / 236 references; 0.05 s / ~10.8 MiB |
| Git delivery state | 16 modified + 70 untracked; HEAD has no Rust/CI/schemas/fixtures |
| v1 Compose | 9 services, no profiles; Docker socket at `docker-compose.dev.yml:67`; JWT fallback at `auth.py:9` |

Primary code references: `crates/pcara-cli/src/main.rs:44-45,173-186`;
`crates/pcara-parser-ts/src/common.rs:53-85,128-138`;
`crates/pcara-graph/src/lib.rs:113-118`;
`crates/pcara-export/src/lib.rs:71-104`;
`crates/pcara-project/src/lib.rs:466-480`;
`Cargo.toml:17-19`; `rust-toolchain.toml:2`;
`docs/adr/README.md:7-13`; `docs/PHASE-1-STATUS.md:125,129,160`;
`services/api-gateway/analysis.py:29-53`, `auth.py:9`, `rag.py:28-32`;
`frontend/src/pages/Analysis.js:55-86`, `Dashboard.js:36-58`.

## 12. Execution guardrails

1. Do not start Phase 2 until P0-01…P0-12 are closed.
2. Do not tag or archive v1 until its security prerequisites are met; the
   Phase 3 parity matrix exists and is signed in `docs/P3-UI-PARITY-MATRIX.md`
   (2026-12-15, delegated sign-off). Archiving v1 remains a separate product
   decision.
3. Do not commit generated outputs, `target/`, `data/repos/`, or `.env`.
4. Every CPU/memory-heavy command stays inside
   `flock -w 7200 /tmp/opencode/compile.lock`.
5. Every gate claim must be reproducible from a fresh clone and a CI run URL.
