# P0/P1/P2 test coverage matrix

**Date:** 2026-12-15  
**Command:** `flock -w 7200 /tmp/opencode/compile.lock cargo test --workspace --locked`

This matrix maps the P0/P1 fixes, Phase 2 bridge slices and selected release/
legacy tasks to executable tests. Unit and golden tests run in CI
(`cargo test --workspace --locked`) and the fixture scan/validation loop covers
all ten fixtures (`python-basic`, `typescript-basic`, `rust-basic`,
`solidity-basic`, `polyglot-basic`, `malformed`, `http-openapi`, `grpc-basic`,
`ffi-c-basic`, `phase2-extended`).

| Backlog item | Behavior covered | Evidence tests |
|---|---|---|
| P0-04 build contract | pinned toolchain, MSRV, `--locked` CI | `.github/workflows/ci.yml` Rust + MSRV jobs |
| P0-05 CLI contract | default `./pcara-out`, exit 0/1/2/4 | `scan_without_output_uses_the_documented_default`, `scan_returns_partial_exit_code_without_flag`, `output_must_not_be_the_scan_root`, `empty_profile_is_rejected_as_a_usage_error` |
| P0-06 output canonicalization | `..`, symlink, root refusal, self-ingestion exclusion | `output_parent_traversal_cannot_escape_to_the_scan_root`, `symlinked_output_into_the_scan_root_is_refused`, `output_inside_the_repository_is_not_scanned_as_input` |
| P0-07 stack safety | deep nesting partial, no crash | `deeply_nested_source_is_partial_not_a_crash` |
| P0-08 pre-write validation | invalid artifacts rejected before write | export validator tests; `write_scan_output` validates the export pair before writing |
| P0-09 unresolved references | explicit limitation + visible unresolved refs | `preserves_unresolved_import_references_visibly`, `validator_rejects_resolved_dependency_without_target` |
| P0-10 v1 profile gate | legacy compose opt-in | CI `v1-config` job |
| P0-11 socket + JWT | socket removed, JWT fail-closed | `services/api-gateway/test_auth_secret.py`, CI `v1-config` job |
| P0-12 docs truth | docs match implemented behavior | documentation review + golden/CI commands |
| P1-01 stable semantic IDs | line shifts preserve symbol/import IDs | `symbol_and_import_ids_survive_line_shifts`; semantic stable-ID tests |
| P1-02 import bindings + resolver | Python aliases/wildcards/packages, TS named/default/namespace, cross-file resolved refs, unresolved visible | `python::tests::preserves_aliases_wildcards_and_dotted_imports`, `typescript::tests::preserves_named_default_and_namespace_bindings`, core `scans_python_and_resolves_relative_imports`, `resolves_aliased_python_import_references_to_cross_file_symbol`, `resolves_typescript_named_default_and_namespace_bindings`, `preserves_unresolved_import_references_visibly` |
| P1-03 truthful capability tiers | partial/failed scans do not claim full support; CLI columns include imports/bridges | `capability_tiers_reflect_partial_and_failed_parses`, `languages_reports_capability_tiers`, golden `http-openapi`/`malformed` capability arrays |
| P1-04 validator hardening | dates, ranges, file bounds, evidence, policy hash, manifest hash, cross-artifact identity/digest/nodes | export tests `validator_rejects_*`, `pair_validator_accepts_generated_pair_and_rejects_mismatch`; CLI `validate_directory_pair_and_detect_cross_artifact_mismatch` |
| P1-05 generated/vendored discovery | repo-relative generated detection | `generated_detection_uses_repository_relative_paths` |
| P1-06 edge semantics | Unicode character columns, CRLF/Unicode, BOM/NUL, uppercase extensions, full-file NUL, subdirectory Git identity + origin redaction + tree hash | parser `uses_character_columns_for_unicode_symbols`, `character_columns_count_unicode_scalars_not_bytes`, `detects_supported_extensions_case_insensitively`, `source_text_rejects_nul_after_the_first_8kb`; project `discovers_git_identity_from_a_subdirectory`, `sanitizes_remote_origin_credentials`; CLI `unicode_crlf_bom_nul_and_raw_byte_determinism` |
| P1-07 snapshot contract 0.2 | origin/commit/tree hash, completeness, artifacts, analysis metadata, snapshot_id covers policy + parser versions | semantic `snapshot_id_covers_policy_and_parser_versions`; export schema/validator tests; `docs/SNAPSHOT-0.2-MIGRATION.md`; golden fixtures |
| P1-08 export formats + compare | JSONL, DOT, GraphML, Markdown report, file+symbol compare, deterministic output | export `export_formats_are_deterministic_and_parseable`, `compare_reports_file_and_symbol_changes`; CLI `graph_and_export_formats_work_from_export_directory`, `compare_snapshots_reports_modified_file_and_symbol_changes` |
| P1-09 SQLite/content-addressed store | immutable store, deduplicated artifacts, verify, backup/restore, export, corruption detection, no services | store `stores_exports_and_verifies_immutably`, `backs_up_and_exports_snapshot_without_services`, `detects_corrupted_artifact`; CLI `workspace_scan_verify_backup_export_and_no_service_startup` |
| P1-10 test hardening + CI | raw-byte stability, malformed/unicode inputs, all fixtures scanned and validated | `unicode_crlf_bom_nul_and_raw_byte_determinism`, determinism tests, CI loop over five fixtures + workspace verify |
| P2-01 bridge identity/schema | Bridge record, states, evidence with extractor/range/facts, expanded route node/edge kinds, ADR | `docs/adr/ADR-0007-bridge-identity.md`, snapshot/graph schema 0.2.0, golden `http-openapi`, export validator bridge checks |
| P2-02 HTTP/OpenAPI extractor | Python decorators, OpenAPI JSON operations, TS client calls, confirmed vs candidate, negative fixture, endpoint removal | `pcara-bridges` unit tests, core `extracts_http_bridges_and_removes_them_when_endpoint_disappears`, golden `http-openapi` |
| P2-03 Protobuf/gRPC extractor | package/service/method correlation, package mismatch rejection, unmatched RPC isolation | `grpc::tests::versioned_packages_do_not_cross_match`, golden `grpc-basic` |
| P2-04 C-ABI FFI extractor | header ↔ Python ctypes/CFFI and Rust extern consumers; unmatched header entries ignored | `ffi::tests::matches_header_with_python_and_rust_consumers_only`, golden `ffi-c-basic` |
| P2-05 graph queries/impact | path BFS, undirected components, directed cycles, reverse blast radius, CLI deterministic JSON | graph query unit tests, CLI `query_and_impact_commands_are_deterministic_and_read_only` |
| P2-06 incremental cache | warm hits, `--no-cache` bypass, mutation invalidation, deletion/no stale facts, cache inspection | core `incremental_parse_cache_matches_full_scan_and_invalidates`, CLI workspace warm/no-cache test |
| R-02 schema publishing/drift | embedded schemas meta-validate/version, `pcara schemas` writes identical files, CI drift diff, release package | export `schemas_meta_validate_and_match_crate_version`, `write_schemas_outputs_embedded_bytes_deterministically`; CLI `schemas_command_writes_published_schema_files` |
| P2-08 YAML OpenAPI + bridge inputs | JSON/YAML OpenAPI correlation with server/client; bridge-input content retention for non-language files; malformed/non-OpenAPI ignored | `pcara-bridges::tests::yaml_openapi_operations_correlate_with_server_and_client`, `pcara-project::tests::bridge_inputs_retain_content_while_inventory_only_files_do_not`, golden `phase2-extended` |
| P2-09 message queue | Kafka producer/consumer confirm, unknown-broker candidate, broker mismatch rejection, RabbitMQ/Redis patterns | `message::tests::*` (3 tests), `fixtures/phase2-extended` |
| P2-10 shared config | JSON/YAML/TOML/INI/properties/env key correlation, explicit lookups, dashboard/manifest non-config negative | `shared_config::tests::*` (4 tests), `fixtures/phase2-extended` |
| P2-11 generated code | marker + explicit schema path, unique proto package, unknown/ambiguous rejection, OpenAPI YAML path, generator provenance | `generated::tests::*` (3 tests), `fixtures/phase2-extended`, `otel-demo` G2 generated bridges |
| P2-12 non-Python gRPC servers | Go embedding/go_package, C# ServiceBase/namespace, JS/TS addService handler maps, package resolution | `grpc::tests::extracts_non_python_grpc_servers_with_proto_package_options`, golden `phase2-extended`, `otel-demo` G2 12/12 identities |
| P2-13 FFI calibration + Phase 2 integration | ctypesgen wrapper `.has/.get` symbol extraction; real pinned ctypesgen corpus; all six bridge kinds through CLI scan | `ffi::tests::matches_ctypesgen_generated_wrapper_symbols`, `scripts/g2_corpus.py` `ctypesgen-demo` (1/1, P=R=1.0), CLI `golden_phase2_extended`, `docs/PHASE-2-COMPLETION.md` |
| R-03 release docs/SBOM | docs linked from README; dependency inventory/SBOM present | `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`, `NOTICE`, `THIRD_PARTY.md`, `sbom.cdx.json` |
| V1-01 UI mocks/fake languages | no mock completed results, limited languages, error/unknown states | `services/api-gateway/test_v1_ui_policy.py` |
| V1-04 RAG disabled | endpoint 503, no model load/import, heavy deps removed, no egress | `services/api-gateway/test_rag_disabled.py`, `test_v1_ui_policy.py`, CI v1-config job |
| V1-06 smoke poll | analysis smoke test waits/fails on pending/failed job | `test-setup.py` `test_analysis_completion`, `test_v1_ui_policy.py` |
| V1-09 port/config/docs | frontend default 8081 matches Compose, stale claims removed | `services/api-gateway/test_v1_ui_policy.py` |
| P2-07 G2 real corpus | FastAPI prefix/include + generated SDK HTTP bridges; compact RPC + generated protobuf package gRPC bridges; pinned corpus metrics | `resolves_fastapi_router_prefixes_and_generated_sdk_clients`, `resolves_compact_rpc_syntax_and_generated_typescript_package_imports`, `scripts/g2_corpus.py`, `docs/G2-CORPUS.md` |
| R-01 crate packaging | all 10 crates package/verify; local schema copies drift-checked | `cargo package --workspace --allow-dirty`; CI schema diff |
| R-04 supply-chain/quality | audit clean, deny passes, coverage LCOV, fuzz targets compile, benchmark budgets | `deny.toml`, `fuzz/`, `scripts/benchmark.py`, `docs/BENCHMARK.md`, CI jobs `supply-chain`, `coverage`, `fuzz-check` |
| R-05 install/release | cargo install + doctor; tagged release artifacts/checksums | CI install-smoke step, `.github/workflows/release.yml` |
| V1-02 job lifecycle | per-language fan-out, aggregate, idempotence, terminal safety, retry/DLQ/recovery, Redis rollback | `services/api-gateway/test_v1_job_lifecycle.py` |
| V1-03 clone hardening | URL allow-list, git flags/limits, unique workdir, redaction, safe cleanup | `services/api-gateway/test_v1_clone.py` |
| V1-05 v1 deps/SBOM | hash-pinned locks, pip-audit clean, removed GPL/plotting/unused/npm packages, v1 SBOM | lockfiles, `scripts/generate_v1_sbom.py`, `services/v1-sbom.cdx.json`, CI `pip-audit` |
| V1-07 migrations/indexes | Alembic baseline 6 tables + 8 indexes; no import-time/startup DDL | `migrations/versions/0001_baseline.py`, `test_v1_hardening.py`, fresh SQLite upgrade |
| V1-08 dev hardening | Redis auth, loopback ports, non-root, read-only, limits, passive analyzers | `docker-compose.dev.yml`, Dockerfiles, `test_v1_hardening.py` |
| P3-01 versioned contracts | finding/manifest/artifact/event/protocol schemas + registry, compatibility fixtures, all published and drift-checked | export `schemas_meta_validate_and_match_crate_version`, `contract_compatibility_fixtures_validate_and_mutations_are_rejected`, CLI `schemas_command_writes_published_schema_files`, `docs/CONTRACTS-V1.md` |
| P3-02 external process adapter | manifest policy, wire validation, Python mock adapter, timeout, cancellation, malformed/invalid output, version/identity rejection, output limits, failure propagation | `crates/pcara-extension/tests/conformance.rs` (8 tests), CLI `extension_validate_and_run_commands_preserve_protocol_and_provenance` |
| P3-03 v1 analyzer port | all five legacy Python analysis types ported; live legacy parity; schema-valid findings + provenance; dependency edges preserve tool/version | `crates/pcara-analyzers/tests/parity.rs`, `fixtures/v1-python-parity/`, CLI `analyze_v1_command_emits_normalized_findings_and_provenance`, `docs/P3-ANALYZER-PARITY.md` |
| P3-04 SARIF importer/exporter | SARIF 2.1.0 import/export, status/severity/confidence/provenance preservation, negative path/version/region cases, round-trip fixtures, CLI commands | `crates/pcara-analyzers/tests/sarif.rs`, `fixtures/sarif-v2.1/`, CLI `sarif_import_and_export_commands_preserve_status_and_provenance`, `docs/P3-SARIF.md` |
| P3-05 AI provider/egress layer | offline default, policy denial/records, OpenRouter routing headers/body, redaction, usage/cost, token/cost budgets, structured output validation, Gemini/local chat+embeddings, 429 retry, failure redaction | `crates/pcara-ai/tests/conformance.rs` (8 tests), `fixtures/ai-v1/`, CLI `ai_status_is_offline_by_default_and_makes_no_provider_call`, `docs/P3-AI.md` |
| P3-06 UI parity/contract migration | schema 1.0.0 normalized findings + provenance rendering, legacy single/multi-language separation, absent vs empty findings, invalid finding reporting, honest “Not exposed” dashboard metrics, repository detail endpoint, auth catch-all, every FastAPI route covered by signed matrix, legacy opt-in docs | `frontend/tests/contracts.test.cjs` (7 tests), `services/api-gateway/test_v1_ui_policy.py` P3-06 checks, `docs/P3-UI-PARITY-MATRIX.md` |
