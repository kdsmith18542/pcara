# Phase 2 completion — remaining bridge families, YAML OpenAPI and FFI calibration

**Date:** 2026-12-15  
**Status:** Implemented and verified; Phase 2 complete  
**Scope:** Remaining Phase 2 bridge work after P2-01…P2-07/G2: YAML OpenAPI,
message-queue, shared-config and generated-code adapters, non-Python gRPC server
extraction, real-repository FFI calibration, and the Phase 2 integration fixture.  
**Crate:** `crates/pcara-bridges`  
**Evidence:** `fixtures/phase2-extended/`, `scripts/g2_corpus.py`,
`docs/G2-CORPUS.md`, `docs/TEST-MATRIX.md`

## 1. Completed tasks

| ID | Task | Implementation | Evidence |
|---|---|---|---|
| P2-08 | YAML OpenAPI + bridge-input retention | `extract_openapi` accepts `.json`, `.yaml` and `.yml` OpenAPI/Swagger documents and records `format` (`json`/`yaml`) plus extractor `openapi-json`/`openapi-yaml`. `pcara-project::is_bridge_input` retains content for parsed languages and bridge inputs (manifests, JSON/YAML/TOML/INI/properties/env config, `.proto`, C headers, JS/Go/C#/C/C++) while inventory-only files keep `content: None`. | `pcara-bridges` unit `yaml_openapi_operations_correlate_with_server_and_client`; `pcara-project` unit `bridge_inputs_retain_content_while_inventory_only_files_do_not`; golden `http-openapi` restored to 8 HTTP bridges; `phase2-extended` YAML channel. |
| P2-09 | Message-queue adapter | `message.rs` extracts producer/consumer endpoints for common Kafka, RabbitMQ, Redis, NATS and SQS patterns in Python, TypeScript/JavaScript, Rust, Go and C#. Confirmed only when broker + topic match; topic-only matches with an unknown broker stay `candidate`; known broker mismatches are rejected. | 3 unit tests in `message.rs` (Kafka confirm, candidate, broker mismatch, RabbitMQ/Redis patterns); 1 confirmed Kafka bridge in `phase2-extended`; no false message bridges on the G2 corpora. |
| P2-10 | Shared-config adapter | `shared_config.rs` flattens config keys from JSON/YAML/TOML and INI/properties/env files and correlates them with explicit lookups (`os.getenv`, `process.env`, `env::var`, Go `os.Getenv`, C# `Environment.GetEnvironmentVariable`, config get/index/property chains). OpenAPI and metadata files are excluded; structured config candidate filenames/directories are constrained to avoid dashboard/manifest false positives. | 3 unit tests including non-config dashboard/manifest negative regression; 4 confirmed config bridges in `phase2-extended`; no false shared-config bridges on otel-demo after tightening. |
| P2-11 | Generated-code adapter | `generated.rs` identifies generated artifacts by explicit markers (`Code generated ... DO NOT EDIT`, `@generated`) and correlates them with schema inputs when they carry an explicit schema path (`source:`/`generated from`) or a unique protobuf package identity. Generator name and marker are preserved as evidence facts. Ambiguous package matches and unknown references produce no bridge. | 3 unit tests (explicit proto path, unique package vs unknown/ambiguous, OpenAPI YAML path); 6 confirmed generated-code bridges on `otel-demo` (`pb/demo.proto` → generated Go/TS bindings) plus 2 in `phase2-extended`. |
| P2-12 | Non-Python gRPC servers | `grpc.rs` now extracts server endpoints from Go (`Unimplemented<Service>Server` embedding/registration + `go_package` import resolution), C# (`ServiceBase` inheritance + `csharp_namespace`/package resolution), and JavaScript/TypeScript `addService` handler objects, in addition to Python servicers and TS/JS clients. | Unit `extracts_non_python_grpc_servers_with_proto_package_options`; `phase2-extended` Go/C#/JS server bridges; `otel-demo` now confirms 24 gRPC bridge records covering 12 unique RPC identities (including server-side `PaymentService.Charge` and `ProductCatalogService.SearchProducts`). |
| P2-13 | FFI real-repository calibration | Real pinned corpus `ctypesgen/ctypesgen` `a90952dd6056a47455e788d97968744b46af5684` (`demo/demolib.h` ↔ generated `demo/pydemolib.py` ctypes wrapper). FFI extractor recognizes ctypesgen `.has`/`.get` wrapper symbol lookups. | `scripts/g2_corpus.py` third corpus `ctypesgen-demo`: 1 expected, 1 confirmed, P=R=1.0, 0 candidates; `docs/G2-CORPUS.md`; unit `matches_ctypesgen_generated_wrapper_symbols`. |
| Integration | End-to-end fixture and merge-regression fix | Added `fixtures/phase2-extended` exercising all six bridge kinds through the real CLI scan pipeline. Restored bridge-input content retention after the upstream parser/Cargo merge (non-language `.proto`/`.h`/`.json`/`.yaml`/`.js`/`.go`/`.cs` files were previously inventory-only again). | Golden `phase2-extended` has 20 confirmed bridges across `http`, `grpc`, `ffi`, `message`, `shared_config`, `generated`; existing goldens restored: `http-openapi` 8, `grpc-basic` 4, `ffi-c-basic` 2. |

## 2. Supported patterns and non-claims

- **YAML OpenAPI:** OpenAPI/Swagger path operations are read as YAML or JSON;
  YAML is parsed with `yaml_serde` into the same JSON value model. Malformed or
  non-OpenAPI YAML produces no records. `$ref` resolution, schema/body matching
  and non-Python HTTP route frameworks are not implemented.
- **Message queues:** static library call patterns only; no broker connection,
  payload comparison or dynamic topic computation. Unknown-broker matches remain
  `candidate` per ADR-0007; different known brokers never bridge.
- **Shared config:** explicit key lookups only. Structured JSON/YAML/TOML files
  must have config-like filenames/directories (for example `config`,
  `settings`, `application`, `appsettings`, or a `config`/`settings` directory);
  arbitrary dashboards/manifests are ignored. Environment/properties/INI/conf
  files are parsed line-wise. Includes, interpolation and runtime overrides are
  not evaluated.
- **Generated code:** requires an explicit generated marker; schema linkage
  requires an explicit schema reference or unique protobuf package. Generator
  execution is never performed. Two schemas sharing a package are left
  unbridged rather than guessed.
- **Non-Python gRPC:** Go embedding/registration, C# `ServiceBase` overrides and
  JS/TS `addService` handler maps are supported. Package resolution uses proto
  options/imports or namespace/package matching; unknown packages remain
  candidates only when the endpoint is extracted. Other gRPC frameworks and
  dynamic service registration are outside scope.
- **FFI:** C header lines plus Python ctypes/CFFI/ctypesgen wrapper usage and
  Rust `extern "C"` declarations/consumers. C preprocessor macros, function
  pointers, variadic declarations and non-header shared-library APIs are not
  guessed. Real calibration covers one pinned repository plus the synthetic
  fixture; it is not a claim of general FFI coverage.

## 3. Verification evidence

Run from the repository root on 2026-12-15:

```sh
flock -w 7200 /tmp/opencode/compile.lock cargo fmt --all -- --check
flock -w 7200 /tmp/opencode/compile.lock cargo clippy --workspace --all-targets --locked -- -D warnings
flock -w 7200 /tmp/opencode/compile.lock cargo test --workspace --locked
flock -w 7200 /tmp/opencode/compile.lock cargo build --release --locked -p pcara-cli
python3 scripts/g2_corpus.py --pcara target/release/pcara \
  --corpus-dir /tmp/opencode/g2 --output-dir /tmp/opencode/g2-p2-out --json
```

Observed:

- `cargo test --workspace --locked`: **154 passed, 0 failed** (including 19
  `pcara-bridges` tests, 36 CLI golden tests and the new
  `golden_phase2_extended` test).
- `fixtures/phase2-extended` scan: 15 files, 20 confirmed bridges spanning
  `http`, `grpc`, `ffi`, `message`, `shared_config`, `generated`; output
  validates.
- `scripts/g2_corpus.py` (exit 0):
  - `fastapi-template`: 23 confirmed / 23 expected, 22 candidates, P=R=1.000.
  - `otel-demo`: 24 confirmed bridge records / 12 unique expected RPC
    identities, 0 candidates, P=R=1.000 (non-Python Go/C#/JS servers now
    contribute alongside TS/JS clients).
  - `ctypesgen-demo`: 1 confirmed / 1 expected, 0 candidates, P=R=1.000.
- `otel-demo` also yields 6 evidence-backed generated-code bridges from
  `pb/demo.proto` to generated Go/TS files with explicit `source:` paths (no
  false generated bridges on the other corpora).
- `cargo audit`: 0 vulnerabilities across 213 dependencies; `cargo deny check`:
  advisories/bans/licenses/sources ok.
- `cargo package --workspace --allow-dirty`: all 13 crates package and verify.
- Schema mirrors match; full verification details are recorded in
  `docs/P1-P2-EXECUTION-STATUS.md`.

## 4. Remaining work outside Phase 2

Phase 2 is complete. The release/ops follow-ups (cross-platform release
binaries, digest-pinned container images, coverage gate) were completed on
2026-12-15. An owner-directed optional CryptoSec EVM static-audit module slice
was added around the core (see [`CRYPTOSEC-EVM.md`](CRYPTOSEC-EVM.md)); Phase 4
and the remaining CryptoSec laboratory/hosted phases (6–9) remain
gated/exploratory.
