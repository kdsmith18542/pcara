# Contracts v1 compatibility fixtures

These JSON documents are reviewed compatibility fixtures for the Phase 3
published schemas (`schemas/`):

| Fixture | Schema |
|---|---|
| `finding.valid.json` | `finding.schema.json` (`schema_version: 1.0.0`) |
| `extension-manifest.valid.json` | `extension-manifest.schema.json` (`manifest_version: 1.0`) |
| `artifact.valid.json` | `artifact.schema.json` (`schema_version: 1.0.0`) |
| `event.valid.json` | `event.schema.json` (`event_schema_version: 1.0.0`) |
| `extension-protocol-request.valid.json` | `extension-protocol.schema.json` request definition (`protocol_version: 1`) |
| `extension-protocol-response.valid.json` | `extension-protocol.schema.json` response definition (`protocol_version: 1`) |
| `cryptosec-audit.valid.json` | `cryptosec-audit.schema.json` (`schema_version: 1.0.0`, EVM) |
| `cryptosec-audit-rust.valid.json` | `cryptosec-audit.schema.json` (`schema_version: 1.1.0`, Rust; see ADR-0025) |
| `cryptosec-audit-mixed.valid.json` | `cryptosec-audit.schema.json` (`schema_version: 1.2.0`, EVM project that also holds Rust; see ADR-0026) |
| `cryptosec-bundle.valid.json` | `cryptosec-bundle.schema.json` (`schema_version: 1.1.0`; 1.0.0 bundles stay verifiable, see ADR-0023) |
| `cryptosec-dependencies.valid.json` | `cryptosec-dependencies.schema.json` (`schema_version: 1.0.0`) |
| `cryptosec-test-results.valid.json` | `cryptosec-test-results.schema.json` (`schema_version: 1.0.0`) |
| `cryptosec-economic-inputs.valid.json` | `cryptosec-economic-inputs.schema.json` (`schema_version: 1.0.0`, Phase 7 operator assumptions) |
| `check-report.valid.json` | `check-report.schema.json` (`schema_version: 1.0.0`) |
| `cryptosec-worker-profile.valid.json` | `cryptosec-worker-profile.schema.json` (`profile_version: 1.0.0`, ADR-0027) |
| `cryptosec-worker-result.valid.json` | `cryptosec-worker-result.schema.json` (`worker_result_version: 1.0.0`, ADR-0027); recorded from a real `cryptosec worker run` of BDK's `cargo test --workspace` under gVisor |
| `cryptosec-ai-review.valid.json` | `cryptosec-ai-review.schema.json` (`schema_version: 1.0.0`, ADR-0028); produced from recorded (replayed) model answers over `fixtures/cryptosec-rust-basic` by `crates/pcara-cryptosec/tests/ai_review.rs` |

Compatibility rules:

- Additive optional fields are allowed in a minor release when schema
  `additionalProperties` permits them; removing/renaming fields or changing
  meaning requires a major version and a migration note.
- Protocol major version `1` is the only accepted wire protocol in this
  release; unsupported majors are rejected before process execution.
- Fixture mutations are tested in `pcara-export` (schema rejection) and the
  process conformance suite in `crates/pcara-extension/tests/conformance.rs`.
- Fixtures are synthetic and contain no credentials or real repository data.
