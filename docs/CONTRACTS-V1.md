# Phase 3 contracts v1 and external process adapter

**Date:** 2026-12-15  
**Scope:** P3-01 published versioned schemas + compatibility fixtures; P3-02 external process adapter + conformance suite  
**Status:** Implemented and verified; later Phase 3 items P3-03…P3-06 completed in linked docs
**Spec references:** `../../docs/03-PCARA-EXTENSION-SDK.md` §§4–12,
`../../docs/06-SHARED-CONTRACTS-INTEGRATION.md` §§5–9,
`../../docs/07-IMPLEMENTATION-ROADMAP.md` §5

## 1. P3-01 — Schema registry and versioned contracts

All schemas are Draft 2020-12 JSON Schemas, embedded in `pcara-export`, published
by `pcara schemas --output <dir>`, and mirrored in
`crates/pcara-export/schemas/` so the crate remains packageable. CI runs
`diff -ru schemas target/ci-schemas` and
`diff -ru crates/pcara-export/schemas target/ci-schemas` to prevent drift.

| Schema file | Contract | Version | Notes |
|---|---|---|---|
| `project-snapshot.schema.json` | Project snapshot | `0.2.0` | Existing Phase 1/2 contract |
| `graph.schema.json` | Graph export | `0.2.0` | Existing Phase 1/2 contract |
| `finding.schema.json` | Normalized finding envelope | `1.0.0` | Severity/confidence distinct, producer/status preserved, locations or graph entities required, evidence required, namespaced extensions |
| `extension-manifest.schema.json` | External extension manifest | `manifest_version: 1.0` | Entrypoint, category, protocol versions, capabilities, explicit permissions, source URL, SHA-256 integrity |
| `artifact.schema.json` | Content-addressed artifact metadata | `1.0.0` | Digest, media type, size, producer, classification, retention, opaque locator, references |
| `event.schema.json` | Event envelope | `1.0.0` | Producer/version, timestamp, correlation, subject, data |
| `extension-protocol.schema.json` | Wire protocol v1 request/response | `1.0.0` | `oneOf` request/response; stdout JSON only; limits required |
| `cryptosec-audit.schema.json` | CryptoSec static-audit manifest (EVM and Rust) | `1.2.0` (accepts `1.0.0` and `1.1.0`) | Project/framework/compiler/scope/threat-model/tools/coverage/status/findings summary/artifacts/limitations; `1.1.0` adds optional Rust toolchain, packages and file counts, required for `rust` audits (ADR-0025); `1.2.0` lets an `evm` audit carry them too when the project also holds Rust, and requires them then (ADR-0026); Solidity-only audits still write `1.0.0` with no Rust fields; optional `sidecars` record attached dependency metadata, economic-input assumptions (`sidecars.economic_inputs`, Phase 7), test results, a worker result (ADR-0027) or an AI review (`sidecars.ai_review`, ADR-0028) without changing the version; added by the optional module |
| `cryptosec-bundle.schema.json` | CryptoSec report bundle manifest | `1.1.0` | `bundle_id` over schema version, audit identity and ordered artifact SHA-256/size list; optional Ed25519 signature over domain-separated `bundle_id` (ADR-0014) or hybrid Ed25519 + ML-DSA-65 signature where both halves must verify (ADR-0023); `1.0.0` bundles still verify |
| `cryptosec-dependencies.schema.json` | Static Foundry/Hardhat dependency metadata | `1.0.0` | Parsed metadata files with SHA-256, frameworks, declared dependencies/remappings, warnings and limitations; no execution or resolved dependency graph |
| `cryptosec-test-results.schema.json` | Recorded test results | `1.1.0` (`1.0.0` still valid) | Normalized `forge test --json` or (`1.1.0`) Rust `cargo test` output: suites/tests/statuses/kinds, counts, input digest/tool version, warnings and limitations; `1.1.0` adds an optional `worker` record when the tests ran in the opt-in gVisor worker (ADR-0027); CryptoSec itself runs no tests |
| `cryptosec-economic-inputs.schema.json` | CryptoSec economic/value-flow operator assumptions (`economic-inputs.json`, Phase 7) | `schema_version: 1.0.0` | Optional recorded assumptions with scoped path/contract/function, parameter, unit, numeric or decimal-string bounds, source (`declared`, `assumed`, `default`), note and limitations; assumptions are not verified against chain state and are never financial advice |
| `check-report.schema.json` | `pcara check` coverage and summary report | `1.0.0` | Rules that ran, files checked per language, files skipped with reasons, manifests read, what is not checked, severity counts, `snapshot_id` link; findings stay in `finding` documents (ADR-0019) |
| `cryptosec-worker-profile.schema.json` | Opt-in CryptoSec worker profile | `profile_version: 1.0.0` | gVisor backend and pinned runtime version, toolchain image by SHA-256 with SBOM and license review, non-root workload, read-only inputs under `/work`, one bounded scratch, allow-listed argv commands with timeouts, declared outputs, required limits, network `none`, explicit environment (ADR-0027); a profile runs nothing by itself |
| `cryptosec-worker-result.schema.json` | CryptoSec worker result (`worker-result.json`) | `worker_result_version: 1.0.0` | Executed-worker evidence from `cryptosec worker run`: profile digest, pinned runtime and platform, image and dependency digests, the command, status (`succeeded`, `failed`, `killed`, `timed-out`) with exit code or signal, time, capped stdout/stderr sizes and digests, each declared output's state and digest, limits and network `none`; attachable to an audit as the `worker-result.json` sidecar (ADR-0027) |
| `cryptosec-ai-review.schema.json` | CryptoSec AI review (`ai-review.json`) | `schema_version: 1.0.0` | Output of the opt-in AI review (ADR-0028): reviewed areas with slice digests and status, AI findings as `finding` 1.0.0 objects with a confirmed, likely or candidate state in `extensions.cryptosec_ai_review`, dropped hypotheses with reasons, provider and models used, egress class and policy, budget use and content-free request records |
| `pcara-release-signature.schema.json` | Release signature (`SHA256SUMS.sig.json`) | `schema_version: 1.0.0` | Hybrid Ed25519 + ML-DSA-65 signature over one release file, bound to the release tag, file name and digest and both public keys (ADR-0030); written by `pcara release sign`, checked by `pcara release verify` against trusted keys only |
| `registry.json` | Schema registry index | `1.0.0` | Lists all seventeen schemas, versions, files and `$id`s |

`pcara_export::PUBLISHED_SCHEMAS` is the single embedded registry list;
`schemas_well_formed()` compiles every schema and checks that `registry.json`
lists exactly the embedded set, and `pcara schemas` writes all eighteen files.
`cryptosec-audit.valid.json`, `cryptosec-audit-rust.valid.json`, `cryptosec-audit-mixed.valid.json`, `cryptosec-bundle.valid.json`,
`cryptosec-dependencies.valid.json`, `cryptosec-test-results.valid.json`, `cryptosec-economic-inputs.valid.json`, `cryptosec-worker-profile.valid.json`, `cryptosec-worker-result.valid.json`, `cryptosec-ai-review.valid.json` and `pcara-release-signature.valid.json`
are included in the compatibility fixture list; the schemas were added by the
optional module documented in [`CRYPTOSEC-EVM.md`](CRYPTOSEC-EVM.md).
`check-report.valid.json` is in the same list; `pcara check` findings use the
`finding` schema above.

Compatibility fixtures live in `fixtures/contracts-v1/` and are validated in
`crates/pcara-export/src/lib.rs::contract_compatibility_fixtures_validate_and_mutations_are_rejected`:
valid fixtures must pass, and version/permission mutations must be rejected.
`fixtures/contracts-v1/README.md` records the compatibility rules.

## 2. P3-02 — External process adapter

New crate `crates/pcara-extension` implements Tier-B external process
extensions per the SDK:

- **Manifest validation** (`validate_manifest_value`, `load_manifest`):
  JSON Schema validation plus policy checks — manifest version `1.0`, protocol
  major `1`, `network = none`, `filesystem = input-artifacts-only`,
  `execute_repository_code = false`, `write_repository = false`, non-empty
  entrypoint. `ExtensionManifest::integrity_matches` supports SHA-256 manifest
  integrity verification.
- **Wire validation** (`validate_request_value`, `validate_response_value`):
  schema validation, protocol major rejection, request ID matching, extension
  ID/version matching, normalized finding validation against
  `finding.schema.json`, and snapshot ID consistency for every finding.
- **Bounded process runner** (`ProcessAdapter`):
  spawns the manifest entrypoint directly without a shell; clears the
  environment and injects only `PATH`, isolated `HOME`/`TMPDIR`, `LANG`/`LC_ALL`,
  `PYTHONDONTWRITEBYTECODE` and `PCARA_PROTOCOL_VERSION`; runs in a fresh
  temporary working directory; writes one request JSON to stdin; reads stdout
  and stderr in threads with byte limits; polls for completion, timeout,
  cancellation (`AtomicBool`) and output-limit violations; kills the child on
  abort; validates the response; preserves `partial` responses but surfaces
  `failed`/`unsupported`/`cancelled`/`timed_out` as `ReportedFailure` errors
  (never as empty success).
- **CLI**: `pcara extension validate <manifest> [--json]` and
  `pcara extension run --manifest <manifest> --request <request.json> [--json]`.

Error surface (`ExtensionError`): `InvalidManifest`, `ManifestPolicy`,
`InvalidRequest`, `InvalidResponse`, `UnsupportedProtocolVersion`,
`ExtensionIdMismatch`, `Spawn`, `Timeout`, `Cancelled`,
`OutputLimitExceeded { stream, limit_bytes }`, `ProcessFailed { exit_code,
stderr }`, `MalformedOutput`, `ReportedFailure { status, message }`, `Io`.

### Conformance suite

`crates/pcara-extension/tests/conformance.rs` runs against the recorded Python
mock adapter `crates/pcara-extension/tests/fixtures/mock_adapter.py` (no live
keys, no network, no repository execution). Eight tests cover:

1. Valid manifest and mutations: bad integrity, unsupported protocol,
   privileged permissions (`execute_repository_code`, `write_repository`,
   network, filesystem).
2. Valid request and rejection of protocol mismatch, absolute/traversal paths,
   invalid artifact refs and zero limits.
3. Valid response + normalized finding schema; invalid finding ID, snapshot
   mismatch, protocol version, request ID and extension version.
4. Python adapter completed run, provenance preservation, stderr diagnostics
   isolation, and environment-secret non-leakage.
5. Partial status preservation and failure propagation for `failed` /
   `unsupported`.
6. Malformed/empty stdout, response protocol mismatch, wrong request/extension,
   and invalid finding/snapshot rejection.
7. Timeout and cooperative cancellation (process terminated promptly).
8. Stdout/stderr output limits, non-zero exit failure (even with valid stdout),
   spawn failure, extension ID mismatch and request protocol rejection.

Conformance command and observed result (2026-12-15):

```sh
flock -w 7200 /tmp/opencode/compile.lock cargo test --locked -p pcara-extension
```

Observed: 8/8 conformance tests pass (plus 16/16 `pcara-export` schema/validator
tests and 30/30 CLI tests including `extension validate/run`).

## 3. Security boundaries and non-claims

- The adapter is Tier B: it does not execute repository code and does not
  provide OS-level filesystem/network sandboxing. Manifest policy rejects
  broader permission requests, and the environment is cleared. Compiling or
  executing repository code belongs to the separate opt-in Tier-C worker
  (`pcara cryptosec worker`, Linux only), which runs under gVisor `runsc` with
  no network, a read-only repository, resource limits and a hard kill; `scan`,
  `check`, `audit`, `ai-review` and this adapter never invoke it. ADR-0022 was
  the gate policy for that worker and is satisfied by the owner-approved
  ADR-0027; the Tier-C worker remains opt-in and never falls back to the host.
- Output is untrusted: JSON parsing, schema validation, finding validation,
  request/extension identity matching and byte limits are all applied before
  returning data.
- Only protocol major version `1` is accepted; unknown optional fields are
  rejected by the closed schemas in this v1 contract.
- P3-03 (ported v1 analyzer, `docs/P3-ANALYZER-PARITY.md`), P3-04 (SARIF
  import/export, `docs/P3-SARIF.md`), P3-05 (AI provider/egress layer,
  `docs/P3-AI.md`) and P3-06 (UI contract migration + signed FastAPI parity
  matrix, `docs/P3-UI-PARITY-MATRIX.md`) are complete.
