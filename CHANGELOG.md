# Changelog

All notable changes to the PCARA engine and legacy v1 stack are recorded here.
The project follows the schema/versioning rules in `docs/adr/ADR-0006-output-schemas.md`.

## [Unreleased]

### Added — CryptoSec worker results attach to audits as executed-worker evidence (2026-12-22)
- Third step of the opt-in worker (ADR-0027). New published schema `cryptosec-worker-result` `1.0.0` (`worker_result_version`) for the `worker-result.json` that `pcara cryptosec worker run` writes. It requires evidence kind `executed-worker`, network `none`, a status consistent with the exit code, and digests for collected outputs only. The worker now checks every result against it before writing; `load_worker_result` reads one back.
- `pcara cryptosec audit --worker-result FILE` (`AuditOptions::worker_result_sidecar`) attaches a worker result as the `worker-result.json` sidecar: `audit.json` gains an additive optional `sidecars.worker_result` summary (profile digest, command, runtime and platform, image digest, status and exit code, outputs collected of declared, output truncation) and a `worker-result-json` artifact, with no schema version change, as for the earlier sidecars. `report.md` and `report.html` show a "Worker result" section only when one is attached, so other reports are unchanged. Report bundles include the file after `test-results.json`, so the bundle digests and Ed25519 or hybrid Ed25519 + ML-DSA-65 signatures cover it.
- Loading an audit, copying its sidecars and verifying a bundle refuse a worker result whose bytes or summary differ from `audit.json`. The result is evidence, not a finding: `audit_id`, status and findings are unchanged; a command that did not succeed, truncated output and uncollected outputs are listed as unknowns, and a limitation says the result does not prove the command ran on this exact source tree.
- 6 new tests in `crates/pcara-cryptosec/tests/worker_evidence.rs` and a new fixture `fixtures/contracts-v1/cryptosec-worker-result.valid.json`, recorded from a real gVisor run of BDK's `cargo test --workspace` (413 tests passed). End to end on BDK: worker run, audit with the result attached, hybrid-signed bundle, bundle verified.

### Added — CryptoSec worker runs commands under gVisor (2026-12-22)
- Second step of the opt-in worker approved in ADR-0027: `pcara cryptosec worker run` (`run_worker` in `pcara-cryptosec`) runs one allowed command from a worker profile inside gVisor `runsc` on Linux x86_64, as root in this version. It fails closed: it refuses a `runsc` whose version or SHA-256 does not match the pin, an image or dependency archive whose SHA-256 does not match, a missing size-limited scratch mount, and a sandbox that gVisor could not start (read from `runsc`'s own JSON log, so a start failure is never recorded as a command that ran).
- The run uses `--network=none`, a read-only root, repository and dependencies, the profile's uid/gid, no capabilities, `noNewPrivileges`, cgroup CPU and memory limits, the profile's `pids` as the workload's `RLIMIT_NPROC` (enforced by gVisor on every platform; the host cgroup PID limit gets 256 more for gVisor's own tasks, since under `kvm` workload processes are not host tasks) and a host tmpfs scratch of the profile's size. A hard deadline (the command's timeout, capped by the wall-clock limit) runs `runsc kill --all` and `runsc delete --force`; `runsc` runs under `setpriv --pdeathsig KILL` so the sandbox dies with the worker. Stdout and stderr are kept up to the profile's byte limits; only declared outputs are copied, never through a symlink and never over their size cap; the sandbox, every mount under the work directory and the work directory itself are removed on every path.
- Each run writes `worker-result.json` (`evidence_kind` `executed-worker`, profile digest, runtime, platform, image and dependency digests, command, status `succeeded`/`failed`/`killed`/`timed-out`, exit code or signal, time, stream sizes and truncation, output states and SHA-256), `stdout.log`, `stderr.log` and `outputs/`.
- New conformance tests `crates/pcara-cryptosec/tests/worker_sandbox.rs` (13, opt-in with `PCARA_WORKER_TESTS=1`) run a pinned busybox root filesystem under real gVisor: uid 65534 and output collection, no network or DNS, no host file reads directly or through a repository symlink, read-only repository and image, fork bomb stopped by the PID limit, memory bomb killed, scratch capped at its size, symlink and `..` output escapes refused, stdout/stderr floods truncated, a signal-ignoring command killed at its timeout, runtime and image digest mismatches refused, and a sandbox that never starts reported as an error. Builds also get `TMPDIR` in the scratch (`<scratch>/tmp`), because the sandbox's own `/tmp` is a 64 MiB tmpfs and rustdoc links doctests there. A new CI job `worker-sandbox` installs gVisor release-20261222.0 from its pinned `.deb` (SHA-256 checked) and runs them as root. Five new unit tests cover status mapping, stream caps, output collection, `runsc` log reading and mount-path unescaping.

### Added — CryptoSec worker profiles and sandbox plans, no execution yet (2026-12-22)
- First step of the opt-in worker approved in ADR-0027. New published schema `cryptosec-worker-profile` `1.0.0` (`profile_version`) and `pcara-cryptosec` types that load and validate a profile: gVisor `runsc` backend with a pinned runtime version, toolchain image by SHA-256 with SBOM digest and license review, non-root workload, read-only inputs and one memory-backed scratch under `/work`, allow-listed argv commands with timeouts within the wall-clock limit, declared outputs, required CPU/memory/PID/output/time limits, network `none` and an explicit environment. Beyond the schema it refuses shells and `env` as the program, loader and shell hook variables (`LD_*`, `BASH_ENV` and others), overlapping or unnormalized mounts, output paths with `.` or `..`, duplicate ids and a scratch as large as the memory limit. Each valid profile gets a stable `sha256:` digest.
- `plan_worker_command` turns one allowed command into an OCI runtime spec (read-only root and inputs, tmpfs scratch, no capabilities, `noNewPrivileges`, network namespace, cgroup CPU/memory/PID limits) and `runsc` arguments (`--network=none`, the platform, a memory-backed root overlay, never `--ignore-cgroups`). New commands `pcara cryptosec worker validate-profile` and `pcara cryptosec worker plan` print them and run nothing; running a plan comes in the next change.
- Added `fixtures/contracts-v1/cryptosec-worker-profile.valid.json` and 7 unit tests in `crates/pcara-cryptosec/src/worker.rs`; a generated plan was checked to start under gVisor `runsc` release-20261222.0 as uid 65534.

### Added — Sandbox policy for an opt-in CryptoSec worker (2026-12-22)
- ADR-0027, accepted by the owner, is the sandbox and host-execution policy ADR-0022 required before any CryptoSec command may run repository code. It approves an opt-in, Linux-only `pcara cryptosec worker` that runs pinned, offline toolchains inside gVisor `runsc` (no Docker needed) with no network, a read-only repository, a bounded tmpfs scratch, an unprivileged workload, cgroup CPU/memory/PID limits, output caps and a hard wall-clock kill; it fails closed when any control cannot be enforced and labels its results as executed-worker evidence. It also fixes the worker profile contract, toolchain SBOM and license-review rule, the negative conformance tests and the CI requirement.
- It records measured costs: builds about 2.1–2.4× slower than an unsandboxed container, compiles and tests about 1.7–1.8×, fuzzing about 7%, gVisor 183 MB on disk. No code changed; `cryptosec audit` still never executes repository code.

### Added — One CryptoSec audit for projects that mix Solidity and Rust (2026-12-22)
- A repository with Solidity and Rust sources (a bridge and its relayer, a verifier and its prover, a rollup's contracts and node) is now audited for both (ADR-0026, accepted 2026-12-22). It stays `ecosystem: evm` and gains the Rust part a Rust audit records: `.rs` source and test files, Cargo and toolchain configuration, `cargo` in `frameworks`, `project.rust`, `scope.rust_file_count` and `coverage.rust_files`. A partial parse in either language marks the audit partial, and reports show the compiler and toolchain sections and one parse row per language. Before, such a repository was described as Solidity only, although findings on its Rust files already came through SARIF.
- `cryptosec-audit.schema.json` is now `1.2.0` and still accepts `1.0.0` and `1.1.0`. An `evm` audit on `1.2.0` must carry every Rust field and at least one file of each language; Solidity-only audits stay on `1.0.0` and Rust-only audits on `1.1.0`, byte-for-byte unchanged (every golden, and the owner's Resurgence-Protocol, CanvasContracts, BaaLS and chrononode).
- On risc0-ethereum, sp1-contracts, op-succinct and hyperlane-monorepo the audit adds 34, 1, 120 and 988 Rust files and keeps every finding. Added `fixtures/cryptosec-mixed-basic/`, `fixtures/contracts-v1/cryptosec-audit-mixed.valid.json` and CLI `cryptosec_audits_a_project_mixing_solidity_and_rust`; `cryptosec_audit_schema_ties_version_to_ecosystem` covers `1.2.0`.

### Added — CryptoSec audits Rust node and wallet projects (2026-12-22)
- `pcara cryptosec audit` accepts a repository with Rust sources and no Solidity (ADR-0025, accepted 2026-12-22, amending ADR-0013's EVM-only first slice). It records the pinned toolchain channel and the Cargo packages, lists `Cargo.toml`, `Cargo.lock` and `rust-toolchain(.toml)` as configuration, splits `.rs` files into source and test files, and imports findings from SARIF such as `pcara check`'s. Nothing is built or executed. A repository with Solidity is still audited as EVM, unchanged; one with neither is rejected with "no Solidity or Rust source files found".
- `cryptosec-audit.schema.json` is now `1.1.0` and still accepts `1.0.0`: new optional `project.rust`, `scope.rust_file_count`, `coverage.rust_files` and the `rust` ecosystem, which the schema requires for Rust audits and forbids for EVM ones. EVM audits keep writing `1.0.0` and every EVM golden is unchanged.
- Triage, reports, review, gate, compare, decisions and bundles work on Rust audits unchanged; Markdown and HTML reports title the audit by language and show the toolchain and packages instead of the compiler section.
- On the benchmark's Zebra, Lighthouse and BDK checkouts the audit imports all 321, 206 and 50 `pcara check` findings. Added `fixtures/cryptosec-rust-basic/`, `fixtures/contracts-v1/cryptosec-audit-rust.valid.json`, CLI `cryptosec_audits_a_rust_project_from_pcara_check_sarif` and `pcara-export` `cryptosec_audit_schema_ties_version_to_ecosystem`.

### Fixed — `pcara check` findings keep their details through SARIF into CryptoSec audits (2026-12-22)
- `export_sarif` now writes the finding's remediation as the rule's `help` and carries `impact`, the first `rule-match` evidence's facts and the finding's `extensions` in the result's properties bag; `import_sarif` reads them back, never overriding the facts and `sarif`/`cryptosec` extensions the import records itself. Other SARIF producers are unaffected.
- Before this, a `pcara check` finding imported with `pcara cryptosec audit --sarif` lost its impact, remediation, rule facts (for the post-quantum inventory: the algorithm, family and NIST replacement) and its `pcara` severity and confidence labels. On the benchmark's OpenZeppelin checkout all 14 findings now arrive with every one of these unchanged. Benchmark results are unchanged.
- `pcara cryptosec audit` still accepts only projects with Solidity sources, so findings from Rust node and wallet code cannot enter a CryptoSec audit yet.
- The `rust-crypto` SARIF golden changed; added `round_trip_keeps_impact_remediation_rule_facts_and_extensions` and updated `docs/P3-SARIF.md`.

### Changed — RUST-UNVERIFIED-001 reads callers across the workspace (2026-12-22)
- Call sites of a storing function are now counted in every crate of its Cargo workspace, and a value bound from a verification call's result (`let checked = verify(x)?;`) counts as verified when passed on. Verification inside the storing function is still judged with its own crate's functions (ADR-0024 updated).
- Cuts 4 of 28 alarms: benchmark `RUST-UNVERIFIED-001` alarms 9 to 8 (unmatched alarms 16 to 15), outside alarms on reth, grin, fuel-core and rust-lightning 19 to 16. Class hits unchanged at 9 of 26; the BDK hit stays. Added 2 unit tests; the `rust-crypto` check golden's `not_checked` line changed.

### Added — Data flow within one Rust crate, and RUST-UNVERIFIED-001 (2026-12-22)
- `pcara-rules` gains a crate-wide data-flow pass (ADR-0024, accepted 2026-12-22). Checked Rust files are grouped by Cargo package; inside a function a parameter is followed through `let` bindings and `for` loops, and across the crate functions are indexed by name so a call counts as verification when it, or a function it calls up to three deep, is named verify, validate, check or similar. Name-based only: traits, generics, macros, callers and other crates are not followed, and `check.json`'s `not_checked` says so. The snapshot schema is unchanged.
- New rule `RUST-UNVERIFIED-001` (medium, candidate): a public function stores signed data (transactions, blocks, headers, attestations, proofs and similar, also through generic bounds) on its own state before any verification call. Types named as verified, database transactions and unsigned outputs (`TxOut`, `OutPoint`) are not signed data; a function whose callers in the crate all pass the same values to a verification call first is not reported; test helpers and mocks are skipped.
- The CryptoSec benchmark catches the BDK wallet advisory at the exact call (`apply_unconfirmed_txs`), and the fix commit is quiet there. Class hits 8 to 9 of 26; unmatched alarms 8 to 16. On reth, grin, fuel-core and rust-lightning it raises 19 alarms, none a published bug. Details in `docs/CRYPTOSEC-BENCHMARK.md`.
- The `rust-crypto` check golden gains the rule entry and the updated `not_checked` line. Added 6 unit tests in `crates/pcara-rules/src/flow.rs` and `docs/adr/ADR-0024-crate-data-flow-for-rules.md`.

### Added — Limits on queues fed by peers in Rust node code (2026-12-22)
- New rule `RUST-UNBOUNDED-001` (low severity, candidate confidence): a struct field named as a waiting room (queue, pending, awaiting, in-flight, requests, buffer, cache, orphan, retries and similar) and typed as a growable collection, also behind `Mutex`/`RwLock`/`RefCell`, that grows in a function taking a block, request, message, peer or similar input, with no limit in its file (no `len()` comparison, `truncate`, `retain` or companion counter such as `queued_bytes` checked against a maximum). Bounded types (LRU and similar) and `Vec<u8>` buffers are ignored, and Rust test helpers and mocks are skipped.
- The CryptoSec benchmark maps it to resource-exhaustion and denial-of-service. Class hits go from 3 to 8 of 26 with 8 unmatched alarms; read by hand, the rule points at the actual bug for 2 issues (Zebra GHSA-8qxv-5f2c-452c, Lighthouse GHSA-8rp4-6f4x-5j4p), at the related request map for a third, and 2 hits are coincidences in shared files. Both clear hits go quiet on the fixed code. On reth, rust-lightning, fuel-core and grin it raises 31 alarms, none a published bug. Details in `docs/CRYPTOSEC-BENCHMARK.md`.
- `check.json`'s `not_checked` says that limits enforced elsewhere are not seen; the `rust-crypto` check golden gains the rule entry and that line. Added 5 unit tests in `crates/pcara-rules/src/bounds.rs`.

### Added — First protocol-bug checks: three Solidity rules (2026-12-22)
- `pcara check` runs three Solidity rules in `pcara-rules`: `SOL-SIG-001` (a signature accepted in both the 64-byte compact and the 65-byte form, at medium severity; `ecrecover` with no bound on `s` in a function that consumes no nonce, at low), `SOL-CALLDATA-001` (Yul `calldataload(sub(calldatasize(), N))` with no length check, high) and `SOL-ARRAYS-001` (a loop bounded by one array parameter reading another with nothing tying their lengths, medium, candidate confidence). Solidity test, mock and script paths are skipped by these rules; the post-quantum inventory still reads them.
- `SOL-ARRAYS-001` treats lengths as tied when the function compares them, hashes both arrays together, or passes both to its `super.` implementation; for an internal or private function it also follows call sites in the same file and stays quiet when there are none.
- The CryptoSec benchmark catches 3 of 26 published issues by a targeted rule (was 0), all three OpenZeppelin advisories in these classes, with no unmatched alarms; each rule goes quiet on the release that fixed its advisory. `scripts/cryptosec_benchmark.py` now reports unmatched alarms. Results and a breakdown of which of the 26 are within reach of static checks are in `docs/CRYPTOSEC-BENCHMARK.md`.
- `check.json`'s `not_checked` list now says which Solidity checks run. The `rust-crypto` goldens gain one low-severity `SOL-SIG-001` finding for the raw `ecrecover` in `contracts/Permit.sol` and the three new rule entries. Added 5 unit tests in `crates/pcara-rules/src/solidity.rs` and a benchmark scoring test.

### Changed — Post-quantum inventory covers the benchmark's missed primitives (2026-12-22)
- `PQC-INV-001` now inventories Zcash's RedJubjub and RedPallas signatures (`reddsa`, `redjubjub`), Halo2 and Groth16 proofs (`halo2`, `halo2_proofs`, `halo2_gadgets`, `bellman`), secp256k1 through the `bitcoin` crate, and the Python BLS and KZG bindings `py_arkworks_bls12381`, `milagro_bls_binding`, `blspy` and `ckzg`. Proof systems and polynomial commitments get a new `proof-system` family whose message says NIST IR 8547 does not cover them and points to hash-based proofs.
- A `bitcoin` import counts only when its path reaches keys or signatures (`secp256k1`, `ecdsa`, `key`, `bip32`, `psbt`, `sighash`, `taproot`, `PublicKey` and similar); its Cargo dependency is always reported. Hash-only crates such as `bitcoin_hashes` are not matched.
- The CryptoSec benchmark's inventory score goes from 8 of 12 to 12 of 12 with no findings in unrelated code (`docs/CRYPTOSEC-BENCHMARK.md`). Added 2 unit tests and the integration test `inventory_covers_zcash_bitcoin_and_python_bls_libraries`; the rule's summary text changed, so the `rust-crypto` check goldens were updated for that text only.

### Added — CryptoSec benchmark corpus (2026-12-22)
- `benchmarks/cryptosec/corpus.json` pins five real crypto projects by tag and full commit: Zebra `v7.0.0` (node), Lighthouse `v8.2.3` (consensus client), BDK wallet `wallet-3.2.0` (wallet), OpenZeppelin Contracts `v4.7.2` (Solidity) and consensus-specs `v1.7.0` (Python spec). Ground truth is the 26 published issues that affect those releases, with severity, fixed-in release, source link, bug class and the files they name, plus 12 quantum-vulnerable primitives for the post-quantum inventory.
- `scripts/cryptosec_benchmark.py` shallow-fetches each pinned commit into `target/cryptosec-bench/`, refuses a different `HEAD`, checks every ground-truth file and inventory token exists at the pin, runs `pcara check` and reports file hits, class hits (findings from a rule written for the issue's bug class) and inventory hits. It never vendors or executes repository code and does not gate on recall. `--offline` checks the manifest only.
- `scripts/test_cryptosec_benchmark.py` (8 offline tests) runs in CI with `cryptosec_benchmark.py --offline`. First results are in `docs/CRYPTOSEC-BENCHMARK.md`: 0 of 26 known issues found by a targeted rule, 13 of 26 coincidental file hits, 8 of 12 inventory items found.

### Added — Hybrid post-quantum signatures for CryptoSec report bundles (2026-12-22)
- `pcara cryptosec keygen` writes a hybrid Ed25519 + ML-DSA-65 (FIPS 204) keypair by default (ADR-0023, accepted 2026-12-22); `--algorithm ed25519` keeps the Ed25519-only keypair. Hybrid private keys hold both 32-byte seeds (`ed25519+ml-dsa-65:<seed>:<seed>`, mode `0600` on Unix); hybrid public keys are `ed25519+ml-dsa-65:<ed25519 hex>:<ml-dsa-65 hex>` and have their own `key:sha256:...` key ID.
- `cryptosec bundle --signing-key` accepts either key kind. A hybrid signature (`ed25519+ml-dsa-65`) has both halves sign `cryptosec-bundle-v2-hybrid\n{bundle_id}\n{ed25519}\n{ml-dsa-65}` (ML-DSA-65 deterministic, context `cryptosec-bundle-v2`), so bundles stay byte-identical for the same inputs and key, and a verifier accepts it only when both halves verify.
- `cryptosec verify-bundle` accepts hybrid keys in `--public-key`, `--trusted-keys` and `--revoked-keys`, adds `--require-post-quantum`, and reports `signature_algorithm` and `post_quantum` in JSON. Trust is per algorithm, so a trusted hybrid key never accepts its Ed25519 half signing alone; revoking an Ed25519 key also revokes hybrid keys built on it. `inspect-key` prints the algorithm and the key ID of a hybrid key's Ed25519 half.
- `cryptosec-bundle.schema.json` is now `1.1.0` (additive hybrid signature shape); new bundles are written as `1.1.0`. Bundles written as `1.0.0` still verify: `fixtures/cryptosec-bundle-legacy/` holds bundles written by the previous release and is checked in tests and CI. Older `pcara` releases reject `1.1.0` bundles (fail closed).
- New dependency `fips204` 0.5 (MIT OR Apache-2.0, pure Rust, `ml-dsa-65` only). Added `crates/pcara-cryptosec/tests/hybrid_signing.rs` (8 tests), CLI golden test `cryptosec_hybrid_post_quantum_signing_round_trip`, CI checks with `--require-post-quantum` and the legacy fixture, and `docs/adr/ADR-0023-cryptosec-hybrid-post-quantum-signing.md`.

### Added — CryptoSec audit sidecars for dependency metadata and recorded test results (2026-12-18)
- `pcara cryptosec audit` accepts `--dependencies FILE` and `--test-results FILE` (ADR-0020): sidecars produced by `cryptosec dependencies` / `cryptosec test-results` are bounded to 16 MiB, validated against `cryptosec-dependencies` / `cryptosec-test-results` `1.0.0` with producer `cryptosec`, canonicalized and written as `dependencies.json` / `test-results.json` beside the report artifacts. Invalid or missing sidecar inputs are exit-2 usage errors before any artifact is written.
- Additive optional `sidecars` object in the `cryptosec-audit` manifest (`1.0.0`, no new required fields; old audits remain valid) with per-sidecar `schema_version`, canonical `file`, `sha256`, `producer`, frameworks/counts for dependency metadata and tool/recorded-input/summary counts for test results; `artifacts` appends `dependencies-json` / `test-results-json` entries. Semantic validation enforces summary/artifact agreement and canonical names. Sidecars are recorded context only: `audit_id`, static-analysis status, coverage, findings, gate and comparison results are unchanged, and limitations/unknowns record the static-declaration and externally-recorded non-claims plus sidecar warnings or unknown Forge versions.
- Audit directory loading verifies declared sidecar files against manifest digests and schemas (tampered, missing or invalid sidecars fail closed); in-place triage and the loopback review server preserve sidecar files and manifest entries, and triage to a separate `--output` copies the verified sidecar files from the source audit.
- `cryptosec bundle` includes declared sidecars in `bundle.json.files` and the deterministic archive in canonical order (`audit.json`, optional `dependencies.json`, `findings.json`, `findings.sarif`, `report.html`, `report.md`, optional `test-results.json`) so `bundle_id` and the optional Ed25519 signature cover them; `verify-bundle` checks the exact declared archive entry set, canonical order, sidecar digests/schemas and bundled-audit declaration consistency. Bundles without sidecars are unchanged. Markdown and HTML reports render attached-sidecar sections with provenance, counts and non-claims (or state none were attached); the loopback review page also summarizes attached sidecars or states none.
- Added `crates/pcara-cryptosec/tests/sidecars.rs` (4 tests), CLI golden test `cryptosec_audit_sidecar_bundle_and_triage_commands_work_end_to_end`, CI smoke coverage, `docs/adr/ADR-0020-cryptosec-audit-sidecars.md`, and updated CryptoSec reference/workflow docs. Existing compatibility fixtures still validate unchanged.

### Added — CryptoSec offline key revocation lists (2026-12-18)
- Added `pcara cryptosec verify-bundle --revoked-keys FILE` (ADR-0021): the bounded 64 KiB UTF-8 file accepts 64-hex Ed25519 public keys or derived `key:sha256:...` key IDs (case-insensitive hex, `#` comments/blank lines allowed, at least one unique entry, duplicates including public-key/key-ID pairs rejected with line numbers). Revocation is checked on every signed bundle and wins over trust: a revoked signer is rejected with `... is revoked; refusing to verify` even when listed via `--public-key`/`--trusted-keys`, enabling offline rotation overlap (new key trusted and passing, retired key revoked and failing). Unsigned bundles have no signer to revoke and keep their existing warnings.
- Added library functions `parse_revoked_keys_bytes`, `load_revoked_keys_file`, `verify_bundle_bytes_with_revocations` and `verify_bundle_file_with_revocations`; existing verification entry points keep their behavior by delegating with an empty revocation set. No schema, dependency or core-crate changes.
- Added `pcara cryptosec inspect-key --revoked-keys FILE`: JSON output includes a `revoked` boolean and text output prints the revocation status (or omits both when the flag is not supplied).
- Added `crates/pcara-cryptosec/tests/revocation.rs` (2 tests), CLI golden test `cryptosec_verify_bundle_enforces_revoked_keys_and_supports_rotation`, CI smoke rejection of a revoked signer, `docs/adr/ADR-0021-cryptosec-key-revocation.md`, and updated CryptoSec reference/workflow docs.

### Changed — Explicit Tier-C worker-execution gate and Windows v1 clone portability (2026-12-18)
- Documented Tier-C isolated/sandboxed worker execution as **blocked/gated** (ADR-0022) and updated `REMAINING-WORK-AUDIT.md`, `CRYPTOSEC-EVM.md` and `CONTRACTS-V1.md`: no repository code, build scripts, tests, fuzzers or analyzers are executed until an owner-approved sandbox/host-execution policy and worker-profile contract exist (with OS-level isolation, pinned toolchains/SBOM, explicit opt-in separation and conformance tests). Hosted multi-user review, external key distribution/PKI services and monetization/licensing packaging are likewise marked gated/product decisions. External execution in an operator-controlled environment followed by passive recorded-output import remains the supported path.
- Made legacy v1 clone-hardening tests runnable on Windows: `services/api-gateway/test_v1_clone.py` fake `git` helpers use a `.cmd` launcher wrapping the Python body (Windows cannot execute shebang scripts), and `services/common/repo_clone.py` terminates process trees with `taskkill /F /T` on Windows while preserving POSIX `killpg`/`start_new_session`. All 7 clone tests pass on Windows and remain unchanged for Linux CI.

### Fixed — Windows CLI stack headroom and test compatibility (2026-12-18)
- The `pcara` CLI now runs on a dedicated worker thread with a 32 MiB stack (`crates/pcara-cli/src/main.rs`) so bounded-depth parser recursion (for example deeply nested Python source) reaches the documented partial-analysis result instead of overflowing Windows' 1 MiB default main-thread stack.
- Parity, extension conformance and CLI golden tests discover `python3` with a `python` fallback, normalize Windows verbatim/backslash paths and module-map keys, compare the workspace DB suffix with `Path::ends_with`, and canonicalize review-server audit paths. `cargo test --workspace --locked --no-fail-fast` passes on Windows with Python 3.12.10 (211 passed, 0 failed).

### Added — `pcara check`, first open rules and post-quantum inventory (2026-12-17)
- Added crate `pcara-rules` (ADR-0019, ported from the unmerged PR #5 onto the current engine) and `pcara check <repo>`: a scan followed by deterministic rule checks that read source and never run it. It accepts every `pcara scan` option plus `--fail-on <info|low|medium|high|critical>` (exit `3` when a finding is at or above the threshold; outputs are still written). A partial scan exits `4` unless `--allow-partial`.
- Rules: `PQC-INV-001` (post-quantum inventory over Cargo manifests and Rust/Python/TypeScript/Solidity imports and `ecrecover`, naming the NIST replacement), `RUST-UNSAFE-001`, `RUST-SECRET-001`, `RUST-ARITH-001`, `RUST-PANIC-001`, `RUST-NONDET-001`. Files are skipped, and listed as skipped, when changed since the scan, unparsable, vendored/generated, non-UTF-8 or Rust test code.
- Findings are normalized `finding` `1.0.0` documents (status `candidate`, `rule-match` evidence, rule severity/confidence words kept in `extensions.pcara`) written to `findings.json` and `findings.sarif` through the shared SARIF exporter; the SARIF imports into `pcara cryptosec audit --sarif`.
- Published `check-report.schema.json` `1.0.0` (registry and `pcara-export` mirror) for `check.json`: rules that ran, files checked per language, files skipped with reasons, manifests read, what is not checked, and severity counts. Added `pcara_export::write_check_output`, `fixtures/contracts-v1/check-report.valid.json`, the `fixtures/rust-crypto` workspace (22 expected findings), CLI golden/determinism/exit-code tests and a CI step.

### Added — Rust and Solidity cross-file references (2026-12-17)
- Rust `use`/`extern crate` and Solidity `import` directives now record import bindings on the existing schema `0.2.0` model (ADR-0018, replaces the approach of the unmerged PR #4 and its schema `0.3.0`). Python and TypeScript resolution is unchanged.
- Added `pcara-core::rust_paths`: resolves Rust `use` paths through `crate`/`self`/`super`, inline `mod` blocks, `mod x;` files, workspace crate names (Cargo path dependencies) and `pub use` re-exports. Cargo packages are now discovered before bindings are resolved. Solidity named, aliased and namespace imports resolve through the existing generic pass.
- Names a `use`/`import` binds are emitted as unresolved references and resolved across files; references that cannot be followed stay visible as `unresolved`. Glob and plain wildcard imports record the module they open without attributing names through them.
- Resolved Rust imports now point at real file nodes in the graph instead of placeholder module nodes. Regenerated the `rust-basic` and `solidity-basic` goldens; all other goldens are unchanged. Added parser and core tests, including workspace-crate re-exports and unresolved third-party imports.

### Added — CryptoSec EVM static-audit module (2026-12-15)
- Added optional first-party module crate `pcara-cryptosec` (ADR-0013): core crates do not depend on it; it consumes PCARA snapshot/semantic contracts and normalized finding/SARIF support. CLI: `pcara cryptosec audit <repo> [--sarif FILE] [--slither-json FILE] [--slither-version VERSION] [--output DIR]`.
- Published `cryptosec-audit.schema.json` `1.0.0` in the schema registry and package mirrors (project/scope/threat-model/tool/coverage/status/findings-summary/artifact/limitation provenance), with compatibility fixture and drift checks.
- Static EVM classification for Foundry/Hardhat configs, compiler/EVM versions and Solidity pragmas/source/test scope; imports SARIF 2.1.0 or Slither JSON into schema-valid normalized findings with PCARA graph/symbol linking, preserved source status, skipped-location diagnostics and explicit unknown tool versions.
- Writes deterministic `audit.json`, `findings.json`, `findings.sarif` and `report.md` with explicit `static-analysis-not-run`/`imported`/`partial` states, static-candidate-only warnings and no repository code execution. Added `fixtures/cryptosec-evm-basic`, 9 module tests, CLI golden tests and `docs/CRYPTOSEC-EVM.md`.
- Added `--threat-model FILE` validation/population of `assets`/`actors`/`trust_boundaries`/`assumptions` (honest `not-collected` default) and `pcara cryptosec triage <audit-dir> --decisions FILE` for human-review status decisions with `manual-review` evidence provenance, reviewer/rationale/timestamp/evidence references, preserved review history, idempotent updates and rebuilt artifacts/report.
- Added `pcara cryptosec report <audit-dir> [--format html|markdown] [--output FILE]`: Markdown re-render or self-contained offline HTML triage report with CSP/no external assets, status/severity filters and search, threat-model/coverage/tool/manual-review context, and HTML escaping of all untrusted text; report artifact self-digest is shown in `audit.json` rather than self-referenced in the report.
- Added signed/exportable report bundles (ADR-0014): published `cryptosec-bundle.schema.json` `1.0.0`; `pcara cryptosec keygen --private-key FILE --public-key FILE [--force]` (Ed25519 hex keys, private file mode 0600 on Unix, secret never logged); `pcara cryptosec bundle <audit-dir> --output FILE.tar.gz [--signing-key FILE] [--force]` emits a deterministic bounded `.tar.gz` with `audit.json`, `findings.json`, `findings.sarif`, `report.html`, `report.md` and `bundle.json` whose `bundle_id` commits to audit identity and artifact digests/sizes and whose optional Ed25519 signature covers domain-separated `bundle_id`; `pcara cryptosec verify-bundle <bundle> [--public-key FILE] [--json]` verifies archive safety/bounds, schemas, digests, `bundle_id` and signatures (wrong-key/tamper/unsafe-archive rejection, unsigned warning, expected-key trust enforcement).
- Added loopback-only local review server (ADR-0015): `pcara cryptosec review <audit-dir> [--bind 127.0.0.1] [--port 8765] [--json]` serves a self-contained CSP-protected interactive triage page with search/status/severity filters, finding/evidence/review-history views and HTML escaping; per-session 256-bit token URL + `X-CryptoSec-Token` mutation header, Host/Origin validation, bounded request headers/bodies, no external assets/network/code execution; `api/state`, `api/decisions` (reuses strict triage parser/apply_triage, preserving manual-review history/static audit_id and rebuilding deterministic artifacts in place) and current HTML report download; loopback binding enforced in CLI and library.
- Added signing-key identifiers and trusted-key sets (ADR-0016): derived `key:sha256:...` key IDs printed by `keygen --json`/`inspect-key`/`verify-bundle --json` (`signer_key_id`); `pcara cryptosec inspect-key --public-key FILE [--json]`; `verify-bundle --trusted-keys FILE` accepts commented UTF-8 text with multiple 64-hex Ed25519 public keys and combines with `--public-key`, requiring a matching trusted signer (unsigned/unknown signer fails; no trusted keys retains embedded-key warning); Unix signing key files with group/other permission bits are rejected as insecure.
- Added CI workflow and retest tooling (ADR-0017): `pcara cryptosec gate <audit-dir>` evaluates `--fail-on-severity`, repeatable `--fail-on-status` and `--require-reviewed` criteria with exit code 3 on policy failure and honest static-only warnings; `pcara cryptosec compare <baseline> <current> [--format json|markdown] [--output FILE]` produces conservative new/resolved/persisting/status-changed retest diffs; `pcara cryptosec decisions <audit-dir> [--output FILE]` exports latest manual-review decisions in the strict triage JSON format; `cryptosec audit` accepts repeated `--sarif`/`--slither-json` inputs; `verify-bundle --require-signed` rejects unsigned bundles; reports/review page show manual-review progress counts; added `verify_bundle` fuzz target and `docs/CRYPTOSEC-EVM-WORKFLOW.md`.
- Added Phase 5 metadata/evidence collection without execution: published `cryptosec-dependencies.schema.json` `1.0.0` and `cryptosec-test-results.schema.json` `1.0.0` with registry/mirror/compatibility fixtures; `pcara cryptosec dependencies <path> [--output FILE]` statically parses recognized Foundry/Hardhat files (`foundry.toml`, `foundry.lock`, `remappings.txt`, `package.json`, optional lockfile digest) with checksums, frameworks, declared dependencies/remappings, warnings and limitations; `pcara cryptosec test-results <forge-test-json> [--forge-version VERSION] [--output FILE]` normalizes externally recorded `forge test --json` output (16 MiB bound, suites/tests/statuses/kinds/reasons, counts, input digest/tool version, warnings/limitations, strict malformed/unknown-status rejection); added `fixtures/cryptosec-evm-metadata`, `parse_forge_test_results` fuzz target, tests, CI smoke and docs.

### Added — Release/ops follow-ups (2026-12-15)
- Cross-platform release workflow builds Linux x86_64/arm64, macOS x86_64/arm64 and Windows x86_64 binaries on native hosted runners; `scripts/package_release.py` packages each with all published schemas/registry, notices, SBOM and changelog as `.tar.gz`/`.zip` plus `.sha256`, and the release job publishes archives with combined `SHA256SUMS`.
- Pinned every legacy container base image and Compose service image by manifest digest (`postgres`, `redis`, `chromadb`, `python`, `node`, `dotnet/sdk`, `golang`, `eclipse-temurin` replacing the removed `openjdk:17-slim` tag); v1 SBOM records image digests.
- CI coverage job now enforces thresholds (functions ≥ 80%, lines ≥ 80%, regions ≥ 75%) while continuing to upload LCOV; added `scripts/test_release_ops.py` for workflow, image-pin, coverage-gate and release archive policy.

### Added — Phase 2 completion (2026-12-15)
- Added YAML OpenAPI/Swagger parsing (`openapi-yaml`), restored retained content for non-language bridge inputs (manifest/OpenAPI/config/proto/header/JS/Go/C#/C/C++), and restored expected HTTP/gRPC/FFI golden bridges.
- Added `pcara-bridges` message-queue adapter (Kafka/RabbitMQ/Redis/NATS/SQS patterns; broker+topic confirmation, unknown-broker candidates, mismatch rejection), shared-config adapter (JSON/YAML/TOML/INI/properties/env keys with explicit lookups and conservative config-file guards), and generated-code provenance adapter (marker + schema path/unique proto package).
- Extended gRPC extraction with Go, C# and JavaScript/TypeScript non-Python server implementations and package resolution, and calibrated C-ABI FFI against pinned `ctypesgen` wrapper output.
- Added `fixtures/phase2-extended` (20 bridges across six kinds), extended `scripts/g2_corpus.py` to three pinned repositories, and published `docs/PHASE-2-COMPLETION.md` with updated G2 metrics and limitations.

### Added — P3-06 (2026-12-15)
- Audited the legacy React frontend against every FastAPI v1 route and published the delegated signed parity matrix in `docs/P3-UI-PARITY-MATRIX.md`; FastAPI was not expanded and v1 remains opt-in behind the `legacy` Compose profile.
- Added the pure JS contract adapter `frontend/src/services/contracts.js` with Node tests (`frontend/tests/contracts.test.cjs`) for schema 1.0.0 findings, legacy single/multi-language results, provenance, unknown states and invalid finding reporting.
- Migrated the Analysis page to render normalized findings/components/diagnostics/error states separately from legacy analyzer output; Dashboard now reports aggregate metrics as “Not exposed” instead of zeros; repository details are wired to `GET /repositories/{id}`; authenticated unknown routes redirect to `/dashboard`.

### Added — P3-05 (2026-12-15)
- Added optional `pcara-ai` crate with `ModelProvider`/`EmbeddingProvider` interfaces, offline-by-default configuration, OpenRouter/Gemini/local OpenAI-compatible adapters, restrictive data-class egress policy, secret redaction, per-call request records (including denials/failures), per-run token/cost budget caps, structured-output schema validation and bounded 429/5xx retries.
- Added loopback recorded-fixture conformance tests (8) and offline `pcara ai status [--json]` CLI command; `docs/P3-AI.md`.

### Added — P3-04 (2026-12-15)
- Added SARIF 2.1.0 importer/exporter in `pcara-analyzers::sarif`: normalized findings with preserved candidate/validated/namespaced status, severity/confidence, locations, tool/version provenance, logical-location graph entities, deterministic IDs, path traversal/version/region rejection and skipped-location diagnostics.
- Added SARIF import/export CLI commands, fixtures under `fixtures/sarif-v2.1/`, round-trip tests and `docs/P3-SARIF.md`.

### Added — P3-03 (2026-12-15)
- Added `pcara-analyzers` crate porting all five legacy v1 Python analyzer analysis types onto Tree-sitter, emitting schema-valid normalized findings, diagnostics and provenance-bearing dependency edges.
- Added live parity fixture/test comparing the Rust port with the original Python analyzer (`fixtures/v1-python-parity`, `crates/pcara-analyzers/tests/parity.rs`).
- Added `pcara analyze-v1 <path> --json` CLI command using the scanned snapshot ID for finding provenance.

### Added — Phase 3 start (2026-12-15)
- Published `finding`, `extension-manifest`, `artifact`, `event` and `extension-protocol` schemas v1.0.0 plus `registry.json`; `pcara schemas` now writes the full registry and CI diffs all schema mirrors.
- Added compatibility fixtures under `fixtures/contracts-v1/` with schema mutation tests.
- Added `pcara-extension`: manifest policy validation, wire protocol validation, finding/snapshot/extension provenance checks, and a bounded external process adapter (cleared environment, isolated workdir, timeout, cancellation, stdout/stderr limits, malformed/invalid/failed output rejection) with an 8-test recorded Python-adapter conformance suite.
- Added `pcara extension validate` and `pcara extension run` CLI commands.

### Added — 2026-12-15
- G2 real-repository corpus (`fastapi-template`, `otel-demo`) and reproducible evaluator (`scripts/g2_corpus.py`); G2 passed with P=R=1.000 on 23 HTTP and 10 gRPC confirmed bridges and documented known misses (`docs/G2-CORPUS.md`).
- Bridge extractor calibration: FastAPI `APIRouter(prefix=...)`/`include_router` composition, multi-line decorators, generated `@hey-api/openapi-ts` SDK clients, compact protobuf RPC syntax, generated `protobufPackage` import resolution.
- Quality gates: `deny.toml`, 4 fuzz targets, deterministic small/medium/large benchmark with wall/RSS budgets (`docs/BENCHMARK.md`), coverage job, CI install smoke test.
- Legacy v1: per-language job fan-out/aggregation with retries, DLQ, recovery and Redis-failure rollback; safe HTTPS clone helper with limits/redaction; Alembic baseline migration with indexes; hash-pinned lockfiles, `pip-audit` clean, v1 CycloneDX SBOM; Compose non-root/read-only/limits/Redis auth hardening; passive analyzer workers.
- Crate packaging metadata and package-local schema copies for all 10 crates.

### Fixed — 2026-12-15
- Updated `serde_json` to 1.0.157 and `rusqlite` to 0.44 (`libsqlite3-sys` 0.41), clearing four RustSec advisories.
- Removed build-tool execution of cloned repositories from legacy JavaScript/C#/Go/Java analyzers. — 2026-12-14

### Schema and snapshot contract (`0.2.0`)

- Snapshot/graph schema `0.2.0` adds repository `origin`, `commit_sha` and
  `tree_hash` (credential-redacted origin, loose-object tree hash, subdirectory
  Git discovery), `inventory.completeness`, `artifacts` digests,
  `analysis.parser_versions`, import bindings and evidence-backed `bridges`.
- `snapshot_id` now covers scan policy and parser/grammar versions; canonical
  JSON sorts object keys.
- Graph adds `route` nodes and `defines_route`, `calls_route`, `bridges_to`
  edges. Evidence objects accept optional `file_path`, `range`, `facts`.
- See `docs/SNAPSHOT-0.2-MIGRATION.md`.

### Engine

- P1-02: Python/TypeScript import bindings and cross-file symbol resolution;
  unresolved references stay visible.
- P1-03: scan-derived capability tiers; `pcara languages` reports imports and
  bridges.
- P1-04: hardened validator including cross-artifact snapshot/graph checks and
  pair validation (`pcara validate <export-dir>`).
- P1-06: Unicode character columns, full-file NUL detection, CRLF/BOM coverage.
- P1-08: JSONL snapshot/graph exports, DOT, GraphML, Markdown report and
  `pcara compare`.
- P1-09: `pcara-store` SQLite workspace and content-addressed artifacts;
  `pcara scan --workspace`, `pcara workspace inspect|verify|backup|export`.
- P2-01/P2-02/P2-03/P2-04: evidence-backed HTTP/OpenAPI, Protobuf/gRPC and
  C-ABI FFI bridge extractors; confirmed vs candidate states.
- P2-05: read-only graph queries (`pcara query`) and reverse impact traversal
  (`pcara impact`).
- P2-06: incremental parser cache keyed by path/content hash/language/parser/
  engine version; `--no-cache`; cache inspection counts; mutation equivalence
  tests.
- R-02: `pcara schemas --output <dir>` and drift-checked schema publishing;
  release workflow packages the binary with schemas.
- Release hygiene: `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`, `NOTICE`,
  `THIRD_PARTY.md`, `sbom.cdx.json`, and `.github/workflows/release.yml`.

### Legacy v1 (migration material)

- V1-01: removed mock fallbacks and unsupported language choices from the
  React UI; errors and unknown states are surfaced.
- V1-04: RAG disabled by default; no request-path model load; endpoint
  documented as disabled until an egress/provider layer exists.
- V1-06: `test-setup.py` polls analysis completion and fails on pending jobs.
- V1-09: frontend API default matches the v1 Compose port and stale feature
  claims were corrected.

## [0.1.0] — 2026-12-05

- Phase 0 audit and ADR pack (`ADR-0001`…`ADR-0006`, `ADR-0010`).
- Phase 1 Rust vertical slice: Python and TypeScript/TSX Tree-sitter parsing,
  normalized snapshot/graph exports, CLI `scan`, `languages`, `validate`,
  `doctor`, golden fixtures, CI.
- Legacy v1 stack gated behind the `legacy` Compose profile; Docker socket
  removed; JWT secret fail-closed.
