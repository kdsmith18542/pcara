# Fuzz targets

The fuzz targets exercise untrusted-input boundaries: Python and TypeScript
parsing (including TSX), bridge extraction over arbitrary Python/TypeScript/
Protobuf/header bytes, JSON snapshot/graph validation, and CryptoSec report
bundle/trusted-key and recorded Forge test-result parsing. They never execute
repository code or access the network.

```sh
cargo install cargo-fuzz --locked
cargo +nightly fuzz run parse_python
cargo +nightly fuzz run parse_typescript
cargo +nightly fuzz run extract_bridges
cargo +nightly fuzz run validate_json
cargo +nightly fuzz run verify_bundle
cargo +nightly fuzz run parse_forge_test_results
```

A short bounded smoke run suitable for CI or local checks:

```sh
cargo +nightly fuzz run parse_python -- -max_total_time=10
cargo +nightly fuzz run parse_typescript -- -max_total_time=10
cargo +nightly fuzz run extract_bridges -- -max_total_time=10
cargo +nightly fuzz run validate_json -- -max_total_time=10
cargo +nightly fuzz run verify_bundle -- -max_total_time=10
cargo +nightly fuzz run parse_forge_test_results -- -max_total_time=10
```

The directory has its own `[workspace]` and `Cargo.lock` so fuzz dependencies
do not change the shipped workspace dependency graph. Crash artifacts belong
under `fuzz/artifacts/` and should be minimized and added as regression tests
before closing a fuzz finding.
