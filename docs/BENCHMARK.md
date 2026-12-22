# PCARA benchmark and quality-gate evidence

**Date:** 2026-12-15  
**Reproducer:** [`scripts/benchmark.py`](../scripts/benchmark.py)  
**Binary:** release build (`cargo build --release --locked -p pcara-cli`)  
**Environment:** Linux x86_64, Rust 1.100.1, local workstation (single run, 2026-12-15)

## 1. Scan benchmark corpus and thresholds

`scripts/benchmark.py` deterministically generates three synthetic valid
polyglot repositories under `target/bench-corpus/` and scans each with a cold
`--no-cache` run:

| Tier | Python | TypeScript | `.proto` | OpenAPI JSON | Total files |
|---|---:|---:|---:|---:|---:|
| small | 10 | 10 | 2 | 4 | 28 |
| medium | 90 | 90 | 10 | 20 | 212 |
| large | 450 | 450 | 50 | 80 | 1,032 |

Every Python/TypeScript module declares classes, methods, functions, imports
and intra-file references; the generated repositories also include Protobuf
and OpenAPI documents for bridge-scanning work. Generated content is never
executed by PCARA.

```sh
flock -w 7200 /tmp/opencode/compile.lock cargo build --release --locked -p pcara-cli
python3 scripts/benchmark.py --pcara target/release/pcara --json
```

### Observed results

| Tier | Files | Symbols | Imports | Refs | Wall time | Peak RSS | Time budget | RSS budget | Result |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| small | 28 | 92 | 21 | 20 | 0.044 s | 13.98 MiB | 5 s | 128 MiB | PASS |
| medium | 212 | 812 | 181 | 180 | 0.116 s | 29.60 MiB | 15 s | 256 MiB | PASS |
| large | 1,032 | 4,052 | 901 | 900 | 0.489 s | 100.58 MiB | 45 s | 512 MiB | PASS |

The budgets are deliberately generous (about 3–5× local runs, with extra
headroom for CI variance) so they catch accidental quadratic scans or runaway
memory without producing noisy timeouts. The benchmark step runs in CI after
the release build and exits non-zero if a tier exceeds its time or peak-RSS
budget.

The corpus uses clean, regular generated modules; it is a regression guard for
performance and memory, not a representative model of arbitrary third-party
repositories. The real-repository G2 scans are recorded in
[`G2-CORPUS.md`](G2-CORPUS.md). Detection accuracy on real crypto projects with published
advisories is measured separately in
[`CRYPTOSEC-BENCHMARK.md`](CRYPTOSEC-BENCHMARK.md).

## 2. Coverage

```sh
cargo llvm-cov --workspace --locked --summary-only
```

Observed 2026-12-16 (workspace tests, 182 tests):

| Metric | Covered / Total | Coverage |
|---|---:|---:|
| Regions | 20,004 / 23,970 | 83.45% |
| Functions | 1,796 / 2,223 | 80.79% |
| Lines | 20,175 / 23,837 | 84.64% |

Per-crate highlights: `pcara-graph` 98.3% regions / query 87.8%,
`pcara-parser-ts` 89.1–96.4%, `pcara-core` 90.9–92.6%,
`pcara-bridges` modules 78.9–94.0% regions, `pcara-analyzers` 86.3–92.3%,
`pcara-cryptosec` report 92.3–92.7% / gate 98.7%–99.1% / compare 96.2%–98.0% /
test-results 86.1%–87.3% / dependencies 79.7%–80.7% / slither 84.4–86.1% /
review 81.0% regions (81.3% lines) / bundle 71.5% regions (79.1% lines) / lib
76.2–76.9% / project 70.0–72.8% lines, `pcara-project` 78.9% regions / 78.4%
lines, `pcara-store` 80.3% lines, `pcara-cli` 55.6% regions / 56.0% lines
(most CLI subcommand output code is exercised through integration tests;
uncovered lines are mostly formatting and error branches).
CI collects `cargo llvm-cov --workspace --locked --lcov --output-path lcov.info`
with `--fail-under-functions "$COVERAGE_MIN_FUNCTIONS"`,
`--fail-under-lines "$COVERAGE_MIN_LINES"` and
`--fail-under-regions "$COVERAGE_MIN_REGIONS"` (defaults 80% / 80% / 75%) and
uploads the LCOV artifact. The gate fails CI if total coverage drops below
those floors; thresholds are deliberately below the measured baseline rather
than at it, to leave room for small test refactors without promoting
coverage-only churn.

## 3. Supply-chain gates

```sh
cargo audit
cargo deny check
```

Observed 2026-12-15 after remediation and signed-bundle dependencies:

- `cargo audit`: **0 vulnerabilities** across 232 crate dependencies. Two
  advisories found on 2026-12-15 were fixed earlier: `serde_json` was updated
  to 1.0.157 (RUSTSEC-2026-0649/0650/0659), and `rusqlite` was upgraded from
  0.31 to 0.44 (`libsqlite3-sys` 0.28 → 0.41, fixing RUSTSEC-2026-0459).
- `cargo deny check`: **advisories ok, bans ok, licenses ok, sources ok** with
  `deny.toml` allowing only permissive licenses used by the dependency tree
  (including BSD-3-Clause for `ed25519-dalek` 3.0.0) and the crates.io
  registry. Duplicate-version findings are warnings, not failures.
- CI runs both tools in the `supply-chain` job.

## 4. Fuzzing

Fuzz targets live in `fuzz/` with an independent lockfile (see
[`fuzz/README.md`](../fuzz/README.md)):

| Target | Coverage |
|---|---|
| `parse_python` | Python Tree-sitter parser over arbitrary bytes |
| `parse_typescript` | TypeScript/TSX parser over arbitrary bytes |
| `extract_bridges` | HTTP/YAML-OpenAPI/gRPC/FFI/message/shared-config/generated extraction over arbitrary source/proto/schema/header/config bytes; asserts deterministic unique bridge IDs |
| `validate_json` | Snapshot/graph JSON schema + internal validation over arbitrary parsed JSON |

CI checks that all targets compile with `cargo check --manifest-path
fuzz/Cargo.toml --locked`. Bounded fuzz runs are documented in
`fuzz/README.md`; crash artifacts are not committed.
