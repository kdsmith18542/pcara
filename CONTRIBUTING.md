# Contributing to PCARA

## Before changing code

1. Read the specification pack in `../docs/` (start with `README.md` and
   `01-MASTER-SPECIFICATION.md`) and the implementation ADRs in `docs/adr/`.
2. Check `docs/REMAINING-WORK-AUDIT.md` and the latest execution status in
   `docs/P1-P2-EXECUTION-STATUS.md`.
3. Keep product boundaries intact: PCARA is the general repository
   intelligence engine; do not add CryptoSec exploit logic or PolyForge build
   orchestration to core crates.
4. Never execute untrusted repository code in analysis paths. Extensions or
   future task workers use versioned contracts and isolated profiles.

## Build and test

Run Cargo commands under the shared compile lock on this host (see
`../AGENTS.md`):

```sh
flock -w 7200 /tmp/opencode/compile.lock cargo fmt --all -- --check
flock -w 7200 /tmp/opencode/compile.lock cargo clippy --workspace --all-targets --locked -- -D warnings
flock -w 7200 /tmp/opencode/compile.lock cargo test --workspace --locked
flock -w 7200 /tmp/opencode/compile.lock cargo build --release --locked -p pcara-cli
cargo run --quiet --locked -p pcara-cli -- doctor
```

CI runs the same checks plus all fixture scans/validations, schema export drift
checks and workspace verification. Do not commit generated outputs, `target/`,
`data/repos/`, `.env`, `.pcara/` or `pcara-out/`.

## Contract changes

- Snapshot/graph schema changes require an ADR or migration note and updated
  golden fixtures (`docs/SNAPSHOT-0.2-MIGRATION.md` is the current note).
- Update golden expectations intentionally with
  `UPDATE_GOLDEN=1 cargo test -p pcara-cli --test golden` only after reviewing
  the diff.
- Every graph edge and bridge must retain evidence and resolution/state.
- Update `CHANGELOG.md`, `THIRD_PARTY.md`/`sbom.cdx.json` when dependencies
  change, and the relevant status/test-matrix docs.

## Legacy v1 changes

Only make migration-safety fixes (documented in `docs/REMAINING-WORK-AUDIT.md`
§7). Keep v1 Compose behind the `legacy` profile and preserve its baseline
behavior unless a test covers the fix.

## Reporting

Use `SECURITY.md` for vulnerabilities. Be explicit about skipped checks,
known limitations and any test not run.
