# CryptoSec EVM end-to-end workflow guide

**Date:** 2026-12-18  
**Module:** `pcara-cryptosec` (optional first-party module around PCARA core)  
**Companions:** [`CRYPTOSEC-EVM.md`](CRYPTOSEC-EVM.md), [ADR-0014](adr/ADR-0014-cryptosec-signed-bundles.md), [ADR-0015](adr/ADR-0015-cryptosec-local-review-server.md), [ADR-0016](adr/ADR-0016-cryptosec-key-management.md), [ADR-0017](adr/ADR-0017-cryptosec-gate-and-retest.md), [ADR-0020](adr/ADR-0020-cryptosec-audit-sidecars.md), [ADR-0021](adr/ADR-0021-cryptosec-key-revocation.md)

This guide shows a local, passive workflow from recorded analyzer output to a
reviewed, gated, signed report bundle and a retest comparison. It never
executes repository build scripts, tests, configs or analyzers.

## 1. Record analyzer output externally and import it

Run your pinned analyzer outside PCARA/CryptoSec, then import one or more
recorded outputs (repeat `--sarif` and/or `--slither-json` as needed):

```sh
slither . --json slither.json
cargo run --locked -p pcara-cli -- cryptosec audit . \
  --slither-json slither.json --slither-version 0.11.5 \
  --threat-model threat-model.json \
  --output cryptosec-out --force
```

`--sarif file.sarif` can be combined with `--slither-json` and repeated; every
input produces its own analyzer provenance entry. The audit records
`static-analysis-not-run`, `static-analysis-imported` or
`static-analysis-partial` honestly, with `audit.json`, `findings.json`,
`findings.sarif` and `report.md` written deterministically.

## 1b. Collect static dependency metadata and recorded test results (no execution)

```sh
cargo run --locked -p pcara-cli -- cryptosec dependencies . \
  --output dependencies.json
cargo run --locked -p pcara-cli -- cryptosec test-results forge-test.json \
  --forge-version 0.2.0 --output test-results.json
```

`dependencies.json` is validated against `cryptosec-dependencies.schema.json`
`1.0.0`: recognized Foundry/Hardhat files are parsed statically with SHA-256
digests, framework detection, declared dependencies/remappings, warnings and
limitations; no package manager, build script, test or repository code runs.
`test-results.json` is validated against `cryptosec-test-results.schema.json`
`1.0.0`: it normalizes an externally produced `forge test --json` document
(bounded to 16 MiB) with input digest, tool version, suite/test statuses and
summary counts. CryptoSec does not execute tests or verify that the recorded
output matches the current source tree.

Attach either or both sidecars to the audit with `--dependencies` and
`--test-results`:

```sh
cargo run --locked -p pcara-cli -- cryptosec audit . \
  --slither-json slither.json --slither-version 0.11.5 \
  --dependencies dependencies.json --test-results test-results.json \
  --output cryptosec-out --force
```

Each sidecar is validated against its published schema and copied as
`dependencies.json` / `test-results.json` beside the report artifacts, with a
summary and SHA-256 recorded in `audit.json` (`sidecars` plus
`dependencies-json` / `test-results-json` artifact entries). Sidecars are
recorded context: they do not change `audit_id`, the static-analysis status,
findings or gate results, and report sections repeat the static/recorded
non-claims. In-place triage preserves them; triage with a separate `--output`
copies the verified sidecar files to the new audit directory.

## 2. Triage through files or the local loopback review server

File-based triage:

```sh
cargo run --locked -p pcara-cli -- cryptosec triage cryptosec-out \
  --decisions decisions.json
```

Local interactive review (loopback only, tokenized URL, no external assets):

```sh
cargo run --locked -p pcara-cli -- cryptosec review cryptosec-out \
  --bind 127.0.0.1 --port 8765
```

Each decision appends `manual-review` evidence with reviewer, rationale,
timestamp and evidence references, preserves prior history and static
`audit_id`, and rebuilds deterministic artifacts. Export the latest decisions
per finding in the strict triage JSON format:

```sh
cargo run --locked -p pcara-cli -- cryptosec decisions cryptosec-out \
  --output reviewed-decisions.json
```

Re-applying `reviewed-decisions.json` to the same audit is idempotent.

## 3. Export reports and policy-gate in CI

```sh
cargo run --locked -p pcara-cli -- cryptosec report cryptosec-out \
  --format html --output cryptosec-report.html

# Passes: no critical-or-higher open finding. Fails policy with exit code 3.
cargo run --locked -p pcara-cli -- cryptosec gate cryptosec-out \
  --fail-on-severity critical --json
```

Gate examples:

```sh
# Fail on any candidate/needs-review status
cargo run --locked -p pcara-cli -- cryptosec gate cryptosec-out \
  --fail-on-status candidate --fail-on-status needs-review

# Require manual-review evidence on every finding
cargo run --locked -p pcara-cli -- cryptosec gate cryptosec-out --require-reviewed
```

At least one criterion is required. Exit codes are `0` pass, `3` policy
failure, `2` usage/policy-definition error, `1` other error. Closed statuses
ignored by severity checks are `resolved`, `false-positive` and
`accepted-risk`. Gate results always warn that passing is not a completed
professional audit.

Reports and the review page show review progress: how many findings have
`manual-review` evidence and how many do not.

## 4. Sign, bundle and verify

`keygen` writes a hybrid Ed25519 + ML-DSA-65 keypair by default (ADR-0023):
both halves sign each bundle and both must verify, so the signature holds if
either algorithm is broken. Use `--algorithm ed25519` only where a verifier
cannot handle hybrid keys.

```sh
cargo run --locked -p pcara-cli -- cryptosec keygen \
  --private-key signing.key --public-key signing.pub --json
cargo run --locked -p pcara-cli -- cryptosec inspect-key \
  --public-key signing.pub --json
cargo run --locked -p pcara-cli -- cryptosec bundle cryptosec-out \
  --signing-key signing.key --output cryptosec-report.tar.gz
cargo run --locked -p pcara-cli -- cryptosec verify-bundle \
  cryptosec-report.tar.gz --public-key signing.pub \
  --require-signed --require-post-quantum --json
```

`--trusted-keys FILE` accepts multiple trusted public keys (one Ed25519 or
hybrid public key per line with `#` comments). A trusted hybrid key only
accepts hybrid signatures, so its Ed25519 half cannot sign alone.
`--require-post-quantum` rejects unsigned and Ed25519-only bundles, including
bundles written before ADR-0023, which still verify without the flag. `--require-signed` rejects unsigned bundles even
without a trusted key; to authenticate signer identity, supply `--public-key`
or `--trusted-keys`. Key IDs are derived `key:sha256:...` fingerprints, not
certificates.

`--revoked-keys FILE` rejects bundles signed by a compromised or retired key
even while that key is still trusted. The file is bounded to 64 KiB; blank
lines and `#` comments are ignored, and each remaining line is a 64-hex
Ed25519 public key, a hybrid public key or a derived `key:sha256:...` key ID
(case-insensitive hex; at least one unique entry is required). Revoking an
Ed25519 key also revokes hybrid keys built on it. Revocation wins over trust. A rotation
overlap is therefore: keep both old and new public keys in `trusted.keys`, add
the old key (public key or key ID from `keygen --json`/`inspect-key`) to
`revoked.keys`, and verify with both flags:

```sh
cargo run --locked -p pcara-cli -- cryptosec verify-bundle \
  cryptosec-report.tar.gz --trusted-keys trusted.keys \
  --revoked-keys revoked.keys --json
```

Bundles signed by the new key continue to verify; bundles signed by the
revoked key fail with `is revoked; refusing to verify`. To check a key before
trusting it, `inspect-key --public-key KEY --revoked-keys revoked.keys [--json]`
adds `revoked: true/false` to JSON output or a revocation status line. Unsigned
bundles have no signer to revoke and keep their existing unsigned-warning
behavior. The revocation list is an offline operator-managed file, not a
hosted PKI/CRL service.

When the audit declares attached sidecars, `bundle` includes the verified
`dependencies.json` and/or `test-results.json` in the archive and in
`bundle.json.files` (canonical order: `audit.json`, optional
`dependencies.json`, `findings.json`, `findings.sarif`, `report.html`,
`report.md`, optional `test-results.json`), so `bundle_id` and the optional
signature cover them. `verify-bundle` checks the exact declared entry set,
digests and sidecar schemas and rejects missing, extra or tampered sidecars;
its `files` list reports the bundled sidecar names. Bundles of audits without
sidecars are unchanged.

## 5. Re-audit and compare

After fixes, produce a second audit directory using the same passive import
process, then compare baseline and current audits:

```sh
cargo run --locked -p pcara-cli -- cryptosec compare \
  baseline-audit current-audit --format json

cargo run --locked -p pcara-cli -- cryptosec compare \
  baseline-audit current-audit --format markdown \
  --output retest-comparison.md
```

The comparison classifies `new`, `resolved`, `persisting` and
`status_changed` findings using conservative match keys (`rule_id`, primary
path, symbol ID when present, title, description and occurrence — not
snapshot-dependent IDs or line numbers). A moved file/line may appear as
resolved + new rather than being silently equated. The output warns that a diff
does not prove fixes or establish absence of vulnerabilities.

## 6. Minimal CI smoke sequence

```sh
set -euo pipefail
cargo run --quiet --locked -p pcara-cli -- cryptosec dependencies . \
  --output dependencies.json
cargo run --quiet --locked -p pcara-cli -- cryptosec test-results forge-test.json \
  --forge-version 0.2.0 --output test-results.json
cargo run --quiet --locked -p pcara-cli -- cryptosec audit . \
  --slither-json slither.json --slither-version 0.11.5 \
  --dependencies dependencies.json --test-results test-results.json \
  --output audit-dir --force
cargo run --quiet --locked -p pcara-cli -- cryptosec gate audit-dir \
  --fail-on-severity critical --json > /dev/null
cargo run --quiet --locked -p pcara-cli -- cryptosec decisions audit-dir > /dev/null
cargo run --quiet --locked -p pcara-cli -- cryptosec compare \
  audit-dir audit-dir --format json > /dev/null
cargo run --quiet --locked -p pcara-cli -- cryptosec keygen \
  --private-key signing.key --public-key signing.pub --force
cargo run --quiet --locked -p pcara-cli -- cryptosec bundle audit-dir \
  --signing-key signing.key --output report.tar.gz --force
cargo run --quiet --locked -p pcara-cli -- cryptosec verify-bundle \
  report.tar.gz --public-key signing.pub --require-signed --require-post-quantum \
  --json > /dev/null
if cargo run --quiet --locked -p pcara-cli -- cryptosec verify-bundle \
  report.tar.gz --public-key signing.pub --revoked-keys signing.pub \
  > /dev/null 2>&1; then
  echo "revoked signer unexpectedly verified"
  exit 1
fi
```

## Non-claims

All findings remain static-analysis candidates or explicit manual-review
annotations unless independently verified. Passing a gate, comparing audits,
signing a bundle or verifying a signature does not make an output a completed
professional audit, proof of exploitability, or proof of absence of
vulnerabilities. Offline revocation lists are operator-managed files and do
not provide certificates, trusted timestamps, network revocation distribution
or hosted key management.
