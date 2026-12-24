# CryptoSec EVM end-to-end workflow guide

**Date:** 2026-12-24  
**Module:** `pcara-cryptosec` (optional first-party module around PCARA core)  
**Companions:** [`CRYPTOSEC-EVM.md`](CRYPTOSEC-EVM.md), [`RELEASE-SIGNING.md`](RELEASE-SIGNING.md), [ADR-0014](adr/ADR-0014-cryptosec-signed-bundles.md), [ADR-0015](adr/ADR-0015-cryptosec-local-review-server.md), [ADR-0016](adr/ADR-0016-cryptosec-key-management.md), [ADR-0017](adr/ADR-0017-cryptosec-gate-and-retest.md), [ADR-0020](adr/ADR-0020-cryptosec-audit-sidecars.md), [ADR-0021](adr/ADR-0021-cryptosec-key-revocation.md), [ADR-0023](adr/ADR-0023-cryptosec-hybrid-post-quantum-signing.md), [ADR-0025](adr/ADR-0025-cryptosec-rust-projects.md), [ADR-0026](adr/ADR-0026-cryptosec-mixed-projects.md), [ADR-0027](adr/ADR-0027-cryptosec-sandboxed-worker-policy.md), [ADR-0028](adr/ADR-0028-cryptosec-ai-review-layer.md), [ADR-0029](adr/ADR-0029-post-quantum-inventory.md), [ADR-0030](adr/ADR-0030-post-quantum-release-signing.md)

This guide shows a local, passive workflow from recorded analyzer output to a
reviewed, gated, signed report bundle and a retest comparison. It never
executes repository build scripts, tests, configs or analyzers, except through
the explicit opt-in Linux-only gVisor worker in §1c (ADR-0027); the AI review
in §1d is opt-in and never called by scan, check or audit.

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
`findings.sarif`, `report.md` and `cbom.json` written deterministically.
`cbom.json` is a CycloneDX 1.7 crypto inventory built from the audit's
`PQC-INV-001` findings, whose exposure tiers are heuristic (ADR-0029); the
manifest lists it, reports add a "Quantum readiness" table when inventory
findings exist, and bundles and signatures cover it.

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
`1.1.0` (Forge results recorded outside the worker still write `1.0.0`): it
normalizes an externally produced `forge test --json` document, or with
`--format cargo-test` Rust `cargo test` stdout (bounded to 16 MiB), with input
digest, tool version, suite/test statuses and summary counts. Without
`--from-worker`, CryptoSec does not execute tests or verify that the recorded
output matches the current source tree.

Attach validated sidecars to the audit with `--dependencies`,
`--economic-inputs` (operator-supplied assumptions validated against
`cryptosec-economic-inputs` 1.0.0) and `--test-results`:

```sh
cargo run --locked -p pcara-cli -- cryptosec audit . \
  --slither-json slither.json --slither-version 0.11.5 \
  --dependencies dependencies.json --test-results test-results.json \
  --economic-inputs economic-inputs.json \
  --output cryptosec-out --force
```

Each sidecar is validated against its published schema and copied as
`dependencies.json` / `test-results.json` / `economic-inputs.json` beside the
report artifacts, with a summary and SHA-256 recorded in `audit.json`
(`sidecars` plus `dependencies-json` / `test-results-json` /
`economic-inputs-json` artifact entries). Sidecars are
recorded context: they do not change `audit_id`, the static-analysis status,
findings or gate results, and report sections repeat the static/recorded
non-claims. In-place triage preserves them; triage with a separate `--output`
copies the verified sidecar files to the new audit directory.

## 1c. Optional: run a command in the sandboxed worker (Linux only, ADR-0027)

`pcara cryptosec worker run` is the only command that executes repository code.
It is explicit, Linux x86_64 only and never falls back to the host. It checks
the profile, the pinned `runsc` version (and SHA-256 when the profile gives
one), the image and dependency digests, then runs one allow-listed command
inside gVisor with no network, a read-only repository, a private scratch tmpfs
and the profile's CPU, memory, process and time limits. It works as root, or
without root on cgroup v2 with delegation (`uidmap` tools and a delegated
subtree such as `systemd-run --user --scope -p Delegate=yes`); otherwise it
refuses to run.

```sh
# Rewrite an exported toolchain image to a reproducible rootfs tar and digest
cargo run --locked -p pcara-cli -- cryptosec worker prepare-image \
  rust-rootfs-export.tar --output rootfs.tar

cargo run --locked -p pcara-cli -- cryptosec worker validate-profile \
  worker-profile.json --json

# Inspect the OCI spec and runsc arguments without running anything
cargo run --locked -p pcara-cli -- cryptosec worker plan worker-profile.json \
  --command ID --rootfs rootfs.tar --repo .

# Run one command ID listed by the profile; replace ID with your command id
cargo run --locked -p pcara-cli -- cryptosec worker run worker-profile.json \
  --command ID --image rootfs.tar --repo . --out worker-out --json
```

The output directory holds `worker-result.json` (`executed-worker` evidence),
`stdout.log`, `stderr.log` and any declared `outputs/`. Attach the result to an
audit with `--worker-result worker-out/worker-result.json`, and normalize test
output from the run with:

```sh
cargo run --locked -p pcara-cli -- cryptosec test-results \
  worker-out --from-worker --output test-results.json
```

A worker result and its tests are evidence, not findings: `audit_id`, static
status and findings are unchanged; a failed or timed-out run, truncated output
or a repository tree that does not match the audited tree is listed under
unknowns. `scan`, `check`, `audit`, `ai-review` and the passive commands never
call the worker.

## 1d. Optional: AI review over the audit (ADR-0028, Accepted)

`pcara cryptosec ai-review` is opt-in; `scan`, `check` and `audit` never call a
model. It rescans `--repo` and refuses a repository whose snapshot differs from
the audit's. The default provider is `opencodego` (`OPENCODE_API_KEY`, or a key
saved locally through `pcara ui` Settings; environment variables take
precedence) and, for it only, the default model is `deepseek-v4.1-flash`; every other provider
(`openrouter`, `openai`, `anthropic`, `muse`, `mimo`, `gemini`, `local`,
`replay:FILE`) needs `--model`. `replay:FILE` and `local` stay offline; hosted
providers are refused, with nothing sent, unless `--allow-source-egress` names
that provider and `--max-tokens` or `--max-cost` is set. Requests go through
the `pcara-ai` gateway as `full-source`, with data collection denied and `zdr`
recorded. Only OpenRouter has per-request zero-retention routing; for the other
hosted providers choose a zero-retention model and account. The default
`deepseek-v4.1-flash` was listed with 0-day retention on OpenCode Go on
2026-12-24 under DeepSeek's ZDR agreement, which is renewed monthly and was
valid through 2026-12-31 at that time; other Go models can retain data for 30
days or more. Recheck the current ZDR terms before a live run. Secrets are
redacted and request records hold no content. ADR-0028 is accepted; pricing is
deferred until longer testing.

```sh
# Offline replay of recorded answers.
cargo run --locked -p pcara-cli -- cryptosec ai-review cryptosec-out \
  --repo . --output ai-review.json \
  --provider replay:recorded-answers.json --model replay

# Starting hosted reviewer: default provider opencodego and default model
# deepseek-v4.1-flash. Source egress and a budget are still explicit.
cargo run --locked -p pcara-cli -- cryptosec ai-review cryptosec-out \
  --repo . --output ai-review.json \
  --allow-source-egress opencodego --max-tokens 200000

cargo run --locked -p pcara-cli -- cryptosec audit . \
  --slither-json slither.json --slither-version 0.11.5 \
  --ai-review ai-review.json --output cryptosec-out --force
```

Areas are functions holding audit findings, state-changing Solidity entry
points, and Rust functions in RPC, peer, consensus or key-handling code plus
the functions they call within two hops. Every cited line is checked against
the source slice, then a refute pass argues each surviving hypothesis. AI
findings are confirmed, likely or candidate hypotheses, never validated;
`ai-review.json` is attached as a sidecar (same `audit_id` and `findings.json`),
shown in reports and covered by bundles and signatures.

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

When the audit declares attached sidecars or artifacts, `bundle` includes them
in the archive and in `bundle.json.files` in canonical order:
optional `ai-review.json`, `audit.json`, optional `cbom.json`, optional
`dependencies.json`, optional `economic-inputs.json`, `findings.json`,
`findings.sarif`, `report.html`, `report.md`, optional `test-results.json`,
optional `worker-result.json`. The
`bundle_id` and optional signature cover them. `verify-bundle` checks the exact
declared entry set, digests and sidecar schemas and rejects missing, extra or
tampered entries (including an edited `cbom.json`, `ai-review.json` or
`worker-result.json`); its `files` list reports the bundled names. Bundles of
older audits without sidecars or a CBOM are unchanged.

## 4b. Signing PCARA's own releases (ADR-0030)

The same hybrid Ed25519 + ML-DSA-65 keys sign PCARA release checksums offline
on the owner's machine, never in CI. `pcara release sign` binds the tag, file
name, digest and both public keys under its own domain; `pcara release verify`
accepts the signature only from a trusted, unrevoked key with both halves
verifying, then checks each archive against `SHA256SUMS`:

```sh
cargo run --locked -p pcara-cli -- release sign SHA256SUMS \
  --tag v0.3.0 --signing-key pcara-release.key \
  --output SHA256SUMS.sig.json

cargo run --locked -p pcara-cli -- release verify SHA256SUMS \
  --signature SHA256SUMS.sig.json \
  --trusted-keys release-keys/trusted.txt \
  --revoked-keys release-keys/revoked.txt \
  --tag v0.3.0 \
  --archive pcara-v0.3.0-x86_64-unknown-linux-gnu.tar.gz
```

No release key exists yet, so tagged releases carry checksums only, and the
release workflow does not verify or check signatures. Full owner runbook:
[`RELEASE-SIGNING.md`](RELEASE-SIGNING.md).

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

Worker runs happen only when you opt in, on Linux under gVisor with no network;
a `worker-result.json` records what ran and how it was constrained, not that
the code is safe or that the sandbox is certified for hostile code. AI review
findings are checked model hypotheses, never validated findings; hosted
providers require explicit source-egress allowance and a budget. The default
`opencodego`/`deepseek-v4.1-flash` pair is a starting choice (ADR-0028 is
accepted; pricing is deferred until longer testing); other providers need
`--model`, and only OpenRouter has per-request zero-retention routing. The CBOM
and exposure tiers are heuristics over
imported, called or declared algorithms, not an inventory of live keys or
protocols. PCARA releases are not signed until the owner publishes a release
key; `pcara release sign` is run offline and the release workflow does not
verify signatures.
