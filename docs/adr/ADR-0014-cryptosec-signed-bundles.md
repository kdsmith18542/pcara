# ADR-0014 — Deterministic signed CryptoSec report bundles

**Status:** Accepted (owner direction, 2026-12-15)
**Related:** [ADR-0013](ADR-0013-cryptosec-module.md), `docs/CRYPTOSEC-EVM.md`, `schemas/cryptosec-bundle.schema.json`

## Context

The CryptoSec EVM module already emits a deterministic audit directory
(`audit.json`, `findings.json`, `findings.sarif`, `report.md`) and an offline
HTML triage report. To hand a portable professional report package to a client,
store it as an archival artifact, or later monetize report distribution, the
module needs a self-contained bundle whose integrity and signer can be verified
offline without executing repository code or trusting a server.

## Decision

1. **Bundle format is deterministic `.tar.gz`.** It contains exactly:
   `audit.json`, `findings.json`, `findings.sarif`, `report.html`, `report.md`
   and `bundle.json`. Members are sorted, regular files only, mode `0644`,
   uid/gid `0`, mtime `0`; gzip has mtime `0` and neutral OS byte, so identical
   audit inputs and signing key produce byte-identical archives. `report.html`
   is rendered deterministically from the validated manifest/findings; the
   stored artifacts are included only after their SHA-256 matches `audit.json`.
2. **`bundle.json` is a published contract** (`cryptosec-bundle.schema.json`
   `1.0.0`). Its `bundle_id` (`bundle:sha256:...`) commits via a stable ID hash
   to `schema_version`, producer identity, `audit_id`, `snapshot_id`, and the
   ordered list of bundled artifact paths, SHA-256 digests and byte sizes.
   `bundle_id` deliberately excludes the optional signature.
3. **Signing is optional but always verified when present.** Ed25519 keys are
   32-byte secrets/public keys exchanged as 64-character hex files; keygen
   writes the private key with mode `0600` on Unix and never logs secret
   material. The signature covers the domain-separated message
   `cryptosec-bundle-v1\n{bundle_id}`. Unsigned bundles remain valid with an
   explicit warning; supplying an expected public key requires a signed bundle
   whose embedded key matches and verifies. Without an expected key, a valid
   signature only proves internal consistency with the embedded key and warns
   that the signer identity is not authenticated.
4. **Verification is bounded and safe by default.** `verify-bundle` reads at
   most 64 MiB compressed / 256 MiB uncompressed / 128 MiB per entry, rejects
   non-regular entries, path traversal/unexpected or duplicate paths, missing
   files, malformed schemas, digest/size mismatches, audit/artifact
   inconsistencies, recomputed `bundle_id` mismatches and invalid signatures.
   It never extracts files to disk and never executes repository or analyzer
   code.
5. **Honesty is preserved.** A bundle signature authenticates bytes and signer
   identity; it does not turn static candidates into validated findings or a
   completed professional audit. Reports and CLI messages retain the
   static-candidate-only warning.

## Consequences

- Reports can be exported, archived, verified offline and eventually licensed
  as a module feature without changing PCARA core crates.
- `pcara-cryptosec` gains `ed25519-dalek` (BSD-3-Clause, added to
  `deny.toml`), `getrandom`, `tar` and `flate2`; no analyzer code or AGPL code
  is bundled.
- Key management, trusted-key distribution and legal/audit certification remain
  operator responsibilities outside this repository.
