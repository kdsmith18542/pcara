# ADR-0016 — CryptoSec key identifiers and trusted-key sets

**Status:** Accepted (owner direction, 2026-12-15)  
**Related:** [ADR-0014](ADR-0014-cryptosec-signed-bundles.md), `docs/CRYPTOSEC-EVM.md`

## Context

Report bundles carry an Ed25519 public key and signature, and verification can
take one `--public-key` file. Operators need a stable, human-copyable public
key identifier for logs/reports, a way to inspect public keys, team/rotation
support for more than one trusted signer, and protection against accidentally
using a world-readable private key file. A hosted PKI, certificate authority
or key-distribution service remains out of scope for the optional module.

## Decision

1. **Derived key IDs.** `key_id = stable_id("key", [lowercase_hex_public_key])`
   yields `key:sha256:...`. It is derived from the 32-byte Ed25519 public key,
   is never embedded in bundle manifests, and is printed by `keygen`,
   `inspect-key` and `verify-bundle` (`signer_key_id`) so operators can compare
   signer identity without pasting raw keys.
2. **Key inspection and JSON keygen.** `pcara cryptosec inspect-key
   --public-key FILE [--json]` prints the public key hex and key ID; `keygen
   --json` prints paths/public key/key ID and never returns or logs private key
   material.
3. **Trusted-key sets.** `verify-bundle --trusted-keys FILE` reads a bounded
   UTF-8 text file (64 KiB max) containing blank lines, `#` comments and one
   64-hex Ed25519 public key per line; at least one unique valid key is
   required. It can be combined with `--public-key`; a signed bundle must match
   at least one trusted key. With non-empty trusted keys, unsigned bundles and
   unknown signers fail clearly; with none, embedded-key verification retains
   its explicit unauthenticated-signer warning. Verification JSON reports
   `signer_key_id` and `trusted_public_key`.
4. **Private-key permission hygiene.** On Unix, loading a signing key file with
   any group/other permission bits set (`mode & 0o077 != 0`) is rejected as
   insecure with guidance to restrict it to mode `600`; keygen continues to
   create private keys with mode `600`.
5. **No PKI claim.** Key IDs and trusted-key files are local operator tools,
   not certificates, revocation lists, identity proof, or a license-enforcement
   mechanism. Trusted-key distribution remains the operator's responsibility.

## Consequences

- Teams can pin one or more signer keys and verify bundles deterministically
  offline without adding dependencies or changing the published bundle schema.
- Keys are easier to audit in logs and reports through stable key IDs, while
  private keys are less likely to leak through loose filesystem permissions.
- Rotation/revocation workflow, external PKI and hosted key management remain
  future product work.
