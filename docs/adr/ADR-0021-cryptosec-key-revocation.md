# ADR-0021 — Offline CryptoSec signer key revocation lists

**Status:** Accepted (implementation decision, 2026-12-18)  
**Related:** [ADR-0014](ADR-0014-cryptosec-signed-bundles.md), [ADR-0016](ADR-0016-cryptosec-key-management.md), `docs/CRYPTOSEC-EVM.md`, `docs/CRYPTOSEC-EVM-WORKFLOW.md`

## Context

`verify-bundle` can authenticate a signer against one `--public-key` file or a
multi-key `--trusted-keys` file, and `inspect-key` prints deterministic
`key:sha256:...` key IDs. Teams rotating keys need to reject a compromised or
retired signer even while that key is still present in a shared trusted-keys
file or during a rotation overlap window. A hosted PKI, certificate authority
or network revocation service is out of scope for the optional local module,
but an offline revocation list is needed for a complete local key-rotation
workflow.

## Decision

1. **Revoked-keys file format.** `verify-bundle --revoked-keys FILE` reads a
   bounded UTF-8 text file (64 KiB maximum) with blank lines and `#` comments
   ignored. Each remaining line is either a 64-hex Ed25519 public key or a
   derived key ID (`key:sha256:` plus 64 hex characters, case-insensitive hex
   normalized to lowercase). Entries are normalized to derived key IDs; at
   least one entry is required and duplicate entries (including a public key
   listed together with its own key ID) are rejected with the line number.
2. **Revocation wins over trust.** During signed-bundle verification the
   embedded signer public key is decoded and its derived key ID is compared
   with the revocation set before trust matching or signature acceptance. A
   matching signer fails with `InvalidSignature` (`... is revoked; refusing to
   verify`) even when the same key is also supplied via `--public-key` or
   `--trusted-keys`. Revoking a different key does not block the signer, and an
   unsigned bundle has no signer to revoke (it keeps its existing unsigned
   warning/trusted-key rejection behavior).
3. **Rotation workflow.** Operators can publish a trusted-keys file containing
   both the outgoing and incoming keys, add the outgoing key's public key or
   key ID to the revoked-keys file, and immediately reject bundles signed by
   the retired key while continuing to accept the replacement key. Key IDs
   printed by `keygen --json`/`inspect-key` can be pasted directly into the
   revoked-keys file. `inspect-key --public-key FILE --revoked-keys FILE` also
   reports whether the inspected key is currently revoked (JSON `revoked`
   boolean; text status line), without treating that offline file as a
   certificate or revocation-date authority.
4. **Library surface.** `parse_revoked_keys_bytes`, `load_revoked_keys_file`,
   `verify_bundle_bytes_with_revocations` and
   `verify_bundle_file_with_revocations` expose the same checks to library
   consumers. Existing verification entry points keep their behavior and
   delegate with an empty revocation list.
5. **Honest scope.** Revocation lists are local, offline operator-managed
   files. There is no certificate authority, network key distribution,
   revocation-date/timestamp policy, key compromise attestation or hosted key
   management, and no published schema changes are needed. A valid
   non-revoked signature still does not make static candidates a completed
   professional audit.

## Consequences

- Compromised or retired signer keys can be rejected without dropping them
  from every trusted-keys file or introducing a hosted service.
- Rotation and revocation are deterministic, offline and testable on all
  platforms, with explicit errors for malformed, duplicate, empty or oversized
  revocation files.
- No new dependencies, schema versions or core-crate modifications are
  required; everything stays inside the optional `pcara-cryptosec` module, its
  CLI subcommand and docs.
- External key distribution, hosted PKI, revocation timestamps and
  organization-wide key-management UX remain future product work.
