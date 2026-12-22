# ADR-0023 — Hybrid Ed25519 + ML-DSA-65 signatures for CryptoSec report bundles

**Status:** Accepted — 2026-12-22 (owner acceptance; proposed 2026-12-22)  
**Related:** [ADR-0014](ADR-0014-cryptosec-signed-bundles.md), [ADR-0016](ADR-0016-cryptosec-key-management.md), [ADR-0021](ADR-0021-cryptosec-key-revocation.md), `docs/CRYPTOSEC-EVM.md`, `schemas/cryptosec-bundle.schema.json`

## Context

CryptoSec report bundles are signed with Ed25519 only (ADR-0014). A bundle is
an archival artifact: a client may need to check years from now that a report
was not altered and who signed it. Ed25519 can be forged by a large enough
quantum computer, so signatures made today lose their value once one exists,
however long the bundle is kept. The roadmap asked for post-quantum signing of
PCARA reports, and the owner's other projects (CanvasContracts) already use
hybrid Ed25519 + ML-DSA-65 signatures where both halves must verify.

Two kinds of failure matter. If ML-DSA-65 or its implementation has a flaw,
Ed25519 should still protect the bundle. If Ed25519 falls to a quantum
attacker, ML-DSA-65 should still protect it. A hybrid signature that requires
both halves gives both properties. The risk to manage is downgrade: an attacker
who can forge Ed25519 must not be able to present an Ed25519-only bundle where
a hybrid one is expected.

## Decision

1. **Algorithm.** A new signature algorithm `ed25519+ml-dsa-65`: Ed25519 and
   ML-DSA-65 (FIPS 204, security category 3) both sign one payload, and a
   verifier accepts the signature only when both halves verify. Ed25519-only
   signing (`ed25519`) stays available.
2. **Payload.** The hybrid payload is
   `cryptosec-bundle-v2-hybrid\n{bundle_id}\n{ed25519_public_hex}\n{ml_dsa_65_public_hex}`.
   It uses a new domain separator and binds both public keys, so neither half
   can be paired with another key's half, and an Ed25519 half cannot be
   relabelled as an Ed25519-only signature (that uses the
   `cryptosec-bundle-v1\n{bundle_id}` payload). ML-DSA-65 signs with the
   FIPS 204 context string `cryptosec-bundle-v2`.
3. **Determinism.** ML-DSA-65 uses the FIPS 204 deterministic variant
   (`rnd` all zero), so the same audit and key still give a byte-identical
   archive, as ADR-0014 requires. Signing checks both halves before a bundle
   is written.
4. **Library.** `fips204` 0.5 (MIT OR Apache-2.0, pure Rust, no `unsafe`,
   MSRV 1.85), with default features off and only `ml-dsa-65` enabled. Keys
   come from `getrandom` as before, so `fips204`'s own random-number feature is
   not used. It is the same crate CanvasContracts uses. It has not had a
   third-party audit; that is recorded here as a known limitation.
5. **Keys.** A hybrid private key file holds both 32-byte seeds:
   `ed25519+ml-dsa-65:<ed25519 seed hex>:<ml-dsa-65 seed hex>` (mode `0600` on
   Unix, with the same group/other permission check as Ed25519 keys). The
   ML-DSA-65 key is derived with FIPS 204 `KeyGen_internal` from its seed. A
   hybrid public key is `ed25519+ml-dsa-65:<64 hex>:<3904 hex>`; it can be
   pasted into trusted-keys and revoked-keys files. `pcara cryptosec keygen`
   now writes a hybrid key by default; `--algorithm ed25519` writes an
   Ed25519-only key as before.
6. **Key IDs.** A hybrid key ID is
   `stable_id("key", ["ed25519+ml-dsa-65", ed25519_hex, ml_dsa_65_hex])`, so it
   is distinct from the key ID of its Ed25519 half. Ed25519 key IDs are
   unchanged. `inspect-key` prints the algorithm, the hybrid key ID and the key
   ID of the Ed25519 half.
7. **Trust is per algorithm.** A trusted Ed25519 key authenticates only
   Ed25519-only signatures, and a trusted hybrid key authenticates only hybrid
   signatures from that exact key pair. Trusting a hybrid key therefore never
   lets its Ed25519 half sign alone. `verify-bundle --require-post-quantum`
   rejects unsigned and Ed25519-only bundles even without trusted keys.
8. **Revocation.** Revoked-keys files accept hybrid public key text as well as
   Ed25519 keys and key IDs. A hybrid signer is rejected when its hybrid key ID
   or the key ID of its Ed25519 half is revoked, so revoking a compromised
   Ed25519 key also revokes every hybrid key built on it. Revocation still
   wins over trust (ADR-0021).
9. **Schema.** `cryptosec-bundle.schema.json` moves to `1.1.0`, an additive
   change: the signature may now also be a hybrid object with `pq_public_key`
   and `pq_signature`. The producer writes `1.1.0` for every bundle (unsigned,
   Ed25519 or hybrid). `bundle_id` keeps committing to `schema_version`, so a
   `1.1.0` bundle cannot be passed off as `1.0.0`.
10. **Old bundles.** `verify-bundle` keeps a copy of the `1.0.0` schema and
    verifies bundles written before this change exactly as before. Committed
    fixtures written by the previous release (`fixtures/cryptosec-bundle-legacy/`)
    are verified in tests and CI. Old bundles are Ed25519-only, so
    `--require-post-quantum` rejects them by design.
11. **Library surface.** New: `HybridSigningKey`, `HybridPublicKey`,
    `BundleSigningKey`, `BundlePublicKey`, `BundleVerifyOptions`,
    `generate_hybrid_keypair_files`, `load_bundle_signing_key_file`,
    `load_bundle_public_key_file`, `load_trusted_bundle_keys_file`,
    `build_bundle_with_key` and `verify_bundle_{bytes,file}_with_options`.
    Existing Ed25519 functions keep their signatures and behaviour, apart from
    writing schema `1.1.0`.

## Consequences

- Report bundles can carry signatures that stay sound if either Ed25519 or
  ML-DSA-65 is broken, and operators can require them.
- A hybrid signature adds about 10.5 KB to `bundle.json` (a 1,952-byte
  ML-DSA-65 public key and a 3,309-byte signature, both hex-encoded), less
  after gzip.
- Older `pcara` releases reject every `1.1.0` bundle, including unsigned and
  Ed25519-only ones, because they only know schema `1.0.0`. They fail closed,
  so a hybrid bundle is never accepted with its ML-DSA-65 half unchecked.
- Key files that may hold hybrid keys allow 8 KiB, and trusted-keys files read
  by the new loader allow 256 KiB (about 64 hybrid keys). Revoked-keys files
  stay at 64 KiB; list hybrid keys there by key ID.
- Changing `keygen`'s default to hybrid changes what new users get. Existing
  Ed25519 keys, bundles and trusted-keys files keep working unchanged.
- A third-party audit of `fips204`, a hosted key service and hybrid signing of
  PCARA's own release artifacts remain future work.
