# ADR-0030 — Post-quantum signatures for PCARA's own release files

**Status:** Proposed — 2026-12-24 (work started on the owner's request "start release signing", 2026-12-24)  
**Related:** [ADR-0023](ADR-0023-cryptosec-hybrid-post-quantum-signing.md) (hybrid Ed25519 + ML-DSA-65 keys and signatures), [ADR-0016](ADR-0016-cryptosec-key-management.md) (key files, key IDs, trusted keys), [ADR-0021](ADR-0021-cryptosec-key-revocation.md) (revocation), `.github/workflows/release.yml`, `scripts/package_release.py`, roadmap Doc "CryptoSec on PCARA: roadmap" ("Post-quantum readiness": hybrid signing for PCARA releases and reports)

## Context

Tagged releases (`v*`) build an archive per platform, a `.sha256` file per
archive and a combined `SHA256SUMS`, and publish them as a draft GitHub
release. A downloader can check that an archive matches `SHA256SUMS`, but
nothing says who produced `SHA256SUMS`: anyone who can replace the release
files can replace the checksums with them. CryptoSec report bundles already
carry hybrid Ed25519 + ML-DSA-65 signatures (ADR-0023); PCARA's own releases
carry none. A security tool that tells its users to plan for quantum attacks
should ship binaries whose provenance survives one.

The private key that signs releases is the most valuable secret the project
will hold: whoever has it can ship a binary every verifier accepts. Its
creation, storage and rotation are the owner's to decide and do; this ADR
describes the mechanism and the options, and nothing in the repository, CI
logs or chat ever contains a release private key.

## Decision

1. **What is signed.** One signature per release, over `SHA256SUMS`. Every
   archive is covered through its checksum line, so one signature protects
   all platforms and a downloader checks two things: the signature on
   `SHA256SUMS`, then the archive's line in it.
2. **Algorithm.** The ADR-0023 hybrid `ed25519+ml-dsa-65`: both halves sign
   and both must verify. Ed25519-only release signatures are not accepted,
   so a quantum attacker who can forge Ed25519 still cannot sign a release.
3. **Payload and domain separation.** The signed payload is
   `pcara-release-v1-hybrid\n{tag}\n{file name}\n{sha256 of file}\n{ed25519 public hex}\n{ml-dsa-65 public hex}`,
   and ML-DSA-65 signs with the FIPS 204 context string `pcara-release-v1`.
   The domain differs from report bundles (`cryptosec-bundle-v2-hybrid`), so
   a bundle signature can never be presented as a release signature or the
   other way round. The tag is bound in, so a signature for one release
   cannot be moved to another. ML-DSA-65 uses the deterministic variant, as
   for bundles, so signing the same file twice gives the same bytes.
4. **Signature file.** `SHA256SUMS.sig.json`, a published schema
   `pcara-release-signature` `1.0.0`: `schema_version`, `algorithm`, `tag`,
   `file`, `file_sha256`, `public_key` (the ADR-0023 hybrid public key text),
   `key_id`, `ed25519_signature` and `ml_dsa_65_signature`. Fields that are
   bound into the payload are checked against it; nothing in the file is
   trusted on its own.
5. **Commands.** `pcara release sign SHA256SUMS --tag TAG --signing-key FILE
   --output SHA256SUMS.sig.json` and `pcara release verify SHA256SUMS
   --signature SHA256SUMS.sig.json --trusted-keys FILE [--revoked-keys FILE]
   [--tag TAG] [ARCHIVE ...]`. Verification needs an explicit trust anchor
   (a trusted-keys file, or `--public-key`); a signature from any other key
   fails, and a revoked key fails even when trusted, as in ADR-0021. Each
   archive named is hashed and must match its line in `SHA256SUMS`, by file
   name. `--tag`, when given, must equal the signed tag. Signing checks both
   halves before writing. Key files are the ADR-0023 hybrid key files that
   `pcara cryptosec keygen` writes, so there is no new key format.
6. **Published keys.** The repository gains `release-keys/trusted.txt` and
   `release-keys/revoked.txt` in the existing trusted-keys and revoked-keys
   formats. They start empty. The owner publishes the public key there by a
   reviewed pull request, and also on polyglot.guru and in the release notes
   (key ID), so a downloader can compare it across channels. The README
   tells downloaders where to find it and how to verify.
7. **Where signing happens.** Two options, both supported by the commands;
   the owner picks one:
   - **A. Offline, by the owner (recommended).** The release workflow builds
     the draft release as today. The owner downloads `SHA256SUMS`, runs
     `pcara release sign` on their own machine, uploads `SHA256SUMS.sig.json`
     to the draft, checks it with `pcara release verify`, then publishes.
     The private key never reaches CI or GitHub.
   - **B. In CI, from a protected secret.** The key file's contents are stored
     as the secret `PCARA_RELEASE_SIGNING_KEY` in a GitHub environment named
     `release` that requires the owner's approval for each run. The release
     job signs `SHA256SUMS` only when the secret is present and verifies the
     result against `release-keys/trusted.txt` before attaching it. This is
     faster but means anyone who can approve a release run, or who
     compromises a workflow that has the secret, can sign.
   In both options the release workflow verifies any attached signature
   against `release-keys/trusted.txt`, and once that file lists a key, a
   release without a valid signature fails the workflow rather than being
   published unsigned.
8. **Creating the key (the owner's step).** On a machine they trust,
   preferably offline: `pcara cryptosec keygen --private-key
   pcara-release.key --public-key pcara-release.pub` (hybrid by default).
   Store the private key file in a password manager or encrypted vault with
   an offline backup (for example an encrypted USB key kept apart from the
   computer); never commit it, paste it into chat or put it in an issue.
   `pcara cryptosec inspect-key` prints the key ID to publish.
9. **Rotation.** Make a new key the same way and publish its public key in
   `release-keys/trusted.txt` beside the old one. Sign the next release with
   the new key. Once that release is out, move the old public key to
   `release-keys/revoked.txt` if it may have been exposed, or remove it from
   `trusted.txt` if it was simply retired (old releases then verify only
   with a trusted-keys file that still lists it). A suspected compromise is
   handled at once: revoke the key, publish the revocation on every channel
   the key was published on, and re-sign current releases with a new key.
10. **Bootstrapping.** A first-time downloader cannot use an unverified
    `pcara` to verify itself. They verify with a `pcara` they already trust:
    one built from source with `cargo install --path crates/pcara-cli
    --locked`, or an earlier release they verified. A standalone check with
    OpenSSL 3.5 or newer, which knows both algorithms, may be documented
    later once tested; it is not claimed here.

## Consequences

- Releases can be checked against a published key, and the check stays
  sound if either Ed25519 or ML-DSA-65 is broken.
- Nothing changes for releases until the owner creates a key and publishes
  it; until then releases ship with checksums only, as today.
- Option A keeps the key off GitHub but adds a manual step to every release.
  Option B automates signing at the cost of trusting GitHub's secret storage
  and the approval gate.
- The signature file adds about 10.5 KB per release (both public key and
  signature halves, hex-encoded).
- `fips204` has not had a third-party audit (ADR-0023); that limitation
  carries over.
- Not in scope: signing each archive separately, Sigstore or GitHub artifact
  attestations (complementary, but their signatures are classical today),
  signed container images, and a hosted key service.

## Open questions for the owner

- Option A (offline signing) or option B (CI secret in a protected
  environment)?
- Which channels publish the public key besides the repository: the
  polyglot.guru site, release notes, both?
