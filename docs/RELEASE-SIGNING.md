# Signing and verifying PCARA releases

PCARA releases can carry one hybrid Ed25519 + ML-DSA-65 signature over
`SHA256SUMS` (ADR-0030). Both halves must verify, so the signature stays sound
if either algorithm is broken, including by a quantum computer. Every archive
is covered through its line in `SHA256SUMS`.

No release key exists yet. Until the owner creates one and publishes it in
[`release-keys/trusted.txt`](../release-keys/trusted.txt), releases carry
checksums only.

## Verifying a download

You need a `pcara` you already trust: one built from source
(`cargo install --path crates/pcara-cli --locked` from a clone you checked),
or an earlier release you verified. An unverified binary cannot vouch for
itself.

1. Download the archive for your platform, `SHA256SUMS` and
   `SHA256SUMS.sig.json` from the release page.
2. Get the release public key from this repository's
   `release-keys/trusted.txt`, and check that its key ID matches the one
   published on polyglot.guru and in the release notes.
3. Run:

   ```sh
   pcara release verify SHA256SUMS \
     --signature SHA256SUMS.sig.json \
     --trusted-keys release-keys/trusted.txt \
     --revoked-keys release-keys/revoked.txt \
     --tag v0.3.0 \
     --archive pcara-v0.3.0-x86_64-unknown-linux-gnu.tar.gz
   ```

   Use the tag and archive name you downloaded. `--revoked-keys` can be left
   out while `revoked.txt` lists no keys.

It succeeds only when the signer is a trusted, unrevoked key, both halves
verify, the signature is for that tag, and the archive matches its checksum.
Do not install anything it refuses.

## For the owner: the release key

These steps are yours: nobody else, and no automation, should create, see or
hold the release private key. Run them with a `pcara` you trust (see above):
on an air-gapped machine, build it there from a checkout you trust with
`cargo install --path crates/pcara-cli --locked`, or copy a verified binary
there. Do not run keygen in CI or on a machine you do not trust.

### Create it

On a computer you trust, preferably offline:

```sh
pcara cryptosec keygen --private-key pcara-release.key --public-key pcara-release.pub
pcara cryptosec inspect-key --public-key pcara-release.pub
```

`keygen` writes a hybrid Ed25519 + ML-DSA-65 key by default, refuses to
overwrite existing files without `--force`, prints the key ID, and sets the
private key to mode `0600` on Unix. On Windows the tool does not tighten file
permissions, so create the key inside an encrypted vault or a folder restricted
to your account, and do not leave it in a synced or shared directory.
`inspect-key` prints the key ID; run it against the public file and record that
ID for the release notes and polyglot.guru.

### Store it

Keep `pcara-release.key` in a password manager or an encrypted vault, with an
offline backup (for example an encrypted USB key kept apart from the
computer). Never commit it, attach it to an issue, paste it into a chat or
store it unencrypted in cloud storage.

### Publish the public half

Add the contents of `pcara-release.pub` as one line in
`release-keys/trusted.txt` by a pull request, and publish the key ID on
polyglot.guru and in each release's notes, so downloaders can compare
channels.

### Sign a release

Releases are signed offline (ADR-0030): the private key never goes to CI or
GitHub. The release workflow does not check the signature, so verify it
yourself before publishing.

1. Push the tag. The release workflow builds the archives and `SHA256SUMS`
   and creates a draft release.
2. Download `SHA256SUMS` from the draft and run, on the computer that holds
   the key:

   ```sh
   pcara release sign SHA256SUMS --tag v0.3.0 \
     --signing-key pcara-release.key --output SHA256SUMS.sig.json
   pcara release verify SHA256SUMS --signature SHA256SUMS.sig.json \
     --trusted-keys release-keys/trusted.txt
   ```

3. Upload `SHA256SUMS.sig.json` to the draft, then publish it.

### Rotate it

Create a new key the same way and add its public key to
`release-keys/trusted.txt` next to the old one. Sign the next release with
the new key. Then retire the old key: move it to `release-keys/revoked.txt`
if it may have been exposed, or remove it from `trusted.txt` if not.

### If it may be compromised

Add its key ID to `release-keys/revoked.txt` at once, publish the revocation
everywhere the key was published, create a new key, and re-sign current
releases with it.
