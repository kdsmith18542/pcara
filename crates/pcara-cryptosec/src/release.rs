//! Hybrid Ed25519 + ML-DSA-65 signatures for PCARA's own release files
//! (ADR-0030).
//!
//! One signature covers `SHA256SUMS`, and through its checksum lines every
//! release archive. The payload binds the release tag, the file name and
//! digest and both public keys under a domain separator distinct from report
//! bundles, so neither kind of signature can stand in for the other. A
//! signature is accepted only from a key the verifier already trusts, and
//! never from a revoked one.

use pcara_export::{schema_errors, PCARA_RELEASE_SIGNATURE_SCHEMA};
use pcara_semantic::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::bundle::verify_hybrid;
use crate::{
    parse_hybrid_public_key_text, BundlePublicKey, CryptoSecError, HybridPublicKey,
    HybridSigningKey, BUNDLE_HYBRID_SIGNATURE_ALGORITHM,
};

/// Schema version of `pcara-release-signature` written and accepted.
pub const RELEASE_SIGNATURE_SCHEMA_VERSION: &str = "1.0.0";
/// Domain separator of the signed payload.
pub const RELEASE_SIGNATURE_DOMAIN: &str = "pcara-release-v1-hybrid\n";
/// FIPS 204 context string for the ML-DSA-65 half.
pub const RELEASE_ML_DSA_CONTEXT: &[u8] = b"pcara-release-v1";
/// Largest signature file accepted.
const MAX_SIGNATURE_BYTES: usize = 64 * 1024;
/// Largest checksum file accepted.
const MAX_SUMS_BYTES: usize = 1024 * 1024;

/// A release signature (`pcara-release-signature` 1.0.0).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseSignature {
    pub schema_version: String,
    pub algorithm: String,
    pub tag: String,
    pub file: String,
    pub file_sha256: String,
    pub public_key: String,
    pub key_id: String,
    pub ed25519_signature: String,
    pub ml_dsa_65_signature: String,
}

/// What a verifier trusts.
#[derive(Clone, Debug, Default)]
pub struct ReleaseVerifyOptions {
    /// Keys allowed to sign releases. Required: there is no default trust.
    pub trusted_keys: Vec<BundlePublicKey>,
    /// Revoked key IDs; revocation wins over trust.
    pub revoked_key_ids: Vec<String>,
    /// When set, the signed tag must equal it.
    pub expected_tag: Option<String>,
}

/// The result of a successful verification.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ReleaseVerification {
    pub tag: String,
    pub file: String,
    pub file_sha256: String,
    pub key_id: String,
    pub ed25519_key_id: String,
}

fn invalid(message: impl Into<String>) -> CryptoSecError {
    CryptoSecError::InvalidReleaseSignature(message.into())
}

fn valid_name(value: &str, max: usize) -> bool {
    let mut chars = value.chars();
    value.len() <= max
        && chars
            .next()
            .is_some_and(|first| first.is_ascii_alphanumeric())
        && chars.all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-')
        })
}

fn payload(tag: &str, file: &str, file_sha256: &str, public: &HybridPublicKey) -> String {
    format!(
        "{RELEASE_SIGNATURE_DOMAIN}{tag}\n{file}\n{file_sha256}\n{}\n{}",
        crate::public_key_hex(public.ed25519()),
        public.ml_dsa_65_hex()
    )
}

/// Sign the bytes of a release file (normally `SHA256SUMS`) for `tag`.
pub fn sign_release_file(
    bytes: &[u8],
    file_name: &str,
    tag: &str,
    key: &HybridSigningKey,
) -> Result<ReleaseSignature, CryptoSecError> {
    if !valid_name(tag, 128) {
        return Err(invalid(format!("invalid release tag {tag:?}")));
    }
    if !valid_name(file_name, 255) {
        return Err(invalid(format!(
            "invalid file name {file_name:?}: give the file's own name, without a directory"
        )));
    }
    if bytes.len() > MAX_SUMS_BYTES {
        return Err(invalid(format!(
            "{file_name} is larger than {MAX_SUMS_BYTES} bytes; sign the checksum file, not an archive"
        )));
    }
    let file_sha256 = sha256_hex(bytes);
    let public = key.public_key();
    let message = payload(tag, file_name, &file_sha256, public);
    let (ed25519_signature, ml_dsa_65_signature) = key
        .sign_hybrid(message.as_bytes(), RELEASE_ML_DSA_CONTEXT)
        .map_err(invalid)?;
    let signature = ReleaseSignature {
        schema_version: RELEASE_SIGNATURE_SCHEMA_VERSION.to_string(),
        algorithm: BUNDLE_HYBRID_SIGNATURE_ALGORITHM.to_string(),
        tag: tag.to_string(),
        file: file_name.to_string(),
        file_sha256,
        public_key: public.to_text(),
        key_id: public.key_id(),
        ed25519_signature: hex::encode(ed25519_signature),
        ml_dsa_65_signature: hex::encode(ml_dsa_65_signature),
    };
    check_schema(&signature)?;
    Ok(signature)
}

fn check_schema(signature: &ReleaseSignature) -> Result<(), CryptoSecError> {
    let value = serde_json::to_value(signature).map_err(|error| invalid(format!("{error}")))?;
    let errors = schema_errors(PCARA_RELEASE_SIGNATURE_SCHEMA, &value)
        .map_err(|error| invalid(format!("schema: {error}")))?;
    if errors.is_empty() {
        Ok(())
    } else {
        Err(invalid(format!(
            "signature file failed schema validation: {}",
            errors.join("; ")
        )))
    }
}

/// Parse and schema-check a signature file.
pub fn parse_release_signature(bytes: &[u8]) -> Result<ReleaseSignature, CryptoSecError> {
    if bytes.len() > MAX_SIGNATURE_BYTES {
        return Err(invalid(format!(
            "signature file is larger than {MAX_SIGNATURE_BYTES} bytes"
        )));
    }
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|error| invalid(format!("signature file is not JSON: {error}")))?;
    let errors = schema_errors(PCARA_RELEASE_SIGNATURE_SCHEMA, &value)
        .map_err(|error| invalid(format!("schema: {error}")))?;
    if !errors.is_empty() {
        return Err(invalid(format!(
            "signature file failed schema validation: {}",
            errors.join("; ")
        )));
    }
    serde_json::from_value(value).map_err(|error| invalid(format!("{error}")))
}

/// Verify a signature over `file_bytes` named `file_name`. Succeeds only when
/// the file matches the signed digest, both halves verify, the signer is
/// trusted, it is not revoked and, if asked, the tag matches.
pub fn verify_release_signature(
    file_bytes: &[u8],
    file_name: &str,
    signature: &ReleaseSignature,
    options: &ReleaseVerifyOptions,
) -> Result<ReleaseVerification, CryptoSecError> {
    check_schema(signature)?;
    if options.trusted_keys.is_empty() {
        return Err(invalid(
            "no trusted release key given; pass the published release public key",
        ));
    }
    if signature.file != file_name {
        return Err(invalid(format!(
            "the signature is for '{}', not '{file_name}'",
            signature.file
        )));
    }
    let digest = sha256_hex(file_bytes);
    if digest != signature.file_sha256 {
        return Err(invalid(format!(
            "{file_name} does not match the signed digest; it was changed after signing"
        )));
    }
    if let Some(expected) = &options.expected_tag {
        if expected != &signature.tag {
            return Err(invalid(format!(
                "the signature is for release '{}', not '{expected}'",
                signature.tag
            )));
        }
    }
    let public = parse_hybrid_public_key_text(&signature.public_key)
        .map_err(|error| invalid(format!("signer public key: {error}")))?;
    if public.key_id() != signature.key_id {
        return Err(invalid("key_id does not match the signer's public key"));
    }
    let signer = BundlePublicKey::Hybrid(public.clone());
    if signer.is_revoked(&options.revoked_key_ids) {
        return Err(invalid(format!(
            "release signer {} is revoked",
            signature.key_id
        )));
    }
    if !options.trusted_keys.contains(&signer) {
        return Err(invalid(format!(
            "release signer {} is not a trusted release key",
            signature.key_id
        )));
    }
    let message = payload(&signature.tag, &signature.file, &digest, &public);
    let ed25519_signature = hex::decode(&signature.ed25519_signature)
        .map_err(|_| invalid("Ed25519 signature is not hex"))?;
    let ml_dsa_65_signature = hex::decode(&signature.ml_dsa_65_signature)
        .map_err(|_| invalid("ML-DSA-65 signature is not hex"))?;
    if !verify_hybrid(
        &public,
        message.as_bytes(),
        RELEASE_ML_DSA_CONTEXT,
        &ed25519_signature,
        &ml_dsa_65_signature,
    ) {
        return Err(invalid(
            "the hybrid signature does not verify; both Ed25519 and ML-DSA-65 must",
        ));
    }
    Ok(ReleaseVerification {
        tag: signature.tag.clone(),
        file: signature.file.clone(),
        file_sha256: digest,
        key_id: signature.key_id.clone(),
        ed25519_key_id: public.ed25519_key_id(),
    })
}

/// Check that an archive's SHA-256 is the one `SHA256SUMS` lists for its
/// file name. Lines are `<sha256>  <name>` or `<sha256> *<name>`; a name
/// listed twice is refused.
pub fn check_archive_against_sums(
    sums: &[u8],
    archive_name: &str,
    archive_sha256: &str,
) -> Result<(), CryptoSecError> {
    let text = std::str::from_utf8(sums).map_err(|_| invalid("checksum file is not UTF-8"))?;
    let mut listed = None;
    for (index, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let (digest, rest) = line
            .split_once(' ')
            .ok_or_else(|| invalid(format!("checksum line {} is malformed", index + 1)))?;
        let name = rest.strip_prefix(' ').or_else(|| rest.strip_prefix('*'));
        let name =
            name.ok_or_else(|| invalid(format!("checksum line {} is malformed", index + 1)))?;
        if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(invalid(format!(
                "checksum line {} has no SHA-256 digest",
                index + 1
            )));
        }
        if name == archive_name {
            if listed.is_some() {
                return Err(invalid(format!("{archive_name} is listed more than once")));
            }
            listed = Some(digest.to_ascii_lowercase());
        }
    }
    match listed {
        None => Err(invalid(format!(
            "{archive_name} is not listed in the checksum file"
        ))),
        Some(digest) if digest == archive_sha256 => Ok(()),
        Some(_) => Err(invalid(format!(
            "{archive_name} does not match its checksum; do not install it"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> HybridSigningKey {
        HybridSigningKey::from_seeds(&[byte; 32], &[byte.wrapping_add(1); 32])
    }

    fn trusting(key: &HybridSigningKey) -> ReleaseVerifyOptions {
        ReleaseVerifyOptions {
            trusted_keys: vec![BundlePublicKey::Hybrid(key.public_key().clone())],
            ..ReleaseVerifyOptions::default()
        }
    }

    const SUMS: &[u8] = b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  pcara-v1.0.0-x86_64-unknown-linux-gnu.tar.gz\n";

    #[test]
    fn signs_deterministically_and_verifies() {
        let signer = key(7);
        let first = sign_release_file(SUMS, "SHA256SUMS", "v1.0.0", &signer).expect("sign");
        let second = sign_release_file(SUMS, "SHA256SUMS", "v1.0.0", &signer).expect("sign");
        assert_eq!(first, second);
        let verified = verify_release_signature(SUMS, "SHA256SUMS", &first, &trusting(&signer))
            .expect("verifies");
        assert_eq!(verified.tag, "v1.0.0");
        assert_eq!(verified.key_id, signer.key_id());
        let round_trip =
            parse_release_signature(serde_json::to_string(&first).expect("json").as_bytes())
                .expect("parses");
        assert_eq!(round_trip, first);
    }

    #[test]
    fn refuses_changes_untrusted_revoked_and_other_tags() {
        let signer = key(7);
        let signature = sign_release_file(SUMS, "SHA256SUMS", "v1.0.0", &signer).expect("sign");
        let options = trusting(&signer);
        let mut changed = SUMS.to_vec();
        changed.push(b'\n');
        assert!(verify_release_signature(&changed, "SHA256SUMS", &signature, &options).is_err());
        assert!(verify_release_signature(SUMS, "OTHER", &signature, &options).is_err());
        assert!(verify_release_signature(
            SUMS,
            "SHA256SUMS",
            &signature,
            &ReleaseVerifyOptions::default()
        )
        .is_err());
        assert!(
            verify_release_signature(SUMS, "SHA256SUMS", &signature, &trusting(&key(9))).is_err()
        );
        let revoked = ReleaseVerifyOptions {
            revoked_key_ids: vec![signer.public_key().ed25519_key_id()],
            ..options.clone()
        };
        assert!(verify_release_signature(SUMS, "SHA256SUMS", &signature, &revoked).is_err());
        let other_tag = ReleaseVerifyOptions {
            expected_tag: Some("v1.0.1".to_string()),
            ..options.clone()
        };
        assert!(verify_release_signature(SUMS, "SHA256SUMS", &signature, &other_tag).is_err());
        // A tag edited in the file breaks the signature.
        let mut retagged = signature.clone();
        retagged.tag = "v9.9.9".to_string();
        assert!(verify_release_signature(SUMS, "SHA256SUMS", &retagged, &options).is_err());
        // Each half is needed.
        let mut broken = signature.clone();
        broken.ml_dsa_65_signature.replace_range(0..2, "00");
        if broken.ml_dsa_65_signature != signature.ml_dsa_65_signature {
            assert!(verify_release_signature(SUMS, "SHA256SUMS", &broken, &options).is_err());
        }
        let mut broken = signature;
        broken.ed25519_signature.replace_range(0..2, "ff");
        assert!(verify_release_signature(SUMS, "SHA256SUMS", &broken, &options).is_err());
    }

    #[test]
    fn bundle_signatures_cannot_stand_in() {
        // The same key signing the same digest for a bundle uses another
        // domain and context, so its halves do not verify here.
        let signer = key(3);
        let message = format!("cryptosec-bundle-v2-hybrid\n{}", sha256_hex(SUMS));
        let (ed, ml) = signer
            .sign_hybrid(message.as_bytes(), crate::BUNDLE_ML_DSA_CONTEXT)
            .expect("sign");
        let mut signature = sign_release_file(SUMS, "SHA256SUMS", "v1.0.0", &signer).expect("sign");
        signature.ed25519_signature = hex::encode(ed);
        signature.ml_dsa_65_signature = hex::encode(ml);
        assert!(
            verify_release_signature(SUMS, "SHA256SUMS", &signature, &trusting(&signer)).is_err()
        );
    }

    #[test]
    fn archives_are_checked_against_their_line() {
        let name = "pcara-v1.0.0-x86_64-unknown-linux-gnu.tar.gz";
        let good = "a".repeat(64);
        check_archive_against_sums(SUMS, name, &good).expect("listed");
        assert!(check_archive_against_sums(SUMS, name, &"b".repeat(64)).is_err());
        assert!(check_archive_against_sums(SUMS, "other.zip", &good).is_err());
        let twice = [SUMS, SUMS].concat();
        assert!(check_archive_against_sums(&twice, name, &good).is_err());
        let binary_mode = format!("{good} *{name}\n");
        check_archive_against_sums(binary_mode.as_bytes(), name, &good).expect("binary mode");
        assert!(check_archive_against_sums(b"nonsense\n", name, &good).is_err());
    }

    #[test]
    fn rejects_bad_tags_names_and_oversized_files() {
        let signer = key(1);
        assert!(sign_release_file(SUMS, "SHA256SUMS", "../v1", &signer).is_err());
        assert!(sign_release_file(SUMS, "dist/SHA256SUMS", "v1", &signer).is_err());
        let big = vec![b'a'; MAX_SUMS_BYTES + 1];
        assert!(sign_release_file(&big, "SHA256SUMS", "v1", &signer).is_err());
        assert!(parse_release_signature(b"{}").is_err());
        assert!(parse_release_signature(&vec![b' '; MAX_SIGNATURE_BYTES + 1]).is_err());
    }
}
