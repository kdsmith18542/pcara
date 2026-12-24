//! Deterministic, optionally signed CryptoSec report bundles.
//!
//! A bundle is a bounded, deterministic `.tar.gz` archive containing the
//! validated audit artifacts (`audit.json`, `findings.json`, `findings.sarif`,
//! `report.md`), a freshly rendered offline HTML report (`report.html`) and a
//! `bundle.json` manifest. The manifest's `bundle_id` commits to the audit
//! identity and the SHA-256/size of every report artifact. The optional
//! signature is either Ed25519 alone or hybrid Ed25519 + ML-DSA-65 (FIPS 204),
//! where both halves sign one domain-separated payload and both must verify
//! (ADR-0023). Bundles written by schema 1.0.0 (Ed25519 only) still verify.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, SerDes, Signer as MlDsaSigner, Verifier as MlDsaVerifier};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::{Compression, GzBuilder};
use pcara_export::{schema_errors, write_bytes_file, CRYPTOSEC_BUNDLE_SCHEMA};
use pcara_semantic::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tar::{Archive, Builder, EntryType, Header};

use crate::{
    io_error, render_html, AuditManifest, CryptoSecError, AI_REVIEW_SIDECAR_FILE,
    AI_REVIEW_SIDECAR_KIND, CRYPTOSEC_PRODUCT, DEPENDENCIES_SIDECAR_FILE,
    DEPENDENCIES_SIDECAR_KIND, ECONOMIC_INPUTS_SIDECAR_FILE, ECONOMIC_INPUTS_SIDECAR_KIND,
    TEST_RESULTS_SIDECAR_FILE, TEST_RESULTS_SIDECAR_KIND, WORKER_RESULT_SIDECAR_FILE,
    WORKER_RESULT_SIDECAR_KIND,
};

/// Schema version written by this producer.
pub const BUNDLE_SCHEMA_VERSION: &str = "1.1.0";
/// Earlier schema version (Ed25519 signatures only); still accepted on verify.
pub const BUNDLE_SCHEMA_VERSION_V1_0: &str = "1.0.0";
/// Schema versions `verify-bundle` accepts.
pub const SUPPORTED_BUNDLE_SCHEMA_VERSIONS: [&str; 2] =
    [BUNDLE_SCHEMA_VERSION_V1_0, BUNDLE_SCHEMA_VERSION];
/// Classical Ed25519-only signature algorithm.
pub const BUNDLE_SIGNATURE_ALGORITHM: &str = "ed25519";
/// Hybrid signature: Ed25519 and ML-DSA-65 over the same payload; both must
/// verify.
pub const BUNDLE_HYBRID_SIGNATURE_ALGORITHM: &str = "ed25519+ml-dsa-65";
/// Domain separator prepended to `bundle_id` before Ed25519-only
/// signing/verifying.
pub const BUNDLE_SIGNATURE_DOMAIN: &str = "cryptosec-bundle-v1\n";
/// Domain separator for the hybrid payload, which also binds both public keys:
/// `{domain}{bundle_id}\n{ed25519_hex}\n{ml_dsa_65_hex}`.
pub const BUNDLE_HYBRID_SIGNATURE_DOMAIN: &str = "cryptosec-bundle-v2-hybrid\n";
/// FIPS 204 context string for ML-DSA-65 bundle signatures.
pub const BUNDLE_ML_DSA_CONTEXT: &[u8] = b"cryptosec-bundle-v2";
/// Prefix of hybrid key text (`ed25519+ml-dsa-65:<ed25519>:<ml-dsa-65>`).
pub const HYBRID_KEY_PREFIX: &str = "ed25519+ml-dsa-65:";
/// ML-DSA-65 public key length in bytes.
pub const ML_DSA_65_PUBLIC_KEY_BYTES: usize = ml_dsa_65::PK_LEN;
/// ML-DSA-65 signature length in bytes.
pub const ML_DSA_65_SIGNATURE_BYTES: usize = ml_dsa_65::SIG_LEN;
/// FIPS 204 deterministic variant: an all-zero `rnd` keeps bundles
/// byte-identical for the same inputs and keys.
const ML_DSA_DETERMINISTIC_RND: [u8; 32] = [0u8; 32];
/// Bundle schema 1.0.0, kept to validate bundles written before hybrid
/// signatures existed.
const LEGACY_BUNDLE_SCHEMA_V1_0: &str =
    include_str!("../schemas/cryptosec-bundle-1.0.0.schema.json");

/// Canonical report artifact list contained in every bundle manifest.
pub const BUNDLE_ARTIFACT_FILES: [&str; 5] = [
    "audit.json",
    "findings.json",
    "findings.sarif",
    "report.html",
    "report.md",
];

/// Optional files a bundle also contains when the audit declares them: the
/// attached sidecars and the crypto inventory (`cbom.json`, ADR-0029).
pub const BUNDLE_SIDECAR_FILES: [&str; 6] = [
    AI_REVIEW_SIDECAR_FILE,
    crate::CBOM_FILE,
    DEPENDENCIES_SIDECAR_FILE,
    ECONOMIC_INPUTS_SIDECAR_FILE,
    TEST_RESULTS_SIDECAR_FILE,
    WORKER_RESULT_SIDECAR_FILE,
];

const ARCHIVE_FILES: [&str; 6] = [
    "audit.json",
    "bundle.json",
    "findings.json",
    "findings.sarif",
    "report.html",
    "report.md",
];

pub const MAX_BUNDLE_COMPRESSED_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_BUNDLE_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;
pub const MAX_BUNDLE_ENTRY_BYTES: u64 = 128 * 1024 * 1024;
const MAX_BUNDLE_ENTRIES: usize = 16;
/// Hybrid public key files are about 4 KB of hex, so key files allow 8 KiB.
const MAX_KEY_FILE_BYTES: usize = 8 * 1024;
const MAX_TRUSTED_KEYS_FILE_BYTES: usize = 64 * 1024;
/// Trusted-keys files that may hold hybrid keys (about 4 KB each) allow
/// 256 KiB, room for about 64 hybrid keys.
const MAX_TRUSTED_BUNDLE_KEYS_FILE_BYTES: usize = 256 * 1024;
/// Revocation lists stay at 64 KiB; list a hybrid key by its key ID.
const MAX_REVOKED_KEYS_FILE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleProducer {
    pub product: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engine_version: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleFile {
    pub path: String,
    pub sha256: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleSignature {
    pub algorithm: String,
    /// Ed25519 public key (hex), present for both algorithms.
    pub public_key: String,
    /// Ed25519 signature (hex), present for both algorithms.
    pub signature: String,
    /// ML-DSA-65 public key (hex); hybrid signatures only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_public_key: Option<String>,
    /// ML-DSA-65 signature (hex); hybrid signatures only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pq_signature: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleManifest {
    pub schema_version: String,
    pub bundle_id: String,
    pub producer: BundleProducer,
    pub audit_id: String,
    pub snapshot_id: String,
    pub files: Vec<BundleFile>,
    pub signature: Option<BundleSignature>,
}

#[derive(Debug, Clone)]
pub struct BundleProduct {
    pub manifest: BundleManifest,
    pub manifest_json: String,
    pub archive: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedKeyPair {
    /// `ed25519` or `ed25519+ml-dsa-65`.
    pub algorithm: String,
    /// Ed25519 hex, or hybrid key text for hybrid keys.
    pub public_key: String,
    pub key_id: String,
    pub private_key_path: PathBuf,
    pub public_key_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleVerification {
    pub schema_version: String,
    pub bundle_id: String,
    pub audit_id: String,
    pub snapshot_id: String,
    pub archive_sha256: String,
    pub files: Vec<String>,
    pub signed: bool,
    pub signature_verified: bool,
    /// `ed25519` or `ed25519+ml-dsa-65` when signed.
    pub signature_algorithm: Option<String>,
    /// True only when a hybrid Ed25519 + ML-DSA-65 signature verified.
    pub post_quantum: bool,
    /// Ed25519 public key (hex) of the signer; for hybrid signers, the Ed25519
    /// half.
    pub public_key: Option<String>,
    /// Derived key ID of the signer (the hybrid key ID for hybrid signers).
    pub signer_key_id: Option<String>,
    pub trusted_public_key: bool,
    pub warnings: Vec<String>,
}

/// Options for [`verify_bundle_bytes_with_options`].
#[derive(Debug, Clone, Default)]
pub struct BundleVerifyOptions {
    /// Accepted signers. Non-empty means the bundle must be signed by one of
    /// them. An Ed25519 key only authenticates Ed25519-only signatures and a
    /// hybrid key only authenticates hybrid signatures.
    pub trusted_keys: Vec<BundlePublicKey>,
    /// Revoked key IDs (`key:sha256:...`). Revocation wins over trust.
    pub revoked_key_ids: Vec<String>,
    /// Reject unsigned and Ed25519-only bundles.
    pub require_post_quantum: bool,
}

/// Hybrid Ed25519 + ML-DSA-65 public key.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridPublicKey {
    ed25519: VerifyingKey,
    ml_dsa_65: Vec<u8>,
}

impl std::fmt::Debug for HybridPublicKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HybridPublicKey")
            .field("key_id", &self.key_id())
            .finish()
    }
}

impl HybridPublicKey {
    /// The Ed25519 half.
    pub fn ed25519(&self) -> &VerifyingKey {
        &self.ed25519
    }

    /// The ML-DSA-65 half as raw bytes.
    pub fn ml_dsa_65_bytes(&self) -> &[u8] {
        &self.ml_dsa_65
    }

    /// The ML-DSA-65 half as lowercase hex.
    pub fn ml_dsa_65_hex(&self) -> String {
        hex::encode(&self.ml_dsa_65)
    }

    /// Key text as written to public key, trusted-keys and revoked-keys
    /// files: `ed25519+ml-dsa-65:<ed25519 hex>:<ml-dsa-65 hex>`.
    pub fn to_text(&self) -> String {
        format!(
            "{HYBRID_KEY_PREFIX}{}:{}",
            public_key_hex(&self.ed25519),
            self.ml_dsa_65_hex()
        )
    }

    /// Hybrid key ID (`key:sha256:...`), which commits to both halves and is
    /// distinct from the Ed25519 half's own key ID.
    pub fn key_id(&self) -> String {
        hybrid_key_id(&public_key_hex(&self.ed25519), &self.ml_dsa_65_hex())
    }

    /// Key ID of the Ed25519 half alone.
    pub fn ed25519_key_id(&self) -> String {
        public_key_id(&self.ed25519)
    }
}

fn hybrid_key_id(ed25519_hex: &str, ml_dsa_65_hex: &str) -> String {
    pcara_semantic::stable_id(
        "key",
        &[
            BUNDLE_HYBRID_SIGNATURE_ALGORITHM,
            ed25519_hex,
            ml_dsa_65_hex,
        ],
    )
}

/// Hybrid Ed25519 + ML-DSA-65 signing key, derived from two 32-byte seeds.
/// The ML-DSA-65 private key is zeroized on drop.
pub struct HybridSigningKey {
    ed25519: SigningKey,
    ml_dsa_65: ml_dsa_65::PrivateKey,
    public: HybridPublicKey,
}

impl std::fmt::Debug for HybridSigningKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HybridSigningKey")
            .field("key_id", &self.public.key_id())
            .finish_non_exhaustive()
    }
}

impl HybridSigningKey {
    /// Derive both halves from their seeds (FIPS 204 `ML-DSA.KeyGen_internal`
    /// for the ML-DSA-65 seed).
    pub fn from_seeds(ed25519_seed: &[u8; 32], ml_dsa_65_seed: &[u8; 32]) -> Self {
        let ed25519 = SigningKey::from_bytes(ed25519_seed);
        let (ml_dsa_public, ml_dsa_65) = ml_dsa_65::KG::keygen_from_seed(ml_dsa_65_seed);
        let public = HybridPublicKey {
            ed25519: ed25519.verifying_key(),
            ml_dsa_65: ml_dsa_public.into_bytes().to_vec(),
        };
        Self {
            ed25519,
            ml_dsa_65,
            public,
        }
    }

    pub fn public_key(&self) -> &HybridPublicKey {
        &self.public
    }

    pub fn key_id(&self) -> String {
        self.public.key_id()
    }

    /// Sign `message` with both halves (ML-DSA-65 deterministically, with the
    /// FIPS 204 `context`) and check both signatures before returning them.
    pub(crate) fn sign_hybrid(
        &self,
        message: &[u8],
        context: &[u8],
    ) -> Result<([u8; 64], Vec<u8>), String> {
        let ed25519_signature = self.ed25519.sign(message);
        let ml_dsa_signature = self
            .ml_dsa_65
            .try_sign_with_seed(&ML_DSA_DETERMINISTIC_RND, message, context)
            .map_err(|error| format!("ML-DSA-65 signing failed: {error}"))?;
        if !verify_hybrid(
            &self.public,
            message,
            context,
            &ed25519_signature.to_bytes(),
            &ml_dsa_signature,
        ) {
            return Err("hybrid signature failed its own verification".to_string());
        }
        Ok((ed25519_signature.to_bytes(), ml_dsa_signature.to_vec()))
    }
}

/// True when both halves of a hybrid signature verify over `message`.
pub(crate) fn verify_hybrid(
    public: &HybridPublicKey,
    message: &[u8],
    context: &[u8],
    ed25519_signature: &[u8],
    ml_dsa_65_signature: &[u8],
) -> bool {
    let Ok(ed25519_bytes) = <[u8; 64]>::try_from(ed25519_signature) else {
        return false;
    };
    let Ok(ml_dsa_bytes) = <[u8; ML_DSA_65_SIGNATURE_BYTES]>::try_from(ml_dsa_65_signature) else {
        return false;
    };
    let Ok(ml_dsa_public) = parse_ml_dsa_65_public_key(&public.ml_dsa_65) else {
        return false;
    };
    public
        .ed25519
        .verify_strict(message, &Signature::from_bytes(&ed25519_bytes))
        .is_ok()
        && ml_dsa_public.verify(message, &ml_dsa_bytes, context)
}

/// A report-bundle signing key: Ed25519 alone or hybrid Ed25519 + ML-DSA-65.
// The hybrid key is boxed because its ML-DSA-65 half is several kilobytes;
// the Ed25519 key stays inline as the common case.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum BundleSigningKey {
    Ed25519(SigningKey),
    Hybrid(Box<HybridSigningKey>),
}

impl From<SigningKey> for BundleSigningKey {
    fn from(key: SigningKey) -> Self {
        Self::Ed25519(key)
    }
}

impl From<HybridSigningKey> for BundleSigningKey {
    fn from(key: HybridSigningKey) -> Self {
        Self::Hybrid(Box::new(key))
    }
}

impl BundleSigningKey {
    pub fn algorithm(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => BUNDLE_SIGNATURE_ALGORITHM,
            Self::Hybrid(_) => BUNDLE_HYBRID_SIGNATURE_ALGORITHM,
        }
    }

    pub fn public_key(&self) -> BundlePublicKey {
        match self {
            Self::Ed25519(key) => BundlePublicKey::Ed25519(key.verifying_key()),
            Self::Hybrid(key) => BundlePublicKey::Hybrid(key.public.clone()),
        }
    }

    pub fn key_id(&self) -> String {
        self.public_key().key_id()
    }
}

/// A report-bundle public key: Ed25519 alone or hybrid Ed25519 + ML-DSA-65.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundlePublicKey {
    Ed25519(VerifyingKey),
    Hybrid(HybridPublicKey),
}

impl From<VerifyingKey> for BundlePublicKey {
    fn from(key: VerifyingKey) -> Self {
        Self::Ed25519(key)
    }
}

impl From<HybridPublicKey> for BundlePublicKey {
    fn from(key: HybridPublicKey) -> Self {
        Self::Hybrid(key)
    }
}

impl BundlePublicKey {
    pub fn algorithm(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => BUNDLE_SIGNATURE_ALGORITHM,
            Self::Hybrid(_) => BUNDLE_HYBRID_SIGNATURE_ALGORITHM,
        }
    }

    /// True for hybrid keys.
    pub fn is_post_quantum(&self) -> bool {
        matches!(self, Self::Hybrid(_))
    }

    /// Ed25519 hex, or hybrid key text.
    pub fn to_text(&self) -> String {
        match self {
            Self::Ed25519(key) => public_key_hex(key),
            Self::Hybrid(key) => key.to_text(),
        }
    }

    pub fn key_id(&self) -> String {
        match self {
            Self::Ed25519(key) => public_key_id(key),
            Self::Hybrid(key) => key.key_id(),
        }
    }

    /// Key IDs that revoke this key: its own key ID and, for a hybrid key,
    /// the key ID of its Ed25519 half.
    pub fn revocation_key_ids(&self) -> Vec<String> {
        match self {
            Self::Ed25519(key) => vec![public_key_id(key)],
            Self::Hybrid(key) => vec![key.key_id(), key.ed25519_key_id()],
        }
    }

    /// True when any of [`Self::revocation_key_ids`] is in `revoked_key_ids`.
    pub fn is_revoked(&self, revoked_key_ids: &[String]) -> bool {
        self.revocation_key_ids()
            .iter()
            .any(|key_id| revoked_key_ids.contains(key_id))
    }
}

#[derive(Serialize)]
struct BundleIdPayload<'a> {
    schema_version: &'a str,
    producer: &'a BundleProducer,
    audit_id: &'a str,
    snapshot_id: &'a str,
    files: &'a [BundleFile],
}

fn bundle_error(message: impl Into<String>) -> CryptoSecError {
    CryptoSecError::InvalidBundle(message.into())
}

fn key_error(message: impl Into<String>) -> CryptoSecError {
    CryptoSecError::InvalidKey(message.into())
}

fn signature_error(message: impl Into<String>) -> CryptoSecError {
    CryptoSecError::InvalidSignature(message.into())
}

fn decode_hex_32(value: &str, label: &str) -> Result<[u8; 32], String> {
    let trimmed = value.trim();
    if trimmed.len() != 64 {
        return Err(format!(
            "{label} must be 64 hex characters (32 bytes), got {} characters",
            trimmed.len()
        ));
    }
    if !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("{label} must contain only hexadecimal characters"));
    }
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(trimmed, &mut bytes)
        .map_err(|_| format!("{label} is not valid hexadecimal"))?;
    Ok(bytes)
}

fn decode_hex_64(value: &str, label: &str) -> Result<[u8; 64], String> {
    let trimmed = value.trim();
    if trimmed.len() != 128 {
        return Err(format!(
            "{label} must be 128 hex characters (64 bytes), got {} characters",
            trimmed.len()
        ));
    }
    if !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("{label} must contain only hexadecimal characters"));
    }
    let mut bytes = [0u8; 64];
    hex::decode_to_slice(trimmed, &mut bytes)
        .map_err(|_| format!("{label} is not valid hexadecimal"))?;
    Ok(bytes)
}

fn decode_hex_exact(value: &str, expected_bytes: usize, label: &str) -> Result<Vec<u8>, String> {
    let trimmed = value.trim();
    if trimmed.len() != expected_bytes * 2 {
        return Err(format!(
            "{label} must be {} hex characters ({expected_bytes} bytes), got {} characters",
            expected_bytes * 2,
            trimmed.len()
        ));
    }
    if !trimmed.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(format!("{label} must contain only hexadecimal characters"));
    }
    hex::decode(trimmed).map_err(|_| format!("{label} is not valid hexadecimal"))
}

fn parse_ml_dsa_65_public_key(bytes: &[u8]) -> Result<ml_dsa_65::PublicKey, String> {
    let array: [u8; ML_DSA_65_PUBLIC_KEY_BYTES] = bytes
        .try_into()
        .map_err(|_| "ML-DSA-65 public key has the wrong length".to_string())?;
    ml_dsa_65::PublicKey::try_from_bytes(array)
        .map_err(|error| format!("ML-DSA-65 public key is not valid: {error}"))
}

/// Lowercase hex encoding of an Ed25519 public key.
pub fn public_key_hex(public_key: &VerifyingKey) -> String {
    hex::encode(public_key.to_bytes())
}

/// Deterministic public-key identifier (`key:sha256:...`), computed with the
/// domain-separated stable-ID hash over the public key hex encoding.
pub fn public_key_id(public_key: &VerifyingKey) -> String {
    let encoded = public_key_hex(public_key);
    pcara_semantic::stable_id("key", &[&encoded])
}

/// Parse a trusted-keys text file: blank lines and `#` comments are ignored;
/// each remaining line must be one Ed25519 public key (64 hex characters).
/// At least one key is required and duplicates are rejected.
pub fn parse_trusted_keys_bytes(bytes: &[u8]) -> Result<Vec<VerifyingKey>, CryptoSecError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| key_error("trusted keys file must be UTF-8 text"))?;
    let mut keys = Vec::new();
    let mut seen = BTreeSet::new();
    for (index, raw_line) in text.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let key = parse_public_key_hex(line)
            .map_err(|error| key_error(format!("trusted keys file line {}: {error}", index + 1)))?;
        let key_id = public_key_id(&key);
        if !seen.insert(key_id.clone()) {
            return Err(key_error(format!(
                "trusted keys file line {} duplicates {key_id}",
                index + 1
            )));
        }
        keys.push(key);
    }
    if keys.is_empty() {
        return Err(key_error("trusted keys file contains no public keys"));
    }
    Ok(keys)
}

/// Parse a trusted-keys text file that may mix Ed25519 keys (64 hex
/// characters) and hybrid keys (`ed25519+ml-dsa-65:<ed25519>:<ml-dsa-65>`).
/// Blank lines and `#` comments are ignored; at least one key is required and
/// duplicates (by key ID) are rejected.
pub fn parse_trusted_bundle_keys_bytes(
    bytes: &[u8],
) -> Result<Vec<BundlePublicKey>, CryptoSecError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| key_error("trusted keys file must be UTF-8 text"))?;
    let mut keys = Vec::new();
    let mut seen = BTreeSet::new();
    for (index, raw_line) in text.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let key = parse_bundle_public_key_text(line)
            .map_err(|error| key_error(format!("trusted keys file line {}: {error}", index + 1)))?;
        let key_id = key.key_id();
        if !seen.insert(key_id.clone()) {
            return Err(key_error(format!(
                "trusted keys file line {} duplicates {key_id}",
                index + 1
            )));
        }
        keys.push(key);
    }
    if keys.is_empty() {
        return Err(key_error("trusted keys file contains no public keys"));
    }
    Ok(keys)
}

fn read_bounded_text_file(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, CryptoSecError> {
    let file = fs::File::open(path).map_err(|error| io_error(path, error))?;
    let mut bytes = Vec::new();
    let mut limited = file.take(max_bytes as u64 + 1);
    limited
        .read_to_end(&mut bytes)
        .map_err(|error| io_error(path, error))?;
    if bytes.len() > max_bytes {
        return Err(key_error(format!(
            "{label} {} exceeds the maximum size of {max_bytes} bytes",
            path.display()
        )));
    }
    Ok(bytes)
}

/// Load trusted Ed25519 and hybrid public keys from a bounded text file.
pub fn load_trusted_bundle_keys_file(path: &Path) -> Result<Vec<BundlePublicKey>, CryptoSecError> {
    let bytes = read_bounded_text_file(
        path,
        MAX_TRUSTED_BUNDLE_KEYS_FILE_BYTES,
        "trusted keys file",
    )?;
    parse_trusted_bundle_keys_bytes(&bytes)
}

/// Load trusted Ed25519 public keys from a bounded text file.
pub fn load_trusted_keys_file(path: &Path) -> Result<Vec<VerifyingKey>, CryptoSecError> {
    let file = fs::File::open(path).map_err(|error| io_error(path, error))?;
    let mut bytes = Vec::new();
    let mut limited = file.take(MAX_TRUSTED_KEYS_FILE_BYTES as u64 + 1);
    limited
        .read_to_end(&mut bytes)
        .map_err(|error| io_error(path, error))?;
    if bytes.len() > MAX_TRUSTED_KEYS_FILE_BYTES {
        return Err(key_error(format!(
            "trusted keys file {} exceeds the maximum size of {MAX_TRUSTED_KEYS_FILE_BYTES} bytes",
            path.display()
        )));
    }
    parse_trusted_keys_bytes(&bytes)
}

fn parse_revoked_key_line(line: &str) -> Result<String, String> {
    if let Some(rest) = line.strip_prefix("key:") {
        let Some(hex_part) = rest.strip_prefix("sha256:") else {
            return Err("key ID must start with key:sha256:".to_string());
        };
        if hex_part.len() != 64 || !hex_part.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err("key ID must be key:sha256: followed by 64 hex characters".to_string());
        }
        return Ok(format!("key:sha256:{}", hex_part.to_ascii_lowercase()));
    }
    let key = parse_bundle_public_key_text(line).map_err(|error| error.to_string())?;
    Ok(key.key_id())
}

/// Parse a revoked-keys text file: blank lines and `#` comments are ignored;
/// each remaining line must be one Ed25519 public key (64 hex characters), one
/// hybrid key (`ed25519+ml-dsa-65:<ed25519>:<ml-dsa-65>`) or a derived key ID
/// (`key:sha256:` plus 64 hex characters).
/// Entries are normalized to derived key IDs, at least one entry is required,
/// and duplicates (including a public key and its key ID) are rejected.
pub fn parse_revoked_keys_bytes(bytes: &[u8]) -> Result<Vec<String>, CryptoSecError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| key_error("revoked keys file must be UTF-8 text"))?;
    let mut revoked = Vec::new();
    let mut seen = BTreeSet::new();
    for (index, raw_line) in text.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let key_id = parse_revoked_key_line(line)
            .map_err(|error| key_error(format!("revoked keys file line {}: {error}", index + 1)))?;
        if !seen.insert(key_id.clone()) {
            return Err(key_error(format!(
                "revoked keys file line {} duplicates {key_id}",
                index + 1
            )));
        }
        revoked.push(key_id);
    }
    if revoked.is_empty() {
        return Err(key_error("revoked keys file contains no revoked keys"));
    }
    Ok(revoked)
}

/// Load revoked signer key public keys/key IDs from a bounded text file.
pub fn load_revoked_keys_file(path: &Path) -> Result<Vec<String>, CryptoSecError> {
    let file = fs::File::open(path).map_err(|error| io_error(path, error))?;
    let mut bytes = Vec::new();
    let mut limited = file.take(MAX_REVOKED_KEYS_FILE_BYTES as u64 + 1);
    limited
        .read_to_end(&mut bytes)
        .map_err(|error| io_error(path, error))?;
    if bytes.len() > MAX_REVOKED_KEYS_FILE_BYTES {
        return Err(key_error(format!(
            "revoked keys file {} exceeds the maximum size of {MAX_REVOKED_KEYS_FILE_BYTES} bytes",
            path.display()
        )));
    }
    parse_revoked_keys_bytes(&bytes)
}

/// Parse an Ed25519 signing key from 64 hex characters (32 bytes) with
/// optional surrounding ASCII whitespace.
pub fn parse_signing_key_hex(value: &str) -> Result<SigningKey, CryptoSecError> {
    parse_signing_key_bytes(value.as_bytes())
}

/// Parse an Ed25519 signing key from UTF-8 filesystem bytes.
pub fn parse_signing_key_bytes(bytes: &[u8]) -> Result<SigningKey, CryptoSecError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| key_error("Ed25519 private key must be ASCII hex"))?;
    let mut key = decode_hex_32(text, "Ed25519 private key").map_err(key_error)?;
    let signing_key = SigningKey::from_bytes(&key);
    key.fill(0);
    Ok(signing_key)
}

/// Parse an Ed25519 public key from 64 hex characters (32 bytes).
pub fn parse_public_key_hex(value: &str) -> Result<VerifyingKey, CryptoSecError> {
    parse_public_key_bytes(value.as_bytes())
}

/// Parse an Ed25519 public key from UTF-8 filesystem bytes.
pub fn parse_public_key_bytes(bytes: &[u8]) -> Result<VerifyingKey, CryptoSecError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|_| key_error("Ed25519 public key must be ASCII hex"))?;
    let mut key = decode_hex_32(text, "Ed25519 public key").map_err(key_error)?;
    let verifying_key = VerifyingKey::from_bytes(&key)
        .map_err(|_| key_error("Ed25519 public key is not a valid curve point"));
    key.fill(0);
    verifying_key
}

fn read_key_file(path: &Path) -> Result<Vec<u8>, CryptoSecError> {
    let file = fs::File::open(path).map_err(|error| io_error(path, error))?;
    let mut bytes = Vec::new();
    let mut limited = file.take(MAX_KEY_FILE_BYTES as u64 + 1);
    limited
        .read_to_end(&mut bytes)
        .map_err(|error| io_error(path, error))?;
    if bytes.len() > MAX_KEY_FILE_BYTES {
        bytes.fill(0);
        return Err(key_error(format!(
            "key file {} exceeds the maximum size of {MAX_KEY_FILE_BYTES} bytes",
            path.display()
        )));
    }
    Ok(bytes)
}

/// Load a signing key from a file containing 64 hex characters (32 bytes).
/// On Unix, signing key files with any group/other permission bits are
/// rejected as insecure.
pub fn load_signing_key_file(path: &Path) -> Result<SigningKey, CryptoSecError> {
    check_signing_key_permissions(path)?;
    let mut bytes = read_key_file(path)?;
    let parsed = parse_signing_key_bytes(&bytes);
    bytes.fill(0);
    parsed
}

fn check_signing_key_permissions(path: &Path) -> Result<(), CryptoSecError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let metadata = fs::metadata(path).map_err(|error| io_error(path, error))?;
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(key_error(format!(
                "signing key file {} has insecure permissions (mode {mode:03o}); restrict it to mode 600",
                path.display()
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Load a verifying key from a file containing 64 hex characters (32 bytes).
pub fn load_public_key_file(path: &Path) -> Result<VerifyingKey, CryptoSecError> {
    let bytes = read_key_file(path)?;
    parse_public_key_bytes(&bytes)
}

/// Parse an Ed25519 public key (64 hex characters) or hybrid key text
/// (`ed25519+ml-dsa-65:<64 hex>:<3904 hex>`).
pub fn parse_bundle_public_key_text(value: &str) -> Result<BundlePublicKey, CryptoSecError> {
    let trimmed = value.trim();
    match trimmed.strip_prefix(HYBRID_KEY_PREFIX) {
        Some(rest) => parse_hybrid_public_key_parts(rest).map(BundlePublicKey::Hybrid),
        None => parse_public_key_hex(trimmed).map(BundlePublicKey::Ed25519),
    }
}

/// Parse hybrid public key text (`ed25519+ml-dsa-65:<64 hex>:<3904 hex>`).
pub fn parse_hybrid_public_key_text(value: &str) -> Result<HybridPublicKey, CryptoSecError> {
    let rest = value
        .trim()
        .strip_prefix(HYBRID_KEY_PREFIX)
        .ok_or_else(|| {
            key_error(format!(
                "hybrid public key must start with {HYBRID_KEY_PREFIX}"
            ))
        })?;
    parse_hybrid_public_key_parts(rest)
}

fn parse_hybrid_public_key_parts(rest: &str) -> Result<HybridPublicKey, CryptoSecError> {
    let (ed25519_hex, ml_dsa_hex) = rest.split_once(':').ok_or_else(|| {
        key_error("hybrid public key must be ed25519+ml-dsa-65:<ed25519 hex>:<ml-dsa-65 hex>")
    })?;
    let ed25519 = parse_public_key_hex(ed25519_hex)?;
    let ml_dsa_65 = decode_hex_exact(
        ml_dsa_hex,
        ML_DSA_65_PUBLIC_KEY_BYTES,
        "ML-DSA-65 public key",
    )
    .map_err(key_error)?;
    parse_ml_dsa_65_public_key(&ml_dsa_65).map_err(key_error)?;
    Ok(HybridPublicKey { ed25519, ml_dsa_65 })
}

/// Parse an Ed25519 or hybrid public key from UTF-8 filesystem bytes.
pub fn parse_bundle_public_key_bytes(bytes: &[u8]) -> Result<BundlePublicKey, CryptoSecError> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| key_error("public key must be ASCII text"))?;
    parse_bundle_public_key_text(text)
}

/// Load an Ed25519 or hybrid public key file.
pub fn load_bundle_public_key_file(path: &Path) -> Result<BundlePublicKey, CryptoSecError> {
    let bytes = read_key_file(path)?;
    parse_bundle_public_key_bytes(&bytes)
}

/// Parse an Ed25519 private key (64 hex characters) or a hybrid private key
/// (`ed25519+ml-dsa-65:<ed25519 seed hex>:<ml-dsa-65 seed hex>`, two 32-byte
/// seeds) from UTF-8 filesystem bytes.
pub fn parse_bundle_signing_key_bytes(bytes: &[u8]) -> Result<BundleSigningKey, CryptoSecError> {
    let text =
        std::str::from_utf8(bytes).map_err(|_| key_error("private key must be ASCII text"))?;
    let trimmed = text.trim();
    let Some(rest) = trimmed.strip_prefix(HYBRID_KEY_PREFIX) else {
        return parse_signing_key_bytes(bytes).map(BundleSigningKey::Ed25519);
    };
    let (ed25519_hex, ml_dsa_hex) = rest.split_once(':').ok_or_else(|| {
        key_error(
            "hybrid private key must be ed25519+ml-dsa-65:<ed25519 seed hex>:<ml-dsa-65 seed hex>",
        )
    })?;
    let mut ed25519_seed =
        decode_hex_32(ed25519_hex, "hybrid Ed25519 private key").map_err(key_error)?;
    let ml_dsa_seed = decode_hex_32(ml_dsa_hex, "hybrid ML-DSA-65 seed").map_err(key_error);
    let mut ml_dsa_seed = match ml_dsa_seed {
        Ok(seed) => seed,
        Err(error) => {
            ed25519_seed.fill(0);
            return Err(error);
        }
    };
    let key = HybridSigningKey::from_seeds(&ed25519_seed, &ml_dsa_seed);
    ed25519_seed.fill(0);
    ml_dsa_seed.fill(0);
    Ok(BundleSigningKey::Hybrid(Box::new(key)))
}

/// Load an Ed25519 or hybrid signing key file. On Unix, files with any
/// group/other permission bits are rejected as insecure.
pub fn load_bundle_signing_key_file(path: &Path) -> Result<BundleSigningKey, CryptoSecError> {
    check_signing_key_permissions(path)?;
    let mut bytes = read_key_file(path)?;
    let parsed = parse_bundle_signing_key_bytes(&bytes);
    bytes.fill(0);
    parsed
}

fn normalize_path(path: &Path) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(std::path::MAIN_SEPARATOR.to_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(part) => normalized.push(part),
        }
    }
    normalized
}

fn create_parent_dir(path: &Path) -> Result<(), CryptoSecError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|error| io_error(parent, error))?;
        }
    }
    Ok(())
}

fn write_secret_key_file(path: &Path, contents: &[u8]) -> Result<(), CryptoSecError> {
    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let mut options = OpenOptions::new();
        options.create(true).write(true).truncate(true).mode(0o600);
        let mut file = options.open(path).map_err(|error| io_error(path, error))?;
        // Tighten permissions even when overwriting an existing file with a
        // broader mode before any secret bytes are written.
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|error| io_error(path, error))?;
        file.write_all(contents)
            .map_err(|error| io_error(path, error))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, contents).map_err(|error| io_error(path, error))?;
    }
    Ok(())
}

/// Generate a fresh Ed25519 keypair and write the private key (hex, mode 0600
/// on Unix) and public key (hex) to separate files. The private key is never
/// returned or logged.
pub fn generate_keypair_files(
    private_key_path: &Path,
    public_key_path: &Path,
    force: bool,
) -> Result<GeneratedKeyPair, CryptoSecError> {
    check_key_output_paths(private_key_path, public_key_path, force)?;
    generate_ed25519_keypair_files(private_key_path, public_key_path)
}

fn check_key_output_paths(
    private_key_path: &Path,
    public_key_path: &Path,
    force: bool,
) -> Result<(), CryptoSecError> {
    if normalize_path(private_key_path) == normalize_path(public_key_path) {
        return Err(key_error(
            "private and public key paths must refer to different files",
        ));
    }
    for path in [private_key_path, public_key_path] {
        if path.exists() {
            if path.is_dir() {
                return Err(CryptoSecError::OutputIsDirectory(
                    path.display().to_string(),
                ));
            }
            if !force {
                return Err(CryptoSecError::OutputFileExists(path.display().to_string()));
            }
        }
    }
    Ok(())
}

fn generate_ed25519_keypair_files(
    private_key_path: &Path,
    public_key_path: &Path,
) -> Result<GeneratedKeyPair, CryptoSecError> {
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret)
        .map_err(|error| key_error(format!("secure random generator failed: {error}")))?;
    let signing_key = SigningKey::from_bytes(&secret);
    secret.fill(0);
    let verifying_key = signing_key.verifying_key();
    let public_key = public_key_hex(&verifying_key);
    let key_id = public_key_id(&verifying_key);
    let mut key_bytes = signing_key.to_bytes();
    let mut private_bytes = [0u8; 65];
    hex::encode_to_slice(key_bytes, &mut private_bytes[..64])
        .map_err(|_| key_error("could not hex-encode Ed25519 private key"))?;
    key_bytes.fill(0);
    private_bytes[64] = b'\n';

    create_parent_dir(private_key_path)?;
    create_parent_dir(public_key_path)?;
    let write_private = write_secret_key_file(private_key_path, &private_bytes);
    private_bytes.fill(0);
    write_private?;
    let public_contents = format!("{public_key}\n");
    fs::write(public_key_path, public_contents.as_bytes())
        .map_err(|error| io_error(public_key_path, error))?;
    Ok(GeneratedKeyPair {
        algorithm: BUNDLE_SIGNATURE_ALGORITHM.to_string(),
        public_key,
        key_id,
        private_key_path: private_key_path.to_path_buf(),
        public_key_path: public_key_path.to_path_buf(),
    })
}

/// Generate a fresh hybrid Ed25519 + ML-DSA-65 keypair. The private key file
/// holds both 32-byte seeds as `ed25519+ml-dsa-65:<ed25519 seed>:<ml-dsa-65
/// seed>` (mode 0600 on Unix); the public key file holds the hybrid key text.
/// Secret material is never returned or logged.
pub fn generate_hybrid_keypair_files(
    private_key_path: &Path,
    public_key_path: &Path,
    force: bool,
) -> Result<GeneratedKeyPair, CryptoSecError> {
    check_key_output_paths(private_key_path, public_key_path, force)?;
    let mut ed25519_seed = [0u8; 32];
    let mut ml_dsa_seed = [0u8; 32];
    let filled =
        getrandom::fill(&mut ed25519_seed).and_then(|()| getrandom::fill(&mut ml_dsa_seed));
    if let Err(error) = filled {
        ed25519_seed.fill(0);
        ml_dsa_seed.fill(0);
        return Err(key_error(format!(
            "secure random generator failed: {error}"
        )));
    }
    let signing_key = HybridSigningKey::from_seeds(&ed25519_seed, &ml_dsa_seed);
    let public_key = signing_key.public_key().to_text();
    let key_id = signing_key.key_id();
    // `ed25519+ml-dsa-65:` + 64 hex + `:` + 64 hex + `\n`
    let prefix = HYBRID_KEY_PREFIX.as_bytes();
    let mut private_bytes = vec![0u8; prefix.len() + 64 + 1 + 64 + 1];
    private_bytes[..prefix.len()].copy_from_slice(prefix);
    let ed25519_start = prefix.len();
    let ml_dsa_start = ed25519_start + 65;
    private_bytes[ml_dsa_start - 1] = b':';
    let ed25519_encoded = hex::encode_to_slice(
        ed25519_seed,
        &mut private_bytes[ed25519_start..ed25519_start + 64],
    );
    let ml_dsa_encoded = hex::encode_to_slice(
        ml_dsa_seed,
        &mut private_bytes[ml_dsa_start..ml_dsa_start + 64],
    );
    ed25519_seed.fill(0);
    ml_dsa_seed.fill(0);
    if ed25519_encoded.is_err() || ml_dsa_encoded.is_err() {
        private_bytes.fill(0);
        return Err(key_error("could not hex-encode hybrid private key"));
    }
    let last = private_bytes.len() - 1;
    private_bytes[last] = b'\n';

    create_parent_dir(private_key_path)?;
    create_parent_dir(public_key_path)?;
    let write_private = write_secret_key_file(private_key_path, &private_bytes);
    private_bytes.fill(0);
    write_private?;
    let public_contents = format!("{public_key}\n");
    fs::write(public_key_path, public_contents.as_bytes())
        .map_err(|error| io_error(public_key_path, error))?;
    Ok(GeneratedKeyPair {
        algorithm: BUNDLE_HYBRID_SIGNATURE_ALGORITHM.to_string(),
        public_key,
        key_id,
        private_key_path: private_key_path.to_path_buf(),
        public_key_path: public_key_path.to_path_buf(),
    })
}

fn bundle_producer() -> BundleProducer {
    BundleProducer {
        product: CRYPTOSEC_PRODUCT.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        engine_version: Some(pcara_semantic::ENGINE_VERSION.to_string()),
    }
}

fn compute_bundle_id(
    schema_version: &str,
    producer: &BundleProducer,
    audit_id: &str,
    snapshot_id: &str,
    files: &[BundleFile],
) -> Result<String, CryptoSecError> {
    let payload = BundleIdPayload {
        schema_version,
        producer,
        audit_id,
        snapshot_id,
        files,
    };
    let serialized = serde_json::to_string(&payload).map_err(|error| {
        bundle_error(format!(
            "could not serialize bundle identity payload: {error}"
        ))
    })?;
    Ok(pcara_semantic::stable_id("bundle", &[&serialized]))
}

fn bundle_signature_message(bundle_id: &str) -> String {
    format!("{BUNDLE_SIGNATURE_DOMAIN}{bundle_id}")
}

fn hybrid_signature_message(bundle_id: &str, ed25519_hex: &str, ml_dsa_65_hex: &str) -> String {
    format!("{BUNDLE_HYBRID_SIGNATURE_DOMAIN}{bundle_id}\n{ed25519_hex}\n{ml_dsa_65_hex}")
}

fn sign_bundle_id(
    bundle_id: &str,
    signing_key: &BundleSigningKey,
) -> Result<BundleSignature, CryptoSecError> {
    match signing_key {
        BundleSigningKey::Ed25519(key) => {
            let message = bundle_signature_message(bundle_id);
            let signature = key.sign(message.as_bytes());
            Ok(BundleSignature {
                algorithm: BUNDLE_SIGNATURE_ALGORITHM.to_string(),
                public_key: public_key_hex(&key.verifying_key()),
                signature: hex::encode(signature.to_bytes()),
                pq_public_key: None,
                pq_signature: None,
            })
        }
        BundleSigningKey::Hybrid(key) => {
            let ed25519_hex = public_key_hex(&key.public.ed25519);
            let ml_dsa_hex = key.public.ml_dsa_65_hex();
            let message = hybrid_signature_message(bundle_id, &ed25519_hex, &ml_dsa_hex);
            let ed25519_signature = key.ed25519.sign(message.as_bytes());
            let ml_dsa_signature = key
                .ml_dsa_65
                .try_sign_with_seed(
                    &ML_DSA_DETERMINISTIC_RND,
                    message.as_bytes(),
                    BUNDLE_ML_DSA_CONTEXT,
                )
                .map_err(|error| signature_error(format!("ML-DSA-65 signing failed: {error}")))?;
            // Check both halves before emitting, so a faulty signature never
            // leaves this function.
            let ml_dsa_public =
                parse_ml_dsa_65_public_key(&key.public.ml_dsa_65).map_err(signature_error)?;
            if !ml_dsa_public.verify(message.as_bytes(), &ml_dsa_signature, BUNDLE_ML_DSA_CONTEXT)
                || key
                    .public
                    .ed25519
                    .verify_strict(message.as_bytes(), &ed25519_signature)
                    .is_err()
            {
                return Err(signature_error(
                    "hybrid signature failed its own verification; refusing to write the bundle",
                ));
            }
            Ok(BundleSignature {
                algorithm: BUNDLE_HYBRID_SIGNATURE_ALGORITHM.to_string(),
                public_key: ed25519_hex,
                signature: hex::encode(ed25519_signature.to_bytes()),
                pq_public_key: Some(ml_dsa_hex),
                pq_signature: Some(hex::encode(ml_dsa_signature)),
            })
        }
    }
}

fn canonical_bundle_files(
    has_ai_review: bool,
    has_cbom: bool,
    has_dependencies: bool,
    has_economic_inputs: bool,
    has_test_results: bool,
    has_worker_result: bool,
) -> Vec<&'static str> {
    let mut files = Vec::new();
    if has_ai_review {
        files.push(AI_REVIEW_SIDECAR_FILE);
    }
    files.push("audit.json");
    if has_cbom {
        files.push(crate::CBOM_FILE);
    }
    if has_dependencies {
        files.push(DEPENDENCIES_SIDECAR_FILE);
    }
    if has_economic_inputs {
        files.push(ECONOMIC_INPUTS_SIDECAR_FILE);
    }
    files.extend([
        "findings.json",
        "findings.sarif",
        "report.html",
        "report.md",
    ]);
    if has_test_results {
        files.push(TEST_RESULTS_SIDECAR_FILE);
    }
    if has_worker_result {
        files.push(WORKER_RESULT_SIDECAR_FILE);
    }
    files
}

fn unsupported_schema_version(version: &str) -> CryptoSecError {
    bundle_error(format!(
        "unsupported bundle schema_version '{version}'; expected one of {}",
        SUPPORTED_BUNDLE_SCHEMA_VERSIONS.join(", ")
    ))
}

fn validate_bundle_manifest_shape(manifest: &BundleManifest) -> Result<(), CryptoSecError> {
    if !SUPPORTED_BUNDLE_SCHEMA_VERSIONS.contains(&manifest.schema_version.as_str()) {
        return Err(unsupported_schema_version(&manifest.schema_version));
    }
    for file in &manifest.files {
        if file.path.contains("..")
            || (!BUNDLE_ARTIFACT_FILES.contains(&file.path.as_str())
                && !BUNDLE_SIDECAR_FILES.contains(&file.path.as_str()))
        {
            return Err(bundle_error(format!(
                "bundle.json lists an unsafe or unexpected file path '{}'",
                file.path
            )));
        }
    }
    let has_dependencies = manifest
        .files
        .iter()
        .any(|file| file.path == DEPENDENCIES_SIDECAR_FILE);
    let has_economic_inputs = manifest
        .files
        .iter()
        .any(|file| file.path == ECONOMIC_INPUTS_SIDECAR_FILE);
    let has_test_results = manifest
        .files
        .iter()
        .any(|file| file.path == TEST_RESULTS_SIDECAR_FILE);
    let has_worker_result = manifest
        .files
        .iter()
        .any(|file| file.path == WORKER_RESULT_SIDECAR_FILE);
    let has_ai_review = manifest
        .files
        .iter()
        .any(|file| file.path == AI_REVIEW_SIDECAR_FILE);
    let has_cbom = manifest
        .files
        .iter()
        .any(|file| file.path == crate::CBOM_FILE);
    let expected_files = canonical_bundle_files(
        has_ai_review,
        has_cbom,
        has_dependencies,
        has_economic_inputs,
        has_test_results,
        has_worker_result,
    );
    if manifest.files.len() != expected_files.len()
        || manifest
            .files
            .iter()
            .zip(&expected_files)
            .any(|(file, expected)| file.path != *expected)
    {
        return Err(bundle_error(format!(
            "bundle files must be the canonical report artifacts [{}] (plus ai-review.json, cbom.json, dependencies.json, economic-inputs.json, test-results.json and/or worker-result.json when the audit has them) in order",
            BUNDLE_ARTIFACT_FILES.join(", ")
        )));
    }
    if let Some(signature) = &manifest.signature {
        let has_pq = signature.pq_public_key.is_some() || signature.pq_signature.is_some();
        let has_both_pq = signature.pq_public_key.is_some() && signature.pq_signature.is_some();
        let hybrid_allowed = manifest.schema_version != BUNDLE_SCHEMA_VERSION_V1_0;
        match signature.algorithm.as_str() {
            BUNDLE_SIGNATURE_ALGORITHM if !has_pq => {}
            BUNDLE_SIGNATURE_ALGORITHM => {
                return Err(bundle_error(
                    "an ed25519 bundle signature must not carry ML-DSA-65 fields",
                ));
            }
            BUNDLE_HYBRID_SIGNATURE_ALGORITHM if hybrid_allowed && has_both_pq => {}
            BUNDLE_HYBRID_SIGNATURE_ALGORITHM if hybrid_allowed => {
                return Err(bundle_error(
                    "a hybrid bundle signature needs both pq_public_key and pq_signature",
                ));
            }
            other => {
                return Err(bundle_error(format!(
                    "unsupported bundle signature algorithm '{other}' for schema_version '{}'",
                    manifest.schema_version
                )));
            }
        }
    }
    Ok(())
}

fn parse_bundle_manifest(bytes: &[u8]) -> Result<BundleManifest, CryptoSecError> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|error| bundle_error(format!("bundle.json is not JSON: {error}")))?;
    let schema = match value.get("schema_version").and_then(Value::as_str) {
        Some(BUNDLE_SCHEMA_VERSION) => CRYPTOSEC_BUNDLE_SCHEMA,
        Some(BUNDLE_SCHEMA_VERSION_V1_0) => LEGACY_BUNDLE_SCHEMA_V1_0,
        Some(other) => return Err(unsupported_schema_version(other)),
        None => {
            return Err(bundle_error(
                "bundle.json is missing a string schema_version",
            ))
        }
    };
    let errors = schema_errors(schema, &value)?;
    if !errors.is_empty() {
        return Err(bundle_error(format!(
            "bundle.json failed schema validation: {}",
            errors.join("; ")
        )));
    }
    let manifest: BundleManifest = serde_json::from_value(value)
        .map_err(|error| bundle_error(format!("bundle.json: {error}")))?;
    validate_bundle_manifest_shape(&manifest)?;
    Ok(manifest)
}

fn read_verified_audit_file(
    audit_dir: &Path,
    manifest: &AuditManifest,
    kind: &str,
    file: &str,
) -> Result<Vec<u8>, CryptoSecError> {
    let artifact = manifest
        .artifacts
        .iter()
        .find(|artifact| artifact.kind == kind && artifact.file == file)
        .ok_or_else(|| {
            CryptoSecError::InvalidAudit(format!(
                "audit.json is missing the {kind} artifact entry for {file}"
            ))
        })?;
    let path = audit_dir.join(file);
    let bytes = fs::read(&path).map_err(|error| io_error(&path, error))?;
    if sha256_hex(&bytes) != artifact.sha256 {
        return Err(CryptoSecError::InvalidAudit(format!(
            "{file} does not match the {kind} artifact digest in audit.json"
        )));
    }
    Ok(bytes)
}

fn encode_bundle_archive(entries: &[(&str, &[u8])]) -> Result<Vec<u8>, CryptoSecError> {
    let mut tar_bytes = Vec::new();
    {
        let mut builder = Builder::new(&mut tar_bytes);
        for &(name, data) in entries {
            let mut header = Header::new_gnu();
            header.set_entry_type(EntryType::Regular);
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            header
                .set_username("")
                .map_err(|error| bundle_error(format!("could not set tar username: {error}")))?;
            header
                .set_groupname("")
                .map_err(|error| bundle_error(format!("could not set tar groupname: {error}")))?;
            builder
                .append_data(&mut header, name, data)
                .map_err(|error| {
                    bundle_error(format!(
                        "could not append {name} to bundle archive: {error}"
                    ))
                })?;
        }
        builder
            .finish()
            .map_err(|error| bundle_error(format!("could not finish bundle archive: {error}")))?;
    }
    let encoder = GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(Vec::new(), Compression::new(6));
    let mut encoder: GzEncoder<Vec<u8>> = encoder;
    encoder
        .write_all(&tar_bytes)
        .map_err(|error| bundle_error(format!("could not compress bundle archive: {error}")))?;
    encoder
        .finish()
        .map_err(|error| bundle_error(format!("could not finish compressed bundle: {error}")))
}

/// Build a deterministic report bundle from a validated audit directory.
/// `signing_key` is optional; when present the bundle manifest carries an
/// Ed25519 signature over the domain-separated `bundle_id`. Use
/// [`build_bundle_with_key`] for hybrid Ed25519 + ML-DSA-65 signatures.
pub fn build_bundle(
    audit_dir: &Path,
    signing_key: Option<&SigningKey>,
) -> Result<BundleProduct, CryptoSecError> {
    let signing_key = signing_key.map(|key| BundleSigningKey::Ed25519(key.clone()));
    build_bundle_with_key(audit_dir, signing_key.as_ref())
}

/// Build a deterministic report bundle, optionally signed with an Ed25519 or
/// hybrid Ed25519 + ML-DSA-65 key. Both algorithms are deterministic, so the
/// same audit and key give a byte-identical archive.
pub fn build_bundle_with_key(
    audit_dir: &Path,
    signing_key: Option<&BundleSigningKey>,
) -> Result<BundleProduct, CryptoSecError> {
    let audit_path = audit_dir.join("audit.json");
    let audit_bytes = fs::read(&audit_path).map_err(|error| io_error(&audit_path, error))?;
    let audit = crate::parse_audit_manifest_bytes(&audit_bytes)?;
    let findings_bytes =
        read_verified_audit_file(audit_dir, &audit, "findings-json", "findings.json")?;
    let findings = crate::parse_audit_findings_bytes(&findings_bytes, &audit)?;
    let findings_sarif_bytes =
        read_verified_audit_file(audit_dir, &audit, "findings-sarif", "findings.sarif")?;
    let report_md_bytes =
        read_verified_audit_file(audit_dir, &audit, "report-markdown", "report.md")?;
    let report_html_bytes = render_html(&audit, &findings).into_bytes();
    let cbom_bytes = match audit
        .artifacts
        .iter()
        .find(|artifact| artifact.kind == crate::CBOM_KIND)
    {
        Some(artifact) => {
            let bytes =
                read_verified_audit_file(audit_dir, &audit, crate::CBOM_KIND, crate::CBOM_FILE)?;
            crate::check_cbom_bytes(&bytes, &artifact.sha256, &audit, &findings)
                .map_err(bundle_error)?;
            Some(bytes)
        }
        None => None,
    };
    let sidecar_files = crate::sidecars::load_verified_sidecar_files(audit_dir, &audit)
        .map_err(|error| bundle_error(format!("could not load audit sidecars: {error}")))?;
    let mut sidecar_map: BTreeMap<String, Vec<u8>> = sidecar_files.into_iter().collect();
    let dependencies_bytes = sidecar_map.remove(DEPENDENCIES_SIDECAR_FILE);
    let economic_inputs_bytes = sidecar_map.remove(ECONOMIC_INPUTS_SIDECAR_FILE);
    let test_results_bytes = sidecar_map.remove(TEST_RESULTS_SIDECAR_FILE);
    let worker_result_bytes = sidecar_map.remove(WORKER_RESULT_SIDECAR_FILE);
    let ai_review_bytes = sidecar_map.remove(AI_REVIEW_SIDECAR_FILE);

    let mut artifact_bytes: Vec<(&str, &[u8])> = Vec::new();
    if let Some(bytes) = &ai_review_bytes {
        artifact_bytes.push((AI_REVIEW_SIDECAR_FILE, bytes.as_slice()));
    }
    artifact_bytes.push(("audit.json", audit_bytes.as_slice()));
    if let Some(bytes) = &cbom_bytes {
        artifact_bytes.push((crate::CBOM_FILE, bytes.as_slice()));
    }
    if let Some(bytes) = &dependencies_bytes {
        artifact_bytes.push((DEPENDENCIES_SIDECAR_FILE, bytes.as_slice()));
    }
    if let Some(bytes) = &economic_inputs_bytes {
        artifact_bytes.push((ECONOMIC_INPUTS_SIDECAR_FILE, bytes.as_slice()));
    }
    artifact_bytes.push(("findings.json", findings_bytes.as_slice()));
    artifact_bytes.push(("findings.sarif", findings_sarif_bytes.as_slice()));
    artifact_bytes.push(("report.html", report_html_bytes.as_slice()));
    artifact_bytes.push(("report.md", report_md_bytes.as_slice()));
    if let Some(bytes) = &test_results_bytes {
        artifact_bytes.push((TEST_RESULTS_SIDECAR_FILE, bytes.as_slice()));
    }
    if let Some(bytes) = &worker_result_bytes {
        artifact_bytes.push((WORKER_RESULT_SIDECAR_FILE, bytes.as_slice()));
    }
    let files: Vec<BundleFile> = artifact_bytes
        .iter()
        .map(|(path, bytes)| BundleFile {
            path: (*path).to_string(),
            sha256: sha256_hex(bytes),
            size_bytes: bytes.len() as u64,
        })
        .collect();
    let producer = bundle_producer();
    let bundle_id = compute_bundle_id(
        BUNDLE_SCHEMA_VERSION,
        &producer,
        &audit.audit_id,
        &audit.snapshot_id,
        &files,
    )?;
    let signature = signing_key
        .map(|signing_key| sign_bundle_id(&bundle_id, signing_key))
        .transpose()?;
    let manifest = BundleManifest {
        schema_version: BUNDLE_SCHEMA_VERSION.to_string(),
        bundle_id,
        producer,
        audit_id: audit.audit_id.clone(),
        snapshot_id: audit.snapshot_id.clone(),
        files,
        signature,
    };
    let manifest_value = serde_json::to_value(&manifest)
        .map_err(|error| bundle_error(format!("could not serialize bundle.json: {error}")))?;
    let errors = schema_errors(CRYPTOSEC_BUNDLE_SCHEMA, &manifest_value)?;
    if !errors.is_empty() {
        return Err(bundle_error(format!(
            "generated bundle.json failed schema validation: {}",
            errors.join("; ")
        )));
    }
    let manifest_json = format!(
        "{}\n",
        serde_json::to_string_pretty(&manifest)
            .map_err(|error| bundle_error(format!("could not serialize bundle.json: {error}")))?
    );
    let mut archive_entries: Vec<(&str, &[u8])> = artifact_bytes.clone();
    archive_entries.push(("bundle.json", manifest_json.as_bytes()));
    archive_entries.sort_by(|left, right| left.0.cmp(right.0));
    let archive = encode_bundle_archive(&archive_entries)?;
    Ok(BundleProduct {
        manifest,
        manifest_json,
        archive,
    })
}

/// Write a bundle archive to a file, refusing to overwrite unless `force` is
/// set.
pub fn write_bundle_file(
    output_path: &Path,
    product: &BundleProduct,
    force: bool,
) -> Result<(), CryptoSecError> {
    if output_path.exists() {
        if output_path.is_dir() {
            return Err(CryptoSecError::OutputIsDirectory(
                output_path.display().to_string(),
            ));
        }
        if !force {
            return Err(CryptoSecError::OutputFileExists(
                output_path.display().to_string(),
            ));
        }
    }
    write_bytes_file(output_path, &product.archive)?;
    Ok(())
}

fn decode_bundle_archive(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, CryptoSecError> {
    if bytes.len() > MAX_BUNDLE_COMPRESSED_BYTES {
        return Err(bundle_error(format!(
            "bundle archive exceeds maximum compressed size of {MAX_BUNDLE_COMPRESSED_BYTES} bytes"
        )));
    }
    let decoder = GzDecoder::new(Cursor::new(bytes));
    let mut archive = Archive::new(decoder);
    let entries = archive
        .entries()
        .map_err(|error| bundle_error(format!("invalid bundle archive: {error}")))?;
    let mut files = BTreeMap::new();
    let mut total_uncompressed = 0u64;
    let mut entry_count = 0usize;
    for entry in entries {
        let entry = entry
            .map_err(|error| bundle_error(format!("invalid bundle archive entry: {error}")))?;
        entry_count += 1;
        if entry_count > MAX_BUNDLE_ENTRIES {
            return Err(bundle_error(format!(
                "bundle archive contains more than {MAX_BUNDLE_ENTRIES} entries"
            )));
        }
        let entry_type = entry.header().entry_type();
        if !entry_type.is_file() {
            return Err(bundle_error(format!(
                "bundle archive entry is not a regular file (type {entry_type:?})"
            )));
        }
        let path = {
            let raw_path = entry.path_bytes();
            let path = std::str::from_utf8(&raw_path)
                .map_err(|_| bundle_error("bundle archive contains a non-UTF-8 path"))?;
            path.to_string()
        };
        if !ARCHIVE_FILES.contains(&path.as_str()) && !BUNDLE_SIDECAR_FILES.contains(&path.as_str())
        {
            return Err(bundle_error(format!(
                "bundle archive contains an unsafe or unexpected path '{path}'"
            )));
        }
        if files.contains_key(&path) {
            return Err(bundle_error(format!(
                "bundle archive contains a duplicate path '{path}'"
            )));
        }
        let declared_size = entry.size();
        if declared_size > MAX_BUNDLE_ENTRY_BYTES {
            return Err(bundle_error(format!(
                "bundle archive entry '{path}' exceeds maximum size of {MAX_BUNDLE_ENTRY_BYTES} bytes"
            )));
        }
        total_uncompressed = total_uncompressed
            .checked_add(declared_size)
            .ok_or_else(|| bundle_error("bundle archive uncompressed size overflow"))?;
        if total_uncompressed > MAX_BUNDLE_UNCOMPRESSED_BYTES {
            return Err(bundle_error(format!(
                "bundle archive exceeds maximum uncompressed size of {MAX_BUNDLE_UNCOMPRESSED_BYTES} bytes"
            )));
        }
        let mut data = Vec::new();
        let mut limited = entry.take(declared_size.saturating_add(1));
        limited.read_to_end(&mut data).map_err(|error| {
            bundle_error(format!(
                "could not read bundle archive entry '{path}': {error}"
            ))
        })?;
        if data.len() as u64 != declared_size {
            return Err(bundle_error(format!(
                "bundle archive entry '{path}' is truncated"
            )));
        }
        files.insert(path, data);
    }
    for expected in ARCHIVE_FILES {
        if !files.contains_key(expected) {
            return Err(bundle_error(format!(
                "bundle archive is missing required file '{expected}'"
            )));
        }
    }
    Ok(files)
}

fn validate_bundled_audit(
    entries: &BTreeMap<String, Vec<u8>>,
    bundle: &BundleManifest,
) -> Result<(), CryptoSecError> {
    let audit_bytes = entries
        .get("audit.json")
        .ok_or_else(|| bundle_error("bundle archive is missing required file 'audit.json'"))?;
    let audit = crate::parse_audit_manifest_bytes(audit_bytes)
        .map_err(|error| bundle_error(format!("bundled audit.json is invalid: {error}")))?;
    if audit.audit_id != bundle.audit_id {
        return Err(bundle_error(format!(
            "bundle audit_id {} does not match audit.json audit_id {}",
            bundle.audit_id, audit.audit_id
        )));
    }
    if audit.snapshot_id != bundle.snapshot_id {
        return Err(bundle_error(format!(
            "bundle snapshot_id {} does not match audit.json snapshot_id {}",
            bundle.snapshot_id, audit.snapshot_id
        )));
    }
    for (kind, file) in [
        ("findings-json", "findings.json"),
        ("findings-sarif", "findings.sarif"),
        ("report-markdown", "report.md"),
    ] {
        let bytes = entries.get(file).ok_or_else(|| {
            bundle_error(format!("bundle archive is missing required file '{file}'"))
        })?;
        let artifact = audit
            .artifacts
            .iter()
            .find(|artifact| artifact.kind == kind && artifact.file == file)
            .ok_or_else(|| {
                bundle_error(format!(
                    "bundled audit.json is missing the {kind} artifact entry for {file}"
                ))
            })?;
        if artifact.sha256 != sha256_hex(bytes) {
            return Err(bundle_error(format!(
                "bundled '{file}' does not match the {kind} artifact digest in audit.json"
            )));
        }
    }
    let sidecar_checks = [
        (
            AI_REVIEW_SIDECAR_KIND,
            AI_REVIEW_SIDECAR_FILE,
            audit
                .sidecars
                .as_ref()
                .and_then(|sidecars| sidecars.ai_review.as_ref())
                .is_some(),
        ),
        (
            DEPENDENCIES_SIDECAR_KIND,
            DEPENDENCIES_SIDECAR_FILE,
            audit
                .sidecars
                .as_ref()
                .and_then(|sidecars| sidecars.dependencies.as_ref())
                .is_some(),
        ),
        (
            ECONOMIC_INPUTS_SIDECAR_KIND,
            ECONOMIC_INPUTS_SIDECAR_FILE,
            audit
                .sidecars
                .as_ref()
                .and_then(|sidecars| sidecars.economic_inputs.as_ref())
                .is_some(),
        ),
        (
            TEST_RESULTS_SIDECAR_KIND,
            TEST_RESULTS_SIDECAR_FILE,
            audit
                .sidecars
                .as_ref()
                .and_then(|sidecars| sidecars.test_results.as_ref())
                .is_some(),
        ),
        (
            WORKER_RESULT_SIDECAR_KIND,
            WORKER_RESULT_SIDECAR_FILE,
            audit
                .sidecars
                .as_ref()
                .and_then(|sidecars| sidecars.worker_result.as_ref())
                .is_some(),
        ),
    ];
    for (kind, file, declared) in sidecar_checks {
        let in_bundle = bundle.files.iter().any(|entry| entry.path == file);
        if declared != in_bundle {
            return Err(bundle_error(format!(
                "bundled audit.json {} the {kind} sidecar but bundle.json {} include '{file}'",
                if declared {
                    "declares"
                } else {
                    "does not declare"
                },
                if in_bundle { "does" } else { "does not" },
            )));
        }
        if declared {
            let bytes = entries.get(file).ok_or_else(|| {
                bundle_error(format!("bundle archive is missing required file '{file}'"))
            })?;
            let artifact = audit
                .artifacts
                .iter()
                .find(|artifact| artifact.kind == kind && artifact.file == file)
                .ok_or_else(|| {
                    bundle_error(format!(
                        "bundled audit.json is missing the {kind} artifact entry for {file}"
                    ))
                })?;
            if artifact.sha256 != sha256_hex(bytes) {
                return Err(bundle_error(format!(
                    "bundled '{file}' does not match the {kind} artifact digest in audit.json"
                )));
            }
            if kind == AI_REVIEW_SIDECAR_KIND {
                let declared = audit
                    .sidecars
                    .as_ref()
                    .and_then(|sidecars| sidecars.ai_review.as_ref())
                    .ok_or_else(|| bundle_error("bundled audit.json has no ai_review summary"))?;
                crate::sidecars::check_ai_review_matches(bytes, &audit, declared)
                    .map_err(|message| bundle_error(format!("bundled {message}")))?;
            } else if kind == DEPENDENCIES_SIDECAR_KIND {
                crate::sidecars::parse_dependencies_sidecar(bytes).map_err(|error| {
                    bundle_error(format!("bundled '{file}' is invalid: {error}"))
                })?;
            } else if kind == TEST_RESULTS_SIDECAR_KIND {
                crate::sidecars::parse_test_results_sidecar(bytes).map_err(|error| {
                    bundle_error(format!("bundled '{file}' is invalid: {error}"))
                })?;
            } else if kind == ECONOMIC_INPUTS_SIDECAR_KIND {
                let declared = audit
                    .sidecars
                    .as_ref()
                    .and_then(|sidecars| sidecars.economic_inputs.as_ref());
                let parsed =
                    crate::sidecars::parse_economic_inputs_sidecar(bytes, &audit.snapshot_id)
                        .map_err(|error| {
                            bundle_error(format!("bundled '{file}' is invalid: {error}"))
                        })?;
                if declared != Some(&parsed.info) {
                    return Err(bundle_error(format!(
                        "bundled '{file}' does not match the sidecars.economic_inputs summary in audit.json"
                    )));
                }
            } else {
                let declared = audit
                    .sidecars
                    .as_ref()
                    .and_then(|sidecars| sidecars.worker_result.as_ref());
                let audited_tree = declared
                    .filter(|info| info.matches_audited_tree)
                    .map(|info| info.repository_tree_sha256.as_str());
                let parsed = crate::sidecars::parse_worker_result_sidecar(bytes, audited_tree)
                    .map_err(|error| {
                        bundle_error(format!("bundled '{file}' is invalid: {error}"))
                    })?;
                if declared != Some(&parsed.info) {
                    return Err(bundle_error(format!(
                        "bundled '{file}' does not match the sidecars.worker_result summary in audit.json"
                    )));
                }
            }
        }
    }
    let findings_bytes = entries
        .get("findings.json")
        .ok_or_else(|| bundle_error("bundle archive is missing required file 'findings.json'"))?;
    let findings = crate::parse_audit_findings_bytes(findings_bytes, &audit)
        .map_err(|error| bundle_error(format!("bundled findings.json is invalid: {error}")))?;
    let declared_cbom = audit
        .artifacts
        .iter()
        .find(|artifact| artifact.kind == crate::CBOM_KIND);
    let bundled_cbom = bundle
        .files
        .iter()
        .any(|entry| entry.path == crate::CBOM_FILE);
    match (declared_cbom, bundled_cbom) {
        (Some(artifact), true) => {
            let bytes = entries.get(crate::CBOM_FILE).ok_or_else(|| {
                bundle_error(format!(
                    "bundle archive is missing required file '{}'",
                    crate::CBOM_FILE
                ))
            })?;
            crate::check_cbom_bytes(bytes, &artifact.sha256, &audit, &findings)
                .map_err(|message| bundle_error(format!("bundled {message}")))?;
        }
        (None, false) => {}
        (declared, _) => {
            return Err(bundle_error(format!(
                "bundled audit.json {} a {} artifact but bundle.json {} include '{}'",
                if declared.is_some() {
                    "declares"
                } else {
                    "does not declare"
                },
                crate::CBOM_KIND,
                if bundled_cbom { "does" } else { "does not" },
                crate::CBOM_FILE
            )));
        }
    }
    Ok(())
}

struct SignatureCheck {
    signed: bool,
    signature_verified: bool,
    signature_algorithm: Option<String>,
    post_quantum: bool,
    public_key: Option<String>,
    signer_key_id: Option<String>,
    trusted_public_key: bool,
    warnings: Vec<String>,
}

const UNAUTHENTICATED_SIGNER_WARNING: &str = "Signature verified against the public key embedded in bundle.json; supply a trusted public key file or trusted-keys file to authenticate signer identity.";
const POST_QUANTUM_REQUIRED: &str = "a post-quantum (ed25519+ml-dsa-65) signature is required";

fn verify_bundle_signature(
    manifest: &BundleManifest,
    options: &BundleVerifyOptions,
) -> Result<SignatureCheck, CryptoSecError> {
    let Some(signature) = &manifest.signature else {
        if !options.trusted_keys.is_empty() {
            return Err(signature_error(
                "bundle is unsigned but expected/trusted public keys were supplied",
            ));
        }
        if options.require_post_quantum {
            return Err(signature_error(format!(
                "bundle is unsigned but {POST_QUANTUM_REQUIRED}"
            )));
        }
        return Ok(SignatureCheck {
            signed: false,
            signature_verified: false,
            signature_algorithm: None,
            post_quantum: false,
            public_key: None,
            signer_key_id: None,
            trusted_public_key: false,
            warnings: vec![
                "Bundle is unsigned; artifact integrity is checked against bundle.json only and signer identity is not authenticated."
                    .to_string(),
            ],
        });
    };
    match signature.algorithm.as_str() {
        BUNDLE_SIGNATURE_ALGORITHM => verify_ed25519_bundle_signature(manifest, signature, options),
        BUNDLE_HYBRID_SIGNATURE_ALGORITHM => {
            verify_hybrid_bundle_signature(manifest, signature, options)
        }
        other => Err(signature_error(format!(
            "unsupported bundle signature algorithm '{other}'; expected '{BUNDLE_SIGNATURE_ALGORITHM}' or '{BUNDLE_HYBRID_SIGNATURE_ALGORITHM}'"
        ))),
    }
}

fn verify_ed25519_bundle_signature(
    manifest: &BundleManifest,
    signature: &BundleSignature,
    options: &BundleVerifyOptions,
) -> Result<SignatureCheck, CryptoSecError> {
    let public_key_bytes = decode_hex_32(&signature.public_key, "bundle signature public key")
        .map_err(signature_error)?;
    let verifying_key = VerifyingKey::from_bytes(&public_key_bytes).map_err(|_| {
        signature_error("bundle signature public key is not a valid Ed25519 public key")
    })?;
    let signer = BundlePublicKey::Ed25519(verifying_key);
    let signer_hex = public_key_hex(&verifying_key);
    let signer_key_id = signer.key_id();
    if signer.is_revoked(&options.revoked_key_ids) {
        return Err(signature_error(format!(
            "bundle signer key {signer_hex} ({signer_key_id}) is revoked; refusing to verify"
        )));
    }
    if options.require_post_quantum {
        return Err(signature_error(format!(
            "bundle has an Ed25519-only signature from {signer_key_id} but {POST_QUANTUM_REQUIRED}"
        )));
    }
    let trusted_keys = &options.trusted_keys;
    if !trusted_keys.is_empty() && !trusted_keys.contains(&signer) {
        let downgrade = trusted_keys.iter().any(|key| match key {
            BundlePublicKey::Hybrid(hybrid) => hybrid.ed25519.to_bytes() == public_key_bytes,
            BundlePublicKey::Ed25519(_) => false,
        });
        let message = if downgrade {
            format!(
                "bundle has an Ed25519-only signature from {signer_hex}, whose trusted key is hybrid; an Ed25519-only signature cannot stand in for a trusted ed25519+ml-dsa-65 key"
            )
        } else if let [BundlePublicKey::Ed25519(expected)] = trusted_keys.as_slice() {
            format!(
                "bundle signer public key {signer_hex} does not match expected public key {}",
                public_key_hex(expected)
            )
        } else {
            format!(
                "bundle signer public key {signer_hex} ({signer_key_id}) does not match expected public key set"
            )
        };
        return Err(signature_error(message));
    }
    let signature_bytes =
        decode_hex_64(&signature.signature, "bundle signature").map_err(signature_error)?;
    let parsed_signature = Signature::from_bytes(&signature_bytes);
    let message = bundle_signature_message(&manifest.bundle_id);
    verifying_key
        .verify_strict(message.as_bytes(), &parsed_signature)
        .map_err(|_| {
            signature_error(format!(
                "Ed25519 signature verification failed for {}",
                manifest.bundle_id
            ))
        })?;
    let trusted_key_supplied = !trusted_keys.is_empty();
    let warnings = if trusted_key_supplied {
        Vec::new()
    } else {
        vec![UNAUTHENTICATED_SIGNER_WARNING.to_string()]
    };
    Ok(SignatureCheck {
        signed: true,
        signature_verified: true,
        signature_algorithm: Some(BUNDLE_SIGNATURE_ALGORITHM.to_string()),
        post_quantum: false,
        public_key: Some(signature.public_key.clone()),
        signer_key_id: Some(signer_key_id),
        trusted_public_key: trusted_key_supplied,
        warnings,
    })
}

fn verify_hybrid_bundle_signature(
    manifest: &BundleManifest,
    signature: &BundleSignature,
    options: &BundleVerifyOptions,
) -> Result<SignatureCheck, CryptoSecError> {
    let (Some(pq_public_key), Some(pq_signature)) =
        (&signature.pq_public_key, &signature.pq_signature)
    else {
        return Err(signature_error(
            "hybrid bundle signature is missing its ML-DSA-65 half",
        ));
    };
    let ed25519_bytes = decode_hex_32(&signature.public_key, "bundle signature public key")
        .map_err(signature_error)?;
    let ed25519 = VerifyingKey::from_bytes(&ed25519_bytes).map_err(|_| {
        signature_error("bundle signature public key is not a valid Ed25519 public key")
    })?;
    let ml_dsa_bytes = decode_hex_exact(
        pq_public_key,
        ML_DSA_65_PUBLIC_KEY_BYTES,
        "bundle ML-DSA-65 public key",
    )
    .map_err(signature_error)?;
    let ml_dsa_public = parse_ml_dsa_65_public_key(&ml_dsa_bytes).map_err(signature_error)?;
    let hybrid = HybridPublicKey {
        ed25519,
        ml_dsa_65: ml_dsa_bytes,
    };
    let signer_key_id = hybrid.key_id();
    let ed25519_key_id = hybrid.ed25519_key_id();
    let signer = BundlePublicKey::Hybrid(hybrid);
    if signer.is_revoked(&options.revoked_key_ids) {
        let which = if options.revoked_key_ids.contains(&signer_key_id) {
            signer_key_id.clone()
        } else {
            format!("its Ed25519 half {ed25519_key_id}")
        };
        return Err(signature_error(format!(
            "bundle signer key {signer_key_id} is revoked ({which}); refusing to verify"
        )));
    }
    let trusted_keys = &options.trusted_keys;
    if !trusted_keys.is_empty() && !trusted_keys.contains(&signer) {
        let message = match trusted_keys.as_slice() {
            [expected] => format!(
                "bundle signer key {signer_key_id} does not match expected public key {}",
                expected.key_id()
            ),
            _ => {
                format!("bundle signer key {signer_key_id} does not match expected public key set")
            }
        };
        return Err(signature_error(message));
    }
    let message =
        hybrid_signature_message(&manifest.bundle_id, &signature.public_key, pq_public_key);
    let ed25519_signature_bytes =
        decode_hex_64(&signature.signature, "bundle signature").map_err(signature_error)?;
    ed25519
        .verify_strict(
            message.as_bytes(),
            &Signature::from_bytes(&ed25519_signature_bytes),
        )
        .map_err(|_| {
            signature_error(format!(
                "hybrid signature: Ed25519 half failed verification for {}",
                manifest.bundle_id
            ))
        })?;
    let ml_dsa_signature_bytes = decode_hex_exact(
        pq_signature,
        ML_DSA_65_SIGNATURE_BYTES,
        "bundle ML-DSA-65 signature",
    )
    .map_err(signature_error)?;
    let ml_dsa_signature: [u8; ML_DSA_65_SIGNATURE_BYTES] = ml_dsa_signature_bytes
        .as_slice()
        .try_into()
        .map_err(|_| signature_error("bundle ML-DSA-65 signature has the wrong length"))?;
    if !ml_dsa_public.verify(message.as_bytes(), &ml_dsa_signature, BUNDLE_ML_DSA_CONTEXT) {
        return Err(signature_error(format!(
            "hybrid signature: ML-DSA-65 half failed verification for {}",
            manifest.bundle_id
        )));
    }
    let trusted_key_supplied = !trusted_keys.is_empty();
    let warnings = if trusted_key_supplied {
        Vec::new()
    } else {
        vec![UNAUTHENTICATED_SIGNER_WARNING.to_string()]
    };
    Ok(SignatureCheck {
        signed: true,
        signature_verified: true,
        signature_algorithm: Some(BUNDLE_HYBRID_SIGNATURE_ALGORITHM.to_string()),
        post_quantum: true,
        public_key: Some(signature.public_key.clone()),
        signer_key_id: Some(signer_key_id),
        trusted_public_key: trusted_key_supplied,
        warnings,
    })
}

/// Verify a report bundle from raw `.tar.gz` bytes without extracting files to
/// disk. Checks archive safety/bounds, manifest schema, file digests/sizes,
/// audit/artifact consistency, recomputed `bundle_id`, signer revocation
/// (revocation wins over trust) and signature integrity.
pub fn verify_bundle_bytes_with_revocations(
    bytes: &[u8],
    trusted_keys: &[VerifyingKey],
    revoked_key_ids: &[String],
) -> Result<BundleVerification, CryptoSecError> {
    let options = BundleVerifyOptions {
        trusted_keys: trusted_keys
            .iter()
            .copied()
            .map(BundlePublicKey::Ed25519)
            .collect(),
        revoked_key_ids: revoked_key_ids.to_vec(),
        require_post_quantum: false,
    };
    verify_bundle_bytes_with_options(bytes, &options)
}

/// Verify a report bundle from raw `.tar.gz` bytes with Ed25519 and/or hybrid
/// trusted keys, a revocation list and an optional post-quantum requirement.
/// A hybrid signature counts only when both its Ed25519 and ML-DSA-65 halves
/// verify. Bundles of schema 1.0.0 and 1.1.0 are accepted.
pub fn verify_bundle_bytes_with_options(
    bytes: &[u8],
    options: &BundleVerifyOptions,
) -> Result<BundleVerification, CryptoSecError> {
    let entries = decode_bundle_archive(bytes)?;
    let manifest_bytes = entries
        .get("bundle.json")
        .ok_or_else(|| bundle_error("bundle archive is missing required file 'bundle.json'"))?;
    let manifest = parse_bundle_manifest(manifest_bytes)?;
    let mut expected_paths: BTreeSet<&str> = manifest
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    expected_paths.insert("bundle.json");
    let actual_paths: BTreeSet<&str> = entries.keys().map(String::as_str).collect();
    if actual_paths != expected_paths {
        return Err(bundle_error(
            "bundle archive entries do not match the file list declared in bundle.json",
        ));
    }
    for file in &manifest.files {
        let data = entries.get(&file.path).ok_or_else(|| {
            bundle_error(format!(
                "bundle archive is missing required file '{}'",
                file.path
            ))
        })?;
        if data.len() as u64 != file.size_bytes {
            return Err(bundle_error(format!(
                "bundled file '{}' size does not match bundle.json",
                file.path
            )));
        }
        if sha256_hex(data) != file.sha256 {
            return Err(bundle_error(format!(
                "bundled file '{}' SHA-256 does not match bundle.json",
                file.path
            )));
        }
    }
    let recomputed_id = compute_bundle_id(
        &manifest.schema_version,
        &manifest.producer,
        &manifest.audit_id,
        &manifest.snapshot_id,
        &manifest.files,
    )?;
    if recomputed_id != manifest.bundle_id {
        return Err(bundle_error(format!(
            "bundle_id mismatch: bundle.json declares {} but contents hash to {}",
            manifest.bundle_id, recomputed_id
        )));
    }
    validate_bundled_audit(&entries, &manifest)?;
    let signature = verify_bundle_signature(&manifest, options)?;
    Ok(BundleVerification {
        schema_version: manifest.schema_version.clone(),
        bundle_id: manifest.bundle_id.clone(),
        audit_id: manifest.audit_id.clone(),
        snapshot_id: manifest.snapshot_id.clone(),
        archive_sha256: sha256_hex(bytes),
        files: manifest
            .files
            .iter()
            .map(|file| file.path.clone())
            .collect(),
        signed: signature.signed,
        signature_verified: signature.signature_verified,
        signature_algorithm: signature.signature_algorithm,
        post_quantum: signature.post_quantum,
        public_key: signature.public_key,
        signer_key_id: signature.signer_key_id,
        trusted_public_key: signature.trusted_public_key,
        warnings: signature.warnings,
    })
}

/// Verify a report bundle from raw bytes, accepting any key in `trusted_keys`
/// as authenticated signer and rejecting any signer whose derived key ID is in
/// `revoked_key_ids` (revocation wins even when the key is also trusted).
pub fn verify_bundle_bytes_with_trusted_keys(
    bytes: &[u8],
    trusted_keys: &[VerifyingKey],
) -> Result<BundleVerification, CryptoSecError> {
    verify_bundle_bytes_with_revocations(bytes, trusted_keys, &[])
}

/// Verify a bundle and require its signer to be one of `expected_public_key`
/// when supplied.
pub fn verify_bundle_bytes(
    bytes: &[u8],
    expected_public_key: Option<&VerifyingKey>,
) -> Result<BundleVerification, CryptoSecError> {
    match expected_public_key {
        Some(key) => verify_bundle_bytes_with_trusted_keys(bytes, std::slice::from_ref(key)),
        None => verify_bundle_bytes_with_trusted_keys(bytes, &[]),
    }
}

/// Read a bounded bundle file and verify it with trusted keys, rejecting
/// revoked signer key IDs.
pub fn verify_bundle_file_with_revocations(
    bundle_path: &Path,
    trusted_keys: &[VerifyingKey],
    revoked_key_ids: &[String],
) -> Result<BundleVerification, CryptoSecError> {
    let options = BundleVerifyOptions {
        trusted_keys: trusted_keys
            .iter()
            .copied()
            .map(BundlePublicKey::Ed25519)
            .collect(),
        revoked_key_ids: revoked_key_ids.to_vec(),
        require_post_quantum: false,
    };
    verify_bundle_file_with_options(bundle_path, &options)
}

/// Read a bounded bundle file and verify it with [`BundleVerifyOptions`].
pub fn verify_bundle_file_with_options(
    bundle_path: &Path,
    options: &BundleVerifyOptions,
) -> Result<BundleVerification, CryptoSecError> {
    let file = fs::File::open(bundle_path).map_err(|error| io_error(bundle_path, error))?;
    let metadata = file
        .metadata()
        .map_err(|error| io_error(bundle_path, error))?;
    if metadata.len() > MAX_BUNDLE_COMPRESSED_BYTES as u64 {
        return Err(bundle_error(format!(
            "bundle archive exceeds maximum compressed size of {MAX_BUNDLE_COMPRESSED_BYTES} bytes"
        )));
    }
    let mut bytes = Vec::new();
    let mut limited = file.take(MAX_BUNDLE_COMPRESSED_BYTES as u64 + 1);
    limited
        .read_to_end(&mut bytes)
        .map_err(|error| io_error(bundle_path, error))?;
    if bytes.len() > MAX_BUNDLE_COMPRESSED_BYTES {
        return Err(bundle_error(format!(
            "bundle archive exceeds maximum compressed size of {MAX_BUNDLE_COMPRESSED_BYTES} bytes"
        )));
    }
    verify_bundle_bytes_with_options(&bytes, options)
}

/// Read a bounded bundle file and verify it, accepting any key in
/// `trusted_keys` as authenticated signer (or requiring no signature when the
/// set is empty).
pub fn verify_bundle_file_with_trusted_keys(
    bundle_path: &Path,
    trusted_keys: &[VerifyingKey],
) -> Result<BundleVerification, CryptoSecError> {
    verify_bundle_file_with_revocations(bundle_path, trusted_keys, &[])
}

/// Read a bounded bundle file and verify it against an optional expected
/// public key.
pub fn verify_bundle_file(
    bundle_path: &Path,
    expected_public_key: Option<&VerifyingKey>,
) -> Result<BundleVerification, CryptoSecError> {
    match expected_public_key {
        Some(key) => verify_bundle_file_with_trusted_keys(bundle_path, std::slice::from_ref(key)),
        None => verify_bundle_file_with_trusted_keys(bundle_path, &[]),
    }
}
