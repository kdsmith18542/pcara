//! Deterministic, optionally Ed25519-signed CryptoSec report bundles.
//!
//! A bundle is a bounded, deterministic `.tar.gz` archive containing the
//! validated audit artifacts (`audit.json`, `findings.json`, `findings.sarif`,
//! `report.md`), a freshly rendered offline HTML report (`report.html`) and a
//! `bundle.json` manifest. The manifest's `bundle_id` commits to the audit
//! identity and the SHA-256/size of every report artifact. An optional Ed25519
//! signature signs a domain-separated `bundle_id`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::{Compression, GzBuilder};
use pcara_export::{schema_errors, write_bytes_file, CRYPTOSEC_BUNDLE_SCHEMA};
use pcara_semantic::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tar::{Archive, Builder, EntryType, Header};

use crate::{
    io_error, render_html, AuditManifest, CryptoSecError, CRYPTOSEC_PRODUCT,
    DEPENDENCIES_SIDECAR_FILE, DEPENDENCIES_SIDECAR_KIND, TEST_RESULTS_SIDECAR_FILE,
    TEST_RESULTS_SIDECAR_KIND,
};

pub const BUNDLE_SCHEMA_VERSION: &str = "1.0.0";
pub const BUNDLE_SIGNATURE_ALGORITHM: &str = "ed25519";
/// Domain separator prepended to `bundle_id` before signing/verifying.
pub const BUNDLE_SIGNATURE_DOMAIN: &str = "cryptosec-bundle-v1\n";

/// Canonical report artifact list contained in every bundle manifest.
pub const BUNDLE_ARTIFACT_FILES: [&str; 5] = [
    "audit.json",
    "findings.json",
    "findings.sarif",
    "report.html",
    "report.md",
];

/// Optional sidecar files a bundle also contains when the audit declares them.
pub const BUNDLE_SIDECAR_FILES: [&str; 2] = [DEPENDENCIES_SIDECAR_FILE, TEST_RESULTS_SIDECAR_FILE];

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
const MAX_KEY_FILE_BYTES: usize = 4096;
const MAX_TRUSTED_KEYS_FILE_BYTES: usize = 64 * 1024;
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
    pub public_key: String,
    pub signature: String,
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
    pub public_key: Option<String>,
    pub signer_key_id: Option<String>,
    pub trusted_public_key: bool,
    pub warnings: Vec<String>,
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
    let key = parse_public_key_hex(line).map_err(|error| error.to_string())?;
    Ok(public_key_id(&key))
}

/// Parse a revoked-keys text file: blank lines and `#` comments are ignored;
/// each remaining line must be either one Ed25519 public key (64 hex
/// characters) or a derived key ID (`key:sha256:` plus 64 hex characters).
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
    let mut bytes = read_key_file(path)?;
    let parsed = parse_signing_key_bytes(&bytes);
    bytes.fill(0);
    parsed
}

/// Load a verifying key from a file containing 64 hex characters (32 bytes).
pub fn load_public_key_file(path: &Path) -> Result<VerifyingKey, CryptoSecError> {
    let bytes = read_key_file(path)?;
    parse_public_key_bytes(&bytes)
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
    producer: &BundleProducer,
    audit_id: &str,
    snapshot_id: &str,
    files: &[BundleFile],
) -> Result<String, CryptoSecError> {
    let payload = BundleIdPayload {
        schema_version: BUNDLE_SCHEMA_VERSION,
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

fn canonical_bundle_files(has_dependencies: bool, has_test_results: bool) -> Vec<&'static str> {
    let mut files = vec!["audit.json"];
    if has_dependencies {
        files.push(DEPENDENCIES_SIDECAR_FILE);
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
    files
}

fn validate_bundle_manifest_shape(manifest: &BundleManifest) -> Result<(), CryptoSecError> {
    if manifest.schema_version != BUNDLE_SCHEMA_VERSION {
        return Err(bundle_error(format!(
            "unsupported bundle schema_version '{}'; expected '{BUNDLE_SCHEMA_VERSION}'",
            manifest.schema_version
        )));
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
    let has_test_results = manifest
        .files
        .iter()
        .any(|file| file.path == TEST_RESULTS_SIDECAR_FILE);
    let expected_files = canonical_bundle_files(has_dependencies, has_test_results);
    if manifest.files.len() != expected_files.len()
        || manifest
            .files
            .iter()
            .zip(&expected_files)
            .any(|(file, expected)| file.path != *expected)
    {
        return Err(bundle_error(format!(
            "bundle files must be the canonical report artifacts [{}] (plus dependencies.json and/or test-results.json when attached) in order",
            BUNDLE_ARTIFACT_FILES.join(", ")
        )));
    }
    if let Some(signature) = &manifest.signature {
        if signature.algorithm != BUNDLE_SIGNATURE_ALGORITHM {
            return Err(bundle_error(format!(
                "unsupported bundle signature algorithm '{}'; expected '{BUNDLE_SIGNATURE_ALGORITHM}'",
                signature.algorithm
            )));
        }
    }
    Ok(())
}

fn parse_bundle_manifest(bytes: &[u8]) -> Result<BundleManifest, CryptoSecError> {
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|error| bundle_error(format!("bundle.json is not JSON: {error}")))?;
    let errors = schema_errors(CRYPTOSEC_BUNDLE_SCHEMA, &value)?;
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
/// Ed25519 signature over the domain-separated `bundle_id`.
pub fn build_bundle(
    audit_dir: &Path,
    signing_key: Option<&SigningKey>,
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
    let sidecar_files = crate::sidecars::load_verified_sidecar_files(audit_dir, &audit)
        .map_err(|error| bundle_error(format!("could not load audit sidecars: {error}")))?;
    let mut sidecar_map: BTreeMap<String, Vec<u8>> = sidecar_files.into_iter().collect();
    let dependencies_bytes = sidecar_map.remove(DEPENDENCIES_SIDECAR_FILE);
    let test_results_bytes = sidecar_map.remove(TEST_RESULTS_SIDECAR_FILE);

    let mut artifact_bytes: Vec<(&str, &[u8])> = Vec::new();
    artifact_bytes.push(("audit.json", audit_bytes.as_slice()));
    if let Some(bytes) = &dependencies_bytes {
        artifact_bytes.push((DEPENDENCIES_SIDECAR_FILE, bytes.as_slice()));
    }
    artifact_bytes.push(("findings.json", findings_bytes.as_slice()));
    artifact_bytes.push(("findings.sarif", findings_sarif_bytes.as_slice()));
    artifact_bytes.push(("report.html", report_html_bytes.as_slice()));
    artifact_bytes.push(("report.md", report_md_bytes.as_slice()));
    if let Some(bytes) = &test_results_bytes {
        artifact_bytes.push((TEST_RESULTS_SIDECAR_FILE, bytes.as_slice()));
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
    let bundle_id = compute_bundle_id(&producer, &audit.audit_id, &audit.snapshot_id, &files)?;
    let signature = signing_key.map(|signing_key| {
        let message = bundle_signature_message(&bundle_id);
        let signature = signing_key.sign(message.as_bytes());
        BundleSignature {
            algorithm: BUNDLE_SIGNATURE_ALGORITHM.to_string(),
            public_key: hex::encode(signing_key.verifying_key().to_bytes()),
            signature: hex::encode(signature.to_bytes()),
        }
    });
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
            DEPENDENCIES_SIDECAR_KIND,
            DEPENDENCIES_SIDECAR_FILE,
            audit
                .sidecars
                .as_ref()
                .and_then(|sidecars| sidecars.dependencies.as_ref())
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
            if kind == DEPENDENCIES_SIDECAR_KIND {
                crate::sidecars::parse_dependencies_sidecar(bytes).map_err(|error| {
                    bundle_error(format!("bundled '{file}' is invalid: {error}"))
                })?;
            } else {
                crate::sidecars::parse_test_results_sidecar(bytes).map_err(|error| {
                    bundle_error(format!("bundled '{file}' is invalid: {error}"))
                })?;
            }
        }
    }
    let findings_bytes = entries
        .get("findings.json")
        .ok_or_else(|| bundle_error("bundle archive is missing required file 'findings.json'"))?;
    crate::parse_audit_findings_bytes(findings_bytes, &audit)
        .map_err(|error| bundle_error(format!("bundled findings.json is invalid: {error}")))?;
    Ok(())
}

struct SignatureCheck {
    signed: bool,
    signature_verified: bool,
    public_key: Option<String>,
    signer_key_id: Option<String>,
    trusted_public_key: bool,
    warnings: Vec<String>,
}

fn verify_bundle_signature(
    manifest: &BundleManifest,
    trusted_keys: &[VerifyingKey],
    revoked_key_ids: &[String],
) -> Result<SignatureCheck, CryptoSecError> {
    let Some(signature) = &manifest.signature else {
        if !trusted_keys.is_empty() {
            return Err(signature_error(
                "bundle is unsigned but expected/trusted public keys were supplied",
            ));
        }
        return Ok(SignatureCheck {
            signed: false,
            signature_verified: false,
            public_key: None,
            signer_key_id: None,
            trusted_public_key: false,
            warnings: vec![
                "Bundle is unsigned; artifact integrity is checked against bundle.json only and signer identity is not authenticated."
                    .to_string(),
            ],
        });
    };
    if signature.algorithm != BUNDLE_SIGNATURE_ALGORITHM {
        return Err(signature_error(format!(
            "unsupported bundle signature algorithm '{}'; expected '{BUNDLE_SIGNATURE_ALGORITHM}'",
            signature.algorithm
        )));
    }
    let public_key_bytes = decode_hex_32(&signature.public_key, "bundle signature public key")
        .map_err(signature_error)?;
    let verifying_key = VerifyingKey::from_bytes(&public_key_bytes).map_err(|_| {
        signature_error("bundle signature public key is not a valid Ed25519 public key")
    })?;
    let signer_hex = public_key_hex(&verifying_key);
    let signer_key_id = public_key_id(&verifying_key);
    if revoked_key_ids
        .iter()
        .any(|revoked| revoked == &signer_key_id)
    {
        return Err(signature_error(format!(
            "bundle signer key {signer_hex} ({signer_key_id}) is revoked; refusing to verify"
        )));
    }
    if !trusted_keys.is_empty()
        && !trusted_keys
            .iter()
            .any(|key| key.to_bytes() == public_key_bytes)
    {
        let message = if trusted_keys.len() == 1 {
            format!(
                "bundle signer public key {signer_hex} does not match expected public key {}",
                public_key_hex(&trusted_keys[0])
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
        vec![
            "Signature verified against the public key embedded in bundle.json; supply a trusted public key file or trusted-keys file to authenticate signer identity."
                .to_string(),
        ]
    };
    Ok(SignatureCheck {
        signed: true,
        signature_verified: true,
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
    let signature = verify_bundle_signature(&manifest, trusted_keys, revoked_key_ids)?;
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
    verify_bundle_bytes_with_revocations(&bytes, trusted_keys, revoked_key_ids)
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
