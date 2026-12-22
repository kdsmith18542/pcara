//! Hybrid Ed25519 + ML-DSA-65 report-bundle signing (ADR-0023).

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use flate2::{Compression, GzBuilder};
use pcara_core::{scan, ScanConfig};
use pcara_cryptosec::{
    build_audit, build_bundle, build_bundle_with_key, generate_hybrid_keypair_files,
    generate_keypair_files, load_bundle_public_key_file, load_bundle_signing_key_file,
    load_public_key_file, load_trusted_bundle_keys_file, parse_bundle_public_key_text,
    parse_bundle_signing_key_bytes, parse_revoked_keys_bytes, parse_trusted_bundle_keys_bytes,
    public_key_hex, public_key_id, verify_bundle_bytes, verify_bundle_bytes_with_options,
    verify_bundle_file_with_options, write_audit, BundlePublicKey, BundleSigningKey,
    BundleVerifyOptions, CryptoSecError, HybridSigningKey, SigningKey,
    BUNDLE_HYBRID_SIGNATURE_ALGORITHM, BUNDLE_SCHEMA_VERSION, BUNDLE_SCHEMA_VERSION_V1_0,
    HYBRID_KEY_PREFIX, ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_65_SIGNATURE_BYTES,
};
use pcara_export::{schema_errors, CRYPTOSEC_BUNDLE_SCHEMA};
use serde_json::Value;
use tempfile::tempdir;

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
        .canonicalize()
        .expect("fixture exists")
}

fn build_fixture_audit_dir(parent: &Path) -> PathBuf {
    let root = fixture_path("cryptosec-evm-basic");
    let scan_result = scan(&root, &ScanConfig::default()).expect("fixture scan");
    let product = build_audit(&root, &scan_result.snapshot, scan_result.partial, &[])
        .expect("fixture audit builds");
    let audit_dir = parent.join("audit");
    write_audit(&audit_dir, &product, true).expect("fixture audit writes");
    audit_dir
}

fn hybrid_key(ed25519_seed: u8, ml_dsa_seed: u8) -> BundleSigningKey {
    HybridSigningKey::from_seeds(&[ed25519_seed; 32], &[ml_dsa_seed; 32]).into()
}

fn options(trusted: Vec<BundlePublicKey>) -> BundleVerifyOptions {
    BundleVerifyOptions {
        trusted_keys: trusted,
        ..BundleVerifyOptions::default()
    }
}

fn read_archive(archive: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let mut entries = BTreeMap::new();
    let mut tar = tar::Archive::new(GzDecoder::new(archive));
    for entry in tar.entries().expect("entries") {
        let mut entry = entry.expect("entry");
        let path = entry.path().expect("path").to_string_lossy().into_owned();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).expect("read entry");
        entries.insert(path, data);
    }
    entries
}

/// Rewrite `bundle.json` inside a bundle archive, leaving every other member
/// untouched, to simulate an attacker editing the manifest.
fn rewrite_manifest(archive: &[u8], edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut entries = read_archive(archive);
    let mut manifest: Value = serde_json::from_slice(&entries["bundle.json"]).expect("bundle.json");
    edit(&mut manifest);
    entries.insert(
        "bundle.json".to_string(),
        serde_json::to_vec_pretty(&manifest).expect("serialize manifest"),
    );
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        for (name, data) in &entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_mtime(0);
            builder
                .append_data(&mut header, name, data.as_slice())
                .expect("append");
        }
        builder.finish().expect("finish tar");
    }
    let mut encoder = GzBuilder::new()
        .mtime(0)
        .write(Vec::new(), Compression::new(6));
    encoder.write_all(&tar_bytes).expect("gzip");
    encoder.finish().expect("finish gzip")
}

fn flip_hex_char(value: &mut Value, field: &str) {
    let text = value["signature"][field]
        .as_str()
        .expect("hex field")
        .to_string();
    let mut bytes = text.into_bytes();
    bytes[10] = if bytes[10] == b'0' { b'1' } else { b'0' };
    value["signature"][field] = Value::String(String::from_utf8(bytes).expect("utf8"));
}

fn signature_message(error: CryptoSecError) -> String {
    match error {
        CryptoSecError::InvalidSignature(message) => message,
        other => panic!("expected InvalidSignature, got {other:?}"),
    }
}

#[test]
fn hybrid_keygen_writes_parseable_keys_without_leaking_secrets() {
    let temp = tempdir().expect("temp dir");
    let private_path = temp.path().join("keys/hybrid.key");
    let public_path = temp.path().join("keys/hybrid.pub");
    let generated =
        generate_hybrid_keypair_files(&private_path, &public_path, false).expect("hybrid keygen");
    assert_eq!(generated.algorithm, BUNDLE_HYBRID_SIGNATURE_ALGORITHM);
    assert!(generated.public_key.starts_with(HYBRID_KEY_PREFIX));
    assert_eq!(
        generated.public_key.len(),
        HYBRID_KEY_PREFIX.len() + 64 + 1 + ML_DSA_65_PUBLIC_KEY_BYTES * 2
    );
    assert!(generated.key_id.starts_with("key:sha256:"));

    let private_text = fs::read_to_string(&private_path).expect("private key");
    assert!(private_text.starts_with(HYBRID_KEY_PREFIX));
    assert_eq!(
        private_text.trim().len(),
        HYBRID_KEY_PREFIX.len() + 64 + 1 + 64
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&private_path)
            .expect("private metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let public = load_bundle_public_key_file(&public_path).expect("hybrid public key loads");
    assert!(public.is_post_quantum());
    assert_eq!(public.key_id(), generated.key_id);
    assert_eq!(public.to_text(), generated.public_key);
    let BundlePublicKey::Hybrid(hybrid_public) = &public else {
        panic!("expected a hybrid public key");
    };
    // The hybrid key ID differs from the key ID of its Ed25519 half.
    assert_ne!(hybrid_public.key_id(), hybrid_public.ed25519_key_id());
    assert_eq!(
        hybrid_public.ed25519_key_id(),
        public_key_id(hybrid_public.ed25519())
    );

    let signing = load_bundle_signing_key_file(&private_path).expect("hybrid signing key loads");
    assert_eq!(signing.algorithm(), BUNDLE_HYBRID_SIGNATURE_ALGORITHM);
    assert_eq!(signing.public_key(), public);
    let debug = format!("{signing:?}");
    let seeds = private_text.trim().trim_start_matches(HYBRID_KEY_PREFIX);
    for seed in seeds.split(':') {
        assert!(!debug.contains(seed), "Debug output must not leak seeds");
    }

    // Existing paths are refused without --force, like Ed25519 keygen.
    assert!(matches!(
        generate_hybrid_keypair_files(&private_path, &public_path, false),
        Err(CryptoSecError::OutputFileExists(_))
    ));
    generate_hybrid_keypair_files(&private_path, &public_path, true).expect("forced keygen");
    assert_ne!(
        fs::read_to_string(&private_path).expect("new private key"),
        private_text
    );
}

#[test]
fn hybrid_key_parsing_rejects_malformed_text() {
    let BundlePublicKey::Hybrid(good) = hybrid_key(1, 2).public_key() else {
        panic!("hybrid");
    };
    let text = good.to_text();
    assert!(parse_bundle_public_key_text(&text).is_ok());
    let (ed25519_part, ml_dsa_part) = text
        .trim_start_matches(HYBRID_KEY_PREFIX)
        .split_once(':')
        .expect("two halves");
    for bad in [
        format!("{HYBRID_KEY_PREFIX}{ed25519_part}"),
        format!("{HYBRID_KEY_PREFIX}{ed25519_part}:{}", &ml_dsa_part[2..]),
        format!("{HYBRID_KEY_PREFIX}{ed25519_part}:{}zz", &ml_dsa_part[2..]),
        format!("{HYBRID_KEY_PREFIX}{}:{ml_dsa_part}", &ed25519_part[2..]),
        format!("ed25519+ml-dsa-87:{ed25519_part}:{ml_dsa_part}"),
    ] {
        assert!(
            matches!(
                parse_bundle_public_key_text(&bad),
                Err(CryptoSecError::InvalidKey(_))
            ),
            "must reject {}",
            &bad[..40]
        );
    }
    for bad in [
        format!("{HYBRID_KEY_PREFIX}{}", "11".repeat(32)),
        format!("{HYBRID_KEY_PREFIX}{}:{}", "11".repeat(32), "22".repeat(31)),
        format!("{HYBRID_KEY_PREFIX}{}:{}", "1".repeat(64), "x".repeat(64)),
    ] {
        assert!(matches!(
            parse_bundle_signing_key_bytes(bad.as_bytes()),
            Err(CryptoSecError::InvalidKey(_))
        ));
    }
    // A plain Ed25519 private key still parses as Ed25519.
    let ed25519 = parse_bundle_signing_key_bytes("11".repeat(32).as_bytes()).expect("ed25519");
    assert_eq!(ed25519.algorithm(), "ed25519");
}

#[test]
fn hybrid_bundles_are_deterministic_and_verify_with_both_halves() {
    let temp = tempdir().expect("temp dir");
    let audit_dir = build_fixture_audit_dir(temp.path());
    let key = hybrid_key(3, 4);
    let first = build_bundle_with_key(&audit_dir, Some(&key)).expect("hybrid bundle");
    let second = build_bundle_with_key(&audit_dir, Some(&key)).expect("hybrid bundle again");
    assert_eq!(
        first.archive, second.archive,
        "hybrid bundles are byte-identical"
    );
    assert_eq!(first.manifest.schema_version, BUNDLE_SCHEMA_VERSION);

    let signature = first.manifest.signature.as_ref().expect("signed");
    assert_eq!(signature.algorithm, BUNDLE_HYBRID_SIGNATURE_ALGORITHM);
    assert_eq!(signature.signature.len(), 128);
    assert_eq!(
        signature.pq_public_key.as_deref().map(str::len),
        Some(ML_DSA_65_PUBLIC_KEY_BYTES * 2)
    );
    assert_eq!(
        signature.pq_signature.as_deref().map(str::len),
        Some(ML_DSA_65_SIGNATURE_BYTES * 2)
    );
    let manifest_value: Value = serde_json::from_str(&first.manifest_json).expect("manifest");
    assert!(schema_errors(CRYPTOSEC_BUNDLE_SCHEMA, &manifest_value)
        .expect("schema compiles")
        .is_empty());

    // Embedded-key check only: verified, post-quantum, signer not authenticated.
    let embedded = verify_bundle_bytes_with_options(&first.archive, &options(Vec::new()))
        .expect("hybrid bundle verifies");
    assert!(embedded.signed && embedded.signature_verified && embedded.post_quantum);
    assert_eq!(
        embedded.signature_algorithm.as_deref(),
        Some(BUNDLE_HYBRID_SIGNATURE_ALGORITHM)
    );
    assert_eq!(embedded.signer_key_id, Some(key.key_id()));
    assert!(!embedded.trusted_public_key);
    assert_eq!(embedded.warnings.len(), 1);

    // Trusted hybrid key plus the post-quantum requirement.
    let trusted = BundleVerifyOptions {
        trusted_keys: vec![key.public_key()],
        revoked_key_ids: Vec::new(),
        require_post_quantum: true,
    };
    let authenticated =
        verify_bundle_bytes_with_options(&first.archive, &trusted).expect("trusted hybrid");
    assert!(authenticated.trusted_public_key && authenticated.post_quantum);
    assert!(authenticated.warnings.is_empty());

    // The older API, which only knows Ed25519 keys, also verifies hybrid
    // bundles by their embedded key.
    assert!(
        verify_bundle_bytes(&first.archive, None)
            .expect("legacy entry point")
            .post_quantum
    );

    // A different hybrid key, or a trusted Ed25519 key, does not authenticate it.
    let other = hybrid_key(5, 6);
    let message = signature_message(
        verify_bundle_bytes_with_options(&first.archive, &options(vec![other.public_key()]))
            .expect_err("other hybrid key rejected"),
    );
    assert!(message.contains("does not match expected public key"));
    let BundlePublicKey::Hybrid(hybrid_public) = key.public_key() else {
        panic!("hybrid");
    };
    let ed25519_half = BundlePublicKey::Ed25519(*hybrid_public.ed25519());
    assert!(
        verify_bundle_bytes_with_options(&first.archive, &options(vec![ed25519_half])).is_err(),
        "an Ed25519 trusted key must not authenticate a hybrid signer"
    );

    // File entry point.
    let bundle_path = temp.path().join("hybrid.tar.gz");
    fs::write(&bundle_path, &first.archive).expect("write bundle");
    assert!(
        verify_bundle_file_with_options(&bundle_path, &trusted)
            .expect("file verify")
            .post_quantum
    );
}

#[test]
fn tampering_with_either_half_or_downgrading_is_rejected() {
    let temp = tempdir().expect("temp dir");
    let audit_dir = build_fixture_audit_dir(temp.path());
    let key = hybrid_key(7, 8);
    let bundle = build_bundle_with_key(&audit_dir, Some(&key)).expect("hybrid bundle");
    let no_trust = options(Vec::new());

    let bad_ml_dsa = rewrite_manifest(&bundle.archive, |value| {
        flip_hex_char(value, "pq_signature")
    });
    let message = signature_message(
        verify_bundle_bytes_with_options(&bad_ml_dsa, &no_trust).expect_err("bad ML-DSA"),
    );
    assert!(message.contains("ML-DSA-65 half failed"), "{message}");

    let bad_ed25519 = rewrite_manifest(&bundle.archive, |value| flip_hex_char(value, "signature"));
    let message = signature_message(
        verify_bundle_bytes_with_options(&bad_ed25519, &no_trust).expect_err("bad Ed25519"),
    );
    assert!(message.contains("Ed25519 half failed"), "{message}");

    // Swapping in another key's ML-DSA half (with its own valid signature over
    // a different payload) breaks the Ed25519 half, which binds both keys.
    let other = build_bundle_with_key(&audit_dir, Some(&hybrid_key(7, 9))).expect("other");
    let other_signature = other.manifest.signature.clone().expect("other signature");
    let mixed = rewrite_manifest(&bundle.archive, |value| {
        value["signature"]["pq_public_key"] =
            Value::String(other_signature.pq_public_key.clone().expect("pq key"));
        value["signature"]["pq_signature"] =
            Value::String(other_signature.pq_signature.clone().expect("pq sig"));
    });
    assert!(verify_bundle_bytes_with_options(&mixed, &no_trust).is_err());

    // Stripping the ML-DSA half while keeping the hybrid label fails the schema.
    let stripped = rewrite_manifest(&bundle.archive, |value| {
        let signature = value["signature"]
            .as_object_mut()
            .expect("signature object");
        signature.remove("pq_public_key");
        signature.remove("pq_signature");
    });
    assert!(matches!(
        verify_bundle_bytes_with_options(&stripped, &no_trust),
        Err(CryptoSecError::InvalidBundle(_))
    ));

    // Relabelling as Ed25519-only: the Ed25519 half was made over the hybrid
    // payload, so it does not verify as an Ed25519-only signature.
    let relabelled = rewrite_manifest(&bundle.archive, |value| {
        let signature = value["signature"]
            .as_object_mut()
            .expect("signature object");
        signature.remove("pq_public_key");
        signature.remove("pq_signature");
        signature.insert(
            "algorithm".to_string(),
            Value::String("ed25519".to_string()),
        );
    });
    assert!(verify_bundle_bytes_with_options(&relabelled, &no_trust).is_err());

    // Claiming schema 1.0.0 changes the recomputed bundle_id.
    let old_version = rewrite_manifest(&bundle.archive, |value| {
        value["schema_version"] = Value::String(BUNDLE_SCHEMA_VERSION_V1_0.to_string());
    });
    assert!(matches!(
        verify_bundle_bytes_with_options(&old_version, &no_trust),
        Err(CryptoSecError::InvalidBundle(_))
    ));

    let unknown_version = rewrite_manifest(&bundle.archive, |value| {
        value["schema_version"] = Value::String("9.0.0".to_string());
    });
    let error = verify_bundle_bytes_with_options(&unknown_version, &no_trust)
        .expect_err("unknown schema version");
    assert!(error
        .to_string()
        .contains("unsupported bundle schema_version"));
}

#[test]
fn post_quantum_requirement_and_hybrid_trust_block_ed25519_downgrades() {
    let temp = tempdir().expect("temp dir");
    let audit_dir = build_fixture_audit_dir(temp.path());
    let ed25519_seed = [11u8; 32];
    let hybrid = HybridSigningKey::from_seeds(&ed25519_seed, &[12u8; 32]);
    let hybrid_public = BundlePublicKey::Hybrid(hybrid.public_key().clone());
    // Same Ed25519 seed as the hybrid key's Ed25519 half.
    let ed25519_only = SigningKey::from_bytes(&ed25519_seed);
    let ed25519_bundle = build_bundle(&audit_dir, Some(&ed25519_only)).expect("ed25519 bundle");
    let unsigned_bundle = build_bundle(&audit_dir, None).expect("unsigned bundle");
    assert_eq!(
        ed25519_bundle.manifest.schema_version,
        BUNDLE_SCHEMA_VERSION
    );

    let require_pq = BundleVerifyOptions {
        require_post_quantum: true,
        ..BundleVerifyOptions::default()
    };
    let message = signature_message(
        verify_bundle_bytes_with_options(&ed25519_bundle.archive, &require_pq)
            .expect_err("ed25519-only rejected"),
    );
    assert!(message.contains("post-quantum"), "{message}");
    let message = signature_message(
        verify_bundle_bytes_with_options(&unsigned_bundle.archive, &require_pq)
            .expect_err("unsigned rejected"),
    );
    assert!(message.contains("unsigned"), "{message}");

    // Trusting the hybrid key does not let its Ed25519 half sign alone.
    let message = signature_message(
        verify_bundle_bytes_with_options(&ed25519_bundle.archive, &options(vec![hybrid_public]))
            .expect_err("downgrade rejected"),
    );
    assert!(message.contains("cannot stand in"), "{message}");

    // Ed25519-only bundles still verify as before when nothing asks for more.
    let ed25519_public = BundlePublicKey::Ed25519(ed25519_only.verifying_key());
    let verification =
        verify_bundle_bytes_with_options(&ed25519_bundle.archive, &options(vec![ed25519_public]))
            .expect("ed25519 bundle verifies");
    assert!(verification.signed && !verification.post_quantum);
    assert_eq!(verification.signature_algorithm.as_deref(), Some("ed25519"));
}

#[test]
fn revocation_covers_hybrid_key_ids_and_their_ed25519_half() {
    let temp = tempdir().expect("temp dir");
    let audit_dir = build_fixture_audit_dir(temp.path());
    let key = hybrid_key(21, 22);
    let bundle = build_bundle_with_key(&audit_dir, Some(&key)).expect("hybrid bundle");
    let BundlePublicKey::Hybrid(public) = key.public_key() else {
        panic!("hybrid");
    };
    let revoked_by = |line: String| BundleVerifyOptions {
        trusted_keys: vec![key.public_key()],
        revoked_key_ids: parse_revoked_keys_bytes(line.as_bytes()).expect("revoked parse"),
        require_post_quantum: false,
    };

    for line in [
        public.key_id(),
        public.to_text(),
        public.ed25519_key_id(),
        public_key_hex(public.ed25519()),
    ] {
        let message = signature_message(
            verify_bundle_bytes_with_options(&bundle.archive, &revoked_by(line.clone()))
                .expect_err("revoked signer rejected"),
        );
        assert!(message.contains("revoked"), "{message}");
    }
    let unrelated = hybrid_key(23, 24).key_id();
    assert!(verify_bundle_bytes_with_options(&bundle.archive, &revoked_by(unrelated)).is_ok());

    // A hybrid key line in a revoked-keys file normalizes to its hybrid key ID.
    assert_eq!(
        parse_revoked_keys_bytes(format!("{}\n", public.to_text()).as_bytes())
            .expect("parse hybrid revocation"),
        vec![public.key_id()]
    );
}

#[test]
fn trusted_bundle_key_files_mix_ed25519_and_hybrid_keys() {
    let temp = tempdir().expect("temp dir");
    let ed25519 = generate_keypair_files(
        &temp.path().join("ed.key"),
        &temp.path().join("ed.pub"),
        false,
    )
    .expect("ed25519 keygen");
    let hybrid = generate_hybrid_keypair_files(
        &temp.path().join("hy.key"),
        &temp.path().join("hy.pub"),
        false,
    )
    .expect("hybrid keygen");
    let text = format!(
        "# release signers\n{} # classic\n\n{} # hybrid\n",
        ed25519.public_key, hybrid.public_key
    );
    let keys = parse_trusted_bundle_keys_bytes(text.as_bytes()).expect("mixed trusted keys");
    assert_eq!(
        keys.iter().map(BundlePublicKey::key_id).collect::<Vec<_>>(),
        vec![ed25519.key_id.clone(), hybrid.key_id.clone()]
    );
    let duplicate = format!("{}\n{}\n", hybrid.public_key, hybrid.public_key);
    let error = parse_trusted_bundle_keys_bytes(duplicate.as_bytes()).expect_err("duplicate");
    assert!(error.to_string().contains("duplicates"));

    // A file with 40 hybrid keys (about 160 KB) loads.
    let mut many = String::new();
    for seed in 0..40u8 {
        let BundlePublicKey::Hybrid(public) = hybrid_key(seed, seed.wrapping_add(100)).public_key()
        else {
            panic!("hybrid");
        };
        many.push_str(&public.to_text());
        many.push('\n');
    }
    let many_path = temp.path().join("many.keys");
    fs::write(&many_path, &many).expect("write many keys");
    assert_eq!(
        load_trusted_bundle_keys_file(&many_path)
            .expect("many hybrid keys load")
            .len(),
        40
    );

    // The Ed25519-only loader still reads plain Ed25519 key files.
    assert!(load_public_key_file(&temp.path().join("ed.pub")).is_ok());
}

#[test]
fn bundles_written_with_schema_1_0_0_still_verify() {
    let legacy = fixture_path("cryptosec-bundle-legacy");
    let signed = fs::read(legacy.join("signed-ed25519-1.0.0.tar.gz")).expect("legacy bundle");
    let unsigned = fs::read(legacy.join("unsigned-1.0.0.tar.gz")).expect("legacy unsigned");
    let signer =
        load_bundle_public_key_file(&legacy.join("signer-ed25519.pub")).expect("legacy signer key");

    let verification = verify_bundle_bytes_with_options(&signed, &options(vec![signer.clone()]))
        .expect("legacy signed bundle verifies");
    assert_eq!(verification.schema_version, BUNDLE_SCHEMA_VERSION_V1_0);
    assert!(verification.signed && verification.trusted_public_key);
    assert!(!verification.post_quantum);
    assert_eq!(verification.signer_key_id, Some(signer.key_id()));

    let unsigned_verification = verify_bundle_bytes_with_options(&unsigned, &options(Vec::new()))
        .expect("legacy unsigned bundle verifies");
    assert_eq!(
        unsigned_verification.schema_version,
        BUNDLE_SCHEMA_VERSION_V1_0
    );
    assert!(!unsigned_verification.signed);

    // Old bundles are Ed25519-only, so a post-quantum requirement rejects them.
    let require_pq = BundleVerifyOptions {
        trusted_keys: vec![signer],
        revoked_key_ids: Vec::new(),
        require_post_quantum: true,
    };
    assert!(verify_bundle_bytes_with_options(&signed, &require_pq).is_err());

    // Schema 1.0.0 never allowed a hybrid signature.
    let forged = rewrite_manifest(&signed, |value| {
        value["signature"]["algorithm"] =
            Value::String(BUNDLE_HYBRID_SIGNATURE_ALGORITHM.to_string());
    });
    assert!(matches!(
        verify_bundle_bytes_with_options(&forged, &options(Vec::new())),
        Err(CryptoSecError::InvalidBundle(_))
    ));
}
