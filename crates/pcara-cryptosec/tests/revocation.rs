use std::fs;
use std::path::{Path, PathBuf};

use pcara_core::{scan, ScanConfig};
use pcara_cryptosec::{
    build_audit, build_bundle, generate_keypair_files, load_public_key_file,
    load_revoked_keys_file, load_signing_key_file, parse_revoked_keys_bytes, verify_bundle_bytes,
    verify_bundle_bytes_with_revocations, verify_bundle_bytes_with_trusted_keys,
    verify_bundle_file_with_revocations, write_audit, write_bundle_file, CryptoSecError,
};
use pcara_semantic::sha256_hex;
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

#[test]
fn revoked_keys_file_parsing_accepts_public_keys_and_ids_and_rejects_invalid_entries() {
    let temp = tempdir().expect("temp dir");
    let a = generate_keypair_files(
        &temp.path().join("a.key"),
        &temp.path().join("a.pub"),
        false,
    )
    .expect("key a");
    let b = generate_keypair_files(
        &temp.path().join("b.key"),
        &temp.path().join("b.pub"),
        false,
    )
    .expect("key b");

    let upper_id_b = format!(
        "key:sha256:{}",
        b.key_id
            .strip_prefix("key:sha256:")
            .expect("prefixed key id")
            .to_ascii_uppercase()
    );
    let text = format!(
        "# revoked signer keys\n\n{} # old release key\n{}\n",
        a.public_key, upper_id_b
    );
    let revoked = parse_revoked_keys_bytes(text.as_bytes()).expect("revoked keys parse");
    assert_eq!(revoked, vec![a.key_id.clone(), b.key_id.clone()]);

    let file = temp.path().join("revoked.keys");
    fs::write(&file, &text).expect("write revoked keys");
    let loaded = load_revoked_keys_file(&file).expect("load revoked keys");
    assert_eq!(loaded, revoked);

    assert!(matches!(
        parse_revoked_keys_bytes(b"# comments only\n\n"),
        Err(CryptoSecError::InvalidKey(_))
    ));
    let empty_error = parse_revoked_keys_bytes(b"").expect_err("empty file rejected");
    assert!(empty_error.to_string().contains("no revoked keys"));
    assert!(matches!(
        parse_revoked_keys_bytes(&[0xff, 0xfe]),
        Err(CryptoSecError::InvalidKey(_))
    ));
    for invalid in [
        format!("{}\nnot-a-key\n", a.public_key),
        format!("{}\nkey:sha256:1234\n", a.public_key),
        format!("{}\nkey:md5:{}\n", a.public_key, "0".repeat(64)),
        format!("{}\n{}\n", a.public_key, "g".repeat(64)),
        format!("{}\n{}\n", a.public_key, a.public_key),
        format!("{}\n{}\n", a.public_key, a.key_id),
    ] {
        let error = parse_revoked_keys_bytes(invalid.as_bytes())
            .expect_err("invalid revoked keys entry must fail");
        assert!(matches!(error, CryptoSecError::InvalidKey(_)));
    }
    let upper_id_a = format!(
        "key:sha256:{}",
        a.key_id
            .strip_prefix("key:sha256:")
            .expect("prefixed key id")
            .to_ascii_uppercase()
    );
    let duplicate_by_id = format!("{}\n{}\n", a.key_id, upper_id_a);
    let duplicate_error = parse_revoked_keys_bytes(duplicate_by_id.as_bytes())
        .expect_err("duplicate revoked key id must fail");
    assert!(matches!(duplicate_error, CryptoSecError::InvalidKey(_)));
    let public_and_id = format!("{}\n{}\n", a.public_key, a.key_id);
    let pair_error = parse_revoked_keys_bytes(public_and_id.as_bytes())
        .expect_err("public key and matching key id are duplicates");
    assert!(pair_error.to_string().contains("duplicates"));
    let bad_hex = format!("{}\n{}\n", a.public_key, "z".repeat(64));
    let hex_error =
        parse_revoked_keys_bytes(bad_hex.as_bytes()).expect_err("non-hex public key rejected");
    assert!(hex_error.to_string().contains("line 2"));

    let oversized = temp.path().join("oversized.keys");
    let mut huge = b"# ".to_vec();
    huge.extend(std::iter::repeat_n(b'a', 70 * 1024));
    fs::write(&oversized, &huge).expect("write oversized revoked keys");
    let oversized_error =
        load_revoked_keys_file(&oversized).expect_err("oversized revoked keys rejected");
    assert!(matches!(oversized_error, CryptoSecError::InvalidKey(_)));
    assert!(oversized_error
        .to_string()
        .contains("exceeds the maximum size"));
    assert!(matches!(
        load_revoked_keys_file(&temp.path().join("missing.keys")),
        Err(CryptoSecError::Io { .. })
    ));
}

#[test]
fn revocation_wins_over_trust_and_supports_key_rotation() {
    let temp = tempdir().expect("temp dir");
    let audit_dir = build_fixture_audit_dir(temp.path());
    let old = generate_keypair_files(
        &temp.path().join("old.key"),
        &temp.path().join("old.pub"),
        false,
    )
    .expect("old key");
    let new = generate_keypair_files(
        &temp.path().join("new.key"),
        &temp.path().join("new.pub"),
        false,
    )
    .expect("new key");
    let unrelated = generate_keypair_files(
        &temp.path().join("other.key"),
        &temp.path().join("other.pub"),
        false,
    )
    .expect("unrelated key");
    let old_key = load_public_key_file(&temp.path().join("old.pub")).expect("old public key");
    let new_key = load_public_key_file(&temp.path().join("new.pub")).expect("new public key");
    let old_signing = load_signing_key_file(&temp.path().join("old.key")).expect("old signing key");
    let new_signing = load_signing_key_file(&temp.path().join("new.key")).expect("new signing key");

    let old_bundle = build_bundle(&audit_dir, Some(&old_signing)).expect("old signed bundle");
    let new_bundle = build_bundle(&audit_dir, Some(&new_signing)).expect("new signed bundle");
    let unsigned_bundle = build_bundle(&audit_dir, None).expect("unsigned bundle");
    let overlap = [old_key, new_key];

    let trusted = verify_bundle_bytes_with_trusted_keys(&old_bundle.archive, &overlap)
        .expect("overlap trust accepts old signer");
    assert_eq!(trusted.signer_key_id.as_deref(), Some(old.key_id.as_str()));
    assert!(trusted.trusted_public_key);
    assert!(trusted.warnings.is_empty());

    let revoked_by_public_key =
        parse_revoked_keys_bytes(old.public_key.as_bytes()).expect("revoke old public key");
    let revoked_by_id = parse_revoked_keys_bytes(old.key_id.as_bytes()).expect("revoke old key id");
    let revoked_new = parse_revoked_keys_bytes(new.key_id.as_bytes()).expect("revoke new key id");
    let revoked_unrelated =
        parse_revoked_keys_bytes(unrelated.public_key.as_bytes()).expect("revoke unrelated key");
    for revoked in [&revoked_by_public_key, &revoked_by_id] {
        let error = verify_bundle_bytes_with_revocations(&old_bundle.archive, &overlap, revoked)
            .expect_err("revoked signer rejected even when trusted");
        assert!(matches!(error, CryptoSecError::InvalidSignature(_)));
        let message = error.to_string();
        assert!(message.contains("is revoked"), "message: {message}");
        assert!(message.contains(&old.key_id), "message: {message}");
        assert!(message.contains("refusing to verify"), "message: {message}");
        let error = verify_bundle_bytes_with_revocations(&old_bundle.archive, &[], revoked)
            .expect_err("revoked signer rejected without trusted keys");
        assert!(matches!(error, CryptoSecError::InvalidSignature(_)));
    }

    // Revoking a different key does not block the old signer, and revoking the
    // old key does not block a bundle signed by the rotated-in new key.
    let allowed_old =
        verify_bundle_bytes_with_revocations(&old_bundle.archive, &overlap, &revoked_new)
            .expect("revoking new key does not block old signer");
    assert_eq!(
        allowed_old.signer_key_id.as_deref(),
        Some(old.key_id.as_str())
    );
    let allowed_other =
        verify_bundle_bytes_with_revocations(&old_bundle.archive, &overlap, &revoked_unrelated)
            .expect("revoking unrelated key does not block old signer");
    assert_eq!(
        allowed_other.signer_key_id.as_deref(),
        Some(old.key_id.as_str())
    );
    let rotated =
        verify_bundle_bytes_with_revocations(&new_bundle.archive, &overlap, &revoked_by_public_key)
            .expect("rotated new signer accepted while old key is revoked");
    assert_eq!(rotated.signer_key_id.as_deref(), Some(new.key_id.as_str()));
    assert!(rotated.signature_verified);
    assert!(rotated.trusted_public_key);
    assert_eq!(sha256_hex(&new_bundle.archive), rotated.archive_sha256);

    // File-level verification enforces the same policy.
    let bundle_path = temp.path().join("old-bundle.tar.gz");
    write_bundle_file(&bundle_path, &old_bundle, false).expect("write old bundle");
    let file_allowed = verify_bundle_file_with_revocations(&bundle_path, &overlap, &revoked_new)
        .expect("revoked list without signer passes");
    assert_eq!(
        file_allowed.signer_key_id.as_deref(),
        Some(old.key_id.as_str())
    );
    let file_rejected = verify_bundle_file_with_revocations(&bundle_path, &overlap, &revoked_by_id)
        .expect_err("file verification rejects revoked signer");
    assert!(matches!(file_rejected, CryptoSecError::InvalidSignature(_)));

    // Unsigned bundles have no signer to revoke and keep their explicit warning.
    let unsigned_allowed =
        verify_bundle_bytes_with_revocations(&unsigned_bundle.archive, &[], &revoked_by_public_key)
            .expect("unsigned bundle has no revoked signer");
    assert!(!unsigned_allowed.signed);
    assert!(!unsigned_allowed.signature_verified);
    assert!(!unsigned_allowed.warnings.is_empty());

    // Existing verification entry points stay unchanged (no revocation list).
    assert!(verify_bundle_bytes(&old_bundle.archive, Some(&old_key)).is_ok());
}
