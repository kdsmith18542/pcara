use std::fs;
use std::path::Path;

use pcara_core::{scan, ScanConfig};
use pcara_rules::{check, Severity};

#[test]
fn economic_rules_fixture_matches_labels_and_skips_near_misses() {
    let root =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/cryptosec-economic-basic");
    let labels: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(root.join("labels.json")).expect("labels"))
            .expect("labels JSON");
    let result = scan(&root, &ScanConfig::default()).expect("scan fixture");
    let read = |file: &pcara_semantic::FileRecord| fs::read(root.join(&file.path)).ok();
    let report = check(&result.snapshot, &read);
    let findings = report.normalized_findings();
    let actual: Vec<serde_json::Value> = findings
        .iter()
        .map(|finding| {
            serde_json::json!({
                "rule_id": finding["rule_id"],
                "path": finding["locations"][0]["file_path"],
                "start_line": finding["locations"][0]["range"]["start_line"],
                "snippet": finding["evidence"][0]["facts"]["snippet"],
            })
        })
        .collect();
    let expected = labels["labels"].as_array().expect("labels array");
    assert_eq!(&actual, expected);
    assert!(actual
        .iter()
        .all(|label| label["path"] == "contracts/Treasury.sol"));
    assert_eq!(report.count_at_or_above(Severity::Medium), 3);
    for finding in &findings {
        let errors = pcara_export::schema_errors(pcara_export::FINDING_SCHEMA, finding)
            .expect("finding schema runs");
        assert!(errors.is_empty(), "{errors:?}");
    }
    let document = report.report_document();
    let errors = pcara_export::schema_errors(pcara_export::CHECK_REPORT_SCHEMA, &document)
        .expect("check-report schema runs");
    assert!(errors.is_empty(), "{errors:?}");
}

fn write(path: &Path, contents: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, contents).expect("write file");
}

fn repository() -> tempfile::TempDir {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path();
    write(
        &root.join("Cargo.toml"),
        "[package]\nname = \"bank\"\nversion = \"0.1.0\"\n\n[dependencies]\ned25519-dalek = \"2\"\n",
    );
    write(
        &root.join("src/ledger.rs"),
        "pub fn debit(balance: u64, amount: u64) -> u64 { balance - amount }\n",
    );
    temp
}

#[test]
fn report_validates_and_is_deterministic() {
    let temp = repository();
    let result = scan(temp.path(), &ScanConfig::default()).expect("scan");
    let read = |file: &pcara_semantic::FileRecord| fs::read(temp.path().join(&file.path)).ok();
    let first = check(&result.snapshot, &read);
    let second = check(&result.snapshot, &read);
    assert_eq!(first, second);

    let rules: Vec<&str> = first
        .findings
        .iter()
        .map(|finding| finding.rule_id.as_str())
        .collect();
    assert_eq!(rules, vec!["PQC-INV-001", "RUST-ARITH-001"]);
    assert_eq!(first.count_at_or_above(Severity::Medium), 1);
    assert!(first.findings[1].symbol_id.is_some(), "debit encloses it");

    // Every finding is a valid schema-1.0.0 finding.
    let findings = first.normalized_findings();
    assert_eq!(findings.len(), 2);
    for finding in &findings {
        let errors = pcara_export::schema_errors(pcara_export::FINDING_SCHEMA, finding)
            .expect("finding schema runs");
        assert!(errors.is_empty(), "{errors:?}");
    }
    assert_eq!(findings[0]["severity"], "informational");
    assert_eq!(findings[0]["extensions"]["pcara"]["severity_label"], "info");
    assert_eq!(findings[1]["severity"], "medium");
    assert_eq!(findings[1]["status"], "candidate");
    assert_eq!(findings[1]["evidence"][0]["kind"], "rule-match");

    // The check-report document validates against its published schema.
    let document = first.report_document();
    let errors = pcara_export::schema_errors(pcara_export::CHECK_REPORT_SCHEMA, &document)
        .expect("check-report schema runs");
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(document["summary"]["findings"], 2);

    // The shared SARIF exporter accepts them.
    let sarif = pcara_analyzers::export_sarif(&findings).expect("sarif");
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["runs"][0]["results"].as_array().map(Vec::len),
        Some(2)
    );
    assert_eq!(sarif["runs"][0]["results"][1]["level"], "warning");
}

#[test]
fn changed_or_unreadable_sources_are_skipped_not_guessed() {
    let temp = repository();
    let result = scan(temp.path(), &ScanConfig::default()).expect("scan");
    let report = check(&result.snapshot, &|file| {
        (file.path == "src/ledger.rs").then(|| b"pub fn changed() {}\n".to_vec())
    });
    let reasons: Vec<(&str, &str)> = report
        .coverage
        .files_skipped
        .iter()
        .map(|skipped| (skipped.path.as_str(), skipped.reason.as_str()))
        .collect();
    assert_eq!(
        reasons,
        vec![
            ("Cargo.toml", "source could not be read"),
            ("src/ledger.rs", "source changed since the scan"),
        ]
    );
    assert!(report.findings.is_empty());
}

#[test]
fn inventory_covers_zcash_bitcoin_and_python_bls_libraries() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path();
    write(
        &root.join("Cargo.toml"),
        "[package]\nname = \"node\"\nversion = \"0.1.0\"\n\n[dependencies]\nreddsa = \"0.6\"\nhalo2_proofs = \"0.3\"\nbitcoin = \"0.32\"\nbitcoin_hashes = \"0.14\"\n",
    );
    write(
        &root.join("src/lib.rs"),
        "use bitcoin::secp256k1::Secp256k1;\npub fn context() -> Secp256k1<bitcoin::secp256k1::All> { Secp256k1::new() }\n",
    );
    write(
        &root.join("src/money.rs"),
        "use bitcoin::Amount;\npub fn fee() -> Amount { Amount::from_sat(1) }\n",
    );
    write(
        &root.join("spec/bls.py"),
        "from py_arkworks_bls12381 import G1Point\nimport ckzg\nimport hashlib\n\n\ndef point():\n    return G1Point()\n",
    );
    let result = scan(root, &ScanConfig::default()).expect("scan");
    let read = |file: &pcara_semantic::FileRecord| fs::read(root.join(&file.path)).ok();
    let report = check(&result.snapshot, &read);
    let findings = report.normalized_findings();
    let inventory: Vec<(String, String, String)> = findings
        .iter()
        .filter(|finding| finding["rule_id"] == "PQC-INV-001")
        .map(|finding| {
            let facts = &finding["evidence"][0]["facts"];
            (
                facts["subject"].as_str().unwrap_or_default().to_string(),
                facts["algorithm"].as_str().unwrap_or_default().to_string(),
                facts["family"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect();
    let subjects: Vec<&str> = inventory
        .iter()
        .map(|(subject, _, _)| subject.as_str())
        .collect();
    for expected in [
        "reddsa",
        "halo2_proofs",
        "bitcoin",
        "py_arkworks_bls12381",
        "ckzg",
    ] {
        assert!(
            subjects.contains(&expected),
            "{expected} missing from {subjects:?}"
        );
    }
    // `bitcoin::Amount` does not reach keys or signatures.
    assert!(
        !findings
            .iter()
            .any(|finding| finding["rule_id"] == "PQC-INV-001"
                && finding["locations"][0]["file_path"] == "src/money.rs"),
        "bitcoin::Amount must not be an inventory item"
    );
    assert!(findings
        .iter()
        .any(|finding| finding["rule_id"] == "PQC-INV-001"
            && finding["locations"][0]["file_path"] == "src/lib.rs"));
    // Hash-only crates and modules are not inventory items.
    assert!(!subjects.contains(&"bitcoin_hashes"), "{subjects:?}");
    assert!(!subjects.contains(&"hashlib"), "{subjects:?}");
    let family = |subject: &str| {
        inventory
            .iter()
            .find(|(name, _, _)| name == subject)
            .map(|(_, _, family)| family.clone())
            .unwrap_or_default()
    };
    assert_eq!(family("halo2_proofs"), "proof-system");
    assert_eq!(family("ckzg"), "proof-system");
    assert_eq!(family("reddsa"), "signature");
    for finding in &findings {
        let errors = pcara_export::schema_errors(pcara_export::FINDING_SCHEMA, finding)
            .expect("finding schema runs");
        assert!(errors.is_empty(), "{errors:?}");
    }
    let halo2 = findings
        .iter()
        .find(|finding| finding["evidence"][0]["facts"]["subject"] == "halo2_proofs")
        .expect("halo2 finding");
    assert!(halo2["description"]
        .as_str()
        .is_some_and(|text| text.contains("does not cover proof systems")));
}
