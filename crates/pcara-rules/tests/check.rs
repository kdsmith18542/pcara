use std::fs;
use std::path::Path;

use pcara_core::{scan, ScanConfig};
use pcara_rules::{check, Severity};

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
