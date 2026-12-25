use std::path::{Path, PathBuf};

use pcara_core::{scan, ScanConfig};
use pcara_cryptosec::{build_audit, render_markdown, AuditStatus};
use pcara_export::{schema_errors, CRYPTOSEC_AUDIT_SCHEMA};
use serde_json::Value;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
        .canonicalize()
        .expect("fixture exists")
}

fn classify(name: &str, expected_frameworks: &[&str], report_label: &str) {
    let root = fixture(name);
    let scan_result = scan(&root, &ScanConfig::default()).expect("fixture scans");
    assert!(!scan_result.partial);
    let product =
        build_audit(&root, &scan_result.snapshot, scan_result.partial, &[]).expect("audit builds");
    let manifest: Value = serde_json::to_value(&product.manifest).expect("manifest JSON");
    let errors = schema_errors(CRYPTOSEC_AUDIT_SCHEMA, &manifest).expect("schema compiles");
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(product.manifest.schema_version, "1.1.0");
    assert_eq!(product.manifest.project.ecosystem, "rust");
    assert_eq!(
        product.manifest.project.frameworks,
        expected_frameworks
            .iter()
            .map(|label| (*label).to_string())
            .collect::<Vec<_>>()
    );
    assert_eq!(product.manifest.scope.rust_file_count, Some(1));
    assert!(product
        .manifest
        .project
        .config_files
        .iter()
        .any(|path| path == "Cargo.toml"));
    assert_eq!(product.manifest.status, AuditStatus::StaticAnalysisNotRun);
    assert!(product
        .manifest
        .limitations
        .iter()
        .any(|item| item.contains("not a completed professional audit")));
    let markdown = render_markdown(&product.manifest, &[]);
    assert!(markdown.contains(report_label));
}

#[test]
fn classifies_cosmwasm_and_ink_rust_fixtures_without_changing_schema() {
    classify(
        "cryptosec-cosmwasm-basic",
        &["cargo", "cosmwasm"],
        "cosmwasm",
    );
    classify("cryptosec-ink-basic", &["cargo", "ink"], "ink");
}
