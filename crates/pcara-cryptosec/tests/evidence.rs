use std::fs;
use std::path::{Path, PathBuf};

use pcara_cryptosec::{collect_dependency_metadata, normalize_forge_test_results, CryptoSecError};
use pcara_export::{schema_errors, CRYPTOSEC_DEPENDENCIES_SCHEMA, CRYPTOSEC_TEST_RESULTS_SCHEMA};
use serde_json::Value;

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
        .canonicalize()
        .expect("fixture exists")
}

fn fixture_bytes(name: &str) -> Vec<u8> {
    fs::read(fixture_path(name)).expect("fixture readable")
}

fn validate_dependencies(value: &Value) {
    let errors =
        schema_errors(CRYPTOSEC_DEPENDENCIES_SCHEMA, value).expect("dependencies schema compiles");
    assert!(errors.is_empty(), "invalid dependency metadata: {errors:?}");
}

fn validate_test_results(value: &Value) {
    let errors =
        schema_errors(CRYPTOSEC_TEST_RESULTS_SCHEMA, value).expect("test results schema compiles");
    assert!(errors.is_empty(), "invalid test results: {errors:?}");
}

#[test]
fn collects_static_foundry_and_hardhat_dependency_metadata() {
    let root = fixture_path("cryptosec-evm-metadata");
    let product = collect_dependency_metadata(&root).expect("dependency metadata");
    let value: Value = serde_json::from_str(&product.json).expect("metadata JSON");
    validate_dependencies(&value);
    assert_eq!(product.report.schema_version, "1.0.0");
    assert_eq!(
        product.report.project.frameworks,
        vec!["foundry".to_string(), "hardhat".to_string()]
    );
    assert_eq!(
        product
            .report
            .project
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect::<Vec<_>>(),
        vec![
            "foundry.lock",
            "foundry.toml",
            "package-lock.json",
            "package.json",
            "remappings.txt"
        ]
    );
    for file in &product.report.project.files {
        let bytes = fs::read(root.join(&file.path)).expect("fixture file");
        assert_eq!(file.sha256, pcara_semantic::sha256_hex(&bytes));
    }
    assert_eq!(product.report.remappings.len(), 3);
    assert!(product
        .report
        .remappings
        .contains(&"forge-std/=lib/forge-std/src/".to_string()));
    assert!(product
        .report
        .remappings
        .contains(&"vault/=src/".to_string()));
    assert_eq!(product.report.dependencies.len(), 6);
    let forge_std = product
        .report
        .dependencies
        .iter()
        .find(|dependency| dependency.name == "forge-std")
        .expect("forge-std dependency");
    assert_eq!(forge_std.ecosystem, "foundry");
    assert_eq!(forge_std.scope, "library");
    assert_eq!(forge_std.version.as_deref(), Some("v1.16.1"));
    assert_eq!(
        forge_std.revision.as_deref(),
        Some("620536fa5277db4e3fd46772d5cbc1ea0696fb43")
    );
    assert_eq!(forge_std.path.as_deref(), Some("lib/forge-std"));
    let hardhat = product
        .report
        .dependencies
        .iter()
        .find(|dependency| dependency.name == "hardhat")
        .expect("hardhat dependency");
    assert_eq!(hardhat.ecosystem, "hardhat");
    assert_eq!(hardhat.scope, "development");
    assert_eq!(hardhat.version.as_deref(), Some("^2.28.6"));
    assert!(hardhat.revision.is_none());
    assert!(product.report.warnings.is_empty());
    assert!(product.report.limitations.len() >= 2);
    assert!(product
        .report
        .limitations
        .iter()
        .any(|item| item.contains("no package manager")));

    let again = collect_dependency_metadata(&root).expect("repeat metadata");
    assert_eq!(again.json, product.json);

    let temp = tempfile::tempdir().expect("temp dir");
    let broken = temp.path();
    fs::write(broken.join("foundry.toml"), "[profile.default\n").expect("invalid foundry.toml");
    fs::write(
        broken.join("foundry.lock"),
        r#"{"../evil":{"tag":{"rev":"bad"}},"lib/ok":"not-an-object"}"#,
    )
    .expect("invalid foundry.lock");
    fs::write(
        broken.join("remappings.txt"),
        "# comment\nbroken-line\nfoo/=bar/\n",
    )
    .expect("remappings");
    fs::write(
        broken.join("package.json"),
        r#"{"dependencies":{"good":"^1.0.0","bad":3}}"#,
    )
    .expect("package.json");
    let degraded = collect_dependency_metadata(broken).expect("degraded metadata");
    let degraded_value: Value = serde_json::from_str(&degraded.json).expect("degraded JSON");
    validate_dependencies(&degraded_value);
    assert!(degraded
        .report
        .dependencies
        .iter()
        .any(|dependency| dependency.name == "good"));
    assert!(degraded
        .report
        .remappings
        .contains(&"foo/=bar/".to_string()));
    assert!(!degraded
        .report
        .remappings
        .contains(&"broken-line".to_string()));
    assert!(degraded
        .report
        .warnings
        .iter()
        .any(|warning| warning.contains("foundry_toml_invalid")));
    assert!(degraded
        .report
        .warnings
        .iter()
        .any(|warning| warning.contains("foundry_lock_unsafe_path")));
    assert!(degraded
        .report
        .warnings
        .iter()
        .any(|warning| warning.contains("foundry_lock_entry_invalid")));
    assert!(degraded
        .report
        .warnings
        .iter()
        .any(|warning| warning.contains("remapping_invalid")));
    assert!(degraded
        .report
        .warnings
        .iter()
        .any(|warning| warning.contains("package_version_invalid")));

    let empty = tempfile::tempdir().expect("empty temp dir");
    let empty_product = collect_dependency_metadata(empty.path()).expect("empty metadata");
    let empty_value: Value = serde_json::from_str(&empty_product.json).expect("empty JSON");
    validate_dependencies(&empty_value);
    assert!(empty_product.report.project.files.is_empty());
    assert!(empty_product.report.project.frameworks.is_empty());
    assert!(empty_product.report.dependencies.is_empty());
    assert!(empty_product
        .report
        .warnings
        .iter()
        .any(|warning| warning.contains("no_configuration")));
    assert!(empty_product
        .report
        .warnings
        .iter()
        .any(|warning| warning.contains("no_dependencies")));
}

#[test]
fn normalizes_recorded_forge_test_results_and_rejects_invalid_input() {
    let bytes = fixture_bytes("cryptosec-evm-metadata/forge-test.json");
    let product =
        normalize_forge_test_results("/tmp/somewhere/forge-test.json", &bytes, Some("0.2.0"))
            .expect("normalized test results");
    let value: Value = serde_json::from_str(&product.json).expect("test results JSON");
    validate_test_results(&value);
    assert_eq!(product.report.schema_version, "1.0.0");
    assert_eq!(product.report.tool.name, "forge");
    assert_eq!(product.report.tool.version, "0.2.0");
    assert_eq!(product.report.input.file, "forge-test.json");
    assert_eq!(
        product.report.input.sha256,
        pcara_semantic::sha256_hex(&bytes)
    );
    assert_eq!(product.report.summary.suites, 1);
    assert_eq!(product.report.summary.tests, 3);
    assert_eq!(product.report.summary.passed, 1);
    assert_eq!(product.report.summary.failed, 1);
    assert_eq!(product.report.summary.skipped, 1);
    let suite = &product.report.suites[0];
    assert_eq!(suite.name, "test/Sample.t.sol:SampleTest");
    assert_eq!(suite.tests.len(), 3);
    let passed = suite
        .tests
        .iter()
        .find(|test| test.name == "testSetValue()")
        .expect("passed test");
    assert_eq!(passed.status, "passed");
    assert_eq!(passed.kind, "unit");
    let failed = suite
        .tests
        .iter()
        .find(|test| test.name == "testFailExpectation()")
        .expect("failed test");
    assert_eq!(failed.status, "failed");
    assert_eq!(
        failed.reason.as_deref(),
        Some("assertion failed: expected 7")
    );
    let skipped = suite
        .tests
        .iter()
        .find(|test| test.name == "testSkippedFuzz()")
        .expect("skipped test");
    assert_eq!(skipped.status, "skipped");
    assert_eq!(skipped.kind, "fuzz");
    assert!(product.report.warnings.is_empty());
    assert!(product
        .report
        .limitations
        .iter()
        .any(|item| item.contains("recorded test results")));
    let again = normalize_forge_test_results("forge-test.json", &bytes, Some("0.2.0"))
        .expect("repeat test results");
    assert_eq!(again.json, product.json);

    let unknown_version = normalize_forge_test_results("x.json", b"{}", None).expect("empty");
    validate_test_results(
        &serde_json::from_str(&unknown_version.json).expect("unknown version JSON"),
    );
    assert_eq!(unknown_version.report.tool.version, "unknown");
    assert_eq!(unknown_version.report.summary.tests, 0);
    assert!(unknown_version
        .report
        .warnings
        .iter()
        .any(|warning| warning.contains("unknown_tool_version")));
    assert!(unknown_version
        .report
        .warnings
        .iter()
        .any(|warning| warning.contains("no_suites")));

    let weird_kind = normalize_forge_test_results(
        "weird.json",
        br#"{"suite":{"test()":{"status":"Success","kind":"Weird"}}}"#,
        Some("0.2.0"),
    )
    .expect("weird kind");
    assert_eq!(weird_kind.report.suites[0].tests[0].kind, "unknown");
    assert!(weird_kind
        .report
        .warnings
        .iter()
        .any(|warning| warning.contains("unknown_kind")));

    for bad in [
        b"not json".as_slice(),
        b"[]".as_slice(),
        br#"{"suite":42}"#.as_slice(),
        br#"{"suite":{"test()":{"status":"Pending"}}}"#.as_slice(),
        br#"{"suite":{"test()":{}}}"#.as_slice(),
        br#"{"":{"test()":{"status":"Success"}}}"#.as_slice(),
        br#"{"suite":{"bad\u0000name":{"status":"Success"}}}"#.as_slice(),
    ] {
        let error = normalize_forge_test_results("bad.json", bad, Some("0.2.0"))
            .expect_err("invalid input must be rejected");
        assert!(matches!(error, CryptoSecError::InvalidTestResults(_)));
    }
}
