use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::{Compression, GzBuilder};
use pcara_core::{scan, ScanConfig};
use pcara_cryptosec::{
    apply_triage, build_audit, build_audit_with_options, build_bundle, collect_dependency_metadata,
    generate_keypair_files, load_audit_directory, load_public_key_file,
    normalize_forge_test_results, parse_dependencies_sidecar, parse_test_results_sidecar,
    parse_triage_decisions, render_html, render_markdown, verify_bundle_file, write_audit,
    write_sidecar_files_from_audit, AnalyzerInput, AuditOptions, AuditStatus, CryptoSecError,
    MAX_AUDIT_SIDECAR_BYTES,
};
use pcara_export::{
    schema_errors, CRYPTOSEC_AUDIT_SCHEMA, CRYPTOSEC_BUNDLE_SCHEMA, CRYPTOSEC_DEPENDENCIES_SCHEMA,
    CRYPTOSEC_TEST_RESULTS_SCHEMA,
};
use pcara_semantic::sha256_hex;
use serde_json::{json, Value};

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

fn scan_fixture(name: &str) -> pcara_core::ScanResult {
    let path = fixture_path(name);
    scan(&path, &ScanConfig::default()).expect("fixture scan")
}

fn generated_sidecars() -> (Vec<u8>, Vec<u8>) {
    let metadata_root = fixture_path("cryptosec-evm-metadata");
    let dependencies = collect_dependency_metadata(&metadata_root)
        .expect("dependency metadata")
        .json
        .into_bytes();
    let forge_bytes = fixture_bytes("cryptosec-evm-metadata/forge-test.json");
    let test_results = normalize_forge_test_results("forge-test.json", &forge_bytes, Some("0.2.0"))
        .expect("test results")
        .json
        .into_bytes();
    (dependencies, test_results)
}

fn validate_audit(value: &Value) {
    let errors = schema_errors(CRYPTOSEC_AUDIT_SCHEMA, value).expect("audit schema compiles");
    assert!(errors.is_empty(), "invalid audit manifest: {errors:?}");
}

fn decode_bundle_entries(bytes: &[u8]) -> BTreeMap<String, Vec<u8>> {
    let decoder = GzDecoder::new(bytes);
    let mut archive = tar::Archive::new(decoder);
    let mut entries = BTreeMap::new();
    for entry in archive.entries().expect("tar entries") {
        let mut entry = entry.expect("tar entry");
        let path = entry
            .path()
            .expect("tar entry path")
            .to_string_lossy()
            .to_string();
        let mut data = Vec::new();
        entry.read_to_end(&mut data).expect("read tar entry");
        entries.insert(path, data);
    }
    entries
}

fn repack_bundle(entries: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
    let mut tar_bytes = Vec::new();
    {
        let mut builder = tar::Builder::new(&mut tar_bytes);
        for (name, data) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Regular);
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_uid(0);
            header.set_gid(0);
            header.set_mtime(0);
            builder
                .append_data(&mut header, name, data.as_slice())
                .expect("append tar entry");
        }
        builder.finish().expect("finish tar");
    }
    let mut encoder: GzEncoder<Vec<u8>> = GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(Vec::new(), Compression::new(6));
    encoder.write_all(&tar_bytes).expect("gzip write");
    encoder.finish().expect("gzip finish")
}

#[test]
fn attaches_validated_sidecars_to_audit_manifest_artifacts_and_reports() {
    let root = fixture_path("cryptosec-evm-metadata");
    let scan_result = scan_fixture("cryptosec-evm-metadata");
    let (dependencies, test_results) = generated_sidecars();
    let dependencies_digest = sha256_hex(&dependencies);
    let test_results_digest = sha256_hex(&test_results);
    let forge_input_digest = sha256_hex(&fixture_bytes("cryptosec-evm-metadata/forge-test.json"));

    let base = build_audit(&root, &scan_result.snapshot, scan_result.partial, &[])
        .expect("base audit builds");
    assert!(base.manifest.sidecars.is_none());
    assert_eq!(base.dependencies_json, None);
    assert_eq!(base.test_results_json, None);
    assert_eq!(base.manifest.artifacts.len(), 4);

    let product = build_audit_with_options(
        &root,
        &scan_result.snapshot,
        scan_result.partial,
        &[],
        &AuditOptions {
            dependencies_sidecar: Some(dependencies.clone()),
            test_results_sidecar: Some(test_results.clone()),
            ..AuditOptions::default()
        },
    )
    .expect("audit with sidecars builds");
    let manifest_value: Value =
        serde_json::from_str(&product.manifest_json).expect("manifest JSON");
    validate_audit(&manifest_value);

    let sidecars = product
        .manifest
        .sidecars
        .as_ref()
        .expect("sidecars present");
    let dependencies_info = sidecars
        .dependencies
        .as_ref()
        .expect("dependency sidecar info");
    assert_eq!(dependencies_info.schema_version, "1.0.0");
    assert_eq!(dependencies_info.file, "dependencies.json");
    assert_eq!(dependencies_info.sha256, dependencies_digest);
    assert_eq!(dependencies_info.producer.product, "cryptosec");
    assert_eq!(dependencies_info.frameworks, vec!["foundry", "hardhat"]);
    assert_eq!(dependencies_info.config_file_count, 5);
    assert_eq!(dependencies_info.dependency_count, 6);
    assert_eq!(dependencies_info.remapping_count, 3);
    assert_eq!(dependencies_info.warning_count, 0);
    let test_results_info = sidecars
        .test_results
        .as_ref()
        .expect("test results sidecar info");
    assert_eq!(test_results_info.schema_version, "1.0.0");
    assert_eq!(test_results_info.file, "test-results.json");
    assert_eq!(test_results_info.sha256, test_results_digest);
    assert_eq!(test_results_info.producer.product, "cryptosec");
    assert_eq!(test_results_info.tool.name, "forge");
    assert_eq!(test_results_info.tool.version, "0.2.0");
    assert_eq!(test_results_info.input.file, "forge-test.json");
    assert_eq!(test_results_info.input.sha256, forge_input_digest);
    assert_eq!(test_results_info.summary.suites, 1);
    assert_eq!(test_results_info.summary.tests, 3);
    assert_eq!(test_results_info.summary.passed, 1);
    assert_eq!(test_results_info.summary.failed, 1);
    assert_eq!(test_results_info.summary.skipped, 1);
    assert_eq!(test_results_info.warning_count, 0);

    // Sidecars are recorded context: static status, findings and audit_id are
    // unchanged; artifact digests and report content change.
    assert_eq!(product.manifest.audit_id, base.manifest.audit_id);
    assert_eq!(product.manifest.status, AuditStatus::StaticAnalysisNotRun);
    assert_eq!(product.findings_json, base.findings_json);
    assert_ne!(product.manifest_json, base.manifest_json);
    assert_ne!(product.report_markdown, base.report_markdown);
    assert_eq!(
        product.dependencies_json.as_deref(),
        Some(std::str::from_utf8(&dependencies).expect("utf8"))
    );
    assert_eq!(
        product.test_results_json.as_deref(),
        Some(std::str::from_utf8(&test_results).expect("utf8"))
    );
    let artifact_kinds: Vec<&str> = product
        .manifest
        .artifacts
        .iter()
        .map(|artifact| artifact.kind.as_str())
        .collect();
    assert_eq!(
        artifact_kinds,
        vec![
            "findings-json",
            "findings-sarif",
            "report-markdown",
            "cbom-json",
            "dependencies-json",
            "test-results-json"
        ]
    );
    let dependency_artifact = product
        .manifest
        .artifacts
        .iter()
        .find(|artifact| artifact.kind == "dependencies-json")
        .expect("dependency artifact");
    assert_eq!(dependency_artifact.file, "dependencies.json");
    assert_eq!(dependency_artifact.sha256, dependencies_digest);
    let test_results_artifact = product
        .manifest
        .artifacts
        .iter()
        .find(|artifact| artifact.kind == "test-results-json")
        .expect("test results artifact");
    assert_eq!(test_results_artifact.file, "test-results.json");
    assert_eq!(test_results_artifact.sha256, test_results_digest);
    assert!(product
        .manifest
        .limitations
        .iter()
        .any(|item| item.contains("validated cryptosec-dependencies sidecar")));
    assert!(product
        .manifest
        .limitations
        .iter()
        .any(|item| item.contains("did not execute the tests")));
    assert!(!product
        .manifest
        .unknowns
        .iter()
        .any(|item| item.contains("Attached")));

    let markdown = &product.report_markdown;
    assert!(markdown.contains("## Recorded sidecars (dependency metadata and test results)"));
    assert!(markdown.contains("### Dependency metadata: attached"));
    assert!(markdown.contains("- Declared dependencies: 6"));
    assert!(markdown.contains("- Remappings: 3"));
    assert!(markdown.contains("### Recorded test results: attached"));
    assert!(markdown.contains("- Tool: `forge@0.2.0`"));
    assert!(markdown.contains("- Passed / failed / skipped: 1 / 1 / 1"));
    assert!(markdown
        .contains("does not verify that the recorded output matches the current source tree"));
    assert!(markdown.contains("| `dependencies-json` | `dependencies.json` |"));
    assert!(markdown.contains("| `test-results-json` | `test-results.json` |"));
    let findings: Vec<Value> = serde_json::from_str(&product.findings_json).expect("findings JSON");
    let html = render_html(&product.manifest, &findings);
    assert!(html.contains("<h2>Recorded sidecars (dependency metadata and test results)</h2>"));
    assert!(html.contains("Dependency metadata: attached"));
    assert!(html.contains("Recorded test results: attached"));
    assert!(html.contains("Passed / failed / skipped"));
    assert!(html.contains("forge@0.2.0"));

    // Writing and reloading verifies both sidecar files.
    let temp = tempfile::tempdir().expect("temp dir");
    let audit_dir = temp.path().join("audit");
    let written = write_audit(&audit_dir, &product, false).expect("write audit");
    let names: Vec<String> = written
        .iter()
        .filter_map(|path| path.file_name())
        .map(|name| name.to_string_lossy().to_string())
        .collect();
    assert_eq!(
        names,
        vec![
            "audit.json",
            "findings.json",
            "findings.sarif",
            "report.md",
            "cbom.json",
            "dependencies.json",
            "test-results.json"
        ]
    );
    assert_eq!(
        fs::read(audit_dir.join("dependencies.json")).expect("dependencies file"),
        dependencies
    );
    assert_eq!(
        fs::read(audit_dir.join("test-results.json")).expect("test results file"),
        test_results
    );
    let (loaded_manifest, loaded_findings) =
        load_audit_directory(&audit_dir).expect("valid audit with sidecars");
    assert_eq!(loaded_manifest.sidecars, product.manifest.sidecars);
    assert_eq!(loaded_findings.len(), 0);

    // Tampered or missing sidecars fail closed.
    let original_dependencies = fs::read(audit_dir.join("dependencies.json")).expect("original");
    let mut tampered = original_dependencies.clone();
    tampered.push(b' ');
    fs::write(audit_dir.join("dependencies.json"), &tampered).expect("tamper dependencies");
    let error = load_audit_directory(&audit_dir).expect_err("tampered dependencies rejected");
    assert!(matches!(error, CryptoSecError::InvalidAudit(_)));
    fs::write(audit_dir.join("dependencies.json"), &original_dependencies).expect("restore");
    let original_results = fs::read(audit_dir.join("test-results.json")).expect("original");
    let mut tampered = original_results.clone();
    tampered.extend_from_slice(b"\n");
    fs::write(audit_dir.join("test-results.json"), &tampered).expect("tamper results");
    let error = load_audit_directory(&audit_dir).expect_err("tampered results rejected");
    assert!(matches!(error, CryptoSecError::InvalidAudit(_)));
    fs::write(audit_dir.join("test-results.json"), &original_results).expect("restore");
    fs::remove_file(audit_dir.join("dependencies.json")).expect("remove sidecar");
    let error = load_audit_directory(&audit_dir).expect_err("missing sidecar rejected");
    assert!(matches!(error, CryptoSecError::Io { .. }));

    // Manifest inconsistencies between sidecars and artifact entries fail.
    let mut inconsistent = manifest_value.clone();
    inconsistent["sidecars"]["dependencies"]["sha256"] = json!("0".repeat(64));
    let bad_dir = temp.path().join("bad-audit");
    fs::create_dir_all(&bad_dir).expect("bad dir");
    fs::write(
        bad_dir.join("audit.json"),
        serde_json::to_vec_pretty(&inconsistent).expect("inconsistent JSON"),
    )
    .expect("write inconsistent audit");
    fs::write(bad_dir.join("findings.json"), &product.findings_json).expect("write findings");
    let error = load_audit_directory(&bad_dir).expect_err("inconsistent manifest rejected");
    assert!(matches!(error, CryptoSecError::InvalidAudit(_)));
    let mut stray_artifact = manifest_value.clone();
    stray_artifact
        .as_object_mut()
        .expect("manifest object")
        .remove("sidecars");
    stray_artifact["artifacts"]
        .as_array_mut()
        .expect("artifacts")
        .push(json!({
            "kind": "dependencies-json",
            "file": "dependencies.json",
            "sha256": dependencies_digest
        }));
    fs::write(
        bad_dir.join("audit.json"),
        serde_json::to_vec_pretty(&stray_artifact).expect("stray JSON"),
    )
    .expect("write stray artifact audit");
    let error = load_audit_directory(&bad_dir).expect_err("stray artifact rejected");
    assert!(matches!(error, CryptoSecError::InvalidAudit(_)));
}

#[test]
fn rejects_invalid_sidecar_inputs_and_surfaces_sidecar_warnings() {
    let (dependencies, test_results) = generated_sidecars();

    let parsed_dependencies =
        parse_dependencies_sidecar(&dependencies).expect("valid dependency sidecar");
    assert_eq!(parsed_dependencies.info.dependency_count, 6);
    let parsed_results = parse_test_results_sidecar(&test_results).expect("valid test sidecar");
    assert_eq!(parsed_results.info.summary.tests, 3);

    let dependency_value: Value = serde_json::from_slice(&dependencies).expect("deps JSON");
    let results_value: Value = serde_json::from_slice(&test_results).expect("results JSON");

    assert!(matches!(
        parse_dependencies_sidecar(b"not json"),
        Err(CryptoSecError::InvalidDependencies(_))
    ));
    let mut invalid_scope = dependency_value.clone();
    invalid_scope["dependencies"][0]["scope"] = json!("bogus");
    let errors = schema_errors(CRYPTOSEC_DEPENDENCIES_SCHEMA, &invalid_scope)
        .expect("dependency schema compiles");
    assert!(!errors.is_empty());
    assert!(matches!(
        parse_dependencies_sidecar(&serde_json::to_vec(&invalid_scope).expect("JSON")),
        Err(CryptoSecError::InvalidDependencies(_))
    ));
    let mut wrong_producer = dependency_value.clone();
    wrong_producer["producer"]["product"] = json!("not-cryptosec");
    let error = parse_dependencies_sidecar(&serde_json::to_vec(&wrong_producer).expect("JSON"))
        .expect_err("wrong dependency producer rejected");
    assert!(matches!(error, CryptoSecError::InvalidDependencies(_)));
    assert!(error.to_string().contains("producer must be 'cryptosec'"));

    assert!(matches!(
        parse_test_results_sidecar(b"{}"),
        Err(CryptoSecError::InvalidTestResults(_))
    ));
    let mut invalid_summary = results_value.clone();
    invalid_summary["summary"]["tests"] = json!(-1);
    let errors = schema_errors(CRYPTOSEC_TEST_RESULTS_SCHEMA, &invalid_summary)
        .expect("test results schema compiles");
    assert!(!errors.is_empty());
    assert!(matches!(
        parse_test_results_sidecar(&serde_json::to_vec(&invalid_summary).expect("JSON")),
        Err(CryptoSecError::InvalidTestResults(_))
    ));
    let mut wrong_producer = results_value.clone();
    wrong_producer["producer"]["product"] = json!("not-cryptosec");
    let error = parse_test_results_sidecar(&serde_json::to_vec(&wrong_producer).expect("JSON"))
        .expect_err("wrong test results producer rejected");
    assert!(matches!(error, CryptoSecError::InvalidTestResults(_)));
    assert!(error.to_string().contains("producer must be 'cryptosec'"));
    let oversized = vec![b' '; MAX_AUDIT_SIDECAR_BYTES + 1];
    assert!(matches!(
        parse_dependencies_sidecar(&oversized),
        Err(CryptoSecError::InvalidDependencies(_))
    ));
    assert!(matches!(
        parse_test_results_sidecar(&oversized),
        Err(CryptoSecError::InvalidTestResults(_))
    ));

    // Degraded recorded test results (unknown Forge version, no suites) are
    // surfaced as explicit unknowns and warning counts in the manifest/report.
    let root = fixture_path("cryptosec-evm-metadata");
    let scan_result = scan_fixture("cryptosec-evm-metadata");
    let degraded_results = normalize_forge_test_results("empty.json", b"{}", None)
        .expect("empty recorded output normalizes with warnings")
        .json
        .into_bytes();
    let product = build_audit_with_options(
        &root,
        &scan_result.snapshot,
        scan_result.partial,
        &[],
        &AuditOptions {
            dependencies_sidecar: None,
            test_results_sidecar: Some(degraded_results),
            ..AuditOptions::default()
        },
    )
    .expect("audit with degraded sidecar builds");
    let sidecars = product.manifest.sidecars.as_ref().expect("sidecars");
    assert!(sidecars.dependencies.is_none());
    let info = sidecars.test_results.as_ref().expect("test results info");
    assert_eq!(info.tool.version, "unknown");
    assert_eq!(info.summary.tests, 0);
    assert_eq!(info.warning_count, 2);
    assert!(product
        .manifest
        .unknowns
        .iter()
        .any(|item| item.contains("do not identify the Forge version")));
    assert!(product
        .manifest
        .unknowns
        .iter()
        .any(|item| item.contains("reported 2 warning(s); see test-results.json")));
    assert!(product
        .report_markdown
        .contains("### Dependency metadata: not attached"));
    assert!(product.report_markdown.contains("- Warnings: 2"));
    assert!(product.report_markdown.contains("- Tool: `forge@unknown`"));

    // Invalid bytes fail audit construction before any artifact is written.
    let error = build_audit_with_options(
        &root,
        &scan_result.snapshot,
        scan_result.partial,
        &[],
        &AuditOptions {
            dependencies_sidecar: Some(b"{}".to_vec()),
            ..AuditOptions::default()
        },
    )
    .expect_err("invalid dependency sidecar bytes rejected");
    assert!(matches!(error, CryptoSecError::InvalidDependencies(_)));
    let error = build_audit_with_options(
        &root,
        &scan_result.snapshot,
        scan_result.partial,
        &[],
        &AuditOptions {
            test_results_sidecar: Some(b"[]".to_vec()),
            ..AuditOptions::default()
        },
    )
    .expect_err("invalid test results sidecar bytes rejected");
    assert!(matches!(error, CryptoSecError::InvalidTestResults(_)));
}

#[test]
fn bundles_include_and_verify_attached_sidecars_in_canonical_order() {
    let root = fixture_path("cryptosec-evm-basic");
    let scan_result = scan_fixture("cryptosec-evm-basic");
    let (dependencies, test_results) = generated_sidecars();
    let temp = tempfile::tempdir().expect("temp dir");
    let private_path = temp.path().join("keys/signing.key");
    let public_path = temp.path().join("keys/signing.pub");
    generate_keypair_files(&private_path, &public_path, false).expect("keygen");
    let signing_key = pcara_cryptosec::load_signing_key_file(&private_path).expect("signing key");
    let public_key = load_public_key_file(&public_path).expect("public key");

    let build_dir = |name: &str,
                     dependencies_sidecar: Option<Vec<u8>>,
                     test_results_sidecar: Option<Vec<u8>>| {
        let product = build_audit_with_options(
            &root,
            &scan_result.snapshot,
            scan_result.partial,
            &[AnalyzerInput::slither_json(
                "slither.json",
                fixture_bytes("cryptosec-evm-basic/slither.json"),
                Some("0.11.5".to_string()),
            )],
            &AuditOptions {
                threat_model: None,
                dependencies_sidecar,
                test_results_sidecar,
                ..AuditOptions::default()
            },
        )
        .expect("audit builds");
        let dir = temp.path().join(name);
        write_audit(&dir, &product, true).expect("write audit");
        (product, dir)
    };

    let base_product =
        build_audit(&root, &scan_result.snapshot, scan_result.partial, &[]).expect("plain audit");
    let base_dir = temp.path().join("plain");
    write_audit(&base_dir, &base_product, true).expect("write plain audit");
    let base_bundle = build_bundle(&base_dir, None).expect("plain bundle");
    assert_eq!(
        base_bundle
            .manifest
            .files
            .iter()
            .map(|file| file.path.clone())
            .collect::<Vec<_>>(),
        [
            "audit.json",
            "cbom.json",
            "findings.json",
            "findings.sarif",
            "report.html",
            "report.md"
        ]
        .iter()
        .map(|name| (*name).to_string())
        .collect::<Vec<_>>()
    );

    let (_, both_dir) = build_dir(
        "both",
        Some(dependencies.clone()),
        Some(test_results.clone()),
    );
    let signed_first = build_bundle(&both_dir, Some(&signing_key)).expect("signed bundle");
    let signed_second = build_bundle(&both_dir, Some(&signing_key)).expect("signed bundle again");
    assert_eq!(signed_first.archive, signed_second.archive);
    assert_eq!(signed_first.manifest_json, signed_second.manifest_json);
    assert_ne!(
        signed_first.manifest.bundle_id,
        base_bundle.manifest.bundle_id
    );
    let expected_both = vec![
        "audit.json",
        "cbom.json",
        "dependencies.json",
        "findings.json",
        "findings.sarif",
        "report.html",
        "report.md",
        "test-results.json",
    ];
    assert_eq!(
        signed_first
            .manifest
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect::<Vec<_>>(),
        expected_both
    );
    let bundle_value: Value =
        serde_json::from_str(&signed_first.manifest_json).expect("bundle JSON");
    let errors =
        schema_errors(CRYPTOSEC_BUNDLE_SCHEMA, &bundle_value).expect("bundle schema compiles");
    assert!(errors.is_empty(), "invalid bundle manifest: {errors:?}");
    let entries = decode_bundle_entries(&signed_first.archive);
    assert_eq!(
        entries.keys().map(String::as_str).collect::<Vec<_>>(),
        vec![
            "audit.json",
            "bundle.json",
            "cbom.json",
            "dependencies.json",
            "findings.json",
            "findings.sarif",
            "report.html",
            "report.md",
            "test-results.json"
        ]
    );
    assert_eq!(
        entries.get("dependencies.json").expect("bundled deps"),
        &dependencies
    );
    assert_eq!(
        entries.get("test-results.json").expect("bundled results"),
        &test_results
    );
    let bundle_path = temp.path().join("both.tar.gz");
    pcara_cryptosec::write_bundle_file(&bundle_path, &signed_first, false).expect("write bundle");
    let verification =
        verify_bundle_file(&bundle_path, Some(&public_key)).expect("bundle verifies");
    assert!(verification.signed);
    assert!(verification.signature_verified);
    assert!(verification.trusted_public_key);
    assert_eq!(
        verification.files,
        expected_both
            .iter()
            .map(|name| (*name).to_string())
            .collect::<Vec<_>>()
    );

    // Only-dependencies and only-test-results bundles keep canonical order.
    let (_, deps_only_dir) = build_dir("deps-only", Some(dependencies.clone()), None);
    let deps_only = build_bundle(&deps_only_dir, None).expect("deps-only bundle");
    let deps_files: Vec<&str> = deps_only
        .manifest
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    assert_eq!(
        deps_files,
        vec![
            "audit.json",
            "cbom.json",
            "dependencies.json",
            "findings.json",
            "findings.sarif",
            "report.html",
            "report.md"
        ]
    );
    let deps_verification =
        pcara_cryptosec::verify_bundle_bytes(&deps_only.archive, None).expect("verify deps-only");
    assert_eq!(deps_verification.files, deps_files);
    let (_, results_only_dir) = build_dir("results-only", None, Some(test_results.clone()));
    let results_only = build_bundle(&results_only_dir, None).expect("results-only bundle");
    let results_files: Vec<&str> = results_only
        .manifest
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    assert_eq!(
        results_files,
        vec![
            "audit.json",
            "cbom.json",
            "findings.json",
            "findings.sarif",
            "report.html",
            "report.md",
            "test-results.json"
        ]
    );
    assert!(pcara_cryptosec::verify_bundle_bytes(&results_only.archive, None).is_ok());

    // Tampered sidecar bytes inside the archive fail verification.
    let mut tampered_entries = entries.clone();
    tampered_entries
        .get_mut("dependencies.json")
        .expect("deps entry")
        .extend_from_slice(b"\n");
    let tampered_archive = repack_bundle(&tampered_entries);
    let error = pcara_cryptosec::verify_bundle_bytes(&tampered_archive, Some(&public_key))
        .expect_err("tampered sidecar archive rejected");
    assert!(matches!(error, CryptoSecError::InvalidBundle(_)));

    // A bundle missing a declared sidecar entry fails verification.
    let mut missing_entries = entries.clone();
    missing_entries.remove("dependencies.json");
    let missing_archive = repack_bundle(&missing_entries);
    let error = pcara_cryptosec::verify_bundle_bytes(&missing_archive, Some(&public_key))
        .expect_err("missing sidecar entry rejected");
    assert!(matches!(error, CryptoSecError::InvalidBundle(_)));

    // An audit directory whose sidecar bytes no longer match audit.json cannot
    // be bundled.
    let tampered_dir = temp.path().join("tampered-dir");
    let _ = build_dir("tampered-source", Some(dependencies.clone()), None);
    fs::create_dir_all(&tampered_dir).expect("tampered dir");
    for name in [
        "audit.json",
        "cbom.json",
        "dependencies.json",
        "findings.json",
        "findings.sarif",
        "report.md",
    ] {
        fs::copy(
            temp.path().join("tampered-source").join(name),
            tampered_dir.join(name),
        )
        .expect("copy audit file");
    }
    let mut tampered_sidecar = dependencies.clone();
    tampered_sidecar.extend_from_slice(b"\n");
    fs::write(tampered_dir.join("dependencies.json"), &tampered_sidecar).expect("tamper sidecar");
    let error = build_bundle(&tampered_dir, None).expect_err("tampered sidecar audit rejected");
    assert!(matches!(error, CryptoSecError::InvalidBundle(_)));
}

#[test]
fn triage_preserves_sidecars_and_copies_them_to_separate_output_directories() {
    let root = fixture_path("cryptosec-evm-basic");
    let scan_result = scan_fixture("cryptosec-evm-basic");
    let (dependencies, test_results) = generated_sidecars();
    let product = build_audit_with_options(
        &root,
        &scan_result.snapshot,
        scan_result.partial,
        &[AnalyzerInput::slither_json(
            "slither.json",
            fixture_bytes("cryptosec-evm-basic/slither.json"),
            Some("0.11.5".to_string()),
        )],
        &AuditOptions {
            threat_model: None,
            dependencies_sidecar: Some(dependencies.clone()),
            test_results_sidecar: Some(test_results.clone()),
            ..AuditOptions::default()
        },
    )
    .expect("audit builds");
    let findings: Vec<Value> = serde_json::from_str(&product.findings_json).expect("findings JSON");
    let target = findings
        .iter()
        .find(|finding| finding["rule_id"] == "CRYPTOSEC.SLITHER.REENTRANCY-ETH")
        .expect("reentrancy finding")["finding_id"]
        .as_str()
        .expect("finding id")
        .to_string();
    let decisions = parse_triage_decisions(
        &serde_json::to_vec(&json!({
            "decisions": [{
                "finding_id": target,
                "status": "needs-review",
                "reviewer": "security-auditor",
                "rationale": "Confirm call ordering with a regression test.",
                "evidence_refs": ["test/Sample.t.sol"]
            }]
        }))
        .expect("decisions JSON"),
    )
    .expect("decisions parse");
    let triaged = apply_triage(&product.manifest, findings.clone(), &decisions).expect("triage");

    assert_eq!(triaged.manifest.audit_id, product.manifest.audit_id);
    assert_eq!(triaged.manifest.sidecars, product.manifest.sidecars);
    for kind in ["dependencies-json", "test-results-json"] {
        let before = product
            .manifest
            .artifacts
            .iter()
            .find(|artifact| artifact.kind == kind)
            .expect("sidecar artifact before triage");
        let after = triaged
            .manifest
            .artifacts
            .iter()
            .find(|artifact| artifact.kind == kind)
            .expect("sidecar artifact after triage");
        assert_eq!(before, after);
    }
    assert!(triaged
        .report_markdown
        .contains("## Recorded sidecars (dependency metadata and test results)"));
    assert!(triaged
        .report_markdown
        .contains("CryptoSec did not execute the tests or repository code"));
    let triaged_value: Value =
        serde_json::from_str(&triaged.manifest_json).expect("triaged manifest JSON");
    validate_audit(&triaged_value);
    // Triage rebuilds carry no sidecar bytes; existing files are preserved in place.
    assert_eq!(triaged.dependencies_json, None);
    assert_eq!(triaged.test_results_json, None);

    let temp = tempfile::tempdir().expect("temp dir");
    let audit_dir = temp.path().join("audit");
    write_audit(&audit_dir, &product, false).expect("write initial audit");
    // In-place triage overwrites the report artifacts and leaves sidecars intact.
    write_audit(&audit_dir, &triaged, true).expect("write triaged audit in place");
    let (in_place_manifest, in_place_findings) =
        load_audit_directory(&audit_dir).expect("in-place triaged audit loads");
    assert_eq!(in_place_manifest.sidecars, product.manifest.sidecars);
    assert_eq!(
        fs::read(audit_dir.join("dependencies.json")).expect("deps file"),
        dependencies
    );
    assert_eq!(
        fs::read(audit_dir.join("test-results.json")).expect("results file"),
        test_results
    );
    let updated_finding = in_place_findings
        .iter()
        .find(|finding| finding["finding_id"] == json!(target))
        .expect("updated finding");
    assert_eq!(updated_finding["status"], "needs-review");

    // Writing a triaged audit to a separate directory requires copying the
    // verified sidecar files from the source audit directory.
    let separate_dir = temp.path().join("triaged-copy");
    write_audit(&separate_dir, &triaged, false).expect("write triaged copy");
    let copied = write_sidecar_files_from_audit(&audit_dir, &separate_dir, &triaged.manifest)
        .expect("copy sidecars");
    assert_eq!(copied.len(), 2);
    let (separate_manifest, separate_findings) =
        load_audit_directory(&separate_dir).expect("separate triaged audit loads");
    assert_eq!(separate_manifest.sidecars, product.manifest.sidecars);
    assert_eq!(
        render_markdown(&separate_manifest, &separate_findings),
        triaged.report_markdown
    );
    assert!(!triaged.manifest.limitations.is_empty());
    assert!(!separate_manifest.limitations.is_empty());
    assert_eq!(separate_findings.len(), findings.len());
}
