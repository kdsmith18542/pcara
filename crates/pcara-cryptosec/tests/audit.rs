use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::{Compression, GzBuilder};
use pcara_core::{scan, ScanConfig};
use pcara_cryptosec::{
    apply_triage, build_audit, build_audit_with_options, build_bundle, generate_keypair_files,
    load_audit_directory, load_public_key_file, load_signing_key_file, load_trusted_keys_file,
    parse_public_key_bytes, parse_public_key_hex, parse_signing_key_bytes, parse_signing_key_hex,
    parse_threat_model, parse_triage_decisions, parse_trusted_keys_bytes, public_key_hex,
    public_key_id, render_html, render_markdown, verify_bundle_bytes,
    verify_bundle_bytes_with_trusted_keys, verify_bundle_file, write_audit, write_bundle_file,
    AnalyzerInput, AuditOptions, AuditStatus, CryptoSecError, InputFormat, BUNDLE_ARTIFACT_FILES,
    BUNDLE_SCHEMA_VERSION, CBOM_FILE, CBOM_KIND, MAX_BUNDLE_COMPRESSED_BYTES,
    MAX_BUNDLE_ENTRY_BYTES,
};
use pcara_export::{
    schema_errors, CRYPTOSEC_AUDIT_SCHEMA, CRYPTOSEC_BUNDLE_SCHEMA, FINDING_SCHEMA,
};
use pcara_semantic::sha256_hex;
use serde_json::{json, Value};
use tar::{EntryType, Header};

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

fn validate_manifest(manifest: &Value) {
    let errors = schema_errors(CRYPTOSEC_AUDIT_SCHEMA, manifest).expect("audit schema compiles");
    assert!(errors.is_empty(), "invalid audit manifest: {errors:?}");
}

fn validate_findings(findings: &[Value]) {
    for finding in findings {
        let errors = schema_errors(FINDING_SCHEMA, finding).expect("finding schema compiles");
        assert!(errors.is_empty(), "invalid finding: {errors:?}");
    }
}

#[test]
fn builds_manifest_findings_report_and_artifacts_from_slither_json() {
    let root = fixture_path("cryptosec-evm-basic");
    let scan_result = scan_fixture("cryptosec-evm-basic");
    assert!(!scan_result.partial);
    let input = AnalyzerInput {
        format: InputFormat::SlitherJson,
        file_name: "slither.json".to_string(),
        bytes: fixture_bytes("cryptosec-evm-basic/slither.json"),
        tool_version: Some("0.11.5".to_string()),
    };
    let product = build_audit(&root, &scan_result.snapshot, scan_result.partial, &[input])
        .expect("audit builds");
    let manifest_value = serde_json::to_value(&product.manifest).expect("manifest serializes");
    validate_manifest(&manifest_value);
    assert_eq!(product.manifest.schema_version, "1.0.0");
    assert_eq!(product.manifest.producer.product, "cryptosec");
    assert_eq!(
        product.manifest.snapshot_id,
        scan_result.snapshot.snapshot_id
    );
    assert_eq!(product.manifest.status, AuditStatus::StaticAnalysisImported);
    assert_eq!(product.manifest.project.ecosystem, "evm");
    assert_eq!(product.manifest.project.frameworks, vec!["foundry"]);
    assert_eq!(
        product.manifest.project.compiler.foundry_solc.as_deref(),
        Some("0.8.24")
    );
    assert_eq!(
        product.manifest.project.compiler.evm_versions,
        vec!["cancun"]
    );
    assert_eq!(
        product.manifest.project.compiler.pragma_versions,
        vec!["^0.8.20"]
    );
    assert_eq!(product.manifest.scope.source_files.len(), 1);
    assert_eq!(product.manifest.scope.test_files.len(), 1);
    assert_eq!(product.manifest.scope.config_files.len(), 1);
    assert_eq!(product.manifest.scope.solidity_file_count, 2);
    assert_eq!(product.manifest.coverage.solidity_files_parsed, 2);
    assert_eq!(product.manifest.coverage.solidity_files_partial, 0);
    assert_eq!(product.manifest.coverage.solidity_files_failed, 0);
    assert!(product.manifest.coverage.static_analysis_supplied);
    assert_eq!(product.manifest.tools.analyzers.len(), 1);
    let analyzer = &product.manifest.tools.analyzers[0];
    assert_eq!(analyzer.name, "slither");
    assert_eq!(analyzer.version, "0.11.5");
    assert_eq!(analyzer.format, "slither-json");
    assert_eq!(analyzer.result_count, 2);
    assert_eq!(product.manifest.findings_summary.total, 2);
    assert_eq!(product.manifest.findings_summary.candidate_count, 2);
    assert_eq!(product.manifest.findings_summary.validated_count, 0);
    assert_eq!(product.manifest.findings_summary.by_severity["high"], 1);
    assert_eq!(product.manifest.findings_summary.by_severity["low"], 1);
    assert!(product
        .manifest
        .limitations
        .iter()
        .any(|item| item.contains("not a completed professional audit")));
    assert!(product
        .manifest
        .unknowns
        .iter()
        .any(|item| item.contains("No project-specific threat model")));

    let findings: Vec<Value> = serde_json::from_str(&product.findings_json).expect("findings JSON");
    validate_findings(&findings);
    assert_eq!(findings.len(), 2);
    let reentrancy = findings
        .iter()
        .find(|finding| finding["rule_id"] == "CRYPTOSEC.SLITHER.REENTRANCY-ETH")
        .expect("reentrancy finding");
    assert_eq!(reentrancy["producer"]["product"], "cryptosec");
    assert_eq!(reentrancy["status"], "candidate");
    assert_eq!(reentrancy["severity"], "high");
    assert_eq!(reentrancy["confidence"], "medium");
    assert_eq!(reentrancy["locations"][0]["file_path"], "src/Vault.sol");
    assert_eq!(
        reentrancy["locations"][0]["range"],
        json!({"start_line": 11, "start_column": 5, "end_line": 17, "end_column": 6})
    );
    let snapshot_files: std::collections::BTreeMap<&str, &str> = scan_result
        .snapshot
        .files
        .iter()
        .map(|file| (file.path.as_str(), file.file_id.as_str()))
        .collect();
    let withdraw_symbol = scan_result
        .snapshot
        .symbols
        .iter()
        .find(|symbol| symbol.qualified_name == "src.Vault.Vault.withdraw")
        .expect("withdraw symbol");
    assert_eq!(
        reentrancy["locations"][0]["symbol_id"],
        json!(withdraw_symbol.symbol_id)
    );
    assert_eq!(
        reentrancy["locations"][0]["graph_node_id"],
        json!(snapshot_files["src/Vault.sol"])
    );
    assert!(reentrancy["graph_entities"]
        .as_array()
        .expect("graph entities")
        .contains(&json!(withdraw_symbol.symbol_id)));
    assert_eq!(reentrancy["evidence"][0]["tool"], json!("slither"));
    assert_eq!(reentrancy["evidence"][0]["tool_version"], json!("0.11.5"));
    assert_eq!(
        reentrancy["extensions"]["cryptosec"]["input_format"],
        json!("slither-json")
    );
    assert_eq!(
        reentrancy["extensions"]["cryptosec"]["audit_id"],
        json!(product.manifest.audit_id)
    );
    assert_eq!(
        reentrancy["extensions"]["cryptosec"]["module"],
        json!("pcara-cryptosec")
    );

    assert!(product
        .report_markdown
        .contains("static analysis candidates only"));
    assert!(product
        .report_markdown
        .contains("not** a completed professional audit"));
    assert!(product.report_markdown.contains("cryptosec-evm-basic"));
    assert!(product.report_markdown.contains("foundry.toml"));
    assert!(product
        .report_markdown
        .contains("CRYPTOSEC.SLITHER.REENTRANCY-ETH"));
    assert!(product.report_markdown.contains("slither"));
    assert!(product.report_markdown.contains("0.11.5"));

    let artifacts = &product.manifest.artifacts;
    assert_eq!(artifacts.len(), 4);
    assert_eq!(artifacts[3].file, CBOM_FILE);
    assert_eq!(artifacts[3].kind, CBOM_KIND);
    assert_eq!(
        artifacts[3].sha256,
        sha256_hex(product.cbom_json.as_bytes())
    );
    assert_eq!(artifacts[0].file, "findings.json");
    assert_eq!(artifacts[1].file, "findings.sarif");
    assert_eq!(artifacts[2].file, "report.md");
    assert_eq!(
        artifacts[0].sha256,
        sha256_hex(product.findings_json.as_bytes())
    );
    assert_eq!(
        artifacts[1].sha256,
        sha256_hex(product.findings_sarif_json.as_bytes())
    );
    assert_eq!(
        artifacts[2].sha256,
        sha256_hex(product.report_markdown.as_bytes())
    );

    let temp = tempfile::tempdir().expect("temp dir");
    let output = temp.path().join("audit");
    let written = write_audit(&output, &product, false).expect("audit writes");
    assert_eq!(written.len(), 5);
    assert_eq!(
        fs::read_to_string(output.join(CBOM_FILE)).expect("cbom.json"),
        product.cbom_json
    );
    assert_eq!(
        fs::read_to_string(output.join("audit.json")).expect("audit.json"),
        product.manifest_json
    );
    assert_eq!(
        fs::read_to_string(output.join("findings.json")).expect("findings.json"),
        product.findings_json
    );
    assert_eq!(
        fs::read_to_string(output.join("findings.sarif")).expect("findings.sarif"),
        product.findings_sarif_json
    );
    assert_eq!(
        fs::read_to_string(output.join("report.md")).expect("report.md"),
        product.report_markdown
    );
    let sarif: Value = serde_json::from_str(&product.findings_sarif_json).expect("SARIF JSON");
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["runs"][0]["results"]
            .as_array()
            .expect("results")
            .len(),
        2
    );
    assert!(matches!(
        write_audit(&output, &product, false),
        Err(CryptoSecError::OutputExists(_))
    ));
    write_audit(&output, &product, true).expect("force overwrite");
}

#[test]
fn imports_sarif_and_preserves_source_status_without_auto_promotion() {
    let root = fixture_path("cryptosec-evm-basic");
    let scan_result = scan_fixture("cryptosec-evm-basic");
    let mut document: Value =
        serde_json::from_slice(&fixture_bytes("cryptosec-evm-basic/slither.sarif"))
            .expect("SARIF fixture");
    assert_eq!(
        document["runs"][0]["results"][0]["properties"]["status"],
        "candidate"
    );
    document["runs"][0]["results"][0]["properties"]["status"] = json!("validated");
    let bytes = serde_json::to_vec_pretty(&document).expect("SARIF serialize");
    let product = build_audit(
        &root,
        &scan_result.snapshot,
        scan_result.partial,
        &[AnalyzerInput::sarif("slither.sarif", bytes)],
    )
    .expect("SARIF audit builds");
    let manifest_value = serde_json::to_value(&product.manifest).expect("manifest");
    validate_manifest(&manifest_value);
    assert_eq!(product.manifest.status, AuditStatus::StaticAnalysisImported);
    assert_eq!(product.manifest.tools.analyzers.len(), 1);
    assert_eq!(product.manifest.tools.analyzers[0].name, "Slither");
    assert_eq!(product.manifest.tools.analyzers[0].version, "0.11.5");
    assert_eq!(product.manifest.tools.analyzers[0].format, "sarif");
    assert_eq!(product.manifest.tools.analyzers[0].result_count, 1);
    assert_eq!(product.manifest.findings_summary.total, 1);
    assert_eq!(product.manifest.findings_summary.validated_count, 1);
    assert_eq!(product.manifest.findings_summary.candidate_count, 0);
    let findings: Vec<Value> = serde_json::from_str(&product.findings_json).expect("findings");
    validate_findings(&findings);
    let finding = &findings[0];
    assert_eq!(finding["status"], "validated");
    assert_eq!(finding["rule_id"], "CRYPTOSEC.SLITHER.REENTRANCY-ETH");
    assert_eq!(finding["producer"]["product"], "cryptosec");
    assert_eq!(finding["evidence"][0]["tool"], "Slither");
    assert_eq!(finding["evidence"][0]["tool_version"], "0.11.5");
    assert_eq!(finding["extensions"]["cryptosec"]["input_format"], "sarif");
    assert_eq!(finding["locations"][0]["file_path"], "src/Vault.sol");
    let withdraw_symbol = scan_result
        .snapshot
        .symbols
        .iter()
        .find(|symbol| symbol.qualified_name == "src.Vault.Vault.withdraw")
        .expect("withdraw symbol");
    assert_eq!(
        finding["locations"][0]["symbol_id"],
        json!(withdraw_symbol.symbol_id)
    );
    assert!(product.report_markdown.contains("validated"));
}

#[test]
fn no_analyzer_input_is_explicitly_not_run_not_clean() {
    let root = fixture_path("cryptosec-evm-basic");
    let scan_result = scan_fixture("cryptosec-evm-basic");
    let product = build_audit(&root, &scan_result.snapshot, scan_result.partial, &[])
        .expect("classification-only audit");
    let manifest_value = serde_json::to_value(&product.manifest).expect("manifest");
    validate_manifest(&manifest_value);
    assert_eq!(product.manifest.status, AuditStatus::StaticAnalysisNotRun);
    assert_eq!(product.manifest.findings_summary.total, 0);
    assert!(product.manifest.tools.analyzers.is_empty());
    assert!(!product.manifest.coverage.static_analysis_supplied);
    assert!(product
        .manifest
        .limitations
        .iter()
        .any(|item| item.contains("No static analyzer results were supplied")));
    assert!(product
        .report_markdown
        .contains("No static analyzer results were supplied"));
    assert!(product
        .report_markdown
        .contains("not** a completed professional audit"));
    let findings: Vec<Value> = serde_json::from_str(&product.findings_json).expect("findings");
    assert!(findings.is_empty());
    let sarif: Value = serde_json::from_str(&product.findings_sarif_json).expect("SARIF");
    assert_eq!(sarif["version"], "2.1.0");
}

#[test]
fn unknown_tool_version_and_skipped_locations_are_visible() {
    let root = fixture_path("cryptosec-evm-basic");
    let scan_result = scan_fixture("cryptosec-evm-basic");
    let mut document: Value =
        serde_json::from_slice(&fixture_bytes("cryptosec-evm-basic/slither.json"))
            .expect("slither fixture");
    let detectors = document["results"]["detectors"]
        .as_array_mut()
        .expect("detectors");
    detectors.push(json!({
        "check": "outside-scope",
        "impact": "High",
        "confidence": "High",
        "description": "Element outside repository",
        "elements": [{
            "type": "node",
            "name": "external",
            "source_mapping": {
                "filename_absolute": "/etc/passwd",
                "lines": [1],
                "starting_column": 1,
                "ending_column": 2
            }
        }]
    }));
    let bytes = serde_json::to_vec_pretty(&document).expect("serialize");
    let product = build_audit(
        &root,
        &scan_result.snapshot,
        scan_result.partial,
        &[AnalyzerInput {
            format: InputFormat::SlitherJson,
            file_name: "slither.json".to_string(),
            bytes,
            tool_version: None,
        }],
    )
    .expect("audit builds with diagnostics");
    let manifest_value = serde_json::to_value(&product.manifest).expect("manifest");
    validate_manifest(&manifest_value);
    assert_eq!(product.manifest.status, AuditStatus::StaticAnalysisPartial);
    assert_eq!(product.manifest.tools.analyzers[0].version, "unknown");
    assert_eq!(product.manifest.tools.analyzers[0].result_count, 3);
    assert_eq!(product.manifest.findings_summary.total, 2);
    assert!(product
        .manifest
        .unknowns
        .iter()
        .any(|item| item.contains("Analyzer tool version was not present")));
    assert!(product
        .manifest
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == "cryptosec.slither.result_skipped_no_location"));
    assert!(product
        .manifest
        .limitations
        .iter()
        .any(|item| item.contains("static analysis candidates only")));
}

#[test]
fn maps_absolute_slither_paths_inside_repository_and_rejects_outside_paths() {
    let root = fixture_path("cryptosec-evm-basic");
    let scan_result = scan_fixture("cryptosec-evm-basic");
    let absolute_source = root.join("src/Vault.sol");
    let document = json!({
        "success": true,
        "error": null,
        "version": "0.11.5",
        "results": {
            "detectors": [
                {
                    "check": "reentrancy-eth",
                    "impact": "High",
                    "confidence": "High",
                    "description": "Reentrancy candidate",
                    "elements": [
                        {
                            "type": "function",
                            "name": "withdraw",
                            "source_mapping": {
                                "filename_absolute": absolute_source.display().to_string(),
                                "filename_short": "../wrong/path.sol",
                                "lines": [11, 12, 13, 14, 15, 16, 17],
                                "starting_column": 5,
                                "ending_column": 6
                            }
                        }
                    ]
                },
                {
                    "check": "outside-scope",
                    "impact": "Medium",
                    "confidence": "Low",
                    "description": "Outside path candidate",
                    "elements": [
                        {
                            "type": "node",
                            "name": "external",
                            "source_mapping": {
                                "filename_absolute": "/etc/passwd",
                                "lines": [1],
                                "starting_column": 1,
                                "ending_column": 2
                            }
                        }
                    ]
                }
            ]
        }
    });
    let product = build_audit(
        &root,
        &scan_result.snapshot,
        scan_result.partial,
        &[AnalyzerInput::slither_json(
            "slither.json",
            serde_json::to_vec(&document).expect("serialize"),
            Some("0.11.5".to_string()),
        )],
    )
    .expect("audit builds");
    let findings: Vec<Value> = serde_json::from_str(&product.findings_json).expect("findings");
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["locations"][0]["file_path"], "src/Vault.sol");
    assert_eq!(findings[0]["evidence"][0]["tool_version"], "0.11.5");
    assert!(product
        .manifest
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == "cryptosec.slither.result_skipped_no_location"));
}

#[test]
fn rejects_non_evm_and_malformed_or_failed_analyzer_inputs() {
    let python_root = fixture_path("python-basic");
    let python_scan = scan_fixture("python-basic");
    assert!(matches!(
        build_audit(
            &python_root,
            &python_scan.snapshot,
            python_scan.partial,
            &[]
        ),
        Err(CryptoSecError::NoSoliditySources(_))
    ));

    let root = fixture_path("cryptosec-evm-basic");
    let scan_result = scan_fixture("cryptosec-evm-basic");
    assert!(matches!(
        build_audit(
            &root,
            &scan_result.snapshot,
            scan_result.partial,
            &[AnalyzerInput::slither_json(
                "bad.json",
                b"not json".to_vec(),
                None
            )]
        ),
        Err(CryptoSecError::InvalidAnalyzerInput { .. })
    ));
    let failed = json!({"success": false, "error": "compilation failed", "results": {}});
    assert!(matches!(
        build_audit(
            &root,
            &scan_result.snapshot,
            scan_result.partial,
            &[AnalyzerInput::slither_json(
                "failed.json",
                serde_json::to_vec(&failed).expect("serialize"),
                None
            )]
        ),
        Err(CryptoSecError::InvalidAnalyzerInput { .. })
    ));
    let mut sarif: Value =
        serde_json::from_slice(&fixture_bytes("cryptosec-evm-basic/slither.sarif")).expect("SARIF");
    sarif["version"] = json!("2.0.0");
    assert!(matches!(
        build_audit(
            &root,
            &scan_result.snapshot,
            scan_result.partial,
            &[AnalyzerInput::sarif(
                "bad.sarif",
                serde_json::to_vec(&sarif).expect("serialize")
            )]
        ),
        Err(CryptoSecError::InvalidAnalyzerInput { .. })
    ));
}

#[test]
fn hardhat_configuration_is_parsed_statically_without_execution() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path();
    fs::create_dir_all(root.join("contracts")).expect("contracts dir");
    fs::create_dir_all(root.join("test")).expect("test dir");
    let marker = root.join("EXECUTED");
    fs::write(
        root.join("hardhat.config.ts"),
        format!(
            "const fs = require('fs');\nfs.writeFileSync({:?}, 'executed');\nconst config = {{\n  solidity: {{ compilers: [{{ version: \"0.8.24\", settings: {{ evmVersion: \"cancun\" }} }}, {{ version: \"0.8.27\" }}] }},\n}};\nexport default config;\n",
            marker.display().to_string()
        ),
    )
    .expect("hardhat config");
    fs::write(
        root.join("contracts/Tiny.sol"),
        "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.24;\ncontract Tiny { function ping() external pure returns (uint256) { return 1; } }\n",
    )
    .expect("sol");
    fs::write(
        root.join("test/Tiny.t.sol"),
        "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.24;\ncontract TinyTest {}\n",
    )
    .expect("test sol");
    let scan_result = scan(root, &ScanConfig::default()).expect("scan");
    let product =
        build_audit(root, &scan_result.snapshot, scan_result.partial, &[]).expect("audit");
    validate_manifest(&serde_json::to_value(&product.manifest).expect("manifest"));
    assert_eq!(product.manifest.project.frameworks, vec!["hardhat"]);
    assert_eq!(
        product.manifest.project.compiler.hardhat_solc_versions,
        vec!["0.8.24", "0.8.27"]
    );
    assert_eq!(
        product.manifest.project.compiler.evm_versions,
        vec!["cancun"]
    );
    assert!(!marker.exists(), "Hardhat config must never be executed");
}

#[test]
fn threat_model_input_is_validated_and_reflected_in_manifest_and_report() {
    let root = fixture_path("cryptosec-evm-basic");
    let scan_result = scan_fixture("cryptosec-evm-basic");
    let threats = parse_threat_model(&fixture_bytes("cryptosec-evm-basic/threat-model.json"))
        .expect("threat model parses");
    assert_eq!(threats.status, "provided");
    assert_eq!(threats.assets.len(), 2);
    assert_eq!(threats.actors.len(), 3);
    assert_eq!(threats.trust_boundaries.len(), 2);
    assert_eq!(threats.assumptions.len(), 2);
    let product = build_audit_with_options(
        &root,
        &scan_result.snapshot,
        scan_result.partial,
        &[],
        &AuditOptions {
            threat_model: Some(threats.clone()),
            ..AuditOptions::default()
        },
    )
    .expect("audit builds with threat model");
    validate_manifest(&serde_json::to_value(&product.manifest).expect("manifest"));
    assert_eq!(product.manifest.threat_model.status, "provided");
    assert_eq!(product.manifest.threat_model.assets, threats.assets);
    assert_eq!(product.manifest.threat_model.actors, threats.actors);
    assert_eq!(
        product.manifest.threat_model.trust_boundaries,
        threats.trust_boundaries
    );
    assert_eq!(
        product.manifest.threat_model.assumptions,
        threats.assumptions
    );
    assert!(!product
        .manifest
        .unknowns
        .iter()
        .any(|item| item.contains("No project-specific threat model")));
    assert!(product.report_markdown.contains("- Status: `provided`"));
    assert!(product.report_markdown.contains("Vault user deposits"));
    assert!(product
        .report_markdown
        .contains("contract versus arbitrary external caller"));

    assert!(matches!(
        parse_threat_model(br#"{"assets":[],"actors":[],"trust_boundaries":[],"assumptions":[]}"#),
        Err(CryptoSecError::InvalidThreatModel(_))
    ));
    assert!(matches!(
        parse_threat_model(
            br#"{"assets":["a"],"actors":[],"trust_boundaries":[],"assumptions":[],"extra":1}"#
        ),
        Err(CryptoSecError::InvalidThreatModel(_))
    ));
    assert!(matches!(
        parse_threat_model(
            br#"{"assets":[""],"actors":[],"trust_boundaries":[],"assumptions":[]}"#
        ),
        Err(CryptoSecError::InvalidThreatModel(_))
    ));
}

#[test]
fn triage_decisions_add_manual_review_evidence_and_are_idempotent() {
    let root = fixture_path("cryptosec-evm-basic");
    let scan_result = scan_fixture("cryptosec-evm-basic");
    let product = build_audit(
        &root,
        &scan_result.snapshot,
        scan_result.partial,
        &[AnalyzerInput::slither_json(
            "slither.json",
            fixture_bytes("cryptosec-evm-basic/slither.json"),
            Some("0.11.5".to_string()),
        )],
    )
    .expect("audit builds");
    let original_audit_id = product.manifest.audit_id.clone();
    let findings: Vec<Value> = serde_json::from_str(&product.findings_json).expect("findings JSON");
    let reentrancy_id = findings
        .iter()
        .find(|finding| finding["rule_id"] == "CRYPTOSEC.SLITHER.REENTRANCY-ETH")
        .expect("reentrancy finding")["finding_id"]
        .as_str()
        .expect("finding id")
        .to_string();

    let temp = tempfile::tempdir().expect("temp dir");
    let audit_dir = temp.path().join("audit");
    write_audit(&audit_dir, &product, false).expect("write audit");
    let (loaded_manifest, loaded_findings) =
        load_audit_directory(&audit_dir).expect("load audit directory");
    assert_eq!(loaded_manifest.audit_id, original_audit_id);
    assert_eq!(loaded_findings.len(), 2);

    let tampered_dir = temp.path().join("tampered");
    write_audit(&tampered_dir, &product, false).expect("write audit copy");
    let tampered_path = tampered_dir.join("findings.json");
    let tampered_text = fs::read_to_string(&tampered_path).expect("findings text");
    fs::write(
        &tampered_path,
        tampered_text.replace("candidate", "validated"),
    )
    .expect("tamper findings");
    assert!(matches!(
        load_audit_directory(&tampered_dir),
        Err(CryptoSecError::InvalidAudit(_))
    ));

    let decisions_json = json!({
        "decisions": [{
            "finding_id": reentrancy_id,
            "status": "needs-review",
            "reviewer": "security-auditor",
            "rationale": "Confirm external-call ordering and add a reentrancy regression test.",
            "reviewed_at": "2026-12-15T17:00:00Z",
            "evidence_refs": ["tests/Vault.reentrancy.t.sol"]
        }]
    });
    let decisions = parse_triage_decisions(
        &serde_json::to_vec_pretty(&decisions_json).expect("serialize decisions"),
    )
    .expect("triage decisions parse");
    let triaged =
        apply_triage(&loaded_manifest, loaded_findings, &decisions).expect("triage applies");
    validate_manifest(&serde_json::to_value(&triaged.manifest).expect("manifest"));
    assert_eq!(triaged.manifest.audit_id, original_audit_id);
    assert_eq!(triaged.manifest.findings_summary.total, 2);
    assert_eq!(triaged.manifest.findings_summary.candidate_count, 1);
    assert_eq!(triaged.manifest.findings_summary.validated_count, 0);
    assert_eq!(
        triaged.manifest.findings_summary.by_status["needs-review"],
        1
    );
    assert_eq!(triaged.manifest.findings_summary.by_status["candidate"], 1);
    assert!(triaged
        .manifest
        .limitations
        .iter()
        .any(|item| item.contains("Human triage decisions")));
    assert!(triaged.report_markdown.contains("manual-review"));
    assert!(triaged.report_markdown.contains("security-auditor"));
    assert!(triaged
        .report_markdown
        .contains("Confirm external-call ordering"));
    assert!(triaged.report_markdown.contains("needs-review"));
    let triaged_findings: Vec<Value> =
        serde_json::from_str(&triaged.findings_json).expect("triaged findings");
    validate_findings(&triaged_findings);
    let updated = triaged_findings
        .iter()
        .find(|finding| finding["finding_id"] == reentrancy_id)
        .expect("updated finding");
    assert_eq!(updated["status"], "needs-review");
    let manual = updated["evidence"]
        .as_array()
        .expect("evidence")
        .iter()
        .find(|record| record["kind"] == "manual-review")
        .expect("manual review evidence");
    assert_eq!(manual["tool"], "human-triage");
    assert_eq!(
        manual["description"],
        "Confirm external-call ordering and add a reentrancy regression test."
    );
    assert_eq!(manual["facts"]["reviewer"], "security-auditor");
    assert_eq!(manual["facts"]["previous_status"], "candidate");
    assert_eq!(manual["facts"]["status"], "needs-review");
    assert_eq!(
        manual["facts"]["evidence_refs"],
        json!(["tests/Vault.reentrancy.t.sol"])
    );
    assert_eq!(
        updated["extensions"]["cryptosec"]["triage"]["reviewer"],
        "security-auditor"
    );
    assert_eq!(
        updated["extensions"]["cryptosec"]["triage"]["previous_status"],
        "candidate"
    );
    assert_eq!(
        updated["extensions"]["cryptosec"]["triage"]["manual_review"],
        true
    );
    assert!(triaged
        .report_markdown
        .contains("tests/Vault.reentrancy.t.sol"));

    // Re-applying the same decision is idempotent.
    let repeated = apply_triage(&triaged.manifest, triaged_findings.clone(), &decisions)
        .expect("repeat triage");
    assert_eq!(repeated.manifest_json, triaged.manifest_json);
    assert_eq!(repeated.findings_json, triaged.findings_json);
    assert_eq!(repeated.report_markdown, triaged.report_markdown);

    // A later decision preserves prior manual-review history and updates status.
    let validated_json = json!({
        "decisions": [{
            "finding_id": reentrancy_id,
            "status": "validated",
            "reviewer": "lead-reviewer",
            "rationale": "Reproduction confirmed in an isolated test harness.",
            "evidence_refs": ["artifacts/repro-001.log"]
        }]
    });
    let validated_decisions =
        parse_triage_decisions(&serde_json::to_vec_pretty(&validated_json).expect("serialize"))
            .expect("validated decision parses");
    let validated = apply_triage(&triaged.manifest, triaged_findings, &validated_decisions)
        .expect("validated triage applies");
    assert_eq!(validated.manifest.audit_id, original_audit_id);
    assert_eq!(validated.manifest.findings_summary.validated_count, 1);
    assert_eq!(validated.manifest.findings_summary.candidate_count, 1);
    let validated_findings: Vec<Value> =
        serde_json::from_str(&validated.findings_json).expect("validated findings");
    validate_findings(&validated_findings);
    let updated = validated_findings
        .iter()
        .find(|finding| finding["finding_id"] == reentrancy_id)
        .expect("validated finding");
    assert_eq!(updated["status"], "validated");
    let manual_count = updated["evidence"]
        .as_array()
        .expect("evidence")
        .iter()
        .filter(|record| record["kind"] == "manual-review")
        .count();
    assert_eq!(manual_count, 2);
    assert_eq!(
        updated["extensions"]["cryptosec"]["triage"]["previous_status"],
        "needs-review"
    );
    assert!(validated.report_markdown.contains("lead-reviewer"));
    assert!(validated.report_markdown.contains("validated"));

    // Unknown, duplicate and invalid triage inputs are rejected clearly.
    let unknown = json!({
        "decisions": [{
            "finding_id": format!("finding:sha256:{}", "0".repeat(64)),
            "status": "validated",
            "reviewer": "reviewer",
            "rationale": "unknown"
        }]
    });
    let unknown = parse_triage_decisions(&serde_json::to_vec(&unknown).expect("serialize"))
        .expect("syntactically valid unknown decision");
    assert!(matches!(
        apply_triage(
            &triaged.manifest,
            triaged_findings_for_error(&triaged),
            &unknown
        ),
        Err(CryptoSecError::InvalidTriage(_))
    ));
    let duplicate = json!({
        "decisions": [
            {"finding_id": reentrancy_id, "status": "validated", "reviewer": "a", "rationale": "x"},
            {"finding_id": reentrancy_id, "status": "false-positive", "reviewer": "b", "rationale": "y"}
        ]
    });
    assert!(matches!(
        parse_triage_decisions(&serde_json::to_vec(&duplicate).expect("serialize")),
        Err(CryptoSecError::InvalidTriage(_))
    ));
    let invalid_status = json!({
        "decisions": [{
            "finding_id": reentrancy_id,
            "status": "totally-fine",
            "reviewer": "a",
            "rationale": "x"
        }]
    });
    assert!(matches!(
        parse_triage_decisions(&serde_json::to_vec(&invalid_status).expect("serialize")),
        Err(CryptoSecError::InvalidTriage(_))
    ));
    assert!(matches!(
        parse_triage_decisions(br#"{"decisions":[]}"#),
        Err(CryptoSecError::InvalidTriage(_))
    ));
}

fn triaged_findings_for_error(product: &pcara_cryptosec::AuditProduct) -> Vec<Value> {
    let temp = tempfile::tempdir().expect("temp dir");
    write_audit(temp.path(), product, false).expect("write");
    load_audit_directory(temp.path()).expect("load").1
}

#[test]
fn html_report_is_self_contained_escaped_and_deterministic() {
    let root = fixture_path("cryptosec-evm-basic");
    let scan_result = scan_fixture("cryptosec-evm-basic");
    let malicious_threat_model = parse_threat_model(
        br#"{
            "assets": ["<script>alert('x')</script> & \"vault\""],
            "actors": ["attacker"],
            "trust_boundaries": ["external calls"],
            "assumptions": ["solidity ^0.8.20"]
        }"#,
    )
    .expect("threat model allows literal characters that must be escaped");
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
            threat_model: Some(malicious_threat_model),
            ..AuditOptions::default()
        },
    )
    .expect("audit builds");
    let mut findings: Vec<Value> = serde_json::from_str(&product.findings_json).expect("findings");
    let target = findings
        .iter()
        .find(|finding| finding["rule_id"] == "CRYPTOSEC.SLITHER.REENTRANCY-ETH")
        .expect("reentrancy finding")["finding_id"]
        .as_str()
        .expect("finding id")
        .to_string();
    findings[0]["title"] = json!("<img src=x onerror=alert(1)>");
    findings[0]["description"] = json!("</script><script>alert(1)</script>");
    let decisions = parse_triage_decisions(
        &serde_json::to_vec(&json!({
            "decisions": [{
                "finding_id": target,
                "status": "needs-review",
                "reviewer": "<script>reviewer</script>",
                "rationale": "Check <b>call ordering</b> & tests.",
                "evidence_refs": ["tests/<unsafe>.t.sol"]
            }]
        }))
        .expect("decision JSON"),
    )
    .expect("decisions parse");
    let triaged = apply_triage(&product.manifest, findings, &decisions).expect("triage applies");
    let triaged_findings: Vec<Value> =
        serde_json::from_str(&triaged.findings_json).expect("findings");
    let html = render_html(&triaged.manifest, &triaged_findings);
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("<meta http-equiv=\"Content-Security-Policy\""));
    assert!(html.contains("default-src 'none'"));
    assert!(html.contains("Static-analysis warning:"));
    assert!(html.contains("not</strong> a completed professional audit"));
    assert!(html.contains("id=\"filter-status\""));
    assert!(html.contains("id=\"filter-search\""));
    assert!(html.contains("data-finding"));
    assert!(html.contains("CRYPTOSEC.SLITHER.REENTRANCY-ETH"));
    assert!(html.contains("needs-review"));
    assert!(html.contains("Check &lt;b&gt;call ordering&lt;/b&gt; &amp; tests."));
    assert!(html.contains("&lt;script&gt;reviewer&lt;/script&gt;"));
    assert!(html.contains("tests/&lt;unsafe&gt;.t.sol"));
    assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
    assert!(
        html.contains("&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt; &amp; &quot;vault&quot;")
    );
    assert!(html.contains("&lt;/script&gt;&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("<script>alert"));
    assert!(!html.contains("<img src=x"));
    assert!(!html.contains("<script>reviewer"));
    assert_eq!(html, render_html(&triaged.manifest, &triaged_findings));
    assert_eq!(
        render_markdown(&triaged.manifest, &triaged_findings),
        triaged.report_markdown
    );
}

struct ExtractedBundle {
    order: Vec<String>,
    entries: BTreeMap<String, Vec<u8>>,
    metadata: BTreeMap<String, (u32, u64, u64, u64, EntryType)>,
}

fn build_fixture_audit_dir(parent: &Path) -> PathBuf {
    let root = fixture_path("cryptosec-evm-basic");
    let scan_result = scan_fixture("cryptosec-evm-basic");
    let product = build_audit(
        &root,
        &scan_result.snapshot,
        scan_result.partial,
        &[AnalyzerInput::slither_json(
            "slither.json",
            fixture_bytes("cryptosec-evm-basic/slither.json"),
            Some("0.11.5".to_string()),
        )],
    )
    .expect("fixture audit builds");
    let audit_dir = parent.join("audit");
    write_audit(&audit_dir, &product, true).expect("fixture audit writes");
    audit_dir
}

fn extract_bundle(bytes: &[u8]) -> ExtractedBundle {
    let mut archive = tar::Archive::new(GzDecoder::new(bytes));
    let mut order = Vec::new();
    let mut entries = BTreeMap::new();
    let mut metadata = BTreeMap::new();
    for entry in archive.entries().expect("tar entries") {
        let mut entry = entry.expect("tar entry");
        let path = entry
            .path()
            .expect("tar path")
            .to_string_lossy()
            .to_string();
        let header = entry.header();
        let meta = (
            header.mode().expect("mode"),
            header.uid().expect("uid"),
            header.gid().expect("gid"),
            header.mtime().expect("mtime"),
            header.entry_type(),
        );
        let mut data = Vec::new();
        entry.read_to_end(&mut data).expect("entry data");
        order.push(path.clone());
        entries.insert(path.clone(), data);
        metadata.insert(path, meta);
    }
    ExtractedBundle {
        order,
        entries,
        metadata,
    }
}

fn gzip_deterministic(tar_bytes: &[u8]) -> Vec<u8> {
    let encoder = GzBuilder::new()
        .mtime(0)
        .operating_system(255)
        .write(Vec::new(), Compression::new(6));
    let mut encoder: GzEncoder<Vec<u8>> = encoder;
    encoder.write_all(tar_bytes).expect("gzip write");
    encoder.finish().expect("gzip finish")
}

fn raw_tar_entry(name: &str, data: &[u8], entry_type: EntryType) -> Vec<u8> {
    let mut header = Header::new_gnu();
    header.set_entry_type(entry_type);
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    let name_bytes = name.as_bytes();
    assert!(name_bytes.len() <= 100);
    header.as_mut_bytes()[..name_bytes.len()].copy_from_slice(name_bytes);
    header.set_cksum();
    let mut block = header.as_bytes().to_vec();
    block.extend_from_slice(data);
    let padding = (512 - (data.len() % 512)) % 512;
    block.resize(block.len() + padding, 0);
    block
}

fn tar_gz_entries(entries: &[(&str, &[u8], EntryType)]) -> Vec<u8> {
    let mut tar_bytes = Vec::new();
    for &(name, data, entry_type) in entries {
        tar_bytes.extend(raw_tar_entry(name, data, entry_type));
    }
    tar_bytes.extend_from_slice(&[0u8; 1024]);
    gzip_deterministic(&tar_bytes)
}

fn repack_entries(entries: &BTreeMap<String, Vec<u8>>) -> Vec<u8> {
    let mut tar_bytes = Vec::new();
    for (name, data) in entries {
        tar_bytes.extend(raw_tar_entry(name, data, EntryType::Regular));
    }
    tar_bytes.extend_from_slice(&[0u8; 1024]);
    gzip_deterministic(&tar_bytes)
}

/// Bundle files for an audit written today: the canonical artifacts with the
/// crypto inventory (`cbom.json`) after `audit.json`.
fn artifact_names() -> Vec<String> {
    let mut names: Vec<String> = BUNDLE_ARTIFACT_FILES
        .iter()
        .map(|name| (*name).to_string())
        .collect();
    names.insert(1, CBOM_FILE.to_string());
    names
}

#[test]
fn builds_and_verifies_deterministic_signed_report_bundle() {
    let temp = tempfile::tempdir().expect("temp dir");
    let audit_dir = build_fixture_audit_dir(temp.path());
    let (audit, findings) = load_audit_directory(&audit_dir).expect("valid audit");
    let private_path = temp.path().join("keys/signing.key");
    let public_path = temp.path().join("keys/signing.pub");
    let generated = generate_keypair_files(&private_path, &public_path, false).expect("keygen");
    assert_eq!(generated.public_key.len(), 64);
    assert!(generated
        .public_key
        .chars()
        .all(|character| character.is_ascii_hexdigit()));
    assert_eq!(generated.private_key_path, private_path);
    assert_eq!(generated.public_key_path, public_path);

    let private_text = fs::read_to_string(&private_path).expect("private key file");
    assert_eq!(private_text.len(), 65);
    assert!(private_text.ends_with('\n'));
    assert_eq!(private_text.trim().len(), 64);
    assert_ne!(private_text.trim(), generated.public_key);
    let public_text = fs::read_to_string(&public_path).expect("public key file");
    assert_eq!(public_text, format!("{}\n", generated.public_key));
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
    let signing_key = load_signing_key_file(&private_path).expect("load signing key");
    let verifying_key = load_public_key_file(&public_path).expect("load public key");
    assert_eq!(hex::encode(verifying_key.to_bytes()), generated.public_key);
    assert_eq!(
        hex::encode(
            parse_signing_key_hex(private_text.trim())
                .expect("parse signing key")
                .verifying_key()
                .to_bytes()
        ),
        generated.public_key
    );
    assert_eq!(
        parse_public_key_hex(public_text.trim()).expect("parse public key"),
        verifying_key
    );

    let signed_first = build_bundle(&audit_dir, Some(&signing_key)).expect("signed bundle");
    let signed_second = build_bundle(&audit_dir, Some(&signing_key)).expect("signed bundle 2");
    assert_eq!(signed_first.archive, signed_second.archive);
    assert_eq!(signed_first.manifest_json, signed_second.manifest_json);
    let unsigned = build_bundle(&audit_dir, None).expect("unsigned bundle");
    assert_eq!(unsigned.manifest.bundle_id, signed_first.manifest.bundle_id);
    assert_ne!(unsigned.archive, signed_first.archive);
    assert!(unsigned.manifest.signature.is_none());

    for product in [&signed_first, &unsigned] {
        let value: Value = serde_json::from_str(&product.manifest_json).expect("manifest JSON");
        let errors =
            schema_errors(CRYPTOSEC_BUNDLE_SCHEMA, &value).expect("bundle schema compiles");
        assert!(errors.is_empty(), "invalid bundle manifest: {errors:?}");
    }
    let manifest_value: Value =
        serde_json::from_str(&signed_first.manifest_json).expect("bundle JSON");
    assert_eq!(manifest_value["schema_version"], BUNDLE_SCHEMA_VERSION);
    assert_eq!(manifest_value["audit_id"], audit.audit_id);
    assert_eq!(manifest_value["snapshot_id"], audit.snapshot_id);
    assert_eq!(manifest_value["bundle_id"], signed_first.manifest.bundle_id);
    assert_eq!(manifest_value["signature"]["algorithm"], "ed25519");
    assert_eq!(
        manifest_value["signature"]["public_key"],
        generated.public_key
    );
    assert_eq!(
        manifest_value["signature"]["signature"]
            .as_str()
            .expect("signature hex")
            .len(),
        128
    );
    assert_eq!(
        signed_first
            .manifest
            .files
            .iter()
            .map(|file| file.path.clone())
            .collect::<Vec<_>>(),
        artifact_names()
    );
    assert!(manifest_value["signature"].is_object());
    let unsigned_value: Value = serde_json::from_str(&unsigned.manifest_json).expect("unsigned");
    assert!(unsigned_value["signature"].is_null());

    let extracted = extract_bundle(&signed_first.archive);
    assert_eq!(
        extracted.order,
        vec![
            "audit.json",
            "bundle.json",
            "cbom.json",
            "findings.json",
            "findings.sarif",
            "report.html",
            "report.md"
        ]
    );
    for name in &extracted.order {
        let metadata = &extracted.metadata[name];
        assert_eq!(metadata.0, 0o644);
        assert_eq!(metadata.1, 0);
        assert_eq!(metadata.2, 0);
        assert_eq!(metadata.3, 0);
        assert_eq!(metadata.4, EntryType::Regular);
    }
    assert_eq!(
        extracted.entries["bundle.json"].as_slice(),
        signed_first.manifest_json.as_bytes()
    );
    assert_eq!(
        extracted.entries["audit.json"],
        fs::read(audit_dir.join("audit.json")).expect("audit.json")
    );
    assert_eq!(
        extracted.entries["findings.json"],
        fs::read(audit_dir.join("findings.json")).expect("findings.json")
    );
    assert_eq!(
        extracted.entries["findings.sarif"],
        fs::read(audit_dir.join("findings.sarif")).expect("findings.sarif")
    );
    assert_eq!(
        extracted.entries["report.md"],
        fs::read(audit_dir.join("report.md")).expect("report.md")
    );
    let report_html =
        String::from_utf8(extracted.entries["report.html"].clone()).expect("report.html UTF-8");
    assert!(report_html.starts_with("<!DOCTYPE html>"));
    assert!(report_html.contains("Content-Security-Policy"));
    assert!(report_html.contains("Static-analysis warning:"));
    assert!(report_html.contains("CRYPTOSEC.SLITHER.REENTRANCY-ETH"));
    assert_eq!(report_html, render_html(&audit, &findings));
    for file in &signed_first.manifest.files {
        let data = &extracted.entries[&file.path];
        assert_eq!(file.size_bytes, data.len() as u64);
        assert_eq!(file.sha256, sha256_hex(data));
    }

    let verification = verify_bundle_bytes(&signed_first.archive, Some(&verifying_key))
        .expect("signed bundle verifies");
    assert_eq!(verification.schema_version, BUNDLE_SCHEMA_VERSION);
    assert_eq!(verification.bundle_id, signed_first.manifest.bundle_id);
    assert_eq!(verification.audit_id, audit.audit_id);
    assert_eq!(verification.snapshot_id, audit.snapshot_id);
    assert_eq!(
        verification.archive_sha256,
        sha256_hex(&signed_first.archive)
    );
    assert_eq!(verification.files, artifact_names());
    assert!(verification.signed);
    assert!(verification.signature_verified);
    assert_eq!(
        verification.public_key.as_deref(),
        Some(generated.public_key.as_str())
    );
    assert!(verification.trusted_public_key);
    assert!(verification.warnings.is_empty());

    let embedded = verify_bundle_bytes(&signed_first.archive, None).expect("embedded key verify");
    assert!(embedded.signed);
    assert!(embedded.signature_verified);
    assert!(!embedded.trusted_public_key);
    assert_eq!(embedded.public_key, verification.public_key);
    assert!(!embedded.warnings.is_empty());

    let unsigned_verification =
        verify_bundle_bytes(&unsigned.archive, None).expect("unsigned bundle verifies");
    assert_eq!(
        unsigned_verification.bundle_id,
        signed_first.manifest.bundle_id
    );
    assert!(!unsigned_verification.signed);
    assert!(!unsigned_verification.signature_verified);
    assert!(!unsigned_verification.trusted_public_key);
    assert!(unsigned_verification.public_key.is_none());
    assert!(!unsigned_verification.warnings.is_empty());
    assert!(matches!(
        verify_bundle_bytes(&unsigned.archive, Some(&verifying_key)),
        Err(CryptoSecError::InvalidSignature(_))
    ));

    let bundle_path = temp.path().join("report-bundle.tar.gz");
    write_bundle_file(&bundle_path, &signed_first, false).expect("write bundle");
    assert_eq!(
        fs::read(&bundle_path).expect("bundle bytes"),
        signed_first.archive
    );
    assert!(matches!(
        write_bundle_file(&bundle_path, &signed_first, false),
        Err(CryptoSecError::OutputFileExists(_))
    ));
    write_bundle_file(&bundle_path, &signed_first, true).expect("force write bundle");
    let from_file = verify_bundle_file(&bundle_path, Some(&verifying_key)).expect("verify file");
    assert_eq!(from_file, verification);
}

#[test]
fn rejects_tampered_bad_manifest_and_unsafe_report_bundles() {
    let temp = tempfile::tempdir().expect("temp dir");
    let audit_dir = build_fixture_audit_dir(temp.path());
    let private_path = temp.path().join("signing.key");
    let public_path = temp.path().join("signing.pub");
    generate_keypair_files(&private_path, &public_path, false).expect("keygen");
    let signing_key = load_signing_key_file(&private_path).expect("signing key");
    let verifying_key = load_public_key_file(&public_path).expect("verifying key");
    let other_private = temp.path().join("other.key");
    let other_public = temp.path().join("other.pub");
    generate_keypair_files(&other_private, &other_public, false).expect("other keygen");
    let other_verifying = load_public_key_file(&other_public).expect("other verifying key");

    let product = build_bundle(&audit_dir, Some(&signing_key)).expect("signed bundle");
    let wrong_key = verify_bundle_bytes(&product.archive, Some(&other_verifying))
        .expect_err("wrong public key must fail");
    assert!(matches!(wrong_key, CryptoSecError::InvalidSignature(_)));
    assert!(wrong_key
        .to_string()
        .contains("does not match expected public key"));

    let mut corrupted = product.archive.clone();
    let midpoint = corrupted.len() / 2;
    corrupted[midpoint] ^= 0xff;
    assert!(matches!(
        verify_bundle_bytes(&corrupted, None),
        Err(CryptoSecError::InvalidBundle(_))
    ));
    assert!(matches!(
        verify_bundle_bytes(b"not a gzip archive", None),
        Err(CryptoSecError::InvalidBundle(_))
    ));
    let oversized = vec![0u8; MAX_BUNDLE_COMPRESSED_BYTES + 1];
    assert!(matches!(
        verify_bundle_bytes(&oversized, None),
        Err(CryptoSecError::InvalidBundle(_))
    ));
    let oversized_path = temp.path().join("oversized.tar.gz");
    fs::write(&oversized_path, &oversized).expect("write oversized");
    assert!(matches!(
        verify_bundle_file(&oversized_path, None),
        Err(CryptoSecError::InvalidBundle(_))
    ));

    let base = extract_bundle(&product.archive);
    let mut tampered_files = base.entries.clone();
    tampered_files.insert("findings.json".to_string(), b"[]\n".to_vec());
    let tampered_error = verify_bundle_bytes(&repack_entries(&tampered_files), None)
        .expect_err("tampered findings must fail");
    assert!(matches!(tampered_error, CryptoSecError::InvalidBundle(_)));
    let message = tampered_error.to_string();
    assert!(message.contains("findings.json"));
    assert!(message.contains("does not match") || message.contains("size does not match"));

    let mut tampered_manifest: Value =
        serde_json::from_slice(base.entries["bundle.json"].as_slice()).expect("manifest");
    tampered_manifest["audit_id"] = json!(format!("audit:sha256:{}", "0".repeat(64)));
    let mut tampered_manifest_files = base.entries.clone();
    tampered_manifest_files.insert(
        "bundle.json".to_string(),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&tampered_manifest).expect("manifest pretty")
        )
        .into_bytes(),
    );
    let bundle_id_error = verify_bundle_bytes(&repack_entries(&tampered_manifest_files), None)
        .expect_err("tampered bundle_id must fail");
    assert!(matches!(bundle_id_error, CryptoSecError::InvalidBundle(_)));
    assert!(bundle_id_error.to_string().contains("bundle_id mismatch"));

    let mut tampered_signature: Value =
        serde_json::from_slice(base.entries["bundle.json"].as_slice()).expect("manifest");
    let signature_hex = tampered_signature["signature"]["signature"]
        .as_str()
        .expect("signature")
        .to_string();
    let mut signature_chars: Vec<char> = signature_hex.chars().collect();
    signature_chars[0] = if signature_chars[0] == '0' { '1' } else { '0' };
    tampered_signature["signature"]["signature"] =
        json!(signature_chars.into_iter().collect::<String>());
    let mut tampered_signature_files = base.entries.clone();
    tampered_signature_files.insert(
        "bundle.json".to_string(),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&tampered_signature).expect("manifest pretty")
        )
        .into_bytes(),
    );
    let signature_error = verify_bundle_bytes(
        &repack_entries(&tampered_signature_files),
        Some(&verifying_key),
    )
    .expect_err("tampered signature must fail");
    assert!(matches!(
        signature_error,
        CryptoSecError::InvalidSignature(_)
    ));

    let mut missing_report = base.entries.clone();
    missing_report.remove("report.html");
    let missing_error = verify_bundle_bytes(&repack_entries(&missing_report), None)
        .expect_err("missing report must fail");
    assert!(matches!(missing_error, CryptoSecError::InvalidBundle(_)));
    assert!(missing_error.to_string().contains("report.html"));

    let unsafe_archive = tar_gz_entries(&[("../evil", b"x", EntryType::Regular)]);
    let unsafe_error =
        verify_bundle_bytes(&unsafe_archive, None).expect_err("path traversal must fail");
    assert!(matches!(unsafe_error, CryptoSecError::InvalidBundle(_)));
    assert!(unsafe_error
        .to_string()
        .contains("unsafe or unexpected path"));

    let symlink_archive = tar_gz_entries(&[("audit.json", b"", EntryType::Symlink)]);
    let symlink_error =
        verify_bundle_bytes(&symlink_archive, None).expect_err("symlink entry must fail");
    assert!(matches!(symlink_error, CryptoSecError::InvalidBundle(_)));
    assert!(symlink_error.to_string().contains("not a regular file"));

    let duplicate_archive = tar_gz_entries(&[
        ("audit.json", b"a", EntryType::Regular),
        ("audit.json", b"b", EntryType::Regular),
    ]);
    let duplicate_error =
        verify_bundle_bytes(&duplicate_archive, None).expect_err("duplicate path must fail");
    assert!(matches!(duplicate_error, CryptoSecError::InvalidBundle(_)));
    assert!(duplicate_error.to_string().contains("duplicate path"));

    let mut header = Header::new_gnu();
    header.set_entry_type(EntryType::Regular);
    header.set_size(MAX_BUNDLE_ENTRY_BYTES + 1);
    header.set_mode(0o644);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(0);
    header.as_mut_bytes()[..10].copy_from_slice(b"audit.json");
    header.set_cksum();
    let mut huge_tar = header.as_bytes().to_vec();
    huge_tar.extend_from_slice(&[0u8; 1024]);
    let huge_entry_error = verify_bundle_bytes(&gzip_deterministic(&huge_tar), None)
        .expect_err("oversized tar entry must fail");
    assert!(matches!(huge_entry_error, CryptoSecError::InvalidBundle(_)));
    assert!(huge_entry_error
        .to_string()
        .contains("exceeds maximum size"));

    let directory_bundle = temp.path().join("bundle-directory");
    fs::create_dir(&directory_bundle).expect("dir");
    assert!(matches!(
        write_bundle_file(&directory_bundle, &product, true),
        Err(CryptoSecError::OutputIsDirectory(_))
    ));

    let tampered_audit = temp.path().join("tampered-audit");
    fs::create_dir(&tampered_audit).expect("tampered audit dir");
    for name in ["audit.json", "findings.json", "findings.sarif", "report.md"] {
        fs::copy(audit_dir.join(name), tampered_audit.join(name)).expect("copy audit artifact");
    }
    fs::write(tampered_audit.join("report.md"), "tampered report\n").expect("tamper report");
    let audit_error = build_bundle(&tampered_audit, None).expect_err("tampered report must fail");
    assert!(matches!(audit_error, CryptoSecError::InvalidAudit(_)));
    assert!(audit_error.to_string().contains("report.md"));
}

#[test]
fn keygen_validates_paths_keys_and_permissions() {
    let temp = tempfile::tempdir().expect("temp dir");
    let same_path = temp.path().join("same.key");
    let same_error =
        generate_keypair_files(&same_path, &same_path, false).expect_err("same key path must fail");
    assert!(matches!(same_error, CryptoSecError::InvalidKey(_)));
    assert!(!same_path.exists());

    let existing_private = temp.path().join("existing.key");
    fs::write(&existing_private, "keep").expect("existing key");
    let public_path = temp.path().join("new.pub");
    let existing_error = generate_keypair_files(&existing_private, &public_path, false)
        .expect_err("existing key must not be overwritten");
    assert!(matches!(
        existing_error,
        CryptoSecError::OutputFileExists(_)
    ));
    assert_eq!(
        fs::read_to_string(&existing_private).expect("existing"),
        "keep"
    );
    assert!(!public_path.exists());

    let key_directory = temp.path().join("key-dir");
    fs::create_dir(&key_directory).expect("key dir");
    assert!(matches!(
        generate_keypair_files(&key_directory, &public_path, true),
        Err(CryptoSecError::OutputIsDirectory(_))
    ));

    let generated =
        generate_keypair_files(&existing_private, &public_path, true).expect("force overwrite");
    assert_ne!(
        fs::read_to_string(&existing_private).expect("new key"),
        "keep"
    );
    assert_eq!(
        fs::read_to_string(&public_path).expect("public"),
        format!("{}\n", generated.public_key)
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&existing_private)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    assert!(matches!(
        parse_signing_key_hex("abcd"),
        Err(CryptoSecError::InvalidKey(_))
    ));
    assert!(matches!(
        parse_signing_key_hex(&"g".repeat(64)),
        Err(CryptoSecError::InvalidKey(_))
    ));
    assert!(matches!(
        parse_public_key_hex("not-a-key"),
        Err(CryptoSecError::InvalidKey(_))
    ));
    assert!(matches!(
        parse_signing_key_bytes(&[0xff, 0xfe]),
        Err(CryptoSecError::InvalidKey(_))
    ));
    assert!(matches!(
        parse_public_key_bytes(&[0xff, 0xfe]),
        Err(CryptoSecError::InvalidKey(_))
    ));
    let bad_key_file = temp.path().join("bad.key");
    fs::write(&bad_key_file, "not-a-key").expect("bad key");
    assert!(matches!(
        load_signing_key_file(&bad_key_file),
        Err(CryptoSecError::InvalidKey(_))
    ));
    assert!(matches!(
        load_public_key_file(&bad_key_file),
        Err(CryptoSecError::InvalidKey(_))
    ));
    assert!(matches!(
        load_signing_key_file(&temp.path().join("missing.key")),
        Err(CryptoSecError::Io { .. })
    ));
    let oversized_key_file = temp.path().join("huge.key");
    fs::write(&oversized_key_file, vec![b'a'; 5000]).expect("oversized key");
    assert!(matches!(
        load_public_key_file(&oversized_key_file),
        Err(CryptoSecError::InvalidKey(_))
    ));
}

#[test]
fn key_management_ids_trusted_key_sets_and_private_key_permissions() {
    let temp = tempfile::tempdir().expect("temp dir");
    let audit_dir = build_fixture_audit_dir(temp.path());
    let private_a = temp.path().join("key-a.key");
    let public_a_path = temp.path().join("key-a.pub");
    let private_b = temp.path().join("key-b.key");
    let public_b_path = temp.path().join("key-b.pub");
    let private_c = temp.path().join("key-c.key");
    let public_c_path = temp.path().join("key-c.pub");
    let a = generate_keypair_files(&private_a, &public_a_path, false).expect("key a");
    let b = generate_keypair_files(&private_b, &public_b_path, false).expect("key b");
    let c = generate_keypair_files(&private_c, &public_c_path, false).expect("key c");
    assert!(a.key_id.starts_with("key:sha256:"));
    assert_eq!(a.key_id.len(), "key:sha256:".len() + 64);
    assert_ne!(a.key_id, b.key_id);

    let key_a = load_public_key_file(&public_a_path).expect("public a");
    let key_b = load_public_key_file(&public_b_path).expect("public b");
    let key_c = load_public_key_file(&public_c_path).expect("public c");
    assert_eq!(public_key_hex(&key_a), a.public_key);
    assert_eq!(public_key_id(&key_a), a.key_id);
    assert_eq!(public_key_id(&key_b), b.key_id);
    assert_eq!(public_key_id(&key_c), c.key_id);
    let parsed_a =
        parse_public_key_hex(&fs::read_to_string(&public_a_path).expect("public a text"))
            .expect("parse public a");
    assert_eq!(public_key_id(&parsed_a), a.key_id);

    let signing_key = load_signing_key_file(&private_a).expect("load signing key");
    let bundle = build_bundle(&audit_dir, Some(&signing_key)).expect("signed bundle");

    let trusted_ab = verify_bundle_bytes_with_trusted_keys(&bundle.archive, &[key_b, key_a])
        .expect("trusted key set verifies");
    assert!(trusted_ab.signed);
    assert!(trusted_ab.signature_verified);
    assert!(trusted_ab.trusted_public_key);
    assert_eq!(trusted_ab.signer_key_id.as_deref(), Some(a.key_id.as_str()));
    assert!(trusted_ab.warnings.is_empty());

    let embedded = verify_bundle_bytes(&bundle.archive, None).expect("embedded verification");
    assert!(embedded.signed);
    assert!(!embedded.trusted_public_key);
    assert_eq!(embedded.signer_key_id.as_deref(), Some(a.key_id.as_str()));
    assert!(!embedded.warnings.is_empty());

    let wrong_single =
        verify_bundle_bytes_with_trusted_keys(&bundle.archive, std::slice::from_ref(&key_b))
            .expect_err("untrusted single key must fail");
    assert!(matches!(wrong_single, CryptoSecError::InvalidSignature(_)));
    assert!(wrong_single
        .to_string()
        .contains("does not match expected public key"));

    let wrong_set = verify_bundle_bytes_with_trusted_keys(&bundle.archive, &[key_b, key_c])
        .expect_err("untrusted key set must fail");
    assert!(matches!(wrong_set, CryptoSecError::InvalidSignature(_)));
    assert!(wrong_set.to_string().contains("expected public key set"));

    let trusted_path = temp.path().join("trusted.keys");
    fs::write(
        &trusted_path,
        format!(
            "# team release keys\n\n{} # secondary reviewer\n{} # release signer\n",
            public_key_hex(&key_b),
            public_key_hex(&key_a)
        ),
    )
    .expect("trusted keys file");
    let loaded = load_trusted_keys_file(&trusted_path).expect("load trusted keys");
    assert_eq!(loaded.len(), 2);
    let trusted_file_verification = verify_bundle_bytes_with_trusted_keys(&bundle.archive, &loaded)
        .expect("trusted file verifies bundle");
    assert!(trusted_file_verification.trusted_public_key);
    assert_eq!(
        trusted_file_verification.signer_key_id.as_deref(),
        Some(a.key_id.as_str())
    );

    assert!(matches!(
        parse_trusted_keys_bytes(b"# comments only\n\n"),
        Err(CryptoSecError::InvalidKey(_))
    ));
    assert!(matches!(
        parse_trusted_keys_bytes(b"not-a-key"),
        Err(CryptoSecError::InvalidKey(_))
    ));
    assert!(matches!(
        parse_trusted_keys_bytes(&[0xff, 0xfe]),
        Err(CryptoSecError::InvalidKey(_))
    ));
    let duplicate = format!("{}\n{}\n", a.public_key, a.public_key);
    let duplicate_error = parse_trusted_keys_bytes(duplicate.as_bytes())
        .expect_err("duplicate trusted key must fail");
    assert!(matches!(duplicate_error, CryptoSecError::InvalidKey(_)));
    assert!(duplicate_error.to_string().contains("duplicates"));

    let oversized_trusted = temp.path().join("oversized.keys");
    fs::write(&oversized_trusted, vec![b'#'; 70_000]).expect("oversized trusted keys");
    let oversized_error =
        load_trusted_keys_file(&oversized_trusted).expect_err("oversized trusted keys fail");
    assert!(matches!(oversized_error, CryptoSecError::InvalidKey(_)));
    assert!(oversized_error
        .to_string()
        .contains("exceeds the maximum size"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&private_a, fs::Permissions::from_mode(0o644))
            .expect("loosen key permissions");
        let insecure = load_signing_key_file(&private_a).expect_err("insecure mode must fail");
        assert!(matches!(insecure, CryptoSecError::InvalidKey(_)));
        assert!(insecure.to_string().contains("insecure permissions"));
        fs::set_permissions(&private_a, fs::Permissions::from_mode(0o600))
            .expect("restore key permissions");
        load_signing_key_file(&private_a).expect("restored key permissions load");
    }
}
