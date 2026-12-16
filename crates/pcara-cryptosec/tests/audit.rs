use std::fs;
use std::path::{Path, PathBuf};

use pcara_core::{scan, ScanConfig};
use pcara_cryptosec::{
    apply_triage, build_audit, build_audit_with_options, load_audit_directory, parse_threat_model,
    parse_triage_decisions, render_html, render_markdown, write_audit, AnalyzerInput, AuditOptions,
    AuditStatus, CryptoSecError, InputFormat,
};
use pcara_export::{schema_errors, CRYPTOSEC_AUDIT_SCHEMA, FINDING_SCHEMA};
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
    assert_eq!(artifacts.len(), 3);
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
    assert_eq!(written.len(), 4);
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
