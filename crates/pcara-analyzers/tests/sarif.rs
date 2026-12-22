use std::fs;
use std::path::{Path, PathBuf};

use pcara_analyzers::{export_sarif, import_sarif, SarifError, SARIF_VERSION};
use pcara_export::{schema_errors, FINDING_SCHEMA};
use serde_json::{json, Value};

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/sarif-v2.1")
        .join(name)
}

fn fixture(name: &str) -> Value {
    serde_json::from_str(&fs::read_to_string(fixture_path(name)).expect("fixture readable"))
        .expect("fixture JSON")
}

fn snapshot_id() -> String {
    format!("pcara:sha256:{}", "a".repeat(64))
}

#[test]
fn imports_sarif_results_with_status_severity_provenance_and_logical_locations() {
    let document = fixture("import.valid.sarif.json");
    let snapshot = snapshot_id();
    let result = import_sarif(&document, &snapshot).expect("SARIF imports");
    assert_eq!(result.snapshot_id, snapshot);
    assert_eq!(result.findings.len(), 4);
    assert_eq!(result.diagnostics.len(), 1);
    assert_eq!(
        result.diagnostics[0]["code"],
        "sarif.result.skipped_no_location"
    );
    assert_eq!(result.diagnostics[0]["result_index"], 4);

    for finding in &result.findings {
        let errors = schema_errors(FINDING_SCHEMA, finding).expect("finding schema compiles");
        assert!(errors.is_empty(), "invalid finding: {errors:?}");
        assert_eq!(finding["snapshot_id"], snapshot);
        assert_eq!(finding["producer"]["product"], "pcara");
        assert_eq!(finding["producer"]["version"], env!("CARGO_PKG_VERSION"));
        let evidence = &finding["evidence"][0];
        assert_eq!(evidence["tool"], "demo-scanner");
        assert_eq!(evidence["tool_version"], "2.3.4");
        assert_eq!(evidence["kind"], "external-tool");
        assert_eq!(
            finding["extensions"]["sarif"]["driver"]["name"],
            "demo-scanner"
        );
        assert_eq!(finding["extensions"]["sarif"]["driver"]["version"], "2.3.4");
        assert_eq!(
            finding["extensions"]["sarif"]["rule_id"],
            finding["rule_id"]
        );
    }

    assert_eq!(result.findings[0]["rule_id"], "DEMO.001");
    assert_eq!(result.findings[0]["status"], "validated");
    assert_eq!(result.findings[0]["severity"], "high");
    assert_eq!(result.findings[0]["confidence"], "high");
    assert_eq!(result.findings[0]["category"], "security");
    assert_eq!(
        result.findings[0]["locations"][0]["file_path"],
        "src/app.py"
    );
    assert_eq!(
        result.findings[0]["locations"][0]["range"],
        json!({"start_line": 10, "start_column": 5, "end_line": 10, "end_column": 20})
    );
    assert_eq!(
        result.findings[0]["remediation"],
        json!(["Fix the demo validated issue."])
    );
    assert_eq!(
        result.findings[0]["evidence"][0]["facts"]["driver_version"],
        "2.3.4"
    );
    assert_eq!(
        result.findings[0]["extensions"]["sarif"]["rule_help_uri"],
        "https://example.invalid/rules/001"
    );

    assert_eq!(result.findings[1]["status"], "candidate");
    assert_eq!(result.findings[1]["severity"], "medium");
    assert_eq!(result.findings[1]["confidence"], "medium");
    assert_eq!(result.findings[1]["title"], "Custom shortened title");
    assert_eq!(
        result.findings[1]["locations"][0]["range"],
        json!({"start_line": 3, "start_column": 1, "end_line": 3, "end_column": 1})
    );

    assert_eq!(result.findings[2]["rule_id"], "DEMO.003");
    assert_eq!(result.findings[2]["status"], "candidate");
    assert_eq!(result.findings[2]["severity"], "low");
    assert!(result.findings[2]["locations"]
        .as_array()
        .expect("locations")
        .is_empty());
    assert_eq!(
        result.findings[2]["graph_entities"],
        json!(["pkg.arch.Layer"])
    );

    assert_eq!(result.findings[3]["status"], "custom:triaged");
    assert_eq!(result.findings[3]["severity"], "medium");
    assert_eq!(result.findings[3]["confidence"], "unassessed");
    assert_eq!(
        result.findings[3]["extensions"]["sarif"]["original_status"],
        "custom:triaged"
    );

    let second = import_sarif(&document, &snapshot).expect("deterministic import");
    let first_ids: Vec<&str> = result
        .findings
        .iter()
        .map(|finding| finding["finding_id"].as_str().expect("id"))
        .collect();
    let second_ids: Vec<&str> = second
        .findings
        .iter()
        .map(|finding| finding["finding_id"].as_str().expect("id"))
        .collect();
    assert_eq!(first_ids, second_ids);
}

#[test]
fn rejects_unsupported_versions_unsafe_paths_and_bad_regions() {
    let snapshot = snapshot_id();
    let mut wrong_version = fixture("import.valid.sarif.json");
    wrong_version["version"] = json!("2.0.0");
    assert!(matches!(
        import_sarif(&wrong_version, &snapshot),
        Err(SarifError::UnsupportedVersion(_))
    ));

    let unsafe_document = fixture("unsafe-path.sarif.json");
    assert!(matches!(
        import_sarif(&unsafe_document, &snapshot),
        Err(SarifError::UnsafePath(_))
    ));

    let mut absolute = fixture("unsafe-path.sarif.json");
    absolute["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
        ["uri"] = json!("/etc/passwd");
    assert!(matches!(
        import_sarif(&absolute, &snapshot),
        Err(SarifError::UnsafePath(_))
    ));

    let mut reversed = fixture("import.valid.sarif.json");
    reversed["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"] =
        json!({"startLine": 10, "startColumn": 5, "endLine": 9, "endColumn": 1});
    assert!(matches!(
        import_sarif(&reversed, &snapshot),
        Err(SarifError::InvalidSarif(_))
    ));

    let mut missing_driver = fixture("import.valid.sarif.json");
    missing_driver["runs"][0]["tool"] = json!({});
    assert!(matches!(
        import_sarif(&missing_driver, &snapshot),
        Err(SarifError::InvalidSarif(_))
    ));

    let mut empty_runs = fixture("import.valid.sarif.json");
    empty_runs["runs"] = json!([]);
    assert!(matches!(
        import_sarif(&empty_runs, &snapshot),
        Err(SarifError::InvalidSarif(_))
    ));

    assert!(matches!(
        import_sarif(&fixture("import.valid.sarif.json"), "not-a-snapshot"),
        Err(SarifError::InvalidFinding(_))
    ));
}

#[test]
fn export_import_round_trip_preserves_normalized_fields_and_status() {
    let findings_value = fixture("roundtrip.findings.json");
    let findings = findings_value.as_array().expect("findings array");
    for finding in findings {
        assert!(schema_errors(FINDING_SCHEMA, finding)
            .expect("schema compiles")
            .is_empty());
    }
    let sarif = export_sarif(findings).expect("export SARIF");
    assert_eq!(sarif["version"], SARIF_VERSION);
    assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "pcara");
    assert_eq!(
        sarif["runs"][0]["results"]
            .as_array()
            .expect("results")
            .len(),
        2
    );

    let imported = import_sarif(&sarif, &snapshot_id()).expect("re-import exported SARIF");
    assert_eq!(imported.findings.len(), findings.len());
    assert!(imported.diagnostics.is_empty());
    for (original, roundtripped) in findings.iter().zip(imported.findings.iter()) {
        for field in [
            "finding_id",
            "snapshot_id",
            "rule_id",
            "title",
            "description",
            "category",
            "severity",
            "confidence",
            "status",
            "locations",
            "graph_entities",
        ] {
            assert_eq!(
                roundtripped[field], original[field],
                "round-trip changed {field}"
            );
        }
        assert_eq!(roundtripped["evidence"][0]["tool"], "pcara");
        assert_eq!(
            roundtripped["evidence"][0]["tool_version"],
            env!("CARGO_PKG_VERSION")
        );
    }
    assert_eq!(imported.findings[0]["status"], "validated");
    assert_eq!(imported.findings[1]["status"], "candidate");

    let mut invalid = findings[0].clone();
    invalid["status"] = json!("not-a-registered-status");
    assert!(matches!(
        export_sarif(&[invalid]),
        Err(SarifError::InvalidFinding(_))
    ));
    let empty = export_sarif(&[]).expect("empty export");
    assert_eq!(empty["runs"][0]["results"], json!([]));
}

#[test]
fn round_trip_keeps_impact_remediation_rule_facts_and_extensions() {
    let findings_value = fixture("roundtrip.findings.json");
    let mut finding = findings_value.as_array().expect("findings array")[0].clone();
    finding["impact"] = json!("A forged value is stored as if valid.");
    finding["remediation"] = json!(["Verify before storing."]);
    finding["evidence"] = json!([{
        "producer": finding["producer"].clone(),
        "tool": "pcara-rules",
        "tool_version": "0.1.0",
        "kind": "rule-match",
        "description": "rule matched",
        "facts": {"algorithm": "ECDSA on secp256k1", "family": "signature", "rule_id": "spoofed"}
    }]);
    finding["extensions"] =
        json!({"pcara": {"severity_label": "medium"}, "sarif": {"ignored": true}});
    assert!(schema_errors(FINDING_SCHEMA, &finding)
        .expect("schema compiles")
        .is_empty());

    let sarif = export_sarif(std::slice::from_ref(&finding)).expect("export SARIF");
    assert_eq!(
        sarif["runs"][0]["tool"]["driver"]["rules"][0]["help"]["text"],
        "Verify before storing."
    );
    let imported = import_sarif(&sarif, &snapshot_id()).expect("re-import");
    let roundtripped = &imported.findings[0];
    assert_eq!(roundtripped["impact"], finding["impact"]);
    assert_eq!(roundtripped["remediation"], finding["remediation"]);
    let facts = &roundtripped["evidence"][0]["facts"];
    assert_eq!(facts["algorithm"], "ECDSA on secp256k1");
    assert_eq!(facts["family"], "signature");
    // Facts the import records itself are never overridden by carried ones.
    assert_eq!(facts["rule_id"], finding["rule_id"]);
    assert_eq!(
        roundtripped["extensions"]["pcara"]["severity_label"],
        "medium"
    );
    // The import's own SARIF extension is not replaced by a carried one.
    assert!(roundtripped["extensions"]["sarif"].get("ignored").is_none());
    assert!(schema_errors(FINDING_SCHEMA, roundtripped)
        .expect("schema compiles")
        .is_empty());
}
