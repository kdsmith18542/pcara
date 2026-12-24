use std::fs;
use std::path::{Path, PathBuf};

use pcara_core::{scan, ScanConfig};
use pcara_cryptosec::{
    build_audit_with_options, build_bundle, load_audit_directory, parse_economic_inputs_sidecar,
    render_html, render_markdown, verify_bundle_file, write_audit, write_bundle_file,
    write_sidecar_files_from_audit, AuditOptions, CryptoSecError, ECONOMIC_INPUTS_SIDECAR_FILE,
    ECONOMIC_INPUTS_SIDECAR_KIND,
};
use pcara_export::{schema_errors, CRYPTOSEC_AUDIT_SCHEMA, CRYPTOSEC_BUNDLE_SCHEMA};
use pcara_semantic::sha256_hex;
use serde_json::{json, Value};

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
        .canonicalize()
        .expect("fixture exists")
}

fn economic_inputs_bytes() -> Vec<u8> {
    fs::read(fixture_path("cryptosec-economic-basic").join("economic-inputs.json"))
        .expect("economic inputs fixture")
}

fn validate_audit(value: &Value) {
    let errors = schema_errors(CRYPTOSEC_AUDIT_SCHEMA, value).expect("audit schema compiles");
    assert!(errors.is_empty(), "invalid audit manifest: {errors:?}");
}

#[test]
fn attaches_validates_and_renders_economic_inputs_sidecar() {
    let root = fixture_path("cryptosec-economic-basic");
    let scan_result = scan(&root, &ScanConfig::default()).expect("fixture scan");
    let inputs = economic_inputs_bytes();
    let product = build_audit_with_options(
        &root,
        &scan_result.snapshot,
        scan_result.partial,
        &[],
        &AuditOptions {
            economic_inputs_sidecar: Some(inputs.clone()),
            ..AuditOptions::default()
        },
    )
    .expect("audit with economic inputs builds");
    let value: Value = serde_json::from_str(&product.manifest_json).expect("manifest JSON");
    validate_audit(&value);

    let sidecars = product
        .manifest
        .sidecars
        .as_ref()
        .expect("sidecars present");
    let info = sidecars
        .economic_inputs
        .as_ref()
        .expect("economic inputs sidecar info");
    let canonical = product
        .economic_inputs_json
        .as_ref()
        .expect("canonical sidecar");
    assert_eq!(info.schema_version, "1.0.0");
    assert_eq!(info.file, ECONOMIC_INPUTS_SIDECAR_FILE);
    assert_eq!(info.sha256, sha256_hex(canonical.as_bytes()));
    assert_eq!(info.snapshot_id, None);
    assert_eq!(info.assumption_count, 2);
    assert_eq!(info.limitation_count, 1);
    let first = &info.assumptions[0];
    assert_eq!(first.id, "fee-bound");
    assert_eq!(first.path, "contracts/Treasury.sol");
    assert_eq!(first.contract, "Treasury");
    assert_eq!(first.function.as_deref(), Some("setFee"));
    assert_eq!(first.parameter, "feeBps");
    assert_eq!(first.unit, "bps");
    assert_eq!(first.bounds_min.as_deref(), Some("0"));
    assert_eq!(first.bounds_max.as_deref(), Some("1000"));
    assert_eq!(first.source, "declared");
    assert_eq!(
        first.note.as_deref(),
        Some("Treasury fee must stay at or below 10%.")
    );
    let second = &info.assumptions[1];
    assert_eq!(second.id, "quorum-bound");
    assert_eq!(second.function, None);
    assert_eq!(second.bounds_min, None);
    assert_eq!(second.bounds_max.as_deref(), Some("100"));
    assert_eq!(second.source, "assumed");
    assert_eq!(info.limitations.len(), 1);
    let artifact = product
        .manifest
        .artifacts
        .iter()
        .find(|artifact| artifact.kind == ECONOMIC_INPUTS_SIDECAR_KIND)
        .expect("economic inputs artifact");
    assert_eq!(artifact.file, ECONOMIC_INPUTS_SIDECAR_FILE);
    assert_eq!(artifact.sha256, info.sha256);

    let markdown = render_markdown(&product.manifest, &[]);
    assert!(markdown.contains("### Economic inputs: attached"));
    assert!(markdown.contains("`fee-bound` at `contracts/Treasury.sol:Treasury:setFee`"));
    assert!(markdown.contains("bounds 0..1000"));
    assert!(markdown.contains("Assumptions are supplied by the operator"));
    let html = render_html(&product.manifest, &[]);
    assert!(html.contains("<h3>Economic inputs: attached</h3>"));
    assert!(html.contains("fee-bound"));
    assert!(html.contains("Assumptions are supplied by the operator"));

    let temp = tempfile::tempdir().expect("temp dir");
    let audit_dir = temp.path().join("audit");
    write_audit(&audit_dir, &product, false).expect("write audit");
    assert_eq!(
        fs::read(audit_dir.join(ECONOMIC_INPUTS_SIDECAR_FILE)).expect("sidecar file"),
        canonical.as_bytes()
    );
    let (loaded, findings) = load_audit_directory(&audit_dir).expect("audit loads");
    assert_eq!(loaded.sidecars, product.manifest.sidecars);
    assert_eq!(render_markdown(&loaded, &findings), markdown);

    let copy_dir = temp.path().join("copy");
    let copied =
        write_sidecar_files_from_audit(&audit_dir, &copy_dir, &loaded).expect("copy sidecars");
    assert_eq!(copied.len(), 1);
    assert_eq!(
        fs::read(copy_dir.join(ECONOMIC_INPUTS_SIDECAR_FILE)).expect("copied sidecar"),
        canonical.as_bytes()
    );

    let bundle = build_bundle(&audit_dir, None).expect("bundle builds");
    let bundle_value: Value = serde_json::from_str(&bundle.manifest_json).expect("bundle JSON");
    let errors =
        schema_errors(CRYPTOSEC_BUNDLE_SCHEMA, &bundle_value).expect("bundle schema compiles");
    assert!(errors.is_empty(), "invalid bundle manifest: {errors:?}");
    let names: Vec<&str> = bundle
        .manifest
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    let economic_index = names
        .iter()
        .position(|name| *name == ECONOMIC_INPUTS_SIDECAR_FILE)
        .expect("economic inputs in bundle");
    assert_eq!(names[economic_index - 1], "cbom.json");
    assert_eq!(names[economic_index + 1], "findings.json");
    let bundle_path = temp.path().join("audit.tar.gz");
    write_bundle_file(&bundle_path, &bundle, false).expect("write bundle");
    let verification = verify_bundle_file(&bundle_path, None).expect("bundle verifies");
    assert!(verification
        .files
        .contains(&ECONOMIC_INPUTS_SIDECAR_FILE.to_string()));

    fs::write(
        audit_dir.join(ECONOMIC_INPUTS_SIDECAR_FILE),
        b"{\"schema_version\":\"1.0.0\",\"assumptions\":[],\"limitations\":[]}\n",
    )
    .expect("tamper sidecar");
    let tampered = load_audit_directory(&audit_dir).expect_err("tampered sidecar rejected");
    assert!(matches!(tampered, CryptoSecError::InvalidAudit(_)));
}

#[test]
fn rejects_mismatched_or_invalid_economic_inputs_sidecars() {
    let root = fixture_path("cryptosec-economic-basic");
    let scan_result = scan(&root, &ScanConfig::default()).expect("fixture scan");
    let snapshot_id = scan_result.snapshot.snapshot_id.clone();
    let inputs = economic_inputs_bytes();

    let parsed = parse_economic_inputs_sidecar(&inputs, &snapshot_id).expect("sidecar parses");
    assert_eq!(parsed.info.assumption_count, 2);

    let mut mismatched: Value = serde_json::from_slice(&inputs).expect("fixture JSON");
    mismatched["snapshot_id"] = Value::String("pcara:sha256:".to_string() + &"1".repeat(64));
    let error = parse_economic_inputs_sidecar(
        serde_json::to_vec(&mismatched).expect("JSON").as_slice(),
        &snapshot_id,
    )
    .expect_err("mismatched snapshot rejected");
    assert!(matches!(error, CryptoSecError::InvalidEconomicInputs(_)));
    assert!(error.to_string().contains("not the audited snapshot"));

    let error = build_audit_with_options(
        &root,
        &scan_result.snapshot,
        scan_result.partial,
        &[],
        &AuditOptions {
            economic_inputs_sidecar: Some(serde_json::to_vec(&mismatched).expect("JSON")),
            ..AuditOptions::default()
        },
    )
    .expect_err("audit rejects mismatched sidecar");
    assert!(matches!(error, CryptoSecError::InvalidEconomicInputs(_)));

    let mut invalid: Value = serde_json::from_slice(&inputs).expect("fixture JSON");
    invalid["assumptions"][0]["scope"]["path"] = Value::String("../Treasury.sol".to_string());
    let error = parse_economic_inputs_sidecar(
        serde_json::to_vec(&invalid).expect("JSON").as_slice(),
        &snapshot_id,
    )
    .expect_err("unsafe path rejected");
    assert!(matches!(error, CryptoSecError::InvalidEconomicInputs(_)));
    assert!(error.to_string().contains("failed schema validation"));

    let error = parse_economic_inputs_sidecar(b"{not json", &snapshot_id)
        .expect_err("malformed JSON rejected");
    assert!(matches!(error, CryptoSecError::InvalidEconomicInputs(_)));

    let mut escaped: Value = serde_json::from_slice(&inputs).expect("fixture JSON");
    escaped["limitations"] = json!(["<script>alert(1)</script>"]);
    let product = build_audit_with_options(
        &root,
        &scan_result.snapshot,
        scan_result.partial,
        &[],
        &AuditOptions {
            economic_inputs_sidecar: Some(serde_json::to_vec(&escaped).expect("JSON")),
            ..AuditOptions::default()
        },
    )
    .expect("audit with escaped limitation builds");
    let html = render_html(&product.manifest, &[]);
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!html.contains("<script>alert(1)</script>"));
}
