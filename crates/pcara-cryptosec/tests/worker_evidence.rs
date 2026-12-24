//! Worker results from `cryptosec worker run` attached to audits as
//! executed-worker evidence (ADR-0027 step 3).

use std::fs;
use std::path::{Path, PathBuf};

use pcara_core::{scan, ScanConfig};
use pcara_cryptosec::{
    build_audit, build_audit_with_options, build_bundle, load_audit_directory, load_worker_result,
    parse_worker_result_sidecar, render_html, repository_tree_sha256, verify_bundle_file,
    write_audit, AuditOptions, CryptoSecError,
};
use pcara_export::{schema_errors, CRYPTOSEC_AUDIT_SCHEMA, CRYPTOSEC_WORKER_RESULT_SCHEMA};
use pcara_semantic::sha256_hex;
use serde_json::{json, Value};

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
        .canonicalize()
        .expect("fixture exists")
}

fn worker_result_value() -> Value {
    serde_json::from_slice(
        &fs::read(fixture_path(
            "contracts-v1/cryptosec-worker-result.valid.json",
        ))
        .expect("fixture"),
    )
    .expect("fixture JSON")
}

fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec_pretty(value).expect("JSON")
}

fn audit_with(worker_result: Option<Vec<u8>>) -> pcara_cryptosec::AuditProduct {
    let root = fixture_path("cryptosec-evm-metadata");
    let scan_result = scan(&root, &ScanConfig::default()).expect("scan");
    build_audit_with_options(
        &root,
        &scan_result.snapshot,
        scan_result.partial,
        &[],
        &AuditOptions {
            worker_result_sidecar: worker_result,
            ..AuditOptions::default()
        },
    )
    .expect("audit builds")
}

#[test]
fn fixture_matches_the_published_schema_and_loads() {
    let value = worker_result_value();
    let errors = schema_errors(CRYPTOSEC_WORKER_RESULT_SCHEMA, &value).expect("schema compiles");
    assert!(errors.is_empty(), "{errors:?}");
    let result = load_worker_result(&bytes(&value)).expect("loads");
    assert_eq!(result.evidence_kind, "executed-worker");
    assert_eq!(result.network, "none");
}

#[test]
fn inconsistent_or_unknown_worker_results_are_refused() {
    let mut succeeded_nonzero = worker_result_value();
    succeeded_nonzero["exit_code"] = json!(1);
    let mut wrong_kind = worker_result_value();
    wrong_kind["evidence_kind"] = json!("recorded");
    let mut with_network = worker_result_value();
    with_network["network"] = json!("host");
    let mut unknown_field = worker_result_value();
    unknown_field["note"] = json!("trust me");
    let mut collected_without_digest = worker_result_value();
    collected_without_digest["outputs"] = json!([{"path": "results/x.log", "state": "collected"}]);
    let mut missing_with_digest = worker_result_value();
    missing_with_digest["outputs"] =
        json!([{"path": "results/x.log", "state": "missing", "sha256": "0".repeat(64)}]);
    for (name, value) in [
        ("succeeded with a non-zero exit", succeeded_nonzero),
        ("wrong evidence kind", wrong_kind),
        ("network other than none", with_network),
        ("unknown field", unknown_field),
        ("collected output without digest", collected_without_digest),
        ("missing output with digest", missing_with_digest),
    ] {
        match parse_worker_result_sidecar(&bytes(&value), None) {
            Err(CryptoSecError::InvalidWorkerResult(_)) => {}
            other => panic!("{name}: expected refusal, got {other:?}"),
        }
    }
    assert!(matches!(
        parse_worker_result_sidecar(b"not json", None),
        Err(CryptoSecError::InvalidWorkerResult(_))
    ));
}

#[test]
fn worker_result_is_recorded_without_changing_findings_or_status() {
    let base = audit_with(None);
    let product = audit_with(Some(bytes(&worker_result_value())));
    assert_eq!(product.manifest.audit_id, base.manifest.audit_id);
    assert_eq!(product.manifest.status, base.manifest.status);
    assert_eq!(product.findings_json, base.findings_json);

    let manifest_value: Value = serde_json::from_str(&product.manifest_json).expect("JSON");
    let errors = schema_errors(CRYPTOSEC_AUDIT_SCHEMA, &manifest_value).expect("schema");
    assert!(errors.is_empty(), "{errors:?}");
    let info = product
        .manifest
        .sidecars
        .as_ref()
        .and_then(|sidecars| sidecars.worker_result.as_ref())
        .expect("worker result summary");
    assert_eq!(info.file, "worker-result.json");
    assert_eq!(info.evidence_kind, "executed-worker");
    assert_eq!(info.status, "succeeded");
    assert_eq!(info.exit_code, Some(0));
    let json = product.worker_result_json.as_ref().expect("sidecar JSON");
    assert_eq!(info.sha256, sha256_hex(json.as_bytes()));
    assert!(product
        .manifest
        .artifacts
        .iter()
        .any(|artifact| artifact.kind == "worker-result-json"
            && artifact.file == "worker-result.json"
            && artifact.sha256 == info.sha256));
    assert!(product
        .manifest
        .limitations
        .iter()
        .any(|line| line.contains("executed-worker evidence, not a finding")));
    assert!(product
        .report_markdown
        .contains("### Worker result: attached"));
    assert!(product
        .report_markdown
        .contains("- Status: `succeeded (exit 0)`"));
    let findings: Vec<Value> = serde_json::from_str(&product.findings_json).unwrap_or_default();
    assert!(render_html(&product.manifest, &findings).contains("<h3>Worker result: attached</h3>"));

    // The fixture ran on another repository, so the trees differ.
    assert!(!info.matches_audited_tree);
    assert!(product
        .manifest
        .unknowns
        .iter()
        .any(|line| line.contains("differs from the audited tree")));
    assert!(product
        .report_markdown
        .contains("- Source tree: `differs from the audited tree"));

    // Without a worker result, reports are unchanged.
    assert!(!base.report_markdown.contains("Worker result"));
}

#[test]
fn failed_runs_are_listed_as_unknowns() {
    let mut value = worker_result_value();
    value["status"] = json!("timed-out");
    value["exit_code"] = json!(137);
    value["signal"] = json!(9);
    value["stdout"]["truncated"] = json!(true);
    let product = audit_with(Some(bytes(&value)));
    let unknowns = &product.manifest.unknowns;
    assert!(
        unknowns
            .iter()
            .any(|line| line.contains("ended as timed-out")),
        "{unknowns:?}"
    );
    assert!(unknowns.iter().any(|line| line.contains("truncated")));
}

#[test]
fn written_audits_and_bundles_carry_and_verify_the_worker_result() {
    let temp = tempfile::tempdir().expect("tempdir");
    let product = audit_with(Some(bytes(&worker_result_value())));
    let dir = temp.path().join("audit");
    write_audit(&dir, &product, false).expect("write audit");
    assert!(dir.join("worker-result.json").is_file());
    load_audit_directory(&dir).expect("audit with worker result loads");

    let bundle = build_bundle(&dir, None).expect("bundle");
    let paths: Vec<&str> = bundle
        .manifest
        .files
        .iter()
        .map(|file| file.path.as_str())
        .collect();
    assert_eq!(
        paths,
        [
            "audit.json",
            "cbom.json",
            "findings.json",
            "findings.sarif",
            "report.html",
            "report.md",
            "worker-result.json"
        ]
    );
    let bundle_path = temp.path().join("bundle.tar.gz");
    fs::write(&bundle_path, &bundle.archive).expect("bundle file");
    verify_bundle_file(&bundle_path, None).expect("bundle verifies");

    // Editing the sidecar breaks the audit's digest.
    let mut edited = worker_result_value();
    edited["status"] = json!("failed");
    edited["exit_code"] = json!(1);
    fs::write(dir.join("worker-result.json"), bytes(&edited)).expect("edit");
    let error = load_audit_directory(&dir).expect_err("edited worker result refused");
    assert!(error.to_string().contains("worker-result.json"), "{error}");

    // A missing sidecar is refused too.
    fs::remove_file(dir.join("worker-result.json")).expect("remove");
    assert!(load_audit_directory(&dir).is_err());
}

#[test]
fn a_worker_result_summary_that_disagrees_with_the_file_is_refused() {
    let temp = tempfile::tempdir().expect("tempdir");
    let product = audit_with(Some(bytes(&worker_result_value())));
    let dir = temp.path().join("audit");
    write_audit(&dir, &product, false).expect("write audit");
    let audit_path = dir.join("audit.json");
    let mut manifest: Value =
        serde_json::from_slice(&fs::read(&audit_path).expect("audit")).expect("JSON");
    manifest["sidecars"]["worker_result"]["status"] = json!("failed");
    fs::write(
        &audit_path,
        serde_json::to_vec_pretty(&manifest).expect("JSON"),
    )
    .expect("write");
    assert!(load_audit_directory(&dir).is_err());
    // A plain audit is still accepted.
    let plain = build_audit(
        &fixture_path("cryptosec-evm-metadata"),
        &scan(
            &fixture_path("cryptosec-evm-metadata"),
            &ScanConfig::default(),
        )
        .expect("scan")
        .snapshot,
        false,
        &[],
    )
    .expect("plain");
    assert!(plain.manifest.sidecars.is_none());
}

#[test]
fn a_worker_result_from_the_audited_tree_is_marked_as_matching() {
    let root = fixture_path("cryptosec-evm-metadata");
    let mut value = worker_result_value();
    value["repository_tree_sha256"] = json!(repository_tree_sha256(&root).expect("tree digest"));
    let product = audit_with(Some(bytes(&value)));
    let info = product
        .manifest
        .sidecars
        .as_ref()
        .and_then(|sidecars| sidecars.worker_result.as_ref())
        .expect("summary");
    assert!(info.matches_audited_tree);
    assert!(product
        .manifest
        .limitations
        .iter()
        .any(|line| line.contains("matches the audited tree")));
    assert!(!product
        .manifest
        .unknowns
        .iter()
        .any(|line| line.contains("differs from the audited tree")));

    // The match survives writing, reloading and bundling.
    let temp = tempfile::tempdir().expect("tempdir");
    let dir = temp.path().join("audit");
    write_audit(&dir, &product, false).expect("write");
    load_audit_directory(&dir).expect("reloads");
    let bundle = build_bundle(&dir, None).expect("bundle");
    let path = temp.path().join("b.tar.gz");
    fs::write(&path, &bundle.archive).expect("write bundle");
    verify_bundle_file(&path, None).expect("verifies");

    // Claiming a match the file cannot support is refused.
    let audit_path = dir.join("audit.json");
    let mut manifest: Value =
        serde_json::from_slice(&fs::read(&audit_path).expect("audit")).expect("JSON");
    manifest["sidecars"]["worker_result"]["repository_tree_sha256"] = json!("0".repeat(64));
    fs::write(
        &audit_path,
        serde_json::to_vec_pretty(&manifest).expect("JSON"),
    )
    .expect("write");
    assert!(load_audit_directory(&dir).is_err());
}

#[test]
fn a_worker_result_without_a_tree_digest_is_refused() {
    let mut value = worker_result_value();
    value
        .as_object_mut()
        .expect("object")
        .remove("repository_tree_sha256");
    assert!(matches!(
        parse_worker_result_sidecar(&bytes(&value), None),
        Err(CryptoSecError::InvalidWorkerResult(_))
    ));
}

mod from_worker {
    use super::*;
    use pcara_cryptosec::{parse_test_results_sidecar, test_results_from_worker, WorkerTestFormat};

    const STDOUT: &str = "\nrunning 2 tests\ntest wallet::sign ... ok\ntest wallet::verify ... ok\n\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s\n\n";
    const STDERR: &str =
        "     Running unittests src/lib.rs (/work/scratch/target/debug/deps/demo-0123abcd)\n";

    /// A worker output directory whose logs match its worker-result.json.
    fn worker_dir(root: &Path, stdout: &str, stderr: &str, stdout_truncated: bool) -> PathBuf {
        let dir = root.join("worker-out");
        fs::create_dir_all(&dir).expect("dir");
        fs::write(dir.join("stdout.log"), stdout).expect("stdout");
        fs::write(dir.join("stderr.log"), stderr).expect("stderr");
        let mut value = worker_result_value();
        for (key, text) in [("stdout", stdout), ("stderr", stderr)] {
            value[key]["sha256"] = json!(sha256_hex(text.as_bytes()));
            value[key]["bytes_kept"] = json!(text.len());
            value[key]["bytes_seen"] =
                json!(text.len() + usize::from(stdout_truncated && key == "stdout"));
            value[key]["truncated"] = json!(stdout_truncated && key == "stdout");
        }
        fs::write(dir.join("worker-result.json"), bytes(&value)).expect("result");
        dir
    }

    #[test]
    fn cargo_test_results_from_a_worker_run_carry_its_provenance() {
        let temp = tempfile::tempdir().expect("tempdir");
        let dir = worker_dir(temp.path(), STDOUT, STDERR, false);
        let product = test_results_from_worker(&dir, WorkerTestFormat::CargoTest, Some("1.96.0"))
            .expect("reads");
        let report = &product.report;
        assert_eq!(report.schema_version, "1.1.0");
        assert_eq!(report.summary.passed, 2);
        assert_eq!(report.suites[0].name, "demo: unittests src/lib.rs");
        let worker = report.worker.as_ref().expect("provenance");
        let expected = parse_worker_result_sidecar(
            &fs::read(dir.join("worker-result.json")).expect("read"),
            None,
        )
        .expect("worker result")
        .info
        .sha256;
        assert_eq!(worker.worker_result_sha256, expected);
        assert!(report.limitations[0].contains("ran inside the opt-in gVisor worker"));
        let sidecar = parse_test_results_sidecar(product.json.as_bytes()).expect("valid sidecar");
        assert_eq!(
            sidecar.info.worker_result_sha256.as_deref(),
            Some(expected.as_str())
        );
    }

    #[test]
    fn edited_or_truncated_worker_logs_are_refused() {
        let temp = tempfile::tempdir().expect("tempdir");
        let dir = worker_dir(temp.path(), STDOUT, STDERR, false);
        fs::write(dir.join("stdout.log"), STDOUT.replace("ok\n", "ok \n")).expect("edit");
        let error = test_results_from_worker(&dir, WorkerTestFormat::CargoTest, None)
            .expect_err("edited stdout refused");
        assert!(
            error.to_string().contains("does not match the digest"),
            "{error}"
        );

        let temp = tempfile::tempdir().expect("tempdir");
        let dir = worker_dir(temp.path(), STDOUT, STDERR, true);
        let error = test_results_from_worker(&dir, WorkerTestFormat::CargoTest, None)
            .expect_err("truncated stdout refused");
        assert!(error.to_string().contains("truncated"), "{error}");
    }

    #[test]
    fn audits_check_test_results_against_the_attached_worker_result() {
        let temp = tempfile::tempdir().expect("tempdir");
        let dir = worker_dir(temp.path(), STDOUT, STDERR, false);
        let results = test_results_from_worker(&dir, WorkerTestFormat::CargoTest, Some("1.96.0"))
            .expect("reads")
            .json
            .into_bytes();
        let worker_bytes = fs::read(dir.join("worker-result.json")).expect("read");
        let build = |worker: Option<Vec<u8>>| {
            let root = fixture_path("cryptosec-evm-metadata");
            let scan_result = scan(&root, &ScanConfig::default()).expect("scan");
            build_audit_with_options(
                &root,
                &scan_result.snapshot,
                scan_result.partial,
                &[],
                &AuditOptions {
                    test_results_sidecar: Some(results.clone()),
                    worker_result_sidecar: worker,
                    ..AuditOptions::default()
                },
            )
            .expect("audit builds")
        };

        let together = build(Some(worker_bytes.clone()));
        let manifest_value: Value = serde_json::from_str(&together.manifest_json).expect("JSON");
        assert!(schema_errors(CRYPTOSEC_AUDIT_SCHEMA, &manifest_value)
            .expect("schema")
            .is_empty());
        assert!(!together
            .manifest
            .unknowns
            .iter()
            .any(|line| line.contains("worker run")));
        assert!(together
            .report_markdown
            .contains("- Ran in the gVisor worker: worker result SHA-256"));
        assert!(together.report_markdown.contains("the tests ran there"));

        let alone = build(None);
        assert!(alone
            .manifest
            .unknowns
            .iter()
            .any(|line| line.contains("is not attached")));

        let mut other = worker_result_value();
        other["command_id"] = json!("build");
        let mismatched = build(Some(bytes(&other)));
        assert!(mismatched
            .manifest
            .unknowns
            .iter()
            .any(|line| line.contains("different worker run")));

        // Written and bundled together, both verify.
        let out = temp.path().join("audit");
        write_audit(&out, &together, false).expect("write");
        load_audit_directory(&out).expect("reloads");
        let bundle = build_bundle(&out, None).expect("bundle");
        let path = temp.path().join("b.tar.gz");
        fs::write(&path, &bundle.archive).expect("write bundle");
        verify_bundle_file(&path, None).expect("verifies");
    }
}
