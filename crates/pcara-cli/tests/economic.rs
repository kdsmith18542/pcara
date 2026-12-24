use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

#[test]
fn cryptosec_audit_attaches_economic_inputs_sidecar() {
    let root = repo_root().join("fixtures/cryptosec-economic-basic");
    let inputs = root.join("economic-inputs.json");
    let temp = tempfile::tempdir().expect("temp dir");
    let output = temp.path().join("audit");
    let result = Command::new(env!("CARGO_BIN_EXE_pcara"))
        .arg("cryptosec")
        .arg("audit")
        .arg(&root)
        .arg("--economic-inputs")
        .arg(&inputs)
        .arg("--output")
        .arg(&output)
        .output()
        .expect("run pcara cryptosec audit");
    assert!(
        result.status.success(),
        "audit failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let stderr = String::from_utf8_lossy(&result.stderr);
    assert!(
        stderr.contains("sidecar economic inputs: 2 assumption(s), 1 limitation(s)"),
        "{stderr}"
    );
    let manifest: Value =
        serde_json::from_str(&fs::read_to_string(output.join("audit.json")).expect("audit.json"))
            .expect("audit JSON");
    let errors = pcara_export::schema_errors(pcara_export::CRYPTOSEC_AUDIT_SCHEMA, &manifest)
        .expect("audit schema");
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(
        manifest["sidecars"]["economic_inputs"]["file"],
        "economic-inputs.json"
    );
    assert_eq!(
        manifest["sidecars"]["economic_inputs"]["assumption_count"],
        2
    );
    assert_eq!(
        manifest["sidecars"]["economic_inputs"]["limitation_count"],
        1
    );
    assert_eq!(
        manifest["sidecars"]["economic_inputs"]["assumptions"][0]["id"],
        "fee-bound"
    );
    assert!(manifest["artifacts"]
        .as_array()
        .is_some_and(|artifacts| artifacts
            .iter()
            .any(|artifact| artifact["kind"] == "economic-inputs-json"
                && artifact["file"] == "economic-inputs.json")));
    assert!(output.join("economic-inputs.json").is_file());
    let report = fs::read_to_string(output.join("report.md")).expect("report.md");
    assert!(report.contains("### Economic inputs: attached"));
    assert!(report.contains("`fee-bound` at `contracts/Treasury.sol:Treasury:setFee`"));
    assert!(report.contains("bounds 0..1000"));
}
