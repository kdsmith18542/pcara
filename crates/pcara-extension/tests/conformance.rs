use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use pcara_extension::{
    validate_manifest_value, validate_request_value, validate_response_value, AdapterConfig,
    ExtensionError, ExtensionManifest, ExtensionRequest, ProcessAdapter, ResponseStatus,
};
use serde_json::{json, Value};

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures/contracts-v1")
        .join(name)
}

fn fixture(name: &str) -> Value {
    let text = fs::read_to_string(fixture_path(name)).expect("contract fixture readable");
    serde_json::from_str(&text).expect("contract fixture is JSON")
}

fn mock_script() -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/mock_adapter.py")
        .to_string_lossy()
        .to_string()
}

fn python_command() -> String {
    for candidate in ["python3", "python"] {
        if Command::new(candidate)
            .arg("--version")
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
        {
            return candidate.to_string();
        }
    }
    "python3".to_string()
}

fn manifest_value() -> Value {
    let mut manifest = fixture("extension-manifest.valid.json");
    manifest["entrypoint"] = json!([python_command(), mock_script()]);
    manifest
}

fn validated_manifest() -> ExtensionManifest {
    validate_manifest_value(&manifest_value()).expect("fixture manifest validates")
}

fn adapter(config: AdapterConfig) -> ProcessAdapter {
    ProcessAdapter::new(validated_manifest(), config)
}

fn request(mode: &str, wall_time_seconds: u64, max_output_bytes: u64) -> ExtensionRequest {
    let mut value = fixture("extension-protocol-request.valid.json");
    value["input"]["configuration"] = json!({ "mode": mode });
    value["limits"]["wall_time_seconds"] = json!(wall_time_seconds);
    value["limits"]["max_output_bytes"] = json!(max_output_bytes);
    validate_request_value(&value).expect("fixture request validates")
}

fn fast_config() -> AdapterConfig {
    AdapterConfig {
        max_timeout: Duration::from_secs(5),
        max_output_bytes: 2 * 1024 * 1024,
        max_stderr_bytes: 1024 * 1024,
        poll_interval: Duration::from_millis(5),
    }
}

#[test]
fn manifest_fixture_validates_and_rejects_privilege_or_bad_integrity() {
    let manifest = validated_manifest();
    assert_eq!(manifest.id, "org.pcara.fixture-analyzer");
    assert_eq!(manifest.protocol_versions, vec!["1".to_string()]);
    assert!(manifest.integrity_matches(&"e".repeat(64)));
    assert!(!manifest.integrity_matches(&"f".repeat(64)));

    let mut bad_integrity = manifest_value();
    bad_integrity["integrity"]["sha256"] = json!("not-a-digest");
    assert!(matches!(
        validate_manifest_value(&bad_integrity),
        Err(ExtensionError::InvalidManifest(_))
    ));

    let mut bad_protocol = manifest_value();
    bad_protocol["protocol_versions"] = json!(["2"]);
    assert!(matches!(
        validate_manifest_value(&bad_protocol),
        Err(ExtensionError::InvalidManifest(_))
            | Err(ExtensionError::UnsupportedProtocolVersion { .. })
    ));
    // Schema enum only allows "1"; a manifest without a supported major is
    // still rejected explicitly even if the schema evolves.
    let mut empty_protocol = manifest_value();
    empty_protocol["protocol_versions"] = json!(["1", "3"]);
    assert!(matches!(
        validate_manifest_value(&empty_protocol),
        Err(ExtensionError::InvalidManifest(_))
    ));

    for (field, value) in [
        ("execute_repository_code", json!(true)),
        ("write_repository", json!(true)),
        ("network", json!("approved-endpoints")),
        ("filesystem", json!("read-only-workspace")),
    ] {
        let mut privileged = manifest_value();
        privileged["permissions"][field] = value;
        assert!(
            matches!(
                validate_manifest_value(&privileged),
                Err(ExtensionError::ManifestPolicy(_))
            ),
            "permission {field} should be rejected"
        );
    }
}

#[test]
fn request_fixture_validates_and_rejects_unsupported_version_or_unsafe_paths() {
    let value = fixture("extension-protocol-request.valid.json");
    let request = validate_request_value(&value).expect("valid request");
    assert_eq!(request.protocol_version, "1");
    assert_eq!(request.extension_id, "org.pcara.fixture-analyzer");

    let mut wrong_version = value.clone();
    wrong_version["protocol_version"] = json!("2");
    assert!(matches!(
        validate_request_value(&wrong_version),
        Err(ExtensionError::InvalidRequest(_))
            | Err(ExtensionError::UnsupportedProtocolVersion { .. })
    ));

    let mut absolute_path = value.clone();
    absolute_path["input"]["scope"]["paths"] = json!(["/etc/passwd"]);
    assert!(matches!(
        validate_request_value(&absolute_path),
        Err(ExtensionError::InvalidRequest(_))
    ));

    let mut traversal = value.clone();
    traversal["input"]["scope"]["paths"] = json!(["../outside"]);
    assert!(matches!(
        validate_request_value(&traversal),
        Err(ExtensionError::InvalidRequest(_))
    ));

    let mut bad_ref = value.clone();
    bad_ref["input"]["graph_ref"] = json!("md5:abc");
    assert!(matches!(
        validate_request_value(&bad_ref),
        Err(ExtensionError::InvalidRequest(_))
    ));

    let mut zero_limit = value;
    zero_limit["limits"]["max_output_bytes"] = json!(0);
    assert!(matches!(
        validate_request_value(&zero_limit),
        Err(ExtensionError::InvalidRequest(_))
    ));
}

#[test]
fn response_fixture_and_normalized_findings_validate() {
    let value = fixture("extension-protocol-response.valid.json");
    let response = validate_response_value(
        &value,
        Some("req-0001"),
        Some(&format!("pcara:sha256:{}", "a".repeat(64))),
        Some(("org.pcara.fixture-analyzer", "0.1.0")),
    )
    .expect("valid response");
    assert_eq!(response.status, ResponseStatus::Completed);
    assert_eq!(response.findings.len(), 1);

    let mut bad_finding = value.clone();
    bad_finding["findings"][0]["finding_id"] = json!("finding:bad");
    assert!(matches!(
        validate_response_value(&bad_finding, None, None, None),
        Err(ExtensionError::InvalidResponse(_))
    ));

    let mut wrong_snapshot = value.clone();
    wrong_snapshot["findings"][0]["snapshot_id"] =
        json!(format!("pcara:sha256:{}", "b".repeat(64)));
    assert!(matches!(
        validate_response_value(
            &wrong_snapshot,
            None,
            Some(&format!("pcara:sha256:{}", "a".repeat(64))),
            None
        ),
        Err(ExtensionError::InvalidResponse(_))
    ));

    let mut wrong_version = value.clone();
    wrong_version["protocol_version"] = json!("2");
    assert!(matches!(
        validate_response_value(&wrong_version, None, None, None),
        Err(ExtensionError::InvalidResponse(_))
            | Err(ExtensionError::UnsupportedProtocolVersion { .. })
    ));

    let mut wrong_request = value.clone();
    wrong_request["request_id"] = json!("other");
    assert!(matches!(
        validate_response_value(&wrong_request, Some("req-0001"), None, None),
        Err(ExtensionError::InvalidResponse(_))
    ));

    let mut wrong_extension = value;
    wrong_extension["extension"]["version"] = json!("9.9.9");
    assert!(matches!(
        validate_response_value(
            &wrong_extension,
            None,
            None,
            Some(("org.pcara.fixture-analyzer", "0.1.0"))
        ),
        Err(ExtensionError::InvalidResponse(_))
    ));
}

#[test]
fn runs_python_adapter_preserves_provenance_and_isolates_environment() {
    let adapter = adapter(fast_config());
    let response = adapter
        .run(&request("completed", 5, 1024 * 1024))
        .expect("completed response");
    assert_eq!(response.status, ResponseStatus::Completed);
    assert!(response.completeness.complete);
    assert_eq!(response.extension.id, "org.pcara.fixture-analyzer");
    assert_eq!(response.extension.version, "0.1.0");
    assert_eq!(response.findings.len(), 1);
    let evidence = &response.findings[0]["evidence"][0];
    assert_eq!(evidence["tool"], "fixture-adapter");
    assert_eq!(evidence["tool_version"], "0.1.0");
    assert_eq!(evidence["producer"]["product"], "pcara-fixture-adapter");

    let noisy = adapter
        .run_detailed(&request("stderr-noisy", 5, 1024 * 1024), None)
        .expect("stderr diagnostics do not corrupt stdout");
    assert!(noisy.stderr.contains("fixture diagnostic on stderr"));
    assert_eq!(noisy.response.status, ResponseStatus::Completed);

    std::env::set_var("PCARA_TEST_PARENT_SECRET", "must-not-leak");
    let env_response = adapter
        .run(&request("env", 5, 1024 * 1024))
        .expect("env mode response");
    std::env::remove_var("PCARA_TEST_PARENT_SECRET");
    let keys = env_response.facts[0]["value"]
        .as_array()
        .expect("env keys array");
    assert!(!keys.iter().any(|key| key == "PCARA_TEST_PARENT_SECRET"));
    assert!(keys.iter().any(|key| key == "PCARA_PROTOCOL_VERSION"));
}

#[test]
fn preserves_partial_status_and_propagates_reported_failures() {
    let adapter = adapter(fast_config());
    let partial = adapter
        .run(&request("partial", 5, 1024 * 1024))
        .expect("partial is a returned status");
    assert_eq!(partial.status, ResponseStatus::Partial);
    assert!(!partial.completeness.complete);
    assert_eq!(partial.completeness.limitations, vec!["partial fixture"]);

    let failed = adapter
        .run(&request("failed", 5, 1024 * 1024))
        .expect_err("failed extension must not become an empty success");
    assert!(matches!(
        failed,
        ExtensionError::ReportedFailure {
            status: ResponseStatus::Failed,
            ..
        }
    ));

    let unsupported = adapter
        .run(&request("unsupported", 5, 1024 * 1024))
        .expect_err("unsupported extension must surface failure");
    assert!(matches!(
        unsupported,
        ExtensionError::ReportedFailure {
            status: ResponseStatus::Unsupported,
            ..
        }
    ));
}

#[test]
fn rejects_malformed_protocol_mismatch_and_invalid_finding_outputs() {
    let adapter = adapter(fast_config());
    for mode in ["malformed", "empty"] {
        let error = adapter
            .run(&request(mode, 5, 1024 * 1024))
            .expect_err("malformed output must fail");
        assert!(
            matches!(error, ExtensionError::MalformedOutput(_)),
            "{mode}: {error}"
        );
    }
    let bad_version = adapter
        .run(&request("bad-version", 5, 1024 * 1024))
        .expect_err("protocol version mismatch must fail");
    assert!(matches!(
        bad_version,
        ExtensionError::UnsupportedProtocolVersion { .. } | ExtensionError::InvalidResponse(_)
    ));
    for mode in [
        "wrong-request",
        "wrong-extension",
        "bad-finding",
        "bad-snapshot",
    ] {
        let error = adapter
            .run(&request(mode, 5, 1024 * 1024))
            .expect_err("invalid response must fail");
        assert!(
            matches!(error, ExtensionError::InvalidResponse(_)),
            "{mode}: {error}"
        );
    }
}

#[test]
fn enforces_timeout_and_cooperative_cancellation() {
    let timeout_adapter = adapter(AdapterConfig {
        max_timeout: Duration::from_millis(200),
        max_output_bytes: 1024 * 1024,
        max_stderr_bytes: 1024 * 1024,
        poll_interval: Duration::from_millis(5),
    });
    let started = Instant::now();
    let error = timeout_adapter
        .run(&request("sleep", 5, 1024 * 1024))
        .expect_err("sleeping adapter must time out");
    assert!(matches!(error, ExtensionError::Timeout { .. }), "{error}");
    assert!(started.elapsed() < Duration::from_secs(3));

    let cancel = Arc::new(AtomicBool::new(false));
    let setter = Arc::clone(&cancel);
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(100));
        setter.store(true, Ordering::SeqCst);
    });
    let started = Instant::now();
    let error = adapter(fast_config())
        .run_with_cancel(&request("sleep", 5, 1024 * 1024), &cancel)
        .expect_err("cancelled adapter must return Cancelled");
    assert!(matches!(error, ExtensionError::Cancelled), "{error}");
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn enforces_output_limits_process_failure_spawn_and_identity() {
    let adapter = adapter(fast_config());
    let error = adapter
        .run(&request("oversize", 5, 2048))
        .expect_err("oversized stdout must fail");
    assert!(
        matches!(
            error,
            ExtensionError::OutputLimitExceeded {
                stream: "stdout",
                limit_bytes: 2048
            }
        ),
        "{error}"
    );

    let stderr_limited = ProcessAdapter::new(
        validated_manifest(),
        AdapterConfig {
            max_stderr_bytes: 1024,
            ..fast_config()
        },
    );
    let error = stderr_limited
        .run(&request("stderr-oversize", 5, 1024 * 1024))
        .expect_err("oversized stderr must fail");
    assert!(
        matches!(
            error,
            ExtensionError::OutputLimitExceeded {
                stream: "stderr",
                limit_bytes: 1024
            }
        ),
        "{error}"
    );

    let error = adapter
        .run(&request("exit-nonzero", 5, 1024 * 1024))
        .expect_err("non-zero exit must fail even with valid stdout");
    assert!(
        matches!(
            error,
            ExtensionError::ProcessFailed {
                exit_code: Some(2),
                ..
            }
        ),
        "{error}"
    );

    let mut missing_program = manifest_value();
    missing_program["entrypoint"] = json!(["/nonexistent/pcara-extension-binary"]);
    let missing_adapter = ProcessAdapter::new(
        validate_manifest_value(&missing_program).expect("manifest"),
        fast_config(),
    );
    assert!(matches!(
        missing_adapter.run(&request("completed", 5, 1024 * 1024)),
        Err(ExtensionError::Spawn(_))
    ));

    let mut wrong_extension = request("completed", 5, 1024 * 1024);
    wrong_extension.extension_id = "org.example.other".to_string();
    assert!(matches!(
        adapter.run(&wrong_extension),
        Err(ExtensionError::ExtensionIdMismatch { .. })
    ));

    let mut wrong_version = request("completed", 5, 1024 * 1024);
    wrong_version.protocol_version = "2".to_string();
    assert!(matches!(
        adapter.run(&wrong_version),
        Err(ExtensionError::UnsupportedProtocolVersion { .. })
    ));
}
