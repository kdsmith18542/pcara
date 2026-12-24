//! Validated dependency-metadata, recorded test-result and worker-result
//! sidecars.
//!
//! Sidecars produced by `cryptosec dependencies`, `cryptosec test-results`
//! and `cryptosec worker run` can be attached to an audit. They are validated against their published
//! schemas, recorded in `audit.json` with SHA-256 digests, written beside the
//! report artifacts and committed to report bundles. This module parses data
//! only; it never runs a package manager, compiler, build script, test or
//! repository code. A worker result is evidence that the opt-in gVisor worker
//! (ADR-0027) ran a command; attaching it runs nothing.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use pcara_export::{
    schema_errors, CRYPTOSEC_DEPENDENCIES_SCHEMA, CRYPTOSEC_ECONOMIC_INPUTS_SCHEMA,
    CRYPTOSEC_TEST_RESULTS_SCHEMA,
};
use pcara_semantic::sha256_hex;
use serde_json::Value;

use crate::dependencies::{DependencyReport, DEPENDENCIES_SCHEMA_VERSION};
use crate::test_results::{
    TestResultsReport, SUPPORTED_TEST_RESULTS_VERSIONS, TEST_RESULTS_SCHEMA_VERSION,
};
use crate::types::{AiReviewFindingSummary, AiReviewSidecarInfo};
use crate::types::{
    ArtifactRef, AuditManifest, DependencySidecarInfo, EconomicInputAssumptionSummary,
    EconomicInputsSidecarInfo, SidecarTestInput, SidecarTestSummary, SidecarTestTool,
    TestResultsSidecarInfo, WorkerResultSidecarInfo,
};
use crate::worker_run::{load_worker_result, WorkerRunStatus, WORKER_RESULT_VERSION};
use crate::{io_error, CryptoSecError, CRYPTOSEC_PRODUCT};

/// Canonical file name of an attached dependency-metadata sidecar.
pub const DEPENDENCIES_SIDECAR_FILE: &str = "dependencies.json";
/// Canonical file name of an attached recorded test-results sidecar.
pub const TEST_RESULTS_SIDECAR_FILE: &str = "test-results.json";
/// Artifact kind of an attached dependency-metadata sidecar.
pub const DEPENDENCIES_SIDECAR_KIND: &str = "dependencies-json";
/// Artifact kind of an attached recorded test-results sidecar.
pub const TEST_RESULTS_SIDECAR_KIND: &str = "test-results-json";
/// Canonical file name of an attached worker-result sidecar.
pub const WORKER_RESULT_SIDECAR_FILE: &str = "worker-result.json";
/// Artifact kind of an attached worker-result sidecar.
pub const WORKER_RESULT_SIDECAR_KIND: &str = "worker-result-json";
/// Canonical file name of an attached AI review sidecar (ADR-0028).
pub const AI_REVIEW_SIDECAR_FILE: &str = "ai-review.json";
/// Artifact kind of an attached AI review sidecar.
pub const AI_REVIEW_SIDECAR_KIND: &str = "ai-review-json";
/// Canonical file name of an attached economic-inputs sidecar (Phase 7).
pub const ECONOMIC_INPUTS_SIDECAR_FILE: &str = "economic-inputs.json";
/// Artifact kind of an attached economic-inputs sidecar.
pub const ECONOMIC_INPUTS_SIDECAR_KIND: &str = "economic-inputs-json";
/// Schema version accepted for economic-inputs sidecars.
pub const ECONOMIC_INPUTS_SCHEMA_VERSION: &str = "1.0.0";
/// Maximum accepted size of a sidecar input or audit sidecar file.
pub const MAX_AUDIT_SIDECAR_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct DependenciesSidecarProduct {
    pub info: DependencySidecarInfo,
    pub json: String,
}

#[derive(Debug, Clone)]
pub struct TestResultsSidecarProduct {
    pub info: TestResultsSidecarInfo,
    pub json: String,
}

#[derive(Debug, Clone)]
pub struct WorkerResultSidecarProduct {
    pub info: WorkerResultSidecarInfo,
    pub json: String,
}

#[derive(Debug, Clone)]
pub struct AiReviewSidecarProduct {
    pub info: AiReviewSidecarInfo,
    pub audit_id: String,
    pub json: String,
}

#[derive(Debug, Clone)]
pub struct EconomicInputsSidecarProduct {
    pub info: EconomicInputsSidecarInfo,
    pub json: String,
}

fn bound_text(value: Option<&Value>) -> Option<String> {
    value.map(|value| match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    })
}

/// Validate a `cryptosec-economic-inputs` document for attachment to an audit
/// of `snapshot_id`. When the sidecar declares `snapshot_id` it must match the
/// audited snapshot. Returns the manifest summary and canonical JSON.
pub fn parse_economic_inputs_sidecar(
    bytes: &[u8],
    snapshot_id: &str,
) -> Result<EconomicInputsSidecarProduct, CryptoSecError> {
    if bytes.len() > MAX_AUDIT_SIDECAR_BYTES {
        return Err(CryptoSecError::InvalidEconomicInputs(format!(
            "economic inputs sidecar exceeds the maximum size of {MAX_AUDIT_SIDECAR_BYTES} bytes"
        )));
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|error| {
        CryptoSecError::InvalidEconomicInputs(format!(
            "economic inputs sidecar is not valid JSON: {error}"
        ))
    })?;
    let errors = schema_errors(CRYPTOSEC_ECONOMIC_INPUTS_SCHEMA, &value)?;
    if !errors.is_empty() {
        return Err(CryptoSecError::InvalidEconomicInputs(format!(
            "economic inputs sidecar failed schema validation: {}",
            errors.join("; ")
        )));
    }
    let declared_snapshot = value.get("snapshot_id").and_then(Value::as_str);
    if let Some(declared) = declared_snapshot {
        if declared != snapshot_id {
            return Err(CryptoSecError::InvalidEconomicInputs(format!(
                "economic inputs sidecar is for snapshot {declared}, not the audited snapshot {snapshot_id}"
            )));
        }
    }
    let json = format!(
        "{}\n",
        serde_json::to_string_pretty(&value)
            .map_err(|error| CryptoSecError::InvalidEconomicInputs(error.to_string()))?
    );
    let assumptions: Vec<EconomicInputAssumptionSummary> = value["assumptions"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|assumption| {
            let scope = &assumption["scope"];
            let bounds = &assumption["bounds"];
            EconomicInputAssumptionSummary {
                id: assumption["id"].as_str().unwrap_or_default().to_string(),
                path: scope["path"].as_str().unwrap_or_default().to_string(),
                contract: scope["contract"].as_str().unwrap_or_default().to_string(),
                function: scope
                    .get("function")
                    .and_then(Value::as_str)
                    .map(str::to_string),
                parameter: assumption["parameter"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                unit: assumption["unit"].as_str().unwrap_or_default().to_string(),
                bounds_min: bound_text(bounds.get("min")),
                bounds_max: bound_text(bounds.get("max")),
                source: assumption["source"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
                note: assumption
                    .get("note")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            }
        })
        .collect();
    let limitations: Vec<String> = value["limitations"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_string)
        .collect();
    let info = EconomicInputsSidecarInfo {
        schema_version: value["schema_version"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        file: ECONOMIC_INPUTS_SIDECAR_FILE.to_string(),
        sha256: sha256_hex(json.as_bytes()),
        snapshot_id: declared_snapshot.map(str::to_string),
        assumption_count: assumptions.len() as u64,
        limitation_count: limitations.len() as u64,
        assumptions,
        limitations,
    };
    Ok(EconomicInputsSidecarProduct { info, json })
}

/// Validate a `cryptosec-ai-review` document for attachment to an audit of
/// `snapshot_id`. Returns the manifest summary (with every AI finding listed
/// for reports), the audit it was made for, and canonical JSON.
pub fn parse_ai_review_sidecar(
    bytes: &[u8],
    snapshot_id: &str,
) -> Result<AiReviewSidecarProduct, CryptoSecError> {
    if bytes.len() > MAX_AUDIT_SIDECAR_BYTES {
        return Err(CryptoSecError::InvalidAiReview(format!(
            "AI review sidecar exceeds the maximum size of {MAX_AUDIT_SIDECAR_BYTES} bytes"
        )));
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|error| {
        CryptoSecError::InvalidAiReview(format!("AI review sidecar is not valid JSON: {error}"))
    })?;
    crate::ai_review::validate_ai_review(&value)?;
    if value["snapshot_id"].as_str() != Some(snapshot_id) {
        return Err(CryptoSecError::InvalidAiReview(format!(
            "the AI review is for snapshot {}, not the audited snapshot {snapshot_id}; run ai-review on this audit",
            value["snapshot_id"].as_str().unwrap_or("?")
        )));
    }
    let json = format!(
        "{}\n",
        serde_json::to_string_pretty(&value)
            .map_err(|error| CryptoSecError::InvalidAiReview(error.to_string()))?
    );
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let count = |v: &Value| v.as_u64().unwrap_or(0);
    let summary = &value["summary"];
    let mut findings: Vec<AiReviewFindingSummary> = value["findings"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|finding| {
            let location = &finding["locations"][0];
            AiReviewFindingSummary {
                finding_id: text(&finding["finding_id"]),
                state: text(&finding["extensions"]["cryptosec_ai_review"]["state"]),
                severity: text(&finding["severity"]),
                category: text(&finding["category"]),
                title: text(&finding["title"]),
                file_path: text(&location["file_path"]),
                start_line: count(&location["range"]["start_line"]),
                end_line: count(&location["range"]["end_line"]),
            }
        })
        .collect();
    let state_rank = |state: &str| match state {
        "confirmed" => 0,
        "likely" => 1,
        _ => 2,
    };
    findings.sort_by(|a, b| {
        state_rank(&a.state)
            .cmp(&state_rank(&b.state))
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.start_line.cmp(&b.start_line))
            .then_with(|| a.finding_id.cmp(&b.finding_id))
    });
    let info = AiReviewSidecarInfo {
        schema_version: text(&value["schema_version"]),
        file: AI_REVIEW_SIDECAR_FILE.to_string(),
        sha256: sha256_hex(json.as_bytes()),
        review_id: text(&value["review_id"]),
        provider: text(&value["provider"]["adapter"]),
        local: value["provider"]["local"].as_bool().unwrap_or(false),
        models_used: value["provider"]["models_used"]
            .as_array()
            .into_iter()
            .flatten()
            .map(text)
            .collect(),
        source_egress_allowed: value["egress"]["source_egress_allowed"]
            .as_bool()
            .unwrap_or(false),
        status: text(&value["status"]),
        areas_selected: count(&summary["areas_selected"]),
        areas_reviewed: count(&summary["areas_reviewed"]),
        hypotheses: count(&summary["hypotheses"]),
        dropped: count(&summary["dropped"]),
        confirmed: count(&summary["confirmed"]),
        likely: count(&summary["likely"]),
        candidate: count(&summary["candidate"]),
        findings,
    };
    Ok(AiReviewSidecarProduct {
        info,
        audit_id: text(&value["audit_id"]),
        json,
    })
}

/// Validate a `worker-result.json` document from `cryptosec worker run` for
/// attachment to an audit. Returns the manifest summary and canonical JSON.
/// `audited_tree_sha256` is the tree digest of the audited directory, when
/// known; without it the summary reports no match.
pub fn parse_worker_result_sidecar(
    bytes: &[u8],
    audited_tree_sha256: Option<&str>,
) -> Result<WorkerResultSidecarProduct, CryptoSecError> {
    if bytes.len() > MAX_AUDIT_SIDECAR_BYTES {
        return Err(CryptoSecError::InvalidWorkerResult(format!(
            "worker result sidecar exceeds the maximum size of {MAX_AUDIT_SIDECAR_BYTES} bytes"
        )));
    }
    let result = load_worker_result(bytes)?;
    let json = format!(
        "{}\n",
        serde_json::to_string_pretty(&result)
            .map_err(|error| CryptoSecError::InvalidWorkerResult(error.to_string()))?
    );
    let status = match result.status {
        WorkerRunStatus::Succeeded => "succeeded",
        WorkerRunStatus::Failed => "failed",
        WorkerRunStatus::Killed => "killed",
        WorkerRunStatus::TimedOut => "timed-out",
    };
    let info = WorkerResultSidecarInfo {
        schema_version: result.worker_result_version.clone(),
        file: WORKER_RESULT_SIDECAR_FILE.to_string(),
        sha256: sha256_hex(json.as_bytes()),
        evidence_kind: result.evidence_kind.clone(),
        profile_name: result.profile_name.clone(),
        profile_digest: result.profile_digest.clone(),
        command_id: result.command_id.clone(),
        runtime_version: result.runtime_version.clone(),
        platform: result.platform.clone(),
        image_sha256: result.image_sha256.clone(),
        status: status.to_string(),
        exit_code: result.exit_code,
        outputs_collected: result
            .outputs
            .iter()
            .filter(|output| output.state == "collected")
            .count() as u64,
        outputs_declared: result.outputs.len() as u64,
        output_truncated: result.stdout.truncated || result.stderr.truncated,
        matches_audited_tree: audited_tree_sha256 == Some(result.repository_tree_sha256.as_str()),
        repository_tree_sha256: result.repository_tree_sha256.clone(),
    };
    Ok(WorkerResultSidecarProduct { info, json })
}

fn decode_dependencies_report(bytes: &[u8]) -> Result<DependencyReport, CryptoSecError> {
    if bytes.len() > MAX_AUDIT_SIDECAR_BYTES {
        return Err(CryptoSecError::InvalidDependencies(format!(
            "dependency metadata sidecar exceeds the maximum size of {MAX_AUDIT_SIDECAR_BYTES} bytes"
        )));
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|error| {
        CryptoSecError::InvalidDependencies(format!(
            "dependency metadata sidecar is not valid JSON: {error}"
        ))
    })?;
    let errors = schema_errors(CRYPTOSEC_DEPENDENCIES_SCHEMA, &value)?;
    if !errors.is_empty() {
        return Err(CryptoSecError::InvalidDependencies(format!(
            "dependency metadata sidecar failed schema validation: {}",
            errors.join("; ")
        )));
    }
    let report: DependencyReport = serde_json::from_value(value).map_err(|error| {
        CryptoSecError::InvalidDependencies(format!("dependency metadata sidecar: {error}"))
    })?;
    if report.producer.product != CRYPTOSEC_PRODUCT {
        return Err(CryptoSecError::InvalidDependencies(format!(
            "dependency metadata sidecar producer must be '{CRYPTOSEC_PRODUCT}', got '{}'",
            report.producer.product
        )));
    }
    Ok(report)
}

fn decode_test_results_report(bytes: &[u8]) -> Result<TestResultsReport, CryptoSecError> {
    if bytes.len() > MAX_AUDIT_SIDECAR_BYTES {
        return Err(CryptoSecError::InvalidTestResults(format!(
            "recorded test results sidecar exceeds the maximum size of {MAX_AUDIT_SIDECAR_BYTES} bytes"
        )));
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|error| {
        CryptoSecError::InvalidTestResults(format!(
            "recorded test results sidecar is not valid JSON: {error}"
        ))
    })?;
    let errors = schema_errors(CRYPTOSEC_TEST_RESULTS_SCHEMA, &value)?;
    if !errors.is_empty() {
        return Err(CryptoSecError::InvalidTestResults(format!(
            "recorded test results sidecar failed schema validation: {}",
            errors.join("; ")
        )));
    }
    let report: TestResultsReport = serde_json::from_value(value).map_err(|error| {
        CryptoSecError::InvalidTestResults(format!("recorded test results sidecar: {error}"))
    })?;
    if report.producer.product != CRYPTOSEC_PRODUCT {
        return Err(CryptoSecError::InvalidTestResults(format!(
            "recorded test results sidecar producer must be '{CRYPTOSEC_PRODUCT}', got '{}'",
            report.producer.product
        )));
    }
    Ok(report)
}

/// Validate a `cryptosec-dependencies` JSON document for attachment to an
/// audit. Returns the manifest summary and canonical sidecar JSON.
pub fn parse_dependencies_sidecar(
    bytes: &[u8],
) -> Result<DependenciesSidecarProduct, CryptoSecError> {
    let report = decode_dependencies_report(bytes)?;
    let json = format!(
        "{}\n",
        serde_json::to_string_pretty(&report)
            .map_err(|error| CryptoSecError::InvalidDependencies(error.to_string()))?
    );
    let info = DependencySidecarInfo {
        schema_version: report.schema_version.clone(),
        file: DEPENDENCIES_SIDECAR_FILE.to_string(),
        sha256: sha256_hex(json.as_bytes()),
        producer: report.producer,
        frameworks: report.project.frameworks,
        config_file_count: report.project.files.len() as u64,
        dependency_count: report.dependencies.len() as u64,
        remapping_count: report.remappings.len() as u64,
        warning_count: report.warnings.len() as u64,
    };
    Ok(DependenciesSidecarProduct { info, json })
}

/// Validate a `cryptosec-test-results` JSON document for attachment to an
/// audit. Returns the manifest summary and canonical sidecar JSON.
pub fn parse_test_results_sidecar(
    bytes: &[u8],
) -> Result<TestResultsSidecarProduct, CryptoSecError> {
    let report = decode_test_results_report(bytes)?;
    let json = format!(
        "{}\n",
        serde_json::to_string_pretty(&report)
            .map_err(|error| CryptoSecError::InvalidTestResults(error.to_string()))?
    );
    let info = TestResultsSidecarInfo {
        schema_version: report.schema_version.clone(),
        file: TEST_RESULTS_SIDECAR_FILE.to_string(),
        sha256: sha256_hex(json.as_bytes()),
        producer: report.producer,
        tool: SidecarTestTool {
            name: report.tool.name,
            version: report.tool.version,
        },
        input: SidecarTestInput {
            file: report.input.file,
            sha256: report.input.sha256,
        },
        summary: SidecarTestSummary {
            suites: report.summary.suites,
            tests: report.summary.tests,
            passed: report.summary.passed,
            failed: report.summary.failed,
            skipped: report.summary.skipped,
        },
        warning_count: report.warnings.len() as u64,
        worker_result_sha256: report
            .worker
            .as_ref()
            .map(|worker| worker.worker_result_sha256.clone()),
    };
    Ok(TestResultsSidecarProduct { info, json })
}

fn check_sidecar_artifacts(
    artifacts: &[ArtifactRef],
    label: &str,
    kind: &str,
    expected_file: &str,
    expected_schema_version: &str,
    declared: Option<(&str, &str, &str)>,
) -> Result<(), String> {
    if artifacts
        .iter()
        .any(|artifact| artifact.kind != kind && artifact.file == expected_file)
    {
        return Err(format!(
            "audit.json artifact file '{expected_file}' must use kind '{kind}'"
        ));
    }
    let matching: Vec<&ArtifactRef> = artifacts
        .iter()
        .filter(|artifact| artifact.kind == kind)
        .collect();
    match declared {
        None => {
            if !matching.is_empty() {
                return Err(format!(
                    "audit.json lists a {kind} artifact but sidecars.{label} is not declared"
                ));
            }
        }
        Some((file, sha256, schema_version)) => {
            if schema_version != expected_schema_version {
                return Err(format!(
                    "sidecars.{label}.schema_version must be '{expected_schema_version}'"
                ));
            }
            if file != expected_file {
                return Err(format!("sidecars.{label}.file must be '{expected_file}'"));
            }
            if matching.len() != 1 {
                return Err(format!(
                    "audit.json must list exactly one {kind} artifact for '{expected_file}'"
                ));
            }
            let artifact = matching[0];
            if artifact.file != expected_file {
                return Err(format!(
                    "the {kind} artifact file must be '{expected_file}'"
                ));
            }
            if artifact.sha256 != sha256 {
                return Err(format!(
                    "sidecars.{label}.sha256 does not match the {kind} artifact digest"
                ));
            }
        }
    }
    Ok(())
}

/// Check that `sidecars` summaries and their artifact entries agree. This is
/// semantic validation applied in addition to the published JSON Schema.
pub(crate) fn sidecar_consistency_error(manifest: &AuditManifest) -> Option<String> {
    if let Some(sidecars) = &manifest.sidecars {
        if sidecars.is_empty() {
            return Some(
                "sidecars must declare at least one of dependencies, test_results, worker_result, ai_review and economic_inputs"
                    .to_string(),
            );
        }
    }
    let dependencies = manifest
        .sidecars
        .as_ref()
        .and_then(|sidecars| sidecars.dependencies.as_ref());
    let test_results = manifest
        .sidecars
        .as_ref()
        .and_then(|sidecars| sidecars.test_results.as_ref());
    let worker_result = manifest
        .sidecars
        .as_ref()
        .and_then(|sidecars| sidecars.worker_result.as_ref());
    let ai_review = manifest
        .sidecars
        .as_ref()
        .and_then(|sidecars| sidecars.ai_review.as_ref());
    let economic_inputs = manifest
        .sidecars
        .as_ref()
        .and_then(|sidecars| sidecars.economic_inputs.as_ref());
    let checks = [
        (
            "ai_review",
            AI_REVIEW_SIDECAR_KIND,
            AI_REVIEW_SIDECAR_FILE,
            crate::ai_review::AI_REVIEW_SCHEMA_VERSION,
            ai_review.map(|info| {
                (
                    info.file.as_str(),
                    info.sha256.as_str(),
                    info.schema_version.as_str(),
                )
            }),
        ),
        (
            "dependencies",
            DEPENDENCIES_SIDECAR_KIND,
            DEPENDENCIES_SIDECAR_FILE,
            DEPENDENCIES_SCHEMA_VERSION,
            dependencies.map(|info| {
                (
                    info.file.as_str(),
                    info.sha256.as_str(),
                    info.schema_version.as_str(),
                )
            }),
        ),
        (
            "test_results",
            TEST_RESULTS_SIDECAR_KIND,
            TEST_RESULTS_SIDECAR_FILE,
            test_results
                .map(|info| info.schema_version.as_str())
                .filter(|version| SUPPORTED_TEST_RESULTS_VERSIONS.contains(version))
                .unwrap_or(TEST_RESULTS_SCHEMA_VERSION),
            test_results.map(|info| {
                (
                    info.file.as_str(),
                    info.sha256.as_str(),
                    info.schema_version.as_str(),
                )
            }),
        ),
        (
            "worker_result",
            WORKER_RESULT_SIDECAR_KIND,
            WORKER_RESULT_SIDECAR_FILE,
            WORKER_RESULT_VERSION,
            worker_result.map(|info| {
                (
                    info.file.as_str(),
                    info.sha256.as_str(),
                    info.schema_version.as_str(),
                )
            }),
        ),
        (
            "economic_inputs",
            ECONOMIC_INPUTS_SIDECAR_KIND,
            ECONOMIC_INPUTS_SIDECAR_FILE,
            ECONOMIC_INPUTS_SCHEMA_VERSION,
            economic_inputs.map(|info| {
                (
                    info.file.as_str(),
                    info.sha256.as_str(),
                    info.schema_version.as_str(),
                )
            }),
        ),
    ];
    for (label, kind, expected_file, expected_schema_version, declared) in checks {
        if let Err(message) = check_sidecar_artifacts(
            &manifest.artifacts,
            label,
            kind,
            expected_file,
            expected_schema_version,
            declared,
        ) {
            return Some(message);
        }
    }
    None
}

fn read_sidecar_bytes(path: &Path, file: &str) -> Result<Vec<u8>, CryptoSecError> {
    let handle = fs::File::open(path).map_err(|error| io_error(path, error))?;
    let mut bytes = Vec::new();
    let mut limited = handle.take(MAX_AUDIT_SIDECAR_BYTES as u64 + 1);
    limited
        .read_to_end(&mut bytes)
        .map_err(|error| io_error(path, error))?;
    if bytes.len() > MAX_AUDIT_SIDECAR_BYTES {
        return Err(CryptoSecError::InvalidAudit(format!(
            "sidecar {file} exceeds the maximum size of {MAX_AUDIT_SIDECAR_BYTES} bytes"
        )));
    }
    Ok(bytes)
}

/// Read and verify the sidecar files declared by `manifest` in `audit_dir`.
/// Digests must match `audit.json` and each sidecar must remain schema-valid.
pub(crate) fn load_verified_sidecar_files(
    audit_dir: &Path,
    manifest: &AuditManifest,
) -> Result<Vec<(String, Vec<u8>)>, CryptoSecError> {
    let mut files = Vec::new();
    let Some(sidecars) = &manifest.sidecars else {
        return Ok(files);
    };
    if let Some(info) = &sidecars.ai_review {
        let path = audit_dir.join(AI_REVIEW_SIDECAR_FILE);
        let bytes = read_sidecar_bytes(&path, AI_REVIEW_SIDECAR_FILE)?;
        if sha256_hex(&bytes) != info.sha256 {
            return Err(CryptoSecError::InvalidAudit(format!(
                "{AI_REVIEW_SIDECAR_FILE} does not match the sidecars.ai_review digest in audit.json"
            )));
        }
        check_ai_review_matches(&bytes, manifest, info).map_err(CryptoSecError::InvalidAudit)?;
        files.push((AI_REVIEW_SIDECAR_FILE.to_string(), bytes));
    }
    if let Some(info) = &sidecars.dependencies {
        let path = audit_dir.join(DEPENDENCIES_SIDECAR_FILE);
        let bytes = read_sidecar_bytes(&path, DEPENDENCIES_SIDECAR_FILE)?;
        if sha256_hex(&bytes) != info.sha256 {
            return Err(CryptoSecError::InvalidAudit(format!(
                "{DEPENDENCIES_SIDECAR_FILE} does not match the sidecars.dependencies digest in audit.json"
            )));
        }
        decode_dependencies_report(&bytes).map_err(|error| {
            CryptoSecError::InvalidAudit(format!(
                "{DEPENDENCIES_SIDECAR_FILE} is not a valid dependency metadata sidecar: {error}"
            ))
        })?;
        files.push((DEPENDENCIES_SIDECAR_FILE.to_string(), bytes));
    }
    if let Some(info) = &sidecars.test_results {
        let path = audit_dir.join(TEST_RESULTS_SIDECAR_FILE);
        let bytes = read_sidecar_bytes(&path, TEST_RESULTS_SIDECAR_FILE)?;
        if sha256_hex(&bytes) != info.sha256 {
            return Err(CryptoSecError::InvalidAudit(format!(
                "{TEST_RESULTS_SIDECAR_FILE} does not match the sidecars.test_results digest in audit.json"
            )));
        }
        decode_test_results_report(&bytes).map_err(|error| {
            CryptoSecError::InvalidAudit(format!(
                "{TEST_RESULTS_SIDECAR_FILE} is not a valid recorded test results sidecar: {error}"
            ))
        })?;
        files.push((TEST_RESULTS_SIDECAR_FILE.to_string(), bytes));
    }
    if let Some(info) = &sidecars.economic_inputs {
        let path = audit_dir.join(ECONOMIC_INPUTS_SIDECAR_FILE);
        let bytes = read_sidecar_bytes(&path, ECONOMIC_INPUTS_SIDECAR_FILE)?;
        if sha256_hex(&bytes) != info.sha256 {
            return Err(CryptoSecError::InvalidAudit(format!(
                "{ECONOMIC_INPUTS_SIDECAR_FILE} does not match the sidecars.economic_inputs digest in audit.json"
            )));
        }
        let parsed =
            parse_economic_inputs_sidecar(&bytes, &manifest.snapshot_id).map_err(|error| {
                CryptoSecError::InvalidAudit(format!(
                "{ECONOMIC_INPUTS_SIDECAR_FILE} is not a valid economic inputs sidecar: {error}"
            ))
            })?;
        if &parsed.info != info {
            return Err(CryptoSecError::InvalidAudit(format!(
                "{ECONOMIC_INPUTS_SIDECAR_FILE} does not match the sidecars.economic_inputs summary in audit.json"
            )));
        }
        files.push((ECONOMIC_INPUTS_SIDECAR_FILE.to_string(), bytes));
    }
    if let Some(info) = &sidecars.worker_result {
        let path = audit_dir.join(WORKER_RESULT_SIDECAR_FILE);
        let bytes = read_sidecar_bytes(&path, WORKER_RESULT_SIDECAR_FILE)?;
        if sha256_hex(&bytes) != info.sha256 {
            return Err(CryptoSecError::InvalidAudit(format!(
                "{WORKER_RESULT_SIDECAR_FILE} does not match the sidecars.worker_result digest in audit.json"
            )));
        }
        // The audited tree is not available here; the match was recorded when
        // the audit was built, and everything else must agree with the file.
        let parsed = parse_worker_result_sidecar(
            &bytes,
            info.matches_audited_tree
                .then_some(info.repository_tree_sha256.as_str()),
        )
        .map_err(|error| {
            CryptoSecError::InvalidAudit(format!(
                "{WORKER_RESULT_SIDECAR_FILE} is not a valid worker result sidecar: {error}"
            ))
        })?;
        if &parsed.info != info {
            return Err(CryptoSecError::InvalidAudit(format!(
                "{WORKER_RESULT_SIDECAR_FILE} does not match the sidecars.worker_result summary in audit.json"
            )));
        }
        files.push((WORKER_RESULT_SIDECAR_FILE.to_string(), bytes));
    }
    Ok(files)
}

/// Check that `ai-review.json` bytes are a valid AI review of this audit and
/// that the manifest summary was derived from exactly these bytes.
pub(crate) fn check_ai_review_matches(
    bytes: &[u8],
    manifest: &AuditManifest,
    info: &AiReviewSidecarInfo,
) -> Result<(), String> {
    let parsed = parse_ai_review_sidecar(bytes, &manifest.snapshot_id).map_err(|error| {
        format!("{AI_REVIEW_SIDECAR_FILE} is not a valid AI review sidecar: {error}")
    })?;
    if parsed.audit_id != manifest.audit_id {
        return Err(format!(
            "{AI_REVIEW_SIDECAR_FILE} was made for another audit ({})",
            parsed.audit_id
        ));
    }
    if &parsed.info != info {
        return Err(format!(
            "{AI_REVIEW_SIDECAR_FILE} does not match the sidecars.ai_review summary in audit.json"
        ));
    }
    Ok(())
}

/// Copy the verified sidecar files declared by `manifest` from
/// `source_audit_dir` into `output_dir`. Used when a triaged audit is written
/// to a new directory; in-place triage leaves the existing sidecar files
/// untouched.
pub fn write_sidecar_files_from_audit(
    source_audit_dir: &Path,
    output_dir: &Path,
    manifest: &AuditManifest,
) -> Result<Vec<PathBuf>, CryptoSecError> {
    let sidecars = load_verified_sidecar_files(source_audit_dir, manifest)?;
    if !sidecars.is_empty() {
        fs::create_dir_all(output_dir).map_err(|error| io_error(output_dir, error))?;
    }
    let mut written = Vec::new();
    for (file, bytes) in sidecars {
        let path = output_dir.join(&file);
        fs::write(&path, &bytes).map_err(|error| io_error(&path, error))?;
        written.push(path);
    }
    Ok(written)
}
