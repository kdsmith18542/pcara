//! Optional CryptoSec static-audit module for PCARA (EVM contracts and Rust projects).
//!
//! This crate is a first-party module around the PCARA core: it consumes a
//! PCARA snapshot plus recorded analyzer output (`SARIF 2.1.0` or Slither JSON),
//! emits schema-valid normalized findings, and writes a versioned audit
//! manifest and Markdown report. It never modifies PCARA core contracts and
//! never executes repository build scripts or tools.

mod ai_review;
mod bundle;
mod cbom;
mod compare;
mod dependencies;
mod gate;
mod project;
mod release;
mod report;
mod review;
mod sidecars;
mod slither;
mod test_results;
mod tree;
mod types;
mod worker;
mod worker_image;
mod worker_run;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use pcara_analyzers::{export_sarif, import_sarif};
use pcara_export::{schema_errors, CRYPTOSEC_AUDIT_SCHEMA, FINDING_SCHEMA};
use pcara_semantic::{sha256_hex, stable_id, Completeness, Snapshot, Symbol};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;

pub use ai_review::{
    hypotheses_schema, refute_schema, review_state, run_ai_review, validate_ai_review,
    AiReviewOptions, AiReviewOutcome, Citation, ReplayProvider, ReviewState,
    AI_REVIEW_SCHEMA_VERSION, AI_REVIEW_TOOL, DEFAULT_MAX_AREAS, DEFAULT_MAX_SLICE_LINES,
};
pub use bundle::{
    build_bundle, build_bundle_with_key, generate_hybrid_keypair_files, generate_keypair_files,
    load_bundle_public_key_file, load_bundle_signing_key_file, load_public_key_file,
    load_revoked_keys_file, load_signing_key_file, load_trusted_bundle_keys_file,
    load_trusted_keys_file, parse_bundle_public_key_bytes, parse_bundle_public_key_text,
    parse_bundle_signing_key_bytes, parse_hybrid_public_key_text, parse_public_key_bytes,
    parse_public_key_hex, parse_revoked_keys_bytes, parse_signing_key_bytes, parse_signing_key_hex,
    parse_trusted_bundle_keys_bytes, parse_trusted_keys_bytes, public_key_hex, public_key_id,
    verify_bundle_bytes, verify_bundle_bytes_with_options, verify_bundle_bytes_with_revocations,
    verify_bundle_bytes_with_trusted_keys, verify_bundle_file, verify_bundle_file_with_options,
    verify_bundle_file_with_revocations, verify_bundle_file_with_trusted_keys, write_bundle_file,
    BundleFile, BundleManifest, BundleProducer, BundleProduct, BundlePublicKey, BundleSignature,
    BundleSigningKey, BundleVerification, BundleVerifyOptions, GeneratedKeyPair, HybridPublicKey,
    HybridSigningKey, BUNDLE_ARTIFACT_FILES, BUNDLE_HYBRID_SIGNATURE_ALGORITHM,
    BUNDLE_HYBRID_SIGNATURE_DOMAIN, BUNDLE_ML_DSA_CONTEXT, BUNDLE_SCHEMA_VERSION,
    BUNDLE_SCHEMA_VERSION_V1_0, BUNDLE_SIDECAR_FILES, BUNDLE_SIGNATURE_ALGORITHM,
    BUNDLE_SIGNATURE_DOMAIN, HYBRID_KEY_PREFIX, MAX_BUNDLE_COMPRESSED_BYTES,
    MAX_BUNDLE_ENTRY_BYTES, MAX_BUNDLE_UNCOMPRESSED_BYTES, ML_DSA_65_PUBLIC_KEY_BYTES,
    ML_DSA_65_SIGNATURE_BYTES, SUPPORTED_BUNDLE_SCHEMA_VERSIONS,
};
pub use cbom::{build_cbom, CBOM_FILE, CBOM_KIND, CBOM_SPEC_VERSION};
pub use compare::{
    compare_audits, render_comparison_markdown, AuditComparison, ComparedFinding,
    ComparisonSummary, PersistingFinding, COMPARISON_VERSION,
};
pub use dependencies::{
    collect_dependency_metadata, DependencyFile, DependencyMetadataProduct, DependencyProject,
    DependencyRecord, DependencyReport, DEPENDENCIES_SCHEMA_VERSION,
};
pub use ed25519_dalek::{SigningKey, VerifyingKey};
pub use gate::{
    evaluate_gate, render_gate_text, GateOptions, GateResult, GateSummary, GateViolation,
};
pub use release::{
    check_archive_against_sums, parse_release_signature, sign_release_file,
    verify_release_signature, ReleaseSignature, ReleaseVerification, ReleaseVerifyOptions,
    RELEASE_ML_DSA_CONTEXT, RELEASE_SIGNATURE_DOMAIN, RELEASE_SIGNATURE_SCHEMA_VERSION,
};
pub use report::{render_html, render_markdown};
pub use review::ReviewServer;
pub use sidecars::{
    parse_ai_review_sidecar, parse_dependencies_sidecar, parse_economic_inputs_sidecar,
    parse_test_results_sidecar, parse_worker_result_sidecar, write_sidecar_files_from_audit,
    AiReviewSidecarProduct, DependenciesSidecarProduct, EconomicInputsSidecarProduct,
    TestResultsSidecarProduct, WorkerResultSidecarProduct, AI_REVIEW_SIDECAR_FILE,
    AI_REVIEW_SIDECAR_KIND, DEPENDENCIES_SIDECAR_FILE, DEPENDENCIES_SIDECAR_KIND,
    ECONOMIC_INPUTS_SCHEMA_VERSION, ECONOMIC_INPUTS_SIDECAR_FILE, ECONOMIC_INPUTS_SIDECAR_KIND,
    MAX_AUDIT_SIDECAR_BYTES, TEST_RESULTS_SIDECAR_FILE, TEST_RESULTS_SIDECAR_KIND,
    WORKER_RESULT_SIDECAR_FILE, WORKER_RESULT_SIDECAR_KIND,
};
pub use test_results::{
    normalize_cargo_test_output, normalize_forge_test_results, test_results_from_worker,
    TestCaseResult, TestResultInput, TestResultSummary, TestResultTool, TestResultWorker,
    TestResultsProduct, TestResultsReport, TestSuiteResult, WorkerTestFormat,
    CARGO_TEST_OUTPUT_FORMAT, FORGE_TEST_JSON_FORMAT, MAX_TEST_RESULTS_BYTES,
    SUPPORTED_TEST_RESULTS_VERSIONS, TEST_RESULTS_SCHEMA_VERSION, TEST_RESULTS_SCHEMA_VERSION_1_1,
};
pub use tree::{repository_tree_sha256, MAX_TREE_ENTRIES, TREE_DIGEST_VERSION};
pub use types::{
    AiReviewFindingSummary, AiReviewSidecarInfo, AnalyzerTool, ArtifactRef, AuditDiagnostic,
    AuditManifest, AuditStatus, CompilerInfo, CoverageInfo, DependencySidecarInfo,
    EconomicInputAssumptionSummary, EconomicInputsSidecarInfo, FileCounts, FindingsSummary,
    ProducerInfo, ProjectInfo, RepositoryInfo, RustPackageInfo, RustProjectInfo, ScopeFile,
    ScopeInfo, SidecarTestInput, SidecarTestSummary, SidecarTestTool, SidecarsInfo,
    TestResultsSidecarInfo, ThreatModel, ToolsInfo, AUDIT_SCHEMA_VERSION,
    AUDIT_SCHEMA_VERSION_MIXED, AUDIT_SCHEMA_VERSION_RUST, ECOSYSTEM_EVM, ECOSYSTEM_RUST,
};
pub use worker::{
    load_worker_profile, plan_worker_command, ArchiveFormat, LicenseReview, PlanInputs,
    ValidatedProfile, WorkerBackend, WorkerCommand, WorkerDependency, WorkerIdentity, WorkerImage,
    WorkerInputs, WorkerLimits, WorkerOutput, WorkerPlan, WorkerPlatform, WorkerProfile,
    WorkerScratch, WorkerTool, MAX_WORKER_PROFILE_BYTES, WORKER_BACKEND_GVISOR,
    WORKER_PROFILE_VERSION,
};
pub use worker_image::{normalize_rootfs, NormalizedRootfs, MAX_ROOTFS_ENTRIES};
pub use worker_run::{
    load_worker_result, run_worker, OutputRecord, StreamRecord, WorkerResult, WorkerRunRequest,
    WorkerRunStatus, MAX_WORKER_RESULT_BYTES, WORKER_EVIDENCE_KIND, WORKER_RESULT_VERSION,
};

pub const CRYPTOSEC_PRODUCT: &str = "cryptosec";
pub const CRYPTOSEC_MODULE: &str = "pcara-cryptosec";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputFormat {
    Sarif,
    SlitherJson,
}

impl InputFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sarif => "sarif",
            Self::SlitherJson => "slither-json",
        }
    }
}

#[derive(Debug, Clone)]
pub struct AnalyzerInput {
    pub format: InputFormat,
    pub file_name: String,
    pub bytes: Vec<u8>,
    /// Explicit tool version for formats that do not carry one (for example
    /// Slither JSON). SARIF driver versions are read from the document.
    pub tool_version: Option<String>,
}

impl AnalyzerInput {
    pub fn sarif(file_name: impl Into<String>, bytes: Vec<u8>) -> Self {
        Self {
            format: InputFormat::Sarif,
            file_name: file_name.into(),
            bytes,
            tool_version: None,
        }
    }

    pub fn slither_json(
        file_name: impl Into<String>,
        bytes: Vec<u8>,
        tool_version: Option<String>,
    ) -> Self {
        Self {
            format: InputFormat::SlitherJson,
            file_name: file_name.into(),
            bytes,
            tool_version,
        }
    }
}

#[derive(Debug, Error)]
pub enum CryptoSecError {
    #[error("no Solidity or Rust source files found in {0}")]
    NoSoliditySources(String),
    #[error("invalid analyzer input ({format} {file}): {message}")]
    InvalidAnalyzerInput {
        format: String,
        file: String,
        message: String,
    },
    #[error("normalized finding failed schema validation: {0}")]
    InvalidFinding(String),
    #[error("generated audit manifest failed schema validation: {0}")]
    InvalidManifest(String),
    #[error("invalid existing CryptoSec audit: {0}")]
    InvalidAudit(String),
    #[error("invalid AI review: {0}")]
    InvalidAiReview(String),
    #[error("invalid threat model input: {0}")]
    InvalidThreatModel(String),
    #[error("invalid triage input: {0}")]
    InvalidTriage(String),
    #[error("invalid gate policy: {0}")]
    InvalidGate(String),
    #[error("invalid dependency metadata: {0}")]
    InvalidDependencies(String),
    #[error("invalid economic inputs: {0}")]
    InvalidEconomicInputs(String),
    #[error("invalid recorded test results: {0}")]
    InvalidTestResults(String),
    #[error("invalid worker profile: {0}")]
    InvalidWorkerProfile(String),
    #[error("invalid worker result: {0}")]
    InvalidWorkerResult(String),
    #[error("the CryptoSec worker cannot run here: {0}")]
    WorkerUnavailable(String),
    #[error("CryptoSec worker run failed: {0}")]
    WorkerRun(String),
    #[error("invalid Ed25519 key: {0}")]
    InvalidKey(String),
    #[error("invalid report bundle: {0}")]
    InvalidBundle(String),
    #[error("invalid bundle signature: {0}")]
    InvalidSignature(String),
    #[error("invalid release signature: {0}")]
    InvalidReleaseSignature(String),
    #[error("review server error: {0}")]
    Review(String),
    #[error("I/O error for {path}: {message}")]
    Io { path: String, message: String },
    #[error("audit output exists and is not empty: {0} (use --force to overwrite)")]
    OutputExists(String),
    #[error("audit output path is a file: {0}")]
    OutputIsFile(String),
    #[error("output file exists: {0} (use --force to overwrite)")]
    OutputFileExists(String),
    #[error("output path is a directory: {0}")]
    OutputIsDirectory(String),
    #[error("export error: {0}")]
    Export(String),
}

impl From<pcara_export::ExportError> for CryptoSecError {
    fn from(error: pcara_export::ExportError) -> Self {
        Self::Export(error.to_string())
    }
}

#[derive(Debug, Clone)]
pub struct AuditProduct {
    pub manifest: AuditManifest,
    pub manifest_json: String,
    pub findings_json: String,
    pub findings_sarif_json: String,
    pub report_markdown: String,
    /// CycloneDX 1.7 crypto inventory (`cbom.json`, ADR-0029), derived from
    /// the audit's `PQC-INV-001` findings.
    pub cbom_json: String,
    /// Canonical `dependencies.json` sidecar bytes to write when the audit was
    /// built with a dependency-metadata sidecar. `None` on triage rebuilds,
    /// where existing sidecar files are preserved in place.
    pub dependencies_json: Option<String>,
    /// Canonical `test-results.json` sidecar bytes to write when the audit was
    /// built with a recorded test-results sidecar.
    pub test_results_json: Option<String>,
    /// Canonical `worker-result.json` sidecar bytes to write when the audit was
    /// built with a worker result.
    pub worker_result_json: Option<String>,
    /// Canonical `ai-review.json` sidecar bytes to write when the audit was
    /// built with an AI review (ADR-0028).
    pub ai_review_json: Option<String>,
    /// Canonical `economic-inputs.json` sidecar bytes to write when the audit
    /// was built with operator-supplied economic assumptions (Phase 7).
    pub economic_inputs_json: Option<String>,
}

/// Optional inputs for building an audit.
#[derive(Debug, Clone, Default)]
pub struct AuditOptions {
    pub threat_model: Option<ThreatModel>,
    /// Validated `cryptosec-dependencies` JSON bytes to attach as the
    /// `dependencies.json` sidecar.
    pub dependencies_sidecar: Option<Vec<u8>>,
    /// Validated `cryptosec-test-results` JSON bytes to attach as the
    /// `test-results.json` sidecar.
    pub test_results_sidecar: Option<Vec<u8>>,
    /// `worker-result.json` bytes from `cryptosec worker run` to attach as the
    /// `worker-result.json` sidecar (executed-worker evidence).
    pub worker_result_sidecar: Option<Vec<u8>>,
    /// `cryptosec-ai-review` bytes from `cryptosec ai-review` to attach as the
    /// `ai-review.json` sidecar (ADR-0028). Must be a review of this audit.
    pub ai_review_sidecar: Option<Vec<u8>>,
    /// Validated `cryptosec-economic-inputs` JSON bytes to attach as the
    /// `economic-inputs.json` sidecar (Phase 7).
    pub economic_inputs_sidecar: Option<Vec<u8>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ThreatModelFile {
    assets: Vec<String>,
    actors: Vec<String>,
    trust_boundaries: Vec<String>,
    assumptions: Vec<String>,
}

fn non_empty_trimmed(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn normalize_threat_strings(
    field: &str,
    values: Vec<String>,
) -> Result<Vec<String>, CryptoSecError> {
    let mut normalized = Vec::with_capacity(values.len());
    for (index, value) in values.into_iter().enumerate() {
        let trimmed = non_empty_trimmed(&value).ok_or_else(|| {
            CryptoSecError::InvalidThreatModel(format!(
                "{field}[{index}] must be a non-empty string"
            ))
        })?;
        normalized.push(trimmed);
    }
    Ok(normalized)
}

/// Parse a user-supplied threat model file:
/// `{ "assets": [...], "actors": [...], "trust_boundaries": [...], "assumptions": [...] }`.
pub fn parse_threat_model(bytes: &[u8]) -> Result<ThreatModel, CryptoSecError> {
    let input: ThreatModelFile = serde_json::from_slice(bytes)
        .map_err(|error| CryptoSecError::InvalidThreatModel(format!("invalid JSON: {error}")))?;
    let assets = normalize_threat_strings("assets", input.assets)?;
    let actors = normalize_threat_strings("actors", input.actors)?;
    let trust_boundaries = normalize_threat_strings("trust_boundaries", input.trust_boundaries)?;
    let assumptions = normalize_threat_strings("assumptions", input.assumptions)?;
    if assets.is_empty()
        && actors.is_empty()
        && trust_boundaries.is_empty()
        && assumptions.is_empty()
    {
        return Err(CryptoSecError::InvalidThreatModel(
            "threat model must define at least one asset, actor, trust boundary or assumption"
                .to_string(),
        ));
    }
    Ok(ThreatModel {
        status: "provided".to_string(),
        assets,
        actors,
        trust_boundaries,
        assumptions,
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TriageFile {
    decisions: Vec<TriageDecision>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriageDecision {
    pub finding_id: String,
    pub status: String,
    pub reviewer: String,
    pub rationale: String,
    #[serde(default)]
    pub reviewed_at: Option<String>,
    #[serde(default)]
    pub evidence_refs: Vec<String>,
}

pub(crate) fn valid_finding_status(value: &str) -> bool {
    matches!(
        value,
        "candidate"
            | "needs-review"
            | "reproduced"
            | "validated"
            | "resolved"
            | "false-positive"
            | "accepted-risk"
    ) || {
        let mut parts = value.splitn(2, ':');
        let prefix = parts.next().unwrap_or("");
        let suffix = parts.next().unwrap_or("");
        !prefix.is_empty()
            && !suffix.is_empty()
            && prefix.chars().all(|character| {
                character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
            })
            && suffix.chars().all(|character| {
                character.is_ascii_lowercase()
                    || character.is_ascii_digit()
                    || character == '.'
                    || character == '_'
                    || character == '-'
            })
    }
}

/// Parse a triage decisions file and validate its shape/statuses.
pub fn parse_triage_decisions(bytes: &[u8]) -> Result<Vec<TriageDecision>, CryptoSecError> {
    let file: TriageFile = serde_json::from_slice(bytes)
        .map_err(|error| CryptoSecError::InvalidTriage(format!("invalid JSON: {error}")))?;
    if file.decisions.is_empty() {
        return Err(CryptoSecError::InvalidTriage(
            "triage decisions array must not be empty".to_string(),
        ));
    }
    let mut seen = BTreeSet::new();
    let mut normalized = Vec::with_capacity(file.decisions.len());
    for (index, decision) in file.decisions.into_iter().enumerate() {
        let finding_id = non_empty_trimmed(&decision.finding_id).ok_or_else(|| {
            CryptoSecError::InvalidTriage(format!("decisions[{index}].finding_id is empty"))
        })?;
        if !finding_id.starts_with("finding:sha256:") {
            return Err(CryptoSecError::InvalidTriage(format!(
                "decisions[{index}].finding_id must be a finding:sha256 digest"
            )));
        }
        if !seen.insert(finding_id.clone()) {
            return Err(CryptoSecError::InvalidTriage(format!(
                "duplicate triage decision for {finding_id}"
            )));
        }
        let status = non_empty_trimmed(&decision.status).ok_or_else(|| {
            CryptoSecError::InvalidTriage(format!("decisions[{index}].status is empty"))
        })?;
        if !valid_finding_status(&status) {
            return Err(CryptoSecError::InvalidTriage(format!(
                "decisions[{index}].status '{status}' is not a valid finding status"
            )));
        }
        let reviewer = non_empty_trimmed(&decision.reviewer).ok_or_else(|| {
            CryptoSecError::InvalidTriage(format!("decisions[{index}].reviewer is empty"))
        })?;
        let rationale = non_empty_trimmed(&decision.rationale).ok_or_else(|| {
            CryptoSecError::InvalidTriage(format!("decisions[{index}].rationale is empty"))
        })?;
        let reviewed_at = match decision.reviewed_at {
            Some(value) => Some(non_empty_trimmed(&value).ok_or_else(|| {
                CryptoSecError::InvalidTriage(format!(
                    "decisions[{index}].reviewed_at must be non-empty when present"
                ))
            })?),
            None => None,
        };
        let mut evidence_refs = Vec::with_capacity(decision.evidence_refs.len());
        for (ref_index, reference) in decision.evidence_refs.into_iter().enumerate() {
            let reference = non_empty_trimmed(&reference).ok_or_else(|| {
                CryptoSecError::InvalidTriage(format!(
                    "decisions[{index}].evidence_refs[{ref_index}] is empty"
                ))
            })?;
            evidence_refs.push(reference);
        }
        normalized.push(TriageDecision {
            finding_id,
            status,
            reviewer,
            rationale,
            reviewed_at,
            evidence_refs,
        });
    }
    Ok(normalized)
}

fn finalize_audit_product(
    mut manifest: AuditManifest,
    findings: &[Value],
) -> Result<AuditProduct, CryptoSecError> {
    manifest.findings_summary = findings_summary(findings);
    for finding in findings {
        let errors = schema_errors(FINDING_SCHEMA, finding)?;
        if !errors.is_empty() {
            return Err(CryptoSecError::InvalidFinding(errors.join("; ")));
        }
    }
    let findings_json = format!(
        "{}\n",
        serde_json::to_string_pretty(findings)
            .map_err(|error| CryptoSecError::InvalidFinding(error.to_string()))?
    );
    let sarif =
        export_sarif(findings).map_err(|error| CryptoSecError::Export(error.to_string()))?;
    let findings_sarif_json = format!(
        "{}\n",
        serde_json::to_string_pretty(&sarif)
            .map_err(|error| CryptoSecError::InvalidFinding(error.to_string()))?
    );
    let mut artifacts = vec![
        ArtifactRef {
            kind: "findings-json".to_string(),
            file: "findings.json".to_string(),
            sha256: sha256_hex(findings_json.as_bytes()),
        },
        ArtifactRef {
            kind: "findings-sarif".to_string(),
            file: "findings.sarif".to_string(),
            sha256: sha256_hex(findings_sarif_json.as_bytes()),
        },
        ArtifactRef {
            kind: "report-markdown".to_string(),
            file: "report.md".to_string(),
            sha256: "0".repeat(64),
        },
    ];
    let cbom_json = cbom::build_cbom(&manifest, findings);
    artifacts.push(ArtifactRef {
        kind: CBOM_KIND.to_string(),
        file: CBOM_FILE.to_string(),
        sha256: sha256_hex(cbom_json.as_bytes()),
    });
    if let Some(sidecars) = &manifest.sidecars {
        if let Some(dependencies) = &sidecars.dependencies {
            artifacts.push(ArtifactRef {
                kind: sidecars::DEPENDENCIES_SIDECAR_KIND.to_string(),
                file: dependencies.file.clone(),
                sha256: dependencies.sha256.clone(),
            });
        }
        if let Some(test_results) = &sidecars.test_results {
            artifacts.push(ArtifactRef {
                kind: sidecars::TEST_RESULTS_SIDECAR_KIND.to_string(),
                file: test_results.file.clone(),
                sha256: test_results.sha256.clone(),
            });
        }
        if let Some(worker_result) = &sidecars.worker_result {
            artifacts.push(ArtifactRef {
                kind: sidecars::WORKER_RESULT_SIDECAR_KIND.to_string(),
                file: worker_result.file.clone(),
                sha256: worker_result.sha256.clone(),
            });
        }
        if let Some(ai_review) = &sidecars.ai_review {
            artifacts.push(ArtifactRef {
                kind: sidecars::AI_REVIEW_SIDECAR_KIND.to_string(),
                file: ai_review.file.clone(),
                sha256: ai_review.sha256.clone(),
            });
        }
        if let Some(economic_inputs) = &sidecars.economic_inputs {
            artifacts.push(ArtifactRef {
                kind: sidecars::ECONOMIC_INPUTS_SIDECAR_KIND.to_string(),
                file: economic_inputs.file.clone(),
                sha256: economic_inputs.sha256.clone(),
            });
        }
    }
    manifest.artifacts = artifacts;
    let report_markdown = report::render_markdown(&manifest, findings);
    let report_sha = sha256_hex(report_markdown.as_bytes());
    if let Some(artifact) = manifest
        .artifacts
        .iter_mut()
        .find(|artifact| artifact.kind == "report-markdown")
    {
        artifact.sha256 = report_sha;
    }
    validate_manifest(&manifest)?;
    let manifest_json = format!(
        "{}\n",
        serde_json::to_string_pretty(&manifest)
            .map_err(|error| CryptoSecError::InvalidManifest(error.to_string()))?
    );
    Ok(AuditProduct {
        manifest,
        manifest_json,
        findings_json,
        findings_sarif_json,
        report_markdown,
        cbom_json,
        dependencies_json: None,
        test_results_json: None,
        worker_result_json: None,
        ai_review_json: None,
        economic_inputs_json: None,
    })
}

pub(crate) fn parse_audit_manifest_bytes(
    audit_bytes: &[u8],
) -> Result<AuditManifest, CryptoSecError> {
    let audit_value: Value = serde_json::from_slice(audit_bytes).map_err(|error| {
        CryptoSecError::InvalidAudit(format!("audit.json is not JSON: {error}"))
    })?;
    let errors = schema_errors(CRYPTOSEC_AUDIT_SCHEMA, &audit_value)?;
    if !errors.is_empty() {
        return Err(CryptoSecError::InvalidAudit(format!(
            "audit.json failed schema validation: {}",
            errors.join("; ")
        )));
    }
    let manifest: AuditManifest = serde_json::from_value(audit_value)
        .map_err(|error| CryptoSecError::InvalidAudit(format!("audit.json: {error}")))?;
    if let Some(message) = sidecars::sidecar_consistency_error(&manifest) {
        return Err(CryptoSecError::InvalidAudit(format!(
            "audit.json is inconsistent: {message}"
        )));
    }
    Ok(manifest)
}

pub(crate) fn parse_audit_findings_bytes(
    findings_bytes: &[u8],
    manifest: &AuditManifest,
) -> Result<Vec<Value>, CryptoSecError> {
    let findings_value: Value = serde_json::from_slice(findings_bytes).map_err(|error| {
        CryptoSecError::InvalidAudit(format!("findings.json is not JSON: {error}"))
    })?;
    let findings = findings_value.as_array().cloned().ok_or_else(|| {
        CryptoSecError::InvalidAudit("findings.json must be a JSON array".to_string())
    })?;
    for (index, finding) in findings.iter().enumerate() {
        let errors = schema_errors(FINDING_SCHEMA, finding)?;
        if !errors.is_empty() {
            return Err(CryptoSecError::InvalidAudit(format!(
                "findings[{index}] failed schema validation: {}",
                errors.join("; ")
            )));
        }
        if finding.get("snapshot_id").and_then(Value::as_str) != Some(manifest.snapshot_id.as_str())
        {
            return Err(CryptoSecError::InvalidAudit(format!(
                "findings[{index}] snapshot_id does not match audit.json"
            )));
        }
    }
    Ok(findings)
}

/// Load and validate an existing audit directory (`audit.json` + `findings.json`).
pub fn load_audit_directory(
    audit_dir: &Path,
) -> Result<(AuditManifest, Vec<Value>), CryptoSecError> {
    let audit_path = audit_dir.join("audit.json");
    let findings_path = audit_dir.join("findings.json");
    let audit_bytes = fs::read(&audit_path).map_err(|error| io_error(&audit_path, error))?;
    let manifest = parse_audit_manifest_bytes(&audit_bytes)?;
    let findings_bytes =
        fs::read(&findings_path).map_err(|error| io_error(&findings_path, error))?;
    let findings_digest = sha256_hex(&findings_bytes);
    if !manifest
        .artifacts
        .iter()
        .any(|artifact| artifact.kind == "findings-json" && artifact.sha256 == findings_digest)
    {
        return Err(CryptoSecError::InvalidAudit(
            "findings.json does not match the findings-json artifact digest in audit.json"
                .to_string(),
        ));
    }
    let findings = parse_audit_findings_bytes(&findings_bytes, &manifest)?;
    check_cbom_file(audit_dir, &manifest, &findings)?;
    sidecars::load_verified_sidecar_files(audit_dir, &manifest)?;
    Ok((manifest, findings))
}

/// When `audit.json` lists a `cbom-json` artifact, `cbom.json` must match its
/// digest and be the CBOM these findings give. Audits written before
/// ADR-0029 have no CBOM and stay valid.
fn check_cbom_file(
    audit_dir: &Path,
    manifest: &AuditManifest,
    findings: &[Value],
) -> Result<(), CryptoSecError> {
    let Some(artifact) = manifest
        .artifacts
        .iter()
        .find(|artifact| artifact.kind == CBOM_KIND)
    else {
        return Ok(());
    };
    let path = audit_dir.join(CBOM_FILE);
    let bytes = fs::read(&path).map_err(|error| io_error(&path, error))?;
    check_cbom_bytes(&bytes, &artifact.sha256, manifest, findings)
        .map_err(CryptoSecError::InvalidAudit)
}

/// Check `cbom.json` bytes against the declared digest and against the CBOM
/// rebuilt from the audit and its findings.
pub(crate) fn check_cbom_bytes(
    bytes: &[u8],
    declared_sha256: &str,
    manifest: &AuditManifest,
    findings: &[Value],
) -> Result<(), String> {
    if sha256_hex(bytes) != declared_sha256 {
        return Err(format!(
            "{CBOM_FILE} does not match the {CBOM_KIND} artifact digest in audit.json"
        ));
    }
    if bytes != cbom::build_cbom(manifest, findings).as_bytes() {
        return Err(format!(
            "{CBOM_FILE} is not the crypto inventory of this audit's findings"
        ));
    }
    Ok(())
}

/// Export the latest manual-review triage decision per finding as a triage
/// decisions array compatible with `parse_triage_decisions` and `triage`.
/// Findings without a manual-review triage annotation are omitted.
pub fn export_triage_decisions(findings: &[Value]) -> Result<Vec<TriageDecision>, CryptoSecError> {
    let mut decisions = Vec::new();
    for finding in findings {
        let Some(triage) = finding
            .get("extensions")
            .and_then(|extensions| extensions.get("cryptosec"))
            .and_then(|cryptosec| cryptosec.get("triage"))
            .and_then(Value::as_object)
        else {
            continue;
        };
        let finding_id = finding["finding_id"]
            .as_str()
            .ok_or_else(|| CryptoSecError::InvalidTriage("finding_id is missing".to_string()))?
            .to_string();
        let status = triage
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                CryptoSecError::InvalidTriage(format!(
                    "triage annotation for {finding_id} is missing status"
                ))
            })?
            .to_string();
        let reviewer = triage
            .get("reviewer")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                CryptoSecError::InvalidTriage(format!(
                    "triage annotation for {finding_id} is missing reviewer"
                ))
            })?
            .to_string();
        let rationale = triage
            .get("rationale")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                CryptoSecError::InvalidTriage(format!(
                    "triage annotation for {finding_id} is missing rationale"
                ))
            })?
            .to_string();
        let reviewed_at = triage
            .get("reviewed_at")
            .and_then(Value::as_str)
            .map(str::to_string);
        let mut evidence_refs = Vec::new();
        if let Some(refs) = triage.get("evidence_refs").and_then(Value::as_array) {
            for reference in refs {
                if let Some(reference) = reference.as_str() {
                    evidence_refs.push(reference.to_string());
                }
            }
        }
        decisions.push(TriageDecision {
            finding_id,
            status,
            reviewer,
            rationale,
            reviewed_at,
            evidence_refs,
        });
    }
    decisions.sort_by(|left, right| left.finding_id.cmp(&right.finding_id));
    Ok(decisions)
}

/// Render exported triage decisions as deterministic `{ "decisions": [...] }`
/// JSON.
pub fn render_triage_decisions_json(
    decisions: &[TriageDecision],
) -> Result<String, CryptoSecError> {
    serde_json::to_string_pretty(&json!({ "decisions": decisions }))
        .map(|text| {
            format!(
                "{text}
"
            )
        })
        .map_err(|error| CryptoSecError::InvalidTriage(error.to_string()))
}

fn triage_evidence_matches(finding: &Value, decision: &TriageDecision) -> bool {
    let reviewed_at = decision.reviewed_at.as_deref().map(str::trim);
    let expected_refs: Vec<&str> = decision
        .evidence_refs
        .iter()
        .map(|reference| reference.trim())
        .collect();
    finding
        .get("evidence")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|evidence| {
            let facts = evidence.get("facts");
            evidence.get("kind").and_then(Value::as_str) == Some("manual-review")
                && evidence.get("description").and_then(Value::as_str)
                    == Some(decision.rationale.trim())
                && facts
                    .and_then(|facts| facts.get("reviewer"))
                    .and_then(Value::as_str)
                    == Some(decision.reviewer.trim())
                && facts
                    .and_then(|facts| facts.get("status"))
                    .and_then(Value::as_str)
                    == Some(decision.status.as_str())
                && facts
                    .and_then(|facts| facts.get("reviewed_at"))
                    .and_then(Value::as_str)
                    == reviewed_at
                && facts
                    .and_then(|facts| facts.get("evidence_refs"))
                    .and_then(Value::as_array)
                    .map(|refs| {
                        refs.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .as_slice()
                            == expected_refs.as_slice()
                    })
                    .unwrap_or(false)
        })
}

/// Apply human triage decisions to findings from an existing audit and rebuild
/// deterministic findings/SARIF/report artifacts and manifest digests/summary.
/// `audit_id` is preserved because it identifies the snapshot + analyzer inputs;
/// decisions add manual-review evidence rather than new static analysis.
pub fn apply_triage(
    manifest: &AuditManifest,
    findings: Vec<Value>,
    decisions: &[TriageDecision],
) -> Result<AuditProduct, CryptoSecError> {
    let producer = cryptosec_producer();
    let producer_value = serde_json::to_value(&producer)
        .map_err(|error| CryptoSecError::InvalidFinding(error.to_string()))?;
    let known_ids: BTreeSet<&str> = findings
        .iter()
        .filter_map(|finding| finding.get("finding_id").and_then(Value::as_str))
        .collect();
    let unknown: Vec<&str> = decisions
        .iter()
        .map(|decision| decision.finding_id.as_str())
        .filter(|finding_id| !known_ids.contains(finding_id))
        .collect();
    if !unknown.is_empty() {
        return Err(CryptoSecError::InvalidTriage(format!(
            "unknown finding_id(s): {}",
            unknown.join(", ")
        )));
    }
    let mut seen = BTreeSet::new();
    for decision in decisions {
        if !seen.insert(decision.finding_id.as_str()) {
            return Err(CryptoSecError::InvalidTriage(format!(
                "duplicate triage decision for {}",
                decision.finding_id
            )));
        }
        if !valid_finding_status(&decision.status) {
            return Err(CryptoSecError::InvalidTriage(format!(
                "invalid status '{}' for {}",
                decision.status, decision.finding_id
            )));
        }
        if non_empty_trimmed(&decision.reviewer).is_none()
            || non_empty_trimmed(&decision.rationale).is_none()
        {
            return Err(CryptoSecError::InvalidTriage(format!(
                "decision for {} requires non-empty reviewer and rationale",
                decision.finding_id
            )));
        }
    }
    let mut findings = findings;
    let mut manifest = manifest.clone();
    if !decisions.is_empty() {
        push_unique(
            &mut manifest.limitations,
            "Human triage decisions are recorded as manual-review evidence; they do not replace independent verification or change the static analysis scope.",
        );
    }
    for decision in decisions {
        let Some(finding) = findings.iter_mut().find(|finding| {
            finding.get("finding_id").and_then(Value::as_str) == Some(decision.finding_id.as_str())
        }) else {
            continue;
        };
        let previous_status = finding
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("candidate")
            .to_string();
        if previous_status == decision.status && triage_evidence_matches(finding, decision) {
            continue;
        }
        let reviewed_at = decision.reviewed_at.as_deref().map(str::trim);
        let evidence_refs: Vec<&str> = decision
            .evidence_refs
            .iter()
            .map(|reference| reference.trim())
            .collect();
        let Some(object) = finding.as_object_mut() else {
            return Err(CryptoSecError::InvalidFinding(
                "finding must be a JSON object".to_string(),
            ));
        };
        object.insert("status".to_string(), json!(decision.status));
        let record = json!({
            "producer": producer_value.clone(),
            "tool": "human-triage",
            "tool_version": env!("CARGO_PKG_VERSION"),
            "kind": "manual-review",
            "description": decision.rationale.trim(),
            "facts": {
                "finding_id": decision.finding_id,
                "status": decision.status,
                "previous_status": previous_status,
                "reviewer": decision.reviewer.trim(),
                "reviewed_at": reviewed_at,
                "evidence_refs": evidence_refs,
            }
        });
        let Some(evidence) = object.get_mut("evidence").and_then(Value::as_array_mut) else {
            return Err(CryptoSecError::InvalidFinding(
                "finding evidence must be an array".to_string(),
            ));
        };
        evidence.push(record);
        let extensions = object
            .entry("extensions".to_string())
            .or_insert_with(|| json!({}));
        let Some(extensions_object) = extensions.as_object_mut() else {
            return Err(CryptoSecError::InvalidFinding(
                "finding extensions must be an object".to_string(),
            ));
        };
        let cryptosec = extensions_object
            .entry("cryptosec".to_string())
            .or_insert_with(|| json!({}));
        let Some(cryptosec_object) = cryptosec.as_object_mut() else {
            return Err(CryptoSecError::InvalidFinding(
                "finding extensions.cryptosec must be an object".to_string(),
            ));
        };
        cryptosec_object.insert(
            "triage".to_string(),
            json!({
                "status": decision.status,
                "reviewer": decision.reviewer.trim(),
                "rationale": decision.rationale.trim(),
                "reviewed_at": reviewed_at,
                "evidence_refs": evidence_refs,
                "previous_status": previous_status,
                "manual_review": true,
            }),
        );
    }
    finalize_audit_product(manifest, &findings)
}

pub(crate) fn io_error(path: &Path, error: impl std::fmt::Display) -> CryptoSecError {
    CryptoSecError::Io {
        path: path.display().to_string(),
        message: error.to_string(),
    }
}

pub(crate) fn cryptosec_producer() -> ProducerInfo {
    ProducerInfo {
        product: CRYPTOSEC_PRODUCT.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        engine_version: pcara_semantic::ENGINE_VERSION.to_string(),
    }
}

fn input_basename(name: &str) -> String {
    let trimmed = name.trim().replace('\\', "/");
    let base = trimmed.rsplit('/').next().unwrap_or("");
    if base.is_empty() || base == "." || base == ".." {
        "analyzer-input".to_string()
    } else {
        base.to_string()
    }
}

fn attach_extensions_base(finding: &mut Value, input_format: &str) -> Result<(), CryptoSecError> {
    let Some(object) = finding.as_object_mut() else {
        return Err(CryptoSecError::InvalidFinding(
            "finding must be a JSON object".to_string(),
        ));
    };
    let extensions = object
        .entry("extensions".to_string())
        .or_insert_with(|| json!({}));
    let Some(extensions_object) = extensions.as_object_mut() else {
        return Err(CryptoSecError::InvalidFinding(
            "finding extensions must be an object".to_string(),
        ));
    };
    let cryptosec = extensions_object
        .entry("cryptosec".to_string())
        .or_insert_with(|| json!({}));
    let Some(cryptosec_object) = cryptosec.as_object_mut() else {
        return Err(CryptoSecError::InvalidFinding(
            "finding extensions.cryptosec must be an object".to_string(),
        ));
    };
    cryptosec_object.insert("input_format".to_string(), json!(input_format));
    Ok(())
}

fn symbol_contains_range(symbol: &Symbol, start_line: u32, end_line: u32) -> bool {
    symbol.range.start_line <= start_line && symbol.range.end_line >= end_line
}

fn best_containing_symbol<'a>(symbols: &[&'a Symbol], range: Option<&Value>) -> Option<&'a Symbol> {
    let range = range?;
    let start_line = range.get("start_line")?.as_u64().unwrap_or(1) as u32;
    let end_line = range.get("end_line")?.as_u64().unwrap_or(start_line as u64) as u32;
    symbols
        .iter()
        .copied()
        .filter(|symbol| symbol_contains_range(symbol, start_line, end_line))
        .min_by_key(|symbol| {
            (
                symbol
                    .range
                    .end_line
                    .saturating_sub(symbol.range.start_line),
                symbol
                    .range
                    .end_byte
                    .saturating_sub(symbol.range.start_byte),
                std::cmp::Reverse(symbol.range.start_line),
                symbol.symbol_id.clone(),
            )
        })
}

fn finalize_findings(
    mut findings: Vec<Value>,
    snapshot: &Snapshot,
    producer: &ProducerInfo,
    audit_id: &str,
) -> Result<Vec<Value>, CryptoSecError> {
    let producer_value = serde_json::to_value(producer).map_err(|error| {
        CryptoSecError::InvalidFinding(format!("could not serialize producer: {error}"))
    })?;
    let file_ids: BTreeMap<&str, &str> = snapshot
        .files
        .iter()
        .map(|file| (file.path.as_str(), file.file_id.as_str()))
        .collect();
    let mut symbols_by_path: BTreeMap<&str, Vec<&Symbol>> = BTreeMap::new();
    for symbol in &snapshot.symbols {
        if let Some(file) = snapshot
            .files
            .iter()
            .find(|file| file.file_id == symbol.file_id)
        {
            symbols_by_path
                .entry(file.path.as_str())
                .or_default()
                .push(symbol);
        }
    }

    for finding in &mut findings {
        let Some(object) = finding.as_object_mut() else {
            return Err(CryptoSecError::InvalidFinding(
                "finding must be a JSON object".to_string(),
            ));
        };
        object.insert("producer".to_string(), producer_value.clone());
        if let Some(Value::Array(evidence_records)) = object.get_mut("evidence") {
            for evidence in evidence_records {
                if let Some(evidence_object) = evidence.as_object_mut() {
                    evidence_object.insert("producer".to_string(), producer_value.clone());
                }
            }
        }
        let mut graph_entities: BTreeSet<String> = object
            .get("graph_entities")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        if let Some(Value::Array(locations)) = object.get_mut("locations") {
            for location in locations {
                let Some(location_object) = location.as_object_mut() else {
                    continue;
                };
                let Some(file_path) = location_object
                    .get("file_path")
                    .and_then(Value::as_str)
                    .map(str::to_string)
                else {
                    continue;
                };
                let Some(file_id) = file_ids.get(file_path.as_str()) else {
                    continue;
                };
                graph_entities.insert((*file_id).to_string());
                if !location_object.contains_key("graph_node_id") {
                    location_object
                        .insert("graph_node_id".to_string(), json!((*file_id).to_string()));
                }
                if let Some(symbols) = symbols_by_path.get(file_path.as_str()) {
                    if let Some(symbol) =
                        best_containing_symbol(symbols, location_object.get("range"))
                    {
                        location_object
                            .insert("symbol_id".to_string(), json!(symbol.symbol_id.clone()));
                        graph_entities.insert(symbol.symbol_id.clone());
                    }
                }
            }
        }
        object.insert(
            "graph_entities".to_string(),
            json!(graph_entities.into_iter().collect::<Vec<_>>()),
        );
        let extensions = object
            .entry("extensions".to_string())
            .or_insert_with(|| json!({}));
        let Some(extensions_object) = extensions.as_object_mut() else {
            return Err(CryptoSecError::InvalidFinding(
                "finding extensions must be an object".to_string(),
            ));
        };
        let cryptosec = extensions_object
            .entry("cryptosec".to_string())
            .or_insert_with(|| json!({}));
        let Some(cryptosec_object) = cryptosec.as_object_mut() else {
            return Err(CryptoSecError::InvalidFinding(
                "finding extensions.cryptosec must be an object".to_string(),
            ));
        };
        cryptosec_object.insert("module".to_string(), json!(CRYPTOSEC_MODULE));
        cryptosec_object.insert(
            "module_version".to_string(),
            json!(env!("CARGO_PKG_VERSION")),
        );
        cryptosec_object.insert("audit_id".to_string(), json!(audit_id));
        if let Some(Value::Array(limitations)) = object.get_mut("limitations") {
            let notice =
                "Static analysis candidate; independent triage and validation are required.";
            if !limitations
                .iter()
                .any(|value| value.as_str() == Some(notice))
            {
                limitations.push(json!(notice));
            }
        }
    }

    findings.sort_by(|left, right| {
        (
            left["rule_id"].as_str().unwrap_or(""),
            left["locations"][0]["file_path"].as_str().unwrap_or(""),
            left["locations"][0]["range"]["start_line"]
                .as_u64()
                .unwrap_or(0),
            left["finding_id"].as_str().unwrap_or(""),
        )
            .cmp(&(
                right["rule_id"].as_str().unwrap_or(""),
                right["locations"][0]["file_path"].as_str().unwrap_or(""),
                right["locations"][0]["range"]["start_line"]
                    .as_u64()
                    .unwrap_or(0),
                right["finding_id"].as_str().unwrap_or(""),
            ))
    });
    for finding in &findings {
        let errors = schema_errors(FINDING_SCHEMA, finding)?;
        if !errors.is_empty() {
            return Err(CryptoSecError::InvalidFinding(errors.join("; ")));
        }
    }
    Ok(findings)
}

fn findings_summary(findings: &[Value]) -> FindingsSummary {
    let mut by_severity: BTreeMap<String, u64> = BTreeMap::new();
    let mut by_status: BTreeMap<String, u64> = BTreeMap::new();
    let mut candidate_count = 0u64;
    let mut validated_count = 0u64;
    for finding in findings {
        let severity = finding["severity"].as_str().unwrap_or("unknown");
        *by_severity.entry(severity.to_string()).or_insert(0) += 1;
        let status = finding["status"].as_str().unwrap_or("candidate");
        *by_status.entry(status.to_string()).or_insert(0) += 1;
        if status == "candidate" {
            candidate_count += 1;
        }
        if status == "validated" {
            validated_count += 1;
        }
    }
    FindingsSummary {
        total: findings.len() as u64,
        candidate_count,
        validated_count,
        by_severity,
        by_status,
    }
}

fn push_unique(values: &mut Vec<String>, value: impl Into<String>) {
    let value = value.into();
    if !values.contains(&value) {
        values.push(value);
    }
}

fn validate_manifest(manifest: &AuditManifest) -> Result<(), CryptoSecError> {
    let value = serde_json::to_value(manifest)
        .map_err(|error| CryptoSecError::InvalidManifest(error.to_string()))?;
    let errors = schema_errors(CRYPTOSEC_AUDIT_SCHEMA, &value)?;
    if !errors.is_empty() {
        return Err(CryptoSecError::InvalidManifest(errors.join("; ")));
    }
    if let Some(message) = sidecars::sidecar_consistency_error(manifest) {
        return Err(CryptoSecError::InvalidManifest(message));
    }
    Ok(())
}

/// Build a CryptoSec static-audit product from a PCARA snapshot and optional
/// recorded analyzer outputs. No repository build/test commands are executed.
pub fn build_audit(
    root: &Path,
    snapshot: &Snapshot,
    snapshot_partial: bool,
    inputs: &[AnalyzerInput],
) -> Result<AuditProduct, CryptoSecError> {
    build_audit_with_options(
        root,
        snapshot,
        snapshot_partial,
        inputs,
        &AuditOptions::default(),
    )
}

/// Build a CryptoSec static-audit product with optional supplied context (for
/// example a project-specific threat model).
pub fn build_audit_with_options(
    root: &Path,
    snapshot: &Snapshot,
    snapshot_partial: bool,
    inputs: &[AnalyzerInput],
    options: &AuditOptions,
) -> Result<AuditProduct, CryptoSecError> {
    let canonical_root = fs::canonicalize(root).map_err(|error| io_error(root, error))?;
    let dependencies_sidecar = match &options.dependencies_sidecar {
        Some(bytes) => Some(sidecars::parse_dependencies_sidecar(bytes)?),
        None => None,
    };
    let test_results_sidecar = match &options.test_results_sidecar {
        Some(bytes) => Some(sidecars::parse_test_results_sidecar(bytes)?),
        None => None,
    };
    let worker_result_sidecar = match &options.worker_result_sidecar {
        Some(bytes) => {
            let audited_tree = tree::repository_tree_sha256(&canonical_root)?;
            Some(sidecars::parse_worker_result_sidecar(
                bytes,
                Some(&audited_tree),
            )?)
        }
        None => None,
    };
    let ai_review_sidecar = match &options.ai_review_sidecar {
        Some(bytes) => Some(sidecars::parse_ai_review_sidecar(
            bytes,
            &snapshot.snapshot_id,
        )?),
        None => None,
    };
    let economic_inputs_sidecar = match &options.economic_inputs_sidecar {
        Some(bytes) => Some(sidecars::parse_economic_inputs_sidecar(
            bytes,
            &snapshot.snapshot_id,
        )?),
        None => None,
    };
    let mut sidecar_info = SidecarsInfo::default();
    if let Some(parsed) = &dependencies_sidecar {
        sidecar_info.dependencies = Some(parsed.info.clone());
    }
    if let Some(parsed) = &test_results_sidecar {
        sidecar_info.test_results = Some(parsed.info.clone());
    }
    if let Some(parsed) = &worker_result_sidecar {
        sidecar_info.worker_result = Some(parsed.info.clone());
    }
    if let Some(parsed) = &ai_review_sidecar {
        sidecar_info.ai_review = Some(parsed.info.clone());
    }
    if let Some(parsed) = &economic_inputs_sidecar {
        sidecar_info.economic_inputs = Some(parsed.info.clone());
    }
    let sidecars = if sidecar_info.is_empty() {
        None
    } else {
        Some(sidecar_info)
    };
    let classification = project::classify_project(&canonical_root, snapshot)?;
    let producer = cryptosec_producer();
    let mut diagnostics = classification.diagnostics;
    let mut analyzers = Vec::new();
    let mut base_findings = Vec::new();
    let mut unknown_tool_names = BTreeSet::new();

    for input in inputs {
        let input_sha = sha256_hex(&input.bytes);
        let file_name = input_basename(&input.file_name);
        let format = input.format.as_str();
        let document: Value = serde_json::from_slice(&input.bytes).map_err(|error| {
            CryptoSecError::InvalidAnalyzerInput {
                format: format.to_string(),
                file: file_name.clone(),
                message: format!("invalid JSON: {error}"),
            }
        })?;
        match input.format {
            InputFormat::Sarif => {
                let imported = import_sarif(&document, &snapshot.snapshot_id).map_err(|error| {
                    CryptoSecError::InvalidAnalyzerInput {
                        format: format.to_string(),
                        file: file_name.clone(),
                        message: error.to_string(),
                    }
                })?;
                let runs = document
                    .get("runs")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                for run in &runs {
                    let driver = run
                        .get("tool")
                        .and_then(|tool| tool.get("driver"))
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    let name = driver
                        .get("name")
                        .and_then(Value::as_str)
                        .filter(|name| !name.trim().is_empty())
                        .unwrap_or("unknown")
                        .to_string();
                    let version = driver
                        .get("version")
                        .and_then(Value::as_str)
                        .filter(|version| !version.trim().is_empty())
                        .unwrap_or("unknown")
                        .to_string();
                    if version == "unknown" {
                        unknown_tool_names.insert(name.clone());
                    }
                    let result_count = run
                        .get("results")
                        .and_then(Value::as_array)
                        .map(|results| results.len() as u64)
                        .unwrap_or(0);
                    analyzers.push(AnalyzerTool {
                        name,
                        version,
                        format: format.to_string(),
                        input_file: file_name.clone(),
                        input_sha256: input_sha.clone(),
                        result_count,
                    });
                }
                for diagnostic in imported.diagnostics {
                    let code = diagnostic
                        .get("code")
                        .and_then(Value::as_str)
                        .unwrap_or("cryptosec.sarif.diagnostic")
                        .to_string();
                    let message = diagnostic
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("SARIF import diagnostic")
                        .to_string();
                    diagnostics.push(AuditDiagnostic {
                        severity: "warning".to_string(),
                        code,
                        message,
                        path: Some(file_name.clone()),
                        line: None,
                    });
                }
                for mut finding in imported.findings {
                    attach_extensions_base(&mut finding, format)?;
                    base_findings.push(finding);
                }
            }
            InputFormat::SlitherJson => {
                let parsed = slither::parse_slither_json(
                    &document,
                    &snapshot.snapshot_id,
                    &canonical_root,
                    &file_name,
                    &input_sha,
                    &producer,
                    input.tool_version.as_deref(),
                )?;
                if parsed.tool_version == "unknown" {
                    unknown_tool_names.insert(parsed.tool_name.clone());
                }
                analyzers.push(AnalyzerTool {
                    name: parsed.tool_name,
                    version: parsed.tool_version,
                    format: format.to_string(),
                    input_file: file_name,
                    input_sha256: input_sha,
                    result_count: parsed.result_count,
                });
                diagnostics.extend(parsed.diagnostics);
                base_findings.extend(parsed.findings);
            }
        }
    }

    let is_rust = classification.project.is_rust();
    let has_rust = classification.project.has_rust();
    let has_solidity = classification.project.has_solidity();
    let is_mixed = classification.project.is_mixed();
    for snapshot_diagnostic in &snapshot.diagnostics {
        let is_audited = snapshot_diagnostic.path.as_deref().is_some_and(|path| {
            (has_solidity && path.ends_with(".sol")) || (has_rust && path.ends_with(".rs"))
        });
        if is_audited || snapshot_diagnostic.code.starts_with("parse.") {
            diagnostics.push(AuditDiagnostic {
                severity: snapshot_diagnostic.severity.as_str().to_string(),
                code: snapshot_diagnostic.code.clone(),
                message: snapshot_diagnostic.message.clone(),
                path: snapshot_diagnostic.path.clone(),
                line: snapshot_diagnostic
                    .range
                    .as_ref()
                    .map(|range| range.start_line),
            });
        }
    }

    let snapshot_partial_effective =
        snapshot_partial || snapshot.inventory.completeness != Completeness::Complete;
    if snapshot_partial_effective {
        diagnostics.push(AuditDiagnostic {
            severity: "warning".to_string(),
            code: "cryptosec.snapshot.partial".to_string(),
            message:
                "PCARA snapshot reports partial or failed analysis; audit scope may be incomplete."
                    .to_string(),
            path: None,
            line: None,
        });
    }
    diagnostics.sort_by(|left, right| {
        (
            &left.code,
            &left.path,
            left.line,
            &left.message,
            &left.severity,
        )
            .cmp(&(
                &right.code,
                &right.path,
                right.line,
                &right.message,
                &right.severity,
            ))
    });
    diagnostics.dedup_by(|left, right| {
        left.code == right.code
            && left.message == right.message
            && left.path == right.path
            && left.line == right.line
            && left.severity == right.severity
    });

    let scope = classification.scope;
    // Parse-status counts per audited language.
    let (parsed_solidity, partial_solidity, failed_solidity) =
        project::parse_status_counts(&scope, ".sol");
    let (parsed_rust, partial_rust, failed_rust) = project::parse_status_counts(&scope, ".rs");
    let static_analysis_supplied = !analyzers.is_empty();
    let has_import_warning = diagnostics
        .iter()
        .any(|diagnostic| diagnostic.severity == "warning" || diagnostic.severity == "error");
    let status = if !static_analysis_supplied {
        AuditStatus::StaticAnalysisNotRun
    } else if snapshot_partial_effective
        || partial_solidity > 0
        || failed_solidity > 0
        || partial_rust > 0
        || failed_rust > 0
        || has_import_warning
    {
        AuditStatus::StaticAnalysisPartial
    } else {
        AuditStatus::StaticAnalysisImported
    };

    analyzers.sort_by(|left, right| {
        (
            &left.format,
            &left.input_file,
            &left.input_sha256,
            &left.name,
            &left.version,
        )
            .cmp(&(
                &right.format,
                &right.input_file,
                &right.input_sha256,
                &right.name,
                &right.version,
            ))
    });
    let mut descriptor_lines: Vec<String> = analyzers
        .iter()
        .map(|analyzer| {
            format!(
                "{}:{}:{}:{}",
                analyzer.format, analyzer.input_sha256, analyzer.name, analyzer.version
            )
        })
        .collect();
    descriptor_lines.sort();
    let descriptors = descriptor_lines.join("\n");
    let partial_label = if snapshot_partial_effective {
        "snapshot-partial"
    } else {
        "snapshot-complete"
    };
    let audit_id = stable_id(
        "audit",
        &[
            snapshot.snapshot_id.as_str(),
            status.as_str(),
            partial_label,
            &descriptors,
        ],
    );
    if let Some(parsed) = &ai_review_sidecar {
        if parsed.audit_id != audit_id {
            return Err(CryptoSecError::InvalidAiReview(format!(
                "the AI review was made for audit {}, but these inputs give audit {audit_id}; run ai-review on this audit",
                parsed.audit_id
            )));
        }
    }
    let findings = finalize_findings(base_findings, snapshot, &producer, &audit_id)?;
    let summary = findings_summary(&findings);

    let coverage = CoverageInfo {
        snapshot_file_count: snapshot.inventory.file_count,
        snapshot_analyzed_file_count: snapshot.inventory.analyzed_file_count,
        snapshot_completeness: snapshot.inventory.completeness.as_str().to_string(),
        snapshot_partial: snapshot_partial_effective,
        solidity_files_total: scope.solidity_file_count,
        solidity_files_parsed: parsed_solidity,
        solidity_files_partial: partial_solidity,
        solidity_files_failed: failed_solidity,
        static_analysis_supplied,
        rust_files: scope.rust_file_count.map(|total| FileCounts {
            total,
            parsed: parsed_rust,
            partial: partial_rust,
            failed: failed_rust,
        }),
    };

    let mut limitations = Vec::new();
    push_unique(
        &mut limitations,
        format!(
            "CryptoSec {} static-audit output contains static analysis candidates only; it is not a completed professional audit or proof of absence of vulnerabilities.",
            classification.project.audit_label()
        ),
    );
    push_unique(
        &mut limitations,
        "This static-audit module did not execute project build scripts, tests, fuzzing, symbolic execution, fork/private-chain simulation, or exploit reproduction.",
    );
    if !static_analysis_supplied && is_mixed {
        push_unique(
            &mut limitations,
            "No static analyzer results were supplied; run `pcara check` (Rust and Solidity rules) and a pinned Solidity analyzer such as Slither, and import their output, before treating this as a static audit.",
        );
    } else if !static_analysis_supplied && is_rust {
        push_unique(
            &mut limitations,
            "No static analyzer results were supplied; run `pcara check` (or another pinned analyzer) and import its findings.sarif before treating this as a static audit.",
        );
    } else if !static_analysis_supplied {
        push_unique(
            &mut limitations,
            "No static analyzer results were supplied; run a pinned analyzer (for example Slither) and import its SARIF or JSON output before treating this as a static audit.",
        );
    } else {
        push_unique(
            &mut limitations,
            "Imported findings retain source tool status and are normalized as candidates unless the source supplied another valid status; CryptoSec does not auto-promote candidates.",
        );
        if findings.is_empty() {
            push_unique(
                &mut limitations,
                "No static findings were reported by the supplied analyzer input; absence of findings does not establish absence of vulnerabilities.",
            );
        }
        if analyzers.iter().any(|analyzer| analyzer.result_count == 0) {
            push_unique(
                &mut limitations,
                "The supplied static analyzer reported zero results; this does not establish that the project is safe.",
            );
        }
    }
    let frameworks = &classification.project.frameworks;
    if has_rust && !frameworks.iter().any(|framework| framework == "cargo") {
        push_unique(
            &mut limitations,
            "No Cargo manifest was detected; package and build configuration is unknown.",
        );
    }
    if has_solidity
        && !frameworks
            .iter()
            .any(|framework| framework == "foundry" || framework == "hardhat")
    {
        push_unique(
            &mut limitations,
            "No Foundry or Hardhat project configuration was detected; compiler and build configuration versions are unknown.",
        );
    }
    if has_rust {
        push_unique(
            &mut limitations,
            "Rust audit scope is source inspection only: Cargo features, build scripts, procedural macros and dependency source are not resolved or executed.",
        );
    }

    let mut unknowns = Vec::new();
    if let Some(info) = sidecars
        .as_ref()
        .and_then(|sidecars| sidecars.dependencies.as_ref())
    {
        push_unique(
            &mut limitations,
            "Attached dependency metadata was imported from a validated cryptosec-dependencies sidecar; it records declared Foundry/Hardhat configuration statically and does not establish a resolved dependency graph or vulnerability status.",
        );
        if info.warning_count > 0 {
            push_unique(
                &mut unknowns,
                format!(
                    "Attached dependency metadata reported {} warning(s); see dependencies.json.",
                    info.warning_count
                ),
            );
        }
    }
    if let Some(info) = sidecars
        .as_ref()
        .and_then(|sidecars| sidecars.test_results.as_ref())
    {
        match &info.worker_result_sha256 {
            None => push_unique(
                &mut limitations,
                "Attached recorded test results were imported from a validated cryptosec-test-results sidecar; CryptoSec did not execute the tests or repository code and does not verify that the recorded output matches the current source tree.",
            ),
            Some(test_run) => {
                push_unique(
                    &mut limitations,
                    "Attached test results were read from a run of the opt-in gVisor worker (ADR-0027): the tests ran there with no network, read-only inputs and the profile's limits; CryptoSec itself did not execute them.",
                );
                let attached = sidecars
                    .as_ref()
                    .and_then(|sidecars| sidecars.worker_result.as_ref());
                match attached {
                    None => push_unique(
                        &mut unknowns,
                        "Attached test results came from a worker run whose worker-result.json is not attached; attach it with --worker-result to record how the run was sandboxed and which tree it saw.".to_string(),
                    ),
                    Some(worker) if &worker.sha256 != test_run => push_unique(
                        &mut unknowns,
                        "Attached test results came from a different worker run than the attached worker result.".to_string(),
                    ),
                    Some(_) => {}
                }
            }
        }
        if info.tool.version == "unknown" {
            push_unique(
                &mut unknowns,
                format!(
                    "Attached test results do not identify the {} version.",
                    if info.tool.name == "cargo-test" {
                        "cargo"
                    } else {
                        "Forge"
                    }
                ),
            );
        }
        if info.warning_count > 0 {
            push_unique(
                &mut unknowns,
                format!(
                    "Attached recorded test results reported {} warning(s); see test-results.json.",
                    info.warning_count
                ),
            );
        }
    }
    if let Some(info) = sidecars
        .as_ref()
        .and_then(|sidecars| sidecars.worker_result.as_ref())
    {
        push_unique(
            &mut limitations,
            "An attached worker result records that one allowed command ran inside the opt-in gVisor worker (ADR-0027) and how it ended; it is executed-worker evidence, not a finding, and it does not change the static-analysis status or findings.",
        );
        if info.matches_audited_tree {
            push_unique(
                &mut limitations,
                "The attached worker result's repository tree digest matches the audited tree, so the command ran on the same files (every entry except .git).",
            );
        } else {
            push_unique(
                &mut unknowns,
                "The attached worker result's repository tree digest differs from the audited tree, so the command did not run on exactly these files.".to_string(),
            );
        }
        if info.status != "succeeded" {
            push_unique(
                &mut unknowns,
                format!(
                    "The attached worker command {} ended as {}; see worker-result.json.",
                    info.command_id, info.status
                ),
            );
        }
        if info.output_truncated {
            push_unique(
                &mut unknowns,
                "The attached worker result's stdout or stderr was truncated at the profile limit."
                    .to_string(),
            );
        }
        if info.outputs_collected < info.outputs_declared {
            push_unique(
                &mut unknowns,
                format!(
                    "The attached worker result collected {} of {} declared outputs.",
                    info.outputs_collected, info.outputs_declared
                ),
            );
        }
    }
    if let Some(info) = sidecars
        .as_ref()
        .and_then(|sidecars| sidecars.ai_review.as_ref())
    {
        push_unique(
            &mut limitations,
            "An attached AI review (ADR-0028) lists model hypotheses whose cited lines were checked against the source and argued against in a refute pass; they are candidates for human triage, not validated findings, and they are not in findings.json, gates or comparisons.",
        );
        if info.status != "complete" {
            push_unique(
                &mut unknowns,
                format!(
                    "The attached AI review reviewed {} of {} selected areas (provider failure or budget); see ai-review.json.",
                    info.areas_reviewed, info.areas_selected
                ),
            );
        }
    }
    if classification.project.repository.commit_sha.is_none() {
        push_unique(
            &mut unknowns,
            "Repository commit_sha was not available from the PCARA snapshot; the exact source revision cannot be confirmed.",
        );
    }
    if classification.project.repository.dirty == Some(true) {
        push_unique(
            &mut unknowns,
            "Repository working tree was dirty at scan time; results may not match the recorded commit.",
        );
    }
    if !unknown_tool_names.is_empty() {
        let names = unknown_tool_names
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ");
        push_unique(
            &mut unknowns,
            format!(
                "Analyzer tool version was not present in output for {names}; pin and supply it explicitly."
            ),
        );
    }
    let compiler = &classification.project.compiler;
    if has_rust {
        let toolchain_known = classification
            .project
            .rust
            .as_ref()
            .is_some_and(|rust| rust.toolchain.is_some());
        if !toolchain_known {
            push_unique(
                &mut unknowns,
                "Rust toolchain could not be statically determined; no rust-toolchain file pins it.",
            );
        }
    }
    if has_solidity
        && compiler.foundry_solc.is_none()
        && compiler.hardhat_solc_versions.is_empty()
        && compiler.pragma_versions.is_empty()
    {
        push_unique(
            &mut unknowns,
            "Compiler version could not be statically determined from project configuration or pragmas.",
        );
    }
    let threat_model = match &options.threat_model {
        Some(threat_model) => {
            let mut threat_model = threat_model.clone();
            threat_model.status = "provided".to_string();
            threat_model
        }
        None => {
            push_unique(
                &mut unknowns,
                if is_mixed {
                    "No project-specific threat model was supplied; static findings use generic EVM detector and Rust rule semantics only."
                } else if is_rust {
                    "No project-specific threat model was supplied; static findings use generic Rust rule semantics only."
                } else {
                    "No project-specific threat model was supplied; static findings use generic EVM detector semantics only."
                },
            );
            ThreatModel {
                status: "not-collected".to_string(),
                assets: Vec::new(),
                actors: Vec::new(),
                trust_boundaries: Vec::new(),
                assumptions: vec![
                    "No project-specific threat model was supplied; scope and assumptions are limited to static source inspection."
                        .to_string(),
                ],
            }
        }
    };

    let manifest = AuditManifest {
        schema_version: if is_mixed {
            AUDIT_SCHEMA_VERSION_MIXED
        } else if is_rust {
            AUDIT_SCHEMA_VERSION_RUST
        } else {
            AUDIT_SCHEMA_VERSION
        }
        .to_string(),
        audit_id,
        producer,
        snapshot_id: snapshot.snapshot_id.clone(),
        project: classification.project,
        scope,
        threat_model,
        tools: ToolsInfo {
            pcara: ProducerInfo {
                product: pcara_semantic::PRODUCT.to_string(),
                version: pcara_semantic::PRODUCT_VERSION.to_string(),
                engine_version: pcara_semantic::ENGINE_VERSION.to_string(),
            },
            parser_versions: snapshot.analysis.parser_versions.clone(),
            analyzers,
        },
        coverage,
        status,
        findings_summary: summary,
        artifacts: Vec::new(),
        sidecars,
        limitations,
        unknowns,
        diagnostics,
    };
    let mut product = finalize_audit_product(manifest, &findings)?;
    product.dependencies_json = dependencies_sidecar.map(|parsed| parsed.json);
    product.test_results_json = test_results_sidecar.map(|parsed| parsed.json);
    product.worker_result_json = worker_result_sidecar.map(|parsed| parsed.json);
    product.ai_review_json = ai_review_sidecar.map(|parsed| parsed.json);
    product.economic_inputs_json = economic_inputs_sidecar.map(|parsed| parsed.json);
    Ok(product)
}

/// Write `audit.json`, `findings.json`, `findings.sarif`, `report.md` and any
/// attached sidecar files (`dependencies.json`, `test-results.json`,
/// `worker-result.json`, `ai-review.json`) carried by
/// the product.
pub fn write_audit(
    output_dir: &Path,
    product: &AuditProduct,
    force: bool,
) -> Result<Vec<PathBuf>, CryptoSecError> {
    if output_dir.exists() {
        if !output_dir.is_dir() {
            return Err(CryptoSecError::OutputIsFile(
                output_dir.display().to_string(),
            ));
        }
        if !force {
            let mut entries =
                fs::read_dir(output_dir).map_err(|error| io_error(output_dir, error))?;
            if entries.next().is_some() {
                return Err(CryptoSecError::OutputExists(
                    output_dir.display().to_string(),
                ));
            }
        }
    } else {
        fs::create_dir_all(output_dir).map_err(|error| io_error(output_dir, error))?;
    }
    let mut files: Vec<(&str, &str)> = vec![
        ("audit.json", product.manifest_json.as_str()),
        ("findings.json", product.findings_json.as_str()),
        ("findings.sarif", product.findings_sarif_json.as_str()),
        ("report.md", product.report_markdown.as_str()),
        (CBOM_FILE, product.cbom_json.as_str()),
    ];
    if let Some(dependencies_json) = &product.dependencies_json {
        files.push((
            sidecars::DEPENDENCIES_SIDECAR_FILE,
            dependencies_json.as_str(),
        ));
    }
    if let Some(test_results_json) = &product.test_results_json {
        files.push((
            sidecars::TEST_RESULTS_SIDECAR_FILE,
            test_results_json.as_str(),
        ));
    }
    if let Some(worker_result_json) = &product.worker_result_json {
        files.push((
            sidecars::WORKER_RESULT_SIDECAR_FILE,
            worker_result_json.as_str(),
        ));
    }
    if let Some(ai_review_json) = &product.ai_review_json {
        files.push((sidecars::AI_REVIEW_SIDECAR_FILE, ai_review_json.as_str()));
    }
    if let Some(economic_inputs_json) = &product.economic_inputs_json {
        files.push((
            sidecars::ECONOMIC_INPUTS_SIDECAR_FILE,
            economic_inputs_json.as_str(),
        ));
    }
    let mut written = Vec::new();
    for (name, content) in files {
        let path = output_dir.join(name);
        fs::write(&path, content).map_err(|error| io_error(&path, error))?;
        written.push(path);
    }
    Ok(written)
}
