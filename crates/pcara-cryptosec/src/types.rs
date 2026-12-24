//! Versioned CryptoSec audit manifest types (schema `1.0.0` for EVM projects,
//! `1.1.0` when a Rust project adds the `rust` fields, `1.2.0` when an EVM
//! project also has Rust sources).

use std::collections::BTreeMap;

use pcara_semantic::ParserMetadata;
use serde::{Deserialize, Serialize};

pub const AUDIT_SCHEMA_VERSION: &str = "1.0.0";
/// Written for Rust projects, whose manifests carry the 1.1.0 `rust` fields.
pub const AUDIT_SCHEMA_VERSION_RUST: &str = "1.1.0";
/// Written for EVM projects that also hold Rust sources (ADR-0026): the
/// manifest is `ecosystem: evm` and carries the `rust` fields too.
pub const AUDIT_SCHEMA_VERSION_MIXED: &str = "1.2.0";

pub const ECOSYSTEM_EVM: &str = "evm";
pub const ECOSYSTEM_RUST: &str = "rust";

/// One Cargo package of a Rust project, as the PCARA snapshot records it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustPackageInfo {
    pub name: String,
    pub version: Option<String>,
    pub manifest_path: String,
}

/// Rust toolchain and packages, read statically from the repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustProjectInfo {
    /// `channel` from `rust-toolchain.toml`, or the `rust-toolchain` file's line.
    pub toolchain: Option<String>,
    pub packages: Vec<RustPackageInfo>,
}

/// Parse-status counts for the audited language's files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileCounts {
    pub total: u64,
    pub parsed: u64,
    pub partial: u64,
    pub failed: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProducerInfo {
    pub product: String,
    pub version: String,
    pub engine_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryInfo {
    pub root_name: String,
    pub vcs: String,
    pub origin: Option<String>,
    pub commit_sha: Option<String>,
    pub tree_hash: Option<String>,
    pub dirty: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CompilerInfo {
    pub foundry_solc: Option<String>,
    pub hardhat_solc_versions: Vec<String>,
    pub evm_versions: Vec<String>,
    pub pragma_versions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectInfo {
    pub ecosystem: String,
    pub frameworks: Vec<String>,
    pub repository: RepositoryInfo,
    pub compiler: CompilerInfo,
    pub config_files: Vec<String>,
    /// Present for `ecosystem: rust` (schema 1.1.0) and for EVM projects
    /// that also hold Rust sources (schema 1.2.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust: Option<RustProjectInfo>,
}

impl ProjectInfo {
    /// A Rust-only project (`ecosystem: rust`).
    pub fn is_rust(&self) -> bool {
        self.ecosystem == ECOSYSTEM_RUST
    }

    /// Whether the audit covers Rust sources: a Rust project, or an EVM
    /// project that also holds Rust.
    pub fn has_rust(&self) -> bool {
        self.is_rust() || self.rust.is_some()
    }

    /// Whether the audit covers Solidity sources.
    pub fn has_solidity(&self) -> bool {
        !self.is_rust()
    }

    /// An EVM project that also holds Rust sources (ADR-0026).
    pub fn is_mixed(&self) -> bool {
        self.has_solidity() && self.has_rust()
    }

    /// The audited source languages, as shown in reports.
    pub fn language_label(&self) -> &'static str {
        if self.is_mixed() {
            "Solidity and Rust"
        } else if self.is_rust() {
            "Rust"
        } else {
            "Solidity"
        }
    }

    /// The audit kind, as shown in report titles and limitations.
    pub fn audit_label(&self) -> &'static str {
        if self.is_mixed() {
            "EVM and Rust"
        } else if self.is_rust() {
            "Rust"
        } else {
            "EVM"
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeFile {
    pub path: String,
    pub content_sha256: String,
    pub parse_status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeInfo {
    pub source_files: Vec<ScopeFile>,
    pub test_files: Vec<ScopeFile>,
    pub config_files: Vec<ScopeFile>,
    pub solidity_file_count: u64,
    /// Present when the audit covers Rust sources (schema 1.1.0 or 1.2.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_file_count: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreatModel {
    pub status: String,
    pub assets: Vec<String>,
    pub actors: Vec<String>,
    pub trust_boundaries: Vec<String>,
    pub assumptions: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnalyzerTool {
    pub name: String,
    pub version: String,
    pub format: String,
    pub input_file: String,
    pub input_sha256: String,
    pub result_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolsInfo {
    pub pcara: ProducerInfo,
    pub parser_versions: Vec<ParserMetadata>,
    pub analyzers: Vec<AnalyzerTool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoverageInfo {
    pub snapshot_file_count: u64,
    pub snapshot_analyzed_file_count: u64,
    pub snapshot_completeness: String,
    pub snapshot_partial: bool,
    pub solidity_files_total: u64,
    pub solidity_files_parsed: u64,
    pub solidity_files_partial: u64,
    pub solidity_files_failed: u64,
    pub static_analysis_supplied: bool,
    /// Present when the audit covers Rust sources (schema 1.1.0 or 1.2.0).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_files: Option<FileCounts>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuditStatus {
    StaticAnalysisNotRun,
    StaticAnalysisImported,
    StaticAnalysisPartial,
}

impl AuditStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StaticAnalysisNotRun => "static-analysis-not-run",
            Self::StaticAnalysisImported => "static-analysis-imported",
            Self::StaticAnalysisPartial => "static-analysis-partial",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FindingsSummary {
    pub total: u64,
    pub candidate_count: u64,
    pub validated_count: u64,
    pub by_severity: BTreeMap<String, u64>,
    pub by_status: BTreeMap<String, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRef {
    pub kind: String,
    pub file: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditDiagnostic {
    pub severity: String,
    pub code: String,
    pub message: String,
    pub path: Option<String>,
    pub line: Option<u32>,
}

/// Manifest summary of an attached, validated `cryptosec-dependencies`
/// sidecar (`dependencies.json`). Static declarations only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DependencySidecarInfo {
    pub schema_version: String,
    pub file: String,
    pub sha256: String,
    pub producer: ProducerInfo,
    pub frameworks: Vec<String>,
    pub config_file_count: u64,
    pub dependency_count: u64,
    pub remapping_count: u64,
    pub warning_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarTestTool {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarTestInput {
    pub file: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarTestSummary {
    pub suites: u64,
    pub tests: u64,
    pub passed: u64,
    pub failed: u64,
    pub skipped: u64,
}

/// Manifest summary of an attached, validated `cryptosec-test-results`
/// sidecar (`test-results.json`). Externally recorded output only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestResultsSidecarInfo {
    pub schema_version: String,
    pub file: String,
    pub sha256: String,
    pub producer: ProducerInfo,
    pub tool: SidecarTestTool,
    pub input: SidecarTestInput,
    pub summary: SidecarTestSummary,
    pub warning_count: u64,
    /// SHA-256 of the canonical `worker-result.json` of the worker run the
    /// results were read from, when they came from the gVisor worker.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_result_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SidecarsInfo {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dependencies: Option<DependencySidecarInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test_results: Option<TestResultsSidecarInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_result: Option<WorkerResultSidecarInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ai_review: Option<AiReviewSidecarInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub economic_inputs: Option<EconomicInputsSidecarInfo>,
}

impl SidecarsInfo {
    pub fn is_empty(&self) -> bool {
        self.dependencies.is_none()
            && self.test_results.is_none()
            && self.worker_result.is_none()
            && self.ai_review.is_none()
            && self.economic_inputs.is_none()
    }
}

/// One operator-supplied economic assumption summarized for reports.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EconomicInputAssumptionSummary {
    pub id: String,
    pub path: String,
    pub contract: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    pub parameter: String,
    pub unit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds_min: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds_max: Option<String>,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Manifest summary of an attached, validated `cryptosec-economic-inputs`
/// sidecar (`economic-inputs.json`, Phase 7). Operator-supplied assumptions
/// and limitations; they are not verified against chain state and are never
/// financial advice.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EconomicInputsSidecarInfo {
    pub schema_version: String,
    pub file: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    pub assumption_count: u64,
    pub limitation_count: u64,
    pub assumptions: Vec<EconomicInputAssumptionSummary>,
    pub limitations: Vec<String>,
}

/// Manifest summary of an attached, validated `cryptosec-ai-review` sidecar
/// (`ai-review.json`, ADR-0028). AI findings are listed here so reports can
/// show them; they stay out of `findings.json`, gates and comparisons.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiReviewSidecarInfo {
    pub schema_version: String,
    pub file: String,
    pub sha256: String,
    pub review_id: String,
    pub provider: String,
    pub local: bool,
    pub models_used: Vec<String>,
    pub source_egress_allowed: bool,
    pub status: String,
    pub areas_selected: u64,
    pub areas_reviewed: u64,
    pub hypotheses: u64,
    pub dropped: u64,
    pub confirmed: u64,
    pub likely: u64,
    pub candidate: u64,
    pub findings: Vec<AiReviewFindingSummary>,
}

/// One AI finding as summarized in the audit manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiReviewFindingSummary {
    pub finding_id: String,
    pub state: String,
    pub severity: String,
    pub category: String,
    pub title: String,
    pub file_path: String,
    pub start_line: u64,
    pub end_line: u64,
}

/// Manifest summary of an attached, validated `cryptosec-worker-result`
/// sidecar (`worker-result.json`): evidence that one allowed command ran
/// inside the ADR-0027 gVisor worker, and how it ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerResultSidecarInfo {
    pub schema_version: String,
    pub file: String,
    pub sha256: String,
    pub evidence_kind: String,
    pub profile_name: String,
    pub profile_digest: String,
    pub command_id: String,
    pub runtime_version: String,
    pub platform: String,
    pub image_sha256: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub outputs_collected: u64,
    pub outputs_declared: u64,
    pub output_truncated: bool,
    pub repository_tree_sha256: String,
    /// Whether `repository_tree_sha256` equals the tree digest of the
    /// directory this audit was built from.
    pub matches_audited_tree: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditManifest {
    pub schema_version: String,
    pub audit_id: String,
    pub producer: ProducerInfo,
    pub snapshot_id: String,
    pub project: ProjectInfo,
    pub scope: ScopeInfo,
    pub threat_model: ThreatModel,
    pub tools: ToolsInfo,
    pub coverage: CoverageInfo,
    pub status: AuditStatus,
    pub findings_summary: FindingsSummary,
    pub artifacts: Vec<ArtifactRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sidecars: Option<SidecarsInfo>,
    pub limitations: Vec<String>,
    pub unknowns: Vec<String>,
    pub diagnostics: Vec<AuditDiagnostic>,
}
