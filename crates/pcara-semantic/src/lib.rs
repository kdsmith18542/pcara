//! Language-neutral domain types shared by PCARA crates.
//!
//! This crate deliberately has no dependency on a parser, the filesystem or
//! the CLI. The JSON field names and enum values are part of the published
//! snapshot/graph contract and are validated by `pcara-export`.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const SCHEMA_VERSION: &str = "0.2.0";
pub const PRODUCT: &str = "pcara";
pub const PRODUCT_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Position of a source range. Lines and columns are 1-based; byte offsets are
/// 0-based and refer to the UTF-8 file content.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceRange {
    pub start_line: u32,
    pub start_column: u32,
    pub end_line: u32,
    pub end_column: u32,
    pub start_byte: u64,
    pub end_byte: u64,
}

impl SourceRange {
    pub fn new(
        start_line: u32,
        start_column: u32,
        end_line: u32,
        end_column: u32,
        start_byte: u64,
        end_byte: u64,
    ) -> Self {
        Self {
            start_line,
            start_column,
            end_line,
            end_column,
            start_byte,
            end_byte,
        }
    }

    /// Byte length of the range. Ranges are ordered by start byte first.
    pub fn byte_len(&self) -> u64 {
        self.end_byte.saturating_sub(self.start_byte)
    }
}

/// Provenance for a fact. `method` names the extraction family, `parser` the
/// concrete implementation and `parser_version` the grammar/tool version.
/// Optional location/facts fields allow evidence to point at exact source.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub method: String,
    pub parser: String,
    pub parser_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub range: Option<SourceRange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts: Option<BTreeMap<String, String>>,
}

impl Evidence {
    pub fn tree_sitter(parser: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            method: "tree-sitter".to_string(),
            parser: parser.into(),
            parser_version: version.into(),
            file_path: None,
            range: None,
            facts: None,
        }
    }

    pub fn derived() -> Self {
        Self {
            method: "derived".to_string(),
            parser: "pcara".to_string(),
            parser_version: ENGINE_VERSION.to_string(),
            file_path: None,
            range: None,
            facts: None,
        }
    }

    pub fn with_location(mut self, file_path: impl Into<String>, range: SourceRange) -> Self {
        self.file_path = Some(file_path.into());
        self.range = Some(range);
        self
    }

    pub fn with_facts(mut self, facts: BTreeMap<String, String>) -> Self {
        self.facts = Some(facts);
        self
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParseStatus {
    Parsed,
    Partial,
    Failed,
    Skipped,
}

impl ParseStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Parsed => "parsed",
            Self::Partial => "partial",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolKind {
    Module,
    Class,
    Function,
    Method,
    Variable,
    Interface,
    Type,
    Other,
}

impl SymbolKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Module => "module",
            Self::Class => "class",
            Self::Function => "function",
            Self::Method => "method",
            Self::Variable => "variable",
            Self::Interface => "interface",
            Self::Type => "type",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyKind {
    Import,
    Require,
    Include,
    Module,
}

impl DependencyKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Import => "import",
            Self::Require => "require",
            Self::Include => "include",
            Self::Module => "module",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resolution {
    Resolved,
    Unresolved,
    Heuristic,
}

impl Resolution {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Resolved => "resolved",
            Self::Unresolved => "unresolved",
            Self::Heuristic => "heuristic",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BindingKind {
    Named,
    Default,
    Namespace,
    Module,
    Wildcard,
}

impl BindingKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Named => "named",
            Self::Default => "default",
            Self::Namespace => "namespace",
            Self::Module => "module",
            Self::Wildcard => "wildcard",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeKind {
    Http,
    Grpc,
    Ffi,
    Message,
    SharedSchema,
    SharedConfig,
    Generated,
    Other,
}

impl BridgeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Grpc => "grpc",
            Self::Ffi => "ffi",
            Self::Message => "message",
            Self::SharedSchema => "shared_schema",
            Self::SharedConfig => "shared_config",
            Self::Generated => "generated",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeState {
    Confirmed,
    Candidate,
    Inferred,
    Unresolved,
}

impl BridgeState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Candidate => "candidate",
            Self::Inferred => "inferred",
            Self::Unresolved => "unresolved",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Completeness {
    Complete,
    Partial,
    Failed,
}

impl Completeness {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Failed => "failed",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    High,
    Medium,
    Low,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CapabilityStatus {
    Supported,
    Partial,
    Heuristic,
    Unsupported,
}

impl CapabilityStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::Partial => "partial",
            Self::Heuristic => "heuristic",
            Self::Unsupported => "unsupported",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExcludedKind {
    Directory,
    File,
    Symlink,
}

impl ExcludedKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Directory => "directory",
            Self::File => "file",
            Self::Symlink => "symlink",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    File,
    Symbol,
    Module,
    Route,
    Package,
}

impl NodeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::File => "file",
            Self::Symbol => "symbol",
            Self::Module => "module",
            Self::Route => "route",
            Self::Package => "package",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Contains,
    Imports,
    References,
    DefinesRoute,
    CallsRoute,
    BridgesTo,
    DependsOn,
}

impl EdgeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Contains => "contains",
            Self::Imports => "imports",
            Self::References => "references",
            Self::DefinesRoute => "defines_route",
            Self::CallsRoute => "calls_route",
            Self::BridgesTo => "bridges_to",
            Self::DependsOn => "depends_on",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParseIssue {
    pub range: SourceRange,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Diagnostic {
    pub diagnostic_id: String,
    pub severity: Severity,
    pub code: String,
    pub message: String,
    pub path: Option<String>,
    pub range: Option<SourceRange>,
}

impl Diagnostic {
    pub fn new(
        severity: Severity,
        code: impl Into<String>,
        message: impl Into<String>,
        path: Option<String>,
        range: Option<SourceRange>,
    ) -> Self {
        let code = code.into();
        let message = message.into();
        let diagnostic_id = stable_id(
            "diag",
            &[
                severity.as_str(),
                &code,
                &message,
                path.as_deref().unwrap_or(""),
            ],
        );
        Self {
            diagnostic_id,
            severity,
            code,
            message,
            path,
            range,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExcludedRegion {
    pub path: String,
    pub kind: ExcludedKind,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileRecord {
    pub file_id: String,
    pub path: String,
    pub content_sha256: String,
    pub size_bytes: u64,
    pub language: Option<String>,
    pub generated: Option<bool>,
    pub vendored: bool,
    pub parse_status: ParseStatus,
    pub parse_errors: Vec<ParseIssue>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Symbol {
    pub symbol_id: String,
    pub file_id: String,
    pub language: String,
    pub kind: SymbolKind,
    pub name: String,
    pub qualified_name: String,
    pub parent_symbol_id: Option<String>,
    pub range: SourceRange,
    pub signature: Option<String>,
    pub exported: Option<bool>,
    pub evidence: Evidence,
}

impl Symbol {
    /// Deterministic ordering key: path is handled by the caller; within a
    /// file order is source position, then kind and name.
    pub fn sort_key(&self) -> (u64, &'static str, &str, &str) {
        (
            self.range.start_byte,
            self.kind.as_str(),
            &self.name,
            &self.symbol_id,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportBinding {
    pub imported: String,
    pub local: String,
    pub kind: BindingKind,
    pub target_file_id: Option<String>,
    pub target_symbol_id: Option<String>,
}

impl ImportBinding {
    pub fn new(imported: impl Into<String>, local: impl Into<String>, kind: BindingKind) -> Self {
        Self {
            imported: imported.into(),
            local: local.into(),
            kind,
            target_file_id: None,
            target_symbol_id: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    pub dependency_id: String,
    pub source_file_id: String,
    pub target: String,
    pub target_file_id: Option<String>,
    pub kind: DependencyKind,
    pub range: SourceRange,
    pub resolution: Resolution,
    pub bindings: Vec<ImportBinding>,
    pub evidence: Evidence,
}

/// Which manifest table declared a package dependency.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DependencyScope {
    Normal,
    Dev,
    Build,
}

impl DependencyScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Dev => "dev",
            Self::Build => "build",
        }
    }
}

/// A package declared by a build manifest (schema 0.2.0: Cargo only).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Package {
    pub package_id: String,
    /// Manifest ecosystem, e.g. `cargo`.
    pub ecosystem: String,
    pub name: String,
    pub version: Option<String>,
    pub manifest_path: String,
    pub manifest_file_id: String,
    /// Repository-relative directory that holds the manifest (`.` for the root).
    pub root: String,
    /// Manifest of the workspace this package belongs to, when one lists it.
    pub workspace_manifest_path: Option<String>,
    pub dependencies: Vec<PackageDependency>,
    pub evidence: Evidence,
}

/// One dependency entry of a package manifest. Only path dependencies to a
/// package in the same repository are resolved; registry and git
/// dependencies stay unresolved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PackageDependency {
    /// Name as written in the manifest (the alias when renamed).
    pub name: String,
    /// Package name it refers to (`package = "..."` when renamed).
    pub package: String,
    pub scope: DependencyScope,
    pub requirement: Option<String>,
    /// Repository-relative directory of a path dependency.
    pub path: Option<String>,
    pub target_package_id: Option<String>,
    pub resolution: Resolution,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reference {
    pub reference_id: String,
    pub file_id: String,
    pub from_symbol_id: Option<String>,
    pub target_symbol_id: Option<String>,
    pub name: String,
    pub range: SourceRange,
    pub resolution: Resolution,
    pub evidence: Evidence,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Producer {
    pub product: String,
    pub product_version: String,
    pub engine_version: String,
}

impl Default for Producer {
    fn default() -> Self {
        Self {
            product: PRODUCT.to_string(),
            product_version: PRODUCT_VERSION.to_string(),
            engine_version: ENGINE_VERSION.to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepositoryIdentity {
    pub root_name: String,
    pub vcs: String,
    pub origin: Option<String>,
    pub commit_sha: Option<String>,
    pub tree_hash: Option<String>,
    pub dirty: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanPolicy {
    pub profile_id: String,
    pub exclusions_sha256: String,
    pub max_file_size_bytes: u64,
    pub follow_symlinks: bool,
    pub include_hidden: bool,
    pub excluded_directory_names: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capability {
    pub id: String,
    pub status: CapabilityStatus,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrammarInfo {
    pub name: String,
    pub version: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LanguageCapability {
    pub language_id: String,
    pub display_name: String,
    pub file_count: u64,
    pub extensions: Vec<String>,
    pub grammar: GrammarInfo,
    pub capabilities: Vec<Capability>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    pub file_count: u64,
    pub analyzed_file_count: u64,
    pub symbol_count: u64,
    pub import_count: u64,
    pub reference_count: u64,
    pub language_ids: Vec<String>,
    pub completeness: Completeness,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotArtifacts {
    pub graph_sha256: String,
    pub file_manifest_sha256: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParserMetadata {
    pub language_id: String,
    pub parser: String,
    pub parser_version: String,
    pub grammar: String,
    pub grammar_version: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnalysisMetadata {
    pub engine_version: String,
    pub parser_versions: Vec<ParserMetadata>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeEndpoint {
    pub file_id: String,
    pub file_path: String,
    pub symbol_id: Option<String>,
    pub role: String,
    pub method: Option<String>,
    pub target: String,
    pub range: SourceRange,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BridgeEvidence {
    pub file_path: String,
    pub range: SourceRange,
    pub extractor: String,
    pub extractor_version: String,
    pub facts: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bridge {
    pub bridge_id: String,
    pub kind: BridgeKind,
    pub state: BridgeState,
    pub confidence: Confidence,
    pub source: BridgeEndpoint,
    pub target: BridgeEndpoint,
    pub evidence: Vec<BridgeEvidence>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Snapshot {
    pub schema_version: String,
    pub snapshot_id: String,
    pub producer: Producer,
    pub repository: RepositoryIdentity,
    pub profile: String,
    pub policy: ScanPolicy,
    pub created_at: String,
    pub inventory: Inventory,
    pub artifacts: SnapshotArtifacts,
    pub analysis: AnalysisMetadata,
    pub files: Vec<FileRecord>,
    pub symbols: Vec<Symbol>,
    pub imports: Vec<Dependency>,
    pub references: Vec<Reference>,
    pub bridges: Vec<Bridge>,
    /// Packages from build manifests; added in schema 0.2.0.
    #[serde(default)]
    pub packages: Vec<Package>,
    pub languages: Vec<LanguageCapability>,
    pub diagnostics: Vec<Diagnostic>,
    pub exclusions: Vec<ExcludedRegion>,
    pub limitations: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphNode {
    pub node_id: String,
    pub kind: NodeKind,
    pub label: String,
    pub path: Option<String>,
    pub language: Option<String>,
    pub symbol_kind: Option<String>,
    pub external: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GraphEdge {
    pub edge_id: String,
    pub source: String,
    pub target: String,
    pub kind: EdgeKind,
    pub confidence: Confidence,
    pub resolution: Resolution,
    pub evidence: Vec<Evidence>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Graph {
    pub schema_version: String,
    pub snapshot_id: String,
    pub producer: Producer,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

/// SHA-256 of arbitrary bytes, lowercase hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Stable, prefixed identifier derived from a namespace and ordered parts.
///
/// Parts are separated with a NUL byte so concatenation is unambiguous.
pub fn stable_id(prefix: &str, parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(prefix.as_bytes());
    for part in parts {
        hasher.update([0u8]);
        hasher.update(part.as_bytes());
    }
    format!("{prefix}:sha256:{}", hex::encode(hasher.finalize()))
}

/// Content-derived snapshot identity.
///
/// Inputs: schema version, engine version, profile, scan policy (including
/// exclusion policy), parser/grammar versions, and every included file's
/// repository-relative path and content hash. Timestamps and host paths are
/// deliberately excluded so identical inputs, policy and tool versions
/// reproduce the same ID.
pub fn compute_snapshot_id(
    files: &[FileRecord],
    profile: &str,
    policy: &ScanPolicy,
    languages: &[LanguageCapability],
) -> String {
    let mut sorted_files: Vec<&FileRecord> = files.iter().collect();
    sorted_files.sort_by(|a, b| a.path.cmp(&b.path));
    let mut excluded_names = policy.excluded_directory_names.clone();
    excluded_names.sort();
    let mut sorted_languages: Vec<&LanguageCapability> = languages.iter().collect();
    sorted_languages.sort_by(|a, b| a.language_id.cmp(&b.language_id));

    let mut hasher = Sha256::new();
    hasher.update(b"pcara-snapshot-v2\n");
    hasher.update(format!(
        "schema={SCHEMA_VERSION}\nengine={ENGINE_VERSION}\nprofile={profile}\n"
    ));
    hasher.update(format!(
        "policy:profile={}\nexclusions={}\nmax_file_size={}\nfollow_symlinks={}\ninclude_hidden={}\n",
        policy.profile_id,
        policy.exclusions_sha256,
        policy.max_file_size_bytes,
        policy.follow_symlinks,
        policy.include_hidden
    ));
    for name in &excluded_names {
        hasher.update(b"excluded_dir=");
        hasher.update(name.as_bytes());
        hasher.update(b"\n");
    }
    for language in &sorted_languages {
        hasher.update(format!(
            "parser:language={}\nparser={}\nparser_version={}\ngrammar={}\ngrammar_version={}\n",
            language.language_id,
            language.grammar.name,
            language.grammar.version,
            language.grammar.name,
            language.grammar.version
        ));
    }
    for file in sorted_files {
        hasher.update(file.content_sha256.as_bytes());
        hasher.update(b"  ");
        hasher.update(file.path.as_bytes());
        hasher.update(b"\n");
    }
    format!("pcara:sha256:{}", hex::encode(hasher.finalize()))
}

/// SHA-256 of the sorted file manifest (path + content hash).
pub fn compute_file_manifest_sha256(files: &[FileRecord]) -> String {
    let mut sorted: Vec<&FileRecord> = files.iter().collect();
    sorted.sort_by(|a, b| a.path.cmp(&b.path));
    let mut hasher = Sha256::new();
    for file in sorted {
        hasher.update(file.content_sha256.as_bytes());
        hasher.update(b"  ");
        hasher.update(file.path.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

/// Content-addressed artifact digest with an explicit algorithm prefix.
pub fn artifact_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_hex(bytes))
}

/// Hash of the applied exclusion policy, for snapshot metadata.
pub fn compute_exclusions_sha256(exclusions: &[ExcludedRegion]) -> String {
    let mut sorted: Vec<&ExcludedRegion> = exclusions.iter().collect();
    sorted.sort_by(|a, b| {
        (a.path.as_str(), a.kind.as_str(), a.reason.as_str()).cmp(&(
            b.path.as_str(),
            b.kind.as_str(),
            b.reason.as_str(),
        ))
    });
    let mut hasher = Sha256::new();
    for exclusion in sorted {
        hasher.update(exclusion.kind.as_str().as_bytes());
        hasher.update([0u8]);
        hasher.update(exclusion.path.as_bytes());
        hasher.update([0u8]);
        hasher.update(exclusion.reason.as_bytes());
        hasher.update(b"\n");
    }
    hex::encode(hasher.finalize())
}

impl Inventory {
    pub fn compute(
        files: &[FileRecord],
        symbols: &[Symbol],
        imports: &[Dependency],
        references: &[Reference],
        languages: &[LanguageCapability],
    ) -> Self {
        let parsed = files
            .iter()
            .filter(|file| file.parse_status == ParseStatus::Parsed)
            .count();
        let failed = files
            .iter()
            .filter(|file| file.parse_status == ParseStatus::Failed)
            .count();
        let partial = files
            .iter()
            .filter(|file| file.parse_status == ParseStatus::Partial)
            .count();
        let completeness = if failed > 0 && parsed == 0 {
            Completeness::Failed
        } else if failed > 0 || partial > 0 {
            Completeness::Partial
        } else {
            Completeness::Complete
        };
        Self {
            file_count: files.len() as u64,
            analyzed_file_count: files
                .iter()
                .filter(|file| file.parse_status != ParseStatus::Skipped)
                .count() as u64,
            symbol_count: symbols.len() as u64,
            import_count: imports.len() as u64,
            reference_count: references.len() as u64,
            language_ids: languages
                .iter()
                .map(|language| language.language_id.clone())
                .collect(),
            completeness,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file(path: &str, hash_seed: &str) -> FileRecord {
        FileRecord {
            file_id: stable_id("file", &[path]),
            path: path.to_string(),
            content_sha256: sha256_hex(hash_seed.as_bytes()),
            size_bytes: hash_seed.len() as u64,
            language: Some("python".to_string()),
            generated: Some(false),
            vendored: false,
            parse_status: ParseStatus::Parsed,
            parse_errors: Vec::new(),
        }
    }

    fn policy() -> ScanPolicy {
        ScanPolicy {
            profile_id: "default".to_string(),
            exclusions_sha256: compute_exclusions_sha256(&[]),
            max_file_size_bytes: 1024,
            follow_symlinks: false,
            include_hidden: false,
            excluded_directory_names: vec!["target".to_string()],
        }
    }

    fn language(version: &str) -> LanguageCapability {
        LanguageCapability {
            language_id: "python".to_string(),
            display_name: "Python".to_string(),
            file_count: 1,
            extensions: vec![".py".to_string()],
            grammar: GrammarInfo {
                name: "tree-sitter-python".to_string(),
                version: version.to_string(),
            },
            capabilities: Vec::new(),
            limitations: Vec::new(),
        }
    }

    #[test]
    fn snapshot_id_is_order_independent_and_path_sensitive() {
        let a = file("a.py", "a");
        let b = file("b.py", "b");
        let policy = policy();
        let languages = vec![language("0.25.0")];
        let forward = compute_snapshot_id(&[a.clone(), b.clone()], "default", &policy, &languages);
        let reverse = compute_snapshot_id(&[b, a], "default", &policy, &languages);
        assert_eq!(forward, reverse);

        let changed =
            compute_snapshot_id(&[file("a.py", "different")], "default", &policy, &languages);
        assert_ne!(forward, changed);
    }

    #[test]
    fn snapshot_id_covers_policy_and_parser_versions() {
        let files = vec![file("a.py", "a")];
        let base_policy = policy();
        let base_languages = vec![language("0.25.0")];
        let base = compute_snapshot_id(&files, "default", &base_policy, &base_languages);

        let mut larger_files = base_policy.clone();
        larger_files.max_file_size_bytes += 1;
        assert_ne!(
            base,
            compute_snapshot_id(&files, "default", &larger_files, &base_languages)
        );

        let mut different_parser = base_languages.clone();
        different_parser[0].grammar.version = "0.26.0".to_string();
        assert_ne!(
            base,
            compute_snapshot_id(&files, "default", &base_policy, &different_parser)
        );
    }

    #[test]
    fn stable_ids_are_unambiguous() {
        assert_ne!(
            stable_id("file", &["ab", "c"]),
            stable_id("file", &["a", "bc"])
        );
    }
}
