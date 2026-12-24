//! Versioned JSON export, writing and validation.
//!
//! The schemas are embedded in the binary so `pcara validate` and `pcara
//! doctor` work from any directory without installing assets.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use pcara_semantic::{
    artifact_digest, compute_exclusions_sha256, compute_file_manifest_sha256, compute_snapshot_id,
    BridgeState, Completeness, Graph, ParseStatus, Snapshot,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

// These crate-local copies make `pcara-export` packageable on its own; CI
// verifies that they and the published root `schemas/` copies are identical
// to `pcara schemas` output.
pub const SNAPSHOT_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/schemas/project-snapshot.schema.json"
));
pub const GRAPH_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/schemas/graph.schema.json"
));
pub const FINDING_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/schemas/finding.schema.json"
));
pub const EXTENSION_MANIFEST_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/schemas/extension-manifest.schema.json"
));
pub const ARTIFACT_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/schemas/artifact.schema.json"
));
pub const EVENT_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/schemas/event.schema.json"
));
pub const EXTENSION_PROTOCOL_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/schemas/extension-protocol.schema.json"
));
pub const CRYPTOSEC_AUDIT_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/schemas/cryptosec-audit.schema.json"
));
pub const CRYPTOSEC_BUNDLE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/schemas/cryptosec-bundle.schema.json"
));
pub const CRYPTOSEC_DEPENDENCIES_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/schemas/cryptosec-dependencies.schema.json"
));
pub const CRYPTOSEC_TEST_RESULTS_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/schemas/cryptosec-test-results.schema.json"
));
pub const CRYPTOSEC_ECONOMIC_INPUTS_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/schemas/cryptosec-economic-inputs.schema.json"
));
pub const CRYPTOSEC_WORKER_PROFILE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/schemas/cryptosec-worker-profile.schema.json"
));
pub const CRYPTOSEC_AI_REVIEW_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/schemas/cryptosec-ai-review.schema.json"
));
pub const CRYPTOSEC_WORKER_RESULT_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/schemas/cryptosec-worker-result.schema.json"
));
pub const PCARA_RELEASE_SIGNATURE_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/schemas/pcara-release-signature.schema.json"
));
pub const CHECK_REPORT_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/schemas/check-report.schema.json"
));
pub const SCHEMA_REGISTRY_JSON: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/schemas/registry.json"
));

pub const SNAPSHOT_FILE: &str = "snapshot.json";
pub const GRAPH_FILE: &str = "graph.json";
pub const SNAPSHOT_SCHEMA_FILE: &str = "project-snapshot.schema.json";
pub const GRAPH_SCHEMA_FILE: &str = "graph.schema.json";
pub const FINDING_SCHEMA_FILE: &str = "finding.schema.json";
pub const EXTENSION_MANIFEST_SCHEMA_FILE: &str = "extension-manifest.schema.json";
pub const ARTIFACT_SCHEMA_FILE: &str = "artifact.schema.json";
pub const EVENT_SCHEMA_FILE: &str = "event.schema.json";
pub const EXTENSION_PROTOCOL_SCHEMA_FILE: &str = "extension-protocol.schema.json";
pub const CRYPTOSEC_AUDIT_SCHEMA_FILE: &str = "cryptosec-audit.schema.json";
pub const CRYPTOSEC_BUNDLE_SCHEMA_FILE: &str = "cryptosec-bundle.schema.json";
pub const CRYPTOSEC_DEPENDENCIES_SCHEMA_FILE: &str = "cryptosec-dependencies.schema.json";
pub const CRYPTOSEC_TEST_RESULTS_SCHEMA_FILE: &str = "cryptosec-test-results.schema.json";
pub const CRYPTOSEC_ECONOMIC_INPUTS_SCHEMA_FILE: &str = "cryptosec-economic-inputs.schema.json";
pub const CRYPTOSEC_WORKER_PROFILE_SCHEMA_FILE: &str = "cryptosec-worker-profile.schema.json";
pub const CRYPTOSEC_WORKER_RESULT_SCHEMA_FILE: &str = "cryptosec-worker-result.schema.json";
pub const CRYPTOSEC_AI_REVIEW_SCHEMA_FILE: &str = "cryptosec-ai-review.schema.json";
pub const PCARA_RELEASE_SIGNATURE_SCHEMA_FILE: &str = "pcara-release-signature.schema.json";
pub const CHECK_REPORT_SCHEMA_FILE: &str = "check-report.schema.json";
pub const SCHEMA_REGISTRY_FILE: &str = "registry.json";
pub const FINDINGS_FILE: &str = "findings.json";
pub const FINDINGS_SARIF_FILE: &str = "findings.sarif";
pub const CHECK_REPORT_FILE: &str = "check.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublishedSchema {
    pub name: &'static str,
    pub version: &'static str,
    pub file: &'static str,
    pub content: &'static str,
}

pub const PUBLISHED_SCHEMAS: &[PublishedSchema] = &[
    PublishedSchema {
        name: "project-snapshot",
        version: pcara_semantic::SCHEMA_VERSION,
        file: SNAPSHOT_SCHEMA_FILE,
        content: SNAPSHOT_SCHEMA,
    },
    PublishedSchema {
        name: "graph",
        version: pcara_semantic::SCHEMA_VERSION,
        file: GRAPH_SCHEMA_FILE,
        content: GRAPH_SCHEMA,
    },
    PublishedSchema {
        name: "finding",
        version: "1.0.0",
        file: FINDING_SCHEMA_FILE,
        content: FINDING_SCHEMA,
    },
    PublishedSchema {
        name: "extension-manifest",
        version: "1.0.0",
        file: EXTENSION_MANIFEST_SCHEMA_FILE,
        content: EXTENSION_MANIFEST_SCHEMA,
    },
    PublishedSchema {
        name: "artifact",
        version: "1.0.0",
        file: ARTIFACT_SCHEMA_FILE,
        content: ARTIFACT_SCHEMA,
    },
    PublishedSchema {
        name: "event",
        version: "1.0.0",
        file: EVENT_SCHEMA_FILE,
        content: EVENT_SCHEMA,
    },
    PublishedSchema {
        name: "extension-protocol",
        version: "1.0.0",
        file: EXTENSION_PROTOCOL_SCHEMA_FILE,
        content: EXTENSION_PROTOCOL_SCHEMA,
    },
    PublishedSchema {
        name: "cryptosec-audit",
        version: "1.2.0",
        file: CRYPTOSEC_AUDIT_SCHEMA_FILE,
        content: CRYPTOSEC_AUDIT_SCHEMA,
    },
    PublishedSchema {
        name: "cryptosec-bundle",
        version: "1.1.0",
        file: CRYPTOSEC_BUNDLE_SCHEMA_FILE,
        content: CRYPTOSEC_BUNDLE_SCHEMA,
    },
    PublishedSchema {
        name: "cryptosec-dependencies",
        version: "1.0.0",
        file: CRYPTOSEC_DEPENDENCIES_SCHEMA_FILE,
        content: CRYPTOSEC_DEPENDENCIES_SCHEMA,
    },
    PublishedSchema {
        name: "cryptosec-test-results",
        version: "1.1.0",
        file: CRYPTOSEC_TEST_RESULTS_SCHEMA_FILE,
        content: CRYPTOSEC_TEST_RESULTS_SCHEMA,
    },
    PublishedSchema {
        name: "cryptosec-economic-inputs",
        version: "1.0.0",
        file: CRYPTOSEC_ECONOMIC_INPUTS_SCHEMA_FILE,
        content: CRYPTOSEC_ECONOMIC_INPUTS_SCHEMA,
    },
    PublishedSchema {
        name: "cryptosec-worker-profile",
        version: "1.0.0",
        file: CRYPTOSEC_WORKER_PROFILE_SCHEMA_FILE,
        content: CRYPTOSEC_WORKER_PROFILE_SCHEMA,
    },
    PublishedSchema {
        name: "cryptosec-worker-result",
        version: "1.0.0",
        file: CRYPTOSEC_WORKER_RESULT_SCHEMA_FILE,
        content: CRYPTOSEC_WORKER_RESULT_SCHEMA,
    },
    PublishedSchema {
        name: "cryptosec-ai-review",
        version: "1.0.0",
        file: CRYPTOSEC_AI_REVIEW_SCHEMA_FILE,
        content: CRYPTOSEC_AI_REVIEW_SCHEMA,
    },
    PublishedSchema {
        name: "pcara-release-signature",
        version: "1.0.0",
        file: PCARA_RELEASE_SIGNATURE_SCHEMA_FILE,
        content: PCARA_RELEASE_SIGNATURE_SCHEMA,
    },
    PublishedSchema {
        name: "check-report",
        version: "1.0.0",
        file: CHECK_REPORT_SCHEMA_FILE,
        content: CHECK_REPORT_SCHEMA,
    },
];

/// The complete schema registry, including every embedded schema and its version.
pub fn published_schemas() -> &'static [PublishedSchema] {
    PUBLISHED_SCHEMAS
}

/// Write all embedded published schemas and the registry into `output_dir`.
pub fn write_schemas(output_dir: &Path) -> Result<Vec<PathBuf>, ExportError> {
    fs::create_dir_all(output_dir).map_err(|source| ExportError::Io {
        path: output_dir.to_path_buf(),
        source,
    })?;
    let mut paths = Vec::new();
    for schema in PUBLISHED_SCHEMAS {
        let path = output_dir.join(schema.file);
        write_bytes_file(&path, schema.content.as_bytes())?;
        paths.push(path);
    }
    let registry_path = output_dir.join(SCHEMA_REGISTRY_FILE);
    write_bytes_file(&registry_path, SCHEMA_REGISTRY_JSON.as_bytes())?;
    paths.push(registry_path);
    Ok(paths)
}

/// Validate an arbitrary JSON value against an embedded schema and return
/// actionable, path-qualified errors.
pub fn schema_errors(schema_text: &str, value: &Value) -> Result<Vec<String>, ExportError> {
    let schema: Value = serde_json::from_str(schema_text)
        .map_err(|error| ExportError::Schema(format!("schema is not valid JSON: {error}")))?;
    let validator = jsonschema::validator_for(&schema)
        .map_err(|error| ExportError::Schema(format!("schema does not compile: {error}")))?;
    Ok(validator
        .iter_errors(value)
        .map(|error| {
            let path = error.instance_path().to_string();
            if path.is_empty() {
                error.to_string()
            } else {
                format!("{path}: {error}")
            }
        })
        .collect())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArtifactKind {
    Snapshot,
    Graph,
}

impl ArtifactKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Snapshot => "project-snapshot",
            Self::Graph => "graph",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ValidationReport {
    pub artifact: ArtifactKind,
    pub errors: Vec<String>,
}

impl ValidationReport {
    pub fn is_valid(&self) -> bool {
        self.errors.is_empty()
    }
}

#[derive(Debug, Clone)]
pub struct PairValidationReport {
    pub snapshot: ValidationReport,
    pub graph: ValidationReport,
    pub cross_errors: Vec<String>,
}

impl PairValidationReport {
    pub fn is_valid(&self) -> bool {
        self.snapshot.is_valid() && self.graph.is_valid() && self.cross_errors.is_empty()
    }

    pub fn all_errors(&self) -> Vec<String> {
        let mut errors = Vec::new();
        for error in &self.snapshot.errors {
            errors.push(format!("snapshot: {error}"));
        }
        for error in &self.graph.errors {
            errors.push(format!("graph: {error}"));
        }
        for error in &self.cross_errors {
            errors.push(format!("cross-artifact: {error}"));
        }
        errors
    }
}

/// Validate a snapshot and graph together, including cross-artifact identity,
/// producer, graph digest and node coverage.
pub fn validate_export_pair(
    snapshot: &Value,
    graph: &Value,
) -> Result<PairValidationReport, ExportError> {
    let snapshot_report = validate_document(snapshot)?;
    let graph_report = validate_document(graph)?;
    let mut cross_errors = Vec::new();
    if snapshot_report.artifact != ArtifactKind::Snapshot {
        return Err(ExportError::Schema(
            "first document is not a project snapshot".to_string(),
        ));
    }
    if graph_report.artifact != ArtifactKind::Graph {
        return Err(ExportError::Schema(
            "second document is not a graph".to_string(),
        ));
    }
    if let (Some(snapshot_id), Some(graph_snapshot_id)) = (
        snapshot.get("snapshot_id").and_then(Value::as_str),
        graph.get("snapshot_id").and_then(Value::as_str),
    ) {
        if snapshot_id != graph_snapshot_id {
            cross_errors.push(format!(
                "graph snapshot_id {graph_snapshot_id} does not match snapshot {snapshot_id}"
            ));
        }
    }
    if snapshot.get("producer") != graph.get("producer") {
        cross_errors.push("graph producer does not match snapshot producer".to_string());
    }
    if let Some(expected_graph_hash) = snapshot
        .get("artifacts")
        .and_then(|artifacts| artifacts.get("graph_sha256"))
        .and_then(Value::as_str)
    {
        let bytes = canonical_json_bytes(graph)?;
        let actual = artifact_digest(&bytes);
        if expected_graph_hash != actual {
            cross_errors.push(format!(
                "snapshot artifacts.graph_sha256 is {expected_graph_hash}, but canonical graph digest is {actual}"
            ));
        }
    }
    let node_ids: BTreeSet<&str> = graph
        .get("nodes")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|node| node.get("node_id").and_then(Value::as_str))
        .collect();
    for file in snapshot
        .get("files")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(file_id) = file.get("file_id").and_then(Value::as_str) {
            if !node_ids.contains(file_id) {
                cross_errors.push(format!(
                    "graph is missing file node for snapshot file_id {file_id}"
                ));
            }
        }
    }
    for symbol in snapshot
        .get("symbols")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        if let Some(symbol_id) = symbol.get("symbol_id").and_then(Value::as_str) {
            if !node_ids.contains(symbol_id) {
                cross_errors.push(format!(
                    "graph is missing symbol node for snapshot symbol_id {symbol_id}"
                ));
            }
        }
    }
    Ok(PairValidationReport {
        snapshot: snapshot_report,
        graph: graph_report,
        cross_errors,
    })
}

#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error("I/O error for {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("cannot serialize export: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("cannot load embedded schema: {0}")]
    Schema(String),
    #[error("output directory is a file: {0}")]
    OutputIsFile(PathBuf),
    #[error("output directory is not empty: {0} (use --force to overwrite)")]
    OutputExists(PathBuf),
    #[error("refusing to write invalid {artifact}: {}", errors.join("; "))]
    InvalidArtifact {
        artifact: &'static str,
        errors: Vec<String>,
    },
}

/// Write `snapshot.json` and `graph.json` into `output_dir`.
pub fn write_scan_output(
    output_dir: &Path,
    snapshot: &Snapshot,
    graph: &Graph,
    force: bool,
) -> Result<(PathBuf, PathBuf), ExportError> {
    let snapshot_value = serde_json::to_value(snapshot)?;
    let graph_value = serde_json::to_value(graph)?;
    if graph.snapshot_id != snapshot.snapshot_id {
        return Err(ExportError::InvalidArtifact {
            artifact: "graph",
            errors: vec![format!(
                "graph snapshot_id {} does not match snapshot {}",
                graph.snapshot_id, snapshot.snapshot_id
            )],
        });
    }
    let pair_report = validate_export_pair(&snapshot_value, &graph_value)?;
    if !pair_report.is_valid() {
        return Err(ExportError::InvalidArtifact {
            artifact: "export",
            errors: pair_report.all_errors(),
        });
    }

    if output_dir.exists() {
        if !output_dir.is_dir() {
            return Err(ExportError::OutputIsFile(output_dir.to_path_buf()));
        }
        let not_empty = fs::read_dir(output_dir)
            .map_err(|source| ExportError::Io {
                path: output_dir.to_path_buf(),
                source,
            })?
            .next()
            .is_some();
        if not_empty && !force {
            return Err(ExportError::OutputExists(output_dir.to_path_buf()));
        }
    } else {
        fs::create_dir_all(output_dir).map_err(|source| ExportError::Io {
            path: output_dir.to_path_buf(),
            source,
        })?;
    }

    let snapshot_path = output_dir.join(SNAPSHOT_FILE);
    let graph_path = output_dir.join(GRAPH_FILE);
    write_json_atomic(&snapshot_path, snapshot)?;
    write_json_atomic(&graph_path, graph)?;
    Ok((snapshot_path, graph_path))
}

/// Paths written by [`write_check_output`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckOutputPaths {
    pub findings: PathBuf,
    pub sarif: PathBuf,
    pub report: PathBuf,
}

/// Validate and write the output of a `check` run into an existing output
/// directory: `findings.json` (a JSON array of `finding` 1.0.0 documents),
/// `findings.sarif` and `check.json` (the `check-report` document).
///
/// Nothing is written unless every document validates against its schema.
pub fn write_check_output(
    output_dir: &Path,
    findings: &[Value],
    report: &Value,
    sarif: &Value,
) -> Result<CheckOutputPaths, ExportError> {
    let mut errors = Vec::new();
    for (index, finding) in findings.iter().enumerate() {
        for error in schema_errors(FINDING_SCHEMA, finding)? {
            errors.push(format!("finding[{index}]: {error}"));
        }
    }
    if !errors.is_empty() {
        return Err(ExportError::InvalidArtifact {
            artifact: "findings",
            errors,
        });
    }
    let report_errors = schema_errors(CHECK_REPORT_SCHEMA, report)?;
    if !report_errors.is_empty() {
        return Err(ExportError::InvalidArtifact {
            artifact: "check-report",
            errors: report_errors,
        });
    }
    let paths = CheckOutputPaths {
        findings: output_dir.join(FINDINGS_FILE),
        sarif: output_dir.join(FINDINGS_SARIF_FILE),
        report: output_dir.join(CHECK_REPORT_FILE),
    };
    write_json_atomic(&paths.findings, &findings)?;
    write_json_atomic(&paths.sarif, sarif)?;
    write_json_atomic(&paths.report, report)?;
    Ok(paths)
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<(), ExportError> {
    let bytes = canonical_json_bytes(value)?;
    let temp = path.with_extension("json.tmp");
    fs::write(&temp, bytes).map_err(|source| ExportError::Io {
        path: temp.clone(),
        source,
    })?;
    fs::rename(&temp, path).map_err(|source| {
        let _ = fs::remove_file(&temp);
        ExportError::Io {
            path: path.to_path_buf(),
            source,
        }
    })
}

/// Canonical human-readable JSON: UTF-8, LF, two-space indent, sorted object
/// keys (via `serde_json::Value`'s ordered map), trailing LF.
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, ExportError> {
    let normalized = serde_json::to_value(value)?;
    let mut bytes = serde_json::to_vec_pretty(&normalized)?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub fn read_json(path: &Path) -> Result<Value, ExportError> {
    let bytes = fs::read(path).map_err(|source| ExportError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    serde_json::from_slice(&bytes).map_err(ExportError::from)
}

/// Validate a snapshot or graph document against its published schema and
/// internal references. The artifact kind is detected from required fields.
pub fn validate_document(value: &Value) -> Result<ValidationReport, ExportError> {
    let artifact = detect_artifact(value).ok_or_else(|| {
        ExportError::Schema(
            "document is neither a project snapshot (files/symbols) nor a graph (nodes/edges)"
                .to_string(),
        )
    })?;
    let (schema_text, name) = match artifact {
        ArtifactKind::Snapshot => (SNAPSHOT_SCHEMA, "project-snapshot.schema.json"),
        ArtifactKind::Graph => (GRAPH_SCHEMA, "graph.schema.json"),
    };
    let schema: Value = serde_json::from_str(schema_text)
        .map_err(|error| ExportError::Schema(format!("{name}: {error}")))?;
    let validator = jsonschema::validator_for(&schema)
        .map_err(|error| ExportError::Schema(format!("{name}: {error}")))?;

    let mut errors: Vec<String> = validator
        .iter_errors(value)
        .map(|error| {
            let path = error.instance_path().to_string();
            if path.is_empty() {
                error.to_string()
            } else {
                format!("{path}: {error}")
            }
        })
        .collect();

    match artifact {
        ArtifactKind::Snapshot => validate_snapshot_internal(value, &mut errors),
        ArtifactKind::Graph => validate_graph_internal(value, &mut errors),
    }

    Ok(ValidationReport { artifact, errors })
}

pub fn detect_artifact(value: &Value) -> Option<ArtifactKind> {
    let object = value.as_object()?;
    if object.contains_key("files") && object.contains_key("symbols") {
        Some(ArtifactKind::Snapshot)
    } else if object.contains_key("nodes") && object.contains_key("edges") {
        Some(ArtifactKind::Graph)
    } else {
        None
    }
}

/// Check that every embedded schema parses and compiles as JSON Schema and
/// that the registry lists exactly the published schema files and versions.
pub fn schemas_well_formed() -> Result<(), String> {
    for schema in PUBLISHED_SCHEMAS {
        let parsed: Value = serde_json::from_str(schema.content)
            .map_err(|error| format!("{} is not valid JSON: {error}", schema.file))?;
        jsonschema::validator_for(&parsed)
            .map_err(|error| format!("{} is not a valid schema: {error}", schema.file))?;
    }
    let registry: Value = serde_json::from_str(SCHEMA_REGISTRY_JSON)
        .map_err(|error| format!("registry is not valid JSON: {error}"))?;
    let entries = registry
        .get("schemas")
        .and_then(Value::as_array)
        .ok_or_else(|| "registry is missing schemas array".to_string())?;
    for schema in PUBLISHED_SCHEMAS {
        let found = entries.iter().find(|entry| {
            entry.get("file").and_then(Value::as_str) == Some(schema.file)
                && entry.get("name").and_then(Value::as_str) == Some(schema.name)
                && entry.get("version").and_then(Value::as_str) == Some(schema.version)
        });
        if found.is_none() {
            return Err(format!(
                "registry is missing {} {} ({})",
                schema.name, schema.version, schema.file
            ));
        }
    }
    if entries.len() != PUBLISHED_SCHEMAS.len() {
        return Err(format!(
            "registry has {} entries but {} schemas are embedded",
            entries.len(),
            PUBLISHED_SCHEMAS.len()
        ));
    }
    Ok(())
}

fn validate_snapshot_internal(value: &Value, errors: &mut Vec<String>) {
    let files = value
        .get("files")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let symbols = value
        .get("symbols")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let imports = value
        .get("imports")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let references = value
        .get("references")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let bridges = value
        .get("bridges")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let packages = value
        .get("packages")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    let file_ids: BTreeSet<&str> = files
        .iter()
        .filter_map(|file| file.get("file_id").and_then(Value::as_str))
        .collect();
    let symbol_ids: BTreeSet<&str> = symbols
        .iter()
        .filter_map(|symbol| symbol.get("symbol_id").and_then(Value::as_str))
        .collect();
    let file_sizes: BTreeMap<&str, u64> = files
        .iter()
        .filter_map(|file| {
            Some((
                file.get("file_id")?.as_str()?,
                file.get("size_bytes")?.as_u64()?,
            ))
        })
        .collect();
    let file_paths: BTreeMap<&str, &str> = files
        .iter()
        .filter_map(|file| Some((file.get("file_id")?.as_str()?, file.get("path")?.as_str()?)))
        .collect();
    let file_id_by_path: BTreeMap<&str, &str> = file_paths
        .iter()
        .map(|(file_id, path)| (*path, *file_id))
        .collect();

    check_unique(&files, "file_id", "file", errors);
    check_unique(&symbols, "symbol_id", "symbol", errors);
    check_unique(&imports, "dependency_id", "dependency", errors);
    check_unique(&references, "reference_id", "reference", errors);
    check_unique(&bridges, "bridge_id", "bridge", errors);
    check_unique(&packages, "package_id", "package", errors);

    check_date_time(value.get("created_at"), "created_at", errors);
    if let (Some(profile), Some(policy_profile)) = (
        value.get("profile").and_then(Value::as_str),
        value
            .get("policy")
            .and_then(|policy| policy.get("profile_id"))
            .and_then(Value::as_str),
    ) {
        if profile != policy_profile {
            errors.push(format!(
                "profile {profile:?} does not match policy.profile_id {policy_profile:?}"
            ));
        }
    }

    for file in &files {
        let file_id = file.get("file_id").and_then(Value::as_str);
        let file_size = file_id.and_then(|id| file_sizes.get(id)).copied();
        if let Some(path) = file.get("path").and_then(Value::as_str) {
            check_relative_path(path, "file path", errors);
        }
        if let Some(issues) = file.get("parse_errors").and_then(Value::as_array) {
            for issue in issues {
                check_range(issue, "parse issue", file_size, errors);
            }
        }
    }
    for symbol in &symbols {
        let file_size = symbol
            .get("file_id")
            .and_then(Value::as_str)
            .and_then(|id| file_sizes.get(id))
            .copied();
        check_range(symbol, "symbol", file_size, errors);
        if let Some(file_id) = symbol.get("file_id").and_then(Value::as_str) {
            if !file_ids.contains(file_id) {
                errors.push(format!("symbol references unknown file_id: {file_id}"));
            }
        }
        if let Some(parent) = symbol.get("parent_symbol_id").and_then(Value::as_str) {
            if !symbol_ids.contains(parent) {
                errors.push(format!(
                    "symbol references unknown parent_symbol_id: {parent}"
                ));
            }
        }
    }
    for dependency in &imports {
        let file_size = dependency
            .get("source_file_id")
            .and_then(Value::as_str)
            .and_then(|id| file_sizes.get(id))
            .copied();
        check_range(dependency, "dependency", file_size, errors);
        if let Some(file_id) = dependency.get("source_file_id").and_then(Value::as_str) {
            if !file_ids.contains(file_id) {
                errors.push(format!(
                    "dependency references unknown source_file_id: {file_id}"
                ));
            }
        }
        if let Some(file_id) = dependency.get("target_file_id").and_then(Value::as_str) {
            if !file_ids.contains(file_id) {
                errors.push(format!(
                    "dependency references unknown target_file_id: {file_id}"
                ));
            }
        }
        if dependency.get("resolution").and_then(Value::as_str) == Some("resolved")
            && !dependency
                .get("target_file_id")
                .is_some_and(Value::is_string)
        {
            errors.push("resolved dependency is missing target_file_id".to_string());
        }
        if let Some(bindings) = dependency.get("bindings").and_then(Value::as_array) {
            for binding in bindings {
                if let Some(target_file) = binding.get("target_file_id").and_then(Value::as_str) {
                    if !file_ids.contains(target_file) {
                        errors.push(format!(
                            "import binding references unknown target_file_id: {target_file}"
                        ));
                    }
                }
                if let Some(target_symbol) = binding.get("target_symbol_id").and_then(Value::as_str)
                {
                    if !symbol_ids.contains(target_symbol) {
                        errors.push(format!(
                            "import binding references unknown target_symbol_id: {target_symbol}"
                        ));
                    }
                }
            }
        }
    }
    for reference in &references {
        let file_size = reference
            .get("file_id")
            .and_then(Value::as_str)
            .and_then(|id| file_sizes.get(id))
            .copied();
        check_range(reference, "reference", file_size, errors);
        if let Some(file_id) = reference.get("file_id").and_then(Value::as_str) {
            if !file_ids.contains(file_id) {
                errors.push(format!("reference references unknown file_id: {file_id}"));
            }
        }
        if let Some(symbol_id) = reference.get("from_symbol_id").and_then(Value::as_str) {
            if !symbol_ids.contains(symbol_id) {
                errors.push(format!(
                    "reference references unknown from_symbol_id: {symbol_id}"
                ));
            }
        }
        if let Some(symbol_id) = reference.get("target_symbol_id").and_then(Value::as_str) {
            if !symbol_ids.contains(symbol_id) {
                errors.push(format!(
                    "reference references unknown target_symbol_id: {symbol_id}"
                ));
            }
        }
        if reference.get("resolution").and_then(Value::as_str) == Some("resolved")
            && !reference
                .get("target_symbol_id")
                .is_some_and(Value::is_string)
        {
            errors.push("resolved reference is missing target_symbol_id".to_string());
        }
    }
    for bridge in &bridges {
        for side in ["source", "target"] {
            let Some(endpoint) = bridge.get(side) else {
                continue;
            };
            let file_id = endpoint.get("file_id").and_then(Value::as_str);
            let file_path = endpoint.get("file_path").and_then(Value::as_str);
            if let Some(file_id) = file_id {
                if !file_ids.contains(file_id) {
                    errors.push(format!(
                        "bridge {side} references unknown file_id: {file_id}"
                    ));
                }
                if let (Some(expected_path), Some(actual_path)) =
                    (file_paths.get(file_id).copied(), file_path)
                {
                    if expected_path != actual_path {
                        errors.push(format!(
                            "bridge {side} file_path {actual_path:?} does not match file_id path {expected_path:?}"
                        ));
                    }
                }
            }
            if let Some(file_path) = file_path {
                if let Some(expected_id) = file_id_by_path.get(file_path) {
                    if file_id != Some(*expected_id) {
                        errors.push(format!(
                            "bridge {side} file_path {file_path:?} has mismatched file_id"
                        ));
                    }
                }
            }
            if let Some(symbol_id) = endpoint.get("symbol_id").and_then(Value::as_str) {
                if !symbol_ids.contains(symbol_id) {
                    errors.push(format!(
                        "bridge {side} references unknown symbol_id: {symbol_id}"
                    ));
                }
            }
            check_range(endpoint, &format!("bridge {side}"), None, errors);
        }
        let evidence = bridge.get("evidence").and_then(Value::as_array);
        if evidence.is_none_or(|items| items.is_empty()) {
            errors.push("bridge has no evidence".to_string());
        }
        if let Some(evidence) = evidence {
            for item in evidence {
                check_range(item, "bridge evidence", None, errors);
                if let Some(file_path) = item.get("file_path").and_then(Value::as_str) {
                    check_relative_path(file_path, "bridge evidence path", errors);
                    if !file_id_by_path.contains_key(file_path) {
                        errors.push(format!(
                            "bridge evidence references unknown file path: {file_path}"
                        ));
                    }
                }
            }
        }
    }

    let package_ids: BTreeSet<&str> = packages
        .iter()
        .filter_map(|package| package.get("package_id").and_then(Value::as_str))
        .collect();
    for package in &packages {
        for (field, label) in [("manifest_path", "manifest path"), ("root", "package root")] {
            if let Some(path) = package.get(field).and_then(Value::as_str) {
                check_relative_path(path, label, errors);
            }
        }
        if let Some(file_id) = package.get("manifest_file_id").and_then(Value::as_str) {
            if !file_ids.contains(file_id) {
                errors.push(format!(
                    "package references unknown manifest_file_id: {file_id}"
                ));
            }
        }
        let dependencies = package
            .get("dependencies")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        for dependency in dependencies {
            let target = dependency.get("target_package_id").and_then(Value::as_str);
            if let Some(target) = target {
                if !package_ids.contains(target) {
                    errors.push(format!(
                        "package dependency references unknown target_package_id: {target}"
                    ));
                }
            }
            let resolved = dependency.get("resolution").and_then(Value::as_str) == Some("resolved");
            if resolved != target.is_some() {
                errors.push(
                    "package dependency is resolved exactly when it has a target_package_id"
                        .to_string(),
                );
            }
        }
    }

    if let Ok(snapshot) = serde_json::from_value::<Snapshot>(value.clone()) {
        let expected = compute_snapshot_id(
            &snapshot.files,
            &snapshot.profile,
            &snapshot.policy,
            &snapshot.languages,
        );
        if expected != snapshot.snapshot_id {
            errors.push(format!(
                "snapshot_id does not match files, policy and parser versions: expected {expected}, found {}",
                snapshot.snapshot_id
            ));
        }
        let expected_exclusions = compute_exclusions_sha256(&snapshot.exclusions);
        if expected_exclusions != snapshot.policy.exclusions_sha256 {
            errors.push(format!(
                "policy.exclusions_sha256 does not match exclusions: expected {expected_exclusions}, found {}",
                snapshot.policy.exclusions_sha256
            ));
        }
        let expected_manifest = compute_file_manifest_sha256(&snapshot.files);
        if expected_manifest != snapshot.artifacts.file_manifest_sha256 {
            errors.push(format!(
                "artifacts.file_manifest_sha256 does not match file manifest: expected {expected_manifest}, found {}",
                snapshot.artifacts.file_manifest_sha256
            ));
        }
        if snapshot.artifacts.graph_sha256 == format!("sha256:{}", "0".repeat(64)) {
            errors.push("artifacts.graph_sha256 is a placeholder".to_string());
        }
        let parsed = snapshot
            .files
            .iter()
            .filter(|file| file.parse_status == ParseStatus::Parsed)
            .count();
        let failed = snapshot
            .files
            .iter()
            .filter(|file| file.parse_status == ParseStatus::Failed)
            .count();
        let partial = snapshot
            .files
            .iter()
            .filter(|file| file.parse_status == ParseStatus::Partial)
            .count();
        let expected_completeness = if failed > 0 && parsed == 0 {
            Completeness::Failed
        } else if failed > 0 || partial > 0 {
            Completeness::Partial
        } else {
            Completeness::Complete
        };
        if snapshot.inventory.completeness != expected_completeness {
            errors.push(format!(
                "inventory.completeness is {}, expected {}",
                snapshot.inventory.completeness.as_str(),
                expected_completeness.as_str()
            ));
        }
        for language in &snapshot.languages {
            if let Some(metadata) = snapshot
                .analysis
                .parser_versions
                .iter()
                .find(|item| item.language_id == language.language_id)
            {
                if metadata.grammar != language.grammar.name
                    || metadata.grammar_version != language.grammar.version
                {
                    errors.push(format!(
                        "analysis parser metadata for {} does not match language grammar",
                        language.language_id
                    ));
                }
            } else {
                errors.push(format!(
                    "analysis.parser_versions is missing language {}",
                    language.language_id
                ));
            }
        }
        for bridge in &snapshot.bridges {
            if bridge.state == BridgeState::Confirmed && bridge.evidence.len() < 2 {
                errors.push(format!(
                    "confirmed bridge {} needs at least two independent evidence records",
                    bridge.bridge_id
                ));
            }
        }
        let inventory = &snapshot.inventory;
        let checks = [
            ("file_count", inventory.file_count, snapshot.files.len()),
            (
                "analyzed_file_count",
                inventory.analyzed_file_count,
                snapshot
                    .files
                    .iter()
                    .filter(|file| file.parse_status != ParseStatus::Skipped)
                    .count(),
            ),
            (
                "symbol_count",
                inventory.symbol_count,
                snapshot.symbols.len(),
            ),
            (
                "import_count",
                inventory.import_count,
                snapshot.imports.len(),
            ),
            (
                "reference_count",
                inventory.reference_count,
                snapshot.references.len(),
            ),
        ];
        for (name, recorded, actual) in checks {
            if recorded != actual as u64 {
                errors.push(format!(
                    "inventory.{name} is {recorded}, but the document contains {actual}"
                ));
            }
        }
        let language_ids: Vec<&str> = snapshot
            .languages
            .iter()
            .map(|language| language.language_id.as_str())
            .collect();
        let recorded: Vec<&str> = inventory.language_ids.iter().map(String::as_str).collect();
        if language_ids != recorded {
            errors.push(
                "inventory.language_ids does not match the languages array order/content"
                    .to_string(),
            );
        }
    }
}

fn validate_graph_internal(value: &Value, errors: &mut Vec<String>) {
    let nodes = value
        .get("nodes")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let edges = value
        .get("edges")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let node_ids: BTreeSet<&str> = nodes
        .iter()
        .filter_map(|node| node.get("node_id").and_then(Value::as_str))
        .collect();

    check_unique(&nodes, "node_id", "graph node", errors);
    check_unique(&edges, "edge_id", "graph edge", errors);

    for node in &nodes {
        if let Some(path) = node.get("path").and_then(Value::as_str) {
            check_relative_path(path, "graph node path", errors);
        }
    }
    for edge in &edges {
        let source = edge.get("source").and_then(Value::as_str).unwrap_or("");
        let target = edge.get("target").and_then(Value::as_str).unwrap_or("");
        let edge_id = edge.get("edge_id").and_then(Value::as_str).unwrap_or("");
        if !node_ids.contains(source) {
            errors.push(format!("edge references unknown source node: {source}"));
        }
        if !node_ids.contains(target) {
            errors.push(format!("edge references unknown target node: {target}"));
        }
        if edge
            .get("evidence")
            .and_then(Value::as_array)
            .is_none_or(|evidence| evidence.is_empty())
        {
            errors.push(format!("edge {edge_id} has no evidence"));
        }
    }
}

fn check_date_time(value: Option<&Value>, label: &str, errors: &mut Vec<String>) {
    let Some(text) = value.and_then(Value::as_str) else {
        errors.push(format!("{label} is missing or not a string"));
        return;
    };
    if time::OffsetDateTime::parse(text, &time::format_description::well_known::Rfc3339).is_err() {
        errors.push(format!("{label} is not a valid RFC 3339 date-time: {text}"));
    }
}

fn check_range(item: &Value, label: &str, file_size: Option<u64>, errors: &mut Vec<String>) {
    let Some(range) = item.get("range") else {
        errors.push(format!("{label} has no range"));
        return;
    };
    let start_line = range.get("start_line").and_then(Value::as_u64);
    let start_column = range.get("start_column").and_then(Value::as_u64);
    let end_line = range.get("end_line").and_then(Value::as_u64);
    let end_column = range.get("end_column").and_then(Value::as_u64);
    let start_byte = range.get("start_byte").and_then(Value::as_u64);
    let end_byte = range.get("end_byte").and_then(Value::as_u64);
    if start_line.is_some_and(|value| value == 0)
        || end_line.is_some_and(|value| value == 0)
        || start_column.is_some_and(|value| value == 0)
        || end_column.is_some_and(|value| value == 0)
    {
        errors.push(format!(
            "{label} range lines and columns must be 1-based positive values"
        ));
    }
    match (start_line, end_line) {
        (Some(start), Some(end)) if start > end => {
            errors.push(format!(
                "{label} range ends before it starts: {start} > {end}"
            ));
        }
        (Some(start), Some(end))
            if start == end
                && start_column
                    .zip(end_column)
                    .is_some_and(|(start_col, end_col)| start_col > end_col) =>
        {
            errors.push(format!(
                "{label} range has an end column before its start column: {start}:{start_column:?} > {end}:{end_column:?}"
            ));
        }
        _ => {}
    }
    if start_byte
        .zip(end_byte)
        .is_some_and(|(start, end)| start > end)
    {
        errors.push(format!(
            "{label} range has an end byte before its start byte: {start_byte:?} > {end_byte:?}"
        ));
    }
    if let (Some(size), Some(end)) = (file_size, end_byte) {
        if end > size {
            errors.push(format!(
                "{label} range end_byte {end} exceeds file size {size}"
            ));
        }
    }
    if let (Some(start_line), Some(start_column), Some(start_byte)) =
        (start_line, start_column, start_byte)
    {
        if start_line == 1 && start_column > start_byte + 1 {
            errors.push(format!(
                "{label} range start_column {start_column} exceeds first-line byte length"
            ));
        }
    }
}

fn check_unique(items: &[Value], field: &str, label: &str, errors: &mut Vec<String>) {
    let mut seen = BTreeSet::new();
    for item in items {
        if let Some(id) = item.get(field).and_then(Value::as_str) {
            if !seen.insert(id) {
                errors.push(format!("duplicate {label} {field}: {id}"));
            }
        }
    }
}

fn check_relative_path(path: &str, label: &str, errors: &mut Vec<String>) {
    if path.starts_with('/') || path.contains('\\') || path.split('/').any(|part| part == "..") {
        errors.push(format!(
            "{label} is not a repository-relative POSIX path: {path}"
        ));
    }
}

/// Write arbitrary export bytes atomically into an existing/created path.
pub fn write_bytes_file(path: &Path, bytes: &[u8]) -> Result<(), ExportError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|source| ExportError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
        }
    }
    let temp = path.with_extension("tmp");
    fs::write(&temp, bytes).map_err(|source| ExportError::Io {
        path: temp.clone(),
        source,
    })?;
    fs::rename(&temp, path).map_err(|source| {
        let _ = fs::remove_file(&temp);
        ExportError::Io {
            path: path.to_path_buf(),
            source,
        }
    })
}

fn jsonl_line<T: Serialize>(value: &T) -> Result<String, ExportError> {
    let mut line = serde_json::to_string(value)?;
    line.push('\n');
    Ok(line)
}

/// Export a snapshot as versioned JSONL collections. Each line is a complete
/// JSON object with a `type` discriminator and `data` payload.
pub fn snapshot_to_jsonl(snapshot: &Value) -> Result<String, ExportError> {
    let header = serde_json::json!({
        "type": "header",
        "artifact": "project-snapshot",
        "schema_version": snapshot.get("schema_version"),
        "snapshot_id": snapshot.get("snapshot_id"),
        "producer": snapshot.get("producer"),
    });
    let mut output = jsonl_line(&header)?;
    for (field, record_type) in [
        ("files", "file"),
        ("symbols", "symbol"),
        ("imports", "import"),
        ("references", "reference"),
        ("bridges", "bridge"),
        ("languages", "language"),
        ("diagnostics", "diagnostic"),
        ("exclusions", "exclusion"),
    ] {
        if let Some(items) = snapshot.get(field).and_then(Value::as_array) {
            for item in items {
                let line = serde_json::json!({"type": record_type, "data": item});
                output.push_str(&jsonl_line(&line)?);
            }
        }
    }
    if let Some(limitations) = snapshot.get("limitations").and_then(Value::as_array) {
        for item in limitations {
            let line = serde_json::json!({"type": "limitation", "data": item});
            output.push_str(&jsonl_line(&line)?);
        }
    }
    Ok(output)
}

/// Export a graph as versioned JSONL records (header, node, edge).
pub fn graph_to_jsonl(graph: &Value) -> Result<String, ExportError> {
    let header = serde_json::json!({
        "type": "header",
        "artifact": "graph",
        "schema_version": graph.get("schema_version"),
        "snapshot_id": graph.get("snapshot_id"),
        "producer": graph.get("producer"),
    });
    let mut output = jsonl_line(&header)?;
    if let Some(nodes) = graph.get("nodes").and_then(Value::as_array) {
        for node in nodes {
            let line = serde_json::json!({"type": "node", "data": node});
            output.push_str(&jsonl_line(&line)?);
        }
    }
    if let Some(edges) = graph.get("edges").and_then(Value::as_array) {
        for edge in edges {
            let line = serde_json::json!({"type": "edge", "data": edge});
            output.push_str(&jsonl_line(&line)?);
        }
    }
    Ok(output)
}

fn dot_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

/// Deterministic Graphviz DOT export of a graph.
pub fn graph_to_dot(graph: &Value) -> String {
    let snapshot_id = graph
        .get("snapshot_id")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let mut output = String::new();
    output.push_str("digraph pcara {\n");
    output.push_str("  rankdir=LR;\n");
    output.push_str(&format!(
        "  graph [label=\"PCARA graph {}\", labelloc=t];\n",
        dot_escape(snapshot_id)
    ));
    output.push_str("  node [shape=box, fontname=\"monospace\"];\n");
    if let Some(nodes) = graph.get("nodes").and_then(Value::as_array) {
        for node in nodes {
            let id = node.get("node_id").and_then(Value::as_str).unwrap_or("");
            let label = node.get("label").and_then(Value::as_str).unwrap_or("");
            let kind = node.get("kind").and_then(Value::as_str).unwrap_or("");
            output.push_str(&format!(
                "  \"{}\" [label=\"{}\", kind=\"{}\"];\n",
                dot_escape(id),
                dot_escape(label),
                dot_escape(kind)
            ));
        }
    }
    if let Some(edges) = graph.get("edges").and_then(Value::as_array) {
        for edge in edges {
            let source = edge.get("source").and_then(Value::as_str).unwrap_or("");
            let target = edge.get("target").and_then(Value::as_str).unwrap_or("");
            let kind = edge.get("kind").and_then(Value::as_str).unwrap_or("");
            let confidence = edge.get("confidence").and_then(Value::as_str).unwrap_or("");
            let resolution = edge.get("resolution").and_then(Value::as_str).unwrap_or("");
            output.push_str(&format!(
                "  \"{}\" -> \"{}\" [label=\"{}\", confidence=\"{}\", resolution=\"{}\"];\n",
                dot_escape(source),
                dot_escape(target),
                dot_escape(kind),
                dot_escape(confidence),
                dot_escape(resolution)
            ));
        }
    }
    output.push_str("}\n");
    output
}

/// Deterministic GraphML XML export of a graph.
pub fn graph_to_graphml(graph: &Value) -> String {
    let mut output = String::new();
    output.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    output.push_str("<graphml xmlns=\"http://graphml.graphdrawing.org/xmlns\">\n");
    output
        .push_str("  <key id=\"label\" for=\"node\" attr.name=\"label\" attr.type=\"string\"/>\n");
    output.push_str("  <key id=\"kind\" for=\"all\" attr.name=\"kind\" attr.type=\"string\"/>\n");
    output.push_str("  <key id=\"path\" for=\"node\" attr.name=\"path\" attr.type=\"string\"/>\n");
    output.push_str(
        "  <key id=\"language\" for=\"node\" attr.name=\"language\" attr.type=\"string\"/>\n",
    );
    output.push_str(
        "  <key id=\"confidence\" for=\"edge\" attr.name=\"confidence\" attr.type=\"string\"/>\n",
    );
    output.push_str(
        "  <key id=\"resolution\" for=\"edge\" attr.name=\"resolution\" attr.type=\"string\"/>\n",
    );
    if let Some(snapshot_id) = graph.get("snapshot_id").and_then(Value::as_str) {
        output.push_str(&format!(
            "  <graph id=\"pcara\" edgedefault=\"directed\" data-snapshot-id=\"{}\">\n",
            xml_escape(snapshot_id)
        ));
    } else {
        output.push_str("  <graph id=\"pcara\" edgedefault=\"directed\">\n");
    }
    if let Some(nodes) = graph.get("nodes").and_then(Value::as_array) {
        for node in nodes {
            let id = node.get("node_id").and_then(Value::as_str).unwrap_or("");
            let label = node.get("label").and_then(Value::as_str).unwrap_or("");
            let kind = node.get("kind").and_then(Value::as_str).unwrap_or("");
            output.push_str(&format!("    <node id=\"{}\">\n", xml_escape(id)));
            output.push_str(&format!(
                "      <data key=\"label\">{}</data>\n",
                xml_escape(label)
            ));
            output.push_str(&format!(
                "      <data key=\"kind\">{}</data>\n",
                xml_escape(kind)
            ));
            if let Some(path) = node.get("path").and_then(Value::as_str) {
                output.push_str(&format!(
                    "      <data key=\"path\">{}</data>\n",
                    xml_escape(path)
                ));
            }
            if let Some(language) = node.get("language").and_then(Value::as_str) {
                output.push_str(&format!(
                    "      <data key=\"language\">{}</data>\n",
                    xml_escape(language)
                ));
            }
            output.push_str("    </node>\n");
        }
    }
    if let Some(edges) = graph.get("edges").and_then(Value::as_array) {
        for edge in edges {
            let id = edge.get("edge_id").and_then(Value::as_str).unwrap_or("");
            let source = edge.get("source").and_then(Value::as_str).unwrap_or("");
            let target = edge.get("target").and_then(Value::as_str).unwrap_or("");
            let kind = edge.get("kind").and_then(Value::as_str).unwrap_or("");
            let confidence = edge.get("confidence").and_then(Value::as_str).unwrap_or("");
            let resolution = edge.get("resolution").and_then(Value::as_str).unwrap_or("");
            output.push_str(&format!(
                "    <edge id=\"{}\" source=\"{}\" target=\"{}\">\n",
                xml_escape(id),
                xml_escape(source),
                xml_escape(target)
            ));
            output.push_str(&format!(
                "      <data key=\"kind\">{}</data>\n",
                xml_escape(kind)
            ));
            output.push_str(&format!(
                "      <data key=\"confidence\">{}</data>\n",
                xml_escape(confidence)
            ));
            output.push_str(&format!(
                "      <data key=\"resolution\">{}</data>\n",
                xml_escape(resolution)
            ));
            output.push_str("    </edge>\n");
        }
    }
    output.push_str("  </graph>\n");
    output.push_str("</graphml>\n");
    output
}

/// Human-readable Markdown report derived from snapshot and optional graph.
pub fn snapshot_report_markdown(snapshot: &Value, graph: Option<&Value>) -> String {
    let snapshot_id = snapshot
        .get("snapshot_id")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let schema_version = snapshot
        .get("schema_version")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let mut output = String::new();
    output.push_str("# PCARA Repository Analysis Report\n\n");
    output.push_str(&format!("- **Snapshot:** `{snapshot_id}`\n"));
    output.push_str(&format!("- **Schema version:** {schema_version}\n"));
    if let Some(producer) = snapshot.get("producer") {
        let product = producer
            .get("product")
            .and_then(Value::as_str)
            .unwrap_or("");
        let product_version = producer
            .get("product_version")
            .and_then(Value::as_str)
            .unwrap_or("");
        let engine_version = producer
            .get("engine_version")
            .and_then(Value::as_str)
            .unwrap_or("");
        output.push_str(&format!(
            "- **Producer:** {product} {product_version} (engine {engine_version})\n"
        ));
    }
    if let Some(repository) = snapshot.get("repository") {
        let root_name = repository
            .get("root_name")
            .and_then(Value::as_str)
            .unwrap_or("unknown");
        output.push_str(&format!("- **Repository:** {root_name}\n"));
        if let Some(commit) = repository.get("commit_sha").and_then(Value::as_str) {
            output.push_str(&format!("- **Commit:** `{commit}`\n"));
        }
        if let Some(origin) = repository.get("origin").and_then(Value::as_str) {
            output.push_str(&format!("- **Origin:** {origin}\n"));
        }
    }
    if let Some(profile) = snapshot.get("profile").and_then(Value::as_str) {
        output.push_str(&format!("- **Profile:** {profile}\n"));
    }
    if let Some(inventory) = snapshot.get("inventory") {
        let count = |name: &str| {
            inventory
                .get(name)
                .and_then(Value::as_u64)
                .map(|value| value.to_string())
                .unwrap_or_else(|| "0".to_string())
        };
        output.push_str(&format!(
            "- **Completeness:** {}\n",
            inventory
                .get("completeness")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
        ));
        output.push_str(&format!(
            "- **Inventory:** {} files ({} analysed), {} symbols, {} imports, {} references\n",
            count("file_count"),
            count("analyzed_file_count"),
            count("symbol_count"),
            count("import_count"),
            count("reference_count")
        ));
    }
    output.push_str("\n## Languages\n\n");
    output.push_str("| Language | Files | Syntax | Symbols | Imports | References | Call graph | Data flow | Bridges |\n");
    output.push_str("|---|---:|---|---|---|---|---|---|---|\n");
    if let Some(languages) = snapshot.get("languages").and_then(Value::as_array) {
        for language in languages {
            let status = |id: &str| {
                language
                    .get("capabilities")
                    .and_then(Value::as_array)
                    .and_then(|items| {
                        items
                            .iter()
                            .find(|item| item.get("id").and_then(Value::as_str) == Some(id))
                    })
                    .and_then(|item| item.get("status").and_then(Value::as_str))
                    .unwrap_or("unsupported")
            };
            output.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                language
                    .get("display_name")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown"),
                language
                    .get("file_count")
                    .and_then(Value::as_u64)
                    .unwrap_or(0),
                status("syntax"),
                status("symbols"),
                status("imports"),
                status("references"),
                status("call-graph"),
                status("data-flow"),
                status("bridge-extraction")
            ));
        }
    }
    if let Some(bridges) = snapshot.get("bridges").and_then(Value::as_array) {
        output.push_str("\n## Cross-language bridges\n\n");
        if bridges.is_empty() {
            output.push_str("No evidence-backed bridges were found.\n");
        } else {
            output.push_str("| State | Kind | Source | Target | Method | Path |\n");
            output.push_str("|---|---|---|---|---|---|\n");
            for bridge in bridges {
                let endpoint = |side: &str, field: &str| {
                    bridge
                        .get(side)
                        .and_then(|item| item.get(field))
                        .and_then(Value::as_str)
                        .unwrap_or("")
                };
                output.push_str(&format!(
                    "| {} | {} | {} | {} | {} | `{}` |\n",
                    bridge.get("state").and_then(Value::as_str).unwrap_or(""),
                    bridge.get("kind").and_then(Value::as_str).unwrap_or(""),
                    endpoint("source", "file_path"),
                    endpoint("target", "file_path"),
                    endpoint("source", "method"),
                    endpoint("source", "target")
                ));
            }
        }
    }
    if let Some(graph) = graph {
        output.push_str("\n## Graph\n\n");
        output.push_str(&format!(
            "- **Nodes:** {}\n",
            graph
                .get("nodes")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0)
        ));
        output.push_str(&format!(
            "- **Edges:** {}\n",
            graph
                .get("edges")
                .and_then(Value::as_array)
                .map(Vec::len)
                .unwrap_or(0)
        ));
    }
    if let Some(limitations) = snapshot.get("limitations").and_then(Value::as_array) {
        output.push_str("\n## Limitations\n\n");
        for limitation in limitations {
            if let Some(text) = limitation.as_str() {
                output.push_str(&format!("- {text}\n"));
            }
        }
    }
    output
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDiffEntry {
    pub path: String,
    pub old_sha256: Option<String>,
    pub new_sha256: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolDiffEntry {
    pub symbol_id: String,
    pub qualified_name: String,
    pub file_path: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDiff {
    pub added: Vec<FileDiffEntry>,
    pub removed: Vec<FileDiffEntry>,
    pub modified: Vec<FileDiffEntry>,
    pub unchanged: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolDiff {
    pub added: Vec<SymbolDiffEntry>,
    pub removed: Vec<SymbolDiffEntry>,
    pub modified: Vec<SymbolDiffEntry>,
    pub unchanged: usize,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompareReport {
    pub snapshot_a: String,
    pub snapshot_b: String,
    pub changed: bool,
    pub files: FileDiff,
    pub symbols: SymbolDiff,
}

/// Compare two snapshots (file hash level plus semantic identity-level symbol
/// changes).
pub fn compare_snapshots(
    snapshot_a: &Value,
    snapshot_b: &Value,
) -> Result<CompareReport, ExportError> {
    for (label, value) in [("snapshot-a", snapshot_a), ("snapshot-b", snapshot_b)] {
        if detect_artifact(value) != Some(ArtifactKind::Snapshot) {
            return Err(ExportError::Schema(format!(
                "{label} is not a project snapshot"
            )));
        }
    }
    let snapshot_a_id = snapshot_a
        .get("snapshot_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let snapshot_b_id = snapshot_b
        .get("snapshot_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let files_by_path = |value: &Value| -> BTreeMap<String, Value> {
        value
            .get("files")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|file| Some((file.get("path")?.as_str()?.to_string(), file.clone())))
            .collect()
    };
    let files_a = files_by_path(snapshot_a);
    let files_b = files_by_path(snapshot_b);
    let mut file_diff = FileDiff {
        added: Vec::new(),
        removed: Vec::new(),
        modified: Vec::new(),
        unchanged: Vec::new(),
    };
    for (path, old) in &files_a {
        let old_sha = old
            .get("content_sha256")
            .and_then(Value::as_str)
            .map(str::to_string);
        match files_b.get(path) {
            None => file_diff.removed.push(FileDiffEntry {
                path: path.clone(),
                old_sha256: old_sha,
                new_sha256: None,
            }),
            Some(new) => {
                let new_sha = new
                    .get("content_sha256")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                if old_sha == new_sha {
                    file_diff.unchanged.push(path.clone());
                } else {
                    file_diff.modified.push(FileDiffEntry {
                        path: path.clone(),
                        old_sha256: old_sha,
                        new_sha256: new_sha,
                    });
                }
            }
        }
    }
    for (path, new) in &files_b {
        if !files_a.contains_key(path) {
            file_diff.added.push(FileDiffEntry {
                path: path.clone(),
                old_sha256: None,
                new_sha256: new
                    .get("content_sha256")
                    .and_then(Value::as_str)
                    .map(str::to_string),
            });
        }
    }
    let symbols_by_id = |value: &Value| -> BTreeMap<String, Value> {
        value
            .get("symbols")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|symbol| {
                Some((
                    symbol.get("symbol_id")?.as_str()?.to_string(),
                    symbol.clone(),
                ))
            })
            .collect()
    };
    let symbols_a = symbols_by_id(snapshot_a);
    let symbols_b = symbols_by_id(snapshot_b);
    let symbol_entry = |symbol: &Value, file_names: &BTreeMap<String, String>| SymbolDiffEntry {
        symbol_id: symbol
            .get("symbol_id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        qualified_name: symbol
            .get("qualified_name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        file_path: symbol
            .get("file_id")
            .and_then(Value::as_str)
            .and_then(|file_id| file_names.get(file_id))
            .cloned(),
    };
    let file_names = |value: &Value| -> BTreeMap<String, String> {
        value
            .get("files")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|file| {
                Some((
                    file.get("file_id")?.as_str()?.to_string(),
                    file.get("path")?.as_str()?.to_string(),
                ))
            })
            .collect()
    };
    let names_a = file_names(snapshot_a);
    let names_b = file_names(snapshot_b);
    let semantic = |symbol: &Value| {
        (
            symbol.get("kind").cloned(),
            symbol.get("name").cloned(),
            symbol.get("qualified_name").cloned(),
            symbol.get("signature").cloned(),
            symbol.get("exported").cloned(),
        )
    };
    let mut symbol_diff = SymbolDiff {
        added: Vec::new(),
        removed: Vec::new(),
        modified: Vec::new(),
        unchanged: 0,
    };
    for (id, old) in &symbols_a {
        match symbols_b.get(id) {
            None => symbol_diff.removed.push(symbol_entry(old, &names_a)),
            Some(new) if semantic(old) != semantic(new) => {
                symbol_diff.modified.push(symbol_entry(new, &names_b))
            }
            Some(_) => symbol_diff.unchanged += 1,
        }
    }
    for (id, new) in &symbols_b {
        if !symbols_a.contains_key(id) {
            symbol_diff.added.push(symbol_entry(new, &names_b));
        }
    }
    file_diff.added.sort_by(|a, b| a.path.cmp(&b.path));
    file_diff.removed.sort_by(|a, b| a.path.cmp(&b.path));
    file_diff.modified.sort_by(|a, b| a.path.cmp(&b.path));
    file_diff.unchanged.sort();
    symbol_diff
        .added
        .sort_by(|a, b| a.symbol_id.cmp(&b.symbol_id));
    symbol_diff
        .removed
        .sort_by(|a, b| a.symbol_id.cmp(&b.symbol_id));
    symbol_diff
        .modified
        .sort_by(|a, b| a.symbol_id.cmp(&b.symbol_id));
    let changed = !file_diff.added.is_empty()
        || !file_diff.removed.is_empty()
        || !file_diff.modified.is_empty()
        || !symbol_diff.added.is_empty()
        || !symbol_diff.removed.is_empty()
        || !symbol_diff.modified.is_empty();
    Ok(CompareReport {
        snapshot_a: snapshot_a_id,
        snapshot_b: snapshot_b_id,
        changed,
        files: file_diff,
        symbols: symbol_diff,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_schemas_load_and_are_valid_json_schema() {
        for published in PUBLISHED_SCHEMAS {
            let schema: Value = serde_json::from_str(published.content).expect("schema is JSON");
            jsonschema::validator_for(&schema).expect("schema is valid");
        }
        schemas_well_formed().expect("registry matches embedded schemas");
    }

    #[test]
    fn unknown_document_is_rejected() {
        let error = validate_document(&serde_json::json!({"hello": "world"}))
            .expect_err("unknown document must fail");
        assert!(error.to_string().contains("neither a project snapshot"));
    }

    const SNAPSHOT_GOLDEN: &str =
        include_str!("../../pcara-cli/tests/golden/python-basic.snapshot.json");

    fn snapshot_value() -> Value {
        serde_json::from_str(SNAPSHOT_GOLDEN).expect("golden snapshot is JSON")
    }

    fn assert_invalid(value: &Value, expected: &str) {
        let report = validate_document(value).expect("document kind is known");
        assert!(
            report.errors.iter().any(|error| error.contains(expected)),
            "expected an error containing {expected:?}, got {:?}",
            report.errors
        );
    }

    #[test]
    fn validator_rejects_empty_profile() {
        let mut value = snapshot_value();
        value["profile"] = Value::String(String::new());
        assert_invalid(&value, "shorter than 1 character");
    }

    #[test]
    fn validator_rejects_invalid_created_at() {
        let mut value = snapshot_value();
        value["created_at"] = Value::String("not-a-date".to_string());
        assert_invalid(&value, "RFC 3339");
    }

    #[test]
    fn validator_rejects_reversed_range() {
        let mut value = snapshot_value();
        value["symbols"][0]["range"]["start_byte"] = Value::from(100);
        value["symbols"][0]["range"]["end_byte"] = Value::from(1);
        assert_invalid(&value, "end byte before its start byte");
    }

    #[test]
    fn validator_rejects_empty_import_target() {
        let mut value = snapshot_value();
        value["imports"][0]["target"] = Value::String(String::new());
        assert_invalid(&value, "shorter than 1 character");
    }

    #[test]
    fn validator_rejects_evidence_free_edges() {
        let mut value = serde_json::json!({
            "schema_version": "0.2.0",
            "snapshot_id": "pcara:sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "producer": {"product": "pcara", "product_version": "0.1.0", "engine_version": "0.1.0"},
            "nodes": [],
            "edges": []
        });
        value["nodes"] = serde_json::json!([{
            "node_id": "n1", "kind": "file", "label": "a.py", "path": "a.py",
            "language": "python", "symbol_kind": null, "external": false
        }]);
        value["edges"] = serde_json::json!([{
            "edge_id": "edge:sha256:0000000000000000000000000000000000000000000000000000000000000000",
            "source": "n1", "target": "n1", "kind": "contains",
            "confidence": "high", "resolution": "resolved", "evidence": []
        }]);
        assert_invalid(&value, "has no evidence");
    }
    const GRAPH_GOLDEN: &str = include_str!("../../pcara-cli/tests/golden/python-basic.graph.json");

    fn graph_value() -> Value {
        serde_json::from_str(GRAPH_GOLDEN).expect("golden graph is JSON")
    }

    #[test]
    fn validator_rejects_range_beyond_file_size() {
        let mut value = snapshot_value();
        let size = value["files"][1]["size_bytes"].as_u64().expect("size");
        value["files"][1]["parse_errors"][0]["range"]["end_byte"] = Value::from(size + 1);
        assert_invalid(&value, "exceeds file size");
    }

    #[test]
    fn validator_rejects_policy_exclusion_hash_mismatch() {
        let mut value = snapshot_value();
        value["policy"]["exclusions_sha256"] = Value::String("0".repeat(64));
        assert_invalid(&value, "policy.exclusions_sha256");
    }

    #[test]
    fn validator_rejects_resolved_dependency_without_target() {
        let mut value = snapshot_value();
        value["imports"][0]["resolution"] = Value::String("resolved".to_string());
        value["imports"][0]["target_file_id"] = Value::Null;
        assert_invalid(&value, "resolved dependency is missing target_file_id");
    }

    #[test]
    fn pair_validator_accepts_generated_pair_and_rejects_mismatch() {
        let snapshot = snapshot_value();
        let graph = graph_value();
        let report = validate_export_pair(&snapshot, &graph).expect("pair");
        assert!(report.is_valid(), "{:?}", report.all_errors());

        let mut wrong_graph = graph.clone();
        wrong_graph["snapshot_id"] = Value::String(
            "pcara:sha256:0000000000000000000000000000000000000000000000000000000000000000"
                .to_string(),
        );
        let report = validate_export_pair(&snapshot, &wrong_graph).expect("pair");
        assert!(!report.is_valid());
        assert!(report
            .cross_errors
            .iter()
            .any(|error| error.contains("snapshot_id")));
    }

    #[test]
    fn export_formats_are_deterministic_and_parseable() {
        let snapshot = snapshot_value();
        let graph = graph_value();
        let jsonl = snapshot_to_jsonl(&snapshot).expect("snapshot jsonl");
        assert_eq!(jsonl, snapshot_to_jsonl(&snapshot).expect("repeat"));
        let lines: Vec<&str> = jsonl.lines().collect();
        assert!(lines.len() > 3);
        for line in &lines {
            let value: Value = serde_json::from_str(line).expect("valid jsonl line");
            assert!(value.get("type").is_some());
        }
        assert!(lines[0].contains("\"artifact\":\"project-snapshot\""));

        let graph_jsonl = graph_to_jsonl(&graph).expect("graph jsonl");
        assert!(graph_jsonl
            .lines()
            .any(|line| line.contains("\"type\":\"node\"")));
        assert!(graph_jsonl
            .lines()
            .any(|line| line.contains("\"type\":\"edge\"")));

        let dot = graph_to_dot(&graph);
        assert_eq!(dot, graph_to_dot(&graph));
        assert!(dot.starts_with("digraph pcara {"));
        assert!(dot.contains("->"));

        let graphml = graph_to_graphml(&graph);
        assert_eq!(graphml, graph_to_graphml(&graph));
        assert!(graphml.contains("<graphml"));
        assert!(graphml.contains("<edge "));

        let markdown = snapshot_report_markdown(&snapshot, Some(&graph));
        assert_eq!(markdown, snapshot_report_markdown(&snapshot, Some(&graph)));
        assert!(markdown.contains("# PCARA Repository Analysis Report"));
        assert!(markdown.contains("## Limitations"));
    }

    #[test]
    fn compare_reports_file_and_symbol_changes() {
        let first = snapshot_value();
        let mut second = snapshot_value();
        second["snapshot_id"] = Value::String(
            "pcara:sha256:1111111111111111111111111111111111111111111111111111111111111111"
                .to_string(),
        );
        second["files"][1]["content_sha256"] = Value::String("f".repeat(64));
        let added_file = second["files"][0].clone();
        second["files"].as_array_mut().expect("files").push(serde_json::json!({
            "content_sha256": "a".repeat(64),
            "file_id": "file:sha256:2222222222222222222222222222222222222222222222222222222222222222",
            "generated": false,
            "language": null,
            "parse_errors": [],
            "parse_status": "skipped",
            "path": "new.md",
            "size_bytes": 1,
            "vendored": false,
        }));
        let _ = added_file;
        let report = compare_snapshots(&first, &second).expect("compare");
        assert!(report.changed);
        assert!(report
            .files
            .modified
            .iter()
            .any(|entry| entry.path == "broken.py"));
        assert!(report
            .files
            .added
            .iter()
            .any(|entry| entry.path == "new.md"));
    }
    #[test]
    fn schemas_meta_validate_and_match_crate_version() {
        for published in PUBLISHED_SCHEMAS {
            let schema: Value = serde_json::from_str(published.content).expect("schema json");
            assert_eq!(
                schema["$schema"],
                "https://json-schema.org/draft/2020-12/schema"
            );
            assert!(schema["$id"]
                .as_str()
                .expect("schema id")
                .contains(&format!("/schemas/{}/", published.version)));
            if published.name == "extension-protocol" {
                assert_eq!(
                    schema["$defs"]["request"]["properties"]["protocol_version"]["const"],
                    "1"
                );
                assert_eq!(
                    schema["$defs"]["response"]["properties"]["protocol_version"]["const"],
                    "1"
                );
                continue;
            }
            let version_field = if published.name == "extension-manifest" {
                "manifest_version"
            } else if published.name == "cryptosec-worker-profile" {
                "profile_version"
            } else if published.name == "cryptosec-worker-result" {
                "worker_result_version"
            } else if published.name == "event" {
                "event_schema_version"
            } else {
                "schema_version"
            };
            let expected = if published.name == "extension-manifest" {
                "1.0"
            } else {
                published.version
            };
            let field = &schema["properties"][version_field];
            if published.name == "cryptosec-test-results" {
                // 1.0.0 (Forge only) stays valid; 1.1.0 adds cargo test
                // output and worker provenance.
                let versions = field["enum"]
                    .as_array()
                    .expect("test-results versions enum");
                assert_eq!(versions.last(), Some(&Value::from(expected)));
                assert!(versions.contains(&Value::from("1.0.0")));
                continue;
            }
            if published.name == "cryptosec-audit" {
                // The audit schema accepts 1.0.0 (EVM manifests, unchanged),
                // 1.1.0 (Rust manifests) and 1.2.0 (EVM manifests that also
                // cover Rust); the newest is the published one.
                let versions = field["enum"].as_array().expect("audit versions enum");
                assert_eq!(versions.last(), Some(&Value::from(expected)));
                assert!(versions.contains(&Value::from("1.0.0")));
                continue;
            }
            assert_eq!(field["const"], expected);
        }
        let registry: Value = serde_json::from_str(SCHEMA_REGISTRY_JSON).expect("registry json");
        assert_eq!(registry["registry_version"], "1.0.0");
        assert_eq!(
            registry["schemas"]
                .as_array()
                .expect("schema entries")
                .len(),
            PUBLISHED_SCHEMAS.len()
        );
    }

    #[test]
    fn contract_compatibility_fixtures_validate_and_mutations_are_rejected() {
        let fixtures = [
            (
                FINDING_SCHEMA,
                include_str!("../../../fixtures/contracts-v1/finding.valid.json"),
                "schema_version",
            ),
            (
                EXTENSION_MANIFEST_SCHEMA,
                include_str!("../../../fixtures/contracts-v1/extension-manifest.valid.json"),
                "manifest_version",
            ),
            (
                ARTIFACT_SCHEMA,
                include_str!("../../../fixtures/contracts-v1/artifact.valid.json"),
                "schema_version",
            ),
            (
                EVENT_SCHEMA,
                include_str!("../../../fixtures/contracts-v1/event.valid.json"),
                "event_schema_version",
            ),
            (
                EXTENSION_PROTOCOL_SCHEMA,
                include_str!(
                    "../../../fixtures/contracts-v1/extension-protocol-request.valid.json"
                ),
                "protocol_version",
            ),
            (
                EXTENSION_PROTOCOL_SCHEMA,
                include_str!(
                    "../../../fixtures/contracts-v1/extension-protocol-response.valid.json"
                ),
                "protocol_version",
            ),
            (
                CRYPTOSEC_AUDIT_SCHEMA,
                include_str!("../../../fixtures/contracts-v1/cryptosec-audit.valid.json"),
                "schema_version",
            ),
            (
                CRYPTOSEC_AUDIT_SCHEMA,
                include_str!("../../../fixtures/contracts-v1/cryptosec-audit-rust.valid.json"),
                "schema_version",
            ),
            (
                CRYPTOSEC_AUDIT_SCHEMA,
                include_str!("../../../fixtures/contracts-v1/cryptosec-audit-mixed.valid.json"),
                "schema_version",
            ),
            (
                CRYPTOSEC_BUNDLE_SCHEMA,
                include_str!("../../../fixtures/contracts-v1/cryptosec-bundle.valid.json"),
                "schema_version",
            ),
            (
                CRYPTOSEC_DEPENDENCIES_SCHEMA,
                include_str!("../../../fixtures/contracts-v1/cryptosec-dependencies.valid.json"),
                "schema_version",
            ),
            (
                CRYPTOSEC_TEST_RESULTS_SCHEMA,
                include_str!("../../../fixtures/contracts-v1/cryptosec-test-results.valid.json"),
                "schema_version",
            ),
            (
                CRYPTOSEC_ECONOMIC_INPUTS_SCHEMA,
                include_str!("../../../fixtures/contracts-v1/cryptosec-economic-inputs.valid.json"),
                "schema_version",
            ),
            (
                CHECK_REPORT_SCHEMA,
                include_str!("../../../fixtures/contracts-v1/check-report.valid.json"),
                "schema_version",
            ),
            (
                CRYPTOSEC_WORKER_PROFILE_SCHEMA,
                include_str!("../../../fixtures/contracts-v1/cryptosec-worker-profile.valid.json"),
                "profile_version",
            ),
            (
                CRYPTOSEC_WORKER_RESULT_SCHEMA,
                include_str!("../../../fixtures/contracts-v1/cryptosec-worker-result.valid.json"),
                "worker_result_version",
            ),
            (
                CRYPTOSEC_AI_REVIEW_SCHEMA,
                include_str!("../../../fixtures/contracts-v1/cryptosec-ai-review.valid.json"),
                "schema_version",
            ),
            (
                PCARA_RELEASE_SIGNATURE_SCHEMA,
                include_str!("../../../fixtures/contracts-v1/pcara-release-signature.valid.json"),
                "schema_version",
            ),
        ];
        for (schema, fixture, version_field) in fixtures {
            let value: Value = serde_json::from_str(fixture).expect("fixture JSON");
            let errors = schema_errors(schema, &value).expect("schema validates");
            assert!(
                errors.is_empty(),
                "valid fixture rejected by {version_field}: {errors:?}"
            );
            let mut mutated = value.clone();
            mutated[version_field] = Value::String("999.0.0".to_string());
            assert!(
                !schema_errors(schema, &mutated)
                    .expect("schema validates")
                    .is_empty(),
                "mutated {version_field} must be rejected"
            );
        }
        let manifest: Value = serde_json::from_str(include_str!(
            "../../../fixtures/contracts-v1/extension-manifest.valid.json"
        ))
        .expect("manifest");
        let mut dangerous = manifest;
        dangerous["permissions"]["network"] = Value::String("full".to_string());
        assert!(!schema_errors(EXTENSION_MANIFEST_SCHEMA, &dangerous)
            .expect("schema validates")
            .is_empty());
    }

    #[test]
    fn economic_inputs_schema_validates_assumptions_and_rejects_unsafe_shapes() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../../../fixtures/contracts-v1/cryptosec-economic-inputs.valid.json"
        ))
        .expect("economic inputs fixture");
        assert!(schema_errors(CRYPTOSEC_ECONOMIC_INPUTS_SCHEMA, &fixture)
            .expect("schema validates")
            .is_empty());
        let rejected = |mutate: &dyn Fn(&mut Value)| {
            let mut value = fixture.clone();
            mutate(&mut value);
            !schema_errors(CRYPTOSEC_ECONOMIC_INPUTS_SCHEMA, &value)
                .expect("schema validates")
                .is_empty()
        };
        assert!(rejected(&|value| {
            value["assumptions"][0]["scope"]["path"] = Value::String("../Treasury.sol".into());
        }));
        assert!(rejected(&|value| {
            value["assumptions"][0]["source"] = Value::String("oracle".into());
        }));
        assert!(rejected(&|value| {
            value["assumptions"][0]["bounds"] = serde_json::json!({});
        }));
        assert!(rejected(&|value| {
            value["assumptions"][0]["bounds"]["max"] = Value::String("1e18".into());
        }));
        assert!(rejected(&|value| {
            value["assumptions"][0]["extra"] = Value::Bool(true);
        }));
        assert!(rejected(&|value| {
            value["snapshot_id"] = Value::String("snapshot".into());
        }));
    }

    #[test]
    fn cryptosec_audit_schema_ties_version_to_ecosystem() {
        let evm: Value = serde_json::from_str(include_str!(
            "../../../fixtures/contracts-v1/cryptosec-audit.valid.json"
        ))
        .expect("evm fixture");
        let rust: Value = serde_json::from_str(include_str!(
            "../../../fixtures/contracts-v1/cryptosec-audit-rust.valid.json"
        ))
        .expect("rust fixture");
        let rejected = |value: &Value| {
            !schema_errors(CRYPTOSEC_AUDIT_SCHEMA, value)
                .expect("schema validates")
                .is_empty()
        };

        let mut old_rust = rust.clone();
        old_rust["schema_version"] = Value::String("1.0.0".to_string());
        assert!(rejected(&old_rust), "a Rust audit must declare 1.1.0");

        let mut rust_without_counts = rust.clone();
        rust_without_counts["coverage"]
            .as_object_mut()
            .expect("coverage")
            .remove("rust_files");
        assert!(rejected(&rust_without_counts), "Rust coverage is required");

        let mut evm_with_rust = evm;
        evm_with_rust["project"]["rust"] = rust["project"]["rust"].clone();
        assert!(
            rejected(&evm_with_rust),
            "EVM audits before 1.2.0 carry no Rust block"
        );

        // An EVM project that also holds Rust (ADR-0026) declares 1.2.0 and
        // carries every Rust field.
        let mixed: Value = serde_json::from_str(include_str!(
            "../../../fixtures/contracts-v1/cryptosec-audit-mixed.valid.json"
        ))
        .expect("mixed fixture");
        assert!(!rejected(&mixed));
        let mut mixed_as_rust_version = mixed.clone();
        mixed_as_rust_version["schema_version"] = Value::String("1.1.0".to_string());
        assert!(
            rejected(&mixed_as_rust_version),
            "a mixed audit must declare 1.2.0"
        );
        let mut mixed_without_counts = mixed.clone();
        mixed_without_counts["coverage"]
            .as_object_mut()
            .expect("coverage")
            .remove("rust_files");
        assert!(
            rejected(&mixed_without_counts),
            "mixed coverage needs Rust counts"
        );
        let mut mixed_without_solidity = mixed;
        mixed_without_solidity["scope"]["solidity_file_count"] = Value::from(0);
        assert!(
            rejected(&mixed_without_solidity),
            "a mixed audit has Solidity files"
        );
    }

    #[test]
    fn write_schemas_outputs_embedded_bytes_deterministically() {
        let temp = tempfile::tempdir().expect("temp");
        let paths = write_schemas(temp.path()).expect("write schemas");
        assert_eq!(paths.len(), PUBLISHED_SCHEMAS.len() + 1);
        for published in PUBLISHED_SCHEMAS {
            assert_eq!(
                fs::read_to_string(temp.path().join(published.file)).expect("published schema"),
                published.content
            );
        }
        assert_eq!(
            fs::read_to_string(temp.path().join(SCHEMA_REGISTRY_FILE)).expect("registry"),
            SCHEMA_REGISTRY_JSON
        );
    }
}
