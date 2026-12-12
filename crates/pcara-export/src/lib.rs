//! Versioned JSON export, writing and validation.
//!
//! The schemas are embedded in the binary so `pcara validate` and `pcara
//! doctor` work from any directory without installing assets.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use pcara_semantic::{compute_snapshot_id, Graph, Snapshot};
use serde::Serialize;
use serde_json::Value;

pub const SNAPSHOT_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../schemas/project-snapshot.schema.json"
));
pub const GRAPH_SCHEMA: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../schemas/graph.schema.json"
));

pub const SNAPSHOT_FILE: &str = "snapshot.json";
pub const GRAPH_FILE: &str = "graph.json";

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
    let snapshot_report = validate_document(&snapshot_value)?;
    if !snapshot_report.is_valid() {
        return Err(ExportError::InvalidArtifact {
            artifact: snapshot_report.artifact.as_str(),
            errors: snapshot_report.errors,
        });
    }
    if graph.snapshot_id != snapshot.snapshot_id {
        return Err(ExportError::InvalidArtifact {
            artifact: "graph",
            errors: vec![format!(
                "graph snapshot_id {} does not match snapshot {}",
                graph.snapshot_id, snapshot.snapshot_id
            )],
        });
    }
    let graph_value = serde_json::to_value(graph)?;
    let graph_report = validate_document(&graph_value)?;
    if !graph_report.is_valid() {
        return Err(ExportError::InvalidArtifact {
            artifact: graph_report.artifact.as_str(),
            errors: graph_report.errors,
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

/// Canonical human-readable JSON: UTF-8, LF, two-space indent, trailing LF.
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, ExportError> {
    let mut bytes = serde_json::to_vec_pretty(value)?;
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

/// Check that the embedded schemas parse and compile as JSON Schema.
pub fn schemas_well_formed() -> Result<(), String> {
    for (text, name) in [
        (SNAPSHOT_SCHEMA, "project-snapshot.schema.json"),
        (GRAPH_SCHEMA, "graph.schema.json"),
    ] {
        let schema: Value = serde_json::from_str(text)
            .map_err(|error| format!("{name} is not valid JSON: {error}"))?;
        jsonschema::validator_for(&schema)
            .map_err(|error| format!("{name} is not a valid schema: {error}"))?;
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

    check_unique(&files, "file_id", "file", errors);
    check_unique(&symbols, "symbol_id", "symbol", errors);
    check_unique(&imports, "dependency_id", "dependency", errors);
    check_unique(&references, "reference_id", "reference", errors);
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
        if let Some(path) = file.get("path").and_then(Value::as_str) {
            check_relative_path(path, "file path", errors);
        }
        if let Some(issues) = file.get("parse_errors").and_then(Value::as_array) {
            for issue in issues {
                check_range(issue, "parse issue", errors);
            }
        }
    }
    for symbol in &symbols {
        check_range(symbol, "symbol", errors);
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
        check_range(dependency, "dependency", errors);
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
    }
    for reference in &references {
        check_range(reference, "reference", errors);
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
        let expected = compute_snapshot_id(&snapshot.files, &snapshot.profile);
        if expected != snapshot.snapshot_id {
            errors.push(format!(
                "snapshot_id does not match file contents: expected {expected}, found {}",
                snapshot.snapshot_id
            ));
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
                    .filter(|file| file.parse_status != pcara_semantic::ParseStatus::Skipped)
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

fn check_range(item: &Value, label: &str, errors: &mut Vec<String>) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_schemas_load_and_are_valid_json_schema() {
        for text in [SNAPSHOT_SCHEMA, GRAPH_SCHEMA] {
            let schema: Value = serde_json::from_str(text).expect("schema is JSON");
            jsonschema::validator_for(&schema).expect("schema is valid");
        }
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
}
