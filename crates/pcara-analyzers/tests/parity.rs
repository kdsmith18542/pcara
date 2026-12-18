use std::path::{Path, PathBuf};
use std::process::Command;

use pcara_analyzers::{analyze_python_directory, LEGACY_TOOL_NAME, LEGACY_TOOL_VERSION};
use pcara_export::{schema_errors, FINDING_SCHEMA};
use serde_json::Value;

const ANALYSIS_TYPES: &[&str] = &[
    "syntax_analysis",
    "dependency_analysis",
    "complexity_analysis",
    "security_analysis",
    "architecture_analysis",
];

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

fn fixture_root() -> PathBuf {
    repo_root()
        .join("fixtures/v1-python-parity")
        .canonicalize()
        .expect("parity fixture")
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

fn run_legacy_analyzer(root: &Path) -> Value {
    let module_dir = repo_root().join("services/analyzers/python");
    let script = r#"
import json, sys
sys.path.insert(0, sys.argv[1])
from python_analyzer import PythonAnalyzer
analysis_types = sys.argv[3].split(",")
result = PythonAnalyzer().analyze_repository(sys.argv[2], analysis_types)
print(json.dumps(result, sort_keys=True))
"#;
    let output = Command::new(python_command())
        .arg("-c")
        .arg(script)
        .arg(module_dir)
        .arg(root)
        .arg(ANALYSIS_TYPES.join(","))
        .output()
        .expect("run legacy Python analyzer");
    assert!(
        output.status.success(),
        "legacy analyzer failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("legacy analyzer JSON")
}

fn normalize_path_string(value: &str, root: &str) -> String {
    let normalized = value.replace('\\', "/");
    let root = root.replace('\\', "/");
    let prefix = format!("{}/", root.trim_end_matches('/'));
    normalized
        .strip_prefix(&prefix)
        .unwrap_or(&normalized)
        .to_string()
}

fn normalize_legacy(mut value: Value, root: &str) -> Value {
    fn visit(node: &mut Value, key: Option<&str>, root: &str) {
        match node {
            Value::Object(map) => {
                if key == Some("module_map") {
                    let old = std::mem::take(map);
                    for (name, mut value) in old {
                        if let Some(text) = value.as_str() {
                            value = Value::String(normalize_path_string(text, root));
                        }
                        // The legacy analyzer derives module names with
                        // `rel_path.replace('/', '.')`; on Windows `rel_path`
                        // uses backslashes, so normalize separators in keys.
                        let normalized_name = name.replace(['\\', '/'], ".");
                        map.insert(normalized_name, value);
                    }
                    return;
                }
                if key == Some("syntax_errors") {
                    map.remove("message");
                    map.remove("error");
                }
                if matches!(key, Some("file" | "path")) {
                    if let Some(Value::String(text)) = map.get_mut(key.expect("key")) {
                        *text = normalize_path_string(text, root);
                    }
                }
                let rename_map = matches!(
                    key,
                    Some("file_stats" | "file_complexity" | "dependency_graph")
                );
                let child_context = match key {
                    Some("dependency_graph") => Some("dependency_graph_values"),
                    Some("package_structure") => Some("package_structure_values"),
                    _ => None,
                };
                let old = std::mem::take(map);
                for (name, mut child) in old {
                    let normalized_name = if rename_map {
                        normalize_path_string(&name, root)
                    } else {
                        name
                    };
                    if let Some(context) = child_context {
                        visit(&mut child, Some(context), root);
                    } else {
                        visit(&mut child, Some(&normalized_name), root);
                    }
                    map.insert(normalized_name, child);
                }
            }
            Value::Array(items) => {
                for item in items.iter_mut() {
                    visit(item, key, root);
                }
                if matches!(
                    key,
                    Some(
                        "security_issues"
                            | "syntax_errors"
                            | "high_complexity_functions"
                            | "functions"
                            | "functions_list"
                            | "classes_list"
                            | "imports_list"
                            | "dependency_graph_values"
                            | "package_structure_values"
                    )
                ) {
                    items.sort_by_key(|item| item.to_string());
                }
            }
            Value::String(text) if matches!(key, Some("file" | "path")) => {
                *text = normalize_path_string(text, root);
            }
            _ => {}
        }
    }

    if let Some(object) = value.as_object_mut() {
        object.remove("repository_path");
        // Rewrite file-keyed maps before descending.
        for map_key in ["file_stats", "file_complexity", "dependency_graph"] {
            if let Some(Value::Object(entries)) = object
                .get_mut("analysis_results")
                .and_then(|results| results.as_object_mut())
                .and_then(|results| {
                    results
                        .values_mut()
                        .find_map(|analysis| analysis.get_mut(map_key))
                })
            {
                let old = std::mem::take(entries);
                for (name, child) in old {
                    entries.insert(normalize_path_string(&name, root), child);
                }
            }
        }
        // Recursively normalize values everywhere in the legacy result.
        let paths: Vec<String> = object.keys().cloned().collect();
        for key in paths {
            if let Some(child) = object.get_mut(&key) {
                visit(child, Some(&key), root);
            }
        }
    }
    value
}

#[test]
fn rust_port_matches_legacy_v1_python_analyzer_and_validates_findings() {
    let root = fixture_root();
    let root_text = root.to_string_lossy().to_string();
    let snapshot_id = format!("pcara:sha256:{}", "a".repeat(64));
    let types: Vec<String> = ANALYSIS_TYPES
        .iter()
        .map(|value| (*value).to_string())
        .collect();
    let output = analyze_python_directory(&snapshot_id, &root, &types).expect("Rust analyzer");
    let legacy = run_legacy_analyzer(&root);

    let legacy_normalized = normalize_legacy(legacy, &root_text);
    let rust_normalized = normalize_legacy(output.legacy_output.clone(), &root_text);
    assert_eq!(
        rust_normalized, legacy_normalized,
        "legacy-shaped Rust output must match the v1 Python analyzer"
    );

    assert_eq!(output.files_analyzed, 6);
    assert_eq!(output.snapshot_id, snapshot_id);
    assert_eq!(output.producer.product, "pcara");
    assert_eq!(output.producer.version, env!("CARGO_PKG_VERSION"));

    let security_findings: Vec<&Value> = output
        .findings
        .iter()
        .filter(|finding| finding["category"] == "security")
        .collect();
    assert_eq!(security_findings.len(), 4);
    let complexity_findings: Vec<&Value> = output
        .findings
        .iter()
        .filter(|finding| finding["category"] == "complexity")
        .collect();
    assert_eq!(complexity_findings.len(), 1);
    assert_eq!(
        complexity_findings[0]["extensions"]["pcara"]["function"],
        "complicated"
    );
    assert_eq!(
        complexity_findings[0]["extensions"]["pcara"]["complexity"],
        12
    );

    for finding in &output.findings {
        let errors = schema_errors(FINDING_SCHEMA, finding).expect("finding schema compiles");
        assert!(errors.is_empty(), "invalid finding: {errors:?}");
        assert_eq!(finding["status"], "candidate");
        assert_eq!(finding["snapshot_id"], snapshot_id);
        assert_eq!(finding["producer"]["product"], "pcara");
        assert_eq!(finding["producer"]["version"], env!("CARGO_PKG_VERSION"));
        let evidence = &finding["evidence"][0];
        assert_eq!(evidence["tool"], LEGACY_TOOL_NAME);
        assert_eq!(evidence["tool_version"], LEGACY_TOOL_VERSION);
        assert_eq!(evidence["producer"]["product"], "pcara");
        assert_eq!(evidence["producer"]["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(evidence["kind"], "external-tool");
        let file_path = finding["locations"][0]["file_path"]
            .as_str()
            .expect("relative path");
        assert!(!file_path.starts_with('/'));
        assert!(!file_path.contains(".."));
        assert_eq!(finding["extensions"]["pcara"]["legacy_analyzer"], "python");
    }

    assert_eq!(output.graph_edges.len(), 12);
    for edge in &output.graph_edges {
        assert_eq!(edge["tool"], LEGACY_TOOL_NAME);
        assert_eq!(edge["tool_version"], LEGACY_TOOL_VERSION);
        assert_eq!(edge["producer"]["product"], "pcara");
        assert_eq!(
            edge["evidence"]["facts"]["analysis_type"],
            "dependency_analysis"
        );
        assert!(!edge["source_file"]
            .as_str()
            .expect("source")
            .starts_with('/'));
    }
    assert_eq!(output.diagnostics.len(), 1);
    assert_eq!(output.diagnostics[0]["code"], "v1.python.syntax_error");
    assert_eq!(output.diagnostics[0]["path"], "broken.py");
}

#[test]
fn rejects_unknown_analysis_type_and_filters_non_python_sources() {
    let snapshot_id = format!("pcara:sha256:{}", "a".repeat(64));
    let error = analyze_python_directory(
        &snapshot_id,
        &fixture_root(),
        &["not_a_real_analysis".to_string()],
    )
    .expect_err("unknown analysis type must fail");
    assert!(error.to_string().contains("unsupported analysis type"));

    let sources = [
        pcara_analyzers::PythonSource {
            path: "only.py",
            content: b"eval('x')\n",
        },
        pcara_analyzers::PythonSource {
            path: "notes.md",
            content: b"eval('ignored')\n",
        },
    ];
    let output = pcara_analyzers::analyze_python_v1(
        &snapshot_id,
        &sources,
        &["security_analysis".to_string()],
    )
    .expect("security analysis");
    assert_eq!(output.files_analyzed, 1);
    assert_eq!(output.findings.len(), 1);
    assert_eq!(
        output.legacy_output["analysis_results"]["security_analysis"]["total_issues"],
        1
    );
}
