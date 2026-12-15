//! First-party analyzer ports behind the Phase 3 normalized finding contract.
//!
//! `python_v1` ports the passive legacy v1 Python analyzer's analysis types
//! (`syntax_analysis`, `dependency_analysis`, `complexity_analysis`,
//! `security_analysis`, `architecture_analysis`) onto Tree-sitter and emits
//! schema-valid normalized findings with tool/version provenance. Parity
//! fixtures compare its legacy-shaped output with the original Python analyzer.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use pcara_export::{schema_errors, FINDING_SCHEMA};
use pcara_semantic::stable_id;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use thiserror::Error;
use tree_sitter::Node;

pub mod sarif;
pub use sarif::{export_sarif, import_sarif, SarifError, SarifImportResult, SARIF_VERSION};

pub const LEGACY_TOOL_NAME: &str = "v1-python-analyzer";
pub const LEGACY_TOOL_VERSION: &str = "1.0.0";
pub const SUPPORTED_ANALYSIS_TYPES: &[&str] = &[
    "syntax_analysis",
    "dependency_analysis",
    "complexity_analysis",
    "security_analysis",
    "architecture_analysis",
];
pub const DANGEROUS_FUNCTIONS: &[&str] = &[
    "eval",
    "exec",
    "compile",
    "__import__",
    "input",
    "raw_input",
    "open",
];
pub const HIGH_COMPLEXITY_THRESHOLD: u32 = 10;

#[derive(Debug, Error)]
pub enum AnalyzerError {
    #[error("unsupported analysis type '{0}'")]
    UnsupportedAnalysisType(String),
    #[error("failed to read Python source: {0}")]
    Io(String),
    #[error("normalized finding failed schema validation: {0}")]
    InvalidFinding(String),
    #[error("Python parser could not load grammar: {0}")]
    Parser(String),
}

#[derive(Debug, Clone, Copy)]
pub struct PythonSource<'a> {
    /// Repository-relative POSIX path.
    pub path: &'a str,
    pub content: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Producer {
    pub product: String,
    pub version: String,
    pub engine_version: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct V1AnalysisOutput {
    pub producer: Producer,
    pub snapshot_id: String,
    pub files_analyzed: usize,
    pub analysis_types: Vec<String>,
    pub findings: Vec<Value>,
    pub diagnostics: Vec<Value>,
    pub graph_edges: Vec<Value>,
    /// Legacy-compatible JSON result (`language`, `analysis_types`,
    /// `files_analyzed`, `analysis_results`) for parity comparisons.
    pub legacy_output: Value,
}

fn producer() -> Producer {
    Producer {
        product: "pcara".to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        engine_version: pcara_semantic::ENGINE_VERSION.to_string(),
    }
}

pub fn analyze_python_v1(
    snapshot_id: &str,
    sources: &[PythonSource<'_>],
    analysis_types: &[String],
) -> Result<V1AnalysisOutput, AnalyzerError> {
    for analysis_type in analysis_types {
        if !SUPPORTED_ANALYSIS_TYPES.contains(&analysis_type.as_str()) {
            return Err(AnalyzerError::UnsupportedAnalysisType(
                analysis_type.clone(),
            ));
        }
    }
    let mut sorted_sources: Vec<PythonSource<'_>> = sources
        .iter()
        .copied()
        .filter(|source| source.path.ends_with(".py"))
        .collect();
    sorted_sources.sort_by(|left, right| left.path.cmp(right.path));

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_python::LANGUAGE.into())
        .map_err(|error| AnalyzerError::Parser(error.to_string()))?;

    let mut diagnostics = Vec::new();
    let mut parsed = Vec::new();
    for source in &sorted_sources {
        let text = match std::str::from_utf8(source.content) {
            Ok(text) => text,
            Err(error) => {
                diagnostics.push(json!({
                    "severity": "error",
                    "code": "v1.python.invalid_utf8",
                    "path": source.path,
                    "message": error.to_string(),
                }));
                parsed.push((*source, None, true));
                continue;
            }
        };
        let _ = text;
        let tree = parser.parse(source.content, None);
        let Some(tree) = tree else {
            diagnostics.push(json!({
                "severity": "error",
                "code": "v1.python.parse_failed",
                "path": source.path,
                "message": "Tree-sitter returned no syntax tree",
            }));
            parsed.push((*source, None, true));
            continue;
        };
        let has_error = tree.root_node().has_error();
        if has_error {
            let line = first_error_line(tree.root_node())
                .map(|row| row + 1)
                .unwrap_or(1);
            diagnostics.push(json!({
                "severity": "error",
                "code": "v1.python.syntax_error",
                "path": source.path,
                "line": line,
                "message": "syntax error",
            }));
        }
        parsed.push((*source, Some(tree), has_error));
    }

    let mut analysis_results = Map::new();
    let mut findings = Vec::new();
    let mut graph_edges = Vec::new();
    let mut finding_ordinals: BTreeMap<(String, String), u32> = BTreeMap::new();

    if analysis_types.iter().any(|item| item == "syntax_analysis") {
        analysis_results.insert("syntax_analysis".to_string(), syntax_analysis(&parsed));
    }
    if analysis_types
        .iter()
        .any(|item| item == "dependency_analysis")
    {
        let (dependency, edges) = dependency_analysis(&parsed);
        analysis_results.insert("dependency_analysis".to_string(), dependency);
        graph_edges = edges;
    }
    if analysis_types
        .iter()
        .any(|item| item == "complexity_analysis")
    {
        let (complexity, complexity_findings) =
            complexity_analysis(&parsed, snapshot_id, &mut finding_ordinals)?;
        findings.extend(complexity_findings);
        analysis_results.insert("complexity_analysis".to_string(), complexity);
    }
    if analysis_types
        .iter()
        .any(|item| item == "security_analysis")
    {
        let (issues, security_findings) =
            security_analysis(&parsed, snapshot_id, &mut finding_ordinals)?;
        findings.extend(security_findings);
        analysis_results.insert(
            "security_analysis".to_string(),
            json!({
                "total_issues": issues.len(),
                "security_issues": issues,
            }),
        );
    }
    if analysis_types
        .iter()
        .any(|item| item == "architecture_analysis")
    {
        analysis_results.insert(
            "architecture_analysis".to_string(),
            architecture_analysis(&sorted_sources),
        );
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
    graph_edges.sort_by(|left, right| {
        (
            left["source_file"].as_str().unwrap_or(""),
            left["target"].as_str().unwrap_or(""),
        )
            .cmp(&(
                right["source_file"].as_str().unwrap_or(""),
                right["target"].as_str().unwrap_or(""),
            ))
    });

    let legacy_output = json!({
        "language": "python",
        "analysis_types": analysis_types,
        "files_analyzed": sorted_sources.len(),
        "analysis_results": Value::Object(analysis_results),
    });

    Ok(V1AnalysisOutput {
        producer: producer(),
        snapshot_id: snapshot_id.to_string(),
        files_analyzed: sorted_sources.len(),
        analysis_types: analysis_types.to_vec(),
        findings,
        diagnostics,
        graph_edges,
        legacy_output,
    })
}

pub fn analyze_python_directory(
    snapshot_id: &str,
    root: &Path,
    analysis_types: &[String],
) -> Result<V1AnalysisOutput, AnalyzerError> {
    let files = find_python_files(root)?;
    let mut contents = Vec::new();
    for path in &files {
        let bytes =
            fs::read(root.join(path)).map_err(|error| AnalyzerError::Io(error.to_string()))?;
        contents.push((path.clone(), bytes));
    }
    let sources: Vec<PythonSource<'_>> = contents
        .iter()
        .map(|(path, bytes)| PythonSource {
            path,
            content: bytes,
        })
        .collect();
    analyze_python_v1(snapshot_id, &sources, analysis_types)
}

fn find_python_files(root: &Path) -> Result<Vec<String>, AnalyzerError> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(directory) = stack.pop() {
        let entries =
            fs::read_dir(&directory).map_err(|error| AnalyzerError::Io(error.to_string()))?;
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|error| AnalyzerError::Io(error.to_string()))?;
            names.push(entry.path());
        }
        names.sort();
        for path in names {
            let name = path
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or("");
            if path.is_dir() {
                if !matches!(
                    name,
                    ".git" | "__pycache__" | ".pytest_cache" | "venv" | "env"
                ) {
                    stack.push(path);
                }
            } else if name.ends_with(".py") {
                let relative = path.strip_prefix(root).unwrap_or(&path);
                let relative = relative
                    .components()
                    .map(|component| component.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/");
                files.push(relative);
            }
        }
    }
    files.sort();
    Ok(files)
}

fn parse_tree<'a>(tree: &'a tree_sitter::Tree) -> Node<'a> {
    tree.root_node()
}

fn walk_preorder<'a>(root: Node<'a>) -> Vec<Node<'a>> {
    let mut nodes = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        nodes.push(node);
        let mut cursor = node.walk();
        let mut children: Vec<Node<'a>> = node.children(&mut cursor).collect();
        children.reverse();
        stack.extend(children);
    }
    nodes
}

fn first_error_line(root: Node<'_>) -> Option<usize> {
    walk_preorder(root)
        .into_iter()
        .find(|node| node.is_error() || node.is_missing())
        .map(|node| node.start_position().row)
}

fn node_text<'a>(node: Node<'_>, content: &'a [u8]) -> &'a str {
    node.utf8_text(content).unwrap_or("")
}

fn is_async_function(node: Node<'_>, content: &[u8]) -> bool {
    node_text(node, content).trim_start().starts_with("async ")
}

fn function_nodes<'a>(root: Node<'a>, content: &'a [u8]) -> Vec<Node<'a>> {
    walk_preorder(root)
        .into_iter()
        .filter(|node| node.kind() == "function_definition" && !is_async_function(*node, content))
        .collect()
}

fn line_length_chars(content: &[u8], line: usize) -> u32 {
    let text = String::from_utf8_lossy(content);
    text.lines()
        .nth(line.saturating_sub(1))
        .map(|value| value.chars().count().max(1) as u32)
        .unwrap_or(1)
}

fn parse_import_parts(text: &str) -> Option<(Option<String>, Vec<String>)> {
    let trimmed = text.trim();
    if let Some(rest) = trimmed.strip_prefix("import ") {
        let names = rest
            .split(',')
            .filter_map(|part| part.split_whitespace().next())
            .map(str::to_string)
            .collect::<Vec<_>>();
        return Some((None, names));
    }
    let rest = trimmed.strip_prefix("from ")?;
    let (module_part, names_part) = rest.split_once(" import ")?;
    let module = module_part.trim().trim_start_matches('.').to_string();
    let module = if module.is_empty() {
        None
    } else {
        Some(module)
    };
    let names = names_part
        .trim()
        .trim_matches(|character| character == '(' || character == ')')
        .split(',')
        .filter_map(|part| {
            let part = part.trim();
            if part.is_empty() {
                None
            } else {
                Some(part.split_whitespace().next().unwrap_or(part).to_string())
            }
        })
        .collect::<Vec<_>>();
    Some((module, names))
}

fn import_nodes(root: Node<'_>, content: &[u8]) -> Vec<(Option<String>, Vec<String>)> {
    walk_preorder(root)
        .into_iter()
        .filter(|node| {
            matches!(
                node.kind(),
                "import_statement" | "import_from_statement" | "future_import_statement"
            )
        })
        .filter_map(|node| parse_import_parts(node_text(node, content)))
        .collect()
}

fn file_stats(root: Node<'_>, content: &[u8]) -> Value {
    let nodes = walk_preorder(root);
    let classes: Vec<String> = nodes
        .iter()
        .filter(|node| node.kind() == "class_definition")
        .filter_map(|node| node.child_by_field_name("name"))
        .map(|name| node_text(name, content).to_string())
        .collect();
    let functions: Vec<String> = function_nodes(root, content)
        .into_iter()
        .filter_map(|node| node.child_by_field_name("name"))
        .map(|name| node_text(name, content).to_string())
        .collect();
    let imports = import_nodes(root, content);
    let mut imports_list = Vec::new();
    for (module, names) in &imports {
        match module {
            Some(module) => {
                for name in names {
                    imports_list.push(format!("{module}.{name}"));
                }
            }
            None => imports_list.extend(names.iter().cloned()),
        }
    }
    let lines_of_code = String::from_utf8_lossy(content)
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with('#')
        })
        .count();
    json!({
        "classes": classes.len(),
        "functions": functions.len(),
        "imports": imports.len(),
        "lines_of_code": lines_of_code,
        "classes_list": classes,
        "functions_list": functions,
        "imports_list": imports_list,
    })
}

fn syntax_analysis(parsed: &[(PythonSource<'_>, Option<tree_sitter::Tree>, bool)]) -> Value {
    let mut valid_files = 0usize;
    let mut syntax_errors = Vec::new();
    let mut file_stats_map = Map::new();
    for (source, tree, has_error) in parsed {
        match tree {
            Some(tree) if !*has_error => {
                valid_files += 1;
                file_stats_map.insert(
                    source.path.to_string(),
                    file_stats(parse_tree(tree), source.content),
                );
            }
            Some(tree) => {
                let line = first_error_line(parse_tree(tree))
                    .map(|row| row + 1)
                    .unwrap_or(1);
                syntax_errors.push(json!({
                    "file": source.path,
                    "line": line,
                    "message": "syntax error",
                }));
            }
            None => syntax_errors.push(json!({
                "file": source.path,
                "error": "invalid UTF-8 or parser unavailable",
            })),
        }
    }
    json!({
        "total_files": parsed.len(),
        "valid_files": valid_files,
        "syntax_errors": syntax_errors,
        "file_stats": Value::Object(file_stats_map),
    })
}

fn dependency_analysis(
    parsed: &[(PythonSource<'_>, Option<tree_sitter::Tree>, bool)],
) -> (Value, Vec<Value>) {
    let mut module_map = Map::new();
    for (source, _, _) in parsed {
        let module_name = source.path.replace('/', ".").replace(".py", "");
        module_map.insert(module_name, Value::String(source.path.to_string()));
    }
    let mut graph = Map::new();
    let mut edges = Vec::new();
    let mut total = 0usize;
    let current_producer = producer();
    for (source, tree, has_error) in parsed {
        let Some(tree) = tree else {
            continue;
        };
        if *has_error {
            continue;
        }
        let mut dependencies = BTreeSet::new();
        for (module, names) in import_nodes(parse_tree(tree), source.content) {
            if let Some(module) = &module {
                dependencies.insert(module.clone());
            }
            for name in names {
                let full_name = match &module {
                    Some(module) => format!("{module}.{name}"),
                    None => name,
                };
                dependencies.insert(full_name);
            }
        }
        if dependencies.is_empty() {
            continue;
        }
        let list: Vec<Value> = dependencies
            .iter()
            .map(|dependency| Value::String(dependency.clone()))
            .collect();
        total += list.len();
        for dependency in &dependencies {
            let mut facts = Map::new();
            facts.insert("analysis_type".to_string(), json!("dependency_analysis"));
            facts.insert("source_file".to_string(), json!(source.path));
            facts.insert("target".to_string(), json!(dependency));
            edges.push(json!({
                "source_file": source.path,
                "target": dependency,
                "kind": "imports",
                "producer": current_producer,
                "tool": LEGACY_TOOL_NAME,
                "tool_version": LEGACY_TOOL_VERSION,
                "evidence": {
                    "extractor": LEGACY_TOOL_NAME,
                    "extractor_version": LEGACY_TOOL_VERSION,
                    "facts": facts,
                }
            }));
        }
        graph.insert(source.path.to_string(), Value::Array(list));
    }
    (
        json!({
            "dependency_graph": Value::Object(graph),
            "total_dependencies": total,
            "module_map": Value::Object(module_map),
        }),
        edges,
    )
}

fn node_complexity_delta(node: &Node<'_>) -> u32 {
    match node.kind() {
        "if_statement" | "elif_clause" | "while_statement" | "for_statement" | "try_statement"
        | "with_statement" | "boolean_operator" => 1,
        _ => 0,
    }
}

fn function_complexity(node: Node<'_>) -> u32 {
    let mut complexity = 1u32;
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        if current.id() != node.id() {
            complexity += node_complexity_delta(&current);
        }
        let mut cursor = current.walk();
        let mut children: Vec<Node<'_>> = current.children(&mut cursor).collect();
        children.reverse();
        stack.extend(children);
    }
    complexity
}

#[allow(clippy::too_many_arguments)]
fn make_finding(
    snapshot_id: &str,
    rule_id: &str,
    title: &str,
    description: &str,
    category: &str,
    severity: &str,
    confidence: &str,
    path: &str,
    line: u32,
    line_length: u32,
    analysis_type: &str,
    facts: Value,
    extensions: Value,
    ordinals: &mut BTreeMap<(String, String), u32>,
) -> Result<Value, AnalyzerError> {
    let key = (rule_id.to_string(), path.to_string());
    let ordinal = ordinals.entry(key.clone()).or_insert(0);
    *ordinal += 1;
    let ordinal_text = ordinal.to_string();
    let line_text = line.to_string();
    let finding_id = stable_id(
        "finding",
        &[
            rule_id,
            analysis_type,
            path,
            &line_text,
            &ordinal_text,
            description,
        ],
    );
    let current_producer = producer();
    let evidence_producer = serde_json::to_value(&current_producer)
        .map_err(|error| AnalyzerError::InvalidFinding(error.to_string()))?;
    let finding = json!({
        "schema_version": "1.0.0",
        "finding_id": finding_id,
        "producer": evidence_producer,
        "snapshot_id": snapshot_id,
        "rule_id": rule_id,
        "title": title,
        "description": description,
        "category": category,
        "severity": severity,
        "confidence": confidence,
        "status": "candidate",
        "locations": [{
            "file_path": path,
            "range": {
                "start_line": line,
                "start_column": 1,
                "end_line": line,
                "end_column": line_length,
            }
        }],
        "graph_entities": [],
        "evidence": [{
            "producer": evidence_producer,
            "tool": LEGACY_TOOL_NAME,
            "tool_version": LEGACY_TOOL_VERSION,
            "kind": "external-tool",
            "location": {
                "file_path": path,
                "range": {
                    "start_line": line,
                    "start_column": 1,
                    "end_line": line,
                    "end_column": line_length,
                }
            },
            "description": description,
            "facts": facts,
        }],
        "impact": "",
        "preconditions": [],
        "remediation": [],
        "limitations": [
            "Ported from the passive legacy v1 Python regex/AST analyzer; findings are candidates requiring validation."
        ],
        "unknowns": [],
        "extensions": {
            "pcara": extensions,
        }
    });
    let errors = schema_errors(FINDING_SCHEMA, &finding)
        .map_err(|error| AnalyzerError::InvalidFinding(error.to_string()))?;
    if !errors.is_empty() {
        return Err(AnalyzerError::InvalidFinding(errors.join("; ")));
    }
    Ok(finding)
}

fn complexity_analysis(
    parsed: &[(PythonSource<'_>, Option<tree_sitter::Tree>, bool)],
    snapshot_id: &str,
    ordinals: &mut BTreeMap<(String, String), u32>,
) -> Result<(Value, Vec<Value>), AnalyzerError> {
    let mut file_complexity = Map::new();
    let mut total_complexity = 0u64;
    let mut high_functions = Vec::new();
    let mut findings = Vec::new();
    for (source, tree, has_error) in parsed {
        let Some(tree) = tree else {
            continue;
        };
        if *has_error {
            continue;
        }
        let root = parse_tree(tree);
        let mut functions = Vec::new();
        let mut file_total = 1u32;
        for function in function_nodes(root, source.content) {
            let name = function
                .child_by_field_name("name")
                .map(|node| node_text(node, source.content).to_string())
                .unwrap_or_default();
            if name.is_empty() {
                continue;
            }
            let complexity = function_complexity(function);
            file_total = file_total.saturating_add(complexity);
            functions.push(json!({
                "name": name,
                "complexity": complexity,
            }));
            if complexity > HIGH_COMPLEXITY_THRESHOLD {
                let line = function.start_position().row as u32 + 1;
                high_functions.push(json!({
                    "file": source.path,
                    "function": name,
                    "complexity": complexity,
                }));
                let description = format!(
                    "Function '{}' has cyclomatic complexity {} (threshold > {})",
                    name, complexity, HIGH_COMPLEXITY_THRESHOLD
                );
                findings.push(make_finding(
                    snapshot_id,
                    "PCARA.V1.PY.HIGH_COMPLEXITY",
                    &format!("High cyclomatic complexity: {name}"),
                    &description,
                    "complexity",
                    "medium",
                    "high",
                    source.path,
                    line,
                    line_length_chars(source.content, line as usize),
                    "complexity_analysis",
                    json!({
                        "legacy_analysis_type": "complexity_analysis",
                        "function": name,
                        "complexity": complexity,
                        "threshold": HIGH_COMPLEXITY_THRESHOLD,
                    }),
                    json!({
                        "legacy_analyzer": "python",
                        "legacy_analysis_type": "complexity_analysis",
                        "function": name,
                        "complexity": complexity,
                    }),
                    ordinals,
                )?);
            }
        }
        total_complexity += file_total as u64;
        file_complexity.insert(
            source.path.to_string(),
            json!({
                "total_complexity": file_total,
                "functions": functions,
            }),
        );
    }
    Ok((
        json!({
            "file_complexity": Value::Object(file_complexity),
            "total_complexity": total_complexity,
            "high_complexity_functions": high_functions,
        }),
        findings,
    ))
}

fn security_analysis(
    parsed: &[(PythonSource<'_>, Option<tree_sitter::Tree>, bool)],
    snapshot_id: &str,
    ordinals: &mut BTreeMap<(String, String), u32>,
) -> Result<(Vec<Value>, Vec<Value>), AnalyzerError> {
    let mut issues = Vec::new();
    let mut findings = Vec::new();
    for (source, tree, has_error) in parsed {
        let Some(tree) = tree else {
            continue;
        };
        if *has_error {
            continue;
        }
        for node in walk_preorder(parse_tree(tree)) {
            if node.kind() != "call" {
                continue;
            }
            let Some(function) = node.child_by_field_name("function") else {
                continue;
            };
            if function.kind() != "identifier" {
                continue;
            }
            let name = node_text(function, source.content);
            if !DANGEROUS_FUNCTIONS.contains(&name) {
                continue;
            }
            let line = node.start_position().row as u32 + 1;
            let issue = format!("Use of potentially dangerous function: {name}");
            issues.push(json!({
                "file": source.path,
                "line": line,
                "issue": issue,
                "severity": "medium",
            }));
            findings.push(make_finding(
                snapshot_id,
                &format!("PCARA.V1.PY.DANGEROUS_CALL.{name}"),
                &format!("Potentially dangerous function call: {name}"),
                &issue,
                "security",
                "medium",
                "medium",
                source.path,
                line,
                line_length_chars(source.content, line as usize),
                "security_analysis",
                json!({
                    "legacy_analysis_type": "security_analysis",
                    "function": name,
                    "legacy_severity": "medium",
                    "legacy_line": line,
                }),
                json!({
                    "legacy_analyzer": "python",
                    "legacy_analysis_type": "security_analysis",
                    "function": name,
                    "issue": issue,
                    "legacy_severity": "medium",
                    "legacy_line": line,
                }),
                ordinals,
            )?);
        }
    }
    Ok((issues, findings))
}

fn architecture_analysis(sources: &[PythonSource<'_>]) -> Value {
    let mut packages: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for source in sources {
        let path = Path::new(source.path);
        let parent = path.parent().and_then(|value| value.to_str()).unwrap_or("");
        if !parent.is_empty() {
            let name = path
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or("");
            packages
                .entry(parent.to_string())
                .or_default()
                .push(name.to_string());
        }
    }
    let basenames: Vec<String> = sources
        .iter()
        .filter_map(|source| {
            Path::new(source.path)
                .file_name()
                .and_then(|value| value.to_str())
                .map(str::to_ascii_lowercase)
        })
        .collect();
    let has = |needle: &str| basenames.iter().any(|name| name.contains(needle));
    json!({
        "mvc_pattern": has("model") && has("view") && has("controller"),
        "singleton_pattern": 0,
        "factory_pattern": 0,
        "observer_pattern": 0,
        "package_structure": packages,
    })
}
