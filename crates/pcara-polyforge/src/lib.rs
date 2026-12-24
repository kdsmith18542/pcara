//! Optional PolyForge module for PCARA (first passive vertical slice).
//!
//! Passive workspace discovery, package/task graphs, task planning, affected
//! packages, context and lockfile verification for polyglot repositories.
//! Nothing here executes repository code, package managers, compilers or task
//! commands; task execution and output caching remain behind the future
//! opt-in worker policy (ADR-0027/ADR-0031).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};

use ignore::WalkBuilder;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

pub const GRAPH_SCHEMA_VERSION: &str = "polyforge.graph.v1";
pub const PLAN_SCHEMA_VERSION: &str = "polyforge.plan.v1";
pub const CONTEXT_SCHEMA_VERSION: &str = "polyforge.context.v1";
pub const AFFECTED_SCHEMA_VERSION: &str = "polyforge.affected.v1";
pub const EXPLAIN_SCHEMA_VERSION: &str = "polyforge.explain.v1";
pub const LOCKFILE_VERSION: u32 = 1;
pub const MODULE_VERSION: &str = env!("CARGO_PKG_VERSION");
const MAX_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;
const MAX_WALK_ENTRIES: usize = 50_000;
const DEFAULT_EXCLUDED_DIRS: [&str; 7] = [
    "target",
    "node_modules",
    ".venv",
    "dist",
    ".git",
    ".polyforge",
    "vendor",
];
const LOCKFILE_NAMES: [&str; 7] = [
    "Cargo.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "uv.lock",
    "poetry.lock",
    "go.sum",
];

#[derive(Debug, Error)]
pub enum PolyForgeError {
    #[error("invalid Forge.toml: {0}")]
    InvalidConfig(String),
    #[error("workspace error: {0}")]
    Workspace(String),
    #[error("I/O error for {path}: {message}")]
    Io { path: String, message: String },
    #[error("unknown package or task: {0}")]
    NotFound(String),
    #[error("invalid lockfile: {0}")]
    InvalidLockfile(String),
}

fn io_error(path: &Path, error: std::io::Error) -> PolyForgeError {
    PolyForgeError::Io {
        path: path.display().to_string(),
        message: error.to_string(),
    }
}

fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct ForgeConfig {
    pub workspace: WorkspaceConfig,
    pub tools: BTreeMap<String, String>,
    pub tasks: BTreeMap<String, TaskConfig>,
    pub dependencies: BTreeMap<String, Vec<String>>,
    pub package: Option<PackageConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct WorkspaceConfig {
    pub name: Option<String>,
    pub members: Vec<String>,
    pub exclude: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct TaskConfig {
    pub description: Option<String>,
    pub depends_on: Vec<String>,
    pub cmd: Option<String>,
    #[serde(default)]
    pub argv: Vec<String>,
    pub cache: Option<bool>,
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
    pub env_passthrough: Vec<String>,
    pub sandbox: Option<bool>,
    pub network: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PackageConfig {
    pub name: Option<String>,
    pub kind: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(default)]
pub struct DiagnosticPrimary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub task: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Diagnostic {
    pub code: String,
    pub severity: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary: Option<DiagnosticPrimary>,
    #[serde(default)]
    pub related: Vec<String>,
    #[serde(default)]
    pub suggestions: Vec<String>,
}

fn diagnostic(
    severity: &str,
    code: &str,
    message: impl Into<String>,
    package: Option<&str>,
    task: Option<&str>,
    path: Option<&str>,
) -> Diagnostic {
    Diagnostic {
        code: code.to_string(),
        severity: severity.to_string(),
        message: message.into(),
        primary: Some(DiagnosticPrimary {
            package: package.map(str::to_string),
            task: task.map(str::to_string),
            path: path.map(str::to_string),
        }),
        related: Vec::new(),
        suggestions: Vec::new(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct DependencyEdge {
    pub from: String,
    pub to: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Package {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub root: String,
    pub manifest_path: String,
    pub version: Option<String>,
    pub manifest_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Task {
    pub id: String,
    pub package_id: String,
    pub name: String,
    pub description: String,
    pub command: String,
    #[serde(default)]
    pub argv: Vec<String>,
    pub depends_on: Vec<String>,
    pub cache: bool,
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
    pub env_passthrough: Vec<String>,
    pub sandbox: bool,
    pub network: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileHash {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone)]
pub struct LoadedWorkspace {
    pub root: PathBuf,
    pub workspace_name: String,
    pub config_path: Option<String>,
    pub config_sha256: Option<String>,
    pub config: ForgeConfig,
    pub packages: Vec<Package>,
    pub edges: Vec<DependencyEdge>,
    pub tasks: Vec<Task>,
    pub diagnostics: Vec<Diagnostic>,
    pub lockfiles: Vec<FileHash>,
    pub tools: BTreeMap<String, String>,
}

pub fn polyforge_limitations() -> Vec<String> {
    vec![
        "Passive analysis only: no task command, package manager, compiler, test or repository code is executed.".to_string(),
        "Task execution, output caching/restore and CI runs are not enabled in this slice; any future execution must route through the opt-in ADR-0027 gVisor worker policy (ADR-0031).".to_string(),
        "Package dependencies are read from static manifests and manual Forge.toml declarations; dynamic resolution, build scripts, features and registry metadata are not evaluated.".to_string(),
        "Only workspace-local dependency edges are emitted; external/system dependencies are not listed.".to_string(),
        "Toolchain versions reflect Forge.toml and static rust-toolchain files; no compiler or package manager is invoked.".to_string(),
    ]
}

fn sanitize_rel_path(path: &Path) -> String {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => parts.push(part.to_string_lossy().to_string()),
            Component::ParentDir => parts.push("..".to_string()),
            _ => {}
        }
    }
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

fn join_rel(root: &str, child: &str) -> String {
    if root == "." || root.is_empty() {
        child.to_string()
    } else if child.is_empty() || child == "." {
        root.to_string()
    } else {
        format!("{root}/{child}")
    }
}

fn package_id(path: &Path) -> String {
    let rel = sanitize_rel_path(path);
    if rel == "." {
        "root".to_string()
    } else {
        rel
    }
}

fn read_manifest_bytes(root: &Path, rel: &str) -> Result<Option<Vec<u8>>, PolyForgeError> {
    let path = root.join(rel);
    let metadata = match fs::metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_error(&path, error)),
    };
    if !metadata.is_file() {
        return Err(PolyForgeError::Workspace(format!(
            "{rel} is not a regular file"
        )));
    }
    if metadata.len() > MAX_MANIFEST_BYTES {
        return Err(PolyForgeError::Workspace(format!(
            "{rel} exceeds the {} byte manifest limit",
            MAX_MANIFEST_BYTES
        )));
    }
    fs::read(&path)
        .map(Some)
        .map_err(|error| io_error(&path, error))
}

fn load_config(root: &Path) -> Result<(ForgeConfig, Option<String>), PolyForgeError> {
    for name in ["Forge.toml", "PolyForge.toml"] {
        if let Some(bytes) = read_manifest_bytes(root, name)? {
            let text = String::from_utf8(bytes).map_err(|error| {
                PolyForgeError::InvalidConfig(format!("{name} is not valid UTF-8: {error}"))
            })?;
            let config: ForgeConfig = toml::from_str(&text).map_err(|error| {
                PolyForgeError::InvalidConfig(format!("{name}: {}", error.message()))
            })?;
            return Ok((config, Some(name.to_string())));
        }
    }
    Ok((ForgeConfig::default(), None))
}

fn wildcard_segment(pattern: &str, name: &str) -> bool {
    let p = pattern.chars().collect::<Vec<_>>();
    let n = name.chars().collect::<Vec<_>>();
    let (mut pi, mut ni) = (0usize, 0usize);
    let (mut star, mut mark) = (None, 0usize);
    while ni < n.len() {
        if pi < p.len() && p[pi] == n[ni] {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(star_index) = star {
            pi = star_index + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

pub fn glob_matches(pattern: &str, path: &str) -> bool {
    let pattern_segments: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
    let path_segments: Vec<&str> = path
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    fn matches(pat: &[&str], path: &[&str]) -> bool {
        match (pat.first(), path.first()) {
            (None, None) => true,
            (Some(&"**"), _) => {
                if matches(&pat[1..], path) {
                    return true;
                }
                !path.is_empty() && matches(pat, &path[1..])
            }
            (Some(p), Some(s)) if wildcard_segment(p, s) => matches(&pat[1..], &path[1..]),
            _ => false,
        }
    }
    if pattern_segments.is_empty() {
        return false;
    }
    matches(&pattern_segments, &path_segments)
}

fn path_selected(config: &WorkspaceConfig, rel_dir: &str) -> bool {
    let dir = if rel_dir.is_empty() { "." } else { rel_dir };
    if config
        .exclude
        .iter()
        .any(|pattern| glob_matches(pattern, dir))
    {
        return false;
    }
    if config.members.is_empty() {
        return true;
    }
    config
        .members
        .iter()
        .any(|pattern| glob_matches(pattern, dir) || pattern == ".")
        || rel_dir.is_empty()
}

#[derive(Debug, Clone)]
struct DepRef {
    name: String,
    kind: String,
    path: Option<String>,
}

#[derive(Debug, Clone)]
struct PackageDraft {
    id: String,
    name: String,
    kind: String,
    root: String,
    manifest_path: String,
    version: Option<String>,
    manifest_sha256: String,
    deps: Vec<DepRef>,
    scripts: BTreeSet<String>,
    module_path: Option<String>,
}

fn normalize_join_rel(base: &str, child: &str) -> String {
    let mut parts: Vec<String> = if base == "." || base.is_empty() {
        Vec::new()
    } else {
        base.split('/').map(str::to_string).collect()
    };
    for part in child.replace('\\', "/").split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other.to_string()),
        }
    }
    if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

fn toml_dependencies(directory: &toml::Table, base: &str, kind: &str, deps: &mut Vec<DepRef>) {
    for (name, value) in directory {
        let path = value
            .as_table()
            .and_then(|table| table.get("path"))
            .and_then(toml::Value::as_str)
            .map(|path| normalize_join_rel(base, path));
        deps.push(DepRef {
            name: name.clone(),
            kind: kind.to_string(),
            path,
        });
    }
}

fn parse_cargo_manifest(
    text: &str,
    rel_dir: &str,
    manifest_path: &str,
    manifest_sha256: &str,
    drafts: &mut Vec<PackageDraft>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let table = match text.parse::<toml::Table>() {
        Ok(table) => table,
        Err(error) => {
            diagnostics.push(diagnostic(
                "warning",
                "cryptosec.workspace.manifest_invalid",
                format!("{manifest_path} is not valid TOML: {}", error.message()),
                None,
                None,
                Some(manifest_path),
            ));
            return;
        }
    };
    let Some(package) = table.get("package").and_then(toml::Value::as_table) else {
        return;
    };
    let Some(name) = package.get("name").and_then(toml::Value::as_str) else {
        return;
    };
    let root = if rel_dir.is_empty() { "." } else { rel_dir };
    let mut deps = Vec::new();
    for (key, kind) in [
        ("dependencies", "runtime"),
        ("dev-dependencies", "dev"),
        ("build-dependencies", "build"),
    ] {
        if let Some(section) = table.get(key).and_then(toml::Value::as_table) {
            toml_dependencies(section, root, kind, &mut deps);
        }
    }
    if let Some(targets) = table.get("target").and_then(toml::Value::as_table) {
        for target in targets.values() {
            if let Some(section) = target
                .as_table()
                .and_then(|target| target.get("dependencies"))
                .and_then(toml::Value::as_table)
            {
                toml_dependencies(section, root, "runtime", &mut deps);
            }
        }
    }
    drafts.push(PackageDraft {
        id: package_id(Path::new(rel_dir)),
        name: name.to_string(),
        kind: "rust".to_string(),
        root: root.to_string(),
        manifest_path: manifest_path.to_string(),
        version: package
            .get("version")
            .and_then(toml::Value::as_str)
            .map(str::to_string),
        manifest_sha256: manifest_sha256.to_string(),
        deps,
        scripts: BTreeSet::new(),
        module_path: None,
    });
}

fn json_dependencies(value: &Value, key: &str, kind: &str, deps: &mut Vec<DepRef>) {
    if let Some(section) = value.get(key).and_then(Value::as_object) {
        for name in section.keys() {
            deps.push(DepRef {
                name: name.clone(),
                kind: kind.to_string(),
                path: None,
            });
        }
    }
}

fn parse_package_json(
    text: &str,
    rel_dir: &str,
    manifest_path: &str,
    manifest_sha256: &str,
    drafts: &mut Vec<PackageDraft>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let value: Value = match serde_json::from_str(text) {
        Ok(value) => value,
        Err(error) => {
            diagnostics.push(diagnostic(
                "warning",
                "polyforge.workspace.manifest_invalid",
                format!("{manifest_path} is not valid JSON: {error}"),
                None,
                None,
                Some(manifest_path),
            ));
            return;
        }
    };
    let Some(name) = value.get("name").and_then(Value::as_str) else {
        return;
    };
    let mut deps = Vec::new();
    json_dependencies(&value, "dependencies", "runtime", &mut deps);
    json_dependencies(&value, "devDependencies", "dev", &mut deps);
    json_dependencies(&value, "peerDependencies", "peer", &mut deps);
    json_dependencies(&value, "optionalDependencies", "optional", &mut deps);
    let scripts = value
        .get("scripts")
        .and_then(Value::as_object)
        .map(|scripts| scripts.keys().cloned().collect())
        .unwrap_or_default();
    let root = if rel_dir.is_empty() { "." } else { rel_dir };
    drafts.push(PackageDraft {
        id: package_id(Path::new(rel_dir)),
        name: name.to_string(),
        kind: "node".to_string(),
        root: root.to_string(),
        manifest_path: manifest_path.to_string(),
        version: value
            .get("version")
            .and_then(Value::as_str)
            .map(str::to_string),
        manifest_sha256: manifest_sha256.to_string(),
        deps,
        scripts,
        module_path: None,
    });
}

fn requirement_name(line: &str) -> Option<String> {
    let name = line
        .trim()
        .split(['[', '<', '>', '=', '!', '~', ';', ' ', '\t'])
        .next()
        .unwrap_or("")
        .trim();
    (!name.is_empty()).then(|| name.to_string())
}

fn parse_pyproject(
    text: &str,
    rel_dir: &str,
    manifest_path: &str,
    manifest_sha256: &str,
    drafts: &mut Vec<PackageDraft>,
    diagnostics: &mut Vec<Diagnostic>,
) {
    let table = match text.parse::<toml::Table>() {
        Ok(table) => table,
        Err(error) => {
            diagnostics.push(diagnostic(
                "warning",
                "polyforge.workspace.manifest_invalid",
                format!("{manifest_path} is not valid TOML: {}", error.message()),
                None,
                None,
                Some(manifest_path),
            ));
            return;
        }
    };
    let project = table.get("project").and_then(toml::Value::as_table);
    let poetry = table
        .get("tool")
        .and_then(toml::Value::as_table)
        .and_then(|tool| tool.get("poetry"))
        .and_then(toml::Value::as_table);
    let (name, version) = if let Some(project) = project {
        (
            project.get("name").and_then(toml::Value::as_str),
            project.get("version").and_then(toml::Value::as_str),
        )
    } else if let Some(poetry) = poetry {
        (
            poetry.get("name").and_then(toml::Value::as_str),
            poetry.get("version").and_then(toml::Value::as_str),
        )
    } else {
        return;
    };
    let Some(name) = name else {
        return;
    };
    let mut deps = Vec::new();
    if let Some(project) = project {
        if let Some(items) = project.get("dependencies").and_then(toml::Value::as_array) {
            for item in items.iter().filter_map(toml::Value::as_str) {
                if let Some(dep) = requirement_name(item) {
                    deps.push(DepRef {
                        name: dep,
                        kind: "runtime".to_string(),
                        path: None,
                    });
                }
            }
        }
    }
    if let Some(poetry) = poetry {
        if let Some(section) = poetry.get("dependencies").and_then(toml::Value::as_table) {
            for key in section.keys() {
                if key.eq_ignore_ascii_case("python") {
                    continue;
                }
                deps.push(DepRef {
                    name: key.clone(),
                    kind: "runtime".to_string(),
                    path: None,
                });
            }
        }
    }
    let root = if rel_dir.is_empty() { "." } else { rel_dir };
    drafts.push(PackageDraft {
        id: package_id(Path::new(rel_dir)),
        name: name.to_string(),
        kind: "python".to_string(),
        root: root.to_string(),
        manifest_path: manifest_path.to_string(),
        version: version.map(str::to_string),
        manifest_sha256: manifest_sha256.to_string(),
        deps,
        scripts: BTreeSet::new(),
        module_path: None,
    });
}

fn parse_requirements(
    text: &str,
    rel_dir: &str,
    manifest_path: &str,
    manifest_sha256: &str,
    drafts: &mut Vec<PackageDraft>,
) {
    let mut deps = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('-') || line.contains("://")
        {
            continue;
        }
        if let Some(name) = requirement_name(line) {
            deps.push(DepRef {
                name,
                kind: "runtime".to_string(),
                path: None,
            });
        }
    }
    let root = if rel_dir.is_empty() { "." } else { rel_dir };
    let name = Path::new(rel_dir)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("root")
        .to_string();
    drafts.push(PackageDraft {
        id: package_id(Path::new(rel_dir)),
        name,
        kind: "python".to_string(),
        root: root.to_string(),
        manifest_path: manifest_path.to_string(),
        version: None,
        manifest_sha256: manifest_sha256.to_string(),
        deps,
        scripts: BTreeSet::new(),
        module_path: None,
    });
}

fn parse_go_mod(
    text: &str,
    rel_dir: &str,
    manifest_path: &str,
    manifest_sha256: &str,
    drafts: &mut Vec<PackageDraft>,
) {
    let mut module_path = None;
    let mut deps = Vec::new();
    let mut in_require = false;
    for line in text.lines() {
        let line = line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix("module ") {
            module_path = Some(rest.trim().to_string());
            continue;
        }
        if line.starts_with("require (") {
            in_require = true;
            continue;
        }
        if in_require && line == ")" {
            in_require = false;
            continue;
        }
        let dep = if let Some(rest) = line.strip_prefix("require ") {
            Some(rest.split_whitespace().next().unwrap_or(""))
        } else if in_require {
            Some(line.split_whitespace().next().unwrap_or(""))
        } else {
            None
        };
        if let Some(dep) = dep.filter(|dep| !dep.is_empty()) {
            deps.push(DepRef {
                name: dep.to_string(),
                kind: "runtime".to_string(),
                path: None,
            });
        }
    }
    let Some(module_path) = module_path else {
        return;
    };
    let name = module_path
        .rsplit('/')
        .next()
        .filter(|name| !name.is_empty())
        .unwrap_or("go-module")
        .to_string();
    let root = if rel_dir.is_empty() { "." } else { rel_dir };
    drafts.push(PackageDraft {
        id: package_id(Path::new(rel_dir)),
        name,
        kind: "go".to_string(),
        root: root.to_string(),
        manifest_path: manifest_path.to_string(),
        version: None,
        manifest_sha256: manifest_sha256.to_string(),
        deps,
        scripts: BTreeSet::new(),
        module_path: Some(module_path),
    });
}

fn candidate_file(name: &str) -> bool {
    matches!(
        name,
        "Cargo.toml"
            | "package.json"
            | "pyproject.toml"
            | "requirements.txt"
            | "go.mod"
            | "Cargo.lock"
            | "package-lock.json"
            | "pnpm-lock.yaml"
            | "yarn.lock"
            | "uv.lock"
            | "poetry.lock"
            | "go.sum"
            | "rust-toolchain"
            | "rust-toolchain.toml"
    )
}

fn collect_files(
    root: &Path,
    config: &ForgeConfig,
    diagnostics: &mut Vec<Diagnostic>,
) -> (BTreeMap<String, Vec<u8>>, Vec<FileHash>) {
    let mut excluded: BTreeSet<String> = DEFAULT_EXCLUDED_DIRS
        .iter()
        .map(|name| (*name).to_string())
        .collect();
    for name in &config.workspace.exclude {
        if !name.contains('*') && !name.contains('/') {
            excluded.insert(name.clone());
        }
    }
    let mut builder = WalkBuilder::new(root);
    builder
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .follow_links(false);
    let filter_dirs = excluded.clone();
    builder.filter_entry(move |entry| {
        if entry.depth() == 0 {
            return true;
        }
        if entry.file_type().is_some_and(|kind| kind.is_dir()) {
            !filter_dirs.contains(&entry.file_name().to_string_lossy().to_string())
        } else {
            true
        }
    });
    let mut files = BTreeMap::new();
    let mut lockfiles = Vec::new();
    let mut seen = 0usize;
    for result in builder.build() {
        let entry = match result {
            Ok(entry) => entry,
            Err(error) => {
                diagnostics.push(diagnostic(
                    "warning",
                    "polyforge.workspace.walk_error",
                    error.to_string(),
                    None,
                    None,
                    None,
                ));
                continue;
            }
        };
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        seen += 1;
        if seen > MAX_WALK_ENTRIES {
            diagnostics.push(diagnostic(
                "warning",
                "polyforge.workspace.truncated",
                format!(
                    "workspace walk exceeded {MAX_WALK_ENTRIES} files; later files were ignored"
                ),
                None,
                None,
                None,
            ));
            break;
        }
        let name = entry.file_name().to_string_lossy().to_string();
        if !candidate_file(&name) {
            continue;
        }
        let Ok(relative) = entry.path().strip_prefix(root) else {
            continue;
        };
        let relative = sanitize_rel_path(relative);
        let bytes = match read_manifest_bytes(root, &relative) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => continue,
            Err(error) => {
                diagnostics.push(diagnostic(
                    "warning",
                    "polyforge.workspace.file_unreadable",
                    error.to_string(),
                    None,
                    None,
                    Some(&relative),
                ));
                continue;
            }
        };
        if LOCKFILE_NAMES.contains(&name.as_str()) {
            lockfiles.push(FileHash {
                path: relative.clone(),
                sha256: sha256_digest(&bytes),
            });
        }
        files.insert(relative, bytes);
    }
    lockfiles.sort_by(|left, right| left.path.cmp(&right.path));
    (files, lockfiles)
}

struct DefaultTask {
    description: &'static str,
    command: String,
    argv: Vec<String>,
    depends_on: Vec<String>,
    cache: bool,
    inputs: Vec<&'static str>,
}

fn argv(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_string()).collect()
}

fn default_tasks_for(
    package: &Package,
    scripts: &BTreeSet<String>,
) -> BTreeMap<String, DefaultTask> {
    let mut tasks = BTreeMap::new();
    match package.kind.as_str() {
        "rust" => {
            tasks.insert(
                "build".to_string(),
                DefaultTask {
                    description: "Build the Rust package",
                    command: format!("cargo build -p {}", package.name),
                    argv: vec![
                        "cargo".to_string(),
                        "build".to_string(),
                        "-p".to_string(),
                        package.name.clone(),
                    ],
                    depends_on: vec!["^build".to_string()],
                    cache: true,
                    inputs: vec!["src/**", "Cargo.toml"],
                },
            );
            tasks.insert(
                "test".to_string(),
                DefaultTask {
                    description: "Run cargo tests for the Rust package",
                    command: format!("cargo test -p {}", package.name),
                    argv: vec![
                        "cargo".to_string(),
                        "test".to_string(),
                        "-p".to_string(),
                        package.name.clone(),
                    ],
                    depends_on: vec!["build".to_string()],
                    cache: true,
                    inputs: vec!["src/**", "tests/**", "Cargo.toml"],
                },
            );
            tasks.insert(
                "lint".to_string(),
                DefaultTask {
                    description: "Run clippy for the Rust package",
                    command: format!("cargo clippy -p {} --all-targets", package.name),
                    argv: vec![
                        "cargo".to_string(),
                        "clippy".to_string(),
                        "-p".to_string(),
                        package.name.clone(),
                        "--all-targets".to_string(),
                    ],
                    depends_on: vec!["build".to_string()],
                    cache: true,
                    inputs: vec!["src/**", "Cargo.toml"],
                },
            );
            tasks.insert(
                "fmt".to_string(),
                DefaultTask {
                    description: "Check Rust formatting",
                    command: "cargo fmt --check".to_string(),
                    argv: argv(&["cargo", "fmt", "--check"]),
                    depends_on: Vec::new(),
                    cache: false,
                    inputs: vec!["src/**", "Cargo.toml"],
                },
            );
        }
        "node" => {
            for (name, description, depends_on, cache) in [
                (
                    "build",
                    "Run the package build script",
                    vec!["^build"],
                    true,
                ),
                ("test", "Run the package test script", vec!["build"], true),
                ("lint", "Run the package lint script", Vec::new(), true),
            ] {
                if scripts.contains(name) {
                    tasks.insert(
                        name.to_string(),
                        DefaultTask {
                            description,
                            command: format!("npm run {name}"),
                            argv: vec!["npm".to_string(), "run".to_string(), name.to_string()],
                            depends_on: depends_on.into_iter().map(str::to_string).collect(),
                            cache,
                            inputs: vec!["src/**", "package.json"],
                        },
                    );
                }
            }
        }
        "python" => {
            for (name, description, command, command_argv) in [
                (
                    "test",
                    "Run Python tests with pytest",
                    "uv run pytest",
                    vec!["uv", "run", "pytest"],
                ),
                (
                    "lint",
                    "Lint Python with ruff",
                    "uv run ruff check",
                    vec!["uv", "run", "ruff", "check"],
                ),
                (
                    "fmt",
                    "Check Python formatting with ruff",
                    "uv run ruff format --check",
                    vec!["uv", "run", "ruff", "format", "--check"],
                ),
            ] {
                tasks.insert(
                    name.to_string(),
                    DefaultTask {
                        description,
                        command: command.to_string(),
                        argv: argv(&command_argv),
                        depends_on: Vec::new(),
                        cache: true,
                        inputs: vec!["**/*.py", "pyproject.toml"],
                    },
                );
            }
        }
        "go" => {
            tasks.insert(
                "build".to_string(),
                DefaultTask {
                    description: "Build the Go module",
                    command: "go build ./...".to_string(),
                    argv: argv(&["go", "build", "./..."]),
                    depends_on: vec!["^build".to_string()],
                    cache: true,
                    inputs: vec!["**/*.go", "go.mod", "go.sum"],
                },
            );
            tasks.insert(
                "test".to_string(),
                DefaultTask {
                    description: "Run Go tests",
                    command: "go test ./...".to_string(),
                    argv: argv(&["go", "test", "./..."]),
                    depends_on: vec!["build".to_string()],
                    cache: true,
                    inputs: vec!["**/*.go", "go.mod", "go.sum"],
                },
            );
            tasks.insert(
                "lint".to_string(),
                DefaultTask {
                    description: "Run go vet",
                    command: "go vet ./...".to_string(),
                    argv: argv(&["go", "vet", "./..."]),
                    depends_on: vec!["build".to_string()],
                    cache: true,
                    inputs: vec!["**/*.go", "go.mod", "go.sum"],
                },
            );
        }
        _ => {}
    }
    tasks
}

fn build_tasks(
    package: &Package,
    scripts: &BTreeSet<String>,
    config: &ForgeConfig,
    diagnostics: &mut Vec<Diagnostic>,
) -> Vec<Task> {
    let mut defaults = default_tasks_for(package, scripts);
    let mut names: BTreeSet<String> = defaults.keys().cloned().collect();
    names.extend(config.tasks.keys().cloned());
    let mut tasks = Vec::new();
    for name in names {
        let base = defaults.remove(&name);
        let configured = config.tasks.get(&name);
        let task_argv = configured
            .map(|task| task.argv.clone())
            .filter(|argv| !argv.is_empty())
            .or_else(|| base.as_ref().map(|task| task.argv.clone()))
            .unwrap_or_default();
        let command = configured
            .and_then(|task| task.cmd.clone())
            .or_else(|| base.as_ref().map(|task| task.command.clone()))
            .or_else(|| (!task_argv.is_empty()).then(|| task_argv.join(" ")));
        let Some(command) = command else {
            diagnostics.push(diagnostic(
                "warning",
                "polyforge.task.missing_command",
                format!(
                    "task '{name}' has no command/argv and no built-in default for {}",
                    package.id
                ),
                Some(&package.id),
                Some(&name),
                None,
            ));
            continue;
        };
        let depends_on = configured
            .map(|task| task.depends_on.clone())
            .filter(|deps| !deps.is_empty())
            .or_else(|| base.as_ref().map(|task| task.depends_on.clone()))
            .unwrap_or_default();
        let description = configured
            .and_then(|task| task.description.clone())
            .or_else(|| base.as_ref().map(|task| task.description.to_string()))
            .unwrap_or_else(|| format!("Task {name} for {}", package.id));
        let cache = configured
            .and_then(|task| task.cache)
            .or_else(|| base.as_ref().map(|task| task.cache))
            .unwrap_or(true);
        let inputs = if let Some(config_task) = configured.filter(|task| !task.inputs.is_empty()) {
            config_task.inputs.clone()
        } else {
            base.as_ref()
                .map(|task| {
                    task.inputs
                        .iter()
                        .map(|input| (*input).to_string())
                        .collect()
                })
                .unwrap_or_default()
        };
        let outputs = configured
            .map(|task| task.outputs.clone())
            .unwrap_or_default();
        let env_passthrough = configured
            .map(|task| task.env_passthrough.clone())
            .unwrap_or_default();
        let sandbox = configured.and_then(|task| task.sandbox).unwrap_or(false);
        let network = configured
            .and_then(|task| task.network.clone())
            .unwrap_or_else(|| "allowed".to_string());
        tasks.push(Task {
            id: format!("//{}:{name}", package.id),
            package_id: package.id.clone(),
            name,
            description,
            command,
            argv: task_argv,
            depends_on,
            cache,
            inputs,
            outputs,
            env_passthrough,
            sandbox,
            network,
        });
    }
    tasks.sort_by(|left, right| left.id.cmp(&right.id));
    tasks
}

fn rust_toolchain_from_files(files: &BTreeMap<String, Vec<u8>>) -> Option<String> {
    if let Some(bytes) = files.get("rust-toolchain.toml") {
        if let Ok(text) = std::str::from_utf8(bytes) {
            if let Ok(table) = text.parse::<toml::Table>() {
                if let Some(channel) = table
                    .get("toolchain")
                    .and_then(toml::Value::as_table)
                    .and_then(|toolchain| toolchain.get("channel"))
                    .and_then(toml::Value::as_str)
                {
                    return Some(channel.trim().to_string());
                }
            }
        }
    }
    if let Some(bytes) = files.get("rust-toolchain") {
        if let Ok(text) = std::str::from_utf8(bytes) {
            let trimmed = text.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.lines().next().unwrap_or(trimmed).trim().to_string());
            }
        }
    }
    None
}

pub fn load_workspace(root: &Path) -> Result<LoadedWorkspace, PolyForgeError> {
    let canonical_root = fs::canonicalize(root).map_err(|error| io_error(root, error))?;
    if !canonical_root.is_dir() {
        return Err(PolyForgeError::Workspace(format!(
            "{} is not a directory",
            root.display()
        )));
    }
    let (config, config_path) = load_config(&canonical_root)?;
    let workspace_name = config
        .workspace
        .name
        .clone()
        .or_else(|| {
            canonical_root
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
        })
        .unwrap_or_else(|| "workspace".to_string());
    let config_sha256 = match &config_path {
        Some(path) => read_manifest_bytes(&canonical_root, path)
            .ok()
            .flatten()
            .map(|bytes| sha256_digest(&bytes)),
        None => None,
    };
    let mut diagnostics = Vec::new();
    let (files, lockfiles) = collect_files(&canonical_root, &config, &mut diagnostics);
    let mut by_dir: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    for (relative, bytes) in &files {
        let name = relative.rsplit('/').next().unwrap_or(relative);
        if !matches!(
            name,
            "Cargo.toml" | "package.json" | "pyproject.toml" | "requirements.txt" | "go.mod"
        ) {
            continue;
        }
        let dir = relative
            .rsplit_once('/')
            .map(|(dir, _)| dir.to_string())
            .unwrap_or_default();
        by_dir
            .entry(dir)
            .or_default()
            .insert(name.to_string(), bytes.clone());
    }
    let mut drafts = Vec::new();
    for (dir, manifests) in &by_dir {
        if !path_selected(&config.workspace, dir) {
            continue;
        }
        let before = drafts.len();
        if let Some(bytes) = manifests.get("Cargo.toml") {
            if let Ok(text) = std::str::from_utf8(bytes) {
                let manifest = join_rel(if dir.is_empty() { "." } else { dir }, "Cargo.toml");
                parse_cargo_manifest(
                    text,
                    dir,
                    &manifest,
                    &sha256_digest(bytes),
                    &mut drafts,
                    &mut diagnostics,
                );
            }
        }
        if let Some(bytes) = manifests.get("package.json") {
            if let Ok(text) = std::str::from_utf8(bytes) {
                let manifest = join_rel(if dir.is_empty() { "." } else { dir }, "package.json");
                parse_package_json(
                    text,
                    dir,
                    &manifest,
                    &sha256_digest(bytes),
                    &mut drafts,
                    &mut diagnostics,
                );
            }
        }
        if let Some(bytes) = manifests.get("pyproject.toml") {
            if let Ok(text) = std::str::from_utf8(bytes) {
                let manifest = join_rel(if dir.is_empty() { "." } else { dir }, "pyproject.toml");
                parse_pyproject(
                    text,
                    dir,
                    &manifest,
                    &sha256_digest(bytes),
                    &mut drafts,
                    &mut diagnostics,
                );
            }
        }
        if let Some(bytes) = manifests.get("go.mod") {
            if let Ok(text) = std::str::from_utf8(bytes) {
                let manifest = join_rel(if dir.is_empty() { "." } else { dir }, "go.mod");
                parse_go_mod(text, dir, &manifest, &sha256_digest(bytes), &mut drafts);
            }
        }
        if drafts.len() == before {
            if let Some(bytes) = manifests.get("requirements.txt") {
                if let Ok(text) = std::str::from_utf8(bytes) {
                    let manifest =
                        join_rel(if dir.is_empty() { "." } else { dir }, "requirements.txt");
                    parse_requirements(text, dir, &manifest, &sha256_digest(bytes), &mut drafts);
                }
            }
        }
    }
    let config_bytes = config_path
        .as_ref()
        .and_then(|path| read_manifest_bytes(&canonical_root, path).ok().flatten())
        .unwrap_or_default();
    let config_digest = sha256_digest(&config_bytes);
    if (config.package.is_some() || (!config.tasks.is_empty() && drafts.is_empty()))
        && !drafts.iter().any(|draft| draft.root == ".")
    {
        let generic = config.package.as_ref();
        drafts.push(PackageDraft {
            id: "root".to_string(),
            name: generic
                .and_then(|package| package.name.clone())
                .unwrap_or_else(|| workspace_name.clone()),
            kind: generic
                .and_then(|package| package.kind.clone())
                .unwrap_or_else(|| "generic".to_string()),
            root: ".".to_string(),
            manifest_path: config_path
                .clone()
                .unwrap_or_else(|| "Forge.toml".to_string()),
            version: None,
            manifest_sha256: config_digest,
            deps: Vec::new(),
            scripts: BTreeSet::new(),
            module_path: None,
        });
    }
    drafts.sort_by(|left, right| {
        (&left.root, &left.kind, &left.name).cmp(&(&right.root, &right.kind, &right.name))
    });
    let mut used_ids = BTreeSet::new();
    for draft in &mut drafts {
        let base = draft.id.clone();
        let mut candidate = base.clone();
        if used_ids.contains(&candidate) {
            candidate = format!("{base}-{}", draft.kind);
            let mut suffix = 2u32;
            while used_ids.contains(&candidate) {
                candidate = format!("{base}-{}-{suffix}", draft.kind);
                suffix += 1;
            }
        }
        draft.id = candidate.clone();
        used_ids.insert(candidate);
    }
    let scripts_by_id: BTreeMap<String, BTreeSet<String>> = drafts
        .iter()
        .map(|draft| (draft.id.clone(), draft.scripts.clone()))
        .collect();
    let packages: Vec<Package> = drafts
        .iter()
        .map(|draft| Package {
            id: draft.id.clone(),
            name: draft.name.clone(),
            kind: draft.kind.clone(),
            root: draft.root.clone(),
            manifest_path: draft.manifest_path.clone(),
            version: draft.version.clone(),
            manifest_sha256: draft.manifest_sha256.clone(),
        })
        .collect();
    let mut edges: BTreeSet<DependencyEdge> = BTreeSet::new();
    for draft in &drafts {
        for dep in &draft.deps {
            let mut target = None;
            if let Some(path) = &dep.path {
                let wanted = normalize_join_rel(&draft.root, path);
                target = drafts.iter().find(|candidate| candidate.root == wanted);
            }
            if target.is_none() {
                target = drafts.iter().find(|candidate| {
                    candidate.name.eq_ignore_ascii_case(&dep.name)
                        || candidate
                            .module_path
                            .as_ref()
                            .is_some_and(|module| module == &dep.name)
                });
            }
            if let Some(target) = target {
                if target.id != draft.id {
                    edges.insert(DependencyEdge {
                        from: draft.id.clone(),
                        to: target.id.clone(),
                        kind: dep.kind.clone(),
                    });
                }
            }
        }
    }
    for (from_key, targets) in &config.dependencies {
        let from = drafts.iter().find(|draft| {
            draft.id == *from_key || draft.name == *from_key || draft.root == *from_key
        });
        let Some(from) = from else {
            diagnostics.push(diagnostic(
                "warning",
                "polyforge.dependency.unknown_source",
                format!("manual dependency source '{from_key}' does not match a package"),
                Some(from_key),
                None,
                None,
            ));
            continue;
        };
        for target_key in targets {
            let target = drafts.iter().find(|draft| {
                draft.id == *target_key || draft.name == *target_key || draft.root == *target_key
            });
            match target {
                Some(target) if target.id != from.id => {
                    edges.insert(DependencyEdge {
                        from: from.id.clone(),
                        to: target.id.clone(),
                        kind: "manual".to_string(),
                    });
                }
                Some(_) => {}
                None => diagnostics.push(diagnostic(
                    "warning",
                    "polyforge.dependency.unknown_target",
                    format!("manual dependency target '{target_key}' does not match a package"),
                    Some(&from.id),
                    None,
                    None,
                )),
            }
        }
    }
    let edges: Vec<DependencyEdge> = edges.into_iter().collect();
    let mut tasks = Vec::new();
    for package in &packages {
        let scripts = scripts_by_id.get(&package.id).cloned().unwrap_or_default();
        tasks.extend(build_tasks(package, &scripts, &config, &mut diagnostics));
    }
    tasks.sort_by(|left, right| left.id.cmp(&right.id));
    let mut tools = config.tools.clone();
    if !tools.contains_key("rust") {
        if let Some(channel) = rust_toolchain_from_files(&files) {
            tools.insert("rust".to_string(), channel);
        }
    }
    diagnostics.sort_by(|left, right| {
        (&left.code, &left.primary, &left.message).cmp(&(
            &right.code,
            &right.primary,
            &right.message,
        ))
    });
    diagnostics.dedup_by(|left, right| left == right);
    Ok(LoadedWorkspace {
        root: canonical_root,
        workspace_name,
        config_path,
        config_sha256,
        config,
        packages,
        edges,
        tasks,
        diagnostics,
        lockfiles,
        tools,
    })
}

pub fn graph_document(workspace: &LoadedWorkspace) -> Value {
    json!({
        "schema_version": GRAPH_SCHEMA_VERSION,
        "workspace": workspace.workspace_name,
        "packages": workspace.packages,
        "edges": workspace.edges,
        "tasks": workspace.tasks,
        "diagnostics": workspace.diagnostics,
        "limitations": polyforge_limitations(),
    })
}

pub fn context_document(workspace: &LoadedWorkspace) -> Value {
    json!({
        "schema_version": CONTEXT_SCHEMA_VERSION,
        "workspace": workspace.workspace_name,
        "config_path": workspace.config_path,
        "packages": workspace.packages,
        "edges": workspace.edges,
        "tasks": workspace.tasks,
        "tools": workspace.tools,
        "lockfiles": workspace.lockfiles,
        "diagnostics": workspace.diagnostics,
        "limitations": polyforge_limitations(),
    })
}

fn escape_dot_label(text: &str) -> String {
    text.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn escape_mermaid_label(text: &str) -> String {
    text.replace('"', "#quot;").replace(['[', ']'], " ")
}

pub fn graph_text(workspace: &LoadedWorkspace) -> String {
    let mut out = String::new();
    out.push_str(&format!("workspace: {}\n", workspace.workspace_name));
    out.push_str(&format!("packages: {}\n", workspace.packages.len()));
    for package in &workspace.packages {
        out.push_str(&format!(
            "  {} ({}) kind={} manifest={}\n",
            package.id, package.name, package.kind, package.manifest_path
        ));
    }
    out.push_str(&format!("edges: {}\n", workspace.edges.len()));
    for edge in &workspace.edges {
        out.push_str(&format!("  {} -> {} [{}]\n", edge.from, edge.to, edge.kind));
    }
    out.push_str(&format!("tasks: {}\n", workspace.tasks.len()));
    for task in &workspace.tasks {
        out.push_str(&format!("  {}: {}\n", task.id, task.command));
    }
    if !workspace.diagnostics.is_empty() {
        out.push_str("diagnostics:\n");
        for diagnostic in &workspace.diagnostics {
            out.push_str(&format!(
                "  [{}] {}: {}\n",
                diagnostic.severity, diagnostic.code, diagnostic.message
            ));
        }
    }
    out
}

pub fn graph_dot(workspace: &LoadedWorkspace) -> String {
    let mut out = String::from("digraph polyforge {\n  rankdir=LR;\n");
    for package in &workspace.packages {
        out.push_str(&format!(
            "  \"{}\" [label=\"{}\"];\n",
            escape_dot_label(&package.id),
            escape_dot_label(&format!("{} ({})", package.name, package.kind))
        ));
    }
    for edge in &workspace.edges {
        out.push_str(&format!(
            "  \"{}\" -> \"{}\" [label=\"{}\"];\n",
            escape_dot_label(&edge.from),
            escape_dot_label(&edge.to),
            escape_dot_label(&edge.kind)
        ));
    }
    out.push_str("}\n");
    out
}

pub fn graph_mermaid(workspace: &LoadedWorkspace) -> String {
    let mut out = String::from("graph TD\n");
    let mut ids = BTreeMap::new();
    for (index, package) in workspace.packages.iter().enumerate() {
        let node = format!("p{index}");
        out.push_str(&format!(
            "  {node}[\"{} ({})\"]\n",
            escape_mermaid_label(&package.name),
            escape_mermaid_label(&package.id)
        ));
        ids.insert(package.id.clone(), node);
    }
    for edge in &workspace.edges {
        if let (Some(from), Some(to)) = (ids.get(&edge.from), ids.get(&edge.to)) {
            out.push_str(&format!(
                "  {from} -->|{}| {to}\n",
                escape_mermaid_label(&edge.kind)
            ));
        }
    }
    if workspace.packages.is_empty() {
        out.push_str("  empty[\"No packages detected\"]\n");
    }
    out
}

fn task_by_id<'a>(workspace: &'a LoadedWorkspace, id: &str) -> Option<&'a Task> {
    workspace.tasks.iter().find(|task| task.id == id)
}

fn find_task<'a>(workspace: &'a LoadedWorkspace, package_id: &str, name: &str) -> Option<&'a Task> {
    workspace
        .tasks
        .iter()
        .find(|task| task.package_id == package_id && task.name == name)
}

fn package_dependencies<'a>(workspace: &'a LoadedWorkspace, package_id: &str) -> Vec<&'a str> {
    workspace
        .edges
        .iter()
        .filter(|edge| edge.from == package_id)
        .map(|edge| edge.to.as_str())
        .collect()
}

fn resolve_task_dep<'a>(
    workspace: &'a LoadedWorkspace,
    current: &Task,
    spec: &str,
) -> Vec<&'a Task> {
    if let Some(name) = spec.strip_prefix('^') {
        let mut out: Vec<&Task> = package_dependencies(workspace, &current.package_id)
            .into_iter()
            .filter_map(|package| find_task(workspace, package, name))
            .collect();
        out.sort_by(|left, right| left.id.cmp(&right.id));
        return out;
    }
    if let Some(name) = spec.strip_prefix("*:") {
        let mut out: Vec<&Task> = workspace
            .tasks
            .iter()
            .filter(|task| task.name == name)
            .collect();
        out.sort_by(|left, right| left.id.cmp(&right.id));
        return out;
    }
    if let Some(rest) = spec.strip_prefix("//") {
        if let Some((package, name)) = rest.split_once(':') {
            let id = format!("//{package}:{name}");
            return task_by_id(workspace, &id).into_iter().collect();
        }
        let id = format!("//{rest}:{}", current.name);
        return task_by_id(workspace, &id).into_iter().collect();
    }
    find_task(workspace, &current.package_id, spec)
        .into_iter()
        .collect()
}

pub fn plan_document(
    workspace: &LoadedWorkspace,
    task_name: &str,
    package_filter: Option<&str>,
) -> Result<Value, PolyForgeError> {
    if package_filter.is_some_and(|filter| {
        !workspace
            .packages
            .iter()
            .any(|package| package.id == filter || package.name.eq_ignore_ascii_case(filter))
    }) {
        return Err(PolyForgeError::NotFound(format!(
            "package '{}'",
            package_filter.unwrap_or_default()
        )));
    }
    let mut roots: Vec<&Task> = workspace
        .tasks
        .iter()
        .filter(|task| task.name == task_name)
        .filter(|task| {
            package_filter.is_none_or(|filter| {
                task.package_id == filter
                    || workspace.packages.iter().any(|package| {
                        package.id == task.package_id && package.name.eq_ignore_ascii_case(filter)
                    })
            })
        })
        .collect();
    roots.sort_by(|left, right| left.id.cmp(&right.id));
    if roots.is_empty() {
        return Err(PolyForgeError::NotFound(format!(
            "task '{task_name}' on the requested package selection"
        )));
    }
    let mut diagnostics = Vec::new();
    let mut states: BTreeMap<String, u8> = BTreeMap::new();
    let mut order: Vec<&Task> = Vec::new();
    let mut resolved: BTreeMap<String, Vec<String>> = BTreeMap::new();
    fn visit<'a>(
        workspace: &'a LoadedWorkspace,
        task: &'a Task,
        states: &mut BTreeMap<String, u8>,
        order: &mut Vec<&'a Task>,
        resolved: &mut BTreeMap<String, Vec<String>>,
        diagnostics: &mut Vec<Diagnostic>,
    ) {
        match states.get(&task.id).copied() {
            Some(2) => return,
            Some(1) => return,
            _ => {}
        }
        states.insert(task.id.clone(), 1);
        let mut deps = Vec::new();
        for spec in &task.depends_on {
            let targets = resolve_task_dep(workspace, task, spec);
            if targets.is_empty() {
                diagnostics.push(diagnostic(
                    "warning",
                    "polyforge.task.dependency_missing",
                    format!(
                        "task '{}' depends on '{spec}', which was not found",
                        task.id
                    ),
                    Some(&task.package_id),
                    Some(&task.id),
                    None,
                ));
                continue;
            }
            for target in targets {
                if target.id == task.id {
                    continue;
                }
                deps.push(target.id.clone());
                match states.get(&target.id).copied() {
                    Some(1) => {
                        diagnostics.push(diagnostic(
                            "error",
                            "PF-GRAPH-001",
                            format!(
                                "cycle detected in task graph: '{}' and '{}' depend on each other",
                                task.id, target.id
                            ),
                            Some(&target.package_id),
                            Some(&target.id),
                            None,
                        ));
                    }
                    Some(2) => {}
                    _ => {
                        visit(workspace, target, states, order, resolved, diagnostics);
                    }
                }
            }
        }
        deps.sort();
        deps.dedup();
        resolved.insert(task.id.clone(), deps);
        states.insert(task.id.clone(), 2);
        order.push(task);
    }
    for root in &roots {
        visit(
            workspace,
            root,
            &mut states,
            &mut order,
            &mut resolved,
            &mut diagnostics,
        );
    }
    let nodes: Vec<Value> = order
        .iter()
        .map(|task| {
            let deps = resolved.get(&task.id).cloned().unwrap_or_default();
            json!({
                "task_id": task.id,
                "package_id": task.package_id,
                "name": task.name,
                "description": task.description,
                "command": task.command,
                "cache": task.cache,
                "sandbox": task.sandbox,
                "network": task.network,
                "depends_on": task.depends_on,
                "depends_on_task_ids": deps,
            })
        })
        .collect();
    let mut edges = Vec::new();
    for task in &order {
        if let Some(deps) = resolved.get(&task.id) {
            for dep in deps {
                edges.push(json!({"from": dep, "to": task.id}));
            }
        }
    }
    diagnostics.sort_by(|left, right| {
        (&left.code, &left.primary, &left.message).cmp(&(
            &right.code,
            &right.primary,
            &right.message,
        ))
    });
    Ok(json!({
        "schema_version": PLAN_SCHEMA_VERSION,
        "workspace": workspace.workspace_name,
        "task": task_name,
        "package_filter": package_filter,
        "nodes": nodes,
        "edges": edges,
        "diagnostics": diagnostics,
        "limitations": polyforge_limitations(),
    }))
}

fn normalize_changed_path(input: &str) -> Option<String> {
    let normalized = input.trim().replace('\\', "/");
    let mut parts = Vec::new();
    for part in normalized.split('/') {
        match part {
            "" | "." => {}
            ".." => return None,
            other => parts.push(other),
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

pub fn affected_document(
    workspace: &LoadedWorkspace,
    changed_paths: &[String],
    task_name: Option<&str>,
) -> Value {
    let mut normalized: Vec<String> = changed_paths
        .iter()
        .filter_map(|path| normalize_changed_path(path))
        .collect();
    normalized.sort();
    normalized.dedup();
    let mut direct: BTreeSet<String> = BTreeSet::new();
    let mut unmatched = Vec::new();
    for changed in &normalized {
        let mut best_len = 0usize;
        let mut matched = Vec::new();
        for package in &workspace.packages {
            let root = package.root.as_str();
            let matches = if root == "." {
                Some(0)
            } else if changed == root
                || changed
                    .strip_prefix(root)
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                Some(root.len())
            } else {
                None
            };
            let Some(matches) = matches else {
                continue;
            };
            if root != "." && matches > best_len {
                best_len = matches;
                matched.clear();
                matched.push(package.id.clone());
            } else if matches == best_len && (root == "." || matches > 0) {
                matched.push(package.id.clone());
            }
        }
        if matched.is_empty() {
            unmatched.push(changed.clone());
        } else {
            direct.extend(matched);
        }
    }
    let mut dependents: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for edge in &workspace.edges {
        dependents
            .entry(edge.to.clone())
            .or_default()
            .insert(edge.from.clone());
    }
    let mut via: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut queue: VecDeque<String> = VecDeque::new();
    for package in &direct {
        via.insert(package.clone(), None);
        queue.push_back(package.clone());
    }
    while let Some(package) = queue.pop_front() {
        let Some(children) = dependents.get(&package) else {
            continue;
        };
        for child in children {
            if !via.contains_key(child) {
                via.insert(child.clone(), Some(package.clone()));
                queue.push_back(child.clone());
            }
        }
    }
    let affected: Vec<Value> = via
        .iter()
        .map(|(package, source)| {
            json!({
                "package_id": package,
                "direct": direct.contains(package),
                "via": source,
            })
        })
        .collect();
    let affected_tasks: Vec<String> = match task_name {
        Some(name) => via
            .keys()
            .filter_map(|package| {
                workspace
                    .tasks
                    .iter()
                    .find(|task| task.package_id == *package && task.name == name)
                    .map(|task| task.id.clone())
            })
            .collect(),
        None => Vec::new(),
    };
    json!({
        "schema_version": AFFECTED_SCHEMA_VERSION,
        "workspace": workspace.workspace_name,
        "changed_paths": normalized,
        "unmatched_paths": unmatched,
        "affected": affected,
        "task": task_name,
        "affected_tasks": affected_tasks,
        "limitations": polyforge_limitations(),
    })
}

pub fn explain_document(
    workspace: &LoadedWorkspace,
    target: &str,
) -> Result<Value, PolyForgeError> {
    let trimmed = target.trim();
    if trimmed.contains(':') {
        let id = if trimmed.starts_with("//") {
            trimmed.to_string()
        } else {
            format!("//{trimmed}")
        };
        let Some(task) = task_by_id(workspace, &id) else {
            return Err(PolyForgeError::NotFound(format!("task '{target}'")));
        };
        let dependents: Vec<&str> = workspace
            .tasks
            .iter()
            .filter(|candidate| {
                candidate.depends_on.iter().any(|spec| {
                    spec == &task.name
                        || spec == &format!("^{}", task.name)
                        || spec == &format!("*:{}", task.name)
                })
            })
            .map(|candidate| candidate.id.as_str())
            .collect();
        return Ok(json!({
            "schema_version": EXPLAIN_SCHEMA_VERSION,
            "kind": "task",
            "workspace": workspace.workspace_name,
            "task": task,
            "potential_dependents": dependents,
            "limitations": polyforge_limitations(),
        }));
    }
    let package = workspace
        .packages
        .iter()
        .find(|package| package.id == trimmed || package.name.eq_ignore_ascii_case(trimmed));
    if let Some(package) = package {
        let outgoing: Vec<&DependencyEdge> = workspace
            .edges
            .iter()
            .filter(|edge| edge.from == package.id)
            .collect();
        let incoming: Vec<&DependencyEdge> = workspace
            .edges
            .iter()
            .filter(|edge| edge.to == package.id)
            .collect();
        let tasks: Vec<&Task> = workspace
            .tasks
            .iter()
            .filter(|task| task.package_id == package.id)
            .collect();
        return Ok(json!({
            "schema_version": EXPLAIN_SCHEMA_VERSION,
            "kind": "package",
            "workspace": workspace.workspace_name,
            "package": package,
            "dependencies": outgoing,
            "dependents": incoming,
            "tasks": tasks,
            "limitations": polyforge_limitations(),
        }));
    }
    if let Some(task) = workspace
        .tasks
        .iter()
        .find(|task| task.id == trimmed || task.name == trimmed)
    {
        return Ok(json!({
            "schema_version": EXPLAIN_SCHEMA_VERSION,
            "kind": "task",
            "workspace": workspace.workspace_name,
            "task": task,
            "limitations": polyforge_limitations(),
        }));
    }
    Err(PolyForgeError::NotFound(format!(
        "package or task '{target}'"
    )))
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockPackage {
    pub id: String,
    pub name: String,
    pub language: String,
    pub manifest_path: String,
    pub manifest_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockTool {
    pub name: String,
    pub version: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockTask {
    pub id: String,
    pub package_id: String,
    pub name: String,
    pub definition_hash: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct Lockfile {
    pub version: u32,
    pub polyforge_version: String,
    pub workspace_graph_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_hash: Option<String>,
    pub packages: Vec<LockPackage>,
    pub tools: Vec<LockTool>,
    pub tasks: Vec<LockTask>,
    pub lockfiles: Vec<FileHash>,
}

fn task_definition_hash(task: &Task) -> String {
    let definition = json!({
        "package_id": task.package_id,
        "name": task.name,
        "description": task.description,
        "command": task.command,
        "argv": task.argv,
        "depends_on": task.depends_on,
        "cache": task.cache,
        "inputs": task.inputs,
        "outputs": task.outputs,
        "env_passthrough": task.env_passthrough,
        "sandbox": task.sandbox,
        "network": task.network,
    });
    sha256_digest(definition.to_string().as_bytes())
}

pub fn build_lockfile(workspace: &LoadedWorkspace) -> Lockfile {
    let graph_view = json!({
        "packages": workspace.packages,
        "edges": workspace.edges,
        "tasks": workspace.tasks,
    });
    let packages = workspace
        .packages
        .iter()
        .map(|package| LockPackage {
            id: package.id.clone(),
            name: package.name.clone(),
            language: package.kind.clone(),
            manifest_path: package.manifest_path.clone(),
            manifest_hash: package.manifest_sha256.clone(),
        })
        .collect();
    let tools = workspace
        .tools
        .iter()
        .map(|(name, version)| LockTool {
            name: name.clone(),
            version: version.clone(),
            source: "Forge.toml or rust-toolchain".to_string(),
        })
        .collect();
    let tasks = workspace
        .tasks
        .iter()
        .map(|task| LockTask {
            id: task.id.clone(),
            package_id: task.package_id.clone(),
            name: task.name.clone(),
            definition_hash: task_definition_hash(task),
        })
        .collect();
    Lockfile {
        version: LOCKFILE_VERSION,
        polyforge_version: MODULE_VERSION.to_string(),
        workspace_graph_hash: sha256_digest(graph_view.to_string().as_bytes()),
        config_hash: workspace.config_sha256.clone(),
        packages,
        tools,
        tasks,
        lockfiles: workspace.lockfiles.clone(),
    }
}

fn toml_string(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if other.is_control() => out.push_str(&format!("\\u{:04x}", other as u32)),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

pub fn render_lockfile(lockfile: &Lockfile) -> Result<String, PolyForgeError> {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(out, "version = {}", lockfile.version);
    let _ = writeln!(
        out,
        "polyforge_version = {}",
        toml_string(&lockfile.polyforge_version)
    );
    let _ = writeln!(
        out,
        "workspace_graph_hash = {}",
        toml_string(&lockfile.workspace_graph_hash)
    );
    if let Some(config_hash) = &lockfile.config_hash {
        let _ = writeln!(out, "config_hash = {}", toml_string(config_hash));
    }
    for package in &lockfile.packages {
        let _ = writeln!(out, "\n[[packages]]");
        let _ = writeln!(out, "id = {}", toml_string(&package.id));
        let _ = writeln!(out, "name = {}", toml_string(&package.name));
        let _ = writeln!(out, "language = {}", toml_string(&package.language));
        let _ = writeln!(
            out,
            "manifest_path = {}",
            toml_string(&package.manifest_path)
        );
        let _ = writeln!(
            out,
            "manifest_hash = {}",
            toml_string(&package.manifest_hash)
        );
    }
    for tool in &lockfile.tools {
        let _ = writeln!(out, "\n[[tools]]");
        let _ = writeln!(out, "name = {}", toml_string(&tool.name));
        let _ = writeln!(out, "version = {}", toml_string(&tool.version));
        let _ = writeln!(out, "source = {}", toml_string(&tool.source));
    }
    for task in &lockfile.tasks {
        let _ = writeln!(out, "\n[[tasks]]");
        let _ = writeln!(out, "id = {}", toml_string(&task.id));
        let _ = writeln!(out, "package_id = {}", toml_string(&task.package_id));
        let _ = writeln!(out, "name = {}", toml_string(&task.name));
        let _ = writeln!(
            out,
            "definition_hash = {}",
            toml_string(&task.definition_hash)
        );
    }
    for file in &lockfile.lockfiles {
        let _ = writeln!(out, "\n[[lockfiles]]");
        let _ = writeln!(out, "path = {}", toml_string(&file.path));
        let _ = writeln!(out, "sha256 = {}", toml_string(&file.sha256));
    }
    Ok(out)
}

pub fn verify_lockfile(
    workspace: &LoadedWorkspace,
    lock_text: &str,
) -> Result<(bool, Vec<String>), PolyForgeError> {
    let expected: Lockfile = toml::from_str(lock_text)
        .map_err(|error| PolyForgeError::InvalidLockfile(error.message().to_string()))?;
    let current = build_lockfile(workspace);
    let mut differences = Vec::new();
    if expected.version != current.version {
        differences.push(format!(
            "lock version {} != current {}",
            expected.version, current.version
        ));
    }
    if expected.polyforge_version != current.polyforge_version {
        differences.push(format!(
            "polyforge_version {} != current {}",
            expected.polyforge_version, current.polyforge_version
        ));
    }
    if expected.workspace_graph_hash != current.workspace_graph_hash {
        differences.push("workspace graph hash changed".to_string());
    }
    if expected.config_hash != current.config_hash {
        differences.push("Forge.toml/config hash changed".to_string());
    }
    let expected_packages: BTreeMap<&str, &LockPackage> = expected
        .packages
        .iter()
        .map(|package| (package.id.as_str(), package))
        .collect();
    let current_packages: BTreeMap<&str, &LockPackage> = current
        .packages
        .iter()
        .map(|package| (package.id.as_str(), package))
        .collect();
    for (id, package) in &expected_packages {
        match current_packages.get(id) {
            None => differences.push(format!("package '{id}' is no longer present")),
            Some(other) if *package != *other => {
                differences.push(format!("package '{id}' manifest/metadata changed"));
            }
            _ => {}
        }
    }
    for id in current_packages.keys() {
        if !expected_packages.contains_key(id) {
            differences.push(format!("package '{id}' is new"));
        }
    }
    let expected_tasks: BTreeMap<&str, &str> = expected
        .tasks
        .iter()
        .map(|task| (task.id.as_str(), task.definition_hash.as_str()))
        .collect();
    let current_tasks: BTreeMap<&str, &str> = current
        .tasks
        .iter()
        .map(|task| (task.id.as_str(), task.definition_hash.as_str()))
        .collect();
    for (id, hash) in &expected_tasks {
        match current_tasks.get(id) {
            None => differences.push(format!("task '{id}' is no longer present")),
            Some(other) if *hash != *other => {
                differences.push(format!("task '{id}' definition changed"));
            }
            _ => {}
        }
    }
    for id in current_tasks.keys() {
        if !expected_tasks.contains_key(id) {
            differences.push(format!("task '{id}' is new"));
        }
    }
    let expected_tools: BTreeMap<&str, &str> = expected
        .tools
        .iter()
        .map(|tool| (tool.name.as_str(), tool.version.as_str()))
        .collect();
    let current_tools: BTreeMap<&str, &str> = current
        .tools
        .iter()
        .map(|tool| (tool.name.as_str(), tool.version.as_str()))
        .collect();
    if expected_tools != current_tools {
        differences.push("tool versions changed".to_string());
    }
    let expected_lockfiles: BTreeMap<&str, &str> = expected
        .lockfiles
        .iter()
        .map(|file| (file.path.as_str(), file.sha256.as_str()))
        .collect();
    let current_lockfiles: BTreeMap<&str, &str> = current
        .lockfiles
        .iter()
        .map(|file| (file.path.as_str(), file.sha256.as_str()))
        .collect();
    if expected_lockfiles != current_lockfiles {
        differences.push("ecosystem lockfile hashes changed".to_string());
    }
    Ok((differences.is_empty(), differences))
}

pub fn changed_paths_from_git(root: &Path, base: &str) -> Result<Vec<String>, PolyForgeError> {
    let output = std::process::Command::new("git")
        .arg("-C")
        .arg(root)
        .arg("diff")
        .arg("--name-only")
        .arg("--diff-filter=ACMRTUXB")
        .arg(base)
        .output()
        .map_err(|error| PolyForgeError::Workspace(format!("could not run git diff: {error}")))?;
    if !output.status.success() {
        return Err(PolyForgeError::Workspace(format!(
            "git diff against '{base}' failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    let mut paths: Vec<String> = String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect();
    paths.sort();
    paths.dedup();
    Ok(paths)
}

pub fn github_actions_workflow(workspace: &LoadedWorkspace) -> String {
    format!(
        "name: PolyForge CI ({name})\n\non:\n  pull_request:\n  push:\n    branches: [main]\n\njobs:\n  polyforge:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          fetch-depth: 0\n      - name: Detect workspace\n        run: pcara polyforge detect . --json\n      - name: Plan affected tests\n        run: pcara polyforge affected . --base origin/main --task test --json\n"
        , name = workspace.workspace_name
    )
}

/// Deterministic CryptoSec worker profile command id for a PolyForge task id.
/// The profile command id namespace only allows lower-case letters, digits,
/// `.`, `_` and `-`; package/task characters are replaced by a stable hash.
pub fn worker_command_id(task_id: &str) -> String {
    let digest = Sha256::digest(task_id.as_bytes());
    format!("pf-{}", hex::encode(&digest[..8]))
}

#[derive(Debug, Clone)]
pub struct WorkerProfileSpec {
    pub name: Option<String>,
    pub runtime_version: String,
    pub runtime_sha256: Option<String>,
    pub rootfs_sha256: String,
    pub archive_format: String,
    pub sbom_sha256: String,
    pub reviewer: String,
    pub review_date: String,
    pub toolchain: Vec<(String, String)>,
    pub env: BTreeMap<String, String>,
}

fn sanitize_profile_name(name: &str) -> String {
    let mut out = String::new();
    for ch in name.chars() {
        let lower = ch.to_ascii_lowercase();
        if lower.is_ascii_alphanumeric() || matches!(lower, '.' | '_' | '-') {
            out.push(lower);
        } else if !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= 64 {
            break;
        }
    }
    let trimmed = out.trim_matches(|ch| ch == '.' || ch == '_' || ch == '-');
    if trimmed.is_empty() {
        "polyforge-workspace".to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

/// Build a valid `cryptosec-worker-profile` JSON document for the tasks in a
/// PolyForge plan. It does not execute anything. Every command's argv comes
/// from the PolyForge task (no shell evaluation); limits stay within the
/// ADR-0031 ceilings.
pub fn build_worker_profile_document(
    workspace: &LoadedWorkspace,
    task_name: &str,
    package_filter: Option<&str>,
    spec: &WorkerProfileSpec,
) -> Result<Value, PolyForgeError> {
    let plan = plan_document(workspace, task_name, package_filter)?;
    let nodes = plan["nodes"]
        .as_array()
        .ok_or_else(|| PolyForgeError::Workspace("plan has no nodes".to_string()))?;
    let mut tasks = Vec::new();
    for node in nodes {
        let Some(task_id) = node["task_id"].as_str() else {
            continue;
        };
        let Some(task) = task_by_id(workspace, task_id) else {
            continue;
        };
        if task.argv.is_empty() {
            return Err(PolyForgeError::Workspace(format!(
                "task '{}' has no argv; worker execution requires explicit argv (no shell)",
                task.id
            )));
        }
        tasks.push(task);
    }
    if tasks.is_empty() || tasks.len() > 32 {
        return Err(PolyForgeError::Workspace(format!(
            "plan has {} task(s); a worker profile accepts 1 to 32 commands",
            tasks.len()
        )));
    }
    if !matches!(spec.archive_format.as_str(), "tar" | "tar.gz") {
        return Err(PolyForgeError::InvalidConfig(format!(
            "unsupported archive format '{}'; use tar or tar.gz",
            spec.archive_format
        )));
    }
    let profile_name = spec
        .name
        .clone()
        .unwrap_or_else(|| format!("polyforge-{}", workspace.workspace_name));
    let profile_name = sanitize_profile_name(&profile_name);
    let mut toolchain: Vec<Value> = if spec.toolchain.is_empty() {
        workspace
            .tools
            .iter()
            .map(|(name, version)| json!({"name": name, "version": version}))
            .collect()
    } else {
        spec.toolchain
            .iter()
            .map(|(name, version)| json!({"name": name, "version": version}))
            .collect()
    };
    if toolchain.is_empty() {
        toolchain.push(json!({"name": "workspace", "version": "unpinned"}));
    }
    let commands: Vec<Value> = tasks
        .iter()
        .map(|task| {
            json!({
                "id": worker_command_id(&task.id),
                "argv": task.argv,
                "workdir": "/work/repo",
                "timeout_seconds": 900,
            })
        })
        .collect();
    let mut env = spec.env.clone();
    if env.is_empty() {
        env.insert(
            "PATH".to_string(),
            "/usr/local/cargo/bin:/usr/local/bin:/usr/bin:/bin".to_string(),
        );
        env.insert(
            "CARGO_TARGET_DIR".to_string(),
            "/work/scratch/target".to_string(),
        );
    }
    let mut backend = json!({
        "kind": "gvisor-runsc",
        "runtime_version": spec.runtime_version,
        "platform": "auto",
    });
    if let Some(runtime_sha256) = &spec.runtime_sha256 {
        if let Some(object) = backend.as_object_mut() {
            object.insert("runtime_sha256".to_string(), json!(runtime_sha256));
        }
    }
    Ok(json!({
        "profile_version": "1.0.0",
        "name": profile_name,
        "backend": backend,
        "image": {
            "rootfs_sha256": spec.rootfs_sha256,
            "format": spec.archive_format,
            "sbom_sha256": spec.sbom_sha256,
            "license_review": {
                "reviewer": spec.reviewer,
                "date": spec.review_date,
            },
        },
        "toolchain": toolchain,
        "workload": {"uid": 65534, "gid": 65534},
        "inputs": {"repository_mount": "/work/repo", "dependencies": []},
        "scratch": {"mount": "/work/scratch", "size_mb": 3072},
        "commands": commands,
        "outputs": [],
        "limits": {
            "cpus": 4,
            "memory_mb": 4096,
            "pids": 512,
            "stdout_bytes": 4_194_304,
            "stderr_bytes": 4_194_304,
            "wall_seconds": 900,
        },
        "network": "none",
        "env": env,
    }))
}

fn hash_task_inputs(
    workspace: &LoadedWorkspace,
    package: &Package,
    task: &Task,
) -> Result<(String, u64), PolyForgeError> {
    if task.inputs.is_empty() {
        return Ok((sha256_digest(b"[]"), 0));
    }
    let mut excluded: BTreeSet<String> = DEFAULT_EXCLUDED_DIRS
        .iter()
        .map(|name| (*name).to_string())
        .collect();
    for name in &workspace.config.workspace.exclude {
        if !name.contains('*') && !name.contains('/') {
            excluded.insert(name.clone());
        }
    }
    let mut builder = WalkBuilder::new(&workspace.root);
    builder
        .hidden(false)
        .git_ignore(true)
        .git_global(false)
        .git_exclude(true)
        .follow_links(false);
    let filter_dirs = excluded.clone();
    builder.filter_entry(move |entry| {
        if entry.depth() == 0 {
            return true;
        }
        if entry.file_type().is_some_and(|kind| kind.is_dir()) {
            !filter_dirs.contains(&entry.file_name().to_string_lossy().to_string())
        } else {
            true
        }
    });
    let prefix = if package.root == "." {
        String::new()
    } else {
        format!("{}/", package.root)
    };
    let mut inputs = Vec::new();
    for result in builder.build() {
        let entry = result.map_err(|error| PolyForgeError::Workspace(format!("walk: {error}")))?;
        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }
        let Ok(relative) = entry.path().strip_prefix(&workspace.root) else {
            continue;
        };
        let relative = sanitize_rel_path(relative);
        let local = if prefix.is_empty() {
            relative.as_str()
        } else if let Some(rest) = relative.strip_prefix(&prefix) {
            rest
        } else {
            continue;
        };
        if !task
            .inputs
            .iter()
            .any(|pattern| glob_matches(pattern, local))
        {
            continue;
        }
        let bytes = fs::read(entry.path()).map_err(|error| io_error(entry.path(), error))?;
        inputs.push(json!({"path": local, "sha256": sha256_digest(&bytes)}));
    }
    inputs.sort_by(|left, right| left["path"].as_str().cmp(&right["path"].as_str()));
    let count = inputs.len() as u64;
    let value = Value::Array(inputs);
    Ok((sha256_digest(value.to_string().as_bytes()), count))
}

/// Compute deterministic cache-key components for every task in a plan. No
/// command runs and no cache is populated or restored.
pub fn cache_key_document(
    workspace: &LoadedWorkspace,
    task_name: &str,
    package_filter: Option<&str>,
) -> Result<Value, PolyForgeError> {
    let plan = plan_document(workspace, task_name, package_filter)?;
    let lock = build_lockfile(workspace);
    let nodes = plan["nodes"]
        .as_array()
        .ok_or_else(|| PolyForgeError::Workspace("plan has no nodes".to_string()))?;
    let tools_value = serde_json::to_value(&workspace.tools)
        .map_err(|error| PolyForgeError::Workspace(error.to_string()))?;
    let lockfiles_value = serde_json::to_value(&workspace.lockfiles)
        .map_err(|error| PolyForgeError::Workspace(error.to_string()))?;
    let mut entries = Vec::new();
    for node in nodes {
        let Some(task_id) = node["task_id"].as_str() else {
            continue;
        };
        let Some(task) = task_by_id(workspace, task_id) else {
            continue;
        };
        let Some(package) = workspace
            .packages
            .iter()
            .find(|package| package.id == task.package_id)
        else {
            continue;
        };
        let (input_hash, input_count) = hash_task_inputs(workspace, package, task)?;
        let definition_hash = task_definition_hash(task);
        let components = json!({
            "task_definition": definition_hash,
            "inputs": input_hash,
            "input_file_count": input_count,
            "config": workspace.config_sha256,
            "tools": tools_value,
            "lockfiles": lockfiles_value,
            "workspace_graph": lock.workspace_graph_hash,
        });
        let cache_key = sha256_digest(components.to_string().as_bytes());
        entries.push(json!({
            "task_id": task.id,
            "cache_key": cache_key,
            "components": components,
        }));
    }
    Ok(json!({
        "schema_version": "polyforge.cache.v1",
        "workspace": workspace.workspace_name,
        "task": task_name,
        "package_filter": package_filter,
        "entries": entries,
        "limitations": [
            "Cache keys are deterministic metadata only; no task executes and no cache restore or remote cache is enabled.",
            "Inputs are files matched by declared task input patterns inside the package root, excluding default/configured ignored directories.",
            "Toolchain versions come from static Forge.toml/rust-toolchain data; installed compiler versions are not probed."
        ],
    }))
}
