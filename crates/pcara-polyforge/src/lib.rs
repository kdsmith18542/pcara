//! Optional PolyForge module for PCARA: workspace discovery, package/task
//! graphs, planning, affected packages, context, lockfiles, worker-profile
//! generation, local cache metadata/restore helpers and analyzer presets.
//!
//! Discovery, planning, cache lookup/restore and analyzer presets execute no
//! repository code. Task execution happens only in the CLI through the
//! existing opt-in Linux gVisor worker (ADR-0027/ADR-0031); this crate never
//! starts a process.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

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
    #[error("remote cache error: {0}")]
    Remote(String),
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
    pub cache: CacheConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct CacheConfig {
    pub enabled: Option<bool>,
    pub path: Option<String>,
    pub mode: Option<String>,
    pub remote: Option<RemoteCacheConfig>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct RemoteCacheConfig {
    /// HTTP(S) base URL of a PolyForge cache server (no credentials in URL).
    pub url: Option<String>,
    /// Environment variable containing the bearer token (never the token itself).
    pub token_env: Option<String>,
    /// Pull remote entries on local miss (default true when a URL is configured).
    pub pull: Option<bool>,
    /// Push newly stored local entries (default false).
    pub push: Option<bool>,
    /// Network timeout in seconds (default 15, allowed 1..=300).
    pub timeout_seconds: Option<u64>,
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
        "Discovery, planning, affected analysis, context, lockfiles, cache keys, cache lookup/restore and analyzer presets execute no task command, package manager, compiler, test or repository code.".to_string(),
        "Task execution happens only through the opt-in ADR-0027/ADR-0031 Linux gVisor worker using a validated worker profile; there is no host or shell fallback.".to_string(),
        "The local cache stores/restores declared worker scratch outputs and skips matching cached tasks; the optional HTTP remote cache is configured explicitly under [cache.remote] and verifies remote blobs before local use.".to_string(),
        "Package dependencies are read from static manifests and manual Forge.toml declarations; dynamic resolution, build scripts, features and registry metadata are not evaluated.".to_string(),
        "Only workspace-local dependency edges are emitted; external/system dependencies are not listed.".to_string(),
        "Toolchain versions reflect Forge.toml and static rust-toolchain files; no compiler or package manager is invoked for metadata.".to_string(),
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
    outputs: Vec<&'static str>,
    sandbox: bool,
    network: &'static str,
}

fn argv(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_string()).collect()
}

/// Built-in security analyzer wrappers. They are ordinary explicit-argv tasks
/// (`argv` is required for worker execution); no tool is invoked by planning,
/// profile generation or cache commands. Since the worker network is `none`,
/// the analyzer and its vulnerability database must be baked into the pinned
/// toolchain image or supplied as a verified dependency archive.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct AnalyzerPreset {
    pub id: &'static str,
    pub language: &'static str,
    pub task_name: &'static str,
    pub description: &'static str,
    pub argv: Vec<&'static str>,
    pub network: &'static str,
    pub cache: bool,
}

impl AnalyzerPreset {
    pub fn command(&self) -> String {
        self.argv.join(" ")
    }
}

pub fn analyzer_presets() -> Vec<AnalyzerPreset> {
    vec![
        AnalyzerPreset {
            id: "rust-cargo-audit",
            language: "rust",
            task_name: "audit",
            description: "Rust dependency vulnerability audit (cargo-audit)",
            argv: vec!["cargo", "audit"],
            network: "none",
            cache: false,
        },
        AnalyzerPreset {
            id: "node-npm-audit",
            language: "node",
            task_name: "audit",
            description: "Node dependency vulnerability audit (npm audit)",
            argv: vec!["npm", "audit", "--json"],
            network: "none",
            cache: false,
        },
        AnalyzerPreset {
            id: "python-pip-audit",
            language: "python",
            task_name: "audit",
            description: "Python dependency vulnerability audit (pip-audit)",
            argv: vec!["pip-audit"],
            network: "none",
            cache: false,
        },
        AnalyzerPreset {
            id: "go-govulncheck",
            language: "go",
            task_name: "audit",
            description: "Go vulnerability audit (govulncheck)",
            argv: vec!["govulncheck", "./..."],
            network: "none",
            cache: false,
        },
    ]
}

fn default_task(
    description: &'static str,
    command: impl Into<String>,
    argv: Vec<String>,
    depends_on: Vec<String>,
    cache: bool,
    inputs: Vec<&'static str>,
) -> DefaultTask {
    DefaultTask {
        description,
        command: command.into(),
        argv,
        depends_on,
        cache,
        inputs,
        outputs: Vec::new(),
        sandbox: false,
        network: "allowed",
    }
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
                default_task(
                    "Build the Rust package",
                    format!("cargo build -p {}", package.name),
                    vec![
                        "cargo".to_string(),
                        "build".to_string(),
                        "-p".to_string(),
                        package.name.clone(),
                    ],
                    vec!["^build".to_string()],
                    true,
                    vec!["src/**", "Cargo.toml"],
                ),
            );
            tasks.insert(
                "test".to_string(),
                default_task(
                    "Run cargo tests for the Rust package",
                    format!("cargo test -p {}", package.name),
                    vec![
                        "cargo".to_string(),
                        "test".to_string(),
                        "-p".to_string(),
                        package.name.clone(),
                    ],
                    vec!["build".to_string()],
                    true,
                    vec!["src/**", "tests/**", "Cargo.toml"],
                ),
            );
            tasks.insert(
                "lint".to_string(),
                default_task(
                    "Run clippy for the Rust package",
                    format!("cargo clippy -p {} --all-targets", package.name),
                    vec![
                        "cargo".to_string(),
                        "clippy".to_string(),
                        "-p".to_string(),
                        package.name.clone(),
                        "--all-targets".to_string(),
                    ],
                    vec!["build".to_string()],
                    true,
                    vec!["src/**", "Cargo.toml"],
                ),
            );
            tasks.insert(
                "fmt".to_string(),
                default_task(
                    "Check Rust formatting",
                    "cargo fmt --check",
                    argv(&["cargo", "fmt", "--check"]),
                    Vec::new(),
                    false,
                    vec!["src/**", "Cargo.toml"],
                ),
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
                        default_task(
                            description,
                            format!("npm run {name}"),
                            vec!["npm".to_string(), "run".to_string(), name.to_string()],
                            depends_on.into_iter().map(str::to_string).collect(),
                            cache,
                            vec!["src/**", "package.json"],
                        ),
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
                    default_task(
                        description,
                        command,
                        argv(&command_argv),
                        Vec::new(),
                        true,
                        vec!["**/*.py", "pyproject.toml"],
                    ),
                );
            }
        }
        "go" => {
            tasks.insert(
                "build".to_string(),
                default_task(
                    "Build the Go module",
                    "go build ./...",
                    argv(&["go", "build", "./..."]),
                    vec!["^build".to_string()],
                    true,
                    vec!["**/*.go", "go.mod", "go.sum"],
                ),
            );
            tasks.insert(
                "test".to_string(),
                default_task(
                    "Run Go tests",
                    "go test ./...",
                    argv(&["go", "test", "./..."]),
                    vec!["build".to_string()],
                    true,
                    vec!["**/*.go", "go.mod", "go.sum"],
                ),
            );
            tasks.insert(
                "lint".to_string(),
                default_task(
                    "Run go vet",
                    "go vet ./...",
                    argv(&["go", "vet", "./..."]),
                    vec!["build".to_string()],
                    true,
                    vec!["**/*.go", "go.mod", "go.sum"],
                ),
            );
        }
        _ => {}
    }
    for preset in analyzer_presets()
        .into_iter()
        .filter(|preset| preset.language == package.kind)
    {
        tasks.insert(
            preset.task_name.to_string(),
            DefaultTask {
                description: preset.description,
                command: preset.command(),
                argv: preset
                    .argv
                    .iter()
                    .map(|value| (*value).to_string())
                    .collect(),
                depends_on: Vec::new(),
                cache: preset.cache,
                inputs: Vec::new(),
                outputs: Vec::new(),
                sandbox: true,
                network: preset.network,
            },
        );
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
        let configured_argv = configured
            .map(|task| task.argv.clone())
            .filter(|argv| !argv.is_empty());
        let has_configured_argv = configured_argv.is_some();
        let configured_cmd = configured.and_then(|task| task.cmd.clone());
        let task_argv = if let Some(argv) = configured_argv {
            argv
        } else if configured_cmd.is_some() {
            // A configured shell-style override must not inherit a built-in
            // argv: the two would describe different commands, and worker
            // execution refuses shell-only tasks instead of guessing.
            Vec::new()
        } else {
            base.as_ref()
                .map(|task| task.argv.clone())
                .unwrap_or_default()
        };
        let command = configured_cmd
            .or_else(|| {
                if !has_configured_argv {
                    base.as_ref().map(|task| task.command.clone())
                } else {
                    None
                }
            })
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
            .unwrap_or_else(|| {
                base.as_ref()
                    .map(|task| {
                        task.outputs
                            .iter()
                            .map(|output| (*output).to_string())
                            .collect()
                    })
                    .unwrap_or_default()
            });
        let env_passthrough = configured
            .map(|task| task.env_passthrough.clone())
            .unwrap_or_default();
        let sandbox = configured
            .and_then(|task| task.sandbox)
            .or_else(|| base.as_ref().map(|task| task.sandbox))
            .unwrap_or(false);
        let network = configured
            .and_then(|task| task.network.clone())
            .or_else(|| base.as_ref().map(|task| task.network.to_string()))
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
    validate_cache_config(&config.cache)?;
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
    let mut outputs: BTreeMap<String, Value> = BTreeMap::new();
    for task in &tasks {
        for output in &task.outputs {
            if !valid_output_path(output) {
                return Err(PolyForgeError::Workspace(format!(
                    "task '{}' output '{}' is not a plain relative path allowed by the worker profile",
                    task.id, output
                )));
            }
            outputs.insert(
                output.clone(),
                json!({"path": output, "max_bytes": 67_108_864u64}),
            );
        }
    }
    if outputs.len() > 64 {
        return Err(PolyForgeError::Workspace(format!(
            "plan declares {} outputs; a worker profile accepts at most 64",
            outputs.len()
        )));
    }
    let outputs: Vec<Value> = outputs.into_values().collect();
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
        "outputs": outputs,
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

pub const CACHE_ENTRY_VERSION: &str = "polyforge.cache-entry.v1";
pub const CACHE_STATS_VERSION: &str = "polyforge.cache-stats.v1";
pub const CACHE_EXPLAIN_VERSION: &str = "polyforge.cache-explain.v1";
pub const CACHE_CLEAN_VERSION: &str = "polyforge.cache-clean.v1";
static CACHE_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheInput {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheOutputArtifact {
    pub path: String,
    /// `sha256:<hex>` digest of the cached output file.
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CacheEntry {
    pub schema_version: String,
    pub workspace: String,
    pub task_id: String,
    pub cache_key: String,
    pub profile_digest: Option<String>,
    #[serde(default)]
    pub components: Value,
    #[serde(default)]
    pub inputs: Vec<CacheInput>,
    pub outputs: Vec<CacheOutputArtifact>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CacheLookup {
    Hit(CacheEntry),
    Miss,
    Corrupt(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheKeyMaterial {
    pub task_id: String,
    pub cache_key: String,
    pub components: Value,
    pub inputs: Vec<CacheInput>,
}

fn validate_cache_config(cache: &CacheConfig) -> Result<(), PolyForgeError> {
    if let Some(mode) = &cache.mode {
        if mode != "local" {
            return Err(PolyForgeError::InvalidConfig(format!(
                "unsupported cache.mode '{mode}'; only 'local' is supported"
            )));
        }
    }
    let configured = cache.path.as_deref().unwrap_or(".polyforge/cache");
    if configured.trim().is_empty() || configured.contains('\\') || configured.contains(':') {
        return Err(PolyForgeError::InvalidConfig(format!(
            "cache.path '{configured}' must be a relative '/' -separated path inside the workspace"
        )));
    }
    let path = Path::new(configured);
    let mut has_normal = false;
    for component in path.components() {
        match component {
            Component::Normal(_) => has_normal = true,
            Component::CurDir => {}
            _ => {
                return Err(PolyForgeError::InvalidConfig(format!(
                    "cache.path '{configured}' must stay inside the workspace"
                )))
            }
        }
    }
    if !has_normal {
        return Err(PolyForgeError::InvalidConfig(
            "cache.path must name a subdirectory of the workspace".to_string(),
        ));
    }
    if let Some(remote) = &cache.remote {
        let url = remote.url.as_deref().ok_or_else(|| {
            PolyForgeError::InvalidConfig(
                "[cache.remote] requires a url when the table is present".to_string(),
            )
        })?;
        normalize_remote_url(url).map_err(PolyForgeError::InvalidConfig)?;
        let token_env = remote
            .token_env
            .as_deref()
            .unwrap_or("POLYFORGE_CACHE_TOKEN");
        let mut chars = token_env.chars();
        let valid_env = chars
            .next()
            .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_')
            && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_');
        if !valid_env {
            return Err(PolyForgeError::InvalidConfig(format!(
                "cache.remote.token_env '{token_env}' is not a valid environment variable name"
            )));
        }
        let timeout = remote.timeout_seconds.unwrap_or(15);
        if !(1..=300).contains(&timeout) {
            return Err(PolyForgeError::InvalidConfig(
                "cache.remote.timeout_seconds must be between 1 and 300".to_string(),
            ));
        }
    }
    Ok(())
}

fn normalize_remote_url(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let rest = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
        .ok_or_else(|| format!("cache.remote.url '{raw}' must start with http:// or https://"))?;
    if rest.is_empty()
        || rest.starts_with('/')
        || rest.contains('@')
        || rest.contains('?')
        || rest.contains('#')
        || rest.chars().any(char::is_whitespace)
    {
        return Err(format!(
            "cache.remote.url '{raw}' must be a plain HTTP(S) base URL without credentials, query or fragment"
        ));
    }
    Ok(trimmed.to_string())
}

/// Whether `[cache.remote]` is configured for this workspace.
pub fn remote_cache_configured(workspace: &LoadedWorkspace) -> bool {
    workspace.config.cache.remote.is_some()
}

/// Whether remote pulls are enabled (configured URL and `pull` not false).
pub fn remote_cache_pull_enabled(workspace: &LoadedWorkspace) -> bool {
    workspace
        .config
        .cache
        .remote
        .as_ref()
        .is_some_and(|remote| remote.pull.unwrap_or(true))
}

/// Whether remote pushes are enabled (configured URL and `push = true`).
pub fn remote_cache_push_enabled(workspace: &LoadedWorkspace) -> bool {
    workspace
        .config
        .cache
        .remote
        .as_ref()
        .is_some_and(|remote| remote.push.unwrap_or(false))
}

/// Local PolyForge cache directory (relative to workspace root; absolute,
/// parent-escaping or symlinked cache roots are refused by callers that use it).
pub fn cache_directory(workspace: &LoadedWorkspace) -> Result<PathBuf, PolyForgeError> {
    validate_cache_config(&workspace.config.cache)?;
    let configured = workspace
        .config
        .cache
        .path
        .as_deref()
        .unwrap_or(".polyforge/cache");
    let mut current = workspace.root.clone();
    for component in configured.split('/') {
        if component == "." || component.is_empty() {
            continue;
        }
        current.push(component);
        if let Ok(metadata) = fs::symlink_metadata(&current) {
            if metadata.file_type().is_symlink() {
                return Err(PolyForgeError::Workspace(format!(
                    "cache path contains a symlink at {}",
                    current.display()
                )));
            }
        }
    }
    Ok(current)
}

fn valid_output_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 512
        && path.split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment
                    .chars()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
        })
}

fn normalize_sha256(value: &str) -> Option<String> {
    let hex = value.strip_prefix("sha256:").unwrap_or(value);
    if hex.len() == 64 && hex.chars().all(|ch| matches!(ch, '0'..='9' | 'a'..='f')) {
        Some(format!("sha256:{hex}"))
    } else {
        None
    }
}

fn safe_output_path(base: &Path, relative: &str) -> Result<PathBuf, String> {
    if !valid_output_path(relative) {
        return Err(format!("invalid relative output path '{relative}'"));
    }
    if let Ok(meta) = fs::symlink_metadata(base) {
        if meta.file_type().is_symlink() {
            return Err(format!("output base '{}' is a symlink", base.display()));
        }
    }
    let mut current = base.to_path_buf();
    for component in relative.split('/') {
        current.push(component);
        if let Ok(meta) = fs::symlink_metadata(&current) {
            if meta.file_type().is_symlink() {
                return Err(format!("output '{relative}' traverses a symlink"));
            }
        }
    }
    Ok(current)
}

fn unique_sibling(parent: &Path, prefix: &str) -> Result<PathBuf, PolyForgeError> {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    for _ in 0..128 {
        let counter = CACHE_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let candidate = parent.join(format!("{prefix}-{}-{nanos}-{counter}", std::process::id()));
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    Err(PolyForgeError::Workspace(format!(
        "could not allocate a temporary path under {}",
        parent.display()
    )))
}

fn unique_temp_dir(parent: &Path, prefix: &str) -> Result<PathBuf, PolyForgeError> {
    fs::create_dir_all(parent).map_err(|error| io_error(parent, error))?;
    for _ in 0..128 {
        let candidate = unique_sibling(parent, prefix)?;
        match fs::create_dir(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(io_error(&candidate, error)),
        }
    }
    Err(PolyForgeError::Workspace(format!(
        "could not create a temporary directory under {}",
        parent.display()
    )))
}

fn hash_task_inputs(
    workspace: &LoadedWorkspace,
    package: &Package,
    task: &Task,
) -> Result<(String, Vec<CacheInput>), PolyForgeError> {
    if task.inputs.is_empty() {
        return Ok((sha256_digest(b"[]"), Vec::new()));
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
        inputs.push(CacheInput {
            path: local.to_string(),
            sha256: sha256_digest(&bytes),
        });
    }
    inputs.sort_by(|left, right| left.path.cmp(&right.path));
    let value = serde_json::to_value(&inputs)
        .map_err(|error| PolyForgeError::Workspace(error.to_string()))?;
    Ok((sha256_digest(value.to_string().as_bytes()), inputs))
}

/// Compute the canonical components and cache key for one task. When a
/// validated worker profile digest is supplied it becomes part of the key, so
/// image/toolchain/profile changes invalidate local cache entries.
pub fn cache_key_material(
    workspace: &LoadedWorkspace,
    task: &Task,
    profile_digest: Option<&str>,
) -> Result<CacheKeyMaterial, PolyForgeError> {
    let package = workspace
        .packages
        .iter()
        .find(|package| package.id == task.package_id)
        .ok_or_else(|| PolyForgeError::NotFound(format!("package '{}'", task.package_id)))?;
    let lock = build_lockfile(workspace);
    let tools_value = serde_json::to_value(&workspace.tools)
        .map_err(|error| PolyForgeError::Workspace(error.to_string()))?;
    let lockfiles_value = serde_json::to_value(&workspace.lockfiles)
        .map_err(|error| PolyForgeError::Workspace(error.to_string()))?;
    let (input_hash, inputs) = hash_task_inputs(workspace, package, task)?;
    let definition_hash = task_definition_hash(task);
    let mut components = json!({
        "task_definition": definition_hash,
        "inputs": input_hash,
        "input_file_count": inputs.len(),
        "config": workspace.config_sha256,
        "tools": tools_value,
        "lockfiles": lockfiles_value,
        "workspace_graph": lock.workspace_graph_hash,
    });
    if let Some(digest) = profile_digest {
        if let Some(object) = components.as_object_mut() {
            object.insert("profile_digest".to_string(), json!(digest));
        }
    }
    let cache_key = sha256_digest(components.to_string().as_bytes());
    Ok(CacheKeyMaterial {
        task_id: task.id.clone(),
        cache_key,
        components,
        inputs,
    })
}

/// Compute deterministic cache-key components for every task in a plan. No
/// command runs and no cache is populated or restored.
pub fn cache_key_document(
    workspace: &LoadedWorkspace,
    task_name: &str,
    package_filter: Option<&str>,
) -> Result<Value, PolyForgeError> {
    cache_key_document_with_profile(workspace, task_name, package_filter, None)
}

/// Same as [`cache_key_document`] with an optional validated worker profile
/// digest, matching the key used by `pcara polyforge run`.
pub fn cache_key_document_with_profile(
    workspace: &LoadedWorkspace,
    task_name: &str,
    package_filter: Option<&str>,
    profile_digest: Option<&str>,
) -> Result<Value, PolyForgeError> {
    let plan = plan_document(workspace, task_name, package_filter)?;
    let nodes = plan["nodes"]
        .as_array()
        .ok_or_else(|| PolyForgeError::Workspace("plan has no nodes".to_string()))?;
    let mut entries = Vec::new();
    for node in nodes {
        let Some(task_id) = node["task_id"].as_str() else {
            continue;
        };
        let Some(task) = task_by_id(workspace, task_id) else {
            continue;
        };
        let material = cache_key_material(workspace, task, profile_digest)?;
        entries.push(json!({
            "task_id": material.task_id,
            "cache_key": material.cache_key,
            "components": material.components,
        }));
    }
    Ok(json!({
        "schema_version": "polyforge.cache.v1",
        "workspace": workspace.workspace_name,
        "task": task_name,
        "package_filter": package_filter,
        "profile_digest": profile_digest,
        "entries": entries,
        "limitations": [
            "Cache keys are deterministic metadata only; no task executes.",
            "Inputs are files matched by declared task input patterns inside the package root, excluding default/configured ignored directories.",
            "Toolchain versions come from static Forge.toml/rust-toolchain data; installed compiler versions are not probed.",
            "Only tasks with cache=true and explicit outputs can populate/restore local cache entries; remote cache is opt-in under [cache.remote]."
        ],
    }))
}

/// Add the worker profile digest to cache-key components and hash them.
pub fn cache_key_with_profile(components: &Value, profile_digest: &str) -> String {
    let mut combined = components.clone();
    if let Some(object) = combined.as_object_mut() {
        object.insert("profile_digest".to_string(), json!(profile_digest));
    }
    sha256_digest(combined.to_string().as_bytes())
}

fn cache_entry_dir(
    workspace: &LoadedWorkspace,
    cache_key: &str,
) -> Result<PathBuf, PolyForgeError> {
    let hex = cache_key
        .strip_prefix("sha256:")
        .filter(|value| value.len() == 64 && value.chars().all(|ch| ch.is_ascii_hexdigit()))
        .ok_or_else(|| {
            PolyForgeError::Workspace(format!("cache key '{cache_key}' is not a sha256 digest"))
        })?;
    Ok(cache_directory(workspace)?.join("tasks").join(hex))
}

fn verify_cache_blobs(entry_dir: &Path, outputs: &[CacheOutputArtifact]) -> Result<(), String> {
    if outputs.is_empty() {
        return Err("cache entry lists no outputs".to_string());
    }
    let blobs = entry_dir.join("outputs");
    for output in outputs {
        let normalized = normalize_sha256(&output.sha256)
            .ok_or_else(|| format!("output '{}' has an invalid sha256", output.path))?;
        let path = safe_output_path(&blobs, &output.path)?;
        let metadata = fs::symlink_metadata(&path)
            .map_err(|error| format!("output '{}' is missing: {error}", output.path))?;
        if !metadata.file_type().is_file() {
            return Err(format!("output '{}' is not a regular file", output.path));
        }
        if metadata.len() != output.bytes {
            return Err(format!(
                "output '{}' has {} bytes, expected {}",
                output.path,
                metadata.len(),
                output.bytes
            ));
        }
        let bytes = fs::read(&path)
            .map_err(|error| format!("cannot read output '{}': {error}", output.path))?;
        if sha256_digest(&bytes) != normalized {
            return Err(format!(
                "output '{}' failed sha256 verification",
                output.path
            ));
        }
    }
    Ok(())
}

/// Check whether a valid local cache entry exists for a task/key/profile.
/// Corrupt or missing blobs are reported rather than treated as hits.
pub fn cache_lookup(
    workspace: &LoadedWorkspace,
    task_id: &str,
    cache_key: &str,
    profile_digest: Option<&str>,
) -> Result<CacheLookup, PolyForgeError> {
    let entry_dir = cache_entry_dir(workspace, cache_key)?;
    if let Ok(metadata) = fs::symlink_metadata(&entry_dir) {
        if metadata.file_type().is_symlink() {
            return Ok(CacheLookup::Corrupt(
                "cache entry directory is a symlink".to_string(),
            ));
        }
    }
    let entry_path = entry_dir.join("entry.json");
    let metadata = match fs::symlink_metadata(&entry_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(CacheLookup::Miss),
        Err(error) => return Err(io_error(&entry_path, error)),
    };
    if metadata.file_type().is_symlink() {
        return Ok(CacheLookup::Corrupt(
            "cache entry metadata is a symlink".to_string(),
        ));
    }
    if metadata.len() > 1024 * 1024 {
        return Ok(CacheLookup::Corrupt(
            "cache entry metadata exceeds 1 MiB".to_string(),
        ));
    }
    let bytes = fs::read(&entry_path).map_err(|error| io_error(&entry_path, error))?;
    let entry: CacheEntry = match serde_json::from_slice(&bytes) {
        Ok(entry) => entry,
        Err(error) => {
            return Ok(CacheLookup::Corrupt(format!(
                "cache entry metadata is invalid JSON: {error}"
            )))
        }
    };
    if entry.schema_version != CACHE_ENTRY_VERSION {
        return Ok(CacheLookup::Corrupt(format!(
            "unsupported cache entry version '{}'",
            entry.schema_version
        )));
    }
    if entry.task_id != task_id
        || entry.cache_key != cache_key
        || entry.profile_digest.as_deref() != profile_digest
    {
        return Ok(CacheLookup::Corrupt(
            "cache entry identity does not match the requested task/key/profile".to_string(),
        ));
    }
    if let Err(reason) = verify_cache_blobs(&entry_dir, &entry.outputs) {
        return Ok(CacheLookup::Corrupt(reason));
    }
    Ok(CacheLookup::Hit(entry))
}

/// Copy a worker's declared outputs into the local content-addressed cache.
/// The caller must pass artifacts whose paths exactly match `task.outputs`.
pub fn store_cache_entry(
    workspace: &LoadedWorkspace,
    task: &Task,
    material: &CacheKeyMaterial,
    profile_digest: Option<&str>,
    source_outputs_dir: &Path,
    artifacts: &[CacheOutputArtifact],
) -> Result<CacheEntry, PolyForgeError> {
    if !task.cache {
        return Err(PolyForgeError::Workspace(format!(
            "task '{}' has cache=false",
            task.id
        )));
    }
    if task.outputs.is_empty() {
        return Err(PolyForgeError::Workspace(format!(
            "task '{}' declares no outputs; refusing to cache it",
            task.id
        )));
    }
    if material.task_id != task.id {
        return Err(PolyForgeError::Workspace(
            "cache key material belongs to a different task".to_string(),
        ));
    }
    if let Some(digest) = profile_digest {
        if material
            .components
            .get("profile_digest")
            .and_then(Value::as_str)
            != Some(digest)
        {
            return Err(PolyForgeError::Workspace(
                "cache key material was not computed with this profile digest".to_string(),
            ));
        }
    }
    let declared: BTreeSet<&str> = task.outputs.iter().map(String::as_str).collect();
    let provided: BTreeSet<&str> = artifacts.iter().map(|item| item.path.as_str()).collect();
    if declared != provided || artifacts.len() != provided.len() {
        return Err(PolyForgeError::Workspace(format!(
            "cache artifacts for '{}' must match the declared outputs exactly",
            task.id
        )));
    }
    let mut outputs = Vec::new();
    for artifact in artifacts {
        let sha256 = normalize_sha256(&artifact.sha256).ok_or_else(|| {
            PolyForgeError::Workspace(format!(
                "output '{}' has an invalid worker sha256",
                artifact.path
            ))
        })?;
        let source = safe_output_path(source_outputs_dir, &artifact.path)
            .map_err(PolyForgeError::Workspace)?;
        let metadata = fs::symlink_metadata(&source).map_err(|error| io_error(&source, error))?;
        if !metadata.file_type().is_file() {
            return Err(PolyForgeError::Workspace(format!(
                "output '{}' is not a regular file",
                artifact.path
            )));
        }
        let bytes = fs::read(&source).map_err(|error| io_error(&source, error))?;
        if bytes.len() as u64 != artifact.bytes || sha256_digest(&bytes) != sha256 {
            return Err(PolyForgeError::Workspace(format!(
                "output '{}' changed after the worker result was recorded",
                artifact.path
            )));
        }
        outputs.push(CacheOutputArtifact {
            path: artifact.path.clone(),
            sha256,
            bytes: artifact.bytes,
        });
    }
    outputs.sort_by(|left, right| left.path.cmp(&right.path));
    let entry = CacheEntry {
        schema_version: CACHE_ENTRY_VERSION.to_string(),
        workspace: workspace.workspace_name.clone(),
        task_id: task.id.clone(),
        cache_key: material.cache_key.clone(),
        profile_digest: profile_digest.map(str::to_string),
        components: material.components.clone(),
        inputs: material.inputs.clone(),
        outputs,
    };
    let entry_dir = cache_entry_dir(workspace, &material.cache_key)?;
    let tasks_dir = entry_dir
        .parent()
        .ok_or_else(|| {
            PolyForgeError::Workspace("cache tasks directory has no parent".to_string())
        })?
        .to_path_buf();
    fs::create_dir_all(&tasks_dir).map_err(|error| io_error(&tasks_dir, error))?;
    if let Ok(meta) = fs::symlink_metadata(&entry_dir) {
        if meta.file_type().is_symlink() {
            return Err(PolyForgeError::Workspace(format!(
                "cache entry path {} is a symlink",
                entry_dir.display()
            )));
        }
    }
    match cache_lookup(workspace, &task.id, &material.cache_key, profile_digest)? {
        CacheLookup::Hit(existing) => return Ok(existing),
        CacheLookup::Miss | CacheLookup::Corrupt(_) => {}
    }
    let temp = unique_temp_dir(&tasks_dir, ".tmp-entry")?;
    let result = (|| -> Result<CacheEntry, PolyForgeError> {
        let blobs = temp.join("outputs");
        for artifact in &entry.outputs {
            let source = safe_output_path(source_outputs_dir, &artifact.path)
                .map_err(PolyForgeError::Workspace)?;
            let target =
                safe_output_path(&blobs, &artifact.path).map_err(PolyForgeError::Workspace)?;
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|error| io_error(parent, error))?;
            }
            let bytes = fs::read(&source).map_err(|error| io_error(&source, error))?;
            fs::write(&target, &bytes).map_err(|error| io_error(&target, error))?;
        }
        let metadata = serde_json::to_vec_pretty(&entry)
            .map_err(|error| PolyForgeError::Workspace(error.to_string()))?;
        let metadata_path = temp.join("entry.json");
        fs::write(&metadata_path, metadata).map_err(|error| io_error(&metadata_path, error))?;
        if let Ok(meta) = fs::symlink_metadata(&entry_dir) {
            if meta.is_dir() {
                fs::remove_dir_all(&entry_dir).map_err(|error| io_error(&entry_dir, error))?;
            } else {
                return Err(PolyForgeError::Workspace(format!(
                    "cache entry path {} is not a directory",
                    entry_dir.display()
                )));
            }
        }
        fs::rename(&temp, &entry_dir).map_err(|error| io_error(&entry_dir, error))?;
        Ok(entry.clone())
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&temp);
    }
    result
}

/// Restore a verified cache entry's outputs into `destination` (normally the
/// task's `outputs/` directory). Restoration stages files in a temporary
/// sibling and swaps it into place, refusing symlink destinations.
pub fn restore_cache_entry(
    workspace: &LoadedWorkspace,
    entry: &CacheEntry,
    destination: &Path,
) -> Result<(), PolyForgeError> {
    if entry.schema_version != CACHE_ENTRY_VERSION {
        return Err(PolyForgeError::Workspace(format!(
            "unsupported cache entry version '{}'",
            entry.schema_version
        )));
    }
    let entry_dir = cache_entry_dir(workspace, &entry.cache_key)?;
    verify_cache_blobs(&entry_dir, &entry.outputs).map_err(PolyForgeError::Workspace)?;
    let parent = destination.parent().ok_or_else(|| {
        PolyForgeError::Workspace(format!(
            "restore destination {} has no parent directory",
            destination.display()
        ))
    })?;
    let temp = unique_temp_dir(parent, ".tmp-restore")?;
    let result = (|| -> Result<(), PolyForgeError> {
        let blobs = entry_dir.join("outputs");
        for artifact in &entry.outputs {
            let source =
                safe_output_path(&blobs, &artifact.path).map_err(PolyForgeError::Workspace)?;
            let target =
                safe_output_path(&temp, &artifact.path).map_err(PolyForgeError::Workspace)?;
            if let Some(target_parent) = target.parent() {
                fs::create_dir_all(target_parent)
                    .map_err(|error| io_error(target_parent, error))?;
            }
            let bytes = fs::read(&source).map_err(|error| io_error(&source, error))?;
            fs::write(&target, bytes).map_err(|error| io_error(&target, error))?;
        }
        match fs::symlink_metadata(destination) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(PolyForgeError::Workspace(format!(
                        "restore destination {} is not a regular directory",
                        destination.display()
                    )));
                }
                let backup = unique_sibling(parent, ".tmp-restore-backup")?;
                fs::rename(destination, &backup).map_err(|error| io_error(destination, error))?;
                match fs::rename(&temp, destination) {
                    Ok(()) => {
                        let _ = fs::remove_dir_all(&backup);
                    }
                    Err(error) => {
                        let _ = fs::rename(&backup, destination);
                        return Err(io_error(destination, error));
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::rename(&temp, destination).map_err(|error| io_error(destination, error))?;
            }
            Err(error) => return Err(io_error(destination, error)),
        }
        Ok(())
    })();
    if temp.exists() {
        let _ = fs::remove_dir_all(&temp);
    }
    result
}

fn directory_bytes(path: &Path) -> u64 {
    let mut total = 0u64;
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_file() {
            total += entry.metadata().map(|meta| meta.len()).unwrap_or(0);
        } else if file_type.is_dir() {
            total += directory_bytes(&entry.path());
        }
    }
    total
}

fn is_hex_key_dir(entry: &fs::DirEntry) -> bool {
    let name = entry.file_name();
    let name = name.to_string_lossy();
    name.len() == 64 && name.chars().all(|ch| ch.is_ascii_hexdigit())
}

/// Read local cache metadata for `polyforge cache stats`/`cache-stats`. Reads
/// files only; no task runs and no cache entry is modified.
pub fn cache_stats(workspace: &LoadedWorkspace) -> Result<Value, PolyForgeError> {
    let cache_dir = cache_directory(workspace)?;
    let tasks_dir = cache_dir.join("tasks");
    let mut entries = Vec::new();
    if let Ok(read_dir) = fs::read_dir(&tasks_dir) {
        let mut directories: Vec<PathBuf> = read_dir
            .flatten()
            .filter(|entry| {
                is_hex_key_dir(entry)
                    && entry
                        .file_type()
                        .is_ok_and(|kind| kind.is_dir() && !kind.is_symlink())
            })
            .map(|entry| entry.path())
            .collect();
        directories.sort();
        for directory in directories {
            let entry_path = directory.join("entry.json");
            let Ok(text) = fs::read_to_string(&entry_path) else {
                continue;
            };
            let Ok(value) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            entries.push(json!({
                "task_id": value["task_id"],
                "cache_key": value["cache_key"],
                "profile_digest": value["profile_digest"],
                "outputs": value["outputs"],
            }));
        }
    }
    Ok(json!({
        "schema_version": CACHE_STATS_VERSION,
        "workspace": workspace.workspace_name,
        "cache_enabled": workspace.config.cache.enabled.unwrap_or(true),
        "cache_mode": workspace.config.cache.mode.clone().unwrap_or_else(|| "local".to_string()),
        "cache_path": workspace.config.cache.path.clone().unwrap_or_else(|| ".polyforge/cache".to_string()),
        "entry_count": entries.len(),
        "total_bytes": directory_bytes(&cache_dir),
        "entries": entries,
    }))
}

/// Remove the local cache directory only. Refuses a symlinked cache root.
pub fn cache_clean(workspace: &LoadedWorkspace) -> Result<Value, PolyForgeError> {
    let cache_dir = cache_directory(workspace)?;
    let configured = workspace
        .config
        .cache
        .path
        .clone()
        .unwrap_or_else(|| ".polyforge/cache".to_string());
    match fs::symlink_metadata(&cache_dir) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(json!({
            "schema_version": CACHE_CLEAN_VERSION,
            "workspace": workspace.workspace_name,
            "cache_path": configured,
            "removed": false,
            "freed_bytes": 0,
        })),
        Err(error) => Err(io_error(&cache_dir, error)),
        Ok(metadata) => {
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                return Err(PolyForgeError::Workspace(format!(
                    "cache path {} is not a regular directory",
                    cache_dir.display()
                )));
            }
            let bytes = directory_bytes(&cache_dir);
            fs::remove_dir_all(&cache_dir).map_err(|error| io_error(&cache_dir, error))?;
            Ok(json!({
                "schema_version": CACHE_CLEAN_VERSION,
                "workspace": workspace.workspace_name,
                "cache_path": configured,
                "removed": true,
                "freed_bytes": bytes,
            }))
        }
    }
}

fn latest_cache_entry_for_task(
    workspace: &LoadedWorkspace,
    task_id: &str,
) -> Result<Option<CacheEntry>, PolyForgeError> {
    let tasks_dir = cache_directory(workspace)?.join("tasks");
    let Ok(read_dir) = fs::read_dir(&tasks_dir) else {
        return Ok(None);
    };
    let mut best: Option<(SystemTime, CacheEntry)> = None;
    for entry in read_dir.flatten() {
        if !is_hex_key_dir(&entry)
            || !entry
                .file_type()
                .is_ok_and(|kind| kind.is_dir() && !kind.is_symlink())
        {
            continue;
        }
        let entry_path = entry.path().join("entry.json");
        let Ok(bytes) = fs::read(&entry_path) else {
            continue;
        };
        let Ok(value) = serde_json::from_slice::<CacheEntry>(&bytes) else {
            continue;
        };
        if value.task_id != task_id {
            continue;
        }
        let modified = fs::metadata(&entry_path)
            .and_then(|metadata| metadata.modified())
            .unwrap_or(UNIX_EPOCH);
        let replace = best
            .as_ref()
            .is_none_or(|(best_time, _)| modified >= *best_time);
        if replace {
            best = Some((modified, value));
        }
    }
    Ok(best.map(|(_, entry)| entry))
}

fn resolve_cache_task<'a>(
    workspace: &'a LoadedWorkspace,
    task_spec: &str,
    package_filter: Option<&str>,
) -> Result<&'a Task, PolyForgeError> {
    if task_spec.starts_with("//") {
        let task = task_by_id(workspace, task_spec)
            .ok_or_else(|| PolyForgeError::NotFound(format!("task '{task_spec}'")))?;
        if let Some(filter) = package_filter {
            let matches = task.package_id == filter
                || workspace.packages.iter().any(|package| {
                    package.id == task.package_id && package.name.eq_ignore_ascii_case(filter)
                });
            if !matches {
                return Err(PolyForgeError::NotFound(format!(
                    "task '{task_spec}' in package '{filter}'"
                )));
            }
        }
        return Ok(task);
    }
    let candidates: Vec<&Task> = workspace
        .tasks
        .iter()
        .filter(|task| task.name == task_spec)
        .filter(|task| {
            package_filter.is_none_or(|filter| {
                task.package_id == filter
                    || workspace.packages.iter().any(|package| {
                        package.id == task.package_id && package.name.eq_ignore_ascii_case(filter)
                    })
            })
        })
        .collect();
    match candidates.as_slice() {
        [task] => Ok(task),
        [] => Err(PolyForgeError::NotFound(format!("task '{task_spec}'"))),
        _ => Err(PolyForgeError::NotFound(format!(
            "task name '{task_spec}' is ambiguous across packages; use a full task id such as '//package:task' or pass --package"
        ))),
    }
}

/// Explain a cache hit/miss for one task, including changed key components
/// and changed input files relative to the most recent stored entry.
pub fn explain_cache_document(
    workspace: &LoadedWorkspace,
    task_spec: &str,
    package_filter: Option<&str>,
    profile_digest: Option<&str>,
) -> Result<Value, PolyForgeError> {
    let task = resolve_cache_task(workspace, task_spec, package_filter)?;
    let limitations = json!([
        "Cache explain reads local cache metadata and current input contents; it executes no task.",
        "Pass --profile FILE to include the validated worker profile digest used by `polyforge run`.",
        "Remote cache is opt-in under [cache.remote]; this command reads only local cache metadata."
    ]);
    if workspace.config.cache.enabled == Some(false) {
        return Ok(json!({
            "schema_version": CACHE_EXPLAIN_VERSION,
            "workspace": workspace.workspace_name,
            "task_id": task.id,
            "cache_key": Value::Null,
            "profile_digest": profile_digest,
            "status": "disabled",
            "reason": "cache is disabled in Forge.toml ([cache] enabled = false)",
            "previous_cache_key": Value::Null,
            "changed_components": [],
            "unchanged_components": [],
            "changed_inputs": [],
            "components": Value::Null,
            "limitations": limitations,
        }));
    }
    let _ = cache_directory(workspace)?;
    if !task.cache {
        return Ok(json!({
            "schema_version": CACHE_EXPLAIN_VERSION,
            "workspace": workspace.workspace_name,
            "task_id": task.id,
            "cache_key": Value::Null,
            "profile_digest": profile_digest,
            "status": "uncacheable",
            "reason": "task has cache=false in Forge.toml",
            "previous_cache_key": Value::Null,
            "changed_components": [],
            "unchanged_components": [],
            "changed_inputs": [],
            "components": Value::Null,
            "limitations": limitations,
        }));
    }
    if task.outputs.is_empty() {
        return Ok(json!({
            "schema_version": CACHE_EXPLAIN_VERSION,
            "workspace": workspace.workspace_name,
            "task_id": task.id,
            "cache_key": Value::Null,
            "profile_digest": profile_digest,
            "status": "uncacheable",
            "reason": "task declares no outputs; local cache restore requires explicit outputs",
            "previous_cache_key": Value::Null,
            "changed_components": [],
            "unchanged_components": [],
            "changed_inputs": [],
            "components": Value::Null,
            "limitations": limitations,
        }));
    }
    let material = cache_key_material(workspace, task, profile_digest)?;
    let lookup = cache_lookup(workspace, &task.id, &material.cache_key, profile_digest)?;
    let all_component_keys: Vec<String> = material
        .components
        .as_object()
        .map(|object| object.keys().cloned().collect())
        .unwrap_or_default();
    if let CacheLookup::Hit(_) = &lookup {
        return Ok(json!({
            "schema_version": CACHE_EXPLAIN_VERSION,
            "workspace": workspace.workspace_name,
            "task_id": task.id,
            "cache_key": material.cache_key,
            "profile_digest": profile_digest,
            "status": "hit",
            "reason": "local cache entry exists and every output blob passed size and sha256 verification",
            "previous_cache_key": Value::Null,
            "changed_components": [],
            "unchanged_components": all_component_keys,
            "changed_inputs": [],
            "components": material.components,
            "limitations": limitations,
        }));
    }
    let previous = latest_cache_entry_for_task(workspace, &task.id)?;
    let mut changed_components = Vec::new();
    let mut unchanged_components = Vec::new();
    let mut changed_inputs = Vec::new();
    let mut previous_cache_key = Value::Null;
    if let Some(previous) = &previous {
        previous_cache_key = json!(previous.cache_key);
        let current_object = material.components.as_object();
        let previous_object = previous.components.as_object();
        let mut keys: BTreeSet<String> = all_component_keys.iter().cloned().collect();
        if let Some(object) = previous_object {
            keys.extend(object.keys().cloned());
        }
        for key in keys {
            let current = current_object.and_then(|object| object.get(&key));
            let old = previous_object.and_then(|object| object.get(&key));
            if current == old {
                unchanged_components.push(key);
            } else {
                changed_components.push(key);
            }
        }
        let previous_inputs: BTreeMap<&str, &str> = previous
            .inputs
            .iter()
            .map(|input| (input.path.as_str(), input.sha256.as_str()))
            .collect();
        let current_inputs: BTreeMap<&str, &str> = material
            .inputs
            .iter()
            .map(|input| (input.path.as_str(), input.sha256.as_str()))
            .collect();
        let mut paths: BTreeSet<&str> = previous_inputs.keys().copied().collect();
        paths.extend(current_inputs.keys().copied());
        for path in paths {
            match (previous_inputs.get(path), current_inputs.get(path)) {
                (None, Some(_)) => changed_inputs.push(json!({"path": path, "kind": "added"})),
                (Some(_), None) => changed_inputs.push(json!({"path": path, "kind": "removed"})),
                (Some(old), Some(new)) if old != new => {
                    changed_inputs.push(json!({"path": path, "kind": "modified"}));
                }
                _ => {}
            }
        }
    }
    let reason = match &lookup {
        CacheLookup::Corrupt(reason) => format!("cache entry is corrupt: {reason}"),
        CacheLookup::Miss
            if previous
                .as_ref()
                .is_some_and(|prev| prev.cache_key != material.cache_key) =>
        {
            "cache miss: key components or input files differ from the previous entry".to_string()
        }
        CacheLookup::Miss => {
            "cache miss: no valid local cache entry exists for this key".to_string()
        }
        CacheLookup::Hit(_) => unreachable!("hit returned above"),
    };
    Ok(json!({
        "schema_version": CACHE_EXPLAIN_VERSION,
        "workspace": workspace.workspace_name,
        "task_id": task.id,
        "cache_key": material.cache_key,
        "profile_digest": profile_digest,
        "status": "miss",
        "reason": reason,
        "previous_cache_key": previous_cache_key,
        "changed_components": changed_components,
        "unchanged_components": unchanged_components,
        "changed_inputs": changed_inputs,
        "components": material.components,
        "limitations": limitations,
    }))
}

pub const MAX_CACHE_ENTRY_BYTES: usize = 1024 * 1024;
pub const MAX_CACHE_OUTPUT_BYTES: u64 = 67_108_864;
pub const DEFAULT_REMOTE_MAX_ENTRIES: usize = 256;
pub const DEFAULT_REMOTE_MAX_TOTAL_BYTES: u64 = 512 * 1024 * 1024;

struct ResolvedRemoteCache {
    url: String,
    token: String,
    timeout: Duration,
}

impl ResolvedRemoteCache {
    fn from_workspace(workspace: &LoadedWorkspace) -> Result<Option<Self>, PolyForgeError> {
        let Some(remote) = &workspace.config.cache.remote else {
            return Ok(None);
        };
        let url = remote
            .url
            .as_deref()
            .ok_or_else(|| PolyForgeError::Remote("cache.remote.url is missing".to_string()))?;
        let url = normalize_remote_url(url).map_err(PolyForgeError::Remote)?;
        let token_env = remote
            .token_env
            .as_deref()
            .unwrap_or("POLYFORGE_CACHE_TOKEN");
        let token = std::env::var(token_env).map_err(|_| {
            PolyForgeError::Remote(format!(
                "remote cache token environment variable '{token_env}' is not set"
            ))
        })?;
        if token.trim().is_empty() {
            return Err(PolyForgeError::Remote(format!(
                "remote cache token environment variable '{token_env}' is empty"
            )));
        }
        let timeout = Duration::from_secs(remote.timeout_seconds.unwrap_or(15));
        Ok(Some(Self {
            url,
            token,
            timeout,
        }))
    }

    fn agent(&self) -> ureq::Agent {
        ureq::AgentBuilder::new()
            .timeout(self.timeout)
            .redirects(0)
            .build()
    }
}

fn cache_key_hex(cache_key: &str) -> Result<&str, PolyForgeError> {
    cache_key
        .strip_prefix("sha256:")
        .filter(|value| {
            value.len() == 64 && value.chars().all(|ch| matches!(ch, '0'..='9' | 'a'..='f'))
        })
        .ok_or_else(|| {
            PolyForgeError::Remote(format!("cache key '{cache_key}' is not a sha256 digest"))
        })
}

fn remote_task_url(
    remote: &ResolvedRemoteCache,
    cache_key: &str,
    suffix: &str,
) -> Result<String, PolyForgeError> {
    let key = cache_key_hex(cache_key)?;
    Ok(format!("{}/v1/cache/tasks/{key}{suffix}", remote.url))
}

fn remote_error(context: &str, error: ureq::Error) -> PolyForgeError {
    match error {
        ureq::Error::Status(status, _) => {
            PolyForgeError::Remote(format!("{context}: HTTP {status}"))
        }
        ureq::Error::Transport(transport) => {
            PolyForgeError::Remote(format!("{context}: {transport}"))
        }
    }
}

fn read_limited(reader: impl Read, limit: usize, context: &str) -> Result<Vec<u8>, PolyForgeError> {
    let mut bytes = Vec::new();
    let cap = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    reader
        .take(cap)
        .read_to_end(&mut bytes)
        .map_err(|error| PolyForgeError::Remote(format!("{context}: {error}")))?;
    if bytes.len() > limit {
        return Err(PolyForgeError::Remote(format!(
            "{context}: response exceeds {limit} bytes"
        )));
    }
    Ok(bytes)
}

fn remote_get(
    remote: &ResolvedRemoteCache,
    url: &str,
    limit: usize,
    context: &str,
) -> Result<Option<Vec<u8>>, PolyForgeError> {
    let agent = remote.agent();
    match agent
        .get(url)
        .set("Authorization", &format!("Bearer {}", remote.token))
        .call()
    {
        Ok(response) => Ok(Some(read_limited(response.into_reader(), limit, context)?)),
        Err(ureq::Error::Status(404, _)) => Ok(None),
        Err(error) => Err(remote_error(context, error)),
    }
}

fn remote_put(
    remote: &ResolvedRemoteCache,
    url: &str,
    body: &[u8],
    content_type: &str,
    context: &str,
) -> Result<(), PolyForgeError> {
    let agent = remote.agent();
    match agent
        .put(url)
        .set("Authorization", &format!("Bearer {}", remote.token))
        .set("Content-Type", content_type)
        .send_bytes(body)
    {
        Ok(_) => Ok(()),
        Err(error) => Err(remote_error(context, error)),
    }
}

fn validate_remote_entry(
    entry: &CacheEntry,
    task: &Task,
    material: &CacheKeyMaterial,
    profile_digest: Option<&str>,
) -> Result<Vec<CacheOutputArtifact>, PolyForgeError> {
    if entry.schema_version != CACHE_ENTRY_VERSION {
        return Err(PolyForgeError::Remote(format!(
            "unsupported remote cache entry version '{}'",
            entry.schema_version
        )));
    }
    if entry.task_id != task.id
        || entry.cache_key != material.cache_key
        || entry.profile_digest.as_deref() != profile_digest
    {
        return Err(PolyForgeError::Remote(
            "remote cache entry identity does not match the requested task/key/profile".to_string(),
        ));
    }
    let declared: BTreeSet<&str> = task.outputs.iter().map(String::as_str).collect();
    let provided: BTreeSet<&str> = entry
        .outputs
        .iter()
        .map(|item| item.path.as_str())
        .collect();
    if declared != provided || entry.outputs.len() != provided.len() {
        return Err(PolyForgeError::Remote(
            "remote cache outputs do not match the task's declared outputs".to_string(),
        ));
    }
    let mut normalized = Vec::new();
    for artifact in &entry.outputs {
        let sha256 = normalize_sha256(&artifact.sha256).ok_or_else(|| {
            PolyForgeError::Remote(format!(
                "remote output '{}' has an invalid sha256",
                artifact.path
            ))
        })?;
        if artifact.bytes > MAX_CACHE_OUTPUT_BYTES {
            return Err(PolyForgeError::Remote(format!(
                "remote output '{}' exceeds {MAX_CACHE_OUTPUT_BYTES} bytes",
                artifact.path
            )));
        }
        normalized.push(CacheOutputArtifact {
            path: artifact.path.clone(),
            sha256,
            bytes: artifact.bytes,
        });
    }
    Ok(normalized)
}

/// Download a matching remote entry (if remote pull is enabled and the server
/// has it), verify every output against the entry's size/SHA-256, and store it
/// in the local cache atomically. Returns `Ok(None)` for disabled/not-found.
pub fn pull_remote_cache_entry(
    workspace: &LoadedWorkspace,
    task: &Task,
    material: &CacheKeyMaterial,
    profile_digest: Option<&str>,
) -> Result<Option<CacheEntry>, PolyForgeError> {
    if !remote_cache_pull_enabled(workspace) {
        return Ok(None);
    }
    let Some(remote) = ResolvedRemoteCache::from_workspace(workspace)? else {
        return Ok(None);
    };
    let entry_url = remote_task_url(&remote, &material.cache_key, "/entry.json")?;
    let Some(entry_bytes) = remote_get(
        &remote,
        &entry_url,
        MAX_CACHE_ENTRY_BYTES,
        "fetch remote cache entry",
    )?
    else {
        return Ok(None);
    };
    let entry: CacheEntry = serde_json::from_slice(&entry_bytes).map_err(|error| {
        PolyForgeError::Remote(format!("remote cache entry is invalid JSON: {error}"))
    })?;
    let artifacts = validate_remote_entry(&entry, task, material, profile_digest)?;
    let cache_dir = cache_directory(workspace)?;
    let tasks_dir = cache_dir.join("tasks");
    let temp = unique_temp_dir(&tasks_dir, ".tmp-remote")?;
    let result = (|| -> Result<CacheEntry, PolyForgeError> {
        let outputs_dir = temp.join("outputs");
        for artifact in &artifacts {
            let url = remote_task_url(
                &remote,
                &material.cache_key,
                &format!("/outputs/{}", artifact.path),
            )?;
            let bytes = remote_get(
                &remote,
                &url,
                usize::try_from(artifact.bytes).unwrap_or(usize::MAX),
                "fetch remote cache output",
            )?
            .ok_or_else(|| {
                PolyForgeError::Remote(format!(
                    "remote cache is missing output '{}'",
                    artifact.path
                ))
            })?;
            if bytes.len() as u64 != artifact.bytes || sha256_digest(&bytes) != artifact.sha256 {
                return Err(PolyForgeError::Remote(format!(
                    "remote cache output '{}' failed size or sha256 verification",
                    artifact.path
                )));
            }
            let target =
                safe_output_path(&outputs_dir, &artifact.path).map_err(PolyForgeError::Remote)?;
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|error| io_error(parent, error))?;
            }
            fs::write(&target, bytes).map_err(|error| io_error(&target, error))?;
        }
        store_cache_entry(
            workspace,
            task,
            material,
            profile_digest,
            &outputs_dir,
            &artifacts,
        )
    })();
    let _ = fs::remove_dir_all(&temp);
    result.map(Some)
}

/// Upload a locally stored cache entry: outputs first, then the entry manifest.
/// Returns `Ok(false)` when remote push is not enabled.
pub fn push_remote_cache_entry(
    workspace: &LoadedWorkspace,
    entry: &CacheEntry,
) -> Result<bool, PolyForgeError> {
    if !remote_cache_push_enabled(workspace) {
        return Ok(false);
    }
    let Some(remote) = ResolvedRemoteCache::from_workspace(workspace)? else {
        return Ok(false);
    };
    if entry.schema_version != CACHE_ENTRY_VERSION {
        return Err(PolyForgeError::Remote(format!(
            "unsupported local cache entry version '{}'",
            entry.schema_version
        )));
    }
    let entry_dir = cache_entry_dir(workspace, &entry.cache_key)?;
    verify_cache_blobs(&entry_dir, &entry.outputs).map_err(PolyForgeError::Remote)?;
    let blobs = entry_dir.join("outputs");
    for artifact in &entry.outputs {
        let source = safe_output_path(&blobs, &artifact.path).map_err(PolyForgeError::Remote)?;
        let bytes = fs::read(&source).map_err(|error| io_error(&source, error))?;
        let url = remote_task_url(
            &remote,
            &entry.cache_key,
            &format!("/outputs/{}", artifact.path),
        )?;
        remote_put(
            &remote,
            &url,
            &bytes,
            "application/octet-stream",
            "upload remote cache output",
        )?;
    }
    let entry_path = entry_dir.join("entry.json");
    let entry_bytes = fs::read(&entry_path).map_err(|error| io_error(&entry_path, error))?;
    if entry_bytes.len() > MAX_CACHE_ENTRY_BYTES {
        return Err(PolyForgeError::Remote(
            "local cache entry metadata exceeds 1 MiB".to_string(),
        ));
    }
    let entry_url = remote_task_url(&remote, &entry.cache_key, "/entry.json")?;
    remote_put(
        &remote,
        &entry_url,
        &entry_bytes,
        "application/json",
        "upload remote cache entry",
    )?;
    Ok(true)
}

/// Options for the loopback/shared HTTP cache prototype server.
#[derive(Clone)]
pub struct CacheServerOptions {
    pub root: PathBuf,
    pub token: String,
    pub max_output_bytes: u64,
    pub max_entries: usize,
    pub max_total_bytes: u64,
}

impl CacheServerOptions {
    pub fn new(root: PathBuf, token: String) -> Self {
        Self {
            root,
            token,
            max_output_bytes: MAX_CACHE_OUTPUT_BYTES,
            max_entries: DEFAULT_REMOTE_MAX_ENTRIES,
            max_total_bytes: DEFAULT_REMOTE_MAX_TOTAL_BYTES,
        }
    }
}

struct HttpRequest {
    method: String,
    target: String,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Internal Server Error",
    }
}

fn send_http_response(
    stream: &mut TcpStream,
    status: u16,
    content_type: &str,
    body: &[u8],
) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        reason_phrase(status),
        body.len()
    )?;
    if status == 401 {
        stream.write_all(b"WWW-Authenticate: Bearer\r\n")?;
    }
    stream.write_all(b"\r\n")?;
    stream.write_all(body)?;
    stream.flush()
}

fn read_http_request(
    stream: &mut TcpStream,
    max_body: usize,
) -> Result<Option<HttpRequest>, (u16, String)> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            if position > 16 * 1024 {
                return Err((431, "request headers too large".to_string()));
            }
            break position;
        }
        if buffer.len() > 16 * 1024 {
            return Err((431, "request headers too large".to_string()));
        }
        match stream.read(&mut chunk) {
            Ok(0) if buffer.is_empty() => return Ok(None),
            Ok(0) => return Err((400, "incomplete HTTP request".to_string())),
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            Err(error) => return Err((400, format!("cannot read request: {error}"))),
        }
    };
    let head = std::str::from_utf8(&buffer[..header_end])
        .map_err(|_| (400, "request headers are not UTF-8".to_string()))?;
    let mut lines = head.split("\r\n");
    let request_line = lines
        .next()
        .ok_or_else(|| (400, "missing request line".to_string()))?;
    let mut parts = request_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| (400, "missing method".to_string()))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| (400, "missing target".to_string()))?
        .to_string();
    let version = parts
        .next()
        .ok_or_else(|| (400, "missing HTTP version".to_string()))?;
    if parts.next().is_some() || !matches!(version, "HTTP/1.1" | "HTTP/1.0") {
        return Err((400, "unsupported request line".to_string()));
    }
    if !target.starts_with('/')
        || target.contains('?')
        || target.contains('#')
        || target.contains('%')
        || target.contains("//")
        || target.ends_with('/')
    {
        return Err((400, "invalid request target".to_string()));
    }
    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| (400, "malformed header".to_string()))?;
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_string();
        if name.is_empty() {
            return Err((400, "empty header name".to_string()));
        }
        if headers.insert(name, value).is_some() {
            return Err((400, "duplicate header".to_string()));
        }
    }
    if headers
        .get("transfer-encoding")
        .is_some_and(|value| !value.eq_ignore_ascii_case("identity"))
    {
        return Err((400, "transfer-encoding is not supported".to_string()));
    }
    let content_length = match headers.get("content-length") {
        Some(value) => value
            .parse::<usize>()
            .map_err(|_| (400, "invalid content-length".to_string()))?,
        None => 0,
    };
    if content_length > max_body {
        return Err((413, "request body too large".to_string()));
    }
    let mut body = buffer[(header_end + 4)..].to_vec();
    if body.len() > content_length {
        body.truncate(content_length);
    }
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(chunk.len());
        match stream.read(&mut chunk[..to_read]) {
            Ok(0) => return Err((400, "incomplete request body".to_string())),
            Ok(read) => body.extend_from_slice(&chunk[..read]),
            Err(error) => return Err((400, format!("cannot read body: {error}"))),
        }
    }
    Ok(Some(HttpRequest {
        method,
        target,
        headers,
        body,
    }))
}

fn server_cache_entry_valid(
    entry: &CacheEntry,
    key_hex: &str,
    max_output_bytes: u64,
) -> Result<(), String> {
    if entry.schema_version != CACHE_ENTRY_VERSION {
        return Err("unsupported cache entry version".to_string());
    }
    if entry.cache_key != format!("sha256:{key_hex}") {
        return Err("cache_key does not match the URL key".to_string());
    }
    if entry.task_id.is_empty() || entry.task_id.len() > 512 {
        return Err("task_id is missing or too long".to_string());
    }
    if let Some(digest) = &entry.profile_digest {
        if normalize_sha256(digest).is_none() {
            return Err("profile_digest is not a sha256 digest".to_string());
        }
    }
    if entry.outputs.is_empty() || entry.outputs.len() > 64 {
        return Err("entry must list 1 to 64 outputs".to_string());
    }
    let mut paths = BTreeSet::new();
    for artifact in &entry.outputs {
        if !valid_output_path(&artifact.path) {
            return Err(format!("invalid output path '{}'", artifact.path));
        }
        if !paths.insert(artifact.path.as_str()) {
            return Err("duplicate output path".to_string());
        }
        if normalize_sha256(&artifact.sha256).is_none() {
            return Err("output sha256 is invalid".to_string());
        }
        if artifact.bytes > max_output_bytes {
            return Err("output bytes outside the server limit".to_string());
        }
    }
    Ok(())
}

fn evict_remote_cache(
    root: &Path,
    max_entries: usize,
    max_total_bytes: u64,
    protect: Option<&str>,
) -> Result<(), PolyForgeError> {
    let tasks_dir = root.join("tasks");
    let Ok(read_dir) = fs::read_dir(&tasks_dir) else {
        return Ok(());
    };
    let mut entries = Vec::new();
    for entry in read_dir.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if cache_key_hex(&format!("sha256:{name}")).is_err()
            || !entry
                .file_type()
                .is_ok_and(|kind| kind.is_dir() && !kind.is_symlink())
        {
            continue;
        }
        let path = entry.path();
        let metadata_path = path.join("entry.json");
        if !metadata_path.is_file() {
            continue;
        }
        let modified = fs::metadata(&metadata_path)
            .and_then(|metadata| metadata.modified())
            .unwrap_or(UNIX_EPOCH);
        entries.push((modified, name, directory_bytes(&path), path));
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0).then_with(|| left.1.cmp(&right.1)));
    let mut count = entries.len();
    let mut total: u64 = entries.iter().map(|(_, _, size, _)| *size).sum();
    for (_, name, size, path) in &entries {
        if count <= max_entries && total <= max_total_bytes {
            break;
        }
        if protect == Some(name.as_str()) {
            continue;
        }
        if fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_symlink()) {
            continue;
        }
        fs::remove_dir_all(path).map_err(|error| io_error(path, error))?;
        count = count.saturating_sub(1);
        total = total.saturating_sub(*size);
    }
    Ok(())
}

fn route_cache_request(
    request: &HttpRequest,
    options: &CacheServerOptions,
) -> (u16, &'static str, Vec<u8>) {
    let unauthorized = (401, "text/plain; charset=utf-8", b"unauthorized\n".to_vec());
    let expected = format!("Bearer {}", options.token);
    if !request
        .headers
        .get("authorization")
        .is_some_and(|value| constant_time_eq(value.as_bytes(), expected.as_bytes()))
    {
        return unauthorized;
    }
    let segments: Vec<&str> = request
        .target
        .split('/')
        .filter(|part| !part.is_empty())
        .collect();
    if segments.len() < 5 || segments[0] != "v1" || segments[1] != "cache" || segments[2] != "tasks"
    {
        return (404, "text/plain; charset=utf-8", b"not found\n".to_vec());
    }
    let key_hex = segments[3];
    if cache_key_hex(&format!("sha256:{key_hex}")).is_err() {
        return (
            400,
            "text/plain; charset=utf-8",
            b"invalid cache key\n".to_vec(),
        );
    }
    let tasks_dir = options.root.join("tasks");
    let task_dir = match safe_output_path(&tasks_dir, key_hex) {
        Ok(path) => path,
        Err(reason) => return (400, "text/plain; charset=utf-8", reason.into_bytes()),
    };
    let rest = &segments[4..];
    let resource = match (rest.first().copied(), rest.len()) {
        (Some("entry.json"), 1) => None,
        (Some("outputs"), len) if len >= 2 => {
            let relative = rest[1..].join("/");
            if !valid_output_path(&relative) {
                return (
                    400,
                    "text/plain; charset=utf-8",
                    b"invalid output path\n".to_vec(),
                );
            }
            Some(relative)
        }
        _ => return (404, "text/plain; charset=utf-8", b"not found\n".to_vec()),
    };
    match (request.method.as_str(), resource.as_deref()) {
        ("GET", None) => {
            let entry_path = task_dir.join("entry.json");
            match fs::read(&entry_path) {
                Ok(bytes) => (200, "application/json", bytes),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    (404, "text/plain; charset=utf-8", b"not found\n".to_vec())
                }
                Err(error) => (
                    500,
                    "text/plain; charset=utf-8",
                    format!("{error}\n").into_bytes(),
                ),
            }
        }
        ("GET", Some(relative)) => {
            let outputs_dir = task_dir.join("outputs");
            let path = match safe_output_path(&outputs_dir, relative) {
                Ok(path) => path,
                Err(reason) => return (400, "text/plain; charset=utf-8", reason.into_bytes()),
            };
            match fs::read(&path) {
                Ok(bytes) if bytes.len() as u64 <= options.max_output_bytes => {
                    (200, "application/octet-stream", bytes)
                }
                Ok(_) => (
                    413,
                    "text/plain; charset=utf-8",
                    b"output too large\n".to_vec(),
                ),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    (404, "text/plain; charset=utf-8", b"not found\n".to_vec())
                }
                Err(error) => (
                    500,
                    "text/plain; charset=utf-8",
                    format!("{error}\n").into_bytes(),
                ),
            }
        }
        ("PUT", Some(relative)) => {
            if request.body.len() as u64 > options.max_output_bytes {
                return (
                    413,
                    "text/plain; charset=utf-8",
                    b"output too large\n".to_vec(),
                );
            }
            if let Err(reason) = safe_output_path(&tasks_dir, key_hex) {
                return (400, "text/plain; charset=utf-8", reason.into_bytes());
            }
            if let Err(error) = fs::create_dir_all(&task_dir) {
                return (
                    500,
                    "text/plain; charset=utf-8",
                    format!("{error}\n").into_bytes(),
                );
            }
            let outputs_dir = task_dir.join("outputs");
            if let Err(error) = fs::create_dir_all(&outputs_dir) {
                return (
                    500,
                    "text/plain; charset=utf-8",
                    format!("{error}\n").into_bytes(),
                );
            }
            let target = match safe_output_path(&outputs_dir, relative) {
                Ok(path) => path,
                Err(reason) => return (400, "text/plain; charset=utf-8", reason.into_bytes()),
            };
            let Some(parent) = target.parent() else {
                return (
                    400,
                    "text/plain; charset=utf-8",
                    b"invalid output path\n".to_vec(),
                );
            };
            if let Err(error) = fs::create_dir_all(parent) {
                return (
                    500,
                    "text/plain; charset=utf-8",
                    format!("{error}\n").into_bytes(),
                );
            }
            let temp = match unique_sibling(parent, ".tmp-upload") {
                Ok(path) => path,
                Err(error) => {
                    return (
                        500,
                        "text/plain; charset=utf-8",
                        format!("{error}\n").into_bytes(),
                    )
                }
            };
            if let Err(error) = fs::write(&temp, &request.body) {
                let _ = fs::remove_file(&temp);
                return (
                    500,
                    "text/plain; charset=utf-8",
                    format!("{error}\n").into_bytes(),
                );
            }
            if let Err(error) = fs::rename(&temp, &target) {
                let _ = fs::remove_file(&temp);
                return (
                    500,
                    "text/plain; charset=utf-8",
                    format!("{error}\n").into_bytes(),
                );
            }
            (200, "application/json", b"{\"stored\":true}\n".to_vec())
        }
        ("PUT", None) => {
            if request.body.len() > MAX_CACHE_ENTRY_BYTES {
                return (
                    413,
                    "text/plain; charset=utf-8",
                    b"entry metadata too large\n".to_vec(),
                );
            }
            let entry: CacheEntry = match serde_json::from_slice(&request.body) {
                Ok(entry) => entry,
                Err(error) => {
                    return (
                        400,
                        "text/plain; charset=utf-8",
                        format!("invalid entry JSON: {error}\n").into_bytes(),
                    )
                }
            };
            if let Err(reason) = server_cache_entry_valid(&entry, key_hex, options.max_output_bytes)
            {
                return (
                    400,
                    "text/plain; charset=utf-8",
                    format!("{reason}\n").into_bytes(),
                );
            }
            if let Err(reason) = verify_cache_blobs(&task_dir, &entry.outputs) {
                return (
                    400,
                    "text/plain; charset=utf-8",
                    format!("outputs must be uploaded and verified first: {reason}\n").into_bytes(),
                );
            }
            if let Err(error) = fs::create_dir_all(&task_dir) {
                return (
                    500,
                    "text/plain; charset=utf-8",
                    format!("{error}\n").into_bytes(),
                );
            }
            let temp = match unique_sibling(&task_dir, ".tmp-entry") {
                Ok(path) => path,
                Err(error) => {
                    return (
                        500,
                        "text/plain; charset=utf-8",
                        format!("{error}\n").into_bytes(),
                    )
                }
            };
            if let Err(error) = fs::write(&temp, &request.body) {
                let _ = fs::remove_file(&temp);
                return (
                    500,
                    "text/plain; charset=utf-8",
                    format!("{error}\n").into_bytes(),
                );
            }
            let entry_path = task_dir.join("entry.json");
            if let Err(error) = fs::rename(&temp, &entry_path) {
                let _ = fs::remove_file(&temp);
                return (
                    500,
                    "text/plain; charset=utf-8",
                    format!("{error}\n").into_bytes(),
                );
            }
            if let Err(error) = evict_remote_cache(
                &options.root,
                options.max_entries,
                options.max_total_bytes,
                Some(key_hex),
            ) {
                return (
                    500,
                    "text/plain; charset=utf-8",
                    format!("{error}\n").into_bytes(),
                );
            }
            (200, "application/json", b"{\"stored\":true}\n".to_vec())
        }
        _ => (
            405,
            "text/plain; charset=utf-8",
            b"method not allowed\n".to_vec(),
        ),
    }
}

/// Serve the bearer-token-protected PolyForge remote cache HTTP prototype.
/// This blocks forever, accepting connections sequentially; pass a listener
/// bound to a chosen address (for example `127.0.0.1:0` in tests).
pub fn serve_cache_http(
    listener: TcpListener,
    options: CacheServerOptions,
) -> Result<(), PolyForgeError> {
    if options.token.trim().is_empty() {
        return Err(PolyForgeError::InvalidConfig(
            "cache server token must not be empty".to_string(),
        ));
    }
    fs::create_dir_all(&options.root).map_err(|error| io_error(&options.root, error))?;
    let max_body = usize::try_from(options.max_output_bytes)
        .unwrap_or(usize::MAX)
        .max(MAX_CACHE_ENTRY_BYTES);
    loop {
        let (mut stream, _peer) = listener.accept().map_err(|error| {
            PolyForgeError::Remote(format!("cache server accept failed: {error}"))
        })?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
        let request = match read_http_request(&mut stream, max_body) {
            Ok(Some(request)) => request,
            Ok(None) => continue,
            Err((status, message)) => {
                let _ = send_http_response(
                    &mut stream,
                    status,
                    "text/plain; charset=utf-8",
                    format!("{message}\n").as_bytes(),
                );
                continue;
            }
        };
        let (status, content_type, body) = route_cache_request(&request, &options);
        let _ = send_http_response(&mut stream, status, content_type, &body);
    }
}
