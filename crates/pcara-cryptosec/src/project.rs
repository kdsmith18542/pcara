//! Static project classification and scope collection: EVM projects (any
//! Solidity source) and, when there is none, Rust projects (Cargo packages).
//!
//! Only reads repository files and parses configuration/pragma text. It never
//! executes Hardhat, Foundry, Cargo, JavaScript, or repository scripts.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use pcara_semantic::{ParseStatus, Snapshot};
use regex::Regex;
use toml::Value as TomlValue;

use crate::types::{
    AuditDiagnostic, CompilerInfo, ProjectInfo, RepositoryInfo, RustPackageInfo, RustProjectInfo,
    ScopeFile, ScopeInfo, ECOSYSTEM_EVM, ECOSYSTEM_RUST,
};
use crate::CryptoSecError;

pub(crate) struct ProjectClassification {
    pub project: ProjectInfo,
    pub scope: ScopeInfo,
    pub diagnostics: Vec<AuditDiagnostic>,
}

fn diagnostic(
    severity: &str,
    code: &str,
    message: impl Into<String>,
    path: Option<String>,
) -> AuditDiagnostic {
    AuditDiagnostic {
        severity: severity.to_string(),
        code: code.to_string(),
        message: message.into(),
        path,
        line: None,
    }
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn is_hardhat_config_name(name: &str) -> bool {
    matches!(
        name,
        "hardhat.config.js" | "hardhat.config.ts" | "hardhat.config.cjs" | "hardhat.config.mjs"
    )
}

fn is_config_path(path: &str) -> bool {
    let name = file_name(path);
    let root_level = !path.contains('/');
    is_hardhat_config_name(name)
        || name == "foundry.toml"
        || name == "foundry.lock"
        || name == "remappings.txt"
        || (root_level && name == "package.json")
}

pub(crate) fn safe_relative_path(path: &str) -> Option<String> {
    let normalized = path.trim().replace('\\', "/");
    if normalized.is_empty()
        || normalized.starts_with('/')
        || normalized.contains('\0')
        || normalized.as_bytes().get(1) == Some(&b':')
    {
        return None;
    }
    let mut segments = Vec::new();
    for segment in normalized.split('/') {
        match segment {
            "" | "." => continue,
            ".." => return None,
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        None
    } else {
        Some(segments.join("/"))
    }
}

fn normalize_lexically(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => result.push(prefix.as_os_str()),
            Component::RootDir => result.push(std::path::MAIN_SEPARATOR.to_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                result.pop();
            }
            Component::Normal(part) => result.push(part),
        }
    }
    result
}

fn relative_from_absolute(raw: &str, canonical_root: &Path) -> Option<String> {
    let original = Path::new(raw);
    let resolved = fs::canonicalize(original).unwrap_or_else(|_| normalize_lexically(original));
    let relative = resolved.strip_prefix(canonical_root).ok()?;
    let mut segments = Vec::new();
    for component in relative.components() {
        match component {
            Component::Normal(part) => segments.push(part.to_string_lossy().to_string()),
            Component::CurDir => {}
            _ => return None,
        }
    }
    if segments.is_empty() {
        None
    } else {
        Some(segments.join("/"))
    }
}

/// Map a Slither source-mapping path to a safe repository-relative POSIX path.
pub(crate) fn resolve_tool_source_path(
    filename_absolute: Option<&str>,
    filename_short: Option<&str>,
    filename_relative: Option<&str>,
    canonical_root: &Path,
) -> Option<String> {
    if let Some(absolute) = filename_absolute {
        let path = Path::new(absolute);
        if path.is_absolute() {
            if let Some(relative) = relative_from_absolute(absolute, canonical_root) {
                return Some(relative);
            }
            if path.exists() {
                // Existing absolute path outside the scanned repository.
                return None;
            }
        }
    }
    for candidate in [filename_short, filename_relative].into_iter().flatten() {
        if let Some(relative) = safe_relative_path(candidate) {
            return Some(relative);
        }
    }
    None
}

fn read_repo_file(canonical_root: &Path, relative: &str) -> Result<Vec<u8>, String> {
    let safe = safe_relative_path(relative).ok_or_else(|| "unsafe path".to_string())?;
    let candidate = canonical_root.join(&safe);
    let canonical = fs::canonicalize(&candidate).map_err(|error| error.to_string())?;
    if !canonical.starts_with(canonical_root) {
        return Err("path resolves outside the repository root".to_string());
    }
    fs::read(&canonical).map_err(|error| error.to_string())
}

fn scope_file(record: &pcara_semantic::FileRecord) -> ScopeFile {
    ScopeFile {
        path: record.path.clone(),
        content_sha256: record.content_sha256.clone(),
        parse_status: record.parse_status.as_str().to_string(),
    }
}

fn sol_value_string(value: Option<&TomlValue>) -> Option<String> {
    match value {
        Some(TomlValue::String(text)) if !text.trim().is_empty() => Some(text.trim().to_string()),
        Some(TomlValue::Table(table)) => table
            .get("version")
            .and_then(TomlValue::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_string),
        _ => None,
    }
}

fn parse_foundry_config(
    canonical_root: &Path,
    path: &str,
    diagnostics: &mut Vec<AuditDiagnostic>,
) -> (Option<String>, Option<String>) {
    let bytes = match read_repo_file(canonical_root, path) {
        Ok(bytes) => bytes,
        Err(error) => {
            diagnostics.push(diagnostic(
                "warning",
                "cryptosec.compiler.foundry_config_unreadable",
                format!("could not read {path}: {error}"),
                Some(path.to_string()),
            ));
            return (None, None);
        }
    };
    let text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) => {
            diagnostics.push(diagnostic(
                "warning",
                "cryptosec.compiler.foundry_config_invalid",
                format!("{path} is not valid UTF-8: {error}"),
                Some(path.to_string()),
            ));
            return (None, None);
        }
    };
    let table = match text.parse::<toml::Table>() {
        Ok(table) => table,
        Err(error) => {
            diagnostics.push(diagnostic(
                "warning",
                "cryptosec.compiler.foundry_config_invalid",
                format!("{path} is not valid TOML: {}", error.message()),
                Some(path.to_string()),
            ));
            return (None, None);
        }
    };
    let profile = table
        .get("profile")
        .and_then(TomlValue::as_table)
        .and_then(|profiles| profiles.get("default"))
        .and_then(TomlValue::as_table);
    let solc = profile.and_then(|profile| {
        sol_value_string(profile.get("solc_version"))
            .or_else(|| sol_value_string(profile.get("solc")))
    });
    let evm_version = profile
        .and_then(|profile| profile.get("evm_version"))
        .and_then(TomlValue::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_string);
    (solc, evm_version)
}

fn parse_hardhat_config(
    canonical_root: &Path,
    path: &str,
    diagnostics: &mut Vec<AuditDiagnostic>,
) -> (Vec<String>, Vec<String>) {
    let bytes = match read_repo_file(canonical_root, path) {
        Ok(bytes) => bytes,
        Err(error) => {
            diagnostics.push(diagnostic(
                "warning",
                "cryptosec.compiler.hardhat_config_unreadable",
                format!("could not read {path}: {error}"),
                Some(path.to_string()),
            ));
            return (Vec::new(), Vec::new());
        }
    };
    let text = String::from_utf8_lossy(&bytes);
    let version_re = Regex::new(r#"(?:version|solidity)\s*:\s*["'](\d+\.\d+(?:\.\d+)?)["']"#)
        .expect("static hardhat version regex");
    let evm_re = Regex::new(r#"\bevmVersion\s*:\s*["']([A-Za-z0-9_.-]+)["']"#)
        .expect("static hardhat evm regex");
    let mut versions = BTreeSet::new();
    for captures in version_re.captures_iter(&text) {
        if let Some(value) = captures.get(1) {
            versions.insert(value.as_str().to_string());
        }
    }
    let mut evm_versions = BTreeSet::new();
    for captures in evm_re.captures_iter(&text) {
        if let Some(value) = captures.get(1) {
            evm_versions.insert(value.as_str().to_string());
        }
    }
    (
        versions.into_iter().collect(),
        evm_versions.into_iter().collect(),
    )
}

fn collect_pragmas(
    canonical_root: &Path,
    files: &[ScopeFile],
    diagnostics: &mut Vec<AuditDiagnostic>,
) -> Vec<String> {
    let pragma_re = Regex::new(r"pragma\s+solidity\s+([^;]+);").expect("static pragma regex");
    let mut pragmas = BTreeSet::new();
    for file in files {
        let bytes = match read_repo_file(canonical_root, &file.path) {
            Ok(bytes) => bytes,
            Err(error) => {
                diagnostics.push(diagnostic(
                    "warning",
                    "cryptosec.compiler.source_unreadable",
                    format!("could not read {}: {error}", file.path),
                    Some(file.path.clone()),
                ));
                continue;
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        for captures in pragma_re.captures_iter(&text) {
            if let Some(value) = captures.get(1) {
                let normalized = value
                    .as_str()
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ");
                if !normalized.is_empty() {
                    pragmas.insert(normalized);
                }
            }
        }
    }
    pragmas.into_iter().collect()
}

pub(crate) fn classify_project(
    canonical_root: &Path,
    snapshot: &Snapshot,
) -> Result<ProjectClassification, CryptoSecError> {
    let mut diagnostics = Vec::new();
    let mut source_files = Vec::new();
    let mut test_files = Vec::new();
    let mut config_records = Vec::new();
    for record in &snapshot.files {
        let is_solidity =
            record.language.as_deref() == Some("solidity") || record.path.ends_with(".sol");
        if is_solidity {
            let is_test = record.path.ends_with(".t.sol")
                || record
                    .path
                    .split('/')
                    .any(|segment| segment == "test" || segment == "tests");
            let file = scope_file(record);
            if is_test {
                test_files.push(file);
            } else {
                source_files.push(file);
            }
        } else if is_config_path(&record.path) {
            config_records.push(record);
        }
    }
    source_files.sort_by(|left, right| left.path.cmp(&right.path));
    test_files.sort_by(|left, right| left.path.cmp(&right.path));
    if source_files.is_empty() && test_files.is_empty() {
        return classify_rust_project(canonical_root, snapshot);
    }

    config_records.sort_by(|left, right| left.path.cmp(&right.path));
    let config_files = config_records.iter().map(|file| scope_file(file)).collect();
    let config_paths: Vec<String> = config_records
        .iter()
        .map(|record| record.path.clone())
        .collect();

    let mut frameworks = BTreeSet::new();
    for path in &config_paths {
        let name = file_name(path);
        if name == "foundry.toml" {
            frameworks.insert("foundry".to_string());
        }
        if is_hardhat_config_name(name) {
            frameworks.insert("hardhat".to_string());
        }
    }

    let mut foundry_solc = None;
    let mut hardhat_solc_versions = BTreeSet::new();
    let mut evm_versions = BTreeSet::new();
    let foundry_config_path = config_paths
        .iter()
        .find(|path| !path.contains('/') && file_name(path) == "foundry.toml")
        .or_else(|| {
            config_paths
                .iter()
                .find(|path| file_name(path) == "foundry.toml")
        });
    if let Some(path) = foundry_config_path {
        let (solc, evm_version) = parse_foundry_config(canonical_root, path, &mut diagnostics);
        foundry_solc = solc;
        if let Some(evm_version) = evm_version {
            evm_versions.insert(evm_version);
        }
    }
    for path in &config_paths {
        if is_hardhat_config_name(file_name(path)) {
            let (versions, hardhat_evm) =
                parse_hardhat_config(canonical_root, path, &mut diagnostics);
            hardhat_solc_versions.extend(versions);
            evm_versions.extend(hardhat_evm);
        }
    }

    let all_solidity: Vec<ScopeFile> = source_files
        .iter()
        .chain(test_files.iter())
        .cloned()
        .collect();
    let pragma_versions = collect_pragmas(canonical_root, &all_solidity, &mut diagnostics);

    if frameworks.is_empty() {
        diagnostics.push(diagnostic(
            "warning",
            "cryptosec.project.framework_not_detected",
            "no Foundry or Hardhat configuration was detected; compiler/build configuration is unknown",
            None,
        ));
    }

    let solidity_file_count = (source_files.len() + test_files.len()) as u64;
    let mut config_files: Vec<ScopeFile> = config_files;
    let mut config_paths = config_paths;
    // An EVM project that also holds Rust (a relayer, node or prover next to
    // the contracts) is audited for both languages (ADR-0026).
    let mut rust_file_count = None;
    let mut rust_info = None;
    if let Some(rust) = collect_rust(canonical_root, snapshot, &mut diagnostics) {
        rust_file_count = Some(rust.file_count());
        frameworks.extend(rust.frameworks.iter().cloned());
        source_files.extend(rust.source_files);
        test_files.extend(rust.test_files);
        config_files.extend(rust.config_files);
        config_paths.extend(rust.config_paths);
        source_files.sort_by(|left, right| left.path.cmp(&right.path));
        test_files.sort_by(|left, right| left.path.cmp(&right.path));
        config_files.sort_by(|left, right| left.path.cmp(&right.path));
        config_files.dedup_by(|left, right| left.path == right.path);
        config_paths.sort();
        config_paths.dedup();
        rust_info = Some(rust.info);
    }

    let repository = repository_info(snapshot);
    let project = ProjectInfo {
        ecosystem: ECOSYSTEM_EVM.to_string(),
        frameworks: frameworks.into_iter().collect(),
        repository,
        compiler: CompilerInfo {
            foundry_solc,
            hardhat_solc_versions: hardhat_solc_versions.into_iter().collect(),
            evm_versions: evm_versions.into_iter().collect(),
            pragma_versions,
        },
        config_files: config_paths,
        rust: rust_info,
    };
    let scope = ScopeInfo {
        source_files,
        test_files,
        config_files,
        solidity_file_count,
        rust_file_count,
    };
    Ok(ProjectClassification {
        project,
        scope,
        diagnostics,
    })
}

fn repository_info(snapshot: &Snapshot) -> RepositoryInfo {
    RepositoryInfo {
        root_name: snapshot.repository.root_name.clone(),
        vcs: snapshot.repository.vcs.clone(),
        origin: snapshot.repository.origin.clone(),
        commit_sha: snapshot.repository.commit_sha.clone(),
        tree_hash: snapshot.repository.tree_hash.clone(),
        dirty: snapshot.repository.dirty,
    }
}

/// Rust test, bench, example and fuzz code, which goes in `test_files`.
fn is_rust_test_path(path: &str) -> bool {
    path.split('/')
        .any(|segment| matches!(segment, "tests" | "benches" | "examples" | "fuzz"))
        || path.ends_with("_test.rs")
        || path.ends_with("/tests.rs")
}

fn is_rust_config_path(path: &str) -> bool {
    matches!(
        file_name(path),
        "Cargo.toml" | "Cargo.lock" | "rust-toolchain" | "rust-toolchain.toml" | "Anchor.toml"
    )
}

/// The toolchain channel from the root `rust-toolchain.toml` or `rust-toolchain`.
fn rust_toolchain(
    canonical_root: &Path,
    config_paths: &[String],
    diagnostics: &mut Vec<AuditDiagnostic>,
) -> Option<String> {
    let path = config_paths
        .iter()
        .find(|path| path.as_str() == "rust-toolchain.toml")
        .or_else(|| {
            config_paths
                .iter()
                .find(|path| path.as_str() == "rust-toolchain")
        })?;
    let bytes = match read_repo_file(canonical_root, path) {
        Ok(bytes) => bytes,
        Err(message) => {
            diagnostics.push(diagnostic(
                "warning",
                "cryptosec.project.toolchain_unreadable",
                message,
                Some(path.clone()),
            ));
            return None;
        }
    };
    let text = String::from_utf8_lossy(&bytes);
    let parsed = toml::from_str::<TomlValue>(&text).ok().and_then(|value| {
        value
            .get("toolchain")
            .and_then(|toolchain| toolchain.get("channel"))
            .and_then(TomlValue::as_str)
            .map(str::to_string)
    });
    // The legacy `rust-toolchain` file holds just the channel.
    parsed
        .or_else(|| {
            (path.as_str() == "rust-toolchain")
                .then(|| text.lines().map(str::trim).find(|line| !line.is_empty()))
                .flatten()
                .map(str::to_string)
        })
        .filter(|channel| {
            !channel.is_empty()
                && channel.len() <= 64
                && channel
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        })
}

/// The Rust part of a repository: its `.rs` files, Cargo and toolchain
/// configuration, packages and pinned toolchain.
struct RustParts {
    source_files: Vec<ScopeFile>,
    test_files: Vec<ScopeFile>,
    config_files: Vec<ScopeFile>,
    config_paths: Vec<String>,
    frameworks: BTreeSet<String>,
    info: RustProjectInfo,
}

/// Static, passive framework detection for Rust projects. `Anchor.toml` or an
/// Anchor dependency labels a Solana Anchor program; `solana-program` and other
/// `solana-*` dependencies label Solana without Anchor; CosmWasm (`cosmwasm-*`,
/// `cw-*`, `cw2`) and ink! (`ink`, `ink-*`, `ink_*`) dependencies add their own
/// labels. No files are executed.
fn detect_rust_frameworks(
    canonical_root: &Path,
    config_paths: &[String],
    has_cargo_manifest: bool,
) -> BTreeSet<String> {
    let mut frameworks = BTreeSet::new();
    if has_cargo_manifest {
        frameworks.insert("cargo".to_string());
    }
    if config_paths
        .iter()
        .any(|path| file_name(path) == "Anchor.toml")
    {
        frameworks.insert("anchor".to_string());
        frameworks.insert("solana".to_string());
    }
    for path in config_paths
        .iter()
        .filter(|path| file_name(path) == "Cargo.toml")
    {
        let Ok(bytes) = read_repo_file(canonical_root, path) else {
            continue;
        };
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        let Ok(table) = text.parse::<toml::Table>() else {
            continue;
        };
        let flags = cargo_dependency_frameworks(&table);
        if flags.anchor {
            frameworks.insert("anchor".to_string());
        }
        if flags.anchor || flags.solana {
            frameworks.insert("solana".to_string());
        }
        if flags.cosmwasm {
            frameworks.insert("cosmwasm".to_string());
        }
        if flags.ink {
            frameworks.insert("ink".to_string());
        }
    }
    frameworks
}

#[derive(Debug, Clone, Copy, Default)]
struct RustFrameworkFlags {
    anchor: bool,
    solana: bool,
    cosmwasm: bool,
    ink: bool,
}

fn cargo_dependency_frameworks(table: &toml::Table) -> RustFrameworkFlags {
    let mut flags = RustFrameworkFlags::default();
    let mut sections: Vec<&toml::Table> = Vec::new();
    for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(section) = table.get(key).and_then(TomlValue::as_table) {
            sections.push(section);
        }
    }
    if let Some(section) = table
        .get("workspace")
        .and_then(TomlValue::as_table)
        .and_then(|workspace| workspace.get("dependencies"))
        .and_then(TomlValue::as_table)
    {
        sections.push(section);
    }
    for section in sections {
        for name in section.keys() {
            if name == "anchor-lang" || name.starts_with("anchor-") {
                flags.anchor = true;
            }
            if name == "solana-program" || name.starts_with("solana-") {
                flags.solana = true;
            }
            if name == "cosmwasm-std"
                || name == "cw2"
                || name.starts_with("cosmwasm-")
                || name.starts_with("cw-")
                || name.starts_with("cw_")
            {
                flags.cosmwasm = true;
            }
            if name == "ink" || name.starts_with("ink-") || name.starts_with("ink_") {
                flags.ink = true;
            }
        }
    }
    flags
}

impl RustParts {
    fn file_count(&self) -> u64 {
        (self.source_files.len() + self.test_files.len()) as u64
    }
}

/// Collect the Rust files, Cargo configuration and packages from the PCARA
/// snapshot, or `None` when the repository has no Rust source.
fn collect_rust(
    canonical_root: &Path,
    snapshot: &Snapshot,
    diagnostics: &mut Vec<AuditDiagnostic>,
) -> Option<RustParts> {
    let mut source_files = Vec::new();
    let mut test_files = Vec::new();
    let mut config_records = Vec::new();
    for record in &snapshot.files {
        let is_rust = record.language.as_deref() == Some("rust") || record.path.ends_with(".rs");
        if is_rust {
            let file = scope_file(record);
            if is_rust_test_path(&record.path) {
                test_files.push(file);
            } else {
                source_files.push(file);
            }
        } else if is_rust_config_path(&record.path) {
            config_records.push(record);
        }
    }
    if source_files.is_empty() && test_files.is_empty() {
        return None;
    }
    source_files.sort_by(|left, right| left.path.cmp(&right.path));
    test_files.sort_by(|left, right| left.path.cmp(&right.path));
    config_records.sort_by(|left, right| left.path.cmp(&right.path));
    let config_files: Vec<ScopeFile> = config_records.iter().map(|file| scope_file(file)).collect();
    let config_paths: Vec<String> = config_records
        .iter()
        .map(|record| record.path.clone())
        .collect();

    let mut packages: Vec<RustPackageInfo> = snapshot
        .packages
        .iter()
        .filter(|package| package.ecosystem == "cargo")
        .map(|package| RustPackageInfo {
            name: package.name.clone(),
            version: package.version.clone(),
            manifest_path: package.manifest_path.clone(),
        })
        .collect();
    packages.sort_by(|left, right| {
        (&left.manifest_path, &left.name).cmp(&(&right.manifest_path, &right.name))
    });
    let has_cargo_manifest = config_paths
        .iter()
        .any(|path| file_name(path) == "Cargo.toml");
    if !has_cargo_manifest {
        diagnostics.push(diagnostic(
            "warning",
            "cryptosec.project.framework_not_detected",
            "no Cargo manifest was detected; package and build configuration is unknown",
            None,
        ));
    }
    let toolchain = rust_toolchain(canonical_root, &config_paths, diagnostics);
    let frameworks = detect_rust_frameworks(canonical_root, &config_paths, has_cargo_manifest);
    Some(RustParts {
        source_files,
        test_files,
        config_files,
        config_paths,
        frameworks,
        info: RustProjectInfo {
            toolchain,
            packages,
        },
    })
}

/// Classify a repository with no Solidity source as a Rust project, from the
/// Rust files and Cargo packages in the PCARA snapshot.
fn classify_rust_project(
    canonical_root: &Path,
    snapshot: &Snapshot,
) -> Result<ProjectClassification, CryptoSecError> {
    let mut diagnostics = Vec::new();
    let Some(rust) = collect_rust(canonical_root, snapshot, &mut diagnostics) else {
        return Err(CryptoSecError::NoSoliditySources(
            snapshot.repository.root_name.clone(),
        ));
    };
    let rust_file_count = rust.file_count();
    let frameworks = rust.frameworks.into_iter().collect();
    let project = ProjectInfo {
        ecosystem: ECOSYSTEM_RUST.to_string(),
        frameworks,
        repository: repository_info(snapshot),
        compiler: CompilerInfo {
            foundry_solc: None,
            hardhat_solc_versions: Vec::new(),
            evm_versions: Vec::new(),
            pragma_versions: Vec::new(),
        },
        config_files: rust.config_paths,
        rust: Some(rust.info),
    };
    let scope = ScopeInfo {
        source_files: rust.source_files,
        test_files: rust.test_files,
        config_files: rust.config_files,
        solidity_file_count: 0,
        rust_file_count: Some(rust_file_count),
    };
    Ok(ProjectClassification {
        project,
        scope,
        diagnostics,
    })
}

/// Parse-status counts (parsed, partial, failed) of the scope's source and
/// test files whose path ends with `extension` (`.sol` or `.rs`).
pub(crate) fn parse_status_counts(scope: &ScopeInfo, extension: &str) -> (u64, u64, u64) {
    let mut parsed = 0u64;
    let mut partial = 0u64;
    let mut failed = 0u64;
    for file in scope
        .source_files
        .iter()
        .chain(scope.test_files.iter())
        .filter(|file| file.path.ends_with(extension))
    {
        if file.parse_status == ParseStatus::Parsed.as_str() {
            parsed += 1;
        } else if file.parse_status == ParseStatus::Partial.as_str() {
            partial += 1;
        } else if file.parse_status == ParseStatus::Failed.as_str() {
            failed += 1;
        }
    }
    (parsed, partial, failed)
}
