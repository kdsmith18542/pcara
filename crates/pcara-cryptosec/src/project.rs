//! Static EVM project classification and scope collection.
//!
//! Only reads repository files and parses configuration/pragma text. It never
//! executes Hardhat, Foundry, JavaScript, or repository scripts.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use pcara_semantic::{ParseStatus, Snapshot};
use regex::Regex;
use toml::Value as TomlValue;

use crate::types::{
    AuditDiagnostic, CompilerInfo, ProjectInfo, RepositoryInfo, ScopeFile, ScopeInfo,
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
        return Err(CryptoSecError::NoSoliditySources(
            snapshot.repository.root_name.clone(),
        ));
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

    let repository = RepositoryInfo {
        root_name: snapshot.repository.root_name.clone(),
        vcs: snapshot.repository.vcs.clone(),
        origin: snapshot.repository.origin.clone(),
        commit_sha: snapshot.repository.commit_sha.clone(),
        tree_hash: snapshot.repository.tree_hash.clone(),
        dirty: snapshot.repository.dirty,
    };
    let project = ProjectInfo {
        ecosystem: "evm".to_string(),
        frameworks: frameworks.into_iter().collect(),
        repository,
        compiler: CompilerInfo {
            foundry_solc,
            hardhat_solc_versions: hardhat_solc_versions.into_iter().collect(),
            evm_versions: evm_versions.into_iter().collect(),
            pragma_versions,
        },
        config_files: config_paths,
    };
    let solidity_file_count = (source_files.len() + test_files.len()) as u64;
    let scope = ScopeInfo {
        source_files,
        test_files,
        config_files,
        solidity_file_count,
    };
    Ok(ProjectClassification {
        project,
        scope,
        diagnostics,
    })
}

pub(crate) fn parse_status_counts(scope: &ScopeInfo) -> (u64, u64, u64) {
    let mut parsed = 0u64;
    let mut partial = 0u64;
    let mut failed = 0u64;
    for file in scope.source_files.iter().chain(scope.test_files.iter()) {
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
