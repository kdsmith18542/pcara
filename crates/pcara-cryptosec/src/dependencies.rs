//! Static dependency metadata collection for Foundry and Hardhat projects.
//!
//! Reads only recognized repository configuration files and parses them as
//! data. It never runs a package manager, build tool, compiler, test, or
//! repository script.

use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::Path;

use pcara_export::{schema_errors, CRYPTOSEC_DEPENDENCIES_SCHEMA};
use pcara_semantic::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::project::safe_relative_path;
use crate::{cryptosec_producer, io_error, CryptoSecError, ProducerInfo};

pub const DEPENDENCIES_SCHEMA_VERSION: &str = "1.0.0";
const MAX_DEPENDENCY_FILE_BYTES: u64 = 8 * 1024 * 1024;
const MAX_LOCKFILE_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DependencyFile {
    pub path: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DependencyProject {
    pub ecosystem: String,
    pub frameworks: Vec<String>,
    pub files: Vec<DependencyFile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DependencyRecord {
    pub ecosystem: String,
    pub name: String,
    pub scope: String,
    pub source_file: String,
    pub version: Option<String>,
    pub revision: Option<String>,
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DependencyReport {
    pub schema_version: String,
    pub producer: ProducerInfo,
    pub project: DependencyProject,
    pub dependencies: Vec<DependencyRecord>,
    pub remappings: Vec<String>,
    pub warnings: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct DependencyMetadataProduct {
    pub report: DependencyReport,
    pub json: String,
}

fn read_relative_file(
    canonical_root: &Path,
    relative: &str,
    max_bytes: u64,
) -> Result<Vec<u8>, String> {
    let safe = safe_relative_path(relative).ok_or_else(|| "unsafe path".to_string())?;
    let candidate = canonical_root.join(&safe);
    let canonical = fs::canonicalize(&candidate).map_err(|error| error.to_string())?;
    if !canonical.starts_with(canonical_root) {
        return Err("path resolves outside the repository root".to_string());
    }
    let file = fs::File::open(&canonical).map_err(|error| error.to_string())?;
    let mut bytes = Vec::new();
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() as u64 > max_bytes {
        return Err(format!("file exceeds {max_bytes} byte limit"));
    }
    Ok(bytes)
}

fn append_warning(warnings: &mut Vec<String>, message: impl Into<String>) {
    let message = message.into();
    if !warnings.contains(&message) {
        warnings.push(message);
    }
}

fn valid_dependency_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 256
        && !name
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
}

fn parse_foundry_lock(
    bytes: &[u8],
    dependencies: &mut Vec<DependencyRecord>,
    warnings: &mut Vec<String>,
) {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        append_warning(
            warnings,
            "cryptosec.dependencies.foundry_lock_invalid: foundry.lock is not valid JSON",
        );
        return;
    };
    let Some(entries) = value.as_object() else {
        append_warning(
            warnings,
            "cryptosec.dependencies.foundry_lock_invalid: foundry.lock must be a JSON object",
        );
        return;
    };
    for (raw_path, entry) in entries {
        let Some(path) = safe_relative_path(raw_path) else {
            append_warning(
                warnings,
                "cryptosec.dependencies.foundry_lock_unsafe_path: skipped unsafe path in foundry.lock",
            );
            continue;
        };
        let Some(entry_object) = entry.as_object() else {
            append_warning(
                warnings,
                format!(
                    "cryptosec.dependencies.foundry_lock_entry_invalid: {path} is not an object"
                ),
            );
            continue;
        };
        let tag = entry_object.get("tag").and_then(Value::as_object);
        let version = tag
            .and_then(|tag| tag.get("name"))
            .or_else(|| entry_object.get("version"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let revision = tag
            .and_then(|tag| tag.get("rev"))
            .or_else(|| entry_object.get("rev"))
            .or_else(|| entry_object.get("revision"))
            .or_else(|| entry_object.get("commit"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_string);
        let name = path
            .rsplit('/')
            .next()
            .filter(|name| !name.is_empty())
            .unwrap_or("dependency")
            .to_string();
        dependencies.push(DependencyRecord {
            ecosystem: "foundry".to_string(),
            name,
            scope: "library".to_string(),
            source_file: "foundry.lock".to_string(),
            version,
            revision,
            path: Some(path),
        });
    }
}

fn parse_remappings_text(
    bytes: &[u8],
    remappings: &mut BTreeSet<String>,
    warnings: &mut Vec<String>,
) {
    let Ok(text) = String::from_utf8(bytes.to_vec()) else {
        append_warning(
            warnings,
            "cryptosec.dependencies.remappings_invalid: remappings.txt is not valid UTF-8",
        );
        return;
    };
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.contains('=') {
            append_warning(
                warnings,
                "cryptosec.dependencies.remapping_invalid: ignored remapping line without '=' in remappings.txt",
            );
            continue;
        }
        remappings.insert(line.to_string());
    }
}

fn parse_foundry_toml(bytes: &[u8], remappings: &mut BTreeSet<String>, warnings: &mut Vec<String>) {
    let Ok(text) = String::from_utf8(bytes.to_vec()) else {
        append_warning(
            warnings,
            "cryptosec.dependencies.foundry_toml_invalid: foundry.toml is not valid UTF-8",
        );
        return;
    };
    let Ok(table) = text.parse::<toml::Table>() else {
        append_warning(
            warnings,
            "cryptosec.dependencies.foundry_toml_invalid: foundry.toml is not valid TOML",
        );
        return;
    };
    let default_profile = table
        .get("profile")
        .and_then(toml::Value::as_table)
        .and_then(|profiles| profiles.get("default"))
        .and_then(toml::Value::as_table);
    for candidate in [
        table.get("remappings"),
        default_profile.and_then(|profile| profile.get("remappings")),
    ] {
        if let Some(values) = candidate.and_then(toml::Value::as_array) {
            for value in values {
                if let Some(remapping) = value
                    .as_str()
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                {
                    remappings.insert(remapping.to_string());
                } else {
                    append_warning(
                        warnings,
                        "cryptosec.dependencies.remapping_invalid: ignored non-string remapping in foundry.toml",
                    );
                }
            }
        }
    }
}

fn parse_package_json(
    bytes: &[u8],
    dependencies: &mut Vec<DependencyRecord>,
    warnings: &mut Vec<String>,
    frameworks: &mut BTreeSet<String>,
) {
    let Ok(value) = serde_json::from_slice::<Value>(bytes) else {
        append_warning(
            warnings,
            "cryptosec.dependencies.package_json_invalid: package.json is not valid JSON",
        );
        return;
    };
    let Some(object) = value.as_object() else {
        append_warning(
            warnings,
            "cryptosec.dependencies.package_json_invalid: package.json must be a JSON object",
        );
        return;
    };
    for (section, scope) in [
        ("dependencies", "runtime"),
        ("devDependencies", "development"),
        ("peerDependencies", "peer"),
        ("optionalDependencies", "optional"),
    ] {
        let Some(entries) = object.get(section).and_then(Value::as_object) else {
            continue;
        };
        for (name, version_value) in entries {
            if !valid_dependency_name(name) {
                append_warning(
                    warnings,
                    format!(
                        "cryptosec.dependencies.package_name_invalid: ignored invalid package name in package.json {section}"
                    ),
                );
                continue;
            }
            let version = version_value
                .as_str()
                .map(str::trim)
                .filter(|version| !version.is_empty() && version.len() <= 128)
                .map(str::to_string);
            if version.is_none() {
                append_warning(
                    warnings,
                    format!(
                        "cryptosec.dependencies.package_version_invalid: {name} in {section} has no valid string version"
                    ),
                );
            }
            if name == "hardhat"
                || name.starts_with("hardhat-")
                || name.starts_with("@nomicfoundation/hardhat")
            {
                frameworks.insert("hardhat".to_string());
            }
            dependencies.push(DependencyRecord {
                ecosystem: "hardhat".to_string(),
                name: name.clone(),
                scope: scope.to_string(),
                source_file: "package.json".to_string(),
                version,
                revision: None,
                path: None,
            });
        }
    }
}

/// Collect declared Foundry/Hardhat dependency metadata from a repository
/// using static file parsing only.
pub fn collect_dependency_metadata(
    root: &Path,
) -> Result<DependencyMetadataProduct, CryptoSecError> {
    let canonical_root = fs::canonicalize(root).map_err(|error| io_error(root, error))?;
    if !canonical_root.is_dir() {
        return Err(CryptoSecError::InvalidDependencies(format!(
            "{} is not a directory",
            root.display()
        )));
    }
    let mut files = Vec::new();
    let mut framework_names = BTreeSet::new();
    let mut dependencies = Vec::new();
    let mut remappings = BTreeSet::new();
    let mut warnings = Vec::new();

    let hardhat_config_present = [
        "hardhat.config.js",
        "hardhat.config.ts",
        "hardhat.config.cjs",
        "hardhat.config.mjs",
    ]
    .iter()
    .any(|name| canonical_root.join(name).is_file());
    if hardhat_config_present {
        framework_names.insert("hardhat".to_string());
    }

    for (relative, max_bytes) in [
        ("foundry.toml", MAX_DEPENDENCY_FILE_BYTES),
        ("foundry.lock", MAX_LOCKFILE_BYTES),
        ("remappings.txt", MAX_DEPENDENCY_FILE_BYTES),
        ("package.json", MAX_DEPENDENCY_FILE_BYTES),
        ("package-lock.json", MAX_LOCKFILE_BYTES),
    ] {
        let path = canonical_root.join(relative);
        if !path.exists() {
            continue;
        }
        let bytes = match read_relative_file(&canonical_root, relative, max_bytes) {
            Ok(bytes) => bytes,
            Err(error) => {
                append_warning(
                    &mut warnings,
                    format!("cryptosec.dependencies.file_unreadable: {relative}: {error}"),
                );
                continue;
            }
        };
        files.push(DependencyFile {
            path: relative.to_string(),
            sha256: sha256_hex(&bytes),
        });
        match relative {
            "foundry.toml" => {
                framework_names.insert("foundry".to_string());
                parse_foundry_toml(&bytes, &mut remappings, &mut warnings);
            }
            "foundry.lock" => {
                framework_names.insert("foundry".to_string());
                parse_foundry_lock(&bytes, &mut dependencies, &mut warnings);
            }
            "remappings.txt" => {
                framework_names.insert("foundry".to_string());
                parse_remappings_text(&bytes, &mut remappings, &mut warnings);
            }
            "package.json" => {
                parse_package_json(
                    &bytes,
                    &mut dependencies,
                    &mut warnings,
                    &mut framework_names,
                );
            }
            _ => {}
        }
    }
    files.sort_by(|left, right| left.path.cmp(&right.path));
    dependencies.sort_by(|left, right| {
        (
            &left.ecosystem,
            &left.name,
            &left.scope,
            &left.source_file,
            &left.path,
            &left.version,
            &left.revision,
        )
            .cmp(&(
                &right.ecosystem,
                &right.name,
                &right.scope,
                &right.source_file,
                &right.path,
                &right.version,
                &right.revision,
            ))
    });
    warnings.sort();
    if files.is_empty() {
        append_warning(
            &mut warnings,
            "cryptosec.dependencies.no_configuration: no Foundry or Hardhat dependency configuration files were found",
        );
        warnings.sort();
    }
    if dependencies.is_empty() && remappings.is_empty() {
        append_warning(
            &mut warnings,
            "cryptosec.dependencies.no_dependencies: no dependency declarations or remappings were found in recognized files",
        );
        warnings.sort();
    }
    let frameworks: Vec<String> = framework_names.into_iter().collect();
    let report = DependencyReport {
        schema_version: DEPENDENCIES_SCHEMA_VERSION.to_string(),
        producer: cryptosec_producer(),
        project: DependencyProject {
            ecosystem: "evm".to_string(),
            frameworks,
            files,
        },
        dependencies,
        remappings: remappings.into_iter().collect(),
        warnings,
        limitations: vec![
            "Dependency metadata is collected by static file parsing only; no package manager, compiler, build script, test, or repository code was executed.".to_string(),
            "Only declared Foundry/Hardhat metadata in recognized files is recorded; resolved/transitive dependency graphs and vulnerability status are not established.".to_string(),
        ],
    };
    let value = serde_json::to_value(&report)
        .map_err(|error| CryptoSecError::InvalidDependencies(error.to_string()))?;
    let errors = schema_errors(CRYPTOSEC_DEPENDENCIES_SCHEMA, &value)?;
    if !errors.is_empty() {
        return Err(CryptoSecError::InvalidDependencies(errors.join("; ")));
    }
    let json = format!(
        "{}\n",
        serde_json::to_string_pretty(&report)
            .map_err(|error| CryptoSecError::InvalidDependencies(error.to_string()))?
    );
    Ok(DependencyMetadataProduct { report, json })
}
