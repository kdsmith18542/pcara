//! Cargo manifest discovery: packages, workspace membership and declared
//! dependencies. Manifests are read as TOML; nothing is executed and no
//! registry, lockfile or network is consulted.

use std::collections::BTreeMap;

use pcara_semantic::{
    stable_id, DependencyScope, Diagnostic, Evidence, FileRecord, Package, PackageDependency,
    Resolution, Severity,
};
use toml::{Table, Value};

pub(crate) const TOML_PARSER: &str = "toml";
pub(crate) const TOML_PARSER_VERSION: &str = "0.9.12";

const DEPENDENCY_TABLES: [(&str, DependencyScope); 3] = [
    ("dependencies", DependencyScope::Normal),
    ("dev-dependencies", DependencyScope::Dev),
    ("build-dependencies", DependencyScope::Build),
];

struct Manifest<'a> {
    path: &'a str,
    file_id: &'a str,
    /// Repository-relative directory, `.` for the root.
    root: String,
    table: Table,
}

/// Discover Cargo packages from the retained manifest contents.
pub(crate) fn discover_packages<'a>(
    manifests: impl IntoIterator<Item = (&'a FileRecord, &'a [u8])>,
) -> (Vec<Package>, Vec<Diagnostic>) {
    let mut diagnostics = Vec::new();
    let mut parsed: Vec<Manifest<'a>> = Vec::new();
    for (record, content) in manifests {
        if file_name(&record.path) != "Cargo.toml" {
            continue;
        }
        let text = match std::str::from_utf8(content) {
            Ok(text) => text,
            Err(_) => {
                diagnostics.push(invalid(record, "manifest is not valid UTF-8".to_string()));
                continue;
            }
        };
        match text.parse::<Table>() {
            Ok(table) => parsed.push(Manifest {
                path: record.path.as_str(),
                file_id: record.file_id.as_str(),
                root: parent_dir(&record.path),
                table,
            }),
            Err(error) => {
                let message = error.message().to_string();
                diagnostics.push(invalid(
                    record,
                    format!("manifest is not valid TOML: {message}"),
                ));
            }
        }
    }
    parsed.sort_by(|a, b| a.path.cmp(b.path));

    let by_root: BTreeMap<&str, &Manifest<'_>> = parsed
        .iter()
        .map(|manifest| (manifest.root.as_str(), manifest))
        .collect();

    // First pass: identify packages so path dependencies can resolve.
    let mut package_ids: BTreeMap<&str, String> = BTreeMap::new();
    for manifest in &parsed {
        if package_name(&manifest.table).is_some() {
            package_ids.insert(
                manifest.root.as_str(),
                stable_id("package", &["cargo", manifest.path]),
            );
        }
    }

    let mut packages = Vec::new();
    for manifest in &parsed {
        let Some(name) = package_name(&manifest.table) else {
            continue;
        };
        let workspace = workspace_of(manifest, &by_root);
        let version = package_version(&manifest.table, workspace);

        let mut dependencies: Vec<PackageDependency> = Vec::new();
        let mut tables: Vec<(&Table, DependencyScope)> = Vec::new();
        for (key, scope) in DEPENDENCY_TABLES {
            if let Some(table) = manifest.table.get(key).and_then(Value::as_table) {
                tables.push((table, scope));
            }
        }
        if let Some(targets) = manifest.table.get("target").and_then(Value::as_table) {
            for target in targets.values().filter_map(Value::as_table) {
                for (key, scope) in DEPENDENCY_TABLES {
                    if let Some(table) = target.get(key).and_then(Value::as_table) {
                        tables.push((table, scope));
                    }
                }
            }
        }
        for (table, scope) in tables {
            for (key, value) in table {
                dependencies.push(dependency(
                    key,
                    value,
                    scope,
                    &manifest.root,
                    workspace,
                    &package_ids,
                ));
            }
        }
        dependencies.sort_by(|a, b| {
            (
                a.scope,
                a.name.as_str(),
                a.path.as_deref(),
                a.requirement.as_deref(),
            )
                .cmp(&(
                    b.scope,
                    b.name.as_str(),
                    b.path.as_deref(),
                    b.requirement.as_deref(),
                ))
        });
        dependencies.dedup();

        packages.push(Package {
            package_id: package_ids
                .get(manifest.root.as_str())
                .cloned()
                .unwrap_or_else(|| stable_id("package", &["cargo", manifest.path])),
            ecosystem: "cargo".to_string(),
            name: name.to_string(),
            version,
            manifest_path: manifest.path.to_string(),
            manifest_file_id: manifest.file_id.to_string(),
            root: manifest.root.clone(),
            workspace_manifest_path: workspace.map(|workspace| workspace.path.to_string()),
            dependencies,
            evidence: Evidence {
                method: "cargo-manifest".to_string(),
                parser: TOML_PARSER.to_string(),
                parser_version: TOML_PARSER_VERSION.to_string(),
                file_path: None,
                range: None,
                facts: None,
            },
        });
    }
    packages.sort_by(|a, b| a.manifest_path.cmp(&b.manifest_path));
    (packages, diagnostics)
}

fn invalid(record: &FileRecord, message: String) -> Diagnostic {
    Diagnostic::new(
        Severity::Warning,
        "manifest.invalid",
        message,
        Some(record.path.clone()),
        None,
    )
}

fn package_name(table: &Table) -> Option<&str> {
    table
        .get("package")
        .and_then(Value::as_table)
        .and_then(|package| package.get("name"))
        .and_then(Value::as_str)
}

fn package_version(table: &Table, workspace: Option<&Manifest<'_>>) -> Option<String> {
    let value = table
        .get("package")
        .and_then(Value::as_table)
        .and_then(|package| package.get("version"))?;
    if let Some(version) = value.as_str() {
        return Some(version.to_string());
    }
    if inherits(value) {
        return workspace
            .and_then(|workspace| workspace.table.get("workspace"))
            .and_then(Value::as_table)
            .and_then(|workspace| workspace.get("package"))
            .and_then(Value::as_table)
            .and_then(|package| package.get("version"))
            .and_then(Value::as_str)
            .map(str::to_string);
    }
    None
}

fn inherits(value: &Value) -> bool {
    value
        .as_table()
        .and_then(|table| table.get("workspace"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
}

/// The workspace a package belongs to: an explicit `package.workspace`
/// path, otherwise the nearest manifest at or above the package root that
/// has a `[workspace]` table listing the package as a member.
fn workspace_of<'m, 'a>(
    manifest: &Manifest<'a>,
    by_root: &BTreeMap<&str, &'m Manifest<'a>>,
) -> Option<&'m Manifest<'a>> {
    let explicit = manifest
        .table
        .get("package")
        .and_then(Value::as_table)
        .and_then(|package| package.get("workspace"))
        .and_then(Value::as_str);
    if let Some(explicit) = explicit {
        let root = join(&manifest.root, explicit)?;
        return by_root
            .get(root.as_str())
            .copied()
            .filter(|candidate| candidate.table.contains_key("workspace"));
    }
    let mut current = Some(manifest.root.clone());
    while let Some(dir) = current {
        if let Some(candidate) = by_root.get(dir.as_str()).copied() {
            if let Some(workspace) = candidate.table.get("workspace").and_then(Value::as_table) {
                if candidate.root == manifest.root {
                    return Some(candidate);
                }
                let relative = strip_dir(&manifest.root, &candidate.root);
                let listed = string_list(workspace.get("members"))
                    .iter()
                    .any(|pattern| glob_match(&normalize(pattern), &relative));
                let excluded = string_list(workspace.get("exclude")).iter().any(|pattern| {
                    let pattern = normalize(pattern);
                    relative == pattern || relative.starts_with(&format!("{pattern}/"))
                });
                // Cargo uses the nearest workspace root; stop at the first one.
                return (listed && !excluded).then_some(candidate);
            }
        }
        current = (dir != ".").then(|| parent_dir(&dir));
    }
    None
}

fn dependency(
    key: &str,
    value: &Value,
    scope: DependencyScope,
    package_root: &str,
    workspace: Option<&Manifest<'_>>,
    package_ids: &BTreeMap<&str, String>,
) -> PackageDependency {
    let mut requirement = None;
    let mut path = None;
    let mut package = key.to_string();

    // `{ workspace = true }` takes its source from `[workspace.dependencies]`.
    let mut base: Option<(&Value, &str)> = None;
    if inherits(value) {
        base = workspace.and_then(|workspace| {
            workspace
                .table
                .get("workspace")
                .and_then(Value::as_table)
                .and_then(|table| table.get("dependencies"))
                .and_then(Value::as_table)
                .and_then(|table| table.get(key))
                .map(|entry| (entry, workspace.root.as_str()))
        });
    }
    for (entry, root) in base
        .into_iter()
        .chain(std::iter::once((value, package_root)))
    {
        match entry {
            Value::String(version) => requirement = Some(version.clone()),
            Value::Table(table) => {
                if let Some(version) = table.get("version").and_then(Value::as_str) {
                    requirement = Some(version.to_string());
                }
                if let Some(relative) = table.get("path").and_then(Value::as_str) {
                    path = join(root, relative);
                }
                if let Some(renamed) = table.get("package").and_then(Value::as_str) {
                    package = renamed.to_string();
                }
            }
            _ => {}
        }
    }

    let target_package_id = path
        .as_deref()
        .and_then(|path| package_ids.get(path))
        .cloned();
    PackageDependency {
        name: key.to_string(),
        package,
        scope,
        requirement,
        path,
        resolution: if target_package_id.is_some() {
            Resolution::Resolved
        } else {
            Resolution::Unresolved
        },
        target_package_id,
    }
}

fn string_list(value: Option<&Value>) -> Vec<&str> {
    value
        .and_then(Value::as_array)
        .map(|items| items.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

fn file_name(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Directory of a repository-relative path, `.` for top-level entries.
fn parent_dir(path: &str) -> String {
    match path.rsplit_once('/') {
        Some((dir, _)) if !dir.is_empty() => dir.to_string(),
        _ => ".".to_string(),
    }
}

/// `path` relative to `dir`; `dir` must be `.` or an ancestor of `path`.
fn strip_dir(path: &str, dir: &str) -> String {
    if dir == "." {
        path.to_string()
    } else {
        path.strip_prefix(dir)
            .and_then(|rest| rest.strip_prefix('/'))
            .unwrap_or(path)
            .to_string()
    }
}

fn normalize(pattern: &str) -> String {
    pattern
        .trim_end_matches('/')
        .trim_start_matches("./")
        .to_string()
}

/// Join a manifest-relative path onto a repository-relative directory.
/// Returns `None` when the result would leave the repository.
fn join(dir: &str, relative: &str) -> Option<String> {
    if relative.starts_with('/') || relative.contains('\\') || relative.contains(':') {
        return None;
    }
    let mut parts: Vec<&str> = if dir == "." {
        Vec::new()
    } else {
        dir.split('/').collect()
    };
    for segment in relative.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    Some(if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    })
}

/// Segment-wise glob match supporting `*` and `?` within a segment, which is
/// what Cargo workspace `members` patterns use in practice.
fn glob_match(pattern: &str, path: &str) -> bool {
    let pattern: Vec<&str> = pattern.split('/').filter(|part| !part.is_empty()).collect();
    let path: Vec<&str> = path.split('/').collect();
    pattern.len() == path.len()
        && pattern
            .iter()
            .zip(path.iter())
            .all(|(pattern, segment)| segment_match(pattern.as_bytes(), segment.as_bytes()))
}

fn segment_match(pattern: &[u8], text: &[u8]) -> bool {
    match pattern.split_first() {
        None => text.is_empty(),
        Some((b'*', rest)) => (0..=text.len()).any(|skip| segment_match(rest, &text[skip..])),
        Some((b'?', rest)) => !text.is_empty() && segment_match(rest, &text[1..]),
        Some((byte, rest)) => text.first() == Some(byte) && segment_match(rest, &text[1..]),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_and_rejects_escaping_paths() {
        assert_eq!(join("crates/a", "../b").as_deref(), Some("crates/b"));
        assert_eq!(join(".", "crates/a/").as_deref(), Some("crates/a"));
        assert_eq!(join("crates/a", "../..").as_deref(), Some("."));
        assert_eq!(join("crates", "../../outside"), None);
        assert_eq!(join(".", "/abs"), None);
    }

    #[test]
    fn matches_member_globs_by_segment() {
        assert!(glob_match("crates/*", "crates/core"));
        assert!(!glob_match("crates/*", "crates/core/nested"));
        assert!(glob_match("crates/pcara-*", "crates/pcara-core"));
        assert!(!glob_match("tools/*", "crates/core"));
        assert!(glob_match("app", "app"));
    }
}
