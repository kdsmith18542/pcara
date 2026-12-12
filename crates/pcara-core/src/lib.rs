//! Scan orchestration facade. The CLI and any future daemon call this crate;
//! analysis logic must not live in the CLI.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

mod cargo;

use pcara_graph::build as build_graph;
use pcara_language::{LanguageDefinition, Parser, SourceFile, LANGUAGES};
use pcara_project::{
    discover, DiscoveredProject, DiscoveryConfig, DiscoveryError, DEFAULT_MAX_FILE_SIZE_BYTES,
};
use pcara_semantic::{
    compute_exclusions_sha256, compute_snapshot_id, DependencyKind, Diagnostic, FileRecord, Graph,
    Inventory, ParseStatus, Resolution, ScanPolicy, Severity, Snapshot, SCHEMA_VERSION,
};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

#[derive(Clone, Debug)]
pub struct ScanConfig {
    pub profile: String,
    pub max_file_size_bytes: u64,
    pub follow_symlinks: bool,
    pub include_hidden: bool,
    pub excluded_directory_names: Vec<String>,
    pub excluded_absolute_paths: Vec<PathBuf>,
}

impl Default for ScanConfig {
    fn default() -> Self {
        let discovery = DiscoveryConfig::default();
        Self {
            profile: discovery.profile,
            max_file_size_bytes: DEFAULT_MAX_FILE_SIZE_BYTES,
            follow_symlinks: discovery.follow_symlinks,
            include_hidden: discovery.include_hidden,
            excluded_directory_names: discovery.excluded_directory_names,
            excluded_absolute_paths: Vec::new(),
        }
    }
}

impl ScanConfig {
    fn discovery_config(&self) -> DiscoveryConfig {
        DiscoveryConfig {
            profile: self.profile.clone(),
            max_file_size_bytes: self.max_file_size_bytes,
            follow_symlinks: self.follow_symlinks,
            include_hidden: self.include_hidden,
            excluded_directory_names: self.excluded_directory_names.clone(),
            excluded_absolute_paths: self.excluded_absolute_paths.clone(),
        }
    }
}

#[derive(Debug)]
pub struct ScanResult {
    pub snapshot: Snapshot,
    pub graph: Graph,
    /// True when at least one analysed file was partial or failed.
    pub partial: bool,
    pub partial_reasons: Vec<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error(transparent)]
    Discovery(#[from] DiscoveryError),
    #[error("no parser is registered for language {0}")]
    MissingParser(String),
}

/// Analyse a local directory and return an immutable snapshot plus graph.
pub fn scan(path: &Path, config: &ScanConfig) -> Result<ScanResult, EngineError> {
    let project = discover(path, &config.discovery_config())?;
    let mut parsers: BTreeMap<&'static str, Box<dyn Parser>> = pcara_parser_ts::parsers()
        .into_iter()
        .map(|parser| (parser.language_id(), parser))
        .collect();

    let mut file_records = project.file_records();
    let discovered_by_path: BTreeMap<&str, &pcara_project::DiscoveredFile> = project
        .files
        .iter()
        .map(|file| (file.relative_path.as_str(), file))
        .collect();

    let mut symbols = Vec::new();
    let mut imports = Vec::new();
    let mut references = Vec::new();
    let mut diagnostics = project.diagnostics.clone();
    let mut partial_reasons = Vec::new();

    for record in &mut file_records {
        let Some(language) = discovered_by_path
            .get(record.path.as_str())
            .and_then(|file| file.language)
        else {
            continue;
        };
        let Some(file) = discovered_by_path.get(record.path.as_str()) else {
            continue;
        };
        let Some(parser) = parsers.get_mut(language.id) else {
            record.parse_status = ParseStatus::Failed;
            let message = format!("no parser is registered for language {}", language.id);
            record.parse_errors.push(pcara_semantic::ParseIssue {
                range: zero_range(),
                message: message.clone(),
            });
            diagnostics.push(Diagnostic::new(
                Severity::Error,
                "parse.missing_parser",
                message,
                Some(record.path.clone()),
                None,
            ));
            partial_reasons.push(format!("{}: missing parser", record.path));
            continue;
        };
        let Some(content) = file.content.as_deref() else {
            record.parse_status = ParseStatus::Failed;
            diagnostics.push(Diagnostic::new(
                Severity::Error,
                "parse.missing_content",
                "discovered source file has no retained content",
                Some(record.path.clone()),
                None,
            ));
            partial_reasons.push(format!("{}: missing content", record.path));
            continue;
        };

        let mut output = parser.parse(&SourceFile {
            path: &record.path,
            language,
            content,
        });
        let status = output.status.unwrap_or_else(|| {
            if output.fatal_error.is_some() {
                ParseStatus::Failed
            } else {
                ParseStatus::Parsed
            }
        });
        record.parse_status = status;
        record.parse_errors = output.issues;
        if status == ParseStatus::Partial {
            partial_reasons.push(format!(
                "{}: {} syntax issue(s)",
                record.path,
                record.parse_errors.len()
            ));
            diagnostics.push(Diagnostic::new(
                Severity::Warning,
                "parse.partial",
                format!(
                    "{} syntax issue(s); declaration extraction may be incomplete",
                    record.parse_errors.len()
                ),
                Some(record.path.clone()),
                record.parse_errors.first().map(|issue| issue.range.clone()),
            ));
        } else if status == ParseStatus::Failed {
            let detail = output
                .fatal_error
                .clone()
                .unwrap_or_else(|| "parser failed without a reason".to_string());
            partial_reasons.push(format!("{}: {detail}", record.path));
            diagnostics.push(Diagnostic::new(
                Severity::Error,
                "parse.failed",
                detail,
                Some(record.path.clone()),
                record.parse_errors.first().map(|issue| issue.range.clone()),
            ));
        }
        symbols.append(&mut output.symbols);
        imports.append(&mut output.imports);
        references.append(&mut output.references);
    }

    resolve_imports(&file_records, &mut imports, &project);

    let (packages, mut manifest_diagnostics) =
        cargo::discover_packages(file_records.iter().filter_map(|record| {
            discovered_by_path
                .get(record.path.as_str())
                .filter(|file| file.language.is_none())
                .and_then(|file| file.content.as_deref())
                .map(|content| (record, content))
        }));
    diagnostics.append(&mut manifest_diagnostics);

    let file_paths: BTreeMap<&str, &str> = file_records
        .iter()
        .map(|file| (file.file_id.as_str(), file.path.as_str()))
        .collect();
    symbols.sort_by(|a, b| {
        (
            file_paths.get(a.file_id.as_str()).copied().unwrap_or(""),
            a.range.start_byte,
            a.kind.as_str(),
            a.name.as_str(),
            a.symbol_id.as_str(),
        )
            .cmp(&(
                file_paths.get(b.file_id.as_str()).copied().unwrap_or(""),
                b.range.start_byte,
                b.kind.as_str(),
                b.name.as_str(),
                b.symbol_id.as_str(),
            ))
    });
    imports.sort_by(|a, b| {
        (
            file_paths
                .get(a.source_file_id.as_str())
                .copied()
                .unwrap_or(""),
            a.range.start_byte,
            a.target.as_str(),
            a.dependency_id.as_str(),
        )
            .cmp(&(
                file_paths
                    .get(b.source_file_id.as_str())
                    .copied()
                    .unwrap_or(""),
                b.range.start_byte,
                b.target.as_str(),
                b.dependency_id.as_str(),
            ))
    });
    references.sort_by(|a, b| {
        (
            file_paths.get(a.file_id.as_str()).copied().unwrap_or(""),
            a.range.start_byte,
            a.name.as_str(),
            a.reference_id.as_str(),
        )
            .cmp(&(
                file_paths.get(b.file_id.as_str()).copied().unwrap_or(""),
                b.range.start_byte,
                b.name.as_str(),
                b.reference_id.as_str(),
            ))
    });
    diagnostics.sort_by(|a, b| {
        (
            a.path.as_deref().unwrap_or(""),
            a.code.as_str(),
            a.message.as_str(),
            a.diagnostic_id.as_str(),
        )
            .cmp(&(
                b.path.as_deref().unwrap_or(""),
                b.code.as_str(),
                b.message.as_str(),
                b.diagnostic_id.as_str(),
            ))
    });
    diagnostics.dedup_by(|a, b| a.diagnostic_id == b.diagnostic_id);

    let languages = language_report(&file_records);
    let exclusions_sha256 = compute_exclusions_sha256(&project.exclusions);
    let snapshot_id = compute_snapshot_id(&file_records, &config.profile);
    let created_at = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());

    let inventory = Inventory::compute(&file_records, &symbols, &imports, &references, &languages);

    let snapshot = Snapshot {
        schema_version: SCHEMA_VERSION.to_string(),
        snapshot_id,
        producer: pcara_semantic::Producer::default(),
        repository: project.repository.clone(),
        profile: config.profile.clone(),
        policy: ScanPolicy {
            profile_id: config.profile.clone(),
            exclusions_sha256,
            max_file_size_bytes: config.max_file_size_bytes,
            follow_symlinks: config.follow_symlinks,
            include_hidden: config.include_hidden,
            excluded_directory_names: config.excluded_directory_names.clone(),
        },
        created_at,
        inventory,
        files: file_records,
        symbols,
        imports,
        references,
        packages,
        languages,
        diagnostics,
        exclusions: project.exclusions.clone(),
        limitations: global_limitations(),
    };

    let graph = build_graph(&snapshot);
    partial_reasons.sort();
    partial_reasons.dedup();
    let partial = !partial_reasons.is_empty();

    Ok(ScanResult {
        snapshot,
        graph,
        partial,
        partial_reasons,
    })
}

/// Report detected languages and their achieved capability tiers without
/// running a full export.
pub fn language_inventory(
    path: &Path,
    config: &ScanConfig,
) -> Result<Vec<(LanguageDefinition, u64)>, EngineError> {
    let project = discover(path, &config.discovery_config())?;
    Ok(language_report_counts(&project))
}

fn language_report_counts(project: &DiscoveredProject) -> Vec<(LanguageDefinition, u64)> {
    LANGUAGES
        .iter()
        .filter_map(|language| {
            let count = project
                .files
                .iter()
                .filter(|file| {
                    file.language
                        .is_some_and(|file_language| file_language.id == language.id)
                })
                .count() as u64;
            if count > 0 {
                Some((*language, count))
            } else {
                None
            }
        })
        .collect()
}

fn language_report(files: &[FileRecord]) -> Vec<pcara_semantic::LanguageCapability> {
    LANGUAGES
        .iter()
        .filter_map(|language| {
            let count = files
                .iter()
                .filter(|file| file.language.as_deref() == Some(language.id))
                .count() as u64;
            if count > 0 {
                Some(language.capability_report(count))
            } else {
                None
            }
        })
        .collect()
}

fn resolve_imports(
    files: &[FileRecord],
    imports: &mut [pcara_semantic::Dependency],
    project: &DiscoveredProject,
) {
    let file_ids_by_path: BTreeMap<&str, &str> = files
        .iter()
        .map(|file| (file.path.as_str(), file.file_id.as_str()))
        .collect();
    let languages_by_file: BTreeMap<&str, &str> = project
        .files
        .iter()
        .filter_map(|file| {
            file.language
                .map(|language| (file.relative_path.as_str(), language.id))
        })
        .collect();

    for dependency in imports {
        let Some(source_path) = files
            .iter()
            .find(|file| file.file_id == dependency.source_file_id)
            .map(|file| file.path.as_str())
        else {
            continue;
        };
        let Some(language) = languages_by_file.get(source_path) else {
            continue;
        };
        let resolved = match *language {
            "python" => resolve_python_import(source_path, &dependency.target, &file_ids_by_path),
            "typescript" => {
                resolve_typescript_import(source_path, &dependency.target, &file_ids_by_path)
            }
            "solidity" => {
                resolve_solidity_import(source_path, &dependency.target, &file_ids_by_path)
            }
            "rust" if dependency.kind == DependencyKind::Module => {
                resolve_rust_module(source_path, &dependency.target, &file_ids_by_path)
            }
            _ => None,
        };
        if let Some(path) = resolved {
            if let Some(file_id) = file_ids_by_path.get(path.as_str()) {
                dependency.target_file_id = Some((*file_id).to_string());
                dependency.resolution = Resolution::Resolved;
            }
        }
    }
}

fn resolve_python_import(
    current_path: &str,
    target: &str,
    known: &BTreeMap<&str, &str>,
) -> Option<String> {
    let current_dir: Vec<String> = parent_components(current_path);
    let (base, module) = if let Some(stripped) = target.strip_prefix('.') {
        let extra_levels = target
            .chars()
            .take_while(|character| *character == '.')
            .count();
        let rest = stripped.trim_start_matches('.');
        let mut base = current_dir;
        for _ in 1..extra_levels {
            base.pop();
        }
        (base, rest)
    } else {
        (Vec::new(), target)
    };

    let relative = module.replace('.', "/");
    let joined = if base.is_empty() {
        relative.clone()
    } else if relative.is_empty() {
        base.join("/")
    } else {
        format!("{}/{}", base.join("/"), relative)
    };

    let mut candidates = Vec::new();
    if relative.is_empty() {
        candidates.push(format!("{joined}/__init__.py"));
    } else {
        candidates.push(format!("{joined}.py"));
        candidates.push(format!("{joined}/__init__.py"));
    }
    if target.starts_with('.') {
        return candidates
            .into_iter()
            .find(|candidate| known.contains_key(candidate.as_str()));
    }

    ["", "src", "lib", "app", "backend", "frontend"]
        .into_iter()
        .flat_map(|root| {
            let joined = if root.is_empty() {
                joined.clone()
            } else {
                format!("{root}/{joined}")
            };
            [format!("{joined}.py"), format!("{joined}/__init__.py")]
        })
        .find(|candidate| known.contains_key(candidate.as_str()))
}

fn resolve_typescript_import(
    current_path: &str,
    target: &str,
    known: &BTreeMap<&str, &str>,
) -> Option<String> {
    if !target.starts_with('.') {
        return None;
    }
    let base = parent_components(current_path);
    let joined = normalize_join(&base, target);
    if joined.is_empty() {
        return None;
    }
    let mut candidates = Vec::new();
    if joined.ends_with(".ts") || joined.ends_with(".tsx") {
        candidates.push(joined.clone());
    }
    if joined.ends_with(".js") {
        let stem = joined.trim_end_matches(".js");
        candidates.push(format!("{stem}.ts"));
        candidates.push(format!("{stem}.tsx"));
    }
    candidates.push(format!("{joined}.ts"));
    candidates.push(format!("{joined}.tsx"));
    candidates.push(format!("{joined}.d.ts"));
    candidates.push(format!("{joined}/index.ts"));
    candidates.push(format!("{joined}/index.tsx"));
    candidates
        .into_iter()
        .find(|candidate| known.contains_key(candidate.as_str()))
}

/// Resolve `mod name;` (target `name`, or `outer::name` inside an inline
/// module) to `name.rs` or `name/mod.rs`. Crate roots and `mod.rs` files own
/// their directory; any other `foo.rs` owns `foo/`. `#[path]` attributes and
/// `use` paths are not resolved.
fn resolve_rust_module(
    current_path: &str,
    target: &str,
    known: &BTreeMap<&str, &str>,
) -> Option<String> {
    let mut base = parent_components(current_path);
    let file_name = current_path.rsplit('/').next().unwrap_or(current_path);
    let stem = file_name
        .get(..file_name.len().saturating_sub(3))
        .filter(|_| file_name.to_ascii_lowercase().ends_with(".rs"))?;
    if !matches!(stem, "mod" | "lib" | "main") {
        base.push(stem.to_string());
    }
    let segments: Vec<&str> = target.split("::").collect();
    if segments
        .iter()
        .any(|segment| segment.is_empty() || matches!(*segment, "." | ".." | "self" | "super"))
    {
        return None;
    }
    base.extend(segments.iter().map(|segment| segment.to_string()));
    let joined = base.join("/");
    [format!("{joined}.rs"), format!("{joined}/mod.rs")]
        .into_iter()
        .find(|candidate| known.contains_key(candidate.as_str()))
}

/// Resolve a Solidity import path. `./` and `../` paths are relative to the
/// importing file; other paths are tried from the repository root. Remappings
/// such as `@openzeppelin/=lib/openzeppelin-contracts/` are not applied.
fn resolve_solidity_import(
    current_path: &str,
    target: &str,
    known: &BTreeMap<&str, &str>,
) -> Option<String> {
    let base = if target.starts_with("./") || target.starts_with("../") {
        parent_components(current_path)
    } else {
        Vec::new()
    };
    let joined = normalize_join(&base, target);
    if joined.is_empty() || target.starts_with('/') {
        return None;
    }
    known.contains_key(joined.as_str()).then_some(joined)
}

fn parent_components(path: &str) -> Vec<String> {
    let mut parts: Vec<String> = path.split('/').map(str::to_string).collect();
    parts.pop();
    parts
}

fn normalize_join(base: &[String], target: &str) -> String {
    let mut parts = base.to_vec();
    for segment in target.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other.to_string()),
        }
    }
    parts.join("/")
}

fn zero_range() -> pcara_semantic::SourceRange {
    pcara_semantic::SourceRange::new(1, 1, 1, 1, 0, 0)
}

fn global_limitations() -> Vec<String> {
    vec![
        "reference-resolution: name-based within one file; unresolved cross-file references are not emitted".to_string(),
        "call-graph: unsupported in Phase 1".to_string(),
        "data-flow: unsupported in Phase 1".to_string(),
        "type-inference: unsupported in Phase 1".to_string(),
        "bridge-extraction: Phase 2; this snapshot makes no cross-language bridge claims".to_string(),
        "gitignore-matched paths are respected but not individually enumerated in exclusions".to_string(),
        "git dirty state is not computed in Phase 1".to_string(),
        "package-manifests: Cargo only; path dependencies resolve inside the repository, registry and git sources stay unresolved, features and cfg targets are not evaluated".to_string(),
    ]
}

#[derive(Debug, Clone)]
pub struct DoctorCheck {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub checks: Vec<DoctorCheck>,
}

impl DoctorReport {
    pub fn ok(&self) -> bool {
        self.checks.iter().all(|check| check.ok)
    }
}

/// Local readiness checks used by `pcara doctor`.
pub fn doctor() -> DoctorReport {
    let mut checks = Vec::new();

    match pcara_export::schemas_well_formed() {
        Ok(()) => checks.push(DoctorCheck {
            name: "schemas",
            ok: true,
            detail: "embedded snapshot and graph schemas compile".to_string(),
        }),
        Err(error) => checks.push(DoctorCheck {
            name: "schemas",
            ok: false,
            detail: error,
        }),
    }

    let grammar_results = pcara_parser_ts::doctor_parse();
    let grammar_ok = grammar_results
        .iter()
        .all(|(_, status, _)| *status == ParseStatus::Parsed);
    checks.push(DoctorCheck {
        name: "grammars",
        ok: grammar_ok,
        detail: grammar_results
            .iter()
            .map(|(language, status, detail)| format!("{language}: {} ({detail})", status.as_str()))
            .collect::<Vec<_>>()
            .join("; "),
    });

    let current_dir = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let probe = current_dir.join(format!(".pcara-doctor-{}.tmp", std::process::id()));
    let writable = std::fs::write(&probe, b"ok").is_ok();
    if writable {
        let _ = std::fs::remove_file(&probe);
    }
    checks.push(DoctorCheck {
        name: "workspace",
        ok: writable,
        detail: if writable {
            format!("{} is writable", current_dir.display())
        } else {
            format!("{} is not writable", current_dir.display())
        },
    });

    checks.push(DoctorCheck {
        name: "version",
        ok: true,
        detail: format!(
            "{} {} (engine {}) schema {}",
            pcara_semantic::PRODUCT,
            pcara_semantic::PRODUCT_VERSION,
            pcara_semantic::ENGINE_VERSION,
            pcara_semantic::SCHEMA_VERSION
        ),
    });

    DoctorReport { checks }
}

/// Convenience wrapper used by tests and downstream callers that only need the
/// project inventory.
pub fn discover_project(
    path: &Path,
    config: &ScanConfig,
) -> Result<DiscoveredProject, EngineError> {
    Ok(discover(path, &config.discovery_config())?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;

    fn write(path: &Path, contents: &str) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        let mut file = fs::File::create(path).expect("create file");
        file.write_all(contents.as_bytes()).expect("write file");
    }

    #[test]
    fn scans_python_and_resolves_relative_imports() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path();
        write(&root.join("pkg/models.py"), "class User:\n    pass\n");
        write(
            &root.join("pkg/service.py"),
            "from .models import User\n\ndef load():\n    return User()\n",
        );

        let result = scan(root, &ScanConfig::default()).expect("scan");
        assert!(!result.partial);
        let service = result
            .snapshot
            .files
            .iter()
            .find(|file| file.path == "pkg/service.py")
            .expect("service file");
        let dependency = result
            .snapshot
            .imports
            .iter()
            .find(|dependency| dependency.source_file_id == service.file_id)
            .expect("import");
        assert_eq!(dependency.resolution, Resolution::Resolved);
        assert!(dependency.target_file_id.is_some());
        assert_eq!(
            result
                .snapshot
                .languages
                .iter()
                .map(|language| language.language_id.as_str())
                .collect::<Vec<_>>(),
            vec!["python"]
        );
    }

    #[test]
    fn scans_typescript_and_resolves_index_imports() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path();
        write(
            &root.join("src/models/index.ts"),
            "export interface User { id: string }\n",
        );
        write(
            &root.join("src/app.ts"),
            "import { User } from './models';\nexport const user: User = { id: '1' };\n",
        );

        let result = scan(root, &ScanConfig::default()).expect("scan");
        let app = result
            .snapshot
            .files
            .iter()
            .find(|file| file.path == "src/app.ts")
            .expect("app file");
        let dependency = result
            .snapshot
            .imports
            .iter()
            .find(|dependency| dependency.source_file_id == app.file_id)
            .expect("import");
        assert_eq!(dependency.resolution, Resolution::Resolved);
    }

    #[test]
    fn scans_rust_and_resolves_mod_declarations() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path();
        write(
            &root.join("src/lib.rs"),
            "mod vault;\nmod checks;\nmod missing;\n",
        );
        write(
            &root.join("src/vault.rs"),
            "mod audit;\npub struct Vault;\n",
        );
        write(&root.join("src/vault/audit.rs"), "pub fn run() {}\n");
        write(
            &root.join("src/checks/mod.rs"),
            "pub fn ok() -> bool { true }\n",
        );

        let result = scan(root, &ScanConfig::default()).expect("scan");
        let file_id = |path: &str| {
            result
                .snapshot
                .files
                .iter()
                .find(|file| file.path == path)
                .map(|file| file.file_id.clone())
                .unwrap_or_else(|| panic!("missing file {path}"))
        };
        let resolved = |target: &str| {
            let dependency = result
                .snapshot
                .imports
                .iter()
                .find(|dependency| dependency.target == target)
                .unwrap_or_else(|| panic!("missing dependency {target}"));
            assert_eq!(dependency.kind, DependencyKind::Module);
            dependency.target_file_id.clone()
        };
        assert_eq!(resolved("vault"), Some(file_id("src/vault.rs")));
        assert_eq!(resolved("checks"), Some(file_id("src/checks/mod.rs")));
        assert_eq!(resolved("audit"), Some(file_id("src/vault/audit.rs")));
        assert_eq!(resolved("missing"), None);
        assert!(result
            .snapshot
            .languages
            .iter()
            .any(|language| language.language_id == "rust"));
    }

    #[test]
    fn scans_solidity_and_resolves_relative_imports() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path();
        write(&root.join("src/Vault.sol"), "import \"./lib/Math.sol\";\nimport \"../shared/Owned.sol\";\nimport \"@oz/Token.sol\";\ncontract Vault {}\n");
        write(&root.join("src/lib/Math.sol"), "library Math {}\n");
        write(&root.join("shared/Owned.sol"), "contract Owned {}\n");

        let result = scan(root, &ScanConfig::default()).expect("scan");
        let file_id = |path: &str| {
            result
                .snapshot
                .files
                .iter()
                .find(|file| file.path == path)
                .map(|file| file.file_id.clone())
        };
        let target = |name: &str| {
            result
                .snapshot
                .imports
                .iter()
                .find(|dependency| dependency.target == name)
                .unwrap_or_else(|| panic!("missing import {name}"))
                .target_file_id
                .clone()
        };
        assert_eq!(target("./lib/Math.sol"), file_id("src/lib/Math.sol"));
        assert_eq!(target("../shared/Owned.sol"), file_id("shared/Owned.sol"));
        assert_eq!(target("@oz/Token.sol"), None);
    }

    #[test]
    fn discovers_cargo_workspace_packages_and_dependencies() {
        use pcara_semantic::{DependencyScope, EdgeKind, NodeKind};

        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path();
        write(
            &root.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/*\", \"app\"]\nexclude = [\"crates/skip\"]\n\n\
             [workspace.package]\nversion = \"2.1.0\"\n\n\
             [workspace.dependencies]\nnode-core = { path = \"crates/core\" }\nk256 = \"0.13\"\n",
        );
        write(
            &root.join("crates/core/Cargo.toml"),
            "[package]\nname = \"node-core\"\nversion.workspace = true\n\n\
             [dependencies]\nk256 = { workspace = true }\nsha = { package = \"sha2\", version = \"0.10\" }\n",
        );
        write(&root.join("crates/core/src/lib.rs"), "pub fn verify() {}\n");
        write(
            &root.join("app/Cargo.toml"),
            "[package]\nname = \"node-app\"\nversion = \"0.3.0\"\n\n\
             [dependencies]\nnode-core.workspace = true\n\n\
             [dev-dependencies]\nproptest = \"1\"\n\n\
             [target.'cfg(unix)'.build-dependencies]\ncc = \"1\"\n",
        );
        write(&root.join("app/src/main.rs"), "fn main() {}\n");
        write(
            &root.join("crates/skip/Cargo.toml"),
            "[package]\nname = \"skipped\"\n",
        );
        write(&root.join("broken/Cargo.toml"), "[package\nname = \"x\"\n");

        let result = scan(root, &ScanConfig::default()).expect("scan");
        let packages = &result.snapshot.packages;
        let names: Vec<&str> = packages
            .iter()
            .map(|package| package.name.as_str())
            .collect();
        assert_eq!(names, ["node-app", "node-core", "skipped"]);

        let core = &packages[1];
        assert_eq!(core.root, "crates/core");
        assert_eq!(core.version.as_deref(), Some("2.1.0"));
        assert_eq!(core.workspace_manifest_path.as_deref(), Some("Cargo.toml"));
        let k256 = core
            .dependencies
            .iter()
            .find(|dependency| dependency.name == "k256")
            .expect("k256");
        assert_eq!(k256.requirement.as_deref(), Some("0.13"));
        assert_eq!(k256.resolution, Resolution::Unresolved);
        let sha = core
            .dependencies
            .iter()
            .find(|dependency| dependency.name == "sha")
            .expect("renamed dependency");
        assert_eq!(sha.package, "sha2");

        let app = &packages[0];
        let internal = app
            .dependencies
            .iter()
            .find(|dependency| dependency.name == "node-core")
            .expect("workspace path dependency");
        assert_eq!(internal.path.as_deref(), Some("crates/core"));
        assert_eq!(
            internal.target_package_id.as_deref(),
            Some(core.package_id.as_str())
        );
        assert_eq!(internal.resolution, Resolution::Resolved);
        let scopes: Vec<(DependencyScope, &str)> = app
            .dependencies
            .iter()
            .map(|dependency| (dependency.scope, dependency.name.as_str()))
            .collect();
        assert_eq!(
            scopes,
            [
                (DependencyScope::Normal, "node-core"),
                (DependencyScope::Dev, "proptest"),
                (DependencyScope::Build, "cc"),
            ]
        );

        // Excluded from the workspace, so no workspace and no inherited version.
        assert_eq!(packages[2].workspace_manifest_path, None);
        assert!(result
            .snapshot
            .diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "manifest.invalid"
                && diagnostic.path.as_deref() == Some("broken/Cargo.toml")));

        let graph = &result.graph;
        let core_file = result
            .snapshot
            .files
            .iter()
            .find(|file| file.path == "crates/core/src/lib.rs")
            .expect("core source");
        assert!(graph
            .edges
            .iter()
            .any(|edge| edge.kind == EdgeKind::Contains
                && edge.source == core.package_id
                && edge.target == core_file.file_id));
        assert!(graph
            .edges
            .iter()
            .any(|edge| edge.kind == EdgeKind::DependsOn
                && edge.source == app.package_id
                && edge.target == core.package_id
                && edge.resolution == Resolution::Resolved));
        assert!(graph
            .nodes
            .iter()
            .any(|node| node.kind == NodeKind::Package && node.external && node.label == "k256"));
        assert!(pcara_export::validate_document(
            &serde_json::to_value(&result.snapshot).expect("snapshot json")
        )
        .expect("validates")
        .errors
        .is_empty());
    }

    #[test]
    fn syntax_errors_mark_scan_partial_but_still_export() {
        let temp = tempfile::tempdir().expect("temp dir");
        write(&temp.path().join("broken.py"), "def broken(:\n");
        let result = scan(temp.path(), &ScanConfig::default()).expect("scan");
        assert!(result.partial);
        assert_eq!(result.snapshot.files[0].parse_status, ParseStatus::Partial);
    }
}
