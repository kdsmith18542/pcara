//! Scan orchestration facade. The CLI and any future daemon call this crate;
//! analysis logic must not live in the CLI.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

mod cargo;
mod rust_paths;

use pcara_graph::build as build_graph;
use pcara_language::{ParseCache, ParseCacheKey, Parser, SourceFile, LANGUAGES};
use pcara_project::{
    discover, DiscoveredProject, DiscoveryConfig, DiscoveryError, DEFAULT_MAX_FILE_SIZE_BYTES,
};
use pcara_semantic::{
    artifact_digest, compute_exclusions_sha256, compute_file_manifest_sha256, compute_snapshot_id,
    AnalysisMetadata, BridgeEndpoint, BridgeEvidence, CapabilityStatus, DependencyKind, Diagnostic,
    FileRecord, Graph, Inventory, ParseStatus, ParserMetadata, Resolution, ScanPolicy, Severity,
    Snapshot, SnapshotArtifacts, Symbol, SymbolKind, SCHEMA_VERSION,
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
    pub cache_hits: u64,
    pub cache_misses: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error(transparent)]
    Discovery(#[from] DiscoveryError),
    #[error("no parser is registered for language {0}")]
    MissingParser(String),
    #[error("export error: {0}")]
    Export(String),
}

/// Analyse a local directory and return an immutable snapshot plus graph.
pub fn scan(path: &Path, config: &ScanConfig) -> Result<ScanResult, EngineError> {
    scan_with_cache(path, config, None)
}

/// Analyse a local directory using an optional incremental parse cache. The
/// cache only skips parser work for an exact (path, content hash, language,
/// parser version, engine version) key; snapshot/graph output is identical to
/// a full scan for the same final tree.
pub fn scan_with_cache(
    path: &Path,
    config: &ScanConfig,
    mut cache: Option<&mut dyn ParseCache>,
) -> Result<ScanResult, EngineError> {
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
    let mut cache_hits = 0u64;
    let mut cache_misses = 0u64;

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

        let cache_key = ParseCacheKey {
            path: record.path.clone(),
            content_sha256: record.content_sha256.clone(),
            language_id: language.id.to_string(),
            parser_version: language.grammar_version.to_string(),
            engine_version: pcara_semantic::ENGINE_VERSION.to_string(),
        };
        let mut output = if let Some(cache) = cache.as_deref_mut() {
            if let Some(cached) = cache.get(&cache_key) {
                cache_hits += 1;
                cached
            } else {
                cache_misses += 1;
                let parsed = parser.parse(&SourceFile {
                    path: &record.path,
                    language,
                    content,
                });
                cache.put(cache_key, &parsed);
                parsed
            }
        } else {
            cache_misses += 1;
            parser.parse(&SourceFile {
                path: &record.path,
                language,
                content,
            })
        };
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

    // Packages come first: a Rust `use other_crate::Item` is resolved through
    // the workspace's package graph.
    let (packages, mut manifest_diagnostics) =
        cargo::discover_packages(file_records.iter().filter_map(|record| {
            discovered_by_path
                .get(record.path.as_str())
                .filter(|file| file.language.is_none())
                .and_then(|file| file.content.as_deref())
                .map(|content| (record, content))
        }));
    diagnostics.append(&mut manifest_diagnostics);

    resolve_imports(&file_records, &mut imports, &project);
    resolve_bindings(&file_records, &mut imports, &symbols, &project);
    let languages_by_path: BTreeMap<&str, &str> = project
        .files
        .iter()
        .filter_map(|file| {
            file.language
                .map(|language| (file.relative_path.as_str(), language.id))
        })
        .collect();
    rust_paths::resolve(
        &file_records,
        &languages_by_path,
        &symbols,
        &mut imports,
        &packages,
    );
    resolve_references(&mut references, &imports, &symbols);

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

    let languages = language_report(&file_records, &symbols, &imports, &references);
    let exclusions_sha256 = compute_exclusions_sha256(&project.exclusions);
    let policy = ScanPolicy {
        profile_id: config.profile.clone(),
        exclusions_sha256,
        max_file_size_bytes: config.max_file_size_bytes,
        follow_symlinks: config.follow_symlinks,
        include_hidden: config.include_hidden,
        excluded_directory_names: config.excluded_directory_names.clone(),
    };
    let snapshot_id = compute_snapshot_id(&file_records, &config.profile, &policy, &languages);
    let created_at = OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
    let file_manifest_sha256 = compute_file_manifest_sha256(&file_records);

    let inventory = Inventory::compute(&file_records, &symbols, &imports, &references, &languages);
    let bridges = extract_bridges(&project, &file_records, &symbols);

    let mut snapshot = Snapshot {
        schema_version: SCHEMA_VERSION.to_string(),
        snapshot_id,
        producer: pcara_semantic::Producer::default(),
        repository: project.repository.clone(),
        profile: config.profile.clone(),
        policy,
        created_at,
        inventory,
        artifacts: SnapshotArtifacts {
            graph_sha256: format!("sha256:{}", "0".repeat(64)),
            file_manifest_sha256,
        },
        analysis: AnalysisMetadata {
            engine_version: pcara_semantic::ENGINE_VERSION.to_string(),
            parser_versions: languages
                .iter()
                .map(|language| ParserMetadata {
                    language_id: language.language_id.clone(),
                    parser: language.grammar.name.clone(),
                    parser_version: language.grammar.version.clone(),
                    grammar: language.grammar.name.clone(),
                    grammar_version: language.grammar.version.clone(),
                })
                .collect(),
        },
        files: file_records,
        symbols,
        imports,
        references,
        bridges,
        packages,
        languages,
        diagnostics,
        exclusions: project.exclusions.clone(),
        limitations: global_limitations(),
    };

    let graph = build_graph(&snapshot);
    let graph_bytes = pcara_export::canonical_json_bytes(&graph)
        .map_err(|error| EngineError::Export(error.to_string()))?;
    snapshot.artifacts.graph_sha256 = artifact_digest(&graph_bytes);
    partial_reasons.sort();
    partial_reasons.dedup();
    let partial = !partial_reasons.is_empty();

    Ok(ScanResult {
        snapshot,
        graph,
        partial,
        partial_reasons,
        cache_hits,
        cache_misses,
    })
}

/// Report detected languages and their scan-derived capability tiers.
pub fn language_inventory(
    path: &Path,
    config: &ScanConfig,
) -> Result<Vec<pcara_semantic::LanguageCapability>, EngineError> {
    let result = scan(path, config)?;
    Ok(result.snapshot.languages)
}

fn language_report(
    files: &[FileRecord],
    symbols: &[Symbol],
    imports: &[pcara_semantic::Dependency],
    references: &[pcara_semantic::Reference],
) -> Vec<pcara_semantic::LanguageCapability> {
    LANGUAGES
        .iter()
        .filter_map(|language| {
            let language_files: Vec<&FileRecord> = files
                .iter()
                .filter(|file| file.language.as_deref() == Some(language.id))
                .collect();
            let count = language_files.len() as u64;
            if count == 0 {
                return None;
            }
            let parsed = language_files
                .iter()
                .filter(|file| file.parse_status == ParseStatus::Parsed)
                .count() as u64;
            let partial_count = language_files
                .iter()
                .filter(|file| file.parse_status == ParseStatus::Partial)
                .count() as u64;
            let complete = parsed == count;
            let any_parsed = parsed + partial_count > 0;
            let has_symbols = symbols.iter().any(|symbol| symbol.language == language.id);
            let _has_imports = imports.iter().any(|dependency| {
                language_files
                    .iter()
                    .any(|file| file.file_id == dependency.source_file_id)
            });
            let has_references = references.iter().any(|reference| {
                language_files
                    .iter()
                    .any(|file| file.file_id == reference.file_id)
            });
            let mut report = language.capability_report(count);
            for capability in &mut report.capabilities {
                capability.status = match capability.id.as_str() {
                    "file-detection" => CapabilityStatus::Supported,
                    "syntax" => {
                        if complete {
                            CapabilityStatus::Supported
                        } else if any_parsed {
                            CapabilityStatus::Partial
                        } else {
                            CapabilityStatus::Unsupported
                        }
                    }
                    "symbols" => {
                        if !any_parsed {
                            CapabilityStatus::Unsupported
                        } else if complete && has_symbols {
                            CapabilityStatus::Supported
                        } else if has_symbols || any_parsed {
                            CapabilityStatus::Partial
                        } else {
                            CapabilityStatus::Unsupported
                        }
                    }
                    "imports" => {
                        if !any_parsed {
                            CapabilityStatus::Unsupported
                        } else if complete {
                            CapabilityStatus::Supported
                        } else {
                            CapabilityStatus::Partial
                        }
                    }
                    "references" => {
                        if !any_parsed {
                            CapabilityStatus::Unsupported
                        } else if complete || has_references {
                            CapabilityStatus::Heuristic
                        } else {
                            CapabilityStatus::Partial
                        }
                    }
                    other => language.capability(other),
                };
            }
            Some(report)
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

fn resolve_bindings(
    files: &[FileRecord],
    imports: &mut [pcara_semantic::Dependency],
    symbols: &[Symbol],
    project: &DiscoveredProject,
) {
    let file_paths: BTreeMap<&str, &str> = files
        .iter()
        .map(|file| (file.file_id.as_str(), file.path.as_str()))
        .collect();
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
    let top_level_symbols: BTreeMap<&str, Vec<&Symbol>> = symbols
        .iter()
        .filter(|symbol| symbol.parent_symbol_id.is_none() && symbol.kind != SymbolKind::Module)
        .fold(BTreeMap::new(), |mut acc, symbol| {
            let Some(path) = file_paths.get(symbol.file_id.as_str()) else {
                return acc;
            };
            acc.entry(*path).or_default().push(symbol);
            acc
        });
    let module_symbols: BTreeMap<&str, &str> = symbols
        .iter()
        .filter(|symbol| symbol.kind == SymbolKind::Module)
        .filter_map(|symbol| {
            file_paths
                .get(symbol.file_id.as_str())
                .map(|path| (*path, symbol.symbol_id.as_str()))
        })
        .collect();

    for dependency in imports {
        let Some(source_path) = file_paths.get(dependency.source_file_id.as_str()).copied() else {
            continue;
        };
        let Some(language) = languages_by_file.get(source_path).copied() else {
            continue;
        };
        for binding in &mut dependency.bindings {
            if binding.local == "*" && binding.kind == pcara_semantic::BindingKind::Wildcard {
                continue;
            }
            let mut target_path = dependency.target_file_id.as_deref().and_then(|file_id| {
                files
                    .iter()
                    .find(|file| file.file_id == file_id)
                    .map(|file| file.path.as_str())
            });
            if language == "python"
                && matches!(
                    binding.kind,
                    pcara_semantic::BindingKind::Module | pcara_semantic::BindingKind::Named
                )
            {
                let combined = if dependency.target == "." {
                    format!(".{}", binding.imported)
                } else {
                    format!("{}.{}", dependency.target, binding.imported)
                };
                if let Some(path) = resolve_python_import(source_path, &combined, &file_ids_by_path)
                {
                    let symbol_match = top_level_symbols
                        .get(path.as_str())
                        .and_then(|candidates| {
                            candidates
                                .iter()
                                .find(|symbol| symbol.name == binding.imported)
                        })
                        .is_some();
                    if !symbol_match || binding.kind == pcara_semantic::BindingKind::Module {
                        if let Some(file_id) = file_ids_by_path.get(path.as_str()) {
                            binding.target_file_id = Some((*file_id).to_string());
                            if let Some(module_id) = module_symbols.get(path.as_str()) {
                                binding.target_symbol_id = Some((*module_id).to_string());
                            }
                            if dependency.target_file_id.is_none() {
                                dependency.target_file_id = Some((*file_id).to_string());
                                dependency.resolution = Resolution::Resolved;
                            }
                            continue;
                        }
                    }
                }
            }
            if target_path.is_none() {
                if let Some(file_id) = &dependency.target_file_id {
                    target_path = files
                        .iter()
                        .find(|file| file.file_id == *file_id)
                        .map(|file| file.path.as_str());
                }
            }
            let Some(target_path) = target_path else {
                continue;
            };
            let Some(file_id) = file_ids_by_path.get(target_path) else {
                continue;
            };
            binding.target_file_id = Some((*file_id).to_string());
            let symbol_id = match binding.kind {
                pcara_semantic::BindingKind::Namespace | pcara_semantic::BindingKind::Module => {
                    module_symbols.get(target_path).map(|id| (*id).to_string())
                }
                pcara_semantic::BindingKind::Default => top_level_symbols
                    .get(target_path)
                    .and_then(|candidates| {
                        candidates
                            .iter()
                            .find(|symbol| symbol.exported == Some(true))
                            .or_else(|| candidates.first())
                    })
                    .map(|symbol| symbol.symbol_id.clone()),
                pcara_semantic::BindingKind::Named => top_level_symbols
                    .get(target_path)
                    .and_then(|candidates| {
                        candidates
                            .iter()
                            .find(|symbol| symbol.name == binding.imported)
                    })
                    .map(|symbol| symbol.symbol_id.clone()),
                pcara_semantic::BindingKind::Wildcard => None,
            };
            binding.target_symbol_id = symbol_id;
        }
    }
}

type BindingMap<'a> = BTreeMap<(&'a str, &'a str), (Option<String>, Option<String>)>;

fn resolve_references(
    references: &mut [pcara_semantic::Reference],
    imports: &[pcara_semantic::Dependency],
    symbols: &[Symbol],
) {
    let mut bindings: BindingMap<'_> = BTreeMap::new();
    for dependency in imports {
        for binding in &dependency.bindings {
            if binding.local == "*" {
                continue;
            }
            bindings.insert(
                (dependency.source_file_id.as_str(), binding.local.as_str()),
                (
                    binding.target_file_id.clone(),
                    binding.target_symbol_id.clone(),
                ),
            );
        }
    }
    let module_symbols: BTreeMap<&str, &str> = symbols
        .iter()
        .filter(|symbol| symbol.kind == SymbolKind::Module)
        .map(|symbol| (symbol.file_id.as_str(), symbol.symbol_id.as_str()))
        .collect();
    for reference in references {
        if reference.target_symbol_id.is_some() {
            continue;
        }
        let Some((target_file, target_symbol)) =
            bindings.get(&(reference.file_id.as_str(), reference.name.as_str()))
        else {
            continue;
        };
        let resolved_symbol = target_symbol.clone().or_else(|| {
            target_file
                .as_deref()
                .and_then(|file_id| module_symbols.get(file_id))
                .map(|symbol_id| (*symbol_id).to_string())
        });
        if let Some(symbol_id) = resolved_symbol {
            reference.target_symbol_id = Some(symbol_id);
            reference.resolution = Resolution::Resolved;
        }
    }
}

fn extract_bridges(
    project: &DiscoveredProject,
    file_records: &[FileRecord],
    symbols: &[Symbol],
) -> Vec<pcara_semantic::Bridge> {
    let file_ids_by_path: BTreeMap<&str, &str> = file_records
        .iter()
        .map(|file| (file.path.as_str(), file.file_id.as_str()))
        .collect();
    let sources: Vec<pcara_bridges::SourceFile<'_>> = project
        .files
        .iter()
        .filter_map(|file| {
            file.content
                .as_deref()
                .map(|content| pcara_bridges::SourceFile {
                    path: file.relative_path.as_str(),
                    content,
                })
        })
        .collect();
    let symbol_inputs: Vec<pcara_bridges::SymbolLocation<'_>> = symbols
        .iter()
        .map(|symbol| {
            let path = file_records
                .iter()
                .find(|file| file.file_id == symbol.file_id)
                .map(|file| file.path.as_str())
                .unwrap_or("");
            pcara_bridges::SymbolLocation {
                symbol_id: symbol.symbol_id.as_str(),
                file_path: path,
                name: symbol.name.as_str(),
                range: symbol.range.clone(),
            }
        })
        .collect();
    pcara_bridges::extract_all_bridges(&sources, &symbol_inputs)
        .into_iter()
        .filter_map(|bridge| {
            let source_file_id = file_ids_by_path
                .get(bridge.source.file_path.as_str())?
                .to_string();
            let target_file_id = file_ids_by_path
                .get(bridge.target.file_path.as_str())?
                .to_string();
            Some(pcara_semantic::Bridge {
                bridge_id: bridge.bridge_id,
                kind: bridge.kind,
                state: bridge.state,
                confidence: bridge.confidence,
                source: BridgeEndpoint {
                    file_id: source_file_id,
                    file_path: bridge.source.file_path.clone(),
                    symbol_id: bridge.source.symbol_id.clone(),
                    role: bridge.source.role.clone(),
                    method: bridge.source.method.clone(),
                    target: bridge.source.target.clone(),
                    range: bridge.source.range,
                },
                target: BridgeEndpoint {
                    file_id: target_file_id,
                    file_path: bridge.target.file_path.clone(),
                    symbol_id: bridge.target.symbol_id.clone(),
                    role: bridge.target.role.clone(),
                    method: bridge.target.method.clone(),
                    target: bridge.target.target.clone(),
                    range: bridge.target.range,
                },
                evidence: bridge
                    .evidence
                    .into_iter()
                    .map(|evidence| BridgeEvidence {
                        file_path: evidence.file_path,
                        range: evidence.range,
                        extractor: evidence.extractor,
                        extractor_version: evidence.extractor_version,
                        facts: evidence.facts,
                    })
                    .collect(),
            })
        })
        .collect()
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
        "reference-resolution: same-file names are heuristic; imported bindings resolve to top-level target symbols where unambiguous; unresolved references remain visible with resolution=unresolved".to_string(),
        "call-graph: unsupported in Phase 1".to_string(),
        "data-flow: unsupported in Phase 1".to_string(),
        "type-inference: unsupported in Phase 1".to_string(),
        "bridge-extraction: Phase 2 extractors cover HTTP/YAML OpenAPI, Protobuf/gRPC (Python/Go/C#/JS servers and TS/JS clients), C-ABI FFI, message queues (Kafka/RabbitMQ/Redis/NATS/SQS patterns), shared config keys and generated-code provenance; unsupported frameworks and dynamic patterns are not guessed".to_string(),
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
        let user_binding = dependency
            .bindings
            .iter()
            .find(|binding| binding.local == "User")
            .expect("User binding");
        let target_symbol_id = user_binding
            .target_symbol_id
            .as_deref()
            .expect("binding target symbol");
        assert!(result
            .snapshot
            .symbols
            .iter()
            .any(|symbol| symbol.symbol_id == target_symbol_id
                && symbol.qualified_name == "pkg.models.User"));
        let user_reference = result
            .snapshot
            .references
            .iter()
            .find(|reference| reference.name == "User")
            .expect("User reference");
        assert_eq!(user_reference.resolution, Resolution::Resolved);
        assert_eq!(
            user_reference.target_symbol_id.as_deref(),
            Some(target_symbol_id)
        );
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
    #[test]
    fn resolves_aliased_python_import_references_to_cross_file_symbol() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path();
        write(&root.join("pkg/models.py"), "class User:\n    pass\n");
        write(
            &root.join("pkg/service.py"),
            "from .models import User as Person\n\ndef load():\n    return Person()\n",
        );
        let result = scan(root, &ScanConfig::default()).expect("scan");
        let person = result
            .snapshot
            .references
            .iter()
            .find(|reference| reference.name == "Person")
            .expect("Person reference");
        assert_eq!(person.resolution, Resolution::Resolved);
        let target = person
            .target_symbol_id
            .as_deref()
            .expect("resolved target symbol");
        assert!(result
            .snapshot
            .symbols
            .iter()
            .any(|symbol| symbol.symbol_id == target && symbol.name == "User"));
    }

    #[test]
    fn preserves_unresolved_import_references_visibly() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path();
        write(
            &root.join("app.py"),
            "import os as operating_system\n\ndef home():\n    return operating_system.getcwd()\n",
        );
        let result = scan(root, &ScanConfig::default()).expect("scan");
        let dependency = &result.snapshot.imports[0];
        assert_eq!(dependency.resolution, Resolution::Unresolved);
        assert_eq!(dependency.bindings[0].local, "operating_system");
        assert!(dependency.bindings[0].target_file_id.is_none());
        let reference = result
            .snapshot
            .references
            .iter()
            .find(|reference| reference.name == "operating_system")
            .expect("unresolved imported reference stays visible");
        assert_eq!(reference.resolution, Resolution::Unresolved);
        assert!(reference.target_symbol_id.is_none());
    }

    #[test]
    fn resolves_typescript_named_default_and_namespace_bindings() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path();
        write(
            &root.join("src/models.ts"),
            "export interface User { id: string }\nexport class Team {}\nexport default function boot(): void {}\n",
        );
        write(
            &root.join("src/app.ts"),
            "import boot, { User as Person } from './models';\nimport * as models from './models';\nexport function run(user: Person): void { boot(); models.Team; }\n",
        );
        let result = scan(root, &ScanConfig::default()).expect("scan");
        let app = result
            .snapshot
            .files
            .iter()
            .find(|file| file.path == "src/app.ts")
            .expect("app");
        let imports: Vec<_> = result
            .snapshot
            .imports
            .iter()
            .filter(|dependency| dependency.source_file_id == app.file_id)
            .collect();
        let named = imports
            .iter()
            .flat_map(|dependency| dependency.bindings.iter())
            .find(|binding| binding.local == "Person")
            .expect("aliased binding");
        let target = named.target_symbol_id.as_deref().expect("symbol");
        assert!(result
            .snapshot
            .symbols
            .iter()
            .any(|symbol| symbol.symbol_id == target && symbol.name == "User"));
        let default = imports
            .iter()
            .flat_map(|dependency| dependency.bindings.iter())
            .find(|binding| binding.local == "boot")
            .expect("default binding");
        assert!(default.target_symbol_id.is_some());
        let namespace = imports
            .iter()
            .flat_map(|dependency| dependency.bindings.iter())
            .find(|binding| binding.local == "models")
            .expect("namespace binding");
        assert!(namespace.target_symbol_id.is_some());
        let person_ref = result
            .snapshot
            .references
            .iter()
            .find(|reference| reference.name == "Person")
            .expect("Person reference");
        assert_eq!(person_ref.resolution, Resolution::Resolved);
        assert_eq!(person_ref.target_symbol_id.as_deref(), Some(target));
    }

    #[test]
    fn capability_tiers_reflect_partial_and_failed_parses() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path();
        write(&root.join("broken.py"), "def broken(:\n");
        let partial = scan(root, &ScanConfig::default()).expect("scan");
        let python = &partial.snapshot.languages[0];
        let status = |id: &str| {
            python
                .capabilities
                .iter()
                .find(|capability| capability.id == id)
                .map(|capability| capability.status)
                .expect("capability")
        };
        assert_eq!(status("syntax"), CapabilityStatus::Partial);
        assert_eq!(status("symbols"), CapabilityStatus::Partial);
        assert_eq!(status("imports"), CapabilityStatus::Partial);
        assert_eq!(status("references"), CapabilityStatus::Partial);
        assert_eq!(status("call-graph"), CapabilityStatus::Unsupported);

        let failed_root = tempfile::tempdir().expect("temp dir");
        std::fs::write(failed_root.path().join("binary.py"), b"abc\0def").expect("write");
        let failed = scan(failed_root.path(), &ScanConfig::default()).expect("scan");
        let python = &failed.snapshot.languages[0];
        assert_eq!(
            python
                .capabilities
                .iter()
                .find(|capability| capability.id == "syntax")
                .map(|capability| capability.status),
            Some(CapabilityStatus::Unsupported)
        );
    }

    #[test]
    fn extracts_http_bridges_and_removes_them_when_endpoint_disappears() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path();
        write(
            &root.join("backend/app.py"),
            "@app.post('/orders')\ndef create_order():\n    pass\n",
        );
        write(
            &root.join("frontend/client.ts"),
            "export function create() { return axios.post('/orders', {}); }\n",
        );
        write(
            &root.join("shared/openapi.json"),
            "{\"openapi\":\"3.0.0\",\"paths\":{\"/orders\":{\"post\":{\"operationId\":\"createOrder\"}}}}\n",
        );
        let with_client = scan(root, &ScanConfig::default()).expect("scan");
        assert!(with_client
            .snapshot
            .bridges
            .iter()
            .any(|bridge| bridge.state == pcara_semantic::BridgeState::Confirmed));
        assert!(with_client
            .graph
            .edges
            .iter()
            .any(|edge| edge.kind == pcara_semantic::EdgeKind::BridgesTo));

        std::fs::remove_file(root.join("frontend/client.ts")).expect("remove client");
        let without_client = scan(root, &ScanConfig::default()).expect("scan");
        assert!(without_client
            .snapshot
            .bridges
            .iter()
            .all(|bridge| bridge.target.role != "client"));
    }
    struct MemoryCache {
        entries: std::collections::HashMap<ParseCacheKey, pcara_language::ParseOutput>,
    }

    impl MemoryCache {
        fn new() -> Self {
            Self {
                entries: std::collections::HashMap::new(),
            }
        }
    }

    impl ParseCache for MemoryCache {
        fn get(&mut self, key: &ParseCacheKey) -> Option<pcara_language::ParseOutput> {
            self.entries.get(key).cloned()
        }

        fn put(&mut self, key: ParseCacheKey, output: &pcara_language::ParseOutput) {
            self.entries.insert(key, output.clone());
        }
    }

    #[test]
    fn incremental_parse_cache_matches_full_scan_and_invalidates() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path();
        write(&root.join("models.py"), "class User:\n    pass\n");
        write(
            &root.join("service.py"),
            "from .models import User\n\ndef load():\n    return User()\n",
        );
        let mut cache = MemoryCache::new();
        let first = scan_with_cache(root, &ScanConfig::default(), Some(&mut cache)).expect("scan");
        assert_eq!(first.cache_hits, 0);
        assert!(first.cache_misses >= 2);
        let second = scan_with_cache(root, &ScanConfig::default(), Some(&mut cache)).expect("scan");
        assert_eq!(second.cache_hits, first.cache_misses);
        assert_eq!(second.cache_misses, 0);
        let full = scan(root, &ScanConfig::default()).expect("full scan");
        assert_eq!(first.snapshot.snapshot_id, second.snapshot.snapshot_id);
        assert_eq!(first.snapshot.files, second.snapshot.files);
        assert_eq!(first.snapshot.symbols, second.snapshot.symbols);
        assert_eq!(first.snapshot.imports, second.snapshot.imports);
        assert_eq!(first.snapshot.references, second.snapshot.references);
        assert_eq!(first.snapshot.bridges, second.snapshot.bridges);
        assert_eq!(first.graph, second.graph);
        assert_eq!(full.snapshot.files, second.snapshot.files);

        write(
            &root.join("service.py"),
            "from .models import User\n\ndef load():\n    return User()\n\nvalue = 1\n",
        );
        let mutated =
            scan_with_cache(root, &ScanConfig::default(), Some(&mut cache)).expect("scan");
        assert_eq!(mutated.cache_hits, 1);
        assert_eq!(mutated.cache_misses, 1);
        let full_mutated = scan(root, &ScanConfig::default()).expect("full");
        assert_eq!(mutated.snapshot.files, full_mutated.snapshot.files);
        assert_eq!(mutated.snapshot.symbols, full_mutated.snapshot.symbols);
        assert_eq!(mutated.graph, full_mutated.graph);

        std::fs::remove_file(root.join("service.py")).expect("remove file");
        let deleted =
            scan_with_cache(root, &ScanConfig::default(), Some(&mut cache)).expect("scan");
        assert!(deleted
            .snapshot
            .files
            .iter()
            .all(|file| file.path != "service.py"));
    }

    /// The file path and name of the symbol a reference resolved to.
    fn resolved_target(
        result: &ScanResult,
        from_path: &str,
        name: &str,
    ) -> Option<(String, String)> {
        let from = result
            .snapshot
            .files
            .iter()
            .find(|file| file.path == from_path)?;
        let reference = result
            .snapshot
            .references
            .iter()
            .find(|reference| reference.file_id == from.file_id && reference.name == name)?;
        if reference.resolution != Resolution::Resolved {
            return None;
        }
        let symbol = result
            .snapshot
            .symbols
            .iter()
            .find(|symbol| Some(&symbol.symbol_id) == reference.target_symbol_id.as_ref())?;
        let file = result
            .snapshot
            .files
            .iter()
            .find(|file| file.file_id == symbol.file_id)?;
        Some((file.path.clone(), symbol.name.clone()))
    }

    #[test]
    fn resolves_rust_use_paths_across_workspace_crates_and_reexports() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path();
        write(
            &root.join("core_lib/Cargo.toml"),
            "[package]\nname = \"core-lib\"\nversion = \"0.1.0\"\n",
        );
        write(
            &root.join("core_lib/src/lib.rs"),
            "pub mod vault;\npub use vault::Vault;\n",
        );
        write(
            &root.join("core_lib/src/vault.rs"),
            "pub struct Vault;\npub fn open() {}\n",
        );
        write(
            &root.join("app/Cargo.toml"),
            "[package]\nname = \"app\"\nversion = \"0.1.0\"\n\n[dependencies]\ncore-lib = { path = \"../core_lib\" }\n",
        );
        write(
            &root.join("app/src/main.rs"),
            "mod util;\nuse core_lib::Vault;\nuse core_lib::vault::open;\nuse crate::util::{helper as h, Tool};\nfn run(_: Tool) {\n    let _ = Vault;\n    h();\n    open();\n}\n",
        );
        write(
            &root.join("app/src/util.rs"),
            "pub fn helper() {}\npub struct Tool;\n",
        );
        let result = scan(root, &ScanConfig::default()).expect("scan");
        let vault = ("core_lib/src/vault.rs".to_string(), "Vault".to_string());
        // Through the other crate's `pub use` re-export.
        assert_eq!(
            resolved_target(&result, "app/src/main.rs", "Vault"),
            Some(vault)
        );
        assert_eq!(
            resolved_target(&result, "app/src/main.rs", "open"),
            Some(("core_lib/src/vault.rs".to_string(), "open".to_string()))
        );
        // `crate::` paths, grouped use lists and `as` aliases.
        assert_eq!(
            resolved_target(&result, "app/src/main.rs", "h"),
            Some(("app/src/util.rs".to_string(), "helper".to_string()))
        );
        assert_eq!(
            resolved_target(&result, "app/src/main.rs", "Tool"),
            Some(("app/src/util.rs".to_string(), "Tool".to_string()))
        );
        // The file-level import edge follows the resolved binding.
        let main = result
            .snapshot
            .files
            .iter()
            .find(|file| file.path == "app/src/main.rs")
            .expect("main.rs");
        assert!(result.snapshot.imports.iter().any(|dependency| {
            dependency.source_file_id == main.file_id
                && dependency.target == "crate::util::Tool"
                && dependency.target_file_id.is_some()
                && dependency.resolution == Resolution::Resolved
        }));
    }

    #[test]
    fn resolves_rust_self_super_and_inline_module_paths() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path();
        write(
            &root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        );
        write(
            &root.join("src/lib.rs"),
            "mod inner { pub struct Deep; }\nmod a;\nmod b;\nuse inner::Deep;\nfn f(_: Deep) {}\n",
        );
        write(&root.join("src/a.rs"), "pub fn shared() {}\n");
        write(
            &root.join("src/b.rs"),
            "use super::a::shared;\nuse self::local::Thing;\nmod local { pub struct Thing; }\nfn g(_: Thing) { shared(); }\n",
        );
        let result = scan(root, &ScanConfig::default()).expect("scan");
        // `inner` is declared in the same file, so the reference itself stays a
        // same-file heuristic; the `use` binding still follows the inline module.
        let deep = result
            .snapshot
            .imports
            .iter()
            .flat_map(|dependency| &dependency.bindings)
            .find(|binding| binding.local == "Deep")
            .expect("Deep binding");
        let target = result
            .snapshot
            .symbols
            .iter()
            .find(|symbol| Some(&symbol.symbol_id) == deep.target_symbol_id.as_ref())
            .expect("Deep binding resolves to a symbol");
        assert_eq!(target.name, "Deep");
        assert!(deep.target_file_id.is_some());
        assert_eq!(
            resolved_target(&result, "src/b.rs", "shared"),
            Some(("src/a.rs".to_string(), "shared".to_string()))
        );
        let thing = result
            .snapshot
            .imports
            .iter()
            .flat_map(|dependency| &dependency.bindings)
            .find(|binding| binding.local == "Thing")
            .expect("Thing binding");
        let thing_target = result
            .snapshot
            .symbols
            .iter()
            .find(|symbol| Some(&symbol.symbol_id) == thing.target_symbol_id.as_ref())
            .expect("`self::local::Thing` resolves through the inline module");
        assert_eq!(thing_target.name, "Thing");
    }

    #[test]
    fn rust_imports_from_outside_the_repository_stay_unresolved_and_visible() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path();
        write(
            &root.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.1.0\"\n",
        );
        write(
            &root.join("src/lib.rs"),
            "use std::collections::BTreeMap;\nuse crate::missing::Nothing;\nuse crate::*;\npub fn f(_: BTreeMap<u8, u8>, _: Nothing) {}\n",
        );
        let result = scan(root, &ScanConfig::default()).expect("scan");
        for name in ["BTreeMap", "Nothing"] {
            let reference = result
                .snapshot
                .references
                .iter()
                .find(|reference| reference.name == name)
                .unwrap_or_else(|| panic!("{name} reference stays visible"));
            assert_eq!(reference.resolution, Resolution::Unresolved, "{name}");
            assert!(reference.target_symbol_id.is_none(), "{name}");
        }
        assert!(result
            .snapshot
            .imports
            .iter()
            .flat_map(|dependency| &dependency.bindings)
            .filter(|binding| binding.local != "*")
            .all(|binding| binding.target_symbol_id.is_none()));
    }

    #[test]
    fn resolves_solidity_named_and_aliased_import_bindings() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path();
        write(
            &root.join("contracts/Vault.sol"),
            "pragma solidity ^0.8.0;\ncontract Vault {}\ninterface IVault {}\n",
        );
        write(
            &root.join("contracts/App.sol"),
            "pragma solidity ^0.8.0;\nimport { Vault, IVault as IV } from \"./Vault.sol\";\ncontract App is Vault {\n    IV public vault;\n}\n",
        );
        let result = scan(root, &ScanConfig::default()).expect("scan");
        assert_eq!(
            resolved_target(&result, "contracts/App.sol", "Vault"),
            Some(("contracts/Vault.sol".to_string(), "Vault".to_string()))
        );
        assert_eq!(
            resolved_target(&result, "contracts/App.sol", "IV"),
            Some(("contracts/Vault.sol".to_string(), "IVault".to_string()))
        );
    }
}
