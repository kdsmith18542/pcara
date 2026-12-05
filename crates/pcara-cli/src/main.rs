use std::path::{Path, PathBuf};

use clap::{Parser, Subcommand};
use pcara_core::{language_inventory, scan, EngineError, ScanConfig};
use pcara_export::{read_json, validate_document, write_scan_output, ExportError};
use pcara_project::DiscoveryError;
use pcara_semantic::LanguageCapability;
use serde::Serialize;

const EXIT_OK: i32 = 0;
const EXIT_ERROR: i32 = 1;
const EXIT_USAGE: i32 = 2;
const EXIT_PARTIAL: i32 = 4;

#[derive(Debug, Parser)]
#[command(
    name = "pcara",
    version,
    about = "PCARA repository intelligence engine (Phase 1 vertical slice)",
    long_about = "Deterministic, local repository analysis. No database, queue, vector store, network or AI is required."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Analyse a repository and write snapshot.json plus graph.json.
    Scan(ScanArgs),
    /// Report detected languages and achieved capability tiers.
    Languages(LanguagesArgs),
    /// Validate a snapshot or graph export against its published schema.
    Validate(ValidateArgs),
    /// Check local readiness: schemas, grammars, workspace and version.
    Doctor(DoctorArgs),
}

#[derive(Debug, clap::Args)]
struct ScanArgs {
    /// Repository directory to analyse.
    path: PathBuf,
    /// Directory to write snapshot.json and graph.json into.
    ///
    /// Defaults to `pcara-out` in the current working directory.
    #[arg(long, value_name = "DIR", default_value = "pcara-out")]
    output: PathBuf,
    /// Analysis profile name recorded in the snapshot.
    #[arg(
        long,
        default_value = "default",
        value_parser = clap::builder::NonEmptyStringValueParser::new()
    )]
    profile: String,
    /// Overwrite a non-empty output directory.
    #[arg(long)]
    force: bool,
    /// Print a machine-readable summary to stdout.
    #[arg(long)]
    json: bool,
    /// Exit 0 even when some files were only partially analysed.
    #[arg(long)]
    allow_partial: bool,
    /// Maximum size of one file in bytes.
    #[arg(long, default_value_t = pcara_project::DEFAULT_MAX_FILE_SIZE_BYTES)]
    max_file_size: u64,
    /// Follow symbolic links, refusing targets outside the repository root.
    #[arg(long)]
    follow_symlinks: bool,
    /// Include hidden files and directories.
    #[arg(long)]
    include_hidden: bool,
}

#[derive(Debug, clap::Args)]
struct LanguagesArgs {
    /// Repository directory to inspect.
    path: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct ValidateArgs {
    /// Path to snapshot.json or graph.json.
    file: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, clap::Args)]
struct DoctorArgs {
    /// Print machine-readable JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug)]
enum CliError {
    Engine(EngineError),
    Export(ExportError),
    Usage(String),
}

impl CliError {
    fn exit_code(&self) -> i32 {
        match self {
            Self::Engine(EngineError::Discovery(
                DiscoveryError::InvalidRoot { .. } | DiscoveryError::NotADirectory(_),
            )) => EXIT_USAGE,
            Self::Export(ExportError::OutputExists(_) | ExportError::OutputIsFile(_))
            | Self::Usage(_) => EXIT_USAGE,
            _ => EXIT_ERROR,
        }
    }
}

impl std::fmt::Display for CliError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Engine(error) => write!(formatter, "{error}"),
            Self::Export(error) => write!(formatter, "{error}"),
            Self::Usage(message) => write!(formatter, "{message}"),
        }
    }
}

impl From<EngineError> for CliError {
    fn from(error: EngineError) -> Self {
        Self::Engine(error)
    }
}

impl From<ExportError> for CliError {
    fn from(error: ExportError) -> Self {
        Self::Export(error)
    }
}

fn main() {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("pcara: {error}");
            std::process::exit(error.exit_code());
        }
    }
}

fn run(cli: Cli) -> Result<i32, CliError> {
    match cli.command {
        Command::Scan(args) => run_scan(args),
        Command::Languages(args) => run_languages(args),
        Command::Validate(args) => run_validate(args),
        Command::Doctor(args) => run_doctor(args),
    }
}

#[derive(Serialize)]
struct ScanSummary {
    snapshot_id: String,
    output_dir: String,
    snapshot_path: String,
    graph_path: String,
    files: u64,
    analyzed_files: u64,
    symbols: u64,
    imports: u64,
    references: u64,
    languages: Vec<String>,
    partial: bool,
    partial_reasons: Vec<String>,
}

fn canonicalize_output(path: &Path) -> std::io::Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    let normalized = normalize_lexically(&absolute);
    let mut existing = normalized.as_path();
    let mut suffix = Vec::new();
    while !existing.exists() {
        let name = existing.file_name().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "output path has no existing ancestor",
            )
        })?;
        suffix.push(name.to_os_string());
        existing = existing.parent().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "output path has no existing ancestor",
            )
        })?;
    }
    let mut canonical = existing.canonicalize()?;
    for name in suffix.iter().rev() {
        canonical.push(name);
    }
    Ok(canonical)
}

fn normalize_lexically(path: &Path) -> PathBuf {
    let mut result = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::Prefix(prefix) => result.push(prefix.as_os_str()),
            std::path::Component::RootDir => result.push(std::path::MAIN_SEPARATOR.to_string()),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                result.pop();
            }
            std::path::Component::Normal(part) => result.push(part),
        }
    }
    result
}

fn run_scan(args: ScanArgs) -> Result<i32, CliError> {
    let scan_absolute = args
        .path
        .canonicalize()
        .unwrap_or_else(|_| std::path::absolute(&args.path).unwrap_or_else(|_| args.path.clone()));
    let output_absolute = canonicalize_output(&args.output).map_err(|source| {
        CliError::Usage(format!(
            "cannot resolve --output {}: {source}",
            args.output.display()
        ))
    })?;
    if output_absolute == scan_absolute {
        return Err(CliError::Usage(
            "--output must not be the scan root; choose a subdirectory or a path outside the repository"
                .to_string(),
        ));
    }
    let config = ScanConfig {
        profile: args.profile,
        max_file_size_bytes: args.max_file_size,
        follow_symlinks: args.follow_symlinks,
        include_hidden: args.include_hidden,
        excluded_absolute_paths: vec![output_absolute.clone()],
        ..ScanConfig::default()
    };
    let result = scan(&args.path, &config)?;
    let (snapshot_path, graph_path) = write_scan_output(
        &output_absolute,
        &result.snapshot,
        &result.graph,
        args.force,
    )?;

    let summary = ScanSummary {
        snapshot_id: result.snapshot.snapshot_id.clone(),
        output_dir: args.output.display().to_string(),
        snapshot_path: snapshot_path.display().to_string(),
        graph_path: graph_path.display().to_string(),
        files: result.snapshot.inventory.file_count,
        analyzed_files: result.snapshot.inventory.analyzed_file_count,
        symbols: result.snapshot.inventory.symbol_count,
        imports: result.snapshot.inventory.import_count,
        references: result.snapshot.inventory.reference_count,
        languages: result.snapshot.inventory.language_ids.clone(),
        partial: result.partial,
        partial_reasons: result.partial_reasons.clone(),
    };

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&summary).expect("summary is serializable")
        );
    } else {
        eprintln!(
            "pcara: scanned {} files ({} analysed), {} symbols, {} imports, {} references -> {}",
            summary.files,
            summary.analyzed_files,
            summary.symbols,
            summary.imports,
            summary.references,
            args.output.display()
        );
        if result.partial {
            eprintln!(
                "pcara: analysis is partial in {} file(s); use --allow-partial to exit 0",
                result.partial_reasons.len()
            );
            for reason in &result.partial_reasons {
                eprintln!("  - {reason}");
            }
        }
    }

    if result.partial && !args.allow_partial {
        Ok(EXIT_PARTIAL)
    } else {
        Ok(EXIT_OK)
    }
}

fn run_languages(args: LanguagesArgs) -> Result<i32, CliError> {
    let config = ScanConfig::default();
    let languages: Vec<LanguageCapability> = language_inventory(&args.path, &config)?
        .into_iter()
        .map(|(language, count)| language.capability_report(count))
        .collect();

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&languages).expect("languages are serializable")
        );
        return Ok(EXIT_OK);
    }

    if languages.is_empty() {
        println!("No supported languages detected in {}", args.path.display());
        return Ok(EXIT_OK);
    }

    println!(
        "{:<14} {:>5}  {:<10} {:<9} {:<11} {:<11} {:<12}",
        "LANGUAGE", "FILES", "SYNTAX", "SYMBOLS", "REFERENCES", "CALL GRAPH", "DATA FLOW"
    );
    for language in &languages {
        println!(
            "{:<14} {:>5}  {:<10} {:<9} {:<11} {:<11} {:<12}",
            language.language_id,
            language.file_count,
            status(language, "syntax"),
            status(language, "symbols"),
            status(language, "references"),
            status(language, "call-graph"),
            status(language, "data-flow"),
        );
    }
    println!();
    println!("Capability tiers are achieved levels, not aspirational support.");
    Ok(EXIT_OK)
}

fn status(language: &LanguageCapability, capability: &str) -> String {
    language
        .capabilities
        .iter()
        .find(|candidate| candidate.id == capability)
        .map(|candidate| candidate.status.as_str().to_string())
        .unwrap_or_else(|| "unsupported".to_string())
}

fn run_validate(args: ValidateArgs) -> Result<i32, CliError> {
    let value = read_json(&args.file)?;
    let report = validate_document(&value)?;
    if report.is_valid() {
        if args.json {
            println!(
                "{}",
                serde_json::json!({
                    "artifact": report.artifact.as_str(),
                    "valid": true,
                    "errors": [],
                })
            );
        } else {
            println!(
                "valid {}: {}",
                report.artifact.as_str(),
                args.file.display()
            );
        }
        return Ok(EXIT_OK);
    }

    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "artifact": report.artifact.as_str(),
                "valid": false,
                "errors": report.errors,
            }))
            .expect("validation report is serializable")
        );
    } else {
        eprintln!(
            "invalid {}: {} ({} error(s))",
            report.artifact.as_str(),
            args.file.display(),
            report.errors.len()
        );
        for error in &report.errors {
            eprintln!("  - {error}");
        }
    }
    Ok(EXIT_ERROR)
}

fn run_doctor(args: DoctorArgs) -> Result<i32, CliError> {
    let report = pcara_core::doctor();
    if args.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "ok": report.ok(),
                "checks": report.checks.iter().map(|check| serde_json::json!({
                    "name": check.name,
                    "ok": check.ok,
                    "detail": check.detail,
                })).collect::<Vec<_>>(),
            }))
            .expect("doctor report is serializable")
        );
    } else {
        for check in &report.checks {
            println!(
                "{} {:<10} {}",
                if check.ok { "ok  " } else { "FAIL" },
                check.name,
                check.detail
            );
        }
        println!();
        println!(
            "{}",
            if report.ok() {
                "pcara is ready for local scans."
            } else {
                "one or more checks failed."
            }
        );
    }
    Ok(if report.ok() { EXIT_OK } else { EXIT_ERROR })
}
