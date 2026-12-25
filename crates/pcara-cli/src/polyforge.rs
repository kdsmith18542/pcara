//! `pcara polyforge` CLI: passive PolyForge workspace, graph, plan,
//! affected-package, context, explain, lockfile and CI-helper commands.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use clap::{Args, Subcommand, ValueEnum};
use pcara_cryptosec::{
    load_worker_profile, run_worker, OutputRecord, WorkerRunRequest, WorkerRunStatus,
};
use pcara_polyforge::{
    affected_document, analyzer_presets, build_lockfile, build_worker_profile_document,
    cache_clean, cache_directory, cache_key_document_with_profile, cache_key_material,
    cache_lookup, cache_stats, changed_paths_from_git, context_document, diagnostics_document,
    explain_cache_document, explain_document, github_actions_workflow, graph_document, graph_dot,
    graph_mermaid, graph_text, license_report_document, load_analyzer_output,
    load_normalized_audit, load_recorded_supply_chain, load_workspace, plan_document,
    policy_check_document, polyforge_limitations, pull_remote_cache_entry, push_remote_cache_entry,
    remote_cache_configured, remote_cache_pull_enabled, remote_cache_push_enabled, render_lockfile,
    restore_cache_entry, sbom_cyclonedx_document, serve_cache_http, store_cache_entry,
    summary_document, summary_markdown, verify_lockfile, worker_command_id, CacheEntry,
    CacheLookup, CacheOutputArtifact, CacheServerOptions, LoadedWorkspace, PolyForgeError,
    RecordedSupplyChain, Task, WorkerProfileSpec,
};
use serde_json::{json, Value};

use crate::CliError;

#[derive(Debug, Args)]
pub(crate) struct PolyForgeArgs {
    #[command(subcommand)]
    pub(crate) command: PolyForgeCommand,
}

#[derive(Debug, Subcommand)]
pub(crate) enum PolyForgeCommand {
    /// Detect workspace packages from Cargo, Node, Python, Go and Forge.toml metadata.
    Detect(DetectArgs),
    /// Emit the passive package/task graph as text, JSON, DOT or Mermaid.
    Graph(GraphArgs),
    /// Plan a named task in dependency order without executing it.
    Plan(PlanArgs),
    /// Find packages affected by changed paths (recorded paths or a git diff base).
    Affected(AffectedArgs),
    /// Emit stable agent/CI repo context as JSON.
    Context(ContextArgs),
    /// Explain a package/task, or `explain cache <TASK>` for cache hit/miss details.
    Explain(ExplainArgs),
    /// List built-in security analyzer task presets (no tool runs).
    Analyzers(AnalyzersArgs),
    /// Normalize recorded analyzer output or plan audit wrapper tasks.
    Audit(AuditArgs),
    /// Report license metadata from manifests and optional recorded dependencies.
    Licenses(LicensesArgs),
    /// Generate a CycloneDX 1.7 SBOM from static metadata (no tool runs).
    Sbom(SbomArgs),
    /// Evaluate license/security/lockfile/script policy.
    Policy(PolicyArgs),
    /// Aggregate workspace and task-plan diagnostics as versioned JSON.
    Diagnostics(DiagnosticsArgs),
    /// Emit a machine-readable or Markdown workspace summary.
    Summary(SummaryArgs),
    /// Write Forge.lock reproducibility metadata (no tasks are run).
    Lock(LockArgs),
    /// Verify Forge.lock against the current workspace state.
    VerifyLock(VerifyLockArgs),
    /// Print or write a passive PolyForge GitHub Actions workflow helper.
    Ci(CiArgs),
    /// Generate a cryptosec-worker-profile JSON for tasks in a PolyForge plan.
    WorkerProfile(WorkerProfileArgs),
    /// Run planned tasks in order through the existing opt-in gVisor worker (Linux only, fail closed).
    Run(RunArgs),
    /// Run the built-in `build` task (same worker/cache options as `run`; supports --strict).
    Build(BuildArgs),
    /// Run the built-in `test` task (same worker/cache options as `run`; supports --strict).
    Test(TestArgs),
    /// Compute deterministic cache-key components for a task plan (no execution; `cache stats` shows stats).
    Cache(CacheArgs),
    /// Show local PolyForge cache entry metadata and size (no execution).
    CacheStats(CacheStatsArgs),
    /// Remove the local PolyForge cache directory only.
    Clean(CleanArgs),
    /// Serve the bearer-token-protected PolyForge HTTP remote cache prototype.
    CacheServer(CacheServerArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum GraphFormat {
    Text,
    Json,
    Dot,
    Mermaid,
}

#[derive(Debug, Args)]
pub(crate) struct DetectArgs {
    /// Repository/workspace directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct GraphArgs {
    /// Repository/workspace directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Output format.
    #[arg(long, value_enum, default_value_t = GraphFormat::Text)]
    format: GraphFormat,
    /// Shortcut for --format json.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct PlanArgs {
    /// Task name to plan (for example build, test or a Forge.toml task).
    task: String,
    /// Repository/workspace directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Restrict root tasks to one package id or name.
    #[arg(long)]
    package: Option<String>,
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct AffectedArgs {
    /// Repository/workspace directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Recorded changed path (repeatable); no git command is run.
    #[arg(long = "changed", value_name = "PATH")]
    changed: Vec<String>,
    /// Read changed paths from `git diff --name-only <BASE>` (alias: --since).
    #[arg(long, alias = "since", value_name = "REF")]
    base: Option<String>,
    /// Include affected tasks with this name (alias: --run).
    #[arg(long, alias = "run", value_name = "TASK")]
    task: Option<String>,
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ContextArgs {
    /// Repository/workspace directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Print JSON (context is JSON by default; accepted for consistency).
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct ExplainArgs {
    /// Package/task target, or `cache` for `explain cache <TASK>`.
    target: String,
    /// Workspace path for `explain <target> [PATH]`, or task id/name for `explain cache <TASK> [PATH]`.
    second: Option<String>,
    /// Workspace path for `explain cache <TASK> [PATH]`.
    third: Option<PathBuf>,
    /// Restrict a task name to one package (cache explain).
    #[arg(long)]
    package: Option<String>,
    /// Validated worker profile JSON whose digest is part of the cache key (cache explain).
    #[arg(long, value_name = "FILE")]
    profile: Option<PathBuf>,
    /// Git diff base for `explain affected` (read-only git diff, no shell).
    #[arg(long, alias = "base", value_name = "REF")]
    since: Option<String>,
    /// Recorded changed path for `explain affected` (repeatable).
    #[arg(long = "changed", value_name = "PATH")]
    changed: Vec<String>,
    /// Include affected tasks for this task name (`explain affected`).
    #[arg(long, alias = "run", value_name = "TASK")]
    task: Option<String>,
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct AnalyzersArgs {
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct AuditArgs {
    #[command(subcommand)]
    command: AuditCommand,
}

#[derive(Debug, Subcommand)]
enum AuditCommand {
    /// Normalize recorded analyzer JSON into polyforge.audit.v1 (never runs the analyzer).
    Normalize(AuditNormalizeArgs),
    /// Plan the built-in audit wrapper tasks in dependency order (never executes them).
    Plan(AuditPlanArgs),
}

#[derive(Debug, Args)]
pub(crate) struct AuditNormalizeArgs {
    /// Analyzer tool: cargo-audit, npm-audit, pip-audit or govulncheck.
    #[arg(long)]
    tool: String,
    /// Recorded analyzer JSON output.
    #[arg(long, value_name = "FILE")]
    input: PathBuf,
    /// Write normalized JSON to this file instead of stdout.
    #[arg(long, value_name = "FILE")]
    output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct AuditPlanArgs {
    /// Repository/workspace directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Restrict tasks to one package id or name.
    #[arg(long)]
    package: Option<String>,
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct LicensesArgs {
    /// Repository/workspace directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Recorded dependency metadata JSON (polyforge.recorded.v1).
    #[arg(long, value_name = "FILE")]
    recorded: Option<PathBuf>,
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct SbomArgs {
    /// Repository/workspace directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// SBOM format (cyclonedx).
    #[arg(long, default_value = "cyclonedx")]
    format: String,
    /// Recorded dependency metadata JSON (polyforge.recorded.v1).
    #[arg(long, value_name = "FILE")]
    recorded: Option<PathBuf>,
    /// Write the SBOM to a file instead of stdout.
    #[arg(long, value_name = "FILE")]
    output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct PolicyArgs {
    #[command(subcommand)]
    command: PolicyCommand,
}

#[derive(Debug, Subcommand)]
enum PolicyCommand {
    /// Evaluate configured policies against static metadata and recorded inputs.
    Check(PolicyCheckArgs),
}

#[derive(Debug, Args)]
pub(crate) struct PolicyCheckArgs {
    /// Repository/workspace directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Recorded supply-chain metadata JSON (polyforge.recorded.v1).
    #[arg(long, value_name = "FILE")]
    recorded: Option<PathBuf>,
    /// Normalized analyzer output JSON (polyforge.audit.v1; repeatable).
    #[arg(long = "audit", value_name = "FILE")]
    audits: Vec<PathBuf>,
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct DiagnosticsArgs {
    /// Repository/workspace directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct SummaryArgs {
    /// Repository/workspace directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Summary format: markdown or json.
    #[arg(long, default_value = "markdown")]
    format: String,
    /// Shortcut for --format json.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct LockArgs {
    /// Repository/workspace directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Write the lockfile to this path instead of stdout.
    #[arg(long, value_name = "FILE")]
    output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct VerifyLockArgs {
    /// Repository/workspace directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Lockfile path (default: <path>/Forge.lock).
    #[arg(long, value_name = "FILE")]
    lock: Option<PathBuf>,
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct WorkerProfileArgs {
    /// Task name to include in the generated profile plan.
    task: String,
    /// Repository/workspace directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Restrict tasks to one package id or name.
    #[arg(long)]
    package: Option<String>,
    /// Pinned toolchain rootfs archive SHA-256 (64 hex characters).
    #[arg(long)]
    rootfs_sha256: String,
    /// Pinned toolchain SBOM SHA-256 (64 hex characters).
    #[arg(long)]
    sbom_sha256: String,
    /// Image archive format: tar or tar.gz.
    #[arg(long, default_value = "tar")]
    archive_format: String,
    /// License reviewer recorded in the profile.
    #[arg(long)]
    reviewer: String,
    /// License review date (YYYY-MM-DD).
    #[arg(long)]
    review_date: String,
    /// Pinned gVisor `runsc` version (for example release-20261222.0).
    #[arg(long)]
    runtime_version: String,
    /// Optional pinned `runsc` binary SHA-256.
    #[arg(long)]
    runtime_sha256: Option<String>,
    /// Optional profile name (default: polyforge-<workspace>).
    #[arg(long)]
    name: Option<String>,
    /// Environment KEY=VALUE entry for the sandbox (repeatable).
    #[arg(long = "env", value_name = "KEY=VALUE")]
    env: Vec<String>,
    /// Output profile JSON path.
    #[arg(long, value_name = "FILE")]
    output: PathBuf,
    /// Overwrite an existing profile file.
    #[arg(long)]
    force: bool,
}

#[derive(Debug, Args)]
pub(crate) struct RunOptions {
    /// Repository/workspace directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Restrict root tasks to one package id or name.
    #[arg(long)]
    package: Option<String>,
    /// Path to a cryptosec-worker-profile JSON.
    #[arg(long, value_name = "FILE")]
    profile: PathBuf,
    /// Toolchain rootfs archive matching the profile's pinned SHA-256.
    #[arg(long, value_name = "FILE")]
    image: PathBuf,
    /// Output directory for worker results and per-task evidence.
    #[arg(long, value_name = "DIR", default_value = "polyforge-out")]
    output: PathBuf,
    /// Optional `runsc` binary path (default: runsc on PATH).
    #[arg(long, value_name = "FILE")]
    runsc: Option<PathBuf>,
    /// Dependency archive NAME=FILE (repeatable).
    #[arg(long = "dependency", value_name = "NAME=FILE")]
    dependencies: Vec<String>,
    /// Ignore local cache entries and always execute through the worker.
    #[arg(long)]
    no_cache: bool,
    /// Require an up-to-date Forge.lock, lockfiles and toolchain records (exit 3 otherwise).
    #[arg(long)]
    strict: bool,
    /// Print the run summary as JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct RunArgs {
    /// Task name or full task id (for example build or //crates/api:build).
    task: String,
    #[command(flatten)]
    options: RunOptions,
}

#[derive(Debug, Args)]
pub(crate) struct BuildArgs {
    #[command(flatten)]
    options: RunOptions,
}

#[derive(Debug, Args)]
pub(crate) struct TestArgs {
    #[command(flatten)]
    options: RunOptions,
}

#[derive(Debug, Args)]
pub(crate) struct CacheArgs {
    /// Task name to compute cache keys for, or `stats` for local cache stats.
    task: String,
    /// Repository/workspace directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Restrict tasks to one package id or name.
    #[arg(long)]
    package: Option<String>,
    /// Validated worker profile JSON whose digest is included in the cache key.
    #[arg(long, value_name = "FILE")]
    profile: Option<PathBuf>,
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CacheStatsArgs {
    /// Repository/workspace directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CleanArgs {
    /// Repository/workspace directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Print JSON.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
pub(crate) struct CacheServerArgs {
    /// Listen address (default loopback; bearer token is always required).
    #[arg(long, default_value = "127.0.0.1:8787")]
    listen: String,
    /// Directory holding server-side cache tasks/outputs.
    #[arg(long, value_name = "DIR")]
    dir: PathBuf,
    /// Environment variable containing the bearer token (never passed on argv).
    #[arg(long, default_value = "POLYFORGE_CACHE_TOKEN")]
    token_env: String,
    /// Maximum number of task entries retained (oldest evicted first).
    #[arg(long, default_value_t = 256)]
    max_entries: usize,
    /// Maximum total bytes retained (oldest entries evicted first).
    #[arg(long, default_value_t = 536_870_912)]
    max_total_bytes: u64,
    /// Maximum bytes accepted/returned for one cached output file.
    #[arg(long, default_value_t = 67_108_864)]
    max_output_bytes: u64,
}

#[derive(Debug, Args)]
pub(crate) struct CiArgs {
    /// CI provider to generate (only `github` is supported).
    provider: String,
    /// Repository/workspace directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Write .github/workflows/polyforge.yml under the workspace root.
    #[arg(long)]
    write: bool,
    /// Overwrite an existing workflow file.
    #[arg(long)]
    force: bool,
    /// Print JSON metadata (with --write) or wrap workflow text.
    #[arg(long)]
    json: bool,
}

fn usage(error: PolyForgeError) -> CliError {
    CliError::Usage(error.to_string())
}

fn print_json(value: &serde_json::Value) -> Result<(), CliError> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

pub(crate) fn run(args: PolyForgeArgs) -> Result<i32, CliError> {
    match args.command {
        PolyForgeCommand::Detect(args) => run_detect(args),
        PolyForgeCommand::Graph(args) => run_graph(args),
        PolyForgeCommand::Plan(args) => run_plan(args),
        PolyForgeCommand::Affected(args) => run_affected(args),
        PolyForgeCommand::Context(args) => run_context(args),
        PolyForgeCommand::Explain(args) => run_explain(args),
        PolyForgeCommand::Analyzers(args) => run_analyzers(args),
        PolyForgeCommand::Audit(args) => run_audit(args),
        PolyForgeCommand::Licenses(args) => run_licenses(args),
        PolyForgeCommand::Sbom(args) => run_sbom(args),
        PolyForgeCommand::Policy(args) => run_policy(args),
        PolyForgeCommand::Diagnostics(args) => run_diagnostics(args),
        PolyForgeCommand::Summary(args) => run_summary(args),
        PolyForgeCommand::Lock(args) => run_lock(args),
        PolyForgeCommand::VerifyLock(args) => run_verify_lock(args),
        PolyForgeCommand::Ci(args) => run_ci(args),
        PolyForgeCommand::WorkerProfile(args) => run_worker_profile(args),
        PolyForgeCommand::Run(args) => run_tasks(args),
        PolyForgeCommand::Build(args) => run_named_task("build", args.options),
        PolyForgeCommand::Test(args) => run_named_task("test", args.options),
        PolyForgeCommand::Cache(args) => run_cache(args),
        PolyForgeCommand::CacheStats(args) => run_cache_stats(args),
        PolyForgeCommand::Clean(args) => run_clean(args),
        PolyForgeCommand::CacheServer(args) => run_cache_server(args),
    }
}

fn run_detect(args: DetectArgs) -> Result<i32, CliError> {
    let workspace = load_workspace(&args.path).map_err(usage)?;
    if args.json {
        print_json(&json!({
            "schema_version": "polyforge.detect.v1",
            "workspace": workspace.workspace_name,
            "packages": workspace.packages,
            "diagnostics": workspace.diagnostics,
            "limitations": polyforge_limitations(),
        }))?;
    } else {
        println!(
            "workspace: {} ({} package(s))",
            workspace.workspace_name,
            workspace.packages.len()
        );
        for package in &workspace.packages {
            println!(
                "  {} ({}) kind={} manifest={}",
                package.id, package.name, package.kind, package.manifest_path
            );
        }
        for diagnostic in &workspace.diagnostics {
            eprintln!("  warning [{}] {}", diagnostic.code, diagnostic.message);
        }
    }
    Ok(crate::EXIT_OK)
}

fn run_graph(args: GraphArgs) -> Result<i32, CliError> {
    let workspace = load_workspace(&args.path).map_err(usage)?;
    let format = if args.json {
        GraphFormat::Json
    } else {
        args.format
    };
    match format {
        GraphFormat::Json => print_json(&graph_document(&workspace))?,
        GraphFormat::Text => print!("{}", graph_text(&workspace)),
        GraphFormat::Dot => print!("{}", graph_dot(&workspace)),
        GraphFormat::Mermaid => print!("{}", graph_mermaid(&workspace)),
    }
    Ok(crate::EXIT_OK)
}

fn run_plan(args: PlanArgs) -> Result<i32, CliError> {
    let workspace = load_workspace(&args.path).map_err(usage)?;
    let (task_name, package_filter) = resolve_task_target(&args.task, args.package.as_deref())?;
    let document =
        plan_document(&workspace, &task_name, package_filter.as_deref()).map_err(usage)?;
    if args.json {
        print_json(&document)?;
    } else {
        let count = document["nodes"].as_array().map_or(0, Vec::len);
        println!("plan: task={} nodes={count}", task_name);
        if let Some(nodes) = document["nodes"].as_array() {
            for node in nodes {
                println!(
                    "  {} -> {}",
                    node["task_id"].as_str().unwrap_or("?"),
                    node["command"].as_str().unwrap_or("")
                );
            }
        }
        if let Some(diagnostics) = document["diagnostics"].as_array() {
            for diagnostic in diagnostics {
                eprintln!(
                    "  {} [{}] {}",
                    diagnostic["severity"].as_str().unwrap_or("warning"),
                    diagnostic["code"].as_str().unwrap_or("?"),
                    diagnostic["message"].as_str().unwrap_or("")
                );
            }
        }
    }
    Ok(crate::EXIT_OK)
}

fn run_affected(args: AffectedArgs) -> Result<i32, CliError> {
    let workspace = load_workspace(&args.path).map_err(usage)?;
    let mut changed = args.changed.clone();
    if let Some(base) = &args.base {
        changed.extend(changed_paths_from_git(&workspace.root, base).map_err(usage)?);
    }
    if changed.is_empty() {
        return Err(CliError::Usage(
            "polyforge affected needs at least one --changed PATH or --base REF".to_string(),
        ));
    }
    let document = affected_document(&workspace, &changed, args.task.as_deref());
    if args.json {
        print_json(&document)?;
    } else {
        println!("affected packages:");
        if let Some(affected) = document["affected"].as_array() {
            for item in affected {
                println!(
                    "  {} (direct={}, via={})",
                    item["package_id"].as_str().unwrap_or("?"),
                    item["direct"].as_bool().unwrap_or(false),
                    item["via"].as_str().unwrap_or("-")
                );
            }
        }
        if let Some(tasks) = document["affected_tasks"].as_array() {
            if !tasks.is_empty() {
                println!("affected tasks:");
                for task in tasks {
                    println!("  {}", task.as_str().unwrap_or("?"));
                }
            }
        }
    }
    Ok(crate::EXIT_OK)
}

fn run_context(args: ContextArgs) -> Result<i32, CliError> {
    let workspace = load_workspace(&args.path).map_err(usage)?;
    let _ = args.json;
    print_json(&context_document(&workspace))?;
    Ok(crate::EXIT_OK)
}

fn load_profile_digest(path: Option<&PathBuf>) -> Result<Option<String>, CliError> {
    let Some(path) = path else {
        return Ok(None);
    };
    let bytes = fs::read(path).map_err(|error| {
        CliError::Usage(format!(
            "cannot read worker profile {}: {error}",
            path.display()
        ))
    })?;
    let validated = load_worker_profile(&bytes)
        .map_err(|error| CliError::Usage(format!("invalid worker profile: {error}")))?;
    Ok(Some(validated.digest))
}

fn print_cache_explain_text(document: &serde_json::Value) {
    println!(
        "cache {} for {}: {}",
        document["status"].as_str().unwrap_or("?"),
        document["task_id"].as_str().unwrap_or("?"),
        document["reason"].as_str().unwrap_or("")
    );
    if let Some(key) = document["cache_key"].as_str() {
        println!("  key: {key}");
    }
    if let Some(previous) = document["previous_cache_key"].as_str() {
        println!("  previous key: {previous}");
    }
    for field in ["changed_components", "unchanged_components"] {
        if let Some(items) = document[field].as_array() {
            if !items.is_empty() {
                let label = field.replace('_', " ");
                println!("  {label}:");
                for item in items {
                    println!("    {}", item.as_str().unwrap_or("?"));
                }
            }
        }
    }
    if let Some(items) = document["changed_inputs"].as_array() {
        if !items.is_empty() {
            println!("  changed inputs:");
            for item in items {
                println!(
                    "    {} ({})",
                    item["path"].as_str().unwrap_or("?"),
                    item["kind"].as_str().unwrap_or("?")
                );
            }
        }
    }
}

fn print_explain_text(document: &Value, target_label: &str) {
    println!(
        "{}: {}",
        document["kind"].as_str().unwrap_or("target"),
        target_label
    );
    if let Some(package) = document.get("package") {
        println!(
            "  package {} ({}) kind={} manifest={}",
            package["id"].as_str().unwrap_or("?"),
            package["name"].as_str().unwrap_or("?"),
            package["kind"].as_str().unwrap_or("?"),
            package["manifest_path"].as_str().unwrap_or("?")
        );
    }
    if let Some(task) = document.get("task") {
        println!(
            "  task {}: {}",
            task["id"].as_str().unwrap_or("?"),
            task["command"].as_str().unwrap_or("")
        );
        println!(
            "  depends_on: {} cache={} sandbox={} network={}",
            task["depends_on"].as_array().map_or(0, Vec::len),
            task["cache"].as_bool().unwrap_or(false),
            task["sandbox"].as_bool().unwrap_or(false),
            task["network"].as_str().unwrap_or("allowed")
        );
    }
    for key in ["dependencies", "dependents", "tasks"] {
        if let Some(items) = document.get(key).and_then(Value::as_array) {
            if key == "tasks" {
                println!("  tasks:");
                for item in items {
                    println!(
                        "    {}: {}",
                        item["id"].as_str().unwrap_or("?"),
                        item["command"].as_str().unwrap_or("")
                    );
                }
            } else {
                println!("  {key}:");
                for item in items {
                    println!(
                        "    {} -> {} [{}]",
                        item["from"].as_str().unwrap_or("?"),
                        item["to"].as_str().unwrap_or("?"),
                        item["kind"].as_str().unwrap_or("?")
                    );
                }
            }
        }
    }
}

fn run_explain(args: ExplainArgs) -> Result<i32, CliError> {
    match args.target.as_str() {
        "cache" => {
            if args.since.is_some() || !args.changed.is_empty() || args.task.is_some() {
                return Err(CliError::Usage(
                    "--since/--changed/--task are only valid with `explain affected`".to_string(),
                ));
            }
            let Some(task_spec) = args.second.as_deref() else {
                return Err(CliError::Usage(
                    "usage: pcara polyforge explain cache <TASK> [PATH] [--package ID_OR_NAME] [--profile FILE] [--json]"
                        .to_string(),
                ));
            };
            let path = args.third.clone().unwrap_or_else(|| PathBuf::from("."));
            let workspace = load_workspace(&path).map_err(usage)?;
            let profile_digest = load_profile_digest(args.profile.as_ref())?;
            let document = explain_cache_document(
                &workspace,
                task_spec,
                args.package.as_deref(),
                profile_digest.as_deref(),
            )
            .map_err(usage)?;
            if args.json {
                print_json(&document)?;
            } else {
                print_cache_explain_text(&document);
            }
            Ok(crate::EXIT_OK)
        }
        "package" | "task" => {
            if args.package.is_some()
                || args.profile.is_some()
                || args.since.is_some()
                || !args.changed.is_empty()
                || args.task.is_some()
            {
                return Err(CliError::Usage(
                    "--package/--profile/--since/--changed/--task are not valid with `explain package|task`"
                        .to_string(),
                ));
            }
            let Some(spec) = args.second.as_deref() else {
                return Err(CliError::Usage(format!(
                    "usage: pcara polyforge explain {} <TARGET> [PATH] [--json]",
                    args.target
                )));
            };
            let path = args.third.clone().unwrap_or_else(|| PathBuf::from("."));
            let workspace = load_workspace(&path).map_err(usage)?;
            let document = explain_document(&workspace, spec).map_err(usage)?;
            let expected = if args.target == "package" {
                "package"
            } else {
                "task"
            };
            if document["kind"] != expected {
                return Err(CliError::Usage(format!(
                    "'{spec}' is not a {}",
                    args.target
                )));
            }
            if args.json {
                print_json(&document)?;
            } else {
                print_explain_text(&document, spec);
            }
            Ok(crate::EXIT_OK)
        }
        "affected" => {
            if args.package.is_some() || args.profile.is_some() {
                return Err(CliError::Usage(
                    "--package and --profile are only valid with `explain cache`".to_string(),
                ));
            }
            let Some(target) = args.second.as_deref() else {
                return Err(CliError::Usage(
                    "usage: pcara polyforge explain affected <PACKAGE> [PATH] --since REF [--changed PATH] [--run TASK] [--json]"
                        .to_string(),
                ));
            };
            let path = args.third.clone().unwrap_or_else(|| PathBuf::from("."));
            let workspace = load_workspace(&path).map_err(usage)?;
            let mut changed = args.changed.clone();
            if let Some(base) = &args.since {
                changed.extend(changed_paths_from_git(&workspace.root, base).map_err(usage)?);
            }
            if changed.is_empty() {
                return Err(CliError::Usage(
                    "explain affected needs at least one --since REF or --changed PATH".to_string(),
                ));
            }
            let Some(package) = workspace
                .packages
                .iter()
                .find(|package| package.id == target || package.name.eq_ignore_ascii_case(target))
            else {
                return Err(usage(PolyForgeError::NotFound(format!(
                    "package '{target}'"
                ))));
            };
            let affected = affected_document(&workspace, &changed, args.task.as_deref());
            let entry = affected["affected"].as_array().and_then(|items| {
                items
                    .iter()
                    .find(|item| item["package_id"] == package.id.as_str())
            });
            let prefix = format!("//{}:", package.id);
            let affected_tasks: Vec<String> = if entry.is_some() {
                affected["affected_tasks"]
                    .as_array()
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(Value::as_str)
                            .filter(|task| task.starts_with(&prefix))
                            .map(str::to_string)
                            .collect()
                    })
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let document = json!({
                "schema_version": "polyforge.explain-affected.v1",
                "workspace": workspace.workspace_name,
                "target": target,
                "package": package,
                "affected": entry.is_some(),
                "direct": entry.and_then(|entry| entry["direct"].as_bool()).unwrap_or(false),
                "via": entry.map(|entry| entry["via"].clone()).unwrap_or(Value::Null),
                "changed_paths": affected["changed_paths"],
                "unmatched_paths": affected["unmatched_paths"],
                "task": args.task,
                "affected_tasks": affected_tasks,
                "limitations": polyforge_limitations(),
            });
            if args.json {
                print_json(&document)?;
            } else {
                println!(
                    "affected {}: {}",
                    package.id,
                    if entry.is_some() { "yes" } else { "no" }
                );
                if document["direct"].as_bool().unwrap_or(false) {
                    println!("  direct: true");
                }
                if let Some(via) = document["via"].as_str() {
                    println!("  via: {via}");
                }
                for task in &affected_tasks {
                    println!("  affected task: {task}");
                }
            }
            Ok(crate::EXIT_OK)
        }
        _ => {
            if args.package.is_some()
                || args.profile.is_some()
                || args.since.is_some()
                || !args.changed.is_empty()
                || args.task.is_some()
                || args.third.is_some()
            {
                return Err(CliError::Usage(
                    "--package/--profile/--since/--changed/--task and a third positional argument are only valid with explain cache/package/task/affected forms"
                        .to_string(),
                ));
            }
            let path = args
                .second
                .as_ref()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            let workspace = load_workspace(&path).map_err(usage)?;
            let document = explain_document(&workspace, &args.target).map_err(usage)?;
            if args.json {
                print_json(&document)?;
            } else {
                print_explain_text(&document, &args.target);
            }
            Ok(crate::EXIT_OK)
        }
    }
}

fn run_analyzers(args: AnalyzersArgs) -> Result<i32, CliError> {
    let presets = analyzer_presets();
    if args.json {
        print_json(&json!({
            "schema_version": "polyforge.analyzers.v1",
            "analyzers": presets,
            "limitations": [
                "Presets are passive task definitions; listing them runs no analyzer.",
                "Generated profiles allow only the explicit argv and network none; vulnerability databases must be baked into the pinned toolchain image or supplied as verified dependency archives."
            ],
        }))?;
    } else {
        println!("built-in analyzer task presets:");
        for preset in &presets {
            println!(
                "  {} [{}] task={} argv={} network={} cache={}",
                preset.id,
                preset.language,
                preset.task_name,
                preset.command(),
                preset.network,
                preset.cache
            );
            println!("    {}", preset.description);
        }
        println!(
            "use `pcara polyforge plan audit`, `pcara polyforge worker-profile audit ...` and `pcara polyforge run audit ...` (Linux gVisor worker)"
        );
    }
    Ok(crate::EXIT_OK)
}

fn load_recorded_option(path: Option<&PathBuf>) -> Result<Option<RecordedSupplyChain>, CliError> {
    match path {
        Some(path) => load_recorded_supply_chain(path).map(Some).map_err(usage),
        None => Ok(None),
    }
}

fn write_json_file(path: &Path, value: &Value) -> Result<(), CliError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|error| {
                CliError::Usage(format!("cannot create {}: {error}", parent.display()))
            })?;
        }
    }
    let mut text = serde_json::to_string_pretty(value)?;
    text.push('\n');
    fs::write(path, text)
        .map_err(|error| CliError::Usage(format!("cannot write {}: {error}", path.display())))?;
    println!("wrote {}", path.display());
    Ok(())
}

fn run_audit(args: AuditArgs) -> Result<i32, CliError> {
    match args.command {
        AuditCommand::Normalize(args) => {
            let document = load_analyzer_output(&args.tool, &args.input).map_err(usage)?;
            match &args.output {
                Some(output) => write_json_file(output, &document)?,
                None => print_json(&document)?,
            }
            Ok(crate::EXIT_OK)
        }
        AuditCommand::Plan(args) => {
            let workspace = load_workspace(&args.path).map_err(usage)?;
            let document =
                plan_document(&workspace, "audit", args.package.as_deref()).map_err(usage)?;
            if args.json {
                print_json(&document)?;
            } else {
                let count = document["nodes"].as_array().map_or(0, Vec::len);
                println!("audit plan: nodes={count}");
                if let Some(nodes) = document["nodes"].as_array() {
                    for node in nodes {
                        println!(
                            "  {} -> {}",
                            node["task_id"].as_str().unwrap_or("?"),
                            node["command"].as_str().unwrap_or("")
                        );
                    }
                }
                if let Some(diagnostics) = document["diagnostics"].as_array() {
                    for diagnostic in diagnostics {
                        eprintln!(
                            "  {} [{}] {}",
                            diagnostic["severity"].as_str().unwrap_or("warning"),
                            diagnostic["code"].as_str().unwrap_or("?"),
                            diagnostic["message"].as_str().unwrap_or("")
                        );
                    }
                }
            }
            Ok(crate::EXIT_OK)
        }
    }
}

fn run_licenses(args: LicensesArgs) -> Result<i32, CliError> {
    let workspace = load_workspace(&args.path).map_err(usage)?;
    let recorded = load_recorded_option(args.recorded.as_ref())?;
    let document = license_report_document(&workspace, recorded.as_ref()).map_err(usage)?;
    if args.json {
        print_json(&document)?;
    } else {
        println!(
            "licenses for {}: {} component(s), {} first-party, {} dependencies, {} unknown",
            document["workspace"].as_str().unwrap_or("?"),
            document["component_count"].as_u64().unwrap_or(0),
            document["first_party_count"].as_u64().unwrap_or(0),
            document["dependency_count"].as_u64().unwrap_or(0),
            document["unknown_license_count"].as_u64().unwrap_or(0)
        );
        if let Some(components) = document["components"].as_array() {
            for component in components {
                println!(
                    "  {} {} {} [{}] license={}",
                    if component["first_party"].as_bool().unwrap_or(false) {
                        "first-party"
                    } else {
                        "dependency"
                    },
                    component["ecosystem"].as_str().unwrap_or("?"),
                    component["name"].as_str().unwrap_or("?"),
                    component["version"].as_str().unwrap_or("unknown"),
                    component["license"].as_str().unwrap_or("unknown")
                );
            }
        }
    }
    Ok(crate::EXIT_OK)
}

fn run_sbom(args: SbomArgs) -> Result<i32, CliError> {
    let format = args.format.trim().to_ascii_lowercase();
    if !matches!(format.as_str(), "cyclonedx" | "json") {
        return Err(CliError::Usage(format!(
            "unsupported SBOM format '{}'; only cyclonedx is supported",
            args.format
        )));
    }
    let workspace = load_workspace(&args.path).map_err(usage)?;
    let recorded = load_recorded_option(args.recorded.as_ref())?;
    let document = sbom_cyclonedx_document(&workspace, recorded.as_ref()).map_err(usage)?;
    match &args.output {
        Some(output) => write_json_file(output, &document)?,
        None => print_json(&document)?,
    }
    Ok(crate::EXIT_OK)
}

fn run_policy(args: PolicyArgs) -> Result<i32, CliError> {
    match args.command {
        PolicyCommand::Check(args) => {
            let workspace = load_workspace(&args.path).map_err(usage)?;
            let recorded = load_recorded_option(args.recorded.as_ref())?;
            let mut vulnerabilities = Vec::new();
            for audit in &args.audits {
                vulnerabilities.extend(load_normalized_audit(audit).map_err(usage)?);
            }
            let document = policy_check_document(&workspace, recorded.as_ref(), &vulnerabilities)
                .map_err(usage)?;
            if args.json {
                print_json(&document)?;
            } else {
                println!(
                    "policy check: {} (errors={}, warnings={}, info={})",
                    if document["passed"].as_bool().unwrap_or(false) {
                        "passed"
                    } else {
                        "failed"
                    },
                    document["error_count"].as_u64().unwrap_or(0),
                    document["warning_count"].as_u64().unwrap_or(0),
                    document["info_count"].as_u64().unwrap_or(0)
                );
                if let Some(diagnostics) = document["diagnostics"].as_array() {
                    for diagnostic in diagnostics {
                        println!(
                            "  [{}] {}: {}",
                            diagnostic["severity"].as_str().unwrap_or("?"),
                            diagnostic["code"].as_str().unwrap_or("?"),
                            diagnostic["message"].as_str().unwrap_or("")
                        );
                    }
                }
            }
            Ok(if document["passed"].as_bool().unwrap_or(false) {
                crate::EXIT_OK
            } else {
                crate::EXIT_GATE_FAILED
            })
        }
    }
}

fn run_diagnostics(args: DiagnosticsArgs) -> Result<i32, CliError> {
    let workspace = load_workspace(&args.path).map_err(usage)?;
    let document = diagnostics_document(&workspace).map_err(usage)?;
    if args.json {
        print_json(&document)?;
    } else {
        println!(
            "diagnostics for {}: {} total (errors={}, warnings={}, info={})",
            document["workspace"].as_str().unwrap_or("?"),
            document["counts"]["total"].as_u64().unwrap_or(0),
            document["counts"]["error"].as_u64().unwrap_or(0),
            document["counts"]["warning"].as_u64().unwrap_or(0),
            document["counts"]["info"].as_u64().unwrap_or(0)
        );
        if let Some(diagnostics) = document["diagnostics"].as_array() {
            for diagnostic in diagnostics {
                println!(
                    "  [{}] {}: {}",
                    diagnostic["severity"].as_str().unwrap_or("?"),
                    diagnostic["code"].as_str().unwrap_or("?"),
                    diagnostic["message"].as_str().unwrap_or("")
                );
            }
        }
    }
    Ok(crate::EXIT_OK)
}

fn run_summary(args: SummaryArgs) -> Result<i32, CliError> {
    let workspace = load_workspace(&args.path).map_err(usage)?;
    let format = if args.json {
        "json".to_string()
    } else {
        args.format.trim().to_ascii_lowercase()
    };
    match format.as_str() {
        "markdown" | "md" => print!("{}", summary_markdown(&workspace).map_err(usage)?),
        "json" => print_json(&summary_document(&workspace).map_err(usage)?)?,
        other => {
            return Err(CliError::Usage(format!(
                "unsupported summary format '{other}'; use markdown or json"
            )))
        }
    }
    Ok(crate::EXIT_OK)
}

fn run_lock(args: LockArgs) -> Result<i32, CliError> {
    let workspace = load_workspace(&args.path).map_err(usage)?;
    let lockfile = build_lockfile(&workspace);
    let text = render_lockfile(&lockfile).map_err(usage)?;
    match &args.output {
        Some(output) => {
            if let Some(parent) = output.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent).map_err(|error| {
                        CliError::Usage(format!("cannot create {}: {error}", parent.display()))
                    })?;
                }
            }
            fs::write(output, text).map_err(|error| {
                CliError::Usage(format!("cannot write {}: {error}", output.display()))
            })?;
            println!("wrote {}", output.display());
        }
        None => print!("{text}"),
    }
    Ok(crate::EXIT_OK)
}

fn run_verify_lock(args: VerifyLockArgs) -> Result<i32, CliError> {
    let workspace = load_workspace(&args.path).map_err(usage)?;
    let path = args
        .lock
        .clone()
        .unwrap_or_else(|| workspace.root.join("Forge.lock"));
    let text = fs::read_to_string(&path).map_err(|error| {
        CliError::Usage(format!("cannot read lockfile {}: {error}", path.display()))
    })?;
    let (valid, differences) = verify_lockfile(&workspace, &text).map_err(usage)?;
    if args.json {
        print_json(&json!({
            "valid": valid,
            "lockfile": path.display().to_string(),
            "differences": differences,
        }))?;
    } else if valid {
        println!("Forge.lock is up to date ({}).", path.display());
    } else {
        println!("Forge.lock drift detected ({}):", path.display());
        for difference in &differences {
            println!("  - {difference}");
        }
    }
    Ok(if valid {
        crate::EXIT_OK
    } else {
        crate::EXIT_GATE_FAILED
    })
}

fn run_ci(args: CiArgs) -> Result<i32, CliError> {
    if args.provider != "github" {
        return Err(CliError::Usage(format!(
            "unsupported CI provider '{}'; only 'github' is supported",
            args.provider
        )));
    }
    let workspace = load_workspace(&args.path).map_err(usage)?;
    let workflow = github_actions_workflow(&workspace);
    if args.write {
        let path = workspace.root.join(".github/workflows/polyforge.yml");
        if path.exists() && !args.force {
            return Err(CliError::Usage(format!(
                "{} exists; pass --force to overwrite",
                path.display()
            )));
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|error| {
                CliError::Usage(format!("cannot create {}: {error}", parent.display()))
            })?;
        }
        fs::write(&path, &workflow).map_err(|error| {
            CliError::Usage(format!("cannot write {}: {error}", path.display()))
        })?;
        if args.json {
            print_json(&json!({
                "written": true,
                "path": path.display().to_string(),
                "workflow": workflow,
            }))?;
        } else {
            println!("wrote {}", path.display());
        }
    } else if args.json {
        print_json(&json!({"written": false, "workflow": workflow}))?;
    } else {
        print!("{workflow}");
    }
    Ok(crate::EXIT_OK)
}

fn run_worker_profile(args: WorkerProfileArgs) -> Result<i32, CliError> {
    let workspace = load_workspace(&args.path).map_err(usage)?;
    let mut env = BTreeMap::new();
    for entry in &args.env {
        let Some((key, value)) = entry.split_once('=') else {
            return Err(CliError::Usage(format!(
                "--env expects KEY=VALUE, got '{entry}'"
            )));
        };
        env.insert(key.to_string(), value.to_string());
    }
    let spec = WorkerProfileSpec {
        name: args.name.clone(),
        runtime_version: args.runtime_version.clone(),
        runtime_sha256: args.runtime_sha256.clone(),
        rootfs_sha256: args.rootfs_sha256.clone(),
        archive_format: args.archive_format.clone(),
        sbom_sha256: args.sbom_sha256.clone(),
        reviewer: args.reviewer.clone(),
        review_date: args.review_date.clone(),
        toolchain: Vec::new(),
        env,
    };
    let (task_name, package_filter) = resolve_task_target(&args.task, args.package.as_deref())?;
    let document =
        build_worker_profile_document(&workspace, &task_name, package_filter.as_deref(), &spec)
            .map_err(usage)?;
    let text = serde_json::to_string_pretty(&document)?;
    let bytes = format!("{text}\n");
    let validated = load_worker_profile(bytes.as_bytes()).map_err(|error| {
        CliError::Usage(format!("generated worker profile is invalid: {error}"))
    })?;
    if args.output.exists() && !args.force {
        return Err(CliError::Usage(format!(
            "{} exists; pass --force to overwrite",
            args.output.display()
        )));
    }
    if let Some(parent) = args.output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|error| {
                CliError::Usage(format!("cannot create {}: {error}", parent.display()))
            })?;
        }
    }
    fs::write(&args.output, &bytes).map_err(|error| {
        CliError::Usage(format!("cannot write {}: {error}", args.output.display()))
    })?;
    println!(
        "wrote worker profile {} ({} command(s), digest {})",
        args.output.display(),
        validated.profile.commands.len(),
        validated.digest
    );
    Ok(crate::EXIT_OK)
}

fn reset_command_output_dir(output: &Path) -> Result<(), CliError> {
    if let Ok(metadata) = fs::symlink_metadata(output) {
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(CliError::Usage(format!(
                "output path {} is not a regular directory",
                output.display()
            )));
        }
        fs::remove_dir_all(output).map_err(|error| {
            CliError::Usage(format!(
                "cannot clear output directory {}: {error}",
                output.display()
            ))
        })?;
    }
    fs::create_dir_all(output).map_err(|error| {
        CliError::Usage(format!(
            "cannot create output directory {}: {error}",
            output.display()
        ))
    })
}

fn worker_cache_artifacts(
    records: &[OutputRecord],
    task: &Task,
) -> Option<Vec<CacheOutputArtifact>> {
    let mut artifacts = Vec::new();
    for declared in &task.outputs {
        let record = records.iter().find(|record| &record.path == declared)?;
        if record.state != "collected" {
            return None;
        }
        let bytes = record.bytes?;
        let sha256 = record.sha256.as_deref()?;
        if sha256.len() != 64 || !sha256.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return None;
        }
        artifacts.push(CacheOutputArtifact {
            path: declared.clone(),
            sha256: format!("sha256:{sha256}"),
            bytes,
        });
    }
    Some(artifacts)
}

fn cache_hit_run_entry(
    workspace: &LoadedWorkspace,
    entry: &CacheEntry,
    command_id: &str,
    output: &Path,
    cache_info: Value,
) -> Result<Value, CliError> {
    reset_command_output_dir(output)?;
    restore_cache_entry(workspace, entry, &output.join("outputs")).map_err(usage)?;
    let outputs_value = json!(&entry.outputs);
    let hit_evidence = json!({
        "schema_version": "polyforge.cache-hit.v1",
        "task_id": entry.task_id,
        "cache_key": entry.cache_key,
        "profile_digest": entry.profile_digest,
        "outputs": outputs_value,
        "source": cache_info["source"],
    });
    let hit_path = output.join("cache-hit.json");
    fs::write(&hit_path, serde_json::to_vec_pretty(&hit_evidence)?).map_err(|error| {
        CliError::Usage(format!("cannot write {}: {error}", hit_path.display()))
    })?;
    Ok(json!({
        "task_id": entry.task_id,
        "command_id": command_id,
        "output": output.display().to_string(),
        "status": "cache-hit",
        "exit_code": 0,
        "cache": cache_info,
        "restored_outputs": outputs_value,
    }))
}

fn split_task_target(target: &str) -> Option<(&str, &str)> {
    let rest = target.strip_prefix("//")?;
    rest.split_once(':')
}

fn resolve_task_target(
    target: &str,
    package_filter: Option<&str>,
) -> Result<(String, Option<String>), CliError> {
    if let Some((package, task)) = split_task_target(target) {
        if package.is_empty() || task.is_empty() {
            return Err(CliError::Usage(format!(
                "invalid task id '{target}'; expected //PACKAGE:TASK"
            )));
        }
        if let Some(filter) = package_filter {
            if filter != package {
                return Err(CliError::Usage(format!(
                    "task id '{target}' selects package '{package}' but --package '{filter}' was also passed"
                )));
            }
        }
        Ok((task.to_string(), Some(package.to_string())))
    } else {
        Ok((target.to_string(), package_filter.map(str::to_string)))
    }
}

fn run_tasks(args: RunArgs) -> Result<i32, CliError> {
    run_named_task(&args.task, args.options)
}

fn run_named_task(task_target: &str, options: RunOptions) -> Result<i32, CliError> {
    let workspace = load_workspace(&options.path).map_err(usage)?;
    let (task_name, package_filter) = resolve_task_target(task_target, options.package.as_deref())?;
    if options.strict {
        let lock_path = workspace.root.join("Forge.lock");
        let lock_text = match fs::read_to_string(&lock_path) {
            Ok(text) => text,
            Err(error) => {
                eprintln!(
                    "pcara: strict reproducibility requires readable {}: {error}",
                    lock_path.display()
                );
                return Ok(crate::EXIT_GATE_FAILED);
            }
        };
        let (valid, differences) = verify_lockfile(&workspace, &lock_text).map_err(usage)?;
        if !valid {
            eprintln!("pcara: strict reproducibility lock drift:");
            for difference in differences {
                eprintln!("  - {difference}");
            }
            return Ok(crate::EXIT_GATE_FAILED);
        }
        let issues = pcara_polyforge::strict_reproducibility_issues(&workspace);
        if !issues.is_empty() {
            eprintln!("pcara: strict reproducibility preflight failed:");
            for issue in issues {
                eprintln!("  - {issue}");
            }
            return Ok(crate::EXIT_GATE_FAILED);
        }
    }
    let profile_bytes = fs::read(&options.profile).map_err(|error| {
        CliError::Usage(format!(
            "cannot read worker profile {}: {error}",
            options.profile.display()
        ))
    })?;
    let validated = load_worker_profile(&profile_bytes)
        .map_err(|error| CliError::Usage(format!("invalid worker profile: {error}")))?;
    let mut dependency_archives = BTreeMap::new();
    for entry in &options.dependencies {
        let Some((name, file)) = entry.split_once('=') else {
            return Err(CliError::Usage(format!(
                "--dependency expects NAME=FILE, got '{entry}'"
            )));
        };
        dependency_archives.insert(name.to_string(), PathBuf::from(file));
    }
    for dependency in &validated.profile.inputs.dependencies {
        if !dependency_archives.contains_key(&dependency.name) {
            return Err(CliError::Usage(format!(
                "profile dependency '{}' needs --dependency {}=FILE",
                dependency.name, dependency.name
            )));
        }
    }
    let plan = plan_document(&workspace, &task_name, package_filter.as_deref()).map_err(usage)?;
    if plan["diagnostics"].as_array().is_some_and(|diagnostics| {
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic["severity"] == "error")
    }) {
        return Err(CliError::Usage(format!(
            "plan for '{}' has error diagnostics; refusing to execute it",
            task_name
        )));
    }
    let nodes = plan["nodes"].as_array().cloned().unwrap_or_default();
    if nodes.is_empty() {
        return Err(CliError::Usage(format!(
            "plan for '{}' has no tasks",
            task_name
        )));
    }
    let mut planned = Vec::new();
    for node in &nodes {
        let task_id = node["task_id"].as_str().unwrap_or("?");
        let command_id = worker_command_id(task_id);
        if !validated
            .profile
            .commands
            .iter()
            .any(|command| command.id == command_id)
        {
            return Err(CliError::Usage(format!(
                "worker profile has no command '{command_id}' for task '{task_id}'; generate a profile with `pcara polyforge worker-profile {}`",
                task_name
            )));
        }
        let Some(task) = workspace.tasks.iter().find(|task| task.id == task_id) else {
            return Err(CliError::Usage(format!(
                "plan references unknown task '{task_id}'"
            )));
        };
        planned.push((task, command_id));
    }
    let cache_enabled = !options.no_cache && workspace.config.cache.enabled.unwrap_or(true);
    if cache_enabled {
        let _ = cache_directory(&workspace).map_err(usage)?;
    }
    fs::create_dir_all(&options.output).map_err(|error| {
        CliError::Usage(format!(
            "cannot create output directory {}: {error}",
            options.output.display()
        ))
    })?;
    let runsc = options
        .runsc
        .clone()
        .unwrap_or_else(|| PathBuf::from("runsc"));
    let mut results = Vec::new();
    let mut succeeded = true;
    for (task, command_id) in &planned {
        let output = options.output.join(command_id);
        let cache_material = if cache_enabled && task.cache && !task.outputs.is_empty() {
            Some(cache_key_material(&workspace, task, Some(&validated.digest)).map_err(usage)?)
        } else {
            None
        };
        let mut cache_info = if !cache_enabled {
            json!({
                "state": "disabled",
                "reason": if options.no_cache {
                    "--no-cache was passed"
                } else {
                    "[cache] enabled = false in Forge.toml"
                }
            })
        } else if !task.cache {
            json!({"state": "uncacheable", "reason": "task.cache is false"})
        } else if task.outputs.is_empty() {
            json!({
                "state": "uncacheable",
                "reason": "task declares no outputs; cache restore requires explicit outputs"
            })
        } else {
            json!({"state": "pending"})
        };
        let mut local_hit: Option<CacheEntry> = None;
        if let Some(material) = &cache_material {
            match cache_lookup(
                &workspace,
                &task.id,
                &material.cache_key,
                Some(&validated.digest),
            )
            .map_err(usage)?
            {
                CacheLookup::Hit(entry) => local_hit = Some(entry),
                CacheLookup::Miss => {
                    cache_info = json!({"state": "miss", "key": material.cache_key});
                }
                CacheLookup::Corrupt(reason) => {
                    cache_info = json!({
                        "state": "corrupt",
                        "key": material.cache_key,
                        "reason": reason,
                    });
                }
            }
        }
        if let Some(entry) = local_hit {
            let mut hit_info = json!({
                "state": "hit",
                "source": "local",
                "key": entry.cache_key,
                "profile_digest": entry.profile_digest,
                "outputs": &entry.outputs,
            });
            if remote_cache_push_enabled(&workspace) {
                hit_info["remote_push"] = match push_remote_cache_entry(&workspace, &entry) {
                    Ok(true) => json!({"state": "pushed"}),
                    Ok(false) => json!({"state": "disabled"}),
                    Err(error) => json!({"state": "error", "reason": error.to_string()}),
                };
            }
            results.push(cache_hit_run_entry(
                &workspace, &entry, command_id, &output, hit_info,
            )?);
            continue;
        }
        if let Some(material) = &cache_material {
            if remote_cache_pull_enabled(&workspace) {
                match pull_remote_cache_entry(&workspace, task, material, Some(&validated.digest)) {
                    Ok(Some(entry)) => {
                        let hit_info = json!({
                            "state": "hit",
                            "source": "remote",
                            "key": material.cache_key,
                            "profile_digest": validated.digest,
                            "outputs": &entry.outputs,
                        });
                        results.push(cache_hit_run_entry(
                            &workspace, &entry, command_id, &output, hit_info,
                        )?);
                        continue;
                    }
                    Ok(None) => {
                        if let Some(object) = cache_info.as_object_mut() {
                            object.insert("remote".to_string(), json!({"state": "miss"}));
                        }
                    }
                    Err(error) => {
                        if let Some(object) = cache_info.as_object_mut() {
                            object.insert(
                                "remote".to_string(),
                                json!({"state": "error", "reason": error.to_string()}),
                            );
                        }
                    }
                }
            }
        }
        reset_command_output_dir(&output)?;
        let request = WorkerRunRequest {
            profile: validated.clone(),
            command_id: command_id.clone(),
            image_archive: options.image.clone(),
            repository: workspace.root.clone(),
            dependency_archives: dependency_archives.clone(),
            output: output.clone(),
            runsc: runsc.clone(),
            work_parent: None,
        };
        let result = run_worker(&request).map_err(|error| CliError::Usage(error.to_string()))?;
        let status = match result.status {
            WorkerRunStatus::Succeeded => "succeeded",
            WorkerRunStatus::Failed => "failed",
            WorkerRunStatus::Killed => "killed",
            WorkerRunStatus::TimedOut => "timed-out",
        };
        let result_value = serde_json::to_value(&result)?;
        let mut run_entry = json!({
            "task_id": task.id,
            "command_id": command_id,
            "output": output.display().to_string(),
            "status": status,
            "exit_code": result.exit_code,
            "cache": cache_info,
            "worker_result": result_value,
        });
        if result.status == WorkerRunStatus::Succeeded {
            if let Some(material) = &cache_material {
                match worker_cache_artifacts(&result.outputs, task) {
                    Some(artifacts) => match store_cache_entry(
                        &workspace,
                        task,
                        material,
                        Some(&validated.digest),
                        &output.join("outputs"),
                        &artifacts,
                    ) {
                        Ok(entry) => {
                            let mut info = json!({
                                "state": "stored",
                                "key": material.cache_key,
                                "profile_digest": validated.digest,
                                "outputs": &entry.outputs,
                            });
                            if let Some(remote) = cache_info.get("remote") {
                                info["remote"] = remote.clone();
                            }
                            if remote_cache_push_enabled(&workspace) {
                                info["remote_push"] =
                                    match push_remote_cache_entry(&workspace, &entry) {
                                        Ok(true) => json!({"state": "pushed"}),
                                        Ok(false) => json!({"state": "disabled"}),
                                        Err(error) => {
                                            json!({"state": "error", "reason": error.to_string()})
                                        }
                                    };
                            }
                            run_entry["cache"] = info;
                        }
                        Err(error) => {
                            run_entry["cache"] = json!({
                                "state": "miss-not-stored",
                                "key": material.cache_key,
                                "reason": error.to_string(),
                            });
                        }
                    },
                    None => {
                        run_entry["cache"] = json!({
                            "state": "miss-not-stored",
                            "key": material.cache_key,
                            "reason": "one or more declared outputs were missing, too-large or refused by the worker",
                        });
                    }
                }
            }
        }
        results.push(run_entry);
        if result.status != WorkerRunStatus::Succeeded {
            succeeded = false;
            break;
        }
    }
    let remote_summary = workspace.config.cache.remote.as_ref().map(|remote| {
        let backend = remote
            .backend
            .clone()
            .unwrap_or_else(|| "http".to_string())
            .to_ascii_lowercase();
        let mut summary = json!({
            "configured": remote_cache_configured(&workspace),
            "backend": backend,
            "url": remote.url,
            "pull": remote_cache_pull_enabled(&workspace),
            "push": remote_cache_push_enabled(&workspace),
            "timeout_seconds": remote.timeout_seconds.unwrap_or(15),
        });
        if let Some(object) = summary.as_object_mut() {
            if backend == "s3" {
                object.insert("bucket".to_string(), json!(remote.bucket));
                object.insert("region".to_string(), json!(remote.region));
                object.insert("prefix".to_string(), json!(remote.prefix));
                object.insert("path_style".to_string(), json!(true));
                object.insert(
                    "access_key_env".to_string(),
                    json!(remote
                        .access_key_env
                        .clone()
                        .unwrap_or_else(|| "AWS_ACCESS_KEY_ID".to_string())),
                );
                object.insert(
                    "secret_key_env".to_string(),
                    json!(remote
                        .secret_key_env
                        .clone()
                        .unwrap_or_else(|| "AWS_SECRET_ACCESS_KEY".to_string())),
                );
                object.insert(
                    "session_token_env".to_string(),
                    json!(remote.session_token_env),
                );
            } else {
                object.insert(
                    "token_env".to_string(),
                    json!(remote
                        .token_env
                        .clone()
                        .unwrap_or_else(|| "POLYFORGE_CACHE_TOKEN".to_string())),
                );
            }
        }
        summary
    });
    let summary = json!({
        "schema_version": "polyforge.run.v1",
        "workspace": workspace.workspace_name,
        "task": &task_name,
        "package_filter": &package_filter,
        "status": if succeeded { "succeeded" } else { "failed" },
        "cache": {
            "enabled": cache_enabled,
            "mode": "local",
            "path": workspace.config.cache.path.clone().unwrap_or_else(|| ".polyforge/cache".to_string()),
            "remote": remote_summary,
        },
        "runs": results,
        "limitations": [
            "Tasks run only through the opt-in ADR-0027/ADR-0031 gVisor worker; no host fallback exists.",
            "PolyForge stops at the first failed, killed or timed-out task; worker outputs are recorded in per-task directories.",
            "Local cache hits skip execution and restore only declared output blobs after size/sha256 verification; cache population requires explicit task outputs and all declared outputs collected by the worker.",
            "Remote cache is an explicit opt-in HTTP(S) bearer-token prototype configured under [cache.remote]; remote entries/outputs are re-verified before local storage and remote failures are recorded without bypassing worker-only execution."
        ],
    });
    let summary_path = options.output.join("run.json");
    fs::write(&summary_path, serde_json::to_vec_pretty(&summary)?).map_err(|error| {
        CliError::Usage(format!("cannot write {}: {error}", summary_path.display()))
    })?;
    if options.json {
        print_json(&summary)?;
    } else {
        println!(
            "polyforge run {}: {} task(s), status={}",
            task_name,
            results.len(),
            if succeeded { "succeeded" } else { "failed" }
        );
        for run in &results {
            println!(
                "  {} -> {} (cache={})",
                run["task_id"].as_str().unwrap_or("?"),
                run["status"].as_str().unwrap_or("?"),
                run["cache"]["state"].as_str().unwrap_or("?")
            );
        }
        println!("  summary: {}", summary_path.display());
    }
    Ok(if succeeded {
        crate::EXIT_OK
    } else {
        crate::EXIT_ERROR
    })
}

fn run_cache(args: CacheArgs) -> Result<i32, CliError> {
    if args.task == "stats" {
        if args.package.is_some() || args.profile.is_some() {
            return Err(CliError::Usage(
                "`cache stats` does not accept --package or --profile".to_string(),
            ));
        }
        return run_cache_stats(CacheStatsArgs {
            path: args.path,
            json: args.json,
        });
    }
    let workspace = load_workspace(&args.path).map_err(usage)?;
    let (task_name, package_filter) = resolve_task_target(&args.task, args.package.as_deref())?;
    let profile_digest = load_profile_digest(args.profile.as_ref())?;
    let document = cache_key_document_with_profile(
        &workspace,
        &task_name,
        package_filter.as_deref(),
        profile_digest.as_deref(),
    )
    .map_err(usage)?;
    if args.json {
        print_json(&document)?;
    } else if let Some(entries) = document["entries"].as_array() {
        println!(
            "cache keys for task '{}' ({} entr{})",
            task_name,
            entries.len(),
            if entries.len() == 1 { "y" } else { "ies" }
        );
        for entry in entries {
            println!(
                "  {} -> {}",
                entry["task_id"].as_str().unwrap_or("?"),
                entry["cache_key"].as_str().unwrap_or("?")
            );
        }
    }
    Ok(crate::EXIT_OK)
}

fn run_cache_stats(args: CacheStatsArgs) -> Result<i32, CliError> {
    let workspace = load_workspace(&args.path).map_err(usage)?;
    let document = cache_stats(&workspace).map_err(usage)?;
    if args.json {
        print_json(&document)?;
    } else {
        println!(
            "polyforge cache: workspace={} entries={} bytes={} enabled={} mode={} path={}",
            document["workspace"].as_str().unwrap_or("?"),
            document["entry_count"].as_u64().unwrap_or(0),
            document["total_bytes"].as_u64().unwrap_or(0),
            document["cache_enabled"].as_bool().unwrap_or(true),
            document["cache_mode"].as_str().unwrap_or("local"),
            document["cache_path"]
                .as_str()
                .unwrap_or(".polyforge/cache")
        );
        if let Some(entries) = document["entries"].as_array() {
            for entry in entries {
                println!(
                    "  {} -> {}",
                    entry["task_id"].as_str().unwrap_or("?"),
                    entry["cache_key"].as_str().unwrap_or("?")
                );
            }
        }
    }
    Ok(crate::EXIT_OK)
}

fn run_cache_server(args: CacheServerArgs) -> Result<i32, CliError> {
    let token = std::env::var(&args.token_env).map_err(|_| {
        CliError::Usage(format!(
            "cache server token environment variable '{}' is not set",
            args.token_env
        ))
    })?;
    if token.trim().is_empty() {
        return Err(CliError::Usage(format!(
            "cache server token environment variable '{}' is empty",
            args.token_env
        )));
    }
    if args.max_output_bytes == 0 || args.max_total_bytes == 0 {
        return Err(CliError::Usage(
            "--max-output-bytes and --max-total-bytes must be greater than zero".to_string(),
        ));
    }
    let listener = std::net::TcpListener::bind(&args.listen).map_err(|error| {
        CliError::Usage(format!(
            "cannot bind cache server on {}: {error}",
            args.listen
        ))
    })?;
    let address = listener
        .local_addr()
        .map_err(|error| CliError::Usage(format!("cannot read cache server address: {error}")))?;
    let mut options = CacheServerOptions::new(args.dir.clone(), token);
    options.max_entries = args.max_entries;
    options.max_total_bytes = args.max_total_bytes;
    options.max_output_bytes = args.max_output_bytes;
    println!(
        "polyforge cache server listening on http://{address} (root {}, token env {})",
        args.dir.display(),
        args.token_env
    );
    serve_cache_http(listener, options).map_err(|error| CliError::Usage(error.to_string()))?;
    Ok(crate::EXIT_OK)
}

fn run_clean(args: CleanArgs) -> Result<i32, CliError> {
    let workspace = load_workspace(&args.path).map_err(usage)?;
    let document = cache_clean(&workspace).map_err(usage)?;
    if args.json {
        print_json(&document)?;
    } else if document["removed"].as_bool().unwrap_or(false) {
        println!(
            "removed local cache {} ({} bytes)",
            document["cache_path"]
                .as_str()
                .unwrap_or(".polyforge/cache"),
            document["freed_bytes"].as_u64().unwrap_or(0)
        );
    } else {
        println!(
            "local cache {} was already absent",
            document["cache_path"]
                .as_str()
                .unwrap_or(".polyforge/cache")
        );
    }
    Ok(crate::EXIT_OK)
}
