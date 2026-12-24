//! `pcara polyforge` CLI: passive PolyForge workspace, graph, plan,
//! affected-package, context, explain, lockfile and CI-helper commands.

use std::fs;
use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};
use pcara_polyforge::{
    affected_document, build_lockfile, changed_paths_from_git, context_document, explain_document,
    github_actions_workflow, graph_document, graph_dot, graph_mermaid, graph_text, load_workspace,
    plan_document, polyforge_limitations, render_lockfile, verify_lockfile, PolyForgeError,
};
use serde_json::json;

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
    /// Explain a package or task and its graph relationships.
    Explain(ExplainArgs),
    /// Write Forge.lock reproducibility metadata (no tasks are run).
    Lock(LockArgs),
    /// Verify Forge.lock against the current workspace state.
    VerifyLock(VerifyLockArgs),
    /// Print or write a passive PolyForge GitHub Actions workflow helper.
    Ci(CiArgs),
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
    /// Read changed paths from `git diff --name-only <BASE>`.
    #[arg(long, value_name = "REF")]
    base: Option<String>,
    /// Include affected tasks with this name.
    #[arg(long, value_name = "TASK")]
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
    /// Package id/name or task id/name (for example //crates/api:build).
    target: String,
    /// Repository/workspace directory to inspect.
    #[arg(default_value = ".")]
    path: PathBuf,
    /// Print JSON.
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
        PolyForgeCommand::Lock(args) => run_lock(args),
        PolyForgeCommand::VerifyLock(args) => run_verify_lock(args),
        PolyForgeCommand::Ci(args) => run_ci(args),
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
    let document = plan_document(&workspace, &args.task, args.package.as_deref()).map_err(usage)?;
    if args.json {
        print_json(&document)?;
    } else {
        let count = document["nodes"].as_array().map_or(0, Vec::len);
        println!("plan: task={} nodes={count}", args.task);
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

fn run_explain(args: ExplainArgs) -> Result<i32, CliError> {
    let workspace = load_workspace(&args.path).map_err(usage)?;
    let document = explain_document(&workspace, &args.target).map_err(usage)?;
    if args.json {
        print_json(&document)?;
    } else {
        println!(
            "{}: {}",
            document["kind"].as_str().unwrap_or("target"),
            args.target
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
            if let Some(items) = document.get(key).and_then(serde_json::Value::as_array) {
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
