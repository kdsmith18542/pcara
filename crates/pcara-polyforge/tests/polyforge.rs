use std::fs;
use std::path::{Path, PathBuf};

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;

use pcara_polyforge::{
    affected_document, analyzer_presets, build_lockfile, cache_clean, cache_key_document,
    cache_key_material, cache_lookup, cache_stats, changed_paths_from_git, context_document,
    diagnostics_document, explain_cache_document, explain_document, github_actions_workflow,
    glob_matches, graph_document, graph_dot, graph_mermaid, graph_text, license_report_document,
    load_recorded_supply_chain, load_workspace, normalize_analyzer_output,
    parse_recorded_supply_chain, plan_document, policy_check_document, polyforge_limitations,
    pull_remote_cache_entry, push_remote_cache_entry, remote_cache_configured,
    remote_cache_pull_enabled, remote_cache_push_enabled, render_lockfile, restore_cache_entry,
    sbom_cyclonedx_document, serve_cache_http, store_cache_entry, strict_reproducibility_issues,
    summary_document, summary_markdown, verify_lockfile, CacheLookup, CacheOutputArtifact,
    CacheServerOptions, PolyForgeError, AUDIT_SCHEMA_VERSION, CACHE_ENTRY_VERSION,
    CACHE_EXPLAIN_VERSION, CACHE_STATS_VERSION, DIAGNOSTICS_SCHEMA_VERSION, GRAPH_SCHEMA_VERSION,
    LICENSE_SCHEMA_VERSION, PLAN_SCHEMA_VERSION, POLICY_SCHEMA_VERSION,
    RECORDED_SUPPLY_CHAIN_SCHEMA_VERSION, SBOM_SPEC_VERSION, SUMMARY_SCHEMA_VERSION,
};
use sha2::{Digest, Sha256};
fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
        .canonicalize()
        .expect("fixture exists")
}

fn write_file(root: &Path, relative: &str, content: &str) {
    let path = root.join(relative);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent");
    }
    fs::write(path, content).expect("write file");
}

#[test]
fn detects_packages_edges_tasks_and_renders_graph_formats() {
    let root = fixture_path("polyforge-polyglot");
    let workspace = load_workspace(&root).expect("workspace loads");
    assert_eq!(workspace.workspace_name, "polyforge-demo");
    assert_eq!(workspace.config_path.as_deref(), Some("Forge.toml"));
    let ids: Vec<&str> = workspace.packages.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "apps/web",
            "crates/api",
            "crates/core",
            "services/worker",
            "tools/cli"
        ]
    );
    let packages: Vec<(&str, &str)> = workspace
        .packages
        .iter()
        .map(|p| (p.id.as_str(), p.kind.as_str()))
        .collect();
    assert!(packages.contains(&("apps/web", "node")));
    assert!(packages.contains(&("crates/core", "rust")));
    assert!(packages.contains(&("services/worker", "python")));
    assert!(packages.contains(&("tools/cli", "go")));
    let edges: Vec<(&str, &str, &str)> = workspace
        .edges
        .iter()
        .map(|e| (e.from.as_str(), e.to.as_str(), e.kind.as_str()))
        .collect();
    assert!(edges.contains(&("crates/api", "crates/core", "runtime")));
    assert!(edges.contains(&("apps/web", "crates/core", "runtime")));
    assert!(edges.contains(&("services/worker", "crates/core", "manual")));
    assert!(edges.contains(&("services/worker", "crates/core", "runtime")));
    assert_eq!(edges.len(), 4);

    let api_build = workspace
        .tasks
        .iter()
        .find(|task| task.id == "//crates/api:build")
        .expect("api build");
    assert_eq!(api_build.command, "cargo build -p api-server");
    assert_eq!(api_build.depends_on, vec!["^build"]);
    assert!(api_build.cache);
    let audit = workspace
        .tasks
        .iter()
        .find(|task| task.id == "//crates/core:audit-static")
        .expect("configured task");
    assert_eq!(
        audit.command,
        "pcara check . --allow-partial --output pcara-out"
    );
    assert!(audit.sandbox);
    assert_eq!(audit.network, "none");
    assert!(!audit.cache);
    assert!(workspace
        .diagnostics
        .iter()
        .any(|d| d.code == "polyforge.task.missing_command"));

    let graph = graph_document(&workspace);
    assert_eq!(graph["schema_version"], GRAPH_SCHEMA_VERSION);
    assert_eq!(graph["workspace"], "polyforge-demo");
    assert_eq!(graph["packages"].as_array().map(Vec::len), Some(5));
    assert_eq!(graph["edges"].as_array().map(Vec::len), Some(4));
    assert_eq!(
        graph["limitations"].as_array().map(Vec::len),
        Some(polyforge_limitations().len())
    );
    assert!(graph_text(&workspace).contains("crates/api -> crates/core"));
    assert!(graph_text(&workspace).contains("diagnostics:"));
    let dot = graph_dot(&workspace);
    assert!(dot.starts_with("digraph polyforge"));
    assert!(dot.contains("\"apps/web\" -> \"crates/core\""));
    let mermaid = graph_mermaid(&workspace);
    assert!(mermaid.starts_with("graph TD"));
    assert!(mermaid.contains("-->|runtime|"));
    let empty_root = tempfile::tempdir().expect("temp dir");
    let empty = load_workspace(empty_root.path()).expect("empty workspace");
    assert!(graph_mermaid(&empty).contains("No packages detected"));
    assert!(graph_text(&empty).contains("packages: 0"));

    let context = context_document(&workspace);
    assert_eq!(context["schema_version"], "polyforge.context.v1");
    assert_eq!(context["config_path"], "Forge.toml");
    assert_eq!(context["tools"]["rust"], "stable");
    assert!(context["tasks"].as_array().is_some());

    let explained = explain_document(&workspace, "crates/core").expect("package explain");
    assert_eq!(explained["kind"], "package");
    assert_eq!(explained["dependents"].as_array().map(Vec::len), Some(4));
    let task_explain = explain_document(&workspace, "//crates/api:build").expect("task explain");
    assert_eq!(task_explain["kind"], "task");
    assert!(task_explain["potential_dependents"].is_array());
    let name_explain = explain_document(&workspace, "build").expect("task name explain");
    assert_eq!(name_explain["kind"], "task");
    assert!(matches!(
        explain_document(&workspace, "missing"),
        Err(PolyForgeError::NotFound(_))
    ));
}

#[test]
fn plans_task_order_filters_and_detects_cycles() {
    let root = fixture_path("polyforge-polyglot");
    let workspace = load_workspace(&root).expect("workspace loads");
    let plan = plan_document(&workspace, "build", None).expect("build plan");
    assert_eq!(plan["schema_version"], PLAN_SCHEMA_VERSION);
    let ids: Vec<&str> = plan["nodes"]
        .as_array()
        .expect("nodes")
        .iter()
        .map(|node| node["task_id"].as_str().expect("task id"))
        .collect();
    assert!(ids.contains(&"//crates/core:build"));
    assert!(ids.contains(&"//crates/api:build"));
    assert!(ids.contains(&"//apps/web:build"));
    assert!(ids.contains(&"//tools/cli:build"));
    assert!(!ids.contains(&"//services/worker:build"));
    let pos = |target: &str| ids.iter().position(|id| *id == target).expect("position");
    assert!(pos("//crates/core:build") < pos("//crates/api:build"));
    assert!(pos("//crates/core:build") < pos("//apps/web:build"));
    let node = plan["nodes"]
        .as_array()
        .expect("nodes")
        .iter()
        .find(|node| node["task_id"] == "//crates/api:build")
        .expect("api node");
    assert_eq!(
        node["depends_on_task_ids"],
        serde_json::json!(["//crates/core:build"])
    );
    assert!(plan["edges"]
        .as_array()
        .expect("edges")
        .iter()
        .any(|edge| edge["from"] == "//crates/core:build" && edge["to"] == "//crates/api:build"));

    let filtered = plan_document(&workspace, "build", Some("crates/api")).expect("filtered plan");
    let filtered_ids: Vec<&str> = filtered["nodes"]
        .as_array()
        .expect("nodes")
        .iter()
        .map(|node| node["task_id"].as_str().expect("task id"))
        .collect();
    assert_eq!(
        filtered_ids,
        vec!["//crates/core:build", "//crates/api:build"]
    );
    let test_plan = plan_document(&workspace, "test", None).expect("test plan");
    let test_ids: Vec<&str> = test_plan["nodes"]
        .as_array()
        .expect("nodes")
        .iter()
        .map(|node| node["task_id"].as_str().expect("task id"))
        .collect();
    let test_pos = |target: &str| {
        test_ids
            .iter()
            .position(|id| *id == target)
            .expect("position")
    };
    assert!(test_pos("//crates/core:build") < test_pos("//crates/core:test"));
    assert!(matches!(
        plan_document(&workspace, "missing-task", None),
        Err(PolyForgeError::NotFound(_))
    ));
    assert!(matches!(
        plan_document(&workspace, "build", Some("missing-package")),
        Err(PolyForgeError::NotFound(_))
    ));

    let temp = tempfile::tempdir().expect("temp dir");
    write_file(
        temp.path(),
        "Forge.toml",
        "[workspace]\nname = \"cycle\"\n[package]\nname = \"root\"\n[tasks.a]\ncmd = \"a\"\ndepends_on = [\"b\", \"missing\"]\n[tasks.b]\ncmd = \"b\"\ndepends_on = [\"a\"]\n",
    );
    let cycle_ws = load_workspace(temp.path()).expect("cycle workspace");
    let cycle_plan = plan_document(&cycle_ws, "a", None).expect("cycle plan renders diagnostics");
    let diagnostics = cycle_plan["diagnostics"].as_array().expect("diagnostics");
    assert!(diagnostics
        .iter()
        .any(|d| d["code"] == "PF-GRAPH-001" && d["severity"] == "error"));
    assert!(diagnostics
        .iter()
        .any(|d| d["code"] == "polyforge.task.dependency_missing"));
}

#[test]
fn computes_affected_packages_and_lockfile_drift() {
    let root = fixture_path("polyforge-polyglot");
    let workspace = load_workspace(&root).expect("workspace loads");
    let affected = affected_document(
        &workspace,
        &[
            "./crates/core/src/lib.rs".to_string(),
            "../escape".to_string(),
            "README.md".to_string(),
        ],
        Some("build"),
    );
    let ids: Vec<&str> = affected["affected"]
        .as_array()
        .expect("affected")
        .iter()
        .map(|entry| entry["package_id"].as_str().expect("package id"))
        .collect();
    assert_eq!(
        ids,
        vec!["apps/web", "crates/api", "crates/core", "services/worker"]
    );
    assert_eq!(
        affected["unmatched_paths"],
        serde_json::json!(["README.md"])
    );
    let tasks: Vec<&str> = affected["affected_tasks"]
        .as_array()
        .expect("tasks")
        .iter()
        .map(|task| task.as_str().expect("task"))
        .collect();
    assert_eq!(
        tasks,
        vec![
            "//apps/web:build",
            "//crates/api:build",
            "//crates/core:build"
        ]
    );
    let cli = affected_document(&workspace, &["tools/cli/main.go".to_string()], None);
    assert_eq!(cli["affected"].as_array().map(Vec::len), Some(1));
    assert_eq!(cli["affected"][0]["package_id"], "tools/cli");
    assert_eq!(cli["affected"][0]["direct"], true);

    let lock = build_lockfile(&workspace);
    assert_eq!(lock.version, 1);
    let text = render_lockfile(&lock).expect("render lock");
    assert!(text.contains("version = 1"));
    assert!(text.contains("[[packages]]"));
    assert!(text.contains("[[tasks]]"));
    let (valid, differences) = verify_lockfile(&workspace, &text).expect("verify lock");
    assert!(valid, "{differences:?}");
    assert!(differences.is_empty());
    assert!(matches!(
        verify_lockfile(&workspace, "not = [valid"),
        Err(PolyForgeError::InvalidLockfile(_))
    ));

    let temp = tempfile::tempdir().expect("temp dir");
    write_file(
        temp.path(),
        "Forge.toml",
        "[workspace]\nname = \"lock-demo\"\n[tools]\nrust = \"stable\"\n[tasks.build]\ncmd = \"echo build\"\ncache = true\n",
    );
    write_file(
        temp.path(),
        "Cargo.toml",
        "[package]\nname = \"lock-core\"\nversion = \"0.1.0\"\n",
    );
    write_file(temp.path(), "Cargo.lock", "# lock\n");
    let temp_ws = load_workspace(temp.path()).expect("temp workspace");
    let temp_lock = build_lockfile(&temp_ws);
    assert_eq!(temp_lock.lockfiles.len(), 1);
    assert_eq!(temp_lock.lockfiles[0].path, "Cargo.lock");
    let temp_text = render_lockfile(&temp_lock).expect("render temp lock");
    assert!(verify_lockfile(&temp_ws, &temp_text).expect("verify").0);
    write_file(
        temp.path(),
        "Forge.toml",
        "[workspace]\nname = \"lock-demo\"\n[tools]\nrust = \"beta\"\n[tasks.build]\ncmd = \"echo changed\"\ncache = false\n",
    );
    let drifted = load_workspace(temp.path()).expect("drifted workspace");
    let (valid, differences) = verify_lockfile(&drifted, &temp_text).expect("verify drift");
    assert!(!valid);
    assert!(differences
        .iter()
        .any(|item| item.contains("task '//root:build'")));
    assert!(differences
        .iter()
        .any(|item| item.contains("tool versions")));
    assert!(github_actions_workflow(&workspace).contains("fetch-depth: 0"));
    let no_git = tempfile::tempdir().expect("temp dir");
    assert!(changed_paths_from_git(no_git.path(), "main").is_err());
    assert!(glob_matches("crates/*", "crates/api"));
    assert!(glob_matches("**/api", "crates/api"));
    assert!(!glob_matches("crates/*", "apps/web"));
    assert!(!glob_matches("", "crates/api"));
}

#[test]
fn parses_other_manifests_workspace_filters_and_reports_bad_inputs() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path();
    write_file(
        root,
        "Forge.toml",
        "[workspace]\nname = \"filters\"\nmembers = [\"packages/*\", \".\"]\nexclude = [\"packages/ignored\"]\n[package]\nname = \"root-pkg\"\nkind = \"generic\"\nrust-toolchain = \"noop\"\n",
    );
    write_file(root, "rust-toolchain", "nightly-2026-01-01\n");
    write_file(
        root,
        "package.json",
        "{\"name\":\"root-node\",\"version\":\"1.2.3\",\"scripts\":{\"build\":\"tsc\",\"test\":\"node --test\"},\"dependencies\":{\"left-pad\":\"1\"},\"devDependencies\":{\"typescript\":\"5\"}}",
    );
    write_file(
        root,
        "Cargo.toml",
        "[package]\nname = \"root-rust\"\nversion = \"0.1.0\"\n",
    );
    write_file(
        root,
        "packages/ignored/package.json",
        "{\"name\":\"ignored-pkg\"}",
    );
    write_file(
        root,
        "packages/py/pyproject.toml",
        "[tool.poetry]\nname = \"poetry-pkg\"\nversion = \"0.2.0\"\n[tool.poetry.dependencies]\npython = \"^3.12\"\nrequests = \"^2\"\n",
    );
    write_file(root, "packages/py/pyproject.toml", "[project]\nname = \"py-pkg\"\nversion = \"0.2.0\"\ndependencies = [\"requests>=2\", \"flask[async]\"]\n");
    write_file(
        root,
        "packages/req/requirements.txt",
        "# comment\n-r other.txt\nrequests==2.0\nhttps://example.invalid/a.whl\n\n",
    );
    write_file(
        root,
        "packages/go/go.mod",
        "module example.com/demo/worker\n\ngo 1.23\n\nrequire example.com/one v1.0.0\nrequire (\n  example.com/two v2.0.0\n)\n",
    );
    write_file(root, "packages/bad/Cargo.toml", "[package\nname =");
    write_file(root, "packages/badjson/package.json", "{bad json");
    write_file(root, "packages/badpy/pyproject.toml", "[project");
    let workspace = load_workspace(root).expect("workspace loads");
    assert!(workspace
        .packages
        .iter()
        .any(|package| package.id == "root" && package.kind == "node"));
    assert!(workspace
        .packages
        .iter()
        .any(|package| package.id == "root-rust" && package.kind == "rust"));
    assert!(!workspace
        .packages
        .iter()
        .any(|package| package.id == "packages/ignored"));
    assert!(workspace
        .packages
        .iter()
        .any(|package| package.name == "py-pkg" && package.kind == "python"));
    assert!(workspace
        .packages
        .iter()
        .any(|package| package.id == "packages/req" && package.kind == "python"));
    assert!(workspace
        .packages
        .iter()
        .any(|package| package.name == "worker" && package.kind == "go"));
    assert!(workspace
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == "polyforge.workspace.manifest_invalid"));
    let node_tasks: Vec<&str> = workspace
        .tasks
        .iter()
        .filter(|task| task.package_id == "root")
        .map(|task| task.name.as_str())
        .collect();
    assert_eq!(node_tasks, vec!["audit", "build", "test"]);
    let node_audit = workspace
        .tasks
        .iter()
        .find(|task| task.id == "//root:audit")
        .expect("node audit preset");
    assert_eq!(node_audit.argv, vec!["npm", "audit", "--json"]);
    assert!(!node_audit.cache);
    assert!(node_audit.sandbox);
    assert_eq!(node_audit.network, "none");

    let single = tempfile::tempdir().expect("temp dir");
    write_file(
        single.path(),
        "Forge.toml",
        "[workspace]\nname = \"single\"\n[package]\nname = \"single-root\"\n",
    );
    write_file(
        single.path(),
        "rust-toolchain.toml",
        "[toolchain]\nchannel = \"1.90.0\"\n",
    );
    let ws = load_workspace(single.path()).expect("single workspace");
    assert_eq!(ws.packages.len(), 1);
    assert_eq!(ws.packages[0].kind, "generic");
    assert_eq!(ws.tools.get("rust").map(String::as_str), Some("1.90.0"));

    let bad_config = tempfile::tempdir().expect("temp dir");
    write_file(bad_config.path(), "Forge.toml", "not toml = [");
    assert!(matches!(
        load_workspace(bad_config.path()),
        Err(PolyForgeError::InvalidConfig(_))
    ));
    let bad_utf8 = tempfile::tempdir().expect("temp dir");
    fs::write(bad_utf8.path().join("Forge.toml"), [0xff, 0xfe]).expect("write");
    assert!(matches!(
        load_workspace(bad_utf8.path()),
        Err(PolyForgeError::InvalidConfig(_))
    ));
    let missing = bad_config.path().join("missing");
    assert!(matches!(
        load_workspace(&missing),
        Err(PolyForgeError::Io { .. })
    ));
    let file_root = tempfile::tempdir().expect("temp dir");
    write_file(file_root.path(), "not-a-dir.txt", "x");
    assert!(matches!(
        load_workspace(&file_root.path().join("not-a-dir.txt")),
        Err(PolyForgeError::Workspace(_))
    ));
    let manual_bad = tempfile::tempdir().expect("temp dir");
    write_file(
        manual_bad.path(),
        "Forge.toml",
        "[workspace]\nname = \"manual\"\n[package]\nname = \"pkg\"\n[dependencies]\nmissing = [\"other\"]\n\"pkg\" = [\"ghost\"]\n",
    );
    let bad_ws = load_workspace(manual_bad.path()).expect("bad manual");
    assert!(bad_ws
        .diagnostics
        .iter()
        .any(|d| d.code == "polyforge.dependency.unknown_source"));
    assert!(bad_ws
        .diagnostics
        .iter()
        .any(|d| d.code == "polyforge.dependency.unknown_target"));
    let text = render_lockfile(&build_lockfile(&bad_ws)).expect("render bad lock");
    assert!(verify_lockfile(&bad_ws, &text).expect("verify").0);
}

#[test]
fn worker_profile_generation_and_cache_keys_are_deterministic() {
    let root = fixture_path("polyforge-polyglot");
    let workspace = load_workspace(&root).expect("workspace loads");
    let build_task = workspace
        .tasks
        .iter()
        .find(|task| task.id == "//crates/api:build")
        .expect("api build");
    assert_eq!(build_task.argv, vec!["cargo", "build", "-p", "api-server"]);
    let id = pcara_polyforge::worker_command_id("//crates/api:build");
    assert!(id.starts_with("pf-"));
    assert_eq!(id.len(), 19);
    assert_eq!(id, pcara_polyforge::worker_command_id("//crates/api:build"));
    let spec = pcara_polyforge::WorkerProfileSpec {
        name: Some("PolyForge Demo".to_string()),
        runtime_version: "release-20261222.0".to_string(),
        runtime_sha256: Some("c".repeat(64)),
        rootfs_sha256: "a".repeat(64),
        archive_format: "tar".to_string(),
        sbom_sha256: "b".repeat(64),
        reviewer: "owner".to_string(),
        review_date: "2026-12-24".to_string(),
        toolchain: Vec::new(),
        env: std::collections::BTreeMap::new(),
    };
    let profile = pcara_polyforge::build_worker_profile_document(
        &workspace,
        "build",
        Some("crates/api"),
        &spec,
    )
    .expect("profile document");
    assert_eq!(profile["profile_version"], "1.0.0");
    assert_eq!(profile["name"], "polyforge-demo");
    assert_eq!(profile["backend"]["runtime_sha256"], "c".repeat(64));
    assert_eq!(profile["network"], "none");
    assert_eq!(profile["outputs"], serde_json::json!([]));
    assert_eq!(profile["limits"]["wall_seconds"], 900);
    let commands = profile["commands"].as_array().expect("commands");
    assert_eq!(commands.len(), 2);
    assert_eq!(
        commands[0]["id"],
        pcara_polyforge::worker_command_id("//crates/core:build")
    );
    assert_eq!(
        commands[0]["argv"],
        serde_json::json!(["cargo", "build", "-p", "core-lib"])
    );
    assert!(matches!(
        pcara_polyforge::build_worker_profile_document(&workspace, "audit-static", None, &spec),
        Err(PolyForgeError::Workspace(_))
    ));
    let mut bad_spec = spec.clone();
    bad_spec.archive_format = "zip".to_string();
    assert!(matches!(
        pcara_polyforge::build_worker_profile_document(&workspace, "build", None, &bad_spec),
        Err(PolyForgeError::InvalidConfig(_))
    ));

    let cache = pcara_polyforge::cache_key_document(&workspace, "build", Some("crates/api"))
        .expect("cache keys");
    assert_eq!(cache["schema_version"], "polyforge.cache.v1");
    let entries = cache["entries"].as_array().expect("entries");
    assert_eq!(entries.len(), 2);
    assert!(entries[0]["cache_key"]
        .as_str()
        .is_some_and(|key| key.starts_with("sha256:")));

    let temp = tempfile::tempdir().expect("temp dir");
    write_file(
        temp.path(),
        "Forge.toml",
        "[workspace]\nname = \"cache-demo\"\n[tasks.check]\nargv = [\"echo\", \"check\"]\ninputs = [\"src/*.txt\", \"**/*.py\"]\ncache = true\n",
    );
    write_file(
        temp.path(),
        "Cargo.toml",
        "[package]\nname = \"cache-core\"\nversion = \"0.1.0\"\n",
    );
    write_file(temp.path(), "src/a.txt", "one");
    write_file(temp.path(), "src/b.md", "ignored");
    write_file(temp.path(), "pkg/c.py", "print(1)");
    let ws = load_workspace(temp.path()).expect("cache workspace");
    let check = ws
        .tasks
        .iter()
        .find(|task| task.id == "//root:check")
        .expect("check task");
    assert_eq!(check.command, "echo check");
    assert_eq!(check.argv, vec!["echo", "check"]);
    let first = pcara_polyforge::cache_key_document(&ws, "check", None).expect("cache first");
    let second = pcara_polyforge::cache_key_document(&ws, "check", None).expect("cache second");
    assert_eq!(
        first["entries"][0]["cache_key"],
        second["entries"][0]["cache_key"]
    );
    assert_eq!(first["entries"][0]["components"]["input_file_count"], 2);
    write_file(temp.path(), "src/a.txt", "two");
    let ws_changed = load_workspace(temp.path()).expect("changed workspace");
    let third =
        pcara_polyforge::cache_key_document(&ws_changed, "check", None).expect("cache third");
    assert_ne!(
        first["entries"][0]["cache_key"],
        third["entries"][0]["cache_key"]
    );
    assert!(glob_matches("*.py", "c.py"));
    assert!(!glob_matches("*.py", "c.txt"));
}

fn prefixed_sha256(bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
}

#[test]
fn analyzer_presets_are_passive_explicit_argv_tasks() {
    let presets = analyzer_presets();
    assert_eq!(presets.len(), 4);
    let ids: Vec<&str> = presets.iter().map(|preset| preset.id).collect();
    assert_eq!(
        ids,
        vec![
            "rust-cargo-audit",
            "node-npm-audit",
            "python-pip-audit",
            "go-govulncheck"
        ]
    );
    assert_eq!(presets[0].command(), "cargo audit");
    assert_eq!(presets[1].argv, vec!["npm", "audit", "--json"]);
    assert!(presets.iter().all(|preset| preset.task_name == "audit"));
    assert!(presets.iter().all(|preset| !preset.cache));
    assert!(presets.iter().all(|preset| preset.network == "none"));

    let root = fixture_path("polyforge-polyglot");
    let workspace = load_workspace(&root).expect("workspace loads");
    for (task_id, expected) in [
        ("//crates/core:audit", vec!["cargo", "audit"]),
        ("//apps/web:audit", vec!["npm", "audit", "--json"]),
        ("//services/worker:audit", vec!["pip-audit"]),
        ("//tools/cli:audit", vec!["govulncheck", "./..."]),
    ] {
        let task = workspace
            .tasks
            .iter()
            .find(|task| task.id == task_id)
            .unwrap_or_else(|| panic!("missing {task_id}"));
        assert_eq!(task.argv, expected);
        assert_eq!(task.command, expected.join(" "));
        assert!(task.sandbox);
        assert_eq!(task.network, "none");
        assert!(!task.cache);
        assert!(task.outputs.is_empty());
    }

    let temp = tempfile::tempdir().expect("temp dir");
    write_file(
        temp.path(),
        "Forge.toml",
        "[workspace]\nname = \"audit-override\"\n[package]\nname = \"pkg\"\n[tasks.audit]\ncmd = \"custom-audit --json\"\n",
    );
    write_file(
        temp.path(),
        "Cargo.toml",
        "[package]\nname = \"audit-core\"\nversion = \"0.1.0\"\n",
    );
    let ws = load_workspace(temp.path()).expect("override workspace");
    let audit = ws
        .tasks
        .iter()
        .find(|task| task.id == "//root:audit")
        .expect("audit override");
    assert_eq!(audit.command, "custom-audit --json");
    assert!(audit.argv.is_empty());
    let spec = pcara_polyforge::WorkerProfileSpec {
        name: None,
        runtime_version: "release-20261222.0".to_string(),
        runtime_sha256: None,
        rootfs_sha256: "a".repeat(64),
        archive_format: "tar".to_string(),
        sbom_sha256: "b".repeat(64),
        reviewer: "owner".to_string(),
        review_date: "2026-12-24".to_string(),
        toolchain: Vec::new(),
        env: std::collections::BTreeMap::new(),
    };
    assert!(matches!(
        pcara_polyforge::build_worker_profile_document(&ws, "audit", None, &spec),
        Err(PolyForgeError::Workspace(_))
    ));
}

#[test]
fn local_cache_round_trip_explains_corruption_stats_and_clean() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path();
    write_file(
        root,
        "Forge.toml",
        "[workspace]\nname = \"cache-root\"\n[cache]\nenabled = true\npath = \".polyforge/cache\"\nmode = \"local\"\n[package]\nname = \"cache-root\"\n[tasks.check]\ndescription = \"Produce a report\"\nargv = [\"tool\", \"check\"]\ninputs = [\"src/**\"]\noutputs = [\"dist/report.json\", \"dist/log.txt\"]\ncache = true\n",
    );
    write_file(root, "src/a.txt", "one");
    let workspace = load_workspace(root).expect("workspace");
    let task = workspace
        .tasks
        .iter()
        .find(|task| task.id == "//root:check")
        .expect("check task");
    assert!(task.cache);
    assert_eq!(task.outputs, vec!["dist/report.json", "dist/log.txt"]);

    let spec = pcara_polyforge::WorkerProfileSpec {
        name: None,
        runtime_version: "release-20261222.0".to_string(),
        runtime_sha256: None,
        rootfs_sha256: "a".repeat(64),
        archive_format: "tar".to_string(),
        sbom_sha256: "b".repeat(64),
        reviewer: "owner".to_string(),
        review_date: "2026-12-24".to_string(),
        toolchain: Vec::new(),
        env: std::collections::BTreeMap::new(),
    };
    let profile = pcara_polyforge::build_worker_profile_document(&workspace, "check", None, &spec)
        .expect("profile");
    let outputs = profile["outputs"].as_array().expect("profile outputs");
    assert_eq!(outputs.len(), 2);
    assert_eq!(outputs[0]["path"], "dist/log.txt");
    assert_eq!(outputs[1]["path"], "dist/report.json");
    let profile_digest = format!("sha256:{}", "a".repeat(64));
    let material =
        cache_key_material(&workspace, task, Some(&profile_digest)).expect("cache material");
    assert_eq!(
        material.components["profile_digest"],
        serde_json::json!(profile_digest)
    );
    let plain = cache_key_material(&workspace, task, None).expect("plain material");
    assert_ne!(material.cache_key, plain.cache_key);
    assert_eq!(material.inputs.len(), 1);
    assert_eq!(material.inputs[0].path, "src/a.txt");
    assert_eq!(
        cache_lookup(
            &workspace,
            &task.id,
            &material.cache_key,
            Some(&profile_digest)
        )
        .expect("lookup"),
        CacheLookup::Miss
    );

    let source = root.join("worker-outputs");
    write_file(&source, "dist/report.json", "{\"ok\":true}");
    write_file(&source, "dist/log.txt", "log line");
    let artifacts = vec![
        CacheOutputArtifact {
            path: "dist/report.json".to_string(),
            sha256: prefixed_sha256(b"{\"ok\":true}"),
            bytes: 11,
        },
        CacheOutputArtifact {
            path: "dist/log.txt".to_string(),
            sha256: prefixed_sha256(b"log line"),
            bytes: 8,
        },
    ];
    assert!(matches!(
        store_cache_entry(
            &workspace,
            task,
            &material,
            Some(&profile_digest),
            &source,
            &artifacts[..1],
        ),
        Err(PolyForgeError::Workspace(_))
    ));
    let entry = store_cache_entry(
        &workspace,
        task,
        &material,
        Some(&profile_digest),
        &source,
        &artifacts,
    )
    .expect("store cache");
    assert_eq!(entry.schema_version, CACHE_ENTRY_VERSION);
    assert_eq!(entry.outputs.len(), 2);
    assert_eq!(entry.outputs[0].path, "dist/log.txt");
    let lookup = cache_lookup(
        &workspace,
        &task.id,
        &material.cache_key,
        Some(&profile_digest),
    )
    .expect("lookup hit");
    assert!(matches!(lookup, CacheLookup::Hit(_)));

    let stats = cache_stats(&workspace).expect("stats");
    assert_eq!(stats["schema_version"], CACHE_STATS_VERSION);
    assert_eq!(stats["entry_count"], 1);
    assert!(stats["total_bytes"].as_u64().unwrap_or(0) > 0);
    assert_eq!(stats["entries"][0]["task_id"], "//root:check");

    let destination = root.join("restored");
    restore_cache_entry(&workspace, &entry, &destination).expect("restore");
    assert_eq!(
        fs::read_to_string(destination.join("dist/report.json")).expect("restored report"),
        "{\"ok\":true}"
    );
    write_file(&destination, "dist/report.json", "stale");
    restore_cache_entry(&workspace, &entry, &destination).expect("restore replace");
    assert_eq!(
        fs::read_to_string(destination.join("dist/report.json")).expect("restored report"),
        "{\"ok\":true}"
    );

    let hit = explain_cache_document(&workspace, "//root:check", None, Some(&profile_digest))
        .expect("explain hit");
    assert_eq!(hit["schema_version"], CACHE_EXPLAIN_VERSION);
    assert_eq!(hit["status"], "hit");
    assert!(hit["unchanged_components"]
        .as_array()
        .expect("components")
        .iter()
        .any(|item| item == "inputs"));

    let cache_blob = root
        .join(".polyforge/cache/tasks")
        .join(material.cache_key.strip_prefix("sha256:").expect("hex key"))
        .join("outputs/dist/report.json");
    fs::write(&cache_blob, "tampered").expect("corrupt blob");
    let corrupt = cache_lookup(
        &workspace,
        &task.id,
        &material.cache_key,
        Some(&profile_digest),
    )
    .expect("lookup corrupt");
    assert!(matches!(corrupt, CacheLookup::Corrupt(_)));
    let corrupt_explain =
        explain_cache_document(&workspace, "//root:check", None, Some(&profile_digest))
            .expect("explain corrupt");
    assert_eq!(corrupt_explain["status"], "miss");
    assert!(corrupt_explain["reason"]
        .as_str()
        .unwrap_or_default()
        .contains("corrupt"));
    assert!(restore_cache_entry(&workspace, &entry, &destination).is_err());
    let repaired = store_cache_entry(
        &workspace,
        task,
        &material,
        Some(&profile_digest),
        &source,
        &artifacts,
    )
    .expect("repair cache");
    assert_eq!(repaired.cache_key, material.cache_key);

    write_file(root, "src/a.txt", "two");
    let changed_ws = load_workspace(root).expect("changed workspace");
    let changed_task = changed_ws
        .tasks
        .iter()
        .find(|task| task.id == "//root:check")
        .expect("changed task");
    let changed_material =
        cache_key_material(&changed_ws, changed_task, Some(&profile_digest)).expect("changed key");
    assert_ne!(changed_material.cache_key, material.cache_key);
    let miss = explain_cache_document(&changed_ws, "//root:check", None, Some(&profile_digest))
        .expect("explain miss");
    assert_eq!(miss["status"], "miss");
    assert!(miss["changed_components"]
        .as_array()
        .expect("changed components")
        .iter()
        .any(|item| item == "inputs"));
    assert!(miss["unchanged_components"]
        .as_array()
        .expect("unchanged components")
        .iter()
        .any(|item| item == "tools"));
    assert!(miss["changed_inputs"]
        .as_array()
        .expect("changed inputs")
        .iter()
        .any(|item| item["path"] == "src/a.txt" && item["kind"] == "modified"));
    store_cache_entry(
        &changed_ws,
        changed_task,
        &changed_material,
        Some(&profile_digest),
        &source,
        &artifacts,
    )
    .expect("store second");
    let second_stats = cache_stats(&changed_ws).expect("second stats");
    assert_eq!(second_stats["entry_count"], 2);
    let ambiguous = explain_cache_document(&changed_ws, "check", None, Some(&profile_digest))
        .expect("unique name resolves");
    assert_eq!(ambiguous["status"], "hit");
    assert!(matches!(
        explain_cache_document(&changed_ws, "missing", None, None),
        Err(PolyForgeError::NotFound(_))
    ));

    let cleaned = cache_clean(&changed_ws).expect("clean");
    assert_eq!(cleaned["removed"], true);
    assert!(cleaned["freed_bytes"].as_u64().unwrap_or(0) > 0);
    assert_eq!(
        cache_stats(&changed_ws).expect("stats empty")["entry_count"],
        0
    );
    assert_eq!(
        cache_lookup(
            &changed_ws,
            &task.id,
            &material.cache_key,
            Some(&profile_digest)
        )
        .expect("lookup after clean"),
        CacheLookup::Miss
    );
    assert_eq!(
        cache_clean(&changed_ws).expect("clean twice")["removed"],
        false
    );

    let disabled = tempfile::tempdir().expect("disabled dir");
    write_file(
        disabled.path(),
        "Forge.toml",
        "[workspace]\nname = \"disabled\"\n[cache]\nenabled = false\n[package]\nname = \"pkg\"\n[tasks.check]\nargv = [\"tool\"]\noutputs = [\"out.txt\"]\n",
    );
    let disabled_ws = load_workspace(disabled.path()).expect("disabled workspace");
    let disabled_explain =
        explain_cache_document(&disabled_ws, "//root:check", None, None).expect("disabled explain");
    assert_eq!(disabled_explain["status"], "disabled");
    write_file(
        disabled.path(),
        "Forge.toml",
        "[workspace]\nname = \"no-outputs\"\n[package]\nname = \"pkg\"\n[tasks.check]\nargv = [\"tool\"]\n",
    );
    let no_outputs_ws = load_workspace(disabled.path()).expect("no-outputs workspace");
    let no_outputs =
        explain_cache_document(&no_outputs_ws, "//root:check", None, None).expect("uncacheable");
    assert_eq!(no_outputs["status"], "uncacheable");

    for bad_cache in [
        "[cache]\npath = \"../escape\"\n",
        "[cache]\npath = \".\"\n",
        "[cache]\npath = \"C:/abs\"\n",
        "[cache]\nmode = \"remote\"\n",
        "[cache.remote]\nurl = \"ftp://127.0.0.1\"\n",
        "[cache.remote]\nurl = \"http://user:pass@127.0.0.1\"\n",
        "[cache.remote]\nurl = \"http://127.0.0.1\"\ntoken_env = \"BAD-NAME\"\n",
        "[cache.remote]\nurl = \"http://127.0.0.1\"\ntimeout_seconds = 0\n",
        "[cache.remote]\npull = true\n",
    ] {
        let bad = tempfile::tempdir().expect("bad cache dir");
        write_file(
            bad.path(),
            "Forge.toml",
            &format!("[workspace]\nname = \"bad-cache\"\n{bad_cache}"),
        );
        assert!(matches!(
            load_workspace(bad.path()),
            Err(PolyForgeError::InvalidConfig(_))
        ));
    }
    let fixture_ws = load_workspace(&fixture_path("polyforge-polyglot")).expect("fixture");
    let fixture_build = fixture_ws
        .tasks
        .iter()
        .find(|task| task.id == "//crates/api:build")
        .expect("fixture build");
    assert!(store_cache_entry(
        &fixture_ws,
        fixture_build,
        &cache_key_material(&fixture_ws, fixture_build, None).expect("fixture material"),
        None,
        &source,
        &[],
    )
    .is_err());
    assert!(explain_cache_document(&fixture_ws, "build", None, None).is_err());
    assert!(
        explain_cache_document(&fixture_ws, "build", Some("crates/api"), None)
            .expect("package filter")["status"]
            == "uncacheable"
    );
    assert_eq!(
        cache_key_document(&fixture_ws, "build", Some("crates/api")).expect("keys")["entries"]
            .as_array()
            .map(Vec::len),
        Some(2)
    );
}

#[test]
fn remote_http_cache_round_trip_auth_eviction_and_tamper() {
    let temp = tempfile::tempdir().expect("temp dir");
    let server_root = temp.path().join("server");
    let token_env = format!("POLYFORGE_REMOTE_TEST_TOKEN_{}", std::process::id());
    let token = "remote-test-token";
    std::env::set_var(&token_env, token);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind server");
    let address = listener.local_addr().expect("server address");
    let mut options = CacheServerOptions::new(server_root.clone(), token.to_string());
    options.max_entries = 2;
    options.max_total_bytes = 1024 * 1024;
    let _server = thread::spawn(move || {
        let _ = serve_cache_http(listener, options);
    });

    let workspace_root = temp.path().join("ws");
    fs::create_dir_all(workspace_root.join("src")).expect("workspace dirs");
    let config = format!(
        "[workspace]\nname = \"remote-demo\"\n[cache]\nenabled = true\npath = \".polyforge/cache\"\nmode = \"local\"\n[cache.remote]\nurl = \"http://{address}/\"\ntoken_env = \"{token_env}\"\npull = true\npush = true\ntimeout_seconds = 5\n[package]\nname = \"remote-root\"\n[tasks.make]\nargv = [\"tool\", \"make\"]\ninputs = [\"src/**\"]\noutputs = [\"dist/result.txt\"]\ncache = true\n"
    );
    write_file(&workspace_root, "Forge.toml", &config);
    write_file(&workspace_root, "src/a.txt", "one");
    let workspace = load_workspace(&workspace_root).expect("workspace");
    assert!(remote_cache_configured(&workspace));
    assert!(remote_cache_pull_enabled(&workspace));
    assert!(remote_cache_push_enabled(&workspace));
    let profile_digest = format!("sha256:{}", "a".repeat(64));
    let source = temp.path().join("source-one");
    write_file(&source, "dist/result.txt", "build-one");

    let task = workspace
        .tasks
        .iter()
        .find(|task| task.id == "//root:make")
        .expect("make task");
    let material =
        cache_key_material(&workspace, task, Some(&profile_digest)).expect("material one");
    let artifact = CacheOutputArtifact {
        path: "dist/result.txt".to_string(),
        sha256: prefixed_sha256(b"build-one"),
        bytes: 9,
    };
    let entry = store_cache_entry(
        &workspace,
        task,
        &material,
        Some(&profile_digest),
        &source,
        std::slice::from_ref(&artifact),
    )
    .expect("store local one");
    assert!(push_remote_cache_entry(&workspace, &entry).expect("push one"));

    cache_clean(&workspace).expect("clean local");
    assert_eq!(
        cache_lookup(
            &workspace,
            &task.id,
            &material.cache_key,
            Some(&profile_digest)
        )
        .expect("local miss"),
        CacheLookup::Miss
    );
    let pulled = pull_remote_cache_entry(&workspace, task, &material, Some(&profile_digest))
        .expect("pull one")
        .expect("remote hit");
    assert_eq!(pulled.cache_key, material.cache_key);
    assert!(matches!(
        cache_lookup(
            &workspace,
            &task.id,
            &material.cache_key,
            Some(&profile_digest)
        )
        .expect("local hit after pull"),
        CacheLookup::Hit(_)
    ));
    let restored = temp.path().join("restored-remote");
    restore_cache_entry(&workspace, &pulled, &restored).expect("restore pulled");
    assert_eq!(
        fs::read_to_string(restored.join("dist/result.txt")).expect("restored file"),
        "build-one"
    );

    cache_clean(&workspace).expect("clean for auth test");
    std::env::set_var(&token_env, "wrong-token");
    let unauthorized = pull_remote_cache_entry(&workspace, task, &material, Some(&profile_digest))
        .expect_err("wrong token rejected");
    assert!(unauthorized.to_string().contains("401"), "{unauthorized}");
    std::env::set_var(&token_env, "another-wrong-token");
    std::env::remove_var(&token_env);
    let missing_token = pull_remote_cache_entry(&workspace, task, &material, Some(&profile_digest))
        .expect_err("missing token rejected");
    assert!(missing_token.to_string().contains(token_env.as_str()));
    std::env::set_var(&token_env, token);

    let key_hex = material
        .cache_key
        .strip_prefix("sha256:")
        .expect("sha256 key");
    let server_blob = server_root
        .join("tasks")
        .join(key_hex)
        .join("outputs/dist/result.txt");
    fs::write(&server_blob, "tampered!").expect("tamper server blob");
    let tampered = pull_remote_cache_entry(&workspace, task, &material, Some(&profile_digest))
        .expect_err("tampered remote output rejected");
    assert!(tampered.to_string().contains("verification"), "{tampered}");
    assert_eq!(
        cache_lookup(
            &workspace,
            &task.id,
            &material.cache_key,
            Some(&profile_digest)
        )
        .expect("local stays miss"),
        CacheLookup::Miss
    );
    fs::write(&server_blob, "build-one").expect("restore server blob");

    write_file(&workspace_root, "src/a.txt", "two");
    let ws2 = load_workspace(&workspace_root).expect("workspace two");
    let task2 = ws2
        .tasks
        .iter()
        .find(|task| task.id == "//root:make")
        .expect("make task two");
    let material2 = cache_key_material(&ws2, task2, Some(&profile_digest)).expect("material two");
    let source2 = temp.path().join("source-two");
    write_file(&source2, "dist/result.txt", "build-two");
    let artifact2 = CacheOutputArtifact {
        path: "dist/result.txt".to_string(),
        sha256: prefixed_sha256(b"build-two"),
        bytes: 9,
    };
    let entry2 = store_cache_entry(
        &ws2,
        task2,
        &material2,
        Some(&profile_digest),
        &source2,
        std::slice::from_ref(&artifact2),
    )
    .expect("store local two");
    std::thread::sleep(Duration::from_millis(40));
    assert!(push_remote_cache_entry(&ws2, &entry2).expect("push two"));

    write_file(&workspace_root, "src/a.txt", "three");
    let ws3 = load_workspace(&workspace_root).expect("workspace three");
    let task3 = ws3
        .tasks
        .iter()
        .find(|task| task.id == "//root:make")
        .expect("make task three");
    let material3 = cache_key_material(&ws3, task3, Some(&profile_digest)).expect("material three");
    let source3 = temp.path().join("source-three");
    write_file(&source3, "dist/result.txt", "build-3!!");
    let artifact3 = CacheOutputArtifact {
        path: "dist/result.txt".to_string(),
        sha256: prefixed_sha256(b"build-3!!"),
        bytes: 9,
    };
    let entry3 = store_cache_entry(
        &ws3,
        task3,
        &material3,
        Some(&profile_digest),
        &source3,
        std::slice::from_ref(&artifact3),
    )
    .expect("store local three");
    std::thread::sleep(Duration::from_millis(40));
    assert!(push_remote_cache_entry(&ws3, &entry3).expect("push three"));

    cache_clean(&ws2).expect("clean for eviction check");
    let evicted = pull_remote_cache_entry(&workspace, task, &material, Some(&profile_digest))
        .expect("pull evicted");
    assert!(evicted.is_none(), "oldest entry should be evicted");
    let kept = pull_remote_cache_entry(&ws2, task2, &material2, Some(&profile_digest))
        .expect("pull kept")
        .expect("second entry remains");
    assert_eq!(kept.cache_key, material2.cache_key);
    let latest = pull_remote_cache_entry(&ws3, task3, &material3, Some(&profile_digest))
        .expect("pull latest")
        .expect("latest remains");
    assert_eq!(latest.cache_key, material3.cache_key);

    let raw_request = |request: &str| -> String {
        let mut stream = TcpStream::connect(address).expect("connect raw");
        stream.write_all(request.as_bytes()).expect("write raw");
        let mut response = String::new();
        stream.read_to_string(&mut response).expect("read raw");
        response
    };
    let unauthorized = raw_request(&format!(
        "GET /v1/cache/tasks/{key_hex}/entry.json HTTP/1.1\r\nHost: test\r\n\r\n"
    ));
    assert!(unauthorized.starts_with("HTTP/1.1 401"), "{unauthorized}");
    let traversal = raw_request(&format!(
        "GET /v1/cache/tasks/{key_hex}/outputs/../entry.json HTTP/1.1\r\nHost: test\r\nAuthorization: Bearer {token}\r\n\r\n"
    ));
    assert!(traversal.starts_with("HTTP/1.1 400"), "{traversal}");
    let wrong_method = raw_request(&format!(
        "DELETE /v1/cache/tasks/{key_hex}/entry.json HTTP/1.1\r\nHost: test\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\n\r\n"
    ));
    assert!(wrong_method.starts_with("HTTP/1.1 405"), "{wrong_method}");
    let oversized_header = raw_request(&format!(
        "GET / HTTP/1.1\r\nHost: test\r\nX-Pad: {}\r\n\r\n",
        "a".repeat(17_000)
    ));
    assert!(
        oversized_header.starts_with("HTTP/1.1 431"),
        "{oversized_header}"
    );

    std::env::remove_var(&token_env);
}

#[test]
fn supply_reports_policy_and_analyzer_normalization() {
    let root = fixture_path("polyforge-supply-basic");
    let workspace = load_workspace(&root).expect("supply workspace loads");
    let recorded = load_recorded_supply_chain(&root.join("recorded.json")).expect("recorded input");
    assert_eq!(
        recorded.schema_version,
        RECORDED_SUPPLY_CHAIN_SCHEMA_VERSION
    );

    let licenses = license_report_document(&workspace, Some(&recorded)).expect("license report");
    assert_eq!(licenses["schema_version"], LICENSE_SCHEMA_VERSION);
    assert_eq!(licenses["component_count"], 10);
    assert_eq!(licenses["first_party_count"], 4);
    assert_eq!(licenses["dependency_count"], 6);
    assert_eq!(licenses["unknown_license_count"], 2);
    assert_eq!(licenses["license_counts"]["GPL-3.0"], 2);
    let components = licenses["components"].as_array().expect("components");
    assert!(components.iter().any(|component| {
        component["name"] == "serde"
            && component["resolved_from_recorded"] == true
            && component["license"] == "MIT OR Apache-2.0"
    }));
    assert!(components
        .iter()
        .any(|component| { component["name"] == "core-lib" && component["first_party"] == true }));

    let sbom = sbom_cyclonedx_document(&workspace, Some(&recorded)).expect("sbom");
    assert_eq!(sbom["bomFormat"], "CycloneDX");
    assert_eq!(sbom["specVersion"], SBOM_SPEC_VERSION);
    assert!(sbom["serialNumber"]
        .as_str()
        .is_some_and(|serial| serial.starts_with("urn:uuid:")));
    assert_eq!(sbom["components"].as_array().map(Vec::len), Some(10));
    let dependency_entries = sbom["dependencies"].as_array().expect("dependencies");
    assert!(dependency_entries.len() >= 4);
    assert!(dependency_entries.iter().any(|entry| {
        entry["ref"] == "pkg:polyforge/cargo/core-lib@0.1.0"
            && entry["dependsOn"]
                .as_array()
                .is_some_and(|deps| deps.iter().any(|dep| dep == "pkg:polyforge/cargo/serde@1"))
    }));
    assert_eq!(
        sbom,
        sbom_cyclonedx_document(&workspace, Some(&recorded)).expect("deterministic sbom")
    );

    let policy = policy_check_document(&workspace, Some(&recorded), &[]).expect("policy");
    assert_eq!(policy["schema_version"], POLICY_SCHEMA_VERSION);
    assert_eq!(policy["passed"], false);
    assert_eq!(
        policy["missing_lockfile_ecosystems"],
        serde_json::json!(["golang"])
    );
    assert_eq!(policy["vulnerability_count"], 2);
    let diagnostics = policy["diagnostics"].as_array().expect("diagnostics");
    let codes: Vec<&str> = diagnostics
        .iter()
        .filter_map(|diagnostic| diagnostic["code"].as_str())
        .collect();
    for expected in [
        "PF-LICENSE-001",
        "PF-LICENSE-002",
        "PF-LICENSE-003",
        "PF-LOCK-001",
        "PF-SCRIPT-001",
        "PF-VULN-001",
    ] {
        assert!(codes.contains(&expected), "missing {expected}");
    }
    assert!(diagnostics.iter().any(|diagnostic| {
        diagnostic["code"] == "PF-VULN-001"
            && diagnostic["severity"] == "error"
            && diagnostic["primary"]["package"] == "serde"
    }));
    assert!(diagnostics.iter().any(|diagnostic| {
        diagnostic["code"] == "PF-VULN-001"
            && diagnostic["severity"] == "warning"
            && diagnostic["primary"]["package"] == "left-pad"
    }));
    assert!(!diagnostics.iter().any(|diagnostic| {
        diagnostic["code"] == "PF-LICENSE-002" && diagnostic["primary"]["package"] == "tools/cli"
    }));

    let audit_files = [
        ("cargo-audit", "RUSTSEC-2026-0001", "high", "error"),
        ("npm-audit", "npm:1234", "medium", "warning"),
        ("pip-audit", "GHSA-2026-0003", "low", "warning"),
        ("govulncheck", "GO-2026-0004", "unknown", "info"),
    ];
    for (tool, id, severity, diagnostic_severity) in audit_files {
        let bytes = fs::read(root.join("analyzer-output").join(format!("{tool}.json")))
            .expect("analyzer fixture");
        let report = normalize_analyzer_output(tool, &bytes).expect("normalize");
        assert_eq!(report["schema_version"], AUDIT_SCHEMA_VERSION);
        assert_eq!(report["tool"], tool);
        assert_eq!(report["counts"]["total"], 1);
        assert_eq!(report["vulnerabilities"][0]["id"], id);
        assert_eq!(report["vulnerabilities"][0]["severity"], severity);
        assert_eq!(report["diagnostics"][0]["severity"], diagnostic_severity);
        assert_eq!(report["diagnostics"][0]["code"], "PF-VULN-001");
    }
    let cargo_report = normalize_analyzer_output(
        "cargo-audit",
        &fs::read(root.join("analyzer-output/cargo-audit.json")).expect("cargo audit fixture"),
    )
    .expect("cargo audit normalize");
    assert_eq!(
        cargo_report["vulnerabilities"][0]["fixed_versions"],
        serde_json::json!(["1.0.201"])
    );
    assert!(normalize_analyzer_output("cargo-audit", b"{not json").is_err());
    assert!(normalize_analyzer_output("unknown-tool", b"{}").is_err());

    let bad_schema = parse_recorded_supply_chain(
        br#"{"schema_version":"wrong","dependencies":[],"vulnerabilities":[]}"#,
    );
    assert!(matches!(
        bad_schema,
        Err(PolyForgeError::InvalidRecorded(_))
    ));
    let empty_name = parse_recorded_supply_chain(
        br#"{"schema_version":"polyforge.recorded.v1","dependencies":[{"ecosystem":"cargo","name":" "}]}"#,
    );
    assert!(matches!(
        empty_name,
        Err(PolyForgeError::InvalidRecorded(_))
    ));

    let warn_dir = tempfile::tempdir().expect("warn dir");
    write_file(
        warn_dir.path(),
        "Forge.toml",
        "[workspace]\nname = \"warn-policy\"\n[policy]\nlicense_policy = \"warn\"\nsecurity_policy = \"warn\"\n[policy.licenses]\ndeny = [\"GPL-3.0\"]\n[policy.vulnerabilities]\nfail_on = \"high\"\nwarn_on = \"medium\"\n[package]\nname = \"pkg\"\n",
    );
    let warn_ws = load_workspace(warn_dir.path()).expect("warn workspace");
    let warn_recorded = parse_recorded_supply_chain(
        br#"{"schema_version":"polyforge.recorded.v1","dependencies":[{"ecosystem":"cargo","name":"dep","version":"1","license":"GPL-3.0"}],"vulnerabilities":[{"id":"ADV-1","package":"dep","version":"1","severity":"high"}]}"#,
    )
    .expect("warn recorded");
    let warn_policy =
        policy_check_document(&warn_ws, Some(&warn_recorded), &[]).expect("warn policy");
    assert_eq!(warn_policy["passed"], true);
    assert_eq!(warn_policy["error_count"], 0);
    assert!(warn_policy["warning_count"].as_u64().unwrap_or(0) >= 2);

    write_file(
        warn_dir.path(),
        "Forge.toml",
        "[workspace]\nname = \"warn-policy\"\n[policy]\nlicense_policy = \"warn\"\nsecurity_policy = \"warn\"\n[package]\nname = \"pkg\"\n",
    );
    let policy_ws = load_workspace(warn_dir.path()).expect("policy workspace");
    let lock_text = render_lockfile(&build_lockfile(&policy_ws)).expect("lock render");
    assert!(lock_text.contains("policy_hash"));
    let (valid, _) = verify_lockfile(&policy_ws, &lock_text).expect("verify lock");
    assert!(valid);
    write_file(
        warn_dir.path(),
        "Forge.toml",
        "[workspace]\nname = \"warn-policy\"\n[policy]\nlicense_policy = \"error\"\nsecurity_policy = \"warn\"\n[package]\nname = \"pkg\"\n",
    );
    let forced_ws = load_workspace(warn_dir.path()).expect("forced workspace");
    let (valid, differences) = verify_lockfile(&forced_ws, &lock_text).expect("verify drift");
    assert!(!valid);
    assert!(differences
        .iter()
        .any(|difference| difference.contains("policy configuration hash changed")));
}

#[test]
fn manifest_plugins_diagnostics_and_summary() {
    let root = fixture_path("polyforge-plugin");
    let workspace = load_workspace(&root).expect("plugin workspace");
    let package_ids: Vec<&str> = workspace.packages.iter().map(|p| p.id.as_str()).collect();
    assert_eq!(package_ids, vec!["root", "native"]);
    assert!(workspace
        .packages
        .iter()
        .all(|package| package.kind == "plugin:cmake"));
    let configure = workspace
        .tasks
        .iter()
        .find(|task| task.id == "//root:configure")
        .expect("configure task");
    assert_eq!(configure.argv, vec!["cmake", "-S", ".", "-B", "build"]);
    assert_eq!(configure.command, "cmake -S . -B build");
    let build = workspace
        .tasks
        .iter()
        .find(|task| task.id == "//root:build")
        .expect("build task");
    assert_eq!(build.depends_on, vec!["configure"]);
    assert!(build.cache);
    assert_eq!(build.inputs, vec!["CMakeLists.txt", "src/**"]);
    assert!(workspace
        .tasks
        .iter()
        .any(|task| task.id == "//native:build"));
    let plan = plan_document(&workspace, "build", Some("root")).expect("plugin plan");
    let nodes: Vec<&str> = plan["nodes"]
        .as_array()
        .expect("nodes")
        .iter()
        .map(|node| node["task_id"].as_str().expect("task id"))
        .collect();
    assert_eq!(nodes, vec!["//root:configure", "//root:build"]);
    let spec = pcara_polyforge::WorkerProfileSpec {
        name: None,
        runtime_version: "release-20261222.0".to_string(),
        runtime_sha256: None,
        rootfs_sha256: "a".repeat(64),
        archive_format: "tar".to_string(),
        sbom_sha256: "b".repeat(64),
        reviewer: "owner".to_string(),
        review_date: "2026-12-24".to_string(),
        toolchain: Vec::new(),
        env: std::collections::BTreeMap::new(),
    };
    let profile =
        pcara_polyforge::build_worker_profile_document(&workspace, "build", Some("root"), &spec)
            .expect("plugin profile");
    assert_eq!(profile["commands"].as_array().map(Vec::len), Some(2));

    let summary = summary_document(&workspace).expect("summary");
    assert_eq!(summary["schema_version"], SUMMARY_SCHEMA_VERSION);
    assert_eq!(summary["packages"]["total"], 2);
    assert_eq!(summary["packages"]["by_language"]["plugin:cmake"], 2);
    assert_eq!(summary["tasks"], 4);
    let markdown = summary_markdown(&workspace).expect("summary markdown");
    assert!(markdown.starts_with("# PolyForge Summary: polyforge-plugin-demo"));
    assert!(markdown.contains("| root | polyforge-plugin-demo | plugin:cmake | CMakeLists.txt |"));
    assert!(markdown.contains("## Diagnostics"));
    assert!(markdown.contains("## Limitations"));

    let diagnostics = diagnostics_document(&workspace).expect("diagnostics");
    assert_eq!(diagnostics["schema_version"], DIAGNOSTICS_SCHEMA_VERSION);
    assert_eq!(diagnostics["counts"]["total"], 0);

    let cycle = tempfile::tempdir().expect("cycle dir");
    write_file(
        cycle.path(),
        "Forge.toml",
        "[workspace]\nname = \"cycle\"\n[package]\nname = \"root\"\n[tasks.a]\ncmd = \"a\"\ndepends_on = [\"b\"]\n[tasks.b]\ncmd = \"b\"\ndepends_on = [\"a\"]\n",
    );
    let cycle_ws = load_workspace(cycle.path()).expect("cycle workspace");
    let cycle_diags = diagnostics_document(&cycle_ws).expect("cycle diagnostics");
    assert!(cycle_diags["diagnostics"]
        .as_array()
        .expect("diagnostics")
        .iter()
        .any(
            |diagnostic| diagnostic["code"] == "PF-GRAPH-001" && diagnostic["severity"] == "error"
        ));
    assert!(cycle_diags["counts"]["error"].as_u64().unwrap_or(0) >= 1);

    let bad = tempfile::tempdir().expect("bad plugin dir");
    write_file(
        bad.path(),
        "Forge.toml",
        "[workspace]\nname = \"bad-plugin\"\nplugin_files = [\"plugins/missing.toml\"]\n",
    );
    assert!(matches!(
        load_workspace(bad.path()),
        Err(PolyForgeError::InvalidConfig(_))
    ));
    write_file(
        bad.path(),
        "plugins/missing.toml",
        "[plugin]\nname = \"bad name!\"\nversion = \"1\"\n[detect]\nfiles = [\"x\"]\n[tasks.x]\ncmd = \"x\"\n",
    );
    assert!(matches!(
        load_workspace(bad.path()),
        Err(PolyForgeError::InvalidConfig(_))
    ));
    write_file(
        bad.path(),
        "plugins/missing.toml",
        "[plugin]\nname = \"empty\"\nversion = \"1\"\n[detect]\nfiles = []\n[tasks.x]\ncmd = \"x\"\n",
    );
    assert!(matches!(
        load_workspace(bad.path()),
        Err(PolyForgeError::InvalidConfig(_))
    ));
    write_file(
        bad.path(),
        "plugins/missing.toml",
        "[plugin]\nname = \"first\"\nversion = \"1\"\n[detect]\nfiles = [\"CMakeLists.txt\"]\n[tasks.build]\nargv = [\"first-build\"]\n",
    );
    write_file(
        bad.path(),
        "plugins/second.toml",
        "[plugin]\nname = \"second\"\nversion = \"1\"\n[detect]\nfiles = [\"CMakeLists.txt\"]\n[tasks.build]\nargv = [\"second-build\"]\n",
    );
    write_file(
        bad.path(),
        "Forge.toml",
        "[workspace]\nname = \"conflict\"\nplugin_files = [\"plugins/missing.toml\", \"plugins/second.toml\"]\n",
    );
    write_file(bad.path(), "CMakeLists.txt", "project(conflict)\n");
    let conflict_ws = load_workspace(bad.path()).expect("conflict workspace");
    assert!(conflict_ws
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == "polyforge.plugin.task_conflict"));
    let conflict_task = conflict_ws
        .tasks
        .iter()
        .find(|task| task.id == "//root:build")
        .expect("conflict build");
    assert_eq!(conflict_task.argv, vec!["second-build"]);
}

#[test]
fn remote_s3_cache_round_trip_and_signing_headers() {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    let temp = tempfile::tempdir().expect("temp dir");
    let access_env = format!("POLYFORGE_S3_ACCESS_{}", std::process::id());
    let secret_env = format!("POLYFORGE_S3_SECRET_{}", std::process::id());
    let session_env = format!("POLYFORGE_S3_SESSION_{}", std::process::id());
    std::env::set_var(&access_env, "test-access-key");
    std::env::set_var(&secret_env, "test-secret-key");
    std::env::set_var(&session_env, "test-session-token");

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock s3");
    let address = listener.local_addr().expect("mock s3 address");
    let objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let seen_auth: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let objects_for_server = objects.clone();
    let auth_for_server = seen_auth.clone();
    let _server = thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut buffer = Vec::new();
            let mut chunk = [0u8; 4096];
            let header_end = loop {
                if let Some(position) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
                    break position;
                }
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break usize::MAX,
                    Ok(read) => buffer.extend_from_slice(&chunk[..read]),
                }
            };
            if header_end == usize::MAX {
                continue;
            }
            let head = String::from_utf8_lossy(&buffer[..header_end]).to_string();
            let mut lines = head.split("\r\n");
            let request_line = lines.next().unwrap_or("");
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let target = parts.next().unwrap_or("").to_string();
            let mut headers = BTreeMap::new();
            for line in lines {
                if let Some((name, value)) = line.split_once(':') {
                    headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
                }
            }
            let content_length = headers
                .get("content-length")
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(0);
            let mut body = buffer[(header_end + 4)..].to_vec();
            while body.len() < content_length {
                let remaining = content_length - body.len();
                let to_read = remaining.min(chunk.len());
                match stream.read(&mut chunk[..to_read]) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => body.extend_from_slice(&chunk[..read]),
                }
            }
            body.truncate(content_length);
            let authorization = headers.get("authorization").cloned().unwrap_or_default();
            let expected_payload = hex::encode(Sha256::digest(&body));
            let signed_ok = authorization
                .starts_with("AWS4-HMAC-SHA256 Credential=test-access-key/")
                && authorization.contains("/us-east-1/s3/aws4_request")
                && authorization.contains(
                    "SignedHeaders=host;x-amz-content-sha256;x-amz-date;x-amz-security-token",
                )
                && authorization.contains("Signature=")
                && authorization
                    .rsplit("Signature=")
                    .next()
                    .is_some_and(|signature| signature.len() == 64)
                && headers.get("x-amz-content-sha256").map(String::as_str)
                    == Some(expected_payload.as_str())
                && headers.get("x-amz-security-token").map(String::as_str)
                    == Some("test-session-token")
                && headers
                    .get("x-amz-date")
                    .is_some_and(|value| value.len() == 16 && value.ends_with('Z'));
            if !signed_ok {
                let _ = stream.write_all(
                    b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                );
                continue;
            }
            auth_for_server
                .lock()
                .expect("auth lock")
                .push(authorization);
            let (status, response_body) = if method == "PUT" {
                objects_for_server
                    .lock()
                    .expect("objects lock")
                    .insert(target.clone(), body);
                (200, b"{\"stored\":true}".to_vec())
            } else if method == "GET" {
                match objects_for_server
                    .lock()
                    .expect("objects lock")
                    .get(&target)
                {
                    Some(bytes) => (200, bytes.clone()),
                    None => (404, b"not found".to_vec()),
                }
            } else {
                (405, b"method not allowed".to_vec())
            };
            let _ = write!(
                stream,
                "HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                response_body.len()
            );
            let _ = stream.write_all(&response_body);
        }
    });

    let workspace_root = temp.path().join("ws");
    fs::create_dir_all(workspace_root.join("src")).expect("workspace dirs");
    let config = format!(
        "[workspace]\nname = \"s3-demo\"\n[cache]\nenabled = true\npath = \".polyforge/cache\"\nmode = \"local\"\n[cache.remote]\nbackend = \"s3\"\nurl = \"http://{address}/\"\nbucket = \"test-bucket\"\nregion = \"us-east-1\"\nprefix = \"team/cache\"\naccess_key_env = \"{access_env}\"\nsecret_key_env = \"{secret_env}\"\nsession_token_env = \"{session_env}\"\npull = true\npush = true\ntimeout_seconds = 5\n[package]\nname = \"s3-pkg\"\n[tasks.make]\nargv = [\"tool\", \"make\"]\ninputs = [\"src/**\"]\noutputs = [\"dist/result.txt\"]\ncache = true\n"
    );
    write_file(&workspace_root, "Forge.toml", &config);
    write_file(&workspace_root, "src/a.txt", "one");
    let workspace = load_workspace(&workspace_root).expect("workspace");
    let task = workspace
        .tasks
        .iter()
        .find(|task| task.id == "//root:make")
        .expect("make task");
    let profile_digest = format!("sha256:{}", "a".repeat(64));
    let material = cache_key_material(&workspace, task, Some(&profile_digest)).expect("material");
    let source = temp.path().join("source");
    write_file(&source, "dist/result.txt", "s3-build");
    let artifact = CacheOutputArtifact {
        path: "dist/result.txt".to_string(),
        sha256: prefixed_sha256(b"s3-build"),
        bytes: 8,
    };
    let entry = store_cache_entry(
        &workspace,
        task,
        &material,
        Some(&profile_digest),
        &source,
        std::slice::from_ref(&artifact),
    )
    .expect("store local");
    assert!(push_remote_cache_entry(&workspace, &entry).expect("s3 push"));
    let key_hex = material.cache_key.strip_prefix("sha256:").expect("hex");
    {
        let objects = objects.lock().expect("objects lock");
        assert!(objects.contains_key(&format!(
            "/test-bucket/team/cache/v1/cache/tasks/{key_hex}/entry.json"
        )));
        assert!(objects.contains_key(&format!(
            "/test-bucket/team/cache/v1/cache/tasks/{key_hex}/outputs/dist/result.txt"
        )));
    }
    assert!(!seen_auth.lock().expect("auth lock").is_empty());

    cache_clean(&workspace).expect("clean local");
    let pulled = pull_remote_cache_entry(&workspace, task, &material, Some(&profile_digest))
        .expect("s3 pull")
        .expect("s3 remote hit");
    assert_eq!(pulled.cache_key, material.cache_key);
    let restored = temp.path().join("restored");
    restore_cache_entry(&workspace, &pulled, &restored).expect("restore s3");
    assert_eq!(
        fs::read_to_string(restored.join("dist/result.txt")).expect("restored output"),
        "s3-build"
    );

    cache_clean(&workspace).expect("clean for miss");
    write_file(&workspace_root, "src/a.txt", "two");
    let ws2 = load_workspace(&workspace_root).expect("workspace two");
    let task2 = ws2
        .tasks
        .iter()
        .find(|task| task.id == "//root:make")
        .expect("task two");
    let material2 = cache_key_material(&ws2, task2, Some(&profile_digest)).expect("material two");
    assert!(
        pull_remote_cache_entry(&ws2, task2, &material2, Some(&profile_digest))
            .expect("s3 miss")
            .is_none()
    );

    cache_clean(&workspace).expect("clean for missing secret");
    std::env::remove_var(&secret_env);
    let missing = pull_remote_cache_entry(&workspace, task, &material, Some(&profile_digest))
        .expect_err("missing secret rejected");
    assert!(missing.to_string().contains(secret_env.as_str()));
    assert!(!missing.to_string().contains("test-secret-key"));
    std::env::set_var(&secret_env, "test-secret-key");
    std::env::remove_var(&access_env);
    std::env::remove_var(&secret_env);
    std::env::remove_var(&session_env);

    let bad = tempfile::tempdir().expect("bad s3 config");
    for bad_remote in [
        "[cache.remote]\nbackend = \"gcs\"\nurl = \"http://127.0.0.1\"\n",
        "[cache.remote]\nbackend = \"s3\"\nurl = \"http://127.0.0.1\"\nbucket = \"b\"\n",
        "[cache.remote]\nbackend = \"s3\"\nurl = \"http://127.0.0.1\"\nbucket = \"b\"\nregion = \"us-east-1\"\npath_style = false\n",
        "[cache.remote]\nbackend = \"s3\"\nurl = \"http://127.0.0.1\"\nbucket = \"b\"\nregion = \"us-east-1\"\nprefix = \"../escape\"\n",
        "[cache.remote]\nbackend = \"s3\"\nurl = \"http://127.0.0.1\"\nbucket = \"b\"\nregion = \"us-east-1\"\naccess_key_env = \"BAD-NAME\"\n",
    ] {
        write_file(
            bad.path(),
            "Forge.toml",
            &format!("[workspace]\nname = \"bad-s3\"\n{bad_remote}"),
        );
        assert!(matches!(
            load_workspace(bad.path()),
            Err(PolyForgeError::InvalidConfig(_))
        ));
    }
}

#[test]
fn strict_reproducibility_preflight_checks_tools_and_ecosystem_lockfiles() {
    let supply = load_workspace(&fixture_path("polyforge-supply-basic")).expect("supply workspace");
    let issues = strict_reproducibility_issues(&supply);
    assert!(issues.iter().any(|issue| issue.contains("toolchain")));
    assert!(issues
        .iter()
        .any(|issue| issue.contains("golang") && issue.contains("go.sum")));

    let temp = tempfile::tempdir().expect("strict dir");
    write_file(
        temp.path(),
        "Forge.toml",
        "[workspace]\nname = \"strict-pass\"\n[tools]\nrust = \"stable\"\n[package]\nname = \"pkg\"\n",
    );
    let generic = load_workspace(temp.path()).expect("generic workspace");
    assert!(strict_reproducibility_issues(&generic).is_empty());

    write_file(
        temp.path(),
        "Cargo.toml",
        "[package]\nname = \"strict-core\"\nversion = \"0.1.0\"\n",
    );
    let rust_missing = load_workspace(temp.path()).expect("rust workspace without lock");
    assert!(strict_reproducibility_issues(&rust_missing)
        .iter()
        .any(|issue| issue.contains("cargo") && issue.contains("Cargo.lock")));
    write_file(temp.path(), "Cargo.lock", "version = 3\n");
    let rust_complete = load_workspace(temp.path()).expect("rust workspace with lock");
    assert!(strict_reproducibility_issues(&rust_complete).is_empty());
}
