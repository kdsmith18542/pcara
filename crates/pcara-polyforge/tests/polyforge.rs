use std::fs;
use std::path::{Path, PathBuf};

use pcara_polyforge::{
    affected_document, build_lockfile, changed_paths_from_git, context_document, explain_document,
    github_actions_workflow, glob_matches, graph_document, graph_dot, graph_mermaid, graph_text,
    load_workspace, plan_document, polyforge_limitations, render_lockfile, verify_lockfile,
    PolyForgeError, GRAPH_SCHEMA_VERSION, PLAN_SCHEMA_VERSION,
};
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
    assert_eq!(node_tasks, vec!["build", "test"]);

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
