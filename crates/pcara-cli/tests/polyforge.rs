use std::fs;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;

use pcara_polyforge::CacheServerOptions;
use serde_json::Value;

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repo root")
}

fn fixture() -> PathBuf {
    repo_root().join("fixtures/polyforge-polyglot")
}

fn run_with_env(args: &[&std::ffi::OsStr], envs: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pcara"));
    command.arg("polyforge").args(args);
    for (name, value) in envs {
        command.env(name, value);
    }
    command.output().expect("run pcara polyforge")
}

fn run(args: &[&std::ffi::OsStr]) -> Output {
    run_with_env(args, &[])
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn cyclonedx_validator() -> jsonschema::Validator {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cyclonedx-1.7.2");
    let load = |name: &str| -> serde_json::Value {
        serde_json::from_slice(&fs::read(dir.join(name)).expect("CycloneDX schema")).expect("JSON")
    };
    let mut registry = jsonschema::Registry::new();
    for name in [
        "spdx.schema.json",
        "jsf-0.82.schema.json",
        "cryptography-defs.schema.json",
    ] {
        registry = registry
            .add(format!("http://cyclonedx.org/schema/{name}"), load(name))
            .expect("register CycloneDX schema");
    }
    let registry = registry.prepare().expect("prepare CycloneDX schemas");
    jsonschema::options()
        .with_registry(&registry)
        .build(&load("bom-1.7.schema.json"))
        .expect("CycloneDX 1.7 schema compiles")
}

#[test]
fn cli_detect_graph_plan_affected_context_and_explain() {
    let root = fixture();
    let detect = run(&["detect".as_ref(), root.as_os_str()]);
    assert!(detect.status.success(), "{}", text(&detect));
    assert!(text(&detect).contains("polyforge-demo"));
    let detect_json = run(&["detect".as_ref(), root.as_os_str(), "--json".as_ref()]);
    let value: Value = serde_json::from_slice(&detect_json.stdout).expect("detect JSON");
    assert_eq!(value["schema_version"], "polyforge.detect.v1");
    assert_eq!(value["packages"].as_array().map(Vec::len), Some(5));

    let graph_text = run(&["graph".as_ref(), root.as_os_str()]);
    assert!(graph_text.status.success());
    assert!(text(&graph_text).contains("crates/api -> crates/core"));
    let graph_json = run(&["graph".as_ref(), root.as_os_str(), "--json".as_ref()]);
    let value: Value = serde_json::from_slice(&graph_json.stdout).expect("graph JSON");
    assert_eq!(value["schema_version"], "polyforge.graph.v1");
    assert_eq!(value["edges"].as_array().map(Vec::len), Some(4));
    let dot = run(&[
        "graph".as_ref(),
        root.as_os_str(),
        "--format".as_ref(),
        "dot".as_ref(),
    ]);
    assert!(text(&dot).starts_with("digraph polyforge"));
    let mermaid = run(&[
        "graph".as_ref(),
        root.as_os_str(),
        "--format".as_ref(),
        "mermaid".as_ref(),
    ]);
    assert!(text(&mermaid).starts_with("graph TD"));
    let graph_json_override = run(&[
        "graph".as_ref(),
        root.as_os_str(),
        "--format".as_ref(),
        "dot".as_ref(),
        "--json".as_ref(),
    ]);
    let value: Value =
        serde_json::from_slice(&graph_json_override.stdout).expect("graph JSON override");
    assert_eq!(value["schema_version"], "polyforge.graph.v1");

    let plan = run(&[
        "plan".as_ref(),
        "build".as_ref(),
        root.as_os_str(),
        "--json".as_ref(),
    ]);
    assert!(plan.status.success(), "{}", text(&plan));
    let value: Value = serde_json::from_slice(&plan.stdout).expect("plan JSON");
    assert_eq!(value["schema_version"], "polyforge.plan.v1");
    let nodes = value["nodes"].as_array().expect("nodes");
    assert!(nodes
        .iter()
        .any(|node| node["task_id"] == "//crates/api:build"));
    let plan_text = run(&[
        "plan".as_ref(),
        "build".as_ref(),
        root.as_os_str(),
        "--package".as_ref(),
        "crates/api".as_ref(),
    ]);
    assert!(text(&plan_text).contains("plan: task=build"));
    assert!(text(&plan_text).contains("//crates/api:build"));
    let unknown_task = run(&["plan".as_ref(), "missing".as_ref(), root.as_os_str()]);
    assert_eq!(unknown_task.status.code(), Some(2));

    let affected = run(&[
        "affected".as_ref(),
        root.as_os_str(),
        "--changed".as_ref(),
        "crates/core/src/lib.rs".as_ref(),
        "--task".as_ref(),
        "build".as_ref(),
    ]);
    assert!(affected.status.success(), "{}", text(&affected));
    assert!(text(&affected).contains("crates/core"));
    let affected_json = run(&[
        "affected".as_ref(),
        root.as_os_str(),
        "--changed".as_ref(),
        "tools/cli/main.go".as_ref(),
        "--json".as_ref(),
    ]);
    let value: Value = serde_json::from_slice(&affected_json.stdout).expect("affected JSON");
    assert_eq!(value["schema_version"], "polyforge.affected.v1");
    assert_eq!(value["affected"][0]["package_id"], "tools/cli");
    let missing_changes = run(&["affected".as_ref(), root.as_os_str()]);
    assert_eq!(missing_changes.status.code(), Some(2));

    let context = run(&["context".as_ref(), root.as_os_str(), "--json".as_ref()]);
    let value: Value = serde_json::from_slice(&context.stdout).expect("context JSON");
    assert_eq!(value["schema_version"], "polyforge.context.v1");
    assert_eq!(value["tools"]["node"], "22");

    let explain_pkg = run(&["explain".as_ref(), "crates/core".as_ref(), root.as_os_str()]);
    assert!(explain_pkg.status.success());
    assert!(text(&explain_pkg).contains("package crates/core"));
    let explain_task = run(&[
        "explain".as_ref(),
        "//crates/api:build".as_ref(),
        root.as_os_str(),
        "--json".as_ref(),
    ]);
    let value: Value = serde_json::from_slice(&explain_task.stdout).expect("explain JSON");
    assert_eq!(value["kind"], "task");
    let explain_missing = run(&["explain".as_ref(), "missing".as_ref(), root.as_os_str()]);
    assert_eq!(explain_missing.status.code(), Some(2));
}

#[test]
fn cli_lock_verify_ci_and_errors() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = fixture();
    let lock_path = temp.path().join("Forge.lock");
    let lock = run(&[
        "lock".as_ref(),
        root.as_os_str(),
        "--output".as_ref(),
        lock_path.as_os_str(),
    ]);
    assert!(lock.status.success(), "{}", text(&lock));
    assert!(text(&lock).contains("wrote"));
    let lock_text = fs::read_to_string(&lock_path).expect("lockfile");
    assert!(lock_text.contains("workspace_graph_hash"));
    let lock_stdout = run(&["lock".as_ref(), root.as_os_str()]);
    assert!(text(&lock_stdout).contains("polyforge_version"));

    let verify = run(&[
        "verify-lock".as_ref(),
        root.as_os_str(),
        "--lock".as_ref(),
        lock_path.as_os_str(),
        "--json".as_ref(),
    ]);
    assert!(verify.status.success(), "{}", text(&verify));
    let value: Value = serde_json::from_slice(&verify.stdout).expect("verify JSON");
    assert_eq!(value["valid"], true);
    let verify_text = run(&[
        "verify-lock".as_ref(),
        root.as_os_str(),
        "--lock".as_ref(),
        lock_path.as_os_str(),
    ]);
    assert!(text(&verify_text).contains("up to date"));

    let drifted_path = temp.path().join("Drifted.lock");
    fs::write(&drifted_path, lock_text.replace("0.1.0", "0.0.0")).expect("write drift");
    let drift = run(&[
        "verify-lock".as_ref(),
        root.as_os_str(),
        "--lock".as_ref(),
        drifted_path.as_os_str(),
    ]);
    assert_eq!(drift.status.code(), Some(3));
    assert!(text(&drift).contains("drift detected"));
    let invalid_path = temp.path().join("bad.lock");
    fs::write(&invalid_path, "not = [valid").expect("write junk");
    let invalid = run(&[
        "verify-lock".as_ref(),
        root.as_os_str(),
        "--lock".as_ref(),
        invalid_path.as_os_str(),
    ]);
    assert_eq!(invalid.status.code(), Some(2));
    let missing_lock = run(&[
        "verify-lock".as_ref(),
        root.as_os_str(),
        "--lock".as_ref(),
        temp.path().join("missing.lock").as_os_str(),
    ]);
    assert_eq!(missing_lock.status.code(), Some(2));

    let ci = run(&["ci".as_ref(), "github".as_ref(), root.as_os_str()]);
    assert!(ci.status.success());
    assert!(text(&ci).contains("fetch-depth: 0"));
    let ci_json = run(&[
        "ci".as_ref(),
        "github".as_ref(),
        root.as_os_str(),
        "--json".as_ref(),
    ]);
    let value: Value = serde_json::from_slice(&ci_json.stdout).expect("ci JSON");
    assert_eq!(value["written"], false);

    let write_root = temp.path().join("ws");
    fs::create_dir_all(&write_root).expect("dir");
    fs::write(
        write_root.join("Forge.toml"),
        "[workspace]\nname = \"ci-demo\"\n[package]\nname = \"demo\"\n",
    )
    .expect("Forge.toml");
    let wrote = run(&[
        "ci".as_ref(),
        "github".as_ref(),
        write_root.as_os_str(),
        "--write".as_ref(),
        "--json".as_ref(),
    ]);
    assert!(wrote.status.success(), "{}", text(&wrote));
    let value: Value = serde_json::from_slice(&wrote.stdout).expect("ci write JSON");
    assert_eq!(value["written"], true);
    assert!(write_root.join(".github/workflows/polyforge.yml").is_file());
    let exists = run(&[
        "ci".as_ref(),
        "github".as_ref(),
        write_root.as_os_str(),
        "--write".as_ref(),
    ]);
    assert_eq!(exists.status.code(), Some(2));
    let forced = run(&[
        "ci".as_ref(),
        "github".as_ref(),
        write_root.as_os_str(),
        "--write".as_ref(),
        "--force".as_ref(),
    ]);
    assert!(forced.status.success());

    let missing = run(&["detect".as_ref(), temp.path().join("missing").as_os_str()]);
    assert_eq!(missing.status.code(), Some(2));
    let bad_root = temp.path().join("bad");
    fs::create_dir_all(&bad_root).expect("bad dir");
    fs::write(bad_root.join("Forge.toml"), "bad = [").expect("bad Forge.toml");
    let bad = run(&["detect".as_ref(), bad_root.as_os_str()]);
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn cli_worker_profile_cache_and_run_guardrails() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = fixture();
    let profile_path = temp.path().join("worker-profile.json");
    let hex_a = "a".repeat(64);
    let hex_b = "b".repeat(64);
    let args = [
        "worker-profile".as_ref(),
        "build".as_ref(),
        root.as_os_str(),
        "--package".as_ref(),
        "crates/api".as_ref(),
        "--rootfs-sha256".as_ref(),
        hex_a.as_ref(),
        "--sbom-sha256".as_ref(),
        hex_b.as_ref(),
        "--reviewer".as_ref(),
        "owner".as_ref(),
        "--review-date".as_ref(),
        "2026-12-24".as_ref(),
        "--runtime-version".as_ref(),
        "release-20261222.0".as_ref(),
        "--output".as_ref(),
        profile_path.as_os_str(),
    ];
    let generated = run(&args);
    assert!(generated.status.success(), "{}", text(&generated));
    let profile_bytes = fs::read(&profile_path).expect("profile file");
    let validated = pcara_cryptosec::load_worker_profile(&profile_bytes).expect("profile valid");
    assert_eq!(validated.profile.commands.len(), 2);
    assert_eq!(validated.profile.network, "none");
    let duplicate = run(&args);
    assert_eq!(duplicate.status.code(), Some(2));
    let mut force_args = args.to_vec();
    force_args.push("--force".as_ref());
    assert!(run(&force_args).status.success());

    let missing_argv = run(&[
        "worker-profile".as_ref(),
        "audit-static".as_ref(),
        root.as_os_str(),
        "--rootfs-sha256".as_ref(),
        hex_a.as_ref(),
        "--sbom-sha256".as_ref(),
        hex_b.as_ref(),
        "--reviewer".as_ref(),
        "owner".as_ref(),
        "--review-date".as_ref(),
        "2026-12-24".as_ref(),
        "--runtime-version".as_ref(),
        "release-20261222.0".as_ref(),
        "--output".as_ref(),
        temp.path().join("unused.json").as_os_str(),
    ]);
    assert_eq!(missing_argv.status.code(), Some(2));
    let bad_env = run(&[
        "worker-profile".as_ref(),
        "build".as_ref(),
        root.as_os_str(),
        "--rootfs-sha256".as_ref(),
        hex_a.as_ref(),
        "--sbom-sha256".as_ref(),
        hex_b.as_ref(),
        "--reviewer".as_ref(),
        "owner".as_ref(),
        "--review-date".as_ref(),
        "2026-12-24".as_ref(),
        "--runtime-version".as_ref(),
        "release-20261222.0".as_ref(),
        "--env".as_ref(),
        "BROKEN".as_ref(),
        "--output".as_ref(),
        temp.path().join("unused2.json").as_os_str(),
    ]);
    assert_eq!(bad_env.status.code(), Some(2));

    let cache = run(&[
        "cache".as_ref(),
        "build".as_ref(),
        root.as_os_str(),
        "--package".as_ref(),
        "crates/api".as_ref(),
        "--json".as_ref(),
    ]);
    assert!(cache.status.success(), "{}", text(&cache));
    let value: Value = serde_json::from_slice(&cache.stdout).expect("cache JSON");
    assert_eq!(value["schema_version"], "polyforge.cache.v1");
    assert_eq!(value["entries"].as_array().map(Vec::len), Some(2));
    let cache_text = run(&["cache".as_ref(), "build".as_ref(), root.as_os_str()]);
    assert!(text(&cache_text).contains("cache keys for task 'build'"));

    let missing_profile = run(&[
        "run".as_ref(),
        "build".as_ref(),
        root.as_os_str(),
        "--profile".as_ref(),
        temp.path().join("missing-profile.json").as_os_str(),
        "--image".as_ref(),
        temp.path().join("image.tar").as_os_str(),
        "--output".as_ref(),
        temp.path().join("out").as_os_str(),
    ]);
    assert_eq!(missing_profile.status.code(), Some(2));

    let mut wrong_command: Value = serde_json::from_slice(&profile_bytes).expect("profile JSON");
    wrong_command["commands"][0]["id"] = Value::String("unrelated".to_string());
    let wrong_path = temp.path().join("wrong-command.json");
    fs::write(
        &wrong_path,
        serde_json::to_vec_pretty(&wrong_command).expect("JSON"),
    )
    .expect("write");
    let wrong_run = run(&[
        "run".as_ref(),
        "build".as_ref(),
        root.as_os_str(),
        "--package".as_ref(),
        "crates/api".as_ref(),
        "--profile".as_ref(),
        wrong_path.as_os_str(),
        "--image".as_ref(),
        temp.path().join("image.tar").as_os_str(),
        "--output".as_ref(),
        temp.path().join("out2").as_os_str(),
    ]);
    assert_eq!(wrong_run.status.code(), Some(2));

    let mut with_dependency: Value = serde_json::from_slice(&profile_bytes).expect("profile JSON");
    with_dependency["inputs"]["dependencies"] = serde_json::json!([{
        "name": "deps",
        "sha256": "c".repeat(64),
        "format": "tar",
        "mount": "/work/deps",
    }]);
    let dependency_path = temp.path().join("with-dependency.json");
    fs::write(
        &dependency_path,
        serde_json::to_vec_pretty(&with_dependency).expect("JSON"),
    )
    .expect("write");
    let missing_dependency = run(&[
        "run".as_ref(),
        "build".as_ref(),
        root.as_os_str(),
        "--package".as_ref(),
        "crates/api".as_ref(),
        "--profile".as_ref(),
        dependency_path.as_os_str(),
        "--image".as_ref(),
        temp.path().join("image.tar").as_os_str(),
        "--output".as_ref(),
        temp.path().join("out3").as_os_str(),
    ]);
    assert_eq!(missing_dependency.status.code(), Some(2));
    assert!(text(&missing_dependency).contains("--dependency deps=FILE"));
}

#[test]
fn cli_cache_stats_explain_clean_analyzers_and_cache_hit_run() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = temp.path().join("cache-cli");
    fs::create_dir_all(root.join("src")).expect("workspace dirs");
    fs::write(
        root.join("Forge.toml"),
        "[workspace]\nname = \"cache-cli\"\n[cache]\nenabled = true\npath = \".polyforge/cache\"\nmode = \"local\"\n[package]\nname = \"cache-cli-pkg\"\n[tasks.make]\nargv = [\"tool\", \"make\"]\ninputs = [\"src/**\"]\noutputs = [\"dist/result.txt\"]\ncache = true\n",
    )
    .expect("Forge.toml");
    fs::write(root.join("src/a.txt"), "one").expect("input file");

    let analyzers = run(&["analyzers".as_ref(), "--json".as_ref()]);
    assert!(analyzers.status.success(), "{}", text(&analyzers));
    let value: Value = serde_json::from_slice(&analyzers.stdout).expect("analyzers JSON");
    assert_eq!(value["schema_version"], "polyforge.analyzers.v1");
    assert_eq!(value["analyzers"].as_array().map(Vec::len), Some(4));
    assert_eq!(value["analyzers"][0]["id"], "rust-cargo-audit");
    let analyzers_text = run(&["analyzers".as_ref()]);
    assert!(text(&analyzers_text).contains("built-in analyzer task presets"));

    let hex_a = "a".repeat(64);
    let hex_b = "b".repeat(64);
    let profile_path = temp.path().join("cache-profile.json");
    let generated = run(&[
        "worker-profile".as_ref(),
        "make".as_ref(),
        root.as_os_str(),
        "--rootfs-sha256".as_ref(),
        hex_a.as_ref(),
        "--sbom-sha256".as_ref(),
        hex_b.as_ref(),
        "--reviewer".as_ref(),
        "owner".as_ref(),
        "--review-date".as_ref(),
        "2026-12-24".as_ref(),
        "--runtime-version".as_ref(),
        "release-20261222.0".as_ref(),
        "--output".as_ref(),
        profile_path.as_os_str(),
    ]);
    assert!(generated.status.success(), "{}", text(&generated));
    let profile_bytes = fs::read(&profile_path).expect("profile");
    let profile_json: Value = serde_json::from_slice(&profile_bytes).expect("profile JSON");
    assert_eq!(
        profile_json["outputs"],
        serde_json::json!([{"path": "dist/result.txt", "max_bytes": 67_108_864u64}])
    );
    let validated = pcara_cryptosec::load_worker_profile(&profile_bytes).expect("valid profile");

    let workspace = pcara_polyforge::load_workspace(&root).expect("workspace");
    let task = workspace
        .tasks
        .iter()
        .find(|task| task.id == "//root:make")
        .expect("make task");
    let material = pcara_polyforge::cache_key_material(&workspace, task, Some(&validated.digest))
        .expect("material");
    let cache_keys = run(&[
        "cache".as_ref(),
        "make".as_ref(),
        root.as_os_str(),
        "--profile".as_ref(),
        profile_path.as_os_str(),
        "--json".as_ref(),
    ]);
    assert!(cache_keys.status.success(), "{}", text(&cache_keys));
    let value: Value = serde_json::from_slice(&cache_keys.stdout).expect("cache JSON");
    assert_eq!(
        value["entries"][0]["cache_key"],
        serde_json::json!(material.cache_key)
    );
    assert_eq!(value["profile_digest"], serde_json::json!(validated.digest));

    let uncacheable = run(&[
        "explain".as_ref(),
        "cache".as_ref(),
        "build".as_ref(),
        fixture().as_os_str(),
        "--package".as_ref(),
        "crates/api".as_ref(),
        "--json".as_ref(),
    ]);
    assert!(uncacheable.status.success(), "{}", text(&uncacheable));
    let value: Value = serde_json::from_slice(&uncacheable.stdout).expect("explain JSON");
    assert_eq!(value["status"], "uncacheable");
    let ambiguous = run(&[
        "explain".as_ref(),
        "cache".as_ref(),
        "build".as_ref(),
        fixture().as_os_str(),
    ]);
    assert_eq!(ambiguous.status.code(), Some(2));
    let missing_task = run(&[
        "explain".as_ref(),
        "cache".as_ref(),
        "missing".as_ref(),
        fixture().as_os_str(),
    ]);
    assert_eq!(missing_task.status.code(), Some(2));
    let explain_arg = run(&[
        "explain".as_ref(),
        "crates/core".as_ref(),
        fixture().as_os_str(),
        "--profile".as_ref(),
        profile_path.as_os_str(),
    ]);
    assert_eq!(explain_arg.status.code(), Some(2));

    let miss = run(&[
        "explain".as_ref(),
        "cache".as_ref(),
        "//root:make".as_ref(),
        root.as_os_str(),
        "--profile".as_ref(),
        profile_path.as_os_str(),
        "--json".as_ref(),
    ]);
    assert!(miss.status.success(), "{}", text(&miss));
    let value: Value = serde_json::from_slice(&miss.stdout).expect("miss JSON");
    assert_eq!(value["status"], "miss");
    let miss_text = run(&[
        "explain".as_ref(),
        "cache".as_ref(),
        "//root:make".as_ref(),
        root.as_os_str(),
        "--profile".as_ref(),
        profile_path.as_os_str(),
    ]);
    assert!(text(&miss_text).contains("cache miss for //root:make"));

    let source = temp.path().join("worker-outputs");
    fs::create_dir_all(source.join("dist")).expect("output dirs");
    fs::write(source.join("dist/result.txt"), "built").expect("output file");
    let artifact = pcara_polyforge::CacheOutputArtifact {
        path: "dist/result.txt".to_string(),
        sha256: format!("sha256:{}", pcara_semantic::sha256_hex(b"built")),
        bytes: 5,
    };
    pcara_polyforge::store_cache_entry(
        &workspace,
        task,
        &material,
        Some(&validated.digest),
        &source,
        &[artifact],
    )
    .expect("store cache");

    let stats = run(&[
        "cache".as_ref(),
        "stats".as_ref(),
        root.as_os_str(),
        "--json".as_ref(),
    ]);
    assert!(stats.status.success(), "{}", text(&stats));
    let value: Value = serde_json::from_slice(&stats.stdout).expect("stats JSON");
    assert_eq!(value["schema_version"], "polyforge.cache-stats.v1");
    assert_eq!(value["entry_count"], 1);
    assert!(value["total_bytes"].as_u64().unwrap_or(0) > 0);
    let stats_alias = run(&["cache-stats".as_ref(), root.as_os_str(), "--json".as_ref()]);
    assert!(stats_alias.status.success(), "{}", text(&stats_alias));
    assert_eq!(
        serde_json::from_slice::<Value>(&stats_alias.stdout).expect("stats alias")["entry_count"],
        1
    );
    let stats_text = run(&["cache".as_ref(), "stats".as_ref(), root.as_os_str()]);
    assert!(text(&stats_text).contains("polyforge cache: workspace=cache-cli"));
    let bad_stats = run(&[
        "cache".as_ref(),
        "stats".as_ref(),
        root.as_os_str(),
        "--profile".as_ref(),
        profile_path.as_os_str(),
    ]);
    assert_eq!(bad_stats.status.code(), Some(2));

    let hit = run(&[
        "explain".as_ref(),
        "cache".as_ref(),
        "//root:make".as_ref(),
        root.as_os_str(),
        "--profile".as_ref(),
        profile_path.as_os_str(),
        "--json".as_ref(),
    ]);
    assert!(hit.status.success(), "{}", text(&hit));
    let value: Value = serde_json::from_slice(&hit.stdout).expect("hit JSON");
    assert_eq!(value["schema_version"], "polyforge.cache-explain.v1");
    assert_eq!(value["status"], "hit");
    let hit_text = run(&[
        "explain".as_ref(),
        "cache".as_ref(),
        "//root:make".as_ref(),
        root.as_os_str(),
        "--profile".as_ref(),
        profile_path.as_os_str(),
    ]);
    assert!(text(&hit_text).contains("cache hit for //root:make"));

    let out_dir = temp.path().join("polyforge-out");
    let cached_run = run(&[
        "run".as_ref(),
        "make".as_ref(),
        root.as_os_str(),
        "--profile".as_ref(),
        profile_path.as_os_str(),
        "--image".as_ref(),
        temp.path().join("not-needed-on-cache-hit.tar").as_os_str(),
        "--output".as_ref(),
        out_dir.as_os_str(),
        "--json".as_ref(),
    ]);
    assert!(cached_run.status.success(), "{}", text(&cached_run));
    let value: Value = serde_json::from_slice(&cached_run.stdout).expect("run JSON");
    assert_eq!(value["schema_version"], "polyforge.run.v1");
    assert_eq!(value["status"], "succeeded");
    assert_eq!(value["cache"]["enabled"], true);
    assert_eq!(value["runs"][0]["task_id"], "//root:make");
    assert_eq!(value["runs"][0]["status"], "cache-hit");
    assert_eq!(value["runs"][0]["cache"]["state"], "hit");
    let command_id = pcara_polyforge::worker_command_id("//root:make");
    let restored = out_dir.join(&command_id).join("outputs/dist/result.txt");
    assert_eq!(
        fs::read_to_string(&restored).expect("restored output"),
        "built"
    );
    assert!(out_dir.join(&command_id).join("cache-hit.json").is_file());
    assert!(out_dir.join("run.json").is_file());
    let cached_run_text = run(&[
        "run".as_ref(),
        "make".as_ref(),
        root.as_os_str(),
        "--profile".as_ref(),
        profile_path.as_os_str(),
        "--image".as_ref(),
        temp.path().join("unused.tar").as_os_str(),
        "--output".as_ref(),
        out_dir.as_os_str(),
    ]);
    assert!(
        cached_run_text.status.success(),
        "{}",
        text(&cached_run_text)
    );
    assert!(text(&cached_run_text).contains("cache-hit"));

    let cleaned = run(&["clean".as_ref(), root.as_os_str(), "--json".as_ref()]);
    assert!(cleaned.status.success(), "{}", text(&cleaned));
    let value: Value = serde_json::from_slice(&cleaned.stdout).expect("clean JSON");
    assert_eq!(value["schema_version"], "polyforge.cache-clean.v1");
    assert_eq!(value["removed"], true);
    assert!(value["freed_bytes"].as_u64().unwrap_or(0) > 0);
    let cleaned_again = run(&["clean".as_ref(), root.as_os_str()]);
    assert!(cleaned_again.status.success(), "{}", text(&cleaned_again));
    assert!(text(&cleaned_again).contains("already absent"));
    let empty_stats = run(&[
        "cache".as_ref(),
        "stats".as_ref(),
        root.as_os_str(),
        "--json".as_ref(),
    ]);
    assert!(empty_stats.status.success(), "{}", text(&empty_stats));
    assert_eq!(
        serde_json::from_slice::<Value>(&empty_stats.stdout).expect("empty stats")["entry_count"],
        0
    );

    let bad_profile = run(&[
        "explain".as_ref(),
        "cache".as_ref(),
        "//root:make".as_ref(),
        root.as_os_str(),
        "--profile".as_ref(),
        temp.path().join("missing-profile.json").as_os_str(),
    ]);
    assert_eq!(bad_profile.status.code(), Some(2));
}

#[test]
fn cli_remote_cache_push_pull_and_server_guard() {
    let temp = tempfile::tempdir().expect("temp dir");
    let token_env = format!("POLYFORGE_CLI_REMOTE_TOKEN_{}", std::process::id());
    let token = "cli-remote-secret-token";
    let server_root = temp.path().join("server");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind server");
    let address = listener.local_addr().expect("server address");
    let options = CacheServerOptions::new(server_root.clone(), token.to_string());
    let _server = thread::spawn(move || {
        let _ = pcara_polyforge::serve_cache_http(listener, options);
    });

    let root = temp.path().join("ws");
    fs::create_dir_all(root.join("src")).expect("workspace dirs");
    fs::write(
        root.join("Forge.toml"),
        format!(
            "[workspace]\nname = \"remote-cli\"\n[cache]\nenabled = true\npath = \".polyforge/cache\"\nmode = \"local\"\n[cache.remote]\nurl = \"http://{address}\"\ntoken_env = \"{token_env}\"\npull = true\npush = true\ntimeout_seconds = 5\n[package]\nname = \"remote-cli-pkg\"\n[tasks.make]\nargv = [\"tool\", \"make\"]\ninputs = [\"src/**\"]\noutputs = [\"dist/result.txt\"]\ncache = true\n"
        ),
    )
    .expect("Forge.toml");
    fs::write(root.join("src/a.txt"), "one").expect("input");

    let hex_a = "a".repeat(64);
    let hex_b = "b".repeat(64);
    let profile_path = temp.path().join("remote-profile.json");
    let generated = run(&[
        "worker-profile".as_ref(),
        "make".as_ref(),
        root.as_os_str(),
        "--rootfs-sha256".as_ref(),
        hex_a.as_ref(),
        "--sbom-sha256".as_ref(),
        hex_b.as_ref(),
        "--reviewer".as_ref(),
        "owner".as_ref(),
        "--review-date".as_ref(),
        "2026-12-24".as_ref(),
        "--runtime-version".as_ref(),
        "release-20261222.0".as_ref(),
        "--output".as_ref(),
        profile_path.as_os_str(),
    ]);
    assert!(generated.status.success(), "{}", text(&generated));
    let profile_bytes = fs::read(&profile_path).expect("profile");
    let validated = pcara_cryptosec::load_worker_profile(&profile_bytes).expect("valid profile");
    let workspace = pcara_polyforge::load_workspace(&root).expect("workspace");
    let task = workspace
        .tasks
        .iter()
        .find(|task| task.id == "//root:make")
        .expect("make task");
    let material = pcara_polyforge::cache_key_material(&workspace, task, Some(&validated.digest))
        .expect("material");
    let source = temp.path().join("worker-outputs");
    fs::create_dir_all(source.join("dist")).expect("output dirs");
    fs::write(source.join("dist/result.txt"), "remote-build").expect("output");
    let artifact = pcara_polyforge::CacheOutputArtifact {
        path: "dist/result.txt".to_string(),
        sha256: format!("sha256:{}", pcara_semantic::sha256_hex(b"remote-build")),
        bytes: 12,
    };
    pcara_polyforge::store_cache_entry(
        &workspace,
        task,
        &material,
        Some(&validated.digest),
        &source,
        &[artifact],
    )
    .expect("store local");

    let out_local = temp.path().join("out-local");
    let local_hit = run_with_env(
        &[
            "run".as_ref(),
            "make".as_ref(),
            root.as_os_str(),
            "--profile".as_ref(),
            profile_path.as_os_str(),
            "--image".as_ref(),
            temp.path().join("unused.tar").as_os_str(),
            "--output".as_ref(),
            out_local.as_os_str(),
            "--json".as_ref(),
        ],
        &[(&token_env, token)],
    );
    assert!(local_hit.status.success(), "{}", text(&local_hit));
    let value: Value = serde_json::from_slice(&local_hit.stdout).expect("local hit JSON");
    assert_eq!(value["runs"][0]["status"], "cache-hit");
    assert_eq!(value["runs"][0]["cache"]["source"], "local");
    assert_eq!(value["runs"][0]["cache"]["remote_push"]["state"], "pushed");
    assert_eq!(value["cache"]["remote"]["configured"], true);
    assert_eq!(value["cache"]["remote"]["pull"], true);
    assert_eq!(value["cache"]["remote"]["push"], true);
    assert_eq!(
        value["cache"]["remote"]["token_env"],
        serde_json::json!(token_env)
    );
    assert!(!text(&local_hit).contains(token));

    let cleaned = run(&["clean".as_ref(), root.as_os_str()]);
    assert!(cleaned.status.success(), "{}", text(&cleaned));
    let out_remote = temp.path().join("out-remote");
    let remote_hit = run_with_env(
        &[
            "run".as_ref(),
            "//root:make".as_ref(),
            root.as_os_str(),
            "--profile".as_ref(),
            profile_path.as_os_str(),
            "--image".as_ref(),
            temp.path().join("unused.tar").as_os_str(),
            "--output".as_ref(),
            out_remote.as_os_str(),
            "--json".as_ref(),
        ],
        &[(&token_env, token)],
    );
    assert!(remote_hit.status.success(), "{}", text(&remote_hit));
    let value: Value = serde_json::from_slice(&remote_hit.stdout).expect("remote hit JSON");
    assert_eq!(value["runs"][0]["status"], "cache-hit");
    assert_eq!(value["runs"][0]["cache"]["state"], "hit");
    assert_eq!(value["runs"][0]["cache"]["source"], "remote");
    let command_id = pcara_polyforge::worker_command_id("//root:make");
    let restored = out_remote.join(&command_id).join("outputs/dist/result.txt");
    assert_eq!(
        fs::read_to_string(&restored).expect("remote restored output"),
        "remote-build"
    );
    let evidence: Value = serde_json::from_slice(
        &fs::read(out_remote.join(&command_id).join("cache-hit.json")).expect("evidence"),
    )
    .expect("evidence JSON");
    assert_eq!(evidence["source"], "remote");

    let server_guard = Command::new(env!("CARGO_BIN_EXE_pcara"))
        .arg("polyforge")
        .args([
            "cache-server",
            "--listen",
            "127.0.0.1:0",
            "--dir",
            server_root.to_str().expect("server root"),
            "--token-env",
            token_env.as_str(),
        ])
        .env_remove(&token_env)
        .output()
        .expect("cache-server guard");
    assert_eq!(server_guard.status.code(), Some(2));
    let guard_text = format!(
        "{}{}",
        String::from_utf8_lossy(&server_guard.stdout),
        String::from_utf8_lossy(&server_guard.stderr)
    );
    assert!(guard_text.contains(&token_env), "{guard_text}");
    assert!(!guard_text.contains(token));
}

#[test]
fn cli_supply_reports_sbom_policy_and_audit_normalize() {
    let temp = tempfile::tempdir().expect("temp dir");
    let root = repo_root().join("fixtures/polyforge-supply-basic");
    let recorded = root.join("recorded.json");

    let licenses = run(&[
        "licenses".as_ref(),
        root.as_os_str(),
        "--recorded".as_ref(),
        recorded.as_os_str(),
        "--json".as_ref(),
    ]);
    assert!(licenses.status.success(), "{}", text(&licenses));
    let value: Value = serde_json::from_slice(&licenses.stdout).expect("licenses JSON");
    assert_eq!(value["schema_version"], "polyforge.licenses.v1");
    assert_eq!(value["component_count"], 10);
    assert_eq!(value["license_counts"]["GPL-3.0"], 2);
    let licenses_text = run(&[
        "licenses".as_ref(),
        root.as_os_str(),
        "--recorded".as_ref(),
        recorded.as_os_str(),
    ]);
    assert!(licenses_text.status.success(), "{}", text(&licenses_text));
    assert!(text(&licenses_text).contains("licenses for polyforge-supply-demo"));
    assert!(text(&licenses_text).contains("first-party"));

    let sbom = run(&[
        "sbom".as_ref(),
        root.as_os_str(),
        "--format".as_ref(),
        "cyclonedx".as_ref(),
        "--recorded".as_ref(),
        recorded.as_os_str(),
    ]);
    assert!(sbom.status.success(), "{}", text(&sbom));
    let sbom_value: Value = serde_json::from_slice(&sbom.stdout).expect("sbom JSON");
    let validator = cyclonedx_validator();
    let errors: Vec<String> = validator
        .iter_errors(&sbom_value)
        .map(|error| format!("{}: {error}", error.instance_path()))
        .collect();
    assert!(errors.is_empty(), "SBOM is not CycloneDX 1.7: {errors:?}");
    assert_eq!(sbom_value["bomFormat"], "CycloneDX");
    assert_eq!(sbom_value["specVersion"], "1.7");
    let sbom_again = run(&[
        "sbom".as_ref(),
        root.as_os_str(),
        "--format".as_ref(),
        "cyclonedx".as_ref(),
        "--recorded".as_ref(),
        recorded.as_os_str(),
    ]);
    assert_eq!(sbom.stdout, sbom_again.stdout, "SBOM is deterministic");
    let sbom_output = temp.path().join("reports/sbom.json");
    let sbom_written = run(&[
        "sbom".as_ref(),
        root.as_os_str(),
        "--format".as_ref(),
        "json".as_ref(),
        "--recorded".as_ref(),
        recorded.as_os_str(),
        "--output".as_ref(),
        sbom_output.as_os_str(),
    ]);
    assert!(sbom_written.status.success(), "{}", text(&sbom_written));
    assert!(text(&sbom_written).contains("wrote"));
    let written: Value =
        serde_json::from_slice(&fs::read(&sbom_output).expect("sbom output")).expect("JSON");
    assert_eq!(written, sbom_value);
    let bad_sbom = run(&[
        "sbom".as_ref(),
        root.as_os_str(),
        "--format".as_ref(),
        "spdx".as_ref(),
    ]);
    assert_eq!(bad_sbom.status.code(), Some(2));

    let normalized_cargo = run(&[
        "audit".as_ref(),
        "normalize".as_ref(),
        "--tool".as_ref(),
        "cargo-audit".as_ref(),
        "--input".as_ref(),
        root.join("analyzer-output/cargo-audit.json").as_os_str(),
    ]);
    assert!(
        normalized_cargo.status.success(),
        "{}",
        text(&normalized_cargo)
    );
    let value: Value =
        serde_json::from_slice(&normalized_cargo.stdout).expect("normalized cargo audit");
    assert_eq!(value["schema_version"], "polyforge.audit.v1");
    assert_eq!(value["tool"], "cargo-audit");
    assert_eq!(value["vulnerabilities"][0]["id"], "RUSTSEC-2026-0001");
    assert_eq!(value["diagnostics"][0]["severity"], "error");
    let normalized_output = temp.path().join("normalized/cargo-audit.json");
    let normalized_file = run(&[
        "audit".as_ref(),
        "normalize".as_ref(),
        "--tool".as_ref(),
        "cargo-audit".as_ref(),
        "--input".as_ref(),
        root.join("analyzer-output/cargo-audit.json").as_os_str(),
        "--output".as_ref(),
        normalized_output.as_os_str(),
    ]);
    assert!(
        normalized_file.status.success(),
        "{}",
        text(&normalized_file)
    );
    assert!(text(&normalized_file).contains("wrote"));
    assert!(normalized_output.is_file());
    let bad_tool = run(&[
        "audit".as_ref(),
        "normalize".as_ref(),
        "--tool".as_ref(),
        "unknown".as_ref(),
        "--input".as_ref(),
        root.join("analyzer-output/cargo-audit.json").as_os_str(),
    ]);
    assert_eq!(bad_tool.status.code(), Some(2));
    let audit_plan = run(&[
        "audit".as_ref(),
        "plan".as_ref(),
        root.as_os_str(),
        "--json".as_ref(),
    ]);
    assert!(audit_plan.status.success(), "{}", text(&audit_plan));
    let value: Value = serde_json::from_slice(&audit_plan.stdout).expect("audit plan");
    assert_eq!(value["schema_version"], "polyforge.plan.v1");
    assert_eq!(value["nodes"].as_array().map(Vec::len), Some(4));
    let audit_plan_text = run(&["audit".as_ref(), "plan".as_ref(), root.as_os_str()]);
    assert!(text(&audit_plan_text).contains("audit plan: nodes=4"));

    let policy = run(&[
        "policy".as_ref(),
        "check".as_ref(),
        root.as_os_str(),
        "--recorded".as_ref(),
        recorded.as_os_str(),
        "--audit".as_ref(),
        normalized_output.as_os_str(),
        "--json".as_ref(),
    ]);
    assert_eq!(policy.status.code(), Some(3), "{}", text(&policy));
    let value: Value = serde_json::from_slice(&policy.stdout).expect("policy JSON");
    assert_eq!(value["schema_version"], "polyforge.policy.v1");
    assert_eq!(value["passed"], false);
    assert!(value["error_count"].as_u64().unwrap_or(0) >= 8);
    assert_eq!(
        value["missing_lockfile_ecosystems"],
        serde_json::json!(["golang"])
    );
    let policy_text = run(&[
        "policy".as_ref(),
        "check".as_ref(),
        root.as_os_str(),
        "--recorded".as_ref(),
        recorded.as_os_str(),
    ]);
    assert_eq!(policy_text.status.code(), Some(3));
    assert!(text(&policy_text).contains("policy check: failed"));

    let bad_recorded = temp.path().join("bad-recorded.json");
    fs::write(&bad_recorded, "{\"schema_version\":\"wrong\"}").expect("bad recorded");
    let bad_licenses = run(&[
        "licenses".as_ref(),
        root.as_os_str(),
        "--recorded".as_ref(),
        bad_recorded.as_os_str(),
    ]);
    assert_eq!(bad_licenses.status.code(), Some(2));
    let invalid_audit = temp.path().join("invalid-audit.json");
    fs::write(
        &invalid_audit,
        "{\"schema_version\":\"polyforge.audit.v1\"}",
    )
    .expect("invalid audit");
    let bad_policy = run(&[
        "policy".as_ref(),
        "check".as_ref(),
        root.as_os_str(),
        "--recorded".as_ref(),
        recorded.as_os_str(),
        "--audit".as_ref(),
        invalid_audit.as_os_str(),
    ]);
    assert_eq!(bad_policy.status.code(), Some(2));
}

#[test]
fn cli_plugins_diagnostics_and_summary() {
    let plugin_root = repo_root().join("fixtures/polyforge-plugin");
    let detect = run(&[
        "detect".as_ref(),
        plugin_root.as_os_str(),
        "--json".as_ref(),
    ]);
    assert!(detect.status.success(), "{}", text(&detect));
    let value: Value = serde_json::from_slice(&detect.stdout).expect("detect JSON");
    assert_eq!(value["packages"].as_array().map(Vec::len), Some(2));
    assert!(value["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .all(|package| package["kind"] == "plugin:cmake"));
    let plan = run(&[
        "plan".as_ref(),
        "build".as_ref(),
        plugin_root.as_os_str(),
        "--package".as_ref(),
        "root".as_ref(),
        "--json".as_ref(),
    ]);
    assert!(plan.status.success(), "{}", text(&plan));
    let value: Value = serde_json::from_slice(&plan.stdout).expect("plan JSON");
    let ids: Vec<&str> = value["nodes"]
        .as_array()
        .expect("nodes")
        .iter()
        .map(|node| node["task_id"].as_str().expect("task id"))
        .collect();
    assert_eq!(ids, vec!["//root:configure", "//root:build"]);

    let summary_json = run(&[
        "summary".as_ref(),
        plugin_root.as_os_str(),
        "--format".as_ref(),
        "json".as_ref(),
    ]);
    assert!(summary_json.status.success(), "{}", text(&summary_json));
    let value: Value = serde_json::from_slice(&summary_json.stdout).expect("summary JSON");
    assert_eq!(value["schema_version"], "polyforge.summary.v1");
    assert_eq!(value["packages"]["total"], 2);
    assert_eq!(value["packages"]["by_language"]["plugin:cmake"], 2);
    assert_eq!(value["tasks"], 4);
    let summary_shortcut = run(&[
        "summary".as_ref(),
        plugin_root.as_os_str(),
        "--json".as_ref(),
    ]);
    assert_eq!(summary_json.stdout, summary_shortcut.stdout);
    let summary_md = run(&["summary".as_ref(), plugin_root.as_os_str()]);
    assert!(summary_md.status.success(), "{}", text(&summary_md));
    let markdown = String::from_utf8_lossy(&summary_md.stdout);
    assert!(markdown.starts_with("# PolyForge Summary: polyforge-plugin-demo"));
    assert!(markdown.contains("| root | polyforge-plugin-demo | plugin:cmake | CMakeLists.txt |"));
    assert!(markdown.contains("## Diagnostics"));
    let bad_summary = run(&[
        "summary".as_ref(),
        plugin_root.as_os_str(),
        "--format".as_ref(),
        "html".as_ref(),
    ]);
    assert_eq!(bad_summary.status.code(), Some(2));

    let diagnostics = run(&[
        "diagnostics".as_ref(),
        plugin_root.as_os_str(),
        "--json".as_ref(),
    ]);
    assert!(diagnostics.status.success(), "{}", text(&diagnostics));
    let value: Value = serde_json::from_slice(&diagnostics.stdout).expect("diagnostics JSON");
    assert_eq!(value["schema_version"], "polyforge.diagnostics.v1");
    assert_eq!(value["counts"]["total"], 0);
    let polyglot = fixture();
    let diagnostics_text = run(&["diagnostics".as_ref(), polyglot.as_os_str()]);
    assert!(
        diagnostics_text.status.success(),
        "{}",
        text(&diagnostics_text)
    );
    assert!(text(&diagnostics_text).contains("diagnostics for polyforge-demo"));
    let diagnostics_json = run(&[
        "diagnostics".as_ref(),
        polyglot.as_os_str(),
        "--json".as_ref(),
    ]);
    assert!(
        diagnostics_json.status.success(),
        "{}",
        text(&diagnostics_json)
    );
    let value: Value = serde_json::from_slice(&diagnostics_json.stdout).expect("diagnostics JSON");
    assert!(value["counts"]["warning"].as_u64().unwrap_or(0) >= 1);
    assert!(value["diagnostics"]
        .as_array()
        .expect("diagnostics")
        .iter()
        .any(|diagnostic| diagnostic["code"] == "polyforge.task.missing_command"));
}

#[test]
fn cli_task_ids_strict_reproducibility_and_explain_forms() {
    let root = fixture();
    let plan_target = run(&[
        "plan".as_ref(),
        "//crates/api:build".as_ref(),
        root.as_os_str(),
        "--json".as_ref(),
    ]);
    assert!(plan_target.status.success(), "{}", text(&plan_target));
    let plan_filtered = run(&[
        "plan".as_ref(),
        "build".as_ref(),
        root.as_os_str(),
        "--package".as_ref(),
        "crates/api".as_ref(),
        "--json".as_ref(),
    ]);
    assert_eq!(plan_target.stdout, plan_filtered.stdout);
    let bad_target = run(&[
        "plan".as_ref(),
        "//crates/api:build".as_ref(),
        root.as_os_str(),
        "--package".as_ref(),
        "apps/web".as_ref(),
    ]);
    assert_eq!(bad_target.status.code(), Some(2));
    let invalid_target = run(&["plan".as_ref(), "//crates/api".as_ref(), root.as_os_str()]);
    assert_eq!(invalid_target.status.code(), Some(2));
    let cache_target = run(&[
        "cache".as_ref(),
        "//crates/api:build".as_ref(),
        root.as_os_str(),
        "--json".as_ref(),
    ]);
    assert!(cache_target.status.success(), "{}", text(&cache_target));
    let value: Value = serde_json::from_slice(&cache_target.stdout).expect("cache JSON");
    assert_eq!(value["task"], "build");
    assert_eq!(value["package_filter"], "crates/api");
    assert_eq!(value["entries"].as_array().map(Vec::len), Some(2));

    let explain_package = run(&[
        "explain".as_ref(),
        "package".as_ref(),
        "crates/api".as_ref(),
        root.as_os_str(),
        "--json".as_ref(),
    ]);
    assert!(
        explain_package.status.success(),
        "{}",
        text(&explain_package)
    );
    let value: Value = serde_json::from_slice(&explain_package.stdout).expect("package explain");
    assert_eq!(value["kind"], "package");
    assert_eq!(value["package"]["id"], "crates/api");
    let explain_package_text = run(&[
        "explain".as_ref(),
        "package".as_ref(),
        "crates/api".as_ref(),
        root.as_os_str(),
    ]);
    assert!(text(&explain_package_text).contains("package crates/api"));
    let explain_task = run(&[
        "explain".as_ref(),
        "task".as_ref(),
        "//crates/api:build".as_ref(),
        root.as_os_str(),
        "--json".as_ref(),
    ]);
    assert!(explain_task.status.success(), "{}", text(&explain_task));
    let value: Value = serde_json::from_slice(&explain_task.stdout).expect("task explain");
    assert_eq!(value["kind"], "task");
    let wrong_kind = run(&[
        "explain".as_ref(),
        "package".as_ref(),
        "//crates/api:build".as_ref(),
        root.as_os_str(),
    ]);
    assert_eq!(wrong_kind.status.code(), Some(2));
    let explain_affected = run(&[
        "explain".as_ref(),
        "affected".as_ref(),
        "apps/web".as_ref(),
        root.as_os_str(),
        "--changed".as_ref(),
        "crates/core/src/lib.rs".as_ref(),
        "--run".as_ref(),
        "build".as_ref(),
        "--json".as_ref(),
    ]);
    assert!(
        explain_affected.status.success(),
        "{}",
        text(&explain_affected)
    );
    let value: Value = serde_json::from_slice(&explain_affected.stdout).expect("affected explain");
    assert_eq!(value["schema_version"], "polyforge.explain-affected.v1");
    assert_eq!(value["affected"], true);
    assert_eq!(value["direct"], false);
    assert_eq!(value["via"], "crates/core");
    assert_eq!(
        value["affected_tasks"],
        serde_json::json!(["//apps/web:build"])
    );
    let explain_affected_text = run(&[
        "explain".as_ref(),
        "affected".as_ref(),
        "apps/web".as_ref(),
        root.as_os_str(),
        "--changed".as_ref(),
        "crates/core/src/lib.rs".as_ref(),
        "--run".as_ref(),
        "build".as_ref(),
    ]);
    assert!(explain_affected_text.status.success());
    assert!(text(&explain_affected_text).contains("affected apps/web: yes"));
    assert!(text(&explain_affected_text).contains("//apps/web:build"));
    let explain_affected_missing = run(&[
        "explain".as_ref(),
        "affected".as_ref(),
        "apps/web".as_ref(),
        root.as_os_str(),
    ]);
    assert_eq!(explain_affected_missing.status.code(), Some(2));
    let explain_affected_unknown = run(&[
        "explain".as_ref(),
        "affected".as_ref(),
        "missing-pkg".as_ref(),
        root.as_os_str(),
        "--changed".as_ref(),
        "crates/core/src/lib.rs".as_ref(),
    ]);
    assert_eq!(explain_affected_unknown.status.code(), Some(2));
    let affected_alias = run(&[
        "affected".as_ref(),
        root.as_os_str(),
        "--changed".as_ref(),
        "tools/cli/main.go".as_ref(),
        "--run".as_ref(),
        "build".as_ref(),
        "--json".as_ref(),
    ]);
    assert!(affected_alias.status.success(), "{}", text(&affected_alias));
    let value: Value = serde_json::from_slice(&affected_alias.stdout).expect("affected alias");
    assert_eq!(
        value["affected_tasks"],
        serde_json::json!(["//tools/cli:build"])
    );
    let affected_since = run(&[
        "affected".as_ref(),
        root.as_os_str(),
        "--since".as_ref(),
        "definitely-missing-ref".as_ref(),
    ]);
    assert_eq!(affected_since.status.code(), Some(2));

    let temp = tempfile::tempdir().expect("temp dir");
    let strict_root = temp.path().join("strict-ws");
    fs::create_dir_all(&strict_root).expect("strict dir");
    fs::write(
        strict_root.join("Forge.toml"),
        "[workspace]\nname = \"strict-demo\"\n[tools]\nsynthetic = \"1\"\n[package]\nname = \"pkg\"\n[tasks.build]\nargv = [\"tool\", \"build\"]\n[tasks.test]\nargv = [\"tool\", \"test\"]\n",
    )
    .expect("Forge.toml");
    let hex_a = "a".repeat(64);
    let hex_b = "b".repeat(64);
    let profile = temp.path().join("strict-profile.json");
    let generated = run(&[
        "worker-profile".as_ref(),
        "build".as_ref(),
        strict_root.as_os_str(),
        "--rootfs-sha256".as_ref(),
        hex_a.as_ref(),
        "--sbom-sha256".as_ref(),
        hex_b.as_ref(),
        "--reviewer".as_ref(),
        "owner".as_ref(),
        "--review-date".as_ref(),
        "2026-12-24".as_ref(),
        "--runtime-version".as_ref(),
        "release-20261222.0".as_ref(),
        "--output".as_ref(),
        profile.as_os_str(),
    ]);
    assert!(generated.status.success(), "{}", text(&generated));
    let build_without_lock = run(&[
        "build".as_ref(),
        strict_root.as_os_str(),
        "--profile".as_ref(),
        profile.as_os_str(),
        "--image".as_ref(),
        temp.path().join("unused.tar").as_os_str(),
        "--output".as_ref(),
        temp.path().join("out1").as_os_str(),
        "--strict".as_ref(),
    ]);
    assert_eq!(build_without_lock.status.code(), Some(3));
    assert!(text(&build_without_lock).contains("strict reproducibility"));
    let test_without_lock = run(&[
        "test".as_ref(),
        strict_root.as_os_str(),
        "--profile".as_ref(),
        profile.as_os_str(),
        "--image".as_ref(),
        temp.path().join("unused.tar").as_os_str(),
        "--strict".as_ref(),
    ]);
    assert_eq!(test_without_lock.status.code(), Some(3));

    let lock = run(&[
        "lock".as_ref(),
        strict_root.as_os_str(),
        "--output".as_ref(),
        strict_root.join("Forge.lock").as_os_str(),
    ]);
    assert!(lock.status.success(), "{}", text(&lock));
    let strict_ok_preflight = run(&[
        "build".as_ref(),
        strict_root.as_os_str(),
        "--profile".as_ref(),
        profile.as_os_str(),
        "--image".as_ref(),
        temp.path().join("unused.tar").as_os_str(),
        "--output".as_ref(),
        temp.path().join("out2").as_os_str(),
        "--strict".as_ref(),
    ]);
    assert!(
        strict_ok_preflight.status.code() != Some(3),
        "{}",
        text(&strict_ok_preflight)
    );
    assert!(!text(&strict_ok_preflight).contains("strict reproducibility"));

    let lock_path = strict_root.join("Forge.lock");
    let lock_text = fs::read_to_string(&lock_path).expect("lock text");
    fs::write(&lock_path, lock_text.replace("0.1.0", "0.0.0")).expect("drift lock");
    let strict_drift = run(&[
        "build".as_ref(),
        strict_root.as_os_str(),
        "--profile".as_ref(),
        profile.as_os_str(),
        "--image".as_ref(),
        temp.path().join("unused.tar").as_os_str(),
        "--strict".as_ref(),
    ]);
    assert_eq!(strict_drift.status.code(), Some(3));
    assert!(text(&strict_drift).contains("lock drift"));

    fs::write(
        strict_root.join("Forge.toml"),
        "[workspace]\nname = \"strict-demo\"\n[package]\nname = \"pkg\"\n[tasks.build]\nargv = [\"tool\", \"build\"]\n",
    )
    .expect("no-tools Forge.toml");
    let lock_again = run(&[
        "lock".as_ref(),
        strict_root.as_os_str(),
        "--output".as_ref(),
        lock_path.as_os_str(),
    ]);
    assert!(lock_again.status.success(), "{}", text(&lock_again));
    let strict_no_tools = run(&[
        "build".as_ref(),
        strict_root.as_os_str(),
        "--profile".as_ref(),
        profile.as_os_str(),
        "--image".as_ref(),
        temp.path().join("unused.tar").as_os_str(),
        "--strict".as_ref(),
    ]);
    assert_eq!(strict_no_tools.status.code(), Some(3));
    assert!(text(&strict_no_tools).contains("toolchain"));
}
