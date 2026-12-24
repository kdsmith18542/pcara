use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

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

fn run(args: &[&std::ffi::OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pcara"))
        .arg("polyforge")
        .args(args)
        .output()
        .expect("run pcara polyforge")
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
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
