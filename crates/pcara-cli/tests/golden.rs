use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

fn pcara() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pcara"));
    command.env(
        "PCARA_CONFIG_DIR",
        std::env::temp_dir().join(format!("pcara-test-config-empty-{}", std::process::id())),
    );
    command
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
        .canonicalize()
        .expect("fixture exists")
}

fn python_command() -> String {
    for candidate in ["python3", "python"] {
        if Command::new(candidate)
            .arg("--version")
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
        {
            return candidate.to_string();
        }
    }
    "python3".to_string()
}

fn run_scan(fixture_name: &str, output: &Path, extra: &[&str]) -> Output {
    let mut command = pcara();
    command
        .arg("scan")
        .arg(fixture(fixture_name))
        .arg("--output")
        .arg(output);
    for argument in extra {
        command.arg(argument);
    }
    command.output().expect("run pcara scan")
}

fn normalize_snapshot(mut value: serde_json::Value) -> serde_json::Value {
    value["created_at"] = serde_json::Value::String("1970-01-01T00:00:00Z".to_string());
    // Fixtures live inside this Git repository; host VCS state is volatile
    // and checked separately by unit tests.
    if let Some(repository) = value.get_mut("repository").and_then(|v| v.as_object_mut()) {
        repository.insert(
            "vcs".to_string(),
            serde_json::Value::String("none".to_string()),
        );
        repository.insert("origin".to_string(), serde_json::Value::Null);
        repository.insert("commit_sha".to_string(), serde_json::Value::Null);
        repository.insert("tree_hash".to_string(), serde_json::Value::Null);
        repository.insert("dirty".to_string(), serde_json::Value::Null);
    }
    value
}

fn read_json(path: &Path) -> serde_json::Value {
    let bytes = fs::read(path).expect("read json");
    serde_json::from_slice(&bytes).expect("parse json")
}

fn golden_path(name: &str, extension: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(format!("{name}.{extension}.json"))
}

fn assert_golden(name: &str, extension: &str, actual: &serde_json::Value) {
    let path = golden_path(name, extension);
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create golden directory");
        }
        fs::write(
            &path,
            serde_json::to_vec_pretty(actual).expect("serialize golden"),
        )
        .expect("write golden");
        return;
    }
    let expected = read_json(&path);
    assert_eq!(
        actual,
        &expected,
        "golden mismatch for {}; inspect and re-run with UPDATE_GOLDEN=1",
        path.display()
    );
}

fn scan_and_normalize(fixture_name: &str, output: &Path) -> (serde_json::Value, serde_json::Value) {
    let result = run_scan(fixture_name, output, &["--allow-partial"]);
    assert!(
        result.status.success(),
        "scan failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let snapshot = normalize_snapshot(read_json(&output.join("snapshot.json")));
    let graph = read_json(&output.join("graph.json"));
    (snapshot, graph)
}

#[test]
fn golden_python_basic() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (snapshot, graph) = scan_and_normalize("python-basic", temp.path());
    assert_golden("python-basic", "snapshot", &snapshot);
    assert_golden("python-basic", "graph", &graph);
}

#[test]
fn golden_typescript_basic() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (snapshot, graph) = scan_and_normalize("typescript-basic", temp.path());
    assert_golden("typescript-basic", "snapshot", &snapshot);
    assert_golden("typescript-basic", "graph", &graph);
}

#[test]
fn golden_rust_basic() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (snapshot, graph) = scan_and_normalize("rust-basic", temp.path());
    assert_golden("rust-basic", "snapshot", &snapshot);
    assert_golden("rust-basic", "graph", &graph);
}

#[test]
fn golden_solidity_basic() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (snapshot, graph) = scan_and_normalize("solidity-basic", temp.path());
    assert_golden("solidity-basic", "snapshot", &snapshot);
    assert_golden("solidity-basic", "graph", &graph);
}

#[test]
fn golden_polyglot_basic() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (snapshot, graph) = scan_and_normalize("polyglot-basic", temp.path());
    assert_golden("polyglot-basic", "snapshot", &snapshot);
    assert_golden("polyglot-basic", "graph", &graph);
}

#[test]
fn golden_malformed() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (snapshot, graph) = scan_and_normalize("malformed", temp.path());
    assert_golden("malformed", "snapshot", &snapshot);
    assert_golden("malformed", "graph", &graph);
}

#[test]
fn golden_http_openapi() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (snapshot, graph) = scan_and_normalize("http-openapi", temp.path());
    assert_golden("http-openapi", "snapshot", &snapshot);
    assert_golden("http-openapi", "graph", &graph);
}

#[test]
fn golden_grpc_basic() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (snapshot, graph) = scan_and_normalize("grpc-basic", temp.path());
    assert_golden("grpc-basic", "snapshot", &snapshot);
    assert_golden("grpc-basic", "graph", &graph);
}

#[test]
fn golden_ffi_c_basic() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (snapshot, graph) = scan_and_normalize("ffi-c-basic", temp.path());
    assert_golden("ffi-c-basic", "snapshot", &snapshot);
    assert_golden("ffi-c-basic", "graph", &graph);
}

#[test]
fn golden_phase2_extended() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (snapshot, graph) = scan_and_normalize("phase2-extended", temp.path());
    assert_golden("phase2-extended", "snapshot", &snapshot);
    assert_golden("phase2-extended", "graph", &graph);
    let kinds: std::collections::BTreeSet<&str> = snapshot["bridges"]
        .as_array()
        .expect("bridges")
        .iter()
        .filter_map(|bridge| bridge.get("kind").and_then(|kind| kind.as_str()))
        .collect();
    for kind in [
        "http",
        "grpc",
        "ffi",
        "message",
        "shared_config",
        "generated",
    ] {
        assert!(
            kinds.contains(kind),
            "missing bridge kind {kind}: {kinds:?}"
        );
    }
}

#[test]
fn scan_returns_partial_exit_code_without_flag() {
    let temp = tempfile::tempdir().expect("temp dir");
    let result = run_scan("python-basic", temp.path(), &[]);
    assert_eq!(
        result.status.code(),
        Some(4),
        "stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(temp.path().join("snapshot.json").exists());
    assert!(temp.path().join("graph.json").exists());
}

#[test]
fn determinism_across_runs_and_output_directories() {
    let temp = tempfile::tempdir().expect("temp dir");
    let first = temp.path().join("first");
    let second = temp.path().join("second");
    let (first_snapshot, first_graph) = scan_and_normalize("python-basic", &first);
    let (second_snapshot, second_graph) = scan_and_normalize("python-basic", &second);
    assert_eq!(first_snapshot, second_snapshot);
    assert_eq!(first_graph, second_graph);
    assert_eq!(
        first_snapshot["snapshot_id"],
        second_snapshot["snapshot_id"]
    );
}

#[test]
fn output_inside_the_repository_is_not_scanned_as_input() {
    let temp = tempfile::tempdir().expect("temp dir");
    let repo = temp.path().join("repo");
    fs::create_dir_all(repo.join("src")).expect("create repo");
    fs::write(repo.join("src/app.py"), "def app():\n    return 1\n").expect("write source");
    let output = repo.join("scan-out");

    let first = pcara()
        .arg("scan")
        .arg(&repo)
        .arg("--output")
        .arg(&output)
        .output()
        .expect("first scan");
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let first_snapshot = normalize_snapshot(read_json(&output.join("snapshot.json")));

    let second = pcara()
        .arg("scan")
        .arg(&repo)
        .arg("--output")
        .arg(&output)
        .arg("--force")
        .output()
        .expect("second scan");
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    let second_snapshot = normalize_snapshot(read_json(&output.join("snapshot.json")));

    assert_eq!(
        first_snapshot["snapshot_id"],
        second_snapshot["snapshot_id"]
    );
    assert_eq!(first_snapshot["files"], second_snapshot["files"]);
    assert_eq!(first_snapshot["exclusions"], second_snapshot["exclusions"]);
    assert!(!second_snapshot["exclusions"]
        .as_array()
        .expect("exclusions")
        .iter()
        .any(|exclusion| exclusion["path"] == "scan-out/snapshot.json"));
}

#[test]
fn output_must_not_be_the_scan_root() {
    let temp = tempfile::tempdir().expect("temp dir");
    fs::write(temp.path().join("app.py"), "x = 1\n").expect("write source");
    let result = pcara()
        .arg("scan")
        .arg(temp.path())
        .arg("--output")
        .arg(temp.path())
        .output()
        .expect("run scan");
    assert_eq!(result.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&result.stderr).contains("scan root"));
}

#[test]
fn scan_refuses_non_empty_output_without_force() {
    let temp = tempfile::tempdir().expect("temp dir");
    let output = temp.path().join("out");
    fs::create_dir_all(&output).expect("create output");
    fs::write(output.join("stale.txt"), b"stale").expect("write stale");

    let refused = run_scan("python-basic", &output, &["--allow-partial"]);
    assert_eq!(refused.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&refused.stderr).contains("--force"));

    let forced = run_scan("python-basic", &output, &["--allow-partial", "--force"]);
    assert!(
        forced.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&forced.stderr)
    );
}

#[test]
fn validate_accepts_generated_exports_and_rejects_corruption() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (_, _) = scan_and_normalize("python-basic", temp.path());

    for file in ["snapshot.json", "graph.json"] {
        let output = pcara()
            .arg("validate")
            .arg(temp.path().join(file))
            .output()
            .expect("run validate");
        assert!(
            output.status.success(),
            "{}: {}",
            file,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let mut snapshot = read_json(&temp.path().join("snapshot.json"));
    snapshot["files"][0]["content_sha256"] = serde_json::Value::String("0".repeat(64));
    let corrupt = temp.path().join("corrupt.json");
    fs::write(
        &corrupt,
        serde_json::to_vec_pretty(&snapshot).expect("serialize corrupt snapshot"),
    )
    .expect("write corrupt snapshot");
    let output = pcara()
        .arg("validate")
        .arg(&corrupt)
        .output()
        .expect("run validate");
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid"));
}

#[test]
fn languages_reports_capability_tiers() {
    let output = pcara()
        .arg("languages")
        .arg(fixture("python-basic"))
        .arg("--json")
        .output()
        .expect("run languages");
    assert!(output.status.success());
    let languages: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("parse languages json");
    let python = languages
        .as_array()
        .expect("language array")
        .iter()
        .find(|language| language["language_id"] == "python")
        .expect("python detected");
    assert_eq!(python["file_count"], 4);
    assert_eq!(python["grammar"]["name"], "tree-sitter-python");
    let capability = |id: &str| {
        python["capabilities"]
            .as_array()
            .expect("capabilities")
            .iter()
            .find(|capability| capability["id"] == id)
            .unwrap_or_else(|| panic!("{id} capability"))["status"]
            .as_str()
            .expect("status")
    };
    assert_eq!(capability("syntax"), "partial");
    assert_eq!(capability("imports"), "partial");
    assert_eq!(capability("references"), "heuristic");
    assert_eq!(capability("call-graph"), "unsupported");
    assert_eq!(capability("bridge-extraction"), "unsupported");
}

#[test]
fn doctor_exits_zero() {
    let output = pcara().arg("doctor").output().expect("run doctor");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("ready for local scans"));
}

#[test]
fn exports_use_relative_paths_and_content_derived_ids() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (snapshot, graph) = scan_and_normalize("polyglot-basic", temp.path());
    for file in snapshot["files"].as_array().expect("files") {
        let path = file["path"].as_str().expect("path");
        assert!(!path.starts_with('/'));
        assert!(!path.contains('\\'));
    }
    assert!(snapshot["snapshot_id"]
        .as_str()
        .expect("snapshot id")
        .starts_with("pcara:sha256:"));
    for edge in graph["edges"].as_array().expect("edges") {
        assert!(edge["edge_id"]
            .as_str()
            .expect("edge id")
            .starts_with("edge:sha256:"));
    }
}

#[test]
fn scan_without_output_uses_the_documented_default() {
    let temp = tempfile::tempdir().expect("temp dir");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo).expect("create repo");
    fs::write(repo.join("app.py"), "def app():\n    return 1\n").expect("write source");

    let result = pcara()
        .current_dir(temp.path())
        .arg("scan")
        .arg(&repo)
        .output()
        .expect("run scan");
    assert!(
        result.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(temp.path().join("pcara-out/snapshot.json").exists());
    assert!(temp.path().join("pcara-out/graph.json").exists());
}

#[test]
fn output_parent_traversal_cannot_escape_to_the_scan_root() {
    let temp = tempfile::tempdir().expect("temp dir");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo).expect("create repo");
    fs::write(repo.join("app.py"), "x = 1\n").expect("write source");

    let result = pcara()
        .arg("scan")
        .arg(&repo)
        .arg("--output")
        .arg(repo.join("not-yet-created/.."))
        .arg("--force")
        .output()
        .expect("run scan");
    assert_eq!(
        result.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stderr).contains("scan root"));
    assert!(!repo.join("snapshot.json").exists());
}

#[cfg(unix)]
#[test]
fn symlinked_output_into_the_scan_root_is_refused() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().expect("temp dir");
    let repo = temp.path().join("repo");
    let outside = temp.path().join("outside");
    fs::create_dir_all(&repo).expect("create repo");
    fs::create_dir_all(&outside).expect("create outside");
    fs::write(repo.join("app.py"), "x = 1\n").expect("write source");
    let link = outside.join("link");
    symlink(&repo, &link).expect("create symlink");

    let result = pcara()
        .arg("scan")
        .arg(&repo)
        .arg("--output")
        .arg(&link)
        .arg("--force")
        .output()
        .expect("run scan");
    assert_eq!(
        result.status.code(),
        Some(2),
        "stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!repo.join("snapshot.json").exists());
}

#[test]
fn empty_profile_is_rejected_as_a_usage_error() {
    let temp = tempfile::tempdir().expect("temp dir");
    let result = run_scan("python-basic", temp.path(), &["--profile", ""]);
    assert_eq!(result.status.code(), Some(2));
}

#[test]
fn symbol_and_import_ids_survive_line_shifts() {
    let temp = tempfile::tempdir().expect("temp dir");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo).expect("create repo");
    let source = "import os\n\ndef first():\n    return 1\n";
    fs::write(repo.join("app.py"), source).expect("write source");

    let scan = |output: &Path| {
        let result = pcara()
            .arg("scan")
            .arg(&repo)
            .arg("--output")
            .arg(output)
            .output()
            .expect("run scan");
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        read_json(&output.join("snapshot.json"))
    };

    let first = scan(&temp.path().join("out1"));
    fs::write(repo.join("app.py"), format!("# shifted\n\n\n{source}")).expect("rewrite source");
    let second = scan(&temp.path().join("out2"));

    let symbol_id = |snapshot: &serde_json::Value| {
        snapshot["symbols"]
            .as_array()
            .expect("symbols")
            .iter()
            .find(|symbol| symbol["qualified_name"] == "app.first")
            .and_then(|symbol| symbol["symbol_id"].as_str())
            .expect("first symbol")
            .to_string()
    };
    let dependency_id = |snapshot: &serde_json::Value| {
        snapshot["imports"]
            .as_array()
            .expect("imports")
            .iter()
            .find(|dependency| dependency["target"] == "os")
            .and_then(|dependency| dependency["dependency_id"].as_str())
            .expect("os import")
            .to_string()
    };

    assert_eq!(symbol_id(&first), symbol_id(&second));
    assert_eq!(dependency_id(&first), dependency_id(&second));
}

#[test]
fn deeply_nested_source_is_partial_not_a_crash() {
    let temp = tempfile::tempdir().expect("temp dir");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo).expect("create repo");
    let depth = 5_000;
    let source = format!("x = {}1{}\n", "(".repeat(depth), ")".repeat(depth));
    fs::write(repo.join("deep.py"), source).expect("write source");

    let output = temp.path().join("out");
    let result = pcara()
        .arg("scan")
        .arg(&repo)
        .arg("--output")
        .arg(&output)
        .arg("--allow-partial")
        .output()
        .expect("run scan");
    assert!(
        result.status.code().is_some(),
        "scan terminated by a signal: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(
        result.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(!String::from_utf8_lossy(&result.stderr).contains("stack overflow"));
    let validate = pcara()
        .arg("validate")
        .arg(output.join("snapshot.json"))
        .output()
        .expect("validate snapshot");
    assert!(
        validate.status.success(),
        "{}",
        String::from_utf8_lossy(&validate.stderr)
    );
}

#[test]
fn validate_directory_pair_and_detect_cross_artifact_mismatch() {
    let temp = tempfile::tempdir().expect("temp dir");
    let output = temp.path().join("out");
    scan_and_normalize("http-openapi", &output);

    let valid = pcara()
        .arg("validate")
        .arg(&output)
        .arg("--json")
        .output()
        .expect("validate directory");
    assert!(
        valid.status.success(),
        "{}",
        String::from_utf8_lossy(&valid.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&valid.stdout).expect("validate json");
    assert_eq!(report["artifact"], "export-pair");
    assert_eq!(report["valid"], true);

    let mut graph = read_json(&output.join("graph.json"));
    graph["snapshot_id"] = serde_json::Value::String(
        "pcara:sha256:0000000000000000000000000000000000000000000000000000000000000000".to_string(),
    );
    fs::write(
        output.join("graph.json"),
        serde_json::to_vec_pretty(&graph).expect("serialize graph"),
    )
    .expect("write graph");
    let invalid = pcara()
        .arg("validate")
        .arg(&output)
        .output()
        .expect("validate mismatched pair");
    assert_eq!(invalid.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("snapshot_id"));
}

#[test]
fn graph_and_export_formats_work_from_export_directory() {
    let temp = tempfile::tempdir().expect("temp dir");
    let output = temp.path().join("out");
    scan_and_normalize("http-openapi", &output);

    for format in ["json", "jsonl", "dot", "graphml"] {
        let result = pcara()
            .arg("graph")
            .arg(&output)
            .arg("--format")
            .arg(format)
            .output()
            .expect("run graph export");
        assert!(
            result.status.success(),
            "{format}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(!result.stdout.is_empty());
    }
    let dot = pcara()
        .arg("graph")
        .arg(&output)
        .arg("--format")
        .arg("dot")
        .output()
        .expect("dot");
    let dot_text = String::from_utf8_lossy(&dot.stdout);
    assert!(dot_text.contains("bridges_to"));
    assert!(dot_text.contains("digraph pcara"));

    let jsonl = pcara()
        .arg("export")
        .arg(&output)
        .arg("--format")
        .arg("jsonl")
        .output()
        .expect("export jsonl");
    assert!(jsonl.status.success());
    let jsonl_text = String::from_utf8_lossy(&jsonl.stdout);
    assert!(jsonl_text
        .lines()
        .next()
        .expect("header")
        .contains("project-snapshot"));
    assert!(jsonl_text
        .lines()
        .any(|line| line.contains("\"type\":\"bridge\"")));

    let markdown = pcara()
        .arg("export")
        .arg(&output)
        .arg("--format")
        .arg("markdown")
        .arg("--output")
        .arg(temp.path().join("report.md"))
        .output()
        .expect("export markdown");
    assert!(markdown.status.success());
    let report = fs::read_to_string(temp.path().join("report.md")).expect("report");
    assert!(report.contains("# PCARA Repository Analysis Report"));
    assert!(report.contains("Cross-language bridges"));
}

#[test]
fn compare_snapshots_reports_modified_file_and_symbol_changes() {
    let temp = tempfile::tempdir().expect("temp dir");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo).expect("repo");
    fs::write(repo.join("app.py"), "def first():\n    return 1\n").expect("source");
    let out_a = temp.path().join("a");
    let scan_a = pcara()
        .arg("scan")
        .arg(&repo)
        .arg("--output")
        .arg(&out_a)
        .output()
        .expect("scan a");
    assert!(scan_a.status.success());
    fs::write(
        repo.join("app.py"),
        "def first():\n    return 2\n\ndef second():\n    return 3\n",
    )
    .expect("updated source");
    let out_b = temp.path().join("b");
    let scan_b = pcara()
        .arg("scan")
        .arg(&repo)
        .arg("--output")
        .arg(&out_b)
        .output()
        .expect("scan b");
    assert!(scan_b.status.success());

    let compare = pcara()
        .arg("compare")
        .arg(out_a.join("snapshot.json"))
        .arg(out_b.join("snapshot.json"))
        .arg("--json")
        .output()
        .expect("compare");
    assert!(
        compare.status.success(),
        "{}",
        String::from_utf8_lossy(&compare.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&compare.stdout).expect("compare json");
    assert_eq!(report["changed"], true);
    assert_eq!(report["files"]["modified"][0]["path"], "app.py");
    assert!(report["symbols"]["added"]
        .as_array()
        .expect("added symbols")
        .iter()
        .any(|entry| entry["qualified_name"] == "app.second"));
}

#[test]
fn workspace_scan_verify_backup_export_and_no_service_startup() {
    let temp = tempfile::tempdir().expect("temp dir");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo).expect("repo");
    fs::write(repo.join("app.py"), "def answer():\n    return 42\n").expect("source");
    let out = temp.path().join("out");
    let scan = pcara()
        .arg("scan")
        .arg(&repo)
        .arg("--workspace")
        .arg(&repo)
        .arg("--output")
        .arg(&out)
        .arg("--json")
        .output()
        .expect("scan with workspace");
    assert!(
        scan.status.success(),
        "{}",
        String::from_utf8_lossy(&scan.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&scan.stdout).expect("scan summary");
    let snapshot_id = summary["snapshot_id"]
        .as_str()
        .expect("snapshot id")
        .to_string();
    let workspace_db = summary["workspace_db"].as_str().expect("workspace db");
    assert!(
        Path::new(workspace_db).ends_with(Path::new(".pcara").join("workspace.db")),
        "unexpected workspace db path: {workspace_db}"
    );
    assert!(repo.join(".pcara/workspace.db").is_file());
    assert_eq!(summary["cache_hits"], 0);
    assert!(summary["cache_misses"].as_u64().expect("misses") >= 1);

    let scan_again = pcara()
        .arg("scan")
        .arg(&repo)
        .arg("--workspace")
        .arg(&repo)
        .arg("--output")
        .arg(temp.path().join("out-2"))
        .arg("--json")
        .output()
        .expect("scan with warm cache");
    assert!(
        scan_again.status.success(),
        "{}",
        String::from_utf8_lossy(&scan_again.stderr)
    );
    let warm_summary: serde_json::Value =
        serde_json::from_slice(&scan_again.stdout).expect("warm scan summary");
    assert!(warm_summary["cache_hits"].as_u64().expect("hits") >= 1);
    assert_eq!(warm_summary["cache_misses"], 0);
    assert_eq!(warm_summary["snapshot_id"], summary["snapshot_id"]);

    let no_cache = pcara()
        .arg("scan")
        .arg(&repo)
        .arg("--workspace")
        .arg(&repo)
        .arg("--no-cache")
        .arg("--output")
        .arg(temp.path().join("out-3"))
        .arg("--json")
        .output()
        .expect("scan with --no-cache");
    assert!(no_cache.status.success());
    let no_cache_summary: serde_json::Value =
        serde_json::from_slice(&no_cache.stdout).expect("no-cache summary");
    assert_eq!(no_cache_summary["cache_hits"], 0);
    assert!(no_cache_summary["cache_misses"].as_u64().expect("misses") >= 1);

    let verify = pcara()
        .arg("workspace")
        .arg("verify")
        .arg(&repo)
        .arg("--json")
        .output()
        .expect("workspace verify");
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&verify.stdout).expect("verify json");
    assert_eq!(report["ok"], true);
    assert_eq!(report["checked_snapshots"], 1);
    assert_eq!(report["checked_artifacts"], 2);

    let inspect = pcara()
        .arg("workspace")
        .arg("inspect")
        .arg(&repo)
        .arg("--json")
        .output()
        .expect("workspace inspect");
    assert!(inspect.status.success());
    let info: serde_json::Value = serde_json::from_slice(&inspect.stdout).expect("inspect json");
    assert_eq!(info["snapshot_count"], 1);

    let backup_dir = temp.path().join("backup");
    let backup = pcara()
        .arg("workspace")
        .arg("backup")
        .arg(&repo)
        .arg(&backup_dir)
        .output()
        .expect("workspace backup");
    assert!(
        backup.status.success(),
        "{}",
        String::from_utf8_lossy(&backup.stderr)
    );
    assert!(backup_dir.join("workspace.db").is_file());

    let restore = temp.path().join("restored");
    let export = pcara()
        .arg("workspace")
        .arg("export")
        .arg(&backup_dir)
        .arg(&snapshot_id)
        .arg(&restore)
        .output()
        .expect("workspace export");
    assert!(
        export.status.success(),
        "{}",
        String::from_utf8_lossy(&export.stderr)
    );
    let validate = pcara()
        .arg("validate")
        .arg(&restore)
        .output()
        .expect("validate restored export");
    assert!(
        validate.status.success(),
        "{}",
        String::from_utf8_lossy(&validate.stderr)
    );
}

#[test]
fn unicode_crlf_bom_nul_and_raw_byte_determinism() {
    let temp = tempfile::tempdir().expect("temp dir");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo).expect("repo");
    fs::write(
        repo.join("unicode.py"),
        "x = \"😀\"; y = 1\r\ndef answer():\r\n    return y\r\n",
    )
    .expect("unicode crlf");
    fs::write(repo.join("bom.py"), b"\xef\xbb\xbfvalue = 1\n").expect("bom");
    fs::write(repo.join("binary.py"), b"before\x00after").expect("nul");
    let out_a = temp.path().join("out-a");
    let out_b = temp.path().join("out-b");
    for output in [&out_a, &out_b] {
        let result = pcara()
            .arg("scan")
            .arg(&repo)
            .arg("--output")
            .arg(output)
            .arg("--allow-partial")
            .output()
            .expect("scan");
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    }
    let graph_a = fs::read(out_a.join("graph.json")).expect("graph a");
    let graph_b = fs::read(out_b.join("graph.json")).expect("graph b");
    assert_eq!(graph_a, graph_b, "graph bytes must be deterministic");
    let snapshot_a = normalize_snapshot(read_json(&out_a.join("snapshot.json")));
    let snapshot_b = normalize_snapshot(read_json(&out_b.join("snapshot.json")));
    assert_eq!(snapshot_a, snapshot_b);
    let snapshot_raw_a = fs::read_to_string(out_a.join("snapshot.json")).expect("raw a");
    let snapshot_raw_b = fs::read_to_string(out_b.join("snapshot.json")).expect("raw b");
    let stable = |text: &str| {
        text.lines()
            .filter(|line| !line.trim_start().starts_with("\"created_at\""))
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(
        stable(&snapshot_raw_a),
        stable(&snapshot_raw_b),
        "snapshot raw bytes must match except for the volatile created_at line"
    );
    let unicode_file = snapshot_a["files"]
        .as_array()
        .expect("files")
        .iter()
        .find(|file| file["path"] == "unicode.py")
        .expect("unicode file");
    assert_ne!(unicode_file["parse_status"], "failed");
    let y = snapshot_a["symbols"]
        .as_array()
        .expect("symbols")
        .iter()
        .find(|symbol| symbol["name"] == "y")
        .expect("y symbol");
    assert_eq!(y["range"]["start_column"], 10);
    let binary = snapshot_a["files"]
        .as_array()
        .expect("files")
        .iter()
        .find(|file| file["path"] == "binary.py")
        .expect("binary");
    assert_eq!(binary["parse_status"], "failed");
}

#[test]
fn query_and_impact_commands_are_deterministic_and_read_only() {
    let temp = tempfile::tempdir().expect("temp dir");
    let repo = temp.path().join("repo");
    fs::create_dir_all(repo.join("pkg")).expect("repo");
    fs::write(
        repo.join("pkg/a.py"),
        "from .b import B\n\nclass A:\n    pass\n",
    )
    .expect("a");
    fs::write(
        repo.join("pkg/b.py"),
        "from .c import C\n\nclass B:\n    pass\n",
    )
    .expect("b");
    fs::write(
        repo.join("pkg/c.py"),
        "from .a import A\n\nclass C:\n    pass\n",
    )
    .expect("c");
    let out = temp.path().join("out");
    let scan = pcara()
        .arg("scan")
        .arg(&repo)
        .arg("--output")
        .arg(&out)
        .output()
        .expect("scan");
    assert!(
        scan.status.success(),
        "{}",
        String::from_utf8_lossy(&scan.stderr)
    );

    let query = |expression: &str| -> serde_json::Value {
        let output = pcara()
            .arg("query")
            .arg(&out)
            .arg("--expression")
            .arg(expression)
            .arg("--json")
            .output()
            .expect("query");
        assert!(
            output.status.success(),
            "{expression}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice(&output.stdout).expect("query json")
    };
    let cycles = query("cycles");
    assert!(!cycles["cycles"].as_array().expect("cycles").is_empty());
    let components = query("components");
    assert!(!components["components"]
        .as_array()
        .expect("components")
        .is_empty());
    let nodes = query("nodes kind=file path=pkg");
    assert_eq!(nodes["nodes"].as_array().expect("nodes").len(), 3);
    let path = query("path from=pkg/a.py to=pkg/c.py");
    let path_ids = path["path"].as_array().expect("path");
    assert_eq!(path_ids.len(), 3);
    let repeated = query("path from=pkg/a.py to=pkg/c.py");
    assert_eq!(path, repeated);

    let impact = pcara()
        .arg("impact")
        .arg(&out)
        .arg("--changed")
        .arg("pkg/c.py")
        .arg("--depth")
        .arg("2")
        .arg("--json")
        .output()
        .expect("impact");
    assert!(
        impact.status.success(),
        "{}",
        String::from_utf8_lossy(&impact.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&impact.stdout).expect("impact json");
    let impacted = report["impacted"].as_array().expect("impacted");
    assert!(impacted
        .iter()
        .any(|entry| { entry["node"]["path"] == "pkg/b.py" && entry["distance"] == 1 }));
    assert!(impacted
        .iter()
        .any(|entry| { entry["node"]["path"] == "pkg/a.py" && entry["distance"] == 2 }));
    let missing = pcara()
        .arg("impact")
        .arg(&out)
        .arg("--changed")
        .arg("does-not-exist.py")
        .output()
        .expect("missing impact");
    assert_eq!(missing.status.code(), Some(1));
}

#[test]
fn ai_status_is_offline_by_default_and_makes_no_provider_call() {
    let output = pcara()
        .arg("ai")
        .arg("status")
        .arg("--json")
        .env_remove("OPENCODE_API_KEY")
        .env_remove("OPENROUTER_API_KEY")
        .env_remove("OPENAI_API_KEY")
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("MODEL_API_KEY")
        .env_remove("MIMO_API_KEY")
        .env_remove("GEMINI_API_KEY")
        .env_remove("PCARA_LOCAL_AI_URL")
        .output()
        .expect("ai status");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let status: serde_json::Value = serde_json::from_slice(&output.stdout).expect("status JSON");
    assert_eq!(status["provider_configured"], false);
    assert_eq!(status["offline_default"], true);
    assert_eq!(status["no_network_calls_made"], true);
    assert_eq!(status["providers"]["opencodego"], false);
    assert_eq!(status["providers"]["openrouter"], false);
    assert_eq!(status["providers"]["openai"], false);
    assert_eq!(status["providers"]["anthropic"], false);
    assert_eq!(status["providers"]["muse"], false);
    assert_eq!(status["providers"]["mimo"], false);
    assert_eq!(status["providers"]["gemini"], false);
    assert_eq!(status["providers"]["local_openai"], false);
    assert_eq!(status["default_review_provider"], "opencodego");
    assert_eq!(status["default_review_model"], "deepseek-v4.1-flash");
    assert_eq!(status["policy_id"], "default");

    // Reporting a configured environment variable never contacts the provider
    // or prints the key.
    let key = "oc_sk_test_not_a_real_key_1234567890";
    let output = pcara()
        .arg("ai")
        .arg("status")
        .arg("--json")
        .env_remove("OPENROUTER_API_KEY")
        .env_remove("OPENAI_API_KEY")
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("MODEL_API_KEY")
        .env_remove("MIMO_API_KEY")
        .env_remove("GEMINI_API_KEY")
        .env_remove("PCARA_LOCAL_AI_URL")
        .env("OPENCODE_API_KEY", key)
        .output()
        .expect("ai status configured");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let status: serde_json::Value = serde_json::from_slice(&output.stdout).expect("status JSON");
    assert_eq!(status["provider_configured"], true);
    assert_eq!(status["providers"]["opencodego"], true);
    assert_eq!(status["providers"]["openrouter"], false);
    assert!(!String::from_utf8_lossy(&output.stdout).contains(key));
    assert!(!String::from_utf8_lossy(&output.stderr).contains(key));
}

#[test]
fn sarif_import_and_export_commands_preserve_status_and_provenance() {
    let snapshot_id = format!("pcara:sha256:{}", "a".repeat(64));
    let import = pcara()
        .arg("sarif")
        .arg("import")
        .arg(fixture("sarif-v2.1/import.valid.sarif.json"))
        .arg("--snapshot-id")
        .arg(&snapshot_id)
        .arg("--json")
        .output()
        .expect("sarif import");
    assert!(
        import.status.success(),
        "{}",
        String::from_utf8_lossy(&import.stderr)
    );
    let imported: serde_json::Value = serde_json::from_slice(&import.stdout).expect("import JSON");
    assert_eq!(imported["findings"].as_array().expect("findings").len(), 4);
    assert_eq!(
        imported["diagnostics"]
            .as_array()
            .expect("diagnostics")
            .len(),
        1
    );
    assert_eq!(imported["findings"][0]["status"], "validated");
    assert_eq!(
        imported["findings"][0]["evidence"][0]["tool"],
        "demo-scanner"
    );
    assert_eq!(
        imported["findings"][0]["evidence"][0]["tool_version"],
        "2.3.4"
    );
    assert_eq!(imported["findings"][3]["status"], "custom:triaged");

    let temp = tempfile::tempdir().expect("temp dir");
    let exported_path = temp.path().join("exported.sarif.json");
    let findings_fixture = fixture("sarif-v2.1/roundtrip.findings.json");
    let expected: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&findings_fixture).expect("fixture"))
            .expect("findings JSON");
    let export = pcara()
        .arg("sarif")
        .arg("export")
        .arg(&findings_fixture)
        .arg("--output")
        .arg(&exported_path)
        .output()
        .expect("sarif export");
    assert!(
        export.status.success(),
        "{}",
        String::from_utf8_lossy(&export.stderr)
    );
    let exported: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&exported_path).expect("exported SARIF"))
            .expect("SARIF JSON");
    assert_eq!(exported["version"], "2.1.0");
    let roundtrip = pcara()
        .arg("sarif")
        .arg("import")
        .arg(&exported_path)
        .arg("--snapshot-id")
        .arg(&snapshot_id)
        .arg("--json")
        .output()
        .expect("sarif roundtrip import");
    assert!(
        roundtrip.status.success(),
        "{}",
        String::from_utf8_lossy(&roundtrip.stderr)
    );
    let roundtripped: serde_json::Value =
        serde_json::from_slice(&roundtrip.stdout).expect("roundtrip JSON");
    let findings = roundtripped["findings"].as_array().expect("findings");
    assert_eq!(findings.len(), 2);
    for (original, imported) in expected
        .as_array()
        .expect("expected")
        .iter()
        .zip(findings.iter())
    {
        assert_eq!(imported["finding_id"], original["finding_id"]);
        assert_eq!(imported["status"], original["status"]);
        assert_eq!(imported["severity"], original["severity"]);
        assert_eq!(imported["confidence"], original["confidence"]);
        assert_eq!(imported["locations"], original["locations"]);
    }
}

#[test]
fn cryptosec_audit_command_writes_schema_valid_artifacts_and_is_deterministic() {
    let temp = tempfile::tempdir().expect("temp dir");
    let fixture_root = fixture("cryptosec-evm-basic");
    let slither_fixture = fixture("cryptosec-evm-basic/slither.json");
    let run = |output: &Path| {
        pcara()
            .arg("cryptosec")
            .arg("audit")
            .arg(&fixture_root)
            .arg("--slither-json")
            .arg(&slither_fixture)
            .arg("--slither-version")
            .arg("0.11.5")
            .arg("--output")
            .arg(output)
            .arg("--force")
            .arg("--json")
            .output()
            .expect("run cryptosec audit")
    };
    let first_dir = temp.path().join("audit-first");
    let first = run(&first_dir);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let manifest: serde_json::Value = serde_json::from_slice(&first.stdout).expect("manifest json");
    let on_disk = read_json(&first_dir.join("audit.json"));
    assert_eq!(manifest, on_disk);
    let errors = pcara_export::schema_errors(pcara_export::CRYPTOSEC_AUDIT_SCHEMA, &manifest)
        .expect("audit schema compiles");
    assert!(errors.is_empty(), "invalid audit manifest: {errors:?}");
    assert_eq!(manifest["schema_version"], "1.0.0");
    assert_eq!(manifest["producer"]["product"], "cryptosec");
    assert_eq!(manifest["status"], "static-analysis-imported");
    assert_eq!(
        manifest["project"]["frameworks"],
        serde_json::json!(["foundry"])
    );
    assert_eq!(manifest["project"]["compiler"]["foundry_solc"], "0.8.24");
    assert_eq!(
        manifest["project"]["compiler"]["evm_versions"],
        serde_json::json!(["cancun"])
    );
    assert_eq!(
        manifest["scope"]["source_files"]
            .as_array()
            .expect("sources")
            .len(),
        1
    );
    assert_eq!(
        manifest["scope"]["test_files"]
            .as_array()
            .expect("tests")
            .len(),
        1
    );
    assert_eq!(manifest["tools"]["analyzers"][0]["name"], "slither");
    assert_eq!(manifest["tools"]["analyzers"][0]["version"], "0.11.5");
    assert_eq!(manifest["tools"]["analyzers"][0]["format"], "slither-json");
    assert_eq!(manifest["findings_summary"]["total"], 2);
    assert_eq!(manifest["findings_summary"]["candidate_count"], 2);
    assert!(manifest["limitations"]
        .as_array()
        .expect("limitations")
        .iter()
        .any(|value| value
            .as_str()
            .is_some_and(|text| text.contains("not a completed professional audit"))));

    let findings_value = read_json(&first_dir.join("findings.json"));
    let findings = findings_value.as_array().expect("findings array");
    assert_eq!(findings.len(), 2);
    for finding in findings {
        let errors = pcara_export::schema_errors(pcara_export::FINDING_SCHEMA, finding)
            .expect("finding schema compiles");
        assert!(errors.is_empty(), "invalid finding: {errors:?}");
        assert_eq!(finding["producer"]["product"], "cryptosec");
        assert_eq!(
            finding["extensions"]["cryptosec"]["audit_id"],
            manifest["audit_id"]
        );
    }
    let reentrancy = findings
        .iter()
        .find(|finding| finding["rule_id"] == "CRYPTOSEC.SLITHER.REENTRANCY-ETH")
        .expect("reentrancy finding");
    assert_eq!(reentrancy["status"], "candidate");
    assert_eq!(reentrancy["severity"], "high");
    assert_eq!(reentrancy["confidence"], "medium");
    assert_eq!(reentrancy["locations"][0]["file_path"], "src/Vault.sol");
    assert!(reentrancy["locations"][0]["symbol_id"]
        .as_str()
        .is_some_and(|id| id.starts_with("symbol:sha256:")));
    assert!(reentrancy["graph_entities"]
        .as_array()
        .expect("graph entities")
        .iter()
        .any(|value| value
            .as_str()
            .is_some_and(|id| id.starts_with("file:sha256:"))));
    assert_eq!(reentrancy["evidence"][0]["tool"], "slither");
    assert_eq!(reentrancy["evidence"][0]["tool_version"], "0.11.5");

    let report = fs::read_to_string(first_dir.join("report.md")).expect("report");
    assert!(report.contains("static analysis candidates only"));
    assert!(report.contains("not** a completed professional audit"));
    assert!(report.contains("CRYPTOSEC.SLITHER.REENTRANCY-ETH"));
    assert!(report.contains("slither"));
    assert!(report.contains("foundry.toml"));
    let sarif = read_json(&first_dir.join("findings.sarif"));
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["runs"][0]["results"]
            .as_array()
            .expect("results")
            .len(),
        2
    );
    for artifact in manifest["artifacts"].as_array().expect("artifacts") {
        let file = artifact["file"].as_str().expect("file");
        let bytes = fs::read(first_dir.join(file)).expect("artifact file");
        assert_eq!(artifact["sha256"], pcara_semantic::sha256_hex(&bytes));
    }

    let second_dir = temp.path().join("audit-second");
    let second = run(&second_dir);
    assert!(
        second.status.success(),
        "{}",
        String::from_utf8_lossy(&second.stderr)
    );
    for name in ["audit.json", "findings.json", "findings.sarif", "report.md"] {
        assert_eq!(
            fs::read(first_dir.join(name)).expect("first artifact"),
            fs::read(second_dir.join(name)).expect("second artifact"),
            "non-deterministic audit output: {name}"
        );
    }

    let no_analyzer_dir = temp.path().join("audit-no-analyzer");
    let no_analyzer = pcara()
        .arg("cryptosec")
        .arg("audit")
        .arg(&fixture_root)
        .arg("--output")
        .arg(&no_analyzer_dir)
        .arg("--force")
        .arg("--json")
        .output()
        .expect("run classification-only audit");
    assert!(
        no_analyzer.status.success(),
        "{}",
        String::from_utf8_lossy(&no_analyzer.stderr)
    );
    let no_analyzer_manifest: serde_json::Value =
        serde_json::from_slice(&no_analyzer.stdout).expect("manifest");
    assert_eq!(no_analyzer_manifest["status"], "static-analysis-not-run");
    assert_eq!(no_analyzer_manifest["findings_summary"]["total"], 0);
    assert!(no_analyzer_manifest["limitations"]
        .as_array()
        .expect("limitations")
        .iter()
        .any(|value| value
            .as_str()
            .is_some_and(|text| text.contains("No static analyzer results were supplied"))));
    let no_analyzer_report = fs::read_to_string(no_analyzer_dir.join("report.md")).expect("report");
    assert!(no_analyzer_report.contains("No static analyzer results were supplied"));
    assert!(no_analyzer_report.contains("not** a completed professional audit"));

    let non_evm_dir = temp.path().join("audit-non-evm");
    let non_evm = pcara()
        .arg("cryptosec")
        .arg("audit")
        .arg(fixture("python-basic"))
        .arg("--output")
        .arg(&non_evm_dir)
        .arg("--force")
        .output()
        .expect("run non-evm audit");
    assert_eq!(non_evm.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&non_evm.stderr).contains("no Solidity or Rust source files found")
    );
}

#[test]
fn cryptosec_audits_a_rust_project_from_pcara_check_sarif() {
    let temp = tempfile::tempdir().expect("temp dir");
    let check_dir = temp.path().join("check");
    let check = run_check("cryptosec-rust-basic", &check_dir, &[]);
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    let check_findings = read_json(&check_dir.join("findings.json"));
    let audit = |output: &Path| {
        pcara()
            .arg("cryptosec")
            .arg("audit")
            .arg(fixture("cryptosec-rust-basic"))
            .arg("--output")
            .arg(output)
            .arg("--sarif")
            .arg(check_dir.join("findings.sarif"))
            .arg("--force")
            .output()
            .expect("run rust audit")
    };
    let audit_dir = temp.path().join("audit");
    let first = audit(&audit_dir);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let manifest = read_json(&audit_dir.join("audit.json"));
    let errors = pcara_export::schema_errors(pcara_export::CRYPTOSEC_AUDIT_SCHEMA, &manifest)
        .expect("audit schema compiles");
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(manifest["schema_version"], "1.1.0");
    assert_eq!(manifest["project"]["ecosystem"], "rust");
    assert_eq!(
        manifest["project"]["frameworks"],
        serde_json::json!(["cargo"])
    );
    assert_eq!(manifest["project"]["rust"]["toolchain"], "1.90.0");
    assert_eq!(
        manifest["project"]["rust"]["packages"][0]["name"],
        "relay-wallet"
    );
    assert_eq!(manifest["scope"]["solidity_file_count"], 0);
    assert_eq!(manifest["scope"]["rust_file_count"], 2);
    assert_eq!(
        manifest["scope"]["test_files"][0]["path"],
        "tests/wallet.rs"
    );
    assert_eq!(manifest["coverage"]["rust_files"]["total"], 2);
    assert_eq!(manifest["status"], "static-analysis-imported");

    // Every pcara check finding arrives with its details.
    let findings = read_json(&audit_dir.join("findings.json"));
    let findings = findings.as_array().expect("findings array");
    assert_eq!(
        findings.len(),
        check_findings.as_array().map(Vec::len).unwrap_or(0)
    );
    let rules: Vec<&str> = findings
        .iter()
        .filter_map(|finding| finding["rule_id"].as_str())
        .collect();
    assert!(rules.contains(&"PQC-INV-001"), "{rules:?}");
    assert!(rules.contains(&"RUST-UNVERIFIED-001"), "{rules:?}");
    let inventory = findings
        .iter()
        .find(|finding| finding["rule_id"] == "PQC-INV-001")
        .expect("inventory finding");
    assert!(inventory["evidence"][0]["facts"]["algorithm"]
        .as_str()
        .is_some_and(|algorithm| algorithm.contains("ECDSA")));

    let report = fs::read_to_string(audit_dir.join("report.md")).expect("report");
    assert!(report.contains("# CryptoSec Rust static audit"));
    assert!(report.contains("- Rust toolchain: `1.90.0`"));
    assert!(report.contains("| Total Rust files | 2 |"));
    assert!(!report.contains("Solidity"));

    // Deterministic, and bundles and verifies like an EVM audit.
    let again_dir = temp.path().join("again");
    assert!(audit(&again_dir).status.success());
    assert_eq!(
        fs::read(audit_dir.join("audit.json")).expect("audit"),
        fs::read(again_dir.join("audit.json")).expect("audit again")
    );
    let bundle = temp.path().join("rust.tar.gz");
    let bundled = pcara()
        .arg("cryptosec")
        .arg("bundle")
        .arg(&audit_dir)
        .arg("--output")
        .arg(&bundle)
        .output()
        .expect("bundle rust audit");
    assert!(
        bundled.status.success(),
        "{}",
        String::from_utf8_lossy(&bundled.stderr)
    );
    let verified = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&bundle)
        .output()
        .expect("verify rust bundle");
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
}

#[test]
fn cryptosec_audits_a_project_mixing_solidity_and_rust() {
    let temp = tempfile::tempdir().expect("temp dir");
    let check_dir = temp.path().join("check");
    let check = run_check("cryptosec-mixed-basic", &check_dir, &[]);
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    let check_findings = read_json(&check_dir.join("findings.json"));
    let audit = |output: &Path| {
        pcara()
            .arg("cryptosec")
            .arg("audit")
            .arg(fixture("cryptosec-mixed-basic"))
            .arg("--output")
            .arg(output)
            .arg("--sarif")
            .arg(check_dir.join("findings.sarif"))
            .arg("--force")
            .output()
            .expect("run mixed audit")
    };
    let audit_dir = temp.path().join("audit");
    let first = audit(&audit_dir);
    assert!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
    let manifest = read_json(&audit_dir.join("audit.json"));
    let errors = pcara_export::schema_errors(pcara_export::CRYPTOSEC_AUDIT_SCHEMA, &manifest)
        .expect("audit schema compiles");
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(manifest["schema_version"], "1.2.0");
    assert_eq!(manifest["project"]["ecosystem"], "evm");
    assert_eq!(
        manifest["project"]["frameworks"],
        serde_json::json!(["cargo", "foundry"])
    );
    // Both languages' configuration is recorded.
    assert_eq!(manifest["project"]["compiler"]["foundry_solc"], "0.8.24");
    assert_eq!(manifest["project"]["rust"]["toolchain"], "1.90.0");
    assert_eq!(
        manifest["project"]["rust"]["packages"][0]["name"],
        "bridge-relayer"
    );
    assert_eq!(manifest["scope"]["solidity_file_count"], 2);
    assert_eq!(manifest["scope"]["rust_file_count"], 2);
    let paths = |key: &str| -> Vec<String> {
        manifest["scope"][key]
            .as_array()
            .expect("scope files")
            .iter()
            .filter_map(|file| file["path"].as_str().map(str::to_string))
            .collect()
    };
    assert_eq!(
        paths("source_files"),
        ["relayer/src/lib.rs", "src/Bridge.sol"]
    );
    assert_eq!(
        paths("test_files"),
        ["relayer/tests/relay.rs", "test/Bridge.t.sol"]
    );
    assert_eq!(
        paths("config_files"),
        ["foundry.toml", "relayer/Cargo.toml", "rust-toolchain.toml"]
    );
    assert_eq!(manifest["coverage"]["solidity_files_parsed"], 2);
    assert_eq!(manifest["coverage"]["rust_files"]["parsed"], 2);
    assert_eq!(manifest["status"], "static-analysis-imported");

    // Findings from both languages arrive.
    let findings = read_json(&audit_dir.join("findings.json"));
    let findings = findings.as_array().expect("findings array");
    assert_eq!(
        findings.len(),
        check_findings.as_array().map(Vec::len).unwrap_or(0)
    );
    let rules: Vec<&str> = findings
        .iter()
        .filter_map(|finding| finding["rule_id"].as_str())
        .collect();
    assert!(rules.contains(&"SOL-SIG-001"), "{rules:?}");
    assert!(rules.contains(&"RUST-UNVERIFIED-001"), "{rules:?}");
    assert!(rules.contains(&"PQC-INV-001"), "{rules:?}");

    let report = fs::read_to_string(audit_dir.join("report.md")).expect("report");
    assert!(report.contains("# CryptoSec EVM and Rust static audit"));
    assert!(report.contains("## Compiler configuration (static inspection)"));
    assert!(report.contains("## Toolchain and packages (static inspection)"));
    assert!(report.contains("| Total Solidity and Rust files | 4 |"));
    assert!(report.contains("| Solidity files parsed / partial / failed | 2 / 0 / 0 |"));
    assert!(report.contains("| Rust files parsed / partial / failed | 2 / 0 / 0 |"));

    let again_dir = temp.path().join("again");
    assert!(audit(&again_dir).status.success());
    assert_eq!(
        fs::read(audit_dir.join("audit.json")).expect("audit"),
        fs::read(again_dir.join("audit.json")).expect("audit again")
    );
}

#[test]
fn cryptosec_triage_and_threat_model_commands_preserve_provenance_and_are_idempotent() {
    let temp = tempfile::tempdir().expect("temp dir");
    let fixture_root = fixture("cryptosec-evm-basic");
    let slither_fixture = fixture("cryptosec-evm-basic/slither.json");
    let threat_model_fixture = fixture("cryptosec-evm-basic/threat-model.json");
    let audit_dir = temp.path().join("audit");
    let audit = pcara()
        .arg("cryptosec")
        .arg("audit")
        .arg(&fixture_root)
        .arg("--slither-json")
        .arg(&slither_fixture)
        .arg("--slither-version")
        .arg("0.11.5")
        .arg("--threat-model")
        .arg(&threat_model_fixture)
        .arg("--output")
        .arg(&audit_dir)
        .arg("--force")
        .arg("--json")
        .output()
        .expect("run cryptosec audit with threat model");
    assert!(
        audit.status.success(),
        "{}",
        String::from_utf8_lossy(&audit.stderr)
    );
    let manifest: serde_json::Value = serde_json::from_slice(&audit.stdout).expect("manifest");
    assert_eq!(manifest["threat_model"]["status"], "provided");
    assert_eq!(
        manifest["threat_model"]["assets"]
            .as_array()
            .expect("assets")
            .len(),
        2
    );
    assert!(!manifest["unknowns"]
        .as_array()
        .expect("unknowns")
        .iter()
        .any(|value| value
            .as_str()
            .is_some_and(|text| text.contains("No project-specific threat model"))));
    let audit_id = manifest["audit_id"].as_str().expect("audit id").to_string();
    let report = fs::read_to_string(audit_dir.join("report.md")).expect("report");
    assert!(report.contains("- Status: `provided`"));
    assert!(report.contains("Vault user deposits"));

    let findings_before = read_json(&audit_dir.join("findings.json"));
    let finding = findings_before
        .as_array()
        .expect("findings")
        .iter()
        .find(|finding| finding["rule_id"] == "CRYPTOSEC.SLITHER.REENTRANCY-ETH")
        .expect("reentrancy finding");
    let finding_id = finding["finding_id"]
        .as_str()
        .expect("finding id")
        .to_string();
    let decisions_path = temp.path().join("decisions.json");
    fs::write(
        &decisions_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "decisions": [{
                "finding_id": finding_id,
                "status": "needs-review",
                "reviewer": "golden-reviewer",
                "rationale": "Verify call ordering with a regression test.",
                "reviewed_at": "2026-12-15T17:00:00Z",
                "evidence_refs": ["tests/Vault.reentrancy.t.sol"]
            }]
        }))
        .expect("serialize decisions"),
    )
    .expect("write decisions");

    let triage = pcara()
        .arg("cryptosec")
        .arg("triage")
        .arg(&audit_dir)
        .arg("--decisions")
        .arg(&decisions_path)
        .arg("--json")
        .output()
        .expect("run cryptosec triage");
    assert!(
        triage.status.success(),
        "{}",
        String::from_utf8_lossy(&triage.stderr)
    );
    let triaged_manifest: serde_json::Value =
        serde_json::from_slice(&triage.stdout).expect("triaged manifest");
    assert_eq!(triaged_manifest["audit_id"], audit_id);
    assert_eq!(triaged_manifest["status"], "static-analysis-imported");
    assert_eq!(triaged_manifest["findings_summary"]["candidate_count"], 1);
    assert_eq!(triaged_manifest["findings_summary"]["validated_count"], 0);
    assert_eq!(
        triaged_manifest["findings_summary"]["by_status"]["needs-review"],
        1
    );
    let errors =
        pcara_export::schema_errors(pcara_export::CRYPTOSEC_AUDIT_SCHEMA, &triaged_manifest)
            .expect("schema compiles");
    assert!(errors.is_empty(), "invalid triaged manifest: {errors:?}");
    let triaged_findings = read_json(&audit_dir.join("findings.json"));
    let updated = triaged_findings
        .as_array()
        .expect("findings")
        .iter()
        .find(|finding| finding["finding_id"] == finding_id.as_str())
        .expect("updated finding");
    assert_eq!(updated["status"], "needs-review");
    let manual = updated["evidence"]
        .as_array()
        .expect("evidence")
        .iter()
        .find(|record| record["kind"] == "manual-review")
        .expect("manual review evidence");
    assert_eq!(manual["tool"], "human-triage");
    assert_eq!(manual["facts"]["reviewer"], "golden-reviewer");
    assert_eq!(manual["facts"]["previous_status"], "candidate");
    assert_eq!(
        updated["extensions"]["cryptosec"]["triage"]["reviewer"],
        "golden-reviewer"
    );
    let errors = pcara_export::schema_errors(pcara_export::FINDING_SCHEMA, updated)
        .expect("schema compiles");
    assert!(errors.is_empty(), "invalid triaged finding: {errors:?}");
    let report = fs::read_to_string(audit_dir.join("report.md")).expect("triaged report");
    assert!(report.contains("manual-review"));
    assert!(report.contains("golden-reviewer"));
    assert!(report.contains("Verify call ordering with a regression test."));
    assert!(report.contains("tests/Vault.reentrancy.t.sol"));
    for artifact in triaged_manifest["artifacts"].as_array().expect("artifacts") {
        let file = artifact["file"].as_str().expect("file");
        let bytes = fs::read(audit_dir.join(file)).expect("artifact file");
        assert_eq!(artifact["sha256"], pcara_semantic::sha256_hex(&bytes));
    }

    let snapshot_bytes = |name: &str| fs::read(audit_dir.join(name)).expect("artifact");
    let first_audit = snapshot_bytes("audit.json");
    let first_findings = snapshot_bytes("findings.json");
    let first_sarif = snapshot_bytes("findings.sarif");
    let first_report = snapshot_bytes("report.md");
    let repeat = pcara()
        .arg("cryptosec")
        .arg("triage")
        .arg(&audit_dir)
        .arg("--decisions")
        .arg(&decisions_path)
        .arg("--json")
        .output()
        .expect("repeat triage");
    assert!(
        repeat.status.success(),
        "{}",
        String::from_utf8_lossy(&repeat.stderr)
    );
    assert_eq!(snapshot_bytes("audit.json"), first_audit);
    assert_eq!(snapshot_bytes("findings.json"), first_findings);
    assert_eq!(snapshot_bytes("findings.sarif"), first_sarif);
    assert_eq!(snapshot_bytes("report.md"), first_report);

    let invalid_decisions = temp.path().join("invalid-decisions.json");
    fs::write(
        &invalid_decisions,
        serde_json::to_vec_pretty(&serde_json::json!({
            "decisions": [{
                "finding_id": format!("finding:sha256:{}", "0".repeat(64)),
                "status": "validated",
                "reviewer": "reviewer",
                "rationale": "unknown finding"
            }]
        }))
        .expect("serialize"),
    )
    .expect("write invalid decisions");
    let invalid = pcara()
        .arg("cryptosec")
        .arg("triage")
        .arg(&audit_dir)
        .arg("--decisions")
        .arg(&invalid_decisions)
        .output()
        .expect("invalid triage");
    assert_eq!(invalid.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("unknown finding_id"));
}

#[test]
fn cryptosec_report_command_exports_html_and_markdown_from_validated_audit() {
    let temp = tempfile::tempdir().expect("temp dir");
    let fixture_root = fixture("cryptosec-evm-basic");
    let slither_fixture = fixture("cryptosec-evm-basic/slither.json");
    let audit_dir = temp.path().join("audit");
    let audit = pcara()
        .arg("cryptosec")
        .arg("audit")
        .arg(&fixture_root)
        .arg("--slither-json")
        .arg(&slither_fixture)
        .arg("--slither-version")
        .arg("0.11.5")
        .arg("--output")
        .arg(&audit_dir)
        .arg("--force")
        .arg("--json")
        .output()
        .expect("run audit");
    assert!(
        audit.status.success(),
        "{}",
        String::from_utf8_lossy(&audit.stderr)
    );
    let findings = read_json(&audit_dir.join("findings.json"));
    let finding_id = findings
        .as_array()
        .expect("findings")
        .iter()
        .find(|finding| finding["rule_id"] == "CRYPTOSEC.SLITHER.REENTRANCY-ETH")
        .expect("reentrancy finding")["finding_id"]
        .as_str()
        .expect("finding id")
        .to_string();
    let decisions_path = temp.path().join("decisions.json");
    fs::write(
        &decisions_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "decisions": [{
                "finding_id": finding_id,
                "status": "needs-review",
                "reviewer": "report-reviewer",
                "rationale": "Confirm ordering with a regression test."
            }]
        }))
        .expect("serialize"),
    )
    .expect("write decisions");
    let triage = pcara()
        .arg("cryptosec")
        .arg("triage")
        .arg(&audit_dir)
        .arg("--decisions")
        .arg(&decisions_path)
        .output()
        .expect("run triage");
    assert!(
        triage.status.success(),
        "{}",
        String::from_utf8_lossy(&triage.stderr)
    );

    let html_path = temp.path().join("cryptosec-report.html");
    let html_output = pcara()
        .arg("cryptosec")
        .arg("report")
        .arg(&audit_dir)
        .arg("--format")
        .arg("html")
        .arg("--output")
        .arg(&html_path)
        .output()
        .expect("render html report");
    assert!(
        html_output.status.success(),
        "{}",
        String::from_utf8_lossy(&html_output.stderr)
    );
    let html = fs::read_to_string(&html_path).expect("html report");
    assert!(html.starts_with("<!DOCTYPE html>"));
    assert!(html.contains("Content-Security-Policy"));
    assert!(html.contains("Static-analysis warning:"));
    assert!(html.contains("CRYPTOSEC.SLITHER.REENTRANCY-ETH"));
    assert!(html.contains("needs-review"));
    assert!(html.contains("report-reviewer"));
    assert!(html.contains("Confirm ordering with a regression test."));
    assert!(html.contains("id=\"filter-status\""));
    assert_eq!(
        html,
        String::from_utf8(
            pcara()
                .arg("cryptosec")
                .arg("report")
                .arg(&audit_dir)
                .arg("--format")
                .arg("html")
                .output()
                .expect("stdout html report")
                .stdout
        )
        .expect("utf8 html")
    );

    let markdown_path = temp.path().join("cryptosec-report.md");
    let markdown_output = pcara()
        .arg("cryptosec")
        .arg("report")
        .arg(&audit_dir)
        .arg("--format")
        .arg("markdown")
        .arg("--output")
        .arg(&markdown_path)
        .output()
        .expect("render markdown report");
    assert!(
        markdown_output.status.success(),
        "{}",
        String::from_utf8_lossy(&markdown_output.stderr)
    );
    assert_eq!(
        fs::read_to_string(&markdown_path).expect("markdown report"),
        fs::read_to_string(audit_dir.join("report.md")).expect("stored report")
    );

    let invalid = pcara()
        .arg("cryptosec")
        .arg("report")
        .arg(&audit_dir)
        .arg("--format")
        .arg("pdf")
        .output()
        .expect("invalid report format");
    assert_eq!(invalid.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("unsupported report format"));
}

#[test]
fn cryptosec_keygen_bundle_and_verify_bundle_round_trip() {
    let temp = tempfile::tempdir().expect("temp dir");
    let fixture_root = fixture("cryptosec-evm-basic");
    let slither_fixture = fixture("cryptosec-evm-basic/slither.json");
    let audit_dir = temp.path().join("audit");
    let audit = pcara()
        .arg("cryptosec")
        .arg("audit")
        .arg(&fixture_root)
        .arg("--slither-json")
        .arg(&slither_fixture)
        .arg("--slither-version")
        .arg("0.11.5")
        .arg("--output")
        .arg(&audit_dir)
        .arg("--force")
        .arg("--json")
        .output()
        .expect("run cryptosec audit");
    assert!(
        audit.status.success(),
        "{}",
        String::from_utf8_lossy(&audit.stderr)
    );
    let manifest: serde_json::Value = serde_json::from_slice(&audit.stdout).expect("manifest json");

    let private_key = temp.path().join("keys/signing.key");
    let public_key = temp.path().join("keys/signing.pub");
    let keygen = pcara()
        .arg("cryptosec")
        .arg("keygen")
        .arg("--algorithm")
        .arg("ed25519")
        .arg("--private-key")
        .arg(&private_key)
        .arg("--public-key")
        .arg(&public_key)
        .output()
        .expect("run cryptosec keygen");
    assert!(
        keygen.status.success(),
        "{}",
        String::from_utf8_lossy(&keygen.stderr)
    );
    let keygen_stderr = String::from_utf8_lossy(&keygen.stderr);
    assert!(keygen_stderr.contains("wrote Ed25519 keypair"));
    let private_text = fs::read_to_string(&private_key).expect("private key");
    let public_text = fs::read_to_string(&public_key).expect("public key");
    assert_eq!(private_text.trim().len(), 64);
    assert_eq!(public_text.trim().len(), 64);
    assert_ne!(private_text.trim(), public_text.trim());
    assert!(!keygen_stderr.contains(private_text.trim()));
    assert!(!String::from_utf8_lossy(&keygen.stdout).contains(private_text.trim()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&private_key)
            .expect("private key metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    let keygen_again = pcara()
        .arg("cryptosec")
        .arg("keygen")
        .arg("--algorithm")
        .arg("ed25519")
        .arg("--private-key")
        .arg(&private_key)
        .arg("--public-key")
        .arg(&public_key)
        .output()
        .expect("run cryptosec keygen again");
    assert_eq!(keygen_again.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&keygen_again.stderr).contains("output file exists"));
    let keygen_force = pcara()
        .arg("cryptosec")
        .arg("keygen")
        .arg("--algorithm")
        .arg("ed25519")
        .arg("--private-key")
        .arg(&private_key)
        .arg("--public-key")
        .arg(&public_key)
        .arg("--force")
        .output()
        .expect("force cryptosec keygen");
    assert!(
        keygen_force.status.success(),
        "{}",
        String::from_utf8_lossy(&keygen_force.stderr)
    );
    let private_text = fs::read_to_string(&private_key).expect("private key after force");
    let public_text = fs::read_to_string(&public_key).expect("public key after force");
    assert!(!String::from_utf8_lossy(&keygen_force.stderr).contains(private_text.trim()));

    let unsigned_bundle = temp.path().join("unsigned.tar.gz");
    let unsigned = pcara()
        .arg("cryptosec")
        .arg("bundle")
        .arg(&audit_dir)
        .arg("--output")
        .arg(&unsigned_bundle)
        .output()
        .expect("run unsigned bundle");
    assert!(
        unsigned.status.success(),
        "{}",
        String::from_utf8_lossy(&unsigned.stderr)
    );
    let unsigned_stderr = String::from_utf8_lossy(&unsigned.stderr);
    assert!(unsigned_stderr.contains("unsigned"));
    assert!(unsigned_stderr.contains("warning: bundle is unsigned"));
    let unsigned_json = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&unsigned_bundle)
        .arg("--json")
        .output()
        .expect("verify unsigned bundle");
    assert!(
        unsigned_json.status.success(),
        "{}",
        String::from_utf8_lossy(&unsigned_json.stderr)
    );
    let unsigned_verification: serde_json::Value =
        serde_json::from_slice(&unsigned_json.stdout).expect("unsigned verification JSON");
    assert_eq!(unsigned_verification["schema_version"], "1.1.0");
    assert_eq!(unsigned_verification["signed"], false);
    assert_eq!(unsigned_verification["signature_verified"], false);
    assert_eq!(unsigned_verification["trusted_public_key"], false);
    assert!(unsigned_verification["public_key"].is_null());
    assert!(!unsigned_verification["warnings"]
        .as_array()
        .expect("warnings")
        .is_empty());
    assert_eq!(
        unsigned_verification["files"],
        serde_json::json!([
            "audit.json",
            "cbom.json",
            "findings.json",
            "findings.sarif",
            "report.html",
            "report.md"
        ])
    );
    let bundle_id = unsigned_verification["bundle_id"]
        .as_str()
        .expect("bundle id")
        .to_string();
    assert!(bundle_id.starts_with("bundle:sha256:"));
    let unsigned_with_key = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&unsigned_bundle)
        .arg("--public-key")
        .arg(&public_key)
        .output()
        .expect("verify unsigned bundle with expected key");
    assert_eq!(unsigned_with_key.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unsigned_with_key.stderr).contains("bundle is unsigned"));
    let unsigned_required = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&unsigned_bundle)
        .arg("--require-signed")
        .output()
        .expect("verify unsigned bundle with require-signed");
    assert_eq!(unsigned_required.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unsigned_required.stderr).contains("unsigned"));

    let signed_bundle = temp.path().join("signed.tar.gz");
    let signed = pcara()
        .arg("cryptosec")
        .arg("bundle")
        .arg(&audit_dir)
        .arg("--signing-key")
        .arg(&private_key)
        .arg("--output")
        .arg(&signed_bundle)
        .output()
        .expect("run signed bundle");
    assert!(
        signed.status.success(),
        "{}",
        String::from_utf8_lossy(&signed.stderr)
    );
    let signed_stderr = String::from_utf8_lossy(&signed.stderr);
    assert!(signed_stderr.contains("signed ed25519"));
    assert!(signed_stderr.contains(&bundle_id));
    let signed_bytes = fs::read(&signed_bundle).expect("signed bundle bytes");
    assert!(!signed_bytes.is_empty());
    assert_ne!(
        signed_bytes,
        fs::read(&unsigned_bundle).expect("unsigned bundle bytes")
    );
    let signed_again = temp.path().join("signed-again.tar.gz");
    let signed_second = pcara()
        .arg("cryptosec")
        .arg("bundle")
        .arg(&audit_dir)
        .arg("--signing-key")
        .arg(&private_key)
        .arg("--output")
        .arg(&signed_again)
        .output()
        .expect("run signed bundle second time");
    assert!(
        signed_second.status.success(),
        "{}",
        String::from_utf8_lossy(&signed_second.stderr)
    );
    assert_eq!(
        fs::read(&signed_bundle).expect("signed bundle"),
        fs::read(&signed_again).expect("signed bundle again")
    );
    let existing_bundle = pcara()
        .arg("cryptosec")
        .arg("bundle")
        .arg(&audit_dir)
        .arg("--signing-key")
        .arg(&private_key)
        .arg("--output")
        .arg(&signed_bundle)
        .output()
        .expect("bundle existing output");
    assert_eq!(existing_bundle.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&existing_bundle.stderr).contains("output file exists"));

    let signed_verify = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&signed_bundle)
        .arg("--public-key")
        .arg(&public_key)
        .arg("--json")
        .output()
        .expect("verify signed bundle");
    assert!(
        signed_verify.status.success(),
        "{}",
        String::from_utf8_lossy(&signed_verify.stderr)
    );
    let signed_verification: serde_json::Value =
        serde_json::from_slice(&signed_verify.stdout).expect("signed verification JSON");
    assert_eq!(signed_verification["bundle_id"], bundle_id);
    assert_eq!(signed_verification["audit_id"], manifest["audit_id"]);
    assert_eq!(signed_verification["snapshot_id"], manifest["snapshot_id"]);
    assert_eq!(signed_verification["signed"], true);
    assert_eq!(signed_verification["signature_verified"], true);
    assert_eq!(signed_verification["trusted_public_key"], true);
    assert_eq!(signed_verification["public_key"], public_text.trim());
    assert!(signed_verification["warnings"]
        .as_array()
        .expect("warnings")
        .is_empty());
    assert_eq!(
        signed_verification["archive_sha256"],
        pcara_semantic::sha256_hex(&signed_bytes)
    );
    let signed_required = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&signed_bundle)
        .arg("--public-key")
        .arg(&public_key)
        .arg("--require-signed")
        .arg("--json")
        .output()
        .expect("verify signed bundle with require-signed");
    assert!(
        signed_required.status.success(),
        "{}",
        String::from_utf8_lossy(&signed_required.stderr)
    );

    let embedded_verify = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&signed_bundle)
        .output()
        .expect("verify signed bundle text");
    assert!(
        embedded_verify.status.success(),
        "{}",
        String::from_utf8_lossy(&embedded_verify.stderr)
    );
    let embedded_text = String::from_utf8_lossy(&embedded_verify.stderr);
    assert!(embedded_text.contains("signature: verified Ed25519"));
    assert!(embedded_text.contains("warning:"));

    let other_private = temp.path().join("other.key");
    let other_public = temp.path().join("other.pub");
    let other_keygen = pcara()
        .arg("cryptosec")
        .arg("keygen")
        .arg("--algorithm")
        .arg("ed25519")
        .arg("--private-key")
        .arg(&other_private)
        .arg("--public-key")
        .arg(&other_public)
        .output()
        .expect("other keygen");
    assert!(other_keygen.status.success());
    let wrong_key = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&signed_bundle)
        .arg("--public-key")
        .arg(&other_public)
        .output()
        .expect("verify with wrong key");
    assert_eq!(wrong_key.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&wrong_key.stderr).contains("does not match expected public key")
    );

    let tampered_bundle = temp.path().join("tampered.tar.gz");
    let mut tampered_bytes = signed_bytes.clone();
    let midpoint = tampered_bytes.len() / 2;
    tampered_bytes[midpoint] ^= 0xff;
    fs::write(&tampered_bundle, tampered_bytes).expect("write tampered bundle");
    let tampered = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&tampered_bundle)
        .arg("--json")
        .output()
        .expect("verify tampered bundle");
    assert_eq!(tampered.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&tampered.stderr).contains("invalid report bundle"));
}

struct KillChildOnDrop(Child);

impl Drop for KillChildOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn local_http_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String, String) {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .expect("connect local review server");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("read timeout");
    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n");
    for (name, value) in headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    if method == "POST" {
        request.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    request.push_str("Connection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .expect("write request head");
    stream.write_all(body).expect("write request body");
    stream.flush().expect("flush request");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read response");
    let split = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("response header terminator");
    let head = String::from_utf8(raw[..split].to_vec()).expect("response head UTF-8");
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|value| value.parse::<u16>().ok())
        .expect("response status");
    let body = String::from_utf8(raw[split + 4..].to_vec()).expect("response body UTF-8");
    (status, head.to_ascii_lowercase(), body)
}

#[test]
fn cryptosec_gate_compare_decisions_and_repeated_inputs_commands_work_end_to_end() {
    let temp = tempfile::tempdir().expect("temp dir");
    let fixture_root = fixture("cryptosec-evm-basic");
    let slither_fixture = fixture("cryptosec-evm-basic/slither.json");
    let sarif_fixture = fixture("cryptosec-evm-basic/slither.sarif");
    let audit_dir = temp.path().join("audit");
    let audit = pcara()
        .arg("cryptosec")
        .arg("audit")
        .arg(&fixture_root)
        .arg("--sarif")
        .arg(&sarif_fixture)
        .arg("--slither-json")
        .arg(&slither_fixture)
        .arg("--slither-version")
        .arg("0.11.5")
        .arg("--output")
        .arg(&audit_dir)
        .arg("--force")
        .arg("--json")
        .output()
        .expect("run audit with repeated analyzer inputs");
    assert!(
        audit.status.success(),
        "{}",
        String::from_utf8_lossy(&audit.stderr)
    );
    let manifest: serde_json::Value = serde_json::from_slice(&audit.stdout).expect("manifest");
    assert_eq!(
        manifest["tools"]["analyzers"]
            .as_array()
            .expect("analyzers")
            .len(),
        2
    );
    assert_eq!(manifest["findings_summary"]["total"], 3);
    let formats: Vec<&str> = manifest["tools"]["analyzers"]
        .as_array()
        .expect("analyzers")
        .iter()
        .map(|analyzer| analyzer["format"].as_str().expect("format"))
        .collect();
    assert!(formats.contains(&"sarif"));
    assert!(formats.contains(&"slither-json"));

    let gate_failed = pcara()
        .arg("cryptosec")
        .arg("gate")
        .arg(&audit_dir)
        .arg("--fail-on-severity")
        .arg("high")
        .arg("--json")
        .output()
        .expect("gate high");
    assert_eq!(gate_failed.status.code(), Some(3));
    let gate_json: serde_json::Value =
        serde_json::from_slice(&gate_failed.stdout).expect("gate JSON");
    assert_eq!(gate_json["ok"], false);
    assert_eq!(gate_json["audit_id"], manifest["audit_id"]);
    assert!(!gate_json["violations"]
        .as_array()
        .expect("violations")
        .is_empty());
    assert!(gate_json["warnings"]
        .as_array()
        .expect("warnings")
        .iter()
        .any(|warning| warning
            .as_str()
            .is_some_and(|text| text.contains("not a completed professional audit"))));

    let gate_passed = pcara()
        .arg("cryptosec")
        .arg("gate")
        .arg(&audit_dir)
        .arg("--fail-on-severity")
        .arg("critical")
        .output()
        .expect("gate critical");
    assert!(gate_passed.status.success());
    assert!(String::from_utf8_lossy(&gate_passed.stdout).contains("PASSED"));

    let gate_status = pcara()
        .arg("cryptosec")
        .arg("gate")
        .arg(&audit_dir)
        .arg("--fail-on-status")
        .arg("candidate")
        .arg("--json")
        .output()
        .expect("gate status");
    assert_eq!(gate_status.status.code(), Some(3));
    let gate_status_json: serde_json::Value =
        serde_json::from_slice(&gate_status.stdout).expect("gate status JSON");
    assert_eq!(gate_status_json["summary"]["violations"], 3);

    let gate_invalid = pcara()
        .arg("cryptosec")
        .arg("gate")
        .arg(&audit_dir)
        .output()
        .expect("gate without criteria");
    assert_eq!(gate_invalid.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&gate_invalid.stderr).contains("at least one criterion"));

    let empty_decisions = pcara()
        .arg("cryptosec")
        .arg("decisions")
        .arg(&audit_dir)
        .output()
        .expect("empty decisions export");
    assert!(empty_decisions.status.success());
    let empty_decisions_json: serde_json::Value =
        serde_json::from_slice(&empty_decisions.stdout).expect("empty decisions JSON");
    assert!(empty_decisions_json["decisions"]
        .as_array()
        .expect("decisions")
        .is_empty());

    let baseline_dir = temp.path().join("baseline");
    fs::create_dir(&baseline_dir).expect("baseline dir");
    for name in [
        "audit.json",
        "cbom.json",
        "findings.json",
        "findings.sarif",
        "report.md",
    ] {
        fs::copy(audit_dir.join(name), baseline_dir.join(name)).expect("copy baseline artifact");
    }

    let findings = read_json(&audit_dir.join("findings.json"));
    let reentrancy_id = findings
        .as_array()
        .expect("findings")
        .iter()
        .find(|finding| finding["rule_id"] == "CRYPTOSEC.SLITHER.REENTRANCY-ETH")
        .expect("reentrancy finding")["finding_id"]
        .as_str()
        .expect("finding id")
        .to_string();
    let decisions_path = temp.path().join("triage-decisions.json");
    fs::write(
        &decisions_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "decisions": [{
                "finding_id": reentrancy_id,
                "status": "needs-review",
                "reviewer": "workflow-reviewer",
                "rationale": "Confirm ordering with regression test.",
                "evidence_refs": ["tests/Vault.reentrancy.t.sol"]
            }]
        }))
        .expect("serialize decisions"),
    )
    .expect("write decisions");
    let triage = pcara()
        .arg("cryptosec")
        .arg("triage")
        .arg(&audit_dir)
        .arg("--decisions")
        .arg(&decisions_path)
        .arg("--json")
        .output()
        .expect("run triage");
    assert!(
        triage.status.success(),
        "{}",
        String::from_utf8_lossy(&triage.stderr)
    );

    let exported = pcara()
        .arg("cryptosec")
        .arg("decisions")
        .arg(&audit_dir)
        .output()
        .expect("export decisions");
    assert!(exported.status.success());
    let exported_json: serde_json::Value =
        serde_json::from_slice(&exported.stdout).expect("exported decisions JSON");
    let exported_decisions = exported_json["decisions"].as_array().expect("decisions");
    assert_eq!(exported_decisions.len(), 1);
    assert_eq!(exported_decisions[0]["finding_id"], reentrancy_id);
    assert_eq!(exported_decisions[0]["reviewer"], "workflow-reviewer");
    assert_eq!(exported_decisions[0]["status"], "needs-review");
    let decisions_output = temp.path().join("exported-decisions.json");
    let exported_file = pcara()
        .arg("cryptosec")
        .arg("decisions")
        .arg(&audit_dir)
        .arg("--output")
        .arg(&decisions_output)
        .output()
        .expect("export decisions file");
    assert!(exported_file.status.success());
    assert_eq!(
        fs::read(&decisions_output).expect("decisions file"),
        exported.stdout
    );

    let review_required = pcara()
        .arg("cryptosec")
        .arg("gate")
        .arg(&audit_dir)
        .arg("--require-reviewed")
        .arg("--json")
        .output()
        .expect("gate require reviewed");
    assert_eq!(review_required.status.code(), Some(3));
    let review_gate: serde_json::Value =
        serde_json::from_slice(&review_required.stdout).expect("review gate JSON");
    assert_eq!(review_gate["summary"]["reviewed_findings"], 1);
    assert_eq!(review_gate["summary"]["unreviewed_findings"], 2);
    assert_eq!(review_gate["summary"]["violations"], 2);

    let comparison = pcara()
        .arg("cryptosec")
        .arg("compare")
        .arg(&baseline_dir)
        .arg(&audit_dir)
        .arg("--format")
        .arg("json")
        .output()
        .expect("compare audits");
    assert!(
        comparison.status.success(),
        "{}",
        String::from_utf8_lossy(&comparison.stderr)
    );
    let comparison_json: serde_json::Value =
        serde_json::from_slice(&comparison.stdout).expect("comparison JSON");
    assert_eq!(comparison_json["summary"]["persisting_findings"], 3);
    assert_eq!(comparison_json["summary"]["new_findings"], 0);
    assert_eq!(comparison_json["summary"]["resolved_findings"], 0);
    assert_eq!(comparison_json["summary"]["status_changed"], 1);
    assert!(comparison_json["persisting_findings"]
        .as_array()
        .expect("persisting")
        .iter()
        .any(|entry| entry["status_changed"] == true));

    let markdown_path = temp.path().join("comparison.md");
    let comparison_markdown = pcara()
        .arg("cryptosec")
        .arg("compare")
        .arg(&baseline_dir)
        .arg(&audit_dir)
        .arg("--format")
        .arg("markdown")
        .arg("--output")
        .arg(&markdown_path)
        .output()
        .expect("compare markdown");
    assert!(comparison_markdown.status.success());
    let markdown = fs::read_to_string(&markdown_path).expect("comparison markdown");
    assert!(markdown.starts_with("# CryptoSec retest comparison"));
    assert!(markdown.contains("status `candidate` → `needs-review`"));
    assert!(String::from_utf8_lossy(&comparison_markdown.stderr).contains("persisting"));
    let invalid_format = pcara()
        .arg("cryptosec")
        .arg("compare")
        .arg(&baseline_dir)
        .arg(&audit_dir)
        .arg("--format")
        .arg("html")
        .output()
        .expect("compare invalid format");
    assert_eq!(invalid_format.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&invalid_format.stderr).contains("unsupported comparison format")
    );
}

#[test]
fn cryptosec_dependencies_and_test_results_commands_emit_schema_valid_metadata() {
    let temp = tempfile::tempdir().expect("temp dir");
    let metadata_fixture = fixture("cryptosec-evm-metadata");
    let forge_fixture = fixture("cryptosec-evm-metadata/forge-test.json");

    let deps_output = temp.path().join("dependencies.json");
    let deps = pcara()
        .arg("cryptosec")
        .arg("dependencies")
        .arg(&metadata_fixture)
        .arg("--output")
        .arg(&deps_output)
        .output()
        .expect("collect dependencies");
    assert!(
        deps.status.success(),
        "{}",
        String::from_utf8_lossy(&deps.stderr)
    );
    assert!(String::from_utf8_lossy(&deps.stderr).contains("dependencies"));
    let deps_json = read_json(&deps_output);
    let errors =
        pcara_export::schema_errors(pcara_export::CRYPTOSEC_DEPENDENCIES_SCHEMA, &deps_json)
            .expect("dependency schema compiles");
    assert!(errors.is_empty(), "invalid dependency metadata: {errors:?}");
    assert_eq!(
        deps_json["project"]["frameworks"],
        serde_json::json!(["foundry", "hardhat"])
    );
    assert_eq!(
        deps_json["dependencies"]
            .as_array()
            .expect("dependencies")
            .len(),
        6
    );
    assert_eq!(deps_json["dependencies"][0]["ecosystem"], "foundry");
    assert_eq!(deps_json["schema_version"], "1.0.0");
    let deps_stdout = pcara()
        .arg("cryptosec")
        .arg("dependencies")
        .arg(&metadata_fixture)
        .output()
        .expect("collect dependencies stdout");
    assert!(deps_stdout.status.success());
    assert_eq!(
        fs::read(&deps_output).expect("deps file"),
        deps_stdout.stdout
    );

    let results_output = temp.path().join("test-results.json");
    let results = pcara()
        .arg("cryptosec")
        .arg("test-results")
        .arg(&forge_fixture)
        .arg("--forge-version")
        .arg("0.2.0")
        .arg("--output")
        .arg(&results_output)
        .output()
        .expect("normalize test results");
    assert!(
        results.status.success(),
        "{}",
        String::from_utf8_lossy(&results.stderr)
    );
    assert!(String::from_utf8_lossy(&results.stderr).contains("3 test(s)"));
    let results_json = read_json(&results_output);
    let errors =
        pcara_export::schema_errors(pcara_export::CRYPTOSEC_TEST_RESULTS_SCHEMA, &results_json)
            .expect("test results schema compiles");
    assert!(errors.is_empty(), "invalid test results: {errors:?}");
    assert_eq!(results_json["schema_version"], "1.0.0");
    assert_eq!(results_json["tool"]["name"], "forge");
    assert_eq!(results_json["tool"]["version"], "0.2.0");
    assert_eq!(results_json["summary"]["passed"], 1);
    assert_eq!(results_json["summary"]["failed"], 1);
    assert_eq!(results_json["summary"]["skipped"], 1);
    assert_eq!(results_json["summary"]["tests"], 3);
    assert_eq!(results_json["input"]["file"], "forge-test.json");
    let results_stdout = pcara()
        .arg("cryptosec")
        .arg("test-results")
        .arg(&forge_fixture)
        .arg("--forge-version")
        .arg("0.2.0")
        .output()
        .expect("normalize test results stdout");
    assert!(results_stdout.status.success());
    assert_eq!(
        fs::read(&results_output).expect("results file"),
        results_stdout.stdout
    );

    let bad_input = temp.path().join("bad-forge.json");
    fs::write(
        &bad_input,
        b"{\"suite\": {\"test()\": {\"status\": \"Pending\"}}}",
    )
    .expect("bad forge test input");
    let invalid_results = pcara()
        .arg("cryptosec")
        .arg("test-results")
        .arg(&bad_input)
        .output()
        .expect("invalid test results");
    assert_eq!(invalid_results.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&invalid_results.stderr).contains("invalid recorded test results")
    );
    let missing_results = pcara()
        .arg("cryptosec")
        .arg("test-results")
        .arg(temp.path().join("missing-forge.json"))
        .output()
        .expect("missing test results");
    assert_eq!(missing_results.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing_results.stderr)
        .contains("cannot resolve recorded test results"));
    let missing_deps = pcara()
        .arg("cryptosec")
        .arg("dependencies")
        .arg(temp.path().join("missing-repo"))
        .output()
        .expect("missing dependency repo");
    assert_eq!(missing_deps.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing_deps.stderr).contains("cannot resolve repository"));
}

#[test]
fn cryptosec_audit_sidecar_bundle_and_triage_commands_work_end_to_end() {
    let temp = tempfile::tempdir().expect("temp dir");
    let metadata_fixture = fixture("cryptosec-evm-metadata");
    let basic_fixture = fixture("cryptosec-evm-basic");
    let slither_fixture = fixture("cryptosec-evm-basic/slither.json");
    let forge_fixture = fixture("cryptosec-evm-metadata/forge-test.json");

    let deps_path = temp.path().join("dependencies.json");
    let deps = pcara()
        .arg("cryptosec")
        .arg("dependencies")
        .arg(&metadata_fixture)
        .arg("--output")
        .arg(&deps_path)
        .output()
        .expect("collect dependencies");
    assert!(deps.status.success());
    let results_path = temp.path().join("test-results.json");
    let results = pcara()
        .arg("cryptosec")
        .arg("test-results")
        .arg(&forge_fixture)
        .arg("--forge-version")
        .arg("0.2.0")
        .arg("--output")
        .arg(&results_path)
        .output()
        .expect("normalize test results");
    assert!(results.status.success());

    let audit_dir = temp.path().join("audit");
    let audit = pcara()
        .arg("cryptosec")
        .arg("audit")
        .arg(&basic_fixture)
        .arg("--slither-json")
        .arg(&slither_fixture)
        .arg("--slither-version")
        .arg("0.11.5")
        .arg("--dependencies")
        .arg(&deps_path)
        .arg("--test-results")
        .arg(&results_path)
        .arg("--output")
        .arg(&audit_dir)
        .arg("--force")
        .output()
        .expect("run cryptosec audit with sidecars");
    assert!(
        audit.status.success(),
        "{}",
        String::from_utf8_lossy(&audit.stderr)
    );
    let audit_stderr = String::from_utf8_lossy(&audit.stderr);
    assert!(audit_stderr.contains("sidecar dependencies: 6 declared dependency record(s)"));
    assert!(audit_stderr.contains("sidecar test results: forge@0.2.0 recorded 3 test(s)"));
    let manifest = read_json(&audit_dir.join("audit.json"));
    let errors = pcara_export::schema_errors(pcara_export::CRYPTOSEC_AUDIT_SCHEMA, &manifest)
        .expect("audit schema compiles");
    assert!(errors.is_empty(), "invalid audit manifest: {errors:?}");
    assert_eq!(manifest["status"], "static-analysis-imported");
    assert_eq!(
        manifest["sidecars"]["dependencies"]["file"],
        "dependencies.json"
    );
    assert_eq!(manifest["sidecars"]["dependencies"]["dependency_count"], 6);
    assert_eq!(
        manifest["sidecars"]["dependencies"]["frameworks"],
        serde_json::json!(["foundry", "hardhat"])
    );
    assert_eq!(manifest["sidecars"]["dependencies"]["remapping_count"], 3);
    assert_eq!(
        manifest["sidecars"]["test_results"]["file"],
        "test-results.json"
    );
    assert_eq!(
        manifest["sidecars"]["test_results"]["tool"]["name"],
        "forge"
    );
    assert_eq!(
        manifest["sidecars"]["test_results"]["tool"]["version"],
        "0.2.0"
    );
    assert_eq!(manifest["sidecars"]["test_results"]["summary"]["tests"], 3);
    assert_eq!(manifest["sidecars"]["test_results"]["summary"]["passed"], 1);
    assert_eq!(manifest["sidecars"]["test_results"]["summary"]["failed"], 1);
    assert_eq!(
        manifest["sidecars"]["test_results"]["summary"]["skipped"],
        1
    );
    let artifact_kinds: Vec<&str> = manifest["artifacts"]
        .as_array()
        .expect("artifacts")
        .iter()
        .map(|artifact| artifact["kind"].as_str().expect("artifact kind"))
        .collect();
    assert_eq!(
        artifact_kinds,
        vec![
            "findings-json",
            "findings-sarif",
            "report-markdown",
            "cbom-json",
            "dependencies-json",
            "test-results-json"
        ]
    );
    assert_eq!(
        fs::read(audit_dir.join("dependencies.json")).expect("audit dependencies file"),
        fs::read(&deps_path).expect("input dependencies file")
    );
    assert_eq!(
        fs::read(audit_dir.join("test-results.json")).expect("audit test results file"),
        fs::read(&results_path).expect("input test results file")
    );
    let report = fs::read_to_string(audit_dir.join("report.md")).expect("report");
    assert!(report.contains("## Recorded sidecars (dependency metadata and test results)"));
    assert!(report.contains("Dependency metadata: attached"));
    assert!(report.contains("Recorded test results: attached"));
    assert!(report.contains("- Tool: `forge@0.2.0`"));
    assert!(report.contains("- Declared dependencies: 6"));

    let html = pcara()
        .arg("cryptosec")
        .arg("report")
        .arg(&audit_dir)
        .arg("--format")
        .arg("html")
        .output()
        .expect("render html report");
    assert!(html.status.success());
    let html_text = String::from_utf8_lossy(&html.stdout);
    assert!(html_text.contains("Dependency metadata: attached"));
    assert!(html_text.contains("Recorded test results: attached"));
    assert!(html_text.contains("Passed / failed / skipped"));

    let findings = read_json(&audit_dir.join("findings.json"));
    let finding_id = findings
        .as_array()
        .expect("findings")
        .iter()
        .find(|finding| finding["rule_id"] == "CRYPTOSEC.SLITHER.REENTRANCY-ETH")
        .expect("reentrancy finding")["finding_id"]
        .as_str()
        .expect("finding id")
        .to_string();
    let decisions_path = temp.path().join("decisions.json");
    fs::write(
        &decisions_path,
        serde_json::to_vec_pretty(&serde_json::json!({
            "decisions": [{
                "finding_id": finding_id,
                "status": "needs-review",
                "reviewer": "golden-reviewer",
                "rationale": "Check call ordering with a regression test.",
                "evidence_refs": ["test/Vault.t.sol"]
            }]
        }))
        .expect("decisions JSON"),
    )
    .expect("write decisions");
    let triaged_dir = temp.path().join("triaged");
    let triage = pcara()
        .arg("cryptosec")
        .arg("triage")
        .arg(&audit_dir)
        .arg("--decisions")
        .arg(&decisions_path)
        .arg("--output")
        .arg(&triaged_dir)
        .arg("--json")
        .output()
        .expect("run cryptosec triage");
    assert!(
        triage.status.success(),
        "{}",
        String::from_utf8_lossy(&triage.stderr)
    );
    let triaged_manifest: serde_json::Value =
        serde_json::from_slice(&triage.stdout).expect("triaged manifest");
    assert_eq!(triaged_manifest["sidecars"], manifest["sidecars"]);
    assert_eq!(triaged_manifest["audit_id"], manifest["audit_id"]);
    assert_eq!(
        fs::read(triaged_dir.join("dependencies.json")).expect("triaged dependencies file"),
        fs::read(&deps_path).expect("input dependencies file")
    );
    assert_eq!(
        fs::read(triaged_dir.join("test-results.json")).expect("triaged results file"),
        fs::read(&results_path).expect("input test results file")
    );
    let triaged_report = fs::read_to_string(triaged_dir.join("report.md")).expect("report");
    assert!(triaged_report.contains("Dependency metadata: attached"));
    assert!(triaged_report.contains("Recorded test results: attached"));

    let bundle_path = temp.path().join("report.tar.gz");
    let bundle = pcara()
        .arg("cryptosec")
        .arg("bundle")
        .arg(&triaged_dir)
        .arg("--output")
        .arg(&bundle_path)
        .output()
        .expect("build bundle");
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    let verify = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&bundle_path)
        .arg("--json")
        .output()
        .expect("verify bundle");
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let verification: serde_json::Value =
        serde_json::from_slice(&verify.stdout).expect("verification JSON");
    let files: Vec<&str> = verification["files"]
        .as_array()
        .expect("verified files")
        .iter()
        .map(|file| file.as_str().expect("file name"))
        .collect();
    assert_eq!(
        files,
        vec![
            "audit.json",
            "cbom.json",
            "dependencies.json",
            "findings.json",
            "findings.sarif",
            "report.html",
            "report.md",
            "test-results.json"
        ]
    );
    assert_eq!(verification["signed"], false);

    // Sidecars are recorded context; without analyzer inputs the static
    // analysis status remains honestly "not run".
    let metadata_audit_dir = temp.path().join("metadata-audit");
    let metadata_audit = pcara()
        .arg("cryptosec")
        .arg("audit")
        .arg(&metadata_fixture)
        .arg("--dependencies")
        .arg(&deps_path)
        .arg("--output")
        .arg(&metadata_audit_dir)
        .arg("--force")
        .arg("--allow-partial")
        .arg("--json")
        .output()
        .expect("run metadata audit");
    assert!(
        metadata_audit.status.success(),
        "{}",
        String::from_utf8_lossy(&metadata_audit.stderr)
    );
    let metadata_manifest: serde_json::Value =
        serde_json::from_slice(&metadata_audit.stdout).expect("metadata manifest");
    assert_eq!(metadata_manifest["status"], "static-analysis-not-run");
    assert_eq!(
        metadata_manifest["sidecars"]["dependencies"]["dependency_count"],
        6
    );
    assert!(metadata_manifest["sidecars"].get("test_results").is_none());
    assert!(metadata_manifest["sidecars"]["dependencies"]["file"] == "dependencies.json");
    assert!(!metadata_audit_dir.join("test-results.json").exists());
    assert!(metadata_audit_dir.join("dependencies.json").exists());

    let bad_sidecar = temp.path().join("bad-sidecar.json");
    fs::write(&bad_sidecar, b"{}").expect("bad sidecar");
    for (flag, value, expected) in [
        (
            "--dependencies",
            bad_sidecar.clone(),
            "invalid dependency metadata",
        ),
        (
            "--test-results",
            bad_sidecar.clone(),
            "invalid recorded test results",
        ),
        (
            "--dependencies",
            temp.path().join("missing-deps.json"),
            "cannot read --dependencies",
        ),
        (
            "--test-results",
            temp.path().join("missing-results.json"),
            "cannot read --test-results",
        ),
    ] {
        let output = pcara()
            .arg("cryptosec")
            .arg("audit")
            .arg(&metadata_fixture)
            .arg(flag)
            .arg(&value)
            .arg("--output")
            .arg(temp.path().join("bad-audit"))
            .arg("--force")
            .output()
            .expect("run invalid sidecar audit");
        assert_eq!(output.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(expected),
            "expected {expected:?} in stderr: {stderr}"
        );
    }
}

#[test]
fn cryptosec_hybrid_post_quantum_signing_round_trip() {
    let temp = tempfile::tempdir().expect("temp dir");
    let audit_dir = temp.path().join("audit");
    let audit = pcara()
        .arg("cryptosec")
        .arg("audit")
        .arg(fixture("cryptosec-evm-basic"))
        .arg("--slither-json")
        .arg(fixture("cryptosec-evm-basic/slither.json"))
        .arg("--slither-version")
        .arg("0.11.5")
        .arg("--output")
        .arg(&audit_dir)
        .arg("--force")
        .output()
        .expect("run cryptosec audit");
    assert!(
        audit.status.success(),
        "{}",
        String::from_utf8_lossy(&audit.stderr)
    );

    // keygen defaults to a hybrid Ed25519 + ML-DSA-65 key.
    let private_key = temp.path().join("hybrid.key");
    let public_key = temp.path().join("hybrid.pub");
    let keygen = pcara()
        .arg("cryptosec")
        .arg("keygen")
        .arg("--private-key")
        .arg(&private_key)
        .arg("--public-key")
        .arg(&public_key)
        .arg("--json")
        .output()
        .expect("run hybrid keygen");
    assert!(
        keygen.status.success(),
        "{}",
        String::from_utf8_lossy(&keygen.stderr)
    );
    let generated: serde_json::Value = serde_json::from_slice(&keygen.stdout).expect("keygen JSON");
    assert_eq!(generated["algorithm"], "ed25519+ml-dsa-65");
    assert_eq!(generated["post_quantum"], true);
    let private_text = fs::read_to_string(&private_key).expect("private key");
    assert!(private_text.starts_with("ed25519+ml-dsa-65:"));
    assert!(!String::from_utf8_lossy(&keygen.stdout).contains(private_text.trim()));
    assert!(!String::from_utf8_lossy(&keygen.stderr).contains(private_text.trim()));

    let inspect = pcara()
        .arg("cryptosec")
        .arg("inspect-key")
        .arg("--public-key")
        .arg(&public_key)
        .arg("--json")
        .output()
        .expect("inspect hybrid key");
    assert!(inspect.status.success());
    let inspected: serde_json::Value =
        serde_json::from_slice(&inspect.stdout).expect("inspect JSON");
    assert_eq!(inspected["algorithm"], "ed25519+ml-dsa-65");
    assert_eq!(inspected["post_quantum"], true);
    assert_eq!(inspected["key_id"], generated["key_id"]);
    assert!(inspected["ed25519_key_id"]
        .as_str()
        .expect("ed25519 key id")
        .starts_with("key:sha256:"));
    assert_ne!(inspected["ed25519_key_id"], inspected["key_id"]);

    let bundle_path = temp.path().join("hybrid.tar.gz");
    let bundle = pcara()
        .arg("cryptosec")
        .arg("bundle")
        .arg(&audit_dir)
        .arg("--output")
        .arg(&bundle_path)
        .arg("--signing-key")
        .arg(&private_key)
        .output()
        .expect("hybrid bundle");
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    let bundle_stderr = String::from_utf8_lossy(&bundle.stderr);
    assert!(bundle_stderr.contains("signed ed25519+ml-dsa-65"));
    assert!(!bundle_stderr.contains("not post-quantum"));

    let verify = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&bundle_path)
        .arg("--public-key")
        .arg(&public_key)
        .arg("--require-post-quantum")
        .arg("--json")
        .output()
        .expect("verify hybrid bundle");
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let verification: serde_json::Value =
        serde_json::from_slice(&verify.stdout).expect("verification JSON");
    assert_eq!(verification["schema_version"], "1.1.0");
    assert_eq!(verification["post_quantum"], true);
    assert_eq!(verification["signature_algorithm"], "ed25519+ml-dsa-65");
    assert_eq!(verification["trusted_public_key"], true);
    assert_eq!(verification["signer_key_id"], generated["key_id"]);

    let verify_text = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&bundle_path)
        .arg("--trusted-keys")
        .arg(&public_key)
        .output()
        .expect("verify hybrid bundle text");
    assert!(verify_text.status.success());
    assert!(String::from_utf8_lossy(&verify_text.stderr)
        .contains("verified hybrid Ed25519 + ML-DSA-65, both halves"));

    // Revoking the hybrid key, by its public key text, rejects the bundle.
    let revoked = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&bundle_path)
        .arg("--public-key")
        .arg(&public_key)
        .arg("--revoked-keys")
        .arg(&public_key)
        .output()
        .expect("verify revoked hybrid bundle");
    assert!(!revoked.status.success());
    assert!(String::from_utf8_lossy(&revoked.stderr).contains("revoked"));

    // Ed25519-only keys still work, with a note, and fail the post-quantum flag.
    let ed_private = temp.path().join("ed.key");
    let ed_public = temp.path().join("ed.pub");
    let ed_keygen = pcara()
        .arg("cryptosec")
        .arg("keygen")
        .arg("--algorithm")
        .arg("ed25519")
        .arg("--private-key")
        .arg(&ed_private)
        .arg("--public-key")
        .arg(&ed_public)
        .output()
        .expect("ed25519 keygen");
    assert!(ed_keygen.status.success());
    assert!(String::from_utf8_lossy(&ed_keygen.stderr).contains("not post-quantum"));
    let ed_bundle = temp.path().join("ed.tar.gz");
    let ed_build = pcara()
        .arg("cryptosec")
        .arg("bundle")
        .arg(&audit_dir)
        .arg("--output")
        .arg(&ed_bundle)
        .arg("--signing-key")
        .arg(&ed_private)
        .output()
        .expect("ed25519 bundle");
    assert!(ed_build.status.success());
    assert!(String::from_utf8_lossy(&ed_build.stderr).contains("not post-quantum"));
    let ed_require_pq = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&ed_bundle)
        .arg("--public-key")
        .arg(&ed_public)
        .arg("--require-post-quantum")
        .output()
        .expect("verify ed25519 bundle with pq requirement");
    assert!(!ed_require_pq.status.success());
    assert!(String::from_utf8_lossy(&ed_require_pq.stderr).contains("post-quantum"));

    // A bundle written by schema 1.0.0 still verifies with its key.
    let legacy = fixture("cryptosec-bundle-legacy");
    let legacy_verify = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(legacy.join("signed-ed25519-1.0.0.tar.gz"))
        .arg("--public-key")
        .arg(legacy.join("signer-ed25519.pub"))
        .arg("--json")
        .output()
        .expect("verify legacy bundle");
    assert!(
        legacy_verify.status.success(),
        "{}",
        String::from_utf8_lossy(&legacy_verify.stderr)
    );
    let legacy_value: serde_json::Value =
        serde_json::from_slice(&legacy_verify.stdout).expect("legacy JSON");
    assert_eq!(legacy_value["schema_version"], "1.0.0");
    assert_eq!(legacy_value["post_quantum"], false);
}

#[test]
fn cryptosec_key_management_commands_report_ids_and_trusted_key_sets() {
    let temp = tempfile::tempdir().expect("temp dir");
    let fixture_root = fixture("cryptosec-evm-basic");
    let slither_fixture = fixture("cryptosec-evm-basic/slither.json");
    let audit_dir = temp.path().join("audit");
    let audit = pcara()
        .arg("cryptosec")
        .arg("audit")
        .arg(&fixture_root)
        .arg("--slither-json")
        .arg(&slither_fixture)
        .arg("--slither-version")
        .arg("0.11.5")
        .arg("--output")
        .arg(&audit_dir)
        .arg("--force")
        .arg("--json")
        .output()
        .expect("run cryptosec audit");
    assert!(
        audit.status.success(),
        "{}",
        String::from_utf8_lossy(&audit.stderr)
    );

    let keygen = |label: &str| -> (PathBuf, PathBuf, serde_json::Value) {
        let private_path = temp.path().join(format!("{label}.key"));
        let public_path = temp.path().join(format!("{label}.pub"));
        let output = pcara()
            .arg("cryptosec")
            .arg("keygen")
            .arg("--algorithm")
            .arg("ed25519")
            .arg("--private-key")
            .arg(&private_path)
            .arg("--public-key")
            .arg(&public_path)
            .arg("--json")
            .output()
            .expect("run cryptosec keygen json");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value: serde_json::Value = serde_json::from_slice(&output.stdout).expect("keygen JSON");
        assert_eq!(value["ok"], true);
        assert_eq!(value["public_key"].as_str().expect("public key").len(), 64);
        assert!(value["key_id"]
            .as_str()
            .expect("key id")
            .starts_with("key:sha256:"));
        let private_text = fs::read_to_string(&private_path).expect("private key");
        assert_eq!(
            value["private_key_path"],
            private_path.display().to_string()
        );
        assert_eq!(value["public_key_path"], public_path.display().to_string());
        assert!(!String::from_utf8_lossy(&output.stdout).contains(private_text.trim()));
        assert!(!String::from_utf8_lossy(&output.stderr).contains(private_text.trim()));
        (private_path, public_path, value)
    };
    let (private_a, public_a, key_a) = keygen("alpha");
    let (private_b, public_b, key_b) = keygen("bravo");
    let (_private_c, public_c, key_c) = keygen("charlie");
    assert_ne!(key_a["key_id"], key_b["key_id"]);

    let inspect_json = pcara()
        .arg("cryptosec")
        .arg("inspect-key")
        .arg("--public-key")
        .arg(&public_a)
        .arg("--json")
        .output()
        .expect("inspect key json");
    assert!(
        inspect_json.status.success(),
        "{}",
        String::from_utf8_lossy(&inspect_json.stderr)
    );
    let inspected: serde_json::Value =
        serde_json::from_slice(&inspect_json.stdout).expect("inspect JSON");
    assert_eq!(inspected["ok"], true);
    assert_eq!(inspected["public_key"], key_a["public_key"]);
    assert_eq!(inspected["key_id"], key_a["key_id"]);
    let inspect_text = pcara()
        .arg("cryptosec")
        .arg("inspect-key")
        .arg("--public-key")
        .arg(&public_a)
        .output()
        .expect("inspect key text");
    assert!(inspect_text.status.success());
    let inspect_stderr = String::from_utf8_lossy(&inspect_text.stderr);
    assert!(inspect_stderr.contains(key_a["key_id"].as_str().expect("key id")));
    assert!(inspect_stderr.contains(key_a["public_key"].as_str().expect("public key")));

    let signed_bundle = temp.path().join("signed.tar.gz");
    let bundle = pcara()
        .arg("cryptosec")
        .arg("bundle")
        .arg(&audit_dir)
        .arg("--signing-key")
        .arg(&private_a)
        .arg("--output")
        .arg(&signed_bundle)
        .output()
        .expect("signed bundle");
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );

    let trusted_file = temp.path().join("trusted.keys");
    let public_b_text = fs::read_to_string(&public_b).expect("public b");
    let public_a_text = fs::read_to_string(&public_a).expect("public a");
    let public_c_text = fs::read_to_string(&public_c).expect("public c");
    fs::write(
        &trusted_file,
        format!(
            "# release keys\n\n{} # secondary\n{} # primary\n",
            public_b_text.trim(),
            public_a_text.trim()
        ),
    )
    .expect("write trusted keys");
    let verified = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&signed_bundle)
        .arg("--trusted-keys")
        .arg(&trusted_file)
        .arg("--json")
        .output()
        .expect("verify trusted keys");
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    let verification: serde_json::Value =
        serde_json::from_slice(&verified.stdout).expect("verification JSON");
    assert_eq!(verification["signed"], true);
    assert_eq!(verification["signature_verified"], true);
    assert_eq!(verification["trusted_public_key"], true);
    assert_eq!(verification["public_key"], key_a["public_key"]);
    assert_eq!(verification["signer_key_id"], key_a["key_id"]);
    assert!(verification["warnings"]
        .as_array()
        .expect("warnings")
        .is_empty());

    let only_b = temp.path().join("only-b.keys");
    fs::write(&only_b, public_b_text.as_bytes()).expect("write only-b keys");
    let wrong_single = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&signed_bundle)
        .arg("--trusted-keys")
        .arg(&only_b)
        .output()
        .expect("verify only-b");
    assert_eq!(wrong_single.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&wrong_single.stderr)
        .contains("does not match expected public key"));

    let only_a = temp.path().join("only-a.keys");
    fs::write(&only_a, public_a_text.as_bytes()).expect("write only-a keys");
    let combined = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&signed_bundle)
        .arg("--public-key")
        .arg(&public_b)
        .arg("--trusted-keys")
        .arg(&only_a)
        .arg("--json")
        .output()
        .expect("verify combined trusted keys");
    assert!(
        combined.status.success(),
        "{}",
        String::from_utf8_lossy(&combined.stderr)
    );

    let b_and_c = temp.path().join("b-and-c.keys");
    fs::write(
        &b_and_c,
        format!("{}\n{}", public_b_text.trim(), public_c_text.trim()),
    )
    .expect("write b-and-c keys");
    let wrong_set = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&signed_bundle)
        .arg("--trusted-keys")
        .arg(&b_and_c)
        .output()
        .expect("verify wrong key set");
    assert_eq!(wrong_set.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&wrong_set.stderr).contains("expected public key set"));

    let empty_trusted = temp.path().join("empty.keys");
    fs::write(&empty_trusted, "# no keys here\n").expect("write empty trusted keys");
    let empty = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&signed_bundle)
        .arg("--trusted-keys")
        .arg(&empty_trusted)
        .output()
        .expect("verify empty trusted keys");
    assert_eq!(empty.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&empty.stderr).contains("contains no public keys"));
    let missing_trusted = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&signed_bundle)
        .arg("--trusted-keys")
        .arg(temp.path().join("missing.keys"))
        .output()
        .expect("verify missing trusted keys file");
    assert_eq!(missing_trusted.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing_trusted.stderr).contains("cannot read --trusted-keys"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&private_a, fs::Permissions::from_mode(0o644))
            .expect("loosen key mode");
        let insecure = pcara()
            .arg("cryptosec")
            .arg("bundle")
            .arg(&audit_dir)
            .arg("--signing-key")
            .arg(&private_a)
            .arg("--output")
            .arg(temp.path().join("insecure.tar.gz"))
            .output()
            .expect("bundle with insecure key");
        assert_eq!(insecure.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&insecure.stderr).contains("insecure permissions"));
        fs::set_permissions(&private_a, fs::Permissions::from_mode(0o600))
            .expect("restore key mode");
    }
    let _ = (key_c, private_b);
}

#[test]
fn cryptosec_verify_bundle_enforces_revoked_keys_and_supports_rotation() {
    let temp = tempfile::tempdir().expect("temp dir");
    let fixture_root = fixture("cryptosec-evm-basic");
    let slither_fixture = fixture("cryptosec-evm-basic/slither.json");
    let audit_dir = temp.path().join("audit");
    let audit = pcara()
        .arg("cryptosec")
        .arg("audit")
        .arg(&fixture_root)
        .arg("--slither-json")
        .arg(&slither_fixture)
        .arg("--slither-version")
        .arg("0.11.5")
        .arg("--output")
        .arg(&audit_dir)
        .arg("--force")
        .output()
        .expect("audit");
    assert!(audit.status.success());

    let generate_key = |name: &str| {
        let private = temp.path().join(format!("{name}.key"));
        let public = temp.path().join(format!("{name}.pub"));
        let output = pcara()
            .arg("cryptosec")
            .arg("keygen")
            .arg("--private-key")
            .arg(&private)
            .arg("--public-key")
            .arg(&public)
            .arg("--json")
            .output()
            .expect("keygen");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let info: serde_json::Value = serde_json::from_slice(&output.stdout).expect("keygen JSON");
        (
            private,
            info["public_key"].as_str().expect("public key").to_string(),
            info["key_id"].as_str().expect("key id").to_string(),
        )
    };
    let (private_a, public_a, key_id_a) = generate_key("a");
    let (private_b, public_b, key_id_b) = generate_key("b");

    let trusted_path = temp.path().join("trusted.keys");
    fs::write(
        &trusted_path,
        format!("# release rotation overlap\n{public_a}\n{public_b}\n"),
    )
    .expect("write trusted keys");
    let revoked_by_public = temp.path().join("revoked-public.keys");
    fs::write(
        &revoked_by_public,
        format!("# retired key\n\n{public_a} # old release key\n"),
    )
    .expect("write revoked keys by public key");
    let revoked_by_id = temp.path().join("revoked-id.keys");
    fs::write(&revoked_by_id, format!("{key_id_a}\n")).expect("write revoked keys by key id");
    let revoked_b = temp.path().join("revoked-b.keys");
    fs::write(&revoked_b, format!("{key_id_b}\n")).expect("write revoked key b");

    let inspect_revoked = pcara()
        .arg("cryptosec")
        .arg("inspect-key")
        .arg("--public-key")
        .arg(private_a.with_extension("pub"))
        .arg("--revoked-keys")
        .arg(&revoked_by_public)
        .arg("--json")
        .output()
        .expect("inspect revoked key");
    assert!(inspect_revoked.status.success());
    let inspect_revoked_json: serde_json::Value =
        serde_json::from_slice(&inspect_revoked.stdout).expect("inspect JSON");
    assert_eq!(inspect_revoked_json["key_id"], key_id_a);
    assert_eq!(inspect_revoked_json["revoked"], true);
    let inspect_active = pcara()
        .arg("cryptosec")
        .arg("inspect-key")
        .arg("--public-key")
        .arg(private_b.with_extension("pub"))
        .arg("--revoked-keys")
        .arg(&revoked_by_id)
        .arg("--json")
        .output()
        .expect("inspect active key");
    assert!(inspect_active.status.success());
    let inspect_active_json: serde_json::Value =
        serde_json::from_slice(&inspect_active.stdout).expect("inspect active JSON");
    assert_eq!(inspect_active_json["key_id"], key_id_b);
    assert_eq!(inspect_active_json["revoked"], false);
    let inspect_unchecked = pcara()
        .arg("cryptosec")
        .arg("inspect-key")
        .arg("--public-key")
        .arg(private_a.with_extension("pub"))
        .arg("--json")
        .output()
        .expect("inspect unchecked key");
    assert!(inspect_unchecked.status.success());
    let inspect_unchecked_json: serde_json::Value =
        serde_json::from_slice(&inspect_unchecked.stdout).expect("inspect unchecked JSON");
    assert!(inspect_unchecked_json.get("revoked").is_none());
    let inspect_text = pcara()
        .arg("cryptosec")
        .arg("inspect-key")
        .arg("--public-key")
        .arg(private_a.with_extension("pub"))
        .arg("--revoked-keys")
        .arg(&revoked_by_id)
        .output()
        .expect("inspect key text status");
    assert!(inspect_text.status.success());
    assert!(String::from_utf8_lossy(&inspect_text.stderr).contains("revocation status: revoked"));
    let inspect_bad = pcara()
        .arg("cryptosec")
        .arg("inspect-key")
        .arg("--public-key")
        .arg(private_a.with_extension("pub"))
        .arg("--revoked-keys")
        .arg(temp.path().join("missing-revoked.keys"))
        .output()
        .expect("inspect key bad revoked list");
    assert_eq!(inspect_bad.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&inspect_bad.stderr).contains("cannot read --revoked-keys"));

    let bundle_a = temp.path().join("bundle-a.tar.gz");
    let bundle = pcara()
        .arg("cryptosec")
        .arg("bundle")
        .arg(&audit_dir)
        .arg("--signing-key")
        .arg(&private_a)
        .arg("--output")
        .arg(&bundle_a)
        .output()
        .expect("bundle signed by a");
    assert!(bundle.status.success());

    for revoked_path in [&revoked_by_public, &revoked_by_id] {
        let rejected = pcara()
            .arg("cryptosec")
            .arg("verify-bundle")
            .arg(&bundle_a)
            .arg("--trusted-keys")
            .arg(&trusted_path)
            .arg("--revoked-keys")
            .arg(revoked_path)
            .arg("--json")
            .output()
            .expect("verify revoked signer");
        assert_eq!(rejected.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&rejected.stderr);
        assert!(stderr.contains("is revoked"), "stderr: {stderr}");
        assert!(stderr.contains(&key_id_a), "stderr: {stderr}");
        assert!(stderr.contains("refusing to verify"), "stderr: {stderr}");
    }

    let without_trust = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&bundle_a)
        .arg("--revoked-keys")
        .arg(&revoked_by_public)
        .output()
        .expect("verify revoked signer without trusted keys");
    assert_eq!(without_trust.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&without_trust.stderr).contains("is revoked"));

    let allowed = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&bundle_a)
        .arg("--trusted-keys")
        .arg(&trusted_path)
        .arg("--revoked-keys")
        .arg(&revoked_b)
        .output()
        .expect("verify with unrelated revoked key");
    assert!(
        allowed.status.success(),
        "{}",
        String::from_utf8_lossy(&allowed.stderr)
    );
    let allowed_stderr = String::from_utf8_lossy(&allowed.stderr);
    assert!(allowed_stderr.contains("revocation list: checked 1 revoked key(s)"));
    assert!(allowed_stderr.contains("signer identity: matched trusted public key"));

    let bundle_b = temp.path().join("bundle-b.tar.gz");
    let rotate = pcara()
        .arg("cryptosec")
        .arg("bundle")
        .arg(&audit_dir)
        .arg("--signing-key")
        .arg(&private_b)
        .arg("--output")
        .arg(&bundle_b)
        .output()
        .expect("bundle signed by b");
    assert!(rotate.status.success());
    let rotated = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&bundle_b)
        .arg("--trusted-keys")
        .arg(&trusted_path)
        .arg("--revoked-keys")
        .arg(&revoked_by_public)
        .arg("--json")
        .output()
        .expect("verify rotated signer");
    assert!(
        rotated.status.success(),
        "{}",
        String::from_utf8_lossy(&rotated.stderr)
    );
    let rotated_json: serde_json::Value =
        serde_json::from_slice(&rotated.stdout).expect("verify JSON");
    assert_eq!(rotated_json["signed"], true);
    assert_eq!(rotated_json["signature_verified"], true);
    assert_eq!(rotated_json["trusted_public_key"], true);
    assert_eq!(rotated_json["signer_key_id"], key_id_b);

    let bundle_unsigned = temp.path().join("bundle-unsigned.tar.gz");
    let unsigned = pcara()
        .arg("cryptosec")
        .arg("bundle")
        .arg(&audit_dir)
        .arg("--output")
        .arg(&bundle_unsigned)
        .output()
        .expect("unsigned bundle");
    assert!(unsigned.status.success());
    let unsigned_with_revocations = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&bundle_unsigned)
        .arg("--revoked-keys")
        .arg(&revoked_by_public)
        .arg("--json")
        .output()
        .expect("verify unsigned bundle with revoked keys");
    assert!(
        unsigned_with_revocations.status.success(),
        "{}",
        String::from_utf8_lossy(&unsigned_with_revocations.stderr)
    );
    let unsigned_json: serde_json::Value =
        serde_json::from_slice(&unsigned_with_revocations.stdout).expect("unsigned JSON");
    assert_eq!(unsigned_json["signed"], false);

    let malformed_revoked = temp.path().join("malformed.keys");
    fs::write(&malformed_revoked, "not-a-key\n").expect("malformed revoked keys");
    let malformed = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&bundle_a)
        .arg("--revoked-keys")
        .arg(&malformed_revoked)
        .output()
        .expect("verify malformed revoked keys");
    assert_eq!(malformed.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&malformed.stderr).contains("revoked keys file line 1"));
    let empty_revoked = temp.path().join("empty-revoked.keys");
    fs::write(&empty_revoked, "# nothing revoked\n").expect("empty revoked keys");
    let empty = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&bundle_a)
        .arg("--revoked-keys")
        .arg(&empty_revoked)
        .output()
        .expect("verify empty revoked keys");
    assert_eq!(empty.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&empty.stderr).contains("contains no revoked keys"));
    let missing = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&bundle_a)
        .arg("--revoked-keys")
        .arg(temp.path().join("missing-revoked.keys"))
        .output()
        .expect("verify missing revoked keys");
    assert_eq!(missing.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&missing.stderr).contains("cannot read --revoked-keys"));
    let _ = private_b;
}

#[test]
fn cryptosec_review_command_serves_local_ui_and_persists_triage_decisions() {
    let temp = tempfile::tempdir().expect("temp dir");
    let fixture_root = fixture("cryptosec-evm-basic");
    let slither_fixture = fixture("cryptosec-evm-basic/slither.json");
    let audit_dir = temp.path().join("audit");
    let audit = pcara()
        .arg("cryptosec")
        .arg("audit")
        .arg(&fixture_root)
        .arg("--slither-json")
        .arg(&slither_fixture)
        .arg("--slither-version")
        .arg("0.11.5")
        .arg("--output")
        .arg(&audit_dir)
        .arg("--force")
        .arg("--json")
        .output()
        .expect("run cryptosec audit");
    assert!(
        audit.status.success(),
        "{}",
        String::from_utf8_lossy(&audit.stderr)
    );
    let manifest: serde_json::Value = serde_json::from_slice(&audit.stdout).expect("manifest json");
    let findings = read_json(&audit_dir.join("findings.json"));
    let finding_id = findings
        .as_array()
        .expect("findings")
        .iter()
        .find(|finding| finding["rule_id"] == "CRYPTOSEC.SLITHER.REENTRANCY-ETH")
        .expect("reentrancy finding")["finding_id"]
        .as_str()
        .expect("finding id")
        .to_string();

    let non_loopback = pcara()
        .arg("cryptosec")
        .arg("review")
        .arg(&audit_dir)
        .arg("--bind")
        .arg("0.0.0.0")
        .arg("--port")
        .arg("0")
        .output()
        .expect("run review non-loopback");
    assert_eq!(non_loopback.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&non_loopback.stderr).contains("loopback"));

    let mut child = pcara()
        .arg("cryptosec")
        .arg("review")
        .arg(&audit_dir)
        .arg("--bind")
        .arg("127.0.0.1")
        .arg("--port")
        .arg("0")
        .arg("--json")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn review server");
    let stdout = child.stdout.take().expect("review stdout");
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    reader
        .read_line(&mut ready_line)
        .expect("read review readiness line");
    let _child_guard = KillChildOnDrop(child);
    assert!(
        !ready_line.trim().is_empty(),
        "review server exited without readiness output"
    );
    let ready: serde_json::Value =
        serde_json::from_str(ready_line.trim()).expect("review readiness JSON");
    assert_eq!(ready["ok"], true);
    assert_eq!(ready["bind"], "127.0.0.1");
    assert_eq!(ready["audit_id"], manifest["audit_id"]);
    let url = ready["url"].as_str().expect("review url");
    let rest = url.strip_prefix("http://").expect("http review url");
    let (addr_text, path) = rest.split_once('/').expect("url path");
    let addr: SocketAddr = addr_text.parse().expect("review socket address");
    assert_eq!(ready["port"], addr.port());
    assert!(path.starts_with("review/"));
    let base = format!("/{path}");
    let token = base
        .strip_prefix("/review/")
        .expect("review prefix")
        .trim_end_matches('/')
        .to_string();
    assert_eq!(token.len(), 64);
    assert!(ready["audit_dir"]
        .as_str()
        .expect("audit dir")
        .ends_with("audit"));

    let (status, head, page) = local_http_request(addr, "GET", &base, &[], &[]);
    assert_eq!(status, 200);
    assert!(head.contains("content-security-policy:"));
    assert!(head.contains("x-content-type-options: nosniff"));
    assert!(page.starts_with("<!DOCTYPE html>"));
    assert!(page.contains("CRYPTOSEC.SLITHER.REENTRANCY-ETH"));
    assert!(page.contains("class=\"review-form\""));
    assert!(page.contains("name=\"reviewer\""));
    assert!(page.contains("Static-analysis warning:"));

    let decision_body = serde_json::to_vec(&serde_json::json!({
        "decisions": [{
            "finding_id": finding_id,
            "status": "needs-review",
            "reviewer": "cli-reviewer",
            "rationale": "Confirm call ordering with the local regression test.",
            "evidence_refs": ["tests/Vault.reentrancy.t.sol"]
        }]
    }))
    .expect("decision body");
    let headers = [
        ("Content-Type", "application/json"),
        ("X-CryptoSec-Token", token.as_str()),
    ];
    let (status, _, body) = local_http_request(
        addr,
        "POST",
        &format!("{base}api/decisions"),
        &headers,
        &decision_body,
    );
    assert_eq!(status, 200, "review POST failed: {body}");
    let response: serde_json::Value = serde_json::from_str(&body).expect("decision response");
    assert_eq!(response["ok"], true);
    assert_eq!(response["applied"], 1);
    assert_eq!(response["audit_id"], manifest["audit_id"]);

    let updated_findings = read_json(&audit_dir.join("findings.json"));
    let updated = updated_findings
        .as_array()
        .expect("findings")
        .iter()
        .find(|finding| finding["finding_id"] == finding_id.as_str())
        .expect("updated finding");
    assert_eq!(updated["status"], "needs-review");
    assert_eq!(
        updated["extensions"]["cryptosec"]["triage"]["reviewer"],
        "cli-reviewer"
    );
    let (status, _, refreshed) = local_http_request(addr, "GET", &base, &[], &[]);
    assert_eq!(status, 200);
    assert!(refreshed.contains("cli-reviewer"));
    assert!(refreshed.contains("Confirm call ordering with the local regression test."));

    let (status, head, report) =
        local_http_request(addr, "GET", &format!("{base}report"), &[], &[]);
    assert_eq!(status, 200);
    assert!(head.contains("content-disposition: attachment"));
    assert!(report.contains("cli-reviewer"));
}

#[test]
fn analyze_v1_command_emits_normalized_findings_and_provenance() {
    let output = pcara()
        .arg("analyze-v1")
        .arg(fixture("v1-python-parity"))
        .arg("--json")
        .output()
        .expect("analyze-v1");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&output.stdout).expect("result JSON");
    assert_eq!(result["files_analyzed"], 6);
    assert_eq!(result["findings"].as_array().expect("findings").len(), 5);
    assert_eq!(result["graph_edges"].as_array().expect("edges").len(), 12);
    assert!(result["snapshot_id"]
        .as_str()
        .expect("snapshot id")
        .starts_with("pcara:sha256:"));
    assert!(result["findings"]
        .as_array()
        .expect("findings")
        .iter()
        .all(|finding| {
            finding["evidence"][0]["tool"] == "v1-python-analyzer"
                && finding["evidence"][0]["tool_version"] == "1.0.0"
                && finding["producer"]["product"] == "pcara"
                && finding["snapshot_id"] == result["snapshot_id"]
        }));
    assert_eq!(
        result["legacy_output"]["analysis_results"]["security_analysis"]["total_issues"],
        4
    );
    assert_eq!(
        result["legacy_output"]["analysis_results"]["complexity_analysis"]
            ["high_complexity_functions"][0]["function"],
        "complicated"
    );
}

#[test]
fn extension_validate_and_run_commands_preserve_protocol_and_provenance() {
    let temp = tempfile::tempdir().expect("temp dir");
    let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let manifest_fixture = repo_root.join("fixtures/contracts-v1/extension-manifest.valid.json");
    let request_fixture =
        repo_root.join("fixtures/contracts-v1/extension-protocol-request.valid.json");
    let manifest_text = fs::read_to_string(&manifest_fixture).expect("manifest fixture");
    let manifest: serde_json::Value = serde_json::from_str(&manifest_text).expect("manifest JSON");
    let validate = pcara()
        .arg("extension")
        .arg("validate")
        .arg(&manifest_fixture)
        .arg("--json")
        .output()
        .expect("extension validate");
    assert!(
        validate.status.success(),
        "{}",
        String::from_utf8_lossy(&validate.stderr)
    );
    let validate_json: serde_json::Value =
        serde_json::from_slice(&validate.stdout).expect("validate JSON");
    assert_eq!(validate_json["ok"], true);
    assert_eq!(validate_json["id"], manifest["id"]);

    let mock = repo_root.join("crates/pcara-extension/tests/fixtures/mock_adapter.py");
    let mut runnable_manifest = manifest;
    runnable_manifest["entrypoint"] = serde_json::json!([
        python_command(),
        mock.canonicalize().expect("mock adapter").to_string_lossy()
    ]);
    let manifest_path = temp.path().join("manifest.json");
    fs::write(
        &manifest_path,
        serde_json::to_string_pretty(&runnable_manifest).expect("manifest JSON"),
    )
    .expect("write manifest");
    let mut request_value: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&request_fixture).expect("request fixture"))
            .expect("request JSON");
    request_value["input"]["configuration"] = serde_json::json!({"mode": "completed"});
    let request_path = temp.path().join("request.json");
    fs::write(
        &request_path,
        serde_json::to_string_pretty(&request_value).expect("request JSON"),
    )
    .expect("write request");
    let run = pcara()
        .arg("extension")
        .arg("run")
        .arg("--manifest")
        .arg(&manifest_path)
        .arg("--request")
        .arg(&request_path)
        .arg("--json")
        .output()
        .expect("extension run");
    assert!(
        run.status.success(),
        "{}",
        String::from_utf8_lossy(&run.stderr)
    );
    let response: serde_json::Value = serde_json::from_slice(&run.stdout).expect("response JSON");
    assert_eq!(response["status"], "completed");
    assert_eq!(response["extension"]["id"], manifest_fixture_id());
    assert_eq!(response["findings"].as_array().expect("findings").len(), 1);
    assert_eq!(
        response["findings"][0]["evidence"][0]["tool"],
        "fixture-adapter"
    );
}

fn manifest_fixture_id() -> &'static str {
    "org.pcara.fixture-analyzer"
}

fn run_check(fixture_name: &str, output: &Path, extra: &[&str]) -> Output {
    let mut command = pcara();
    command
        .arg("check")
        .arg(fixture(fixture_name))
        .arg("--output")
        .arg(output);
    for argument in extra {
        command.arg(argument);
    }
    command.output().expect("run pcara check")
}

#[test]
fn golden_rust_crypto_check() {
    let temp = tempfile::tempdir().expect("temp dir");
    let result = run_check("rust-crypto", temp.path(), &["--allow-partial"]);
    assert!(
        result.status.success(),
        "check failed: {}",
        String::from_utf8_lossy(&result.stderr)
    );
    let snapshot = normalize_snapshot(read_json(&temp.path().join("snapshot.json")));
    assert_golden("rust-crypto", "snapshot", &snapshot);
    assert_golden(
        "rust-crypto",
        "graph",
        &read_json(&temp.path().join("graph.json")),
    );

    // Findings are a JSON array of schema-1.0.0 findings tied to the snapshot.
    let findings = read_json(&temp.path().join("findings.json"));
    let array = findings.as_array().expect("findings.json is an array");
    assert_eq!(array.len(), 23);
    for finding in array {
        assert_eq!(finding["snapshot_id"], snapshot["snapshot_id"]);
        let errors = pcara_export::schema_errors(pcara_export::FINDING_SCHEMA, finding)
            .expect("finding schema runs");
        assert!(errors.is_empty(), "{errors:?}");
    }
    assert_golden("rust-crypto", "findings", &findings);
    assert_golden(
        "rust-crypto",
        "sarif",
        &read_json(&temp.path().join("findings.sarif")),
    );

    // The check report carries coverage, and validates against its schema.
    let report = read_json(&temp.path().join("check.json"));
    let errors = pcara_export::schema_errors(pcara_export::CHECK_REPORT_SCHEMA, &report)
        .expect("check-report schema runs");
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(report["snapshot_id"], snapshot["snapshot_id"]);
    assert_eq!(report["summary"]["findings"], 23);
    assert!(
        report["coverage"]["not_checked"]
            .as_array()
            .is_some_and(|items| !items.is_empty()),
        "coverage must say what was not checked"
    );
    assert_golden("rust-crypto", "check", &report);
}

#[test]
fn check_findings_flow_through_the_shared_sarif_exporter() {
    let temp = tempfile::tempdir().expect("temp dir");
    let result = run_check("rust-crypto", temp.path(), &["--allow-partial"]);
    assert!(result.status.success());
    let exported = temp.path().join("exported.sarif");
    let output = pcara()
        .arg("sarif")
        .arg("export")
        .arg(temp.path().join("findings.json"))
        .arg("--output")
        .arg(&exported)
        .output()
        .expect("sarif export");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        read_json(&exported),
        read_json(&temp.path().join("findings.sarif")),
        "pcara check and `sarif export` must emit the same SARIF"
    );
}

#[test]
fn check_fail_on_sets_exit_code_and_still_writes_outputs() {
    let temp = tempfile::tempdir().expect("temp dir");
    let high = run_check(
        "rust-crypto",
        &temp.path().join("high"),
        &["--allow-partial", "--fail-on", "high"],
    );
    assert_eq!(
        high.status.code(),
        Some(3),
        "stderr: {}",
        String::from_utf8_lossy(&high.stderr)
    );
    for file in ["findings.json", "findings.sarif", "check.json"] {
        assert!(temp.path().join("high").join(file).exists(), "{file}");
    }
    let critical = run_check(
        "rust-crypto",
        &temp.path().join("critical"),
        &["--allow-partial", "--fail-on", "critical"],
    );
    assert_eq!(critical.status.code(), Some(0));
}

#[test]
fn check_output_is_deterministic_across_runs() {
    let first = tempfile::tempdir().expect("temp dir");
    let second = tempfile::tempdir().expect("temp dir");
    for dir in [&first, &second] {
        assert!(run_check("rust-crypto", dir.path(), &["--allow-partial"])
            .status
            .success());
    }
    for file in ["findings.json", "findings.sarif", "check.json"] {
        assert_eq!(
            fs::read(first.path().join(file)).expect("first"),
            fs::read(second.path().join(file)).expect("second"),
            "{file} differs between runs"
        );
    }
}

#[test]
fn schemas_command_writes_published_schema_files() {
    let temp = tempfile::tempdir().expect("temp dir");
    let output = pcara()
        .arg("schemas")
        .arg("--output")
        .arg(temp.path())
        .output()
        .expect("schemas");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas");
    for name in [
        "project-snapshot.schema.json",
        "graph.schema.json",
        "finding.schema.json",
        "extension-manifest.schema.json",
        "artifact.schema.json",
        "event.schema.json",
        "extension-protocol.schema.json",
        "cryptosec-audit.schema.json",
        "cryptosec-bundle.schema.json",
        "cryptosec-dependencies.schema.json",
        "cryptosec-test-results.schema.json",
        "cryptosec-economic-inputs.schema.json",
        "check-report.schema.json",
        "registry.json",
    ] {
        assert_eq!(
            fs::read_to_string(temp.path().join(name)).expect("written schema"),
            fs::read_to_string(repo.join(name)).expect("repo schema"),
            "embedded schema drifted from schemas/{name}"
        );
    }
}

#[test]
fn cryptosec_ai_review_is_opt_in_and_attaches_to_audits_and_bundles() {
    let temp = tempfile::tempdir().expect("temp dir");
    let repo = fixture("cryptosec-rust-basic");
    let check_dir = temp.path().join("check");
    let check = pcara()
        .arg("check")
        .arg(&repo)
        .arg("--output")
        .arg(&check_dir)
        .output()
        .expect("check");
    assert!(check.status.code().is_some());
    let audit = |output: &Path, extra: &[&std::ffi::OsStr]| {
        pcara()
            .arg("cryptosec")
            .arg("audit")
            .arg(&repo)
            .arg("--sarif")
            .arg(check_dir.join("findings.sarif"))
            .arg("--output")
            .arg(output)
            .args(extra)
            .output()
            .expect("audit")
    };
    let audit_dir = temp.path().join("audit");
    assert!(audit(&audit_dir, &[]).status.success());

    let replay = temp.path().join("replay.json");
    fs::write(
        &replay,
        serde_json::to_vec(&serde_json::json!({"responses": [
            {"hypotheses": [{
                "title": "Unverified transaction stored",
                "category": "data-authenticity",
                "severity": "medium",
                "claim": "apply_unconfirmed stores a transaction without checking its signature.",
                "citations": [{"path": "src/lib.rs", "start_line": 16, "end_line": 16, "quote": "self.pending.push(tx);"}],
                "related_finding_ids": []
            }]},
            {"verdict": "not-refuted", "objections": []}
        ]}))
        .expect("json"),
    )
    .expect("replay");
    let review_path = temp.path().join("ai-review.json");
    let review =
        |provider: Option<&str>, model: Option<&str>, extra: &[&str], envs: &[(&str, &str)]| {
            let mut command = pcara();
            command
                .arg("cryptosec")
                .arg("ai-review")
                .arg(&audit_dir)
                .arg("--repo")
                .arg(&repo)
                .arg("--output")
                .arg(&review_path);
            if let Some(provider) = provider {
                command.arg("--provider").arg(provider);
            }
            if let Some(model) = model {
                command.arg("--model").arg(model);
            }
            command
                .args(extra)
                .env_remove("OPENCODE_API_KEY")
                .env_remove("OPENROUTER_API_KEY")
                .env_remove("OPENAI_API_KEY")
                .env_remove("ANTHROPIC_API_KEY")
                .env_remove("MODEL_API_KEY")
                .env_remove("MIMO_API_KEY")
                .env_remove("GEMINI_API_KEY")
                .env_remove("PCARA_LOCAL_AI_URL");
            for (key, value) in envs {
                command.env(key, value);
            }
            command.output().expect("ai-review")
        };
    // Every hosted provider and the local runtime is refused without its env var.
    for (provider, env_name) in [
        ("opencodego", "OPENCODE_API_KEY"),
        ("openrouter", "OPENROUTER_API_KEY"),
        ("openai", "OPENAI_API_KEY"),
        ("anthropic", "ANTHROPIC_API_KEY"),
        ("muse", "MODEL_API_KEY"),
        ("mimo", "MIMO_API_KEY"),
        ("gemini", "GEMINI_API_KEY"),
        ("local", "PCARA_LOCAL_AI_URL"),
    ] {
        let output = review(Some(provider), Some("some-model"), &[], &[]);
        assert_eq!(output.status.code(), Some(2), "{provider}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(env_name), "{provider}: {stderr}");
        assert!(!review_path.exists());
    }

    // Default provider: opencodego with its default model, still refused
    // without a key, without explicit source egress and without a cap.
    let output = review(None, None, &[], &[]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("OPENCODE_API_KEY"));
    let go_key = [("OPENCODE_API_KEY", "oc_sk_not_a_real_key_1234567890")];
    let output = review(None, None, &[], &go_key);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--allow-source-egress opencodego"));
    let output = review(
        None,
        None,
        &["--allow-source-egress", "opencodego"],
        &go_key,
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--max-tokens or --max-cost"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("oc_sk_not_a_real_key_1234567890"));
    assert!(!review_path.exists());

    // Other providers have no default model: with a key set they are refused
    // until --model is given.
    for (provider, env_name) in [
        ("openai", "OPENAI_API_KEY"),
        ("anthropic", "ANTHROPIC_API_KEY"),
        ("muse", "MODEL_API_KEY"),
        ("mimo", "MIMO_API_KEY"),
        ("gemini", "GEMINI_API_KEY"),
        ("local", "PCARA_LOCAL_AI_URL"),
    ] {
        let envs = [(env_name, "not-a-real-key")];
        let output = review(Some(provider), None, &[], &envs);
        assert_eq!(output.status.code(), Some(2), "{provider}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("needs --model"), "{provider}: {stderr}");
        assert!(!stderr.contains("not-a-real-key"), "{provider}: {stderr}");
    }

    // Explicit hosted provider: refused without a key, then without source
    // egress, then without a cap. Nothing is written and nothing is sent.
    let output = review(Some("openrouter"), Some("some-model"), &[], &[]);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("OPENROUTER_API_KEY"));
    let key = [("OPENROUTER_API_KEY", "sk-or-not-a-real-key")];
    let output = review(Some("openrouter"), None, &[], &key);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("needs --model"));
    let output = review(Some("openrouter"), Some("some-model"), &[], &key);
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--allow-source-egress openrouter"));
    let output = review(
        Some("openrouter"),
        Some("some-model"),
        &["--allow-source-egress", "openrouter"],
        &key,
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr).contains("--max-tokens or --max-cost"));
    assert!(!String::from_utf8_lossy(&output.stderr).contains("sk-or-not-a-real-key"));
    assert!(!review_path.exists());
    let output = review(Some("nonsense"), Some("some-model"), &[], &[]);
    assert_eq!(output.status.code(), Some(2));

    // Recorded answers: no network.
    let replay_provider = format!("replay:{}", replay.display());
    let output = review(Some(replay_provider.as_str()), Some("replay"), &[], &[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document = read_json(&review_path);
    assert_eq!(document["summary"]["confirmed"], 1);
    assert_eq!(document["provider"]["local"], true);
    let output = review(Some(replay_provider.as_str()), Some("replay"), &[], &[]);
    assert_eq!(output.status.code(), Some(2), "refuses to overwrite");

    let attached_dir = temp.path().join("audit-with-review");
    let output = audit(
        &attached_dir,
        &["--ai-review".as_ref(), review_path.as_os_str()],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let manifest = read_json(&attached_dir.join("audit.json"));
    assert_eq!(
        manifest["audit_id"],
        read_json(&audit_dir.join("audit.json"))["audit_id"]
    );
    assert_eq!(manifest["sidecars"]["ai_review"]["confirmed"], 1);
    let report = fs::read_to_string(attached_dir.join("report.md")).expect("report");
    assert!(report.contains("Unverified transaction stored"));
    let bundle = temp.path().join("bundle.tar.gz");
    assert!(pcara()
        .arg("cryptosec")
        .arg("bundle")
        .arg(&attached_dir)
        .arg("--output")
        .arg(&bundle)
        .output()
        .expect("bundle")
        .status
        .success());
    assert!(pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&bundle)
        .output()
        .expect("verify")
        .status
        .success());
}

/// A validator for CycloneDX 1.7 documents from the vendored official
/// schemas (release 1.7.2), resolving their relative references offline.
fn cyclonedx_validator() -> jsonschema::Validator {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/cyclonedx-1.7.2");
    let load = |name: &str| read_json(&dir.join(name));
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
fn cryptosec_audit_writes_a_cyclonedx_cbom_of_the_post_quantum_inventory() {
    let temp = tempfile::tempdir().expect("temp dir");
    let check_dir = temp.path().join("check");
    let check = run_check("rust-crypto", &check_dir, &[]);
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    let audit = |output: &Path| {
        let run = pcara()
            .arg("cryptosec")
            .arg("audit")
            .arg(fixture("rust-crypto"))
            .arg("--output")
            .arg(output)
            .arg("--sarif")
            .arg(check_dir.join("findings.sarif"))
            .output()
            .expect("run audit");
        assert!(
            run.status.success(),
            "{}",
            String::from_utf8_lossy(&run.stderr)
        );
    };
    let audit_dir = temp.path().join("audit");
    audit(&audit_dir);
    let again = temp.path().join("again");
    audit(&again);
    let cbom_bytes = fs::read(audit_dir.join("cbom.json")).expect("cbom.json");
    assert_eq!(
        cbom_bytes,
        fs::read(again.join("cbom.json")).expect("second cbom.json"),
        "the CBOM is deterministic"
    );

    let cbom: serde_json::Value = serde_json::from_slice(&cbom_bytes).expect("cbom JSON");
    let validator = cyclonedx_validator();
    let errors: Vec<String> = validator
        .iter_errors(&cbom)
        .map(|error| format!("{}: {error}", error.instance_path()))
        .collect();
    assert!(
        errors.is_empty(),
        "cbom.json is not CycloneDX 1.7: {errors:?}"
    );
    // The schemas do check the crypto properties: an unknown curve fails.
    let mut broken = cbom.clone();
    broken["components"][0]["cryptoProperties"]["algorithmProperties"]["ellipticCurve"] =
        serde_json::json!("made/up-curve");
    assert!(!validator.is_valid(&broken));
    assert_eq!(cbom["bomFormat"], "CycloneDX");
    assert_eq!(cbom["specVersion"], "1.7");

    let manifest = read_json(&audit_dir.join("audit.json"));
    let cbom_artifact = manifest["artifacts"]
        .as_array()
        .expect("artifacts")
        .iter()
        .find(|artifact| artifact["kind"] == "cbom-json")
        .expect("cbom-json artifact");
    assert_eq!(cbom_artifact["file"], "cbom.json");
    let property = |component: &serde_json::Value, name: &str| {
        component["properties"]
            .as_array()
            .expect("properties")
            .iter()
            .find(|property| property["name"] == name)
            .map(|property| property["value"].as_str().expect("value").to_string())
    };
    assert!(cbom["metadata"]["properties"]
        .as_array()
        .expect("metadata properties")
        .iter()
        .any(|property| property["name"] == "pcara:audit_id"
            && property["value"] == manifest["audit_id"]));

    // One algorithm per inventory entry, most exposed first, covering every
    // PQC-INV-001 finding.
    let components = cbom["components"].as_array().expect("components");
    let algorithms: Vec<&serde_json::Value> = components
        .iter()
        .filter(|component| component["type"] == "cryptographic-asset")
        .collect();
    let ranks: Vec<u64> = algorithms
        .iter()
        .map(|component| {
            property(component, "pcara:exposure_rank")
                .expect("rank")
                .parse()
                .expect("numeric rank")
        })
        .collect();
    assert!(ranks.windows(2).all(|pair| pair[0] <= pair[1]), "{ranks:?}");
    assert_eq!(
        property(algorithms[0], "pcara:exposure").as_deref(),
        Some("consensus-or-validator")
    );
    for component in &algorithms {
        assert_eq!(
            component["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"],
            0
        );
    }
    let findings = read_json(&audit_dir.join("findings.json"));
    let inventory = findings
        .as_array()
        .expect("findings")
        .iter()
        .filter(|finding| finding["rule_id"] == "PQC-INV-001")
        .count();
    assert!(inventory > 0);
    let uses: usize = algorithms
        .iter()
        .map(|component| {
            property(component, "pcara:uses")
                .expect("uses")
                .parse::<usize>()
                .expect("count")
        })
        .sum();
    assert_eq!(uses, inventory);
    // Cargo libraries provide the algorithms they implement.
    let k256 = cbom["dependencies"]
        .as_array()
        .expect("dependencies")
        .iter()
        .find(|dependency| dependency["ref"] == "pkg:cargo/k256")
        .expect("k256 provides an algorithm");
    assert!(!k256["provides"].as_array().expect("provides").is_empty());

    let report = fs::read_to_string(audit_dir.join("report.md")).expect("report");
    assert!(report.contains("## Quantum readiness"));
    assert!(report.contains("`consensus-or-validator`"));

    // Bundles carry and verify the CBOM.
    let bundle_path = temp.path().join("bundle.tar.gz");
    let bundle = pcara()
        .arg("cryptosec")
        .arg("bundle")
        .arg(&audit_dir)
        .arg("--output")
        .arg(&bundle_path)
        .output()
        .expect("bundle");
    assert!(
        bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&bundle.stderr)
    );
    let verify = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&bundle_path)
        .arg("--json")
        .output()
        .expect("verify bundle");
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let verification: serde_json::Value =
        serde_json::from_slice(&verify.stdout).expect("verification JSON");
    assert_eq!(verification["files"][1], "cbom.json");

    // A CBOM that no longer matches the audit is refused.
    let mut tampered = cbom_bytes.clone();
    tampered.extend_from_slice(b" ");
    fs::write(audit_dir.join("cbom.json"), &tampered).expect("tamper cbom");
    let refused = pcara()
        .arg("cryptosec")
        .arg("bundle")
        .arg(&audit_dir)
        .arg("--output")
        .arg(temp.path().join("tampered.tar.gz"))
        .output()
        .expect("bundle tampered");
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("cbom.json"));

    // Audits written before ADR-0029 have no CBOM and still bundle.
    let mut old_manifest = manifest.clone();
    old_manifest["artifacts"]
        .as_array_mut()
        .expect("artifacts")
        .retain(|artifact| artifact["kind"] != "cbom-json");
    fs::write(
        again.join("audit.json"),
        format!(
            "{}\n",
            serde_json::to_string_pretty(&old_manifest).expect("manifest")
        ),
    )
    .expect("write old manifest");
    fs::remove_file(again.join("cbom.json")).expect("remove cbom");
    let old_bundle_path = temp.path().join("old.tar.gz");
    let old_bundle = pcara()
        .arg("cryptosec")
        .arg("bundle")
        .arg(&again)
        .arg("--output")
        .arg(&old_bundle_path)
        .output()
        .expect("bundle old audit");
    assert!(
        old_bundle.status.success(),
        "{}",
        String::from_utf8_lossy(&old_bundle.stderr)
    );
    let old_verify = pcara()
        .arg("cryptosec")
        .arg("verify-bundle")
        .arg(&old_bundle_path)
        .arg("--json")
        .output()
        .expect("verify old bundle");
    assert!(old_verify.status.success());
    let old_verification: serde_json::Value =
        serde_json::from_slice(&old_verify.stdout).expect("old verification JSON");
    assert!(!old_verification["files"]
        .as_array()
        .expect("files")
        .iter()
        .any(|file| file == "cbom.json"));
}

#[test]
fn release_sign_and_verify_bind_the_tag_trusted_keys_and_archives() {
    let temp = tempfile::tempdir().expect("temp dir");
    let dir = temp.path();
    // Throwaway keys for this test only.
    for (name, algorithm) in [
        ("release", "hybrid"),
        ("other", "hybrid"),
        ("classic", "ed25519"),
    ] {
        let keygen = pcara()
            .arg("cryptosec")
            .arg("keygen")
            .arg("--private-key")
            .arg(dir.join(format!("{name}.key")))
            .arg("--public-key")
            .arg(dir.join(format!("{name}.pub")))
            .arg("--algorithm")
            .arg(algorithm)
            .output()
            .expect("keygen");
        assert!(
            keygen.status.success(),
            "{}",
            String::from_utf8_lossy(&keygen.stderr)
        );
    }
    let dist = dir.join("dist");
    fs::create_dir(&dist).expect("dist");
    let archive = dist.join("pcara-v9.9.9-x86_64-unknown-linux-gnu.tar.gz");
    fs::write(&archive, b"pretend archive").expect("archive");
    let digest = pcara_semantic::sha256_hex(&fs::read(&archive).expect("archive bytes"));
    let sums = dist.join("SHA256SUMS");
    fs::write(
        &sums,
        format!("{digest}  pcara-v9.9.9-x86_64-unknown-linux-gnu.tar.gz\n"),
    )
    .expect("sums");
    let signature = dist.join("SHA256SUMS.sig.json");
    let sign = |key: &str, output: &Path| {
        pcara()
            .arg("release")
            .arg("sign")
            .arg(&sums)
            .arg("--tag")
            .arg("v9.9.9")
            .arg("--signing-key")
            .arg(dir.join(key))
            .arg("--output")
            .arg(output)
            .arg("--json")
            .output()
            .expect("release sign")
    };
    let signed = sign("release.key", &signature);
    assert!(
        signed.status.success(),
        "{}",
        String::from_utf8_lossy(&signed.stderr)
    );
    let first = fs::read(&signature).expect("signature");
    let signature_json = read_json(&signature);
    let errors = pcara_export::schema_errors(
        pcara_export::PCARA_RELEASE_SIGNATURE_SCHEMA,
        &signature_json,
    )
    .expect("schema compiles");
    assert!(errors.is_empty(), "{errors:?}");
    assert_eq!(signature_json["tag"], "v9.9.9");
    assert_eq!(signature_json["file"], "SHA256SUMS");
    // Refuses to overwrite, and is deterministic with --force.
    assert!(!sign("release.key", &signature).status.success());
    let again = pcara()
        .arg("release")
        .arg("sign")
        .arg(&sums)
        .arg("--tag")
        .arg("v9.9.9")
        .arg("--signing-key")
        .arg(dir.join("release.key"))
        .arg("--output")
        .arg(&signature)
        .arg("--force")
        .output()
        .expect("re-sign");
    assert!(again.status.success());
    assert_eq!(fs::read(&signature).expect("signature"), first);
    // Ed25519-only keys never sign releases.
    let classic = sign("classic.key", &dir.join("classic.sig.json"));
    assert_eq!(classic.status.code(), Some(2));

    let verify = |extra: &[&std::ffi::OsStr]| {
        let mut command = pcara();
        command
            .arg("release")
            .arg("verify")
            .arg(&sums)
            .arg("--signature")
            .arg(&signature);
        for argument in extra {
            command.arg(argument);
        }
        command.output().expect("release verify")
    };
    let trusted = dir.join("release.pub");
    let other = dir.join("other.pub");
    let ok = verify(&[
        "--public-key".as_ref(),
        trusted.as_os_str(),
        "--tag".as_ref(),
        "v9.9.9".as_ref(),
        "--archive".as_ref(),
        archive.as_os_str(),
        "--json".as_ref(),
    ]);
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let result: serde_json::Value = serde_json::from_slice(&ok.stdout).expect("verify JSON");
    assert_eq!(result["algorithm"], "ed25519+ml-dsa-65");
    assert_eq!(result["archives"][0]["sha256"], digest);
    // A trust anchor is required.
    assert!(!verify(&[]).status.success());
    // Another key, another tag, a revoked key and a changed archive all fail.
    assert!(!verify(&["--public-key".as_ref(), other.as_os_str()])
        .status
        .success());
    assert!(!verify(&[
        "--public-key".as_ref(),
        trusted.as_os_str(),
        "--tag".as_ref(),
        "v9.9.8".as_ref()
    ])
    .status
    .success());
    let revoked = dir.join("revoked.txt");
    fs::copy(&trusted, &revoked).expect("revoked list");
    assert!(!verify(&[
        "--public-key".as_ref(),
        trusted.as_os_str(),
        "--revoked-keys".as_ref(),
        revoked.as_os_str()
    ])
    .status
    .success());
    let trusted_list = dir.join("trusted.txt");
    fs::write(
        &trusted_list,
        format!(
            "# release keys\n{}{}",
            fs::read_to_string(&other).expect("other"),
            fs::read_to_string(&trusted).expect("trusted")
        ),
    )
    .expect("trusted list");
    assert!(
        verify(&["--trusted-keys".as_ref(), trusted_list.as_os_str()])
            .status
            .success()
    );
    fs::write(&archive, b"tampered archive").expect("tamper archive");
    let tampered = verify(&[
        "--public-key".as_ref(),
        trusted.as_os_str(),
        "--archive".as_ref(),
        archive.as_os_str(),
    ]);
    assert!(!tampered.status.success());
    assert!(String::from_utf8_lossy(&tampered.stderr).contains("does not match its checksum"));
    fs::write(&sums, b"changed\n").expect("tamper sums");
    assert!(!verify(&["--public-key".as_ref(), trusted.as_os_str()])
        .status
        .success());
}

#[test]
fn release_keys_files_hold_only_hybrid_keys_and_valid_revocations() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let entries = |name: &str| -> Vec<String> {
        fs::read_to_string(root.join("release-keys").join(name))
            .expect("release keys file")
            .lines()
            .map(|line| line.split('#').next().unwrap_or("").trim().to_string())
            .filter(|line| !line.is_empty())
            .collect()
    };
    for line in entries("trusted.txt") {
        let key = pcara_cryptosec::parse_bundle_public_key_text(&line).expect("trusted key parses");
        assert!(
            key.is_post_quantum(),
            "release keys must be hybrid ed25519+ml-dsa-65"
        );
    }
    let revoked = entries("revoked.txt");
    if !revoked.is_empty() {
        pcara_cryptosec::parse_revoked_keys_bytes(revoked.join("\n").as_bytes())
            .expect("revoked entries parse");
    }
    // No private key text may ever be committed there.
    for name in ["trusted.txt", "revoked.txt"] {
        let text = fs::read_to_string(root.join("release-keys").join(name)).expect("file");
        for line in text
            .lines()
            .filter(|line| !line.trim_start().starts_with('#'))
        {
            assert!(
                pcara_cryptosec::parse_bundle_signing_key_bytes(line.trim().as_bytes()).is_err(),
                "{name} must not contain a private key"
            );
        }
    }
}
