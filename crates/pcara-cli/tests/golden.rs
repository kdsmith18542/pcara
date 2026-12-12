use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn pcara() -> Command {
    Command::new(env!("CARGO_BIN_EXE_pcara"))
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
        .canonicalize()
        .expect("fixture exists")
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
    let call_graph = python["capabilities"]
        .as_array()
        .expect("capabilities")
        .iter()
        .find(|capability| capability["id"] == "call-graph")
        .expect("call-graph capability");
    assert_eq!(call_graph["status"], "unsupported");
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
