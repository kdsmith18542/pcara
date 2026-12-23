//! Conformance tests for the gVisor worker (ADR-0027 §6).
//!
//! These run real code inside a real gVisor sandbox, so they are opt-in:
//! set `PCARA_WORKER_TESTS=1`, `PCARA_WORKER_ROOTFS` to a busybox root
//! filesystem tar (for example `docker export` of a pinned busybox image),
//! and run as root with `runsc` on `PATH` (or `PCARA_WORKER_RUNSC`). CI runs
//! them in the `worker-sandbox` job. Without the variable each test returns
//! at once.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Instant;

use pcara_cryptosec::{
    load_worker_profile, run_worker, CryptoSecError, WorkerResult, WorkerRunRequest,
    WorkerRunStatus,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const RUNTIME_VERSION: &str = "release-20261222.0";

struct Setup {
    rootfs: PathBuf,
    rootfs_sha256: String,
    runsc: PathBuf,
}

fn setup() -> Option<Setup> {
    if std::env::var("PCARA_WORKER_TESTS").as_deref() != Ok("1") {
        eprintln!("skipping gVisor worker test: set PCARA_WORKER_TESTS=1 to run it");
        return None;
    }
    let rootfs = PathBuf::from(
        std::env::var("PCARA_WORKER_ROOTFS").expect("PCARA_WORKER_ROOTFS (busybox rootfs tar)"),
    );
    let bytes = fs::read(&rootfs).expect("read rootfs tar");
    let rootfs_sha256 = hex::encode(Sha256::digest(&bytes));
    let runsc = std::env::var("PCARA_WORKER_RUNSC")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("/usr/local/bin/runsc"));
    Some(Setup {
        rootfs,
        rootfs_sha256,
        runsc,
    })
}

fn profile(setup: &Setup, script: &str, timeout_seconds: u64, outputs: Value) -> Value {
    json!({
        "profile_version": "1.0.0",
        "name": "busybox-conformance",
        "backend": {
            "kind": "gvisor-runsc",
            "runtime_version": RUNTIME_VERSION,
            "platform": "auto"
        },
        "image": {
            "rootfs_sha256": setup.rootfs_sha256,
            "format": "tar",
            "sbom_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
            "license_review": {"reviewer": "conformance-test", "date": "2026-12-22"}
        },
        "toolchain": [{"name": "busybox", "version": "1.37"}],
        "workload": {"uid": 65534, "gid": 65534},
        "inputs": {"repository_mount": "/work/repo", "dependencies": []},
        "scratch": {"mount": "/work/scratch", "size_mb": 16},
        "commands": [{
            "id": "run",
            "argv": [format!("/work/repo/{script}")],
            "workdir": "/work/repo",
            "timeout_seconds": timeout_seconds
        }],
        "outputs": outputs,
        "limits": {
            "cpus": 1,
            "memory_mb": 256,
            "pids": 64,
            "stdout_bytes": 1_048_576,
            "stderr_bytes": 1_048_576,
            "wall_seconds": 120
        },
        "network": "none",
        "env": {"PATH": "/bin"}
    })
}

struct Case {
    _temp: tempfile::TempDir,
    repo: PathBuf,
    out: PathBuf,
    work: PathBuf,
    host_secret: PathBuf,
}

/// A repository holding one executable script, an output directory, a work
/// directory, and a host secret the sandbox must never read.
fn case(script: &str, body: &str) -> Case {
    let temp = tempfile::tempdir().expect("tempdir");
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo).expect("repo");
    let host_secret = temp.path().join("host-secret.txt");
    fs::write(&host_secret, "HOST-SECRET-VALUE\n").expect("secret");
    let body = body.replace("@HOST_SECRET@", &host_secret.display().to_string());
    let path = repo.join(script);
    fs::write(&path, format!("#!/bin/sh\n{body}\n")).expect("script");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod");
    // Make the tree readable to the sandbox's unprivileged user.
    for dir in [temp.path(), repo.as_path()] {
        fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).expect("chmod dir");
    }
    let work = temp.path().join("work");
    fs::create_dir_all(&work).expect("work");
    Case {
        out: temp.path().join("out"),
        repo,
        work,
        host_secret,
        _temp: temp,
    }
}

fn request(setup: &Setup, case: &Case, profile: &Value) -> WorkerRunRequest {
    WorkerRunRequest {
        profile: load_worker_profile(&serde_json::to_vec(profile).expect("json"))
            .expect("profile is valid"),
        command_id: "run".to_string(),
        image_archive: setup.rootfs.clone(),
        repository: case.repo.clone(),
        dependency_archives: BTreeMap::new(),
        output: case.out.clone(),
        runsc: setup.runsc.clone(),
        work_parent: Some(case.work.clone()),
    }
}

fn run(
    setup: &Setup,
    script: &str,
    body: &str,
    timeout: u64,
    outputs: Value,
) -> (Case, WorkerResult, String, String) {
    let case = case(script, body);
    let profile = profile(setup, script, timeout, outputs);
    let result = run_worker(&request(setup, &case, &profile)).expect("worker ran");
    let stdout = fs::read_to_string(case.out.join("stdout.log")).unwrap_or_default();
    let stderr = fs::read_to_string(case.out.join("stderr.log")).unwrap_or_default();
    // The private work directory is always cleaned up.
    assert_eq!(
        fs::read_dir(&case.work).expect("work dir").count(),
        0,
        "work directory left behind"
    );
    (case, result, stdout, stderr)
}

#[test]
fn runs_as_nobody_and_collects_declared_outputs() {
    let Some(setup) = setup() else { return };
    let (case, result, stdout, _) = run(
        &setup,
        "ok.sh",
        "id -u\necho \"TMPDIR=$TMPDIR\"\ntouch \"$TMPDIR/probe\" && echo TMP-WRITABLE\nmkdir -p /work/scratch/results\necho evidence > /work/scratch/results/out.txt\necho done",
        30,
        json!([{"path": "results/out.txt", "max_bytes": 1024}]),
    );
    assert_eq!(result.status, WorkerRunStatus::Succeeded, "{stdout}");
    assert_eq!(result.evidence_kind, "executed-worker");
    assert_eq!(result.network, "none");
    assert!(stdout.starts_with("65534\n"), "{stdout}");
    assert!(stdout.contains("TMPDIR=/work/scratch/tmp\n"), "{stdout}");
    assert!(stdout.contains("TMP-WRITABLE"), "{stdout}");
    assert_eq!(result.outputs[0].state, "collected");
    assert_eq!(
        fs::read_to_string(case.out.join("outputs/results/out.txt")).expect("output"),
        "evidence\n"
    );
    let manifest: Value =
        serde_json::from_slice(&fs::read(case.out.join("worker-result.json")).expect("manifest"))
            .expect("manifest json");
    assert_eq!(manifest["status"], "succeeded");
    assert_eq!(manifest["image_sha256"], setup.rootfs_sha256);
}

#[test]
fn has_no_network() {
    let Some(setup) = setup() else { return };
    let (_, result, stdout, _) = run(
        &setup,
        "net.sh",
        "cat /proc/net/dev\nif wget -q -T 3 -O - http://1.1.1.1/ >/dev/null 2>&1; then echo REACHED-IP; fi\nif nslookup example.com >/dev/null 2>&1; then echo RESOLVED-DNS; fi\necho finished",
        30,
        json!([]),
    );
    assert_eq!(result.status, WorkerRunStatus::Succeeded, "{stdout}");
    assert!(stdout.contains("finished"), "{stdout}");
    assert!(!stdout.contains("REACHED-IP"), "{stdout}");
    assert!(!stdout.contains("RESOLVED-DNS"), "{stdout}");
    assert!(!stdout.contains("eth0"), "{stdout}");
}

#[test]
fn cannot_read_host_files_even_through_repository_symlinks() {
    let Some(setup) = setup() else { return };
    let case = case(
        "host.sh",
        "cat @HOST_SECRET@ 2>/dev/null && echo READ-DIRECT\ncat /work/repo/leak 2>/dev/null && echo READ-SYMLINK\necho finished",
    );
    std::os::unix::fs::symlink(&case.host_secret, case.repo.join("leak")).expect("symlink");
    let profile = profile(&setup, "host.sh", 30, json!([]));
    let result = run_worker(&request(&setup, &case, &profile)).expect("worker ran");
    let stdout = fs::read_to_string(case.out.join("stdout.log")).expect("stdout");
    assert_eq!(result.status, WorkerRunStatus::Succeeded, "{stdout}");
    assert!(stdout.contains("finished"), "{stdout}");
    assert!(!stdout.contains("HOST-SECRET-VALUE"), "{stdout}");
    assert!(!stdout.contains("READ-"), "{stdout}");
}

#[test]
fn repository_and_image_are_read_only() {
    let Some(setup) = setup() else { return };
    let (case, result, stdout, _) = run(
        &setup,
        "write.sh",
        "echo x > /work/repo/planted 2>/dev/null && echo WROTE-REPO\necho x > /bin/planted 2>/dev/null && echo WROTE-IMAGE\necho x > /etc/planted 2>/dev/null && echo WROTE-ETC\necho finished",
        30,
        json!([]),
    );
    assert_eq!(result.status, WorkerRunStatus::Succeeded, "{stdout}");
    assert!(stdout.contains("finished"), "{stdout}");
    assert!(!stdout.contains("WROTE-"), "{stdout}");
    assert!(!case.repo.join("planted").exists());
}

#[test]
fn process_limit_stops_a_fork_bomb() {
    let Some(setup) = setup() else { return };
    // The profile's limit (64) is the workload's RLIMIT_NPROC, which gVisor
    // enforces itself on every platform; the host cgroup gets extra room for
    // gVisor's own tasks. 40 children fit, 500 do not.
    let (_, control, stdout, _) = run(
        &setup,
        "few.sh",
        "i=0\nwhile [ $i -lt 40 ]; do sleep 1 & i=$((i+1)); done\necho FORKED-ALL\nwait",
        30,
        json!([]),
    );
    assert_eq!(control.status, WorkerRunStatus::Succeeded, "{stdout}");
    assert!(stdout.contains("FORKED-ALL"), "{stdout}");
    let started = Instant::now();
    let (_, result, stdout, _) = run(
        &setup,
        "fork.sh",
        "i=0\nwhile [ $i -lt 500 ]; do sleep 20 & i=$((i+1)); done\necho FORKED-ALL",
        30,
        json!([]),
    );
    assert!(!stdout.contains("FORKED-ALL"), "{stdout}");
    assert_ne!(result.status, WorkerRunStatus::Succeeded);
    assert!(started.elapsed().as_secs() < 60);
}

#[test]
fn memory_bomb_is_stopped_by_the_limit_or_the_clock() {
    let Some(setup) = setup() else { return };
    let started = Instant::now();
    let (_, result, stdout, _) = run(
        &setup,
        "mem.sh",
        "x=a\nwhile :; do x=\"$x$x\"; done\necho UNREACHABLE",
        20,
        json!([]),
    );
    assert!(!stdout.contains("UNREACHABLE"));
    // The cgroup memory limit kills it, long before the 20 s clock would.
    assert_eq!(result.status, WorkerRunStatus::Killed, "{result:?}");
    assert!(started.elapsed().as_secs() < 15, "{:?}", started.elapsed());
}

#[test]
fn scratch_is_size_limited() {
    let Some(setup) = setup() else { return };
    let (_, result, stdout, _) = run(
        &setup,
        "disk.sh",
        "dd if=/dev/zero of=/work/scratch/fill bs=1M count=64 2>/dev/null\nls -l /work/scratch/fill | awk '{print \"SIZE\", $5}'\necho finished",
        30,
        json!([]),
    );
    assert!(stdout.contains("finished"), "{stdout}");
    let size: u64 = stdout
        .lines()
        .find_map(|line| line.strip_prefix("SIZE "))
        .and_then(|value| value.trim().parse().ok())
        .expect("size line");
    assert!(size <= 16 * 1024 * 1024, "scratch grew to {size} bytes");
    assert_eq!(result.status, WorkerRunStatus::Succeeded);
}

#[test]
fn outputs_refuse_symlinks_and_parent_escapes() {
    let Some(setup) = setup() else { return };
    let (case, result, _, _) = run(
        &setup,
        "links.sh",
        "mkdir -p /work/scratch/results\nln -s @HOST_SECRET@ /work/scratch/results/host.txt\nln -s /etc/passwd /work/scratch/results/passwd.txt\nln -s / /work/scratch/up\necho fine > /work/scratch/results/real.txt",
        30,
        json!([
            {"path": "results/host.txt", "max_bytes": 1024},
            {"path": "results/passwd.txt", "max_bytes": 1024},
            {"path": "up/etc/passwd", "max_bytes": 1024},
            {"path": "results/real.txt", "max_bytes": 1024}
        ]),
    );
    assert_eq!(result.status, WorkerRunStatus::Succeeded);
    let states: Vec<&str> = result.outputs.iter().map(|o| o.state.as_str()).collect();
    assert_eq!(states, ["refused", "refused", "refused", "collected"]);
    let copied: Vec<PathBuf> = walk(&case.out.join("outputs"));
    assert_eq!(copied, [case.out.join("outputs/results/real.txt")]);
}

#[test]
fn output_floods_are_truncated() {
    let Some(setup) = setup() else { return };
    let (case, result, _, _) = run(
        &setup,
        "flood.sh",
        "yes AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA | head -c 20000000\nyes BBBBBBBB | head -c 5000000 >&2",
        60,
        json!([]),
    );
    assert_eq!(result.status, WorkerRunStatus::Succeeded);
    assert!(result.stdout.truncated);
    assert_eq!(result.stdout.bytes_seen, 20_000_000);
    assert_eq!(result.stdout.bytes_kept, 1_048_576);
    assert!(result.stderr.truncated);
    assert_eq!(
        fs::metadata(case.out.join("stdout.log"))
            .expect("log")
            .len(),
        1_048_576
    );
}

#[test]
fn time_limit_kills_a_command_that_ignores_signals() {
    let Some(setup) = setup() else { return };
    let started = Instant::now();
    let (_, result, stdout, _) = run(
        &setup,
        "hang.sh",
        "trap '' TERM INT HUP\necho started\nwhile :; do sleep 1; done",
        3,
        json!([]),
    );
    assert_eq!(result.status, WorkerRunStatus::TimedOut);
    assert!(stdout.contains("started"));
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
}

#[test]
fn refuses_a_runtime_that_does_not_match_the_pin() {
    let Some(setup) = setup() else { return };
    let case = case("ok.sh", "echo should-not-run");
    let mut profile = profile(&setup, "ok.sh", 30, json!([]));
    profile["backend"]["runtime_version"] = json!("release-20200101.0");
    match run_worker(&request(&setup, &case, &profile)) {
        Err(CryptoSecError::WorkerUnavailable(message)) => {
            assert!(message.contains("does not match"), "{message}");
        }
        other => panic!("expected refusal, got {other:?}"),
    }
    let mut profile = profile.clone();
    profile["backend"]["runtime_version"] = json!(RUNTIME_VERSION);
    profile["backend"]["runtime_sha256"] = json!("0".repeat(64));
    assert!(matches!(
        run_worker(&request(&setup, &case, &profile)),
        Err(CryptoSecError::WorkerRun(_))
    ));
    assert!(!case.out.join("stdout.log").exists());
}

#[test]
fn refuses_an_image_that_does_not_match_its_digest() {
    let Some(setup) = setup() else { return };
    let case = case("ok.sh", "echo should-not-run");
    let mut profile = profile(&setup, "ok.sh", 30, json!([]));
    profile["image"]["rootfs_sha256"] = json!("1".repeat(64));
    match run_worker(&request(&setup, &case, &profile)) {
        Err(CryptoSecError::WorkerRun(message)) => {
            assert!(message.contains("SHA-256"), "{message}")
        }
        other => panic!("expected refusal, got {other:?}"),
    }
    assert!(!case.out.join("stdout.log").exists());
    assert_eq!(fs::read_dir(&case.work).expect("work").count(), 0);
}

#[test]
fn a_sandbox_that_never_starts_is_an_error_not_a_result() {
    let Some(setup) = setup() else { return };
    let case = case("ok.sh", "echo should-not-run");
    let mut profile = profile(&setup, "ok.sh", 30, json!([]));
    // The read-only repository cannot hold a missing working directory.
    profile["commands"][0]["workdir"] = json!("/work/repo/missing");
    match run_worker(&request(&setup, &case, &profile)) {
        Err(CryptoSecError::WorkerRun(message)) => {
            assert!(message.contains("did not run the command"), "{message}");
        }
        other => panic!("expected an error, got {other:?}"),
    }
    assert!(!case.out.join("worker-result.json").exists());
    assert_eq!(fs::read_dir(&case.work).expect("work").count(), 0);
}

/// In the CI job that runs these tests without root, check that they really
/// ran inside a user namespace (not as the host's root).
#[test]
fn runs_without_root_when_asked() {
    if std::env::var("PCARA_WORKER_EXPECT_ROOTLESS").as_deref() != Ok("1") {
        return;
    }
    let map = fs::read_to_string("/proc/self/uid_map").expect("uid_map");
    let fields: Vec<&str> = map.split_whitespace().collect();
    assert_ne!(
        fields,
        ["0", "0", "4294967295"],
        "running as the host's root"
    );
    let cgroup = fs::read_to_string("/proc/self/cgroup").expect("cgroup");
    assert!(cgroup.starts_with("0::"), "not on cgroup v2: {cgroup}");
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let Ok(entries) = fs::read_dir(dir) else {
        return files;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            files.extend(walk(&path));
        } else {
            files.push(path);
        }
    }
    files.sort();
    files
}
