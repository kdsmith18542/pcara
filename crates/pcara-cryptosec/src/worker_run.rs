//! Running one allowed worker command inside gVisor (ADR-0027 step 2).
//!
//! The worker verifies the pinned `runsc` version and the toolchain and
//! dependency archives by SHA-256, unpacks them into a private work
//! directory, mounts a size-limited tmpfs as scratch, writes the OCI bundle
//! from [`plan_worker_command`], and starts `runsc` with no network. It reads
//! stdout and stderr through capped buffers, kills the whole sandbox when the
//! command's time limit or the profile's wall-clock limit passes, copies only
//! the declared outputs (never following symlinks), and deletes the sandbox,
//! scratch and work directory on every exit path. It fails closed: if any of
//! these controls cannot be set up, nothing runs.
//!
//! Linux only. The current version needs root, because it mounts the scratch
//! tmpfs and lets `runsc` create cgroups; rootless support is future work.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::worker::ValidatedProfile;
use crate::CryptoSecError;

/// Version of the `worker-result.json` evidence manifest.
pub const WORKER_RESULT_VERSION: &str = "1.0.0";
/// Evidence kind recorded in every result: results were produced by running
/// code, not imported from a recorded file (ADR-0027 §1).
pub const WORKER_EVIDENCE_KIND: &str = "executed-worker";

/// What to run and where to put the evidence.
#[derive(Debug, Clone)]
pub struct WorkerRunRequest {
    pub profile: ValidatedProfile,
    pub command_id: String,
    /// Toolchain root filesystem archive; must match `image.rootfs_sha256`.
    pub image_archive: PathBuf,
    /// Repository directory, mounted read-only.
    pub repository: PathBuf,
    /// Dependency archives by profile name; each must match its SHA-256.
    pub dependency_archives: BTreeMap<String, PathBuf>,
    /// Empty or missing directory for `worker-result.json`, logs and outputs.
    pub output: PathBuf,
    /// `runsc` binary to run (default: found on `PATH`).
    pub runsc: PathBuf,
    /// Parent of the private work directory (default: the system temp dir).
    pub work_parent: Option<PathBuf>,
}

/// How the command ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WorkerRunStatus {
    /// Exited with status 0.
    Succeeded,
    /// Exited with a non-zero status.
    Failed,
    /// Killed by a signal (for example the memory limit).
    Killed,
    /// Killed by the worker when the time limit passed.
    TimedOut,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StreamRecord {
    pub file: String,
    pub bytes_seen: u64,
    pub bytes_kept: u64,
    pub truncated: bool,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutputRecord {
    pub path: String,
    /// `collected`, `missing`, `too-large` or `refused` (a symlink or not a
    /// regular file).
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

/// The `worker-result.json` evidence manifest (published schema
/// `cryptosec-worker-result` `1.0.0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerResult {
    pub worker_result_version: String,
    pub evidence_kind: String,
    pub profile_name: String,
    pub profile_digest: String,
    pub command_id: String,
    pub argv: Vec<String>,
    pub backend: String,
    pub runtime_version: String,
    pub platform: String,
    pub image_sha256: String,
    pub dependency_sha256: BTreeMap<String, String>,
    pub repository_name: String,
    /// Digest of the repository tree the command saw (see
    /// [`crate::repository_tree_sha256`]), taken before the run; the
    /// repository is mounted read-only, so it cannot change during it.
    pub repository_tree_sha256: String,
    pub status: WorkerRunStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signal: Option<i32>,
    pub time_limit_seconds: u64,
    pub wall_milliseconds: u64,
    pub stdout: StreamRecord,
    pub stderr: StreamRecord,
    pub outputs: Vec<OutputRecord>,
    pub limits: crate::worker::WorkerLimits,
    pub network: String,
}

/// Largest `worker-result.json` accepted when reading one back.
pub const MAX_WORKER_RESULT_BYTES: usize = 1024 * 1024;

/// Parse a `worker-result.json` document and check it against the published
/// `cryptosec-worker-result` schema.
pub fn load_worker_result(bytes: &[u8]) -> Result<WorkerResult, CryptoSecError> {
    if bytes.len() > MAX_WORKER_RESULT_BYTES {
        return Err(CryptoSecError::InvalidWorkerResult(format!(
            "worker result exceeds the maximum size of {MAX_WORKER_RESULT_BYTES} bytes"
        )));
    }
    let value: serde_json::Value = serde_json::from_slice(bytes).map_err(|error| {
        CryptoSecError::InvalidWorkerResult(format!("worker result is not valid JSON: {error}"))
    })?;
    check_worker_result_schema(&value)?;
    serde_json::from_value(value)
        .map_err(|error| CryptoSecError::InvalidWorkerResult(format!("worker result: {error}")))
}

fn check_worker_result_schema(value: &serde_json::Value) -> Result<(), CryptoSecError> {
    let errors = pcara_export::schema_errors(pcara_export::CRYPTOSEC_WORKER_RESULT_SCHEMA, value)?;
    if errors.is_empty() {
        Ok(())
    } else {
        Err(CryptoSecError::InvalidWorkerResult(format!(
            "worker result failed schema validation: {}",
            errors.join("; ")
        )))
    }
}

fn unavailable(message: impl Into<String>) -> CryptoSecError {
    CryptoSecError::WorkerUnavailable(message.into())
}

#[cfg(target_os = "linux")]
fn run_error(message: impl Into<String>) -> CryptoSecError {
    CryptoSecError::WorkerRun(message.into())
}

/// Run one allowed command under gVisor and write its evidence
/// (`worker-result.json`, `stdout.log`, `stderr.log`, `outputs/`) to the
/// request's output directory.
pub fn run_worker(request: &WorkerRunRequest) -> Result<WorkerResult, CryptoSecError> {
    #[cfg(target_os = "linux")]
    {
        imp::run_worker(request)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = request;
        Err(unavailable(
            "the CryptoSec worker runs on Linux x86_64 only; elsewhere, run tools yourself and import their recorded output",
        ))
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use std::collections::BTreeMap;
    use std::fs::{self, File};
    use std::io::{self, Read, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::path::{Component, Path, PathBuf};
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::thread;
    use std::time::{Duration, Instant};

    use sha2::{Digest, Sha256};

    use super::{
        run_error, unavailable, OutputRecord, StreamRecord, WorkerResult, WorkerRunRequest,
        WorkerRunStatus, WORKER_EVIDENCE_KIND, WORKER_RESULT_VERSION,
    };
    use crate::worker::{plan_worker_command, ArchiveFormat, PlanInputs, WorkerPlatform};
    use crate::CryptoSecError;

    /// Run one allowed command under gVisor and write its evidence.
    pub(super) fn run_worker(request: &WorkerRunRequest) -> Result<WorkerResult, CryptoSecError> {
        if !cfg!(target_os = "linux") || !cfg!(target_arch = "x86_64") {
            return Err(unavailable(
                "the CryptoSec worker runs on Linux x86_64 only; elsewhere, run tools yourself and import their recorded output",
            ));
        }
        if !running_as_root()? {
            return Err(unavailable(
                "the worker must run as root, or without root inside a user namespace with a delegated cgroup v2 subtree (`pcara cryptosec worker run` sets that up itself), so that it can mount the scratch tmpfs and gVisor can apply cgroup limits; it does not run without them",
            ));
        }
        // Without real root (inside a user namespace), the sandbox's cgroup
        // must come from a delegated cgroup v2 subtree; otherwise refuse.
        let rootless = in_user_namespace()?;
        let profile = &request.profile.profile;
        let command = profile
            .commands
            .iter()
            .find(|command| command.id == request.command_id)
            .ok_or_else(|| {
                CryptoSecError::InvalidWorkerProfile(format!(
                    "command {} is not in the profile's allow-list",
                    request.command_id
                ))
            })?
            .clone();
        let setpriv = find_program("setpriv").ok_or_else(|| {
            unavailable("setpriv (util-linux) is needed so that the sandbox dies with the worker")
        })?;
        check_runtime(request)?;
        let repository = request.repository.canonicalize().map_err(|error| {
            run_error(format!(
                "cannot resolve repository {}: {error}",
                request.repository.display()
            ))
        })?;
        if !repository.is_dir() {
            return Err(run_error(format!(
                "repository {} is not a directory",
                repository.display()
            )));
        }
        prepare_output(&request.output)?;
        let repository_tree_sha256 = crate::tree::repository_tree_sha256(&repository)?;

        let work = WorkDir::create(request.work_parent.as_deref())?;
        // Verify every archive before unpacking anything.
        verify_digest(
            &request.image_archive,
            &profile.image.rootfs_sha256,
            "image",
        )?;
        let mut dependency_sha256 = BTreeMap::new();
        for dependency in &profile.inputs.dependencies {
            let archive = request
                .dependency_archives
                .get(&dependency.name)
                .ok_or_else(|| {
                    run_error(format!("no archive for dependency {}", dependency.name))
                })?;
            verify_digest(archive, &dependency.sha256, &dependency.name)?;
            dependency_sha256.insert(dependency.name.clone(), dependency.sha256.clone());
        }
        for name in request.dependency_archives.keys() {
            if !dependency_sha256.contains_key(name) {
                return Err(run_error(format!(
                    "dependency {name} is not in the profile"
                )));
            }
        }

        let rootfs = work.path.join("rootfs");
        unpack_archive(&request.image_archive, profile.image.format, &rootfs)?;
        let mut dependencies = BTreeMap::new();
        for dependency in &profile.inputs.dependencies {
            let target = work.path.join("deps").join(&dependency.name);
            unpack_archive(
                &request.dependency_archives[&dependency.name],
                dependency.format,
                &target,
            )?;
            dependencies.insert(dependency.name.clone(), target);
        }

        let scratch = work.path.join("scratch");
        fs::create_dir_all(&scratch).map_err(|error| io_error(&scratch, error))?;
        work.mount_scratch(&scratch, profile.scratch.size_mb)?;
        let scratch_tmp = scratch.join("tmp");
        fs::create_dir(&scratch_tmp).map_err(|error| io_error(&scratch_tmp, error))?;
        fs::set_permissions(&scratch_tmp, fs::Permissions::from_mode(0o1777))
            .map_err(|error| io_error(&scratch_tmp, error))?;

        let platform = match profile.backend.platform {
            WorkerPlatform::Auto => {
                if fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open("/dev/kvm")
                    .is_ok()
                {
                    WorkerPlatform::Kvm
                } else {
                    WorkerPlatform::Systrap
                }
            }
            platform => platform,
        };
        let plan = plan_worker_command(
            &request.profile,
            &request.command_id,
            &PlanInputs {
                rootfs,
                repository: repository.clone(),
                dependencies,
                scratch: Some(scratch.clone()),
            },
            platform,
        )?;
        let container_id = format!("cryptosec-{}", random_suffix()?);
        let rootless_cgroup = if rootless {
            Some(RootlessCgroup::prepare(&container_id, &profile.limits)?)
        } else {
            None
        };
        let mut oci_config = plan.oci_config.clone();
        if let Some(cgroup) = &rootless_cgroup {
            oci_config["linux"]["cgroupsPath"] = serde_json::Value::from(cgroup.relative.clone());
        }
        let bundle = work.path.join("bundle");
        fs::create_dir_all(&bundle).map_err(|error| io_error(&bundle, error))?;
        let config = serde_json::to_vec_pretty(&oci_config)
            .map_err(|error| run_error(format!("cannot write OCI config: {error}")))?;
        fs::write(bundle.join("config.json"), config).map_err(|error| io_error(&bundle, error))?;
        let state = work.path.join("state");
        fs::create_dir_all(&state).map_err(|error| io_error(&state, error))?;
        // runsc's own log, outside the sandbox's reach: tells a sandbox that
        // never started apart from a command that exited with status 128.
        let runsc_log = state.join("runsc.log");

        let time_limit = command.timeout_seconds.min(profile.limits.wall_seconds);
        let started = Instant::now();
        let mut child = Command::new(&setpriv)
            .arg("--pdeathsig")
            .arg("KILL")
            .arg("--")
            .arg(&request.runsc)
            .arg(format!("--root={}", state.display()))
            .arg(format!("--log={}", runsc_log.display()))
            .arg("--log-format=json")
            .args(&plan.runsc_args)
            // Without real root, the kernel won't load runsc's eBPF device
            // filter. The sandbox's host processes then run as an ordinary
            // user, who cannot open privileged devices anyway; root runs keep
            // the filter. Resource limits (cpu, memory, pids) still apply.
            .args(rootless_cgroup.as_ref().map(|_| "--device-cgroup=skip"))
            .arg("run")
            .arg(format!("--bundle={}", bundle.display()))
            .arg(&container_id)
            .env_clear()
            .env(
                "PATH",
                "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            )
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| run_error(format!("cannot start runsc: {error}")))?;
        let guard = SandboxGuard {
            runsc: request.runsc.clone(),
            state: state.clone(),
            container_id: container_id.clone(),
        };
        let stdout_reader = capture(child.stdout.take(), profile.limits.stdout_bytes);
        let stderr_reader = capture(child.stderr.take(), profile.limits.stderr_bytes);

        if let Some(cgroup) = &rootless_cgroup {
            // Fail closed: without root, confirm the sandbox really sits
            // under the profile's limits before letting it run on.
            if let Err(error) = cgroup.verify_limits(&profile.limits, &mut child) {
                guard.kill();
                let _ = child.kill();
                let _ = child.wait();
                return Err(error);
            }
        }
        let (exit, timed_out) =
            wait_with_deadline(&mut child, Duration::from_secs(time_limit), &guard)?;
        let wall_milliseconds = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        guard.delete();
        drop(rootless_cgroup);
        if !timed_out {
            if let Some(message) = runsc_error(&runsc_log) {
                return Err(run_error(format!(
                    "gVisor did not run the command: {message}"
                )));
            }
        }
        let stdout = stdout_reader
            .join()
            .map_err(|_| run_error("stdout reader panicked"))?;
        let stderr = stderr_reader
            .join()
            .map_err(|_| run_error("stderr reader panicked"))?;

        let outputs_dir = request.output.join("outputs");
        let outputs = collect_outputs(&scratch, &profile.outputs, &outputs_dir)?;
        let stdout_record = write_stream(&request.output, "stdout.log", &stdout)?;
        let stderr_record = write_stream(&request.output, "stderr.log", &stderr)?;
        drop(work);

        let (status, exit_code, signal) = classify(exit, timed_out);
        let result = WorkerResult {
            worker_result_version: WORKER_RESULT_VERSION.to_string(),
            evidence_kind: WORKER_EVIDENCE_KIND.to_string(),
            profile_name: profile.name.clone(),
            profile_digest: request.profile.digest.clone(),
            command_id: command.id.clone(),
            argv: command.argv.clone(),
            backend: profile.backend.kind.clone(),
            runtime_version: profile.backend.runtime_version.clone(),
            platform: plan.platform,
            image_sha256: profile.image.rootfs_sha256.clone(),
            dependency_sha256,
            repository_name: repository
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default(),
            repository_tree_sha256,
            status,
            exit_code,
            signal,
            time_limit_seconds: time_limit,
            wall_milliseconds,
            stdout: stdout_record,
            stderr: stderr_record,
            outputs,
            limits: profile.limits,
            network: profile.network.clone(),
        };
        let value = serde_json::to_value(&result)
            .map_err(|error| run_error(format!("cannot write worker result: {error}")))?;
        super::check_worker_result_schema(&value)?;
        let json = serde_json::to_vec_pretty(&value)
            .map_err(|error| run_error(format!("cannot write worker result: {error}")))?;
        let result_path = request.output.join("worker-result.json");
        fs::write(&result_path, json).map_err(|error| io_error(&result_path, error))?;
        Ok(result)
    }

    /// The first error runsc logged about itself, if any.
    pub(super) fn runsc_error(log: &Path) -> Option<String> {
        let mut text = String::new();
        File::open(log)
            .ok()?
            .take(256 * 1024)
            .read_to_string(&mut text)
            .ok()?;
        serde_json::Deserializer::from_str(&text)
            .into_iter::<serde_json::Value>()
            .map_while(Result::ok)
            .find(|entry| entry["level"] == "error")
            .map(|entry| entry["msg"].as_str().unwrap_or("unknown error").to_string())
    }

    fn io_error(path: &Path, error: io::Error) -> CryptoSecError {
        CryptoSecError::Io {
            path: path.display().to_string(),
            message: error.to_string(),
        }
    }

    fn running_as_root() -> Result<bool, CryptoSecError> {
        let status = fs::read_to_string("/proc/self/status")
            .map_err(|error| unavailable(format!("cannot read /proc/self/status: {error}")))?;
        Ok(status
            .lines()
            .find_map(|line| line.strip_prefix("Uid:"))
            .and_then(|fields| fields.split_whitespace().nth(1))
            == Some("0"))
    }

    /// Whether this process runs in a user namespace other than the initial
    /// one, where uid 0 is not the host's root.
    pub(super) fn in_user_namespace() -> Result<bool, CryptoSecError> {
        let map = fs::read_to_string("/proc/self/uid_map")
            .map_err(|error| unavailable(format!("cannot read /proc/self/uid_map: {error}")))?;
        let fields: Vec<&str> = map.split_whitespace().collect();
        Ok(fields != ["0", "0", "4294967295"])
    }

    /// The sandbox's cgroup in a delegated cgroup v2 subtree, for runs
    /// without real root. The cgroup v2 rule that a cgroup with controllers
    /// for its children holds no processes means the worker's own processes
    /// move into a `cryptosec-supervisor` leaf first.
    pub(super) struct RootlessCgroup {
        /// Path relative to the cgroup v2 mount, for the OCI `cgroupsPath`.
        relative: String,
        absolute: PathBuf,
    }

    const CGROUP_ROOT: &str = "/sys/fs/cgroup";
    const NEEDED_CONTROLLERS: [&str; 3] = ["cpu", "memory", "pids"];

    impl RootlessCgroup {
        fn prepare(
            container_id: &str,
            limits: &crate::worker::WorkerLimits,
        ) -> Result<Self, CryptoSecError> {
            let own = fs::read_to_string("/proc/self/cgroup").map_err(|error| {
                no_delegation(format!("cannot read /proc/self/cgroup: {error}"))
            })?;
            Self::prepare_in(Path::new(CGROUP_ROOT), &own, true, container_id, limits)
        }

        /// [`Self::prepare`] against a cgroup2 tree at `root`, with this
        /// process's `/proc/self/cgroup` text in `own`.
        pub(super) fn prepare_in(
            root: &Path,
            own: &str,
            mount_view: bool,
            container_id: &str,
            limits: &crate::worker::WorkerLimits,
        ) -> Result<Self, CryptoSecError> {
            if !root.join("cgroup.controllers").is_file() {
                return Err(no_delegation(
                    "this host does not use cgroup v2".to_string(),
                ));
            }
            let own = own
                .lines()
                .find_map(|line| line.strip_prefix("0::"))
                .ok_or_else(|| {
                    no_delegation("no cgroup v2 entry in /proc/self/cgroup".to_string())
                })?
                .trim()
                .to_string();
            if own.contains("..") {
                return Err(no_delegation(format!("unexpected cgroup path {own}")));
            }
            // runsc enables controllers from the top of the cgroup2 mount
            // down, which a user may not do at the host's root. In our own
            // cgroup namespace (`unshare --cgroup`) the delegated subtree is
            // the root: mount a cgroup2 view of it over /sys/fs/cgroup in our
            // private mount namespace.
            if own == "/" && mount_view {
                mount_own_cgroup_view().map_err(&no_delegation)?;
            }
            let mut base = root.to_path_buf();
            let mut base_relative = String::new();
            for part in own.split('/').filter(|part| !part.is_empty()) {
                base.push(part);
                base_relative.push('/');
                base_relative.push_str(part);
            }
            // Already inside our own supervisor leaf (a second run from the
            // same process): manage the cgroup above it.
            if base.file_name().and_then(|name| name.to_str()) == Some("cryptosec-supervisor") {
                base.pop();
                base_relative.truncate(base_relative.rfind('/').unwrap_or(0));
            }
            let controllers =
                fs::read_to_string(base.join("cgroup.controllers")).map_err(|error| {
                    no_delegation(format!("cannot read {}: {error}", base.display()))
                })?;
            let available: Vec<&str> = controllers.split_whitespace().collect();
            let missing: Vec<&str> = NEEDED_CONTROLLERS
                .iter()
                .copied()
                .filter(|controller| !available.contains(controller))
                .collect();
            if !missing.is_empty() {
                return Err(no_delegation(format!(
                    "{} lacks {}",
                    base.display(),
                    missing.join(", ")
                )));
            }
            let supervisor = base.join("cryptosec-supervisor");
            if !supervisor.is_dir() {
                fs::create_dir(&supervisor).map_err(|error| {
                    no_delegation(format!("cannot create {}: {error}", supervisor.display()))
                })?;
            }
            let procs = fs::read_to_string(base.join("cgroup.procs")).map_err(|error| {
                no_delegation(format!("cannot read {}: {error}", base.display()))
            })?;
            for pid in procs.split_whitespace() {
                // A process may exit meanwhile; the write below then fails
                // for it alone, which is harmless.
                let _ = fs::write(supervisor.join("cgroup.procs"), pid);
            }
            let enable: Vec<String> = NEEDED_CONTROLLERS
                .iter()
                .map(|controller| format!("+{controller}"))
                .collect();
            fs::write(base.join("cgroup.subtree_control"), enable.join(" ")).map_err(|error| {
                no_delegation(format!(
                    "cannot enable controllers in {}: {error}",
                    base.display()
                ))
            })?;
            let absolute = base.join(container_id);
            fs::create_dir(&absolute).map_err(|error| {
                no_delegation(format!("cannot create {}: {error}", absolute.display()))
            })?;
            // Set the limits on the sandbox's cgroup ourselves: rootless
            // runsc places its processes here but, as CI showed, leaves the
            // limits unset. `verify_limits` checks them once it runs.
            let cgroup = Self {
                relative: format!("{base_relative}/{container_id}"),
                absolute,
            };
            let memory = limits.memory_mb.saturating_mul(1024 * 1024);
            for (file, value) in [
                ("memory.max", memory.to_string()),
                ("memory.swap.max", "0".to_string()),
                (
                    "pids.max",
                    limits
                        .pids
                        .saturating_add(crate::worker::SANDBOX_HOST_TASKS)
                        .to_string(),
                ),
                (
                    "cpu.max",
                    format!("{} 100000", u64::from(limits.cpus) * 100_000),
                ),
            ] {
                let path = cgroup.absolute.join(file);
                if file == "memory.swap.max" && !path.exists() {
                    continue; // swap accounting off: no swap to limit
                }
                fs::write(&path, value).map_err(|error| {
                    no_delegation(format!("cannot set {}: {error}", path.display()))
                })?;
            }
            Ok(cgroup)
        }
    }

    /// Mount this cgroup namespace's view of cgroup2 at /sys/fs/cgroup,
    /// unless it is mounted there already.
    fn mount_own_cgroup_view() -> Result<(), String> {
        let pid = std::process::id().to_string();
        let listed = |file: &str| {
            fs::read_to_string(Path::new(CGROUP_ROOT).join(file))
                .map(|procs| procs.split_whitespace().any(|entry| entry == pid))
                .unwrap_or(false)
        };
        if listed("cgroup.procs") || listed("cryptosec-supervisor/cgroup.procs") {
            return Ok(());
        }
        let mount = find_program("mount").ok_or("mount is not installed")?;
        // The kernel refuses to mount cgroup2 directly onto the root of an
        // existing cgroup2 mount, so cover it with an empty tmpfs first.
        let mut mounted = true;
        for args in [
            [
                "-t",
                "tmpfs",
                "-o",
                "nosuid,nodev,noexec,size=4k",
                "cryptosec-cgroup",
                CGROUP_ROOT,
            ],
            [
                "-t",
                "cgroup2",
                "-o",
                "nosuid,nodev,noexec",
                "cgroup2",
                CGROUP_ROOT,
            ],
        ] {
            let status = Command::new(&mount)
                .args(args)
                .env_clear()
                .status()
                .map_err(|error| format!("cannot mount the cgroup namespace's cgroup2: {error}"))?;
            mounted &= status.success();
        }
        if !mounted || !(listed("cgroup.procs") || listed("cryptosec-supervisor/cgroup.procs")) {
            return Err(
                "cannot mount this cgroup namespace's cgroup2 view at /sys/fs/cgroup".to_string(),
            );
        }
        Ok(())
    }

    fn no_delegation(detail: String) -> CryptoSecError {
        unavailable(format!(
            "running without root needs a delegated cgroup v2 subtree with the cpu, memory and pids controllers ({detail}); run the worker as root instead, or start it from a delegated cgroup, for example `systemd-run --user --scope -p Delegate=yes`"
        ))
    }

    /// One cgroup limit value: `max` means unlimited.
    pub(super) fn read_limit(dir: &Path, file: &str) -> Option<u64> {
        let text = fs::read_to_string(dir.join(file)).ok()?;
        let first = text.split_whitespace().next()?;
        if first == "max" {
            Some(u64::MAX)
        } else {
            first.parse().ok()
        }
    }

    /// cpu.max as CPUs times 100000 (quota scaled to a 100 ms period).
    pub(super) fn read_cpu(dir: &Path) -> Option<u64> {
        let text = fs::read_to_string(dir.join("cpu.max")).ok()?;
        let mut fields = text.split_whitespace();
        let quota = fields.next()?;
        let period: u64 = fields.next()?.parse().ok()?;
        if quota == "max" || period == 0 {
            return Some(u64::MAX);
        }
        Some(quota.parse::<u64>().ok()?.saturating_mul(100_000) / period)
    }

    impl RootlessCgroup {
        /// Wait until gVisor's processes appear under this cgroup and check
        /// that every cgroup holding them is limited to the profile's memory,
        /// process and CPU limits (the tightest limit on the path counts).
        pub(super) fn verify_limits(
            &self,
            limits: &crate::worker::WorkerLimits,
            child: &mut Child,
        ) -> Result<(), CryptoSecError> {
            let memory = limits.memory_mb.saturating_mul(1024 * 1024);
            let pids = limits
                .pids
                .saturating_add(crate::worker::SANDBOX_HOST_TASKS);
            let cpu = u64::from(limits.cpus).saturating_mul(100_000);
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let mut holders = Vec::new();
                collect_holders(&self.absolute, &mut holders);
                if !holders.is_empty() {
                    for dir in &holders {
                        let mut effective = (u64::MAX, u64::MAX, u64::MAX);
                        let mut current = dir.clone();
                        loop {
                            effective.0 = effective
                                .0
                                .min(read_limit(&current, "memory.max").unwrap_or(u64::MAX));
                            effective.1 = effective
                                .1
                                .min(read_limit(&current, "pids.max").unwrap_or(u64::MAX));
                            effective.2 = effective.2.min(read_cpu(&current).unwrap_or(u64::MAX));
                            if current == self.absolute || !current.pop() {
                                break;
                            }
                        }
                        if effective.0 > memory || effective.1 > pids || effective.2 > cpu {
                            return Err(run_error(format!(
                                "gVisor's sandbox in {} is not under the profile's limits (memory {} > {memory}, pids {} > {pids} or cpu {} > {cpu}); refusing to run without them",
                                dir.display(),
                                effective.0,
                                effective.1,
                                effective.2
                            )));
                        }
                    }
                    return Ok(());
                }
                let exited = child
                    .try_wait()
                    .map_err(|error| run_error(format!("cannot wait for runsc: {error}")))?
                    .is_some();
                if exited || Instant::now() >= deadline {
                    let parent = self.absolute.parent().unwrap_or(&self.absolute);
                    let outside =
                        fs::read_to_string(parent.join("cryptosec-supervisor/cgroup.procs"))
                            .unwrap_or_default();
                    return Err(run_error(format!(
                        "gVisor's sandbox never appeared in its cgroup {} (processes left in the supervisor cgroup: {}); refusing to run without the profile's limits",
                        self.absolute.display(),
                        outside.split_whitespace().collect::<Vec<_>>().join(" ")
                    )));
                }
                thread::sleep(Duration::from_millis(10));
            }
        }
    }

    /// Cgroups at or below `dir` that hold processes.
    fn collect_holders(dir: &Path, holders: &mut Vec<PathBuf>) {
        if fs::read_to_string(dir.join("cgroup.procs"))
            .map(|procs| !procs.trim().is_empty())
            .unwrap_or(false)
        {
            holders.push(dir.to_path_buf());
        }
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                if entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
                    collect_holders(&entry.path(), holders);
                }
            }
        }
    }

    impl Drop for RootlessCgroup {
        fn drop(&mut self) {
            // runsc may leave its own sub-cgroups; remove deepest first.
            fn remove(dir: &Path) {
                if let Ok(entries) = fs::read_dir(dir) {
                    for entry in entries.flatten() {
                        if entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
                            remove(&entry.path());
                        }
                    }
                }
                let _ = fs::remove_dir(dir);
            }
            remove(&self.absolute);
        }
    }

    fn find_program(name: &str) -> Option<PathBuf> {
        ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
            .iter()
            .map(|dir| Path::new(dir).join(name))
            .find(|path| path.is_file())
    }

    /// Check the `runsc` binary against the profile's pinned version and digest.
    fn check_runtime(request: &WorkerRunRequest) -> Result<(), CryptoSecError> {
        let backend = &request.profile.profile.backend;
        let output = Command::new(&request.runsc)
            .arg("--version")
            .env_clear()
            .output()
            .map_err(|error| {
                unavailable(format!(
                    "cannot run {} --version: {error}",
                    request.runsc.display()
                ))
            })?;
        let text = String::from_utf8_lossy(&output.stdout);
        let found = text
            .lines()
            .find_map(|line| line.strip_prefix("runsc version "))
            .map(str::trim)
            .unwrap_or("");
        if found != backend.runtime_version {
            return Err(unavailable(format!(
                "runsc version {found:?} does not match the profile's pinned {}",
                backend.runtime_version
            )));
        }
        if let Some(expected) = &backend.runtime_sha256 {
            verify_digest(&request.runsc, expected, "runsc binary")?;
        }
        Ok(())
    }

    fn sha256_file(path: &Path) -> Result<String, CryptoSecError> {
        let mut file = File::open(path).map_err(|error| io_error(path, error))?;
        let mut hasher = Sha256::new();
        let mut buffer = vec![0u8; 1 << 20];
        loop {
            let read = file
                .read(&mut buffer)
                .map_err(|error| io_error(path, error))?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
        }
        Ok(hex::encode(hasher.finalize()))
    }

    fn verify_digest(path: &Path, expected: &str, what: &str) -> Result<(), CryptoSecError> {
        let actual = sha256_file(path)?;
        if actual != expected {
            return Err(run_error(format!(
                "{what} {} has SHA-256 {actual}, but the profile pins {expected}",
                path.display()
            )));
        }
        Ok(())
    }

    fn unpack_archive(
        archive: &Path,
        format: ArchiveFormat,
        target: &Path,
    ) -> Result<(), CryptoSecError> {
        fs::create_dir_all(target).map_err(|error| io_error(target, error))?;
        let file = File::open(archive).map_err(|error| io_error(archive, error))?;
        let reader: Box<dyn Read> = match format {
            ArchiveFormat::Tar => Box::new(file),
            ArchiveFormat::TarGz => Box::new(flate2::read::GzDecoder::new(file)),
        };
        let mut tar = tar::Archive::new(reader);
        tar.set_preserve_permissions(true);
        tar.set_unpack_xattrs(false);
        tar.set_overwrite(true);
        // `unpack` refuses entries that would land outside `target`.
        tar.unpack(target)
            .map_err(|error| run_error(format!("cannot unpack {}: {error}", archive.display())))
    }

    fn prepare_output(output: &Path) -> Result<(), CryptoSecError> {
        if output.exists() {
            if !output.is_dir() {
                return Err(CryptoSecError::OutputIsFile(output.display().to_string()));
            }
            let mut entries = fs::read_dir(output).map_err(|error| io_error(output, error))?;
            if entries.next().is_some() {
                return Err(CryptoSecError::OutputExists(output.display().to_string()));
            }
        }
        fs::create_dir_all(output).map_err(|error| io_error(output, error))
    }

    fn random_suffix() -> Result<String, CryptoSecError> {
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes)
            .map_err(|error| run_error(format!("no randomness: {error}")))?;
        Ok(hex::encode(bytes))
    }

    /// The private work directory. Dropping it unmounts the scratch tmpfs and
    /// removes everything, on every exit path.
    struct WorkDir {
        path: PathBuf,
        scratch_mounted: std::cell::Cell<Option<PathBuf>>,
    }

    impl WorkDir {
        fn create(parent: Option<&Path>) -> Result<Self, CryptoSecError> {
            let parent = parent.map_or_else(std::env::temp_dir, Path::to_path_buf);
            // Absolute, symlink-free paths: runsc changes directory, and cleanup
            // matches mount points from /proc/self/mountinfo by prefix.
            let parent = parent
                .canonicalize()
                .map_err(|error| io_error(&parent, error))?;
            let path = parent.join(format!("cryptosec-worker-{}", random_suffix()?));
            fs::create_dir(&path).map_err(|error| io_error(&path, error))?;
            Ok(Self {
                path,
                scratch_mounted: std::cell::Cell::new(None),
            })
        }

        fn mount_scratch(&self, scratch: &Path, size_mb: u64) -> Result<(), CryptoSecError> {
            let mount =
                find_program("mount").ok_or_else(|| unavailable("mount is not installed"))?;
            let status = Command::new(mount)
                .args(["-t", "tmpfs", "-o"])
                .arg(format!("size={size_mb}m,mode=1777,nosuid,nodev"))
                .arg("cryptosec-scratch")
                .arg(scratch)
                .env_clear()
                .status()
                .map_err(|error| unavailable(format!("cannot mount the scratch tmpfs: {error}")))?;
            if !status.success() {
                return Err(unavailable(
                    "cannot mount the size-limited scratch tmpfs; the worker does not run without it",
                ));
            }
            self.scratch_mounted.set(Some(scratch.to_path_buf()));
            Ok(())
        }
    }

    impl Drop for WorkDir {
        fn drop(&mut self) {
            // Unmount everything under the work directory, deepest first: the
            // scratch tmpfs, and the empty network namespace that runsc binds
            // into its state directory for `--network=none`.
            let _ = self.scratch_mounted.take();
            if let Some(umount) = find_program("umount") {
                for mount_point in mounts_under(&self.path) {
                    let _ = Command::new(&umount)
                        .arg("--lazy")
                        .arg(&mount_point)
                        .env_clear()
                        .status();
                }
            }
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    /// Mount points below `root` from `/proc/self/mountinfo`, deepest first.
    pub(super) fn mounts_under(root: &Path) -> Vec<PathBuf> {
        let Ok(info) = fs::read_to_string("/proc/self/mountinfo") else {
            return Vec::new();
        };
        let mut points: Vec<PathBuf> = info
            .lines()
            .filter_map(|line| line.split(' ').nth(4))
            .map(|field| PathBuf::from(unescape_mount_path(field)))
            .filter(|point| point.starts_with(root) && point != root)
            .collect();
        points.sort_by_key(|point| std::cmp::Reverse(point.components().count()));
        points.dedup();
        points
    }

    /// Undo the kernel's octal escapes (`\040` for a space) in mountinfo paths.
    pub(super) fn unescape_mount_path(field: &str) -> String {
        let bytes = field.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == b'\\'
                && index + 3 < bytes.len()
                && bytes[index + 1..index + 4]
                    .iter()
                    .all(|b| (b'0'..=b'7').contains(b))
            {
                let value = bytes[index + 1..index + 4]
                    .iter()
                    .fold(0u32, |acc, b| acc * 8 + u32::from(b - b'0'));
                out.push(u8::try_from(value).unwrap_or(b'?'));
                index += 4;
            } else {
                out.push(bytes[index]);
                index += 1;
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    /// Kills and deletes the sandbox; also used on drop.
    struct SandboxGuard {
        runsc: PathBuf,
        state: PathBuf,
        container_id: String,
    }

    impl SandboxGuard {
        fn kill(&self) {
            let _ = Command::new(&self.runsc)
                .arg(format!("--root={}", self.state.display()))
                .args(["kill", "--all", &self.container_id, "KILL"])
                .env_clear()
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }

        fn delete(&self) {
            let _ = Command::new(&self.runsc)
                .arg(format!("--root={}", self.state.display()))
                .args(["delete", "--force", &self.container_id])
                .env_clear()
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }

    impl Drop for SandboxGuard {
        fn drop(&mut self) {
            self.kill();
            self.delete();
        }
    }

    pub(super) struct Captured {
        pub(super) kept: Vec<u8>,
        pub(super) seen: u64,
    }

    /// Read a stream to its end, keeping at most `cap` bytes.
    pub(super) fn capture<R: Read + Send + 'static>(
        stream: Option<R>,
        cap: u64,
    ) -> thread::JoinHandle<Captured> {
        thread::spawn(move || {
            let mut captured = Captured {
                kept: Vec::new(),
                seen: 0,
            };
            let Some(mut stream) = stream else {
                return captured;
            };
            let mut buffer = [0u8; 64 * 1024];
            loop {
                match stream.read(&mut buffer) {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        captured.seen += read as u64;
                        let room = cap.saturating_sub(captured.kept.len() as u64) as usize;
                        captured.kept.extend_from_slice(&buffer[..read.min(room)]);
                    }
                }
            }
            captured
        })
    }

    fn wait_with_deadline(
        child: &mut Child,
        limit: Duration,
        guard: &SandboxGuard,
    ) -> Result<(ExitStatus, bool), CryptoSecError> {
        let deadline = Instant::now() + limit;
        loop {
            if let Some(status) = child
                .try_wait()
                .map_err(|error| run_error(format!("cannot wait for runsc: {error}")))?
            {
                return Ok((status, false));
            }
            if Instant::now() >= deadline {
                guard.kill();
                let _ = child.kill();
                let status = child
                    .wait()
                    .map_err(|error| run_error(format!("cannot reap runsc: {error}")))?;
                return Ok((status, true));
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    pub(super) fn classify(
        status: ExitStatus,
        timed_out: bool,
    ) -> (WorkerRunStatus, Option<i32>, Option<i32>) {
        use std::os::unix::process::ExitStatusExt;
        if timed_out {
            return (WorkerRunStatus::TimedOut, status.code(), status.signal());
        }
        match status.code() {
            Some(0) => (WorkerRunStatus::Succeeded, Some(0), None),
            // runsc reports a workload killed by signal N as 128 + N.
            Some(code) if code > 128 && code < 160 => {
                (WorkerRunStatus::Killed, Some(code), Some(code - 128))
            }
            Some(code) => (WorkerRunStatus::Failed, Some(code), None),
            None => (WorkerRunStatus::Killed, None, status.signal()),
        }
    }

    fn write_stream(
        output: &Path,
        file: &str,
        captured: &Captured,
    ) -> Result<StreamRecord, CryptoSecError> {
        let path = output.join(file);
        fs::write(&path, &captured.kept).map_err(|error| io_error(&path, error))?;
        Ok(StreamRecord {
            file: file.to_string(),
            bytes_seen: captured.seen,
            bytes_kept: captured.kept.len() as u64,
            truncated: captured.seen > captured.kept.len() as u64,
            sha256: hex::encode(Sha256::digest(&captured.kept)),
        })
    }

    /// Copy the declared outputs out of scratch. Every path component must be a
    /// real directory and the last a regular file: no symlink is followed.
    pub(super) fn collect_outputs(
        scratch: &Path,
        outputs: &[crate::worker::WorkerOutput],
        destination: &Path,
    ) -> Result<Vec<OutputRecord>, CryptoSecError> {
        let mut records = Vec::new();
        for output in outputs {
            let relative = Path::new(&output.path);
            let mut current = scratch.to_path_buf();
            let mut state = "collected";
            let components: Vec<_> = relative.components().collect();
            for (index, component) in components.iter().enumerate() {
                let Component::Normal(name) = component else {
                    state = "refused";
                    break;
                };
                current.push(name);
                match fs::symlink_metadata(&current) {
                    Err(_) => {
                        state = "missing";
                        break;
                    }
                    Ok(metadata) => {
                        let last = index + 1 == components.len();
                        let file_type = metadata.file_type();
                        if file_type.is_symlink()
                            || (last && !file_type.is_file())
                            || (!last && !file_type.is_dir())
                        {
                            state = "refused";
                            break;
                        }
                        if last && metadata.len() > output.max_bytes {
                            state = "too-large";
                        }
                    }
                }
            }
            if state != "collected" {
                records.push(OutputRecord {
                    path: output.path.clone(),
                    state: state.to_string(),
                    bytes: None,
                    sha256: None,
                });
                continue;
            }
            let target = destination.join(relative);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(|error| io_error(parent, error))?;
            }
            // Open without following a final symlink swapped in after the check.
            let mut source = open_no_follow(&current)?;
            let mut bytes = Vec::new();
            Read::by_ref(&mut source)
                .take(output.max_bytes + 1)
                .read_to_end(&mut bytes)
                .map_err(|error| io_error(&current, error))?;
            if bytes.len() as u64 > output.max_bytes {
                records.push(OutputRecord {
                    path: output.path.clone(),
                    state: "too-large".to_string(),
                    bytes: None,
                    sha256: None,
                });
                continue;
            }
            let mut file = File::create(&target).map_err(|error| io_error(&target, error))?;
            file.write_all(&bytes)
                .map_err(|error| io_error(&target, error))?;
            records.push(OutputRecord {
                path: output.path.clone(),
                state: "collected".to_string(),
                bytes: Some(bytes.len() as u64),
                sha256: Some(hex::encode(Sha256::digest(&bytes))),
            });
        }
        Ok(records)
    }

    fn open_no_follow(path: &Path) -> Result<File, CryptoSecError> {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW: i32 = 0o400_000;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_NOFOLLOW)
            .open(path)
            .map_err(|error| io_error(path, error))
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use std::fs;
    use std::io;
    use std::process::ExitStatus;

    use super::imp::{capture, classify, collect_outputs};
    use super::WorkerRunStatus;
    use crate::worker::WorkerOutput;

    #[test]
    fn classify_maps_exit_codes_signals_and_timeouts() {
        use std::os::unix::process::ExitStatusExt;
        let ok = ExitStatus::from_raw(0);
        assert_eq!(classify(ok, false).0, WorkerRunStatus::Succeeded);
        let failed = ExitStatus::from_raw(2 << 8);
        assert_eq!(
            classify(failed, false),
            (WorkerRunStatus::Failed, Some(2), None)
        );
        let killed = ExitStatus::from_raw(137 << 8);
        assert_eq!(
            classify(killed, false),
            (WorkerRunStatus::Killed, Some(137), Some(9))
        );
        assert_eq!(classify(ok, true).0, WorkerRunStatus::TimedOut);
    }

    #[test]
    fn runsc_errors_are_read_from_its_json_log() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log = dir.path().join("runsc.log");
        fs::write(
            &log,
            r#"{"msg":"note","level":"info"}{"msg":"sandbox exited before the container started","level":"error"}"#,
        )
        .expect("log");
        assert_eq!(
            super::imp::runsc_error(&log).as_deref(),
            Some("sandbox exited before the container started")
        );
        fs::write(&log, "").expect("empty");
        assert_eq!(super::imp::runsc_error(&log), None);
        assert_eq!(super::imp::runsc_error(&dir.path().join("missing")), None);
    }

    #[test]
    fn rootless_cgroups_are_prepared_limited_and_verified() {
        use super::imp::RootlessCgroup;
        let limits = crate::worker::WorkerLimits {
            cpus: 2,
            memory_mb: 512,
            pids: 64,
            stdout_bytes: 4096,
            stderr_bytes: 4096,
            wall_seconds: 60,
        };
        let root = tempfile::tempdir().expect("root");
        let scope = root.path().join("user.slice/run.scope");
        fs::create_dir_all(&scope).expect("scope");
        for (file, text) in [
            ("cgroup.controllers", "cpu memory pids io"),
            ("cgroup.procs", "4242\n"),
            ("cgroup.subtree_control", ""),
        ] {
            fs::write(scope.join(file), text).expect("file");
        }
        fs::write(root.path().join("cgroup.controllers"), "cpu memory pids").expect("root");
        // Not cgroup v2 at the root: refused.
        let empty = tempfile::tempdir().expect("empty");
        let error = RootlessCgroup::prepare_in(empty.path(), "0::/x", false, "c1", &limits)
            .err()
            .expect("refused");
        assert!(
            error.to_string().contains("does not use cgroup v2"),
            "{error}"
        );
        // Missing controllers: refused.
        fs::write(scope.join("cgroup.controllers"), "cpu io").expect("file");
        let error = RootlessCgroup::prepare_in(
            root.path(),
            "0::/user.slice/run.scope\n",
            false,
            "c1",
            &limits,
        )
        .err()
        .expect("refused");
        assert!(error.to_string().contains("lacks memory, pids"), "{error}");
        fs::write(scope.join("cgroup.controllers"), "cpu memory pids io").expect("file");
        // Malformed or unusable cgroup entries: refused, each with its reason.
        let refused = |own: &str, id: &str| {
            RootlessCgroup::prepare_in(root.path(), own, false, id, &limits)
                .err()
                .expect("refused")
                .to_string()
        };
        assert!(refused("1:name=x:/\n", "c1").contains("no cgroup v2 entry"));
        assert!(refused("0::/user.slice/../x\n", "c1").contains("unexpected cgroup path"));
        assert!(refused("0::/missing.scope\n", "c1").contains("cannot read"));
        // A delegated subtree: supervisor leaf, controllers, limits.
        let cgroup = RootlessCgroup::prepare_in(
            root.path(),
            "0::/user.slice/run.scope\n",
            false,
            "cryptosec-test",
            &limits,
        )
        .expect("prepared");
        let sandbox = scope.join("cryptosec-test");
        let read = |file: &str| fs::read_to_string(sandbox.join(file)).expect(file);
        assert_eq!(read("memory.max"), (512u64 * 1024 * 1024).to_string());
        assert_eq!(
            read("pids.max"),
            (64 + crate::worker::SANDBOX_HOST_TASKS).to_string()
        );
        assert_eq!(read("cpu.max"), "200000 100000");
        assert_eq!(
            fs::read_to_string(scope.join("cryptosec-supervisor/cgroup.procs")).expect("procs"),
            "4242"
        );
        assert_eq!(
            fs::read_to_string(scope.join("cgroup.subtree_control")).expect("control"),
            "+cpu +memory +pids"
        );

        // The same container id twice: its cgroup exists, so refused.
        assert!(refused("0::/user.slice/run.scope\n", "cryptosec-test").contains("cannot create"));
        // From inside the supervisor leaf, the cgroup above it is managed.
        let again = RootlessCgroup::prepare_in(
            root.path(),
            "0::/user.slice/run.scope/cryptosec-supervisor\n",
            false,
            "cryptosec-second",
            &limits,
        )
        .expect("from the supervisor leaf");
        assert!(scope.join("cryptosec-second/memory.max").is_file());
        drop(again);
        // A supervisor path that is not a directory, unreadable procs and a
        // subtree_control that cannot be written: each refused.
        let broken = root.path().join("broken.scope");
        fs::create_dir_all(&broken).expect("broken");
        fs::write(broken.join("cgroup.controllers"), "cpu memory pids").expect("file");
        fs::write(broken.join("cryptosec-supervisor"), "").expect("file");
        assert!(refused("0::/broken.scope\n", "c2").contains("cannot create"));
        fs::remove_file(broken.join("cryptosec-supervisor")).expect("remove");
        assert!(refused("0::/broken.scope\n", "c2").contains("cannot read"));
        fs::write(broken.join("cgroup.procs"), "").expect("procs");
        fs::create_dir(broken.join("cgroup.subtree_control")).expect("dir");
        assert!(refused("0::/broken.scope\n", "c2").contains("cannot enable controllers"));

        // Verification: a process in a limited cgroup passes; unlimited fails.
        fs::write(sandbox.join("cgroup.procs"), "777\n").expect("procs");
        let mut child = std::process::Command::new("sleep")
            .arg("5")
            .spawn()
            .expect("sleep");
        cgroup.verify_limits(&limits, &mut child).expect("limited");
        fs::write(sandbox.join("memory.max"), "max").expect("unlimit");
        let error = cgroup
            .verify_limits(&limits, &mut child)
            .expect_err("unlimited");
        assert!(
            error.to_string().contains("not under the profile's limits"),
            "{error}"
        );
        // No sandbox process at all, and runsc gone: refused.
        fs::write(sandbox.join("cgroup.procs"), "").expect("empty");
        let _ = child.kill();
        let _ = child.wait();
        let error = cgroup
            .verify_limits(&limits, &mut child)
            .expect_err("never appeared");
        assert!(error.to_string().contains("never appeared"), "{error}");
        drop(cgroup);
    }

    #[test]
    fn cgroup_limit_files_are_read() {
        let dir = tempfile::tempdir().expect("dir");
        fs::write(dir.path().join("memory.max"), "max\n").expect("memory");
        fs::write(dir.path().join("pids.max"), "320\n").expect("pids");
        fs::write(dir.path().join("cpu.max"), "50000 50000\n").expect("cpu");
        assert_eq!(
            super::imp::read_limit(dir.path(), "memory.max"),
            Some(u64::MAX)
        );
        assert_eq!(super::imp::read_limit(dir.path(), "pids.max"), Some(320));
        assert_eq!(super::imp::read_limit(dir.path(), "missing"), None);
        assert_eq!(super::imp::read_cpu(dir.path()), Some(100_000));
        fs::write(dir.path().join("cpu.max"), "max 100000").expect("cpu");
        assert_eq!(super::imp::read_cpu(dir.path()), Some(u64::MAX));
        super::imp::in_user_namespace().expect("uid_map readable");
    }

    #[test]
    fn mountinfo_paths_are_unescaped() {
        assert_eq!(
            super::imp::unescape_mount_path("/tmp/a\\040b/c\\134d"),
            "/tmp/a b/c\\d"
        );
        assert_eq!(super::imp::unescape_mount_path("/plain"), "/plain");
    }

    #[test]
    fn capture_keeps_at_most_the_cap() {
        let data = vec![b'x'; 10_000];
        let captured = capture(Some(io::Cursor::new(data)), 1024)
            .join()
            .expect("join");
        assert_eq!(captured.seen, 10_000);
        assert_eq!(captured.kept.len(), 1024);
    }

    #[test]
    fn outputs_never_follow_symlinks_and_respect_size_caps() {
        let scratch = tempfile::tempdir().expect("scratch");
        let host = tempfile::tempdir().expect("host");
        let secret = host.path().join("secret");
        fs::write(&secret, "host secret").expect("secret");
        fs::create_dir_all(scratch.path().join("results")).expect("results");
        fs::write(scratch.path().join("results/ok.txt"), "fine").expect("ok");
        fs::write(scratch.path().join("results/big.txt"), vec![b'a'; 100]).expect("big");
        std::os::unix::fs::symlink(&secret, scratch.path().join("results/link.txt")).expect("link");
        std::os::unix::fs::symlink(host.path(), scratch.path().join("escape")).expect("dir link");
        let outputs = [
            ("results/ok.txt", 10),
            ("results/big.txt", 10),
            ("results/link.txt", 100),
            ("escape/secret", 100),
            ("results/missing.txt", 100),
            ("results", 100),
        ]
        .map(|(path, max_bytes)| WorkerOutput {
            path: path.to_string(),
            max_bytes,
        });
        let destination = tempfile::tempdir().expect("destination");
        let records =
            collect_outputs(scratch.path(), &outputs, destination.path()).expect("collect");
        let states: Vec<&str> = records.iter().map(|record| record.state.as_str()).collect();
        assert_eq!(
            states,
            [
                "collected",
                "too-large",
                "refused",
                "refused",
                "missing",
                "refused"
            ]
        );
        assert_eq!(
            fs::read_to_string(destination.path().join("results/ok.txt")).expect("copied"),
            "fine"
        );
        assert!(!destination.path().join("results/link.txt").exists());
        assert!(!destination.path().join("escape").exists());
    }
}
