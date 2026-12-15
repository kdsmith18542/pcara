//! Versioned external-process extension protocol for PCARA (Phase 3).
//!
//! Manifests and wire messages are validated against the published JSON
//! Schemas before use. The process adapter runs a manifest entrypoint without a
//! shell, with a cleared environment, a per-run working directory, bounded
//! stdin/stdout/stderr, a wall-time limit and cooperative cancellation.

use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use pcara_export::{
    schema_errors, EXTENSION_MANIFEST_SCHEMA, EXTENSION_PROTOCOL_SCHEMA, FINDING_SCHEMA,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

pub const SUPPORTED_PROTOCOL_VERSION: &str = "1";
pub const SUPPORTED_MANIFEST_VERSION: &str = "1.0";
const LIMIT_NONE: u8 = 0;
const LIMIT_STDOUT: u8 = 1;
const LIMIT_STDERR: u8 = 2;

#[derive(Debug, Error)]
pub enum ExtensionError {
    #[error("manifest validation failed: {0}")]
    InvalidManifest(String),
    #[error("manifest policy rejected: {0}")]
    ManifestPolicy(String),
    #[error("invalid extension request: {0}")]
    InvalidRequest(String),
    #[error("invalid extension response: {0}")]
    InvalidResponse(String),
    #[error("unsupported protocol version '{found}'; supported major version is '{SUPPORTED_PROTOCOL_VERSION}'")]
    UnsupportedProtocolVersion { found: String },
    #[error("extension request targets '{actual}', manifest is '{expected}'")]
    ExtensionIdMismatch { actual: String, expected: String },
    #[error("extension process could not start: {0}")]
    Spawn(String),
    #[error("extension process timed out after {seconds:.3}s")]
    Timeout { seconds: f64 },
    #[error("extension execution was cancelled")]
    Cancelled,
    #[error("{stream} exceeded output limit of {limit_bytes} bytes")]
    OutputLimitExceeded {
        stream: &'static str,
        limit_bytes: usize,
    },
    #[error("extension process exited with status {exit_code:?}: {stderr}")]
    ProcessFailed {
        exit_code: Option<i32>,
        stderr: String,
    },
    #[error("malformed extension output: {0}")]
    MalformedOutput(String),
    #[error("extension reported status '{status}': {message}")]
    ReportedFailure {
        status: ResponseStatus,
        message: String,
    },
    #[error("I/O error: {0}")]
    Io(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionManifest {
    pub manifest_version: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub publisher: String,
    pub description: String,
    pub entrypoint: Vec<String>,
    pub category: String,
    pub protocol_versions: Vec<String>,
    pub pcara_api_range: String,
    pub input_capabilities: Vec<String>,
    pub output_capabilities: Vec<String>,
    pub permissions: ExtensionPermissions,
    pub license: String,
    pub source_url: String,
    pub integrity: ExtensionIntegrity,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionPermissions {
    pub network: String,
    pub filesystem: String,
    pub execute_repository_code: bool,
    pub write_repository: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionIntegrity {
    pub sha256: String,
}

impl ExtensionManifest {
    pub fn integrity_matches(&self, sha256_hex: &str) -> bool {
        self.integrity.sha256.eq_ignore_ascii_case(sha256_hex)
    }
}

/// Validate a manifest against the published schema and Tier-B policy.
pub fn validate_manifest_value(value: &Value) -> Result<ExtensionManifest, ExtensionError> {
    let errors = schema_errors(EXTENSION_MANIFEST_SCHEMA, value)
        .map_err(|error| ExtensionError::InvalidManifest(error.to_string()))?;
    if !errors.is_empty() {
        return Err(ExtensionError::InvalidManifest(errors.join("; ")));
    }
    let manifest: ExtensionManifest = serde_json::from_value(value.clone())
        .map_err(|error| ExtensionError::InvalidManifest(error.to_string()))?;
    if manifest.manifest_version != SUPPORTED_MANIFEST_VERSION {
        return Err(ExtensionError::UnsupportedProtocolVersion {
            found: format!("manifest {}", manifest.manifest_version),
        });
    }
    if !manifest
        .protocol_versions
        .iter()
        .any(|version| version == SUPPORTED_PROTOCOL_VERSION)
    {
        let found = manifest.protocol_versions.join(",");
        return Err(ExtensionError::UnsupportedProtocolVersion { found });
    }
    if manifest.permissions.execute_repository_code {
        return Err(ExtensionError::ManifestPolicy(
            "Tier-B external process extensions cannot execute repository code".to_string(),
        ));
    }
    if manifest.permissions.write_repository {
        return Err(ExtensionError::ManifestPolicy(
            "external process extensions cannot write the repository".to_string(),
        ));
    }
    if manifest.permissions.network != "none" {
        return Err(ExtensionError::ManifestPolicy(
            "network access must be 'none' for external process extensions".to_string(),
        ));
    }
    if manifest.permissions.filesystem != "input-artifacts-only" {
        return Err(ExtensionError::ManifestPolicy(
            "filesystem access must be 'input-artifacts-only' for external process extensions"
                .to_string(),
        ));
    }
    if manifest
        .entrypoint
        .first()
        .is_none_or(|program| program.is_empty())
    {
        return Err(ExtensionError::InvalidManifest(
            "entrypoint must contain a program".to_string(),
        ));
    }
    Ok(manifest)
}

pub fn load_manifest(path: &Path) -> Result<ExtensionManifest, ExtensionError> {
    let bytes = fs::read(path).map_err(|error| ExtensionError::Io(error.to_string()))?;
    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|error| ExtensionError::InvalidManifest(error.to_string()))?;
    validate_manifest_value(&value)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionRequest {
    pub protocol_version: String,
    pub request_id: String,
    pub extension_id: String,
    pub operation: String,
    pub snapshot_id: String,
    pub input: RequestInput,
    pub limits: RequestLimits,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestInput {
    pub artifact_refs: Vec<String>,
    pub graph_ref: String,
    pub scope: RequestScope,
    pub configuration: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestScope {
    pub paths: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestLimits {
    pub wall_time_seconds: u64,
    pub memory_mb: u64,
    pub max_output_bytes: u64,
}

pub fn validate_request_value(value: &Value) -> Result<ExtensionRequest, ExtensionError> {
    let errors = schema_errors(EXTENSION_PROTOCOL_SCHEMA, value)
        .map_err(|error| ExtensionError::InvalidRequest(error.to_string()))?;
    if !errors.is_empty() {
        return Err(ExtensionError::InvalidRequest(errors.join("; ")));
    }
    let request: ExtensionRequest = serde_json::from_value(value.clone())
        .map_err(|error| ExtensionError::InvalidRequest(error.to_string()))?;
    if request.protocol_version != SUPPORTED_PROTOCOL_VERSION {
        return Err(ExtensionError::UnsupportedProtocolVersion {
            found: request.protocol_version,
        });
    }
    Ok(request)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseStatus {
    Completed,
    Partial,
    Unsupported,
    Failed,
    Cancelled,
    TimedOut,
}

impl ResponseStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Completed => "completed",
            Self::Partial => "partial",
            Self::Unsupported => "unsupported",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::TimedOut => "timed_out",
        }
    }
}

impl std::fmt::Display for ResponseStatus {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionIdentity {
    pub id: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseCompleteness {
    pub complete: bool,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionResponse {
    pub protocol_version: String,
    pub request_id: String,
    pub status: ResponseStatus,
    pub extension: ExtensionIdentity,
    pub facts: Vec<Value>,
    pub graph_nodes: Vec<Value>,
    pub graph_edges: Vec<Value>,
    pub findings: Vec<Value>,
    pub diagnostics: Vec<Value>,
    pub artifacts: Vec<Value>,
    pub completeness: ResponseCompleteness,
    #[serde(default)]
    pub error: Option<String>,
}

pub fn validate_response_value(
    value: &Value,
    expected_request_id: Option<&str>,
    expected_snapshot_id: Option<&str>,
    expected_extension: Option<(&str, &str)>,
) -> Result<ExtensionResponse, ExtensionError> {
    let errors = schema_errors(EXTENSION_PROTOCOL_SCHEMA, value)
        .map_err(|error| ExtensionError::InvalidResponse(error.to_string()))?;
    if !errors.is_empty() {
        return Err(ExtensionError::InvalidResponse(errors.join("; ")));
    }
    let response: ExtensionResponse = serde_json::from_value(value.clone())
        .map_err(|error| ExtensionError::InvalidResponse(error.to_string()))?;
    if response.protocol_version != SUPPORTED_PROTOCOL_VERSION {
        return Err(ExtensionError::UnsupportedProtocolVersion {
            found: response.protocol_version,
        });
    }
    if let Some(expected) = expected_request_id {
        if response.request_id != expected {
            return Err(ExtensionError::InvalidResponse(format!(
                "response request_id '{}' does not match request '{}'",
                response.request_id, expected
            )));
        }
    }
    if let Some((id, version)) = expected_extension {
        if response.extension.id != id || response.extension.version != version {
            return Err(ExtensionError::InvalidResponse(format!(
                "response extension {}@{} does not match manifest {}@{}",
                response.extension.id, response.extension.version, id, version
            )));
        }
    }
    for (index, finding) in response.findings.iter().enumerate() {
        let finding_errors = schema_errors(FINDING_SCHEMA, finding)
            .map_err(|error| ExtensionError::InvalidResponse(error.to_string()))?;
        if !finding_errors.is_empty() {
            return Err(ExtensionError::InvalidResponse(format!(
                "findings[{index}] violates finding schema: {}",
                finding_errors.join("; ")
            )));
        }
        if let Some(snapshot_id) = expected_snapshot_id {
            if finding.get("snapshot_id").and_then(Value::as_str) != Some(snapshot_id) {
                return Err(ExtensionError::InvalidResponse(format!(
                    "findings[{index}] snapshot_id does not match request snapshot '{snapshot_id}'"
                )));
            }
        }
    }
    Ok(response)
}

#[derive(Debug, Clone)]
pub struct AdapterConfig {
    pub max_timeout: Duration,
    pub max_output_bytes: usize,
    pub max_stderr_bytes: usize,
    pub poll_interval: Duration,
}

impl Default for AdapterConfig {
    fn default() -> Self {
        Self {
            max_timeout: Duration::from_secs(60),
            max_output_bytes: 10 * 1024 * 1024,
            max_stderr_bytes: 1024 * 1024,
            poll_interval: Duration::from_millis(10),
        }
    }
}

#[derive(Debug, Clone)]
pub struct AdapterOutput {
    pub response: ExtensionResponse,
    pub stderr: String,
}

#[derive(Debug, Clone)]
pub struct ProcessAdapter {
    manifest: ExtensionManifest,
    config: AdapterConfig,
}

impl ProcessAdapter {
    pub fn new(manifest: ExtensionManifest, config: AdapterConfig) -> Self {
        Self { manifest, config }
    }

    pub fn from_manifest_value(
        value: &Value,
        config: AdapterConfig,
    ) -> Result<Self, ExtensionError> {
        Ok(Self::new(validate_manifest_value(value)?, config))
    }

    pub fn manifest(&self) -> &ExtensionManifest {
        &self.manifest
    }

    pub fn run(&self, request: &ExtensionRequest) -> Result<ExtensionResponse, ExtensionError> {
        self.run_detailed(request, None)
            .map(|output| output.response)
    }

    pub fn run_with_cancel(
        &self,
        request: &ExtensionRequest,
        cancel: &AtomicBool,
    ) -> Result<ExtensionResponse, ExtensionError> {
        self.run_detailed(request, Some(cancel))
            .map(|output| output.response)
    }

    pub fn run_detailed(
        &self,
        request: &ExtensionRequest,
        cancel: Option<&AtomicBool>,
    ) -> Result<AdapterOutput, ExtensionError> {
        if request.protocol_version != SUPPORTED_PROTOCOL_VERSION {
            return Err(ExtensionError::UnsupportedProtocolVersion {
                found: request.protocol_version.clone(),
            });
        }
        if request.extension_id != self.manifest.id {
            return Err(ExtensionError::ExtensionIdMismatch {
                actual: request.extension_id.clone(),
                expected: self.manifest.id.clone(),
            });
        }
        let request_bytes =
            serde_json::to_vec(request).map_err(|error| ExtensionError::Io(error.to_string()))?;
        let workdir = tempfile::tempdir().map_err(|error| ExtensionError::Io(error.to_string()))?;
        let program = self.manifest.entrypoint.first().ok_or_else(|| {
            ExtensionError::InvalidManifest("entrypoint must contain a program".to_string())
        })?;
        let mut command = Command::new(program);
        command.args(self.manifest.entrypoint.iter().skip(1));
        command
            .current_dir(workdir.path())
            .env_clear()
            .env(
                "PATH",
                std::env::var("PATH")
                    .unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".to_string()),
            )
            .env("HOME", workdir.path())
            .env("TMPDIR", workdir.path())
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .env("PYTHONDONTWRITEBYTECODE", "1")
            .env("PCARA_PROTOCOL_VERSION", SUPPORTED_PROTOCOL_VERSION)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command
            .spawn()
            .map_err(|error| ExtensionError::Spawn(error.to_string()))?;

        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| ExtensionError::Spawn("child stdin pipe unavailable".to_string()))?;
        let writer = thread::spawn(move || {
            let _ = stdin.write_all(&request_bytes);
            let _ = stdin.flush();
        });
        let limit_flag = Arc::new(AtomicU8::new(LIMIT_NONE));
        let output_limit = self
            .config
            .max_output_bytes
            .min(usize::try_from(request.limits.max_output_bytes).unwrap_or(usize::MAX))
            .max(1);
        let stderr_limit = self.config.max_stderr_bytes.max(1);
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| ExtensionError::Spawn("child stdout pipe unavailable".to_string()))?;
        let stderr = child
            .stderr
            .take()
            .ok_or_else(|| ExtensionError::Spawn("child stderr pipe unavailable".to_string()))?;
        let stdout_reader =
            spawn_limited_reader(stdout, output_limit, LIMIT_STDOUT, Arc::clone(&limit_flag));
        let stderr_reader =
            spawn_limited_reader(stderr, stderr_limit, LIMIT_STDERR, Arc::clone(&limit_flag));

        let timeout = self
            .config
            .max_timeout
            .min(Duration::from_secs(request.limits.wall_time_seconds.max(1)));
        let started = Instant::now();
        let exit_status = loop {
            match child.try_wait() {
                Ok(Some(finished)) => {
                    break finished;
                }
                Ok(None) => {}
                Err(error) => {
                    terminate(&mut child);
                    let _ = writer.join();
                    let _ = stdout_reader.join();
                    let _ = stderr_reader.join();
                    return Err(ExtensionError::Io(error.to_string()));
                }
            }
            if cancel.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                terminate(&mut child);
                let _ = writer.join();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(ExtensionError::Cancelled);
            }
            match limit_flag.load(Ordering::SeqCst) {
                LIMIT_STDOUT => {
                    terminate(&mut child);
                    let _ = writer.join();
                    let _ = stdout_reader.join();
                    let _ = stderr_reader.join();
                    return Err(ExtensionError::OutputLimitExceeded {
                        stream: "stdout",
                        limit_bytes: output_limit,
                    });
                }
                LIMIT_STDERR => {
                    terminate(&mut child);
                    let _ = writer.join();
                    let _ = stdout_reader.join();
                    let _ = stderr_reader.join();
                    return Err(ExtensionError::OutputLimitExceeded {
                        stream: "stderr",
                        limit_bytes: stderr_limit,
                    });
                }
                _ => {}
            }
            if started.elapsed() >= timeout {
                terminate(&mut child);
                let _ = writer.join();
                let _ = stdout_reader.join();
                let _ = stderr_reader.join();
                return Err(ExtensionError::Timeout {
                    seconds: timeout.as_secs_f64(),
                });
            }
            thread::sleep(self.config.poll_interval.max(Duration::from_millis(1)));
        };
        let _ = writer.join();
        let stdout = stdout_reader.join().unwrap_or_default();
        let stderr = stderr_reader.join().unwrap_or_default();
        match limit_flag.load(Ordering::SeqCst) {
            LIMIT_STDOUT => {
                return Err(ExtensionError::OutputLimitExceeded {
                    stream: "stdout",
                    limit_bytes: output_limit,
                });
            }
            LIMIT_STDERR => {
                return Err(ExtensionError::OutputLimitExceeded {
                    stream: "stderr",
                    limit_bytes: stderr_limit,
                });
            }
            _ => {}
        }
        let stderr_text = String::from_utf8_lossy(&stderr).trim().to_string();
        if !exit_status.success() {
            return Err(ExtensionError::ProcessFailed {
                exit_code: exit_status.code(),
                stderr: truncate_text(&stderr_text, 2048),
            });
        }
        if stdout.is_empty() {
            return Err(ExtensionError::MalformedOutput(
                "extension produced empty stdout".to_string(),
            ));
        }
        let value: Value = serde_json::from_slice(&stdout).map_err(|error| {
            ExtensionError::MalformedOutput(format!("stdout is not valid JSON: {error}"))
        })?;
        let response = validate_response_value(
            &value,
            Some(&request.request_id),
            Some(&request.snapshot_id),
            Some((&self.manifest.id, &self.manifest.version)),
        )?;
        match response.status {
            ResponseStatus::Completed | ResponseStatus::Partial => Ok(AdapterOutput {
                response,
                stderr: truncate_text(&stderr_text, 4096),
            }),
            status => {
                let message = response
                    .error
                    .clone()
                    .or_else(|| {
                        response
                            .diagnostics
                            .first()
                            .and_then(|diagnostic| diagnostic.get("message"))
                            .and_then(Value::as_str)
                            .map(str::to_string)
                    })
                    .unwrap_or_else(|| format!("extension reported status {status}"));
                Err(ExtensionError::ReportedFailure { status, message })
            }
        }
    }
}

fn terminate(child: &mut Child) {
    let _ = child.kill();
    let _ = child.wait();
}

fn spawn_limited_reader<R: Read + Send + 'static>(
    mut reader: R,
    limit: usize,
    limit_code: u8,
    limit_flag: Arc<AtomicU8>,
) -> thread::JoinHandle<Vec<u8>> {
    thread::spawn(move || {
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match reader.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => {
                    if buffer.len().saturating_add(read) > limit {
                        limit_flag.store(limit_code, Ordering::SeqCst);
                        break;
                    }
                    buffer.extend_from_slice(&chunk[..read]);
                }
                Err(_) => break,
            }
        }
        buffer
    })
}

fn truncate_text(value: &str, max_chars: usize) -> String {
    if value.chars().count() <= max_chars {
        value.to_string()
    } else {
        let mut truncated: String = value.chars().take(max_chars).collect();
        truncated.push_str("...[truncated]");
        truncated
    }
}
