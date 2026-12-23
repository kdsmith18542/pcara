//! Normalization of Foundry `forge test --json` output and Rust `cargo test`
//! output, recorded externally or taken from a `cryptosec worker run` output
//! directory.
//!
//! This module parses recorded output data only. It never executes tests,
//! compilers, build scripts or repository code; tests that ran inside the
//! opt-in gVisor worker (ADR-0027) ran there, not here.

use std::collections::BTreeSet;

use pcara_export::{schema_errors, CRYPTOSEC_TEST_RESULTS_SCHEMA};
use pcara_semantic::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{cryptosec_producer, CryptoSecError, ProducerInfo};

/// Version written for Forge results recorded outside the worker (unchanged).
pub const TEST_RESULTS_SCHEMA_VERSION: &str = "1.0.0";
/// Version written for `cargo test` results and for results from a worker run.
pub const TEST_RESULTS_SCHEMA_VERSION_1_1: &str = "1.1.0";
/// Every test-results version this release reads.
pub const SUPPORTED_TEST_RESULTS_VERSIONS: [&str; 2] =
    [TEST_RESULTS_SCHEMA_VERSION, TEST_RESULTS_SCHEMA_VERSION_1_1];
pub const FORGE_TEST_JSON_FORMAT: &str = "forge-test-json";
pub const CARGO_TEST_OUTPUT_FORMAT: &str = "cargo-test-output";
pub const MAX_TEST_RESULTS_BYTES: usize = 16 * 1024 * 1024;
const MAX_LABEL_CHARS: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestResultTool {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestResultInput {
    pub format: String,
    pub file: String,
    pub sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestResultSummary {
    pub suites: u64,
    pub tests: u64,
    pub passed: u64,
    pub failed: u64,
    pub skipped: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestCaseResult {
    pub name: String,
    pub status: String,
    pub kind: String,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestSuiteResult {
    pub name: String,
    pub tests: Vec<TestCaseResult>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestResultsReport {
    pub schema_version: String,
    pub producer: ProducerInfo,
    pub tool: TestResultTool,
    pub input: TestResultInput,
    pub summary: TestResultSummary,
    pub suites: Vec<TestSuiteResult>,
    pub warnings: Vec<String>,
    pub limitations: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker: Option<TestResultWorker>,
}

/// Where results read from a worker run came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestResultWorker {
    /// SHA-256 of the run's canonical `worker-result.json` (the digest an
    /// audit records when that worker result is attached).
    pub worker_result_sha256: String,
    pub profile_digest: String,
    pub command_id: String,
    pub repository_tree_sha256: String,
    pub status: String,
}

#[derive(Debug, Clone)]
pub struct TestResultsProduct {
    pub report: TestResultsReport,
    pub json: String,
}

fn safe_input_basename(name: &str) -> String {
    let trimmed = name.trim().replace('\\', "/");
    let base = trimmed.rsplit('/').next().unwrap_or("");
    if base.is_empty() || base == "." || base == ".." {
        "forge-test.json".to_string()
    } else {
        base.to_string()
    }
}

fn valid_label(value: &str) -> bool {
    !value.is_empty()
        && value.chars().count() <= MAX_LABEL_CHARS
        && !value.chars().any(char::is_control)
}

fn normalize_status(value: &str, suite: &str, test: &str) -> Result<&'static str, CryptoSecError> {
    match value.trim().to_ascii_lowercase().as_str() {
        "success" => Ok("passed"),
        "failure" => Ok("failed"),
        "skipped" => Ok("skipped"),
        _ => Err(CryptoSecError::InvalidTestResults(format!(
            "suite '{suite}' test '{test}' has unsupported status {value:?}; expected Success, Failure or Skipped"
        ))),
    }
}

fn normalize_kind(value: Option<&str>, warnings: &mut BTreeSet<String>) -> String {
    let Some(value) = value else {
        return "unknown".to_string();
    };
    match value.trim().to_ascii_lowercase().as_str() {
        "unit" => "unit".to_string(),
        "fuzz" => "fuzz".to_string(),
        "invariant" => "invariant".to_string(),
        "fork" => "fork".to_string(),
        "unknown" | "" => "unknown".to_string(),
        other => {
            if other.len() <= 64 {
                warnings.insert(format!(
                    "cryptosec.test_results.unknown_kind: unsupported test kind {value:?} normalized as unknown"
                ));
            } else {
                warnings.insert(
                    "cryptosec.test_results.unknown_kind: unsupported test kind normalized as unknown"
                        .to_string(),
                );
            }
            "unknown".to_string()
        }
    }
}

/// Normalize externally recorded Foundry `forge test --json` output. The input
/// is parsed as data only; no tests or repository code are executed.
pub fn normalize_forge_test_results(
    file_name: &str,
    bytes: &[u8],
    tool_version: Option<&str>,
) -> Result<TestResultsProduct, CryptoSecError> {
    if bytes.len() > MAX_TEST_RESULTS_BYTES {
        return Err(CryptoSecError::InvalidTestResults(format!(
            "recorded test results exceed the maximum size of {MAX_TEST_RESULTS_BYTES} bytes"
        )));
    }
    let file = safe_input_basename(file_name);
    let value: Value = serde_json::from_slice(bytes).map_err(|error| {
        CryptoSecError::InvalidTestResults(format!(
            "recorded test results are not valid JSON: {error}"
        ))
    })?;
    let suites_object = value.as_object().ok_or_else(|| {
        CryptoSecError::InvalidTestResults(
            "forge test --json output must be a JSON object mapping suites to test results"
                .to_string(),
        )
    })?;
    let mut suites = Vec::new();
    let mut warnings = BTreeSet::new();
    let mut passed = 0u64;
    let mut failed = 0u64;
    let mut skipped = 0u64;
    let mut total_tests = 0u64;
    for (suite_name, suite_value) in suites_object {
        if !valid_label(suite_name) {
            return Err(CryptoSecError::InvalidTestResults(
                "suite name is empty, contains control characters or exceeds 512 characters"
                    .to_string(),
            ));
        }
        let suite_tests = suite_value.as_object().ok_or_else(|| {
            CryptoSecError::InvalidTestResults(format!(
                "suite '{suite_name}' must map test names to result objects"
            ))
        })?;
        let mut tests = Vec::new();
        for (test_name, test_value) in suite_tests {
            if !valid_label(test_name) {
                return Err(CryptoSecError::InvalidTestResults(format!(
                    "suite '{suite_name}' contains a test name that is empty, has control characters or exceeds 512 characters"
                )));
            }
            let test_object = test_value.as_object().ok_or_else(|| {
                CryptoSecError::InvalidTestResults(format!(
                    "suite '{suite_name}' test '{test_name}' must be a result object"
                ))
            })?;
            let status_raw = test_object
                .get("status")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    CryptoSecError::InvalidTestResults(format!(
                        "suite '{suite_name}' test '{test_name}' is missing string status"
                    ))
                })?;
            let status = normalize_status(status_raw, suite_name, test_name)?;
            match status {
                "passed" => passed += 1,
                "failed" => failed += 1,
                "skipped" => skipped += 1,
                _ => {}
            }
            total_tests += 1;
            let kind = normalize_kind(
                test_object.get("kind").and_then(Value::as_str),
                &mut warnings,
            );
            let reason = test_object
                .get("reason")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|reason| !reason.is_empty())
                .map(str::to_string);
            tests.push(TestCaseResult {
                name: test_name.clone(),
                status: status.to_string(),
                kind,
                reason,
            });
        }
        tests.sort_by(|left, right| left.name.cmp(&right.name));
        suites.push(TestSuiteResult {
            name: suite_name.clone(),
            tests,
        });
    }
    suites.sort_by(|left, right| left.name.cmp(&right.name));
    let tool_version = tool_version
        .map(str::trim)
        .filter(|version| !version.is_empty())
        .unwrap_or("unknown")
        .to_string();
    if tool_version == "unknown" {
        warnings.insert(
            "cryptosec.test_results.unknown_tool_version: Forge version was not supplied; record it with --forge-version."
                .to_string(),
        );
    }
    if suites.is_empty() {
        warnings.insert(
            "cryptosec.test_results.no_suites: the recorded input contained no test suites."
                .to_string(),
        );
    }
    let report = TestResultsReport {
        schema_version: TEST_RESULTS_SCHEMA_VERSION.to_string(),
        producer: cryptosec_producer(),
        tool: TestResultTool {
            name: "forge".to_string(),
            version: tool_version,
        },
        input: TestResultInput {
            format: FORGE_TEST_JSON_FORMAT.to_string(),
            file,
            sha256: sha256_hex(bytes),
        },
        summary: TestResultSummary {
            suites: suites.len() as u64,
            tests: total_tests,
            passed,
            failed,
            skipped,
        },
        suites,
        warnings: warnings.into_iter().collect(),
        limitations: vec![
            "These are recorded test results from externally produced input only; CryptoSec did not execute tests or repository code and does not verify that the output matches the current source tree."
                .to_string(),
            "Recorded test successes/failures are review inputs, not proof of exploitability or absence of vulnerabilities."
                .to_string(),
        ],
        worker: None,
    };
    finish_report(report)
}

fn finish_report(report: TestResultsReport) -> Result<TestResultsProduct, CryptoSecError> {
    let report_value = serde_json::to_value(&report)
        .map_err(|error| CryptoSecError::InvalidTestResults(error.to_string()))?;
    let errors = schema_errors(CRYPTOSEC_TEST_RESULTS_SCHEMA, &report_value)?;
    if !errors.is_empty() {
        return Err(CryptoSecError::InvalidTestResults(errors.join("; ")));
    }
    let json = format!(
        "{}\n",
        serde_json::to_string_pretty(&report)
            .map_err(|error| CryptoSecError::InvalidTestResults(error.to_string()))?
    );
    Ok(TestResultsProduct { report, json })
}

/// Normalize Rust `cargo test` output. `stdout` holds libtest's lines
/// (`running N tests`, `test NAME ... ok`, `test result: ...`); `stderr`, when
/// given, holds cargo's `Running ...` and `Doc-tests ...` lines, which name
/// each test binary. The input is parsed as data only.
pub fn normalize_cargo_test_output(
    file_name: &str,
    stdout: &[u8],
    stderr: Option<&[u8]>,
    tool_version: Option<&str>,
) -> Result<TestResultsProduct, CryptoSecError> {
    if stdout.len() > MAX_TEST_RESULTS_BYTES {
        return Err(CryptoSecError::InvalidTestResults(format!(
            "recorded test output exceeds the maximum size of {MAX_TEST_RESULTS_BYTES} bytes"
        )));
    }
    let text = String::from_utf8_lossy(stdout);
    let mut warnings = BTreeSet::new();
    let mut blocks: Vec<LibtestBlock> = Vec::new();
    for line in text.lines() {
        let line = line.trim_end();
        if line.starts_with("running ") && (line.ends_with(" test") || line.ends_with(" tests")) {
            blocks.push((Vec::new(), None));
            continue;
        }
        let Some((tests, totals)) = blocks.last_mut() else {
            continue;
        };
        if let Some(rest) = line.strip_prefix("test result: ") {
            *totals = parse_libtest_totals(rest);
            continue;
        }
        let Some(rest) = line.strip_prefix("test ") else {
            continue;
        };
        let Some((name, outcome)) = rest.rsplit_once(" ... ") else {
            continue;
        };
        let (status, reason) = match outcome.trim() {
            "ok" => ("passed", None),
            "FAILED" => ("failed", None),
            "ignored" => ("skipped", Some("ignored".to_string())),
            other if other.starts_with("ignored, ") => (
                "skipped",
                Some(other.trim_start_matches("ignored, ").trim().to_string()),
            ),
            other if other.starts_with("bench:") => continue,
            _ => continue,
        };
        let name = name.trim();
        if !valid_label(name) {
            warnings.insert(
                "cryptosec.test_results.invalid_name: a test with an empty, control-character or over-long name was left out"
                    .to_string(),
            );
            continue;
        }
        let reason = reason.filter(|reason| valid_label(reason));
        tests.push(TestCaseResult {
            name: name.to_string(),
            status: status.to_string(),
            kind: "unit".to_string(),
            reason,
        });
    }
    let labels = stderr
        .map(|stderr| cargo_binary_labels(&String::from_utf8_lossy(stderr)))
        .unwrap_or_default();
    // Edition-2024 crates print two doc-test blocks (merged, then standalone)
    // under one `Doc-tests` line; when every doc-test line has two blocks the
    // names still line up.
    let doc_labels = labels
        .iter()
        .filter(|label| label.ends_with(": doc-tests"))
        .count();
    let labels: Vec<String> = if blocks.len() == labels.len() + doc_labels && doc_labels > 0 {
        labels
            .into_iter()
            .flat_map(|label| {
                if label.ends_with(": doc-tests") {
                    vec![format!("{label} (merged)"), format!("{label} (standalone)")]
                } else {
                    vec![label]
                }
            })
            .collect()
    } else {
        labels
    };
    let named = labels.len() == blocks.len();
    if !named && stderr.is_some() {
        warnings.insert(
            "cryptosec.test_results.unnamed_binaries: cargo's Running lines did not match the test binaries in stdout, so binaries are numbered"
                .to_string(),
        );
    }
    let mut suites = Vec::new();
    let mut used = BTreeSet::new();
    let (mut passed, mut failed, mut skipped, mut total_tests) = (0u64, 0u64, 0u64, 0u64);
    for (index, (tests, totals)) in blocks.into_iter().enumerate() {
        let block_passed = tests.iter().filter(|test| test.status == "passed").count() as u64;
        let block_failed = tests.iter().filter(|test| test.status == "failed").count() as u64;
        let block_skipped = tests.iter().filter(|test| test.status == "skipped").count() as u64;
        match totals {
            Some(totals) if totals != (block_passed, block_failed, block_skipped) => {
                warnings.insert(format!(
                    "cryptosec.test_results.count_mismatch: test binary {} reported {} passed, {} failed and {} ignored, but {} passed, {} failed and {} skipped tests were read",
                    index + 1, totals.0, totals.1, totals.2, block_passed, block_failed, block_skipped
                ));
            }
            None => {
                warnings.insert(format!(
                    "cryptosec.test_results.no_result_line: test binary {} has no `test result:` line, so its output may be incomplete",
                    index + 1
                ));
            }
            _ => {}
        }
        passed += block_passed;
        failed += block_failed;
        skipped += block_skipped;
        total_tests += tests.len() as u64;
        let base = if named {
            labels[index].clone()
        } else {
            format!("test binary {}", index + 1)
        };
        let mut name = base.clone();
        let mut counter = 2;
        while !used.insert(name.clone()) {
            name = format!("{base} #{counter}");
            counter += 1;
        }
        suites.push(TestSuiteResult { name, tests });
    }
    let tool_version = tool_version
        .map(str::trim)
        .filter(|version| !version.is_empty())
        .unwrap_or("unknown")
        .to_string();
    if tool_version == "unknown" {
        warnings.insert(
            "cryptosec.test_results.unknown_tool_version: cargo version was not supplied; record it with --tool-version."
                .to_string(),
        );
    }
    if suites.is_empty() {
        warnings.insert(
            "cryptosec.test_results.no_suites: the recorded input contained no test binaries."
                .to_string(),
        );
    }
    let report = TestResultsReport {
        schema_version: TEST_RESULTS_SCHEMA_VERSION_1_1.to_string(),
        producer: cryptosec_producer(),
        tool: TestResultTool {
            name: "cargo-test".to_string(),
            version: tool_version,
        },
        input: TestResultInput {
            format: CARGO_TEST_OUTPUT_FORMAT.to_string(),
            file: safe_input_basename(file_name),
            sha256: sha256_hex(stdout),
        },
        summary: TestResultSummary {
            suites: suites.len() as u64,
            tests: total_tests,
            passed,
            failed,
            skipped,
        },
        suites,
        warnings: warnings.into_iter().collect(),
        limitations: vec![
            "These are recorded test results from externally produced input only; CryptoSec did not execute tests or repository code and does not verify that the output matches the current source tree."
                .to_string(),
            "Recorded test successes/failures are review inputs, not proof of exploitability or absence of vulnerabilities."
                .to_string(),
        ],
        worker: None,
    };
    finish_report(report)
}

/// One test binary's tests and its `test result:` totals (passed, failed, ignored).
type LibtestBlock = (Vec<TestCaseResult>, Option<(u64, u64, u64)>);

/// `N passed; M failed; K ignored; ...` from a libtest `test result:` line.
fn parse_libtest_totals(rest: &str) -> Option<(u64, u64, u64)> {
    let mut passed = None;
    let mut failed = None;
    let mut ignored = None;
    for part in rest.split(';') {
        let part = part
            .trim()
            .trim_start_matches("ok. ")
            .trim_start_matches("FAILED. ");
        let mut words = part.split_whitespace();
        let (Some(count), Some(label)) = (words.next(), words.next()) else {
            continue;
        };
        let Ok(count) = count.parse::<u64>() else {
            continue;
        };
        match label {
            "passed" => passed = Some(count),
            "failed" => failed = Some(count),
            "ignored" => ignored = Some(count),
            _ => {}
        }
    }
    Some((passed?, failed?, ignored?))
}

/// One label per test binary from cargo's stderr, in order.
fn cargo_binary_labels(stderr: &str) -> Vec<String> {
    let mut labels = Vec::new();
    for line in stderr.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("Running ") {
            let (target, binary) = match rest.rsplit_once(" (") {
                Some((target, path)) => {
                    let file = path
                        .trim_end_matches(')')
                        .rsplit(['/', '\\'])
                        .next()
                        .unwrap_or("");
                    let stem = file.split('.').next().unwrap_or(file);
                    let crate_name = match stem.rsplit_once('-') {
                        Some((name, hash)) if hash.chars().all(|c| c.is_ascii_hexdigit()) => name,
                        _ => stem,
                    };
                    (target.trim(), crate_name.to_string())
                }
                None => (rest.trim(), String::new()),
            };
            labels.push(if binary.is_empty() {
                target.to_string()
            } else {
                format!("{binary}: {target}")
            });
        } else if let Some(crate_name) = line.strip_prefix("Doc-tests ") {
            labels.push(format!("{}: doc-tests", crate_name.trim()));
        }
    }
    labels
}

/// Which stream of a worker run holds the test output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkerTestFormat {
    /// `cargo test`: libtest lines on stdout, binary names on stderr.
    CargoTest,
    /// `forge test --json` on stdout.
    ForgeJson,
}

/// Read the test output of a `cryptosec worker run` output directory and
/// normalize it. Checks `worker-result.json` against its schema, and stdout
/// and stderr against the digests it records; refuses truncated output,
/// since tests past the cap would be missing.
pub fn test_results_from_worker(
    worker_dir: &std::path::Path,
    format: WorkerTestFormat,
    tool_version: Option<&str>,
) -> Result<TestResultsProduct, CryptoSecError> {
    let read = |name: &str| -> Result<Vec<u8>, CryptoSecError> {
        let path = worker_dir.join(name);
        let metadata = std::fs::metadata(&path).map_err(|error| crate::io_error(&path, error))?;
        if metadata.len() > MAX_TEST_RESULTS_BYTES as u64 {
            return Err(CryptoSecError::InvalidTestResults(format!(
                "{name} exceeds the maximum size of {MAX_TEST_RESULTS_BYTES} bytes"
            )));
        }
        std::fs::read(&path).map_err(|error| crate::io_error(&path, error))
    };
    let result_bytes = read("worker-result.json")?;
    let sidecar = crate::sidecars::parse_worker_result_sidecar(&result_bytes, None)?;
    let result = crate::worker_run::load_worker_result(&result_bytes)?;
    let stdout = read("stdout.log")?;
    let stderr = read("stderr.log")?;
    for (name, bytes, record) in [
        ("stdout.log", &stdout, &result.stdout),
        ("stderr.log", &stderr, &result.stderr),
    ] {
        if sha256_hex(bytes) != record.sha256 || bytes.len() as u64 != record.bytes_kept {
            return Err(CryptoSecError::InvalidTestResults(format!(
                "{name} does not match the digest recorded in worker-result.json"
            )));
        }
    }
    if result.stdout.truncated {
        return Err(CryptoSecError::InvalidTestResults(
            "the worker run's stdout was truncated at the profile limit, so some test results are missing; raise stdout_bytes and run again"
                .to_string(),
        ));
    }
    let mut product = match format {
        WorkerTestFormat::CargoTest => {
            normalize_cargo_test_output("stdout.log", &stdout, Some(&stderr), tool_version)?
        }
        WorkerTestFormat::ForgeJson => {
            normalize_forge_test_results("stdout.log", &stdout, tool_version)?
        }
    };
    let report = &mut product.report;
    report.schema_version = TEST_RESULTS_SCHEMA_VERSION_1_1.to_string();
    report.worker = Some(TestResultWorker {
        worker_result_sha256: sidecar.info.sha256,
        profile_digest: result.profile_digest,
        command_id: result.command_id,
        repository_tree_sha256: result.repository_tree_sha256,
        status: sidecar.info.status,
    });
    report.limitations = vec![
        "These test results come from a command that ran inside the opt-in gVisor worker (ADR-0027) with no network, read-only inputs and the profile's limits; worker.worker_result_sha256 names that run's worker-result.json."
            .to_string(),
        "Test successes/failures are review inputs, not proof of exploitability or absence of vulnerabilities."
            .to_string(),
    ];
    if result.stderr.truncated {
        report.warnings.push(
            "cryptosec.test_results.stderr_truncated: the worker run's stderr was truncated, so test binary names may be missing"
                .to_string(),
        );
        report.warnings.sort();
    }
    finish_report(product.report)
}

#[cfg(test)]
mod cargo_tests {
    use super::*;

    const STDOUT: &str = "\nrunning 3 tests\ntest a::one ... ok\ntest a::two ... FAILED\ntest a::three ... ignored, needs network\n\nfailures:\n\ntest result: FAILED. 1 passed; 1 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s\n\n\nrunning 1 test\ntest src/lib.rs - Wallet (line 10) ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.20s\n\n";
    const STDERR: &str = "   Compiling bdk_wallet v3.2.0\n    Finished `test` profile\n     Running unittests src/lib.rs (target/x86_64-unknown-linux-gnu/debug/deps/bdk_wallet-0123abcd)\n   Doc-tests bdk_wallet\n";

    #[test]
    fn cargo_test_output_is_read_with_binary_names() {
        let product = normalize_cargo_test_output(
            "out.log",
            STDOUT.as_bytes(),
            Some(STDERR.as_bytes()),
            Some("1.96.0"),
        )
        .expect("normalizes");
        let report = &product.report;
        assert_eq!(report.schema_version, "1.1.0");
        assert_eq!(report.tool.name, "cargo-test");
        assert_eq!(report.input.format, "cargo-test-output");
        assert_eq!(
            (
                report.summary.suites,
                report.summary.tests,
                report.summary.passed,
                report.summary.failed,
                report.summary.skipped
            ),
            (2, 4, 2, 1, 1)
        );
        assert_eq!(report.suites[0].name, "bdk_wallet: unittests src/lib.rs");
        assert_eq!(report.suites[1].name, "bdk_wallet: doc-tests");
        assert_eq!(
            report.suites[0].tests[2].reason.as_deref(),
            Some("needs network")
        );
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);

        // Two doc-test blocks under one Doc-tests line (edition 2024).
        let two_doc_blocks = format!(
            "{STDOUT}running 2 tests\ntest src/lib.rs - Other (line 3) ... ok\ntest src/lib.rs - More (line 9) ... ok\n\ntest result: ok. 2 passed; 0 failed; 0 ignored; 0 measured\n"
        );
        let product = normalize_cargo_test_output(
            "out.log",
            two_doc_blocks.as_bytes(),
            Some(STDERR.as_bytes()),
            Some("1.96.0"),
        )
        .expect("normalizes");
        let names: Vec<&str> = product
            .report
            .suites
            .iter()
            .map(|suite| suite.name.as_str())
            .collect();
        assert_eq!(
            names,
            [
                "bdk_wallet: unittests src/lib.rs",
                "bdk_wallet: doc-tests (merged)",
                "bdk_wallet: doc-tests (standalone)"
            ]
        );
    }

    #[test]
    fn mismatched_counts_and_missing_names_are_warned_about() {
        let truncated = "running 2 tests\ntest a ... ok\n";
        let product = normalize_cargo_test_output("out.log", truncated.as_bytes(), Some(b""), None)
            .expect("normalizes");
        let warnings = product.report.warnings.join("\n");
        assert!(warnings.contains("no_result_line"), "{warnings}");
        assert!(warnings.contains("unnamed_binaries"), "{warnings}");
        assert!(warnings.contains("unknown_tool_version"), "{warnings}");
        assert_eq!(product.report.suites[0].name, "test binary 1");
        let lying = "running 1 test\ntest a ... ok\ntest result: ok. 5 passed; 0 failed; 0 ignored; 0 measured\n";
        let product = normalize_cargo_test_output("out.log", lying.as_bytes(), None, Some("1"))
            .expect("normalizes");
        assert!(product
            .report
            .warnings
            .iter()
            .any(|w| w.contains("count_mismatch")));
    }
}
