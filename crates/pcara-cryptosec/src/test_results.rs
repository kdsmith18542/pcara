//! Normalization of externally recorded Foundry `forge test --json` output.
//!
//! This module parses recorded output data only. It never executes tests,
//! compilers, build scripts or repository code.

use std::collections::BTreeSet;

use pcara_export::{schema_errors, CRYPTOSEC_TEST_RESULTS_SCHEMA};
use pcara_semantic::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{cryptosec_producer, CryptoSecError, ProducerInfo};

pub const TEST_RESULTS_SCHEMA_VERSION: &str = "1.0.0";
pub const FORGE_TEST_JSON_FORMAT: &str = "forge-test-json";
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
    };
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
