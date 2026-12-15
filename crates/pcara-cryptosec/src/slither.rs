//! Slither JSON result normalization for the CryptoSec EVM static-audit module.
//!
//! This reads recorded Slither JSON output only; it does not execute Slither
//! or repository build/compiler hooks. Paths are mapped to safe
//! repository-relative POSIX paths against the PCARA scan root.

use std::collections::BTreeSet;
use std::path::Path;

use pcara_semantic::stable_id;
use serde_json::{json, Value};

use crate::project::resolve_tool_source_path;
use crate::types::{AuditDiagnostic, ProducerInfo};
use crate::CryptoSecError;

pub(crate) struct ParsedSlither {
    pub findings: Vec<Value>,
    pub tool_name: String,
    pub tool_version: String,
    pub result_count: u64,
    pub diagnostics: Vec<AuditDiagnostic>,
}

struct PreparedFinding {
    rule_id: String,
    check: String,
    title: String,
    description: String,
    severity: String,
    confidence: String,
    original_impact: Option<String>,
    original_confidence: Option<String>,
    detector_id: Option<String>,
    locations: Vec<Value>,
    elements: Vec<Value>,
    dependency_location: bool,
}

fn invalid(file_name: &str, message: impl Into<String>) -> CryptoSecError {
    CryptoSecError::InvalidAnalyzerInput {
        format: "slither-json".to_string(),
        file: file_name.to_string(),
        message: message.into(),
    }
}

fn producer_value(producer: &ProducerInfo) -> Value {
    json!({
        "product": producer.product,
        "version": producer.version,
        "engine_version": producer.engine_version,
    })
}

fn map_impact(impact: Option<&str>) -> &'static str {
    match impact.unwrap_or("").trim().to_ascii_lowercase().as_str() {
        "high" => "high",
        "medium" => "medium",
        "low" => "low",
        "informational" | "optimization" => "informational",
        _ => "unknown",
    }
}

fn map_confidence(confidence: Option<&str>) -> &'static str {
    match confidence
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "high" => "high",
        "medium" => "medium",
        "low" => "low",
        _ => "unassessed",
    }
}

fn first_line(text: &str, fallback: &str) -> String {
    let line = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or(fallback);
    if line.chars().count() <= 160 {
        line.to_string()
    } else {
        let mut truncated: String = line.chars().take(160).collect();
        truncated.push('…');
        truncated
    }
}

fn positive_u32(value: Option<&Value>, default: u32) -> u32 {
    value
        .and_then(Value::as_u64)
        .map(|number| number.clamp(1, u64::from(u32::MAX)) as u32)
        .unwrap_or(default)
}

fn element_summary(element: &Value, path: Option<&str>, start_line: u32, end_line: u32) -> Value {
    let element_type = element
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let raw_name = element.get("name").and_then(Value::as_str).unwrap_or("");
    let name: String = if raw_name.chars().count() > 200 {
        raw_name.chars().take(200).collect()
    } else {
        raw_name.to_string()
    };
    let dependency = element
        .get("source_mapping")
        .and_then(|source_mapping| source_mapping.get("is_dependency"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    json!({
        "type": element_type,
        "name": name,
        "file_path": path,
        "start_line": start_line,
        "end_line": end_line,
        "dependency": dependency,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn parse_slither_json(
    document: &Value,
    snapshot_id: &str,
    canonical_root: &Path,
    file_name: &str,
    input_sha256: &str,
    producer: &ProducerInfo,
    tool_version_override: Option<&str>,
) -> Result<ParsedSlither, CryptoSecError> {
    let object = document
        .as_object()
        .ok_or_else(|| invalid(file_name, "top-level JSON must be an object"))?;
    let success = object.get("success").and_then(Value::as_bool);
    if success != Some(true) {
        let error_text = object
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("no error message supplied");
        return Err(invalid(
            file_name,
            format!("Slither reported an unsuccessful run: {error_text}"),
        ));
    }
    let tool_version = tool_version_override
        .map(str::trim)
        .filter(|version| !version.is_empty())
        .or_else(|| {
            object.get("version").and_then(|value| match value {
                Value::String(text) if !text.trim().is_empty() => Some(text.trim()),
                _ => None,
            })
        })
        .unwrap_or("unknown")
        .to_string();

    let mut diagnostics = Vec::new();
    let results = object.get("results");
    let detectors: Vec<&Value> = match results {
        Some(Value::Object(results)) => match results.get("detectors") {
            Some(Value::Array(detectors)) => detectors.iter().collect(),
            Some(_) => {
                return Err(invalid(
                    file_name,
                    "results.detectors must be an array when present",
                ))
            }
            None => {
                diagnostics.push(AuditDiagnostic {
                    severity: "warning".to_string(),
                    code: "cryptosec.slither.detectors_missing".to_string(),
                    message: "Slither JSON has no results.detectors array".to_string(),
                    path: Some(file_name.to_string()),
                    line: None,
                });
                Vec::new()
            }
        },
        Some(Value::Array(detectors)) => detectors.iter().collect(),
        Some(_) => {
            return Err(invalid(
                file_name,
                "results must be an object or array when present",
            ))
        }
        None => {
            diagnostics.push(AuditDiagnostic {
                severity: "warning".to_string(),
                code: "cryptosec.slither.results_missing".to_string(),
                message: "Slither JSON has no results object".to_string(),
                path: Some(file_name.to_string()),
                line: None,
            });
            Vec::new()
        }
    };
    let result_count = detectors.len() as u64;
    let mut prepared = Vec::new();
    for (index, detector) in detectors.iter().enumerate() {
        let detector_object = detector.as_object().ok_or_else(|| {
            invalid(
                file_name,
                format!("detector result {index} is not a JSON object"),
            )
        })?;
        let check = detector_object
            .get("check")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|check| !check.is_empty())
            .ok_or_else(|| {
                invalid(
                    file_name,
                    format!("detector result {index} is missing check"),
                )
            })?
            .to_string();
        let rule_id = format!(
            "CRYPTOSEC.SLITHER.{}",
            check.to_ascii_uppercase().replace(char::is_whitespace, "-")
        );
        let description = detector_object
            .get("description")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .unwrap_or(&check)
            .to_string();
        let original_impact = detector_object
            .get("impact")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_string);
        let original_confidence = detector_object
            .get("confidence")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_string);
        let detector_id = detector_object.get("id").and_then(|value| match value {
            Value::String(text) if !text.trim().is_empty() => Some(text.trim().to_string()),
            Value::Number(number) => Some(number.to_string()),
            _ => None,
        });
        let title = first_line(&description, &check);
        let severity = map_impact(original_impact.as_deref()).to_string();
        let confidence = map_confidence(original_confidence.as_deref()).to_string();

        let mut locations = Vec::new();
        let mut elements = Vec::new();
        let mut seen_locations = BTreeSet::new();
        let mut dependency_location = false;
        if let Some(raw_elements) = detector_object.get("elements").and_then(Value::as_array) {
            for element in raw_elements {
                let Some(source_mapping) = element.get("source_mapping").and_then(Value::as_object)
                else {
                    continue;
                };
                let Some(path) = resolve_tool_source_path(
                    source_mapping
                        .get("filename_absolute")
                        .and_then(Value::as_str),
                    source_mapping.get("filename_short").and_then(Value::as_str),
                    source_mapping
                        .get("filename_relative")
                        .and_then(Value::as_str),
                    canonical_root,
                ) else {
                    continue;
                };
                let lines: Vec<u64> = source_mapping
                    .get("lines")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_u64)
                    .filter(|line| *line >= 1)
                    .collect();
                if lines.is_empty() {
                    continue;
                }
                let start_line = lines.iter().copied().min().unwrap_or(1);
                let end_line = lines.iter().copied().max().unwrap_or(start_line);
                let start_line_32 = start_line.clamp(1, u64::from(u32::MAX)) as u32;
                let end_line_32 = end_line.max(start_line).clamp(1, u64::from(u32::MAX)) as u32;
                let start_column = positive_u32(source_mapping.get("starting_column"), 1);
                let end_column = positive_u32(source_mapping.get("ending_column"), start_column)
                    .max(start_column);
                let is_dependency = source_mapping
                    .get("is_dependency")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                dependency_location |= is_dependency;
                elements.push(element_summary(
                    element,
                    Some(&path),
                    start_line_32,
                    end_line_32,
                ));
                let unique_key =
                    format!("{path}:{start_line_32}:{start_column}:{end_line_32}:{end_column}");
                if seen_locations.insert(unique_key) {
                    locations.push(json!({
                        "file_path": path,
                        "range": {
                            "start_line": start_line_32,
                            "start_column": start_column,
                            "end_line": end_line_32,
                            "end_column": end_column,
                        }
                    }));
                }
            }
        }
        if locations.is_empty() {
            diagnostics.push(AuditDiagnostic {
                severity: "warning".to_string(),
                code: "cryptosec.slither.result_skipped_no_location".to_string(),
                message: format!(
                    "Slither detector result {index} ('{check}') had no in-repository source location and was skipped"
                ),
                path: Some(file_name.to_string()),
                line: None,
            });
            continue;
        }
        prepared.push(PreparedFinding {
            rule_id,
            check,
            title,
            description,
            severity,
            confidence,
            original_impact,
            original_confidence,
            detector_id,
            locations,
            elements,
            dependency_location,
        });
    }

    prepared.sort_by(|left, right| {
        let left_first = left.locations.first();
        let right_first = right.locations.first();
        (
            &left.rule_id,
            left_first.and_then(|location| location["file_path"].as_str()),
            left_first.and_then(|location| location["range"]["start_line"].as_u64()),
            &left.description,
            &left.detector_id,
            &left.check,
        )
            .cmp(&(
                &right.rule_id,
                right_first.and_then(|location| location["file_path"].as_str()),
                right_first.and_then(|location| location["range"]["start_line"].as_u64()),
                &right.description,
                &right.detector_id,
                &right.check,
            ))
    });

    let producer_json = producer_value(producer);
    let mut findings = Vec::with_capacity(prepared.len());
    for (index, item) in prepared.into_iter().enumerate() {
        let PreparedFinding {
            rule_id,
            check,
            title,
            description,
            severity,
            confidence,
            original_impact,
            original_confidence,
            detector_id,
            locations,
            elements,
            dependency_location,
        } = item;
        let element_count = elements.len();
        let ordinal = (index + 1).to_string();
        let primary = &locations[0];
        let primary_path = primary["file_path"].as_str().unwrap_or("");
        let primary_line = primary["range"]["start_line"]
            .as_u64()
            .unwrap_or(0)
            .to_string();
        let finding_id = stable_id(
            "finding",
            &[snapshot_id, &rule_id, primary_path, &primary_line, &ordinal],
        );
        let mut cryptosec_extension = json!({
            "input_format": "slither-json",
            "slither_check": check.clone(),
            "slither_impact": original_impact.clone(),
            "slither_confidence": original_confidence.clone(),
            "element_count": element_count,
            "dependency_location": dependency_location,
            "elements": elements,
        });
        if let Some(detector_id) = &detector_id {
            cryptosec_extension["detector_id"] = json!(detector_id);
        }
        let evidence_location = primary.clone();
        let finding = json!({
            "schema_version": "1.0.0",
            "finding_id": finding_id,
            "producer": producer_json.clone(),
            "snapshot_id": snapshot_id,
            "rule_id": rule_id,
            "title": title,
            "description": description,
            "category": "smart-contract-security",
            "severity": severity,
            "confidence": confidence,
            "status": "candidate",
            "locations": locations,
            "graph_entities": [],
            "evidence": [{
                "producer": producer_json,
                "tool": "slither",
                "tool_version": tool_version.clone(),
                "kind": "external-tool",
                "location": evidence_location,
                "description": check.clone(),
                "facts": {
                    "input_format": "slither-json",
                    "input_sha256": input_sha256,
                    "slither_check": check,
                    "slither_impact": original_impact,
                    "slither_confidence": original_confidence,
                    "detector_id": detector_id,
                    "element_count": element_count,
                    "dependency_location": dependency_location,
                },
            }],
            "impact": "",
            "preconditions": [],
            "remediation": [],
            "limitations": [
                "Slither detector output is a static candidate and does not establish exploitability or test coverage."
            ],
            "unknowns": [
                "Exploitability, runtime preconditions and test coverage were not independently verified."
            ],
            "extensions": {
                "cryptosec": cryptosec_extension,
            },
        });
        findings.push(finding);
    }

    Ok(ParsedSlither {
        findings,
        tool_name: "slither".to_string(),
        tool_version,
        result_count,
        diagnostics,
    })
}
