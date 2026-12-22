//! Generic SARIF 2.1.0 import/export mapped to the PCARA normalized finding contract.
//!
//! Imported results are converted to schema-valid findings with deterministic
//! IDs, preserved producer status/severity/confidence/category values (or
//! explicit candidate defaults/mappings), repository-relative locations, and
//! evidence naming the originating tool and version.

use std::collections::{BTreeMap, BTreeSet};

use pcara_export::{schema_errors, FINDING_SCHEMA};
use pcara_semantic::stable_id;
use serde_json::{json, Map, Value};
use thiserror::Error;

pub const SARIF_VERSION: &str = "2.1.0";
const FINDING_ID_PREFIX: &str = "finding:sha256:";

#[derive(Debug, Error)]
pub enum SarifError {
    #[error("unsupported SARIF version '{0}'; expected 2.1.0")]
    UnsupportedVersion(String),
    #[error("invalid SARIF document: {0}")]
    InvalidSarif(String),
    #[error("unsafe or invalid SARIF location path: {0}")]
    UnsafePath(String),
    #[error("normalized finding failed schema validation: {0}")]
    InvalidFinding(String),
}

#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SarifImportResult {
    pub snapshot_id: String,
    pub findings: Vec<Value>,
    pub diagnostics: Vec<Value>,
}

fn valid_snapshot_id(value: &str) -> bool {
    value.starts_with("pcara:sha256:")
        && value.len() == "pcara:sha256:".len() + 64
        && value["pcara:sha256:".len()..]
            .chars()
            .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
}

fn valid_finding_id(value: &str) -> bool {
    value.starts_with(FINDING_ID_PREFIX)
        && value.len() == FINDING_ID_PREFIX.len() + 64
        && value[FINDING_ID_PREFIX.len()..]
            .chars()
            .all(|character| character.is_ascii_hexdigit() && !character.is_ascii_uppercase())
}

fn valid_status(value: &str) -> bool {
    matches!(
        value,
        "candidate"
            | "needs-review"
            | "reproduced"
            | "validated"
            | "resolved"
            | "false-positive"
            | "accepted-risk"
    ) || {
        let mut parts = value.splitn(2, ':');
        let prefix = parts.next().unwrap_or("");
        let suffix = parts.next().unwrap_or("");
        !prefix.is_empty()
            && !suffix.is_empty()
            && prefix.chars().all(|character| {
                character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
            })
            && suffix.chars().all(|character| {
                character.is_ascii_lowercase()
                    || character.is_ascii_digit()
                    || character == '.'
                    || character == '_'
                    || character == '-'
            })
    }
}

fn valid_severity(value: &str) -> bool {
    matches!(
        value,
        "critical" | "high" | "medium" | "low" | "informational" | "unknown"
    )
}

fn valid_confidence(value: &str) -> bool {
    matches!(value, "high" | "medium" | "low" | "unassessed")
}

fn map_level(level: Option<&str>) -> &'static str {
    match level.unwrap_or("warning") {
        "error" => "high",
        "warning" => "medium",
        "note" => "low",
        "none" => "informational",
        _ => "unknown",
    }
}

fn severity_to_level(severity: &str) -> &'static str {
    match severity {
        "critical" | "high" => "error",
        "medium" => "warning",
        "low" | "informational" => "note",
        _ => "none",
    }
}

fn normalize_sarif_uri(uri: &str) -> Result<String, SarifError> {
    let trimmed = uri.trim();
    if trimmed.is_empty() {
        return Err(SarifError::UnsafePath("empty location URI".to_string()));
    }
    let normalized = trimmed.replace('\\', "/");
    if normalized.starts_with('/') || normalized.starts_with("file:") {
        return Err(SarifError::UnsafePath(format!(
            "absolute location URI is not allowed: {uri}"
        )));
    }
    if normalized.len() >= 2 && normalized.as_bytes()[1] == b':' {
        return Err(SarifError::UnsafePath(format!(
            "drive-qualified location URI is not allowed: {uri}"
        )));
    }
    let mut segments = Vec::new();
    for segment in normalized.split('/') {
        match segment {
            "" | "." => continue,
            ".." => {
                return Err(SarifError::UnsafePath(format!(
                    "path traversal in location URI: {uri}"
                )));
            }
            other => segments.push(other),
        }
    }
    if segments.is_empty() {
        return Err(SarifError::UnsafePath(format!(
            "location URI has no path: {uri}"
        )));
    }
    Ok(segments.join("/"))
}

fn positive_integer(value: Option<&Value>, default: u32) -> Result<u32, SarifError> {
    match value {
        None | Some(Value::Null) => Ok(default),
        Some(value) => value
            .as_u64()
            .filter(|number| *number >= 1 && *number <= u64::from(u32::MAX))
            .map(|number| number as u32)
            .ok_or_else(|| SarifError::InvalidSarif(format!("invalid region value {value}"))),
    }
}

fn location_from_sarif(location: &Value) -> Result<Option<Value>, SarifError> {
    let Some(physical) = location.get("physicalLocation") else {
        return Ok(None);
    };
    let Some(uri) = physical
        .get("artifactLocation")
        .and_then(|artifact| artifact.get("uri"))
        .and_then(Value::as_str)
    else {
        return Err(SarifError::InvalidSarif(
            "physicalLocation is missing artifactLocation.uri".to_string(),
        ));
    };
    let file_path = normalize_sarif_uri(uri)?;
    let region = physical.get("region");
    let start_line = positive_integer(region.and_then(|value| value.get("startLine")), 1)?;
    let start_column = positive_integer(region.and_then(|value| value.get("startColumn")), 1)?;
    let end_line = positive_integer(region.and_then(|value| value.get("endLine")), start_line)?;
    let end_column = positive_integer(
        region.and_then(|value| value.get("endColumn")),
        start_column,
    )?;
    if end_line < start_line || (end_line == start_line && end_column < start_column) {
        return Err(SarifError::InvalidSarif(format!(
            "reversed region in {uri}: {start_line}:{start_column}-{end_line}:{end_column}"
        )));
    }
    Ok(Some(json!({
        "file_path": file_path,
        "range": {
            "start_line": start_line,
            "start_column": start_column,
            "end_line": end_line,
            "end_column": end_column,
        }
    })))
}

fn rule_property<'a>(rule: Option<&'a Value>, property: &str) -> Option<&'a str> {
    rule.and_then(|rule| rule.get("properties"))
        .and_then(|properties| properties.get(property))
        .and_then(Value::as_str)
}

fn rule_message<'a>(rule: Option<&'a Value>, field: &str) -> Option<&'a str> {
    rule.and_then(|rule| rule.get(field))
        .and_then(|value| value.get("text"))
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty())
}

fn result_property<'a>(properties: Option<&'a Value>, property: &str) -> Option<&'a str> {
    properties
        .and_then(|value| value.get(property))
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty())
}

/// Import SARIF 2.1.0 results as schema-valid normalized findings.
pub fn import_sarif(document: &Value, snapshot_id: &str) -> Result<SarifImportResult, SarifError> {
    if !valid_snapshot_id(snapshot_id) {
        return Err(SarifError::InvalidFinding(format!(
            "snapshot_id '{snapshot_id}' is not a pcara:sha256 digest"
        )));
    }
    let object = document
        .as_object()
        .ok_or_else(|| SarifError::InvalidSarif("top-level JSON must be an object".to_string()))?;
    let version = object
        .get("version")
        .and_then(Value::as_str)
        .ok_or_else(|| SarifError::InvalidSarif("missing SARIF version".to_string()))?;
    if version != SARIF_VERSION {
        return Err(SarifError::UnsupportedVersion(version.to_string()));
    }
    let runs = object
        .get("runs")
        .and_then(Value::as_array)
        .ok_or_else(|| SarifError::InvalidSarif("missing runs array".to_string()))?;
    if runs.is_empty() {
        return Err(SarifError::InvalidSarif(
            "SARIF document has no runs".to_string(),
        ));
    }

    let producer = json!({
        "product": "pcara",
        "version": env!("CARGO_PKG_VERSION"),
        "engine_version": pcara_semantic::ENGINE_VERSION,
    });
    let mut findings = Vec::new();
    let mut diagnostics = Vec::new();
    let mut ordinal = 0usize;
    for (run_index, run) in runs.iter().enumerate() {
        let driver = run
            .get("tool")
            .and_then(|tool| tool.get("driver"))
            .ok_or_else(|| {
                SarifError::InvalidSarif(format!("run {run_index} is missing tool.driver"))
            })?;
        let tool_name = driver
            .get("name")
            .and_then(Value::as_str)
            .filter(|name| !name.trim().is_empty())
            .ok_or_else(|| {
                SarifError::InvalidSarif(format!("run {run_index} driver is missing name"))
            })?;
        let tool_version = driver
            .get("version")
            .and_then(Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .unwrap_or("unknown");
        let information_uri = driver.get("informationUri").and_then(Value::as_str);
        let rules_array = driver
            .get("rules")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let mut rules_by_id = BTreeMap::new();
        for rule in rules_array {
            if let Some(id) = rule.get("id").and_then(Value::as_str) {
                rules_by_id.insert(id.to_string(), rule.clone());
            }
        }
        let results = run
            .get("results")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        for (result_index, result) in results.iter().enumerate() {
            let result_object = result.as_object().ok_or_else(|| {
                SarifError::InvalidSarif(format!(
                    "run {run_index} result {result_index} is not an object"
                ))
            })?;
            let rule_id = result_object
                .get("ruleId")
                .and_then(Value::as_str)
                .filter(|id| !id.trim().is_empty())
                .map(str::to_string)
                .or_else(|| {
                    result_object
                        .get("ruleIndex")
                        .and_then(Value::as_u64)
                        .and_then(|index| rules_array.get(index as usize))
                        .and_then(|rule| rule.get("id"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .ok_or_else(|| {
                    SarifError::InvalidSarif(format!(
                        "run {run_index} result {result_index} is missing ruleId/ruleIndex"
                    ))
                })?;
            let rule = rules_by_id.get(&rule_id);
            let properties = result_object.get("properties");
            let message = result_object
                .get("message")
                .and_then(|message| message.get("text"))
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|text| !text.is_empty())
                .unwrap_or_else(|| rule_message(rule, "fullDescription").unwrap_or(&rule_id));
            let title = result_property(properties, "title")
                .or_else(|| rule_message(rule, "shortDescription"))
                .map(str::to_string)
                .unwrap_or_else(|| message.lines().next().unwrap_or(&rule_id).to_string());

            let original_status = result_property(properties, "status");
            let status = match original_status {
                Some(value) if valid_status(value) => value.to_string(),
                _ => "candidate".to_string(),
            };
            let severity_source = result_property(properties, "severity")
                .filter(|value| valid_severity(value))
                .or_else(|| rule_property(rule, "severity").filter(|value| valid_severity(value)));
            let severity = severity_source.map(str::to_string).unwrap_or_else(|| {
                let level = result_object
                    .get("level")
                    .and_then(Value::as_str)
                    .or_else(|| {
                        rule.and_then(|rule| rule.get("defaultConfiguration"))
                            .and_then(|configuration| configuration.get("level"))
                            .and_then(Value::as_str)
                    });
                map_level(level).to_string()
            });
            let confidence = result_property(properties, "confidence")
                .filter(|value| valid_confidence(value))
                .or_else(|| {
                    rule_property(rule, "precision").and_then(|precision| match precision {
                        "very-high" | "high" => Some("high"),
                        "medium" => Some("medium"),
                        "low" => Some("low"),
                        _ => None,
                    })
                })
                .unwrap_or("unassessed")
                .to_string();
            let category = result_property(properties, "category")
                .or_else(|| rule_property(rule, "category"))
                .unwrap_or("external-tool")
                .to_string();

            let mut locations = Vec::new();
            let mut graph_entities = BTreeSet::new();
            if let Some(Value::Array(raw_entities)) =
                properties.and_then(|value| value.get("graph_entities"))
            {
                for entity in raw_entities {
                    if let Some(entity) = entity.as_str().filter(|entity| !entity.trim().is_empty())
                    {
                        graph_entities.insert(entity.to_string());
                    }
                }
            }
            if let Some(Value::Array(raw_locations)) = result_object.get("locations") {
                for raw_location in raw_locations {
                    if let Some(location) = location_from_sarif(raw_location)? {
                        locations.push(location);
                    }
                    if let Some(Value::Array(logical_locations)) =
                        raw_location.get("logicalLocations")
                    {
                        for logical in logical_locations {
                            if let Some(name) = logical
                                .get("fullyQualifiedName")
                                .and_then(Value::as_str)
                                .filter(|name| !name.trim().is_empty())
                            {
                                graph_entities.insert(name.to_string());
                            }
                        }
                    }
                }
            }
            if locations.is_empty() && graph_entities.is_empty() {
                diagnostics.push(json!({
                    "severity": "warning",
                    "code": "sarif.result.skipped_no_location",
                    "run_index": run_index,
                    "result_index": result_index,
                    "message": "result has no physical or logical location and was skipped",
                }));
                continue;
            }

            let fingerprints = result_object
                .get("partialFingerprints")
                .or_else(|| result_object.get("fingerprints"));
            let supplied_id = fingerprints
                .and_then(|value| value.get("pcaraFindingId"))
                .and_then(Value::as_str)
                .filter(|value| valid_finding_id(value))
                .map(str::to_string);
            let fingerprint_text = fingerprints
                .and_then(Value::as_object)
                .map(|map| {
                    map.iter()
                        .filter(|(key, _)| key.as_str() != "pcaraFindingId")
                        .filter_map(|(key, value)| {
                            value.as_str().map(|value| format!("{key}={value}"))
                        })
                        .collect::<Vec<_>>()
                        .join(";")
                })
                .unwrap_or_default();
            ordinal += 1;
            let finding_id = supplied_id.unwrap_or_else(|| {
                let primary = locations
                    .first()
                    .and_then(|location| location.get("file_path"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let line = locations
                    .first()
                    .and_then(|location| location.get("range"))
                    .and_then(|range| range.get("start_line"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let line_text = line.to_string();
                let ordinal_text = ordinal.to_string();
                stable_id(
                    "finding",
                    &[
                        snapshot_id,
                        &rule_id,
                        primary,
                        &line_text,
                        &fingerprint_text,
                        &ordinal_text,
                    ],
                )
            });
            let original_level = result_object.get("level").and_then(Value::as_str);
            let original_kind = result_object.get("kind").and_then(Value::as_str);
            let help_uri = rule
                .and_then(|rule| rule.get("helpUri"))
                .and_then(Value::as_str);
            let remediation = rule_message(rule, "help")
                .map(|help| vec![json!(help)])
                .unwrap_or_default();
            let mut facts = Map::new();
            facts.insert("sarif_version".to_string(), json!(SARIF_VERSION));
            facts.insert("run_index".to_string(), json!(run_index));
            facts.insert("result_index".to_string(), json!(result_index));
            facts.insert("rule_id".to_string(), json!(rule_id));
            facts.insert("driver_name".to_string(), json!(tool_name));
            facts.insert("driver_version".to_string(), json!(tool_version));
            if let Some(level) = original_level {
                facts.insert("original_level".to_string(), json!(level));
            }
            if let Some(kind) = original_kind {
                facts.insert("original_kind".to_string(), json!(kind));
            }
            if let Some(status) = original_status {
                facts.insert("original_status".to_string(), json!(status));
            }
            if let Some(uri) = information_uri {
                facts.insert("information_uri".to_string(), json!(uri));
            }
            if !fingerprint_text.is_empty() {
                facts.insert("fingerprints".to_string(), json!(fingerprint_text));
            }
            // Rule facts carried by `export_sarif` (an algorithm, a pattern),
            // never overriding what this import records itself.
            if let Some(carried) = properties
                .and_then(|value| value.get("facts"))
                .and_then(Value::as_object)
            {
                for (key, value) in carried {
                    facts.entry(key.clone()).or_insert_with(|| value.clone());
                }
            }
            let impact = result_property(properties, "impact").unwrap_or_default();
            let carried_extensions: Map<String, Value> = properties
                .and_then(|value| value.get("extensions"))
                .and_then(Value::as_object)
                .map(|extensions| {
                    extensions
                        .iter()
                        .filter(|(key, value)| {
                            value.is_object() && !matches!(key.as_str(), "sarif" | "cryptosec")
                        })
                        .map(|(key, value)| (key.clone(), value.clone()))
                        .collect()
                })
                .unwrap_or_default();
            let evidence_location = locations.first().cloned();
            let mut evidence = json!({
                "producer": producer,
                "tool": tool_name,
                "tool_version": tool_version,
                "kind": "external-tool",
                "description": message,
                "facts": Value::Object(facts),
            });
            if let Some(location) = evidence_location {
                evidence["location"] = location;
            }
            let mut sarif_extension = Map::new();
            sarif_extension.insert("run_index".to_string(), json!(run_index));
            sarif_extension.insert("result_index".to_string(), json!(result_index));
            sarif_extension.insert("rule_id".to_string(), json!(rule_id));
            sarif_extension.insert(
                "driver".to_string(),
                json!({
                    "name": tool_name,
                    "version": tool_version,
                    "information_uri": information_uri,
                }),
            );
            if let Some(level) = original_level {
                sarif_extension.insert("original_level".to_string(), json!(level));
            }
            if let Some(kind) = original_kind {
                sarif_extension.insert("original_kind".to_string(), json!(kind));
            }
            if let Some(status) = original_status {
                sarif_extension.insert("original_status".to_string(), json!(status));
            }
            if let Some(uri) = help_uri {
                sarif_extension.insert("rule_help_uri".to_string(), json!(uri));
            }
            let finding = json!({
                "schema_version": "1.0.0",
                "finding_id": finding_id,
                "producer": producer,
                "snapshot_id": snapshot_id,
                "rule_id": rule_id,
                "title": title,
                "description": message,
                "category": category,
                "severity": severity,
                "confidence": confidence,
                "status": status,
                "locations": locations,
                "graph_entities": graph_entities.into_iter().collect::<Vec<_>>(),
                "evidence": [evidence],
                "impact": impact,
                "preconditions": [],
                "remediation": remediation,
                "limitations": [
                    "Imported from SARIF 2.1.0; findings remain candidates unless the source explicitly supplied a valid status."
                ],
                "unknowns": [],
                "extensions": {"sarif": Value::Object(sarif_extension)},
            });
            let mut finding = finding;
            if let Some(extensions) = finding["extensions"].as_object_mut() {
                extensions.extend(carried_extensions);
            }
            let errors = schema_errors(FINDING_SCHEMA, &finding)
                .map_err(|error| SarifError::InvalidFinding(error.to_string()))?;
            if !errors.is_empty() {
                return Err(SarifError::InvalidFinding(errors.join("; ")));
            }
            findings.push(finding);
        }
    }
    Ok(SarifImportResult {
        snapshot_id: snapshot_id.to_string(),
        findings,
        diagnostics,
    })
}

/// Export normalized findings as a SARIF 2.1.0 document suitable for round-trip import.
pub fn export_sarif(findings: &[Value]) -> Result<Value, SarifError> {
    let mut rules = BTreeMap::new();
    let mut results = Vec::new();
    for finding in findings {
        let errors = schema_errors(FINDING_SCHEMA, finding)
            .map_err(|error| SarifError::InvalidFinding(error.to_string()))?;
        if !errors.is_empty() {
            return Err(SarifError::InvalidFinding(errors.join("; ")));
        }
        let rule_id = finding["rule_id"].as_str().unwrap_or("UNKNOWN");
        let title = finding["title"].as_str().unwrap_or(rule_id);
        let description = finding["description"].as_str().unwrap_or(title);
        let severity = finding["severity"].as_str().unwrap_or("unknown");
        let confidence = finding["confidence"].as_str().unwrap_or("unassessed");
        let status = finding["status"].as_str().unwrap_or("candidate");
        let category = finding["category"].as_str().unwrap_or("external-tool");
        let finding_id = finding["finding_id"].as_str().unwrap_or("");
        let snapshot_id = finding["snapshot_id"].as_str().unwrap_or("");
        let remediation: Vec<&str> = finding["remediation"]
            .as_array()
            .map(|items| items.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        rules.entry(rule_id.to_string()).or_insert_with(|| {
            let mut rule = json!({
                "id": rule_id,
                "shortDescription": {"text": title},
                "fullDescription": {"text": description},
                "properties": {"category": category, "severity": severity},
                "defaultConfiguration": {"level": severity_to_level(severity)},
            });
            if !remediation.is_empty() {
                rule["help"] = json!({"text": remediation.join("\n")});
            }
            rule
        });
        let mut locations = Vec::new();
        if let Some(Value::Array(raw_locations)) = finding.get("locations") {
            for location in raw_locations {
                let file_path = location["file_path"].as_str().unwrap_or("");
                let mut physical = json!({
                    "artifactLocation": {"uri": file_path}
                });
                if let Some(range) = location.get("range") {
                    physical["region"] = json!({
                        "startLine": range["start_line"],
                        "startColumn": range["start_column"],
                        "endLine": range["end_line"],
                        "endColumn": range["end_column"],
                    });
                }
                locations.push(json!({"physicalLocation": physical}));
            }
        }
        let mut properties = json!({
            "status": status,
            "severity": severity,
            "confidence": confidence,
            "category": category,
            "title": title,
            "snapshot_id": snapshot_id,
        });
        if let Some(entities) = finding.get("graph_entities") {
            properties["graph_entities"] = entities.clone();
        }
        // Carry what SARIF has no field for, so a round trip keeps it.
        if let Some(impact) = finding["impact"].as_str().filter(|text| !text.is_empty()) {
            properties["impact"] = json!(impact);
        }
        let rule_facts = finding["evidence"].as_array().and_then(|evidence| {
            evidence
                .iter()
                .find(|item| item["kind"] == "rule-match")
                .and_then(|item| item["facts"].as_object())
                .filter(|facts| !facts.is_empty())
        });
        if let Some(facts) = rule_facts {
            properties["facts"] = Value::Object(facts.clone());
        }
        if let Some(extensions) = finding["extensions"]
            .as_object()
            .filter(|extensions| !extensions.is_empty())
        {
            properties["extensions"] = Value::Object(extensions.clone());
        }
        results.push(json!({
            "ruleId": rule_id,
            "level": severity_to_level(severity),
            "message": {"text": description},
            "locations": locations,
            "partialFingerprints": {"pcaraFindingId": finding_id},
            "properties": properties,
        }));
    }
    Ok(json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "pcara",
                    "version": env!("CARGO_PKG_VERSION"),
                    "informationUri": "https://polyglot.guru",
                    "rules": rules.into_values().collect::<Vec<_>>(),
                }
            },
            "results": results,
        }],
    }))
}
