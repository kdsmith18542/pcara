//! Protobuf/gRPC bridge extractor.
//!
//! Correlates `.proto` service RPC declarations with Python servicers, Go/C#/
//! JavaScript server implementations, and TypeScript/JavaScript client calls
//! by versioned package, service and method identity. Package mismatches are
//! never bridged.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use pcara_semantic::{stable_id, BridgeKind, BridgeState, Confidence};
use regex::Regex;

use crate::{
    byte_range, symbol_for_line, EndpointRecord, ExtractedBridge, ExtractedEndpoint,
    ExtractedEvidence, SourceFile, SymbolLocation, EXTRACTOR_VERSION,
};

pub fn extract_grpc_bridges(
    sources: &[SourceFile<'_>],
    symbols: &[SymbolLocation<'_>],
) -> Vec<ExtractedBridge> {
    let mut schema = Vec::new();
    let mut server = Vec::new();
    let mut client = Vec::new();
    let mut ts_packages: BTreeMap<String, String> = BTreeMap::new();
    let mut proto_options = Vec::new();
    for source in sources {
        let lower = source.path.to_ascii_lowercase();
        if lower.ends_with(".proto") {
            if let Ok(text) = std::str::from_utf8(source.content) {
                proto_options.push(parse_proto_options(text));
            }
        }
        if lower.ends_with(".ts")
            || lower.ends_with(".tsx")
            || lower.ends_with(".js")
            || lower.ends_with(".jsx")
        {
            if let Ok(text) = std::str::from_utf8(source.content) {
                if let Some(package) = grpc_package_from_source(text) {
                    ts_packages.insert(source.path.to_string(), package);
                }
            }
        }
    }
    for source in sources {
        let lower = source.path.to_ascii_lowercase();
        if lower.ends_with(".proto") {
            schema.extend(extract_proto(source));
        } else if lower.ends_with(".py") {
            server.extend(extract_python_servicers(source, symbols));
        } else if lower.ends_with(".go") {
            server.extend(extract_go_servicers(source, symbols, &proto_options));
        } else if lower.ends_with(".cs") {
            server.extend(extract_csharp_servicers(source, symbols, &proto_options));
        } else if lower.ends_with(".ts")
            || lower.ends_with(".tsx")
            || lower.ends_with(".js")
            || lower.ends_with(".jsx")
        {
            server.extend(extract_js_servicers(source, symbols));
            let package = std::str::from_utf8(source.content)
                .ok()
                .and_then(grpc_package_from_source)
                .or_else(|| {
                    std::str::from_utf8(source.content)
                        .ok()
                        .and_then(|text| imported_ts_package(source.path, text, &ts_packages))
                });
            client.extend(extract_ts_clients(source, symbols, package.as_deref()));
        }
    }
    let mut bridges = Vec::new();
    for left in &schema {
        for right in &server {
            if let Some(bridge) = correlate_grpc(left, right) {
                bridges.push(bridge);
            }
        }
        for right in &client {
            if let Some(bridge) = correlate_grpc(left, right) {
                bridges.push(bridge);
            }
        }
    }
    for left in &server {
        for right in &client {
            if let Some(bridge) = correlate_grpc(left, right) {
                bridges.push(bridge);
            }
        }
    }
    bridges.sort_by(|a, b| a.bridge_id.cmp(&b.bridge_id));
    bridges.dedup_by(|a, b| a.bridge_id == b.bridge_id);
    bridges
}

fn correlate_grpc(left: &EndpointRecord, right: &EndpointRecord) -> Option<ExtractedBridge> {
    if left.endpoint.role == right.endpoint.role {
        return None;
    }
    let left_pkg = left
        .evidence
        .facts
        .get("grpc_package")
        .map(|value| value.to_ascii_lowercase());
    let right_pkg = right
        .evidence
        .facts
        .get("grpc_package")
        .map(|value| value.to_ascii_lowercase());
    let left_service = left
        .evidence
        .facts
        .get("grpc_service")
        .map(|value| value.to_ascii_lowercase())?;
    let right_service = right
        .evidence
        .facts
        .get("grpc_service")
        .map(|value| value.to_ascii_lowercase())?;
    let left_method = left
        .evidence
        .facts
        .get("grpc_method")
        .map(|value| value.to_ascii_lowercase())?;
    let right_method = right
        .evidence
        .facts
        .get("grpc_method")
        .map(|value| value.to_ascii_lowercase())?;
    if left_service != right_service || left_method != right_method {
        return None;
    }
    let (state, confidence, relation) = match (&left_pkg, &right_pkg) {
        (Some(left), Some(right)) if left != right => return None,
        (Some(_), Some(_)) => (
            BridgeState::Confirmed,
            Confidence::High,
            "package_service_method_match",
        ),
        _ => (
            BridgeState::Candidate,
            Confidence::Medium,
            "service_method_match_package_unknown",
        ),
    };
    let [source, target] = if left.endpoint.role == "client" {
        [right, left]
    } else {
        [left, right]
    };
    let mut evidence = vec![source.evidence.clone(), target.evidence.clone()];
    for item in &mut evidence {
        item.facts
            .insert("relation".to_string(), relation.to_string());
        item.facts
            .insert("normalized_method".to_string(), left_method.clone());
        item.facts
            .insert("normalized_service".to_string(), left_service.clone());
    }
    evidence.sort_by(|a, b| {
        (
            a.file_path.as_str(),
            a.range.start_byte,
            a.extractor.as_str(),
        )
            .cmp(&(
                b.file_path.as_str(),
                b.range.start_byte,
                b.extractor.as_str(),
            ))
    });
    let source_endpoint = source.endpoint.clone();
    let target_endpoint = target.endpoint.clone();
    let bridge_id = stable_id(
        "bridge",
        &[
            BridgeKind::Grpc.as_str(),
            state.as_str(),
            &source_endpoint.role,
            &source_endpoint.file_path,
            &source_endpoint.target,
            &target_endpoint.role,
            &target_endpoint.file_path,
            &target_endpoint.target,
            &source_endpoint
                .symbol_id
                .clone()
                .unwrap_or_else(|| source_endpoint.range.start_byte.to_string()),
            &target_endpoint
                .symbol_id
                .clone()
                .unwrap_or_else(|| target_endpoint.range.start_byte.to_string()),
        ],
    );
    Some(ExtractedBridge {
        bridge_id,
        kind: BridgeKind::Grpc,
        state,
        confidence,
        source: source_endpoint,
        target: target_endpoint,
        evidence,
    })
}

fn extract_proto(source: &SourceFile<'_>) -> Vec<EndpointRecord> {
    let Ok(text) = std::str::from_utf8(source.content) else {
        return Vec::new();
    };
    let mut package: Option<String> = None;
    let mut current_service: Option<String> = None;
    let mut records = Vec::new();
    let mut offset = 0usize;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        let line_start = offset;
        offset += line.len();
        if let Some(rest) = trimmed.strip_prefix("package ") {
            if let Some(name) = rest.strip_suffix(';') {
                let name = name.trim();
                if !name.is_empty() {
                    package = Some(name.to_string());
                }
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("service ") {
            if let Some(name) = rest.split_whitespace().next() {
                let name = name.trim_end_matches('{');
                if !name.is_empty() {
                    current_service = Some(name.to_string());
                }
            }
            continue;
        }
        if trimmed == "}" {
            current_service = None;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("rpc ") {
            let Some(service) = current_service.clone() else {
                continue;
            };
            let method = rest
                .trim_start()
                .split(['(', ' ', '\t', '\r', '\n'])
                .next()
                .unwrap_or("")
                .trim();
            if method.is_empty() {
                continue;
            }
            let target = match &package {
                Some(package) => format!("{package}.{service}/{method}"),
                None => format!("{service}/{method}"),
            };
            let range = byte_range(
                source.content,
                line_start,
                line_start + line.trim_end().len(),
            );
            let mut facts = BTreeMap::new();
            facts.insert("source".to_string(), "protobuf-schema".to_string());
            facts.insert("grpc_service".to_string(), service.clone());
            facts.insert("grpc_method".to_string(), method.to_string());
            if let Some(package) = &package {
                facts.insert("grpc_package".to_string(), package.clone());
            }
            records.push(EndpointRecord {
                endpoint: ExtractedEndpoint {
                    file_path: source.path.to_string(),
                    symbol_id: None,
                    role: "schema".to_string(),
                    method: None,
                    target,
                    range: range.clone(),
                },
                evidence: ExtractedEvidence {
                    file_path: source.path.to_string(),
                    range,
                    extractor: "protobuf-schema".to_string(),
                    extractor_version: EXTRACTOR_VERSION.to_string(),
                    facts,
                },
            });
        }
    }
    records
}

fn extract_python_servicers(
    source: &SourceFile<'_>,
    symbols: &[SymbolLocation<'_>],
) -> Vec<EndpointRecord> {
    let Ok(text) = std::str::from_utf8(source.content) else {
        return Vec::new();
    };
    let package = grpc_package_from_source(text);
    let mut records = Vec::new();
    let mut current: Option<(String, usize, u32)> = None;
    let mut seen = std::collections::BTreeSet::new();
    let mut offset = 0usize;
    for (index, line) in text.split_inclusive('\n').enumerate() {
        let trimmed = line.trim();
        let indent = line.len() - line.trim_start().len();
        let line_start = offset;
        offset += line.len();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with("class ") {
            current = None;
            let class_name = trimmed
                .strip_prefix("class ")
                .and_then(|rest| rest.split(['(', ':', ' ']).next())
                .unwrap_or("");
            if let Some(service) = class_name.strip_suffix("Servicer") {
                if !service.is_empty() {
                    current = Some((service.to_string(), indent, index as u32 + 1));
                }
            }
            continue;
        }
        if let Some((_, class_indent, _)) = &current {
            if indent <= *class_indent {
                current = None;
                continue;
            }
        }
        if let Some((service, _, _)) = &current {
            if let Some(rest) = trimmed.strip_prefix("def ") {
                let method = rest.split('(').next().unwrap_or("").trim();
                if method.is_empty() || method.starts_with('_') {
                    continue;
                }
                let target = match &package {
                    Some(package) => format!("{package}.{service}/{method}"),
                    None => format!("{service}/{method}"),
                };
                if !seen.insert(target.clone()) {
                    continue;
                }
                let range = byte_range(
                    source.content,
                    line_start,
                    line_start + line.trim_end().len(),
                );
                let mut facts = BTreeMap::new();
                facts.insert("source".to_string(), "python-grpc-servicer".to_string());
                facts.insert("grpc_service".to_string(), service.clone());
                facts.insert("grpc_method".to_string(), method.to_string());
                if let Some(package) = &package {
                    facts.insert("grpc_package".to_string(), package.clone());
                }
                records.push(EndpointRecord {
                    endpoint: ExtractedEndpoint {
                        file_path: source.path.to_string(),
                        symbol_id: symbol_for_line(symbols, source.path, method, index as u32 + 1),
                        role: "server".to_string(),
                        method: None,
                        target,
                        range: range.clone(),
                    },
                    evidence: ExtractedEvidence {
                        file_path: source.path.to_string(),
                        range,
                        extractor: "python-grpc-servicer".to_string(),
                        extractor_version: EXTRACTOR_VERSION.to_string(),
                        facts,
                    },
                });
            }
        }
    }
    records
}

fn extract_ts_clients(
    source: &SourceFile<'_>,
    symbols: &[SymbolLocation<'_>],
    package: Option<&str>,
) -> Vec<EndpointRecord> {
    let Ok(text) = std::str::from_utf8(source.content) else {
        return Vec::new();
    };
    let package = package.map(str::to_string);
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut clients: Vec<(String, String)> = Vec::new();
    for line in &lines {
        if let Some(pos) = line.find("new ") {
            let rest = &line[pos + 4..];
            let type_name: String = rest
                .chars()
                .take_while(|character| {
                    character.is_ascii_alphanumeric() || *character == '_' || *character == '$'
                })
                .collect();
            if let Some(service) = type_name.strip_suffix("Client") {
                if !service.is_empty() {
                    let var = line[..pos]
                        .trim()
                        .trim_end_matches('=')
                        .trim()
                        .trim_start_matches("const ")
                        .trim_start_matches("let ")
                        .trim_start_matches("var ")
                        .to_string();
                    if !var.is_empty() {
                        clients.push((var, service.to_string()));
                    }
                }
            }
        }
    }
    let mut records = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut offset = 0usize;
    for (index, line) in lines.iter().enumerate() {
        let line_start = offset;
        offset += line.len();
        for (var, service) in &clients {
            let needle = format!("{var}.");
            let mut search_start = 0usize;
            while let Some(relative) = line[search_start..].find(&needle) {
                let position = search_start + relative;
                let rest = &line[position + needle.len()..];
                let method: String = rest
                    .chars()
                    .take_while(|character| {
                        character.is_ascii_alphanumeric() || *character == '_' || *character == '$'
                    })
                    .collect();
                search_start = position + needle.len();
                if method.is_empty() || method == "constructor" {
                    continue;
                }
                // Avoid treating property assignments like client.foo = ... as calls.
                let after = rest[method.len()..].trim_start();
                if !after.starts_with('(') && !after.starts_with('<') {
                    continue;
                }
                let target = match &package {
                    Some(package) => format!("{package}.{service}/{method}"),
                    None => format!("{service}/{method}"),
                };
                if !seen.insert(target.clone()) {
                    continue;
                }
                let range = byte_range(
                    source.content,
                    line_start,
                    line_start + line.trim_end().len(),
                );
                let mut facts = BTreeMap::new();
                facts.insert("source".to_string(), "typescript-grpc-client".to_string());
                facts.insert("grpc_service".to_string(), service.clone());
                facts.insert("grpc_method".to_string(), method.clone());
                if let Some(package) = &package {
                    facts.insert("grpc_package".to_string(), package.clone());
                }
                records.push(EndpointRecord {
                    endpoint: ExtractedEndpoint {
                        file_path: source.path.to_string(),
                        symbol_id: symbol_for_line(symbols, source.path, &method, index as u32 + 1),
                        role: "client".to_string(),
                        method: None,
                        target,
                        range: range.clone(),
                    },
                    evidence: ExtractedEvidence {
                        file_path: source.path.to_string(),
                        range,
                        extractor: "typescript-grpc-client".to_string(),
                        extractor_version: EXTRACTOR_VERSION.to_string(),
                        facts,
                    },
                });
            }
        }
    }
    records
}

#[derive(Clone, Debug)]
struct ProtoOptions {
    package: Option<String>,
    go_package: Option<String>,
    csharp_namespace: Option<String>,
}

fn parse_proto_options(text: &str) -> ProtoOptions {
    let mut options = ProtoOptions {
        package: None,
        go_package: None,
        csharp_namespace: None,
    };
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("package ") {
            if let Some(name) = rest.strip_suffix(';') {
                let name = name.trim();
                if !name.is_empty() {
                    options.package = Some(name.to_string());
                }
            }
        } else if trimmed.starts_with("option go_package") {
            if let Some(value) = proto_option_string(trimmed) {
                options.go_package = Some(value.split(';').next().unwrap_or(&value).to_string());
            }
        } else if trimmed.starts_with("option csharp_namespace") {
            if let Some(value) = proto_option_string(trimmed) {
                options.csharp_namespace = Some(value);
            }
        }
    }
    options
}

fn proto_option_string(line: &str) -> Option<String> {
    let start = line.find('"')?;
    let rest = &line[start + 1..];
    let end = rest.find('"')?;
    let value = rest[..end].trim();
    (!value.is_empty()).then(|| value.to_string())
}

fn package_for_import_path(path: &str, proto_options: &[ProtoOptions]) -> Option<String> {
    let mut matches = Vec::new();
    for option in proto_options {
        let Some(package) = option.package.as_deref() else {
            continue;
        };
        let by_go_package = option.go_package.as_deref().is_some_and(|go_package| {
            path == go_package
                || path.ends_with(&format!("/{go_package}"))
                || go_package.ends_with(&format!("/{path}"))
        });
        let last_segment = path.rsplit('/').next().unwrap_or(path);
        let by_package_name = last_segment.eq_ignore_ascii_case(package)
            || option
                .csharp_namespace
                .as_deref()
                .is_some_and(|namespace| last_segment.eq_ignore_ascii_case(namespace));
        if by_go_package || by_package_name {
            matches.push(package.to_string());
        }
    }
    matches.sort();
    matches.dedup();
    if matches.len() == 1 {
        matches.into_iter().next()
    } else {
        None
    }
}

fn line_range(content: &[u8], position: usize) -> pcara_semantic::SourceRange {
    let position = position.min(content.len());
    let start = content[..position]
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map(|index| index + 1)
        .unwrap_or(0);
    let end = content[position..]
        .iter()
        .position(|byte| *byte == b'\n')
        .map(|index| position + index)
        .unwrap_or(content.len());
    byte_range(content, start, end)
}

fn line_number(content: &[u8], position: usize) -> u32 {
    1 + content[..position.min(content.len())]
        .iter()
        .filter(|byte| **byte == b'\n')
        .count() as u32
}

static GO_STRUCT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)type\s+([A-Za-z_][A-Za-z0-9_]*)\s+struct\s*\{([^}]*)\}"#).expect("regex")
});
static GO_EMBED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"([A-Za-z_][A-Za-z0-9_]*)\.Unimplemented([A-Za-z0-9_]+)Server"#).expect("regex")
});
static GO_REGISTER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"([A-Za-z_][A-Za-z0-9_]*)\.Register([A-Za-z0-9_]+)Server\s*\([^,]+,\s*&?([A-Za-z_][A-Za-z0-9_]*)"#,
    )
    .expect("regex")
});
static GO_METHOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?m)^\s*func\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s+\*?([A-Za-z_][A-Za-z0-9_]*)\s*\)\s*([A-Za-z_][A-Za-z0-9_]*)\s*\("#,
    )
    .expect("regex")
});
static GO_IMPORT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^(?:([A-Za-z_][A-Za-z0-9_]*)\s+)?"([^"]+)"$"#).expect("regex"));

fn extract_go_servicers(
    source: &SourceFile<'_>,
    symbols: &[SymbolLocation<'_>],
    proto_options: &[ProtoOptions],
) -> Vec<EndpointRecord> {
    let Ok(text) = std::str::from_utf8(source.content) else {
        return Vec::new();
    };
    let mut imports: BTreeMap<String, String> = BTreeMap::new();
    let mut in_import_block = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("import (") {
            in_import_block = true;
            continue;
        }
        if in_import_block && trimmed.starts_with(')') {
            in_import_block = false;
            continue;
        }
        let spec = if in_import_block {
            trimmed
        } else if let Some(rest) = trimmed.strip_prefix("import ") {
            rest.trim()
        } else {
            continue;
        };
        let Some(captures) = GO_IMPORT.captures(spec) else {
            continue;
        };
        let path = captures.get(2).map(|m| m.as_str()).unwrap_or("");
        let alias = captures
            .get(1)
            .map(|m| m.as_str().to_string())
            .unwrap_or_else(|| path.rsplit('/').next().unwrap_or(path).to_string());
        imports.insert(alias, path.to_string());
    }
    let mut type_to_service: BTreeMap<String, (String, Option<String>)> = BTreeMap::new();
    for captures in GO_STRUCT.captures_iter(text) {
        let Some(type_name) = captures.get(1).map(|m| m.as_str()) else {
            continue;
        };
        let Some(body) = captures.get(2).map(|m| m.as_str()) else {
            continue;
        };
        for embed in GO_EMBED.captures_iter(body) {
            let alias = embed.get(1).map(|m| m.as_str()).unwrap_or("");
            let service = embed.get(2).map(|m| m.as_str()).unwrap_or("");
            let package = imports
                .get(alias)
                .and_then(|path| package_for_import_path(path, proto_options));
            type_to_service.insert(type_name.to_string(), (service.to_string(), package));
        }
    }
    for captures in GO_REGISTER.captures_iter(text) {
        let alias = captures.get(1).map(|m| m.as_str()).unwrap_or("");
        let service = captures.get(2).map(|m| m.as_str()).unwrap_or("");
        let type_name = captures.get(3).map(|m| m.as_str()).unwrap_or("");
        let package = imports
            .get(alias)
            .and_then(|path| package_for_import_path(path, proto_options));
        type_to_service
            .entry(type_name.to_string())
            .or_insert_with(|| (service.to_string(), package));
    }
    if type_to_service.is_empty() {
        return Vec::new();
    }
    let mut records = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for captures in GO_METHOD.captures_iter(text) {
        let whole = captures.get(0).expect("whole");
        let receiver = captures.get(1).map(|m| m.as_str()).unwrap_or("");
        let method = captures.get(2).map(|m| m.as_str()).unwrap_or("");
        let Some((service, package)) = type_to_service.get(receiver) else {
            continue;
        };
        if method.starts_with('_') || !seen.insert((service.clone(), method.to_string())) {
            continue;
        }
        let target = match package {
            Some(package) => format!("{package}.{service}/{method}"),
            None => format!("{service}/{method}"),
        };
        let range = line_range(source.content, whole.start());
        let line = line_number(source.content, whole.start());
        let mut facts = BTreeMap::new();
        facts.insert("source".to_string(), "go-grpc-server".to_string());
        facts.insert("grpc_service".to_string(), service.clone());
        facts.insert("grpc_method".to_string(), method.to_string());
        if let Some(package) = package {
            facts.insert("grpc_package".to_string(), package.clone());
        }
        records.push(EndpointRecord {
            endpoint: ExtractedEndpoint {
                file_path: source.path.to_string(),
                symbol_id: symbol_for_line(symbols, source.path, method, line),
                role: "server".to_string(),
                method: None,
                target,
                range: range.clone(),
            },
            evidence: ExtractedEvidence {
                file_path: source.path.to_string(),
                range,
                extractor: "go-grpc-server".to_string(),
                extractor_version: EXTRACTOR_VERSION.to_string(),
                facts,
            },
        });
    }
    records
}

static CS_CLASS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"class\s+([A-Za-z_][A-Za-z0-9_]*)\s*:\s*([A-Za-z0-9_.]+)"#).expect("regex")
});
static CS_METHOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"public\s+override\s+(?:async\s+)?[A-Za-z0-9_<>,.\[\]?]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("#,
    )
    .expect("regex")
});

fn extract_csharp_servicers(
    source: &SourceFile<'_>,
    symbols: &[SymbolLocation<'_>],
    proto_options: &[ProtoOptions],
) -> Vec<EndpointRecord> {
    let Ok(text) = std::str::from_utf8(source.content) else {
        return Vec::new();
    };
    let mut records = Vec::new();
    for class in CS_CLASS.captures_iter(text) {
        let class_whole = class.get(0).expect("whole");
        let base = class.get(2).map(|m| m.as_str()).unwrap_or("");
        let parts: Vec<&str> = base.split('.').collect();
        let Some(last) = parts.last() else {
            continue;
        };
        let Some(service) = last.strip_suffix("Base") else {
            continue;
        };
        if service.is_empty() {
            continue;
        }
        let namespace = if parts.len() > 2 {
            parts[..parts.len() - 2].join(".")
        } else {
            String::new()
        };
        let package = proto_options.iter().find_map(|option| {
            let package = option.package.as_deref()?;
            let namespace_matches = !namespace.is_empty()
                && (option
                    .csharp_namespace
                    .as_deref()
                    .is_some_and(|value| value.eq_ignore_ascii_case(&namespace))
                    || package.eq_ignore_ascii_case(&namespace));
            namespace_matches.then(|| package.to_string())
        });
        let Some(open_relative) = text[class_whole.end()..].find('{') else {
            continue;
        };
        let open = class_whole.end() + open_relative;
        let Some(close) = crate::find_matching_delimiter(text, open, b'{', b'}') else {
            continue;
        };
        let body = &text[open + 1..close];
        let body_offset = open + 1;
        for method in CS_METHOD.captures_iter(body) {
            let whole = method.get(0).expect("method");
            let name = method.get(1).map(|m| m.as_str()).unwrap_or("");
            let absolute = body_offset + whole.start();
            let range = line_range(source.content, absolute);
            let line = line_number(source.content, absolute);
            let target = match &package {
                Some(package) => format!("{package}.{service}/{name}"),
                None => format!("{service}/{name}"),
            };
            let mut facts = BTreeMap::new();
            facts.insert("source".to_string(), "csharp-grpc-server".to_string());
            facts.insert("grpc_service".to_string(), service.to_string());
            facts.insert("grpc_method".to_string(), name.to_string());
            if let Some(package) = &package {
                facts.insert("grpc_package".to_string(), package.clone());
            }
            records.push(EndpointRecord {
                endpoint: ExtractedEndpoint {
                    file_path: source.path.to_string(),
                    symbol_id: symbol_for_line(symbols, source.path, name, line),
                    role: "server".to_string(),
                    method: None,
                    target,
                    range: range.clone(),
                },
                evidence: ExtractedEvidence {
                    file_path: source.path.to_string(),
                    range,
                    extractor: "csharp-grpc-server".to_string(),
                    extractor_version: EXTRACTOR_VERSION.to_string(),
                    facts,
                },
            });
        }
    }
    records
}

static JS_ADD_SERVICE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?s)\.addService\(\s*([A-Za-z_$][A-Za-z0-9_$]*(?:\.[A-Za-z_$][A-Za-z0-9_$]*)+)\.service\s*,\s*\{([^}]*)\}"#,
    )
    .expect("regex")
});
static JS_HANDLER_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:^|,)\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?\s*:"#).expect("regex")
});

fn extract_js_servicers(
    source: &SourceFile<'_>,
    symbols: &[SymbolLocation<'_>],
) -> Vec<EndpointRecord> {
    let Ok(text) = std::str::from_utf8(source.content) else {
        return Vec::new();
    };
    let mut records = Vec::new();
    for captures in JS_ADD_SERVICE.captures_iter(text) {
        let whole = captures.get(0).expect("whole");
        let chain = captures.get(1).map(|m| m.as_str()).unwrap_or("");
        let handlers = captures.get(2).map(|m| m.as_str()).unwrap_or("");
        let segments: Vec<&str> = chain.split('.').collect();
        if segments.len() < 3 {
            continue;
        }
        let service = segments[segments.len() - 1];
        let package = segments[1..segments.len() - 1].join(".");
        for handler in JS_HANDLER_KEY.captures_iter(handlers) {
            let method = handler.get(1).map(|m| m.as_str()).unwrap_or("");
            let range = line_range(source.content, whole.start());
            let line = line_number(source.content, whole.start());
            let target = if package.is_empty() {
                format!("{service}/{method}")
            } else {
                format!("{package}.{service}/{method}")
            };
            let mut facts = BTreeMap::new();
            facts.insert("source".to_string(), "javascript-grpc-server".to_string());
            facts.insert("grpc_service".to_string(), service.to_string());
            facts.insert("grpc_method".to_string(), method.to_string());
            if !package.is_empty() {
                facts.insert("grpc_package".to_string(), package.to_string());
            }
            records.push(EndpointRecord {
                endpoint: ExtractedEndpoint {
                    file_path: source.path.to_string(),
                    symbol_id: symbol_for_line(symbols, source.path, method, line),
                    role: "server".to_string(),
                    method: None,
                    target,
                    range: range.clone(),
                },
                evidence: ExtractedEvidence {
                    file_path: source.path.to_string(),
                    range,
                    extractor: "javascript-grpc-server".to_string(),
                    extractor_version: EXTRACTOR_VERSION.to_string(),
                    facts,
                },
            });
        }
    }
    records
}

fn grpc_package_from_source(text: &str) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("// package:") {
            let package = rest.trim();
            if !package.is_empty() {
                return Some(package.to_string());
            }
        }
        if let Some(rest) = trimmed
            .strip_prefix("export const protobufPackage")
            .or_else(|| trimmed.strip_prefix("const protobufPackage"))
            .or_else(|| trimmed.strip_prefix("export const protobuf_package"))
        {
            if let Some((package, _)) = crate::parse_first_string(rest) {
                if valid_package(&package) {
                    return Some(package);
                }
            }
        }
        if let Some(rest) = trimmed.strip_prefix("from ") {
            if let Some((package, imported)) = rest.split_once(" import ") {
                let package = package.trim();
                if imported.contains("grpc") && valid_package(package) {
                    return Some(package.to_string());
                }
            }
        }
        if let Some(rest) = trimmed.strip_prefix("import ") {
            let module = rest.split_whitespace().next().unwrap_or("");
            if module.contains("grpc") {
                let base = module
                    .split('.')
                    .take_while(|part| !part.contains("pb2"))
                    .collect::<Vec<_>>()
                    .join(".");
                if valid_package(&base) {
                    return Some(base);
                }
            }
        }
    }
    None
}

fn imported_ts_package(
    source_path: &str,
    text: &str,
    packages: &BTreeMap<String, String>,
) -> Option<String> {
    for line in text.lines() {
        let trimmed = line.trim();
        let rest = if let Some(position) = trimmed.find(" from ") {
            &trimmed[position + " from ".len()..]
        } else if let Some(rest) = trimmed.strip_prefix("import ") {
            rest
        } else {
            continue;
        };
        let Some((specifier, _)) = crate::parse_first_string(rest) else {
            continue;
        };
        if !specifier.starts_with('.') {
            continue;
        }
        for candidate in resolve_relative_ts_path(source_path, &specifier) {
            if let Some(package) = packages.get(&candidate) {
                return Some(package.clone());
            }
        }
    }
    None
}

fn resolve_relative_ts_path(source_path: &str, specifier: &str) -> Vec<String> {
    let mut parts: Vec<&str> = source_path.split('/').collect();
    parts.pop();
    for part in specifier.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    let base = parts.join("/");
    if base.contains('.')
        && base
            .rsplit('/')
            .next()
            .is_some_and(|name| name.contains('.'))
    {
        return vec![base];
    }
    vec![
        format!("{base}.ts"),
        format!("{base}.tsx"),
        format!("{base}.js"),
        format!("{base}.jsx"),
        format!("{base}/index.ts"),
        format!("{base}/index.tsx"),
        format!("{base}/index.js"),
    ]
}

fn valid_package(value: &str) -> bool {
    !value.is_empty()
        && value.chars().all(|character| {
            character.is_ascii_alphanumeric() || character == '_' || character == '.'
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versioned_packages_do_not_cross_match() {
        let sources = vec![
            SourceFile {
                path: "proto/shop/v1/orders.proto",
                content: b"package shop.v1;\nservice OrderService {\n  rpc GetOrder (Req) returns (Resp);\n}\n",
            },
            SourceFile {
                path: "proto/shop/v2/orders.proto",
                content: b"package shop.v2;\nservice OrderService {\n  rpc GetOrder (Req) returns (Resp);\n}\n",
            },
            SourceFile {
                path: "backend/service.py",
                content: b"from shop.v1 import orders_pb2_grpc\n\nclass OrderServiceServicer:\n    def GetOrder(self, request, context):\n        pass\n",
            },
            SourceFile {
                path: "frontend/client.ts",
                content: b"// package: shop.v1\nconst client = new OrderServiceClient('localhost');\nexport function load() { return client.getOrder({}); }\n",
            },
        ];
        let bridges = extract_grpc_bridges(&sources, &[]);
        assert_eq!(bridges.len(), 3);
        assert!(bridges
            .iter()
            .all(|bridge| bridge.state == BridgeState::Confirmed));
        assert!(bridges.iter().all(|bridge| {
            bridge.evidence.iter().any(|evidence| {
                evidence.facts.get("grpc_package").map(String::as_str) == Some("shop.v1")
            })
        }));
        assert!(!bridges
            .iter()
            .any(|bridge| bridge.source.target.contains("shop.v2")));
    }

    #[test]
    fn resolves_compact_rpc_syntax_and_generated_typescript_package_imports() {
        let sources = vec![
            SourceFile {
                path: "proto/demo.proto",
                content: b"syntax = \"proto3\";\npackage oteldemo;\nservice CartService {\n  rpc GetCart(GetCartRequest) returns (Cart);\n  rpc AddItem(AddItemRequest) returns (Empty);\n}\n",
            },
            SourceFile {
                path: "src/frontend/protos/demo.ts",
                content: b"// Code generated by protoc-gen-ts_proto.\nexport const protobufPackage = \"oteldemo\";\nexport interface Cart {}\n",
            },
            SourceFile {
                path: "src/frontend/gateways/rpc/Cart.gateway.ts",
                content: b"import { CartServiceClient } from '../../protos/demo';\nconst client = new CartServiceClient('localhost', credentials);\nexport function load() { return client.getCart({ userId: '1' }); }\n",
            },
        ];
        let bridges = extract_grpc_bridges(&sources, &[]);
        assert_eq!(bridges.len(), 1);
        assert_eq!(bridges[0].state, BridgeState::Confirmed);
        assert!(bridges[0].evidence.iter().all(|evidence| evidence
            .facts
            .get("grpc_package")
            .map(String::as_str)
            == Some("oteldemo")));
    }

    #[test]
    fn extracts_non_python_grpc_servers_with_proto_package_options() {
        let proto = SourceFile {
            path: "proto/demo.proto",
            content: b"syntax = \"proto3\";\npackage shop.v1;\noption go_package = \"genproto/shop\";\noption csharp_namespace = \"Shop.V1\";\nservice CartService {\n  rpc GetCart (Req) returns (Resp);\n  rpc AddItem (Req) returns (Resp);\n}\n",
        };
        let go = SourceFile {
            path: "services/cart/main.go",
            content: b"package main\nimport (\n  pb \"example.com/project/genproto/shop\"\n)\ntype cartServer struct {\n  pb.UnimplementedCartServiceServer\n}\nfunc (s *cartServer) GetCart(ctx context.Context, req *pb.Req) (*pb.Resp, error) {\n  return nil, nil\n}\n",
        };
        let csharp = SourceFile {
            path: "services/cart/CartService.cs",
            content: b"using Shop.V1;\npublic class CartService : Shop.V1.CartService.CartServiceBase\n{\n    public override async Task<Resp> AddItem(Req request, ServerCallContext context)\n    {\n        return new Resp();\n    }\n}\n",
        };
        let js = SourceFile {
            path: "services/payment/index.js",
            content: b"server.addService(otelDemoPackage.shop.v1.CartService.service, { getCart: getCartHandler })\n",
        };
        let sources = vec![proto, go, csharp, js];
        let bridges = extract_grpc_bridges(&sources, &[]);
        assert_eq!(bridges.len(), 3);
        assert!(bridges
            .iter()
            .all(|bridge| bridge.state == BridgeState::Confirmed));
        assert!(bridges
            .iter()
            .any(|bridge| bridge.target.file_path == "services/cart/main.go"
                && bridge.target.target.contains("/GetCart")));
        assert!(bridges.iter().any(|bridge| bridge.target.file_path
            == "services/cart/CartService.cs"
            && bridge.target.target.contains("/AddItem")));
        assert!(bridges.iter().any(|bridge| bridge.target.file_path
            == "services/payment/index.js"
            && bridge.target.target.contains("/getCart")));
    }
}
