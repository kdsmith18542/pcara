//! Protobuf/gRPC bridge extractor.
//!
//! Correlates `.proto` service RPC declarations with Python servicer methods
//! and TypeScript/JavaScript generated client calls by versioned package,
//! service and method identity. Package mismatches are never bridged.

use std::collections::BTreeMap;

use pcara_semantic::{stable_id, BridgeKind, BridgeState, Confidence};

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
    for source in sources {
        let lower = source.path.to_ascii_lowercase();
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
        } else if lower.ends_with(".ts")
            || lower.ends_with(".tsx")
            || lower.ends_with(".js")
            || lower.ends_with(".jsx")
        {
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
}
