//! Evidence-backed cross-language bridge extraction for Phase 2:
//! HTTP/OpenAPI (JSON + YAML), Protobuf/gRPC, C-ABI FFI, message queues,
//! shared configuration and generated-code provenance.
//!
//! Extraction is passive: it reads source bytes and structured API documents,
//! never executes repository code and never guesses a confirmed relationship
//! from a name alone. A bridge requires matching method + normalized path from
//! two independent endpoint records.

use std::collections::BTreeMap;

mod ffi;
mod generated;
mod grpc;
mod http_python;
mod message;
mod shared_config;

pub use ffi::extract_ffi_bridges;
pub use generated::extract_generated_bridges;
pub use grpc::extract_grpc_bridges;
pub use message::extract_message_bridges;
pub use shared_config::extract_shared_config_bridges;

use pcara_semantic::{stable_id, BridgeKind, BridgeState, Confidence, SourceRange};

pub const EXTRACTOR_VERSION: &str = "1";

pub struct SourceFile<'a> {
    pub path: &'a str,
    pub content: &'a [u8],
}

pub struct SymbolLocation<'a> {
    pub symbol_id: &'a str,
    pub file_path: &'a str,
    pub name: &'a str,
    pub range: SourceRange,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedEndpoint {
    pub file_path: String,
    pub symbol_id: Option<String>,
    pub role: String,
    pub method: Option<String>,
    pub target: String,
    pub range: SourceRange,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedEvidence {
    pub file_path: String,
    pub range: SourceRange,
    pub extractor: String,
    pub extractor_version: String,
    pub facts: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtractedBridge {
    pub bridge_id: String,
    pub kind: BridgeKind,
    pub state: BridgeState,
    pub confidence: Confidence,
    pub source: ExtractedEndpoint,
    pub target: ExtractedEndpoint,
    pub evidence: Vec<ExtractedEvidence>,
}

#[derive(Clone, Debug)]
pub(crate) struct EndpointRecord {
    pub(crate) endpoint: ExtractedEndpoint,
    pub(crate) evidence: ExtractedEvidence,
}

/// Run all registered Phase 2 bridge extractors and return a deterministic,
/// deduplicated list.
pub fn extract_all_bridges(
    sources: &[SourceFile<'_>],
    symbols: &[SymbolLocation<'_>],
) -> Vec<ExtractedBridge> {
    let mut bridges = extract_http_bridges(sources, symbols);
    bridges.extend(extract_grpc_bridges(sources, symbols));
    bridges.extend(extract_ffi_bridges(sources, symbols));
    bridges.extend(extract_message_bridges(sources, symbols));
    bridges.extend(extract_shared_config_bridges(sources, symbols));
    bridges.extend(extract_generated_bridges(sources));
    bridges.sort_by(|a, b| a.bridge_id.cmp(&b.bridge_id));
    bridges.dedup_by(|a, b| a.bridge_id == b.bridge_id);
    bridges
}

pub(crate) fn symbol_for_line(
    symbols: &[SymbolLocation<'_>],
    file_path: &str,
    name: &str,
    line: u32,
) -> Option<String> {
    symbols
        .iter()
        .filter(|symbol| symbol.file_path == file_path && symbol.name == name)
        .min_by_key(|symbol| symbol.range.start_line.abs_diff(line))
        .or_else(|| {
            symbols
                .iter()
                .filter(|symbol| symbol.file_path == file_path)
                .filter(|symbol| symbol.range.start_line <= line && symbol.range.end_line >= line)
                .min_by_key(|symbol| symbol.range.byte_len())
        })
        .map(|symbol| symbol.symbol_id.to_string())
}

/// Extract HTTP/OpenAPI bridges from Python route decorators, OpenAPI JSON
/// documents and TypeScript/JavaScript client calls.
pub fn extract_http_bridges(
    sources: &[SourceFile<'_>],
    symbols: &[SymbolLocation<'_>],
) -> Vec<ExtractedBridge> {
    let mut server = Vec::new();
    let mut openapi = Vec::new();
    let mut client = Vec::new();
    let python_index = http_python::PythonRouteIndex::build(sources);
    for source in sources {
        let lower = source.path.to_ascii_lowercase();
        if lower.ends_with(".py") {
            server.extend(extract_python_routes(source, symbols, &python_index));
        } else if lower.ends_with(".json") || lower.ends_with(".yaml") || lower.ends_with(".yml") {
            openapi.extend(extract_openapi(source));
        } else if lower.ends_with(".ts")
            || lower.ends_with(".tsx")
            || lower.ends_with(".js")
            || lower.ends_with(".jsx")
        {
            client.extend(extract_typescript_clients(source, symbols));
        }
    }

    let mut bridges = Vec::new();
    for left in &server {
        for right in &client {
            if let Some(bridge) = correlate(left, right, BridgeKind::Http) {
                bridges.push(bridge);
            }
        }
    }
    for schema in &openapi {
        for right in &client {
            if let Some(bridge) = correlate(schema, right, BridgeKind::Http) {
                bridges.push(bridge);
            }
        }
        for right in &server {
            if let Some(bridge) = correlate(schema, right, BridgeKind::Http) {
                bridges.push(bridge);
            }
        }
    }
    bridges.sort_by(|a, b| a.bridge_id.cmp(&b.bridge_id));
    bridges.dedup_by(|a, b| a.bridge_id == b.bridge_id);
    bridges
}

fn correlate(
    left: &EndpointRecord,
    right: &EndpointRecord,
    kind: BridgeKind,
) -> Option<ExtractedBridge> {
    let left_path = normalize_path(&left.endpoint.target);
    let right_path = normalize_path(&right.endpoint.target);
    if left_path.is_empty() || left_path != right_path {
        return None;
    }
    let left_method = left.endpoint.method.as_deref().map(str::to_ascii_uppercase);
    let right_method = right
        .endpoint
        .method
        .as_deref()
        .map(str::to_ascii_uppercase);
    let methods_match = left_method.is_some() && left_method == right_method;
    let (state, confidence, relation) = if methods_match {
        (
            BridgeState::Confirmed,
            Confidence::High,
            "method_and_path_match",
        )
    } else if left_method.is_some() && right_method.is_some() {
        (
            BridgeState::Candidate,
            Confidence::Medium,
            "path_match_method_mismatch",
        )
    } else {
        (
            BridgeState::Candidate,
            Confidence::Low,
            "path_match_method_unknown",
        )
    };

    let mut evidence = vec![left.evidence.clone(), right.evidence.clone()];
    for item in &mut evidence {
        item.facts
            .insert("relation".to_string(), relation.to_string());
        item.facts
            .insert("normalized_path".to_string(), left_path.clone());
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
    let [source, target] = if left.endpoint.role == "client" {
        [right, left]
    } else {
        [left, right]
    };
    let source_endpoint = source.endpoint.clone();
    let target_endpoint = target.endpoint.clone();
    let bridge_id = stable_id(
        "bridge",
        &[
            kind.as_str(),
            state.as_str(),
            &source_endpoint.role,
            &source_endpoint.file_path,
            source_endpoint.method.as_deref().unwrap_or(""),
            &source_endpoint.target,
            &target_endpoint.role,
            &target_endpoint.file_path,
            target_endpoint.method.as_deref().unwrap_or(""),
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
        kind,
        state,
        confidence,
        source: source_endpoint,
        target: target_endpoint,
        evidence,
    })
}

fn extract_openapi(source: &SourceFile<'_>) -> Vec<EndpointRecord> {
    let Ok(text) = std::str::from_utf8(source.content) else {
        return Vec::new();
    };
    let lower = source.path.to_ascii_lowercase();
    let (document, format, extractor) = if lower.ends_with(".json") {
        let Ok(document) = serde_json::from_str::<serde_json::Value>(text) else {
            return Vec::new();
        };
        (document, "json", "openapi-json")
    } else if lower.ends_with(".yaml") || lower.ends_with(".yml") {
        let Ok(document) = yaml_serde::from_str::<serde_json::Value>(text) else {
            return Vec::new();
        };
        (document, "yaml", "openapi-yaml")
    } else {
        return Vec::new();
    };
    let Some(version) = document
        .get("openapi")
        .or_else(|| document.get("swagger"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_string)
    else {
        return Vec::new();
    };
    let Some(paths) = document.get("paths").and_then(serde_json::Value::as_object) else {
        return Vec::new();
    };
    let mut records = Vec::new();
    for (path, item) in paths {
        let Some(operations) = item.as_object() else {
            continue;
        };
        for (method, operation) in operations {
            let method_upper = method.to_ascii_uppercase();
            if !matches!(
                method_upper.as_str(),
                "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "OPTIONS" | "HEAD"
            ) {
                continue;
            }
            let match_start = find_bytes(source.content, path.as_bytes()).unwrap_or(0);
            let range = byte_range(
                source.content,
                match_start,
                (match_start + path.len()).min(source.content.len()),
            );
            let operation_id = operation
                .get("operationId")
                .and_then(serde_json::Value::as_str)
                .map(str::to_string);
            let mut facts = BTreeMap::new();
            facts.insert("source".to_string(), "openapi".to_string());
            facts.insert("format".to_string(), format.to_string());
            facts.insert("openapi_version".to_string(), version.clone());
            if let Some(operation_id) = operation_id.clone() {
                facts.insert("operation_id".to_string(), operation_id);
            }
            records.push(EndpointRecord {
                endpoint: ExtractedEndpoint {
                    file_path: source.path.to_string(),
                    symbol_id: None,
                    role: "schema".to_string(),
                    method: Some(method_upper),
                    target: path.clone(),
                    range: range.clone(),
                },
                evidence: ExtractedEvidence {
                    file_path: source.path.to_string(),
                    range,
                    extractor: extractor.to_string(),
                    extractor_version: EXTRACTOR_VERSION.to_string(),
                    facts,
                },
            });
        }
    }
    records
}

fn extract_python_routes(
    source: &SourceFile<'_>,
    symbols: &[SymbolLocation<'_>],
    python_index: &http_python::PythonRouteIndex,
) -> Vec<EndpointRecord> {
    let Ok(text) = std::str::from_utf8(source.content) else {
        return Vec::new();
    };
    let mut records = Vec::new();
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut offset = 0usize;
    let mut seen = std::collections::BTreeSet::new();
    for (index, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        let line_start = offset;
        offset += line.len();
        if !trimmed.starts_with('@') {
            continue;
        }
        let Some(open_paren) = trimmed.find('(') else {
            continue;
        };
        let decorator = &trimmed[1..open_paren];
        let Some((object, method_part)) = decorator.rsplit_once('.') else {
            continue;
        };
        let method_lower = method_part.trim().to_ascii_lowercase();
        let open_in_text = line_start + indent + open_paren;
        let close_in_text = find_matching_delimiter(text, open_in_text, b'(', b')')
            .unwrap_or(line_start + line.len().saturating_sub(1));
        let rest = text.get(open_in_text + 1..close_in_text).unwrap_or("");
        let Some((route_path, _)) = parse_first_string(rest) else {
            continue;
        };
        let mut methods: Vec<String> = Vec::new();
        if method_lower == "route" || method_lower == "api_route" {
            if let Some(method_pos) = rest.find("methods") {
                let after = &rest[method_pos..];
                let mut cursor = 0usize;
                while let Some(found) = parse_first_string(&after[cursor..]) {
                    let (candidate, consumed) = found;
                    if !candidate.is_empty() && candidate.chars().all(|c| c.is_ascii_alphabetic()) {
                        methods.push(candidate.to_ascii_uppercase());
                    }
                    cursor += consumed;
                    if cursor >= after.len() {
                        break;
                    }
                    // Advance past the next quote to find additional method strings.
                    let remaining = &after[cursor..];
                    if let Some(next_quote) = remaining.find(['\'', '"']) {
                        cursor += next_quote;
                    } else {
                        break;
                    }
                }
            }
            if methods.is_empty() {
                methods.push("GET".to_string());
            }
        } else if matches!(
            method_lower.as_str(),
            "get" | "post" | "put" | "patch" | "delete" | "head" | "options"
        ) {
            methods.push(method_lower.to_ascii_uppercase());
        } else {
            continue;
        }
        let newlines_in_call = text
            .get(line_start..close_in_text)
            .map(|slice| slice.bytes().filter(|byte| *byte == b'\n').count())
            .unwrap_or(0);
        let handler_start = index.saturating_add(1).saturating_add(newlines_in_call);
        let handler_name = lines
            .get(handler_start..)
            .unwrap_or(&[])
            .iter()
            .map(|line| line.trim_start())
            .find(|line| !line.is_empty() && !line.starts_with('@') && !line.starts_with('#'))
            .and_then(|line| {
                line.strip_prefix("async def ")
                    .or_else(|| line.strip_prefix("def "))
                    .and_then(|rest| rest.split('(').next())
                    .map(str::trim)
                    .map(str::to_string)
            });
        let symbol_id = handler_name.as_deref().and_then(|name| {
            symbols
                .iter()
                .filter(|symbol| symbol.file_path == source.path && symbol.name == name)
                .min_by_key(|symbol| symbol.range.start_line.saturating_sub(index as u32 + 1))
                .map(|symbol| symbol.symbol_id.to_string())
        });
        let range = byte_range(
            source.content,
            line_start + indent,
            line_start + line.trim_end().len(),
        );
        let prefixes: Vec<String> = python_index
            .prefixes_for(source.path, object.trim())
            .map(|values| values.to_vec())
            .filter(|values| !values.is_empty())
            .unwrap_or_else(|| vec![String::new()]);
        for prefix in prefixes {
            let target = http_python::join_paths(&[&prefix, &route_path]);
            for method in &methods {
                if !seen.insert((target.clone(), method.clone(), prefix.clone())) {
                    continue;
                }
                let mut facts = BTreeMap::new();
                facts.insert("source".to_string(), "python-route-decorator".to_string());
                if let Some(handler) = &handler_name {
                    facts.insert("handler".to_string(), handler.clone());
                }
                if !prefix.is_empty() {
                    facts.insert("resolved_prefix".to_string(), prefix.clone());
                }
                records.push(EndpointRecord {
                    endpoint: ExtractedEndpoint {
                        file_path: source.path.to_string(),
                        symbol_id: symbol_id.clone(),
                        role: "server".to_string(),
                        method: Some(method.clone()),
                        target: target.clone(),
                        range: range.clone(),
                    },
                    evidence: ExtractedEvidence {
                        file_path: source.path.to_string(),
                        range: range.clone(),
                        extractor: "python-route-decorator".to_string(),
                        extractor_version: EXTRACTOR_VERSION.to_string(),
                        facts,
                    },
                });
            }
        }
    }
    records
}

pub(crate) fn find_matching_delimiter(
    text: &str,
    open_index: usize,
    open: u8,
    close: u8,
) -> Option<usize> {
    let bytes = text.as_bytes();
    if bytes.get(open_index).copied() != Some(open) {
        return None;
    }
    let mut depth = 0usize;
    let mut quote: Option<u8> = None;
    let mut escaped = false;
    for (index, byte) in bytes.iter().copied().enumerate().skip(open_index) {
        if let Some(active_quote) = quote {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == active_quote {
                quote = None;
            }
            continue;
        }
        match byte {
            b'\'' | b'"' | b'`' => quote = Some(byte),
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                if depth == 0 && byte == close {
                    return Some(index);
                }
            }
            _ => {}
        }
    }
    None
}

fn extract_typescript_clients(
    source: &SourceFile<'_>,
    symbols: &[SymbolLocation<'_>],
) -> Vec<EndpointRecord> {
    let Ok(text) = std::str::from_utf8(source.content) else {
        return Vec::new();
    };
    let mut records = Vec::new();
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let mut offset = 0usize;
    for (index, line) in lines.iter().enumerate() {
        let line_start = offset;
        offset += line.len();
        let mut searches: Vec<(&str, Option<String>, usize)> = Vec::new();
        if let Some(pos) = line.find("fetch(") {
            let method = extract_js_method(line, pos + "fetch(".len());
            searches.push(("fetch", method, pos + "fetch(".len()));
        }
        for callee in ["axios", "api", "client", "http", "request"] {
            for method in ["get", "post", "put", "patch", "delete"] {
                let needle = format!("{callee}.{method}(");
                if let Some(pos) = line.find(&needle) {
                    searches.push((
                        callee,
                        Some(method.to_ascii_uppercase()),
                        pos + needle.len(),
                    ));
                }
            }
        }
        for (callee, method, arg_start) in searches {
            let Some((target, consumed)) = parse_first_string(&line[arg_start..]) else {
                continue;
            };
            if !(target.starts_with('/')
                || target.starts_with("http://")
                || target.starts_with("https://"))
            {
                continue;
            }
            let method = method.or_else(|| extract_js_method(line, arg_start + consumed));
            let method = method.unwrap_or_else(|| "GET".to_string());
            let range = byte_range(
                source.content,
                line_start,
                line_start + line.trim_end().len(),
            );
            let symbol_id = symbols
                .iter()
                .filter(|symbol| {
                    symbol.file_path == source.path
                        && symbol.range.start_line <= index as u32 + 1
                        && symbol.range.end_line > index as u32
                })
                .min_by_key(|symbol| symbol.range.byte_len())
                .map(|symbol| symbol.symbol_id.to_string());
            let mut facts = BTreeMap::new();
            facts.insert("source".to_string(), "typescript-http-client".to_string());
            facts.insert("callee".to_string(), callee.to_string());
            records.push(EndpointRecord {
                endpoint: ExtractedEndpoint {
                    file_path: source.path.to_string(),
                    symbol_id,
                    role: "client".to_string(),
                    method: Some(method),
                    target,
                    range: range.clone(),
                },
                evidence: ExtractedEvidence {
                    file_path: source.path.to_string(),
                    range,
                    extractor: "typescript-http-client".to_string(),
                    extractor_version: EXTRACTOR_VERSION.to_string(),
                    facts,
                },
            });
        }
    }
    records.extend(extract_generated_sdk_clients(source, symbols));
    records
}

fn extract_generated_sdk_clients(
    source: &SourceFile<'_>,
    symbols: &[SymbolLocation<'_>],
) -> Vec<EndpointRecord> {
    let Ok(text) = std::str::from_utf8(source.content) else {
        return Vec::new();
    };
    if !(text.contains("@hey-api/openapi-ts") || text.contains("openapi-ts")) {
        return Vec::new();
    }
    let bytes = text.as_bytes();
    let mut records = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for (lower, upper) in [
        ("get", "GET"),
        ("post", "POST"),
        ("put", "PUT"),
        ("patch", "PATCH"),
        ("delete", "DELETE"),
    ] {
        let needle = format!(".{lower}");
        let mut search = 0usize;
        while let Some(relative) = text[search..].find(&needle) {
            let dot = search + relative;
            let mut cursor = dot + needle.len();
            search = cursor;
            while bytes
                .get(cursor)
                .is_some_and(|byte| byte.is_ascii_whitespace())
            {
                cursor += 1;
            }
            if bytes.get(cursor) == Some(&b'<') {
                let mut depth = 0usize;
                while cursor < bytes.len() {
                    match bytes[cursor] {
                        b'<' => depth += 1,
                        b'>' => {
                            depth = depth.saturating_sub(1);
                            if depth == 0 {
                                cursor += 1;
                                break;
                            }
                        }
                        _ => {}
                    }
                    cursor += 1;
                }
            }
            while bytes
                .get(cursor)
                .is_some_and(|byte| byte.is_ascii_whitespace())
            {
                cursor += 1;
            }
            if bytes.get(cursor) != Some(&b'(') {
                continue;
            }
            cursor += 1;
            while bytes
                .get(cursor)
                .is_some_and(|byte| byte.is_ascii_whitespace())
            {
                cursor += 1;
            }
            if bytes.get(cursor) != Some(&b'{') {
                continue;
            }
            let Some(close) = find_matching_delimiter(text, cursor, b'{', b'}') else {
                continue;
            };
            let object = text.get(cursor + 1..close).unwrap_or("");
            let Some(target) = object_string_property(object, "url") else {
                continue;
            };
            if !(target.starts_with('/')
                || target.starts_with("http://")
                || target.starts_with("https://"))
            {
                continue;
            }
            let line_start = text[..dot].rfind('\n').map(|index| index + 1).unwrap_or(0);
            let line_end = text[dot..]
                .find('\n')
                .map(|index| dot + index)
                .unwrap_or(text.len());
            let line_end = text
                .get(line_start..line_end)
                .map(|line| line_start + line.trim_end().len())
                .unwrap_or(line_end);
            if !seen.insert((line_start, upper.to_string(), target.clone())) {
                continue;
            }
            let line_number = 1 + text[..dot].bytes().filter(|byte| *byte == b'\n').count() as u32;
            let range = byte_range(source.content, line_start, line_end);
            let symbol_id = symbols
                .iter()
                .filter(|symbol| {
                    symbol.file_path == source.path
                        && symbol.range.start_line <= line_number
                        && symbol.range.end_line >= line_number
                })
                .min_by_key(|symbol| symbol.range.byte_len())
                .map(|symbol| symbol.symbol_id.to_string());
            let mut facts = BTreeMap::new();
            facts.insert(
                "source".to_string(),
                "typescript-generated-sdk-client".to_string(),
            );
            facts.insert("callee".to_string(), "generated-sdk".to_string());
            records.push(EndpointRecord {
                endpoint: ExtractedEndpoint {
                    file_path: source.path.to_string(),
                    symbol_id,
                    role: "client".to_string(),
                    method: Some(upper.to_string()),
                    target,
                    range: range.clone(),
                },
                evidence: ExtractedEvidence {
                    file_path: source.path.to_string(),
                    range,
                    extractor: "typescript-generated-sdk-client".to_string(),
                    extractor_version: EXTRACTOR_VERSION.to_string(),
                    facts,
                },
            });
        }
    }
    records
}

pub(crate) fn object_string_property(object: &str, key: &str) -> Option<String> {
    let mut search = 0usize;
    while let Some(relative) = object[search..].find(key) {
        let start = search + relative;
        let end = start + key.len();
        let before_ok = start == 0
            || !object.as_bytes()[start - 1].is_ascii_alphanumeric()
                && object.as_bytes()[start - 1] != b'_';
        let after_ok = end == object.len()
            || !object.as_bytes()[end].is_ascii_alphanumeric() && object.as_bytes()[end] != b'_';
        search = end;
        if !before_ok || !after_ok {
            continue;
        }
        let rest = object[end..].trim_start();
        let Some(rest) = rest.strip_prefix(':') else {
            continue;
        };
        let rest = rest.trim_start();
        if !rest.starts_with(['\'', '"', '`']) {
            continue;
        }
        if let Some((value, _)) = parse_first_string(rest) {
            return Some(value);
        }
    }
    None
}

fn extract_js_method(line: &str, start: usize) -> Option<String> {
    let slice = line.get(start..)?;
    let method_pos = slice.find("method")?;
    let after = &slice[method_pos..];
    let (value, _) = parse_first_string(after)?;
    if value.is_empty() {
        None
    } else {
        Some(value.to_ascii_uppercase())
    }
}

pub(crate) fn parse_first_string(input: &str) -> Option<(String, usize)> {
    let quote_pos = input.find(['\'', '"', '`'])?;
    let quote = input.as_bytes()[quote_pos] as char;
    let mut result = String::new();
    let mut escaped = false;
    for (offset, character) in input[quote_pos + 1..].char_indices() {
        if escaped {
            result.push(character);
            escaped = false;
            continue;
        }
        if character == '\\' {
            escaped = true;
            continue;
        }
        if character == quote {
            return Some((
                normalize_client_template(&result),
                quote_pos + 1 + offset + 1,
            ));
        }
        result.push(character);
    }
    None
}

fn normalize_client_template(value: &str) -> String {
    let mut result = String::new();
    let mut chars = value.chars().peekable();
    while let Some(character) = chars.next() {
        if character == '$' && chars.peek() == Some(&'{') {
            chars.next();
            let mut depth = 1usize;
            for next in chars.by_ref() {
                if next == '{' {
                    depth += 1;
                } else if next == '}' {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                }
            }
            result.push_str("{param}");
        } else {
            result.push(character);
        }
    }
    result
}

fn normalize_path(raw: &str) -> String {
    let mut value = raw.trim().to_string();
    if let Some(scheme) = value.find("://") {
        let rest = &value[scheme + 3..];
        value = rest
            .find('/')
            .map(|index| rest[index..].to_string())
            .unwrap_or_else(|| "/".to_string());
    }
    if value.is_empty() {
        return value;
    }
    if !value.starts_with('/') {
        value.insert(0, '/');
    }
    if value.len() > 1 && value.ends_with('/') {
        value.pop();
    }
    let mut normalized = String::new();
    let mut chars = value.chars().peekable();
    while let Some(character) = chars.next() {
        if character == '$' && chars.peek() == Some(&'{') {
            chars.next();
            for next in chars.by_ref() {
                if next == '}' {
                    break;
                }
            }
            normalized.push_str("{param}");
        } else if character == '{' {
            for next in chars.by_ref() {
                if next == '}' {
                    break;
                }
            }
            normalized.push_str("{param}");
        } else if character == ':' {
            while let Some(next) = chars.peek() {
                if next.is_ascii_alphanumeric() || *next == '_' {
                    chars.next();
                } else {
                    break;
                }
            }
            normalized.push_str("{param}");
        } else {
            normalized.push(character);
        }
    }
    normalized
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

pub(crate) fn byte_range(content: &[u8], start: usize, end: usize) -> SourceRange {
    let start = start.min(content.len());
    let end = end.max(start).min(content.len());
    let start_line = 1 + content[..start]
        .iter()
        .filter(|byte| **byte == b'\n')
        .count() as u32;
    let end_line = 1 + content[..end].iter().filter(|byte| **byte == b'\n').count() as u32;
    SourceRange::new(
        start_line,
        character_column(content, start),
        end_line,
        character_column(content, end),
        start as u64,
        end as u64,
    )
}

fn character_column(content: &[u8], byte_offset: usize) -> u32 {
    let offset = byte_offset.min(content.len());
    let line_start = content[..offset]
        .iter()
        .rposition(|byte| *byte == b'\n')
        .map(|index| index + 1)
        .unwrap_or(0);
    1 + String::from_utf8_lossy(&content[line_start..offset])
        .chars()
        .count() as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_path_parameters() {
        assert_eq!(normalize_path("/orders/{id}"), "/orders/{param}");
        assert_eq!(normalize_path("/orders/:order_id/"), "/orders/{param}");
        assert_eq!(
            normalize_path("http://localhost:3000/api/orders/${id}"),
            "/api/orders/{param}"
        );
    }

    #[test]
    fn confirms_matching_method_and_path_and_flags_method_mismatch() {
        let sources = vec![
            SourceFile {
                path: "backend/app.py",
                content: b"@app.post('/orders')\ndef create_order():\n    pass\n",
            },
            SourceFile {
                path: "frontend/client.ts",
                content: b"export function create() { return axios.post('/orders', {}); }\n",
            },
            SourceFile {
                path: "frontend/bad.ts",
                content: b"export function wrong() { return fetch('/orders'); }\n",
            },
            SourceFile {
                path: "frontend/unrelated.ts",
                content: b"export function other() { return fetch('/health'); }\n",
            },
        ];
        let bridges = extract_http_bridges(&sources, &[]);
        assert_eq!(bridges.len(), 2);
        assert!(bridges
            .iter()
            .any(|bridge| bridge.state == BridgeState::Confirmed
                && bridge.target.file_path == "frontend/client.ts"));
        assert!(bridges
            .iter()
            .any(|bridge| bridge.state == BridgeState::Candidate
                && bridge.target.file_path == "frontend/bad.ts"));
        assert!(!bridges
            .iter()
            .any(|bridge| bridge.target.file_path == "frontend/unrelated.ts"));
    }

    #[test]
    fn links_openapi_operation_to_server_and_client() {
        let sources = vec![
            SourceFile {
                path: "shared/openapi.json",
                content: br#"{"openapi":"3.0.0","paths":{"/orders/{id}":{"get":{"operationId":"getOrder"}}}}"#,
            },
            SourceFile {
                path: "backend/app.py",
                content: b"@app.get('/orders/{id}')\ndef get_order(id):\n    pass\n",
            },
            SourceFile {
                path: "frontend/client.ts",
                content: b"export const load = (id: string) => fetch(`/orders/${id}`);\n",
            },
        ];
        let bridges = extract_http_bridges(&sources, &[]);
        assert_eq!(bridges.len(), 3);
        assert!(bridges
            .iter()
            .all(|bridge| bridge.state == BridgeState::Confirmed));
        assert_eq!(
            bridges
                .iter()
                .filter(|bridge| bridge
                    .evidence
                    .iter()
                    .any(|e| e.extractor == "openapi-json"))
                .count(),
            2
        );
    }

    #[test]
    fn yaml_openapi_operations_correlate_with_server_and_client() {
        let sources = vec![
            SourceFile {
                path: "shared/openapi.yaml",
                content: b"openapi: 3.0.3\ninfo:\n  title: Inventory\n  version: 1.0.0\npaths:\n  /inventory/{item_id}:\n    get:\n      operationId: getItem\n  /inventory:\n    post:\n      operationId: createItem\n",
            },
            SourceFile {
                path: "backend/app.py",
                content: b"@app.get('/inventory/{item_id}')\ndef get_item(item_id):\n    pass\n\n@app.post('/inventory')\ndef create_item():\n    pass\n",
            },
            SourceFile {
                path: "frontend/client.ts",
                content: b"export const load = (id: string) => fetch(`/inventory/${id}`);\nexport const create = () => axios.post('/inventory', {});\n",
            },
        ];
        let bridges = extract_http_bridges(&sources, &[]);
        assert_eq!(bridges.len(), 6);
        assert!(bridges
            .iter()
            .all(|bridge| bridge.state == BridgeState::Confirmed));
        assert_eq!(
            bridges
                .iter()
                .filter(|bridge| bridge
                    .evidence
                    .iter()
                    .any(|evidence| evidence.extractor == "openapi-yaml"
                        && evidence.facts.get("format").map(String::as_str) == Some("yaml")))
                .count(),
            4
        );

        let not_openapi = vec![SourceFile {
            path: "shared/config.yaml",
            content: b"service: orders\npaths:\n  /orders: value\n",
        }];
        assert!(extract_http_bridges(&not_openapi, &[]).is_empty());
        let malformed = vec![SourceFile {
            path: "shared/broken.yaml",
            content: b"openapi: [unterminated\n",
        }];
        assert!(extract_http_bridges(&malformed, &[]).is_empty());
    }

    #[test]
    fn resolves_fastapi_router_prefixes_and_generated_sdk_clients() {
        let sources = vec![
            SourceFile {
                path: "backend/app/core/config.py",
                content: b"class Settings:\n    API_V1_STR: str = \"/api/v1\"\n\nsettings = Settings()\n",
            },
            SourceFile {
                path: "backend/app/api/routes/items.py",
                content: b"from fastapi import APIRouter\n\nrouter = APIRouter(prefix=\"/items\")\n\n@router.get(\n    \"/\",\n    response_model=list,\n)\ndef read_items():\n    pass\n\n@router.post(\"/\")\ndef create_item():\n    pass\n",
            },
            SourceFile {
                path: "backend/app/api/main.py",
                content: b"from fastapi import APIRouter\nfrom app.api.routes import items\n\napi_router = APIRouter()\napi_router.include_router(items.router)\n",
            },
            SourceFile {
                path: "backend/app/main.py",
                content: b"from fastapi import FastAPI\nfrom app.api.main import api_router\nfrom app.core.config import settings\n\napp = FastAPI()\napp.include_router(api_router, prefix=settings.API_V1_STR)\n",
            },
            SourceFile {
                path: "frontend/src/client/sdk.gen.ts",
                content: b"// This file is auto-generated by @hey-api/openapi-ts\nexport class ItemsService {\n  static read(options: any) {\n    return (options.client ?? client).get<Resp, Err, boolean>({\n      responseType: 'json',\n      url: '/api/v1/items/',\n      ...options\n    });\n  }\n  static create(options: any) {\n    return (options.client ?? client).post<Resp, Err, boolean>({ url: '/api/v1/items/', ...options });\n  }\n}\n",
            },
        ];
        let bridges = extract_http_bridges(&sources, &[]);
        assert_eq!(bridges.len(), 4);
        let confirmed: Vec<_> = bridges
            .iter()
            .filter(|bridge| bridge.state == BridgeState::Confirmed)
            .collect();
        assert_eq!(confirmed.len(), 2);
        assert_eq!(
            bridges
                .iter()
                .filter(|bridge| bridge.state == BridgeState::Candidate)
                .count(),
            2
        );
        assert!(confirmed.iter().any(|bridge| {
            bridge.source.method.as_deref() == Some("GET")
                && bridge.target.target == "/api/v1/items/"
                && bridge.target.file_path == "frontend/src/client/sdk.gen.ts"
        }));
        assert!(confirmed.iter().any(|bridge| {
            bridge.source.method.as_deref() == Some("POST")
                && bridge.target.target == "/api/v1/items/"
        }));
    }
}
