//! C-ABI FFI bridge extractor.
//!
//! Correlates C/C++ header declarations with Python ctypes/CFFI consumers and
//! Rust `extern "C"` consumers/exporters. A bridge is only emitted when two
//! independent endpoint records agree on the exported symbol name.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use pcara_semantic::{stable_id, BridgeKind, BridgeState, Confidence};

use crate::{
    byte_range, symbol_for_line, EndpointRecord, ExtractedBridge, ExtractedEndpoint,
    ExtractedEvidence, SourceFile, SymbolLocation, EXTRACTOR_VERSION,
};

pub fn extract_ffi_bridges(
    sources: &[SourceFile<'_>],
    symbols: &[SymbolLocation<'_>],
) -> Vec<ExtractedBridge> {
    let mut producers = Vec::new();
    let mut consumers = Vec::new();
    for source in sources {
        let lower = source.path.to_ascii_lowercase();
        if lower.ends_with(".h") || lower.ends_with(".hpp") || lower.ends_with(".hh") {
            producers.extend(extract_c_headers(source));
        } else if lower.ends_with(".py") {
            consumers.extend(extract_python_consumers(source, symbols));
        } else if lower.ends_with(".rs") {
            let (produced, consumed) = extract_rust_ffi(source, symbols);
            producers.extend(produced);
            consumers.extend(consumed);
        }
    }
    let mut bridges = Vec::new();
    for producer in &producers {
        for consumer in &consumers {
            if let Some(bridge) = correlate_ffi(producer, consumer) {
                bridges.push(bridge);
            }
        }
    }
    bridges.sort_by(|a, b| a.bridge_id.cmp(&b.bridge_id));
    bridges.dedup_by(|a, b| a.bridge_id == b.bridge_id);
    bridges
}

fn correlate_ffi(left: &EndpointRecord, right: &EndpointRecord) -> Option<ExtractedBridge> {
    if left.endpoint.role == right.endpoint.role {
        return None;
    }
    if left.endpoint.target != right.endpoint.target {
        return None;
    }
    let [producer, consumer] = if left.endpoint.role == "consumer" {
        [right, left]
    } else {
        [left, right]
    };
    let mut evidence = vec![producer.evidence.clone(), consumer.evidence.clone()];
    for item in &mut evidence {
        item.facts
            .insert("relation".to_string(), "symbol_name_match".to_string());
        item.facts
            .insert("symbol".to_string(), left.endpoint.target.clone());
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
    let source_endpoint = producer.endpoint.clone();
    let target_endpoint = consumer.endpoint.clone();
    let bridge_id = stable_id(
        "bridge",
        &[
            BridgeKind::Ffi.as_str(),
            BridgeState::Confirmed.as_str(),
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
        kind: BridgeKind::Ffi,
        state: BridgeState::Confirmed,
        confidence: Confidence::High,
        source: source_endpoint,
        target: target_endpoint,
        evidence,
    })
}

fn extract_c_headers(source: &SourceFile<'_>) -> Vec<EndpointRecord> {
    let Ok(text) = std::str::from_utf8(source.content) else {
        return Vec::new();
    };
    let mut records = Vec::new();
    let mut seen = BTreeSet::new();
    let mut offset = 0usize;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        let line_start = offset;
        offset += line.len();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with("//")
            || trimmed.starts_with("/*")
            || trimmed.starts_with('*')
            || trimmed.starts_with("typedef")
            || trimmed.starts_with("struct")
            || trimmed.starts_with("enum")
            || trimmed.starts_with("extern \"C\"")
            || !trimmed.contains('(')
            || !trimmed.contains(')')
            || !trimmed.ends_with(';')
        {
            continue;
        }
        let Some(open) = trimmed.find('(') else {
            continue;
        };
        let before = &trimmed[..open];
        let Some(name) = before
            .split_whitespace()
            .last()
            .map(|token| token.trim_matches('*'))
            .filter(|token| {
                !token.is_empty()
                    && !matches!(
                        *token,
                        "if" | "for" | "while" | "switch" | "sizeof" | "return"
                    )
                    && token
                        .chars()
                        .all(|character| character.is_ascii_alphanumeric() || character == '_')
            })
        else {
            continue;
        };
        if !seen.insert(name.to_string()) {
            continue;
        }
        let range = byte_range(
            source.content,
            line_start,
            line_start + line.trim_end().len(),
        );
        let mut facts = BTreeMap::new();
        facts.insert("source".to_string(), "c-header".to_string());
        facts.insert("symbol".to_string(), name.to_string());
        records.push(EndpointRecord {
            endpoint: ExtractedEndpoint {
                file_path: source.path.to_string(),
                symbol_id: None,
                role: "producer".to_string(),
                method: None,
                target: name.to_string(),
                range: range.clone(),
            },
            evidence: ExtractedEvidence {
                file_path: source.path.to_string(),
                range,
                extractor: "c-header".to_string(),
                extractor_version: EXTRACTOR_VERSION.to_string(),
                facts,
            },
        });
    }
    records
}

fn extract_python_consumers(
    source: &SourceFile<'_>,
    symbols: &[SymbolLocation<'_>],
) -> Vec<EndpointRecord> {
    let Ok(text) = std::str::from_utf8(source.content) else {
        return Vec::new();
    };
    if !(text.contains("ctypes") || text.contains("cffi")) {
        return Vec::new();
    }
    let wrapper_mode = text.contains("load_library(")
        || text.contains("LibraryLoader")
        || text.contains("ctypesgen")
        || (text.contains("_libs[") && text.contains("ctypes"));
    let mut libraries = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        for marker in ["CDLL(", "cdll.LoadLibrary(", "ffi.dlopen(", "dlopen("] {
            if let Some(pos) = trimmed.find(marker) {
                let before = &trimmed[..pos];
                let lhs = before.split('=').next().unwrap_or(before).trim();
                let name = lhs.split_whitespace().last().unwrap_or("");
                if !name.is_empty()
                    && name
                        .chars()
                        .all(|character| character.is_ascii_alphanumeric() || character == '_')
                {
                    libraries.insert(name.to_string());
                }
            }
        }
    }
    let mut records = Vec::new();
    let mut seen = BTreeSet::new();
    let mut offset = 0usize;
    for (index, line) in text.split_inclusive('\n').enumerate() {
        let line_start = offset;
        offset += line.len();
        let line_number = index as u32 + 1;
        if wrapper_mode {
            for marker in [".has(", ".get("] {
                let mut search_start = 0usize;
                while let Some(relative) = line[search_start..].find(marker) {
                    let position = search_start + relative;
                    let arg_start = position + marker.len();
                    search_start = arg_start;
                    let Some((name, _)) = crate::parse_first_string(&line[arg_start..]) else {
                        continue;
                    };
                    if !is_python_symbol(&name) || !seen.insert(name.clone()) {
                        continue;
                    }
                    push_python_consumer(
                        source,
                        symbols,
                        &mut records,
                        &name,
                        line_start,
                        line.trim_end().len(),
                        line_number,
                        "python-ctypesgen-wrapper",
                        "python-ctypesgen-wrapper",
                    );
                }
            }
        }
        if libraries.is_empty() {
            continue;
        }
        for library in &libraries {
            if let Some(position) = line.find("getattr(") {
                let arg_start = position + "getattr(".len();
                if let Some((name, _)) = crate::parse_first_string(&line[arg_start..]) {
                    if is_python_symbol(&name)
                        && line[..position].contains(library)
                        && seen.insert(name.clone())
                    {
                        push_python_consumer(
                            source,
                            symbols,
                            &mut records,
                            &name,
                            line_start,
                            line.trim_end().len(),
                            line_number,
                            "python-ctypes-cffi",
                            "python-ctypes-getattr",
                        );
                    }
                }
            }
            let needle = format!("{library}.");
            let mut search_start = 0usize;
            while let Some(relative) = line[search_start..].find(&needle) {
                let position = search_start + relative;
                let rest = &line[position + needle.len()..];
                let name: String = rest
                    .chars()
                    .take_while(|character| character.is_ascii_alphanumeric() || *character == '_')
                    .collect();
                search_start = position + needle.len();
                if name.is_empty()
                    || matches!(name.as_str(), "argtypes" | "restype" | "errcheck")
                    || !seen.insert(name.clone())
                {
                    continue;
                }
                push_python_consumer(
                    source,
                    symbols,
                    &mut records,
                    &name,
                    line_start,
                    line.trim_end().len(),
                    line_number,
                    "python-ctypes-cffi",
                    "python-ctypes-cffi",
                );
            }
        }
    }
    records
}

fn is_python_symbol(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .next()
            .is_some_and(|character| character.is_ascii_alphabetic() || character == '_')
        && name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || character == '_')
        && !matches!(
            name,
            "argtypes" | "restype" | "errcheck" | "cdecl" | "stdcall"
        )
}

#[allow(clippy::too_many_arguments)]
fn push_python_consumer(
    source: &SourceFile<'_>,
    symbols: &[SymbolLocation<'_>],
    records: &mut Vec<EndpointRecord>,
    name: &str,
    line_start: usize,
    line_len: usize,
    line_number: u32,
    extractor: &str,
    source_fact: &str,
) {
    let range = byte_range(source.content, line_start, line_start + line_len);
    let mut facts = BTreeMap::new();
    facts.insert("source".to_string(), source_fact.to_string());
    facts.insert("symbol".to_string(), name.to_string());
    records.push(EndpointRecord {
        endpoint: ExtractedEndpoint {
            file_path: source.path.to_string(),
            symbol_id: symbol_for_line(symbols, source.path, name, line_number),
            role: "consumer".to_string(),
            method: None,
            target: name.to_string(),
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

fn extract_rust_ffi(
    source: &SourceFile<'_>,
    symbols: &[SymbolLocation<'_>],
) -> (Vec<EndpointRecord>, Vec<EndpointRecord>) {
    let Ok(text) = std::str::from_utf8(source.content) else {
        return (Vec::new(), Vec::new());
    };
    let mut producers = Vec::new();
    let mut consumers = Vec::new();
    let mut in_extern_block = false;
    let mut block_depth = 0usize;
    let mut seen = BTreeSet::new();
    let mut offset = 0usize;
    for (index, line) in text.split_inclusive('\n').enumerate() {
        let trimmed = line.trim();
        let line_start = offset;
        offset += line.len();
        if trimmed.contains("extern \"C\" {") || trimmed.contains("extern \"C\"{") {
            in_extern_block = true;
            block_depth = 1;
            continue;
        }
        if in_extern_block {
            if trimmed.contains('}') {
                block_depth = block_depth.saturating_sub(1);
                if block_depth == 0 {
                    in_extern_block = false;
                }
            }
            if let Some(pos) = trimmed.find("fn ") {
                let rest = &trimmed[pos + 3..];
                let name: String = rest
                    .chars()
                    .take_while(|character| character.is_ascii_alphanumeric() || *character == '_')
                    .collect();
                if !name.is_empty() && seen.insert(name.clone()) {
                    let range = byte_range(
                        source.content,
                        line_start,
                        line_start + line.trim_end().len(),
                    );
                    let mut facts = BTreeMap::new();
                    facts.insert("source".to_string(), "rust-extern-c".to_string());
                    facts.insert("symbol".to_string(), name.clone());
                    consumers.push(EndpointRecord {
                        endpoint: ExtractedEndpoint {
                            file_path: source.path.to_string(),
                            symbol_id: symbol_for_line(
                                symbols,
                                source.path,
                                &name,
                                index as u32 + 1,
                            ),
                            role: "consumer".to_string(),
                            method: None,
                            target: name,
                            range: range.clone(),
                        },
                        evidence: ExtractedEvidence {
                            file_path: source.path.to_string(),
                            range,
                            extractor: "rust-extern-c".to_string(),
                            extractor_version: EXTRACTOR_VERSION.to_string(),
                            facts,
                        },
                    });
                }
            }
            continue;
        }
        if let Some(pos) = trimmed.find("extern \"C\" fn ") {
            let rest = &trimmed[pos + "extern \"C\" fn ".len()..];
            let name: String = rest
                .chars()
                .take_while(|character| character.is_ascii_alphanumeric() || *character == '_')
                .collect();
            if !name.is_empty() && seen.insert(format!("producer:{name}")) {
                let range = byte_range(
                    source.content,
                    line_start,
                    line_start + line.trim_end().len(),
                );
                let mut facts = BTreeMap::new();
                facts.insert("source".to_string(), "rust-extern-c-export".to_string());
                facts.insert("symbol".to_string(), name.clone());
                producers.push(EndpointRecord {
                    endpoint: ExtractedEndpoint {
                        file_path: source.path.to_string(),
                        symbol_id: symbol_for_line(symbols, source.path, &name, index as u32 + 1),
                        role: "producer".to_string(),
                        method: None,
                        target: name,
                        range: range.clone(),
                    },
                    evidence: ExtractedEvidence {
                        file_path: source.path.to_string(),
                        range,
                        extractor: "rust-extern-c-export".to_string(),
                        extractor_version: EXTRACTOR_VERSION.to_string(),
                        facts,
                    },
                });
            }
        }
    }
    (producers, consumers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_header_with_python_and_rust_consumers_only() {
        let sources = vec![
            SourceFile {
                path: "native/math.h",
                content: b"int pcara_add(int a, int b);\nint unused_fn(int x);\n",
            },
            SourceFile {
                path: "python/bindings.py",
                content: b"import ctypes\nlib = ctypes.CDLL(\"libmath.so\")\nlib.pcara_add.argtypes = []\n",
            },
            SourceFile {
                path: "rust/consumer.rs",
                content: b"extern \"C\" {\n    fn pcara_add(a: i32, b: i32) -> i32;\n}\n",
            },
        ];
        let bridges = extract_ffi_bridges(&sources, &[]);
        assert_eq!(bridges.len(), 2);
        assert!(
            bridges
                .iter()
                .all(|bridge| bridge.kind == BridgeKind::Ffi
                    && bridge.state == BridgeState::Confirmed)
        );
        assert!(bridges
            .iter()
            .all(|bridge| bridge.source.target == "pcara_add"));
        assert!(!bridges
            .iter()
            .any(|bridge| bridge.source.target == "unused_fn"));
    }

    #[test]
    fn matches_ctypesgen_generated_wrapper_symbols() {
        let sources = vec![
            SourceFile {
                path: "demo/demolib.h",
                content: b"int trivial_add(int a, int b);\n",
            },
            SourceFile {
                path: "demo/pydemolib.py",
                content: b"\"\"\"Wrapper for demolib.h\nGenerated with ctypesgen\n\"\"\"\nimport ctypes\nload_library = LibraryLoader()\n_libs[\"demolib.so\"] = load_library(\"demolib.so\")\nif _libs[\"demolib.so\"].has(\"trivial_add\", \"cdecl\"):\n    trivial_add = _libs[\"demolib.so\"].get(\"trivial_add\", \"cdecl\")\n",
            },
            SourceFile {
                path: "backend/unrelated.py",
                content: b"import ctypes\nlib = ctypes.CDLL('libfoo.so')\nlib.other_symbol.argtypes = []\n",
            },
        ];
        let bridges = extract_ffi_bridges(&sources, &[]);
        assert_eq!(bridges.len(), 1);
        assert_eq!(bridges[0].source.target, "trivial_add");
        assert_eq!(bridges[0].target.file_path, "demo/pydemolib.py");
        assert!(bridges[0]
            .evidence
            .iter()
            .any(|item| item.extractor == "python-ctypesgen-wrapper"));
    }
}
