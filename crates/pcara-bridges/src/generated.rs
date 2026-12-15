//! Generated-code provenance bridge extractor.
//!
//! Correlates generated artifacts with their schema source only when the
//! artifact carries an explicit generated marker and either names the schema
//! path or (for protobuf output) carries a unique proto package identity.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use pcara_semantic::{stable_id, BridgeKind, BridgeState, Confidence};
use regex::Regex;
use serde_json::Value;

use crate::{
    byte_range, EndpointRecord, ExtractedBridge, ExtractedEndpoint, ExtractedEvidence, SourceFile,
    EXTRACTOR_VERSION,
};

struct SchemaInput {
    record: EndpointRecord,
    path: String,
    basename: String,
    package: Option<String>,
    kind: &'static str,
}

struct GeneratedArtifact {
    record: EndpointRecord,
    explicit_refs: Vec<String>,
    package: Option<String>,
    protobuf_like: bool,
}

pub fn extract_generated_bridges(sources: &[SourceFile<'_>]) -> Vec<ExtractedBridge> {
    let mut schemas = Vec::new();
    for source in sources {
        if let Some(schema) = extract_schema(source) {
            schemas.push(schema);
        }
    }
    if schemas.is_empty() {
        return Vec::new();
    }

    let mut artifacts = Vec::new();
    for source in sources {
        if extract_schema(source).is_some() {
            continue;
        }
        if let Some(artifact) = extract_generated_artifact(source) {
            artifacts.push(artifact);
        }
    }
    if artifacts.is_empty() {
        return Vec::new();
    }

    let mut basename_counts: BTreeMap<&str, usize> = BTreeMap::new();
    for schema in &schemas {
        *basename_counts.entry(schema.basename.as_str()).or_default() += 1;
    }
    let proto_package_counts: BTreeMap<&str, usize> = schemas
        .iter()
        .filter(|schema| schema.kind == "proto")
        .filter_map(|schema| schema.package.as_deref())
        .fold(BTreeMap::new(), |mut counts, package| {
            *counts.entry(package).or_default() += 1;
            counts
        });

    let mut bridges = Vec::new();
    for artifact in &artifacts {
        let mut linked = std::collections::BTreeSet::new();
        for schema in &schemas {
            if !linked.insert(schema.path.clone()) {
                continue;
            }
            let relation = explicit_relation(schema, artifact, &basename_counts)
                .or_else(|| package_relation(schema, artifact, &proto_package_counts));
            let Some((relation, reference)) = relation else {
                continue;
            };
            bridges.push(build_bridge(schema, artifact, relation, reference));
        }
    }
    bridges.sort_by(|a, b| a.bridge_id.cmp(&b.bridge_id));
    bridges.dedup_by(|a, b| a.bridge_id == b.bridge_id);
    bridges
}

fn explicit_relation(
    schema: &SchemaInput,
    artifact: &GeneratedArtifact,
    basename_counts: &BTreeMap<&str, usize>,
) -> Option<(&'static str, String)> {
    for reference in &artifact.explicit_refs {
        let normalized = reference.trim_start_matches("./");
        let exact = schema.path == normalized;
        let suffix = schema.path.ends_with(&format!("/{normalized}"));
        let basename_match = basename_counts.get(schema.basename.as_str()).copied() == Some(1)
            && schema.basename == normalized.rsplit('/').next().unwrap_or(normalized);
        if exact || suffix || basename_match {
            return Some(("generated_from_schema_path", normalized.to_string()));
        }
    }
    None
}

fn package_relation(
    schema: &SchemaInput,
    artifact: &GeneratedArtifact,
    package_counts: &BTreeMap<&str, usize>,
) -> Option<(&'static str, String)> {
    if schema.kind != "proto" || !artifact.protobuf_like {
        return None;
    }
    let package = artifact.package.as_deref()?;
    let schema_package = schema.package.as_deref()?;
    if package != schema_package || package_counts.get(package).copied() != Some(1) {
        return None;
    }
    Some(("generated_from_proto_package", package.to_string()))
}

fn build_bridge(
    schema: &SchemaInput,
    artifact: &GeneratedArtifact,
    relation: &str,
    reference: String,
) -> ExtractedBridge {
    let mut evidence = vec![
        schema.record.evidence.clone(),
        artifact.record.evidence.clone(),
    ];
    let generator = artifact
        .record
        .evidence
        .facts
        .get("generator")
        .cloned()
        .unwrap_or_else(|| "generated-code".to_string());
    for item in &mut evidence {
        item.facts
            .insert("relation".to_string(), relation.to_string());
        item.facts
            .insert("schema_reference".to_string(), reference.clone());
        item.facts
            .insert("generator".to_string(), generator.clone());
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
    let source_endpoint = schema.record.endpoint.clone();
    let target_endpoint = artifact.record.endpoint.clone();
    let bridge_id = stable_id(
        "bridge",
        &[
            BridgeKind::Generated.as_str(),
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
    ExtractedBridge {
        bridge_id,
        kind: BridgeKind::Generated,
        state: BridgeState::Confirmed,
        confidence: Confidence::High,
        source: source_endpoint,
        target: target_endpoint,
        evidence,
    }
}

fn extract_schema(source: &SourceFile<'_>) -> Option<SchemaInput> {
    let lower = source.path.to_ascii_lowercase();
    let Ok(text) = std::str::from_utf8(source.content) else {
        return None;
    };
    if lower.ends_with(".proto") {
        let package = text
            .lines()
            .find_map(|line| line.trim().strip_prefix("package "))
            .and_then(|rest| rest.strip_suffix(';'))
            .map(str::trim)
            .filter(|package| !package.is_empty())
            .map(str::to_string);
        let range = byte_range(
            source.content,
            find_bytes(source.content, b"package ").unwrap_or(0),
            find_bytes(source.content, b"package ")
                .map(|position| position + 8)
                .unwrap_or(8)
                .min(source.content.len()),
        );
        let target = package.clone().unwrap_or_else(|| source.path.to_string());
        let mut facts = BTreeMap::new();
        facts.insert("source".to_string(), "generated-schema-proto".to_string());
        facts.insert("schema_kind".to_string(), "proto".to_string());
        facts.insert("schema_path".to_string(), source.path.to_string());
        if let Some(package) = &package {
            facts.insert("schema_package".to_string(), package.clone());
        }
        return Some(SchemaInput {
            record: EndpointRecord {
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
                    extractor: "generated-schema-proto".to_string(),
                    extractor_version: EXTRACTOR_VERSION.to_string(),
                    facts,
                },
            },
            path: source.path.to_string(),
            basename: source
                .path
                .rsplit_once('/')
                .map(|(_, name)| name.to_string())
                .unwrap_or_else(|| source.path.to_string()),
            package,
            kind: "proto",
        });
    }
    if lower.ends_with(".json") || lower.ends_with(".yaml") || lower.ends_with(".yml") {
        let (document, format) = if lower.ends_with(".json") {
            (serde_json::from_str::<Value>(text).ok()?, "json")
        } else {
            (yaml_serde::from_str::<Value>(text).ok()?, "yaml")
        };
        let version = document
            .get("openapi")
            .or_else(|| document.get("swagger"))?
            .as_str()?
            .to_string();
        let title = document
            .get("info")
            .and_then(|info| info.get("title"))
            .and_then(Value::as_str)
            .filter(|title| !title.is_empty())
            .map(str::to_string);
        let target = title.unwrap_or_else(|| source.path.to_string());
        let match_start = find_bytes(source.content, b"openapi")
            .or_else(|| find_bytes(source.content, b"swagger"))
            .unwrap_or(0);
        let range = byte_range(
            source.content,
            match_start,
            (match_start + 7).min(source.content.len()),
        );
        let mut facts = BTreeMap::new();
        facts.insert("source".to_string(), "generated-schema-openapi".to_string());
        facts.insert("schema_kind".to_string(), "openapi".to_string());
        facts.insert("schema_path".to_string(), source.path.to_string());
        facts.insert("format".to_string(), format.to_string());
        facts.insert("openapi_version".to_string(), version);
        return Some(SchemaInput {
            record: EndpointRecord {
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
                    extractor: "generated-schema-openapi".to_string(),
                    extractor_version: EXTRACTOR_VERSION.to_string(),
                    facts,
                },
            },
            path: source.path.to_string(),
            basename: source
                .path
                .rsplit_once('/')
                .map(|(_, name)| name.to_string())
                .unwrap_or_else(|| source.path.to_string()),
            package: None,
            kind: "openapi",
        });
    }
    None
}

static SOURCE_REF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:source\s*:\s*|generated\s+from\s+|from\s+|<)([A-Za-z0-9_./-]+\.(?:proto|json|yaml|yml))"#,
    )
    .expect("regex")
});
static PROTO_PACKAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:protobufPackage|protobuf_package)\s*=\s*["']([A-Za-z0-9_.]+)["']"#)
        .expect("regex")
});

fn extract_generated_artifact(source: &SourceFile<'_>) -> Option<GeneratedArtifact> {
    let Ok(text) = std::str::from_utf8(source.content) else {
        return None;
    };
    let lower_path = source.path.to_ascii_lowercase();
    let generated_path = lower_path.contains(".generated.")
        || lower_path.ends_with("_pb2.py")
        || lower_path.ends_with("_pb2_grpc.py")
        || lower_path.ends_with(".pb.ts")
        || lower_path.ends_with(".g.ts")
        || lower_path.ends_with(".pb.go");

    let mut marker_line: Option<(usize, String)> = None;
    let mut header_lines = Vec::new();
    let mut offset = 0usize;
    for (index, line) in text.split_inclusive('\n').enumerate() {
        let line_start = offset;
        offset += line.len();
        if index < 80 {
            header_lines.push(line);
        }
        let lower = line.to_ascii_lowercase();
        let marker = lower.contains("@generated")
            || (lower.contains("code generated") && lower.contains("do not edit"))
            || (lower.contains("generated by") && lower.contains("do not edit"));
        if marker && marker_line.is_none() {
            marker_line = Some((line_start, line.trim().to_string()));
        }
    }
    let (marker_position, marker_text) = marker_line?;
    if !generated_path && !marker_text.to_ascii_lowercase().contains("generated") {
        return None;
    }

    let header = header_lines.join("");
    let explicit_refs: Vec<String> = SOURCE_REF
        .captures_iter(&header)
        .filter_map(|captures| captures.get(1).map(|value| value.as_str().to_string()))
        .collect();
    let package = PROTO_PACKAGE
        .captures(&header)
        .and_then(|captures| captures.get(1).map(|value| value.as_str().to_string()))
        .or_else(|| {
            header.lines().find_map(|line| {
                line.trim()
                    .strip_prefix("// package:")
                    .map(str::trim)
                    .filter(|value| !value.is_empty())
                    .map(str::to_string)
            })
        });
    let mut generator = "generated-code".to_string();
    let lower_marker = marker_text.to_ascii_lowercase();
    if let Some(position) = lower_marker.find("generated by ") {
        let rest = marker_text[position + "generated by ".len()..].trim();
        let token = rest
            .split(['.', ' ', '\t', '\r', '\n'])
            .next()
            .unwrap_or("")
            .trim();
        if !token.is_empty() {
            generator = token.to_string();
        }
    }
    let protobuf_like = lower_path.ends_with("_pb2.py")
        || lower_path.ends_with("_pb2_grpc.py")
        || lower_path.ends_with(".pb.ts")
        || lower_path.ends_with(".pb.go")
        || lower_marker.contains("protoc")
        || package.is_some();
    let range = line_range(source.content, marker_position);
    let mut facts = BTreeMap::new();
    facts.insert("source".to_string(), "generated-code-artifact".to_string());
    facts.insert("generated_marker".to_string(), marker_text);
    facts.insert("generator".to_string(), generator.clone());
    if let Some(package) = &package {
        facts.insert("generated_package".to_string(), package.clone());
    }
    Some(GeneratedArtifact {
        record: EndpointRecord {
            endpoint: ExtractedEndpoint {
                file_path: source.path.to_string(),
                symbol_id: None,
                role: "other".to_string(),
                method: None,
                target: generator,
                range: range.clone(),
            },
            evidence: ExtractedEvidence {
                file_path: source.path.to_string(),
                range,
                extractor: "generated-code-artifact".to_string(),
                extractor_version: EXTRACTOR_VERSION.to_string(),
                facts,
            },
        },
        explicit_refs,
        package,
        protobuf_like,
    })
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

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlates_generated_protobuf_ts_with_explicit_proto_source() {
        let sources = vec![
            SourceFile {
                path: "proto/orders.proto",
                content: b"syntax = \"proto3\";\npackage shop.v1;\nservice OrderService { rpc GetOrder (Req) returns (Resp); }\n",
            },
            SourceFile {
                path: "frontend/gen/orders.pb.ts",
                content: b"// Code generated by protoc-gen-ts_proto. DO NOT EDIT.\n// source: proto/orders.proto\nexport const protobufPackage = \"shop.v1\";\n",
            },
        ];
        let bridges = extract_generated_bridges(&sources);
        assert_eq!(bridges.len(), 1);
        let bridge = &bridges[0];
        assert_eq!(bridge.kind, BridgeKind::Generated);
        assert_eq!(bridge.state, BridgeState::Confirmed);
        assert_eq!(bridge.source.file_path, "proto/orders.proto");
        assert_eq!(bridge.source.target, "shop.v1");
        assert_eq!(bridge.target.file_path, "frontend/gen/orders.pb.ts");
        assert_eq!(bridge.target.target, "protoc-gen-ts_proto");
        assert!(bridge.evidence.iter().any(|item| {
            item.facts.get("generator").map(String::as_str) == Some("protoc-gen-ts_proto")
                && item.facts.get("relation").map(String::as_str)
                    == Some("generated_from_schema_path")
        }));
    }

    #[test]
    fn correlates_generated_proto_package_when_unique_and_ignores_unknown_or_ambiguous() {
        let package_only = vec![
            SourceFile {
                path: "proto/orders.proto",
                content: b"package shop.v1;\n",
            },
            SourceFile {
                path: "frontend/gen/orders.pb.ts",
                content: b"// @generated\nexport const protobufPackage = \"shop.v1\";\n",
            },
        ];
        let bridges = extract_generated_bridges(&package_only);
        assert_eq!(bridges.len(), 1);
        assert!(bridges[0].evidence.iter().any(|item| {
            item.facts.get("relation").map(String::as_str) == Some("generated_from_proto_package")
        }));

        let unknown = vec![
            SourceFile {
                path: "proto/orders.proto",
                content: b"package shop.v1;\n",
            },
            SourceFile {
                path: "frontend/gen/unknown.pb.ts",
                content: b"// Code generated. DO NOT EDIT.\n// source: proto/missing.proto\nexport const protobufPackage = \"other.pkg\";\n",
            },
        ];
        assert!(extract_generated_bridges(&unknown).is_empty());

        let ambiguous = vec![
            SourceFile {
                path: "proto/a/orders.proto",
                content: b"package shop.v1;\n",
            },
            SourceFile {
                path: "proto/b/orders.proto",
                content: b"package shop.v1;\n",
            },
            SourceFile {
                path: "frontend/gen/orders.pb.ts",
                content: b"// @generated\nexport const protobufPackage = \"shop.v1\";\n",
            },
        ];
        assert!(extract_generated_bridges(&ambiguous).is_empty());
    }

    #[test]
    fn correlates_generated_client_with_openapi_yaml_path() {
        let sources = vec![
            SourceFile {
                path: "shared/openapi.yaml",
                content: b"openapi: 3.0.3\ninfo:\n  title: Orders\n  version: 1.0.0\npaths: {}\n",
            },
            SourceFile {
                path: "frontend/gen/client.ts",
                content: b"/* Code generated by openapi-generator. DO NOT EDIT. */\n// source: shared/openapi.yaml\nexport const x = 1;\n",
            },
        ];
        let bridges = extract_generated_bridges(&sources);
        assert_eq!(bridges.len(), 1);
        assert_eq!(bridges[0].target.target, "openapi-generator");
        assert_eq!(bridges[0].source.target, "Orders");
    }
}
