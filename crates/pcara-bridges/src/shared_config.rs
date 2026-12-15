//! Shared configuration bridge extractor.
//!
//! Reads JSON/YAML/TOML/INI/properties/env configuration files into flattened
//! key paths and correlates them with explicit key lookups in source code.
//! Only explicit lookups are bridged; incidental equal strings are ignored,
//! and OpenAPI documents are excluded because they belong to the HTTP bridge.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use pcara_semantic::{stable_id, BridgeKind, BridgeState, Confidence};
use regex::Regex;
use serde_json::Value;

use crate::{
    byte_range, symbol_for_line, EndpointRecord, ExtractedBridge, ExtractedEndpoint,
    ExtractedEvidence, SourceFile, SymbolLocation, EXTRACTOR_VERSION,
};

pub fn extract_shared_config_bridges(
    sources: &[SourceFile<'_>],
    symbols: &[SymbolLocation<'_>],
) -> Vec<ExtractedBridge> {
    let mut configs = Vec::new();
    for source in sources {
        configs.extend(extract_config_source(source));
    }
    if configs.is_empty() {
        return Vec::new();
    }

    let mut consumers = Vec::new();
    for source in sources {
        let lower = source.path.to_ascii_lowercase();
        if is_config_path(&lower) {
            continue;
        }
        if lower.ends_with(".py")
            || lower.ends_with(".ts")
            || lower.ends_with(".tsx")
            || lower.ends_with(".js")
            || lower.ends_with(".jsx")
            || lower.ends_with(".rs")
            || lower.ends_with(".go")
            || lower.ends_with(".cs")
        {
            consumers.extend(extract_consumers(source, symbols));
        }
    }

    let mut bridges = Vec::new();
    for config in &configs {
        for consumer in &consumers {
            if let Some(bridge) = correlate_shared_config(config, consumer) {
                bridges.push(bridge);
            }
        }
    }
    bridges.sort_by(|a, b| a.bridge_id.cmp(&b.bridge_id));
    bridges.dedup_by(|a, b| a.bridge_id == b.bridge_id);
    bridges
}

fn correlate_shared_config(
    left: &EndpointRecord,
    right: &EndpointRecord,
) -> Option<ExtractedBridge> {
    if left.endpoint.role == right.endpoint.role {
        return None;
    }
    if left.endpoint.target != right.endpoint.target {
        return None;
    }
    let (config, consumer) = if left.endpoint.role == "schema" {
        (left, right)
    } else {
        (right, left)
    };
    let mut evidence = vec![config.evidence.clone(), consumer.evidence.clone()];
    for item in &mut evidence {
        item.facts.insert(
            "relation".to_string(),
            "config_key_match_explicit_lookup".to_string(),
        );
        item.facts
            .insert("normalized_key".to_string(), left.endpoint.target.clone());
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
    let source_endpoint = config.endpoint.clone();
    let target_endpoint = consumer.endpoint.clone();
    let bridge_id = stable_id(
        "bridge",
        &[
            BridgeKind::SharedConfig.as_str(),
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
        kind: BridgeKind::SharedConfig,
        state: BridgeState::Confirmed,
        confidence: Confidence::High,
        source: source_endpoint,
        target: target_endpoint,
        evidence,
    })
}

fn is_config_path(lower: &str) -> bool {
    lower.ends_with(".json")
        || lower.ends_with(".yaml")
        || lower.ends_with(".yml")
        || lower.ends_with(".toml")
        || lower.ends_with(".ini")
        || lower.ends_with(".conf")
        || lower.ends_with(".cfg")
        || lower.ends_with(".properties")
        || lower
            .rsplit('/')
            .next()
            .is_some_and(|name| name == ".env" || name.starts_with(".env."))
}

fn is_structured_config_name(lower: &str) -> bool {
    let path_segments: Vec<&str> = lower.split('/').collect();
    if path_segments
        .iter()
        .take(path_segments.len().saturating_sub(1))
        .any(|segment| matches!(*segment, "config" | "configs" | "conf" | "settings"))
    {
        return true;
    }
    let name = lower.rsplit('/').next().unwrap_or(lower);
    let stem = name.split('.').next().unwrap_or(name);
    matches!(
        stem,
        "config"
            | "settings"
            | "application"
            | "appsettings"
            | "configuration"
            | "values"
            | "config.local"
            | "config.dev"
            | "config.prod"
    ) || stem.ends_with("-config")
        || stem.ends_with("_config")
        || stem.ends_with("-settings")
        || stem.ends_with("_settings")
        || stem.ends_with(".config")
}

fn is_supported_config_file(lower: &str) -> bool {
    let name = lower.rsplit('/').next().unwrap_or(lower);
    if name == ".env" || name.starts_with(".env.") {
        return true;
    }
    if lower.ends_with(".properties")
        || lower.ends_with(".ini")
        || lower.ends_with(".conf")
        || lower.ends_with(".cfg")
    {
        return true;
    }
    if lower.ends_with(".json")
        || lower.ends_with(".yaml")
        || lower.ends_with(".yml")
        || lower.ends_with(".toml")
    {
        return is_structured_config_name(lower);
    }
    false
}

fn is_ignored_config_name(lower: &str) -> bool {
    let name = lower.rsplit('/').next().unwrap_or(lower);
    matches!(
        name,
        "package.json"
            | "package-lock.json"
            | "tsconfig.json"
            | "jsconfig.json"
            | "composer.json"
            | "cargo.toml"
            | "cargo.lock"
            | "foundry.toml"
            | "deny.toml"
            | "rust-toolchain.toml"
            | "alembic.ini"
    )
}

fn extract_config_source(source: &SourceFile<'_>) -> Vec<EndpointRecord> {
    let lower = source.path.to_ascii_lowercase();
    let name = lower.rsplit('/').next().unwrap_or(&lower).to_string();
    if !is_config_path(&lower)
        || !is_supported_config_file(&lower)
        || is_ignored_config_name(&lower)
    {
        return Vec::new();
    }
    let Ok(text) = std::str::from_utf8(source.content) else {
        return Vec::new();
    };
    let mut keys: Vec<(String, usize)> = Vec::new();
    let format = if lower.ends_with(".json") {
        let Ok(value) = serde_json::from_str::<Value>(text) else {
            return Vec::new();
        };
        if value.get("openapi").is_some() || value.get("swagger").is_some() {
            return Vec::new();
        }
        let mut paths = Vec::new();
        flatten_value(&value, "", &mut paths);
        for path in paths {
            keys.push((path, 0));
        }
        "json"
    } else if lower.ends_with(".yaml") || lower.ends_with(".yml") {
        let Ok(value) = yaml_serde::from_str::<Value>(text) else {
            return Vec::new();
        };
        if value.get("openapi").is_some() || value.get("swagger").is_some() {
            return Vec::new();
        }
        let mut paths = Vec::new();
        flatten_value(&value, "", &mut paths);
        for path in paths {
            keys.push((path, 0));
        }
        "yaml"
    } else if lower.ends_with(".toml") {
        let Ok(value) = toml::from_str::<toml::Value>(text) else {
            return Vec::new();
        };
        let Ok(value) = serde_json::to_value(value) else {
            return Vec::new();
        };
        if value.get("openapi").is_some() || value.get("swagger").is_some() {
            return Vec::new();
        }
        let mut paths = Vec::new();
        flatten_value(&value, "", &mut paths);
        for path in paths {
            keys.push((path, 0));
        }
        "toml"
    } else {
        let format = if name == ".env" || name.starts_with(".env.") {
            "env"
        } else if lower.ends_with(".properties") {
            "properties"
        } else if lower.ends_with(".ini") {
            "ini"
        } else {
            "config"
        };
        let mut section: Option<String> = None;
        let mut offset = 0usize;
        for line in text.split_inclusive('\n') {
            let line_start = offset;
            offset += line.len();
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                let value = trimmed[1..trimmed.len() - 1].trim();
                section = (!value.is_empty()).then(|| value.to_string());
                continue;
            }
            let Some((left, _right)) = trimmed.split_once('=').or_else(|| trimmed.split_once(':'))
            else {
                continue;
            };
            let key = left.trim();
            if key.is_empty()
                || !key
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
            {
                continue;
            }
            let path = match (&section, format) {
                (Some(section), "ini") => format!("{section}.{key}"),
                _ => key.to_string(),
            };
            keys.push((path, line_start));
        }
        format
    };

    let mut seen = BTreeSet::new();
    let mut records = Vec::new();
    for (path, known_position) in keys {
        if !seen.insert(path.clone()) {
            continue;
        }
        let range = config_key_range(source.content, &path, known_position);
        let mut facts = BTreeMap::new();
        facts.insert("source".to_string(), "shared-config".to_string());
        facts.insert("config_format".to_string(), format.to_string());
        facts.insert("config_key".to_string(), path.clone());
        records.push(EndpointRecord {
            endpoint: ExtractedEndpoint {
                file_path: source.path.to_string(),
                symbol_id: None,
                role: "schema".to_string(),
                method: None,
                target: path,
                range: range.clone(),
            },
            evidence: ExtractedEvidence {
                file_path: source.path.to_string(),
                range,
                extractor: format!("shared-config-{format}"),
                extractor_version: EXTRACTOR_VERSION.to_string(),
                facts,
            },
        });
    }
    records
}

fn flatten_value(value: &Value, prefix: &str, output: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, nested) in map {
                let path = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                match nested {
                    Value::Object(child) if !child.is_empty() => {
                        flatten_value(nested, &path, output);
                    }
                    Value::Object(_) => {}
                    _ => output.push(path),
                }
            }
        }
        _ if !prefix.is_empty() => output.push(prefix.to_string()),
        _ => {}
    }
}

fn config_key_range(
    content: &[u8],
    path: &str,
    hint_position: usize,
) -> pcara_semantic::SourceRange {
    let key = path.rsplit('.').next().unwrap_or(path);
    let position = if hint_position > 0 {
        hint_position.min(content.len())
    } else {
        find_bytes(content, key.as_bytes()).unwrap_or(0)
    };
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

#[allow(clippy::too_many_arguments)]
fn scan_consumer_regex(
    regex: &Regex,
    source: &SourceFile<'_>,
    text: &str,
    symbols: &[SymbolLocation<'_>],
    records: &mut Vec<EndpointRecord>,
    seen: &mut BTreeSet<(String, String, u32)>,
    extractor: &str,
    lookup: &str,
) {
    for captures in regex.captures_iter(text) {
        let Some(matched) = captures.get(1) else {
            continue;
        };
        let Some(whole) = captures.get(0) else {
            continue;
        };
        let key = matched.as_str().trim().to_string();
        if key.is_empty() {
            continue;
        }
        let line = line_number(source.content, whole.start());
        if !seen.insert((key.clone(), source.path.to_string(), line)) {
            continue;
        }
        let range = line_range(source.content, whole.start());
        let mut facts = BTreeMap::new();
        facts.insert("source".to_string(), "config-consumer".to_string());
        facts.insert("config_key".to_string(), key.clone());
        facts.insert("lookup".to_string(), lookup.to_string());
        records.push(EndpointRecord {
            endpoint: ExtractedEndpoint {
                file_path: source.path.to_string(),
                symbol_id: symbol_for_line(symbols, source.path, "", line),
                role: "consumer".to_string(),
                method: None,
                target: key,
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

static PY_ENV_GET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:os\.getenv|os\.environ\.get|environ\.get|getenv)\s*\(\s*['"]([A-Za-z0-9_.-]+)['"]"#,
    )
    .expect("regex")
});
static PY_ENV_INDEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"os\.environ\s*\[\s*['"]([A-Za-z0-9_.-]+)['"]\s*\]"#).expect("regex")
});
static PY_CONFIG_GET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:config|settings|cfg|configuration)\.get\s*\(\s*['"]([A-Za-z0-9_.-]+)['"]"#)
        .expect("regex")
});
static PY_CONFIG_INDEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:config|settings|cfg|configuration)\s*\[\s*['"]([A-Za-z0-9_.-]+)['"]"#)
        .expect("regex")
});
static PY_CONFIG_CHAIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:config|settings|cfg|configuration)\.([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+)"#,
    )
    .expect("regex")
});

static TS_ENV_DOT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:process|import\.meta)\.env\.([A-Za-z_][A-Za-z0-9_]*)"#).expect("regex")
});
static TS_ENV_INDEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:process|import\.meta)\.env\s*\[\s*['"]([A-Za-z0-9_.-]+)['"]\s*\]"#)
        .expect("regex")
});
static TS_CONFIG_GET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:config|settings|cfg|configuration)\.get\s*\(\s*['"]([A-Za-z0-9_.-]+)['"]"#)
        .expect("regex")
});
static TS_CONFIG_INDEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:config|settings|cfg|configuration)\s*\[\s*['"]([A-Za-z0-9_.-]+)['"]"#)
        .expect("regex")
});
static TS_CONFIG_CHAIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?:config|settings|cfg|configuration)\.([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+)"#,
    )
    .expect("regex")
});

static RS_ENV: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?:std::)?env::var(?:_os)?\s*\(\s*"([^"]+)""#).expect("regex"));
static RS_CONFIG_GET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:config|cfg|settings)\.get\s*\(\s*"([^"]+)""#).expect("regex")
});

static GO_ENV: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"os\.(?:Getenv|LookupEnv)\s*\(\s*"([^"]+)""#).expect("regex"));
static GO_CONFIG_GET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:viper|config|cfg|settings)\.Get\w*\s*\(\s*"([^"]+)""#).expect("regex")
});

static CS_ENV: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"Environment\.GetEnvironmentVariable\s*\(\s*"([^"]+)""#).expect("regex")
});
static CS_CONFIG_INDEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:Configuration|config|cfg|settings)\s*\[\s*"([^"]+)"\s*\]"#).expect("regex")
});

fn extract_consumers(
    source: &SourceFile<'_>,
    symbols: &[SymbolLocation<'_>],
) -> Vec<EndpointRecord> {
    let Ok(text) = std::str::from_utf8(source.content) else {
        return Vec::new();
    };
    let lower = source.path.to_ascii_lowercase();
    let mut records = Vec::new();
    let mut seen = BTreeSet::new();
    if lower.ends_with(".py") {
        for (regex, extractor, lookup) in [
            (&*PY_ENV_GET, "python-config-consumer", "env-getenv"),
            (&*PY_ENV_INDEX, "python-config-consumer", "env-index"),
            (&*PY_CONFIG_GET, "python-config-consumer", "config-get"),
            (&*PY_CONFIG_INDEX, "python-config-consumer", "config-index"),
            (
                &*PY_CONFIG_CHAIN,
                "python-config-consumer",
                "config-attribute",
            ),
        ] {
            scan_consumer_regex(
                regex,
                source,
                text,
                symbols,
                &mut records,
                &mut seen,
                extractor,
                lookup,
            );
        }
    } else if lower.ends_with(".ts")
        || lower.ends_with(".tsx")
        || lower.ends_with(".js")
        || lower.ends_with(".jsx")
    {
        for (regex, extractor, lookup) in [
            (&*TS_ENV_DOT, "typescript-config-consumer", "env-property"),
            (&*TS_ENV_INDEX, "typescript-config-consumer", "env-index"),
            (&*TS_CONFIG_GET, "typescript-config-consumer", "config-get"),
            (
                &*TS_CONFIG_INDEX,
                "typescript-config-consumer",
                "config-index",
            ),
            (
                &*TS_CONFIG_CHAIN,
                "typescript-config-consumer",
                "config-property",
            ),
        ] {
            scan_consumer_regex(
                regex,
                source,
                text,
                symbols,
                &mut records,
                &mut seen,
                extractor,
                lookup,
            );
        }
    } else if lower.ends_with(".rs") {
        for (regex, extractor, lookup) in [
            (&*RS_ENV, "rust-config-consumer", "env-var"),
            (&*RS_CONFIG_GET, "rust-config-consumer", "config-get"),
        ] {
            scan_consumer_regex(
                regex,
                source,
                text,
                symbols,
                &mut records,
                &mut seen,
                extractor,
                lookup,
            );
        }
    } else if lower.ends_with(".go") {
        for (regex, extractor, lookup) in [
            (&*GO_ENV, "go-config-consumer", "os-getenv"),
            (&*GO_CONFIG_GET, "go-config-consumer", "config-get"),
        ] {
            scan_consumer_regex(
                regex,
                source,
                text,
                symbols,
                &mut records,
                &mut seen,
                extractor,
                lookup,
            );
        }
    } else if lower.ends_with(".cs") {
        for (regex, extractor, lookup) in [
            (&*CS_ENV, "csharp-config-consumer", "environment-variable"),
            (
                &*CS_CONFIG_INDEX,
                "csharp-config-consumer",
                "configuration-index",
            ),
        ] {
            scan_consumer_regex(
                regex,
                source,
                text,
                symbols,
                &mut records,
                &mut seen,
                extractor,
                lookup,
            );
        }
    }
    records
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlates_json_config_keys_with_explicit_cross_language_lookups() {
        let sources = vec![
            SourceFile {
                path: "shared/config.json",
                content: br#"{"service":{"name":"orders"},"DATABASE_URL":"postgres://example","mode":"prod"}"#,
            },
            SourceFile {
                path: "shared/openapi.json",
                content: br#"{"openapi":"3.0.3","paths":{"/orders":{"get":{}}}}"#,
            },
            SourceFile {
                path: "backend/app.py",
                content: b"import os\nfrom config import settings\nname = config.get('service.name')\nurl = os.getenv('DATABASE_URL')\n# unrelated string: 'mode'\n",
            },
            SourceFile {
                path: "frontend/client.ts",
                content: b"const db = process.env.DATABASE_URL;\nconst svc = settings.service.name;\nconst unrelated = 'service.name';\n",
            },
        ];
        let bridges = extract_shared_config_bridges(&sources, &[]);
        assert_eq!(bridges.len(), 4);
        assert!(bridges
            .iter()
            .all(|bridge| bridge.kind == BridgeKind::SharedConfig
                && bridge.state == BridgeState::Confirmed
                && bridge.confidence == Confidence::High));
        assert_eq!(
            bridges
                .iter()
                .filter(|bridge| bridge.source.target == "DATABASE_URL")
                .count(),
            2
        );
        assert_eq!(
            bridges
                .iter()
                .filter(|bridge| bridge.source.target == "service.name")
                .count(),
            2
        );
        assert!(bridges
            .iter()
            .all(|bridge| bridge.evidence.iter().any(|item| item
                .facts
                .get("relation")
                .map(String::as_str)
                == Some("config_key_match_explicit_lookup"))));
    }

    #[test]
    fn parses_yaml_toml_ini_and_env_config_paths() {
        let sources = vec![
            SourceFile {
                path: "shared/config.yaml",
                content: b"queue:\n  topic: orders.created\n",
            },
            SourceFile {
                path: "config.toml",
                content: b"[database]\nurl = \"postgres://example\"\n",
            },
            SourceFile {
                path: "settings.ini",
                content: b"[cache]\nttl = 30\n",
            },
            SourceFile {
                path: ".env",
                content: b"API_KEY=abc\n# comment\n",
            },
            SourceFile {
                path: "worker/consumer.ts",
                content: b"const topic = config.queue.topic;\nconst url = config.get('database.url');\nconst ttl = settings.cache.ttl;\n",
            },
            SourceFile {
                path: "backend/app.py",
                content: b"import os\nkey = os.getenv('API_KEY')\n",
            },
        ];
        let bridges = extract_shared_config_bridges(&sources, &[]);
        let keys: BTreeSet<&str> = bridges
            .iter()
            .map(|bridge| bridge.source.target.as_str())
            .collect();
        assert!(keys.contains("queue.topic"));
        assert!(keys.contains("database.url"));
        assert!(keys.contains("cache.ttl"));
        assert!(keys.contains("API_KEY"));
        assert!(bridges
            .iter()
            .all(|bridge| bridge.kind == BridgeKind::SharedConfig));
    }

    #[test]
    fn ignores_non_config_json_dashboards_and_manifests() {
        let sources = vec![
            SourceFile {
                path: "dashboards/service-dashboard.json",
                content: br#"{"title":"Service dashboard","description":"ops"}"#,
            },
            SourceFile {
                path: "manifests/infra.yaml",
                content: b"description: infrastructure\n",
            },
            SourceFile {
                path: "app.py",
                content: b"title = config.get('title')\ndescription = config.get('description')\n",
            },
        ];
        assert!(extract_shared_config_bridges(&sources, &[]).is_empty());

        let sources = vec![
            SourceFile {
                path: "conf/app.yaml",
                content: b"queue:\n  topic: orders\n",
            },
            SourceFile {
                path: "worker/consumer.ts",
                content: b"const topic = config.queue.topic;\n",
            },
        ];
        let bridges = extract_shared_config_bridges(&sources, &[]);
        assert_eq!(bridges.len(), 1);
        assert_eq!(bridges[0].source.target, "queue.topic");
    }
}
