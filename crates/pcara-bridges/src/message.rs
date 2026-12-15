//! Message-queue bridge extractor.
//!
//! Correlates producers and consumers that name the same broker and normalized
//! topic/queue. A match with an explicit, matching broker is `confirmed`; a
//! topic-only match with an unknown broker remains a `candidate`. Different
//! known brokers are never bridged.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use pcara_semantic::{stable_id, BridgeKind, BridgeState, Confidence};
use regex::Regex;

use crate::{
    byte_range, symbol_for_line, EndpointRecord, ExtractedBridge, ExtractedEndpoint,
    ExtractedEvidence, SourceFile, SymbolLocation, EXTRACTOR_VERSION,
};

pub fn extract_message_bridges(
    sources: &[SourceFile<'_>],
    symbols: &[SymbolLocation<'_>],
) -> Vec<ExtractedBridge> {
    let mut producers = Vec::new();
    let mut consumers = Vec::new();
    for source in sources {
        let lower = source.path.to_ascii_lowercase();
        let Ok(text) = std::str::from_utf8(source.content) else {
            continue;
        };
        let lower_text = text.to_ascii_lowercase();
        let hint = broker_hint(&lower_text);
        let mut records = Vec::new();
        let mut seen = BTreeSet::new();
        if lower.ends_with(".py") {
            extract_python(source, text, hint, symbols, &mut records, &mut seen);
        } else if lower.ends_with(".ts")
            || lower.ends_with(".tsx")
            || lower.ends_with(".js")
            || lower.ends_with(".jsx")
        {
            extract_typescript(source, text, hint, symbols, &mut records, &mut seen);
        } else if lower.ends_with(".rs") {
            extract_rust(source, text, hint, symbols, &mut records, &mut seen);
        } else if lower.ends_with(".go") {
            extract_go(source, text, hint, symbols, &mut records, &mut seen);
        } else if lower.ends_with(".cs") {
            extract_csharp(source, text, hint, symbols, &mut records, &mut seen);
        }
        for record in records {
            if record.endpoint.role == "producer" {
                producers.push(record);
            } else {
                consumers.push(record);
            }
        }
    }

    let mut bridges = Vec::new();
    for producer in &producers {
        for consumer in &consumers {
            if let Some(bridge) = correlate_message(producer, consumer) {
                bridges.push(bridge);
            }
        }
    }
    bridges.sort_by(|a, b| a.bridge_id.cmp(&b.bridge_id));
    bridges.dedup_by(|a, b| a.bridge_id == b.bridge_id);
    bridges
}

fn correlate_message(left: &EndpointRecord, right: &EndpointRecord) -> Option<ExtractedBridge> {
    if left.endpoint.role == right.endpoint.role {
        return None;
    }
    if left.endpoint.target != right.endpoint.target {
        return None;
    }
    let left_broker = left
        .evidence
        .facts
        .get("message_broker")
        .map(String::as_str)
        .unwrap_or("unknown");
    let right_broker = right
        .evidence
        .facts
        .get("message_broker")
        .map(String::as_str)
        .unwrap_or("unknown");
    if left_broker != "unknown" && right_broker != "unknown" && left_broker != right_broker {
        return None;
    }
    let (state, confidence, relation) = if left_broker != "unknown" && left_broker == right_broker {
        (
            BridgeState::Confirmed,
            Confidence::High,
            "broker_and_topic_match",
        )
    } else {
        (
            BridgeState::Candidate,
            Confidence::Medium,
            "topic_match_broker_unknown",
        )
    };
    let (producer, consumer) = if left.endpoint.role == "producer" {
        (left, right)
    } else {
        (right, left)
    };
    let mut evidence = vec![producer.evidence.clone(), consumer.evidence.clone()];
    for item in &mut evidence {
        item.facts
            .insert("relation".to_string(), relation.to_string());
        item.facts
            .insert("normalized_topic".to_string(), left.endpoint.target.clone());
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
            BridgeKind::Message.as_str(),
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
        kind: BridgeKind::Message,
        state,
        confidence,
        source: source_endpoint,
        target: target_endpoint,
        evidence,
    })
}

fn broker_hint(lower_text: &str) -> &'static str {
    if ["kafka", "kafkajs", "rdkafka", "confluent"]
        .iter()
        .any(|needle| lower_text.contains(needle))
    {
        "kafka"
    } else if [
        "rabbitmq", "pika", "aio_pika", "kombu", "amqplib", "amqp", "lapin",
    ]
    .iter()
    .any(|needle| lower_text.contains(needle))
    {
        "rabbitmq"
    } else if ["redis", "ioredis", "valkey"]
        .iter()
        .any(|needle| lower_text.contains(needle))
    {
        "redis"
    } else if lower_text.contains("nats") {
        "nats"
    } else if [
        "sqs",
        "sendmessagecommand",
        "receivemessagecommand",
        "boto3",
    ]
    .iter()
    .any(|needle| lower_text.contains(needle))
    {
        "sqs"
    } else {
        "unknown"
    }
}

fn resolve_broker(rule: &str, hint: &str) -> Option<String> {
    match rule {
        "context" => (hint != "unknown").then(|| hint.to_string()),
        "context-or-unknown" => Some(if hint == "unknown" {
            "unknown".to_string()
        } else {
            hint.to_string()
        }),
        other => Some(other.to_string()),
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

#[allow(clippy::too_many_arguments)]
fn emit_match(
    source: &SourceFile<'_>,
    symbols: &[SymbolLocation<'_>],
    records: &mut Vec<EndpointRecord>,
    seen: &mut BTreeSet<(String, String, String, String, u32)>,
    role: &str,
    broker_rule: &str,
    hint: &str,
    extractor: &str,
    operation: &str,
    topic: String,
    position: usize,
) {
    if topic.is_empty() {
        return;
    }
    let Some(broker) = resolve_broker(broker_rule, hint) else {
        return;
    };
    let range = line_range(source.content, position);
    let line = line_number(source.content, position);
    let key = (
        role.to_string(),
        broker.clone(),
        topic.clone(),
        source.path.to_string(),
        line,
    );
    if !seen.insert(key) {
        return;
    }
    let mut facts = BTreeMap::new();
    facts.insert(
        "source".to_string(),
        format!(
            "{}-message",
            extractor.split('-').next().unwrap_or(extractor)
        ),
    );
    facts.insert("message_broker".to_string(), broker.clone());
    facts.insert("message_topic".to_string(), topic.clone());
    facts.insert("message_operation".to_string(), operation.to_string());
    records.push(EndpointRecord {
        endpoint: ExtractedEndpoint {
            file_path: source.path.to_string(),
            symbol_id: symbol_for_line(symbols, source.path, "", line),
            role: role.to_string(),
            method: None,
            target: topic,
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

#[allow(clippy::too_many_arguments)]
fn scan_regex(
    regex: &Regex,
    source: &SourceFile<'_>,
    text: &str,
    symbols: &[SymbolLocation<'_>],
    records: &mut Vec<EndpointRecord>,
    seen: &mut BTreeSet<(String, String, String, String, u32)>,
    role: &str,
    broker_rule: &str,
    hint: &str,
    extractor: &str,
    operation: &str,
) {
    for captures in regex.captures_iter(text) {
        let Some(matched) = captures.get(1) else {
            continue;
        };
        let Some(whole) = captures.get(0) else {
            continue;
        };
        emit_match(
            source,
            symbols,
            records,
            seen,
            role,
            broker_rule,
            hint,
            extractor,
            operation,
            matched.as_str().trim().to_string(),
            whole.start(),
        );
    }
}

static PY_KAFKA_PRODUCE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)\.produce\s*\(\s*(?:topic\s*=\s*)?['"]([^'"]+)['"]"#).expect("regex")
});
static PY_KAFKA_SEND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)\.send\s*\(\s*(?:topic\s*=\s*)?['"]([^'"]+)['"]"#).expect("regex")
});
static PY_RABBIT_PUBLISH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)basic_publish\s*\([^)]*?routing_key\s*=\s*['"]([^'"]+)['"]"#).expect("regex")
});
static PY_RABBIT_CONSUME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?s)(?:\.consume|basic_consume|basic_get)\s*\(\s*(?:queue\s*=\s*)?['"]([^'"]+)['"]"#,
    )
    .expect("regex")
});
static PY_PUBLISH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)\.publish\s*\(\s*['"]([^'"]+)['"]"#).expect("regex"));
static PY_SUBSCRIBE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)\.p?subscribe\s*\(\s*\[?\s*['"]([^'"]+)['"]"#).expect("regex")
});
static PY_SQS_SEND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)send_message\s*\([^)]*?QueueUrl\s*=\s*['"]([^'"]+)['"]"#).expect("regex")
});
static PY_SQS_RECEIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)receive_message\s*\([^)]*?QueueUrl\s*=\s*['"]([^'"]+)['"]"#).expect("regex")
});

fn extract_python(
    source: &SourceFile<'_>,
    text: &str,
    hint: &str,
    symbols: &[SymbolLocation<'_>],
    records: &mut Vec<EndpointRecord>,
    seen: &mut BTreeSet<(String, String, String, String, u32)>,
) {
    if hint == "kafka" {
        scan_regex(
            &PY_KAFKA_PRODUCE,
            source,
            text,
            symbols,
            records,
            seen,
            "producer",
            "kafka",
            hint,
            "python-kafka-producer",
            "produce",
        );
        scan_regex(
            &PY_KAFKA_SEND,
            source,
            text,
            symbols,
            records,
            seen,
            "producer",
            "kafka",
            hint,
            "python-kafka-producer",
            "send",
        );
    }
    scan_regex(
        &PY_RABBIT_PUBLISH,
        source,
        text,
        symbols,
        records,
        seen,
        "producer",
        "rabbitmq",
        hint,
        "python-rabbitmq-producer",
        "basic_publish",
    );
    scan_regex(
        &PY_RABBIT_CONSUME,
        source,
        text,
        symbols,
        records,
        seen,
        "consumer",
        "rabbitmq",
        hint,
        "python-rabbitmq-consumer",
        "basic_consume",
    );
    if hint == "kafka" {
        scan_regex(
            &PY_SUBSCRIBE,
            source,
            text,
            symbols,
            records,
            seen,
            "consumer",
            "kafka",
            hint,
            "python-kafka-consumer",
            "subscribe",
        );
    }
    if hint == "redis" || hint == "nats" {
        scan_regex(
            &PY_PUBLISH,
            source,
            text,
            symbols,
            records,
            seen,
            "producer",
            "context",
            hint,
            &format!("python-{hint}-producer"),
            "publish",
        );
        scan_regex(
            &PY_SUBSCRIBE,
            source,
            text,
            symbols,
            records,
            seen,
            "consumer",
            "context",
            hint,
            &format!("python-{hint}-consumer"),
            "subscribe",
        );
    }
    scan_regex(
        &PY_SQS_SEND,
        source,
        text,
        symbols,
        records,
        seen,
        "producer",
        "sqs",
        hint,
        "python-sqs-producer",
        "send_message",
    );
    scan_regex(
        &PY_SQS_RECEIVE,
        source,
        text,
        symbols,
        records,
        seen,
        "consumer",
        "sqs",
        hint,
        "python-sqs-consumer",
        "receive_message",
    );
}

static TS_KAFKA_SEND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)\.send\s*\(\s*\{[^}]*?topic\s*:\s*['"`]([^'"`]+)['"`]"#).expect("regex")
});
static TS_KAFKA_SUBSCRIBE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)\.subscribe\s*\(\s*\{[^}]*?topic\s*:\s*['"`]([^'"`]+)['"`]"#).expect("regex")
});
static TS_AMQP_SEND: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)\.sendToQueue\s*\(\s*['"`]([^'"`]+)['"`]"#).expect("regex"));
static TS_AMQP_CONSUME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)\.consume\s*\(\s*['"`]([^'"`]+)['"`]"#).expect("regex"));
static TS_PUBLISH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)\.publish\s*\(\s*['"`]([^'"`]+)['"`]"#).expect("regex"));
static TS_SUBSCRIBE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)\.p?subscribe\s*\(\s*['"`]([^'"`]+)['"`]"#).expect("regex"));
static TS_SQS_SEND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)SendMessageCommand\s*\(\s*\{[^}]*?QueueUrl\s*:\s*['"`]([^'"`]+)['"`]"#)
        .expect("regex")
});
static TS_SQS_RECEIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)ReceiveMessageCommand\s*\(\s*\{[^}]*?QueueUrl\s*:\s*['"`]([^'"`]+)['"`]"#)
        .expect("regex")
});

fn extract_typescript(
    source: &SourceFile<'_>,
    text: &str,
    hint: &str,
    symbols: &[SymbolLocation<'_>],
    records: &mut Vec<EndpointRecord>,
    seen: &mut BTreeSet<(String, String, String, String, u32)>,
) {
    scan_regex(
        &TS_KAFKA_SEND,
        source,
        text,
        symbols,
        records,
        seen,
        "producer",
        "context-or-unknown",
        hint,
        "typescript-kafka-producer",
        "send",
    );
    scan_regex(
        &TS_KAFKA_SUBSCRIBE,
        source,
        text,
        symbols,
        records,
        seen,
        "consumer",
        "context-or-unknown",
        hint,
        "typescript-kafka-consumer",
        "subscribe",
    );
    scan_regex(
        &TS_AMQP_SEND,
        source,
        text,
        symbols,
        records,
        seen,
        "producer",
        "rabbitmq",
        hint,
        "typescript-rabbitmq-producer",
        "sendToQueue",
    );
    if hint == "rabbitmq" {
        scan_regex(
            &TS_AMQP_CONSUME,
            source,
            text,
            symbols,
            records,
            seen,
            "consumer",
            "rabbitmq",
            hint,
            "typescript-rabbitmq-consumer",
            "consume",
        );
    }
    if hint == "redis" || hint == "nats" {
        scan_regex(
            &TS_PUBLISH,
            source,
            text,
            symbols,
            records,
            seen,
            "producer",
            "context",
            hint,
            &format!("typescript-{hint}-producer"),
            "publish",
        );
        scan_regex(
            &TS_SUBSCRIBE,
            source,
            text,
            symbols,
            records,
            seen,
            "consumer",
            "context",
            hint,
            &format!("typescript-{hint}-consumer"),
            "subscribe",
        );
    }
    scan_regex(
        &TS_SQS_SEND,
        source,
        text,
        symbols,
        records,
        seen,
        "producer",
        "sqs",
        hint,
        "typescript-sqs-producer",
        "SendMessageCommand",
    );
    scan_regex(
        &TS_SQS_RECEIVE,
        source,
        text,
        symbols,
        records,
        seen,
        "consumer",
        "sqs",
        hint,
        "typescript-sqs-consumer",
        "ReceiveMessageCommand",
    );
}

static RS_KAFKA_PRODUCE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)BaseRecord::to\s*\(\s*"([^"]+)""#).expect("regex"));
static RS_SUBSCRIBE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)\.subscribe\s*\(\s*&?\s*\[?\s*"([^"]+)""#).expect("regex"));
static RS_PUBLISH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)\.publish\s*\(\s*"([^"]+)""#).expect("regex"));

fn extract_rust(
    source: &SourceFile<'_>,
    text: &str,
    hint: &str,
    symbols: &[SymbolLocation<'_>],
    records: &mut Vec<EndpointRecord>,
    seen: &mut BTreeSet<(String, String, String, String, u32)>,
) {
    if hint == "kafka" {
        scan_regex(
            &RS_KAFKA_PRODUCE,
            source,
            text,
            symbols,
            records,
            seen,
            "producer",
            "kafka",
            hint,
            "rust-kafka-producer",
            "send",
        );
        scan_regex(
            &RS_SUBSCRIBE,
            source,
            text,
            symbols,
            records,
            seen,
            "consumer",
            "kafka",
            hint,
            "rust-kafka-consumer",
            "subscribe",
        );
    }
    if hint == "redis" || hint == "nats" {
        scan_regex(
            &RS_PUBLISH,
            source,
            text,
            symbols,
            records,
            seen,
            "producer",
            "context",
            hint,
            &format!("rust-{hint}-producer"),
            "publish",
        );
        scan_regex(
            &RS_SUBSCRIBE,
            source,
            text,
            symbols,
            records,
            seen,
            "consumer",
            "context",
            hint,
            &format!("rust-{hint}-consumer"),
            "subscribe",
        );
    }
}

static GO_KAFKA_PRODUCER_MESSAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)(?:ProducerMessage|Writer)\s*\{[^}]*?Topic\s*:\s*"([^"]+)""#).expect("regex")
});
static GO_KAFKA_READER_CONFIG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)(?:ReaderConfig|Reader)\s*\{[^}]*?Topic\s*:\s*"([^"]+)""#).expect("regex")
});
static GO_KAFKA_CONSUME_PARTITION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)ConsumePartition\s*\(\s*"([^"]+)""#).expect("regex"));
static GO_PUBLISH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)\.Publish\s*\(\s*"([^"]+)""#).expect("regex"));
static GO_SUBSCRIBE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)\.Subscribe\s*\(\s*"([^"]+)""#).expect("regex"));

fn extract_go(
    source: &SourceFile<'_>,
    text: &str,
    hint: &str,
    symbols: &[SymbolLocation<'_>],
    records: &mut Vec<EndpointRecord>,
    seen: &mut BTreeSet<(String, String, String, String, u32)>,
) {
    if hint == "kafka" {
        scan_regex(
            &GO_KAFKA_PRODUCER_MESSAGE,
            source,
            text,
            symbols,
            records,
            seen,
            "producer",
            "kafka",
            hint,
            "go-kafka-producer",
            "send",
        );
        scan_regex(
            &GO_KAFKA_READER_CONFIG,
            source,
            text,
            symbols,
            records,
            seen,
            "consumer",
            "kafka",
            hint,
            "go-kafka-consumer",
            "receive",
        );
        scan_regex(
            &GO_KAFKA_CONSUME_PARTITION,
            source,
            text,
            symbols,
            records,
            seen,
            "consumer",
            "kafka",
            hint,
            "go-kafka-consumer",
            "ConsumePartition",
        );
    }
    if hint == "nats" {
        scan_regex(
            &GO_PUBLISH,
            source,
            text,
            symbols,
            records,
            seen,
            "producer",
            "nats",
            hint,
            "go-nats-producer",
            "Publish",
        );
        scan_regex(
            &GO_SUBSCRIBE,
            source,
            text,
            symbols,
            records,
            seen,
            "consumer",
            "nats",
            hint,
            "go-nats-consumer",
            "Subscribe",
        );
    }
}

static CS_PRODUCE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)\.ProduceAsync\s*\(\s*"([^"]+)""#).expect("regex"));
static CS_SUBSCRIBE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)\.Subscribe\s*\(\s*"([^"]+)""#).expect("regex"));
static CS_PUBLISH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?s)\.Publish\s*\(\s*"([^"]+)""#).expect("regex"));

fn extract_csharp(
    source: &SourceFile<'_>,
    text: &str,
    hint: &str,
    symbols: &[SymbolLocation<'_>],
    records: &mut Vec<EndpointRecord>,
    seen: &mut BTreeSet<(String, String, String, String, u32)>,
) {
    scan_regex(
        &CS_PRODUCE,
        source,
        text,
        symbols,
        records,
        seen,
        "producer",
        "kafka",
        hint,
        "csharp-kafka-producer",
        "ProduceAsync",
    );
    if hint == "kafka" {
        scan_regex(
            &CS_SUBSCRIBE,
            source,
            text,
            symbols,
            records,
            seen,
            "consumer",
            "kafka",
            hint,
            "csharp-kafka-consumer",
            "Subscribe",
        );
    }
    if hint == "nats" {
        scan_regex(
            &CS_PUBLISH,
            source,
            text,
            symbols,
            records,
            seen,
            "producer",
            "nats",
            hint,
            "csharp-nats-producer",
            "Publish",
        );
        scan_regex(
            &CS_SUBSCRIBE,
            source,
            text,
            symbols,
            records,
            seen,
            "consumer",
            "nats",
            hint,
            "csharp-nats-consumer",
            "Subscribe",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlates_kafka_producer_and_consumer_and_flags_broker_mismatch() {
        let sources = vec![
            SourceFile {
                path: "backend/publisher.py",
                content: b"from confluent_kafka import Producer\nproducer = Producer({})\nproducer.produce('orders.created', key='1')\n",
            },
            SourceFile {
                path: "worker/consumer.ts",
                content: b"import { Kafka } from 'kafkajs';\nconst kafka = new Kafka({ brokers: [] });\nconst consumer = kafka.consumer({ groupId: 'g' });\nawait consumer.subscribe({ topic: 'orders.created' });\n",
            },
            SourceFile {
                path: "other/redis_publisher.py",
                content: b"import redis\nclient = redis.Redis()\nclient.publish('orders.created', 'payload')\n",
            },
        ];
        let bridges = extract_message_bridges(&sources, &[]);
        assert_eq!(bridges.len(), 1);
        let bridge = &bridges[0];
        assert_eq!(bridge.kind, BridgeKind::Message);
        assert_eq!(bridge.state, BridgeState::Confirmed);
        assert_eq!(bridge.confidence, Confidence::High);
        assert_eq!(bridge.source.role, "producer");
        assert_eq!(bridge.source.target, "orders.created");
        assert_eq!(bridge.target.role, "consumer");
        assert_eq!(bridge.target.file_path, "worker/consumer.ts");
        assert_eq!(
            bridge
                .evidence
                .iter()
                .filter(|item| item.facts.get("message_broker").map(String::as_str) == Some("kafka"))
                .count(),
            2
        );
        assert!(bridge.evidence.iter().all(|item| {
            item.facts.get("relation").map(String::as_str) == Some("broker_and_topic_match")
        }));
    }

    #[test]
    fn topic_only_match_with_unknown_broker_stays_candidate_and_different_brokers_never_match() {
        let unknown = vec![
            SourceFile {
                path: "producer.ts",
                content: b"producer.send({ topic: 'events' });\n",
            },
            SourceFile {
                path: "backend/consumer.py",
                content: b"from confluent_kafka import Consumer\nconsumer = Consumer({})\nconsumer.subscribe(['events'])\n",
            },
        ];
        let bridges = extract_message_bridges(&unknown, &[]);
        assert_eq!(bridges.len(), 1);
        assert_eq!(bridges[0].state, BridgeState::Candidate);
        assert_eq!(bridges[0].confidence, Confidence::Medium);

        let mismatch = vec![
            SourceFile {
                path: "backend/producer.py",
                content: b"from confluent_kafka import Producer\nproducer = Producer({})\nproducer.produce('jobs')\n",
            },
            SourceFile {
                path: "worker/consumer.ts",
                content: b"import amqp from 'amqplib';\nawait channel.consume('jobs', handler);\n",
            },
        ];
        assert!(extract_message_bridges(&mismatch, &[]).is_empty());
    }

    #[test]
    fn rabbitmq_redis_and_sqs_patterns_emit_kinds_with_evidence() {
        let sources = vec![
            SourceFile {
                path: "backend/publisher.py",
                content: b"import pika\nchannel.basic_publish(exchange='', routing_key='jobs', body=b'x')\n",
            },
            SourceFile {
                path: "worker/consumer.ts",
                content: b"import amqp from 'amqplib';\nawait channel.consume('jobs', handler);\n",
            },
            SourceFile {
                path: "cache/publisher.ts",
                content: b"import Redis from 'ioredis';\nredis.publish('cache.invalidate', '1');\n",
            },
            SourceFile {
                path: "cache/consumer.py",
                content: b"import redis\nclient = redis.Redis()\nclient.subscribe('cache.invalidate')\n",
            },
        ];
        let bridges = extract_message_bridges(&sources, &[]);
        assert_eq!(bridges.len(), 2);
        assert!(bridges.iter().all(|b| b.state == BridgeState::Confirmed));
        assert!(bridges
            .iter()
            .any(|b| b.source.target == "jobs" && b.target.file_path == "worker/consumer.ts"));
        assert!(bridges
            .iter()
            .any(|b| b.source.target == "cache.invalidate"
                && b.source.file_path == "cache/publisher.ts"));
    }
}
