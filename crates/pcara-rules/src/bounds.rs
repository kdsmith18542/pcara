//! `RUST-UNBOUNDED-001`: a collection field that grows with no size limit
//! anywhere in its file. Peers or requests that can add entries faster than
//! they are removed exhaust memory, the most common bug class in the
//! benchmark's node advisories.

use std::collections::{BTreeMap, BTreeSet};

use tree_sitter::Node;

use crate::syntax::{range_of, snippet, text, walk, words};
use crate::{properties, Confidence, Hit, Severity};

pub(crate) const UNBOUNDED: &str = "RUST-UNBOUNDED-001";

/// Test helpers and mocks that ship inside library crates.
pub(crate) fn is_test_helper_path(path: &str) -> bool {
    path.split('/').any(|segment| {
        matches!(
            segment,
            "test_utils" | "test_helpers" | "testing" | "mock" | "mocks"
        ) || segment == "mock.rs"
            || segment == "mocks.rs"
            || segment == "test_utils.rs"
    })
}

/// Collection types whose size has no built-in limit.
const GROWABLE: &[&str] = &[
    "HashMap",
    "HashSet",
    "BTreeMap",
    "BTreeSet",
    "VecDeque",
    "Vec",
    "IndexMap",
    "IndexSet",
    "DashMap",
    "DashSet",
    "FuturesUnordered",
    "BinaryHeap",
];

/// Calls that add entries.
const GROWING_CALLS: &[&str] = &[
    "insert",
    "push",
    "push_back",
    "push_front",
    "entry",
    "extend",
    "append",
];

/// Type-name words that mean the collection bounds itself.
const BOUNDED_TYPE_WORDS: &[&str] = &["lru", "bounded", "limited", "capped", "ring", "array"];

/// Suffixes of a counter kept beside a collection, such as `queued_bytes`.
const COUNTER_WORDS: &[&str] = &["bytes", "len", "count", "size", "total", "memory", "weight"];

/// Words that name a limit.
const LIMIT_WORDS: &[&str] = &["max", "maximum", "limit", "limits", "cap", "capacity"];

/// Field-name words for a waiting room: entries held until something else
/// happens (a parent block arrives, a request completes, a retry is due).
/// Peers can fill these on purpose, so they need a limit.
const WAITING_WORDS: &[&str] = &[
    "queue",
    "queued",
    "queues",
    "pending",
    "awaiting",
    "waiting",
    "inflight",
    "inbound",
    "outbound",
    "requests",
    "request",
    "buffer",
    "buffered",
    "backlog",
    "cache",
    "cached",
    "orphan",
    "orphans",
    "retries",
    "retry",
    "unverified",
    "deferred",
    "delayed",
    "reprocess",
    "lookups",
    "downloads",
];

/// Parameter words that mean the inserted value arrives from a peer or a request.
pub(crate) const EXTERNAL_WORDS: &[&str] = &[
    "peer",
    "peers",
    "request",
    "req",
    "message",
    "msg",
    "block",
    "blocks",
    "tx",
    "transaction",
    "transactions",
    "inv",
    "inventory",
    "response",
    "packet",
    "payload",
    "query",
    "rpc",
    "gossip",
    "attestation",
    "attestations",
    "blob",
    "blobs",
    "column",
    "columns",
    "header",
    "headers",
    "chunk",
    "chunks",
    "addr",
    "addrs",
    "address",
    "addresses",
];

pub(crate) fn check(root: Node<'_>, source: &str, hits: &mut Vec<Hit>) {
    let fields = collection_fields(root, source);
    if fields.is_empty() {
        return;
    }
    let bounded = bounded_fields(root, source, &fields);
    let mut reported = BTreeSet::new();
    walk(root, |node, _| {
        if node.kind() != "function_item" {
            return true;
        }
        let external = external_parameters(node, source);
        if external.is_empty() {
            return false;
        }
        let Some(body) = node.child_by_field_name("body") else {
            return false;
        };
        walk(body, |call, _| {
            let Some((field, method)) = growing_call(call, source) else {
                return true;
            };
            if !fields.contains_key(&field) || bounded.contains(&field) || reported.contains(&field)
            {
                return true;
            }
            reported.insert(field.clone());
            let collection = fields[&field].clone();
            hits.push(Hit {
                rule_id: UNBOUNDED,
                severity: Severity::Low,
                confidence: Confidence::Candidate,
                message: format!(
                    "`self.{field}` ({collection}) grows here with `{method}`, in a function that takes outside input ({}), and nothing in this file compares its length to a limit. If peers or requests can add entries faster than they are removed, memory grows without bound. Cap it (check `len()` against a maximum and evict or reject), or document why the input is already limited.",
                    external.iter().cloned().collect::<Vec<_>>().join(", ")
                ),
                range: range_of(call),
                snippet: snippet(call, source),
                key: format!("unbounded: {field}"),
                properties: properties([
                    ("field", field.clone()),
                    ("collection", collection),
                ]),
            });
            true
        });
        false
    });
}

/// Struct fields typed as growable collections: name -> collection type.
fn collection_fields(root: Node<'_>, source: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    walk(root, |node, _| {
        if node.kind() != "field_declaration" {
            return true;
        }
        let (Some(name), Some(kind)) = (
            node.child_by_field_name("name"),
            node.child_by_field_name("type"),
        ) else {
            return false;
        };
        let type_text = text(kind, source);
        let type_words = words(type_text);
        if type_words
            .iter()
            .any(|word| BOUNDED_TYPE_WORDS.contains(&word.as_str()))
        {
            return false;
        }
        // Outermost growable type name, looking through Arc, Mutex and similar.
        let mut found = None;
        walk(kind, |part, _| {
            if found.is_none() && part.kind() == "type_identifier" {
                let candidate = text(part, source);
                if GROWABLE.contains(&candidate) {
                    found = Some(candidate.to_string());
                }
            }
            found.is_none()
        });
        let field = text(name, source);
        let waiting = words(field)
            .iter()
            .any(|word| WAITING_WORDS.contains(&word.as_str()));
        if let (Some(collection), true) = (found, waiting) {
            // `Vec<u8>` is a byte buffer, not a growing set of entries.
            if !(collection == "Vec" && type_text.replace(' ', "").starts_with("Vec<u8>")) {
                out.insert(field.to_string(), collection);
            }
        }
        false
    });
    out
}

/// `self.field.insert(...)` (also through `.lock()`, `.write()`, `.borrow_mut()`).
fn growing_call(node: Node<'_>, source: &str) -> Option<(String, String)> {
    if node.kind() != "call_expression" {
        return None;
    }
    let function = node.child_by_field_name("function")?;
    if function.kind() != "field_expression" {
        return None;
    }
    let method = text(function.child_by_field_name("field")?, source);
    if !GROWING_CALLS.contains(&method) {
        return None;
    }
    let receiver = function.child_by_field_name("value")?;
    let field = self_field(receiver, source)?;
    Some((field, method.to_string()))
}

/// The field name of `self.field`, `self.field.lock()...`, `(*self.field)`.
fn self_field(node: Node<'_>, source: &str) -> Option<String> {
    let mut current = node;
    loop {
        match current.kind() {
            "field_expression" => {
                let value = current.child_by_field_name("value")?;
                if text(value, source) == "self" {
                    return Some(text(current.child_by_field_name("field")?, source).to_string());
                }
                current = value;
            }
            "call_expression" => {
                let function = current.child_by_field_name("function")?;
                let method = function
                    .child_by_field_name("field")
                    .map(|field| text(field, source))
                    .unwrap_or_default();
                if !matches!(
                    method,
                    "lock" | "write" | "borrow_mut" | "get_mut" | "unwrap" | "expect"
                ) {
                    return None;
                }
                current = function.child_by_field_name("value")?;
            }
            "unary_expression"
            | "parenthesized_expression"
            | "try_expression"
            | "await_expression" => {
                current = current.named_child(0)?;
            }
            _ => return None,
        }
    }
}

/// Fields whose length is compared, truncated or capped somewhere in the file.
fn bounded_fields(
    root: Node<'_>,
    source: &str,
    fields: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    // A companion counter checked against a limit, such as
    // `self.queued_bytes > self.max_queued_bytes` or
    // `self.queued_bytes.saturating_sub(self.max_queued_bytes)`.
    walk(root, |node, _| {
        if node.kind() != "field_identifier" {
            return true;
        }
        let name = text(node, source);
        let Some(field) = fields.keys().find(|field| {
            name.strip_prefix(field.as_str())
                .and_then(|rest| rest.strip_prefix('_'))
                .is_some_and(|rest| COUNTER_WORDS.contains(&rest))
        }) else {
            return true;
        };
        // The enclosing expression, a few levels up, mentions a limit.
        let mut context = node;
        for _ in 0..4 {
            match context.parent() {
                Some(parent)
                    if !matches!(parent.kind(), "block" | "function_item" | "impl_item") =>
                {
                    context = parent;
                }
                _ => break,
            }
        }
        let limited = words(text(context, source))
            .iter()
            .any(|word| LIMIT_WORDS.contains(&word.as_str()));
        if limited {
            out.insert(field.clone());
        }
        true
    });
    walk(root, |node, _| {
        if node.kind() != "call_expression" {
            return true;
        }
        let Some(function) = node.child_by_field_name("function") else {
            return true;
        };
        let method = function
            .child_by_field_name("field")
            .map(|field| text(field, source))
            .unwrap_or_default();
        let Some(receiver) = function.child_by_field_name("value") else {
            return true;
        };
        let Some(field) = self_field(receiver, source) else {
            return true;
        };
        if !fields.contains_key(&field) {
            return true;
        }
        let capped = match method {
            "truncate" | "shrink_to" | "retain" | "split_off" => true,
            "len" => node.parent().is_some_and(|parent| {
                (parent.kind() == "binary_expression"
                    && parent.child_by_field_name("operator").is_some_and(|op| {
                        matches!(text(op, source), "<" | ">" | "<=" | ">=" | "==")
                    }))
                    || parent.kind() == "arguments"
            }),
            _ => false,
        };
        if capped {
            out.insert(field);
        }
        true
    });
    out
}

/// Parameter names (or their types) that mark outside input.
fn external_parameters(function: Node<'_>, source: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Some(parameters) = function.child_by_field_name("parameters") else {
        return out;
    };
    let mut cursor = parameters.walk();
    for parameter in parameters.children(&mut cursor) {
        if parameter.kind() != "parameter" {
            continue;
        }
        let pattern = parameter
            .child_by_field_name("pattern")
            .map(|pattern| text(pattern, source))
            .unwrap_or_default();
        let kind = parameter
            .child_by_field_name("type")
            .map(|kind| text(kind, source))
            .unwrap_or_default();
        let external = words(pattern)
            .iter()
            .chain(words(kind).iter())
            .any(|word| EXTERNAL_WORDS.contains(&word.as_str()));
        if external {
            out.insert(pattern.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::syntax::{parse, rust_language};

    fn run(source: &str) -> Vec<Hit> {
        let tree = parse(source, rust_language()).expect("parse");
        let mut hits = Vec::new();
        check(tree.root_node(), source, &mut hits);
        hits
    }

    const QUEUE: &str =
        "use std::collections::HashMap;\nstruct Queue { queued_blocks: HashMap<Hash, Block> }\n";

    #[test]
    fn a_waiting_queue_fed_by_peers_without_a_cap_is_flagged() {
        let hits = run(&format!(
            "{QUEUE}impl Queue {{ fn queue(&mut self, block: Block) {{ self.queued_blocks.insert(block.hash(), block); }} }}"
        ));
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule_id, UNBOUNDED);
        assert_eq!(hits[0].properties["field"], "queued_blocks");
        assert_eq!(hits[0].severity, Severity::Low);
    }

    #[test]
    fn a_length_check_or_a_limited_counter_bounds_it() {
        let capped = run(&format!(
            "{QUEUE}impl Queue {{ fn queue(&mut self, block: Block) {{ if self.queued_blocks.len() >= MAX {{ return; }} self.queued_blocks.insert(block.hash(), block); }} }}"
        ));
        assert!(capped.is_empty());
        let counter = run(
            "struct Q { queued: BTreeMap<Height, Vec<Block>>, queued_bytes: usize, max_queued_bytes: usize }\nimpl Q { fn add(&mut self, block: Block) { self.queued.entry(block.height).or_default().push(block); let over = self.queued_bytes.saturating_sub(self.max_queued_bytes); } }",
        );
        assert!(counter.is_empty());
        let truncated = run(&format!(
            "{QUEUE}impl Queue {{ fn queue(&mut self, block: Block) {{ self.queued_blocks.insert(block.hash(), block); self.queued_blocks.retain(|_, b| b.fresh()); }} }}"
        ));
        assert!(truncated.is_empty());
    }

    #[test]
    fn other_collections_and_inputs_are_not_flagged() {
        // Not a waiting room: an index rebuilt from the chain.
        let index = run(
            "struct Chain { height_by_hash: HashMap<Hash, Height> }\nimpl Chain { fn push(&mut self, block: Block) { self.height_by_hash.insert(block.hash(), block.height); } }",
        );
        assert!(index.is_empty());
        // No outside input reaches the function.
        let internal = run(&format!(
            "{QUEUE}impl Queue {{ fn refill(&mut self, n: u32) {{ self.queued_blocks.insert(Hash::default(), Block::default()); }} }}"
        ));
        assert!(internal.is_empty());
        // Bounded types and byte buffers.
        let lru = run(
            "struct C { pending_cache: LruCache<Hash, Block>, request_buffer: Vec<u8> }\nimpl C { fn put(&mut self, request: Request) { self.pending_cache.push(request.hash(), request.block()); self.request_buffer.extend(request.bytes()); } }",
        );
        assert!(lru.is_empty());
    }

    #[test]
    fn grows_through_locks_count() {
        let hits = run(
            "struct S { pending_requests: Mutex<VecDeque<Request>> }\nimpl S { fn on_request(&self, request: Request) { self.pending_requests.lock().unwrap().push_back(request); } }",
        );
        assert_eq!(hits.len(), 1);
    }

    #[test]
    fn test_helper_paths_are_recognised() {
        assert!(is_test_helper_path(
            "beacon_node/execution_layer/src/test_utils/mod.rs"
        ));
        assert!(is_test_helper_path(
            "zebra-network/src/address_book_peers/mock.rs"
        ));
        assert!(!is_test_helper_path("zebra-network/src/peer_set/set.rs"));
    }
}
