//! The first five Rust rules. All are syntax and name based: they say what
//! they matched, and their confidence says how much that match proves.

use std::collections::{BTreeMap, BTreeSet};

use pcara_semantic::{FileRecord, SourceRange};
use tree_sitter::Node;

use crate::syntax::{identifiers, parse, range_of, rust_language, snippet, text, walk, words};
use crate::{properties, Confidence, Hit, Severity};

pub(crate) const ARITH: &str = "RUST-ARITH-001";
pub(crate) const NONDET: &str = "RUST-NONDET-001";
pub(crate) const PANIC: &str = "RUST-PANIC-001";
pub(crate) const SECRET: &str = "RUST-SECRET-001";
pub(crate) const UNSAFE: &str = "RUST-UNSAFE-001";

/// Words that mark a value as money or a token quantity.
const AMOUNT_WORDS: &[&str] = &[
    "amount",
    "amounts",
    "balance",
    "balances",
    "fee",
    "fees",
    "supply",
    "price",
    "reward",
    "rewards",
    "stake",
    "staked",
    "deposit",
    "deposits",
    "withdraw",
    "withdrawal",
    "lamports",
    "collateral",
    "debt",
    "shares",
    "liquidity",
    "allowance",
    "wei",
    "gwei",
];

/// Words that make a name a count or position rather than a value, so
/// `deposit_count` or `withdrawal_index` is not treated as an amount.
const COUNT_WORDS: &[&str] = &[
    "count", "counter", "counts", "len", "length", "index", "idx", "id", "ids", "num",
];

/// Parameter-name words that suggest the value arrives from outside.
const INPUT_NAME_WORDS: &[&str] = &[
    "msg",
    "message",
    "req",
    "request",
    "payload",
    "data",
    "bytes",
    "buf",
    "buffer",
    "packet",
    "frame",
    "raw",
    "body",
    "envelope",
    "datagram",
    "input",
    "tx",
    "transaction",
];

/// Type-name words that suggest the value arrives from outside.
const INPUT_TYPE_WORDS: &[&str] = &[
    "request",
    "message",
    "msg",
    "packet",
    "payload",
    "frame",
    "envelope",
    "transaction",
];

/// Path words that mark consensus, state-transition or ledger code.
pub(crate) const CONSENSUS_WORDS: &[&str] = &[
    "consensus",
    "ledger",
    "block",
    "blocks",
    "vote",
    "votes",
    "voting",
    "validator",
    "validators",
    "finality",
    "forkchoice",
    "executor",
    "execution",
    "statemachine",
];

const PRIMITIVE_SCALARS: &[&str] = &[
    "u8", "u16", "u32", "u64", "u128", "usize", "i8", "i16", "i32", "i64", "i128", "isize", "bool",
    "char", "f32", "f64",
];

const HASH_ITERATORS: &[&str] = &[
    "iter",
    "iter_mut",
    "keys",
    "values",
    "values_mut",
    "into_iter",
    "drain",
    "into_keys",
    "into_values",
];

pub(crate) fn check(file: &FileRecord, source: &str) -> Vec<Hit> {
    if is_test_path(&file.path) {
        return Vec::new();
    }
    let Some(tree) = parse(source, rust_language()) else {
        return Vec::new();
    };
    let root = tree.root_node();
    let tests = test_regions(root, source);
    let mut hits = Vec::new();
    unsafe_code(root, source, &mut hits);
    secret_debug(root, source, &mut hits);
    arithmetic(root, source, &mut hits);
    panic_on_input(root, source, &mut hits);
    if !crate::bounds::is_test_helper_path(&file.path) {
        crate::bounds::check(root, source, &mut hits);
    }
    if is_consensus_path(&file.path) {
        nondeterminism(root, source, &mut hits);
    }
    hits.retain(|hit| {
        !tests
            .iter()
            .any(|(start, end)| *start <= hit.range.start_byte && hit.range.end_byte <= *end)
    });
    hits
}

pub(crate) fn is_test_path(path: &str) -> bool {
    path.split('/')
        .any(|segment| matches!(segment, "tests" | "benches" | "examples" | "fuzz"))
        || path.ends_with("_test.rs")
        || path.ends_with("/tests.rs")
}

pub(crate) fn is_consensus_path(path: &str) -> bool {
    let words = words(path.strip_suffix(".rs").unwrap_or(path));
    let has = |word: &str| words.iter().any(|candidate| candidate == word);
    CONSENSUS_WORDS.iter().any(|word| has(word))
        || (has("state") && (has("machine") || has("transition")))
        || (has("fork") && has("choice"))
}

/// Attribute items written directly above `node`.
fn attributes<'t>(node: Node<'t>) -> Vec<Node<'t>> {
    let mut out = Vec::new();
    let mut current = node.prev_sibling();
    while let Some(sibling) = current {
        match sibling.kind() {
            "attribute_item" => out.push(sibling),
            "line_comment" | "block_comment" => {}
            _ => break,
        }
        current = sibling.prev_sibling();
    }
    out
}

fn is_test_attribute(attribute: &str) -> bool {
    let compact: String = attribute.chars().filter(|c| !c.is_whitespace()).collect();
    compact == "#[test]" || compact.ends_with("::test]") || compact.contains("cfg(test)")
}

/// Byte ranges of `#[test]` functions and `#[cfg(test)]` or `mod tests` items.
fn test_regions(root: Node<'_>, source: &str) -> Vec<(u64, u64)> {
    let mut regions = Vec::new();
    walk(root, |node, _| {
        if matches!(node.kind(), "function_item" | "mod_item" | "impl_item") {
            let tagged = attributes(node)
                .iter()
                .any(|attribute| is_test_attribute(text(*attribute, source)));
            let tests_mod = node.kind() == "mod_item"
                && node
                    .child_by_field_name("name")
                    .is_some_and(|name| text(name, source) == "tests");
            if tagged || tests_mod {
                regions.push((node.start_byte() as u64, node.end_byte() as u64));
                return false;
            }
        }
        true
    });
    regions
}

fn has_unsafe_token(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    let found = node.children(&mut cursor).any(|child| {
        child.kind() == "unsafe"
            || (child.kind() == "function_modifiers" && {
                let mut inner = child.walk();
                let unsafe_modifier = child
                    .children(&mut inner)
                    .any(|modifier| modifier.kind() == "unsafe");
                unsafe_modifier
            })
    });
    found
}

/// Text of an item up to its body: `unsafe fn f(x: u8) -> u8`.
fn header(node: Node<'_>, source: &str) -> String {
    let end = node
        .child_by_field_name("body")
        .map_or(node.end_byte(), |body| body.start_byte());
    let text = source.get(node.start_byte()..end).unwrap_or_default();
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn header_range(node: Node<'_>) -> SourceRange {
    let start = node.start_position();
    let (end, end_byte) = match node.child_by_field_name("body") {
        Some(body) => (body.start_position(), body.start_byte()),
        None => (node.end_position(), node.end_byte()),
    };
    SourceRange::new(
        start.row as u32 + 1,
        start.column as u32 + 1,
        end.row as u32 + 1,
        end.column as u32 + 1,
        node.start_byte() as u64,
        end_byte as u64,
    )
}

fn unsafe_code(root: Node<'_>, source: &str, hits: &mut Vec<Hit>) {
    walk(root, |node, _| {
        let what = match node.kind() {
            "unsafe_block" => Some("unsafe block"),
            "function_item" | "function_signature_item" if has_unsafe_token(node) => {
                Some("unsafe function")
            }
            "impl_item" if has_unsafe_token(node) => Some("unsafe impl"),
            "trait_item" if has_unsafe_token(node) => Some("unsafe trait"),
            _ => None,
        };
        if let Some(what) = what {
            let (range, snippet_text) = if node.kind() == "unsafe_block" {
                (range_of(node), snippet(node, source))
            } else {
                (header_range(node), header(node, source))
            };
            let message = format!(
                "{what}: `{snippet_text}`. The compiler does not check memory safety here, so it needs a written safety argument and review."
            );
            hits.push(Hit {
                rule_id: UNSAFE,
                severity: Severity::Info,
                confidence: Confidence::Confirmed,
                message,
                range,
                key: format!("{what}: {snippet_text}"),
                snippet: snippet_text,
                properties: properties([("kind", what.replace(' ', "-"))]),
            });
        }
        true
    });
}

fn derives(node: Node<'_>, source: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for attribute in attributes(node) {
        let attribute_text = text(attribute, source);
        if let Some(start) = attribute_text.find("derive(") {
            let inner = &attribute_text[start + "derive(".len()..];
            for name in inner.split(|c: char| c == ',' || c == ')' || c.is_whitespace()) {
                let name = name.rsplit("::").next().unwrap_or(name).trim();
                if !name.is_empty() && name != "]" {
                    out.insert(name.to_string());
                }
            }
        }
    }
    out
}

fn secret_words(name: &str) -> bool {
    let words = words(name);
    let has = |word: &str| words.iter().any(|candidate| candidate == word);
    [
        "secret",
        "privkey",
        "seed",
        "mnemonic",
        "password",
        "passphrase",
        "keypair",
    ]
    .iter()
    .any(|word| has(word))
        || (has("key") && (has("private") || has("signing") || has("priv")))
        || name == "sk"
        || name == "Keypair"
}

fn secret_debug(root: Node<'_>, source: &str, hits: &mut Vec<Hit>) {
    walk(root, |node, _| {
        if !matches!(node.kind(), "struct_item" | "enum_item") {
            return true;
        }
        let Some(name_node) = node.child_by_field_name("name") else {
            return true;
        };
        let derived = derives(node, source);
        if !derived.contains("Debug") {
            return true;
        }
        let name = text(name_node, source);
        let mut reasons: Vec<String> = Vec::new();
        if secret_words(name) {
            reasons.push(format!("its name `{name}`"));
        }
        walk(node, |child, _| {
            if child.kind() == "field_declaration" {
                let field = child
                    .child_by_field_name("name")
                    .map(|field| text(field, source))
                    .unwrap_or_default();
                let field_type = child
                    .child_by_field_name("type")
                    .map(|field_type| text(field_type, source))
                    .unwrap_or_default();
                if secret_words(field) || secret_words(field_type) {
                    reasons.push(format!("field `{field}: {field_type}`"));
                }
            }
            true
        });
        if reasons.is_empty() {
            return true;
        }
        let zeroize = derived.contains("Zeroize") || derived.contains("ZeroizeOnDrop");
        let message = format!(
            "`{name}` derives Debug but looks like it holds key material ({}), so `{{:?}}` or a log line prints the secret.{}",
            reasons.join(", "),
            if zeroize {
                ""
            } else {
                " It also does not derive Zeroize, so the secret stays in memory after drop."
            }
        );
        hits.push(Hit {
            rule_id: SECRET,
            severity: Severity::High,
            confidence: Confidence::Likely,
            message,
            range: range_of(name_node),
            snippet: format!(
                "#[derive({})] {} {name}",
                derived.iter().cloned().collect::<Vec<_>>().join(", "),
                if node.kind() == "struct_item" {
                    "struct"
                } else {
                    "enum"
                }
            ),
            key: format!("debug secret {name}"),
            properties: properties([("type", name.to_string()), ("zeroize", zeroize.to_string())]),
        });
        true
    });
}

fn operator<'s>(node: Node<'_>, source: &'s str) -> &'s str {
    node.child_by_field_name("operator")
        .map(|operator| text(operator, source))
        .unwrap_or_default()
}

fn is_arithmetic(node: Node<'_>, source: &str) -> bool {
    match node.kind() {
        "binary_expression" => matches!(operator(node, source), "+" | "-" | "*"),
        "compound_assignment_expr" => matches!(operator(node, source), "+=" | "-=" | "*="),
        _ => false,
    }
}

fn amount_names<'s>(node: Node<'_>, source: &'s str) -> Vec<&'s str> {
    identifiers(node, source)
        .into_iter()
        .filter(|name| {
            let words = words(name);
            words
                .iter()
                .any(|word| AMOUNT_WORDS.contains(&word.as_str()))
                && !words
                    .iter()
                    .any(|word| COUNT_WORDS.contains(&word.as_str()))
        })
        .collect()
}

fn arithmetic(root: Node<'_>, source: &str, hits: &mut Vec<Hit>) {
    walk(root, |node, _| {
        if matches!(node.kind(), "const_item" | "static_item" | "attribute_item") {
            return false;
        }
        if !is_arithmetic(node, source) {
            return true;
        }
        // Report the outermost expression of a chain such as `a + b - c` once.
        if node
            .parent()
            .is_some_and(|parent| is_arithmetic(parent, source))
        {
            return true;
        }
        let mut names = amount_names(node, source);
        let has_float = {
            let mut found = false;
            walk(node, |child, _| {
                if child.kind() == "float_literal" {
                    found = true;
                }
                true
            });
            found
        };
        if names.is_empty() || has_float {
            return false;
        }
        names.sort_unstable();
        names.dedup();
        let mut methods = BTreeSet::new();
        walk(node, |child, _| {
            if is_arithmetic(child, source) {
                let method = match operator(child, source).trim_end_matches('=') {
                    "+" => "checked_add",
                    "-" => "checked_sub",
                    _ => "checked_mul",
                };
                methods.insert(method);
            }
            true
        });
        let expression = snippet(node, source);
        let message = format!(
            "`{expression}` does unchecked arithmetic on {}; a release build wraps silently on overflow or underflow unless overflow-checks is on. Use {} and handle the None case.",
            names
                .iter()
                .map(|name| format!("`{name}`"))
                .collect::<Vec<_>>()
                .join(", "),
            methods.into_iter().collect::<Vec<_>>().join(" or ")
        );
        hits.push(Hit {
            rule_id: ARITH,
            severity: Severity::Medium,
            confidence: Confidence::Candidate,
            message,
            range: range_of(node),
            key: format!("arith {expression}"),
            snippet: expression,
            properties: properties([("operands", names.join(","))]),
        });
        false
    });
}

/// Parameters of `function` that look like external input, by name or type.
fn input_parameters(function: Node<'_>, source: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(parameters) = function.child_by_field_name("parameters") else {
        return out;
    };
    let mut cursor = parameters.walk();
    for parameter in parameters.children(&mut cursor) {
        if parameter.kind() != "parameter" {
            continue;
        }
        let (Some(pattern), Some(parameter_type)) = (
            parameter.child_by_field_name("pattern"),
            parameter.child_by_field_name("type"),
        ) else {
            continue;
        };
        let type_text = text(parameter_type, source);
        let bare = type_text
            .trim_start_matches('&')
            .trim_start_matches("mut ")
            .trim();
        if PRIMITIVE_SCALARS.contains(&bare) {
            continue;
        }
        let type_words = words(type_text);
        let by_type = type_text.contains("[u8")
            || type_text.contains("Vec<u8>")
            || type_words.iter().any(|word| {
                INPUT_TYPE_WORDS.contains(&word.as_str()) || word == "bytes" || word == "bytesmut"
            });
        for name in identifiers(pattern, source) {
            let by_name = words(name)
                .iter()
                .any(|word| INPUT_NAME_WORDS.contains(&word.as_str()));
            if by_name || by_type {
                out.insert(name.to_string(), name.to_string());
            }
        }
    }
    out
}

fn tainted_name<'m>(
    node: Node<'_>,
    source: &str,
    tainted: &'m BTreeMap<String, String>,
) -> Option<(String, &'m str)> {
    identifiers(node, source).into_iter().find_map(|name| {
        tainted
            .get(name)
            .map(|origin| (name.to_string(), origin.as_str()))
    })
}

fn panic_on_input(root: Node<'_>, source: &str, hits: &mut Vec<Hit>) {
    walk(root, |function, _| {
        if function.kind() != "function_item" {
            return true;
        }
        let mut tainted = input_parameters(function, source);
        let Some(body) = function.child_by_field_name("body") else {
            return true;
        };
        if tainted.is_empty() {
            return true;
        }
        let function_name = function
            .child_by_field_name("name")
            .map(|name| text(name, source))
            .unwrap_or_default()
            .to_string();
        walk(body, |node, _| {
            match node.kind() {
                // Nested functions are visited on their own.
                "function_item" => return false,
                "let_declaration" | "let_condition" => {
                    if let (Some(pattern), Some(value)) = (
                        node.child_by_field_name("pattern"),
                        node.child_by_field_name("value"),
                    ) {
                        if let Some((_, origin)) = tainted_name(value, source, &tainted) {
                            let origin = origin.to_string();
                            for name in identifiers(pattern, source) {
                                tainted.entry(name.to_string()).or_insert(origin.clone());
                            }
                        }
                    }
                }
                "call_expression" => {
                    let method = node
                        .child_by_field_name("function")
                        .filter(|function| function.kind() == "field_expression");
                    if let Some(method) = method {
                        let field = method
                            .child_by_field_name("field")
                            .map(|field| text(field, source))
                            .unwrap_or_default();
                        if matches!(field, "unwrap" | "expect") {
                            // An index inside the receiver is reported on its
                            // own; after it, the unwrap is usually a length check.
                            let receiver = method
                                .child_by_field_name("value")
                                .filter(|receiver| !contains_kind(*receiver, "index_expression"));
                            if let Some(receiver) = receiver {
                                if let Some((name, origin)) =
                                    tainted_name(receiver, source, &tainted)
                                {
                                    push_panic(
                                        hits,
                                        node,
                                        source,
                                        &function_name,
                                        &format!("`.{field}()` panics when the value is an error or None"),
                                        &name,
                                        origin,
                                    );
                                }
                            }
                        }
                    }
                }
                "index_expression" => {
                    if let Some((name, origin)) = tainted_name(node, source, &tainted) {
                        push_panic(
                            hits,
                            node,
                            source,
                            &function_name,
                            "indexing panics when the value is shorter than expected",
                            &name,
                            origin,
                        );
                    }
                }
                _ => {}
            }
            true
        });
        true
    });
}

fn contains_kind(node: Node<'_>, kind: &str) -> bool {
    let mut found = false;
    walk(node, |child, _| {
        found |= child.kind() == kind;
        !found
    });
    found
}

fn push_panic(
    hits: &mut Vec<Hit>,
    node: Node<'_>,
    source: &str,
    function_name: &str,
    why: &str,
    name: &str,
    origin: &str,
) {
    let expression = snippet(node, source);
    let from = if name == origin {
        format!("`{name}` is a parameter that carries external input")
    } else {
        format!("`{name}` comes from parameter `{origin}`, which carries external input")
    };
    hits.push(Hit {
        rule_id: PANIC,
        severity: Severity::Medium,
        confidence: Confidence::Likely,
        message: format!(
            "In `{function_name}`, `{expression}`: {why}, and {from}. Return an error instead."
        ),
        range: range_of(node),
        key: format!("panic {function_name} {expression}"),
        snippet: expression,
        properties: properties([
            ("function", function_name.to_string()),
            ("input", origin.to_string()),
        ]),
    });
}

/// Strip `&`, `&mut`, `self.` and a trailing hash iterator call.
fn collection_name(expression: &str) -> &str {
    let mut name = expression.trim();
    name = name.trim_start_matches('&').trim_start();
    name = name.strip_prefix("mut ").unwrap_or(name);
    name = name.strip_prefix("self.").unwrap_or(name);
    for method in HASH_ITERATORS {
        if let Some(stripped) = name.strip_suffix(&format!(".{method}()")) {
            return stripped;
        }
    }
    name
}

fn hash_collections(root: Node<'_>, source: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let is_hash = |text: &str| text.contains("HashMap") || text.contains("HashSet");
    walk(root, |node, _| {
        match node.kind() {
            "field_declaration" | "parameter" => {
                let field_type = node
                    .child_by_field_name("type")
                    .map(|field_type| text(field_type, source))
                    .unwrap_or_default();
                if is_hash(field_type) {
                    let name_node = node
                        .child_by_field_name("name")
                        .or_else(|| node.child_by_field_name("pattern"));
                    if let Some(name_node) = name_node {
                        names.extend(
                            identifiers(name_node, source)
                                .into_iter()
                                .map(str::to_string),
                        );
                    }
                }
            }
            "let_declaration" => {
                let declared = node
                    .child_by_field_name("type")
                    .is_some_and(|declared| is_hash(text(declared, source)));
                let built = node.child_by_field_name("value").is_some_and(|value| {
                    let value = text(value, source).trim_start();
                    value.starts_with("HashMap") || value.starts_with("HashSet")
                });
                if declared || built {
                    if let Some(pattern) = node.child_by_field_name("pattern") {
                        names.extend(identifiers(pattern, source).into_iter().map(str::to_string));
                    }
                }
            }
            _ => {}
        }
        true
    });
    names
}

fn nondeterminism(root: Node<'_>, source: &str, hits: &mut Vec<Hit>) {
    let collections = hash_collections(root, source);
    let mut float_lines = BTreeSet::new();
    walk(root, |node, _| {
        let found: Option<(&str, Severity, Confidence, String)> = match node.kind() {
            "for_expression" => node.child_by_field_name("value").and_then(|value| {
                let name = collection_name(text(value, source));
                collections.contains(name).then(|| {
                    (
                        "hash-iteration",
                        Severity::Medium,
                        Confidence::Likely,
                        format!(
                            "Iterating `{name}`, a HashMap or HashSet, visits entries in a different order on each node unless the result is order-independent. Use a BTreeMap or sort first."
                        ),
                    )
                })
            }),
            "call_expression" => node
                .child_by_field_name("function")
                .and_then(|function| match function.kind() {
                    "field_expression" => {
                        let method = function
                            .child_by_field_name("field")
                            .map(|field| text(field, source))
                            .unwrap_or_default();
                        let receiver = function
                            .child_by_field_name("value")
                            .map(|receiver| collection_name(text(receiver, source)))
                            .unwrap_or_default();
                        (HASH_ITERATORS.contains(&method) && collections.contains(receiver)).then(
                            || {
                                (
                                    "hash-iteration",
                                    Severity::Medium,
                                    Confidence::Likely,
                                    format!(
                                        "`{receiver}.{method}()` walks a HashMap or HashSet, whose order differs between nodes unless the result is order-independent. Use a BTreeMap or sort first."
                                    ),
                                )
                            },
                        )
                    }
                    "identifier" | "scoped_identifier" => {
                        let called = text(function, source);
                        let last = called.rsplit("::").next().unwrap_or(called);
                        let clock = last == "now"
                            && ["SystemTime", "Instant", "Utc", "Local"]
                                .iter()
                                .any(|clock| called.contains(clock));
                        let random = matches!(last, "thread_rng" | "random" | "rng")
                            && (called.starts_with("rand") || last == "thread_rng");
                        if clock {
                            Some((
                                "wall-clock",
                                Severity::Medium,
                                Confidence::Likely,
                                format!(
                                    "`{called}()` reads this machine's clock, which differs between nodes. Use the block or slot timestamp agreed by the protocol."
                                ),
                            ))
                        } else if random {
                            Some((
                                "randomness",
                                Severity::Medium,
                                Confidence::Likely,
                                format!(
                                    "`{called}()` draws local randomness, which differs between nodes. Derive randomness from agreed protocol state such as a VRF output or block hash."
                                ),
                            ))
                        } else {
                            None
                        }
                    }
                    _ => None,
                }),
            "primitive_type" | "float_literal" => {
                let token = text(node, source);
                let float = node.kind() == "float_literal" || matches!(token, "f32" | "f64");
                (float && float_lines.insert(node.start_position().row)).then(|| {
                    (
                        "float",
                        Severity::Low,
                        Confidence::Candidate,
                        format!(
                            "Floating point (`{token}`) in consensus code can round differently across platforms and compilers. Use integer or fixed-point arithmetic."
                        ),
                    )
                })
            }
            _ => None,
        };
        if let Some((kind, severity, confidence, message)) = found {
            let target = match node.kind() {
                "for_expression" => node.child_by_field_name("value").unwrap_or(node),
                _ => node,
            };
            let snippet_text = snippet(target, source);
            hits.push(Hit {
                rule_id: NONDET,
                severity,
                confidence,
                message,
                range: range_of(target),
                key: format!("{kind} {snippet_text}"),
                snippet: snippet_text,
                properties: properties([("source", kind.to_string())]),
            });
        }
        true
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcara_semantic::ParseStatus;

    fn file(path: &str) -> FileRecord {
        FileRecord {
            file_id: "file:test".to_string(),
            path: path.to_string(),
            content_sha256: String::new(),
            size_bytes: 0,
            language: Some("rust".to_string()),
            generated: None,
            vendored: false,
            parse_status: ParseStatus::Parsed,
            parse_errors: Vec::new(),
        }
    }

    fn rule_hits<'h>(hits: &'h [Hit], rule: &str) -> Vec<&'h Hit> {
        hits.iter().filter(|hit| hit.rule_id == rule).collect()
    }

    #[test]
    fn finds_unsafe_blocks_functions_and_impls() {
        let hits = check(
            &file("src/lib.rs"),
            "unsafe fn raw(p: *const u8) -> u8 { *p }\nunsafe impl Send for X {}\nfn f() { unsafe { raw(core::ptr::null()); } }\nstruct X;\n",
        );
        let kinds: Vec<&str> = rule_hits(&hits, UNSAFE)
            .iter()
            .map(|hit| hit.properties["kind"].as_str())
            .collect();
        assert_eq!(
            kinds,
            vec!["unsafe-function", "unsafe-impl", "unsafe-block"]
        );
    }

    #[test]
    fn flags_secret_types_that_derive_debug() {
        let hits = check(
            &file("src/wallet.rs"),
            "#[derive(Debug, Clone)]\npub struct Wallet { seed: [u8; 32], label: String }\n\n#[derive(Debug)]\npub struct Account { id: u64 }\n\n#[derive(Clone)]\npub struct SecretKey([u8; 32]);\n\n#[derive(Debug, Zeroize)]\npub struct SigningKey([u8; 32]);\n",
        );
        let secret = rule_hits(&hits, SECRET);
        assert_eq!(secret.len(), 2, "{secret:?}");
        assert_eq!(secret[0].properties["type"], "Wallet");
        assert_eq!(secret[0].properties["zeroize"], "false");
        assert_eq!(secret[1].properties["type"], "SigningKey");
        assert_eq!(secret[1].properties["zeroize"], "true");
    }

    #[test]
    fn flags_outermost_amount_arithmetic_only() {
        let hits = check(
            &file("src/vault.rs"),
            "const MAX: u64 = 10 * 1_000;\nfn pay(balance: u64, amount: u64, fee: u64) -> u64 { let i = 1 + 2; balance - amount - fee }\nfn credit(&mut self, amount: u64) { self.balance += amount; }\nfn safe(balance: u64, amount: u64) -> Option<u64> { balance.checked_sub(amount) }\nfn tick(&mut self) { self.deposit_count += 1; }\n",
        );
        let arith = rule_hits(&hits, ARITH);
        let snippets: Vec<&str> = arith.iter().map(|hit| hit.snippet.as_str()).collect();
        assert_eq!(
            snippets,
            vec!["balance - amount - fee", "self.balance += amount"]
        );
        assert!(arith[1].message.contains("checked_add"));
    }

    #[test]
    fn flags_panics_on_values_derived_from_input() {
        let hits = check(
            &file("src/net/handler.rs"),
            "fn handle(msg: &[u8], limit: usize) -> u8 {\n    let header = parse(msg).unwrap();\n    let first = msg[0];\n    let ok = Some(limit).unwrap();\n    header + first\n}\nfn local(count: usize) { let v = vec![1]; v[count]; }\n",
        );
        let panics = rule_hits(&hits, PANIC);
        let snippets: Vec<&str> = panics.iter().map(|hit| hit.snippet.as_str()).collect();
        assert_eq!(snippets, vec!["parse(msg).unwrap()", "msg[0]"]);
        assert_eq!(panics[0].properties["function"], "handle");
    }

    #[test]
    fn taint_follows_let_bindings() {
        let hits = check(
            &file("src/rpc.rs"),
            "fn serve(request: Request) {\n    let body = request.body();\n    let id = body.get(\"id\").expect(\"id\");\n}\n",
        );
        let panics = rule_hits(&hits, PANIC);
        assert_eq!(panics.len(), 1);
        assert!(panics[0].message.contains("comes from parameter `request`"));
    }

    #[test]
    fn nondeterminism_only_in_consensus_paths() {
        let source = "use std::collections::HashMap;\nstruct State { accounts: HashMap<u64, u64> }\nimpl State {\n    fn root(&self) -> u64 {\n        let mut acc = 0;\n        for (k, v) in &self.accounts { acc ^= k ^ v; }\n        let _keys: Vec<_> = self.accounts.keys().collect();\n        let _now = std::time::SystemTime::now();\n        let _ratio: f64 = 0.5;\n        acc\n    }\n}\n";
        let in_consensus = check(&file("node/src/consensus/state.rs"), source);
        let sources: Vec<&str> = rule_hits(&in_consensus, NONDET)
            .iter()
            .map(|hit| hit.properties["source"].as_str())
            .collect();
        assert_eq!(
            sources,
            vec!["hash-iteration", "hash-iteration", "wall-clock", "float"]
        );
        let elsewhere = check(&file("cli/src/report.rs"), source);
        assert!(rule_hits(&elsewhere, NONDET).is_empty());
    }

    #[test]
    fn test_code_is_skipped() {
        let hits = check(
            &file("src/lib.rs"),
            "#[cfg(test)]\nmod tests {\n    #[test]\n    fn t() { unsafe { } let balance = 1u64; let _ = balance + 1; }\n}\n",
        );
        assert!(hits.is_empty(), "{hits:?}");
        assert!(check(&file("tests/it.rs"), "unsafe fn x() {}\n").is_empty());
    }

    #[test]
    fn consensus_paths() {
        assert!(is_consensus_path("node/src/consensus/mod.rs"));
        assert!(is_consensus_path("src/state_machine.rs"));
        assert!(is_consensus_path("crates/ledger/src/lib.rs"));
        assert!(!is_consensus_path("src/state.rs"));
        assert!(!is_consensus_path("wallet/src/keys.rs"));
    }
}
