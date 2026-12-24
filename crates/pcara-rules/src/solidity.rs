//! Solidity rules for three published bug patterns: signatures with more than
//! one valid encoding, a calldata suffix read without a length check, and
//! parallel arrays whose lengths are never compared. All are syntax based and
//! look inside one function only, so a check made by a caller is not seen.

use std::collections::{BTreeMap, BTreeSet};

use pcara_semantic::FileRecord;
use tree_sitter::Node;

use crate::syntax::{parse, range_of, snippet, solidity_language, text, walk, words};
use crate::{properties, Confidence, Hit, Severity};

pub(crate) const SIG: &str = "SOL-SIG-001";
pub(crate) const CALLDATA: &str = "SOL-CALLDATA-001";
pub(crate) const ARRAYS: &str = "SOL-ARRAYS-001";
pub(crate) const ECON: &str = "SOL-ECON-001";
pub(crate) const DIVMUL: &str = "SOL-ECON-002";
pub(crate) const VALUE_LOOP: &str = "SOL-ECON-003";

/// secp256k1n / 2, the largest `s` a non-malleable signature may carry.
const HALF_ORDER: &str = "7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0";

const FUNCTION_KINDS: &[&str] = &[
    "function_definition",
    "constructor_definition",
    "modifier_definition",
    "fallback_receive_definition",
];

const COMPARISONS: &[&str] = &["==", "!=", "<", ">", "<=", ">="];

pub(crate) fn check(file: &FileRecord, source: &str) -> Vec<Hit> {
    if is_test_path(&file.path) {
        return Vec::new();
    }
    let Some(tree) = parse(source, solidity_language()) else {
        return Vec::new();
    };
    let root = tree.root_node();
    let functions = functions(root, source);
    let economic_vars = economic_state_variables(root, source);
    let mut hits = Vec::new();
    for function in &functions {
        compact_signatures(function.body, source, &mut hits);
        ecrecover_without_s_check(function.body, source, &mut hits);
        calldata_suffix(function.body, source, &mut hits);
        parallel_arrays(function, &functions, source, &mut hits);
        unbounded_economic_setter(function, &economic_vars, source, &mut hits);
        divide_before_multiply(function.body, source, &mut hits);
        msg_value_in_loop(function, source, &mut hits);
    }
    hits
}

/// One function, modifier, constructor, fallback or receive with a body.
struct Function<'t> {
    name: String,
    /// True for `function` definitions only, not constructors, modifiers,
    /// fallbacks or receives.
    is_function: bool,
    /// Public, external or an implicit entry point; internal and private
    /// functions are only reached through a caller.
    entry_point: bool,
    /// Parameter names in order; `None` for an unnamed parameter.
    parameters: Vec<Option<String>>,
    /// Parameters declared with an array type (`T[]`, `T[n]`).
    arrays: BTreeSet<String>,
    body: Node<'t>,
}

fn functions<'t>(root: Node<'t>, source: &str) -> Vec<Function<'t>> {
    let mut out = Vec::new();
    walk(root, |node, _| {
        if !FUNCTION_KINDS.contains(&node.kind()) {
            return true;
        }
        let Some(body) = node.child_by_field_name("body") else {
            return false;
        };
        let mut parameters = Vec::new();
        let mut arrays = BTreeSet::new();
        let mut entry_point = node.kind() != "function_definition";
        let mut saw_visibility = false;
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            match child.kind() {
                "parameter" => {
                    let name = child
                        .child_by_field_name("name")
                        .map(|name| text(name, source).to_string());
                    let array = child
                        .child_by_field_name("type")
                        .is_some_and(|kind| text(kind, source).trim_end().ends_with(']'));
                    if let (true, Some(name)) = (array, &name) {
                        arrays.insert(name.clone());
                    }
                    parameters.push(name);
                }
                "visibility" => {
                    saw_visibility = true;
                    entry_point |= matches!(text(child, source).trim(), "public" | "external");
                }
                _ => {}
            }
        }
        // Without a visibility keyword (Solidity before 0.5) a function is public.
        entry_point |= !saw_visibility;
        out.push(Function {
            name: node
                .child_by_field_name("name")
                .map(|name| text(name, source).to_string())
                .unwrap_or_default(),
            is_function: node.kind() == "function_definition",
            entry_point,
            parameters,
            arrays,
            body,
        });
        // Functions do not nest in Solidity.
        false
    });
    out
}

/// Solidity test, mock and script code, which the security rules skip.
pub(crate) fn is_test_path(path: &str) -> bool {
    path.split('/').any(|segment| {
        matches!(
            segment,
            "test" | "tests" | "mocks" | "mock" | "script" | "scripts"
        )
    }) || path.ends_with(".t.sol")
        || path.ends_with(".s.sol")
}

/// Strip the `expression` wrappers the Solidity grammar puts around values.
fn unwrap(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "expression" && node.named_child_count() == 1 {
        match node.named_child(0) {
            Some(child) => node = child,
            None => break,
        }
    }
    node
}

fn operator<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    node.child_by_field_name("operator")
        .map(|op| text(op, source))
        .unwrap_or_default()
}

/// `X.length` -> `X` when X is an identifier or a member such as `p.items`.
fn length_of<'a>(node: Node<'_>, source: &'a str) -> Option<&'a str> {
    let node = unwrap(node);
    if node.kind() != "member_expression" {
        return None;
    }
    let property = node.child_by_field_name("property")?;
    if text(property, source) != "length" {
        return None;
    }
    let object = unwrap(node.child_by_field_name("object")?);
    matches!(object.kind(), "identifier" | "member_expression").then(|| text(object, source))
}

/// `X.length == 64` where X is named like a signature.
fn compact_signatures(body: Node<'_>, source: &str, hits: &mut Vec<Hit>) {
    walk(body, |node, _| {
        if node.kind() != "binary_expression" || operator(node, source) != "==" {
            return true;
        }
        let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return true;
        };
        let (array, number) = match (length_of(left, source), length_of(right, source)) {
            (Some(array), None) => (array, unwrap(right)),
            (None, Some(array)) => (array, unwrap(left)),
            _ => return true,
        };
        let signature_name = words(array)
            .iter()
            .any(|word| word == "sig" || word.starts_with("signature"));
        if !signature_name
            || number.kind() != "number_literal"
            || text(number, source).trim() != "64"
        {
            return true;
        }
        hits.push(Hit {
            rule_id: SIG,
            severity: Severity::Medium,
            confidence: Confidence::Likely,
            message: format!(
                "`{array}` is accepted as a 64-byte compact (EIP-2098) signature, so the same signature also has a 65-byte encoding. Anything that treats signature bytes as unique, such as a mapping of used signatures, can be replayed with the other encoding. Accept one encoding, and key replay protection on a nonce or the signed hash."
            ),
            range: range_of(node),
            snippet: snippet(node, source),
            key: format!("compact-signature: {array}"),
            properties: properties([("pattern", "compact-signature".to_string())]),
        });
        false
    });
}

/// `ecrecover(...)` in a function that never bounds `s` by secp256k1n / 2.
/// A function that also consumes a nonce is skipped: the second encoding
/// cannot be replayed there, so the malleability does no harm.
fn ecrecover_without_s_check(body: Node<'_>, source: &str, hits: &mut Vec<Hit>) {
    let body_text = text(body, source).to_ascii_lowercase();
    let bounded = body_text.contains(HALF_ORDER) || {
        let mut named = false;
        walk(body, |node, _| {
            if node.kind() == "identifier" {
                let parts = words(text(node, source));
                if parts
                    .iter()
                    .any(|word| matches!(word.as_str(), "half" | "malleable" | "nonce" | "nonces"))
                {
                    named = true;
                }
            }
            !named
        });
        named
    };
    if bounded {
        return;
    }
    walk(body, |node, _| {
        if node.kind() != "call_expression" {
            return true;
        }
        let callee = node
            .child_by_field_name("function")
            .map(|callee| text(callee, source).trim())
            .unwrap_or_default();
        if callee != "ecrecover" {
            return true;
        }
        hits.push(Hit {
            rule_id: SIG,
            severity: Severity::Low,
            confidence: Confidence::Candidate,
            message: "`ecrecover` is called without rejecting an `s` above secp256k1n / 2 in this function, so a second signature (r, n - s, flipped v) recovers the same signer. Reject high-s values before recovering, or use a maintained ECDSA library, unless every caller already checks.".to_string(),
            range: range_of(node),
            snippet: snippet(node, source),
            key: "high-s: ecrecover".to_string(),
            properties: properties([("pattern", "high-s".to_string())]),
        });
        false
    });
}

fn yul_builtin<'a>(node: Node<'_>, source: &'a str) -> &'a str {
    node.child_by_field_name("function")
        .map(|function| text(function, source))
        .unwrap_or_default()
}

/// Yul `calldataload(sub(calldatasize(), N))` with no length guard in the function.
fn calldata_suffix(body: Node<'_>, source: &str, hits: &mut Vec<Hit>) {
    let mut reads = Vec::new();
    walk(body, |node, _| {
        if node.kind() == "yul_function_call" && yul_builtin(node, source) == "calldataload" {
            let mut suffix = false;
            walk(node, |inner, _| {
                if inner.kind() == "yul_function_call" && yul_builtin(inner, source) == "sub" {
                    let mut cursor = inner.walk();
                    let mut arguments = inner.named_children(&mut cursor).skip(1);
                    if arguments.next().is_some_and(|first| {
                        first.kind() == "yul_function_call"
                            && yul_builtin(first, source) == "calldatasize"
                    }) {
                        suffix = true;
                    }
                }
                !suffix
            });
            if suffix {
                reads.push(node);
                return false;
            }
        }
        true
    });
    if reads.is_empty() || calldata_length_guarded(body, source) {
        return;
    }
    for node in reads {
        hits.push(Hit {
            rule_id: CALLDATA,
            severity: Severity::High,
            confidence: Confidence::Likely,
            message: "`sub(calldatasize(), N)` wraps around when the call carries fewer than N bytes, and `calldataload` past the end reads zeros, so the appended value (usually the sender) decodes as zero. Check `msg.data.length >= N` before reading the suffix, and fall back to `msg.sender` otherwise.".to_string(),
            range: range_of(node),
            snippet: snippet(node, source),
            key: format!("calldata-suffix: {}", snippet(node, source)),
            properties: properties([("pattern", "calldata-suffix".to_string())]),
        });
    }
}

/// Does the function compare the calldata length (directly or through a local)?
fn calldata_length_guarded(body: Node<'_>, source: &str) -> bool {
    let mentions_length = |snippet_text: &str| {
        snippet_text.contains("msg.data.length") || snippet_text.contains("calldatasize()")
    };
    let mut aliases = BTreeSet::new();
    walk(body, |node, _| {
        if node.kind() == "variable_declaration_statement" {
            let value = node
                .child_by_field_name("value")
                .map(|value| text(value, source))
                .unwrap_or_default();
            if mentions_length(value) {
                walk(node, |child, _| {
                    if child.kind() == "variable_declaration" {
                        if let Some(name) = child.child_by_field_name("name") {
                            aliases.insert(text(name, source).to_string());
                        }
                        return false;
                    }
                    true
                });
            }
        }
        true
    });
    let mut guarded = false;
    walk(body, |node, _| {
        match node.kind() {
            "binary_expression" if COMPARISONS[2..].contains(&operator(node, source)) => {
                let expression = text(node, source);
                let mut names = Vec::new();
                walk(node, |child, _| {
                    if child.kind() == "identifier" {
                        names.push(text(child, source));
                    }
                    true
                });
                if mentions_length(expression) || names.iter().any(|name| aliases.contains(*name)) {
                    guarded = true;
                }
            }
            "yul_function_call"
                if matches!(yul_builtin(node, source), "lt" | "gt" | "slt" | "sgt")
                    && text(node, source).contains("calldatasize") =>
            {
                guarded = true;
            }
            _ => {}
        }
        !guarded
    });
    guarded
}

/// Loops bounded by one array parameter that read another by the same index,
/// when nothing ties the two lengths together: no comparison in the function,
/// no hash over both (which binds them to a stored commitment such as a
/// proposal ID), and, for an internal function, the same at every call site
/// in the file. Internal functions with no caller in the file are not
/// reported, because their callers cannot be seen.
fn parallel_arrays(
    function: &Function<'_>,
    all: &[Function<'_>],
    source: &str,
    hits: &mut Vec<Hit>,
) {
    if function.arrays.len() < 2 {
        return;
    }
    let aliases = length_aliases(function.body, source);
    walk(function.body, |node, _| {
        if node.kind() != "for_statement" {
            return true;
        }
        let Some((index, bound)) = loop_bound(node, source, &aliases) else {
            return true;
        };
        if !function.arrays.contains(&bound) {
            return true;
        }
        let Some(loop_body) = node.child_by_field_name("body") else {
            return true;
        };
        let mut read: BTreeSet<String> = BTreeSet::new();
        walk(loop_body, |child, _| {
            if child.kind() != "array_access" || is_assignment_target(child) {
                return true;
            }
            let (Some(base), Some(position)) = (
                child.child_by_field_name("base"),
                child.child_by_field_name("index"),
            ) else {
                return true;
            };
            let base = unwrap(base);
            let name = text(base, source);
            if base.kind() == "identifier"
                && name != bound
                && function.arrays.contains(name)
                && text(unwrap(position), source).trim() == index
            {
                read.insert(name.to_string());
            }
            true
        });
        for other in read {
            if lengths_tied(function.body, &bound, &other, source)
                || (!function.entry_point && callers_tie(function, all, &bound, &other, source))
            {
                continue;
            }
            hits.push(Hit {
                rule_id: ARRAYS,
                severity: Severity::Medium,
                confidence: Confidence::Candidate,
                message: format!(
                    "This loop runs to `{bound}.length` and reads `{other}[{index}]`, but nothing checks that `{other}` has the same length. Extra `{other}` entries are silently ignored and a shorter `{other}` reverts. Require `{bound}.length == {other}.length` where the arrays come in."
                ),
                range: range_of(node.child_by_field_name("condition").unwrap_or(node)),
                snippet: format!("{} ... {other}[{index}]", condition_snippet(node, source)),
                key: format!("parallel-arrays: {bound} {other}"),
                properties: properties([
                    ("bound_array", bound.clone()),
                    ("other_array", other),
                ]),
            });
        }
        true
    });
}

/// Locals holding an array's length: `uint256 n = a.length;` -> n: a.
fn length_aliases(body: Node<'_>, source: &str) -> BTreeMap<String, String> {
    let mut aliases = BTreeMap::new();
    walk(body, |node, _| {
        if node.kind() == "variable_declaration_statement" {
            let array = node
                .child_by_field_name("value")
                .and_then(|value| length_of(value, source));
            let mut name = None;
            walk(node, |child, _| {
                if child.kind() == "variable_declaration" {
                    name = child
                        .child_by_field_name("name")
                        .map(|name| text(name, source).to_string());
                    return false;
                }
                true
            });
            if let (Some(array), Some(name)) = (array, name) {
                aliases.insert(name, array.to_string());
            }
        }
        true
    });
    aliases
}

fn length_target(
    node: Node<'_>,
    source: &str,
    aliases: &BTreeMap<String, String>,
) -> Option<String> {
    if let Some(array) = length_of(node, source) {
        return Some(array.to_string());
    }
    let node = unwrap(node);
    (node.kind() == "identifier")
        .then(|| aliases.get(text(node, source)).cloned())
        .flatten()
}

/// Does `body` compare the lengths of `a` and `b`, hash both together, or
/// pass both to the parent (`super.`) implementation?
fn lengths_tied(body: Node<'_>, a: &str, b: &str, source: &str) -> bool {
    let aliases = length_aliases(body, source);
    let mut tied = false;
    walk(body, |node, _| {
        match node.kind() {
            "binary_expression" if COMPARISONS.contains(&operator(node, source)) => {
                let sides: Vec<Option<String>> = ["left", "right"]
                    .iter()
                    .map(|field| {
                        node.child_by_field_name(field)
                            .and_then(|side| length_target(side, source, &aliases))
                    })
                    .collect();
                if let [Some(left), Some(right)] = sides.as_slice() {
                    tied |= (left == a && right == b) || (left == b && right == a);
                }
            }
            "call_expression" => {
                // A hash over both binds them to a stored commitment; a call to
                // the parent implementation hands both to code that validates them.
                let binds = node.child_by_field_name("function").is_some_and(|callee| {
                    let callee = text(callee, source);
                    callee.starts_with("super.")
                        || words(callee).iter().any(|word| word.starts_with("hash"))
                });
                if binds {
                    let arguments = call_arguments(node, source);
                    tied |= arguments.iter().any(|argument| argument == a)
                        && arguments.iter().any(|argument| argument == b);
                }
            }
            _ => {}
        }
        !tied
    });
    tied
}

fn call_arguments(call: Node<'_>, source: &str) -> Vec<String> {
    let mut cursor = call.walk();
    call.children(&mut cursor)
        .filter(|child| child.kind() == "call_argument")
        .map(|argument| text(argument, source).trim().to_string())
        .collect()
}

/// Every call of `function` in the file ties the two arguments' lengths, and
/// calls in other files are out of sight, so no call here counts as tied.
fn callers_tie(
    function: &Function<'_>,
    all: &[Function<'_>],
    bound: &str,
    other: &str,
    source: &str,
) -> bool {
    let position = |name: &str| {
        function
            .parameters
            .iter()
            .position(|parameter| parameter.as_deref() == Some(name))
    };
    let (Some(bound_at), Some(other_at)) = (position(bound), position(other)) else {
        return true;
    };
    for caller in all {
        let mut untied = false;
        walk(caller.body, |node, _| {
            if node.kind() != "call_expression" {
                return true;
            }
            let calls_it = node
                .child_by_field_name("function")
                .map(unwrap)
                .is_some_and(|callee| {
                    callee.kind() == "identifier" && text(callee, source) == function.name
                });
            if calls_it {
                let arguments = call_arguments(node, source);
                if arguments.len() == function.parameters.len()
                    && !lengths_tied(
                        caller.body,
                        &arguments[bound_at],
                        &arguments[other_at],
                        source,
                    )
                {
                    untied = true;
                }
            }
            !untied
        });
        if untied {
            return false;
        }
    }
    true
}

fn condition_snippet(node: Node<'_>, source: &str) -> String {
    node.child_by_field_name("condition")
        .map(|condition| snippet(condition, source))
        .unwrap_or_default()
        .trim_end_matches(';')
        .to_string()
}

/// `for (...; i < a.length; ...)` -> (`i`, `a`).
fn loop_bound(
    node: Node<'_>,
    source: &str,
    aliases: &BTreeMap<String, String>,
) -> Option<(String, String)> {
    let condition = node.child_by_field_name("condition")?;
    let mut found = None;
    walk(condition, |child, _| {
        if child.kind() == "binary_expression" && operator(child, source) == "<" {
            if let (Some(left), Some(right)) = (
                child.child_by_field_name("left").map(unwrap),
                child.child_by_field_name("right"),
            ) {
                if left.kind() == "identifier" {
                    if let Some(array) = length_target(right, source, aliases) {
                        found = Some((text(left, source).to_string(), array));
                    }
                }
            }
            return false;
        }
        found.is_none()
    });
    found
}

fn is_assignment_target(node: Node<'_>) -> bool {
    let mut current = node;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "expression" => current = parent,
            "assignment_expression" | "augmented_assignment_expression" => {
                return parent
                    .child_by_field_name("left")
                    .is_some_and(|left| left.id() == current.id());
            }
            _ => return false,
        }
    }
    false
}

/// Numeric state variables whose names describe economic parameters.
fn economic_state_variables(root: Node<'_>, source: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    walk(root, |node, _| {
        if node.kind() != "state_variable_declaration" {
            return true;
        }
        let numeric = node.child_by_field_name("type").is_some_and(|kind| {
            let kind = text(kind, source).trim();
            kind.starts_with("uint") || kind.starts_with("int")
        });
        let name = node
            .child_by_field_name("name")
            .map(|name| text(name, source));
        if numeric && name.is_some_and(is_economic_name) {
            if let Some(name) = name {
                names.insert(name.to_string());
            }
        }
        true
    });
    names
}

fn is_economic_name(name: &str) -> bool {
    words(name).iter().any(|word| {
        matches!(
            word.as_str(),
            "fee"
                | "fees"
                | "rate"
                | "rates"
                | "ratio"
                | "ratios"
                | "bps"
                | "percent"
                | "percentage"
                | "threshold"
                | "thresholds"
                | "quorum"
                | "quorums"
        )
    })
}

fn strip_parens(mut node: Node<'_>) -> Node<'_> {
    loop {
        node = unwrap(node);
        if node.kind() != "parenthesized_expression" {
            return node;
        }
        match node.named_child(0) {
            Some(inner) => node = inner,
            None => return node,
        }
    }
}

fn unbounded_economic_setter(
    function: &Function<'_>,
    economic_vars: &BTreeSet<String>,
    source: &str,
    hits: &mut Vec<Hit>,
) {
    if !function.is_function || !function.entry_point || economic_vars.is_empty() {
        return;
    }
    let mut local_names = BTreeSet::new();
    walk(function.body, |node, _| {
        if node.kind() == "variable_declaration" {
            if let Some(name) = node.child_by_field_name("name") {
                local_names.insert(text(name, source).to_string());
            }
            return false;
        }
        true
    });
    let mut assignments = Vec::new();
    walk(function.body, |node, _| {
        if !matches!(
            node.kind(),
            "assignment_expression" | "augmented_assignment_expression"
        ) {
            return true;
        }
        let Some(left) = node.child_by_field_name("left").map(strip_parens) else {
            return true;
        };
        if left.kind() != "identifier" {
            return true;
        }
        let name = text(left, source);
        if !economic_vars.contains(name) || local_names.contains(name) {
            return true;
        }
        if node
            .child_by_field_name("right")
            .is_some_and(|right| is_literal_expression(right))
        {
            return true;
        }
        assignments.push((node, name.to_string()));
        true
    });
    for (node, name) in assignments {
        let mut targets = BTreeSet::new();
        targets.insert(name.clone());
        if let Some(right) = node.child_by_field_name("right") {
            walk(right, |child, _| {
                if child.kind() == "identifier" {
                    targets.insert(text(child, source).to_string());
                }
                true
            });
        }
        if has_bound_check(function.body, &targets, source) {
            continue;
        }
        hits.push(Hit {
            rule_id: ECON,
            severity: Severity::Medium,
            confidence: Confidence::Candidate,
            message: format!(
                "`{name}` is a numeric economic parameter changed by an externally callable function without a bound check in this function. A configuration or governance mistake can set a fee, rate, threshold or quorum to an unintended level. Check the new value against explicit minimum and maximum bounds (and a timelock or governance delay where appropriate)."
            ),
            range: range_of(node),
            snippet: snippet(node, source),
            key: format!("unbounded-economic-setter: {name}"),
            properties: properties([
                ("pattern", "unbounded-economic-setter".to_string()),
                ("parameter", name),
            ]),
        });
    }
}

fn is_literal_expression(node: Node<'_>) -> bool {
    matches!(
        strip_parens(node).kind(),
        "number_literal" | "boolean_literal" | "string_literal" | "hex_string_literal"
    )
}

fn has_bound_check(body: Node<'_>, targets: &BTreeSet<String>, source: &str) -> bool {
    let mut bounded = false;
    walk(body, |node, _| {
        if node.kind() == "binary_expression" && COMPARISONS.contains(&operator(node, source)) {
            let mut names = Vec::new();
            walk(node, |child, _| {
                if child.kind() == "identifier" {
                    names.push(text(child, source));
                }
                true
            });
            if names.iter().any(|name| targets.contains(*name)) {
                bounded = true;
                return false;
            }
        }
        !bounded
    });
    bounded
}

fn divide_before_multiply(body: Node<'_>, source: &str, hits: &mut Vec<Hit>) {
    walk(body, |node, _| {
        if node.kind() != "binary_expression" || operator(node, source) != "*" {
            return true;
        }
        let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return true;
        };
        let division = [left, right]
            .into_iter()
            .map(strip_parens)
            .find(|side| side.kind() == "binary_expression" && operator(*side, source) == "/");
        let Some(_) = division else {
            return true;
        };
        if !has_value_word(node, source) {
            return true;
        }
        let text_snippet = snippet(node, source);
        hits.push(Hit {
            rule_id: DIVMUL,
            severity: Severity::Low,
            confidence: Confidence::Candidate,
            message: "This fee, reward, share or amount expression multiplies a division result, so integer truncation in the division is magnified and can round a value to zero or underpay it. Multiply before dividing where the product fits the type, use fixed-point arithmetic with explicit precision, or document the intended rounding and minimum amount.".to_string(),
            range: range_of(node),
            snippet: text_snippet.clone(),
            key: format!("divide-before-multiply: {text_snippet}"),
            properties: properties([("pattern", "divide-before-multiply".to_string())]),
        });
        true
    });
}

fn has_value_word(node: Node<'_>, source: &str) -> bool {
    let mut found = false;
    walk(node, |child, _| {
        if child.kind() == "identifier"
            && words(text(child, source)).iter().any(|word| {
                matches!(
                    word.as_str(),
                    "amount"
                        | "amounts"
                        | "fee"
                        | "fees"
                        | "reward"
                        | "rewards"
                        | "share"
                        | "shares"
                        | "value"
                        | "values"
                        | "price"
                        | "prices"
                        | "balance"
                        | "balances"
                        | "rate"
                        | "rates"
                        | "bps"
                        | "deposit"
                        | "withdraw"
                        | "payout"
                        | "payouts"
                        | "collateral"
                        | "debt"
                        | "supply"
                        | "token"
                        | "tokens"
                        | "quota"
                        | "allocation"
                        | "allocations"
                )
            })
        {
            found = true;
            return false;
        }
        !found
    });
    found
}

fn msg_value_in_loop(function: &Function<'_>, source: &str, hits: &mut Vec<Hit>) {
    if !function_moves_value(function.body, source) {
        return;
    }
    walk(function.body, |node, _| {
        if !matches!(
            node.kind(),
            "for_statement" | "while_statement" | "do_while_statement"
        ) {
            return true;
        }
        let Some(loop_body) = node.child_by_field_name("body") else {
            return true;
        };
        let mut references = Vec::new();
        walk(loop_body, |child, _| {
            if child.kind() == "member_expression" && is_msg_value(child, source) {
                references.push(child);
                return false;
            }
            true
        });
        for reference in references {
            hits.push(Hit {
                rule_id: VALUE_LOOP,
                severity: Severity::Medium,
                confidence: Confidence::Candidate,
                message: "`msg.value` is read inside a loop in a function that also transfers or credits value. The call's total value is constant, so using it on every iteration can credit or forward more value than was received. Sum the loop amounts once, check them against `msg.value`, and pass the per-iteration amount explicitly."
                    .to_string(),
                range: range_of(reference),
                snippet: snippet(reference, source),
                key: format!("msg-value-in-loop: {}", function.name),
                properties: properties([
                    ("pattern", "msg-value-in-loop".to_string()),
                    ("function", function.name.clone()),
                ]),
            });
        }
        true
    });
}

fn is_msg_value(node: Node<'_>, source: &str) -> bool {
    let object_is_msg = node
        .child_by_field_name("object")
        .map(strip_parens)
        .is_some_and(|object| object.kind() == "identifier" && text(object, source) == "msg");
    let property_is_value = node
        .child_by_field_name("property")
        .is_some_and(|property| text(property, source) == "value");
    object_is_msg && property_is_value
}

fn function_moves_value(body: Node<'_>, source: &str) -> bool {
    let mut moves = false;
    walk(body, |node, _| {
        match node.kind() {
            "call_expression" => {
                let call_text = text(node, source);
                let callee = node
                    .child_by_field_name("function")
                    .map(strip_parens)
                    .map(|callee| text(callee, source))
                    .unwrap_or_default();
                if callee.ends_with(".transfer")
                    || callee.ends_with(".send")
                    || (callee.contains(".call") && call_text.contains("value"))
                    || (call_text.contains(".call{") && call_text.contains("value"))
                {
                    moves = true;
                    return false;
                }
            }
            "assignment_expression" | "augmented_assignment_expression"
                if text(node, source).contains("msg.value") =>
            {
                moves = true;
                return false;
            }
            _ => {}
        }
        !moves
    });
    moves
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(source: &str) -> Vec<Hit> {
        let file = FileRecord {
            file_id: "file:test".to_string(),
            path: "contracts/C.sol".to_string(),
            content_sha256: String::new(),
            size_bytes: 0,
            language: Some("solidity".to_string()),
            generated: None,
            vendored: false,
            parse_status: pcara_semantic::ParseStatus::Parsed,
            parse_errors: Vec::new(),
        };
        check(&file, source)
    }

    fn rules(hits: &[Hit]) -> Vec<(&str, String)> {
        hits.iter()
            .map(|hit| (hit.rule_id, hit.key.clone()))
            .collect()
    }

    #[test]
    fn compact_signature_branch_is_flagged() {
        let hits = run(
            "contract C { function f(bytes memory signature) internal { if (signature.length == 65) {} else if (signature.length == 64) {} } }",
        );
        assert_eq!(
            rules(&hits),
            vec![(SIG, "compact-signature: signature".to_string())]
        );
        let quiet = run(
            "contract C { function f(bytes memory data) internal { if (data.length == 64) {} } }",
        );
        assert!(quiet.is_empty());
    }

    #[test]
    fn ecrecover_needs_an_s_bound() {
        let open = run(
            "contract C { function f(bytes32 h, uint8 v, bytes32 r, bytes32 s) public pure returns (address) { return ecrecover(h, v, r, s); } }",
        );
        assert_eq!(rules(&open), vec![(SIG, "high-s: ecrecover".to_string())]);
        let bounded = run(
            "contract C { function f(bytes32 h, uint8 v, bytes32 r, bytes32 s) public pure returns (address) { if (uint256(s) > 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0) revert(); return ecrecover(h, v, r, s); } }",
        );
        assert!(bounded.is_empty());
        let nonce = run(
            "contract C { function permit(address o, uint8 v, bytes32 r, bytes32 s) public { bytes32 h = keccak256(abi.encode(o, nonces[o]++)); require(ecrecover(h, v, r, s) == o); } }",
        );
        assert!(nonce.is_empty());
    }

    #[test]
    fn calldata_suffix_needs_a_length_check() {
        let open = run(
            "contract C { function s() internal view returns (address sender) { if (true) { assembly { sender := shr(96, calldataload(sub(calldatasize(), 20))) } } } }",
        );
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].rule_id, CALLDATA);
        let guarded = run(
            "contract C { function s() internal view returns (address sender) { uint256 n = msg.data.length; if (n >= 20) { assembly { sender := shr(96, calldataload(sub(calldatasize(), 20))) } } } }",
        );
        assert!(guarded.is_empty());
        let yul_guard = run(
            "contract C { function s() internal view returns (address sender) { assembly { if iszero(lt(calldatasize(), 20)) { sender := shr(96, calldataload(sub(calldatasize(), 20))) } } } }",
        );
        assert!(yul_guard.is_empty());
    }

    #[test]
    fn parallel_arrays_need_a_length_comparison() {
        const ENCODE: &str = "function e(string[] memory signatures, bytes[] memory calldatas) private pure returns (bytes[] memory out) { out = new bytes[](calldatas.length); for (uint256 i = 0; i < signatures.length; ++i) { out[i] = bytes(signatures[i]).length == 0 ? calldatas[i] : calldatas[i]; } }";
        // A public caller passes its arrays straight through.
        let open = run(&format!(
            "contract C {{ {ENCODE} function propose(string[] memory signatures, bytes[] memory calldatas) public {{ e(signatures, calldatas); }} }}"
        ));
        assert_eq!(
            rules(&open),
            vec![(ARRAYS, "parallel-arrays: signatures calldatas".to_string())]
        );
        // The caller compares the lengths first.
        let checked_caller = run(&format!(
            "contract C {{ {ENCODE} function propose(string[] memory s, bytes[] memory c) public {{ require(s.length == c.length); e(s, c); }} }}"
        ));
        assert!(checked_caller.is_empty());
        // The caller binds both arrays to a stored hash.
        let hashed = run(&format!(
            "contract C {{ {ENCODE} function run(string[] memory s, bytes[] memory c) public {{ uint256 id = hashProposal(s, c); require(done[id]); e(s, c); }} }}"
        ));
        assert!(hashed.is_empty());
        // No caller in this file: the callers cannot be seen.
        assert!(run(&format!("contract C {{ {ENCODE} }}")).is_empty());
        // Public functions are checked on their own.
        let public = run(
            "contract C { function batch(address[] calldata to, uint256[] calldata amounts) external { for (uint256 i = 0; i < to.length; ++i) { pay(to[i], amounts[i]); } } }",
        );
        assert_eq!(
            rules(&public),
            vec![(ARRAYS, "parallel-arrays: to amounts".to_string())]
        );
        let checked = run(
            "contract C { function batch(address[] calldata to, uint256[] calldata amounts) external { require(to.length == amounts.length); for (uint256 i = 0; i < to.length; ++i) { pay(to[i], amounts[i]); } } }",
        );
        assert!(checked.is_empty());
        let parent = run(
            "contract C is B { function propose(address[] memory targets, bytes[] memory calldatas) public override { super.propose(targets, calldatas); for (uint256 i = 0; i < targets.length; ++i) { calldatas[i]; } } }",
        );
        assert!(parent.is_empty());
        let aliased = run(
            "contract C { function batch(uint256[] memory ids, uint256[] memory amounts) public { uint256 n = ids.length; if (n != amounts.length) revert(); for (uint256 i = 0; i < n; ++i) { amounts[i]; } } }",
        );
        assert!(aliased.is_empty());
        // The fixed code bounds the loop by a local array, not a parameter.
        let local_bound = run(
            "contract C { function e(string[] memory signatures, bytes[] memory calldatas) public pure returns (bytes[] memory full) { full = new bytes[](calldatas.length); for (uint256 i = 0; i < full.length; ++i) { full[i] = calldatas[i]; signatures[i]; } } }",
        );
        assert!(local_bound.is_empty());
    }

    #[test]
    fn unbounded_economic_setters_are_flagged() {
        let open = run(
            "contract C { uint256 public feeBps; function setFee(uint256 newFee) external { feeBps = newFee; } }",
        );
        assert_eq!(
            rules(&open),
            vec![(ECON, "unbounded-economic-setter: feeBps".to_string())]
        );
        let owner_only = run(
            "contract C { uint256 public feeBps; modifier onlyOwner() { _; } function setFee(uint256 newFee) external onlyOwner { feeBps = newFee; } }",
        );
        assert_eq!(owner_only.len(), 1);
        let require_bound = run(
            "contract C { uint256 public feeBps; function setFee(uint256 newFee) external { require(newFee <= 1000); feeBps = newFee; } }",
        );
        assert!(require_bound.is_empty());
        let revert_bound = run(
            "contract C { uint256 public feeBps; function setFee(uint256 newFee) external { if (newFee > 1000) revert(); feeBps = newFee; } }",
        );
        assert!(revert_bound.is_empty());
        let internal = run(
            "contract C { uint256 public feeBps; function setFee(uint256 newFee) internal { feeBps = newFee; } }",
        );
        assert!(internal.is_empty());
        let constructor = run(
            "contract C { uint256 public feeBps; constructor(uint256 newFee) { feeBps = newFee; } }",
        );
        assert!(constructor.is_empty());
        let literal = run(
            "contract C { uint256 public feeBps; function reset() external { feeBps = 100; } }",
        );
        assert!(literal.is_empty());
        let non_numeric = run(
            "contract C { address public feeRecipient; function setFee(address recipient) external { feeRecipient = recipient; } }",
        );
        assert!(non_numeric.is_empty());
        let unrelated = run(
            "contract C { uint256 public counter; function setCounter(uint256 value) external { counter = value; } }",
        );
        assert!(unrelated.is_empty());
        let threshold = run(
            "contract C { uint256 public quorumPercent; function setQuorum(uint256 q) public { quorumPercent += q; } }",
        );
        assert_eq!(threshold.len(), 1);
        let local = run(
            "contract C { uint256 public feeBps; function f() external pure { uint256 feeBps = 1; feeBps = 2; } }",
        );
        assert!(local.is_empty());
    }

    #[test]
    fn divide_before_multiply_value_arithmetic_is_flagged() {
        let open = run(
            "contract C { function fee(uint256 amount, uint256 feeBps) external pure returns (uint256) { return amount / 10_000 * feeBps; } }",
        );
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].rule_id, DIVMUL);
        assert_eq!(
            open[0].key,
            "divide-before-multiply: amount / 10_000 * feeBps"
        );
        let parenthesized = run(
            "contract C { function payout(uint256 amount, uint256 total) external pure returns (uint256) { return (amount / total) * 100; } }",
        );
        assert_eq!(parenthesized.len(), 1);
        let safe = run(
            "contract C { function fee(uint256 amount, uint256 feeBps) external pure returns (uint256) { return (amount * feeBps) / 10_000; } }",
        );
        assert!(safe.is_empty());
        let unrelated = run(
            "contract C { function ratio(uint256 x, uint256 y, uint256 z) external pure returns (uint256) { return x / y * z; } }",
        );
        assert!(unrelated.is_empty());
        let plain_division = run(
            "contract C { function fee(uint256 amount, uint256 total) external pure returns (uint256) { return amount / total; } }",
        );
        assert!(plain_division.is_empty());
    }

    #[test]
    fn msg_value_in_loop_is_flagged() {
        let open = run(
            "contract C { function airdrop(address[] calldata to) external payable { for (uint256 i = 0; i < to.length; i++) { payable(to[i]).transfer(msg.value); } } }",
        );
        assert_eq!(
            rules(&open),
            vec![(VALUE_LOOP, "msg-value-in-loop: airdrop".to_string())]
        );
        let while_loop = run(
            "contract C { function airdrop(address[] calldata to) external payable { uint256 i; while (i < to.length) { payable(to[i]).transfer(msg.value); i++; } } }",
        );
        assert_eq!(while_loop.len(), 1);
        let do_loop = run(
            "contract C { function airdrop(address to) external payable { uint256 i; do { payable(to).transfer(msg.value); i++; } while (i < 1); } }",
        );
        assert_eq!(do_loop.len(), 1);
        let credit = run(
            "contract C { mapping(address => uint256) public balance; function deposit(uint256 n) external payable { for (uint256 i = 0; i < n; i++) { balance[msg.sender] += msg.value; } } }",
        );
        assert_eq!(credit.len(), 1);
        let check_only = run(
            "contract C { function loop(uint256 n) external payable { for (uint256 i = 0; i < n; i++) { if (msg.value == 0) revert(); } } }",
        );
        assert!(check_only.is_empty());
        let outside = run(
            "contract C { function send() external payable { uint256 value = msg.value; payable(msg.sender).transfer(msg.value); } }",
        );
        assert!(outside.is_empty());
        let no_value = run(
            "contract C { function airdrop(address[] calldata to, uint256 amount) external { for (uint256 i = 0; i < to.length; i++) { payable(to[i]).transfer(amount); } } }",
        );
        assert!(no_value.is_empty());
    }

    #[test]
    fn test_and_mock_paths_are_skipped() {
        for path in [
            "test/C.t.sol",
            "contracts/mocks/C.sol",
            "src/C.t.sol",
            "script/Deploy.s.sol",
        ] {
            assert!(is_test_path(path), "{path}");
        }
        assert!(!is_test_path("contracts/token/ERC20.sol"));
    }
}
