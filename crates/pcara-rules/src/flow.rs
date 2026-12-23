//! Data flow within one Rust crate (and its workspace's callers), and the
//! first rule that uses it.
//!
//! The analysis is deliberately small. Inside a function it follows a
//! parameter through `let` bindings and `for` loops to the calls it reaches.
//! Across the crate it indexes every function by name, so a call to
//! `self.reject_unverified(..)` counts as verification when that function,
//! or one it calls (up to [`MAX_DEPTH`] calls deep), calls something named
//! verify, validate or similar. Calls are resolved by name only: traits,
//! generics, macros and other crates are not followed.
//!
//! `RUST-UNVERIFIED-001` uses it: a public function that takes signed data
//! (a transaction, block, header, attestation and similar) and stores it in
//! its own state before any verification call on the path.

use std::collections::{BTreeMap, BTreeSet};

use pcara_semantic::{FileRecord, Snapshot};
use tree_sitter::Node;

use crate::syntax::{parse, range_of, rust_language, snippet, text, walk, words};
use crate::{properties, Confidence, Hit, Severity};

pub(crate) const UNVERIFIED: &str = "RUST-UNVERIFIED-001";

/// How many calls deep a verification call is looked for.
pub(crate) const MAX_DEPTH: usize = 3;

/// Callee-name words that mark verification.
const VERIFY_WORDS: &[&str] = &[
    "verify",
    "verified",
    "verifies",
    "validate",
    "validated",
    "validation",
    "authenticate",
    "authenticated",
    "check",
    "checked",
    "checks",
    "reject",
    "sanitize",
];

/// Type words for data that carries signatures or proofs from outside.
const SIGNED_TYPE_WORDS: &[&str] = &[
    "transaction",
    "transactions",
    "tx",
    "txs",
    "block",
    "blocks",
    "header",
    "headers",
    "attestation",
    "attestations",
    "blob",
    "blobs",
    "sidecar",
    "sidecars",
    "psbt",
    "vote",
    "votes",
    "proof",
    "proofs",
    "envelope",
    "update",
];

/// Type words that say the value was already verified.
const VERIFIED_TYPE_WORDS: &[&str] = &[
    "verified",
    "validated",
    "checked",
    "valid",
    "trusted",
    "semantically",
    "contextually",
];

/// Type words for database transactions, which share the word "transaction".
const DATABASE_WORDS: &[&str] = &[
    "sqlite", "rusqlite", "db", "database", "sql", "mdbx", "rocksdb", "txn", "sled", "redb",
];

/// Transaction parts that carry no signature.
const UNSIGNED_TYPES: &[&str] = &["TxOut", "TxOutput", "OutPoint"];

/// Method words that keep data in the receiver's state.
const STORE_WORDS: &[&str] = &[
    "insert", "apply", "commit", "push", "merge", "add", "queue", "save", "persist", "put",
    "write", "accept", "import", "extend",
];

/// Method words for arithmetic, not storage (`saturating_add`).
const ARITHMETIC_WORDS: &[&str] = &["saturating", "wrapping", "overflowing", "checked"];

/// The names one function calls, in source order.
struct FunctionInfo {
    calls: Vec<String>,
}

/// Every function in a crate, by its simple name.
struct CrateIndex {
    functions: BTreeMap<String, Vec<FunctionInfo>>,
    /// For each called name, one entry per call site in the crate: whether
    /// the caller had already passed one of the same values to a
    /// verification call.
    call_sites: BTreeMap<String, Vec<bool>>,
}

impl CrateIndex {
    /// Does `name` verify, itself or through calls up to `depth` deep?
    fn verifies(&self, name: &str, depth: usize, seen: &mut BTreeSet<String>) -> bool {
        if is_verify_name(name) {
            return true;
        }
        if depth == 0 || !seen.insert(name.to_string()) {
            return false;
        }
        self.functions.get(name).is_some_and(|infos| {
            infos.iter().any(|info| {
                info.calls
                    .iter()
                    .any(|callee| self.verifies(callee, depth - 1, seen))
            })
        })
    }
}

fn is_verify_name(name: &str) -> bool {
    words(name)
        .iter()
        .any(|word| VERIFY_WORDS.contains(&word.as_str()))
}

/// The simple name a call expression calls: `f`, `x.f`, `a::b::f`.
pub(crate) fn callee_name<'a>(call: Node<'_>, source: &'a str) -> Option<&'a str> {
    let function = call.child_by_field_name("function")?;
    match function.kind() {
        "identifier" => Some(text(function, source)),
        "field_expression" => function
            .child_by_field_name("field")
            .map(|field| text(field, source)),
        "scoped_identifier" => function
            .child_by_field_name("name")
            .map(|name| text(name, source)),
        "generic_function" => {
            function
                .child_by_field_name("function")
                .and_then(|inner| match inner.kind() {
                    "identifier" => Some(text(inner, source)),
                    "field_expression" => inner
                        .child_by_field_name("field")
                        .map(|field| text(field, source)),
                    "scoped_identifier" => inner
                        .child_by_field_name("name")
                        .map(|name| text(name, source)),
                    _ => None,
                })
        }
        _ => None,
    }
}

/// Rust sources of one crate, grouped for the cross-file pass.
pub(crate) struct CrateSources<'s> {
    pub files: Vec<(&'s FileRecord, &'s str)>,
}

/// Group checked Rust files by the Cargo package whose root contains them.
fn group_by_crate<'s>(
    snapshot: &Snapshot,
    files: &[(&'s FileRecord, &'s str)],
) -> Vec<(String, CrateSources<'s>)> {
    let roots: Vec<String> = snapshot
        .packages
        .iter()
        .filter(|package| package.ecosystem == "cargo")
        .map(|package| package.root.clone())
        .collect();
    let mut groups: BTreeMap<String, Vec<(&FileRecord, &str)>> = BTreeMap::new();
    for (file, source) in files {
        let root = roots
            .iter()
            .filter(|root| {
                root.as_str() == "." || file.path.starts_with(&format!("{}/", root.as_str()))
            })
            .max_by_key(|root| if root.as_str() == "." { 0 } else { root.len() })
            .cloned()
            .unwrap_or_else(|| ".".to_string());
        groups.entry(root).or_default().push((*file, *source));
    }
    groups
        .into_iter()
        .map(|(root, files)| (root, CrateSources { files }))
        .collect()
}

fn parse_all(sources: &CrateSources<'_>) -> Vec<Option<tree_sitter::Tree>> {
    sources
        .files
        .iter()
        .map(|(_, source)| parse(source, rust_language()))
        .collect()
}

/// Index every function in `sources` by simple name with the names it calls.
fn index_functions(
    sources: &CrateSources<'_>,
    trees: &[Option<tree_sitter::Tree>],
    functions: &mut BTreeMap<String, Vec<FunctionInfo>>,
) {
    for (file, tree) in trees.iter().enumerate() {
        let Some(tree) = tree else { continue };
        let source = sources.files[file].1;
        walk(tree.root_node(), |node, _| {
            if node.kind() == "function_item" {
                if let (Some(name), Some(body)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("body"),
                ) {
                    let mut calls = Vec::new();
                    walk(body, |child, _| {
                        if child.kind() == "call_expression" {
                            if let Some(callee) = callee_name(child, source) {
                                calls.push(callee.to_string());
                            }
                        }
                        true
                    });
                    functions
                        .entry(text(name, source).to_string())
                        .or_default()
                        .push(FunctionInfo { calls });
                }
            }
            true
        });
    }
}

/// Every call site in `sources`, and whether the caller had already passed
/// one of the same values to a verification call (judged by `index`).
fn collect_call_sites(
    sources: &CrateSources<'_>,
    trees: &[Option<tree_sitter::Tree>],
    index: &CrateIndex,
    call_sites: &mut BTreeMap<String, Vec<bool>>,
) {
    for (file, tree) in trees.iter().enumerate() {
        let Some(tree) = tree else { continue };
        let source = sources.files[file].1;
        walk(tree.root_node(), |node, _| {
            if node.kind() != "function_item" {
                return true;
            }
            if let Some(body) = node.child_by_field_name("body") {
                // Names a verification call has looked at so far in this caller.
                let mut verified_names: BTreeSet<String> = BTreeSet::new();
                walk(body, |child, _| {
                    // `let checked = verify(x)?;` makes `checked` verified too.
                    if child.kind() == "let_declaration" {
                        if let (Some(pattern), Some(value)) = (
                            child.child_by_field_name("pattern"),
                            child.child_by_field_name("value"),
                        ) {
                            let mut verifies = false;
                            walk(value, |part, _| {
                                if part.kind() == "closure_expression" {
                                    return false;
                                }
                                if part.kind() == "call_expression" {
                                    if let Some(callee) = callee_name(part, source) {
                                        verifies |=
                                            index.verifies(callee, MAX_DEPTH, &mut BTreeSet::new());
                                    }
                                }
                                !verifies
                            });
                            if verifies {
                                verified_names.extend(bound_names(pattern, source));
                            }
                        }
                    }
                    if child.kind() == "call_expression" {
                        if let Some(callee) = callee_name(child, source) {
                            let passed = call_inputs(child, source);
                            call_sites
                                .entry(callee.to_string())
                                .or_default()
                                .push(!passed.is_disjoint(&verified_names));
                            if index.verifies(callee, MAX_DEPTH, &mut BTreeSet::new()) {
                                verified_names.extend(passed);
                            }
                        }
                    }
                    true
                });
            }
            true
        });
    }
}

/// The crates of one Cargo workspace (or one package outside a workspace).
pub(crate) struct Workspace<'s> {
    pub crates: Vec<CrateSources<'s>>,
}

/// Group checked Rust files by crate, and crates by the workspace that lists them.
pub(crate) fn group_by_workspace<'s>(
    snapshot: &Snapshot,
    files: &[(&'s FileRecord, &'s str)],
) -> Vec<Workspace<'s>> {
    let mut workspaces: BTreeMap<String, Vec<CrateSources<'s>>> = BTreeMap::new();
    for (root, sources) in group_by_crate(snapshot, files) {
        let key = snapshot
            .packages
            .iter()
            .find(|package| package.ecosystem == "cargo" && package.root == root)
            .map(|package| {
                package
                    .workspace_manifest_path
                    .clone()
                    .unwrap_or_else(|| package.manifest_path.clone())
            })
            .unwrap_or(root);
        workspaces.entry(key).or_default().push(sources);
    }
    workspaces
        .into_values()
        .map(|crates| Workspace { crates })
        .collect()
}

/// Run the crate rules for every crate of a workspace. Verification inside a
/// function is judged with the crate's own functions; call sites are counted
/// across the whole workspace, each judged with the workspace's functions.
pub(crate) fn check_workspace<'s>(workspace: &Workspace<'s>) -> Vec<(&'s FileRecord, Hit)> {
    let parsed: Vec<Vec<Option<tree_sitter::Tree>>> =
        workspace.crates.iter().map(parse_all).collect();
    let mut everything = CrateIndex {
        functions: BTreeMap::new(),
        call_sites: BTreeMap::new(),
    };
    for (sources, trees) in workspace.crates.iter().zip(&parsed) {
        index_functions(sources, trees, &mut everything.functions);
    }
    let mut call_sites = BTreeMap::new();
    for (sources, trees) in workspace.crates.iter().zip(&parsed) {
        collect_call_sites(sources, trees, &everything, &mut call_sites);
    }
    let mut hits = Vec::new();
    for (sources, trees) in workspace.crates.iter().zip(&parsed) {
        let mut index = CrateIndex {
            functions: BTreeMap::new(),
            call_sites: call_sites.clone(),
        };
        index_functions(sources, trees, &mut index.functions);
        hits.extend(report(sources, trees, &index));
    }
    hits
}

/// One crate on its own (call sites from this crate only).
#[cfg(test)]
pub(crate) fn check<'s>(sources: &CrateSources<'s>) -> Vec<(&'s FileRecord, Hit)> {
    let trees = parse_all(sources);
    let mut index = CrateIndex {
        functions: BTreeMap::new(),
        call_sites: BTreeMap::new(),
    };
    index_functions(sources, &trees, &mut index.functions);
    let mut call_sites = BTreeMap::new();
    collect_call_sites(sources, &trees, &index, &mut call_sites);
    index.call_sites = call_sites;
    report(sources, &trees, &index)
}

fn report<'s>(
    sources: &CrateSources<'s>,
    trees: &[Option<tree_sitter::Tree>],
    index: &CrateIndex,
) -> Vec<(&'s FileRecord, Hit)> {
    let mut hits = Vec::new();
    for (file, tree) in trees.iter().enumerate() {
        let Some(tree) = tree else { continue };
        let (record, source) = sources.files[file];
        walk(tree.root_node(), |node, _| {
            if node.kind() == "function_item" {
                stored_before_verified(node, source, index, &mut |hit| hits.push((record, hit)));
                return false;
            }
            true
        });
    }
    hits
}

/// Identifiers in a call's receiver and arguments, outside closures.
fn call_inputs(call: Node<'_>, source: &str) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    let receiver = call
        .child_by_field_name("function")
        .filter(|function| function.kind() == "field_expression")
        .and_then(|function| function.child_by_field_name("value"));
    for part in [receiver, call.child_by_field_name("arguments")]
        .into_iter()
        .flatten()
    {
        walk(part, |node, _| {
            if node.kind() == "closure_expression" {
                return false;
            }
            if node.kind() == "identifier" && text(node, source) != "self" {
                names.insert(text(node, source).to_string());
            }
            true
        });
    }
    names
}

fn is_public(function: Node<'_>) -> bool {
    let mut cursor = function.walk();
    let public = function
        .children(&mut cursor)
        .any(|child| child.kind() == "visibility_modifier");
    public
}

/// Parameters typed or named as signed data from outside: name -> type text.
fn signed_parameters(function: Node<'_>, source: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let Some(parameters) = function.child_by_field_name("parameters") else {
        return out;
    };
    // Generic bounds such as `T: Into<Arc<Transaction>>` count for `T`.
    let mut generic_bounds: BTreeMap<String, String> = BTreeMap::new();
    if let Some(generics) = function.child_by_field_name("type_parameters") {
        walk(generics, |node, _| {
            if node.kind() == "type_parameter" || node.kind() == "constrained_type_parameter" {
                let name = node
                    .child_by_field_name("name")
                    .or_else(|| node.child_by_field_name("left"))
                    .map(|name| text(name, source).to_string());
                if let Some(name) = name {
                    generic_bounds.insert(name, text(node, source).to_string());
                }
                return false;
            }
            true
        });
    }
    let mut cursor = parameters.walk();
    for parameter in parameters.children(&mut cursor) {
        if parameter.kind() != "parameter" {
            continue;
        }
        let (Some(pattern), Some(kind)) = (
            parameter.child_by_field_name("pattern"),
            parameter.child_by_field_name("type"),
        ) else {
            continue;
        };
        let mut type_text = text(kind, source).to_string();
        for (generic, bound) in &generic_bounds {
            if words(&type_text)
                .iter()
                .any(|word| word == &generic.to_lowercase())
            {
                type_text.push(' ');
                type_text.push_str(bound);
            }
        }
        let type_words = words(&type_text);
        let signed = type_words
            .iter()
            .any(|word| SIGNED_TYPE_WORDS.contains(&word.as_str()));
        // A type that says it was verified (`VerifiedUnminedTx`,
        // `SignatureVerifiedBlock`) carries its check with it.
        let already_verified = type_words
            .iter()
            .any(|word| VERIFIED_TYPE_WORDS.contains(&word.as_str()));
        // A database transaction or an unsigned output is not signed data.
        let not_signed = type_words
            .iter()
            .any(|word| DATABASE_WORDS.contains(&word.as_str()))
            || UNSIGNED_TYPES.iter().any(|name| type_text.contains(name));
        let signed = signed && !already_verified && !not_signed;
        if signed && pattern.kind() == "identifier" {
            out.insert(text(pattern, source).to_string(), type_text);
        }
    }
    out
}

fn mentions(node: Node<'_>, source: &str, names: &BTreeSet<String>) -> bool {
    let mut found = false;
    walk(node, |child, _| {
        if child.kind() == "identifier" && names.contains(text(child, source)) {
            found = true;
        }
        !found
    });
    found
}

/// Names bound by a pattern (`a`, `(a, b)`, `Some(a)`, `mut a`).
fn bound_names(pattern: Node<'_>, source: &str) -> Vec<String> {
    let mut out = Vec::new();
    walk(pattern, |child, _| {
        if child.kind() == "identifier" {
            out.push(text(child, source).to_string());
        }
        true
    });
    out
}

fn stored_before_verified(
    function: Node<'_>,
    source: &str,
    index: &CrateIndex,
    emit: &mut dyn FnMut(Hit),
) {
    if !is_public(function) {
        return;
    }
    let Some(name) = function.child_by_field_name("name") else {
        return;
    };
    let function_name = text(name, source);
    if is_verify_name(function_name) {
        return;
    }
    // Every caller in the crate verified before calling: the data arrives checked.
    if index
        .call_sites
        .get(function_name)
        .is_some_and(|sites| !sites.is_empty() && sites.iter().all(|verified| *verified))
    {
        return;
    }
    let parameters = signed_parameters(function, source);
    if parameters.is_empty() {
        return;
    }
    let Some(body) = function.child_by_field_name("body") else {
        return;
    };
    let mut tainted: BTreeSet<String> = parameters.keys().cloned().collect();
    let mut verified_at: Option<usize> = None;
    let mut reported = false;
    walk(body, |node, _| {
        if reported {
            return false;
        }
        match node.kind() {
            "let_declaration" => {
                if let (Some(pattern), Some(value)) = (
                    node.child_by_field_name("pattern"),
                    node.child_by_field_name("value"),
                ) {
                    if mentions(value, source, &tainted) {
                        tainted.extend(bound_names(pattern, source));
                    }
                }
            }
            "for_expression" => {
                if let (Some(pattern), Some(value)) = (
                    node.child_by_field_name("pattern"),
                    node.child_by_field_name("value"),
                ) {
                    if mentions(value, source, &tainted) {
                        tainted.extend(bound_names(pattern, source));
                    }
                }
            }
            "closure_expression" | "function_item" => return false,
            "call_expression" => {
                let Some(callee) = callee_name(node, source) else {
                    return true;
                };
                if verified_at.is_none() && index.verifies(callee, MAX_DEPTH, &mut BTreeSet::new())
                {
                    verified_at = Some(node.start_byte());
                }
                if verified_at.is_some() {
                    return true;
                }
                let callee_words = words(callee);
                let store = callee_words
                    .iter()
                    .any(|word| STORE_WORDS.contains(&word.as_str()))
                    && !callee_words
                        .iter()
                        .any(|word| ARITHMETIC_WORDS.contains(&word.as_str()));
                let receiver: Option<String> = node
                    .child_by_field_name("function")
                    .filter(|function| function.kind() == "field_expression")
                    .and_then(|function| function.child_by_field_name("value"))
                    .map(|receiver| {
                        text(receiver, source)
                            .chars()
                            .filter(|c| !c.is_whitespace())
                            .collect()
                    });
                let on_self = receiver
                    .as_deref()
                    .is_some_and(|receiver| receiver == "self" || receiver.starts_with("self."));
                // A crate function with a body is followed for verification
                // above, not reported as storage itself; it may be a wrapper or
                // a storage layer below the protocol code. A field method with
                // the same name as this function is not that function.
                let own_helper = callee != function_name
                    && index
                        .functions
                        .get(callee)
                        .is_some_and(|infos| infos.iter().any(|info| !info.calls.is_empty()));
                let arguments = node.child_by_field_name("arguments");
                if store
                    && on_self
                    && !own_helper
                    && arguments.is_some_and(|arguments| mentions(arguments, source, &tainted))
                {
                    let names: Vec<String> = parameters.keys().cloned().collect();
                    emit(Hit {
                        rule_id: UNVERIFIED,
                        severity: Severity::Medium,
                        confidence: Confidence::Candidate,
                        message: format!(
                            "`{function_name}` takes {} from its caller and stores it with `{callee}` before any verification call in this function or in the crate functions it calls. If the caller is a peer, a chain source or a user, a forged value is kept as if valid. Verify signatures or proofs first, or document why the source is trusted.",
                            names
                                .iter()
                                .map(|name| format!("`{name}`"))
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                        range: range_of(node),
                        snippet: snippet(node, source),
                        key: format!("unverified: {function_name} {callee}"),
                        properties: properties([
                            ("function", function_name.to_string()),
                            ("sink", callee.to_string()),
                        ]),
                    });
                    reported = true;
                    return false;
                }
            }
            _ => {}
        }
        true
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcara_semantic::ParseStatus;

    fn record(path: &str) -> FileRecord {
        FileRecord {
            file_id: format!("file:{path}"),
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

    fn run(files: &[(&str, &str)]) -> Vec<(String, Hit)> {
        let records: Vec<FileRecord> = files.iter().map(|(path, _)| record(path)).collect();
        let sources = CrateSources {
            files: records
                .iter()
                .zip(files)
                .map(|(record, (_, source))| (record, *source))
                .collect(),
        };
        check(&sources)
            .into_iter()
            .map(|(file, hit)| (file.path.clone(), hit))
            .collect()
    }

    const WALLET: &str = "impl Wallet {
    pub fn apply_unconfirmed_txs<T: Into<Arc<Transaction>>>(
        &mut self,
        unconfirmed_txs: impl IntoIterator<Item = (T, u64)>,
    ) {
        let indexed_graph_changeset = self
            .tx_graph
            .batch_insert_relevant_unconfirmed(unconfirmed_txs);
        self.stage.merge(indexed_graph_changeset.into());
    }
}";

    #[test]
    fn signed_data_stored_without_verification_is_flagged() {
        let hits = run(&[("src/wallet/mod.rs", WALLET)]);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].1.rule_id, UNVERIFIED);
        assert_eq!(
            hits[0].1.properties["sink"],
            "batch_insert_relevant_unconfirmed"
        );
    }

    #[test]
    fn verification_in_a_crate_function_two_calls_deep_counts() {
        let fixed = "impl Wallet {
    pub fn apply_update(&mut self, update: impl Into<Update>) {
        let mut update = update.into();
        self.reject_unverified(&mut update);
        self.graph.apply_update(update);
    }
}";
        let helper = "impl Wallet {
    fn reject_unverified(&mut self, update: &mut Update) { self.owned_inputs_ok(update); }
    fn owned_inputs_ok(&self, update: &Update) -> bool { interpreter_verify(update) }
}";
        assert!(run(&[
            ("src/wallet/mod.rs", fixed),
            ("src/wallet/verify.rs", helper)
        ])
        .is_empty());
        // Without the helper in the crate the call is unknown, so not verification.
        let unknown = "impl Wallet {
    pub fn apply_update(&mut self, update: impl Into<Update>) {
        self.graph.apply_update(update.into());
    }
}";
        assert_eq!(run(&[("src/wallet/mod.rs", unknown)]).len(), 1);
    }

    #[test]
    fn verified_types_private_functions_and_other_data_are_not_flagged() {
        let verified = "impl Pool { pub fn insert(&mut self, tx: VerifiedUnminedTx) { self.transactions.insert(tx.id, tx); } }";
        assert!(run(&[("src/pool.rs", verified)]).is_empty());
        let private = "impl Pool { fn insert(&mut self, tx: Transaction) { self.transactions.insert(tx.id, tx); } }";
        assert!(run(&[("src/pool.rs", private)]).is_empty());
        let unsigned =
            "impl Pool { pub fn set_limit(&mut self, limit: usize) { self.limits.push(limit); } }";
        assert!(run(&[("src/pool.rs", unsigned)]).is_empty());
        let checked_first = "impl Pool { pub fn insert(&mut self, tx: Transaction) { tx.verify_signatures()?; self.transactions.insert(tx.id, tx); } }";
        assert!(run(&[("src/pool.rs", checked_first)]).is_empty());
        let arithmetic = "impl Pool { pub fn count(&mut self, tx: Transaction) { self.total.saturating_add(tx.size()); } }";
        assert!(run(&[("src/pool.rs", arithmetic)]).is_empty());
    }

    #[test]
    fn taint_follows_let_bindings_and_loops() {
        let source = "impl Node { pub fn on_blocks(&mut self, blocks: Vec<Block>) { for block in blocks { let header = block.header(); self.headers.push(header); } } }";
        let hits = run(&[("src/node.rs", source)]);
        assert_eq!(hits.len(), 1, "{hits:?}");
        assert_eq!(hits[0].1.properties["sink"], "push");
    }

    #[test]
    fn database_transactions_and_outputs_are_not_signed_data() {
        let database = "impl ChangeSet { pub fn persist_to_sqlite(&self, db_tx: &rusqlite::Transaction) { self.local.persist_to_sqlite(db_tx); } }";
        assert!(run(&[("src/changeset.rs", database)]).is_empty());
        let output = "impl Wallet { pub fn insert_txout(&mut self, outpoint: OutPoint, txout: TxOut) { self.graph.insert_txout(outpoint, txout); } }";
        assert!(run(&[("src/wallet.rs", output)]).is_empty());
    }

    #[test]
    fn callers_that_verify_first_quiet_the_finding() {
        let store =
            "impl Queue { pub fn queue(&mut self, block: Block) { self.blocks.push(block); } }";
        let caller = "impl Node { fn on_block(&mut self, block: Block) { block.verify_signature()?; self.queue.queue(block); } }";
        assert!(run(&[("src/queue.rs", store), ("src/node.rs", caller)]).is_empty());
        // A caller that verifies something else first does not count.
        let other = "impl Node { fn on_peer(&mut self, peer: Peer, block: Block) { peer.verify_handshake()?; self.queue.queue(block); } }";
        assert_eq!(
            run(&[("src/queue.rs", store), ("src/node.rs", other)]).len(),
            1
        );
        // One caller that does not verify keeps the finding.
        let careless =
            "impl Node { fn on_gossip(&mut self, block: Block) { self.queue.queue(block); } }";
        assert_eq!(
            run(&[
                ("src/queue.rs", store),
                ("src/node.rs", caller),
                ("src/gossip.rs", careless)
            ])
            .len(),
            1
        );
        // No caller in the crate: a public API, so it is reported.
        assert_eq!(run(&[("src/queue.rs", store)]).len(), 1);
    }

    #[test]
    fn callers_in_other_crates_of_the_workspace_count() {
        let store_records = [record("slasher/src/queue.rs")];
        let caller_records = [record("chain/src/lib.rs")];
        let store =
            "impl Queue { pub fn queue(&mut self, block: Block) { self.blocks.push(block); } }";
        let caller = "impl Chain { fn import(&mut self, block: Block) { let ok = self.verify_block(&block)?; self.slasher.queue(block); } fn verify_block(&self, block: &Block) -> bool { signature_check(block) } }";
        let workspace = Workspace {
            crates: vec![
                CrateSources {
                    files: vec![(&store_records[0], store)],
                },
                CrateSources {
                    files: vec![(&caller_records[0], caller)],
                },
            ],
        };
        assert!(check_workspace(&workspace).is_empty());
        // The same storing crate on its own has no callers in sight and is reported.
        let alone = Workspace {
            crates: vec![CrateSources {
                files: vec![(&store_records[0], store)],
            }],
        };
        assert_eq!(check_workspace(&alone).len(), 1);
    }

    #[test]
    fn values_returned_by_a_verification_call_count_as_verified() {
        let store =
            "impl Queue { pub fn queue(&mut self, block: Block) { self.blocks.push(block); } }";
        let caller = "impl Node { fn on_gossip(&mut self, raw: Block) { let checked = verify_block(raw)?; self.queue.queue(checked.into_inner()); } }";
        assert!(run(&[("src/queue.rs", store), ("src/node.rs", caller)]).is_empty());
    }
}
