//! Exposure ranking for the post-quantum inventory (ADR-0029).
//!
//! Every `PQC-INV-001` hit gets a tier saying how exposed the vulnerable key
//! is likely to be: consensus and validator keys first, then wallet and
//! transaction signing, long-lived published keys, P2P handshakes, session
//! keys, unclassified, and dev or build only. The tier comes from words in,
//! strongest first, the functions that use the imported crypto names (and,
//! for Rust, the functions that call them up to two calls back), the file's
//! path, and the package that holds the file. It is a heuristic and says so.

use std::collections::{BTreeMap, BTreeSet};

use pcara_semantic::{FileRecord, Snapshot, SymbolKind};

use crate::flow::callee_name;
use crate::syntax::{parse, rust_language, text, walk, words};
use crate::Hit;

/// How many calls back callers are followed.
const CALLER_DEPTH: usize = 2;
/// Most caller names kept per use site, so huge fan-in stays cheap.
const MAX_CALLERS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Tier {
    Consensus = 1,
    Wallet = 2,
    LongLived = 3,
    P2p = 4,
    Session = 5,
    Unclassified = 6,
    DevOnly = 7,
}

impl Tier {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Consensus => "consensus-or-validator",
            Self::Wallet => "transaction-or-wallet",
            Self::LongLived => "long-lived-published",
            Self::P2p => "p2p-handshake",
            Self::Session => "session",
            Self::Unclassified => "unclassified",
            Self::DevOnly => "dev-or-build-only",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Consensus => "consensus or validator key",
            Self::Wallet => "wallet or transaction signing",
            Self::LongLived => "long-lived published key",
            Self::P2p => "P2P handshake",
            Self::Session => "session key",
            Self::Unclassified => "unclassified",
            Self::DevOnly => "dev or build only",
        }
    }
}

pub(crate) const CONSENSUS: &[&str] = &[
    "consensus",
    "validator",
    "validators",
    "beacon",
    "attestation",
    "attestations",
    "attest",
    "attester",
    "proposer",
    "committee",
    "committees",
    "vote",
    "votes",
    "voting",
    "staking",
    "stake",
    "slashing",
    "finality",
    "forkchoice",
    "bft",
    "tendermint",
    "cometbft",
    "block",
    "blocks",
];
pub(crate) const WALLET: &[&str] = &[
    "wallet",
    "wallets",
    "keystore",
    "keychain",
    "keyring",
    "transaction",
    "transactions",
    "tx",
    "txs",
    "psbt",
    "mnemonic",
    "bip32",
    "bip39",
    "bip44",
    "xpriv",
    "xprv",
    "xpub",
    "account",
    "accounts",
    "permit",
    "signer",
    "signers",
    // Shielded and transparent spends (Zcash and other UTXO chains).
    "shielded",
    "joinsplit",
    "spend",
    "spends",
    "utxo",
    "utxos",
    "transparent",
    "sapling",
    "orchard",
    "sprout",
];
/// Consensus words that mean token governance, not chain consensus, in
/// Solidity.
const GOVERNANCE_WORDS: &[&str] = &["vote", "votes", "voting", "stake", "staking"];
/// Called names too common to follow back to their callers by name.
const GENERIC_CALLEES: &[&str] = &[
    "new",
    "default",
    "from",
    "into",
    "try_from",
    "try_into",
    "fmt",
    "clone",
    "eq",
    "hash",
    "cmp",
    "partial_cmp",
    "as_ref",
    "as_mut",
    "deref",
    "drop",
    "serialize",
    "deserialize",
    "arbitrary",
    "arbitrary_with",
    "to_bytes",
    "from_bytes",
    "to_string",
    "len",
    "get",
    "insert",
    "build",
    "run",
    "call",
    "poll",
    "next",
];
/// A name with more callers than this is too ambiguous to follow by name.
const MAX_FAN_IN: usize = 12;
const LONG_LIVED: &[&str] = &[
    "identity",
    "certificate",
    "certificates",
    "cert",
    "certs",
    "x509",
    "enr",
    "release",
    "releases",
    "firmware",
    "license",
];
pub(crate) const P2P: &[&str] = &[
    "p2p",
    "peer",
    "peers",
    "network",
    "networking",
    "net",
    "libp2p",
    "noise",
    "handshake",
    "discv5",
    "discovery",
    "gossip",
    "gossipsub",
    "transport",
    "tls",
    "ssl",
    "quic",
    "secio",
    "swarm",
];
const SESSION: &[&str] = &["ephemeral", "session", "sessions", "temporary", "oneshot"];

/// The highest tier that `identifier`'s words support, and the word.
#[cfg(test)]
fn tier_of(identifier: &str) -> Option<(Tier, String)> {
    tier_of_in(identifier, false)
}

/// [`tier_of`]; in Solidity, voting and staking words mean token governance.
fn tier_of_in(identifier: &str, solidity: bool) -> Option<(Tier, String)> {
    let found: Vec<String> = words(identifier)
        .into_iter()
        .filter(|word| !(solidity && GOVERNANCE_WORDS.contains(&word.as_str())))
        .collect();
    [
        (Tier::Consensus, CONSENSUS),
        (Tier::Wallet, WALLET),
        (Tier::LongLived, LONG_LIVED),
        (Tier::P2p, P2P),
        (Tier::Session, SESSION),
    ]
    .into_iter()
    .find_map(|(tier, list)| {
        found
            .iter()
            .find(|word| list.contains(&word.as_str()))
            .map(|word| (tier, word.clone()))
    })
}

/// Test, example, fixture or script code: not shipped.
fn is_dev_path(path: &str) -> bool {
    let file = path.rsplit('/').next().unwrap_or(path);
    crate::rust::is_test_path(path)
        || path.split('/').any(|segment| {
            matches!(
                segment,
                "test"
                    | "tests"
                    | "testing"
                    | "spec"
                    | "specs"
                    | "__tests__"
                    | "mocks"
                    | "mock"
                    | "testdata"
                    | "fuzz"
            )
        })
        || file.contains(".test.")
        || file.contains(".spec.")
        || (file.starts_with("test_") && file.ends_with(".py"))
        || file.ends_with("_test.py")
        || file.ends_with(".t.sol")
}

/// The decided tier and the evidence for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Exposure {
    pub tier: Tier,
    pub basis: String,
}

/// A Rust test function: `#[test]`-like attributes, a `test_` name, or
/// inside a `tests` module or one under `#[cfg(test)]`.
fn is_test_function(function: tree_sitter::Node<'_>, source: &str) -> bool {
    let attributes_say_test = |node: tree_sitter::Node<'_>| {
        let mut previous = node.prev_named_sibling();
        while let Some(sibling) = previous {
            if sibling.kind() != "attribute_item" {
                break;
            }
            if words(text(sibling, source))
                .iter()
                .any(|word| word == "test")
            {
                return true;
            }
            previous = sibling.prev_named_sibling();
        }
        false
    };
    if function
        .child_by_field_name("name")
        .is_some_and(|name| text(name, source).starts_with("test_"))
        || attributes_say_test(function)
    {
        return true;
    }
    let mut parent = function.parent();
    while let Some(current) = parent {
        if current.kind() == "mod_item" {
            let named_tests = current
                .child_by_field_name("name")
                .is_some_and(|name| matches!(text(name, source), "tests" | "test"));
            if named_tests || attributes_say_test(current) {
                return true;
            }
        }
        parent = current.parent();
    }
    false
}

/// Rust function names that call each name, across the checked sources.
fn caller_index(rust_sources: &[(&FileRecord, &str)]) -> BTreeMap<String, BTreeSet<String>> {
    let mut callers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (_, source) in rust_sources {
        let Some(tree) = parse(source, rust_language()) else {
            continue;
        };
        walk(tree.root_node(), |node, _| {
            if node.kind() == "function_item" && !is_test_function(node, source) {
                if let (Some(name), Some(body)) = (
                    node.child_by_field_name("name"),
                    node.child_by_field_name("body"),
                ) {
                    let caller = text(name, source).to_string();
                    walk(body, |child, _| {
                        if child.kind() == "call_expression" {
                            if let Some(callee) = callee_name(child, source) {
                                if callee != caller {
                                    callers
                                        .entry(callee.to_string())
                                        .or_default()
                                        .insert(caller.clone());
                                }
                            }
                        }
                        true
                    });
                }
            }
            true
        });
    }
    callers
}

/// Rust functions in `source` that mention any of `names` (in their
/// signature or body), each with its `impl` type when there is one.
fn rust_use_sites(source: &str, names: &BTreeSet<String>) -> Vec<(String, Option<String>)> {
    let Some(tree) = parse(source, rust_language()) else {
        return Vec::new();
    };
    let mut sites = Vec::new();
    walk(tree.root_node(), |node, _| {
        if node.kind() == "function_item" && !is_test_function(node, source) {
            let mut uses = false;
            walk(node, |child, _| {
                if matches!(child.kind(), "identifier" | "type_identifier")
                    && names.contains(text(child, source))
                {
                    uses = true;
                }
                !uses
            });
            if uses {
                if let Some(name) = node.child_by_field_name("name") {
                    let mut owner = None;
                    let mut parent = node.parent();
                    while let Some(current) = parent {
                        if current.kind() == "impl_item" {
                            owner = current
                                .child_by_field_name("type")
                                .map(|kind| text(kind, source).to_string());
                            break;
                        }
                        parent = current.parent();
                    }
                    sites.push((text(name, source).to_string(), owner));
                }
            }
        }
        true
    });
    sites
}

/// Everything the ranking needs about the repository.
pub(crate) struct Context<'s> {
    snapshot: &'s Snapshot,
    rust_sources: BTreeMap<&'s str, &'s str>,
    callers: BTreeMap<String, BTreeSet<String>>,
}

impl<'s> Context<'s> {
    pub(crate) fn new(snapshot: &'s Snapshot, rust_sources: &[(&'s FileRecord, &'s str)]) -> Self {
        Self {
            snapshot,
            rust_sources: rust_sources
                .iter()
                .map(|(file, source)| (file.file_id.as_str(), *source))
                .collect(),
            callers: caller_index(rust_sources),
        }
    }

    /// The package whose root holds `path`, by the longest root.
    fn package_of(&self, path: &str) -> Option<&'s str> {
        self.snapshot
            .packages
            .iter()
            .filter(|package| {
                package.root == "." || path.starts_with(&format!("{}/", package.root))
            })
            .max_by_key(|package| {
                if package.root == "." {
                    0
                } else {
                    package.root.len()
                }
            })
            .map(|package| package.name.as_str())
    }

    /// Callers of `name`, up to [`CALLER_DEPTH`] calls back.
    fn callers_of(&self, name: &str) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::from([name.to_string()]);
        let mut frontier = vec![name.to_string()];
        for _ in 0..CALLER_DEPTH {
            let mut next = Vec::new();
            for callee in &frontier {
                if GENERIC_CALLEES.contains(&callee.as_str()) {
                    continue;
                }
                let callers = self.callers.get(callee);
                if callers.is_some_and(|callers| callers.len() > MAX_FAN_IN) {
                    continue;
                }
                for caller in callers.into_iter().flatten() {
                    if out.len() >= MAX_CALLERS {
                        return out;
                    }
                    if seen.insert(caller.clone()) {
                        out.push((caller.clone(), callee.clone()));
                        next.push(caller.clone());
                    }
                }
            }
            frontier = next;
        }
        out
    }

    /// Functions (with their type) in `file` that use `names`.
    fn use_sites(
        &self,
        file: &FileRecord,
        names: &BTreeSet<String>,
    ) -> Vec<(String, Option<String>)> {
        if let Some(source) = self.rust_sources.get(file.file_id.as_str()) {
            return rust_use_sites(source, names);
        }
        let symbols: BTreeMap<&str, &pcara_semantic::Symbol> = self
            .snapshot
            .symbols
            .iter()
            .filter(|symbol| symbol.file_id == file.file_id)
            .map(|symbol| (symbol.symbol_id.as_str(), symbol))
            .collect();
        let mut sites = BTreeSet::new();
        for reference in &self.snapshot.references {
            if reference.file_id != file.file_id || !names.contains(&reference.name) {
                continue;
            }
            let Some(symbol) = reference
                .from_symbol_id
                .as_deref()
                .and_then(|id| symbols.get(id))
            else {
                continue;
            };
            let owner = symbol
                .parent_symbol_id
                .as_deref()
                .and_then(|id| symbols.get(id))
                .filter(|parent| !matches!(parent.kind, SymbolKind::Module))
                .map(|parent| parent.name.clone());
            sites.insert((symbol.name.clone(), owner));
        }
        sites.into_iter().collect()
    }

    /// Rank a use of crypto in `file`, where `names` are the identifiers the
    /// import binds (empty when the hit is not an import).
    pub(crate) fn rank(
        &self,
        file: &FileRecord,
        names: &BTreeSet<String>,
        sites: Vec<(String, Option<String>)>,
    ) -> Exposure {
        if is_dev_path(&file.path) {
            return Exposure {
                tier: Tier::DevOnly,
                basis: format!("test or example code ({})", file.path),
            };
        }
        let solidity = file.language.as_deref() == Some("solidity");
        let tier_of = |identifier: &str| tier_of_in(identifier, solidity);
        let mut sites = sites;
        if !names.is_empty() {
            sites.extend(self.use_sites(file, names));
        }
        sites.retain(|(function, _)| !function.starts_with("test"));
        // 1. The functions that use it, and their callers.
        let mut best: Option<Exposure> = None;
        let mut consider = |tier: Tier, basis: String| {
            if best.as_ref().is_none_or(|current| tier < current.tier) {
                best = Some(Exposure { tier, basis });
            }
        };
        for (function, owner) in &sites {
            if let Some((tier, word)) = tier_of(function) {
                consider(tier, format!("function {function} (\"{word}\")"));
            }
            if let Some(owner) = owner {
                if let Some((tier, word)) = tier_of(owner) {
                    consider(tier, format!("{owner}::{function} (\"{word}\")"));
                }
            }
            for (caller, callee) in self.callers_of(function) {
                if let Some((tier, word)) = tier_of(&caller) {
                    consider(
                        tier,
                        format!("{caller} calls {callee}, which uses it (\"{word}\")"),
                    );
                }
            }
        }
        if let Some(found) = best {
            return found;
        }
        // 2. The path, most specific segment first.
        let path = file.path.as_str();
        for segment in path.rsplit('/') {
            let stem = segment.split('.').next().unwrap_or(segment);
            if let Some((tier, word)) = tier_of(stem) {
                return Exposure {
                    tier,
                    basis: format!("path {path} (\"{word}\")"),
                };
            }
        }
        // 3. The package that holds it.
        if let Some(package) = self.package_of(path) {
            if let Some((tier, word)) = tier_of(package) {
                return Exposure {
                    tier,
                    basis: format!("package {package} (\"{word}\")"),
                };
            }
        }
        if solidity {
            return Exposure {
                tier: Tier::Wallet,
                basis: "Solidity signature checks verify account (wallet) signatures".to_string(),
            };
        }
        Exposure {
            tier: Tier::Unclassified,
            basis: "no function, path or package name points to a use".to_string(),
        }
    }
}

/// Record the exposure on a `PQC-INV-001` hit.
pub(crate) fn annotate(hit: &mut Hit, exposure: &Exposure) {
    for (key, value) in [
        ("exposure", exposure.tier.as_str().to_string()),
        ("exposure_rank", (exposure.tier as u8).to_string()),
        ("exposure_basis", exposure.basis.clone()),
        ("exposure_method", "heuristic".to_string()),
    ] {
        hit.properties.insert(key.to_string(), value);
    }
    hit.message.push_str(&format!(
        " Exposure (heuristic): {}, from {}.",
        exposure.tier.label(),
        exposure.basis
    ));
}

/// Rank every `PQC-INV-001` hit in `hits` (ADR-0029).
pub(crate) fn rank_inventory<'s>(
    snapshot: &'s Snapshot,
    rust_sources: &[(&'s FileRecord, &'s str)],
    hits: &mut [(&FileRecord, Hit)],
) {
    if !hits
        .iter()
        .any(|(_, hit)| hit.rule_id == crate::pqc::RULE_ID)
    {
        return;
    }
    let context = Context::new(snapshot, rust_sources);
    // Imports and calls first; dependency lines then take the best of
    // their package's imports of the same crate.
    let mut by_crate: BTreeMap<(String, String), Exposure> = BTreeMap::new();
    for (file, hit) in hits.iter_mut() {
        if hit.rule_id != crate::pqc::RULE_ID {
            continue;
        }
        let source = hit.properties.get("source").cloned().unwrap_or_default();
        if source == "cargo-dependency" {
            continue;
        }
        let names = if source == "import" {
            import_names(snapshot, file, hit)
        } else {
            BTreeSet::new()
        };
        let sites = if source == "call" {
            enclosing_function(snapshot, file, hit)
                .into_iter()
                .collect()
        } else {
            Vec::new()
        };
        let mut exposure = context.rank(file, &names, sites);
        if source == "call" && exposure.tier == Tier::Unclassified {
            exposure = Exposure {
                tier: Tier::Wallet,
                basis: "ecrecover recovers the signer of a transaction or message".to_string(),
            };
        }
        if let (Some(package), Some(subject)) = (
            context.package_of(&file.path),
            hit.properties.get("subject"),
        ) {
            let crate_name = subject
                .split("::")
                .next()
                .unwrap_or(subject)
                .replace('-', "_");
            let key = (package.to_string(), crate_name);
            let better = by_crate
                .get(&key)
                .is_none_or(|current| exposure.tier < current.tier);
            if better && exposure.tier != Tier::DevOnly {
                by_crate.insert(
                    key,
                    Exposure {
                        tier: exposure.tier,
                        basis: format!("{} in {}", exposure.basis, file.path),
                    },
                );
            }
        }
        annotate(hit, &exposure);
    }
    for (file, hit) in hits.iter_mut() {
        if hit.rule_id != crate::pqc::RULE_ID
            || hit.properties.get("source").map(String::as_str) != Some("cargo-dependency")
        {
            continue;
        }
        let scope = hit.properties.get("scope").cloned().unwrap_or_default();
        let exposure = if scope == "dev" || scope == "build" {
            Exposure {
                tier: Tier::DevOnly,
                basis: format!("a {scope}-dependency"),
            }
        } else {
            let package = hit.properties.get("package").cloned().unwrap_or_default();
            let crate_name = hit
                .properties
                .get("subject")
                .cloned()
                .unwrap_or_default()
                .replace('-', "_");
            match by_crate.get(&(package, crate_name)) {
                Some(found) => found.clone(),
                None => context.rank(file, &BTreeSet::new(), Vec::new()),
            }
        };
        annotate(hit, &exposure);
    }
}

/// The local names an import hit binds, plus its crate or module root, so
/// qualified uses (`k256::ecdsa::SigningKey`) count too.
fn import_names(snapshot: &Snapshot, file: &FileRecord, hit: &Hit) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for dependency in &snapshot.imports {
        if dependency.source_file_id != file.file_id || dependency.range != hit.range {
            continue;
        }
        for binding in &dependency.bindings {
            for name in [&binding.local, &binding.imported] {
                if !name.is_empty() && name != "*" && name != "self" {
                    names.insert(name.clone());
                }
            }
        }
        if file.language.as_deref() == Some("rust") {
            if let Some(root) = dependency.target.split("::").next() {
                names.insert(root.to_string());
            }
        }
    }
    names
}

/// The innermost function holding a call hit, with its parent's name.
fn enclosing_function(
    snapshot: &Snapshot,
    file: &FileRecord,
    hit: &Hit,
) -> Option<(String, Option<String>)> {
    let symbol = snapshot
        .symbols
        .iter()
        .filter(|symbol| {
            symbol.file_id == file.file_id
                && matches!(symbol.kind, SymbolKind::Function | SymbolKind::Method)
                && symbol.range.start_byte <= hit.range.start_byte
                && symbol.range.end_byte >= hit.range.end_byte
        })
        .min_by_key(|symbol| symbol.range.byte_len())?;
    let owner = symbol.parent_symbol_id.as_deref().and_then(|id| {
        snapshot
            .symbols
            .iter()
            .find(|parent| parent.symbol_id == id)
            .map(|parent| parent.name.clone())
    });
    Some((symbol.name.clone(), owner))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_pick_the_highest_tier() {
        assert_eq!(
            tier_of("sign_attestation").map(|t| t.0),
            Some(Tier::Consensus)
        );
        assert_eq!(tier_of("WalletSigner").map(|t| t.0), Some(Tier::Wallet));
        assert_eq!(tier_of("build_psbt").map(|t| t.0), Some(Tier::Wallet));
        assert_eq!(tier_of("local_enr").map(|t| t.0), Some(Tier::LongLived));
        assert_eq!(tier_of("noise_handshake").map(|t| t.0), Some(Tier::P2p));
        assert_eq!(
            tier_of("ephemeral_secret").map(|t| t.0),
            Some(Tier::Session)
        );
        assert_eq!(
            tier_of("validator_network").map(|t| t.0),
            Some(Tier::Consensus),
            "the higher tier wins"
        );
        assert_eq!(tier_of("hash_bytes"), None);
        assert_eq!(tier_of("orchard_action").map(|t| t.0), Some(Tier::Wallet));
        assert_eq!(
            tier_of_in("castVoteBySig", true),
            None,
            "governance in Solidity"
        );
        assert_eq!(
            tier_of_in("castVoteBySig", false).map(|t| t.0),
            Some(Tier::Consensus)
        );
        assert_eq!(tier_of("subnet").map(|t| t.0), None, "whole words only");
        assert_eq!(Tier::P2p.as_str(), "p2p-handshake");
        assert_eq!(Tier::DevOnly as u8, 7);
    }

    #[test]
    fn dev_paths_are_recognized() {
        for path in [
            "node/tests/keys.rs",
            "client/src/sign.test.ts",
            "scripts/test_keys.py",
            "contracts/test/Permit.t.sol",
            "examples/sign.rs",
            "pkg/__tests__/sign.ts",
        ] {
            assert!(is_dev_path(path), "{path}");
        }
        for path in [
            "node/src/consensus/state.rs",
            "client/sign.ts",
            "latest/x.rs",
        ] {
            assert!(!is_dev_path(path), "{path}");
        }
    }

    #[test]
    fn rust_use_sites_and_callers_are_found() {
        let source = "use k256::ecdsa::SigningKey;\nstruct Validator;\nimpl Validator {\n    fn sign_duty(&self) { let _k: Option<SigningKey> = None; }\n}\nfn produce_attestation() { helper(); }\nfn helper() { let v = Validator; v.sign_duty(); }\nfn unrelated() {}\n#[cfg(test)]\nmod checks {\n    fn block_vectors() { helper(); let _k: Option<SigningKey> = None; }\n}\n#[test]\nfn signs() { helper(); }\n";
        let names = BTreeSet::from(["SigningKey".to_string(), "k256".to_string()]);
        let sites = rust_use_sites(source, &names);
        assert_eq!(
            sites,
            vec![("sign_duty".to_string(), Some("Validator".to_string()))]
        );
        let file = FileRecord {
            file_id: "f".to_string(),
            path: "src/lib.rs".to_string(),
            content_sha256: String::new(),
            size_bytes: 0,
            language: Some("rust".to_string()),
            generated: None,
            vendored: false,
            parse_status: pcara_semantic::ParseStatus::Parsed,
            parse_errors: Vec::new(),
        };
        let callers = caller_index(&[(&file, source)]);
        assert!(callers["sign_duty"].contains("helper"));
        assert!(callers["helper"].contains("produce_attestation"));
        assert!(
            !callers["helper"].contains("block_vectors") && !callers["helper"].contains("signs"),
            "test functions are not callers"
        );
    }
}
