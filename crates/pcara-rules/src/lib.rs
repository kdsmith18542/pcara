//! Open, deterministic rule checks over a PCARA snapshot.
//!
//! The rules read the published snapshot plus the source text of the files
//! it lists. They re-parse source with Tree-sitter where they need syntax the
//! snapshot does not carry (attributes, `unsafe` blocks, calls), and they
//! never run repository code.
//!
//! Output is a [`CheckReport`]. Its findings convert to the published
//! `finding` schema 1.0.0 ([`CheckReport::normalized_findings`]) so they flow
//! through the same SARIF export, gate and triage tooling as every other
//! finding source; coverage and the rule list go in the `check-report`
//! document ([`CheckReport::report_document`]). See ADR-0019.

mod bounds;
mod exposure;
mod flow;
mod pqc;
mod risk;
mod rust;
mod solidity;
mod syntax;

pub use risk::risky_rust_area;

use std::collections::BTreeMap;

use pcara_semantic::{FileRecord, ParseStatus, Snapshot, SourceRange, SymbolKind};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// Schema version of the `check-report` document.
pub const CHECK_REPORT_SCHEMA_VERSION: &str = "1.0.0";
/// Tool name recorded in finding evidence.
pub const TOOL_NAME: &str = "pcara-rules";

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// The name used by the published finding schema (`info` is
    /// `informational` there).
    pub fn normalized(self) -> &'static str {
        match self {
            Self::Info => "informational",
            other => other.as_str(),
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "info" => Some(Self::Info),
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }
}

/// How sure a rule is. Rules here are syntax and name based, so only facts
/// that need no judgement (an `unsafe` block, a dependency) are `confirmed`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Candidate,
    Likely,
    Confirmed,
}

impl Confidence {
    /// Map onto the published finding schema's `high`/`medium`/`low`. The
    /// original label is kept in `extensions.pcara.confidence_label`.
    pub fn normalized(self) -> &'static str {
        match self {
            Self::Candidate => "low",
            Self::Likely => "medium",
            Self::Confirmed => "high",
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Candidate => "candidate",
            Self::Likely => "likely",
            Self::Confirmed => "confirmed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleInfo {
    pub rule_id: String,
    pub name: String,
    pub category: String,
    pub default_severity: Severity,
    pub languages: Vec<String>,
    pub summary: String,
    pub help: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    pub finding_id: String,
    pub rule_id: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub message: String,
    pub file_id: String,
    pub path: String,
    pub range: SourceRange,
    /// Innermost snapshot symbol (function first) that contains the finding.
    pub symbol_id: Option<String>,
    /// The source text that triggered the rule, trimmed to one line.
    pub snippet: String,
    /// Rule-specific facts, such as the algorithm for a post-quantum finding.
    pub properties: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkippedFile {
    pub path: String,
    pub reason: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    pub rules_run: Vec<String>,
    /// Files whose source was read and checked, by language.
    pub files_checked: BTreeMap<String, u64>,
    pub files_skipped: Vec<SkippedFile>,
    pub manifests_checked: u64,
    pub not_checked: Vec<String>,
}

/// The result of one `check` run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckReport {
    pub snapshot_id: String,
    pub rules: Vec<RuleInfo>,
    pub findings: Vec<Finding>,
    pub coverage: Coverage,
}

fn producer_json() -> Value {
    json!({
        "product": pcara_semantic::PRODUCT,
        "version": pcara_semantic::PRODUCT_VERSION,
        "engine_version": pcara_semantic::ENGINE_VERSION,
    })
}

impl CheckReport {
    pub fn count_at_or_above(&self, severity: Severity) -> usize {
        self.findings
            .iter()
            .filter(|finding| finding.severity >= severity)
            .count()
    }

    /// Finding counts keyed by the rule-set severity name (`info`, `low`, ...).
    pub fn severity_counts(&self) -> BTreeMap<&'static str, usize> {
        let mut counts = BTreeMap::new();
        for finding in &self.findings {
            *counts.entry(finding.severity.as_str()).or_insert(0) += 1;
        }
        counts
    }

    /// The findings as `finding` schema 1.0.0 documents, in report order.
    pub fn normalized_findings(&self) -> Vec<Value> {
        let rules: BTreeMap<&str, &RuleInfo> = self
            .rules
            .iter()
            .map(|rule| (rule.rule_id.as_str(), rule))
            .collect();
        self.findings
            .iter()
            .map(|finding| {
                finding.normalized(
                    &self.snapshot_id,
                    rules.get(finding.rule_id.as_str()).copied(),
                )
            })
            .collect()
    }

    /// The `check-report` schema 1.0.0 document: rules, coverage and counts.
    pub fn report_document(&self) -> Value {
        let by_severity: Map<String, Value> = self
            .severity_counts()
            .into_iter()
            .map(|(severity, count)| (severity.to_string(), json!(count)))
            .collect();
        json!({
            "schema_version": CHECK_REPORT_SCHEMA_VERSION,
            "snapshot_id": self.snapshot_id,
            "producer": producer_json(),
            "rules_version": env!("CARGO_PKG_VERSION"),
            "rules": self.rules,
            "coverage": self.coverage,
            "summary": {
                "findings": self.findings.len(),
                "by_severity": by_severity,
            },
        })
    }
}

impl Finding {
    fn normalized(&self, snapshot_id: &str, rule: Option<&RuleInfo>) -> Value {
        let range = json!({
            "start_line": self.range.start_line.max(1),
            "start_column": self.range.start_column.max(1),
            "end_line": self.range.end_line.max(1),
            "end_column": self.range.end_column.max(1),
        });
        let mut location = json!({"file_path": self.path, "range": range});
        if let Some(symbol_id) = &self.symbol_id {
            location["symbol_id"] = json!(symbol_id);
        }
        let mut facts: Map<String, Value> = self
            .properties
            .iter()
            .map(|(key, value)| (key.clone(), json!(value)))
            .collect();
        facts.insert("snippet".to_string(), json!(self.snippet));
        let (title, category, impact, remediation) = match rule {
            Some(rule) => (
                rule.name.clone(),
                rule.category.clone(),
                rule.summary.clone(),
                vec![rule.help.clone()],
            ),
            None => (
                self.rule_id.clone(),
                "security".to_string(),
                String::new(),
                Vec::new(),
            ),
        };
        let producer = producer_json();
        json!({
            "schema_version": "1.0.0",
            "finding_id": self.finding_id,
            "producer": producer,
            "snapshot_id": snapshot_id,
            "rule_id": self.rule_id,
            "title": title,
            "description": self.message,
            "category": category,
            "severity": self.severity.normalized(),
            "confidence": self.confidence.normalized(),
            "status": "candidate",
            "locations": [location],
            "graph_entities": [],
            "evidence": [{
                "producer": producer,
                "tool": TOOL_NAME,
                "tool_version": env!("CARGO_PKG_VERSION"),
                "kind": "rule-match",
                "location": location,
                "description": self.message,
                "facts": Value::Object(facts),
            }],
            "impact": impact,
            "preconditions": [],
            "remediation": remediation,
            "limitations": [
                "Syntax- and name-based match with no data-flow or reachability analysis; a candidate for human review, not a confirmed defect."
            ],
            "unknowns": [],
            "extensions": {
                "pcara": {
                    "severity_label": self.severity.as_str(),
                    "confidence_label": self.confidence.as_str(),
                    "rules_version": env!("CARGO_PKG_VERSION"),
                }
            },
        })
    }
}

/// A rule hit before it gets its identity and enclosing symbol.
#[derive(Clone, Debug)]
pub(crate) struct Hit {
    pub rule_id: &'static str,
    pub severity: Severity,
    pub confidence: Confidence,
    pub message: String,
    pub range: SourceRange,
    pub snippet: String,
    /// Stable key for the finding ID (not a byte offset), e.g. the call text.
    pub key: String,
    pub properties: BTreeMap<String, String>,
}

/// Source text for one snapshot file; `None` when it could not be read.
pub type SourceProvider<'a> = dyn Fn(&FileRecord) -> Option<Vec<u8>> + 'a;

/// Run every rule over the snapshot. `source` returns a file's bytes; files
/// whose bytes no longer match the snapshot's content hash are skipped.
pub fn check(snapshot: &Snapshot, source: &SourceProvider<'_>) -> CheckReport {
    let mut coverage = Coverage {
        rules_run: rules().into_iter().map(|rule| rule.rule_id).collect(),
        not_checked: not_checked(),
        ..Coverage::default()
    };
    let mut hits: Vec<(&FileRecord, Hit)> = Vec::new();
    // Checked Rust sources, kept for the crate-wide data-flow pass.
    let mut rust_sources: Vec<(&FileRecord, String)> = Vec::new();

    for file in &snapshot.files {
        let manifest = is_cargo_manifest(&file.path);
        let language = file.language.as_deref();
        let wanted = manifest || matches!(language, Some("rust" | "solidity"));
        if !wanted {
            if let Some(language) = language {
                // Import-based checks need no source text.
                *coverage
                    .files_checked
                    .entry(language.to_string())
                    .or_insert(0) += 1;
            }
            continue;
        }
        if file.vendored || file.generated == Some(true) {
            coverage.files_skipped.push(SkippedFile {
                path: file.path.clone(),
                reason: "vendored or generated".to_string(),
            });
            continue;
        }
        if file.parse_status == ParseStatus::Failed {
            coverage.files_skipped.push(SkippedFile {
                path: file.path.clone(),
                reason: "parse failed during scan".to_string(),
            });
            continue;
        }
        let Some(bytes) = source(file) else {
            coverage.files_skipped.push(SkippedFile {
                path: file.path.clone(),
                reason: "source could not be read".to_string(),
            });
            continue;
        };
        if hex::encode(Sha256::digest(&bytes)) != file.content_sha256 {
            coverage.files_skipped.push(SkippedFile {
                path: file.path.clone(),
                reason: "source changed since the scan".to_string(),
            });
            continue;
        }
        let Ok(text) = std::str::from_utf8(&bytes) else {
            coverage.files_skipped.push(SkippedFile {
                path: file.path.clone(),
                reason: "source is not valid UTF-8".to_string(),
            });
            continue;
        };
        if language == Some("rust") && rust::is_test_path(&file.path) {
            coverage.files_skipped.push(SkippedFile {
                path: file.path.clone(),
                reason: "test code".to_string(),
            });
            continue;
        }
        let file_hits = if manifest {
            coverage.manifests_checked += 1;
            pqc::cargo_manifest(snapshot, file, text)
        } else {
            *coverage
                .files_checked
                .entry(language.unwrap_or_default().to_string())
                .or_insert(0) += 1;
            match language {
                Some("rust") => {
                    if !bounds::is_test_helper_path(&file.path) {
                        rust_sources.push((file, text.to_string()));
                    }
                    rust::check(file, text)
                }
                Some("solidity") => {
                    let mut file_hits = pqc::solidity_source(text);
                    file_hits.extend(solidity::check(file, text));
                    file_hits
                }
                _ => Vec::new(),
            }
        };
        hits.extend(file_hits.into_iter().map(|hit| (file, hit)));
    }

    for (file, hit) in pqc::imports(snapshot) {
        hits.push((file, hit));
    }

    let borrowed: Vec<(&FileRecord, &str)> = rust_sources
        .iter()
        .map(|(file, text)| (*file, text.as_str()))
        .collect();
    for workspace in flow::group_by_workspace(snapshot, &borrowed) {
        hits.extend(flow::check_workspace(&workspace));
    }
    exposure::rank_inventory(snapshot, &borrowed, &mut hits);

    CheckReport {
        snapshot_id: snapshot.snapshot_id.clone(),
        rules: rules(),
        findings: finalize(snapshot, hits),
        coverage,
    }
}

fn finalize(snapshot: &Snapshot, mut hits: Vec<(&FileRecord, Hit)>) -> Vec<Finding> {
    hits.sort_by(|(left_file, left), (right_file, right)| {
        (
            &left_file.path,
            left.range.start_byte,
            left.range.end_byte,
            left.rule_id,
            &left.key,
        )
            .cmp(&(
                &right_file.path,
                right.range.start_byte,
                right.range.end_byte,
                right.rule_id,
                &right.key,
            ))
    });
    hits.dedup_by(|(right_file, right), (left_file, left)| {
        left_file.file_id == right_file.file_id
            && left.rule_id == right.rule_id
            && left.range == right.range
            && left.key == right.key
    });
    let mut ordinals: BTreeMap<(String, &'static str, String), u64> = BTreeMap::new();
    hits.into_iter()
        .map(|(file, hit)| {
            let ordinal = ordinals
                .entry((file.path.clone(), hit.rule_id, hit.key.clone()))
                .or_insert(0);
            let finding_id = finding_id(hit.rule_id, &file.path, &hit.key, *ordinal);
            *ordinal += 1;
            Finding {
                finding_id,
                rule_id: hit.rule_id.to_string(),
                severity: hit.severity,
                confidence: hit.confidence,
                message: hit.message,
                file_id: file.file_id.clone(),
                path: file.path.clone(),
                symbol_id: enclosing_symbol(snapshot, &file.file_id, &hit.range),
                range: hit.range,
                snippet: hit.snippet,
                properties: hit.properties,
            }
        })
        .collect()
}

/// IDs hash rule, path, the triggering text and its occurrence ordinal, not
/// byte offsets, so unrelated edits above a finding keep its ID.
fn finding_id(rule_id: &str, path: &str, key: &str, ordinal: u64) -> String {
    let mut hasher = Sha256::new();
    hasher.update(format!("{rule_id}\0{path}\0{key}\0{ordinal}").as_bytes());
    format!("finding:sha256:{}", hex::encode(hasher.finalize()))
}

fn enclosing_symbol(snapshot: &Snapshot, file_id: &str, range: &SourceRange) -> Option<String> {
    let containing = snapshot.symbols.iter().filter(|symbol| {
        symbol.file_id == file_id
            && symbol.range.start_byte <= range.start_byte
            && symbol.range.end_byte >= range.end_byte
    });
    let mut best: Option<(&pcara_semantic::Symbol, bool)> = None;
    for symbol in containing {
        let callable = matches!(symbol.kind, SymbolKind::Function | SymbolKind::Method);
        let better = match best {
            None => true,
            Some((current, current_callable)) => {
                (callable && !current_callable)
                    || (callable == current_callable
                        && symbol.range.byte_len() < current.range.byte_len())
            }
        };
        if better {
            best = Some((symbol, callable));
        }
    }
    best.map(|(symbol, _)| symbol.symbol_id.clone())
}

pub(crate) fn is_cargo_manifest(path: &str) -> bool {
    path == "Cargo.toml" || path.ends_with("/Cargo.toml")
}

fn not_checked() -> Vec<String> {
    vec![
        "security rules for Python and TypeScript (only the post-quantum inventory runs for them)".to_string(),
        "Solidity: only signature encodings, calldata suffixes, parallel array lengths and three syntax-local economic checks (unbounded setters, divide-before-multiply, msg.value in loops) are checked; economic findings are candidates, not confirmed losses or financial advice, and Solidity test, mock and script paths are skipped".to_string(),
        "data flow beyond one function; untrusted input is recognised by parameter names and types. RUST-UNVERIFIED-001 follows verification calls through same-crate functions and callers across the Cargo workspace by name only (no traits, generics, macros, struct fields or renamed values)".to_string(),
        "call graph: findings are not ranked by reachability".to_string(),
        "collection limits enforced in another file, by a bounded channel or by the protocol are not seen by RUST-UNBOUNDED-001; Rust test helpers and mocks are skipped by it".to_string(),
        "macro-expanded code and cfg-gated code are read as written".to_string(),
        "Cargo profiles: overflow-checks settings are not read".to_string(),
    ]
}

/// The published rule set, in rule ID order.
pub fn rules() -> Vec<RuleInfo> {
    let rule = |rule_id: &str,
                name: &str,
                category: &str,
                default_severity: Severity,
                languages: &[&str],
                summary: &str,
                help: &str| RuleInfo {
        rule_id: rule_id.to_string(),
        name: name.to_string(),
        category: category.to_string(),
        default_severity,
        languages: languages
            .iter()
            .map(|language| language.to_string())
            .collect(),
        summary: summary.to_string(),
        help: help.to_string(),
    };
    vec![
        rule(
            pqc::RULE_ID,
            "quantum-vulnerable-cryptography",
            "post-quantum",
            Severity::Info,
            &["rust", "python", "typescript", "solidity"],
            "Inventory of signature, key-exchange and proof-system algorithms that a quantum computer breaks (ECDSA, EdDSA, ECDH, X25519, RSA, BLS, pairing and discrete-log proofs).",
            "NIST IR 8547 disallows them after 2035 and deprecates the weaker key sizes from 2030. Plan a move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures and ML-KEM (FIPS 203) for key exchange, using hybrids with the current algorithm during the transition. Post-quantum signatures are far larger, so check block size, fees and on-chain verification before switching.",
        ),
        rule(
            rust::ARITH,
            "unchecked-amount-arithmetic",
            "arithmetic",
            Severity::Medium,
            &["rust"],
            "Plain +, - or * on a value named like an amount, balance, fee or supply.",
            "Release builds wrap on overflow unless overflow-checks is enabled. Use checked_add, checked_sub or checked_mul and handle None, or saturating_* where clamping is correct.",
        ),
        rule(
            rust::NONDET,
            "nondeterminism-in-consensus-code",
            "determinism",
            Severity::Medium,
            &["rust"],
            "Hash-map iteration, floating point, wall-clock time or randomness in a file on a consensus, state or ledger path.",
            "Nodes must compute identical results. Iterate a BTreeMap or a sorted Vec, use integer or fixed-point math, and take time and randomness from the block or the protocol, not the local machine.",
        ),
        rule(
            rust::PANIC,
            "panic-on-untrusted-input",
            "robustness",
            Severity::Medium,
            &["rust"],
            "unwrap, expect or indexing on a value that comes from a parameter carrying external input (bytes, a message, a request).",
            "A malformed message can panic the handler and, in a node, take the process down. Return an error instead: use ?, get(), or match on the result.",
        ),
        rule(
            rust::SECRET,
            "secret-type-derives-debug",
            "secrets",
            Severity::High,
            &["rust"],
            "A type that holds key material derives Debug, so {:?} and log lines print the secret.",
            "Implement Debug by hand with the secret redacted, and zeroize the secret on drop (for example with the zeroize crate).",
        ),
        rule(
            bounds::UNBOUNDED,
            "unbounded-waiting-collection",
            "resource-exhaustion",
            Severity::Low,
            &["rust"],
            "A queue, pending set, cache or request map held in a struct field grows from outside input (a block, request, message or peer), and nothing in its file compares its size to a limit.",
            "Peers that send entries faster than they are removed exhaust memory and can stop the node. Check len() or a byte counter against a maximum and evict or reject, or document where the input is limited. Limits enforced in another file, by a bounded channel or by the protocol are not seen, so treat each finding as a question for a reviewer.",
        ),
        rule(
            rust::UNSAFE,
            "unsafe-code",
            "memory-safety",
            Severity::Info,
            &["rust"],
            "Inventory of unsafe blocks, functions, impls and traits.",
            "Each unsafe site needs a written safety argument and a reviewer. Keep them small and covered by tests or Miri.",
        ),
        rule(
            flow::UNVERIFIED,
            "signed-data-stored-before-verification",
            "data-authenticity",
            Severity::Medium,
            &["rust"],
            "A public function takes signed data (a transaction, block, header, attestation, proof and similar) and stores it in its own state before any verification call, looking through the crate functions it calls.",
            "A forged value from a peer, a chain source or a user is then kept as if it were valid. Verify signatures or proofs before storing, carry the result in a verified type, or document why the source is trusted. Verification done by callers or in other crates is not seen.",
        ),
        rule(
            solidity::ARRAYS,
            "parallel-arrays-without-length-check",
            "input-validation",
            Severity::Medium,
            &["solidity"],
            "A loop bounded by one array parameter reads another array parameter at the same index, and the function never compares the two lengths.",
            "Extra entries in the second array are silently dropped, which can change what a proposal, batch or payout does. Require equal lengths where the arrays enter the contract.",
        ),
        rule(
            solidity::CALLDATA,
            "calldata-suffix-without-length-check",
            "access-control",
            Severity::High,
            &["solidity"],
            "Yul reads calldataload(sub(calldatasize(), N)) with no check that the call carries at least N bytes, as in ERC-2771 sender extraction.",
            "Short calldata makes the subtraction wrap and the load read zeros, so the decoded sender becomes address(0). Check msg.data.length >= N first and fall back to msg.sender.",
        ),
        rule(
            solidity::ECON,
            "unbounded-economic-parameter",
            "economic-risk",
            Severity::Medium,
            &["solidity"],
            "An externally callable function changes a numeric fee, rate, ratio, bps, percent, threshold or quorum state variable with no bound check in its body.",
            "A configuration or governance mistake can move a fee, rate or threshold outside its intended range. Check the new value against explicit minimum and maximum bounds, and use a timelock or governance delay where appropriate. Modifiers and callers are not analysed; treat each finding as a question for a reviewer.",
        ),
        rule(
            solidity::DIVMUL,
            "divide-before-multiply-value-arithmetic",
            "economic-risk",
            Severity::Low,
            &["solidity"],
            "A fee, reward, share or amount expression multiplies a division result, so integer truncation can round an amount to zero or underpay it.",
            "Multiply before dividing where the product fits the type, use fixed-point arithmetic with explicit precision, or document the intended rounding and minimum amount. The rule is syntax-local and does not resolve helper functions or fixed-point libraries; it is not financial advice.",
        ),
        rule(
            solidity::VALUE_LOOP,
            "msg-value-in-loop",
            "value-flow",
            Severity::Medium,
            &["solidity"],
            "msg.value is read inside a loop in a function that also transfers or credits value.",
            "The call's total value is constant, so using it on every iteration can credit or forward more value than the call received. Sum the per-iteration amounts, compare the sum with msg.value, and pass each amount explicitly.",
        ),
        rule(
            solidity::SIG,
            "malleable-signature",
            "signature-verification",
            Severity::Medium,
            &["solidity"],
            "A signature accepted in both the 64-byte compact and the 65-byte form, or ecrecover called with no bound on s.",
            "Either way one signature has a second valid encoding, which breaks replay protection keyed on signature bytes. Accept one encoding, reject s above secp256k1n / 2, and key replay protection on a nonce or the signed hash.",
        ),
    ]
}

pub(crate) fn properties<const N: usize>(pairs: [(&str, String); N]) -> BTreeMap<String, String> {
    pairs
        .into_iter()
        .map(|(key, value)| (key.to_string(), value))
        .collect()
}
