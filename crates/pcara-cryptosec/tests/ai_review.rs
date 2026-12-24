//! AI review (ADR-0028) with recorded responses: no network, no API keys.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use pcara_ai::{
    ModelCapabilities, ModelProvider, ModelRequest, ModelResponse, ProviderError,
    RoutingDirectives, RunBudget,
};
use pcara_core::{scan, ScanConfig};
use pcara_cryptosec::{
    review_state, run_ai_review, validate_ai_review, AiReviewOptions, CryptoSecError,
    ReplayProvider, ReviewState,
};
use serde_json::{json, Value};

const AUDIT_ID: &str =
    "audit:sha256:1111111111111111111111111111111111111111111111111111111111111111";

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
        .canonicalize()
        .expect("fixture exists")
}

fn snapshot_of(root: &Path) -> pcara_semantic::Snapshot {
    scan(root, &ScanConfig::default()).expect("scan").snapshot
}

/// The data-flow finding the audit of `cryptosec-rust-basic` carries.
fn unverified_finding(snapshot_id: &str) -> Value {
    json!({
        "finding_id": "finding:sha256:2222222222222222222222222222222222222222222222222222222222222222",
        "snapshot_id": snapshot_id,
        "rule_id": "RUST-UNVERIFIED-001",
        "title": "Signed data stored before its signature is verified",
        "category": "data-authenticity",
        "severity": "medium",
        "locations": [{"file_path": "src/lib.rs", "range": {"start_line": 16, "start_column": 9, "end_line": 16, "end_column": 30}}],
        "evidence": [{"facts": {"sink": "push", "function": "apply_unconfirmed"}}]
    })
}

fn citation(start: u32, end: u32, quote: &str) -> Value {
    json!({"path": "src/lib.rs", "start_line": start, "end_line": end, "quote": quote})
}

fn hypothesis(title: &str, category: &str, citations: Vec<Value>) -> Value {
    json!({
        "title": title,
        "category": category,
        "severity": "medium",
        "claim": format!("{title}."),
        "citations": citations,
        "related_finding_ids": []
    })
}

fn replay(responses: Vec<Value>) -> ReplayProvider {
    ReplayProvider::from_json(json!({ "responses": responses }).to_string().as_bytes())
        .expect("replay")
}

#[test]
fn hypotheses_are_checked_refuted_and_given_states() {
    let root = fixture_path("cryptosec-rust-basic");
    let snapshot = snapshot_of(&root);
    let findings = vec![unverified_finding(&snapshot.snapshot_id)];
    let review = json!({"hypotheses": [
        // Agrees with the data-flow finding at line 16: confirmed.
        hypothesis("Unverified transaction stored", "Data Authenticity", vec![citation(16, 16, "self.pending.push(tx);")]),
        // AI only, survives the refute pass: likely.
        hypothesis("Pending list grows without a bound", "resource exhaustion", vec![citation(15, 15, "pub fn apply_unconfirmed(&mut self, tx: Transaction) {")]),
        // Cites a line outside the file: dropped.
        hypothesis("Line out of range", "logic", vec![citation(99, 99, "nothing here at all")]),
        // Cites a line in the file but not in the slice: dropped.
        hypothesis("Key is public", "key-management", vec![citation(9, 9, "pub key: VerifyingKey,")]),
        // Quote does not match the source: dropped.
        hypothesis("Invented code", "logic", vec![citation(16, 16, "self.pending.clear();")]),
        // Refuted with a checked objection: candidate.
        hypothesis("Missing access check", "access-control", vec![citation(15, 15, "pub fn apply_unconfirmed")]),
    ]});
    let provider = replay(vec![
        review,
        json!({"verdict": "not-refuted", "objections": []}),
        json!({"verdict": "not-refuted", "objections": []}),
        json!({"verdict": "refuted", "objections": [
            {"argument": "It takes &mut self, so only the owner can call it.", "citations": [citation(15, 15, "&mut self")]},
            {"argument": "Ignored: cites a line that is not shown.", "citations": [citation(3, 3, "pub struct Transaction {")]}
        ]}),
    ]);
    let outcome = run_ai_review(
        &root,
        &snapshot,
        AUDIT_ID,
        &findings,
        &provider,
        &AiReviewOptions::new("replayed-model"),
    )
    .expect("review runs");
    assert_eq!(
        provider.remaining(),
        0,
        "one review call and three refute calls"
    );
    assert_eq!(
        (outcome.confirmed, outcome.likely, outcome.candidate),
        (1, 1, 1)
    );
    assert_eq!(outcome.dropped, 3);
    assert!(outcome.complete);
    let document = &outcome.document;
    validate_ai_review(document).expect("valid document");
    assert_eq!(document["status"], "complete");
    assert_eq!(document["egress"]["data_class"], "full-source");
    assert_eq!(document["egress"]["source_egress_allowed"], false);
    assert_eq!(document["provider"]["adapter"], "replay");
    assert_eq!(document["areas"].as_array().expect("areas").len(), 1);
    let area = &document["areas"][0];
    assert_eq!(area["file_path"], "src/lib.rs");
    // `Wallet` is key-handling code, so the finding area is also an entry point.
    assert_eq!(area["reasons"], json!(["entry-point", "finding"]));
    assert_eq!(area["status"], "reviewed");

    let reasons: Vec<&str> = document["dropped"]
        .as_array()
        .expect("dropped")
        .iter()
        .map(|item| item["reason"].as_str().expect("reason"))
        .collect();
    assert!(reasons[0].contains("outside the file"), "{reasons:?}");
    assert!(reasons[1].contains("not in the slice"), "{reasons:?}");
    assert!(reasons[2].contains("does not match"), "{reasons:?}");

    let by_title = |title: &str| {
        document["findings"]
            .as_array()
            .expect("findings")
            .iter()
            .find(|finding| finding["title"] == title)
            .cloned()
            .expect(title)
    };
    let confirmed = by_title("Unverified transaction stored");
    let extension = &confirmed["extensions"]["cryptosec_ai_review"];
    assert_eq!(extension["state"], "confirmed");
    assert_eq!(confirmed["confidence"], "high");
    assert_eq!(confirmed["status"], "candidate", "never validated");
    assert_eq!(confirmed["category"], "data-authenticity");
    assert_eq!(
        extension["agreeing_finding_ids"],
        json!([findings[0]["finding_id"]])
    );
    let likely = by_title("Pending list grows without a bound");
    assert_eq!(
        likely["extensions"]["cryptosec_ai_review"]["state"],
        "likely"
    );
    assert_eq!(likely["confidence"], "medium");
    let candidate = by_title("Missing access check");
    let extension = &candidate["extensions"]["cryptosec_ai_review"];
    assert_eq!(extension["state"], "candidate");
    assert_eq!(extension["refute_verdict"], "refuted");
    assert_eq!(
        extension["objections"]
            .as_array()
            .expect("objections")
            .len(),
        1
    );
    assert_eq!(extension["ignored_objections"], 1);

    // Request records carry hashes and usage, never prompts.
    let records = document["request_records"].as_array().expect("records");
    assert_eq!(records.len(), 4);
    let text = serde_json::to_string(records).expect("json");
    assert!(
        !text.contains("pending.push"),
        "no source in request records"
    );
    assert!(records
        .iter()
        .all(|record| record["data_class"] == "full-source"
            && record["policy"]["decision"] == "allowed"));

    if std::env::var_os("PCARA_WRITE_AI_REVIEW_FIXTURE").is_some() {
        fs::write(
            fixture_path("contracts-v1").join("cryptosec-ai-review.valid.json"),
            serde_json::to_string_pretty(document).expect("json") + "\n",
        )
        .expect("write fixture");
    }
}

/// A hosted provider that counts calls; it must never be reached here.
struct CountingHosted {
    calls: AtomicUsize,
}

impl ModelProvider for CountingHosted {
    fn id(&self) -> &str {
        "openrouter"
    }

    fn capabilities(&self) -> ModelCapabilities {
        ModelCapabilities {
            streaming: false,
            structured_output: true,
            tool_calls: false,
            max_context: 128_000,
        }
    }

    fn complete(
        &self,
        _request: &ModelRequest,
        _routing: &RoutingDirectives,
    ) -> Result<ModelResponse, ProviderError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(ProviderError::Transport("must not be called".to_string()))
    }
}

#[test]
fn source_never_leaves_without_explicit_flags() {
    let root = fixture_path("cryptosec-rust-basic");
    let snapshot = snapshot_of(&root);
    let findings = vec![unverified_finding(&snapshot.snapshot_id)];
    let hosted = CountingHosted {
        calls: AtomicUsize::new(0),
    };
    let refused = |options: &AiReviewOptions| {
        run_ai_review(&root, &snapshot, AUDIT_ID, &findings, &hosted, options)
            .expect_err("refused")
            .to_string()
    };
    let mut options = AiReviewOptions::new("some-model");
    assert!(refused(&options).contains("--allow-source-egress openrouter"));
    options.allow_source_egress = Some("gemini".to_string());
    assert!(refused(&options).contains("--allow-source-egress openrouter"));
    options.allow_source_egress = Some("openrouter".to_string());
    assert!(refused(&options).contains("--max-tokens or --max-cost"));
    assert!(refused(&AiReviewOptions::new(" ")).contains("no default model"));
    assert_eq!(hosted.calls.load(Ordering::SeqCst), 0, "nothing was sent");

    // With both flags it goes out, zero-retention routed, and a provider
    // failure leaves the area marked failed.
    options.budget = RunBudget::tokens(1_000_000);
    let outcome =
        run_ai_review(&root, &snapshot, AUDIT_ID, &findings, &hosted, &options).expect("runs");
    assert_eq!(hosted.calls.load(Ordering::SeqCst), 1);
    let document = outcome.document;
    assert_eq!(document["status"], "partial");
    assert_eq!(document["areas"][0]["status"], "failed");
    assert_eq!(document["egress"]["source_egress_allowed"], true);
    let record = &document["request_records"][0];
    assert_eq!(record["routing"]["zdr"], true);
    assert_eq!(record["routing"]["data_collection"], "deny");
    assert_eq!(record["policy"]["decision"], "failed");
}

#[test]
fn the_budget_stops_the_review_and_marks_it_partial() {
    let root = fixture_path("cryptosec-rust-basic");
    let snapshot = snapshot_of(&root);
    let findings = vec![unverified_finding(&snapshot.snapshot_id)];
    let provider = replay(vec![json!({"hypotheses": []})]);
    let mut options = AiReviewOptions::new("replayed-model");
    options.budget = RunBudget::tokens(10);
    let outcome =
        run_ai_review(&root, &snapshot, AUDIT_ID, &findings, &provider, &options).expect("runs");
    assert!(!outcome.complete);
    assert_eq!(
        outcome.document["areas"][0]["status"],
        "not-reviewed-budget"
    );
    assert_eq!(provider.remaining(), 1, "no call was made");
    validate_ai_review(&outcome.document).expect("valid");
}

#[test]
fn slices_follow_the_call_graph_and_solidity_entry_points_are_reviewed() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path();
    fs::create_dir_all(root.join("src")).expect("src");
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"slice-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("manifest");
    fs::write(
        root.join("src/lib.rs"),
        "pub fn handle(input: &[u8]) -> u8 {\n    parse(input)\n}\n\nfn parse(input: &[u8]) -> u8 {\n    input[0]\n}\n",
    )
    .expect("lib");
    fs::write(
        root.join("Vault.sol"),
        "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\n\ncontract Vault {\n    mapping(address => uint256) balances;\n\n    function withdraw(uint256 amount) external {\n        balances[msg.sender] -= amount;\n        payable(msg.sender).transfer(amount);\n    }\n\n    function balanceOf(address who) external view returns (uint256) {\n        return balances[who];\n    }\n}\n",
    )
    .expect("sol");
    let snapshot = snapshot_of(root);
    let finding = json!({
        "finding_id": "finding:sha256:3333333333333333333333333333333333333333333333333333333333333333",
        "snapshot_id": snapshot.snapshot_id,
        "rule_id": "RUST-PANIC-001",
        "title": "Indexing on untrusted input",
        "category": "denial-of-service",
        "severity": "high",
        "locations": [{"file_path": "src/lib.rs", "range": {"start_line": 6, "start_column": 5, "end_line": 6, "end_column": 13}}],
        "evidence": [{"facts": {}}]
    });
    // The caller's line 2 is cited: it is only in the slice as `parse`'s caller.
    let provider = replay(vec![
        json!({"hypotheses": [hypothesis("Empty input panics", "denial-of-service", vec![
            json!({"path": "src/lib.rs", "start_line": 2, "end_line": 2, "quote": "parse(input)"}),
            json!({"path": "src/lib.rs", "start_line": 6, "end_line": 6, "quote": "input[0]"}),
        ])]}),
        json!({"verdict": "uncertain", "objections": []}),
        json!({"hypotheses": []}),
    ]);
    let outcome = run_ai_review(
        root,
        &snapshot,
        AUDIT_ID,
        &[finding],
        &provider,
        &AiReviewOptions::new("replayed-model"),
    )
    .expect("runs");
    let document = &outcome.document;
    let areas = document["areas"].as_array().expect("areas");
    assert_eq!(areas.len(), 2, "{areas:#?}");
    assert_eq!(
        areas[0]["file_path"], "src/lib.rs",
        "the high finding comes first"
    );
    assert_eq!(areas[0]["reasons"], json!(["finding"]));
    assert!(
        areas[0]["slice_lines"].as_u64().expect("lines") >= 6,
        "callee and caller shown"
    );
    assert_eq!(areas[1]["file_path"], "Vault.sol");
    assert_eq!(areas[1]["reasons"], json!(["entry-point"]));
    assert!(areas[1]["name"]
        .as_str()
        .expect("name")
        .contains("withdraw"));
    // Same category as the finding at line 6: confirmed even though the
    // refute pass was uncertain.
    assert_eq!(outcome.confirmed, 1);
    assert_eq!(outcome.dropped, 0);
}

#[test]
fn rust_risk_areas_and_functions_they_call_are_reviewed_without_tests() {
    let dir = tempfile::tempdir().expect("dir");
    let root = dir.path();
    fs::create_dir_all(root.join("src")).expect("src");
    fs::create_dir_all(root.join("tests")).expect("tests");
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"risk-demo\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .expect("manifest");
    fs::write(
        root.join("src/lib.rs"),
        "pub mod codec;\npub mod keys;\npub mod net;\n",
    )
    .expect("lib");
    fs::write(
        root.join("src/net.rs"),
        "use crate::codec::decode_record;\n\npub fn handle_frame(frame: &[u8]) -> u32 {\n    decode_record(frame)\n}\n",
    )
    .expect("net");
    fs::write(
        root.join("src/codec.rs"),
        "pub fn decode_record(bytes: &[u8]) -> u32 {\n    first_byte(bytes)\n}\n\nfn first_byte(bytes: &[u8]) -> u32 {\n    bytes[0] as u32\n}\n\npub fn unrelated_helper() -> u32 {\n    7\n}\n",
    )
    .expect("codec");
    fs::write(
        root.join("src/keys.rs"),
        "pub fn sign_digest(digest: &[u8]) -> u8 {\n    digest[0]\n}\n",
    )
    .expect("keys");
    fs::write(
        root.join("tests/net.rs"),
        "pub fn handle_test_peer_message() {}\n",
    )
    .expect("tests");
    let snapshot = snapshot_of(root);
    let provider = replay(vec![json!({"hypotheses": []}); 8]);
    let outcome = run_ai_review(
        root,
        &snapshot,
        AUDIT_ID,
        &[],
        &provider,
        &AiReviewOptions::new("replayed-model"),
    )
    .expect("runs");
    validate_ai_review(&outcome.document).expect("valid");
    let areas = outcome.document["areas"].as_array().expect("areas");
    let names: std::collections::BTreeSet<&str> = areas
        .iter()
        .map(|area| area["name"].as_str().expect("name"))
        .collect();
    assert_eq!(
        names,
        std::collections::BTreeSet::from([
            "src.codec.decode_record",
            "src.codec.first_byte",
            "src.keys.sign_digest",
            "src.net.handle_frame",
        ]),
        "risk roots and the functions they call, never test code or unrelated helpers"
    );
    assert!(
        areas
            .iter()
            .all(|area| area["reasons"] == json!(["entry-point"])),
        "all are entry points: {areas:#?}"
    );
}

#[test]
fn review_states_follow_the_two_signal_rule() {
    use ReviewState::{Candidate, Confirmed, Likely};
    assert_eq!(review_state(true, Some("not-refuted"), 0), Confirmed);
    assert_eq!(review_state(true, Some("uncertain"), 0), Confirmed);
    assert_eq!(
        review_state(true, Some("refuted"), 0),
        Confirmed,
        "no checked objection"
    );
    assert_eq!(review_state(true, Some("refuted"), 1), Candidate);
    assert_eq!(
        review_state(true, None, 0),
        Candidate,
        "refute pass did not run"
    );
    assert_eq!(review_state(false, Some("not-refuted"), 0), Likely);
    assert_eq!(review_state(false, Some("not-refuted"), 1), Candidate);
    assert_eq!(review_state(false, Some("uncertain"), 0), Candidate);
    assert_eq!(review_state(false, None, 0), Candidate);
    assert_eq!(Likely.as_str(), "likely");
}

#[test]
fn invalid_replays_and_documents_are_rejected() {
    assert!(matches!(
        ReplayProvider::from_json(b"not json"),
        Err(CryptoSecError::InvalidAiReview(_))
    ));
    assert!(ReplayProvider::from_json(b"{}").is_err());
    let root = fixture_path("cryptosec-rust-basic");
    let snapshot = snapshot_of(&root);
    let findings = vec![unverified_finding(&snapshot.snapshot_id)];
    // A response that breaks the schema fails that area, not the run.
    let provider = replay(vec![json!({"hypotheses": "nope"})]);
    let outcome = run_ai_review(
        &root,
        &snapshot,
        AUDIT_ID,
        &findings,
        &provider,
        &AiReviewOptions::new("replayed-model"),
    )
    .expect("runs");
    assert_eq!(outcome.document["areas"][0]["status"], "failed");
    let mut document = outcome.document.clone();
    document["summary"]["confirmed"] = json!(5);
    assert!(validate_ai_review(&document).is_err());
    let mut document = outcome.document;
    document["schema_version"] = json!("9.9.9");
    assert!(validate_ai_review(&document).is_err());
}

#[test]
fn an_attached_ai_review_reaches_the_manifest_reports_and_signed_bundles() {
    use pcara_cryptosec::{
        build_audit_with_options, build_bundle, load_audit_directory, render_html, render_markdown,
        verify_bundle_bytes, write_audit, AuditOptions,
    };
    let root = fixture_path("cryptosec-evm-basic");
    let scan_result = scan(&root, &ScanConfig::default()).expect("scan");
    let plain = build_audit_with_options(
        &root,
        &scan_result.snapshot,
        scan_result.partial,
        &[],
        &AuditOptions::default(),
    )
    .expect("audit");
    let audit_id = plain.manifest.audit_id.clone();
    // Solidity entry points become areas; the first answer has one finding.
    let mut responses = vec![json!({"hypotheses": [{
        "title": "Entry point reviewed",
        "category": "access-control",
        "severity": "low",
        "claim": "An entry point worth a human look.",
        "citations": [{"path": "src/Missing.sol", "start_line": 1, "end_line": 1, "quote": "contract Missing {"}],
        "related_finding_ids": []
    }]})];
    responses.extend(std::iter::repeat_n(json!({"hypotheses": []}), 40));
    let provider = replay(responses);
    let outcome = run_ai_review(
        &root,
        &scan_result.snapshot,
        &audit_id,
        &[],
        &provider,
        &AiReviewOptions::new("replayed-model"),
    )
    .expect("review");
    let areas = outcome.document["areas"].as_array().expect("areas");
    assert!(!areas.is_empty(), "Solidity entry points are reviewed");
    assert!(areas
        .iter()
        .all(|area| area["reasons"] == json!(["entry-point"])));
    assert_eq!(
        outcome.dropped, 1,
        "a hypothesis without citations is dropped"
    );
    let review_bytes = serde_json::to_vec(&outcome.document).expect("json");

    let product = build_audit_with_options(
        &root,
        &scan_result.snapshot,
        scan_result.partial,
        &[],
        &AuditOptions {
            ai_review_sidecar: Some(review_bytes.clone()),
            ..AuditOptions::default()
        },
    )
    .expect("audit with review");
    assert_eq!(
        product.manifest.audit_id, audit_id,
        "audit identity unchanged"
    );
    assert_eq!(
        product.findings_json, plain.findings_json,
        "findings unchanged"
    );
    let info = product
        .manifest
        .sidecars
        .as_ref()
        .and_then(|sidecars| sidecars.ai_review.as_ref())
        .expect("summary");
    assert_eq!(info.file, "ai-review.json");
    assert_eq!(info.dropped, 1);
    assert!(product
        .manifest
        .artifacts
        .iter()
        .any(|artifact| artifact.kind == "ai-review-json"));
    assert!(product
        .manifest
        .limitations
        .iter()
        .any(|line| line.contains("AI review")));
    let markdown = render_markdown(&product.manifest, &[]);
    assert!(markdown.contains("### AI review: attached"));
    assert!(markdown.contains("#### Appendix: AI candidates"));
    assert!(render_html(&product.manifest, &[]).contains("<h3>AI review: attached</h3>"));

    let dir = tempfile::tempdir().expect("dir");
    let audit_dir = dir.path().join("audit");
    write_audit(&audit_dir, &product, false).expect("write");
    load_audit_directory(&audit_dir).expect("reloads");
    let bundle = build_bundle(&audit_dir, None).expect("bundle");
    assert_eq!(bundle.manifest.files[0].path, "ai-review.json");
    verify_bundle_bytes(&bundle.archive, None).expect("verifies");

    // Edited review file: refused on reload.
    let path = audit_dir.join("ai-review.json");
    let original = fs::read(&path).expect("read");
    let mut edited: Value = serde_json::from_slice(&original).expect("json");
    edited["provider"]["model_requested"] = json!("another-model");
    fs::write(&path, serde_json::to_vec_pretty(&edited).expect("json")).expect("write");
    assert!(load_audit_directory(&audit_dir).is_err());
    fs::write(&path, &original).expect("restore");
    load_audit_directory(&audit_dir).expect("restored");

    // A review of another audit or snapshot is refused.
    let mut other = outcome.document.clone();
    other["audit_id"] = json!(AUDIT_ID);
    let error = build_audit_with_options(
        &root,
        &scan_result.snapshot,
        scan_result.partial,
        &[],
        &AuditOptions {
            ai_review_sidecar: Some(serde_json::to_vec(&other).expect("json")),
            ..AuditOptions::default()
        },
    )
    .expect_err("other audit");
    assert!(error.to_string().contains("made for audit"), "{error}");
    let mut other = outcome.document;
    other["snapshot_id"] =
        json!("pcara:sha256:4444444444444444444444444444444444444444444444444444444444444444");
    let snapshot_id = other["snapshot_id"].clone();
    for finding in other["findings"].as_array_mut().into_iter().flatten() {
        finding["snapshot_id"] = snapshot_id.clone();
    }
    let error = build_audit_with_options(
        &root,
        &scan_result.snapshot,
        scan_result.partial,
        &[],
        &AuditOptions {
            ai_review_sidecar: Some(serde_json::to_vec(&other).expect("json")),
            ..AuditOptions::default()
        },
    )
    .expect_err("other snapshot");
    assert!(
        error.to_string().contains("not the audited snapshot"),
        "{error}"
    );
}
