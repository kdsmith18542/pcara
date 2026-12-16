use std::fs;
use std::path::{Path, PathBuf};

use pcara_core::{scan, ScanConfig};
use pcara_cryptosec::{
    apply_triage, build_audit, compare_audits, evaluate_gate, export_triage_decisions,
    parse_triage_decisions, render_comparison_markdown, render_gate_text,
    render_triage_decisions_json, AnalyzerInput, AuditProduct, AuditStatus, CryptoSecError,
    GateOptions,
};
use serde_json::{json, Value};

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../fixtures")
        .join(name)
        .canonicalize()
        .expect("fixture exists")
}

fn fixture_bytes(name: &str) -> Vec<u8> {
    fs::read(fixture_path(name)).expect("fixture readable")
}

fn fixture_product(with_slither: bool) -> AuditProduct {
    let root = fixture_path("cryptosec-evm-basic");
    let scan_result = scan(&root, &ScanConfig::default()).expect("fixture scan");
    let inputs = if with_slither {
        vec![AnalyzerInput::slither_json(
            "slither.json",
            fixture_bytes("cryptosec-evm-basic/slither.json"),
            Some("0.11.5".to_string()),
        )]
    } else {
        Vec::new()
    };
    build_audit(&root, &scan_result.snapshot, scan_result.partial, &inputs)
        .expect("fixture product")
}

fn product_findings(product: &AuditProduct) -> Vec<Value> {
    serde_json::from_str(&product.findings_json).expect("findings JSON")
}

fn triage(product: &AuditProduct, decisions: Value) -> AuditProduct {
    let parsed = parse_triage_decisions(
        &serde_json::to_vec(&json!({ "decisions": decisions })).expect("decisions JSON"),
    )
    .expect("decisions parse");
    apply_triage(&product.manifest, product_findings(product), &parsed).expect("apply triage")
}

#[test]
fn gate_evaluates_severity_status_and_review_policy() {
    let product = fixture_product(true);
    let findings = product_findings(&product);
    let mut fail_high = GateOptions {
        fail_on_severity: Some("HIGH".to_string()),
        fail_on_statuses: Vec::new(),
        require_reviewed: false,
    };
    let result = evaluate_gate(&product.manifest, &findings, &fail_high).expect("gate");
    assert!(!result.ok);
    assert_eq!(result.summary.findings_total, 2);
    assert_eq!(result.summary.open_findings, 2);
    assert_eq!(result.summary.reviewed_findings, 0);
    assert_eq!(result.summary.unreviewed_findings, 2);
    assert_eq!(result.summary.violations, 1);
    assert_eq!(result.violations[0].severity, "high");
    assert!(result.violations[0]
        .reasons
        .iter()
        .any(|reason| reason.contains("severity high >= high")));
    assert_eq!(result.criteria.fail_on_severity.as_deref(), Some("high"));
    assert!(render_gate_text(&result).contains("FAILED"));

    fail_high.fail_on_severity = Some("critical".to_string());
    let passed = evaluate_gate(&product.manifest, &findings, &fail_high).expect("gate critical");
    assert!(passed.ok);
    assert!(render_gate_text(&passed).contains("PASSED"));

    let fail_status = GateOptions {
        fail_on_severity: None,
        fail_on_statuses: vec!["candidate".to_string(), "candidate".to_string()],
        require_reviewed: false,
    };
    let status_result = evaluate_gate(&product.manifest, &findings, &fail_status).expect("gate");
    assert!(!status_result.ok);
    assert_eq!(status_result.summary.violations, 2);
    assert_eq!(status_result.criteria.fail_on_statuses, vec!["candidate"]);

    let require_review = GateOptions {
        fail_on_severity: None,
        fail_on_statuses: Vec::new(),
        require_reviewed: true,
    };
    let review_result = evaluate_gate(&product.manifest, &findings, &require_review).expect("gate");
    assert!(!review_result.ok);
    assert_eq!(review_result.summary.violations, 2);

    let reentrancy_id = findings
        .iter()
        .find(|finding| finding["rule_id"] == "CRYPTOSEC.SLITHER.REENTRANCY-ETH")
        .expect("reentrancy")["finding_id"]
        .as_str()
        .expect("id")
        .to_string();
    let other_id = findings
        .iter()
        .find(|finding| finding["finding_id"] != reentrancy_id.as_str())
        .expect("other")["finding_id"]
        .as_str()
        .expect("id")
        .to_string();
    let triaged = triage(
        &product,
        json!([
            {
                "finding_id": reentrancy_id,
                "status": "needs-review",
                "reviewer": "reviewer-one",
                "rationale": "Review reentrancy candidate.",
                "evidence_refs": ["tests/Vault.reentrancy.t.sol"]
            },
            {
                "finding_id": other_id,
                "status": "validated",
                "reviewer": "reviewer-two",
                "rationale": "Validated low finding.",
                "reviewed_at": "2026-12-15T18:00:00Z"
            }
        ]),
    );
    let triaged_findings = product_findings(&triaged);
    let reviewed = evaluate_gate(&triaged.manifest, &triaged_findings, &require_review)
        .expect("reviewed gate");
    assert!(reviewed.ok);
    assert_eq!(reviewed.summary.reviewed_findings, 2);
    assert_eq!(reviewed.summary.unreviewed_findings, 0);

    let severity_after =
        evaluate_gate(&triaged.manifest, &triaged_findings, &fail_high).expect("severity gate");
    assert!(severity_after.ok);

    let candidate_gate =
        evaluate_gate(&triaged.manifest, &triaged_findings, &fail_status).expect("status gate");
    assert!(candidate_gate.ok);
    assert_eq!(candidate_gate.audit_status, "static-analysis-imported");

    let closed = triage(
        &product,
        json!([
            {
                "finding_id": reentrancy_id,
                "status": "false-positive",
                "reviewer": "reviewer-one",
                "rationale": "Confirmed not exploitable."
            },
            {
                "finding_id": other_id,
                "status": "resolved",
                "reviewer": "reviewer-two",
                "rationale": "Fixed in follow-up commit."
            }
        ]),
    );
    let closed_findings = product_findings(&closed);
    let closed_result = evaluate_gate(&closed.manifest, &closed_findings, &fail_high)
        .expect("closed severity gate");
    assert!(closed_result.ok);
    assert_eq!(closed_result.summary.open_findings, 0);

    assert!(matches!(
        evaluate_gate(
            &product.manifest,
            &findings,
            &GateOptions {
                fail_on_severity: Some("severe".to_string()),
                fail_on_statuses: Vec::new(),
                require_reviewed: false,
            }
        ),
        Err(CryptoSecError::InvalidGate(_))
    ));
    assert!(matches!(
        evaluate_gate(
            &product.manifest,
            &findings,
            &GateOptions {
                fail_on_severity: None,
                fail_on_statuses: vec!["bogus".to_string()],
                require_reviewed: false,
            }
        ),
        Err(CryptoSecError::InvalidGate(_))
    ));
    assert!(matches!(
        evaluate_gate(
            &product.manifest,
            &findings,
            &GateOptions {
                fail_on_severity: None,
                fail_on_statuses: Vec::new(),
                require_reviewed: false,
            }
        ),
        Err(CryptoSecError::InvalidGate(_))
    ));

    let no_analyzer = fixture_product(false);
    let empty_findings = product_findings(&no_analyzer);
    let empty_result = evaluate_gate(
        &no_analyzer.manifest,
        &empty_findings,
        &GateOptions {
            fail_on_severity: Some("high".to_string()),
            fail_on_statuses: Vec::new(),
            require_reviewed: false,
        },
    )
    .expect("empty gate");
    assert!(empty_result.ok);
    assert!(empty_result
        .warnings
        .iter()
        .any(|warning| warning.contains("No findings")));
    assert!(empty_result
        .warnings
        .iter()
        .any(|warning| warning.contains("static-analysis-not-run")));
    assert_eq!(
        no_analyzer.manifest.status,
        AuditStatus::StaticAnalysisNotRun
    );
}

#[test]
fn compare_audits_classifies_new_resolved_persisting_and_status_changes() {
    let baseline = fixture_product(true);
    let empty = fixture_product(false);
    let baseline_findings = product_findings(&baseline);
    let empty_findings = product_findings(&empty);

    let resolved = compare_audits(
        &baseline.manifest,
        &baseline_findings,
        &empty.manifest,
        &empty_findings,
    )
    .expect("resolved comparison");
    assert_eq!(resolved.summary.baseline_total, 2);
    assert_eq!(resolved.summary.current_total, 0);
    assert_eq!(resolved.summary.new_findings, 0);
    assert_eq!(resolved.summary.resolved_findings, 2);
    assert_eq!(resolved.summary.persisting_findings, 0);
    assert_eq!(resolved.resolved_findings.len(), 2);
    assert!(resolved.resolved_findings[0]
        .rule_id
        .starts_with("CRYPTOSEC."));
    assert_eq!(resolved.warnings.len(), 1);

    let new = compare_audits(
        &empty.manifest,
        &empty_findings,
        &baseline.manifest,
        &baseline_findings,
    )
    .expect("new comparison");
    assert_eq!(new.summary.new_findings, 2);
    assert_eq!(new.summary.resolved_findings, 0);
    assert_eq!(new.new_findings.len(), 2);

    let reentrancy_id = baseline_findings
        .iter()
        .find(|finding| finding["rule_id"] == "CRYPTOSEC.SLITHER.REENTRANCY-ETH")
        .expect("reentrancy")["finding_id"]
        .as_str()
        .expect("id")
        .to_string();
    let triaged = triage(
        &baseline,
        json!([{
            "finding_id": reentrancy_id,
            "status": "needs-review",
            "reviewer": "comparison-reviewer",
            "rationale": "Status changed between audits.",
            "evidence_refs": ["tests/Vault.reentrancy.t.sol"]
        }]),
    );
    let triaged_findings = product_findings(&triaged);
    let persisting = compare_audits(
        &baseline.manifest,
        &baseline_findings,
        &triaged.manifest,
        &triaged_findings,
    )
    .expect("persisting comparison");
    assert_eq!(persisting.summary.new_findings, 0);
    assert_eq!(persisting.summary.resolved_findings, 0);
    assert_eq!(persisting.summary.persisting_findings, 2);
    assert_eq!(persisting.summary.status_changed, 1);
    let changed = persisting
        .persisting_findings
        .iter()
        .find(|entry| entry.status_changed)
        .expect("status changed entry");
    assert_eq!(changed.baseline.status, "candidate");
    assert_eq!(changed.current.status, "needs-review");
    assert_eq!(changed.baseline.finding_id, changed.current.finding_id);

    let markdown = render_comparison_markdown(&persisting);
    assert!(markdown.starts_with("# CryptoSec retest comparison"));
    assert!(markdown.contains("Static-analysis warning"));
    assert!(markdown.contains("| Persisting | 2 |"));
    assert!(markdown.contains("status `candidate` → `needs-review`"));
    assert!(markdown.contains("CRYPTOSEC.SLITHER.REENTRANCY-ETH"));
    assert_eq!(markdown, render_comparison_markdown(&persisting));
    let resolved_markdown = render_comparison_markdown(&resolved);
    assert!(resolved_markdown.contains("## New findings\n\nNone."));
    assert!(resolved_markdown.contains("| Resolved | 2 |"));
}

#[test]
fn decisions_export_round_trips_latest_manual_review_history() {
    let product = fixture_product(true);
    let findings = product_findings(&product);
    let reentrancy_id = findings
        .iter()
        .find(|finding| finding["rule_id"] == "CRYPTOSEC.SLITHER.REENTRANCY-ETH")
        .expect("reentrancy")["finding_id"]
        .as_str()
        .expect("id")
        .to_string();
    let other_id = findings
        .iter()
        .find(|finding| finding["finding_id"] != reentrancy_id.as_str())
        .expect("other")["finding_id"]
        .as_str()
        .expect("id")
        .to_string();
    let untriaged = export_triage_decisions(&findings).expect("empty export");
    assert!(untriaged.is_empty());
    assert_eq!(
        render_triage_decisions_json(&untriaged).expect("empty JSON"),
        "{\n  \"decisions\": []\n}\n"
    );

    let triaged = triage(
        &product,
        json!([
            {
                "finding_id": reentrancy_id,
                "status": "needs-review",
                "reviewer": "reviewer-one",
                "rationale": "Inspect external call ordering.",
                "reviewed_at": "2026-12-15T17:00:00Z",
                "evidence_refs": ["tests/Vault.reentrancy.t.sol"]
            },
            {
                "finding_id": other_id,
                "status": "validated",
                "reviewer": "reviewer-two",
                "rationale": "Validated with a local check."
            }
        ]),
    );
    let triaged_findings = product_findings(&triaged);
    let exported = export_triage_decisions(&triaged_findings).expect("export decisions");
    assert_eq!(exported.len(), 2);
    assert!(exported
        .windows(2)
        .all(|pair| pair[0].finding_id <= pair[1].finding_id));
    let json_text = render_triage_decisions_json(&exported).expect("render decisions");
    let parsed =
        parse_triage_decisions(json_text.as_bytes()).expect("export parses as triage input");
    assert_eq!(parsed, exported);
    let reapplied = apply_triage(&triaged.manifest, triaged_findings.clone(), &parsed)
        .expect("reapply exported decisions");
    assert_eq!(reapplied.findings_json, triaged.findings_json);
    assert_eq!(reapplied.manifest.audit_id, triaged.manifest.audit_id);

    let markdown = pcara_cryptosec::render_markdown(&triaged.manifest, &triaged_findings);
    assert!(markdown.contains("| With manual-review evidence | 2 |"));
    assert!(markdown.contains("| Without manual-review evidence | 0 |"));
    let html = pcara_cryptosec::render_html(&triaged.manifest, &triaged_findings);
    assert!(html.contains("<h2>Review progress</h2>"));
    assert!(html.contains("<strong>2</strong> of <strong>2</strong> finding(s) have"));
}
