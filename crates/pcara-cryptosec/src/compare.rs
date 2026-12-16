//! Deterministic retest comparison between two validated CryptoSec audits.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::AuditManifest;
use crate::CryptoSecError;

pub const COMPARISON_VERSION: &str = "1.0.0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparedFinding {
    pub finding_id: String,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub status: String,
    pub primary_path: String,
    pub primary_line: Option<u64>,
    pub symbol_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PersistingFinding {
    pub baseline: ComparedFinding,
    pub current: ComparedFinding,
    pub status_changed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComparisonSummary {
    pub baseline_total: u64,
    pub current_total: u64,
    pub new_findings: u64,
    pub resolved_findings: u64,
    pub persisting_findings: u64,
    pub status_changed: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditComparison {
    pub schema_version: String,
    pub baseline_audit_id: String,
    pub baseline_snapshot_id: String,
    pub baseline_status: String,
    pub current_audit_id: String,
    pub current_snapshot_id: String,
    pub current_status: String,
    pub summary: ComparisonSummary,
    pub new_findings: Vec<ComparedFinding>,
    pub resolved_findings: Vec<ComparedFinding>,
    pub persisting_findings: Vec<PersistingFinding>,
    pub warnings: Vec<String>,
}

type BaseKey = (String, String, String, String, String);
type MatchKey = (BaseKey, usize);
type GroupedFindings = BTreeMap<BaseKey, Vec<(u64, String, ComparedFinding)>>;

fn compared_finding(finding: &Value) -> ComparedFinding {
    let location = finding["locations"]
        .as_array()
        .and_then(|locations| locations.first());
    let primary_path = location
        .and_then(|location| location["file_path"].as_str())
        .unwrap_or("<unknown>")
        .to_string();
    let primary_line = location.and_then(|location| location["range"]["start_line"].as_u64());
    let symbol_id = location
        .and_then(|location| location["symbol_id"].as_str())
        .filter(|symbol| !symbol.is_empty())
        .map(str::to_string);
    ComparedFinding {
        finding_id: finding["finding_id"]
            .as_str()
            .unwrap_or("unknown")
            .to_string(),
        rule_id: finding["rule_id"].as_str().unwrap_or("unknown").to_string(),
        title: finding["title"].as_str().unwrap_or("").to_string(),
        severity: finding["severity"]
            .as_str()
            .unwrap_or("informational")
            .to_string(),
        status: finding["status"]
            .as_str()
            .unwrap_or("candidate")
            .to_string(),
        primary_path,
        primary_line,
        symbol_id,
    }
}

fn indexed_findings(findings: &[Value]) -> BTreeMap<MatchKey, ComparedFinding> {
    let mut grouped: GroupedFindings = BTreeMap::new();
    for finding in findings {
        let compared = compared_finding(finding);
        let symbol_id = compared.symbol_id.clone().unwrap_or_default();
        let line = finding["locations"]
            .as_array()
            .and_then(|locations| locations.first())
            .and_then(|location| location["range"]["start_line"].as_u64())
            .unwrap_or(0);
        let description = finding["description"].as_str().unwrap_or("").to_string();
        grouped
            .entry((
                compared.rule_id.clone(),
                compared.primary_path.clone(),
                symbol_id,
                compared.title.clone(),
                description,
            ))
            .or_default()
            .push((line, compared.finding_id.clone(), compared));
    }
    let mut indexed = BTreeMap::new();
    for (base, mut entries) in grouped {
        entries.sort_by(|left, right| {
            (left.0, &left.1, &left.2.finding_id).cmp(&(right.0, &right.1, &right.2.finding_id))
        });
        for (occurrence, (_, _, compared)) in entries.into_iter().enumerate() {
            indexed.insert((base.clone(), occurrence), compared);
        }
    }
    indexed
}

fn sort_findings(findings: &mut [ComparedFinding]) {
    findings.sort_by(|left, right| {
        (
            &left.rule_id,
            &left.primary_path,
            left.primary_line.unwrap_or(0),
            &left.finding_id,
        )
            .cmp(&(
                &right.rule_id,
                &right.primary_path,
                right.primary_line.unwrap_or(0),
                &right.finding_id,
            ))
    });
}

/// Compare a baseline and current audit using a conservative match key that
/// excludes snapshot/line-based finding IDs (`rule_id`, primary path, symbol
/// ID when present, title, description, and per-signature occurrence). New and
/// resolved statuses are set-level differences; line/path moves appear as
/// resolved/new rather than being silently equated.
pub fn compare_audits(
    baseline_manifest: &AuditManifest,
    baseline_findings: &[Value],
    current_manifest: &AuditManifest,
    current_findings: &[Value],
) -> Result<AuditComparison, CryptoSecError> {
    let baseline_index = indexed_findings(baseline_findings);
    let current_index = indexed_findings(current_findings);
    let mut new_findings = Vec::new();
    let mut resolved_findings = Vec::new();
    let mut persisting_findings = Vec::new();
    let mut status_changed = 0u64;

    for (key, baseline) in &baseline_index {
        match current_index.get(key) {
            Some(current) => {
                let changed = baseline.status != current.status;
                if changed {
                    status_changed += 1;
                }
                persisting_findings.push(PersistingFinding {
                    baseline: baseline.clone(),
                    current: current.clone(),
                    status_changed: changed,
                });
            }
            None => resolved_findings.push(baseline.clone()),
        }
    }
    for (key, current) in &current_index {
        if !baseline_index.contains_key(key) {
            new_findings.push(current.clone());
        }
    }
    sort_findings(&mut new_findings);
    sort_findings(&mut resolved_findings);
    persisting_findings.sort_by(|left, right| {
        (
            &left.current.rule_id,
            &left.current.primary_path,
            left.current.primary_line.unwrap_or(0),
            &left.current.finding_id,
        )
            .cmp(&(
                &right.current.rule_id,
                &right.current.primary_path,
                right.current.primary_line.unwrap_or(0),
                &right.current.finding_id,
            ))
    });
    Ok(AuditComparison {
        schema_version: COMPARISON_VERSION.to_string(),
        baseline_audit_id: baseline_manifest.audit_id.clone(),
        baseline_snapshot_id: baseline_manifest.snapshot_id.clone(),
        baseline_status: baseline_manifest.status.as_str().to_string(),
        current_audit_id: current_manifest.audit_id.clone(),
        current_snapshot_id: current_manifest.snapshot_id.clone(),
        current_status: current_manifest.status.as_str().to_string(),
        summary: ComparisonSummary {
            baseline_total: baseline_findings.len() as u64,
            current_total: current_findings.len() as u64,
            new_findings: new_findings.len() as u64,
            resolved_findings: resolved_findings.len() as u64,
            persisting_findings: persisting_findings.len() as u64,
            status_changed,
        },
        new_findings,
        resolved_findings,
        persisting_findings,
        warnings: vec![
            "Comparison is a deterministic finding-set diff using conservative match keys; it does not prove fixes, validate findings, or establish absence of vulnerabilities."
                .to_string(),
        ],
    })
}

fn markdown_cell(value: &str) -> String {
    value.replace('|', "\\|").replace(['\n', '\r'], " ")
}

fn write_finding_list(out: &mut String, findings: &[ComparedFinding]) {
    if findings.is_empty() {
        let _ = writeln!(out, "None.");
        let _ = writeln!(out);
        return;
    }
    for finding in findings {
        let location = match finding.primary_line {
            Some(line) => format!("`{}:{}`", finding.primary_path, line),
            None => format!("`{}`", finding.primary_path),
        };
        let _ = writeln!(
            out,
            "- `{}` — {} ({} / {}; {}) — `{}`",
            finding.rule_id,
            finding.title,
            finding.severity,
            finding.status,
            location,
            finding.finding_id
        );
    }
    let _ = writeln!(out);
}

/// Render a deterministic Markdown retest comparison report.
pub fn render_comparison_markdown(comparison: &AuditComparison) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# CryptoSec retest comparison");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "> **Static-analysis warning:** This comparison diffs static-audit findings and manual-review statuses only; it is not a completed professional audit or proof that changes are fixed."
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "| Field | Baseline | Current |");
    let _ = writeln!(out, "|---|---|---|");
    let _ = writeln!(
        out,
        "| Audit ID | `{}` | `{}` |",
        comparison.baseline_audit_id, comparison.current_audit_id
    );
    let _ = writeln!(
        out,
        "| Snapshot ID | `{}` | `{}` |",
        comparison.baseline_snapshot_id, comparison.current_snapshot_id
    );
    let _ = writeln!(
        out,
        "| Audit status | `{}` | `{}` |",
        comparison.baseline_status, comparison.current_status
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "## Summary");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Metric | Count |");
    let _ = writeln!(out, "|---|---:|");
    let _ = writeln!(
        out,
        "| Baseline findings | {} |",
        comparison.summary.baseline_total
    );
    let _ = writeln!(
        out,
        "| Current findings | {} |",
        comparison.summary.current_total
    );
    let _ = writeln!(out, "| New | {} |", comparison.summary.new_findings);
    let _ = writeln!(
        out,
        "| Resolved | {} |",
        comparison.summary.resolved_findings
    );
    let _ = writeln!(
        out,
        "| Persisting | {} |",
        comparison.summary.persisting_findings
    );
    let _ = writeln!(
        out,
        "| Status changed | {} |",
        comparison.summary.status_changed
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "## New findings");
    let _ = writeln!(out);
    write_finding_list(&mut out, &comparison.new_findings);
    let _ = writeln!(out, "## Resolved findings");
    let _ = writeln!(out);
    write_finding_list(&mut out, &comparison.resolved_findings);
    let _ = writeln!(out, "## Persisting findings");
    let _ = writeln!(out);
    if comparison.persisting_findings.is_empty() {
        let _ = writeln!(out, "None.");
        let _ = writeln!(out);
    } else {
        for persisting in &comparison.persisting_findings {
            let transition = if persisting.status_changed {
                format!(
                    "status `{}` → `{}`",
                    persisting.baseline.status, persisting.current.status
                )
            } else {
                format!("status `{}`", persisting.current.status)
            };
            let location = match persisting.current.primary_line {
                Some(line) => format!(
                    "`{}:{}`",
                    markdown_cell(&persisting.current.primary_path),
                    line
                ),
                None => format!("`{}`", markdown_cell(&persisting.current.primary_path)),
            };
            let _ = writeln!(
                out,
                "- `{}` — {} ({}; {}; {}) — baseline `{}` → current `{}`",
                persisting.current.rule_id,
                persisting.current.title,
                persisting.current.severity,
                transition,
                location,
                persisting.baseline.finding_id,
                persisting.current.finding_id
            );
        }
        let _ = writeln!(out);
    }
    for warning in &comparison.warnings {
        let _ = writeln!(out, "> **Note:** {}", markdown_cell(warning));
    }
    let _ = writeln!(out);
    out
}
