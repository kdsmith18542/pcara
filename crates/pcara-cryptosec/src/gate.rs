//! Deterministic CI/audit policy gate evaluation.
//!
//! Gates evaluate existing static-audit findings and manual-review evidence
//! only. Passing a gate is not a completed professional audit or proof of
//! absence of vulnerabilities.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::types::{AuditManifest, AuditStatus};
use crate::{valid_finding_status, CryptoSecError};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateOptions {
    pub fail_on_severity: Option<String>,
    pub fail_on_statuses: Vec<String>,
    pub require_reviewed: bool,
}

impl GateOptions {
    pub fn normalized(&self) -> Result<Self, CryptoSecError> {
        let fail_on_severity = match &self.fail_on_severity {
            Some(raw) => {
                let normalized = raw.trim().to_ascii_lowercase();
                if severity_rank(&normalized).is_none() {
                    return Err(CryptoSecError::InvalidGate(format!(
                        "invalid severity '{raw}'; expected critical, high, medium, low or informational"
                    )));
                }
                Some(normalized)
            }
            None => None,
        };
        let mut fail_on_statuses = Vec::new();
        for raw in &self.fail_on_statuses {
            let normalized = raw.trim().to_ascii_lowercase();
            if !valid_finding_status(&normalized) {
                return Err(CryptoSecError::InvalidGate(format!(
                    "invalid finding status '{raw}'"
                )));
            }
            if !fail_on_statuses.contains(&normalized) {
                fail_on_statuses.push(normalized);
            }
        }
        fail_on_statuses.sort();
        if fail_on_severity.is_none() && fail_on_statuses.is_empty() && !self.require_reviewed {
            return Err(CryptoSecError::InvalidGate(
                "gate requires at least one criterion: --fail-on-severity, --fail-on-status or --require-reviewed"
                    .to_string(),
            ));
        }
        Ok(Self {
            fail_on_severity,
            fail_on_statuses,
            require_reviewed: self.require_reviewed,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateViolation {
    pub finding_id: String,
    pub rule_id: String,
    pub severity: String,
    pub status: String,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateSummary {
    pub findings_total: u64,
    pub open_findings: u64,
    pub reviewed_findings: u64,
    pub unreviewed_findings: u64,
    pub violations: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateResult {
    pub ok: bool,
    pub audit_id: String,
    pub snapshot_id: String,
    pub audit_status: String,
    pub criteria: GateOptions,
    pub summary: GateSummary,
    pub violations: Vec<GateViolation>,
    pub warnings: Vec<String>,
}

fn severity_rank(severity: &str) -> Option<u8> {
    match severity {
        "informational" => Some(0),
        "low" => Some(1),
        "medium" => Some(2),
        "high" => Some(3),
        "critical" => Some(4),
        _ => None,
    }
}

fn status_is_open(status: &str) -> bool {
    !matches!(status, "resolved" | "false-positive" | "accepted-risk")
}

fn finding_is_reviewed(finding: &Value) -> bool {
    finding
        .get("evidence")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .any(|evidence| evidence.get("kind").and_then(Value::as_str) == Some("manual-review"))
}

/// Evaluate gate criteria against validated findings and manual-review
/// evidence.
pub fn evaluate_gate(
    manifest: &AuditManifest,
    findings: &[Value],
    options: &GateOptions,
) -> Result<GateResult, CryptoSecError> {
    let criteria = options.normalized()?;
    let severity_threshold = criteria.fail_on_severity.as_deref().and_then(severity_rank);
    let mut violations = Vec::new();
    let mut open_findings = 0u64;
    let mut reviewed_findings = 0u64;
    let mut unreviewed_findings = 0u64;

    for finding in findings {
        let finding_id = finding["finding_id"]
            .as_str()
            .unwrap_or("unknown")
            .to_string();
        let rule_id = finding["rule_id"].as_str().unwrap_or("unknown").to_string();
        let severity = finding["severity"]
            .as_str()
            .unwrap_or("informational")
            .to_string();
        let status = finding["status"]
            .as_str()
            .unwrap_or("candidate")
            .to_string();
        let open = status_is_open(&status);
        let reviewed = finding_is_reviewed(finding);
        if open {
            open_findings += 1;
        }
        if reviewed {
            reviewed_findings += 1;
        } else {
            unreviewed_findings += 1;
        }
        let mut reasons = Vec::new();
        if let Some(threshold) = severity_threshold {
            if open && severity_rank(&severity).unwrap_or(0) >= threshold {
                reasons.push(format!(
                    "severity {} >= {}",
                    severity,
                    criteria.fail_on_severity.as_deref().unwrap_or("threshold")
                ));
            }
        }
        if criteria.fail_on_statuses.contains(&status) {
            reasons.push(format!("status {status}"));
        }
        if criteria.require_reviewed && !reviewed {
            reasons.push("unreviewed (no manual-review evidence)".to_string());
        }
        if !reasons.is_empty() {
            violations.push(GateViolation {
                finding_id,
                rule_id,
                severity,
                status,
                reasons,
            });
        }
    }
    violations.sort_by(|left, right| {
        (
            &left.rule_id,
            &left.finding_id,
            &left.severity,
            &left.status,
        )
            .cmp(&(
                &right.rule_id,
                &right.finding_id,
                &right.severity,
                &right.status,
            ))
    });
    let ok = violations.is_empty();
    let mut warnings = vec![
        "Gate criteria evaluate static-analysis candidates and manual-review evidence only; passing is not a completed professional audit or proof of absence of vulnerabilities."
            .to_string(),
    ];
    if findings.is_empty() {
        warnings.push(
            "No findings are present; passing a gate does not establish that the repository is safe."
                .to_string(),
        );
    }
    if matches!(
        manifest.status,
        AuditStatus::StaticAnalysisNotRun | AuditStatus::StaticAnalysisPartial
    ) {
        warnings.push(format!(
            "Audit status is {}; consider the audit diagnostics and limitations before relying on this gate.",
            manifest.status.as_str()
        ));
    }
    Ok(GateResult {
        ok,
        audit_id: manifest.audit_id.clone(),
        snapshot_id: manifest.snapshot_id.clone(),
        audit_status: manifest.status.as_str().to_string(),
        criteria,
        summary: GateSummary {
            findings_total: findings.len() as u64,
            open_findings,
            reviewed_findings,
            unreviewed_findings,
            violations: violations.len() as u64,
        },
        violations,
        warnings,
    })
}

/// Render a deterministic human-readable gate summary.
pub fn render_gate_text(result: &GateResult) -> String {
    let mut out = String::new();
    let _ = std::fmt::Write::write_fmt(
        &mut out,
        format_args!(
            "pcara cryptosec gate: {} (audit {})\n",
            if result.ok { "PASSED" } else { "FAILED" },
            result.audit_id
        ),
    );
    let _ = std::fmt::Write::write_fmt(
        &mut out,
        format_args!(
            "  criteria: fail_on_severity={}, fail_on_statuses=[{}], require_reviewed={}\n",
            result
                .criteria
                .fail_on_severity
                .as_deref()
                .unwrap_or("none"),
            result.criteria.fail_on_statuses.join(", "),
            result.criteria.require_reviewed
        ),
    );
    let _ = std::fmt::Write::write_fmt(
        &mut out,
        format_args!(
            "  findings: {} total, {} open, {} reviewed, {} unreviewed\n",
            result.summary.findings_total,
            result.summary.open_findings,
            result.summary.reviewed_findings,
            result.summary.unreviewed_findings
        ),
    );
    let _ = std::fmt::Write::write_fmt(
        &mut out,
        format_args!("  violations: {}\n", result.summary.violations),
    );
    for violation in &result.violations {
        let _ = std::fmt::Write::write_fmt(
            &mut out,
            format_args!(
                "  - {} [{} / {}] {}: {}\n",
                violation.finding_id,
                violation.severity,
                violation.status,
                violation.rule_id,
                violation.reasons.join("; ")
            ),
        );
    }
    for warning in &result.warnings {
        let _ = std::fmt::Write::write_fmt(&mut out, format_args!("  warning: {warning}\n"));
    }
    out
}
