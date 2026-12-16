//! Deterministic Markdown report rendering for CryptoSec static audits.

use std::fmt::Write as _;

use serde_json::Value;

use crate::types::{AuditManifest, AuditStatus};

fn cell(value: &str) -> String {
    value.replace('|', "\\|").replace(['\n', '\r'], " ")
}

fn joined_or_unknown(values: &[String]) -> String {
    if values.is_empty() {
        "unknown".to_string()
    } else {
        values
            .iter()
            .map(|value| format!("`{}`", value))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn status_explanation(status: AuditStatus) -> &'static str {
    match status {
        AuditStatus::StaticAnalysisNotRun => {
            "No static analyzer results were supplied. This manifest records project classification and scope only."
        }
        AuditStatus::StaticAnalysisImported => {
            "Static analyzer results were imported and normalized. Findings remain static candidates unless a source tool supplied another valid status."
        }
        AuditStatus::StaticAnalysisPartial => {
            "Static analyzer results were imported, but the PCARA snapshot, Solidity parse status, or analyzer import reported partial/error conditions listed below."
        }
    }
}

fn render_location(location: &Value) -> String {
    let file_path = location["file_path"].as_str().unwrap_or("<unknown>");
    let range = location.get("range");
    let line = range
        .and_then(|range| range.get("start_line"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let column = range
        .and_then(|range| range.get("start_column"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut rendered = format!("`{file_path}:{line}:{column}`");
    if let Some(symbol_id) = location.get("symbol_id").and_then(Value::as_str) {
        let _ = write!(rendered, " (symbol `{symbol_id}`)");
    } else if let Some(node_id) = location.get("graph_node_id").and_then(Value::as_str) {
        let _ = write!(rendered, " (graph node `{node_id}`)");
    }
    rendered
}

pub(crate) fn render_markdown(manifest: &AuditManifest, findings: &[Value]) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# CryptoSec EVM static audit — `{}`",
        manifest.project.repository.root_name
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "> **Static-analysis warning:** The output contains static analysis candidates only; it is **not** a completed professional audit or proof that the repository is vulnerability-free."
    );
    let _ = writeln!(out, ">");
    let _ = writeln!(
        out,
        "> **Audit status:** `{}` — {}",
        manifest.status.as_str(),
        status_explanation(manifest.status)
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "## Audit identity");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Field | Value |");
    let _ = writeln!(out, "|---|---|");
    let _ = writeln!(out, "| Audit ID | `{}` |", manifest.audit_id);
    let _ = writeln!(out, "| Snapshot ID | `{}` |", manifest.snapshot_id);
    let _ = writeln!(
        out,
        "| Producer | `{}@{}` |",
        manifest.producer.product, manifest.producer.version
    );
    let _ = writeln!(
        out,
        "| Repository | `{}` |",
        cell(&manifest.project.repository.root_name)
    );
    let _ = writeln!(
        out,
        "| VCS | `{}` |",
        cell(&manifest.project.repository.vcs)
    );
    let _ = writeln!(
        out,
        "| Commit | {} |",
        manifest
            .project
            .repository
            .commit_sha
            .as_deref()
            .map(|value| format!("`{value}`"))
            .unwrap_or_else(|| "unknown".to_string())
    );
    let _ = writeln!(
        out,
        "| Tree hash | {} |",
        manifest
            .project
            .repository
            .tree_hash
            .as_deref()
            .map(|value| format!("`{value}`"))
            .unwrap_or_else(|| "unknown".to_string())
    );
    let _ = writeln!(
        out,
        "| Working tree dirty | {} |",
        manifest
            .project
            .repository
            .dirty
            .map(|value| if value { "yes" } else { "no" })
            .unwrap_or("unknown")
    );
    let _ = writeln!(
        out,
        "| Frameworks | {} |",
        joined_or_unknown(&manifest.project.frameworks)
    );
    let _ = writeln!(out, "| Ecosystem | `{}` |", manifest.project.ecosystem);
    let _ = writeln!(out);

    let _ = writeln!(out, "## Compiler configuration (static inspection)");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- Foundry `solc_version`: {}",
        manifest
            .project
            .compiler
            .foundry_solc
            .as_deref()
            .map(|value| format!("`{value}`"))
            .unwrap_or_else(|| "unknown".to_string())
    );
    let _ = writeln!(
        out,
        "- Hardhat Solidity versions: {}",
        joined_or_unknown(&manifest.project.compiler.hardhat_solc_versions)
    );
    let _ = writeln!(
        out,
        "- EVM versions: {}",
        joined_or_unknown(&manifest.project.compiler.evm_versions)
    );
    let _ = writeln!(
        out,
        "- Solidity pragmas: {}",
        joined_or_unknown(&manifest.project.compiler.pragma_versions)
    );
    if manifest.project.config_files.is_empty() {
        let _ = writeln!(out, "- Configuration files: none detected");
    } else {
        let _ = writeln!(out, "- Configuration files:");
        for path in &manifest.project.config_files {
            let _ = writeln!(out, "  - `{path}`");
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Configuration and pragma values are extracted statically; project configuration files are not executed."
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "## Scope");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Category | Files |");
    let _ = writeln!(out, "|---|---:|");
    let _ = writeln!(
        out,
        "| Sourced Solidity files | {} |",
        manifest.scope.source_files.len()
    );
    let _ = writeln!(
        out,
        "| Test Solidity files | {} |",
        manifest.scope.test_files.len()
    );
    let _ = writeln!(
        out,
        "| Configuration files | {} |",
        manifest.scope.config_files.len()
    );
    let _ = writeln!(
        out,
        "| Total Solidity files | {} |",
        manifest.scope.solidity_file_count
    );
    let _ = writeln!(out);
    for (heading, files) in [
        ("Solidity source files", &manifest.scope.source_files),
        ("Solidity test files", &manifest.scope.test_files),
        ("Configuration files", &manifest.scope.config_files),
    ] {
        if files.is_empty() {
            continue;
        }
        let _ = writeln!(out, "### {heading}");
        let _ = writeln!(out);
        let _ = writeln!(out, "| Path | Parse status | SHA-256 (prefix) |");
        let _ = writeln!(out, "|---|---|---|");
        for file in files {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}` |",
                cell(&file.path),
                file.parse_status,
                &file.content_sha256[..file.content_sha256.len().min(12)]
            );
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "## Coverage");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Metric | Value |");
    let _ = writeln!(out, "|---|---:|");
    let _ = writeln!(
        out,
        "| PCARA snapshot completeness | `{}` |",
        manifest.coverage.snapshot_completeness
    );
    let _ = writeln!(
        out,
        "| Snapshot files / analysed | {} / {} |",
        manifest.coverage.snapshot_file_count, manifest.coverage.snapshot_analyzed_file_count
    );
    let _ = writeln!(
        out,
        "| Solidity files parsed / partial / failed | {} / {} / {} |",
        manifest.coverage.solidity_files_parsed,
        manifest.coverage.solidity_files_partial,
        manifest.coverage.solidity_files_failed
    );
    let _ = writeln!(
        out,
        "| Static analyzer results supplied | {} |",
        if manifest.coverage.static_analysis_supplied {
            "yes"
        } else {
            "no"
        }
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "No automated build, test, fuzz, symbolic execution, fork simulation, exploit reproduction or line-coverage measurement was performed by this module."
    );
    let _ = writeln!(out);

    let _ = writeln!(out, "## Tools and provenance");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "- PCARA engine: `{}@{}`",
        manifest.tools.pcara.product, manifest.tools.pcara.version
    );
    let parser_summary = manifest
        .tools
        .parser_versions
        .iter()
        .map(|parser| {
            format!(
                "{} {} ({})",
                parser.language_id, parser.parser_version, parser.grammar
            )
        })
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(
        out,
        "- Parser versions: {}",
        if parser_summary.is_empty() {
            "unknown".to_string()
        } else {
            parser_summary
        }
    );
    if manifest.tools.analyzers.is_empty() {
        let _ = writeln!(out, "- Analyzers: none supplied");
    } else {
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "| Analyzer | Version | Format | Input | SHA-256 (prefix) | Results |"
        );
        let _ = writeln!(out, "|---|---|---|---|---|---:|");
        for analyzer in &manifest.tools.analyzers {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}` | `{}` | `{}` | {} |",
                cell(&analyzer.name),
                cell(&analyzer.version),
                analyzer.format,
                cell(&analyzer.input_file),
                &analyzer.input_sha256[..analyzer.input_sha256.len().min(12)],
                analyzer.result_count
            );
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Findings summary");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Metric | Count |");
    let _ = writeln!(out, "|---|---:|");
    let _ = writeln!(out, "| Total | {} |", manifest.findings_summary.total);
    let _ = writeln!(
        out,
        "| Candidate | {} |",
        manifest.findings_summary.candidate_count
    );
    let _ = writeln!(
        out,
        "| Validated | {} |",
        manifest.findings_summary.validated_count
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "| Severity | Count |");
    let _ = writeln!(out, "|---|---:|");
    for (severity, count) in &manifest.findings_summary.by_severity {
        let _ = writeln!(out, "| `{severity}` | {count} |");
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "| Status | Count |");
    let _ = writeln!(out, "|---|---:|");
    for (status, count) in &manifest.findings_summary.by_status {
        let _ = writeln!(out, "| `{status}` | {count} |");
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Findings");
    let _ = writeln!(out);
    if findings.is_empty() {
        if manifest.status == AuditStatus::StaticAnalysisNotRun {
            let _ = writeln!(
                out,
                "No static analyzer results were supplied; no findings were imported."
            );
        } else {
            let _ = writeln!(
                out,
                "No static findings were reported by the supplied analyzer input. This does **not** establish that the project is vulnerability-free."
            );
        }
        let _ = writeln!(out);
    } else {
        for (index, finding) in findings.iter().enumerate() {
            let rule_id = finding["rule_id"].as_str().unwrap_or("UNKNOWN");
            let title = finding["title"].as_str().unwrap_or(rule_id);
            let severity = finding["severity"].as_str().unwrap_or("unknown");
            let status = finding["status"].as_str().unwrap_or("candidate");
            let confidence = finding["confidence"].as_str().unwrap_or("unassessed");
            let _ = writeln!(
                out,
                "### {}. [{severity} / {status}] `{rule_id}` — {}",
                index + 1,
                cell(title)
            );
            let _ = writeln!(out);
            let _ = writeln!(out, "- Confidence: `{confidence}`");
            let _ = writeln!(
                out,
                "- Finding ID: `{}`",
                finding["finding_id"].as_str().unwrap_or("unknown")
            );
            if let Some(locations) = finding.get("locations").and_then(Value::as_array) {
                for location in locations {
                    let _ = writeln!(out, "- Location: {}", render_location(location));
                }
            }
            if let Some(entities) = finding.get("graph_entities").and_then(Value::as_array) {
                if !entities.is_empty() {
                    let names = entities
                        .iter()
                        .filter_map(Value::as_str)
                        .map(|value| format!("`{value}`"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    let _ = writeln!(out, "- Graph entities: {names}");
                }
            }
            if let Some(evidence) = finding.get("evidence").and_then(Value::as_array) {
                for record in evidence {
                    let tool = record["tool"].as_str().unwrap_or("unknown");
                    let version = record["tool_version"].as_str().unwrap_or("unknown");
                    let kind = record["kind"].as_str().unwrap_or("unknown");
                    let _ = writeln!(out, "- Evidence: `{tool}@{version}` ({kind})");
                    if kind == "manual-review" {
                        if let Some(rationale) = record.get("description").and_then(Value::as_str) {
                            let _ = writeln!(out, "  - Rationale: {}", cell(rationale));
                        }
                        if let Some(facts) = record.get("facts") {
                            let reviewer = facts["reviewer"].as_str().unwrap_or("unknown");
                            let status = facts["status"].as_str().unwrap_or("unknown");
                            let previous = facts["previous_status"].as_str().unwrap_or("unknown");
                            let _ = writeln!(
                                out,
                                "  - Reviewer: `{reviewer}`; status: `{previous}` → `{status}`"
                            );
                            if let Some(reviewed_at) = facts["reviewed_at"].as_str() {
                                let _ = writeln!(out, "  - Reviewed at: `{reviewed_at}`");
                            }
                            if let Some(refs) = facts["evidence_refs"].as_array() {
                                if !refs.is_empty() {
                                    let refs = refs
                                        .iter()
                                        .filter_map(Value::as_str)
                                        .map(|value| format!("`{}`", value.replace('`', "'")))
                                        .collect::<Vec<_>>()
                                        .join(", ");
                                    let _ = writeln!(out, "  - Evidence references: {refs}");
                                }
                            }
                        }
                    }
                }
            }
            if let Some(description) = finding["description"].as_str() {
                let _ = writeln!(out);
                let _ = writeln!(out, "**Description**");
                let _ = writeln!(out);
                for line in description.lines() {
                    let _ = writeln!(out, "> {}", line.replace('`', "'"));
                }
            }
            if let Some(limitations) = finding.get("limitations").and_then(Value::as_array) {
                if !limitations.is_empty() {
                    let _ = writeln!(out);
                    let _ = writeln!(out, "**Finding limitations**");
                    let _ = writeln!(out);
                    for limitation in limitations.iter().filter_map(Value::as_str) {
                        let _ = writeln!(out, "- {limitation}");
                    }
                }
            }
            let _ = writeln!(out);
        }
    }

    let _ = writeln!(out, "## Threat model");
    let _ = writeln!(out);
    let _ = writeln!(out, "- Status: `{}`", manifest.threat_model.status);
    for (heading, values) in [
        ("Assets", &manifest.threat_model.assets),
        ("Actors", &manifest.threat_model.actors),
        ("Trust boundaries", &manifest.threat_model.trust_boundaries),
        ("Assumptions", &manifest.threat_model.assumptions),
    ] {
        if values.is_empty() {
            let _ = writeln!(out, "- {heading}: none specified");
        } else {
            let _ = writeln!(out, "- {heading}:");
            for value in values {
                let _ = writeln!(out, "  - {}", cell(value));
            }
        }
    }
    let _ = writeln!(out);

    let _ = writeln!(out, "## Limitations");
    let _ = writeln!(out);
    for limitation in &manifest.limitations {
        let _ = writeln!(out, "- {limitation}");
    }
    let _ = writeln!(out);

    if !manifest.unknowns.is_empty() {
        let _ = writeln!(out, "## Unknowns");
        let _ = writeln!(out);
        for unknown in &manifest.unknowns {
            let _ = writeln!(out, "- {unknown}");
        }
        let _ = writeln!(out);
    }

    if !manifest.diagnostics.is_empty() {
        let _ = writeln!(out, "## Diagnostics");
        let _ = writeln!(out);
        for diagnostic in &manifest.diagnostics {
            let location = match (&diagnostic.path, diagnostic.line) {
                (Some(path), Some(line)) => format!(" (`{path}:{line}`)"),
                (Some(path), None) => format!(" (`{path}`)"),
                _ => String::new(),
            };
            let _ = writeln!(
                out,
                "- `{}` `{}`{} — {}",
                diagnostic.severity, diagnostic.code, location, diagnostic.message
            );
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "## Artifacts");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Kind | File | SHA-256 |");
    let _ = writeln!(out, "|---|---|---|");
    for artifact in &manifest.artifacts {
        let _ = writeln!(
            out,
            "| `{}` | `{}` | `{}` |",
            artifact.kind, artifact.file, artifact.sha256
        );
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "_Generated by `pcara-cryptosec` {} (CryptoSec module for PCARA). Static candidates only._",
        manifest.producer.version
    );
    out
}
