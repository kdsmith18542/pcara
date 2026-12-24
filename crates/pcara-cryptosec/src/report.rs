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

fn status_explanation(status: AuditStatus, language: &str) -> String {
    match status {
        AuditStatus::StaticAnalysisNotRun => {
            "No static analyzer results were supplied. This manifest records project classification and scope only.".to_string()
        }
        AuditStatus::StaticAnalysisImported => {
            "Static analyzer results were imported and normalized. Findings remain static candidates unless a source tool supplied another valid status.".to_string()
        }
        AuditStatus::StaticAnalysisPartial => format!(
            "Static analyzer results were imported, but the PCARA snapshot, {language} parse status, or analyzer import reported partial/error conditions listed below."
        ),
    }
}

/// Total files of the audited languages (Solidity, Rust, or both).
fn audited_file_total(manifest: &AuditManifest) -> u64 {
    manifest.scope.solidity_file_count + manifest.scope.rust_file_count.unwrap_or(0)
}

/// One "parsed / partial / failed" row per audited language.
fn parse_count_rows(manifest: &AuditManifest) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    if manifest.project.has_solidity() {
        rows.push((
            "Solidity files parsed / partial / failed".to_string(),
            format!(
                "{} / {} / {}",
                manifest.coverage.solidity_files_parsed,
                manifest.coverage.solidity_files_partial,
                manifest.coverage.solidity_files_failed
            ),
        ));
    }
    if let Some(counts) = &manifest.coverage.rust_files {
        rows.push((
            "Rust files parsed / partial / failed".to_string(),
            format!("{} / {} / {}", counts.parsed, counts.partial, counts.failed),
        ));
    }
    rows
}

fn rust_packages(manifest: &AuditManifest) -> Vec<String> {
    manifest
        .project
        .rust
        .as_ref()
        .map(|rust| {
            rust.packages
                .iter()
                .map(|package| match &package.version {
                    Some(version) => {
                        format!("{}@{} ({})", package.name, version, package.manifest_path)
                    }
                    None => format!("{} ({})", package.name, package.manifest_path),
                })
                .collect()
        })
        .unwrap_or_default()
}

fn rust_toolchain(manifest: &AuditManifest) -> &str {
    manifest
        .project
        .rust
        .as_ref()
        .and_then(|rust| rust.toolchain.as_deref())
        .unwrap_or("unknown")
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

pub fn render_markdown(manifest: &AuditManifest, findings: &[Value]) -> String {
    let mut out = String::new();
    let language = manifest.project.language_label();
    let _ = writeln!(
        out,
        "# CryptoSec {} static audit — `{}`",
        manifest.project.audit_label(),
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
        status_explanation(manifest.status, language)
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

    if manifest.project.has_rust() {
        let _ = writeln!(out, "## Toolchain and packages (static inspection)");
        let _ = writeln!(out);
        let _ = writeln!(out, "- Rust toolchain: `{}`", rust_toolchain(manifest));
        let packages = rust_packages(manifest);
        if packages.is_empty() {
            let _ = writeln!(out, "- Cargo packages: none detected");
        } else {
            let _ = writeln!(out, "- Cargo packages:");
            for package in &packages {
                let _ = writeln!(out, "  - `{}`", cell(package));
            }
        }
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
            "Toolchain and package values are read statically from the repository; Cargo and build scripts are not run."
        );
        let _ = writeln!(out);
    }
    if manifest.project.has_solidity() {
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
    }

    let _ = writeln!(out, "## Scope");
    let _ = writeln!(out);
    let _ = writeln!(out, "| Category | Files |");
    let _ = writeln!(out, "|---|---:|");
    let _ = writeln!(
        out,
        "| Sourced {language} files | {} |",
        manifest.scope.source_files.len()
    );
    let _ = writeln!(
        out,
        "| Test {language} files | {} |",
        manifest.scope.test_files.len()
    );
    let _ = writeln!(
        out,
        "| Configuration files | {} |",
        manifest.scope.config_files.len()
    );
    let _ = writeln!(
        out,
        "| Total {language} files | {} |",
        audited_file_total(manifest)
    );
    let _ = writeln!(out);
    let source_heading = format!("{language} source files");
    let test_heading = format!("{language} test files");
    for (heading, files) in [
        (source_heading.as_str(), &manifest.scope.source_files),
        (test_heading.as_str(), &manifest.scope.test_files),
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
    for (label, value) in parse_count_rows(manifest) {
        let _ = writeln!(out, "| {label} | {value} |");
    }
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

    let _ = writeln!(
        out,
        "## Recorded sidecars (dependency metadata and test results)"
    );
    let _ = writeln!(out);
    match &manifest.sidecars {
        None => {
            let _ = writeln!(
                out,
                "No dependency metadata or recorded test-result sidecars were attached to this audit."
            );
            let _ = writeln!(out);
        }
        Some(sidecars) => {
            match &sidecars.dependencies {
                None => {
                    let _ = writeln!(out, "### Dependency metadata: not attached");
                    let _ = writeln!(out);
                }
                Some(dependencies) => {
                    let _ = writeln!(out, "### Dependency metadata: attached");
                    let _ = writeln!(out);
                    let _ = writeln!(out, "- File: `{}`", cell(&dependencies.file));
                    let _ = writeln!(
                        out,
                        "- Schema version: `{}`",
                        cell(&dependencies.schema_version)
                    );
                    let _ = writeln!(out, "- SHA-256: `{}`", dependencies.sha256);
                    let _ = writeln!(
                        out,
                        "- Producer: `{}@{}`",
                        cell(&dependencies.producer.product),
                        cell(&dependencies.producer.version)
                    );
                    let _ = writeln!(
                        out,
                        "- Declared frameworks: {}",
                        joined_or_unknown(&dependencies.frameworks)
                    );
                    let _ = writeln!(
                        out,
                        "- Configuration files parsed: {}",
                        dependencies.config_file_count
                    );
                    let _ = writeln!(
                        out,
                        "- Declared dependencies: {}",
                        dependencies.dependency_count
                    );
                    let _ = writeln!(out, "- Remappings: {}", dependencies.remapping_count);
                    let _ = writeln!(out, "- Warnings: {}", dependencies.warning_count);
                    let _ = writeln!(out);
                    let _ = writeln!(
                        out,
                        "Dependency metadata is recorded by static file parsing only; no package manager, compiler, build script, test or repository code was executed, and no resolved dependency graph or vulnerability status is established."
                    );
                    let _ = writeln!(out);
                }
            }
            match &sidecars.test_results {
                None => {
                    let _ = writeln!(out, "### Recorded test results: not attached");
                    let _ = writeln!(out);
                }
                Some(test_results) => {
                    let _ = writeln!(out, "### Recorded test results: attached");
                    let _ = writeln!(out);
                    let _ = writeln!(out, "- File: `{}`", cell(&test_results.file));
                    let _ = writeln!(
                        out,
                        "- Schema version: `{}`",
                        cell(&test_results.schema_version)
                    );
                    let _ = writeln!(out, "- SHA-256: `{}`", test_results.sha256);
                    let _ = writeln!(
                        out,
                        "- Producer: `{}@{}`",
                        cell(&test_results.producer.product),
                        cell(&test_results.producer.version)
                    );
                    let _ = writeln!(
                        out,
                        "- Tool: `{}@{}`",
                        cell(&test_results.tool.name),
                        cell(&test_results.tool.version)
                    );
                    let _ = writeln!(
                        out,
                        "- Recorded input: `{}` (SHA-256 `{}`)",
                        cell(&test_results.input.file),
                        test_results.input.sha256
                    );
                    let _ = writeln!(
                        out,
                        "- Suites: {}; tests: {}",
                        test_results.summary.suites, test_results.summary.tests
                    );
                    let _ = writeln!(
                        out,
                        "- Passed / failed / skipped: {} / {} / {}",
                        test_results.summary.passed,
                        test_results.summary.failed,
                        test_results.summary.skipped
                    );
                    let _ = writeln!(out, "- Warnings: {}", test_results.warning_count);
                    if let Some(run) = &test_results.worker_result_sha256 {
                        let _ = writeln!(
                            out,
                            "- Ran in the gVisor worker: worker result SHA-256 `{run}`"
                        );
                    }
                    let _ = writeln!(out);
                    let _ = writeln!(out, "{}", test_results_note(test_results));
                    let _ = writeln!(out);
                }
            }
            if let Some(worker) = &sidecars.worker_result {
                let _ = writeln!(out, "### Worker result: attached");
                let _ = writeln!(out);
                for (label, value) in worker_result_rows(worker) {
                    let _ = writeln!(out, "- {label}: `{}`", cell(&value));
                }
                let _ = writeln!(out);
                let _ = writeln!(out, "{WORKER_RESULT_NOTE}");
                let _ = writeln!(out);
            }
            if let Some(review) = &sidecars.ai_review {
                let _ = writeln!(out, "### AI review: attached");
                let _ = writeln!(out);
                for (label, value) in ai_review_rows(review) {
                    let _ = writeln!(out, "- {label}: `{}`", cell(&value));
                }
                let _ = writeln!(out);
                let _ = writeln!(out, "{AI_REVIEW_NOTE}");
                let _ = writeln!(out);
                for (heading, states) in [
                    (
                        "#### AI findings: confirmed and likely",
                        &["confirmed", "likely"][..],
                    ),
                    ("#### Appendix: AI candidates", &["candidate"][..]),
                ] {
                    let rows: Vec<_> = review
                        .findings
                        .iter()
                        .filter(|finding| states.contains(&finding.state.as_str()))
                        .collect();
                    let _ = writeln!(out, "{heading}");
                    let _ = writeln!(out);
                    if rows.is_empty() {
                        let _ = writeln!(out, "None.");
                        let _ = writeln!(out);
                        continue;
                    }
                    let _ = writeln!(out, "| State | Severity | Category | Title | Location |");
                    let _ = writeln!(out, "|---|---|---|---|---|");
                    for finding in rows {
                        let _ = writeln!(
                            out,
                            "| {} | {} | {} | {} | `{}:{}-{}` |",
                            cell(&finding.state),
                            cell(&finding.severity),
                            cell(&finding.category),
                            cell(&finding.title),
                            cell(&finding.file_path),
                            finding.start_line,
                            finding.end_line
                        );
                    }
                    let _ = writeln!(out);
                }
            }
            if let Some(inputs) = &sidecars.economic_inputs {
                let _ = writeln!(out, "### Economic inputs: attached");
                let _ = writeln!(out);
                for (label, value) in economic_inputs_rows(inputs) {
                    let _ = writeln!(out, "- {label}: `{}`", cell(&value));
                }
                let _ = writeln!(out);
                let _ = writeln!(out, "{ECONOMIC_INPUTS_NOTE}");
                let _ = writeln!(out);
                if inputs.assumptions.is_empty() {
                    let _ = writeln!(out, "No assumptions declared.");
                    let _ = writeln!(out);
                } else {
                    let _ = writeln!(out, "#### Economic assumptions");
                    let _ = writeln!(out);
                    for assumption in &inputs.assumptions {
                        let _ = writeln!(out, "- {}", economic_assumption_line(assumption));
                    }
                    let _ = writeln!(out);
                }
                if !inputs.limitations.is_empty() {
                    let _ = writeln!(out, "#### Economic input limitations");
                    let _ = writeln!(out);
                    for limitation in &inputs.limitations {
                        let _ = writeln!(out, "- {}", cell(limitation));
                    }
                    let _ = writeln!(out);
                }
            }
        }
    }

    let _ = writeln!(out, "## Findings summary");
    let _ = writeln!(out);
    let (reviewed_findings, unreviewed_findings) = review_progress(findings);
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
    let _ = writeln!(out, "| With manual-review evidence | {reviewed_findings} |");
    let _ = writeln!(
        out,
        "| Without manual-review evidence | {unreviewed_findings} |"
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

    let readiness = crate::cbom::readiness_rows(findings);
    if !readiness.is_empty() {
        let _ = writeln!(out, "## Quantum readiness");
        let _ = writeln!(out);
        let _ = writeln!(
            out,
            "Quantum-vulnerable algorithms this code uses (`PQC-INV-001`), most exposed first. Exposure is a heuristic read from names, paths and calls (ADR-0029); `cbom.json` lists every use as a CycloneDX 1.7 crypto inventory."
        );
        let _ = writeln!(out);
        let _ = writeln!(out, "| Algorithm | Exposure | Uses | Replacement |");
        let _ = writeln!(out, "|---|---|---:|---|");
        for row in &readiness {
            let _ = writeln!(
                out,
                "| {} | `{}` | {} | {} |",
                cell(&row.algorithm),
                cell(&row.exposure),
                row.uses,
                cell(&row.replacement)
            );
        }
        let _ = writeln!(out);
    }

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
        if artifact.kind == "report-markdown" {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | self — see `audit.json` for SHA-256 |",
                artifact.kind, artifact.file
            );
        } else {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}` |",
                artifact.kind, artifact.file, artifact.sha256
            );
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "_Generated by `pcara-cryptosec` {} (CryptoSec module for PCARA). Static candidates only._",
        manifest.producer.version
    );
    out
}

pub(crate) fn review_progress(findings: &[Value]) -> (u64, u64) {
    let reviewed = findings
        .iter()
        .filter(|finding| {
            finding
                .get("evidence")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .any(|evidence| {
                    evidence.get("kind").and_then(Value::as_str) == Some("manual-review")
                })
        })
        .count() as u64;
    let total = findings.len() as u64;
    (reviewed, total.saturating_sub(reviewed))
}

fn test_results_note(test_results: &crate::types::TestResultsSidecarInfo) -> &'static str {
    if test_results.worker_result_sha256.is_some() {
        "These test results were read from a run of the opt-in gVisor worker (ADR-0027): the tests ran there with no network, read-only inputs and the profile's limits. CryptoSec itself did not execute them. Passing tests are not proof of absence of vulnerabilities."
    } else {
        "Recorded test results are imported from externally produced output only; CryptoSec did not execute the tests or repository code and does not verify that the recorded output matches the current source tree. Passing tests are not proof of absence of vulnerabilities."
    }
}

const WORKER_RESULT_NOTE: &str = "The worker result is executed-worker evidence from the opt-in gVisor worker (ADR-0027): the allowed command ran with no network, read-only inputs and the profile's limits, and ended as shown. It is not a finding and it does not change the static-analysis status or findings. \"Source tree\" says whether the worker saw exactly the files audited here (every entry except .git).";

const AI_REVIEW_NOTE: &str = "AI review findings are model hypotheses whose cited lines were checked against the repository source and that a second model call tried to refute. Confirmed means a deterministic check or data-flow path agrees at the cited lines; likely means the model alone, with the refute pass finding no reason it is wrong; candidates are listed in the appendix. None is validated; each needs human triage. They are not part of findings.json, gates or comparisons.";

fn ai_review_rows(review: &crate::types::AiReviewSidecarInfo) -> Vec<(&'static str, String)> {
    vec![
        ("File", review.file.clone()),
        ("Schema version", review.schema_version.clone()),
        ("SHA-256", review.sha256.clone()),
        ("Review", review.review_id.clone()),
        (
            "Provider",
            format!(
                "{} ({})",
                review.provider,
                if review.local {
                    "local, no source left the machine"
                } else if review.source_egress_allowed {
                    "hosted, source sent with explicit permission"
                } else {
                    "hosted"
                }
            ),
        ),
        ("Models used", review.models_used.join(", ")),
        (
            "Areas reviewed",
            format!(
                "{} of {} ({})",
                review.areas_reviewed, review.areas_selected, review.status
            ),
        ),
        (
            "Hypotheses / dropped by the evidence check",
            format!("{} / {}", review.hypotheses, review.dropped),
        ),
        (
            "Confirmed / likely / candidate",
            format!(
                "{} / {} / {}",
                review.confirmed, review.likely, review.candidate
            ),
        ),
    ]
}

const ECONOMIC_INPUTS_NOTE: &str = "Economic inputs are operator-supplied assumptions for Phase 7 economic/value-flow review. They are not verified against deployment or chain state and are never financial advice; any findings that use them remain candidates for human review.";

fn economic_inputs_rows(
    inputs: &crate::types::EconomicInputsSidecarInfo,
) -> Vec<(&'static str, String)> {
    let mut rows = vec![
        ("File", inputs.file.clone()),
        ("Schema version", inputs.schema_version.clone()),
        ("SHA-256", inputs.sha256.clone()),
        ("Assumptions", inputs.assumption_count.to_string()),
        ("Limitations", inputs.limitation_count.to_string()),
    ];
    if let Some(snapshot_id) = &inputs.snapshot_id {
        rows.insert(3, ("Snapshot", snapshot_id.clone()));
    }
    rows
}

fn economic_assumption_line(assumption: &crate::types::EconomicInputAssumptionSummary) -> String {
    let scope = match &assumption.function {
        Some(function) => format!("{}:{}:{}", assumption.path, assumption.contract, function),
        None => format!("{}:{}", assumption.path, assumption.contract),
    };
    let bounds = match (&assumption.bounds_min, &assumption.bounds_max) {
        (Some(min), Some(max)) => format!("{min}..{max}"),
        (Some(min), None) => format!(">= {min}"),
        (None, Some(max)) => format!("<= {max}"),
        (None, None) => "unspecified".to_string(),
    };
    let note = assumption
        .note
        .as_ref()
        .map(|note| format!("; note: {note}"))
        .unwrap_or_default();
    format!(
        "`{}` at `{scope}` parameter `{}` ({}) bounds {bounds}, source `{}`{note}",
        assumption.id, assumption.parameter, assumption.unit, assumption.source
    )
}

fn worker_result_rows(
    worker: &crate::types::WorkerResultSidecarInfo,
) -> Vec<(&'static str, String)> {
    vec![
        ("File", worker.file.clone()),
        ("Schema version", worker.schema_version.clone()),
        ("SHA-256", worker.sha256.clone()),
        ("Evidence", worker.evidence_kind.clone()),
        (
            "Profile",
            format!("{} ({})", worker.profile_name, worker.profile_digest),
        ),
        ("Command", worker.command_id.clone()),
        (
            "Runtime",
            format!(
                "gVisor runsc {} ({})",
                worker.runtime_version, worker.platform
            ),
        ),
        ("Image SHA-256", worker.image_sha256.clone()),
        (
            "Status",
            match worker.exit_code {
                Some(code) => format!("{} (exit {code})", worker.status),
                None => worker.status.clone(),
            },
        ),
        (
            "Outputs collected",
            format!(
                "{} of {}",
                worker.outputs_collected, worker.outputs_declared
            ),
        ),
        (
            "Output truncated",
            if worker.output_truncated { "yes" } else { "no" }.to_string(),
        ),
        (
            "Source tree",
            format!(
                "{} ({})",
                if worker.matches_audited_tree {
                    "matches the audited tree"
                } else {
                    "differs from the audited tree"
                },
                worker.repository_tree_sha256
            ),
        ),
    ]
}

pub(crate) fn html_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

fn html_location(location: &Value) -> String {
    let file_path = html_escape(location["file_path"].as_str().unwrap_or("<unknown>"));
    let range = location.get("range");
    let line = range
        .and_then(|range| range.get("start_line"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let column = range
        .and_then(|range| range.get("start_column"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut rendered = format!("<code>{file_path}:{line}:{column}</code>");
    if let Some(symbol_id) = location.get("symbol_id").and_then(Value::as_str) {
        let _ = write!(
            rendered,
            " <span class=\"muted\">symbol <code>{}</code></span>",
            html_escape(symbol_id)
        );
    } else if let Some(node_id) = location.get("graph_node_id").and_then(Value::as_str) {
        let _ = write!(
            rendered,
            " <span class=\"muted\">node <code>{}</code></span>",
            html_escape(node_id)
        );
    }
    rendered
}

fn html_list(items: &[String]) -> String {
    if items.is_empty() {
        return "<p class=\"muted\">None specified.</p>".to_string();
    }
    let mut out = String::from("<ul>");
    for item in items {
        let _ = write!(out, "<li>{}</li>", html_escape(item));
    }
    out.push_str("</ul>");
    out
}

const HTML_STYLE: &str = r#"
:root { color-scheme: light dark; --bg: #f6f7f9; --card: #ffffff; --text: #1d2433; --muted: #5b6578; --border: #d8dee8; --accent: #1f5fbf; --warn-bg: #fff4d6; --warn-text: #5c4300; --high: #b42318; --medium: #b54708; --low: #1f5fbf; --critical: #7a1b12; }
@media (prefers-color-scheme: dark) { :root { --bg: #10141c; --card: #171d28; --text: #e6ebf2; --muted: #9aa6ba; --border: #2b3444; --accent: #7aa7ff; --warn-bg: #3b2f0b; --warn-text: #ffe08a; --high: #ff8a80; --medium: #ffb86b; --low: #8ab4ff; --critical: #ff9d95; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--bg); color: var(--text); font: 14px/1.55 system-ui, -apple-system, Segoe UI, sans-serif; }
main { max-width: 1180px; margin: 0 auto; padding: 28px 20px 56px; }
h1 { font-size: 1.65rem; margin: 0 0 6px; }
h2 { font-size: 1.22rem; margin: 32px 0 10px; border-bottom: 1px solid var(--border); padding-bottom: 6px; }
h3 { font-size: 1.02rem; margin: 0 0 8px; }
code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.88em; overflow-wrap: anywhere; }
.card { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 14px 16px; margin: 12px 0; }
.warning { background: var(--warn-bg); color: var(--warn-text); border-radius: 8px; padding: 12px 14px; margin: 14px 0; }
.stats { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; margin: 12px 0; }
.stat { background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 10px 12px; }
.stat .label { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.04em; }
.stat .value { font-size: 1.1rem; font-weight: 650; overflow-wrap: anywhere; }
table { border-collapse: collapse; width: 100%; background: var(--card); margin: 8px 0 14px; }
th, td { border: 1px solid var(--border); padding: 7px 9px; text-align: left; vertical-align: top; }
th { background: color-mix(in srgb, var(--card) 82%, var(--border)); font-weight: 650; }
.muted { color: var(--muted); }
.badge { display: inline-block; border: 1px solid var(--border); border-radius: 999px; padding: 1px 8px; font-size: 0.78rem; margin-right: 4px; }
.finding { background: var(--card); border: 1px solid var(--border); border-left: 4px solid var(--border); border-radius: 8px; padding: 14px 16px; margin: 14px 0; }
.finding[data-severity="critical"] { border-left-color: var(--critical); }
.finding[data-severity="high"] { border-left-color: var(--high); }
.finding[data-severity="medium"] { border-left-color: var(--medium); }
.finding[data-severity="low"] { border-left-color: var(--low); }
.filters { display: flex; flex-wrap: wrap; gap: 10px; align-items: end; background: var(--card); border: 1px solid var(--border); border-radius: 8px; padding: 12px; margin: 12px 0; }
.filters label { display: flex; flex-direction: column; gap: 4px; font-size: 0.8rem; color: var(--muted); }
.filters select, .filters input { background: var(--bg); color: var(--text); border: 1px solid var(--border); border-radius: 6px; padding: 5px 8px; font: inherit; }
.filters input { min-width: 240px; }
blockquote { margin: 8px 0; padding: 6px 12px; border-left: 3px solid var(--border); color: var(--muted); white-space: pre-wrap; }
.evidence { margin: 6px 0; padding-left: 18px; }
a { color: var(--accent); }
@media print { .filters { display: none; } body { background: #fff; color: #000; } .card, .finding, table, .stat { break-inside: avoid; } }
"#;

const HTML_SCRIPT: &str = r#"
(function () {
  var status = document.getElementById('filter-status');
  var severity = document.getElementById('filter-severity');
  var search = document.getElementById('filter-search');
  var visible = document.getElementById('visible-count');
  var cards = Array.prototype.slice.call(document.querySelectorAll('[data-finding]'));
  function apply() {
    if (!status || !severity || !search || !visible) { return; }
    var statusValue = status.value;
    var severityValue = severity.value;
    var query = search.value.toLowerCase();
    var count = 0;
    cards.forEach(function (card) {
      var matches = (statusValue === '' || card.dataset.status === statusValue)
        && (severityValue === '' || card.dataset.severity === severityValue)
        && (query === '' || (card.dataset.search || '').indexOf(query) !== -1);
      card.hidden = !matches;
      if (matches) { count += 1; }
    });
    visible.textContent = String(count);
  }
  [status, severity, search].forEach(function (element) {
    element.addEventListener('input', apply);
    element.addEventListener('change', apply);
  });
  apply();
})();
"#;

fn render_finding_html(finding: &Value, index: usize) -> String {
    let rule_id = finding["rule_id"].as_str().unwrap_or("UNKNOWN");
    let title = finding["title"].as_str().unwrap_or(rule_id);
    let severity = finding["severity"].as_str().unwrap_or("unknown");
    let status = finding["status"].as_str().unwrap_or("candidate");
    let confidence = finding["confidence"].as_str().unwrap_or("unassessed");
    let mut search_parts = vec![
        rule_id.to_string(),
        title.to_string(),
        status.to_string(),
        severity.to_string(),
        confidence.to_string(),
    ];
    if let Some(description) = finding["description"].as_str() {
        search_parts.push(description.to_string());
    }
    if let Some(locations) = finding.get("locations").and_then(Value::as_array) {
        for location in locations {
            if let Some(path) = location["file_path"].as_str() {
                search_parts.push(path.to_string());
            }
        }
    }
    let search_index = html_escape(&search_parts.join(" ").to_lowercase());
    let mut out = String::new();
    let _ = writeln!(
        out,
        "<article class=\"finding\" id=\"finding-{index}\" data-finding data-status=\"{}\" data-severity=\"{}\" data-search=\"{}\">",
        html_escape(status),
        html_escape(severity),
        search_index
    );
    let _ = writeln!(
        out,
        "<h3>{} — <code>{}</code></h3>",
        html_escape(title),
        html_escape(rule_id)
    );
    let _ = writeln!(
        out,
        "<p><span class=\"badge\">severity: {}</span><span class=\"badge\">status: {}</span><span class=\"badge\">confidence: {}</span></p>",
        html_escape(severity),
        html_escape(status),
        html_escape(confidence)
    );
    let _ = writeln!(
        out,
        "<p class=\"muted\">Finding ID: <code>{}</code></p>",
        html_escape(finding["finding_id"].as_str().unwrap_or("unknown"))
    );
    if let Some(locations) = finding.get("locations").and_then(Value::as_array) {
        if !locations.is_empty() {
            out.push_str("<ul>\n");
            for location in locations {
                let _ = writeln!(out, "<li>{}</li>", html_location(location));
            }
            out.push_str("</ul>\n");
        }
    }
    if let Some(entities) = finding.get("graph_entities").and_then(Value::as_array) {
        if !entities.is_empty() {
            let entities = entities
                .iter()
                .filter_map(Value::as_str)
                .map(|entity| format!("<code>{}</code>", html_escape(entity)))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(out, "<p>Graph entities: {entities}</p>");
        }
    }
    if let Some(description) = finding["description"].as_str() {
        let _ = write!(
            out,
            "<h4>Description</h4>\n<blockquote>{}</blockquote>\n",
            html_escape(description)
        );
    }
    if let Some(evidence) = finding.get("evidence").and_then(Value::as_array) {
        if !evidence.is_empty() {
            out.push_str("<h4>Evidence</h4>\n<ul class=\"evidence\">\n");
            for record in evidence {
                let tool = html_escape(record["tool"].as_str().unwrap_or("unknown"));
                let version = html_escape(record["tool_version"].as_str().unwrap_or("unknown"));
                let kind = html_escape(record["kind"].as_str().unwrap_or("unknown"));
                let _ = write!(out, "<li><code>{tool}@{version}</code> ({kind})");
                if kind == "manual-review" {
                    if let Some(rationale) = record.get("description").and_then(Value::as_str) {
                        let _ = write!(out, " — {}", html_escape(rationale));
                    }
                    if let Some(facts) = record.get("facts") {
                        let reviewer = html_escape(facts["reviewer"].as_str().unwrap_or("unknown"));
                        let status = html_escape(facts["status"].as_str().unwrap_or("unknown"));
                        let previous =
                            html_escape(facts["previous_status"].as_str().unwrap_or("unknown"));
                        let _ = write!(
                            out,
                            "<br><span class=\"muted\">reviewer {reviewer}; status {previous} → {status}</span>"
                        );
                        if let Some(reviewed_at) = facts["reviewed_at"].as_str() {
                            let _ = write!(
                                out,
                                " <span class=\"muted\">(reviewed {})</span>",
                                html_escape(reviewed_at)
                            );
                        }
                        if let Some(refs) = facts["evidence_refs"].as_array() {
                            let refs = refs
                                .iter()
                                .filter_map(Value::as_str)
                                .map(|reference| format!("<code>{}</code>", html_escape(reference)))
                                .collect::<Vec<_>>()
                                .join(", ");
                            if !refs.is_empty() {
                                let _ =
                                    write!(out, "<br><span class=\"muted\">refs: {refs}</span>");
                            }
                        }
                    }
                }
                out.push_str("</li>\n");
            }
            out.push_str("</ul>\n");
        }
    }
    if let Some(limitations) = finding.get("limitations").and_then(Value::as_array) {
        if !limitations.is_empty() {
            out.push_str("<h4>Finding limitations</h4>\n<ul>\n");
            for limitation in limitations.iter().filter_map(Value::as_str) {
                let _ = writeln!(out, "<li>{}</li>", html_escape(limitation));
            }
            out.push_str("</ul>\n");
        }
    }
    out.push_str("</article>\n");
    out
}

/// Render a self-contained, offline HTML report with triage filters/search.
/// All manifest/finding text is HTML-escaped; the page loads no external assets
/// and performs no network requests.
pub fn render_html(manifest: &AuditManifest, findings: &[Value]) -> String {
    let mut out = String::new();
    let root = html_escape(&manifest.project.repository.root_name);
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:\">\n");
    let _ = writeln!(out, "<title>CryptoSec static audit — {root}</title>");
    let _ = writeln!(out, "<style>{HTML_STYLE}</style>\n</head>\n<body>\n<main>");
    let language = manifest.project.language_label();
    let files_label = format!("{language} files");
    let _ = writeln!(
        out,
        "<h1>CryptoSec {} static audit — <code>{root}</code></h1>",
        manifest.project.audit_label()
    );
    out.push_str("<div class=\"warning\"><strong>Static-analysis warning:</strong> The output contains static analysis candidates only; it is <strong>not</strong> a completed professional audit or proof that the repository is vulnerability-free.</div>\n");
    let _ = writeln!(
        out,
        "<p><strong>Audit status:</strong> <code>{}</code> — {}</p>",
        manifest.status.as_str(),
        html_escape(&status_explanation(manifest.status, language))
    );

    out.push_str("<div class=\"stats\">\n");
    for (label, value) in [
        (
            "Total findings",
            manifest.findings_summary.total.to_string(),
        ),
        (
            "Candidates",
            manifest.findings_summary.candidate_count.to_string(),
        ),
        (
            "Validated",
            manifest.findings_summary.validated_count.to_string(),
        ),
        (
            files_label.as_str(),
            audited_file_total(manifest).to_string(),
        ),
        (
            "Frameworks",
            if manifest.project.frameworks.is_empty() {
                "unknown".to_string()
            } else {
                manifest.project.frameworks.join(", ")
            },
        ),
        ("Audit ID", manifest.audit_id.clone()),
    ] {
        let _ = writeln!(
            out,
            "<div class=\"stat\"><div class=\"label\">{}</div><div class=\"value\">{}</div></div>",
            html_escape(label),
            html_escape(&value)
        );
    }
    out.push_str("</div>\n");

    out.push_str(
        "<div class=\"card\"><h2 style=\"margin-top:0\">Audit identity</h2>\n<table><tbody>\n",
    );
    for (label, value) in [
        ("Audit ID", manifest.audit_id.clone()),
        ("Snapshot ID", manifest.snapshot_id.clone()),
        (
            "Producer",
            format!(
                "{}@{}",
                manifest.producer.product, manifest.producer.version
            ),
        ),
        ("Repository", manifest.project.repository.root_name.clone()),
        ("VCS", manifest.project.repository.vcs.clone()),
        (
            "Commit",
            manifest
                .project
                .repository
                .commit_sha
                .clone()
                .unwrap_or_else(|| "unknown".to_string()),
        ),
        (
            "Tree hash",
            manifest
                .project
                .repository
                .tree_hash
                .clone()
                .unwrap_or_else(|| "unknown".to_string()),
        ),
        (
            "Working tree dirty",
            manifest
                .project
                .repository
                .dirty
                .map(|value| if value { "yes" } else { "no" })
                .unwrap_or("unknown")
                .to_string(),
        ),
        ("Ecosystem", manifest.project.ecosystem.clone()),
        (
            "Frameworks",
            joined_or_unknown(&manifest.project.frameworks),
        ),
    ] {
        let _ = writeln!(
            out,
            "<tr><th>{}</th><td><code>{}</code></td></tr>",
            html_escape(label),
            html_escape(&value)
        );
    }
    out.push_str("</tbody></table></div>\n");

    if manifest.project.has_rust() {
        out.push_str("<h2>Toolchain and packages (static inspection)</h2>\n<div class=\"card\">\n");
        let _ = writeln!(
            out,
            "<p>Rust toolchain: <code>{}</code></p>",
            html_escape(rust_toolchain(manifest))
        );
        let _ = writeln!(
            out,
            "<p>Cargo packages: {}</p>",
            html_list(&rust_packages(manifest))
        );
        let _ = writeln!(
            out,
            "<p>Configuration files: {}</p>",
            html_list(&manifest.project.config_files)
        );
        out.push_str("<p class=\"muted\">Toolchain and package values are read statically from the repository; Cargo and build scripts are not run.</p>\n</div>\n");
    }
    if manifest.project.has_solidity() {
        out.push_str("<h2>Compiler configuration (static inspection)</h2>\n<div class=\"card\">\n");
        let _ = writeln!(
            out,
            "<p>Foundry <code>solc_version</code>: <code>{}</code></p>",
            html_escape(
                manifest
                    .project
                    .compiler
                    .foundry_solc
                    .as_deref()
                    .unwrap_or("unknown")
            )
        );
        let _ = writeln!(
            out,
            "<p>Hardhat Solidity versions: {}</p>",
            html_list(&manifest.project.compiler.hardhat_solc_versions)
        );
        let _ = writeln!(
            out,
            "<p>EVM versions: {}</p>",
            html_list(&manifest.project.compiler.evm_versions)
        );
        let _ = writeln!(
            out,
            "<p>Solidity pragmas: {}</p>",
            html_list(&manifest.project.compiler.pragma_versions)
        );
        let _ = writeln!(
            out,
            "<p>Configuration files: {}</p>",
            html_list(&manifest.project.config_files)
        );
        out.push_str("<p class=\"muted\">Configuration and pragma values are extracted statically; project configuration files are not executed.</p>\n</div>\n");
    }

    out.push_str("<h2>Scope</h2>\n<div class=\"card\"><table><thead><tr><th>Category</th><th>Files</th></tr></thead><tbody>\n");
    let source_label = format!("{language} source files");
    let test_label = format!("{language} test files");
    let total_label = format!("Total {language} files");
    for (label, count) in [
        (
            source_label.as_str(),
            manifest.scope.source_files.len().to_string(),
        ),
        (
            test_label.as_str(),
            manifest.scope.test_files.len().to_string(),
        ),
        (
            "Configuration files",
            manifest.scope.config_files.len().to_string(),
        ),
        (
            total_label.as_str(),
            audited_file_total(manifest).to_string(),
        ),
    ] {
        let _ = writeln!(
            out,
            "<tr><td>{}</td><td>{}</td></tr>",
            html_escape(label),
            html_escape(&count)
        );
    }
    out.push_str("</tbody></table>\n");
    for (heading, files) in [
        (source_label.as_str(), &manifest.scope.source_files),
        (test_label.as_str(), &manifest.scope.test_files),
        ("Configuration files", &manifest.scope.config_files),
    ] {
        if files.is_empty() {
            continue;
        }
        let _ = writeln!(out, "<h3>{}</h3>\n<table><thead><tr><th>Path</th><th>Parse status</th><th>SHA-256</th></tr></thead><tbody>", html_escape(heading));
        for file in files {
            let _ = writeln!(
                out,
                "<tr><td><code>{}</code></td><td>{}</td><td><code>{}</code></td></tr>",
                html_escape(&file.path),
                html_escape(&file.parse_status),
                html_escape(&file.content_sha256)
            );
        }
        out.push_str("</tbody></table>\n");
    }
    out.push_str("</div>\n");

    out.push_str("<h2>Threat model</h2>\n<div class=\"card\">\n");
    let _ = writeln!(
        out,
        "<p>Status: <code>{}</code></p>",
        html_escape(&manifest.threat_model.status)
    );
    for (heading, values) in [
        ("Assets", &manifest.threat_model.assets),
        ("Actors", &manifest.threat_model.actors),
        ("Trust boundaries", &manifest.threat_model.trust_boundaries),
        ("Assumptions", &manifest.threat_model.assumptions),
    ] {
        let _ = writeln!(
            out,
            "<h3>{}</h3>\n{}",
            html_escape(heading),
            html_list(values)
        );
    }
    out.push_str("</div>\n");

    out.push_str("<h2>Tools and provenance</h2>\n<div class=\"card\">\n");
    let _ = writeln!(
        out,
        "<p>PCARA engine: <code>{}@{}</code></p>",
        html_escape(&manifest.tools.pcara.product),
        html_escape(&manifest.tools.pcara.version)
    );
    if manifest.tools.analyzers.is_empty() {
        out.push_str("<p>Analyzers: none supplied.</p>\n");
    } else {
        out.push_str("<table><thead><tr><th>Analyzer</th><th>Version</th><th>Format</th><th>Input</th><th>SHA-256</th><th>Results</th></tr></thead><tbody>\n");
        for analyzer in &manifest.tools.analyzers {
            let _ = writeln!(
                out,
                "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>",
                html_escape(&analyzer.name),
                html_escape(&analyzer.version),
                html_escape(&analyzer.format),
                html_escape(&analyzer.input_file),
                html_escape(&analyzer.input_sha256),
                analyzer.result_count
            );
        }
        out.push_str("</tbody></table>\n");
    }
    out.push_str("</div>\n");

    out.push_str(
        "<h2>Recorded sidecars (dependency metadata and test results)</h2>\n<div class=\"card\">\n",
    );
    match &manifest.sidecars {
        None => {
            out.push_str("<p class=\"muted\">No dependency metadata or recorded test-result sidecars were attached to this audit.</p>\n");
        }
        Some(sidecars) => {
            match &sidecars.dependencies {
                None => {
                    out.push_str("<p><strong>Dependency metadata:</strong> not attached.</p>\n")
                }
                Some(dependencies) => {
                    let _ = writeln!(
                        out,
                        "<h3>Dependency metadata: attached</h3>\n<table><tbody>"
                    );
                    let frameworks = if dependencies.frameworks.is_empty() {
                        "unknown".to_string()
                    } else {
                        dependencies.frameworks.join(", ")
                    };
                    for (label, value) in [
                        ("File", dependencies.file.clone()),
                        ("Schema version", dependencies.schema_version.clone()),
                        ("SHA-256", dependencies.sha256.clone()),
                        (
                            "Producer",
                            format!(
                                "{}@{}",
                                dependencies.producer.product, dependencies.producer.version
                            ),
                        ),
                        ("Declared frameworks", frameworks),
                        (
                            "Configuration files parsed",
                            dependencies.config_file_count.to_string(),
                        ),
                        (
                            "Declared dependencies",
                            dependencies.dependency_count.to_string(),
                        ),
                        ("Remappings", dependencies.remapping_count.to_string()),
                        ("Warnings", dependencies.warning_count.to_string()),
                    ] {
                        let _ = writeln!(
                            out,
                            "<tr><th>{}</th><td><code>{}</code></td></tr>",
                            html_escape(label),
                            html_escape(&value)
                        );
                    }
                    out.push_str("</tbody></table>\n<p class=\"muted\">Dependency metadata is recorded by static file parsing only; no package manager, compiler, build script, test or repository code was executed, and no resolved dependency graph or vulnerability status is established.</p>\n");
                }
            }
            match &sidecars.test_results {
                None => {
                    out.push_str("<p><strong>Recorded test results:</strong> not attached.</p>\n")
                }
                Some(test_results) => {
                    let _ = writeln!(
                        out,
                        "<h3>Recorded test results: attached</h3>\n<table><tbody>"
                    );
                    for (label, value) in [
                        ("File", test_results.file.clone()),
                        ("Schema version", test_results.schema_version.clone()),
                        ("SHA-256", test_results.sha256.clone()),
                        (
                            "Producer",
                            format!(
                                "{}@{}",
                                test_results.producer.product, test_results.producer.version
                            ),
                        ),
                        (
                            "Tool",
                            format!("{}@{}", test_results.tool.name, test_results.tool.version),
                        ),
                        (
                            "Recorded input",
                            format!(
                                "{} (SHA-256 {})",
                                test_results.input.file, test_results.input.sha256
                            ),
                        ),
                        (
                            "Suites / tests",
                            format!(
                                "{} / {}",
                                test_results.summary.suites, test_results.summary.tests
                            ),
                        ),
                        (
                            "Passed / failed / skipped",
                            format!(
                                "{} / {} / {}",
                                test_results.summary.passed,
                                test_results.summary.failed,
                                test_results.summary.skipped
                            ),
                        ),
                        ("Warnings", test_results.warning_count.to_string()),
                    ]
                    .into_iter()
                    .chain(test_results.worker_result_sha256.as_ref().map(|run| {
                        (
                            "Ran in the gVisor worker",
                            format!("worker result SHA-256 {run}"),
                        )
                    })) {
                        let _ = writeln!(
                            out,
                            "<tr><th>{}</th><td><code>{}</code></td></tr>",
                            html_escape(label),
                            html_escape(&value)
                        );
                    }
                    let _ = writeln!(
                        out,
                        "</tbody></table>\n<p class=\"muted\">{}</p>",
                        html_escape(test_results_note(test_results))
                    );
                }
            }
            if let Some(worker) = &sidecars.worker_result {
                out.push_str("<h3>Worker result: attached</h3>\n<table><tbody>\n");
                for (label, value) in worker_result_rows(worker) {
                    let _ = writeln!(
                        out,
                        "<tr><th>{}</th><td><code>{}</code></td></tr>",
                        html_escape(label),
                        html_escape(&value)
                    );
                }
                let _ = writeln!(
                    out,
                    "</tbody></table>\n<p class=\"muted\">{}</p>",
                    html_escape(WORKER_RESULT_NOTE)
                );
            }
            if let Some(review) = &sidecars.ai_review {
                out.push_str("<h3>AI review: attached</h3>\n<table><tbody>\n");
                for (label, value) in ai_review_rows(review) {
                    let _ = writeln!(
                        out,
                        "<tr><th>{}</th><td><code>{}</code></td></tr>",
                        html_escape(label),
                        html_escape(&value)
                    );
                }
                let _ = writeln!(
                    out,
                    "</tbody></table>\n<p class=\"muted\">{}</p>",
                    html_escape(AI_REVIEW_NOTE)
                );
                for (heading, states) in [
                    (
                        "AI findings: confirmed and likely",
                        &["confirmed", "likely"][..],
                    ),
                    ("Appendix: AI candidates", &["candidate"][..]),
                ] {
                    let rows: Vec<_> = review
                        .findings
                        .iter()
                        .filter(|finding| states.contains(&finding.state.as_str()))
                        .collect();
                    let _ = writeln!(out, "<h4>{}</h4>", html_escape(heading));
                    if rows.is_empty() {
                        out.push_str("<p>None.</p>\n");
                        continue;
                    }
                    out.push_str("<table><thead><tr><th>State</th><th>Severity</th><th>Category</th><th>Title</th><th>Location</th></tr></thead><tbody>\n");
                    for finding in rows {
                        let _ = writeln!(
                            out,
                            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td><code>{}:{}-{}</code></td></tr>",
                            html_escape(&finding.state),
                            html_escape(&finding.severity),
                            html_escape(&finding.category),
                            html_escape(&finding.title),
                            html_escape(&finding.file_path),
                            finding.start_line,
                            finding.end_line
                        );
                    }
                    out.push_str("</tbody></table>\n");
                }
            }
            if let Some(inputs) = &sidecars.economic_inputs {
                out.push_str("<h3>Economic inputs: attached</h3>\n<table><tbody>\n");
                for (label, value) in economic_inputs_rows(inputs) {
                    let _ = writeln!(
                        out,
                        "<tr><th>{}</th><td><code>{}</code></td></tr>",
                        html_escape(label),
                        html_escape(&value)
                    );
                }
                let _ = writeln!(
                    out,
                    "</tbody></table>\n<p class=\"muted\">{}</p>",
                    html_escape(ECONOMIC_INPUTS_NOTE)
                );
                if inputs.assumptions.is_empty() {
                    out.push_str("<p>No assumptions declared.</p>\n");
                } else {
                    out.push_str("<h4>Economic assumptions</h4>\n<ul>\n");
                    for assumption in &inputs.assumptions {
                        let _ = writeln!(
                            out,
                            "<li>{}</li>",
                            html_escape(&economic_assumption_line(assumption))
                        );
                    }
                    out.push_str("</ul>\n");
                }
                if !inputs.limitations.is_empty() {
                    out.push_str("<h4>Economic input limitations</h4>\n<ul>\n");
                    for limitation in &inputs.limitations {
                        let _ = writeln!(out, "<li>{}</li>", html_escape(limitation));
                    }
                    out.push_str("</ul>\n");
                }
            }
        }
    }
    out.push_str("</div>\n");

    out.push_str("<h2>Coverage</h2>\n<div class=\"card\"><table><tbody>\n");
    let mut coverage_rows = vec![
        (
            "PCARA snapshot completeness".to_string(),
            manifest.coverage.snapshot_completeness.clone(),
        ),
        (
            "Snapshot files / analysed".to_string(),
            format!(
                "{} / {}",
                manifest.coverage.snapshot_file_count,
                manifest.coverage.snapshot_analyzed_file_count
            ),
        ),
    ];
    coverage_rows.extend(parse_count_rows(manifest));
    coverage_rows.push((
        "Static analyzer results supplied".to_string(),
        if manifest.coverage.static_analysis_supplied {
            "yes".to_string()
        } else {
            "no".to_string()
        },
    ));
    for (label, value) in coverage_rows {
        let _ = writeln!(
            out,
            "<tr><th>{}</th><td>{}</td></tr>",
            html_escape(&label),
            html_escape(&value)
        );
    }
    out.push_str("</tbody></table>\n<p class=\"muted\">No automated build, test, fuzz, symbolic execution, fork simulation, exploit reproduction or line-coverage measurement was performed by this module.</p>\n</div>\n");

    let (reviewed_findings, unreviewed_findings) = review_progress(findings);
    let _ = writeln!(
        out,
        "<h2>Review progress</h2>\n<div class=\"card\"><p><strong>{reviewed_findings}</strong> of <strong>{}</strong> finding(s) have <code>manual-review</code> evidence; <strong>{unreviewed_findings}</strong> have no manual-review evidence recorded.</p></div>",
        findings.len()
    );

    out.push_str("<h2>Findings summary</h2>\n<div class=\"card\">\n<table><thead><tr><th>Severity</th><th>Count</th></tr></thead><tbody>\n");
    for (severity, count) in &manifest.findings_summary.by_severity {
        let _ = writeln!(
            out,
            "<tr><td>{}</td><td>{count}</td></tr>",
            html_escape(severity)
        );
    }
    out.push_str(
        "</tbody></table>\n<table><thead><tr><th>Status</th><th>Count</th></tr></thead><tbody>\n",
    );
    for (status, count) in &manifest.findings_summary.by_status {
        let _ = writeln!(
            out,
            "<tr><td>{}</td><td>{count}</td></tr>",
            html_escape(status)
        );
    }
    out.push_str("</tbody></table>\n</div>\n");

    let readiness = crate::cbom::readiness_rows(findings);
    if !readiness.is_empty() {
        out.push_str("<h2>Quantum readiness</h2>\n<div class=\"card\">\n<p>Quantum-vulnerable algorithms this code uses (<code>PQC-INV-001</code>), most exposed first. Exposure is a heuristic read from names, paths and calls (ADR-0029); <code>cbom.json</code> lists every use as a CycloneDX 1.7 crypto inventory.</p>\n<table><thead><tr><th>Algorithm</th><th>Exposure</th><th>Uses</th><th>Replacement</th></tr></thead><tbody>\n");
        for row in &readiness {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td><code>{}</code></td><td>{}</td><td>{}</td></tr>",
                html_escape(&row.algorithm),
                html_escape(&row.exposure),
                row.uses,
                html_escape(&row.replacement)
            );
        }
        out.push_str("</tbody></table>\n</div>\n");
    }

    out.push_str("<h2>Findings</h2>\n");
    out.push_str("<div class=\"filters\">\n<label>Status<select id=\"filter-status\"><option value=\"\">All statuses</option>");
    for status in manifest.findings_summary.by_status.keys() {
        let _ = write!(
            out,
            "<option value=\"{}\">{}</option>",
            html_escape(status),
            html_escape(status)
        );
    }
    out.push_str("</select></label>\n<label>Severity<select id=\"filter-severity\"><option value=\"\">All severities</option>");
    for severity in manifest.findings_summary.by_severity.keys() {
        let _ = write!(
            out,
            "<option value=\"{}\">{}</option>",
            html_escape(severity),
            html_escape(severity)
        );
    }
    out.push_str("</select></label>\n<label>Search<input id=\"filter-search\" type=\"search\" placeholder=\"rule, title, path, reviewer...\"></label>\n");
    let _ = writeln!(
        out,
        "<div class=\"muted\">Showing <strong id=\"visible-count\">{}</strong> of {} finding(s)</div>\n</div>",
        findings.len(),
        findings.len()
    );
    if findings.is_empty() {
        if manifest.status == AuditStatus::StaticAnalysisNotRun {
            out.push_str("<div class=\"card\"><p>No static analyzer results were supplied; no findings were imported.</p></div>\n");
        } else {
            out.push_str("<div class=\"card\"><p>No static findings were reported by the supplied analyzer input. This does <strong>not</strong> establish that the project is vulnerability-free.</p></div>\n");
        }
    } else {
        for (index, finding) in findings.iter().enumerate() {
            out.push_str(&render_finding_html(finding, index + 1));
        }
    }

    out.push_str("<h2>Limitations</h2>\n<div class=\"card\"><ul>\n");
    for limitation in &manifest.limitations {
        let _ = writeln!(out, "<li>{}</li>", html_escape(limitation));
    }
    out.push_str("</ul></div>\n");
    if !manifest.unknowns.is_empty() {
        out.push_str("<h2>Unknowns</h2>\n<div class=\"card\"><ul>\n");
        for unknown in &manifest.unknowns {
            let _ = writeln!(out, "<li>{}</li>", html_escape(unknown));
        }
        out.push_str("</ul></div>\n");
    }
    if !manifest.diagnostics.is_empty() {
        out.push_str("<h2>Diagnostics</h2>\n<div class=\"card\"><ul>\n");
        for diagnostic in &manifest.diagnostics {
            let location = match (&diagnostic.path, diagnostic.line) {
                (Some(path), Some(line)) => {
                    format!(" (<code>{}:{line}</code>)", html_escape(path))
                }
                (Some(path), None) => format!(" (<code>{}</code>)", html_escape(path)),
                _ => String::new(),
            };
            let _ = writeln!(
                out,
                "<li><code>{}</code> <code>{}</code>{location} — {}</li>",
                html_escape(&diagnostic.severity),
                html_escape(&diagnostic.code),
                html_escape(&diagnostic.message)
            );
        }
        out.push_str("</ul></div>\n");
    }
    out.push_str("<h2>Artifacts</h2>\n<div class=\"card\"><table><thead><tr><th>Kind</th><th>File</th><th>SHA-256</th></tr></thead><tbody>\n");
    for artifact in &manifest.artifacts {
        let digest = if artifact.kind == "report-markdown" {
            "self — see audit.json".to_string()
        } else {
            html_escape(&artifact.sha256)
        };
        let _ = writeln!(
            out,
            "<tr><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>",
            html_escape(&artifact.kind),
            html_escape(&artifact.file),
            if artifact.kind == "report-markdown" {
                format!("<span class=\"muted\">{digest}</span>")
            } else {
                format!("<code>{digest}</code>")
            }
        );
    }
    out.push_str("</tbody></table></div>\n");
    let _ = writeln!(
        out,
        "<p class=\"muted\">Generated by <code>pcara-cryptosec</code> {} (CryptoSec module for PCARA). Static candidates only; triage decisions are manual-review annotations.</p>",
        html_escape(&manifest.producer.version)
    );
    let _ = writeln!(
        out,
        "</main>\n<script>{HTML_SCRIPT}</script>\n</body>\n</html>"
    );
    out
}
