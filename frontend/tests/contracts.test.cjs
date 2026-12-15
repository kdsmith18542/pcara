'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const contracts = require('../src/services/contracts');

const ROOT = path.resolve(__dirname, '..', '..');

function readJson(relativePath) {
  return JSON.parse(
    fs.readFileSync(path.join(ROOT, relativePath), 'utf8')
  );
}

function validFinding() {
  return readJson('fixtures/contracts-v1/finding.valid.json');
}

test('normalizes the schema 1.0.0 finding fixture with provenance and location formatting', () => {
  const finding = validFinding();
  const normalized = contracts.normalizeAnalysisJob({
    job_id: 1,
    status: 'completed',
    progress: 100,
    results: {
      files_analyzed: 1,
      producer: finding.producer,
      snapshot_id: finding.snapshot_id,
      analysis_types: ['security_analysis'],
      findings: [finding]
    }
  });

  assert.equal(normalized.findings.present, true);
  assert.equal(normalized.findings.totalCount, 1);
  assert.equal(normalized.findings.validCount, 1);
  assert.equal(normalized.findings.invalidCount, 0);
  assert.equal(normalized.summary.source, 'normalized');
  assert.equal(normalized.summary.filesAnalyzed, 1);
  assert.deepEqual(normalized.summary.analysisTypes, ['security_analysis']);

  const item = normalized.findings.items[0];
  assert.equal(item.valid, true);
  assert.equal(item.ruleId, 'PCARA.SECRET.HARDCODED');
  assert.equal(item.title, 'Hardcoded example credential');
  assert.equal(item.severity, 'high');
  assert.equal(item.confidence, 'medium');
  assert.equal(item.status, 'candidate');
  assert.equal(item.locations[0].label, 'backend/app.py:3:1-42');
  assert.equal(item.evidence.length, 1);
  assert.equal(item.evidence[0].provenance, 'pcara-extension-fixture@0.1.0');
  assert.equal(
    item.evidence[0].producerLabel,
    'pcara 0.1.0 (engine 0.1.0)'
  );
  assert.deepEqual(item.extensionsKeys, ['pcara']);
  assert.equal(item.remediation.length, 1);

  assert.equal(contracts.severityColor('critical'), 'error');
  assert.equal(contracts.findingStatusColor('validated'), 'success');
  assert.equal(contracts.confidenceColor('unassessed'), 'default');
  assert.equal(contracts.jobStatusColor('mystery'), 'default');
  assert.equal(
    contracts.formatLocation({
      file_path: 'src/app.py',
      range: {
        start_line: 4,
        start_column: 2,
        end_line: 9,
        end_column: 7
      }
    }),
    'src/app.py:4:2-9:7'
  );
});

test('normalizes schema-valid SARIF round-trip findings without changing status or provenance', () => {
  const rawFindings = readJson('fixtures/sarif-v2.1/roundtrip.findings.json');
  const normalized = contracts.normalizeAnalysisJob({
    job_id: 2,
    status: 'completed',
    results: {
      findings: rawFindings,
      files_analyzed: 1
    }
  });

  assert.equal(normalized.findings.present, true);
  assert.equal(normalized.findings.validCount, rawFindings.length);
  assert.equal(normalized.findings.invalidCount, 0);
  assert.deepEqual(
    normalized.findings.items.map((item) => item.status),
    rawFindings.map((item) => item.status)
  );
  normalized.findings.items.forEach((item, index) => {
    const rawEvidence = rawFindings[index].evidence[0];
    assert.equal(
      item.evidence[0].provenance,
      `${rawEvidence.tool}@${rawEvidence.tool_version}`
    );
  });
});

test('legacy single-language results stay separate from normalized findings and surface errors', () => {
  const normalized = contracts.normalizeAnalysisJob({
    job_id: 3,
    status: 'failed',
    progress: 100,
    started_at: '2026-12-15T10:00:00Z',
    completed_at: '2026-12-15T10:01:00Z',
    error_message: 'Analyzer worker failed',
    results: {
      language: 'python',
      files_analyzed: 2,
      analysis_types: [
        'syntax_analysis',
        'complexity_analysis',
        'security_analysis',
        'dependency_analysis'
      ],
      analysis_results: {
        syntax_analysis: {
          total_files: 2,
          valid_files: 1,
          syntax_errors: [
            { file: 'broken.py', line: 3, message: 'invalid syntax' }
          ]
        },
        complexity_analysis: {
          total_complexity: 15,
          high_complexity_functions: [
            { file: 'app.py', function: 'complex', complexity: 15 }
          ]
        },
        security_analysis: {
          total_issues: 1,
          security_issues: [
            {
              file: 'app.py',
              line: 2,
              issue: 'Use of potentially dangerous function: eval',
              severity: 'medium'
            }
          ]
        },
        dependency_analysis: {
          total_dependencies: 4,
          dependency_graph: {}
        }
      }
    }
  });

  assert.equal(normalized.job.errorMessage, 'Analyzer worker failed');
  assert.equal(normalized.job.resultsPresent, true);
  assert.equal(normalized.findings.present, false);
  assert.equal(normalized.findings.totalCount, 0);
  assert.equal(normalized.summary.source, 'legacy-single');
  assert.equal(normalized.summary.languages.join(','), 'python');
  assert.equal(normalized.summary.filesAnalyzed, 2);
  assert.equal(normalized.legacy.present, true);
  assert.equal(normalized.legacy.syntaxPresent, true);
  assert.equal(normalized.legacy.syntaxReports[0].totalFiles, 2);
  assert.equal(normalized.legacy.syntaxReports[0].validFiles, 1);
  assert.equal(
    normalized.legacy.syntaxReports[0].errors[0].locationLabel,
    'broken.py:3'
  );
  assert.equal(normalized.legacy.complexityPresent, true);
  assert.equal(normalized.legacy.highComplexity[0].function, 'complex');
  assert.equal(normalized.legacy.highComplexity[0].component, 'python');
  assert.equal(normalized.legacy.securityPresent, true);
  assert.equal(normalized.legacy.securityIssues[0].line, 2);
  assert.equal(normalized.legacy.dependencyPresent, true);
  assert.equal(normalized.legacy.dependencyTotals[0].totalDependencies, 4);

  assert.equal(normalized.components.length, 1);
  assert.equal(normalized.components[0].name, 'python');
  assert.equal(normalized.components[0].filesAnalyzed, 2);
  assert.equal(normalized.components[0].normalizedFindingCount, null);
  assert.equal(normalized.components[0].highComplexityCount, 1);
  assert.equal(normalized.components[0].syntax.validFiles, 1);
});

test('multi-language aggregates expose components and polyglot data without inventing findings', () => {
  const normalized = contracts.normalizeAnalysisJob({
    job_id: 4,
    status: 'completed',
    progress: 100,
    results: {
      language: 'python,javascript',
      languages: ['python', 'javascript'],
      files_analyzed: 5,
      components: {
        python: {
          language: 'python',
          files_analyzed: 2,
          analysis_types: ['syntax_analysis'],
          analysis_results: {
            syntax_analysis: {
              total_files: 2,
              valid_files: 2,
              syntax_errors: []
            }
          }
        },
        javascript: {
          language: 'javascript',
          files_analyzed: 3,
          analysis_types: ['complexity_analysis'],
          analysis_results: {
            complexity_analysis: {
              high_complexity_functions: []
            }
          }
        },
        polyglot: {
          analysis_type: 'polyglot_cross_language',
          languages_found: ['python', 'javascript'],
          total_files: 5,
          cross_language_dependencies: {
            api_dependencies: [{ endpoint: '/api/users' }],
            shared_resources: []
          },
          recommendations: [
            'Repository appears to be single-language. Consider polyglot analysis when multiple languages are present.'
          ]
        }
      }
    }
  });

  assert.equal(normalized.findings.present, false);
  assert.equal(normalized.summary.source, 'legacy-aggregated');
  assert.deepEqual(normalized.summary.languages, ['python', 'javascript']);
  assert.equal(normalized.summary.filesAnalyzed, 5);
  assert.equal(normalized.components.length, 3);
  assert.deepEqual(
    normalized.components.map((component) => component.name),
    ['python', 'javascript', 'polyglot']
  );

  const python = normalized.components[0];
  assert.equal(python.filesAnalyzed, 2);
  assert.equal(python.normalizedFindingCount, null);
  assert.deepEqual(python.analysisTypes, ['syntax_analysis']);

  const javascript = normalized.components[1];
  assert.equal(javascript.highComplexityCount, 0);

  const polyglot = normalized.components[2];
  assert.equal(polyglot.isPolyglot, true);
  assert.equal(polyglot.filesAnalyzed, 5);
  assert.deepEqual(polyglot.polyglot.languagesFound, [
    'python',
    'javascript'
  ]);
  assert.equal(
    polyglot.polyglot.crossLanguageDependencyEntries,
    1
  );
  assert.equal(polyglot.polyglot.recommendations.length, 1);
});

test('distinguishes absent, empty, nested and duplicate findings', () => {
  const empty = contracts.normalizeAnalysisJob({
    job_id: 5,
    status: 'completed',
    results: { findings: [] }
  });
  assert.equal(empty.findings.present, true);
  assert.equal(empty.findings.totalCount, 0);
  assert.equal(empty.findings.invalidCount, 0);

  const absent = contracts.normalizeAnalysisJob({
    job_id: 6,
    status: 'completed',
    results: { files_analyzed: 1 }
  });
  assert.equal(absent.findings.present, false);

  const finding = validFinding();
  const deduped = contracts.normalizeAnalysisJob({
    job_id: 7,
    status: 'completed',
    results: {
      findings: [finding],
      components: {
        python: {
          language: 'python',
          findings: [finding]
        }
      }
    }
  });
  assert.equal(deduped.findings.present, true);
  assert.equal(deduped.findings.totalCount, 1);
  assert.equal(deduped.findings.items[0].valid, true);

  const v1Output = contracts.normalizeAnalysisJob({
    job_id: 8,
    status: 'completed',
    results: {
      producer: finding.producer,
      snapshot_id: finding.snapshot_id,
      files_analyzed: 1,
      analysis_types: ['complexity_analysis'],
      findings: [finding],
      diagnostics: [
        {
          severity: 'warning',
          code: 'v1.python.syntax_error',
          path: 'broken.py',
          line: 2,
          message: 'syntax error'
        }
      ],
      legacy_output: {
        language: 'python',
        analysis_types: ['complexity_analysis'],
        files_analyzed: 1,
        analysis_results: {
          complexity_analysis: {
            high_complexity_functions: []
          }
        }
      }
    }
  });
  assert.equal(v1Output.findings.totalCount, 1);
  assert.equal(v1Output.summary.source, 'normalized');
  assert.equal(v1Output.summary.producer.version, '0.1.0');
  assert.equal(v1Output.legacy.present, true);
  assert.equal(v1Output.legacy.complexityPresent, true);
  assert.equal(v1Output.legacy.highComplexity.length, 0);
  assert.equal(v1Output.diagnostics.length, 1);
  assert.equal(v1Output.diagnostics[0].code, 'v1.python.syntax_error');
});

test('malformed findings are marked invalid instead of dropped or silently repaired', () => {
  const normalized = contracts.normalizeAnalysisJob({
    job_id: 9,
    status: 'completed',
    results: {
      findings: [
        {
          schema_version: '0.9.0',
          severity: 'catastrophic',
          status: 'made-up'
        },
        'not-an-object'
      ]
    }
  });

  assert.equal(normalized.findings.present, true);
  assert.equal(normalized.findings.totalCount, 2);
  assert.equal(normalized.findings.validCount, 0);
  assert.equal(normalized.findings.invalidCount, 2);

  const first = normalized.findings.items[0];
  assert.equal(first.valid, false);
  assert.ok(first.issues.some((issue) => issue.includes('schema_version')));
  assert.ok(first.issues.some((issue) => issue.includes('severity')));
  assert.equal(first.severity, 'catastrophic');
  assert.equal(first.status, 'made-up');
  assert.equal(first.title, 'Untitled finding');

  const second = normalized.findings.items[1];
  assert.equal(second.valid, false);
  assert.ok(second.issues.includes('finding is not an object'));
  assert.equal(second.status, 'unknown');

  const namespaced = validFinding();
  namespaced.status = 'external:triaged';
  assert.deepEqual(contracts.validateFinding(namespaced), []);
});

test('missing job and result fields remain unknown and warnings are surfaced', () => {
  const unknown = contracts.normalizeAnalysisJob({
    job_id: 11,
    status: 'mystery',
    progress: null,
    started_at: null,
    completed_at: null,
    error_message: null,
    results: null
  });

  assert.equal(unknown.job.status, 'mystery');
  assert.equal(unknown.job.progress, null);
  assert.equal(unknown.job.errorMessage, null);
  assert.equal(unknown.job.resultsPresent, false);
  assert.equal(unknown.summary.filesAnalyzed, null);
  assert.equal(unknown.summary.languageLabel, null);
  assert.equal(unknown.summary.producer, null);
  assert.equal(unknown.findings.present, false);
  assert.equal(unknown.legacy.present, false);
  assert.deepEqual(unknown.components, []);
  assert.equal(contracts.formatTimestamp(null), 'unknown');
  assert.equal(contracts.formatTimestamp('not-a-date'), 'not-a-date');

  const nonObjectResults = contracts.normalizeAnalysisJob({
    job_id: 12,
    status: 'completed',
    results: ['unexpected']
  });
  assert.equal(nonObjectResults.job.resultsPresent, true);
  assert.equal(nonObjectResults.warnings.length, 1);
  assert.ok(nonObjectResults.warnings[0].includes('not an object'));
});
