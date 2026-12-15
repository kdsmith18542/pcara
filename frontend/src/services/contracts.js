/* eslint-env node, browser */

/**
 * Pure data-contract adapter for the legacy FastAPI v1 analysis UI.
 *
 * The adapter is deliberately framework-free so it can be tested with Node and
 * reused by the React pages. It never fabricates findings, metrics or
 * provenance: fields missing from a payload remain unknown, normalized
 * findings that do not match the schema 1.0.0 envelope are surfaced as invalid
 * instead of being silently repaired, and legacy analyzer output is kept
 * separate from normalized findings.
 */

const FINDING_SCHEMA_VERSION = '1.0.0';

const SEVERITY_COLORS = Object.freeze({
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'info',
  informational: 'default',
  unknown: 'default'
});

const CONFIDENCE_COLORS = Object.freeze({
  high: 'success',
  medium: 'info',
  low: 'warning',
  unassessed: 'default'
});

const FINDING_STATUS_COLORS = Object.freeze({
  candidate: 'warning',
  'needs-review': 'warning',
  reproduced: 'info',
  validated: 'success',
  resolved: 'success',
  'false-positive': 'default',
  'accepted-risk': 'info'
});

const JOB_STATUS_COLORS = Object.freeze({
  pending: 'info',
  running: 'warning',
  completed: 'success',
  failed: 'error'
});

const SEVERITY_VALUES = new Set([
  'critical',
  'high',
  'medium',
  'low',
  'informational',
  'unknown'
]);
const CONFIDENCE_VALUES = new Set(['high', 'medium', 'low', 'unassessed']);
const FINDING_STATUS_VALUES = new Set([
  'candidate',
  'needs-review',
  'reproduced',
  'validated',
  'resolved',
  'false-positive',
  'accepted-risk'
]);
const NAMESPACED_STATUS = /^[a-z0-9-]+:[a-z0-9._-]+$/;
const FINDING_ID_PATTERN = /^finding:sha256:[0-9a-f]{64}$/;
const SNAPSHOT_ID_PATTERN = /^pcara:sha256:[0-9a-f]{64}$/;
const KNOWN_COMPONENT_ORDER = ['python', 'javascript', 'csharp', 'polyglot'];

function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function asNonEmptyString(value) {
  return typeof value === 'string' && value.trim().length > 0 ? value : null;
}

function asFiniteNumber(value) {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

function asArray(value) {
  return Array.isArray(value) ? value : [];
}

function asStringList(value) {
  return asArray(value).filter(
    (item) => typeof item === 'string' && item.trim().length > 0
  );
}

function uniqueStrings(values) {
  const seen = new Set();
  const result = [];
  for (const value of values) {
    const text = asNonEmptyString(value);
    if (text !== null && !seen.has(text)) {
      seen.add(text);
      result.push(text);
    }
  }
  return result;
}

function severityColor(severity) {
  return SEVERITY_COLORS[severity] || 'default';
}

function confidenceColor(confidence) {
  return CONFIDENCE_COLORS[confidence] || 'default';
}

function findingStatusColor(status) {
  return FINDING_STATUS_COLORS[status] || 'default';
}

function jobStatusColor(status) {
  return JOB_STATUS_COLORS[status] || 'default';
}

function formatTimestamp(value) {
  const text = asNonEmptyString(value);
  if (!text) {
    return 'unknown';
  }
  const date = new Date(text);
  if (Number.isNaN(date.getTime())) {
    return text;
  }
  return date.toLocaleString();
}

function formatFileLine(file, line) {
  const path = asNonEmptyString(file) || 'unknown file';
  const number = asFiniteNumber(line);
  return number === null ? path : `${path}:${number}`;
}

function formatLocation(location) {
  if (!isObject(location)) {
    return 'Unknown location';
  }
  const filePath =
    asNonEmptyString(location.file_path) || asNonEmptyString(location.filePath);
  const range = isObject(location.range) ? location.range : null;
  if (!filePath) {
    return range ? `Unknown file (${formatRange(range)})` : 'Unknown location';
  }
  if (!range) {
    return filePath;
  }
  const startLine = asFiniteNumber(range.start_line);
  const startColumn = asFiniteNumber(range.start_column);
  const endLine = asFiniteNumber(range.end_line);
  const endColumn = asFiniteNumber(range.end_column);
  if (startLine === null) {
    return filePath;
  }
  let label = `${filePath}:${startLine}`;
  if (startColumn !== null) {
    label += `:${startColumn}`;
  }
  if (endLine !== null && endLine !== startLine) {
    label += `-${endLine}`;
    if (endColumn !== null) {
      label += `:${endColumn}`;
    }
  } else if (
    endColumn !== null &&
    endColumn !== startColumn
  ) {
    label += `-${endColumn}`;
  }
  return label;
}

function formatRange(range) {
  if (!isObject(range)) {
    return 'unknown range';
  }
  const startLine = asFiniteNumber(range.start_line);
  const startColumn = asFiniteNumber(range.start_column);
  const endLine = asFiniteNumber(range.end_line);
  const endColumn = asFiniteNumber(range.end_column);
  if (startLine === null) {
    return 'unknown range';
  }
  let label = `${startLine}`;
  if (startColumn !== null) {
    label += `:${startColumn}`;
  }
  if (endLine !== null) {
    label += `-${endLine}`;
    if (endColumn !== null) {
      label += `:${endColumn}`;
    }
  }
  return label;
}

function normalizeLocation(raw) {
  const obj = isObject(raw) ? raw : {};
  const range = isObject(obj.range)
    ? {
        startLine: asFiniteNumber(obj.range.start_line),
        startColumn: asFiniteNumber(obj.range.start_column),
        endLine: asFiniteNumber(obj.range.end_line),
        endColumn: asFiniteNumber(obj.range.end_column)
      }
    : null;
  return {
    filePath:
      asNonEmptyString(obj.file_path) || asNonEmptyString(obj.filePath),
    symbolId: asNonEmptyString(obj.symbol_id) || asNonEmptyString(obj.symbolId),
    graphNodeId:
      asNonEmptyString(obj.graph_node_id) || asNonEmptyString(obj.graphNodeId),
    range,
    label: formatLocation(obj)
  };
}

function normalizeProducer(raw) {
  if (!isObject(raw)) {
    return null;
  }
  return {
    product: asNonEmptyString(raw.product),
    version:
      asNonEmptyString(raw.version) || asNonEmptyString(raw.product_version),
    engineVersion: asNonEmptyString(raw.engine_version)
  };
}

function formatProducer(producer) {
  if (!producer) {
    return 'unknown producer';
  }
  const product = producer.product || 'unknown-product';
  const version = producer.version || 'unknown-version';
  let label = `${product} ${version}`;
  if (producer.engineVersion) {
    label += ` (engine ${producer.engineVersion})`;
  }
  return label;
}

function formatEvidenceProvenance(evidence) {
  const obj = isObject(evidence) ? evidence : {};
  const tool = asNonEmptyString(obj.tool) || 'unknown-tool';
  const version =
    asNonEmptyString(obj.tool_version) ||
    asNonEmptyString(obj.toolVersion) ||
    'unknown-version';
  return `${tool}@${version}`;
}

function normalizeEvidence(raw) {
  const obj = isObject(raw) ? raw : {};
  const producer = normalizeProducer(obj.producer);
  return {
    producer,
    producerLabel: formatProducer(producer),
    tool: asNonEmptyString(obj.tool),
    toolVersion: asNonEmptyString(obj.tool_version),
    provenance: formatEvidenceProvenance(obj),
    kind: asNonEmptyString(obj.kind),
    location: isObject(obj.location) ? normalizeLocation(obj.location) : null,
    description: asNonEmptyString(obj.description),
    facts: isObject(obj.facts) ? obj.facts : null
  };
}

function validateFinding(raw) {
  const issues = [];
  if (!isObject(raw)) {
    return ['finding is not an object'];
  }
  if (raw.schema_version !== FINDING_SCHEMA_VERSION) {
    issues.push(
      `schema_version is ${JSON.stringify(
        raw.schema_version === undefined ? null : raw.schema_version
      )}, expected "${FINDING_SCHEMA_VERSION}"`
    );
  }
  const findingId = asNonEmptyString(raw.finding_id);
  if (!findingId) {
    issues.push('missing finding_id');
  } else if (!FINDING_ID_PATTERN.test(findingId)) {
    issues.push('finding_id is not a schema 1.0.0 digest');
  }
  if (!isObject(raw.producer)) {
    issues.push('missing producer');
  } else {
    if (!asNonEmptyString(raw.producer.product)) {
      issues.push('producer.product is missing');
    }
    if (!asNonEmptyString(raw.producer.version)) {
      issues.push('producer.version is missing');
    }
  }
  const snapshotId = asNonEmptyString(raw.snapshot_id);
  if (!snapshotId) {
    issues.push('missing snapshot_id');
  } else if (!SNAPSHOT_ID_PATTERN.test(snapshotId)) {
    issues.push('snapshot_id is not a PCARA snapshot digest');
  }
  for (const field of ['rule_id', 'title', 'description', 'category']) {
    if (!asNonEmptyString(raw[field])) {
      issues.push(`${field} is missing`);
    }
  }
  if (!SEVERITY_VALUES.has(raw.severity)) {
    issues.push(
      `severity ${JSON.stringify(
        raw.severity === undefined ? null : raw.severity
      )} is not a schema enum value`
    );
  }
  if (!CONFIDENCE_VALUES.has(raw.confidence)) {
    issues.push(
      `confidence ${JSON.stringify(
        raw.confidence === undefined ? null : raw.confidence
      )} is not a schema enum value`
    );
  }
  if (
    !FINDING_STATUS_VALUES.has(raw.status) &&
    !(typeof raw.status === 'string' && NAMESPACED_STATUS.test(raw.status))
  ) {
    issues.push(
      `status ${JSON.stringify(
        raw.status === undefined ? null : raw.status
      )} is not a schema status value`
    );
  }
  const locations = asArray(raw.locations);
  if (!Array.isArray(raw.locations)) {
    issues.push('locations is not an array');
  }
  const graphEntities = asArray(raw.graph_entities);
  if (!Array.isArray(raw.graph_entities)) {
    issues.push('graph_entities is not an array');
  }
  if (
    Array.isArray(raw.locations) &&
    Array.isArray(raw.graph_entities) &&
    locations.length === 0 &&
    graphEntities.length === 0
  ) {
    issues.push('finding must include at least one location or graph entity');
  }
  if (!Array.isArray(raw.evidence)) {
    issues.push('evidence is not an array');
  } else if (raw.evidence.length === 0) {
    issues.push('evidence is empty');
  } else {
    raw.evidence.forEach((item, index) => {
      if (!isObject(item)) {
        issues.push(`evidence[${index}] is not an object`);
        return;
      }
      if (!asNonEmptyString(item.tool)) {
        issues.push(`evidence[${index}].tool is missing`);
      }
      if (!asNonEmptyString(item.tool_version)) {
        issues.push(`evidence[${index}].tool_version is missing`);
      }
      if (!asNonEmptyString(item.kind)) {
        issues.push(`evidence[${index}].kind is missing`);
      }
    });
  }
  if (typeof raw.impact !== 'string') {
    issues.push('impact is not a string');
  }
  for (const field of [
    'preconditions',
    'remediation',
    'limitations',
    'unknowns'
  ]) {
    if (!Array.isArray(raw[field])) {
      issues.push(`${field} is not an array`);
    }
  }
  if (!isObject(raw.extensions)) {
    issues.push('extensions is not an object');
  }
  return issues;
}

function normalizeFinding(raw, source) {
  const issues = validateFinding(raw);
  const obj = isObject(raw) ? raw : {};
  return {
    valid: issues.length === 0,
    issues,
    source: source || null,
    schemaVersion: asNonEmptyString(obj.schema_version),
    findingId: asNonEmptyString(obj.finding_id),
    producer: normalizeProducer(obj.producer),
    snapshotId: asNonEmptyString(obj.snapshot_id),
    ruleId: asNonEmptyString(obj.rule_id) || 'unknown-rule',
    title: asNonEmptyString(obj.title) || 'Untitled finding',
    description:
      asNonEmptyString(obj.description) || 'No description provided.',
    category: asNonEmptyString(obj.category) || 'unknown',
    severity: asNonEmptyString(obj.severity) || 'unknown',
    confidence: asNonEmptyString(obj.confidence) || 'unassessed',
    status: asNonEmptyString(obj.status) || 'unknown',
    locations: asArray(obj.locations).map(normalizeLocation),
    graphEntities: asArray(obj.graph_entities).filter(
      (item) => typeof item === 'string' && item.trim().length > 0
    ),
    evidence: asArray(obj.evidence).map(normalizeEvidence),
    impact: typeof obj.impact === 'string' ? obj.impact : '',
    preconditions: asStringList(obj.preconditions),
    remediation: asStringList(obj.remediation),
    limitations: asStringList(obj.limitations),
    unknowns: asStringList(obj.unknowns),
    extensionsKeys: isObject(obj.extensions)
      ? Object.keys(obj.extensions).sort()
      : []
  };
}

function orderedComponentNames(components) {
  if (!isObject(components)) {
    return [];
  }
  const names = Object.keys(components);
  return names.sort((left, right) => {
    const leftIndex = KNOWN_COMPONENT_ORDER.indexOf(left);
    const rightIndex = KNOWN_COMPONENT_ORDER.indexOf(right);
    if (leftIndex !== -1 || rightIndex !== -1) {
      const a = leftIndex === -1 ? Number.MAX_SAFE_INTEGER : leftIndex;
      const b = rightIndex === -1 ? Number.MAX_SAFE_INTEGER : rightIndex;
      if (a !== b) {
        return a - b;
      }
    }
    return left.localeCompare(right);
  });
}

function collectFindings(results, warnings) {
  const containers = [];
  const addContainer = (label, value) => {
    if (isObject(value)) {
      containers.push({ label, value });
    }
  };

  if (isObject(results)) {
    addContainer('results', results);
    addContainer('legacy_output', results.legacy_output);
    if (isObject(results.components)) {
      for (const name of orderedComponentNames(results.components)) {
        const component = results.components[name];
        addContainer(name, component);
        if (isObject(component)) {
          addContainer(`${name}.legacy_output`, component.legacy_output);
        }
      }
    }
  }

  let present = false;
  const items = [];
  const seenIds = new Set();
  for (const { label, value } of containers) {
    if (!Object.prototype.hasOwnProperty.call(value, 'findings')) {
      continue;
    }
    if (!Array.isArray(value.findings)) {
      warnings.push(
        `Container "${label}" has a non-array findings field; it was not rendered.`
      );
      continue;
    }
    present = true;
    value.findings.forEach((raw, index) => {
      const sourceComponent =
        label === 'results' || label === 'legacy_output'
          ? null
          : label.replace(/\.legacy_output$/, '');
      const finding = normalizeFinding(raw, sourceComponent);
      if (finding.findingId !== null) {
        if (seenIds.has(finding.findingId)) {
          return;
        }
        seenIds.add(finding.findingId);
      } else {
        if (!finding.issues.some((issue) => issue.includes('finding_id'))) {
          finding.issues.unshift(`item[${index}] has no finding_id`);
        }
        finding.valid = false;
      }
      items.push(finding);
    });
  }

  const validCount = items.filter((item) => item.valid).length;
  return {
    present,
    items,
    totalCount: items.length,
    validCount,
    invalidCount: items.length - validCount
  };
}

function extractLegacyContainer(container) {
  if (!isObject(container) || !isObject(container.analysis_results)) {
    return null;
  }
  const analysis = container.analysis_results;
  const syntaxRaw = isObject(analysis.syntax_analysis)
    ? analysis.syntax_analysis
    : null;
  const complexityRaw = isObject(analysis.complexity_analysis)
    ? analysis.complexity_analysis
    : null;
  const securityRaw = isObject(analysis.security_analysis)
    ? analysis.security_analysis
    : null;
  const dependencyRaw = isObject(analysis.dependency_analysis)
    ? analysis.dependency_analysis
    : null;

  const syntax = syntaxRaw
    ? {
        totalFiles: asFiniteNumber(syntaxRaw.total_files),
        validFiles: asFiniteNumber(syntaxRaw.valid_files),
        errors: asArray(syntaxRaw.syntax_errors).map((rawError) => {
          const error = isObject(rawError) ? rawError : {};
          const file = asNonEmptyString(error.file);
          const line = asFiniteNumber(error.line);
          return {
            file,
            line,
            message:
              asNonEmptyString(error.message) ||
              asNonEmptyString(error.error) ||
              'Unknown syntax error',
            locationLabel: formatFileLine(file, line)
          };
        })
      }
    : null;

  const highComplexity = complexityRaw
    ? asArray(complexityRaw.high_complexity_functions).map((rawItem) => {
        const item = isObject(rawItem) ? rawItem : {};
        const file = asNonEmptyString(item.file);
        return {
          file,
          function: asNonEmptyString(item.function) || 'unknown function',
          complexity: asFiniteNumber(item.complexity),
          locationLabel: formatFileLine(file, null)
        };
      })
    : [];
  const securityIssues = securityRaw
    ? asArray(securityRaw.security_issues).map((rawIssue) => {
        const issue = isObject(rawIssue) ? rawIssue : {};
        const file = asNonEmptyString(issue.file);
        const line = asFiniteNumber(issue.line);
        return {
          file,
          line,
          issue: asNonEmptyString(issue.issue) || 'Unknown security issue',
          severity: asNonEmptyString(issue.severity) || 'unknown',
          locationLabel: formatFileLine(file, line)
        };
      })
    : [];

  return {
    syntax,
    complexityPresent: Boolean(complexityRaw),
    highComplexity,
    securityPresent: Boolean(securityRaw),
    securityTotalIssues: securityRaw
      ? asFiniteNumber(securityRaw.total_issues)
      : null,
    securityIssues,
    dependencyPresent: Boolean(dependencyRaw),
    dependencyTotal: dependencyRaw
      ? asFiniteNumber(dependencyRaw.total_dependencies)
      : null
  };
}

function collectLegacy(results) {
  const sources = [];
  const addSource = (label, raw) => {
    if (!isObject(raw)) {
      return;
    }
    const legacyRaw = isObject(raw.legacy_output) ? raw.legacy_output : raw;
    const extracted = extractLegacyContainer(legacyRaw);
    if (!extracted) {
      return;
    }
    const component =
      label ||
      asNonEmptyString(legacyRaw.language) ||
      'analysis';
    sources.push({ component, extracted });
  };

  if (isObject(results)) {
    if (isObject(results.legacy_output)) {
      addSource(null, results.legacy_output);
    }
    if (isObject(results.analysis_results)) {
      addSource(null, results);
    }
    if (isObject(results.components)) {
      for (const name of orderedComponentNames(results.components)) {
        addSource(name, results.components[name]);
      }
    }
  }

  const legacy = {
    present: sources.length > 0,
    syntaxPresent: false,
    syntaxReports: [],
    complexityPresent: false,
    highComplexity: [],
    securityPresent: false,
    securityIssues: [],
    dependencyPresent: false,
    dependencyTotals: []
  };

  for (const { component, extracted } of sources) {
    if (extracted.syntax) {
      legacy.syntaxPresent = true;
      legacy.syntaxReports.push({
        component,
        totalFiles: extracted.syntax.totalFiles,
        validFiles: extracted.syntax.validFiles,
        errors: extracted.syntax.errors.map((error) => ({
          ...error,
          component
        }))
      });
    }
    if (extracted.complexityPresent) {
      legacy.complexityPresent = true;
      for (const item of extracted.highComplexity) {
        legacy.highComplexity.push({ ...item, component });
      }
    }
    if (extracted.securityPresent) {
      legacy.securityPresent = true;
      for (const issue of extracted.securityIssues) {
        legacy.securityIssues.push({ ...issue, component });
      }
    }
    if (extracted.dependencyPresent) {
      legacy.dependencyPresent = true;
      legacy.dependencyTotals.push({
        component,
        totalDependencies: extracted.dependencyTotal
      });
    }
  }

  return legacy;
}

function countNestedArrays(value) {
  if (!isObject(value)) {
    return null;
  }
  let count = 0;
  for (const item of Object.values(value)) {
    if (Array.isArray(item)) {
      count += item.length;
    }
  }
  return count;
}

function normalizeComponents(results) {
  if (!isObject(results)) {
    return [];
  }
  let entries = [];
  if (isObject(results.components)) {
    entries = orderedComponentNames(results.components).map((name) => ({
      name,
      raw: results.components[name]
    }));
  } else {
    const legacyRoot = isObject(results.legacy_output)
      ? results.legacy_output
      : results;
    const hasShape =
      isObject(results) &&
      (asNonEmptyString(results.language) !== null ||
        asNonEmptyString(legacyRoot.language) !== null ||
        results.files_analyzed !== undefined ||
        isObject(results.analysis_results) ||
        isObject(legacyRoot.analysis_results) ||
        Array.isArray(results.findings));
    if (hasShape) {
      entries = [
        {
          name:
            asNonEmptyString(results.language) ||
            asNonEmptyString(legacyRoot.language) ||
            'result',
          raw: results
        }
      ];
    }
  }

  return entries.map(({ name, raw }) => {
    const component = isObject(raw) ? raw : {};
    const legacyRaw = isObject(component.legacy_output)
      ? component.legacy_output
      : component;
    const legacy = extractLegacyContainer(legacyRaw);
    const isPolyglot =
      name === 'polyglot' ||
      component.analysis_type === 'polyglot_cross_language';
    const analysisTypes = uniqueStrings([
      ...asStringList(component.analysis_types),
      ...asStringList(legacyRaw.analysis_types),
      ...Object.keys(isObject(component.analysis_results)
        ? component.analysis_results
        : {}),
      ...Object.keys(isObject(legacyRaw.analysis_results)
        ? legacyRaw.analysis_results
        : {})
    ]);
    const findingsRaw = Array.isArray(component.findings)
      ? component.findings
      : isObject(component.legacy_output) &&
        Array.isArray(component.legacy_output.findings)
      ? component.legacy_output.findings
      : null;
    const filesAnalyzed =
      asFiniteNumber(component.files_analyzed) !== null
        ? asFiniteNumber(component.files_analyzed)
        : isPolyglot
        ? asFiniteNumber(component.total_files)
        : asFiniteNumber(legacyRaw.files_analyzed);

    return {
      name,
      isPolyglot,
      language: isPolyglot
        ? null
        : asNonEmptyString(component.language) ||
          asNonEmptyString(legacyRaw.language) ||
          name,
      filesAnalyzed,
      analysisTypes,
      normalizedFindingCount:
        findingsRaw === null ? null : findingsRaw.length,
      syntax: legacy && legacy.syntax
        ? {
            totalFiles: legacy.syntax.totalFiles,
            validFiles: legacy.syntax.validFiles,
            errorCount: legacy.syntax.errors.length
          }
        : null,
      highComplexityCount:
        legacy && legacy.complexityPresent
          ? legacy.highComplexity.length
          : null,
      securityIssueCount:
        legacy && legacy.securityPresent
          ? legacy.securityIssues.length
          : null,
      dependencyTotal:
        legacy && legacy.dependencyPresent
          ? legacy.dependencyTotal
          : null,
      polyglot: isPolyglot
        ? {
            languagesFound: asStringList(component.languages_found),
            totalFiles: asFiniteNumber(component.total_files),
            crossLanguageDependencyEntries: countNestedArrays(
              component.cross_language_dependencies
            ),
            recommendations: asStringList(component.recommendations)
          }
        : null,
      warning: isObject(raw)
        ? null
        : 'Component payload is not an object.'
    };
  });
}

function normalizeDiagnostic(raw) {
  if (!isObject(raw)) {
    return {
      severity: 'unknown',
      code: null,
      path: null,
      line: null,
      message:
        typeof raw === 'string' && raw.trim().length > 0
          ? raw
          : 'Unknown diagnostic'
    };
  }
  return {
    severity: asNonEmptyString(raw.severity) || 'unknown',
    code: asNonEmptyString(raw.code),
    path: asNonEmptyString(raw.path),
    line: asFiniteNumber(raw.line),
    message:
      asNonEmptyString(raw.message) || 'No diagnostic message provided.'
  };
}

function collectDiagnostics(results) {
  const rawDiagnostics = [];
  if (isObject(results)) {
    if (Array.isArray(results.diagnostics)) {
      rawDiagnostics.push(...results.diagnostics);
    }
    if (
      isObject(results.legacy_output) &&
      Array.isArray(results.legacy_output.diagnostics)
    ) {
      rawDiagnostics.push(...results.legacy_output.diagnostics);
    }
    if (isObject(results.components)) {
      for (const name of orderedComponentNames(results.components)) {
        const component = results.components[name];
        if (isObject(component) && Array.isArray(component.diagnostics)) {
          rawDiagnostics.push(...component.diagnostics);
        }
      }
    }
  }
  const seen = new Set();
  const diagnostics = [];
  for (const raw of rawDiagnostics) {
    const diagnostic = normalizeDiagnostic(raw);
    const key = JSON.stringify(diagnostic);
    if (!seen.has(key)) {
      seen.add(key);
      diagnostics.push(diagnostic);
    }
  }
  return diagnostics;
}

function summarize(results) {
  const root = isObject(results) ? results : {};
  const legacyRoot = isObject(root.legacy_output)
    ? root.legacy_output
    : root;

  let languages = asStringList(root.languages);
  if (languages.length === 0 && isObject(root.components)) {
    languages = orderedComponentNames(root.components).filter(
      (name) => name !== 'polyglot'
    );
  }
  if (languages.length === 0) {
    const languageLabel =
      asNonEmptyString(root.language) || asNonEmptyString(legacyRoot.language);
    if (languageLabel) {
      languages = languageLabel
        .split(',')
        .map((value) => value.trim())
        .filter(Boolean);
    }
  }
  languages = uniqueStrings(languages);

  const analysisTypes = [];
  const addTypes = (value) => {
    analysisTypes.push(...asStringList(value));
  };
  addTypes(root.analysis_types);
  addTypes(legacyRoot.analysis_types);
  if (isObject(root.analysis_results)) {
    analysisTypes.push(...Object.keys(root.analysis_results));
  }
  if (isObject(legacyRoot.analysis_results)) {
    analysisTypes.push(...Object.keys(legacyRoot.analysis_results));
  }
  if (isObject(root.components)) {
    for (const name of orderedComponentNames(root.components)) {
      const component = root.components[name];
      if (!isObject(component)) {
        continue;
      }
      addTypes(component.analysis_types);
      if (isObject(component.analysis_results)) {
        analysisTypes.push(...Object.keys(component.analysis_results));
      }
    }
  }

  const filesAnalyzed =
    asFiniteNumber(root.files_analyzed) !== null
      ? asFiniteNumber(root.files_analyzed)
      : asFiniteNumber(legacyRoot.files_analyzed);

  let source = 'unknown';
  if (Array.isArray(root.findings)) {
    source = 'normalized';
  } else if (isObject(root.components)) {
    source = 'legacy-aggregated';
  } else if (isObject(root.analysis_results)) {
    source = 'legacy-single';
  } else if (isObject(root.legacy_output)) {
    source = 'normalized';
  } else if (Object.keys(root).length === 0) {
    source = 'empty';
  }

  return {
    filesAnalyzed,
    languages,
    languageLabel:
      languages.length > 0
        ? languages.join(', ')
        : asNonEmptyString(root.language) ||
          asNonEmptyString(legacyRoot.language),
    analysisTypes: uniqueStrings(analysisTypes),
    producer:
      normalizeProducer(root.producer) ||
      normalizeProducer(legacyRoot.producer),
    snapshotId:
      asNonEmptyString(root.snapshot_id) ||
      asNonEmptyString(legacyRoot.snapshot_id),
    source
  };
}

/**
 * Normalize an analysis-job response from `GET /analysis/{job_id}`.
 *
 * Supports the legacy single-language and aggregated multi-language shapes
 * returned by FastAPI v1, as well as a schema 1.0.0 `results.findings` array
 * (top-level, in `legacy_output`, or per component) if a producer supplies one.
 */
function normalizeAnalysisJob(raw) {
  const job = isObject(raw) ? raw : {};
  const warnings = [];
  const resultsPresent =
    job.results !== undefined && job.results !== null;
  const resultsIsObject = isObject(job.results);
  if (resultsPresent && !resultsIsObject) {
    warnings.push('Job results payload is not an object.');
  }
  const results = resultsIsObject ? job.results : {};

  const findings = collectFindings(results, warnings);
  const components = normalizeComponents(results);
  const legacy = collectLegacy(results);
  const diagnostics = collectDiagnostics(results);

  const progress = asFiniteNumber(job.progress);
  const id =
    asFiniteNumber(job.job_id) !== null
      ? asFiniteNumber(job.job_id)
      : asNonEmptyString(job.job_id);

  return {
    job: {
      id,
      status: asNonEmptyString(job.status) || 'unknown',
      progress,
      startedAt: asNonEmptyString(job.started_at),
      completedAt: asNonEmptyString(job.completed_at),
      errorMessage: asNonEmptyString(job.error_message),
      resultsPresent
    },
    summary: summarize(results),
    findings,
    diagnostics,
    components,
    legacy,
    warnings
  };
}

module.exports = {
  FINDING_SCHEMA_VERSION,
  normalizeAnalysisJob,
  normalizeFinding,
  normalizeProducer,
  normalizeEvidence,
  normalizeLocation,
  formatProducer,
  formatEvidenceProvenance,
  formatLocation,
  formatFileLine,
  formatTimestamp,
  severityColor,
  confidenceColor,
  findingStatusColor,
  jobStatusColor,
  validateFinding
};
