import React, { useState, useEffect } from 'react';
import {
  Container,
  Typography,
  Card,
  CardContent,
  LinearProgress,
  Box,
  Grid,
  Chip,
  Accordion,
  AccordionSummary,
  AccordionDetails,
  Alert
} from '@mui/material';
import {
  ExpandMore as ExpandMoreIcon
} from '@mui/icons-material';
import { useParams } from 'react-router-dom';
import api from '../services/api';
import contracts from '../services/contracts';

const SOURCE_LABELS = {
  normalized: 'PCARA normalized result',
  'legacy-aggregated': 'Legacy v1 aggregated multi-language result',
  'legacy-single': 'Legacy v1 single-language result',
  empty: 'Empty result payload',
  unknown: 'Unknown result shape'
};

function safeJson(value) {
  try {
    return JSON.stringify(value, null, 2);
  } catch {
    return '[unserializable facts]';
  }
}

function renderStringList(label, items) {
  if (!Array.isArray(items) || items.length === 0) {
    return null;
  }
  return (
    <Box sx={{ mt: 1 }}>
      <Typography variant="subtitle2">{label}</Typography>
      <Box component="ul" sx={{ mt: 0.5, pl: 2.5 }}>
        {items.map((item, index) => (
          <Typography component="li" variant="body2" key={`${label}-${index}`}>
            {item}
          </Typography>
        ))}
      </Box>
    </Box>
  );
}

function Analysis() {
  const { jobId } = useParams();
  const [analysisData, setAnalysisData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    let cancelled = false;
    let timer = null;
    setLoading(true);
    setError('');
    setAnalysisData(null);

    const poll = async () => {
      let terminal = false;
      try {
        const response = await api.get(`/analysis/${jobId}`);
        if (cancelled) {
          return;
        }
        setAnalysisData(response.data);
        setError('');
        const status = response.data?.status;
        terminal = status === 'completed' || status === 'failed';
        if (terminal) {
          setLoading(false);
        }
      } catch (err) {
        if (cancelled) {
          return;
        }
        console.error('Error fetching analysis data:', err);
        const detail = err.response?.data?.detail;
        // Never fabricate a completed result when the API fails.
        setAnalysisData(null);
        setError(
          typeof detail === 'string' && detail
            ? detail
            : 'Unable to load analysis job. The job may not exist or the API is unavailable.'
        );
        setLoading(false);
      }
      if (!cancelled && !terminal) {
        timer = setTimeout(poll, 5000);
      }
    };

    poll();
    return () => {
      cancelled = true;
      if (timer) {
        clearTimeout(timer);
      }
    };
  }, [jobId]);

  if (!analysisData) {
    return (
      <Container maxWidth="lg">
        <Typography variant="h4" gutterBottom>
          Analysis Results
        </Typography>
        {error && (
          <Alert severity="error" sx={{ mb: 2 }}>
            {error}
          </Alert>
        )}
        <Typography>
          {loading ? 'Loading analysis data...' : 'No analysis data available.'}
        </Typography>
      </Container>
    );
  }

  const normalized = contracts.normalizeAnalysisJob(analysisData);
  const { job, summary, findings, diagnostics, components, legacy, warnings } =
    normalized;

  return (
    <Container maxWidth="lg">
      <Typography variant="h4" gutterBottom>
        Analysis Results
      </Typography>

      {job.errorMessage && (
        <Alert severity="error" sx={{ mb: 2 }}>
          Job error: {job.errorMessage}
        </Alert>
      )}
      {job.status === 'failed' && !job.errorMessage && (
        <Alert severity="error" sx={{ mb: 2 }}>
          Job failed; the API did not provide an error message.
        </Alert>
      )}
      {job.status === 'completed' && !job.resultsPresent && (
        <Alert severity="warning" sx={{ mb: 2 }}>
          Job completed, but the API returned no results payload.
        </Alert>
      )}
      {job.resultsPresent && summary.source === 'unknown' && (
        <Alert severity="warning" sx={{ mb: 2 }}>
          The results payload did not match a recognized legacy or normalized
          PCARA shape; fields are shown as unknown.
        </Alert>
      )}
      {warnings.map((warning, index) => (
        <Alert severity="warning" sx={{ mb: 2 }} key={`warning-${index}`}>
          {warning}
        </Alert>
      ))}

      <Grid container spacing={3}>
        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Job Status
              </Typography>
              <Chip
                label={job.status}
                color={contracts.jobStatusColor(job.status)}
                sx={{ mb: 2 }}
              />
              {job.progress !== null ? (
                <>
                  <LinearProgress
                    variant="determinate"
                    value={Math.max(0, Math.min(100, job.progress))}
                  />
                  <Typography variant="body2" color="textSecondary" sx={{ mt: 1 }}>
                    Progress: {job.progress}%
                  </Typography>
                </>
              ) : (
                <Typography variant="body2" color="textSecondary">
                  Progress: unknown
                </Typography>
              )}
              <Typography variant="body2" color="textSecondary" sx={{ mt: 1 }}>
                Started: {contracts.formatTimestamp(job.startedAt)}
              </Typography>
              {job.completedAt && (
                <Typography variant="body2" color="textSecondary">
                  Completed: {contracts.formatTimestamp(job.completedAt)}
                </Typography>
              )}
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Analysis Summary
              </Typography>
              <Typography variant="body2">
                Files Analyzed:{' '}
                {summary.filesAnalyzed === null
                  ? 'unknown'
                  : summary.filesAnalyzed}
              </Typography>
              <Typography variant="body2">
                Languages: {summary.languageLabel || 'unknown'}
              </Typography>
              <Typography variant="body2">
                Analysis Types:{' '}
                {summary.analysisTypes.length > 0
                  ? summary.analysisTypes.join(', ')
                  : 'unknown'}
              </Typography>
              <Typography variant="body2">
                Result Shape: {SOURCE_LABELS[summary.source] || summary.source}
              </Typography>
              {summary.producer && (
                <Typography variant="body2" sx={{ mt: 1 }}>
                  Producer: {contracts.formatProducer(summary.producer)}
                </Typography>
              )}
              {summary.snapshotId && (
                <Typography
                  variant="caption"
                  color="textSecondary"
                  display="block"
                  sx={{ mt: 1, wordBreak: 'break-all' }}
                >
                  Snapshot: {summary.snapshotId}
                </Typography>
              )}
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Normalized Findings
              </Typography>
              {findings.present ? (
                <>
                  <Typography variant="h4">{findings.totalCount}</Typography>
                  <Typography variant="body2" color="textSecondary">
                    {findings.validCount} schema {contracts.FINDING_SCHEMA_VERSION}{' '}
                    valid
                    {findings.invalidCount > 0
                      ? ` · ${findings.invalidCount} invalid`
                      : ''}
                  </Typography>
                </>
              ) : (
                <>
                  <Typography variant="h5">Not included</Typography>
                  <Typography variant="caption" color="textSecondary">
                    Legacy compatibility result; see sections below.
                  </Typography>
                </>
              )}
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Normalized Findings (finding schema{' '}
                {contracts.FINDING_SCHEMA_VERSION})
              </Typography>
              {!findings.present ? (
                <Alert severity="info">
                  This job result does not include a normalized findings array.
                  The legacy FastAPI v1 compatibility layer returns
                  analyzer-specific results only; legacy output is shown
                  separately below and is not converted into fabricated
                  findings.
                </Alert>
              ) : findings.items.length === 0 ? (
                <Typography variant="body2" color="textSecondary">
                  No normalized findings were reported in this result.
                </Typography>
              ) : (
                <>
                  {findings.invalidCount > 0 && (
                    <Alert severity="warning" sx={{ mb: 2 }}>
                      {findings.invalidCount} finding(s) did not match the schema{' '}
                      {contracts.FINDING_SCHEMA_VERSION} envelope. They are shown
                      below with their validation issues instead of being dropped
                      or repaired.
                    </Alert>
                  )}
                  {findings.items.map((finding, index) => (
                    <Box
                      key={finding.findingId || `finding-${index}`}
                      sx={{
                        mb: 2,
                        p: 2,
                        border: '1px solid',
                        borderColor: finding.valid ? 'divider' : 'warning.main',
                        borderRadius: 1
                      }}
                    >
                      <Box
                        sx={{
                          display: 'flex',
                          flexWrap: 'wrap',
                          gap: 1,
                          alignItems: 'center',
                          mb: 1
                        }}
                      >
                        <Typography
                          variant="subtitle1"
                          sx={{ fontWeight: 600, mr: 'auto' }}
                        >
                          {finding.title}
                        </Typography>
                        {finding.source && (
                          <Chip
                            size="small"
                            label={`component: ${finding.source}`}
                            variant="outlined"
                          />
                        )}
                        <Chip
                          size="small"
                          label={`severity: ${finding.severity}`}
                          color={contracts.severityColor(finding.severity)}
                        />
                        <Chip
                          size="small"
                          label={`status: ${finding.status}`}
                          color={contracts.findingStatusColor(finding.status)}
                        />
                        <Chip
                          size="small"
                          label={`confidence: ${finding.confidence}`}
                          color={contracts.confidenceColor(finding.confidence)}
                        />
                      </Box>

                      {!finding.valid && (
                        <Alert severity="warning" sx={{ mb: 1 }}>
                          Validation issues: {finding.issues.join('; ')}
                        </Alert>
                      )}

                      <Typography variant="body2" sx={{ mb: 1 }}>
                        {finding.description}
                      </Typography>
                      <Typography
                        variant="caption"
                        color="textSecondary"
                        display="block"
                      >
                        Rule: {finding.ruleId} · Category: {finding.category}
                      </Typography>
                      <Typography
                        variant="caption"
                        color="textSecondary"
                        display="block"
                      >
                        Producer: {contracts.formatProducer(finding.producer)} ·
                        Snapshot: {finding.snapshotId || 'unknown'}
                      </Typography>
                      {finding.findingId && (
                        <Typography
                          variant="caption"
                          color="textSecondary"
                          display="block"
                          sx={{ wordBreak: 'break-all' }}
                        >
                          Finding ID: {finding.findingId}
                        </Typography>
                      )}
                      {finding.impact && (
                        <Typography variant="body2" sx={{ mt: 1 }}>
                          Impact: {finding.impact}
                        </Typography>
                      )}

                      {finding.locations.length > 0 && (
                        <Box sx={{ mt: 1.5 }}>
                          <Typography variant="subtitle2">Locations</Typography>
                          {finding.locations.map((location, locationIndex) => (
                            <Typography
                              variant="body2"
                              key={`location-${locationIndex}`}
                            >
                              {location.label}
                              {location.symbolId
                                ? ` · symbol: ${location.symbolId}`
                                : ''}
                              {location.graphNodeId
                                ? ` · graph node: ${location.graphNodeId}`
                                : ''}
                            </Typography>
                          ))}
                        </Box>
                      )}

                      {finding.graphEntities.length > 0 && (
                        <Box sx={{ mt: 1.5 }}>
                          <Typography variant="subtitle2">
                            Graph entities
                          </Typography>
                          <Box
                            sx={{
                              display: 'flex',
                              flexWrap: 'wrap',
                              gap: 0.5,
                              mt: 0.5
                            }}
                          >
                            {finding.graphEntities.map((entity, entityIndex) => (
                              <Chip
                                key={`entity-${entityIndex}`}
                                size="small"
                                label={entity}
                                variant="outlined"
                              />
                            ))}
                          </Box>
                        </Box>
                      )}

                      <Box sx={{ mt: 1.5 }}>
                        <Typography variant="subtitle2">Evidence</Typography>
                        {finding.evidence.length === 0 ? (
                          <Typography variant="body2" color="textSecondary">
                            No evidence records provided.
                          </Typography>
                        ) : (
                          finding.evidence.map((evidence, evidenceIndex) => (
                            <Box
                              key={`evidence-${evidenceIndex}`}
                              sx={{
                                mt: 1,
                                p: 1,
                                bgcolor: 'action.hover',
                                borderRadius: 1
                              }}
                            >
                              <Typography
                                variant="body2"
                                sx={{ fontWeight: 600 }}
                              >
                                {evidence.provenance} ·{' '}
                                {evidence.kind || 'unknown-kind'}
                              </Typography>
                              <Typography
                                variant="caption"
                                color="textSecondary"
                                display="block"
                              >
                                Producer: {evidence.producerLabel}
                              </Typography>
                              {evidence.location && (
                                <Typography
                                  variant="caption"
                                  color="textSecondary"
                                  display="block"
                                >
                                  Location: {evidence.location.label}
                                </Typography>
                              )}
                              {evidence.description && (
                                <Typography variant="body2" sx={{ mt: 0.5 }}>
                                  {evidence.description}
                                </Typography>
                              )}
                              {evidence.facts && (
                                <Box
                                  component="pre"
                                  sx={{
                                    mt: 0.5,
                                    mb: 0,
                                    p: 1,
                                    fontSize: '0.75rem',
                                    overflow: 'auto',
                                    bgcolor: 'background.paper',
                                    borderRadius: 1
                                  }}
                                >
                                  {safeJson(evidence.facts)}
                                </Box>
                              )}
                            </Box>
                          ))
                        )}
                      </Box>

                      {renderStringList('Remediation', finding.remediation)}
                      {renderStringList('Preconditions', finding.preconditions)}
                      {renderStringList('Limitations', finding.limitations)}
                      {renderStringList('Unknowns', finding.unknowns)}
                      {finding.extensionsKeys.length > 0 && (
                        <Typography
                          variant="caption"
                          color="textSecondary"
                          display="block"
                          sx={{ mt: 1 }}
                        >
                          Extensions: {finding.extensionsKeys.join(', ')}
                        </Typography>
                      )}
                    </Box>
                  ))}
                </>
              )}
            </CardContent>
          </Card>
        </Grid>

        {diagnostics.length > 0 && (
          <Grid item xs={12}>
            <Card>
              <CardContent>
                <Typography variant="h6" gutterBottom>
                  Diagnostics
                </Typography>
                {diagnostics.map((diagnostic, index) => (
                  <Typography variant="body2" key={`diagnostic-${index}`}>
                    [{diagnostic.severity}]{' '}
                    {diagnostic.code || 'unknown-code'}
                    {diagnostic.path
                      ? ` · ${contracts.formatFileLine(
                          diagnostic.path,
                          diagnostic.line
                        )}`
                      : ''}{' '}
                    — {diagnostic.message}
                  </Typography>
                ))}
              </CardContent>
            </Card>
          </Grid>
        )}

        {components.length > 0 && (
          <Grid item xs={12}>
            <Card>
              <CardContent>
                <Typography variant="h6" gutterBottom>
                  Result Components
                </Typography>
                <Grid container spacing={2}>
                  {components.map((component) => (
                    <Grid item xs={12} md={6} key={component.name}>
                      <Box
                        sx={{
                          p: 2,
                          border: '1px solid',
                          borderColor: 'divider',
                          borderRadius: 1
                        }}
                      >
                        <Box
                          sx={{
                            display: 'flex',
                            gap: 1,
                            flexWrap: 'wrap',
                            alignItems: 'center',
                            mb: 1
                          }}
                        >
                          <Typography
                            variant="subtitle1"
                            sx={{ fontWeight: 600 }}
                          >
                            {component.name}
                          </Typography>
                          {component.isPolyglot && (
                            <Chip
                              size="small"
                              label="cross-language"
                              color="info"
                            />
                          )}
                        </Box>
                        {component.warning && (
                          <Alert severity="warning" sx={{ mb: 1 }}>
                            {component.warning}
                          </Alert>
                        )}
                        {component.isPolyglot && component.polyglot ? (
                          <>
                            <Typography variant="body2">
                              Languages found:{' '}
                              {component.polyglot.languagesFound.length > 0
                                ? component.polyglot.languagesFound.join(', ')
                                : 'unknown'}
                            </Typography>
                            <Typography variant="body2">
                              Files analyzed:{' '}
                              {component.polyglot.totalFiles === null
                                ? 'unknown'
                                : component.polyglot.totalFiles}
                            </Typography>
                            <Typography variant="body2">
                              Cross-language dependency entries:{' '}
                              {component.polyglot
                                .crossLanguageDependencyEntries === null
                                ? 'unknown'
                                : component.polyglot
                                    .crossLanguageDependencyEntries}
                            </Typography>
                            {component.polyglot.recommendations.length > 0 && (
                              <Typography variant="body2" sx={{ mt: 1 }}>
                                Recommendations:{' '}
                                {component.polyglot.recommendations.join(' ')}
                              </Typography>
                            )}
                          </>
                        ) : (
                          <>
                            <Typography variant="body2">
                              Files analyzed:{' '}
                              {component.filesAnalyzed === null
                                ? 'unknown'
                                : component.filesAnalyzed}
                            </Typography>
                            <Typography variant="body2">
                              Analysis types:{' '}
                              {component.analysisTypes.length > 0
                                ? component.analysisTypes.join(', ')
                                : 'unknown'}
                            </Typography>
                            <Typography variant="body2">
                              Normalized findings:{' '}
                              {component.normalizedFindingCount === null
                                ? 'not included'
                                : component.normalizedFindingCount}
                            </Typography>
                            {component.syntax && (
                              <Typography variant="body2">
                                Syntax:{' '}
                                {component.syntax.validFiles === null
                                  ? 'unknown'
                                  : component.syntax.validFiles}{' '}
                                /{' '}
                                {component.syntax.totalFiles === null
                                  ? 'unknown'
                                  : component.syntax.totalFiles}{' '}
                                valid; {component.syntax.errorCount} errors
                              </Typography>
                            )}
                            {component.highComplexityCount !== null && (
                              <Typography variant="body2">
                                High-complexity functions:{' '}
                                {component.highComplexityCount}
                              </Typography>
                            )}
                            {component.securityIssueCount !== null && (
                              <Typography variant="body2">
                                Legacy security issues:{' '}
                                {component.securityIssueCount}
                              </Typography>
                            )}
                            {component.dependencyTotal !== null && (
                              <Typography variant="body2">
                                Dependencies: {component.dependencyTotal}
                              </Typography>
                            )}
                          </>
                        )}
                      </Box>
                    </Grid>
                  ))}
                </Grid>
              </CardContent>
            </Card>
          </Grid>
        )}

        {legacy.present && (
          <Grid item xs={12}>
            <Card>
              <CardContent>
                <Typography variant="h6" gutterBottom>
                  Legacy v1 Analyzer Output
                </Typography>
                <Typography
                  variant="body2"
                  color="textSecondary"
                  sx={{ mb: 2 }}
                >
                  Raw analyzer-specific output from the FastAPI v1 compatibility
                  layer. It is not normalized and may overlap with normalized
                  findings above.
                </Typography>

                {legacy.syntaxPresent && (
                  <Accordion>
                    <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                      <Typography>Syntax Analysis (legacy)</Typography>
                    </AccordionSummary>
                    <AccordionDetails>
                      {legacy.syntaxReports.map((report, index) => (
                        <Box key={`syntax-${index}`} sx={{ mb: 2 }}>
                          <Typography variant="subtitle2">
                            {report.component}
                          </Typography>
                          <Typography variant="body2">
                            Valid Files:{' '}
                            {report.validFiles === null
                              ? 'unknown'
                              : report.validFiles}{' '}
                            /{' '}
                            {report.totalFiles === null
                              ? 'unknown'
                              : report.totalFiles}
                          </Typography>
                          {report.errors.length === 0 ? (
                            <Typography
                              variant="body2"
                              color="textSecondary"
                            >
                              No syntax errors reported.
                            </Typography>
                          ) : (
                            report.errors.map((syntaxError, errorIndex) => (
                              <Typography
                                key={`syntax-error-${errorIndex}`}
                                variant="body2"
                                color="error"
                              >
                                {syntaxError.component}:{' '}
                                {syntaxError.locationLabel} -{' '}
                                {syntaxError.message}
                              </Typography>
                            ))
                          )}
                        </Box>
                      ))}
                    </AccordionDetails>
                  </Accordion>
                )}

                {legacy.complexityPresent && (
                  <Accordion>
                    <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                      <Typography>
                        High Complexity Functions (legacy)
                      </Typography>
                    </AccordionSummary>
                    <AccordionDetails>
                      {legacy.highComplexity.length === 0 ? (
                        <Typography variant="body2" color="textSecondary">
                          No high-complexity functions reported.
                        </Typography>
                      ) : (
                        legacy.highComplexity.map((func, index) => (
                          <Box
                            key={`complexity-${index}`}
                            sx={{
                              mb: 1,
                              p: 1,
                              bgcolor: 'background.paper',
                              border: '1px solid #e0e0e0',
                              borderRadius: 1
                            }}
                          >
                            <Typography variant="subtitle2">
                              {func.function}
                            </Typography>
                            <Typography
                              variant="body2"
                              color="textSecondary"
                            >
                              {func.component} · File: {func.locationLabel} ·
                              Complexity:{' '}
                              {func.complexity === null
                                ? 'unknown'
                                : func.complexity}
                            </Typography>
                          </Box>
                        ))
                      )}
                    </AccordionDetails>
                  </Accordion>
                )}

                {legacy.securityPresent && (
                  <Accordion>
                    <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                      <Typography>
                        Security Issues (legacy)
                      </Typography>
                    </AccordionSummary>
                    <AccordionDetails>
                      {legacy.securityIssues.length === 0 ? (
                        <Typography variant="body2" color="textSecondary">
                          No security issues reported.
                        </Typography>
                      ) : (
                        legacy.securityIssues.map((issue, index) => (
                          <Typography
                            key={`security-${index}`}
                            variant="body2"
                            sx={{ mb: 0.5 }}
                          >
                            {issue.component} · {issue.locationLabel} · [
                            {issue.severity}] {issue.issue}
                          </Typography>
                        ))
                      )}
                    </AccordionDetails>
                  </Accordion>
                )}

                {legacy.dependencyPresent && (
                  <Box sx={{ mt: 2 }}>
                    <Typography variant="subtitle2">
                      Dependency Totals (legacy)
                    </Typography>
                    {legacy.dependencyTotals.map((dependency, index) => (
                      <Typography
                        variant="body2"
                        key={`dependency-${index}`}
                      >
                        {dependency.component}:{' '}
                        {dependency.totalDependencies === null
                          ? 'unknown'
                          : dependency.totalDependencies}{' '}
                        dependencies
                      </Typography>
                    ))}
                  </Box>
                )}

                {!legacy.syntaxPresent &&
                  !legacy.complexityPresent &&
                  !legacy.securityPresent &&
                  !legacy.dependencyPresent && (
                    <Typography variant="body2" color="textSecondary">
                      No recognized legacy analysis sections were present in
                      the payload.
                    </Typography>
                  )}
              </CardContent>
            </Card>
          </Grid>
        )}
      </Grid>
    </Container>
  );
}

export default Analysis;
