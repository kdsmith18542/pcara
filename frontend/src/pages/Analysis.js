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
import {
  PieChart,
  Pie,
  Cell,
  ResponsiveContainer,
  Tooltip
} from 'recharts';
import api from '../services/api';

function Analysis() {
  const { jobId } = useParams();
  const [analysisData, setAnalysisData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  useEffect(() => {
    fetchAnalysisData();
    const interval = setInterval(fetchAnalysisData, 5000);
    return () => clearInterval(interval);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [jobId]);

  const fetchAnalysisData = async () => {
    try {
      const response = await api.get(`/analysis/${jobId}`);
      setAnalysisData(response.data);
      setError('');
      if (response.data.status === 'completed' || response.data.status === 'failed') {
        setLoading(false);
      }
    } catch (err) {
      console.error('Error fetching analysis data:', err);
      // Never fabricate a completed result when the API fails.
      setAnalysisData(null);
      setError(
        err.response?.data?.detail ||
          'Unable to load analysis job. The job may not exist or the API is unavailable.'
      );
      setLoading(false);
    }
  };

  const getStatusColor = (status) => {
    switch (status) {
      case 'completed': return 'success';
      case 'running': return 'warning';
      case 'failed': return 'error';
      default: return 'default';
    }
  };

  const COLORS = ['#0088FE', '#00C49F', '#FFBB28', '#FF8042'];

  const highComplexity =
    analysisData?.results?.analysis_results?.complexity_analysis
      ?.high_complexity_functions;
  const complexityData = Array.isArray(highComplexity)
    ? highComplexity.map((item) => ({
        name: item.function || 'unknown',
        value: Number(item.complexity) || 0
      }))
    : [];
  const syntaxResults =
    analysisData?.results?.analysis_results?.syntax_analysis;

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
        <Typography>{loading ? 'Loading analysis data...' : 'No analysis data available.'}</Typography>
      </Container>
    );
  }

  return (
    <Container maxWidth="lg">
      <Typography variant="h4" gutterBottom>
        Analysis Results
      </Typography>

      {error && (
        <Alert severity="warning" sx={{ mb: 2 }}>
          {error}
        </Alert>
      )}

      <Grid container spacing={3}>
        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Job Status
              </Typography>
              <Chip
                label={analysisData.status || 'unknown'}
                color={getStatusColor(analysisData.status)}
                sx={{ mb: 2 }}
              />
              {analysisData.status === 'running' && (
                <LinearProgress variant="determinate" value={analysisData.progress || 0} />
              )}
              <Typography variant="body2" color="textSecondary" sx={{ mt: 1 }}>
                Progress: {analysisData.progress ?? 0}%
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Analysis Summary
              </Typography>
              <Typography>
                Files Analyzed: {analysisData.results?.files_analyzed ?? 'unknown'}
              </Typography>
              <Typography>
                Language: {analysisData.results?.language || 'unknown'}
              </Typography>
              <Typography>
                Started: {analysisData.started_at ? new Date(analysisData.started_at).toLocaleString() : 'unknown'}
              </Typography>
              {analysisData.completed_at && (
                <Typography>
                  Completed: {new Date(analysisData.completed_at).toLocaleString()}
                </Typography>
              )}
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                High Complexity Functions
              </Typography>
              {complexityData.length > 0 ? (
                <ResponsiveContainer width="100%" height={200}>
                  <PieChart>
                    <Pie
                      data={complexityData}
                      cx="50%"
                      cy="50%"
                      outerRadius={80}
                      fill="#8884d8"
                      dataKey="value"
                      label
                    >
                      {complexityData.map((entry, index) => (
                        <Cell key={`cell-${index}`} fill={COLORS[index % COLORS.length]} />
                      ))}
                    </Pie>
                    <Tooltip />
                  </PieChart>
                </ResponsiveContainer>
              ) : (
                <Typography variant="body2" color="textSecondary">
                  No complexity data reported.
                </Typography>
              )}
            </CardContent>
          </Card>
        </Grid>

        {analysisData.results && (
          <Grid item xs={12}>
            <Card>
              <CardContent>
                <Typography variant="h6" gutterBottom>
                  Detailed Analysis Results
                </Typography>

                {Array.isArray(highComplexity) && highComplexity.length > 0 && (
                  <Accordion>
                    <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                      <Typography>High Complexity Functions</Typography>
                    </AccordionSummary>
                    <AccordionDetails>
                      {highComplexity.map((func, index) => (
                        <Box key={index} sx={{ mb: 1, p: 1, bgcolor: 'background.paper', border: '1px solid #e0e0e0' }}>
                          <Typography variant="subtitle2">{func.function}</Typography>
                          <Typography variant="body2" color="textSecondary">
                            File: {func.file} | Complexity: {func.complexity}
                          </Typography>
                        </Box>
                      ))}
                    </AccordionDetails>
                  </Accordion>
                )}

                {syntaxResults && (
                  <Accordion>
                    <AccordionSummary expandIcon={<ExpandMoreIcon />}>
                      <Typography>Syntax Analysis</Typography>
                    </AccordionSummary>
                    <AccordionDetails>
                      <Typography>
                        Valid Files: {syntaxResults.valid_files ?? 'unknown'} / {syntaxResults.total_files ?? 'unknown'}
                      </Typography>
                      {Array.isArray(syntaxResults.syntax_errors) && syntaxResults.syntax_errors.length > 0 && (
                        <Box sx={{ mt: 2 }}>
                          <Typography variant="subtitle2" color="error">Syntax Errors:</Typography>
                          {syntaxResults.syntax_errors.map((syntaxError, index) => (
                            <Typography key={index} variant="body2" color="error">
                              {syntaxError.file}:{syntaxError.line} - {syntaxError.message}
                            </Typography>
                          ))}
                        </Box>
                      )}
                    </AccordionDetails>
                  </Accordion>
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
