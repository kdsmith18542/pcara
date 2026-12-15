import React, { useState, useEffect } from 'react';
import {
  Container,
  Typography,
  Grid,
  Card,
  CardContent,
  Box,
  Alert
} from '@mui/material';
import api from '../services/api';

function Dashboard() {
  const [stats, setStats] = useState({
    totalRepositories: 0,
    totalAnalyses: 0,
    recentAnalyses: []
  });
  const [error, setError] = useState('');

  useEffect(() => {
    fetchDashboardData();
  }, []);

  const fetchDashboardData = async () => {
    try {
      const response = await api.get('/repositories');
      const repositories = Array.isArray(response.data) ? response.data : [];
      setStats({
        totalRepositories: repositories.length,
        totalAnalyses: 0,
        recentAnalyses: []
      });
      setError('');
    } catch (err) {
      console.error('Error fetching dashboard data:', err);
      // Surface unknown/unavailable state instead of showing fake metrics.
      setStats({ totalRepositories: 0, totalAnalyses: 0, recentAnalyses: [] });
      setError(
        err.response?.data?.detail ||
          'Dashboard metrics are unavailable because the API request failed.'
      );
    }
  };

  return (
    <Container maxWidth="lg">
      <Typography variant="h4" gutterBottom>
        Dashboard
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
              <Typography color="textSecondary" gutterBottom>
                Total Repositories
              </Typography>
              <Typography variant="h4">
                {stats.totalRepositories}
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography color="textSecondary" gutterBottom>
                Total Analyses
              </Typography>
              <Typography variant="h4">
                {stats.totalAnalyses}
              </Typography>
              <Typography variant="caption" color="textSecondary">
                Legacy API does not expose an aggregate job list.
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography color="textSecondary" gutterBottom>
                Active Jobs
              </Typography>
              <Typography variant="h4">
                {stats.recentAnalyses.filter(a => a.status === 'running').length}
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12}>
          <Card>
            <CardContent>
              <Typography variant="h6" gutterBottom>
                Recent Analyses
              </Typography>
              {stats.recentAnalyses.length === 0 ? (
                <Typography variant="body2" color="textSecondary">
                  No recent analyses available. Open a repository to start one.
                </Typography>
              ) : (
                stats.recentAnalyses.map((analysis) => (
                  <Box key={analysis.id} sx={{ mb: 2, p: 2, border: '1px solid #e0e0e0', borderRadius: 1 }}>
                    <Typography variant="subtitle2">
                      {analysis.repository}
                    </Typography>
                  </Box>
                ))
              )}
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Container>
  );
}

export default Dashboard;
