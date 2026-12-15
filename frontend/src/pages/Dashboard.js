import React, { useState, useEffect } from 'react';
import {
  Container,
  Typography,
  Grid,
  Card,
  CardContent,
  Button,
  Alert
} from '@mui/material';
import { useNavigate } from 'react-router-dom';
import api from '../services/api';

function Dashboard() {
  const [repositoryCount, setRepositoryCount] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const navigate = useNavigate();

  useEffect(() => {
    let cancelled = false;

    const fetchDashboardData = async () => {
      try {
        const response = await api.get('/repositories');
        if (cancelled) {
          return;
        }
        if (!Array.isArray(response.data)) {
          setRepositoryCount(null);
          setError('Repository response was not a list; count is unavailable.');
          return;
        }
        setRepositoryCount(response.data.length);
        setError('');
      } catch (err) {
        if (cancelled) {
          return;
        }
        console.error('Error fetching dashboard data:', err);
        const detail = err.response?.data?.detail;
        // Surface unknown/unavailable state instead of showing fake metrics.
        setRepositoryCount(null);
        setError(
          typeof detail === 'string' && detail
            ? detail
            : 'Dashboard metrics are unavailable because the API request failed.'
        );
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    };

    fetchDashboardData();
    return () => {
      cancelled = true;
    };
  }, []);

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
                {loading
                  ? 'Loading...'
                  : repositoryCount === null
                  ? 'Unavailable'
                  : repositoryCount}
              </Typography>
              {!loading && repositoryCount === null && (
                <Typography variant="caption" color="textSecondary">
                  Unknown because the repository list could not be read.
                </Typography>
              )}
            </CardContent>
          </Card>
        </Grid>

        <Grid item xs={12} md={4}>
          <Card>
            <CardContent>
              <Typography color="textSecondary" gutterBottom>
                Total Analyses
              </Typography>
              <Typography variant="h5">Not exposed</Typography>
              <Typography variant="caption" color="textSecondary">
                Legacy v1 FastAPI has no aggregate analyses endpoint.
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
              <Typography variant="h5">Not exposed</Typography>
              <Typography variant="caption" color="textSecondary">
                No aggregate job-list endpoint exists; jobs are read by ID.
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
              <Typography variant="body2" color="textSecondary" sx={{ mb: 2 }}>
                Not available: the legacy API exposes repository listing and
                single-job status by ID, but no recent-analyses feed.
              </Typography>
              <Button
                variant="outlined"
                onClick={() => navigate('/repositories')}
              >
                Open Repositories
              </Button>
            </CardContent>
          </Card>
        </Grid>
      </Grid>
    </Container>
  );
}

export default Dashboard;
