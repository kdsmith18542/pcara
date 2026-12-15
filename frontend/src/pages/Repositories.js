import React, { useState, useEffect } from 'react';
import {
  Container,
  Typography,
  Button,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  TextField,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Paper,
  IconButton,
  Chip,
  Box,
  FormControl,
  InputLabel,
  Select,
  MenuItem,
  Checkbox,
  ListItemText,
  OutlinedInput,
  LinearProgress,
  Alert
} from '@mui/material';
import {
  Add as AddIcon,
  PlayArrow as PlayIcon,
  Visibility as ViewIcon
} from '@mui/icons-material';
import { useNavigate } from 'react-router-dom';
import api from '../services/api';
import contracts from '../services/contracts';

function Repositories() {
  const [repositories, setRepositories] = useState([]);
  const [error, setError] = useState('');
  const [open, setOpen] = useState(false);
  const [newRepo, setNewRepo] = useState({
    name: '',
    url: '',
    description: ''
  });
  const navigate = useNavigate();

  useEffect(() => {
    fetchRepositories();
  }, []);

  const fetchRepositories = async () => {
    try {
      const response = await api.get('/repositories');
      setRepositories(Array.isArray(response.data) ? response.data : []);
      setError('');
    } catch (err) {
      console.error('Error fetching repositories:', err);
      setRepositories([]);
      setError(
        err.response?.data?.detail ||
          'Unable to load repositories. Check that the API gateway is running.'
      );
    }
  };

  const handleAddRepository = async () => {
    try {
      await api.post('/repositories', newRepo);
      setOpen(false);
      setNewRepo({ name: '', url: '', description: '' });
      fetchRepositories();
    } catch (err) {
      console.error('Error adding repository:', err);
      setError(err.response?.data?.detail || 'Failed to add repository.');
    }
  };

  const [detailsOpen, setDetailsOpen] = useState(false);
  const [detailsLoading, setDetailsLoading] = useState(false);
  const [detailsError, setDetailsError] = useState('');
  const [repositoryDetails, setRepositoryDetails] = useState(null);

  const handleViewDetails = async (repositoryId) => {
    setDetailsOpen(true);
    setDetailsLoading(true);
    setDetailsError('');
    setRepositoryDetails(null);
    try {
      const response = await api.get(`/repositories/${repositoryId}`);
      setRepositoryDetails(response.data);
    } catch (err) {
      console.error('Error fetching repository details:', err);
      const detail = err.response?.data?.detail;
      setDetailsError(
        typeof detail === 'string' && detail
          ? detail
          : 'Unable to load repository details.'
      );
    } finally {
      setDetailsLoading(false);
    }
  };

  const [analysisDialog, setAnalysisDialog] = useState(false);
  const [selectedRepo, setSelectedRepo] = useState(null);
  const [analysisConfig, setAnalysisConfig] = useState({
    languages: ['python'],
    analysis_types: ['syntax_analysis', 'dependency_analysis', 'complexity_analysis']
  });

  // Only languages with analyzers started by the legacy Compose stack.
  const availableLanguages = [
    { value: 'python', label: 'Python' },
    { value: 'javascript', label: 'JavaScript/TypeScript' },
    { value: 'csharp', label: 'C#' }
  ];

  const availableAnalysisTypes = [
    { value: 'syntax_analysis', label: 'Syntax Analysis' },
    { value: 'dependency_analysis', label: 'Dependency Analysis' },
    { value: 'complexity_analysis', label: 'Complexity Analysis' },
    { value: 'security_analysis', label: 'Security Analysis' },
    { value: 'architecture_analysis', label: 'Architecture Analysis' }
  ];

  const handleStartAnalysis = (repositoryId) => {
    setSelectedRepo(repositoryId);
    setAnalysisDialog(true);
  };

  const handleRunAnalysis = async () => {
    try {
      const response = await api.post('/analysis', {
        repository_id: selectedRepo,
        languages: analysisConfig.languages,
        analysis_types: analysisConfig.analysis_types
      });
      
      setAnalysisDialog(false);
      navigate(`/analysis/${response.data.job_id}`);
    } catch (err) {
      console.error('Error starting analysis:', err);
      setError(err.response?.data?.detail || 'Failed to start analysis.');
      setAnalysisDialog(false);
    }
  };

  return (
    <Container maxWidth="lg">
      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 3 }}>
        <Typography variant="h4">
          Repositories
        </Typography>
        <Button
          variant="contained"
          startIcon={<AddIcon />}
          onClick={() => setOpen(true)}
        >
          Add Repository
        </Button>
      </Box>

      {error && (
        <Alert severity="error" sx={{ mb: 2 }} onClose={() => setError('')}>
          {error}
        </Alert>
      )}

      <TableContainer component={Paper}>
        <Table>
          <TableHead>
            <TableRow>
              <TableCell>Name</TableCell>
              <TableCell>URL</TableCell>
              <TableCell>Description</TableCell>
              <TableCell>Created</TableCell>
              <TableCell>Actions</TableCell>
            </TableRow>
          </TableHead>
          <TableBody>
            {repositories.length === 0 && !error && (
              <TableRow>
                <TableCell colSpan={5}>
                  No repositories yet. Add one to get started.
                </TableCell>
              </TableRow>
            )}
            {repositories.map((repo) => (
              <TableRow key={repo.id}>
                <TableCell>{repo.name}</TableCell>
                <TableCell>
                  <Chip label={repo.url} size="small" variant="outlined" />
                </TableCell>
                <TableCell>{repo.description || '—'}</TableCell>
                <TableCell>
                  {contracts.formatTimestamp(repo.created_at)}
                </TableCell>
                <TableCell>
                  <IconButton
                    color="primary"
                    onClick={() => handleStartAnalysis(repo.id)}
                    title="Start Analysis"
                  >
                    <PlayIcon />
                  </IconButton>
                  <IconButton
                    color="secondary"
                    title="View Details"
                    aria-label={`View details for ${repo.name}`}
                    onClick={() => handleViewDetails(repo.id)}
                  >
                    <ViewIcon />
                  </IconButton>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </TableContainer>

      {/* Add Repository Dialog */}
      <Dialog open={open} onClose={() => setOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle>Add New Repository</DialogTitle>
        <DialogContent>
          <TextField
            autoFocus
            margin="dense"
            label="Repository Name"
            fullWidth
            variant="outlined"
            value={newRepo.name}
            onChange={(e) => setNewRepo({ ...newRepo, name: e.target.value })}
            sx={{ mb: 2 }}
          />
          <TextField
            margin="dense"
            label="Repository URL"
            fullWidth
            variant="outlined"
            value={newRepo.url}
            onChange={(e) => setNewRepo({ ...newRepo, url: e.target.value })}
            sx={{ mb: 2 }}
          />
          <TextField
            margin="dense"
            label="Description"
            fullWidth
            variant="outlined"
            multiline
            rows={3}
            value={newRepo.description}
            onChange={(e) => setNewRepo({ ...newRepo, description: e.target.value })}
          />
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setOpen(false)}>Cancel</Button>
          <Button onClick={handleAddRepository} variant="contained">
            Add Repository
          </Button>
        </DialogActions>
      </Dialog>

      {/* Repository Details Dialog */}
      <Dialog open={detailsOpen} onClose={() => setDetailsOpen(false)} maxWidth="sm" fullWidth>
        <DialogTitle>Repository Details</DialogTitle>
        <DialogContent>
          {detailsLoading && <LinearProgress sx={{ mb: 2 }} />}
          {detailsError && (
            <Alert severity="error" sx={{ mb: 2 }}>
              {detailsError}
            </Alert>
          )}
          {!detailsLoading && !detailsError && !repositoryDetails && (
            <Typography variant="body2" color="textSecondary">
              No repository details are available.
            </Typography>
          )}
          {repositoryDetails && (
            <Box sx={{ display: 'grid', gap: 1, mt: 1 }}>
              <Typography variant="body2">
                <strong>ID:</strong>{' '}
                {repositoryDetails.id === undefined || repositoryDetails.id === null
                  ? 'unknown'
                  : repositoryDetails.id}
              </Typography>
              <Typography variant="body2">
                <strong>Name:</strong> {repositoryDetails.name || 'unknown'}
              </Typography>
              <Typography variant="body2" sx={{ wordBreak: 'break-all' }}>
                <strong>URL:</strong> {repositoryDetails.url || 'unknown'}
              </Typography>
              <Typography variant="body2">
                <strong>Description:</strong> {repositoryDetails.description || '—'}
              </Typography>
              <Typography variant="body2">
                <strong>Created:</strong>{' '}
                {contracts.formatTimestamp(repositoryDetails.created_at)}
              </Typography>
              <Typography variant="body2">
                <strong>Updated:</strong>{' '}
                {contracts.formatTimestamp(repositoryDetails.updated_at)}
              </Typography>
            </Box>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setDetailsOpen(false)}>Close</Button>
        </DialogActions>
      </Dialog>

      {/* Analysis Configuration Dialog */}
      <Dialog open={analysisDialog} onClose={() => setAnalysisDialog(false)} maxWidth="sm" fullWidth>
        <DialogTitle>Configure Analysis</DialogTitle>
        <DialogContent>
          <FormControl fullWidth margin="normal">
            <InputLabel>Languages</InputLabel>
            <Select
              multiple
              value={analysisConfig.languages}
              onChange={(e) => setAnalysisConfig({...analysisConfig, languages: e.target.value})}
              input={<OutlinedInput label="Languages" />}
              renderValue={(selected) => (
                <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.5 }}>
                  {selected.map((value) => (
                    <Chip key={value} label={availableLanguages.find(l => l.value === value)?.label} size="small" />
                  ))}
                </Box>
              )}
            >
              {availableLanguages.map((language) => (
                <MenuItem key={language.value} value={language.value}>
                  <Checkbox checked={analysisConfig.languages.indexOf(language.value) > -1} />
                  <ListItemText primary={language.label} />
                </MenuItem>
              ))}
            </Select>
          </FormControl>

          <FormControl fullWidth margin="normal">
            <InputLabel>Analysis Types</InputLabel>
            <Select
              multiple
              value={analysisConfig.analysis_types}
              onChange={(e) => setAnalysisConfig({...analysisConfig, analysis_types: e.target.value})}
              input={<OutlinedInput label="Analysis Types" />}
              renderValue={(selected) => (
                <Box sx={{ display: 'flex', flexWrap: 'wrap', gap: 0.5 }}>
                  {selected.map((value) => (
                    <Chip key={value} label={availableAnalysisTypes.find(a => a.value === value)?.label} size="small" />
                  ))}
                </Box>
              )}
            >
              {availableAnalysisTypes.map((analysisType) => (
                <MenuItem key={analysisType.value} value={analysisType.value}>
                  <Checkbox checked={analysisConfig.analysis_types.indexOf(analysisType.value) > -1} />
                  <ListItemText primary={analysisType.label} />
                </MenuItem>
              ))}
            </Select>
          </FormControl>

          {analysisConfig.languages.length > 1 && (
            <Box sx={{ mt: 2, p: 2, bgcolor: 'info.light', borderRadius: 1 }}>
              <Typography variant="body2" color="info.dark">
                Legacy v1 regex cross-language heuristics will run for multiple
                selected languages. For evidence-backed HTTP/OpenAPI, gRPC or
                C-ABI bridges use the Rust PCARA CLI.
              </Typography>
            </Box>
          )}
        </DialogContent>
        <DialogActions>
          <Button onClick={() => setAnalysisDialog(false)}>Cancel</Button>
          <Button onClick={handleRunAnalysis} variant="contained">
            Start Analysis
          </Button>
        </DialogActions>
      </Dialog>
    </Container>
  );
}

export default Repositories;