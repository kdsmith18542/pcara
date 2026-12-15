"""Static, dependency-free checks for the legacy v1 UI/config policy."""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FRONTEND = ROOT / "frontend" / "src"


def read(path):
    return path.read_text(encoding="utf-8")


def test_api_default_port_matches_legacy_compose():
    api = read(FRONTEND / "services" / "api.js")
    assert "http://localhost:8081" in api
    compose = read(ROOT / "docker-compose.dev.yml")
    assert '"127.0.0.1:8081:8080"' in compose


def test_frontend_has_no_mock_fallbacks_or_unsupported_languages():
    repositories = read(FRONTEND / "pages" / "Repositories.js")
    analysis = read(FRONTEND / "pages" / "Analysis.js")
    dashboard = read(FRONTEND / "pages" / "Dashboard.js")
    assert "Mock data" not in repositories
    assert "Mock data" not in analysis
    for removed in ("value: 'java'", "value: 'go'", "value: 'rust'"):
        assert removed not in repositories
    assert "status: 'completed',\n        progress: 100" not in analysis
    assert "my-python-project" not in dashboard
    assert "files_analyzed: 25" not in analysis


def test_legacy_rag_fails_closed_and_smoke_polls_completion():
    main = read(ROOT / "services" / "api-gateway" / "main.py")
    assert "RAGService()" not in main
    assert "SERVICE_UNAVAILABLE" in main
    assert "RAG is disabled" in main
    requirements = read(ROOT / "services" / "api-gateway" / "requirements.txt")
    for removed in ("google-generativeai", "sentence-transformers", "chromadb"):
        assert removed not in requirements
    smoke = read(ROOT / "test-setup.py")
    assert "def test_analysis_completion" in smoke
    assert "did not complete" in smoke


def test_p3_06_parity_matrix_covers_every_fastapi_route():
    main = read(ROOT / "services" / "api-gateway" / "main.py")
    matrix = read(ROOT / "docs" / "P3-UI-PARITY-MATRIX.md")
    routes = re.findall(r'@app\.(get|post|put|patch|delete)\("([^"]+)"\)', main)
    assert routes, "expected FastAPI routes in main.py"
    for method, path in routes:
        assert f"{method.upper()} {path}" in matrix, (method, path)
    assert "Sign-off" in matrix
    assert "2026-12-15" in matrix
    assert "delegated" in matrix.lower()
    assert "No endpoint was added or changed" in matrix
    assert "--profile legacy" in matrix


def test_p3_06_contracts_adapter_and_normalized_analysis_rendering():
    contracts = read(FRONTEND / "services" / "contracts.js")
    analysis = read(FRONTEND / "pages" / "Analysis.js")
    assert "FINDING_SCHEMA_VERSION = '1.0.0'" in contracts
    for token in (
        "normalizeAnalysisJob",
        "finding_id",
        "snapshot_id",
        "graph_entities",
        "tool_version",
        "evidence",
        "severity",
        "confidence",
        "status",
        "legacy_output",
        "present",
    ):
        assert token in contracts, token
    assert "from '../services/contracts'" in analysis
    assert "contracts.normalizeAnalysisJob(analysisData)" in analysis
    for token in (
        "findings.present",
        "findings.items",
        "job.errorMessage",
        "components",
        "legacy.highComplexity",
        "legacy.syntaxReports",
        "contracts.formatProducer",
        "evidence.provenance",
        "contracts.severityColor",
        "contracts.findingStatusColor",
        "Not included",
        "Legacy v1 Analyzer Output",
    ):
        assert token in analysis, token


def test_p3_06_dashboard_repositories_and_route_states_are_honest():
    dashboard = read(FRONTEND / "pages" / "Dashboard.js")
    repositories = read(FRONTEND / "pages" / "Repositories.js")
    app = read(FRONTEND / "App.js")
    assert "totalAnalyses: 0" not in dashboard
    assert "totalRepositories: 0" not in dashboard
    assert "Not exposed" in dashboard
    assert "No aggregate job-list endpoint" in dashboard
    assert "Open Repositories" in dashboard
    assert "api.get(`/repositories/${repositoryId}`)" in repositories
    assert "handleViewDetails" in repositories
    assert "onClick={() => handleViewDetails(repo.id)}" in repositories
    assert "Repository Details" in repositories
    assert 'path="*"' in app
    assert '<Navigate to="/dashboard" replace />' in app


def test_p3_06_legacy_opt_in_and_tests_are_documented():
    matrix = read(ROOT / "docs" / "P3-UI-PARITY-MATRIX.md")
    readme = read(ROOT / "README.md")
    package_json = read(ROOT / "frontend" / "package.json")
    test_file = ROOT / "frontend" / "tests" / "contracts.test.cjs"
    assert test_file.is_file()
    assert "node --test tests/contracts.test.cjs" in package_json
    assert "docs/P3-UI-PARITY-MATRIX.md" in readme
    assert "--profile legacy" in readme
    assert "compatibility layer only" in matrix
    assert "POST /rag/query" in matrix


if __name__ == "__main__":
    for name in list(globals()):
        if name.startswith("test_") and callable(globals()[name]):
            globals()[name]()
    print("legacy UI/config policy checks passed")
